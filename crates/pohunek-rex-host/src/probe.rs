//! `probe`: a minimal client of a real lab Rex server.
//!
//! It speaks the control channel far enough to create a session with one shell
//! window, attach to it, and ask for a data ticket. Then it opens the data
//! channel, sends HELLO, and saves WELCOME and the first frame. The lab server's
//! `GET /api/help` and `GET /llms.txt` go into the same directory: they are the
//! shape reference the bridge's discovery documents are written from.
//!
//! Nothing here is committed: the captured bytes stay in the scratch directory.

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async, WebSocketStream};

use crate::ghostsnap::Snapshot;

/// How long one control exchange may take.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the data channel may stay silent while the first frames arrive.
const DATA_TIMEOUT: Duration = Duration::from_secs(10);

/// Run the capture.
pub async fn run(
    rex_socket: &Path,
    out: &Path,
    session: Option<&str>,
    block: Option<&str>,
    write: Option<&str>,
) -> Result<()> {
    std::fs::create_dir_all(out).with_context(|| format!("failed to create {}", out.display()))?;
    crate::log::init(&out.join("frames.jsonl"), "debug")?;

    let mut control = Control::connect(rex_socket, "rex.control.v1").await?;
    control.send(json!({ "type": "hello" })).await?;
    let welcome = control.wait_for_type("welcome").await?;
    // The welcome carries a reconnect token, so only the size is logged.
    tracing::info!(
        event = "control.welcome",
        bytes = welcome.to_string().len(),
        "control channel welcomed"
    );

    let (session_id, created) = match session {
        Some(session_id) => (session_id.to_string(), false),
        None => {
            let created = control.request("session.create", create_payload()).await?;
            let session_id = created
                .get("session_id")
                .and_then(Value::as_str)
                .context("session.create returned no session_id")?
                .to_string();
            control.next_id = 1;
            (session_id, true)
        }
    };
    let attached = control
        .request("session.attach", json!({ "session_id": session_id }))
        .await?;
    tracing::info!(
        event = "probe.attach",
        bytes = attached.to_string().len(),
        "attached"
    );

    let blocks = control
        .request("session.list_blocks", json!({ "session_id": session_id }))
        .await?;
    let block_id = match block {
        Some(block) => block.to_string(),
        None => blocks
            .get("blocks")
            .and_then(Value::as_array)
            .and_then(|blocks| blocks.first())
            .and_then(|block| block.get("block_id"))
            .and_then(Value::as_str)
            .context("session.list_blocks returned no block id")?
            .to_string(),
    };
    tracing::info!(event = "probe.session", session_id = %session_id, block_id = %block_id, created, "session");

    let view = control
        .request("session.view", json!({ "session_id": session_id }))
        .await?;
    write_json(&out.join("session-view.json"), &view)?;
    write_json(&out.join("session-list-blocks.json"), &blocks)?;

    // The bootstrap response carries the server's `server_status` object, the
    // shape the bridge's own bootstrap must match.
    let bootstrap = control
        .request(
            "session.bootstrap",
            json!({
                "attach_session_ids": [],
                "preferred_session_id": session_id,
                "event_scope": "all",
            }),
        )
        .await?;
    write_json(&out.join("session-bootstrap.json"), &bootstrap)?;

    let connected = control
        .request(
            "data.connect",
            json!({
                "session_id": session_id,
                "block_id": block_id,
                "data_ref_id": "terminal",
                "subprotocol": "rex.data.terminal.v1",
            }),
        )
        .await?;
    tracing::info!(
        event = "probe.data_connect",
        bytes = connected.to_string().len(),
        "ticket"
    );
    let ticket = decode_ticket(&connected)?;

    capture_data(
        &mut control,
        rex_socket,
        out,
        &ticket,
        &session_id,
        &block_id,
        write,
    )
    .await?;
    fetch_http(rex_socket, "/api/help", &out.join("api-help.json")).await?;
    fetch_http(rex_socket, "/llms.txt", &out.join("llms.txt")).await?;

    if created {
        // Leave the lab server as it was found.
        control
            .request("session.destroy", json!({ "session_id": session_id }))
            .await
            .ok();
    }
    Ok(())
}

/// The session the probe asks for: one shell window, one block.
fn create_payload() -> Value {
    json!({
        "label": "d-probe",
        "initial_windows": [{
            "window_label": "probe",
            "layout": { "block": { "flavor": "com.superlogical.terminal.shell" } }
        }]
    })
}

/// Decode the base64url ticket `data.connect` returned.
fn decode_ticket(connected: &Value) -> Result<Vec<u8>> {
    let ticket = connected
        .get("ticket")
        .and_then(Value::as_str)
        .context("data.connect returned no ticket")?;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let bytes = engine
        .decode(ticket)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(ticket))
        .context("ticket is not base64url")?;
    if bytes.len() != 16 {
        bail!("ticket is {} bytes, expected 16", bytes.len());
    }
    Ok(bytes)
}

/// Open the data channel, send HELLO, and save WELCOME and the first frame.
///
/// With `write`, the probe types into the block over the control channel while
/// the data connection is open, the way a Rex client types into a terminal.
async fn capture_data(
    control: &mut Control,
    rex_socket: &Path,
    out: &Path,
    ticket: &[u8],
    session_id: &str,
    block_id: &str,
    write: Option<&str>,
) -> Result<()> {
    let mut data = Data::connect(rex_socket).await?;
    let mut hello = Vec::with_capacity(17);
    hello.push(0x01);
    hello.extend_from_slice(ticket);
    data.send(Message::Binary(hello.into())).await?;

    let welcome = data.next_binary("WELCOME").await?;
    write_bytes(&out.join("data-welcome.bin"), &welcome)?;
    tracing::info!(
        event = "data.welcome",
        bytes = welcome.len(),
        first = welcome.first().copied(),
        "data channel welcomed"
    );

    let first = data.next_binary("first frame").await?;
    write_bytes(&out.join("data-first-frame.bin"), &first)?;
    let snapshot = Snapshot::parse(&first).context("first frame does not open with GHOSTSNP")?;
    let apc = Snapshot::first_rex1_apc(&first);
    let manifest = json!({
        "welcome_bytes": welcome.len(),
        "first_frame_bytes": first.len(),
        "snapshot_version": snapshot.version,
        "records": snapshot.records.iter().map(|record| json!({
            "tag": record.tag,
            "offset": record.start,
            "length": record.length,
        })).collect::<Vec<_>>(),
        "finish_end": snapshot.finish_end,
        "first_rex1_apc": apc,
        "apc_text": apc.map(|offset| {
            let rest = &first[offset..];
            let end = rest
                .windows(2)
                .position(|window| window == b"\x1b\\")
                .map(|index| index + 2)
                .unwrap_or(rest.len());
            String::from_utf8_lossy(&rest[..end]).to_string()
        }),
        "trailing_bytes_after_finish": snapshot.finish_end.map(|end| first.len() - end),
    });
    write_json(&out.join("data-manifest.json"), &manifest)?;
    tracing::info!(
        event = "data.first_frame",
        bytes = first.len(),
        finish_end = snapshot.finish_end,
        first_rex1_apc = apc,
        "first frame captured"
    );

    // Keep the connection open briefly so live bytes, if any, land in the log.
    // Terminal bytes are written to files, never to the log: the log records
    // sizes only.
    let mut live = Vec::new();
    let mut quiet = 0;
    loop {
        match tokio::time::timeout(Duration::from_millis(500), data.ws.next()).await {
            Ok(Some(Ok(Message::Binary(bytes)))) => {
                quiet = 0;
                let index = live.len();
                write_bytes(&out.join(format!("data-live-{index:02}.bin")), &bytes)?;
                live.push(json!({ "bytes": bytes.len(), "text": String::from_utf8_lossy(&bytes) }));
                tracing::info!(event = "data.binary", bytes = bytes.len(), "live bytes")
            }
            Ok(Some(Ok(Message::Text(text)))) => {
                tracing::info!(event = "data.text", bytes = text.len(), "live text")
            }
            Ok(Some(Ok(other))) => tracing::info!(event = "data.other", kind = %other),
            Ok(Some(Err(error))) => return Err(error).context("data channel failed"),
            Ok(None) => break,
            Err(_) => {
                quiet += 1;
                if quiet > 1 {
                    break;
                }
            }
        }
    }

    if let Some(text) = write {
        let _written = control
            .request(
                "block.method",
                json!({
                    "session_id": session_id,
                    "block_id": block_id,
                    "method": "write",
                    "args": { "data": text },
                }),
            )
            .await?;
        tracing::info!(
            event = "probe.write",
            bytes = text.len(),
            "typed into the block"
        );
        // Give the program time to answer, then keep what the stream sent.
        loop {
            match tokio::time::timeout(Duration::from_millis(1500), data.ws.next()).await {
                Ok(Some(Ok(Message::Binary(bytes)))) => {
                    let index = live.len();
                    write_bytes(&out.join(format!("data-live-{index:02}.bin")), &bytes)?;
                    live.push(
                        json!({ "bytes": bytes.len(), "text": String::from_utf8_lossy(&bytes) }),
                    );
                    tracing::info!(event = "data.binary", bytes = bytes.len(), "live bytes")
                }
                Ok(Some(Ok(_))) => {}
                Ok(Some(Err(error))) => return Err(error).context("data channel failed"),
                Ok(None) | Err(_) => break,
            }
        }
    }
    write_json(&out.join("data-live.json"), &json!(live))?;
    Ok(())
}

/// `GET` one path over the Unix socket and save the body.
async fn fetch_http(rex_socket: &Path, path: &str, destination: &Path) -> Result<()> {
    let mut stream = UnixStream::connect(rex_socket)
        .await
        .with_context(|| format!("failed to connect to {}", rex_socket.display()))?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .context("failed to send the HTTP request")?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .context("failed to read the HTTP response")?;
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("HTTP response has no header end")?;
    let headers = String::from_utf8_lossy(&response[..split]).to_string();
    let body = &response[split + 4..];
    if !headers.starts_with("HTTP/1.1 200") && !headers.starts_with("HTTP/1.0 200") {
        bail!("{path} answered {}", headers.lines().next().unwrap_or(""));
    }
    std::fs::write(destination, body)
        .with_context(|| format!("failed to write {}", destination.display()))?;
    tracing::info!(event = "probe.http", path, bytes = body.len(), "saved");
    Ok(())
}

/// Write a capture file 0600: it holds terminal bytes from someone's session.
fn write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    std::io::Write::write_all(&mut file, bytes)
        .with_context(|| format!("failed to write {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to set the mode of {}", path.display()))
}

fn write_json(path: &Path, value: &Value) -> Result<()> {
    write_bytes(path, &serde_json::to_vec_pretty(value)?)
}

/// The control channel, with every frame logged.
struct Control {
    ws: WebSocketStream<UnixStream>,
    next_id: u64,
}

impl Control {
    async fn connect(socket: &Path, subprotocol: &str) -> Result<Self> {
        let stream = UnixStream::connect(socket)
            .await
            .with_context(|| format!("failed to connect to {}", socket.display()))?;
        let mut request = "ws://localhost/api/control"
            .to_string()
            .into_client_request()
            .context("failed to build the control request")?;
        request.headers_mut().insert(
            "sec-websocket-protocol",
            subprotocol.parse().context("invalid subprotocol token")?,
        );
        let (ws, response) = client_async(request, stream)
            .await
            .context("control WebSocket upgrade failed")?;
        tracing::info!(
            event = "control.upgrade",
            status = response.status().as_u16(),
            subprotocol = ?response.headers().get("sec-websocket-protocol").and_then(|value| value.to_str().ok()),
            "control channel open"
        );
        Ok(Self { ws, next_id: 1 })
    }

    async fn send(&mut self, mut frame: Value) -> Result<()> {
        if frame.get("type").and_then(Value::as_str) == Some("request") && frame.get("id").is_none()
        {
            // A request id is a string; a number closes the connection with a
            // protocol error.
            frame["id"] = json!(self.next_id.to_string());
            self.next_id += 1;
        }
        let text = frame.to_string();
        let method = frame.get("method").and_then(Value::as_str).unwrap_or("");
        tracing::info!(event = "control.out", method, bytes = text.len(), "sent");
        self.ws
            .send(Message::Text(text.into()))
            .await
            .context("failed to send a control frame")
    }

    async fn request(&mut self, method: &str, payload: Value) -> Result<Value> {
        let id = self.next_id.to_string();
        self.send(json!({
            "type": "request",
            "id": id,
            "method": method,
            "payload": payload,
        }))
        .await?;
        loop {
            let frame = self.next_json().await?;
            if frame.get("type").and_then(Value::as_str) == Some("response")
                && frame.get("id").and_then(Value::as_str) == Some(id.as_str())
            {
                if let Some(error) = frame.get("error") {
                    bail!("{method} failed: {error}");
                }
                return Ok(frame.get("payload").cloned().unwrap_or(Value::Null));
            }
        }
    }

    async fn wait_for_type(&mut self, kind: &str) -> Result<Value> {
        loop {
            let frame = self.next_json().await?;
            if frame.get("type").and_then(Value::as_str) == Some(kind) {
                return Ok(frame);
            }
        }
    }

    async fn next_json(&mut self) -> Result<Value> {
        loop {
            let message = tokio::time::timeout(CONTROL_TIMEOUT, self.ws.next())
                .await
                .context("control channel went silent")?
                .context("control channel closed")?
                .context("control channel failed")?;
            match message {
                Message::Text(text) => {
                    // A response can carry a ticket or a reconnect token, so the
                    // log keeps the kind and the size only.
                    let kind = serde_json::from_str::<Value>(&text)
                        .ok()
                        .and_then(|frame| {
                            frame
                                .get("type")
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        })
                        .unwrap_or_default();
                    tracing::info!(event = "control.in", kind = %kind, bytes = text.len(), "received");
                    return serde_json::from_str(&text).context("control frame is not JSON");
                }
                Message::Binary(bytes) => {
                    tracing::info!(event = "control.binary", bytes = bytes.len(), "received");
                }
                Message::Ping(_) | Message::Pong(_) => {}
                other => bail!("unexpected control frame: {other:?}"),
            }
        }
    }
}

/// The data channel.
struct Data {
    ws: WebSocketStream<UnixStream>,
}

impl Data {
    async fn connect(socket: &Path) -> Result<Self> {
        let stream = UnixStream::connect(socket)
            .await
            .with_context(|| format!("failed to connect to {}", socket.display()))?;
        let mut request = "ws://localhost/api/data"
            .into_client_request()
            .context("failed to build the data request")?;
        request.headers_mut().insert(
            "sec-websocket-protocol",
            "rex.data.terminal.v1"
                .parse()
                .context("invalid data subprotocol")?,
        );
        let (ws, response) = client_async(request, stream)
            .await
            .context("data WebSocket upgrade failed")?;
        if response.status().as_u16() != 101 {
            bail!("data upgrade answered {}", response.status());
        }
        tracing::info!(event = "data.upgrade", status = 101, "data channel open");
        Ok(Self { ws })
    }

    async fn send(&mut self, message: Message) -> Result<()> {
        self.ws
            .send(message)
            .await
            .context("failed to send on the data channel")
    }

    async fn next_binary(&mut self, what: &str) -> Result<Vec<u8>> {
        loop {
            let message = tokio::time::timeout(DATA_TIMEOUT, self.ws.next())
                .await
                .with_context(|| format!("timed out waiting for {what}"))?
                .with_context(|| format!("data channel closed before {what}"))?
                .with_context(|| format!("data channel failed before {what}"))?;
            match message {
                Message::Binary(bytes) if bytes.first() == Some(&0x82) => {
                    bail!("{what}: the server rejected the ticket: {bytes:?}")
                }
                Message::Binary(bytes) => return Ok(bytes.to_vec()),
                Message::Text(text) => {
                    tracing::info!(
                        event = "data.text",
                        what,
                        bytes = text.len(),
                        "text on data"
                    )
                }
                Message::Ping(_) | Message::Pong(_) => {}
                other => tracing::info!(event = "data.other", what, kind = %other),
            }
        }
    }
}

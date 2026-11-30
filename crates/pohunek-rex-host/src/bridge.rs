//! The Rex host bridge: control channel, data channel, discovery and events.
//!
//! One Unix socket, four HTTP paths (`/api/control`, `/api/data`, `/api/help`,
//! `/llms.txt`). Every control request and response is written to the JSON
//! lines log with its method, id and error code; terminal payload bytes never
//! are.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::backend::pohunek::Pohunek;
use crate::backend::{fake, Backend, Model, RexError, RexResult, Source, TERMINAL_CREATOR};
use crate::ghostsnap::Snapshot;
use crate::help;

/// The control subprotocol of the Rex host protocol.
const CONTROL_SUBPROTOCOL: &str = "rex.control.v1";
/// The terminal subprotocol of the Rex host protocol.
const DATA_SUBPROTOCOL: &str = "rex.data.terminal.v1";
/// The API revision the bridge speaks.
const API_REVISION: u64 = 24;
/// How long a data ticket stays valid.
const TICKET_TTL: Duration = Duration::from_secs(60);
/// The largest control message the bridge accepts or sends.
const MAX_MESSAGE_BYTES: u64 = 1024 * 1024;
/// The size a block reports before a client sizes it.
const DEFAULT_SIZE: (u16, u16) = (80, 24);

/// What `serve` is asked to do.
pub struct Options {
    pub listen: PathBuf,
    pub log_file: PathBuf,
    pub pohunek_socket: String,
    pub fake: bool,
    pub snapshot_file: Option<PathBuf>,
    pub exec: Vec<String>,
}

/// The state every connection shares.
pub struct Inner {
    backend: Backend,
    snapshot: Vec<u8>,
    tickets: Mutex<HashMap<[u8; 16], Ticket>>,
    blocks: Mutex<HashMap<String, BlockLive>>,
    subscribers: Mutex<Vec<mpsc::Sender<Value>>>,
    revision: Mutex<u64>,
    revision_file: Option<PathBuf>,
    host_id: String,
    instance_id: String,
    started_at: String,
    listen: PathBuf,
}

struct Ticket {
    session_id: String,
    block_id: String,
    subprotocol: String,
    issued: Instant,
}

struct BlockLive {
    size: (u16, u16),
    input: Option<mpsc::Sender<Vec<u8>>>,
}

impl Inner {
    fn size(&self, block_id: &str) -> (u16, u16) {
        self.blocks
            .lock()
            .expect("blocks")
            .get(block_id)
            .map(|block| block.size)
            .unwrap_or(DEFAULT_SIZE)
    }

    fn set_size(&self, block_id: &str, size: (u16, u16)) {
        let mut blocks = self.blocks.lock().expect("blocks");
        blocks
            .entry(block_id.to_string())
            .or_insert(BlockLive { size, input: None });
        if let Some(block) = blocks.get_mut(block_id) {
            block.size = size;
        }
    }

    fn set_input(&self, block_id: &str, input: Option<mpsc::Sender<Vec<u8>>>) {
        let mut blocks = self.blocks.lock().expect("blocks");
        let block = blocks.entry(block_id.to_string()).or_insert(BlockLive {
            size: DEFAULT_SIZE,
            input: None,
        });
        block.input = input;
    }

    fn input(&self, block_id: &str) -> Option<mpsc::Sender<Vec<u8>>> {
        self.blocks
            .lock()
            .expect("blocks")
            .get(block_id)
            .and_then(|block| block.input.clone())
    }

    /// The next revision, kept across a bridge restart in a state file.
    fn next_revision(&self) -> u64 {
        let mut revision = self.revision.lock().expect("revision");
        *revision += 1;
        let value = *revision;
        if let Some(path) = &self.revision_file {
            let _ = std::fs::write(path, value.to_string());
        }
        value
    }
}

/// Run the bridge.
pub async fn run(options: Options) -> Result<()> {
    crate::log::init(&options.log_file)?;

    let snapshot = load_snapshot(options.snapshot_file.as_deref())?;
    let revision_file = options.log_file.with_file_name("revision");
    let revision = std::fs::read_to_string(&revision_file)
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .unwrap_or(0);

    let backend = if options.fake() {
        Backend::Fake(fake::Fake::new(fake::SCREEN))
    } else {
        let socket = Pohunek::socket_from(&options.pohunek_socket)
            .map_err(|error| anyhow::anyhow!(error.message))?;
        Backend::Pohunek(Pohunek::new(socket))
    };

    let inner = Arc::new(Inner {
        backend,
        snapshot,
        tickets: Mutex::new(HashMap::new()),
        blocks: Mutex::new(HashMap::new()),
        subscribers: Mutex::new(Vec::new()),
        revision: Mutex::new(revision),
        revision_file: Some(revision_file),
        host_id: random_hex(8),
        instance_id: random_uuid_like(),
        started_at: rfc3339(SystemTime::now()),
        listen: options.listen.clone(),
    });

    let listener = bind(&options.listen)?;
    tracing::info!(
        event = "bridge.listen",
        listen = %options.listen.display(),
        api_revision = API_REVISION,
        snapshot_bytes = inner.snapshot.len(),
        "bridge listening"
    );

    if let Backend::Pohunek(_) = inner.backend {
        let events = inner.clone();
        tokio::spawn(async move { events_loop(events).await });
    }

    if !options.exec.is_empty() {
        tokio::spawn(accept_loop(inner.clone(), listener));
        return run_exec(&options.exec).await;
    }

    accept_loop(inner, listener).await
}

impl Options {
    /// Whether the run is the G1 fake session.
    fn fake(&self) -> bool {
        self.fake
    }
}

/// Bind the socket, replacing a stale one owned by this user.
fn bind(path: &Path) -> Result<UnixListener> {
    if let Ok(metadata) = std::fs::metadata(path) {
        if !metadata.file_type().is_socket() {
            bail!("{} exists and is not a socket", path.display());
        }
        let owner = std::fs::metadata("/proc/self")
            .map(|metadata| metadata.uid())
            .context("failed to read the uid of this process")?;
        if metadata.uid() != owner {
            bail!(
                "{} belongs to uid {}, not to this user",
                path.display(),
                metadata.uid()
            );
        }
        std::fs::remove_file(path)
            .with_context(|| format!("failed to remove the stale socket {}", path.display()))?;
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("failed to bind {}", path.display()))?;
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o600))
        .with_context(|| format!("failed to set the mode of {}", path.display()))?;
    Ok(listener)
}

async fn accept_loop(inner: Arc<Inner>, listener: UnixListener) -> Result<()> {
    loop {
        let (stream, _) = listener.accept().await.context("accept failed")?;
        let inner = inner.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let service = service_fn(move |request| {
                let inner = inner.clone();
                async move { Ok::<_, hyper::Error>(handle(request, inner).await) }
            });
            if let Err(error) = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .with_upgrades()
                .await
            {
                tracing::debug!(event = "http.connection_end", error = %error);
            }
        });
    }
}

/// Run one command once the socket listens, then return its exit status.
async fn run_exec(argv: &[String]) -> Result<()> {
    let program = &argv[0];
    let status = tokio::process::Command::new(program)
        .args(&argv[1..])
        .status()
        .await
        .with_context(|| format!("failed to run {program}"))?;
    tracing::info!(
        event = "exec.exit",
        program = %program,
        code = status.code(),
        "command finished"
    );
    match status.code() {
        Some(0) => Ok(()),
        Some(code) => bail!("{program} exited with {code}"),
        None => bail!("{program} ended without an exit code"),
    }
}

/// Serve one HTTP request.
async fn handle(request: Request<Incoming>, inner: Arc<Inner>) -> Response<Full<Bytes>> {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    tracing::debug!(event = "http.request", method = %method, path = %path, "request");
    match (method, path.as_str()) {
        (hyper::Method::GET, "/api/help") => json_response(&help::http_document()),
        (hyper::Method::GET, "/llms.txt") => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from(help::llms_txt())))
            .expect("static response"),
        (hyper::Method::GET, "/api/control") => upgrade(request, inner, true),
        (hyper::Method::GET, "/api/data") => upgrade(request, inner, false),
        _ => {
            tracing::info!(event = "http.not_found", path = %path, "404");
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"404 page not found")))
                .expect("static response")
        }
    }
}

fn json_response(value: &Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(value.to_string())))
        .expect("static response")
}

/// Answer a WebSocket upgrade with 101 and start the connection task.
fn upgrade(
    mut request: Request<Incoming>,
    inner: Arc<Inner>,
    control: bool,
) -> Response<Full<Bytes>> {
    let key = match request
        .headers()
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|value| value.to_str().ok())
    {
        Some(key) => key.to_string(),
        None => {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from_static(b"not a WebSocket request")))
                .expect("static response")
        }
    };
    let requested = request
        .headers()
        .get(SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    let wanted = if control {
        CONTROL_SUBPROTOCOL
    } else {
        DATA_SUBPROTOCOL
    };
    if !requested.iter().any(|token| token == wanted) {
        tracing::info!(
            event = "ws.subprotocol_missing",
            wanted,
            requested = ?requested,
            "upgrade refused"
        );
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from_static(b"unknown subprotocol")))
            .expect("static response");
    }
    let version = request
        .headers()
        .get(SEC_WEBSOCKET_VERSION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    if version != "13" {
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from_static(
                b"unsupported WebSocket version",
            )))
            .expect("static response");
    }

    let on_upgrade = hyper::upgrade::on(&mut request);
    let response = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(UPGRADE, "websocket")
        .header(CONNECTION, "upgrade")
        .header(SEC_WEBSOCKET_ACCEPT, derive_accept_key(key.as_bytes()))
        .header(SEC_WEBSOCKET_PROTOCOL, wanted)
        .body(Full::new(Bytes::new()))
        .expect("static response");

    let subprotocol = wanted.to_string();
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                let mut config = WebSocketConfig::default();
                config.max_message_size = Some(MAX_MESSAGE_BYTES as usize);
                config.max_frame_size = Some(MAX_MESSAGE_BYTES as usize);
                let ws = WebSocketStream::from_raw_socket(
                    TokioIo::new(upgraded),
                    Role::Server,
                    Some(config),
                )
                .await;
                tracing::info!(event = "ws.open", subprotocol = %subprotocol, "WebSocket open");
                if control {
                    control_connection(ws, inner).await;
                } else {
                    data_connection(ws, inner, subprotocol.clone()).await;
                }
                tracing::info!(event = "ws.close", subprotocol = %subprotocol, "WebSocket closed");
            }
            Err(error) => tracing::warn!(event = "ws.upgrade_failed", error = %error),
        }
    });
    response
}

/// One control connection.
struct Conn {
    client_id: String,
    attached: HashSet<String>,
    seq: u64,
}

async fn control_connection(
    ws: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    inner: Arc<Inner>,
) {
    let (mut sink, mut stream) = ws.split();
    let hello = match tokio::time::timeout(Duration::from_secs(5), stream.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str::<Value>(&text).ok(),
        other => {
            tracing::info!(event = "control.no_hello", frame = ?other.is_ok(), "closed");
            None
        }
    };
    let Some(hello) = hello else {
        let _ = close(&mut sink, 1002, "protocol error").await;
        return;
    };
    if hello.get("type").and_then(Value::as_str) != Some("hello") {
        tracing::info!(event = "control.first_frame", frame = %hello, "not a hello");
        let _ = close(&mut sink, 1002, "protocol error").await;
        return;
    }
    let api_revision = hello.get("api_revision").and_then(Value::as_u64);
    let client_info = hello.get("client").cloned().unwrap_or(Value::Null);
    tracing::info!(
        event = "control.hello",
        api_revision,
        client = %client_info,
        "hello"
    );

    let client_id = format!("client:{}", random_uuid_like());
    let reconnect_token = base64url(&random_bytes(16));
    let welcome = json!({
        "type": "welcome",
        "protocol": CONTROL_SUBPROTOCOL,
        "limits": { "max_message_bytes": MAX_MESSAGE_BYTES },
        "client": { "id": client_id, "reconnect_token": reconnect_token, "resumed": false },
        "api_revision": API_REVISION,
        "api_server_revision": API_REVISION,
        "api_min_revision": 0,
    });
    if send_json(&mut sink, &welcome).await.is_err() {
        return;
    }
    tracing::info!(event = "control.welcome", client_id = %client_id, "welcomed");

    let (tx, mut rx) = mpsc::channel::<Value>(64);
    inner.subscribers.lock().expect("subscribers").push(tx);
    let mut conn = Conn {
        client_id,
        attached: HashSet::new(),
        seq: 0,
    };

    loop {
        tokio::select! {
            message = stream.next() => {
                let message = match message {
                    Some(Ok(message)) => message,
                    Some(Err(error)) => {
                        tracing::info!(event = "control.error", error = %error, "connection failed");
                        break;
                    }
                    None => break,
                };
                let text = match message {
                    Message::Text(text) => text,
                    Message::Binary(_) => {
                        let _ = close(&mut sink, 1003, "protocol error").await;
                        break;
                    }
                    Message::Close(_) => break,
                    Message::Ping(payload) => {
                        let _ = sink.send(Message::Pong(payload)).await;
                        continue;
                    }
                    Message::Pong(_) | Message::Frame(_) => continue,
                };
                let frame: Value = match serde_json::from_str(&text) {
                    Ok(frame) => frame,
                    Err(error) => {
                        tracing::info!(event = "control.bad_json", error = %error, "close");
                        let _ = close(&mut sink, 1002, "protocol error").await;
                        break;
                    }
                };
                if frame.get("type").and_then(Value::as_str) != Some("request") {
                    tracing::info!(event = "control.skipped", frame = %frame, "not a request");
                    continue;
                }
                let id = frame.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
                let method = match frame.get("method").and_then(Value::as_str) {
                    Some(method) => method.to_string(),
                    None => {
                        let _ = close(&mut sink, 1002, "protocol error").await;
                        break;
                    }
                };
                let payload = frame.get("payload").cloned().unwrap_or(Value::Null);
                let payload_text = payload.to_string();
                tracing::info!(event = "control.request", id = %id, method = %method, payload = %payload_text, "request");
                let result = handle_request(&inner, &mut conn, &method, &payload).await;
                let response = match result {
                    Ok(payload) => {
                        tracing::info!(event = "control.response", id = %id, method = %method, ok = true, "response");
                        json!({ "type": "response", "id": id, "seq": conn.seq, "payload": payload })
                    }
                    Err(error) => {
                        tracing::info!(
                            event = "control.response",
                            id = %id,
                            method = %method,
                            ok = false,
                            error = error.code,
                            status = error.status(),
                            message = %error.message,
                            "response"
                        );
                        json!({
                            "type": "response",
                            "id": id,
                            "seq": conn.seq,
                            "error": {
                                "code": error.code,
                                "message": error.message,
                                "status": error.status(),
                            }
                        })
                    }
                };
                if send_json(&mut sink, &response).await.is_err() {
                    break;
                }
            }
            event = rx.recv() => {
                let Some(event) = event else { break };
                conn.seq += 1;
                let frame = json!({ "type": "event", "seq": conn.seq, "payload": event });
                if send_json(&mut sink, &frame).await.is_err() {
                    break;
                }
            }
        }
    }
    inner
        .subscribers
        .lock()
        .expect("subscribers")
        .retain(|sender| !sender.is_closed());
}

async fn send_json<S>(sink: &mut S, value: &Value) -> Result<(), ()>
where
    S: SinkExt<Message> + Unpin,
    <S as futures_util::Sink<Message>>::Error: std::fmt::Display,
{
    sink.send(Message::Text(value.to_string().into()))
        .await
        .map_err(|_| ())
}

async fn close<S>(sink: &mut S, code: u16, reason: &str)
where
    S: SinkExt<Message> + Unpin,
    <S as futures_util::Sink<Message>>::Error: std::fmt::Display,
{
    let _ = sink
        .send(Message::Close(Some(
            tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::from(
                    code,
                ),
                reason: reason.to_string().into(),
            },
        )))
        .await;
}

/// Dispatch one control request.
async fn handle_request(
    inner: &Arc<Inner>,
    conn: &mut Conn,
    method: &str,
    payload: &Value,
) -> RexResult<Value> {
    match method {
        "help.all" => Ok(help::document()),
        "server.version" => Ok(json!({
            "rex_version": env!("CARGO_PKG_VERSION"),
            "platform": "linux_amd64",
            "commit": option_env!("GIT_COMMIT").unwrap_or(""),
            "dirty": false,
            "api_revision": API_REVISION,
            "api_min_revision": 0,
        })),
        "hosts.list" => Ok(json!({ "hosts": [] })),
        "block_creator.list" => Ok(json!({ "creators": [terminal_creator(inner)] })),
        "client.keymap" => Ok(empty_keymap()),
        "session.list" => Ok(json!({
            "sessions": sessions_json(&inner.backend.sessions().await?)
        })),
        "session.bootstrap" => bootstrap(inner, conn, payload).await,
        "session.attach" => attach(inner, conn, payload).await,
        "session.view" => {
            let session_id = string_field(payload, "session_id")?;
            let model = inner.backend.model(session_id).await?;
            Ok(view_json(&model))
        }
        "session.list_blocks" => {
            let session_id = string_field(payload, "session_id")?;
            let model = inner.backend.model(session_id).await?;
            Ok(blocks_json(&model, &inner.host_id))
        }
        "block.method" => {
            let session_id = string_field(payload, "session_id")?.to_string();
            let block_id = string_field(payload, "block_id")?.to_string();
            let method = string_field(payload, "method")?.to_string();
            let args = payload.get("args").cloned().unwrap_or_else(|| json!({}));
            block_method(inner, conn, &session_id, &block_id, &method, &args).await
        }
        "session.own_block" => own_block(inner, conn, payload).await,
        "data.connect" => data_connect(inner, conn, payload).await,
        "target.resolve" => target_resolve(inner, payload).await,
        "session.describe_block" => describe_block(inner, payload).await,
        other if other.starts_with(&format!("{TERMINAL_CREATOR}.")) => {
            let short = other
                .strip_prefix(&format!("{TERMINAL_CREATOR}."))
                .unwrap_or(other)
                .to_string();
            let session_id = string_field(payload, "session_id")?.to_string();
            let block_id = string_field(payload, "block_id")?.to_string();
            let args = payload.get("args").cloned().unwrap_or_else(|| json!({}));
            block_method(inner, conn, &session_id, &block_id, &short, &args).await
        }
        other => Err(RexError::method_not_found(other)),
    }
}

async fn bootstrap(inner: &Arc<Inner>, conn: &mut Conn, payload: &Value) -> RexResult<Value> {
    let sessions = inner.backend.sessions().await?;
    let requested: Vec<String> = payload
        .get("attach_session_ids")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let preferred = payload
        .get("preferred_session_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    let mut to_attach = requested;
    let selected = preferred.or_else(|| sessions.first().map(|entry| entry.id.clone()));
    if let Some(selected) = &selected {
        if !to_attach.contains(selected) {
            to_attach.push(selected.clone());
        }
    }

    let mut attached = Vec::new();
    let mut selected_session = Value::Null;
    for entry in &sessions {
        if !to_attach.iter().any(|id| id == &entry.id) {
            continue;
        }
        let model = inner.backend.model(&entry.id).await?;
        conn.attached.insert(entry.id.clone());
        let view = view_json(&model);
        let item = json!({
            "session": { "session_id": entry.id, "label": entry.label },
            "view": view,
        });
        if selected.as_deref() == Some(entry.id.as_str()) {
            selected_session = item.clone();
        }
        attached.push(item);
    }

    tracing::info!(
        event = "control.bootstrap",
        sessions = sessions.len(),
        attached = attached.len(),
        "bootstrap"
    );
    Ok(json!({
        "client_id": conn.client_id,
        "server_status": server_status(inner, sessions.len()),
        "attach_all": { "sessions": sessions_json(&sessions) },
        "selected_session": selected_session,
        "attached_sessions": attached,
    }))
}

async fn attach(inner: &Arc<Inner>, conn: &mut Conn, payload: &Value) -> RexResult<Value> {
    let session_id = string_field(payload, "session_id")?.to_string();
    let model = inner.backend.model(&session_id).await?;
    conn.attached.insert(session_id);
    Ok(json!({
        "client_id": conn.client_id,
        "view": view_json(&model),
    }))
}

async fn block_method(
    inner: &Arc<Inner>,
    conn: &mut Conn,
    session_id: &str,
    block_id: &str,
    method: &str,
    args: &Value,
) -> RexResult<Value> {
    let _ = conn;
    tracing::info!(
        event = "block.method",
        session_id,
        block_id,
        method,
        args_bytes = args.to_string().len(),
        "block method"
    );
    match method {
        "write" => {
            let data = args.get("data").and_then(Value::as_str).unwrap_or("");
            if let Some(input) = inner.input(block_id) {
                input
                    .send(data.as_bytes().to_vec())
                    .await
                    .map_err(|_| RexError::new("conflict", "the block's data stream is gone"))?;
                return Ok(json!({ "bytes_written": data.len() }));
            }
            let written = inner
                .backend
                .write_without_stream(session_id, block_id, data.as_bytes())
                .await?;
            Ok(json!({ "bytes_written": written }))
        }
        "resize" => {
            let columns = args.get("columns").and_then(Value::as_u64).unwrap_or(0) as u16;
            let rows = args.get("rows").and_then(Value::as_u64).unwrap_or(0) as u16;
            inner.set_size(block_id, (columns.max(1), rows.max(1)));
            inner
                .backend
                .resize(session_id, block_id, columns, rows)
                .await?;
            tracing::info!(
                event = "block.resize",
                block_id,
                columns,
                rows,
                "size stored"
            );
            Ok(json!({}))
        }
        other => {
            let size = inner.size(block_id);
            let result = inner
                .backend
                .block_method(session_id, block_id, other, args, size)
                .await?;
            Ok(result)
        }
    }
}

async fn own_block(inner: &Arc<Inner>, conn: &mut Conn, payload: &Value) -> RexResult<Value> {
    let session_id = string_field(payload, "session_id")?.to_string();
    if !conn.attached.contains(&session_id) {
        return Err(RexError::new(
            "conflict",
            format!("not attached to {session_id}"),
        ));
    }
    let mode = payload
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("take")
        .to_string();
    let block_ids: Vec<String> = payload
        .get("block_ids")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut blocks = Vec::new();
    for block_id in &block_ids {
        let result = inner
            .backend
            .own_block(&session_id, block_id, &mode)
            .await?;
        if let Some(first) = result
            .get("blocks")
            .and_then(Value::as_array)
            .and_then(|blocks| blocks.first())
        {
            blocks.push(first.clone());
        }
    }
    tracing::info!(
        event = "block.own",
        session_id,
        mode,
        count = blocks.len(),
        "owned"
    );
    Ok(json!({ "blocks": blocks }))
}

/// `session.describe_block`: one block and the methods its creator provides.
async fn describe_block(inner: &Arc<Inner>, payload: &Value) -> RexResult<Value> {
    let session_id = string_field(payload, "session_id")?;
    let block_id = string_field(payload, "block_id")?;
    let model = inner.backend.model(session_id).await?;
    let window = model
        .windows
        .iter()
        .find(|window| window.block_id == block_id)
        .ok_or_else(|| RexError::new("not_found", format!("no block {block_id}")))?;
    Ok(json!({
        "block": {
            "block_id": window.block_id,
            "label": window.title,
            "creator_name": TERMINAL_CREATOR,
            "flavor": format!("{TERMINAL_CREATOR}.shell"),
            "host_id": inner.host_id,
            "placement": "placed",
            "window_id": window.id,
        },
        "api": {
            "methods": help::terminal_api_methods(),
            "events": {},
        },
    }))
}

/// `target.resolve`: look up sessions, windows and blocks by ID, label or the
/// end of an ID.
async fn target_resolve(inner: &Arc<Inner>, payload: &Value) -> RexResult<Value> {
    let kinds: Vec<String> = payload
        .get("kinds")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let queries: Vec<String> = payload
        .get("queries")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if kinds.is_empty() {
        return Err(RexError::new("bad_request", "target.resolve needs kinds"));
    }
    for kind in &kinds {
        if !matches!(kind.as_str(), "session" | "window" | "block") {
            return Err(RexError::new(
                "bad_request",
                format!("target.resolve does not know the kind {kind}"),
            ));
        }
    }

    let sessions = inner.backend.sessions().await?;
    let mut candidates: Vec<(String, Value)> = Vec::new();
    for entry in &sessions {
        if kinds.iter().any(|kind| kind == "session") {
            candidates.push((
                "session".to_string(),
                json!({
                    "kind": "session",
                    "session_id": entry.id,
                    "label": entry.label,
                    "where": "",
                }),
            ));
        }
        if !kinds.iter().any(|kind| kind == "window" || kind == "block") {
            continue;
        }
        let Ok(model) = inner.backend.model(&entry.id).await else {
            continue;
        };
        for (index, window) in model.windows.iter().enumerate() {
            if kinds.iter().any(|kind| kind == "window") {
                candidates.push((
                    "window".to_string(),
                    json!({
                        "kind": "window",
                        "session_id": model.id,
                        "window_id": window.id,
                        "label": window.label,
                        "ordinal": index + 1,
                        "where": format!("window {}", index + 1),
                    }),
                ));
            }
            if kinds.iter().any(|kind| kind == "block") {
                candidates.push((
                    "block".to_string(),
                    json!({
                        "kind": "block",
                        "session_id": model.id,
                        "window_id": window.id,
                        "block_id": window.block_id,
                        "label": window.title,
                        "where": format!("window {}", index + 1),
                    }),
                ));
            }
        }
    }

    let mut results = Vec::with_capacity(queries.len());
    for query in &queries {
        let matches: Vec<&Value> = candidates
            .iter()
            .filter(|(_, candidate)| names(candidate, query))
            .map(|(_, candidate)| candidate)
            .collect();
        let (status, target) = match matches.len() {
            0 => ("not_found", Value::Null),
            1 => ("resolved", matches[0].clone()),
            _ => ("ambiguous", Value::Null),
        };
        results.push(json!({ "query": query, "status": status, "target": target }));
    }
    tracing::info!(
        event = "target.resolve",
        queries = queries.len(),
        resolved = results
            .iter()
            .filter(|result| result["status"] == "resolved")
            .count(),
        "resolved"
    );
    Ok(json!({ "results": results }))
}

/// Whether one candidate answers a `target.resolve` query.
fn names(candidate: &Value, query: &str) -> bool {
    if query.is_empty() {
        return false;
    }
    ["session_id", "window_id", "block_id"]
        .iter()
        .filter_map(|field| candidate.get(*field).and_then(Value::as_str))
        .any(|id| id == query || id.ends_with(query))
        || candidate
            .get("label")
            .and_then(Value::as_str)
            .is_some_and(|label| label.eq_ignore_ascii_case(query))
}

async fn data_connect(inner: &Arc<Inner>, conn: &mut Conn, payload: &Value) -> RexResult<Value> {
    let session_id = string_field(payload, "session_id")?.to_string();
    let block_id = string_field(payload, "block_id")?.to_string();
    let data_ref_id = string_field(payload, "data_ref_id")?;
    if data_ref_id != "terminal" {
        return Err(RexError::new(
            "not_found",
            format!("the bridge has no data source {data_ref_id}"),
        ));
    }
    if !conn.attached.contains(&session_id) {
        return Err(RexError::new(
            "conflict",
            format!("not attached to {session_id}"),
        ));
    }
    inner.backend.model(&session_id).await?;
    let subprotocol = payload
        .get("subprotocol")
        .and_then(Value::as_str)
        .unwrap_or(DATA_SUBPROTOCOL)
        .to_string();
    if subprotocol != DATA_SUBPROTOCOL {
        return Err(RexError::new(
            "bad_request",
            format!("the bridge does not speak {subprotocol}"),
        ));
    }
    let mut ticket = [0u8; 16];
    random_into(&mut ticket).map_err(|error| RexError::new("internal", error.to_string()))?;
    inner.tickets.lock().expect("tickets").insert(
        ticket,
        Ticket {
            session_id,
            block_id,
            subprotocol,
            issued: Instant::now(),
        },
    );
    Ok(json!({
        "ticket": base64url(&ticket),
        "expires_in_ms": TICKET_TTL.as_millis() as u64,
    }))
}

/// One data connection.
async fn data_connection(
    ws: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    inner: Arc<Inner>,
    subprotocol: String,
) {
    let (mut sink, mut stream) = ws.split();
    let hello = match tokio::time::timeout(Duration::from_secs(5), stream.next()).await {
        Ok(Some(Ok(Message::Binary(bytes)))) => bytes.to_vec(),
        other => {
            tracing::info!(event = "data.bad_hello", frame = ?other.is_ok(), "closed");
            let _ = close(&mut sink, 1002, "data handshake rejected").await;
            return;
        }
    };
    if hello.len() < 17 || hello[0] != 0x01 {
        let _ = reject(&mut sink, 0x05).await;
        return;
    }
    let mut key = [0u8; 16];
    key.copy_from_slice(&hello[1..17]);
    let ticket = inner.tickets.lock().expect("tickets").remove(&key);
    let ticket = match ticket {
        Some(ticket) if ticket.issued.elapsed() < TICKET_TTL => ticket,
        _ => {
            tracing::info!(event = "data.reject", reason = "bad_ticket", "REJECT");
            let _ = reject(&mut sink, 0x01).await;
            return;
        }
    };
    if ticket.subprotocol != subprotocol {
        tracing::info!(
            event = "data.reject",
            reason = "subprotocol",
            ticket = %ticket.subprotocol,
            connection = %subprotocol,
            "REJECT"
        );
        let _ = reject(&mut sink, 0x07).await;
        return;
    }

    let size = inner.size(&ticket.block_id);
    let source = match inner
        .backend
        .open_data(&ticket.session_id, &ticket.block_id, size)
        .await
    {
        Ok(source) => source,
        Err(error) => {
            tracing::info!(
                event = "data.reject",
                reason = "provider",
                code = error.code,
                message = %error.message,
                "REJECT"
            );
            let _ = reject(&mut sink, 0x03).await;
            return;
        }
    };

    let mut token = [0u8; 16];
    if random_into(&mut token).is_err() {
        let _ = reject(&mut sink, 0x06).await;
        return;
    }
    let nonce = {
        let mut bytes = [0u8; 8];
        let _ = random_into(&mut bytes);
        u64::from_le_bytes(bytes).max(1)
    };
    let mut welcome = Vec::with_capacity(32);
    welcome.push(0x81);
    welcome.extend_from_slice(&token);
    welcome.extend_from_slice(&[0, 0, 0]);
    welcome.extend_from_slice(&(TICKET_TTL.as_millis() as u32).to_le_bytes());
    welcome.extend_from_slice(&nonce.to_le_bytes());
    if sink.send(Message::Binary(welcome.into())).await.is_err() {
        return;
    }

    // The snapshot first, cut at its FINISH record, then the resize the stream
    // starts with.
    if sink
        .send(Message::Binary(inner.snapshot.clone().into()))
        .await
        .is_err()
    {
        return;
    }
    let (cols, rows) = size;
    let resize = resize_apc(nonce, cols, rows);
    if sink.send(Message::Binary(resize.into())).await.is_err() {
        return;
    }
    tracing::info!(
        event = "data.welcome",
        session_id = %ticket.session_id,
        block_id = %ticket.block_id,
        nonce,
        columns = cols,
        rows = rows,
        snapshot_bytes = inner.snapshot.len(),
        "stream open"
    );

    match source {
        Source::Script { text } => {
            let _ = sink
                .send(Message::Binary(format!("{text}\r\n").into_bytes().into()))
                .await;
            // Keep the connection open the way a terminal would: read until the
            // client leaves.
            while let Some(message) = stream.next().await {
                match message {
                    Ok(Message::Close(_)) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
        Source::Pohunek {
            stream: mut pohunek,
            _control,
        } => {
            let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(64);
            inner.set_input(&ticket.block_id, Some(input_tx));
            let mut buffer = vec![0u8; 32 * 1024];
            loop {
                tokio::select! {
                    read = pohunek.read(&mut buffer) => {
                        match read {
                            Ok(0) => {
                                tracing::info!(event = "data.stream_end", block_id = %ticket.block_id, "daemon closed");
                                break;
                            }
                            Ok(count) => {
                                if sink.send(Message::Binary(buffer[..count].to_vec().into())).await.is_err() {
                                    break;
                                }
                            }
                            Err(error) => {
                                tracing::info!(event = "data.stream_error", block_id = %ticket.block_id, error = %error);
                                break;
                            }
                        }
                    }
                    input = input_rx.recv() => {
                        let Some(bytes) = input else { break };
                        let count = bytes.len();
                        if pohunek.write_all(&bytes).await.is_err() {
                            break;
                        }
                        tracing::info!(event = "data.input", block_id = %ticket.block_id, bytes = count, "typed");
                    }
                    message = stream.next() => {
                        match message {
                            Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                            Some(Ok(Message::Ping(payload))) => { let _ = sink.send(Message::Pong(payload)).await; }
                            Some(Ok(_)) => {}
                        }
                    }
                }
            }
            inner.set_input(&ticket.block_id, None);
        }
    }
}

async fn reject<S>(sink: &mut S, reason: u8)
where
    S: SinkExt<Message> + Unpin,
    <S as futures_util::Sink<Message>>::Error: std::fmt::Display,
{
    let _ = sink.send(Message::Binary(vec![0x82, reason].into())).await;
    let _ = sink
        .send(Message::Close(Some(
            tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::from(
                    1002u16,
                ),
                reason: "data handshake rejected".into(),
            },
        )))
        .await;
}

/// One in-band resize message of the terminal stream.
fn resize_apc(nonce: u64, cols: u16, rows: u16) -> Vec<u8> {
    let payload = json!({
        "type": "resize",
        "cols": cols,
        "rows": rows,
        "cell_width_px": 8,
        "cell_height_px": 16,
        "owner": Value::Null,
    });
    format!("\u{1b}_rex1;{nonce};{payload}\u{1b}\\").into_bytes()
}

/// The session list as `session.list` reports it.
fn sessions_json(sessions: &[crate::backend::Entry]) -> Vec<Value> {
    sessions
        .iter()
        .map(|entry| {
            json!({
                "session_id": entry.id,
                "label": entry.label,
            })
        })
        .collect()
}

/// One session's view.
fn view_json(model: &Model) -> Value {
    let windows = model
        .windows
        .iter()
        .map(|window| {
            json!({
                "window_id": window.id,
                "label": window.label,
                "focused_block_id": window.block_id,
                "layers": [{
                    "layer_id": window.layer_id,
                    "kind": "tiled",
                    "bounds": [0, 0, 1, 1],
                    "layout": { "rect": [0, 0, 1, 1], "block_id": window.block_id },
                    "blocks": [{
                        "block_id": window.block_id,
                        "label": window.title,
                        "creator_name": TERMINAL_CREATOR,
                        "flavor": format!("{TERMINAL_CREATOR}.shell"),
                    }],
                }],
            })
        })
        .collect::<Vec<_>>();
    json!({
        "revision": model.revision,
        "session_id": model.id,
        "label": model.label,
        "active_window_id": model.active_window,
        "windows": windows,
    })
}

/// One session's blocks, with where they are placed.
fn blocks_json(model: &Model, host_id: &str) -> Value {
    let blocks = model
        .windows
        .iter()
        .map(|window| {
            json!({
                "block_id": window.block_id,
                "label": window.title,
                "creator_name": TERMINAL_CREATOR,
                "flavor": format!("{TERMINAL_CREATOR}.shell"),
                "host_id": host_id,
                "placement": "placed",
                "window_id": window.id,
            })
        })
        .collect::<Vec<_>>();
    json!({ "blocks": blocks })
}

/// The creator list: one terminal creator.
fn terminal_creator(inner: &Inner) -> Value {
    let document = help::document();
    let terminal = document["block_types"][0].clone();
    let methods = terminal["methods"].clone();
    json!({
        "name": TERMINAL_CREATOR,
        "title": "Terminal",
        "description": "A terminal block that shows one Pohunek session.",
        "host_id": inner.host_id,
        "flavors": terminal["flavors"].clone(),
        "api": { "methods": methods, "events": {} },
    })
}

/// The keymap the bridge offers: none.
fn empty_keymap() -> Value {
    json!({
        "actions": [],
        "bindings": [],
        "config": { "generation": 1, "hash": "" },
        "diagnostics": [],
        "modes": {},
    })
}

/// The `server_status` object of `session.bootstrap`.
fn server_status(inner: &Inner, session_count: usize) -> Value {
    json!({
        "pid": std::process::id(),
        "instance_id": inner.instance_id,
        "host_id": inner.host_id,
        "started_at": inner.started_at,
        "exit_empty": false,
        "session_count": session_count,
        "api_revision": API_REVISION,
        "api_min_revision": 0,
        "config": { "generation": 1, "hash": "" },
        "listeners": [{
            "endpoint": format!("unix://{}", inner.listen.display()),
            "addresses": [inner.listen.display().to_string()],
            "transport": "unix",
            "admission": "peer_credentials",
            "primary": true,
        }],
        "tailscale": { "state": "disabled", "allow_tailnet_members": false },
    })
}

fn string_field<'a>(payload: &'a Value, field: &str) -> RexResult<&'a str> {
    payload.get(field).and_then(Value::as_str).ok_or_else(|| {
        RexError::new(
            "bad_request",
            format!("the request needs a string field {field}"),
        )
    })
}

/// Load the captured snapshot and cut it at its FINISH record.
fn load_snapshot(path: Option<&Path>) -> Result<Vec<u8>> {
    let Some(path) = path else {
        bail!("--snapshot-file is required: the bridge never builds a GHOSTSNP snapshot");
    };
    let bytes = std::fs::read(path)
        .with_context(|| format!("failed to read the snapshot {}", path.display()))?;
    let snapshot = Snapshot::parse(&bytes)
        .with_context(|| format!("{} is not a GHOSTSNP snapshot", path.display()))?;
    let through_finish = snapshot
        .through_finish(&bytes)
        .context("the snapshot has no FINISH record")?;
    Ok(through_finish.to_vec())
}

/// Follow Pohunek events and tell the Rex clients when the tree changed (G3).
async fn events_loop(inner: Arc<Inner>) {
    loop {
        match subscribe_events(&inner).await {
            Ok(()) => tracing::info!(event = "events.ended", "Pohunek subscription ended"),
            Err(error) => {
                tracing::info!(event = "events.error", error = %error, "subscription failed")
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn subscribe_events(inner: &Arc<Inner>) -> Result<()> {
    let socket = match &inner.backend {
        Backend::Pohunek(pohunek) => pohunek.socket().to_path_buf(),
        Backend::Fake(_) => return Ok(()),
    };
    let client = pohunek_client::Client::connect_local_with_options(
        socket,
        pohunek_client::ClientOptions::default()
            .with_origin_source(pohunek_client::OriginSource::Omitted),
    )
    .await
    .context("failed to connect the event subscription")?;
    let request = pohunek_client::protocol::Request::new(
        "pohunek-rex-host-events",
        pohunek_client::protocol::method::SUBSCRIBE,
        serde_json::Value::Null,
    )
    .context("failed to build the subscribe request")?;
    let mut subscription = client
        .subscribe(&request)
        .await
        .context("failed to subscribe")?;
    tracing::info!(event = "events.subscribed", "subscribed to Pohunek events");
    while let Some(line) = subscription.next_line().await? {
        let event: Value = match serde_json::from_str(&line) {
            Ok(event) => event,
            Err(_) => continue,
        };
        let name = event
            .get("event")
            .and_then(Value::as_str)
            .unwrap_or_default();
        tracing::info!(event = "events.pohunek", name = %name, "Pohunek event");
        if !matches!(
            name,
            "session_created" | "session_removed" | "session_updated" | "session_stopped"
        ) {
            continue;
        }
        let revision = inner.next_revision();
        let sessions = match inner.backend.sessions().await {
            Ok(sessions) => sessions,
            Err(error) => {
                tracing::info!(
                    event = "events.sessions_failed",
                    code = error.code,
                    "skipped"
                );
                continue;
            }
        };
        let payload = json!({
            "type": "session_view_changed",
            "payload": { "revision": revision },
        });
        let mut sent = 0;
        for entry in &sessions {
            let event = json!({
                "type": "session_event",
                "payload": {
                    "session_id": entry.id,
                    "event": payload,
                },
            });
            let subscribers = {
                let subscribers = inner.subscribers.lock().expect("subscribers");
                subscribers.clone()
            };
            for subscriber in subscribers.iter() {
                if subscriber.send(event.clone()).await.is_ok() {
                    sent += 1;
                }
            }
        }
        tracing::info!(
            event = "events.session_view_changed",
            revision,
            sessions = sessions.len(),
            deliveries = sent,
            "emitted"
        );
    }
    Ok(())
}

fn random_bytes(length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    if random_into(&mut bytes).is_err() {
        // getrandom only fails when the kernel has no entropy at all; the
        // bridge cannot continue with a predictable ticket.
        panic!("failed to read random bytes");
    }
    bytes
}

fn random_into(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).context("failed to read random bytes")?;
    Ok(())
}

fn base64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn random_hex(bytes: usize) -> String {
    random_bytes(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A UUID-shaped random string for client and instance IDs.
fn random_uuid_like() -> String {
    let bytes = random_bytes(16);
    let mut text = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// An RFC 3339 timestamp in UTC.
fn rfc3339(now: SystemTime) -> String {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default();
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    let (hour, minute, second) = (rest / 3600, (rest % 3600) / 60, rest % 60);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Days since the Unix epoch as a civil date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

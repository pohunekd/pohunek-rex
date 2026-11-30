//! The Rex host bridge: control channel, data channel, discovery and events.
//!
//! One Unix socket, four HTTP paths (`/api/control`, `/api/data`, `/api/help`,
//! `/llms.txt`). Every control request and response is written to the JSON
//! lines log with its method, id, size and error code; terminal payload bytes
//! never are.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::admission::{self, Gate, Refusal, ScopeId};
use crate::backend::pohunek::Pohunek;
use crate::backend::{fake, Backend, Model, RexError, RexResult, Source, TERMINAL_CREATOR};
use crate::ghostsnap::Snapshot;
use crate::help;

/// The control subprotocol of the Rex host protocol.
const CONTROL_SUBPROTOCOL: &str = "rex.control.v1";
/// The terminal subprotocol of the Rex host protocol.
const DATA_SUBPROTOCOL: &str = "rex.data.terminal.v1";
/// The API revision the bridge speaks. `doctor` reports it.
pub(crate) const API_REVISION: u64 = 24;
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
    /// The allowlisted remote addresses of the admission gate. Required: the
    /// CLI refuses to start `serve` without one.
    pub allow_remote_hosts: Vec<IpAddr>,
    /// The bound on the live-session-scope check of one connection.
    pub live_scope_timeout: Duration,
}

/// The state every connection shares.
pub struct Inner {
    backend: Backend,
    snapshot: Vec<u8>,
    /// Data tickets, valid until `issued + TICKET_TTL`.
    tickets: Mutex<HashMap<[u8; 16], Ticket>>,
    /// One input sender per data connection, keyed by the control client that
    /// minted its ticket. A connection clears only its own entry.
    inputs: Mutex<InputSlots>,
    connections: AtomicU64,
    subscribers: Mutex<Vec<mpsc::Sender<Value>>>,
    /// The revision of the tree, shared by `session.view` and the
    /// `session_view_changed` events and kept across a restart.
    revision: Mutex<u64>,
    revision_file: Option<PathBuf>,
    host_id: String,
    instance_id: String,
    started_at: String,
    listen: PathBuf,
    /// The admission gate. Every accepted connection, control and data
    /// alike, is decided here before its first byte, and the gate cannot be
    /// switched off.
    admission: Gate,
    /// The bound on the live-session-scope check of one connection.
    live_scope_timeout: Duration,
}

struct Ticket {
    session_id: String,
    block_id: String,
    subprotocol: String,
    issued: Instant,
    /// The control client that minted the ticket, so only that client's own
    /// data connection can receive its input.
    owner: String,
}

/// The input sender of one open data connection.
struct InputSlot {
    connection: u64,
    sender: mpsc::Sender<Vec<u8>>,
}

/// Which data connection of which control client may type into which block.
///
/// One entry per (control client, block): a client that watches two blocks has
/// one sender for each, and neither replaces the other.
#[derive(Default)]
struct InputSlots {
    slots: HashMap<(String, String), InputSlot>,
}

impl InputSlots {
    fn bind(
        &mut self,
        owner: &str,
        connection: u64,
        block_id: &str,
        sender: mpsc::Sender<Vec<u8>>,
    ) {
        self.slots.insert(
            (owner.to_string(), block_id.to_string()),
            InputSlot { connection, sender },
        );
    }

    /// Drop the entry of one data connection, and only while it is still that
    /// connection's entry: a client that opened a second connection to the same
    /// block keeps it.
    fn release(&mut self, owner: &str, block_id: &str, connection: u64) {
        let key = (owner.to_string(), block_id.to_string());
        if self
            .slots
            .get(&key)
            .is_some_and(|slot| slot.connection == connection)
        {
            self.slots.remove(&key);
        }
    }

    fn get(&self, owner: &str, block_id: &str) -> Option<mpsc::Sender<Vec<u8>>> {
        self.slots
            .get(&(owner.to_string(), block_id.to_string()))
            .map(|slot| slot.sender.clone())
    }
}

impl Inner {
    fn next_connection(&self) -> u64 {
        self.connections.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Register the input sender of one data connection.
    fn bind_input(
        &self,
        owner: &str,
        connection: u64,
        block_id: &str,
        sender: mpsc::Sender<Vec<u8>>,
    ) {
        self.inputs
            .lock()
            .expect("inputs")
            .bind(owner, connection, block_id, sender);
    }

    /// Drop the entry of one data connection, and only that entry: a later
    /// connection of the same client keeps its own sender.
    fn release_input(&self, owner: &str, block_id: &str, connection: u64) {
        self.inputs
            .lock()
            .expect("inputs")
            .release(owner, block_id, connection);
    }

    /// The sender one control client holds for a block.
    fn input(&self, owner: &str, block_id: &str) -> Option<mpsc::Sender<Vec<u8>>> {
        self.inputs.lock().expect("inputs").get(owner, block_id)
    }

    /// Mint a ticket, dropping the expired ones first so an unused
    /// `data.connect` does not grow the map forever.
    fn issue_ticket(&self, ticket: Ticket) -> Result<[u8; 16]> {
        let mut tickets = self.tickets.lock().expect("tickets");
        tickets.retain(|_, other| other.issued.elapsed() < TICKET_TTL);
        let mut key = [0u8; 16];
        for _ in 0..8 {
            random_into(&mut key)?;
            if let std::collections::hash_map::Entry::Vacant(slot) = tickets.entry(key) {
                slot.insert(ticket);
                return Ok(key);
            }
        }
        bail!("could not mint a unique data ticket")
    }

    /// Redeem a ticket: remove it and check its age and subprotocol.
    fn redeem_ticket(&self, key: &[u8; 16]) -> Option<Ticket> {
        let ticket = self.tickets.lock().expect("tickets").remove(key)?;
        if ticket.issued.elapsed() >= TICKET_TTL {
            return None;
        }
        Some(ticket)
    }

    /// The next revision, kept across a bridge restart in a state file.
    fn next_revision(&self) -> u64 {
        let mut revision = self.revision.lock().expect("revision");
        *revision += 1;
        let value = *revision;
        if let Some(path) = &self.revision_file {
            if let Err(error) = write_revision(path, value) {
                tracing::error!(
                    event = "bridge.revision_write_failed",
                    path = %path.display(),
                    error = %error,
                    "the revision cannot be kept across a restart"
                );
            }
        }
        value
    }
}

/// Run the bridge.
pub async fn run(options: Options) -> Result<()> {
    crate::log::init(&options.log_file)?;

    let snapshot = load_snapshot(options.snapshot_file.as_deref())?;
    let revision_file = options.log_file.with_file_name("revision");
    let revision = read_revision(&revision_file)?;

    let backend = if options.fake() {
        Backend::Fake(fake::Fake::new(fake::SCREEN))
    } else {
        let socket = Pohunek::socket_from(&options.pohunek_socket)
            .map_err(|error| anyhow::anyhow!(error.message))?;
        Backend::Pohunek(Pohunek::new(socket))
    };

    let admission = Gate::new(options.allow_remote_hosts.clone())
        .context("failed to build the admission gate")?;
    tracing::info!(
        event = "admission.ready",
        enforce = true,
        bridge_uid = admission.bridge_uid(),
        allow_remote_hosts = ?admission.allow_remote_hosts(),
        own_addresses = ?admission.host_addresses(),
        logind = admission.logind_available(),
        "admission gate ready"
    );

    let inner = Arc::new(Inner {
        backend,
        snapshot,
        tickets: Mutex::new(HashMap::new()),
        inputs: Mutex::new(InputSlots::default()),
        connections: AtomicU64::new(0),
        subscribers: Mutex::new(Vec::new()),
        revision: Mutex::new(revision),
        revision_file: Some(revision_file),
        host_id: random_hex(8),
        instance_id: random_uuid_like(),
        started_at: rfc3339(SystemTime::now()),
        listen: options.listen.clone(),
        admission,
        live_scope_timeout: options.live_scope_timeout,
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
///
/// The socket is bound and given its mode inside a private staging directory
/// and only then moved into place, so the path a client can reach never carries
/// the umask mode for even a moment. An existing socket is probed with a
/// connection first: a live bridge is never evicted.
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
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => bail!(
                "{} already has a listening bridge; stop it first",
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                bail!("{} cannot be probed: {error}", path.display());
            }
        }
        std::fs::remove_file(path)
            .with_context(|| format!("failed to remove the stale socket {}", path.display()))?;
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    prepare_socket_dir(path, &parent)?;
    let name = path
        .file_name()
        .context("the listen path has no file name")?
        .to_os_string();
    let staging = parent.join(format!(".{}.{}", name.to_string_lossy(), random_hex(8)));
    std::fs::create_dir(&staging)
        .with_context(|| format!("failed to create {}", staging.display()))?;
    std::fs::set_permissions(&staging, PermissionsExt::from_mode(0o700))
        .with_context(|| format!("failed to set the mode of {}", staging.display()))?;
    let staged = staging.join(&name);
    let result = (|| -> Result<UnixListener> {
        let listener = UnixListener::bind(&staged)
            .with_context(|| format!("failed to bind {}", staged.display()))?;
        std::fs::set_permissions(&staged, PermissionsExt::from_mode(0o600))
            .with_context(|| format!("failed to set the mode of {}", staged.display()))?;
        std::fs::rename(&staged, path).with_context(|| {
            format!("failed to move {} to {}", staged.display(), path.display())
        })?;
        Ok(listener)
    })();
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// Make sure the directory holding the socket exists.
///
/// The deployment places the socket in `$XDG_RUNTIME_DIR/pohunek-rex`, a tmpfs
/// that is gone after a reboot, so `serve` recreates it there and holds it to
/// 0700: the socket names one user's terminal. A socket outside that directory
/// only gets a missing parent created; `serve` never changes the mode of an
/// unrelated directory.
fn prepare_socket_dir(path: &Path, parent: &Path) -> Result<()> {
    match crate::config::runtime_socket_dir() {
        Some(runtime_dir) if path.starts_with(&runtime_dir) => {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
            std::fs::set_permissions(parent, PermissionsExt::from_mode(0o700))
                .with_context(|| format!("failed to set the mode of {}", parent.display()))?;
        }
        _ if !parent.exists() => {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        _ => {}
    }
    Ok(())
}

async fn accept_loop(inner: Arc<Inner>, listener: UnixListener) -> Result<()> {
    loop {
        let (stream, _) = listener.accept().await.context("accept failed")?;
        let inner = inner.clone();
        tokio::spawn(async move {
            // Admission runs before the first byte is read, on every accepted
            // connection, control and data alike, and on every path
            // (`/api/help` and `/llms.txt` included). A refused connection is
            // dropped with nothing read from it.
            let stream = match admit_connection(&inner, stream).await {
                Ok(stream) => stream,
                Err(()) => return,
            };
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

/// Run the admission gate on an accepted connection, before its first byte:
/// capture the peer, decide the captured facts, and only for an otherwise
/// admissible peer gather the live session scopes under the configured bound,
/// then decide once more. On refusal (or a capture failure) the reason and
/// the peer pid go into the log and the connection is dropped without reading
/// anything.
async fn admit_connection(inner: &Inner, stream: UnixStream) -> Result<UnixStream, ()> {
    let peer = match inner.admission.capture(stream.as_raw_fd()) {
        Ok(peer) => peer,
        Err(refusal) => {
            log_refusal(&refusal);
            return Err(());
        }
    };
    // The captured facts (uid, cgroup, logind, allowlist, loopback, own
    // addresses) are enough to refuse a local or foreign peer, so a refused
    // peer never triggers the daemon call the scope check needs.
    if let Err(refusal) = inner.admission.decide_before_live_check(&peer) {
        log_refusal(&refusal);
        return Err(());
    }
    let scopes =
        match tokio::time::timeout(inner.live_scope_timeout, live_session_scopes(inner)).await {
            Ok(Ok(scopes)) => scopes,
            Ok(Err(error)) => {
                log_refusal_raw(
                    Some(peer.pid),
                    "live_scopes_unavailable",
                    &error.to_string(),
                );
                return Err(());
            }
            Err(_) => {
                // The scope check has a bound and the bound is part of the
                // admission precondition: an unanswered check refuses.
                log_refusal(&Refusal::Reason {
                    pid: peer.pid,
                    reason: admission::RefuseReason::LiveScopesTimedOut,
                });
                return Err(());
            }
        };
    match inner.admission.decide(&peer, &scopes) {
        Ok(()) => {
            tracing::debug!(
                event = "admission.admit",
                peer_pid = peer.pid,
                peer_uid = peer.uid,
                "connection admitted"
            );
            Ok(stream)
        }
        Err(refusal) => {
            log_refusal(&refusal);
            Err(())
        }
    }
}

/// The session scopes that hold a live Pohunek session, from the pids the
/// backend reports. The backend call fails closed: when the daemon cannot be
/// reached, the scopes are unknown and the gate refuses the peer.
async fn live_session_scopes(inner: &Inner) -> anyhow::Result<Vec<ScopeId>> {
    let pids = inner
        .backend
        .live_session_pids()
        .await
        .map_err(|error| anyhow::anyhow!(error.message))?;
    Ok(admission::live_session_scopes(&pids)?)
}

/// One refusal log line, with the peer pid (when it is known) and the reason,
/// never a payload.
fn log_refusal_raw(peer_pid: Option<u32>, reason: &str, detail: &str) {
    tracing::info!(
        event = "admission.refuse",
        peer_pid,
        reason,
        detail,
        "bridge refused the peer"
    );
}

/// The refusal log line for a decided or captured refusal.
fn log_refusal(refusal: &Refusal) {
    match refusal {
        Refusal::Reason { pid, reason } => log_refusal_raw(Some(*pid), reason.as_str(), ""),
        Refusal::Capture { pid, code, detail } => {
            log_refusal_raw(pid.as_ref().copied(), code, detail);
        }
    }
}

/// Rex methods the bridge refuses with an explicit error. Derived from the
/// method catalogue of the lab server's `/api/help` at API revision 24
/// (captured with the `probe` client against a private `rex server run`; the
/// captured document is not committed): every catalogue method the bridge
/// does not serve, so a real Rex method beyond the small served surface
/// answers `refused` instead of a confusing `method_not_found`. The whole
/// `com.superlogical.fs.` prefix is refused with them: the fs block (`rex
/// cp`) must not be driven through this bridge at all. Port forwards have no
/// method in this revision, and a method that is in neither set stays
/// `method_not_found`. The served terminal block methods (`title`, `pwd`,
/// `program_status`, `process`, `set_theme`, `resize`, `size`, `format`,
/// `write`) are not in the list: the `TERMINAL_CREATOR.` arm in
/// `handle_request` serves them, so a client following `help.all` or
/// `/api/help` can actually call them.
fn is_refused_method(method: &str) -> bool {
    const REFUSED: &[&str] = &[
        "block.close",
        "block.event",
        "client.action",
        "client.inspect",
        "client.key",
        "client.list",
        "client.perform",
        "client.reply",
        "client.set_label",
        "client.set_script",
        "client.undo_close",
        "com.superlogical.fs.download_begin",
        "com.superlogical.fs.upload_begin",
        "com.superlogical.onboarding.set_step",
        "com.superlogical.onboarding.state",
        "com.superlogical.terminal.blob_read",
        "com.superlogical.terminal.clear",
        "com.superlogical.terminal.clipboard_read",
        "com.superlogical.terminal.download_begin",
        "com.superlogical.terminal.input_mode",
        "com.superlogical.terminal.list_dir",
        "com.superlogical.terminal.modes",
        "com.superlogical.terminal.ports",
        "com.superlogical.terminal.program_resume_records",
        "com.superlogical.terminal.reset",
        "com.superlogical.terminal.upload_begin",
        "com.superlogical.tunnel.info",
        "focus_history.reverse",
        "hosts.put",
        "hosts.remove",
        "server.apple.grant_file_access",
        "server.apple.privacy_status",
        "server.config_reload",
        "server.status",
        "server.stop",
        "server.tailscale.disable",
        "server.tailscale.enable",
        "server.tailscale.login",
        "server.tailscale.logout",
        "server.tailscale.rename",
        "server.whoami",
        "session.attach_all",
        "session.close_layer",
        "session.close_window",
        "session.create",
        "session.destroy",
        "session.detach",
        "session.detach_block",
        "session.disown_block",
        "session.float_block",
        "session.focus_block",
        "session.focus_direction",
        "session.focus_next_pane",
        "session.focus_next_window",
        "session.focus_previous_pane",
        "session.focus_previous_window",
        "session.focus_window",
        "session.help",
        "session.list_clients",
        "session.lower_layer",
        "session.move",
        "session.move_block",
        "session.move_window",
        "session.new_block",
        "session.new_layer",
        "session.new_split",
        "session.new_window",
        "session.raise_layer",
        "session.resize_layer",
        "session.resize_pane",
        "session.set_block_label",
        "session.set_label",
        "session.set_layer_state",
        "session.set_window_label",
        "session.swap_blocks",
        "session.transfer_window",
        "session.zoom_block",
        "target.complete",
    ];
    REFUSED.contains(&method) || method.starts_with("com.superlogical.fs.")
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
        let kind = hello
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        tracing::info!(event = "control.first_frame", kind = %kind, "not a hello");
        let _ = close(&mut sink, 1002, "protocol error").await;
        return;
    }
    let api_revision = hello.get("api_revision").and_then(Value::as_u64);
    let client_fields = hello
        .get("client")
        .and_then(Value::as_object)
        .map(|client| client.len())
        .unwrap_or(0);
    tracing::info!(
        event = "control.hello",
        api_revision,
        client_fields,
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
                    let kind = frame
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    tracing::info!(event = "control.skipped", kind = %kind, "not a request");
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
                // The payload can carry typed keyboard input, so only its size
                // is logged, never its bytes.
                tracing::info!(
                    event = "control.request",
                    id = %id,
                    method = %method,
                    payload_bytes = payload.to_string().len(),
                    "request"
                );
                let result = handle_request(&inner, &mut conn, &method, &payload).await;
                conn.seq += 1;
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
    if is_refused_method(method) {
        return Err(RexError::new(
            "refused",
            format!("{method} is refused by the bridge admission policy"),
        ));
    }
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
            let revision = inner.next_revision();
            Ok(view_json(&model, revision))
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
        let revision = inner.next_revision();
        let view = view_json(&model, revision);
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
    let revision = inner.next_revision();
    Ok(json!({
        "client_id": conn.client_id,
        "view": view_json(&model, revision),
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
    tracing::info!(
        event = "block.method",
        id = %conn.client_id,
        session_id,
        block_id,
        method,
        args_bytes = args.to_string().len(),
        "block method"
    );
    require_attach(conn, session_id)?;
    inner.backend.ensure_block(session_id, block_id).await?;
    match method {
        "write" => {
            let data = args.get("data").and_then(Value::as_str).unwrap_or("");
            if let Some(input) = inner.input(&conn.client_id, block_id) {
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
            let (columns, rows) = dimensions(args)?;
            inner
                .backend
                .resize(session_id, block_id, columns, rows)
                .await?;
            tracing::info!(event = "block.resize", block_id, columns, rows, "resized");
            Ok(json!({}))
        }
        other => {
            inner
                .backend
                .block_method(session_id, block_id, other, args)
                .await
        }
    }
}

/// A block method needs the connection to have attached the block's session.
fn require_attach(conn: &Conn, session_id: &str) -> RexResult<()> {
    if conn.attached.contains(session_id) {
        return Ok(());
    }
    Err(RexError::new(
        "conflict",
        format!("this client is not attached to {session_id}"),
    ))
}

/// The `columns` and `rows` of a `resize` call, refused when out of range.
fn dimensions(args: &Value) -> RexResult<(u16, u16)> {
    let columns = args.get("columns").and_then(Value::as_u64).unwrap_or(0);
    let rows = args.get("rows").and_then(Value::as_u64).unwrap_or(0);
    let columns = u16::try_from(columns)
        .map_err(|_| RexError::new("bad_request", "columns does not fit a terminal"))?;
    let rows = u16::try_from(rows)
        .map_err(|_| RexError::new("bad_request", "rows does not fit a terminal"))?;
    if columns == 0 || rows == 0 {
        return Err(RexError::new(
            "bad_request",
            format!("the terminal needs nonzero columns and rows, got {columns}x{rows}"),
        ));
    }
    Ok((columns, rows))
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
            format!("this client is not attached to {session_id}"),
        ));
    }
    inner.backend.ensure_block(&session_id, &block_id).await?;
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
    let key = inner.issue_ticket(Ticket {
        session_id,
        block_id,
        subprotocol,
        issued: Instant::now(),
        owner: conn.client_id.clone(),
    });
    let key = key.map_err(|error| RexError::new("internal", error.to_string()))?;
    Ok(json!({
        "ticket": base64url(&key),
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
    let ticket = match inner.redeem_ticket(&key) {
        Some(ticket) => ticket,
        None => {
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

    // Every attach uses the size the daemon reports for the session, so opening
    // a stream to read a block never resizes the live PTY. A Rex client's own
    // resize goes through `session.resize`, which changes that same size.
    let (source, announced) = match inner
        .backend
        .open_data(&ticket.session_id, &ticket.block_id)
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
    let (cols, rows) = announced.unwrap_or(DEFAULT_SIZE);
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
            let connection = inner.next_connection();
            inner.bind_input(&ticket.owner, connection, &ticket.block_id, input_tx);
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
            inner.release_input(&ticket.owner, &ticket.block_id, connection);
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
fn view_json(model: &Model, revision: u64) -> Value {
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
        "revision": revision,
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
        // No `admission` key: the lab server's `server_status` (revision 24)
        // carries none, so a Rex client never sees this shape and cannot
        // start a client-side admission flow. The gate is always on.
        "listeners": [{
            "endpoint": format!("unix://{}", inner.listen.display()),
            "addresses": [inner.listen.display().to_string()],
            "transport": "unix",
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

/// The revision of the tree keeps across a restart: a read that finds a file
/// it cannot parse is a failure, not a reason to start at zero.
fn read_revision(path: &Path) -> Result<u64> {
    match std::fs::read_to_string(path) {
        Ok(text) => text.trim().parse::<u64>().with_context(|| {
            format!(
                "{} holds {:?}, which is not a revision",
                path.display(),
                text.trim()
            )
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
    }
}

/// Write the revision through a temporary file in the same directory, so a
/// crash leaves either the old value or the new one.
fn write_revision(path: &Path, value: u64) -> Result<()> {
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, value.to_string())
        .with_context(|| format!("failed to write {}", temporary.display()))?;
    std::fs::set_permissions(&temporary, PermissionsExt::from_mode(0o600))
        .with_context(|| format!("failed to set the mode of {}", temporary.display()))?;
    std::fs::rename(&temporary, path).with_context(|| {
        format!(
            "failed to move {} to {}",
            temporary.display(),
            path.display()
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
        let mut slow = 0;
        let subscribers = {
            let subscribers = inner.subscribers.lock().expect("subscribers");
            subscribers.clone()
        };
        for entry in &sessions {
            let event = json!({
                "type": "session_event",
                "payload": {
                    "session_id": entry.id,
                    "event": payload,
                },
            });
            for subscriber in &subscribers {
                // One client that stops reading must not stall the tree events
                // of every other client.
                match subscriber.try_send(event.clone()) {
                    Ok(()) => sent += 1,
                    Err(mpsc::error::TrySendError::Full(_)) => slow += 1,
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
        }
        if slow > 0 {
            tracing::info!(event = "events.slow_subscriber", dropped = slow, "dropped");
            inner
                .subscribers
                .lock()
                .expect("subscribers")
                .retain(|sender| !sender.is_closed());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pohunek-rex-host-revision-{}-{}",
            std::process::id(),
            random_hex(4)
        ));
        std::fs::create_dir(&path).expect("scratch directory");
        path
    }

    #[test]
    fn the_revision_survives_a_restart_and_refuses_a_damaged_file() {
        let directory = scratch();
        let file = directory.join("revision");
        assert_eq!(
            read_revision(&file).expect("a missing file starts at zero"),
            0
        );
        write_revision(&file, 7).expect("write");
        assert_eq!(read_revision(&file).expect("read back"), 7);
        assert!(
            !directory.join("revision.tmp").exists(),
            "the temporary file is renamed away"
        );
        std::fs::write(&file, "not a number").expect("damage the file");
        assert!(
            read_revision(&file).is_err(),
            "a damaged file is an error, not a silent zero"
        );
        std::fs::remove_dir_all(&directory).expect("cleanup");
    }

    #[test]
    fn the_refused_method_list_is_explicit_and_leaves_the_reads_alone() {
        // The refused set, derived from the lab catalogue at revision 24: a
        // representative sample of what an admitted ssh client must not drive.
        for method in [
            "session.create",
            "session.destroy",
            "session.new_block",
            "session.new_split",
            "session.new_window",
            "session.new_layer",
            "session.close_window",
            "session.close_layer",
            "session.move",
            "session.move_block",
            "session.swap_blocks",
            "session.detach",
            "session.detach_block",
            "session.float_block",
            "session.zoom_block",
            "session.focus_block",
            "session.focus_window",
            "session.resize_layer",
            "session.resize_pane",
            "session.set_label",
            "session.set_window_label",
            "client.action",
            "client.perform",
            "client.reply",
            "client.key",
            "server.config_reload",
            "server.stop",
            "hosts.put",
            "com.superlogical.fs.stat",
            "com.superlogical.fs.mkdir",
            // The unserved terminal block methods stay refused: the bridge
            // has no handler for them, so an explicit error is better than
            // `method_not_found`.
            "com.superlogical.terminal.clear",
            "com.superlogical.terminal.modes",
            "com.superlogical.terminal.reset",
            "com.superlogical.terminal.blob_read",
        ] {
            assert!(is_refused_method(method), "{method} must be refused");
        }
        for method in [
            "help.all",
            "server.version",
            "hosts.list",
            "client.keymap",
            "session.list",
            "session.bootstrap",
            "session.attach",
            "session.view",
            "session.list_blocks",
            "session.own_block",
            "session.describe_block",
            "block.method",
            "block_creator.list",
            "data.connect",
            "target.resolve",
            // The served terminal block methods (`handle_request`'s
            // `TERMINAL_CREATOR.` arm): a client following `help.all` must be
            // able to call them.
            "com.superlogical.terminal.title",
            "com.superlogical.terminal.pwd",
            "com.superlogical.terminal.program_status",
            "com.superlogical.terminal.process",
            "com.superlogical.terminal.set_theme",
            "com.superlogical.terminal.resize",
            "com.superlogical.terminal.size",
            "com.superlogical.terminal.format",
            "com.superlogical.terminal.write",
        ] {
            assert!(
                !is_refused_method(method),
                "{method} is served, not refused"
            );
        }
        for method in [
            // Absent from the catalogue at revision 24: the design's
            // shorthand for a new Rex tab (`window.create`) does not exist.
            "window.create",
            "session.close",
            "session.kill",
            "session.this_method_does_not_exist",
        ] {
            assert!(
                !is_refused_method(method),
                "{method} does not exist in the catalogue, so it stays method_not_found"
            );
        }
    }

    /// A client with two data connections on one block keeps the newer one when
    /// the older one closes, and loses the newer one when it closes itself.
    #[test]
    fn closing_one_data_connection_leaves_the_other_input_slot_alone() {
        let (older, _older_rx) = mpsc::channel::<Vec<u8>>(4);
        let (newer, _newer_rx) = mpsc::channel::<Vec<u8>>(4);
        let mut slots = InputSlots::default();
        slots.bind("client:a", 1, "block:b", older.clone());
        slots.bind("client:a", 2, "block:b", newer.clone());

        slots.release("client:a", "block:b", 1);
        assert!(
            slots.get("client:a", "block:b").is_some(),
            "the older connection must not clear the newer slot"
        );

        slots.release("client:a", "block:b", 2);
        assert!(
            slots.get("client:a", "block:b").is_none(),
            "the newest connection clears its own slot"
        );
        assert!(
            slots.get("client:a", "block:other").is_none(),
            "a slot answers only its own block"
        );
    }

    /// One client may watch two blocks at once: each block keeps its own sender,
    /// so typing into one of them never goes through `session.input`.
    #[test]
    fn one_client_keeps_a_sender_for_every_block_it_watches() {
        let (first, mut first_rx) = mpsc::channel::<Vec<u8>>(4);
        let (second, mut second_rx) = mpsc::channel::<Vec<u8>>(4);
        let mut slots = InputSlots::default();
        slots.bind("client:a", 1, "block:one", first);
        slots.bind("client:a", 2, "block:two", second);

        slots
            .get("client:a", "block:one")
            .expect("the first block keeps its sender")
            .try_send(b"one".to_vec())
            .expect("send to the first block");
        slots
            .get("client:a", "block:two")
            .expect("the second block has its own sender")
            .try_send(b"two".to_vec())
            .expect("send to the second block");
        assert_eq!(first_rx.try_recv().expect("first block got one"), b"one");
        assert_eq!(second_rx.try_recv().expect("second block got two"), b"two");

        slots.release("client:a", "block:one", 1);
        assert!(
            slots.get("client:a", "block:two").is_some(),
            "releasing one block keeps the other"
        );
    }
}

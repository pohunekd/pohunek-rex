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
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::admission::{self, Gate, Refusal, ScopeId};
use crate::backend::pohunek::Pohunek;
use crate::backend::{fake, Backend, Model, RexError, RexResult, Source, Window, TERMINAL_CREATOR};
use crate::catalogue;
use crate::ghostsnap::Snapshot;
use crate::help;
use crate::keys;
#[cfg(test)]
use crate::modes::MouseTracking;
use crate::modes::TerminalModes;
use crate::stream::SequenceState;

/// The control subprotocol of the Rex host protocol.
const CONTROL_SUBPROTOCOL: &str = "rex.control.v1";
/// The terminal subprotocol of the Rex host protocol.
const DATA_SUBPROTOCOL: &str = "rex.data.terminal.v1";
/// The API revision the bridge speaks. `doctor` reports it.
pub(crate) const API_REVISION: u64 = 24;
/// The platform string `server.version` reports: the operating system and CPU
/// the bridge was built for, in the `linux_amd64`/`darwin_arm64` form Rex uses.
/// A target this bridge does not serve fails to build instead of claiming to
/// be linux_amd64.
#[cfg(target_arch = "x86_64")]
const PLATFORM: &str = "linux_amd64";
#[cfg(target_arch = "aarch64")]
const PLATFORM: &str = "linux_arm64";
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("pohunek-rex-host supports x86_64 and aarch64 Linux");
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
    pub snapshot_file: PathBuf,
    pub exec: Vec<String>,
    /// The allowlisted remote addresses of the admission gate. Required: the
    /// CLI refuses to start `serve` without one.
    pub allow_remote_hosts: Vec<IpAddr>,
    /// The bound on the live-session-scope check of one connection.
    pub live_scope_timeout: Duration,
    /// How much the bridge log records, as `log_level` in the config.
    pub log_level: String,
}

/// The state every connection shares.
pub struct Inner {
    backend: Backend,
    snapshot: Vec<u8>,
    /// Data tickets, valid until `issued + TICKET_TTL`.
    tickets: Mutex<HashMap<[u8; 16], Ticket>>,
    /// One input sender per data connection, keyed by the control client that
    /// minted its ticket. A connection clears only its own entry, and the entry
    /// carries the terminal modes of the same stream, so the bytes one client
    /// types are encoded for the stream they travel on.
    inputs: Mutex<InputSlots>,
    /// One resize announcer per open data connection, keyed by the connection
    /// number and filtered by block, so a resize reaches every stream that
    /// shows the block.
    resizes: Mutex<ResizeSlots>,
    /// The size each block was last resized to by this bridge, with a stamp, so
    /// a stream that opened while a resize was in flight can see that its
    /// opening message is already out of date.
    sizes: Mutex<HashMap<String, (u16, u16, u64)>>,
    /// The next stamp for `sizes`.
    size_stamp: AtomicU64,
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

/// The input sender of one open data connection, and the terminal modes that
/// same stream has followed.
///
/// The two travel together because they belong together: a key is encoded for
/// the program the bytes reach, so the modes and the sender have to be the ones
/// of one stream and not of two.
struct InputSlot {
    connection: u64,
    sender: mpsc::Sender<Vec<u8>>,
    modes: Arc<Mutex<TerminalModes>>,
}

/// Where one client's input events go: the sender of its own data stream and
/// the modes that stream has followed.
struct InputTarget {
    sender: mpsc::Sender<Vec<u8>>,
    modes: TerminalModes,
}

impl InputTarget {
    /// Write the bytes one input event produced into this stream.
    async fn write(&self, block_id: &str, bytes: &[u8]) -> RexResult<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.sender
            .send(bytes.to_vec())
            .await
            .map_err(|_| RexError::new("conflict", "the block's data stream is gone"))?;
        tracing::debug!(
            event = "block.input",
            block_id,
            bytes = bytes.len(),
            "input written to the data stream"
        );
        Ok(bytes.len())
    }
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
        modes: Arc<Mutex<TerminalModes>>,
    ) {
        self.slots.insert(
            (owner.to_string(), block_id.to_string()),
            InputSlot {
                connection,
                sender,
                modes,
            },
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

    /// The sender and the modes of one client's stream for a block, read from
    /// one entry so they cannot come from two different streams.
    fn target(&self, owner: &str, block_id: &str) -> Option<InputTarget> {
        let slot = self.slots.get(&(owner.to_string(), block_id.to_string()))?;
        let modes = *slot.modes.lock().expect("modes");
        Some(InputTarget {
            sender: slot.sender.clone(),
            modes,
        })
    }
}

/// One open data connection that a resize can be announced on.
struct ResizeSlot {
    block_id: String,
    /// The channel nonce of that stream, so the message is recognisable as the
    /// bridge's and not as something a program printed.
    nonce: u64,
    /// The size that stream still has to draw, if it is behind.
    ///
    /// A `watch` channel and not a queue: a stream that has not written the
    /// previous message yet gets the newest size in its place, so a fast drag
    /// never leaves it drawing a size that is two steps old, and a slow stream
    /// never drops the newest size the way a full queue does.
    sender: watch::Sender<Option<Vec<u8>>>,
}

/// Where a new terminal size goes: every open data connection that shows the
/// block, each with its own stream nonce.
///
/// One Pohunek session can be shown by more than one Rex client, and the PTY is
/// shared, so all of them follow the size that was just applied instead of only
/// the client that asked.
#[derive(Default)]
struct ResizeSlots {
    slots: HashMap<u64, ResizeSlot>,
}

impl ResizeSlots {
    fn bind(
        &mut self,
        connection: u64,
        block_id: &str,
        nonce: u64,
        sender: watch::Sender<Option<Vec<u8>>>,
    ) {
        self.slots.insert(
            connection,
            ResizeSlot {
                block_id: block_id.to_string(),
                nonce,
                sender,
            },
        );
    }

    fn release(&mut self, connection: u64) {
        self.slots.remove(&connection);
    }
}

impl Inner {
    fn next_connection(&self) -> u64 {
        self.connections.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Register the input sender of one data connection, with the modes that
    /// stream follows.
    fn bind_input(
        &self,
        owner: &str,
        connection: u64,
        block_id: &str,
        sender: mpsc::Sender<Vec<u8>>,
        modes: Arc<Mutex<TerminalModes>>,
    ) {
        self.inputs
            .lock()
            .expect("inputs")
            .bind(owner, connection, block_id, sender, modes);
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

    /// The stream one control client's input events go to, with the modes that
    /// stream has followed. One lookup, so the modes and the sender belong to
    /// the same stream.
    fn input_target(&self, owner: &str, block_id: &str) -> Option<InputTarget> {
        self.inputs.lock().expect("inputs").target(owner, block_id)
    }

    /// Register where a data connection of one block takes a resize.
    fn bind_resize(
        &self,
        connection: u64,
        block_id: &str,
        nonce: u64,
        sender: watch::Sender<Option<Vec<u8>>>,
    ) {
        self.resizes
            .lock()
            .expect("resizes")
            .bind(connection, block_id, nonce, sender);
    }

    /// Drop the announcer of one data connection.
    ///
    /// The remembered size of the block stays: a stream that is opening at this
    /// moment already holds its stamp but has no slot yet, so it is not counted
    /// as a watcher and must still find the size that landed in that window.
    /// The map grows with the blocks the bridge touched, not with the streams.
    fn release_resize(&self, connection: u64) {
        self.resizes.lock().expect("resizes").release(connection);
    }

    /// Announce a terminal size on every data stream that shows the block.
    ///
    /// The Rex terminal stream carries one `resize` message right after the
    /// snapshot and another each time the size changes. Without the second
    /// kind a client keeps drawing the grid it opened with, which is what made
    /// Rex.app show a narrow terminal that never followed its window.
    ///
    /// The size is also remembered for the block, with a stamp, so a stream
    /// that was opening its data connection at that moment can tell that it
    /// announced a size that is already out of date and ask for the newer one.
    fn announce_resize(&self, block_id: &str, columns: u16, rows: u16) -> usize {
        let mut sent = 0;
        self.remember_size(block_id, columns, rows);
        {
            let slots = self.resizes.lock().expect("resizes");
            for slot in slots
                .slots
                .values()
                .filter(|slot| slot.block_id == block_id)
            {
                // Never fails: the newest size replaces one the stream has not
                // written yet, and a stream that is gone only loses a message
                // it could not receive anyway.
                slot.sender
                    .send_replace(Some(resize_apc(slot.nonce, columns, rows)));
                sent += 1;
            }
        }
        sent
    }

    /// The stamp to compare a size read from the backend against.
    fn size_stamp(&self) -> u64 {
        self.size_stamp.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn remember_size(&self, block_id: &str, columns: u16, rows: u16) {
        let stamp = self.size_stamp();
        self.sizes
            .lock()
            .expect("sizes")
            .insert(block_id.to_string(), (columns, rows, stamp));
    }

    /// The size a block was resized to after `stamp`, if there was one.
    fn size_since(&self, block_id: &str, stamp: u64) -> Option<(u16, u16)> {
        self.sizes
            .lock()
            .expect("sizes")
            .get(block_id)
            .filter(|(_, _, at)| *at > stamp)
            .map(|(columns, rows, _)| (*columns, *rows))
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
    crate::log::init(&options.log_file, &options.log_level)?;

    let snapshot = load_snapshot(&options.snapshot_file)?;
    let revision_file = options.log_file.with_file_name("revision");
    let revision = read_revision(&revision_file)?;

    let backend = if options.fake() {
        Backend::fake(fake::Fake::new(fake::SCREEN))
    } else {
        let socket = Pohunek::socket_from(&options.pohunek_socket)
            .map_err(|error| anyhow::anyhow!(error.message))?;
        Backend::pohunek(Pohunek::new(socket))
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
        resizes: Mutex::new(ResizeSlots::default()),
        sizes: Mutex::new(HashMap::new()),
        size_stamp: AtomicU64::new(0),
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

    // The first read of the session list happens before the socket opens, so
    // the requests that arrive first find a snapshot and never wait for one.
    //
    // A read that does not fit the catalogue ends the start: a bridge that
    // served it would have to read the whole list on the request lane for every
    // request and refuse every block it never stored, which is worse than a
    // process that says why it will not run.
    match inner.backend.refresh().await {
        Ok(_) => {}
        Err(error) if error.code == catalogue::LIMITS_EXCEEDED => {
            return Err(anyhow::anyhow!(
                "the session list cannot be kept: {}",
                error.message
            ));
        }
        Err(error) => {
            tracing::info!(
                event = "catalogue.cold_read_failed",
                code = error.code,
                message = %error.message,
                "the first read failed; the first request reads the list itself"
            );
        }
    }

    let listener = bind(&options.listen)?;
    tracing::info!(
        event = "bridge.listen",
        listen = %options.listen.display(),
        api_revision = API_REVISION,
        snapshot_bytes = inner.snapshot.len(),
        "bridge listening"
    );

    let refreshing = inner.clone();
    tokio::spawn(async move { refresh_loop(refreshing).await });

    if inner.backend.is_pohunek() {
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
            let (stream, peer) = match admit_connection(&inner, stream).await {
                Ok(admitted) => admitted,
                Err(()) => return,
            };
            let io = TokioIo::new(stream);
            let service = service_fn(move |request| {
                let inner = inner.clone();
                let peer = peer.clone();
                async move { Ok::<_, hyper::Error>(handle(request, inner, Some(peer)).await) }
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
async fn admit_connection(
    inner: &Inner,
    stream: UnixStream,
) -> Result<(UnixStream, admission::PeerCtx), ()> {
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
            Ok((stream, peer))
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
        "client.action",
        "client.inspect",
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
        "server.stop",
        "server.tailscale.disable",
        "server.tailscale.enable",
        "server.tailscale.login",
        "server.tailscale.logout",
        "server.tailscale.rename",
        "session.attach_all",
        "session.close_layer",
        "session.close_window",
        "session.create",
        "session.destroy",
        "session.detach",
        "session.detach_block",
        "session.disown_block",
        "session.float_block",
        "session.focus_direction",
        "session.focus_next_pane",
        "session.focus_next_window",
        "session.focus_previous_pane",
        "session.focus_previous_window",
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

/// The error a refused method answers with.
///
/// The Rex client shows this text, so the refusals a person can reach with a
/// menu item or a keystroke say what the bridge cannot do and what to do
/// instead, in terms of Pohunek as well as Rex. Nothing here is a payload: the
/// method name is all that is used.
fn refusal(method: &str) -> RexError {
    let message = match method {
        // A Rex split, tab, window or session creates blocks on the host. Each
        // Pohunek session is exactly one block here, and creating a Pohunek
        // session is not something the bridge may do.
        "session.new_split" => "This host cannot split a window: a Rex split would create a new block ".to_string()
            + "on this host, where one Pohunek session is already one block. Open another Pohunek "
            + "session as its own window, or create one on Linux with `pohunek session new`.",
        "session.new_window" | "session.new_block" | "session.new_layer"
        | "session.create" => {
            "This host cannot create sessions, windows or blocks. Create the Pohunek session on ".to_string()
                + "Linux with `pohunek session new`; it shows up here as its own window."
        }
        // The action path a Rex server's Lua scripts own: the bridge has no
        // scripts and no configuration file, so it can run no action. A key is
        // not refused here: it arrives as `client.key` and is typed into the
        // block, because no binding can exist to take it first.
        "client.action" | "client.perform" | "client.reply" => {
            "This bridge has no key bindings and no actions: it runs no scripts and has no ".to_string()
                + "configuration file of its own. A key typed here comes in through `client.key` "
                + "and goes straight to the block, which is what this host can do with a key."
        }
        _ => format!(
            "{method} is refused by the bridge admission policy: this host serves a Pohunek \
             session as one read-and-type terminal block and nothing that creates, closes or \
             reconfigures it."
        ),
    };
    RexError::new("refused", message)
}

/// Serve one HTTP request.
async fn handle(
    request: Request<Incoming>,
    inner: Arc<Inner>,
    peer: Option<admission::PeerCtx>,
) -> Response<Full<Bytes>> {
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
        (hyper::Method::GET, "/api/control") => upgrade(request, inner, true, peer),
        (hyper::Method::GET, "/api/data") => upgrade(request, inner, false, peer),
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
    peer: Option<admission::PeerCtx>,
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
                    control_connection(ws, inner, peer).await;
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
    /// The window this client asked to treat as active with
    /// `session.focus_window`. The bridge has no window focus of its own to
    /// change, but the client that asked should see the answer it chose.
    active_window: Option<String>,
    /// What admission attested about the peer, for `server.whoami`.
    peer: Option<admission::PeerCtx>,
}

async fn control_connection(
    ws: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    inner: Arc<Inner>,
    peer: Option<admission::PeerCtx>,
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
        active_window: None,
        peer,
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
        return Err(refusal(method));
    }
    match method {
        "help.all" => Ok(help::document()),
        "server.version" => Ok(json!({
            "rex_version": env!("CARGO_PKG_VERSION"),
            "platform": PLATFORM,
            "commit": option_env!("GIT_COMMIT").unwrap_or(""),
            "dirty": false,
            "api_revision": API_REVISION,
            "api_min_revision": 0,
        })),
        // What an adding client reads before it records a host: the same
        // object `session.bootstrap` reports, so an admitted peer learns
        // nothing new. The schema allows no extra field (it sets
        // `additionalProperties: false`), so the build is reported by
        // `server.version` instead.
        "server.status" => {
            let count = inner.backend.sessions().await?.len();
            Ok(server_status(inner, count))
        }
        // The peer admission admitted: it runs as the bridge's own uid in an
        // sshd login on an allowlisted host, which is all the bridge knows.
        "server.whoami" => Ok(whoami(conn)),
        // The bridge knows no other hosts of its own, so the list is always
        // empty and the hash names that empty list.
        "hosts.list" => Ok(json!({ "hosts": [], "hash": EMPTY_HOSTS_HASH })),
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
            Ok(view_json(&model, revision, conn.active_window.as_deref()))
        }
        "session.list_blocks" => {
            let session_id = string_field(payload, "session_id")?;
            let model = inner.backend.model(session_id).await?;
            Ok(blocks_json(&model, &inner.host_id))
        }
        // Focus is client-local here: one Pohunek session is one Rex window,
        // so the bridge has nothing to move. It answers with the session's
        // revision and remembers the window for this connection's view, which
        // is exactly what the asking client needs to see.
        "session.focus_window" => {
            let session_id = string_field(payload, "session_id")?;
            let model = inner.backend.model(session_id).await?;
            let window_id = payload.get("window_id").and_then(Value::as_str);
            if let Some(window_id) = window_id {
                if !model.windows.iter().any(|window| window.id == window_id) {
                    return Err(RexError::new("not_found", format!("no window {window_id}")));
                }
            }
            conn.active_window = window_id.map(str::to_string);
            Ok(json!({ "revision": current_revision(inner) }))
        }
        "session.focus_block" => {
            let session_id = string_field(payload, "session_id")?;
            let model = inner.backend.model(session_id).await?;
            let block_id = payload.get("block_id").and_then(Value::as_str);
            let window = match block_id {
                Some(block_id) => Some(
                    model
                        .windows
                        .iter()
                        .find(|window| window.block_id == block_id)
                        .ok_or_else(|| {
                            RexError::new("not_found", format!("no block {block_id}"))
                        })?,
                ),
                None => None,
            };
            conn.active_window = window.map(|window| window.id.clone());
            Ok(json!({ "revision": current_revision(inner) }))
        }
        "block.event" => block_event(inner, conn, payload).await,
        // The path a Rex client types on: a key first meets the key bindings, and
        // this bridge has none, so it goes straight to the block.
        "client.key" => client_key(inner, conn, payload).await,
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
        let view = view_json(&model, revision, conn.active_window.as_deref());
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
        "view": view_json(&model, revision, conn.active_window.as_deref()),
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
            let written = write_input(inner, conn, session_id, block_id, data.as_bytes()).await?;
            Ok(json!({ "bytes_written": written }))
        }
        "resize" => {
            let (columns, rows) = dimensions(args)?;
            inner
                .backend
                .resize(session_id, block_id, columns, rows)
                .await?;
            // The Rex terminal stream carries a resize message right after the
            // snapshot and another each time the size changes. A client does
            // not move its own grid from its own request: it draws what the
            // stream tells it, so this message is what makes the window that
            // asked, and every other stream of the block, follow the PTY.
            let announced = inner.announce_resize(block_id, columns, rows);
            tracing::info!(
                event = "block.resize",
                block_id,
                columns,
                rows,
                announced,
                "resized"
            );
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

/// The `columns` and `rows` of a `resize` call.
///
/// Both are required and must fit a terminal: a size of zero or a value past
/// `u16` is refused with the numbers in the message instead of being clamped to
/// a size the client never asked for.
fn dimensions(args: &Value) -> RexResult<(u16, u16)> {
    fn side(args: &Value, field: &str) -> RexResult<u16> {
        let value = args.get(field).and_then(Value::as_u64).ok_or_else(|| {
            RexError::new(
                "bad_request",
                format!("the resize needs an integer {field}"),
            )
        })?;
        let side = u16::try_from(value).map_err(|_| {
            RexError::new(
                "bad_request",
                format!("the resize {field} {value} does not fit a terminal"),
            )
        })?;
        if side == 0 {
            return Err(RexError::new(
                "bad_request",
                format!("the resize needs a nonzero {field}"),
            ));
        }
        Ok(side)
    }
    Ok((side(args, "columns")?, side(args, "rows")?))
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

    // The attach carries the size the block has right now, read from the daemon
    // on this data task and never from the snapshot: attaching resizes the PTY,
    // and the snapshot can be a refresh behind a resize, so a remembered size
    // here would move every client's terminal back to it. When the size cannot
    // be read the attach carries none and the worker keeps its geometry; the
    // snapshot's size is then only what this stream draws with.
    //
    // The stamp is taken before the stream opens: a resize applied while this
    // call is in flight gets a newer stamp, so the check after the slot is bound
    // sees it and corrects the message this stream opens with. Rex.app does
    // resize while its stream opens (two of those in the owner's log are 26 and
    // 57 ms before the same block's `data.welcome`).
    let size_stamp = inner.size_stamp();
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
    // starts with. The snapshot is not fed to the mode tracker: it is history,
    // and a mode a program turned on months ago would be replayed over the
    // modes the stream is actually in.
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

    // Every data stream of a block hears about a new size: the PTY is shared,
    // so a resize one Rex client asks for moves the grid of all of them.
    let connection = inner.next_connection();
    let (resize_tx, mut resize_rx) = watch::channel::<Option<Vec<u8>>>(None);
    inner.bind_resize(connection, &ticket.block_id, nonce, resize_tx);
    // The terminal modes this stream follows. One tracker per stream, not per
    // block: chunks of two streams interleave, and half a mode sequence from one
    // must not complete with the other's bytes. It is bound into this client's
    // input entry together with the sender, so a key event is encoded for the
    // stream its bytes travel on and releasing this stream leaves every other
    // client's tracker alone.
    let modes = Arc::new(Mutex::new(TerminalModes::default()));
    // The parser state of the bytes forwarded so far, so a resize message is
    // only inserted between complete escape sequences and characters.
    let mut vt = SequenceState::new();
    // The one size this stream still has to draw, if any. One slot and not a
    // queue: the newest size replaces an older one, so a fast drag leaves the
    // stream with the size that is true now instead of a backlog.
    let mut pending: Option<PendingResize> = None;
    // A resize that landed while this stream was opening: the size it just
    // announced is already out of date, and the announcer had no slot to reach.
    if let Some(size) = inner.size_since(&ticket.block_id, size_stamp) {
        if size != (cols, rows) {
            tracing::info!(
                event = "data.catch_up",
                block_id = %ticket.block_id,
                columns = size.0,
                rows = size.1,
                "a resize landed while the stream was opening"
            );
            pending = Some(PendingResize {
                bytes: resize_apc(nonce, size.0, size.1),
                since: Instant::now(),
            });
            if !flush_resizes(&mut sink, &mut vt, &mut pending, Instant::now(), false).await {
                inner.release_resize(connection);
                return;
            }
        }
    }

    match source {
        Source::Script { text } => {
            let _ = sink
                .send(Message::Binary(format!("{text}\r\n").into_bytes().into()))
                .await;
            // Keep the connection open the way a terminal would: read until the
            // client leaves. A script produces one chunk and then nothing, so
            // from here on the stream is quiet.
            let last_chunk = Instant::now();
            loop {
                tokio::select! {
                    biased;
                    message = stream.next() => match message {
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                        Some(Ok(_)) => {}
                    },
                    received = resize_rx.changed() => {
                        if received.is_err() { break }
                        take_resize(&mut resize_rx, &mut pending);
                        if !flush_resizes(&mut sink, &mut vt, &mut pending, last_chunk, false).await {
                            break;
                        }
                    }
                    _ = hold_deadline(&pending, last_chunk) => {
                        if !flush_resizes(&mut sink, &mut vt, &mut pending, last_chunk, true).await {
                            break;
                        }
                    }
                }
            }
        }
        Source::Pohunek {
            stream: pohunek,
            _control,
        } => {
            pump_pohunek(
                &inner,
                &ticket.block_id,
                &ticket.owner,
                connection,
                pohunek,
                stream,
                sink,
                resize_rx,
                vt,
                pending,
                Arc::clone(&modes),
            )
            .await;
        }
    }
    inner.release_resize(connection);
}

/// The loop that serves one Pohunek data connection.
///
/// Generic over its three sides, so a test can drive it with a duplex reader, a
/// client stream and a sink of its own. The biased order is the point of the
/// function: the client and resize arms are polled before the reader, so a
/// program that outruns a slow client cannot starve them, and only the hold
/// timer comes after the reader, so a sequence that is still arriving is never
/// cut.
#[expect(
    clippy::too_many_arguments,
    reason = "the loop needs the session, the ticket, the three sides of the stream \
              and the three pieces of terminal state it carries"
)]
async fn pump_pohunek<R, C, S>(
    inner: &Arc<Inner>,
    block_id: &str,
    owner: &str,
    connection: u64,
    mut pohunek: R,
    mut client: C,
    mut sink: S,
    mut resize_rx: watch::Receiver<Option<Vec<u8>>>,
    mut vt: SequenceState,
    mut pending: Option<PendingResize>,
    modes: Arc<Mutex<TerminalModes>>,
) where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    C: futures_util::Stream<Item = tokio_tungstenite::tungstenite::Result<Message>> + Unpin,
    S: SinkExt<Message> + Unpin,
    <S as futures_util::Sink<Message>>::Error: std::fmt::Display,
{
    let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(64);
    inner.bind_input(owner, connection, block_id, input_tx, Arc::clone(&modes));
    let mut buffer = vec![0u8; 32 * 1024];
    // When this stream last gave bytes. The hold bound is the time the
    // stream has been *quiet*, not the time the size has been due: a
    // program that is still writing a long OSC 52 or sixel payload is
    // not stalled, and cutting its sequence would draw the rest of it
    // on the grid as text.
    let mut last_chunk = Instant::now();
    loop {
        // A ready reader always wins over the hold timer, so the
        // abort cannot happen while bytes are arriving; the arms that
        // carry what the client and the announcer have to say are
        // polled before it, so a program that outruns a slow client
        // cannot starve them either.
        tokio::select! {
            biased;
            input = input_rx.recv() => {
                let Some(bytes) = input else { break };
                let count = bytes.len();
                if pohunek.write_all(&bytes).await.is_err() {
                    break;
                }
                tracing::info!(event = "data.input", block_id = %block_id, bytes = count, "typed");
            }
            message = client.next() => {
                match message {
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(Message::Ping(payload))) => { let _ = sink.send(Message::Pong(payload)).await; }
                    Some(Ok(_)) => {}
                }
            }
            received = resize_rx.changed() => {
                if received.is_err() { break }
                take_resize(&mut resize_rx, &mut pending);
                if !flush_resizes(&mut sink, &mut vt, &mut pending, last_chunk, false).await {
                    break;
                }
            }
            read = pohunek.read(&mut buffer) => {
                match read {
                    Ok(0) => {
                        tracing::info!(event = "data.stream_end", block_id = %block_id, "daemon closed");
                        break;
                    }
                    Ok(count) => {
                        last_chunk = Instant::now();
                        // The resize arm is polled before the reader, but it
                        // cannot run while this arm is sending a chunk to a
                        // slow client, so a size that landed in that window is
                        // taken here; without it the size would wait until the
                        // client caught up with the output.
                        take_changed_resize(&mut resize_rx, &mut pending);
                        // A message that was due before this chunk goes
                        // first, then the chunk, and then whatever the
                        // chunk itself made due: a chunk that ends a
                        // sequence is the moment a held resize can go.
                        if !flush_resizes(&mut sink, &mut vt, &mut pending, last_chunk, false).await {
                            break;
                        }
                        let chunk = &buffer[..count];
                        if sink.send(Message::Binary(chunk.to_vec().into())).await.is_err() {
                            break;
                        }
                        vt.feed(chunk);
                        // The program's own modes change what the next key
                        // event encodes, so they are followed from the same
                        // bytes the client sees. The tracker belongs to this
                        // stream, not to the block: two streams of one block
                        // interleave chunks, and half a mode sequence from one
                        // must not complete with the other's bytes.
                        modes.lock().expect("modes").feed(chunk);
                        if !flush_resizes(&mut sink, &mut vt, &mut pending, last_chunk, false).await {
                            break;
                        }
                    }
                    Err(error) => {
                        tracing::info!(event = "data.stream_error", block_id = %block_id, error = %error);
                        break;
                    }
                }
            }
            _ = hold_deadline(&pending, last_chunk) => {
                // The stream stayed inside a sequence and stopped
                // writing: cancel it and announce the size, so the grid
                // does not stay stale until the program speaks again.
                if !flush_resizes(&mut sink, &mut vt, &mut pending, last_chunk, true).await {
                    break;
                }
            }
        }
    }
    inner.release_input(owner, block_id, connection);
}

/// One size a stream still has to draw, and since when it has been due.
struct PendingResize {
    bytes: Vec<u8>,
    since: Instant,
}

/// Take the newest size the announcer left for this stream, if any.
fn take_resize(rx: &mut watch::Receiver<Option<Vec<u8>>>, pending: &mut Option<PendingResize>) {
    // The newest size wins: an older one that never went out is simply
    // replaced, it can only name a size the terminal no longer has. The moment
    // it became due stays, so a drag that keeps arriving cannot push the bound
    // ahead of it for ever.
    if let Some(bytes) = rx.borrow_and_update().clone() {
        let since = pending
            .as_ref()
            .map(|pending| pending.since)
            .unwrap_or_else(Instant::now);
        *pending = Some(PendingResize { bytes, since });
    }
}

/// Take a size that arrived while the loop was busy, if there is one.
///
/// The resize arm comes before the reader and is polled first, so this covers the
/// narrow window between that poll and the reader's body: a size that lands while
/// a chunk is being sent to a slow client is taken here, so it does not wait for
/// the next pass of the loop.
fn take_changed_resize(
    rx: &mut watch::Receiver<Option<Vec<u8>>>,
    pending: &mut Option<PendingResize>,
) {
    if rx.has_changed().unwrap_or(false) {
        take_resize(rx, pending);
    }
}

/// When a held message gives up waiting for the stream to come back to ground.
///
/// The bound counts quiet time: the timer waits until the later of the moment
/// the size became due and the moment the stream last gave bytes, so a program
/// that is still writing a long sequence is never cut. The sleep is only
/// selected while something is pending, so an idle stream wakes for nothing.
async fn hold_deadline(pending: &Option<PendingResize>, last_chunk: Instant) {
    match pending {
        Some(pending) => {
            // A few milliseconds past the bound, so the timer cannot fire on
            // the wrong side of it and leave the loop waiting again.
            let deadline = pending.since.max(last_chunk)
                + crate::stream::HOLD_LIMIT
                + Duration::from_millis(5);
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await
        }
        None => std::future::pending().await,
    }
}

/// Send the message that is due, if it may go now.
///
/// Returns `false` when the client is gone. The decision itself is
/// [`crate::stream::insertion`]: between sequences and characters the message
/// goes out, inside one it waits, and a stream that has been quiet inside one
/// for the whole bound has that sequence cancelled with CAN first, so the
/// message is not held for as long as the program stays quiet.
///
/// Only the hold timer may abort a sequence (`may_abort`); every flush that
/// follows a chunk may only send or wait, because the sequence is still
/// arriving at that point.
async fn flush_resizes<S>(
    sink: &mut S,
    vt: &mut SequenceState,
    pending: &mut Option<PendingResize>,
    last_chunk: Instant,
    may_abort: bool,
) -> bool
where
    S: SinkExt<Message> + Unpin,
    <S as futures_util::Sink<Message>>::Error: std::fmt::Display,
{
    let Some(due) = pending.as_ref() else {
        return true;
    };
    // How long the stream has been quiet, counted from whichever came later:
    // the size becoming due, or the last bytes the stream gave.
    let quiet = Instant::now().saturating_duration_since(due.since.max(last_chunk));
    let bytes = match crate::stream::insertion(vt.is_ground(), quiet, may_abort) {
        crate::stream::Insertion::Send => due.bytes.clone(),
        crate::stream::Insertion::Wait => return true,
        crate::stream::Insertion::SendAfterAbort => {
            tracing::info!(
                event = "data.resize_abort",
                quiet_ms = quiet.as_millis() as u64,
                "a sequence stayed open and the stream went quiet, so it is cancelled before the resize"
            );
            let mut bytes = vec![crate::stream::CANCEL];
            bytes.extend_from_slice(&due.bytes);
            // The terminal drops the open sequence at CAN and reads what comes
            // next as between sequences, so the tracker starts again from there
            // too instead of staying a sequence behind for good.
            *vt = SequenceState::new();
            bytes
        }
    };
    *pending = None;
    if sink.send(Message::Binary(bytes.into())).await.is_err() {
        return false;
    }
    true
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
///
/// `active_window` is the window the asking client focused with
/// `session.focus_window`. The bridge has one window per Pohunek session, so a
/// focus the client reports is the client's own view of the same tree; when it
/// names no window of this session the tree's own active window is reported.
fn view_json(model: &Model, revision: u64, active_window: Option<&str>) -> Value {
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
    let active = active_window
        .filter(|id| model.windows.iter().any(|window| window.id == *id))
        .unwrap_or(&model.active_window);
    json!({
        "revision": revision,
        "session_id": model.id,
        "label": model.label,
        "active_window_id": active,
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

/// The `hash` of the always-empty host list, as the schema requires.
///
/// `hosts.list` must name the version of the list it returns, and the bridge
/// knows no other Rex hosts, so the list never changes. The value is the
/// SHA-256 of the empty JSON array, in lowercase hexadecimal, the shape the
/// schema names for a host list hash.
const EMPTY_HOSTS_HASH: &str = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945";

/// The revision the tree is at, without taking the next one: a call that
/// changed nothing reports the current revision.
fn current_revision(inner: &Inner) -> u64 {
    *inner.revision.lock().expect("revision")
}

/// `server.whoami`: how the bridge identified this client.
///
/// Admission has already decided that the peer runs as the bridge's own uid
/// from an allowlisted sshd login, so the principal is that peer and nothing
/// else is claimed. The account name is left out: the bridge does not resolve
/// one.
fn whoami(conn: &Conn) -> Value {
    match &conn.peer {
        Some(peer) => json!({
            "principal": {
                "kind": "peer",
                "transport": "unix",
                "display": format!("uid {}", peer.uid),
                "uid": peer.uid,
                "pid": peer.pid,
            }
        }),
        None => json!({
            "principal": {
                "kind": "peer",
                "transport": "unix",
                "display": "uid unknown",
            }
        }),
    }
}

/// The key a client typed, on the path that gives key bindings the first chance
/// at it.
///
/// A Rex client sends every keystroke here and not as a block event, because a
/// key binding in the configuration file or in a client's scripts may take the
/// key first, while a block event goes straight to the block and never meets
/// them. This bridge has neither a configuration file nor scripts, so no binding
/// can exist and every key goes on to the block. That is what the protocol says
/// happens when nothing takes a key, and the answer says so with `handled` false:
/// no function took it, the block received it.
///
/// The `key` object is the same seven fields a `key` block event carries, and it
/// goes through the same parser and encoder, so a key types the same bytes
/// whichever path it arrives on. `prefix` names the keys of a sequence that ends
/// with this one; with nothing bound to a sequence the earlier keys have nowhere
/// to go, and only the last one reaches the block.
async fn client_key(inner: &Arc<Inner>, conn: &mut Conn, payload: &Value) -> RexResult<Value> {
    let session_id = string_field(payload, "session_id")?.to_string();
    // The key object can carry the text a key typed, so only the names of its
    // fields are logged, never a value.
    let fields = payload
        .get("key")
        .and_then(Value::as_object)
        .map(|key| {
            let mut names = key.keys().cloned().collect::<Vec<String>>();
            names.sort();
            names
        })
        .unwrap_or_default();
    let prefix = key_sequence_length(payload)?;
    tracing::debug!(
        event = "client.key",
        session_id,
        key_fields = ?fields,
        prefix,
        "typed key"
    );
    require_attach(conn, &session_id)?;
    let block_id = match payload.get("block_id").and_then(Value::as_str) {
        Some(block_id) => block_id.to_string(),
        None => {
            let model = inner.backend.model(&session_id).await?;
            match focused_block(&model, conn.active_window.as_deref()) {
                Some(window) => window.block_id.clone(),
                // The protocol's own answer for a session with nothing focused:
                // the key goes nowhere and the call still succeeds.
                None => {
                    tracing::debug!(event = "client.key", session_id, "no block to type into");
                    return Ok(json!({ "handled": false }));
                }
            }
        }
    };
    let key = payload.get("key").cloned().unwrap_or_else(|| json!({}));
    let event =
        keys::KeyEvent::parse(&key).map_err(|message| RexError::new("bad_request", message))?;
    let target = typing_target(inner, conn, &session_id, &block_id).await?;
    let bytes = keys::encode(&event, &target.modes);
    target.write(&block_id, &bytes).await?;
    Ok(json!({ "handled": false }))
}

/// How many keys a client says it pressed before this one.
///
/// Only the shape is checked. With no key bindings a sequence can never match,
/// so nothing can route on it, and the protocol forwards only the last key of a
/// sequence to the block.
fn key_sequence_length(payload: &Value) -> RexResult<usize> {
    match payload.get("prefix") {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Array(keys)) => {
            if keys.iter().all(Value::is_string) {
                Ok(keys.len())
            } else {
                Err(RexError::new(
                    "bad_request",
                    "every key in a prefix has to be a key name",
                ))
            }
        }
        Some(_) => Err(RexError::new(
            "bad_request",
            "the prefix of a key has to be a list of key names",
        )),
    }
}

/// The block a key goes to when the client names none: the block of the window
/// this client made active, else the session's own active window, else nothing.
fn focused_block<'a>(model: &'a Model, active_window: Option<&str>) -> Option<&'a Window> {
    active_window
        .and_then(|id| model.windows.iter().find(|window| window.id == id))
        .or_else(|| {
            model
                .windows
                .iter()
                .find(|window| window.id == model.active_window)
        })
}

/// `block.event`: input events for a block.
///
/// `focus` is answered as a no-op: it is the client telling the block that the
/// person moved to it or away from it, and the bridge keeps no focus of its own.
/// The other kinds are the input a keyboard or a pointer produces: a key, a
/// paste, a mouse report or a wheel report, each encoded into the bytes a program
/// reads and written into the client's own data stream.
async fn block_event(inner: &Arc<Inner>, conn: &mut Conn, payload: &Value) -> RexResult<Value> {
    let session_id = string_field(payload, "session_id")?.to_string();
    let block_id = string_field(payload, "block_id")?.to_string();
    let event = payload
        .get("event")
        .and_then(Value::as_object)
        .ok_or_else(|| RexError::new("bad_request", "block.event needs an event object"))?;
    let kind = event
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| RexError::new("bad_request", "the event needs a string type"))?;
    // The payload can carry typed text, so only its shape is logged, never a
    // value.
    let fields = event
        .get("payload")
        .and_then(Value::as_object)
        .map(|payload| {
            let mut names = payload.keys().cloned().collect::<Vec<String>>();
            names.sort();
            names
        })
        .unwrap_or_default();
    tracing::debug!(
        event = "block.event",
        session_id,
        block_id,
        kind,
        payload_fields = ?fields,
        "input event"
    );
    require_attach(conn, &session_id)?;
    let inner_payload = event.get("payload").cloned().unwrap_or_else(|| json!({}));
    match kind {
        "focus" => {
            inner.backend.ensure_block(&session_id, &block_id).await?;
            Ok(json!({}))
        }
        // The input kinds are encoded into the bytes a program reads and go
        // into the session through the client's own data stream. The modes and
        // the sender are read from one entry, so a key is encoded for the very
        // stream its bytes travel on.
        "key" => {
            let target = typing_target(inner, conn, &session_id, &block_id).await?;
            let key = keys::KeyEvent::parse(&inner_payload)
                .map_err(|message| RexError::new("bad_request", message))?;
            let bytes = keys::encode(&key, &target.modes);
            target.write(&block_id, &bytes).await?;
            Ok(json!({}))
        }
        "paste" => {
            let target = typing_target(inner, conn, &session_id, &block_id).await?;
            let text = inner_payload
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| RexError::new("bad_request", "a paste event needs its text"))?;
            let bytes = keys::paste(text, &target.modes);
            target.write(&block_id, &bytes).await?;
            Ok(json!({}))
        }
        // A mouse or wheel event reaches the program only when it asked for
        // mouse reporting; otherwise the click belongs to the client.
        "mouse" => {
            let target = typing_target(inner, conn, &session_id, &block_id).await?;
            let bytes = keys::mouse(&inner_payload, &target.modes)
                .map_err(|message| RexError::new("bad_request", message))?;
            target.write(&block_id, &bytes).await?;
            Ok(json!({}))
        }
        "wheel" => {
            let target = typing_target(inner, conn, &session_id, &block_id).await?;
            let bytes = keys::wheel(&inner_payload, &target.modes)
                .map_err(|message| RexError::new("bad_request", message))?;
            target.write(&block_id, &bytes).await?;
            Ok(json!({}))
        }
        _ => Err(RexError::new(
            "bad_request",
            format!("the bridge does not know the event type {kind}"),
        )),
    }
}

/// The stream one control client's input events go to.
///
/// Input events never take the `session.input` fallback that a raw
/// `block.method write` may take. `session.input` is not a keystroke: the daemon
/// appends a carriage return to it, so a typed `r` would submit the line; it can
/// wrap the text in a bracketed paste, and it refuses control bytes. A client
/// with no stream bound is told so instead, and can open one with
/// `data.connect`.
fn input_target(inner: &Arc<Inner>, conn: &Conn, block_id: &str) -> RexResult<InputTarget> {
    inner
        .input_target(&conn.client_id, block_id)
        .ok_or_else(|| {
            RexError::new(
                "conflict",
                "typing needs this client's own data stream for the block, and none is open: \
                 open one with data.connect and try again",
            )
        })
}

/// Where one client's typing goes, and what proves it may type there.
///
/// A bound data stream is the proof: `data.connect` checked that the block
/// belongs to the session before the slot was bound, the slot is keyed by the
/// client that bound it, and it is dropped when that stream ends. So the hot
/// path of a keystroke or a mouse move asks nobody and writes into the stream
/// the client itself opened. Without a slot the block is checked against the
/// session: a client that never opened a stream is told why, and a block that
/// is not in the session is refused as it always was.
async fn typing_target(
    inner: &Arc<Inner>,
    conn: &Conn,
    session_id: &str,
    block_id: &str,
) -> RexResult<InputTarget> {
    match input_target(inner, conn, block_id) {
        Ok(target) => Ok(target),
        Err(conflict) => {
            inner.backend.ensure_block(session_id, block_id).await?;
            Err(conflict)
        }
    }
}

/// Write bytes the client sent as bytes, which is what `block.method write`
/// does: the client's own data stream when it has one, and the session's own
/// input otherwise.
async fn write_input(
    inner: &Arc<Inner>,
    conn: &Conn,
    session_id: &str,
    block_id: &str,
    bytes: &[u8],
) -> RexResult<usize> {
    if bytes.is_empty() {
        return Ok(0);
    }
    if let Some(input) = inner.input(&conn.client_id, block_id) {
        input
            .send(bytes.to_vec())
            .await
            .map_err(|_| RexError::new("conflict", "the block's data stream is gone"))?;
        tracing::debug!(
            event = "block.input",
            block_id,
            bytes = bytes.len(),
            "input written to the data stream"
        );
        return Ok(bytes.len());
    }
    let written = inner
        .backend
        .write_without_stream(session_id, block_id, bytes)
        .await?;
    tracing::debug!(
        event = "block.input",
        block_id,
        bytes = written,
        stream = false,
        "input written to the session"
    );
    Ok(written)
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
fn load_snapshot(path: &Path) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("failed to read the snapshot {}", path.display()))?;
    let snapshot = Snapshot::parse(&bytes)
        .with_context(|| format!("{} is not a GHOSTSNP snapshot", path.display()))?;
    let through_finish = snapshot
        .through_finish(&bytes)
        .context("the snapshot has no FINISH record")?;
    Ok(through_finish.to_vec())
}

/// Keep the catalogue fresh: one read soon after a wake, and one at least as
/// often as its longest interval.
///
/// This is the only place that reads the list on a running bridge, and it is a
/// task of its own so that no request ever waits for it. The interval bound
/// inside the catalogue turns a storm of wakes into one read, and a wake that
/// arrives inside the interval waits out the rest of it instead of being lost,
/// so a session event is followed by a read within one interval.
///
/// It is also what tells the Rex clients that the tree changed: it emits from
/// the snapshot it has just stored, never from one taken before the event that
/// asked for the read, and only when that snapshot differs from the previous
/// one, so a read that found the same tree makes nobody redraw.
async fn refresh_loop(inner: Arc<Inner>) {
    let mut failing = false;
    loop {
        inner.backend.wait_for_refresh().await;
        let wait = inner.backend.catalogue().until_next_allowed();
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        let attempt = inner.backend.refresh().await;
        let note = refresh_note(&mut failing, attempt.is_err());
        if note == RefreshNote::Recovered {
            tracing::warn!(
                event = "catalogue.refreshed_again",
                "the session list reads again"
            );
        }
        match attempt {
            Ok(refreshed) => {
                let Some(refreshed) = refreshed else {
                    continue;
                };
                tracing::debug!(
                    event = "catalogue.refreshed",
                    sessions = refreshed.snapshot.sessions().len(),
                    listed = refreshed.snapshot.listed(),
                    changed = refreshed.changed,
                    affected = refreshed.affected.len(),
                    "session list read"
                );
                if !refreshed.affected.is_empty() {
                    publish_session_view(&inner, &refreshed.affected);
                }
            }
            Err(error) => {
                // One warn per transition: a daemon that stays away must not
                // fill the log with the same line. The snapshot stays as it is
                // and every write still goes to the daemon, so an old snapshot
                // can only show an old name or size for a while.
                if note == RefreshNote::Warned {
                    tracing::warn!(
                        event = "catalogue.refresh_failed",
                        code = error.code,
                        message = %error.message,
                        "kept the snapshot"
                    );
                } else {
                    tracing::debug!(
                        event = "catalogue.refresh_failed",
                        code = error.code,
                        message = %error.message,
                        "still failing"
                    );
                }
                continue;
            }
        }
    }
}

/// What the refresh loop has to say about one attempt.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum RefreshNote {
    /// The first failure after a read that worked: the one warning.
    Warned,
    /// A failure while it is already failing: debug, not another warning.
    StillFailing,
    /// A read that worked after a failure: the one warning that says so.
    Recovered,
    /// A read that worked and nothing changed: nothing to say.
    Read,
}

/// One warn per transition, and never one per attempt.
///
/// A daemon that stays away must not fill the log with the same line, and a
/// bridge that comes back must be visible. `failing` carries the state between
/// attempts.
fn refresh_note(failing: &mut bool, failed: bool) -> RefreshNote {
    match (failed, *failing) {
        (true, false) => {
            *failing = true;
            RefreshNote::Warned
        }
        (true, true) => RefreshNote::StillFailing,
        (false, true) => {
            *failing = false;
            RefreshNote::Recovered
        }
        (false, false) => RefreshNote::Read,
    }
}

/// Follow Pohunek events and ask the catalogue to read the list again (G3).
///
/// The wake only asks; [`refresh_loop`] does the read and the emission, so the
/// clients are told from the snapshot that includes the event.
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
    let Some(socket) = inner.backend.socket().map(Path::to_path_buf) else {
        return Ok(());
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
        // A session event is the reason a snapshot goes stale. The wake only
        // asks for the read: the emission happens in the refresh loop, from the
        // snapshot that includes this event. Emitting here would send the tree
        // the client already had, with a fresh revision, and nothing would emit
        // again once the new snapshot landed.
        inner.backend.catalogue().wake();
    }
    Ok(())
}

/// Tell every subscribed client about the sessions that changed.
///
/// Called with the snapshot the refresh loop has just stored, so a client that
/// reloads from it sees the sessions the event was about. One message per
/// affected session, because that is the shape the protocol gives a session
/// event and the only shape a client can redraw from: naming the whole tree
/// made every window redraw for a change it does not show.
fn publish_session_view(inner: &Arc<Inner>, affected: &[String]) {
    let revision = inner.next_revision();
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
    for session_id in affected {
        let event = json!({
            "type": "session_event",
            "payload": {
                "session_id": session_id,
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
        affected = affected.len(),
        deliveries = sent,
        "emitted"
    );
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

    use futures_util::Sink;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;

    fn scratch() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pohunek-rex-host-revision-{}-{}",
            std::process::id(),
            random_hex(4)
        ));
        std::fs::create_dir(&path).expect("scratch directory");
        path
    }

    // The first aarch64 release would otherwise tell Rex.app it runs on
    // linux_amd64, so the platform string follows the compiled target.
    #[test]
    fn server_version_reports_the_platform_it_was_built_for() {
        #[cfg(target_arch = "x86_64")]
        assert_eq!(PLATFORM, "linux_amd64");
        #[cfg(target_arch = "aarch64")]
        assert_eq!(PLATFORM, "linux_arm64");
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
            "session.resize_layer",
            "session.resize_pane",
            "session.set_label",
            "session.set_window_label",
            "client.action",
            "client.perform",
            "client.reply",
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
            // Served as the object `session.bootstrap` already reports: an
            // adding client reads the host identity from it.
            "server.status",
            "server.whoami",
            "hosts.list",
            // The path a Rex client types on: served, because a key binding
            // would have had the first chance and this bridge has none.
            "client.key",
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
            // Focus is client-local: one Pohunek session is one Rex window, so
            // there is nothing to move on the host and the bridge answers with
            // the client's own view.
            "session.focus_window",
            "session.focus_block",
            // `block.event` is answered for `focus` only; the input kinds are
            // refused inside the handler with the key-input message.
            "block.event",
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
            // The schema has `status: "unsupported"` for a server that cannot
            // list ports, so the bridge answers instead of refusing.
            "com.superlogical.terminal.ports",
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

    /// A tracker of its own, for a test that only needs a slot to bind one.
    fn tracker() -> Arc<Mutex<TerminalModes>> {
        Arc::new(Mutex::new(TerminalModes::default()))
    }

    /// A client with two data connections on one block keeps the newer one when
    /// the older one closes, and loses the newer one when it closes itself.
    #[test]
    fn closing_one_data_connection_leaves_the_other_input_slot_alone() {
        let (older, _older_rx) = mpsc::channel::<Vec<u8>>(4);
        let (newer, _newer_rx) = mpsc::channel::<Vec<u8>>(4);
        let mut slots = InputSlots::default();
        slots.bind("client:a", 1, "block:b", older.clone(), tracker());
        slots.bind("client:a", 2, "block:b", newer.clone(), tracker());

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
        slots.bind("client:a", 1, "block:one", first, tracker());
        slots.bind("client:a", 2, "block:two", second, tracker());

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

    /// An `Inner` with the fixed fake session: the control dispatch and the
    /// resize announcement are exercised without a daemon or a socket.
    fn test_inner() -> Arc<Inner> {
        Arc::new(Inner {
            backend: Backend::fake(fake::Fake::new(fake::SCREEN)),
            snapshot: Vec::new(),
            tickets: Mutex::new(HashMap::new()),
            inputs: Mutex::new(InputSlots::default()),
            resizes: Mutex::new(ResizeSlots::default()),
            sizes: Mutex::new(HashMap::new()),
            size_stamp: AtomicU64::new(0),
            connections: AtomicU64::new(0),
            subscribers: Mutex::new(Vec::new()),
            revision: Mutex::new(0),
            revision_file: None,
            host_id: "host:test".to_string(),
            instance_id: "instance:test".to_string(),
            started_at: "2026-01-01T00:00:00Z".to_string(),
            listen: PathBuf::from("/run/user/1000/pohunek-rex/bridge.sock"),
            admission: Gate::new(Vec::new()).expect("the admission gate"),
            live_scope_timeout: Duration::from_secs(1),
        })
    }

    fn test_conn(session_id: &str) -> Conn {
        Conn {
            client_id: "client:test".to_string(),
            attached: HashSet::from([session_id.to_string()]),
            seq: 0,
            active_window: None,
            peer: None,
        }
    }

    /// A resize must reach every open data stream of the block, each with its
    /// own stream nonce, because that message is what moves a Rex client's
    /// grid. Without it Rex.app kept drawing the size it opened the stream
    /// with, which is the "narrow terminal that never changes" report.
    #[tokio::test]
    async fn a_resize_is_announced_on_every_data_stream_of_the_block() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = inner
            .backend
            .model(&session_id)
            .await
            .expect("model")
            .windows[0]
            .block_id
            .clone();
        let (first, mut first_rx) = watch::channel::<Option<Vec<u8>>>(None);
        let (second, mut second_rx) = watch::channel::<Option<Vec<u8>>>(None);
        let (elsewhere, elsewhere_rx) = watch::channel::<Option<Vec<u8>>>(None);
        inner.bind_resize(1, &block_id, 7, first);
        inner.bind_resize(2, &block_id, 9, second);
        inner.bind_resize(3, "block:somewhere-else", 11, elsewhere);
        let mut conn = test_conn(&session_id);

        let response = handle_request(
            &inner,
            &mut conn,
            "block.method",
            &json!({
                "session_id": session_id,
                "block_id": block_id,
                "method": "resize",
                "args": { "columns": 111, "rows": 41 },
            }),
        )
        .await
        .expect("a resize is served");
        assert_eq!(response, json!({}));

        for (rx, nonce) in [(&mut first_rx, 7_u64), (&mut second_rx, 9_u64)] {
            let bytes = rx
                .borrow_and_update()
                .clone()
                .expect("the resize is announced");
            let text = String::from_utf8(bytes).expect("the message is text");
            assert!(
                text.starts_with(&format!("\u{1b}_rex1;{nonce};")),
                "the stream's own nonce names the message: {text:?}"
            );
            assert!(text.contains("\"type\":\"resize\""), "{text:?}");
            assert!(text.contains("\"cols\":111"), "{text:?}");
            assert!(text.contains("\"rows\":41"), "{text:?}");
            assert!(
                text.ends_with("\u{1b}\\"),
                "the APC is terminated: {text:?}"
            );
        }
        assert!(
            elsewhere_rx.borrow().is_none(),
            "a stream of another block hears nothing"
        );

        let size = handle_request(
            &inner,
            &mut conn,
            "block.method",
            &json!({
                "session_id": session_id,
                "block_id": block_id,
                "method": "size",
                "args": {},
            }),
        )
        .await
        .expect("size is served");
        assert_eq!(size["columns"], json!(111));
        assert_eq!(size["rows"], json!(41));
    }

    /// The size a stream opens with can already be out of date: a resize that
    /// lands between the backend read and the binding of the announcer reaches
    /// no slot. The stamp is what tells that stream to correct itself, and it
    /// must only answer for a resize that came after the read.
    #[test]
    fn a_size_that_lands_while_a_stream_opens_is_visible_to_it() {
        let inner = test_inner();
        assert_eq!(
            inner.size_since("block:one", inner.size_stamp()),
            None,
            "a block that was never resized has nothing to correct"
        );

        let stamp = inner.size_stamp();
        inner.remember_size("block:one", 111, 41);
        assert_eq!(
            inner.size_since("block:one", stamp),
            Some((111, 41)),
            "the resize landed after the read, so the opening size is stale"
        );

        let after = inner.size_stamp();
        inner.remember_size("block:one", 100, 30);
        assert_eq!(
            inner.size_since("block:one", after),
            Some((100, 30)),
            "the newest size wins"
        );
        assert_eq!(
            inner.size_since("block:other", stamp),
            None,
            "a stream is corrected only by its own block's size"
        );
    }

    /// The remembered size has to outlive the last bound stream of the block.
    ///
    /// A stream that is opening already holds its stamp but takes its slot only
    /// after the data connection is up, so between those two moments nothing
    /// counts it as a watcher of the block. If a resize lands then and the last
    /// bound stream closes, a prune would delete exactly the size the opening
    /// stream still has to draw, and it would keep its stale size.
    #[test]
    fn a_size_outlives_the_last_stream_of_the_block_closing() {
        let inner = test_inner();
        let closing = inner.next_connection();
        let (tx, _rx) = watch::channel::<Option<Vec<u8>>>(None);
        inner.bind_resize(closing, "block:one", 7, tx);

        // An opening stream reads its stamp, then a resize lands and reaches
        // the bound stream.
        let stamp = inner.size_stamp();
        assert_eq!(inner.announce_resize("block:one", 111, 41), 1);

        // The last bound stream of the block closes before the opening one has
        // taken its slot.
        inner.release_resize(closing);
        assert_eq!(
            inner.size_since("block:one", stamp),
            Some((111, 41)),
            "the opening stream must still learn the size that landed while it opened"
        );
    }

    /// A sink that keeps the frames the bridge writes, so a test can read them.
    struct Collect {
        frames: Vec<Vec<u8>>,
    }

    impl Collect {
        fn new() -> Self {
            Self { frames: Vec::new() }
        }

        fn texts(&self) -> Vec<String> {
            self.frames
                .iter()
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
                .collect()
        }
    }

    impl Sink<Message> for Collect {
        type Error = std::io::Error;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn start_send(
            mut self: std::pin::Pin<&mut Self>,
            item: Message,
        ) -> Result<(), Self::Error> {
            if let Message::Binary(bytes) = item {
                self.frames.push(bytes.to_vec());
            }
            Ok(())
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A resize that is due while a sequence is open waits, goes out as soon as
    /// the stream is back between sequences, and does not wait forever when
    /// the program stops writing in the middle of one.
    #[tokio::test]
    async fn a_deferred_resize_goes_out_when_the_stream_is_back_at_ground() {
        let apc = resize_apc(7, 111, 41);
        let mut sink = Collect::new();
        let mut vt = SequenceState::new();

        // The stream is inside a CSI that the program is still writing.
        vt.feed(b"\x1b[1;");
        let mut pending = Some(PendingResize {
            bytes: apc.clone(),
            since: Instant::now(),
        });
        assert!(flush_resizes(&mut sink, &mut vt, &mut pending, Instant::now(), false).await);
        assert!(sink.frames.is_empty(), "nothing may go inside the CSI");
        assert!(pending.is_some(), "the message is kept, not dropped");

        // The chunk that ends the sequence: the flush after it must send.
        vt.feed(b"41H");
        assert!(flush_resizes(&mut sink, &mut vt, &mut pending, Instant::now(), false).await);
        assert_eq!(sink.texts(), vec![String::from_utf8_lossy(&apc)]);
        assert!(pending.is_none(), "a sent message is not sent twice");

        // A stream that stays quiet inside a sequence gives up the bound, not
        // the message: the sequence is cancelled first.
        let mut sink = Collect::new();
        let mut vt = SequenceState::new();
        vt.feed(b"\x1b]0;title");
        let mut stale = Some(PendingResize {
            bytes: apc.clone(),
            since: Instant::now() - crate::stream::HOLD_LIMIT * 3,
        });
        let quiet_since = Instant::now() - crate::stream::HOLD_LIMIT * 2;
        assert!(flush_resizes(&mut sink, &mut vt, &mut stale, quiet_since, true).await);
        let frames = sink.frames.clone();
        assert_eq!(frames.len(), 1);
        assert_eq!(
            frames[0][0],
            crate::stream::CANCEL,
            "CAN ends the open sequence before the message"
        );
        assert_eq!(&frames[0][1..], apc.as_slice(), "then the message itself");
        assert!(stale.is_none(), "the message has gone out");
        assert!(
            vt.is_ground(),
            "the tracker starts again where the terminal is after CAN, or it \
             would stay a sequence behind for the rest of the stream"
        );
    }

    /// A sequence that is still arriving is not a stalled program: the bound
    /// counts the time the stream has been quiet, so a long OSC 52 or sixel
    /// payload that takes longer than the bound to reach a slow client is never
    /// cut. Its tail would be drawn on the grid as text.
    #[tokio::test]
    async fn a_sequence_that_is_still_arriving_is_never_cancelled() {
        let apc = resize_apc(7, 111, 41);
        let mut sink = Collect::new();
        let mut vt = SequenceState::new();
        vt.feed(b"\x1b]52;c;aGVsbG8gd29ybGQ");
        let mut pending = Some(PendingResize {
            bytes: apc.clone(),
            since: Instant::now() - crate::stream::HOLD_LIMIT * 5,
        });

        // The last chunk arrived a moment ago, so the stream is not quiet: even
        // the timer may not abort, and a chunk flush may not abort at all. The
        // "last chunk" is in the future, so the quiet time is zero whatever the
        // wall clock does between the two calls.
        let just_now = Instant::now() + crate::stream::HOLD_LIMIT * 10;
        assert!(
            flush_resizes(&mut sink, &mut vt, &mut pending, just_now, true).await,
            "the flush reports that the client is still there"
        );
        assert!(
            sink.frames.is_empty(),
            "a sequence that is still arriving must not be cancelled"
        );
        assert!(
            pending.is_some(),
            "the message waits for the sequence to end"
        );
        assert!(!vt.is_ground(), "the tracker still knows where it is");

        // The same message flushed from a chunk path may not abort even after a
        // long wait, because at that moment the bytes are arriving.
        let long_ago = Instant::now() - crate::stream::HOLD_LIMIT * 10;
        assert!(flush_resizes(&mut sink, &mut vt, &mut pending, long_ago, false).await);
        assert!(
            sink.frames.is_empty(),
            "only the timer may cancel a sequence"
        );

        // Once the sequence ends, the message goes out as it is, with no CAN.
        vt.feed(b";aGVsbG8=\x1b\\");
        assert!(flush_resizes(&mut sink, &mut vt, &mut pending, Instant::now(), false).await);
        assert_eq!(sink.texts(), vec![String::from_utf8_lossy(&apc)]);
        assert!(pending.is_none());
    }

    /// A changed size is taken by the chunk path as well as by the resize arm.
    ///
    /// The resize arm comes before the reader, so a size that lands between two
    /// polls reaches the client through it, and the chunk path takes one that
    /// lands while a chunk is being sent. Either way a reader that never goes
    /// quiet cannot hold a size back. This models the chunk path; the arm order
    /// itself is pinned by
    /// `a_resize_a_ping_and_a_close_are_handled_while_the_reader_stays_ready`,
    /// which runs the real loop.
    #[tokio::test]
    async fn an_always_ready_reader_does_not_starve_a_resize() {
        let apc = resize_apc(7, 111, 41);
        // Sending once marks the receiver changed before the loop looks.
        let (tx, mut rx) = watch::channel::<Option<Vec<u8>>>(None);
        let mut sink = Collect::new();
        let mut vt = SequenceState::new();
        let mut pending: Option<PendingResize> = None;
        tx.send_replace(Some(apc.clone()));

        // One pass of the chunk path: take what changed, then flush before the
        // chunk. The reader would be ready again for the next pass.
        take_changed_resize(&mut rx, &mut pending);
        assert!(
            pending.is_some(),
            "the size was taken without the resize arm"
        );
        assert!(flush_resizes(&mut sink, &mut vt, &mut pending, Instant::now(), false).await);
        assert_eq!(sink.texts(), vec![String::from_utf8_lossy(&apc)]);
        assert!(pending.is_none());

        // A second pass with nothing new sends nothing, so a busy stream does
        // not repeat the size.
        take_changed_resize(&mut rx, &mut pending);
        assert!(pending.is_none());
        assert!(flush_resizes(&mut sink, &mut vt, &mut pending, Instant::now(), false).await);
        assert_eq!(sink.frames.len(), 1, "the size goes out once");

        // A later size is taken the same way while the reader stays ready.
        let newer = resize_apc(7, 130, 47);
        tx.send_replace(Some(newer.clone()));
        take_changed_resize(&mut rx, &mut pending);
        assert!(flush_resizes(&mut sink, &mut vt, &mut pending, Instant::now(), false).await);
        assert_eq!(
            sink.texts(),
            vec![
                String::from_utf8_lossy(&apc),
                String::from_utf8_lossy(&newer)
            ]
        );
    }

    /// One frame the loop wrote: its kind byte and its payload.
    type Frame = (u8, Vec<u8>);

    /// The kind byte of a frame that carries terminal bytes.
    const DATA_FRAME: u8 = 1;
    /// The kind byte of a Pong, so a test can tell it from a same-size payload.
    const PONG_FRAME: u8 = 2;

    /// The client sink of the loop test: every frame goes into a pipe with its
    /// kind and length in front. The pipe holds only a few bytes, so a send
    /// parks until the test takes bytes out of it, which is what a slow client
    /// does to the loop.
    struct PipeSink {
        pipe: tokio::io::DuplexStream,
        buffer: Vec<u8>,
        offset: usize,
    }

    impl PipeSink {
        fn new(pipe: tokio::io::DuplexStream) -> Self {
            Self {
                pipe,
                buffer: Vec::new(),
                offset: 0,
            }
        }
    }

    impl futures_util::Sink<Message> for PipeSink {
        type Error = std::io::Error;

        fn poll_ready(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn start_send(mut self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
            let (kind, payload) = match item {
                Message::Pong(payload) => (PONG_FRAME, payload.to_vec()),
                Message::Binary(bytes) => (DATA_FRAME, bytes.to_vec()),
                other => (DATA_FRAME, other.into_data().to_vec()),
            };
            self.buffer.push(kind);
            self.buffer
                .extend_from_slice(&(payload.len() as u32).to_le_bytes());
            self.buffer.extend_from_slice(&payload);
            Ok(())
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            let this = self.as_mut().get_mut();
            while this.offset < this.buffer.len() {
                match Pin::new(&mut this.pipe).poll_write(cx, &this.buffer[this.offset..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()))
                    }
                    Poll::Ready(Ok(count)) => this.offset += count,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            this.buffer.clear();
            this.offset = 0;
            Poll::Ready(Ok(()))
        }

        fn poll_close(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Result<(), Self::Error>> {
            let this = self.as_mut().get_mut();
            Pin::new(&mut this.pipe).poll_shutdown(cx)
        }
    }

    /// The client's frames as the loop takes them: a `futures` stream over the
    /// test's channel. Tokio only implements `futures_util::Stream` for its
    /// channels behind a feature this crate does not enable, and the loop only
    /// needs `next`.
    struct ClientFrames(mpsc::UnboundedReceiver<tokio_tungstenite::tungstenite::Result<Message>>);

    impl futures_util::Stream for ClientFrames {
        type Item = tokio_tungstenite::tungstenite::Result<Message>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }

    /// Read one frame of the test's sink, kind byte first.
    async fn read_frame(pipe: &mut tokio::io::DuplexStream) -> std::io::Result<Frame> {
        let mut head = [0u8; 5];
        pipe.read_exact(&mut head).await?;
        let length = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let mut payload = vec![0u8; length];
        pipe.read_exact(&mut payload).await?;
        Ok((head[0], payload))
    }

    /// Take the next frame the loop wrote, letting the sink write one more.
    ///
    /// The pull is what keeps the sink slow: the loop writes only when the test
    /// has asked for a frame, so the pipe stays full and a send parks there.
    async fn next_frame(
        ask: &mpsc::UnboundedSender<()>,
        frames: &mut mpsc::UnboundedReceiver<Frame>,
    ) -> Option<Frame> {
        ask.send(()).ok()?;
        frames.recv().await
    }

    /// The real data loop, with a reader that is ready at every poll, a client
    /// whose frames have to be handled and a sink that holds only a few bytes.
    ///
    /// This is the test for the arm order. The client stream and the resize arm
    /// are polled before the reader, so the Ping and the Close are handled while
    /// the output keeps coming. Revert the order to input, reader, resize,
    /// client (the order before round 3) and the reader is ready at every poll,
    /// so the client arm is never polled: the Ping is never answered and the
    /// Close never ends the stream, and both assertions fail on their frame
    /// budget. The resize alone would still arrive, because the chunk path takes
    /// a changed size on its own, which is why the Ping and the Close are the
    /// assertions that pin the order.
    ///
    /// Nothing here depends on the wall clock: the budgets are frame counts and
    /// the only waits are on the pipe, the channel and the pump.
    #[tokio::test]
    async fn a_resize_a_ping_and_a_close_are_handled_while_the_reader_stays_ready() {
        let inner = test_inner();
        let block_id = "block:one";
        let nonce = 7;

        // The daemon's side: a duplex this small is already full, and a task
        // keeps filling it, so the reader is ready at every poll.
        let (daemon, mut feeder) = tokio::io::duplex(64);
        feeder
            .write_all(&[b'x'; 32])
            .await
            .expect("prime the duplex");
        let feeding = tokio::spawn(async move {
            let chunk = [b'x'; 64];
            while feeder.write_all(&chunk).await.is_ok() {}
        });

        // The client: a Ping waits before the loop starts, and a Close is sent
        // once the resize and the Pong have arrived.
        let (client_tx, client) = mpsc::unbounded_channel();
        client_tx
            .send(Ok(Message::Ping(vec![1, 2, 3].into())))
            .expect("queue the Ping");

        // The client's sink, and the task that takes frames out of it when the
        // test asks for one.
        let (sink_pipe, mut drain) = tokio::io::duplex(64);
        let (ask_tx, mut ask_rx) = mpsc::unbounded_channel::<()>();
        let (frame_tx, mut frames) = mpsc::unbounded_channel::<Frame>();
        let draining = tokio::spawn(async move {
            while ask_rx.recv().await.is_some() {
                let Ok(frame) = read_frame(&mut drain).await else {
                    break;
                };
                if frame_tx.send(frame).is_err() {
                    break;
                }
            }
        });

        let (resize_tx, resize_rx) = watch::channel::<Option<Vec<u8>>>(None);
        let apc = resize_apc(nonce, 111, 41);
        resize_tx.send_replace(Some(apc.clone()));

        let pumped = Arc::clone(&inner);
        let mut pump = tokio::spawn(async move {
            pump_pohunek(
                &pumped,
                block_id,
                "client:test",
                1,
                daemon,
                ClientFrames(client),
                PipeSink::new(sink_pipe),
                resize_rx,
                SequenceState::new(),
                None,
                Arc::new(Mutex::new(TerminalModes::default())),
            )
            .await;
        });

        // The resize and the Ping are both waiting while the output flows.
        let mut pong: Option<Vec<u8>> = None;
        let mut resized = false;
        for _ in 0..40 {
            if pong.is_some() && resized {
                break;
            }
            let Some((kind, payload)) = next_frame(&ask_tx, &mut frames).await else {
                break;
            };
            match kind {
                PONG_FRAME => pong = Some(payload),
                DATA_FRAME if payload == apc => resized = true,
                DATA_FRAME => {}
                other => panic!("the loop wrote an unknown frame kind {other}"),
            }
        }
        assert_eq!(
            pong.as_deref(),
            Some(&b"\x01\x02\x03"[..]),
            "the Ping has to be answered while the output keeps flowing"
        );
        assert!(
            resized,
            "the resize has to go out while the output keeps flowing"
        );

        // The Close has to end the stream, still while the output flows.
        client_tx
            .send(Ok(Message::Close(None)))
            .expect("queue the Close");
        let mut closed = false;
        for _ in 0..40 {
            tokio::select! {
                joined = &mut pump => {
                    joined.expect("the pump task");
                    closed = true;
                    break;
                }
                frame = next_frame(&ask_tx, &mut frames) => {
                    if frame.is_none() { break }
                }
            }
        }
        assert!(
            closed,
            "the Close has to end the stream while the output keeps flowing"
        );

        feeding.abort();
        draining.abort();
    }

    /// The size a client asks for is parsed strictly: a missing, zero or
    /// oversized side is refused with the number in the message instead of
    /// being clamped to a size nobody asked for.
    #[test]
    fn a_resize_size_is_parsed_and_out_of_range_values_are_refused() {
        assert_eq!(
            dimensions(&json!({ "columns": 111, "rows": 41 })).expect("a size"),
            (111, 41)
        );
        assert_eq!(
            dimensions(&json!({ "columns": 1, "rows": 1 })).expect("the smallest size"),
            (1, 1)
        );
        for args in [
            json!({ "columns": 0, "rows": 41 }),
            json!({ "columns": 111, "rows": 0 }),
            json!({ "rows": 41 }),
            json!({ "columns": 111 }),
            json!({ "columns": 70_000, "rows": 41 }),
            json!({ "columns": 111, "rows": 70_000 }),
            json!({ "columns": -1, "rows": 41 }),
            json!({ "columns": "111", "rows": 41 }),
        ] {
            let error = dimensions(&args).expect_err("an unusable size is refused");
            assert_eq!(error.code, "bad_request", "{args:?}");
        }
        assert_eq!(
            dimensions(&json!({ "columns": 70_000, "rows": 1 }))
                .expect_err("too wide")
                .message,
            "the resize columns 70000 does not fit a terminal"
        );
    }

    /// The refusals a person can reach from the app say what the bridge cannot
    /// do and what to do instead, so a failed menu item is not a mystery.
    #[test]
    fn refusals_explain_what_the_bridge_cannot_do() {
        let split = refusal("session.new_split");
        assert_eq!(split.code, "refused");
        assert!(split.message.contains("split"), "{}", split.message);
        assert!(
            split.message.contains("pohunek session new"),
            "{}",
            split.message
        );
        let tab = refusal("session.new_window");
        assert!(tab.message.contains("cannot create"), "{}", tab.message);
        // Typing is served now: a key goes through the binding path and straight
        // into the block, so the refusal is about actions and not about keys.
        assert!(
            !is_refused_method("client.key"),
            "a key is typed into the block, not refused"
        );
        let action = refusal("client.action");
        assert!(
            action.message.contains("no key bindings")
                && action.message.contains("straight to the block"),
            "the refusal has to say what a key does here: {}",
            action.message
        );
        assert!(
            !action.message.contains("Type with `block.event`"),
            "a client types through the binding path, not through a block event: {}",
            action.message
        );
        let other = refusal("hosts.put");
        assert!(other.message.contains("hosts.put"), "{}", other.message);
        assert!(
            other
                .message
                .contains("refused by the bridge admission policy"),
            "{}",
            other.message
        );
    }

    /// The block a key without a block id goes to.
    ///
    /// The window this client made active wins, even when the session's own
    /// active window is another one; a client that focused nothing types into
    /// the session's active window; and a session with no window at all has
    /// nowhere for a key to go, which the protocol answers with `handled` false
    /// instead of an error.
    #[test]
    fn a_key_without_a_block_goes_to_the_active_window() {
        let model = Model {
            id: "session:test".to_string(),
            label: "test".to_string(),
            active_window: "window:one".to_string(),
            windows: vec![
                Window {
                    id: "window:one".to_string(),
                    label: "one".to_string(),
                    block_id: "block:one".to_string(),
                    title: "one".to_string(),
                    layer_id: "layer:one".to_string(),
                },
                Window {
                    id: "window:two".to_string(),
                    label: "two".to_string(),
                    block_id: "block:two".to_string(),
                    title: "two".to_string(),
                    layer_id: "layer:two".to_string(),
                },
            ],
        };
        assert_eq!(
            focused_block(&model, Some("window:two")).map(|window| window.block_id.as_str()),
            Some("block:two"),
            "the window this client made active wins"
        );
        assert_eq!(
            focused_block(&model, None).map(|window| window.block_id.as_str()),
            Some("block:one"),
            "a client that focused nothing types into the session's active window"
        );
        assert_eq!(
            focused_block(&model, Some("window:gone")).map(|window| window.id.as_str()),
            Some("window:one"),
            "a window the session no longer has falls back to its active one"
        );

        let empty = Model {
            windows: Vec::new(),
            ..model
        };
        assert!(
            focused_block(&empty, None).is_none(),
            "a session with no window has nowhere for a key to go"
        );
    }

    /// The bytes a client types arrive on the binding path.
    ///
    /// Rex.app sends every keystroke as `client.key`, because a key binding may
    /// take the key first. This bridge has no bindings, so the key goes straight
    /// to the block and the answer says no function took it.
    #[tokio::test]
    async fn a_typed_key_reaches_the_block_through_the_binding_path() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = inner
            .backend
            .model(&session_id)
            .await
            .expect("model")
            .windows[0]
            .block_id
            .clone();
        let mut conn = test_conn(&session_id);
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(8);
        let modes = Arc::new(Mutex::new(TerminalModes::default()));
        inner.bind_input(&conn.client_id, 1, &block_id, input, Arc::clone(&modes));

        let typed = |name: &str, mods: &str, text: &str, unshifted: i64| {
            json!({
                "session_id": session_id,
                "block_id": block_id,
                "key": {
                    "key": name,
                    "mods": mods,
                    "consumed_mods": "",
                    "text": text,
                    "unshifted_codepoint": unshifted,
                    "composing": false,
                    "action": "press",
                },
            })
        };

        for (payload, expected) in [
            (typed("key_a", "", "a", 97), b"a".to_vec()),
            (typed("key_c", "ctrl", "", 99), vec![0x03]),
            (typed("enter", "", "\r", 13), b"\r".to_vec()),
            (typed("arrow_up", "", "", 0), b"\x1b[A".to_vec()),
            // A multi-character text is filtered on this path too, so the
            // binding path is not covered only through the shared encoder.
            (
                typed("key_e", "", "a\u{1b}[201~b", 101),
                b"a[201~b".to_vec(),
            ),
        ] {
            let answer = handle_request(&inner, &mut conn, "client.key", &payload)
                .await
                .expect("a typed key is served");
            assert_eq!(
                answer,
                json!({ "handled": false }),
                "no function took the key, the block received it"
            );
            assert_eq!(
                input_rx.recv().await.expect("the key reached the stream"),
                expected
            );
        }

        // The program's own application cursor keys change what the same key
        // types, which is why the modes are read from the stream it will travel
        // on.
        modes.lock().expect("modes").feed(b"\x1b[?1h");
        handle_request(
            &inner,
            &mut conn,
            "client.key",
            &typed("arrow_up", "", "", 0),
        )
        .await
        .expect("a typed key is served");
        assert_eq!(
            input_rx.recv().await.expect("the key reached the stream"),
            b"\x1bOA".to_vec(),
            "an arrow key under application cursor keys is the ESC O form"
        );
    }

    fn a_key_payload(text: &str) -> Value {
        json!({
            "key": "key_a",
            "mods": "",
            "consumed_mods": "",
            "text": text,
            "unshifted_codepoint": 97,
            "composing": false,
            "action": "press",
        })
    }

    /// A client that holds a data stream to a block types into it without the
    /// bridge asking the source anything.
    ///
    /// `data.connect` checked that the block is in the session before the slot
    /// was bound, the slot is keyed by the client that bound it, and it is
    /// dropped when its stream ends, so the bound stream is the proof. The list
    /// read is what used to happen here, once per keystroke and once per mouse
    /// move, and it is what made typing wait.
    #[tokio::test]
    async fn a_bound_stream_types_without_asking_the_source() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        // A block the snapshot does not list at all: only the slot can accept
        // it, so a served event can only have skipped the source.
        let block_id = "block:not-in-the-list";
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(8);
        inner.bind_input(
            "client:test",
            1,
            block_id,
            input,
            Arc::new(Mutex::new(TerminalModes::default())),
        );
        let fake = inner.backend.fake_source().expect("the fake source");
        fake.clear_calls();

        let mut conn = test_conn(&session_id);
        let answer = handle_request(
            &inner,
            &mut conn,
            "block.event",
            &json!({
                "session_id": session_id,
                "block_id": block_id,
                "event": { "type": "key", "payload": a_key_payload("a") },
            }),
        )
        .await;
        assert!(
            answer.is_ok(),
            "the bound stream is the proof: {:?}",
            answer.err().map(|error| error.code)
        );
        assert_eq!(
            input_rx.recv().await.expect("the key reached the stream"),
            b"a".to_vec()
        );
        assert_eq!(
            fake.calls("fetch"),
            0,
            "a keystroke never reads the session list"
        );
    }

    /// The proof belongs to the client that bound the stream, and to nobody
    /// else: another connection that names the same block is refused.
    #[tokio::test]
    async fn a_bound_stream_proves_ownership_only_for_the_client_that_bound_it() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = "block:not-in-the-list";
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(8);
        inner.bind_input(
            "client:test",
            1,
            block_id,
            input,
            Arc::new(Mutex::new(TerminalModes::default())),
        );

        let mut other = test_conn(&session_id);
        other.client_id = "client:other".to_string();
        let refused = handle_request(
            &inner,
            &mut other,
            "block.event",
            &json!({
                "session_id": session_id,
                "block_id": block_id,
                "event": { "type": "key", "payload": a_key_payload("a") },
            }),
        )
        .await
        .expect_err("another client's bound stream is not this one's proof");
        assert_eq!(refused.code, "not_found");
        assert!(
            input_rx.try_recv().is_err(),
            "nothing of another client's typing reaches a stream it did not open"
        );
    }

    /// Once the stream ends, the proof is gone and the source is asked again.
    #[tokio::test]
    async fn a_key_after_its_stream_ended_asks_the_source_again() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = "block:not-in-the-list";
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(8);
        inner.bind_input(
            "client:test",
            1,
            block_id,
            input,
            Arc::new(Mutex::new(TerminalModes::default())),
        );
        inner.release_input("client:test", block_id, 1);
        let fake = inner.backend.fake_source().expect("the fake source");
        fake.clear_calls();

        let mut conn = test_conn(&session_id);
        let refused = handle_request(
            &inner,
            &mut conn,
            "block.event",
            &json!({
                "session_id": session_id,
                "block_id": block_id,
                "event": { "type": "key", "payload": a_key_payload("a") },
            }),
        )
        .await
        .expect_err("a block the source does not list is not typed into");
        assert_eq!(
            refused.code, "not_found",
            "the source decides again once the stream is gone"
        );
        assert_eq!(
            fake.calls("fetch"),
            0,
            "a refusal never reads the session list on the request lane either"
        );
        assert!(input_rx.try_recv().is_err());
    }

    /// The five status methods a client polls for a window's header are
    /// answered without reading the session list, which they used to do one and
    /// two times each.
    #[tokio::test]
    async fn a_status_poll_does_not_read_the_session_list() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = inner
            .backend
            .model(&session_id)
            .await
            .expect("model")
            .windows[0]
            .block_id
            .clone();
        let fake = inner.backend.fake_source().expect("the fake source");
        fake.clear_calls();
        let mut conn = test_conn(&session_id);

        for method in ["process", "ports", "title", "pwd", "program_status"] {
            handle_request(
                &inner,
                &mut conn,
                "block.method",
                &json!({
                    "session_id": session_id,
                    "block_id": block_id,
                    "method": method,
                    "args": {},
                }),
            )
            .await
            .unwrap_or_else(|error| panic!("{method} is served: {}", error.message));
        }
        assert_eq!(
            fake.calls("fetch"),
            0,
            "a status poll answers from what the bridge already holds"
        );
    }

    /// A read never waits for a refresh: with a source that answers in a
    /// minute, every request that reads the tree still answers at once.
    #[tokio::test]
    async fn a_request_never_waits_for_a_refresh() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = inner
            .backend
            .model(&session_id)
            .await
            .expect("model")
            .windows[0]
            .block_id
            .clone();
        let fake = inner.backend.fake_source().expect("the fake source");
        fake.set_delay(Duration::from_secs(60));

        let mut conn = test_conn(&session_id);
        let view = tokio::time::timeout(
            Duration::from_secs(1),
            handle_request(
                &inner,
                &mut conn,
                "session.view",
                &json!({ "session_id": session_id }),
            ),
        )
        .await
        .expect("a view does not wait for a read")
        .expect("the view is served");
        assert_eq!(
            view.get("session_id").and_then(Value::as_str),
            Some(session_id.as_str()),
            "the view names the session"
        );

        tokio::time::timeout(
            Duration::from_secs(1),
            handle_request(
                &inner,
                &mut conn,
                "block.method",
                &json!({
                    "session_id": session_id,
                    "block_id": block_id,
                    "method": "process",
                    "args": {},
                }),
            ),
        )
        .await
        .expect("a block method does not wait for a read")
        .expect("the method is served");
    }

    /// A resize that the snapshot has not seen yet is not undone by the next
    /// stream: the attach asks the source for the size the PTY has now, and the
    /// stream announces that size.
    #[tokio::test]
    async fn a_stream_opened_after_a_resize_keeps_the_new_size() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = inner
            .backend
            .model(&session_id)
            .await
            .expect("model")
            .windows[0]
            .block_id
            .clone();
        // The bridge has read the list, so the snapshot says 80x24.
        inner.backend.refresh().await.expect("the first read");
        let before = inner
            .backend
            .catalogue()
            .current()
            .expect("a snapshot")
            .block(&session_id, &block_id)
            .expect("the block")
            .size;
        assert_eq!(before, Some((80, 24)), "the snapshot still says 80x24");

        // Rex.app resizes, and then opens its stream before the next refresh.
        inner
            .backend
            .resize(&session_id, &block_id, 100, 30)
            .await
            .expect("resize");
        let (_, announced) = inner
            .backend
            .open_data(&session_id, &block_id)
            .await
            .expect("the stream opens");

        assert_eq!(
            announced,
            Some((100, 30)),
            "the stream announces the size the PTY has now, not the snapshot's"
        );
        let pty = inner
            .backend
            .fake_source()
            .expect("the fake source")
            .block_size(&block_id);
        assert_eq!(
            pty,
            Some((100, 30)),
            "the attach did not push the live PTY back to the snapshot's size"
        );
    }

    /// One warn per transition, not one per attempt.
    #[test]
    fn a_failing_refresh_warns_once_and_says_when_it_reads_again() {
        let mut failing = false;
        assert_eq!(refresh_note(&mut failing, false), RefreshNote::Read);
        assert_eq!(
            refresh_note(&mut failing, true),
            RefreshNote::Warned,
            "the first failure is the one warning"
        );
        assert_eq!(
            refresh_note(&mut failing, true),
            RefreshNote::StillFailing,
            "a failure while it is failing is debug, not another warning"
        );
        assert_eq!(
            refresh_note(&mut failing, false),
            RefreshNote::Recovered,
            "the read that works again says so once"
        );
        assert_eq!(refresh_note(&mut failing, false), RefreshNote::Read);
        assert!(!failing, "the state went back to reading");
    }

    /// A session that appears reaches the clients after one refresh, and the
    /// event carries the session the client could not see before.
    #[tokio::test(start_paused = true)]
    async fn a_new_session_reaches_the_clients_after_one_refresh() {
        let inner = test_inner();
        // The bridge reads the list before it binds, as `run` does.
        inner.backend.refresh().await.expect("the first read");
        let (sender, mut receiver) = mpsc::channel(16);
        inner.subscribers.lock().expect("subscribers").push(sender);
        let refresher = tokio::spawn(refresh_loop(inner.clone()));

        inner
            .backend
            .fake_source()
            .expect("the fake source")
            .add_session("session:two", "block:two");
        inner.backend.catalogue().wake();

        // One message, for the one session that changed: naming every session
        // would make every window redraw for a session it already shows.
        let event = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("the tree change reaches the client")
            .expect("the channel is open");
        assert_eq!(event["type"], "session_event");
        assert_eq!(
            event["payload"]["event"]["type"], "session_view_changed",
            "a reload is what the client is asked for"
        );
        assert_eq!(
            event["payload"]["session_id"].as_str(),
            Some("session:two"),
            "the event names the session that changed"
        );
        assert!(
            receiver.try_recv().is_err(),
            "only the session that changed is named"
        );
        refresher.abort();
    }

    /// A session that is renamed is the only one an event names, even though
    /// the tree holds many sessions.
    #[tokio::test(start_paused = true)]
    async fn a_rename_names_one_session() {
        let inner = test_inner();
        let source = inner.backend.fake_source().expect("the fake source");
        source.add_session("session:two", "block:two");
        source.add_session("session:three", "block:three");
        inner.backend.refresh().await.expect("the first read");
        let (sender, mut receiver) = mpsc::channel(16);
        inner.subscribers.lock().expect("subscribers").push(sender);
        let refresher = tokio::spawn(refresh_loop(inner.clone()));

        source.rename("session:two", "renamed");
        inner.backend.catalogue().wake();

        let event = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("the rename reaches the client")
            .expect("the channel is open");
        assert_eq!(
            event["payload"]["session_id"].as_str(),
            Some("session:two"),
            "the renamed session, and only it"
        );
        assert!(
            receiver.try_recv().is_err(),
            "the sessions that did not change are not named"
        );
        refresher.abort();
    }

    /// Polls are not a reason to read: five requests spread over three seconds
    /// used to wake the refresher five times, and the whole session list with
    /// them.
    #[tokio::test(start_paused = true)]
    async fn polls_do_not_make_the_bridge_read() {
        let inner = test_inner();
        inner.backend.refresh().await.expect("the first read");
        let refresher = tokio::spawn(refresh_loop(inner.clone()));
        tokio::task::yield_now().await;
        inner
            .backend
            .fake_source()
            .expect("the fake source")
            .clear_calls();

        for _ in 0..5 {
            tokio::time::advance(Duration::from_millis(600)).await;
            let answered = inner
                .backend
                .catalogue()
                .view(|| async { Err(RexError::new("internal", "never")) })
                .await;
            assert!(answered.is_ok(), "the snapshot answers");
        }

        let reads = inner
            .backend
            .fake_source()
            .expect("the fake source")
            .calls("fetch");
        assert!(
            reads <= 1,
            "five polls over three seconds made {reads} reads, and only the refresher's own timer may read"
        );
        refresher.abort();
    }

    /// A change that is not in the session list - a block's size, which is what
    /// a client sizes its stream to - still names the session that owns it.
    #[tokio::test(start_paused = true)]
    async fn a_block_size_change_names_its_session() {
        let inner = test_inner();
        let source = inner.backend.fake_source().expect("the fake source");
        inner.backend.refresh().await.expect("the first read");
        let (sender, mut receiver) = mpsc::channel(16);
        inner.subscribers.lock().expect("subscribers").push(sender);
        let refresher = tokio::spawn(refresh_loop(inner.clone()));

        source.set_size(120, 40);
        inner.backend.catalogue().wake();

        let event = tokio::time::timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("the size change reaches the client")
            .expect("the channel is open");
        assert_eq!(
            event["payload"]["session_id"].as_str(),
            Some(
                inner
                    .backend
                    .fake_source()
                    .expect("the fake source")
                    .session_id()
            ),
            "the session whose block changed"
        );
        assert!(
            receiver.try_recv().is_err(),
            "the change names one session, not the tree"
        );
        refresher.abort();
    }

    /// A read that found the same tree tells nobody: the client redraws on the
    /// events that mean something, not on every refresh tick.
    #[tokio::test(start_paused = true)]
    async fn a_refresh_that_finds_the_same_tree_tells_nobody() {
        let inner = test_inner();
        inner.backend.refresh().await.expect("the first read");
        let (sender, mut receiver) = mpsc::channel(16);
        inner.subscribers.lock().expect("subscribers").push(sender);
        let refresher = tokio::spawn(refresh_loop(inner.clone()));
        inner.backend.catalogue().wake();

        // Let the refresher run until it has read at least once more: the
        // paused clock advances to its sleep on its own.
        let reads = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let calls = inner
                    .backend
                    .fake_source()
                    .expect("the fake source")
                    .calls("fetch");
                if calls > 1 {
                    return calls;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the refresher reads again");
        assert!(reads > 1, "the reader ran");
        assert!(
            receiver.try_recv().is_err(),
            "an unchanged tree is not a reason to redraw"
        );
        refresher.abort();
    }

    /// A key types the same bytes whether it comes on the binding path or as a
    /// block event: one parser, one encoder, one stream.
    #[tokio::test]
    async fn a_key_types_the_same_bytes_on_both_paths() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = inner
            .backend
            .model(&session_id)
            .await
            .expect("model")
            .windows[0]
            .block_id
            .clone();
        let mut conn = test_conn(&session_id);
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(8);
        inner.bind_input(
            &conn.client_id,
            1,
            &block_id,
            input,
            Arc::new(Mutex::new(TerminalModes::default())),
        );

        // The same for a key whose text is more than one character: it is text,
        // not a keystroke, so both paths filter it and write the same bytes.
        for (payload, expected) in [
            (
                json!({
                    "key": "key_a",
                    "mods": "alt",
                    "consumed_mods": "",
                    "text": "a",
                    "unshifted_codepoint": 97,
                    "composing": false,
                    "action": "press",
                }),
                b"\x1ba".to_vec(),
            ),
            (
                json!({
                    "key": "key_e",
                    "mods": "",
                    "consumed_mods": "",
                    "text": "a\u{1b}[201~b",
                    "unshifted_codepoint": 101,
                    "composing": false,
                    "action": "press",
                }),
                b"a[201~b".to_vec(),
            ),
        ] {
            handle_request(
                &inner,
                &mut conn,
                "block.event",
                &json!({
                    "session_id": session_id,
                    "block_id": block_id,
                    "event": { "type": "key", "payload": payload.clone() },
                }),
            )
            .await
            .expect("a key block event is served");
            let from_event = input_rx.recv().await.expect("the key reached the stream");

            handle_request(
                &inner,
                &mut conn,
                "client.key",
                &json!({ "session_id": session_id, "block_id": block_id, "key": payload }),
            )
            .await
            .expect("a typed key is served");
            let from_binding = input_rx.recv().await.expect("the key reached the stream");

            assert_eq!(from_event, expected);
            assert_eq!(
                from_binding, from_event,
                "both paths have to type the same bytes"
            );
        }
    }

    /// A key that is still part of a composition is not a keystroke yet.
    ///
    /// A real Rex terminal block received nothing for a composing key, on either
    /// path, so a dead key or an input method preedit cannot type half a
    /// character.
    #[tokio::test]
    async fn a_composing_key_writes_nothing() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = inner
            .backend
            .model(&session_id)
            .await
            .expect("model")
            .windows[0]
            .block_id
            .clone();
        let mut conn = test_conn(&session_id);
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(8);
        inner.bind_input(
            &conn.client_id,
            1,
            &block_id,
            input,
            Arc::new(Mutex::new(TerminalModes::default())),
        );
        let key = json!({
            "key": "key_e",
            "mods": "",
            "consumed_mods": "",
            "text": "e",
            "unshifted_codepoint": 101,
            "composing": true,
            "action": "press",
        });

        let answer = handle_request(
            &inner,
            &mut conn,
            "client.key",
            &json!({ "session_id": session_id, "block_id": block_id, "key": key.clone() }),
        )
        .await
        .expect("a composing key is served");
        assert_eq!(answer, json!({ "handled": false }));
        assert!(
            input_rx.try_recv().is_err(),
            "a composing key must not type anything"
        );

        handle_request(
            &inner,
            &mut conn,
            "block.event",
            &json!({
                "session_id": session_id,
                "block_id": block_id,
                "event": { "type": "key", "payload": key },
            }),
        )
        .await
        .expect("a composing key block event is served");
        assert!(
            input_rx.try_recv().is_err(),
            "a composing key is not a keystroke on either path"
        );
    }

    /// Only the last key of a sequence reaches the block.
    ///
    /// `prefix` names the keys pressed before this one. With nothing bound to a
    /// sequence they have nowhere to go, and the protocol forwards only the last
    /// key; the shape of the field is still checked.
    #[tokio::test]
    async fn only_the_last_key_of_a_sequence_reaches_the_block() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = inner
            .backend
            .model(&session_id)
            .await
            .expect("model")
            .windows[0]
            .block_id
            .clone();
        let mut conn = test_conn(&session_id);
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(8);
        inner.bind_input(
            &conn.client_id,
            1,
            &block_id,
            input,
            Arc::new(Mutex::new(TerminalModes::default())),
        );
        let key = json!({
            "key": "key_x",
            "mods": "",
            "consumed_mods": "",
            "text": "x",
            "unshifted_codepoint": 120,
            "composing": false,
            "action": "press",
        });

        let answer = handle_request(
            &inner,
            &mut conn,
            "client.key",
            &json!({
                "session_id": session_id,
                "block_id": block_id,
                "key": key,
                "prefix": ["ctrl+b"],
            }),
        )
        .await
        .expect("a sequence is served");
        assert_eq!(answer, json!({ "handled": false }));
        assert_eq!(
            input_rx
                .recv()
                .await
                .expect("the last key reached the stream"),
            b"x".to_vec(),
            "the keys of the prefix have nowhere to go"
        );
        assert!(
            input_rx.try_recv().is_err(),
            "a prefix must not type anything of its own"
        );

        for prefix in [json!(7), json!(["ctrl+b", 7]), json!({ "key": "a" })] {
            let refused = handle_request(
                &inner,
                &mut conn,
                "client.key",
                &json!({
                    "session_id": session_id,
                    "block_id": block_id,
                    "key": key,
                    "prefix": prefix,
                }),
            )
            .await
            .expect_err("a prefix that is not a list of key names is refused");
            assert_eq!(refused.code, "bad_request", "{}", refused.message);
        }
        assert!(
            input_rx.try_recv().is_err(),
            "a refused sequence must not type anything"
        );
    }

    /// A key that names no block goes to the block of the window this client
    /// made active, and a key without a stream is refused the way a key event
    /// is, with the same message.
    #[tokio::test]
    async fn a_typed_key_needs_a_block_and_a_stream() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = inner
            .backend
            .model(&session_id)
            .await
            .expect("model")
            .windows[0]
            .block_id
            .clone();
        let mut conn = test_conn(&session_id);
        let key = json!({
            "key": "key_a",
            "mods": "",
            "consumed_mods": "",
            "text": "a",
            "unshifted_codepoint": 97,
            "composing": false,
            "action": "press",
        });

        // No block in the request: the session's own active block receives it.
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(8);
        let modes = Arc::new(Mutex::new(TerminalModes::default()));
        inner.bind_input(&conn.client_id, 1, &block_id, input, Arc::clone(&modes));
        handle_request(
            &inner,
            &mut conn,
            "client.key",
            &json!({ "session_id": session_id, "key": key.clone() }),
        )
        .await
        .expect("a key without a block goes to the active block");
        assert_eq!(
            input_rx.recv().await.expect("the key reached the stream"),
            b"a".to_vec()
        );

        // A malformed key is a bad request, and the message carries no value
        // the client sent.
        let refused = handle_request(
            &inner,
            &mut conn,
            "client.key",
            &json!({
                "session_id": session_id,
                "block_id": block_id,
                "key": { "key": "key_a", "mods": "hpyer" },
            }),
        )
        .await
        .expect_err("a malformed key is refused");
        assert_eq!(refused.code, "bad_request", "{}", refused.message);
        assert!(
            !refused.message.contains("hpyer"),
            "the refusal must not repeat the client's value: {}",
            refused.message
        );

        // The stream ends and the next key is refused, with the message that
        // says how to get one.
        inner.release_input(&conn.client_id, &block_id, 1);
        let refused = handle_request(
            &inner,
            &mut conn,
            "client.key",
            &json!({ "session_id": session_id, "block_id": block_id, "key": key }),
        )
        .await
        .expect_err("typing needs a stream");
        assert_eq!(refused.code, "conflict");
        assert!(
            refused.message.contains("data.connect"),
            "{}",
            refused.message
        );
    }

    /// A focus event is a no-op, and the input events are encoded into the
    /// bytes a program reads: a key types, a paste is bracketed only when the
    /// program asked for it, and a mouse event reaches the program only when it
    /// asked for mouse reporting.
    #[tokio::test]
    async fn block_events_answer_focus_and_encode_input() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = inner
            .backend
            .model(&session_id)
            .await
            .expect("model")
            .windows[0]
            .block_id
            .clone();
        let mut conn = test_conn(&session_id);
        let event = |kind: &str, payload: Value| {
            json!({
                "session_id": session_id,
                "block_id": block_id,
                "event": { "type": kind, "payload": payload },
            })
        };
        // The bytes a data stream would carry for this client, and the modes
        // that stream follows.
        let (input, mut input_rx) = mpsc::channel::<Vec<u8>>(8);
        let modes = Arc::new(Mutex::new(TerminalModes::default()));
        inner.bind_input(&conn.client_id, 1, &block_id, input, Arc::clone(&modes));

        let focused = handle_request(
            &inner,
            &mut conn,
            "block.event",
            &event("focus", json!({ "action": "in" })),
        )
        .await
        .expect("a focus event is a no-op");
        assert_eq!(focused, json!({}));

        let key = |mods: &str, text: &str, unshifted: i64| {
            json!({
                "key": "key_c",
                "mods": mods,
                "consumed_mods": "",
                "text": text,
                "unshifted_codepoint": unshifted,
                "composing": false,
                "action": "press",
            })
        };
        assert_eq!(
            handle_request(
                &inner,
                &mut conn,
                "block.event",
                &event("key", key("ctrl", "", 99))
            )
            .await
            .expect("a key is served"),
            json!({})
        );
        assert_eq!(
            input_rx.recv().await.expect("the key reached the stream"),
            vec![0x03],
            "ctrl+c is the interrupt byte"
        );

        // A key whose text is a drop or an input method commit writes the
        // filtered text: the ESC inside it never reaches the program.
        handle_request(
            &inner,
            &mut conn,
            "block.event",
            &event("key", key("", "a\u{1b}[201~b", 99)),
        )
        .await
        .expect("a key with text is served");
        assert_eq!(
            input_rx.recv().await.expect("the key reached the stream"),
            b"a[201~b".to_vec(),
            "a multi-character key text is filtered like a paste"
        );

        handle_request(
            &inner,
            &mut conn,
            "block.event",
            &event("paste", json!({ "text": "hi\nthere" })),
        )
        .await
        .expect("a paste is served");
        assert_eq!(
            input_rx.recv().await.expect("the paste reached the stream"),
            b"hi\rthere".to_vec(),
            "without bracketed paste a newline is a carriage return"
        );

        // With bracketed pastes on, a paste is framed and a multi-character key
        // text is not: a terminal types an input method commit as text, so no
        // program may read a commit as a paste.
        modes.lock().expect("modes").feed(b"\x1b[?2004h");
        handle_request(
            &inner,
            &mut conn,
            "block.event",
            &event("paste", json!({ "text": "hi" })),
        )
        .await
        .expect("a bracketed paste is served");
        assert_eq!(
            input_rx.recv().await.expect("the paste reached the stream"),
            b"\x1b[200~hi\x1b[201~".to_vec(),
            "the program asked for bracketed pastes, so a paste is framed"
        );
        handle_request(
            &inner,
            &mut conn,
            "block.event",
            &event("key", key("", "\u{103}\u{107}", 101)),
        )
        .await
        .expect("a key with text is served");
        assert_eq!(
            input_rx.recv().await.expect("the key reached the stream"),
            "\u{103}\u{107}".as_bytes().to_vec(),
            "a composition result is typed unbracketed"
        );

        // The program has not asked for mouse reporting, so the click is the
        // client's own and nothing reaches the program.
        for kind in ["mouse", "wheel"] {
            handle_request(
                &inner,
                &mut conn,
                "block.event",
                &event(
                    kind,
                    json!({ "action": "press", "button": "left", "x": 1, "y": 1, "delta_y": 1 }),
                ),
            )
            .await
            .expect("a mouse event is served");
            assert!(
                input_rx.try_recv().is_err(),
                "{kind} must write nothing while mouse reporting is off"
            );
        }

        // Once the program asks for it, the same click is encoded.
        // The program turns mouse reporting on in its own output, which the
        // stream's tracker follows.
        modes.lock().expect("modes").feed(b"\x1b[?1000h\x1b[?1006h");
        handle_request(
            &inner,
            &mut conn,
            "block.event",
            &event(
                "mouse",
                json!({ "action": "press", "button": "left", "x": 5, "y": 3 }),
            ),
        )
        .await
        .expect("a mouse event is served");
        assert_eq!(
            input_rx.recv().await.expect("the click reached the stream"),
            b"\x1b[<0;6;4M".to_vec(),
            "the SGR form the reference block wrote"
        );

        // A malformed event is a bad request rather than a wrong byte.
        let bad = handle_request(
            &inner,
            &mut conn,
            "block.event",
            &event("key", json!({ "mods": "ctrl" })),
        )
        .await
        .expect_err("a key event without its key is refused");
        assert_eq!(bad.code, "bad_request");
        assert!(
            handle_request(
                &inner,
                &mut conn,
                "block.event",
                &json!({ "session_id": session_id, "block_id": block_id }),
            )
            .await
            .is_err(),
            "an event without a type is a bad request"
        );
        let unknown = handle_request(
            &inner,
            &mut conn,
            "block.event",
            &event("teleport", json!({})),
        )
        .await
        .expect_err("an event type nobody knows is a bad request");
        assert_eq!(unknown.code, "bad_request");
    }

    /// Input events need the client's own data stream.
    ///
    /// The `session.input` fallback that `block.method write` may take is not a
    /// keystroke: the daemon appends a carriage return to it, so a typed `r`
    /// would submit the line, it can wrap the text in a bracketed paste and it
    /// refuses control bytes. Typing therefore never falls back, and a client
    /// without a stream is told to open one.
    #[tokio::test]
    async fn typing_needs_a_stream_of_its_own() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let block_id = inner
            .backend
            .model(&session_id)
            .await
            .expect("model")
            .windows[0]
            .block_id
            .clone();
        let mut conn = test_conn(&session_id);
        for kind in ["key", "paste"] {
            let error = handle_request(
                &inner,
                &mut conn,
                "block.event",
                &json!({
                    "session_id": session_id,
                    "block_id": block_id,
                    "event": {
                        "type": kind,
                        "payload": { "key": "key_a", "text": "a", "unshifted_codepoint": 97 },
                    },
                }),
            )
            .await
            .expect_err("typing without a stream is refused");
            assert_eq!(error.code, "conflict", "{}: {}", kind, error.message);
            assert!(
                error.message.contains("data.connect"),
                "the refusal has to say how to get a stream: {}",
                error.message
            );
        }

        // A raw write still may take the session's own input path, which is
        // the difference between a keystroke and bytes.
        let written = handle_request(
            &inner,
            &mut conn,
            "block.method",
            &json!({
                "session_id": session_id,
                "block_id": block_id,
                "method": "write",
                "args": { "data": "ls\n" },
            }),
        )
        .await
        .expect("a raw write is served without a stream");
        assert_eq!(written, json!({ "bytes_written": 3 }));
    }

    /// Another client's stream ending leaves this client's modes alone.
    ///
    /// The tracker is bound into the client's own input entry, together with the
    /// sender of its stream, so the modes a key is encoded for are always the
    /// modes of the stream the bytes travel on. A client that opened a stream on
    /// the same block and left cannot take the other client's modes with it.
    #[tokio::test]
    async fn a_stream_that_ends_leaves_the_other_client_typing() {
        let inner = test_inner();
        let block = "block:one";

        // Client A watches a block and types into it, with a program that turned
        // bracketed paste on.
        let (sender_a, mut typed_a) = mpsc::channel::<Vec<u8>>(8);
        let modes_a = Arc::new(Mutex::new(TerminalModes::default()));
        inner.bind_input("client-a", 1, block, sender_a, Arc::clone(&modes_a));
        modes_a.lock().expect("modes").feed(b"\x1b[?2004h");

        // Client B opens its own stream on the same block and turns on mouse
        // reporting; its tracker starts at the defaults whatever A is in the
        // middle of.
        let (sender_b, _typed_b) = mpsc::channel::<Vec<u8>>(8);
        let modes_b = Arc::new(Mutex::new(TerminalModes::default()));
        inner.bind_input("client-b", 2, block, sender_b, Arc::clone(&modes_b));
        modes_b.lock().expect("modes").feed(b"\x1b[?1000h");

        // B leaves first. A's stream is still open, and its modes are still its
        // own: the paste it types now is bracketed, and the click it sends is
        // still its own selection because its program never asked for mouse
        // reporting.
        inner.release_input("client-b", block, 2);
        let target = inner
            .input_target("client-a", block)
            .expect("A still has its stream");
        assert!(
            target.modes.bracketed_paste,
            "A's stream kept the mode its program asked for"
        );
        assert_eq!(
            target.modes.mouse,
            MouseTracking::Off,
            "B's mouse mode is not A's"
        );
        assert_eq!(
            keys::paste("one\ntwo", &target.modes),
            b"\x1b[200~one\ntwo\x1b[201~".to_vec(),
            "the paste goes out bracketed, as this stream's program asked"
        );
        target
            .write(block, b"x")
            .await
            .expect("A's stream is there");
        assert_eq!(
            typed_a.try_recv().expect("A received the byte"),
            b"x".to_vec()
        );

        // A client that reopens on the same block replaces its own entry, and
        // the older connection's release does not take the newer one's place:
        // the modes follow the stream the input goes to.
        let (sender_a2, _typed_a2) = mpsc::channel::<Vec<u8>>(8);
        let modes_a2 = Arc::new(Mutex::new(TerminalModes::default()));
        inner.bind_input("client-a", 3, block, sender_a2, Arc::clone(&modes_a2));
        inner.release_input("client-a", block, 1);
        let target = inner
            .input_target("client-a", block)
            .expect("the newer stream is the one that types");
        assert!(
            !target.modes.bracketed_paste,
            "the new stream starts from the defaults, not from the old stream's modes"
        );

        // Ending the stream that is bound leaves nothing to type into.
        inner.release_input("client-a", block, 3);
        assert!(inner.input_target("client-a", block).is_none());
    }

    /// Two streams of one block do not complete each other's mode sequences.
    ///
    /// Their chunks interleave, so half a sequence from one would otherwise
    /// complete with the other's bytes and turn a mode on that neither program
    /// asked for.
    #[test]
    fn two_streams_do_not_complete_each_others_sequences() {
        let inner = test_inner();
        let block = "block:one";
        let (sender_a, _typed_a) = mpsc::channel::<Vec<u8>>(8);
        let modes_a = tracker();
        inner.bind_input("client-a", 1, block, sender_a, Arc::clone(&modes_a));
        let (sender_b, _typed_b) = mpsc::channel::<Vec<u8>>(8);
        let modes_b = tracker();
        inner.bind_input("client-b", 2, block, sender_b, Arc::clone(&modes_b));

        modes_a.lock().expect("modes").feed(b"\x1b[?200");
        modes_b.lock().expect("modes").feed(b"4h");
        assert!(
            !inner
                .input_target("client-a", block)
                .expect("A's stream")
                .modes
                .bracketed_paste,
            "B's bytes did not finish A's sequence"
        );
        assert!(
            !inner
                .input_target("client-b", block)
                .expect("B's stream")
                .modes
                .bracketed_paste,
            "A's half sequence was not a mode of its own"
        );

        modes_a.lock().expect("modes").feed(b"4h");
        assert!(
            inner
                .input_target("client-a", block)
                .expect("A's stream")
                .modes
                .bracketed_paste,
            "A's own bytes finish its sequence"
        );
    }

    /// The window a client focused is what that client's view reports, and a
    /// window that is not in the session falls back to the tree's own.
    #[test]
    fn a_focused_window_is_what_the_view_reports_for_that_client() {
        let model = Model {
            id: "session:test".to_string(),
            label: "test".to_string(),
            active_window: "window:one".to_string(),
            windows: vec![
                Window {
                    id: "window:one".to_string(),
                    label: "one".to_string(),
                    block_id: "block:one".to_string(),
                    title: "one".to_string(),
                    layer_id: "layer:one".to_string(),
                },
                Window {
                    id: "window:two".to_string(),
                    label: "two".to_string(),
                    block_id: "block:two".to_string(),
                    title: "two".to_string(),
                    layer_id: "layer:two".to_string(),
                },
            ],
        };
        assert_eq!(
            view_json(&model, 1, None)["active_window_id"],
            json!("window:one")
        );
        assert_eq!(
            view_json(&model, 1, Some("window:two"))["active_window_id"],
            json!("window:two")
        );
        assert_eq!(
            view_json(&model, 1, Some("window:gone"))["active_window_id"],
            json!("window:one"),
            "a window outside the session falls back to the tree's own"
        );
    }

    /// The client-local methods answer from the bridge's own state, and the
    /// host-facing reads carry what the schemas require.
    #[tokio::test]
    async fn the_client_local_methods_answer_without_widening_anything() {
        let inner = test_inner();
        let session_id = inner.backend.sessions().await.expect("sessions")[0]
            .id
            .clone();
        let model = inner.backend.model(&session_id).await.expect("model");
        let window_id = model.windows[0].id.clone();
        let mut conn = test_conn(&session_id);
        conn.peer = Some(admission::PeerCtx {
            pid: 4242,
            uid: 1000,
            cgroup_path: None,
            logind: None,
        });

        let focused = handle_request(
            &inner,
            &mut conn,
            "session.focus_window",
            &json!({ "session_id": session_id, "window_id": window_id }),
        )
        .await
        .expect("focus_window is a local answer");
        assert_eq!(focused["revision"], json!(0), "a no-op keeps the revision");
        assert_eq!(conn.active_window.as_deref(), Some(window_id.as_str()));

        let status = handle_request(&inner, &mut conn, "server.status", &json!({}))
            .await
            .expect("server.status is served");
        for field in [
            "pid",
            "instance_id",
            "started_at",
            "exit_empty",
            "session_count",
            "config",
        ] {
            assert!(status.get(field).is_some(), "server.status needs {field}");
        }
        assert_eq!(status["session_count"], json!(1));
        assert_eq!(
            status["listeners"][0]["transport"],
            json!("unix"),
            "a listener names its endpoint and transport, as the schema requires"
        );

        let whoami = handle_request(&inner, &mut conn, "server.whoami", &json!({}))
            .await
            .expect("server.whoami is served");
        assert_eq!(whoami["principal"]["kind"], json!("peer"));
        assert_eq!(whoami["principal"]["uid"], json!(1000));
        assert_eq!(whoami["principal"]["display"], json!("uid 1000"));

        let hosts = handle_request(&inner, &mut conn, "hosts.list", &json!({}))
            .await
            .expect("hosts.list is served");
        assert_eq!(hosts["hosts"], json!([]));
        assert_eq!(hosts["hash"], json!(EMPTY_HOSTS_HASH));

        let ports = handle_request(
            &inner,
            &mut conn,
            "block.method",
            &json!({
                "session_id": session_id,
                "block_id": model.windows[0].block_id,
                "method": "ports",
                "args": {},
            }),
        )
        .await
        .expect("ports is served");
        assert_eq!(ports["status"], json!("unsupported"));
        assert_eq!(ports["ports"], json!([]));
        assert_eq!(ports["processes"], json!([]));
    }
}

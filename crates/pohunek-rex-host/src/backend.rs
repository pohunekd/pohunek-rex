//! What a Rex client sees through the bridge, and the two sources behind it.
//!
//! [`Backend`] is the list of sessions, windows and blocks a client sees, kept
//! in a [`catalogue::Catalogue`] so that a request reads it without waiting for
//! the daemon, and the calls that must reach the source: the bytes of a
//! terminal, a resize, an attach.
//!
//! [`backend::fake`] is the fixed session of gate G1: one session, one window,
//! one block, and a data channel that replays the captured snapshot. G2
//! replaces it with [`backend::pohunek::Pohunek`], where a Rex session is a
//! Pohunek root and a Rex window is a Pohunek session of its tree.

pub mod fake;
pub mod pohunek;

use std::path::Path;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::catalogue::{BlockRef, Catalogue, Fetched, Limits, Refreshed, Snapshot};

/// A byte stream of one data connection, boxed so the data task reads it the
/// same way whether it is a local or a remote transport.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> Stream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// The creator name every terminal block of the bridge has.
pub const TERMINAL_CREATOR: &str = "com.superlogical.terminal";

/// One Rex session as `session.list` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub label: String,
}

/// One Rex window of a session: one Pohunek session, shown as one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    pub id: String,
    pub label: String,
    pub block_id: String,
    pub title: String,
    pub layer_id: String,
}

/// One Rex session with its windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    pub id: String,
    pub label: String,
    pub active_window: String,
    pub windows: Vec<Window>,
}

/// The answer to `com.superlogical.terminal.ports` for a block whose listening
/// sockets the bridge cannot read.
///
/// The schema has `status: "unsupported"` for exactly this case, so an empty
/// list is an honest answer rather than a claim that nothing is listening. The
/// `ports_changed` event is never sent, so a client following ports has nothing
/// to poll for.
pub fn no_ports() -> Value {
    serde_json::json!({ "status": "unsupported", "ports": [], "processes": [] })
}

/// A terminal geometry: columns and rows.
pub type Size = (u16, u16);

/// The dimensions an attach carries, and the size the stream announces.
pub type AttachGeometry = (Option<Size>, Option<Size>);

/// The geometry an attach carries, and the size the stream announces.
///
/// A source that knows the size right now passes it, and the attach carries
/// exactly that, so it cannot undo a resize the catalogue has not seen yet. A
/// source that cannot read it passes nothing, and the attach carries no
/// dimensions: the worker keeps its own geometry, because a snapshot size would
/// push the live PTY back to it. The announced size is what the client draws
/// with, so it falls back to the snapshot and a stream always announces one.
pub fn attach_geometry(live: Option<Size>, snapshot: Option<Size>) -> AttachGeometry {
    match live {
        Some(size) => (Some(size), Some(size)),
        None => (None, snapshot),
    }
}

#[cfg(test)]
mod attach_geometry_tests {
    use super::attach_geometry;

    /// The size read now is the one the attach carries, so opening a stream
    /// cannot undo a resize the snapshot has not seen yet.
    #[test]
    fn the_attach_carries_the_size_the_block_has_now() {
        let (dimensions, announced) = attach_geometry(Some((100, 30)), Some((80, 24)));
        assert_eq!(
            dimensions,
            Some((100, 30)),
            "the attach carries the live size, not the snapshot's"
        );
        assert_eq!(
            announced,
            Some((100, 30)),
            "the stream draws what the PTY has"
        );
    }

    /// A size that could not be read never becomes an attach dimension: the
    /// worker keeps its own geometry instead of being pushed back to the
    /// snapshot's size.
    #[test]
    fn a_size_that_could_not_be_read_is_never_an_attach_dimension() {
        let (dimensions, announced) = attach_geometry(None, Some((80, 24)));
        assert_eq!(
            dimensions, None,
            "no dimensions means the worker keeps its geometry"
        );
        assert_eq!(
            announced,
            Some((80, 24)),
            "the stream still announces something to draw with"
        );

        let (dimensions, announced) = attach_geometry(None, None);
        assert_eq!(dimensions, None);
        assert_eq!(announced, None, "the bridge falls back to its default");
    }
}

/// A failure the bridge reports the way the Rex host protocol reports one.
#[derive(Debug, Clone)]
pub struct RexError {
    pub code: &'static str,
    pub message: String,
}

impl RexError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// `method_not_found` for a method the bridge does not implement.
    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            "method_not_found",
            format!("this bridge has no method named {method}"),
        )
    }

    /// The HTTP status that belongs to the code.
    pub fn status(&self) -> u16 {
        match self.code {
            "bad_request" | "not_supported" | "revision_too_low" => 400,
            "refused" => 403,
            "not_found" | "method_not_found" | "session_not_found" => 404,
            "conflict" | "client_unavailable" => 409,
            "too_large" => 413,
            "timeout" => 504,
            _ => 500,
        }
    }
}

/// The result of a backend call.
pub type RexResult<T> = Result<T, RexError>;

/// Where the bytes of one block's data connection come from.
pub enum Source {
    /// G1: the bridge sends this text and then nothing.
    Script { text: String },
    /// G2: a raw Pohunek attach stream, repainted by the daemon.
    Pohunek {
        stream: Box<dyn Stream>,
        /// The control connection that minted the attach stream. It stays open
        /// for as long as the data connection, so the stream is not detached.
        _control: Box<pohunek_client::Client>,
    },
}

/// The session source behind the Rex host protocol.
///
/// A process holds exactly one of these, so the size difference between the two
/// variants costs nothing worth an allocation.
#[allow(clippy::large_enum_variant)]
enum Kind {
    Fake(fake::Fake),
    Pohunek(pohunek::Pohunek),
}

/// The sessions a client sees, and the source they come from.
///
/// Every read answers from the catalogue; every write goes to the source, which
/// is the authority on whether the session still exists.
pub struct Backend {
    kind: Kind,
    catalogue: Catalogue,
}

impl Backend {
    pub fn fake(fake: fake::Fake) -> Self {
        Self {
            kind: Kind::Fake(fake),
            catalogue: Catalogue::new(Limits::default()),
        }
    }

    pub fn pohunek(pohunek: pohunek::Pohunek) -> Self {
        Self {
            kind: Kind::Pohunek(pohunek),
            catalogue: Catalogue::new(Limits::default()),
        }
    }

    pub fn is_pohunek(&self) -> bool {
        matches!(self.kind, Kind::Pohunek(_))
    }

    /// The daemon socket, when there is a daemon.
    pub fn socket(&self) -> Option<&Path> {
        match &self.kind {
            Kind::Pohunek(pohunek) => Some(pohunek.socket()),
            Kind::Fake(_) => None,
        }
    }

    pub fn catalogue(&self) -> &Catalogue {
        &self.catalogue
    }

    /// The fake session, for tests that watch what the bridge asked it.
    #[cfg(test)]
    pub fn fake_source(&self) -> Option<&fake::Fake> {
        match &self.kind {
            Kind::Fake(fake) => Some(fake),
            Kind::Pohunek(_) => None,
        }
    }

    /// One read of the source's list, before it becomes a snapshot.
    pub async fn fetch(&self) -> RexResult<Fetched> {
        match &self.kind {
            Kind::Fake(fake) => fake.fetch().await,
            Kind::Pohunek(pohunek) => pohunek.fetch().await,
        }
    }

    /// Refresh the catalogue, within its interval bound.
    ///
    /// The refresher is the only caller on a running bridge; the bridge calls it
    /// once before it binds, so the first request finds a snapshot.
    pub async fn refresh(&self) -> RexResult<Option<Refreshed>> {
        self.catalogue.refresh(|| self.fetch()).await
    }

    /// Wait for the next refresh request, or for the longest age allowed.
    pub async fn wait_for_refresh(&self) {
        self.catalogue.wait().await;
    }

    /// The snapshot a request reads.
    async fn snapshot(&self) -> RexResult<std::sync::Arc<Snapshot>> {
        self.catalogue.view(|| self.fetch()).await
    }

    /// The sessions the bridge lists.
    pub async fn sessions(&self) -> RexResult<Vec<Entry>> {
        Ok(self.snapshot().await?.sessions().to_vec())
    }

    /// One session with its windows.
    pub async fn model(&self, session_id: &str) -> RexResult<Model> {
        self.snapshot().await?.model(session_id).cloned()
    }

    /// Where one block lives, from the snapshot.
    ///
    /// A block the snapshot does not know is refused here and the refresher is
    /// woken, so the next request finds it: the read that would have answered
    /// this one is exactly the read this change takes out of the request lane.
    /// The wake costs nothing and the events that create a block wake the
    /// refresher anyway, so the window is one refresh long.
    async fn block_ref(&self, session_id: &str, block_id: &str) -> RexResult<BlockRef> {
        let block_id = checked_block_id(block_id)?;
        let session_id = checked_session_id(session_id)?;
        let snapshot = self.snapshot().await?;
        match snapshot.block(session_id, block_id) {
            Some(block) => Ok(block.clone()),
            None => {
                // A block the snapshot does not know at all may have just been
                // created, so ask for a read that will find it. A block it knows
                // under another session stays refused: no read changes that.
                if !snapshot.knows_block(block_id) {
                    self.catalogue.wake();
                }
                Err(not_in_session(block_id, session_id))
            }
        }
    }

    /// Check that a block belongs to a session.
    pub async fn ensure_block(&self, session_id: &str, block_id: &str) -> RexResult<()> {
        self.block_ref(session_id, block_id).await.map(|_| ())
    }

    /// One terminal block method, with its own arguments.
    pub async fn block_method(
        &self,
        session_id: &str,
        block_id: &str,
        method: &str,
        args: &Value,
    ) -> RexResult<Value> {
        let block = self.block_ref(session_id, block_id).await?;
        match &self.kind {
            Kind::Fake(fake) => fake.block_method(block_id, method, args),
            Kind::Pohunek(pohunek) => pohunek.block_method(&block, method, args).await,
        }
    }

    /// `session.own_block`: claim or release a block for this client.
    pub async fn own_block(
        &self,
        session_id: &str,
        block_id: &str,
        mode: &str,
    ) -> RexResult<Value> {
        self.ensure_block(session_id, block_id).await?;
        if mode != "request" && mode != "take" && mode != "release" {
            return Err(RexError::new(
                "bad_request",
                format!("unknown own_block mode {mode}"),
            ));
        }
        Ok(serde_json::json!({ "blocks": [{ "block_id": block_id }] }))
    }

    /// Open the bytes of one block's data connection.
    ///
    /// The second value is the size the stream should announce: the one the
    /// backend reads from its own source, or `None` when it has none (then the
    /// client is told the default size without the source changing).
    /// Open a stream and say what size the block has now.
    ///
    /// This runs on the data task, not on the request lane, so the size it hands
    /// to the attach is read from the source at that moment. The snapshot can be
    /// a refresh behind a resize, and an attach that carries a stale size resizes
    /// the live PTY back to it: Rex.app resizes while its stream opens, and the
    /// owner's log has two of those 26 and 57 ms before the same block's
    /// `data.welcome`.
    pub async fn open_data(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> RexResult<(Source, Option<(u16, u16)>)> {
        let block = self.block_ref(session_id, block_id).await?;
        let live = self.live_block_size(&block, block_id).await;
        let (dimensions, announced) = attach_geometry(live, block.size);
        let source = match &self.kind {
            Kind::Fake(fake) => fake.open_data(block_id, dimensions)?,
            Kind::Pohunek(pohunek) => pohunek.open_data(&block, dimensions).await?,
        };
        Ok((source, announced))
    }

    /// The size the block has right now, as the source tells it.
    ///
    /// `None` when the source cannot say, which is not an error: the attach then
    /// carries no dimensions at all instead of a size from the snapshot.
    async fn live_block_size(&self, block: &BlockRef, block_id: &str) -> Option<Size> {
        match &self.kind {
            Kind::Fake(fake) => fake.block_size(block_id),
            Kind::Pohunek(pohunek) => match pohunek.block_size(&block.pohunek_id).await {
                Ok(size) => size,
                Err(error) => {
                    tracing::info!(
                        event = "data.size_unread",
                        code = error.code,
                        message = %error.message,
                        "the attach carries no dimensions"
                    );
                    None
                }
            },
        }
    }

    /// Write bytes into a block's terminal when no data connection carries them.
    pub async fn write_without_stream(
        &self,
        session_id: &str,
        block_id: &str,
        data: &[u8],
    ) -> RexResult<usize> {
        let block = self.block_ref(session_id, block_id).await?;
        match &self.kind {
            Kind::Fake(fake) => fake.write_without_stream(block_id, data),
            Kind::Pohunek(pohunek) => pohunek.write_without_stream(&block, data).await,
        }
    }

    /// Resize a block's terminal.
    pub async fn resize(
        &self,
        session_id: &str,
        block_id: &str,
        cols: u16,
        rows: u16,
    ) -> RexResult<()> {
        let block = self.block_ref(session_id, block_id).await?;
        match &self.kind {
            Kind::Fake(fake) => fake.resize(block_id, cols, rows),
            Kind::Pohunek(pohunek) => pohunek.resize(&block, cols, rows).await,
        }
    }

    /// The pids of the live Pohunek sessions, for the admission gate's
    /// shared-scope check.
    ///
    /// Read from the daemon and not from the catalogue: the gate decides who may
    /// connect, and a snapshot a moment behind must not decide that.
    pub async fn live_session_pids(&self) -> RexResult<Vec<u32>> {
        match &self.kind {
            Kind::Fake(fake) => Ok(fake.live_session_pids()),
            Kind::Pohunek(pohunek) => pohunek.live_pids().await,
        }
    }
}

/// A block id with the Rex prefix, which is what the snapshot is keyed by.
fn checked_block_id(block_id: &str) -> RexResult<&str> {
    block_id
        .strip_prefix("block:")
        .map(|_| block_id)
        .ok_or_else(|| {
            RexError::new(
                "bad_request",
                format!("block id {block_id} is not a Rex block id"),
            )
        })
}

fn checked_session_id(session_id: &str) -> RexResult<&str> {
    session_id
        .strip_prefix("session:")
        .map(|_| session_id)
        .ok_or_else(|| {
            RexError::new(
                "bad_request",
                format!("session id {session_id} is not a Rex session id"),
            )
        })
}

fn not_in_session(block_id: &str, session_id: &str) -> RexError {
    RexError::new(
        "not_found",
        format!("no block {block_id} in session {session_id}"),
    )
}

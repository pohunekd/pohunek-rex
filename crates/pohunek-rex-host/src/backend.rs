//! What a Rex client sees through the bridge, and the two sources behind it.
//!
//! [`Backend::Fake`] is the fixed session of gate G1: one session, one window,
//! one block, and a data channel that replays the captured snapshot. G2
//! replaces it with [`backend::pohunek::Pohunek`], where a Rex session is a
//! Pohunek root and a Rex window is a Pohunek session of its tree.

pub mod fake;
pub mod pohunek;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};

/// A byte stream of one data connection, boxed so the data task reads it the
/// same way whether it is a local or a remote transport.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T> Stream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// The creator name every terminal block of the bridge has.
pub const TERMINAL_CREATOR: &str = "com.superlogical.terminal";

/// One Rex session as `session.list` reports it.
#[derive(Debug, Clone)]
pub struct Entry {
    pub id: String,
    pub label: String,
}

/// One Rex window of a session: one Pohunek session, shown as one block.
#[derive(Debug, Clone)]
pub struct Window {
    pub id: String,
    pub label: String,
    pub block_id: String,
    pub title: String,
    pub layer_id: String,
}

/// One Rex session with its windows.
#[derive(Debug, Clone)]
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
pub enum Backend {
    Fake(fake::Fake),
    Pohunek(pohunek::Pohunek),
}

impl Backend {
    /// The sessions the bridge lists.
    pub async fn sessions(&self) -> RexResult<Vec<Entry>> {
        match self {
            Self::Fake(fake) => Ok(fake.sessions()),
            Self::Pohunek(pohunek) => pohunek.sessions().await,
        }
    }

    /// One session with its windows.
    pub async fn model(&self, session_id: &str) -> RexResult<Model> {
        match self {
            Self::Fake(fake) => fake.model(session_id),
            Self::Pohunek(pohunek) => pohunek.model(session_id).await,
        }
    }

    /// One terminal block method, with its own arguments.
    pub async fn block_method(
        &self,
        session_id: &str,
        block_id: &str,
        method: &str,
        args: &Value,
    ) -> RexResult<Value> {
        match self {
            Self::Fake(fake) => fake.block_method(session_id, block_id, method, args),
            Self::Pohunek(pohunek) => {
                pohunek
                    .block_method(session_id, block_id, method, args)
                    .await
            }
        }
    }

    /// `session.own_block`: claim or release a block for this client.
    pub async fn own_block(
        &self,
        session_id: &str,
        block_id: &str,
        mode: &str,
    ) -> RexResult<Value> {
        match self {
            Self::Fake(fake) => fake.own_block(session_id, block_id, mode),
            Self::Pohunek(pohunek) => pohunek.own_block(session_id, block_id, mode).await,
        }
    }

    /// Open the bytes of one block's data connection.
    ///
    /// The second value is the size the stream should announce: the one the
    /// backend reads from its own source, or `None` when it has none (then the
    /// client is told the default size without the source changing).
    pub async fn open_data(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> RexResult<(Source, Option<(u16, u16)>)> {
        match self {
            Self::Fake(fake) => fake.open_data(session_id, block_id),
            Self::Pohunek(pohunek) => pohunek.open_data(session_id, block_id).await,
        }
    }

    /// Check that a block belongs to a session.
    pub async fn ensure_block(&self, session_id: &str, block_id: &str) -> RexResult<()> {
        match self {
            Self::Fake(fake) => fake.ensure_block(session_id, block_id),
            Self::Pohunek(pohunek) => pohunek.ensure_block(session_id, block_id).await,
        }
    }

    /// Write bytes into a block's terminal when no data connection carries them.
    pub async fn write_without_stream(
        &self,
        session_id: &str,
        block_id: &str,
        data: &[u8],
    ) -> RexResult<usize> {
        match self {
            Self::Fake(fake) => fake.write_without_stream(session_id, block_id, data),
            Self::Pohunek(pohunek) => {
                pohunek
                    .write_without_stream(session_id, block_id, data)
                    .await
            }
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
        match self {
            Self::Fake(fake) => fake.resize(session_id, block_id, cols, rows),
            Self::Pohunek(pohunek) => pohunek.resize(session_id, block_id, cols, rows).await,
        }
    }

    /// The pids of the live Pohunek sessions, for the admission gate's
    /// shared-scope check. The fake session has no process, so fake mode
    /// reports none.
    pub async fn live_session_pids(&self) -> RexResult<Vec<u32>> {
        match self {
            Self::Fake(fake) => Ok(fake.live_session_pids()),
            Self::Pohunek(pohunek) => pohunek.live_pids().await,
        }
    }
}

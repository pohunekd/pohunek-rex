//! Real Pohunek sessions behind the Rex host protocol (gate G2).
//!
//! A Rex session is a Pohunek root (`session.list` with `top_level`). A Rex
//! window is the root or one of its descendants, from the tree logic of
//! `crates/pohunek-rex`'s `tree.rs`, reused as a path dependency. Each window
//! holds one block, and the block's data connection is a raw Pohunek attach.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use pohunek_client::protocol::method::{SessionAttach, SessionList, SessionRead, SessionResize};
use pohunek_client::protocol::{
    SessionAttachParams, SessionId, SessionListParams, SessionReadParams, SessionResizeParams,
    TerminalDimensions,
};
use pohunek_client::{attach_raw_local_with_options, Client, ClientOptions, OriginSource};
use serde_json::{json, Value};

use super::{Entry, Model, RexError, RexResult, Source, Window, TERMINAL_CREATOR};

/// One Pohunek daemon, reached over its local socket.
pub struct Pohunek {
    socket: PathBuf,
}

/// One session list read: the tree model and the current PTY size of each
/// session, so a data connection can attach without changing a live PTY.
struct Inventory {
    sessions: Vec<pohunek_rex::model::Session>,
    sizes: HashMap<String, (u16, u16)>,
}

/// The Pohunek session behind one Rex block.
struct BlockRef {
    pohunek_id: String,
    /// The size the daemon reports for that session.
    size: Option<(u16, u16)>,
}

impl Pohunek {
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// The daemon socket.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Resolve `--pohunek-socket`, where `auto` is the daemon's local socket.
    pub fn socket_from(configured: &str) -> RexResult<PathBuf> {
        if configured != "auto" {
            return Ok(PathBuf::from(configured));
        }
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").ok_or_else(|| {
            RexError::new(
                "internal",
                "XDG_RUNTIME_DIR is not set, so `--pohunek-socket auto` cannot find the daemon",
            )
        })?;
        Ok(Path::new(&runtime).join("pohunek").join("daemon.sock"))
    }

    fn client_options() -> ClientOptions {
        // The origin markers are optional; the daemon still attributes the
        // caller by its kernel-attested peer, which is what limits attach and
        // input to the bridge's own Pohunek subtree.
        ClientOptions::default().with_origin_source(OriginSource::Omitted)
    }

    async fn connect(&self) -> RexResult<Client> {
        Client::connect_local_with_options(&self.socket, Self::client_options())
            .await
            .map_err(fail)
    }

    /// Every Pohunek session of the daemon, in the tolerant model of
    /// `pohunek-rex`, with the PTY size the daemon reports for each one.
    async fn inventory(&self) -> RexResult<Inventory> {
        let mut client = self.connect().await?;
        let infos = client
            .call::<SessionList>(SessionListParams {
                filters: Vec::new(),
            })
            .await
            .map_err(fail)?;
        let mut sessions = Vec::with_capacity(infos.len());
        let mut sizes = HashMap::with_capacity(infos.len());
        for info in infos {
            let id = info.id.0.clone();
            let size = (info.cols, info.rows);
            let value = serde_json::to_value(&info).map_err(fail)?;
            let session: pohunek_rex::model::Session =
                serde_json::from_value(value).map_err(fail)?;
            if size.0 > 0 && size.1 > 0 {
                sizes.insert(id, size);
            }
            sessions.push(session);
        }
        Ok(Inventory { sessions, sizes })
    }

    /// The roots, which are the Rex sessions.
    pub async fn sessions(&self) -> RexResult<Vec<Entry>> {
        let inventory = self.inventory().await?;
        let nodes = pohunek_rex::tree::forest(&inventory.sessions);
        Ok(nodes
            .iter()
            .filter(|node| node.ancestors.is_empty())
            .filter(|node| is_live(node.session))
            .map(|node| Entry {
                id: rex_session_id(&node.session.id),
                label: label(node.session),
            })
            .collect())
    }

    /// One Rex session: the root and the live sessions under it.
    pub async fn model(&self, session_id: &str) -> RexResult<Model> {
        let uuid = pohunek_session_id(session_id)?.to_string();
        let inventory = self.inventory().await?;
        let pohunek_id = inventory
            .sessions
            .iter()
            .find(|session| crate::ids::session_uuid(&session.id) == uuid)
            .map(|session| session.id.clone())
            .ok_or_else(|| {
                RexError::new(
                    "session_not_found",
                    format!("no Pohunek session has the Rex id {session_id}"),
                )
            })?;
        Self::model_of(&inventory.sessions, &pohunek_id)
    }

    /// One Rex session, from a session list the caller already read.
    fn model_of(sessions: &[pohunek_rex::model::Session], pohunek_id: &str) -> RexResult<Model> {
        let nodes = pohunek_rex::tree::forest(sessions);
        let node = pohunek_rex::tree::node_of(&nodes, pohunek_id).ok_or_else(|| {
            RexError::new(
                "session_not_found",
                format!("Pohunek has no session {pohunek_id}"),
            )
        })?;
        let root_id = node.root().id.clone();
        let mut windows = Vec::new();
        for node in &nodes {
            if node.root().id != root_id {
                continue;
            }
            if !node.ancestors.is_empty() && !is_live(node.session) {
                continue;
            }
            windows.push(Window {
                id: format!("window:{}", crate::ids::window_uuid(&node.session.id)),
                label: window_label(node),
                block_id: format!("block:{}", crate::ids::block_uuid(&node.session.id)),
                title: node.session.display_name(),
                layer_id: format!("layer:{}", crate::ids::layer_uuid(&node.session.id)),
            });
        }
        let active_window = windows
            .first()
            .map(|window| window.id.clone())
            .unwrap_or_default();
        let root = node.root();
        Ok(Model {
            id: rex_session_id(&root_id),
            label: label(root),
            active_window,
            windows,
        })
    }

    pub async fn block_method(
        &self,
        session_id: &str,
        block_id: &str,
        method: &str,
        args: &Value,
        size: (u16, u16),
    ) -> RexResult<Value> {
        let block = self.block_session(session_id, block_id).await?;
        let pohunek_id = block.pohunek_id;
        match method {
            "title" => Ok(json!({ "title": "" })),
            "pwd" => Ok(json!({})),
            "program_status" => Ok(json!({ "records": [] })),
            "process" => Ok(json!({ "child": Value::Null, "foreground": Value::Null })),
            "set_theme" => Ok(json!({})),
            "size" => {
                let (columns, rows) = size;
                Ok(json!({
                    "columns": columns,
                    "rows": rows,
                    "cell_width_px": 8,
                    "cell_height_px": 16,
                    "owner": Value::Null,
                    "desired": [],
                }))
            }
            "format" => {
                let text = self.format(session_id, block_id).await?;
                Ok(json!({ "content": text }))
            }
            "write" => {
                let data = args.get("data").and_then(Value::as_str).unwrap_or("");
                let written = self
                    .write_without_stream(session_id, block_id, data.as_bytes())
                    .await?;
                Ok(json!({ "bytes_written": written }))
            }
            "resize" => {
                let (columns, rows) = dimensions(args)?;
                self.resize(session_id, block_id, columns, rows).await?;
                Ok(json!({}))
            }
            other => Err(RexError::method_not_found(&format!(
                "{TERMINAL_CREATOR}.{other} ({pohunek_id})"
            ))),
        }
    }

    pub async fn own_block(
        &self,
        session_id: &str,
        block_id: &str,
        mode: &str,
    ) -> RexResult<Value> {
        self.block_session(session_id, block_id).await?;
        if mode != "request" && mode != "take" && mode != "release" {
            return Err(RexError::new(
                "bad_request",
                format!("unknown own_block mode {mode}"),
            ));
        }
        Ok(json!({ "blocks": [{ "block_id": block_id }] }))
    }

    pub async fn open_data(
        &self,
        session_id: &str,
        block_id: &str,
        size: Option<(u16, u16)>,
    ) -> RexResult<(Source, Option<(u16, u16)>)> {
        let block = self.block_session(session_id, block_id).await?;
        let pohunek_id = block.pohunek_id;
        // A client that has not sized the block keeps the session's current
        // size: the daemon resizes the PTY to whatever the attach asks for, so
        // a read-only capture must not ask for a smaller one.
        let requested = size.or(block.size);
        let dimensions = requested
            .map(|(cols, rows)| TerminalDimensions::new(cols.max(1), rows.max(1)))
            .transpose()
            .map_err(|error| RexError::new("bad_request", error.to_string()))?;
        let mut client = self.connect().await?;
        let attach = client
            .call::<SessionAttach>(SessionAttachParams {
                session_id: SessionId(pohunek_id.clone()),
                initial_dimensions: dimensions,
                origin_session_id: None,
                origin_daemon_id: None,
                origin_worker_id: None,
            })
            .await
            .map_err(fail)?;
        let stream =
            attach_raw_local_with_options(&self.socket, &attach.stream_id, Self::client_options())
                .await
                .map_err(fail)?;
        let stream: Box<dyn super::Stream> = match stream {
            pohunek_client::RawStream::Local(stream) => Box::new(stream),
            pohunek_client::RawStream::Remote(stream) => Box::new(stream),
            other => {
                drop(other);
                return Err(RexError::new(
                    "internal",
                    "the daemon opened an unknown attach transport",
                ));
            }
        };
        Ok((
            Source::Pohunek {
                stream,
                _control: Box::new(client),
            },
            requested,
        ))
    }

    /// Check that a block belongs to a session.
    pub async fn ensure_block(&self, session_id: &str, block_id: &str) -> RexResult<()> {
        self.block_session(session_id, block_id).await.map(|_| ())
    }

    /// Bytes typed without a data connection go through `session.input`.
    pub async fn write_without_stream(
        &self,
        session_id: &str,
        block_id: &str,
        data: &[u8],
    ) -> RexResult<usize> {
        let pohunek_id = self.block_session(session_id, block_id).await?.pohunek_id;
        let text = String::from_utf8_lossy(data).to_string();
        let mut client = self.connect().await?;
        client
            .call::<pohunek_client::protocol::method::SessionInput>(
                pohunek_client::protocol::SessionInputParams {
                    session_id: SessionId(pohunek_id),
                    text,
                    wait: None,
                },
            )
            .await
            .map_err(fail)?;
        Ok(data.len())
    }

    pub async fn resize(
        &self,
        session_id: &str,
        block_id: &str,
        cols: u16,
        rows: u16,
    ) -> RexResult<()> {
        let pohunek_id = self.block_session(session_id, block_id).await?.pohunek_id;
        let mut client = self.connect().await?;
        client
            .call::<SessionResize>(SessionResizeParams {
                session_id: SessionId(pohunek_id),
                cols: cols.max(1),
                rows: rows.max(1),
            })
            .await
            .map_err(fail)?;
        Ok(())
    }

    async fn format(&self, session_id: &str, block_id: &str) -> RexResult<String> {
        let pohunek_id = self.block_session(session_id, block_id).await?.pohunek_id;
        let params = SessionReadParams::new(SessionId(pohunek_id), None, Some(200), None)
            .map_err(|error| RexError::new("bad_request", error.to_string()))?;
        let mut client = self.connect().await?;
        let read = client.call::<SessionRead>(params).await.map_err(fail)?;
        Ok(read.text)
    }

    /// The Pohunek session behind a Rex block, after checking the IDs line up.
    async fn block_session(&self, session_id: &str, block_id: &str) -> RexResult<BlockRef> {
        let uuid = block_id.strip_prefix("block:").ok_or_else(|| {
            RexError::new(
                "bad_request",
                format!("block id {block_id} is not a Rex block id"),
            )
        })?;
        let inventory = self.inventory().await?;
        let sessions = inventory.sessions;
        let pohunek_id = sessions
            .iter()
            .find(|session| crate::ids::block_uuid(&session.id) == uuid)
            .map(|session| session.id.clone())
            .ok_or_else(|| RexError::new("not_found", format!("no block {block_id}")))?;
        let model = Self::model_of(&sessions, &pohunek_id)?;
        let session_uuid = pohunek_session_id(session_id)?;
        if crate::ids::session_uuid(
            pohunek_rex::tree::forest(&sessions)
                .iter()
                .find(|node| node.session.id == pohunek_id)
                .map(|node| node.root().id.as_str())
                .unwrap_or(pohunek_id.as_str()),
        ) != session_uuid
        {
            return Err(RexError::new(
                "not_found",
                format!("block {block_id} is not in session {session_id}"),
            ));
        }
        if !model
            .windows
            .iter()
            .any(|window| window.block_id == block_id)
        {
            return Err(RexError::new("not_found", format!("no block {block_id}")));
        }
        Ok(BlockRef {
            size: inventory.sizes.get(&pohunek_id).copied(),
            pohunek_id,
        })
    }
}

/// A Pohunek session id as a Rex session id.
pub fn rex_session_id(pohunek_id: &str) -> String {
    format!("session:{}", crate::ids::session_uuid(pohunek_id))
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

/// The Pohunek id a Rex session id names.
fn pohunek_session_id(session_id: &str) -> RexResult<&str> {
    session_id.strip_prefix("session:").ok_or_else(|| {
        RexError::new(
            "bad_request",
            format!("session id {session_id} is not a Rex session id"),
        )
    })
}

/// The label of a Rex session: the owner's name and the short id.
fn label(session: &pohunek_rex::model::Session) -> String {
    format!("{} [{}]", session.display_name(), session.short_id())
}

/// The label of a Rex window: `"<parent> › <child>"` for a child, the name for
/// a root.
fn window_label(node: &pohunek_rex::tree::Node<'_>) -> String {
    match node.parent() {
        Some(parent) => format!(
            "{} › {}",
            parent.display_name(),
            node.session.display_name()
        ),
        None => node.session.display_name(),
    }
}

/// A session that still has a screen worth showing.
fn is_live(session: &pohunek_rex::model::Session) -> bool {
    matches!(session.state.as_str(), "running" | "starting")
}

fn fail(error: impl std::fmt::Display) -> RexError {
    RexError::new("internal", error.to_string())
}

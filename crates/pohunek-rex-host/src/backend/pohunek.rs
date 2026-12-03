//! Real Pohunek sessions behind the Rex host protocol (gate G2).
//!
//! A Rex session is a Pohunek root (`session.list` with `top_level`). A Rex
//! window is the root or one of its descendants, from the tree logic of
//! `crates/pohunek-rex`'s `tree.rs`, reused as a path dependency. Each window
//! holds one block, and the block's data connection is a raw Pohunek attach.
//!
//! Nothing here reads the session list on a request: [`Pohunek::fetch`] is the
//! one read, and the catalogue keeps it. A block method answers its constant
//! answer from what the snapshot already says, and every call that must reach the
//! daemon takes the Pohunek id the snapshot gave. The one filtered list is
//! [`Pohunek::block_size`], which asks for a single session's PTY size when a
//! data stream opens, on the data task: a size from the snapshot could be a
//! refresh behind a resize, and an attach that carries it moves the PTY back.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use pohunek_client::protocol::method::{SessionAttach, SessionList, SessionRead, SessionResize};
use pohunek_client::protocol::{
    SessionAttachParams, SessionId, SessionListFilter, SessionListParams, SessionReadParams,
    SessionResizeParams, SessionState, TerminalDimensions,
};
use pohunek_client::{attach_raw_local_with_options, Client, ClientOptions, OriginSource};
use serde_json::{json, Value};

use super::{no_ports, Entry, Model, RexError, RexResult, Source, Window};
use crate::catalogue::{BlockRef, Fetched};

/// The size a block reports when the daemon cannot tell.
const DEFAULT_SIZE: (u16, u16) = (80, 24);

/// One Pohunek daemon, reached over its local socket.
pub struct Pohunek {
    socket: PathBuf,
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
        // The origin markers are optional; the daemon attributes the caller by
        // its kernel-attested peer. That peer limits attach and input to the
        // bridge's own Pohunek subtree only while the bridge runs inside one, so
        // a deployment must map a Rex client to Pohunek rights instead of
        // relying on where the bridge sits (docs/spike-d.md, Recommendation 3).
        ClientOptions::default().with_origin_source(OriginSource::Omitted)
    }

    async fn connect(&self) -> RexResult<Client> {
        Client::connect_local_with_options(&self.socket, Self::client_options())
            .await
            .map_err(fail)
    }

    /// One read of the daemon's session list, as a snapshot the catalogue keeps.
    pub async fn fetch(&self) -> RexResult<Fetched> {
        let mut client = self.connect().await?;
        let infos = client
            .call::<SessionList>(SessionListParams {
                filters: Vec::new(),
                limit: None,
                cursor: None,
            })
            .await
            .map_err(fail)?;
        let listed = infos.len();
        let mut sessions = Vec::with_capacity(listed);
        let mut sizes = HashMap::with_capacity(listed);
        for info in infos {
            let id = info.id.0.clone();
            let size = (info.cols, info.rows);
            if size.0 > 0 && size.1 > 0 {
                sizes.insert(id.clone(), size);
            }
            let value = serde_json::to_value(&info).map_err(fail)?;
            let session: pohunek_rex::model::Session =
                serde_json::from_value(value).map_err(fail)?;
            sessions.push(session);
        }

        Ok(fetched_from(sessions, sizes, listed))
    }

    /// The reporting half of the admission gate: the pids of the sessions the
    /// daemon still holds a process for.
    ///
    /// Read straight from the daemon: the gate decides who may connect, and a
    /// snapshot a moment behind must not decide that.
    pub async fn live_pids(&self) -> RexResult<Vec<u32>> {
        let mut client = self.connect().await?;
        let infos = client
            .call::<SessionList>(SessionListParams {
                filters: Vec::new(),
                limit: None,
                cursor: None,
            })
            .await
            .map_err(fail)?;
        Ok(infos
            .into_iter()
            .filter(|info| !is_finished(info.state))
            .map(|info| info.pid)
            .collect())
    }

    /// One terminal block method.
    ///
    /// The answers the bridge gives without reading the daemon are answered
    /// from the snapshot's own block, so a client polling the five status
    /// methods costs no round trip.
    pub async fn block_method(
        &self,
        block: &BlockRef,
        method: &str,
        _args: &Value,
    ) -> RexResult<Value> {
        match method {
            "title" => Ok(json!({ "title": "" })),
            "pwd" => Ok(json!({})),
            "program_status" => Ok(json!({ "records": [] })),
            "process" => Ok(json!({ "child": Value::Null, "foreground": Value::Null })),
            // The bridge cannot read the listening sockets of the programs in a
            // Pohunek session, and the schema has a value for exactly that.
            "ports" => Ok(no_ports()),
            "set_theme" => Ok(json!({})),
            "size" => {
                let (columns, rows) = block.size.unwrap_or(DEFAULT_SIZE);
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
                let text = self.format(&block.pohunek_id).await?;
                Ok(json!({ "content": text }))
            }
            other => Err(RexError::method_not_found(&format!(
                "{}.{other} ({})",
                super::TERMINAL_CREATOR,
                block.pohunek_id
            ))),
        }
    }

    /// The size the session's PTY has now, read from the daemon.
    ///
    /// One filtered list, so it costs the daemon's walk and not the whole list.
    /// It is asked once per data stream, on the data task.
    pub async fn block_size(&self, pohunek_id: &str) -> RexResult<Option<(u16, u16)>> {
        let mut client = self.connect().await?;
        let infos = client
            .call::<SessionList>(SessionListParams {
                filters: vec![SessionListFilter::Id(pohunek_id.to_string())],
                limit: None,
                cursor: None,
            })
            .await
            .map_err(fail)?;
        Ok(infos
            .iter()
            .find(|info| info.id.0 == pohunek_id)
            .map(|info| (info.cols, info.rows))
            .filter(|(cols, rows)| *cols > 0 && *rows > 0))
    }

    /// Open the bytes of one block's data connection.
    ///
    /// `dimensions` is the size the PTY has now, read a moment ago, and never a
    /// size from the snapshot: attaching resizes the PTY (`attach_snapshot`), so
    /// a stale size here would move every client's terminal back to it. When the
    /// size could not be read the attach carries none, and the worker keeps the
    /// geometry it already has.
    pub async fn open_data(
        &self,
        block: &BlockRef,
        dimensions: Option<(u16, u16)>,
    ) -> RexResult<Source> {
        let dimensions = dimensions
            .map(|(cols, rows)| TerminalDimensions::new(cols.max(1), rows.max(1)))
            .transpose()
            .map_err(|error| RexError::new("bad_request", error.to_string()))?;
        let _ = block;
        let mut client = self.connect().await?;
        let attach = client
            .call::<SessionAttach>(SessionAttachParams {
                session_id: SessionId(block.pohunek_id.clone()),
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
        Ok(Source::Pohunek {
            stream,
            _control: Box::new(client),
        })
    }

    /// Bytes typed without a data connection go through `session.input`.
    pub async fn write_without_stream(&self, block: &BlockRef, data: &[u8]) -> RexResult<usize> {
        let text = String::from_utf8_lossy(data).to_string();
        let mut client = self.connect().await?;
        client
            .call::<pohunek_client::protocol::method::SessionInput>(
                pohunek_client::protocol::SessionInputParams {
                    session_id: SessionId(block.pohunek_id.clone()),
                    text,
                    wait: None,
                },
            )
            .await
            .map_err(fail)?;
        Ok(data.len())
    }

    pub async fn resize(&self, block: &BlockRef, cols: u16, rows: u16) -> RexResult<()> {
        let mut client = self.connect().await?;
        client
            .call::<SessionResize>(SessionResizeParams {
                session_id: SessionId(block.pohunek_id.clone()),
                cols: cols.max(1),
                rows: rows.max(1),
            })
            .await
            .map_err(fail)?;
        Ok(())
    }

    async fn format(&self, pohunek_id: &str) -> RexResult<String> {
        let params =
            SessionReadParams::new(SessionId(pohunek_id.to_string()), None, Some(200), None)
                .map_err(|error| RexError::new("bad_request", error.to_string()))?;
        let mut client = self.connect().await?;
        let read = client.call::<SessionRead>(params).await.map_err(fail)?;
        Ok(read.text)
    }
}

/// The Rex model of one Pohunek session: the root and the live sessions under
/// it, as windows.
fn model_of(nodes: &[pohunek_rex::tree::Node<'_>], pohunek_id: &str) -> Model {
    let node = pohunek_rex::tree::node_of(nodes, pohunek_id);
    let root_id = node.map(|node| node.root().id.clone());
    let mut windows = Vec::new();
    for node in nodes {
        if Some(&node.root().id) != root_id.as_ref() {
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
    Model {
        id: root_id.map(|id| rex_session_id(&id)).unwrap_or_default(),
        label: node.map(|node| label(node.root())).unwrap_or_default(),
        active_window,
        windows,
    }
}

/// Build the snapshot source from one read of the daemon's list.
fn fetched_from(
    sessions: Vec<pohunek_rex::model::Session>,
    sizes: HashMap<String, (u16, u16)>,
    listed: usize,
) -> Fetched {
    let mut listed_sessions = Vec::new();
    let mut models = Vec::new();
    let mut blocks = HashMap::new();
    let nodes = pohunek_rex::tree::forest(&sessions);
    for root in nodes.iter().filter(|node| node.ancestors.is_empty()) {
        let session_id = rex_session_id(&root.session.id);
        models.push(model_of(&nodes, root.session.id.as_str()));
        // One window is one Pohunek session: the root, and every live session
        // under it. A stopped child has no screen, so it has no block, and the
        // bridge would have shown the same thing before.
        for node in nodes.iter().filter(|node| {
            node.root().id == root.session.id
                && (node.ancestors.is_empty() || is_live(node.session))
        }) {
            let pohunek_id = node.session.id.clone();
            blocks.insert(
                format!("block:{}", crate::ids::block_uuid(&pohunek_id)),
                BlockRef {
                    size: sizes.get(&pohunek_id).copied(),
                    pohunek_id,
                    session_id: session_id.clone(),
                },
            );
        }
        if is_live(root.session) {
            listed_sessions.push(Entry {
                id: session_id,
                label: label(root.session),
            });
        }
    }
    Fetched {
        sessions: listed_sessions,
        models,
        blocks,
        listed,
    }
}

/// A Pohunek session id as a Rex session id.
pub fn rex_session_id(pohunek_id: &str) -> String {
    format!("session:{}", crate::ids::session_uuid(pohunek_id))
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

/// Whether a session state means the session is over and its process is gone.
/// Such a session stays in the daemon's list, so its pid must not count as a
/// live scope of the admission gate.
fn is_finished(state: SessionState) -> bool {
    matches!(state, SessionState::Done | SessionState::Failed)
}

fn fail(error: impl std::fmt::Display) -> RexError {
    RexError::new("internal", error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_done_and_failed_count_as_finished() {
        assert!(is_finished(SessionState::Done));
        assert!(is_finished(SessionState::Failed));
        assert!(!is_finished(SessionState::Starting));
        assert!(!is_finished(SessionState::Running));
        assert!(!is_finished(SessionState::Stopped));
    }

    fn session(id: &str, state: &str, spawned_by: Option<&str>) -> pohunek_rex::model::Session {
        let mut value = serde_json::json!({
            "id": id,
            "agent": "codex",
            "name": id,
            "state": state,
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        });
        if let Some(parent) = spawned_by {
            value["spawned_by"] = serde_json::json!({ "session_id": parent });
        }
        serde_json::from_value(value).expect("a session")
    }

    /// A daemon read becomes the snapshot the bridge answers from: the live
    /// roots are listed, every root is modelled, and each window's block points
    /// at the Pohunek session with the size the daemon reported.
    #[test]
    fn a_read_becomes_the_sessions_and_the_blocks() {
        let live = "s-live";
        let child = "s-child";
        let stopped_child = "s-child-stopped";
        let stopped = "s-stopped";
        let sizes = HashMap::from([
            (live.to_string(), (120u16, 40u16)),
            (child.to_string(), (100, 30)),
            (stopped.to_string(), (80, 24)),
        ]);
        let fetched = fetched_from(
            vec![
                session(live, "running", None),
                session(child, "running", Some(live)),
                session(stopped_child, "stopped", Some(live)),
                session(stopped, "stopped", None),
            ],
            sizes,
            4,
        );

        assert_eq!(fetched.listed, 4);
        let listed: Vec<&str> = fetched
            .sessions
            .iter()
            .map(|entry| entry.id.as_str())
            .collect();
        assert_eq!(
            listed,
            vec![rex_session_id(live).as_str()],
            "only a live root is listed"
        );

        let live_session = rex_session_id(live);
        let live_block = format!("block:{}", crate::ids::block_uuid(live));
        let child_block = format!("block:{}", crate::ids::block_uuid(child));
        let stopped_block = format!("block:{}", crate::ids::block_uuid(stopped));
        let hidden_block = format!("block:{}", crate::ids::block_uuid(stopped_child));

        let model = fetched
            .models
            .iter()
            .find(|model| model.id == live_session)
            .expect("the live root is modelled");
        let windows: Vec<&str> = model
            .windows
            .iter()
            .map(|window| window.block_id.as_str())
            .collect();
        assert_eq!(
            windows,
            vec![live_block.as_str(), child_block.as_str()],
            "a live child is a window and a stopped one is not"
        );

        let block = fetched.blocks.get(&live_block).expect("the root block");
        assert_eq!(block.pohunek_id, live);
        assert_eq!(block.session_id, live_session);
        assert_eq!(block.size, Some((120, 40)));
        let block = fetched.blocks.get(&child_block).expect("the child block");
        assert_eq!(
            block.pohunek_id, child,
            "a window carries the Pohunek session it is"
        );
        assert_eq!(block.session_id, live_session, "under the root's session");
        assert!(
            !fetched.blocks.contains_key(&hidden_block),
            "a stopped child has no block"
        );

        // A stopped root is not listed, but its block stays: a client that holds
        // the window can still read and attach to it.
        assert!(
            fetched
                .models
                .iter()
                .any(|model| model.id == rex_session_id(stopped)),
            "a stopped root is modelled"
        );
        let block = fetched
            .blocks
            .get(&stopped_block)
            .expect("the stopped root's block");
        assert_eq!(block.pohunek_id, stopped);
        assert_eq!(block.size, Some((80, 24)));
    }

    /// A size the daemon does not report stays `None`, so a client is shown the
    /// default instead of a made-up one.
    #[test]
    fn a_block_without_a_reported_size_has_none() {
        let fetched = fetched_from(vec![session("s-one", "running", None)], HashMap::new(), 1);
        let block = fetched.blocks.values().next().expect("one block");
        assert_eq!(block.size, None);
    }
}

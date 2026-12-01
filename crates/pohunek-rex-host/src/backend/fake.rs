//! The fixed fake session of gate G1: no Pohunek yet.
//!
//! One session, one window, one terminal block. The block's screen is the text
//! the data channel replays, so `format` never disagrees with what a client
//! that opens the data channel receives.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::{json, Value};

use super::{no_ports, Entry, Model, RexError, RexResult, Source, Window, TERMINAL_CREATOR};
use crate::catalogue::{BlockRef, Fetched};
use crate::ids;

/// The text the data channel sends after the snapshot, and what `format` reads.
pub const SCREEN: &str = "hello from pohunek";
/// The label of the fake session.
pub const LABEL: &str = "pohunek spike";

/// The size the fake terminal reports until a client sizes it.
const DEFAULT_SIZE: (u16, u16) = (80, 24);

/// The fake session's IDs, derived once from fixed seeds.
pub struct Fake {
    session_id: String,
    window_id: String,
    block_id: String,
    layer_id: String,
    size: Mutex<(u16, u16)>,
    screen: String,
    /// How many times the bridge read or checked something, so a test can see
    /// that a request did not ask the source at all.
    #[cfg(test)]
    calls: Mutex<HashMap<&'static str, usize>>,
    /// How long one read or check takes, so a test can see which calls the
    /// request lane still makes.
    #[cfg(test)]
    delay: Mutex<Option<std::time::Duration>>,
    /// Sessions a test added after the first read.
    #[cfg(test)]
    added: Mutex<Vec<(Model, BlockRef)>>,
}

impl Fake {
    pub fn new(screen: impl Into<String>) -> Self {
        let seed = "pohunek-spike";
        Self {
            session_id: format!("session:{}", ids::session_uuid(seed)),
            window_id: format!("window:{}", ids::window_uuid(seed)),
            block_id: format!("block:{}", ids::block_uuid(seed)),
            layer_id: format!("layer:{}", ids::layer_uuid(seed)),
            size: Mutex::new(DEFAULT_SIZE),
            screen: screen.into(),
            #[cfg(test)]
            calls: Mutex::new(HashMap::new()),
            #[cfg(test)]
            delay: Mutex::new(None),
            #[cfg(test)]
            added: Mutex::new(Vec::new()),
        }
    }

    /// Count one call of the named kind, so a test can see what the bridge
    /// asked the source for.
    #[cfg(test)]
    fn note(&self, name: &'static str) {
        *self
            .calls
            .lock()
            .expect("fake calls")
            .entry(name)
            .or_insert(0) += 1;
    }

    /// How long one read takes, so a test can see which calls the request lane
    /// still makes.
    #[cfg(test)]
    async fn slow_down(&self) {
        let delay = *self.delay.lock().expect("fake delay");
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
    }

    /// How many calls of the named kind the bridge made.
    #[cfg(test)]
    pub fn calls(&self, name: &'static str) -> usize {
        *self
            .calls
            .lock()
            .expect("fake calls")
            .get(name)
            .unwrap_or(&0)
    }

    /// Make every read and check of the fake take this long.
    #[cfg(test)]
    pub fn set_delay(&self, delay: std::time::Duration) {
        *self.delay.lock().expect("fake delay") = Some(delay);
    }

    /// Add a session the next read reports, so a test can watch what the
    /// bridge does when the tree grows.
    #[cfg(test)]
    pub fn add_session(&self, session_id: &str, block_id: &str) {
        let model = Model {
            id: session_id.to_string(),
            label: session_id.to_string(),
            active_window: format!("window:{session_id}"),
            windows: vec![Window {
                id: format!("window:{session_id}"),
                label: "added".to_string(),
                block_id: block_id.to_string(),
                title: "added".to_string(),
                layer_id: format!("layer:{session_id}"),
            }],
        };
        let block = BlockRef {
            pohunek_id: block_id.to_string(),
            session_id: session_id.to_string(),
            size: None,
        };
        self.added.lock().expect("fake added").push((model, block));
    }

    /// Move the fake PTY's size, the way a program behind it does for a resize:
    /// the next read reports it, so a test can watch a change that is only a
    /// block's.
    #[cfg(test)]
    pub fn set_size(&self, columns: u16, rows: u16) {
        *self.size.lock().expect("fake size") = (columns, rows);
    }

    /// Rename a session a test added, so a test can watch what the bridge does
    /// when a session changes without the tree growing.
    #[cfg(test)]
    pub fn rename(&self, session_id: &str, label: &str) {
        for (model, _) in self.added.lock().expect("fake added").iter_mut() {
            if model.id == session_id {
                model.label = label.to_string();
            }
        }
    }

    /// Forget the calls counted so far.
    #[cfg(test)]
    pub fn clear_calls(&self) {
        self.calls.lock().expect("fake calls").clear();
    }

    /// The one session this fake always lists, so a test can name it.
    #[cfg(test)]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn sessions(&self) -> Vec<Entry> {
        vec![Entry {
            id: self.session_id.clone(),
            label: LABEL.to_string(),
        }]
    }

    /// The fake session has no process: no live Pohunek session blocks the
    /// admission gate's shared-scope check in fake mode.
    pub fn live_session_pids(&self) -> Vec<u32> {
        Vec::new()
    }

    /// The one read the catalogue stores: the session, its window, its block.
    pub async fn fetch(&self) -> RexResult<Fetched> {
        #[cfg(test)]
        {
            self.note("fetch");
            self.slow_down().await;
        }
        let fetched = Fetched {
            sessions: self.sessions(),
            models: vec![self.model()],
            blocks: HashMap::from([(
                self.block_id.clone(),
                BlockRef {
                    pohunek_id: self.block_id.clone(),
                    session_id: self.session_id.clone(),
                    size: Some(*self.size.lock().expect("fake size")),
                },
            )]),
            listed: 1,
        };
        Ok(self.with_added(fetched))
    }

    /// The same read with the sessions a test added, so a test can watch what
    /// the bridge does when the tree grows.
    fn with_added(&self, fetched: Fetched) -> Fetched {
        #[cfg(test)]
        {
            let Fetched {
                sessions,
                models,
                mut blocks,
                listed,
            } = fetched;
            let mut sessions = sessions;
            let mut models = models;
            for (model, block) in self.added.lock().expect("fake added").iter() {
                sessions.push(Entry {
                    id: model.id.clone(),
                    label: model.label.clone(),
                });
                models.push(model.clone());
                blocks.insert(
                    model.windows.first().expect("a window").block_id.clone(),
                    block.clone(),
                );
            }
            Fetched {
                sessions,
                models,
                blocks,
                listed,
            }
        }
        #[cfg(not(test))]
        {
            fetched
        }
    }

    /// The fake session, without checking the id: the catalogue already holds
    /// exactly this one.
    fn model(&self) -> Model {
        Model {
            id: self.session_id.clone(),
            label: LABEL.to_string(),
            active_window: self.window_id.clone(),
            windows: vec![Window {
                id: self.window_id.clone(),
                label: "spike".to_string(),
                block_id: self.block_id.clone(),
                title: LABEL.to_string(),
                layer_id: self.layer_id.clone(),
            }],
        }
    }

    pub fn block_method(&self, block_id: &str, method: &str, args: &Value) -> RexResult<Value> {
        #[cfg(test)]
        self.note("block_method");
        let block_id = block_id.to_string();
        match method {
            "title" => Ok(json!({ "title": LABEL })),
            "pwd" => Ok(json!({ "pwd": "file:///" })),
            "program_status" => Ok(json!({ "records": [] })),
            "process" => Ok(json!({ "child": Value::Null, "foreground": Value::Null })),
            "ports" => Ok(no_ports()),
            "set_theme" => Ok(json!({})),
            "size" => {
                let (columns, rows) = *self.size.lock().expect("fake size");
                Ok(json!({
                    "columns": columns,
                    "rows": rows,
                    "cell_width_px": 8,
                    "cell_height_px": 16,
                    "owner": Value::Null,
                    "desired": [],
                }))
            }
            "format" => Ok(json!({ "content": self.screen })),
            "write" => {
                let data = args.get("data").and_then(Value::as_str).unwrap_or("");
                Ok(json!({ "bytes_written": data.len() }))
            }
            other => Err(RexError::method_not_found(&format!(
                "{TERMINAL_CREATOR}.{other} ({block_id})"
            ))),
        }
    }

    /// The size the fake PTY has now, the way a daemon reports its own.
    pub fn block_size(&self, block_id: &str) -> Option<(u16, u16)> {
        let _ = block_id;
        Some(*self.size.lock().expect("fake size"))
    }

    /// An attach: the geometry it carries becomes the PTY's, and an attach that
    /// carries none leaves the PTY alone, exactly as `session.attach` documents.
    pub fn open_data(&self, block_id: &str, dimensions: Option<(u16, u16)>) -> RexResult<Source> {
        #[cfg(test)]
        self.note("open_data");
        let _ = block_id;
        let mut size = self.size.lock().expect("fake size");
        if let Some(dimensions) = dimensions {
            *size = (dimensions.0.max(1), dimensions.1.max(1));
        }
        Ok(Source::Script {
            text: self.screen.clone(),
        })
    }

    pub fn write_without_stream(&self, block_id: &str, data: &[u8]) -> RexResult<usize> {
        #[cfg(test)]
        self.note("write_without_stream");
        let _ = block_id;
        Ok(data.len())
    }

    pub fn resize(&self, block_id: &str, cols: u16, rows: u16) -> RexResult<()> {
        #[cfg(test)]
        self.note("resize");
        let _ = block_id;
        *self.size.lock().expect("fake size") = (cols, rows);
        Ok(())
    }
}

//! The fixed fake session of gate G1: no Pohunek yet.
//!
//! One session, one window, one terminal block. The block's screen is the text
//! the data channel replays, so `format` never disagrees with what a client
//! that opens the data channel receives.

use std::sync::Mutex;

use serde_json::{json, Value};

use super::{no_ports, Entry, Model, RexError, RexResult, Source, Window, TERMINAL_CREATOR};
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
        }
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

    pub fn model(&self, session_id: &str) -> RexResult<Model> {
        self.check_session(session_id)?;
        Ok(Model {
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
        })
    }

    pub fn block_method(
        &self,
        session_id: &str,
        block_id: &str,
        method: &str,
        args: &Value,
    ) -> RexResult<Value> {
        self.check_block(session_id, block_id)?;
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
                "{TERMINAL_CREATOR}.{other}"
            ))),
        }
    }

    pub fn own_block(&self, session_id: &str, block_id: &str, mode: &str) -> RexResult<Value> {
        self.check_block(session_id, block_id)?;
        if mode != "request" && mode != "take" && mode != "release" {
            return Err(RexError::new(
                "bad_request",
                format!("unknown own_block mode {mode}"),
            ));
        }
        Ok(json!({ "blocks": [{ "block_id": self.block_id }] }))
    }

    pub fn open_data(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> RexResult<(Source, Option<(u16, u16)>)> {
        self.check_block(session_id, block_id)?;
        Ok((
            Source::Script {
                text: self.screen.clone(),
            },
            Some(*self.size.lock().expect("fake size")),
        ))
    }

    pub fn ensure_block(&self, session_id: &str, block_id: &str) -> RexResult<()> {
        self.check_block(session_id, block_id)
    }

    pub fn write_without_stream(
        &self,
        session_id: &str,
        block_id: &str,
        data: &[u8],
    ) -> RexResult<usize> {
        self.check_block(session_id, block_id)?;
        Ok(data.len())
    }

    pub fn resize(&self, session_id: &str, block_id: &str, cols: u16, rows: u16) -> RexResult<()> {
        self.check_block(session_id, block_id)?;
        *self.size.lock().expect("fake size") = (cols, rows);
        Ok(())
    }

    fn check_session(&self, session_id: &str) -> RexResult<()> {
        if session_id != self.session_id {
            return Err(RexError::new(
                "session_not_found",
                format!("no session {session_id}"),
            ));
        }
        Ok(())
    }

    fn check_block(&self, session_id: &str, block_id: &str) -> RexResult<()> {
        self.check_session(session_id)?;
        if block_id != self.block_id {
            return Err(RexError::new("not_found", format!("no block {block_id}")));
        }
        Ok(())
    }
}

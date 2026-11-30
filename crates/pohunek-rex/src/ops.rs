//! The ops the Lua module applies, and their one source of truth: this crate.
//!
//! Lua compares no labels of its own; it applies the op it is given, with the
//! strings Rust built.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::Session;
use crate::tree::Node;

/// What an attach pane runs: `pohunek attach <id>`.
///
/// `pohunek` is a bare name, looked up on the Rex server's PATH, which is also
/// the form a Rex resume rule matches.
pub fn attach_argv(session: &Session) -> Vec<String> {
    vec![
        "pohunek".to_string(),
        "attach".to_string(),
        session.id.clone(),
    ]
}

/// The Rex label of a Pohunek root: `"<display name> [<short id>]"`.
pub fn session_label(root: &Session) -> String {
    format!("{} [{}]", root.display_name(), root.short_id())
}

/// The Rex label of a child window:
/// `"<parent display name> › <child display name> [<child short id>]"`.
pub fn child_label(parent: &Session, child: &Session) -> String {
    format!(
        "{} › {} [{}]",
        parent.display_name(),
        child.display_name(),
        child.short_id()
    )
}

/// The `rex_session_id` the module replaces with the id `session.create`
/// answered, because that op has no id yet when this crate builds it.
pub const CREATED: &str = "$created";

/// The one `state` a session must have to get a window of its own.
///
/// `pohunek session list --json` reported `running`, `stopped` and `failed` on
/// 2026-11-30 (34, 107 and 56 of 197 sessions), and only `running` is live; a
/// value this list does not name is not live either.
const LIVE_STATE: &str = "running";

/// One step for the Lua module to apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "op")]
pub enum Op {
    CreateSession {
        label: String,
        window_label: String,
        argv: Vec<String>,
    },
    FocusOrNewWindow {
        rex_session_id: String,
        window_label: String,
        argv: Vec<String>,
    },
}

/// The op that brings `root` into Rex.
///
/// A Rex session whose label ends with the root's `[<short id>]` already shows
/// it, so the op focuses that session's window instead of opening a second one.
/// A child Pohunek session is opened through its root, so its window carries the
/// root's label.
pub fn open_root(root: &Session, rex_sessions: &[RexSession]) -> Op {
    let label = session_label(root);
    let argv = attach_argv(root);
    let suffix = format!("[{}]", root.short_id());
    match rex_sessions
        .iter()
        .find(|session| session.label.ends_with(&suffix))
    {
        Some(existing) => Op::FocusOrNewWindow {
            rex_session_id: existing.id.clone(),
            window_label: label,
            argv,
        },
        None => Op::CreateSession {
            label: label.clone(),
            window_label: label,
            argv,
        },
    }
}

/// The ops that bring `root` and everything live under it into Rex: the root's
/// session first, then one window per live descendant in tree order.
///
/// Every window of a descendant belongs to the root's Rex session, so its
/// `rex_session_id` is [`CREATED`]; the module fills in the id of the session the
/// first op just created or focused.
pub fn open_tree(root: &Session, nodes: &[Node<'_>], rex_sessions: &[RexSession]) -> Vec<Op> {
    let mut ops = vec![open_root(root, rex_sessions)];
    for node in live_descendants(root, nodes) {
        ops.push(window_op(root, node));
    }
    ops
}

/// The ops for `open <id>`: the root's session, then the target's own window
/// when it is not the root.
///
/// A child attaches in its root's Rex session, with a label that names its
/// parent, because one Pohunek tree is one Rex session.
pub fn open_target(root: &Session, target: &Node<'_>, rex_sessions: &[RexSession]) -> Vec<Op> {
    let mut ops = vec![open_root(root, rex_sessions)];
    if target.session.state == LIVE_STATE && target.session.id != root.id {
        ops.push(window_op(root, target));
    }
    ops
}

/// The window of one descendant: its `›` label and its attach command.
fn window_op(root: &Session, node: &Node<'_>) -> Op {
    Op::FocusOrNewWindow {
        rex_session_id: CREATED.to_string(),
        window_label: child_label(node.parent().unwrap_or(root), node.session),
        argv: attach_argv(node.session),
    }
}

/// The live sessions of `root`'s subtree, in tree order, without the root.
fn live_descendants<'a>(root: &Session, nodes: &'a [Node<'a>]) -> Vec<&'a Node<'a>> {
    nodes
        .iter()
        .filter(|node| {
            node.depth > 0 && node.session.state == LIVE_STATE && node.root().id == root.id
        })
        .collect()
}

/// One Rex session, as `rex.call("session.list")` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RexSession {
    pub id: String,
    pub label: String,
}

/// A Rex session entry before the tolerant field choice.
#[derive(Debug, Deserialize)]
struct RawRexSession {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

/// Reads the payload Lua passes on stdin: `{"rex_sessions": <session.list>}`.
///
/// The server answers `{"sessions": [{"session_id", "label"}]}`, as observed
/// against Rex 0.1.0-preview.25, and `{"sessions": {}}` when it has no sessions
/// at all. A bare array and an entry keyed `id` are accepted too, so a changed
/// shape does not break `open`. Entries without an id are left out.
pub fn parse_rex_sessions(payload: &Value) -> Result<Vec<RexSession>> {
    let value = payload
        .get("rex_sessions")
        .context("stdin JSON has no \"rex_sessions\" key")?;
    let entries: &[Value] = match value {
        Value::Array(entries) => entries,
        Value::Object(map) => match map.get("sessions") {
            Some(Value::Array(entries)) => entries,
            // An empty server prints an empty object where it prints an array.
            Some(Value::Object(empty)) if empty.is_empty() => &[],
            Some(other) => bail!("rex_sessions.sessions is {}, not an array", kind(other)),
            None => bail!("rex_sessions is an object without a \"sessions\" array"),
        },
        other => bail!("rex_sessions is {}, not an array or an object", kind(other)),
    };

    let mut sessions = Vec::with_capacity(entries.len());
    for entry in entries {
        let Ok(raw) = serde_json::from_value::<RawRexSession>(entry.clone()) else {
            continue;
        };
        let Some(id) = raw.id.or(raw.session_id).filter(|id| !id.is_empty()) else {
            continue;
        };
        sessions.push(RexSession {
            id,
            label: raw.label.unwrap_or_default(),
        });
    }
    Ok(sessions)
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> Session {
        serde_json::from_value(serde_json::json!({
            "id": "s-01M8NKXRNFVBF9C3BBB12HC0GW",
            "name": "rex-a1-probe",
            "agent": "shell",
            "state": "running",
        }))
        .expect("root session fixture parses")
    }

    #[test]
    fn a_rex_session_with_the_short_id_is_focused_and_a_missing_one_is_created() {
        let rex_sessions = parse_rex_sessions(&serde_json::json!({
            "rex_sessions": {
                "sessions": [
                    {"session_id": "session:other", "label": "work"},
                    {"session_id": "session:probe", "label": "rex-a1-probe [s-01M8NKXRNF]"},
                ],
            },
        }))
        .expect("rex session payload parses");

        assert_eq!(
            open_root(&root(), &rex_sessions),
            Op::FocusOrNewWindow {
                rex_session_id: "session:probe".to_string(),
                window_label: "rex-a1-probe [s-01M8NKXRNF]".to_string(),
                argv: vec![
                    "pohunek".to_string(),
                    "attach".to_string(),
                    "s-01M8NKXRNFVBF9C3BBB12HC0GW".to_string(),
                ],
            }
        );

        assert_eq!(
            open_root(&root(), &rex_sessions[..1]),
            Op::CreateSession {
                label: "rex-a1-probe [s-01M8NKXRNF]".to_string(),
                window_label: "rex-a1-probe [s-01M8NKXRNF]".to_string(),
                argv: vec![
                    "pohunek".to_string(),
                    "attach".to_string(),
                    "s-01M8NKXRNFVBF9C3BBB12HC0GW".to_string(),
                ],
            }
        );
    }
}

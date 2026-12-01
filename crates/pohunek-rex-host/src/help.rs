//! Hand-written discovery documents for the Rex host protocol.
//!
//! The bridge answers `help.all`, `GET /api/help` and `GET /llms.txt`. Every
//! description and schema here is written by hand for the methods the bridge
//! implements. The lab server's documents were the shape reference only; none
//! of their text is copied.

use serde_json::{json, Value};

use crate::backend::TERMINAL_CREATOR;

/// The `help.all` document: the methods the bridge answers, plus the terminal
/// block type with the block methods it provides.
pub fn document() -> Value {
    json!({
        "methods": methods(),
        "block_types": [terminal_type()],
    })
}

/// `GET /api/help`: the same document plus the HTTP paths.
pub fn http_document() -> Value {
    let mut document = document();
    document["http"] = json!({
        "help_path": "/api/help",
        "control_path": "/api/control",
        "data_path": "/api/data",
        "llms_txt_path": "/llms.txt",
    });
    document
}

/// `GET /llms.txt`: a short Markdown rendering of [`document`].
pub fn llms_txt() -> String {
    let mut text = String::new();
    text.push_str("# Pohunek as a Rex host (spike bridge)\n\n");
    text.push_str(
        "This server speaks the Rex control WebSocket (`rex.control.v1`) on \
         `/api/control`, the terminal data WebSocket (`rex.data.terminal.v1`) on \
         `/api/data`, and documents its methods here and in `/api/help`.\n\n",
    );
    text.push_str("## Methods\n\n");
    text.push_str("| Method | What it does |\n| --- | --- |\n");
    for method in methods() {
        let name = method["name"].as_str().unwrap_or_default();
        let description = method["description"].as_str().unwrap_or_default();
        text.push_str(&format!("| `{name}` | {description} |\n"));
    }
    text.push_str("\n## Block methods\n\n");
    text.push_str(&format!(
        "Blocks of the creator `{TERMINAL_CREATOR}` provide these methods:\n\n"
    ));
    text.push_str("| Method | What it does |\n| --- | --- |\n");
    for method in terminal_methods() {
        let name = method["name"].as_str().unwrap_or_default();
        let description = method["description"].as_str().unwrap_or_default();
        text.push_str(&format!("| `{name}` | {description} |\n"));
    }
    text.push_str(
        "\n## Notes\n\n\
         - A Rex session is one Pohunek root, labeled `\"<name> [<short id>]\"`.\n\
         - A Rex window is one Pohunek session of that root's tree, and holds one terminal block.\n\
         - `format` returns the block's screen as plain text.\n\
         - The data connection replays a captured terminal snapshot, then the live bytes.\n",
    );
    text
}

fn methods() -> Vec<Value> {
    vec![
        method(
            "help.all",
            "Describe every method of this server, including block methods.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({
                "type": "object",
                "properties": {
                    "methods": { "type": "array" },
                    "block_types": { "type": "array" }
                },
                "required": ["methods", "block_types"]
            }),
        ),
        method(
            "server.version",
            "Report the bridge version and the Rex API revision it speaks.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({
                "type": "object",
                "properties": {
                    "rex_version": { "type": "string" },
                    "platform": { "type": "string" },
                    "dirty": { "type": "boolean" },
                    "api_revision": { "type": "integer", "minimum": 0 },
                    "api_min_revision": { "type": "integer", "minimum": 0 }
                },
                "required": ["rex_version", "platform", "dirty"]
            }),
        ),
        method(
            "server.status",
            "Report the bridge's identity, session count and configuration, the way a client reads it before it records a host.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({ "type": "object" }),
        ),
        method(
            "server.whoami",
            "Report how the bridge identified this client: the admitted peer.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({ "type": "object" }),
        ),
        method(
            "hosts.list",
            "List the other Rex servers this one knows. This bridge knows none, so the list is empty and `hash` names that empty list.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({
                "type": "object",
                "properties": {
                    "hosts": { "type": "array" },
                    "hash": { "type": "string" }
                },
                "required": ["hosts", "hash"]
            }),
        ),
        method(
            "block_creator.list",
            "List the kinds of block this server can create, with their flavors and methods.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({
                "type": "object",
                "properties": { "creators": { "type": "array" } },
                "required": ["creators"]
            }),
        ),
        method(
            "client.key",
            "Type a key into a block, on the path where key bindings get the first chance at it. This bridge runs no scripts and has no configuration file, so nothing can be bound to a key: every key goes on to the block, encoded exactly as a `key` block event would be, and the answer reports `handled` false because no function took it. A key still part of a composition (a dead key or an input method preedit) writes nothing. `prefix` names the keys of a sequence that ends with this one; with nothing bound to a sequence only the last key reaches the block. The bytes go into the session through this client's own data stream, so a client without one is refused with `conflict`.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "block_id": {
                        "type": "string",
                        "description": "The block to type into. Defaults to the block of the window this client made active."
                    },
                    "key": { "type": "object" },
                    "prefix": {
                        "type": ["null", "array"],
                        "items": { "type": "string" }
                    }
                },
                "required": ["session_id", "key"],
                "additionalProperties": false
            }),
            json!({
                "type": "object",
                "properties": {
                    "handled": {
                        "type": "boolean",
                        "description": "True if a key binding took the key. This bridge has none, so it is always false and the block receives the key."
                    }
                },
                "required": ["handled"],
                "additionalProperties": false
            }),
        ),
        method(
            "client.keymap",
            "Report the actions and key bindings this server offers. The bridge offers none.",
            json!({ "type": "object" }),
            json!({
                "type": "object",
                "properties": {
                    "actions": { "type": "array" },
                    "bindings": { "type": "array" },
                    "config": { "type": "object" },
                    "diagnostics": { "type": "array" },
                    "modes": { "type": "object" }
                },
                "required": ["bindings", "diagnostics", "config"]
            }),
        ),
        method(
            "session.list",
            "List the sessions of this server, each with its label.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({
                "type": "object",
                "properties": {
                    "sessions": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "session_id": { "type": "string" },
                                "label": { "type": "string" }
                            },
                            "required": ["session_id", "label"]
                        }
                    }
                },
                "required": ["sessions"]
            }),
        ),
        method(
            "session.bootstrap",
            "Start events, list the sessions, and attach to one, in one request.",
            json!({
                "type": "object",
                "properties": {
                    "event_scope": { "type": "string" },
                    "attach_session_ids": { "type": "array" },
                    "preferred_session_id": { "type": "string" },
                    "data_tickets": { "type": "array" }
                },
                "required": ["event_scope"]
            }),
            json!({
                "type": "object",
                "properties": {
                    "client_id": { "type": "string" },
                    "server_status": { "type": "object" },
                    "attach_all": { "type": "object" },
                    "selected_session": { "type": ["null", "object"] },
                    "attached_sessions": { "type": ["null", "array"] },
                    "data_tickets": { "type": ["null", "array"] }
                },
                "required": ["client_id", "server_status", "attach_all", "selected_session"]
            }),
        ),
        method(
            "session.attach",
            "Attach to one session and return its current view.",
            json!({
                "type": "object",
                "properties": { "session_id": { "type": "string" } },
                "required": ["session_id"]
            }),
            json!({
                "type": "object",
                "properties": {
                    "client_id": { "type": "string" },
                    "view": view_schema()
                },
                "required": ["client_id", "view"]
            }),
        ),
        method(
            "session.focus_window",
            "Make a window active. Focus is client-local here: one Pohunek session is one Rex window, so the bridge keeps nothing to move.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "window_id": { "type": ["string", "null"] }
                },
                "required": ["session_id", "window_id"]
            }),
            json!({
                "type": "object",
                "properties": { "revision": { "type": "integer", "minimum": 0 } },
                "required": ["revision"]
            }),
        ),
        method(
            "session.focus_block",
            "Focus a block. Focus is client-local here: one Pohunek session is one Rex window, so the bridge keeps nothing to move.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "block_id": { "type": ["string", "null"] }
                },
                "required": ["session_id", "block_id"]
            }),
            json!({
                "type": "object",
                "properties": { "revision": { "type": "integer", "minimum": 0 } },
                "required": ["revision"]
            }),
        ),
        method(
            "block.event",
            "Send an input event to a block. A `focus` event is answered as a no-op. A `key` event is encoded into the bytes a program reads, following the terminal state the program asked for (application cursor keys, bracketed paste), and a `paste` event is written with the bracketed-paste markers when the program turned them on, with the control characters a terminal removes from a paste taken out so a pasted sequence cannot end the paste. `mouse` and `wheel` events reach the program only while it asks for mouse reporting; otherwise the click belongs to the client. The encoded bytes go into the session through this client's own data stream, which typing needs: a `session.input` write would append a carriage return and submit the line, so a client without a stream is refused with `conflict`.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "block_id": { "type": "string" },
                    "event": {
                        "type": "object",
                        "properties": {
                            "type": { "type": "string" },
                            "payload": {}
                        },
                        "required": ["type"]
                    }
                },
                "required": ["session_id", "block_id", "event"]
            }),
            json!({ "type": "object", "additionalProperties": false }),
        ),
        method(
            "session.view",
            "Return a session's windows, layers and blocks.",
            json!({
                "type": "object",
                "properties": { "session_id": { "type": "string" } },
                "required": ["session_id"]
            }),
            view_schema(),
        ),
        method(
            "session.list_blocks",
            "List every block of a session with where it is placed.",
            json!({
                "type": "object",
                "properties": { "session_id": { "type": "string" } },
                "required": ["session_id"]
            }),
            json!({
                "type": "object",
                "properties": {
                    "blocks": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "block_id": { "type": "string" },
                                "label": { "type": "string" },
                                "creator_name": { "type": "string" },
                                "flavor": { "type": "string" },
                                "placement": { "type": "string" },
                                "window_id": { "type": ["string", "null"] }
                            },
                            "required": ["block_id", "label", "creator_name", "flavor", "placement"]
                        }
                    }
                },
                "required": ["blocks"]
            }),
        ),
        method(
            "block.method",
            "Call one of a block's own methods and return its result.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "block_id": { "type": "string" },
                    "method": { "type": "string" },
                    "args": { "type": "object" }
                },
                "required": ["session_id", "block_id", "method"]
            }),
            json!({}),
        ),
        method(
            "session.describe_block",
            "Describe one block and the methods it provides.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "block_id": { "type": "string" }
                },
                "required": ["session_id", "block_id"]
            }),
            json!({
                "type": "object",
                "properties": {
                    "block": { "type": "object" },
                    "api": { "type": "object" }
                },
                "required": ["block"]
            }),
        ),
        method(
            "session.own_block",
            "Claim, take or release a block's size for this client.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "block_ids": { "type": "array" },
                    "mode": { "type": "string" }
                },
                "required": ["session_id"]
            }),
            json!({
                "type": "object",
                "properties": {
                    "blocks": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "block_id": { "type": "string" },
                                "owner": { "type": ["string", "null"] }
                            },
                            "required": ["block_id"]
                        }
                    }
                },
                "required": ["blocks"]
            }),
        ),
        method(
            "target.resolve",
            "Look up sessions, windows and blocks by ID, label or the end of an ID.",
            json!({
                "type": "object",
                "properties": {
                    "kinds": { "type": "array", "items": { "type": "string" } },
                    "queries": { "type": "array", "items": { "type": "string" } },
                    "context": { "type": "object" },
                    "scope": { "type": ["null", "object"] }
                },
                "required": ["kinds", "queries"]
            }),
            json!({
                "type": "object",
                "properties": {
                    "results": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "query": { "type": "string" },
                                "status": { "type": "string" },
                                "target": { "type": ["null", "object"] }
                            },
                            "required": ["query", "status"]
                        }
                    }
                },
                "required": ["results"]
            }),
        ),
        method(
            "data.connect",
            "Get a single-use ticket for a data connection to a block's terminal.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "block_id": { "type": "string" },
                    "data_ref_id": { "type": "string" },
                    "subprotocol": { "type": "string" }
                },
                "required": ["session_id", "block_id", "data_ref_id"]
            }),
            json!({
                "type": "object",
                "properties": {
                    "ticket": { "type": "string" },
                    "expires_in_ms": { "type": "integer", "minimum": 0 }
                },
                "required": ["ticket", "expires_in_ms"]
            }),
        ),
    ]
}

/// The block methods of the terminal creator, keyed by short name, the way
/// `session.describe_block` reports them.
pub fn terminal_api_methods() -> Value {
    let mut methods = serde_json::Map::new();
    for method in terminal_methods() {
        let Some(name) = method["name"].as_str() else {
            continue;
        };
        methods.insert(
            name.to_string(),
            json!({
                "description": method["description"],
                "input_schema": method["args_schema"],
                "output_schema": method["output_schema"],
            }),
        );
    }
    Value::Object(methods)
}

fn view_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "revision": { "type": "integer", "minimum": 0 },
            "session_id": { "type": "string" },
            "label": { "type": "string" },
            "active_window_id": { "type": ["string", "null"] },
            "windows": { "type": "array" }
        },
        "required": ["revision", "session_id"]
    })
}

fn method(name: &str, description: &str, input: Value, output: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "invoke": { "method": name },
        "input_schema": input,
        "output_schema": output,
    })
}

fn terminal_type() -> Value {
    json!({
        "creator": TERMINAL_CREATOR,
        "flavors": [format!("{TERMINAL_CREATOR}.shell")],
        "methods": terminal_methods(),
        "api": { "events": {} },
    })
}

fn terminal_methods() -> Vec<Value> {
    vec![
        block_method(
            "title",
            "The block's title, as the bridge labels it.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({
                "type": "object",
                "properties": { "title": { "type": "string" } },
                "required": ["title"]
            }),
        ),
        block_method(
            "pwd",
            "The block's working directory, when the bridge knows it.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({
                "type": "object",
                "properties": { "pwd": { "type": "string" } }
            }),
        ),
        block_method(
            "program_status",
            "The program status records of the block; the bridge reports none.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({
                "type": "object",
                "properties": { "records": { "type": "array" } },
                "required": ["records"]
            }),
        ),
        block_method(
            "process",
            "The processes of the block; the bridge reports none.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({ "type": "object" }),
        ),
        block_method(
            "set_theme",
            "Accept the client's theme; the bridge keeps none.",
            json!({ "type": "object" }),
            json!({ "type": "object", "additionalProperties": false }),
        ),
        block_method(
            "resize",
            "Request a size for the terminal. The bridge resizes the Pohunek session and announces the new size on every open data stream of the block.",
            json!({
                "type": "object",
                "properties": {
                    "columns": { "type": "integer" },
                    "rows": { "type": "integer" },
                    "cell_width_px": { "type": ["null", "integer"] },
                    "cell_height_px": { "type": ["null", "integer"] }
                },
                "required": ["columns", "rows"]
            }),
            json!({ "type": "object", "additionalProperties": false }),
        ),
        block_method(
            "size",
            "The terminal's size, in cells and pixels, as the Pohunek session reports it.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({
                "type": "object",
                "properties": {
                    "columns": { "type": "integer" },
                    "rows": { "type": "integer" },
                    "cell_width_px": { "type": "integer" },
                    "cell_height_px": { "type": "integer" },
                    "owner": { "type": ["null", "string"] },
                    "desired": { "type": "array" }
                },
                "required": ["columns", "rows"]
            }),
        ),
        block_method(
            "ports",
            "The TCP ports the programs in the terminal listen on. The bridge cannot read them, so it answers `unsupported` with an empty list.",
            json!({ "type": "object", "additionalProperties": false }),
            json!({
                "type": "object",
                "properties": {
                    "status": { "type": "string" },
                    "ports": { "type": "array" },
                    "processes": { "type": "array" },
                    "truncated": { "type": "boolean" },
                    "id": { "type": "integer" }
                },
                "required": ["status", "ports", "processes"]
            }),
        ),
        block_method(
            "format",
            "The block's screen as plain text, HTML or escape sequences.",
            json!({
                "type": "object",
                "properties": {
                    "format": { "type": "string" },
                    "trim": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
            json!({
                "type": "object",
                "properties": {
                    "content": { "type": "string" },
                    "id": { "type": "integer" },
                    "total": { "type": "integer" },
                    "eof": { "type": "boolean" }
                },
                "required": ["content"]
            }),
        ),
        block_method(
            "write",
            "Type bytes into the block's terminal.",
            json!({
                "type": "object",
                "properties": { "data": { "type": "string" } },
                "required": ["data"]
            }),
            json!({
                "type": "object",
                "properties": { "bytes_written": { "type": "integer" } },
                "required": ["bytes_written"]
            }),
        ),
    ]
}

fn block_method(name: &str, description: &str, args: Value, output: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "invoke": { "method": format!("{TERMINAL_CREATOR}.{name}") },
        "args_schema": args,
        "output_schema": output,
    })
}

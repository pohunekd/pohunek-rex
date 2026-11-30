//! `pohunek-rex`: the Rust half of the Rex module.
//!
//! Every subcommand prints one JSON object on stdout and exits 0, or prints one
//! line on stderr and exits 1. The module in `lua/pohunek-rex/init.lua` decides
//! nothing itself: it calls one subcommand and applies the ops it gets back.

mod cli;
mod items;
mod model;
mod ops;
mod pohunek;
mod tree;

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Parser;
use serde::Serialize;
use serde_json::{json, Value};

use crate::cli::{Cli, Command};
use crate::model::Session;
use crate::pohunek::Pohunek;

/// What `doctor` says when it finds itself inside a Pohunek session.
const INSIDE_SESSION_DETAIL: &str = "the Rex server runs inside a Pohunek session; actions will be refused, see docs/public-api.md:303-318";

fn main() {
    if let Err(error) = run() {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let pohunek = Pohunek::new(cli.pohunek_bin.clone());
    let output = match &cli.command {
        Command::Sessions => sessions(&pohunek)?,
        Command::Open { session_id } => open(&pohunek, session_id)?,
        Command::Doctor => doctor(&pohunek, &cli.pohunek_bin),
    };
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    serde_json::to_writer(&mut stdout, &output).context("failed to write JSON to stdout")?;
    writeln!(stdout).context("failed to write JSON to stdout")?;
    Ok(())
}

/// `{"title": ..., "items": [...]}` for `rex.ui.pick`.
fn sessions(pohunek: &Pohunek) -> Result<Value> {
    let sessions = list_sessions(pohunek)?;
    let items = items::session_items(&sessions);
    let title = items::picker_title(sessions.len(), items.len());
    Ok(json!({ "title": title, "items": items }))
}

/// `{"ops": [...]}` for the Lua module to apply.
fn open(pohunek: &Pohunek, session_id: &str) -> Result<Value> {
    let rex_sessions = ops::parse_rex_sessions(&read_stdin()?)?;
    let sessions = list_sessions(pohunek)?;
    let target = sessions
        .iter()
        .find(|session| session.id == session_id)
        .with_context(|| format!("no Pohunek session with id {session_id}"))?;
    let root = tree::root_of(&sessions, target);
    Ok(json!({ "ops": [ops::open_root(root, &rex_sessions)] }))
}

fn list_sessions(pohunek: &Pohunek) -> Result<Vec<Session>> {
    let value = pohunek.call(&["session", "list"], None)?;
    serde_json::from_value(value).context("failed to parse `pohunek session list`")
}

/// The `{"rex_sessions": <session.list result>}` payload Lua passes on stdin.
fn read_stdin() -> Result<Value> {
    let mut payload = String::new();
    std::io::stdin()
        .read_to_string(&mut payload)
        .context("failed to read stdin")?;
    if payload.trim().is_empty() {
        bail!("stdin is empty; `open` reads {{\"rex_sessions\": <session.list result>}}");
    }
    serde_json::from_str(&payload).context("stdin is not JSON")
}

/// One `doctor` line.
#[derive(Debug, Serialize)]
struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

/// `{"checks": [{name, ok, detail}, ...]}`.
fn doctor(pohunek: &Pohunek, pohunek_bin: &Path) -> Value {
    let checks = [
        check_bin(pohunek_bin),
        check_on_path(pohunek_bin),
        check_runtime_dir(),
        check_session_id(),
        check_session_list(pohunek),
    ];
    json!({ "checks": checks })
}

fn check_bin(pohunek_bin: &Path) -> Check {
    let ok = is_executable(pohunek_bin);
    Check {
        name: "pohunek_bin",
        ok,
        detail: if ok {
            format!("{} is an executable file", pohunek_bin.display())
        } else {
            format!("{} is not an executable file", pohunek_bin.display())
        },
    }
}

fn check_on_path(pohunek_bin: &Path) -> Check {
    let on_path = find_on_path("pohunek");
    let bin = canonical(pohunek_bin);
    let entry = on_path.as_deref().and_then(canonical);
    let ok = bin.is_some() && bin == entry;
    let detail = match (&on_path, &entry, &bin) {
        (Some(_), Some(entry), Some(bin)) if entry == bin => {
            format!("{} is the file PATH finds for pohunek", bin.display())
        }
        (Some(found), _, _) => format!(
            "PATH finds {}, which is not --pohunek-bin {}",
            found.display(),
            pohunek_bin.display()
        ),
        (None, _, _) => "pohunek is not on PATH, and attach panes run it by name".to_string(),
    };
    Check {
        name: "pohunek_on_path",
        ok,
        detail,
    }
}

fn check_runtime_dir() -> Check {
    let value = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    let ok = !value.is_empty();
    Check {
        name: "xdg_runtime_dir",
        ok,
        detail: if ok {
            format!("XDG_RUNTIME_DIR is {value}")
        } else {
            "XDG_RUNTIME_DIR is not set, so Pohunek cannot be found on this host".to_string()
        },
    }
}

fn check_session_id() -> Check {
    let inside = std::env::var("POHUNEK_SESSION_ID").is_ok_and(|value| !value.is_empty());
    Check {
        name: "pohunek_session_id_absent",
        ok: !inside,
        detail: if inside {
            INSIDE_SESSION_DETAIL.to_string()
        } else {
            "POHUNEK_SESSION_ID is not set".to_string()
        },
    }
}

fn check_session_list(pohunek: &Pohunek) -> Check {
    match list_sessions(pohunek) {
        Ok(sessions) => Check {
            name: "session_list",
            ok: true,
            detail: format!("pohunek session list returned {} sessions", sessions.len()),
        },
        Err(error) => Check {
            name: "session_list",
            ok: false,
            detail: format!("{error:#}"),
        },
    }
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(metadata) => metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

fn canonical(path: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok()
}

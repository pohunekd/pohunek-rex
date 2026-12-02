//! `pohunek-rex`: the Rust half of the Rex module.
//!
//! Every subcommand except `new` prints one JSON object on stdout and exits 0,
//! or prints one line on stderr and exits 1. `new` runs inside a pane and turns
//! into `pohunek attach`. The module in `lua/pohunek-rex/init.lua` decides
//! nothing itself: it calls one subcommand and applies what it gets back.

mod cli;
mod exec_attach;
mod items;
mod ops;
mod pohunek;

use pohunek_rex::model;
use pohunek_rex::tree;

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};

use anyhow::{bail, Context, Result};
use clap::Parser;
use serde::Serialize;
use serde_json::{json, Value};

use crate::cli::{Cli, Command};
use crate::model::{short_id, Project, Runtime, Session};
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
        Command::Tree => tree(&pohunek)?,
        Command::Open { session_id } => open(&pohunek, session_id)?,
        Command::OpenTree { root_id } => open_tree(&pohunek, root_id)?,
        Command::NextBlocked => next_blocked(&pohunek)?,
        Command::SendPrompt { session_id } => send_prompt(&pohunek, session_id)?,
        Command::Rename { session_id, name } => rename(&pohunek, session_id, name)?,
        Command::Stop {
            session_id,
            log_file,
        } => stop(&pohunek, session_id, log_file)?,
        Command::Diff { session_id, pager } => {
            // The pane keeps the pager's output, so a failure waits for Enter
            // the way `new` does instead of closing on the reader.
            if let Err(error) = show_diff(&pohunek, session_id, pager) {
                eprintln!("{error:#}");
                wait_for_enter();
                std::process::exit(1);
            }
            return Ok(());
        }
        Command::Runtimes => runtimes(&pohunek)?,
        Command::Projects => projects(&pohunek)?,
        Command::Doctor => doctor(&pohunek, &cli.pohunek_bin),
        Command::New {
            agent,
            project,
            branch,
            name,
            rex_bin,
        } => {
            let options = NewOptions {
                agent,
                project: project.as_deref(),
                branch: branch.as_deref(),
                name: name.as_deref(),
                rex_bin,
            };
            if let Err(error) = start(&pohunek, &options) {
                eprintln!("{error:#}");
                wait_for_enter();
                std::process::exit(1);
            }
            return Ok(());
        }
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
    let (title, items) = items::capped("sessions", items);
    Ok(json!({ "title": title, "items": items }))
}

/// `{"ops": [...]}` for the Lua module to apply, from any session of a tree.
fn open(pohunek: &Pohunek, session_id: &str) -> Result<Value> {
    let rex_sessions = ops::parse_rex_sessions(&read_stdin()?)?;
    let sessions = list_sessions(pohunek)?;
    let nodes = tree::forest(&sessions);
    let target = tree::node_of(&nodes, session_id)
        .with_context(|| format!("no Pohunek session with id {session_id}"))?;
    Ok(json!({ "ops": ops::open_target(target.root(), target, &rex_sessions) }))
}

/// `{"ops": [...]}`: the root's session and a window per live descendant.
fn open_tree(pohunek: &Pohunek, session_id: &str) -> Result<Value> {
    let rex_sessions = ops::parse_rex_sessions(&read_stdin()?)?;
    let sessions = list_sessions(pohunek)?;
    let nodes = tree::forest(&sessions);
    let root = tree::root_of(&nodes, session_id)
        .with_context(|| format!("no Pohunek session with id {session_id}"))?;
    Ok(json!({ "ops": ops::open_tree(root, &nodes, &rex_sessions) }))
}

/// `{"title": ..., "items": [...]}` of the whole tree.
fn tree(pohunek: &Pohunek) -> Result<Value> {
    let sessions = list_sessions(pohunek)?;
    let nodes = tree::forest(&sessions);
    let (title, items) = items::capped("tree", items::tree_items(&nodes));
    Ok(json!({ "title": title, "items": items }))
}

/// `{"ops": [...]}` of the first blocked session, or none when there is none.
fn next_blocked(pohunek: &Pohunek) -> Result<Value> {
    let rex_sessions = ops::parse_rex_sessions(&read_stdin()?)?;
    let sessions = list_sessions(pohunek)?;
    let Some(target) = items::first_blocked(&sessions) else {
        return Ok(json!({ "ops": [] }));
    };
    let nodes = tree::forest(&sessions);
    let node = tree::node_of(&nodes, &target.id)
        .with_context(|| format!("no Pohunek session with id {}", target.id))?;
    Ok(json!({ "ops": ops::open_target(node.root(), node, &rex_sessions) }))
}

/// Sends the prompt on stdin to one session. Prints `{}`.
fn send_prompt(pohunek: &Pohunek, session_id: &str) -> Result<Value> {
    let mut prompt = String::new();
    std::io::stdin()
        .read_to_string(&mut prompt)
        .context("failed to read the prompt from stdin")?;
    pohunek.call(
        &["session", "input", session_id, "--stdin"],
        Some(prompt.as_bytes()),
    )?;
    Ok(json!({}))
}

/// Renames one session. Prints `{}`.
fn rename(pohunek: &Pohunek, session_id: &str, name: &str) -> Result<Value> {
    pohunek.call(&["session", "rename", session_id, name], None)?;
    Ok(json!({}))
}

/// Stops one session and appends `{ts, id, ok}` or `{ts, id, err}` to the log.
///
/// `ts` is seconds since the Unix epoch. The caller runs this detached, because
/// a stop may take minutes, so the log file is the only report it gets.
fn stop(pohunek: &Pohunek, session_id: &str, log_file: &Path) -> Result<Value> {
    let result = pohunek.call(&["session", "stop", session_id], None);
    let line = match &result {
        Ok(_) => json!({ "ts": now_seconds(), "id": session_id, "ok": true }),
        Err(error) => json!({ "ts": now_seconds(), "id": session_id, "err": format!("{error:#}") }),
    };
    append_line(log_file, &line.to_string())?;
    result?;
    Ok(json!({}))
}

/// Runs `pohunek session diff <id>` with its output piped into the pager.
///
/// Two processes and no shell: the diff's stdout is the pager's stdin, so the
/// pane shows the pager and the diff never has to fit in memory.
fn show_diff(pohunek: &Pohunek, session_id: &str, pager: &[String]) -> Result<()> {
    let (program, arguments) = pager
        .split_first()
        .context("--pager needs a program, such as `less -R`")?;

    let mut diff = Process::new(pohunek.bin())
        .args(["session", "diff", session_id])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .with_context(|| format!("failed to run {}", pohunek.bin().display()))?;
    let diff_stdout = diff
        .stdout
        .take()
        .context("failed to read the output of `pohunek session diff`")?;

    let mut pager_child = Process::new(program)
        .args(arguments)
        .stdin(Stdio::from(diff_stdout))
        .spawn()
        .with_context(|| format!("failed to run the pager {program}"))?;

    let diff_status = diff
        .wait()
        .context("failed to wait for `pohunek session diff`")?;
    if !diff_status.success() {
        // A pager that is still open is sitting on empty input, so it is
        // stopped here; one that already left is a person who quit early,
        // which is not an error.
        match pager_child
            .try_wait()
            .context("failed to check the pager")?
        {
            Some(status) if status.success() => return Ok(()),
            Some(status) => bail!("the pager {program} exited with {status}"),
            None => {
                let _ = pager_child.kill();
                let _ = pager_child.wait();
                bail!("pohunek session diff exited with {diff_status}");
            }
        }
    }

    let pager_status = pager_child
        .wait()
        .with_context(|| format!("failed to wait for the pager {program}"))?;
    if !pager_status.success() {
        bail!("the pager {program} exited with {pager_status}");
    }
    Ok(())
}

/// Appends one line to `path`, creating the directory that holds it.
fn append_line(path: &Path, line: &str) -> Result<()> {
    if let Some(directory) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
        std::fs::create_dir_all(directory)
            .with_context(|| format!("failed to create {}", directory.display()))?;
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    writeln!(file, "{line}").with_context(|| format!("failed to write {}", path.display()))
}

fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// The picker of installed runtimes: `pohunek host inspect local` reports them.
fn runtimes(pohunek: &Pohunek) -> Result<Value> {
    let inspected = pohunek.call(&["host", "inspect", "local"], None)?;
    let list = inspected
        .get("runtimes")
        .context("`pohunek host inspect local` printed no runtimes")?;
    let runtimes: Vec<Runtime> = serde_json::from_value(list.clone())
        .context("failed to parse the runtimes of `pohunek host inspect local`")?;
    let (title, items) = items::capped("runtimes", items::runtime_items(&runtimes));
    Ok(json!({ "title": title, "items": items }))
}

/// The picker of projects: `pohunek project list` reports them.
fn projects(pohunek: &Pohunek) -> Result<Value> {
    let value = pohunek.call(&["project", "list"], None)?;
    let projects: Vec<Project> =
        serde_json::from_value(value).context("failed to parse `pohunek project list`")?;
    let (title, items) = items::capped("projects", items::project_items(&projects));
    Ok(json!({ "title": title, "items": items }))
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

/// The flags of `new`, borrowed from the parsed command line.
struct NewOptions<'a> {
    agent: &'a str,
    project: Option<&'a str>,
    branch: Option<&'a str>,
    name: Option<&'a str>,
    rex_bin: &'a Path,
}

/// Starts a session, relabels the tab and becomes `pohunek attach`.
///
/// Only a failure comes back: `exec` replaces this process when it works, so
/// the caller reports the error and keeps the pane on screen.
fn start(pohunek: &Pohunek, options: &NewOptions<'_>) -> Result<()> {
    // D-5: the prompt never travels in argv, where `ps` and Rex's detection
    // would read it. It is typed into this pane and piped on stdin.
    print!(
        "Prompt for {} (finish with Ctrl-D on an empty line; Ctrl-D alone = no prompt):",
        options.agent
    );
    std::io::stdout()
        .flush()
        .context("failed to write the prompt question")?;
    let mut prompt = String::new();
    std::io::stdin()
        .read_to_string(&mut prompt)
        .context("failed to read the prompt from stdin")?;
    let has_prompt = !prompt.trim().is_empty();

    println!("starting {}…", options.agent);

    let mut args: Vec<String> = vec!["session".to_string(), "new".to_string()];
    args.push("--agent".to_string());
    args.push(options.agent.to_string());
    for (flag, value) in [
        ("--project", options.project),
        ("--branch", options.branch),
        ("--name", options.name),
    ] {
        if let Some(value) = value {
            args.push(flag.to_string());
            args.push(value.to_string());
        }
    }
    if has_prompt {
        args.push("--input-stdin".to_string());
    }

    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    let created = pohunek.call_showing_stderr(&argv, has_prompt.then_some(prompt.as_bytes()))?;
    let id = created
        .get("id")
        .and_then(Value::as_str)
        .context("`pohunek session new` printed no session id")?
        .to_string();

    relabel(options.rex_bin, options.name.unwrap_or(options.agent), &id);

    Err(anyhow::Error::new(exec_attach::exec_attach(&id))
        .context("failed to exec `pohunek attach`"))
}

/// Renames the Rex session of this pane to `<name> [<short id>]` through the
/// `rex` CLI.
///
/// The pane still works when this fails, so every problem becomes one warning
/// line and the attach goes on.
fn relabel(rex_bin: &Path, name: &str, session_id: &str) {
    let Some(rex_session) = rex_session(rex_bin) else {
        return;
    };
    let label = format!("{} [{}]", name, short_id(session_id));
    let payload = json!({
        "session_id": rex_session,
        "label": label,
    })
    .to_string();

    match set_rex_label(rex_bin, &payload) {
        Ok(()) => println!("Rex session relabelled to \"{label}\"."),
        Err(error) => {
            eprintln!("warn: could not relabel the Rex session to \"{label}\": {error:#}")
        }
    }
}

/// The Rex session this pane belongs to.
///
/// Rex 0.1.0-preview.25 exports `REX_BLOCK` for a block and leaves
/// `REX_SESSION` empty, so the session that holds the block answers when the
/// variable is not there.
fn rex_session(rex_bin: &Path) -> Option<String> {
    if let Some(session) = non_empty("REX_SESSION") {
        return Some(session);
    }
    let block = non_empty("REX_BLOCK")?;
    let output = Process::new(rex_bin)
        .args(["block", "inspect", &block, "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let inspected: Value = serde_json::from_slice(&output.stdout).ok()?;
    inspected
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn non_empty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn set_rex_label(rex_bin: &Path, payload: &str) -> Result<()> {
    let mut child = Process::new(rex_bin)
        .args(["api", "call", "session.set_label", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to run {}", rex_bin.display()))?;
    if let Some(mut pipe) = child.stdin.take() {
        pipe.write_all(payload.as_bytes())
            .context("failed to write the label to rex")?;
    }
    let output = child
        .wait_with_output()
        .with_context(|| format!("failed to wait for {}", rex_bin.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("{}", stderr.trim());
    }
    Ok(())
}

/// Keeps a failed pane on screen until someone has read the error.
fn wait_for_enter() {
    print!("Press Enter to close this pane.");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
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
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    runtime_dir_check(xdg.as_deref(), default_runtime_dir())
}

/// The `xdg_runtime_dir` check, given the variable and the platform's default.
///
/// An absent `XDG_RUNTIME_DIR` is a failure only where the platform has no
/// fallback. On macOS the daemon defaults to `/private/tmp/pohunek-<uid>`
/// (`pohunek-paths`), so the check passes and the detail names that directory;
/// on Linux the check stays exactly as it was.
///
/// A set-but-empty value is a failure on every platform: `pohunekd` validates
/// the value (`validate_env_path` in `pohunek-paths`, which returns
/// `InvalidPathReason::Empty`) instead of falling back, so the macOS fallback
/// never applies to it.
fn runtime_dir_check(xdg: Option<&str>, default: Option<String>) -> Check {
    match xdg {
        Some("") => Check {
            name: "xdg_runtime_dir",
            ok: false,
            detail: "XDG_RUNTIME_DIR is set but empty, and Pohunek rejects an empty value"
                .to_string(),
        },
        Some(value) => Check {
            name: "xdg_runtime_dir",
            ok: true,
            detail: format!("XDG_RUNTIME_DIR is {value}"),
        },
        None => match default {
            Some(directory) => Check {
                name: "xdg_runtime_dir",
                ok: true,
                detail: format!(
                    "XDG_RUNTIME_DIR is not set; the runtime dir defaults to {directory}"
                ),
            },
            None => Check {
                name: "xdg_runtime_dir",
                ok: false,
                detail: "XDG_RUNTIME_DIR is not set, so Pohunek cannot be found on this host"
                    .to_string(),
            },
        },
    }
}

/// The runtime directory the daemon uses when `XDG_RUNTIME_DIR` is absent.
///
/// macOS defaults to `/private/tmp/pohunek-<uid>`, the rule in `pohunek-paths`;
/// Linux has no default. The rule is copied here rather than shared, because
/// this crate takes no Pohunek dependency: if the daemon's fallback moves, this
/// has to move with it.
fn default_runtime_dir() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        let uid = unsafe { libc::geteuid() };
        Some(format!("/private/tmp/pohunek-{uid}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_xdg_runtime_dir_that_is_set_is_ok() {
        let check = runtime_dir_check(Some("/run/user/1000"), None);
        assert!(check.ok);
        assert_eq!(check.detail, "XDG_RUNTIME_DIR is /run/user/1000");
    }

    #[test]
    fn linux_without_xdg_runtime_dir_is_not_ok() {
        let check = runtime_dir_check(None, None);
        assert!(!check.ok);
        assert_eq!(
            check.detail,
            "XDG_RUNTIME_DIR is not set, so Pohunek cannot be found on this host"
        );
    }

    #[test]
    fn an_empty_xdg_runtime_dir_is_not_ok_on_linux() {
        let check = runtime_dir_check(Some(""), None);
        assert!(!check.ok);
    }

    #[test]
    fn an_empty_xdg_runtime_dir_is_not_ok_where_a_default_exists() {
        // `pohunekd` rejects an empty value, so the macOS fallback never applies
        // to it and the check must not pass by naming that fallback.
        let check = runtime_dir_check(Some(""), Some("/private/tmp/pohunek-501".to_string()));
        assert!(!check.ok);
        assert!(check.detail.contains("empty"), "detail: {}", check.detail);
        assert!(
            !check.detail.contains("/private/tmp"),
            "detail: {}",
            check.detail
        );
    }

    #[test]
    fn the_default_runtime_dir_follows_the_platform() {
        #[cfg(target_os = "macos")]
        {
            // The literal rule, not a second copy of the expression that builds
            // it: the prefix the daemon uses, and a uid after it.
            let dir = default_runtime_dir().expect("macOS has a fallback");
            assert!(dir.starts_with("/private/tmp/pohunek-"), "fallback: {dir}");
            let uid = &dir["/private/tmp/pohunek-".len()..];
            assert!(uid.parse::<u32>().is_ok(), "uid suffix: {uid}");
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert_eq!(default_runtime_dir(), None);
        }
    }

    #[test]
    fn an_absent_xdg_runtime_dir_with_a_default_names_it_and_is_ok() {
        let check = runtime_dir_check(None, Some("/private/tmp/pohunek-501".to_string()));
        assert!(check.ok);
        assert!(
            check.detail.contains("/private/tmp/pohunek-501"),
            "detail: {}",
            check.detail
        );
    }
}

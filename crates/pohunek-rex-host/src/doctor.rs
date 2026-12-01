//! `doctor`: check an installed deployment.
//!
//! Every line is `ok` or `fail` with a reason. `doctor` exits non-zero when any
//! check fails, so the owner can rely on it. The checks are the ones the
//! running bridge needs: the config, the backend it selects, the socket and its
//! directory, the Rex-produced snapshot, a Pohunek daemon reach, the API
//! revision the lab server reported, the admission preconditions, the unit
//! systemd actually uses, whether that unit is running, and whether the running
//! bridge is older than the binary that was just installed.
//!
//! The last three are what an upgrade needs: they tell an installed deployment
//! from a running one. `install` writes the unit next to the config and never
//! touches the systemd directory, so the owner links and enables it; after that
//! the unit is the only place that knows which binary and config a service
//! actually runs, and `systemctl show` is the only place that knows whether it
//! is running.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};

use crate::admission::Gate;
use crate::backend::pohunek::Pohunek;
use crate::bridge::API_REVISION;
use crate::config::Config;
use crate::ghostsnap::Snapshot;

/// The result of one check: `Ok` is the detail printed after `ok`.
type Check = Result<String, String>;

/// The unit `install` writes and the owner enables.
const UNIT_NAME: &str = "pohunek-rex-host.service";

/// Run every check against the config file at `path`.
pub async fn run(path: &Path) -> Result<()> {
    let config = match Config::load(path) {
        Ok(config) => config,
        Err(error) => {
            println!("fail config        {}: {error:#}", path.display());
            return Err(anyhow!(
                "the config is not usable, so nothing else was checked"
            ));
        }
    };
    println!("ok   config        {}", path.display());

    let mut failed = 0;
    // The config line above is a check of its own and is already printed.
    let mut total = 1;
    let mut report = |name: &str, result: Check| {
        total += 1;
        match result {
            Ok(detail) => println!("ok   {name:<11} {detail}"),
            Err(reason) => {
                println!("fail {name:<11} {reason}");
                failed += 1;
            }
        }
    };

    let fields = service_fields();
    report("backend", check_backend(&config));
    report("socket", check_socket(&config.socket));
    report("snapshot", check_snapshot(&config.snapshot_file));
    report("pohunekd", check_pohunekd(&config).await);
    report("rex api", check_rex_api(&config));
    report("admission", check_admission(&config));
    report("unit", check_unit(path));
    report(
        "service",
        fields
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|fields| check_service(path, fields)),
    );
    report(
        "fresh",
        match fields.as_ref() {
            Ok(fields) => check_fresh(path, fields),
            Err(_) => Err(
                "systemd reports no unit, so nothing says which binary the running bridge is"
                    .to_owned(),
            ),
        },
    );

    if failed > 0 {
        return Err(anyhow!("{failed} of {total} checks failed"));
    }
    println!();
    println!("ok: the deployment is ready");
    Ok(())
}

/// The unit `install` writes for a config: same directory, fixed name.
///
/// `install` never writes into the systemd directory, so this file is the unit
/// of the deployment and `systemctl` only knows it once the owner links it.
fn unit_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(UNIT_NAME)
}

/// What `systemctl --user show` says about the unit.
///
/// The answer is about the unit systemd resolves by name, which is not
/// necessarily the unit of the config being checked: a lab prefix has its own
/// unit file, the host service has another, and `check_service` compares them.
fn service_fields() -> Result<Vec<(String, String)>, String> {
    let output = std::process::Command::new("systemctl")
        .args([
            "--user",
            "show",
            UNIT_NAME,
            "--property",
            "FragmentPath",
            "--property",
            "UnitFileState",
            "--property",
            "ActiveState",
            "--property",
            "ExecMainStartTimestamp",
            "--property",
            "SubState",
            "--property",
            "NRestarts",
            "--property",
            "MainPID",
            "--property",
            "NeedDaemonReload",
            "--property",
            "DropInPaths",
        ])
        .output()
        .map_err(|error| format!("systemctl --user show {UNIT_NAME}: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "systemctl --user show {UNIT_NAME} failed: {}",
            stderr.trim()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let fields = parse_show(&text);
    if fields.is_empty() {
        return Err(format!(
            "systemctl --user does not know {UNIT_NAME}: run `systemctl --user link <the unit install wrote>` and `systemctl --user daemon-reload`"
        ));
    }
    Ok(fields)
}

/// Parse `Key=Value` lines, keeping order: a test can name one field by name.
fn parse_show(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        .filter(|(key, _)| !key.is_empty())
        .collect()
}

/// One field of the `systemctl show` answer.
fn field<'a>(fields: &'a [(String, String)], name: &str) -> &'a str {
    fields
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
        .unwrap_or_default()
}

/// The unit install wrote for this config runs `serve` with this config, and
/// the binary it names is the build running this check.
fn check_unit(config_path: &Path) -> Check {
    let unit = unit_path(config_path);
    let text =
        std::fs::read_to_string(&unit).map_err(|error| format!("{}: {error}", unit.display()))?;
    let (binary, config) = parse_exec_start(&text).ok_or_else(|| {
        format!(
            "{} has no `ExecStart` running `serve --config`",
            unit.display()
        )
    })?;
    let config = config
        .ok_or_else(|| format!("{} names no config after `serve --config`", unit.display()))?;
    let binary = Path::new(&binary);
    if !binary.is_file() {
        return Err(format!(
            "{} names {}, which is not a file",
            unit.display(),
            binary.display()
        ));
    }
    if !same_path(&config, config_path) {
        return Err(format!(
            "{} runs the bridge with {config}, but this check is for {}",
            unit.display(),
            config_path.display()
        ));
    }
    let current =
        std::env::current_exe().map_err(|error| format!("failed to find this binary: {error}"))?;
    let build = same_build(binary, &current)?;
    Ok(format!(
        "{} runs {} with this config, and {build}",
        unit.display(),
        binary.display()
    ))
}

/// Whether the unit is running what the owner installed.
///
/// The state comes from systemd, so it is about the unit systemd resolves: when
/// that is not the unit install wrote for this config, the answer is not about
/// this deployment at all.
fn check_service(config_path: &Path, fields: &[(String, String)]) -> Check {
    let fragment = field(fields, "FragmentPath");
    let unit = unit_path(config_path);
    if fragment.is_empty() {
        return Err(format!(
            "systemd has no unit named {UNIT_NAME}: run `systemctl --user link {}`, then `systemctl --user daemon-reload`",
            unit.display()
        ));
    }
    if !same_path(fragment, &unit) {
        return Err(format!(
            "systemd runs {fragment}, not {0}, the unit install wrote for this config",
            unit.display()
        ));
    }
    if field(fields, "NeedDaemonReload") == "yes" {
        return Err(format!(
            "the unit changed on disk and systemd still runs the old version: `systemctl --user daemon-reload`, then `systemctl --user restart {UNIT_NAME}`"
        ));
    }
    let drop_ins = field(fields, "DropInPaths");
    let note = if drop_ins.is_empty() {
        String::new()
    } else {
        format!(
            "; drop-ins ({drop_ins}) override parts of the unit and this check does not read them"
        )
    };
    let verdict = service_verdict(
        field(fields, "UnitFileState"),
        field(fields, "ActiveState"),
        field(fields, "SubState"),
        field(fields, "NRestarts"),
        field(fields, "ExecMainStartTimestamp"),
    );
    match verdict {
        Ok(detail) => Ok(format!("{detail}{note}")),
        Err(reason) => Err(format!("{reason}{note}")),
    }
}

/// The verdict on what systemd reports about the unit.
///
/// A unit that is enabled but not running fails: the owner asked for it with
/// `enable --now`, so a stopped service is a broken deployment and not a
/// choice. A unit that was never enabled is `ok` with the hint: `install` never
/// runs `doctor`, so the linked-but-not-enabled state is one the owner may well
/// be in, and a unit left disabled and one meant to stay manual look the same
/// from here. The never-linked state is a failure, and it is the one that
/// caught the real install gap, so the docs follow the code, not the reverse.
///
/// `activating` is not "still starting" in this unit: it is `Type=simple` with
/// `Restart=on-failure`, so a first start goes straight to `active` and the only
/// `activating` it shows is `SubState=auto-restart`, which is a crash loop.
fn service_verdict(state: &str, active: &str, sub: &str, restarts: &str, since: &str) -> Check {
    if state.is_empty() && active.is_empty() {
        return Err(format!(
            "systemd has no unit named {UNIT_NAME}: run `systemctl --user link <the unit install wrote>`, then `systemctl --user daemon-reload`"
        ));
    }
    match state {
        "bad" => {
            return Err(format!(
                "{UNIT_NAME} has a unit file systemd cannot parse: fix it, then `systemctl --user daemon-reload`"
            ))
        }
        "masked" | "masked-runtime" => {
            return Err(format!(
                "{UNIT_NAME} is {state}, so it cannot start: `systemctl --user unmask {UNIT_NAME}`"
            ))
        }
        _ => {}
    }
    match active {
        "active" => {
            let since = if since.is_empty() {
                "running".to_owned()
            } else {
                format!("running since {since}")
            };
            Ok(format!("{UNIT_NAME} is active ({state}), {since}"))
        }
        "activating" if sub.starts_with("auto-restart") => {
            let restarts = if restarts.is_empty() || restarts == "0" {
                String::new()
            } else {
                format!(", {restarts} restarts")
            };
            Err(format!(
                "{UNIT_NAME} is in a crash loop ({state}, {sub}{restarts}): read `journalctl --user -u {UNIT_NAME} -n 20`"
            ))
        }
        "activating" | "reloading" => Ok(format!("{UNIT_NAME} is {active} ({state})")),
        _ if enabled_like(state) => Err(format!(
            "{UNIT_NAME} is enabled ({state}) but {active}: `systemctl --user restart {UNIT_NAME}`, then read `journalctl --user -u {UNIT_NAME} -n 20`"
        )),
        _ => Ok(format!(
            "{UNIT_NAME} is {active} ({state}); enable it with `systemctl --user enable --now {UNIT_NAME}`"
        )),
    }
}

/// Whether a `UnitFileState` means the owner enabled the unit.
fn enabled_like(state: &str) -> bool {
    matches!(state, "enabled" | "enabled-runtime")
}

/// The process the unit runs is the binary the unit names.
///
/// The socket is not a witness: it is never unlinked on exit, `restart` of a
/// `Type=simple` unit returns at the fork, and a copy that keeps the build mtime
/// (`cp -p`, `rsync -a`) hides the age. The process is exact: while it runs,
/// `/proc/<pid>/exe` names the file it executed, and a file replaced under it
/// reads with a ` (deleted)` suffix.
fn check_fresh(config_path: &Path, fields: &[(String, String)]) -> Check {
    let unit = unit_path(config_path);
    let text =
        std::fs::read_to_string(&unit).map_err(|error| format!("{}: {error}", unit.display()))?;
    let (binary, _) = parse_exec_start(&text).ok_or_else(|| {
        format!(
            "{} has no `ExecStart` running `serve --config`",
            unit.display()
        )
    })?;
    let pid = field(fields, "MainPID");
    let active = field(fields, "ActiveState");
    if pid.is_empty() || pid == "0" {
        if matches!(active, "active" | "activating" | "reloading") {
            return Err(format!(
                "systemd reports {UNIT_NAME} as {active} but with no main PID yet: run `doctor` again in a moment"
            ));
        }
        return Ok(format!(
            "{UNIT_NAME} is not running, so no previous build is serving"
        ));
    }
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map_err(|error| format!("/proc/{pid}/exe: {error}"))?;
    process_verdict(&exe.to_string_lossy(), Path::new(&binary), pid)
}

/// The comparison `check_fresh` makes, with the `/proc` read taken out so a
/// test can drive both answers.
fn process_verdict(running: &str, binary: &Path, pid: &str) -> Check {
    if let Some(previous) = running.strip_suffix(" (deleted)") {
        return Err(format!(
            "PID {pid} runs {previous}, which was replaced under it, so it is a previous build: `systemctl --user restart {UNIT_NAME}`"
        ));
    }
    if same_path(running, binary) {
        return Ok(format!(
            "PID {pid} runs {}, the binary the unit names",
            binary.display()
        ));
    }
    Err(format!(
        "PID {pid} runs {running}, not {0}, the binary the unit names: `systemctl --user restart {UNIT_NAME}`",
        binary.display()
    ))
}

/// The binary and config a unit's `ExecStart` names.
///
/// `install` writes `ExecStart="<binary>" serve --config "<config>"`, with the
/// paths quoted so a path with a space stays one argument. A hand-edited unit is
/// still read: the `-`/`@`/`+`/`!` prefixes come off the binary, and `--config`
/// is found anywhere after `serve`, with or without `=`.
fn parse_exec_start(text: &str) -> Option<(String, Option<String>)> {
    let line = text
        .lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("ExecStart="))?;
    let words = split_quoted(line);
    let binary = strip_prefixes(words.first()?).to_owned();
    let position = words.iter().position(|word| word == "serve")?;
    let mut rest = words[position + 1..].iter();
    while let Some(word) = rest.next() {
        if let Some(value) = word.strip_prefix("--config=") {
            return Some((binary, Some(value.to_owned())));
        }
        if word == "--config" {
            return Some((binary, rest.next().cloned()));
        }
    }
    Some((binary, None))
}

/// Drop the systemd `ExecStart` prefixes: `-`, `@`, `+`, `!`.
fn strip_prefixes(word: &str) -> &str {
    word.trim_start_matches(['-', '@', '+', '!'])
}

/// Whether the binary the unit names is the build running this check.
///
/// `install` only writes a path; the file at it is whatever the owner put there
/// last. Build, skip the `install -m` line, restart, and the previous build
/// serves while every path-based check stays green, so the bytes are the only
/// proof that the deployment is the build being checked.
fn same_build(installed: &Path, current: &Path) -> Check {
    if installed == current {
        return Ok(format!("{} is this build", installed.display()));
    }
    let installed_bytes =
        std::fs::read(installed).map_err(|error| format!("{}: {error}", installed.display()))?;
    let current_bytes =
        std::fs::read(current).map_err(|error| format!("{}: {error}", current.display()))?;
    if installed_bytes != current_bytes {
        return Err(format!(
            "{} is not the build running this check ({}): `install -m 0755 {} {}`",
            installed.display(),
            current.display(),
            current.display(),
            installed.display()
        ));
    }
    Ok(format!("{} is this build", installed.display()))
}

/// Split a unit line into words, honouring double quotes the way systemd's own
/// `ExecStart` parser does for the form install writes.
fn split_quoted(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    for character in line.chars() {
        match character {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            other => word.push(other),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Whether two paths name the same file, allowing a relative `--config`.
fn same_path(left: &str, right: &Path) -> bool {
    if left.is_empty() {
        return false;
    }
    let left_path = Path::new(left);
    if left_path == right {
        return true;
    }
    let canonical = |path: &Path| std::fs::canonicalize(path).ok();
    match (canonical(left_path), canonical(right)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

/// The configured socket sits in a private directory and is a Unix socket when
/// the bridge is running.
fn check_socket(path: &Path) -> Check {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    let metadata =
        std::fs::metadata(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
    let mode = metadata.permissions().mode() & 0o777;
    if mode != 0o700 {
        return Err(format!(
            "{} has mode {mode:04o}, not 0700; the socket must not be reachable by others",
            parent.display()
        ));
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            Ok(format!("{} (dir 0700, listening)", path.display()))
        }
        Ok(_) => Err(format!("{} exists but is not a socket", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(format!("{} (dir 0700, not started yet)", path.display()))
        }
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// The Rex-produced snapshot exists and parses, with a FINISH record.
fn check_snapshot(path: &Path) -> Check {
    let bytes = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let snapshot = Snapshot::parse(&bytes)
        .map_err(|error| format!("{} is not a GHOSTSNP snapshot: {error}", path.display()))?;
    let through = snapshot
        .through_finish(&bytes)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(format!(
        "{} (format version {}, {} of {} bytes to FINISH)",
        path.display(),
        snapshot.version,
        through.len(),
        bytes.len()
    ))
}

/// The deployment serves real Pohunek sessions, not the fixed fake one.
fn check_backend(config: &Config) -> Check {
    if config.fake {
        return Err(
            "fake = true: the bridge serves the fixed spike session, not Pohunek".to_owned(),
        );
    }
    Ok("fake = false: the bridge serves the Pohunek daemon's sessions".to_owned())
}

/// The API revision `install` recorded from the lab server matches the one the
/// bridge serves.
fn check_rex_api(config: &Config) -> Check {
    let path = crate::config::api_revision_record(&config.snapshot_file);
    let text = std::fs::read_to_string(&path).map_err(|error| {
        format!(
            "{}: {error}; run `install` to record the lab server's revision",
            path.display()
        )
    })?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|error| format!("{} is not JSON: {error}", path.display()))?;
    let observed = value
        .get("api_revision")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("{} has no api_revision", path.display()))?;
    if observed != API_REVISION {
        return Err(format!(
            "{} recorded revision {observed}, but the bridge serves revision {API_REVISION}",
            path.display()
        ));
    }
    Ok(format!(
        "{} recorded revision {observed}, which the bridge serves",
        path.display()
    ))
}

/// The Pohunek daemon answers `daemon.health`.
async fn check_pohunekd(config: &Config) -> Check {
    let socket = Pohunek::socket_from(&config.pohunek_socket).map_err(|error| error.message)?;
    let mut client = pohunek_client::Client::connect_local_with_options(
        socket.clone(),
        pohunek_client::ClientOptions::default()
            .with_origin_source(pohunek_client::OriginSource::Omitted)
            .with_request_timeout(std::time::Duration::from_secs(5)),
    )
    .await
    .map_err(|error| format!("{}: {error}", socket.display()))?;
    let request = pohunek_client::protocol::Request::new(
        "pohunek-rex-host-doctor",
        pohunek_client::protocol::method::DAEMON_HEALTH,
        serde_json::Value::Null,
    )
    .map_err(|error| format!("failed to build the health request: {error}"))?;
    let value = client
        .request(&request)
        .await
        .map_err(|error| format!("{}: {error}", socket.display()))?;
    let health: pohunek_client::protocol::DaemonHealthResult = serde_json::from_value(value)
        .map_err(|error| format!("the health reply is not a DaemonHealthResult: {error}"))?;
    if health.status != "ok" {
        return Err(format!(
            "{} reports status {:?}",
            socket.display(),
            health.status
        ));
    }
    Ok(format!(
        "{} (daemon {}, protocol {})",
        socket.display(),
        health.daemon_version,
        health.protocol_version
    ))
}

/// logind is available and the allowlist is non-empty and canonical.
fn check_admission(config: &Config) -> Check {
    let allowlist = config
        .allow_remote_hosts()
        .map_err(|error| format!("the allowlist is not usable: {error}"))?;
    let gate = Gate::new(allowlist.clone())
        .map_err(|error| format!("failed to build the admission gate: {error:#}"))?;
    if !gate.logind_available() {
        return Err(
            "libsystemd.so.0 did not load, so every session-scope peer is refused".to_owned(),
        );
    }
    let hosts = allowlist
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        "logind available; {} allowlisted host(s): {hosts}",
        allowlist.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// A config whose only interesting fields are the snapshot path and `fake`.
    fn config_with(snapshot: PathBuf, fake: bool) -> Config {
        Config {
            socket: PathBuf::from("/run/user/1000/pohunek-rex/bridge.sock"),
            log_dir: PathBuf::from("/state/logs"),
            snapshot_file: snapshot,
            allow_remote_host: vec!["203.0.113.7".to_owned()],
            live_scope_timeout_secs: 5,
            pohunek_socket: "auto".to_owned(),
            fake,
            log_level: crate::config::LOG_LEVEL_INFO.to_owned(),
        }
    }

    /// A unique path under the system temp directory.
    fn scratch(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("the clock is after 1970")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "pohunek-rex-doctor-{}-{nanos}-{name}",
            std::process::id()
        ))
    }

    /// `install` writes `ExecStart="<binary>" serve --config "<config>"`; the
    /// paths are quoted so a path with a space stays one argument.
    #[test]
    fn the_exec_start_names_the_binary_and_the_config() {
        let unit = "[Service]\nExecStart=\"/opt/pohunek rex/host\" serve --config \"/home/u/config.toml\"\n";
        assert_eq!(
            parse_exec_start(unit),
            Some((
                "/opt/pohunek rex/host".to_owned(),
                Some("/home/u/config.toml".to_owned())
            ))
        );

        let unit =
            "ExecStart=/usr/local/bin/host serve --config /etc/host.toml --log-level debug\n";
        assert_eq!(
            parse_exec_start(unit),
            Some((
                "/usr/local/bin/host".to_owned(),
                Some("/etc/host.toml".to_owned())
            )),
            "an extra argument after the two install writes does not hide them"
        );

        assert_eq!(
            parse_exec_start("ExecStart=/usr/bin/other --flag\n"),
            None,
            "a unit that does not run `serve` is not this bridge"
        );
        assert_eq!(
            parse_exec_start("ExecStart=-/usr/local/bin/host serve --config=/etc/host.toml\n"),
            Some((
                "/usr/local/bin/host".to_owned(),
                Some("/etc/host.toml".to_owned())
            )),
            "a hand-edited unit keeps its prefix and its `=`"
        );
        assert_eq!(
            parse_exec_start("ExecStart=/usr/local/bin/host serve\n"),
            Some(("/usr/local/bin/host".to_owned(), None)),
            "a serve without a config names no config, which is a failure"
        );
        assert_eq!(parse_exec_start("[Service]\n"), None);
    }

    /// `systemctl show` answers `Key=Value` lines. A systemd that has never seen
    /// the unit answers empty values rather than nothing, which is why
    /// `check_service` looks at `FragmentPath`, not at the line count.
    #[test]
    fn the_show_answer_is_read_field_by_field() {
        let text = "FragmentPath=/home/u/.config/pohunek-rex-host/pohunek-rex-host.service\nUnitFileState=enabled\nActiveState=active\n";
        let fields = parse_show(text);
        assert_eq!(field(&fields, "UnitFileState"), "enabled");
        assert_eq!(field(&fields, "ActiveState"), "active");
        assert!(field(&fields, "FragmentPath").ends_with("pohunek-rex-host.service"));
        assert_eq!(field(&fields, "Missing"), "");
        assert!(parse_show("").is_empty(), "an unknown unit answers nothing");
    }

    /// A running unit is fine, an enabled unit that is not running is broken,
    /// and a unit the owner linked but never enabled is `ok` with the hint.
    #[test]
    fn the_service_verdict_tells_running_from_enabled_but_dead() {
        assert!(service_verdict("enabled", "active", "running", "0", "Wed 2026-12-01").is_ok());
        assert!(
            service_verdict("enabled", "activating", "start", "0", "").is_ok(),
            "a service that is still starting is not a failure"
        );

        let broken = service_verdict("enabled", "failed", "failed", "0", "")
            .expect_err("enabled but failed");
        assert!(
            broken.contains("systemctl --user restart pohunek-rex-host.service"),
            "{broken}"
        );
        let broken =
            service_verdict("enabled", "inactive", "dead", "0", "").expect_err("enabled but dead");
        assert!(broken.contains("journalctl"), "{broken}");

        let pending =
            service_verdict("disabled", "inactive", "dead", "0", "").expect("not enabled yet");
        assert!(pending.contains("enable --now"), "{pending}");
        assert!(service_verdict("linked", "inactive", "dead", "0", "").is_ok());

        let masked = service_verdict("masked", "inactive", "dead", "0", "")
            .expect_err("a masked unit cannot start");
        assert!(masked.contains("unmask"), "{masked}");
        let bad = service_verdict("bad", "", "", "0", "").expect_err("an unparsable unit");
        assert!(bad.contains("cannot parse"), "{bad}");
    }

    /// `activating` in this unit is `SubState=auto-restart`: `Type=simple` with
    /// `Restart=on-failure` goes straight to `active` on a first start, so a
    /// crash loop must not read as running.
    #[test]
    fn a_crash_loop_is_not_a_running_service() {
        let verdict = service_verdict("enabled", "activating", "auto-restart", "7", "Wed")
            .expect_err("a crash loop");
        assert!(verdict.contains("crash loop"), "{verdict}");
        assert!(verdict.contains("7 restarts"), "{verdict}");
        assert!(verdict.contains("journalctl"), "{verdict}");

        let queued = service_verdict("enabled", "activating", "auto-restart-queued", "0", "")
            .expect_err("a queued restart");
        assert!(queued.contains("crash loop"), "{queued}");
    }

    /// The unit changed on disk without a `daemon-reload`, so the unit file is
    /// not what systemd runs.
    #[test]
    fn a_unit_that_needs_a_daemon_reload_fails() {
        let dir = scratch("reload");
        std::fs::create_dir_all(&dir).expect("scratch directory");
        let config = dir.join("config.toml");
        std::fs::write(&config, "").expect("config");
        let unit = dir.join("pohunek-rex-host.service");
        std::fs::write(&unit, "").expect("unit");
        let fields = vec![
            ("FragmentPath".to_owned(), unit.display().to_string()),
            ("UnitFileState".to_owned(), "enabled".to_owned()),
            ("ActiveState".to_owned(), "active".to_owned()),
            ("NeedDaemonReload".to_owned(), "yes".to_owned()),
        ];
        let error = check_service(&config, &fields).expect_err("a stale unit");
        assert!(error.contains("daemon-reload"), "{error}");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    /// The process is the witness: `/proc/<pid>/exe` names the file it executed,
    /// and a file replaced under it keeps the ` (deleted)` suffix.
    #[test]
    fn the_running_process_has_to_be_the_binary_the_unit_names() {
        let binary = std::path::Path::new("/opt/pohunek/pohunek-rex-host");
        assert!(process_verdict("/opt/pohunek/pohunek-rex-host", binary, "42").is_ok());

        let replaced = process_verdict("/opt/pohunek/pohunek-rex-host (deleted)", binary, "42")
            .expect_err("a previous build");
        assert!(replaced.contains("previous build"), "{replaced}");
        assert!(replaced.contains("restart"), "{replaced}");

        let other =
            process_verdict("/usr/bin/elsewhere", binary, "42").expect_err("another binary");
        assert!(other.contains("/usr/bin/elsewhere"), "{other}");
    }

    /// A unit that is not running has no previous build to serve, and a unit
    /// that systemd calls running without a PID yet is asked again.
    #[test]
    fn a_unit_that_is_not_running_has_no_previous_build() {
        let dir = scratch("fresh");
        std::fs::create_dir_all(&dir).expect("scratch directory");
        let config = dir.join("config.toml");
        let unit = dir.join("pohunek-rex-host.service");
        std::fs::write(
            &unit,
            format!(
                "ExecStart=\"/nonexistent/pohunek-rex-host\" serve --config \"{}\"\n",
                config.display()
            ),
        )
        .expect("unit");
        let stopped = vec![
            ("MainPID".to_owned(), "0".to_owned()),
            ("ActiveState".to_owned(), "inactive".to_owned()),
        ];
        let detail = check_fresh(&config, &stopped).expect("a stopped unit is not stale");
        assert!(detail.contains("not running"), "{detail}");

        let running = vec![
            ("MainPID".to_owned(), "0".to_owned()),
            ("ActiveState".to_owned(), "active".to_owned()),
        ];
        let error = check_fresh(&config, &running).expect_err("no PID yet");
        assert!(error.contains("no main PID"), "{error}");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    /// Build, skip the `install -m` line, restart: the old build serves and every
    /// path-based check stays green. The bytes are the only proof.
    #[test]
    fn a_different_build_at_the_unit_path_fails() {
        let dir = scratch("build");
        std::fs::create_dir_all(&dir).expect("scratch directory");
        let installed = dir.join("installed");
        let current = dir.join("current");
        std::fs::write(&installed, b"the previous build").expect("installed");
        std::fs::write(&current, b"the build being checked").expect("current");

        let error = same_build(&installed, &current).expect_err("another build");
        assert!(error.contains("install -m 0755"), "{error}");

        std::fs::write(&installed, b"the build").expect("a shorter build");
        let error = same_build(&installed, &current).expect_err("a different length");
        assert!(error.contains("is not the build"), "{error}");

        std::fs::write(&installed, b"the build being checked").expect("the same build");
        assert!(same_build(&installed, &current).is_ok(), "the same bytes");
        assert!(same_build(&current, &current).is_ok(), "the same file");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    /// The unit has to name the config this run is checking and the build this
    /// run is, or it is a deployment of something else.
    #[test]
    fn the_unit_has_to_run_the_config_that_is_being_checked() {
        let dir = scratch("unit");
        std::fs::create_dir_all(&dir).expect("scratch directory");
        let config = dir.join("config.toml");
        std::fs::write(&config, "").expect("config");
        let binary = dir.join("host");
        std::fs::copy(std::env::current_exe().expect("this binary"), &binary)
            .expect("a copy of this build");
        let unit = dir.join("pohunek-rex-host.service");
        std::fs::write(
            &unit,
            format!(
                "ExecStart=\"{}\" serve --config \"{}\"\n",
                binary.display(),
                config.display()
            ),
        )
        .expect("unit");
        let fields = vec![
            ("FragmentPath".to_owned(), unit.display().to_string()),
            ("UnitFileState".to_owned(), "enabled".to_owned()),
            ("ActiveState".to_owned(), "active".to_owned()),
            ("SubState".to_owned(), "running".to_owned()),
        ];
        assert_eq!(
            unit_path(&config),
            unit,
            "install writes it next to the config"
        );
        assert!(check_unit(&config).is_ok());
        assert!(
            check_service(&config, &fields).is_ok(),
            "systemd runs this unit"
        );

        std::fs::write(&binary, b"another build").expect("replace the binary");
        let stale = check_unit(&config).expect_err("another build at the unit path");
        assert!(stale.contains("is not the build"), "{stale}");

        let other = dir.join("other").join("config.toml");
        std::fs::create_dir_all(other.parent().expect("dir")).expect("other dir");
        std::fs::write(&other, "").expect("other config");
        let mismatch = check_service(&other, &fields).expect_err("another deployment");
        assert!(mismatch.contains("the unit install wrote"), "{mismatch}");

        let empty = check_service(&config, &[]).expect_err("systemd knows no unit");
        assert!(empty.contains("daemon-reload"), "{empty}");

        std::fs::remove_file(&unit).expect("remove the unit");
        let missing = check_unit(&config).expect_err("no unit next to the config");
        assert!(missing.contains("pohunek-rex-host.service"), "{missing}");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn a_socket_directory_that_is_not_private_fails() {
        let dir = scratch("mode");
        std::fs::create_dir_all(&dir).expect("scratch directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        let error = check_socket(&dir.join("bridge.sock")).expect_err("0755 is refused");
        assert!(error.contains("0755"), "{error}");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn a_private_socket_directory_without_a_socket_is_ok() {
        let dir = scratch("nosock");
        std::fs::create_dir_all(&dir).expect("scratch directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        let detail = check_socket(&dir.join("bridge.sock")).expect("0700 is accepted");
        assert!(detail.contains("not started yet"), "{detail}");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn a_file_that_is_not_a_snapshot_is_refused() {
        let dir = scratch("garbage");
        std::fs::create_dir_all(&dir).expect("scratch directory");
        let path = dir.join("snapshot.ghostsnap");
        std::fs::write(&path, b"not a snapshot").expect("write the junk file");
        let error = check_snapshot(&path).expect_err("junk is refused");
        assert!(error.contains("not a GHOSTSNP snapshot"), "{error}");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn a_snapshot_without_finish_is_refused() {
        let dir = scratch("nofinish");
        std::fs::create_dir_all(&dir).expect("scratch directory");
        let path = dir.join("snapshot.ghostsnap");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"GHOSTSNP");
        bytes.extend_from_slice(&1u16.to_le_bytes());
        std::fs::write(&path, &bytes).expect("write the header-only file");
        let error = check_snapshot(&path).expect_err("a missing FINISH is refused");
        assert!(error.contains("no FINISH record"), "{error}");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn a_finished_snapshot_reports_its_format_version() {
        let dir = scratch("good");
        std::fs::create_dir_all(&dir).expect("scratch directory");
        let path = dir.join("snapshot.ghostsnap");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"GHOSTSNP");
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&6u16.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(b"\x1b_rex1;");
        std::fs::write(&path, &bytes).expect("write the snapshot");
        let detail = check_snapshot(&path).expect("a finished snapshot parses");
        assert!(detail.contains("format version 1"), "{detail}");
        assert!(detail.contains("20 of 27 bytes to FINISH"), "{detail}");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn a_fake_backend_fails_the_check() {
        let error = check_backend(&config_with(
            PathBuf::from("/state/snapshot.ghostsnap"),
            true,
        ))
        .expect_err("fake is refused");
        assert!(error.contains("fake"), "{error}");
    }

    #[test]
    fn a_real_backend_passes_the_check() {
        let detail = check_backend(&config_with(
            PathBuf::from("/state/snapshot.ghostsnap"),
            false,
        ))
        .expect("a real backend is fine");
        assert!(detail.contains("Pohunek"), "{detail}");
    }

    #[test]
    fn a_missing_api_revision_record_fails() {
        let config = config_with(PathBuf::from("/state/snapshot.ghostsnap"), false);
        let error = check_rex_api(&config).expect_err("no record");
        assert!(error.contains("install"), "{error}");
    }

    #[test]
    fn the_recorded_api_revision_is_compared_with_the_bridge() {
        let dir = scratch("revision");
        std::fs::create_dir_all(&dir).expect("scratch directory");
        let snapshot = dir.join("snapshot.ghostsnap");
        let record = crate::config::api_revision_record(&snapshot);
        std::fs::write(&record, r#"{"api_revision": 24}"#).expect("write the record");
        let detail = check_rex_api(&config_with(snapshot.clone(), false)).expect("a match");
        assert!(detail.contains("24"), "{detail}");
        std::fs::write(&record, r#"{"api_revision": 7}"#).expect("write the record");
        let error = check_rex_api(&config_with(snapshot, false)).expect_err("a mismatch");
        assert!(error.contains("7") && error.contains("24"), "{error}");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }
}

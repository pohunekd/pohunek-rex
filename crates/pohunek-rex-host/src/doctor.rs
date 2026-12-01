//! `doctor`: check an installed deployment.
//!
//! Every line is `ok` or `fail` with a reason. `doctor` exits non-zero when any
//! check fails, so the owner can rely on it. The checks are the ones the
//! running bridge needs: the config, the backend it selects, the socket and its
//! directory, the Rex-produced snapshot, a Pohunek daemon reach, the API
//! revision the lab server reported, and the admission preconditions.

use std::path::Path;

use anyhow::{anyhow, Result};

use crate::admission::Gate;
use crate::backend::pohunek::Pohunek;
use crate::bridge::API_REVISION;
use crate::config::Config;
use crate::ghostsnap::Snapshot;

/// The result of one check: `Ok` is the detail printed after `ok`.
type Check = Result<String, String>;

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
    let mut report = |name: &str, result: Check| match result {
        Ok(detail) => println!("ok   {name:<11} {detail}"),
        Err(reason) => {
            println!("fail {name:<11} {reason}");
            failed += 1;
        }
    };

    report("backend", check_backend(&config));
    report("socket", check_socket(&config.socket));
    report("snapshot", check_snapshot(&config.snapshot_file));
    report("pohunekd", check_pohunekd(&config).await);
    report("rex api", check_rex_api(&config));
    report("admission", check_admission(&config));

    if failed > 0 {
        return Err(anyhow!("{failed} of 7 checks failed"));
    }
    println!();
    println!("ok: the deployment is ready");
    Ok(())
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

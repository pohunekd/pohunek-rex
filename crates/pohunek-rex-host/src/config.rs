//! The deployment configuration of `serve`.
//!
//! `serve` reads one file, written by `install` and meant to be edited by the
//! owner: the socket path, the allowlist, the live-scope bound, the log
//! directory and the snapshot. Every required key must be present and valid, so
//! the bridge fails at start with a reason naming the file and the key instead
//! of inventing a default for a security-relevant value.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::admission;

/// The `auto` value of `pohunek_socket`: the daemon's local socket.
pub const POHUNEK_SOCKET_AUTO: &str = "auto";

/// The parsed deployment configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Absolute path of the Unix socket the bridge listens on. `install` puts
    /// it under `$XDG_RUNTIME_DIR/pohunek-rex/`.
    pub socket: PathBuf,
    /// Absolute directory the bridge writes its JSON lines log to.
    pub log_dir: PathBuf,
    /// Absolute path of the GHOSTSNP snapshot the data channel replays.
    pub snapshot_file: PathBuf,
    /// Remote addresses an admitted ssh login may come from, as IP literals.
    /// The gate's only source of admitted hosts; required and non-empty.
    pub allow_remote_host: Vec<String>,
    /// How many seconds the live-session-scope check may wait on the Pohunek
    /// daemon for one connection.
    pub live_scope_timeout_secs: u64,
    /// Pohunek daemon socket, or `auto` for
    /// `$XDG_RUNTIME_DIR/pohunek/daemon.sock`.
    #[serde(default = "default_pohunek_socket")]
    pub pohunek_socket: String,
    /// Answer with the fixed fake session of gate G1 instead of Pohunek. A
    /// development aid for the manual checks; a deployment leaves it false.
    #[serde(default)]
    pub fake: bool,
    /// How much the log records: `debug`, `info`, `warn` or `error`. `info`
    /// records one line per request; `debug` also records the kind of every
    /// `block.event` (never its payload) and every HTTP request, which is what
    /// a diagnosis of Rex.app's own behaviour needs.
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

fn default_pohunek_socket() -> String {
    POHUNEK_SOCKET_AUTO.to_owned()
}

fn default_log_level() -> String {
    LOG_LEVEL_INFO.to_owned()
}

/// The log level a config without `log_level` gets.
pub const LOG_LEVEL_INFO: &str = "info";
/// The log levels a config may name.
pub const LOG_LEVELS: [&str; 4] = ["debug", "info", "warn", "error"];

/// The runtime directory the deployment puts the bridge socket in:
/// `$XDG_RUNTIME_DIR/pohunek-rex`. `None` when `XDG_RUNTIME_DIR` is unset.
#[must_use]
pub fn runtime_socket_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(|runtime| Path::new(&runtime).join("pohunek-rex"))
}

/// The record of the lab Rex binary's API revision, beside the snapshot.
///
/// `install` writes the revision `rex server status --json` reports (the lab
/// binary's compiled-in revision; the control method `server.status` alone
/// omits it on `0.1.0-preview.25`); `doctor` reads it back and compares it with
/// the revision the bridge compiles in, so the api check can fail.
#[must_use]
pub fn api_revision_record(snapshot_file: &Path) -> PathBuf {
    snapshot_file.with_extension("api-revision.json")
}

impl Config {
    /// Read, parse and validate the configuration file at `path`.
    ///
    /// Every failure names the file so the owner can fix it. A value that is
    /// not an absolute path, a zero live-scope bound, an empty allowlist or an
    /// allowlist entry that is not an IP literal is refused: those are the
    /// gate's preconditions, and none has a safe default.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read the config file {}", path.display()))?;
        let config: Self = toml::from_str(&text)
            .with_context(|| format!("failed to parse the config file {}", path.display()))?;
        config
            .validate()
            .with_context(|| format!("invalid config file {}", path.display()))?;
        Ok(config)
    }

    /// Check the required values, without reading anything else.
    pub fn validate(&self) -> Result<()> {
        require_absolute("socket", &self.socket)?;
        require_absolute("log_dir", &self.log_dir)?;
        require_absolute("snapshot_file", &self.snapshot_file)?;
        if self.live_scope_timeout_secs == 0 {
            bail!(
                "live_scope_timeout_secs must be at least 1 second; a zero bound would refuse every admissible peer"
            );
        }
        if self.allow_remote_host.is_empty() {
            bail!("allow_remote_host must list at least one remote address");
        }
        // The same parser the gate uses: an entry that is not an IP literal
        // must stop the bridge before it binds anything.
        admission::parse_allowlist(&self.allow_remote_host)?;
        if self.pohunek_socket != POHUNEK_SOCKET_AUTO {
            require_absolute("pohunek_socket", Path::new(&self.pohunek_socket))?;
        }
        if !LOG_LEVELS.contains(&self.log_level.as_str()) {
            bail!(
                "log_level must be one of {}; it is {:?}",
                LOG_LEVELS.join(", "),
                self.log_level
            );
        }
        Ok(())
    }

    /// The allowlist, parsed and canonicalised the way the gate reads it.
    pub fn allow_remote_hosts(&self) -> Result<Vec<IpAddr>> {
        admission::parse_allowlist(&self.allow_remote_host)
    }

    /// The bound on the live-session-scope check of one connection.
    #[must_use]
    pub fn live_scope_timeout(&self) -> Duration {
        Duration::from_secs(self.live_scope_timeout_secs)
    }

    /// The JSON lines log file inside `log_dir`.
    #[must_use]
    pub fn log_file(&self) -> PathBuf {
        self.log_dir.join("bridge.jsonl")
    }

    /// Render the configuration as TOML. `install` writes the result.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).context("failed to render the config as TOML")
    }
}

/// Require an absolute path for `key`.
fn require_absolute(key: &str, path: &Path) -> Result<()> {
    if !path.is_absolute() {
        bail!("{key} must be an absolute path, got {}", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{api_revision_record, Config};
    use std::path::Path;
    use std::path::PathBuf;

    fn base() -> Config {
        Config {
            socket: PathBuf::from("/run/user/1000/pohunek-rex/bridge.sock"),
            log_dir: PathBuf::from("/home/u/.local/state/pohunek-rex/logs"),
            snapshot_file: PathBuf::from("/home/u/.local/state/pohunek-rex/snapshot.ghostsnap"),
            allow_remote_host: vec!["203.0.113.7".to_owned()],
            live_scope_timeout_secs: 5,
            pohunek_socket: "auto".to_owned(),
            fake: false,
            log_level: "info".to_owned(),
        }
    }

    fn parse(text: &str) -> anyhow::Result<Config> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    #[test]
    fn round_trips_through_toml() {
        let config = base();
        let text = config.to_toml().expect("render");
        assert_eq!(parse(&text).expect("parse"), config);
    }

    #[test]
    fn a_missing_required_key_is_an_error() {
        let text = r#"
            socket = "/run/user/1000/pohunek-rex/bridge.sock"
            log_dir = "/home/u/.local/state/pohunek-rex/logs"
            snapshot_file = "/home/u/.local/state/pohunek-rex/snapshot.ghostsnap"
            live_scope_timeout_secs = 5
        "#;
        let error = parse(text).expect_err("no allowlist");
        assert!(
            error.to_string().contains("allow_remote_host"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn an_unknown_key_is_an_error() {
        let text = r#"
            socket = "/run/user/1000/pohunek-rex/bridge.sock"
            log_dir = "/home/u/.local/state/pohunek-rex/logs"
            snapshot_file = "/home/u/.local/state/pohunek-rex/snapshot.ghostsnap"
            allow_remote_host = ["203.0.113.7"]
            live_scope_timeout_secs = 5
            allow_remote_hosts = ["203.0.113.8"]
        "#;
        assert!(parse(text).is_err());
    }

    #[test]
    fn a_relative_path_is_refused() {
        let mut config = base();
        config.socket = PathBuf::from("pohunek-rex/bridge.sock");
        let text = config.to_toml().expect("render");
        let error = parse(&text).expect_err("relative socket");
        assert!(
            error.to_string().contains("absolute"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_zero_live_scope_bound_is_refused() {
        let mut config = base();
        config.live_scope_timeout_secs = 0;
        let text = config.to_toml().expect("render");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn a_missing_log_level_defaults_to_info_and_a_known_one_is_kept() {
        let text = r#"
            socket = "/run/user/1000/pohunek-rex/bridge.sock"
            log_dir = "/home/u/.local/state/pohunek-rex/logs"
            snapshot_file = "/home/u/.local/state/pohunek-rex/snapshot.ghostsnap"
            allow_remote_host = ["203.0.113.7"]
            live_scope_timeout_secs = 5
        "#;
        assert_eq!(parse(text).expect("a default level").log_level, "info");
        let mut config = base();
        config.log_level = "debug".to_owned();
        let text = config.to_toml().expect("render");
        assert_eq!(parse(&text).expect("a known level").log_level, "debug");
        config.log_level = "trace".to_owned();
        let text = config.to_toml().expect("render");
        let error = parse(&text).expect_err("an unknown level");
        assert!(error.to_string().contains("log_level"), "{error}");
    }

    #[test]
    fn an_empty_allowlist_is_refused() {
        let mut config = base();
        config.allow_remote_host.clear();
        let text = config.to_toml().expect("render");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn a_non_ip_allowlist_entry_is_refused() {
        let mut config = base();
        config.allow_remote_host = vec!["host.example.net".to_owned()];
        let text = config.to_toml().expect("render");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn a_relative_pohunek_socket_is_refused() {
        let mut config = base();
        config.pohunek_socket = "pohunek/daemon.sock".to_owned();
        let text = config.to_toml().expect("render");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn auto_pohunek_socket_is_accepted() {
        assert!(parse(&base().to_toml().expect("render")).is_ok());
    }

    #[test]
    fn the_api_revision_record_sits_beside_the_snapshot() {
        assert_eq!(
            api_revision_record(Path::new("/state/snapshot.ghostsnap")),
            PathBuf::from("/state/snapshot.api-revision.json")
        );
    }
}

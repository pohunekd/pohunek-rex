//! `install`: the one-time deployment of the bridge.
//!
//! `install` generates the GHOSTSNP snapshot with a private lab Rex server,
//! writes the deployment config and the user unit, and prints the commands the
//! owner runs. It never enables or starts the unit, and it never writes into the
//! owner's systemd unit directory: installing the unit is the owner's step.
//!
//! Nothing Rex produces is written into the repository: the snapshot lands in
//! the state directory, and the lab server's own state stays in a temporary
//! directory that is removed again.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::config::{self, Config};
use crate::ghostsnap::Snapshot;

/// The embedded user unit. `install` substitutes `@BINARY@` and `@CONFIG@`.
const UNIT_TEMPLATE: &str = include_str!("../../../systemd/pohunek-rex-host.service");

/// How long to wait for the lab Rex server to publish its socket.
const LAB_START_TIMEOUT: Duration = Duration::from_secs(30);

/// How long to wait for the lab Rex server to stop before it is killed.
const LAB_STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// The inputs of an install run.
pub struct Options {
    /// Install root. `None` uses the XDG config and state directories.
    pub prefix: Option<PathBuf>,
    /// Remote addresses an admitted ssh login may come from.
    pub allow_remote_host: Vec<String>,
    /// The live-session-scope bound, in seconds.
    pub live_scope_timeout_secs: u64,
    /// The Rex binary the snapshot is generated with.
    pub rex: PathBuf,
    /// Pohunek daemon socket, or `auto`.
    pub pohunek_socket: String,
    /// Set `fake = true` in the written config: a development aid.
    pub fake: bool,
}

/// The concrete paths of one install.
struct Layout {
    config: PathBuf,
    unit: PathBuf,
    log_dir: PathBuf,
    snapshot: PathBuf,
    socket: PathBuf,
    lab_root: PathBuf,
}

impl Layout {
    fn resolve(prefix: Option<&Path>, socket: PathBuf) -> Result<Self> {
        let (config, unit, log_dir, snapshot, lab_root) = match prefix {
            Some(root) => {
                let state = root.join("state");
                (
                    root.join("config.toml"),
                    root.join("pohunek-rex-host.service"),
                    state.join("logs"),
                    state.join("snapshot.ghostsnap"),
                    state,
                )
            }
            None => {
                let config_dir = xdg_dir("XDG_CONFIG_HOME", ".config")?.join("pohunek-rex-host");
                let state_dir = xdg_dir("XDG_STATE_HOME", ".local/state")?.join("pohunek-rex-host");
                (
                    config_dir.join("config.toml"),
                    config_dir.join("pohunek-rex-host.service"),
                    state_dir.join("logs"),
                    state_dir.join("snapshot.ghostsnap"),
                    state_dir,
                )
            }
        };
        Ok(Self {
            config,
            unit,
            log_dir,
            snapshot,
            socket,
            lab_root,
        })
    }
}

/// Run the install.
pub async fn run(options: Options) -> Result<()> {
    let socket = config::runtime_socket_dir()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "XDG_RUNTIME_DIR is not set, so the socket cannot be placed under $XDG_RUNTIME_DIR/pohunek-rex"
            )
        })?
        .join("bridge.sock");
    let layout = Layout::resolve(options.prefix.as_deref(), socket)?;
    let config = Config {
        socket: layout.socket.clone(),
        log_dir: layout.log_dir.clone(),
        snapshot_file: layout.snapshot.clone(),
        allow_remote_host: options.allow_remote_host.clone(),
        live_scope_timeout_secs: options.live_scope_timeout_secs,
        pohunek_socket: options.pohunek_socket.clone(),
        fake: options.fake,
    };
    config
        .validate()
        .context("the install arguments are not a valid config")?;

    // The socket directory holds the bridge socket and, on this host, the lab
    // server's socket while the snapshot is generated.
    let socket_dir = layout
        .socket
        .parent()
        .context("the socket path has no parent directory")?;
    ensure_private_dir(socket_dir)?;

    let snapshot = generate_snapshot(&layout, &options.rex).await?;
    write_private_file(&layout.snapshot, &snapshot)?;
    write_config(&layout.config, &config)?;
    write_unit(&layout.unit, &layout.config)?;

    print_summary(&layout, &config);
    Ok(())
}

/// Generate the snapshot with a private lab Rex server.
async fn generate_snapshot(layout: &Layout, rex: &Path) -> Result<Vec<u8>> {
    let lab = layout.lab_root.join(format!("lab-{}", random_hex()));
    let lab_socket = lab.join("rex-lab.sock");
    let lab_state = lab.join("rex-state");
    let probe_out = lab.join("probe");
    std::fs::create_dir_all(&lab).with_context(|| format!("failed to create {}", lab.display()))?;
    std::fs::set_permissions(&lab, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .with_context(|| format!("failed to set the mode of {}", lab.display()))?;

    let log_path = lab.join("rex-lab.log");
    let log = std::fs::File::create(&log_path)
        .with_context(|| format!("failed to create {}", log_path.display()))?;
    let log_err = log
        .try_clone()
        .context("failed to clone the lab log handle")?;

    let mut server = std::process::Command::new(rex)
        .arg("server")
        .arg("run")
        .arg("--listen")
        .arg(format!("unix://{}", lab_socket.display()))
        .arg("--state-dir")
        .arg(&lab_state)
        .arg("--restore=false")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .with_context(|| format!("failed to run {} server run", rex.display()))?;
    let pid = server.id();

    let result = async {
        wait_for_socket(&lab_socket, &mut server, &log_path).await?;
        crate::probe::run(&lab_socket, &probe_out, None, None, None).await?;
        let frame = read_first_frame(&probe_out)?;
        snapshot_from_frame(&frame)
    }
    .await;
    // Stop the lab server by its exact pid, then remove its scratch directory.
    stop_server(&mut server, pid);
    let _ = std::fs::remove_dir_all(&lab);
    result
}

/// Wait until the lab server publishes its socket, or it exits early.
async fn wait_for_socket(
    socket: &Path,
    server: &mut std::process::Child,
    log_path: &Path,
) -> Result<()> {
    let deadline = Instant::now() + LAB_START_TIMEOUT;
    loop {
        if socket.exists() {
            return Ok(());
        }
        if let Some(status) = server
            .try_wait()
            .context("failed to poll the lab Rex server")?
        {
            let tail = read_tail(log_path);
            bail!("the lab Rex server exited with {status} before it listened; log tail:\n{tail}");
        }
        if Instant::now() >= deadline {
            bail!(
                "the lab Rex server did not listen on {} within {} seconds",
                socket.display(),
                LAB_START_TIMEOUT.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Read and parse the first terminal frame the probe wrote.
fn read_first_frame(probe_out: &Path) -> Result<Vec<u8>> {
    let path = probe_out.join("data-first-frame.bin");
    std::fs::read(&path).with_context(|| {
        format!(
            "failed to read {}; the probe did not capture a first frame",
            path.display()
        )
    })
}

/// Cut the GHOSTSNP snapshot out of the first frame.
fn snapshot_from_frame(frame: &[u8]) -> Result<Vec<u8>> {
    let parsed = Snapshot::parse(frame).context("the probe's first frame is not a GHOSTSNP")?;
    let through = parsed
        .through_finish(frame)
        .context("the probe's first frame has no FINISH record")?;
    if through.is_empty() {
        bail!("the probe's first frame cut to an empty snapshot");
    }
    Ok(through.to_vec())
}

/// Send SIGTERM to the lab server's exact pid, then wait, then kill it.
fn stop_server(server: &mut std::process::Child, pid: u32) {
    // SAFETY: `kill` is called with this process's own child pid and SIGTERM.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGTERM);
    }
    let deadline = Instant::now() + LAB_STOP_TIMEOUT;
    while Instant::now() < deadline {
        match server.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => break,
        }
    }
    let _ = server.kill();
    let _ = server.wait();
}

/// Create `dir` with mode 0700, and hold an existing one to 0700.
fn ensure_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("failed to create {}", dir.display()))?;
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .with_context(|| format!("failed to set the mode of {}", dir.display()))?;
    Ok(())
}

/// Write `bytes` to `path` with mode 0600.
fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    std::fs::write(path, bytes).with_context(|| format!("failed to write {}", path.display()))?;
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .with_context(|| format!("failed to set the mode of {}", path.display()))?;
    Ok(())
}

/// Write the deployment config.
fn write_config(path: &Path, config: &Config) -> Result<()> {
    let text = config.to_toml()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    std::fs::write(path, text).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

/// Render the unit template with the real binary and config paths.
fn write_unit(unit: &Path, config: &Path) -> Result<()> {
    let binary = std::env::current_exe().context("failed to find this binary")?;
    let text = UNIT_TEMPLATE
        .replace("@BINARY@", &binary.to_string_lossy())
        .replace("@CONFIG@", &config.to_string_lossy());
    if let Some(parent) = unit.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    std::fs::write(unit, text).with_context(|| format!("failed to write {}", unit.display()))?;
    Ok(())
}

/// Print what was written and the commands the owner runs.
fn print_summary(layout: &Layout, config: &Config) {
    println!("Installed:");
    println!("  config    {}", layout.config.display());
    println!("  snapshot  {}", layout.snapshot.display());
    println!("  log dir   {}", layout.log_dir.display());
    println!("  socket    {}", layout.socket.display());
    println!("  unit      {}", layout.unit.display());
    println!();
    println!("The unit is written but not enabled or started. To install and start it, run:");
    println!("  systemctl --user link {}", layout.unit.display());
    println!("  systemctl --user daemon-reload");
    println!("  systemctl --user enable --now pohunek-rex-host.service");
    println!();
    println!("Then add this host in Rex.app on the Mac:");
    println!("  ssh://<user>@<host>:<port>{}", config.socket.display());
}

/// A short random hex string for a scratch directory name.
fn random_hex() -> String {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).expect("system randomness");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Read the last few lines of a log file, for an error message.
fn read_tail(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|text| {
            let lines: Vec<&str> = text.lines().rev().take(10).collect();
            lines.into_iter().rev().collect::<Vec<_>>().join("\n")
        })
        .unwrap_or_else(|_| "(no log)".to_owned())
}

/// The XDG directory named by `env`, falling back to `$HOME/<fallback>`.
fn xdg_dir(env: &str, fallback: &str) -> Result<PathBuf> {
    match std::env::var_os(env).filter(|value| !value.is_empty()) {
        Some(value) => Ok(PathBuf::from(value)),
        None => {
            let home = std::env::var_os("HOME")
                .filter(|value| !value.is_empty())
                .ok_or_else(|| anyhow::anyhow!("neither {env} nor HOME is set"))?;
            Ok(Path::new(&home).join(fallback))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{snapshot_from_frame, Layout};

    #[test]
    fn a_non_ghostsnap_frame_is_refused() {
        let error = snapshot_from_frame(b"not a ghost snapshot").expect_err("not GHOSTSNP");
        assert!(
            error.to_string().contains("GHOSTSNP"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn the_prefix_resolves_under_the_root() {
        let layout = Layout::resolve(
            Some(std::path::Path::new("/tmp/prefix")),
            std::path::PathBuf::from("/run/user/1000/pohunek-rex/bridge.sock"),
        )
        .expect("resolve");
        assert_eq!(
            layout.config,
            std::path::PathBuf::from("/tmp/prefix/config.toml")
        );
        assert_eq!(
            layout.snapshot,
            std::path::PathBuf::from("/tmp/prefix/state/snapshot.ghostsnap")
        );
        assert_eq!(
            layout.socket,
            std::path::PathBuf::from("/run/user/1000/pohunek-rex/bridge.sock")
        );
    }
}

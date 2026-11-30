//! `pohunek-rex-host`: the D spike, Pohunek served to Rex as a host.
//!
//! Two subcommands. `probe` is a client for a real lab Rex server: it captures
//! the control frames, the data handshake and the first terminal frame into a
//! scratch directory, so the bridge is built against observed shapes instead of
//! guesses. `serve` is the bridge itself: it answers the Rex host protocol on a
//! Unix socket with a fixed fake session (G1) or with real Pohunek sessions
//! (G2, G3).

// `pub` keeps the pure decision core reachable in intermediate commits that
// wire it later; the table tests use it directly.
pub mod admission;
mod backend;
mod bridge;
mod cli;
mod ghostsnap;
mod help;
mod ids;
mod log;
mod probe;

use anyhow::{bail, Result};
use clap::Parser;

use crate::cli::{Cli, Command};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Probe {
            rex_socket,
            out,
            session,
            block,
            write,
        } => {
            probe::run(
                &rex_socket,
                &out,
                session.as_deref(),
                block.as_deref(),
                write.as_deref(),
            )
            .await
        }
        Command::Serve {
            listen,
            log_file,
            pohunek_socket,
            fake,
            snapshot_file,
            exec,
            allow_remote_host,
            live_scope_timeout,
        } => {
            // Fail fast at start: the allowlist is the gate's only source of
            // admitted hosts, and a value that is not an IP literal must stop
            // the bridge before it binds anything.
            let allow_remote_hosts = admission::parse_allowlist(&allow_remote_host)?;
            if live_scope_timeout == 0 {
                bail!(
                    "--live-scope-timeout must be at least 1 second; a zero bound would refuse every admissible peer"
                );
            }
            bridge::run(bridge::Options {
                listen,
                log_file,
                pohunek_socket,
                fake,
                snapshot_file,
                exec,
                allow_remote_hosts,
                live_scope_timeout: std::time::Duration::from_secs(live_scope_timeout),
            })
            .await
        }
    }
}

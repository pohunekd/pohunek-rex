//! `pohunek-rex-host`: the D spike, Pohunek served to Rex as a host.
//!
//! `probe` is a client for a real lab Rex server: it captures the control
//! frames, the data handshake and the first terminal frame into a scratch
//! directory, so the bridge is built against observed shapes instead of guesses.
//! `serve` is the bridge itself: it answers the Rex host protocol on a Unix
//! socket, with a fixed fake session (G1) or with real Pohunek sessions (G2,
//! G3), from a deployment config file. `install` writes that config, the
//! GHOSTSNP snapshot and the user unit; `doctor` checks a deployment.

// `pub` keeps the pure decision core reachable in intermediate commits that
// wire it later; the table tests use it directly.
pub mod admission;
mod backend;
mod bridge;
mod catalogue;
mod cli;
mod config;
mod doctor;
mod ghostsnap;
mod help;
mod ids;
mod install;
mod keys;
mod log;
mod modes;
mod probe;
mod stream;

use anyhow::Result;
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
        Command::Serve { config, exec } => {
            let config = config::Config::load(&config)?;
            let allow_remote_hosts = config.allow_remote_hosts()?;
            bridge::run(bridge::Options {
                listen: config.socket.clone(),
                log_file: config.log_file(),
                pohunek_socket: config.pohunek_socket.clone(),
                fake: config.fake,
                snapshot_file: config.snapshot_file.clone(),
                exec,
                allow_remote_hosts,
                live_scope_timeout: config.live_scope_timeout(),
                log_level: config.log_level.clone(),
            })
            .await
        }
        Command::Install {
            prefix,
            allow_remote_host,
            live_scope_timeout,
            rex,
            pohunek_socket,
            fake,
        } => {
            install::run(install::Options {
                prefix,
                allow_remote_host,
                live_scope_timeout_secs: live_scope_timeout,
                rex,
                pohunek_socket,
                fake,
            })
            .await
        }
        Command::Doctor { config } => doctor::run(&config).await,
    }
}

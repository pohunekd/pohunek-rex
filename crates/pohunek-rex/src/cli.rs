//! The command line: one global `--pohunek-bin` and one subcommand.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "pohunek-rex", about = "Pohunek sessions in Rex")]
pub struct Cli {
    /// Absolute path of the `pohunek` CLI that this binary calls.
    ///
    /// It comes before the subcommand, and every subcommand needs it: there is
    /// no default.
    #[arg(long, value_name = "PATH", required = true)]
    pub pohunek_bin: PathBuf,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print the Pohunek sessions picker: title and items.
    Sessions,
    /// Print the Rex ops that open one session, read from stdin.
    Open {
        /// Pohunek session id, as `sessions` prints it.
        session_id: String,
    },
    /// Print the environment and CLI checks.
    Doctor,
}

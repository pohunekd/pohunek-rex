//! The command line of the spike binary.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "pohunek-rex-host", about = "Pohunek as a Rex host (D spike)")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run as a client of a real lab Rex server and capture its protocol shapes.
    ///
    /// Writes the control frames, the data handshake, the first terminal frame,
    /// `GET /api/help` and `GET /llms.txt` into the output directory. The
    /// captured bytes never leave the scratch directory.
    Probe {
        /// Unix socket of the lab Rex server.
        #[arg(long, value_name = "PATH")]
        rex_socket: PathBuf,

        /// Directory the capture is written to.
        #[arg(long, value_name = "DIR")]
        out: PathBuf,

        /// Attach to this session instead of creating one. The bridge has a
        /// fixed session, so the spike's second probe run uses it.
        #[arg(long, value_name = "SESSION_ID")]
        session: Option<String>,

        /// Use this block instead of the session's first one.
        #[arg(long, value_name = "BLOCK_ID")]
        block: Option<String>,

        /// Type this text into the first block while the data connection is
        /// open, the way a Rex client types into a terminal.
        #[arg(long, value_name = "TEXT")]
        write: Option<String>,
    },

    /// Serve the Rex host protocol on a Unix socket.
    Serve {
        /// Deployment configuration: the socket, the log directory, the
        /// snapshot, the allowlist and the live-scope bound. Every required
        /// key must be present; there is no default for a security-relevant
        /// value.
        #[arg(long, value_name = "PATH")]
        config: PathBuf,

        /// Run this command once the socket listens, then exit. Everything after
        /// `--` is the command; the spike uses it for the manual checks.
        #[arg(last = true, value_name = "ARGV")]
        exec: Vec<String>,
    },

    /// Install the deployment: generate the snapshot with a lab Rex server,
    /// write the config and the user unit, and print the owner's commands.
    ///
    /// The unit is written but never enabled or started.
    Install {
        /// Install root. Default: the XDG config and state directories.
        #[arg(long, value_name = "DIR")]
        prefix: Option<PathBuf>,

        /// Remote address an admitted ssh login may come from, as an IP
        /// literal. Repeat for more than one.
        #[arg(long, value_name = "ADDR", required = true)]
        allow_remote_host: Vec<String>,

        /// How many seconds the live-session-scope check may wait on the
        /// Pohunek daemon for one connection.
        #[arg(long, value_name = "SECS", required = true)]
        live_scope_timeout: u64,

        /// The Rex binary the snapshot is generated with.
        #[arg(long, value_name = "PATH", default_value = "rex")]
        rex: PathBuf,

        /// Pohunek daemon socket, or `auto` for `$XDG_RUNTIME_DIR/pohunek/daemon.sock`.
        #[arg(long, value_name = "PATH|auto", default_value = "auto")]
        pohunek_socket: String,

        /// Write `fake = true` into the config: a development aid for the
        /// manual checks. A real install omits this.
        #[arg(long)]
        fake: bool,
    },

    /// Check an installed deployment: the config, the socket, the snapshot, a
    /// Pohunek daemon reach, the Rex API revision and the admission
    /// preconditions. Exits non-zero when any check fails.
    Doctor {
        /// The config file written by `install`.
        #[arg(long, value_name = "PATH")]
        config: PathBuf,
    },
}

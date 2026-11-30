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
        /// Absolute path of the Unix socket the bridge listens on.
        #[arg(long, value_name = "PATH")]
        listen: PathBuf,

        /// JSON lines log file. Every control request and response is written.
        #[arg(long, value_name = "PATH")]
        log_file: PathBuf,

        /// Pohunek daemon socket, or `auto` for `$XDG_RUNTIME_DIR/pohunek/daemon.sock`.
        #[arg(long, value_name = "PATH|auto", default_value = "auto")]
        pohunek_socket: String,

        /// Answer with the fixed fake session of gate G1 instead of Pohunek.
        #[arg(long)]
        fake: bool,

        /// File holding the GHOSTSNP snapshot the data channel replays (G1).
        #[arg(long, value_name = "PATH")]
        snapshot_file: Option<PathBuf>,

        /// Run this command once the socket listens, then exit. Everything after
        /// `--` is the command; the spike uses it for the manual checks.
        #[arg(last = true, value_name = "ARGV")]
        exec: Vec<String>,

        /// Remote address an admitted ssh login may come from, as an IP
        /// literal. Repeat for more than one. Required: the allowlist is the
        /// admission gate's only source of admitted hosts, and the bridge
        /// fails at start without it.
        #[arg(long, value_name = "ADDR", required = true)]
        allow_remote_host: Vec<String>,

        /// How many seconds the live-session-scope check may wait on the
        /// Pohunek daemon for one connection. Required: the bound is part of
        /// the admission precondition, and the bridge fails at start without
        /// one.
        #[arg(long, value_name = "SECS", required = true)]
        live_scope_timeout: u64,
    },
}

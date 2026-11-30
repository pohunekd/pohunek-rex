//! The command line: one global `--pohunek-bin` flag before the subcommand.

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
    /// Print the session tree picker: title and items indented by depth.
    Tree,
    /// Print the Rex ops that open one session, read from stdin.
    Open {
        /// Pohunek session id, as `sessions` prints it.
        session_id: String,
    },
    /// Print the Rex ops that open a session and every live session under it,
    /// read from stdin.
    ///
    /// The id may be any session of a tree; ops are built for its root.
    OpenTree {
        /// Pohunek session id of a root, or of anything under it.
        root_id: String,
    },
    /// Print the Rex ops that open the first blocked session, read from stdin.
    NextBlocked,
    /// Send one session a prompt, read from stdin.
    SendPrompt {
        /// Pohunek session id, as `sessions` prints it.
        session_id: String,
    },
    /// Show a session's diff through a pager in this pane.
    Diff {
        /// Pohunek session id, as `sessions` prints it.
        session_id: String,

        /// The pager program and its arguments, such as `less -R`.
        #[arg(
            long,
            value_name = "ARGV",
            num_args = 1..,
            required = true,
            allow_hyphen_values = true
        )]
        pager: Vec<String>,
    },
    /// Stop one session and append the outcome to a JSON lines file.
    ///
    /// Stopping may take a long time, so the caller runs this detached and
    /// reads the log file later.
    Stop {
        /// Pohunek session id, as `sessions` prints it.
        session_id: String,

        /// The log file; its directory is created when it is missing.
        #[arg(long, value_name = "PATH")]
        log_file: PathBuf,
    },
    /// Rename one session.
    Rename {
        /// Pohunek session id, as `sessions` prints it.
        session_id: String,

        /// The new display name.
        name: String,
    },
    /// Print the runtime picker: title and items.
    Runtimes,
    /// Print the project picker: title and items.
    Projects,
    /// Start a Pohunek session in this pane, then become `pohunek attach`.
    ///
    /// Runs outside the Rex action, because creating a session may take far
    /// longer than an action may last. The prompt is read from stdin, never from
    /// argv.
    New {
        /// Installed runtime or host profile, as `runtimes` lists it.
        #[arg(long, value_name = "AGENT")]
        agent: String,

        /// Project id or label on the target host.
        #[arg(long, value_name = "PROJECT")]
        project: Option<String>,

        /// Branch of a dedicated worktree, taken from the project's checkout.
        #[arg(long, value_name = "BRANCH")]
        branch: Option<String>,

        /// Name for the Pohunek session and its Rex tab.
        #[arg(long, value_name = "NAME")]
        name: Option<String>,

        /// Absolute path of the `rex` CLI, used to relabel the tab.
        #[arg(long, value_name = "PATH")]
        rex_bin: PathBuf,
    },
    /// Print the environment and CLI checks.
    Doctor,
}

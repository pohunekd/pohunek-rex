//! Replaces the process with `pohunek attach <id>`.

use std::os::unix::process::CommandExt;

/// Runs `pohunek attach <id>` in place of this process and returns only the
/// error, because `exec` never comes back when it works.
///
/// `pohunek` is a bare name, so the foreground command line is exactly what a
/// Rex resume rule matches (plan D-4).
pub fn exec_attach(session_id: &str) -> std::io::Error {
    std::process::Command::new("pohunek")
        .arg("attach")
        .arg(session_id)
        .exec()
}

//! Runs the `pohunek` CLI and unwraps its JSON envelope.
//!
//! Every subcommand of Pohunek's CLI prints one envelope:
//! `{"cli_version", "protocol", "ok": <result>}` on success and
//! `{"cli_version", "protocol", "err": {"class", "code", "msg"}}` on failure.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use serde_json::Value;

/// Bytes of stderr quoted in an error when stdout is not JSON.
const STDERR_HEAD_BYTES: usize = 200;

pub struct Pohunek {
    bin: PathBuf,
}

impl Pohunek {
    pub fn new(bin: PathBuf) -> Self {
        Self { bin }
    }

    /// The path of the CLI, for a caller that runs it without `--json`.
    pub fn bin(&self) -> &Path {
        &self.bin
    }

    /// Runs `bin <args> --json` and returns its `ok` value.
    ///
    /// `stdin` is written to the child when given; `--json` is always appended
    /// here, never passed by a caller.
    pub fn call(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<Value> {
        self.run(args, stdin, false)
    }

    /// Like [`Pohunek::call`], but the child writes to this process's stderr,
    /// so a slow `session new` shows its hook progress in the pane.
    pub fn call_showing_stderr(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<Value> {
        self.run(args, stdin, true)
    }

    fn run(&self, args: &[&str], stdin: Option<&[u8]>, inherit_stderr: bool) -> Result<Value> {
        let mut argv: Vec<&str> = args.to_vec();
        argv.push("--json");
        let command = args.first().copied().unwrap_or_default();

        let mut child = Command::new(&self.bin)
            .args(&argv)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(if inherit_stderr {
                Stdio::inherit()
            } else {
                Stdio::piped()
            })
            .spawn()
            .with_context(|| format!("failed to run {}", self.bin.display()))?;

        // A program that exits before reading all of its input closes the pipe,
        // so a write can fail while the envelope on stdout is still valid.
        let write_error = match (stdin, child.stdin.take()) {
            (Some(input), Some(mut pipe)) => pipe.write_all(input).err(),
            _ => None,
        };

        let output = child
            .wait_with_output()
            .with_context(|| format!("failed to wait for {}", self.bin.display()))?;
        if let Some(error) = write_error {
            bail!("failed to write to `pohunek {command}`: {error}");
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let envelope: Value = match serde_json::from_str(&stdout) {
            Ok(value) => value,
            Err(error) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let head = head(&stderr, STDERR_HEAD_BYTES).trim();
                if head.is_empty() {
                    bail!("pohunek {command} did not print JSON ({error})");
                }
                bail!("pohunek {command} did not print JSON ({error}); stderr: {head}");
            }
        };

        if let Some(err) = envelope.get("err") {
            bail!(
                "pohunek {command} failed: {}: {}",
                text(err, "code"),
                text(err, "msg")
            );
        }
        match envelope.get("ok") {
            Some(ok) => Ok(ok.clone()),
            None => bail!("pohunek {command} printed an envelope without \"ok\""),
        }
    }
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("unknown")
}

/// The first `limit` bytes of `text`, cut at a character boundary.
fn head(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

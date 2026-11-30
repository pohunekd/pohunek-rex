//! JSON lines logging for the spike: one object per line, fields flattened.
//!
//! The bridge writes every control request and response here, so
//! `docs/spike-d.md` can name the methods Rex.app and the `rex` CLI really
//! called. Terminal payload bytes are never logged, and the file is opened
//! 0600: it records method names and counts only, but it is still a record of
//! one person's terminal use.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use tracing_subscriber::fmt::MakeWriter;

/// Install the subscriber that writes JSON lines to `path`.
pub fn init(path: &Path) -> Result<()> {
    if let Some(directory) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
        std::fs::create_dir_all(directory)
            .with_context(|| format!("failed to create {}", directory.display()))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    // A log created by an earlier run may carry the umask mode.
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o600))
        .with_context(|| format!("failed to set the mode of {}", path.display()))?;
    let file = Arc::new(Mutex::new(file));
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_span_list(false)
        .with_ansi(false)
        .with_writer(Lines(file))
        .init();
    Ok(())
}

/// A `MakeWriter` that clones the shared file for each line.
#[derive(Clone)]
struct Lines(Arc<Mutex<File>>);

impl<'a> MakeWriter<'a> for Lines {
    type Writer = Shared;

    fn make_writer(&'a self) -> Self::Writer {
        Shared(self.0.clone())
    }
}

struct Shared(Arc<Mutex<File>>);

impl io::Write for Shared {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut file = self.0.lock().expect("log mutex");
        file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut file = self.0.lock().expect("log mutex");
        file.flush()
    }
}

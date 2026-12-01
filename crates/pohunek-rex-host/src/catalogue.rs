//! The daemon's session list, kept ready to serve.
//!
//! Almost every Rex request names a session, a window or a block, and answering
//! it needs the list of the sessions behind them. Reading that list is not
//! cheap: the daemon serialises every session it knows, which on a working host
//! is hundreds of sessions and hundreds of kilobytes, and the round trip alone
//! measured tens of milliseconds. Reading it once per request put that round
//! trip in the request lane of the control connection, which answers one
//! request at a time, so a keystroke waited behind the mouse moves and status
//! polls of the client in front of it.
//!
//! So the bridge keeps the list: one snapshot, refreshed in the background,
//! never older than [`Limits::max_interval`], and woken early by the Pohunek
//! session events the bridge already subscribes to. A request reads the stored
//! snapshot and never waits for a refresh; only a bridge that has never read the
//! list at all (the first moments after it starts, and the moment before the
//! first refresh lands) reads once, and every such request shares that one read.
//!
//! What the snapshot holds is what the bridge shows and what it may accept: the
//! sessions, their windows with the blocks, and the size of each terminal. A
//! write never goes through it: the bytes of a keystroke and every `block.method
//! write`, resize and attach go to the daemon, which is the authority on whether
//! the session still exists. A snapshot that is a moment behind therefore cannot
//! make something succeed that the daemon would refuse; it can only show a
//! client a stale name or size for that moment, and any block the snapshot does
//! not know is looked up at the daemon rather than refused.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;
use std::time::Duration;

use tokio::sync::Mutex as AsyncMutex;
use tokio::time::Instant;

use crate::backend::{Entry, Model, RexError, RexResult};

/// How much the catalogue may hold and how often it may be refreshed.
#[derive(Debug, Clone)]
pub struct Limits {
    /// The most sessions one snapshot may hold. A host that reports more keeps
    /// the previous snapshot and every lookup falls through to the daemon,
    /// which is slower but never wrong.
    pub max_sessions: usize,
    /// The most blocks one snapshot may hold, with the same behaviour.
    pub max_blocks: usize,
    /// How long after a refresh started the next one may start. Wakes that
    /// arrive faster than this are answered by the refresh that already ran.
    pub min_interval: Duration,
    /// The longest the refresher sleeps when nothing wakes it, which is the age
    /// a snapshot can reach without an event.
    pub max_interval: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_sessions: 4096,
            max_blocks: 4096,
            min_interval: Duration::from_millis(500),
            max_interval: Duration::from_secs(2),
        }
    }
}

/// Where one block of the snapshot lives, and how big its terminal is.
#[derive(Debug, Clone)]
pub struct BlockRef {
    /// The Pohunek session this block is, which is what a daemon call needs.
    pub pohunek_id: String,
    /// The Rex session the block belongs to, which is what ownership needs.
    pub session_id: String,
    /// The size the daemon reports for the PTY, when it reports one.
    pub size: Option<(u16, u16)>,
}

/// One read of the daemon's list, before it becomes a snapshot.
///
/// The source builds it: a Pohunek daemon one from its session list, the fake
/// session from its constants.
#[derive(Debug, Default)]
pub struct Fetched {
    pub sessions: Vec<Entry>,
    pub models: Vec<Model>,
    pub blocks: HashMap<String, BlockRef>,
    /// How many sessions the source listed, which can be far more than the
    /// snapshot keeps: a window of a Rex session is one Pohunek session, and a
    /// stopped or failed one is still listed while it is not shown.
    pub listed: usize,
}

/// Everything the bridge answers from, frozen at one read.
#[derive(Debug)]
pub struct Snapshot {
    sessions: Vec<Entry>,
    models: HashMap<String, Model>,
    blocks: HashMap<String, BlockRef>,
    listed: usize,
    built_at: Instant,
}

impl Snapshot {
    /// Freeze one read, within the limits of the catalogue.
    ///
    /// A read that does not fit is refused as a whole: keeping half of it would
    /// refuse the blocks it dropped, and the caller keeps the snapshot it has.
    pub fn build(fetched: Fetched, limits: &Limits) -> RexResult<Snapshot> {
        if fetched.sessions.len() > limits.max_sessions
            || fetched.models.len() > limits.max_sessions
        {
            return Err(RexError::new(
                "internal",
                format!(
                    "the session list does not fit the catalogue: {} sessions, {} models, at most {}",
                    fetched.sessions.len(),
                    fetched.models.len(),
                    limits.max_sessions
                ),
            ));
        }
        if fetched.blocks.len() > limits.max_blocks {
            return Err(RexError::new(
                "internal",
                format!(
                    "the block list does not fit the catalogue: {} blocks, at most {}",
                    fetched.blocks.len(),
                    limits.max_blocks
                ),
            ));
        }
        Ok(Snapshot {
            sessions: fetched.sessions,
            models: fetched
                .models
                .into_iter()
                .map(|model| (model.id.clone(), model))
                .collect(),
            blocks: fetched.blocks,
            listed: fetched.listed,
            built_at: Instant::now(),
        })
    }

    /// How long ago this snapshot was read.
    pub fn age(&self) -> Duration {
        self.built_at.elapsed()
    }

    pub fn sessions(&self) -> &[Entry] {
        &self.sessions
    }

    pub fn model(&self, session_id: &str) -> RexResult<&Model> {
        self.models
            .get(session_id)
            .ok_or_else(|| RexError::new("session_not_found", format!("no session {session_id}")))
    }

    /// The block, when this snapshot lists it under that session.
    ///
    /// A block this snapshot lists under another session is refused here, which
    /// is the same answer the daemon would give; a block it does not list at all
    /// is `None`, and the caller asks the daemon instead of refusing a block
    /// that may have just been created.
    pub fn block(&self, session_id: &str, block_id: &str) -> Option<&BlockRef> {
        self.blocks
            .get(block_id)
            .filter(|block| block.session_id == session_id)
    }

    /// Whether this snapshot lists the block at all, under any session.
    pub fn knows_block(&self, block_id: &str) -> bool {
        self.blocks.contains_key(block_id)
    }

    /// How many sessions the source listed for this snapshot.
    pub fn listed(&self) -> usize {
        self.listed
    }
}

/// The stored snapshot, and the rules of keeping it.
pub struct Catalogue {
    current: RwLock<Option<Arc<Snapshot>>>,
    /// One refresh at a time: two readers that find the list empty ask once.
    gate: AsyncMutex<()>,
    /// When the last refresh started, for the interval bound.
    last_start: Mutex<Option<Instant>>,
    /// Wakes the refresher when a read finds the snapshot older than the
    /// interval, and when a Pohunek session event arrives.
    wake: tokio::sync::Notify,
    limits: Limits,
}

impl Catalogue {
    pub fn new(limits: Limits) -> Self {
        Self {
            current: RwLock::new(None),
            gate: AsyncMutex::new(()),
            last_start: Mutex::new(None),
            wake: tokio::sync::Notify::new(),
            limits,
        }
    }

    /// The snapshot, without waiting for anything.
    pub fn current(&self) -> Option<Arc<Snapshot>> {
        self.current.read().expect("catalogue").clone()
    }

    /// Ask the refresher to read the list soon.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// A read that found the snapshot older than the interval asks for a
    /// refresh, at most one wake per read and never more often than the daemon
    /// is asked anyway: the interval bound is applied when the refresh starts.
    pub fn wake_if_stale(&self) {
        let stale = self
            .current()
            .map(|snapshot| snapshot.age() >= self.limits.min_interval)
            .unwrap_or(true);
        if stale {
            self.wake();
        }
    }

    /// Wait for a wake, or for the longest age a snapshot may reach.
    pub async fn wait(&self) {
        tokio::select! {
            _ = self.wake.notified() => {}
            _ = tokio::time::sleep(self.limits.max_interval) => {}
        }
    }

    /// Whether a refresh may start now, and remember that it did.
    fn may_start(&self, now: Instant) -> bool {
        let mut last_start = self.last_start.lock().expect("catalogue");
        match *last_start {
            Some(at) if now.duration_since(at) < self.limits.min_interval => false,
            _ => {
                *last_start = Some(now);
                true
            }
        }
    }

    /// Read the list and store it, unless a refresh just ran.
    ///
    /// This is what the refresher calls, and what a lookup of a block the
    /// snapshot does not know calls with the same bounds: it never runs more
    /// often than the interval, and a failure keeps the snapshot that is stored.
    pub async fn refresh<F, Fut>(&self, fetch: F) -> RexResult<Arc<Snapshot>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = RexResult<Fetched>>,
    {
        let _gate = self.gate.lock().await;
        if !self.may_start(Instant::now()) {
            if let Some(snapshot) = self.current() {
                return Ok(snapshot);
            }
        }
        let snapshot = Arc::new(Snapshot::build(fetch().await?, &self.limits)?);
        *self.current.write().expect("catalogue") = Some(snapshot.clone());
        Ok(snapshot)
    }

    /// The snapshot a request reads.
    ///
    /// A stored snapshot is returned at once, whatever its age: a request never
    /// runs the refresh. Only a catalogue that has never been filled reads the
    /// list here, once, and every request that arrives meanwhile waits for that
    /// one read instead of starting another.
    pub async fn view<F, Fut>(&self, fetch: F) -> RexResult<Arc<Snapshot>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = RexResult<Fetched>>,
    {
        if let Some(snapshot) = self.current() {
            self.wake_if_stale();
            return Ok(snapshot);
        }
        let _gate = self.gate.lock().await;
        if let Some(snapshot) = self.current() {
            return Ok(snapshot);
        }
        // Nothing has ever been stored: the bridge has just started, and this
        // one read is shared by every request that arrives before it lands.
        let snapshot = Arc::new(Snapshot::build(fetch().await?, &self.limits)?);
        *self.current.write().expect("catalogue") = Some(snapshot.clone());
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::backend::Window;

    fn model(session_id: &str, block_id: &str) -> Model {
        Model {
            id: session_id.to_string(),
            label: "label".to_string(),
            active_window: format!("window:{}", session_id),
            windows: vec![Window {
                id: format!("window:{session_id}"),
                label: "window".to_string(),
                block_id: block_id.to_string(),
                title: "title".to_string(),
                layer_id: format!("layer:{session_id}"),
            }],
        }
    }

    fn fetched(session_id: &str, block_id: &str) -> Fetched {
        Fetched {
            sessions: vec![Entry {
                id: session_id.to_string(),
                label: "label".to_string(),
            }],
            models: vec![model(session_id, block_id)],
            blocks: HashMap::from([(
                block_id.to_string(),
                BlockRef {
                    pohunek_id: "pohunek:one".to_string(),
                    session_id: session_id.to_string(),
                    size: Some((80, 24)),
                },
            )]),
            listed: 7,
        }
    }

    #[tokio::test]
    async fn a_read_answers_from_the_stored_snapshot_and_never_reads_again() {
        let catalogue = Catalogue::new(Limits::default());
        catalogue
            .view(|| async { Ok(fetched("session:one", "block:one")) })
            .await
            .expect("first read");

        let reads = AtomicUsize::new(0);
        let snapshot = tokio::time::timeout(
            Duration::from_secs(1),
            catalogue.view(|| async {
                reads.fetch_add(1, Ordering::SeqCst);
                // A read that would take forever must not be reached: the
                // request lane never waits for one.
                tokio::time::sleep(Duration::from_secs(3600)).await;
                Ok(fetched("session:one", "block:one"))
            }),
        )
        .await
        .expect("a stored snapshot answers at once")
        .expect("snapshot");

        assert_eq!(snapshot.sessions()[0].id, "session:one");
        assert_eq!(
            reads.load(Ordering::SeqCst),
            0,
            "no read on the request lane"
        );
        assert_eq!(snapshot.listed(), 7);
    }

    #[tokio::test]
    async fn an_empty_catalogue_reads_once_for_every_request_that_waits() {
        let catalogue = Arc::new(Catalogue::new(Limits::default()));
        let reads = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let catalogue = catalogue.clone();
            let reads = reads.clone();
            tasks.push(tokio::spawn(async move {
                catalogue
                    .view(|| async {
                        reads.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok(fetched("session:one", "block:one"))
                    })
                    .await
                    .expect("snapshot")
            }));
        }
        for task in tasks {
            task.await.expect("task");
        }
        assert_eq!(
            reads.load(Ordering::SeqCst),
            1,
            "the cold read is shared, not repeated"
        );
    }

    #[tokio::test]
    async fn a_block_is_answered_only_for_the_session_that_holds_it() {
        let catalogue = Catalogue::new(Limits::default());
        let snapshot = catalogue
            .view(|| async { Ok(fetched("session:one", "block:one")) })
            .await
            .expect("snapshot");

        let block = snapshot
            .block("session:one", "block:one")
            .expect("the block of its own session");
        assert_eq!(block.pohunek_id, "pohunek:one");
        assert!(
            snapshot.block("session:two", "block:one").is_none(),
            "a block is never answered for another session"
        );
        assert!(snapshot.knows_block("block:one"));
        assert!(
            !snapshot.knows_block("block:elsewhere"),
            "a block the snapshot does not know asks the daemon"
        );
    }

    #[tokio::test]
    async fn a_refresh_keeps_the_previous_snapshot_when_the_read_fails() {
        let catalogue = Catalogue::new(Limits {
            min_interval: Duration::from_millis(0),
            ..Limits::default()
        });
        catalogue
            .view(|| async { Ok(fetched("session:one", "block:one")) })
            .await
            .expect("snapshot");

        let failed = catalogue
            .refresh(|| async { Err(RexError::new("internal", "the daemon is gone")) })
            .await;
        assert!(failed.is_err());
        let snapshot = catalogue.current().expect("the old snapshot stays");
        assert_eq!(snapshot.sessions()[0].id, "session:one");
    }

    #[tokio::test]
    async fn a_refresh_starts_no_more_often_than_the_interval() {
        let catalogue = Catalogue::new(Limits {
            min_interval: Duration::from_millis(120),
            ..Limits::default()
        });
        let reads = AtomicUsize::new(0);
        for _ in 0..5 {
            catalogue
                .refresh(|| async {
                    reads.fetch_add(1, Ordering::SeqCst);
                    Ok(fetched("session:one", "block:one"))
                })
                .await
                .expect("snapshot");
        }
        assert_eq!(
            reads.load(Ordering::SeqCst),
            1,
            "five wakes inside one interval are one read"
        );

        tokio::time::sleep(Duration::from_millis(150)).await;
        catalogue
            .refresh(|| async {
                reads.fetch_add(1, Ordering::SeqCst);
                Ok(fetched("session:one", "block:one"))
            })
            .await
            .expect("snapshot");
        assert_eq!(
            reads.load(Ordering::SeqCst),
            2,
            "a wake after the interval reads again"
        );
    }

    #[tokio::test]
    async fn a_list_that_does_not_fit_the_limits_is_refused_as_a_whole() {
        let limits = Limits {
            max_sessions: 2,
            max_blocks: 2,
            ..Limits::default()
        };
        let mut too_many_sessions = fetched("session:one", "block:one");
        for index in 0..3 {
            too_many_sessions.sessions.push(Entry {
                id: format!("session:{index}"),
                label: "label".to_string(),
            });
        }
        let refused = Snapshot::build(too_many_sessions, &limits);
        assert!(
            refused.is_err(),
            "a list of sessions over the limit is refused"
        );

        let mut too_many_blocks = fetched("session:one", "block:one");
        for index in 0..3 {
            too_many_blocks.blocks.insert(
                format!("block:{index}"),
                BlockRef {
                    pohunek_id: "pohunek:one".to_string(),
                    session_id: "session:one".to_string(),
                    size: None,
                },
            );
        }
        let refused = Snapshot::build(too_many_blocks, &limits);
        assert!(
            refused.is_err(),
            "a list of blocks over the limit is refused"
        );

        let fits = Snapshot::build(fetched("session:one", "block:one"), &limits)
            .expect("one session and one block fit");
        assert_eq!(fits.sessions().len(), 1);
    }

    #[tokio::test]
    async fn a_wake_reaches_the_refresher() {
        let catalogue = Arc::new(Catalogue::new(Limits::default()));
        catalogue.wake();
        tokio::time::timeout(Duration::from_secs(1), catalogue.wait())
            .await
            .expect("the refresher is woken");
    }
}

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
//! client a stale name or size for that moment. A block the snapshot does not
//! know is refused and the refresher is woken, so the next request finds it: a
//! read on the request lane is exactly what this module removes.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;
use std::time::Duration;

use tokio::sync::Mutex as AsyncMutex;
use tokio::time::Instant;

use crate::backend::{Entry, Model, RexError, RexResult};

/// The code of a read that does not fit the limits.
///
/// It never reaches a client: a request that finds this on the cold path is told
/// `internal`, and a bridge that meets it before it binds refuses to start with
/// the message, because serving such a host means reading the whole list in the
/// request lane for every request.
pub const LIMITS_EXCEEDED: &str = "limits_exceeded";

/// How much the catalogue may hold and how often it may be refreshed.
#[derive(Debug, Clone)]
pub struct Limits {
    /// The most sessions one snapshot may hold. A read that reports more is
    /// refused as a whole: the previous snapshot stays, and a bridge that has
    /// none refuses to start rather than answer from half a list.
    pub max_sessions: usize,
    /// The most blocks one snapshot may hold, with the same behaviour.
    pub max_blocks: usize,
    /// How long after a refresh started the next one may start. A wake that
    /// arrives faster than this is not dropped: the refresher waits the rest of
    /// the interval and reads then.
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
                LIMITS_EXCEEDED,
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
                LIMITS_EXCEEDED,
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
        })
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
    /// is `None`, and the caller refuses it and wakes the refresher, because the
    /// block may have been created a moment ago and no request may wait for the
    /// read that would find it.
    pub fn block(&self, session_id: &str, block_id: &str) -> Option<&BlockRef> {
        self.blocks
            .get(block_id)
            .filter(|block| block.session_id == session_id)
    }

    /// Whether this snapshot lists the block at all, under any session.
    pub fn knows_block(&self, block_id: &str) -> bool {
        self.blocks.contains_key(block_id)
    }

    /// Whether this snapshot holds the same tree as another one.
    ///
    /// The source is asked again on every refresh, so two reads that found the
    /// same tree must not make every client redraw. Nothing about when it was
    /// read is part of it.
    pub fn same_as(&self, other: &Snapshot) -> bool {
        self.listed == other.listed
            && self.sessions == other.sessions
            && self.models == other.models
            && self.blocks == other.blocks
    }

    /// The sessions this snapshot does not hold as the other one did.
    ///
    /// A refresh that found a session new, changed or gone is the only reason
    /// to tell a client about it, and the protocol's session event names one
    /// session: naming every session makes every window redraw for a change it
    /// does not show. A session that only moved in the list is not a change.
    ///
    /// Everything a session id owns counts as that session: its entry, its
    /// model - a child session is a window of the root's model, so a child that
    /// starts or stops and a window title are changes of the root - and the
    /// blocks it lists, which carry the size a client sized its stream to. A
    /// change there that no event named would leave the client on the revision
    /// it already had.
    pub fn affected(&self, other: &Snapshot) -> Vec<String> {
        let mut affected: Vec<String> = Vec::new();
        for entry in &self.sessions {
            if !self.session_same_as(&entry.id, other) {
                affected.push(entry.id.clone());
            }
        }
        for old in &other.sessions {
            if !self.sessions.iter().any(|entry| entry.id == old.id) {
                affected.push(old.id.clone());
            }
        }
        affected
    }

    /// Whether one session id holds the same entry, model and blocks in both.
    fn session_same_as(&self, session_id: &str, other: &Snapshot) -> bool {
        self.sessions.iter().find(|entry| entry.id == session_id)
            == other.sessions.iter().find(|entry| entry.id == session_id)
            && self.models.get(session_id) == other.models.get(session_id)
            && self.blocks_of(session_id) == other.blocks_of(session_id)
    }

    /// The blocks one session lists, in a stable order so two reads compare.
    fn blocks_of(&self, session_id: &str) -> Vec<&BlockRef> {
        let mut blocks: Vec<&BlockRef> = self
            .blocks
            .values()
            .filter(|block| block.session_id == session_id)
            .collect();
        blocks.sort_by(|left, right| left.pohunek_id.cmp(&right.pohunek_id));
        blocks
    }

    /// How many sessions the source listed for this snapshot.
    pub fn listed(&self) -> usize {
        self.listed
    }
}

/// The result of one refresh.
#[derive(Debug, Clone)]
pub struct Refreshed {
    /// The snapshot the catalogue holds afterwards.
    pub snapshot: Arc<Snapshot>,
    /// Whether it differs from the one it replaced, which is what the log
    /// reports. `affected` is what decides whether a client hears about it.
    pub changed: bool,
    /// The sessions that differ, which are the sessions an event names.
    pub affected: Vec<String>,
}

/// The stored snapshot, and the rules of keeping it.
pub struct Catalogue {
    current: RwLock<Option<Arc<Snapshot>>>,
    /// One refresh at a time: two readers that find the list empty ask once.
    gate: AsyncMutex<()>,
    /// When the last refresh started, for the interval bound.
    last_start: Mutex<Option<Instant>>,
    /// Wakes the refresher: a Pohunek session event, or a request that missed
    /// and needs a read that would find what it asked for.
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
    ///
    /// A Pohunek session event asks, because it is the daemon saying that the
    /// snapshot it read before the event is out of date; and a request asks when
    /// it missed, because the read it needs is one that finds the thing it
    /// asked for. A request that only reads the snapshot does not ask: what a
    /// client polls for is not news. The refresher reads at least every
    /// `max_interval` on its own, so nothing a request could ask for waits
    /// longer than that.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// Wait for a wake, or for the longest age a snapshot may reach.
    pub async fn wait(&self) {
        tokio::select! {
            _ = self.wake.notified() => {}
            _ = tokio::time::sleep(self.limits.max_interval) => {}
        }
    }

    /// How long a refresh must still wait before the interval allows it.
    ///
    /// The refresher sleeps this out instead of dropping the wake, so a session
    /// event is followed by a read within one interval and never only at the
    /// next tick.
    pub fn until_next_allowed(&self) -> Duration {
        let now = Instant::now();
        let last_start = *self.last_start.lock().expect("catalogue");
        match last_start {
            Some(at) => {
                let since = now.duration_since(at);
                self.limits.min_interval.saturating_sub(since)
            }
            None => Duration::ZERO,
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
    /// This is what the refresher calls, and what a bridge that has not read the
    /// list yet calls once: it never runs more often than the interval, and a
    /// failure keeps the snapshot that is stored.
    pub async fn refresh<F, Fut>(&self, fetch: F) -> RexResult<Option<Refreshed>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = RexResult<Fetched>>,
    {
        let _gate = self.gate.lock().await;
        if !self.may_start(Instant::now()) && self.current().is_some() {
            return Ok(None);
        }
        let previous = self.current();
        let snapshot = Arc::new(Snapshot::build(fetch().await?, &self.limits)?);
        let (changed, affected) = match previous.as_deref() {
            Some(previous) if snapshot.same_as(previous) => (false, Vec::new()),
            Some(previous) => (true, snapshot.affected(previous)),
            // The first read has no predecessor, so every session is news.
            None => (
                true,
                snapshot
                    .sessions()
                    .iter()
                    .map(|entry| entry.id.clone())
                    .collect(),
            ),
        };
        *self.current.write().expect("catalogue") = Some(snapshot.clone());
        Ok(Some(Refreshed {
            snapshot,
            changed,
            affected,
        }))
    }

    /// The snapshot a request reads.
    ///
    /// A stored snapshot is returned at once, whatever its age: a request never
    /// runs the refresh and never asks for one. A client polls five methods a
    /// few times a second, and treating those polls as a reason to read made the
    /// bridge read the whole list as fast as the interval allowed. Only a
    /// catalogue that has never been filled reads the list here, once, and every
    /// request that arrives meanwhile waits for that one read instead of
    /// starting another.
    pub async fn view<F, Fut>(&self, fetch: F) -> RexResult<Arc<Snapshot>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = RexResult<Fetched>>,
    {
        if let Some(snapshot) = self.current() {
            return Ok(snapshot);
        }
        let _gate = self.gate.lock().await;
        if let Some(snapshot) = self.current() {
            return Ok(snapshot);
        }
        // Nothing has ever been stored: the bridge has just started, and this
        // one read is shared by every request that arrives before it lands.
        let snapshot = Arc::new(Snapshot::build(fetch().await?, &self.limits).map_err(
            |error| match error.code {
                // A bridge that starts anyway answers this until it is fixed:
                // the client gets the code it knows, with the message that says
                // what is wrong.
                LIMITS_EXCEEDED => RexError::new("internal", error.message),
                _ => error,
            },
        )?);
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

    /// A snapshot of the given `(session id, label)` pairs, the shape the two
    /// reads of a refresh are compared in.
    fn snapshot_of(entries: &[(&str, &str)]) -> Snapshot {
        let sessions: Vec<Entry> = entries
            .iter()
            .map(|(id, label)| Entry {
                id: (*id).to_string(),
                label: (*label).to_string(),
            })
            .collect();
        let models: Vec<Model> = entries
            .iter()
            .map(|(id, _)| model(id, &format!("block:{id}")))
            .collect();
        let blocks: HashMap<String, BlockRef> = entries
            .iter()
            .map(|(id, _)| {
                let block_id = format!("block:{id}");
                (
                    block_id.clone(),
                    BlockRef {
                        pohunek_id: format!("pohunek:{id}"),
                        session_id: (*id).to_string(),
                        size: Some((80, 24)),
                    },
                )
            })
            .collect();
        Snapshot::build(
            Fetched {
                sessions,
                models,
                blocks,
                listed: entries.len(),
            },
            &Limits::default(),
        )
        .expect("a snapshot")
    }

    /// The event names the sessions that changed, not the whole tree: one rename
    /// must not make every window redraw.
    #[test]
    fn the_difference_names_only_the_sessions_that_changed() {
        let before = snapshot_of(&[("session:one", "one"), ("session:two", "two")]);

        assert!(
            before.affected(&before).is_empty(),
            "the same tree changed nothing"
        );

        let renamed = snapshot_of(&[("session:one", "one"), ("session:two", "renamed")]);
        assert_eq!(renamed.affected(&before), vec!["session:two".to_string()]);

        let added = snapshot_of(&[
            ("session:one", "one"),
            ("session:two", "two"),
            ("session:three", "three"),
        ]);
        assert_eq!(added.affected(&before), vec!["session:three".to_string()]);

        let removed = snapshot_of(&[("session:one", "one")]);
        assert_eq!(
            removed.affected(&before),
            vec!["session:two".to_string()],
            "a session that is gone is named too, or the client keeps showing it"
        );

        let reordered = snapshot_of(&[("session:two", "two"), ("session:one", "one")]);
        let other = snapshot_of(&[("session:one", "one"), ("session:two", "two")]);
        assert!(
            reordered.affected(&other).is_empty(),
            "the order a source lists sessions in is not a change"
        );
    }

    /// A request is not a reason to read: the five methods Rex.app polls would
    /// otherwise keep the daemon reading the whole list as fast as the interval
    /// allows.
    #[tokio::test(start_paused = true)]
    async fn a_request_never_wakes_the_refresher() {
        let limits = Limits::default();
        let catalogue = Catalogue::new(limits.clone());
        assert!(
            catalogue
                .view(|| async { Ok(fetched("session:one", "block:one")) })
                .await
                .is_ok(),
            "the cold read fills the catalogue"
        );

        // Long past the interval a wake would have been allowed: five polls
        // still ask for nothing, and nothing is pending after them. Checking
        // `wait` only before the polls would pass on the old code too.
        tokio::time::advance(limits.min_interval + Duration::from_millis(1)).await;
        let reads = AtomicUsize::new(0);
        for _ in 0..5 {
            catalogue
                .view(|| async {
                    reads.fetch_add(1, Ordering::SeqCst);
                    Ok(fetched("session:one", "block:one"))
                })
                .await
                .expect("answered from the snapshot");
            tokio::time::advance(Duration::from_millis(100)).await;
        }
        let woken = tokio::time::timeout(Duration::from_millis(1), catalogue.wait()).await;
        assert!(woken.is_err(), "no wake is pending after five polls");
        assert_eq!(
            reads.load(Ordering::SeqCst),
            0,
            "five polls asked for no read"
        );
    }

    /// The refresher reads on its own timer even when nobody asks, which is the
    /// bound that keeps a client that only polls from waiting forever.
    #[tokio::test(start_paused = true)]
    async fn the_refresher_waks_itself_at_the_longest_interval() {
        let limits = Limits::default();
        let catalogue = Arc::new(Catalogue::new(limits.clone()));
        let waiting = catalogue.clone();
        let mut waiter = tokio::spawn(async move { waiting.wait().await });
        // The timer starts when the waiter is first polled.
        tokio::task::yield_now().await;
        assert!(
            tokio::time::timeout(Duration::from_millis(1), &mut waiter)
                .await
                .is_err(),
            "nothing woke it yet"
        );

        tokio::time::advance(limits.max_interval).await;
        tokio::time::timeout(Duration::from_millis(1), waiter)
            .await
            .expect("the timer is a wake of its own")
            .expect("the waiter did not panic");
    }

    /// A child session is a window of the root's model, and a block carries the
    /// size a client sized its stream to: a change there is a change of the
    /// session that owns it, even though the entry the list reports is the same,
    /// and an event that named nothing would leave the client on its old revision.
    #[test]
    fn a_change_under_a_session_marks_that_session() {
        let before = snapshot_of(&[("session:one", "one"), ("session:two", "two")]);

        let mut titled = snapshot_of(&[("session:one", "one"), ("session:two", "two")]);
        titled
            .models
            .get_mut("session:one")
            .expect("the model")
            .windows[0]
            .title = "another title".to_string();
        assert_eq!(
            titled.affected(&before),
            vec!["session:one".to_string()],
            "a window title is the root session's change"
        );

        let mut sized = snapshot_of(&[("session:one", "one"), ("session:two", "two")]);
        sized
            .blocks
            .get_mut("block:session:two")
            .expect("the block")
            .size = Some((120, 40));
        assert_eq!(
            sized.affected(&before),
            vec!["session:two".to_string()],
            "a block's size is its session's change"
        );

        let mut emptied = snapshot_of(&[("session:one", "one"), ("session:two", "two")]);
        emptied
            .models
            .get_mut("session:one")
            .expect("the model")
            .windows
            .clear();
        assert_eq!(
            emptied.affected(&before),
            vec!["session:one".to_string()],
            "a child that stops is the root session's change"
        );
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
            "a block the snapshot does not know is refused and wakes the refresher"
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

    #[tokio::test(start_paused = true)]
    async fn a_refresh_starts_no_more_often_than_the_interval() {
        let catalogue = Catalogue::new(Limits {
            min_interval: Duration::from_millis(120),
            ..Limits::default()
        });
        let reads = AtomicUsize::new(0);
        let read = || async {
            reads.fetch_add(1, Ordering::SeqCst);
            Ok(fetched("session:one", "block:one"))
        };
        for _ in 0..5 {
            catalogue.refresh(read).await.expect("snapshot");
        }
        assert_eq!(
            reads.load(Ordering::SeqCst),
            1,
            "five wakes inside one interval are one read"
        );

        tokio::time::advance(Duration::from_millis(150)).await;
        catalogue.refresh(read).await.expect("snapshot");
        assert_eq!(
            reads.load(Ordering::SeqCst),
            2,
            "a wake after the interval reads again"
        );
    }

    /// The refresher never drops a wake: it waits out the rest of the interval.
    #[tokio::test(start_paused = true)]
    async fn a_wake_inside_the_interval_is_deferred_not_dropped() {
        let limits = Limits {
            min_interval: Duration::from_millis(500),
            ..Limits::default()
        };
        let catalogue = Catalogue::new(limits.clone());
        assert_eq!(
            catalogue.until_next_allowed(),
            Duration::ZERO,
            "the first read is never delayed"
        );
        catalogue
            .refresh(|| async { Ok(fetched("session:one", "block:one")) })
            .await
            .expect("snapshot");
        assert_eq!(
            catalogue.until_next_allowed(),
            limits.min_interval,
            "a refresh that just ran holds the next one for the whole interval"
        );

        tokio::time::advance(Duration::from_millis(100)).await;
        assert_eq!(
            catalogue.until_next_allowed(),
            Duration::from_millis(400),
            "the wait is the rest of the interval, not the whole one"
        );

        tokio::time::advance(Duration::from_millis(400)).await;
        assert_eq!(
            catalogue.until_next_allowed(),
            Duration::ZERO,
            "the refresher reads as soon as the interval allows it"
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

    /// A host the catalogue cannot hold stops the start with its own code, and a
    /// request that finds it anyway is told `internal`, which the protocol has.
    #[tokio::test]
    async fn a_list_that_does_not_fit_stops_the_start_and_is_internal_to_a_client() {
        let catalogue = Catalogue::new(Limits {
            max_sessions: 1,
            max_blocks: 1,
            ..Limits::default()
        });
        let oversize = || async {
            let mut fetched = fetched("session:one", "block:one");
            fetched.sessions.push(Entry {
                id: "session:two".to_string(),
                label: "label".to_string(),
            });
            Ok(fetched)
        };
        let error = catalogue
            .refresh(oversize)
            .await
            .map(|_| ())
            .expect_err("a list over the limit is refused");
        assert_eq!(
            error.code, LIMITS_EXCEEDED,
            "the start refusal says why it cannot serve this host"
        );

        let error = catalogue
            .view(oversize)
            .await
            .map(|_| ())
            .expect_err("a request that finds no snapshot is refused too");
        assert_eq!(
            error.code, "internal",
            "a client only ever sees a code the protocol has"
        );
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

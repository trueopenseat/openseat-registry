//! One upstream index in memory at a time (PR #54): an index of a type
//! that bounds what it may say may take twice `[proxy] max_index`, and
//! several syncs run at once. A sync takes the turn before its first
//! request and gives it up when it has let go of everything it read. So
//! the turn is all a sync waits for, and who has it waits for no other
//! sync: they cannot stop each other.
//!
//! A place in the line is only an order. To ask is to try to take the
//! turn: nobody can be first, find it free and leave it.

use registry_types::id::RepoId;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// How long a sync may have the turn. One that takes longer is stopped, so
/// that it does not stop the others for good.
pub(crate) const MAX_TURN: Duration = Duration::from_secs(3600);
/// How soon a sync whose turn it was not asks again.
pub(crate) const ASK_AGAIN: Duration = Duration::from_secs(10);
/// One that has not asked for this long lets the next go first: its job
/// may have gone to another process, or its proxy be gone. And a turn that
/// was free for this long is for whoever asks: several can be late one
/// after the other.
const LATE: Duration = Duration::from_secs(15);
/// And one that has not for this long has given up its place.
const FORGOTTEN: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Default)]
pub(crate) struct IndexTurns {
    state: Arc<Mutex<State>>,
    freed: Arc<Notify>,
}

#[derive(Debug, Default)]
struct State {
    by: Option<RepoId>,
    /// Since when it is free, if anybody ever had it.
    free: Option<Instant>,
    /// Who waits, in the order they first asked, and when they last did.
    waiting: Vec<(RepoId, Instant)>,
}

/// The turn, until it is dropped.
#[derive(Debug)]
pub(crate) struct Turn(IndexTurns);

impl Turn {
    /// Gives it up for a sync of `repo` that asks at once: it is first.
    pub(crate) fn hand_on(self, repo: RepoId) {
        self.0.state().waiting.insert(0, (repo, Instant::now()));
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        {
            let mut state = self.0.state();
            state.by = None;
            state.free = Some(Instant::now());
        }
        self.0.freed.notify_waiters();
    }
}

impl IndexTurns {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a repository other than `repo` has the turn.
    pub(crate) fn anothers(&self, repo: RepoId) -> bool {
        self.state().by.is_some_and(|by| by != repo)
    }

    /// The turn when it is free and none of those before `repo` still
    /// asks, or none of them took it for a while; else `repo` has a place among those who wait, as long as it
    /// goes on asking.
    pub(crate) fn try_take(&self, repo: RepoId) -> Option<Turn> {
        let now = Instant::now();
        let mut state = self.state();
        match state.waiting.iter_mut().find(|(r, _)| *r == repo) {
            Some((_, at)) => *at = now,
            None => state.waiting.push((repo, now)),
        }
        state
            .waiting
            .retain(|(_, at)| now.duration_since(*at) < FORGOTTEN);
        let mut before = state.waiting.iter().take_while(|(r, _)| *r != repo);
        let first = before.all(|(_, at)| now.duration_since(*at) >= LATE);
        let left = state.free.is_some_and(|at| now.duration_since(at) >= LATE);
        if !(first || left) || state.by.is_some() {
            return None;
        }
        state.waiting.retain(|(r, _)| *r != repo);
        state.by = Some(repo);
        Some(Turn(self.clone()))
    }

    /// The turn, once it is this repository's. For a caller that keeps no
    /// worker of others waiting.
    pub(crate) async fn take(&self, repo: RepoId) -> Turn {
        loop {
            let freed = self.freed.notified();
            if let Some(turn) = self.try_take(repo) {
                return turn;
            }
            // Freed, or those before it late.
            let _ = tokio::time::timeout(ASK_AGAIN / 10, freed).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn one_sync_at_a_time_in_the_order_they_asked() {
        let turns = IndexTurns::default();
        let ids: Vec<RepoId> = (0..4).map(|_| RepoId::new()).collect();
        let first = turns.try_take(ids[0]).unwrap();
        for id in &ids[1..] {
            assert!(turns.try_take(*id).is_none());
            assert!(turns.anothers(*id));
        }
        assert!(!turns.anothers(ids[0]));
        drop(first);
        assert!(!turns.anothers(ids[1]));
        // The last to ask is not served before the others, however often
        // it asks.
        assert!(turns.try_take(ids[3]).is_none());
        let second = turns.try_take(ids[1]).unwrap();
        let waits = tokio::spawn({
            let (turns, id) = (turns.clone(), ids[2]);
            async move { turns.take(id).await }
        });
        assert!(turns.try_take(ids[3]).is_none());
        drop(second);
        let third = waits.await.unwrap();
        assert!(turns.try_take(ids[3]).is_none());
        drop(third);
        assert!(turns.try_take(ids[3]).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_asks_no_more_keeps_the_next_waiting_a_moment() {
        let turns = IndexTurns::default();
        let (a, b, gone) = (RepoId::new(), RepoId::new(), RepoId::new());
        let first = turns.try_take(a).unwrap();
        assert!(turns.try_take(gone).is_none());
        assert!(turns.try_take(b).is_none());
        drop(first);
        assert!(turns.try_take(b).is_none(), "before its turn");
        let started = Instant::now();
        let second = turns.take(b).await;
        assert!(started.elapsed() <= LATE + ASK_AGAIN / 10);
        // One that was only late has kept its place.
        assert!(turns.try_take(a).is_none());
        assert!(turns.try_take(gone).is_none(), "another has the turn");
        drop(second);
        assert!(turns.try_take(a).is_none());
        assert!(turns.try_take(gone).is_some());
    }

    /// One that took the turn only to have it for another sync of the same
    /// repository loses no place by that.
    #[tokio::test(start_paused = true)]
    async fn a_turn_handed_on_keeps_the_place() {
        let turns = IndexTurns::default();
        let (a, b) = (RepoId::new(), RepoId::new());
        let turn = turns.try_take(a).unwrap();
        assert!(turns.try_take(b).is_none());
        turn.hand_on(a);
        assert!(turns.try_take(b).is_none());
        assert!(turns.try_take(a).is_some());
    }

    /// Jobs that ask every ten seconds, now and then late, and callers that
    /// wait: while someone asks, a free turn is taken within sixteen
    /// seconds, and everyone who goes on asking gets one.
    #[tokio::test(start_paused = true)]
    async fn a_free_turn_is_soon_taken() {
        let turns = IndexTurns::default();
        // Since when it is free, and the longest it was.
        let free = Arc::new(Mutex::new((Instant::now(), Duration::ZERO)));
        let has = |free: &Mutex<(Instant, Duration)>| {
            let mut free = free.lock().unwrap();
            free.1 = free.1.max(free.0.elapsed());
        };
        let had = |free: &Mutex<(Instant, Duration)>| free.lock().unwrap().0 = Instant::now();
        // Deterministic, and different for each.
        let numbers = |mut n: u64| {
            move |most: u64| {
                n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                (n >> 33) % most
            }
        };
        let mut jobs = tokio::task::JoinSet::new();
        for i in 0..8 {
            let (turns, free, mut draw) = (turns.clone(), free.clone(), numbers(i));
            jobs.spawn(async move {
                let repo = RepoId::new();
                for _ in 0..40 {
                    let turn = loop {
                        if let Some(turn) = turns.try_take(repo) {
                            break turn;
                        }
                        let late = if draw(10) == 0 { 40_000 } else { 0 };
                        let wait = 10_000 + late + draw(1_000);
                        tokio::time::sleep(Duration::from_millis(wait)).await;
                    };
                    has(&free);
                    tokio::time::sleep(Duration::from_millis(draw(30_000))).await;
                    had(&free);
                    drop(turn);
                    tokio::time::sleep(Duration::from_millis(1 + draw(60_000))).await;
                }
            });
        }
        let mut reads = tokio::task::JoinSet::new();
        for i in 8..12 {
            let (turns, free, mut draw) = (turns.clone(), free.clone(), numbers(i));
            reads.spawn(async move {
                let repo = RepoId::new();
                loop {
                    let turn = turns.take(repo).await;
                    has(&free);
                    tokio::time::sleep(Duration::from_millis(draw(5_000))).await;
                    had(&free);
                    drop(turn);
                }
            });
        }
        while let Some(done) = jobs.join_next().await {
            done.unwrap();
        }
        let most = free.lock().unwrap().1;
        assert!(most <= LATE + ASK_AGAIN / 10, "free for {most:?}");
        assert!(most > ASK_AGAIN, "nobody was late: {most:?}");
    }
}

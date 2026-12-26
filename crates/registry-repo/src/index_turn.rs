//! One upstream index in memory at a time (PR #54): an index of a type
//! that bounds what it may say may take twice `[proxy] max_index`,
//! and several syncs run at once. A sync takes the turn when it parses and
//! gives it up when it has let go of the index. The others are served in
//! the order they asked.

use registry_types::id::RepoId;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::AbortHandle;
use tokio::time::Instant;

/// How long a sync may keep the turn. One that hangs loses it, so that it
/// does not stop the others for good.
pub(crate) const MAX_TURN: Duration = Duration::from_secs(3600);
/// How soon a sync whose turn it was not asks again.
pub(crate) const ASK_AGAIN: Duration = Duration::from_secs(10);
/// One that has not asked for this long lets the next go first: its job
/// may have gone to another process, or its proxy be gone.
const LATE: Duration = Duration::from_secs(15);
/// And one that has not for this long has given up its place.
const FORGOTTEN: Duration = Duration::from_secs(60);

#[derive(Clone, Default)]
pub(crate) struct IndexTurns {
    state: Arc<Mutex<State>>,
    freed: Arc<Notify>,
}

/// `turn` numbers the turns, so that one that ended late gives up no
/// other.
#[derive(Default)]
struct State {
    turn: u64,
    by: Option<RepoId>,
    /// Who waits, in the order they first asked, and when they last did.
    waiting: Vec<(RepoId, Instant)>,
}

impl State {
    /// Notes that `repo` asks. Whether the next turn is its: none of those
    /// before it still asks.
    fn ask(&mut self, repo: RepoId) -> bool {
        let now = Instant::now();
        match self.waiting.iter_mut().find(|(r, _)| *r == repo) {
            Some((_, at)) => *at = now,
            None => self.waiting.push((repo, now)),
        }
        self.waiting
            .retain(|(_, at)| now.duration_since(*at) < FORGOTTEN);
        self.waiting
            .iter()
            .take_while(|(r, _)| *r != repo)
            .all(|(_, at)| now.duration_since(*at) >= LATE)
    }
}

/// The turn, until it is dropped or its time has passed.
pub(crate) struct Turn {
    turns: IndexTurns,
    turn: u64,
    watch: AbortHandle,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.watch.abort();
        self.turns.let_go(self.turn);
    }
}

impl IndexTurns {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn let_go(&self, turn: u64) {
        let mut state = self.state();
        if state.turn == turn && state.by.take().is_some() {
            self.freed.notify_waiters();
        }
    }

    /// Whether a repository other than `repo` has the turn.
    pub(crate) fn anothers(&self, repo: RepoId) -> bool {
        self.state().by.is_some_and(|by| by != repo)
    }

    /// Whether nobody who still asks is before `repo` in the line, where it
    /// has a place now, whoever has the turn.
    pub(crate) fn is_first(&self, repo: RepoId) -> bool {
        self.state().ask(repo)
    }

    /// Whether `repo` could have the turn now; it has a place among those
    /// who wait, as [`Self::try_take`] gives one.
    pub(crate) fn is_next(&self, repo: RepoId) -> bool {
        let mut state = self.state();
        state.ask(repo) && state.by.is_none()
    }

    /// The turn when it is free and nobody asked before; else `repo` has a
    /// place among those who wait, as long as it goes on asking.
    pub(crate) fn try_take(&self, repo: RepoId, max: Duration) -> Option<Turn> {
        let mut state = self.state();
        if !state.ask(repo) || state.by.is_some() {
            return None;
        }
        state.waiting.retain(|(r, _)| *r != repo);
        state.turn += 1;
        state.by = Some(repo);
        let turn = state.turn;
        drop(state);
        let turns = self.clone();
        let watch = tokio::spawn(async move {
            tokio::time::sleep(max).await;
            tracing::error!(%repo, seconds = max.as_secs(), "a sync kept its index too long; another may read one now");
            turns.let_go(turn);
        })
        .abort_handle();
        Some(Turn {
            turns: self.clone(),
            turn,
            watch,
        })
    }

    /// The turn, once it is this repository's. For a caller that keeps no
    /// worker of others waiting.
    pub(crate) async fn take(&self, repo: RepoId, max: Duration) -> Turn {
        loop {
            let freed = self.freed.notified();
            if let Some(turn) = self.try_take(repo, max) {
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

    const HOUR: Duration = Duration::from_secs(3600);

    #[tokio::test(start_paused = true)]
    async fn one_sync_at_a_time_in_the_order_they_asked() {
        let turns = IndexTurns::default();
        let ids: Vec<RepoId> = (0..4).map(|_| RepoId::new()).collect();
        let first = turns.try_take(ids[0], HOUR).unwrap();
        for id in &ids[1..] {
            assert!(turns.try_take(*id, HOUR).is_none());
            assert!(turns.anothers(*id));
        }
        assert!(!turns.anothers(ids[0]));
        drop(first);
        assert!(!turns.anothers(ids[1]));
        // The last to ask is not served before the others, however often
        // it asks.
        assert!(turns.try_take(ids[3], HOUR).is_none());
        let second = turns.try_take(ids[1], HOUR).unwrap();
        let waits = tokio::spawn({
            let (turns, id) = (turns.clone(), ids[2]);
            async move { turns.take(id, HOUR).await }
        });
        assert!(turns.try_take(ids[3], HOUR).is_none());
        drop(second);
        let third = waits.await.unwrap();
        assert!(turns.try_take(ids[3], HOUR).is_none());
        drop(third);
        assert!(turns.try_take(ids[3], HOUR).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_asks_no_more_keeps_the_next_waiting_a_moment() {
        let turns = IndexTurns::default();
        let (a, b, gone) = (RepoId::new(), RepoId::new(), RepoId::new());
        let first = turns.try_take(a, HOUR).unwrap();
        assert!(turns.try_take(gone, HOUR).is_none());
        assert!(turns.try_take(b, HOUR).is_none());
        drop(first);
        assert!(!turns.is_next(b), "before its turn");
        let started = Instant::now();
        let second = turns.take(b, HOUR).await;
        assert!(started.elapsed() <= LATE + ASK_AGAIN / 10);
        // One that was only late has kept its place.
        assert!(turns.try_take(a, HOUR).is_none());
        assert!(!turns.is_next(gone), "another has the turn");
        drop(second);
        assert!(!turns.is_next(a));
        assert!(turns.is_next(gone));
    }

    /// A sync that hangs loses the turn, and when it ends after all it
    /// takes nothing from the one that has it now.
    #[tokio::test(start_paused = true)]
    async fn a_sync_that_hangs_does_not_stop_the_others() {
        let turns = IndexTurns::default();
        let (a, b) = (RepoId::new(), RepoId::new());
        let hangs = turns.try_take(a, MAX_TURN).unwrap();
        let started = Instant::now();
        let second = turns.take(b, HOUR * 2).await;
        assert!(started.elapsed() <= MAX_TURN + ASK_AGAIN);
        drop(hangs);
        assert!(turns.anothers(a), "the second still has it");
        drop(second);
        assert!(!turns.anothers(a));
    }
}

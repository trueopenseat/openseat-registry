//! One upstream index in memory at a time (PR #54): an index of a type
//! that bounds its memory may take as much as `[proxy] max_index`, and
//! several syncs run at once. A sync takes the turn when it parses and
//! gives it up when it has let go of the index.

use registry_types::id::RepoId;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::AbortHandle;

/// How long a sync may keep the turn. One that hangs loses it, so that it
/// does not stop the others for good.
pub(crate) const MAX_TURN: Duration = Duration::from_secs(3600);

#[derive(Clone)]
pub(crate) struct IndexTurns {
    one: Arc<Semaphore>,
    held: Arc<Mutex<Held>>,
}

/// Who has the turn, and its permit; `turn` numbers the turns, so that one
/// that ended late gives up no other.
#[derive(Default)]
struct Held {
    turn: u64,
    by: Option<(RepoId, OwnedSemaphorePermit)>,
}

impl Default for IndexTurns {
    fn default() -> Self {
        Self {
            one: Arc::new(Semaphore::new(1)),
            held: Arc::default(),
        }
    }
}

/// The turn, until it is dropped or `max` has passed.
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
    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn let_go(&self, turn: u64) {
        let mut held = self.held();
        if held.turn == turn {
            held.by = None;
        }
    }

    /// Whether a repository other than `repo` has the turn.
    pub(crate) fn anothers(&self, repo: RepoId) -> bool {
        self.held().by.as_ref().is_some_and(|(r, _)| *r != repo)
    }

    fn give(&self, repo: RepoId, permit: OwnedSemaphorePermit, max: Duration) -> Turn {
        let turn = {
            let mut held = self.held();
            held.turn += 1;
            held.by = Some((repo, permit));
            held.turn
        };
        let turns = self.clone();
        let watch = tokio::spawn(async move {
            tokio::time::sleep(max).await;
            tracing::error!(%repo, seconds = max.as_secs(), "a sync kept its index too long; another may read one now");
            turns.let_go(turn);
        })
        .abort_handle();
        Turn {
            turns: self.clone(),
            turn,
            watch,
        }
    }

    /// The turn, when it is free.
    pub(crate) fn try_take(&self, repo: RepoId, max: Duration) -> Option<Turn> {
        let permit = self.one.clone().try_acquire_owned().ok()?;
        Some(self.give(repo, permit, max))
    }

    /// The turn, once it is free. For a caller that keeps no worker of
    /// others waiting.
    pub(crate) async fn take(&self, repo: RepoId, max: Duration) -> Option<Turn> {
        let permit = self.one.clone().acquire_owned().await.ok()?;
        Some(self.give(repo, permit, max))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn one_sync_at_a_time_has_the_turn() {
        let turns = IndexTurns::default();
        let (a, b) = (RepoId::new(), RepoId::new());
        let hour = Duration::from_secs(3600);
        let first = turns.try_take(a, hour).unwrap();
        assert!(turns.try_take(b, hour).is_none());
        assert!(turns.anothers(b) && !turns.anothers(a));
        let waiting = tokio::spawn({
            let turns = turns.clone();
            async move { turns.take(b, hour).await }
        });
        drop(first);
        let second = waiting.await.unwrap().unwrap();
        assert!(turns.anothers(a));
        drop(second);
        assert!(!turns.anothers(a));
        assert!(turns.try_take(a, hour).is_some());
    }

    /// A sync that hangs loses the turn, and when it ends after all it
    /// takes nothing from the one that has it now.
    #[tokio::test]
    async fn a_sync_that_hangs_does_not_stop_the_others() {
        let turns = IndexTurns::default();
        let (a, b) = (RepoId::new(), RepoId::new());
        let hangs = turns.try_take(a, Duration::from_millis(1)).unwrap();
        let second = turns.take(b, Duration::from_secs(3600)).await.unwrap();
        while !hangs.watch.is_finished() {
            tokio::task::yield_now().await;
        }
        drop(hangs);
        assert!(turns.try_take(a, Duration::from_secs(3600)).is_none());
        assert!(turns.anothers(a));
        drop(second);
        assert!(turns.try_take(a, Duration::from_secs(3600)).is_some());
    }
}

//! Room for the packages of very many files: how much of the work on them
//! runs at once on this process.
//!
//! A file an upstream lists takes about 10 KB while its package's page is
//! parsed, recorded or rendered, so a project of 48,000 files takes half a
//! gigabyte each time. Such work takes room by what the files weigh, and a
//! package of few files takes none and never waits.
//!
//! Room is what a piece of work takes last. Whoever has some reads and
//! writes the store, the blobs and the type's code, and waits for nothing
//! that waits for room: no upstream, no read or render that is shared with
//! other requests, no other room. Two pieces of work on one package (its
//! record, then its render) each take their own.

use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Room is counted in MiB of what files weigh in the store
/// ([`registry_store::UpstreamRepo::upstream_weight`]): 1 KiB each and what
/// their index says of them.
const UNIT: u64 = 1 << 20;

/// All of it: some 100,000 files, so two projects of `ddtrace`'s size at
/// once, or one larger project alone.
const ROOM: u32 = 100;

/// What takes none: about 4,000 files.
const SMALL: u64 = 4 << 20;

/// Some room, shared by those who hold memory for it: it is free again when
/// the last of them ends, a closure off the runtime whose caller is gone
/// too. `None` for what takes none.
pub(crate) type Held = Option<Arc<OwnedSemaphorePermit>>;

#[derive(Clone)]
pub(crate) struct Room(Arc<Semaphore>);

impl Default for Room {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(ROOM as usize)))
    }
}

/// What `files` files weigh about that are not in the store yet, read from
/// `bytes` of documents: PyPI's page has 650 bytes a file.
pub(crate) fn weight(files: usize, bytes: usize) -> u64 {
    (files as u64 * 1024).max(bytes as u64 / 2 * 3)
}

fn units(weight: u64) -> Option<u32> {
    let units = u32::try_from(weight.div_ceil(UNIT)).unwrap_or(ROOM);
    (weight >= SMALL).then_some(units.min(ROOM))
}

impl Room {
    /// Room for files of `weight`, in the order asked.
    pub(crate) async fn take(&self, weight: u64) -> Held {
        let units = units(weight)?;
        let held = self.0.clone().acquire_many_owned(units).await;
        // Never closed.
        held.ok().map(Arc::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether it is there without a wait.
    async fn now(room: &Room, weight: u64) -> Option<Held> {
        tokio::select! {
            biased;
            held = room.take(weight) => Some(held),
            () = std::future::ready(()) => None,
        }
    }

    #[tokio::test]
    async fn small_packages_never_wait_for_large_ones() {
        let room = Room::default();
        let ddtrace = weight(48_000, 31 << 20);
        let one = now(&room, ddtrace).await.expect("room for one");
        let two = now(&room, ddtrace).await.expect("and for a second");
        assert!(one.is_some() && two.is_some());
        assert!(now(&room, ddtrace).await.is_none(), "not for a third");
        for small in [0, weight(1, 300), weight(4_000, 2 << 20)] {
            let held = now(&room, small).await.expect("at once");
            assert!(held.is_none(), "it takes none");
        }
        // More than there is takes all, once the others are done with it:
        // the last holder of a share, not the first.
        let share = one.clone();
        drop((one, two));
        assert!(now(&room, u64::MAX).await.is_none());
        drop(share);
        let all = now(&room, u64::MAX).await.expect("alone").unwrap();
        assert_eq!(all.num_permits(), ROOM as usize);
        assert!(now(&room, SMALL).await.is_none());
    }
}

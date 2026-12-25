//! Where an index sync and a root render spend their time (E09 story 3).
//!
//! One `debug` event per phase, under the target [`TARGET`], as the phase
//! ends: `what` (`sync` or `root_render`), `run` (a number per piece of
//! work: two renders of one root can overlap), the repository, the phase
//! and its milliseconds, and what the process asked of its stores meanwhile.
//! The General-scale load run reads them (`load_julia_general.rs`); with
//! the target off, a phase costs a clock read and a few atomic loads.
//!
//! The counts are the whole process's: jobs that run at the same time (a
//! package's render job, queued by the sync that observed it) are in them.

use openseat_telemetry::StoreCounts;
use registry_blob::{BlobStore, DocWrites};
use registry_types::id::RepoId;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// The target of the phase events.
pub const TARGET: &str = "registry_repo::phases";

/// The phases of one piece of work, in order: each begins where the one
/// before it ended.
pub(crate) struct Phases {
    run: u64,
    what: &'static str,
    repo: RepoId,
    started: Instant,
    last: Instant,
    store: Option<StoreCounts>,
    docs: DocWrites,
}

impl Phases {
    pub(crate) fn begin(what: &'static str, repo: RepoId, blobs: &BlobStore) -> Self {
        static RUNS: AtomicU64 = AtomicU64::new(0);
        let now = Instant::now();
        Self {
            run: RUNS.fetch_add(1, Ordering::Relaxed),
            what,
            repo,
            started: now,
            last: now,
            store: openseat_telemetry::store_counts(),
            docs: blobs.doc_writes(),
        }
    }

    /// The phase running since the last one ended is `phase`, and ends now.
    pub(crate) fn end(&mut self, phase: &'static str, blobs: &BlobStore) {
        let now = Instant::now();
        let (store, docs) = (openseat_telemetry::store_counts(), blobs.doc_writes());
        let (was, had) = (self.store.unwrap_or_default(), self.docs);
        tracing::debug!(
            target: TARGET,
            what = self.what,
            run = self.run,
            repo = %self.repo,
            phase,
            ms = millis(now - self.last),
            since_start_ms = millis(now - self.started),
            // Absent when this process does not count them.
            statements = store.map(|s| s.statements - was.statements),
            transactions = store.map(|s| s.transactions - was.transactions),
            // Since the process began, not of this phase alone.
            longest_bulk_write_ms = store.map(|s| s.longest_bulk_write_ms),
            blob_checks = docs.checks - had.checks,
            blob_writes = docs.writes - had.writes,
            blob_write_bytes = docs.bytes - had.bytes,
            blob_time_ms = millis(docs.time.saturating_sub(had.time)),
            "phase"
        );
        self.last = now;
        self.store = store;
        self.docs = docs;
    }
}

fn millis(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

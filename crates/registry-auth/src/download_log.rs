//! The download log writer (AD-53; spine AD-19): a row of every
//! authenticated or private download is committed before the first byte
//! of its body, in per-process group commits, and anonymous downloads of
//! public repositories are counted in memory and added to
//! `download_agg` every second.
//!
//! The index path never calls this: only blob routes do.

use openseat_telemetry::Metrics;
use registry_store::{DownloadAgg, DownloadRepo, DownloadRow};
use registry_types::id::{DecisionId, RepoId};
use registry_types::{Digest, Error, RegistryCode};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// How the writer batches.
#[derive(Clone, Copy, Debug)]
pub struct WriterConfig {
    /// How long a batch collects rows after its first (`commit_window`).
    pub window: Duration,
    /// The most rows in one transaction (`max_batch`).
    pub max_batch: usize,
    /// How often anonymous counts are added to the store.
    pub flush_every: Duration,
}

impl Default for WriterConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_millis(20),
            max_batch: 512,
            flush_every: Duration::from_secs(1),
        }
    }
}

struct Pending {
    row: DownloadRow,
    queued: Instant,
    done: oneshot::Sender<bool>,
}

type AggKey = (String, RepoId, Digest, Option<DecisionId>);

/// The handle request handlers use.
#[derive(Clone)]
pub struct DownloadLog {
    tx: mpsc::Sender<Pending>,
    counts: Arc<Mutex<HashMap<AggKey, i64>>>,
}

/// The one error of a failed log write: the download is refused before
/// any byte (fail closed).
fn not_logged() -> Error {
    Error::new(
        RegistryCode::StoreUnavailable,
        "the download could not be logged; nothing was sent",
    )
}

impl DownloadLog {
    /// Starts the writer and the aggregate flusher; both stop (after a
    /// last flush) when `stop` turns true.
    pub fn start<S>(
        store: S,
        cfg: WriterConfig,
        metrics: Metrics,
        stop: watch::Receiver<bool>,
    ) -> (Self, Vec<JoinHandle<()>>)
    where
        S: DownloadRepo + Clone + Send + Sync + 'static,
    {
        // Room for a few batches; bounded whatever `max_batch` says.
        let (tx, rx) = mpsc::channel(cfg.max_batch.clamp(1, 1 << 16).saturating_mul(4));
        let counts: Arc<Mutex<HashMap<AggKey, i64>>> = Arc::default();
        let writer = tokio::spawn(write_loop(store.clone(), rx, cfg, metrics, stop.clone()));
        let flusher = tokio::spawn(flush_loop(store, counts.clone(), cfg.flush_every, stop));
        (Self { tx, counts }, vec![writer, flusher])
    }

    /// Queues `row` and waits for its commit. An error means the row is
    /// not stored: the caller must not send the body.
    pub async fn commit(&self, row: DownloadRow) -> Result<(), Error> {
        let (done, wait) = oneshot::channel();
        self.tx
            .send(Pending {
                row,
                queued: Instant::now(),
                done,
            })
            .await
            .map_err(|_| not_logged())?;
        match wait.await {
            Ok(true) => Ok(()),
            _ => Err(not_logged()),
        }
    }

    /// Counts one anonymous download of a public repository (never
    /// waits).
    pub fn count(&self, day: String, repo: RepoId, digest: Digest, decision: Option<DecisionId>) {
        *self
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry((day, repo, digest, decision))
            .or_insert(0) += 1;
    }
}

/// Resolves once `stop` is true (or its sender is gone).
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

async fn write_loop<S: DownloadRepo>(
    store: S,
    mut rx: mpsc::Receiver<Pending>,
    cfg: WriterConfig,
    metrics: Metrics,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let first = tokio::select! {
            p = rx.recv() => match p { Some(p) => p, None => return },
            () = stopped(&mut stop) => {
                // Rows queued before the stop still get their answer.
                let mut rest = Vec::new();
                while let Ok(p) = rx.try_recv() {
                    rest.push(p);
                }
                if !rest.is_empty() {
                    commit_batch(&store, rest, &metrics).await;
                }
                return;
            }
        };
        let mut batch = vec![first];
        let deadline = tokio::time::Instant::now() + cfg.window;
        while batch.len() < cfg.max_batch {
            tokio::select! {
                p = rx.recv() => match p {
                    Some(p) => batch.push(p),
                    None => break,
                },
                () = tokio::time::sleep_until(deadline) => break,
            }
        }
        commit_batch(&store, batch, &metrics).await;
    }
}

async fn commit_batch<S: DownloadRepo>(store: &S, batch: Vec<Pending>, metrics: &Metrics) {
    let rows: Vec<DownloadRow> = batch.iter().map(|p| p.row.clone()).collect();
    let ok = match store.insert_downloads(&rows).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(rows = rows.len(), error = %e, "the download log could not be written; those downloads are refused");
            false
        }
    };
    metrics.download_batch(rows.len());
    for p in batch {
        metrics.download_logged(p.queued.elapsed(), if ok { "ok" } else { "error" });
        let _ = p.done.send(ok);
    }
}

async fn flush_loop<S: DownloadRepo>(
    store: S,
    counts: Arc<Mutex<HashMap<AggKey, i64>>>,
    every: Duration,
    mut stop: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let stopping = tokio::select! {
            _ = tick.tick() => false,
            () = stopped(&mut stop) => true,
        };
        flush(&store, &counts).await;
        if stopping {
            return;
        }
    }
}

/// Adds the counted downloads to the store; on failure they are kept for
/// the next flush (best effort, OQ-37).
pub async fn flush<S: DownloadRepo>(store: &S, counts: &Mutex<HashMap<AggKey, i64>>) {
    let taken: Vec<(AggKey, i64)> = counts
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .drain()
        .collect();
    if taken.is_empty() {
        return;
    }
    let rows: Vec<DownloadAgg> = taken
        .iter()
        .map(|((day, repo, digest, decision), n)| DownloadAgg {
            day: day.clone(),
            repo_id: *repo,
            digest: *digest,
            decision_id: *decision,
            count: *n,
        })
        .collect();
    if let Err(e) = store.add_download_counts(&rows).await {
        tracing::warn!(error = %e, "anonymous download counts not written; kept for the next flush");
        let mut map = counts.lock().unwrap_or_else(PoisonError::into_inner);
        for (k, n) in taken {
            *map.entry(k).or_insert(0) += n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_store::{DownloadFilter, StoreError, StoreResult};
    use registry_types::Millis;
    use registry_types::id::RowId;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A store whose aggregate writes fail while `down` is set.
    #[derive(Clone, Default)]
    struct Fake {
        down: Arc<AtomicBool>,
        counts: Arc<Mutex<HashMap<AggKey, i64>>>,
    }

    impl DownloadRepo for Fake {
        async fn insert_downloads(&self, _: &[DownloadRow]) -> StoreResult<()> {
            Ok(())
        }

        async fn add_download_counts(&self, rows: &[DownloadAgg]) -> StoreResult<()> {
            if self.down.load(Ordering::SeqCst) {
                return Err(StoreError::Unavailable("down".into()));
            }
            let mut m = self.counts.lock().unwrap();
            for a in rows {
                *m.entry((a.day.clone(), a.repo_id, a.digest, a.decision_id))
                    .or_insert(0) += a.count;
            }
            Ok(())
        }

        async fn search_downloads(
            &self,
            _: &DownloadFilter,
            _: Option<(Millis, RowId)>,
            _: i64,
        ) -> StoreResult<Vec<DownloadRow>> {
            Ok(Vec::new())
        }

        async fn search_download_counts(
            &self,
            _: &DownloadFilter,
        ) -> StoreResult<Vec<DownloadAgg>> {
            Ok(Vec::new())
        }
    }

    fn digest() -> Digest {
        format!("sha256:{}", "ab".repeat(32)).parse().unwrap()
    }

    /// OQ-37: counts made while the aggregate table cannot be written are
    /// kept and added once it can, none lost and none twice.
    #[tokio::test]
    async fn counts_survive_a_failed_flush() {
        let store = Fake::default();
        let counts: Mutex<HashMap<AggKey, i64>> = Mutex::default();
        let repo = RepoId::new();
        let key = ("2027-01-15".to_owned(), repo, digest(), None);
        let bump = |n: i64| {
            *counts.lock().unwrap().entry(key.clone()).or_insert(0) += n;
        };
        bump(2);
        store.down.store(true, Ordering::SeqCst);
        flush(&store, &counts).await;
        assert!(store.counts.lock().unwrap().is_empty());
        bump(3);
        flush(&store, &counts).await;
        assert_eq!(counts.lock().unwrap()[&key], 5, "kept for the next flush");
        store.down.store(false, Ordering::SeqCst);
        flush(&store, &counts).await;
        assert_eq!(store.counts.lock().unwrap()[&key], 5);
        assert!(counts.lock().unwrap().is_empty());
        flush(&store, &counts).await;
        assert_eq!(store.counts.lock().unwrap()[&key], 5, "added once");
    }

    /// A `max_batch` far beyond any real batch starts the writer (the
    /// queue is bounded) and still commits.
    #[tokio::test]
    async fn a_huge_max_batch_does_not_panic() {
        let (stop, rx) = watch::channel(false);
        let (log, tasks) = DownloadLog::start(
            Fake::default(),
            WriterConfig {
                window: Duration::from_millis(1),
                max_batch: usize::MAX,
                flush_every: Duration::from_secs(1),
            },
            Metrics::global(),
            rx,
        );
        let row = DownloadRow {
            id: RowId::new(),
            at: 0,
            principal: registry_types::Principal::user("u", None),
            org_id: registry_types::id::OrgId::new(),
            repo_id: RepoId::new(),
            served_repo_id: RepoId::new(),
            view: None,
            digest: Some(digest()),
            path: "p".into(),
            decision_id: None,
            client: String::new(),
            source_ip: "127.0.0.1".into(),
            ranged: false,
        };
        assert_eq!(log.commit(row).await, Ok(()));
        stop.send(true).unwrap();
        for t in tasks {
            t.await.unwrap();
        }
    }
}

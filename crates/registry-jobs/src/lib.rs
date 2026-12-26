//! The job and lease service (spine AD-8; arch-epic E01 AD-32, AD-33).
//!
//! All asynchronous work is one table. Enqueueing is a store write inside
//! any change's outbox (AD-25); this crate owns the kind registry, leasing
//! with long-poll, heartbeats, results, failure backoff, the reaper, the
//! wake-up notifier and the loop that runs internal kinds in process.

use openseat_telemetry::Metrics;
use registry_store::{Completion, Job, LeaseCap, LeaseQuery, Outbox, Store};

/// A boxed future (the lease cap is computed per attempt).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
use registry_types::JobState;
use registry_types::id::JobId;
use registry_types::time::SharedClock;
use registry_types::{Error, Millis, RegistryCode, Result};
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, watch};

pub use registry_store::kinds::{Executor, KINDS, KindSpec, render_job, scan_job, spec};

/// Timings (config-schema.json `[jobs]`).
#[derive(Clone, Copy, Debug)]
pub struct JobConfig {
    pub lease_ttl: Duration,
    pub long_poll_max: Duration,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    pub poll_interval: Duration,
}

impl Default for JobConfig {
    fn default() -> Self {
        Self {
            lease_ttl: Duration::from_secs(60),
            long_poll_max: Duration::from_secs(30),
            backoff_base: Duration::from_secs(5),
            backoff_max: Duration::from_secs(300),
            poll_interval: Duration::from_millis(250),
        }
    }
}

/// The most of a type's reason kept as a job's `last_error`, in characters.
const MAX_REASON: usize = 600;

/// The `last_error` of a failed internal job: the error's code, which
/// operators and tests match. Only a `proxy.sync` whose upstream index the
/// type refused, or that took too long, has the reason after it: nothing else in
/// the API says why a proxy no longer follows its upstream. Bounded, and
/// without control characters: part of it can be the upstream's text.
fn last_error(kind: &str, e: &Error) -> String {
    let said = |k: &str| e.detail.as_ref()?.get(k)?.as_str();
    match (kind, said("type_code"), said("type_message")) {
        (registry_types::event::kind::PROXY_SYNC, Some(code), Some(why)) => {
            registry_types::text::one_line(&format!("{}: {code}: {why}", e.code), MAX_REASON)
        }
        // The registry's own words: the index took too long.
        (registry_types::event::kind::PROXY_SYNC, None, None) if said("reason").is_some() => {
            format!("{}: {}", e.code, said("reason").unwrap_or_default())
        }
        _ => e.code.as_str().to_owned(),
    }
}

fn ms(d: Duration) -> Millis {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Retry delay after `attempts` attempts: base × 2^(attempts-1), capped,
/// with ±20 % jitter drawn from the job id so retries of many jobs spread.
pub fn backoff(attempts: i64, id: JobId, base: Duration, max: Duration) -> Millis {
    let exp = u32::try_from(attempts.saturating_sub(1).clamp(0, 30)).unwrap_or(30);
    let raw = ms(base).saturating_mul(1i64 << exp).min(ms(max));
    let bytes = id.as_uuid().as_u128();
    let spread = i64::try_from((bytes ^ (bytes >> 64)) % 401).unwrap_or(200) - 200; // -200..=200
    // Saturating: a huge configured duration caps instead of wrapping.
    raw.saturating_add(raw.saturating_mul(spread) / 1000).max(0)
}

/// Handles one internal job; the outbox commits with its completion.
pub trait InternalHandler: Send + Sync {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>>;
}

/// The job service.
#[derive(Clone)]
pub struct Jobs<S> {
    store: S,
    cfg: JobConfig,
    clock: SharedClock,
    notify: Arc<Notify>,
    metrics: Metrics,
}

impl<S: Store + Send + Sync> Jobs<S> {
    pub fn new(store: S, cfg: JobConfig, clock: SharedClock, metrics: Metrics) -> Self {
        Self {
            store,
            cfg,
            clock,
            notify: Arc::new(Notify::new()),
            metrics,
        }
    }

    pub fn config(&self) -> &JobConfig {
        &self.cfg
    }

    /// Wakes long-polls and internal workers of this process after a commit
    /// that enqueued work. Other replicas find it by `poll_interval`.
    pub fn notify_enqueued(&self) {
        self.notify.notify_waiters();
    }

    /// Leases up to `max` jobs of `kinds`, waiting up to `wait` (clamped to
    /// `long_poll_max`) for one to become leasable. `pools` limits the jobs
    /// to those pools (a worker token, E02 AD-56); `None` leases any.
    pub async fn lease(
        &self,
        kinds: &[String],
        capabilities: &[String],
        max: usize,
        holder: &str,
        wait: Duration,
        pools: Option<&[String]>,
    ) -> Result<Vec<Job>> {
        self.lease_until(kinds, capabilities, max, holder, wait, pools, None, None)
            .await
    }

    /// As [`Jobs::lease`], with `cap` limiting the jobs of one kind (E06
    /// story 6.2: `build.max_concurrent`, `build.daily_cpu_hours`). `cap`
    /// is computed again before each attempt of the long poll.
    #[allow(clippy::too_many_arguments)]
    pub async fn lease_capped(
        &self,
        kinds: &[String],
        capabilities: &[String],
        max: usize,
        holder: &str,
        wait: Duration,
        pools: Option<&[String]>,
        cap: &(dyn Fn() -> BoxFuture<'static, Option<LeaseCap>> + Send + Sync),
    ) -> Result<Vec<Job>> {
        self.lease_until(
            kinds,
            capabilities,
            max,
            holder,
            wait,
            pools,
            None,
            Some(cap),
        )
        .await
    }

    /// As [`Jobs::lease`]; `stop` turning true ends the wait between
    /// attempts early, with nothing leased. It never interrupts an attempt:
    /// dropped after its commit, the jobs it took would stay leased to a
    /// caller that never runs them until their leases expire, and every
    /// change meanwhile would only re-arm them.
    #[allow(clippy::too_many_arguments)]
    async fn lease_until(
        &self,
        kinds: &[String],
        capabilities: &[String],
        max: usize,
        holder: &str,
        wait: Duration,
        pools: Option<&[String]>,
        mut stop: Option<&mut watch::Receiver<bool>>,
        cap: Option<&(dyn Fn() -> BoxFuture<'static, Option<LeaseCap>> + Send + Sync)>,
    ) -> Result<Vec<Job>> {
        if let Some(unknown) = kinds.iter().find(|k| spec(k).is_none()) {
            return Err(
                Error::new(RegistryCode::JobsUnknownKind, "the kind is not registered")
                    .with_detail(serde_json::json!({ "kind": unknown })),
            );
        }
        let mut query = LeaseQuery {
            kinds: kinds.to_vec(),
            capabilities: capabilities.to_vec(),
            max: max.clamp(1, 32),
            holder: holder.to_owned(),
            ttl: ms(self.cfg.lease_ttl),
            pools: pools.map(<[String]>::to_vec),
            cap: None,
        };
        let deadline = tokio::time::Instant::now() + wait.min(self.cfg.long_poll_max);
        loop {
            let woken = self.notify.notified();
            if let Some(cap) = cap {
                query.cap = cap().await;
            }
            let got = self.store.lease_jobs(&query, self.clock.now()).await?;
            if !got.is_empty() {
                return Ok(got);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(Vec::new());
            }
            let nap = (deadline - now).min(self.cfg.poll_interval);
            match stop.as_deref_mut() {
                None => {
                    let _ = tokio::time::timeout(nap, woken).await;
                }
                Some(stop) => {
                    tokio::select! {
                        _ = tokio::time::timeout(nap, woken) => {}
                        changed = stop.changed() => {
                            if changed.is_err() || *stop.borrow() {
                                return Ok(Vec::new());
                            }
                        }
                    }
                }
            }
        }
    }

    pub async fn heartbeat(&self, id: JobId, fencing: i64) -> Result<Job> {
        Ok(self
            .store
            .heartbeat_job(id, fencing, ms(self.cfg.lease_ttl), self.clock.now())
            .await?)
    }

    /// Completes a leased job with the outbox of its effects.
    pub async fn complete(
        &self,
        job: &Job,
        fencing: i64,
        idempotency_key: &str,
        result: Option<Value>,
        outbox: Outbox,
    ) -> Result<Completion> {
        let enqueues = !outbox.jobs.is_empty();
        let now = self.clock.now();
        let done = self
            .store
            .complete_job(job.id, fencing, idempotency_key, result, outbox, now)
            .await?;
        if let Some(leased_at) = job.lease_expires_at.map(|e| e - ms(self.cfg.lease_ttl)) {
            let age = Duration::from_millis(u64::try_from(now - leased_at).unwrap_or(0));
            self.metrics.lease_finished(age, &job.kind);
        }
        if enqueues {
            self.notify_enqueued();
        }
        Ok(done)
    }

    /// Fails a leased job: retry with backoff, or dead at `max_attempts`.
    pub async fn fail(&self, job: &Job, fencing: i64, error: &str) -> Result<Job> {
        let delay = backoff(
            job.attempts,
            job.id,
            self.cfg.backoff_base,
            self.cfg.backoff_max,
        );
        let failed = self
            .store
            .fail_job(job.id, fencing, error, delay, self.clock.now())
            .await?;
        if failed.state == JobState::Dead {
            self.metrics.job_dead(&failed.kind);
        }
        Ok(failed)
    }

    /// [`Self::fail`] for `e`. A failure the store does not take is
    /// logged and, when it said more than the code, recorded with the code
    /// alone: a job left leased would say nothing until it is reaped.
    async fn fail_for(&self, job: &Job, e: &Error) {
        let code = e.code.as_str();
        let said = last_error(&job.kind, e);
        let mut failed = self.fail(job, job.fencing, &said).await;
        if let Err(why) = &failed
            && said != code
        {
            tracing::warn!(kind = %job.kind, job = %job.id, error = %why, "recording why a job failed failed; recording its code alone");
            failed = self.fail(job, job.fencing, code).await;
        }
        if let Err(why) = failed {
            tracing::warn!(kind = %job.kind, job = %job.id, error = %why, "recording a failed job failed");
        }
    }

    /// Turns expired leases into retries or dead jobs.
    pub async fn reap(&self) -> Result<Vec<Job>> {
        self.reap_fenced(None).await
    }

    /// As [`Jobs::reap`], as the scheduler: only while `fence` holds
    /// (AD-40), else `store.fenced_out` and nothing changes.
    pub async fn reap_fenced(&self, fence: Option<registry_store::Fence<'_>>) -> Result<Vec<Job>> {
        let (base, max) = (self.cfg.backoff_base, self.cfg.backoff_max);
        let f = move |attempts: i64, id: JobId| backoff(attempts, id, base, max);
        let reaped = self.store.reap_expired(self.clock.now(), &f, fence).await?;
        for j in reaped.iter().filter(|j| j.state == JobState::Dead) {
            self.metrics.job_dead(&j.kind);
        }
        Ok(reaped)
    }

    /// Reports the queue depth of every kind.
    pub async fn record_queue_depths(&self) {
        for k in KINDS {
            if let Ok(depth) = self.store.queue_depth(k.name).await {
                self.metrics.queue_depth(k.name, depth);
            }
        }
    }

    /// Runs internal jobs of `kind` until `stop` turns true (or its sender
    /// is dropped). A lease attempt in progress then still finishes, and
    /// the jobs it leased run first.
    pub async fn run_internal(
        &self,
        kind: &str,
        holder: &str,
        handler: Arc<dyn InternalHandler>,
        stop: watch::Receiver<bool>,
    ) {
        self.run_internal_up_to(kind, holder, handler, stop, None)
            .await;
    }

    /// As [`Jobs::run_internal`], leasing only jobs of priority at most
    /// `max_priority` when given: a worker kept for the bands above, so
    /// that work queued below them never occupies every worker (E06 story
    /// 6.2 review F206: build-driven prefetches never delay a first
    /// fetch).
    pub async fn run_internal_up_to(
        &self,
        kind: &str,
        holder: &str,
        handler: Arc<dyn InternalHandler>,
        mut stop: watch::Receiver<bool>,
        max_priority: Option<i64>,
    ) {
        let kinds = vec![kind.to_owned()];
        let cap_kind = kind.to_owned();
        let cap = move || -> BoxFuture<'static, Option<LeaseCap>> {
            let c = max_priority.map(|m| LeaseCap {
                kind: cap_kind.clone(),
                max_leased: None,
                max_priority: Some(m),
                spare_from: None,
                per_capability: Vec::new(),
            });
            Box::pin(async move { c })
        };
        // A dropped sender stops the loop too.
        while !*stop.borrow() && stop.has_changed().is_ok() {
            // `stop` ends the long-poll's wait, never a lease attempt: what
            // an attempt leased is run below even when stopping, so no job
            // is left leased to this worker after it is gone.
            let leased = self
                .lease_until(
                    &kinds,
                    &[],
                    1,
                    holder,
                    self.cfg.poll_interval * 4,
                    None,
                    Some(&mut stop),
                    Some(&cap),
                )
                .await;
            let jobs = match leased {
                Ok(j) => j,
                Err(e) => {
                    tracing::warn!(kind, error = %e, "leasing internal work failed");
                    tokio::time::sleep(self.cfg.poll_interval).await;
                    continue;
                }
            };
            for job in jobs {
                let began = std::time::Instant::now();
                match self.handle_with_heartbeat(handler.as_ref(), &job).await {
                    None => {
                        tracing::warn!(kind, job = %job.id, "lost the lease while running; the job runs again elsewhere");
                    }
                    Some(Ok(mut outbox)) => {
                        let result = outbox.result.take();
                        let handled = began.elapsed();
                        let enqueued = outbox.jobs.len();
                        if let Err(e) = self
                            .complete(&job, job.fencing, &job.idempotency_key, result, outbox)
                            .await
                        {
                            tracing::warn!(kind, job = %job.id, error = %e, "completing a job failed");
                        }
                        // The commit's time includes its wait for the
                        // store's writer (story 6.5: the scope pass is
                        // measured by these).
                        tracing::debug!(
                            kind,
                            job = %job.id,
                            handle_us = u64::try_from(handled.as_micros()).unwrap_or(u64::MAX),
                            commit_us = u64::try_from((began.elapsed() - handled).as_micros())
                                .unwrap_or(u64::MAX),
                            enqueued = u64::try_from(enqueued).unwrap_or(u64::MAX),
                            event = "jobs.handled",
                            "an internal job was handled"
                        );
                    }
                    Some(Err(e)) => {
                        tracing::warn!(kind, job = %job.id, error = %e, "internal job failed");
                        self.fail_for(&job, &e).await;
                    }
                }
            }
        }
    }

    /// Runs `handler` on `job`, renewing the lease every third of its TTL
    /// so a long run is not reaped and run twice. `None` when the lease was
    /// lost anyway: the run is dropped, so its effects stop.
    ///
    /// The run is polled while a heartbeat waits: a run holding the store's
    /// writer (SQLite has one connection) inside a transaction must reach
    /// its commit for the heartbeat's write to get the connection, so
    /// pausing the run for the heartbeat would deadlock the two until the
    /// pool's acquire timeout, with every other writer stuck behind them.
    async fn handle_with_heartbeat(
        &self,
        handler: &dyn InternalHandler,
        job: &Job,
    ) -> Option<Result<Outbox>> {
        let every = (self.cfg.lease_ttl / 3).max(Duration::from_millis(1));
        let mut beat = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        let beats = async {
            loop {
                beat.tick().await;
                match self.heartbeat(job.id, job.fencing).await {
                    Ok(_) => {}
                    Err(e) if e.code == RegistryCode::JobsLeaseLost => return,
                    Err(e) => {
                        tracing::warn!(job = %job.id, error = %e, "heartbeat failed; retrying");
                    }
                }
            }
        };
        tokio::select! {
            out = handler.handle(job) => Some(out),
            () = beats => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_store::Dedupe;
    use registry_types::Digest;

    #[test]
    fn backoff_doubles_caps_and_jitters_within_twenty_percent() {
        let base = Duration::from_secs(5);
        let max = Duration::from_secs(300);
        for _ in 0..50 {
            let id = JobId::new();
            let one = backoff(1, id, base, max);
            assert!((4_000..=6_000).contains(&one), "{one}");
            let three = backoff(3, id, base, max);
            assert!((16_000..=24_000).contains(&three), "{three}");
            let many = backoff(20, id, base, max);
            assert!((240_000..=360_000).contains(&many), "{many}");
        }
    }

    #[test]
    fn backoff_saturates_on_huge_durations() {
        let huge = Duration::from_secs(u64::MAX / 2);
        for _ in 0..50 {
            let d = backoff(30, JobId::new(), huge, huge);
            assert!(d > 0, "{d}");
        }
        assert!(backoff(1, JobId::new(), Duration::ZERO, Duration::ZERO) == 0);
    }

    #[test]
    fn the_kind_registry_matches_job_lease_yaml() {
        assert_eq!(spec("scan").unwrap().dedupe, Dedupe::Forever);
        assert_eq!(spec("scan").unwrap().executor, Executor::External);
        assert_eq!(spec("index.render").unwrap().dedupe, Dedupe::Rearm);
        assert_eq!(spec("proxy.fetch").unwrap().dedupe, Dedupe::RearmOnDead);
        // E06 story 6.1 (build-job.yaml): `build` is registered, external.
        assert_eq!(spec("build").unwrap().executor, Executor::External);
        assert_eq!(spec("build").unwrap().dedupe, Dedupe::RearmOnDead);
        assert_eq!(spec("build.plan").unwrap().executor, Executor::Internal);
        let j = scan_job(
            Digest::from_bytes([1; 32]),
            "stub",
            "1",
            "0",
            10,
            Value::Null,
            60_000,
        );
        assert_eq!(
            j.idempotency_key,
            format!("scan:sha256:{}:stub:1:0", "01".repeat(32))
        );
        assert_eq!(j.capabilities_required, ["adapter:stub"]);
    }

    struct Slow(Duration);

    impl InternalHandler for Slow {
        fn handle<'a>(
            &'a self,
            _job: &'a Job,
        ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
            Box::pin(async move {
                tokio::time::sleep(self.0).await;
                Ok(Outbox::new())
            })
        }
    }

    /// A run longer than the lease keeps its lease: it is neither reaped
    /// nor run a second time.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_long_internal_run_heartbeats_and_runs_once() {
        use registry_store::{JobRepo, LifecycleRepo, SqlStore, StoreTarget};
        use registry_types::time::SystemClock;
        let dir = tempfile::tempdir().unwrap();
        let store = SqlStore::open(
            &StoreTarget::Sqlite {
                path: dir.path().join("registry.db"),
                readers: 2,
            },
            1,
        )
        .await
        .unwrap();
        let cfg = JobConfig {
            lease_ttl: Duration::from_millis(300),
            poll_interval: Duration::from_millis(20),
            ..JobConfig::default()
        };
        let jobs = Jobs::new(store.clone(), cfg, Arc::new(SystemClock), Metrics::global());
        let repo = registry_types::id::RepoId::new();
        let mut ob = Outbox::new();
        ob.job(render_job(repo, None));
        store
            .write_outbox(ob, registry_types::time::now_ms())
            .await
            .unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let worker = {
            let jobs = jobs.clone();
            tokio::spawn(async move {
                jobs.run_internal(
                    "index.render",
                    "render-0",
                    Arc::new(Slow(Duration::from_millis(1200))),
                    stop_rx,
                )
                .await;
            })
        };
        // The reaper runs as the scheduler's tick would.
        let key = render_job(repo, None).idempotency_key;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let done = loop {
            jobs.reap().await.unwrap();
            let j = store
                .job_by_key("index.render", &key)
                .await
                .unwrap()
                .unwrap();
            if j.state == JobState::Done || tokio::time::Instant::now() > deadline {
                break j;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let _ = stop_tx.send(true);
        worker.await.unwrap();
        assert_eq!(done.state, JobState::Done);
        assert_eq!(done.attempts, 1, "never reaped and leased again");
        assert_eq!(done.fencing, 1);
    }

    /// Holds the store's writer in an open transaction across a wait
    /// longer than the heartbeat interval, then commits.
    struct InTx(registry_store::SqlStore, Duration);

    impl InternalHandler for InTx {
        fn handle<'a>(
            &'a self,
            _job: &'a Job,
        ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
            Box::pin(async move {
                let tx = self.0.writer_pool().begin().await.unwrap();
                tokio::time::sleep(self.1).await;
                tx.commit().await.unwrap();
                Ok(Outbox::new())
            })
        }
    }

    /// A heartbeat due while the run holds SQLite's one writer connection
    /// waits for the run's commit instead of pausing the run: the two never
    /// deadlock until the pool's acquire timeout (the proxy.fetch stall of
    /// story 3.3's CI).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_heartbeat_never_stalls_a_run_holding_the_writer() {
        use registry_store::{JobRepo, LifecycleRepo, SqlStore, StoreTarget};
        use registry_types::time::SystemClock;
        let dir = tempfile::tempdir().unwrap();
        let store = SqlStore::open(
            &StoreTarget::Sqlite {
                path: dir.path().join("registry.db"),
                readers: 2,
            },
            1,
        )
        .await
        .unwrap();
        let cfg = JobConfig {
            lease_ttl: Duration::from_millis(600),
            poll_interval: Duration::from_millis(20),
            ..JobConfig::default()
        };
        let jobs = Jobs::new(store.clone(), cfg, Arc::new(SystemClock), Metrics::global());
        let repo = registry_types::id::RepoId::new();
        let mut ob = Outbox::new();
        ob.job(render_job(repo, None));
        store
            .write_outbox(ob, registry_types::time::now_ms())
            .await
            .unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let worker = {
            let jobs = jobs.clone();
            let handler = Arc::new(InTx(store.clone(), Duration::from_millis(350)));
            tokio::spawn(async move {
                jobs.run_internal("index.render", "render-0", handler, stop_rx)
                    .await;
            })
        };
        let key = render_job(repo, None).idempotency_key;
        let started = tokio::time::Instant::now();
        let done = loop {
            let j = store
                .job_by_key("index.render", &key)
                .await
                .unwrap()
                .unwrap();
            if j.state == JobState::Done || started.elapsed() > Duration::from_secs(10) {
                break j;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let took = started.elapsed();
        let _ = stop_tx.send(true);
        worker.await.unwrap();
        assert_eq!(done.state, JobState::Done);
        assert_eq!(done.attempts, 1);
        assert!(took < Duration::from_secs(5), "stalled for {took:?}");
    }

    struct Seen(std::sync::Mutex<Vec<i64>>);

    impl InternalHandler for Seen {
        fn handle<'a>(
            &'a self,
            job: &'a Job,
        ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
            self.0.lock().unwrap().push(job.priority);
            let mut ob = Outbox::new();
            ob.result = Some(serde_json::json!({ "seen": job.priority }));
            Box::pin(async move { Ok(ob) })
        }
    }

    /// E06 story 6.2 review F206, F240: a worker kept for the better bands
    /// leaves the jobs below them queued; a handler's result is stored.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_worker_kept_for_better_bands_leaves_the_rest() {
        use registry_store::{JobRepo, LifecycleRepo, SqlStore, StoreTarget};
        use registry_types::time::SystemClock;
        let dir = tempfile::tempdir().unwrap();
        let store = SqlStore::open(
            &StoreTarget::Sqlite {
                path: dir.path().join("registry.db"),
                readers: 2,
            },
            1,
        )
        .await
        .unwrap();
        let cfg = JobConfig {
            poll_interval: Duration::from_millis(20),
            ..JobConfig::default()
        };
        let jobs = Jobs::new(store.clone(), cfg, Arc::new(SystemClock), Metrics::global());
        let repo = registry_types::id::RepoId::new();
        let mut ob = Outbox::new();
        let mut first = render_job(repo, Some("first"));
        first.priority = 0;
        let mut later = render_job(repo, Some("later"));
        later.priority = 50;
        ob.job(first);
        ob.job(later);
        store
            .write_outbox(ob, registry_types::time::now_ms())
            .await
            .unwrap();
        let seen = Arc::new(Seen(std::sync::Mutex::new(Vec::new())));
        let (tx, rx) = watch::channel(false);
        let run = {
            let (jobs, seen) = (jobs.clone(), seen.clone());
            tokio::spawn(async move {
                jobs.run_internal_up_to("index.render", "w", seen, rx, Some(49))
                    .await;
            })
        };
        let until = std::time::Instant::now() + Duration::from_secs(20);
        while seen.0.lock().unwrap().is_empty() {
            assert!(std::time::Instant::now() < until, "nothing ran");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        tx.send(true).unwrap();
        run.await.unwrap();
        assert_eq!(*seen.0.lock().unwrap(), [0]);
        let done = store
            .list_jobs(None, Some("index.render"), None, 10)
            .await
            .unwrap();
        let state = |p: i64| done.iter().find(|j| j.priority == p).unwrap().clone();
        assert_eq!(state(0).state, JobState::Done);
        assert_eq!(state(0).result, Some(serde_json::json!({ "seen": 0 })));
        assert_eq!(state(50).state, JobState::Queued);
    }

    #[test]
    fn a_failed_job_says_its_code_and_a_refused_sync_why() {
        let e = Error::new(RegistryCode::ProxyUpstreamUnreachable, "no").with_detail(
            serde_json::json!({ "type_code": "julia.bad_registry", "type_message": format!("a\n\u{1b}[31m{}", "x".repeat(5_000)) }),
        );
        for kind in ["proxy.fetch", "index.render", "build.import"] {
            assert_eq!(last_error(kind, &e), "proxy.upstream_unreachable");
        }
        let said = last_error("proxy.sync", &e);
        assert!(said.starts_with("proxy.upstream_unreachable: julia.bad_registry: a  [31mxxx"));
        assert_eq!(said.chars().count(), MAX_REASON);
        let late = Error::new(RegistryCode::ProxyUpstreamUnreachable, "no")
            .with_detail(serde_json::json!({ "reason": "it took too long" }));
        assert_eq!(
            last_error("proxy.sync", &late),
            "proxy.upstream_unreachable: it took too long"
        );
        assert_eq!(
            last_error("proxy.fetch", &late),
            "proxy.upstream_unreachable"
        );
        let plain = Error::new(RegistryCode::ProxyUpstreamUnreachable, "no");
        assert_eq!(
            last_error("proxy.sync", &plain),
            "proxy.upstream_unreachable"
        );
    }
}

//! The scheduler role (spine AD-1, AD-20): every eligible process competes
//! for the `scheduler` lease; the holder runs the reaper tick and the
//! in-process internal workers. A single process trivially wins.

use crate::app::AppState;
use registry_jobs::InternalHandler;
use registry_repo::Repos;
use registry_store::{IdentityRepo, Job, JobRepo, LeaseRepo, Outbox, SqlStore};
use registry_types::Result;
use registry_types::event::kind;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::watch;

pub const LEASE: &str = "scheduler";

struct RenderHandler(Arc<AppState>);

impl InternalHandler for RenderHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(async move {
            // Render with the latest recorded script: a load made on
            // another process (whose re-render this may be) is applied
            // here first, or the job fails and retries (E04 R4).
            let s = &self.0;
            s.extensions.follow(&s.repos, &s.store).await?;
            s.repos.render(job).await
        })
    }
}

/// `proxy.fetch`: upstream → staging → validation → scans (AD-38).
struct FetchHandler(Repos<SqlStore>);

impl InternalHandler for FetchHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.fetch(job))
    }
}

/// `proxy.seed`: lists a background seed's packages, one job each.
struct SeedPlanHandler(Repos<SqlStore>);

impl InternalHandler for SeedPlanHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.plan_seed(job))
    }
}

/// `proxy.seed_package`: one package of a seed, read and queued.
struct SeedPackageHandler(Repos<SqlStore>);

impl InternalHandler for SeedPackageHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.seed_package(job))
    }
}

/// `proxy.sync`: a proxy's whole upstream index (story 5.1), or its
/// observed packages read again (E07 R4).
struct SyncHandler(Repos<SqlStore>);

impl InternalHandler for SyncHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.sync_job(job))
    }
}
/// `build.plan` (E06 story 6.1): a published hosted R source's builds,
/// enqueued with the job's completion; it never builds.
struct BuildPlanHandler(registry_build::Builds<SqlStore>);

impl InternalHandler for BuildPlanHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.plan(job))
    }
}

/// `build.demand` (E06 story 6.2): an on-demand build request.
struct BuildDemandHandler(registry_build::Builds<SqlStore>);

impl InternalHandler for BuildDemandHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.demand(job))
    }
}

/// `build.rank` (E06 story 6.2): a proxy's daily demand ranking.
struct BuildRankHandler(registry_build::Builds<SqlStore>);

impl InternalHandler for BuildRankHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.rank(job))
    }
}

/// `build.scope` (E06 story 6.5): a page of the pass that plans the
/// published sources again after the configured scope grew.
struct BuildScopeHandler(registry_build::Builds<SqlStore>);

impl InternalHandler for BuildScopeHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.scope_pass(job))
    }
}

/// `build.import` (E06 story 6.4): a proxy's binary import from the
/// enabled upstream sources, through the full gate. A run can be long: it
/// ends when the scheduler's work here stops, and the job runs again.
struct BuildImportHandler(registry_build::Builds<SqlStore>, watch::Receiver<bool>);

impl InternalHandler for BuildImportHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.import(job, self.1.clone()))
    }
}

/// `links.scan` (E09 story 4): what one stored file names, for a file an
/// older build took in.
struct LinkScanHandler(Repos<SqlStore>);

impl InternalHandler for LinkScanHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.scan_links(job))
    }
}

/// `rescan.fanout` (AD-62): one page of a rescan run; rearmed until the
/// run is done or superseded.
struct FanoutHandler(Arc<AppState>);

impl InternalHandler for FanoutHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(async move {
            match job.payload["run_id"]
                .as_str()
                .and_then(|r| r.parse::<registry_types::id::RowId>().ok())
            {
                Some(run) => {
                    self.0.lifecycle().fanout(run).await?;
                }
                None => tracing::warn!(job = %job.id, "rescan.fanout without a run"),
            }
            Ok(Outbox::new())
        })
    }
}

/// `policy.reevaluate` (AD-65): a repository after a policy change, or
/// one file at its min_age timer. No scans.
struct ReevaluateHandler(Arc<AppState>);

impl InternalHandler for ReevaluateHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(async move {
            let lc = self.0.lifecycle();
            let text = |k: &str| job.payload[k].as_str().unwrap_or_default().to_owned();
            let artifact: Option<registry_types::id::ArtifactId> = text("artifact_id").parse().ok();
            let repo: Option<registry_types::id::RepoId> = text("repo_id").parse().ok();
            match (artifact, repo) {
                (Some(a), _) => {
                    lc.reevaluate_artifact(a).await?;
                }
                (None, Some(r)) => {
                    lc.reevaluate_repo(r).await?;
                }
                _ => tracing::warn!(job = %job.id, "policy.reevaluate without a repository"),
            }
            Ok(Outbox::new())
        })
    }
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Housekeeping that need not run every tick (staging sweep, dead-scan
/// sweep, sign-in and jti sweeps) runs every this many ticks: once a minute at the default tick.
const HOUSEKEEPING_EVERY: u64 = 6;

const SHUTTING_DOWN: &str = "shutting down";

/// Stops the scheduler's work on this process (lease lost or fenced out).
async fn stand_down(
    state: &AppState,
    workers: &mut Option<(watch::Sender<bool>, Vec<tokio::task::JoinHandle<()>>)>,
    why: &str,
) {
    if let Some((tx, handles)) = workers.take() {
        if why == SHUTTING_DOWN {
            tracing::info!(instance = %state.instance, why, "scheduler stopping its work");
        } else {
            tracing::warn!(instance = %state.instance, why, "scheduler stopping its work");
        }
        let _ = tx.send(true);
        for h in handles {
            let _ = h.await;
        }
    }
    state.scheduler_active.store(false, Ordering::SeqCst);
}

/// Runs the election and, while this process holds the lease, the
/// scheduler's work. Returns when `stop` turns true.
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let cfg = state.config.scheduler.clone();
    let mut renew = tokio::time::interval(cfg.renew_every.0);
    let mut tick = tokio::time::interval(cfg.tick.0);
    let mut ticks: u64 = 0;
    let mut workers: Option<(watch::Sender<bool>, Vec<tokio::task::JoinHandle<()>>)> = None;
    // Story 6.3 review F426: the build sweeps' pass in flight, off this
    // loop (which renews the lease).
    let mut build_sweep: Option<tokio::task::JoinHandle<bool>> = None;
    loop {
        // Biased: the stop first, then the election, then the tick. Both
        // intervals' first ticks are ready at once; the election must come
        // first so that a starting scheduler ticks (reap, housekeeping)
        // right after it wins, instead of at random half the time and a
        // whole tick later the other half.
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            _ = renew.tick() => {
                let held = state
                    .store
                    .acquire_lease(LEASE, &state.instance, ms(cfg.lease_ttl.0), state.clock.now())
                    .await;
                match held {
                    Ok(Some(lease)) => {
                        state.scheduler_fencing.store(lease.fencing, Ordering::SeqCst);
                        if workers.is_none() {
                            tracing::info!(instance = %state.instance, fencing = lease.fencing, "scheduler active");
                            workers = Some(start_workers(&state, cfg.workers));
                        }
                        state.scheduler_active.store(true, Ordering::SeqCst);
                    }
                    Ok(None) | Err(_) => stand_down(&state, &mut workers, "scheduler lease lost").await,
                }
            }
            _ = tick.tick() => {
                if state.scheduler_active.load(Ordering::SeqCst) {
                    ticks += 1;
                    if let Err(FencedOut) = scheduler_tick(&state, ticks, &mut build_sweep).await {
                        // AD-40: a newer holder exists; stop until this
                        // process acquires the lease again.
                        stand_down(&state, &mut workers, "fenced out by a newer scheduler").await;
                    }
                    state.scheduler_ticks.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    }
    stand_down(&state, &mut workers, SHUTTING_DOWN).await;
    // A pass cut short loses nothing: each retry is its own commit, and
    // the next scheduler's sweep derives the re-plans again.
    if let Some(h) = build_sweep.take() {
        h.abort();
    }
    let _ = state
        .store
        .release_lease(LEASE, &state.instance, state.clock.now())
        .await;
}

/// A scheduler-only write, or the fence check before housekeeping, found
/// the lease held by a newer holder (or expired).
#[derive(Debug, PartialEq, Eq)]
pub struct FencedOut;

fn fenced(e: &registry_types::Error) -> bool {
    e.code == registry_types::RegistryCode::StoreFencedOut
}

/// One tick of the active scheduler. Its writes carry this process's
/// fencing number (AD-40).
async fn scheduler_tick(
    state: &Arc<AppState>,
    ticks: u64,
    build_sweep: &mut Option<tokio::task::JoinHandle<bool>>,
) -> std::result::Result<(), FencedOut> {
    let fencing = state.scheduler_fencing.load(Ordering::SeqCst);
    let fence = registry_store::Fence {
        lease: LEASE,
        fencing,
    };
    match state.jobs.reap_fenced(Some(fence)).await {
        Ok(reaped) => {
            for j in &reaped {
                crate::lease::after_dead(state.lifecycle(), j).await;
                if j.kind == kind::BUILD {
                    // E06 story 6.3: the attempt lost its lease (its runner
                    // died or could not heartbeat): an infrastructure
                    // failure the metrics show even when a retry builds.
                    tracing::warn!(job = %j.id, key = %j.idempotency_key, state = j.state.as_str(), attempts = j.attempts, event = "build.lease_lost", "a build's lease ran out");
                    // Only the attempt of the lease that ran out (story
                    // 6.3 review): the job may be leased again already.
                    if let Err(e) = registry_store::BuildRepo::end_build_attempt(
                        &state.store,
                        j.id,
                        j.fencing,
                        "lease_lost",
                        Some("lease expired"),
                        state.clock.now(),
                    )
                    .await
                    {
                        tracing::warn!(job = %j.id, error = %e, "ending a build attempt failed");
                    }
                }
            }
        }
        Err(e) if fenced(&e) => return Err(FencedOut),
        Err(e) => tracing::warn!(error = %e, "reaping expired leases failed"),
    }
    state.jobs.record_queue_depths().await;
    if close_days(state).await {
        return Err(FencedOut);
    }
    let sweeps = ticks % HOUSEKEEPING_EVERY == 1;
    housekeeping_on_loop(state, sweeps).await?;
    if sweeps {
        // Story 6.3 review F426: after the fence check, as the others,
        // but on their own task: at the reference scale a pass can take
        // longer than the lease's margin, and this loop renews the lease.
        let interval = state
            .config
            .scheduler
            .tick
            .0
            .saturating_mul(u32::try_from(HOUSEKEEPING_EVERY).unwrap_or(u32::MAX));
        let s = state.clone();
        start_sweep(build_sweep, interval, async move {
            build_sweeps(&s).await;
        });
    }
    Ok(())
}

/// Starts one pass of `sweep` on its own task, unless the previous pass
/// (in `slot`) still runs: then this pass is skipped. Each pass logs its
/// duration (`build.sweep`, debug) and warns `build.sweep_slow` when it
/// took longer than `interval`, as a skipped pass does. Returns whether a
/// pass started; the task's output is whether it was slow (story 6.3
/// review F426).
pub fn start_sweep<F>(
    slot: &mut Option<tokio::task::JoinHandle<bool>>,
    interval: Duration,
    sweep: F,
) -> bool
where
    F: Future<Output = ()> + Send + 'static,
{
    let interval_ms = interval.as_millis();
    if slot.as_ref().is_some_and(|h| !h.is_finished()) {
        tracing::warn!(
            interval_ms,
            event = "build.sweep_slow",
            "the previous build sweep still runs; this pass is skipped"
        );
        return false;
    }
    *slot = Some(tokio::spawn(async move {
        let started = std::time::Instant::now();
        sweep.await;
        let took = started.elapsed();
        let duration_ms = took.as_millis();
        tracing::debug!(duration_ms, event = "build.sweep", "build sweep done");
        let slow = took > interval;
        if slow {
            tracing::warn!(
                duration_ms,
                interval_ms,
                event = "build.sweep_slow",
                "a build sweep took longer than the sweep interval"
            );
        }
        slow
    }));
    true
}

/// The build sweeps: first (story 6.5) the configured scope is applied
/// (what left it is cancelled, and a `build.scope` pass queued when it
/// grew), then dead builds are retried and the build metrics computed
/// (story 6.3). The first pass runs right after this process becomes the
/// scheduler. A pass that outlives this process's lease retries nothing
/// twice: each retry is conditional on the dead instance it read
/// (`retry_dead_build` matches `finished_at`; conformance
/// `build_subjects_triage_and_retry`).
async fn build_sweeps(state: &AppState) {
    #[cfg(feature = "test-fixtures")]
    {
        let ms = state.test_build_sweep_delay_ms.load(Ordering::SeqCst);
        if ms > 0 {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }
    apply_build_scope(state).await;
    retry_dead_builds(state).await;
    report_build_metrics(state).await;
    state.build_sweeps.fetch_add(1, Ordering::SeqCst);
}

/// The tick's housekeeping: view-cache eviction every tick and, when
/// `sweeps`, the dead-scan, min_age release, staging and sign-in sweeps. Each is idempotent (a CAS
/// on the decision revision, TTL and idle cutoffs), so its writes carry no
/// fence (AD-40 as amended 2026-12-02); instead the fence is checked once
/// before any of it, and a scheduler that no longer holds it does none of
/// it and stands down (story 1.4 review F5). Public for the tests: here
/// the build sweeps run inline, so a test asserts straight after; the
/// scheduler's loop runs them on their own task (story 6.3 review F426).
pub async fn housekeeping(state: &AppState, sweeps: bool) -> std::result::Result<(), FencedOut> {
    housekeeping_on_loop(state, sweeps).await?;
    if sweeps {
        build_sweeps(state).await;
    }
    Ok(())
}

/// The housekeeping the scheduler's loop runs inline: all of it but the
/// build sweeps.
async fn housekeeping_on_loop(
    state: &AppState,
    sweeps: bool,
) -> std::result::Result<(), FencedOut> {
    let fence = registry_store::Fence {
        lease: LEASE,
        fencing: state.scheduler_fencing.load(Ordering::SeqCst),
    };
    match state.store.fence_holds(fence, state.clock.now()).await {
        Ok(true) => {}
        Ok(false) => return Err(FencedOut),
        Err(e) => {
            tracing::warn!(error = %e, "checking the scheduler fence failed; housekeeping skipped");
            return Ok(());
        }
    }
    evict_view_cache(state, state.config.scheduler.view_cache_idle.0).await;
    if sweeps {
        sweep_dead_scans(state).await;
        release_due_holds(state).await;
        expire_exemptions(state).await;
        rearm_rescan_runs(state).await;
        report_false_quarantine_rate(state).await;
        sweep_staging(state).await;
        sweep_sign_ins(state).await;
        sweep_federation_jti(state).await;
        sweep_expired_tokens(state).await;
        queue_proxy_syncs(state).await;
        queue_build_ranks(state).await;
        queue_build_imports(state).await;
        queue_link_scans(state).await;
    }
    Ok(())
}

/// E06 story 6.5 (R11): queued builds the configuration no longer wants
/// are cancelled, and the published sources planned again when it wants
/// more than the last pass planned for. Cancelling needs no configured
/// target: with every one switched off, everything queued is out of scope.
/// Public for the tests.
pub async fn apply_build_scope(state: &AppState) {
    let fence = registry_store::Fence {
        lease: LEASE,
        fencing: state.scheduler_fencing.load(Ordering::SeqCst),
    };
    match state.builds.enter_scope(Some(fence)).await {
        Ok((cancelled, planning)) => {
            for (target, cancelled) in cancelled {
                tracing::info!(
                    %target,
                    cancelled,
                    event = "build.cancelled",
                    "queued builds of a target, R minor or image no longer configured were cancelled"
                );
            }
            if planning {
                state.jobs.notify_enqueued();
            }
        }
        // Another scheduler took over: its sweep does this.
        Err(e) if fenced(&e) => {}
        Err(e) => {
            tracing::warn!(code = %e.code, error = %e.message, "applying the configured build scope failed")
        }
    }
}

/// E06 story 6.3 crit 3: builds dead for infrastructure whose backoff is
/// over are queued again, and what they blocked is planned again.
async fn retry_dead_builds(state: &AppState) {
    if !state.builds.config().builds() {
        return;
    }
    match state.builds.retry_dead().await {
        Ok((n, ob)) => {
            // The re-plans of what a retried build blocked: one lost here
            // is planned again by the next sweep (story 6.3 review).
            let replans = ob.jobs.len();
            if replans > 0
                && let Err(e) =
                    registry_store::LifecycleRepo::write_outbox(&state.store, ob, state.clock.now())
                        .await
            {
                tracing::warn!(error = %e, "queueing the re-plans of retried builds failed");
            }
            if n > 0 || replans > 0 {
                tracing::info!(
                    retried = n,
                    replans,
                    "builds dead for infrastructure queued again"
                );
                state.jobs.notify_enqueued();
            }
        }
        Err(e) => tracing::warn!(code = %e.code, error = %e.message, "retrying dead builds failed"),
    }
}

/// E06 story 6.3: `registry.build.coverage{target}` (R's current minor)
/// and `registry.build.minor_coverage{target,r_minor}` (with an imported
/// snapshot), `registry.build.untriaged_failures`, `registry.build.failures` and
/// `registry.build.infrastructure_attempts` of each enabled target.
async fn report_build_metrics(state: &AppState) {
    let cfg = state.builds.config();
    if !cfg.builds() {
        return;
    }
    let m = &state.lease.metrics;
    match state.builds.metrics().await {
        Ok(targets) => {
            for t in targets {
                if let Some(share) = t.coverage {
                    m.build_coverage(&t.target, share);
                }
                for (minor, share) in &t.minor_coverage {
                    m.build_minor_coverage(&t.target, minor, *share);
                }
                m.build_untriaged_failures(&t.target, t.failures.untriaged_share());
                for c in registry_build::failure::Class::ALL {
                    for (triaged, label) in [(false, "untriaged"), (true, "triaged")] {
                        let n = t.failures.by_class.get(&(c, triaged)).copied().unwrap_or(0);
                        m.build_failures(
                            &t.target,
                            c.as_str(),
                            label,
                            i64::try_from(n).unwrap_or(i64::MAX),
                        );
                    }
                }
            }
        }
        Err(e) => {
            tracing::warn!(code = %e.code, error = %e.message, "computing the build metrics failed")
        }
    }
    let since = state.clock.now().saturating_sub(86_400_000);
    match registry_store::BuildRepo::build_attempt_outcomes(&state.store, since).await {
        Ok(rows) => {
            for t in &cfg.targets {
                for (outcome, reason) in
                    [("lease_lost", "lease_lost"), ("infrastructure", "runner")]
                {
                    let n = rows
                        .iter()
                        .filter(|(target, o, _)| target == &t.name && o == outcome)
                        .map(|(_, _, n)| *n)
                        .sum();
                    m.build_infrastructure_attempts(&t.name, reason, n);
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "counting build attempts failed"),
    }
}

/// Queues the day's `build.rank` of each active CRAN proxy when the ranked
/// tier is on (E06 story 6.2); keyed by the UTC day, so once a day.
async fn queue_build_ranks(state: &AppState) {
    let cfg = state.builds.config();
    if !cfg.builds() || !cfg.policy.contains(&registry_build::Tier::Ranked) {
        return;
    }
    let repos = match state.repos.repositories_of_type(registry_build::CRAN).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(code = %e.code, error = %e.message, "listing repositories to rank failed");
            return;
        }
    };
    let day = registry_types::time::utc_date(state.clock.now());
    let mut ob = Outbox::new();
    for r in repos
        .iter()
        .filter(|r| registry_build::hosts_builds(r) && r.kind == registry_types::RepoKind::Proxy)
    {
        ob.job(registry_store::kinds::build_rank_job(r.id, &day));
    }
    if ob.jobs.is_empty() {
        return;
    }
    match registry_store::LifecycleRepo::write_outbox(&state.store, ob, state.clock.now()).await {
        Ok(_) => state.jobs.notify_enqueued(),
        Err(e) => tracing::warn!(error = %e, "queueing build rankings failed"),
    }
}

/// Queues the UTC hour's `build.import` of each public CRAN proxy when an
/// enabled import source with a passed terms check and a target exist (E06
/// story 6.4); keyed by the hour, so once an hour.
async fn queue_build_imports(state: &AppState) {
    let now = state.clock.now();
    let hour = format!(
        "{}T{:02}",
        registry_types::time::utc_date(now),
        (now.rem_euclid(86_400_000)) / 3_600_000
    );
    match state.builds.import_jobs(&hour).await {
        Ok(ob) if ob.jobs.is_empty() => {}
        Ok(ob) => match registry_store::LifecycleRepo::write_outbox(&state.store, ob, now).await {
            Ok(_) => state.jobs.notify_enqueued(),
            Err(e) => tracing::warn!(error = %e, "queueing binary imports failed"),
        },
        Err(e) => {
            tracing::warn!(code = %e.code, error = %e.message, "listing binary imports to queue failed")
        }
    }
}

/// How far the backfill of what stored files name has come (E09 story 4).
#[derive(Default)]
pub struct LinkBackfill {
    /// What was unknown when the last pass found nothing to read, and
    /// whether that was logged.
    last: Option<(registry_store::LinkCoverage, bool)>,
    /// When to look again after such a pass.
    next_at: i64,
}

/// How long the backfill rests once nothing is left to read: only a file an
/// older process takes in meanwhile (a rolling upgrade, a rollback), or one
/// whose reading failed, makes work again, and looking reads every file's
/// row.
const LINK_BACKFILL_REST_MS: i64 = 600_000;

/// Queues the reading of stored files whose links are not recorded, a
/// bounded number at once, and says when that has come to an end: once, and
/// again only when it ends otherwise.
async fn queue_link_scans(state: &AppState) {
    use registry_repo::links::LinkSweep;
    let mut b = state.link_backfill.lock().await;
    let now = state.clock.now();
    if now < b.next_at {
        return;
    }
    match state.repos.queue_link_scans().await {
        Ok(LinkSweep::Busy) => {}
        Ok(LinkSweep::Queued(files)) => {
            tracing::debug!(
                files,
                event = "links.backfill",
                "reading what files taken in earlier name"
            );
            state.jobs.notify_enqueued();
        }
        Ok(LinkSweep::Idle(c)) => {
            let (seen, logged) = match b.last {
                Some((last, logged)) if last == c => (true, logged),
                _ => (false, false),
            };
            // The last file may be being read just now: a look later says.
            let sure = c.unread == 0 || seen;
            b.last = Some((c, sure));
            if sure {
                b.next_at = now.saturating_add(LINK_BACKFILL_REST_MS);
            }
            if logged || !sure {
                return;
            }
            let (unread, unreadable, dynamic) = (c.unread, c.unreadable, c.dynamic);
            if unread == 0 {
                tracing::info!(
                    unreadable,
                    dynamic,
                    event = "links.backfill_done",
                    "every stored file was read for what it names"
                );
            } else {
                tracing::warn!(
                    unread,
                    unreadable,
                    dynamic,
                    event = "links.backfill_stuck",
                    "stored files could not be read for what they name; see the dead links.scan jobs"
                );
            }
        }
        Err(e) => {
            tracing::warn!(code = %e.code, error = %e.message, "queueing link scans failed")
        }
    }
}

/// Queues a `proxy.sync` for each proxy whose sync came due (story 5.1;
/// E07 R4).
async fn queue_proxy_syncs(state: &AppState) {
    let due = match state.repos.due_syncs().await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(code = %e.code, error = %e.message, "listing due proxy syncs failed");
            return;
        }
    };
    if due.is_empty() {
        return;
    }
    let mut ob = Outbox::new();
    let mut ids = Vec::with_capacity(due.len());
    for (id, j) in due {
        ids.push(id);
        ob.job(j);
    }
    match registry_store::LifecycleRepo::write_outbox(&state.store, ob, state.clock.now()).await {
        // Only a queued sync waits a cadence; a failed write stays due.
        Ok(_) => {
            state.repos.syncs_queued(&ids);
            state.jobs.notify_enqueued();
        }
        Err(e) => tracing::warn!(error = %e, "queueing proxy syncs failed"),
    }
}

/// Quarantines what still waits on a scan that went dead when the
/// quarantine after `job.dead` did not happen (a crash in between; story
/// 1.2 note, INV-6).
async fn sweep_dead_scans(state: &AppState) {
    match state.store.dead_scans_waiting(100).await {
        Ok(digests) => {
            for d in digests {
                match state.lifecycle().scan_dead_digest(d).await {
                    Ok(q) if !q.is_empty() => tracing::warn!(
                        digest = %d,
                        quarantined = q.len(),
                        "a required scan had gone dead; quarantined what still waited on it"
                    ),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(digest = %d, error = %e, "dead-scan sweep failed"),
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "listing dead scans failed"),
    }
}

/// The token kinds whose expiry is mandatory, swept once expired past
/// `auth.tokens.expired_retention` (story 9.2; code review 9.1 F152).
pub const SWEPT_TOKEN_KINDS: &[&str] = &[
    registry_auth::authn::kinds::JULIA_ACCESS,
    registry_auth::authn::kinds::TRUSTED_PUBLISHING,
    registry_auth::authn::kinds::HUB_JOB,
];

/// Deletes the rows of short-lived tokens expired longer than the
/// retention; their events stay (audit keeps the token id).
async fn sweep_expired_tokens(state: &AppState) {
    let keep =
        i64::try_from(state.config.auth.tokens.expired_retention.0.as_millis()).unwrap_or(i64::MAX);
    let before = state.clock.now().saturating_sub(keep);
    match state
        .store
        .sweep_expired_tokens(SWEPT_TOKEN_KINDS, before)
        .await
    {
        Ok(0) => {}
        Ok(n) => tracing::info!(tokens = n, "swept expired token rows"),
        Err(e) => tracing::warn!(error = %e, "sweeping expired tokens failed"),
    }
}

/// Deletes exchanged `jti`s an hour past their subject token's expiry
/// (AD-54).
async fn sweep_federation_jti(state: &AppState) {
    if let Err(e) = state.federation.sweep(state.clock.now()).await {
        tracing::warn!(error = %e, "sweeping exchanged jti records failed");
    }
}

/// Releases the min_age holds that are due (OQ-39) even when their timer
/// job went dead or fired early (story 3.2 review F11).
async fn release_due_holds(state: &AppState) {
    match state.lifecycle().release_due_holds(100).await {
        Ok(n) if n > 0 => tracing::info!(moved = n, "released due min_age holds"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "the min_age release sweep failed"),
    }
}

/// Ends the exemptions whose expiry passed even when their timer job went
/// dead or fired early (AD-67).
async fn expire_exemptions(state: &AppState) {
    match state.lifecycle().expire_exemptions(None, 100).await {
        Ok(n) if n > 0 => tracing::info!(ended = n, "ended expired exemptions"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "the exemption expiry sweep failed"),
    }
}

/// Re-arms the dead fan-out of a running rescan run (story 3.3 review F5).
async fn rearm_rescan_runs(state: &AppState) {
    if let Err(e) = state.lifecycle().rearm_rescan_runs().await {
        tracing::warn!(error = %e, "the rescan run sweep failed");
    }
}

/// `registry.quarantine.false_rate` over the last 30 days (AD-68).
async fn report_false_quarantine_rate(state: &AppState) {
    match state.lifecycle().quarantine_stats(30 * 86_400_000).await {
        Ok(st) => state.lease.metrics.false_quarantine_rate(st.rate()),
        Err(e) => tracing::warn!(error = %e, "computing the false-quarantine rate failed"),
    }
}

/// Deletes expired pending sign-ins and long-ended sessions (story 2.2
/// review F10: moved here from `/oauth/login`, which ran it per request).
async fn sweep_sign_ins(state: &AppState) {
    if let Err(e) = registry_auth::signin::sweep(&state.store, state.clock.now()).await {
        tracing::warn!(error = %e, "sweeping old sign-ins failed");
    }
}

/// Deletes staging objects older than `blobs.staging_ttl`: writes a crash
/// interrupted (config-schema.json `blobs.staging_ttl`). On S3, completed
/// staging objects only; incomplete multipart uploads are the bucket
/// lifecycle rule's (packaging/README.md, "S3 bucket").
async fn sweep_staging(state: &AppState) {
    let ttl = state.config.blobs.staging_ttl.0;
    let Some(cutoff) = std::time::SystemTime::now().checked_sub(ttl) else {
        return;
    };
    match state.blobs.sweep_staging(cutoff).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(removed = n, "abandoned staging objects removed"),
        Err(e) => tracing::warn!(code = %e.code, error = %e.message, "sweeping staging failed"),
    }
}

/// Closes the UTC days that ended since the last close (AD-17, AD-39):
/// on the first tick after midnight, or after a stop across several, each
/// day once, under this process's fencing number (AD-40).
async fn close_days(state: &AppState) -> bool {
    let fencing = state.scheduler_fencing.load(Ordering::SeqCst);
    match registry_lifecycle::snapshot::close_due_days(
        &state.store,
        state.clock.now(),
        LEASE,
        fencing,
    )
    .await
    {
        Ok(days) => {
            let mut ob = registry_store::Outbox::new();
            for d in &days {
                tracing::info!(date = %d.date, last_seq = d.last_seq, "snapshot day closed");
                // The day's views are rendered once, now, by jobs: a dated
                // read never renders (story 4.2 review decision 4). One
                // lost here is queued by its first read.
                ob.job(registry_store::kinds::snapshot_render_job(&d.date));
            }
            if !days.is_empty() {
                match registry_store::LifecycleRepo::write_outbox(
                    &state.store,
                    ob,
                    state.clock.now(),
                )
                .await
                {
                    Ok(_) => state.jobs.notify_enqueued(),
                    Err(e) => {
                        tracing::warn!(error = %e, "queueing the closed days' view renders failed")
                    }
                }
            }
            false
        }
        Err(e) if fenced(&e) => true,
        Err(e) => {
            tracing::warn!(code = %e.code, error = %e.message, "closing snapshot days failed");
            false
        }
    }
}

/// Live virtual view docs unused for `idle` are evicted, a bounded batch
/// per tick (story 1.3 review F5): only rows rendered on demand before
/// live virtual documents were pre-rendered into `index_docs` (story 4.2
/// review decision 4) are left to go; dated docs stay, and blobs are left
/// to blob garbage collection.
async fn evict_view_cache(state: &AppState, idle: Duration) {
    match state.repos.evict_view_docs(idle, 500).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(evicted = n, "unused view cache docs evicted"),
        Err(e) => {
            tracing::warn!(code = %e.code, error = %e.message, "evicting view cache docs failed")
        }
    }
}

fn start_workers(
    state: &Arc<AppState>,
    n: u32,
) -> (watch::Sender<bool>, Vec<tokio::task::JoinHandle<()>>) {
    let (tx, rx) = watch::channel(false);
    let render: Arc<dyn InternalHandler> = Arc::new(RenderHandler(state.clone()));
    let fetch: Arc<dyn InternalHandler> = Arc::new(FetchHandler(state.repos.clone()));
    let seed: Arc<dyn InternalHandler> = Arc::new(SeedPlanHandler(state.repos.clone()));
    let seed_package: Arc<dyn InternalHandler> = Arc::new(SeedPackageHandler(state.repos.clone()));
    let reevaluate: Arc<dyn InternalHandler> = Arc::new(ReevaluateHandler(state.clone()));
    let sync: Arc<dyn InternalHandler> = Arc::new(SyncHandler(state.repos.clone()));
    let fanout: Arc<dyn InternalHandler> = Arc::new(FanoutHandler(state.clone()));
    let build_plan: Arc<dyn InternalHandler> = Arc::new(BuildPlanHandler(state.builds.clone()));
    let build_demand: Arc<dyn InternalHandler> = Arc::new(BuildDemandHandler(state.builds.clone()));
    let build_rank: Arc<dyn InternalHandler> = Arc::new(BuildRankHandler(state.builds.clone()));
    let build_scope: Arc<dyn InternalHandler> = Arc::new(BuildScopeHandler(state.builds.clone()));
    let link_scan: Arc<dyn InternalHandler> = Arc::new(LinkScanHandler(state.repos.clone()));
    let build_import: Arc<dyn InternalHandler> =
        Arc::new(BuildImportHandler(state.builds.clone(), rx.clone()));
    let mut handles = Vec::new();
    for (k, name, handler) in [
        (kind::INDEX_RENDER, "render", render),
        (kind::PROXY_FETCH, "fetch", fetch),
        (kind::PROXY_SEED, "seed", seed),
        (kind::PROXY_SEED_PACKAGE, "seed-package", seed_package),
        (kind::POLICY_REEVALUATE, "reevaluate", reevaluate),
        (kind::PROXY_SYNC, "sync", sync),
        (kind::RESCAN_FANOUT, "fanout", fanout),
        (kind::BUILD_PLAN, "build-plan", build_plan),
        (kind::BUILD_DEMAND, "build-demand", build_demand),
        (kind::BUILD_RANK, "build-rank", build_rank),
        (kind::BUILD_IMPORT, "build-import", build_import),
        (kind::LINKS_SCAN, "link-scan", link_scan),
        (kind::BUILD_SCOPE, "build-scope", build_scope),
    ] {
        // E09 story 4: a backfill reads whole archives and nobody waits
        // for it: one at a time.
        let n = if k == kind::LINKS_SCAN { 1 } else { n };
        for i in 0..n.max(1) {
            let jobs = state.jobs.clone();
            let handler = handler.clone();
            let rx = rx.clone();
            let holder = format!("{}/{name}-{i}", state.instance);
            // E06 story 6.2 review F206: with two fetch workers or more,
            // the first is kept for fetches above the pre-scan band (a
            // client's first fetch), so seeds and build-driven prefetches
            // never take every fetch worker.
            let up_to = (k == kind::PROXY_FETCH && n >= 2 && i == 0)
                .then_some(registry_types::event::priority::PRESCAN - 1);
            handles.push(tokio::spawn(async move {
                jobs.run_internal_up_to(k, &holder, handler, rx, up_to)
                    .await;
            }));
        }
    }
    (tx, handles)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Story 6.3 review F426: a build sweep pass runs on its own task (the
    /// caller goes on at once), a pass due while the previous one runs is
    /// skipped, and a pass longer than the interval reports itself slow.
    #[tokio::test]
    async fn a_build_sweep_runs_apart_one_pass_at_a_time() {
        let mut slot = None;
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        assert!(start_sweep(&mut slot, Duration::from_secs(60), async {
            let _ = rx.await;
        }));
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let r = ran.clone();
        assert!(
            !start_sweep(&mut slot, Duration::from_secs(60), async move {
                r.store(true, Ordering::SeqCst);
            }),
            "skipped while the previous pass runs"
        );
        tx.send(()).unwrap();
        let slow = tokio::time::timeout(Duration::from_secs(5), slot.take().unwrap())
            .await
            .expect("the pass ends")
            .unwrap();
        assert!(!slow);
        assert!(!ran.load(Ordering::SeqCst), "the skipped pass never ran");
        assert!(start_sweep(&mut slot, Duration::from_millis(10), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }));
        let slow = tokio::time::timeout(Duration::from_secs(5), slot.take().unwrap())
            .await
            .expect("the pass ends")
            .unwrap();
        assert!(slow, "longer than its interval");
    }
}

//! The scheduler role (spine AD-1, AD-20): every eligible process competes
//! for the `scheduler` lease; the holder runs the reaper tick and the
//! in-process internal workers. A single process trivially wins.
//!
//! Three things run apart, so that none waits for another: the election
//! ([`elect`]) asks for the lease and nothing else; the loop ([`run`]) only
//! decides and never waits for the store; and each lane of a tick's work
//! ([`Lane`]) is a task of its own, one pass at a time.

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
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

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
            #[cfg(feature = "test-fixtures")]
            s.test_scheduler.render.wait().await;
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

/// Test fixture: how long parts of the scheduler wait before they go on, in
/// ms (a slow store, or one that does not answer).
#[cfg(feature = "test-fixtures")]
#[derive(Default)]
pub struct TestDelays {
    /// Each request for the lease, after its time was taken.
    pub renew: TestDelay,
    /// Each reaping pass.
    pub reap: TestDelay,
    /// Each snapshot day closed.
    pub close_day: TestDelay,
    /// Each render job.
    pub render: TestDelay,
}

#[cfg(feature = "test-fixtures")]
#[derive(Default)]
pub struct TestDelay(std::sync::atomic::AtomicU64);

#[cfg(feature = "test-fixtures")]
impl TestDelay {
    /// Lowering it lets go what waits already.
    pub fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::SeqCst);
    }

    async fn wait(&self) {
        let from = Instant::now();
        while from.elapsed() < Duration::from_millis(self.0.load(Ordering::SeqCst)) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// The store's answer to one request for the lease.
#[derive(Clone, Copy, Debug)]
struct Answer {
    /// The fencing number, when this process holds the lease.
    fencing: Option<i64>,
    /// When the lease runs out here: its TTL from *before* the request, so
    /// never later than in the store.
    until: Instant,
}

/// Asks for the scheduler lease every `renew_every`, for as long as this
/// process competes. One request at a time; after one that took longer
/// than the interval the next follows at once, and no more are made up for.
/// Nothing else runs here, so only the store can make a renewal late.
async fn elect(
    state: Arc<AppState>,
    mut stop: watch::Receiver<bool>,
    compete: watch::Receiver<bool>,
    answers: watch::Sender<Option<Answer>>,
) {
    let ttl = state.config.scheduler.lease_ttl.0;
    let every = state.config.scheduler.renew_every.0;
    let mut next = Instant::now();
    loop {
        tokio::select! {
            biased;
            _ = stop.wait_for(|s| *s) => return,
            () = tokio::time::sleep_until(next) => {}
        }
        let asked = Instant::now();
        next = asked + every;
        if !*compete.borrow() {
            continue;
        }
        let now = state.clock.now();
        #[cfg(feature = "test-fixtures")]
        state.test_scheduler.renew.wait().await;
        match state
            .store
            .acquire_lease(LEASE, &state.instance, ms(ttl), now)
            .await
        {
            Ok(lease) => {
                answers.send_replace(Some(Answer {
                    fencing: lease.map(|l| l.fencing),
                    until: asked + ttl,
                }));
            }
            // A lease held stays held until it runs out; the next request
            // may renew it in time.
            Err(e) => tracing::warn!(error = %e, "asking for the scheduler lease failed"),
        }
        let took = asked.elapsed();
        if took > every {
            tracing::warn!(
                duration_ms = took.as_millis(),
                renew_every_ms = every.as_millis(),
                lease_ttl_ms = ttl.as_millis(),
                event = "scheduler.renew_slow",
                "asking for the scheduler lease took longer than scheduler.renew_every: the store is slow"
            );
        }
    }
}

/// The time this process holds the lease under one fencing number.
struct Term {
    fencing: i64,
    until: Instant,
    /// Ticks begun in this term.
    ticks: u64,
    /// Dropped with the term, which ends the lanes' passes at their next
    /// step.
    over: watch::Sender<()>,
}

/// The internal workers of this process, in the order they were started.
#[derive(Default)]
struct Workers {
    /// Set while they lease work; dropping it stops them.
    stop: Option<watch::Sender<bool>>,
    /// The workers, those still ending the job they had when they were
    /// stopped included.
    handles: Vec<JoinHandle<()>>,
}

/// What the scheduler's loop holds.
struct Scheduler {
    state: Arc<AppState>,
    term: Option<Term>,
    workers: Workers,
    lanes: Vec<Running>,
    /// Story 6.3 review F426: the build sweeps' pass in flight.
    build_sweep: Option<JoinHandle<bool>>,
    /// Turned off while a pass is stuck: the lease then runs out and
    /// another process can take over.
    compete: watch::Sender<bool>,
    /// The fencing numbers lanes found refused.
    fenced: mpsc::UnboundedSender<i64>,
}

/// Runs the election and, while this process holds the lease, the
/// scheduler's work. Returns when `stop` turns true.
///
/// The loop never waits for the store, a worker or a pass: it stays able to
/// see that the lease was lost, and a tick is never late for them.
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let cfg = state.config.scheduler.clone();
    let (answers_tx, mut answers) = watch::channel(None);
    let (compete, competes) = watch::channel(true);
    let (fenced, mut refused) = mpsc::unbounded_channel();
    let (leave, left) = watch::channel(false);
    let election = tokio::spawn(elect(state.clone(), left, competes, answers_tx));
    let mut s = Scheduler {
        lanes: LANES.iter().map(|_| Running::default()).collect(),
        state,
        term: None,
        workers: Workers::default(),
        build_sweep: None,
        compete,
        fenced,
    };
    let mut tick = tokio::time::interval(cfg.tick.0);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let until = s.term.as_ref().map_or_else(Instant::now, |t| t.until);
        // Biased towards what ends the work. No branch waits, and each but
        // the tick is rare, so the tick always gets its turn.
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            Some(fencing) = refused.recv() => {
                // AD-40: a newer holder exists; stop until this process
                // acquires the lease again.
                if s.term.as_ref().is_some_and(|t| t.fencing == fencing) {
                    s.stand_down("fenced out by a newer scheduler");
                }
            }
            () = tokio::time::sleep_until(until), if s.term.is_some() => {
                s.stand_down("scheduler lease ran out before it was renewed");
            }
            changed = answers.changed() => {
                if changed.is_err() {
                    tracing::error!("the scheduler election ended");
                    break;
                }
                let answer = *answers.borrow_and_update();
                if let Some(a) = answer && s.answered(a) {
                    // A term begins with a tick (reap, housekeeping).
                    tick.reset_immediately();
                }
            }
            _ = tick.tick() => s.tick(),
        }
    }
    s.shut_down(leave, election).await;
}

impl Scheduler {
    /// Takes the store's answer. Returns whether a term began: this process
    /// got the lease, or got it anew after it had run out.
    fn answered(&mut self, a: Answer) -> bool {
        let Some(fencing) = a.fencing else {
            self.stand_down("scheduler lease lost");
            return false;
        };
        if a.until <= Instant::now() {
            self.stand_down("the scheduler lease was granted after it had run out");
            return false;
        }
        if !*self.compete.borrow() {
            return false;
        }
        if let Some(t) = &mut self.term
            && t.fencing == fencing
        {
            t.until = a.until;
            return false;
        }
        let state = &self.state;
        state.scheduler_fencing.store(fencing, Ordering::SeqCst);
        if self.workers.stop.is_none() {
            tracing::info!(instance = %state.instance, fencing, "scheduler active");
            let leaving = std::mem::take(&mut self.workers.handles);
            let (tx, handles) = start_workers(state, state.config.scheduler.workers, leaving);
            self.workers = Workers {
                stop: Some(tx),
                handles,
            };
        }
        // Replacing a term ends it: its passes write under the old number.
        self.term = Some(Term {
            fencing,
            until: a.until,
            ticks: 0,
            over: watch::channel(()).0,
        });
        state.scheduler_active.store(true, Ordering::SeqCst);
        true
    }

    /// Stops the scheduler's work on this process (lease lost or fenced
    /// out), and waits for none of it: the workers end the job they have
    /// (each job has a lease of its own), a lane's pass ends at its next
    /// step, and its scheduler-only writes are refused by their fence.
    fn stand_down(&mut self, why: &str) {
        if let Some(tx) = self.workers.stop.take() {
            let instance = &self.state.instance;
            if why == SHUTTING_DOWN {
                tracing::info!(%instance, why, "scheduler stopping its work");
            } else {
                tracing::warn!(%instance, why, "scheduler stopping its work");
            }
            let _ = tx.send(true);
        }
        self.term = None;
        self.state.scheduler_active.store(false, Ordering::SeqCst);
    }

    /// One tick: starts a pass of every lane that is due and not running.
    fn tick(&mut self) {
        self.yield_when_stuck();
        let Some(term) = &mut self.term else { return };
        term.ticks += 1;
        let sweeps = term.ticks % HOUSEKEEPING_EVERY == 1;
        let done = Arc::new(TickDone(self.state.clone()));
        for ((lane, sweep_only), running) in LANES.iter().zip(&mut self.lanes) {
            if *sweep_only && !sweeps {
                continue;
            }
            if let Some(pass) = running.pass.as_ref().filter(|p| !p.handle.is_finished()) {
                tracing::warn!(
                    lane = lane.name(),
                    running_ms = pass.started.elapsed().as_millis(),
                    event = "scheduler.tick_behind",
                    "the scheduler's previous pass of this work still runs; it is skipped this tick"
                );
                continue;
            }
            let progress = Arc::new(std::sync::Mutex::new(Instant::now()));
            let pass = Pass {
                fencing: term.fencing,
                term: Some(term.over.subscribe()),
                progress: Some(progress.clone()),
            };
            let (state, lane) = (self.state.clone(), *lane);
            let (fenced, done) = (self.fenced.clone(), done.clone());
            running.pass = Some(RunningPass {
                started: Instant::now(),
                progress,
                handle: tokio::spawn(async move {
                    if let Err(Stop::FencedOut) = lane.run(&state, &pass).await {
                        let _ = fenced.send(pass.fencing);
                    }
                    drop(done);
                }),
            });
        }
        if sweeps {
            let interval = self
                .state
                .config
                .scheduler
                .tick
                .0
                .saturating_mul(u32::try_from(HOUSEKEEPING_EVERY).unwrap_or(u32::MAX));
            let s = self.state.clone();
            start_sweep(&mut self.build_sweep, interval, async move {
                build_sweeps(&s).await;
            });
        }
    }

    /// The election renews the lease whatever the lanes do, so a pass that
    /// never ends would hold it for ever with the work undone. A pass of
    /// the work only the holder may do that got nowhere for
    /// [`stuck_after`] makes this process stop competing until the pass has
    /// ended; it is not cut short, so with one process (or a store slow for
    /// all) it still gets done.
    fn yield_when_stuck(&mut self) {
        let after = stuck_after(&self.state.config.scheduler);
        let stuck = LANES.iter().zip(&self.lanes).find(|((lane, _), r)| {
            matches!(lane, Lane::Reap | Lane::Days)
                && r.pass.as_ref().is_some_and(|p| p.stuck(after))
        });
        let compete = stuck.is_none();
        if *self.compete.borrow() == compete {
            return;
        }
        self.compete.send_replace(compete);
        if let Some(((lane, _), _)) = stuck {
            tracing::error!(
                lane = lane.name(),
                stuck_after_ms = after.as_millis(),
                event = "scheduler.stuck",
                "the scheduler's work got nowhere; giving the lease up until it ends"
            );
            self.stand_down("its work is stuck");
        } else {
            tracing::info!("the scheduler's stuck work ended; competing for the lease again");
        }
    }

    /// Ends everything, the workers' jobs in progress first, and gives the
    /// lease back.
    async fn shut_down(mut self, leave: watch::Sender<bool>, mut election: JoinHandle<()>) {
        // The election first: a renewal after the release would hold the
        // lease for a process that is gone.
        leave.send_replace(true);
        let ttl = self.state.config.scheduler.lease_ttl.0;
        if tokio::time::timeout(ttl, &mut election).await.is_err() {
            election.abort();
        }
        self.stand_down(SHUTTING_DOWN);
        for h in self.workers.handles {
            let _ = h.await;
        }
        // The passes end at their next step. One that does not is cut
        // short, which loses nothing: each write is its own commit, and the
        // next scheduler derives the rest again.
        let by = Instant::now() + ttl;
        for pass in self.lanes.into_iter().filter_map(|r| r.pass) {
            let mut handle = pass.handle;
            if tokio::time::timeout_at(by, &mut handle).await.is_err() {
                handle.abort();
            }
        }
        if let Some(h) = self.build_sweep {
            h.abort();
        }
        let _ = self
            .state
            .store
            .release_lease(LEASE, &self.state.instance, self.state.clock.now())
            .await;
    }
}

/// How long the holder's own work may get nowhere before this process gives
/// the lease up: 60 s with the defaults. Longer than the store's own
/// timeouts, so a store that is only slow does not get there.
fn stuck_after(cfg: &crate::config::SchedulerCfg) -> Duration {
    (cfg.tick.0.saturating_mul(6)).max(cfg.lease_ttl.0.saturating_mul(2))
}

/// Counts a tick once every pass it started has ended.
struct TickDone(Arc<AppState>);

impl Drop for TickDone {
    fn drop(&mut self) {
        self.0.scheduler_ticks.fetch_add(1, Ordering::SeqCst);
    }
}

/// One lane's pass in flight, or the last one.
#[derive(Default)]
struct Running {
    pass: Option<RunningPass>,
}

struct RunningPass {
    handle: JoinHandle<()>,
    started: Instant,
    /// When the pass last got a step further.
    progress: Arc<std::sync::Mutex<Instant>>,
}

impl RunningPass {
    fn stuck(&self, after: Duration) -> bool {
        let last = *self.progress.lock().unwrap_or_else(|p| p.into_inner());
        !self.handle.is_finished() && last.elapsed() > after
    }
}

/// Why a pass ends early.
enum Stop {
    /// A scheduler-only write, or the fence check, was refused.
    FencedOut,
    /// The term is over, or the store did not answer the fence check: the
    /// rest waits for the next pass.
    Skipped,
}

/// What a lane's pass runs under: the fencing number of the term it began
/// in, whatever number this process has got since.
struct Pass {
    fencing: i64,
    /// Its sender is dropped with the term.
    term: Option<watch::Receiver<()>>,
    progress: Option<Arc<std::sync::Mutex<Instant>>>,
}

impl Pass {
    fn fence(&self) -> registry_store::Fence<'static> {
        registry_store::Fence {
            lease: LEASE,
            fencing: self.fencing,
        }
    }

    /// The pass got a step further.
    fn moved(&self) {
        if let Some(p) = &self.progress {
            *p.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
        }
    }

    /// Before each step: whether the term still lasts here.
    fn goes_on(&self) -> std::result::Result<(), Stop> {
        self.moved();
        match &self.term {
            Some(t) if t.has_changed().is_err() => Err(Stop::Skipped),
            _ => Ok(()),
        }
    }

    /// Before each step whose writes carry no fence: the store says the
    /// lease is still held (AD-40 as amended 2026-12-02).
    async fn held(&self, state: &AppState) -> std::result::Result<(), Stop> {
        self.goes_on()?;
        match state
            .store
            .fence_holds(self.fence(), state.clock.now())
            .await
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(Stop::FencedOut),
            Err(e) => {
                tracing::warn!(error = %e, "checking the scheduler fence failed; housekeeping skipped");
                Err(Stop::Skipped)
            }
        }
    }
}

/// The work of a tick in parts that do not wait for each other. A lane's
/// steps run one after another, each under a fence of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    /// Expired job leases.
    Reap,
    /// Snapshot days to close, as many as there are.
    Days,
    /// Queue depths, and the view cache.
    Upkeep,
    /// Dead scans, due holds, exemptions, rescan runs, the false-quarantine
    /// rate.
    Decisions,
    /// Proxy syncs, build rankings and binary imports due.
    Queues,
    /// Expired sign-ins, `jti`s and tokens.
    Expired,
    /// The blob store's staging objects: slow on a large bucket.
    Staging,
}

/// Every lane, and whether it runs only on a sweep
/// ([`HOUSEKEEPING_EVERY`]).
const LANES: [(Lane, bool); 7] = [
    (Lane::Reap, false),
    (Lane::Days, false),
    (Lane::Upkeep, false),
    (Lane::Decisions, true),
    (Lane::Queues, true),
    (Lane::Expired, true),
    (Lane::Staging, true),
];

impl Lane {
    fn name(self) -> &'static str {
        match self {
            Lane::Reap => "reap",
            Lane::Days => "days",
            Lane::Upkeep => "upkeep",
            Lane::Decisions => "decisions",
            Lane::Queues => "queues",
            Lane::Expired => "expired",
            Lane::Staging => "staging",
        }
    }

    async fn run(self, state: &AppState, pass: &Pass) -> std::result::Result<(), Stop> {
        match self {
            Lane::Reap => return reap(state, pass).await,
            Lane::Days => return close_days(state, pass).await,
            Lane::Upkeep => {
                pass.goes_on()?;
                state.jobs.record_queue_depths().await;
                pass.held(state).await?;
                evict_view_cache(state, state.config.scheduler.view_cache_idle.0).await;
            }
            Lane::Decisions => {
                pass.held(state).await?;
                sweep_dead_scans(state).await;
                pass.held(state).await?;
                release_due_holds(state).await;
                pass.held(state).await?;
                expire_exemptions(state).await;
                pass.held(state).await?;
                rearm_rescan_runs(state).await;
                pass.goes_on()?;
                report_false_quarantine_rate(state).await;
            }
            Lane::Queues => {
                pass.held(state).await?;
                queue_proxy_syncs(state).await;
                pass.held(state).await?;
                queue_build_ranks(state).await;
                pass.held(state).await?;
                queue_build_imports(state).await;
            }
            Lane::Expired => {
                pass.held(state).await?;
                sweep_sign_ins(state).await;
                pass.held(state).await?;
                sweep_federation_jti(state).await;
                pass.held(state).await?;
                sweep_expired_tokens(state).await;
            }
            Lane::Staging => {
                pass.held(state).await?;
                sweep_staging(state).await;
            }
        }
        Ok(())
    }
}

/// A scheduler-only write, or the fence check before housekeeping, found
/// the lease held by a newer holder (or expired).
#[derive(Debug, PartialEq, Eq)]
pub struct FencedOut;

fn fenced(e: &registry_types::Error) -> bool {
    e.code == registry_types::RegistryCode::StoreFencedOut
}

/// Reaps expired job leases, under the fence.
async fn reap(state: &AppState, pass: &Pass) -> std::result::Result<(), Stop> {
    pass.goes_on()?;
    #[cfg(feature = "test-fixtures")]
    state.test_scheduler.reap.wait().await;
    match state.jobs.reap_fenced(Some(pass.fence())).await {
        Ok(reaped) => {
            // Reaped by this process, so what follows is its to do, the
            // term over or not.
            for j in &reaped {
                pass.moved();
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
        Err(e) if fenced(&e) => return Err(Stop::FencedOut),
        Err(e) => tracing::warn!(error = %e, "reaping expired leases failed"),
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

/// The build sweeps (story 6.3): dead builds retried and the build
/// metrics computed. A pass that outlives this process's lease retries
/// nothing twice: each retry is conditional on the dead instance it read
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
    retry_dead_builds(state).await;
    report_build_metrics(state).await;
    state.build_sweeps.fetch_add(1, Ordering::SeqCst);
}

/// The tick's housekeeping, for the tests: view-cache eviction and, when
/// `sweeps`, every sweep, here one after another and the build sweeps with
/// them, so that a test asserts straight after. The scheduler runs the same
/// lanes side by side. Each step is idempotent (a CAS on the decision
/// revision, TTL and idle cutoffs, a job's key), so its writes carry no
/// fence (AD-40 as amended 2026-12-02); instead the fence is checked before
/// each, and a scheduler that no longer holds it does none of the rest and
/// stands down (story 1.4 review F5).
pub async fn housekeeping(state: &AppState, sweeps: bool) -> std::result::Result<(), FencedOut> {
    let pass = Pass {
        fencing: state.scheduler_fencing.load(Ordering::SeqCst),
        term: None,
        progress: None,
    };
    for (lane, sweep_only) in LANES {
        if matches!(lane, Lane::Reap | Lane::Days) || (sweep_only && !sweeps) {
            continue;
        }
        if let Err(Stop::FencedOut) = lane.run(state, &pass).await {
            return Err(FencedOut);
        }
    }
    if sweeps {
        build_sweeps(state).await;
    }
    Ok(())
}

/// E06 story 6.3 crit 3: builds dead for infrastructure whose backoff is
/// over are queued again, and what they blocked is planned again.
async fn retry_dead_builds(state: &AppState) {
    if state.builds.config().targets.is_empty() {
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
    if cfg.targets.is_empty() {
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
    if cfg.targets.is_empty() || !cfg.policy.contains(&registry_build::Tier::Ranked) {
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
/// day once. A day is one transaction under this term's fencing number
/// (AD-40), checked there against the time of that day's turn: however many
/// days are due, the first one after the lease is lost is refused, and the
/// next scheduler goes on with it.
async fn close_days(state: &AppState, pass: &Pass) -> std::result::Result<(), Stop> {
    loop {
        pass.goes_on()?;
        #[cfg(feature = "test-fixtures")]
        state.test_scheduler.close_day.wait().await;
        match registry_lifecycle::snapshot::close_next_day(
            &state.store,
            state.clock.now(),
            LEASE,
            pass.fencing,
        )
        .await
        {
            Ok(Some(d)) => {
                tracing::info!(date = %d.date, last_seq = d.last_seq, "snapshot day closed");
                // The day's views are rendered once, now, by the job queued
                // with the close: a dated read never renders (story 4.2
                // review decision 4).
                state.jobs.notify_enqueued();
            }
            Ok(None) => return Ok(()),
            Err(e) if fenced(&e) => return Err(Stop::FencedOut),
            Err(e) => {
                tracing::warn!(code = %e.code, error = %e.message, "closing snapshot days failed");
                return Ok(());
            }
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

/// Starts the internal workers. Each waits for its own predecessor in
/// `leaving` (the workers of an earlier term, in the same order), which may
/// still be ending a job: there are never more than `n` of a kind at work,
/// and one long job holds up its own worker only.
fn start_workers(
    state: &Arc<AppState>,
    n: u32,
    leaving: Vec<JoinHandle<()>>,
) -> (watch::Sender<bool>, Vec<JoinHandle<()>>) {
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
    let build_import: Arc<dyn InternalHandler> =
        Arc::new(BuildImportHandler(state.builds.clone(), rx.clone()));
    let mut handles = Vec::new();
    let mut leaving = leaving.into_iter();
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
    ] {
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
            let predecessor = leaving.next();
            handles.push(tokio::spawn(async move {
                if let Some(p) = predecessor {
                    let _ = p.await;
                }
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

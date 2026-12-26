//! Server-side R binary builds (E06 stories 6.1, 6.2; spine AD-18, ADR-002;
//! build-job.yaml). This crate plans, schedules and records; it never
//! builds: `openseat-registry-runner` leases the `build` jobs it enqueues
//! and runs them in rootless containers (INV-2).
//!
//! - A source published (or unyanked, or quarantined) in a hosted or proxy `cran`
//!   repository gets a `build.plan` job in that transaction
//!   ([`plan_on_publish`], through the lifecycle's `publish_jobs` hook); a
//!   binary demand record gets a `build.demand` ([`demand_job_for`]); the
//!   scheduler queues a daily `build.rank` per proxy.
//! - [`Builds::plan`] plans the source's wants (tier 1 hosted: the R-minor
//!   window of [`releases`] on every target; tiers 2 and 3: the
//!   repository's on-demand and ranked requests) over its dependency graph
//!   ([`deps`]): every key ([`key`]) of the closure is reused, skipped (the
//!   negative cache) or enqueued at its tier's band, parked until the keys
//!   it reaches are built and blocked (`blocked_by`) by one that failed;
//!   watches plan it again when a missing, blocking or LinkingTo
//!   dependency is published. Those plans, the ranking's and F69's are
//!   re-plans (`build.plan:<id>:replan`): only a publication, an unyank or a
//!   quarantine fires watches and re-renders the listings it holds.
//! - [`Builds::accept`] checks a runner's result against its job and its
//!   uploaded outputs, records the key (first result wins; waiting builds
//!   are released or blocked there) and publishes the key's binary into
//!   every repository holding the published source and its dependencies,
//!   as a derived artifact ([`Builds::publish_key`]).
//! - One predicate ([`scope`]) says whether a build is wanted by the
//!   configuration now. Queued builds that left it are cancelled
//!   ([`Builds::enter_scope`]), and when it grows, or a repository is set
//!   active again ([`on_repository_update`]), the published sources are
//!   planned again as a backlog ([`Builds::scope_pass`]).
//! - The opt-in full sweep ([`sweep`]) walks what a proxy's upstream lists
//!   once a day, after everything else.

pub mod coverage;
pub mod deps;
pub mod failure;
pub mod home;
pub mod import;
pub mod key;
mod rebuild;
pub mod rebuilds;
pub mod releases;
mod requirements;
pub mod scope;
pub mod sweep;
pub mod target;

use registry_eco_r::{compare_r_versions, source_filename};
use registry_repo::Repos;
use registry_store::kinds::{
    MAX_LATER, build_built_job, build_job, build_later_job, build_plan_job, build_replan_job,
    build_requested_job,
};
use registry_store::{
    Blob, BuildDep, BuildKey, BuildRequest, BuildScope, BuildState, BuildWrite, Decision, Dedupe,
    Job, NewJob, Outbox, Repository, Store,
};
use registry_types::event::{kind, priority};
use registry_types::id::{DecisionId, RepoId};
use registry_types::time::SharedClock;
use registry_types::{
    DecisionState, Digest, Error, JobState, RegistryCode, RepoKind, RepoState, Result,
};
use registry_worker_kit::build::{
    BuildInput, BuildPayload, BuildResult, BuildStatus, Output, capability,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

pub use home::{BIOCONDUCTOR, Family, Home};
pub use releases::Releases;
pub use target::{Image, Target};

/// The repository type whose sources are built.
pub const CRAN: &str = "cran";

/// The most packages a dependency closure takes (a larger one is cut and
/// the rest listed unresolved).
const MAX_CLOSURE: usize = 500;

/// The most missing dependencies a plan fetches into a proxy at once (a
/// closure cut at [`MAX_CLOSURE`] can name many more). The daily ranking's
/// own bound is `[build] ranked_prefetch` (story 6.3 review F421).
const MAX_PREFETCH: usize = 100;

/// The default of `[build] ranked_prefetch`: the most ranked packages one
/// `build.rank` fetches into a proxy that does not hold them yet.
pub const RANKED_PREFETCH: u32 = 100;

/// A build request's version meaning the newest published (a ranked
/// package the proxy did not hold yet).
pub const ANY_VERSION: &str = "*";

/// The download window of the ranking, and how much of it must exist
/// before the ranking uses downloads (story 6.2 Notes: 30 days).
const RANKING_WINDOW_MS: i64 = 30 * 86_400_000;

/// A tier of the build policy (E06 R5, ADR-002), in order: its builds run
/// at its priority band.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Hosted packages, always (story 6.1).
    Hosted,
    /// A client fell back to a source (E05's demand record).
    OnDemand,
    /// The top N by downloads, with their closure.
    Ranked,
    /// Every package a proxy's upstream lists (story 6.5; opt-in).
    Sweep,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Hosted => "hosted",
            Tier::OnDemand => "on_demand",
            Tier::Ranked => "ranked",
            Tier::Sweep => "sweep",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "hosted" => Some(Tier::Hosted),
            "on_demand" => Some(Tier::OnDemand),
            "ranked" => Some(Tier::Ranked),
            "sweep" => Some(Tier::Sweep),
            _ => None,
        }
    }

    /// The tier's job priority band (below first fetches, uploads, renders
    /// and pre-scans; AD-32).
    pub fn priority(self) -> i64 {
        match self {
            Tier::Hosted => priority::BUILD,
            Tier::OnDemand => priority::BUILD_ON_DEMAND,
            Tier::Ranked => priority::BUILD_RANKED,
            Tier::Sweep => priority::BUILD_SWEEP,
        }
    }
}

/// Where the ranked tier's ranking comes from (`[build] ranked_source`,
/// story 6.3 review F421).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RankedSource {
    /// Story 6.2's rule: the proxy's downloads once 30 days of them exist,
    /// before that the type's top list when configured.
    #[default]
    Auto,
    /// Always the type's top list (`[cran.proxy] top_list`), whatever the
    /// age of the downloads; a list missing, unreadable or naming no
    /// package fails `build.rank` and prunes nothing.
    TopList,
}

impl RankedSource {
    pub fn as_str(self) -> &'static str {
        match self {
            RankedSource::Auto => "auto",
            RankedSource::TopList => "top_list",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(RankedSource::Auto),
            "top_list" => Some(RankedSource::TopList),
            _ => None,
        }
    }
}

/// `[build]` as the server parsed it.
#[derive(Clone, Debug, PartialEq)]
pub struct BuildConfig {
    pub targets: Vec<Target>,
    pub releases: Releases,
    /// A build job's whole-attempt limit.
    pub timeout_ms: i64,
    /// The largest job output (binary or log) a runner may upload.
    pub max_output: u64,
    /// The tiers built (`hosted` always; story 6.2).
    pub policy: Vec<Tier>,
    /// N of the ranked tier.
    pub ranked_top: u32,
    /// The most ranked packages one `build.rank` fetches into a proxy
    /// (story 6.3 review F421; default [`RANKED_PREFETCH`]).
    pub ranked_prefetch: u32,
    /// The most files one proxy's full sweep asks for a UTC day (story
    /// 6.5; default [`sweep::SWEEP_PREFETCH`]).
    pub sweep_prefetch: u32,
    /// Where the ranking comes from (story 6.3 review F421).
    pub ranked_source: RankedSource,
    /// Whether `releases` is the operator's `[build] r_releases` (not the
    /// table this release ships): named in the coverage evidence.
    pub r_releases_configured: bool,
    /// At most this many builds leased at once, installation-wide.
    pub max_concurrent: Option<u32>,
    /// CPU-hours a UTC day may spend; past it, only the hosted and
    /// on-demand bands are leased.
    pub daily_cpu_hours: Option<f64>,
    /// The CPUs each build may use (`--cpus`), and is budgeted at.
    pub cpus: u32,
    /// Story 6.3 crit 3: a build dead for infrastructure is queued again
    /// this long after it went dead, doubling per retry up to `retry_max_ms`.
    pub retry_after_ms: i64,
    pub retry_max_ms: i64,
    /// Story 6.3 crit 1: the imported ranking snapshot of the coverage
    /// report (`[build.coverage]`), if any.
    pub coverage: Option<Arc<coverage::Coverage>>,
    /// Story 6.4: the most binary files one `build.import` fetches.
    pub import_max: u32,
    /// Story 6.4 (code review 6.4): how long an import source may send no
    /// byte of a file before the file is given up for this run.
    pub import_stall: std::time::Duration,
    /// Story 6.5 crit 2 (R11): whether the software trees of Bioconductor
    /// release repositories are built. Off by default until a node can tell
    /// that no older one runs beside it (story 6.7's fleet floor): an older
    /// one renders a release's listing without its binaries.
    pub bioconductor: bool,
    /// The most on-demand requests a day that a Bioconductor proxy's
    /// published sources make ([`Builds::admit`]); not configurable, as
    /// the `cran` proxies' ([`registry_repo::MAX_DEMAND_KEYS_PER_DAY`]).
    pub proxy_requests_per_day: u32,
}

impl Default for BuildConfig {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            releases: Releases::default(),
            timeout_ms: 2 * 3_600_000,
            max_output: 2 << 30,
            policy: vec![Tier::Hosted, Tier::OnDemand, Tier::Ranked],
            ranked_top: 5_000,
            ranked_prefetch: RANKED_PREFETCH,
            sweep_prefetch: sweep::SWEEP_PREFETCH,
            ranked_source: RankedSource::Auto,
            r_releases_configured: false,
            max_concurrent: Some(4),
            daily_cpu_hours: None,
            cpus: 2,
            retry_after_ms: 3_600_000,
            retry_max_ms: 86_400_000,
            coverage: None,
            import_max: import::IMPORT_MAX,
            import_stall: import::IMPORT_STALL,
            bioconductor: false,
            proxy_requests_per_day: registry_repo::MAX_DEMAND_KEYS_PER_DAY,
        }
    }
}

/// The most dead builds one retry sweep queues again.
const MAX_RETRIES_PER_SWEEP: usize = 100;

/// The most failed keys waiting at once to be compared with the system
/// requirements they would be sent now (`build.examine` jobs).
const MAX_EXAMINED_PER_SWEEP: usize = 100;

/// The wait before a dead build's next scheduled retry: `after` doubled
/// per retry so far, at most `max` (story 6.3 crit 3).
pub fn retry_delay(after: i64, max: i64, retries: i64) -> i64 {
    let exp = u32::try_from(retries.clamp(0, 30)).unwrap_or(30);
    after.saturating_mul(1i64 << exp).min(max).max(0)
}

/// What one target's builds come to now (story 6.3): the metrics read
/// this.
#[derive(Clone, Debug, PartialEq)]
pub struct TargetMetrics {
    pub target: String,
    /// `registry.build.coverage{target}` (with a snapshot): the share of
    /// R's current minor, 0 without an image for it (story 6.3 review
    /// F424: the OKR-2 number, as AD-21 names it).
    pub coverage: Option<f64>,
    /// `registry.build.minor_coverage{target,r_minor}`: the share of each
    /// configured R minor.
    pub minor_coverage: Vec<(String, f64)>,
    pub failures: failure::Stats,
}

/// Whether binaries are built into `repo`: an active hosted or proxy
/// repository of type `cran` (proxies from story 6.2: on demand and
/// ranked) or `bioconductor` (story 6.5).
pub fn hosts_builds(repo: &Repository) -> bool {
    Home::of(repo).is_some() && repo.state == RepoState::Active
}

/// What an update of a repository writes for its builds (story 6.5, ruling
/// F481): one that gets binaries, set active again, has its sources planned
/// by a `build.scope` pass from the first source, for the passes that
/// skipped them while it was not active. Nothing for any other update.
pub fn on_repository_update(before: &Repository, after: &Repository) -> Outbox {
    let mut ob = Outbox::new();
    if let Some(home) = Home::of(after)
        && before.state != RepoState::Active
        && after.state == RepoState::Active
    {
        ob.build(BuildWrite::RestartScope {
            needs: home.family().needs(),
        });
    }
    ob
}

/// How long a binary is `staged` before [`Builds::resume_staged`] takes it
/// up: longer than any publication under way.
const STAGED_FOR_MS: registry_types::Millis = 300_000;

/// What a decision just published, unyanked or quarantined writes for the
/// builds: its `build.plan` when it is a source in a repository that gets
/// binaries and a target is enabled. A quarantine gets one whatever the
/// build configuration is now (story 6.2 review F233): the binaries built
/// with the file, published while builds were on, are held and their
/// listings re-render.
///
/// Where this node would queue none, the transaction decides by the scope
/// the acting scheduler recorded (ruling F484): the node that schedules may
/// have targets this one has not got yet. The same for a repository read as
/// not active: it may be active again, and the pass that started past, by
/// the time this commits (ruling F481). Its plan does nothing where the
/// repository is still not active.
pub fn plan_on_publish(cfg: &BuildConfig, repo: &Repository, d: &Decision) -> Outbox {
    let mut ob = Outbox::new();
    // A source that is not built itself (a release's data package) is
    // planned too: packages may wait for it, or be built with it.
    let source = |h: &Home| h.is_source(&d.package, &d.version, &d.filename);
    let Some(home) = Home::of(repo).filter(source) else {
        return ob;
    };
    if d.derived_from.is_some() {
        return ob;
    }
    let family = home.family();
    if d.state == DecisionState::Quarantined || (cfg.builds_for(family) && hosts_builds(repo)) {
        ob.job(build_plan_job(repo.id, d.id));
    } else {
        ob.build(BuildWrite::PlanIfScoped {
            repo: repo.id,
            decision: d.id,
            needs: family.needs(),
        });
    }
    ob
}

/// The tier of the builds of a Bioconductor release repository (story 6.5).
fn release_tier(kind: RepoKind) -> Tier {
    match kind {
        RepoKind::Hosted => Tier::Hosted,
        _ => Tier::OnDemand,
    }
}

/// The `build.demand` job of a binary demand record (E05), when the
/// on-demand tier is enabled and the wanted target and R minor are built.
pub fn demand_job_for(
    cfg: &BuildConfig,
    repo: &Repository,
    package: &str,
    version: &str,
    wanted: &BTreeMap<String, String>,
    day: &str,
) -> Option<NewJob> {
    let (target, minor) = (wanted.get("target")?, wanted.get("r_minor")?);
    let wanted = Home::of(repo) == Some(Home::Cran)
        && hosts_builds(repo)
        && cfg
            .in_scope(Family::Cran, target, minor, Some(Tier::OnDemand))
            .is_some();
    wanted.then(|| {
        registry_store::kinds::build_demand_job(repo.id, package, version, target, minor, day)
    })
}

/// A package of a dependency graph.
struct Node {
    input: BuildInput,
    facts: Value,
}

/// A source's dependency graph in a repository.
struct Graph {
    /// Every package, the source included.
    nodes: BTreeMap<String, Node>,
    /// Each package's dependency names.
    needs: BTreeMap<String, Vec<String>>,
    /// The closure in install order (the source not included).
    order: Vec<String>,
    /// Names the repository holds no source of.
    unresolved: Vec<String>,
    /// Names left out because the closure reached [`MAX_CLOSURE`]
    /// (story 6.2 review F231): held, perhaps, but never looked up.
    cut: Vec<String>,
}

impl Graph {
    /// The cache key of `name` on `t` for `minor` with this image, its
    /// source's digest and what it links to.
    fn key_of(
        &self,
        home: &Home,
        name: &str,
        t: &Target,
        minor: &str,
        image_digest: &str,
    ) -> Result<(Digest, String, key::LinkingTo)> {
        let n = &self.nodes[name];
        let linking_to: key::LinkingTo = deps::linking_to(&n.facts["extra"]["description"])
            .into_iter()
            .map(|l| {
                let (v, h) = self.nodes.get(l.as_str()).map_or_else(
                    || ("?".to_owned(), "?".to_owned()),
                    |x| (x.input.version.clone(), hex_of(&x.input.digest)),
                );
                (l, (v, h))
            })
            .collect();
        let digest: Digest =
            n.input.digest.parse().map_err(|_| {
                Error::new(RegistryCode::StoreUnavailable, "a stored source digest")
            })?;
        let key = home.key(key::cache_key(
            digest,
            minor,
            &t.distro,
            &t.arch,
            image_digest,
            &linking_to,
        ));
        Ok((digest, key, linking_to))
    }
}

/// How a source is planned.
#[derive(Default)]
struct Planning {
    /// The best band a build is asked for, whatever its tier.
    floor: Option<i64>,
    /// The requests it records for the repository beside this plan's.
    /// `None`: it asks for nothing, as a comparison ([`Builds::examine`]),
    /// so a proxied release's daily requests are neither spent nor heeded.
    requested: Option<usize>,
    /// It is wanted for this target and R minor alone; the plan that comes
    /// back for it ([`build_later_job`]) is too.
    only: Option<(String, String)>,
    /// How many plans in a row could not replace a binary for now.
    later: i64,
    /// A comparison ([`Builds::examine`]): each failed key whose list was
    /// compared with those it failed with ([`Builds::reopens`]) is added,
    /// and no binary is replaced.
    compared: Option<HashSet<String>>,
    /// Asks for no further (target, R minor) once this many builds are asked
    /// for: a pair is planned whole, the plans of two share nothing.
    room: Option<usize>,
    /// What to do then.
    full: Full,
    /// Where it stopped, unless it planned every pair: the last one planned.
    stopped: Option<(String, String)>,
    /// How many builds it wrote itself.
    written: usize,
}

/// What a plan does once it asked for as many builds as one commit may hold.
#[derive(Clone, Copy, Default, PartialEq)]
enum Full {
    /// It stops; its caller goes on in another run.
    #[default]
    Stop,
    /// It writes what it has and goes on. Cut short, it is planned again
    /// from the start, which leaves what is written as it is.
    Write,
    /// As `Write`, with no watch among it: the full sweep looks again
    /// tomorrow.
    WriteUnwatched,
}

/// How many builds `ob` asks for.
fn builds_in(ob: &Outbox) -> usize {
    ob.jobs.iter().filter(|j| j.kind == kind::BUILD).count()
}

/// Takes the watches out of `ob`.
fn unwatched(ob: &mut Outbox) {
    ob.builds.retain(|w| !matches!(w, BuildWrite::Watch { .. }));
}

/// The sources of the builds the key `key` blocks, nearest first, each
/// once.
fn blocked_by(subjects: &[registry_store::BuildSubject], key: &str) -> Vec<Digest> {
    let mut waits: HashMap<&str, Vec<&registry_store::BuildSubject>> = HashMap::new();
    for s in subjects.iter().filter(|s| failure::blocked(s)) {
        let by = s
            .dead_result
            .as_ref()
            .and_then(|r| r["blocked_by"]["cache_key"].as_str());
        if let Some(by) = by {
            waits.entry(by).or_default().push(s);
        }
    }
    let mut sources = Vec::new();
    let mut seen: HashSet<&str> = HashSet::from([key]);
    let mut had: HashSet<Digest> = HashSet::new();
    let mut next = std::collections::VecDeque::from([key]);
    while let Some(k) = next.pop_front() {
        for s in waits.get(k).into_iter().flatten() {
            if !seen.insert(s.cache_key.as_str()) {
                continue;
            }
            next.push_back(s.cache_key.as_str());
            sources.extend(s.subject_digest.filter(|d| had.insert(*d)));
        }
    }
    sources
}

fn hex_of(digest: &str) -> String {
    digest.strip_prefix("sha256:").unwrap_or(digest).to_owned()
}

fn result_invalid(field: &str, problem: &str) -> Error {
    Error::new(
        RegistryCode::JobsResultInvalid,
        "the result does not fit the build result",
    )
    .with_detail(json!({ "field": field, "problem": problem }))
}

/// A result of another platform than its target's (story 6.5), logged: the
/// job's own `last_error` will only say that its lease expired.
fn wrong_platform(job: &Job, field: &str, problem: &str) -> Error {
    tracing::warn!(job = %job.id, key = %job.idempotency_key, holder = job.lease_holder.as_deref().unwrap_or(""), field, problem, event = "build.platform_refused", "a build result of another platform than its target's was refused; check which targets this runner is configured for");
    result_invalid(field, problem)
}

fn lease_lost(job: &Job) -> Error {
    Error::new(RegistryCode::JobsLeaseLost, "the lease was lost")
        .with_detail(json!({ "current_fencing": job.fencing }))
}

/// Whether a runner's `engine` string (`podman 5.0.3, rootless,
/// linux/arm64`; story 6.5) names the container platform of `arch`: one
/// rule for a built and a failed result. The third part is absent from
/// runners before 6.5, which built x86_64 only, and so is the whole string
/// (`None`) from their failed results: accepted there, refused for any
/// other arch.
fn engine_fits(engine: Option<&str>, arch: &str) -> std::result::Result<(), String> {
    let wanted = target::container_platform(arch);
    match engine.and_then(|e| e.split(',').nth(2)).map(str::trim) {
        Some(p) if p == wanted => Ok(()),
        Some(p) => Err(format!("the engine runs `{p}`, the target is {wanted}")),
        None if arch == "x86_64" => Ok(()),
        None => Err(format!(
            "the engine names no platform, the target is {wanted}"
        )),
    }
}

/// The most sources one `build.scope` run plans.
const SCOPE_PAGE: i64 = 10;

/// A `build.scope` run ends once it queues this many builds (ruling F483):
/// every write of the installation waits for its commit. It stops between
/// two (target, R minor) pairs of a source too, and the next run goes on
/// there (`BuildScope::at`), so it passes this by one closure on one pair
/// at most. A build that two closures of the run share is written, and
/// counted, once.
pub const SCOPE_RUN_BUILDS: usize = 200;

/// A blocked build to plan again, in the band it had (review of PR 43,
/// s3): without it the re-plan would ask for it, and for all it waits for,
/// at the band of its tier, and a backlog build it waits for would leave
/// the daily budget with nobody new asking for it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
struct Blocked {
    target: String,
    r_minor: String,
    priority: i64,
}

impl Blocked {
    /// Those a `build.plan` payload names; `None`: it plans every want.
    fn of(payload: &Value) -> Option<Vec<Self>> {
        serde_json::from_value(payload.get("blocked")?.clone()).ok()
    }
}

/// What to do with a build job after its result was accepted.
#[derive(Clone, Debug, PartialEq)]
pub enum Accepted {
    /// Complete the job, storing this result.
    Complete(Value),
    /// Nothing recorded: these inputs are no longer published where the
    /// source is (F69); the job goes `dead` and its source is planned
    /// again.
    InputsUnpublished(Vec<String>),
}

/// The build service.
#[derive(Clone)]
pub struct Builds<S> {
    store: S,
    repos: Repos<S>,
    cfg: Arc<BuildConfig>,
    clock: SharedClock,
    /// Story 6.4: the repositories a `build.import` runs for in this
    /// process (one at a time per repository).
    importing: Arc<std::sync::Mutex<HashSet<RepoId>>>,
    /// Story 6.4 (code review 6.4): each source index read, by URL, with
    /// what names its version (a conditional GET next time).
    indexes: import::IndexCache,
    /// Test fixture: the legal review statuses a test set (story 6.4,
    /// F456), by source kind.
    #[cfg(feature = "test-fixtures")]
    test_legal_reviews: import::TestLegalReviews,
    /// Test fixture: this node plans, records and sweeps as the release
    /// before rulings F511 to F520 did.
    #[cfg(feature = "test-fixtures")]
    test_own_requirements_only: Arc<std::sync::atomic::AtomicBool>,
}

impl<S: Store + Send + Sync> Builds<S> {
    pub fn new(store: S, repos: Repos<S>, cfg: BuildConfig, clock: SharedClock) -> Self {
        Self {
            store,
            repos,
            cfg: Arc::new(cfg),
            clock,
            importing: Arc::default(),
            indexes: Arc::default(),
            #[cfg(feature = "test-fixtures")]
            test_legal_reviews: Arc::default(),
            #[cfg(feature = "test-fixtures")]
            test_own_requirements_only: Arc::default(),
        }
    }

    /// Test fixture: from now, this node (every clone) behaves as the
    /// release before the requirements of dependencies were resolved.
    #[cfg(feature = "test-fixtures")]
    pub fn set_own_requirements_only(&self, on: bool) {
        self.test_own_requirements_only
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether this node plays the previous release (tests only).
    #[cfg(feature = "test-fixtures")]
    pub fn own_requirements_only(&self) -> bool {
        self.test_own_requirements_only
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    #[cfg(not(feature = "test-fixtures"))]
    fn own_requirements_only(&self) -> bool {
        false
    }

    pub fn config(&self) -> &BuildConfig {
        &self.cfg
    }

    /// `build.plan`: a source just published in a repository that gets
    /// binaries. First the decisions watching its package here are
    /// planned again (a dependency they lacked, were blocked by or link
    /// to: story 6.2); then its wants are planned: the OQ-3 window on every
    /// target in a hosted repository (tier 1), and the repository's
    /// on-demand and ranked requests of this version (or of the newest).
    /// A re-plan (payload `replan`: a watch, the ranking, F69) plans the
    /// wants only (story 6.2 review F203, F205): nothing was published, so
    /// no watch fires and no listing changes. A payload `requested` plans
    /// again the published sources the repository's requests name
    /// ([`Self::plan_requested`]).
    pub async fn plan(&self, job: &Job) -> Result<Outbox> {
        if job.payload["requested"].as_bool().unwrap_or(false) {
            return self.plan_requested(job).await;
        }
        let mut ob = Outbox::new();
        let Some(id) = job.payload["decision_id"]
            .as_str()
            .and_then(|s| s.parse::<DecisionId>().ok())
        else {
            tracing::warn!(job = %job.id, "build.plan without a decision");
            return Ok(ob);
        };
        if let Some(after) = job.payload["holds_after"].as_str() {
            return self.held_after(id, after).await;
        }
        let replan = job.payload["replan"].as_bool().unwrap_or(false);
        if !replan {
            ob.extend(self.held_listings(id).await?);
        }
        let Some((d, repo, a)) = self.published_source(id).await? else {
            return Ok(ob);
        };
        let watching = if replan {
            Vec::new()
        } else {
            self.store.build_watches(repo.id, &a.package).await?
        };
        if !watching.is_empty() {
            for w in watching.iter().filter(|w| **w != d.id) {
                ob.job(build_replan_job(repo.id, *w));
            }
            ob.build(BuildWrite::Unwatch {
                repo: repo.id,
                package: a.package.clone(),
                decisions: watching,
            });
        }
        // A blocked build comes back in its own band, and raises what it
        // waits for no further.
        if let Some(blocked) = Blocked::of(&job.payload) {
            let wants = self.wants(&repo, &a).await?;
            for b in blocked {
                let at = (b.target, b.r_minor);
                if let Some(tier) = wants.get(&at) {
                    let wants = BTreeMap::from([(at, *tier)]);
                    ob.extend(
                        self.plan_wants(&repo, &d, &a, wants, (Some(b.priority), 0))
                            .await?,
                    );
                }
            }
            ob.drop_repeats();
            return Ok(ob);
        }
        let mut wants = self.wants(&repo, &a).await?;
        let mut only = None;
        if let (Some(target), Some(minor)) = (
            job.payload["built"]["target"].as_str(),
            job.payload["built"]["r_minor"].as_str(),
        ) {
            // Story 6.7: a binary of it was built for these, and may have to
            // replace one. Where only another package's closure wants it, no
            // tier does: then the last one's.
            let at = (target.to_owned(), minor.to_owned());
            let tier = wants.get(&at).or_else(|| self.cfg.policy.iter().max());
            wants = tier.map(|t| (at.clone(), *t)).into_iter().collect();
            only = Some(at);
        }
        let mut how = Planning {
            requested: Some(0),
            floor: job.payload["floor"].as_i64(),
            only,
            later: job.payload["later"].as_i64().unwrap_or(0),
            room: Some(SCOPE_RUN_BUILDS),
            full: Full::Write,
            ..Planning::default()
        };
        ob.extend(self.plan_keys(&repo, &d, &a, wants, &mut how).await?);
        ob.drop_repeats();
        Ok(ob)
    }

    /// The re-plans of the published sources that a repository's requests
    /// name ([`build_requested_job`]): of one package's, or of the
    /// ranking's requests of any version (the newest published one). The
    /// request was committed with this job, so a publication that read no
    /// request is seen here. Each re-plan is idempotent.
    async fn plan_requested(&self, job: &Job) -> Result<Outbox> {
        let mut ob = Outbox::new();
        let Some(repo) = job.payload["repo_id"]
            .as_str()
            .and_then(|s| s.parse::<RepoId>().ok())
        else {
            tracing::warn!(job = %job.id, "build.plan of requests without a repository");
            return Ok(ob);
        };
        let mut found: BTreeSet<DecisionId> = BTreeSet::new();
        let mut newest: HashMap<String, (String, DecisionId)> = HashMap::new();
        for (requested, package, version, decision) in self
            .store
            .requested_sources(repo, job.payload["package"].as_str())
            .await?
        {
            if requested != ANY_VERSION {
                found.insert(decision);
            } else if newest
                .get(&package)
                .is_none_or(|(v, _)| compare_r_versions(&version, v).is_gt())
            {
                newest.insert(package, (version, decision));
            }
        }
        found.extend(newest.into_values().map(|(_, d)| d));
        for d in found {
            ob.job(build_replan_job(repo, d));
        }
        Ok(ob)
    }

    /// Re-renders of the packages holding binaries built with the file of
    /// decision `id`, just quarantined or published again (owner decision
    /// F92: their gate follows the dependency, and so do their listings).
    async fn held_listings(&self, id: DecisionId) -> Result<Outbox> {
        let mut ob = Outbox::new();
        let Some(d) = self.store.decision(id).await? else {
            return Ok(ob);
        };
        if !d.current
            || !matches!(
                d.state,
                DecisionState::Published | DecisionState::Quarantined
            )
        {
            return Ok(ob);
        }
        let Some(a) = self.store.artifact(d.artifact_id).await? else {
            return Ok(ob);
        };
        let packages = self
            .store
            .derived_packages_built_with(d.repo_id, a.digest)
            .await?;
        for p in &packages {
            ob.job(registry_store::kinds::render_job(d.repo_id, Some(p)));
        }
        if !packages.is_empty() {
            ob.job(registry_store::kinds::render_job(d.repo_id, None));
        }
        if d.state == DecisionState::Quarantined && !packages.is_empty() {
            // Story 6.7 (ruling F785): built again without it, where another
            // version of it exists.
            ob.extend(self.plans_of_held(d.repo_id, d.id, a.digest, "").await?);
        }
        Ok(ob)
    }

    /// A further page of [`Self::held_listings`]'s re-plans, while the
    /// dependency `id` is quarantined still.
    async fn held_after(&self, id: DecisionId, after: &str) -> Result<Outbox> {
        let d = self.store.decision(id).await?;
        let Some(d) = d.filter(|d| d.current && d.state == DecisionState::Quarantined) else {
            return Ok(Outbox::new());
        };
        let Some(a) = self.store.artifact(d.artifact_id).await? else {
            return Ok(Outbox::new());
        };
        self.plans_of_held(d.repo_id, d.id, a.digest, after).await
    }

    /// The decision `id` when it is the current, published, non-derived
    /// decision of a source file (of a Bioconductor release in any tree;
    /// [`Self::wants`] is empty for one not built) in a repository that
    /// gets binaries, with
    /// its repository and artifact. A source no longer published gets
    /// nothing, and is planned again when it is published again
    /// (`build.plan` re-arms; story 6.1 review F64).
    async fn published_source(
        &self,
        id: DecisionId,
    ) -> Result<Option<(Decision, Repository, registry_store::Artifact)>> {
        let Some(d) = self.store.decision(id).await? else {
            return Ok(None);
        };
        if !d.current || d.state != DecisionState::Published || d.derived_from.is_some() {
            return Ok(None);
        }
        let Some(repo) = self.store.repository(d.repo_id).await? else {
            return Ok(None);
        };
        let Some(a) = self.store.artifact(d.artifact_id).await? else {
            return Ok(None);
        };
        let source = |h: &Home| h.is_source(&a.package, &a.version, &a.filename);
        if !hosts_builds(&repo) || !Home::of(&repo).is_some_and(|h| source(&h)) {
            return Ok(None);
        }
        Ok(Some((d, repo, a)))
    }

    /// Takes out of `wants` what the source `a` (decision `d`) of a
    /// proxied release is not built for today (story 6.5, scope section 6.5
    /// rule 3). A proxy's published sources are wanted on demand with no
    /// client asking for a binary, so each records a request per target
    /// when it is first planned with every dependency there, up to
    /// [`BuildConfig::proxy_requests_per_day`] a UTC day and repository;
    /// `requested` are this run's others. The rest is planned after the
    /// next midnight. The bound is read, not locked: plans that run at once
    /// may each go past it by their own requests.
    async fn admit(
        &self,
        repo: &Repository,
        d: &Decision,
        a: &registry_store::Artifact,
        wants: &mut BTreeMap<(String, String), Tier>,
        requested: usize,
        ob: &mut Outbox,
    ) -> Result<()> {
        let had = self.store.build_requests(repo.id, &a.package).await?;
        let midnight = registry_types::time::utc_midnight(self.clock.now());
        let mut used = self.store.build_requests_since(repo.id, midnight).await?
            + i64::try_from(requested).unwrap_or(i64::MAX);
        let all = wants.len();
        wants.retain(|(target, r_minor), tier| {
            if had
                .iter()
                .any(|r| r.version == a.version && r.target == *target && r.r_minor == *r_minor)
            {
                return true;
            }
            if used >= i64::from(self.cfg.proxy_requests_per_day) {
                return false;
            }
            used += 1;
            ob.build(BuildWrite::Request(BuildRequest {
                repo: repo.id,
                package: a.package.clone(),
                version: a.version.clone(),
                target: target.clone(),
                r_minor: r_minor.clone(),
                tier: tier.as_str().to_owned(),
            }));
            true
        });
        if wants.len() < all {
            tracing::info!(repo = %repo.id, package = %a.package, version = %a.version, used, event = "build.proxy_requests_spent", "the proxy's requests of today are used up; planned after midnight UTC");
            let mut later = build_replan_job(repo.id, d.id);
            later.not_before = Some(midnight + 86_400_000);
            ob.job(later);
        }
        Ok(())
    }

    /// What to build of `a` in `repo`: (target, R minor) with the best tier
    /// that wants it, among the tiers `build.policy` enables.
    async fn wants(
        &self,
        repo: &Repository,
        a: &registry_store::Artifact,
    ) -> Result<BTreeMap<(String, String), Tier>> {
        let mut wants: BTreeMap<(String, String), Tier> = BTreeMap::new();
        let Some(home) = Home::of(repo).filter(|h| h.is_built(&a.package, &a.version, &a.filename))
        else {
            return Ok(wants);
        };
        let family = home.family();
        let mut want = |target: &str, minor: &str, tier: Tier| {
            if self
                .cfg
                .in_scope(family, target, minor, Some(tier))
                .is_some()
            {
                let e = wants
                    .entry((target.to_owned(), minor.to_owned()))
                    .or_insert(tier);
                *e = (*e).min(tier);
            }
        };
        if let Home::Release { r_minor, .. } = &home {
            // Story 6.5 crit 2: the release's one R minor (no window; F36),
            // on every target with an image for it. A proxy's sources are
            // wanted on demand ([`Self::admit`] bounds how many a day).
            let tier = release_tier(repo.kind);
            for t in &self.cfg.targets {
                want(&t.name, r_minor, tier);
            }
            return Ok(wants);
        }
        if repo.kind == RepoKind::Hosted {
            // OQ-3: the window as of the version's first stage
            // installation-wide (the artifact row, shared by every
            // repository holding these bytes, is made then).
            for t in &self.cfg.targets {
                for minor in self.cfg.releases.window(a.created_at) {
                    want(&t.name, &minor, Tier::Hosted);
                }
            }
        }
        let requests = self.store.build_requests(repo.id, &a.package).await?;
        let newest = if requests.iter().any(|r| r.version == ANY_VERSION) {
            self.newest_source(repo, &a.package)
                .await?
                .is_some_and(|(i, _)| i.version == a.version)
        } else {
            false
        };
        for r in requests {
            if (r.version == a.version || (r.version == ANY_VERSION && newest))
                && let Some(tier) = Tier::parse(&r.tier)
            {
                want(&r.target, &r.r_minor, tier);
            }
        }
        Ok(wants)
    }

    /// Plans `wants` of the published source `d` (artifact `a`) in `repo`
    /// over its dependency graph (story 6.2): for each (target, minor),
    /// each package of the closure in install order and then the source
    /// itself gets its key; a built key's binary is published, a key
    /// failed blocks everything that reaches it (unless it is built again
    /// now: [`Self::reopens`]), and any other gets a
    /// `build` job at the tier's band, parked until the keys it reaches
    /// are built. A closure the repository cannot resolve builds nothing:
    /// the missing names are watched (and, in a proxy, fetched). With a
    /// `floor` no job is asked for at a better band than it, whatever its
    /// tier (a job queued already keeps its own when that is better); a
    /// proxied release's builds always have the backlog's, so that the
    /// daily budget holds them (story 6.5, F643). `requested` counts the
    /// requests that this run records for `repo` beside this plan's.
    async fn plan_wants(
        &self,
        repo: &Repository,
        d: &Decision,
        a: &registry_store::Artifact,
        wants: BTreeMap<(String, String), Tier>,
        (floor, requested): (Option<i64>, usize),
    ) -> Result<Outbox> {
        let mut how = Planning {
            floor,
            requested: Some(requested),
            room: Some(SCOPE_RUN_BUILDS),
            full: Full::Write,
            ..Planning::default()
        };
        self.plan_keys(repo, d, a, wants, &mut how).await
    }

    /// [`Self::plan_wants`], as `how` says.
    async fn plan_keys(
        &self,
        repo: &Repository,
        d: &Decision,
        a: &registry_store::Artifact,
        mut wants: BTreeMap<(String, String), Tier>,
        how: &mut Planning,
    ) -> Result<Outbox> {
        let mut ob = Outbox::new();
        let Some(home) = Home::of(repo).filter(|_| !wants.is_empty()) else {
            return Ok(ob);
        };
        let g = self.graph(repo, a).await?;
        let watch_as = |ob: &mut Outbox, package: &str, missing: bool| {
            ob.build(BuildWrite::Watch {
                repo: repo.id,
                package: package.to_owned(),
                decision: d.id,
                missing,
            });
        };
        let watch = |ob: &mut Outbox, package: &str| watch_as(ob, package, false);
        // A new version of a LinkingTo dependency anywhere in the closure
        // changes keys (R2): planned again when one is published.
        let linked: BTreeSet<String> = g
            .nodes
            .values()
            .flat_map(|n| deps::linking_to(&n.facts["extra"]["description"]))
            .collect();
        for l in &linked {
            watch(&mut ob, l);
        }
        if !g.cut.is_empty() {
            // Story 6.2 review F231: too large to build; the names cut are
            // not missing, so they are neither watched nor fetched.
            tracing::warn!(repo = %repo.id, package = %a.package, max = MAX_CLOSURE, cut = g.cut.len(), event = "build.closure_too_large", "not built: the dependency closure is larger than a build takes");
        }
        if !g.unresolved.is_empty() {
            // Story 6.1 review F58: never the negative cache; built once
            // the repository holds them.
            tracing::info!(repo = %repo.id, package = %a.package, missing = ?g.unresolved, "not built yet: the repository holds no source of some dependencies");
            for m in &g.unresolved {
                watch_as(&mut ob, m, true);
            }
            // What only the full sweep wants fetches nothing here: a missing
            // dependency the upstream lists comes up in its own walk, under
            // `sweep_prefetch` (story 6.5).
            if repo.kind == RepoKind::Proxy && wants.values().any(|t| *t != Tier::Sweep) {
                // A bounded round: each publication plans the next.
                let round = &g.unresolved[..g.unresolved.len().min(MAX_PREFETCH)];
                ob.extend(self.repos.prefetch_sources(repo, round).await?);
            }
        }
        if !g.cut.is_empty() || !g.unresolved.is_empty() {
            return Ok(ob);
        }
        let requested = how.requested;
        let (mut floor, only, tries) = (how.floor, how.only.clone(), how.later);
        if repo.kind == RepoKind::Proxy && home.family() == Family::Bioconductor {
            if let Some(requested) = requested {
                self.admit(repo, d, a, &mut wants, requested, &mut ob)
                    .await?;
            }
            floor = floor.max(Some(priority::BUILD_BACKLOG));
        }
        // The packages of the closure with system requirements (few).
        let needing: Vec<(&str, &str)> = g
            .nodes
            .iter()
            .filter_map(|(p, n)| Some((p.as_str(), requirements::text_of(&n.facts)?)))
            .collect();
        // Dependencies of a key left failed, each watched once.
        let mut watched: BTreeSet<&str> = BTreeSet::new();
        let mut order: Vec<&str> = g.order.iter().map(String::as_str).collect();
        order.push(&a.package);
        let reaches: HashMap<&str, BTreeSet<String>> = order
            .iter()
            .map(|n| (*n, deps::reach(n, &g.needs)))
            .collect();
        let mut unions: HashMap<&str, requirements::Union> = HashMap::new();
        // The files the repository holds of the closure, in any state: only
        // of these it is read what holds the name ([`Self::place`]).
        let versions: Vec<(&str, &str)> = order
            .iter()
            .map(|n| (*n, g.nodes[*n].input.version.as_str()))
            .collect();
        let files_here: HashSet<String> = self
            .store
            .files_of_versions(repo.id, &versions)
            .await?
            .into_iter()
            .map(|(file, _)| file)
            .collect();
        // Whether binaries may be replaced yet, asked when one is to be.
        let mut held_back: Option<bool> = None;
        // Planned as of a version older than the newest here: a package that
        // needs this one in turn is keyed by the newest in its own plans.
        let mut older: Option<bool> = None;
        // A replacement to be tried again. Once one spent its tries, no other
        // is tried in this plan: each may wait, and the job's time is short
        // (ruling F787). The last plan in a row tries the others all the
        // same, once and without a wait: nobody comes back for them.
        let mut later = false;
        let last = tries >= MAX_LATER;
        let mut planned: Option<&(String, String)> = None;
        for (pair @ (target, minor), tier) in &wants {
            if let (Some(room), Some(done)) = (how.room, planned)
                && builds_in(&ob) >= room
            {
                if how.full == Full::Stop {
                    how.stopped = Some(done.clone());
                    break;
                }
                // Every write of the installation waits for a commit, so a
                // source with a large closure takes several (F483).
                if how.full == Full::WriteUnwatched {
                    unwatched(&mut ob);
                }
                ob.drop_repeats();
                how.written += builds_in(&ob);
                let part = std::mem::replace(&mut ob, Outbox::new());
                let (builds, began) = (builds_in(&part), std::time::Instant::now());
                self.store.write_outbox(part, self.clock.now()).await?;
                let commit_us = u64::try_from(began.elapsed().as_micros()).unwrap_or(u64::MAX);
                tracing::debug!(
                    enqueued = builds as u64,
                    commit_us,
                    event = "build.plan_part",
                    kind = kind::BUILD_PLAN,
                    "part of a plan is written"
                );
            }
            planned = Some(pair);
            let Some(scope::InScope {
                target: t, image, ..
            }) = self.cfg.in_scope(home.family(), target, minor, Some(*tier))
            else {
                tracing::info!(%target, %minor, tier = tier.as_str(), "a build wanted that is not in scope now");
                continue;
            };
            // (key, state) of each package planned so far, by name.
            let mut keys: HashMap<&str, (String, Option<BuildState>)> = HashMap::new();
            // Keys published (or found held here) by this plan already.
            let mut published: HashSet<String> = HashSet::new();
            // What was recorded of the closure's keys, read as one: one by
            // one it is most of a plan's time (story 6.5, F483).
            let mut named: HashMap<&str, (Digest, String, key::LinkingTo)> = HashMap::new();
            for name in &order {
                named.insert(name, g.key_of(&home, name, t, minor, &image.digest)?);
            }
            let asked: Vec<&str> = named.values().map(|(_, k, _)| k.as_str()).collect();
            let mut recorded: HashMap<String, BuildKey> = self
                .store
                .build_keys(&asked)
                .await?
                .into_iter()
                .map(|k| (k.cache_key.clone(), k))
                .collect();
            for name in &order {
                let n = &g.nodes[*name];
                // Everything it reaches, in install order (the planned
                // source too, when a cycle leads back to it).
                let reach = &reaches[*name];
                let reached: Vec<&str> = order
                    .iter()
                    .copied()
                    .filter(|p| reach.contains(*p))
                    .collect();
                let inputs: Vec<BuildInput> =
                    reached.iter().map(|p| g.nodes[*p].input.clone()).collect();
                let Some((digest, base, key_linking_to)) = named.remove(name) else {
                    continue;
                };
                let mut of_base = recorded.remove(&base);
                if !home.builds(&n.facts) {
                    // A release's data or workflow package gets no binary:
                    // its dependants install it from source, as from any
                    // package that counts as built.
                    keys.insert(name, (base, Some(BuildState::Built)));
                    continue;
                }
                // Story 6.7: what the file name has here, and the key wanted
                // for it now.
                let at = (
                    n.input.package.as_str(),
                    n.input.version.as_str(),
                    t.name.as_str(),
                    minor.as_str(),
                );
                let here = |file: String| files_here.contains(&file);
                let mut place = if here(home.binary_filename(at.0, at.1, at.2, at.3)) {
                    self.place(repo, at, of_base.as_ref()).await?
                } else {
                    rebuild::Place::Free
                };
                if let rebuild::Place::Held(old) = &place {
                    if old.is_wanted(&base) {
                        keys.insert(name, (base, Some(BuildState::Built)));
                        continue;
                    }
                    if here(registry_eco_r::imported_filename(at.0, at.1, at.2, at.3))
                        && self.serves_imported(repo, at).await?
                    {
                        tracing::info!(repo = %repo.id, key = %base, package = %n.input.package, event = "build.import_skipped", "not rebuilt: the repository serves an imported binary");
                        keys.insert(name, (base, Some(BuildState::Built)));
                        continue;
                    }
                    if held_back.is_none() {
                        let wait = self.replaces_after().await?;
                        if let Some(w) = &wait {
                            tracing::info!(repo = %repo.id, why = w.why.as_str(), blocked_by = ?w.blocked_by, event = "build.rebuild_waits", "no binary is replaced yet: {}", registry_store::StoreError::FleetNotFinalized(w.clone()));
                        }
                        held_back = Some(wait.is_some());
                    }
                    if *name != a.package.as_str() && reach.contains(&a.package) && older.is_none()
                    {
                        let newest = self.newest_source(repo, &a.package).await?;
                        older = Some(newest.is_none_or(|(i, _)| i.version != a.version));
                    }
                    let by_older = *name != a.package.as_str()
                        && reach.contains(&a.package)
                        && older == Some(true);
                    if held_back == Some(true) || by_older {
                        place = rebuild::Place::Taken;
                    }
                }
                let held = match &place {
                    rebuild::Place::Held(old) if !old.serves() => Some(old),
                    _ => None,
                };
                let (key, mut stored, detour) = match &place {
                    rebuild::Place::Taken => (base.clone(), of_base.take(), false),
                    _ => match self
                        .wanted(repo, &base, of_base.take(), held.is_some())
                        .await?
                    {
                        Some(w) => (w.key, w.stored, w.detour),
                        None => {
                            if let Some(old) = held.filter(|_| how.compared.is_none()) {
                                // 7B-F795: told once, and looked at again
                                // when a version of what it reaches comes.
                                let ev = rebuild::exhausted_event(repo, old);
                                ob.build(BuildWrite::Refused(Box::new(ev)));
                                for p in reached.iter().copied().filter(|p| watched.insert(*p)) {
                                    ob.build(BuildWrite::WatchSince {
                                        repo: repo.id,
                                        package: p.to_owned(),
                                        decision: d.id,
                                        seen: repo.head_seq,
                                    });
                                }
                            }
                            keys.insert(name, (base, Some(BuildState::Built)));
                            continue;
                        }
                    },
                };
                // Clients go on with the binary there meanwhile, so nothing
                // waits for this one (ruling F779), and it comes last.
                let served = matches!(&place, rebuild::Place::Held(old) if old.serves());
                // F511: the package's requirements and those of everything
                // sent with it, whose sources the runner installs first.
                let installed =
                    |p: &str| p == *name || (reach.contains(p) && !self.own_requirements_only());
                let sys = unions
                    .entry(target)
                    .or_insert_with(|| requirements::Union::on(&t.platform))
                    .of(needing.iter().filter(|(p, _)| installed(p)).map(|x| x.1));
                let mut reopening: Option<(BuildKey, Vec<String>)> = None;
                if let Some(k) = stored.take_if(|k| k.state == BuildState::Failed) {
                    let verdict = self.reopens(&k, &sys.packages).await?;
                    if let Some(c) = &mut how.compared {
                        c.insert(key.clone());
                    }
                    match verdict {
                        // Planned below as a key never built.
                        Some(tried) => reopening = Some((k, tried)),
                        None => stored = Some(k),
                    }
                }
                let mut state = stored.as_ref().map(|k| k.state);
                match stored {
                    Some(k) if k.state == BuildState::Built => {
                        // Reuse (R2): published wherever its inputs are;
                        // once per plan, and not again where this
                        // repository holds it already (story 6.2 review
                        // F204).
                        if let rebuild::Place::Held(old) = &place {
                            if how.compared.is_none() && (!later || last) {
                                let replaced = if self.is_current(repo, &g, &key_linking_to).await?
                                {
                                    self.replace(repo, old, &k, &base, !later).await
                                } else {
                                    Ok(rebuild::Replaced::Later(None))
                                };
                                match replaced {
                                    Ok(rebuild::Replaced::Later(refusal)) => {
                                        later = true;
                                        // It will not do in time either.
                                        if last {
                                            ob.builds.extend(refusal);
                                        }
                                    }
                                    Ok(rebuild::Replaced::Denied(refusal)) => ob.build(refusal),
                                    Ok(rebuild::Replaced::Refused) => {
                                        state = Some(BuildState::Failed);
                                    }
                                    Ok(rebuild::Replaced::Done | rebuild::Replaced::Left) => {}
                                    Err(e) if *name != a.package.as_str() => {
                                        tracing::warn!(key = %key, code = %e.code, error = %e.message, "replacing a dependency's binary failed; planned without it");
                                        later = true;
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                        } else if matches!(place, rebuild::Place::Free)
                            && published.insert(key.clone())
                        {
                            match self.publish_key(&k).await {
                                Ok(_) => {}
                                // A dependency's reuse failing leaves the
                                // rest of the plan to run (review F210).
                                Err(e) if *name != a.package.as_str() => {
                                    tracing::warn!(key = %key, code = %e.code, error = %e.message, "publishing a dependency's binary failed; planned without it");
                                }
                                Err(e) => return Err(e),
                            }
                            // Refused, it turned failed (review F209).
                            state = self.store.build_key(&key).await?.map(|k| k.state);
                        }
                    }
                    Some(_) => {
                        tracing::info!(%key, "a failed build key is not built again until an input or its system requirements change");
                        // F516: a new version of anything it installs may
                        // need something else, so it plans this again.
                        if !self.own_requirements_only() {
                            for p in reached.iter().copied().filter(|p| watched.insert(*p)) {
                                ob.build(BuildWrite::WatchSince {
                                    repo: repo.id,
                                    package: p.to_owned(),
                                    decision: d.id,
                                    seen: repo.head_seq,
                                });
                            }
                        }
                    }
                    // Story 6.4: the repository serves an imported binary
                    // of the key's file: none is built for it here (the
                    // import saved the build); it counts as built for its
                    // dependants, whose dependencies install from source.
                    None if here(registry_eco_r::imported_filename(at.0, at.1, at.2, at.3))
                        && self.serves_imported(repo, at).await? =>
                    {
                        tracing::info!(repo = %repo.id, %key, package = %n.input.package, event = "build.import_skipped", "not built: the repository serves an imported binary");
                        keys.insert(name, (key, Some(BuildState::Built)));
                        continue;
                    }
                    None if matches!(place, rebuild::Place::Taken) => {
                        // Bytes that no rebuild replaces, or not now: built,
                        // it would not be served. It counts as built for its
                        // dependants: their dependencies install from source.
                        tracing::info!(repo = %repo.id, %key, package = %n.input.package, reason = if held_back == Some(true) { "fleet_not_finalized" } else { "not_replaceable" }, event = "build.rebuild_skipped", "not rebuilt: what holds the file name is not replaced now");
                        keys.insert(name, (key, Some(BuildState::Built)));
                        continue;
                    }
                    None => {
                        let mut waits: Vec<BuildDep> = Vec::new();
                        for p in &reached {
                            // A dependency in a cycle with this package is
                            // installed, never waited on (both would wait).
                            let Some((k, s)) = keys.get(*p) else {
                                continue;
                            };
                            if reaches.get(*p).is_some_and(|r| r.contains(*name)) {
                                continue;
                            }
                            if *s != Some(BuildState::Built) {
                                // A new version of a dependency not built
                                // (yet, or failed: R2 "until its inputs
                                // change") plans this again.
                                watch(&mut ob, p);
                                let x = &g.nodes[*p].input;
                                waits.push(BuildDep {
                                    cache_key: k.clone(),
                                    package: x.package.clone(),
                                    version: x.version.clone(),
                                });
                            }
                        }
                        let needs = sys.packages.clone();
                        let payload = BuildPayload {
                            cache_key: key.clone(),
                            target: t.name.clone(),
                            r_minor: minor.clone(),
                            image: image.reference.clone(),
                            image_digest: image.digest.clone(),
                            source: n.input.clone(),
                            deps: inputs,
                            unresolved: Vec::new(),
                            linking_to: key_linking_to
                                .iter()
                                .map(|(l, (v, _))| (l.clone(), v.clone()))
                                .collect(),
                            sysreqs: sys,
                            cpus: Some(self.cfg.cpus),
                        };
                        let mut payload = serde_json::to_value(&payload).map_err(|e| {
                            Error::new(RegistryCode::StoreUnavailable, e.to_string())
                        })?;
                        home.seal(&mut payload);
                        if self.blocked_already(&key, &waits, &keys).await? {
                            // Planned again with the same failed
                            // dependency (the daily ranking): left dead as
                            // it was (story 6.2 review F241).
                            keys.insert(
                                name,
                                (
                                    key,
                                    if served {
                                        Some(BuildState::Built)
                                    } else {
                                        state
                                    },
                                ),
                            );
                            continue;
                        }
                        let parked = !waits.is_empty();
                        let mut job = build_job(
                            &key,
                            digest,
                            &t.pool,
                            &capability(&t.name, minor, &image.digest),
                            payload.clone(),
                            self.cfg.timeout_ms,
                            tier.priority()
                                .max(floor.unwrap_or(i64::MIN))
                                // The plan of another repository's rebuild
                                // may ask for one of each binary that a
                                // quarantine holds: inside the budget, as
                                // the quarantine's own plan does (7B-F792).
                                // A client's demand says its own band.
                                .max(if detour && only.is_some() && floor.is_none() {
                                    priority::BUILD_BACKLOG
                                } else {
                                    i64::MIN
                                })
                                .max(if served {
                                    priority::BUILD_REBUILD
                                } else {
                                    i64::MIN
                                }),
                            parked,
                        );
                        if let Some((k, tried)) = reopening {
                            let was = k.failure.as_ref().unwrap_or(&Value::Null);
                            tracing::info!(%key, package = %k.package, version = %k.version, target = %k.target, r_minor = %k.r_minor, class = was["class"].as_str().unwrap_or(""), rule = was["rule"].as_str().unwrap_or(""), log = was["log"]["digest"].as_str().unwrap_or(""), failed_with = ?tried, packages = ?needs, event = "build.failure_reopened", "a failed build is built again: its system requirements are none it failed with");
                            ob.build(BuildWrite::Reopen {
                                cache_key: key.clone(),
                                failed_at: k.updated_at,
                                fingerprint: requirements::fingerprint(
                                    tried.iter().map(String::as_str),
                                ),
                                job: Box::new(job.clone()),
                            });
                        } else if *name != a.package.as_str() {
                            // Dead for infrastructure it keeps its own
                            // retries, however many plans need it: what
                            // waits for it is blocked, and planned again
                            // with the retry (scheduling.retry). It is
                            // raised to this plan's band all the same.
                            job.dedupe = Dedupe::RearmOnPlanDead;
                        }
                        ob.job(job);
                        // Always: a job parked by an earlier plan is
                        // released (or blocked) by this one's view.
                        ob.build(BuildWrite::Wait {
                            cache_key: key.clone(),
                            deps: waits,
                            payload,
                        });
                    }
                }
                if served && state.is_none() {
                    state = Some(BuildState::Built);
                }
                keys.insert(name, (key, state));
            }
        }
        if later {
            let only = only.as_ref().map(|(t, m)| (t.as_str(), m.as_str()));
            match build_later_job(repo.id, d.id, floor, only, tries + 1, self.clock.now()) {
                Some(j) => {
                    ob.job(j);
                }
                None => {
                    tracing::warn!(repo = %repo.id, package = %a.package, version = %a.version, tries, event = "build.rebuild_given_up", "a rebuild could not replace a binary several times in a row; the source's next plan tries again");
                }
            }
        }
        Ok(ob)
    }

    /// Whether the release `repo` holds a binary of `a` that `wants` names.
    async fn holds_release_binary(
        &self,
        repo: &Repository,
        a: &registry_store::Artifact,
        wants: &BTreeMap<(String, String), Tier>,
    ) -> Result<bool> {
        if Home::of(repo).is_none_or(|h| h.family() == Family::Cran) {
            return Ok(false);
        }
        for (target, minor) in wants.keys() {
            if self
                .holds_binary(repo, (&a.package, &a.version, target, minor))
                .await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `repo` offers the versions of `linking_to` that the graph `g`
    /// was read with, so that a key made of them is the wanted one still.
    /// Asked once the binary to replace is read: a plan of a version
    /// published later replaces that one first, and the write finds it moved.
    async fn is_current(
        &self,
        repo: &Repository,
        g: &Graph,
        linking_to: &key::LinkingTo,
    ) -> Result<bool> {
        for name in linking_to.keys() {
            let Some(read) = g.nodes.get(name) else {
                continue;
            };
            let now = self.newest_source(repo, name).await?;
            if now.is_none_or(|(i, _)| i.digest != read.input.digest) {
                tracing::info!(repo = %repo.id, package = %name, "a dependency was published while this plan ran; it replaces nothing by the one before");
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether the failed key `k` is built again now that its build would
    /// be sent `packages` (ruling F514): when that list (as a set) is none
    /// the key failed with, the last attempt's or an earlier one's
    /// (`build_reopens`), whatever the failure's class. Returns the last
    /// attempt's list. Each time adds a list that is never
    /// tried again, so the attempts are bounded. A key that has a binary
    /// built: it was refused where it was published, and no list helps.
    async fn reopens(&self, k: &BuildKey, packages: &[String]) -> Result<Option<Vec<String>>> {
        if k.binary.is_some() || self.own_requirements_only() {
            return Ok(None);
        }
        let recorded = k
            .failure
            .as_ref()
            .and_then(|f| requirements::list_of(&f["sysreqs"]));
        let tried = match (recorded, k.job_id) {
            (Some(f), _) => f,
            // Recorded by a node of an earlier release: its job's payload
            // is what ran.
            (None, Some(id)) => self
                .store
                .job(id)
                .await?
                .and_then(|j| requirements::list_of(&j.payload["sysreqs"]))
                .unwrap_or_default(),
            (None, None) => Vec::new(),
        };
        let now = requirements::fingerprint(packages.iter().map(String::as_str));
        if now == requirements::fingerprint(tried.iter().map(String::as_str)) {
            return Ok(None);
        }
        let earlier = self.store.build_reopens(&k.cache_key).await?;
        Ok((!earlier.iter().any(|r| r.fingerprint == now)).then_some(tried))
    }

    /// Whether `repo` holds `k`'s binary file already (any state: a file
    /// name keeps its first binary, INV-3).
    async fn holds_binary(
        &self,
        repo: &Repository,
        (package, version, target, minor): (&str, &str, &str, &str),
    ) -> Result<bool> {
        let Some(home) = Home::of(repo) else {
            return Ok(false);
        };
        let file = home.binary_filename(package, version, target, minor);
        Ok(self
            .store
            .current_decision_for_file(repo.id, package, version, &file)
            .await?
            .is_some())
    }

    /// Whether the build job of `key` is dead, blocked by one of the
    /// failed keys among `waits` (story 6.2 review F241).
    async fn blocked_already(
        &self,
        key: &str,
        waits: &[BuildDep],
        keys: &HashMap<&str, (String, Option<BuildState>)>,
    ) -> Result<bool> {
        let failed: HashSet<&str> = keys
            .values()
            .filter(|(_, s)| *s == Some(BuildState::Failed))
            .map(|(k, _)| k.as_str())
            .collect();
        if !waits.iter().any(|w| failed.contains(w.cache_key.as_str())) {
            return Ok(false);
        }
        let Some(j) = self
            .store
            .job_by_key(registry_types::event::kind::BUILD, key)
            .await?
        else {
            return Ok(false);
        };
        Ok(j.state == JobState::Dead
            && j.result.as_ref().is_some_and(|r| {
                r["blocked_by"]["cache_key"]
                    .as_str()
                    .is_some_and(|b| failed.contains(b))
            }))
    }

    /// `build.demand` (story 6.2, tier 2): a client fell back to the source
    /// of `package` `version` in a repository that gets binaries where it
    /// wanted the binary of (target, R minor). Records the on-demand
    /// request and plans the source when it is published (else its
    /// publication does, or, published before the request is committed, the
    /// job queued with it).
    pub async fn demand(&self, job: &Job) -> Result<Outbox> {
        let mut ob = Outbox::new();
        let text = |k: &str| job.payload[k].as_str().unwrap_or_default().to_owned();
        let (package, version, target, minor) = (
            text("package"),
            text("version"),
            text("target"),
            text("r_minor"),
        );
        let Some(repo_id) = text("repo_id").parse::<RepoId>().ok() else {
            tracing::warn!(job = %job.id, "build.demand without a repository");
            return Ok(ob);
        };
        // Story 6.2 review F236: a request names one version; `*` is the
        // ranking's (the newest), never a client's.
        if package.is_empty() || version.is_empty() || version == ANY_VERSION {
            tracing::warn!(job = %job.id, %package, %version, "build.demand without a package version");
            return Ok(ob);
        }
        let cran = |r: &Repository| hosts_builds(r) && r.repo_type == CRAN;
        let Some(repo) = self.store.repository(repo_id).await?.filter(cran) else {
            return Ok(ob);
        };
        if self
            .cfg
            .in_scope(Family::Cran, &target, &minor, Some(Tier::OnDemand))
            .is_none()
        {
            tracing::info!(%target, %minor, %package, "a binary was wanted for a target or R minor this installation does not build");
            return Ok(ob);
        }
        ob.build(BuildWrite::Request(BuildRequest {
            repo: repo.id,
            package: package.clone(),
            version: version.clone(),
            target: target.clone(),
            r_minor: minor.clone(),
            tier: Tier::OnDemand.as_str().to_owned(),
        }));
        let filename = source_filename(&package, &version);
        if let Some(d) = self
            .store
            .current_decision_for_file(repo.id, &package, &version, &filename)
            .await?
            && let Some((d, repo, a)) = self.published_source(d.id).await?
        {
            let at = (target, minor);
            let wants = BTreeMap::from([(at.clone(), Tier::OnDemand)]);
            // What comes back of it asks for this alone too, and in this
            // band: the tier that wants it otherwise may have a better one.
            let mut how = Planning {
                floor: Some(Tier::OnDemand.priority()),
                only: Some(at),
                requested: Some(0),
                room: Some(SCOPE_RUN_BUILDS),
                full: Full::Write,
                ..Planning::default()
            };
            ob.extend(self.plan_keys(&repo, &d, &a, wants, &mut how).await?);
        } else {
            ob.job(build_requested_job(repo.id, Some(&package)));
        }
        Ok(ob)
    }

    /// `build.rank` (story 6.2, tier 3): a proxy's `ranked_top` most
    /// downloaded packages over the last 30 days once 30 days of downloads
    /// exist, before that the type's top list (a cranlogs export) when
    /// configured, else the downloads so far. Each gets ranked requests
    /// for its OQ-3 window on every target and is planned (with its
    /// closure, at the ranked band); one the proxy does not hold yet is
    /// fetched (at most `ranked_prefetch` a run) and planned when it is
    /// published: by its publication, or, when it is published while this
    /// ranking runs (its publication saw no request yet), by the one job
    /// queued with the requests. With `ranked_source = "top_list"` the top list always
    /// ranks, and one that cannot be read fails the job before any prune
    /// (story 6.3 review F421).
    pub async fn rank(&self, job: &Job) -> Result<Outbox> {
        let mut ob = Outbox::new();
        if !self.cfg.policy.contains(&Tier::Ranked) || !self.cfg.builds() {
            return Ok(ob);
        }
        let Some(repo) = job.payload["repo_id"]
            .as_str()
            .and_then(|s| s.parse::<RepoId>().ok())
        else {
            return Ok(ob);
        };
        let Some(repo) = self
            .store
            .repository(repo)
            .await?
            .filter(|r| hosts_builds(r) && r.kind == RepoKind::Proxy)
        else {
            return Ok(ob);
        };
        let (names, source) = self.ranking(&repo).await?;
        let ranked = names.len();
        tracing::info!(repo = %repo.id, source, ranked, "build ranking");
        let mut missing = Vec::new();
        // Whether a request is of a source not read as published.
        let mut unplanned = false;
        for name in names {
            let held = self.newest_source(&repo, &name).await?;
            let (version, minors) = match &held {
                Some((input, _)) => {
                    let d = self
                        .store
                        .current_decision_for_file(repo.id, &name, &input.version, &input.filename)
                        .await?;
                    match d {
                        Some(d) => self.published_source(d.id).await?,
                        None => None,
                    }
                    .map_or_else(
                        // Held, but not published now (being decided again,
                        // or quarantined since the read): wanted all the
                        // same, and planned when it is published.
                        || {
                            unplanned = true;
                            (
                                ANY_VERSION.to_owned(),
                                self.cfg.releases.window(self.clock.now()),
                            )
                        },
                        |(d, _, a)| {
                            ob.job(build_replan_job(repo.id, d.id));
                            (
                                input.version.clone(),
                                self.cfg.releases.window(a.created_at),
                            )
                        },
                    )
                }
                None => {
                    unplanned = true;
                    missing.push(name.clone());
                    (
                        ANY_VERSION.to_owned(),
                        self.cfg.releases.window(self.clock.now()),
                    )
                }
            };
            for s in self.cfg.scope() {
                if minors.iter().any(|m| m == s.r_minor) {
                    ob.build(BuildWrite::Request(BuildRequest {
                        repo: repo.id,
                        package: name.clone(),
                        version: version.clone(),
                        target: s.target.name.clone(),
                        r_minor: s.r_minor.to_owned(),
                        tier: Tier::Ranked.as_str().to_owned(),
                    }));
                }
            }
        }
        if unplanned {
            ob.job(build_requested_job(repo.id, None));
        }
        // Story 6.2 review F232: a package no longer ranked is no longer
        // wanted at the ranked band.
        ob.build(BuildWrite::PruneRequests {
            repo: repo.id,
            tier: Tier::Ranked.as_str().to_owned(),
            before: self.clock.now(),
            scope: self
                .cfg
                .scope()
                .map(|s| (s.target.name.clone(), s.r_minor.to_owned()))
                .collect(),
        });
        // Story 6.2 review F206: a bounded round, as a plan's; the next
        // day's ranking (and each publication's plan) takes the next. The
        // bound is the operator's (story 6.3 review F421: a reference run
        // fetches its top 5,000 in a day, not in 50).
        let prefetch = usize::try_from(self.cfg.ranked_prefetch).unwrap_or(usize::MAX);
        let fetched = missing.len().min(prefetch);
        if fetched > 0 {
            ob.extend(
                self.repos
                    .prefetch_sources(&repo, &missing[..fetched])
                    .await?,
            );
        }
        // Story 6.2 review F240: what 6.3's coverage report reads.
        ob.result = Some(json!({
            "source": source,
            "ranked": ranked,
            "missing": missing.len(),
            "fetched": fetched,
        }));
        Ok(ob)
    }

    /// The ranking of `repo` and where it came from (`downloads` or
    /// `top_list`). With `[build] ranked_source = "top_list"` (story 6.3
    /// review F421) the top list always ranks; when it is missing,
    /// unreadable or names no package this fails (the job with it), never
    /// falling back to downloads: the prune after a ranking would drop
    /// every ranked request on one bad read.
    async fn ranking(&self, repo: &Repository) -> Result<(Vec<String>, &'static str)> {
        let now = self.clock.now();
        let since = now - RANKING_WINDOW_MS;
        let top = usize::try_from(self.cfg.ranked_top).unwrap_or(usize::MAX);
        if self.cfg.ranked_source == RankedSource::TopList {
            let list = self.repos.required_top_ranking(repo).await?;
            return Ok((list.into_iter().take(top).collect(), "top_list"));
        }
        let full = self
            .store
            .first_download(repo.id)
            .await?
            .is_some_and(|first| first <= since);
        if !full && let Some(list) = self.repos.top_ranking(repo).await? {
            return Ok((list.into_iter().take(top).collect(), "top_list"));
        }
        let day = registry_types::time::utc_date(since);
        let ranked = self
            .store
            .download_ranking(
                repo.id,
                &repo.repo_type,
                &day,
                since,
                i64::try_from(top).unwrap_or(i64::MAX),
            )
            .await?;
        Ok((ranked.into_iter().map(|(p, _)| p).collect(), "downloads"))
    }

    /// The newest published source of `package` in `repo`.
    async fn newest_source(
        &self,
        repo: &Repository,
        package: &str,
    ) -> Result<Option<(BuildInput, Value)>> {
        let Some(home) = Home::of(repo) else {
            return Ok(None);
        };
        let files = self.store.open_member_files(repo.id, package).await?;
        Ok(files
            .into_iter()
            .filter(|f| {
                let m = &f.membership;
                !m.yanked && home.is_source(&m.package, &m.version, &m.filename)
            })
            .max_by(|a, b| compare_r_versions(&a.membership.version, &b.membership.version))
            .map(|f| {
                let m = f.membership;
                (
                    BuildInput {
                        // The runner's name for it: no release tree.
                        filename: source_filename(&m.package, &m.version),
                        package: m.package,
                        version: m.version,
                        digest: f.digest.to_string(),
                        size: u64::try_from(f.size).unwrap_or(0),
                        blob_url: None,
                    },
                    f.facts,
                )
            }))
    }

    /// The dependency graph of `a` among `repo`'s published sources (the
    /// newest non-yanked version of each name; base and recommended
    /// packages excluded), its install order and the names the repository
    /// holds no source of. At most [`MAX_CLOSURE`] packages: the rest are
    /// unresolved.
    async fn graph(&self, repo: &Repository, a: &registry_store::Artifact) -> Result<Graph> {
        let root_facts = a.facts.clone();
        let root_needs = deps::needed(&root_facts["extra"]["description"]);
        let walked = deps::walk(
            &a.package,
            &root_needs,
            MAX_CLOSURE,
            |name: String| async move {
                Ok::<_, Error>(
                    self.newest_source(repo, &name)
                        .await?
                        .map(|(input, facts)| {
                            let n = deps::needed(&facts["extra"]["description"]);
                            (Node { input, facts }, n)
                        }),
                )
            },
        )
        .await?;
        let mut needs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
        for (name, (node, n)) in walked.found {
            needs.insert(name.clone(), n);
            nodes.insert(name, node);
        }
        let cut = walked.cut;
        let (order, unresolved) = deps::install_order(&a.package, &root_needs, &needs);
        let unresolved: Vec<String> = unresolved
            .into_iter()
            .filter(|n| !cut.contains(n))
            .collect();
        needs.insert(a.package.clone(), root_needs);
        nodes.insert(
            a.package.clone(),
            Node {
                input: BuildInput {
                    package: a.package.clone(),
                    version: a.version.clone(),
                    filename: source_filename(&a.package, &a.version),
                    digest: a.digest.to_string(),
                    size: u64::try_from(a.size).unwrap_or(0),
                    blob_url: None,
                },
                facts: root_facts,
            },
        );
        Ok(Graph {
            nodes,
            needs,
            order,
            unresolved,
            cut: cut.into_iter().collect(),
        })
    }

    /// Publishes a built key's binary into every active hosted or proxy
    /// repository of the key's home (the `cran` ones, or one Bioconductor
    /// release's: [`Home::takes`]) whose current decision of the source is
    /// `published`, under the home's binary name, derived from that
    /// decision. A binary the repository type refuses turns the key
    /// `failed`. Returns how many repositories hold it now.
    pub async fn publish_key(&self, k: &BuildKey) -> Result<usize> {
        let (Some((binary, _)), BuildState::Built) = (k.binary, k.state) else {
            return Ok(0);
        };
        // Only where every dependency the binary was built with is
        // published too (story 6.1 review F91): elsewhere the repository
        // serves the source.
        let deps = rebuild::built_with(k);
        let (publishable, refused) = self
            .publishable(&k.cache_key, k.source_digest, &deps)
            .await?;
        for repo in refused {
            tracing::info!(key = %k.cache_key, %repo, event = "build.reuse_refused", "a dependency the binary was built with is not published in this repository; it serves the source");
        }
        let mut held = 0;
        for (d, repo) in publishable {
            let Some(home) =
                Home::of(&repo).filter(|h| h.is_built(&k.package, &k.version, &d.filename))
            else {
                continue;
            };
            let filename = home.binary_filename(&k.package, &k.version, &k.target, &k.r_minor);
            match self
                .repos
                .ingest_derived(&repo, &d, binary, (&k.package, &k.version, &filename))
                .await
            {
                Ok(d) if d.state == DecisionState::Published => held += 1,
                // What is known of the bytes keeps them out of membership
                // there (or did when they were published before).
                Ok(d) => {
                    tracing::warn!(key = %k.cache_key, repo = %repo.id, state = %d.state.as_str(), reason = d.reason.as_deref(), "a built binary is not served here: its decision is not published");
                }
                // Refused by the repository type, or larger than any
                // repository takes (`limits.max_upload`; story 6.1 review
                // F68): it never will be published, so the key is failed.
                Err(e)
                    if matches!(
                        e.code,
                        RegistryCode::ArtifactInvalid | RegistryCode::RequestTooLarge
                    ) =>
                {
                    self.refuse_binary(k, &e).await?;
                    return Ok(held);
                }
                // The source left `published` meanwhile, or another file
                // holds the name: nothing to publish there.
                Err(e)
                    if matches!(
                        e.code,
                        RegistryCode::LifecycleInvalidTransition
                            | RegistryCode::ArtifactVersionExists
                    ) =>
                {
                    // Another binary's: the re-plan replaces it if this one
                    // is wanted (story 6.7).
                    tracing::info!(key = %k.cache_key, repo = %repo.id, code = %e.code, "a built binary was not published here");
                }
                Err(e) => return Err(e),
            }
        }
        Ok(held)
    }

    /// Publishes the built binaries left `staged` for [`STAGED_FOR_MS`] (a
    /// publication cut off, or whose verdicts kept changing: the planner
    /// takes the file as there), `limit` after `after`: their keys' binaries
    /// are published as by [`Self::publish_key`]. One that cannot be (its
    /// source or a dependency is not published, its key is gone) is said in
    /// the log at every pass. Returns how many went on and where the next
    /// page starts (`None`: from the beginning).
    pub async fn resume_staged(
        &self,
        after: Option<DecisionId>,
        limit: i64,
    ) -> Result<(usize, Option<DecisionId>)> {
        let before = self.clock.now().saturating_sub(STAGED_FOR_MS);
        let page = self.store.staged_derived(before, after, limit).await?;
        let mut resumed = 0;
        for (d, digest) in &page {
            let done = match self
                .build_of_binary(d.repo_id, &d.filename, *digest)
                .await?
            {
                Some(k) => self.publish_key(&k).await.map(drop),
                None => Ok(()),
            };
            let now = self.store.decision(d.id).await?;
            if now.is_some_and(|n| n.state != DecisionState::Staged) {
                resumed += 1;
            } else {
                tracing::warn!(decision = %d.id, repo = %d.repo_id, package = %d.package, filename = %d.filename, error = done.err().map(|e| e.message.to_string()), event = "build.binary_unpublished", "a built binary is still staged: clients get the source");
            }
        }
        let full = i64::try_from(page.len()).is_ok_and(|n| n >= limit);
        Ok((resumed, page.last().map(|(d, _)| d.id).filter(|_| full)))
    }

    /// The active repositories that take a binary of `cache_key`
    /// ([`Home::takes`]) whose current decision of
    /// `source` is `published` and in which every one of `deps` has a
    /// current `published` decision too (with that decision), and the
    /// repositories where the source is published but a dependency is not
    /// (story 6.1 review F69, F91).
    pub async fn publishable(
        &self,
        cache_key: &str,
        source: Digest,
        deps: &[Digest],
    ) -> Result<(Vec<(Decision, Repository)>, Vec<RepoId>)> {
        let mut with_deps: Option<HashSet<RepoId>> = None;
        for dep in deps {
            let here: HashSet<RepoId> = self
                .store
                .current_for_digest(*dep)
                .await?
                .into_iter()
                .filter(|(d, _)| d.state == DecisionState::Published)
                .map(|(d, _)| d.repo_id)
                .collect();
            with_deps = Some(match with_deps {
                None => here,
                Some(all) => all.intersection(&here).copied().collect(),
            });
        }
        let (mut ok, mut refused) = (Vec::new(), Vec::new());
        for (d, _) in self.store.current_for_digest(source).await? {
            if d.state != DecisionState::Published || d.derived_from.is_some() {
                continue;
            }
            let Some(repo) = self.store.repository(d.repo_id).await? else {
                continue;
            };
            if !hosts_builds(&repo) || !Home::of(&repo).is_some_and(|h| h.takes(cache_key)) {
                continue;
            }
            if with_deps.as_ref().is_some_and(|w| !w.contains(&repo.id)) {
                refused.push(repo.id);
            } else {
                ok.push((d, repo));
            }
        }
        Ok((ok, refused))
    }

    /// The inputs of a build job no repository could publish its binary
    /// with (the source's or a dependency's decision was quarantined or
    /// left `published` while the job waited; story 6.1 review F69): the
    /// digests of the inputs not published where the source is, or `None`
    /// when some repository has them all.
    pub async fn unpublished_inputs(&self, job: &Job) -> Result<Option<Vec<String>>> {
        let Ok(p) = serde_json::from_value::<BuildPayload>(home::payload(job)) else {
            return Ok(None);
        };
        let Ok(source) = p.source.digest.parse::<Digest>() else {
            return Ok(None);
        };
        let deps: Vec<Digest> = p
            .deps
            .iter()
            .filter_map(|d| d.digest.parse().ok())
            .collect();
        let (ok, refused) = self
            .publishable(&job.idempotency_key, source, &deps)
            .await?;
        if !ok.is_empty() {
            return Ok(None);
        }
        if refused.is_empty() {
            return Ok(Some(vec![p.source.digest]));
        }
        let mut missing = Vec::new();
        for (dep, text) in deps.iter().zip(p.deps.iter().map(|d| &d.digest)) {
            let here: HashSet<RepoId> = self
                .store
                .current_for_digest(*dep)
                .await?
                .into_iter()
                .filter(|(d, _)| d.state == DecisionState::Published)
                .map(|(d, _)| d.repo_id)
                .collect();
            if refused.iter().any(|r| !here.contains(r)) {
                missing.push(text.clone());
            }
        }
        Ok(Some(missing))
    }

    /// A `build.plan` for each current published decision of `source` in a
    /// repository that gets binaries: planned again with a fresh closure.
    pub async fn replan(&self, source: Digest) -> Result<Outbox> {
        let mut ob = Outbox::new();
        for (d, _) in self.store.current_for_digest(source).await? {
            if d.state != DecisionState::Published || d.derived_from.is_some() {
                continue;
            }
            if let Some(repo) = self.store.repository(d.repo_id).await?
                && hosts_builds(&repo)
            {
                ob.job(build_replan_job(repo.id, d.id));
            }
        }
        Ok(ob)
    }

    /// As [`Self::replan`], of the builds of `source` among `blocked` only,
    /// each in the band its job has.
    async fn replan_blocked(
        &self,
        source: Digest,
        blocked: &[&registry_store::BuildSubject],
    ) -> Result<Outbox> {
        let mut at: Vec<Blocked> = Vec::new();
        for s in blocked.iter().filter(|s| s.subject_digest == Some(source)) {
            if let Some(j) = self.store.job_by_key(kind::BUILD, &s.cache_key).await? {
                at.push(Blocked {
                    target: s.target.clone(),
                    r_minor: s.r_minor.clone(),
                    priority: j.priority,
                });
            }
        }
        at.sort();
        let at = serde_json::to_value(at)
            .map_err(|e| Error::new(RegistryCode::StoreUnavailable, e.to_string()))?;
        let mut ob = self.replan(source).await?;
        for j in &mut ob.jobs {
            // A key of its own: a re-plan of every want queued beside it is
            // not narrowed to these.
            j.idempotency_key.push_str(":blocked");
            j.payload["blocked"] = at.clone();
        }
        Ok(ob)
    }

    /// The plans that a binary of `source` just built for `target` and
    /// `minor` brings, for these alone (story 6.7): the key may no longer be
    /// the wanted one (a dependency published meanwhile), or its file name
    /// is another binary's, which only a plan replaces.
    async fn plans_of_built(
        &self,
        cache_key: &str,
        source: Digest,
        target: &str,
        minor: &str,
    ) -> Result<Outbox> {
        let mut ob = Outbox::new();
        for (d, _) in self.store.current_for_digest(source).await? {
            if d.state == DecisionState::Published
                && d.derived_from.is_none()
                && let Some(repo) = self.store.repository(d.repo_id).await?
                && hosts_builds(&repo)
                && Home::of(&repo).is_some_and(|h| h.takes(cache_key))
            {
                ob.job(build_built_job(repo.id, d.id, target, minor));
            }
        }
        Ok(ob)
    }

    /// The job as the holder of `fencing` may use it: a leased `build` job
    /// whose lease has not run out.
    fn held(&self, job: &Job, fencing: i64) -> Result<()> {
        if job.kind != registry_types::event::kind::BUILD {
            return Err(Error::new(
                RegistryCode::JobsNotFound,
                "only build jobs take outputs",
            ));
        }
        let valid = job.state == JobState::Leased
            && job.fencing == fencing
            && job.lease_expires_at.is_some_and(|e| e > self.clock.now());
        if valid { Ok(()) } else { Err(lease_lost(job)) }
    }

    /// `PUT /jobs/{id}/outputs`: stores what the job's lease holder
    /// uploads (at most `build.max_output` bytes) and records it as the
    /// job's.
    pub async fn put_output(
        &self,
        job: &Job,
        fencing: i64,
        body: registry_repo::ByteStream,
    ) -> Result<Output> {
        self.held(job, fencing)?;
        let blob = self.repos.put_output(body, self.cfg.max_output).await?;
        let size = i64::try_from(blob.size()).unwrap_or(i64::MAX);
        // The lease is checked again where the output is recorded: the
        // upload may have outlived it (story 6.1 review F59).
        let now = self.clock.now();
        self.store
            .put_job_output(
                job.id,
                fencing,
                &Blob {
                    digest: blob.digest(),
                    size,
                    created_at: now,
                },
                now,
            )
            .await?;
        Ok(Output {
            digest: blob.digest().to_string(),
            size: blob.size(),
        })
    }

    /// Whether `out` was uploaded for `job`, with that size.
    async fn uploaded(&self, job: &Job, out: &Output, field: &str) -> Result<Digest> {
        let digest: Digest = out
            .digest
            .parse()
            .map_err(|_| result_invalid(field, "not a sha256 digest"))?;
        match self.store.job_output(job.id, digest).await? {
            Some(size) if u64::try_from(size).ok() == Some(out.size) => Ok(digest),
            _ => Err(result_invalid(field, "not an output uploaded for this job")),
        }
    }

    /// Story 6.5: the platform the runner's engine ran, for a built and a
    /// failed result alike, must be the target's. A disagreement is the
    /// runner's fault, never the package's: refused before the key is
    /// recorded, so it is no failed key (code review 6.5 E3).
    fn fits_target(&self, job: &Job, p: &BuildPayload, engine: Option<&str>) -> Result<()> {
        let arch = p.target.rsplit('-').next().unwrap_or("");
        engine_fits(engine, arch)
            .map_err(|problem| wrong_platform(job, "provenance.engine", &problem))
    }

    /// A `build` job's `outcome: done` result (build-job.yaml
    /// `BuildResult`), checked against its job: the cache key, outputs
    /// this job uploaded, and a provenance naming the job's image and
    /// source. The key is recorded (the first result wins) and a built one
    /// is published.
    pub async fn accept(
        &self,
        job: &Job,
        fencing: i64,
        result: Option<&Value>,
    ) -> Result<Accepted> {
        let raw = result.ok_or_else(|| result_invalid("result", "required"))?;
        let r: BuildResult = serde_path_to_error::deserialize(raw)
            .map_err(|e| result_invalid(&e.path().to_string(), &e.inner().to_string()))?;
        let p: BuildPayload = serde_json::from_value(home::payload(job)).map_err(|e| {
            Error::new(
                RegistryCode::StoreUnavailable,
                format!("a stored build payload: {e}"),
            )
        })?;
        if r.cache_key != p.cache_key || r.cache_key != job.idempotency_key {
            return Err(result_invalid("cache_key", "not this job's"));
        }
        self.uploaded(job, &r.log, "log").await?;
        let source: Digest = p.source.digest.parse().map_err(|_| {
            Error::new(
                RegistryCode::StoreUnavailable,
                "a stored build payload's digest",
            )
        })?;
        let now = self.clock.now();
        let mut key = BuildKey {
            cache_key: p.cache_key.clone(),
            source_digest: source,
            package: p.source.package.clone(),
            version: p.source.version.clone(),
            target: p.target.clone(),
            r_minor: p.r_minor.clone(),
            image_digest: p.image_digest.clone(),
            state: BuildState::Failed,
            binary: None,
            provenance: None,
            failure: None,
            job_id: Some(job.id),
            created_at: now,
            updated_at: now,
        };
        match r.status {
            BuildStatus::Built => {
                let bin = r
                    .binary
                    .as_ref()
                    .ok_or_else(|| result_invalid("binary", "required"))?;
                let digest = self.uploaded(job, bin, "binary").await?;
                let prov = r
                    .provenance
                    .as_ref()
                    .ok_or_else(|| result_invalid("provenance", "required"))?;
                let checks = [
                    ("provenance.cache_key", prov.cache_key == p.cache_key),
                    (
                        "provenance.image_digest",
                        prov.image_digest == p.image_digest,
                    ),
                    ("provenance.r_minor", prov.r_minor == p.r_minor),
                    ("provenance.target", prov.target == p.target),
                    (
                        "provenance.source_digest",
                        prov.source_digest == p.source.digest,
                    ),
                    ("provenance.log", prov.log == r.log),
                    (
                        "provenance.r_version",
                        prov.r_version
                            .split('.')
                            .take(2)
                            .collect::<Vec<_>>()
                            .join(".")
                            == p.r_minor,
                    ),
                    ("provenance.image", prov.image == p.image),
                    // The image ID, its date and the installed versions
                    // are the runner's report (F71).
                    (
                        "provenance.sysreqs",
                        prov.sysreqs.resolved() == p.sysreqs.resolved(),
                    ),
                    ("provenance.linking_to", prov.linking_to == p.linking_to),
                    (
                        "provenance.deps",
                        prov.deps.len() == p.deps.len()
                            && prov.deps.iter().zip(&p.deps).all(|(a, b)| {
                                a.package == b.package
                                    && a.version == b.version
                                    && a.digest == b.digest
                            }),
                    ),
                ];
                if let Some((field, _)) = checks.iter().find(|(_, ok)| !ok) {
                    return Err(result_invalid(field, "does not match the job"));
                }
                self.fits_target(job, &p, Some(&prov.engine))?;
                // Nor may the binary's own platform disagree.
                let platform = self
                    .repos
                    .read_output(digest, |a| {
                        registry_eco_r::binary_platform(&p.source.package, &p.source.version, a)
                    })
                    .await?
                    .flatten();
                if let Some(platform) = platform
                    && !registry_eco_r::platform_fits(&p.target, &platform)
                {
                    return Err(wrong_platform(
                        job,
                        "binary",
                        &format!("built for `{platform}`, the target is {}", p.target),
                    ));
                }
                key.state = BuildState::Built;
                key.binary = Some((digest, i64::try_from(bin.size).unwrap_or(i64::MAX)));
                key.provenance = Some(serde_json::to_value(prov).unwrap_or(Value::Null));
            }
            BuildStatus::Failed => {
                let f = r
                    .failure
                    .as_ref()
                    .ok_or_else(|| result_invalid("failure", "required"))?;
                // Of a failure's provenance only the engine is read.
                self.fits_target(job, &p, r.provenance.as_ref().map(|x| x.engine.as_str()))?;
                key.failure = Some(json!({
                    "class": f.class.as_str(),
                    "message": f.message,
                    // Story 6.3: the runner's classification rule.
                    "rule": f.rule,
                    "log": { "digest": r.log.digest, "size": r.log.size },
                }));
                // F514: what the build was sent, compared when it is
                // planned again.
                if !self.own_requirements_only()
                    && let Some(f) = key.failure.as_mut()
                {
                    f["sysreqs"] = json!({
                        "rules_version": p.sysreqs.rules_version,
                        "packages": p.sysreqs.packages,
                    });
                }
            }
        }
        // Inputs quarantined (or no longer published) while the build ran:
        // nothing is recorded or published (story 6.1 review F69).
        if let Some(digests) = self.unpublished_inputs(job).await? {
            return Ok(Accepted::InputsUnpublished(digests));
        }
        // Written only while this job's lease is held under `fencing`, in
        // the writing transaction (story 6.1 review F59).
        // With the plans that follow, so none is lost between the two.
        let plans = if key.state == BuildState::Built {
            self.plans_of_built(&key.cache_key, source, &key.target, &key.r_minor)
                .await?
        } else {
            Outbox::new()
        };
        let stored = self
            .store
            .record_build_key(&key, fencing, plans, now)
            .await?;
        if stored.state == BuildState::Built {
            self.publish_key(&stored).await?;
        }
        Ok(Accepted::Complete(
            serde_json::to_value(&r).unwrap_or(Value::Null),
        ))
    }

    /// Story 6.3 (R8): the failed builds of `target` (all when `None`),
    /// with their triage, by cache key.
    pub async fn failures(&self, target: Option<&str>) -> Result<Vec<failure::Failure>> {
        let subjects = self.store.build_subjects(target).await?;
        let triages = self.store.build_triages(target).await?;
        Ok(failure::failures(&subjects, &triages, &|s| {
            self.on_current_image(s)
        }))
    }

    /// The failure of build job `id` as it is now, if it is one.
    pub async fn failure(&self, id: registry_types::id::JobId) -> Result<Option<failure::Failure>> {
        let Some(s) = self.store.build_subject_of_job(id).await? else {
            return Ok(None);
        };
        // Its package's other builds on the target say whether a newer
        // version supersedes it.
        let mut subjects = self.store.build_subjects(Some(&s.target)).await?;
        subjects.retain(|x| x.package == s.package && x.r_minor == s.r_minor);
        let triages = self.store.build_triages(Some(&s.target)).await?;
        let current = |x: &registry_store::BuildSubject| self.on_current_image(x);
        Ok(failure::failures(&subjects, &triages, &current)
            .into_iter()
            .find(|f| f.id == id))
    }

    /// Triages the failure of build job `id` with `note` (R8), audited:
    /// event `build.failure_triaged` in the same commit. A failure triaged
    /// again keeps its latest note; the event names the note it replaced,
    /// read again when another admin's note came in between (story 6.3
    /// review: the store writes only over the note the event names).
    pub async fn triage(
        &self,
        principal: &registry_types::Principal,
        id: registry_types::id::JobId,
        note: &str,
    ) -> std::result::Result<failure::Failure, failure::TriageRefused> {
        failure::check_note(note)?;
        let refused = failure::TriageRefused::Error;
        for _ in 0..3 {
            let f = self
                .failure(id)
                .await
                .map_err(refused)?
                .ok_or(failure::TriageRefused::NotFound)?;
            let now = self.clock.now();
            let t = registry_store::BuildTriage {
                job_id: id,
                failed_at: f.failed_at,
                note: note.to_owned(),
                principal: principal.clone(),
                triaged_at: now,
            };
            let previous = f.triage.as_ref().map(|t| t.note.clone());
            let mut ob = Outbox::new();
            let mut e = registry_store::NewEvent::new(
                registry_types::event::BUILD_FAILURE_TRIAGED,
                principal,
                registry_types::event::subject::BUILD_FAILURE,
                id,
                json!({
                    "cache_key": f.cache_key,
                    "package": f.package,
                    "version": f.version,
                    "target": f.target,
                    "r_minor": f.r_minor,
                    "class": f.class.as_str(),
                    "rule": f.rule,
                    "failed_at": registry_types::time::rfc3339(f.failed_at),
                    "note": note,
                    "previous_note": previous,
                }),
            );
            e.package = Some(f.package.clone());
            e.reason = Some(f.class.as_str().to_owned());
            ob.event(e);
            let written = self
                .store
                .triage_build_failure(&t, previous.as_deref(), ob, now)
                .await
                .map_err(|e| refused(Error::from(e)))?;
            if written {
                return self
                    .failure(id)
                    .await
                    .map_err(refused)?
                    .ok_or(failure::TriageRefused::NotFound);
            }
            // No longer that failure (the next read says so), or another
            // note came in between (read again).
        }
        Err(failure::TriageRefused::Error(Error::new(
            RegistryCode::ConflictRevision,
            "the failure's note kept changing; try again",
        )))
    }

    /// The target's R minors in scope (those it has an image for), in R
    /// order.
    fn minors_of(&self, t: &Target) -> Vec<String> {
        let mut minors: Vec<String> = self
            .cfg
            .scope()
            .filter(|s| s.target.name == t.name)
            .map(|s| s.r_minor.to_owned())
            .collect();
        minors.sort_by(|a, b| compare_r_versions(a, b));
        minors
    }

    /// R's current minor as of now: the newest released per the release
    /// table, whether or not a target has an image for it (story 6.3
    /// review F422: "current R minor" in crit 4 is R's current release).
    fn current_minor(&self) -> Option<coverage::CurrentMinor> {
        self.cfg
            .releases
            .current(self.clock.now())
            .map(|(r_minor, at)| coverage::CurrentMinor {
                r_minor,
                released: registry_types::time::utc_date(at),
                table: if self.cfg.r_releases_configured {
                    "[build] r_releases"
                } else {
                    "shipped"
                },
            })
    }

    /// Story 6.3 review F421: the last `build.rank` of each CRAN proxy
    /// building binaries (the newest of the last 30 UTC days that ran:
    /// done, failed or dead), so the report says what the ranked tier
    /// built from.
    async fn ranked_tier(&self) -> Result<Vec<coverage::RankRun>> {
        let mut out = Vec::new();
        if !self.cfg.policy.contains(&Tier::Ranked) {
            return Ok(out);
        }
        let mut proxies: Vec<Repository> = self
            .repos
            .repositories_of_type(CRAN)
            .await?
            .into_iter()
            .filter(|r| hosts_builds(r) && r.kind == RepoKind::Proxy)
            .collect();
        proxies.sort_by_key(|r| r.id.to_string());
        let now = self.clock.now();
        for repo in proxies {
            let org = self
                .store
                .org(repo.org_id)
                .await?
                .map_or_else(|| repo.org_id.to_string(), |o| o.name);
            let mut run = coverage::RankRun {
                repository: format!("{org}/{}", repo.name),
                day: None,
                state: "none".to_owned(),
                result: None,
                error: None,
            };
            for back in 0..=30 {
                let day = registry_types::time::utc_date(now - back * 86_400_000);
                let key = registry_store::kinds::build_rank_job(repo.id, &day).idempotency_key;
                let Some(j) = self
                    .store
                    .job_by_key(registry_types::event::kind::BUILD_RANK, &key)
                    .await?
                else {
                    continue;
                };
                if !matches!(j.state, JobState::Done | JobState::Failed | JobState::Dead) {
                    continue;
                }
                run.day = Some(day);
                run.state = j.state.as_str().to_owned();
                if j.state == JobState::Done {
                    run.result = j.result;
                } else {
                    run.error = j.last_error;
                }
                break;
            }
            out.push(run);
        }
        Ok(out)
    }

    /// Story 6.3 crit 1 (R7): the coverage report over the imported
    /// snapshot, per enabled target and R minor; `None` without one.
    pub async fn coverage(&self) -> Result<Option<coverage::Report>> {
        self.coverage_report(true).await
    }

    /// The report; the metrics (`whole` false) need its counts only, not the
    /// ranked tier's last rankings nor why a package is missing.
    async fn coverage_report(&self, whole: bool) -> Result<Option<coverage::Report>> {
        let Some(c) = self.cfg.coverage.clone() else {
            return Ok(None);
        };
        let current = self.current_minor();
        let closure = c.snapshot.closure(c.top);
        let unsettled = if whole {
            None
        } else {
            Some(self.not_settled().await?)
        };
        let refusals = if whole {
            self.store.refused_rebuilds().await?
        } else {
            Vec::new()
        };
        let mut targets = Vec::new();
        for t in &self.cfg.targets {
            let subjects = self.counted_subjects(&t.name, unsettled.as_ref()).await?;
            let triages = self.store.build_triages(Some(&t.name)).await?;
            // The metrics need the binaries that are served, no more.
            let (binaries, rebuilds) = if whole {
                let names = self.store.binary_names(&t.name).await?;
                let r = self.rebuilds(&t.name, &names, &subjects, &refusals).await?;
                // A release's binaries are in no share.
                let cran = names.into_iter().filter(|n| n.serves && !n.release);
                (cran.map(|n| n.binary).collect(), Some(r))
            } else {
                (self.store.published_binaries(&t.name).await?, None)
            };
            targets.push(coverage::target_report(
                &c,
                &closure,
                coverage::TargetState {
                    target: &t.name,
                    minors: self.minors_of(t),
                    current: current.as_ref().map(|m| m.r_minor.clone()),
                    subjects: &subjects,
                    triages: &triages,
                    binaries: &binaries,
                    rebuilds,
                    on_current_image: &|s| self.on_current_image(s),
                },
            ));
        }
        Ok(Some(coverage::Report {
            generated_at: self.clock.now(),
            source: c.snapshot.source.clone(),
            date: c.snapshot.date.clone(),
            top: c.top,
            ranking_file: c.ranking_file.clone(),
            packages_file: c.packages_file.clone(),
            closure,
            current_r_minor: current,
            ranked_tier: if whole {
                self.ranked_tier().await?
            } else {
                Vec::new()
            },
            releases: if whole { self.releases().await? } else { None },
            targets,
        }))
    }

    /// The packages that the source decision `id` of a Bioconductor release
    /// waits for: its repository holds no source of them. Empty while
    /// releases are not built (story 6.5).
    pub async fn missing_dependencies(&self, repo: RepoId, id: DecisionId) -> Result<Vec<String>> {
        let Some(repository) = self.store.repository(repo).await? else {
            return Ok(Vec::new());
        };
        let wanted = self.release_binaries(&repository);
        let rows = self.store.missing_sources(repo, Some(id), &wanted).await?;
        Ok(rows.into_iter().map(|r| r.missing).collect())
    }

    /// What the names of the binaries begin with that a package of the
    /// release `repo` is built for now ([`Self::wants`]). Empty for a
    /// repository of another type, and while releases are not built.
    fn release_binaries(&self, repo: &Repository) -> Vec<String> {
        let Some(Home::Release { r_minor, .. }) = Home::of(repo) else {
            return Vec::new();
        };
        let tier = Some(release_tier(repo.kind));
        self.cfg
            .targets
            .iter()
            .filter_map(|t| {
                self.cfg
                    .in_scope(Family::Bioconductor, &t.name, &r_minor, tier)
            })
            .map(|s| registry_eco_r::bioc::binary_prefix(&s.target.name, &r_minor))
            .collect()
    }

    /// Per active release repository, what is not built because it needs a
    /// package that the repository does not hold. `None` while releases are
    /// not built.
    async fn releases(&self) -> Result<Option<Vec<coverage::Release>>> {
        if !self.cfg.builds_for(Family::Bioconductor) {
            return Ok(None);
        }
        let mut out = Vec::new();
        for repo in self.repos.repositories_of_type(BIOCONDUCTOR).await? {
            let Some(Home::Release { release, .. }) =
                Home::of(&repo).filter(|_| hosts_builds(&repo))
            else {
                continue;
            };
            let org = self
                .store
                .org(repo.org_id)
                .await?
                .map_or_else(|| repo.org_id.to_string(), |o| o.name);
            out.push(coverage::Release::of(
                format!("{org}/{}", repo.name),
                release,
                &self
                    .store
                    .missing_sources(repo.id, None, &self.release_binaries(&repo))
                    .await?,
            ));
        }
        out.sort_by(|a, b| a.repository.cmp(&b.repository));
        Ok(Some(out))
    }

    /// Story 6.3: per enabled target, the coverage shares (with a snapshot)
    /// and the failure counts the metrics export.
    pub async fn metrics(&self) -> Result<Vec<TargetMetrics>> {
        if let Some(r) = self.coverage_report(false).await? {
            return Ok(r
                .targets
                .into_iter()
                .map(|t| TargetMetrics {
                    coverage: Some(t.current_share()),
                    minor_coverage: t
                        .minors
                        .iter()
                        .filter(|m| m.configured)
                        .map(|m| (m.r_minor.clone(), m.share()))
                        .collect(),
                    target: t.target,
                    failures: t.failures,
                })
                .collect());
        }
        let mut out = Vec::new();
        let unsettled = Some(self.not_settled().await?);
        for t in &self.cfg.targets {
            let subjects = self.counted_subjects(&t.name, unsettled.as_ref()).await?;
            let triages = self.store.build_triages(Some(&t.name)).await?;
            let current = |s: &registry_store::BuildSubject| self.on_current_image(s);
            let f = failure::failures(&subjects, &triages, &current);
            out.push(TargetMetrics {
                target: t.name.clone(),
                coverage: None,
                minor_coverage: Vec::new(),
                failures: failure::Stats::of(&subjects, &f, &current),
            });
        }
        Ok(out)
    }

    /// Story 6.3 crit 3 (R8; build-job.yaml `scheduling.dead_dependency`):
    /// each build dead for infrastructure (no key: never the negative
    /// cache) whose wait is over (`retry_after` doubled per earlier retry,
    /// at most `retry_max`) is queued again, and the builds it blocked
    /// (transitively, `job_ended`) are planned again, which re-arms them
    /// parked on it. Package failures (a failed key) are never retried, and
    /// neither is a build of a target, R minor or image no longer
    /// configured (no runner would lease it).
    ///
    /// The re-plans are derived from what the store holds now, not from
    /// this sweep's retries alone (story 6.3 review): a build still blocked
    /// by a dependency that was retried (queued, building or built since)
    /// is planned again until its plan re-arms it, so a re-plan lost after
    /// its dependency's retry committed (a failed re-plan, outbox write or
    /// crash) is made good by a later sweep. One that no plan re-arms is
    /// wanted by nothing, or cannot be planned now: its re-plans back off to
    /// one a day ([`requirements::replan_due`]), so such leftovers never fill
    /// the sweep's page.
    ///
    /// Then a bounded number of failed keys are asked to be examined
    /// ([`Self::examine_failed`]). Returns how many were queued again, and
    /// the jobs and counts to write.
    pub async fn retry_dead(&self) -> Result<(usize, Outbox)> {
        let now = self.clock.now();
        // Builds planned by an older node have no subject (story 6.3
        // review): written first, so they are listed and retried too.
        match self.store.fill_build_subjects().await {
            Ok(0) => {}
            Ok(n) => tracing::warn!(
                written = n,
                event = "build.subjects_filled",
                "build subjects written for builds planned without one"
            ),
            Err(e) => tracing::warn!(error = %e, "writing missing build subjects failed"),
        }
        let subjects = self.store.unsettled_builds().await?;
        let mut retried: HashSet<String> = HashSet::new();
        for s in &subjects {
            if retried.len() >= MAX_RETRIES_PER_SWEEP {
                break;
            }
            let Some(f) = failure::failure_of(s) else {
                continue;
            };
            if f.class != failure::Class::Infrastructure || s.key_state.is_some() {
                continue;
            }
            let due = f.failed_at.saturating_add(retry_delay(
                self.cfg.retry_after_ms,
                self.cfg.retry_max_ms,
                s.retries,
            ));
            if due > now || !self.still_configured(s).await? {
                continue;
            }
            if self.store.retry_dead_build(f.id, f.failed_at, now).await? {
                tracing::info!(job = %f.id, key = %f.cache_key, package = %f.package, retries = s.retries + 1, event = "build.retried", "a build dead for infrastructure is queued again");
                retried.insert(s.cache_key.clone());
            }
        }
        // The dependencies a blocked build may now go on with: retried in
        // this sweep, or retried before and now queued, leased, retrying
        // or built (never a failed key, nor a dead or finished job without
        // one: planning on those would block it again).
        let mut ended: HashSet<String> = retried.clone();
        for s in subjects.iter().filter(|s| s.retries > 0) {
            let live = matches!(
                s.job_state,
                Some(JobState::Queued | JobState::Leased | JobState::Failed)
            );
            if (s.key_state.is_none() && live) || s.key_state == Some(BuildState::Built) {
                ended.insert(s.cache_key.clone());
            }
        }
        // The builds blocked by one, and by those in turn.
        let mut waiting: Vec<(i64, Digest, &registry_store::BuildSubject)> = Vec::new();
        loop {
            let mut more = false;
            for s in subjects.iter().filter(|s| failure::blocked(s)) {
                let by = s
                    .dead_result
                    .as_ref()
                    .and_then(|r| r["blocked_by"]["cache_key"].as_str());
                if by.is_some_and(|k| ended.contains(k)) && ended.insert(s.cache_key.clone()) {
                    more = true;
                    let (due, tries) = requirements::replan_due(s.dead_result.as_ref(), now);
                    if let (true, Some(d)) = (due, s.subject_digest) {
                        waiting.push((tries, d, s));
                    }
                }
            }
            if !more {
                break;
            }
        }
        // The least tried first. One re-plan failing leaves the others.
        waiting.sort_by_key(|(tries, d, _)| (*tries, *d));
        let mut ob = Outbox::new();
        let mut planned: HashSet<Digest> = HashSet::new();
        let all: Vec<&registry_store::BuildSubject> = waiting.iter().map(|w| w.2).collect();
        for (_, d, s) in waiting {
            if planned.len() >= MAX_RETRIES_PER_SWEEP && !planned.contains(&d) {
                break;
            }
            let count = s.finished_at.map(|finished_at| BuildWrite::Replanned {
                cache_key: s.cache_key.clone(),
                finished_at,
            });
            if !planned.insert(d) {
                ob.builds.extend(count);
                continue;
            }
            // A failing one is counted too: tried again after its wait.
            ob.builds.extend(count);
            match self.replan_blocked(d, &all).await {
                Ok(o) => ob.extend(o),
                Err(e) => {
                    tracing::warn!(source = %d, code = %e.code, error = %e.message, "re-planning a build blocked by a retried one failed");
                }
            }
        }
        // Nothing of it is written when it fails: the next sweep asks.
        if let Err(e) = self.examine_failed(&subjects, now, &mut ob).await {
            tracing::warn!(code = %e.code, error = %e.message, "reading which failed builds to examine failed");
        }
        Ok((retried.len(), ob))
    }

    /// Rulings F515, F519: asks for the failed keys not compared under the
    /// current rules yet (every one an earlier release recorded, each new
    /// failure once, all after a rules upgrade) to be compared, one
    /// `build.examine` job each ([`Self::examine`]), at most
    /// [`MAX_EXAMINED_PER_SWEEP`] waiting at once. Nothing is stamped here:
    /// a key is examined once a comparison says so, and asked for again
    /// after `retry_after` when its job went dead, and a day after it ended
    /// otherwise ([`requirements::to_examine`]). A key of a
    /// target or R minor not built now is left for when it is built again.
    async fn examine_failed(
        &self,
        subjects: &[registry_store::BuildSubject],
        now: registry_types::Millis,
        ob: &mut Outbox,
    ) -> Result<()> {
        if self.own_requirements_only() {
            return Ok(());
        }
        let stamp = requirements::examined_stamp();
        let failed: Vec<&registry_store::BuildSubject> = subjects
            .iter()
            .filter(|s| {
                requirements::examinable(s) && self.builds_now(&s.cache_key, &s.target, &s.r_minor)
            })
            .collect();
        if failed.is_empty() {
            return Ok(());
        }
        let asked = self.store.build_examinations().await?;
        let retry = self.cfg.retry_after_ms;
        let due =
            requirements::to_examine(&failed, &asked, &stamp, retry, now, MAX_EXAMINED_PER_SWEEP);
        if !due.is_empty() {
            tracing::info!(
                queued = due.len(),
                unexamined = failed
                    .iter()
                    .filter(|s| !requirements::examined(s, &stamp))
                    .count(),
                event = "build.failures_examined",
                "failed builds are compared with the system requirements they would be sent now"
            );
        }
        for s in due {
            ob.job(registry_store::kinds::build_examine_job(
                &s.cache_key,
                &stamp,
            ));
        }
        Ok(())
    }

    /// `build.examine` (rulings F515, F519): compares one failed key with
    /// the list it would be sent now, in each repository that wants it. A
    /// new list reopens it ([`Self::reopens`]); else it stays failed, its
    /// dependencies are watched, and it is stamped in the same commit. The
    /// comparison and the stamp are one job of a kind that nodes of an
    /// earlier release do not lease: they compare nothing.
    ///
    /// A repository is asked through the key's own source, or, where that
    /// is not wanted itself (a proxy's closure, an R minor of a
    /// dependant's window alone), through a build the key blocks. One plan
    /// a repository is enough: they see the same closure. A key that no
    /// plan met (no repository wants it, one is read-only, a dependency is
    /// yanked) was not compared and is not stamped: it is asked for again
    /// (follow-up review N2). The comparison acts on what it reopens only
    /// ([`Self::only_reopened`]).
    pub async fn examine(&self, job: &Job) -> Result<Outbox> {
        let mut ob = Outbox::new();
        let key = job.payload["cache_key"].as_str().unwrap_or_default();
        let Some(k) = self.store.build_key(key).await? else {
            return Ok(ob);
        };
        if k.state != BuildState::Failed || !self.builds_now(&k.cache_key, &k.target, &k.r_minor) {
            // Not built by this node: not compared, so not stamped.
            return Ok(ob);
        }
        let mut done: HashSet<RepoId> = HashSet::new();
        if !self
            .compare(&k, k.source_digest, &mut done, &mut ob)
            .await?
        {
            let subjects = self.store.build_subjects(Some(&k.target)).await?;
            for source in blocked_by(&subjects, key) {
                if self.compare(&k, source, &mut done, &mut ob).await? {
                    return Ok(ob);
                }
            }
            if !done.is_empty() {
                ob.build(BuildWrite::Examined {
                    cache_key: k.cache_key,
                    failed_at: k.updated_at,
                    stamp: requirements::examined_stamp(),
                });
            }
        }
        Ok(ob)
    }

    /// Plans `source` on the target and R minor of the failed key `k` in
    /// every repository not `done` that publishes and wants it, and keeps
    /// in `ob` the plans that met `k`: those repositories are done. Whether
    /// one of them reopened it (the others are compared if it fails again).
    async fn compare(
        &self,
        k: &BuildKey,
        source: Digest,
        done: &mut HashSet<RepoId>,
        ob: &mut Outbox,
    ) -> Result<bool> {
        let mut sources = Vec::new();
        for (d, _) in self.store.current_for_digest(source).await? {
            if !done.contains(&d.repo_id) {
                sources.extend(self.published_source(d.id).await?);
            }
        }
        // A hosted repository first: where a proxy holds the package too,
        // the build comes back in the hosted band.
        sources.sort_by_key(|(_, repo, _)| repo.kind != RepoKind::Hosted);
        for (d, repo, a) in sources {
            // The key is of a Bioconductor release, or of `cran`
            // repositories: no other plans it (story 6.5).
            if !Home::of(&repo).is_some_and(|h| h.takes(&k.cache_key)) {
                continue;
            }
            let mut wants = self.wants(&repo, &a).await?;
            wants.retain(|(target, minor), _| *target == k.target && *minor == k.r_minor);
            let mut how = Planning {
                compared: Some(HashSet::new()),
                ..Planning::default()
            };
            let planned = self.plan_keys(&repo, &d, &a, wants, &mut how).await?;
            if how.compared.is_none_or(|met| !met.contains(&k.cache_key)) {
                continue;
            }
            done.insert(repo.id);
            let reopened = planned.builds.iter().any(
                |w| matches!(w, BuildWrite::Reopen { cache_key, .. } if *cache_key == k.cache_key),
            );
            ob.extend(self.only_reopened(planned).await?);
            if reopened {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// What a comparison keeps of a plan of its key's closure. Nobody asked
    /// for a build by it, and it comes back every day for every failed key,
    /// so it changes no other build (re-check B2): the watches stay, and
    /// the builds reopened, each with its job and wait.
    ///
    /// Of the builds a reopened one waits for, those are kept that nothing
    /// else brings on: one never planned, and one dead that is not to be
    /// retried (blocked, or cancelled, or its inputs were not published).
    /// One queued keeps its band; one dead for infrastructure keeps to its
    /// own retries (`scheduling.retry`), and the reopened build, blocked by
    /// it, is planned again with them. A build of the scope pass's backlog
    /// is reopened in that band, so the daily budget holds it back still.
    async fn only_reopened(&self, mut planned: Outbox) -> Result<Outbox> {
        let mut reopened: HashMap<String, i64> = HashMap::new();
        for w in &planned.builds {
            if let BuildWrite::Reopen { cache_key, job, .. } = w {
                let last = self.store.job_by_key(kind::BUILD, cache_key).await?;
                let backlog = last.is_some_and(|j| j.priority == priority::BUILD_BACKLOG);
                let floor = if backlog {
                    priority::BUILD_BACKLOG
                } else {
                    i64::MIN
                };
                reopened.insert(cache_key.clone(), job.priority.max(floor));
            }
        }
        // The band of each build kept.
        let mut kept = reopened.clone();
        for w in &planned.builds {
            let BuildWrite::Wait {
                cache_key, deps, ..
            } = w
            else {
                continue;
            };
            let Some(band) = reopened.get(cache_key) else {
                continue;
            };
            for d in deps.iter().filter(|d| !reopened.contains_key(&d.cache_key)) {
                let now = self.store.job_by_key(kind::BUILD, &d.cache_key).await?;
                if now.as_ref().is_none_or(failure::only_planned) {
                    // One dead keeps its band as well.
                    let own = now
                        .map(|j| j.priority)
                        .filter(|p| *p != priority::BUILD_CANCELLED);
                    let band = own.map_or(*band, |p| p.max(*band));
                    let e = kept.entry(d.cache_key.clone()).or_insert(band);
                    *e = band.min(*e);
                }
            }
        }
        planned
            .jobs
            .retain(|j| j.kind != kind::BUILD || kept.contains_key(&j.idempotency_key));
        for j in planned.jobs.iter_mut().filter(|j| j.kind == kind::BUILD) {
            j.priority = kept[&j.idempotency_key];
        }
        planned.builds.retain_mut(|w| match w {
            BuildWrite::Wait { cache_key, .. } => kept.contains_key(cache_key),
            BuildWrite::Reopen { cache_key, job, .. } => {
                job.priority = kept[cache_key];
                true
            }
            _ => true,
        });
        Ok(planned)
    }

    /// Whether the configuration builds `r_minor` on `target` for the
    /// repositories of `cache_key`.
    fn builds_now(&self, cache_key: &str, target: &str, r_minor: &str) -> bool {
        self.cfg
            .in_scope(Family::of_key(cache_key), target, r_minor, None)
            .is_some()
    }

    /// Whether the dead build of `s` is still one a runner would lease:
    /// its target and R minor configured, with the image it was planned on,
    /// and not one only a sweep now switched off wanted.
    async fn still_configured(&self, s: &registry_store::BuildSubject) -> Result<bool> {
        let family = Family::of_key(&s.cache_key);
        let wanted = self.cfg.in_scope(family, &s.target, &s.r_minor, None);
        let (Some(id), Some(_)) = (s.job_id, wanted) else {
            return Ok(false);
        };
        let sweeps = self.cfg.policy.contains(&Tier::Sweep);
        Ok(self.store.job(id).await?.is_some_and(|j| {
            (sweeps || j.priority < priority::BUILD_SWEEP)
                && j.payload["image_digest"]
                    .as_str()
                    .is_some_and(|d| self.cfg.image_in_scope(family, &s.target, &s.r_minor, d))
        }))
    }

    /// Story 6.5 (R11): the configuration's scope is the one in force. Every
    /// build waiting for a lease outside it is cancelled (dead with
    /// `build.out_of_scope`, no key recorded, never a failure; a leased one
    /// finishes), and when it grew the `build.scope` pass is queued: one
    /// transaction, under the scheduler's `fence`, so a scheduler that lost
    /// its lease changes nothing a newer one planned. How many were
    /// cancelled of each target, and whether the pass was queued.
    pub async fn enter_scope(
        &self,
        fence: Option<registry_store::Fence<'_>>,
    ) -> Result<(BTreeMap<String, u64>, bool)> {
        let entered = self
            .store
            .enter_build_scope(&self.cfg.scope_text(), fence, self.clock.now())
            .await?;
        Ok((scope::by_target(&entered.cancelled), entered.queued))
    }

    /// `build.scope` (story 6.5): plans the published sources, in id order,
    /// for a scope that grew ([`Self::enter_scope`]) or a repository active
    /// again: up to [`SCOPE_PAGE`] a run, and no further once the run has
    /// queued [`SCOPE_RUN_BUILDS`] builds (ruling F483: what a run commits
    /// holds the lock every other write needs), then queues itself for the
    /// next. Its builds are the backlog: none is asked for at a better band
    /// than [`priority::BUILD_BACKLOG`] (ruling F482). Planning is idempotent (a built key
    /// is left as it is, a failed one too unless its requirement list is new; a cancelled build is queued again), and a source
    /// published meanwhile is planned by its own publication. The cursor
    /// (the last source handled) is written in the commit that queues the
    /// run's builds, so a pass cut
    /// short goes on where it was. A state of another configuration's scope
    /// is left alone: the acting scheduler's next sweep records its own. A
    /// scope recorded while this runs is not written over: the store drops
    /// what the run did (`BuildScope::generation`).
    pub async fn scope_pass(&self, job: &Job) -> Result<Outbox> {
        let mut ob = Outbox::new();
        let state = BuildScope::of(job.result.as_ref());
        let Some(mut pass) = state.filter(|p| !p.complete && p.scope == self.cfg.scope_text())
        else {
            ob.result = job.result.clone();
            return Ok(ob);
        };
        if pass.after.is_none() && pass.at.is_none() {
            tracing::info!(
                builds = pass.scope.len(),
                event = "build.scope_grew",
                "more is built now, or a repository is active again; the published sources are planned again"
            );
        }
        let page = self
            .store
            .plannable_sources(&self.planned_sources(), pass.after, SCOPE_PAGE)
            .await?;
        let (mut handled, mut asked) = (0, 0);
        let mut at = pass.at.take();
        for id in &page {
            if asked >= SCOPE_RUN_BUILDS {
                break;
            }
            handled += 1;
            // A store that does not answer here fails the run: it is
            // retried, from the same cursor.
            let Some((d, repo, a)) = self.published_source(*id).await? else {
                continue;
            };
            let mut wants = self.wants(&repo, &a).await?;
            if let Some((_, done)) = at.take_if(|(source, _)| source == id) {
                wants.retain(|pair, _| *pair > done);
            }
            if self.holds_release_binary(&repo, &a, &wants).await? {
                // A node of a version before 6.5 renders the package
                // without its binaries (the fleet upgraded, a pass lists
                // them again).
                ob.job(registry_store::kinds::render_job(repo.id, Some(&a.package)));
                ob.job(registry_store::kinds::render_job(repo.id, None));
            }
            let requested = ob
                .builds
                .iter()
                .filter(|w| matches!(w, BuildWrite::Request(r) if r.repo == repo.id))
                .count();
            let mut how = Planning {
                floor: Some(priority::BUILD_BACKLOG),
                requested: Some(requested),
                room: Some(SCOPE_RUN_BUILDS - asked),
                ..Planning::default()
            };
            match self.plan_keys(&repo, &d, &a, wants, &mut how).await {
                Ok(o) => {
                    ob.extend(o);
                    ob.drop_repeats();
                    // Shared by two closures it is written once.
                    asked = builds_in(&ob);
                    if let Some(done) = how.stopped {
                        // The next run goes on inside this source.
                        handled -= 1;
                        at = Some((*id, done));
                        break;
                    }
                }
                // A source that cannot be planned does not stop the pass,
                // and gets a plan, with retries, of its own.
                Err(e) => {
                    tracing::warn!(decision = %d.id, code = %e.code, error = %e.message, "planning a source again failed; it gets its own plan");
                    ob.job(build_replan_job(repo.id, d.id));
                }
            }
        }
        let more =
            handled < page.len() || i64::try_from(page.len()).unwrap_or(i64::MAX) >= SCOPE_PAGE;
        pass.complete = !more;
        // Inside the first source of the page the cursor stays before it.
        let after = page[..handled].last().copied().or(pass.after);
        pass.after = after.filter(|_| more);
        pass.at = at.filter(|_| more);
        if !pass.complete {
            ob.job(registry_store::kinds::build_scope_job());
        }
        ob.result = Some(pass.to_json());
        Ok(ob)
    }

    /// What a pass plans: the sources of `cran` repositories, and the
    /// software trees of Bioconductor releases while they are built. A
    /// `cran` proxy's only where a request names them.
    fn planned_sources(&self) -> Vec<registry_store::PlannedSources> {
        let mut out = vec![registry_store::PlannedSources {
            repo_type: CRAN.to_owned(),
            dir: String::new(),
            all_of_proxies: false,
        }];
        if self.cfg.builds_for(Family::Bioconductor) {
            out.push(registry_store::PlannedSources {
                repo_type: BIOCONDUCTOR.to_owned(),
                dir: format!("{}/", registry_eco_r::bioc::SOFTWARE),
                all_of_proxies: true,
            });
        }
        out
    }

    /// The builds that failed, are dead or were retried, by key.
    async fn not_settled(&self) -> Result<HashMap<String, registry_store::BuildSubject>> {
        let all = self.store.unsettled_builds().await?;
        Ok(all.into_iter().map(|s| (s.cache_key.clone(), s)).collect())
    }

    /// Whether the build `s` was planned on the image configured now.
    fn on_current_image(&self, s: &registry_store::BuildSubject) -> bool {
        self.has_image(&s.target, &s.r_minor, &s.cache_key)
    }

    /// The build subjects of `target` that are counted: not those of
    /// Bioconductor releases while they are switched off (story 6.5, scope
    /// section 6.3).
    /// With `unsettled` ([`Self::not_settled`]) only what counting needs is
    /// read of the others, else all that is known of each.
    async fn counted_subjects(
        &self,
        target: &str,
        unsettled: Option<&HashMap<String, registry_store::BuildSubject>>,
    ) -> Result<Vec<registry_store::BuildSubject>> {
        let mut out = if let Some(unsettled) = unsettled {
            let mut out = self.store.build_subjects_counted(target).await?;
            for s in &mut out {
                if let Some(whole) = unsettled.get(&s.cache_key) {
                    s.clone_from(whole);
                }
            }
            out
        } else {
            self.store.build_subjects(Some(target)).await?
        };
        out.retain(|s| self.cfg.builds_for(Family::of_key(&s.cache_key)));
        Ok(out)
    }

    /// The provenance record of the built binary `binary` that `repo` holds
    /// as `filename`.
    pub async fn provenance(
        &self,
        repo: RepoId,
        filename: &str,
        binary: Digest,
    ) -> Result<Option<Value>> {
        let mut key = self.build_of_binary(repo, filename, binary).await?;
        if key.is_none() {
            // Of no build this repository takes: a node of a version before
            // 6.5 put a release's binary here. Its key says so.
            key = self
                .store
                .builds_by_binary(binary)
                .await?
                .into_iter()
                .next();
        }
        Ok(key.and_then(|k| k.provenance))
    }

    /// The built key of the binary `binary` that `repo` holds as
    /// `filename`. Of several that gave the same bytes (for two targets, or
    /// one of a release and one of a `cran` repository: story 6.5) it is
    /// the one the file is named for and `repo` takes.
    async fn build_of_binary(
        &self,
        repo: RepoId,
        filename: &str,
        binary: Digest,
    ) -> Result<Option<BuildKey>> {
        let mut keys = self.store.builds_by_binary(binary).await?;
        if keys.len() > 1
            && let Some(home) = self
                .store
                .repository(repo)
                .await?
                .as_ref()
                .and_then(Home::of)
        {
            keys.retain(|k| {
                home.takes(&k.cache_key)
                    && home.binary_filename(&k.package, &k.version, &k.target, &k.r_minor)
                        == filename
            });
        }
        Ok(keys.into_iter().next())
    }

    /// The keys of a source (admin views and tests).
    pub async fn keys_of_source(&self, source: Digest) -> Result<Vec<BuildKey>> {
        Ok(self.store.builds_of_source(source).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_types::Visibility;
    use registry_types::id::{ArtifactId, OrgId};

    fn repo(state: RepoState) -> Repository {
        Repository {
            id: RepoId::new(),
            created_at: 0,
            updated_at: 0,
            revision: 1,
            org_id: OrgId::new(),
            name: "internal-r".into(),
            kind: RepoKind::Hosted,
            repo_type: CRAN.into(),
            visibility: Visibility::Public,
            state,
            config: json!({}),
            head_seq: 0,
            observed_from: None,
        }
    }

    fn decision(repo: &Repository, state: DecisionState) -> Decision {
        Decision {
            id: DecisionId::new(),
            created_at: 0,
            updated_at: 0,
            revision: 1,
            repo_id: repo.id,
            artifact_id: ArtifactId::new(),
            policy_revision: "builtin".into(),
            current: true,
            state,
            reason: None,
            flagged: false,
            package: "depq".into(),
            version: "1.0".into(),
            filename: "depq_1.0.tar.gz".into(),
            not_before: None,
            publish_basis: None,
            published_required: None,
            derived_from: None,
            superseded_by: None,
        }
    }

    /// Story 6.3 crit 3: the scheduled retry of a dead build waits
    /// `retry_after`, doubled per retry so far, at most `retry_max`.
    #[test]
    fn dead_build_retries_back_off() {
        let (after, max) = (3_600_000, 86_400_000);
        assert_eq!(retry_delay(after, max, 0), 3_600_000);
        assert_eq!(retry_delay(after, max, 1), 7_200_000);
        assert_eq!(retry_delay(after, max, 4), 57_600_000);
        assert_eq!(retry_delay(after, max, 5), max);
        assert_eq!(retry_delay(after, max, 1_000), max, "no overflow");
    }

    /// Story 6.2 review F233: a quarantine plans (its listings re-render)
    /// whatever the build configuration is now; a publication only where
    /// binaries are built.
    #[test]
    fn a_quarantine_is_planned_whatever_builds_are_on() {
        let off = BuildConfig::default();
        for r in [repo(RepoState::Active), repo(RepoState::ReadOnly)] {
            let q = decision(&r, DecisionState::Quarantined);
            let ob = plan_on_publish(&off, &r, &q);
            assert_eq!(ob.jobs, [build_plan_job(r.id, q.id)], "{:?}", r.state);
            assert!(ob.builds.is_empty());
        }
        let mut stub = repo(RepoState::Active);
        stub.repo_type = "stub".into();
        for s in [DecisionState::Quarantined, DecisionState::Published] {
            let d = decision(&stub, s);
            assert_eq!(
                plan_on_publish(&off, &stub, &d),
                Outbox::new(),
                "not an R repository"
            );
        }
    }

    /// Story 6.5 (rulings F481, F484): a node with targets queues the plan
    /// of an active repository's source; otherwise the transaction decides
    /// by the scope recorded. A virtual or a file that is no source gets
    /// nothing.
    #[test]
    fn a_publication_is_planned_by_the_node_or_by_the_recorded_scope() {
        let images = [(
            "4.5".to_owned(),
            format!("registry.example/r@sha256:{}", "a".repeat(64)),
        )]
        .into();
        let on = BuildConfig {
            targets: vec![Target::parse("rhel-8-arm64", None, &images).unwrap()],
            ..BuildConfig::default()
        };
        let off = BuildConfig::default();
        for (cfg, state, queued) in [
            (&on, RepoState::Active, true),
            (&on, RepoState::ReadOnly, false),
            (&off, RepoState::Active, false),
            (&off, RepoState::Archived, false),
        ] {
            let r = repo(state);
            let d = decision(&r, DecisionState::Published);
            let mut want = Outbox::new();
            if queued {
                want.job(build_plan_job(r.id, d.id));
            } else {
                want.build(BuildWrite::PlanIfScoped {
                    repo: r.id,
                    decision: d.id,
                    needs: None,
                });
            }
            assert_eq!(plan_on_publish(cfg, &r, &d), want, "{state:?}");
            let mut binary = d.clone();
            binary.filename = "rhel-8-arm64/4.5/depq_1.0.tar.gz".into();
            assert_eq!(plan_on_publish(cfg, &r, &binary), Outbox::new());
            let mut derived = d;
            derived.derived_from = Some(DecisionId::new());
            assert_eq!(plan_on_publish(cfg, &r, &derived), Outbox::new());
            let mut virt = r;
            virt.kind = RepoKind::Virtual;
            let d = decision(&virt, DecisionState::Published);
            assert_eq!(plan_on_publish(cfg, &virt, &d), Outbox::new());
        }
    }

    /// Story 6.5 (ruling F481): only a `cran` repository that gets binaries
    /// and comes back to `active` starts the pass again.
    #[test]
    fn a_reactivated_repository_restarts_the_pass() {
        let update = |kind: RepoKind, ty: &str, from: RepoState, to: RepoState| {
            let mut before = repo(from);
            (before.kind, before.repo_type) = (kind, ty.into());
            let mut after = before.clone();
            after.state = to;
            on_repository_update(&before, &after)
        };
        let mut restart = Outbox::new();
        restart.build(BuildWrite::RestartScope { needs: None });
        use RepoState::{Active, Archived, ReadOnly};
        for kind in [RepoKind::Hosted, RepoKind::Proxy] {
            for from in [ReadOnly, Archived] {
                assert_eq!(update(kind, CRAN, from, Active), restart);
            }
            for (from, to) in [
                (Active, Active),
                (Active, ReadOnly),
                (ReadOnly, ReadOnly),
                (ReadOnly, Archived),
            ] {
                assert_eq!(update(kind, CRAN, from, to), Outbox::new());
            }
        }
        for (kind, ty) in [(RepoKind::Virtual, CRAN), (RepoKind::Hosted, "pypi")] {
            assert_eq!(update(kind, ty, ReadOnly, Active), Outbox::new());
        }
        // A Bioconductor release (story 6.5): while those are built.
        let mut before = repo(ReadOnly);
        before.repo_type = BIOCONDUCTOR.into();
        before.config = serde_json::json!({ "params": { "release": "3.22", "r_minor": "4.5" } });
        let mut after = before.clone();
        after.state = Active;
        let mut restart = Outbox::new();
        restart.build(BuildWrite::RestartScope {
            needs: Some(registry_store::BIOCONDUCTOR_SCOPE.to_owned()),
        });
        assert_eq!(on_repository_update(&before, &after), restart);
    }

    /// Story 6.5: the platform an engine string names against the target's.
    #[test]
    fn an_engine_must_name_the_targets_platform() {
        for (engine, arch, ok) in [
            (Some("podman 5.0.3, rootless, linux/arm64"), "arm64", true),
            (Some("podman 5.0.3, rootless, linux/amd64"), "arm64", false),
            (Some("podman 5.0.3, rootless"), "arm64", false),
            (Some("podman 5.0.3, rootless, "), "arm64", false),
            (Some("podman 5.0.3, rootless, linux/amd64"), "x86_64", true),
            (Some("podman 5.0.3, rootless"), "x86_64", true),
            (Some("podman 5.0.3, rootless, linux/arm64"), "x86_64", false),
            // A failed result of a runner before 6.5.
            (None, "arm64", false),
            (None, "x86_64", true),
        ] {
            assert_eq!(engine_fits(engine, arch).is_ok(), ok, "{engine:?} {arch}");
        }
    }

    /// Story 6.5: a build cancelled because it left the scope is no
    /// failure (never `infrastructure`, so never retried or counted).
    #[test]
    fn a_build_out_of_scope_is_no_failure() {
        let mut s = registry_store::BuildSubject {
            cache_key: "k".into(),
            package: "p".into(),
            version: "1.0".into(),
            target: "rhel-8-arm64".into(),
            r_minor: "4.5".into(),
            created_at: 1,
            key_state: None,
            key_failure: None,
            key_updated_at: None,
            job_id: Some(registry_types::id::JobId::new()),
            job_state: Some(JobState::Dead),
            parked: false,
            last_error: Some("runner.infrastructure".into()),
            finished_at: Some(5),
            dead_result: None,
            subject_digest: None,
            retries: 0,
            attempts: 1,
        };
        assert!(failure::failure_of(&s).is_some());
        s.last_error = Some(format!("{}: x", registry_store::BUILD_OUT_OF_SCOPE));
        assert_eq!(failure::failure_of(&s), None);
    }
}

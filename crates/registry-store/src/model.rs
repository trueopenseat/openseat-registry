//! The rows of the store.

use registry_types::id::{
    ArtifactId, DecisionId, EventId, JobId, MembershipId, OrgId, RepoId, RowId, VerdictId,
};
use registry_types::{
    DecisionState, Digest, JobState, Millis, OrgState, Principal, RepoKind, RepoState, Visibility,
};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq)]
pub struct Organisation {
    pub id: OrgId,
    pub created_at: Millis,
    pub updated_at: Millis,
    pub revision: i64,
    pub name: String,
    pub display_name: Option<String>,
    pub state: OrgState,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Repository {
    pub id: RepoId,
    pub created_at: Millis,
    pub updated_at: Millis,
    pub revision: i64,
    pub org_id: OrgId,
    pub name: String,
    pub kind: RepoKind,
    pub repo_type: String,
    pub visibility: Visibility,
    pub state: RepoState,
    /// Per-repository config (config-schema.json `x-repository-config`).
    pub config: Value,
    /// `seq` of the last membership change; not part of the revision CAS.
    pub head_seq: i64,
    /// `YYYY-MM-DD`: earliest valid snapshot date.
    pub observed_from: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blob {
    pub digest: Digest,
    pub size: i64,
    pub created_at: Millis,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Artifact {
    pub id: ArtifactId,
    pub created_at: Millis,
    pub digest: Digest,
    pub repo_type: String,
    pub package: String,
    pub version: String,
    pub filename: String,
    pub media_type: String,
    pub size: i64,
    pub purl: String,
    pub facts: Value,
    pub script_digest: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub id: DecisionId,
    pub created_at: Millis,
    pub updated_at: Millis,
    pub revision: i64,
    pub repo_id: RepoId,
    pub artifact_id: ArtifactId,
    pub policy_revision: String,
    /// It holds its file name in the repository.
    pub current: bool,
    pub state: DecisionState,
    pub reason: Option<String>,
    pub flagged: bool,
    pub package: String,
    pub version: String,
    pub filename: String,
    /// E03 (AD-64, OQ-39): a `scanning` decision younger than its
    /// policy's `min_age` is released at this time.
    pub not_before: Option<Millis>,
    /// E03 (AD-69): how it entered `published` last: `verdicts`,
    /// `exemption`, `unscanned` or `derived`; `None` before E03 or never
    /// published.
    pub publish_basis: Option<String>,
    /// E03 (story 3.3 review F9): the required adapters in force when it
    /// last entered `published` (the gate audit judges by these); `None`
    /// before E03 or never published.
    pub published_required: Option<Vec<String>>,
    /// E03 (OQ-21): the source decision of a derived artifact (E06 writes
    /// it; the gate audit reads it).
    pub derived_from: Option<DecisionId>,
    /// E06 story 6.7 (INV-3 as amended): the decision of the rebuild that
    /// replaced this built binary under its file name; that one may have been
    /// superseded since, so this is not always the name's present holder. It
    /// is not `current` then, and goes on deciding for its own bytes: a view
    /// dated before the change serves them, by this decision and no other.
    pub superseded_by: Option<DecisionId>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    pub id: VerdictId,
    pub created_at: Millis,
    pub digest: Digest,
    pub adapter: String,
    pub adapter_version: String,
    pub db_epoch: String,
    /// `completed|failed|unsupported`.
    pub status: String,
    /// `clean|findings|malicious|error`.
    pub verdict: String,
    pub job_id: Option<JobId>,
    /// The scan result envelope, stored opaquely.
    pub envelope: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    pub id: MembershipId,
    pub repo_id: RepoId,
    pub artifact_id: ArtifactId,
    pub decision_id: DecisionId,
    pub package: String,
    pub version: String,
    pub filename: String,
    pub yanked: bool,
    pub added_seq: i64,
    pub removed_seq: Option<i64>,
    /// The file's place among the files of one key (E06 story 6.4, ruling
    /// F451): the lowest is the key's only listed and served one. The
    /// `added_seq` of the row that opened its present stay in membership:
    /// a yank or an unyank (a close and a reopen) keeps it, a return after
    /// a quarantine, a rejection or a purge does not.
    pub key_seq: i64,
}

/// An open membership with the artifact facts a download or a render needs.
#[derive(Clone, Debug, PartialEq)]
pub struct MemberFile {
    pub membership: Membership,
    pub digest: Digest,
    pub size: i64,
    pub media_type: String,
    pub facts: Value,
}

/// A render's place among all renders of index documents, by every node:
/// taken from the store as it begins, before it reads anything.
///
/// Of two renders of one document the one that began later is kept,
/// whichever ends first. `seq` alone does not say which that is: much of
/// what a render reads changes without an event (what a proxy observed
/// upstream, what its last sync recorded, the parts and documents other
/// renders stored). A change to any of it is followed by a render that
/// begins after it, so the last one to begin has seen every change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Render {
    /// The highest event `seq` when it began.
    pub seq: i64,
    /// Higher than that of every render that began before it.
    pub order: i64,
}

impl Render {
    /// The id of a document this render stores: it carries the order.
    pub fn doc_id(&self) -> RowId {
        RowId::in_order(self.order)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct IndexDoc {
    /// [`Render::doc_id`]; an unordered id in a row last inserted by a
    /// build from before renders were ordered.
    pub id: RowId,
    pub repo_id: RepoId,
    pub doc_key: String,
    pub variant: String,
    pub digest: Digest,
    pub media_type: String,
    pub rendered_seq: i64,
    pub script_digest: Option<String>,
    pub updated_at: Millis,
}

impl IndexDoc {
    /// The place of the render that stored it. One without an order comes
    /// first among those of its seq.
    pub fn place(&self) -> Render {
        Render {
            seq: self.rendered_seq,
            order: self.id.order().unwrap_or(0),
        }
    }
}

/// An event as stored.
#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub seq: i64,
    pub id: EventId,
    pub event_type: String,
    pub at: Millis,
    pub principal: Principal,
    pub org_id: Option<OrgId>,
    pub repo_id: Option<RepoId>,
    pub subject_kind: String,
    pub subject_id: String,
    pub digest: Option<Digest>,
    pub package: Option<String>,
    pub reason: Option<String>,
    pub payload: Value,
}

/// An event to append; `seq` and `at` are assigned in the transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewEvent {
    pub event_type: String,
    pub principal: Principal,
    pub org_id: Option<OrgId>,
    pub repo_id: Option<RepoId>,
    pub subject_kind: String,
    pub subject_id: String,
    pub digest: Option<Digest>,
    pub package: Option<String>,
    pub reason: Option<String>,
    pub payload: Value,
}

impl NewEvent {
    pub fn new(
        event_type: &str,
        principal: &Principal,
        subject_kind: &str,
        subject_id: impl ToString,
        payload: Value,
    ) -> Self {
        Self {
            event_type: event_type.to_owned(),
            principal: principal.clone(),
            org_id: None,
            repo_id: None,
            subject_kind: subject_kind.to_owned(),
            subject_id: subject_id.to_string(),
            digest: None,
            package: None,
            reason: None,
            payload,
        }
    }

    #[must_use]
    pub fn org(mut self, org: OrgId) -> Self {
        self.org_id = Some(org);
        self
    }

    #[must_use]
    pub fn repo(mut self, org: OrgId, repo: RepoId) -> Self {
        self.org_id = Some(org);
        self.repo_id = Some(repo);
        self
    }

    #[must_use]
    pub fn digest(mut self, digest: Digest) -> Self {
        self.digest = Some(digest);
        self
    }

    #[must_use]
    pub fn package(mut self, package: &str) -> Self {
        self.package = Some(package.to_owned());
        self
    }

    #[must_use]
    pub fn reason(mut self, reason: &str) -> Self {
        self.reason = Some(reason.to_owned());
        self
    }
}

/// How an enqueue meets an existing job with the same key (AD-32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dedupe {
    /// The key is enqueued once, ever.
    Forever,
    /// A done job is queued again; a leased one is marked to run again.
    Rearm,
    /// Only a dead job is queued again.
    RearmOnDead,
    /// E06 story 6.5: a build a plan needs only as a dependency. Requeued
    /// when it is dead for a reason a plan ends: blocked by another build,
    /// out of the scope, its inputs not published. One dead for any other
    /// (infrastructure) keeps its backoff: the retry sweep requeues it.
    RearmOnPlanDead,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Job {
    pub id: JobId,
    pub created_at: Millis,
    pub updated_at: Millis,
    pub revision: i64,
    pub kind: String,
    pub idempotency_key: String,
    pub priority: i64,
    pub state: JobState,
    pub attempts: i64,
    pub max_attempts: i64,
    pub not_before: Millis,
    pub capabilities_required: Vec<String>,
    pub payload: Value,
    pub repo_id: Option<RepoId>,
    pub subject_digest: Option<Digest>,
    pub fencing: i64,
    pub lease_holder: Option<String>,
    pub lease_expires_at: Option<Millis>,
    pub timeout_ms: i64,
    pub rearm: bool,
    pub result: Option<Value>,
    pub last_error: Option<String>,
    pub finished_at: Option<Millis>,
    /// The worker pool of an external kind (E02 AD-56); `None` for
    /// internal kinds, and for rows a pre-E02 binary enqueued.
    pub pool: Option<String>,
}

/// A job to enqueue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewJob {
    pub kind: String,
    pub idempotency_key: String,
    pub priority: i64,
    pub max_attempts: i64,
    pub dedupe: Dedupe,
    pub capabilities_required: Vec<String>,
    pub payload: Value,
    pub repo_id: Option<RepoId>,
    pub subject_digest: Option<Digest>,
    pub timeout_ms: i64,
    /// The worker pool of an external kind (E02 AD-56).
    pub pool: Option<String>,
    /// E03: not leased before this time (a timer, AD-65); `None`: now.
    pub not_before: Option<Millis>,
}

/// What a lease request asks for.
#[derive(Clone, Debug, PartialEq)]
pub struct LeaseQuery {
    pub kinds: Vec<String>,
    pub capabilities: Vec<String>,
    pub max: usize,
    pub holder: String,
    pub ttl: Millis,
    /// The pools the caller may lease from (E02 AD-56); `None` for an
    /// admin principal, who leases every job, pool-less ones included.
    pub pools: Option<Vec<String>>,
    /// E06 story 6.2: the build cost caps, applied to the jobs of
    /// `cap.kind` only.
    pub cap: Option<LeaseCap>,
}

/// Limits on leasing one kind (E06 `build.max_concurrent`,
/// `build.daily_cpu_hours`), checked in the lease transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseCap {
    pub kind: String,
    /// At most this many jobs of the kind leased at once (unexpired
    /// leases), installation-wide.
    pub max_leased: Option<usize>,
    /// Only jobs of the kind at this priority or a lower number.
    pub max_priority: Option<i64>,
    /// E06 story 6.5: jobs of the kind at this priority or a higher number
    /// leave one of `max_leased` free for the others (none is left where it
    /// is 1).
    pub spare_from: Option<i64>,
    /// E06 story 6.5 (`[[build.targets]] max_concurrent`): under
    /// `max_leased`, at most this many jobs of the kind leased at once
    /// among those whose first required capability starts with the prefix
    /// (`build:<target>:`). A job's capability names its target whichever
    /// release planned it.
    pub per_capability: Vec<(String, usize)>,
}

/// The outcome of a job result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion {
    Recorded,
    AlreadyDone,
}

/// A named lease with its fencing number (Hub `leases`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    pub name: String,
    pub holder: String,
    pub fencing: i64,
    pub expires_at: Millis,
}

/// A scheduler-only write's fence (AD-40): it changes something only
/// while the lease `lease` is held with `fencing` and unexpired, else
/// [`crate::StoreError::FencedOut`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fence<'a> {
    pub lease: &'a str,
    pub fencing: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapAdmin {
    pub id: RowId,
    pub created_at: Millis,
    /// Lowercase hex SHA-256 of the token.
    pub token_hash: String,
    /// `osr_…<last4>`.
    pub hint: String,
}

/// Events and jobs written in the same transaction as a change (AD-25).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Outbox {
    pub events: Vec<NewEvent>,
    pub jobs: Vec<NewJob>,
    /// E03 story 3.3: exemption, scanner-state and rescan-run rows written
    /// in the same transaction (AD-62, AD-67), applied before the events.
    pub trust: Vec<TrustWrite>,
    /// E06 story 6.2: build scheduler rows (waits, watches, requests),
    /// applied after the jobs.
    pub builds: Vec<BuildWrite>,
    /// The result an internal job's handler stores with its completion
    /// (story 6.2 review F240: `build.rank` records its ranking source); `None`
    /// elsewhere.
    pub result: Option<Value>,
    /// E09 story 4: what the staged file names, written with its artifact
    /// row by [`crate::LifecycleRepo::stage`] (also when the file is staged
    /// again), and the version of the reader that found it; `None`
    /// elsewhere, and when its type records no links.
    pub links: Option<(i64, FileLinks)>,
}

/// What a reader found that a file names (E09 story 4; migration 0031).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileLinks {
    /// At most one per kind and target.
    pub links: Vec<FileLink>,
    /// Why the file may name others; `None`: these are all.
    pub gap: Option<LinkGap>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileLink {
    /// What the target is, such as `julia_artifact`.
    pub kind: String,
    pub target: String,
    /// JSON of the type's own.
    pub meta: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkGap {
    pub kind: GapKind,
    /// In words, for people.
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapKind {
    /// A part of the file was not read.
    Unreadable,
    /// The file chooses what it names when it runs.
    Dynamic,
}

impl GapKind {
    pub fn as_str(self) -> &'static str {
        match self {
            GapKind::Unreadable => "unreadable",
            GapKind::Dynamic => "dynamic",
        }
    }
}

/// What the store knows a file to name. Only [`LinkAnswer::Nothing`] says
/// that it names nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkAnswer {
    /// These, and no others. Never empty.
    These(Vec<FileLink>),
    Nothing,
    /// `known`, and perhaps others.
    Unknown {
        known: Vec<FileLink>,
        why: Unknown,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unknown {
    /// Not read yet, or only by an older reader; it will be.
    Unread,
    /// Read, and it stays unknown.
    Gap(LinkGap),
}

/// For how many of the files a repository holds what they name is unknown
/// (E09 story 4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkCoverage {
    /// [`Unknown::Unread`].
    pub unread: i64,
    /// [`GapKind::Unreadable`].
    pub unreadable: i64,
    /// [`GapKind::Dynamic`].
    pub dynamic: i64,
}

impl LinkCoverage {
    /// Whether what every file names is known: then, and only then, a
    /// target no file links to is named by none of them.
    pub fn all_known(&self) -> bool {
        *self == Self::default()
    }
}

/// `not_before` of a parked build job (2286-11-20): leased only once
/// released, when every key it waits on is built (E06 story 6.2).
pub const PARKED: Millis = 9_999_999_999_999;

/// What decides which files packages list ([`crate::IndexDocRepo::package_states`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageStates {
    /// The revisions of the repositories asked about, summed: their settings.
    pub settings: i64,
    /// A package not in it has no decision and no observed file.
    pub packages: std::collections::BTreeMap<String, PackageState>,
}

/// One package's: any change to a decision about a file of it, or to what
/// its upstream lists of it, changes this.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageState {
    /// Its current decisions, their revisions summed, and the newest's id.
    pub decisions: i64,
    pub revisions: i64,
    pub newest: Option<String>,
    /// Its observed files, and when the last of them was written.
    pub files: i64,
    pub refreshed_at: Option<Millis>,
}

/// `last_error` of a build job blocked by a failed dependency (E06 story
/// 6.2): it is never attempted until it is planned again.
pub const BUILD_BLOCKED_BY: &str = "build.blocked_by";

/// `last_error` prefix of a build job cancelled because its target, R
/// minor or image left the configuration (E06 story 6.5; code
/// `build.out_of_scope`): dead with no key, never a failure, and queued
/// again when it is planned again.
pub const BUILD_OUT_OF_SCOPE: &str = "build.out_of_scope";

/// The prefix of the `last_error` of a build whose source or a dependency
/// was not published any more when its result came (story 6.1 review F69).
pub const BUILD_INPUTS_UNPUBLISHED: &str = "build.inputs_unpublished";

/// The state of the installation's `build.scope` pass (E06 story 6.5),
/// kept as its job's result: which builds the configuration of the acting
/// scheduler wants, and how far the published sources were planned for
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildScope {
    /// Counts the scopes recorded. A run of the pass writes its page only
    /// over the generation it read: recorded in between, the newer scope
    /// (and the pass it starts) stays ([`crate::JobRepo::complete_job`]).
    pub generation: i64,
    /// The capability of each build in scope (target, R minor, image),
    /// sorted.
    pub scope: Vec<String>,
    /// The last source decision planned, while unfinished.
    pub after: Option<DecisionId>,
    /// The source a run stopped inside, with the (target, R minor) it is
    /// planned up to. It counts for that source only: by the next run it may
    /// be gone, or have another before it.
    pub at: Option<(DecisionId, (String, String))>,
    /// Every published source was planned for `scope` or a wider one.
    pub complete: bool,
}

/// The entry of a recorded scope that says that the software trees of the
/// Bioconductor release repositories are built too (`[build]
/// bioconductor`; story 6.5 crit 2). Never alone: with no target nothing
/// is built.
pub const BIOCONDUCTOR_SCOPE: &str = "bioconductor";

/// What the key of a Bioconductor release's build holds after its inputs,
/// before the release (registry-build `Home::key`).
pub const BIOCONDUCTOR_KEY: &str = ":bioc-";

/// The directories an R source package is stored under: none in a `cran`
/// repository, its tree in a Bioconductor release (registry-build asserts
/// that these are the type's trees).
pub const SOURCE_DIRS: &[&str] = &[
    "",
    "bioc/",
    "data/annotation/",
    "data/experiment/",
    "workflows/",
    "books/",
];

/// A published source that waits for a package its repository holds no
/// source of (story 6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingSource {
    pub package: String,
    pub version: String,
    /// The missing package.
    pub missing: String,
}

/// Which sources a `build.scope` pass plans
/// ([`crate::BuildRepo::plannable_sources`]): of the active repositories
/// of a type, the files under `dir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedSources {
    pub repo_type: String,
    /// One of [`SOURCE_DIRS`].
    pub dir: String,
    /// Every published source of a proxy, not only those a build request
    /// names.
    pub all_of_proxies: bool,
}

impl BuildScope {
    /// `scope` with its [`BIOCONDUCTOR_SCOPE`] entry apart: a node that
    /// does not know the switch reads and compares targets only.
    pub fn to_json(&self) -> Value {
        let builds: Vec<&String> = self
            .scope
            .iter()
            .filter(|s| *s != BIOCONDUCTOR_SCOPE)
            .collect();
        serde_json::json!({
            "generation": self.generation,
            "scope": builds,
            "bioconductor": builds.len() != self.scope.len(),
            "after": self.after.map(|a| a.to_string()),
            "at": self.at.as_ref().map(|(d, pair)| (d.to_string(), pair)),
            "complete": self.complete,
        })
    }

    pub fn of(result: Option<&Value>) -> Option<Self> {
        let r = result?;
        Some(Self {
            generation: r["generation"].as_i64().unwrap_or(0),
            // As the configuration writes it: sorted, this entry first.
            scope: (r["bioconductor"] == true)
                .then(|| BIOCONDUCTOR_SCOPE.to_owned())
                .into_iter()
                .chain(
                    r["scope"]
                        .as_array()?
                        .iter()
                        .filter_map(|s| s.as_str().map(str::to_owned)),
                )
                .collect(),
            after: r["after"].as_str().and_then(|a| a.parse().ok()),
            at: serde_json::from_value(r["at"].clone())
                .ok()
                .and_then(|(d, pair): (String, _)| Some((d.parse().ok()?, pair))),
            complete: r["complete"].as_bool()?,
        })
    }
}

/// What entering a build scope did ([`crate::BuildRepo::enter_build_scope`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeEntered {
    /// How many waiting builds were cancelled, by the capability they
    /// required (`build:<target>:<r_minor>:<image digest>`).
    pub cancelled: std::collections::BTreeMap<String, u64>,
    /// Whether the `build.scope` job was queued.
    pub queued: bool,
}

/// A build scheduler write of an outbox (E06 story 6.2; migration 0021).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildWrite {
    /// The parked build job of `cache_key` waits on these dependency keys
    /// (and builds with `payload`, the plan's latest): blocked when one is
    /// failed, released when every one is built (none: now). Only a job
    /// still queued and parked is touched.
    Wait {
        cache_key: String,
        deps: Vec<BuildDep>,
        payload: Value,
    },
    /// Plan `decision` again when a source of `package` is published in
    /// `repo`. `missing`: the plan found no source of `package` there; when
    /// one is published by the time this is written (the plan read an
    /// older state), the decision's re-plan is queued at once instead
    /// (story 6.2 review F202).
    Watch {
        repo: RepoId,
        package: String,
        decision: DecisionId,
        missing: bool,
    },
    /// The watches of `decisions` on (`repo`, `package`) are done (their
    /// plans are queued in the same outbox); a watch written since the
    /// plan read them stays.
    Unwatch {
        repo: RepoId,
        package: String,
        decisions: Vec<DecisionId>,
    },
    /// A want of the on-demand or ranked tier; an existing one keeps the
    /// better (lower) band.
    Request(BuildRequest),
    /// The `tier` requests of `repo` not written again since `before` are
    /// gone (story 6.2 review F232: a package that left the ranking), of
    /// the (target, R minor) pairs of `scope` only: a run writes no
    /// request of a target switched off, whose requests are kept for when
    /// it is switched on again (story 6.5).
    PruneRequests {
        repo: RepoId,
        tier: String,
        before: Millis,
        scope: Vec<(String, String)>,
    },
    /// Plan `decision` (`build.plan`) when the installation's recorded
    /// scope ([`BuildScope`]) is not empty, read in this transaction: a
    /// node that builds nothing itself published it, and the node that
    /// schedules may (E06 story 6.5, ruling F484). Nothing is written
    /// where nothing is built, nor where the scope lacks what it `needs`
    /// ([`BIOCONDUCTOR_SCOPE`]).
    PlanIfScoped {
        repo: RepoId,
        decision: DecisionId,
        needs: Option<String>,
    },
    /// The `build.scope` pass starts again from the first source, for the
    /// scope recorded, as a new generation (a run in flight is dropped
    /// when it completes). Nothing where no scope, or an empty one, is
    /// recorded. A repository set active again (story 6.5, ruling F481):
    /// a pass skipped its sources while it was not. `needs` as above.
    RestartScope { needs: Option<String> },
    /// Plan `decision` again when a source of `package` newer than `seen`
    /// is published in `repo` (ruling F516: a dependency of a build left
    /// failed). `seen` is the repository's `head_seq` from before the plan
    /// read its sources: one published since, and before this is written,
    /// found no watch to fire, so the re-plan is queued at once instead.
    WatchSince {
        repo: RepoId,
        package: String,
        decision: DecisionId,
        seen: i64,
    },
    /// The failed key `cache_key` is built again, with another system
    /// requirement list than any it failed with (ruling F514). Only the
    /// failure read (`failed_at`, the key's `updated_at`) and only a key
    /// that has no binary and whose build job is not leased: its row is
    /// deleted, with `fingerprint` (the list it failed with) and the
    /// failure kept in `build_reopens`; its build job is queued as `job`
    /// says; one retry is counted, so the retry sweep plans what it blocked
    /// again.
    Reopen {
        cache_key: String,
        failed_at: Millis,
        fingerprint: String,
        job: Box<NewJob>,
    },
    /// The failed key `cache_key` (its failure of `failed_at`) was compared
    /// with what it would be built with now, in every repository that wants
    /// it, and stays failed; `stamp` names the rules compared with (rulings
    /// F515, F519). Written by the comparison itself, never by who asks for
    /// it. The failure stays the same one.
    Examined {
        cache_key: String,
        failed_at: Millis,
        stamp: String,
    },
    /// A rebuild was refused where it would replace a binary (E06 story 6.7,
    /// ruling F786): `event` (`binary.supersede_refused`, with the
    /// repository, the new digest, the code as its reason and
    /// `served_digest` in its payload) is written, unless the newest event
    /// of that repository and digest about a replacement says the same.
    Refused(Box<NewEvent>),
    /// The retry sweep queued a re-plan of the build of `cache_key`, blocked
    /// (dead since `finished_at`) by one that goes on: counted in its
    /// job's result (`replans`, `replanned_at`), so that a build nothing
    /// wants any more is not planned again for ever.
    Replanned {
        cache_key: String,
        finished_at: Millis,
    },
}

/// The last `build.examine` job of a failed key (ruling F519).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildExamination {
    pub cache_key: String,
    pub state: JobState,
    pub finished_at: Option<Millis>,
    /// The rules of the node that asked for it.
    pub stamp: String,
}

/// The member of a failed key's `failure` naming the rules it was last
/// examined with ([`BuildWrite::Examined`]).
pub const SYSREQS_EXAMINED: &str = "sysreqs_examined";

/// A list a build key failed with before it was reopened
/// ([`BuildWrite::Reopen`]; `build_reopens`, migration 0027).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildReopen {
    pub cache_key: String,
    pub fingerprint: String,
    /// The failed key's failure as it was.
    pub failure: Value,
    pub failed_at: Millis,
    pub reopened_at: Millis,
}

/// A dependency key a parked build waits on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildDep {
    pub cache_key: String,
    pub package: String,
    pub version: String,
}

/// A build want of a repository (`build_requests`): `version` `*` is the
/// newest published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildRequest {
    pub repo: RepoId,
    pub package: String,
    pub version: String,
    pub target: String,
    pub r_minor: String,
    /// `on_demand` | `ranked`.
    pub tier: String,
}

impl Outbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an event; returns its index, which membership operations
    /// use to take the event's `seq`.
    pub fn event(&mut self, e: NewEvent) -> usize {
        self.events.push(e);
        self.events.len() - 1
    }

    pub fn job(&mut self, j: NewJob) {
        self.jobs.push(j);
    }

    /// Adds an exemption, scanner-state or rescan-run write.
    pub fn trust(&mut self, w: TrustWrite) {
        self.trust.push(w);
    }

    /// Adds a build scheduler write.
    pub fn build(&mut self, w: BuildWrite) {
        self.builds.push(w);
    }

    /// Drops what plans of closures that share packages repeat: a job equal
    /// to an earlier one but for its priority (the better one stays), a
    /// wait equal to the last one of its key, and a watch written already.
    /// Applying one twice changes nothing, but each costs statements while
    /// every other write waits (E06 story 6.5).
    pub fn drop_repeats(&mut self) {
        use std::collections::{HashMap, HashSet};
        let mut at: HashMap<(String, String), usize> = HashMap::new();
        let mut jobs: Vec<NewJob> = Vec::with_capacity(self.jobs.len());
        for j in std::mem::take(&mut self.jobs) {
            let key = (j.kind.clone(), j.idempotency_key.clone());
            if let Some(kept) = at.get(&key).and_then(|i| jobs.get_mut(*i)) {
                let best = kept.priority.min(j.priority);
                // A build one plan wants itself and another as a dependency
                // is requeued as the first says.
                let dedupe = match (kept.dedupe, j.dedupe) {
                    (Dedupe::RearmOnPlanDead, Dedupe::RearmOnDead) => j.dedupe,
                    (Dedupe::RearmOnDead, Dedupe::RearmOnPlanDead) => kept.dedupe,
                    (_, other) => other,
                };
                let same = NewJob {
                    priority: kept.priority,
                    dedupe: match (kept.dedupe, dedupe) {
                        (Dedupe::RearmOnPlanDead, Dedupe::RearmOnDead) => kept.dedupe,
                        _ => dedupe,
                    },
                    ..j.clone()
                } == *kept;
                if same {
                    kept.priority = best;
                    kept.dedupe = dedupe;
                    continue;
                }
            }
            at.insert(key, jobs.len());
            jobs.push(j);
        }
        self.jobs = jobs;
        let mut waits: HashMap<String, usize> = HashMap::new();
        let mut watches: HashSet<(RepoId, String, DecisionId, bool)> = HashSet::new();
        let mut builds: Vec<BuildWrite> = Vec::with_capacity(self.builds.len());
        for w in std::mem::take(&mut self.builds) {
            match &w {
                BuildWrite::Wait { cache_key, .. } => {
                    if waits.get(cache_key).and_then(|i| builds.get(*i)) == Some(&w) {
                        continue;
                    }
                    waits.insert(cache_key.clone(), builds.len());
                }
                BuildWrite::Watch {
                    repo,
                    package,
                    decision,
                    missing,
                } => {
                    if !watches.insert((*repo, package.clone(), *decision, *missing)) {
                        continue;
                    }
                }
                // It may delete one: a watch after it is a new one.
                BuildWrite::Unwatch { .. } => watches.clear(),
                // It queues the key's job anew: a wait after it counts.
                BuildWrite::Reopen { cache_key, .. } => {
                    waits.remove(cache_key);
                }
                _ => {}
            }
            builds.push(w);
        }
        self.builds = builds;
    }

    /// Appends everything of `other`.
    pub fn extend(&mut self, other: Outbox) {
        self.events.extend(other.events);
        self.jobs.extend(other.jobs);
        self.trust.extend(other.trust);
        self.builds.extend(other.builds);
        if other.result.is_some() {
            self.result = other.result;
        }
    }
}

/// An adapter's announced version and data epoch (scanner-adapter.yaml
/// `epochs`; AD-62).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannerState {
    pub name: String,
    pub version: String,
    pub db_epoch: String,
    pub announced_at: Millis,
    pub announced_by_kind: String,
    pub announced_by_id: Option<String>,
}

/// One fan-out of rescans for an adapter's (version, epoch) (AD-62).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescanRun {
    pub id: RowId,
    pub created_at: Millis,
    pub adapter: String,
    pub adapter_version: String,
    pub db_epoch: String,
    /// The last digest a page enqueued (`None` before the first page).
    pub cursor: Option<String>,
    pub enqueued: i64,
    /// `running`, `done` or `superseded`.
    pub state: String,
    pub finished_at: Option<Millis>,
}

/// An exemption of one finding of one digest in one repository (AD-67).
/// Never deleted (INV-9): revoked and expired ones stay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exemption {
    pub id: RowId,
    pub created_at: Millis,
    pub repo_id: RepoId,
    pub digest: Digest,
    /// A finding id or one of its aliases.
    pub finding_id: String,
    /// Only that adapter's finding, when set (a grant that names none
    /// stores the adapter whose verdict held the finding: story 3.3
    /// review F7).
    pub adapter: Option<String>,
    /// `malware` when the grant named a malware finding: only such an
    /// exemption covers a malware finding (OQ-31; story 3.3 review F7).
    pub finding_kind: Option<String>,
    pub reason: String,
    pub expires_at: Millis,
    pub approver_kind: String,
    pub approver_id: Option<String>,
    /// `active`, `expired` or `revoked`.
    pub state: String,
    pub ended_at: Option<Millis>,
    pub ended_by_kind: Option<String>,
    pub ended_by_id: Option<String>,
}

impl Exemption {
    /// Whether it exempted its finding at `at` (granted before, not yet
    /// ended or expired).
    pub fn active_at(&self, at: Millis) -> bool {
        self.created_at <= at && at < self.expires_at && self.ended_at.is_none_or(|e| at < e)
    }
}

/// A trust-table write carried by an [`Outbox`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustWrite {
    /// Inserts an exemption.
    Exemption(Exemption),
    /// Ends an active exemption (`expired` or `revoked`); one already
    /// ended fails the transaction with `Conflict`.
    EndExemption {
        id: RowId,
        state: String,
        by_kind: String,
        by_id: Option<String>,
        at: Millis,
    },
    /// Sets an adapter's state, compare-and-set on the `(version, epoch)`
    /// read before (`None`: no row).
    Scanner {
        state: ScannerState,
        expected: Option<(String, String)>,
    },
    /// Inserts a rescan run; the adapter's other `running` runs become
    /// `superseded`.
    RescanRun(RescanRun),
    /// Records a page of a `running` run (else `Conflict`): the new cursor,
    /// the jobs it enqueued, and whether it was the last.
    AdvanceRun {
        id: RowId,
        cursor: Option<String>,
        enqueued: i64,
        done: bool,
        at: Millis,
    },
    /// E07 story 7.2: a verified attestation about one file of one
    /// repository. Written in the transaction that stages the file; one
    /// already stored for the same file and predicate type is a
    /// [`crate::StoreError::Conflict`], never silently dropped (code review
    /// 7.2 F8).
    Attestation(Attestation),
    /// E07 story 7.2: an SBOM attached to a file; the same document for
    /// the same file again is a [`crate::StoreError::Conflict`] (the caller
    /// reads the stored one).
    Sbom(Sbom),
}

/// One file of one repository and the digest of its bytes: what an
/// attestation or SBOM is about (code review 7.2 F1, F2: never the bytes
/// alone, which other repositories and names share).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileKey {
    pub repo_id: RepoId,
    pub package: String,
    pub version: String,
    pub filename: String,
    pub digest: Digest,
}

/// A verified attestation about a file (spine AD-22): stored once per
/// (file, predicate type), ecosystem-neutral. The registry verifies and
/// serves attestations; it never issues one (OQ-8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub id: RowId,
    pub created_at: Millis,
    pub file: FileKey,
    pub predicate_type: String,
    /// The attestation re-serialised from its verified fields, a
    /// content-addressed doc blob.
    pub bundle_digest: Digest,
    /// The signer bound to the trusted publisher (JSON object).
    pub publisher: Value,
    pub verified_at: Millis,
    /// When the transparency log integrated the entry (seconds).
    pub integrated_time: i64,
    pub log_index: i64,
    pub created_by_kind: String,
    pub created_by_id: Option<String>,
}

/// A software bill of materials attached to a file (spine AD-22, E07
/// R7): a CycloneDX or SPDX JSON document, a content-addressed doc blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sbom {
    pub id: RowId,
    pub created_at: Millis,
    pub file: FileKey,
    pub digest: Digest,
    /// `cyclonedx` or `spdx`.
    pub format: String,
    pub spec_version: String,
    pub media_type: String,
    pub size: i64,
    pub created_by_kind: String,
    pub created_by_id: Option<String>,
}

/// The result of staging an artifact into a repository (AD-28).
#[derive(Clone, Debug, PartialEq)]
pub enum StageOutcome {
    /// A new decision was created in state `staged`.
    Created(Decision),
    /// The repository already has a current decision for this artifact.
    Existing(Decision),
    /// The (package, version, filename) is claimed by another digest.
    Claimed { holder: Decision, digest: Digest },
}

/// What to stage.
#[derive(Clone, Debug, PartialEq)]
pub struct StageWrite {
    pub blob: Blob,
    /// Inserted unless an artifact with the same key exists; then the
    /// existing id must equal this one (else [`crate::StoreError::Conflict`]).
    pub artifact: Artifact,
    pub decision: Decision,
    /// Written with a new decision when the uploader may stage but not
    /// publish (AD-57); ignored when the decision exists already.
    pub hold: Option<PublishHold>,
}

/// What takes a built binary's file name over (E06 story 6.7).
#[derive(Clone, Debug, PartialEq)]
pub enum Superseding {
    /// A binary this repository has no decision for: its blob, its artifact
    /// (as [`StageWrite::artifact`]) and its decision, which is written in
    /// the state it comes with (`published`, or `yanked` where the old one
    /// is).
    New {
        blob: Blob,
        artifact: Box<Artifact>,
        decision: Box<Decision>,
    },
    /// A binary superseded here before comes back: its own decision, at the
    /// `revision` read, becomes current again in `state`: `yanked` when it
    /// or the old one is, else `published`.
    Returning {
        id: DecisionId,
        revision: i64,
        state: DecisionState,
    },
}

/// A rebuild replacing the built binary of decision `old` under its file
/// name ([`crate::LifecycleRepo::supersede_derived`]).
#[derive(Clone, Debug, PartialEq)]
pub struct SupersedeWrite {
    pub old: DecisionId,
    /// The revision `old` was read at.
    pub old_revision: i64,
    pub by: Superseding,
    /// What the new bytes were judged by.
    pub judged: Judged,
    /// The id of the new membership row.
    pub membership: MembershipId,
    /// The outbox events whose seqs close the old row and open the new one.
    pub close_event: usize,
    pub open_event: usize,
}

/// What [`crate::LifecycleRepo::supersede_derived`] did; only `Superseded`
/// wrote anything.
#[derive(Clone, Debug, PartialEq)]
pub enum SupersedeOutcome {
    /// The new holder of the name.
    Superseded(Box<Decision>),
    /// The old file or the new one is no built binary (an upload, a proxied
    /// or an imported file), or they are not built from one source: INV-3
    /// keeps the name.
    NotDerived,
    /// The source is not `published` now: nothing new is served from it.
    SourceNotPublished,
    /// A verdict of the new bytes, or an exemption, came or went since they
    /// were judged: judge again.
    JudgedAgain,
}

/// A membership change made with a decision transition (AD-29).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MembershipOp {
    None,
    /// Opens a row; `added_seq` is the seq of outbox event `event`.
    Open {
        id: MembershipId,
        event: usize,
        yanked: bool,
    },
    /// Closes the decision's open row at the seq of outbox event `event`.
    Close {
        event: usize,
    },
    /// Closes the open row and opens a new one with `yanked` set, which
    /// keeps the closed one's `key_seq`.
    Reopen {
        close_event: usize,
        id: MembershipId,
        open_event: usize,
        yanked: bool,
    },
}

/// A decision state change, compare-and-set on the state (and the revision
/// when given).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionWrite {
    pub decision_id: DecisionId,
    pub from: DecisionState,
    pub to: DecisionState,
    pub reason: Option<String>,
    pub expected_revision: Option<i64>,
    pub membership: MembershipOp,
    /// E03: what else the write sets on the decision (story 3.2).
    pub extra: DecisionExtra,
}

/// What a caller judged bytes by before publishing them unscanned (a built
/// binary), compared again in the commit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Judged {
    /// Every stored verdict of the bytes, of any status.
    pub verdicts: std::collections::BTreeSet<VerdictId>,
    /// The `active` exemptions of the bytes in the repository they are
    /// published in.
    pub exemptions: std::collections::BTreeSet<RowId>,
    /// The policy sets of that repository and of its organisation, each at
    /// its revision.
    pub policy: std::collections::BTreeSet<(RowId, i64)>,
    /// Each announced adapter's (name, version, data epoch): which of its
    /// verdicts is its latest follows it.
    pub epochs: std::collections::BTreeSet<(String, String, String)>,
}

/// What a transition sets beside the state (E03 story 3.2). A write may
/// keep the state (`from == to`): a policy-revision move, a flag change, a
/// min_age timer or an approval that does not complete a review.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecisionExtra {
    /// The policy revision the decision is now under (AD-65).
    pub policy_revision: Option<String>,
    /// The full flag set (AD-68): replaces the `decision_flags` rows of
    /// the decision's (repository, artifact) and sets `flagged`.
    pub flags: Option<Vec<Flag>>,
    /// `Some(x)`: sets `not_before` to `x`.
    pub not_before: Option<Option<Millis>>,
    /// An approval row to insert (AD-66); a repeat by the same person and
    /// action is not inserted again.
    pub approval: Option<Approval>,
    /// E03 (AD-69): the basis of an entry into `published` (from any state
    /// but `yanked`); `None` there means `verdicts`. On a `published` stay,
    /// `Some` replaces the basis. Ignored otherwise.
    pub publish_basis: Option<String>,
    /// E03 (story 3.3 review F9): the required adapters in force, written
    /// with the basis (whenever the basis is).
    pub published_required: Option<Vec<String>>,
    /// The write is made only while what the bytes were judged by is
    /// unchanged; otherwise it is a conflict, and the caller judges again.
    /// For a decision that leaves `staged`, which no evaluation of the
    /// digest looks at.
    pub judged: Option<Judged>,
}

/// A finding behind the `flagged` annotation (AD-68).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Flag {
    pub adapter: String,
    pub finding_id: String,
    pub kind: String,
    pub severity: String,
}

/// One reviewer action on an `awaiting_review` decision (AD-66).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub id: RowId,
    pub created_at: Millis,
    pub repo_id: RepoId,
    pub artifact_id: ArtifactId,
    pub decision_id: DecisionId,
    /// `approve` or `reject`.
    pub action: String,
    pub principal_kind: String,
    pub principal_id: String,
    /// Who the person is, across their tokens: `<kind>:<id>`.
    pub person_key: String,
    pub note: Option<String>,
    /// What was approved: `sha256:` of the policy revision and the
    /// digest's completed verdicts. Only approvals on the decision's
    /// current basis count (review F19).
    pub basis: String,
}

/// An organisation default (`repo_id = None`) or repository policy set
/// (AD-63; policy.schema.json).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySetRow {
    pub id: RowId,
    pub created_at: Millis,
    pub updated_at: Millis,
    /// Compare-and-set counter (`If-Match`).
    pub revision: i64,
    pub org_id: OrgId,
    pub repo_id: Option<RepoId>,
    /// The TOML as saved.
    pub source: String,
    /// Canonical JSON of the set with defaults applied.
    pub normalised: String,
}

/// An effective policy set by its revision hash (immutable).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRevisionRow {
    pub hash: String,
    pub created_at: Millis,
    pub normalised: String,
}

/// A file of a proxy repository's upstream, as last observed (AD-38).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamFile {
    pub id: RowId,
    pub repo_id: RepoId,
    pub package: String,
    pub version: String,
    pub filename: String,
    /// Absolute URL of the file upstream.
    pub url: String,
    /// Lowercase hex sha256 the upstream announced, if it did.
    pub upstream_sha256: Option<String>,
    pub observed_at: Millis,
    pub refreshed_at: Millis,
    /// What the upstream's index says about the file (story 5.1); `Null`
    /// when the type keeps nothing (migration 0014).
    pub meta: serde_json::Value,
    /// What the upstream announced besides the digest (migration 0015).
    pub announced: UpstreamMeta,
}

/// What an upstream page says of a file besides its digest; each `None`
/// (or empty) when it said nothing (E07 story 7.1 review F4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpstreamMeta {
    pub size: Option<i64>,
    /// Yanked upstream (PEP 592): `Some` with the reason, empty when it
    /// gave none.
    pub yanked: Option<String>,
    /// When it was uploaded upstream (PEP 700), ms since the epoch.
    pub upload_time: Option<Millis>,
    /// Its version is a pre-release (the type's reading).
    pub prerelease: bool,
    /// Facts the type reads before the file is fetched (pypi:
    /// `requires_python`), name to text.
    pub facts_extra: std::collections::BTreeMap<String, String>,
}

/// A file seen in an upstream package document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedFile {
    pub version: String,
    pub filename: String,
    pub url: String,
    pub upstream_sha256: Option<String>,
    /// See [`UpstreamFile::meta`].
    pub meta: serde_json::Value,
    /// See [`UpstreamFile::announced`].
    pub announced: UpstreamMeta,
}

/// A package seen in an upstream index and not observed before (E09 story
/// 3): its files, and the jobs that commit with them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NewUpstream {
    pub package: String,
    pub files: Vec<ObservedFile>,
    pub jobs: Vec<NewJob>,
}

/// One column of the live schema, for the parity check (AD-27).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ColumnInfo {
    pub table: String,
    pub column: String,
    /// `text` or `int`.
    pub kind: String,
    pub nullable: bool,
}

/// A row of `schema_migrations`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedMigration {
    pub number: i64,
    pub applied_at: Millis,
    pub min_compatible: i64,
}

/// A background seed of a proxy repository (api-v1 `seedRepo`, `getSeed`).
#[derive(Clone, Debug, PartialEq)]
pub struct Seed {
    pub id: RowId,
    pub created_at: Millis,
    pub updated_at: Millis,
    pub repo_id: RepoId,
    /// The request as accepted: `{packages: [...]}` or `{top: n}`.
    pub request: Value,
    /// Whether its packages are listed (`seed_items`) and queued.
    pub planned: bool,
    /// How many packages it lists, once planned.
    pub total: i64,
}

/// An admin's historical package set for a proxy (story 5.3; OQ-5): a
/// seed run `as_of` a date before the proxy first observed anything. Its
/// dated view answers `date` and later days up to that first observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotImport {
    pub id: RowId,
    pub repo_id: RepoId,
    /// `YYYY-MM-DD`.
    pub date: String,
    pub seed_id: RowId,
    /// Where its view's documents were last stored (`view_cache`); `None`
    /// before the first render.
    pub view_key: Option<String>,
    pub created_at: Millis,
    pub updated_at: Millis,
}

/// A client wanted a file the repository did not have, so another was
/// served (story 5.3: a binary fell back to the source). One a day per
/// key counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryDemand {
    pub repo_id: RepoId,
    pub package: String,
    pub version: String,
    /// What was wanted (`{"r_minor": "4.5", "target": "ubuntu-24.04-x86_64"}`),
    /// as canonical JSON (keys sorted).
    pub wanted: String,
    /// The UTC day, `YYYY-MM-DD`.
    pub day: String,
}

/// One package of a seed, as planned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedItem {
    /// Position in the seed, from 0.
    pub idx: i64,
    /// `name` or `name==version`, as reported in `unknown`.
    pub label: String,
    pub package: String,
    pub version: Option<String>,
    /// The idempotency key of the `proxy.seed_package` job that handles it.
    pub job_key: String,
}

/// What handling one package of a seed did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeedOutcome {
    pub enqueued: i64,
    pub already_known: i64,
    /// The upstream does not have the package (or the listed version).
    pub unknown: bool,
}

/// A seed's progress, summed over its packages.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedProgress {
    /// Packages handled, failed ones included.
    pub processed: i64,
    pub enqueued: i64,
    pub already_known: i64,
    /// Labels of packages the upstream does not have, in seed order.
    pub unknown: Vec<String>,
    /// Labels of packages whose job went dead, in seed order.
    pub failed: Vec<String>,
}

/// A rendered virtual or dated index document (AD-37 `view_cache`):
/// `(repo, view_key, doc_key, variant)` names it, its digest is its blob.
#[derive(Clone, Debug, PartialEq)]
pub struct ViewDoc {
    pub id: RowId,
    pub repo_id: RepoId,
    /// `d:<date>[:…]` for a dated view, `v:<…>` for a live virtual one.
    pub view_key: String,
    pub doc_key: String,
    pub variant: String,
    pub digest: Digest,
    pub media_type: String,
    pub created_at: Millis,
    pub last_used_at: Millis,
}

/// A virtual repository's configuration as of an event `seq` (story 1.3
/// review F4): what its dated views resolve through.
#[derive(Clone, Debug, PartialEq)]
pub struct VirtualConfig {
    /// The `seq` from which it is in force (until the next one's).
    pub seq: i64,
    /// The virtual's own config (its allowlist, its member names).
    pub config: serde_json::Value,
    /// Its members by position, each with its config then.
    pub members: Vec<(RepoId, serde_json::Value)>,
}

/// A closed UTC day (AD-17, AD-39): its dated views show the memberships
/// open at `last_seq`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotDay {
    /// `YYYY-MM-DD`.
    pub date: String,
    /// The highest `seq` whose event time is before the next midnight.
    pub last_seq: i64,
    pub closed_at: Millis,
    /// The scheduler lease's fencing number when it was closed.
    pub fencing: i64,
}

/// A local user (E02 story 2.1; sign-in links it to an IdP subject in
/// story 2.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub id: RowId,
    pub created_at: Millis,
    pub updated_at: Millis,
    pub revision: i64,
    pub login: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    /// `active` or `disabled`.
    pub state: String,
    pub idp_issuer: Option<String>,
    pub idp_subject: Option<String>,
    pub last_login_at: Option<Millis>,
}

/// A role bound to a user on a resource (tokens-federation.yaml `roles`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleBinding {
    pub id: RowId,
    pub created_at: Millis,
    pub user_id: RowId,
    pub role: String,
    pub resource: String,
    /// `api` or `idp` (AD-49).
    pub source: String,
    pub granted_by_kind: String,
    pub granted_by_id: Option<String>,
}

/// One `osr_` token of any kind (AD-47). The value is never stored: only
/// `hash`, the lowercase hex SHA-256 of the whole token.
#[derive(Clone, Debug, PartialEq)]
pub struct TokenRow {
    pub id: RowId,
    pub created_at: Millis,
    /// `personal`, `trusted_publishing`, `hub_job`, `julia_refresh` or
    /// `worker`.
    pub kind: String,
    pub name: String,
    pub hash: String,
    /// `osr_…<last4>`.
    pub hint: String,
    /// JSON `[{action, resource}]`.
    pub grants: Value,
    /// `user`, `federation_rule` or `installation`.
    pub owner_kind: String,
    pub owner_id: Option<String>,
    pub expires_at: Option<Millis>,
    pub revoked_at: Option<Millis>,
    pub revoked_by_kind: Option<String>,
    pub revoked_by_id: Option<String>,
    pub created_by_kind: String,
    pub created_by_id: Option<String>,
    /// Federated tokens (`trusted_publishing`, `hub_job`): the subject
    /// token's issuer, subject and `jti`, and the claims the rule matched.
    pub fed_issuer: Option<String>,
    pub fed_subject: Option<String>,
    pub fed_jti: Option<String>,
    pub fed_claims: Option<Value>,
    /// Story 7.2 (review F5, F6): the id-token claims an attestation's
    /// signer is bound to (`job_workflow_ref`, `ref`, `repository_id`,
    /// ... ; tokens-federation.yaml `binding claims`), whether or not the
    /// rule matched them. Not shown as `claims`.
    pub fed_binding: Option<Value>,
}

/// A federation rule (tokens-federation.yaml `x-federation`; AD-54).
#[derive(Clone, Debug, PartialEq)]
pub struct FederationRule {
    pub id: RowId,
    pub created_at: Millis,
    pub updated_at: Millis,
    pub revision: i64,
    pub name: String,
    /// `ci` or `hub`.
    pub kind: String,
    pub issuer: String,
    pub audience: String,
    /// JSON `[{claim, equals | glob}]`.
    pub matchers: Value,
    /// JSON `[{action, resource}]`.
    pub grants: Value,
    pub max_ttl_ms: i64,
    /// `None`: installation-scoped.
    pub scope_org_id: Option<OrgId>,
    pub priority: i64,
    pub enabled: bool,
    pub created_by_kind: String,
    pub created_by_id: Option<String>,
    /// When the issuer's discovery document and JWKS were last read.
    pub jwks_checked_at: Millis,
}

/// The discovery document and JWKS an issuer last served (cached so any
/// replica verifies without refetching at once).
#[derive(Clone, Debug, PartialEq)]
pub struct IssuerJwks {
    pub issuer: String,
    pub discovery: Value,
    pub jwks: Value,
    pub fetched_at: Millis,
}

/// An exchanged subject token's `jti` (AD-54): a second exchange of the
/// same `(issuer, jti)` is a replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FederationJti {
    pub issuer: String,
    pub jti: String,
    /// The subject token's `exp`, in ms.
    pub expires_at: Millis,
}

/// A stage-only upload waiting for someone with `publish` (AD-57).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishHold {
    pub decision_id: DecisionId,
    pub repo_id: RepoId,
    pub artifact_id: ArtifactId,
    pub created_at: Millis,
    pub staged_by_kind: String,
    pub staged_by_id: Option<String>,
    pub released_at: Option<Millis>,
    pub released_by_kind: Option<String>,
    pub released_by_id: Option<String>,
}

/// Which tokens a listing returns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenFilter {
    pub owner_kind: Option<String>,
    pub owner_id: Option<String>,
    pub kind: Option<String>,
}

/// A console session (AD-51). The value is never stored: only `hash`,
/// the lowercase hex SHA-256 of the cookie value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRow {
    pub id: RowId,
    pub hash: String,
    pub user_id: RowId,
    pub created_at: Millis,
    pub expires_at: Millis,
    pub ended_at: Option<Millis>,
    pub idp_issuer: String,
}

/// A sign-in in progress (AD-51): single use, deleted when taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcLogin {
    /// SHA-256 hex of the `state` sent to the IdP.
    pub state_hash: String,
    pub created_at: Millis,
    pub expires_at: Millis,
    /// SHA-256 hex of the `nonce` sent to the IdP.
    pub nonce_hash: String,
    /// The PKCE verifier, kept server-side so any replica finishes it.
    pub code_verifier: String,
    pub return_to: Option<String>,
}

/// Who signs in: a linked user, a local user linked now, or a new one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignInUser {
    Existing(RowId),
    /// Links an IdP subject to a local user that has none yet.
    Link {
        id: RowId,
        issuer: String,
        subject: String,
    },
    Create(User),
}

/// Everything one sign-in writes, in one transaction (AD-49, AD-51).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInWrite {
    pub user: SignInUser,
    /// `idp` bindings to add and to remove (by id).
    pub add: Vec<RoleBinding>,
    pub remove: Vec<RowId>,
    pub session: SessionRow,
}

/// One logged download (AD-53).
#[derive(Clone, Debug, PartialEq)]
pub struct DownloadRow {
    pub id: RowId,
    pub at: Millis,
    pub principal: registry_types::Principal,
    pub org_id: OrgId,
    /// The repository the client addressed (a virtual stays the virtual).
    pub repo_id: RepoId,
    /// The member that held the file (`repo_id` unless virtual).
    pub served_repo_id: RepoId,
    /// `YYYY-MM-DD` for a dated path.
    pub view: Option<String>,
    pub digest: Option<Digest>,
    pub path: String,
    pub decision_id: Option<DecisionId>,
    pub client: String,
    pub source_ip: String,
    pub ranged: bool,
}

/// Anonymous downloads of one (day, repository, digest, decision).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadAgg {
    /// `YYYY-MM-DD` (UTC).
    pub day: String,
    pub repo_id: RepoId,
    pub digest: Digest,
    pub decision_id: Option<DecisionId>,
    pub count: i64,
}

/// Which download rows a search returns (AND of the present filters).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DownloadFilter {
    pub digest: Option<Digest>,
    pub principal_id: Option<String>,
    pub token_id: Option<String>,
    pub org_id: Option<OrgId>,
    pub repo_id: Option<RepoId>,
    /// `at >= from`.
    pub from: Option<Millis>,
    /// `at < to`.
    pub to: Option<Millis>,
}

/// Which events an audit search returns (AND of the present filters).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditFilter {
    pub principal_kind: Option<String>,
    pub principal_id: Option<String>,
    pub token_id: Option<String>,
    pub subject_kind: Option<String>,
    pub subject_id: Option<String>,
    /// An exact type.
    pub event_type: Option<String>,
    /// `<noun>.`: every type of a noun.
    pub type_prefix: Option<String>,
    pub org_id: Option<OrgId>,
    pub repo_id: Option<RepoId>,
    pub digest: Option<Digest>,
    /// `at >= from`.
    pub from: Option<Millis>,
    /// `at < to`.
    pub to: Option<Millis>,
}

/// What a build of a cache key came to (E06 AD-18; `build_keys.state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildState {
    Built,
    /// The negative cache: not built again until an input changes.
    Failed,
}

impl BuildState {
    pub fn as_str(self) -> &'static str {
        match self {
            BuildState::Built => "built",
            BuildState::Failed => "failed",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "built" => Some(BuildState::Built),
            "failed" => Some(BuildState::Failed),
            _ => None,
        }
    }
}

/// What a build subject's key and job say now (E06 story 6.3; migration
/// 0025): one row per cache key the scheduler planned, with its key (when
/// recorded), its build job (when one exists), its scheduled retries and
/// whether it was ever attempted. The failure list, the coverage report
/// and the dead-build retry read these.
#[derive(Clone, Debug, PartialEq)]
pub struct BuildSubject {
    pub cache_key: String,
    pub package: String,
    pub version: String,
    pub target: String,
    pub r_minor: String,
    /// When it was first planned: of two keys of one version the later one
    /// replaces the other (E06 story 6.7).
    pub created_at: Millis,
    /// The key's state, when recorded.
    pub key_state: Option<BuildState>,
    /// A failed key's failure (build-job.yaml `Failure`, plus its log).
    pub key_failure: Option<Value>,
    pub key_updated_at: Option<Millis>,
    pub job_id: Option<JobId>,
    pub job_state: Option<JobState>,
    /// A queued job that waits on its dependencies' keys.
    pub parked: bool,
    pub last_error: Option<String>,
    pub finished_at: Option<Millis>,
    /// A dead job's result (a blocked one names what blocked it).
    pub dead_result: Option<Value>,
    pub subject_digest: Option<Digest>,
    /// Scheduled retries of the build after it went dead for
    /// infrastructure (`build_retries`).
    pub retries: i64,
    /// Leases of the job recorded (`build_attempts`).
    pub attempts: i64,
}

/// A triage of one build failure (E06 story 6.3, R8): the build job and
/// when that failure happened, the admin's note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildTriage {
    pub job_id: JobId,
    pub failed_at: Millis,
    pub note: String,
    pub principal: Principal,
    pub triaged_at: Millis,
}

/// A current published derived binary (E06 story 6.3): what the coverage
/// report counts, and where the install sample installs it from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedBinary {
    pub package: String,
    pub version: String,
    pub r_minor: String,
    /// `<org>/<repository>`, as in the repository's URL paths.
    pub repository: String,
    /// Where the binary came from (E06 story 6.4): `None` built here (a
    /// derived binary), else the import source's name.
    pub imported_from: Option<String>,
}

/// The binary that a repository's key (package, version, R minor) has on a
/// target, served or not (E06 story 6.7: the coverage report).
#[derive(Clone, Debug, PartialEq)]
pub struct BinaryName {
    pub repo: RepoId,
    /// The current decision of the binary.
    pub decision: DecisionId,
    /// What it is, as [`PublishedBinary`] gives it.
    pub binary: PublishedBinary,
    /// Published, and the gate serves it.
    pub serves: bool,
    /// A dependency it was built with is quarantined there.
    pub held: bool,
    /// It is a Bioconductor release's.
    pub release: bool,
    /// Of a built one: its source's decision, if that is published now.
    pub source: Option<DecisionId>,
    /// Of a built one: the key of its build.
    pub cache_key: Option<String>,
}

/// A rebuild that was refused the name of a binary which is that name's
/// still (`binary.supersede_refused`; E06 story 6.7, ruling F786).
#[derive(Clone, Debug, PartialEq)]
pub struct RefusedRebuild {
    pub repo: RepoId,
    /// The current decision of the binary there.
    pub decision: DecisionId,
    pub reason: String,
    pub payload: Value,
    pub at: Millis,
}

/// An upstream binary import source (E06 story 6.4, R9; OQ-6; migration
/// 0026): another OpenSeat registry, r-universe or Posit Public Package
/// Manager, saved by an installation admin.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportSource {
    /// `[a-z0-9-]`, 1 to 64 characters: the key.
    pub name: String,
    /// `openseat`, `r-universe` or `posit-ppm`.
    pub kind: String,
    pub url: String,
    /// Only with a passed terms check.
    pub enabled: bool,
    /// Sources are asked in `priority` (lowest first), then name, order.
    pub priority: i64,
    /// The terms check as last recorded, if any.
    pub terms: Option<TermsCheck>,
    pub revision: i64,
    pub created_at: Millis,
    pub updated_at: Millis,
}

/// A source's terms check as recorded (who, when, reference), and the
/// source it was made for (code review 6.4 F1: a check holds only while
/// the source's `kind` and `url` are these).
#[derive(Clone, Debug, PartialEq)]
pub struct TermsCheck {
    /// `passed` or `failed`.
    pub outcome: String,
    pub reference: String,
    pub by: Principal,
    pub at: Millis,
    /// The source's kind and URL when the check was recorded.
    pub kind: String,
    pub url: String,
}

/// One binary file a `build.import` job asked a source for (migration
/// 0026), per repository, stored file name and source.
#[derive(Clone, Debug, PartialEq)]
pub struct BinaryImport {
    pub repo_id: RepoId,
    /// `<target>/<r_minor>/imported/<package>_<version>.tar.gz`.
    pub filename: String,
    pub source: String,
    pub package: String,
    pub version: String,
    pub target: String,
    pub r_minor: String,
    /// The source file of `package` `version` in the repository
    /// (`<package>_<version>.tar.gz`): the import is listed and served only
    /// while its current decision is published or yanked (ruling F452).
    pub source_filename: String,
    /// The file's URL at the source.
    pub url: String,
    /// The imported bytes (`imported` only).
    pub digest: Option<Digest>,
    /// `imported` or `refused`.
    pub outcome: String,
    /// Why it was refused.
    pub error: Option<String>,
    /// The `MD5sum` the source's index gave for the file when it was
    /// asked (code review 6.4: a refusal holds while the index gives the
    /// same).
    pub asked_md5: Option<String>,
    pub created_at: Millis,
}

/// How build attempts of a target ended (E06 story 6.3): `(target,
/// outcome, count)`.
pub type BuildAttemptCount = (String, String, i64);

/// One cache key's outcome (E06 build-job.yaml; migration 0019), written
/// once by the first result for the key.
#[derive(Clone, Debug, PartialEq)]
pub struct BuildKey {
    pub cache_key: String,
    pub source_digest: Digest,
    pub package: String,
    pub version: String,
    pub target: String,
    pub r_minor: String,
    pub image_digest: String,
    pub state: BuildState,
    /// The binary of a `built` key.
    pub binary: Option<(Digest, i64)>,
    /// The provenance record (build-job.yaml `Provenance`) of a built key.
    pub provenance: Option<Value>,
    /// What failed (build-job.yaml `Failure`) for a `failed` key.
    pub failure: Option<Value>,
    pub job_id: Option<JobId>,
    pub created_at: Millis,
    pub updated_at: Millis,
}

/// Whether `filename` is the stored name of a binary imported from an
/// upstream source (E06 story 6.4): `<target>/<r_minor>/imported/<file>`.
/// The name alone says so: such a file with no `imported` record is an
/// import whose record is missing, and is neither listed nor served.
pub fn is_import_name(filename: &str) -> bool {
    let mut parts = filename.split('/');
    matches!(
        (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next()
        ),
        (Some(_), Some(_), Some("imported"), Some(_), None)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kinds::build_job;
    use registry_types::id::{DecisionId, RepoId};

    /// Story 6.5: what plans repeat is written once, at the best band asked
    /// for; what differs, or comes after a write between that counts, stays.
    #[test]
    fn repeats_of_plans_are_dropped() {
        let job = |key: &str, band: i64, payload: i64| {
            let digest = Digest::from_bytes([7; 32]);
            let p = serde_json::json!({ "p": payload });
            build_job(key, digest, "pool", "build:t:4.5:d", p, 1, band, false)
        };
        let wait = |key: &str, on: &[&str]| BuildWrite::Wait {
            cache_key: key.into(),
            deps: on
                .iter()
                .map(|k| BuildDep {
                    cache_key: (*k).into(),
                    package: "p".into(),
                    version: "1".into(),
                })
                .collect(),
            payload: serde_json::json!({}),
        };
        let (repo, d) = (RepoId::new(), DecisionId::new());
        let watch = |missing| BuildWrite::Watch {
            repo,
            package: "p".into(),
            decision: d,
            missing,
        };
        let unwatch = BuildWrite::Unwatch {
            repo,
            package: "p".into(),
            decisions: vec![d],
        };
        let mut ob = Outbox::new();
        ob.jobs = vec![
            job("a", 66, 1),
            job("b", 63, 1),
            job("a", 63, 1),
            job("a", 60, 2),
        ];
        ob.builds = vec![
            wait("a", &["b"]),
            watch(false),
            wait("b", &[]),
            wait("a", &["b"]),
            watch(false),
            watch(true),
            wait("a", &[]),
            wait("a", &["b"]),
            unwatch.clone(),
            watch(false),
        ];
        ob.drop_repeats();
        assert_eq!(ob.jobs, [job("a", 63, 1), job("b", 63, 1), job("a", 60, 2)]);
        assert_eq!(
            ob.builds,
            [
                wait("a", &["b"]),
                watch(false),
                wait("b", &[]),
                watch(true),
                wait("a", &[]),
                wait("a", &["b"]),
                unwatch,
                watch(false),
            ]
        );
    }
}

/// Who opens the store, as `nodes` records it (E06 story 6.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub instance: String,
    /// The process's roles, comma separated.
    pub roles: String,
    /// Whether this process may raise the fleet floor itself, at the first
    /// use of a feature that needs it (`fleet.finalize = "auto"`).
    pub auto_finalize: bool,
    /// Tests: the process is of a build whose newest migration is this one.
    #[doc(hidden)]
    pub test_level: Option<i64>,
    /// Tests: a lower migration that this build does not have.
    #[doc(hidden)]
    pub test_lacks: Option<i64>,
}

impl Default for Opening {
    fn default() -> Self {
        Self {
            instance: "unnamed".to_owned(),
            roles: String::new(),
            auto_finalize: true,
            test_level: None,
            test_lacks: None,
        }
    }
}

/// A process that has the store open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetNode {
    pub id: RowId,
    pub instance: String,
    pub roles: String,
    /// `SqlStore::node_level` when it was last seen.
    pub level: i64,
    pub started_at: Millis,
    pub seen_at: Millis,
    /// The start of its unbroken run of records.
    pub steady_since: Millis,
    /// Seen within [`NODE_LIVE_MS`].
    pub live: bool,
    /// May raise the floor past others ([`node_settled`]).
    pub settled: bool,
}

/// Whether a process last seen at `seen_at` may still answer at `at`, both
/// by the database's clock. A row from the future (that clock went back) is
/// of a process that lives.
pub const fn node_live(seen_at: Millis, at: Millis) -> bool {
    seen_at > at.saturating_sub(NODE_LIVE_MS)
}

/// Whether a process has recorded itself without a gap for [`NODE_LIVE_MS`]
/// up to `at`. Then the database took writes all that time, its clock made no
/// jump, and it lost no rows: every other process that could record itself
/// has, and a silent one is gone or knows that it is not counted.
pub const fn node_settled(steady_since: Millis, seen_at: Millis, at: Millis) -> bool {
    at.saturating_sub(steady_since) >= NODE_LIVE_MS && unbroken(seen_at, at)
}

/// Whether a record at `at` continues the run of the one at `seen_at`.
pub const fn unbroken(seen_at: Millis, at: Millis) -> bool {
    let gap = at.saturating_sub(seen_at);
    -NODE_GAP_MS < gap && gap < NODE_GAP_MS
}

/// A process unseen for this long serves nothing any more: it stops
/// answering [`NODE_FRESH_MS`] after its last look at the floor.
pub const NODE_LIVE_MS: i64 = 90_000;

/// How long a process may answer on one look at the floor.
pub const NODE_FRESH_MS: i64 = 30_000;

/// The longest gap in an unbroken run of records.
pub const NODE_GAP_MS: i64 = 30_000;

/// What a process that can read but not record itself goes by: nothing may
/// raise the floor for [`NODE_FRESH_MS`] and 15 seconds more, in which the
/// requests it has let in end.
pub const NODE_SAFE_MS: i64 = NODE_LIVE_MS - NODE_FRESH_MS - 15_000;

/// The floor as a process reads it that cannot record itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloorRead {
    pub floor: i64,
    /// No process can raise the floor past this one within
    /// [`NODE_FRESH_MS`]: the others still count this one, or no newer one
    /// is near to [`node_settled`].
    pub holds: bool,
}

/// The fleet as this process reads it now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fleet {
    /// The lowest level that may have the store open.
    pub floor: i64,
    /// This process.
    pub id: RowId,
    pub level: i64,
    /// Every process that can start records itself.
    pub tracked: bool,
    /// Live ones first, then by instance and start.
    pub nodes: Vec<FleetNode>,
}

/// Why the floor does not rise to `needs` by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FleetWait {
    /// `fleet.finalize = "manual"`.
    Manual,
    /// The store is older than the record of its processes: nobody but the
    /// operator knows whether an unrecorded one still runs.
    Untracked,
    /// Recorded processes below the level are live.
    OlderNodes,
    /// This process has not recorded itself for [`NODE_LIVE_MS`] without a
    /// gap: another may live that had no time to.
    Settling,
}

impl FleetWait {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Untracked => "untracked",
            Self::OlderNodes => "older_nodes",
            Self::Settling => "settling",
        }
    }
}

/// A feature's level is above the floor, and the floor does not rise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotFinalized {
    pub needs: i64,
    pub floor: i64,
    pub why: FleetWait,
    /// The live processes below `needs`, by instance.
    pub blocked_by: Vec<String>,
}

#[cfg(test)]
mod fleet_tests {
    use super::*;

    /// The times of the fleet floor, without a clock.
    #[test]
    fn who_lives_and_who_may_raise() {
        let at = 1_000_000_000;
        assert!(node_live(at - NODE_LIVE_MS + 1, at));
        assert!(!node_live(at - NODE_LIVE_MS, at));
        assert!(node_live(at + 86_400_000, at), "the clock went back");

        let long = at - NODE_LIVE_MS;
        assert!(node_settled(long, at, at));
        assert!(!node_settled(long + 1, at, at));
        // Its own record is old: the database took no write, lost the last
        // ones, or its clock jumped forward.
        assert!(node_settled(long, at - NODE_GAP_MS + 1, at));
        assert!(!node_settled(long, at - NODE_GAP_MS, at));
        assert!(!node_settled(long, at + NODE_GAP_MS, at), "or back");

        // Nobody raises while one who read "it holds" may answer.
        const { assert!(NODE_SAFE_MS + NODE_FRESH_MS < NODE_LIVE_MS) }
    }
}

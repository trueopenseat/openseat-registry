//! The lifecycle shell (spine AD-6; arch-epic E01 AD-28..AD-31, AD-35).
//!
//! A decision per (repository, artifact, policy revision) moves only along
//! the PRD state diagram ([`edges`]). Every move writes its events, its
//! membership change and the jobs it causes in one store transaction:
//! entering `published` opens membership, leaving it closes it, a yank
//! reopens it with the flag flipped (AD-29). Downloads resolve membership
//! and then apply the live gate before a blob is opened (AD-30).

pub mod edges;
pub mod policy;
pub mod snapshot;

use policy::{DecideRunner, FindingRef, Outcome, PolicyInput, PolicySet, Stated};
use registry_blob::{BlobBody, BlobStore, ByteRange, PromotedBlob, ReadGrant};
use registry_store::kinds::{
    reevaluate_decision_job, render_job, rescan_fanout_job, scan_job, scan_key,
};
use registry_store::{
    Approval, Artifact, AuditFilter, Blob, Decision, DecisionExtra, Exemption, Flag, Judged,
    MemberFile, MembershipOp, NewEvent, Outbox, PublishHold, Repository, RescanRun, ScannerState,
    StageOutcome, StageWrite, Store, StoreError, SupersedeOutcome, SupersedeWrite, Superseding,
    TransitionWrite, TrustWrite, Verdict,
};
use registry_types::event::{self as ev, subject};
use registry_types::id::{ArtifactId, DecisionId, JobId, MembershipId, RepoId, RowId, VerdictId};
use registry_types::time::SharedClock;
use registry_types::{
    DecisionState, Digest, Error, Millis, Principal, PrincipalKind, RegistryCode, Result,
    Transition,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

/// What an adapter may send off-host during a scan (spine AD-9, INV-10;
/// scanner-adapter.yaml `egress`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Egress {
    /// No network during a scan.
    None,
    /// Package identity (purl, digest) only, never bytes.
    #[default]
    Metadata,
    /// Bytes or extracted content, to the registration's `egress_hosts`.
    Content,
}

impl Egress {
    pub fn as_str(self) -> &'static str {
        match self {
            Egress::None => "none",
            Egress::Metadata => "metadata",
            Egress::Content => "content",
        }
    }
}

/// A scanner adapter as configured (config-schema.json `[scanners.<name>]`;
/// scanner-adapter.yaml `registration`, arch-epic E03 AD-59).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannerReg {
    pub name: String,
    /// `true`: the gate waits for it (INV-6); `false`: advisory, recorded,
    /// never gates.
    pub required: bool,
    pub media_types: Vec<String>,
    pub version: String,
    pub timeout_ms: i64,
    pub egress: Egress,
    /// Where a `content` adapter sends content (documentation and audit;
    /// enforcement is by scheduling).
    pub egress_hosts: Vec<String>,
    /// The job pool its scans are leased from (E02 AD-56).
    pub pool: String,
    /// Fans out rescans when its announced epoch changes (AD-62).
    pub rescan: bool,
}

impl Default for ScannerReg {
    fn default() -> Self {
        Self {
            name: String::new(),
            required: true,
            media_types: Vec::new(),
            version: "1".to_owned(),
            timeout_ms: 60_000,
            egress: Egress::Metadata,
            egress_hosts: Vec::new(),
            pool: registry_store::kinds::SCAN_POOL.to_owned(),
            rescan: true,
        }
    }
}

/// The `content` adapters a private repository allows (config-schema.json
/// `x-repository-config` `scanning.content_opt_in`; AD-60).
pub fn content_opt_in(repo: &Repository) -> Vec<String> {
    repo.config["scanning"]["content_opt_in"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// Whether `s` may receive `repo`'s artifacts (INV-10, AD-60): an adapter
/// of egress `none` or `metadata` always; a `content` one for a public
/// repository, or a private one that opted in to it by name.
pub fn eligible(s: &ScannerReg, repo: &Repository) -> bool {
    s.egress != Egress::Content
        || repo.visibility == registry_types::Visibility::Public
        || content_opt_in(repo).contains(&s.name)
}

/// An artifact to stage, as the repository type validated its upload.
#[derive(Clone, Debug, PartialEq)]
pub struct NewArtifact {
    pub repo_type: String,
    pub package: String,
    pub version: String,
    pub filename: String,
    pub media_type: String,
    pub purl: String,
    /// `sha256:<hex>` of the script of a scripted type that validated it
    /// (AD-36 amended); `None` for a native type.
    pub script_digest: Option<String>,
}

/// Where staged bytes came from (`artifact.staged` payload `source`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Upload,
    /// A first request through a proxy repository.
    ProxyFetch,
    /// A pre-scan after a proxy index was served.
    Prescan,
    /// `openseat-registry seed`.
    Seed,
    /// E06 story 6.4: a binary imported from an upstream import source.
    Import,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Upload => "upload",
            Source::ProxyFetch => "proxy_fetch",
            Source::Prescan => "prescan",
            Source::Seed => "seed",
            Source::Import => "import",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "upload" => Some(Source::Upload),
            "proxy_fetch" => Some(Source::ProxyFetch),
            "prescan" => Some(Source::Prescan),
            "seed" => Some(Source::Seed),
            "import" => Some(Source::Import),
            _ => None,
        }
    }
}

/// Whether a repository declared `allow_unscanned = true` (OQ-28): with no
/// required adapter covering a file it publishes unscanned instead of
/// quarantining. Never the default; reported as fail-open.
pub fn allows_unscanned(repo: &Repository) -> bool {
    repo.config.get("allow_unscanned").and_then(Value::as_bool) == Some(true)
}

/// The outcome of staging.
#[derive(Clone, Debug, PartialEq)]
pub enum Staged {
    /// A new decision in `staged`, for this artifact.
    New(Decision, Box<Artifact>),
    /// The repository already holds this exact file (same digest).
    Existing(Decision),
}

/// A verdict to record from a scan result.
#[derive(Clone, Debug, PartialEq)]
pub struct NewVerdict {
    pub digest: Digest,
    pub adapter: String,
    pub adapter_version: String,
    pub db_epoch: String,
    pub status: String,
    pub verdict: String,
    pub envelope: Value,
}

/// A granted download.
pub struct Download {
    pub file: MemberFile,
    pub body: BlobBody,
    /// The served decision's `publish_basis` (AD-69): what backs it.
    pub basis: Option<String>,
}

/// The lifecycle service.
#[derive(Clone)]
pub struct Lifecycle<S> {
    store: S,
    blobs: BlobStore,
    scanners: Arc<Vec<ScannerReg>>,
    clock: SharedClock,
    on_enqueue: Arc<dyn Fn() + Send + Sync>,
    on_change: Arc<dyn Fn() + Send + Sync>,
    names: NameNormaliser,
    on_released_clean: Arc<dyn Fn(u64) + Send + Sync>,
    rescan: RescanCfg,
    /// Runs `[decide]` scripts (E04 story 4.4); none by default.
    scripts: Arc<dyn DecideRunner>,
    /// What is queued in the transaction that makes a decision available
    /// (E06: the build plan of an R source); nothing by default.
    publish_jobs: PublishJobs,
    /// What dated reads of superseded binaries were answered.
    dated: Arc<std::sync::Mutex<HashMap<(RepoId, Digest), DatedAnswer>>>,
}

/// Whether a superseded binary is served from dated views, and what that was
/// judged by ([`Lifecycle::dated_denial`]).
#[derive(Clone)]
struct DatedAnswer {
    judged: Judged,
    /// The first of its exemptions ends then, or it was kept long enough.
    until: Option<Millis>,
    denied: Option<Error>,
}

/// How long an answer that serves the bytes is kept at most.
const DATED_FOR_MS: Millis = 300_000;

/// The most answers kept; all are dropped when there are more.
const MAX_DATED: usize = 10_000;

/// What to write with a decision's publication, its unyank (story 6.5,
/// ruling F481) or its quarantine (E06 story 6.2: the binaries built with
/// it are held), given the decision in the state the transition leaves it
/// in (see [`Lifecycle::publish_jobs`]): jobs, or a write that queues one
/// when the store, read in the same transaction, says so (ruling F484).
pub type PublishJobs = Arc<dyn Fn(&Repository, &Decision) -> Outbox + Send + Sync>;

/// The rescan throttle (config-schema.json `[rescan]`, AD-62).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RescanCfg {
    /// Rescan jobs started per minute, installation-wide.
    pub max_rate: i64,
    /// Digests per `rescan.fanout` page.
    pub page_size: i64,
}

impl Default for RescanCfg {
    fn default() -> Self {
        Self {
            max_rate: 600,
            page_size: 1000,
        }
    }
}

/// Exemption changes and their events, committed with the re-evaluation
/// they cause (AD-67).
#[derive(Clone, Debug, Default)]
struct Pre {
    ob: Outbox,
    /// Exemptions granted in this transaction.
    add: Vec<Exemption>,
    /// Exemptions ended in this transaction.
    drop: Vec<RowId>,
    /// The repository whose decision of the digest is written even when
    /// it stays: an ended exemption bumps its revision, so an evaluation
    /// that read the exemption as active loses its compare-and-set and
    /// never publishes on it (story 3.3 review F6).
    touch: Option<RepoId>,
}

/// Each adapter's announced `(version, db_epoch)`, by name (AD-62).
pub type Epochs = HashMap<String, (String, String)>;

/// A repository type's package-name normalisation, `(repo_type, text)`:
/// `None` when the text is not a name of that type.
pub type NameNormaliser = Arc<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;

/// The note on a decision quarantined because no required adapter covers
/// its media type.
const NO_ADAPTER: &str = "no required adapter covers the media type";

/// Why a decision failed closed with `lifecycle.scanner_unavailable`
/// (error-codes.md E03 detail `cause`).
pub mod cause {
    /// A required scan went `dead`.
    pub const DEAD: &str = "dead";
    /// No enabled required adapter covers the media type.
    pub const UNCOVERED: &str = "uncovered";
    /// A required `content` adapter may not receive this repository's
    /// artifact (AD-60).
    pub const EGRESS_NOT_PERMITTED: &str = "egress_not_permitted";
    /// A required adapter answered `unsupported` (AD-61).
    pub const UNSUPPORTED: &str = "unsupported";
    /// A required adapter answered, attempt after attempt, from data at an
    /// epoch that was neither its job's nor the one it announced (story
    /// 3.3 review F4).
    pub const STALE_EPOCH: &str = "stale_epoch";
}

/// Whether `adapter` has a completed verdict among `verdicts` (the
/// verdicts the policy counts).
fn answered(verdicts: &[Verdict], adapter: &str) -> bool {
    verdicts
        .iter()
        .any(|v| v.adapter == adapter && v.status == "completed")
}

/// Whether `adapter` has a completed verdict at its announced (version,
/// epoch) among `verdicts`, or any completed one when it announced none
/// (story 3.3 review F4).
fn answered_now(verdicts: &[Verdict], adapter: &str, at: &Epochs) -> bool {
    match at.get(adapter) {
        None => answered(verdicts, adapter),
        Some((version, epoch)) => verdicts.iter().any(|v| {
            v.adapter == adapter
                && v.status == "completed"
                && v.adapter_version == *version
                && v.db_epoch == *epoch
        }),
    }
}

fn unavailable_detail(adapter: Option<&str>, cause: &str) -> Value {
    json!({ "adapter": adapter, "cause": cause })
}

/// The note on a decision published unscanned under `allow_unscanned`.
const UNSCANNED: &str = "published unscanned: the repository allows unscanned files (fail-open)";

/// How often a lost compare-and-set is retried before giving up.
const RETRIES: usize = 5;

/// The epoch a scan is keyed at before its adapter announced one (AD-62).
const UNANNOUNCED_EPOCH: &str = "0";

/// Whether `job` ran to its end (`done` or `dead`).
fn finished(job: &registry_store::Job) -> bool {
    matches!(
        job.state,
        registry_types::JobState::Done | registry_types::JobState::Dead
    )
}

fn conflict_or(e: StoreError) -> Error {
    Error::from(e)
}

fn ev_for(t: &str, p: &Principal, repo: &Repository, d: &Decision, payload: Value) -> NewEvent {
    NewEvent::new(t, p, subject::DECISION, d.id, payload)
        .repo(repo.org_id, repo.id)
        .package(&d.package)
}

impl<S: Store + Send + Sync> Lifecycle<S> {
    pub fn new(store: S, blobs: BlobStore, scanners: Vec<ScannerReg>, clock: SharedClock) -> Self {
        Self {
            store,
            blobs,
            scanners: Arc::new(scanners),
            clock,
            on_enqueue: Arc::new(|| {}),
            on_change: Arc::new(|| {}),
            names: Arc::new(|_, n| Some(n.to_ascii_lowercase())),
            on_released_clean: Arc::new(|_| {}),
            rescan: RescanCfg::default(),
            scripts: Arc::new(policy::NoScripts),
            publish_jobs: Arc::new(|_, _| Outbox::new()),
            dated: Arc::default(),
        }
    }

    /// What to write in the same transaction as each publication (`allow`,
    /// `approve`, `clear`), unyank and quarantine of a decision that is not
    /// derived (E06: an R source's `build.plan`).
    #[must_use]
    pub fn publish_jobs(mut self, f: PublishJobs) -> Self {
        self.publish_jobs = f;
        self
    }

    /// Called with how many policy quarantines a newer verdict released
    /// in one commit (`registry.quarantine.released_clean`, AD-68).
    #[must_use]
    pub fn on_released_clean(mut self, f: Arc<dyn Fn(u64) + Send + Sync>) -> Self {
        self.on_released_clean = f;
        self
    }

    /// The rescan throttle (AD-62).
    #[must_use]
    pub fn rescan_cfg(mut self, cfg: RescanCfg) -> Self {
        self.rescan = cfg;
        self
    }

    /// The exemptions of `repo` and `digest` active at `now`.
    async fn active_exemptions(
        &self,
        repo: RepoId,
        digest: Digest,
        now: Millis,
    ) -> Result<Vec<Exemption>> {
        Ok(self
            .store
            .exemptions(Some(repo), Some(digest), Some("active"))
            .await?
            .into_iter()
            .filter(|e| e.active_at(now))
            .collect())
    }

    /// Where `[decide]` scripts run (E04 story 4.4): the Starlark policy
    /// host, on the extension pool.
    #[must_use]
    pub fn decide_runner(mut self, r: Arc<dyn DecideRunner>) -> Self {
        self.scripts = r;
        self
    }

    /// The runner of `[decide]` scripts (policy saves check a script with
    /// it).
    pub fn scripts(&self) -> &Arc<dyn DecideRunner> {
        &self.scripts
    }

    /// The policy's outcome for one decision: the declarative steps of
    /// AD-64, then the set's `decide()` script when they answered `Allow`
    /// (E04 story 4.4). The script sees only the artifact's verdicts,
    /// facts and exemptions.
    async fn decide(
        &self,
        set: &PolicySet,
        input: &PolicyInput<'_>,
        published: bool,
        artifact: &Artifact,
    ) -> Outcome {
        let out = set.decide(input, published);
        let Some(script) = set.decide_script() else {
            return out;
        };
        if !matches!(out, Outcome::Allow { .. }) {
            return out;
        }
        let ctx = policy::decide_ctx(
            input.required,
            input.verdicts,
            &artifact.facts,
            input.exemptions,
            published,
        );
        let answer = self.scripts.decide(&script, ctx).await;
        if let Err(f) = &answer {
            tracing::warn!(
                digest = %artifact.digest,
                script = %script.digest,
                code = %f.code,
                error = %f.message,
                "a policy decide() script failed: the decision fails closed"
            );
        }
        policy::refine(out, answer)
    }

    /// AD-66 (c), code review 10.1 F282: an approval or a publish is
    /// refused (`409 policy.approval_blocked`, `detail.published = true`)
    /// when the rules for a published file would deny or quarantine it,
    /// so no approval publishes a file the next re-evaluation takes back
    /// (`vulnerabilities.on_published = "quarantine"`, or a `decide()`
    /// script that denies on `ctx["published"]`). An exemption that
    /// covers the finding lets it through.
    async fn published_rules_allow(
        &self,
        set: &PolicySet,
        input: &PolicyInput<'_>,
        artifact: &Artifact,
        verb: &str,
    ) -> Result<()> {
        match self.decide(set, input, true, artifact).await {
            o @ Outcome::Failed { .. } => Err(script_blocks(&o, verb)),
            o @ (Outcome::Deny { .. } | Outcome::Quarantine { .. }) => {
                let findings = match &o {
                    Outcome::Deny { findings, .. } | Outcome::Quarantine { findings, .. } => {
                        ids(findings)
                    }
                    _ => Vec::new(),
                };
                Err(Error::new(
                    RegistryCode::PolicyApprovalBlocked,
                    format!(
                        "the policy would take this file back once published: it cannot be {verb} (an exemption for its findings releases it)"
                    ),
                )
                .with_detail(json!({ "outcome": o.name(), "findings": findings, "published": true })))
            }
            _ => Ok(()),
        }
    }

    /// How each repository type normalises a package name: policy globs
    /// are normalised the same way before they match (review F10).
    #[must_use]
    pub fn name_normaliser(mut self, f: NameNormaliser) -> Self {
        self.names = f;
        self
    }

    /// `pattern` normalised as `repo_type` normalises names.
    fn glob_for(&self, repo_type: &str, pattern: &str) -> String {
        policy::normalise_glob(pattern, |seg| (self.names)(repo_type, seg))
    }

    /// Called after every commit that moved a decision (wakes requests
    /// held for a first fetch in this process; AD-38).
    #[must_use]
    pub fn on_change(mut self, f: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.on_change = f;
        self
    }

    fn changed(&self, enqueued: bool) {
        if enqueued {
            (self.on_enqueue)();
        }
        (self.on_change)();
    }

    /// Raises the scan jobs of `artifact` to `prio` (a first request for a
    /// file pre-scanned at a lower priority; AD-32: priority only rises).
    pub async fn lift_scans(
        &self,
        repo: &Repository,
        artifact: &Artifact,
        prio: i64,
    ) -> Result<()> {
        let mut ob = Outbox::new();
        let at = self.epochs().await?;
        let verdicts = self.store.verdicts_for_digest(artifact.digest).await?;
        // Raising a job's priority enqueues it if it is missing, so a
        // content adapter's scan is lifted only for a repository that may
        // send it the file (AD-60).
        for s in self.covering(&artifact.media_type) {
            if eligible(s, repo)
                && let Some(job) = self.scan_needed(artifact, s, prio, &at, &verdicts).await?
            {
                ob.job(job);
            }
        }
        if ob.jobs.is_empty() {
            return Ok(());
        }
        self.store.write_outbox(ob, self.clock.now()).await?;
        (self.on_enqueue)();
        Ok(())
    }

    /// Every adapter's announced `(version, db_epoch)` (AD-62).
    pub async fn epochs(&self) -> Result<Epochs> {
        Ok(self
            .store
            .scanner_states()
            .await?
            .into_iter()
            .map(|s| (s.name, (s.version, s.db_epoch)))
            .collect())
    }

    /// The verdicts of `digest` that gate (story 3.3 review F1): an
    /// adapter's completed verdicts at its announced (version, epoch)
    /// outrank its others, so a late answer from older data never becomes
    /// its latest verdict and releases what the current data denies.
    async fn gating_verdicts(&self, digest: Digest) -> Result<Vec<Verdict>> {
        let mut v = self.store.verdicts_for_digest(digest).await?;
        current_epoch_first(&mut v, &self.epochs().await?);
        Ok(v)
    }

    /// A scan of `artifact` by `s` at its announced (version, epoch), or
    /// its registered version and [`UNANNOUNCED_EPOCH`] before any
    /// announcement.
    fn scan_for(
        &self,
        artifact: &Artifact,
        s: &ScannerReg,
        prio: i64,
        at: &Epochs,
    ) -> registry_store::NewJob {
        let (version, epoch) = at
            .get(&s.name)
            .cloned()
            .unwrap_or_else(|| (s.version.clone(), UNANNOUNCED_EPOCH.to_owned()));
        self.scan_at(artifact, s, prio, &version, &epoch, priority_band(prio))
    }

    /// The scan of `artifact` by `s` a repository taking the file in
    /// enqueues (or lifts to `prio`): none when `s` has a verdict on these
    /// bytes at its announced epoch already (shared across repositories;
    /// a scan keyed at that epoch would scan the file again), the scan
    /// keyed at [`UNANNOUNCED_EPOCH`] while it is still to run (it is the
    /// scan at the announced epoch: a result to it is taken only there,
    /// story 3.3 review F4), else [`Self::scan_for`].
    async fn scan_needed(
        &self,
        artifact: &Artifact,
        s: &ScannerReg,
        prio: i64,
        at: &Epochs,
        verdicts: &[Verdict],
    ) -> Result<Option<registry_store::NewJob>> {
        if answered_now(verdicts, &s.name, at) {
            return Ok(None);
        }
        if at.contains_key(&s.name)
            && self
                .unannounced_scan(artifact.digest, s)
                .await?
                .is_some_and(|j| !finished(&j))
        {
            return Ok(Some(self.scan_at(
                artifact,
                s,
                prio,
                &s.version,
                UNANNOUNCED_EPOCH,
                priority_band(prio),
            )));
        }
        Ok(Some(self.scan_for(artifact, s, prio, at)))
    }

    /// A scan of `artifact` by `s` keyed at (`version`, `epoch`), enqueued
    /// for `cause` (job-lease.yaml E03 `ScanPayload`).
    fn scan_at(
        &self,
        artifact: &Artifact,
        s: &ScannerReg,
        prio: i64,
        version: &str,
        epoch: &str,
        cause: &str,
    ) -> registry_store::NewJob {
        let mut job = scan_job(
            artifact.digest,
            &s.name,
            version,
            epoch,
            prio,
            json!({
                "digest": artifact.digest.to_string(),
                "media_type": artifact.media_type,
                "size": artifact.size,
                "purl": artifact.purl,
                "facts": artifact.facts,
                "adapter": s.name,
                "egress": s.egress.as_str(),
                "db_epoch": epoch,
                "cause": cause,
                // The signed URL is issued at lease time (its expiry runs
                // from the grant), so the stored payload holds none.
                "blob_url": Value::Null,
            }),
            s.timeout_ms,
        );
        job.pool = Some(s.pool.clone());
        job
    }

    /// Called after every commit that enqueued jobs (wakes workers).
    #[must_use]
    pub fn on_enqueue(mut self, f: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.on_enqueue = f;
        self
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// The effective policy of `repo` (AD-63): its organisation's default
    /// overlaid by its own set, or the built-in default with neither.
    pub async fn effective(&self, repo: &Repository) -> Result<Effective> {
        let org = self.store.policy_set(repo.org_id, None).await?;
        let own = self.store.policy_set(repo.org_id, Some(repo.id)).await?;
        let org_stated = org.map(|s| Stated::parse(&s.source)).transpose()?;
        let repo_stated = own.map(|s| Stated::parse(&s.source)).transpose()?;
        Ok(Effective::of(org_stated, repo_stated))
    }

    /// The effective policy, or the reason it cannot be read (a stored set
    /// that no longer parses: AD-64 `Failed`, review F12). Store errors
    /// stay errors.
    pub async fn effective_or_failed(
        &self,
        repo: &Repository,
    ) -> Result<std::result::Result<PolicySet, Error>> {
        match self.effective(repo).await {
            Ok(e) => Ok(Ok(e.set)),
            Err(e) if e.code == RegistryCode::PolicyInvalid => Ok(Err(e)),
            Err(e) => Err(e),
        }
    }

    /// [`stamp_required`] for writes made outside an evaluation (an admin
    /// clear, an approval, an unscanned publish): the required set is read
    /// from each decision's repository policy now.
    async fn stamp_required_of(&self, writes: &mut [TransitionWrite]) -> Result<()> {
        for i in 0..writes.len() {
            if !records_basis(&writes[i]) || writes[i].extra.published_required.is_some() {
                continue;
            }
            let Some(d) = self.store.decision(writes[i].decision_id).await? else {
                continue;
            };
            let (Some(repo), Some(a)) = (
                self.store.repository(d.repo_id).await?,
                self.store.artifact(d.artifact_id).await?,
            ) else {
                continue;
            };
            let set = self
                .effective_or_failed(&repo)
                .await?
                .unwrap_or_else(|_| PolicySet::builtin());
            let required: Vec<String> = self
                .required_in(&set, &a.media_type)
                .iter()
                .map(|s| s.name.clone())
                .collect();
            stamp_required(&mut writes[i..=i], &required);
        }
        Ok(())
    }

    /// The adapters registered `required = true` covering `media_type`
    /// (the registration alone, without any policy).
    pub fn required_for(&self, media_type: &str) -> Vec<&ScannerReg> {
        self.scanners
            .iter()
            .filter(|s| s.required && s.media_types.iter().any(|m| m == media_type))
            .collect()
    }

    /// The required adapters of a file under `set`: registrations with
    /// `required = true` ∪ the set's `required_adapters`, covering its
    /// media type (AD-63; an advisory registration named by the policy
    /// gates in its scope).
    pub fn required_in(&self, set: &PolicySet, media_type: &str) -> Vec<&ScannerReg> {
        let named = set.required_adapters();
        self.scanners
            .iter()
            .filter(|s| {
                (s.required || named.contains(&s.name))
                    && s.media_types.iter().any(|m| m == media_type)
            })
            .collect()
    }

    /// Every adapter covering `media_type`, required and advisory.
    pub fn covering(&self, media_type: &str) -> Vec<&ScannerReg> {
        self.scanners
            .iter()
            .filter(|s| s.media_types.iter().any(|m| m == media_type))
            .collect()
    }

    /// The registration named `name`.
    pub fn scanner(&self, name: &str) -> Option<&ScannerReg> {
        self.scanners.iter().find(|s| s.name == name)
    }

    /// Every registration.
    pub fn scanners(&self) -> &[ScannerReg] {
        &self.scanners
    }

    /// Whether some current decision of `digest` sits in a repository
    /// that may send it to `adapter` (AD-60: checked again when a job is
    /// leased; a non-`content` adapter is always eligible).
    /// An adapter no longer registered is not eligible: nothing says
    /// where it would send the file (review F7).
    pub async fn content_eligible(&self, digest: Digest, adapter: &str) -> Result<bool> {
        let Some(s) = self.scanner(adapter) else {
            return Ok(false);
        };
        if s.egress != Egress::Content {
            return Ok(true);
        }
        for (d, _) in self.store.current_for_digest(digest).await? {
            if let Some(repo) = self.store.repository(d.repo_id).await?
                && eligible(s, &repo)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Enqueues the scans `repo`'s waiting decisions may now have (a
    /// private repository opted in to a `content` adapter, or turned
    /// public; AD-60). Returns how many jobs were offered (existing ones
    /// are deduplicated by key).
    pub async fn enqueue_eligible(&self, repo: &Repository) -> Result<usize> {
        let mut after = None;
        let mut offered = 0;
        loop {
            let page = self
                .store
                .list_decisions(repo.id, None, Some(DecisionState::Scanning), after, 200)
                .await?;
            let Some(last) = page.last() else {
                return Ok(offered);
            };
            after = Some(last.id);
            let mut ob = Outbox::new();
            let at = self.epochs().await?;
            for d in &page {
                let Some(a) = self.store.artifact(d.artifact_id).await? else {
                    continue;
                };
                for s in self.covering(&a.media_type) {
                    if s.egress == Egress::Content && eligible(s, repo) {
                        ob.job(self.scan_for(
                            &a,
                            s,
                            registry_types::event::priority::HOSTED_UPLOAD,
                            &at,
                        ));
                    }
                }
            }
            if !ob.jobs.is_empty() {
                offered += ob.jobs.len();
                self.store.write_outbox(ob, self.clock.now()).await?;
                (self.on_enqueue)();
            }
        }
    }

    /// Stages an artifact into a repository: claims its file and writes
    /// `artifact.staged` (AD-28). Another digest holding the file is
    /// `artifact.version_exists`; the same digest is returned as it is.
    /// With `hold` (the uploader may stage but not publish) a new decision
    /// is held for someone with `publish` (AD-57).
    #[allow(clippy::too_many_arguments)]
    pub async fn stage(
        &self,
        p: &Principal,
        repo: &Repository,
        a: NewArtifact,
        blob: &PromotedBlob,
        facts: Value,
        source: Source,
        hold: bool,
    ) -> Result<Staged> {
        self.stage_with(p, repo, a, blob, facts, source, hold, Outbox::new())
            .await
    }

    /// [`Lifecycle::stage`] with `extra` (rows, events and jobs about the
    /// staged file, such as its verified attestations: story 7.2 code
    /// review F3) written in the same transaction as the new decision: a
    /// stage that does not commit (the file is claimed, the decision
    /// exists) writes none of it. What the file names ([`Outbox::links`],
    /// E09 story 4) is written when the decision exists, too.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage_with(
        &self,
        p: &Principal,
        repo: &Repository,
        a: NewArtifact,
        blob: &PromotedBlob,
        facts: Value,
        source: Source,
        hold: bool,
        extra: Outbox,
    ) -> Result<Staged> {
        self.stage_inner(p, repo, a, blob, facts, source, hold, extra, None)
            .await
    }

    /// Stages a derived file (an E06 binary) of `source`'s artifact, linked
    /// to that decision (OQ-21): publish it with [`Self::publish_derived`].
    pub async fn stage_derived(
        &self,
        p: &Principal,
        repo: &Repository,
        a: NewArtifact,
        blob: &PromotedBlob,
        facts: Value,
        source: DecisionId,
    ) -> Result<Staged> {
        self.stage_inner(
            p,
            repo,
            a,
            blob,
            facts,
            Source::Upload,
            false,
            Outbox::new(),
            Some(source),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage_inner(
        &self,
        p: &Principal,
        repo: &Repository,
        a: NewArtifact,
        blob: &PromotedBlob,
        facts: Value,
        source: Source,
        hold: bool,
        extra: Outbox,
        derived_from: Option<DecisionId>,
    ) -> Result<Staged> {
        let size = i64::try_from(blob.size()).unwrap_or(i64::MAX);
        // The staged file claims its name in every virtual listing the
        // repository (story 1.3 F2): their pre-rendered views follow.
        let virtuals = self.store.virtuals_with_member(repo.id).await?;
        // An unreadable policy is decided later (fail_mode review, F12);
        // the decision starts under the built-in revision.
        let revision = self
            .effective_or_failed(repo)
            .await?
            .unwrap_or_else(|_| PolicySet::builtin())
            .revision()
            .to_owned();
        for _ in 0..RETRIES {
            let now = self.clock.now();
            let artifact = match self
                .store
                .artifact_by_key(
                    &a.repo_type,
                    &a.package,
                    &a.version,
                    &a.filename,
                    blob.digest(),
                )
                .await?
            {
                Some(existing) => existing,
                None => Artifact {
                    id: ArtifactId::new(),
                    created_at: now,
                    digest: blob.digest(),
                    repo_type: a.repo_type.clone(),
                    package: a.package.clone(),
                    version: a.version.clone(),
                    filename: a.filename.clone(),
                    media_type: a.media_type.clone(),
                    size,
                    purl: a.purl.clone(),
                    facts: facts.clone(),
                    script_digest: a.script_digest.clone(),
                },
            };
            let decision = Decision {
                id: DecisionId::new(),
                created_at: now,
                updated_at: now,
                revision: 1,
                repo_id: repo.id,
                artifact_id: artifact.id,
                policy_revision: revision.clone(),
                current: true,
                state: DecisionState::Staged,
                reason: None,
                flagged: false,
                package: a.package.clone(),
                version: a.version.clone(),
                filename: a.filename.clone(),
                not_before: None,
                publish_basis: None,
                published_required: None,
                derived_from,
                superseded_by: None,
            };
            let mut ob = Outbox::new();
            ob.event(
                ev_for(
                    ev::ARTIFACT_STAGED,
                    p,
                    repo,
                    &decision,
                    json!({
                        "decision_id": decision.id.to_string(),
                        "artifact_id": artifact.id.to_string(),
                        "version": a.version,
                        "filename": a.filename,
                        "size": size,
                        "source": source.as_str(),
                    }),
                )
                .digest(blob.digest()),
            );
            for v in &virtuals {
                ob.job(render_job(*v, Some(&a.package)));
                ob.job(render_job(*v, None));
            }
            ob.events.extend(extra.events.iter().cloned());
            ob.jobs.extend(extra.jobs.iter().cloned());
            ob.trust.extend(extra.trust.iter().cloned());
            ob.links.clone_from(&extra.links);
            let write = StageWrite {
                blob: Blob {
                    digest: blob.digest(),
                    size,
                    created_at: now,
                },
                artifact: artifact.clone(),
                // A stage-only uploader's file waits for someone with
                // `publish` (AD-57).
                hold: hold.then(|| PublishHold {
                    decision_id: decision.id,
                    repo_id: repo.id,
                    artifact_id: artifact.id,
                    created_at: now,
                    staged_by_kind: p.kind.as_str().to_owned(),
                    staged_by_id: p.id.clone(),
                    released_at: None,
                    released_by_kind: None,
                    released_by_id: None,
                }),
                decision,
            };
            match self.store.stage(&write, ob, now).await {
                Ok(StageOutcome::Created(d)) => {
                    if !virtuals.is_empty() {
                        // Only the workers: staging moves no decision a
                        // held request waits on.
                        (self.on_enqueue)();
                    }
                    return Ok(Staged::New(d, Box::new(artifact)));
                }
                Ok(StageOutcome::Existing(d)) => return Ok(Staged::Existing(d)),
                Ok(StageOutcome::Claimed { digest, .. }) => {
                    return Err(Error::new(
                        RegistryCode::ArtifactVersionExists,
                        "this package version already holds a file of that name with other bytes",
                    )
                    .with_detail(json!({ "digest": digest.to_string() })));
                }
                Err(StoreError::Conflict) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::from(StoreError::Conflict))
    }

    /// The repository type validated the archive: `staged → scanning`,
    /// `artifact.validated`, one scan job per required adapter (deduplicated
    /// by digest installation-wide). If every required verdict already
    /// exists the decision is evaluated at once.
    pub async fn validated(
        &self,
        p: &Principal,
        repo: &Repository,
        d: &Decision,
        artifact: &Artifact,
        scan_priority: i64,
    ) -> Result<Decision> {
        let readable = self.effective_or_failed(repo).await?;
        let failed = readable.is_err();
        let set = readable.unwrap_or_else(|_| PolicySet::builtin());
        let required = self.required_in(&set, &artifact.media_type);
        let names: Vec<String> = required.iter().map(|s| s.name.clone()).collect();
        // A required adapter this repository may not send the file to
        // (egress `content`, private, no opt-in) can never answer: the
        // decision fails closed (AD-60, INV-10), unless its verdict on
        // these bytes is already in (scanned for a repository that could
        // send them): no byte leaves again (review F20).
        let mut blocked = None;
        let verdicts = self.store.verdicts_for_digest(artifact.digest).await?;
        if required.iter().any(|s| !eligible(s, repo)) {
            blocked = required
                .iter()
                .find(|s| !eligible(s, repo) && !answered(&verdicts, &s.name))
                .map(|s| s.name.clone());
        }
        let mut ob = Outbox::new();
        ob.event(
            ev_for(
                ev::ARTIFACT_VALIDATED,
                p,
                repo,
                d,
                json!({
                    "decision_id": d.id.to_string(),
                    "purl": artifact.purl,
                    "required_adapters": names,
                }),
            )
            .digest(artifact.digest),
        );
        // Required and advisory adapters alike, when the repository may
        // send them the file; an advisory one never gates (R1). A file
        // that fails closed below for a required content adapter it may
        // not reach is still scanned by the others (story 3.4 crit 3: the
        // static SkillSpector stage scans a private skill whose semantic
        // stage never sees it). That decision is quarantined below
        // (`scan_unavailable`, cause `egress_not_permitted`) in this same
        // call, and their verdicts never release it: only the jobs run.
        // A content adapter still gets nothing it may not (`eligible`), a
        // metadata one what AD-60 allows it ("they receive private jobs").
        // A verdict on these bytes at the adapter's epoch is shared: no
        // second scan of them (E03 R2).
        let at = self.epochs().await?;
        for s in self.covering(&artifact.media_type) {
            if eligible(s, repo)
                && let Some(job) = self
                    .scan_needed(artifact, s, scan_priority, &at, &verdicts)
                    .await?
            {
                ob.job(job);
            }
        }
        let enqueued = !ob.jobs.is_empty();
        let write = TransitionWrite {
            decision_id: d.id,
            from: DecisionState::Staged,
            to: DecisionState::Scanning,
            reason: None,
            expected_revision: None,
            membership: MembershipOp::None,
            extra: Default::default(),
        };
        let now = self.clock.now();
        let out = self
            .store
            .transition(&[write], ob, now)
            .await
            .map_err(conflict_or)?;
        self.changed(enqueued);
        let scanning = out
            .into_iter()
            .next()
            .ok_or_else(|| Error::from(StoreError::NotFound))?;
        if names.is_empty() {
            // Never fail-open on a policy that cannot be read (F12).
            if allows_unscanned(repo) && !failed {
                // Declared fail-open (OQ-28): publish without a scan.
                return self.publish_unscanned(&scanning).await;
            }
            // No required adapter covers the type any more (OQ-28): fail
            // closed.
            return self
                .scan_unavailable(
                    &scanning,
                    NO_ADAPTER,
                    unavailable_detail(None, cause::UNCOVERED),
                )
                .await;
        }
        if let Some(adapter) = blocked {
            return self
                .scan_unavailable(
                    &scanning,
                    "a required content adapter may not receive this private repository's files",
                    unavailable_detail(Some(&adapter), cause::EGRESS_NOT_PERMITTED),
                )
                .await;
        }
        self.evaluate_digest(artifact.digest, None).await?;
        Ok(self.store.decision(scanning.id).await?.unwrap_or(scanning))
    }

    /// The repository type refused the archive: `staged → rejected`.
    pub async fn invalid(
        &self,
        p: &Principal,
        repo: &Repository,
        d: &Decision,
        why: &Error,
    ) -> Result<Decision> {
        let mut ob = Outbox::new();
        let mut payload = json!({
            "decision_id": d.id.to_string(),
            "from": "staged",
            "policy_revision": d.policy_revision,
        });
        // The repository type's own code for its refusal (code review 9.2
        // F348): a proxied file's refusal has no client to be told, so the
        // event is where it is read.
        if let Some(code) = why.detail.as_ref().and_then(|d| d["type_code"].as_str()) {
            payload["type_code"] = json!(code);
        }
        ob.event(ev_for(ev::DECISION_REJECTED, p, repo, d, payload).reason(why.code.as_str()));
        // The rejected file no longer claims its name in the virtuals
        // listing the repository (story 1.3 F2).
        let virtuals = self.store.virtuals_with_member(repo.id).await?;
        for v in &virtuals {
            ob.job(render_job(*v, Some(&d.package)));
            ob.job(render_job(*v, None));
        }
        let write = TransitionWrite {
            decision_id: d.id,
            from: DecisionState::Staged,
            to: DecisionState::Rejected,
            reason: Some(why.code.as_str().to_owned()),
            expected_revision: None,
            membership: MembershipOp::None,
            extra: Default::default(),
        };
        let out = self
            .store
            .transition(&[write], ob, self.clock.now())
            .await?;
        self.changed(!virtuals.is_empty());
        out.into_iter()
            .next()
            .ok_or_else(|| StoreError::NotFound.into())
    }

    /// Records a scan verdict and evaluates every `scanning` decision of
    /// the digest in any repository, in one transaction.
    pub async fn record_verdict(&self, job: Option<JobId>, v: NewVerdict) -> Result<Vec<Decision>> {
        let verdict = Verdict {
            id: VerdictId::new(),
            created_at: self.clock.now(),
            digest: v.digest,
            adapter: v.adapter.clone(),
            adapter_version: v.adapter_version.clone(),
            db_epoch: v.db_epoch.clone(),
            status: v.status.clone(),
            verdict: v.verdict.clone(),
            job_id: job,
            envelope: v.envelope.clone(),
        };
        // evaluate_digest evaluates the digest's scanning decisions once
        // more after the verdict commits, so a decision that entered
        // `scanning` before that commit is seen (main f25ea4c).
        self.evaluate_digest(v.digest, Some(verdict)).await
    }

    /// Evaluates every current decision of `digest` (all repositories)
    /// with its repository's effective policy along the outcome × state
    /// table (AD-65), recording `new` first when given (skipped if an
    /// equal verdict is stored already). A decision whose policy revision
    /// changed moves to the new one (`decision.reevaluated`) before any
    /// transition.
    async fn evaluate_digest(&self, digest: Digest, new: Option<Verdict>) -> Result<Vec<Decision>> {
        self.evaluate_digest_with(digest, new, None).await
    }

    /// [`Self::evaluate_digest`], with exemption changes (`pre`) written
    /// in the same transaction and seen by the evaluation (AD-67).
    async fn evaluate_digest_with(
        &self,
        digest: Digest,
        new: Option<Verdict>,
        pre: Option<&Pre>,
    ) -> Result<Vec<Decision>> {
        for _ in 0..RETRIES {
            let mut verdicts = self.store.verdicts_for_digest(digest).await?;
            let new = new.clone().filter(|n| {
                !verdicts.iter().any(|v| {
                    v.adapter == n.adapter
                        && v.adapter_version == n.adapter_version
                        && v.db_epoch == n.db_epoch
                })
            });
            let mut ob = pre.map(|p| p.ob.clone()).unwrap_or_default();
            if let Some(n) = &new {
                let mut e = NewEvent::new(
                    ev::VERDICT_RECORDED,
                    &Principal::worker(&n.adapter),
                    subject::VERDICT,
                    n.id,
                    json!({
                        "verdict_id": n.id.to_string(),
                        "adapter": n.adapter,
                        "adapter_version": n.adapter_version,
                        "db_epoch": n.db_epoch,
                        "status": n.status,
                        "verdict": n.verdict,
                    }),
                )
                .digest(digest);
                e.reason = None;
                ob.event(e);
                verdicts.push(n.clone());
            }
            let rescan = Rescan::of(new.as_ref(), &verdicts);
            current_epoch_first(&mut verdicts, &self.epochs().await?);
            let now = self.clock.now();
            let mut writes = Vec::new();
            let mut effs: HashMap<RepoId, std::result::Result<PolicySet, Error>> = HashMap::new();
            let first_event = ob.events.len();
            for (d, artifact) in self.store.current_for_digest(digest).await? {
                if matches!(d.state, DecisionState::Staged | DecisionState::Rejected) {
                    continue;
                }
                let Some(repo) = self.store.repository(d.repo_id).await? else {
                    continue;
                };
                let set = match effs.entry(repo.id) {
                    std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        e.insert(self.effective_or_failed(&repo).await?)
                    }
                };
                let set = match &*set {
                    Ok(set) => set,
                    Err(problem) => {
                        // AD-64 `Failed`: this repository's decision goes by
                        // fail_mode, which an unreadable set cannot state:
                        // `review`, never `rejected`. Other repositories and
                        // the verdict go on (review F12).
                        writes.extend(self.evaluation_failed(&repo, &d, problem, &mut ob)?);
                        continue;
                    }
                };
                let mut exemptions = self.active_exemptions(repo.id, digest, now).await?;
                if let Some(p) = pre {
                    exemptions.retain(|e| !p.drop.contains(&e.id));
                    exemptions.extend(p.add.iter().filter(|e| e.repo_id == repo.id).cloned());
                }
                let mut ws = self
                    .evaluate_one(
                        &repo,
                        set,
                        &d,
                        &artifact,
                        &verdicts,
                        &exemptions,
                        rescan,
                        now,
                        &mut ob,
                    )
                    .await?;
                let required: Vec<String> = self
                    .required_in(set, &artifact.media_type)
                    .iter()
                    .map(|s| s.name.clone())
                    .collect();
                stamp_required(&mut ws, &required);
                if ws.is_empty() && pre.and_then(|p| p.touch) == Some(repo.id) {
                    ws.push(TransitionWrite {
                        decision_id: d.id,
                        from: d.state,
                        to: d.state,
                        reason: None,
                        expected_revision: Some(d.revision),
                        membership: MembershipOp::None,
                        extra: DecisionExtra::default(),
                    });
                }
                writes.extend(ws);
            }
            if new.is_none() && pre.is_none() && writes.is_empty() && ob.jobs.is_empty() {
                return Ok(Vec::new());
            }
            // Every decision event of this digest names it (the admin
            // notification feed and the evidence export read it).
            for e in ob.events.iter_mut().skip(first_event) {
                e.digest.get_or_insert(digest);
            }
            let released = released_clean(&ob);
            let enqueued = !ob.jobs.is_empty();
            let result = match &new {
                Some(n) => self.store.record_verdict(n, &writes, ob, now).await,
                None => self.store.transition(&writes, ob, now).await,
            };
            match result {
                Ok(mut out) => {
                    // A move of two edges (unyank + quarantine, clear +
                    // yank) returns the decision once per write.
                    out.dedup_by_key(|d| d.id);
                    self.changed(enqueued);
                    if released > 0 {
                        (self.on_released_clean)(released);
                    }
                    if new.is_some() {
                        // The reads above ran before this commit: a
                        // decision that entered `scanning`, or a verdict of
                        // another adapter that committed, in between was
                        // not seen, and its own evaluation may not have
                        // seen this verdict either. Evaluating once more
                        // after the commit closes the gap: whichever of two
                        // racing writers commits last sees both (story
                        // 3.1: two required adapters; one file uploaded to
                        // two repositories at once).
                        // The verdict is committed: a failure here is
                        // logged, not the result's (review F18); the
                        // scheduler's sweeps and the next verdict
                        // evaluate again.
                        let mut out = out;
                        match Box::pin(self.evaluate_digest(digest, None)).await {
                            Ok(more) => out.extend(more),
                            Err(e) => {
                                tracing::warn!(%digest, error = %e, "re-evaluating after a recorded verdict failed");
                            }
                        }
                        return Ok(out);
                    }
                    return Ok(out);
                }
                Err(StoreError::Conflict) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(StoreError::Conflict.into())
    }

    /// One cell of the outcome × state table (AD-65) for decision `d`:
    /// the write it leads to, if any, with its events and jobs in `ob`.
    /// `rescan`: what a verdict recorded in the same transaction answers.
    #[allow(clippy::too_many_arguments)]
    async fn evaluate_one(
        &self,
        repo: &Repository,
        set: &PolicySet,
        d: &Decision,
        artifact: &Artifact,
        verdicts: &[Verdict],
        exemptions: &[Exemption],
        rescan: Rescan,
        now: Millis,
        ob: &mut Outbox,
    ) -> Result<Vec<TransitionWrite>> {
        let p = Principal::system();
        let revision = set.revision().to_owned();
        let moved = d.policy_revision != revision;
        // The decision as the new revision sees it: every event below
        // names the revision it was made under.
        let mut d = d.clone();
        let previous = std::mem::replace(&mut d.policy_revision, revision.clone());
        let d = &d;
        if moved {
            ob.event(ev_for(
                ev::DECISION_REEVALUATED,
                &p,
                repo,
                d,
                json!({
                    "decision_id": d.id.to_string(),
                    "previous_decision_id": d.id.to_string(),
                    "policy_revision": revision,
                    "previous_revision": previous,
                    "state": d.state.as_str(),
                }),
            ));
        }
        let mut extra = DecisionExtra {
            policy_revision: moved.then(|| revision.clone()),
            ..DecisionExtra::default()
        };
        let stay = |extra: DecisionExtra| TransitionWrite {
            decision_id: d.id,
            from: d.state,
            to: d.state,
            reason: None,
            expected_revision: Some(d.revision),
            membership: MembershipOp::None,
            extra,
        };
        // The extra (revision move, flags, timer) rides on the first write.
        let with = |mut w: TransitionWrite, extra: DecisionExtra| {
            w.extra = extra;
            vec![w]
        };
        let with_all = |mut ws: Vec<TransitionWrite>, extra: DecisionExtra| {
            if let Some(w) = ws.first_mut() {
                w.extra = extra;
            }
            ws
        };
        let required_regs = self.required_in(set, &artifact.media_type);
        // A derived file is judged by the verdicts there are (OQ-21: no
        // scan was asked for, so a required adapter may never answer).
        let derived = d.derived_from.is_some();
        let rules = if derived {
            set.for_derived()
        } else {
            set.clone()
        };
        let set = &rules;
        // Failed closed for want of a verdict: every required adapter must
        // answer before it is released, as for any file (story 3.3 F4).
        let unavailable = is_unavailable(d);
        let by_known = derived && !unavailable;
        let mut required: Vec<String> = if by_known {
            self.known_to(set, &artifact.media_type, verdicts)
        } else {
            required_regs.iter().map(|s| s.name.clone()).collect()
        };
        if derived {
            required.sort();
        }
        // None of them answered: it goes on resting on its source alone.
        if by_known
            && required.is_empty()
            && !required_regs.is_empty()
            && d.state != DecisionState::Scanning
        {
            return Ok(moved.then(|| stay(extra)).into_iter().collect());
        }
        let glob = |g: &str| self.glob_for(&artifact.repo_type, g);
        let input = PolicyInput {
            required: &required,
            verdicts,
            package: &d.package,
            glob: &glob,
            born: born(artifact),
            now,
            exemptions,
        };
        // What a publish now rests on (AD-69): an exemption only when it
        // removed a finding the policy would otherwise act on; an
        // exemption of a finding that only flags leaves it on its
        // verdicts (story 3.3 review F17).
        let basis_for = |published: bool| -> Option<String> {
            if PolicySet::exempted(&input).is_empty() {
                return None;
            }
            let bare = PolicyInput {
                exemptions: &[],
                ..input
            };
            match set.decide(&bare, published) {
                Outcome::Allow { .. } => None,
                _ => Some(BASIS_EXEMPTION.to_owned()),
            }
        };
        match d.state {
            DecisionState::Scanning => {
                if let Some(s) = required_regs
                    .iter()
                    .filter(|_| !derived)
                    .find(|s| !eligible(s, repo) && !answered(verdicts, &s.name))
                {
                    // The repository may no longer send the file to a
                    // required content adapter (opt-in removed) whose
                    // verdict is still missing: fail closed (AD-60). With
                    // the verdict in, the required set is satisfied and
                    // the policy decides (review F20).
                    let w = self.plan(
                        &p,
                        repo,
                        d,
                        Transition::ScannerFailed,
                        None,
                        Some(RegistryCode::LifecycleScannerUnavailable.as_str()),
                        None,
                        Some(unavailable_detail(
                            Some(&s.name),
                            cause::EGRESS_NOT_PERMITTED,
                        )),
                        None,
                        ob,
                    )?;
                    return Ok(with(w, extra));
                }
                if required.is_empty() && !derived {
                    // Declared fail-open (OQ-28) publishes unscanned;
                    // otherwise no required adapter covers the type any
                    // more: fail closed, as validated() does (INV-6).
                    // A stage-only upload waits for `publish` (AD-57).
                    let w = if allows_unscanned(repo) {
                        let (t, reason) = self.allow_or_hold(d).await?;
                        extra.publish_basis = Some(BASIS_UNSCANNED.to_owned());
                        self.plan(
                            &p,
                            repo,
                            d,
                            t,
                            None,
                            reason,
                            Some(UNSCANNED),
                            None,
                            None,
                            ob,
                        )?
                    } else {
                        self.plan(
                            &p,
                            repo,
                            d,
                            Transition::ScannerFailed,
                            None,
                            Some(RegistryCode::LifecycleScannerUnavailable.as_str()),
                            Some(NO_ADAPTER),
                            Some(unavailable_detail(None, cause::UNCOVERED)),
                            None,
                            ob,
                        )?
                    };
                    return Ok(with(w, extra));
                }
                let outcome = if derived {
                    self.decide_derived(set, &input, artifact).await
                } else {
                    self.decide(set, &input, false, artifact).await
                };
                match outcome {
                    Outcome::Pending => {
                        // A required verdict is missing: its scan is
                        // enqueued if it never was, and an adapter that
                        // answered `unsupported` or whose scan went dead
                        // fails the decision closed (review F13).
                        if let Some((name, why)) = self
                            .missing_scans(repo, artifact, &required_regs, verdicts, ob)
                            .await?
                        {
                            let w = self.plan(
                                &p,
                                repo,
                                d,
                                Transition::ScannerFailed,
                                None,
                                Some(RegistryCode::LifecycleScannerUnavailable.as_str()),
                                None,
                                Some(unavailable_detail(Some(&name), why)),
                                None,
                                ob,
                            )?;
                            return Ok(with(w, extra));
                        }
                        Ok(moved.then(|| stay(extra)).into_iter().collect())
                    }
                    Outcome::Wait { until } => {
                        // Too young (OQ-39): stays `scanning`, released by
                        // a timer at `until`.
                        if d.not_before == Some(until) && !moved {
                            return Ok(Vec::new());
                        }
                        extra.not_before = Some(Some(until));
                        ob.job(reevaluate_decision_job(repo.id, artifact.id, until));
                        Ok(vec![stay(extra)])
                    }
                    Outcome::Allow { flags } => {
                        self.flag_events(repo, d, artifact, &flags, &mut extra, ob)
                            .await?;
                        extra.not_before = d.not_before.map(|_| None);
                        extra.publish_basis = basis_for(false);
                        let mut note = None;
                        if derived {
                            extra.publish_basis = Some(BASIS_DERIVED.to_owned());
                            extra.published_required = Some(required.clone());
                            note = Some(BASIS_DERIVED);
                        }
                        // The policy allows it; a stage-only upload still
                        // waits for someone with `publish` (AD-57).
                        let (t, reason) = self.allow_or_hold(d).await?;
                        let w = self.plan(&p, repo, d, t, None, reason, note, None, None, ob)?;
                        Ok(with(w, extra))
                    }
                    Outcome::NeedsReview { rule, findings, .. } => {
                        let w = self.plan(
                            &p,
                            repo,
                            d,
                            Transition::NeedsReview,
                            None,
                            None,
                            None,
                            Some(json!({ "rule": rule, "findings": ids(&findings) })),
                            None,
                            ob,
                        )?;
                        Ok(with(w, extra))
                    }
                    Outcome::Deny {
                        rule,
                        adapters,
                        findings,
                    } if derived => {
                        // A built binary cannot be replaced by an upload of
                        // other bytes, and it keeps its file name: it is
                        // quarantined, so that an exemption, another policy
                        // or a clear releases it (ruling F741b-2).
                        let w = self.plan(
                            &p,
                            repo,
                            d,
                            Transition::Malicious,
                            None,
                            Some(RegistryCode::PolicyDeniedFinding.as_str()),
                            None,
                            Some(json!({
                                "rule": rule,
                                "adapters": adapters,
                                "findings": ids(&findings),
                            })),
                            None,
                            ob,
                        )?;
                        Ok(with(w, extra))
                    }
                    Outcome::Deny {
                        rule,
                        adapters,
                        findings,
                    } => {
                        let w = self.plan(
                            &p,
                            repo,
                            d,
                            Transition::Deny,
                            None,
                            Some(RegistryCode::LifecyclePolicyDenied.as_str()),
                            None,
                            Some(json!({
                                "rule": rule,
                                "adapters": adapters,
                                "findings": ids(&findings),
                            })),
                            None,
                            ob,
                        )?;
                        Ok(with(w, extra))
                    }
                    // The decide() script failed (E04 story 4.4): never
                    // published. A machine fault (wall clock, full pool)
                    // leaves the upload `scanning` and evaluates it again
                    // later, backing off, up to MACHINE_RETRIES times
                    // (ADR-003 ruling 9: retry; review F6). Then, or for
                    // any other fault, `fail_mode` decides between review
                    // and rejection only for a deterministic limit breach
                    // (ticks, heap, result); the operator's fault (a
                    // script error, a bad result, a script that no longer
                    // loads) and the machine's hold for review whatever
                    // it says: neither leaves a `rejected` decision.
                    Outcome::Failed {
                        code,
                        problem,
                        transient,
                    } => {
                        let mut retries = None;
                        if transient {
                            // A retry already waiting (the evaluation
                            // that follows a recorded verdict, a sweep)
                            // is not another try: the timer stands.
                            if d.not_before.is_some_and(|t| t > now) {
                                return Ok(moved.then(|| stay(extra)).into_iter().collect());
                            }
                            let tries = self.machine_retries(d.id).await?;
                            if tries < policy::MACHINE_RETRIES {
                                let n = tries + 1;
                                let at = now + policy::machine_retry_delay(n);
                                tracing::warn!(
                                    decision = %d.id,
                                    retry = n,
                                    code = %code,
                                    "a decide() script could not run (the machine's fault): retrying later"
                                );
                                ob.event(ev_for(
                                    ev::POLICY_EVALUATION_FAILED,
                                    &p,
                                    repo,
                                    d,
                                    json!({
                                        "decision_id": d.id.to_string(),
                                        "policy_revision": revision,
                                        "state": d.state.as_str(),
                                        "rule": policy::DECIDE_RULE,
                                        "code": code,
                                        "problem": problem,
                                        "transient": true,
                                        "retry": n,
                                        "retries": policy::MACHINE_RETRIES,
                                        "retry_at": registry_types::time::rfc3339(at),
                                    }),
                                ));
                                extra.not_before = Some(Some(at));
                                ob.job(reevaluate_decision_job(repo.id, artifact.id, at));
                                return Ok(vec![stay(extra)]);
                            }
                            retries = Some(tries);
                            extra.not_before = d.not_before.map(|_| None);
                        }
                        let reject =
                            policy::fault_rejects(&code, transient) && set.fail_mode() == "reject";
                        let w = self.plan(
                            &p,
                            repo,
                            d,
                            if reject && derived {
                                // As a denial of one (F741b-2).
                                Transition::Malicious
                            } else if reject {
                                Transition::Deny
                            } else {
                                Transition::NeedsReview
                            },
                            None,
                            Some(RegistryCode::PolicyEvaluationFailed.as_str()),
                            None,
                            Some({
                                let mut detail = json!({
                                    "rule": policy::DECIDE_RULE,
                                    "code": code,
                                    "problem": problem,
                                    "fail_mode": if reject { "reject" } else { "review" },
                                });
                                if let Some(n) = retries {
                                    detail["retries"] = json!(n);
                                }
                                detail
                            }),
                            None,
                            ob,
                        )?;
                        Ok(with(w, extra))
                    }
                    // OQ-31: a malicious first scan ends quarantined.
                    Outcome::Quarantine { adapters, findings } => {
                        let w = self.plan(
                            &p,
                            repo,
                            d,
                            Transition::Malicious,
                            None,
                            Some(RegistryCode::PolicyMalicious.as_str()),
                            None,
                            Some(json!({
                                "adapters": adapters,
                                "findings": findings.iter().map(FindingRef::to_json).collect::<Vec<_>>(),
                            })),
                            None,
                            ob,
                        )?;
                        Ok(with(w, extra))
                    }
                }
            }
            DecisionState::Published | DecisionState::Yanked => {
                match self.decide(set, &input, true, artifact).await {
                    Outcome::Allow { flags } => {
                        // The basis follows what the decision now rests on:
                        // a clean rescan or an ended exemption the policy no
                        // longer needs moves it back to `verdicts`, a scan
                        // of an unscanned file up to it (review F17).
                        let now_on = basis_for(true).unwrap_or_else(|| "verdicts".to_owned());
                        let rebased = d.state == DecisionState::Published
                            && !required.is_empty()
                            && d.publish_basis.as_deref().is_some_and(|b| b != "derived")
                            && d.publish_basis.as_deref() != Some(now_on.as_str());
                        if rebased {
                            extra.publish_basis = Some(now_on);
                        }
                        // A derived file keeps its basis and names what
                        // judged it (`unjudged_derived` asks no more).
                        let judged = derived
                            && !required.is_empty()
                            && d.published_required.as_ref() != Some(&required);
                        if judged {
                            extra.publish_basis = Some(BASIS_DERIVED.to_owned());
                            extra.published_required = Some(required.clone());
                        }
                        if self
                            .flag_events(repo, d, artifact, &flags, &mut extra, ob)
                            .await?
                            || moved
                            || rebased
                            || judged
                        {
                            Ok(vec![stay(extra)])
                        } else {
                            Ok(Vec::new())
                        }
                    }
                    // A denial of a published decision quarantines it,
                    // never `published → rejected` (AD-10). A yanked one
                    // is unyanked and quarantined in one block, so a pin
                    // no longer serves it (INV-5, AD-65; review F6).
                    Outcome::Deny { rule, findings, .. } => {
                        let ws = self
                            .quarantine_published(
                                &Principal::system(),
                                repo,
                                d,
                                RegistryCode::PolicyDeniedFinding,
                                json!({ "rule": rule, "findings": ids(&findings) }),
                                (None, None),
                                ob,
                            )
                            .await?;
                        Ok(with_all(ws, extra))
                    }
                    Outcome::Quarantine { adapters, findings } => {
                        let ws = self
                            .quarantine_published(
                                &Principal::system(),
                                repo,
                                d,
                                RegistryCode::PolicyMalicious,
                                json!({
                                    "adapters": adapters,
                                    "findings": findings.iter().map(FindingRef::to_json).collect::<Vec<_>>(),
                                }),
                                (None, None),
                                ob,
                            )
                            .await?;
                        Ok(with_all(ws, extra))
                    }
                    // AD-65 `Failed` on a published or yanked file: it
                    // stays served, but no policy judges it while the
                    // script fails, so each new judgement (a new policy
                    // revision, a new verdict) that fails is recorded as
                    // `policy.evaluation_failed`, which /notifications
                    // shows (review F7; delivery is E12's).
                    Outcome::Failed {
                        code,
                        problem,
                        transient,
                    } if moved || rescan.fresh => {
                        tracing::warn!(
                            decision = %d.id,
                            code = %code,
                            "a decide() script fails on a served file: it stays served"
                        );
                        ob.event(ev_for(
                            ev::POLICY_EVALUATION_FAILED,
                            &p,
                            repo,
                            d,
                            json!({
                                "decision_id": d.id.to_string(),
                                "policy_revision": revision,
                                "state": d.state.as_str(),
                                "rule": policy::DECIDE_RULE,
                                "code": code,
                                "problem": problem,
                                "transient": transient,
                            }),
                        ));
                        Ok(vec![stay(extra)])
                    }
                    _ => Ok(moved.then(|| stay(extra)).into_iter().collect()),
                }
            }
            DecisionState::Quarantined
                if d.reason.as_deref().is_some_and(|r| {
                    r.starts_with("policy.")
                        || r == RegistryCode::LifecycleScannerUnavailable.as_str()
                }) =>
            {
                // A policy or scanner_unavailable quarantine the policy no
                // longer holds clears (AD-65); admin quarantines stay.
                // A decision that was never published (a malicious first
                // scan, OQ-31: no membership was ever opened) is decided
                // as a new one: clearing it must not skip `deny_at`,
                // `min_age` or review (review R1). Any outcome but Allow
                // keeps it quarantined.
                let was_published = !self.store.memberships_of_decision(d.id).await?.is_empty();
                // Fail-closed for want of a verdict: released only once
                // every required adapter answered, and never by an empty
                // requirement (no adapter covers the type: INV-6) or an
                // adapter that may not receive the file (AD-60).
                if unavailable
                    && (required_regs.is_empty()
                        || required_regs.iter().any(|s| !eligible(s, repo)))
                {
                    return Ok(moved.then(|| stay(extra)).into_iter().collect());
                }
                // An adapter that announced an epoch must have answered at
                // it: an older verdict never releases what a stale answer
                // failed closed (story 3.3 review F4).
                if unavailable {
                    let at = self.epochs().await?;
                    if required.iter().any(|n| !answered_now(verdicts, n, &at)) {
                        return Ok(moved.then(|| stay(extra)).into_iter().collect());
                    }
                }
                let malicious = d.reason.as_deref() == Some(RegistryCode::PolicyMalicious.as_str());
                let basis = basis_for(was_published);
                // A rescan answered: a verdict recorded now by an adapter
                // that withdrew its own earlier finding (its malware, for
                // a malicious quarantine). A verdict of another adapter, a
                // policy change or an older verdict never counts (story
                // 3.3 review F3).
                let rescanned = if malicious {
                    rescan.withdrew_malware
                } else {
                    rescan.withdrew_finding
                };
                // A malicious quarantine is released by an exemption, an
                // admin, or a rescan that withdrew the finding of a digest
                // that was published (story 3.3 crit 5); never because a
                // requirement was dropped (OQ-31; review F5).
                if malicious
                    && basis.is_none()
                    && !malicious_withdrawn_by_rescan(was_published, rescanned)
                {
                    return Ok(moved.then(|| stay(extra)).into_iter().collect());
                }
                // A stage-only upload still held for `publish` is never
                // published by the policy alone: an admin `clear`, which
                // takes the trusted-publishing gate, releases it (AD-57,
                // 2.3 review F17).
                if self.held(d.id).await? {
                    return Ok(moved.then(|| stay(extra)).into_iter().collect());
                }
                let outcome = if derived && !was_published {
                    self.decide_derived(set, &input, artifact).await
                } else {
                    self.decide(set, &input, was_published, artifact).await
                };
                match outcome {
                    Outcome::Allow { flags } => {
                        self.flag_events(repo, d, artifact, &flags, &mut extra, ob)
                            .await?;
                        extra.publish_basis.clone_from(&basis);
                        if derived {
                            // Never `verdicts`: not every required adapter
                            // need have answered.
                            extra.publish_basis = Some(BASIS_DERIVED.to_owned());
                            extra.published_required = Some(required.clone());
                        }
                        // Why a policy quarantine is released (AD-68): an
                        // exemption, or a newer verdict that withdrew the
                        // policy finding (`released_clean`, the
                        // false-quarantine count). A scanner_unavailable
                        // one is neither (story 3.3 review F19).
                        let released = if unavailable {
                            None
                        } else if basis.is_some() {
                            Some(json!({ "released": "exemption" }))
                        } else if rescanned {
                            Some(json!({ "released": RELEASED_CLEAN }))
                        } else {
                            None
                        };
                        let ws = self
                            .clear_writes(&p, repo, d, None, None, released, ob)
                            .await?;
                        Ok(with_all(ws, extra))
                    }
                    _ => Ok(moved.then(|| stay(extra)).into_iter().collect()),
                }
            }
            // awaiting_review never moves by itself (approval is blocked
            // instead), but a new verdict bumps its revision: an approval
            // read before that verdict loses its compare-and-set and
            // cannot publish what the verdict now denies (review R5).
            DecisionState::AwaitingReview => Ok((moved || rescan.fresh)
                .then(|| stay(extra))
                .into_iter()
                .collect()),
            // Admin quarantines are never cleared by policy.
            _ => Ok(moved.then(|| stay(extra)).into_iter().collect()),
        }
    }

    /// How many machine-fault retries decision `d` has had: its
    /// `policy.evaluation_failed` events (a `scanning` decision records
    /// one per retry and nothing else of that type; review F6).
    async fn machine_retries(&self, d: DecisionId) -> Result<u32> {
        let filter = AuditFilter {
            subject_kind: Some(subject::DECISION.to_owned()),
            subject_id: Some(d.to_string()),
            event_type: Some(ev::POLICY_EVALUATION_FAILED.to_owned()),
            ..AuditFilter::default()
        };
        let limit = i64::from(policy::MACHINE_RETRIES) + 1;
        let found = self.store.search_events(&filter, 0, limit).await?;
        Ok(u32::try_from(found.len()).unwrap_or(u32::MAX))
    }

    /// `published → quarantined` by policy, closing the open membership.
    /// A `yanked` decision is unyanked first, in the same block, and the
    /// quarantine records `was_yanked` so a later clear yanks it again
    /// (AD-65; review F6).
    #[allow(clippy::too_many_arguments)]
    async fn quarantine_published(
        &self,
        p: &Principal,
        repo: &Repository,
        d: &Decision,
        reason: RegistryCode,
        mut detail: Value,
        (expected_revision, note): (Option<i64>, Option<&str>),
        ob: &mut Outbox,
    ) -> Result<Vec<TransitionWrite>> {
        let mut open = self
            .store
            .memberships_of_decision(d.id)
            .await?
            .into_iter()
            .find(|m| m.removed_seq.is_none())
            .map(|m| m.id);
        let mut out = Vec::new();
        let mut expected = expected_revision;
        let mut d = d.clone();
        if d.state == DecisionState::Yanked {
            let w = self.plan(
                p,
                repo,
                &d,
                Transition::Unyank,
                expected,
                None,
                note,
                None,
                open,
                ob,
            )?;
            if let MembershipOp::Reopen { id, .. } = &w.membership {
                open = Some(*id);
            }
            out.push(w);
            d.state = DecisionState::Published;
            d.revision += 1;
            expected = expected.map(|r| r + 1);
            if let Some(obj) = detail.as_object_mut() {
                obj.insert("was_yanked".to_owned(), Value::Bool(true));
            }
        }
        out.push(self.plan(
            p,
            repo,
            &d,
            Transition::Quarantine,
            expected,
            Some(reason.as_str()),
            note,
            Some(detail),
            open,
            ob,
        )?);
        Ok(out)
    }

    /// Whether the last quarantine of `d` unyanked it first (AD-65).
    async fn was_yanked(&self, d: DecisionId) -> Result<bool> {
        let filter = AuditFilter {
            subject_kind: Some(subject::DECISION.to_owned()),
            subject_id: Some(d.to_string()),
            event_type: Some(ev::DECISION_QUARANTINED.to_owned()),
            ..AuditFilter::default()
        };
        let mut after = 0;
        let mut last = None;
        loop {
            let page = self.store.search_events(&filter, after, 500).await?;
            let Some(e) = page.last() else { break };
            after = e.seq;
            last = page.into_iter().last();
        }
        Ok(last.is_some_and(|e| e.payload["detail"]["was_yanked"] == Value::Bool(true)))
    }

    /// `quarantined → published`, and back to `yanked` in the same block
    /// when the quarantine had unyanked it (AD-65; review F6). `detail`
    /// rides on the clear (a released publish hold, AD-57).
    #[allow(clippy::too_many_arguments)]
    async fn clear_writes(
        &self,
        p: &Principal,
        repo: &Repository,
        d: &Decision,
        expected_revision: Option<i64>,
        note: Option<&str>,
        detail: Option<Value>,
        ob: &mut Outbox,
    ) -> Result<Vec<TransitionWrite>> {
        let w = self.plan(
            p,
            repo,
            d,
            Transition::Clear,
            expected_revision,
            None,
            note,
            detail,
            None,
            ob,
        )?;
        if !self.was_yanked(d.id).await? {
            return Ok(vec![w]);
        }
        let opened = match &w.membership {
            MembershipOp::Open { id, .. } => Some(*id),
            _ => None,
        };
        let mut published = d.clone();
        published.state = DecisionState::Published;
        published.revision += 1;
        let yank = self.plan(
            p,
            repo,
            &published,
            Transition::Yank,
            None,
            None,
            note,
            None,
            opened,
            ob,
        )?;
        Ok(vec![w, yank])
    }

    /// For a `scanning` decision missing required verdicts: enqueues the
    /// scan of each eligible required adapter that has none, and names the
    /// first adapter that can no longer answer (`unsupported`, or its scan
    /// dead) with that cause (review F13).
    async fn missing_scans(
        &self,
        repo: &Repository,
        artifact: &Artifact,
        required: &[&ScannerReg],
        verdicts: &[Verdict],
        ob: &mut Outbox,
    ) -> Result<Option<(String, &'static str)>> {
        let at = self.epochs().await?;
        for s in required {
            if answered(verdicts, &s.name) || !eligible(s, repo) {
                continue;
            }
            let job = self.scan_for(
                artifact,
                s,
                registry_types::event::priority::HOSTED_UPLOAD,
                &at,
            );
            match self
                .store
                .job_by_key(&job.kind, &job.idempotency_key)
                .await?
            {
                // A scan enqueued before the adapter announced and still to
                // run is answered only at the announced epoch (a result at
                // any other is stale; story 3.3 review F4): it is this scan,
                // not a reason for a second one.
                None if self
                    .unannounced_scan(artifact.digest, s)
                    .await?
                    .is_some_and(|j| !finished(&j)) => {}
                None => {
                    ob.job(job);
                }
                Some(j) if j.state == registry_types::JobState::Dead => {
                    return Ok(Some((s.name.clone(), cause::DEAD)));
                }
                Some(j)
                    if j.state == registry_types::JobState::Done
                        && j.result
                            .as_ref()
                            .is_some_and(|r| r["status"] == "unsupported") =>
                {
                    return Ok(Some((s.name.clone(), cause::UNSUPPORTED)));
                }
                Some(_) => {}
            }
        }
        Ok(None)
    }

    /// AD-64 `Failed` for one decision whose repository policy cannot be
    /// read: a `scanning` decision goes by fail_mode `review` (the set
    /// cannot state another: never `rejected`) with
    /// `policy.evaluation_failed`; every other state stays (review F12).
    fn evaluation_failed(
        &self,
        repo: &Repository,
        d: &Decision,
        problem: &Error,
        ob: &mut Outbox,
    ) -> Result<Option<TransitionWrite>> {
        if d.state != DecisionState::Scanning {
            return Ok(None);
        }
        tracing::warn!(
            repo = %repo.id,
            decision = %d.id,
            error = %problem,
            "the repository's policy cannot be read: fail_mode review"
        );
        let w = self.plan(
            &Principal::system(),
            repo,
            d,
            Transition::NeedsReview,
            None,
            Some(RegistryCode::PolicyEvaluationFailed.as_str()),
            None,
            Some(json!({ "problem": problem.message, "detail": problem.detail })),
            None,
            ob,
        )?;
        Ok(Some(w))
    }

    /// Sets `extra.flags` to `flags` when they differ from the stored set
    /// of the file, with `decision.flagged` (the set grew) or
    /// `decision.unflagged` (it emptied) (AD-68). Returns whether they
    /// changed.
    async fn flag_events(
        &self,
        repo: &Repository,
        d: &Decision,
        artifact: &Artifact,
        flags: &[FindingRef],
        extra: &mut DecisionExtra,
        ob: &mut Outbox,
    ) -> Result<bool> {
        let mut next: Vec<Flag> = flags
            .iter()
            .map(|f| Flag {
                adapter: f.adapter.clone(),
                finding_id: f.id.clone(),
                kind: f.kind.clone(),
                severity: f.severity.clone(),
            })
            .collect();
        next.sort();
        next.dedup_by(|a, b| a.adapter == b.adapter && a.finding_id == b.finding_id);
        let old = self.store.decision_flags(repo.id, artifact.id).await?;
        if old == next && d.flagged == !next.is_empty() {
            return Ok(false);
        }
        let added: Vec<&str> = next
            .iter()
            .filter(|f| {
                !old.iter()
                    .any(|o| o.adapter == f.adapter && o.finding_id == f.finding_id)
            })
            .map(|f| f.finding_id.as_str())
            .collect();
        let p = Principal::system();
        if !added.is_empty() {
            ob.event(ev_for(
                ev::DECISION_FLAGGED,
                &p,
                repo,
                d,
                json!({
                    "decision_id": d.id.to_string(),
                    "findings": next.iter().map(|f| json!({
                        "adapter": f.adapter,
                        "id": f.finding_id,
                        "kind": f.kind,
                        "severity": f.severity,
                    })).collect::<Vec<_>>(),
                    "added": added,
                }),
            ));
        } else if next.is_empty() && (d.flagged || !old.is_empty()) {
            ob.event(ev_for(
                ev::DECISION_UNFLAGGED,
                &p,
                repo,
                d,
                json!({ "decision_id": d.id.to_string() }),
            ));
        }
        extra.flags = Some(next);
        Ok(true)
    }

    /// Re-evaluates every current decision of a repository, and every
    /// superseded one (E06 story 6.7: a dated view still serves it), under its
    /// effective policy (`policy.reevaluate`, AD-65): no scans, only the
    /// outcome × state table. Returns how many digests were evaluated.
    /// One digest that fails (a lost compare-and-set, a store error) does
    /// not stop the others: the run goes on, and fails at the end so the
    /// job is retried for what is left (review R18).
    pub async fn reevaluate_repo(&self, repo: RepoId) -> Result<usize> {
        let mut after = None;
        let mut seen = std::collections::HashSet::new();
        let mut failed: Option<Error> = None;
        loop {
            let page = self.store.judged_decisions(repo, after, 200).await?;
            let Some(last) = page.last() else {
                return match failed {
                    Some(e) => Err(e),
                    None => Ok(seen.len()),
                };
            };
            after = Some(last.id);
            for d in &page {
                if matches!(d.state, DecisionState::Staged | DecisionState::Rejected) {
                    continue;
                }
                let Some(a) = self.store.artifact(d.artifact_id).await? else {
                    continue;
                };
                if seen.insert(a.digest)
                    && let Err(e) = self.evaluate_digest(a.digest, None).await
                {
                    tracing::warn!(%repo, digest = %a.digest, error = %e, "re-evaluating a digest failed");
                    failed.get_or_insert(e);
                }
            }
        }
    }

    /// The min_age release sweep (OQ-39; review F11): evaluates again
    /// every digest whose hold is due, so a timer job that went dead or
    /// fired early never strands a decision in `scanning`. Returns how
    /// many decisions moved.
    pub async fn release_due_holds(&self, limit: i64) -> Result<usize> {
        let mut moved = 0;
        for digest in self.store.due_holds(self.clock.now(), limit).await? {
            match self.evaluate_digest(digest, None).await {
                Ok(out) => moved += out.len(),
                Err(e) => {
                    tracing::warn!(%digest, error = %e, "releasing a due min_age hold failed");
                }
            }
        }
        Ok(moved)
    }

    /// A decision timer (min_age release, OQ-39): evaluates the file's
    /// digest again.
    pub async fn reevaluate_artifact(&self, artifact: ArtifactId) -> Result<Vec<Decision>> {
        match self.store.artifact(artifact).await? {
            Some(a) => {
                // An exemption timer (AD-67): what expired ends first.
                self.expire_exemptions(Some(a.digest), 100).await?;
                self.evaluate_digest(a.digest, None).await
            }
            None => Ok(Vec::new()),
        }
    }

    /// A reviewer's `approve` or `review_reject` of an `awaiting_review`
    /// decision (AD-66). The caller checked `approve` on the package's
    /// scope. Approval satisfies review, never scanning: a missing
    /// required verdict is `lifecycle.invalid_transition`, a denying
    /// outcome `policy.approval_blocked`. Under `two_person` the decision
    /// publishes on the second distinct person's approval.
    ///
    /// `revoked`: the person keys of earlier approvers who no longer hold
    /// `approve` on the package (or were disabled): their approvals no
    /// longer count (story 3.2 review F19, re-checked here by story 3.3).
    pub async fn review(
        &self,
        p: &Principal,
        id: DecisionId,
        approve: bool,
        revision: i64,
        note: Option<&str>,
        revoked: &[String],
    ) -> Result<Decision> {
        let t = if approve {
            Transition::Approve
        } else {
            Transition::ReviewReject
        };
        let d = self.store.decision(id).await?.ok_or_else(|| {
            Error::new(RegistryCode::RequestNotFound, "no such decision")
                .with_detail(json!({ "kind": "decision" }))
        })?;
        if d.state != DecisionState::AwaitingReview {
            return Err(invalid_transition(
                d.state,
                t,
                "only a decision awaiting review is approved or rejected",
            ));
        }
        if d.revision != revision {
            return Err(Error::new(
                RegistryCode::ConflictRevision,
                "the decision changed since it was read",
            )
            .with_detail(json!({ "current_revision": d.revision })));
        }
        let person_key = match (p.kind, &p.id) {
            (PrincipalKind::User | PrincipalKind::BootstrapAdmin, Some(id)) => {
                format!("{}:{id}", p.kind.as_str())
            }
            _ => {
                return Err(Error::new(
                    RegistryCode::AuthForbidden,
                    "only a person approves or rejects a review",
                )
                .with_detail(json!({ "action": "approve" })));
            }
        };
        let prior = self.store.approvals(d.id).await?;
        if approve {
            // Nobody approves their own upload (review R6).
            if self.uploaded_by(d.id, p).await? {
                return Err(Error::new(
                    RegistryCode::AuthForbidden,
                    "the uploader of a file cannot approve its review",
                )
                .with_detail(json!({ "action": "approve" })));
            }
        }
        let repo = self
            .store
            .repository(d.repo_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let artifact = self
            .store
            .artifact(d.artifact_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let mut set = self.effective(&repo).await?.set;
        if d.derived_from.is_some() {
            set = set.for_derived();
        }
        let now = self.clock.now();
        let verdicts = self.gating_verdicts(artifact.digest).await?;
        // What an approval approves: this policy revision and these
        // verdicts. An approval cast on another basis does not count
        // (review F19).
        let basis = approval_basis(set.revision(), &verdicts);
        let prior: Vec<Approval> = prior
            .into_iter()
            .filter(|a| a.basis == basis && !revoked.contains(&a.person_key))
            .collect();
        // A repeat approval by the same person on the same basis is
        // idempotent: no write, no event, no revision bump (review R24).
        if approve
            && prior
                .iter()
                .any(|a| a.action == "approve" && a.person_key == person_key)
        {
            return Ok(d);
        }
        // A revision move is an event wherever it happens (INV-9; review
        // R51): the decision as the new revision sees it.
        let moved = d.policy_revision != set.revision();
        let mut ob = Outbox::new();
        let d = if moved {
            let mut next = d.clone();
            next.policy_revision = set.revision().to_owned();
            ob.event(ev_for(
                ev::DECISION_REEVALUATED,
                &Principal::system(),
                &repo,
                &next,
                json!({
                    "decision_id": next.id.to_string(),
                    "previous_decision_id": next.id.to_string(),
                    "policy_revision": next.policy_revision,
                    "previous_revision": d.policy_revision,
                    "state": next.state.as_str(),
                }),
            ));
            next
        } else {
            d
        };
        let approval = Approval {
            id: RowId::new(),
            created_at: now,
            repo_id: repo.id,
            artifact_id: artifact.id,
            decision_id: d.id,
            action: if approve { "approve" } else { "reject" }.to_owned(),
            principal_kind: p.kind.as_str().to_owned(),
            principal_id: p.id.clone().unwrap_or_default(),
            person_key: person_key.clone(),
            note: note.map(str::to_owned),
            basis: basis.clone(),
        };
        let mut extra = DecisionExtra {
            approval: Some(approval),
            policy_revision: moved.then(|| set.revision().to_owned()),
            ..DecisionExtra::default()
        };
        let recorded = |ob: &mut Outbox, action: &str, approvals: usize, required: usize| {
            let mut payload = json!({
                "decision_id": d.id.to_string(),
                "action": action,
                "approvals": approvals,
                "required": required,
            });
            if let Some(n) = note {
                payload["note"] = json!(n);
            }
            ob.event(ev_for(
                ev::DECISION_APPROVAL_RECORDED,
                p,
                &repo,
                &d,
                payload,
            ));
        };
        let w = if approve {
            let mut required: Vec<String> = self
                .required_in(&set, &artifact.media_type)
                .iter()
                .map(|s| s.name.clone())
                .collect();
            let known = self.known_to(&set, &artifact.media_type, &verdicts);
            if d.derived_from.is_some() && !known.is_empty() {
                // Judged by the verdicts there are, as when it was held.
                required = known;
                required.sort();
                extra.publish_basis = Some(BASIS_DERIVED.to_owned());
                extra.published_required = Some(required.clone());
            }
            let glob = |g: &str| self.glob_for(&artifact.repo_type, g);
            let exemptions = self
                .active_exemptions(repo.id, artifact.digest, now)
                .await?;
            let input = PolicyInput {
                required: &required,
                verdicts: &verdicts,
                package: &d.package,
                glob: &glob,
                born: born(&artifact),
                now,
                exemptions: &exemptions,
            };
            if d.derived_from.is_none() && !PolicySet::exempted(&input).is_empty() {
                extra.publish_basis = Some(BASIS_EXEMPTION.to_owned());
            }
            let flags = match self.decide(&set, &input, false, &artifact).await {
                o @ Outcome::Failed { .. } => return Err(script_blocks(&o, "approved")),
                Outcome::Pending => {
                    return Err(invalid_transition(
                        d.state,
                        t,
                        "a required verdict is missing: approval never stands in for scanning",
                    ));
                }
                // The minimum age was raised during review (review R21).
                Outcome::Wait { .. } => {
                    return Err(invalid_transition(
                        d.state,
                        t,
                        "the file is younger than the policy's minimum age: approval never stands in for it",
                    ));
                }
                o @ (Outcome::Deny { .. } | Outcome::Quarantine { .. }) => {
                    let findings = match &o {
                        Outcome::Deny { findings, .. } | Outcome::Quarantine { findings, .. } => {
                            ids(findings)
                        }
                        _ => Vec::new(),
                    };
                    return Err(Error::new(
                        RegistryCode::PolicyApprovalBlocked,
                        "the policy now denies this file: it cannot be approved",
                    )
                    .with_detail(json!({ "outcome": o.name(), "findings": findings })));
                }
                Outcome::NeedsReview { flags, .. } | Outcome::Allow { flags } => flags,
            };
            self.published_rules_allow(&set, &input, &artifact, "approved")
                .await?;
            let mut people: Vec<String> = prior
                .into_iter()
                .filter(|a| a.action == "approve")
                .map(|a| a.person_key)
                .collect();
            people.push(person_key);
            let people = approving_people(people.into_iter(), set.two_person());
            let needed = if set.two_person() { 2 } else { 1 };
            recorded(&mut ob, "approve", people, needed);
            if people >= needed && self.held(d.id).await? {
                // Review is done, but a stage-only upload still waits for
                // someone with `publish` (AD-57): it stays
                // `awaiting_review`, now for `auth.publish_required`;
                // `publish` releases it.
                TransitionWrite {
                    decision_id: d.id,
                    from: d.state,
                    to: d.state,
                    reason: Some(RegistryCode::AuthPublishRequired.as_str().to_owned()),
                    expected_revision: Some(revision),
                    membership: MembershipOp::None,
                    extra,
                }
            } else if people >= needed {
                self.flag_events(&repo, &d, &artifact, &flags, &mut extra, &mut ob)
                    .await?;
                let mut w = self.plan(
                    p,
                    &repo,
                    &d,
                    Transition::Approve,
                    Some(revision),
                    None,
                    note,
                    None,
                    None,
                    &mut ob,
                )?;
                w.extra = extra;
                w
            } else {
                TransitionWrite {
                    decision_id: d.id,
                    from: d.state,
                    to: d.state,
                    reason: None,
                    expected_revision: Some(revision),
                    membership: MembershipOp::None,
                    extra,
                }
            }
        } else {
            recorded(&mut ob, "reject", 1, 1);
            let mut w = self.plan(
                p,
                &repo,
                &d,
                Transition::ReviewReject,
                Some(revision),
                None,
                note,
                None,
                None,
                &mut ob,
            )?;
            w.extra = extra;
            w
        };
        let enqueued = !ob.jobs.is_empty();
        let mut w = [w];
        self.stamp_required_of(&mut w).await?;
        let out = self
            .store
            .transition(&w, ob, now)
            .await
            .map_err(|e| match e {
                StoreError::Conflict => Error::new(
                    RegistryCode::ConflictRevision,
                    "the decision changed since it was read",
                ),
                other => other.into(),
            })?;
        self.changed(enqueued);
        out.into_iter()
            .next()
            .ok_or_else(|| StoreError::NotFound.into())
    }

    /// Whether `p` is the person whose upload staged decision `d` (its
    /// `artifact.staged` event, source `upload`).
    async fn uploaded_by(&self, d: DecisionId, p: &Principal) -> Result<bool> {
        let filter = AuditFilter {
            subject_kind: Some(subject::DECISION.to_owned()),
            subject_id: Some(d.to_string()),
            event_type: Some(ev::ARTIFACT_STAGED.to_owned()),
            ..AuditFilter::default()
        };
        let staged = self.store.search_events(&filter, 0, 10).await?;
        Ok(staged.iter().any(|e| {
            e.payload["source"] == Source::Upload.as_str()
                && e.principal.kind == p.kind
                && e.principal.id.is_some()
                && e.principal.id == p.id
        }))
    }

    /// A required scan went dead: `scanning → quarantined`
    /// (`lifecycle.scanner_unavailable`, INV-6).
    pub async fn scan_dead(&self, d: DecisionId) -> Result<Decision> {
        let d = self.store.decision(d).await?.ok_or(StoreError::NotFound)?;
        self.scan_unavailable(
            &d,
            "a required scan failed",
            unavailable_detail(None, cause::DEAD),
        )
        .await
    }

    /// Scans of `digest` can no longer bring a verdict (none is left to
    /// run): every decision still waiting on a missing required verdict,
    /// in any repository, is quarantined with
    /// `lifecycle.scanner_unavailable` (R7, INV-6). Returns them.
    pub async fn scan_dead_digest(&self, digest: Digest) -> Result<Vec<Decision>> {
        self.fail_waiting(digest, None, cause::DEAD).await
    }

    /// `adapter`'s scan of `digest` went dead (`max_attempts` reached):
    /// every decision for which `adapter` is required and has no completed
    /// verdict is quarantined (INV-6). An advisory adapter's dead scan
    /// moves nothing (R1).
    pub async fn scan_dead_for(&self, digest: Digest, adapter: &str) -> Result<Vec<Decision>> {
        self.fail_waiting(digest, Some(adapter), cause::DEAD).await
    }

    /// `adapter` answered `unsupported` for `digest` (AD-61): where it is
    /// required, the waiting decisions fail closed; nothing is retried.
    pub async fn scan_unsupported(&self, digest: Digest, adapter: &str) -> Result<Vec<Decision>> {
        self.fail_waiting(digest, Some(adapter), cause::UNSUPPORTED)
            .await
    }

    /// `adapter`'s scan of `digest` went dead because every answer came
    /// from data at an epoch neither its job's nor the announced one (a
    /// replica whose feed lags; story 3.3 review F4): fail closed (INV-6).
    /// Every decision waiting on `adapter`, and every published one whose
    /// repository requires it, is quarantined with
    /// `lifecycle.scanner_unavailable` (cause `stale_epoch`) unless the
    /// adapter already answered at its announced epoch. Such a quarantine
    /// is released only by a verdict at the announced epoch.
    pub async fn scan_stale_for(&self, digest: Digest, adapter: &str) -> Result<Vec<Decision>> {
        let mut out = self
            .fail_waiting(digest, Some(adapter), cause::STALE_EPOCH)
            .await?;
        let at = self.epochs().await?;
        let verdicts = self.store.verdicts_for_digest(digest).await?;
        if !at.contains_key(adapter) || answered_now(&verdicts, adapter, &at) {
            return Ok(out);
        }
        for (d, a) in self.store.current_for_digest(digest).await? {
            if !matches!(d.state, DecisionState::Published | DecisionState::Yanked) {
                continue;
            }
            let Some(repo) = self.store.repository(d.repo_id).await? else {
                continue;
            };
            let set = self
                .effective_or_failed(&repo)
                .await?
                .unwrap_or_else(|_| PolicySet::builtin());
            if !self
                .required_in(&set, &a.media_type)
                .iter()
                .any(|s| s.name == adapter)
            {
                continue;
            }
            let mut ob = Outbox::new();
            let ws = self
                .quarantine_published(
                    &Principal::system(),
                    &repo,
                    &d,
                    RegistryCode::LifecycleScannerUnavailable,
                    unavailable_detail(Some(adapter), cause::STALE_EPOCH),
                    (None, None),
                    &mut ob,
                )
                .await?;
            for e in &mut ob.events {
                e.digest.get_or_insert(digest);
            }
            let enqueued = !ob.jobs.is_empty();
            match self.store.transition(&ws, ob, self.clock.now()).await {
                Ok(q) => {
                    self.changed(enqueued);
                    out.extend(q.into_iter().last());
                }
                // Moved on meanwhile: the next evaluation judges it.
                Err(StoreError::Conflict) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(out)
    }

    async fn fail_waiting(
        &self,
        digest: Digest,
        adapter: Option<&str>,
        why: &str,
    ) -> Result<Vec<Decision>> {
        let verdicts = self.store.verdicts_for_digest(digest).await?;
        // After stale answers only a verdict at the announced epoch counts
        // (story 3.3 review F4).
        let at = if why == cause::STALE_EPOCH {
            self.epochs().await?
        } else {
            Epochs::new()
        };
        let has_verdict = |name: &str| answered_now(&verdicts, name, &at);
        let mut out = Vec::new();
        for (d, a) in self.store.scanning_for_digest(digest).await? {
            let Some(repo) = self.store.repository(d.repo_id).await? else {
                continue;
            };
            // An unreadable policy: the registrations alone (F12).
            let set = self
                .effective_or_failed(&repo)
                .await?
                .unwrap_or_else(|_| PolicySet::builtin());
            let required = self.required_in(&set, &a.media_type);
            let missing: Vec<&str> = required
                .iter()
                .map(|s| s.name.as_str())
                .filter(|n| !has_verdict(n))
                .collect();
            let culprit = match adapter {
                Some(name) if missing.contains(&name) => name,
                Some(_) => continue,
                None => match missing.first() {
                    Some(n) => n,
                    None => continue,
                },
            };
            let note = if why == cause::UNSUPPORTED {
                "a required adapter does not support this file"
            } else {
                "a required scan failed"
            };
            match self
                .scan_unavailable(&d, note, unavailable_detail(Some(culprit), why))
                .await
            {
                Ok(q) => out.push(q),
                // Moved on meanwhile (another verdict arrived): leave it.
                Err(e) if e.code == RegistryCode::ConflictRevision => {}
                Err(e) if e.code == RegistryCode::LifecycleInvalidTransition => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    async fn publish_unscanned(&self, d: &Decision) -> Result<Decision> {
        let repo = self
            .store
            .repository(d.repo_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let (t, reason) = self.allow_or_hold(d).await?;
        let mut ob = Outbox::new();
        let mut w = self.plan(
            &Principal::system(),
            &repo,
            d,
            t,
            None,
            reason,
            Some(UNSCANNED),
            None,
            None,
            &mut ob,
        )?;
        w.extra.publish_basis = Some(BASIS_UNSCANNED.to_owned());
        w.extra.published_required = Some(Vec::new());
        let enqueued = !ob.jobs.is_empty();
        let out = self.store.transition(&[w], ob, self.clock.now()).await?;
        self.changed(enqueued);
        out.into_iter()
            .next()
            .ok_or_else(|| StoreError::NotFound.into())
    }

    /// What the policy says of the bytes of a derived file (an E06 binary)
    /// of `repo` about to enter membership, from the verdicts the
    /// installation holds on them: the same bytes may be known from another
    /// repository, or from an earlier time here. For a writer that puts a
    /// binary into membership by another way than
    /// [`Self::publish_derived`], which judges the same way
    /// (`decide_derived`): it publishes on `Allow` only, and gives
    /// [`KnownBytes::judged`] to its write, which refuses when a verdict, an
    /// exemption or the policy changed since.
    ///
    /// The rule stays that a binary rests on its source's decision (OQ-21):
    /// with no completed verdict of a required adapter there is nothing to
    /// judge and the answer is `Allow`. With one, the verdicts there are
    /// decide, under this repository's policy, as for a new file and as for
    /// a published one ([`Self::decide_derived`]). A policy that cannot be
    /// read while there is a verdict is `Failed`.
    pub async fn known_bytes(
        &self,
        repo: &Repository,
        package: &str,
        artifact: &Artifact,
    ) -> Result<KnownBytes> {
        let Known {
            verdicts,
            judged,
            set,
            exemptions,
            now,
        } = self.known(repo, artifact.digest).await?;
        let set = match set {
            Ok(set) => set,
            Err(problem) => {
                return Ok(KnownBytes {
                    outcome: Outcome::Failed {
                        code: problem.code.as_str().to_owned(),
                        problem: problem.message.to_string(),
                        transient: false,
                    },
                    judged_by: Vec::new(),
                    judged,
                });
            }
        };
        let mut judged_by = self.known_to(&set, &artifact.media_type, &verdicts);
        judged_by.sort();
        let glob = |g: &str| self.glob_for(&artifact.repo_type, g);
        let input = PolicyInput {
            required: &judged_by,
            verdicts: &verdicts,
            package,
            glob: &glob,
            born: born(artifact),
            now,
            exemptions: &exemptions,
        };
        let outcome = self.decide_derived(&set, &input, artifact).await;
        Ok(KnownBytes {
            outcome,
            judged_by,
            judged,
        })
    }

    /// What a derived file with `digest` is judged on in `repo`.
    async fn known(&self, repo: &Repository, digest: Digest) -> Result<Known> {
        // The policy rows before the policy, and each before the commit
        // that compares them: a change in between is seen there.
        let policy = [
            self.store.policy_set(repo.org_id, None).await?,
            self.store.policy_set(repo.org_id, Some(repo.id)).await?,
        ];
        let mut verdicts = self.store.verdicts_for_digest(digest).await?;
        let mut exemptions = self
            .store
            .exemptions(Some(repo.id), Some(digest), Some("active"))
            .await?;
        let epochs = self.epochs().await?;
        let judged = Judged {
            verdicts: verdicts.iter().map(|v| v.id).collect(),
            exemptions: exemptions.iter().map(|x| x.id).collect(),
            policy: policy
                .into_iter()
                .flatten()
                .map(|p| (p.id, p.revision))
                .collect(),
            epochs: epochs
                .iter()
                .map(|(name, (version, epoch))| (name.clone(), version.clone(), epoch.clone()))
                .collect(),
        };
        let set = match self.effective_or_failed(repo).await? {
            // Nothing for the policy to judge: it rests on its source.
            Err(_) if !verdicts.iter().any(|v| v.status == "completed") => Ok(PolicySet::builtin()),
            readable => readable,
        };
        current_epoch_first(&mut verdicts, &epochs);
        let now = self.clock.now();
        exemptions.retain(|x| x.active_at(now));
        Ok(Known {
            verdicts,
            judged,
            set,
            exemptions,
            now,
        })
    }

    /// The required adapters of `set` for `media_type` that have a
    /// completed verdict among `verdicts`: those that judge a derived file,
    /// for which no scan is asked (OQ-21), so the others never answer.
    fn known_to(&self, set: &PolicySet, media_type: &str, verdicts: &[Verdict]) -> Vec<String> {
        self.required_in(set, media_type)
            .iter()
            .filter(|s| answered(verdicts, &s.name))
            .map(|s| s.name.clone())
            .collect()
    }

    /// The outcome for a derived file not published yet. `input.required`
    /// is what [`Self::known_to`] gives: none, and it is allowed on its
    /// source's decision, no policy asked. Otherwise the rules for a new
    /// file, and when they allow it those for a published one, so nothing
    /// is published that the next evaluation takes back.
    async fn decide_derived(
        &self,
        set: &PolicySet,
        input: &PolicyInput<'_>,
        artifact: &Artifact,
    ) -> Outcome {
        if input.required.is_empty() {
            return Outcome::Allow { flags: Vec::new() };
        }
        let set = set.for_derived();
        let new = self.decide(&set, input, false, artifact).await;
        if !matches!(new, Outcome::Allow { .. }) {
            return new;
        }
        match self.decide(&set, input, true, artifact).await {
            o @ (Outcome::Deny { .. } | Outcome::Quarantine { .. } | Outcome::Failed { .. }) => o,
            _ => new,
        }
    }

    /// Publishes a staged derived file (an E06 binary, staged with
    /// [`Self::stage_derived`]): `staged → scanning → published` in one
    /// commit, basis `derived`, with no scan and no review (OQ-21: it
    /// follows its source's decision, which the gate checks on every read).
    /// Refused unless the source decision is `published` now.
    ///
    /// Bytes the installation has verdicts on are judged by them first
    /// ([`Self::known_bytes`]), along the outcome × state table (AD-65):
    /// malicious and denied ones end `quarantined`, and a finding to review
    /// or a policy that cannot decide holds them, all in this one commit. It is made only while what it was judged by
    /// (`registry_store::Judged`) is unchanged; else it is judged again, a
    /// bounded number of times, and then left `staged` for the builds' sweep.
    pub async fn publish_derived(&self, repo: &Repository, d: &Decision) -> Result<Decision> {
        let source = d.derived_from.ok_or_else(|| {
            invalid_transition(d.state, Transition::Allow, "the decision is not derived")
        })?;
        let artifact = self
            .store
            .artifact(d.artifact_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let p = Principal::system();
        for _ in 0..RETRIES {
            match self.store.derived_source_state(d.id).await? {
                Some(DecisionState::Published) => {}
                _ => {
                    return Err(Error::new(
                        RegistryCode::LifecycleInvalidTransition,
                        "the source of a derived file is not published",
                    )
                    .with_detail(json!({ "source_decision_id": source.to_string() })));
                }
            }
            let Known {
                verdicts,
                judged,
                set,
                exemptions,
                now,
            } = self.known(repo, artifact.digest).await?;
            let mut ob = Outbox::new();
            ob.event(ev_for(
                ev::ARTIFACT_VALIDATED,
                &p,
                repo,
                d,
                json!({
                    "decision_id": d.id.to_string(),
                    "required_adapters": [],
                    "derived_from": source.to_string(),
                }),
            ));
            let mut writes = vec![TransitionWrite {
                decision_id: d.id,
                from: DecisionState::Staged,
                to: DecisionState::Scanning,
                reason: None,
                expected_revision: Some(d.revision),
                membership: MembershipOp::None,
                extra: DecisionExtra {
                    judged: Some(judged),
                    ..DecisionExtra::default()
                },
            }];
            let scanning = Decision {
                state: DecisionState::Scanning,
                revision: d.revision + 1,
                ..d.clone()
            };
            match &set {
                Err(problem) => {
                    writes.extend(self.evaluation_failed(repo, &scanning, problem, &mut ob)?);
                }
                Ok(set) => {
                    writes.extend(
                        self.evaluate_one(
                            repo,
                            set,
                            &scanning,
                            &artifact,
                            &verdicts,
                            &exemptions,
                            Rescan::default(),
                            now,
                            &mut ob,
                        )
                        .await?,
                    );
                }
            }
            for e in &mut ob.events {
                e.digest.get_or_insert(artifact.digest);
            }
            let enqueued = !ob.jobs.is_empty();
            match self.store.transition(&writes, ob, now).await {
                Ok(out) => {
                    self.changed(enqueued);
                    return out
                        .into_iter()
                        .last()
                        .ok_or_else(|| StoreError::NotFound.into());
                }
                // What it was judged by changed since: judged again. Or the
                // decision moved on: the caller reads it.
                Err(StoreError::Conflict) => {
                    let now = self.store.decision(d.id).await?;
                    if now.is_none_or(|n| {
                        n.state != DecisionState::Staged || n.revision != d.revision
                    }) {
                        break;
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(StoreError::Conflict.into())
    }

    /// Evaluates the published derived files that have verdicts none of
    /// which was judged when they were published
    /// ([`LifecycleRepo::unjudged_derived`]), `limit` digests after `after`:
    /// what a release that published them unasked left behind. One that is
    /// allowed names the adapters that judged it and is not looked at
    /// again. Returns how many decisions moved and where the next page
    /// starts (`None`: from the beginning).
    ///
    /// [`LifecycleRepo::unjudged_derived`]: registry_store::LifecycleRepo::unjudged_derived
    pub async fn judge_derived(
        &self,
        after: Option<Digest>,
        limit: i64,
    ) -> Result<(usize, Option<Digest>)> {
        let page = self.store.unjudged_derived(after, limit).await?;
        let mut moved = 0;
        for digest in &page {
            match self.evaluate_digest(*digest, None).await {
                Ok(out) => {
                    moved += out
                        .iter()
                        .filter(|d| d.state == DecisionState::Quarantined)
                        .count();
                }
                Err(e) => {
                    tracing::warn!(%digest, error = %e, "judging a published binary by its known verdicts failed");
                }
            }
        }
        let full = i64::try_from(page.len()).is_ok_and(|n| n >= limit);
        Ok((moved, page.last().copied().filter(|_| full)))
    }

    /// A rebuild takes the file name of the built binary `old` over (E06
    /// story 6.7, owner decision F244; INV-3 as amended for derived
    /// binaries only): `old` leaves membership and stops being current, the
    /// new binary is published in its place with basis `derived`, and
    /// `binary.superseded` says so, all in one commit
    /// ([`LifecycleRepo::supersede_derived`]). Bytes superseded here before
    /// come back with their own decision (cause `returned`), unless they
    /// were quarantined meanwhile. A yank of either stays: a rebuild never
    /// offers again what a person withdrew.
    ///
    /// `old` is the decision as the caller read it. When it moved since
    /// (a quarantine, a yank, another rebuild), this is
    /// `conflict.revision` and nothing is written: the caller decides again
    /// from what is there now. An upload, a proxied or an imported file is
    /// `artifact.version_exists`; a source not `published` is
    /// `lifecycle.invalid_transition`. The new bytes are judged by what the
    /// installation knows of them ([`Self::known_bytes`]), rebuilt or
    /// returning: denied, they are `policy.malicious` or
    /// `policy.denied_finding`; to be reviewed, `artifact.awaiting_review`;
    /// under a policy that cannot judge them, `policy.evaluation_failed`
    /// (`transient` in its detail says whether it may at another time).
    /// `old` stays then.
    ///
    /// [`LifecycleRepo::supersede_derived`]: registry_store::LifecycleRepo::supersede_derived
    pub async fn supersede_derived(
        &self,
        repo: &Repository,
        old: &Decision,
        a: NewArtifact,
        blob: &PromotedBlob,
        facts: Value,
        why: &Supersession,
    ) -> Result<Decision> {
        let old_artifact = self
            .store
            .artifact(old.artifact_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let same_file = old.repo_id == repo.id
            && (&a.package, &a.version, &a.filename) == (&old.package, &old.version, &old.filename);
        if old.derived_from.is_none() || !same_file {
            return Err(not_derived(old_artifact.digest));
        }
        if old_artifact.digest == blob.digest() {
            // The same bytes are there already, while `old` has the name.
            return match self.store.decision(old.id).await? {
                Some(d) if d.current => Ok(d),
                _ => Err(StoreError::Conflict.into()),
            };
        }
        for _ in 0..RETRIES {
            if let Some(d) = self
                .supersede_judged(repo, old, &old_artifact, &a, blob, &facts, why)
                .await?
            {
                return Ok(d);
            }
        }
        Err(StoreError::Conflict.into())
    }

    /// Why the superseded binary `a` is not served from a dated view of
    /// `repo` now, by the verdicts there are of its bytes: judged as an
    /// evaluation judges a published derived file ([`Self::known_to`] and the
    /// rules for published files), so nothing is refused that the policy
    /// goes on serving. The rules for a new file, which
    /// [`Self::known_bytes`] adds, are not asked: a finding to review holds
    /// what enters membership, not what was let in.
    ///
    /// Judged once for what it is judged by: the answer is kept in this
    /// process until a verdict, an exemption, the policy or the scanners'
    /// data changes, which one statement reads, or an exemption ends.
    async fn dated_denial(&self, repo: &Repository, a: &Artifact) -> Result<Option<Error>> {
        let key = (repo.id, a.digest);
        let state = self.store.judged_state(repo.id, a.digest).await?;
        let at = self.clock.now();
        let kept = {
            let dated = self.dated.lock().unwrap_or_else(|e| e.into_inner());
            dated.get(&key).cloned()
        };
        if let Some(k) = kept
            && k.judged == state
            && k.until.is_none_or(|t| at < t)
        {
            return Ok(k.denied);
        }
        let Known {
            verdicts,
            judged,
            set,
            exemptions,
            now,
        } = self.known(repo, a.digest).await?;
        let answer = |denied: Option<Error>| DatedAnswer {
            judged: judged.clone(),
            // A rule may read the clock (a `[decide]` script does), so one that
            // allows is asked again (ruling F788).
            until: exemptions
                .iter()
                .map(|x| x.expires_at)
                .chain(denied.is_none().then_some(now + DATED_FOR_MS))
                .min(),
            denied,
        };
        let keep = |answer: DatedAnswer| {
            let mut dated = self.dated.lock().unwrap_or_else(|e| e.into_inner());
            if dated.len() >= MAX_DATED && !dated.contains_key(&key) {
                dated.clear();
            }
            dated.insert(key, answer);
        };
        // An unreadable policy still refuses what every policy refuses.
        let set = set.unwrap_or_else(|_| PolicySet::builtin()).for_derived();
        let known = self.known_to(&set, &a.media_type, &verdicts);
        if known.is_empty() {
            keep(answer(None));
            return Ok(None);
        }
        let glob = |g: &str| self.glob_for(&a.repo_type, g);
        let input = PolicyInput {
            required: &known,
            verdicts: &verdicts,
            package: &a.package,
            glob: &glob,
            born: born(a),
            now,
            exemptions: &exemptions,
        };
        let outcome = self.decide(&set, &input, true, a).await;
        let denied = match outcome {
            Outcome::Quarantine { .. } | Outcome::Deny { .. } => refusal(a.digest, &outcome),
            _ => None,
        };
        // A policy that could not judge now may at the next read.
        if !matches!(outcome, Outcome::Failed { .. }) {
            keep(answer(denied.clone()));
        }
        Ok(denied)
    }

    /// One try of [`Self::supersede_derived`]; `None` when what the new
    /// bytes were judged by changed before the commit.
    #[allow(clippy::too_many_arguments)]
    async fn supersede_judged(
        &self,
        repo: &Repository,
        old: &Decision,
        old_artifact: &Artifact,
        a: &NewArtifact,
        blob: &PromotedBlob,
        facts: &Value,
        why: &Supersession,
    ) -> Result<Option<Decision>> {
        let p = Principal::system();
        let now = self.clock.now();
        let known = self
            .store
            .current_for_digest(blob.digest())
            .await?
            .into_iter()
            .find(|(d, _)| {
                d.repo_id == repo.id
                    && (&d.package, &d.version, &d.filename)
                        == (&a.package, &a.version, &a.filename)
            });
        let mut ob = Outbox::new();
        // Its decision as the write leaves it, the one it is written from,
        // and what is said of its publication.
        let (new, by, cause, judged) = match known {
            Some((d, _)) if d.superseded_by.is_none() => return Err(StoreError::Conflict.into()),
            Some((d, artifact)) => {
                if !matches!(d.state, DecisionState::Published | DecisionState::Yanked) {
                    return Err(Error::new(
                        RegistryCode::LifecycleInvalidTransition,
                        "the superseded binary was quarantined: it does not come back",
                    )
                    .with_detail(json!({
                        "from": d.state.as_str(),
                        "decision_id": d.id.to_string(),
                    })));
                }
                let known = self.known_bytes(repo, &a.package, &artifact).await?;
                if let Some(e) = refusal(artifact.digest, &known.outcome) {
                    // A node of the build before 6.7 recorded what denies
                    // it: its decision says so from now on.
                    self.evaluate_digest(artifact.digest, None).await?;
                    return Err(e);
                }
                let state = if [d.state, old.state].contains(&DecisionState::Yanked) {
                    DecisionState::Yanked
                } else {
                    DecisionState::Published
                };
                let new = Decision { state, ..d.clone() };
                if d.state != state {
                    ob.event(ev_for(
                        ev::DECISION_YANKED,
                        &p,
                        repo,
                        &new,
                        json!({
                            "decision_id": d.id.to_string(),
                            "note": "as the binary it replaces",
                        }),
                    ));
                }
                let by = Superseding::Returning {
                    id: d.id,
                    revision: d.revision,
                    state,
                };
                (new, by, "returned", known.judged)
            }
            None => {
                let size = i64::try_from(blob.size()).unwrap_or(i64::MAX);
                let artifact = match self
                    .store
                    .artifact_by_key(
                        &a.repo_type,
                        &a.package,
                        &a.version,
                        &a.filename,
                        blob.digest(),
                    )
                    .await?
                {
                    Some(existing) => existing,
                    None => Artifact {
                        id: ArtifactId::new(),
                        created_at: now,
                        digest: blob.digest(),
                        repo_type: a.repo_type.clone(),
                        package: a.package.clone(),
                        version: a.version.clone(),
                        filename: a.filename.clone(),
                        media_type: a.media_type.clone(),
                        size,
                        purl: a.purl.clone(),
                        facts: facts.clone(),
                        script_digest: a.script_digest.clone(),
                    },
                };
                let known = self.known_bytes(repo, &a.package, &artifact).await?;
                if let Some(e) = refusal(artifact.digest, &known.outcome) {
                    return Err(e);
                }
                let new = Decision {
                    id: DecisionId::new(),
                    created_at: now,
                    updated_at: now,
                    revision: 1,
                    repo_id: repo.id,
                    artifact_id: artifact.id,
                    policy_revision: self
                        .effective_or_failed(repo)
                        .await?
                        .unwrap_or_else(|_| PolicySet::builtin())
                        .revision()
                        .to_owned(),
                    current: true,
                    state: old.state,
                    reason: None,
                    flagged: false,
                    package: old.package.clone(),
                    version: old.version.clone(),
                    filename: old.filename.clone(),
                    not_before: None,
                    publish_basis: Some(BASIS_DERIVED.to_owned()),
                    published_required: Some(known.judged_by.clone()),
                    derived_from: old.derived_from,
                    superseded_by: None,
                };
                // The events a first publication writes (`stage_derived`,
                // `publish_derived`): an audit reader needs no new type.
                let id = new.id.to_string();
                ob.event(ev_for(
                    ev::ARTIFACT_STAGED,
                    &p,
                    repo,
                    &new,
                    json!({
                        "decision_id": id,
                        "artifact_id": artifact.id.to_string(),
                        "version": new.version,
                        "filename": new.filename,
                        "size": size,
                        "source": Source::Upload.as_str(),
                    }),
                ));
                ob.event(ev_for(
                    ev::ARTIFACT_VALIDATED,
                    &p,
                    repo,
                    &new,
                    json!({
                        "decision_id": id,
                        "required_adapters": [],
                        "derived_from": new.derived_from.map(|s| s.to_string()),
                    }),
                ));
                ob.event(ev_for(
                    ev::DECISION_PUBLISHED,
                    &p,
                    repo,
                    &new,
                    json!({
                        "decision_id": id,
                        "from": DecisionState::Scanning.as_str(),
                        "policy_revision": new.policy_revision,
                        "version": new.version,
                        "filename": new.filename,
                        "note": BASIS_DERIVED,
                    }),
                ));
                if new.state == DecisionState::Yanked {
                    ob.event(ev_for(
                        ev::DECISION_YANKED,
                        &p,
                        repo,
                        &new,
                        json!({
                            "decision_id": id,
                            "note": "as the binary it replaces",
                        }),
                    ));
                }
                let by = Superseding::New {
                    blob: Blob {
                        digest: blob.digest(),
                        size,
                        created_at: now,
                    },
                    artifact: Box::new(artifact),
                    decision: Box::new(new.clone()),
                };
                (new, by, why.cause.as_str(), known.judged)
            }
        };
        let open = self
            .store
            .memberships_of_decision(old.id)
            .await?
            .into_iter()
            .find(|m| m.removed_seq.is_none())
            .ok_or(StoreError::Conflict)?;
        let membership = MembershipId::new();
        let close_event = ob.event(ev_for(
            ev::MEMBERSHIP_REMOVED,
            &p,
            repo,
            old,
            json!({
                "membership_id": open.id.to_string(),
                "decision_id": old.id.to_string(),
                "cause": "superseded",
            }),
        ));
        let open_event = ob.event(ev_for(
            ev::MEMBERSHIP_ADDED,
            &p,
            repo,
            &new,
            json!({
                "membership_id": membership.to_string(),
                "decision_id": new.id.to_string(),
                "artifact_id": new.artifact_id.to_string(),
                "version": new.version,
                "filename": new.filename,
                "yanked": new.state == DecisionState::Yanked,
            }),
        ));
        ob.event(ev_for(
            ev::BINARY_SUPERSEDED,
            &p,
            repo,
            &new,
            json!({
                "package": new.package,
                "version": new.version,
                "filename": new.filename,
                "old_decision_id": old.id.to_string(),
                "new_decision_id": new.id.to_string(),
                "old_digest": old_artifact.digest.to_string(),
                "new_digest": blob.digest().to_string(),
                "old_key": why.old_key,
                "new_key": why.new_key,
                "cause": cause,
            }),
        ));
        for (i, e) in ob.events.iter_mut().enumerate() {
            e.digest = Some(if i == close_event {
                old_artifact.digest
            } else {
                blob.digest()
            });
        }
        ob.job(render_job(repo.id, Some(&new.package)));
        ob.job(render_job(repo.id, None));
        let write = SupersedeWrite {
            old: old.id,
            old_revision: old.revision,
            by,
            judged,
            membership,
            close_event,
            open_event,
        };
        match self.store.supersede_derived(&write, ob, now).await? {
            SupersedeOutcome::Superseded(d) => {
                self.changed(true);
                if write.judged.verdicts.is_empty() {
                    return Ok(Some(*d));
                }
                // Findings that only flag it are recorded as for any
                // published file. The rebuild is committed: a failure here
                // waits for the next evaluation.
                if let Err(e) = self.evaluate_digest(blob.digest(), None).await {
                    tracing::warn!(decision = %d.id, error = %e, "evaluating a rebuild failed");
                }
                Ok(self.store.decision(d.id).await?)
            }
            SupersedeOutcome::JudgedAgain => Ok(None),
            SupersedeOutcome::NotDerived => Err(not_derived(old_artifact.digest)),
            SupersedeOutcome::SourceNotPublished => Err(Error::new(
                RegistryCode::LifecycleInvalidTransition,
                "the source of a derived file is not published",
            )
            .with_detail(json!({
                "source_decision_id": old.derived_from.map(|s| s.to_string()),
            }))),
        }
    }

    /// Fails closed every `scanning` decision of `repo` that no required
    /// adapter covers any more (the scanner config changed while it was
    /// waiting; OQ-28, INV-6). Returns how many were quarantined.
    pub async fn fail_closed_uncovered(&self, repo: &Repository) -> Result<usize> {
        // An unreadable policy never publishes unscanned (F12).
        let readable = self.effective_or_failed(repo).await?;
        let failed = readable.is_err();
        let set = readable.unwrap_or_else(|_| PolicySet::builtin());
        let mut after = None;
        let mut moved = 0;
        loop {
            let page = self
                .store
                .list_decisions(repo.id, None, Some(DecisionState::Scanning), after, 200)
                .await?;
            let Some(last) = page.last() else {
                return Ok(moved);
            };
            after = Some(last.id);
            for d in &page {
                let Some(a) = self.store.artifact(d.artifact_id).await? else {
                    continue;
                };
                if self.required_in(&set, &a.media_type).is_empty() {
                    let moved_on = if allows_unscanned(repo) && !failed {
                        self.publish_unscanned(d).await
                    } else {
                        self.scan_unavailable(
                            d,
                            NO_ADAPTER,
                            unavailable_detail(None, cause::UNCOVERED),
                        )
                        .await
                    };
                    match moved_on {
                        Ok(_) => moved += 1,
                        // Moved on meanwhile (a verdict arrived): leave it.
                        Err(e) if e.code == RegistryCode::ConflictRevision => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }

    async fn scan_unavailable(&self, d: &Decision, why: &str, detail: Value) -> Result<Decision> {
        let repo = self
            .store
            .repository(d.repo_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let mut ob = Outbox::new();
        let w = self.plan(
            &Principal::system(),
            &repo,
            d,
            Transition::ScannerFailed,
            None,
            Some(RegistryCode::LifecycleScannerUnavailable.as_str()),
            Some(why),
            Some(detail),
            None,
            &mut ob,
        )?;
        let enqueued = !ob.jobs.is_empty();
        let out = self.store.transition(&[w], ob, self.clock.now()).await?;
        self.changed(enqueued);
        out.into_iter()
            .next()
            .ok_or_else(|| StoreError::NotFound.into())
    }

    /// Where an `allow` of `d` leads: `published`, or, while `d` is held
    /// for someone with `publish` (AD-57), `awaiting_review` with reason
    /// `auth.publish_required` (the diagram's existing edge; no new state).
    async fn allow_or_hold(&self, d: &Decision) -> Result<(Transition, Option<&'static str>)> {
        Ok(if self.held(d.id).await? {
            (
                Transition::NeedsReview,
                Some(RegistryCode::AuthPublishRequired.as_str()),
            )
        } else {
            (Transition::Allow, None)
        })
    }

    /// Whether decision `d` is a stage-only upload not yet released for
    /// `publish` (AD-57).
    async fn held(&self, d: DecisionId) -> Result<bool> {
        Ok(self
            .store
            .publish_hold(d)
            .await?
            .is_some_and(|h| h.released_at.is_none()))
    }

    /// Releases a stage-only upload (api-v1 `transitionDecision`
    /// `publish`, AD-57): `awaiting_review → published` by the diagram's
    /// approve edge, for a decision held with reason
    /// `auth.publish_required`, compare-and-set on `revision`. The hold is
    /// released in the same transaction. Anything else is
    /// `lifecycle.invalid_transition` and writes nothing. The caller checks
    /// that `p` holds `publish` on the package.
    ///
    /// Release never stands in for the policy (E03 AD-66): the file is
    /// decided again under the effective set first. A missing verdict or
    /// a minimum age not reached is `lifecycle.invalid_transition`, a
    /// denying outcome `policy.approval_blocked`, and an outcome that
    /// needs review needs its approvals, on this revision and these
    /// verdicts, before the file publishes.
    pub async fn release_hold(
        &self,
        p: &Principal,
        id: DecisionId,
        revision: i64,
        note: Option<&str>,
    ) -> Result<Decision> {
        let d = self.store.decision(id).await?.ok_or_else(|| {
            Error::new(RegistryCode::RequestNotFound, "no such decision")
                .with_detail(json!({ "kind": "decision" }))
        })?;
        if d.state != DecisionState::AwaitingReview
            || d.reason.as_deref() != Some(RegistryCode::AuthPublishRequired.as_str())
            || !self.held(d.id).await?
        {
            return Err(invalid_transition(
                d.state,
                Transition::Approve,
                "the decision is not held for publish",
            ));
        }
        if d.revision != revision {
            return Err(Error::new(
                RegistryCode::ConflictRevision,
                "the decision changed since it was read",
            )
            .with_detail(json!({ "current_revision": d.revision })));
        }
        let repo = self
            .store
            .repository(d.repo_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let artifact = self
            .store
            .artifact(d.artifact_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let set = self.effective(&repo).await?.set;
        let now = self.clock.now();
        let verdicts = self.gating_verdicts(artifact.digest).await?;
        let required: Vec<String> = self
            .required_in(&set, &artifact.media_type)
            .iter()
            .map(|s| s.name.clone())
            .collect();
        let glob = |g: &str| self.glob_for(&artifact.repo_type, g);
        let exemptions = self
            .active_exemptions(repo.id, artifact.digest, now)
            .await?;
        let input = PolicyInput {
            required: &required,
            verdicts: &verdicts,
            package: &d.package,
            glob: &glob,
            born: born(&artifact),
            now,
            exemptions: &exemptions,
        };
        let exempted = !PolicySet::exempted(&input).is_empty();
        self.published_rules_allow(&set, &input, &artifact, "published")
            .await?;
        let flags = match self.decide(&set, &input, false, &artifact).await {
            o @ Outcome::Failed { .. } => return Err(script_blocks(&o, "published")),
            Outcome::Pending => {
                return Err(invalid_transition(
                    d.state,
                    Transition::Approve,
                    "a required verdict is missing: publish never stands in for scanning",
                ));
            }
            Outcome::Wait { .. } => {
                return Err(invalid_transition(
                    d.state,
                    Transition::Approve,
                    "the file is younger than the policy's minimum age: publish never stands in for it",
                ));
            }
            o @ (Outcome::Deny { .. } | Outcome::Quarantine { .. }) => {
                let findings = match &o {
                    Outcome::Deny { findings, .. } | Outcome::Quarantine { findings, .. } => {
                        ids(findings)
                    }
                    _ => Vec::new(),
                };
                return Err(Error::new(
                    RegistryCode::PolicyApprovalBlocked,
                    "the policy now denies this file: it cannot be published",
                )
                .with_detail(json!({ "outcome": o.name(), "findings": findings })));
            }
            Outcome::NeedsReview { flags, .. } => {
                // Review first (AD-66): the approvals cast on this basis
                // must already make the quorum.
                let basis = approval_basis(set.revision(), &verdicts);
                let approvals = self.store.approvals(d.id).await?;
                let people = approving_people(
                    approvals
                        .into_iter()
                        .filter(|a| a.basis == basis && a.action == "approve")
                        .map(|a| a.person_key),
                    set.two_person(),
                );
                if people < if set.two_person() { 2 } else { 1 } {
                    return Err(invalid_transition(
                        d.state,
                        Transition::Approve,
                        "the policy requires review: the file is approved before it is published",
                    ));
                }
                flags
            }
            Outcome::Allow { flags } => flags,
        };
        let mut ob = Outbox::new();
        let moved = d.policy_revision != set.revision();
        let d = if moved {
            let mut next = d.clone();
            next.policy_revision = set.revision().to_owned();
            ob.event(ev_for(
                ev::DECISION_REEVALUATED,
                &Principal::system(),
                &repo,
                &next,
                json!({
                    "decision_id": next.id.to_string(),
                    "previous_decision_id": next.id.to_string(),
                    "policy_revision": next.policy_revision,
                    "previous_revision": d.policy_revision,
                    "state": next.state.as_str(),
                }),
            ));
            next
        } else {
            d
        };
        let mut extra = DecisionExtra {
            policy_revision: moved.then(|| set.revision().to_owned()),
            publish_basis: exempted.then(|| BASIS_EXEMPTION.to_owned()),
            ..DecisionExtra::default()
        };
        self.flag_events(&repo, &d, &artifact, &flags, &mut extra, &mut ob)
            .await?;
        let mut w = self.plan(
            p,
            &repo,
            &d,
            Transition::Approve,
            Some(revision),
            None,
            note,
            None,
            None,
            &mut ob,
        )?;
        w.extra = extra;
        let enqueued = !ob.jobs.is_empty();
        let out = self
            .store
            .release_publish_hold(d.id, p, &[w], ob, now)
            .await
            .map_err(|e| match e {
                StoreError::Conflict => Error::new(
                    RegistryCode::ConflictRevision,
                    "the decision changed since it was read",
                ),
                other => other.into(),
            })?;
        self.changed(enqueued);
        out.into_iter()
            .next()
            .ok_or_else(|| StoreError::NotFound.into())
    }

    /// An admin-requested transition (quarantine, clear, yank, unyank),
    /// compare-and-set on the decision's `revision`. Any edge not in the
    /// diagram is `lifecycle.invalid_transition` and writes nothing.
    pub async fn transition(
        &self,
        p: &Principal,
        id: DecisionId,
        t: Transition,
        revision: i64,
        note: Option<&str>,
    ) -> Result<Decision> {
        let d = self.store.decision(id).await?.ok_or_else(|| {
            Error::new(RegistryCode::RequestNotFound, "no such decision")
                .with_detail(json!({ "kind": "decision" }))
        })?;
        // A yanked file still downloads (pins, dated views), so a quarantine
        // reaches it as a policy's does: unyanked and quarantined in one
        // commit (AD-65; story 6.7 review). A clear yanks it again.
        let yanked = t == Transition::Quarantine && d.state == DecisionState::Yanked;
        if edges::target(d.state, t).is_none() && !yanked {
            return Err(invalid_transition(
                d.state,
                t,
                "the transition is not in the lifecycle diagram",
            ));
        }
        if !edges::ADMIN.contains(&t) {
            return Err(invalid_transition(
                d.state,
                t,
                "the transition is not an admin edge",
            ));
        }
        // E06 story 6.7: a yank says what the live index offers, and that is
        // the binary holding the name now. A quarantine (and its clear) is
        // of the bytes, which dated views still serve.
        if let Some(by) = d.superseded_by
            && matches!(t, Transition::Yank | Transition::Unyank)
        {
            let mut e = invalid_transition(
                d.state,
                t,
                "the binary was superseded: yank the one that has its file name now",
            );
            // The one that replaced it may have been replaced since.
            let holder = self
                .store
                .current_decision_for_file(d.repo_id, &d.package, &d.version, &d.filename)
                .await?
                .map_or(by, |h| h.id);
            if let Some(detail) = e.detail.as_mut() {
                detail["current_decision_id"] = json!(holder.to_string());
            }
            return Err(e);
        }
        if d.revision != revision {
            return Err(Error::new(
                RegistryCode::ConflictRevision,
                "the decision changed since it was read",
            )
            .with_detail(json!({ "current_revision": d.revision })));
        }
        let repo = self
            .store
            .repository(d.repo_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let mut ob = Outbox::new();
        let reason = (t == Transition::Quarantine)
            .then_some(RegistryCode::LifecycleAdminQuarantine.as_str());
        let open = self
            .store
            .memberships_of_decision(d.id)
            .await?
            .into_iter()
            .find(|m| m.removed_seq.is_none())
            .map(|m| m.id);
        // `clear` of a decision still held for `publish` (a stage-only
        // upload a verdict quarantined) is its release too: the hold is
        // released in the same transaction and the event says so. The
        // caller has run the trusted-publishing gate (review F17, AD-57).
        let held = t == Transition::Clear && self.held(d.id).await?;
        let writes = if t == Transition::Clear {
            let basis = self.clear_refusal(&repo, &d).await?;
            // A clear of a quarantine that unyanked the file yanks it again.
            let mut ws = self
                .clear_writes(
                    p,
                    &repo,
                    &d,
                    Some(revision),
                    note,
                    held.then(|| json!({ "publish_hold": "released" })),
                    &mut ob,
                )
                .await?;
            if let Some(w) = ws.first_mut() {
                w.extra.publish_basis = basis;
            }
            ws
        } else if yanked {
            self.quarantine_published(
                p,
                &repo,
                &d,
                RegistryCode::LifecycleAdminQuarantine,
                json!({}),
                (Some(revision), note),
                &mut ob,
            )
            .await?
        } else {
            vec![self.plan(
                p,
                &repo,
                &d,
                t,
                Some(revision),
                reason,
                note,
                None,
                open,
                &mut ob,
            )?]
        };
        // The admin's moves name the digest too (notification feed,
        // evidence export).
        if let Some(a) = self.store.artifact(d.artifact_id).await? {
            for e in &mut ob.events {
                e.digest.get_or_insert(a.digest);
            }
        }
        let mut writes = writes;
        self.stamp_required_of(&mut writes).await?;
        let enqueued = !ob.jobs.is_empty();
        let now = self.clock.now();
        let out = if held {
            self.store
                .release_publish_hold(d.id, p, &writes, ob, now)
                .await
        } else {
            self.store.transition(&writes, ob, now).await
        };
        let out = out.map_err(|e| match e {
            StoreError::Conflict => Error::new(
                RegistryCode::ConflictRevision,
                "the decision changed since it was read",
            ),
            other => other.into(),
        })?;
        self.changed(enqueued);
        out.into_iter()
            .last()
            .ok_or_else(|| StoreError::NotFound.into())
    }

    /// An admin `clear` is refused while the policy still denies the file
    /// or finds it malicious (AD-65 `policy.exemption_required`, review
    /// F24): the next evaluation would quarantine it again; and while a
    /// required verdict is missing (`reason: scanner_unavailable`: `POST
    /// …/rescan` is the way out, story 3.3). Otherwise the basis the clear
    /// publishes on (AD-69).
    async fn clear_refusal(&self, repo: &Repository, d: &Decision) -> Result<Option<String>> {
        let artifact = self
            .store
            .artifact(d.artifact_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let mut set = self.effective(repo).await?.set;
        let mut required: Vec<String> = self
            .required_in(&set, &artifact.media_type)
            .iter()
            .map(|s| s.name.clone())
            .collect();
        let verdicts = self.gating_verdicts(artifact.digest).await?;
        let known = self.known_to(&set, &artifact.media_type, &verdicts);
        let derived = d.derived_from.is_some();
        if derived {
            set = set.for_derived();
        }
        if derived && !known.is_empty() && !is_unavailable(d) {
            // A derived file is judged by the verdicts there are.
            required = known;
        }
        let was_published = !self.store.memberships_of_decision(d.id).await?.is_empty();
        let glob = |g: &str| self.glob_for(&artifact.repo_type, g);
        let now = self.clock.now();
        let exemptions = self
            .active_exemptions(repo.id, artifact.digest, now)
            .await?;
        let input = PolicyInput {
            required: &required,
            verdicts: &verdicts,
            package: &d.package,
            glob: &glob,
            born: born(&artifact),
            now,
            exemptions: &exemptions,
        };
        let outcome = if derived && !was_published {
            self.decide_derived(&set, &input, &artifact).await
        } else {
            self.decide(&set, &input, was_published, &artifact).await
        };
        match outcome {
            Outcome::Deny { findings, .. } | Outcome::Quarantine { findings, .. } => {
                Err(Error::new(
                    RegistryCode::PolicyExemptionRequired,
                    "the policy still denies this file: clearing it needs an exemption",
                )
                .with_detail(json!({ "reason": "denied", "findings": ids(&findings) })))
            }
            o @ Outcome::Failed { .. } => Err(script_blocks(&o, "cleared")),
            Outcome::Pending => {
                let missing: Vec<&String> = required
                    .iter()
                    .filter(|a| !answered(&verdicts, a))
                    .collect();
                Err(Error::new(
                    RegistryCode::PolicyExemptionRequired,
                    "a required verdict is missing: rescan the file before clearing it",
                )
                .with_detail(json!({ "reason": "scanner_unavailable", "adapters": missing })))
            }
            _ if derived => Ok(Some(BASIS_DERIVED.to_owned())),
            _ => Ok((!PolicySet::exempted(&input).is_empty()).then(|| BASIS_EXEMPTION.to_owned())),
        }
    }

    /// Builds the write, events (decision.* then membership.*) and render
    /// jobs of one named transition into `ob`. A superseded decision (E06
    /// story 6.7) moves without membership: its file name is another
    /// binary's, and only the gate of dated views reads it. Its write is
    /// compare-and-set on the revision read, so one that came back meanwhile
    /// is planned again with its membership.
    #[allow(clippy::too_many_arguments)]
    fn plan(
        &self,
        p: &Principal,
        repo: &Repository,
        d: &Decision,
        t: Transition,
        expected_revision: Option<i64>,
        reason: Option<&str>,
        note: Option<&str>,
        detail: Option<Value>,
        open_membership: Option<MembershipId>,
        ob: &mut Outbox,
    ) -> Result<TransitionWrite> {
        let to = edges::target(d.state, t).ok_or_else(|| {
            invalid_transition(d.state, t, "the transition is not in the lifecycle diagram")
        })?;
        let id = d.id.to_string();
        let from = d.state.as_str();
        let pol = d.policy_revision.clone();
        let decision_event = |ty: &str, mut payload: Value| {
            // The operator's or the gate's own words, for the audit trail.
            if let (Some(n), Some(obj)) = (note, payload.as_object_mut()) {
                obj.insert("note".to_owned(), Value::from(n));
            }
            // The reason's detail (error-codes.md: `{adapter, cause}` for
            // scanner_unavailable, `{adapters, findings}` for
            // policy.malicious, `{adapters}` for policy_denied).
            if let (Some(d), Some(obj)) = (&detail, payload.as_object_mut()) {
                obj.insert("detail".to_owned(), d.clone());
            }
            let mut e = ev_for(ty, p, repo, d, payload);
            if let Some(r) = reason {
                e = e.reason(r);
            }
            e
        };
        let added = |m: MembershipId, yanked: bool| {
            ev_for(
                ev::MEMBERSHIP_ADDED,
                p,
                repo,
                d,
                json!({
                    "membership_id": m.to_string(),
                    "decision_id": id,
                    "artifact_id": d.artifact_id.to_string(),
                    "version": d.version,
                    "filename": d.filename,
                    "yanked": yanked,
                }),
            )
        };
        let removed = |cause: &str| {
            ev_for(
                ev::MEMBERSHIP_REMOVED,
                p,
                repo,
                d,
                json!({
                    "membership_id": open_membership.map(|m| m.to_string()),
                    "decision_id": id,
                    "cause": cause,
                }),
            )
        };
        let superseded = d.superseded_by.is_some();
        let expected_revision = expected_revision.or(superseded.then_some(d.revision));
        let membership = match t {
            Transition::Clear | Transition::Quarantine | Transition::Yank | Transition::Unyank
                if superseded =>
            {
                let (ty, payload) = match t {
                    Transition::Clear => (
                        ev::DECISION_PUBLISHED,
                        json!({
                            "decision_id": id, "from": from, "policy_revision": pol,
                            "version": d.version, "filename": d.filename,
                        }),
                    ),
                    Transition::Quarantine => (
                        ev::DECISION_QUARANTINED,
                        json!({ "decision_id": id, "from": from, "policy_revision": pol }),
                    ),
                    Transition::Yank => (ev::DECISION_YANKED, json!({ "decision_id": id })),
                    _ => (ev::DECISION_UNYANKED, json!({ "decision_id": id })),
                };
                ob.event(decision_event(ty, payload));
                MembershipOp::None
            }
            Transition::Allow | Transition::Approve | Transition::Clear => {
                ob.event(decision_event(
                    ev::DECISION_PUBLISHED,
                    json!({
                        "decision_id": id, "from": from, "policy_revision": pol,
                        "version": d.version, "filename": d.filename,
                    }),
                ));
                let m = MembershipId::new();
                let e = ob.event(added(m, false));
                if d.derived_from.is_none() {
                    // The hook sees the decision as this transition leaves
                    // it (story 6.2 review F233).
                    let after = Decision {
                        state: DecisionState::Published,
                        ..d.clone()
                    };
                    ob.extend((self.publish_jobs)(repo, &after));
                }
                MembershipOp::Open {
                    id: m,
                    event: e,
                    yanked: false,
                }
            }
            Transition::Deny | Transition::ReviewReject | Transition::RejectInvalid => {
                ob.event(decision_event(
                    ev::DECISION_REJECTED,
                    json!({ "decision_id": id, "from": from, "policy_revision": pol }),
                ));
                MembershipOp::None
            }
            Transition::NeedsReview => {
                ob.event(decision_event(
                    ev::DECISION_REVIEW_REQUESTED,
                    json!({ "decision_id": id, "policy_revision": pol }),
                ));
                MembershipOp::None
            }
            Transition::ScannerFailed | Transition::Malicious => {
                ob.event(decision_event(
                    ev::DECISION_QUARANTINED,
                    json!({ "decision_id": id, "from": from, "policy_revision": pol }),
                ));
                MembershipOp::None
            }
            Transition::Quarantine => {
                ob.event(decision_event(
                    ev::DECISION_QUARANTINED,
                    json!({ "decision_id": id, "from": from, "policy_revision": pol }),
                ));
                let e = ob.event(removed("quarantined"));
                // E06 story 6.2 (owner decision F92): the binaries built
                // with this file are held now; their listings follow.
                if d.derived_from.is_none() {
                    let after = Decision {
                        state: DecisionState::Quarantined,
                        ..d.clone()
                    };
                    ob.extend((self.publish_jobs)(repo, &after));
                }
                MembershipOp::Close { event: e }
            }
            Transition::Yank | Transition::Unyank => {
                let (ty, yanked) = if t == Transition::Yank {
                    (ev::DECISION_YANKED, true)
                } else {
                    (ev::DECISION_UNYANKED, false)
                };
                ob.event(decision_event(ty, json!({ "decision_id": id })));
                let close = ob.event(removed("yank_reopen"));
                let m = MembershipId::new();
                let open = ob.event(added(m, yanked));
                // E06 story 6.5 (ruling F481): a yanked source is not
                // planned (its own publication, a pass or a re-plan may
                // have found it so), and packages that need it watch it as
                // missing. Both are planned from here, in this commit.
                if !yanked && d.derived_from.is_none() {
                    let after = Decision {
                        state: DecisionState::Published,
                        ..d.clone()
                    };
                    ob.extend((self.publish_jobs)(repo, &after));
                }
                MembershipOp::Reopen {
                    close_event: close,
                    id: m,
                    open_event: open,
                    yanked,
                }
            }
            Transition::Validate => {
                return Err(invalid_transition(
                    d.state,
                    t,
                    "validation goes through validated()",
                ));
            }
        };
        // A proxy in `upstream` index mode lists observed files minus the
        // rejected and quarantined ones, so those moves re-render too. A
        // rejected file no longer claims its name, which virtuals listing
        // the repository resolve by: its render queues theirs.
        let proxy_listing_changed = repo.kind == registry_types::RepoKind::Proxy
            && matches!(to, DecisionState::Rejected | DecisionState::Quarantined);
        if membership != MembershipOp::None
            || proxy_listing_changed
            || to == DecisionState::Rejected
        {
            // Membership changed: re-render that package's docs and the root
            // (AD-13), in the same transaction.
            ob.job(render_job(repo.id, Some(&d.package)));
            ob.job(render_job(repo.id, None));
        }
        Ok(TransitionWrite {
            decision_id: d.id,
            from: d.state,
            to,
            reason: reason.map(str::to_owned),
            expected_revision,
            membership,
            extra: Default::default(),
        })
    }

    /// The live gate's refusal for a file whose current decision is
    /// quarantined (its membership closed by the quarantine), if it is.
    pub async fn quarantined_file(
        &self,
        repo: &Repository,
        package: &str,
        version: &str,
        filename: &str,
    ) -> Result<Option<Error>> {
        let mut after = None;
        loop {
            let page = self
                .store
                .list_decisions(
                    repo.id,
                    Some(package),
                    Some(DecisionState::Quarantined),
                    after,
                    200,
                )
                .await?;
            let Some(last) = page.last() else {
                return Ok(None);
            };
            after = Some(last.id);
            if let Some(d) = page
                .iter()
                .find(|d| d.version == version && d.filename == filename)
            {
                let a = self
                    .store
                    .artifact(d.artifact_id)
                    .await?
                    .ok_or(StoreError::NotFound)?;
                return Ok(Some(quarantined(a.digest, d)));
            }
        }
    }

    /// Resolves a download through membership and the live gate (AD-30):
    /// only a `published` or `yanked` decision serves bytes.
    pub async fn resolve_download(
        &self,
        repo: &Repository,
        package: &str,
        version: &str,
        filename: &str,
        range: Option<ByteRange>,
    ) -> Result<Download> {
        let not_found = || {
            Error::new(
                RegistryCode::ArtifactNotFound,
                "no such file in this repository",
            )
        };
        let Some(file) = self
            .store
            .open_member_file(repo.id, package, version, filename)
            .await?
        else {
            // Quarantine closes membership, yet the live gate still names
            // the reason (INV-5): a path whose current decision is
            // quarantined answers artifact.quarantined, not not_found.
            if let Some(e) = self
                .quarantined_file(repo, package, version, filename)
                .await?
            {
                return Err(e);
            }
            // A file held for review answers that it is (E03 AD-66).
            return Err(
                match self
                    .store
                    .current_decision_for_file(repo.id, package, version, filename)
                    .await?
                {
                    Some(d) if d.state == DecisionState::AwaitingReview => Error::new(
                        RegistryCode::ArtifactAwaitingReview,
                        "this file is awaiting review",
                    ),
                    _ => not_found(),
                },
            );
        };
        self.gate(repo, file, range).await
    }

    /// A download from a dated view (AD-17, AD-30): the file's membership
    /// open at `seq` (the index is history), then the same live gate as
    /// [`Self::resolve_download`] on the file's current decision (the
    /// download gate is live), or on its own when a rebuild superseded it
    /// (E06 story 6.7): a file quarantined since is refused.
    pub async fn resolve_download_at(
        &self,
        repo: &Repository,
        (package, version, filename): (&str, &str, &str),
        seq: i64,
        range: Option<ByteRange>,
    ) -> Result<Download> {
        let file = self
            .store
            .member_file_at(repo.id, package, version, filename, seq)
            .await?
            .ok_or_else(|| {
                Error::new(
                    RegistryCode::ArtifactNotFound,
                    "no such file in this view of the repository",
                )
            })?;
        self.gate(repo, file, range).await
    }

    /// The live gate on a membership's file: its current decision must be
    /// published or yanked; then the blob is opened.
    async fn gate(
        &self,
        repo: &Repository,
        file: MemberFile,
        range: Option<ByteRange>,
    ) -> Result<Download> {
        let not_found = || {
            Error::new(
                RegistryCode::ArtifactNotFound,
                "no such file in this repository",
            )
        };
        let mut d = self
            .store
            .decision(file.membership.decision_id)
            .await?
            .ok_or_else(not_found)?;
        // A superseded binary (E06 story 6.7) keeps its own decision: the
        // name's current one is of other bytes, built with other
        // dependencies, and its state and hold say nothing about these.
        if !d.current && d.superseded_by.is_none() {
            // A later decision of the same file (another policy revision)
            // is the one the gate reads.
            let m = &file.membership;
            d = self
                .store
                .current_decision_for_file(repo.id, &m.package, &m.version, &m.filename)
                .await?
                .ok_or_else(not_found)?;
        }
        match d.state {
            DecisionState::Published | DecisionState::Yanked => {}
            DecisionState::Quarantined => return Err(quarantined(file.digest, &d)),
            _ => return Err(not_found()),
        }
        // Superseded bytes are judged at each read too (E06 story 6.7): a
        // node of the build before 6.7 records a verdict, or applies a
        // policy, without looking at their decision.
        if d.superseded_by.is_some()
            && let Some(a) = self.store.artifact(d.artifact_id).await?
            && let Some(denied) = self.dated_denial(repo, &a).await?
        {
            return Err(quarantined(file.digest, &d).with_detail(json!({
                "digest": file.digest.to_string(),
                "reason": denied.code.as_str(),
            })));
        }
        // A derived file (an E06 binary) inherits its source's decision
        // (OQ-21): it serves only while the source would, and a source
        // quarantined since answers as the file's own quarantine would.
        match self.store.derived_source_state(d.id).await? {
            None => {}
            Some(DecisionState::Published | DecisionState::Yanked) => {
                // Owner decision F92 (story 6.2): a dependency the binary
                // was built with, quarantined here since, holds it until it
                // is cleared.
                if let Some(dep) = self.store.derived_dependency_quarantined(d.id).await? {
                    return Err(quarantined(file.digest, &d).with_detail(json!({
                        "digest": file.digest.to_string(),
                        "reason": "dependency_quarantined",
                        "dependency": dep.to_string(),
                    })));
                }
            }
            Some(DecisionState::Quarantined) => {
                return Err(quarantined(file.digest, &d).with_detail(json!({
                    "digest": file.digest.to_string(),
                    "reason": "source_quarantined",
                })));
            }
            Some(_) => return Err(not_found()),
        }
        // E06 story 6.4 (ruling F452): an imported binary (a proxy's, never
        // derived; its stored name says it is one) serves only while the
        // source of its package and version in the repository is published
        // or yanked; its own verdicts gate its bytes, and an import has no
        // dependency hold. With no import record it is not served: nothing
        // says which source it follows (follow-up review R2).
        if repo.kind == registry_types::RepoKind::Proxy
            && registry_store::is_import_name(&file.membership.filename)
        {
            let m = &file.membership;
            match self
                .store
                .import_source_state(repo.id, &m.package, &m.version, &m.filename)
                .await?
            {
                Some(DecisionState::Published | DecisionState::Yanked) => {}
                Some(DecisionState::Quarantined) => {
                    return Err(quarantined(file.digest, &d).with_detail(json!({
                        "digest": file.digest.to_string(),
                        "reason": "source_quarantined",
                    })));
                }
                None | Some(_) => return Err(not_found()),
            }
        }
        // An unsatisfiable range is ignored: the whole file is served.
        let range = range.filter(|r| {
            i64::try_from(r.start).is_ok_and(|s| s < file.size)
                && r.end.is_none_or(|e| e >= r.start)
        });
        let grant = ReadGrant::membership(file.digest);
        let body = self.blobs.open(&grant, range).await?;
        Ok(Download {
            file,
            body,
            basis: d.publish_basis,
        })
    }
}

/// Why a rebuild takes a built binary's file name over (E06 story 6.7): a
/// new image digest, a `LinkingTo` dependency's new version, or a
/// quarantined dependency holding the old binary. A binary that held the
/// name before and comes back is `returned`, whatever brought it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupersedeCause {
    Image,
    LinkingTo,
    DependencyHold,
}

impl SupersedeCause {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::LinkingTo => "linking_to",
            Self::DependencyHold => "dependency_hold",
        }
    }
}

/// What the audit event of a supersession says of the two builds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Supersession {
    pub cause: SupersedeCause,
    pub old_key: String,
    pub new_key: String,
}

/// What the installation's verdicts say of a derived file's bytes under one
/// repository's policy ([`Lifecycle::known_bytes`]).
#[derive(Clone, Debug, PartialEq)]
pub struct KnownBytes {
    /// `Allow` (with its flags) lets them into membership; nothing else
    /// does.
    pub outcome: Outcome,
    /// The required adapters whose verdicts decided (none: nothing is
    /// known), sorted: the decision's `published_required`.
    pub judged_by: Vec<String>,
    /// What was read. The write that publishes the bytes compares it in its
    /// transaction ([`DecisionExtra::judged`]).
    pub judged: Judged,
}

/// Why known bytes with this outcome are not let in; `None`: they are.
fn refusal(digest: Digest, outcome: &Outcome) -> Option<Error> {
    // Whether the same question may be answered another way later on.
    let transient = matches!(
        outcome,
        Outcome::Failed {
            transient: true,
            ..
        }
    );
    let (code, message, findings) = match outcome {
        Outcome::Allow { .. } => return None,
        Outcome::Quarantine { findings, .. } => (
            RegistryCode::PolicyMalicious,
            "the policy denies the stored verdicts of these bytes",
            ids(findings),
        ),
        Outcome::Deny { findings, .. } => (
            RegistryCode::PolicyDeniedFinding,
            "the policy denies the stored verdicts of these bytes",
            ids(findings),
        ),
        Outcome::NeedsReview { findings, .. } => (
            RegistryCode::ArtifactAwaitingReview,
            "the policy asks for a review of the stored verdicts of these bytes",
            ids(findings),
        ),
        Outcome::Failed { .. } | Outcome::Pending | Outcome::Wait { .. } => (
            RegistryCode::PolicyEvaluationFailed,
            "the policy cannot judge the stored verdicts of these bytes",
            ids(&[]),
        ),
    };
    Some(Error::new(code, message).with_detail(json!({
        "digest": digest.to_string(),
        "findings": findings,
        "transient": transient,
    })))
}

/// The reads a derived file is judged on.
struct Known {
    verdicts: Vec<Verdict>,
    judged: Judged,
    /// `Err`: unreadable while there is a verdict to judge.
    set: std::result::Result<PolicySet, Error>,
    exemptions: Vec<Exemption>,
    now: Millis,
}

/// An exemption to grant (api-v1 `grantExemption`).
#[derive(Clone, Debug)]
pub struct NewExemption {
    pub digest: Digest,
    pub finding: String,
    pub adapter: Option<String>,
    pub reason: String,
    /// From now, in milliseconds.
    pub expires_in: Millis,
}

fn not_found(kind: &str) -> Error {
    Error::new(RegistryCode::RequestNotFound, format!("no such {kind}"))
        .with_detail(json!({ "kind": kind }))
}

/// The `(adapter, kind)` of every finding of the digest's completed
/// verdicts (of `adapter`, when named) that `finding` names: its id or an
/// alias, or the id policy gives a verdict that lists none.
fn findings_named(
    verdicts: &[Verdict],
    finding: &str,
    adapter: Option<&str>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for v in verdicts
        .iter()
        .filter(|v| v.status == "completed" && adapter.is_none_or(|a| a == v.adapter))
    {
        let listed: Vec<&Value> = v.envelope["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .collect();
        // The ids policy gives a verdict that describes nothing it found
        // (`PolicySet::findings_of`), and only then: never a clean
        // verdict's `<adapter>:clean` (story 3.3 review F20).
        let synthetic = match v.verdict.as_str() {
            "findings" if listed.is_empty() => Some((format!("{}:findings", v.adapter), "policy")),
            "malicious" if !listed.iter().any(|f| f["kind"] == "malware") => {
                Some((format!("{}:malicious", v.adapter), "malware"))
            }
            _ => None,
        };
        if let Some((id, kind)) = synthetic
            && id == finding
        {
            out.push((v.adapter.clone(), kind.to_owned()));
        }
        for f in listed {
            let named = f["id"] == finding
                || f["aliases"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x == finding));
            if named {
                out.push((
                    v.adapter.clone(),
                    f["kind"].as_str().unwrap_or_default().to_owned(),
                ));
            }
        }
    }
    out
}

/// The false-quarantine counts of a window (AD-68; api-v1
/// `quarantineStats`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuarantineStats {
    /// Quarantines with a policy reason (not admin, not scanner_unavailable).
    pub quarantined: u64,
    /// Policy quarantines a newer verdict released.
    pub released_clean: u64,
    /// Policy quarantines an exemption released.
    pub released_exempted: u64,
}

impl QuarantineStats {
    /// released_clean ÷ quarantined (0 with none quarantined).
    pub fn rate(&self) -> f64 {
        if self.quarantined == 0 {
            0.0
        } else {
            self.released_clean as f64 / self.quarantined as f64
        }
    }
}

/// Story 3.3 (AD-62, AD-67): announced epochs, rescans and exemptions.
impl<S: Store + Send + Sync> Lifecycle<S> {
    /// An adapter announces its version and data epoch (api-v1
    /// `announceScannerState`): a change is recorded with
    /// `scanner.epoch_changed` and, for a registration with `rescan`, a
    /// rescan run and its `rescan.fanout` job, in one transaction. The same
    /// values again write nothing. Returns whether it changed, and the run.
    pub async fn announce(
        &self,
        p: &Principal,
        name: &str,
        version: &str,
        epoch: &str,
    ) -> Result<(bool, Option<RowId>)> {
        let s = self
            .scanner(name)
            .cloned()
            .ok_or_else(|| not_found("scanner"))?;
        for _ in 0..RETRIES {
            let now = self.clock.now();
            let prev = self.store.scanner_state(name).await?;
            if prev
                .as_ref()
                .is_some_and(|x| x.version == version && x.db_epoch == epoch)
            {
                return Ok((false, None));
            }
            let mut ob = Outbox::new();
            ob.trust(TrustWrite::Scanner {
                state: ScannerState {
                    name: name.to_owned(),
                    version: version.to_owned(),
                    db_epoch: epoch.to_owned(),
                    announced_at: now,
                    announced_by_kind: p.kind.as_str().to_owned(),
                    announced_by_id: p.id.clone(),
                },
                expected: prev
                    .as_ref()
                    .map(|x| (x.version.clone(), x.db_epoch.clone())),
            });
            let run = s.rescan.then(|| RescanRun {
                id: RowId::new(),
                created_at: now,
                adapter: name.to_owned(),
                adapter_version: version.to_owned(),
                db_epoch: epoch.to_owned(),
                cursor: None,
                enqueued: 0,
                state: "running".to_owned(),
                finished_at: None,
            });
            ob.event(NewEvent::new(
                ev::SCANNER_EPOCH_CHANGED,
                p,
                subject::SCANNER,
                name,
                json!({
                    "name": name,
                    "version": version,
                    "db_epoch": epoch,
                    "previous": prev.as_ref().map(|x| json!({ "version": x.version, "db_epoch": x.db_epoch })),
                    "rescan_run": run.as_ref().map(|r| r.id.to_string()),
                }),
            ));
            if let Some(r) = &run {
                ob.trust(TrustWrite::RescanRun(r.clone()));
                ob.job(rescan_fanout_job(name, version, epoch, r.id));
                ob.event(NewEvent::new(
                    ev::RESCAN_STARTED,
                    p,
                    subject::RESCAN_RUN,
                    r.id,
                    json!({
                        "run_id": r.id.to_string(),
                        "adapter": name,
                        "version": version,
                        "db_epoch": epoch,
                    }),
                ));
            }
            match self.store.write_outbox(ob, now).await {
                Ok(_) => {
                    if run.is_some() {
                        (self.on_enqueue)();
                    }
                    return Ok((true, run.map(|r| r.id)));
                }
                Err(StoreError::Conflict) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(StoreError::Conflict.into())
    }

    /// Policy quarantines and their releases over the last `window_ms`,
    /// counted from the event log (AD-68). A release counts only against
    /// a policy quarantine of the same decision in the window, so the rate
    /// stays within 0..=1 (story 3.3 review F19).
    pub async fn quarantine_stats(&self, window_ms: Millis) -> Result<QuarantineStats> {
        let from = self.clock.now().saturating_sub(window_ms);
        let mut st = QuarantineStats::default();
        // Policy quarantines in the window not yet paired with a release,
        // by decision.
        let mut open: HashMap<String, u64> = HashMap::new();
        let filter = AuditFilter {
            type_prefix: Some("decision.".to_owned()),
            from: Some(from),
            ..AuditFilter::default()
        };
        let mut after = 0;
        loop {
            let page = self.store.search_events(&filter, after, 1000).await?;
            let Some(last) = page.last() else { break };
            after = last.seq;
            for e in &page {
                if e.event_type == ev::DECISION_QUARANTINED {
                    if e.reason
                        .as_deref()
                        .is_some_and(|r| r.starts_with("policy."))
                    {
                        st.quarantined += 1;
                        *open.entry(e.subject_id.clone()).or_default() += 1;
                    }
                } else if e.event_type == ev::DECISION_PUBLISHED {
                    let released = &e.payload["detail"]["released"];
                    if released != RELEASED_CLEAN && released != BASIS_EXEMPTION {
                        continue;
                    }
                    match open.get_mut(&e.subject_id) {
                        Some(n) if *n > 0 => *n -= 1,
                        _ => continue,
                    }
                    if released == RELEASED_CLEAN {
                        st.released_clean += 1;
                    } else {
                        st.released_exempted += 1;
                    }
                }
            }
        }
        Ok(st)
    }

    /// `digest`'s scan by `s` enqueued before the adapter ever announced
    /// an epoch (keyed at its registered version and [`UNANNOUNCED_EPOCH`]).
    async fn unannounced_scan(
        &self,
        digest: Digest,
        s: &ScannerReg,
    ) -> Result<Option<registry_store::Job>> {
        let key = scan_key(digest, &s.name, &s.version, UNANNOUNCED_EPOCH);
        Ok(self.store.job_by_key(ev::kind::SCAN, &key).await?)
    }

    /// Whether `digest`'s first scan by `s`, enqueued before the adapter
    /// ever announced (keyed at [`UNANNOUNCED_EPOCH`]), answers run `r`.
    /// Once an epoch is announced, a result to such a job is taken only
    /// at the announced epoch (a result at any other is stale; story 3.3
    /// review F4), so while it is still to answer it is the rescan: a
    /// second job would scan the same file twice at the same epoch (a file
    /// uploaded while the adapter still loaded its data). Once the adapter
    /// answered, its verdict decides, as for any other file. The job is
    /// read before the verdicts: a verdict is recorded before its job
    /// completes.
    async fn first_scan_covers(
        &self,
        digest: Digest,
        s: &ScannerReg,
        r: &RescanRun,
    ) -> Result<bool> {
        let Some(job) = self.unannounced_scan(digest, s).await? else {
            return Ok(false);
        };
        let verdicts = self.store.verdicts_for_digest(digest).await?;
        let mut mine = verdicts
            .iter()
            .filter(|v| v.adapter == r.adapter)
            .peekable();
        if !finished(&job) && mine.peek().is_none() {
            return Ok(true);
        }
        Ok(mine.any(|v| {
            v.adapter_version == r.adapter_version
                && v.db_epoch == r.db_epoch
                && v.created_at >= r.created_at
        }))
    }

    /// One page of rescan run `run` (`rescan.fanout`, AD-62): scans at
    /// rescan priority of the covered digests it has not rescanned, each
    /// not before `run start + i / rescan.max_rate`. Returns whether the
    /// run has more pages (its job is enqueued again).
    pub async fn fanout(&self, run: RowId) -> Result<bool> {
        let Some(r) = self.store.rescan_run(run).await? else {
            return Ok(false);
        };
        if r.state != "running" {
            return Ok(false);
        }
        let now = self.clock.now();
        let media = self
            .scanner(&r.adapter)
            .map(|s| s.media_types.clone())
            .unwrap_or_default();
        let page = self
            .store
            .rescan_page(
                &r.adapter,
                &r.adapter_version,
                &r.db_epoch,
                r.created_at,
                &media,
                r.cursor.as_deref(),
                self.rescan.page_size,
            )
            .await?;
        let mut ob = Outbox::new();
        let mut n = 0_i64;
        // `rescan.max_rate` is installation-wide (config-schema.json): this
        // page continues after the last rescan any run scheduled, and
        // never before now (a late page is not released at once; story
        // 3.3 review F13).
        let rate = self.rescan.max_rate.max(1);
        let start = match self.store.last_rescan_slot().await? {
            Some(last) => last.saturating_add(60_000 / rate).max(now),
            None => now,
        };
        if let Some(s) = self.scanner(&r.adapter) {
            for digest in &page {
                let Some((_, a)) = self
                    .store
                    .current_for_digest(*digest)
                    .await?
                    .into_iter()
                    .next()
                else {
                    continue;
                };
                // A content adapter only gets what some repository may send
                // it (AD-60).
                if !self.content_eligible(*digest, &s.name).await? {
                    continue;
                }
                if self.first_scan_covers(*digest, s, &r).await? {
                    continue;
                }
                let mut job = self.scan_at(
                    &a,
                    s,
                    registry_types::event::priority::RESCAN,
                    &r.adapter_version,
                    &r.db_epoch,
                    "rescan",
                );
                let slot = start.saturating_add(n.saturating_mul(60_000) / rate);
                job.not_before = Some(slot);
                // The slot, kept: a job's `not_before` is rewritten when it
                // ends, so the kit's epoch scenario reads the spacing here
                // (story 3.4: concurrent answers end in the same ms).
                job.payload["rescan_slot"] = json!(registry_types::time::rfc3339(slot));
                ob.job(job);
                n += 1;
            }
        }
        let done = i64::try_from(page.len()).unwrap_or(i64::MAX) < self.rescan.page_size;
        ob.trust(TrustWrite::AdvanceRun {
            id: r.id,
            cursor: page.last().map(ToString::to_string).or(r.cursor.clone()),
            enqueued: n,
            done,
            at: now,
        });
        if done {
            ob.event(NewEvent::new(
                ev::RESCAN_FINISHED,
                &Principal::system(),
                subject::RESCAN_RUN,
                r.id,
                json!({
                    "run_id": r.id.to_string(),
                    "adapter": r.adapter,
                    "version": r.adapter_version,
                    "db_epoch": r.db_epoch,
                    "enqueued": r.enqueued + n,
                    "state": "done",
                }),
            ));
        } else {
            // The next page: re-armed after this run of the job.
            ob.job(rescan_fanout_job(
                &r.adapter,
                &r.adapter_version,
                &r.db_epoch,
                r.id,
            ));
        }
        match self.store.write_outbox(ob, now).await {
            Ok(_) => {}
            // Superseded meanwhile: a newer epoch's run takes over.
            Err(StoreError::Conflict) => return Ok(false),
            Err(e) => return Err(e.into()),
        }
        (self.on_enqueue)();
        Ok(!done)
    }

    /// Re-arms the `rescan.fanout` job of every running run whose job went
    /// dead (the scheduler's sweep): a run is never left `running` with
    /// nothing to page it, its later digests never rescanned (story 3.3
    /// review F5). Returns how many were re-armed.
    pub async fn rearm_rescan_runs(&self) -> Result<usize> {
        let mut n = 0;
        for r in self.store.running_rescan_runs().await? {
            let mut job = rescan_fanout_job(&r.adapter, &r.adapter_version, &r.db_epoch, r.id);
            let dead = self
                .store
                .job_by_key(&job.kind, &job.idempotency_key)
                .await?
                .is_none_or(|j| j.state == registry_types::JobState::Dead);
            if !dead {
                continue;
            }
            job.dedupe = registry_store::Dedupe::RearmOnDead;
            let mut ob = Outbox::new();
            ob.job(job);
            self.store.write_outbox(ob, self.clock.now()).await?;
            tracing::warn!(run = %r.id, adapter = %r.adapter, "a rescan run's fan-out was dead; re-armed");
            n += 1;
        }
        if n > 0 {
            (self.on_enqueue)();
        }
        Ok(n)
    }

    /// `POST /decisions/{id}/rescan` (api-v1 `rescanDecision`): scans of
    /// the digest by every required adapter at its announced epoch, at
    /// upload priority; a dead one is armed again. The outcome comes by
    /// the normal evaluation (the way out of `scanner_unavailable`).
    pub async fn rescan(&self, id: DecisionId) -> Result<Vec<JobId>> {
        let d = self
            .store
            .decision(id)
            .await?
            .ok_or_else(|| not_found("decision"))?;
        if matches!(d.state, DecisionState::Staged | DecisionState::Rejected) {
            return Err(Error::new(
                RegistryCode::LifecycleInvalidTransition,
                "a staged or rejected decision is never scanned again",
            )
            .with_detail(json!({ "from": d.state.as_str(), "transition": "rescan" })));
        }
        let repo = self
            .store
            .repository(d.repo_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let a = self
            .store
            .artifact(d.artifact_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let set = self
            .effective_or_failed(&repo)
            .await?
            .unwrap_or_else(|_| PolicySet::builtin());
        let at = self.epochs().await?;
        let mut ob = Outbox::new();
        let mut keys = Vec::new();
        for s in self.required_in(&set, &a.media_type) {
            if !eligible(s, &repo) {
                continue;
            }
            let mut job = self.scan_for(&a, s, registry_types::event::priority::HOSTED_UPLOAD, &at);
            job.payload["cause"] = json!("manual");
            // A dead scan is armed again: the adapter may be back.
            job.dedupe = registry_store::Dedupe::RearmOnDead;
            keys.push((job.kind.clone(), job.idempotency_key.clone()));
            ob.job(job);
        }
        if !ob.jobs.is_empty() {
            self.store.write_outbox(ob, self.clock.now()).await?;
            (self.on_enqueue)();
        }
        let mut ids = Vec::new();
        for (k, key) in keys {
            if let Some(j) = self.store.job_by_key(&k, &key).await? {
                ids.push(j.id);
            }
        }
        // A verdict already in (another repository's scan) decides now.
        self.evaluate_digest(a.digest, None).await?;
        Ok(ids)
    }

    /// Grants an exemption in `repo` (api-v1 `grantExemption`, AD-67):
    /// recorded with `exemption.granted`, its expiry timer, and the
    /// re-evaluation of the repository's decision of the digest, in one
    /// transaction. The caller checked `admin` on the repository.
    pub async fn grant_exemption(
        &self,
        p: &Principal,
        repo: &Repository,
        x: NewExemption,
    ) -> Result<Exemption> {
        let set = self.effective(repo).await?.set;
        let (max_text, max_ms) = set.exemption_max_ttl();
        if x.expires_in <= 0 || x.expires_in > max_ms {
            return Err(Error::new(
                RegistryCode::PolicyExemptionTooLong,
                "the expiry is beyond the policy's exemptions.max_ttl",
            )
            .with_detail(json!({ "max_ttl": max_text })));
        }
        let Some((_, a)) = self
            .store
            .current_for_digest(x.digest)
            .await?
            .into_iter()
            .find(|(d, _)| d.repo_id == repo.id)
        else {
            return Err(not_found("digest"));
        };
        let verdicts = self.store.verdicts_for_digest(x.digest).await?;
        let named = findings_named(&verdicts, &x.finding, x.adapter.as_deref());
        if named.is_empty() {
            return Err(Error::new(
                RegistryCode::PolicyFindingUnknown,
                "no verdict of this digest holds that finding",
            )
            .with_detail(json!({ "finding": x.finding })));
        }
        // The exemption is of one adapter's finding: the one the grant
        // names, else the one whose verdict holds it; when two hold it,
        // the grant must say which (story 3.3 review F7).
        let mut adapters: Vec<&str> = named.iter().map(|(a, _)| a.as_str()).collect();
        adapters.sort_unstable();
        adapters.dedup();
        let adapter = match (x.adapter.as_deref(), adapters.as_slice()) {
            (Some(a), _) => a.to_owned(),
            (None, [one]) => (*one).to_owned(),
            (None, many) => {
                return Err(Error::new(
                    RegistryCode::RequestInvalid,
                    "more than one adapter reports that finding: name the adapter",
                )
                .with_detail(json!({ "field": "adapter", "problem": "name one of the adapters", "adapters": many })));
            }
        };
        // Malware only when the grant named a malware finding: an
        // exemption of anything else never clears malware (OQ-31).
        let kind = if named.iter().any(|(a, k)| *a == adapter && k == "malware") {
            "malware".to_owned()
        } else {
            named
                .iter()
                .find(|(a, _)| *a == adapter)
                .map_or_else(String::new, |(_, k)| k.clone())
        };
        let now = self.clock.now();
        let e = Exemption {
            id: RowId::new(),
            created_at: now,
            repo_id: repo.id,
            digest: x.digest,
            finding_id: x.finding.clone(),
            adapter: Some(adapter),
            finding_kind: Some(kind),
            reason: x.reason.clone(),
            expires_at: now.saturating_add(x.expires_in),
            approver_kind: p.kind.as_str().to_owned(),
            approver_id: p.id.clone(),
            state: "active".to_owned(),
            ended_at: None,
            ended_by_kind: None,
            ended_by_id: None,
        };
        let mut pre = Pre::default();
        pre.ob.trust(TrustWrite::Exemption(e.clone()));
        pre.ob.event(
            NewEvent::new(
                ev::EXEMPTION_GRANTED,
                p,
                subject::EXEMPTION,
                e.id,
                json!({
                    "exemption_id": e.id.to_string(),
                    "finding": e.finding_id,
                    "adapter": e.adapter,
                    "finding_kind": e.finding_kind,
                    "reason": e.reason,
                    "expires_at": e.expires_at,
                }),
            )
            .repo(repo.org_id, repo.id)
            .digest(x.digest),
        );
        // The scheduler ends it at its expiry (AD-67).
        pre.ob
            .job(reevaluate_decision_job(repo.id, a.id, e.expires_at));
        pre.add.push(e.clone());
        self.evaluate_digest_with(x.digest, None, Some(&pre))
            .await?;
        Ok(e)
    }

    /// Revokes an active exemption of `repo` (api-v1 `revokeExemption`):
    /// `exemption.revoked` and the re-evaluation, at once. An exemption
    /// that already ended is left as it is.
    pub async fn revoke_exemption(
        &self,
        p: &Principal,
        repo: &Repository,
        id: RowId,
    ) -> Result<()> {
        let e = self
            .store
            .exemption(id)
            .await?
            .filter(|e| e.repo_id == repo.id)
            .ok_or_else(|| not_found("exemption"))?;
        self.end_exemption(p, repo, &e, "revoked", ev::EXEMPTION_REVOKED)
            .await
    }

    async fn end_exemption(
        &self,
        p: &Principal,
        repo: &Repository,
        e: &Exemption,
        state: &str,
        event: &str,
    ) -> Result<()> {
        if e.state != "active" {
            return Ok(());
        }
        let now = self.clock.now();
        let mut pre = Pre::default();
        pre.ob.trust(TrustWrite::EndExemption {
            id: e.id,
            state: state.to_owned(),
            by_kind: p.kind.as_str().to_owned(),
            by_id: p.id.clone(),
            at: now,
        });
        pre.ob.event(
            NewEvent::new(
                event,
                p,
                subject::EXEMPTION,
                e.id,
                json!({ "exemption_id": e.id.to_string(), "finding": e.finding_id }),
            )
            .repo(repo.org_id, repo.id)
            .digest(e.digest),
        );
        pre.drop.push(e.id);
        pre.touch = Some(repo.id);
        match self.evaluate_digest_with(e.digest, None, Some(&pre)).await {
            Ok(_) => Ok(()),
            // Ended meanwhile (another replica's sweep or revocation).
            Err(err) if err.code == RegistryCode::ConflictRevision => {
                match self.store.exemption(e.id).await? {
                    Some(x) if x.state == "active" => Err(err),
                    _ => Ok(()),
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Ends every exemption whose expiry passed (`exemption.expired`), each
    /// with its re-evaluation; returns how many ended. The scheduler's
    /// sweep and the expiry timer call it.
    pub async fn expire_exemptions(&self, digest: Option<Digest>, limit: i64) -> Result<usize> {
        let now = self.clock.now();
        let due: Vec<Exemption> = match digest {
            Some(d) => self
                .store
                .exemptions(None, Some(d), Some("active"))
                .await?
                .into_iter()
                .filter(|e| e.expires_at <= now)
                .collect(),
            None => self.store.due_exemptions(now, limit).await?,
        };
        let mut ended = 0;
        for e in &due {
            let Some(repo) = self.store.repository(e.repo_id).await? else {
                continue;
            };
            match self
                .end_exemption(
                    &Principal::system(),
                    &repo,
                    e,
                    "expired",
                    ev::EXEMPTION_EXPIRED,
                )
                .await
            {
                Ok(()) => ended += 1,
                Err(err) => {
                    tracing::warn!(exemption = %e.id, error = %err, "ending an expired exemption failed");
                }
            }
        }
        Ok(ended)
    }
}

/// What a served file rested on at a moment (AD-69; the gate audit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backing {
    /// Every required adapter had answered and the policy allowed it.
    Verdicts,
    /// The policy allowed it only because active exemptions dropped the
    /// findings it would act on.
    Exemption,
    /// Neither: a verdict was missing, or the policy denied it.
    None,
}

impl<S: Store + Send + Sync> Lifecycle<S> {
    /// How decision `d` of `artifact` was backed at `at` (AD-69, api-v1
    /// `gateAudit`): the latest completed verdict of each `required`
    /// adapter recorded by then, judged by `set` (the decision's
    /// revision) as a published file, with the exemptions of its
    /// repository active at `at`. Never from the decision's current state
    /// or basis, which later events change (story 3.3 review F8).
    #[allow(clippy::too_many_arguments)]
    pub fn backing_at(
        &self,
        set: &PolicySet,
        d: &Decision,
        artifact: &Artifact,
        required: &[String],
        verdicts: &[Verdict],
        exemptions: &[Exemption],
        at: Millis,
    ) -> Backing {
        if required.is_empty() {
            return Backing::None;
        }
        let then: Vec<Verdict> = verdicts
            .iter()
            .filter(|v| v.created_at <= at)
            .cloned()
            .collect();
        let active: Vec<Exemption> = exemptions
            .iter()
            .filter(|e| e.repo_id == d.repo_id && e.digest == artifact.digest && e.active_at(at))
            .cloned()
            .collect();
        let glob = |g: &str| self.glob_for(&artifact.repo_type, g);
        let bare = PolicyInput {
            required,
            verdicts: &then,
            package: &d.package,
            glob: &glob,
            born: born(artifact),
            now: at,
            exemptions: &[],
        };
        let allows = |o: &Outcome| {
            !matches!(
                o,
                Outcome::Pending | Outcome::Deny { .. } | Outcome::Quarantine { .. }
            )
        };
        let without = set.decide(&bare, true);
        if allows(&without) {
            return Backing::Verdicts;
        }
        if matches!(without, Outcome::Pending) {
            return Backing::None;
        }
        let with = PolicyInput {
            exemptions: &active,
            ..bare
        };
        if allows(&set.decide(&with, true)) {
            Backing::Exemption
        } else {
            Backing::None
        }
    }
}

/// The scan cause a priority band stands for (job-lease.yaml E03
/// `ScanPayload.cause`; the `priority_band` label of
/// `registry.scan.duration`).
pub fn priority_band(prio: i64) -> &'static str {
    use registry_types::event::priority;
    match prio {
        p if p <= priority::FIRST_FETCH => "first_fetch",
        p if p <= priority::HOSTED_UPLOAD => "upload",
        p if p <= priority::PRESCAN => "prescan",
        _ => "rescan",
    }
}

/// `policy.approval_blocked` while the policy's `decide()` script fails:
/// a person never stands in for a script that cannot answer (E04 story
/// 4.4); fixing the script is the way out.
fn script_blocks(o: &Outcome, verb: &str) -> Error {
    // The script's raw error is the operator's (review F8, owner
    // decision): the caller gets its code; the problem is in the
    // operator's log and in events only installation admins read whole.
    let (code, transient) = match o {
        Outcome::Failed {
            code, transient, ..
        } => (code.as_str(), *transient),
        _ => ("", false),
    };
    // The machine's fault (a full pool, a wall clock) clears by itself:
    // `request.busy` (503, Retry-After), not a refusal (ADR-003 ruling 9).
    if transient {
        return Error::new(
            RegistryCode::RequestBusy,
            format!("the policy's decide() script could not run now: the file cannot be {verb} yet; retry shortly"),
        )
        .with_detail(json!({ "outcome": o.name(), "code": code }));
    }
    Error::new(
        RegistryCode::PolicyApprovalBlocked,
        format!("the policy's decide() script fails: the file cannot be {verb}"),
    )
    .with_detail(json!({
        "outcome": o.name(),
        "findings": Vec::<String>::new(),
        "code": code,
    }))
}

/// The effective policy of a repository, with the keys of its own set
/// the organisation's default now overrides.
#[derive(Clone, Debug, PartialEq)]
pub struct Effective {
    pub set: PolicySet,
    /// The organisation's effective default (built-in defaults when it
    /// has no set).
    pub org: PolicySet,
    pub overridden: Vec<String>,
}

impl Effective {
    pub fn of(org: Option<Stated>, repo: Option<Stated>) -> Effective {
        let org = PolicySet::org(org.as_ref());
        let (set, overridden) = org.overlay(repo.as_ref());
        Effective {
            set,
            org,
            overridden,
        }
    }
}

/// The basis an approval is cast on (review F19): the policy revision and
/// the completed verdicts of the digest, as `sha256:` of both.
/// How many distinct people the approving `person_key`s are. Under
/// `two_person` they are user ids only (AD-66, policy.schema.json): the
/// shared bootstrap credential is nobody in particular, so it never counts
/// as one of them (review R7).
fn approving_people(keys: impl Iterator<Item = String>, two_person: bool) -> usize {
    let mut people: Vec<String> = keys
        .filter(|k| !two_person || k.starts_with("user:"))
        .collect();
    people.sort();
    people.dedup();
    people.len()
}

fn approval_basis(revision: &str, verdicts: &[Verdict]) -> String {
    use sha2::Digest as _;
    let mut ids: Vec<String> = verdicts
        .iter()
        .filter(|v| v.status == "completed")
        .map(|v| v.id.to_string())
        .collect();
    ids.sort();
    let mut h = sha2::Sha256::new();
    h.update(revision.as_bytes());
    for id in &ids {
        h.update(b"\n");
        h.update(id.as_bytes());
    }
    format!("sha256:{}", hex::encode(h.finalize()))
}

/// Story 3.3 crit 5: whether a rescan withdrew the malicious finding of a
/// digest that was published (the one automatic release of a
/// `policy.malicious` quarantine, counted as `released_clean`); otherwise
/// a malicious quarantine is released only by an exemption or an admin
/// (OQ-31; review F5). The caller decides again: a release happens only
/// when the policy now allows the file.
fn malicious_withdrawn_by_rescan(was_published: bool, rescanned: bool) -> bool {
    was_published && rescanned
}

/// What a verdict recorded in the evaluating transaction answers (story
/// 3.3 review F3): only a rescan by the same adapter withdraws a finding.
#[derive(Clone, Copy, Debug, Default)]
struct Rescan {
    /// A verdict is recorded in the same transaction.
    fresh: bool,
    /// It is a completed verdict of an adapter whose earlier completed
    /// verdict of the digest was not clean.
    withdrew_finding: bool,
    /// It holds no malware, and an earlier completed verdict of the same
    /// adapter did.
    withdrew_malware: bool,
}

impl Rescan {
    fn of(new: Option<&Verdict>, all: &[Verdict]) -> Self {
        let Some(n) = new else {
            return Self::default();
        };
        let earlier = |f: fn(&Verdict) -> bool| {
            all.iter()
                .any(|o| o.adapter == n.adapter && o.id != n.id && o.status == "completed" && f(o))
        };
        let done = n.status == "completed";
        Self {
            fresh: true,
            withdrew_finding: done && earlier(|o| o.verdict != "clean"),
            withdrew_malware: done && !has_malware(n) && earlier(has_malware),
        }
    }
}

/// Whether a verdict says the file is malware: a malicious verdict, or a
/// malware finding.
fn has_malware(v: &Verdict) -> bool {
    v.verdict == "malicious"
        || v.envelope["findings"]
            .as_array()
            .is_some_and(|fs| fs.iter().any(|f| f["kind"] == "malware"))
}

/// Whether write `w` records a publish basis (the store writes the basis
/// on exactly these: an entry into `published` other than an unyank, or
/// a published stay naming a new basis).
fn records_basis(w: &TransitionWrite) -> bool {
    w.to == DecisionState::Published
        && (w.extra.publish_basis.is_some()
            || !matches!(w.from, DecisionState::Published | DecisionState::Yanked))
}

/// Whether `d` failed closed for want of a verdict.
fn is_unavailable(d: &Decision) -> bool {
    d.state == DecisionState::Quarantined
        && d.reason.as_deref() == Some(RegistryCode::LifecycleScannerUnavailable.as_str())
}

/// Stamps the required adapters in force on every write that records a
/// publish basis, so the gate audit judges a download by the set the
/// decision was published under, not by today's config (story 3.3 review
/// F9).
fn stamp_required(writes: &mut [TransitionWrite], required: &[String]) {
    for w in writes.iter_mut().filter(|w| records_basis(w)) {
        if w.extra.published_required.is_none() {
            let mut r = required.to_vec();
            r.sort();
            w.extra.published_required = Some(r);
        }
    }
}

/// Keeps, for each adapter with a completed verdict at its announced
/// (version, epoch), only those of its completed verdicts (story 3.3
/// review F1): the latest verdict then is one of the current data,
/// whatever arrived after it from older data (a slow scan, or a replica
/// whose feed lags).
pub fn current_epoch_first(verdicts: &mut Vec<Verdict>, at: &Epochs) {
    let current = |v: &Verdict| {
        at.get(&v.adapter)
            .is_some_and(|(ver, ep)| *ver == v.adapter_version && *ep == v.db_epoch)
    };
    let answered: Vec<String> = verdicts
        .iter()
        .filter(|v| v.status == "completed" && current(v))
        .map(|v| v.adapter.clone())
        .collect();
    verdicts.retain(|v| v.status != "completed" || !answered.contains(&v.adapter) || current(v));
}

/// The basis of a decision published because an exemption removed a
/// denying finding (AD-69).
pub const BASIS_EXEMPTION: &str = "exemption";
/// The basis of a decision published without a scan (`allow_unscanned`).
pub const BASIS_UNSCANNED: &str = "unscanned";
/// `publish_basis` of a derived file (an E06 binary, OQ-21): it rests on
/// its source decision.
pub const BASIS_DERIVED: &str = "derived";
/// The `released` detail of a policy quarantine a newer verdict cleared.
pub const RELEASED_CLEAN: &str = "clean";

/// How many decisions `ob` publishes as released clean (AD-68).
fn released_clean(ob: &Outbox) -> u64 {
    let n = ob
        .events
        .iter()
        .filter(|e| {
            e.event_type == ev::DECISION_PUBLISHED
                && e.payload["detail"]["released"] == RELEASED_CLEAN
        })
        .count();
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// When a file came to be, for `min_age`: the upstream publication time
/// a repository type put in its facts (`upstream_published_at`, ms), else
/// when its bytes were first staged.
fn born(a: &Artifact) -> Millis {
    a.facts["upstream_published_at"]
        .as_i64()
        .unwrap_or(a.created_at)
}

/// Finding ids, for reason details (error-codes.md `findings: [string]`).
fn ids(findings: &[FindingRef]) -> Vec<String> {
    let mut out: Vec<String> = findings.iter().map(|f| f.id.clone()).collect();
    // Sorted first: findings are ordered by adapter, so one id reported
    // by two adapters is not adjacent (review R23).
    out.sort();
    out.dedup();
    out
}

fn quarantined(digest: Digest, d: &Decision) -> Error {
    Error::new(
        RegistryCode::ArtifactQuarantined,
        "this file is quarantined",
    )
    .with_detail(json!({
        "digest": digest.to_string(),
        "reason": d.reason.clone().unwrap_or_default(),
    }))
}

/// INV-3: the file name keeps the bytes `digest`.
fn not_derived(digest: Digest) -> Error {
    Error::new(
        RegistryCode::ArtifactVersionExists,
        "only a built binary gives its file name to another build of the same source",
    )
    .with_detail(json!({ "digest": digest.to_string() }))
}

fn invalid_transition(from: DecisionState, t: Transition, message: &str) -> Error {
    Error::new(RegistryCode::LifecycleInvalidTransition, message)
        .with_detail(json!({ "from": from.as_str(), "transition": t.as_str() }))
}

#[cfg(test)]
mod review_tests {
    use super::*;

    /// Review R23: one finding id reported by two adapters appears once.
    #[test]
    fn finding_ids_are_listed_once() {
        let f = |adapter: &str, id: &str| FindingRef {
            adapter: adapter.into(),
            id: id.into(),
            aliases: Vec::new(),
            kind: "vuln".into(),
            severity: "high".into(),
        };
        // Sorted by adapter first, as decide() orders them.
        let found = [f("a", "CVE-1"), f("a", "CVE-2"), f("b", "CVE-1")];
        assert_eq!(ids(&found), ["CVE-1", "CVE-2"]);
    }

    /// Story 6.7: a write of a superseded decision has no membership to move
    /// and is bound to the revision read. The decision may come back
    /// meanwhile, and a quarantine that left its new membership open would
    /// leave it listed.
    #[tokio::test]
    async fn a_superseded_decision_moves_without_membership() {
        let dir = tempfile::tempdir().unwrap();
        let store = registry_store::SqlStore::open(
            &registry_store::StoreTarget::Sqlite {
                path: dir.path().join("registry.db"),
                readers: 1,
            },
            1,
        )
        .await
        .unwrap();
        let lc = Lifecycle::new(
            store,
            BlobStore::local(&dir.path().join("blobs")).unwrap(),
            Vec::new(),
            Arc::new(registry_types::time::SystemClock),
        );
        let repo = Repository {
            id: RepoId::new(),
            created_at: 1,
            updated_at: 1,
            revision: 1,
            org_id: registry_types::id::OrgId::new(),
            name: "r".into(),
            kind: registry_types::RepoKind::Hosted,
            repo_type: "cran".into(),
            visibility: registry_types::Visibility::Public,
            state: registry_types::RepoState::Active,
            config: json!({}),
            head_seq: 0,
            observed_from: None,
        };
        let mut d = Decision {
            id: DecisionId::new(),
            created_at: 1,
            updated_at: 1,
            revision: 7,
            repo_id: repo.id,
            artifact_id: ArtifactId::new(),
            policy_revision: "b".into(),
            current: false,
            state: DecisionState::Published,
            reason: None,
            flagged: false,
            package: "p".into(),
            version: "1.0".into(),
            filename: "t/4.5/p_1.0.tar.gz".into(),
            not_before: None,
            publish_basis: Some(BASIS_DERIVED.into()),
            published_required: None,
            derived_from: Some(DecisionId::new()),
            superseded_by: Some(DecisionId::new()),
        };
        let p = Principal::system();
        let plan = |d: &Decision| {
            let mut ob = Outbox::new();
            let t = Transition::Quarantine;
            let w = lc
                .plan(&p, &repo, d, t, None, None, None, None, None, &mut ob)
                .unwrap();
            let types: Vec<String> = ob.events.into_iter().map(|e| e.event_type).collect();
            (w.membership, w.expected_revision, types)
        };
        assert_eq!(
            plan(&d),
            (
                MembershipOp::None,
                Some(7),
                vec![ev::DECISION_QUARANTINED.to_owned()]
            )
        );
        (d.current, d.superseded_by) = (true, None);
        let (op, revision, types) = plan(&d);
        assert!(matches!(op, MembershipOp::Close { .. }));
        assert_eq!((revision, types.len()), (None, 2));
    }
}

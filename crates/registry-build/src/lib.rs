//! Server-side R binary builds (E06 story 6.1; spine AD-18, ADR-002;
//! build-job.yaml). This crate plans and records; it never builds:
//! `openseat-registry-runner` leases the `build` jobs it enqueues and runs
//! them in rootless containers (INV-2).
//!
//! - A hosted `cran` source just published gets a `build.plan` job in the
//!   publishing transaction ([`plan_job_for`], through the lifecycle's
//!   `publish_jobs` hook).
//! - [`Builds::plan`] computes the R-minor window ([`releases`]), each
//!   configured target image's cache key ([`key`]), the dependency closure
//!   in the repository ([`deps`]) and the system requirements (the vendored
//!   r-hub rules of `registry_repo::sysreqs`), then for each key reuses a
//!   built binary, skips a failed one (the negative cache) or enqueues a
//!   `build` job in the target's pool.
//! - [`Builds::accept`] checks a runner's result against its job and its
//!   uploaded outputs, records the key (first result wins) and publishes the
//!   key's binary into every hosted repository holding the published source
//!   as a derived artifact ([`Builds::publish_key`]).

pub mod deps;
pub mod key;
pub mod releases;
pub mod target;

use registry_eco_r::{compare_r_versions, source_filename};
use registry_repo::{Repos, sysreqs};
use registry_store::kinds::{build_job, build_plan_job};
use registry_store::{
    Blob, BuildKey, BuildState, Decision, Job, NewJob, Outbox, Repository, Store,
};
use registry_types::id::{DecisionId, RepoId};
use registry_types::time::SharedClock;
use registry_types::{
    DecisionState, Digest, Error, JobState, RegistryCode, RepoKind, RepoState, Result,
};
use registry_worker_kit::build::{
    BuildInput, BuildPayload, BuildResult, BuildStatus, Output, Sysreqs, capability,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

pub use releases::Releases;
pub use target::{Image, Target};

/// The repository type whose hosted sources are built.
pub const CRAN: &str = "cran";

/// The most packages a dependency closure takes (a larger one is cut and
/// the rest listed unresolved).
const MAX_CLOSURE: usize = 500;

/// `[build]` as the server parsed it.
#[derive(Clone, Debug, PartialEq)]
pub struct BuildConfig {
    pub targets: Vec<Target>,
    pub releases: Releases,
    /// A build job's whole-attempt limit.
    pub timeout_ms: i64,
    /// The largest job output (binary or log) a runner may upload.
    pub max_output: u64,
}

impl Default for BuildConfig {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            releases: Releases::default(),
            timeout_ms: 2 * 3_600_000,
            max_output: 2 << 30,
        }
    }
}

/// Whether binaries are built into `repo`: an active hosted `cran`
/// repository.
pub fn hosts_builds(repo: &Repository) -> bool {
    repo.kind == RepoKind::Hosted && repo.repo_type == CRAN && repo.state == RepoState::Active
}

/// The `build.plan` job of a decision just published, when it is a
/// source in a repository that gets binaries and a target is enabled.
pub fn plan_job_for(cfg: &BuildConfig, repo: &Repository, d: &Decision) -> Option<NewJob> {
    let source = !d.filename.contains('/') && d.filename == source_filename(&d.package, &d.version);
    (!cfg.targets.is_empty() && hosts_builds(repo) && source && d.derived_from.is_none())
        .then(|| build_plan_job(repo.id, d.id))
}

fn result_invalid(field: &str, problem: &str) -> Error {
    Error::new(
        RegistryCode::JobsResultInvalid,
        "the result does not fit the build result",
    )
    .with_detail(json!({ "field": field, "problem": problem }))
}

fn lease_lost(job: &Job) -> Error {
    Error::new(RegistryCode::JobsLeaseLost, "the lease was lost")
        .with_detail(json!({ "current_fencing": job.fencing }))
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
}

impl<S: Store + Send + Sync> Builds<S> {
    pub fn new(store: S, repos: Repos<S>, cfg: BuildConfig, clock: SharedClock) -> Self {
        Self {
            store,
            repos,
            cfg: Arc::new(cfg),
            clock,
        }
    }

    pub fn config(&self) -> &BuildConfig {
        &self.cfg
    }

    /// `build.plan`: enqueues (in the returned outbox) a `build` job for
    /// each cache key of the published source that is neither built nor
    /// failed, and publishes the binary of each key already built.
    pub async fn plan(&self, job: &Job) -> Result<Outbox> {
        let mut ob = Outbox::new();
        let Some(id) = job.payload["decision_id"]
            .as_str()
            .and_then(|s| s.parse::<DecisionId>().ok())
        else {
            tracing::warn!(job = %job.id, "build.plan without a decision");
            return Ok(ob);
        };
        let Some(d) = self.store.decision(id).await? else {
            return Ok(ob);
        };
        // Planned on publication; a source no longer published by the time
        // this runs gets nothing, and is planned again when it is
        // published again (`build.plan` re-arms; story 6.1 review F64).
        if !d.current || d.state != DecisionState::Published || d.derived_from.is_some() {
            return Ok(ob);
        }
        let Some(repo) = self.store.repository(d.repo_id).await? else {
            return Ok(ob);
        };
        let Some(a) = self.store.artifact(d.artifact_id).await? else {
            return Ok(ob);
        };
        if !hosts_builds(&repo) || a.filename != source_filename(&a.package, &a.version) {
            return Ok(ob);
        }
        let desc = &a.facts["extra"]["description"];
        // OQ-3: the window as of the version's first stage
        // installation-wide (the artifact row, shared by every repository
        // holding these bytes, is made then; build-job.yaml `build.plan`).
        let minors = self.cfg.releases.window(a.created_at);
        let (inputs, unresolved) = self.closure(&repo, &a.package, desc).await?;
        let resolved: HashMap<&str, (&str, &str)> = inputs
            .iter()
            .map(|i| {
                let hex = i.digest.strip_prefix("sha256:").unwrap_or(&i.digest);
                (i.package.as_str(), (i.version.as_str(), hex))
            })
            .collect();
        // The key's LinkingTo part names each version's bytes (F67); the
        // payload keeps `{pkg: version}` (the digests are in `deps`).
        let key_linking_to: key::LinkingTo = deps::linking_to(desc)
            .into_iter()
            .map(|n| {
                let (v, d) = resolved.get(n.as_str()).copied().unwrap_or(("?", "?"));
                (n, (v.to_owned(), d.to_owned()))
            })
            .collect();
        let linking_to: BTreeMap<String, String> = key_linking_to
            .iter()
            .map(|(n, (v, _))| (n.clone(), v.clone()))
            .collect();
        let text = a.facts["extra"][sysreqs::FACTS_KEY].as_str().unwrap_or("");
        let rules = sysreqs::rules();
        let source = BuildInput {
            package: a.package.clone(),
            version: a.version.clone(),
            filename: a.filename.clone(),
            digest: a.digest.to_string(),
            size: u64::try_from(a.size).unwrap_or(0),
            blob_url: None,
        };
        for t in &self.cfg.targets {
            let mut sys = Sysreqs {
                rules_version: rules.version().to_owned(),
                ..Sysreqs::default()
            };
            if let Some(p) = rules.platform(&t.platform.0, &t.platform.1) {
                let r = rules.resolve(text, &p);
                sys.rules = r.rules;
                sys.packages = r.packages;
            }
            for minor in &minors {
                let Some(image) = t.images.get(minor) else {
                    continue;
                };
                let key = key::cache_key(
                    a.digest,
                    minor,
                    &t.distro,
                    &t.arch,
                    &image.digest,
                    &key_linking_to,
                );
                match self.store.build_key(&key).await? {
                    Some(k) if k.state == BuildState::Built => {
                        self.publish_key(&k).await?;
                    }
                    Some(_) => {
                        tracing::info!(%key, "a failed build key is not built again until an input changes");
                    }
                    // Not built while the repository lacks a dependency:
                    // nothing is recorded, so a later plan of the source
                    // (another repository's publication, or this one's
                    // again) builds it (story 6.1 review F58; story 6.2
                    // schedules around missing dependencies).
                    None if !unresolved.is_empty() => {
                        tracing::info!(%key, missing = ?unresolved, "not built: the repository holds no source of some dependencies");
                    }
                    None => {
                        let payload = BuildPayload {
                            cache_key: key.clone(),
                            target: t.name.clone(),
                            r_minor: minor.clone(),
                            image: image.reference.clone(),
                            image_digest: image.digest.clone(),
                            source: source.clone(),
                            deps: inputs.clone(),
                            unresolved: unresolved.clone(),
                            linking_to: linking_to.clone(),
                            sysreqs: sys.clone(),
                        };
                        let payload = serde_json::to_value(&payload).map_err(|e| {
                            Error::new(RegistryCode::StoreUnavailable, e.to_string())
                        })?;
                        ob.job(build_job(
                            &key,
                            a.digest,
                            &t.pool,
                            &capability(&t.name, minor, &image.digest),
                            payload,
                            self.cfg.timeout_ms,
                        ));
                    }
                }
            }
        }
        Ok(ob)
    }

    /// The newest published source of `package` in `repo`: its current
    /// decision there is `published` (a quarantined or staged version is
    /// not a dependency; story 6.1 review F69).
    async fn newest_source(
        &self,
        repo: &Repository,
        package: &str,
    ) -> Result<Option<(BuildInput, Value)>> {
        let mut files: Vec<_> = self
            .store
            .open_member_files(repo.id, package)
            .await?
            .into_iter()
            .filter(|f| {
                let m = &f.membership;
                !m.yanked && m.filename == source_filename(&m.package, &m.version)
            })
            .collect();
        files.sort_by(|a, b| compare_r_versions(&b.membership.version, &a.membership.version));
        for f in files {
            let published = self
                .store
                .current_for_digest(f.digest)
                .await?
                .into_iter()
                .any(|(d, _)| d.repo_id == repo.id && d.state == DecisionState::Published);
            if !published {
                continue;
            }
            let m = f.membership;
            return Ok(Some((
                BuildInput {
                    package: m.package,
                    version: m.version,
                    filename: m.filename,
                    digest: f.digest.to_string(),
                    size: u64::try_from(f.size).unwrap_or(0),
                    blob_url: None,
                },
                f.facts,
            )));
        }
        Ok(None)
    }

    /// The dependency closure of `desc` among `repo`'s published sources,
    /// each after its own dependencies (install order), and the names it
    /// holds no source of.
    async fn closure(
        &self,
        repo: &Repository,
        root: &str,
        desc: &Value,
    ) -> Result<(Vec<BuildInput>, Vec<String>)> {
        let mut order = Vec::new();
        let mut unresolved = Vec::new();
        // The package itself is never its own dependency (a cycle names
        // it; story 6.1 review F83).
        let mut seen: HashSet<String> = HashSet::from([root.to_owned()]);
        let mut pending: HashMap<String, BuildInput> = HashMap::new();
        // (name, its dependencies are already on the stack)
        let mut stack: Vec<(String, bool)> = deps::needed(desc)
            .into_iter()
            .rev()
            .map(|n| (n, false))
            .collect();
        while let Some((name, expanded)) = stack.pop() {
            if expanded {
                if let Some(input) = pending.remove(&name) {
                    order.push(input);
                }
                continue;
            }
            if !seen.insert(name.clone()) {
                continue;
            }
            if seen.len() > MAX_CLOSURE + 1 {
                unresolved.push(name);
                continue;
            }
            match self.newest_source(repo, &name).await? {
                None => unresolved.push(name),
                Some((input, facts)) => {
                    pending.insert(name.clone(), input);
                    stack.push((name, true));
                    for dep in deps::needed(&facts["extra"]["description"])
                        .into_iter()
                        .rev()
                    {
                        if !seen.contains(&dep) {
                            stack.push((dep, false));
                        }
                    }
                }
            }
        }
        Ok((order, unresolved))
    }

    /// Publishes a built key's binary into every active hosted `cran`
    /// repository whose current decision of the source is `published`, as
    /// `<target>/<r_minor>/<package>_<version>.tar.gz` derived from that
    /// decision. A binary the repository type refuses turns the key
    /// `failed`. Returns how many repositories hold it now.
    pub async fn publish_key(&self, k: &BuildKey) -> Result<usize> {
        let (Some((binary, _)), BuildState::Built) = (k.binary, k.state) else {
            return Ok(0);
        };
        let source_file = source_filename(&k.package, &k.version);
        let filename = format!("{}/{}/{source_file}", k.target, k.r_minor);
        // Only where every dependency the binary was built with is
        // published too (story 6.1 review F91): elsewhere the repository
        // serves the source.
        let deps: Vec<Digest> = k
            .provenance
            .as_ref()
            .and_then(|p| p["deps"].as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|d| d["digest"].as_str().and_then(|d| d.parse().ok()))
            .collect();
        let (publishable, refused) = self.publishable(k.source_digest, &deps).await?;
        for repo in refused {
            tracing::info!(key = %k.cache_key, %repo, event = "build.reuse_refused", "a dependency the binary was built with is not published in this repository; it serves the source");
        }
        let mut held = 0;
        for (d, repo) in publishable {
            if d.filename != source_file {
                continue;
            }
            match self
                .repos
                .ingest_derived(&repo, &d, binary, (&k.package, &k.version, &filename))
                .await
            {
                Ok(_) => held += 1,
                // Refused by the repository type, or larger than any
                // repository takes (`limits.max_upload`; story 6.1 review
                // F68): it never will be published, so the key is failed.
                Err(e)
                    if matches!(
                        e.code,
                        RegistryCode::ArtifactInvalid | RegistryCode::RequestTooLarge
                    ) =>
                {
                    tracing::warn!(key = %k.cache_key, code = %e.code, detail = ?e.detail, "a built binary was refused; the key is failed");
                    let failure = json!({
                        "class": "compile",
                        "message": format!("the binary was refused: {}", e.message),
                        "detail": e.detail,
                    });
                    self.store
                        .fail_build_key(&k.cache_key, &failure, self.clock.now())
                        .await?;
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
                    tracing::warn!(key = %k.cache_key, repo = %repo.id, code = %e.code, "a built binary was not published here");
                }
                Err(e) => return Err(e),
            }
        }
        Ok(held)
    }

    /// The active hosted `cran` repositories whose current decision of
    /// `source` is `published` and in which every one of `deps` has a
    /// current `published` decision too (with that decision), and the
    /// repositories where the source is published but a dependency is not
    /// (story 6.1 review F69, F91).
    pub async fn publishable(
        &self,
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
            if !hosts_builds(&repo) {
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
        let Ok(p) = serde_json::from_value::<BuildPayload>(job.payload.clone()) else {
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
        let (ok, refused) = self.publishable(source, &deps).await?;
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
                ob.job(build_plan_job(repo.id, d.id));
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
        let p: BuildPayload = serde_json::from_value(job.payload.clone()).map_err(|e| {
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
                key.state = BuildState::Built;
                key.binary = Some((digest, i64::try_from(bin.size).unwrap_or(i64::MAX)));
                key.provenance = Some(serde_json::to_value(prov).unwrap_or(Value::Null));
            }
            BuildStatus::Failed => {
                let f = r
                    .failure
                    .as_ref()
                    .ok_or_else(|| result_invalid("failure", "required"))?;
                key.failure = Some(json!({
                    "class": f.class.as_str(),
                    "message": f.message,
                    "log": { "digest": r.log.digest, "size": r.log.size },
                }));
            }
        }
        // Inputs quarantined (or no longer published) while the build ran:
        // nothing is recorded or published (story 6.1 review F69).
        if let Some(digests) = self.unpublished_inputs(job).await? {
            return Ok(Accepted::InputsUnpublished(digests));
        }
        // Written only while this job's lease is held under `fencing`, in
        // the writing transaction (story 6.1 review F59).
        let stored = self.store.record_build_key(&key, fencing, now).await?;
        if stored.state == BuildState::Built {
            self.publish_key(&stored).await?;
        }
        Ok(Accepted::Complete(
            serde_json::to_value(&r).unwrap_or(Value::Null),
        ))
    }

    /// The provenance record of a built binary, by its digest.
    pub async fn provenance(&self, binary: Digest) -> Result<Option<Value>> {
        Ok(self
            .store
            .build_by_binary(binary)
            .await?
            .and_then(|k| k.provenance))
    }

    /// The keys of a source (admin views and tests).
    pub async fn keys_of_source(&self, source: Digest) -> Result<Vec<BuildKey>> {
        Ok(self.store.builds_of_source(source).await?)
    }
}

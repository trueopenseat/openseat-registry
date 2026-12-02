//! Proxy repositories (spine AD-7; arch-epic E01 AD-38; story 1.2).
//!
//! A request for a file nobody decided yet enqueues one `proxy.fetch`
//! (single flight by idempotency key across replicas), and is held on this
//! replica up to the repository's hold while fetch, stage, validation and
//! scan run. Published within the hold streams the bytes; otherwise the
//! answer is `503 proxy.first_fetch_pending` with `Retry-After`. Held
//! requests are capped per replica. Bytes are never served before
//! `published`, except where the repository declared `serve_then_scan`.

use crate::settings::RepoSettings;
use crate::types::{RepoType, UpstreamCodec};
use crate::upstream::{resolve, unreachable};
use crate::{Repos, Served};
use registry_blob::ByteRange;
use registry_lifecycle::Source;
use registry_store::kinds::fetch_job;
use registry_store::{Job, ObservedFile, Outbox, Repository, Store, StoreError, UpstreamFile};
use registry_types::event::{kind, priority};
use registry_types::id::RepoId;
use registry_types::{
    DecisionState, Digest, Error, JobState, Principal, RegistryCode, RepoKind, Result,
};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Proxy limits and timings (config-schema.json `[first_fetch]`,
/// `[events]`).
#[derive(Clone, Copy, Debug)]
pub struct ProxyConfig {
    /// Requests held at once on this replica; more get an immediate 503.
    pub max_held: usize,
    /// `Retry-After` on `proxy.first_fetch_pending`.
    pub retry_after: Duration,
    /// Newest versions pre-scanned when a package document is served.
    pub prescan_versions: usize,
    /// How often a held request re-reads its decision (the cross-replica
    /// wake-up; this replica's own changes wake it at once).
    pub follow_interval: Duration,
    /// Upstream package metadata older than this is fetched again when its
    /// document is requested.
    pub metadata_ttl: Duration,
    /// The largest upstream document read.
    pub max_doc: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            max_held: 256,
            retry_after: Duration::from_secs(5),
            prescan_versions: 1,
            follow_interval: Duration::from_millis(250),
            metadata_ttl: Duration::from_secs(300),
            max_doc: 16 << 20,
        }
    }
}

/// The shortest gap between two upstream reads of one package caused by
/// requests for files it does not list.
const MIN_REFRESH_GAP: Duration = Duration::from_secs(2);

/// `registry.first_fetch.duration` outcomes.
pub mod outcome {
    /// Published within the hold; bytes streamed.
    pub const SERVED: &str = "served";
    /// Hold expired, hold 0, or `max_held` reached: 503 + Retry-After.
    pub const PENDING_503: &str = "pending_503";
    /// Decided against within the hold (rejected, quarantined, review).
    pub const REFUSED: &str = "refused";
    /// The upstream failed (unreachable, digest mismatch, fetch dead).
    pub const UPSTREAM_ERROR: &str = "upstream_error";
    /// `serve_then_scan`: bytes streamed from the upstream at once.
    pub const SERVED_FAIL_OPEN: &str = "served_fail_open";
}

/// What a seed did (api-v1 `seedRepo`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedReport {
    pub enqueued: u64,
    pub already_known: u64,
    pub unknown: Vec<String>,
}

/// A package to seed: its name and, optionally, one version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedPackage {
    pub name: String,
    pub version: Option<String>,
}

fn not_found() -> Error {
    Error::new(
        RegistryCode::ArtifactNotFound,
        "no such file in this repository",
    )
}

fn pending(held: bool, decision: Option<String>) -> Error {
    let mut detail = json!({ "held": held });
    if let Some(d) = decision {
        detail["decision_id"] = json!(d);
    }
    Error::new(
        RegistryCode::ProxyFirstFetchPending,
        "the file is being fetched and scanned; retry after Retry-After",
    )
    .with_detail(detail)
}

fn kind_mismatch(repo: &Repository) -> Error {
    Error::new(
        RegistryCode::RepoKindMismatch,
        "this works on proxy repositories only",
    )
    .with_detail(json!({ "kind": repo.kind.as_str() }))
}

fn codec(t: &Arc<dyn RepoType>) -> Result<&dyn UpstreamCodec> {
    t.upstream().ok_or_else(|| {
        Error::new(
            RegistryCode::RepoTypeUnknown,
            "this repository type cannot be proxied",
        )
        .with_detail(json!({ "repo_type": t.manifest().name }))
    })
}

impl<S: Store + Send + Sync> Repos<S> {
    /// `Retry-After` seconds of `proxy.first_fetch_pending`.
    pub fn retry_after_secs(&self) -> u64 {
        self.proxy.retry_after.as_secs().max(1)
    }

    fn settings(&self, repo: &Repository) -> Result<RepoSettings> {
        RepoSettings::parse(repo.kind, &repo.config)
    }

    /// Fetches one package's upstream document and records what it lists,
    /// with a re-render of the package and the root in the same commit.
    /// `false` when the upstream has no such package.
    pub async fn refresh_package(&self, repo: &Repository, package: &str) -> Result<bool> {
        let s = self.settings(repo)?;
        let t = self.repo_type(repo)?.clone();
        let codec = codec(&t)?;
        let base = s
            .upstream_url
            .as_deref()
            .ok_or_else(|| kind_mismatch(repo))?;
        let url = codec.package_url(base, package);
        let Some(body) = self.upstream.get_doc(&url, self.proxy.max_doc).await? else {
            return Ok(false);
        };
        let entries = codec
            .parse_package(package, &body)
            .map_err(|e| unreachable(&url, format!("{}: {}", e.code, e.message)))?;
        let files: Vec<ObservedFile> = entries
            .into_iter()
            .map(|e| ObservedFile {
                url: resolve(&url, &e.url),
                version: e.version,
                filename: e.filename,
                upstream_sha256: e
                    .sha256
                    .map(|h| h.to_ascii_lowercase())
                    .filter(|h| Digest::from_hex(h).is_some()),
            })
            .collect();
        let mut ob = Outbox::new();
        ob.job(registry_store::kinds::render_job(repo.id, Some(package)));
        ob.job(registry_store::kinds::render_job(repo.id, None));
        let found = !files.is_empty();
        self.store
            .observe_upstream(repo.id, package, &files, ob, self.clock.now())
            .await?;
        (self.notify_jobs)();
        Ok(found)
    }

    /// The package's observations, refreshed when never seen or older than
    /// `metadata_ttl`. A failed refresh falls back to what is known.
    async fn observed(&self, repo: &Repository, package: &str) -> Result<Vec<UpstreamFile>> {
        let known = self.store.upstream_files(repo.id, package).await?;
        let ttl = i64::try_from(self.proxy.metadata_ttl.as_millis()).unwrap_or(i64::MAX);
        let fresh = known
            .iter()
            .map(|f| f.refreshed_at)
            .max()
            .is_some_and(|at| self.clock.now().saturating_sub(at) < ttl);
        if fresh {
            return Ok(known);
        }
        match self.refresh_package(repo, package).await {
            Ok(_) => Ok(self.store.upstream_files(repo.id, package).await?),
            Err(e) if !known.is_empty() => {
                tracing::warn!(repo = %repo.id, package, error = %e, "upstream refresh failed; serving what is known");
                Ok(known)
            }
            Err(e) => Err(e),
        }
    }

    /// Before a proxy's package document is served: bring its upstream
    /// observations up to date and render it, so the first read finds it.
    /// Unknown upstream → `request.not_found` (no document).
    pub async fn prepare_proxy_index(&self, repo: &Repository, package: &str) -> Result<()> {
        let t = self.repo_type(repo)?.clone();
        let package = t
            .normalise_name(package)
            .map_err(|_| Error::new(RegistryCode::RequestNotFound, "no such index document"))?;
        let before = self.store.upstream_files(repo.id, &package).await?;
        let after = self.observed(repo, &package).await?;
        if before != after || after.is_empty() {
            self.render_docs(repo, Some(&package)).await?;
        }
        Ok(())
    }

    /// After a proxy's package document was served: queue low-priority
    /// fetch-and-scan of its newest `prescan_versions` versions not yet
    /// decided (AD-38; spine OQ-19 depth).
    pub async fn prescan(&self, repo: &Repository, package: &str) -> Result<u64> {
        let t = self.repo_type(repo)?.clone();
        let Ok(package) = t.normalise_name(package) else {
            return Ok(0);
        };
        let files = self.store.upstream_files(repo.id, &package).await?;
        let picked = self.newest(&t, &files, self.proxy.prescan_versions);
        let (n, _) = self
            .enqueue_fetches(repo, &picked, priority::PRESCAN, Source::Prescan)
            .await?;
        Ok(n)
    }

    /// The files of the `n` newest versions, by the type's version order.
    fn newest<'a>(
        &self,
        t: &Arc<dyn RepoType>,
        files: &'a [UpstreamFile],
        n: usize,
    ) -> Vec<&'a UpstreamFile> {
        let Some(codec) = t.upstream() else {
            return Vec::new();
        };
        let mut versions: Vec<&str> = files.iter().map(|f| f.version.as_str()).collect();
        versions.sort_by(|a, b| codec.version_order(b, a));
        versions.dedup();
        versions.truncate(n);
        files
            .iter()
            .filter(|f| versions.contains(&f.version.as_str()))
            .collect()
    }

    /// Queues a fetch for each file without a decision; returns (queued,
    /// already decided).
    async fn enqueue_fetches(
        &self,
        repo: &Repository,
        files: &[&UpstreamFile],
        prio: i64,
        source: Source,
    ) -> Result<(u64, u64)> {
        let mut ob = Outbox::new();
        let mut known = 0;
        for f in files {
            let decided = self
                .store
                .current_decision_for_file(repo.id, &f.package, &f.version, &f.filename)
                .await?;
            if decided.is_some() {
                known += 1;
                continue;
            }
            ob.job(fetch_job(
                repo.id,
                &f.package,
                &f.version,
                &f.filename,
                prio,
                source.as_str(),
            ));
        }
        let n = u64::try_from(ob.jobs.len()).unwrap_or(u64::MAX);
        if n > 0 {
            self.store.write_outbox(ob, self.clock.now()).await?;
            (self.notify_jobs)();
        }
        Ok((n, known))
    }

    /// `openseat-registry seed`: queues the same fetch-and-scan a pre-scan
    /// does for each listed package (its given version, else the newest
    /// `prescan_versions`), or for the upstream's top `top` packages.
    pub async fn seed(
        &self,
        repo: &Repository,
        packages: Vec<SeedPackage>,
        top: Option<u32>,
    ) -> Result<SeedReport> {
        if repo.kind != RepoKind::Proxy {
            return Err(kind_mismatch(repo));
        }
        let t = self.repo_type(repo)?.clone();
        let mut list = packages;
        if let Some(n) = top {
            let s = self.settings(repo)?;
            let codec = codec(&t)?;
            let base = s
                .upstream_url
                .as_deref()
                .ok_or_else(|| kind_mismatch(repo))?;
            let url = codec.top_url(base, n).ok_or_else(|| {
                Error::new(
                    RegistryCode::RequestInvalid,
                    "this repository type's upstream has no top list",
                )
                .with_detail(json!({ "field": "top", "problem": "not supported by the type" }))
            })?;
            let body = self
                .upstream
                .get_doc(&url, self.proxy.max_doc)
                .await?
                .ok_or_else(|| unreachable(&url, "no top list"))?;
            let names = codec
                .parse_top(&body)
                .map_err(|e| unreachable(&url, e.message))?;
            list.extend(
                names
                    .into_iter()
                    .take(usize::try_from(n).unwrap_or(usize::MAX))
                    .map(|name| SeedPackage {
                        name,
                        version: None,
                    }),
            );
        }
        let mut report = SeedReport::default();
        for p in list {
            let label = match &p.version {
                Some(v) => format!("{}=={v}", p.name),
                None => p.name.clone(),
            };
            let Ok(name) = t.normalise_name(&p.name) else {
                report.unknown.push(label);
                continue;
            };
            match self.refresh_package(repo, &name).await {
                Ok(true) => {}
                Ok(false) => {
                    report.unknown.push(label);
                    continue;
                }
                Err(e) => {
                    tracing::warn!(package = %name, error = %e, "seed: upstream metadata failed");
                    report.unknown.push(label);
                    continue;
                }
            }
            let files = self.store.upstream_files(repo.id, &name).await?;
            let picked: Vec<&UpstreamFile> = match &p.version {
                Some(v) => files.iter().filter(|f| &f.version == v).collect(),
                None => self.newest(&t, &files, self.proxy.prescan_versions.max(1)),
            };
            if picked.is_empty() {
                report.unknown.push(label);
                continue;
            }
            let (n, known) = self
                .enqueue_fetches(repo, &picked, priority::PRESCAN, Source::Seed)
                .await?;
            report.enqueued += n;
            report.already_known += known;
        }
        Ok(report)
    }

    /// The `proxy.fetch` handler: GET the upstream file, stage and hash it
    /// (checked against the digest the upstream announced), let the type
    /// validate it, stage its decision and move it to scanning, with scans
    /// at the fetch's priority. A refusal by the type or a file claimed by
    /// other bytes is recorded and ends the job; upstream failures fail it
    /// (retried with backoff, `dead` after `max_attempts`).
    pub async fn fetch(&self, job: &Job) -> Result<Outbox> {
        let text = |k: &str| {
            job.payload
                .get(k)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    Error::new(RegistryCode::RequestInvalid, "fetch job payload")
                        .with_detail(json!({ "field": k, "problem": "missing" }))
                })
        };
        let repo_id: RepoId = text("repo_id")?
            .parse()
            .map_err(|_| Error::new(RegistryCode::RequestInvalid, "fetch job repo_id"))?;
        let (package, version, filename) = (text("package")?, text("version")?, text("filename")?);
        let source =
            Source::parse(&text("source").unwrap_or_default()).unwrap_or(Source::ProxyFetch);
        let Some(repo) = self.store.repository(repo_id).await? else {
            return Ok(Outbox::new());
        };
        if repo.kind != RepoKind::Proxy {
            return Ok(Outbox::new());
        }
        let current = self
            .store
            .current_decision_for_file(repo.id, &package, &version, &filename)
            .await?;
        if current.is_some_and(|d| d.state != DecisionState::Staged) {
            // Fetched and staged already (another replica, an earlier run).
            return Ok(Outbox::new());
        }
        let file = self
            .store
            .upstream_file(repo.id, &package, &version, &filename)
            .await?
            .ok_or_else(not_found)?;
        let t = self.repo_type(&repo)?.clone();
        let (body, _) = self.upstream.get_stream(&file.url).await?;
        let staged = self.blobs.stage(body, self.max_upload).await?;
        let expect = file.upstream_sha256.as_deref().and_then(Digest::from_hex);
        let blob = match self.blobs.promote(staged, expect).await {
            Ok(b) => b,
            Err(e) if e.code == RegistryCode::ArtifactDigestMismatch => {
                return Err(Error::new(
                    RegistryCode::ProxyUpstreamDigestMismatch,
                    "the upstream bytes differ from the digest it announced",
                )
                .with_detail(e.detail.unwrap_or(Value::Null)));
            }
            Err(e) => return Err(e),
        };
        let done = self
            .ingest(
                &Principal::scheduler(),
                &repo,
                &t,
                &blob,
                (&package, &version, &filename),
                source,
                job.priority,
            )
            .await;
        match done {
            Ok(_) => Ok(Outbox::new()),
            // The decision recorded why; fetching again changes nothing.
            Err(e)
                if matches!(
                    e.code,
                    RegistryCode::ArtifactInvalid | RegistryCode::ArtifactVersionExists
                ) =>
            {
                tracing::info!(package, version, filename, code = %e.code, "proxied file refused");
                Ok(Outbox::new())
            }
            Err(e) => Err(e),
        }
    }

    /// A download from a proxy repository: decided files go through
    /// membership and the live gate; an undecided one is a first fetch.
    pub(crate) async fn proxy_download(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        package: &str,
        version: &str,
        filename: &str,
        range: Option<ByteRange>,
    ) -> Result<Served> {
        // The hold runs from the request's arrival, upstream metadata
        // reads included, so a client never waits longer than the hold.
        let arrived = tokio::time::Instant::now();
        match self
            .lifecycle
            .resolve_download(repo, package, version, filename, range)
            .await
        {
            Ok(dl) => return Ok(Served::Blob(Box::new(dl))),
            Err(e) if e.code != RegistryCode::ArtifactNotFound => return Err(e),
            Err(_) => {}
        }
        if let Some(refusal) = self.refusal(repo, package, version, filename).await? {
            return Err(refusal);
        }
        let observed = match self
            .store
            .upstream_file(repo.id, package, version, filename)
            .await?
        {
            Some(f) => Some(f),
            None => {
                // Not seen (yet): read the package's upstream document
                // now, since a new version may be there, unless it was read
                // moments ago (requests for absent files do not each reach
                // the upstream).
                let last = self
                    .store
                    .upstream_files(repo.id, package)
                    .await?
                    .iter()
                    .map(|f| f.refreshed_at)
                    .max();
                let gap = i64::try_from(MIN_REFRESH_GAP.as_millis()).unwrap_or(i64::MAX);
                if last.is_none_or(|at| self.clock.now().saturating_sub(at) >= gap) {
                    self.refresh_package(repo, package).await?;
                }
                self.store
                    .upstream_file(repo.id, package, version, filename)
                    .await?
            }
        };
        let Some(file) = observed else {
            return Err(not_found());
        };
        let started = Instant::now();
        let out = self.first_fetch(repo, t, &file, range, arrived).await;
        let label = match &out {
            Ok(Served::Blob(_)) => outcome::SERVED,
            Ok(Served::Upstream { .. }) => outcome::SERVED_FAIL_OPEN,
            Err(e) if e.code == RegistryCode::ProxyFirstFetchPending => outcome::PENDING_503,
            Err(e)
                if matches!(
                    e.code,
                    RegistryCode::ProxyUpstreamUnreachable
                        | RegistryCode::ProxyUpstreamDigestMismatch
                ) =>
            {
                outcome::UPSTREAM_ERROR
            }
            Err(_) => outcome::REFUSED,
        };
        self.metrics
            .first_fetch(started.elapsed(), &repo.repo_type, label);
        out
    }

    /// The refusal for a file whose current decision is final and not
    /// published (quarantine is answered by the live gate already).
    async fn refusal(
        &self,
        repo: &Repository,
        package: &str,
        version: &str,
        filename: &str,
    ) -> Result<Option<Error>> {
        let d = self
            .store
            .current_decision_for_file(repo.id, package, version, filename)
            .await?;
        Ok(match d {
            Some(d) if d.state == DecisionState::Rejected => Some(not_found()),
            Some(d) if d.state == DecisionState::AwaitingReview => Some(
                Error::new(
                    RegistryCode::ArtifactAwaitingReview,
                    "the file waits for review",
                )
                .with_detail(json!({ "decision_id": d.id.to_string() })),
            ),
            _ => None,
        })
    }

    async fn first_fetch(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        file: &UpstreamFile,
        range: Option<ByteRange>,
        arrived: tokio::time::Instant,
    ) -> Result<Served> {
        let s = self.settings(repo)?;
        let job = fetch_job(
            repo.id,
            &file.package,
            &file.version,
            &file.filename,
            priority::FIRST_FETCH,
            Source::ProxyFetch.as_str(),
        );
        let key = job.idempotency_key.clone();
        let mut ob = Outbox::new();
        ob.job(job);
        self.store.write_outbox(ob, self.clock.now()).await?;
        (self.notify_jobs)();
        if s.serve_then_scan {
            // Declared fail-open: the bytes go out now; the fetch just
            // queued still takes the file through the gate.
            let (body, length) = self.upstream.get_stream(&file.url).await?;
            return Ok(Served::Upstream { body, length });
        }
        self.lift_pending_scans(repo, file).await?;
        let hold = s.effective_hold(t.as_ref());
        if hold.is_zero() {
            return Err(pending(false, None));
        }
        let Ok(_permit) = self.held.clone().try_acquire_owned() else {
            return Err(pending(false, None));
        };
        let deadline = arrived + hold;
        loop {
            let woken = self.wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            match self
                .lifecycle
                .resolve_download(repo, &file.package, &file.version, &file.filename, range)
                .await
            {
                Ok(dl) => return Ok(Served::Blob(Box::new(dl))),
                Err(e) if e.code != RegistryCode::ArtifactNotFound => return Err(e),
                Err(_) => {}
            }
            let current = self
                .store
                .current_decision_for_file(repo.id, &file.package, &file.version, &file.filename)
                .await?;
            if let Some(r) = self
                .refusal(repo, &file.package, &file.version, &file.filename)
                .await?
            {
                return Err(r);
            }
            if current.is_none()
                && let Some(j) = self.store.job_by_key(kind::PROXY_FETCH, &key).await?
                && j.state == JobState::Dead
            {
                return Err(Error::new(
                    RegistryCode::ProxyUpstreamUnreachable,
                    "fetching the file from the upstream failed",
                )
                .with_detail(json!({
                    "upstream": crate::upstream::redact(&file.url),
                    "last_error": j.last_error,
                })));
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(pending(true, current.map(|d| d.id.to_string())));
            }
            let nap = (deadline - now).min(self.proxy.follow_interval);
            let _ = tokio::time::timeout(nap, woken).await;
        }
    }

    /// A first request for a file pre-scanned at low priority lifts its
    /// scans to first-fetch priority.
    async fn lift_pending_scans(&self, repo: &Repository, file: &UpstreamFile) -> Result<()> {
        let d = self
            .store
            .current_decision_for_file(repo.id, &file.package, &file.version, &file.filename)
            .await?;
        if let Some(d) = d.filter(|d| d.state == DecisionState::Scanning) {
            let a = self
                .store
                .artifact(d.artifact_id)
                .await?
                .ok_or(StoreError::NotFound)?;
            self.lifecycle.lift_scans(&a, priority::FIRST_FETCH).await?;
        }
        Ok(())
    }
}

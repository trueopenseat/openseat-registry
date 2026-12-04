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
use crate::upstream::{file_url_allowed, resolve, unreachable};
use crate::{Repos, Served};
use registry_blob::ByteRange;
use registry_lifecycle::Source;
use registry_store::kinds::{fetch_job, seed_job, seed_package_job};
use registry_store::{
    Job, NewEvent, ObservedFile, Outbox, Repository, Seed, SeedItem, SeedOutcome, SeedProgress,
    Store, StoreError, UpstreamFile,
};
use registry_types::event::{kind, priority};
use registry_types::id::{RepoId, RowId};
use registry_types::{
    DecisionState, Digest, Error, JobState, Millis, Principal, RegistryCode, RepoKind, Result,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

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
    /// The shortest metadata refresh and sync cadence a repository may
    /// set (`[proxy]`; F22): shorter ones are refused, never clamped.
    pub min_metadata_refresh: Duration,
    pub min_sync: Duration,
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
            min_metadata_refresh: Duration::from_secs(60),
            min_sync: Duration::from_secs(3600),
        }
    }
}

/// A repository type's proxy timings in this installation (config
/// `[<type>.proxy]`, E07 R4): each proxy repository of the type may set
/// its own (`proxy.metadata_refresh`, `proxy.sync`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeProxyTimings {
    /// Upstream package metadata older than this is read again when its
    /// document or a file of it is requested.
    pub metadata_refresh: Duration,
    /// Every observed package is read again this often without a request.
    pub sync: Duration,
}

/// The shortest gap between two upstream reads of one package caused by
/// requests for files it does not list (found upstream or not).
const MIN_REFRESH_GAP: Duration = Duration::from_secs(2);

/// Upstream metadata reads in progress on this process, one per (repo,
/// package): every request that needs one waits on the same read.
pub(crate) type Refreshes =
    Arc<Mutex<HashMap<(RepoId, String), watch::Receiver<Option<Result<bool>>>>>>;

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

/// A seed as `getSeed` reports it.
#[derive(Clone, Debug, PartialEq)]
pub struct SeedStatus {
    pub seed: Seed,
    /// `queued` (its packages are not listed yet), `running`, `done` or
    /// `failed` (its list could not be read).
    pub state: &'static str,
    pub progress: SeedProgress,
    /// Why it failed.
    pub error: Option<String>,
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

fn ms(d: Duration) -> Millis {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

fn seed_payload(job: &Job) -> Result<(RowId, Option<i64>)> {
    let bad = || Error::new(RegistryCode::RequestInvalid, "seed job payload");
    let id = job
        .payload
        .get("seed_id")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .ok_or_else(bad)?;
    Ok((id, job.payload.get("idx").and_then(Value::as_i64)))
}

impl<S: Store + Send + Sync> Repos<S> {
    /// `Retry-After` seconds of `proxy.first_fetch_pending`.
    pub fn retry_after_secs(&self) -> u64 {
        self.proxy.retry_after.as_secs().max(1)
    }

    fn settings(&self, repo: &Repository) -> Result<RepoSettings> {
        RepoSettings::parse(repo.kind, &repo.config)
    }

    /// A proxy's metadata refresh interval and, when it has one, its sync
    /// cadence: the repository's own, else its type's installation
    /// default, else (refresh only) [`ProxyConfig::metadata_ttl`].
    /// Refuses a repository's own metadata refresh or sync cadence below
    /// this installation's minimums (F22): an upstream is not to be read
    /// every second because one repository says so.
    pub fn check_proxy_timings(&self, s: &RepoSettings) -> Result<()> {
        for (field, set, min) in [
            (
                "metadata_refresh",
                s.metadata_refresh,
                self.proxy.min_metadata_refresh,
            ),
            ("sync", s.sync, self.proxy.min_sync),
        ] {
            if set.is_some_and(|d| d < min) {
                return Err(
                    Error::new(RegistryCode::RequestInvalid, "the request is not valid")
                        .with_detail(json!({
                            "field": format!("config.proxy.{field}"),
                            "problem": format!(
                                "at least {} (this installation's [proxy] min_{field})",
                                registry_types::time::format_duration(min)
                            ),
                        })),
                );
            }
        }
        Ok(())
    }

    pub fn proxy_timings(&self, repo: &Repository) -> (Duration, Option<Duration>) {
        let s = self.settings(repo).unwrap_or_default();
        let t = self.type_proxy.get(&repo.repo_type);
        (
            s.metadata_refresh
                .or(t.map(|t| t.metadata_refresh))
                .unwrap_or(self.proxy.metadata_ttl),
            s.sync.or(t.map(|t| t.sync)),
        )
    }

    /// The `proxy.sync` jobs due now, one per proxy repository whose sync
    /// cadence passed since this process last queued one (the scheduler's
    /// housekeeping; a new scheduler queues each once at its start, which
    /// re-reads only packages whose metadata is older than the cadence).
    /// A job counts as queued only once [`Repos::syncs_queued`] records
    /// it, after its outbox write: a failed write leaves it due.
    pub async fn due_syncs(&self) -> Result<Vec<(RepoId, registry_store::NewJob)>> {
        let now = std::time::Instant::now();
        let mut out = Vec::new();
        let proxies = self.all_repositories(|r| r.kind == RepoKind::Proxy).await?;
        let mut last = self.last_sync.lock().unwrap_or_else(|e| e.into_inner());
        // Forget repositories that are gone.
        last.retain(|id, _| proxies.iter().any(|r| r.id == *id));
        for repo in proxies {
            let (_, Some(sync)) = self.proxy_timings(&repo) else {
                continue;
            };
            if last
                .get(&repo.id)
                .is_some_and(|at| now.duration_since(*at) < sync)
            {
                continue;
            }
            out.push((repo.id, registry_store::kinds::proxy_sync_job(repo.id)));
        }
        Ok(out)
    }

    /// Records that the syncs of `ids` were queued now.
    pub fn syncs_queued(&self, ids: &[RepoId]) {
        let now = std::time::Instant::now();
        let mut last = self.last_sync.lock().unwrap_or_else(|e| e.into_inner());
        for id in ids {
            last.insert(*id, now);
        }
    }

    /// The `proxy.sync` handler: every package the proxy observed upstream
    /// whose metadata is older than its sync cadence is read again (the
    /// read re-renders it). A package that fails is logged and left to the
    /// next sync; the job fails only when the store does.
    pub async fn sync_repo(&self, job: &Job) -> Result<Outbox> {
        let repo_id: Option<RepoId> = job
            .payload
            .get("repo_id")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok());
        let Some(repo) = (match repo_id {
            Some(id) => self.store.repository(id).await?,
            None => None,
        }) else {
            return Ok(Outbox::new());
        };
        let (_, Some(sync)) = self.proxy_timings(&repo) else {
            return Ok(Outbox::new());
        };
        if repo.kind != RepoKind::Proxy {
            return Ok(Outbox::new());
        }
        // A repository that takes no writes, or a disabled organisation's,
        // reads nothing upstream on its own.
        let org_disabled = self
            .store
            .org(repo.org_id)
            .await?
            .is_none_or(|o| o.state == registry_types::OrgState::Disabled);
        if repo.state != registry_types::RepoState::Active || org_disabled {
            return Ok(Outbox::new());
        }
        let mut after: Option<String> = None;
        loop {
            let page = self
                .store
                .upstream_packages(repo.id, after.as_deref(), 500)
                .await?;
            let Some(last) = page.last().cloned() else {
                break;
            };
            for package in page {
                if self.checked_within(&repo, &package, sync).await? {
                    continue;
                }
                if let Err(e) = self.refresh_package(&repo, &package).await {
                    tracing::warn!(repo = %repo.id, package, error = %e, "upstream sync of a package failed");
                }
            }
            after = Some(last);
        }
        Ok(Outbox::new())
    }

    /// Fetches one package's upstream document and records what it lists
    /// (nothing, when the upstream has no such package), with a re-render
    /// of the package and the root in the same commit. Either way the
    /// package counts as checked now. `false` when the upstream has no
    /// such package, or lists no file of it.
    pub async fn refresh_package(&self, repo: &Repository, package: &str) -> Result<bool> {
        let s = self.settings(repo)?;
        let t = self.repo_type(repo)?;
        let codec = codec(&t)?;
        let base = s
            .upstream_url
            .as_deref()
            .ok_or_else(|| kind_mismatch(repo))?;
        let url = codec.package_url(base, package);
        let files: Vec<ObservedFile> = match self
            .upstream
            .get_doc(base, &url, self.proxy.max_doc, codec.accept())
            .await?
        {
            None => Vec::new(),
            Some(body) => codec
                .parse_package(package, &body)
                .map_err(|e| unreachable(&url, format!("{}: {}", e.code, e.message)))?
                .into_iter()
                .filter(|e| {
                    let ok = file_url_allowed(base, &resolve(&url, &e.url));
                    if !ok {
                        tracing::warn!(
                            repo = %repo.id,
                            package,
                            file = %e.filename,
                            "an upstream file URL off the upstream's origin was ignored"
                        );
                    }
                    ok
                })
                .map(|e| ObservedFile {
                    url: resolve(&url, &e.url),
                    version: e.version,
                    filename: e.filename,
                    upstream_sha256: e
                        .sha256
                        .map(|h| h.to_ascii_lowercase())
                        .filter(|h| Digest::from_hex(h).is_some()),
                    meta: registry_store::UpstreamMeta {
                        size: e.size.and_then(|n| i64::try_from(n).ok()),
                        yanked: e.yanked,
                        upload_time: e.upload_time,
                        prerelease: e.prerelease,
                        facts_extra: e.facts_extra,
                    },
                })
                .collect(),
        };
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

    /// The package's metadata read, shared with every other request of
    /// this process that needs it now. It runs on a task of its own, so a
    /// caller that stops waiting (its hold ran out) does not stop it.
    fn refresh_shared(
        &self,
        repo: &Repository,
        package: &str,
    ) -> watch::Receiver<Option<Result<bool>>> {
        let key = (repo.id, package.to_owned());
        let mut running = self.refreshes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rx) = running.get(&key) {
            return rx.clone();
        }
        let (tx, rx) = watch::channel(None);
        running.insert(key.clone(), rx.clone());
        drop(running);
        let this = self.clone();
        let repo = repo.clone();
        tokio::spawn(async move {
            let out = this.refresh_package(&repo, &key.1).await;
            this.refreshes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            let _ = tx.send(Some(out));
        });
        rx
    }

    /// Waits for a shared metadata read, until `deadline` when one is
    /// given (`None` once it passed).
    async fn await_refresh(
        mut rx: watch::Receiver<Option<Result<bool>>>,
        deadline: Option<Instant>,
    ) -> Option<Result<bool>> {
        let wait = async move {
            match rx.wait_for(Option::is_some).await {
                Ok(v) => v.clone().unwrap_or(Ok(false)),
                Err(_) => Err(Error::new(
                    RegistryCode::ProxyUpstreamUnreachable,
                    "the upstream metadata read stopped",
                )),
            }
        };
        match deadline {
            None => Some(wait.await),
            Some(d) => tokio::time::timeout_at(d, wait).await.ok(),
        }
    }

    /// Whether the package was asked upstream less than `gap` ago (found
    /// or not).
    async fn checked_within(
        &self,
        repo: &Repository,
        package: &str,
        gap: Duration,
    ) -> Result<bool> {
        let at = self.store.upstream_checked_at(repo.id, package).await?;
        Ok(at.is_some_and(|at| self.clock.now().saturating_sub(at) < ms(gap)))
    }

    /// The package's observations, refreshed when it was never asked
    /// upstream or last asked more than `metadata_ttl` ago (found or not);
    /// `true` with them when they were refreshed. A failed refresh falls
    /// back to what is known.
    pub(crate) async fn observed(
        &self,
        repo: &Repository,
        package: &str,
    ) -> Result<(Vec<UpstreamFile>, bool)> {
        let known = self.store.upstream_files(repo.id, package).await?;
        let (ttl, _) = self.proxy_timings(repo);
        if self.checked_within(repo, package, ttl).await? {
            return Ok((known, false));
        }
        match Self::await_refresh(self.refresh_shared(repo, package), None).await {
            Some(Ok(_)) => Ok((self.store.upstream_files(repo.id, package).await?, true)),
            Some(Err(e)) if !known.is_empty() => {
                tracing::warn!(repo = %repo.id, package, error = %e, "upstream refresh failed; serving what is known");
                Ok((known, false))
            }
            Some(Err(e)) => Err(e),
            None => Ok((known, false)),
        }
    }

    /// Before a proxy's package document is served: bring its upstream
    /// observations up to date and, when they were read again, render it,
    /// so the first read finds it. Unknown upstream → `request.not_found`
    /// (no document).
    pub async fn prepare_proxy_index(&self, repo: &Repository, package: &str) -> Result<()> {
        let t = self.repo_type(repo)?;
        let package = t
            .normalise_name(package)
            .map_err(|_| Error::new(RegistryCode::RequestNotFound, "no such index document"))?;
        let (files, refreshed) = self.observed(repo, &package).await?;
        // A request that found the observations fresh because another one
        // just read them may come before that one's render is stored (a
        // large project renders for seconds): it renders too, rather than
        // serve no document (story 7.1 review, found by F25).
        let missing = !refreshed && !files.is_empty() && {
            let mut missing = false;
            for (key, variant) in t.package_doc_keys(&package) {
                if self
                    .store
                    .index_doc(repo.id, &key, &variant)
                    .await?
                    .is_none()
                {
                    missing = true;
                    break;
                }
            }
            missing
        };
        if refreshed || missing {
            self.render_docs(repo, Some(&package)).await?;
        }
        Ok(())
    }

    /// After a proxy's package document was asked for: queue low-priority
    /// fetch-and-scan of its newest `prescan_versions` versions not yet
    /// decided (AD-38; spine OQ-19 depth). A file whose fetch is dead is
    /// left to a first request to try again.
    pub async fn prescan(&self, repo: &Repository, package: &str) -> Result<u64> {
        let t = self.repo_type(repo)?;
        let Ok(package) = t.normalise_name(package) else {
            return Ok(0);
        };
        let files = self.store.upstream_files(repo.id, &package).await?;
        let picked = self.newest(&t, &files, self.proxy.prescan_versions);
        let (ob, n, _) = self
            .plan_fetches(repo, &picked, priority::PRESCAN, Source::Prescan, true)
            .await?;
        if n > 0 {
            self.store.write_outbox(ob, self.clock.now()).await?;
            (self.notify_jobs)();
        }
        Ok(n)
    }

    /// The files of the `n` newest versions, by the type's version order,
    /// among what an installer takes by default (F28): never a file the
    /// upstream yanked, and a pre-release only when the package has no
    /// other version.
    fn newest<'a>(
        &self,
        t: &Arc<dyn RepoType>,
        files: &'a [UpstreamFile],
        n: usize,
    ) -> Vec<&'a UpstreamFile> {
        let Some(codec) = t.upstream() else {
            return Vec::new();
        };
        let listed: Vec<&UpstreamFile> = files.iter().filter(|f| f.meta.yanked.is_none()).collect();
        let finals: Vec<&UpstreamFile> = listed
            .iter()
            .copied()
            .filter(|f| !f.meta.prerelease)
            .collect();
        let files = if finals.is_empty() { listed } else { finals };
        let mut versions: Vec<&str> = files.iter().map(|f| f.version.as_str()).collect();
        versions.sort_by(|a, b| codec.version_order(b, a));
        versions.dedup();
        versions.truncate(n);
        files
            .into_iter()
            .filter(|f| versions.contains(&f.version.as_str()))
            .collect()
    }

    /// A fetch for each file without a decision (unless `skip_dead` and
    /// its fetch is dead): the outbox, how many it queues, and how many
    /// were decided already.
    async fn plan_fetches(
        &self,
        repo: &Repository,
        files: &[&UpstreamFile],
        prio: i64,
        source: Source,
        skip_dead: bool,
    ) -> Result<(Outbox, u64, u64)> {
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
            let job = fetch_job(
                repo.id,
                &f.package,
                &f.version,
                &f.filename,
                prio,
                source.as_str(),
            );
            if skip_dead
                && self
                    .store
                    .job_by_key(kind::PROXY_FETCH, &job.idempotency_key)
                    .await?
                    .is_some_and(|j| j.state == JobState::Dead)
            {
                continue;
            }
            ob.job(job);
        }
        let n = u64::try_from(ob.jobs.len()).unwrap_or(u64::MAX);
        Ok((ob, n, known))
    }

    /// `POST …/seed` (api-v1 `seedRepo`): records a seed of the listed
    /// packages (each at its given version, else its newest
    /// `prescan_versions`), or of the upstream's top `top`, and queues its
    /// planning; the work runs as jobs (`proxy.seed`, then one
    /// `proxy.seed_package` per package), followed through
    /// [`Repos::seed_status`].
    pub async fn start_seed(
        &self,
        p: &Principal,
        repo: &Repository,
        packages: Vec<SeedPackage>,
        top: Option<u32>,
    ) -> Result<Seed> {
        if repo.kind != RepoKind::Proxy {
            return Err(kind_mismatch(repo));
        }
        if let Some(n) = top {
            let s = self.settings(repo)?;
            let t = self.repo_type(repo)?;
            let base = s
                .upstream_url
                .as_deref()
                .ok_or_else(|| kind_mismatch(repo))?;
            if codec(&t)?.top_url(base, n).is_none() {
                return Err(Error::new(
                    RegistryCode::RequestInvalid,
                    "this repository type's upstream has no top list",
                )
                .with_detail(json!({ "field": "top", "problem": "not supported by the type" })));
            }
        }
        let request = match top {
            Some(n) => json!({ "top": n }),
            None => json!({
                "packages": packages
                    .iter()
                    .map(|p| json!({ "name": p.name, "version": p.version }))
                    .collect::<Vec<_>>(),
            }),
        };
        let now = self.clock.now();
        let seed = Seed {
            id: RowId::new(),
            created_at: now,
            updated_at: now,
            repo_id: repo.id,
            request,
            planned: false,
            total: 0,
        };
        let mut ob = Outbox::new();
        ob.event(
            NewEvent::new(
                registry_types::event::SEED_STARTED,
                p,
                registry_types::event::subject::SEED,
                seed.id,
                json!({
                    "seed_id": seed.id.to_string(),
                    "top": top,
                    "packages": top.is_none().then_some(packages.len()),
                }),
            )
            .repo(repo.org_id, repo.id),
        );
        ob.job(seed_job(repo.id, seed.id));
        self.store.insert_seed(&seed, ob, now).await?;
        (self.notify_jobs)();
        Ok(seed)
    }

    /// The `proxy.seed` handler: reads the top list when the seed asks for
    /// one (an upstream failure fails the job, retried), then lists the
    /// seed's packages with one `proxy.seed_package` job each.
    pub async fn plan_seed(&self, job: &Job) -> Result<Outbox> {
        let (id, _) = seed_payload(job)?;
        let Some(seed) = self.store.seed(id).await? else {
            return Ok(Outbox::new());
        };
        if seed.planned {
            return Ok(Outbox::new());
        }
        let Some(repo) = self.store.repository(seed.repo_id).await? else {
            return Ok(Outbox::new());
        };
        let mut list: Vec<SeedPackage> = Vec::new();
        if let Some(n) = seed.request.get("top").and_then(Value::as_u64) {
            let n = u32::try_from(n).unwrap_or(u32::MAX);
            let s = self.settings(&repo)?;
            let t = self.repo_type(&repo)?;
            let codec = codec(&t)?;
            let base = s
                .upstream_url
                .as_deref()
                .ok_or_else(|| kind_mismatch(&repo))?;
            let url = codec.top_url(base, n).ok_or_else(|| {
                Error::new(
                    RegistryCode::RequestInvalid,
                    "this repository type's upstream has no top list",
                )
            })?;
            let body = self
                .upstream
                .get_doc(base, &url, self.proxy.max_doc, codec.accept())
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
        for p in seed
            .request
            .get("packages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(name) = p.get("name").and_then(Value::as_str) {
                list.push(SeedPackage {
                    name: name.to_owned(),
                    version: p.get("version").and_then(Value::as_str).map(str::to_owned),
                });
            }
        }
        let mut ob = Outbox::new();
        let items: Vec<SeedItem> = list
            .into_iter()
            .enumerate()
            .map(|(i, p)| {
                let idx = i64::try_from(i).unwrap_or(i64::MAX);
                let job = seed_package_job(repo.id, seed.id, idx);
                let item = SeedItem {
                    idx,
                    label: match &p.version {
                        Some(v) => format!("{}=={v}", p.name),
                        None => p.name.clone(),
                    },
                    package: p.name,
                    version: p.version,
                    job_key: job.idempotency_key.clone(),
                };
                ob.job(job);
                item
            })
            .collect();
        if self
            .store
            .plan_seed(seed.id, &items, ob, self.clock.now())
            .await?
        {
            (self.notify_jobs)();
        }
        Ok(Outbox::new())
    }

    /// The `proxy.seed_package` handler: the same fetch-and-scan a pre-scan
    /// queues, for one package of a seed (its given version, else its
    /// newest `prescan_versions`); a package the upstream does not have,
    /// or cannot tell about, is `unknown`.
    pub async fn seed_package(&self, job: &Job) -> Result<Outbox> {
        let (id, idx) = seed_payload(job)?;
        let idx =
            idx.ok_or_else(|| Error::new(RegistryCode::RequestInvalid, "seed job payload"))?;
        let (Some(seed), Some(item)) = (
            self.store.seed(id).await?,
            self.store.seed_item(id, idx).await?,
        ) else {
            return Ok(Outbox::new());
        };
        let unknown = SeedOutcome {
            unknown: true,
            ..SeedOutcome::default()
        };
        let repo = self
            .store
            .repository(seed.repo_id)
            .await?
            .filter(|r| r.kind == RepoKind::Proxy);
        let (outcome, ob) = match repo {
            None => (unknown, Outbox::new()),
            Some(repo) => self.seed_one(&repo, &item).await?,
        };
        self.store
            .finish_seed_item(seed.id, idx, outcome, ob, self.clock.now())
            .await?;
        (self.notify_jobs)();
        Ok(Outbox::new())
    }

    async fn seed_one(&self, repo: &Repository, item: &SeedItem) -> Result<(SeedOutcome, Outbox)> {
        let unknown = SeedOutcome {
            unknown: true,
            ..SeedOutcome::default()
        };
        let t = self.repo_type(repo)?;
        let Ok(name) = t.normalise_name(&item.package) else {
            return Ok((unknown, Outbox::new()));
        };
        match self.refresh_package(repo, &name).await {
            Ok(true) => {}
            Ok(false) => return Ok((unknown, Outbox::new())),
            Err(e) => {
                tracing::warn!(package = %name, error = %e, "seed: upstream metadata failed");
                return Ok((unknown, Outbox::new()));
            }
        }
        let files = self.store.upstream_files(repo.id, &name).await?;
        let picked: Vec<&UpstreamFile> = match &item.version {
            Some(v) => files.iter().filter(|f| &f.version == v).collect(),
            None => self.newest(&t, &files, self.proxy.prescan_versions.max(1)),
        };
        if picked.is_empty() {
            return Ok((unknown, Outbox::new()));
        }
        let (ob, n, known) = self
            .plan_fetches(repo, &picked, priority::PRESCAN, Source::Seed, false)
            .await?;
        Ok((
            SeedOutcome {
                enqueued: i64::try_from(n).unwrap_or(i64::MAX),
                already_known: i64::try_from(known).unwrap_or(i64::MAX),
                unknown: false,
            },
            ob,
        ))
    }

    /// A seed of `repo` and how far it got (api-v1 `getSeed`).
    pub async fn seed_status(&self, repo: &Repository, id: RowId) -> Result<Option<SeedStatus>> {
        let Some(seed) = self.store.seed(id).await?.filter(|s| s.repo_id == repo.id) else {
            return Ok(None);
        };
        let progress = self.store.seed_progress(id).await?;
        let (state, error) = if seed.planned {
            let state = if progress.processed >= seed.total {
                "done"
            } else {
                "running"
            };
            (state, None)
        } else {
            match self
                .store
                .job_by_key(kind::PROXY_SEED, &seed_job(repo.id, id).idempotency_key)
                .await?
            {
                Some(j) if j.state == JobState::Dead => ("failed", j.last_error),
                _ => ("queued", None),
            }
        };
        Ok(Some(SeedStatus {
            seed,
            state,
            progress,
            error,
        }))
    }

    /// The `proxy.fetch` handler: GET the upstream file, stage and hash it
    /// (checked against the digest the upstream announced), let the type
    /// validate it, stage its decision and move it to scanning, with scans
    /// at the fetch's priority (as it is now: a first request may have
    /// lifted it since this run was leased). A refusal by the type or a
    /// file claimed by other bytes is recorded and ends the job; upstream
    /// failures fail it (retried with backoff, `dead` after
    /// `max_attempts`), and so does a file the upstream no longer lists.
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
        let t = self.repo_type(&repo)?;
        let base = self.settings(&repo)?.upstream_url.unwrap_or_default();
        let (body, _) = self.upstream.get_stream(&base, &file.url).await?;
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
        // The priority now, not at lease time: a first request that came
        // while this ran lifted the job to 0, and its scans follow.
        let prio = self
            .store
            .job(job.id)
            .await?
            .map_or(job.priority, |j| j.priority.min(job.priority));
        let done = self
            .ingest(
                &Principal::scheduler(),
                &repo,
                &t,
                &blob,
                (&package, &version, &filename),
                source,
                prio,
                false,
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
    /// The hold runs from the request's arrival, upstream metadata reads
    /// included, so a client never waits longer than the hold.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn proxy_download(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        package: &str,
        version: &str,
        filename: &str,
        range: Option<ByteRange>,
        head: bool,
    ) -> Result<Served> {
        let arrived = Instant::now();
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
        let s = self.settings(repo)?;
        let deadline = arrived + s.effective_hold(t.as_ref());
        let out = match self
            .store
            .upstream_file(repo.id, package, version, filename)
            .await?
        {
            Some(file) => {
                self.first_fetch(repo, &s, &file, range, head, deadline)
                    .await
            }
            None => {
                // Not seen (yet): read the package's upstream document
                // now, since a new version may be there, unless it was read
                // moments ago (requests for absent files, of known
                // packages or not, do not each reach the upstream).
                if !self.checked_within(repo, package, MIN_REFRESH_GAP).await? {
                    let read = self.refresh_shared(repo, package);
                    match Self::await_refresh(read.clone(), Some(deadline)).await {
                        Some(r) => {
                            r?;
                        }
                        None => {
                            // The hold ran out first: the read goes on, and
                            // queues the file's fetch if it lists the file.
                            self.fetch_when_listed(repo, read, (package, version, filename));
                            let out = Err(pending(false, None));
                            self.record_first_fetch(repo, arrived, &out);
                            return out;
                        }
                    }
                }
                match self
                    .store
                    .upstream_file(repo.id, package, version, filename)
                    .await?
                {
                    Some(file) => {
                        self.first_fetch(repo, &s, &file, range, head, deadline)
                            .await
                    }
                    None => return Err(not_found()),
                }
            }
        };
        self.record_first_fetch(repo, arrived, &out);
        out
    }

    /// `registry.first_fetch.duration`, from the request's arrival.
    fn record_first_fetch(&self, repo: &Repository, arrived: Instant, out: &Result<Served>) {
        let label = match out {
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
            .first_fetch(arrived.elapsed(), &repo.repo_type, label);
    }

    /// After a hold ran out during the metadata read: once the read is
    /// done, queue the file's first fetch if the upstream lists it, as the
    /// request would have.
    fn fetch_when_listed(
        &self,
        repo: &Repository,
        read: watch::Receiver<Option<Result<bool>>>,
        (package, version, filename): (&str, &str, &str),
    ) {
        let this = self.clone();
        let repo = repo.clone();
        let (package, version, filename) =
            (package.to_owned(), version.to_owned(), filename.to_owned());
        tokio::spawn(async move {
            if !matches!(Self::await_refresh(read, None).await, Some(Ok(true))) {
                return;
            }
            let listed = this
                .store
                .upstream_file(repo.id, &package, &version, &filename)
                .await;
            if let Ok(Some(f)) = listed {
                let mut ob = Outbox::new();
                ob.job(fetch_job(
                    repo.id,
                    &f.package,
                    &f.version,
                    &f.filename,
                    priority::FIRST_FETCH,
                    Source::ProxyFetch.as_str(),
                ));
                if this.store.write_outbox(ob, this.clock.now()).await.is_ok() {
                    (this.notify_jobs)();
                }
            }
        });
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
        s: &RepoSettings,
        file: &UpstreamFile,
        range: Option<ByteRange>,
        head: bool,
        deadline: Instant,
    ) -> Result<Served> {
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
            // queued still takes the file through the gate. A HEAD needs
            // no bytes, so it costs the upstream nothing.
            let digest = file.upstream_sha256.as_deref().and_then(Digest::from_hex);
            if head {
                return Ok(Served::Upstream {
                    body: registry_blob::bytes_stream(bytes::Bytes::new()),
                    length: None,
                    repo_id: repo.id,
                    digest,
                });
            }
            let base = s.upstream_url.clone().unwrap_or_default();
            let (body, length) = self.upstream.get_stream(&base, &file.url).await?;
            // Bytes that are not what the upstream announced are cut off
            // before their end, as the gate's own fetch would refuse them.
            let body = match digest {
                Some(expect) => registry_blob::verify_digest(body, expect),
                None => body,
            };
            return Ok(Served::Upstream {
                body,
                length,
                repo_id: repo.id,
                digest,
            });
        }
        let mut lifted = self.lift_pending_scans(repo, file).await?;
        if deadline <= Instant::now() {
            return Err(pending(false, None));
        }
        let Ok(_permit) = self.held.clone().try_acquire_owned() else {
            return Err(pending(false, None));
        };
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
            // A pre-scan fetch already running when this request came
            // creates its scans at its own priority: lift them once they
            // are there.
            if !lifted
                && current
                    .as_ref()
                    .is_some_and(|d| d.state == DecisionState::Scanning)
            {
                lifted = self.lift_pending_scans(repo, file).await?;
            }
            if current.is_none() {
                if self
                    .store
                    .upstream_file(repo.id, &file.package, &file.version, &file.filename)
                    .await?
                    .is_none()
                {
                    // The upstream stopped listing the file meanwhile.
                    return Err(not_found());
                }
                if let Some(j) = self.store.job_by_key(kind::PROXY_FETCH, &key).await?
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
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(pending(true, current.map(|d| d.id.to_string())));
            }
            let nap = (deadline - now).min(self.proxy.follow_interval);
            let _ = tokio::time::timeout(nap, woken).await;
        }
    }

    /// A first request for a file pre-scanned at low priority lifts its
    /// scans to first-fetch priority; `true` once there were scans to
    /// lift (the decision is scanning).
    async fn lift_pending_scans(&self, repo: &Repository, file: &UpstreamFile) -> Result<bool> {
        let d = self
            .store
            .current_decision_for_file(repo.id, &file.package, &file.version, &file.filename)
            .await?;
        let Some(d) = d.filter(|d| d.state == DecisionState::Scanning) else {
            return Ok(false);
        };
        let a = self
            .store
            .artifact(d.artifact_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        self.lifecycle
            .lift_scans(repo, &a, priority::FIRST_FETCH)
            .await?;
        Ok(true)
    }
}

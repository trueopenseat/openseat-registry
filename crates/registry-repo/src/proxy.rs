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
use crate::texts::Kept;
use crate::types::{IndexPackage, RepoType, UpstreamCodec, UpstreamEntry};
use crate::upstream::{file_url_allowed, resolve, same_origin, unreachable};
use crate::{Repos, Served, Uploaded};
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
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// A repository type's proxy timings (story 5.1; config-schema.json
/// `[<type>.proxy]`), which its repositories may override
/// (`config.proxy.metadata_refresh`, `config.proxy.sync`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeTimings {
    /// Upstream metadata older than this is read again when a request
    /// needs it.
    pub metadata_refresh: Duration,
    /// How often the scheduler reads the upstream's index with nobody
    /// asking (types whose upstream has one).
    pub sync: Duration,
    /// The operator's top list (one name per line, most installed first)
    /// for an upstream that publishes none (story 5.1 review F27: cran).
    pub top_list: Option<std::path::PathBuf>,
}

/// Proxy limits and timings (config-schema.json `[first_fetch]`,
/// `[events]`).
#[derive(Clone, Debug)]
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
    /// The most files one package may have upstream (`[limits]
    /// max_upstream_files`): each takes about 10 KB while the package is
    /// read and rendered.
    pub max_files: usize,
    /// How much an upstream index may say, for a type that bounds it, in
    /// bytes: what its entries come to in the store (`[proxy]
    /// max_index`; Julia).
    pub max_index: u64,
    /// How long the documents of such an index may take to arrive, all
    /// together: no other of its kind is read meanwhile (`[proxy]
    /// index_timeout`).
    pub index_timeout: Duration,
    /// The shortest metadata refresh and sync cadence a repository may
    /// set (`[proxy]`; F22): shorter ones are refused, never clamped.
    pub min_metadata_refresh: Duration,
    pub min_sync: Duration,
    /// Per repository type timings (`[cran.proxy]`, `[pypi.proxy]`); a
    /// type without an entry refreshes after `metadata_ttl` and is synced
    /// only when a repository sets its own `proxy.sync`.
    pub type_timings: std::collections::BTreeMap<String, TypeTimings>,
}

/// The default of `[limits] max_upstream_files`: four times `ddtrace`, which
/// has 48,000 (December 2026).
pub const DEFAULT_MAX_FILES: usize = 200_000;

/// The default of `[proxy] max_index`.
pub const DEFAULT_MAX_INDEX: u64 = 2 << 30;
/// The default of `[proxy] index_timeout`, and the most it may be: well
/// under what a whole sync may take ([`crate::index_turn::MAX_TURN`]).
pub const DEFAULT_INDEX_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_INDEX_TIMEOUT: Duration = Duration::from_secs(30 * 60);

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            max_held: 256,
            retry_after: Duration::from_secs(5),
            prescan_versions: 1,
            follow_interval: Duration::from_millis(250),
            metadata_ttl: Duration::from_secs(300),
            max_doc: 16 << 20,
            max_files: DEFAULT_MAX_FILES,
            max_index: DEFAULT_MAX_INDEX,
            index_timeout: DEFAULT_INDEX_TIMEOUT,
            min_metadata_refresh: Duration::from_secs(60),
            min_sync: Duration::from_secs(3600),
            type_timings: std::collections::BTreeMap::new(),
        }
    }
}

/// An index sync writes the packages it finds new in transactions of about
/// this many files and at most this many packages (E09 story 3). Every
/// other write of the registry waits while one runs, so a large index is
/// many of them; a package is in one, however many files it has.
const NEW_FILES: usize = 1_000;
const NEW_PACKAGES: usize = 500;

/// The shortest gap between two upstream reads of one package caused by
/// requests for files it does not list (found upstream or not).
const MIN_REFRESH_GAP: Duration = Duration::from_secs(2);

/// The packages of an upstream's indexes, each with the documents that list
/// it, by URL.
type Indexes = std::collections::BTreeMap<String, Vec<(String, Box<dyn IndexPackage>)>>;

/// [`Indexes`] that work off the async runtime can hold on to when its sync
/// is stopped: the turn goes when the last of them does.
struct HeldIndexes {
    packages: Indexes,
    _turn: Option<Arc<crate::index_turn::Turn>>,
}

/// What the indexes list of `names`, from each document that lists it, the
/// URLs resolved against it: a filename once, the first document's. Off the
/// async runtime: a package of many versions takes seconds to make.
async fn listed_files(
    index: &Arc<HeldIndexes>,
    names: Vec<String>,
) -> Result<std::collections::BTreeMap<String, Vec<UpstreamEntry>>> {
    let index = index.clone();
    let made = tokio::task::spawn_blocking(move || {
        let of = |name: &String| {
            let mut seen = std::collections::HashSet::new();
            let mut out = Vec::new();
            for (url, package) in index.packages.get(name).into_iter().flatten() {
                for mut e in package.entries() {
                    if seen.insert(e.filename.clone()) {
                        e.url = resolve(url, &e.url);
                        out.push(e);
                    }
                }
            }
            out
        };
        names
            .into_iter()
            .map(|name| {
                let files = of(&name);
                (name, files)
            })
            .collect()
    });
    made.await.map_err(|e| {
        Error::new(
            RegistryCode::RequestBusy,
            format!("the index was not read: {e}"),
        )
    })
}

/// A new package's rows as they are read back once they are written.
fn as_stored(
    repo: RepoId,
    new: registry_store::NewUpstream,
    now: registry_types::Millis,
) -> crate::parts::Listed {
    let rows = new.files.into_iter().map(|f| registry_store::UpstreamFile {
        id: RowId::new(),
        repo_id: repo,
        package: new.package.clone(),
        version: f.version,
        filename: f.filename,
        url: f.url,
        upstream_sha256: f.upstream_sha256,
        observed_at: now,
        refreshed_at: now,
        meta: f.meta,
        announced: f.announced,
    });
    let rows = rows.collect();
    (new.package, rows)
}

/// [`listed_files`] of one package.
async fn listed_files_of(index: &Arc<HeldIndexes>, name: &str) -> Result<Vec<UpstreamEntry>> {
    let mut files = listed_files(index, vec![name.to_owned()]).await?;
    Ok(files.remove(name).unwrap_or_default())
}

/// An index sync reads what is known, and makes what the index lists, for
/// this many packages at once, or as many as take about this many bytes
/// together ([`group_weight`]); a larger package is alone. (The packages
/// are as many as one transaction writes.)
const GROUP_PACKAGES: usize = NEW_PACKAGES;

/// 32 MiB by default: what a group takes is a multiple of it, and is to
/// fit in the memory an index may take.
pub(crate) fn group_weight(max_index: u64) -> u64 {
    (max_index / 64).clamp(1 << 20, 32 << 20)
}

/// The proxies whose first sync waits here for another process's, or for a
/// lease one left ([`crate::turn`]).
#[derive(Clone, Default)]
pub(crate) struct Elsewhere(Arc<Mutex<std::collections::HashSet<RepoId>>>);

/// Until it is dropped, `repo` is one of them.
struct Waits(Elsewhere, RepoId);

impl Elsewhere {
    fn set(&self) -> std::sync::MutexGuard<'_, std::collections::HashSet<RepoId>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn waits(&self, repo: RepoId) -> Waits {
        self.set().insert(repo);
        Waits(self.clone(), repo)
    }

    fn has(&self, repo: RepoId) -> bool {
        self.set().contains(&repo)
    }
}

impl Drop for Waits {
    fn drop(&mut self) {
        self.0.set().remove(&self.1);
    }
}

/// The packages of `weights` in groups of at most `most`, in name order.
pub(crate) fn groups(
    weights: &std::collections::BTreeMap<String, u64>,
    most: u64,
) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut held = 0u64;
    for (name, weight) in weights {
        let full = held.saturating_add(*weight) > most;
        match out.last_mut() {
            Some(group) if !full && group.len() < GROUP_PACKAGES => {
                group.push(name.clone());
                held += weight;
            }
            _ => {
                out.push(vec![name.clone()]);
                held = *weight;
            }
        }
    }
    out
}

/// Upstream metadata reads in progress on this process, one per (repo,
/// package): every request that needs one waits on the same read.
pub(crate) type Refreshes =
    Arc<Mutex<HashMap<(RepoId, String), watch::Receiver<Option<Result<bool>>>>>>;

/// Per repository on this process: the sync a root pre-scan round last
/// ran for, and the name it stopped at (review F28).
pub(crate) type RootPrescans = Arc<Mutex<HashMap<RepoId, (Option<Millis>, Option<String>)>>>;

/// Per package of [`PRESCANNED_ONCE`] files or more on this process: when its
/// upstream, and its repository's index, was read that it was pre-scanned
/// for (and any package's, while its pre-scan runs).
pub(crate) type Prescans = Arc<Mutex<HashMap<(RepoId, String), (Millis, Option<Millis>)>>>;

/// From how many files a package is pre-scanned once for each read of its
/// upstream.
const PRESCANNED_ONCE: usize = 1_000;

/// The most packages one root pre-scan round looks at (review F28): a hard
/// cap on what a `PACKAGES` read can queue.
pub const ROOT_PRESCAN_CAP: usize = 32;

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

/// `body`, cut off with an error (and `stalled` set) when no chunk comes
/// for `stall` (code review 6.4: a source that sends its headers and
/// then nothing would hold an import for the whole body timeout).
fn stall_guard(
    body: registry_blob::ByteStream,
    stall: Duration,
    stalled: Arc<std::sync::atomic::AtomicBool>,
) -> registry_blob::ByteStream {
    use futures_util::StreamExt;
    Box::pin(futures_util::stream::unfold(Some(body), move |state| {
        let stalled = stalled.clone();
        async move {
            let mut body = state?;
            match tokio::time::timeout(stall, body.next()).await {
                Ok(Some(item)) => Some((item, Some(body))),
                Ok(None) => None,
                Err(_) => {
                    stalled.store(true, std::sync::atomic::Ordering::Relaxed);
                    Some((
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "the upstream sent no byte in time",
                        )),
                        None,
                    ))
                }
            }
        }
    }))
}

/// `stream`, checked by `check` as it goes: the last chunk is held back
/// until the check passes, and the stream ends in an error in its place
/// when it does not, so a client never gets the whole of bytes the check
/// refuses (as [`registry_blob::verify_digest`] does for a digest).
fn checked_stream(
    stream: registry_blob::ByteStream,
    check: Box<dyn crate::types::FetchCheck>,
) -> registry_blob::ByteStream {
    use futures_util::StreamExt;
    struct State {
        inner: registry_blob::ByteStream,
        check: Option<Box<dyn crate::types::FetchCheck>>,
        held: Option<bytes::Bytes>,
    }
    let state = State {
        inner: stream,
        check: Some(check),
        held: None,
    };
    futures_util::stream::unfold(state, |mut st| async move {
        loop {
            st.check.as_ref()?;
            match st.inner.next().await {
                Some(Ok(chunk)) => {
                    if let Some(c) = st.check.as_mut() {
                        c.update(&chunk);
                    }
                    if let Some(prev) = st.held.replace(chunk) {
                        return Some((Ok(prev), st));
                    }
                }
                Some(Err(e)) => {
                    st.check = None;
                    return Some((Err(e), st));
                }
                None => {
                    let c = st.check.take()?;
                    // Either kind of refusal cuts the stream (code review
                    // 9.2 F348).
                    let done =
                        tokio::task::spawn_blocking(move || c.finish().map_err(|r| r.to_string()))
                            .await
                            .unwrap_or_else(|e| Err(e.to_string()));
                    if let Err(why) = done {
                        return Some((Err(std::io::Error::other(why)), st));
                    }
                    let last = st.held.take()?;
                    return Some((Ok(last), st));
                }
            }
        }
    })
    .boxed()
}

/// The name an index sync is recorded under in the upstream checks: no
/// package has it. Its one observed file, of empty version and file name,
/// is the sync record (code review 9.2 F370, F364): `meta.index`, what the
/// codec reported of the upstream's index, and `meta.indexes_listed`.
const SYNC_KEY: &str = "";

/// How old an index sync may be when a package it did not list is asked
/// for (story 5.1 review F3): new upstream packages show up within a
/// minute, and requests for unknown names cost one index read a minute.
const UNLISTED_RESYNC: Duration = Duration::from_secs(60);

/// The names of an operator's top list file, most installed first: one
/// per line, blank lines and `#` comments skipped, a line that is not a
/// name of the type skipped, each name once.
async fn read_top_list(path: &std::path::Path, t: &dyn RepoType) -> Result<Vec<String>> {
    let text = tokio::fs::read_to_string(path).await.map_err(|e| {
        tracing::warn!(path = %path.display(), error = %e, "the top list cannot be read");
        Error::new(
            RegistryCode::RequestInvalid,
            "the configured top list cannot be read",
        )
        .with_detail(json!({ "field": "top", "problem": "top list unreadable" }))
    })?;
    Ok(parse_top_list(&text, |n| t.normalise_name(n).ok()))
}

/// The names of a top list, most downloaded first: one per line, or a CSV
/// export (`package,count`, a cranlogs ranking: story 6.2 review F234)
/// whose first field is the name and whose header row is skipped. Blank
/// lines, `#` comments and names `normalise` refuses are left out.
pub fn parse_top_list(text: &str, normalise: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(',').map(|f| f.trim().trim_matches('"'));
        let name = fields.next().unwrap_or("");
        // A header: its count column is not a number.
        if let Some(count) = fields.next()
            && count.parse::<f64>().is_err()
        {
            continue;
        }
        if let Some(name) = normalise(name)
            && seen.insert(name.clone())
        {
            out.push(name);
        }
    }
    out
}

/// The ranking a top list gives, `None` (rank by downloads instead) when
/// it cannot be read or names nothing (story 6.2 review F234, F235).
fn top_list_ranking(read: Result<Vec<String>>) -> Option<Vec<String>> {
    match read {
        Ok(list) if !list.is_empty() => Some(list),
        Ok(_) => {
            tracing::warn!("the top list names no package; the ranking uses downloads");
            None
        }
        Err(e) => {
            tracing::warn!(code = %e.code, error = %e.message, "the top list cannot be read; the ranking uses downloads");
            None
        }
    }
}

/// An upstream entry as recorded, its URL resolved against `doc_url`.
fn observed(doc_url: &str, e: UpstreamEntry) -> ObservedFile {
    ObservedFile {
        url: resolve(doc_url, &e.url),
        version: e.version,
        filename: e.filename,
        upstream_sha256: e
            .sha256
            .map(|h| h.to_ascii_lowercase())
            .filter(|h| Digest::from_hex(h).is_some()),
        meta: e.meta,
        announced: registry_store::UpstreamMeta {
            size: e.size.and_then(|n| i64::try_from(n).ok()),
            yanked: e.yanked,
            upload_time: e.upload_time,
            prerelease: e.prerelease,
            facts_extra: e.facts_extra,
        },
    }
}

/// A package's files from every document that lists it: a file listed twice
/// keeps its first listing whose URL is allowed.
#[derive(Default)]
struct Merged {
    files: Vec<ObservedFile>,
    seen: std::collections::HashSet<(String, String)>,
}

impl Merged {
    /// Adds what the document at `url` lists. Gives the files whose URL is
    /// off the origin of `base`: they are left out.
    fn add(&mut self, base: &str, url: &str, entries: Vec<UpstreamEntry>) -> Vec<String> {
        let mut refused = Vec::new();
        for e in entries {
            if !file_url_allowed(base, &resolve(url, &e.url)) {
                refused.push(e.filename);
            } else if self.seen.insert((e.version.clone(), e.filename.clone())) {
                self.files.push(observed(url, e));
            }
        }
        refused
    }
}

/// The refusal of a package of more files than `[limits]
/// max_upstream_files`.
fn too_many_files(url: &str, files: usize, most: usize) -> Error {
    let why = format!(
        "the package has {files} files upstream, more than `[limits] max_upstream_files` ({most})"
    );
    let mut e = unreachable(url, &why);
    e.message = why;
    e
}

/// The key of a repository's first placeholder-free root document.
fn root_key<S: Store + Send + Sync>(repos: &Repos<S>, repo: &Repository) -> Result<String> {
    let t = repos.repo_type(repo)?;
    Ok(t.routes()
        .iter()
        .find_map(|r| match &r.kind {
            crate::types::RouteKind::IndexDoc { key } if !key.contains('{') => Some(key.clone()),
            _ => None,
        })
        .unwrap_or_default())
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

/// The facts key (under `facts.extra`) of when a file's version was
/// published, in ms since the epoch (review F35): archive-date imports
/// read it for a version the upstream's index gives no time.
pub const PUBLISHED_FACT: &str = "published_ms";

/// What the full sweep finds of a package ([`Repos::swept_file`]).
#[derive(Clone, Debug, PartialEq)]
pub enum SweptFile {
    /// The upstream lists no version of it now.
    NotListed,
    /// Listed, and nothing here has decided on it: the job that would fetch
    /// it, at pre-scan priority.
    Missing(Box<registry_store::NewJob>),
    /// The current decision of the listed file, in whatever state.
    Held(registry_types::id::DecisionId),
}

impl<S: Store + Send + Sync> Repos<S> {
    /// `Retry-After` seconds of `proxy.first_fetch_pending`.
    pub fn retry_after_secs(&self) -> u64 {
        self.proxy.retry_after.as_secs().max(1)
    }

    fn settings(&self, repo: &Repository) -> Result<RepoSettings> {
        RepoSettings::parse(repo.kind, &repo.config)
    }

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

    /// A proxy's metadata refresh interval and, when it has one, its sync
    /// cadence: the repository's own, else its type's installation
    /// default, else (refresh only) [`ProxyConfig::metadata_ttl`].
    pub fn proxy_timings(&self, repo: &Repository) -> (Duration, Option<Duration>) {
        (self.metadata_refresh(repo), self.upstream_sync(repo))
    }

    /// The `proxy.sync` jobs due now (the scheduler's housekeeping). A
    /// proxy whose upstream has one index (story 5.1) is due when its last
    /// sync, as recorded in the store, is older than its cadence. Any other
    /// proxy with a sync cadence (E07 R4) is due when the cadence passed
    /// since this process last queued its sync (a new scheduler queues
    /// each once at its start, which re-reads only packages whose metadata
    /// is older than the cadence). A job counts as queued only once
    /// [`Repos::syncs_queued`] records it, after its outbox write: a
    /// failed write leaves it due.
    pub async fn due_syncs(&self) -> Result<Vec<(RepoId, registry_store::NewJob)>> {
        let mut out = Vec::new();
        let mut paced = Vec::new();
        let proxies = self.all_repositories(|r| r.kind == RepoKind::Proxy).await?;
        for repo in &proxies {
            let Some(sync) = self.upstream_sync(repo) else {
                continue;
            };
            if self.has_index(repo) {
                if !self.checked_within(repo, SYNC_KEY, sync).await? {
                    out.push((repo.id, registry_store::kinds::proxy_sync_job(repo.id)));
                }
            } else {
                paced.push((repo.id, sync));
            }
        }
        let now = std::time::Instant::now();
        let mut last = self.last_sync.lock().unwrap_or_else(|e| e.into_inner());
        // Forget repositories that are gone.
        last.retain(|id, _| proxies.iter().any(|r| r.id == *id));
        for (id, sync) in paced {
            if last
                .get(&id)
                .is_some_and(|at| now.duration_since(*at) < sync)
            {
                continue;
            }
            out.push((id, registry_store::kinds::proxy_sync_job(id)));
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

    /// A sync of a proxy whose upstream has no index (E07 R4): every
    /// package the proxy observed upstream whose metadata is older than its
    /// sync cadence is read again (the read re-renders it). A package that fails is logged and left to the
    /// next sync; the job fails only when the store does.
    async fn sync_repo(&self, job: &Job) -> Result<Outbox> {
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
        // Story 9.2: files named by the package's name alone (a Julia
        // artifact) are observed as named, once the upstream says it has
        // them (code review 9.2 F345: a name anyone can make up records
        // nothing, and queues no fetch, until the upstream has its file).
        if let Some(entries) = codec.synthesize(base, package) {
            let doc = format!("{base}/");
            let files: Vec<ObservedFile> = entries
                .into_iter()
                .filter(|e| file_url_allowed(base, &resolve(&doc, &e.url)))
                .map(|e| observed(&doc, e))
                .collect();
            for f in &files {
                if !self.upstream.has_file(base, &f.url).await? {
                    return Ok(false);
                }
            }
            let mut ob = Outbox::new();
            ob.job(registry_store::kinds::render_job(repo.id, Some(package)));
            let found = !files.is_empty();
            self.store
                .observe_upstream(repo.id, package, &files, ob, self.clock.now())
                .await?;
            (self.notify_jobs)();
            return Ok(found);
        }
        // An upstream with one index (CRAN `PACKAGES`) is read whole by the
        // repository's sync, once per metadata refresh, never once per
        // package: a package's current files are what the sync recorded.
        // A package the last sync did not list (published upstream since)
        // asks for a sync sooner, at most once a minute per repository.
        let index_urls = codec.index_urls(base);
        if !index_urls.is_empty() {
            let mut gap = self.metadata_refresh(repo);
            if !self.store.has_upstream_files(repo.id, package).await? {
                gap = gap.min(UNLISTED_RESYNC);
            }
            if !self.checked_within(repo, SYNC_KEY, gap).await?
                && let Some(Err(e)) = Self::await_refresh(self.sync_shared(repo), None).await
            {
                tracing::warn!(repo = %repo.id, error = %e, "upstream index sync failed; using what is known");
            }
        }
        // Every document listing the package, merged.
        let mut merged = Merged::default();
        let mut read = 0;
        let most = self.proxy.max_files;
        for url in codec.package_urls(base, package) {
            if index_urls.contains(&url) {
                continue;
            }
            let Some(body) = self
                .upstream
                .get_doc(
                    base,
                    &url,
                    codec.max_doc().unwrap_or(0).max(self.proxy.max_doc),
                    codec.accept(),
                )
                .await?
            else {
                continue;
            };
            read += body.len();
            let room = self.room.take(crate::room::weight(0, body.len())).await;
            // Off the async runtime: a page can be tens of megabytes.
            let (pt, name) = (t.clone(), package.to_owned());
            let parsed = tokio::task::spawn_blocking(move || -> Result<_> {
                let codec = crate::proxy::codec(&pt)?;
                let count = codec.count_files(&body);
                if count > most {
                    return Ok((room, Err(count)));
                }
                let entries = codec.parse_package(&name, &body);
                Ok((room, Ok(entries)))
            })
            .await
            .map_err(|e| unreachable(&url, e))??;
            let (_room, entries) = parsed;
            let entries = entries
                .map_err(|n| too_many_files(&url, n, most))?
                .map_err(|e| unreachable(&url, format!("{}: {}", e.code, e.message)))?;
            for file in merged.add(base, &url, entries) {
                tracing::warn!(
                    repo = %repo.id,
                    package,
                    file = %file,
                    "an upstream file URL off the upstream's origin was ignored"
                );
            }
            if merged.files.len() > most {
                return Err(too_many_files(&url, merged.files.len(), most));
            }
        }
        let files = merged.files;
        let _room = self.room.take(crate::room::weight(files.len(), read)).await;
        let mut ob = Outbox::new();
        ob.job(registry_store::kinds::render_job(repo.id, Some(package)));
        ob.job(registry_store::kinds::render_job(repo.id, None));
        let now = self.clock.now();
        let found = if index_urls.is_empty() {
            self.store
                .observe_upstream(repo.id, package, &files, ob, now)
                .await?;
            !files.is_empty()
        } else {
            // What the sync recorded stays, a sync's that runs right now
            // too; a listing the upstream lost (a 404 or an error page)
            // takes nothing away.
            self.store
                .observe_upstream_added(repo.id, package, &files, ob, now)
                .await?
        };
        (self.notify_jobs)();
        Ok(found)
    }

    /// The operator's top list of the repository's type, if configured.
    fn top_list(&self, repo: &Repository) -> Option<std::path::PathBuf> {
        self.proxy
            .type_timings
            .get(&repo.repo_type)
            .and_then(|t| t.top_list.clone())
    }

    /// How old a proxy's upstream metadata may be before a read asks
    /// again: the repository's `proxy.metadata_refresh`, else its type's
    /// `[<type>.proxy]` default, else `metadata_ttl`.
    pub fn metadata_refresh(&self, repo: &Repository) -> Duration {
        let s = self.settings(repo).unwrap_or_default();
        s.metadata_refresh.unwrap_or_else(|| {
            self.proxy
                .type_timings
                .get(&repo.repo_type)
                .map_or(self.proxy.metadata_ttl, |t| t.metadata_refresh)
        })
    }

    /// How often the scheduler syncs a proxy: the repository's
    /// `proxy.sync`, else its type's `[<type>.proxy]` default; `None` for
    /// a repository that is not a proxy, or that has neither. A sync reads
    /// the upstream's whole index when it has one (story 5.1), else every
    /// observed package again (E07 R4).
    pub fn upstream_sync(&self, repo: &Repository) -> Option<Duration> {
        if repo.kind != RepoKind::Proxy {
            return None;
        }
        let s = self.settings(repo).ok()?;
        s.sync
            .or_else(|| self.proxy.type_timings.get(&repo.repo_type).map(|t| t.sync))
    }

    /// Whether a proxy's upstream has one index its clients read (CRAN
    /// `PACKAGES`; story 5.1): its root reads and syncs read it whole.
    pub fn has_index(&self, repo: &Repository) -> bool {
        if repo.kind != RepoKind::Proxy {
            return false;
        }
        let (Ok(t), Ok(s)) = (self.repo_type(repo), self.settings(repo)) else {
            return false;
        };
        t.upstream()
            .zip(s.upstream_url.as_deref())
            .is_some_and(|(c, base)| !c.index_urls(base).is_empty())
    }

    /// The proxy timings the API reports as `effective` (story 5.1).
    pub fn effective_timings(&self, repo: &Repository) -> Value {
        if repo.kind != RepoKind::Proxy {
            return Value::Null;
        }
        let f = registry_types::time::format_duration;
        json!({
            "metadata_refresh": f(self.metadata_refresh(repo)),
            "sync": self.upstream_sync(repo).map(f),
        })
    }

    /// The sync record of a proxy's last index sync (see [`SYNC_KEY`]).
    pub(crate) async fn sync_record(&self, repo: &Repository) -> Result<Option<Value>> {
        Ok(self
            .store
            .upstream_file(repo.id, SYNC_KEY, "", "")
            .await?
            .map(|f| f.meta))
    }

    /// What a render context carries of a repository's upstream index
    /// ([`crate::types::RenderCtx::upstream_index`]; code review 9.2
    /// F370): for a proxy, what its last sync recorded (`Null` before the
    /// first); `None` for any other repository.
    pub(crate) async fn upstream_index(&self, repo: &Repository) -> Result<Option<Value>> {
        if repo.kind != RepoKind::Proxy {
            return Ok(None);
        }
        Ok(Some(
            self.sync_record(repo)
                .await?
                .map_or(Value::Null, |m| m["index"].clone()),
        ))
    }

    /// Reads the upstream's whole index (CRAN `PACKAGES`) and records
    /// every package whose observations changed, each with a render of its
    /// documents, then the root's render; the sync counts as done now.
    /// `true` when anything changed (story 5.1).
    pub async fn sync_index(&self, repo: &Repository) -> Result<bool> {
        self.sync_index_rendered(repo, true)
            .await
            .map(|(changed, _)| changed)
    }

    /// [`Repos::sync_index`], and whether it rendered the root itself
    /// (the first sync does).
    ///
    /// Only one index of a type that asks for it is held in memory at a
    /// time. While another's is, this waits; or, without `wait` (a caller
    /// that would keep a worker busy with waiting), it ends with
    /// `proxy.first_fetch_pending`.
    async fn sync_index_rendered(&self, repo: &Repository, wait: bool) -> Result<(bool, bool)> {
        if self.synced(repo).await? {
            return self.sync_index_in_turn(repo, None, wait).await;
        }
        // The first sync is one for every node (E09 story 3): another waits
        // for it, and finds it done or takes it up where it was left.
        let turn = {
            let _waits = self.elsewhere.waits(repo.id);
            crate::turn::Turn::take(
                &self.store,
                &self.clock,
                format!("proxy.first_sync:{}", repo.id),
            )
            .await?
        };
        let done = match self.synced(repo).await {
            Ok(false) => self.sync_index_in_turn(repo, Some(&turn), wait).await,
            Ok(true) => Ok((true, true)),
            Err(e) => Err(e),
        };
        turn.end().await;
        done
    }

    /// Whether a sync of the proxy's index ever ended.
    pub(crate) async fn synced(&self, repo: &Repository) -> Result<bool> {
        let at = self.store.upstream_checked_at(repo.id, SYNC_KEY).await?;
        Ok(at.is_some())
    }

    /// The packages of a proxy whose observation a first sync cannot leave
    /// to the root's render, which renders those that never were: one with
    /// documents, of an upstream it had before, or with an open file (its
    /// render can be running now, on what was known before). `None`: every
    /// package, as an import of the repository follows its packages'
    /// render jobs.
    async fn rendered_before(
        &self,
        repo: &Repository,
        t: &dyn crate::types::RepoType,
    ) -> Result<Option<std::collections::BTreeSet<String>>> {
        let any = self.store.snapshot_import_at(repo.id, "9999-12-31").await?;
        if any.is_some() {
            return Ok(None);
        }
        let mut names = self.stored_packages(repo, t).await?;
        names.extend(self.open_names(repo).await?);
        Ok(Some(names))
    }

    /// The renders a virtual over the proxy needs after its first sync: of
    /// each of `listed` that another member has too, since which member's
    /// files it shows may have changed, and of its root, which renders the
    /// packages the virtual did not have.
    async fn virtual_renders(
        &self,
        repo: &Repository,
        listed: &std::collections::BTreeSet<String>,
        ob: &mut Outbox,
    ) -> Result<()> {
        for v in self.store.virtuals_with_member(repo.id).await? {
            let Some(over) = self.store.repository(v).await? else {
                continue;
            };
            let mut shared = std::collections::BTreeSet::new();
            let by_name = !crate::from_members_roots(&over, self.repo_type(&over)?.as_ref());
            for m in self.members(&over).await? {
                if by_name && m.repo.id != repo.id {
                    let theirs = self.package_names(&m.repo).await?;
                    shared.extend(theirs.into_iter().filter(|n| listed.contains(n)));
                }
            }
            for name in shared {
                ob.job(registry_store::kinds::render_job(v, Some(&name)));
            }
            ob.job(registry_store::kinds::render_job(v, None));
        }
        Ok(())
    }

    /// [`Repos::sync_index_as`], for a type that asks for it with the turn
    /// of the one index in memory, taken before the first request. A sync
    /// that has it too long is stopped: what it read, the turn and its
    /// lease go with it.
    async fn sync_index_in_turn(
        &self,
        repo: &Repository,
        turn_of_first: Option<&crate::turn::Turn<S>>,
        wait: bool,
    ) -> Result<(bool, bool)> {
        if !codec(&self.repo_type(repo)?)?.one_index_at_a_time() {
            return self.sync_index_as(repo, turn_of_first, None).await;
        }
        let turn = if wait {
            self.index_turns.take(repo.id).await
        } else {
            let turn = self.index_turns.try_take(repo.id);
            turn.ok_or_else(|| pending(false, None))?
        };
        // Its lease may have run out while it waited here: before the
        // download, not after it.
        if let Some(first) = turn_of_first {
            first.still_held().await?;
        }
        let sync = self.sync_index_as(repo, turn_of_first, Some(Arc::new(turn)));
        let most = self.max_turn;
        tokio::time::timeout(most, sync).await.map_err(|_| {
            tracing::error!(repo = %repo.id, seconds = most.as_secs(), "a sync took too long and was stopped");
            let why = format!("the sync took more than {} s and was stopped", most.as_secs());
            Error::new(RegistryCode::ProxyUpstreamUnreachable, why.clone())
                .with_detail(json!({ "reason": why }))
        })?
    }

    /// The sync itself; `turn_of_first`: none has ended yet, and this is
    /// the turn of who does the first. `turn`: held as long as anything
    /// read of the index is in memory, and until a first sync's packages
    /// and root are rendered, also by what still runs of a sync that is
    /// stopped ([`crate::texts::Texts`]). (Of that one, a document on its
    /// way to the blob store can outlive the turn by its write.)
    async fn sync_index_as(
        &self,
        repo: &Repository,
        turn_of_first: Option<&crate::turn::Turn<S>>,
        turn: Option<Arc<crate::index_turn::Turn>>,
    ) -> Result<(bool, bool)> {
        let first = turn_of_first.is_some();
        // A first sync that lost its turn writes nothing more (E09 story 3):
        // another has merged a newer index, or is at it.
        let still = async || match turn_of_first {
            Some(turn) => turn.still_held().await,
            None => Ok(()),
        };
        let mut phases = crate::phases::Phases::begin("sync", repo.id, &self.blobs);
        let s = self.settings(repo)?;
        let t = self.repo_type(repo)?;
        let codec = codec(&t)?;
        let base = s
            .upstream_url
            .as_deref()
            .ok_or_else(|| kind_mismatch(repo))?;
        let urls = codec.index_urls(base);
        if urls.is_empty() {
            return Err(Error::new(
                RegistryCode::RequestInvalid,
                "this repository type's upstream has no index",
            ));
        }
        // Each index's entries, their URLs resolved against it (story 5.2:
        // a Bioconductor release has one per tree). An index the upstream
        // does not have adds nothing, unless it has none of them.
        let group_weight = group_weight(self.proxy.max_index);
        let until = std::time::Instant::now() + self.proxy.index_timeout;
        let mut index = Indexes::new();
        let mut found = false;
        // The directories of the indexes the upstream lacks this time
        // (review F3): what is known under one stays as it is, as a
        // per-package listing the upstream lost takes nothing away.
        let mut missing: Vec<&str> = Vec::new();
        let max = codec.max_doc().unwrap_or(0).max(self.proxy.max_doc);
        // What the last sync recorded of the index (code review 9.2 F370):
        // the codec refuses an index that is another's than the one the
        // first sync pinned.
        let pinned = self
            .sync_record(repo)
            .await?
            .map(|m| m["index"].clone())
            .filter(|m| !m.is_null());
        let mut reported: Option<Value> = None;
        // How many indexes a redirecting document named, and the ones read
        // (code review 9.2 F364).
        let mut listed: Option<(usize, Vec<String>)> = None;
        let get = async |url: &str| match &turn {
            None => self.upstream.get_doc(base, url, max, codec.accept()).await,
            Some(turn) => {
                let accept = codec.accept();
                let read = self
                    .upstream
                    .get_index(base, url, max, accept, until, turn.clone())
                    .await;
                if read.is_err() && std::time::Instant::now() >= until {
                    let most = self.proxy.index_timeout.as_secs();
                    let why = format!(
                        "the index did not arrive within {most} s (`[proxy] index_timeout` allows more)"
                    );
                    let mut e = unreachable(url, &why);
                    if let Some(d) = e.detail.as_mut() {
                        d["reason"] = json!(why);
                    }
                    return Err(e);
                }
                read
            }
        };
        for url in &urls {
            let Some(body) = get(url).await? else {
                missing.push(url.rsplit_once('/').map_or(url.as_str(), |(dir, _)| dir));
                continue;
            };
            // Story 9.2: a document naming the indexes to read (a Pkg
            // server's `registries`): each is read in its place, on the
            // upstream's own origin only.
            let docs: Vec<(String, Vec<u8>)> = match codec.index_redirects(url, &body) {
                None => vec![(url.clone(), body)],
                Some(redirects) => {
                    drop(body);
                    let mut docs = Vec::new();
                    let read = listed.get_or_insert_with(|| (0, Vec::new()));
                    read.0 += redirects.listed.max(redirects.hrefs.len());
                    for href in redirects.hrefs {
                        let target = resolve(url, &href);
                        if !file_url_allowed(base, &target) || !same_origin(base, &target) {
                            tracing::warn!(repo = %repo.id, "an upstream index named off the upstream's origin was ignored");
                            continue;
                        }
                        let Some(b) = get(&target).await? else {
                            return Err(unreachable(&target, "the index it names is gone"));
                        };
                        read.1.push(crate::upstream::redact(&target));
                        docs.push((target, b));
                    }
                    if docs.is_empty() {
                        return Err(unreachable(url, "it names no index"));
                    }
                    docs
                }
            };
            phases.end("index_fetch", &self.blobs);
            for (url, body) in docs {
                found = true;
                // Off the async runtime (code review 9.2 F346): a whole
                // registry parses for seconds.
                let (pt, purl, pin) = (t.clone(), url.clone(), pinned.clone());
                let most = self.proxy.max_index;
                let held = turn.clone();
                let (parsed, meta) = tokio::task::spawn_blocking(move || {
                    let _held = held;
                    crate::proxy::codec(&pt)
                        .map(|c| c.parse_index_meta(&purl, &body, pin.as_ref(), most))
                })
                .await
                .map_err(|e| unreachable(&url, e))??
                .map_err(|e| {
                    // The type's own code goes with it (code review 9.2
                    // F370: `julia.bad_registry` for a registry another
                    // than the one the proxy mirrors).
                    let mut err = unreachable(
                        &url,
                        registry_types::text::one_line(&format!("{}: {}", e.code, e.message), 500),
                    );
                    if let Some(d) = err.detail.as_mut() {
                        d["type_code"] = json!(e.code);
                        // Part of it can be the upstream's text.
                        d["type_message"] = json!(registry_types::text::one_line(&e.message, 500));
                    }
                    err
                })?;
                if reported.is_none() {
                    reported = meta;
                }
                for (name, package) in parsed {
                    index.entry(name).or_default().push((url.clone(), package));
                }
                phases.end("parse", &self.blobs);
            }
        }
        if !found {
            return Err(unreachable(&urls[0], "no index"));
        }
        // The sync record (code review 9.2 F370, F364): what the codec
        // reported of the index, and how many indexes a redirecting
        // document named. Kept as the observation of the reserved name "",
        // which no package has and no listing returns.
        let mut record = serde_json::Map::new();
        if let Some(m) = reported.filter(|m| !m.is_null()) {
            record.insert("index".to_owned(), m);
        }
        if let Some((n, read)) = &listed {
            record.insert("indexes_listed".to_owned(), json!(n));
            if *n > read.len() {
                tracing::warn!(
                    repo = %repo.id,
                    listed = n,
                    mirrored = ?read,
                    index = %record.get("index").cloned().unwrap_or(serde_json::Value::Null),
                    "the upstream names more indexes than are mirrored; only the first is"
                );
            }
        }
        let record: Vec<ObservedFile> = if record.is_empty() {
            Vec::new()
        } else {
            vec![ObservedFile {
                version: String::new(),
                filename: String::new(),
                url: crate::upstream::redact(&urls[0]),
                upstream_sha256: None,
                meta: Value::Object(record),
                announced: registry_store::UpstreamMeta::default(),
            }]
        };
        let entry = |f: registry_store::UpstreamFile| UpstreamEntry {
            version: f.version,
            filename: f.filename,
            url: f.url,
            sha256: f.upstream_sha256,
            meta: f.meta,
            size: f.announced.size.and_then(|n| u64::try_from(n).ok()),
            yanked: f.announced.yanked,
            upload_time: f.announced.upload_time,
            prerelease: f.announced.prerelease,
            facts_extra: f.announced.facts_extra,
        };
        // The packages the index lists and those known, with about what
        // the entries of both take. The known ones are read a group at a
        // time, never all at once.
        let mut weights: std::collections::BTreeMap<String, u64> = index
            .iter()
            .map(|(name, from)| (name.clone(), from.iter().map(|(_, p)| p.weight()).sum()))
            .collect();
        for (name, stored) in self.store.upstream_weights(repo.id).await? {
            *weights.entry(name).or_default() += stored;
        }
        let index = Arc::new(HeldIndexes {
            packages: index,
            _turn: turn.clone(),
        });
        phases.end("load_known", &self.blobs);
        // A first sync queues no render job for a package: it renders its
        // root, and that renders every package that never was, once.
        let queue_for = if first {
            self.rendered_before(repo, t.as_ref()).await?
        } else {
            None
        };
        if first {
            // The sync record first, without counting the sync as done: the
            // root's render reads the identity it keeps. Before any package:
            // from the first observation on, a day that closes has a view of
            // this repository, and a view's documents are stored for good,
            // so none may be rendered without the identity.
            self.store
                .observe_upstream_listed(
                    repo.id,
                    SYNC_KEY,
                    &record,
                    Outbox::new(),
                    self.clock.now(),
                )
                .await?;
        }
        // The first sync makes its packages' documents as it records them.
        // Their place among the renders is before the first record: what is
        // changed later is rendered later. Other renders that find packages
        // without documents wait for their turn meanwhile.
        let mut making = None;
        if first && self.in_groups(repo, t.as_ref()) {
            let fill = self.fill_turn(repo).await?;
            let (place, now, ctx) = self.begin_render(repo.id).await?;
            let of = Arc::new((now, t.clone(), ctx));
            making = Some((
                self.making(of, place, Kept::new(&self.scratch, turn.clone())),
                self.touched(repo).await?,
                fill,
            ));
        }
        let sort_key = |e: &UpstreamEntry| (e.version.clone(), e.filename.clone());
        // What the package's files are to be, given the ones `known`.
        let merge = |name: &str, current: Vec<UpstreamEntry>, known: Vec<UpstreamEntry>| {
            let (kept, known): (Vec<UpstreamEntry>, Vec<UpstreamEntry>) =
                known.into_iter().partition(|e| {
                    missing.iter().any(|dir| {
                        e.url
                            .strip_prefix(dir)
                            .is_some_and(|rest| rest.starts_with('/'))
                    })
                });
            let mut after = codec.sync_merge(base, name, current, known);
            after.extend(kept);
            after.sort_by_key(sort_key);
            after.dedup_by_key(|e| sort_key(e));
            after
        };
        let files = |after: Vec<UpstreamEntry>| -> Vec<ObservedFile> {
            after.into_iter().map(|e| observed(&urls[0], e)).collect()
        };
        let render = |name: &str| registry_store::kinds::render_job(repo.id, Some(name));
        let mut changed = false;
        // The packages without an observation, written a batch at a time
        // (E09 story 3).
        let mut new: Vec<registry_store::NewUpstream> = Vec::new();
        let (mut new_files, mut new_weight) = (0, 0);
        // The packages with one, written one by one.
        let mut again: Vec<String> = Vec::new();
        let mut groups = groups(&weights, group_weight).into_iter().peekable();
        while let Some(group) = groups.next() {
            // What is known of the group's packages, read at once.
            let mut known: std::collections::BTreeMap<String, Vec<UpstreamEntry>> =
                Default::default();
            for f in self.store.upstream_files_among(repo.id, &group).await? {
                known.entry(f.package.clone()).or_default().push(entry(f));
            }
            let mut listed = listed_files(&index, group.clone()).await?;
            let mut names = group.into_iter().peekable();
            while let Some(name) = names.next() {
                let last = names.peek().is_none() && groups.peek().is_none();
                // Files named by their name alone (story 9.2: a Julia artifact)
                // are no index's: a sync leaves them as they are.
                if t.normalise_name(&name).ok().as_deref() == Some(name.as_str())
                    && codec.synthesize(base, &name).is_none()
                {
                    let mut was = known.remove(&name).unwrap_or_default();
                    let current = listed.remove(&name).unwrap_or_default();
                    let after = merge(&name, current, was.clone());
                    was.sort_by_key(sort_key);
                    if after != was {
                        changed = true;
                        if was.is_empty() {
                            new_files += after.len();
                            new_weight += weights.get(&name).copied().unwrap_or_default();
                            let queued = queue_for.as_ref().is_none_or(|n| n.contains(&name));
                            new.push(registry_store::NewUpstream {
                                files: files(after),
                                jobs: queued.then(|| render(&name)).into_iter().collect(),
                                package: name,
                            });
                        } else {
                            again.push(name);
                        }
                    }
                }
                if last
                    || new_files >= NEW_FILES
                    || new.len() >= NEW_PACKAGES
                    || new_weight >= group_weight
                {
                    let weight = std::mem::take(&mut new_weight);
                    new_files = 0;
                    still().await?;
                    let batch = std::mem::take(&mut new);
                    let now = self.clock.now();
                    let there = self
                        .store
                        .observe_new_upstream(repo.id, &batch, now)
                        .await?;
                    // Of those this wrote: what is stored of any other is
                    // not what the batch says.
                    if let Some((making, touched, _)) = &mut making {
                        let there: std::collections::HashSet<&str> =
                            there.iter().map(|(name, _)| name.as_str()).collect();
                        let made = batch
                            .into_iter()
                            .filter(|p| {
                                !there.contains(p.package.as_str()) && !touched.contains(&p.package)
                            })
                            .map(|p| as_stored(repo.id, p, now))
                            .collect();
                        making.make(made, weight).await?;
                    }
                    // Observed since the snapshot: by another replica's sync
                    // of the same index, which has it rendered, or by a refresh
                    // of the package, whose files are merged with.
                    for (name, now) in there {
                        let mut now: Vec<UpstreamEntry> = now.into_iter().map(entry).collect();
                        now.sort_by_key(sort_key);
                        let current = listed_files_of(&index, &name).await?;
                        if merge(&name, current, now.clone()) != now {
                            again.push(name);
                        }
                    }
                }
                for name in std::mem::take(&mut again) {
                    still().await?;
                    // Merged again with the package's rows as they are now: a
                    // per-package refresh since the snapshot keeps what it
                    // added.
                    let now: Vec<UpstreamEntry> = self
                        .store
                        .upstream_files(repo.id, &name)
                        .await?
                        .into_iter()
                        .map(entry)
                        .collect();
                    let current = listed_files_of(&index, &name).await?;
                    let mut ob = Outbox::new();
                    ob.job(render(&name));
                    self.store
                        .observe_upstream_listed(
                            repo.id,
                            &name,
                            &files(merge(&name, current, now)),
                            ob,
                            self.clock.now(),
                        )
                        .await?;
                }
            }
        }
        // Not read again: its memory is the root render's to use.
        let listed: std::collections::BTreeSet<String> = index.packages.keys().cloned().collect();
        drop(index);
        // Another sync may hold an index now. After a first one the groups
        // still at work and the root's render take as much, so the turn
        // goes on.
        let turn = turn.filter(|_| first);
        phases.end("observe", &self.blobs);
        // A package that failed has none, nor has one that something changed
        // meanwhile: the root's render makes it, or leaves it out as any
        // other that fails.
        let mut kept = Kept::new(&self.scratch, turn.clone());
        if let Some((making, _, fill)) = making {
            kept = making.end().await?.kept;
            fill.end().await;
            phases.end("parts", &self.blobs);
        }
        // The first sync renders the root before it counts as done (story
        // 9.2): a read that finds the proxy synced finds what the sync
        // listed, not the root rendered before it (a Julia registry's
        // identity is its upstream's, known only from what the sync
        // listed). A failed render leaves the proxy unsynced, as a failed
        // read of its index does: the next read tries again and is
        // answered with the error, never with the root from before. A
        // later sync leaves its root to the render job it queues, as it
        // did before story 9.2, so one changed sync renders the root once
        // (code review 9.2 F347).
        let mut ob = Outbox::new();
        if first {
            self.render_docs_in(repo, None, &mut phases, kept, turn_of_first)
                .await?;
            // What the root's render job would do after it: the virtuals
            // over this proxy follow its root.
            self.virtual_renders(repo, &listed, &mut ob).await?;
        } else {
            ob.job(registry_store::kinds::render_job(repo.id, None));
        }
        still().await?;
        // The sync itself, recorded as a check of the reserved name "".
        self.store
            .observe_upstream(repo.id, SYNC_KEY, &record, ob, self.clock.now())
            .await?;
        // Not before the sync is recorded.
        drop(turn);
        phases.end("record", &self.blobs);
        (self.notify_jobs)();
        Ok((changed, first))
    }

    /// The `proxy.sync` handler: an upstream index read (story 5.1), or,
    /// for an upstream without one, the observed packages read again (E07
    /// R4).
    pub async fn sync_job(&self, job: &Job) -> Result<Outbox> {
        let repo_id: Option<RepoId> = job
            .payload
            .get("repo_id")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok());
        let Some(id) = repo_id else {
            return Err(Error::new(RegistryCode::RequestInvalid, "sync job payload"));
        };
        let Some(repo) = self.store.repository(id).await? else {
            return Ok(Outbox::new());
        };
        if !self.has_index(&repo) {
            return self.sync_repo(job).await;
        }
        let Some(gap) = self.upstream_sync(&repo) else {
            return Ok(Outbox::new());
        };
        // A proxy's creation queues its first sync while its first read
        // may already be holding for one (prepare_proxy_root): a never
        // synced proxy joins that shared sync rather than reading the
        // upstream index a second time (the first sync renders the root
        // itself). A sync job that finds a sync newer than the proxy's
        // cadence has nothing to do: it was queued before that sync ran.
        if self
            .store
            .upstream_checked_at(repo.id, SYNC_KEY)
            .await?
            .is_none()
        {
            // The shared sync waits for its turn by itself (see
            // `sync_index_rendered`); this worker does not.
            let alone = codec(&self.repo_type(&repo)?)?.one_index_at_a_time();
            if alone && self.index_turns.anothers(repo.id) {
                match self.index_turns.try_take(repo.id) {
                    None => return Ok(self.sync_later(&repo)),
                    // Free since: the shared sync takes it.
                    Some(turn) => turn.hand_on(repo.id),
                }
            }
            let read = self.sync_shared(&repo);
            loop {
                let soon = Instant::now() + Duration::from_secs(1);
                match Self::await_refresh(read.clone(), Some(soon)).await {
                    Some(Ok(_)) => return Ok(Outbox::new()),
                    Some(Err(e)) => return Err(e),
                    // Another index has the turn, or another node syncs
                    // this proxy, which may be waiting for its own turn.
                    None if (alone && self.index_turns.anothers(repo.id))
                        || self.elsewhere.has(repo.id) =>
                    {
                        return Ok(self.sync_later(&repo));
                    }
                    None => {}
                }
            }
        }
        if !self.checked_within(&repo, SYNC_KEY, gap).await? {
            match self.sync_index_rendered(&repo, false).await {
                Err(e) if e.code == RegistryCode::ProxyFirstFetchPending => {
                    return Ok(self.sync_later(&repo));
                }
                other => other?,
            };
        }
        Ok(Outbox::new())
    }

    /// These, with syncs stopped after `most` instead of an hour (tests).
    #[doc(hidden)]
    #[must_use]
    pub fn with_max_turn(mut self, most: Duration) -> Self {
        self.max_turn = most;
        self
    }

    /// Keeps the turn of the one upstream index in memory for `repo` until
    /// the result is dropped (tests: a sync that is still at it); `None`
    /// when it is taken.
    #[doc(hidden)]
    pub fn hold_index_turn(&self, repo: RepoId) -> Option<Box<dyn std::any::Any + Send>> {
        let turn = self.index_turns.try_take(repo)?;
        Some(Box::new(turn))
    }

    /// The same job again in ten seconds: another index is in memory now,
    /// or another node is at this proxy's first sync, and a worker that
    /// waited for either would keep every other sync waiting, other types'
    /// too. The job is done and queued anew, so its attempts start again:
    /// having waited is no failure. It keeps its place among those who wait
    /// ([`crate::index_turn`]).
    fn sync_later(&self, repo: &Repository) -> Outbox {
        let mut job = registry_store::kinds::proxy_sync_job(repo.id);
        job.not_before = Some(self.clock.now() + ms(crate::index_turn::ASK_AGAIN));
        let mut ob = Outbox::new();
        ob.job(job);
        ob
    }

    /// Before a proxy's root document is served, for a type whose upstream
    /// has an index (story 5.1; review F29). A proxy that has never synced
    /// holds the read for its first sync, up to the first-fetch hold
    /// (OQ-7): past it the answer is `proxy.first_fetch_pending`, and a
    /// failed sync answers its error, never an empty index. Once it has
    /// synced, the read is served at once from what is known, and a sync
    /// older than the repository's metadata refresh runs in the background
    /// (one per process, shared). Each sync is followed by one bounded
    /// pre-scan of names the proxy fetched before (review F28).
    pub async fn prepare_proxy_root(&self, repo: &Repository) -> Result<()> {
        if !self.has_index(repo) {
            return Ok(());
        }
        let s = self.settings(repo)?;
        let synced = self
            .store
            .upstream_checked_at(repo.id, SYNC_KEY)
            .await?
            .is_some();
        if synced {
            let stale = s.index_mode == crate::settings::IndexMode::Upstream
                && !self
                    .checked_within(repo, SYNC_KEY, self.metadata_refresh(repo))
                    .await?;
            let read = stale.then(|| self.sync_shared(repo));
            let this = self.clone();
            let repo = repo.clone();
            tokio::spawn(async move {
                if let Some(read) = read
                    && let Some(Err(e)) = Self::await_refresh(read, None).await
                {
                    tracing::warn!(repo = %repo.id, error = %e, "upstream index sync failed; serving what is known");
                }
                if let Err(e) = this.prescan_root(&repo).await {
                    tracing::warn!(repo = %repo.id, error = %e, "root pre-scan failed");
                }
            });
            return Ok(());
        }
        if s.index_mode != crate::settings::IndexMode::Upstream {
            return Ok(());
        }
        let t = self.repo_type(repo)?;
        let deadline = Instant::now() + s.effective_hold(t.as_ref());
        match Self::await_refresh(self.sync_shared(repo), Some(deadline)).await {
            Some(Ok(_)) => Ok(()),
            Some(Err(e)) => Err(e),
            None => Err(pending(false, None)),
        }
    }

    /// One pre-scan round after a sync (review F28): the newest versions of
    /// at most [`ROOT_PRESCAN_CAP`] packages the proxy fetched before (an
    /// open membership: fetched on request, by a seed or a pre-scan),
    /// taken in name order from where the last round stopped. Once per
    /// sync per process: a round already run for the last sync does
    /// nothing. How many fetches it queued.
    pub async fn prescan_root(&self, repo: &Repository) -> Result<u64> {
        let Some(synced) = self.store.upstream_checked_at(repo.id, SYNC_KEY).await? else {
            return Ok(0);
        };
        let cursor = {
            let mut rounds = self.root_prescans.lock().unwrap_or_else(|e| e.into_inner());
            let round = rounds.entry(repo.id).or_default();
            if round.0 == Some(synced) {
                return Ok(0);
            }
            round.0 = Some(synced);
            round.1.clone()
        };
        let cap = i64::try_from(ROOT_PRESCAN_CAP).unwrap_or(i64::MAX);
        let mut names: Vec<String> = self
            .store
            .open_packages(repo.id, cursor.as_deref(), cap)
            .await?
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        if names.len() < ROOT_PRESCAN_CAP && cursor.is_some() {
            // Wrap around to the start, up to the cap.
            for (n, _) in self.store.open_packages(repo.id, None, cap).await? {
                if names.len() >= ROOT_PRESCAN_CAP || names.contains(&n) {
                    break;
                }
                names.push(n);
            }
        }
        {
            let mut rounds = self.root_prescans.lock().unwrap_or_else(|e| e.into_inner());
            rounds.entry(repo.id).or_default().1 = names.last().cloned();
        }
        let mut queued = 0;
        for name in &names {
            queued += self.prescan(repo, name).await?;
        }
        Ok(queued)
    }

    /// The repository's index sync, with a root render when anything
    /// changed or the root was never rendered, shared with every other
    /// request of this process that needs it now.
    fn sync_shared(&self, repo: &Repository) -> watch::Receiver<Option<Result<bool>>> {
        let this = self.clone();
        let repo_c = repo.clone();
        self.shared(repo, SYNC_KEY, async move {
            let (changed, rendered) = this.sync_index_rendered(&repo_c, true).await?;
            if (changed && !rendered)
                || this
                    .store
                    .index_doc(
                        repo_c.id,
                        &root_key(&this, &repo_c)?,
                        crate::DEFAULT_VARIANT,
                    )
                    .await?
                    .is_none()
            {
                this.render_docs(&repo_c, None).await?;
            }
            Ok(changed)
        })
    }

    /// A root render of `repo`, shared with every other request of this
    /// process that waits for one now, until `deadline`: then
    /// `proxy.first_fetch_pending`, and the render goes on.
    pub(crate) async fn render_root_by(&self, repo: &Repository, deadline: Instant) -> Result<()> {
        let (this, r) = (self.clone(), repo.clone());
        let render = self.shared(repo, SYNC_KEY, async move {
            this.render_docs(&r, None).await.map(|()| true)
        });
        match Self::await_refresh(render, Some(deadline)).await {
            Some(done) => done.map(drop),
            None => Err(pending(false, None)),
        }
    }

    /// The package's metadata read, shared with every other request of
    /// this process that needs it now. It runs on a task of its own, so a
    /// caller that stops waiting (its hold ran out) does not stop it.
    fn refresh_shared(
        &self,
        repo: &Repository,
        package: &str,
    ) -> watch::Receiver<Option<Result<bool>>> {
        let this = self.clone();
        let (r, p) = (repo.clone(), package.to_owned());
        self.shared(
            repo,
            package,
            async move { this.refresh_package(&r, &p).await },
        )
    }

    /// Runs `work` for `(repo, key)` once on this process at a time, on a
    /// task of its own, so a caller that stops waiting (its hold ran out)
    /// does not stop it; every caller meanwhile waits on the same run.
    fn shared(
        &self,
        repo: &Repository,
        key: &str,
        work: impl std::future::Future<Output = Result<bool>> + Send + 'static,
    ) -> watch::Receiver<Option<Result<bool>>> {
        let key = (repo.id, key.to_owned());
        let mut running = self.refreshes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rx) = running.get(&key) {
            return rx.clone();
        }
        let (tx, rx) = watch::channel(None);
        running.insert(key.clone(), rx.clone());
        drop(running);
        let refreshes = self.refreshes.clone();
        tokio::spawn(async move {
            let out = work.await;
            refreshes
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

    /// Whether the upstream has files of the package, asked again when it
    /// never was or was last asked more than `metadata_ttl` ago (found or
    /// not); and whether it was asked again. A failed refresh falls back to
    /// what is known. Never the files: a read of a page that is fresh has
    /// no use for tens of thousands of them.
    pub(crate) async fn observed(&self, repo: &Repository, package: &str) -> Result<(bool, bool)> {
        let known = || self.store.has_upstream_files(repo.id, package);
        if self
            .checked_within(repo, package, self.metadata_refresh(repo))
            .await?
        {
            return Ok((known().await?, false));
        }
        match Self::await_refresh(self.refresh_shared(repo, package), None).await {
            Some(Ok(_)) => Ok((known().await?, true)),
            Some(Err(e)) => {
                if !known().await? {
                    return Err(e);
                }
                tracing::warn!(repo = %repo.id, package, error = %e, "upstream refresh failed; serving what is known");
                Ok((true, false))
            }
            None => Ok((known().await?, false)),
        }
    }

    /// Whether one of the package's documents was never rendered.
    async fn lacks_docs(
        &self,
        repo: &Repository,
        t: &Arc<dyn crate::types::RepoType>,
        package: &str,
    ) -> Result<bool> {
        for (key, variant) in t.package_doc_keys(package) {
            let doc = self.store.index_doc(repo.id, &key, &variant).await?;
            if doc.is_none() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// A render of `package`, shared with every other request of this
    /// process that waits for one of the same `since`: what each saw
    /// before it asked for it.
    pub(crate) async fn render_package_shared(
        &self,
        repo: &Repository,
        package: &str,
        since: &str,
    ) -> Result<()> {
        let (this, r, p) = (self.clone(), repo.clone(), package.to_owned());
        let key = format!("{package}\0docs {since}");
        let render = self.shared(repo, &key, async move {
            this.render_docs(&r, Some(&p)).await.map(|()| true)
        });
        Self::await_refresh(render, None).await.transpose()?;
        Ok(())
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
        // A request that found the observations fresh because another one
        // just read them may come before that one's render is stored (a
        // large project renders for seconds): it waits for that render, or
        // renders, rather than serve no document (story 7.1 review, found
        // by F25).
        if self
            .checked_within(repo, &package, self.metadata_refresh(repo))
            .await?
            && (!self.lacks_docs(repo, &t, &package).await?
                || !self.store.has_upstream_files(repo.id, &package).await?)
        {
            return Ok(());
        }
        // One read of the upstream and one render for all who wait now.
        let (this, r, p) = (self.clone(), repo.clone(), package.clone());
        let ready = self.shared(repo, &format!("{package}\0docs"), async move {
            let (known, refreshed) = this.observed(&r, &p).await?;
            if refreshed || (known && this.lacks_docs(&r, &t, &p).await?) {
                this.render_docs(&r, Some(&p)).await?;
            }
            Ok(true)
        });
        Self::await_refresh(ready, None).await.transpose()?;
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
        // A large package is looked at once for each time its upstream was
        // read, not at every read of its page.
        let Some(at) = self.store.upstream_checked_at(repo.id, &package).await? else {
            return self.prescan_now(repo, &t, &package).await.map(|(n, _)| n);
        };
        let synced = match self.has_index(repo) {
            true => self.store.upstream_checked_at(repo.id, SYNC_KEY).await?,
            false => None,
        };
        let key = (repo.id, package);
        {
            let mut done = self.prescans.lock().unwrap_or_else(|e| e.into_inner());
            if done.insert(key.clone(), (at, synced)) == Some((at, synced)) {
                return Ok(0);
            }
        }
        let out = self.prescan_now(repo, &t, &key.1).await;
        if !matches!(out, Ok((_, files)) if files >= PRESCANNED_ONCE) {
            let mut done = self.prescans.lock().unwrap_or_else(|e| e.into_inner());
            done.remove(&key);
        }
        out.map(|(n, _)| n)
    }

    /// Queues the pre-scan of `package`: how many fetches, and how many
    /// files the package has.
    async fn prescan_now(
        &self,
        repo: &Repository,
        t: &Arc<dyn crate::types::RepoType>,
        package: &str,
    ) -> Result<(u64, usize)> {
        let _room = self.room_for(repo, package).await?;
        let files = self.package_observations(repo.id, package).await?;
        let picked = self.newest(t, &files, self.proxy.prescan_versions);
        let (ob, n, _) = self
            .plan_fetches(repo, &picked, priority::PRESCAN, Source::Prescan, true)
            .await?;
        if n > 0 {
            self.store.write_outbox(ob, self.clock.now()).await?;
            (self.notify_jobs)();
        }
        Ok((n, files.len()))
    }

    /// The files observed of one package, counted
    /// ([`Repos::observations_read`]).
    pub(crate) async fn package_observations(
        &self,
        repo: RepoId,
        package: &str,
    ) -> Result<Vec<UpstreamFile>> {
        let files = self.store.upstream_files(repo, package).await?;
        self.observations_read
            .fetch_add(files.len() as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(files)
    }

    /// Room for what the upstream lists of `package`, to load its files and
    /// render them; of a virtual, by the member that has most of them.
    pub(crate) async fn room_for(
        &self,
        repo: &Repository,
        package: &str,
    ) -> Result<crate::room::Held> {
        let weight = match repo.kind {
            RepoKind::Hosted => 0,
            RepoKind::Proxy => self.store.upstream_weight(repo.id, package).await?,
            RepoKind::Virtual => {
                let mut most = 0;
                for m in self.members(repo).await? {
                    if m.repo.kind == RepoKind::Proxy {
                        most = most.max(self.store.upstream_weight(m.repo.id, package).await?);
                    }
                }
                most
            }
        };
        Ok(self.room.take(weight).await)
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
        let listed: Vec<&UpstreamFile> = files
            .iter()
            .filter(|f| f.announced.yanked.is_none())
            .collect();
        let finals: Vec<&UpstreamFile> = listed
            .iter()
            .copied()
            .filter(|f| !f.announced.prerelease)
            .collect();
        let files = if finals.is_empty() { listed } else { finals };
        let mut versions: Vec<&str> = files.iter().map(|f| f.version.as_str()).collect();
        versions.dedup();
        versions.sort_by(|a, b| codec.version_order(b, a));
        versions.dedup();
        versions.truncate(n);
        files
            .into_iter()
            .filter(|f| versions.contains(&f.version.as_str()))
            .collect()
    }

    /// When each fetched version of `package` was published, by the facts
    /// key [`PUBLISHED_FACT`] its type records (review F35: CRAN's
    /// `Date/Publication`), in ms.
    async fn published_times(
        &self,
        repo: &Repository,
        package: &str,
    ) -> Result<BTreeMap<String, i64>> {
        Ok(self
            .member_views(repo, package)
            .await?
            .into_iter()
            .filter_map(|f| {
                let at = f.facts["extra"][PUBLISHED_FACT].as_i64()?;
                Some((f.version, at))
            })
            .collect())
    }

    /// The files of the version the upstream listed as current at the end
    /// of `date` (story 5.3, a CRAN archive date): the newest version,
    /// pre-releases and yanked files aside, whose upload time the upstream
    /// announced and is before the next midnight. A version whose time is
    /// unknown is never picked, and makes the date unresolved (nothing
    /// picked) when it is newer than that pick, unless a timed version
    /// between them was already uploaded after the date (review F4: CRAN's
    /// `PACKAGES` gives the current version no time, and versions increase
    /// as they are published). A version without an announced time takes
    /// the publication time its fetched file records, if any (`published`;
    /// review F35).
    fn current_on<'a>(
        &self,
        t: &Arc<dyn RepoType>,
        files: &'a [UpstreamFile],
        date: &str,
        published: &BTreeMap<String, i64>,
    ) -> Vec<&'a UpstreamFile> {
        let (Some(codec), Some(day)) = (t.upstream(), registry_types::time::parse_utc_date(date))
        else {
            return Vec::new();
        };
        let end = day + registry_types::time::DAY_MS;
        let time = |f: &UpstreamFile| {
            f.announced
                .upload_time
                .or_else(|| published.get(&f.version).copied())
        };
        let listed: Vec<&UpstreamFile> = files
            .iter()
            .filter(|f| f.announced.yanked.is_none() && !f.announced.prerelease)
            .collect();
        let Some(version) = listed
            .iter()
            .filter(|f| time(f).is_some_and(|at| at < end))
            .map(|f| f.version.as_str())
            .max_by(|a, b| codec.version_order(a, b))
        else {
            return Vec::new();
        };
        let newer = |f: &&&UpstreamFile| codec.version_order(&f.version, version).is_gt();
        // The oldest version above the pick that was uploaded after the
        // date: everything above it came later still.
        let later = listed
            .iter()
            .filter(newer)
            .filter(|f| time(f).is_some_and(|at| at >= end))
            .map(|f| f.version.as_str())
            .min_by(|a, b| codec.version_order(a, b));
        let unresolved = listed.iter().filter(newer).any(|f| {
            time(f).is_none() && later.is_none_or(|l| codec.version_order(&f.version, l).is_lt())
        });
        if unresolved {
            return Vec::new();
        }
        listed
            .into_iter()
            .filter(|f| f.version == version)
            .collect()
    }

    /// Whether a pinned version may be imported as of `date` (review F3):
    /// none of its files was announced as uploaded after that day. A
    /// version the upstream gives no time keeps the pin (a lockfile is the
    /// admin's record).
    fn pinned_by(files: &[&UpstreamFile], date: &str) -> bool {
        let Some(day) = registry_types::time::parse_utc_date(date) else {
            return false;
        };
        let end = day + registry_types::time::DAY_MS;
        !files
            .iter()
            .any(|f| f.announced.upload_time.is_some_and(|at| at >= end))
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
        as_of: Option<&str>,
    ) -> Result<Seed> {
        if repo.kind != RepoKind::Proxy {
            return Err(kind_mismatch(repo));
        }
        if let Some(date) = as_of {
            self.check_import_date(repo, date, top, packages.is_empty())?;
        }
        if let Some(n) = top {
            let s = self.settings(repo)?;
            let t = self.repo_type(repo)?;
            let base = s
                .upstream_url
                .as_deref()
                .ok_or_else(|| kind_mismatch(repo))?;
            if codec(&t)?.top_url(base, n).is_none() && self.top_list(repo).is_none() {
                return Err(Error::new(
                    RegistryCode::RequestInvalid,
                    "this repository type's upstream has no top list",
                )
                .with_detail(json!({ "field": "top", "problem": "not supported by the type" })));
            }
        }
        let mut request = match top {
            Some(n) => json!({ "top": n }),
            None => json!({
                "packages": packages
                    .iter()
                    .map(|p| json!({ "name": p.name, "version": p.version }))
                    .collect::<Vec<_>>(),
            }),
        };
        if let Some(date) = as_of {
            request["as_of"] = json!(date);
        }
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
        match as_of {
            None => self.store.insert_seed(&seed, ob, now).await?,
            Some(date) => {
                // Story 5.3 (OQ-5): the seed imports a historical package
                // set; the import is an audited event of its own.
                let import = registry_store::SnapshotImport {
                    id: RowId::new(),
                    repo_id: repo.id,
                    date: date.to_owned(),
                    seed_id: seed.id,
                    view_key: None,
                    created_at: now,
                    updated_at: now,
                };
                ob.event(
                    NewEvent::new(
                        registry_types::event::SNAPSHOT_IMPORT_STARTED,
                        p,
                        registry_types::event::subject::SNAPSHOT_IMPORT,
                        import.id,
                        json!({
                            "import_id": import.id.to_string(),
                            "seed_id": seed.id.to_string(),
                            "date": date,
                            "packages": packages.len(),
                            "pinned": packages.iter().filter(|p| p.version.is_some()).count(),
                        }),
                    )
                    .repo(repo.org_id, repo.id),
                );
                self.store
                    .insert_import_seed(&seed, &import, ob, now)
                    .await?;
            }
        }
        (self.notify_jobs)();
        Ok(seed)
    }

    /// Whether `date` may be imported into `repo` (story 5.3): a
    /// `YYYY-MM-DD` before today and before the proxy's first observation
    /// (a day it observed answers from its own record), for listed
    /// packages (a top list is today's).
    fn check_import_date(
        &self,
        repo: &Repository,
        date: &str,
        top: Option<u32>,
        no_packages: bool,
    ) -> Result<()> {
        use registry_types::time::{parse_utc_date, utc_midnight};
        let bad = |problem: &str| {
            Error::new(RegistryCode::RequestInvalid, format!("as_of: {problem}"))
                .with_detail(json!({ "field": "as_of", "problem": problem }))
        };
        if top.is_some() {
            return Err(bad(
                "an import lists its packages (or a lockfile's); top is not accepted",
            ));
        }
        // Review F14: an empty import would answer its days with an empty
        // index rather than `snapshot.before_observation`.
        if no_packages {
            return Err(bad("an import lists at least one package"));
        }
        let Some(at) = parse_utc_date(date) else {
            return Err(bad("a date is written YYYY-MM-DD"));
        };
        if at >= utc_midnight(self.clock.now()) {
            return Err(bad("the date must be before today"));
        }
        if let Some(from) = repo.observed_from.as_deref().and_then(parse_utc_date)
            && at >= from
        {
            return Err(bad(
                "the repository observed that day itself; import a date before its first observation",
            ));
        }
        Ok(())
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
            let names = match (codec.top_url(base, n), self.top_list(&repo)) {
                (Some(url), _) => {
                    let body = self
                        .upstream
                        .get_doc(
                            base,
                            &url,
                            codec.max_doc().unwrap_or(0).max(self.proxy.max_doc),
                            codec.accept(),
                        )
                        .await?
                        .ok_or_else(|| unreachable(&url, "no top list"))?;
                    codec
                        .parse_top(&body)
                        .map_err(|e| unreachable(&url, e.message))?
                }
                (None, Some(path)) => read_top_list(&path, t.as_ref()).await?,
                (None, None) => {
                    return Err(Error::new(
                        RegistryCode::RequestInvalid,
                        "this repository type's upstream has no top list",
                    ));
                }
            };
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
            Some(repo) => self.seed_one(&repo, &seed, &item).await?,
        };
        self.store
            .finish_seed_item(seed.id, idx, outcome, ob, self.clock.now())
            .await?;
        (self.notify_jobs)();
        Ok(Outbox::new())
    }

    async fn seed_one(
        &self,
        repo: &Repository,
        seed: &Seed,
        item: &SeedItem,
    ) -> Result<(SeedOutcome, Outbox)> {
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
        let as_of = seed.request.get("as_of").and_then(Value::as_str);
        let picked: Vec<&UpstreamFile> = match (&item.version, as_of) {
            (Some(v), None) => files.iter().filter(|f| &f.version == v).collect(),
            (Some(v), Some(date)) => {
                let pinned: Vec<&UpstreamFile> = files.iter().filter(|f| &f.version == v).collect();
                if Self::pinned_by(&pinned, date) {
                    pinned
                } else {
                    Vec::new()
                }
            }
            (None, None) => self.newest(&t, &files, self.proxy.prescan_versions.max(1)),
            (None, Some(date)) => {
                let published = self.published_times(repo, &name).await?;
                self.current_on(&t, &files, date, &published)
            }
        };
        if picked.is_empty() {
            return Ok((unknown, Outbox::new()));
        }
        let (mut ob, n, known) = self
            .plan_fetches(repo, &picked, priority::PRESCAN, Source::Seed, false)
            .await?;
        if as_of.is_some()
            && let Some(import) = self.store.snapshot_import_of_seed(seed.id).await?
        {
            let mut versions: Vec<(String, String)> = picked
                .iter()
                .map(|f| (name.clone(), f.version.clone()))
                .collect();
            versions.dedup();
            self.store.add_import_versions(import.id, &versions).await?;
            ob.job(crate::import_render_job(
                repo.id,
                import.id,
                self.clock.now(),
            ));
        }
        Ok((
            SeedOutcome {
                enqueued: i64::try_from(n).unwrap_or(i64::MAX),
                already_known: i64::try_from(known).unwrap_or(i64::MAX),
                unknown: false,
            },
            ob,
        ))
    }

    /// E06 story 6.2: fetches (and scans) the newest version of each of
    /// `names` the proxy's upstream lists, as a seed does, at pre-scan
    /// priority: the dependencies a build waits on. Names the upstream
    /// does not know are left out; the fetches are in the returned outbox.
    pub async fn prefetch_sources(&self, repo: &Repository, names: &[String]) -> Result<Outbox> {
        let mut ob = Outbox::new();
        if repo.kind != RepoKind::Proxy {
            return Ok(ob);
        }
        let t = self.repo_type(repo)?;
        for raw in names {
            let Ok(name) = t.normalise_name(raw) else {
                continue;
            };
            if !self
                .checked_within(repo, &name, self.metadata_refresh(repo))
                .await?
                && let Err(e) = self.refresh_package(repo, &name).await
            {
                tracing::warn!(package = %name, error = %e, "build prefetch: upstream metadata failed");
            }
            let files = self.store.upstream_files(repo.id, &name).await?;
            let picked = self.newest(&t, &files, 1);
            if picked.is_empty() {
                tracing::info!(repo = %repo.id, package = %name, "build prefetch: the upstream lists no such package");
                continue;
            }
            let (fetches, _, _) = self
                .plan_fetches(repo, &picked, priority::PRESCAN, Source::Prescan, false)
                .await?;
            ob.extend(fetches);
        }
        Ok(ob)
    }

    /// E06 story 6.5: whether a sync of the proxy's upstream index ever
    /// ended: before, what is recorded of it may be a part.
    pub async fn index_synced(&self, repo: &Repository) -> Result<bool> {
        Ok(self
            .store
            .upstream_checked_at(repo.id, SYNC_KEY)
            .await?
            .is_some())
    }

    /// E06 story 6.5: the file the full sweep wants of `package`: the newest
    /// version the proxy's last read of its upstream index lists (never one
    /// moved to an archive), and whether the proxy has a decision on it.
    /// It reads what the proxy recorded and asks the upstream nothing.
    pub async fn swept_file(&self, repo: &Repository, package: &str) -> Result<SweptFile> {
        let t = self.repo_type(repo)?;
        let mut files = self.store.upstream_files(repo.id, package).await?;
        files.retain(|f| f.meta["archived"] != true);
        let Some(f) = self.newest(&t, &files, 1).into_iter().next() else {
            return Ok(SweptFile::NotListed);
        };
        let held = self
            .store
            .current_decision_for_file(repo.id, &f.package, &f.version, &f.filename)
            .await?;
        Ok(match held {
            Some(d) => SweptFile::Held(d.id),
            None => SweptFile::Missing(Box::new(fetch_job(
                repo.id,
                &f.package,
                &f.version,
                &f.filename,
                priority::PRESCAN,
                Source::Prescan.as_str(),
            ))),
        })
    }

    /// E06 story 6.2: the operator's ranking of `repo`'s type (`[<type>.proxy]
    /// top_list`, e.g. a cranlogs export), most downloaded first; `None`
    /// when none is configured, or it cannot be read or names nothing.
    pub async fn top_ranking(&self, repo: &Repository) -> Result<Option<Vec<String>>> {
        let Some(path) = self.top_list(repo) else {
            return Ok(None);
        };
        let t = self.repo_type(repo)?;
        Ok(top_list_ranking(read_top_list(&path, t.as_ref()).await))
    }

    /// E06 story 6.3 review F421 (`[build] ranked_source = "top_list"`):
    /// the type's top list, required: `config.invalid` when none is
    /// configured, it cannot be read, or it names no package (the caller
    /// must not fall back to downloads).
    pub async fn required_top_ranking(&self, repo: &Repository) -> Result<Vec<String>> {
        let refused = |problem: &str| {
            Error::new(
                RegistryCode::ConfigInvalid,
                format!(
                    "build.ranked_source is top_list but the {} top list {problem}",
                    repo.repo_type
                ),
            )
            .with_detail(json!({ "key": "build.ranked_source", "problem": problem }))
        };
        let Some(path) = self.top_list(repo) else {
            return Err(refused("is not configured"));
        };
        let t = self.repo_type(repo)?;
        let list = read_top_list(&path, t.as_ref())
            .await
            .map_err(|_| refused("cannot be read"))?;
        if list.is_empty() {
            return Err(refused("names no package"));
        }
        Ok(list)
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
        // The type's own check of the bytes (CRAN `MD5sum`), run as they
        // stream into staging.
        let check = t
            .upstream()
            .and_then(|c| c.fetch_check(&file.meta))
            .map(|c| Arc::new(Mutex::new(Some(c))));
        let body: registry_blob::ByteStream = match &check {
            Some(state) => {
                use futures_util::StreamExt;
                let state = state.clone();
                Box::pin(body.map(move |chunk| {
                    if let Ok(b) = &chunk
                        && let Some(c) = state.lock().unwrap_or_else(|e| e.into_inner()).as_mut()
                    {
                        c.update(b);
                    }
                    chunk
                }))
            }
            None => body,
        };
        let staged = self.blobs.stage(body, self.max_upload).await?;
        if let Some(c) = check.and_then(|s| s.lock().unwrap_or_else(|e| e.into_inner()).take()) {
            match c.finish() {
                Ok(()) => {}
                Err(crate::types::FetchRefusal::Mismatch(why)) => {
                    self.blobs.discard(staged).await;
                    return Err(Error::new(
                        RegistryCode::ProxyUpstreamDigestMismatch,
                        "the upstream bytes differ from what its index says",
                    )
                    .with_detail(
                        json!({ "upstream": crate::upstream::redact(&file.url), "problem": why }),
                    ));
                }
                // Code review 9.2 F348: bytes the type does not take are no
                // mismatch. They go on to the type's validation, which
                // refuses them under its own code and records it; the job
                // then ends, with no fetch again.
                Err(crate::types::FetchRefusal::Unaccepted(why)) => {
                    tracing::info!(package, version, filename, problem = %why, "the type does not take the upstream bytes; recording its refusal");
                }
            }
        }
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
                Some(&file.meta),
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

    /// E06 story 6.4: a document of an upstream binary import source (its
    /// binary `PACKAGES`), at most `max` bytes; `None` when it has none.
    /// A GET with no body: nothing of the registry's is sent (INV-10).
    /// Code review 6.4: a conditional GET when `known` (what the last read
    /// gave) is set: a source's index is read every hour.
    pub async fn import_doc(
        &self,
        base: &str,
        url: &str,
        max: u64,
        known: Option<&crate::upstream::Validators>,
    ) -> Result<crate::upstream::CondDoc> {
        self.upstream.get_doc_if(base, url, max, known).await
    }

    /// E06 story 6.4 (R9): fetches the binary at `url` of the import
    /// source at `base` and stages it in the proxy `repo` as `names`
    /// (package, version, stored file name) through the full gate: the
    /// type validates it, the required adapters scan it and the policy
    /// decides (a proxied artifact: never basis `derived`, OQ-21). The
    /// bytes must match the source's `md5` (its `MD5sum`), checked as they
    /// stream into staging; a mismatch, or no usable checksum, stages
    /// nothing (`proxy.upstream_digest_mismatch`). A GET with no body; a
    /// body that sends no byte for `stall` is cut off and nothing is
    /// staged (`proxy.upstream_unreachable`: code review 6.4, the next run
    /// asks again).
    #[allow(clippy::too_many_arguments)]
    pub async fn import_binary(
        &self,
        repo: &Repository,
        base: &str,
        url: &str,
        md5: &str,
        names: (&str, &str, &str),
        prio: i64,
        stall: Duration,
    ) -> Result<Uploaded> {
        if repo.kind != RepoKind::Proxy {
            return Err(kind_mismatch(repo));
        }
        let t = self.repo_type(repo)?;
        let refused = |problem: &str| {
            Error::new(
                RegistryCode::ProxyUpstreamDigestMismatch,
                "the import source's bytes differ from what its index says",
            )
            .with_detail(json!({ "upstream": crate::upstream::redact(url), "problem": problem }))
        };
        let Some(check) = t
            .upstream()
            .and_then(|c| c.fetch_check(&json!({ "MD5sum": md5 })))
        else {
            return Err(refused("the index gives no usable MD5sum"));
        };
        let (body, _) = self.upstream.get_stream(base, url).await?;
        let stalled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let body = stall_guard(body, stall, stalled.clone());
        let state = Arc::new(Mutex::new(Some(check)));
        let body: registry_blob::ByteStream = {
            use futures_util::StreamExt;
            let state = state.clone();
            Box::pin(body.map(move |chunk| {
                if let Ok(b) = &chunk
                    && let Some(c) = state.lock().unwrap_or_else(|e| e.into_inner()).as_mut()
                {
                    c.update(b);
                }
                chunk
            }))
        };
        let staged = match self.blobs.stage(body, self.max_upload).await {
            Ok(s) => s,
            Err(_) if stalled.load(std::sync::atomic::Ordering::Relaxed) => {
                return Err(unreachable(
                    url,
                    format!("no byte for {} s", stall.as_secs_f64()),
                ));
            }
            Err(e) => return Err(e),
        };
        let check = state.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(c) = check
            && let Err(why) = c.finish()
        {
            self.blobs.discard(staged).await;
            return Err(refused(&why.to_string()));
        }
        let blob = self.blobs.promote(staged, None).await?;
        self.ingest(
            &Principal::scheduler(),
            repo,
            &t,
            &blob,
            names,
            Source::Import,
            prio,
            false,
            None,
        )
        .await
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
            // before their end, as the gate's own fetch would refuse them:
            // by their digest, and by the type's own check (code review
            // 9.2 F366: a Julia tree hash).
            let body = match digest {
                Some(expect) => registry_blob::verify_digest(body, expect),
                None => body,
            };
            let body = match self
                .repo_type(repo)?
                .upstream()
                .and_then(|c| c.fetch_check(&file.meta))
            {
                Some(check) => checked_stream(body, check),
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

#[cfg(test)]
mod top_list_tests {
    use super::*;

    /// Story 6.2 review F234, F235.
    #[test]
    fn a_top_list_is_a_name_list_or_a_cranlogs_csv() {
        let same = |n: &str| (!n.is_empty() && !n.contains(' ')).then(|| n.to_owned());
        assert_eq!(
            parse_top_list("Rcpp\n# c\n\nrlang\nRcpp\n", same),
            ["Rcpp", "rlang"]
        );
        assert_eq!(
            parse_top_list("package,count\n\"Rcpp\",123\nrlang, 99\n", same),
            ["Rcpp", "rlang"]
        );
        assert_eq!(
            top_list_ranking(Ok(vec!["a".into()])),
            Some(vec!["a".into()])
        );
        assert_eq!(top_list_ranking(Ok(vec![])), None, "empty: downloads rank");
        let unreadable = Err(Error::new(RegistryCode::RequestInvalid, "gone"));
        assert_eq!(
            top_list_ranking(unreadable),
            None,
            "unreadable: downloads rank"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Making a package's entries goes on when its sync is stopped, and the
    /// turn with it.
    #[tokio::test]
    async fn entries_being_made_keep_the_turn() {
        #[derive(Debug)]
        struct Slow(
            std::sync::mpsc::SyncSender<()>,
            Mutex<std::sync::mpsc::Receiver<()>>,
        );
        impl IndexPackage for Slow {
            fn weight(&self) -> u64 {
                0
            }
            fn entries(&self) -> Vec<UpstreamEntry> {
                let _ = self.0.send(());
                let _ = self.1.lock().unwrap().recv();
                Vec::new()
            }
        }
        let (began, begins) = std::sync::mpsc::sync_channel(1);
        let (end, ends) = std::sync::mpsc::sync_channel(1);
        let slow: Box<dyn IndexPackage> = Box::new(Slow(began, Mutex::new(ends)));
        let (turns, repo) = (crate::index_turn::IndexTurns::default(), RepoId::new());
        let index = Arc::new(HeldIndexes {
            packages: Indexes::from([("p".to_owned(), vec![(String::new(), slow)])]),
            _turn: turns.try_take(repo).map(Arc::new),
        });
        let sync = tokio::spawn(async move { listed_files(&index, vec!["p".to_owned()]).await });
        tokio::task::spawn_blocking(move || begins.recv().unwrap())
            .await
            .unwrap();
        sync.abort();
        assert!(sync.await.is_err());
        assert!(turns.anothers(RepoId::new()), "it is still at it");
        end.send(()).unwrap();
        while turns.anothers(RepoId::new()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn entry(filename: String, url: &str) -> UpstreamEntry {
        UpstreamEntry {
            version: "1".to_owned(),
            filename,
            url: url.to_owned(),
            sha256: None,
            size: None,
            yanked: None,
            upload_time: None,
            prerelease: false,
            facts_extra: BTreeMap::new(),
            meta: Value::Null,
        }
    }

    #[test]
    fn a_refused_url_does_not_hide_a_later_listing_of_the_file() {
        let (base, url) = ("https://up.example", "https://up.example/a/");
        let mut m = Merged::default();
        let first = vec![
            entry("x".to_owned(), "http://127.0.0.1/x"),
            entry("y".to_owned(), "1/y"),
        ];
        assert_eq!(m.add(base, url, first), ["x"]);
        let second = vec![entry("x".to_owned(), "2/x"), entry("y".to_owned(), "2/y")];
        assert!(m.add(base, url, second).is_empty());
        let got: Vec<&str> = m.files.iter().map(|f| f.url.as_str()).collect();
        assert_eq!(
            got,
            ["https://up.example/a/1/y", "https://up.example/a/2/x"]
        );
    }

    /// With each file compared with every other, these are 90 billion
    /// comparisons, minutes of work; it takes some seconds in a debug build.
    #[test]
    fn files_listed_twice_are_looked_up_not_searched_for() {
        const FILES: usize = 300_000;
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (base, url) = ("https://up.example", "https://up.example/a/");
            let mut m = Merged::default();
            for page in ["1", "2"] {
                let files = (0..FILES).map(|i| entry(format!("{i:0>9}"), page));
                m.add(base, url, files.collect());
            }
            let first = m.files.iter().all(|f| f.url.ends_with('1'));
            let _ = done.send((m.files.len(), first));
        });
        let got = wait.recv_timeout(Duration::from_secs(60));
        assert_eq!(got.expect("within a minute"), (FILES, true));
    }

    #[test]
    fn a_group_is_bounded_by_packages_and_by_weight() {
        let of = |weights: &[u64]| -> Vec<usize> {
            let named = weights.iter().enumerate();
            let named = named.map(|(i, w)| (format!("p{i:05}"), *w)).collect();
            groups(&named, 32 << 20).iter().map(Vec::len).collect()
        };
        assert_eq!(of(&[]), Vec::<usize>::new());
        assert_eq!(of(&[1; 1_201]), [500, 500, 201]);
        assert_eq!(group_weight(DEFAULT_MAX_INDEX), 32 << 20);
        assert_eq!(group_weight(512 << 20), 8 << 20);
        let most = 32 << 20;
        let half = most / 2;
        assert_eq!(of(&[half, half, 1, 10 * most, 1, 1]), [2, 1, 1, 2]);
        assert_eq!(of(&[u64::MAX, u64::MAX]), [1, 1]);
    }
}

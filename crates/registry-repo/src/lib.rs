//! Repository types and the services around them (spine AD-12, AD-13;
//! arch-epic E01 AD-36, AD-37): the [`types::RepoType`] contract, the
//! registry of types in this binary, hosted uploads, rendering of index
//! documents on membership events, and serving them by digest-addressed
//! ETag.

pub mod advisories;
pub mod aliases;
pub mod ext_pool;
pub mod git;
mod index_turn;
pub mod links;
pub mod mcp;
mod parts;
mod phases;
pub mod proxy;
pub mod publish;
mod room;
pub mod sbom;
pub mod search;
pub mod settings;
pub mod sysreqs;
pub mod texts;
mod turn;
pub mod types;
pub mod upstream;
pub mod views;
pub mod weight;

use bytes::Bytes;
use openseat_telemetry::Metrics;
pub use proxy::SweptFile;
pub use publish::{PackageState, TagState};
/// A body of bytes arriving (uploads, job outputs).
pub use registry_blob::ByteStream;
use registry_blob::signed::Signer;
use registry_blob::{BlobBody, BlobStore, ByteRange, PromotedBlob, ReadGrant};
use registry_lifecycle::{Download, Lifecycle, NewArtifact, Source, Staged};
pub use registry_lifecycle::{SupersedeCause, Supersession};
use registry_store::{
    Blob, Decision, IndexDoc, Job, Outbox, Render, Repository, Store, StoreError,
};
use registry_types::event::priority;
use registry_types::id::{RepoId, RowId};
use registry_types::time::SharedClock;
use registry_types::{
    DecisionState, Digest, Error, Principal, RegistryCode, RepoKind, RepoState, Result,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{Notify, Semaphore};
use types::{ArchiveReader, MemberFileView, RenderCtx, RepoType, TypeError, UploadInput};

/// The repository types of this process: those compiled into the binary
/// and the scripted ones loaded since start (E04 R4: a script is loaded or
/// replaced without a release). Clones share one registry.
#[derive(Clone, Default)]
pub struct TypeRegistry {
    types: Arc<std::sync::RwLock<BTreeMap<String, Arc<dyn RepoType>>>>,
    /// Story 10.3: the family types (`agent-plugin`) and their built-in
    /// formats, the family type's own script first (`claude-code`). A
    /// further format is a type declaring the family ([`RepoType::family`]).
    families: Arc<std::sync::RwLock<BTreeMap<String, Vec<String>>>>,
}

/// The repository setting naming a family type's format (`config.format`).
pub const FORMAT_FIELD: &str = "format";

impl TypeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<String, Arc<dyn RepoType>>> {
        self.types.read().unwrap_or_else(|p| p.into_inner())
    }

    /// Adds `t` while the registry is being built.
    pub fn register(&mut self, t: Arc<dyn RepoType>) {
        self.replace(t);
    }

    /// Adds `t`, or replaces the type of its name, in every clone of this
    /// registry at once (a script loaded or replaced at runtime); returns
    /// the one replaced.
    pub fn replace(&self, t: Arc<dyn RepoType>) -> Option<Arc<dyn RepoType>> {
        self.types
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(t.manifest().name.clone(), t)
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn RepoType>> {
        self.read().get(name).cloned()
    }

    /// Every type, by name.
    pub fn all(&self) -> Vec<Arc<dyn RepoType>> {
        self.read().values().cloned().collect()
    }

    /// Story 10.3: declares `family` a family type whose own script is
    /// the formats `builtin` (the first is a repository's format when it
    /// names none).
    pub fn declare_family(&self, family: &str, builtin: &[&str]) {
        self.families
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                family.to_owned(),
                builtin.iter().map(|f| (*f).to_owned()).collect(),
            );
    }

    /// Whether `name` is a family type.
    pub fn is_family(&self, name: &str) -> bool {
        self.families
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(name)
    }

    /// Whether `format` is a built-in format of some family (a name no
    /// loaded format may take).
    pub fn is_builtin_format(&self, format: &str) -> bool {
        self.families
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .any(|b| b.iter().any(|f| f == format))
    }

    /// The formats of `family`: its built-in ones, then the loaded types
    /// declaring it, by name; `None` for a type that is not a family.
    pub fn formats(&self, family: &str) -> Option<Vec<String>> {
        let mut out = self
            .families
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(family)?
            .clone();
        for t in self.read().values() {
            if t.family() == Some(family) && !out.contains(&t.manifest().name) {
                out.push(t.manifest().name.clone());
            }
        }
        Some(out)
    }

    /// The type serving `family`'s format `format` (`None` reads as the
    /// family's first): the family type for a built-in format, else the
    /// loaded type of that name declaring the family. `None` when the
    /// family or format is unknown. A type that is no family is its own
    /// only "format" when `format` is `None`.
    pub fn format_type(&self, family: &str, format: Option<&str>) -> Option<Arc<dyn RepoType>> {
        let builtin = self
            .families
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(family)
            .cloned();
        match (builtin, format) {
            (None, None) => self.get(family),
            (None, Some(_)) => None,
            (Some(_), None) => self.get(family),
            (Some(b), Some(f)) if b.iter().any(|x| x == f) => self.get(family),
            (Some(_), Some(f)) => self.get(f).filter(|t| t.family() == Some(family)),
        }
    }
}

/// The format a repository's stored config names (`config.format`).
pub fn configured_format(config: &serde_json::Value) -> Option<&str> {
    config.get(FORMAT_FIELD).and_then(serde_json::Value::as_str)
}

/// A promoted blob read by ranges, for a scripted type's archive (E04 R2:
/// no whole-archive buffer). Reads block on the runtime from the
/// extension pool's threads, never from a runtime thread.
struct BlobRange {
    blobs: BlobStore,
    blob: PromotedBlob,
    rt: tokio::runtime::Handle,
}

impl types::RangeSource for BlobRange {
    fn size(&self) -> u64 {
        self.blob.size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let size = self.blob.size();
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let len = (buf.len() as u64).min(size - offset);
        let got = self
            .rt
            .block_on(self.blobs.read_range(&self.blob, offset, len))
            .map_err(|e| std::io::Error::other(e.message))?;
        let n = got.len().min(buf.len());
        buf[..n].copy_from_slice(&got[..n]);
        Ok(n)
    }
}

/// A judgement made while the archive's store failed a read is no
/// judgement of the upload: the type saw an unreadable archive, whatever it
/// concluded, so the call fails `blob.unavailable` and stages nothing.
fn unless_unreadable<T>(
    judged: std::result::Result<T, types::TypeError>,
    archive: &ArchiveReader,
) -> Result<std::result::Result<T, types::TypeError>> {
    match archive.source_error() {
        Some(e) => Err(Error::new(
            RegistryCode::BlobUnavailable,
            format!("the archive could not be read: {e}"),
        )),
        None => Ok(judged),
    }
}

/// The variant of a doc that has only one.
pub const DEFAULT_VARIANT: &str = "default";

/// The media type of a PEP 740 provenance object (the Integrity API).
pub const PROVENANCE_MEDIA_TYPE: &str = "application/vnd.pypi.integrity.v1+json";

fn no_provenance() -> Error {
    Error::new(RegistryCode::RequestNotFound, "the file has no provenance")
}

/// An attestation verified against an upload's declared digest and file
/// name, to be stored with the file (story 7.2): the attestation
/// re-serialised from its verified fields (code review F7) and the
/// trusted publisher its signer was bound to.
#[derive(Clone, Debug, PartialEq)]
pub struct PendingAttestation {
    pub predicate_type: String,
    pub bundle: serde_json::Value,
    pub publisher: serde_json::Value,
    pub integrated_time: i64,
    pub log_index: i64,
}

/// How [`Repos::download_provenance`] answers: PEP 740's provenance
/// object (story 7.2), or npm's list of Sigstore bundles (story 8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvenanceShape {
    Pep740,
    Bundles,
}

/// One of the upload permits ([`Repos::upload_permit`]), released when
/// dropped.
#[derive(Debug)]
pub struct UploadPermit {
    _held: tokio::sync::OwnedSemaphorePermit,
}

/// The outcome of an upload.
#[derive(Clone, Debug, PartialEq)]
pub struct Uploaded {
    pub decision: Decision,
    pub digest: Digest,
    /// False when the repository already held this exact file.
    pub created: bool,
}

/// A served index document.
pub enum IndexResponse {
    NotModified {
        etag: String,
    },
    Body {
        etag: String,
        media_type: String,
        body: BlobBody,
    },
}

/// The strong ETag of a digest-addressed document or file.
pub fn etag(d: &Digest) -> String {
    format!("\"{d}\"")
}

/// Whether an `If-None-Match` value matches `etag` (`*` or any listed tag;
/// a weak `W/` prefix compares by tag).
pub fn if_none_match_hits(header: &str, etag: &str) -> bool {
    header
        .split(',')
        .map(str::trim)
        .any(|t| t == "*" || t.strip_prefix("W/").unwrap_or(t) == etag)
}

/// Repository services.
#[derive(Clone)]
pub struct Repos<S> {
    store: S,
    blobs: BlobStore,
    lifecycle: Lifecycle<S>,
    types: TypeRegistry,
    clock: SharedClock,
    metrics: Metrics,
    max_upload: u64,
    /// One permit per upload in progress (`limits.max_concurrent_uploads`):
    /// validation holds a whole archive in memory, so this bounds memory.
    uploads: Arc<Semaphore>,
    max_concurrent_uploads: usize,
    public_url: String,
    proxy: proxy::ProxyConfig,
    /// One permit per request held for a first fetch (`first_fetch.max_held`).
    held: Arc<Semaphore>,
    /// Woken after every decision move in this process (AD-38).
    wake: Arc<Notify>,
    /// Where scripted types run, off the async runtime (AD-36 amended).
    ext_pool: ext_pool::ExtPool,
    upstream: upstream::Upstream,
    /// Upstream metadata reads in progress, shared by the requests that
    /// wait on them.
    refreshes: proxy::Refreshes,
    /// Root pre-scan rounds (story 5.1 review F28).
    root_prescans: proxy::RootPrescans,
    prescans: proxy::Prescans,
    /// Room for the packages of very many files.
    room: room::Room,
    /// How many observed files renders and pre-scans have loaded.
    observations_read: Arc<std::sync::atomic::AtomicU64>,
    signer: Option<Signer>,
    /// Wakes this process's job workers after an enqueue.
    notify_jobs: Arc<dyn Fn() + Send + Sync>,
    /// Virtual and dated documents rendered by this process.
    view_renders: Arc<std::sync::atomic::AtomicU64>,
    /// Parsed search corpora by digest (code review 8.1 F49).
    search_cache: Arc<search::CorpusCache>,
    /// Story 10.2: the parsed MCP server corpora (`json_api` `mcp_servers`).
    mcp_cache: Arc<search::CorpusCache<mcp::Entry>>,
    /// Aggregate parts root renders read from the blob store, and copied
    /// from the previous document (story 5.3 splice).
    parts_read: Arc<std::sync::atomic::AtomicU64>,
    parts_spliced: Arc<std::sync::atomic::AtomicU64>,
    /// Which sync holds a whole upstream index in memory now.
    index_turns: index_turn::IndexTurns,
    elsewhere: proxy::Elsewhere,
    max_turn: std::time::Duration,
    /// One permit per package that root renders render now for having no
    /// documents ([`Repos::render_never_rendered`]).
    fills: Arc<Semaphore>,
    /// How many permits `fills` has.
    max_fills: u32,
    /// When this process last queued each proxy's `proxy.sync`.
    last_sync: Arc<std::sync::Mutex<std::collections::HashMap<RepoId, Instant>>>,
    /// Story 7.2 (preview, owner decision D1): whether stored attestations
    /// are listed (`provenance`) and served (Integrity API). Off, pages
    /// list none and the Integrity API answers not found.
    provenance: bool,
    /// E06 story 6.2: the jobs written with a binary demand record (the
    /// on-demand build tier's `build.demand`).
    demand_jobs: DemandJobs,
    /// Where a render keeps its temporary files ([`texts`]).
    scratch: Arc<std::path::Path>,
    /// `limits.max_package_doc` (code review 8.1 F52): the largest a
    /// package's documents may grow by an upload.
    max_package_doc: u64,
}

/// The jobs to enqueue with a binary demand record of (repository,
/// package, version, wanted) (see [`Repos::with_demand_jobs`]).
pub type DemandJobs = Arc<
    dyn Fn(&Repository, &str, &str, &BTreeMap<String, String>) -> Vec<registry_store::NewJob>
        + Send
        + Sync,
>;

/// `limits.max_package_doc`'s default (code review 8.1 F52).
pub const DEFAULT_MAX_PACKAGE_DOC: u64 = 64 << 20;

/// How long a root render with aggregates waits after a package render
/// asked for it, so the package renders meanwhile share it (review F17).
pub const ROOT_RENDER_DEBOUNCE_MS: i64 = 500;

/// How many never rendered packages root renders render at once at most,
/// all of this process's together (E09 story 3).
const MAX_FILLS: usize = 8;

/// How many of `most` permits the render of a package takes whose observed
/// files weigh `weight` bytes: one for every 8 MiB begun.
fn permits(weight: Option<u64>, most: u32) -> u32 {
    let of = weight.unwrap_or_default().div_ceil(8 << 20);
    u32::try_from(of).unwrap_or(u32::MAX).clamp(1, most.max(1))
}

/// That number on a machine of `cores` with `connections` to the store:
/// half of these, each package using one at a time, so that requests and
/// jobs have the rest; and two for each core, as a render waits for the
/// store and the blobs about as long as it works.
fn fills(connections: usize, cores: usize) -> usize {
    (connections / 2).min(cores * 2).clamp(1, MAX_FILLS)
}

/// The packages a repository's root leaves out because they fail to render
/// (E09 story 3), kept beside the root: `packages` at most
/// [`NOT_RENDERED_LISTED`] of `count`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NotRendered {
    pub count: usize,
    pub packages: BTreeMap<String, RenderFailure>,
}

/// Why a package does not render, and since when.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RenderFailure {
    pub error: String,
    pub since: registry_types::Millis,
}

const NOT_RENDERED_LISTED: usize = 1_000;
/// Where [`NotRendered`] is stored: no path is served from it.
const NOT_RENDERED_KEY: &str = "@packages";
const NOT_RENDERED_VARIANT: &str = "@not_rendered";

/// Seconds a refused upload is told to wait (`Retry-After`).
pub const UPLOAD_RETRY_AFTER_SECS: u64 = 1;

impl<S: Store + Send + Sync> Repos<S> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: S,
        blobs: BlobStore,
        lifecycle: Lifecycle<S>,
        types: TypeRegistry,
        clock: SharedClock,
        metrics: Metrics,
        max_upload: u64,
        max_concurrent_uploads: usize,
        public_url: String,
        scratch: &std::path::Path,
    ) -> Self {
        let max_concurrent_uploads = max_concurrent_uploads.max(1);
        let upstream = upstream::Upstream::new().with_metrics(metrics.clone());
        Self {
            store,
            blobs,
            lifecycle,
            types,
            clock,
            metrics,
            max_upload,
            uploads: Arc::new(Semaphore::new(max_concurrent_uploads)),
            max_concurrent_uploads,
            public_url,
            proxy: proxy::ProxyConfig::default(),
            held: Arc::new(Semaphore::new(proxy::ProxyConfig::default().max_held)),
            wake: Arc::new(Notify::new()),
            ext_pool: ext_pool::ExtPool::new(ext_pool::DEFAULT_THREADS),
            upstream,
            refreshes: proxy::Refreshes::default(),
            root_prescans: proxy::RootPrescans::default(),
            prescans: proxy::Prescans::default(),
            room: room::Room::default(),
            observations_read: Arc::default(),
            signer: None,
            notify_jobs: Arc::new(|| {}),
            view_renders: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            search_cache: Arc::default(),
            mcp_cache: Arc::new(search::CorpusCache::new(mcp::parse_corpus)),
            parts_read: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            parts_spliced: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            index_turns: index_turn::IndexTurns::default(),
            elsewhere: proxy::Elsewhere::default(),
            max_turn: index_turn::MAX_TURN,
            fills: Arc::new(Semaphore::new(1)),
            max_fills: 1,
            last_sync: Arc::default(),
            provenance: true,
            demand_jobs: Arc::new(|_, _, _, _| Vec::new()),
            max_package_doc: DEFAULT_MAX_PACKAGE_DOC,
            scratch: scratch.into(),
        }
    }

    /// How many connections to its store this process has
    /// (`store.max_connections`, `store.sqlite_readers`): bounds how many
    /// packages a root render renders at once.
    #[must_use]
    pub fn with_store_connections(mut self, connections: u32) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let connections = usize::try_from(connections).unwrap_or(usize::MAX);
        let n = fills(connections, cores);
        self.fills = Arc::new(Semaphore::new(n));
        self.max_fills = u32::try_from(n).unwrap_or(u32::MAX);
        self
    }

    /// The jobs written with each binary demand record (E06 story 6.2).
    #[must_use]
    pub fn with_demand_jobs(mut self, f: DemandJobs) -> Self {
        self.demand_jobs = f;
        self
    }

    /// `limits.max_package_doc` (code review 8.1 F52).
    #[must_use]
    pub fn with_max_package_doc(mut self, limit: u64) -> Self {
        self.max_package_doc = limit;
        self
    }

    /// Whether provenance is listed and served (`[attestations] enabled`;
    /// story 7.2, preview).
    #[must_use]
    pub fn with_provenance(mut self, enabled: bool) -> Self {
        self.provenance = enabled;
        self
    }

    /// Proxy behaviour: first-fetch limits, the wake-up shared with the
    /// lifecycle's change hook, and the job workers' wake-up.
    #[must_use]
    pub fn with_proxy(
        mut self,
        cfg: proxy::ProxyConfig,
        wake: Arc<Notify>,
        notify_jobs: Arc<dyn Fn() + Send + Sync>,
    ) -> Self {
        self.held = Arc::new(Semaphore::new(cfg.max_held));
        self.proxy = cfg;
        self.wake = wake;
        self.notify_jobs = notify_jobs;
        self
    }

    /// The pool scripted types run on (`extensions.pool.threads`).
    #[must_use]
    pub fn with_ext_pool(mut self, pool: ext_pool::ExtPool) -> Self {
        self.ext_pool = pool;
        self
    }

    pub fn ext_pool(&self) -> &ext_pool::ExtPool {
        &self.ext_pool
    }

    /// Runs `f` with `t`: on the extension pool when `t` is scripted (a
    /// call can block for its wall limit), here when it is native.
    pub(crate) async fn with_type<T: Send + 'static>(
        &self,
        t: &Arc<dyn RepoType>,
        f: impl FnOnce(&dyn RepoType) -> std::result::Result<T, TypeError> + Send + 'static,
    ) -> std::result::Result<T, TypeError> {
        if t.script_digest().is_none() {
            return f(t.as_ref());
        }
        let t = Arc::clone(t);
        self.ext_pool.run(move || f(t.as_ref())).await
    }

    /// [`Self::with_type`] for work over an archive somebody else made: off
    /// the async runtime for a native type too, whose walk of a large or
    /// hostile one can take seconds.
    pub(crate) async fn with_archive<T: Send + 'static>(
        &self,
        t: &Arc<dyn RepoType>,
        f: impl FnOnce(&dyn RepoType) -> std::result::Result<T, TypeError> + Send + 'static,
    ) -> std::result::Result<T, TypeError> {
        if t.script_digest().is_some() {
            return self.with_type(t, f).await;
        }
        let t = Arc::clone(t);
        match tokio::task::spawn_blocking(move || f(t.as_ref())).await {
            Ok(r) => r,
            // As it would have been on this task.
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(e) => Err(TypeError::fault(
                RegistryCode::RequestBusy,
                format!("the archive was not read: {e}"),
            )),
        }
    }

    /// The signer of blob URLs for leased jobs (signed-blob-url.md).
    #[must_use]
    pub fn with_signer(mut self, signer: Signer) -> Self {
        self.signer = Some(signer);
        self
    }

    pub fn signer(&self) -> Option<&Signer> {
        self.signer.as_ref()
    }

    pub fn public_url(&self) -> &str {
        &self.public_url
    }

    /// Requests held for a first fetch now (at most `first_fetch.max_held`).
    pub fn held_now(&self) -> usize {
        self.proxy
            .max_held
            .saturating_sub(self.held.available_permits())
    }

    /// Uploads holding a permit now (at most `limits.max_concurrent_uploads`).
    pub fn uploads_in_progress(&self) -> usize {
        self.max_concurrent_uploads
            .saturating_sub(self.uploads.available_permits())
    }

    pub fn types(&self) -> &TypeRegistry {
        &self.types
    }

    pub fn lifecycle(&self) -> &Lifecycle<S> {
        &self.lifecycle
    }

    /// The type serving `repo`: its `repo_type`, or for a family type
    /// the format its `config.format` names (story 10.3).
    pub fn repo_type(&self, repo: &Repository) -> Result<Arc<dyn RepoType>> {
        let format = configured_format(&repo.config);
        self.types
            .format_type(&repo.repo_type, format)
            .ok_or_else(|| {
                let mut detail = serde_json::json!({ "repo_type": repo.repo_type });
                if let Some(f) = format {
                    detail["format"] = serde_json::json!(f);
                }
                Error::new(
                    RegistryCode::RepoTypeUnknown,
                    "the repository type is not in this binary",
                )
                .with_detail(detail)
            })
    }

    /// Uploads a file to a hosted repository: stage and hash the bytes,
    /// promote them, let the type validate the archive (it parses, never
    /// runs), then stage the decision and move it to `scanning` or
    /// `rejected` (story 1.1 crit 4, 5, 7, 8). Without `publish_allowed`
    /// (the uploader may stage but not publish) the new decision is held
    /// for someone with `publish` (AD-57).
    pub async fn upload(
        &self,
        p: &Principal,
        repo: &Repository,
        up: (&str, &str, &str),
        body: ByteStream,
        declared: Option<Digest>,
        publish_allowed: bool,
    ) -> Result<Uploaded> {
        self.upload_attested(p, repo, up, body, declared, publish_allowed, Vec::new())
            .await
    }

    /// [`Repos::upload`] with attestations verified against `declared` and
    /// the file name `up.2` (story 7.2; AD-22). They are stored for this
    /// file of this repository, with an `attestation.recorded` event, in
    /// the transaction that stages it (code review F1, F3): an upload the
    /// type refuses, a file another digest holds, or a crash before the
    /// stage leaves none, and a page that lists the file lists its
    /// provenance from the start. An upload of a file already staged
    /// records none (its provenance is its first upload's).
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_attested(
        &self,
        p: &Principal,
        repo: &Repository,
        up: (&str, &str, &str),
        body: ByteStream,
        declared: Option<Digest>,
        publish_allowed: bool,
        attestations: Vec<PendingAttestation>,
    ) -> Result<Uploaded> {
        self.upload_permitted(
            p,
            repo,
            up,
            body,
            declared,
            publish_allowed,
            attestations,
            None,
        )
        .await
    }

    /// One of the `limits.max_concurrent_uploads` permits, or the 503
    /// (with Retry-After) an upload over the limit gets. A package
    /// document holds its tarball in memory before it is uploaded, so it
    /// takes its upload's permit before its body is read (code review 8.2
    /// F94): one bound for both upload routes, never a queue.
    pub fn upload_permit(&self) -> Result<UploadPermit> {
        self.uploads
            .clone()
            .try_acquire_owned()
            .map(|held| UploadPermit { _held: held })
            .map_err(|_| {
                Error::new(
                    RegistryCode::RequestBusy,
                    "too many uploads are in progress; retry shortly",
                )
                .with_detail(serde_json::json!({
                    "limit": self.max_concurrent_uploads,
                    "retry_after": UPLOAD_RETRY_AFTER_SECS,
                }))
            })
    }

    /// [`Repos::upload_attested`] under `permit` when the caller took one
    /// ([`Repos::upload_permit`]), else under one it takes.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_permitted(
        &self,
        p: &Principal,
        repo: &Repository,
        up: (&str, &str, &str),
        body: ByteStream,
        declared: Option<Digest>,
        publish_allowed: bool,
        attestations: Vec<PendingAttestation>,
        permit: Option<UploadPermit>,
    ) -> Result<Uploaded> {
        if !attestations.is_empty() && declared.is_none() {
            return Err(Error::new(
                RegistryCode::RequestInvalid,
                "attestations are verified against a declared digest",
            ));
        }
        if repo.kind != RepoKind::Hosted {
            return Err(Error::new(
                RegistryCode::RepoKindMismatch,
                "only a hosted repository takes uploads",
            )
            .with_detail(serde_json::json!({ "kind": repo.kind.as_str() })));
        }
        if repo.state != RepoState::Active {
            return Err(
                Error::new(RegistryCode::RepoReadOnly, "the repository takes no writes")
                    .with_detail(serde_json::json!({ "state": repo.state.as_str() })),
            );
        }
        let t = self.repo_type(repo)?;
        let package = t
            .normalise_name(up.0)
            .map_err(types::TypeError::into_error)?;
        if let Some(code) = t.case_twin_code()
            && let Some(twin) = self.store.package_case_twin(repo.id, &package).await?
        {
            return Err(types::TypeError::new(
                code,
                format!("`{package}` differs from the existing package `{twin}` only by case"),
            )
            .into_error());
        }
        // A file the type will not place beside the package's others
        // (story 5.2 review F25: one tree per Bioconductor package).
        if let Some(e) = t.placement_conflict(
            &package,
            up.2,
            &self.store.claimed_filenames(repo.id, &package).await?,
        ) {
            return Err(e.into_error());
        }
        // Held until the upload is decided; over the limit the caller is
        // told to come back (503 + Retry-After).
        let _permit = match permit {
            Some(p) => p,
            None => self.upload_permit()?,
        };
        let staged = self.blobs.stage(body, self.max_upload).await?;
        let blob = self.blobs.promote(staged, declared).await?;
        self.ingest_attested(
            p,
            repo,
            &t,
            &blob,
            (&package, up.1, up.2),
            Source::Upload,
            priority::HOSTED_UPLOAD,
            !publish_allowed,
            attestations,
            None,
        )
        .await
    }

    /// Stores a job output a worker streams up (E06: a runner's binary or
    /// build log, `PUT /api/v1/jobs/{id}/outputs`): staged, hashed and
    /// promoted, at most `limit` bytes. The caller records whose it is.
    pub async fn put_output(&self, body: ByteStream, limit: u64) -> Result<PromotedBlob> {
        let staged = self.blobs.stage(body, limit).await?;
        self.blobs.promote(staged, None).await
    }

    /// What `read` finds in the stored archive `digest` (a job output not
    /// yet published); `None` for one larger than any repository takes. A
    /// store that fails a read is an error, never an answer.
    pub async fn read_output<T>(
        &self,
        digest: Digest,
        read: impl FnOnce(&ArchiveReader) -> T,
    ) -> Result<Option<T>> {
        let blob = self.blobs.promoted(digest).await?.ok_or_else(|| {
            Error::new(
                RegistryCode::BlobUnavailable,
                "the output's blob is not stored",
            )
            .with_detail(serde_json::json!({ "digest": digest.to_string() }))
        })?;
        if blob.size() > self.max_upload {
            return Ok(None);
        }
        let archive = ArchiveReader::new(Arc::new(
            self.blobs.read_promoted(&blob, self.max_upload).await?,
        ));
        Ok(Some(read(&archive)))
    }

    /// Publishes the stored blob `digest` as `names` (package, version,
    /// file name) in the hosted or proxy (story 6.2) `repo`, derived from the published decision
    /// `source` (an E06 binary; OQ-21): the repository type validates it
    /// as it does an upload, then it is staged linked to `source` and
    /// published with basis `derived`, with no scan and no review. The
    /// same bytes already there are returned as they are; a refusal by the
    /// type stages nothing.
    pub async fn ingest_derived(
        &self,
        repo: &Repository,
        source: &Decision,
        digest: Digest,
        names: (&str, &str, &str),
    ) -> Result<Decision> {
        let (artifact, blob, facts) = self.derived_file(repo, digest, names).await?;
        let d = match self
            .lifecycle
            .stage_derived(
                &Principal::system(),
                repo,
                artifact,
                &blob,
                facts,
                source.id,
            )
            .await?
        {
            Staged::New(d, _) => d,
            Staged::Existing(d) if d.state == DecisionState::Staged => d,
            Staged::Existing(d) => return Ok(d),
        };
        match self.lifecycle.publish_derived(repo, &d).await {
            Ok(d) => Ok(d),
            // Another result published the same bytes first.
            Err(e) if e.code == RegistryCode::ConflictRevision => Ok(self
                .store
                .decision(d.id)
                .await?
                .ok_or(StoreError::NotFound)?),
            Err(e) => Err(e),
        }
    }

    /// Replaces the published built binary of decision `old` in `repo` with
    /// the stored blob `digest`, another build of its source, under the same
    /// file name (E06 story 6.7, owner decision F244): validated as
    /// [`Self::ingest_derived`] does, then
    /// [`Lifecycle::supersede_derived`]. A refusal by the type writes nothing.
    pub async fn supersede_derived(
        &self,
        repo: &Repository,
        old: &Decision,
        digest: Digest,
        why: &registry_lifecycle::Supersession,
    ) -> Result<Decision> {
        let names = (
            old.package.as_str(),
            old.version.as_str(),
            old.filename.as_str(),
        );
        let (artifact, blob, facts) = self.derived_file(repo, digest, names).await?;
        self.lifecycle
            .supersede_derived(repo, old, artifact, &blob, facts, why)
            .await
    }

    /// The stored blob `digest` as the repository type reads it under
    /// `names` (package, version, file name), as it does an upload.
    async fn derived_file(
        &self,
        repo: &Repository,
        digest: Digest,
        names: (&str, &str, &str),
    ) -> Result<(NewArtifact, PromotedBlob, serde_json::Value)> {
        if !matches!(repo.kind, RepoKind::Hosted | RepoKind::Proxy) {
            return Err(Error::new(
                RegistryCode::RepoKindMismatch,
                "derived files are published into hosted and proxy repositories only",
            ));
        }
        let blob = self.blobs.promoted(digest).await?.ok_or_else(|| {
            Error::new(
                RegistryCode::BlobUnavailable,
                "the derived file's blob is not stored",
            )
            .with_detail(serde_json::json!({ "digest": digest.to_string() }))
        })?;
        let t = self.repo_type(repo)?;
        let input = UploadInput {
            package: names.0.to_owned(),
            version: names.1.to_owned(),
            filename: names.2.to_owned(),
            size: blob.size(),
            source: types::UploadSource::Upstream,
            upstream_meta: None,
        };
        let archive = ArchiveReader::new(Arc::new(
            self.blobs.read_promoted(&blob, self.max_upload).await?,
        ));
        let probe = archive.clone();
        let judged = self
            .with_archive(&t, move |t| {
                let v = t.validate(&input, &archive)?;
                let facts = t.facts(&v, &archive)?;
                Ok((v, facts))
            })
            .await;
        let (v, facts) =
            unless_unreadable(judged, &probe)?.map_err(types::TypeError::into_error)?;
        let manifest = t.manifest();
        let artifact = NewArtifact {
            repo_type: manifest.name.clone(),
            package: v.package.clone(),
            version: v.version.clone(),
            filename: v.filename.clone(),
            media_type: v.media_type.clone(),
            purl: v.purl.clone(),
            script_digest: t.script_digest().map(str::to_owned),
        };
        Ok((artifact, blob, facts))
    }

    /// The rows and event of `attestations` about `file`, for the stage's
    /// transaction (code review F3). The attestation blobs are stored
    /// first, content-addressed, as sidecars are.
    async fn attestation_outbox(
        &self,
        p: &Principal,
        repo: &Repository,
        file: &registry_store::FileKey,
        attestations: Vec<PendingAttestation>,
    ) -> Result<Outbox> {
        let now = self.clock.now();
        let mut ob = Outbox::new();
        let mut recorded = Vec::new();
        for a in attestations {
            let bytes = serde_json::to_vec(&a.bundle).map_err(|e| {
                Error::new(
                    RegistryCode::RequestInvalid,
                    format!("an attestation cannot be stored: {e}"),
                )
            })?;
            let bundle = self.blobs.put_doc(Bytes::from(bytes)).await?;
            recorded.push(serde_json::json!({
                "predicate_type": a.predicate_type,
                "bundle_digest": bundle.digest().to_string(),
                "publisher": a.publisher,
                "log_index": a.log_index,
            }));
            ob.trust(registry_store::TrustWrite::Attestation(
                registry_store::Attestation {
                    id: registry_types::id::RowId::new(),
                    created_at: now,
                    file: file.clone(),
                    predicate_type: a.predicate_type,
                    bundle_digest: bundle.digest(),
                    publisher: a.publisher,
                    verified_at: now,
                    integrated_time: a.integrated_time,
                    log_index: a.log_index,
                    created_by_kind: p.kind.as_str().to_owned(),
                    created_by_id: p.id.clone(),
                },
            ));
        }
        // Written only with the rows (a conflict aborts both: review F8).
        ob.event(
            registry_store::NewEvent::new(
                registry_types::event::ATTESTATION_RECORDED,
                p,
                registry_types::event::subject::ARTIFACT,
                file.digest,
                serde_json::json!({
                    "filename": file.filename,
                    "version": file.version,
                    "digest": file.digest.to_string(),
                    "attestations": recorded,
                }),
            )
            .repo(repo.org_id, repo.id)
            .digest(file.digest)
            .package(&file.package),
        );
        Ok(ob)
    }

    /// The PEP 740 provenance object of a file (story 7.2, the Integrity
    /// API), through the file's own live gate: a file the view does not
    /// serve has no provenance either. Not found when no attestation is
    /// stored for its digest, or when the file came from a proxy (E07: no
    /// provenance for proxied files in 1.0).
    #[allow(clippy::too_many_arguments)]
    pub async fn download_provenance(
        &self,
        repo: &Repository,
        view: &views::View,
        package: &str,
        version: &str,
        filename: &str,
        if_none_match: Option<&str>,
        shape: ProvenanceShape,
    ) -> Result<(IndexResponse, Digest)> {
        let served = self
            .download_view(repo, view, package, version, filename, None, true)
            .await?;
        let Served::Blob(dl) = served else {
            return Err(no_provenance());
        };
        if !self.provenance {
            return Err(no_provenance());
        }
        let m = &dl.file.membership;
        // A proxied file has none in 1.0 (E07 note); a member repository
        // that is gone has none either.
        let hosted = self
            .store
            .repository(m.repo_id)
            .await?
            .is_some_and(|r| r.kind != RepoKind::Proxy);
        // Only this file's own records: its repository, its name, its
        // bytes (code review F1).
        let file = registry_store::FileKey {
            repo_id: m.repo_id,
            package: m.package.clone(),
            version: m.version.clone(),
            filename: m.filename.clone(),
            digest: dl.file.digest,
        };
        let records = if hosted {
            self.store.attestations(std::slice::from_ref(&file)).await?
        } else {
            Vec::new()
        };
        if records.is_empty() {
            return Err(no_provenance());
        }
        let mut bundles: Vec<(serde_json::Value, Vec<serde_json::Value>)> = Vec::new();
        for a in &records {
            let att: serde_json::Value =
                serde_json::from_slice(&self.doc_bytes(a.bundle_digest).await?).map_err(|_| {
                    Error::new(
                        RegistryCode::BlobUnavailable,
                        "a stored attestation does not parse",
                    )
                })?;
            match bundles.iter_mut().find(|(p, _)| *p == a.publisher) {
                Some((_, list)) => list.push(att),
                None => bundles.push((a.publisher.clone(), vec![att])),
            }
        }
        let (body, media_type) = match shape {
            ProvenanceShape::Pep740 => (
                serde_json::json!({
                    "version": 1,
                    "attestation_bundles": bundles
                        .into_iter()
                        .map(|(publisher, attestations)| serde_json::json!({
                            "publisher": publisher,
                            "attestations": attestations,
                        }))
                        .collect::<Vec<_>>(),
                }),
                PROVENANCE_MEDIA_TYPE,
            ),
            // E08 story 8.2: npm's attestations endpoint, one Sigstore
            // bundle per predicate type, as stored.
            ProvenanceShape::Bundles => {
                let mut list = Vec::new();
                for a in &records {
                    let bundle: serde_json::Value =
                        serde_json::from_slice(&self.doc_bytes(a.bundle_digest).await?)
                            .unwrap_or_default();
                    list.push(serde_json::json!({
                        "predicateType": a.predicate_type,
                        "bundle": bundle,
                    }));
                }
                (
                    serde_json::json!({ "attestations": list }),
                    "application/json",
                )
            }
        };
        // Rendered in memory, never written: a read writes nothing to the
        // blob store (code review F16). The ETag is its content digest.
        let bytes = Bytes::from(
            serde_json::to_vec(&body)
                .map_err(|e| Error::new(RegistryCode::BlobUnavailable, e.to_string()))?,
        );
        let digest = registry_blob::digest_of(&bytes);
        let tag = etag(&digest);
        let served = if if_none_match.is_some_and(|h| if_none_match_hits(h, &tag)) {
            IndexResponse::NotModified { etag: tag }
        } else {
            let total = bytes.len() as u64;
            IndexResponse::Body {
                etag: tag,
                media_type: media_type.to_owned(),
                body: BlobBody {
                    digest,
                    total,
                    range: 0..total,
                    stream: Box::pin(futures_util::stream::once(async move { Ok(bytes) })),
                },
            }
        };
        Ok((served, dl.file.digest))
    }

    /// Lets the type validate promoted bytes (it parses, never runs), then
    /// stages the decision and moves it to `scanning` (scans at `prio`) or
    /// `rejected`. Shared by hosted uploads and proxy fetches.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn ingest(
        &self,
        p: &Principal,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        blob: &PromotedBlob,
        names: (&str, &str, &str),
        source: Source,
        prio: i64,
        hold: bool,
        upstream_meta: Option<&serde_json::Value>,
    ) -> Result<Uploaded> {
        self.ingest_attested(
            p,
            repo,
            t,
            blob,
            names,
            source,
            prio,
            hold,
            Vec::new(),
            upstream_meta,
        )
        .await
    }

    /// [`Repos::ingest`] with verified attestations of the file `names.2`:
    /// stored with the new decision when the type accepts the file under
    /// that name (story 7.2 code review F3).
    #[allow(clippy::too_many_arguments)]
    async fn ingest_attested(
        &self,
        p: &Principal,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        blob: &PromotedBlob,
        names: (&str, &str, &str),
        source: Source,
        prio: i64,
        hold: bool,
        attestations: Vec<PendingAttestation>,
        upstream_meta: Option<&serde_json::Value>,
    ) -> Result<Uploaded> {
        let (package, version, filename) = names;
        let package = package.to_owned();
        let input = UploadInput {
            package: package.clone(),
            version: version.to_owned(),
            filename: filename.to_owned(),
            size: blob.size(),
            source: if source == Source::Upload {
                types::UploadSource::Client
            } else {
                types::UploadSource::Upstream
            },
            upstream_meta: if source == Source::Upload {
                None
            } else {
                upstream_meta.cloned()
            },
        };
        // A scripted type reads the archive by ranges, off the runtime; a
        // native one still gets it whole (deferred: native ranged reads).
        let archive = if t.script_digest().is_some() {
            if blob.size() > self.max_upload {
                return Err(Error::new(
                    RegistryCode::RequestTooLarge,
                    "the archive is too large to validate",
                )
                .with_detail(serde_json::json!({ "limit_bytes": self.max_upload })));
            }
            ArchiveReader::new(Arc::new(BlobRange {
                blobs: self.blobs.clone(),
                blob: blob.clone(),
                rt: tokio::runtime::Handle::current(),
            }))
        } else {
            ArchiveReader::new(Arc::new(
                self.blobs.read_promoted(blob, self.max_upload).await?,
            ))
        };
        let call_input = input.clone();
        let probe = archive.clone();
        let judged = self
            .with_archive(t, move |t| {
                let v = t.validate(&call_input, &archive)?;
                let facts = t.facts(&v, &archive)?;
                let mut sidecars = v.sidecars.clone();
                sidecars.extend(t.sidecars(&v, &archive)?);
                // Only what the manifest declares is stored and served.
                if let Some(sc) = sidecars
                    .iter()
                    .find(|sc| !t.manifest().sidecars.iter().any(|d| d.suffix == sc.suffix))
                {
                    return Err(TypeError::fault(
                        RegistryCode::ExtBadResult,
                        format!(
                            "the sidecar `{}` is not one the manifest declares",
                            sc.suffix
                        ),
                    ));
                }
                Ok((v, (facts, sidecars)))
            })
            .await;
        // A failure that is not the upload's (an operator's script, a wall
        // clock, a full pool, a blob store that failed a read) stages
        // nothing: no verdict against the publisher (ADR-003 ruling 9).
        let judged = unless_unreadable(judged, &probe)?;
        if let Err(e) = &judged
            && !e.is_refusal()
        {
            return Err(e.clone().into_error());
        }
        // Sidecars are stored before the decision, content-addressed, and
        // named in the facts (`sidecars.<suffix>`): a download of
        // `<file><suffix>` finds them through the file's own gate.
        let judged = match judged {
            Ok((v, (mut facts, sidecars))) => {
                if !sidecars.is_empty() {
                    let mut named = serde_json::Map::new();
                    for sc in sidecars {
                        let blob = self.blobs.put_doc(Bytes::from(sc.bytes)).await?;
                        named.insert(
                            sc.suffix,
                            serde_json::json!({
                                "digest": blob.digest().to_string(),
                                "media_type": sc.media_type,
                                "size": blob.size(),
                            }),
                        );
                    }
                    if let Some(obj) = facts.as_object_mut() {
                        obj.insert("sidecars".to_owned(), serde_json::Value::Object(named));
                    }
                }
                // Story 9.2: what the upstream said of a proxied file, kept
                // with its facts for a type that renders from it.
                if t.keeps_upstream_meta()
                    && let Some(meta) = upstream_meta.filter(|m| !m.is_null())
                    && let Some(obj) = facts.as_object_mut()
                {
                    obj.insert("upstream".to_owned(), meta.clone());
                }
                Ok((v, facts))
            }
            Err(e) => Err(e),
        };
        // Code review 8.1 F52: an upload may not grow its package's
        // documents past `limits.max_package_doc`; nothing is staged.
        if source == Source::Upload
            && let Ok((v, facts)) = &judged
        {
            let new = serde_json::to_vec(facts).map_or(0, |b| b.len() as u64);
            self.check_package_budget(repo, t, &v.package, new).await?;
            // Story 10.3 (code review 10.1 F283): nor add a package to a
            // bounded aggregate that has no room for one more entry.
            self.check_aggregate_budget(repo, t, &v.package).await?;
            // Story 9.1 (code review F150): an identity the repository's
            // claimed files already give another package, or a package
            // another identity, is refused; nothing is staged. Not atomic
            // with the claim: two concurrent first uploads can both pass
            // (deferred-work; the type's render keeps excluding a loser).
            if t.checks_identity() {
                let claimed = self.store.claimed_purls(repo.id).await?;
                if let Some(e) = t.identity_conflict(&v.package, &v.purl, &claimed) {
                    return Err(e.into_error());
                }
            }
        }
        let checked = judged
            .as_ref()
            .map(|(v, _)| v.clone())
            .map_err(Clone::clone);
        let manifest = t.manifest();
        let script_digest = t.script_digest().map(str::to_owned);
        let (artifact, facts) = match &judged {
            Ok((v, facts)) => (
                NewArtifact {
                    repo_type: manifest.name.clone(),
                    package: v.package.clone(),
                    version: v.version.clone(),
                    filename: v.filename.clone(),
                    media_type: v.media_type.clone(),
                    purl: v.purl.clone(),
                    script_digest: script_digest.clone(),
                },
                facts.clone(),
            ),
            Err(_) => (
                NewArtifact {
                    repo_type: manifest.name.clone(),
                    package: package.clone(),
                    version: input.version.clone(),
                    filename: input.filename.clone(),
                    media_type: manifest.media_types.first().cloned().unwrap_or_default(),
                    purl: format!("pkg:{}/{}@{}", manifest.purl_type, package, input.version),
                    script_digest,
                },
                serde_json::json!({}),
            ),
        };
        let digest = blob.digest();
        // The attestations, for a file the type accepts under the name they
        // were verified for (code review F1, F3).
        let extra = match &judged {
            Ok((v, _)) if !attestations.is_empty() => {
                if v.filename != filename {
                    return Err(Error::new(
                        RegistryCode::AttestationInvalid,
                        format!(
                            "the attestations name `{filename}`, the type stores the file as `{}`",
                            v.filename
                        ),
                    )
                    .with_detail(serde_json::json!({
                        "filename": filename,
                        "reason": "subject",
                    })));
                }
                let file = registry_store::FileKey {
                    repo_id: repo.id,
                    package: v.package.clone(),
                    version: v.version.clone(),
                    filename: v.filename.clone(),
                    digest,
                };
                self.attestation_outbox(p, repo, &file, attestations)
                    .await?
            }
            _ => Outbox::new(),
        };
        // E09 story 4: what the file names, written with its staging.
        let mut extra = extra;
        if let Ok((v, facts)) = &judged
            && let Some(reader) = t.links_reader()
        {
            let links = links::of(t.as_ref(), &v.package, &v.filename, facts);
            extra.links = Some((reader, links));
        }
        let (decision, art, created) = match self
            .lifecycle
            .stage_with(p, repo, artifact, blob, facts, source, hold, extra)
            .await?
        {
            Staged::New(d, a) => (d, *a, true),
            // An earlier upload of these bytes stopped after staging (a
            // crash, or a failed write): carry on from where it stopped.
            Staged::Existing(d) if d.state == DecisionState::Staged => {
                let art = self
                    .store
                    .artifact(d.artifact_id)
                    .await?
                    .ok_or(StoreError::NotFound)?;
                (d, art, false)
            }
            // The same archive was refused before: refuse it the same way.
            Staged::Existing(d) if d.state == DecisionState::Rejected && checked.is_err() => {
                return Err(checked
                    .err()
                    .map(types::TypeError::into_error)
                    .unwrap_or_else(|| StoreError::Conflict.into()));
            }
            Staged::Existing(d) => {
                return Ok(Uploaded {
                    decision: d,
                    digest,
                    created: false,
                });
            }
        };
        let moved = match checked {
            Ok(_) => {
                self.lifecycle
                    .validated(p, repo, &decision, &art, prio)
                    .await
            }
            Err(te) => {
                let e = te.into_error();
                return match self.lifecycle.invalid(p, repo, &decision, &e).await {
                    Ok(_) => Err(e),
                    // Another upload of the same bytes rejected it first.
                    Err(m) if !created && m.code == RegistryCode::ConflictRevision => Err(e),
                    Err(m) => Err(m),
                };
            }
        };
        match moved {
            Ok(d) => Ok(Uploaded {
                decision: d,
                digest,
                created,
            }),
            // Another upload of the same bytes moved the decision on first.
            Err(e) if !created && e.code == RegistryCode::ConflictRevision => {
                let d = self
                    .store
                    .decision(decision.id)
                    .await?
                    .ok_or(StoreError::NotFound)?;
                Ok(Uploaded {
                    decision: d,
                    digest,
                    created,
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Code review 8.1 F52 (a host rule for every type): the package's
    /// largest stored document variant, plus what the write adds (`new`
    /// bytes: an upload's facts, its manifest; a tag or a deprecation
    /// message, code review 8.2 F108), plus 1 KiB, must fit
    /// `limits.max_package_doc`.
    async fn check_package_budget(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        package: &str,
        new: u64,
    ) -> Result<()> {
        let mut largest = 0u64;
        let mut keys: Vec<String> = t
            .package_doc_keys(package)
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            for variant in self.store.index_doc_variants(repo.id, &key).await? {
                if let Some(d) = self.store.index_doc(repo.id, &key, &variant).await?
                    && let Some(b) = self.store.blob(d.digest).await?
                {
                    largest = largest.max(u64::try_from(b.size).unwrap_or(0));
                }
            }
        }
        if largest.saturating_add(new).saturating_add(1024) > self.max_package_doc {
            return Err(Error::new(
                RegistryCode::RequestTooLarge,
                format!("the documents of `{package}` would grow past this registry's limit"),
            )
            .with_detail(serde_json::json!({
                "limit": self.max_package_doc,
                "package": package,
            })));
        }
        Ok(())
    }

    /// Story 10.3 (code review 10.1 F283, a host rule for every type): an
    /// upload adding `package` to a repository whose type bounds an
    /// aggregate (`max_bytes`) is refused while the live document plus
    /// [`types::AGGREGATE_RESERVE`] would pass the bound. A package that
    /// already has its part only replaces it (bounded at assembly). Only
    /// aggregates without placeholders are checked here.
    async fn check_aggregate_budget(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        package: &str,
    ) -> Result<()> {
        for a in &t.manifest().aggregates {
            let Some(max) = a.max_bytes else {
                continue;
            };
            if a.key.contains('{') {
                continue;
            }
            let part = format!("part:{package}");
            if self
                .store
                .index_doc(repo.id, &a.key, &part)
                .await?
                .is_some()
            {
                continue;
            }
            let live = match self
                .store
                .index_doc(repo.id, &a.key, DEFAULT_VARIANT)
                .await?
            {
                Some(d) => self
                    .store
                    .blob(d.digest)
                    .await?
                    .map_or(0, |b| u64::try_from(b.size).unwrap_or(0)),
                None => (a.prefix.len() + a.suffix.len()) as u64,
            };
            if live.saturating_add(types::AGGREGATE_RESERVE) > max {
                return Err(Error::new(
                    RegistryCode::RequestTooLarge,
                    format!(
                        "`{}` has no room for another package: it would pass the {} bytes its type allows",
                        a.key, max
                    ),
                )
                .with_detail(serde_json::json!({
                    "limit": max,
                    "document": a.key,
                    "package": package,
                })));
            }
        }
        Ok(())
    }

    /// The blob store's read counts ([`BlobStore::read_counts`]).
    pub fn blob_read_counts(&self) -> (u64, u64) {
        self.blobs.read_counts()
    }

    /// Stores an extension script's text as a blob addressed by its sha256
    /// (the type's digest), so the admin API's loads survive a restart.
    pub async fn put_script(&self, text: &str) -> Result<Digest> {
        Ok(self
            .blobs
            .put_doc(Bytes::from(text.to_owned()))
            .await?
            .digest())
    }

    /// The text of a script [`Repos::put_script`] stored.
    pub async fn read_script(&self, digest: Digest) -> Result<String> {
        use futures_util::StreamExt;
        let mut body = self.blobs.open(&ReadGrant::index_doc(digest), None).await?;
        let mut bytes = Vec::new();
        while let Some(chunk) = body.stream.next().await {
            let chunk = chunk.map_err(|e| {
                Error::new(
                    RegistryCode::BlobUnavailable,
                    format!("reading a script: {e}"),
                )
            })?;
            bytes.extend_from_slice(&chunk);
        }
        String::from_utf8(bytes).map_err(|_| {
            Error::new(
                RegistryCode::BlobUnavailable,
                "a stored script is not UTF-8",
            )
        })
    }

    /// Every repository `repo_type`'s script serves, across organisations,
    /// virtual ones included (their documents are pre-rendered too).
    /// Story 10.3: a format serves its family's repositories naming it; a
    /// family type those naming a built-in format or none.
    pub async fn repositories_of_type(&self, repo_type: &str) -> Result<Vec<Repository>> {
        let family = self
            .types
            .get(repo_type)
            .and_then(|t| t.family().map(str::to_owned));
        self.repositories_of(repo_type, family.as_deref()).await
    }

    /// [`Self::repositories_of_type`] for a script whose family is
    /// `family` (story 10.3: known before the type is held here, as when
    /// a format is loaded again after a start that did not load it).
    pub async fn repositories_of(
        &self,
        repo_type: &str,
        family: Option<&str>,
    ) -> Result<Vec<Repository>> {
        let family = family.map(str::to_owned);
        let types = self.types.clone();
        self.all_repositories(move |r| match &family {
            Some(f) => r.repo_type == *f && configured_format(&r.config) == Some(repo_type),
            None => {
                r.repo_type == repo_type
                    && types
                        .format_type(repo_type, configured_format(&r.config))
                        .is_some_and(|t| t.family().is_none())
            }
        })
        .await
    }

    /// Every repository `keep` selects, across organisations.
    pub(crate) async fn all_repositories(
        &self,
        keep: impl Fn(&Repository) -> bool,
    ) -> Result<Vec<Repository>> {
        let mut out = Vec::new();
        let mut after_org: Option<String> = None;
        loop {
            let orgs = self.store.list_orgs(after_org.as_deref(), 500).await?;
            let Some(last) = orgs.last().map(|o| o.name.clone()) else {
                break;
            };
            for o in orgs {
                let mut after: Option<String> = None;
                loop {
                    let page = self
                        .store
                        .list_repositories(o.id, after.as_deref(), 500)
                        .await?;
                    let Some(l) = page.last().map(|r| r.name.clone()) else {
                        break;
                    };
                    out.extend(page.into_iter().filter(|r| keep(r)));
                    after = Some(l);
                }
            }
            after_org = Some(last);
        }
        Ok(out)
    }

    /// The doc key of a matched index route, its `{package}` normalised
    /// as downloads normalise it, so `simple/Foo/` and `simple/foo/` are
    /// the same document. A name the type refuses has no document.
    pub fn index_doc_key(&self, repo: &Repository, m: &types::Matched) -> Result<String> {
        let mut m = m.clone();
        if let Some(raw) = m.params.get("package").cloned() {
            let t = self.repo_type(repo)?;
            let package = t
                .normalise_name(&raw)
                .map_err(|_| Error::new(RegistryCode::RequestNotFound, "no such index document"))?;
            m.params.insert("package".to_owned(), package);
        }
        Ok(m.doc_key().unwrap_or_default())
    }

    /// Serves a live index document by key: one indexed lookup, then the
    /// blob, with a strong ETag equal to its digest (AD-37).
    pub async fn serve_index(
        &self,
        repo: &Repository,
        doc_key: &str,
        variant: &str,
        if_none_match: Option<&str>,
    ) -> Result<IndexResponse> {
        let started = Instant::now();
        let out = self
            .serve_index_inner(repo, doc_key, variant, if_none_match)
            .await;
        let status = match &out {
            Ok(IndexResponse::NotModified { .. }) => 304,
            Ok(IndexResponse::Body { .. }) => 200,
            Err(e) => e.status(),
        };
        self.metrics
            .index_served(started.elapsed(), &repo.repo_type, status);
        out
    }

    async fn serve_index_inner(
        &self,
        repo: &Repository,
        doc_key: &str,
        variant: &str,
        if_none_match: Option<&str>,
    ) -> Result<IndexResponse> {
        let doc = self
            .store
            .index_doc(repo.id, doc_key, variant)
            .await?
            .ok_or_else(|| Error::new(RegistryCode::RequestNotFound, "no such index document"))?;
        self.serve_stored(doc.digest, doc.media_type, if_none_match)
            .await
    }

    /// A stored document's answer: `304` when `If-None-Match` names its
    /// strong ETag (its digest), else its bytes.
    pub(crate) async fn serve_stored(
        &self,
        digest: Digest,
        media_type: String,
        if_none_match: Option<&str>,
    ) -> Result<IndexResponse> {
        let tag = etag(&digest);
        if if_none_match.is_some_and(|h| if_none_match_hits(h, &tag)) {
            return Ok(IndexResponse::NotModified { etag: tag });
        }
        let body = self.blobs.open(&ReadGrant::index_doc(digest), None).await?;
        Ok(IndexResponse::Body {
            etag: tag,
            media_type,
            body,
        })
    }

    /// A blob read by signed URL (signed-blob-url.md): without all four
    /// query parameters the path matches no route (`request.not_found`,
    /// like any unknown path); then signature, then expiry; only then the
    /// blob.
    pub async fn open_signed(
        &self,
        hex: &str,
        query: Option<&str>,
        range: Option<ByteRange>,
    ) -> Result<BlobBody> {
        let no_route = || Error::new(RegistryCode::RequestNotFound, "no such route");
        let q = registry_blob::signed::SignedQuery::parse(query).ok_or_else(no_route)?;
        let signer = self.signer.as_ref().ok_or_else(no_route)?;
        let grant = signer.verify(hex, &q, self.clock.now())?;
        self.blobs.open(&grant, range).await
    }

    /// Downloads a file through membership and the live gate. `head`: the
    /// caller wants no body (a fail-open proxy then reads nothing
    /// upstream).
    pub async fn download(
        &self,
        repo: &Repository,
        package: &str,
        version: &str,
        filename: &str,
        range: Option<ByteRange>,
        head: bool,
    ) -> Result<Served> {
        let t = self.repo_type(repo)?;
        let package = t.normalise_name(package).map_err(|_| {
            Error::new(
                RegistryCode::ArtifactNotFound,
                "no such file in this repository",
            )
        })?;
        // E06 story 6.4 (code review 6.4 F2; ruling F451): a name with
        // alternates (a built binary's) is never an upstream file, so it is
        // resolved here only, with no first fetch: the key's binary (of it
        // and its alternates, the member with the lowest `key_seq`, the
        // rule the listing uses) is served, or refused with its own answer
        // (a hold on it is the key's answer: the other never steps in);
        // when none is a member, the name's own answer (a quarantine of
        // the built binary names its reason; a refused alternate stays
        // unnamed: the source fallback applies).
        let alternates = t.alternates(filename);
        if !alternates.is_empty() {
            let name = self
                .key_file(repo, (&package, version, filename), alternates, None)
                .await?;
            return self
                .lifecycle
                .resolve_download(repo, &package, version, &name, range)
                .await
                .map(|d| Served::Blob(Box::new(d)));
        }
        if repo.kind == RepoKind::Proxy {
            return self
                .proxy_download(repo, &t, &package, version, filename, range, head)
                .await;
        }
        self.lifecycle
            .resolve_download(repo, &package, version, filename, range)
            .await
            .map(|d| Served::Blob(Box::new(d)))
    }

    /// A download from a dated view of `repo` at `seq` (AD-17, AD-30),
    /// with the type's alternates (E06 story 6.4, ruling F451): the key's
    /// binary as of `seq` (of the name and its alternates that were members
    /// then, the one with the lowest `key_seq`) is served, so a snapshot
    /// keeps the bytes it listed; else the name's own answer.
    pub(crate) async fn download_at(
        &self,
        repo: &Repository,
        (package, version, filename): (&str, &str, &str),
        seq: i64,
        range: Option<ByteRange>,
    ) -> Result<Served> {
        let alternates = self.repo_type(repo)?.alternates(filename);
        let name = if alternates.is_empty() {
            filename.to_owned()
        } else {
            self.key_file(repo, (package, version, filename), alternates, Some(seq))
                .await?
        };
        self.lifecycle
            .resolve_download_at(repo, (package, version, &name), seq, range)
            .await
            .map(|dl| Served::Blob(Box::new(dl)))
    }

    /// E06 story 6.4 (ruling F451): the stored name a download of
    /// `filename` (a name with `alternates`) serves: of it and its
    /// alternates, the member (open now, or at `seq`) with the lowest
    /// membership `key_seq` (the name itself on a tie); `filename` when
    /// none is a member. The listing keeps the same one ([`key_members`]).
    async fn key_file(
        &self,
        repo: &Repository,
        (package, version, filename): (&str, &str, &str),
        alternates: Vec<String>,
        seq: Option<i64>,
    ) -> Result<String> {
        let mut first: Option<(i64, String)> = None;
        for name in std::iter::once(filename.to_owned()).chain(alternates) {
            let member = match seq {
                None => {
                    self.store
                        .open_member_file(repo.id, package, version, &name)
                        .await?
                }
                Some(seq) => {
                    self.store
                        .member_file_at(repo.id, package, version, &name, seq)
                        .await?
                }
            };
            if let Some(m) = member
                && first
                    .as_ref()
                    .is_none_or(|(place, _)| m.membership.key_seq < *place)
            {
                first = Some((m.membership.key_seq, name));
            }
        }
        Ok(first.map_or_else(|| filename.to_owned(), |(_, name)| name))
    }

    /// Records that a download of `package` `version` wanted `wanted` (a
    /// blob preference's demand, story 5.3) and got another file: one
    /// `binary.requested` event per key and UTC day (E06 reads them by
    /// cursor), against `repo`, the repository whose file was served (a
    /// virtual's member). Returns whether this was the day's first.
    pub async fn record_binary_demand(
        &self,
        repo: &Repository,
        package: &str,
        version: &str,
        filename: &str,
        wanted: &BTreeMap<String, String>,
        requested: Option<&str>,
    ) -> Result<bool> {
        let now = self.clock.now();
        let mut payload = serde_json::json!({
            "package": package,
            "version": version,
            "filename": filename,
        });
        // Review F42: the virtual the client asked through, when `repo` is
        // its member (in `repo`'s organisation).
        if let Some(name) = requested {
            payload["requested_repo"] = serde_json::json!(name);
        }
        for (k, v) in wanted {
            payload[k] = serde_json::json!(v);
        }
        let event = registry_store::NewEvent::new(
            registry_types::event::BINARY_REQUESTED,
            &Principal::system(),
            registry_types::event::subject::PACKAGE,
            package,
            payload,
        )
        .repo(repo.org_id, repo.id)
        .package(package);
        let mut ob = registry_store::Outbox::new();
        ob.event(event);
        for j in (self.demand_jobs)(repo, package, version, wanted) {
            ob.job(j);
        }
        let demand = registry_store::BinaryDemand {
            repo_id: repo.id,
            package: package.to_owned(),
            version: version.to_owned(),
            // A BTreeMap serialises with its keys sorted: canonical.
            wanted: serde_json::to_string(wanted).unwrap_or_default(),
            day: registry_types::time::utc_date(now),
        };
        Ok(self
            .store
            .record_binary_demand(&demand, ob, MAX_DEMAND_KEYS_PER_DAY, now)
            .await
            .inspect(|first| {
                if *first {
                    (self.notify_jobs)();
                }
            })?)
    }

    /// Renders and stores `repo`'s root docs now, in the caller's task
    /// rather than through an `index.render` job: a new repository's root
    /// answers as soon as its creation is acknowledged, without waiting
    /// for the scheduler's workers (whose latency is unbounded: leadership,
    /// backoff, a busy queue). Idempotent with the job, which still runs:
    /// a doc only ever replaces one of a render that began before it.
    pub async fn render_root(&self, repo: &Repository) -> Result<()> {
        self.render_docs(repo, None).await
    }

    /// The `index.render` handler: re-renders one package's docs, or the
    /// root, from current open membership (and, for a proxy in `upstream`
    /// index mode, its upstream observations; for a virtual, its members';
    /// with `all`, every package and the root). A member's render queues
    /// the same render of every virtual listing it, so a virtual's
    /// documents follow its members' (story 4.2 review decision 4). With
    /// `date`, a closed day's view ([`Self::render_dated`]).
    pub async fn render(&self, job: &Job) -> Result<Outbox> {
        let repo_id: Option<RepoId> = job
            .payload
            .get("repo_id")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse().ok());
        let package = job.payload.get("package").and_then(|v| v.as_str());
        let all = job.payload.get("all").and_then(serde_json::Value::as_bool) == Some(true);
        let date = job.payload.get("date").and_then(|v| v.as_str());
        let repo = match repo_id {
            Some(id) => Some(
                self.store
                    .repository(id)
                    .await?
                    .ok_or(StoreError::NotFound)?,
            ),
            None => None,
        };
        if let Some(date) = date {
            return self.render_dated(repo.as_ref(), date, package, all).await;
        }
        if let Some(import) = job
            .payload
            .get("import_id")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse().ok())
        {
            return self.render_import(import).await;
        }
        let repo = repo.ok_or_else(|| {
            Error::new(RegistryCode::RequestInvalid, "render job without repo_id")
        })?;
        if all {
            return self.render_all(&repo).await;
        }
        self.render_docs(&repo, package).await?;
        let mut ob = Outbox::new();
        // A type whose root lists every package's fields (aggregates,
        // story 5.1) renders its root again after its packages' renders,
        // debounced (review F17, AD-13): the package renders of a window
        // share one root render, which reads every part once.
        if package.is_some() && !self.repo_type(&repo)?.manifest().aggregates.is_empty() {
            let mut root = registry_store::kinds::render_job(repo.id, None);
            root.not_before = Some(self.clock.now() + ROOT_RENDER_DEBOUNCE_MS);
            ob.job(root);
        }
        // A virtual that lists its members' roots has no document of a
        // package: it follows this repository's root, whose render comes
        // after its packages'.
        if repo.kind != RepoKind::Virtual
            && (package.is_none() || self.repo_type(&repo)?.derived_doc_keys().is_empty())
        {
            for v in self.store.virtuals_with_member(repo.id).await? {
                ob.job(registry_store::kinds::render_job(v, package));
            }
        }
        // A proxy package an import picked (story 5.3): the import's view
        // follows its files (fetched, published, quarantined).
        if repo.kind == RepoKind::Proxy
            && let Some(p) = package
        {
            for i in self.store.imports_with_package(repo.id, p).await? {
                ob.job(import_render_job(repo.id, i, self.clock.now()));
            }
        }
        Ok(ob)
    }

    /// After a type's script changed (E04 R4): one `index.render` job per
    /// package and one for the root, so each renders, retries and fails on
    /// its own (a repository of any size, within each job's timeout; one
    /// bad package holds no other back and keeps its earlier docs). Stored
    /// artifacts are not validated again. Of a type whose root lists its
    /// packages' parts, the packages that never had documents are left to
    /// the root's render, which holds none back either.
    pub async fn render_all(&self, repo: &Repository) -> Result<Outbox> {
        let mut ob = Outbox::new();
        let t = self.repo_type(repo)?;
        // A package with documents that is no longer listed renders away.
        let mut names = self.stored_packages(repo, t.as_ref()).await?;
        let listed = self.package_names(repo).await?;
        if t.manifest().aggregates.is_empty() {
            names.extend(listed);
        }
        // Else the root's render renders the listed ones that never were,
        // each once (E09 story 3).
        for pkg in names {
            ob.job(registry_store::kinds::render_job(repo.id, Some(&pkg)));
        }
        ob.job(registry_store::kinds::render_job(repo.id, None));
        Ok(ob)
    }

    /// The names a repository's root lists: its open packages and, for a
    /// proxy in `upstream` index mode, the packages observed upstream; a
    /// virtual's, those its members resolve.
    pub(crate) async fn package_names(&self, repo: &Repository) -> Result<Vec<String>> {
        if repo.kind == RepoKind::Virtual {
            return self.virtual_live_names(repo).await;
        }
        let mode = if repo.kind == RepoKind::Proxy {
            settings::RepoSettings::parse(repo.kind, &repo.config)
                .map(|s| s.index_mode)
                .unwrap_or_default()
        } else {
            settings::IndexMode::ScannedOnly
        };
        let mut names = self.open_names(repo).await?;
        if mode == settings::IndexMode::Upstream {
            let mut after: Option<String> = None;
            loop {
                let page = self
                    .store
                    .upstream_packages(repo.id, after.as_deref(), 1000)
                    .await?;
                let last = page.last().cloned();
                names.extend(page);
                match last {
                    Some(l) => after = Some(l),
                    None => break,
                }
            }
        }
        Ok(names.into_iter().collect())
    }

    /// The packages with an open membership.
    pub(crate) async fn open_names(
        &self,
        repo: &Repository,
    ) -> Result<std::collections::BTreeSet<String>> {
        let mut names = std::collections::BTreeSet::new();
        let mut after: Option<String> = None;
        loop {
            let page = self
                .store
                .open_packages(repo.id, after.as_deref(), 1000)
                .await?;
            let Some(last) = page.last().map(|(n, _)| n.clone()) else {
                return Ok(names);
            };
            names.extend(page.into_iter().map(|(n, _)| n));
            after = Some(last);
        }
    }

    /// Renders and stores one package's docs, or the root's.
    pub(crate) async fn render_docs(&self, repo: &Repository, package: Option<&str>) -> Result<()> {
        let mut phases = phases::Phases::begin("root_render", repo.id, &self.blobs);
        self.render_docs_in(
            repo,
            package,
            &mut phases,
            texts::Kept::new(&self.scratch, None),
            None,
        )
        .await
    }

    /// [`Repos::render_docs`], a root's phases added to `phases`, `kept`
    /// spared from being read back; stored only while `turn` is still held.
    pub(crate) async fn render_docs_in(
        &self,
        repo: &Repository,
        package: Option<&str>,
        phases: &mut phases::Phases,
        kept: texts::Kept,
        turn: Option<&turn::Turn<S>>,
    ) -> Result<()> {
        let room = match package {
            Some(pkg) => self.room_for(repo, pkg).await?,
            None => None,
        };
        // Its place first: everything read after it is at least as new. The
        // repository too, whose settings say what it lists: the caller's
        // copy can be from before a change (a read that waited for a sync).
        let (render, repo, ctx) = self.begin_render(repo.id).await?;
        let repo = &repo;
        let t = self.repo_type(repo)?;
        // A virtual's: the members it is read without a first sync of.
        let mut without = None;
        // The aggregate document of a type deriving its root from it.
        let mut on_disk = None;
        let (mut docs, derived) = match package {
            Some(pkg) => {
                return self
                    .render_package_docs(repo, &t, &ctx, pkg, render, room)
                    .await;
            }
            None => {
                if repo.kind == RepoKind::Virtual {
                    without = self.unsynced_note(repo).await?;
                }
                let names = self.package_names(repo).await?;
                let call_names = names.clone();
                let call_ctx = ctx.clone();
                let mut docs = self
                    .with_type(&t, move |t| t.render_root(&call_ctx, &call_names))
                    .await
                    .map_err(types::TypeError::into_render_error)?;
                phases.end("list", &self.blobs);
                // Story 9.1: documents a native type derives from its
                // packages' parts (Julia's registry tarball).
                // A virtual's come from its members' own, each listed,
                // never a merge of them (E09 Notes; story 9.2).
                let derived = if from_members_roots(repo, t.as_ref()) {
                    self.note_not_rendered(repo, &t, &BTreeMap::new(), render)
                        .await?;
                    // What an earlier build stored of its own.
                    if let Some(a) = derived_from(t.as_ref()) {
                        for variant in [DEFAULT_VARIANT, LAYOUT_VARIANT] {
                            self.store
                                .delete_index_doc(repo.id, &a.key, variant, render)
                                .await?;
                        }
                    }
                    let members = self.live_member_roots(repo, &t).await?;
                    phases.end("assemble", &self.blobs);
                    let call_ctx = ctx.clone();
                    self.derive_from(&t, texts_of(&members), move |t| {
                        t.derive_virtual_root(&call_ctx, &members)
                    })
                    .await?
                } else {
                    let kept = self
                        .render_missing(repo, &t, &names, render, phases, kept)
                        .await?;
                    if let Some(a) = derived_from(t.as_ref()) {
                        let assembled = self.assemble_on_disk(repo, a, &names, &kept).await?;
                        phases.end("assemble", &self.blobs);
                        let (call_ctx, parts) = (ctx.clone(), assembled.parts.clone());
                        on_disk = Some(assembled);
                        self.derive_from(&t, vec![parts.texts.clone()], move |t| {
                            t.derive_root(&call_ctx, &parts)
                        })
                        .await?
                    } else {
                        let assembled = self
                            .assemble_live(repo, &t, &ctx, &names, render, &kept)
                            .await?;
                        docs.extend(assembled);
                        phases.end("assemble", &self.blobs);
                        Vec::new()
                    }
                };
                phases.end("derive", &self.blobs);
                let keys: Vec<String> = derived.iter().map(|d| d.key.clone()).collect();
                docs.extend(derived);
                (docs, keys)
            }
        };
        if let Some(turn) = turn {
            turn.still_held().await?;
        }
        if let Some(assembled) = on_disk {
            docs.push(assembled.layout());
            let (doc, blob) = self.put_on_disk(repo, &t, assembled, render).await?;
            self.store.put_index_doc(&doc, &blob).await?;
        }
        if repo.kind == RepoKind::Virtual {
            self.view_renders
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let all_synced = without.is_none();
        if repo.kind == RepoKind::Virtual {
            docs.extend(without);
            self.store_docs_at_once(repo, &t, docs, render).await?;
        } else {
            self.store_docs(repo, &t, docs, render).await?;
        }
        self.drop_superseded(repo, &t, &derived, render).await?;
        if repo.kind == RepoKind::Virtual && all_synced {
            self.forget_unsynced_members(repo, render).await?;
        }
        phases.end("store", &self.blobs);
        Ok(())
    }

    /// A render of `repo`: its place among all renders, taken before it
    /// reads anything, then the repository and what its type is told.
    pub(crate) async fn begin_render(
        &self,
        repo: RepoId,
    ) -> Result<(Render, Repository, RenderCtx)> {
        let render = self.store.begin_render(self.clock.now()).await?;
        let repo = self
            .store
            .repository(repo)
            .await?
            .ok_or(StoreError::NotFound)?;
        let org = self
            .store
            .org(repo.org_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let ctx = RenderCtx {
            base_path: format!("/{}/{}", org.name, repo.name),
            public_url: self.public_url.clone(),
            repo_id: repo.id.to_string(),
            params: repo_params(&repo),
            upstream_index: self.upstream_index(&repo).await?,
        };
        Ok((render, repo, ctx))
    }

    /// Which of `names` were never rendered: those with no part and none of
    /// their own documents. One whose render gave no part (every source
    /// yanked) has its documents, and is not among them.
    async fn never_rendered(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        names: &[String],
    ) -> Result<Vec<String>> {
        let with_part: std::collections::HashSet<String> = self
            .store
            .index_doc_parts(repo.id)
            .await?
            .iter()
            .filter_map(|d| d.variant.strip_prefix("part:").map(str::to_owned))
            .collect();
        let doc_keys: std::collections::HashSet<String> = self
            .store
            .list_index_docs(repo.id)
            .await?
            .into_iter()
            .map(|d| d.doc_key)
            .collect();
        Ok(names
            .iter()
            .filter(|n| !with_part.contains(*n))
            .filter(|n| {
                !t.package_doc_keys(n)
                    .iter()
                    .any(|(k, _)| doc_keys.contains(k))
            })
            .cloned()
            .collect())
    }

    /// Renders the packages of `names` that never were, several at once,
    /// and each once however many root renders of this repository want them
    /// now, on whichever node (E09 story 3): the others wait, and then find
    /// them rendered. This is what renders the packages of a proxy's first
    /// sync, which queues no job for them: whatever ended before all were
    /// rendered, the next root render renders the rest.
    ///
    /// A package its type fails to render is left out of the root and has
    /// its own render job, which retries it and says so if it stays so
    /// (`job.dead`); the root follows its first render. The root fails when
    /// no package renders: it is not to list nothing for that. A store that
    /// fails is no package's fault, and fails the root.
    /// Returns `kept` with the parts it made in groups.
    async fn render_never_rendered(
        &self,
        repo: &Repository,
        names: &[String],
        kept: texts::Kept,
    ) -> Result<texts::Kept> {
        let turn = self.fill_turn(repo).await?;
        // Its own place and its own look at the repository: the root's are
        // from before the wait.
        let done = self.fill(repo.id, names, kept).await;
        turn.end().await;
        done
    }

    /// The turn of who renders packages of `repo` that have no documents.
    pub(crate) async fn fill_turn(&self, repo: &Repository) -> Result<turn::Turn<S>> {
        let name = format!("index.fill:{}", repo.id);
        Ok(turn::Turn::take(&self.store, &self.clock, name).await?)
    }

    async fn fill(&self, repo: RepoId, names: &[String], kept: texts::Kept) -> Result<texts::Kept> {
        let since = self.states_of(repo, &[]).await?;
        let (render, repo, ctx) = self.begin_render(repo).await?;
        let t = self.repo_type(&repo)?;
        let missing = self.never_rendered(&repo, &t, names).await?;
        let all = missing.len() == names.len();
        let shared = Arc::new((repo, t, ctx));
        let mut made = parts::Made::new(kept);
        let mut running = tokio::task::JoinSet::new();
        let mut rendered = 0usize;
        let mut failed: BTreeMap<String, Error> = BTreeMap::new();
        let mut ended = |r: std::result::Result<(String, Result<()>), tokio::task::JoinError>| {
            match r {
                Ok((_, Ok(()))) => rendered += 1,
                Ok((pkg, Err(e))) if of_the_type(&e) => {
                    failed.insert(pkg, e);
                }
                Ok((_, Err(e))) => return Err(e),
                Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
                Err(e) => return Err(StoreError::Unavailable(e.to_string()).into()),
            }
            Ok(())
        };
        // Dropped on the way out, the set stops what still runs.
        // A package of much text renders with fewer beside it, or alone: a
        // render takes many times its files' text.
        let weights: BTreeMap<String, u64> = if missing.is_empty() {
            BTreeMap::new()
        } else {
            let weights = self.store.upstream_weights(shared.0.id).await?;
            weights.into_iter().collect()
        };
        let missing = if self.in_groups(&shared.0, shared.1.as_ref()) {
            let touched = self.touched(&shared.0).await?;
            let (alone, others): (Vec<String>, Vec<String>) =
                missing.into_iter().partition(|p| touched.contains(p));
            let others: BTreeMap<String, u64> = others
                .into_iter()
                .map(|p| {
                    let weight = weights.get(&p).copied().unwrap_or_default();
                    (p, weight)
                })
                .collect();
            let mut making = self.making(shared.clone(), render, made.kept);
            for group in proxy::groups(&others, proxy::group_weight(self.proxy.max_index)) {
                let mut rows: BTreeMap<String, Vec<registry_store::UpstreamFile>> = BTreeMap::new();
                for f in self.store.upstream_files_among(shared.0.id, &group).await? {
                    rows.entry(f.package.clone()).or_default().push(f);
                }
                let weight = rows.keys().filter_map(|p| others.get(p)).sum();
                making.make(rows.into_iter().collect(), weight).await?;
            }
            made = making.end().await?;
            alone.into_iter().chain(made.changed.drain(..)).collect()
        } else {
            missing
        };
        for pkg in missing {
            let permits = permits(weights.get(&pkg).copied(), self.max_fills);
            let permit = self
                .fills
                .clone()
                .acquire_many_owned(permits)
                .await
                .map_err(|e| StoreError::Unavailable(e.to_string()))?;
            while let Some(r) = running.try_join_next() {
                ended(r)?;
            }
            let (this, shared, since) = (self.clone(), shared.clone(), since.clone());
            let turn = made.kept.texts.turn.clone();
            running.spawn(async move {
                let _permit = permit;
                let done = this
                    .render_alone(&shared, &since, &pkg, render, &turn)
                    .await;
                (pkg, done)
            });
        }
        while let Some(r) = running.join_next().await {
            ended(r)?;
        }
        rendered += made.rendered;
        failed.extend(made.failed);
        let repo = &shared.0;
        self.note_not_rendered(repo, &shared.1, &failed, render)
            .await?;
        if failed.is_empty() {
            return Ok(made.kept);
        }
        let mut ob = Outbox::new();
        for (pkg, e) in &failed {
            tracing::error!(repo = %repo.id, package = %pkg, code = %e.code, error = %e.message, "a package failed to render; the root does not list it until its render job succeeds");
            ob.job(registry_store::kinds::render_job(repo.id, Some(pkg)));
        }
        if all
            && rendered == 0
            && let Some((_, e)) = failed.pop_first()
        {
            return Err(e);
        }
        self.store.write_outbox(ob, self.clock.now()).await?;
        (self.notify_jobs)();
        Ok(made.kept)
    }

    /// The states of `packages` in `repo` and, of a virtual, its members;
    /// and which repositories these are.
    async fn states_of(
        &self,
        repo: RepoId,
        packages: &[String],
    ) -> Result<(Vec<RepoId>, registry_store::PackageStates)> {
        let of = self.store.repository(repo).await?;
        let of = of.ok_or(StoreError::NotFound)?;
        let mut repos = vec![repo];
        if of.kind == RepoKind::Virtual {
            repos.extend(self.members(&of).await?.into_iter().map(|m| m.repo.id));
        }
        let states = self.store.package_states(&repos, packages).await?;
        Ok((repos, states))
    }

    /// Renders one of the packages that have no documents. Its own job can
    /// render it meanwhile, after a change to it, and leave no trace where
    /// nothing of it is listed any more: so this one's documents are taken
    /// only while nothing changed, and made again otherwise. `since` is from
    /// before the repository in `shared` was read.
    async fn render_alone(
        &self,
        shared: &(Repository, Arc<dyn RepoType>, RenderCtx),
        since: &(Vec<RepoId>, registry_store::PackageStates),
        pkg: &str,
        render: Render,
        turn: &Option<Arc<index_turn::Turn>>,
    ) -> Result<()> {
        let (repo, t, ctx) = shared;
        let name = [pkg.to_owned()];
        let mut seen = self.store.package_states(&since.0, &name).await?;
        seen.settings = since.1.settings;
        let docs = self
            .package_docs(repo, t, ctx, pkg, render, turn.clone())
            .await?;
        let mut done = self
            .store_unchanged(repo, t, (&since.0, seen), pkg, docs, render)
            .await?;
        // Each time with a place and a look at the repository of its own. A
        // package that never stands still has its job.
        for _ in 0..4 {
            if done {
                break;
            }
            let (repos, seen) = self.states_of(repo.id, &name).await?;
            let (render, repo, ctx) = self.begin_render(repo.id).await?;
            let docs = self
                .package_docs(&repo, t, &ctx, pkg, render, turn.clone())
                .await?;
            done = self
                .store_unchanged(&repo, t, (&repos, seen), pkg, docs, render)
                .await?;
        }
        Ok(())
    }

    /// Stores `docs` of `pkg` unless its state is not `seen` any more;
    /// whether it was not.
    async fn store_unchanged(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        (repos, seen): (&[RepoId], registry_store::PackageStates),
        pkg: &str,
        docs: Vec<types::Doc>,
        render: Render,
    ) -> Result<bool> {
        let mut rows = Vec::with_capacity(docs.len());
        for doc in docs {
            rows.push(self.put_doc_blob(repo, t, doc, render).await?);
        }
        let changed = self
            .store
            .put_package_docs(repos, seen, vec![(pkg.to_owned(), rows)])
            .await?;
        Ok(changed.is_empty())
    }

    /// Keeps which packages of `repo` fail to render for its admins
    /// ([`Self::not_rendered`]): readers of its index see nothing of them.
    async fn note_not_rendered(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        failed: &BTreeMap<String, Error>,
        render: Render,
    ) -> Result<()> {
        let before = self
            .store
            .index_doc(repo.id, NOT_RENDERED_KEY, NOT_RENDERED_VARIANT)
            .await?;
        if failed.is_empty() {
            if before.is_some() {
                self.store
                    .delete_index_doc(repo.id, NOT_RENDERED_KEY, NOT_RENDERED_VARIANT, render)
                    .await?;
            }
            return Ok(());
        }
        let before = self.not_rendered(repo).await?;
        let now = self.clock.now();
        let packages = failed.iter().take(NOT_RENDERED_LISTED).map(|(pkg, e)| {
            let detail = e.detail.as_ref().and_then(|d| d["type_message"].as_str());
            let failure = RenderFailure {
                error: format!("{}: {}", e.code, detail.unwrap_or(&e.message)),
                since: before.packages.get(pkg).map_or(now, |b| b.since),
            };
            (pkg.clone(), failure)
        });
        let missing = NotRendered {
            count: failed.len(),
            packages: packages.collect(),
        };
        let doc = types::Doc {
            key: NOT_RENDERED_KEY.to_owned(),
            variant: NOT_RENDERED_VARIANT.to_owned(),
            media_type: "application/json".to_owned(),
            bytes: serde_json::to_vec(&missing).unwrap_or_default(),
        };
        self.store_docs(repo, t, vec![doc], render).await
    }

    /// The packages the repository's root leaves out because they fail to
    /// render, as its last root render found.
    pub async fn not_rendered(&self, repo: &Repository) -> Result<NotRendered> {
        let doc = self
            .store
            .index_doc(repo.id, NOT_RENDERED_KEY, NOT_RENDERED_VARIANT)
            .await?;
        Ok(match doc {
            Some(d) => serde_json::from_slice(&self.doc_bytes(d.digest).await?).unwrap_or_default(),
            None => NotRendered::default(),
        })
    }

    /// How many packages are left out so, over all repositories of each
    /// type this process has.
    pub async fn not_rendered_by_type(&self) -> Result<BTreeMap<String, i64>> {
        let mut out: BTreeMap<String, i64> = self
            .types
            .all()
            .iter()
            .map(|t| (t.manifest().name.clone(), 0))
            .collect();
        for d in self
            .store
            .index_doc_everywhere(NOT_RENDERED_KEY, NOT_RENDERED_VARIANT)
            .await?
        {
            let missing: NotRendered =
                serde_json::from_slice(&self.doc_bytes(d.digest).await?).unwrap_or_default();
            if let Some(repo) = self.store.repository(d.repo_id).await? {
                let n = i64::try_from(missing.count).unwrap_or(i64::MAX);
                *out.entry(repo.repo_type).or_default() += n;
            }
        }
        Ok(out)
    }

    /// Deletes the stored documents a type derives (story 9.1) that root
    /// renders no longer derive, once their pattern's grace has passed
    /// since the first render that left one out (a marker under the
    /// [`SUPERSEDED_VARIANT`] records when): a Julia client that read
    /// `registries` just before a change still fetches the registry
    /// tarball it named. A document derived again loses its marker. What
    /// to do is [`plan_superseded`]'s.
    async fn drop_superseded(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        derived: &[String],
        render: Render,
    ) -> Result<()> {
        let patterns = t.derived_doc_keys();
        if patterns.is_empty() {
            return Ok(());
        }
        let stored = self.store.list_index_docs(repo.id).await?;
        for step in plan_superseded(&stored, derived, &patterns, self.clock.now(), render) {
            match step {
                Superseded::Unmark(key) => {
                    self.store
                        .delete_index_doc(repo.id, &key, SUPERSEDED_VARIANT, render)
                        .await?;
                }
                Superseded::Mark(key) => {
                    self.store_docs(
                        repo,
                        t,
                        vec![types::Doc {
                            key,
                            variant: SUPERSEDED_VARIANT.to_owned(),
                            media_type: "text/plain".to_owned(),
                            bytes: Vec::new(),
                        }],
                        render,
                    )
                    .await?;
                }
                Superseded::Delete(key) => {
                    for v in [DEFAULT_VARIANT, SUPERSEDED_VARIANT] {
                        self.store
                            .delete_index_doc(repo.id, &key, v, render)
                            .await?;
                    }
                }
            }
        }
        Ok(())
    }

    /// The files one package's documents are rendered from.
    pub(crate) async fn package_files(
        &self,
        repo: &Repository,
        pkg: &str,
    ) -> Result<Vec<MemberFileView>> {
        let mode = if repo.kind == RepoKind::Proxy {
            settings::RepoSettings::parse(repo.kind, &repo.config)
                .map(|s| s.index_mode)
                .unwrap_or_default()
        } else {
            settings::IndexMode::ScannedOnly
        };
        match (repo.kind, mode) {
            // From what members record: a job never waits on an upstream.
            (RepoKind::Virtual, _) => Ok(self
                .virtual_live_files(repo, pkg, views::Upstream::Recorded, &mut false)
                .await?
                .0),
            (RepoKind::Proxy, settings::IndexMode::ScannedOnly) => {
                let mut files = self.member_views(repo, pkg).await?;
                // As in `upstream` mode (code review 9.2 F344): what the
                // upstream says of a fetched file now, for a type that
                // renders from it.
                let t = self.repo_type(repo)?;
                if t.keeps_upstream_meta() {
                    let now: BTreeMap<(String, String), registry_store::UpstreamFile> = self
                        .package_observations(repo.id, pkg)
                        .await?
                        .into_iter()
                        .map(|u| ((u.version.clone(), u.filename.clone()), u))
                        .collect();
                    for f in &mut files {
                        if let Some(u) = now.get(&(f.version.clone(), f.filename.clone())) {
                            follow_upstream(t.as_ref(), repo, pkg, f, u);
                        }
                    }
                }
                Ok(files)
            }
            (_, settings::IndexMode::ScannedOnly) => self.member_views(repo, pkg).await,
            (_, settings::IndexMode::Upstream) => self.upstream_views(repo, pkg).await,
        }
    }

    /// Of a package's alias docs (story 9.1) that its render no longer
    /// returns, those that go: whose file the repository no longer claims.
    /// One whose file is still claimed but not served (quarantined, held)
    /// stays, so its path keeps answering as the gate does (`403`) rather
    /// than as an unknown path. Keyed on the file name, which is enough:
    /// an alias is rendered only for an open file, and no lifecycle edge
    /// leads from `published`, `quarantined` or `yanked` to `rejected`
    /// (registry-lifecycle `edges::EDGES`), so a name an alias holds is
    /// never freed for other bytes (code review 9.1 F132).
    async fn aliases_that_go(
        &self,
        repo: &Repository,
        pkg: &str,
        dropped: Vec<IndexDoc>,
    ) -> Result<Vec<String>> {
        if dropped.is_empty() {
            return Ok(Vec::new());
        }
        let claimed = self.store.claimed_filenames(repo.id, pkg).await?;
        let mut out = Vec::new();
        for d in dropped {
            let body: serde_json::Value =
                serde_json::from_slice(&self.doc_bytes(d.digest).await?).unwrap_or_default();
            let still = body["filename"]
                .as_str()
                .is_some_and(|f| claimed.iter().any(|c| c == f));
            if !still {
                out.push(d.doc_key);
            }
        }
        Ok(out)
    }

    /// Renders and stores one package's docs, and its parts of the
    /// aggregate root docs (story 5.1); a part it no longer has goes.
    async fn render_package_docs(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        ctx: &RenderCtx,
        pkg: &str,
        render: Render,
        room: room::Held,
    ) -> Result<()> {
        // Its documents take room too, until they are stored.
        let docs = self
            .package_docs(repo, t, ctx, pkg, render, room.clone())
            .await?;
        let stored = self.store_docs(repo, t, docs, render).await;
        drop(room);
        stored
    }

    /// The documents of one package, those that it has no more removed.
    /// `held`: the room its files take, or the turn of the sync it is
    /// rendered in: kept until it is rendered, also when nobody waits.
    async fn package_docs(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        ctx: &RenderCtx,
        pkg: &str,
        render: Render,
        held: impl Send + 'static,
    ) -> Result<Vec<types::Doc>> {
        // What a build before this stored of a package goes with its render.
        let files = if from_members_roots(repo, t.as_ref()) {
            Vec::new()
        } else {
            self.package_files(repo, pkg).await?
        };
        let part_variant = format!("part:{pkg}");
        // Story 9.1: the package's alias docs, kept only while its render
        // returns them.
        let alias_variant = format!("{}:{pkg}", types::ALIAS_VARIANT);
        let old_aliases = if t.renders_aliases() {
            self.store
                .index_docs_of_variant(repo.id, &alias_variant)
                .await?
        } else {
            Vec::new()
        };
        let old_parts: Vec<String> = if t.manifest().aggregates.is_empty() {
            Vec::new()
        } else {
            self.store
                .package_parts(repo.id, pkg)
                .await?
                .into_iter()
                .map(|d| d.doc_key)
                .collect()
        };
        if files.is_empty() {
            // Every variant stored under the package's keys goes
            // (host-api-v1 Route table), and its parts.
            for (key, _) in t.package_doc_keys(pkg) {
                for variant in self.store.index_doc_variants(repo.id, &key).await? {
                    self.store
                        .delete_index_doc(repo.id, &key, &variant, render)
                        .await?;
                }
            }
            for key in old_parts {
                self.store
                    .delete_index_doc(repo.id, &key, &part_variant, render)
                    .await?;
            }
            for key in self.aliases_that_go(repo, pkg, old_aliases).await? {
                self.store
                    .delete_index_doc(repo.id, &key, &alias_variant, render)
                    .await?;
            }
            return Ok(Vec::new());
        }
        let (call_ctx, call_pkg) = (ctx.clone(), pkg.to_owned());
        let run = move |t: &dyn RepoType| {
            let _held = held;
            parts::render_caught(t, &call_ctx, &call_pkg, &files)
        };
        // Off the runtime's threads, a native type too: a package of
        // hundreds of versions is work, and several render at once.
        let rendered = if t.script_digest().is_none() {
            let t = Arc::clone(t);
            tokio::task::spawn_blocking(move || run(t.as_ref()))
                .await
                .map_err(|e| StoreError::Unavailable(e.to_string()))?
        } else {
            self.with_type(t, run).await
        };
        let docs = rendered.map_err(types::TypeError::into_render_error)?;
        let docs = qualify_parts(t.as_ref(), pkg, docs)?;
        for key in old_parts {
            if !docs
                .iter()
                .any(|d| d.key == key && d.variant == part_variant)
            {
                self.store
                    .delete_index_doc(repo.id, &key, &part_variant, render)
                    .await?;
            }
        }
        let dropped: Vec<IndexDoc> = old_aliases
            .into_iter()
            .filter(|o| {
                !docs
                    .iter()
                    .any(|d| d.key == o.doc_key && d.variant == alias_variant)
            })
            .collect();
        for key in self.aliases_that_go(repo, pkg, dropped).await? {
            self.store
                .delete_index_doc(repo.id, &key, &alias_variant, render)
                .await?;
        }
        if repo.kind == RepoKind::Virtual {
            self.view_renders
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(docs)
    }

    async fn store_docs(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        docs: Vec<types::Doc>,
        render: Render,
    ) -> Result<()> {
        for doc in docs {
            let (doc, blob) = self.put_doc_blob(repo, t, doc, render).await?;
            self.store.put_index_doc(&doc, &blob).await?;
        }
        Ok(())
    }

    /// [`Self::store_docs`] in one commit, once every blob is there.
    async fn store_docs_at_once(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        docs: Vec<types::Doc>,
        render: Render,
    ) -> Result<()> {
        let mut rows = Vec::with_capacity(docs.len());
        for doc in docs {
            rows.push(self.put_doc_blob(repo, t, doc, render).await?);
        }
        Ok(self.store.put_index_docs(&rows).await?)
    }

    /// Puts the document's bytes in the blob store; its rows.
    async fn put_doc_blob(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        doc: types::Doc,
        render: Render,
    ) -> Result<(IndexDoc, Blob)> {
        let blob = self.blobs.put_doc(Bytes::from(doc.bytes)).await?;
        let of = (doc.key, doc.variant, doc.media_type);
        Ok(self.doc_rows(repo, t, of, (blob.digest(), blob.size()), render))
    }

    /// A type's derived root documents, from parts in `texts`: a file that
    /// cannot be read is no failure of the type.
    pub(crate) async fn derive_from(
        &self,
        t: &Arc<dyn RepoType>,
        texts: Vec<Arc<texts::Texts>>,
        f: impl FnOnce(&dyn RepoType) -> std::result::Result<Vec<types::Doc>, TypeError>
        + Send
        + 'static,
    ) -> Result<Vec<types::Doc>> {
        let derived = self.with_archive(t, f).await;
        match texts.iter().find_map(|t| t.failed()) {
            Some(e) => Err(on_disk(e)),
            None => derived.map_err(TypeError::into_render_error),
        }
    }

    /// The blob of an aggregate document on disk.
    pub(crate) async fn put_joined(&self, doc: &OnDisk) -> Result<()> {
        let body = doc.parts.clone().stream(doc.aggregate.separator.clone());
        let put = self.blobs.put_doc_stream(doc.digest, doc.size, body).await;
        match doc.parts.texts.failed() {
            Some(e) => Err(on_disk(e)),
            None => put,
        }
    }

    /// [`Self::put_doc_blob`] of an aggregate document on disk.
    async fn put_on_disk(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        doc: OnDisk,
        render: Render,
    ) -> Result<(IndexDoc, Blob)> {
        self.put_joined(&doc).await?;
        let a = doc.aggregate;
        let of = (a.key, DEFAULT_VARIANT.to_owned(), a.media_type);
        Ok(self.doc_rows(repo, t, of, (doc.digest, doc.size), render))
    }

    /// The rows of the document `of` (key, variant, media type).
    fn doc_rows(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        of: (String, String, String),
        (digest, size): (Digest, u64),
        render: Render,
    ) -> (IndexDoc, Blob) {
        let now = self.clock.now();
        (
            IndexDoc {
                id: render.doc_id(),
                repo_id: repo.id,
                doc_key: of.0,
                variant: of.1,
                digest,
                media_type: of.2,
                rendered_seq: render.seq,
                script_digest: t.script_digest().map(str::to_owned),
                updated_at: now,
            },
            Blob {
                digest,
                size: i64::try_from(size).unwrap_or(i64::MAX),
                created_at: now,
            },
        )
    }

    /// How many observed upstream files renders and pre-scans have loaded: a
    /// project can have tens of thousands, so a read of a page that is
    /// fresh loads none.
    pub fn observations_read(&self) -> u64 {
        self.observations_read
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many aggregate parts root renders read from the blob store,
    /// and how many they copied from the previous document (story 5.3).
    pub fn aggregate_parts(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.parts_read.load(Relaxed),
            self.parts_spliced.load(Relaxed),
        )
    }

    /// The previous assembled doc under `key` and its layout, when the
    /// layout describes that doc (else `parts` is `None`: every part is
    /// read), and the packages its layout records as not listed (code
    /// review 10.3 F392; read from any stored layout).
    async fn previous_layout(&self, repo: &Repository, key: &str) -> Result<Previous> {
        let (rows, not_listed) = self.previous_rows(repo, key).await?;
        let parts = match rows {
            Some((rows, doc)) => Some((rows, self.doc_bytes(doc).await?)),
            None => None,
        };
        Ok(Previous { parts, not_listed })
    }

    /// The rows of the previous doc's layout and the doc's digest, as
    /// [`Self::previous_layout`], and the packages not listed.
    #[allow(clippy::type_complexity)]
    pub(crate) async fn previous_rows(
        &self,
        repo: &Repository,
        key: &str,
    ) -> Result<(Option<(BTreeMap<String, PartAt>, Digest)>, Vec<String>)> {
        let Some(layout) = self.store.index_doc(repo.id, key, LAYOUT_VARIANT).await? else {
            return Ok((None, Vec::new()));
        };
        let layout: serde_json::Value =
            serde_json::from_slice(&self.doc_bytes(layout.digest).await?).unwrap_or_default();
        let not_listed = layout["not_listed"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|n| n.as_str().map(str::to_owned))
            .collect();
        let Some(doc) = self.store.index_doc(repo.id, key, DEFAULT_VARIANT).await? else {
            return Ok((None, not_listed));
        };
        if layout["doc"].as_str() != Some(doc.digest.hex().as_str()) {
            return Ok((None, not_listed));
        }
        let mut parts = BTreeMap::new();
        for row in layout["parts"].as_array().into_iter().flatten() {
            let (Some(pkg), Some(d), Some(offset), Some(len)) = (
                row[0].as_str(),
                row[1].as_str().and_then(Digest::from_hex),
                row[2].as_u64().and_then(|n| usize::try_from(n).ok()),
                row[3].as_u64().and_then(|n| usize::try_from(n).ok()),
            ) else {
                return Ok((None, not_listed));
            };
            parts.insert(
                pkg.to_owned(),
                PartAt {
                    digest: d,
                    offset,
                    len,
                },
            );
        }
        Ok((Some((parts, doc.digest)), not_listed))
    }

    /// A stored document put in `texts`; its place.
    pub(crate) async fn doc_on_disk(
        &self,
        digest: Digest,
        texts: &Arc<texts::Texts>,
    ) -> Result<texts::Place> {
        let body = self.blobs.open(&ReadGrant::index_doc(digest), None).await?;
        let size = usize::try_from(body.total).unwrap_or(usize::MAX);
        texts.take_in(size, body.stream).await.map_err(|e| match e {
            texts::NotTaken::Unread(e) => unread(e),
            texts::NotTaken::Disk(e) => on_disk(e),
        })
    }

    /// The parts of the aggregate `a` that `repo` stores of the packages
    /// `names`, on disk: those in `kept`, else those in the previous
    /// document, else read one by one (story 5.3).
    async fn assemble_on_disk(
        &self,
        repo: &Repository,
        a: &types::Aggregate,
        names: &[String],
        kept: &texts::Kept,
    ) -> Result<OnDisk> {
        use std::sync::atomic::Ordering::Relaxed;
        let names: std::collections::BTreeSet<&str> = names.iter().map(String::as_str).collect();
        let mut stored: BTreeMap<String, Digest> = BTreeMap::new();
        for d in self.store.index_doc_parts(repo.id).await? {
            if let Some(pkg) = d.variant.strip_prefix("part:")
                && d.doc_key == a.key
                && names.contains(pkg)
            {
                stored.insert(pkg.to_owned(), d.digest);
            }
        }
        let texts = &kept.texts;
        let mut previous = BTreeMap::new();
        if stored.values().any(|d| !kept.at.contains_key(d))
            && let (Some((rows, doc)), _) = self.previous_rows(repo, &a.key).await?
        {
            let whole = self.doc_on_disk(doc, texts).await?;
            for (pkg, at) in rows {
                if let Some(place) = texts::within(whole, at.offset, at.len) {
                    previous.insert(pkg, (at.digest, place));
                }
            }
        }
        let mut parts = texts::PartTexts::within(texts.clone());
        for (pkg, digest) in &stored {
            let reused = kept.at.get(digest).copied().or_else(|| {
                let (was, place) = previous.get(pkg)?;
                (was == digest).then_some(*place)
            });
            let place = match reused {
                Some(place) => {
                    self.parts_spliced.fetch_add(1, Relaxed);
                    place
                }
                None => {
                    self.parts_read.fetch_add(1, Relaxed);
                    self.doc_on_disk(*digest, texts).await?
                }
            };
            parts.push(pkg.clone(), place);
        }
        OnDisk::new(a, parts, stored.into_values().collect()).await
    }

    /// A stored document's bytes.
    pub(crate) async fn doc_bytes(&self, digest: Digest) -> Result<Vec<u8>> {
        use futures_util::StreamExt;
        let mut body = self.blobs.open(&ReadGrant::index_doc(digest), None).await?;
        let mut out = Vec::new();
        while let Some(chunk) = body.stream.next().await {
            out.extend_from_slice(&chunk.map_err(unread)?);
        }
        Ok(out)
    }

    /// [`Self::doc_bytes`], stopping at `limit` bytes: `None` when the
    /// blob is larger (story 8.3 code review F165: a report read for an
    /// audit is bounded).
    pub(crate) async fn doc_bytes_within(
        &self,
        digest: Digest,
        limit: usize,
    ) -> Result<Option<Vec<u8>>> {
        use futures_util::StreamExt;
        let mut body = self.blobs.open(&ReadGrant::index_doc(digest), None).await?;
        let mut out = Vec::new();
        while let Some(chunk) = body.stream.next().await {
            let chunk = chunk.map_err(unread)?;
            if out.len().saturating_add(chunk.len()) > limit {
                return Ok(None);
            }
            out.extend_from_slice(&chunk);
        }
        Ok(Some(out))
    }

    /// Renders those of `names` that never were, for a type whose root
    /// lists its packages' parts; `kept` with the parts made.
    async fn render_missing(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        names: &[String],
        render: Render,
        phases: &mut phases::Phases,
        kept: texts::Kept,
    ) -> Result<texts::Kept> {
        if t.manifest().aggregates.is_empty() {
            return Ok(kept);
        }
        if self.never_rendered(repo, t, names).await?.is_empty() {
            self.note_not_rendered(repo, t, &BTreeMap::new(), render)
                .await?;
            return Ok(kept);
        }
        let kept = self.render_never_rendered(repo, names, kept).await?;
        // With each package's own reads and writes of the stores.
        phases.end("package_render", &self.blobs);
        Ok(kept)
    }

    /// A live root render's aggregate docs (story 5.1) from the listed
    /// packages' stored parts; and the removal of a placeholder
    /// aggregate's docs no part names any more.
    async fn assemble_live(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        ctx: &RenderCtx,
        names: &[String],
        render: Render,
        kept: &texts::Kept,
    ) -> Result<Vec<types::Doc>> {
        let aggregates = &framed(&t.manifest().aggregates, ctx, repo);
        if aggregates.is_empty() {
            return Ok(Vec::new());
        }
        let listed: std::collections::BTreeSet<&str> = names.iter().map(String::as_str).collect();
        let stored = self.store.index_doc_parts(repo.id).await?;
        // Story 5.3 (story 5.1 review F17): splice. Each aggregate doc is
        // stored with its layout (every part's package, digest and place);
        // a part whose digest is unchanged is copied out of the previous
        // doc, and only changed or new parts are read.
        let mut digests: BTreeMap<String, BTreeMap<String, Digest>> = BTreeMap::new();
        for d in stored {
            let Some(pkg) = d.variant.strip_prefix("part:") else {
                continue;
            };
            if !listed.contains(pkg) {
                continue;
            }
            digests
                .entry(d.doc_key)
                .or_default()
                .insert(pkg.to_owned(), d.digest);
        }
        let mut parts: Parts = BTreeMap::new();
        let mut previous: BTreeMap<String, Previous> = BTreeMap::new();
        for (key, wanted) in &digests {
            let prev = self.previous_layout(repo, key).await?;
            let mut out = BTreeMap::new();
            for (pkg, digest) in wanted {
                let reused = kept.get(digest).await.map_err(on_disk)?.or_else(|| {
                    let (layout, body) = prev.parts.as_ref()?;
                    let at = layout.get(pkg).filter(|p| p.digest == *digest)?;
                    part_bytes(body, at)
                });
                let counter = if reused.is_some() {
                    &self.parts_spliced
                } else {
                    &self.parts_read
                };
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let bytes = match reused {
                    Some(b) => b,
                    None => self.doc_bytes(*digest).await?,
                };
                out.insert(pkg.clone(), bytes);
            }
            parts.insert(key.clone(), out);
            previous.insert(key.clone(), prev);
        }
        // Story 10.3 (code review 10.3 F1): a document that would pass its
        // bound is assembled from the current parts only, never from a
        // previous document's bytes: what the stored document lists and
        // did not grow, then what grew, then what is new, while it fits
        // (`within_bound`). A quarantine, a yank or a deletion is always
        // written; what does not fit is not listed.
        let format = &t.manifest().name;
        let mut bound: BTreeMap<String, Bound> = BTreeMap::new();
        let over = oversize(aggregates, &parts);
        for (key, ps) in &mut parts {
            let Some(max) = aggregates
                .iter()
                .find(|a| a.matches(key).is_some())
                .and_then(|a| a.max_bytes)
            else {
                continue;
            };
            let mut b = Bound {
                limit: max,
                bytes: 0,
                not_listed: Vec::new(),
            };
            match (over.get(key), digests.get_mut(key)) {
                (Some(&(len, _)), Some(ds)) => {
                    self.metrics.aggregate_oversize(format);
                    let a = aggregates.iter().find(|a| a.matches(key).is_some());
                    let layout = previous
                        .get(key)
                        .and_then(|p| p.parts.as_ref())
                        .map(|(l, _)| l);
                    if let Some(a) = a {
                        let (kept, kept_digests) = within_bound(a, max, ps, ds, layout);
                        b.not_listed = ps
                            .keys()
                            .filter(|p| !kept.contains_key(*p))
                            .cloned()
                            .collect();
                        tracing::error!(repo = %repo.id, repo_type = %format, doc_key = %key, bytes = len, max_bytes = max, listed = kept.len(), not_listed = b.not_listed.len(), "an aggregate document would pass its type's max_bytes: written without the packages that do not fit (what grew or is new is not listed)");
                        *ps = kept;
                        *ds = kept_digests;
                    }
                    b.bytes = len;
                }
                _ => {
                    if let Some(a) = aggregates.iter().find(|a| a.matches(key).is_some()) {
                        b.bytes = assembled_len(a, ps);
                    }
                }
            }
            bound.insert(key.clone(), b);
        }
        // Code review 10.3 F392: "published but not listed" is recorded,
        // once per change of the set (the layout carries it, so every
        // process compares against the same state).
        let mut ob = Outbox::new();
        for (key, b) in &bound {
            let before = previous
                .get(key)
                .map(|p| p.not_listed.as_slice())
                .unwrap_or_default();
            if before != b.not_listed.as_slice() {
                ob.event(aggregate_oversize_event(repo, key, b));
            }
        }
        if !ob.events.is_empty() {
            self.store.write_outbox(ob, self.clock.now()).await?;
        }
        let skip = std::collections::BTreeSet::new();
        let not_listed: BTreeMap<String, Vec<String>> = bound
            .into_iter()
            .filter(|(_, b)| !b.not_listed.is_empty())
            .map(|(k, b)| (k, b.not_listed))
            .collect();
        let mut docs = assemble(aggregates, &parts, &skip);
        docs.extend(layouts(aggregates, &parts, &digests, &not_listed, &skip));
        // A placeholder aggregate (one per binary target) whose parts are
        // all gone takes its documents with it.
        for d in self.store.list_index_docs(repo.id).await? {
            if d.variant != DEFAULT_VARIANT {
                continue;
            }
            if placeholder_doc_gone(aggregates, &docs, &skip, &d.doc_key) {
                for variant in [DEFAULT_VARIANT, LAYOUT_VARIANT] {
                    self.store
                        .delete_index_doc(repo.id, &d.doc_key, variant, render)
                        .await?;
                }
            }
        }
        Ok(docs)
    }

    pub(crate) async fn member_views(
        &self,
        repo: &Repository,
        pkg: &str,
    ) -> Result<Vec<MemberFileView>> {
        let mut files = Vec::new();
        // Ruling F451: the key's binary only, chosen before the gate
        // filter, so a held first binary leaves its key with nothing.
        let t = self.repo_type(repo)?;
        let open = key_members(
            t.as_ref(),
            self.store.open_member_files(repo.id, pkg).await?,
        );
        // Ruling F452: an imported binary is listed only while the source
        // of its package and version is published or yanked.
        let open = self.imports_listed(repo, pkg, open).await?;
        for f in open {
            // An import is never derived.
            if repo.kind == RepoKind::Proxy
                && registry_store::is_import_name(&f.membership.filename)
            {
                files.push(f);
                continue;
            }
            // A derived file (an E06 binary) is listed only while its
            // source would serve: the gate refuses it otherwise (OQ-21),
            // and while no dependency it was built with is quarantined
            // here (owner decision F92, story 6.2).
            match self
                .store
                .derived_source_state(f.membership.decision_id)
                .await?
            {
                None => {}
                Some(DecisionState::Published | DecisionState::Yanked) => {
                    if self
                        .store
                        .derived_dependency_quarantined(f.membership.decision_id)
                        .await?
                        .is_some()
                    {
                        continue;
                    }
                }
                Some(_) => continue,
            }
            files.push(f);
        }
        self.file_views(files, None).await
    }

    /// Ruling F452: `files` of `package` in `repo` less the imports the
    /// gate would refuse for their source: an import (its stored name says
    /// so) is kept only while the source of its package and version in
    /// `repo` is published or yanked, and never without an import record
    /// (follow-up review R2). One query for the package, and none when no
    /// file is an import (R5: no other type's files are). The gate
    /// (`registry-lifecycle`), coverage and the planner read the same
    /// state ([`registry_store::ImportRepo`]).
    async fn imports_listed(
        &self,
        repo: &Repository,
        package: &str,
        mut files: Vec<registry_store::MemberFile>,
    ) -> Result<Vec<registry_store::MemberFile>> {
        let import =
            |f: &registry_store::MemberFile| registry_store::is_import_name(&f.membership.filename);
        if repo.kind != RepoKind::Proxy || !files.iter().any(import) {
            return Ok(files);
        }
        let states = self.store.import_source_states(repo.id, package).await?;
        files.retain(|f| {
            !import(f)
                || matches!(
                    states.get(&f.membership.filename),
                    Some(DecisionState::Published | DecisionState::Yanked)
                )
        });
        Ok(files)
    }

    /// The member files of `package` in `repo` open at `seq` as a dated
    /// listing gives them: the key's binary only (ruling F451), and an
    /// import only while its source serves (ruling F452), as it does when
    /// the day is rendered: the listing is not written again, while the
    /// gate on a dated download is live. A built binary is listed by
    /// membership alone, held or not (deferred work
    /// `dated-listing-gate-drift`).
    pub(crate) async fn dated_rows(
        &self,
        repo: &Repository,
        package: &str,
        seq: i64,
    ) -> Result<Vec<registry_store::MemberFile>> {
        let t = self.repo_type(repo)?;
        let files = key_members(
            t.as_ref(),
            self.store.member_files_at(repo.id, package, seq).await?,
        );
        self.imports_listed(repo, package, files).await
    }

    /// What a render sees of member files: their upload time and, for a
    /// yanked file, the note of the yank in force (as of `upto`, a dated
    /// view's `last_seq`). The upload time is this repository's decision
    /// time (when it took the file, not when another repository first
    /// stored the bytes; F20), or, for a proxy, the upstream's own upload
    /// time when it announced one (PEP 700). A live view of a proxy also
    /// lists a file its upstream yanked as yanked (F4); a dated view keeps
    /// the yanks of its day.
    pub(crate) async fn file_views(
        &self,
        files: Vec<registry_store::MemberFile>,
        upto: Option<i64>,
    ) -> Result<Vec<MemberFileView>> {
        let mut upstream: BTreeMap<(String, String), registry_store::UpstreamMeta> =
            BTreeMap::new();
        let mut seen: Vec<(registry_types::id::RepoId, String)> = Vec::new();
        let mut proxies = std::collections::BTreeSet::new();
        // Hosted members of a type taking package documents (story 8.2):
        // only theirs have tags and messages to read.
        let mut documented = std::collections::BTreeSet::new();
        for f in &files {
            let key = (f.membership.repo_id, f.membership.package.clone());
            if seen.contains(&key) {
                continue;
            }
            seen.push(key.clone());
            let member = self.store.repository(key.0).await?;
            if let Some(r) = &member
                && r.kind == RepoKind::Hosted
                && self.repo_type(r).is_ok_and(|t| {
                    t.routes()
                        .iter()
                        .any(|route| route.kind == types::RouteKind::PackageDoc)
                })
            {
                documented.insert(key.0);
            }
            if member.is_some_and(|r| r.kind == RepoKind::Proxy) {
                proxies.insert(key.0);
                for u in self.store.upstream_files(key.0, &key.1).await? {
                    upstream.insert((u.version, u.filename), u.announced);
                }
            }
        }
        // Provenance (story 7.2): files of hosted members with a verified
        // attestation about that very file (its repository, name and
        // bytes: code review F1); a proxy lists none in 1.0 (E07 note).
        let key = |f: &registry_store::MemberFile| registry_store::FileKey {
            repo_id: f.membership.repo_id,
            package: f.membership.package.clone(),
            version: f.membership.version.clone(),
            filename: f.membership.filename.clone(),
            digest: f.digest,
        };
        let hosted: Vec<registry_store::FileKey> = files
            .iter()
            .filter(|_| self.provenance)
            .filter(|f| !proxies.contains(&f.membership.repo_id))
            .map(key)
            .collect();
        let attested: std::collections::BTreeSet<registry_store::FileKey> = self
            .store
            .attestations(&hosted)
            .await?
            .into_iter()
            .map(|a| a.file)
            .collect();
        // Decision times, one listing per (repository, package) rather
        // than a query per file (story 8.1: packuments of thousands of
        // versions; 7.1 code review F21).
        let mut created: std::collections::HashMap<registry_types::id::DecisionId, i64> =
            std::collections::HashMap::new();
        for (repo_id, pkg) in &seen {
            for d in self.package_decisions(*repo_id, pkg).await? {
                created.insert(d.id, d.created_at);
            }
        }
        // Tags and deprecations a client set (E08 story 8.2): the
        // package's events, as of the view.
        // A publish's tag names its version once the view lists it (code
        // review 8.2 F93).
        type Written = (BTreeMap<String, Vec<String>>, BTreeMap<String, String>);
        let mut written: BTreeMap<(registry_types::id::RepoId, String), Written> = BTreeMap::new();
        for (repo_id, pkg) in &seen {
            if documented.contains(repo_id) {
                let st = self.package_state(*repo_id, pkg, upto).await?;
                if !st.is_empty() {
                    let live: std::collections::BTreeSet<&str> = files
                        .iter()
                        .filter(|f| {
                            f.membership.repo_id == *repo_id
                                && f.membership.package == *pkg
                                && !f.membership.yanked
                        })
                        .map(|f| f.membership.version.as_str())
                        .collect();
                    let tags = st.tags_by_version(|v| live.contains(v));
                    written.insert((*repo_id, pkg.clone()), (tags, st.deprecated));
                }
            }
        }
        let mut out = Vec::with_capacity(files.len());
        for f in files {
            let provenance =
                !proxies.contains(&f.membership.repo_id) && attested.contains(&key(&f));
            let (tags, deprecated) = written
                .get(&(f.membership.repo_id, f.membership.package.clone()))
                .map(|(tags, deprecated)| {
                    (
                        tags.get(&f.membership.version).cloned().unwrap_or_default(),
                        deprecated.get(&f.membership.version).cloned(),
                    )
                })
                .unwrap_or_default();
            let up = upstream.get(&(f.membership.version.clone(), f.membership.filename.clone()));
            let decided = match created.get(&f.membership.decision_id) {
                Some(t) => Some(*t),
                // A membership under an earlier policy revision's decision.
                None => self
                    .store
                    .decision(f.membership.decision_id)
                    .await?
                    .map(|d| d.created_at),
            };
            // Code review 8.1 F45: the registry never invents a publish
            // time. A proxied file's is the upstream's, or none (the
            // decision time says when this registry fetched it); a hosted
            // file's is its decision's.
            let uploaded_at = if proxies.contains(&f.membership.repo_id) {
                up.and_then(|u| u.upload_time)
            } else {
                up.and_then(|u| u.upload_time).or(decided)
            };
            let mut yanked = f.membership.yanked;
            let (mut yank_reason, yanked_at) = if yanked {
                self.yank_reason(f.membership.decision_id, upto).await?
            } else {
                (None, None)
            };
            if upto.is_none()
                && let Some(reason) = up.and_then(|u| u.yanked.as_ref())
            {
                yanked = true;
                if yank_reason.is_none() && !reason.is_empty() {
                    yank_reason = Some(reason.clone());
                }
            }
            out.push(MemberFileView {
                version: f.membership.version,
                filename: f.membership.filename,
                digest: Some(f.digest),
                size: f.size,
                yanked,
                facts: f.facts,
                uploaded_at,
                yank_reason,
                yanked_at,
                provenance,
                tags,
                deprecated,
            });
        }
        Ok(out)
    }

    /// The note given with the last `decision.yanked` of `d` (at or
    /// before `upto`), if it gave one, and that event's time (code review
    /// 10.2 F296: one read gives both).
    async fn yank_reason(
        &self,
        d: registry_types::id::DecisionId,
        upto: Option<i64>,
    ) -> Result<(Option<String>, Option<registry_types::Millis>)> {
        let filter = registry_store::AuditFilter {
            subject_kind: Some(registry_types::event::subject::DECISION.to_owned()),
            subject_id: Some(d.to_string()),
            event_type: Some(registry_types::event::DECISION_YANKED.to_owned()),
            ..registry_store::AuditFilter::default()
        };
        let mut after = 0;
        let mut note = None;
        let mut at = None;
        loop {
            let page = self.store.search_events(&filter, after, 100).await?;
            let Some(last) = page.last() else { break };
            after = last.seq;
            for e in page {
                if upto.is_some_and(|u| e.seq > u) {
                    return Ok((note, at));
                }
                at = Some(e.at);
                note = e
                    .payload
                    .get("note")
                    .and_then(serde_json::Value::as_str)
                    .filter(|n| !n.is_empty())
                    .map(str::to_owned);
            }
        }
        Ok((note, at))
    }

    /// Every current decision of one package of a repository, in pages.
    async fn package_decisions(&self, repo: RepoId, pkg: &str) -> Result<Vec<Decision>> {
        Ok(all_pages(
            DECISION_PAGE,
            |d: &Decision| d.id,
            |after, n| {
                self.store
                    .list_decisions(repo, Some(pkg), None, after, n as i64)
            },
        )
        .await?)
    }

    /// A proxy package in `upstream` index mode (INV-4 v1.4.5): every file
    /// observed upstream or held, minus those whose current decision is
    /// rejected or quarantined. An observed file not yet fetched is listed
    /// with the digest its upstream announced, or with none when it
    /// announced none (size 0: unknown until fetched); its bytes stay gated
    /// either way.
    pub(crate) async fn upstream_views(
        &self,
        repo: &Repository,
        pkg: &str,
    ) -> Result<Vec<MemberFileView>> {
        // The current decisions of the package's files, listed once
        // (story 8.1; 7.1 code review F21).
        let mut decided = Decided::default();
        for d in self.package_decisions(repo.id, pkg).await? {
            let k = (d.version, d.filename);
            if d.state == DecisionState::Rejected {
                decided.rejected.insert(k);
            } else {
                decided.claim.insert(k, d.state);
            }
        }
        let t = self.repo_type(repo)?;
        let members = self.member_views(repo, pkg).await?;
        let rows = self.package_observations(repo.id, pkg).await?;
        Ok(listed_upstream(
            t.as_ref(),
            repo,
            pkg,
            members,
            &decided,
            rows,
        ))
    }
}

/// Whether `repo` is a virtual whose root is made of its members' roots
/// (Julia: each member's registry). It has no package documents then: its
/// root reads none, and its aliases are found in its members.
pub(crate) fn from_members_roots(repo: &Repository, t: &dyn RepoType) -> bool {
    repo.kind == RepoKind::Virtual && !t.derived_doc_keys().is_empty()
}

/// The aggregate whose parts `t` derives its root from, if it does: they
/// are kept on disk ([`texts`]).
pub(crate) fn derived_from(t: &dyn RepoType) -> Option<&types::Aggregate> {
    if t.derived_doc_keys().is_empty() {
        return None;
    }
    t.manifest().aggregates.first()
}

/// An aggregate document as its parts, not held in memory.
pub(crate) struct OnDisk {
    pub(crate) aggregate: types::Aggregate,
    pub(crate) parts: texts::PartTexts,
    /// The parts' digests, in their order.
    digests: Vec<Digest>,
    pub(crate) digest: Digest,
    pub(crate) size: u64,
}

impl OnDisk {
    pub(crate) async fn new(
        aggregate: &types::Aggregate,
        parts: texts::PartTexts,
        digests: Vec<Digest>,
    ) -> Result<Self> {
        let (all, separator) = (parts.clone(), aggregate.separator.clone());
        let (digest, size) = tokio::task::spawn_blocking(move || all.joined(&separator))
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?
            .map_err(on_disk)?;
        Ok(Self {
            aggregate: aggregate.clone(),
            parts,
            digests,
            digest,
            size,
        })
    }

    /// Its layout doc, as [`layouts`] writes one.
    fn layout(&self) -> types::Doc {
        let rows: Vec<_> = self
            .parts
            .places(&self.aggregate.separator)
            .zip(&self.digests)
            .map(|((pkg, at, len), d)| serde_json::json!([pkg, d.hex(), at, len]))
            .collect();
        let doc = serde_json::json!({ "doc": self.digest.hex(), "parts": rows });
        types::Doc {
            key: self.aggregate.key.clone(),
            variant: LAYOUT_VARIANT.to_owned(),
            media_type: "application/json".to_owned(),
            bytes: doc.to_string().into_bytes(),
        }
    }
}

/// The directory a root's parts are kept in cannot be used now. `e` names
/// it, which is for the log: a client can be anyone.
pub(crate) fn on_disk(e: std::io::Error) -> Error {
    tracing::error!(error = %e, "a render cannot write below the data directory");
    Error::new(
        RegistryCode::DataUnavailable,
        "the data directory cannot take a temporary file",
    )
}

pub(crate) fn texts_of(members: &[types::MemberRoot]) -> Vec<Arc<texts::Texts>> {
    members.iter().map(|m| m.parts.texts.clone()).collect()
}

fn unread(e: std::io::Error) -> Error {
    Error::new(
        RegistryCode::BlobUnavailable,
        format!("reading an index document: {e}"),
    )
}

/// The current decisions of a package's files: for each, the one holding
/// its claim, else whether a rejected one exists, as
/// `current_decision_for_file` answers.
#[derive(Default)]
pub(crate) struct Decided {
    claim: BTreeMap<(String, String), DecisionState>,
    rejected: std::collections::BTreeSet<(String, String)>,
}

/// The files a proxy in `upstream` index mode lists of `pkg`: its
/// `members`, and the observed `rows` that no decision refuses.
pub(crate) fn listed_upstream(
    t: &dyn RepoType,
    repo: &Repository,
    pkg: &str,
    members: Vec<MemberFileView>,
    decided: &Decided,
    rows: Vec<registry_store::UpstreamFile>,
) -> Vec<MemberFileView> {
    let mut out: BTreeMap<(String, String), MemberFileView> = members
        .into_iter()
        .map(|f| ((f.version.clone(), f.filename.clone()), f))
        .collect();
    for u in rows {
        let key = (u.version.clone(), u.filename.clone());
        if let Some(member) = out.get_mut(&key) {
            // A fetched file keeps what the upstream says of it now
            // (story 5.1 review F16: whether the upstream still lists
            // it), beside its own facts: in a live view, in place of
            // what it said at fetch time, but for what names its bytes
            // (code review 9.2 F344, amended: General edits a released
            // version's compat; dated views keep the stored copy).
            follow_upstream(t, repo, pkg, member, &u);
            continue;
        }
        let refused = match decided.claim.get(&key) {
            Some(state) => *state == DecisionState::Quarantined,
            None => decided.rejected.contains(&key),
        };
        let digest = u.upstream_sha256.as_deref().and_then(Digest::from_hex);
        if refused {
            continue;
        }
        // Listed as the upstream lists it (F4): its size, yank and
        // upload time, the facts the type reads before a fetch, and
        // what the upstream's index said about it (story 5.1), under
        // `upstream`, until it is fetched.
        let mut facts = serde_json::Map::new();
        if !u.announced.facts_extra.is_empty() {
            facts.insert(
                "extra".to_owned(),
                serde_json::json!(u.announced.facts_extra),
            );
        }
        if !u.meta.is_null() {
            facts.insert("upstream".to_owned(), u.meta);
        }
        let facts = serde_json::Value::Object(facts);
        out.insert(
            key,
            MemberFileView {
                version: u.version,
                filename: u.filename,
                digest,
                size: u.announced.size.unwrap_or(0),
                yanked: u.announced.yanked.is_some(),
                facts,
                uploaded_at: u.announced.upload_time,
                yank_reason: u.announced.yanked.filter(|r| !r.is_empty()),
                yanked_at: None,
                provenance: false,
                tags: Vec::new(),
                deprecated: None,
            },
        );
    }
    out.into_values().collect()
}

/// A fetched proxied file in a live view (code review 9.2 F344, amended):
/// it reads what the upstream says of it now (`u`), its current metadata
/// under `facts.upstream`, except the keys the type pins
/// ([`types::RepoType::pinned_upstream_meta`]), which stay as they were
/// stored at its fetch: the stored bytes are those. The upstream changing
/// one is warned of, never followed (Julia: a re-pointed tree hash would
/// list a tree the stored bytes do not have). An upstream yank is followed
/// as for every proxy (`file_views`, story 7.1 F4).
fn follow_upstream(
    t: &dyn types::RepoType,
    repo: &Repository,
    pkg: &str,
    f: &mut MemberFileView,
    u: &registry_store::UpstreamFile,
) {
    if u.meta.is_null() {
        return;
    }
    let mut now = u.meta.clone();
    if let (Some(now), Some(stored)) = (now.as_object_mut(), f.facts["upstream"].as_object()) {
        for k in t.pinned_upstream_meta() {
            let Some(was) = stored.get(*k) else {
                continue;
            };
            if now.get(*k).is_some_and(|v| v != was) {
                tracing::warn!(
                    repo = %repo.id, package = pkg, version = %f.version, key = *k,
                    stored = %was, upstream = %now[*k],
                    "the upstream changed what names a fetched file's bytes; the stored value stays"
                );
            }
            now.insert((*k).to_owned(), was.clone());
        }
    }
    if let Some(facts) = f.facts.as_object_mut() {
        facts.insert("upstream".to_owned(), now);
    }
}

/// The most binary-demand keys one repository records a UTC day (review
/// F6): past it, fallbacks that day are served and not recorded.
pub const MAX_DEMAND_KEYS_PER_DAY: u32 = 10_000;

/// Renders an import's view (story 5.3), debounced as root renders are:
/// the renders a seed's fetches cause share one.
pub(crate) fn import_render_job(
    repo: RepoId,
    import: RowId,
    now: registry_types::Millis,
) -> registry_store::NewJob {
    let mut job = registry_store::kinds::import_render_job(repo, import);
    job.not_before = Some(now + ROOT_RENDER_DEBOUNCE_MS);
    job
}

/// Parts of aggregate docs: concrete aggregate key → package → bytes.
pub(crate) type Parts = BTreeMap<String, BTreeMap<String, Vec<u8>>>;

/// Whether a render failed for what the type made of its package, and not
/// for the store or anything every package shares.
fn of_the_type(e: &Error) -> bool {
    matches!(
        e.code,
        RegistryCode::ExtScriptError | RegistryCode::ExtLimitExceeded | RegistryCode::ExtBadResult
    )
}

/// Checks a package render's parts (story 5.1) and stores each under the
/// package's own part variant: a part must belong to one of the type's
/// aggregates.
pub(crate) fn qualify_parts(
    t: &dyn RepoType,
    pkg: &str,
    docs: Vec<types::Doc>,
) -> Result<Vec<types::Doc>> {
    docs.into_iter()
        .map(|mut d| {
            if d.variant == types::PART_VARIANT {
                if !t
                    .manifest()
                    .aggregates
                    .iter()
                    .any(|a| a.matches(&d.key).is_some())
                {
                    return Err(Error::new(
                        RegistryCode::ExtBadResult,
                        "a package's part names no aggregate document of its type",
                    )
                    .with_detail(serde_json::json!({ "key": d.key })));
                }
                d.variant = format!("part:{pkg}");
            } else if d.variant == types::ALIAS_VARIANT {
                if t.script_digest().is_some() || !t.renders_aliases() {
                    return Err(Error::new(
                        RegistryCode::ExtBadResult,
                        "alias documents are for native types that render them only",
                    )
                    .with_detail(serde_json::json!({ "key": d.key })));
                }
                d.variant = format!("{}:{pkg}", types::ALIAS_VARIANT);
            }
            Ok(d)
        })
        .collect()
}

/// A repository's parameters (story 5.2), as its renders see them.
pub(crate) fn repo_params(repo: &Repository) -> std::collections::BTreeMap<String, String> {
    settings::RepoSettings::parse(repo.kind, &repo.config)
        .map(|s| s.params)
        .unwrap_or_default()
}

/// The aggregate docs of `parts` (story 5.1): each concrete key's parts
/// in package order (bytes), joined by the aggregate's separator, and its
/// gzip without a timestamp, so the same parts give the same bytes. A key
/// without placeholders is always written, empty when nothing is listed.
pub(crate) fn assemble(
    aggregates: &[types::Aggregate],
    parts: &Parts,
    skip: &std::collections::BTreeSet<String>,
) -> Vec<types::Doc> {
    let mut out = Vec::new();
    for a in aggregates {
        let mut keys: Vec<&String> = parts.keys().filter(|k| a.matches(k).is_some()).collect();
        let fixed = (!a.key.contains('{')).then(|| a.key.clone());
        if let Some(k) = &fixed
            && !keys.contains(&k)
        {
            keys.push(k);
        }
        for key in keys {
            // Story 10.3: a document past the type's bound is not written.
            if skip.contains(key) {
                continue;
            }
            // With no part the document is its frame alone (story 10.3:
            // an empty catalog is still the JSON its clients parse).
            let body = assemble_one(a, parts.get(key).unwrap_or(&BTreeMap::new()));
            if let Some(gz) = a.gzip_for(key) {
                out.push(types::Doc {
                    key: gz,
                    variant: DEFAULT_VARIANT.to_owned(),
                    media_type: "application/gzip".to_owned(),
                    bytes: gzip(&body),
                });
            }
            out.push(types::Doc {
                key: key.clone(),
                variant: DEFAULT_VARIANT.to_owned(),
                media_type: a.media_type.clone(),
                bytes: body,
            });
        }
    }
    out
}

/// The variant an aggregate doc's layout is stored under (story 5.3):
/// never negotiated, never served.
pub(crate) const LAYOUT_VARIANT: &str = "layout";

/// The variant of the marker a derived document gets when a root render
/// first leaves it out (story 9.1): stored when, never served.
pub(crate) const SUPERSEDED_VARIANT: &str = "superseded";

/// One step of [`plan_superseded`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Superseded {
    /// Derived again: its marker goes.
    Unmark(String),
    /// Left out (or its marker predates the render that last derived it):
    /// marked now.
    Mark(String),
    /// Left out for longer than its grace: the document and marker go.
    Delete(String),
}

/// What the root render `render` does with the derived documents (story
/// 9.1) `stored` holds, given the keys it `derived`, at `now`.
///
/// Code review 9.1 F131: renders run concurrently and an insert is not
/// seq-guarded, so a render that is no longer the newest one (a derived
/// document or `registries` was stored by a later one) changes nothing:
/// the later render judges with what it derived. And a marker stored by a
/// render older than the one that last derived its document (a stale
/// render's insert racing a newer render's) counts as no marker: the
/// document is marked afresh, never deleted on the old marker's time.
pub(crate) fn plan_superseded(
    stored: &[IndexDoc],
    derived: &[String],
    patterns: &[types::DerivedKeys],
    now: registry_types::Millis,
    render: Render,
) -> Vec<Superseded> {
    let pattern_of = |key: &str| {
        patterns
            .iter()
            .find(|p| types::match_pattern(&p.pattern, key).is_some())
    };
    let is_derived = |d: &IndexDoc| {
        d.variant == DEFAULT_VARIANT
            && (derived.contains(&d.doc_key) || pattern_of(&d.doc_key).is_some())
    };
    if stored.iter().any(|d| d.place() > render && is_derived(d)) {
        return Vec::new();
    }
    let marked: BTreeMap<&str, &IndexDoc> = stored
        .iter()
        .filter(|d| d.variant == SUPERSEDED_VARIANT)
        .map(|d| (d.doc_key.as_str(), d))
        .collect();
    let mut out: Vec<Superseded> = derived
        .iter()
        .filter(|k| marked.contains_key(k.as_str()))
        .map(|k| Superseded::Unmark(k.clone()))
        .collect();
    for d in stored {
        if d.variant != DEFAULT_VARIANT || derived.contains(&d.doc_key) {
            continue;
        }
        let Some(p) = pattern_of(&d.doc_key) else {
            continue;
        };
        match marked.get(d.doc_key.as_str()) {
            None => out.push(Superseded::Mark(d.doc_key.clone())),
            Some(m) if m.place() < d.place() => {
                out.push(Superseded::Mark(d.doc_key.clone()));
            }
            Some(m) if now.saturating_sub(m.updated_at) >= p.grace_ms => {
                out.push(Superseded::Delete(d.doc_key.clone()));
            }
            Some(_) => {}
        }
    }
    out
}

/// Where one part sits in an assembled aggregate doc.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PartAt {
    pub digest: Digest,
    pub offset: usize,
    pub len: usize,
}

/// The layout docs of `parts` (story 5.3): for each concrete aggregate
/// key, the assembled body's digest and each part's package, digest,
/// offset and length, as JSON.
pub(crate) fn layouts(
    aggregates: &[types::Aggregate],
    parts: &Parts,
    digests: &BTreeMap<String, BTreeMap<String, Digest>>,
    not_listed: &BTreeMap<String, Vec<String>>,
    skip: &std::collections::BTreeSet<String>,
) -> Vec<types::Doc> {
    let mut out = Vec::new();
    for (key, ps) in parts {
        // The layout describes the stored document: one not written keeps
        // its old layout (story 10.3).
        if skip.contains(key) {
            continue;
        }
        let Some(a) = aggregates.iter().find(|a| a.matches(key).is_some()) else {
            continue;
        };
        // Parts sit after the prefix (story 10.1).
        let mut offset = a.prefix.len();
        let mut rows = Vec::new();
        for (i, (pkg, bytes)) in ps.iter().enumerate() {
            if i > 0 {
                offset += a.separator.len();
            }
            if let Some(d) = digests.get(key).and_then(|m| m.get(pkg)) {
                rows.push(serde_json::json!([pkg, d.hex(), offset, bytes.len()]));
            }
            offset += bytes.len();
        }
        let body = assemble_one(a, ps);
        let mut doc = serde_json::json!({
            "doc": registry_blob::digest_of(&body).hex(),
            "parts": rows,
        });
        // Code review 10.3 F392: the packages a bounded document leaves
        // out, compared at the next render.
        if let Some(left) = not_listed.get(key).filter(|l| !l.is_empty()) {
            doc["not_listed"] = serde_json::json!(left);
        }
        out.push(types::Doc {
            key: key.clone(),
            variant: LAYOUT_VARIANT.to_owned(),
            media_type: "application/json".to_owned(),
            bytes: doc.to_string().into_bytes(),
        });
    }
    out
}

/// The bytes `at` names in a previous body; `None` when they are not
/// there (review F17: a corrupt layout is a miss, never a panic).
pub(crate) fn part_bytes(body: &[u8], at: &PartAt) -> Option<Vec<u8>> {
    let end = at.offset.checked_add(at.len)?;
    body.get(at.offset..end).map(<[u8]>::to_vec)
}

/// Story 10.3 (code review 10.1 F283): the concrete aggregate keys of
/// `parts` whose assembled document would pass its aggregate's
/// `max_bytes`, with that size and the bound.
pub(crate) fn oversize(
    aggregates: &[types::Aggregate],
    parts: &Parts,
) -> BTreeMap<String, (usize, u64)> {
    let mut out = BTreeMap::new();
    for (key, ps) in parts {
        let Some(a) = aggregates.iter().find(|a| a.matches(key).is_some()) else {
            continue;
        };
        let Some(max) = a.max_bytes else {
            continue;
        };
        let len = assembled_len(a, ps);
        if len as u64 > max {
            out.insert(key.clone(), (len, max));
        }
    }
    out
}

/// The length of [`assemble_one`]'s body for `ps`, without building it.
fn assembled_len(a: &types::Aggregate, ps: &BTreeMap<String, Vec<u8>>) -> usize {
    let sep = a.separator.len() * ps.len().saturating_sub(1);
    a.prefix.len() + a.suffix.len() + sep + ps.values().map(Vec::len).sum::<usize>()
}

/// A previous aggregate document's layout (with its bytes) when usable,
/// and the packages it records as not listed.
#[derive(Default)]
pub(crate) struct Previous {
    pub parts: Option<(BTreeMap<String, PartAt>, Vec<u8>)>,
    pub not_listed: Vec<String>,
}

/// A bounded aggregate document of a render: its bound, the length its
/// current parts would assemble to, and the packages left out.
pub(crate) struct Bound {
    pub limit: u64,
    pub bytes: usize,
    pub not_listed: Vec<String>,
}

/// The most package names an `index.aggregate_oversize` event lists.
pub(crate) const NOT_LISTED_SHOWN: usize = 100;

/// Code review 10.3 F392: the `index.aggregate_oversize` event of a
/// bounded document whose set of packages left out changed (also to
/// none).
pub(crate) fn aggregate_oversize_event(
    repo: &Repository,
    key: &str,
    b: &Bound,
) -> registry_store::NewEvent {
    registry_store::NewEvent::new(
        registry_types::event::INDEX_AGGREGATE_OVERSIZE,
        &Principal::system(),
        registry_types::event::subject::REPOSITORY,
        repo.id,
        serde_json::json!({
            "document": key,
            "limit": b.limit,
            "bytes": b.bytes,
            "not_listed": b.not_listed.iter().take(NOT_LISTED_SHOWN).collect::<Vec<_>>(),
            "not_listed_count": b.not_listed.len(),
        }),
    )
    .repo(repo.org_id, repo.id)
}

/// Story 10.3 (code review 10.3 F1): the parts of an aggregate document
/// that would pass `max`, from the current `parts` only (never a previous
/// document's bytes, which may list a version since removed). Packages
/// are admitted in three classes, each in package order: (1) those the
/// stored document's `layout` lists whose part did not grow, always (so
/// a document stored before the bound existed still shrinks, and a
/// quarantine, a yank or a deletion is always written); (2) those it
/// lists whose part grew; (3) new ones. A package of class 2 or 3 is
/// admitted when the document stays within `max` with it; one that does
/// not fit is not listed, and a later, smaller one may still be. With no
/// usable layout every package is of class 3.
#[allow(clippy::type_complexity)]
pub(crate) fn within_bound(
    a: &types::Aggregate,
    max: u64,
    parts: &BTreeMap<String, Vec<u8>>,
    digests: &BTreeMap<String, Digest>,
    layout: Option<&BTreeMap<String, PartAt>>,
) -> (BTreeMap<String, Vec<u8>>, BTreeMap<String, Digest>) {
    let class = |pkg: &str, bytes: &[u8]| match layout.and_then(|l| l.get(pkg)) {
        Some(at) if bytes.len() <= at.len => 1,
        Some(_) => 2,
        None => 3,
    };
    let mut kept: BTreeMap<String, Vec<u8>> = parts
        .iter()
        .filter(|(p, b)| class(p, b) == 1)
        .map(|(p, b)| (p.clone(), b.clone()))
        .collect();
    let mut len = assembled_len(a, &kept);
    for c in [2, 3] {
        for (pkg, bytes) in parts.iter().filter(|(p, b)| class(p, b) == c) {
            let sep = if kept.is_empty() {
                0
            } else {
                a.separator.len()
            };
            let with = len + sep + bytes.len();
            if with as u64 <= max {
                kept.insert(pkg.clone(), bytes.clone());
                len = with;
            }
        }
    }
    let kept_digests = kept
        .keys()
        .filter_map(|p| digests.get(p).map(|d| (p.clone(), *d)))
        .collect();
    (kept, kept_digests)
}

/// Whether the stored DEFAULT document `doc_key` is a placeholder
/// aggregate's (one per binary target) whose parts are all gone, so its
/// documents go: not one a render writes now (`docs`), nor one kept
/// because its new assembly would pass its bound (`skip`, with its gzip;
/// code review 10.3 B2).
pub(crate) fn placeholder_doc_gone(
    aggregates: &[types::Aggregate],
    docs: &[types::Doc],
    skip: &std::collections::BTreeSet<String>,
    doc_key: &str,
) -> bool {
    if docs.iter().any(|n| n.key == doc_key) {
        return false;
    }
    let kept = skip.contains(doc_key)
        || skip.iter().any(|k| {
            aggregates
                .iter()
                .any(|a| a.gzip_for(k).as_deref() == Some(doc_key))
        });
    if kept {
        return false;
    }
    aggregates.iter().any(|a| {
        a.key.contains('{')
            && (a.matches(doc_key).is_some()
                || a.gzip_key
                    .as_ref()
                    .is_some_and(|g| types::match_pattern(g, doc_key).is_some()))
    })
}

/// One aggregate doc's body: its prefix, its parts in package order
/// joined, its suffix (story 10.1; both empty for a type without).
fn assemble_one(a: &types::Aggregate, ps: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let mut body = a.prefix.as_bytes().to_vec();
    for (i, part) in ps.values().enumerate() {
        if i > 0 {
            body.extend_from_slice(a.separator.as_bytes());
        }
        body.extend_from_slice(part);
    }
    body.extend_from_slice(a.suffix.as_bytes());
    body
}

/// A type's aggregates framed for the view of `repo` rendered with `ctx`
/// (their `{org}`, `{repo}` and `{repo_id}` filled, story 10.1).
pub(crate) fn framed(
    aggregates: &[types::Aggregate],
    ctx: &RenderCtx,
    repo: &Repository,
) -> Vec<types::Aggregate> {
    let id = repo.id.as_uuid().simple().to_string();
    aggregates
        .iter()
        .map(|a| a.framed(&ctx.base_path, &id))
        .collect()
}

/// A gzip of `bytes` with no name and mtime 0: deterministic.
fn gzip(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::default());
    // Writing to memory does not fail.
    let _ = e.write_all(bytes);
    e.finish().unwrap_or_default()
}

/// What a download serves.
pub enum Served {
    /// Bytes of a decided file, through membership and the live gate.
    Blob(Box<Download>),
    /// Bytes straight from the upstream, for a proxy that declared
    /// `serve_then_scan` (audited fail-open; the gate still decides after).
    Upstream {
        body: ByteStream,
        length: Option<u64>,
        /// The repository that fetched them (the proxy, a virtual's
        /// member when addressed through one).
        repo_id: RepoId,
        /// The digest the upstream announced for the file, if any.
        digest: Option<Digest>,
    },
}

/// `Retry-After` of `snapshot.render_pending`: a dated view's search
/// corpus is queued for its render (code review 8.1 F47).
pub const RENDER_PENDING_RETRY_AFTER_SECS: u64 = 5;

/// Decisions read per page by [`Repos::package_decisions`].
const DECISION_PAGE: usize = 1000;

/// Every item of a listing read `size` at a time, each page after the
/// last item's key, until a page comes back short.
async fn all_pages<T, K, F, Fut, E>(
    size: usize,
    key: impl Fn(&T) -> K,
    mut page: F,
) -> std::result::Result<Vec<T>, E>
where
    F: FnMut(Option<K>, usize) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<Vec<T>, E>>,
{
    let mut out: Vec<T> = Vec::new();
    loop {
        let got = page(out.last().map(&key), size).await?;
        let full = got.len() == size;
        out.extend(got);
        if !full {
            return Ok(out);
        }
    }
}

/// E06 story 6.4 (ruling F451): a name with alternates and its alternates
/// are one key. Of each key's files among `files`, only the one with the
/// lowest membership `key_seq` (the name itself on a tie) is kept: it is
/// the key's only listed and served binary; the others stay stored and
/// published, unlisted, until it leaves membership. Run before any gate
/// filter: a refusal of the first leaves the key with nothing.
pub(crate) fn key_members(
    t: &dyn RepoType,
    files: Vec<registry_store::MemberFile>,
) -> Vec<registry_store::MemberFile> {
    let at: BTreeMap<(String, String), usize> = files
        .iter()
        .enumerate()
        .map(|(i, f)| {
            (
                (
                    f.membership.repo_id.to_string(),
                    f.membership.filename.clone(),
                ),
                i,
            )
        })
        .collect();
    let mut dropped = vec![false; files.len()];
    for (i, f) in files.iter().enumerate() {
        let mut key = vec![i];
        for a in t.alternates(&f.membership.filename) {
            if let Some(&j) = at.get(&(f.membership.repo_id.to_string(), a)) {
                key.push(j);
            }
        }
        if key.len() < 2 {
            continue;
        }
        let first = key
            .iter()
            .copied()
            .min_by_key(|&j| (files[j].membership.key_seq, j != i))
            .unwrap_or(i);
        for j in key {
            if j != first {
                dropped[j] = true;
            }
        }
    }
    files
        .into_iter()
        .zip(dropped)
        .filter(|(_, d)| !d)
        .map(|(f, _)| f)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Half the connections and two a core, eight at most, one at least.
    #[test]
    fn packages_rendered_at_once_leave_connections_and_cores() {
        for (connections, cores, want) in [
            (16, 4, 8),
            (16, 2, 4),
            (100, 64, 8),
            (8, 16, 4),
            (2, 4, 1),
            (1, 1, 1),
            (0, 0, 1),
        ] {
            assert_eq!(fills(connections, cores), want, "{connections}, {cores}");
        }
    }

    /// A heavy package renders alone, and none needs more permits than
    /// there are.
    #[test]
    fn a_heavy_package_takes_the_room_of_several() {
        let mib = |n: u64| Some(n << 20);
        for (weight, most, want) in [
            (None, 4, 1),
            (Some(0), 4, 1),
            (mib(8), 4, 1),
            (mib(9), 4, 2),
            (mib(500), 4, 4),
            (mib(500), 1, 1),
            (Some(u64::MAX), 8, 8),
        ] {
            assert_eq!(permits(weight, most), want, "{weight:?} of {most}");
        }
    }

    #[tokio::test]
    async fn listings_are_read_to_their_end_page_by_page() {
        let items: Vec<u32> = (1..=7).collect();
        for size in [1, 2, 3, 7, 8] {
            let calls = std::sync::atomic::AtomicUsize::new(0);
            let got = all_pages(
                size,
                |i: &u32| *i,
                |after, n| {
                    calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let page: Vec<u32> = items
                        .iter()
                        .copied()
                        .filter(|i| after.is_none_or(|a| *i > a))
                        .take(n)
                        .collect();
                    async move { Ok::<_, ()>(page) }
                },
            )
            .await
            .unwrap();
            assert_eq!(got, items, "pages of {size}");
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                items.len() / size + 1,
                "pages of {size}"
            );
        }
    }

    /// A store that fails every read past the first `ok` bytes.
    struct Failing(Vec<u8>, u64);

    impl types::RangeSource for Failing {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if offset >= self.1 {
                return Err(std::io::Error::other("the store is down"));
            }
            self.0.read_at(offset, buf)
        }
    }

    #[test]
    fn a_store_failure_during_judgement_is_no_refusal() {
        use std::io::Read as _;
        let reader = ArchiveReader::new(Arc::new(Failing(vec![7; 1 << 20], 0)));
        // A type that maps an unreadable archive to its own refusal.
        let judged: std::result::Result<(), types::TypeError> = {
            let r = reader.clone();
            let mut buf = Vec::new();
            match r.stream().read_to_end(&mut buf) {
                Ok(_) => Ok(()),
                Err(_) => Err(types::TypeError::new("x.not_an_archive", "unreadable")),
            }
        };
        let e = unless_unreadable(judged, &reader).unwrap_err();
        assert_eq!(e.code, RegistryCode::BlobUnavailable);
        // A refusal of readable bytes stands.
        let fine = ArchiveReader::from_bytes(vec![1, 2, 3]);
        let refused: std::result::Result<(), types::TypeError> =
            Err(types::TypeError::new("x.bad", "no"));
        assert!(unless_unreadable(refused, &fine).unwrap().is_err());
    }

    #[test]
    fn if_none_match_compares_strong_tags() {
        let d = Digest::from_bytes([7; 32]);
        let tag = etag(&d);
        assert!(tag.starts_with("\"sha256:"));
        assert!(if_none_match_hits(&tag, &tag));
        assert!(if_none_match_hits(&format!("\"x\", {tag}"), &tag));
        assert!(if_none_match_hits("*", &tag));
        assert!(!if_none_match_hits("\"sha256:00\"", &tag));
    }

    #[test]
    fn a_corrupt_layout_reuses_nothing() {
        let d = registry_blob::digest_of(b"x");
        let body = b"Package: a\n\nPackage: b\n";
        let at = |offset, len| PartAt {
            digest: d,
            offset,
            len,
        };
        assert_eq!(part_bytes(body, &at(0, 11)).as_deref(), Some(&body[..11]));
        assert_eq!(part_bytes(body, &at(12, 99)), None);
        assert_eq!(part_bytes(body, &at(usize::MAX, 2)), None);
    }

    fn bounded() -> types::Aggregate {
        types::Aggregate {
            key: "catalog.json".into(),
            media_type: "application/json".into(),
            separator: ",".into(),
            prefix: "[".into(),
            suffix: "]".into(),
            max_bytes: Some(20),
            ..types::Aggregate::default()
        }
    }

    fn parts_of(pairs: &[(&str, &[u8])]) -> BTreeMap<String, Vec<u8>> {
        pairs
            .iter()
            .map(|(p, b)| ((*p).to_owned(), b.to_vec()))
            .collect()
    }

    fn digests_of(ps: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, Digest> {
        ps.iter()
            .map(|(p, b)| (p.clone(), registry_blob::digest_of(b)))
            .collect()
    }

    /// The layout `layouts` stores for `ps` under `a`, read back.
    fn layout_of(a: &types::Aggregate, ps: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, PartAt> {
        let docs = layouts(
            std::slice::from_ref(a),
            &BTreeMap::from([(a.key.clone(), ps.clone())]),
            &BTreeMap::from([(a.key.clone(), digests_of(ps))]),
            &BTreeMap::new(),
            &Default::default(),
        );
        let v: serde_json::Value = serde_json::from_slice(&docs[0].bytes).unwrap();
        let mut out = BTreeMap::new();
        for row in v["parts"].as_array().unwrap() {
            out.insert(
                row[0].as_str().unwrap().to_owned(),
                PartAt {
                    digest: Digest::from_hex(row[1].as_str().unwrap()).unwrap(),
                    offset: row[2].as_u64().unwrap() as usize,
                    len: row[3].as_u64().unwrap() as usize,
                },
            );
        }
        out
    }

    /// Code review 10.3 F1: an assembly past its bound is made of the
    /// current parts only: what the stored document lists and did not
    /// grow always, then what grew, then what is new, while it fits.
    #[test]
    fn an_over_bound_assembly_admits_by_class_from_current_parts() {
        let a = bounded();
        // Stored: [aaaa,bbbb,cccc] (16 bytes).
        let layout = layout_of(
            &a,
            &parts_of(&[("a", b"aaaa"), ("b", b"bbbb"), ("c", b"cccc")]),
        );
        // A new package `d` would pass 20 bytes: it is left out, and the
        // removal of `c` and the shrink of `b` are written.
        let next = parts_of(&[("a", b"aaaa"), ("b", b"bb"), ("d", b"ddddddddddd")]);
        let (kept, kd) = within_bound(&a, 20, &next, &digests_of(&next), Some(&layout));
        assert_eq!(kept, parts_of(&[("a", b"aaaa"), ("b", b"bb")]));
        assert_eq!(kd, digests_of(&kept));
        // `a` grew past what fits and `c` shrank: `c` is written, `a` is
        // not listed (never its previous bytes).
        let next = parts_of(&[("a", b"aaaaaaaaaaaaaa"), ("b", b"bbbb"), ("c", b"c")]);
        let (kept, kd) = within_bound(&a, 20, &next, &digests_of(&next), Some(&layout));
        assert_eq!(kept, parts_of(&[("b", b"bbbb"), ("c", b"c")]));
        assert_eq!(kd, digests_of(&kept));
        // A grown part that still fits is listed with its new bytes, ahead
        // of a new package.
        let next = parts_of(&[
            ("a", b"aaaaaa"),
            ("b", b"bbbb"),
            ("c", b"cccc"),
            ("d", b"dd"),
        ]);
        let (kept, _) = within_bound(&a, 20, &next, &digests_of(&next), Some(&layout));
        assert_eq!(
            kept,
            parts_of(&[("a", b"aaaaaa"), ("b", b"bbbb"), ("c", b"cccc")])
        );
        // A document stored past a bound set later shrinks while it stays
        // past it (class 1 is always admitted).
        let shrunk = parts_of(&[("a", b"aaaa"), ("b", b"bbbb")]);
        let (kept, _) = within_bound(&a, 4, &shrunk, &digests_of(&shrunk), Some(&layout));
        assert_eq!(kept, shrunk);
    }

    /// Code review 10.3 F1: a part that both grows and drops a version
    /// (`1.9.0` quarantined, `1.10.0` published), in a document past its
    /// bound, never leaves the dropped version in the document.
    #[test]
    fn a_grown_part_never_keeps_a_removed_version() {
        let a = types::Aggregate {
            max_bytes: Some(38),
            ..bounded()
        };
        let stored = parts_of(&[("a", b"{1.9.0}"), ("b", b"{bbbbbbbbbbbbbbbbbbbbbbbbbb}")]);
        let layout = layout_of(&a, &stored);
        assert_eq!(assembled_len(&a, &stored), 38);
        let next = parts_of(&[("a", b"{1.10.0}"), ("b", b"{bbbbbbbbbbbbbbbbbbbbbbbbbb}")]);
        assert!(assembled_len(&a, &next) > 38);
        let (kept, kd) = within_bound(&a, 38, &next, &digests_of(&next), Some(&layout));
        let body = assemble_one(&a, &kept);
        assert!(
            !String::from_utf8_lossy(&body).contains("1.9.0"),
            "{body:?}"
        );
        assert!(!kept.contains_key("a"), "the grown entry is not listed");
        assert_eq!(kd, digests_of(&kept));
    }

    /// Code review 10.3 F1: with no usable layout every package is new:
    /// the current parts are admitted while they fit, so a quarantined
    /// entry (its part gone) leaves the document.
    #[test]
    fn with_no_layout_a_quarantined_entry_leaves() {
        let a = bounded();
        // Stored [aaaa,qqqq,bbbb]; `q` quarantined, `c` new; no layout.
        let next = parts_of(&[("a", b"aaaa"), ("b", b"bbbb"), ("c", b"cccccccccccc")]);
        let (kept, _) = within_bound(&a, 20, &next, &digests_of(&next), None);
        assert_eq!(kept, parts_of(&[("a", b"aaaa"), ("b", b"bbbb")]));
        let body = assemble_one(&a, &kept);
        assert_eq!(body, b"[aaaa,bbbb]");
    }

    /// Code review 10.3 F1: one of two pending packages is admitted when
    /// only one fits (new packages never starve while there is room).
    #[test]
    fn one_of_two_pending_packages_is_admitted_when_only_one_fits() {
        let a = types::Aggregate {
            max_bytes: Some(100),
            ..bounded()
        };
        let big = vec![b'x'; 88];
        let stored = parts_of(&[("a", &big)]);
        let layout = layout_of(&a, &stored);
        assert_eq!(assembled_len(&a, &stored), 90);
        let next = parts_of(&[("a", &big), ("d", b"dddddddd"), ("e", b"eeeeeeee")]);
        let (kept, _) = within_bound(&a, 100, &next, &digests_of(&next), Some(&layout));
        assert_eq!(kept, parts_of(&[("a", &big), ("d", b"dddddddd")]));
        assert_eq!(assembled_len(&a, &kept), 99);
    }

    /// Code review 10.3 B2: a placeholder aggregate's document kept
    /// because its assembly would pass its bound is not deleted with the
    /// documents of targets whose parts are gone.
    #[test]
    fn a_kept_placeholder_document_is_not_deleted() {
        let a = types::Aggregate {
            key: "t/{target}/index.json".into(),
            gzip_key: Some("t/{target}/index.json.gz".into()),
            max_bytes: Some(10),
            ..types::Aggregate::default()
        };
        let aggregates = std::slice::from_ref(&a);
        let skip = std::collections::BTreeSet::from(["t/x/index.json".to_owned()]);
        for kept in ["t/x/index.json", "t/x/index.json.gz"] {
            assert!(
                !placeholder_doc_gone(aggregates, &[], &skip, kept),
                "{kept}"
            );
        }
        assert!(placeholder_doc_gone(
            aggregates,
            &[],
            &skip,
            "t/y/index.json"
        ));
        assert!(!placeholder_doc_gone(aggregates, &[], &skip, "other.json"));
    }
    /// Code review 9.1 F158: the host's alias variant is a name no manifest
    /// can declare. A scripted type's own `alias` variant is an ordinary
    /// document; a scripted type's `@alias` document is `ext.bad_result`.
    mod alias_variant {
        use super::super::*;
        use types::*;

        struct Stub {
            m: Manifest,
            scripted: bool,
        }

        impl RepoType for Stub {
            fn manifest(&self) -> &Manifest {
                &self.m
            }
            fn routes(&self) -> &[Route] {
                &[]
            }
            fn normalise_name(&self, raw: &str) -> std::result::Result<String, TypeError> {
                Ok(raw.to_owned())
            }
            fn validate(
                &self,
                _up: &UploadInput,
                _a: &ArchiveReader,
            ) -> std::result::Result<ValidatedArtifact, TypeError> {
                Err(TypeError::new("stub.none", "none"))
            }
            fn facts(
                &self,
                _a: &ValidatedArtifact,
                _r: &ArchiveReader,
            ) -> std::result::Result<serde_json::Value, TypeError> {
                Ok(serde_json::Value::Null)
            }
            fn render_package(
                &self,
                _c: &RenderCtx,
                _p: &str,
                _f: &[MemberFileView],
            ) -> std::result::Result<Vec<Doc>, TypeError> {
                Ok(Vec::new())
            }
            fn render_root(
                &self,
                _c: &RenderCtx,
                _p: &[String],
            ) -> std::result::Result<Vec<Doc>, TypeError> {
                Ok(Vec::new())
            }
            fn package_doc_keys(&self, _p: &str) -> Vec<(String, String)> {
                Vec::new()
            }
            fn shape_error(&self, _e: &Error) -> ShapedError {
                ShapedError {
                    content_type: "text/plain".to_owned(),
                    body: Vec::new(),
                }
            }
            fn script_digest(&self) -> Option<&str> {
                self.scripted.then_some("sha256:00")
            }
            fn renders_aliases(&self) -> bool {
                !self.scripted
            }
        }

        fn stub(scripted: bool) -> Stub {
            Stub {
                m: Manifest {
                    name: "probe".to_owned(),
                    api: 1,
                    media_types: vec!["application/x-probe".to_owned()],
                    default_hold: std::time::Duration::ZERO,
                    purl_type: "generic".to_owned(),
                    variants: Vec::new(),
                    redirect_unnormalised: false,
                    sidecars: Vec::new(),
                    aggregates: Vec::new(),
                    params: Vec::new(),
                },
                scripted,
            }
        }

        fn doc(variant: &str) -> Doc {
            Doc {
                key: "simple/demo/".to_owned(),
                variant: variant.to_owned(),
                media_type: "text/html".to_owned(),
                bytes: Vec::new(),
            }
        }

        #[test]
        fn a_scripted_alias_variant_is_an_ordinary_document() {
            let out = qualify_parts(&stub(true), "demo", vec![doc("alias")]).unwrap();
            assert_eq!(out[0].variant, "alias");
            let e = qualify_parts(&stub(true), "demo", vec![doc(ALIAS_VARIANT)]).unwrap_err();
            assert_eq!(e.code, RegistryCode::ExtBadResult);
            let out = qualify_parts(&stub(false), "demo", vec![doc(ALIAS_VARIANT)]).unwrap();
            assert_eq!(out[0].variant, "@alias:demo");
        }
    }

    /// Story 9.1 (code review F131, F133): the superseded sweep.
    mod superseded {
        use super::super::*;

        const GRACE: i64 = 600_000;
        const T1: &str = "registry/u/1111";
        const T2: &str = "registry/u/2222";

        fn doc(key: &str, variant: &str, seq: i64, at: i64) -> IndexDoc {
            IndexDoc {
                id: RowId::new(),
                repo_id: RepoId::new(),
                doc_key: key.to_owned(),
                variant: variant.to_owned(),
                digest: Digest::from_bytes([0; 32]),
                media_type: "text/plain".to_owned(),
                rendered_seq: seq,
                script_digest: None,
                updated_at: at,
            }
        }

        fn plan(stored: &[IndexDoc], derived: &[&str], now: i64, seq: i64) -> Vec<Superseded> {
            let patterns = [types::DerivedKeys {
                pattern: "registry/{uuid}/{hash}".to_owned(),
                grace_ms: GRACE,
            }];
            let derived: Vec<String> = derived.iter().map(|k| (*k).to_owned()).collect();
            let render = Render { seq, order: 0 };
            plan_superseded(stored, &derived, &patterns, now, render)
        }

        #[test]
        fn a_left_out_document_is_marked_then_deleted_after_its_grace() {
            let stored = [
                doc(T1, DEFAULT_VARIANT, 1, 0),
                doc(T2, DEFAULT_VARIANT, 2, 0),
                doc("registries", DEFAULT_VARIANT, 2, 0),
            ];
            assert_eq!(
                plan(&stored, &["registries", T2], 10, 2),
                [Superseded::Mark(T1.to_owned())]
            );
            let mut marked = stored.to_vec();
            marked.push(doc(T1, SUPERSEDED_VARIANT, 2, 10));
            assert!(plan(&marked, &["registries", T2], 10 + GRACE - 1, 2).is_empty());
            assert_eq!(
                plan(&marked, &["registries", T2], 10 + GRACE, 2),
                [Superseded::Delete(T1.to_owned())]
            );
        }

        /// A→B→A: derived again, its marker goes, so a later change does
        /// not delete it on the first marker's time.
        #[test]
        fn a_document_derived_again_loses_its_marker() {
            let stored = [
                doc(T1, DEFAULT_VARIANT, 3, 0),
                doc(T1, SUPERSEDED_VARIANT, 2, 10),
                doc(T2, DEFAULT_VARIANT, 2, 0),
            ];
            assert_eq!(
                plan(&stored, &["registries", T1], 10 + GRACE * 3, 3),
                [
                    Superseded::Unmark(T1.to_owned()),
                    Superseded::Mark(T2.to_owned())
                ]
            );
        }

        /// A root render that a later one has overtaken (it stored a
        /// derived document or `registries` at a higher seq) changes
        /// nothing: it would mark the current tarball.
        #[test]
        fn an_overtaken_render_changes_nothing() {
            let stored = [
                doc(T1, DEFAULT_VARIANT, 10, 0),
                doc(T2, DEFAULT_VARIANT, 11, 0),
                doc("registries", DEFAULT_VARIANT, 11, 0),
            ];
            assert!(plan(&stored, &["registries", T1], 10, 10).is_empty());
            let only_registries = [
                doc(T2, DEFAULT_VARIANT, 9, 0),
                doc("registries", DEFAULT_VARIANT, 11, 0),
            ];
            assert!(plan(&only_registries, &["registries", T1], 10, 10).is_empty());
        }

        /// A marker older than the render that last derived its document
        /// (a stale render's insert) is no marker: the document is marked
        /// afresh, never deleted on that marker's time.
        #[test]
        fn a_marker_older_than_its_document_is_renewed() {
            let stored = [
                doc(T1, DEFAULT_VARIANT, 12, 0),
                doc(T2, DEFAULT_VARIANT, 11, 0),
                doc(T2, SUPERSEDED_VARIANT, 10, 0),
            ];
            assert_eq!(
                plan(&stored, &["registries", T1], GRACE * 2, 12),
                [Superseded::Mark(T2.to_owned())]
            );
        }

        #[test]
        fn documents_of_no_derived_pattern_are_left_alone() {
            let stored = [
                doc("simple/acme", DEFAULT_VARIANT, 1, 0),
                doc("-/julia/registry-parts", "part:A", 1, 0),
            ];
            assert!(plan(&stored, &["registries"], GRACE * 2, 2).is_empty());
        }
    }
}

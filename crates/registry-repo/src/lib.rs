//! Repository types and the services around them (spine AD-12, AD-13;
//! arch-epic E01 AD-36, AD-37): the [`types::RepoType`] contract, the
//! registry of types in this binary, hosted uploads, rendering of index
//! documents on membership events, and serving them by digest-addressed
//! ETag.

pub mod proxy;
pub mod settings;
pub mod types;
pub mod upstream;
pub mod views;

use bytes::Bytes;
use openseat_telemetry::Metrics;
use registry_blob::signed::Signer;
use registry_blob::{BlobBody, BlobStore, ByteRange, ByteStream, PromotedBlob, ReadGrant};
use registry_lifecycle::{Download, Lifecycle, NewArtifact, Source, Staged};
use registry_store::{Blob, Decision, IndexDoc, Job, Outbox, Repository, Store, StoreError};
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
use types::{BytesArchive, MemberFileView, RenderCtx, RepoType, UploadInput};

/// The repository types compiled into this binary.
#[derive(Clone, Default)]
pub struct TypeRegistry {
    types: BTreeMap<String, Arc<dyn RepoType>>,
}

impl TypeRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, t: Arc<dyn RepoType>) {
        self.types.insert(t.manifest().name.clone(), t);
    }

    pub fn get(&self, name: &str) -> Option<&Arc<dyn RepoType>> {
        self.types.get(name)
    }

    pub fn all(&self) -> impl Iterator<Item = &Arc<dyn RepoType>> {
        self.types.values()
    }
}

/// The variant of a doc that has only one.
pub const DEFAULT_VARIANT: &str = "default";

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
    upstream: upstream::Upstream,
    /// Upstream metadata reads in progress, shared by the requests that
    /// wait on them.
    refreshes: proxy::Refreshes,
    signer: Option<Signer>,
    /// Wakes this process's job workers after an enqueue.
    notify_jobs: Arc<dyn Fn() + Send + Sync>,
    /// Virtual and dated documents rendered by this process.
    view_renders: Arc<std::sync::atomic::AtomicU64>,
}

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
    ) -> Self {
        let max_concurrent_uploads = max_concurrent_uploads.max(1);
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
            upstream: upstream::Upstream::new(),
            refreshes: proxy::Refreshes::default(),
            signer: None,
            notify_jobs: Arc::new(|| {}),
            view_renders: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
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

    pub fn repo_type(&self, repo: &Repository) -> Result<&Arc<dyn RepoType>> {
        self.types.get(&repo.repo_type).ok_or_else(|| {
            Error::new(
                RegistryCode::RepoTypeUnknown,
                "the repository type is not in this binary",
            )
            .with_detail(serde_json::json!({ "repo_type": repo.repo_type }))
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
        let t = self.repo_type(repo)?.clone();
        let package = t
            .normalise_name(up.0)
            .map_err(types::TypeError::into_error)?;
        // Held until the upload is decided; over the limit the caller is
        // told to come back (503 + Retry-After).
        let _permit = self.uploads.clone().try_acquire_owned().map_err(|_| {
            Error::new(
                RegistryCode::RequestBusy,
                "too many uploads are in progress; retry shortly",
            )
            .with_detail(serde_json::json!({
                "limit": self.max_concurrent_uploads,
                "retry_after": UPLOAD_RETRY_AFTER_SECS,
            }))
        })?;
        let staged = self.blobs.stage(body, self.max_upload).await?;
        let blob = self.blobs.promote(staged, declared).await?;
        self.ingest(
            p,
            repo,
            &t,
            &blob,
            (&package, up.1, up.2),
            Source::Upload,
            priority::HOSTED_UPLOAD,
            !publish_allowed,
        )
        .await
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
    ) -> Result<Uploaded> {
        let (package, version, filename) = names;
        let package = package.to_owned();
        let input = UploadInput {
            package: package.clone(),
            version: version.to_owned(),
            filename: filename.to_owned(),
            size: blob.size(),
        };
        let bytes = self.blobs.read_promoted(blob, self.max_upload).await?;
        let checked = t.validate(&input, &BytesArchive(&bytes));
        let manifest = t.manifest();
        let (artifact, facts) = match &checked {
            Ok(v) => (
                NewArtifact {
                    repo_type: manifest.name.clone(),
                    package: v.package.clone(),
                    version: v.version.clone(),
                    filename: v.filename.clone(),
                    media_type: v.media_type.clone(),
                    purl: v.purl.clone(),
                },
                t.facts(v, &BytesArchive(&bytes)),
            ),
            Err(_) => (
                NewArtifact {
                    repo_type: manifest.name.clone(),
                    package: package.clone(),
                    version: input.version.clone(),
                    filename: input.filename.clone(),
                    media_type: manifest.media_types.first().cloned().unwrap_or_default(),
                    purl: format!("pkg:{}/{}@{}", manifest.purl_type, package, input.version),
                },
                serde_json::json!({}),
            ),
        };
        let digest = blob.digest();
        let (decision, art, created) = match self
            .lifecycle
            .stage(p, repo, artifact, blob, facts, source, hold)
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
        if_none_match: Option<&str>,
    ) -> Result<IndexResponse> {
        let started = Instant::now();
        let out = self.serve_index_inner(repo, doc_key, if_none_match).await;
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
        if_none_match: Option<&str>,
    ) -> Result<IndexResponse> {
        let doc = self
            .store
            .index_doc(repo.id, doc_key, DEFAULT_VARIANT)
            .await?
            .ok_or_else(|| Error::new(RegistryCode::RequestNotFound, "no such index document"))?;
        let tag = etag(&doc.digest);
        if if_none_match.is_some_and(|h| if_none_match_hits(h, &tag)) {
            return Ok(IndexResponse::NotModified { etag: tag });
        }
        let body = self
            .blobs
            .open(&ReadGrant::index_doc(doc.digest), None)
            .await?;
        Ok(IndexResponse::Body {
            etag: tag,
            media_type: doc.media_type,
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
        let t = self.repo_type(repo)?.clone();
        let package = t.normalise_name(package).map_err(|_| {
            Error::new(
                RegistryCode::ArtifactNotFound,
                "no such file in this repository",
            )
        })?;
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

    /// Renders and stores `repo`'s root docs now, in the caller's task
    /// rather than through an `index.render` job: a new repository's root
    /// answers as soon as its creation is acknowledged, without waiting
    /// for the scheduler's workers (whose latency is unbounded: leadership,
    /// backoff, a busy queue). Idempotent with the job, which still runs:
    /// a doc only ever replaces one rendered at an older `seq`.
    pub async fn render_root(&self, repo: &Repository) -> Result<()> {
        self.render_docs(repo, None).await
    }

    /// The `index.render` handler: re-renders one package's docs, or the
    /// root, from current open membership (and, for a proxy in `upstream`
    /// index mode, its upstream observations).
    pub async fn render(&self, job: &Job) -> Result<Outbox> {
        let repo_id: RepoId = job
            .payload
            .get("repo_id")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                Error::new(RegistryCode::RequestInvalid, "render job without repo_id")
            })?;
        let package = job.payload.get("package").and_then(|v| v.as_str());
        let repo = self
            .store
            .repository(repo_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        self.render_docs(&repo, package).await?;
        Ok(Outbox::new())
    }

    /// Renders and stores one package's docs, or the root's.
    pub(crate) async fn render_docs(&self, repo: &Repository, package: Option<&str>) -> Result<()> {
        let org = self
            .store
            .org(repo.org_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let t = self.repo_type(repo)?.clone();
        let mode = if repo.kind == RepoKind::Proxy {
            settings::RepoSettings::parse(repo.kind, &repo.config)
                .map(|s| s.index_mode)
                .unwrap_or_default()
        } else {
            settings::IndexMode::ScannedOnly
        };
        // Read the seq first: everything read after it is at least as new.
        let seq = self.store.last_seq().await?;
        let ctx = RenderCtx {
            base_path: format!("/{}/{}", org.name, repo.name),
            public_url: self.public_url.clone(),
        };
        let docs = match package {
            Some(pkg) => {
                let files = match mode {
                    settings::IndexMode::ScannedOnly => self.member_views(repo, pkg).await?,
                    settings::IndexMode::Upstream => self.upstream_views(repo, pkg).await?,
                };
                if files.is_empty() {
                    for (key, variant) in t.package_doc_keys(pkg) {
                        self.store
                            .delete_index_doc(repo.id, &key, &variant, seq)
                            .await?;
                    }
                    return Ok(());
                }
                t.render_package(&ctx, pkg, &files)
            }
            None => {
                let mut names = std::collections::BTreeSet::new();
                let mut after: Option<String> = None;
                loop {
                    let page = self
                        .store
                        .open_packages(repo.id, after.as_deref(), 1000)
                        .await?;
                    let last = page.last().map(|(n, _)| n.clone());
                    names.extend(page.into_iter().map(|(n, _)| n));
                    match last {
                        Some(l) => after = Some(l),
                        None => break,
                    }
                }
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
                let names: Vec<String> = names.into_iter().collect();
                t.render_root(&ctx, &names)
            }
        }
        .map_err(types::TypeError::into_error)?;
        for doc in docs {
            let blob = self.blobs.put_doc(Bytes::from(doc.bytes)).await?;
            let now = self.clock.now();
            self.store
                .put_index_doc(
                    &IndexDoc {
                        id: RowId::new(),
                        repo_id: repo.id,
                        doc_key: doc.key,
                        variant: doc.variant,
                        digest: blob.digest(),
                        media_type: doc.media_type,
                        rendered_seq: seq,
                        script_digest: None,
                        updated_at: now,
                    },
                    &Blob {
                        digest: blob.digest(),
                        size: i64::try_from(blob.size()).unwrap_or(i64::MAX),
                        created_at: now,
                    },
                )
                .await?;
        }
        Ok(())
    }

    pub(crate) async fn member_views(
        &self,
        repo: &Repository,
        pkg: &str,
    ) -> Result<Vec<MemberFileView>> {
        Ok(self
            .store
            .open_member_files(repo.id, pkg)
            .await?
            .into_iter()
            .map(|f| MemberFileView {
                version: f.membership.version,
                filename: f.membership.filename,
                digest: f.digest,
                size: f.size,
                yanked: f.membership.yanked,
                facts: f.facts,
            })
            .collect())
    }

    /// A proxy package in `upstream` index mode (INV-4 v1.4.5): every file
    /// observed upstream or held, minus those whose current decision is
    /// rejected or quarantined. An observed file not yet fetched is listed
    /// with the digest its upstream announced (size 0: unknown until
    /// fetched); one without an announced digest is left out until fetched.
    pub(crate) async fn upstream_views(
        &self,
        repo: &Repository,
        pkg: &str,
    ) -> Result<Vec<MemberFileView>> {
        let mut out: BTreeMap<(String, String), MemberFileView> = self
            .member_views(repo, pkg)
            .await?
            .into_iter()
            .map(|f| ((f.version.clone(), f.filename.clone()), f))
            .collect();
        for u in self.store.upstream_files(repo.id, pkg).await? {
            let key = (u.version.clone(), u.filename.clone());
            if out.contains_key(&key) {
                continue;
            }
            let refused = self
                .store
                .current_decision_for_file(repo.id, pkg, &u.version, &u.filename)
                .await?
                .is_some_and(|d| {
                    matches!(
                        d.state,
                        DecisionState::Rejected | DecisionState::Quarantined
                    )
                });
            let Some(digest) = u.upstream_sha256.as_deref().and_then(Digest::from_hex) else {
                continue;
            };
            if refused {
                continue;
            }
            out.insert(
                key,
                MemberFileView {
                    version: u.version,
                    filename: u.filename,
                    digest,
                    size: 0,
                    yanked: false,
                    facts: serde_json::json!({}),
                },
            );
        }
        Ok(out.into_values().collect())
    }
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

#[cfg(test)]
mod tests {
    use super::*;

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
}

//! Virtual and dated views (spine AD-12, AD-17; arch-epic AD-37, AD-39,
//! AD-45): the documents a virtual repository or a closed day shows, and
//! downloads through them, which always end at a member's live gate.
//!
//! Views are rendered ahead of their reads (story 4.2 review decision 4,
//! decided by the project owner: pre-render on change), so serving a view
//! never runs the repository type, nor a script. A live virtual keeps its
//! documents beside a hosted repository's, in `index_docs`, rendered by
//! `index.render` jobs when a member's content changes (a member's own
//! render job queues the virtual's), when the virtual or a member is
//! saved, and when the type's script is replaced. A closed day's documents
//! are rendered once into `view_cache` by jobs queued when the day closes.
//! A read finds the latest rendered document; before the first render it
//! answers as a hosted repository does before its first render.
//!
//! A member *holds* a package when its own allowlist lets the name through
//! and it has an open membership of it (live) or one open at the day's
//! `last_seq` (dated); a live proxy also holds what its upstream lists.
//! A member also holds a name it *claims*: a file of that name whose
//! current decision is not `rejected` (quarantined and in-flight files
//! included; dated: a file added by `last_seq`), so a quarantine never
//! hands a name to a later member (story 1.3 review F2). The
//! virtual's allowlist is applied first, so the effective allowlist is the
//! virtual's intersected with the resolving member's. The first member
//! holding a name wins it; nothing is merged across members. A member that
//! cannot tell whether it holds a name (an unreachable upstream) ends the
//! search with its error, so a later member never wins in its place.
//!
//! A dated virtual view resolves through the virtual's configuration in
//! force at the day's `last_seq` (its allowlist, members, their order and
//! their allowlists), recorded by `seq` with every save (review F4), so
//! editing a virtual never changes what its past days show.

use crate::settings::{IndexMode, RepoSettings};
use crate::types::{Doc, MemberFileView, MemberRoot, PartTexts, RenderCtx, RepoType, RouteKind};
use crate::{IndexResponse, Repos, Served};
use bytes::Bytes;
use registry_blob::ByteRange;
use registry_lifecycle::snapshot;
use registry_store::kinds;
use registry_store::{
    Blob, NewJob, Outbox, Repository, SnapshotDay, SnapshotImport, Store, StoreError, ViewDoc,
};
use registry_types::id::RowId;
use registry_types::{DecisionState, Digest, Error, RegistryCode, RepoKind, Result};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

/// How often a hit on a cached view doc refreshes its `last_used_at`
/// (review F5): eviction idle times must be well above it.
pub const VIEW_TOUCH_EVERY_MS: i64 = 3_600_000;

/// Which state of a repository a request reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum View {
    /// Now: `/{org}/{repo}/…`.
    Live,
    /// A closed day: `/{org}/{repo}@{date}/…` (read-only).
    Dated(SnapshotDay),
    /// A day before a proxy's first observation that an admin's import
    /// fills (story 5.3; OQ-5): the latest import dated that day or
    /// earlier. Read-only; downloads go through the live gate.
    Imported(SnapshotImport),
}

fn no_doc() -> Error {
    Error::new(RegistryCode::RequestNotFound, "no such index document")
}

fn no_file() -> Error {
    Error::new(
        RegistryCode::ArtifactNotFound,
        "no such file in this repository",
    )
}

/// Where a virtual's root render notes the members that had not synced
/// ([`Repos::unsynced_note`]): no path is served from it.
const UNSYNCED_KEY: &str = "@members";
const UNSYNCED_VARIANT: &str = "@unsynced";

/// A member of a virtual repository, with its settings.
pub(crate) struct Member {
    pub(crate) repo: Repository,
    pub(crate) settings: RepoSettings,
}

/// A virtual as its dated views resolve it (see [`Repos::virtual_at`]).
struct VirtualAt {
    settings: RepoSettings,
    members: Vec<Member>,
    tag: String,
}

/// What one document of a view is rendered from.
enum Input {
    Package(String, Vec<MemberFileView>),
    /// The names, and the parts of the type's aggregate docs (story 5.1);
    /// for a virtual, its members' roots (story 9.2).
    Root(Vec<String>, RootParts, Option<Vec<MemberRoot>>),
}

/// The parts of a view's root: on disk for a type deriving its root from
/// them, else by the aggregate's concrete key.
enum RootParts {
    OnDisk(PartTexts),
    ByKey(crate::Parts),
    /// A virtual made of its members' roots has none of its own.
    Members,
}

impl RootParts {
    fn of(repo: &Repository, t: &dyn RepoType, scratch: &std::path::Path) -> Self {
        if crate::from_members_roots(repo, t) {
            Self::Members
        } else if crate::derived_from(t).is_some() {
            Self::OnDisk(PartTexts::new(scratch))
        } else {
            Self::ByKey(crate::Parts::new())
        }
    }

    /// Takes the parts among `package`'s documents.
    async fn take(&mut self, package: &str, docs: Vec<Doc>) -> Result<()> {
        for d in docs {
            if d.variant != crate::types::PART_VARIANT {
                continue;
            }
            let package = package.to_owned();
            match self {
                Self::OnDisk(all) => all.keep(package, d.bytes).await.map_err(crate::on_disk)?,
                Self::ByKey(all) => {
                    all.entry(d.key).or_default().insert(package, d.bytes);
                }
                Self::Members => {}
            }
        }
        Ok(())
    }
}

/// A short hash of the render context, for dated view keys: a document
/// rendered for one `public_url` is not served for another.
fn ctx_tag(ctx: &RenderCtx) -> String {
    let text = json!([ctx.base_path, ctx.public_url]).to_string();
    registry_blob::digest_of(text.as_bytes()).hex()[..16].to_owned()
}

/// Whether a live read may contact a proxy member's upstream: a read does
/// (as a proxy's own read does, AD-38), a render job does not, so a job
/// renders from what is recorded and never waits on an upstream.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Upstream {
    Refresh,
    Recorded,
}

impl<S: Store + Send + Sync> Repos<S> {
    /// The closed day a dated request for `repo` reads (AD-39 order:
    /// invalid date, today or later, before observation, not closed). Never
    /// contacts an upstream (OQ-5).
    pub async fn dated_day(&self, repo: &Repository, date: &str) -> Result<SnapshotDay> {
        snapshot::dated_day(&self.store, repo, date, self.clock.now()).await
    }

    /// The view a dated request for `repo` reads: its closed day, or for a
    /// proxy whose day is before its first observation, the latest import
    /// dated that day or earlier (story 5.3), else
    /// `snapshot.before_observation`. Never contacts an upstream (OQ-5).
    pub async fn dated_view(&self, repo: &Repository, date: &str) -> Result<View> {
        match self.dated_day(repo, date).await {
            Ok(d) => Ok(View::Dated(d)),
            Err(e)
                if e.code == RegistryCode::SnapshotBeforeObservation
                    && repo.kind == RepoKind::Proxy =>
            {
                match self.store.snapshot_import_at(repo.id, date).await? {
                    Some(i) => Ok(View::Imported(i)),
                    None => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    }

    /// The `index.render` handler's import part (payload `import_id`):
    /// renders every package the import picked, from the proxy's files of
    /// the picked versions (derived binaries of them included), and the
    /// root, under a new view key, then points the import at it. Queued
    /// when the import picks versions and when a picked package renders.
    pub(crate) async fn render_import(&self, id: registry_types::id::RowId) -> Result<Outbox> {
        let ob = Outbox::new();
        // Its place first, as every render's.
        let render = self.store.begin_render(self.clock.now()).await?;
        let Some(import) = self.store.snapshot_import(id).await? else {
            return Ok(ob);
        };
        let Some(repo) = self.store.repository(import.repo_id).await? else {
            return Ok(ob);
        };
        let t = self.repo_type(&repo)?;
        let view = View::Imported(import.clone());
        let ctx = self.view_ctx(&repo, &view).await?;
        // A key per render: which versions an import picks changes without
        // an event, and a view document stored under a key is kept.
        let key = format!(
            "i:{}:{}.{}:{}",
            import.id,
            render.seq,
            render.order,
            ctx_tag(&ctx)
        );
        let mut names = Vec::new();
        let mut parts = RootParts::of(&repo, t.as_ref(), &self.scratch);
        for package in self.import_packages(&import).await? {
            let files = self.imported_files(&repo, &import, &package).await?;
            if files.is_empty() {
                continue;
            }
            names.push(package.clone());
            if !t.manifest().aggregates.is_empty() {
                let (c, pkg, fs) = (ctx.clone(), package.clone(), files.clone());
                let docs = self
                    .with_type(&t, move |t| t.render_package(&c, &pkg, &fs))
                    .await
                    .map_err(crate::types::TypeError::into_render_error)?;
                parts.take(&package, docs).await?;
            }
            self.render_view(&repo, &t, &ctx, &key, Input::Package(package, files))
                .await?;
        }
        self.render_view(&repo, &t, &ctx, &key, Input::Root(names, parts, None))
            .await?;
        self.store
            .set_import_view_key(import.id, &key, render, self.clock.now())
            .await?;
        Ok(ob)
    }

    /// The packages an import picked, in name order.
    async fn import_packages(&self, import: &SnapshotImport) -> Result<Vec<String>> {
        let mut names: Vec<String> = self
            .store
            .import_versions(import.id)
            .await?
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        names.dedup();
        Ok(names)
    }

    /// The proxy's files of the versions an import picked for `package`.
    async fn imported_files(
        &self,
        repo: &Repository,
        import: &SnapshotImport,
        package: &str,
    ) -> Result<Vec<MemberFileView>> {
        let versions: BTreeSet<String> = self
            .store
            .import_versions(import.id)
            .await?
            .into_iter()
            .filter(|(p, _)| p == package)
            .map(|(_, v)| v)
            .collect();
        if versions.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .member_views(repo, package)
            .await?
            .into_iter()
            .filter(|f| versions.contains(&f.version))
            .collect())
    }

    /// The files of `package` a view lists, as its renders see them (story
    /// 5.3: the system-requirements API reads them).
    pub async fn view_files(
        &self,
        repo: &Repository,
        view: &View,
        package: &str,
    ) -> Result<Vec<MemberFileView>> {
        let t = self.repo_type(repo)?;
        let Ok(package) = t.normalise_name(package) else {
            return Ok(Vec::new());
        };
        match view {
            View::Live => self.package_files(repo, &package).await,
            View::Dated(d) => self.dated_files(repo, &package, d.last_seq).await,
            View::Imported(i) => self.imported_files(repo, i, &package).await,
        }
    }

    /// How many virtual or dated documents this process has rendered (all
    /// in render jobs: a read renders none).
    pub fn view_renders(&self) -> u64 {
        self.view_renders.load(Ordering::Relaxed)
    }

    /// Serves an index document of a view. Live hosted and proxy
    /// repositories keep their pre-rendered documents ([`Self::serve_index`]).
    pub async fn serve_view_index(
        &self,
        repo: &Repository,
        view: &View,
        m: &crate::types::Matched,
        variant: &str,
        if_none_match: Option<&str>,
    ) -> Result<IndexResponse> {
        if *view == View::Live && repo.kind != RepoKind::Virtual {
            let key = self.index_doc_key(repo, m)?;
            return self.serve_index(repo, &key, variant, if_none_match).await;
        }
        let started = Instant::now();
        let out = self.view_index(repo, view, m, variant, if_none_match).await;
        let status = match &out {
            Ok(IndexResponse::NotModified { .. }) => 304,
            Ok(IndexResponse::Body { .. }) => 200,
            Err(e) => e.status(),
        };
        self.metrics
            .index_served(started.elapsed(), &repo.repo_type, status);
        out
    }

    /// A view's document as last rendered. Never renders: a document not
    /// rendered yet answers `request.not_found`, as a hosted repository's
    /// does before its first render.
    async fn view_index(
        &self,
        repo: &Repository,
        view: &View,
        m: &crate::types::Matched,
        variant: &str,
        if_none_match: Option<&str>,
    ) -> Result<IndexResponse> {
        let t = self.repo_type(repo)?;
        let doc_key = self.index_doc_key(repo, m)?;
        let package = match m.params.get("package") {
            Some(raw) => Some(t.normalise_name(raw).map_err(|_| no_doc())?),
            None => None,
        };
        let d = match view {
            View::Live => {
                if let Some(p) = &package {
                    self.prepare_virtual_index(repo, &t, p).await?;
                }
                let doc = self.store.index_doc(repo.id, &doc_key, variant).await?;
                return match doc {
                    Some(doc) => {
                        self.serve_stored(doc.digest, doc.media_type, if_none_match)
                            .await
                    }
                    None => {
                        if package.is_none() {
                            // A virtual whose documents were never rendered
                            // (saved before views were pre-rendered, or its
                            // render job lost): render them, not here.
                            self.enqueue(vec![kinds::render_all_job(repo.id)]).await?;
                        }
                        Err(no_doc())
                    }
                };
            }
            View::Dated(d) => d,
            View::Imported(i) => {
                let mut hit = match &i.view_key {
                    Some(key) => self.store.view_doc(repo.id, key, &doc_key, variant).await?,
                    None => None,
                };
                // Review F7: a newer render replaced (and deleted) the
                // generation this request resolved: read the current one.
                if hit.is_none()
                    && i.view_key.is_some()
                    && let Some(now) = self.store.snapshot_import(i.id).await?
                    && now.view_key != i.view_key
                    && let Some(key) = &now.view_key
                {
                    hit = self.store.view_doc(repo.id, key, &doc_key, variant).await?;
                }
                return match hit {
                    Some(hit) => {
                        self.touch(&hit).await;
                        self.serve_stored(hit.digest, hit.media_type, if_none_match)
                            .await
                    }
                    None => {
                        if i.view_key.is_none() {
                            // Not rendered yet (its render was lost): queue it.
                            self.enqueue(vec![crate::import_render_job(
                                repo.id,
                                i.id,
                                self.clock.now(),
                            )])
                            .await?;
                        }
                        Err(no_doc())
                    }
                };
            }
        };
        let ctx = self.view_ctx(repo, view).await?;
        let key = self.dated_key(repo, d, &ctx).await?;
        if let Some(hit) = self
            .store
            .view_doc(repo.id, &key, &doc_key, variant)
            .await?
        {
            self.touch(&hit).await;
            return self
                .serve_stored(hit.digest, hit.media_type, if_none_match)
                .await;
        }
        // Not rendered yet (its day closed moments ago, or its render was
        // lost): queue it, unless the package had no file that day.
        if let Some(p) = &package
            && self.dated_files(repo, p, d.last_seq).await?.is_empty()
        {
            return Err(no_doc());
        }
        self.enqueue(vec![kinds::dated_render_job(
            repo.id,
            &d.date,
            package.as_deref(),
        )])
        .await?;
        Err(no_doc())
    }

    /// Before a live virtual package's document is served: resolve the
    /// package as a download would, reading a proxy member's upstream when
    /// its observation is stale, as the proxy's own read does
    /// ([`Self::prepare_proxy_index`]); an undecidable member answers its
    /// error. A member read again queues the virtual's render through the
    /// proxy's own render job; so that this first read finds the document,
    /// it is rendered here as the proxy's is, which runs a native type only
    /// (ADR-003 ruling 11 keeps scripted types off proxies, and a virtual
    /// shares its members' type): a scripted type is never run on a read.
    async fn prepare_virtual_index(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        package: &str,
    ) -> Result<()> {
        let mut refreshed = false;
        let winner = self
            .virtual_winner(repo, package, Upstream::Refresh, &mut refreshed)
            .await?;
        let since = match &winner {
            Some(w) => self.store.upstream_checked_at(w.repo.id, package).await?,
            None => None,
        };
        if let Some(w) = winner.map(|w| w.repo).filter(|w| w.kind == RepoKind::Proxy) {
            // As on the proxy's own path: asking for a package's index
            // pre-scans its newest version (AD-38).
            let repos = self.clone();
            let p = package.to_owned();
            tokio::spawn(async move {
                if let Err(e) = repos.prescan(&w, &p).await {
                    tracing::warn!(repo = %w.id, package = p, error = %e, "pre-scan failed");
                }
            });
        }
        if refreshed && t.script_digest().is_none() {
            // One render for all who waited for that read.
            self.render_package_shared(repo, package, &format!("{since:?}"))
                .await?;
        }
        Ok(())
    }

    /// Queues `jobs` and wakes this process's workers.
    /// Syncs, in the background, the upstream index of each proxy member
    /// of a virtual that is due one (story 5.1): a member's renders queue
    /// the virtual's, so its root follows.
    pub fn refresh_member_indexes(&self, repo: &Repository) {
        let this = self.clone();
        let repo = repo.clone();
        tokio::spawn(async move {
            let members = match this.members(&repo).await {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(repo = %repo.id, error = %e, "listing virtual members failed");
                    return;
                }
            };
            for m in members {
                if m.repo.kind != RepoKind::Proxy {
                    continue;
                }
                if let Err(e) = this.prepare_proxy_root(&m.repo).await
                    && e.code != RegistryCode::ProxyFirstFetchPending
                {
                    tracing::warn!(repo = %m.repo.id, error = %e, "member index sync failed");
                }
            }
        });
    }

    pub(crate) async fn enqueue(&self, jobs: Vec<NewJob>) -> Result<()> {
        let mut ob = Outbox::new();
        for j in jobs {
            ob.job(j);
        }
        self.store.write_outbox(ob, self.clock.now()).await?;
        (self.notify_jobs)();
        Ok(())
    }

    /// The render context of a view: documents embed their base path.
    async fn view_ctx(&self, repo: &Repository, view: &View) -> Result<RenderCtx> {
        let org = self
            .store
            .org(repo.org_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        Ok(RenderCtx {
            base_path: match view {
                View::Live => format!("/{}/{}", org.name, repo.name),
                View::Dated(d) => format!("/{}/{}@{}", org.name, repo.name, d.date),
                View::Imported(i) => format!("/{}/{}@{}", org.name, repo.name, i.date),
            },
            public_url: self.public_url.clone(),
            repo_id: repo.id.to_string(),
            params: crate::repo_params(repo),
            upstream_index: self.upstream_index(repo).await?,
        })
    }

    /// A dated view's key. Its documents never change once the day is
    /// closed (memberships only gain a close), so the key names the day
    /// and the render context (documents embed it); a virtual's also names
    /// its members' configuration then.
    async fn dated_key(
        &self,
        repo: &Repository,
        d: &SnapshotDay,
        ctx: &RenderCtx,
    ) -> Result<String> {
        Ok(match repo.kind {
            RepoKind::Virtual => format!(
                "d:{}:{}:{}",
                d.date,
                ctx_tag(ctx),
                self.virtual_at(repo, d.last_seq).await?.tag
            ),
            _ => format!("d:{}:{}", d.date, ctx_tag(ctx)),
        })
    }

    /// The `index.render` handler's dated part (payload `date`): with no
    /// repository, every repository's view of a day that just closed (one
    /// job each); with `all`, one job per package the repository's view
    /// lists that day and one for its root; otherwise that one document,
    /// unless it is stored already. A repository that had observed nothing
    /// that day has no view of it.
    pub(crate) async fn render_dated(
        &self,
        repo: Option<&Repository>,
        date: &str,
        package: Option<&str>,
        all: bool,
    ) -> Result<Outbox> {
        let mut ob = Outbox::new();
        let Some(repo) = repo else {
            for r in self.all_repositories(|_| true).await? {
                ob.job(kinds::dated_render_all_job(r.id, date));
            }
            return Ok(ob);
        };
        let Ok(day) = self.dated_day(repo, date).await else {
            return Ok(ob);
        };
        let t = self.repo_type(repo)?;
        // No document of its own of any package: its root is its members'.
        let root_alone = crate::from_members_roots(repo, t.as_ref());
        if root_alone && package.is_some() {
            return Ok(ob);
        }
        if all {
            if !root_alone {
                for p in self.dated_names(repo, day.last_seq).await? {
                    ob.job(kinds::dated_render_job(repo.id, date, Some(&p)));
                }
            }
            ob.job(kinds::dated_render_job(repo.id, date, None));
            return Ok(ob);
        }
        let view = View::Dated(day.clone());
        let ctx = self.view_ctx(repo, &view).await?;
        let key = self.dated_key(repo, &day, &ctx).await?;
        let mut probes: Vec<(String, String)> = match package {
            Some(p) => t.package_doc_keys(p).into_iter().take(1).collect(),
            None => root_doc_key(t.as_ref())
                .map(|k| {
                    // The variant a request without `Accept` reads.
                    let v = t.manifest().default_variant();
                    (k, v)
                })
                .into_iter()
                .collect(),
        };
        if package.is_none() && !root_alone {
            // The root's fixed aggregates too (a search corpus): one lost
            // is rendered again with the root (code review 8.1 F47; docs
            // already stored are kept).
            for a in &t.manifest().aggregates {
                if !a.key.contains('{') {
                    probes.push((a.key.clone(), crate::DEFAULT_VARIANT.to_owned()));
                }
            }
        }
        let mut stored = !probes.is_empty();
        for (doc_key, variant) in &probes {
            if self
                .store
                .view_doc(repo.id, &key, doc_key, variant)
                .await?
                .is_none()
            {
                stored = false;
                break;
            }
        }
        if stored {
            return Ok(ob);
        }
        let input = match package {
            Some(p) => {
                let files = self.dated_files(repo, p, day.last_seq).await?;
                if files.is_empty() {
                    return Ok(ob);
                }
                Input::Package(p.to_owned(), files)
            }
            None => {
                let names = self.dated_names(repo, day.last_seq).await?;
                // A day's aggregate docs are rendered once: every listed
                // package's parts, from the day's files (story 5.1).
                let mut parts = RootParts::of(repo, t.as_ref(), &self.scratch);
                if !t.manifest().aggregates.is_empty() && !matches!(parts, RootParts::Members) {
                    for p in &names {
                        let files = self.dated_files(repo, p, day.last_seq).await?;
                        if files.is_empty() {
                            continue;
                        }
                        let (c, pkg) = (ctx.clone(), p.clone());
                        let docs = self
                            .with_type(&t, move |t| t.render_package(&c, &pkg, &files))
                            .await
                            .map_err(crate::types::TypeError::into_render_error)?;
                        parts.take(p, docs).await?;
                    }
                }
                let members = if matches!(parts, RootParts::Members) {
                    Some(self.dated_member_roots(repo, &t, day.last_seq).await?)
                } else {
                    None
                };
                Input::Root(names, parts, members)
            }
        };
        self.render_view(repo, &t, &ctx, &key, input).await?;
        Ok(ob)
    }

    /// Renders a dated view's documents through the type and stores them
    /// under `key` (a document already stored there is kept).
    async fn render_view(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        ctx: &RenderCtx,
        key: &str,
        input: Input,
    ) -> Result<()> {
        let call_ctx = ctx.clone();
        let (call, mut parts, members) = match input {
            Input::Package(p, files) => (Input::Package(p, files), None, None),
            Input::Root(names, parts, members) => (
                Input::Root(names, RootParts::ByKey(crate::Parts::new()), None),
                Some(parts),
                members,
            ),
        };
        let package = match &call {
            Input::Package(p, _) => Some(p.clone()),
            Input::Root(..) => None,
        };
        let mut docs = self
            .with_type(t, move |t| match &call {
                Input::Package(p, files) => t.render_package(&call_ctx, p, files),
                Input::Root(names, ..) => t.render_root(&call_ctx, names),
            })
            .await
            .map_err(crate::types::TypeError::into_render_error)?;
        if let Some(p) = &package {
            docs = crate::qualify_parts(t.as_ref(), p, docs)?;
        }
        self.view_renders.fetch_add(1, Ordering::Relaxed);
        // Story 9.2: documents the type derives from the view's parts (Julia's
        // registry tarball and `registries`), or a virtual's from its members'
        // as of the view. A view's documents never change, so nothing is
        // superseded.
        if let Some(members) = members {
            let c = ctx.clone();
            let derived = self.derive_from(t, crate::texts_of(&members), move |t| {
                t.derive_virtual_root(&c, &members)
            });
            docs.extend(derived.await?);
        }
        if let (Some(a), Some(RootParts::OnDisk(parts))) =
            (crate::derived_from(t.as_ref()), &mut parts)
        {
            parts.sort();
            let (c, p) = (ctx.clone(), parts.clone());
            let derived =
                self.derive_from(t, vec![parts.texts.clone()], move |t| t.derive_root(&c, &p));
            docs.extend(derived.await?);
            let all = crate::OnDisk::new(a, parts.clone(), Vec::new()).await?;
            self.put_joined(&all).await?;
            let of = (
                a.key.clone(),
                crate::DEFAULT_VARIANT.to_owned(),
                a.media_type.clone(),
            );
            self.put_view_doc(repo, key, of, (all.digest, all.size))
                .await?;
        } else if let Some(RootParts::ByKey(parts)) = parts {
            let aggregates = crate::framed(&t.manifest().aggregates, ctx, repo);
            let over = crate::oversize(&aggregates, &parts);
            for (doc_key, (len, max)) in &over {
                // Labelled by the format's type (code review 10.3 I10).
                let format = &t.manifest().name;
                tracing::error!(repo = %repo.id, repo_type = %format, doc_key = %doc_key, bytes = len, max_bytes = max, "a view's aggregate document would pass its type's max_bytes: not written");
                self.metrics.aggregate_oversize(format);
            }
            let skip = over.into_keys().collect();
            let assembled = crate::assemble(&aggregates, &parts, &skip);
            docs.extend(assembled);
        }
        for doc in docs {
            let blob = self.blobs.put_doc(Bytes::from(doc.bytes)).await?;
            let of = (doc.key, doc.variant, doc.media_type);
            self.put_view_doc(repo, key, of, (blob.digest(), blob.size()))
                .await?;
        }
        Ok(())
    }

    /// The rows of a dated view's document `of` (key, variant, media type).
    async fn put_view_doc(
        &self,
        repo: &Repository,
        key: &str,
        of: (String, String, String),
        (digest, size): (Digest, u64),
    ) -> Result<()> {
        let now = self.clock.now();
        let row = ViewDoc {
            id: RowId::new(),
            repo_id: repo.id,
            view_key: key.to_owned(),
            doc_key: of.0,
            variant: of.1,
            digest,
            media_type: of.2,
            created_at: now,
            last_used_at: now,
        };
        let blob = Blob {
            digest,
            size: i64::try_from(size).unwrap_or(i64::MAX),
            created_at: now,
        };
        Ok(self.store.put_view_doc(&row, &blob).await?)
    }

    /// Records a hit on a cached view doc, at most once per
    /// [`VIEW_TOUCH_EVERY_MS`]. A failed write is logged and the doc
    /// served all the same.
    async fn touch(&self, doc: &ViewDoc) {
        let now = self.clock.now();
        if now.saturating_sub(doc.last_used_at) < VIEW_TOUCH_EVERY_MS {
            return;
        }
        if let Err(e) = self.store.touch_view_doc(doc.id, now).await {
            tracing::warn!(doc = %doc.id, error = %e, "recording a view cache hit failed");
        }
    }

    /// Evicts view docs nothing points at, unused for `idle`: the
    /// scheduler's tick step, at most `limit` rows per call. Live virtual
    /// ones (`v:` keys) are pre-rendered into `index_docs` now, so only
    /// rows rendered on demand before that are left to go; an import's
    /// (`i:` keys) are those of a render that failed. Returns how many
    /// were removed; their blobs are left to blob garbage collection.
    pub async fn evict_view_docs(&self, idle: std::time::Duration, limit: i64) -> Result<u64> {
        let idle = i64::try_from(idle.as_millis()).unwrap_or(i64::MAX);
        let before = self.clock.now().saturating_sub(idle);
        Ok(self.store.evict_view_docs(before, limit).await?)
    }

    /// The packages whose documents `repo` stores now, read back from
    /// their doc keys through the type's index routes: a package a render
    /// no longer lists still has its documents until they are rendered
    /// away.
    pub(crate) async fn stored_packages(
        &self,
        repo: &Repository,
        t: &dyn RepoType,
    ) -> Result<BTreeSet<String>> {
        let templates: Vec<&str> = t
            .routes()
            .iter()
            .filter_map(|r| match &r.kind {
                RouteKind::IndexDoc { key } if key.contains("{package}") => Some(key.as_str()),
                _ => None,
            })
            .collect();
        let mut out = BTreeSet::new();
        for doc in self.store.index_doc_parts(repo.id).await? {
            if let Some(p) = doc.variant.strip_prefix("part:") {
                out.insert(p.to_owned());
            }
        }
        for doc in self.store.list_index_docs(repo.id).await? {
            // Notes beside the root: npm's key is `{package}` alone.
            if [UNSYNCED_KEY, crate::NOT_RENDERED_KEY].contains(&doc.doc_key.as_str()) {
                continue;
            }
            for tpl in &templates {
                if let Some(p) = crate::types::match_pattern(tpl, &doc.doc_key)
                    .and_then(|mut params| params.remove("package"))
                {
                    out.insert(p);
                }
            }
        }
        Ok(out)
    }

    /// The host's `json_api` `search` (story 8.1 R3): `q` over the view's
    /// search corpus ([`crate::search::CORPUS_KEY`]), as last rendered. A
    /// dated view whose corpus is not rendered yet while the day lists
    /// packages queues its render and answers `snapshot.render_pending`
    /// (F47); a day listing none, and a live or virtual view with no
    /// corpus, answers no match.
    pub async fn search_view(
        &self,
        repo: &Repository,
        view: &View,
        q: &crate::search::Query,
    ) -> Result<serde_json::Value> {
        let digest = self
            .corpus_digest(repo, view, crate::search::CORPUS_KEY, "search corpus")
            .await?;
        let entries = match digest {
            Some(d) => self.search_cache.get(d, || self.doc_bytes(d)).await?,
            None => Default::default(),
        };
        Ok(crate::search::search(&entries, q))
    }

    /// The host's `json_api` `mcp_servers` (story 10.2 R5): the view's MCP
    /// server corpus ([`crate::mcp::CORPUS_KEY`]), parsed and sorted, as
    /// last rendered; read as the search corpus is (a dated view not
    /// rendered yet answers `snapshot.render_pending`; none is empty).
    pub async fn mcp_view(
        &self,
        repo: &Repository,
        view: &View,
    ) -> Result<std::sync::Arc<Vec<crate::mcp::Entry>>> {
        let digest = self
            .corpus_digest(repo, view, crate::mcp::CORPUS_KEY, "MCP server corpus")
            .await?;
        Ok(match digest {
            Some(d) => self.mcp_cache.get(d, || self.doc_bytes(d)).await?,
            None => Default::default(),
        })
    }

    /// The digest of the view's corpus at `key` (an aggregate a `json_api`
    /// reads; `what` names it in the pending answer). A dated view whose
    /// corpus is not rendered yet while the day lists packages queues its
    /// render and answers `snapshot.render_pending` (F47); a day listing
    /// none, and a live or virtual view with no corpus, has none.
    async fn corpus_digest(
        &self,
        repo: &Repository,
        view: &View,
        key: &str,
        what: &str,
    ) -> Result<Option<registry_types::Digest>> {
        Ok(match view {
            View::Live => self
                .store
                .index_doc(repo.id, key, crate::DEFAULT_VARIANT)
                .await?
                .map(|d| d.digest),
            View::Dated(d) => {
                let ctx = self.view_ctx(repo, view).await?;
                let dated = self.dated_key(repo, d, &ctx).await?;
                match self
                    .store
                    .view_doc(repo.id, &dated, key, crate::DEFAULT_VARIANT)
                    .await?
                {
                    Some(hit) => {
                        self.touch(&hit).await;
                        Some(hit.digest)
                    }
                    None => {
                        if self.dated_names(repo, d.last_seq).await?.is_empty() {
                            None
                        } else {
                            self.enqueue(vec![kinds::dated_render_job(repo.id, &d.date, None)])
                                .await?;
                            return Err(Error::new(
                                RegistryCode::SnapshotRenderPending,
                                format!("the day's {what} is being rendered"),
                            ));
                        }
                    }
                }
            }
            // Story 5.3: an import's corpus is rendered with its root under
            // the import's view key (the current generation, as its
            // documents are read); none yet answers no match.
            View::Imported(i) => {
                let mut vk = i.view_key.clone();
                if let Some(now) = self.store.snapshot_import(i.id).await?
                    && now.view_key.is_some()
                {
                    vk = now.view_key;
                }
                match vk {
                    Some(k) => self
                        .store
                        .view_doc(repo.id, &k, key, crate::DEFAULT_VARIANT)
                        .await?
                        .map(|hit| hit.digest),
                    None => None,
                }
            }
        })
    }

    /// How many search corpora this process parsed (cache misses).
    pub fn search_parses(&self) -> u64 {
        self.search_cache.parses()
    }

    /// Downloads a file through a view: a dated path reads the membership
    /// open at the day's `last_seq`, a virtual path resolves the member
    /// first; both end at the member's live gate (AD-30).
    #[allow(clippy::too_many_arguments)]
    pub async fn download_view(
        &self,
        repo: &Repository,
        view: &View,
        package: &str,
        version: &str,
        filename: &str,
        range: Option<ByteRange>,
        head: bool,
    ) -> Result<Served> {
        if *view == View::Live && repo.kind != RepoKind::Virtual {
            return self
                .download(repo, package, version, filename, range, head)
                .await;
        }
        let t = self.repo_type(repo)?;
        let package = t.normalise_name(package).map_err(|_| no_file())?;
        let file = (package.as_str(), version, filename);
        match (view, repo.kind) {
            (View::Imported(i), _) => {
                // A version the import picked, served as the proxy serves
                // it now (its live gate); nothing else.
                let picked = self
                    .store
                    .import_versions(i.id)
                    .await?
                    .into_iter()
                    .any(|(p, v)| p == package && v == version);
                if !picked {
                    return Err(no_file());
                }
                self.download(repo, &package, version, filename, range, head)
                    .await
            }
            (View::Dated(d), RepoKind::Virtual) => {
                let at = self.virtual_at(repo, d.last_seq).await?;
                if at.settings.allows(&package) {
                    for m in at.members {
                        if self.dated_holds(&m, &package, d.last_seq).await? {
                            return self.download_at(&m.repo, file, d.last_seq, range).await;
                        }
                    }
                }
                Err(no_file())
            }
            (View::Dated(d), _) => self.download_at(repo, file, d.last_seq, range).await,
            (View::Live, _) => {
                let v = RepoSettings::parse(repo.kind, &repo.config)?;
                if !v.allows(&package) {
                    return Err(no_file());
                }
                for m in &self.members(repo).await? {
                    // A member that cannot tell whether it holds the name
                    // (an unreachable upstream) ends the search: a later
                    // member must not win a name an earlier one may hold.
                    // A quarantined file keeps its name held (F2), so the
                    // member's own gate answers it by name (INV-5).
                    if self
                        .live_holds(m, &package, Upstream::Refresh, &mut false)
                        .await?
                    {
                        return self
                            .download(&m.repo, &package, version, filename, range, head)
                            .await;
                    }
                }
                Err(no_file())
            }
        }
    }

    /// The repository (`repo`, or the member of a virtual that holds the
    /// package) whose built binary `filename` a quarantined dependency
    /// holds now, and that dependency: the one reason why a binary is
    /// refused that another build of the same source ends (E06 story 6.7).
    /// `None`: it is served, or refused for itself or its source.
    pub async fn held_by_dependency(
        &self,
        repo: &Repository,
        package: &str,
        version: &str,
        filename: &str,
    ) -> Result<Option<(Repository, Digest)>> {
        let package = self
            .repo_type(repo)?
            .normalise_name(package)
            .map_err(|_| no_file())?;
        let mut owner = Some(repo.clone());
        if repo.kind == RepoKind::Virtual {
            owner = None;
            for m in self.members(repo).await? {
                if self
                    .live_holds(&m, &package, Upstream::Recorded, &mut false)
                    .await?
                {
                    owner = Some(m.repo);
                    break;
                }
            }
        }
        let Some(owner) = owner else {
            return Ok(None);
        };
        let served =
            |s: DecisionState| matches!(s, DecisionState::Published | DecisionState::Yanked);
        let Some(d) = self
            .store
            .current_decision_for_file(owner.id, &package, version, filename)
            .await?
            .filter(|d| served(d.state))
        else {
            return Ok(None);
        };
        if !self
            .store
            .derived_source_state(d.id)
            .await?
            .is_some_and(served)
        {
            return Ok(None);
        }
        let by = self.store.derived_dependency_quarantined(d.id).await?;
        Ok(by.map(|by| (owner, by)))
    }

    /// A sidecar of a file (`<file><suffix>`, PEP 658 `.metadata`): the
    /// file is resolved exactly as its own download is, through its live
    /// gate, and then the sidecar its facts name is served instead of its
    /// bytes. A file without that sidecar has none (`artifact.not_found`).
    #[allow(clippy::too_many_arguments)]
    pub async fn download_sidecar(
        &self,
        repo: &Repository,
        view: &View,
        package: &str,
        version: &str,
        filename: &str,
        suffix: &str,
        if_none_match: Option<&str>,
    ) -> Result<(IndexResponse, Digest)> {
        let served = self
            .download_view(repo, view, package, version, filename, None, true)
            .await?;
        let Served::Blob(dl) = served else {
            return Err(no_file());
        };
        let named = &dl.file.facts["sidecars"][suffix];
        let digest = named["digest"]
            .as_str()
            .and_then(|d| d.parse::<Digest>().ok())
            .ok_or_else(no_file)?;
        let media_type = named["media_type"]
            .as_str()
            .unwrap_or("application/octet-stream")
            .to_owned();
        Ok((
            self.serve_stored(digest, media_type, if_none_match).await?,
            dl.file.digest,
        ))
    }

    /// The packages a virtual lists now, with the file count of the
    /// member each resolves to (api-v1 `listPackages`).
    pub async fn virtual_packages(&self, repo: &Repository) -> Result<Vec<(String, i64)>> {
        let v = RepoSettings::parse(repo.kind, &repo.config)?;
        // `None`: held by a member that lists no file of it (every file
        // quarantined or in flight); the name is not listed, and no later
        // member wins it (F2).
        let mut out: BTreeMap<String, Option<i64>> = BTreeMap::new();
        for m in self.members(repo).await? {
            for (name, files) in self.member_live_names(&m).await? {
                if v.allows(&name) {
                    out.entry(name).or_insert(Some(files));
                }
            }
            for name in self.claimed_names(&m, None).await? {
                if v.allows(&name) {
                    out.entry(name).or_insert(None);
                }
            }
        }
        Ok(out
            .into_iter()
            .filter_map(|(n, files)| files.map(|f| (n, f)))
            .collect())
    }

    /// The names a member claims (now, or at `seq`), filtered by its
    /// allowlist.
    async fn claimed_names(&self, m: &Member, at: Option<i64>) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let page = self
                .store
                .claimed_packages(m.repo.id, at, after.as_deref(), 1000)
                .await?;
            let Some(last) = page.last().cloned() else {
                break;
            };
            out.extend(page.into_iter().filter(|n| m.settings.allows(n)));
            after = Some(last);
        }
        Ok(out)
    }

    /// Whether a member held `package` at `seq`: a membership open then,
    /// or a claim on it by then.
    async fn dated_holds(&self, m: &Member, package: &str, seq: i64) -> Result<bool> {
        if !m.settings.allows(package) {
            return Ok(false);
        }
        Ok(!self
            .store
            .member_files_at(m.repo.id, package, seq)
            .await?
            .is_empty()
            || self
                .store
                .claims_package(m.repo.id, package, Some(seq))
                .await?)
    }

    /// The members of a virtual, in order. A member that no longer exists
    /// or does not parse is skipped.
    pub(crate) async fn members(&self, repo: &Repository) -> Result<Vec<Member>> {
        let mut out = Vec::new();
        for id in self.store.virtual_members(repo.id).await? {
            let Some(r) = self.store.repository(id).await? else {
                continue;
            };
            let Ok(settings) = RepoSettings::parse(r.kind, &r.config) else {
                continue;
            };
            out.push(Member { repo: r, settings });
        }
        Ok(out)
    }

    /// A virtual as of `seq` (F4): its own settings and its members, in
    /// order, with their settings then, read from the configuration
    /// recorded last at or before `seq`; `tag` names that configuration
    /// for dated view keys. A virtual with no configuration recorded by
    /// then (saved before migration 0005 and not since) resolves through
    /// its current one, tagged with its and its members' revisions.
    async fn virtual_at(&self, repo: &Repository, seq: i64) -> Result<VirtualAt> {
        let tag_of =
            |v: &Value| registry_blob::digest_of(v.to_string().as_bytes()).hex()[..16].to_owned();
        let Some(vc) = self.store.virtual_config_at(repo.id, seq).await? else {
            let members = self.members(repo).await?;
            let mut parts = vec![json!(repo.revision)];
            for m in &members {
                parts.push(json!([m.repo.id.to_string(), m.repo.revision]));
            }
            return Ok(VirtualAt {
                settings: RepoSettings::parse(repo.kind, &repo.config)?,
                members,
                tag: tag_of(&Value::Array(parts)),
            });
        };
        let mut members = Vec::new();
        for (id, config) in &vc.members {
            let Some(mut r) = self.store.repository(*id).await? else {
                continue;
            };
            let Ok(settings) = RepoSettings::parse(r.kind, config) else {
                continue;
            };
            r.config = config.clone();
            members.push(Member { repo: r, settings });
        }
        let members_json: Vec<Value> = vc
            .members
            .iter()
            .map(|(id, c)| json!([id.to_string(), c]))
            .collect();
        Ok(VirtualAt {
            settings: RepoSettings::parse(repo.kind, &vc.config)?,
            members,
            tag: tag_of(&json!(["c", vc.config, members_json])),
        })
    }

    /// Whether a member holds `package` now; with [`Upstream::Refresh`] a
    /// proxy reads its upstream first when its observation of the package
    /// is stale (AD-38 TTL), and sets `refreshed` when it did.
    async fn live_holds(
        &self,
        m: &Member,
        package: &str,
        upstream: Upstream,
        refreshed: &mut bool,
    ) -> Result<bool> {
        if !m.settings.allows(package) {
            return Ok(false);
        }
        if !self
            .store
            .open_member_files(m.repo.id, package)
            .await?
            .is_empty()
        {
            return Ok(true);
        }
        // A file of the name in any state but rejected keeps it held: a
        // quarantine closes the membership, yet must not hand the name to
        // a later member (dependency confusion; F2).
        if self.store.claims_package(m.repo.id, package, None).await? {
            return Ok(true);
        }
        if m.repo.kind == RepoKind::Proxy {
            return Ok(match upstream {
                Upstream::Refresh => {
                    let (known, fresh) = self.observed(&m.repo, package).await?;
                    *refreshed |= fresh;
                    known
                }
                // Not the files: what an index says of hundreds of versions
                // takes milliseconds to read.
                Upstream::Recorded => self.store.has_upstream_files(m.repo.id, package).await?,
            });
        }
        Ok(false)
    }

    /// The member a live virtual takes `package` from.
    async fn virtual_winner(
        &self,
        repo: &Repository,
        package: &str,
        upstream: Upstream,
        refreshed: &mut bool,
    ) -> Result<Option<Member>> {
        if !RepoSettings::parse(repo.kind, &repo.config)?.allows(package) {
            return Ok(None);
        }
        for m in self.members(repo).await? {
            // As for downloads: an undecidable member ends the search.
            if self.live_holds(&m, package, upstream, refreshed).await? {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    /// A live virtual package: the winning member's files as its own
    /// document would list them, and the winner.
    pub(crate) async fn virtual_live_files(
        &self,
        repo: &Repository,
        package: &str,
        upstream: Upstream,
        refreshed: &mut bool,
    ) -> Result<(Vec<MemberFileView>, Option<Repository>)> {
        let winner = self
            .virtual_winner(repo, package, upstream, refreshed)
            .await?;
        let Some(m) = winner else {
            return Ok((Vec::new(), None));
        };
        let files =
            if m.repo.kind == RepoKind::Proxy && m.settings.index_mode == IndexMode::Upstream {
                self.upstream_views(&m.repo, package).await?
            } else {
                self.member_views(&m.repo, package).await?
            };
        Ok((files, Some(m.repo)))
    }

    /// A member's packages now, as its own root lists them, with open file
    /// counts, filtered by its allowlist.
    async fn member_live_names(&self, m: &Member) -> Result<Vec<(String, i64)>> {
        let mut names: BTreeMap<String, i64> = BTreeMap::new();
        let mut after: Option<String> = None;
        loop {
            let page = self
                .store
                .open_packages(m.repo.id, after.as_deref(), 1000)
                .await?;
            let Some(last) = page.last().map(|(n, _)| n.clone()) else {
                break;
            };
            names.extend(page);
            after = Some(last);
        }
        if m.repo.kind == RepoKind::Proxy && m.settings.index_mode == IndexMode::Upstream {
            let mut after: Option<String> = None;
            loop {
                let page = self
                    .store
                    .upstream_packages(m.repo.id, after.as_deref(), 1000)
                    .await?;
                let Some(last) = page.last().cloned() else {
                    break;
                };
                for n in page {
                    names.entry(n).or_insert(0);
                }
                after = Some(last);
            }
        }
        names.retain(|n, _| m.settings.allows(n));
        Ok(names.into_iter().collect())
    }

    pub(crate) async fn virtual_live_names(&self, repo: &Repository) -> Result<Vec<String>> {
        Ok(self
            .virtual_packages(repo)
            .await?
            .into_iter()
            .map(|(n, _)| n)
            .collect())
    }

    /// The files of a package at `seq`: a hosted or proxy repository's own
    /// memberships, or for a virtual the first member holding it then.
    pub(crate) async fn dated_files(
        &self,
        repo: &Repository,
        package: &str,
        seq: i64,
    ) -> Result<Vec<MemberFileView>> {
        if repo.kind != RepoKind::Virtual {
            let files = self.dated_rows(repo, package, seq).await?;
            return self.file_views(files, Some(seq)).await;
        }
        let at = self.virtual_at(repo, seq).await?;
        if !at.settings.allows(package) {
            return Ok(Vec::new());
        }
        for m in at.members {
            if !m.settings.allows(package) {
                continue;
            }
            let files = self.dated_rows(&m.repo, package, seq).await?;
            if !files.is_empty() {
                return self.file_views(files, Some(seq)).await;
            }
            // Claimed then with nothing open (quarantined by then): the
            // member keeps the name, and lists nothing (F2).
            if self
                .store
                .claims_package(m.repo.id, package, Some(seq))
                .await?
            {
                return Ok(Vec::new());
            }
        }
        Ok(Vec::new())
    }

    /// The repository whose decisions answer for `package` (normalised)
    /// where `view` lists no file of a version (story 8.3 code review
    /// F161): a hosted or proxy repository itself when its allowlist lets
    /// the name through; for a virtual, the member the view routes the
    /// name to as [`Self::virtual_live_files`] (live and imported views)
    /// or [`Self::dated_files`] (a closed day) resolve it. `None` when the
    /// virtual's or every member's allowlist refuses the name, or no
    /// member holds it: a member the view does not route the name to is
    /// never read.
    pub(crate) async fn answering_repo(
        &self,
        repo: &Repository,
        view: &View,
        package: &str,
    ) -> Result<Option<Repository>> {
        if repo.kind != RepoKind::Virtual {
            let s = RepoSettings::parse(repo.kind, &repo.config)?;
            return Ok(s.allows(package).then(|| repo.clone()));
        }
        if let View::Dated(d) = view {
            let seq = d.last_seq;
            let at = self.virtual_at(repo, seq).await?;
            if !at.settings.allows(package) {
                return Ok(None);
            }
            for m in at.members {
                if !m.settings.allows(package) {
                    continue;
                }
                if !self
                    .store
                    .member_files_at(m.repo.id, package, seq)
                    .await?
                    .is_empty()
                    || self
                        .store
                        .claims_package(m.repo.id, package, Some(seq))
                        .await?
                {
                    return Ok(Some(m.repo));
                }
            }
            return Ok(None);
        }
        if !RepoSettings::parse(repo.kind, &repo.config)?.allows(package) {
            return Ok(None);
        }
        let mut refreshed = false;
        for m in self.members(repo).await? {
            if self
                .live_holds(&m, package, Upstream::Recorded, &mut refreshed)
                .await?
            {
                return Ok(Some(m.repo));
            }
        }
        Ok(None)
    }

    /// A live virtual's members as its derived root documents see them
    /// (story 9.2): each member's aggregate documents as its last root
    /// render stored them, with only the parts of packages both the
    /// virtual's and the member's allowlists let through, and what it
    /// claims.
    pub(crate) async fn live_member_roots(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
    ) -> Result<Vec<MemberRoot>> {
        let v = RepoSettings::parse(repo.kind, &repo.config)?;
        let mut out = Vec::new();
        for m in self.members(repo).await? {
            let allows = |n: &str| v.allows(n) && m.settings.allows(n);
            let mut parts = PartTexts::new(&self.scratch);
            if let Some(a) = crate::derived_from(t.as_ref()) {
                match self.previous_rows(&m.repo, &a.key).await?.0 {
                    Some((rows, doc)) => {
                        let whole = self.doc_on_disk(doc, &parts.texts).await?;
                        for (pkg, at) in rows {
                            if allows(&pkg)
                                && let Some(place) = crate::texts::within(whole, at.offset, at.len)
                            {
                                parts.push(pkg, place);
                            }
                        }
                    }
                    None => {
                        // No layout (never rendered with one): the stored
                        // parts of the packages the member lists now.
                        let listed = self.package_names(&m.repo).await?;
                        let names: BTreeSet<String> = listed.into_iter().collect();
                        let mut stored = BTreeMap::new();
                        for d in self.store.index_doc_parts(m.repo.id).await? {
                            if let Some(pkg) = d.variant.strip_prefix("part:")
                                && d.doc_key == a.key
                                && names.contains(pkg)
                                && allows(pkg)
                            {
                                stored.insert(pkg.to_owned(), d.digest);
                            }
                        }
                        for (pkg, digest) in stored {
                            let at = self.doc_on_disk(digest, &parts.texts).await?;
                            parts.push(pkg, at);
                        }
                    }
                }
            }
            let claimed = self
                .store
                .claimed_purls(m.repo.id)
                .await?
                .into_iter()
                .filter(|(n, _)| allows(n))
                .collect();
            let mut ctx = self.view_ctx(&m.repo, &View::Live).await?;
            if ctx.upstream_index.is_some()
                && self
                    .store
                    .upstream_checked_at(m.repo.id, "")
                    .await?
                    .is_none()
            {
                // Its first sync has recorded which registry it is and may
                // not have listed it all yet: as one that never synced.
                ctx.upstream_index = Some(serde_json::Value::Null);
            }
            out.push(MemberRoot {
                ctx,
                parts,
                claimed,
                proxy: m.repo.kind == RepoKind::Proxy,
            });
        }
        Ok(out)
    }

    /// A virtual's members as of `seq` (a closed day), as its derived root
    /// documents see them (story 9.2): through the virtual's configuration
    /// then, each member's packages open then rendered as the day's view
    /// renders them, and the names it claimed by then with their purls.
    async fn dated_member_roots(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        seq: i64,
    ) -> Result<Vec<MemberRoot>> {
        let at = self.virtual_at(repo, seq).await?;
        let mut out = Vec::new();
        for m in at.members {
            let allows = |n: &str| at.settings.allows(n) && m.settings.allows(n);
            let ctx = self.view_ctx(&m.repo, &View::Live).await?;
            let mut parts = PartTexts::new(&self.scratch);
            let mut after: Option<String> = None;
            loop {
                let page = self
                    .store
                    .packages_at(m.repo.id, seq, after.as_deref(), 1000)
                    .await?;
                let Some(last) = page.last().map(|(n, _)| n.clone()) else {
                    break;
                };
                for (p, _) in page {
                    if !allows(&p) {
                        continue;
                    }
                    let rows = self.dated_rows(&m.repo, &p, seq).await?;
                    let files = self.file_views(rows, Some(seq)).await?;
                    if files.is_empty() {
                        continue;
                    }
                    let (c, pkg) = (ctx.clone(), p.clone());
                    let docs = self
                        .with_type(t, move |t| t.render_package(&c, &pkg, &files))
                        .await
                        .map_err(crate::types::TypeError::into_render_error)?;
                    for d in docs {
                        if d.variant == crate::types::PART_VARIANT {
                            parts
                                .keep(p.clone(), d.bytes)
                                .await
                                .map_err(crate::on_disk)?;
                        }
                    }
                }
                after = Some(last);
            }
            let names: BTreeSet<String> = self
                .claimed_names(&m, Some(seq))
                .await?
                .into_iter()
                .filter(|n| allows(n))
                .collect();
            let claimed = self
                .store
                .claimed_purls(m.repo.id)
                .await?
                .into_iter()
                .filter(|(n, _)| names.contains(n))
                .collect();
            out.push(MemberRoot {
                ctx,
                parts,
                claimed,
                proxy: m.repo.kind == RepoKind::Proxy,
            });
        }
        Ok(out)
    }

    /// Before a live virtual's root is served, for a type deriving its
    /// root from its members' (story 9.2): every proxy member that never
    /// synced its index is synced first, together, each up to its hold,
    /// and the virtual's root rendered at once, so a first read lists
    /// that member's registry. A member that cannot sync now ends the read
    /// with its error (`proxy.first_fetch_pending` past the hold), never
    /// a registry list without it (code review 9.2 F342: Pkg installs the
    /// registries a first read lists and only updates those after).
    /// Every other member is refreshed in the background, as before.
    pub async fn prepare_virtual_root(&self, repo: &Repository) -> Result<()> {
        let t = self.repo_type(repo)?;
        if t.script_digest().is_some() {
            self.refresh_member_indexes(repo);
            return Ok(());
        }
        // A virtual has no hold of its own: the longest its members give.
        let hold = self
            .members(repo)
            .await?
            .iter()
            .filter(|m| self.has_index(&m.repo))
            .map(|m| m.settings.effective_hold(t.as_ref()))
            .max();
        let done = match hold {
            Some(hold) => {
                let deadline = tokio::time::Instant::now() + hold;
                self.follow_first_syncs(repo, &t, deadline).await
            }
            None => Ok(()),
        };
        self.refresh_member_indexes(repo);
        done
    }

    /// Waits for what a first read of the virtual waits for: the first
    /// syncs of its members, for a type that derives its root from theirs;
    /// then, for every type, a root that has seen each first sync that
    /// ended. A member's sync queues the virtual's root render, which can
    /// be long in coming, and Pkg installs only the registries its first
    /// read lists: until there is such a root the answer is
    /// `proxy.first_fetch_pending`, never the root from before.
    async fn follow_first_syncs(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        if !t.derived_doc_keys().is_empty() {
            let unsynced = self.unsynced_members(repo).await?;
            let first =
                futures_util::future::join_all(unsynced.iter().map(|r| self.prepare_proxy_root(r)))
                    .await;
            if let Some(e) = first.into_iter().find_map(Result::err) {
                return Err(e);
            }
        }
        while self.root_misses_a_first_sync(repo).await? {
            self.render_root_by(repo, deadline).await?;
        }
        Ok(())
    }

    /// The members whose upstream index was never synced.
    async fn unsynced_members(&self, repo: &Repository) -> Result<Vec<Repository>> {
        let mut out = Vec::new();
        for m in self.members(repo).await? {
            if m.repo.kind == RepoKind::Proxy
                && m.settings.index_mode == IndexMode::Upstream
                && self.has_index(&m.repo)
                && !self.synced(&m.repo).await?
            {
                out.push(m.repo);
            }
        }
        Ok(out)
    }

    /// Before a virtual's root render reads its members: which of them
    /// never synced, as a document to store with the root, in one commit
    /// ([`Self::root_misses_a_first_sync`]). So what is noted is of the root
    /// that is stored, whatever renders run, fail or are cut off.
    pub(crate) async fn unsynced_note(&self, repo: &Repository) -> Result<Option<Doc>> {
        let unsynced = self.unsynced_members(repo).await?;
        if unsynced.is_empty() {
            return Ok(None);
        }
        let ids: Vec<String> = unsynced.iter().map(|m| m.id.to_string()).collect();
        Ok(Some(Doc {
            key: UNSYNCED_KEY.to_owned(),
            variant: UNSYNCED_VARIANT.to_owned(),
            media_type: "application/json".to_owned(),
            bytes: json!(ids).to_string().into_bytes(),
        }))
    }

    /// Once the root of a render that found every member synced is stored.
    pub(crate) async fn forget_unsynced_members(
        &self,
        repo: &Repository,
        render: registry_store::Render,
    ) -> Result<()> {
        let there = self
            .store
            .index_doc(repo.id, UNSYNCED_KEY, UNSYNCED_VARIANT)
            .await?;
        if there.is_some() {
            self.store
                .delete_index_doc(repo.id, UNSYNCED_KEY, UNSYNCED_VARIANT, render)
                .await?;
        }
        Ok(())
    }

    /// Whether a member's first sync has ended since the virtual's root was
    /// rendered without it.
    async fn root_misses_a_first_sync(&self, repo: &Repository) -> Result<bool> {
        let Some(doc) = self
            .store
            .index_doc(repo.id, UNSYNCED_KEY, UNSYNCED_VARIANT)
            .await?
        else {
            return Ok(false);
        };
        let without: Vec<String> =
            serde_json::from_slice(&self.doc_bytes(doc.digest).await?).unwrap_or_default();
        for m in self.members(repo).await? {
            if without.contains(&m.repo.id.to_string()) && self.synced(&m.repo).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The packages of a view at `seq`.
    async fn dated_names(&self, repo: &Repository, seq: i64) -> Result<Vec<String>> {
        let names_of = |id| async move {
            let mut out = Vec::new();
            let mut after: Option<String> = None;
            loop {
                let page = self
                    .store
                    .packages_at(id, seq, after.as_deref(), 1000)
                    .await?;
                let Some(last) = page.last().map(|(n, _)| n.clone()) else {
                    break;
                };
                out.extend(page.into_iter().map(|(n, _)| n));
                after = Some(last);
            }
            Ok::<_, Error>(out)
        };
        if repo.kind != RepoKind::Virtual {
            return names_of(repo.id).await;
        }
        let at = self.virtual_at(repo, seq).await?;
        let v = at.settings;
        // `false`: held by a member that listed no file of it then (F2).
        let mut names: BTreeMap<String, bool> = BTreeMap::new();
        for m in at.members {
            for n in names_of(m.repo.id).await? {
                if m.settings.allows(&n) && v.allows(&n) {
                    names.entry(n).or_insert(true);
                }
            }
            for n in self.claimed_names(&m, Some(seq)).await? {
                if v.allows(&n) {
                    names.entry(n).or_insert(false);
                }
            }
        }
        Ok(names
            .into_iter()
            .filter_map(|(n, listed)| listed.then_some(n))
            .collect())
    }
}

/// The key of a type's root document: its first index route without a
/// parameter.
fn root_doc_key(t: &dyn RepoType) -> Option<String> {
    t.routes().iter().find_map(|r| match &r.kind {
        RouteKind::IndexDoc { key } if !key.contains('{') => Some(key.clone()),
        _ => None,
    })
}

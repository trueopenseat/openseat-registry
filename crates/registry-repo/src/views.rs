//! Virtual and dated views (spine AD-12, AD-17; arch-epic AD-37, AD-39,
//! AD-45): the documents a virtual repository or a closed day shows,
//! rendered on demand through the repository type into `view_cache`, and
//! downloads through them, which always end at a member's live gate.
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
use crate::types::{Matched, MemberFileView, RenderCtx, RepoType};
use crate::{DEFAULT_VARIANT, IndexResponse, Repos, Served, etag, if_none_match_hits};
use bytes::Bytes;
use registry_blob::{ByteRange, ReadGrant};
use registry_lifecycle::snapshot;
use registry_store::{Blob, Repository, SnapshotDay, Store, StoreError, ViewDoc};
use registry_types::id::{RepoId, RowId};
use registry_types::{Error, RegistryCode, RepoKind, Result};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

/// View renders in progress, by repository and view key.
pub(crate) type Flights =
    Arc<std::sync::Mutex<std::collections::HashMap<(RepoId, String), Arc<tokio::sync::Mutex<()>>>>>;

/// A reader's place in a view key's flight; the last one out removes it.
struct Flight<'a> {
    flights: &'a Flights,
    key: (RepoId, String),
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl<'a> Flight<'a> {
    fn join(flights: &'a Flights, key: (RepoId, String)) -> Self {
        let turn = flights
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(key.clone())
            .or_default()
            .clone();
        Self { flights, key, turn }
    }
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        let mut f = self.flights.lock().unwrap_or_else(|p| p.into_inner());
        // The map's handle and this one: nobody else waits on the key.
        if Arc::strong_count(&self.turn) == 2 {
            f.remove(&self.key);
        }
    }
}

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

/// A member of a virtual repository, with its settings.
struct Member {
    repo: Repository,
    settings: RepoSettings,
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
    Root(Vec<String>),
}

impl Input {
    /// A stable text of everything the render reads, for live view keys.
    fn fingerprint(&self, ctx: &RenderCtx) -> String {
        let v = match self {
            Input::Package(p, files) => json!({
                "package": p,
                "files": files.iter().map(|f| json!([f.version, f.filename, f.digest.map(|d| d.to_string()), f.size, f.yanked, f.facts])).collect::<Vec<Value>>(),
            }),
            Input::Root(names) => json!({ "root": names }),
        };
        let text = json!([ctx.base_path, ctx.public_url, v]).to_string();
        registry_blob::digest_of(text.as_bytes()).hex()
    }
}

/// A short hash of the render context, for dated view keys: a document
/// rendered for one `public_url` is not served for another.
fn ctx_tag(ctx: &RenderCtx) -> String {
    let text = json!([ctx.base_path, ctx.public_url]).to_string();
    registry_blob::digest_of(text.as_bytes()).hex()[..16].to_owned()
}

impl<S: Store + Send + Sync> Repos<S> {
    /// The closed day a dated request for `repo` reads (AD-39 order:
    /// invalid date, today or later, before observation, not closed). Never
    /// contacts an upstream (OQ-5).
    pub async fn dated_day(&self, repo: &Repository, date: &str) -> Result<SnapshotDay> {
        snapshot::dated_day(&self.store, repo, date, self.clock.now()).await
    }

    /// How many virtual or dated documents this process has rendered (a
    /// repeat request served from `view_cache` renders none).
    pub fn view_renders(&self) -> u64 {
        self.view_renders.load(Ordering::Relaxed)
    }

    /// Serves an index document of a view. Live hosted and proxy
    /// repositories keep their pre-rendered documents ([`Self::serve_index`]).
    pub async fn serve_view_index(
        &self,
        repo: &Repository,
        view: &View,
        m: &Matched,
        if_none_match: Option<&str>,
    ) -> Result<IndexResponse> {
        if *view == View::Live && repo.kind != RepoKind::Virtual {
            let key = self.index_doc_key(repo, m)?;
            return self.serve_index(repo, &key, if_none_match).await;
        }
        let started = Instant::now();
        let out = self.view_index(repo, view, m, if_none_match).await;
        let status = match &out {
            Ok(IndexResponse::NotModified { .. }) => 304,
            Ok(IndexResponse::Body { .. }) => 200,
            Err(e) => e.status(),
        };
        self.metrics
            .index_served(started.elapsed(), &repo.repo_type, status);
        out
    }

    async fn view_index(
        &self,
        repo: &Repository,
        view: &View,
        m: &Matched,
        if_none_match: Option<&str>,
    ) -> Result<IndexResponse> {
        let t = self.repo_type(repo)?;
        let doc_key = self.index_doc_key(repo, m)?;
        let package = match m.params.get("package") {
            Some(raw) => Some(t.normalise_name(raw).map_err(|_| no_doc())?),
            None => None,
        };
        let org = self
            .store
            .org(repo.org_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let ctx = RenderCtx {
            base_path: match view {
                View::Live => format!("/{}/{}", org.name, repo.name),
                View::Dated(d) => format!("/{}/{}@{}", org.name, repo.name, d.date),
            },
            public_url: self.public_url.clone(),
        };
        // A dated view never changes once its day is closed (memberships
        // only gain a close), so its key is known before any read: the day
        // and the render context (documents embed it); a virtual's also
        // names its members' configuration.
        let fixed_key = match (view, repo.kind) {
            (View::Live, _) => None,
            (View::Dated(d), RepoKind::Virtual) => Some(format!(
                "d:{}:{}:{}",
                d.date,
                ctx_tag(&ctx),
                self.virtual_at(repo, d.last_seq).await?.tag
            )),
            (View::Dated(d), _) => Some(format!("d:{}:{}", d.date, ctx_tag(&ctx))),
        };
        if let Some(key) = &fixed_key
            && let Some(hit) = self
                .store
                .view_doc(repo.id, key, &doc_key, DEFAULT_VARIANT)
                .await?
        {
            self.touch(&hit).await;
            return self.serve_view_doc(&hit, if_none_match).await;
        }
        let input = match (view, &package) {
            (View::Live, Some(p)) => {
                let (files, winner) = self.virtual_live_files(repo, p).await?;
                if let Some(w) = winner.filter(|w| w.kind == RepoKind::Proxy) {
                    // As on the proxy's own path: asking for a package's
                    // index pre-scans its newest version (AD-38).
                    let repos = self.clone();
                    let p = p.clone();
                    tokio::spawn(async move {
                        if let Err(e) = repos.prescan(&w, &p).await {
                            tracing::warn!(repo = %w.id, package = p, error = %e, "pre-scan failed");
                        }
                    });
                }
                Input::Package(p.clone(), files)
            }
            (View::Live, None) => Input::Root(self.virtual_live_names(repo).await?),
            (View::Dated(d), Some(p)) => {
                Input::Package(p.clone(), self.dated_files(repo, p, d.last_seq).await?)
            }
            (View::Dated(d), None) => Input::Root(self.dated_names(repo, d.last_seq).await?),
        };
        if let Input::Package(_, files) = &input
            && files.is_empty()
        {
            return Err(no_doc());
        }
        let key = match fixed_key {
            Some(k) => k,
            None => {
                // A replaced script renders live views afresh.
                let key = match t.script_digest() {
                    Some(d) => format!("v:{}:{d}", input.fingerprint(&ctx)),
                    None => format!("v:{}", input.fingerprint(&ctx)),
                };
                if let Some(hit) = self
                    .store
                    .view_doc(repo.id, &key, &doc_key, DEFAULT_VARIANT)
                    .await?
                {
                    self.touch(&hit).await;
                    return self.serve_view_doc(&hit, if_none_match).await;
                }
                key
            }
        };
        let doc = self
            .render_view_once(repo, &t, &ctx, &key, &doc_key, input)
            .await?;
        self.serve_view_doc(&doc, if_none_match).await
    }

    /// [`Self::render_view`], once per view key at a time: readers that
    /// miss the cache together wait for the first one's render and read
    /// what it stored, so a cold view runs its type once, not once per
    /// reader. A reader whose turn comes after a failed render renders
    /// itself.
    async fn render_view_once(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        ctx: &RenderCtx,
        key: &str,
        doc_key: &str,
        input: Input,
    ) -> Result<ViewDoc> {
        let flight = Flight::join(&self.view_flights, (repo.id, key.to_owned()));
        let _turn = flight.turn.lock().await;
        if let Some(hit) = self
            .store
            .view_doc(repo.id, key, doc_key, DEFAULT_VARIANT)
            .await?
        {
            self.touch(&hit).await;
            return Ok(hit);
        }
        self.render_view(repo, t, ctx, key, doc_key, input).await
    }

    /// Renders a view's documents through the type, stores them under
    /// `key`, and returns the one asked for.
    async fn render_view(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        ctx: &RenderCtx,
        key: &str,
        doc_key: &str,
        input: Input,
    ) -> Result<ViewDoc> {
        let call_ctx = ctx.clone();
        let docs = self
            .with_type(t, move |t| match &input {
                Input::Package(p, files) => t.render_package(&call_ctx, p, files),
                Input::Root(names) => t.render_root(&call_ctx, names),
            })
            .await
            .map_err(crate::types::TypeError::into_render_error)?;
        self.view_renders.fetch_add(1, Ordering::Relaxed);
        let mut wanted = None;
        for doc in docs {
            let blob = self.blobs.put_doc(Bytes::from(doc.bytes)).await?;
            let now = self.clock.now();
            let row = ViewDoc {
                id: RowId::new(),
                repo_id: repo.id,
                view_key: key.to_owned(),
                doc_key: doc.key,
                variant: doc.variant,
                digest: blob.digest(),
                media_type: doc.media_type,
                created_at: now,
                last_used_at: now,
            };
            self.store
                .put_view_doc(
                    &row,
                    &Blob {
                        digest: blob.digest(),
                        size: i64::try_from(blob.size()).unwrap_or(i64::MAX),
                        created_at: now,
                    },
                )
                .await?;
            if row.doc_key == doc_key && row.variant == DEFAULT_VARIANT {
                // What is stored wins over this render (a concurrent one
                // may have stored the key first).
                wanted = self
                    .store
                    .view_doc(repo.id, key, doc_key, DEFAULT_VARIANT)
                    .await?;
            }
        }
        wanted.ok_or_else(no_doc)
    }

    /// Records a hit on a cached view doc, at most once per
    /// [`VIEW_TOUCH_EVERY_MS`], so the scheduler's eviction of unused live
    /// docs keeps the ones in use (review F5). A failed write is logged and
    /// the doc served all the same.
    async fn touch(&self, doc: &ViewDoc) {
        let now = self.clock.now();
        if now.saturating_sub(doc.last_used_at) < VIEW_TOUCH_EVERY_MS {
            return;
        }
        if let Err(e) = self.store.touch_view_doc(doc.id, now).await {
            tracing::warn!(doc = %doc.id, error = %e, "recording a view cache hit failed");
        }
    }

    /// Evicts live virtual view docs unused for `idle` (review F5): the
    /// scheduler's tick step, at most `limit` rows per call. Returns how
    /// many were removed; their blobs are left to blob garbage collection.
    pub async fn evict_view_docs(&self, idle: std::time::Duration, limit: i64) -> Result<u64> {
        let idle = i64::try_from(idle.as_millis()).unwrap_or(i64::MAX);
        let before = self.clock.now().saturating_sub(idle);
        Ok(self.store.evict_view_docs(before, limit).await?)
    }

    async fn serve_view_doc(
        &self,
        doc: &ViewDoc,
        if_none_match: Option<&str>,
    ) -> Result<IndexResponse> {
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
            media_type: doc.media_type.clone(),
            body,
        })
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
            (View::Dated(d), RepoKind::Virtual) => {
                let at = self.virtual_at(repo, d.last_seq).await?;
                if at.settings.allows(&package) {
                    for m in at.members {
                        if self.dated_holds(&m, &package, d.last_seq).await? {
                            return self
                                .lifecycle
                                .resolve_download_at(&m.repo, file, d.last_seq, range)
                                .await
                                .map(|dl| Served::Blob(Box::new(dl)));
                        }
                    }
                }
                Err(no_file())
            }
            (View::Dated(d), _) => self
                .lifecycle
                .resolve_download_at(repo, file, d.last_seq, range)
                .await
                .map(|dl| Served::Blob(Box::new(dl))),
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
                    if self.live_holds(m, &package).await? {
                        return self
                            .download(&m.repo, &package, version, filename, range, head)
                            .await;
                    }
                }
                Err(no_file())
            }
        }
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
    async fn members(&self, repo: &Repository) -> Result<Vec<Member>> {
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

    /// Whether a member holds `package` now; a proxy reads its upstream
    /// first when its observation of the package is stale (AD-38 TTL).
    async fn live_holds(&self, m: &Member, package: &str) -> Result<bool> {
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
            let (files, _) = self.observed(&m.repo, package).await?;
            return Ok(!files.is_empty());
        }
        Ok(false)
    }

    /// A live virtual package: the winning member's files as its own
    /// document would list them, and the winner.
    async fn virtual_live_files(
        &self,
        repo: &Repository,
        package: &str,
    ) -> Result<(Vec<MemberFileView>, Option<Repository>)> {
        let v = RepoSettings::parse(repo.kind, &repo.config)?;
        if !v.allows(package) {
            return Ok((Vec::new(), None));
        }
        for m in self.members(repo).await? {
            // As for downloads: an undecidable member ends the search.
            if self.live_holds(&m, package).await? {
                let files = if m.repo.kind == RepoKind::Proxy
                    && m.settings.index_mode == IndexMode::Upstream
                {
                    self.upstream_views(&m.repo, package).await?
                } else {
                    self.member_views(&m.repo, package).await?
                };
                return Ok((files, Some(m.repo)));
            }
        }
        Ok((Vec::new(), None))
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

    async fn virtual_live_names(&self, repo: &Repository) -> Result<Vec<String>> {
        Ok(self
            .virtual_packages(repo)
            .await?
            .into_iter()
            .map(|(n, _)| n)
            .collect())
    }

    /// The files of a package at `seq`: a hosted or proxy repository's own
    /// memberships, or for a virtual the first member holding it then.
    async fn dated_files(
        &self,
        repo: &Repository,
        package: &str,
        seq: i64,
    ) -> Result<Vec<MemberFileView>> {
        let views = |files: Vec<registry_store::MemberFile>| -> Vec<MemberFileView> {
            files
                .into_iter()
                .map(|f| MemberFileView {
                    version: f.membership.version,
                    filename: f.membership.filename,
                    digest: Some(f.digest),
                    size: f.size,
                    yanked: f.membership.yanked,
                    facts: f.facts,
                })
                .collect()
        };
        if repo.kind != RepoKind::Virtual {
            return Ok(views(
                self.store.member_files_at(repo.id, package, seq).await?,
            ));
        }
        let at = self.virtual_at(repo, seq).await?;
        if !at.settings.allows(package) {
            return Ok(Vec::new());
        }
        for m in at.members {
            if !m.settings.allows(package) {
                continue;
            }
            let files = self.store.member_files_at(m.repo.id, package, seq).await?;
            if !files.is_empty() {
                return Ok(views(files));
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

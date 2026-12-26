//! Ecosystem routes `/{org}/{repo}/…` (spine AD-14; api-v1
//! `x-non-api-routes`). The route table is the repository type's; errors
//! take the type's native shape with the code in `X-OpenSeat-Error`.
//! There is no route that names a blob by digest alone: bytes are reached
//! only through `(org, repo, path) → membership` (AD-5, AD-30).

use super::{State, caller, status_of, unauthorized, unauthorized_response};
use axum::body::Body;
use axum::extract::{Request, State as St};
use axum::http::{HeaderMap, HeaderValue, Method as HttpMethod, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use registry_auth::{Action, Caller, CallerKind, Target};
use registry_blob::ByteRange;
use registry_repo::IndexResponse;
use registry_repo::aliases::AliasTarget;
use registry_repo::types::{
    BlobChoice, Matched, Method, RepoType, RouteKind, SNAPSHOT_PLACEHOLDER, match_route,
};
use registry_repo::views::View;
use registry_repo::{Served, etag};
use registry_store::{OrgRepo, Organisation, Repository, RepositoryRepo};
use registry_types::name::RESERVED;
use registry_types::{Digest, Error, OrgState, RegistryCode, RepoKind, Visibility};

/// The header carrying the error code on ecosystem routes.
pub const ERROR_HEADER: &str = "x-openseat-error";

pub(super) fn envelope_response(e: &Error, pending: Option<u64>) -> Response {
    if e.code == RegistryCode::AuthUnauthorized {
        return unauthorized_response();
    }
    let mut resp = (status_of(e), axum::Json(e)).into_response();
    decorate(&mut resp, e, pending);
    resp
}

fn decorate(resp: &mut Response, e: &Error, pending: Option<u64>) {
    if let Ok(v) = HeaderValue::from_str(e.code.as_str()) {
        resp.headers_mut().insert(ERROR_HEADER, v);
    }
    super::retry_after(resp, e, pending);
    if e.code == RegistryCode::RequestRangeNotSatisfiable
        && let Some(size) = e.detail.as_ref().and_then(|d| d["size"].as_u64())
        && let Ok(v) = HeaderValue::from_str(&format!("bytes */{size}"))
    {
        resp.headers_mut().insert(header::CONTENT_RANGE, v);
    }
}

fn shaped(t: &dyn RepoType, e: &Error, pending: Option<u64>) -> Response {
    // The 401 never takes the type's shape: the type of a repository the
    // caller may not read must not show.
    if e.code == RegistryCode::AuthUnauthorized {
        return unauthorized_response();
    }
    let s = t.shape_error(e);
    let mut resp = (status_of(e), s.body).into_response();
    if let Ok(v) = HeaderValue::from_str(&s.content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    // Story 9.2: a type whose clients print the status line, not the body
    // (Pkg), names the code there too.
    if let Some(reason) = t
        .status_reason(e)
        .filter(|r| !r.is_empty() && r.len() <= 128)
        .filter(|r| r.bytes().all(|b| b == b' ' || b.is_ascii_graphic()))
        && let Ok(phrase) = hyper::ext::ReasonPhrase::try_from(reason.into_bytes())
    {
        resp.extensions_mut().insert(phrase);
    }
    decorate(&mut resp, e, pending);
    resp
}

fn no_route() -> Error {
    Error::new(RegistryCode::RequestNotFound, "no such route")
}

pub async fn handle(St(state): St<State>, req: Request) -> Response {
    let path = req.uri().path().trim_start_matches('/').to_owned();
    let mut parts = path.splitn(3, '/');
    let (Some(org), Some(repo)) = (parts.next(), parts.next()) else {
        return envelope_response(&no_route(), None);
    };
    let rest = parts.next().unwrap_or("").to_owned();
    // `/{org}/{repo}@{YYYY-MM-DD}/…` is the repository's dated view
    // (AD-14); repository names never hold `@`.
    let (repo, mut date) = match repo.split_once('@') {
        Some((r, d)) => (r, Some(d.to_owned())),
        None => (repo, None),
    };
    if org.is_empty() || RESERVED.contains(&org) || repo.is_empty() || repo.contains('@') {
        // Reserved segments have no route here.
        return envelope_response(&no_route(), None);
    }
    let c = match caller(&state, req.headers()).await {
        Ok(c) => c,
        Err(e) => return envelope_response(&e, None),
    };
    // A write may come from a caller holding only write actions in the
    // repository (a stage-only CI token): it passes the repository's
    // existence gate, and every other route keeps the read gate below.
    let writing = matches!(
        *req.method(),
        HttpMethod::PUT | HttpMethod::POST | HttpMethod::DELETE
    );
    let (o, r) = match resolve(&state, &c, org, repo, writing).await {
        Ok(found) => found,
        Err(e) => return envelope_response(&e, None),
    };
    let t = match state.repos.repo_type(&r) {
        Ok(t) => t.clone(),
        Err(e) => return envelope_response(&e, None),
    };
    // A caller let in to write only (see `resolve`) learns nothing of the
    // repository's type: every answer but an upload's is the identical
    // 401 for it.
    let readable = c.read_gate(&Target::Repo {
        org,
        repo,
        public: r.visibility == Visibility::Public,
    });
    let refuse = |e: &Error| match &readable {
        Ok(()) => shaped(t.as_ref(), e, None),
        Err(denied) => envelope_response(denied, None),
    };
    let method = match *req.method() {
        HttpMethod::GET | HttpMethod::HEAD => Method::Get,
        HttpMethod::PUT => Method::Put,
        HttpMethod::POST => Method::Post,
        HttpMethod::DELETE => Method::Delete,
        _ => {
            let e = Error::new(
                RegistryCode::RequestMethodNotAllowed,
                "the route does not take this method",
            );
            return refuse(&e);
        }
    };
    let matched = match match_route(t.routes(), method, &rest) {
        Ok(m) => m,
        Err(true) => {
            let e = Error::new(
                RegistryCode::RequestMethodNotAllowed,
                "the route does not take this method",
            );
            return refuse(&e);
        }
        Err(false) => return refuse(&no_route()),
    };
    // Story 5.2: a placeholder naming a repository parameter (a
    // Bioconductor release) matches only this repository's value.
    if !t.manifest().params.is_empty() {
        let values = registry_repo::settings::RepoSettings::parse(r.kind, &r.config)
            .map(|s| s.params)
            .unwrap_or_default();
        if !registry_repo::types::params_bound(&t.manifest().params, &values, &matched.params) {
            return refuse(&no_route());
        }
    }
    if !matched.is_write()
        && let Err(e) = &readable
    {
        return envelope_response(e, None);
    }
    if date.is_some() && matched.is_write() {
        // Dated paths are read-only: write routes are not matched.
        return refuse(&no_route());
    }
    // Story 5.3: a `{snapshot}` placeholder names the view in the path
    // (PPM's `__linux__/<distro>/<latest|date>/`); such a route is no
    // route of an `@date` path.
    if let Some(snap) = matched.params.get(SNAPSHOT_PLACEHOLDER) {
        if date.is_some() || matched.is_write() {
            return refuse(&no_route());
        }
        if snap != "latest" {
            date = Some(snap.clone());
        }
    }
    let view = match &date {
        None => View::Live,
        Some(d) => match state.repos.dated_view(&r, d).await {
            Ok(v) => v,
            Err(e) => return shaped(t.as_ref(), &e, None),
        },
    };
    let head = req.method() == HttpMethod::HEAD;
    // A type that redirects names written otherwise than normalised
    // (PEP 503) sends index readers to the normalised path; downloads keep
    // the path they were given.
    if let RouteKind::IndexDoc { .. } = matched.kind
        && t.manifest().redirect_unnormalised
        && let Some(raw) = matched.params.get("package")
        && let Ok(normal) = t.normalise_name(raw)
        && &normal != raw
    {
        let repo_seg = match &date {
            Some(d) => format!("{repo}@{d}"),
            None => repo.to_owned(),
        };
        // The route's own document key, with the normalised name: the
        // path as given may have spelled the name percent-encoded.
        let mut params = matched.params.clone();
        params.insert("package".to_owned(), normal);
        let rest_normal = registry_repo::types::Matched {
            kind: matched.kind.clone(),
            params,
        }
        .doc_key()
        .unwrap_or_default();
        let mut location = format!("/{org}/{repo_seg}/{rest_normal}");
        if let Some(q) = req.uri().query() {
            location.push('?');
            location.push_str(q);
        }
        return Response::builder()
            .status(StatusCode::MOVED_PERMANENTLY)
            .header(header::LOCATION, location)
            .header(header::CACHE_CONTROL, "no-cache")
            .body(Body::empty())
            .unwrap_or_default();
    }
    let out = match matched.kind.clone() {
        RouteKind::IndexDoc { .. } => {
            index(&state, &r, t.as_ref(), &view, &matched, req.headers(), head).await
        }
        RouteKind::Blob if t.manifest().sidecar_of(matched.param("filename")).is_some() => {
            sidecar(&state, &r, t.as_ref(), &view, &matched, req.headers(), head).await
        }
        RouteKind::Blob | RouteKind::BlobAt { .. } => {
            let who = Downloader {
                caller: &c,
                org: &o,
                path: &rest,
                date: date.as_deref(),
                source_ip: source_ip(&state, &req),
            };
            let filename = matched.filename();
            download(
                &state,
                &r,
                &view,
                &matched,
                &filename,
                req.headers(),
                head,
                &who,
            )
            .await
        }
        // Story 9.1 (AD-5): a tree-hash path names a file (`aliases.rs`),
        // then membership and the live gate. A hash the repository does
        // not list (another's, a wrong uuid) answers as an unknown path.
        RouteKind::Alias { key } => {
            let key = registry_repo::types::Matched {
                kind: RouteKind::IndexDoc { key },
                params: matched.params.clone(),
            }
            .doc_key()
            .unwrap_or_default();
            // Story 9.2: a dated or imported view finds the file as the
            // live one does (a tree hash names one file for good: INV-3),
            // then serves it only if the view lists it then, through the
            // live gate.
            let target = state.repos.alias_target(&r, &view, &key).await;
            match target {
                Ok(Some(AliasTarget {
                    package,
                    version,
                    filename,
                })) => {
                    let who = Downloader {
                        caller: &c,
                        org: &o,
                        path: &rest,
                        date: date.as_deref(),
                        source_ip: source_ip(&state, &req),
                    };
                    let m = registry_repo::types::Matched {
                        kind: RouteKind::Blob,
                        params: [
                            ("package".to_owned(), package),
                            ("version".to_owned(), version),
                            ("filename".to_owned(), filename.clone()),
                        ]
                        .into(),
                    };
                    download(&state, &r, &view, &m, &filename, req.headers(), head, &who).await
                }
                Ok(None) => Err(no_route()),
                Err(e) => Err(e),
            }
        }
        RouteKind::BlobChoice(choice) => {
            let who = Downloader {
                caller: &c,
                org: &o,
                path: &rest,
                date: date.as_deref(),
                source_ip: source_ip(&state, &req),
            };
            choice_download(
                &state,
                &r,
                &view,
                &matched,
                &choice,
                req.headers(),
                head,
                &who,
            )
            .await
        }
        // Story 8.2 (F48): a type taking package documents publishes
        // its tarball uploads as it publishes those.
        RouteKind::UploadAt { .. } if super::publish::takes_package_docs(t.as_ref()) => {
            super::publish::raw_upload(&state, &c, (&o, &r), t.as_ref(), &matched, req).await
        }
        RouteKind::Upload | RouteKind::UploadAt { .. } => {
            upload(&state, &c, (&o, &r), t.as_ref(), &matched, req).await
        }
        RouteKind::PackageDoc => {
            super::publish::package_doc(&state, &c, (&o, &r), t.clone(), &matched, req).await
        }
        RouteKind::DistTag => {
            super::publish::dist_tag(&state, &c, (&o, &r), t.as_ref(), &matched, req).await
        }
        RouteKind::Unpublish => super::publish::unpublish(&c, t.as_ref(), &matched, req.method()),
        RouteKind::Attestations { .. } => {
            provenance(
                &state,
                &r,
                &view,
                &matched,
                req.headers(),
                head,
                registry_repo::ProvenanceShape::Bundles,
            )
            .await
        }
        RouteKind::FormUpload(fields) => {
            form_upload(&state, &c, (&o, &r), t.as_ref(), &fields, req).await
        }
        RouteKind::JsonApi { name } if name == registry_repo::sysreqs::API_NAME => {
            super::sysreqs::answer(&state, &r, &view, req).await
        }
        RouteKind::Provenance => {
            provenance(
                &state,
                &r,
                &view,
                &matched,
                req.headers(),
                head,
                registry_repo::ProvenanceShape::Pep740,
            )
            .await
        }
        // E08 story 8.1: the host's search over the type's corpus.
        RouteKind::JsonApi { name } if name == "search" && method == Method::Get => {
            let q = registry_repo::search::Query::parse(req.uri().query());
            state.repos.search_view(&r, &view, &q).await.map(|v| {
                // As the corpus it reads: a private repository's
                // answer is never kept by a shared cache.
                let cache = if r.visibility == Visibility::Public {
                    "no-cache"
                } else {
                    "private, no-cache"
                };
                (
                    StatusCode::OK,
                    [(header::CACHE_CONTROL, cache)],
                    axum::Json(v),
                )
                    .into_response()
            })
        }
        // E10 story 10.2: the MCP Registry v0.1 read API over the type's
        // server corpus.
        RouteKind::JsonApi { name }
            if name == registry_repo::mcp::API_NAME && method == Method::Get =>
        {
            mcp_servers(&state, &r, t.as_ref(), &view, &matched, req.uri().query()).await
        }
        // E08 story 8.3: npm's bulk advisories from recorded OSV verdicts.
        RouteKind::JsonApi { name }
            if name == registry_repo::advisories::API_NAME && method == Method::Post =>
        {
            let base = match &date {
                Some(d) => format!("/{org}/{repo}@{d}"),
                None => format!("/{org}/{repo}"),
            };
            super::advisories::answer(&state, &r, &view, &base, req).await
        }
        RouteKind::JsonApi { .. } => Err(no_route()),
        // Story 10.3: the read-only git view, while the repository's
        // switch is on; else as an unknown path.
        RouteKind::Git { key } => {
            if super::git::switched_on(&r) {
                super::git::answer_route(&state, &r, &view, &rest, &key, req).await
            } else {
                Err(no_route())
            }
        }
    };
    let pending = Some(state.repos.retry_after_secs());
    let choice = matches!(matched.kind, RouteKind::BlobChoice(_));
    let mut resp = out.unwrap_or_else(|e| shaped(t.as_ref(), &e, pending));
    if choice {
        keyed_by_user_agent(&mut resp);
    }
    resp
}

/// `GET v0.1/servers[/{name}/versions[/{version}]]` (story 10.2; the
/// route's `package` and `version` say which): pages, a server's versions
/// or one version, from the view's pre-rendered corpus. A refusal of the
/// request itself (a bad query, an unknown server) is the official
/// registry's `application/problem+json`; auth and the registry's own
/// faults keep the registry's answers.
async fn mcp_servers(
    state: &State,
    r: &Repository,
    t: &dyn RepoType,
    view: &View,
    matched: &Matched,
    query: Option<&str>,
) -> Result<Response, Error> {
    use registry_repo::mcp;
    let cache = if r.visibility == Visibility::Public {
        "no-cache"
    } else {
        "private, no-cache"
    };
    let answer = |status: StatusCode, content_type: &'static str, body: serde_json::Value| {
        (
            status,
            [
                (header::CONTENT_TYPE, content_type),
                (header::CACHE_CONTROL, cache),
            ],
            body.to_string(),
        )
            .into_response()
    };
    let refused = |refusal: mcp::Refusal| {
        answer(
            StatusCode::from_u16(refusal.status()).unwrap_or(StatusCode::BAD_REQUEST),
            "application/problem+json",
            refusal.body(),
        )
    };
    // A name the type's rule refuses names no server.
    let name = match matched.params.get("package") {
        None => None,
        Some(p) => match t.normalise_name(p) {
            Ok(n) => Some(n),
            Err(_) => {
                return Ok(refused(mcp::Refusal::NotFound(format!(
                    "Server not found: {p}"
                ))));
            }
        },
    };
    // A list query is checked before the corpus is read.
    let list_query = match &name {
        None => match mcp::Query::parse(query) {
            Ok(q) => Some(q),
            Err(refusal) => return Ok(refused(refusal)),
        },
        Some(_) => None,
    };
    let entries = state.repos.mcp_view(r, view).await?;
    let out = match (name, list_query) {
        (Some(n), _) => match matched.params.get("version") {
            None => mcp::versions(&entries, &n, query),
            Some(v) => mcp::version(&entries, &n, v, query),
        },
        (None, q) => Ok(mcp::list(&entries, &q.unwrap_or_default())),
    };
    Ok(match out {
        Ok(body) => answer(StatusCode::OK, "application/json", body),
        Err(refusal) => refused(refusal),
    })
}

/// Every answer of a route whose file depends on the `User-Agent`, a
/// refusal or a `304` included, says so (review F2): `Vary: User-Agent`
/// added to any `Vary` already there, and `Cache-Control: private`, so a
/// shared cache never hands one client's file (or error) to another.
/// The identical 401 keeps its own `no-store`.
fn keyed_by_user_agent(resp: &mut Response) {
    let h = resp.headers_mut();
    let mut vary: Vec<String> = h
        .get_all(header::VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .collect();
    if !vary
        .iter()
        .any(|v| v.eq_ignore_ascii_case("user-agent") || v == "*")
    {
        vary.push("User-Agent".to_owned());
    }
    if let Ok(v) = HeaderValue::from_str(&vary.join(", ")) {
        h.insert(header::VARY, v);
    }
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private"));
    }
}

/// Demand writes in flight (review F6): a fallback past this many is not
/// recorded (the next request of the key records it).
const DEMAND_WRITES: usize = 32;

static DEMAND_PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(DEMAND_WRITES);

/// The repository, or the identical `401` when it is private (or does
/// not exist) and the caller lacks `read` on it (INV-7, AD-46): nothing
/// is revealed before auth. Only a caller who reads the whole
/// organisation learns that a repository does not exist (404).
async fn resolve(
    state: &State,
    c: &Caller,
    org: &str,
    repo: &str,
    writing: bool,
) -> Result<(Organisation, Repository), Error> {
    let o = state.store.org_by_name(org).await?;
    let r = match &o {
        Some(o) => state.store.repository_by_name(o.id, repo).await?,
        None => None,
    };
    match (o, r) {
        (Some(o), Some(r)) => {
            let t = Target::Repo {
                org,
                repo,
                public: r.visibility == Visibility::Public,
            };
            if writing {
                c.write_gate(&t)?;
            } else {
                c.read_gate(&t)?;
            }
            Ok((o, r))
        }
        _ if c.kind != CallerKind::Worker && c.can(Action::Read, &Target::Org(org)) => {
            Err(no_route())
        }
        _ => Err(unauthorized()),
    }
}

async fn index(
    state: &State,
    r: &Repository,
    t: &dyn RepoType,
    view: &View,
    m: &Matched,
    headers: &HeaderMap,
    head: bool,
) -> Result<Response, Error> {
    let inm = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    // Content negotiation picks a pre-rendered variant (AD-13); a type
    // with one variant answers every `Accept` with it.
    let accept = headers
        .get(header::ACCEPT)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let variant = t.manifest().negotiate(accept.as_deref()).map_err(|na| {
        Error::new(
            RegistryCode::RequestNotAcceptable,
            "no variant of this document is acceptable",
        )
        .with_detail(serde_json::json!({ "available": na.available }))
    })?;
    let negotiated = !t.manifest().variants.is_empty();
    let proxied = (r.kind == RepoKind::Proxy && *view == View::Live)
        .then(|| m.params.get("package").cloned())
        .flatten();
    if r.kind == RepoKind::Proxy && *view == View::Live && !m.params.contains_key("package") {
        // A root read of a proxy whose upstream has one index (CRAN
        // `PACKAGES`): sync it first when it is older than the
        // repository's metadata refresh (story 5.1).
        state.repos.prepare_proxy_root(r).await?;
    }
    if r.kind == RepoKind::Virtual && *view == View::Live && !m.params.contains_key("package") {
        // A virtual's root follows its proxy members' indexes: each one due
        // a sync gets one, and its renders reach the virtual (story 5.1).
        state.repos.prepare_virtual_root(r).await?;
    }
    if let Some(package) = proxied {
        // Observe the upstream (and render) before the first read.
        state.repos.prepare_proxy_index(r, &package).await?;
        // Asking for a package's index pre-scans its newest version
        // (AD-38), whether or not the document exists yet: in
        // `scanned_only` mode it lists nothing until a file is published.
        let repos = state.repos.clone();
        let repo = r.clone();
        tokio::spawn(async move {
            if let Err(e) = repos.prescan(&repo, &package).await {
                tracing::warn!(repo = %repo.id, package, error = %e, "pre-scan failed");
            }
        });
    }
    let served = state
        .repos
        .serve_view_index(r, view, m, &variant, inm)
        .await?;
    let mut resp = stored_response(r, served, head);
    if negotiated {
        resp.headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Accept"));
    }
    Ok(resp)
}

/// A stored document's response: `304` or its bytes, strong ETag.
pub(super) fn stored_response(r: &Repository, served: IndexResponse, head: bool) -> Response {
    // A private repository's documents (its aggregate root docs among
    // them) are never kept by a shared cache.
    let cache = if r.visibility == Visibility::Public {
        "no-cache"
    } else {
        "private, no-cache"
    };
    match served {
        IndexResponse::NotModified { etag } => Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag)
            .header(header::CACHE_CONTROL, cache)
            .body(Body::empty())
            .unwrap_or_default(),
        IndexResponse::Body {
            etag,
            media_type,
            body,
        } => {
            let b = Response::builder()
                .status(StatusCode::OK)
                .header(header::ETAG, etag)
                .header(header::CACHE_CONTROL, cache)
                .header(header::CONTENT_TYPE, media_type)
                .header(header::CONTENT_LENGTH, body.total);
            let body = if head {
                Body::empty()
            } else {
                Body::from_stream(body.stream)
            };
            b.body(body).unwrap_or_default()
        }
    }
}

/// A file's sidecar (PEP 658 `.metadata`): the file goes through its own
/// download path and live gate first, so a quarantined file's metadata is
/// refused exactly as its bytes are. Not a download: nothing is logged.
async fn sidecar(
    state: &State,
    r: &Repository,
    t: &dyn RepoType,
    view: &View,
    m: &Matched,
    headers: &HeaderMap,
    head: bool,
) -> Result<Response, Error> {
    let Some((base, suffix)) = t.manifest().sidecar_of(m.param("filename")) else {
        return Err(no_route());
    };
    let inm = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    let (served, _) = state
        .repos
        .download_sidecar(
            r,
            view,
            m.param("package"),
            m.param("version"),
            &base,
            &suffix,
            inm,
        )
        .await?;
    Ok(stored_response(r, served, head))
}

/// The PEP 740 Integrity API (story 7.2): a file's provenance object,
/// through the file's own live gate; not found without an attestation.
async fn provenance(
    state: &State,
    r: &Repository,
    view: &View,
    m: &Matched,
    headers: &HeaderMap,
    head: bool,
    shape: registry_repo::ProvenanceShape,
) -> Result<Response, Error> {
    let inm = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    let (served, _) = state
        .repos
        .download_provenance(
            r,
            view,
            m.param("package"),
            m.param("version"),
            &m.filename(),
            inm,
            shape,
        )
        .await?;
    let mut resp = stored_response(r, served, head);
    // A preview surface in 1.0 (owner decision D1, ADR-006); npm
    // provenance is the same verifier's (story 8.2).
    let label = match shape {
        registry_repo::ProvenanceShape::Pep740 => "pep740-attestations",
        registry_repo::ProvenanceShape::Bundles => "npm-provenance",
    };
    resp.headers_mut().insert(
        super::attest::PREVIEW_HEADER,
        HeaderValue::from_static(label),
    );
    Ok(resp)
}

/// `Range: bytes=a-b` or `bytes=a-` (one range); anything else is ignored.
pub(super) fn range(headers: &HeaderMap) -> Option<ByteRange> {
    let v = headers.get(header::RANGE)?.to_str().ok()?;
    let spec = v.strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (a, b) = spec.split_once('-')?;
    let start = a.parse().ok()?;
    let end = if b.is_empty() {
        None
    } else {
        Some(b.parse().ok()?)
    };
    Some(ByteRange { start, end })
}

/// Who downloads what, for the download log (AD-53).
struct Downloader<'a> {
    caller: &'a Caller,
    org: &'a Organisation,
    /// The path inside the repository.
    path: &'a str,
    /// The dated view (`YYYY-MM-DD`) of an `@date` path.
    date: Option<&'a str>,
    source_ip: String,
}

/// The TCP peer or, while that is a trusted proxy
/// (`download_log.trust_forwarded`), the hop it forwarded for: the
/// `X-Forwarded-For` list is walked from its right end, since proxies
/// append and only the left part is the client's to write. An unreadable
/// hop stops the walk at the last trusted address.
pub(super) fn source_ip(state: &State, req: &Request) -> String {
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    let Some(peer) = peer else {
        return "unknown".to_owned();
    };
    let hops: Vec<&str> = req
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect();
    forwarded_source(peer, &hops, &state.trusted_proxies).to_string()
}

/// [`source_ip`]'s walk: `hops` in header order (left = client side).
fn forwarded_source(
    peer: std::net::IpAddr,
    hops: &[&str],
    trusted: &[crate::config::Cidr],
) -> std::net::IpAddr {
    let mut addr = peer.to_canonical();
    for hop in hops.iter().rev() {
        if !trusted.iter().any(|c| c.contains(addr)) {
            break;
        }
        match parse_hop(hop) {
            Some(ip) => addr = ip,
            None => break,
        }
    }
    addr
}

/// One `X-Forwarded-For` entry: an address, possibly with a port
/// (`203.0.113.9:5678`, `[2001:db8::1]:443`), in canonical form.
fn parse_hop(hop: &str) -> Option<std::net::IpAddr> {
    let hop = hop.trim();
    let ip = if let Some(rest) = hop.strip_prefix('[') {
        rest.split(']').next()?.parse().ok()?
    } else if let Ok(ip) = hop.parse::<std::net::IpAddr>() {
        ip
    } else {
        let (host, port) = hop.rsplit_once(':')?;
        port.parse::<u16>().ok()?;
        std::net::IpAddr::V4(host.parse().ok()?)
    };
    Some(std::net::IpAddr::to_canonical(&ip))
}

/// `User-Agent`, cut to `download_log.client_max` bytes on a character
/// boundary.
fn client(state: &State, headers: &HeaderMap) -> String {
    let ua = headers
        .get(header::USER_AGENT)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .unwrap_or_default();
    let max = usize::try_from(state.config.download_log.client_max.0).unwrap_or(usize::MAX);
    if ua.len() <= max {
        return ua;
    }
    let mut end = max;
    while !ua.is_char_boundary(end) {
        end -= 1;
    }
    ua[..end].to_owned()
}

/// The download log before the first byte (AD-53): an authenticated
/// caller, a private repository, or `download_log.anonymous = "full"`
/// waits for its row's commit (a failure refuses the download: nothing
/// is sent); an anonymous download of a public repository is counted.
async fn log_download(
    state: &State,
    r: &Repository,
    who: &Downloader<'_>,
    headers: &HeaderMap,
    (served, digest, decision): (
        registry_types::id::RepoId,
        Option<Digest>,
        Option<registry_types::id::DecisionId>,
    ),
) -> Result<(), Error> {
    let now = state.clock.now();
    let full = state.config.download_log.anonymous == crate::config::AnonymousLog::Full;
    // An anonymous public download is counted; without a digest (an
    // upstream that announced none) it cannot be, so it takes the row.
    if who.caller.is_anonymous()
        && r.visibility == Visibility::Public
        && !full
        && let Some(d) = digest
    {
        state
            .downloads
            .count(registry_types::time::utc_date(now), r.id, d, decision);
        return Ok(());
    }
    state
        .downloads
        .commit(registry_store::DownloadRow {
            id: registry_types::id::RowId::new(),
            at: now,
            principal: who.caller.principal.clone(),
            org_id: who.org.id,
            repo_id: r.id,
            served_repo_id: served,
            view: who.date.map(str::to_owned),
            digest,
            path: who.path.to_owned(),
            decision_id: decision,
            client: client(state, headers),
            source_ip: who.source_ip.clone(),
            ranged: headers.contains_key(header::RANGE),
        })
        .await?;
    // The high-risk check of story 2.2: a process killed between the
    // commit and the first body byte leaves the row and sends nothing.
    #[cfg(feature = "test-fixtures")]
    if std::env::var_os("OPENSEAT_TEST_ABORT_AFTER_DOWNLOAD_LOG").is_some() {
        std::process::abort();
    }
    Ok(())
}

/// A blob route that prefers a file by `User-Agent` (story 5.3): the
/// preferred file when the repository has it, else the route's own; the
/// declared headers name which was served, every answer varies by
/// `User-Agent`, and a GET that fell back records the preference's demand
/// (`binary.requested`, once a day per key) without waiting on it.
#[allow(clippy::too_many_arguments)]
async fn choice_download(
    state: &State,
    r: &Repository,
    view: &View,
    m: &Matched,
    choice: &BlobChoice,
    headers: &HeaderMap,
    head: bool,
    who: &Downloader<'_>,
) -> Result<Response, Error> {
    let ua = headers
        .get(header::USER_AGENT)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let (preferred, fallback) = choice.candidates(&m.params, ua.as_deref());
    let mut wanted = None;
    if let Some(p) = preferred {
        match download(state, r, view, m, &p.filename, headers, head, who).await {
            Ok(mut resp) => {
                choice_headers(&mut resp, &p.headers);
                return Ok(resp);
            }
            Err(e) if e.code == RegistryCode::ArtifactNotFound => {
                if !p.demand.is_empty() {
                    wanted = Some((p.filename, p.demand));
                }
            }
            // Review F9: the preferred file could not be looked up (an
            // upstream outage, a proxy hold): the source is still served.
            // A refusal (4xx: a quarantine) is final.
            Err(e) if status_of(&e).is_server_error() => {}
            // Story 6.7: also where another build of the binary would end
            // it, which is demand for that build.
            Err(e) if held_by_dependency(&e) && !head && *view == View::Live => {
                held_demand(state, r, m, p.filename, p.demand);
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }
    let mut resp = download(state, r, view, m, &fallback.filename, headers, head, who).await?;
    choice_headers(&mut resp, &fallback.headers);
    if let Some((filename, demand)) = wanted
        && !head
    {
        // Review F6: a bounded number of writes in flight, never queued.
        match DEMAND_PERMITS.try_acquire() {
            Ok(permit) => {
                // Review F42: demand is the source's repository's (a
                // virtual's member), which E06 builds for; the virtual is
                // named only when every reader of the member may see it.
                let from = resp.extensions().get::<ServedFrom>().map_or(r.id, |f| f.0);
                let requested =
                    (from != r.id && r.visibility == Visibility::Public).then(|| r.name.clone());
                let (repos, store, asked) = (state.repos.clone(), state.store.clone(), r.clone());
                let (package, version) =
                    (m.param("package").to_owned(), m.param("version").to_owned());
                tokio::spawn(async move {
                    let repo = if from == asked.id {
                        Some(asked)
                    } else {
                        store.repository(from).await.ok().flatten()
                    };
                    let Some(repo) = repo else {
                        return;
                    };
                    if let Err(e) = repos
                        .record_binary_demand(
                            &repo,
                            &package,
                            &version,
                            &filename,
                            &demand,
                            requested.as_deref(),
                        )
                        .await
                    {
                        tracing::warn!(repo = %repo.id, package, error = %e, "recording binary demand failed");
                    }
                    drop(permit);
                });
            }
            Err(_) => {
                tracing::debug!(repo = %r.id, "binary demand not recorded: too many writes in flight");
            }
        }
    }
    Ok(resp)
}

/// Whether a refused download is a binary held for a quarantined dependency
/// it was built with, not for its own bytes or its source.
fn held_by_dependency(e: &Error) -> bool {
    e.code == RegistryCode::ArtifactQuarantined
        && e.detail
            .as_ref()
            .is_some_and(|d| d["reason"] == "dependency_quarantined")
}

/// Records the demand for another build of a held binary, as a fallback to
/// the source records it for a missing one: once a day per key, in the
/// background, within the same bounds. The key names the dependency, so a
/// demand from before the hold is not taken for this one. Nothing where the
/// on-demand tier builds nothing for the repository.
fn held_demand(
    state: &State,
    r: &Repository,
    m: &Matched,
    filename: String,
    mut demand: std::collections::BTreeMap<String, String>,
) {
    if demand.is_empty() {
        return;
    }
    let Ok(permit) = DEMAND_PERMITS.try_acquire() else {
        tracing::debug!(repo = %r.id, "binary demand not recorded: too many writes in flight");
        return;
    };
    let (state, asked) = (state.clone(), r.clone());
    let (package, version) = (m.param("package").to_owned(), m.param("version").to_owned());
    tokio::spawn(async move {
        let recorded = async {
            let repos = &state.repos;
            let held = repos
                .held_by_dependency(&asked, &package, &version, &filename)
                .await?;
            let Some((repo, by)) = held else {
                return Ok::<_, Error>(());
            };
            let cfg = state.builds.config();
            if registry_build::demand_job_for(cfg, &repo, &package, &version, &demand, "").is_none()
            {
                return Ok(());
            }
            demand.insert("held_by".to_owned(), by.to_string());
            let requested = (repo.id != asked.id && asked.visibility == Visibility::Public)
                .then_some(asked.name.as_str());
            repos
                .record_binary_demand(&repo, &package, &version, &filename, &demand, requested)
                .await?;
            Ok(())
        };
        if let Err(e) = recorded.await {
            tracing::warn!(repo = %asked.id, package, error = %e, "recording binary demand failed");
        }
        drop(permit);
    });
}

fn choice_headers(resp: &mut Response, headers: &[(String, String)]) {
    for (k, v) in headers {
        if let (Ok(k), Ok(v)) = (
            axum::http::HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            resp.headers_mut().insert(k, v);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn download(
    state: &State,
    r: &Repository,
    view: &View,
    m: &Matched,
    filename: &str,
    headers: &HeaderMap,
    head: bool,
    who: &Downloader<'_>,
) -> Result<Response, Error> {
    let fetch = |range| {
        state.repos.download_view(
            r,
            view,
            m.param("package"),
            m.param("version"),
            filename,
            range,
            head,
        )
    };
    // E06 story 6.4: a built binary's name may serve the imported binary
    // of the same key; the repository resolves that (`Repos::download`).
    let mut served = fetch(range(headers)).await?;
    // Review F13: a range resumes only the file it names (`If-Range`
    // holds its ETag); any other file is sent whole. A route that picks
    // the file by `User-Agent` serves different files at one URL.
    if let Served::Blob(dl) = &served
        && let Some(cond) = headers.get(header::IF_RANGE)
        && (dl.body.range.start > 0 || dl.body.range.end < dl.body.total)
        && cond.as_bytes() != etag(&dl.file.digest).as_bytes()
    {
        served = fetch(None).await?;
    }
    // HEAD sends no bytes and is not logged.
    if !head {
        let key = match &served {
            Served::Blob(dl) => (
                dl.file.membership.repo_id,
                Some(dl.file.digest),
                Some(dl.file.membership.decision_id),
            ),
            // serve_then_scan bytes: no decision yet; the digest the
            // upstream announced, and the member that served them (AD-53).
            Served::Upstream {
                repo_id, digest, ..
            } => (*repo_id, *digest, None),
        };
        log_download(state, r, who, headers, key).await?;
        // OKR-4 at serve time (AD-69): bytes no backing decision covers.
        match &served {
            Served::Upstream { .. } => state.lease.metrics.unbacked_download("fail_open"),
            Served::Blob(dl) => match dl.basis.as_deref() {
                Some(registry_lifecycle::BASIS_UNSCANNED) => {
                    state.lease.metrics.unbacked_download("fail_open");
                }
                // Verdicts, an exemption, a derived source, or a decision
                // published before E03 recorded a basis (its verdicts are
                // checked by the gate audit).
                None | Some("verdicts" | registry_lifecycle::BASIS_EXEMPTION | "derived") => {}
                Some(_) => state.lease.metrics.unbacked_download("unbacked"),
            },
        }
    }
    let from = ServedFrom(match &served {
        Served::Blob(dl) => dl.file.membership.repo_id,
        Served::Upstream { repo_id, .. } => *repo_id,
    });
    let mut resp = download_response(served, head);
    resp.extensions_mut().insert(from);
    Ok(resp)
}

/// The repository whose membership served a download (a virtual's
/// member): a response extension, never a header (review F42).
#[derive(Clone, Copy, Debug)]
struct ServedFrom(registry_types::id::RepoId);

fn download_response(served: Served, head: bool) -> Response {
    let dl = match served {
        Served::Blob(dl) => *dl,
        Served::Upstream { body, length, .. } => {
            // serve_then_scan (declared fail-open): straight from upstream.
            let mut b = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream");
            if let Some(n) = length {
                b = b.header(header::CONTENT_LENGTH, n);
            }
            let body = if head {
                Body::empty()
            } else {
                Body::from_stream(body)
            };
            return b.body(body).unwrap_or_default();
        }
    };
    let b = &dl.body;
    let partial = b.range.start > 0 || b.range.end < b.total;
    let mut builder = Response::builder()
        .status(if partial {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        })
        .header(header::ETAG, etag(&dl.file.digest))
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, b.range.end - b.range.start);
    if partial {
        builder = builder.header(
            header::CONTENT_RANGE,
            format!(
                "bytes {}-{}/{}",
                b.range.start,
                b.range.end.saturating_sub(1),
                b.total
            ),
        );
    }
    let body = if head {
        Body::empty()
    } else {
        Body::from_stream(dl.body.stream)
    };
    builder.body(body).unwrap_or_default()
}

/// AD-57 with owner ruling OQ-36: on a repository with
/// `trusted_publishing.enforce`, staging and publishing take a
/// trusted-publishing token; `admins_exempt` lets a caller holding `admin`
/// on the repository through with any credential.
pub(super) fn trusted_publishing_gate(
    c: &Caller,
    o: &Organisation,
    r: &Repository,
) -> Result<(), Error> {
    let settings = registry_repo::settings::RepoSettings::parse(r.kind, &r.config)?;
    if !settings.enforce_trusted_publishing || c.kind == CallerKind::Federated {
        return Ok(());
    }
    let repo_target = Target::Repo {
        org: &o.name,
        repo: &r.name,
        public: r.visibility == Visibility::Public,
    };
    if settings.trusted_publishing_admins_exempt && c.can(Action::Admin, &repo_target) {
        return Ok(());
    }
    Err(Error::new(
        RegistryCode::AuthTrustedPublishingRequired,
        "this repository takes uploads from trusted-publishing tokens only",
    )
    .with_detail(serde_json::json!({ "repo": format!("{}/{}", o.name, r.name) })))
}

pub(super) fn declared_digest(headers: &HeaderMap) -> Result<Option<Digest>, Error> {
    let Some(v) = headers.get("x-content-sha256") else {
        return Ok(None);
    };
    let text = v.to_str().unwrap_or("").trim().to_ascii_lowercase();
    let hex = text.strip_prefix("sha256:").unwrap_or(&text);
    Digest::from_hex(hex).map(Some).ok_or_else(|| {
        Error::new(
            RegistryCode::RequestInvalid,
            "X-Content-SHA256 is not a sha256",
        )
        .with_detail(
            serde_json::json!({ "field": "X-Content-SHA256", "problem": "64 hex characters" }),
        )
    })
}

/// An upload needs `stage` on the package. Without `publish` as well the
/// file is held for someone with `publish` (AD-57). On a repository that
/// enforces trusted publishing only a trusted-publishing token may upload
/// (or, with `admins_exempt`, a caller holding `admin` on the repository;
/// owner ruling OQ-36).
async fn upload(
    state: &State,
    c: &Caller,
    (o, r): (&Organisation, &Repository),
    t: &dyn RepoType,
    m: &Matched,
    req: Request,
) -> Result<Response, Error> {
    let raw = m.param("package");
    // Rights are matched against the type-normalised name only; a name
    // the type refuses is that refusal (after the anonymous 401), never
    // a rights check on the raw text.
    let package = match t.normalise_name(raw) {
        Ok(n) => n,
        Err(_) if c.is_anonymous() => return Err(unauthorized()),
        Err(e) => return Err(e.into_error()),
    };
    let target = Target::Package {
        org: &o.name,
        repo: &r.name,
        public: r.visibility == Visibility::Public,
        package: &package,
    };
    c.require(Action::Stage, &target)?;
    trusted_publishing_gate(c, o, r)?;
    let publish_allowed = c.can(Action::Publish, &target);
    // Only a caller who may write learns the organisation is disabled.
    if o.state == OrgState::Disabled {
        return Err(Error::new(
            RegistryCode::OrgDisabled,
            "the organisation is disabled; its repositories take no writes",
        ));
    }
    let p = &c.principal;
    let declared = declared_digest(req.headers())?;
    let stream = req
        .into_body()
        .into_data_stream()
        .map(|c| c.map_err(std::io::Error::other))
        .boxed();
    let up = state
        .repos
        .upload(
            p,
            r,
            (m.param("package"), m.param("version"), &m.filename()),
            stream,
            declared,
            publish_allowed,
        )
        .await?;
    let d = &up.decision;
    let body = serde_json::json!({
        "decision_id": d.id.to_string(),
        "state": d.state.as_str(),
        "revision": d.revision,
        "package": d.package,
        "version": d.version,
        "filename": d.filename,
        "digest": up.digest.to_string(),
    });
    let status = if up.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, axum::Json(body)).into_response())
}

/// The most bytes of one non-file field of the legacy upload form.
const MAX_FORM_FIELD: usize = 1 << 20;
/// The most bytes of all the parts before `content`, and the most parts.
const MAX_FORM_BEFORE_CONTENT: usize = 8 << 20;
const MAX_FORM_PARTS: usize = 1_000;
/// The longest version and filename the form may name (PEP 440 versions
/// are parsed up to 128 bytes; filenames are one path segment).
const MAX_FORM_VERSION: usize = 128;
const MAX_FORM_FILENAME: usize = 255;

fn form_invalid(field: &str, problem: &str) -> Error {
    Error::new(RegistryCode::RequestInvalid, "the upload form is not valid")
        .with_detail(serde_json::json!({ "field": field, "problem": problem }))
}

/// The legacy upload API (twine, `uv publish`): a `multipart/form-data`
/// POST whose fields name the project and version and whose `content`
/// part is the file. The fields before `content` (both clients send them
/// first) are read, rights are checked on the named project before any
/// byte of the file is staged, and the file streams into the same upload
/// path as every other upload (AD-57 holds, the gate, immutability).
async fn form_upload(
    state: &State,
    c: &Caller,
    (o, r): (&Organisation, &Repository),
    t: &dyn RepoType,
    form_fields: &registry_repo::types::FormFields,
    req: Request,
) -> Result<Response, Error> {
    if c.is_anonymous() {
        return Err(unauthorized());
    }
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let Some(b) = super::multipart::boundary(ct) else {
        return Err(form_invalid(
            "Content-Type",
            "multipart/form-data with a boundary",
        ));
    };
    let stream = req.into_body().into_data_stream();
    let mut form = super::multipart::Multipart::new(stream, &b);
    let mut fields: std::collections::BTreeMap<String, String> = Default::default();
    let mut read = 0usize;
    let mut parts = 0usize;
    let too_big = || form_invalid("body", "the fields before content are too large");
    let single = form_fields.single();
    let file_field = form_fields.file.as_str();
    let filename = loop {
        let Some(part) = form.next_part().await? else {
            return Err(form_invalid("content", "the form has no content part"));
        };
        parts += 1;
        if parts > MAX_FORM_PARTS {
            return Err(form_invalid("body", "the form has too many parts"));
        }
        if part.name == file_field {
            break part
                .filename
                .ok_or_else(|| form_invalid(file_field, "a file part with a filename"))?;
        }
        if part.filename.is_some() {
            // Signatures and other files ride along; this story stores
            // none, but their bytes count against the bound.
            while let Some(c) = form.chunk().await? {
                read += c.len();
                if read > MAX_FORM_BEFORE_CONTENT {
                    return Err(too_big());
                }
            }
            continue;
        }
        let v = form.text(MAX_FORM_FIELD).await?;
        read += v.len();
        if read > MAX_FORM_BEFORE_CONTENT {
            return Err(too_big());
        }
        // Repeated fields (classifiers, requires_dist) keep their first
        // value; a field naming the upload may not say two things.
        match fields.get(&part.name) {
            Some(prev) if prev != &v && single.contains(&part.name.as_str()) => {
                return Err(form_invalid(
                    &part.name,
                    "given twice with different values",
                ));
            }
            Some(_) => {}
            None => {
                fields.insert(part.name, v);
            }
        }
    };
    if filename.len() > MAX_FORM_FILENAME {
        return Err(form_invalid(file_field, "a filename of at most 255 bytes"));
    }
    if let Some((field, want)) = &form_fields.action
        && fields.get(field) != Some(want)
    {
        return Err(form_invalid(field, want));
    }
    let raw_name = fields
        .get(&form_fields.package)
        .ok_or_else(|| form_invalid(&form_fields.package, "required before the file"))?;
    let version = fields
        .get(&form_fields.version)
        .ok_or_else(|| form_invalid(&form_fields.version, "required before the file"))?;
    if version.len() > MAX_FORM_VERSION {
        return Err(form_invalid(&form_fields.version, "at most 128 bytes"));
    }
    let package = t.normalise_name(raw_name).map_err(|e| e.into_error())?;
    let target = Target::Package {
        org: &o.name,
        repo: &r.name,
        public: r.visibility == Visibility::Public,
        package: &package,
    };
    c.require(Action::Stage, &target)?;
    trusted_publishing_gate(c, o, r)?;
    let publish_allowed = c.can(Action::Publish, &target);
    if o.state == OrgState::Disabled {
        return Err(Error::new(
            RegistryCode::OrgDisabled,
            "the organisation is disabled; its repositories take no writes",
        ));
    }
    let sha_field = form_fields.sha256.as_deref();
    let declared = match sha_field.and_then(|f| fields.get(f)).map(|s| s.trim()) {
        None | Some("") => None,
        Some(h) => Some(
            Digest::from_hex(&h.to_ascii_lowercase())
                .ok_or_else(|| form_invalid(sha_field.unwrap_or_default(), "64 hex characters"))?,
        ),
    };
    // PEP 740 attestations (story 7.2): verified before any byte is
    // staged; one that fails refuses the upload, audited.
    let attestations = match form_fields
        .attestations
        .as_deref()
        .and_then(|f| fields.get(f))
    {
        None => Vec::new(),
        Some(raw) => match super::attest::verify(state, c, raw, &filename, declared).await {
            Ok(a) => a,
            Err(super::attest::Refusal::Attestation(f)) => {
                return Err(attestation_rejected(
                    state,
                    c,
                    r,
                    &package,
                    version,
                    &filename,
                    declared,
                    (&f, None),
                )
                .await);
            }
            // The registry's fault (a store that failed): not audited as
            // the publisher's (code review F18).
            Err(super::attest::Refusal::Unavailable(e)) => return Err(e),
        },
    };
    // An `attestations` part after the content would go unread and the
    // upload would publish unattested (code review F20): the parts after
    // the content are read, and one naming the field refuses the upload
    // before the staged bytes are taken.
    let late_field = form_fields.attestations.clone();
    // The file part streams into staging while it is read.
    let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(4);
    let body = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
    .boxed();
    let pump = async move {
        loop {
            match form.chunk().await {
                Ok(Some(b)) => {
                    if tx.send(Ok(b)).await.is_err() {
                        return Ok(());
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx.send(Err(std::io::Error::other(e.message.clone()))).await;
                    return Err(e);
                }
            }
        }
        let Some(field) = late_field else {
            return Ok(());
        };
        // The content is read but not yet ended: the parts after it are
        // read first, bounded as the ones before it are.
        let refuse = |e: Error| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Err(std::io::Error::other(e.message.clone()))).await;
                Err(e)
            }
        };
        let mut after = 0usize;
        let mut read = 0usize;
        loop {
            let part = match form.next_part().await {
                Ok(Some(p)) => p,
                Ok(None) => return Ok(()),
                Err(e) => return refuse(e).await,
            };
            after += 1;
            if part.name == field {
                return refuse(form_invalid(&field, "before the file's content part")).await;
            }
            if after > MAX_FORM_PARTS {
                return refuse(form_invalid("body", "the form has too many parts")).await;
            }
            loop {
                match form.chunk().await {
                    Ok(Some(b)) => {
                        read += b.len();
                        if read > MAX_FORM_BEFORE_CONTENT {
                            return refuse(form_invalid(
                                "body",
                                "the parts after content are too large",
                            ))
                            .await;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => return refuse(e).await,
                }
            }
        }
    };
    let p = &c.principal;
    let (pumped, up) = tokio::join!(
        pump,
        state.repos.upload_attested(
            p,
            r,
            (raw_name, version, &filename),
            body,
            declared,
            publish_allowed,
            attestations,
        )
    );
    pumped?;
    let up = up?;
    let d = &up.decision;
    let body = serde_json::json!({
        "decision_id": d.id.to_string(),
        "state": d.state.as_str(),
        "revision": d.revision,
        "package": d.package,
        "version": d.version,
        "filename": d.filename,
        "digest": up.digest.to_string(),
    });
    let status = if up.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, axum::Json(body)).into_response())
}

/// Audits a refused attestation and says why (PEP 847 problem: the file
/// and the reason; story 7.2 crit 2).
#[allow(clippy::too_many_arguments)]
pub(super) async fn attestation_rejected(
    state: &State,
    c: &Caller,
    r: &Repository,
    package: &str,
    version: &str,
    filename: &str,
    declared: Option<Digest>,
    (f, hint): (&openseat_sigstore::Failure, Option<&str>),
) -> Error {
    let mut detail = serde_json::json!({
        "filename": filename,
        "version": version,
        "reason": f.reason,
        "problem": f.detail,
    });
    // What to do about it, when the refusal knows (code review 8.2 F105).
    if let Some(h) = hint {
        detail["hint"] = serde_json::json!(h);
    }
    // The subject is the artifact's declared digest, as
    // `attestation.recorded`'s is; without one, the repository (code
    // review F32).
    let event = match declared {
        Some(d) => registry_store::NewEvent::new(
            registry_types::event::ATTESTATION_REJECTED,
            &c.principal,
            registry_types::event::subject::ARTIFACT,
            d,
            detail.clone(),
        )
        .digest(d),
        None => registry_store::NewEvent::new(
            registry_types::event::ATTESTATION_REJECTED,
            &c.principal,
            registry_types::event::subject::REPOSITORY,
            r.id,
            detail.clone(),
        ),
    };
    let mut ob = registry_store::Outbox::new();
    ob.event(event.repo(r.org_id, r.id).package(package));
    use registry_store::LifecycleRepo as _;
    if let Err(e) = state.store.write_outbox(ob, state.clock.now()).await {
        // The refusal stands; its audit could not be written.
        tracing::error!(error = %e, "an attestation refusal could not be audited");
        return e.into();
    }
    Error::new(
        RegistryCode::AttestationInvalid,
        match hint {
            Some(h) => format!(
                "the attestation of `{filename}` does not verify: {}; {h}",
                f.detail
            ),
            None => format!(
                "the attestation of `{filename}` does not verify: {}",
                f.detail
            ),
        },
    )
    .with_detail(detail)
}

#[cfg(test)]
mod tests {
    use super::{forwarded_source, parse_hop};
    use crate::config::Cidr;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_source_is_the_first_untrusted_hop_from_the_right() {
        let trusted = [Cidr::parse("10.0.0.0/8").unwrap()];
        let proxy = ip("10.0.0.5");
        // No trusted proxy: the peer, whatever the header says.
        assert_eq!(
            forwarded_source(ip("198.51.100.7"), &["203.0.113.9"], &trusted),
            ip("198.51.100.7")
        );
        assert_eq!(
            forwarded_source(proxy, &["203.0.113.9"], &[]),
            proxy,
            "no trusted proxy configured"
        );
        // A trusted proxy appended the client's address.
        assert_eq!(
            forwarded_source(proxy, &["203.0.113.9"], &trusted),
            ip("203.0.113.9")
        );
        // A client-written left part is never believed.
        assert_eq!(
            forwarded_source(proxy, &["1.2.3.4", "203.0.113.9"], &trusted),
            ip("203.0.113.9")
        );
        // Two trusted proxies in a row.
        assert_eq!(
            forwarded_source(proxy, &["1.2.3.4", "203.0.113.9", "10.1.1.1"], &trusted),
            ip("203.0.113.9")
        );
        // An unreadable hop stops at the last trusted address.
        assert_eq!(
            forwarded_source(proxy, &["203.0.113.9", "garbage"], &trusted),
            proxy
        );
        // A mapped peer is matched and reported in canonical form.
        assert_eq!(
            forwarded_source(ip("::ffff:10.0.0.5"), &["203.0.113.9:5678"], &trusted),
            ip("203.0.113.9")
        );
        assert_eq!(
            forwarded_source(ip("::ffff:198.51.100.7"), &[], &trusted).to_string(),
            "198.51.100.7"
        );
    }

    #[test]
    fn hops_may_carry_ports_and_mapped_forms() {
        assert_eq!(parse_hop("203.0.113.9"), Some(ip("203.0.113.9")));
        assert_eq!(parse_hop(" 203.0.113.9:5678 "), Some(ip("203.0.113.9")));
        assert_eq!(parse_hop("[2001:db8::1]:443"), Some(ip("2001:db8::1")));
        assert_eq!(parse_hop("2001:db8::1"), Some(ip("2001:db8::1")));
        assert_eq!(parse_hop("::ffff:203.0.113.9"), Some(ip("203.0.113.9")));
        for bad in ["", "unknown", "_hidden", "1.2.3.4:x", "host:80"] {
            assert_eq!(parse_hop(bad), None, "{bad}");
        }
    }
}

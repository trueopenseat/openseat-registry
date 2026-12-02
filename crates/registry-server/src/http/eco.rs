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
use registry_repo::types::{Matched, Method, RepoType, RouteKind, match_route};
use registry_repo::views::View;
use registry_repo::{IndexResponse, Served, etag};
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
    let (repo, date) = match repo.split_once('@') {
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
    let (o, r) = match resolve(&state, &c, org, repo).await {
        Ok(found) => found,
        Err(e) => return envelope_response(&e, None),
    };
    let t = match state.repos.repo_type(&r) {
        Ok(t) => t.clone(),
        Err(e) => return envelope_response(&e, None),
    };
    let method = match *req.method() {
        HttpMethod::GET | HttpMethod::HEAD => Method::Get,
        HttpMethod::PUT => Method::Put,
        HttpMethod::POST => Method::Post,
        _ => {
            let e = Error::new(
                RegistryCode::RequestMethodNotAllowed,
                "the route does not take this method",
            );
            return shaped(t.as_ref(), &e, None);
        }
    };
    let matched = match match_route(t.routes(), method, &rest) {
        Ok(m) => m,
        Err(true) => {
            let e = Error::new(
                RegistryCode::RequestMethodNotAllowed,
                "the route does not take this method",
            );
            return shaped(t.as_ref(), &e, None);
        }
        Err(false) => return shaped(t.as_ref(), &no_route(), None),
    };
    if date.is_some() && matches!(matched.kind, RouteKind::Upload) {
        // Dated paths are read-only: upload routes are not matched.
        return shaped(t.as_ref(), &no_route(), None);
    }
    let view = match &date {
        None => View::Live,
        Some(d) => match state.repos.dated_day(&r, d).await {
            Ok(day) => View::Dated(day),
            Err(e) => return shaped(t.as_ref(), &e, None),
        },
    };
    let head = req.method() == HttpMethod::HEAD;
    let out = match matched.kind.clone() {
        RouteKind::IndexDoc { .. } => index(&state, &r, &view, &matched, req.headers(), head).await,
        RouteKind::Blob => {
            let who = Downloader {
                caller: &c,
                org: &o,
                path: &rest,
                date: date.as_deref(),
                source_ip: source_ip(&state, &req),
            };
            download(&state, &r, &view, &matched, req.headers(), head, &who).await
        }
        RouteKind::Upload => upload(&state, &c, (&o, &r), t.as_ref(), &matched, req).await,
        RouteKind::JsonApi { .. } => Err(no_route()),
    };
    let pending = Some(state.repos.retry_after_secs());
    out.unwrap_or_else(|e| shaped(t.as_ref(), &e, pending))
}

/// The repository, or the identical `401` when it is private (or does
/// not exist) and the caller lacks `read` on it (INV-7, AD-46): nothing
/// is revealed before auth. Only a caller who reads the whole
/// organisation learns that a repository does not exist (404).
async fn resolve(
    state: &State,
    c: &Caller,
    org: &str,
    repo: &str,
) -> Result<(Organisation, Repository), Error> {
    let o = state.store.org_by_name(org).await?;
    let r = match &o {
        Some(o) => state.store.repository_by_name(o.id, repo).await?,
        None => None,
    };
    match (o, r) {
        (Some(o), Some(r)) => {
            c.read_gate(&Target::Repo {
                org,
                repo,
                public: r.visibility == Visibility::Public,
            })?;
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
    view: &View,
    m: &Matched,
    headers: &HeaderMap,
    head: bool,
) -> Result<Response, Error> {
    let inm = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    let proxied = (r.kind == RepoKind::Proxy && *view == View::Live)
        .then(|| m.params.get("package").cloned())
        .flatten();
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
    let served = state.repos.serve_view_index(r, view, m, inm).await?;
    match served {
        IndexResponse::NotModified { etag } => Ok(Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag)
            .header(header::CACHE_CONTROL, "no-cache")
            .body(Body::empty())
            .unwrap_or_default()),
        IndexResponse::Body {
            etag,
            media_type,
            body,
        } => {
            let b = Response::builder()
                .status(StatusCode::OK)
                .header(header::ETAG, etag)
                .header(header::CACHE_CONTROL, "no-cache")
                .header(header::CONTENT_TYPE, media_type)
                .header(header::CONTENT_LENGTH, body.total);
            let body = if head {
                Body::empty()
            } else {
                Body::from_stream(body.stream)
            };
            Ok(b.body(body).unwrap_or_default())
        }
    }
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

/// The TCP peer, or the first `X-Forwarded-For` hop when the peer is a
/// trusted proxy (`download_log.trust_forwarded`).
fn source_ip(state: &State, req: &Request) -> String {
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    let Some(peer) = peer else {
        return "unknown".to_owned();
    };
    if state.trusted_proxies.iter().any(|c| c.contains(peer))
        && let Some(first) = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok())
    {
        return first.to_string();
    }
    peer.to_canonical().to_string()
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
    if who.caller.is_anonymous() && r.visibility == Visibility::Public && !full {
        if let Some(d) = digest {
            state
                .downloads
                .count(registry_types::time::utc_date(now), r.id, d, decision);
        }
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

async fn download(
    state: &State,
    r: &Repository,
    view: &View,
    m: &Matched,
    headers: &HeaderMap,
    head: bool,
    who: &Downloader<'_>,
) -> Result<Response, Error> {
    let served = state
        .repos
        .download_view(
            r,
            view,
            m.param("package"),
            m.param("version"),
            m.param("filename"),
            range(headers),
            head,
        )
        .await?;
    // HEAD sends no bytes and is not logged.
    if !head {
        let key = match &served {
            Served::Blob(dl) => (
                dl.file.membership.repo_id,
                Some(dl.file.digest),
                Some(dl.file.membership.decision_id),
            ),
            // serve_then_scan bytes: no decision yet, and no digest known.
            Served::Upstream { .. } => (r.id, None, None),
        };
        log_download(state, r, who, headers, key).await?;
    }
    let dl = match served {
        Served::Blob(dl) => *dl,
        Served::Upstream { body, length } => {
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
            return Ok(b.body(body).unwrap_or_default());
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
    Ok(builder.body(body).unwrap_or_default())
}

fn declared_digest(headers: &HeaderMap) -> Result<Option<Digest>, Error> {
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

/// An upload needs `stage` on the package, and in story 2.1 `publish` as
/// well: the stage-only publish hold (AD-57) arrives with story 2.3, so a
/// stage-only caller is refused until then (fail closed).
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
    c.require(Action::Publish, &target)?;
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
            (m.param("package"), m.param("version"), m.param("filename")),
            stream,
            declared,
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

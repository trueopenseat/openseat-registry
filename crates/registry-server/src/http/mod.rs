//! The HTTP edge (spine AD-14): health, the management API under
//! `/api/v1`, and ecosystem routes under `/{org}/{repo}/…`. No business
//! logic: handlers call the domain services. Every error is the one
//! envelope (management API) or the repository type's native shape with
//! `X-OpenSeat-Error` (ecosystem routes).

mod advisories;
mod api;
mod attest;
mod audit;
mod blobs;
mod builds;
mod eco;
mod federation;
mod fleet;
mod gate;
mod git;
mod identity;
mod jobs;
mod multipart;
mod oauth;
mod policy;
mod publish;
mod sysreqs;
mod trust;

use crate::app::AppState;
use axum::Router;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use registry_auth::{Action, Caller, Target};
use registry_types::{Error, RegistryCode};
use std::sync::Arc;

pub type State = Arc<AppState>;

pub fn router(state: State) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/-/blobs/sha256/{hex}", get(blobs::signed))
        .nest("/api/v1", api::router())
        .merge(oauth::router())
        .fallback(eco::handle)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            session_origin,
        ))
        // Outermost: a node the fleet left behind answers nothing else.
        .layer(axum::middleware::from_fn_with_state(state.clone(), fenced))
        .with_state(state)
}

/// E06 story 6.7 (F535): nothing but the health probes is answered by a node
/// that may be, or is, older than the fleet floor.
async fn fenced(
    axum::extract::State(state): axum::extract::State<State>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if !matches!(req.uri().path(), "/healthz" | "/readyz")
        && let Err(e) = state.fleet.admit().await.map_err(Error::from)
    {
        let code = HeaderValue::from_static(e.code.as_str());
        let mut resp = ApiError(e).into_response();
        resp.headers_mut().insert(eco::ERROR_HEADER, code);
        return resp;
    }
    next.run(req).await
}

/// `/oauth/token` requests per source IP and minute
/// (`auth.federation.exchange_rate`; oauth-token-exchange.yaml): a fixed
/// one-minute window per address, per process. An IPv6 address counts as
/// its /64 (one host holds a whole /64), and at most
/// [`ExchangeLimit::MAX_SOURCES`] sources are tracked: past that, a new
/// source waits for the next minute (review F6).
pub struct ExchangeLimit {
    per_minute: u32,
    windows: std::sync::Mutex<std::collections::HashMap<String, (i64, u32)>>,
}

impl ExchangeLimit {
    /// The most sources tracked in one minute.
    pub const MAX_SOURCES: usize = 10_000;

    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute,
            windows: std::sync::Mutex::default(),
        }
    }

    /// The window key of a source: the address, or an IPv6 address's /64.
    fn key(ip: &str) -> String {
        match ip.parse::<std::net::IpAddr>().map(|a| a.to_canonical()) {
            Ok(std::net::IpAddr::V6(v6)) => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
            Ok(v4) => v4.to_string(),
            Err(_) => ip.to_owned(),
        }
    }

    /// Counts a request from `ip` at `now` (ms); `Some(seconds)` to wait
    /// when it is over the limit.
    pub fn check(&self, ip: &str, now: registry_types::Millis) -> Option<u64> {
        let minute = now.div_euclid(60_000);
        let left = 60_000 - now.rem_euclid(60_000);
        let wait = u64::try_from((left + 999) / 1000).unwrap_or(60).max(1);
        let key = Self::key(ip);
        let mut w = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.len() >= Self::MAX_SOURCES && !w.contains_key(&key) {
            w.retain(|_, (m, _)| *m == minute);
            if w.len() >= Self::MAX_SOURCES {
                return Some(wait);
            }
        }
        let slot = w.entry(key).or_insert((minute, 0));
        if slot.0 != minute {
            *slot = (minute, 0);
        }
        if slot.1 >= self.per_minute {
            return Some(wait);
        }
        slot.1 += 1;
        None
    }
}

/// The console session cookie (AD-51; tokens-federation.yaml `x-session`).
pub const SESSION_COOKIE: &str = "__Host-osr_session";

/// The cookie binding a sign-in in progress to the browser that started
/// it: its value is the sign-in's `state` (AD-51, login CSRF).
pub const SIGNIN_COOKIE: &str = "__Host-osr_signin";

/// The value of the cookie `name`, if the request carries it.
pub fn cookie<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, value)| value.trim())
}

/// The session cookie's value, if the request carries one.
pub fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    cookie(headers, SESSION_COOKIE)
}

/// The origin of a URL as a browser serialises it in `Origin`
/// (RFC 6454): `scheme://host[:port]`, scheme and host in lowercase, the
/// scheme's default port left out.
pub fn origin_of(url: &str) -> String {
    let Some(i) = url.find("://") else {
        return url.to_ascii_lowercase();
    };
    let scheme = url[..i].to_ascii_lowercase();
    let rest = &url[i + 3..];
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    // A browser's Origin never holds userinfo.
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let mut host = authority.to_ascii_lowercase();
    for (s, port) in [("http", ":80"), ("https", ":443")] {
        if scheme == s && host.ends_with(port) && !host.ends_with(']') {
            host.truncate(host.len() - port.len());
        }
    }
    format!("{scheme}://{host}")
}

/// CSRF (AD-51): a mutating request authenticated by the session cookie
/// (no `Authorization`) must carry an `Origin` equal to
/// `server.public_url`'s origin, else `403 auth.forbidden {reason:
/// origin}`; nothing runs.
async fn session_origin(
    axum::extract::State(state): axum::extract::State<State>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let safe = matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    );
    let h = req.headers();
    if !safe && !h.contains_key(header::AUTHORIZATION) && session_cookie(h).is_some() {
        let want = origin_of(&state.public_url);
        let sent = h.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        if sent != Some(want.as_str()) {
            return ApiError(
                Error::new(
                    RegistryCode::AuthForbidden,
                    "a request signed in with a session needs this registry's Origin",
                )
                .with_detail(serde_json::json!({ "reason": "origin" })),
            )
            .into_response();
        }
    }
    next.run(req).await
}

/// The router of a process without the `serve` role: the health probes,
/// and `404 request.not_found` for everything else (no API, no ecosystem
/// routes).
pub fn probes_router(state: State) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .fallback(|| async {
            ApiError(Error::new(
                RegistryCode::RequestNotFound,
                "this process does not serve the registry (no serve role)",
            ))
        })
        .with_state(state)
}

/// An error as the management API answers it.
pub struct ApiError(pub Error);

impl From<Error> for ApiError {
    fn from(e: Error) -> Self {
        ApiError(e)
    }
}

impl From<registry_store::StoreError> for ApiError {
    fn from(e: registry_store::StoreError) -> Self {
        ApiError(e.into())
    }
}

/// The `WWW-Authenticate` challenge of every 401 (spine conventions).
pub const CHALLENGE: &str = "Basic realm=\"openseat-registry\", Bearer";

pub fn status_of(e: &Error) -> StatusCode {
    StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.0.code == RegistryCode::AuthUnauthorized {
            return unauthorized_response();
        }
        let status = status_of(&self.0);
        if status.is_server_error() {
            tracing::warn!(code = %self.0.code, message = %self.0.message, "request failed");
        }
        let mut resp = (status, axum::Json(&self.0)).into_response();
        retry_after(&mut resp, &self.0, None);
        resp
    }
}

/// Adds `Retry-After` (seconds) to a response whose error asks the caller
/// to come back (error-codes.md: every `503` that can clear by itself).
/// `pending` is `first_fetch.retry_after` for `proxy.first_fetch_pending`.
pub fn retry_after(resp: &mut Response, e: &Error, pending: Option<u64>) {
    let secs = match e.code {
        RegistryCode::RequestBusy => Some(registry_repo::UPLOAD_RETRY_AFTER_SECS),
        RegistryCode::FleetNodeStale => Some(5),
        RegistryCode::ProxyFirstFetchPending => Some(pending.unwrap_or(5)),
        RegistryCode::SnapshotRenderPending => Some(registry_repo::RENDER_PENDING_RETRY_AFTER_SECS),
        _ => None,
    };
    if let Some(secs) = secs {
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    }
}

pub use registry_auth::unauthorized;

/// The one `401` response (INV-7; tokens-federation.yaml `identical_401`):
/// the same status, headers and body for every refused credential and
/// every private or missing path, on the management API and on ecosystem
/// routes alike (never in a repository type's shape).
pub fn unauthorized_response() -> Response {
    let e = unauthorized();
    let mut resp = (StatusCode::UNAUTHORIZED, axum::Json(&e)).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static(CHALLENGE),
    );
    h.insert(
        eco::ERROR_HEADER,
        HeaderValue::from_static("auth.unauthorized"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub fn not_found(kind: &str) -> Error {
    Error::new(RegistryCode::RequestNotFound, format!("no such {kind}"))
        .with_detail(serde_json::json!({ "kind": kind }))
}

/// The caller of a request (AD-46, AD-51): anonymous without credentials,
/// else the credential's caller (`Authorization`, or else the session
/// cookie); a malformed, unknown, expired or revoked one is the identical
/// `401`.
pub async fn caller(state: &AppState, headers: &HeaderMap) -> Result<Caller, Error> {
    let value = headers
        .get(header::AUTHORIZATION)
        .map(HeaderValue::as_bytes);
    state
        .auth
        .resolve_request(value, session_cookie(headers), state.clock.now())
        .await
}

/// The caller, who must hold `action` on `target`.
pub async fn require(
    state: &AppState,
    headers: &HeaderMap,
    action: Action,
    target: &Target<'_>,
) -> Result<Caller, Error> {
    let c = caller(state, headers).await?;
    c.require(action, target)?;
    Ok(c)
}

async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(axum::extract::State(state): axum::extract::State<State>) -> Response {
    // As a request is answered: a node whose last look is old looks again.
    let looked = tokio::time::timeout(std::time::Duration::from_secs(2), state.fleet.admit());
    let ((store, blobs), looked) = tokio::join!(state.readiness(), looked);
    let word = |ok: bool| if ok { "ok" } else { "error" };
    let fleet = match looked {
        Ok(Ok(())) => "ok",
        Ok(Err(registry_store::StoreError::SchemaTooNew { .. })) => "fenced",
        Ok(Err(_)) | Err(_) => "stale",
    };
    let status = if store && blobs && fleet == "ok" {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let mut body = serde_json::json!({ "store": word(store), "blobs": word(blobs) });
    if fleet != "ok" {
        body["fleet"] = serde_json::json!(fleet);
    }
    (status, axum::Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::origin_of;

    #[test]
    fn origins_are_serialised_as_browsers_send_them() {
        assert_eq!(origin_of("http://127.0.0.1:8470"), "http://127.0.0.1:8470");
        assert_eq!(
            origin_of("https://Registry.Example.com:443/base/"),
            "https://registry.example.com"
        );
        assert_eq!(origin_of("http://r.example:80"), "http://r.example");
        assert_eq!(
            origin_of("https://r.example:8443/x"),
            "https://r.example:8443"
        );
        assert_eq!(origin_of("http://[::1]:80/"), "http://[::1]");
        assert_eq!(
            origin_of("https://ops:pw@R.example:443/"),
            "https://r.example"
        );
    }

    /// Gap G2: the window counts per source and resets each minute.
    #[test]
    fn the_exchange_limit_counts_per_source_and_minute() {
        let l = super::ExchangeLimit::new(2);
        let t = 120_000 + 15_000;
        assert_eq!(l.check("192.0.2.1", t), None);
        assert_eq!(l.check("192.0.2.1", t + 1), None);
        assert_eq!(
            l.check("192.0.2.1", t + 2),
            Some(45),
            "seconds to the next minute"
        );
        assert_eq!(l.check("192.0.2.2", t + 3), None, "another address");
        assert_eq!(l.check("192.0.2.1", 180_000), None, "a new minute");
        assert_eq!(l.check("192.0.2.1", 239_999), None);
        assert_eq!(l.check("192.0.2.1", 239_999), Some(1), "at least 1 s");
    }

    /// Review F6: an IPv6 /64 is one source, and the tracked sources are
    /// bounded: a new one past the bound waits for the next minute.
    #[test]
    fn the_exchange_limit_is_bounded() {
        let l = super::ExchangeLimit::new(1);
        assert_eq!(l.check("2001:db8:1:2::1", 0), None);
        assert!(l.check("2001:db8:1:2:ffff::9", 1).is_some(), "same /64");
        assert_eq!(l.check("2001:db8:1:3::1", 2), None, "another /64");
        assert_eq!(l.check("::ffff:192.0.2.9", 3), None);
        assert!(l.check("192.0.2.9", 4).is_some(), "a mapped IPv4 address");
        let l = super::ExchangeLimit::new(5);
        for i in 0..super::ExchangeLimit::MAX_SOURCES {
            assert_eq!(
                l.check(&format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255), 0),
                None
            );
        }
        assert!(l.check("192.0.2.1", 1).is_some(), "full this minute");
        assert_eq!(
            l.check("10.0.0.0", 2),
            None,
            "a tracked source still counts"
        );
        assert_eq!(
            l.windows.lock().unwrap().len(),
            super::ExchangeLimit::MAX_SOURCES
        );
        assert_eq!(l.check("192.0.2.1", 60_000), None, "the next minute");
        assert_eq!(l.windows.lock().unwrap().len(), 1);
    }
}

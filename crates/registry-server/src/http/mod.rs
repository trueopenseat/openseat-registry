//! The HTTP edge (spine AD-14): health, the management API under
//! `/api/v1`, and ecosystem routes under `/{org}/{repo}/…`. No business
//! logic: handlers call the domain services. Every error is the one
//! envelope (management API) or the repository type's native shape with
//! `X-OpenSeat-Error` (ecosystem routes).

mod api;
mod blobs;
mod eco;
mod identity;
mod jobs;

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
        .fallback(eco::handle)
        .with_state(state)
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
        RegistryCode::ProxyFirstFetchPending => Some(pending.unwrap_or(5)),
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

/// The caller of a request (AD-46): anonymous without credentials, else
/// the credential's caller; a malformed, unknown, expired or revoked one
/// is the identical `401`.
pub async fn caller(state: &AppState, headers: &HeaderMap) -> Result<Caller, Error> {
    let value = headers
        .get(header::AUTHORIZATION)
        .map(HeaderValue::as_bytes);
    state.auth.resolve(value, state.clock.now()).await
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
    let (store, blobs) = state.readiness().await;
    let word = |ok: bool| if ok { "ok" } else { "error" };
    let status = if store && blobs {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        axum::Json(serde_json::json!({ "store": word(store), "blobs": word(blobs) })),
    )
        .into_response()
}

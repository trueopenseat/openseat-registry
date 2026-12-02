//! The HTTP edge (spine AD-14): health, the management API under
//! `/api/v1`, and ecosystem routes under `/{org}/{repo}/…`. No business
//! logic: handlers call the domain services. Every error is the one
//! envelope (management API) or the repository type's native shape with
//! `X-OpenSeat-Error` (ecosystem routes).

mod api;
mod blobs;
mod eco;
mod jobs;

use crate::app::AppState;
use axum::Router;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use registry_store::BootstrapRepo;
use registry_types::{Error, Principal, RegistryCode};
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
        let status = status_of(&self.0);
        if status.is_server_error() {
            tracing::warn!(code = %self.0.code, message = %self.0.message, "request failed");
        }
        let mut resp = (status, axum::Json(&self.0)).into_response();
        retry_after(&mut resp, &self.0, None);
        if self.0.code == RegistryCode::AuthUnauthorized {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(CHALLENGE),
            );
        }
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

pub fn unauthorized() -> Error {
    Error::new(
        RegistryCode::AuthUnauthorized,
        "this needs a valid credential",
    )
}

pub fn not_found(kind: &str) -> Error {
    Error::new(RegistryCode::RequestNotFound, format!("no such {kind}"))
        .with_detail(serde_json::json!({ "kind": kind }))
}

/// The caller: anonymous without credentials, the bootstrap admin with its
/// token; any other credential is refused (`401`).
pub async fn principal(state: &AppState, headers: &HeaderMap) -> Result<Principal, Error> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(Principal::anonymous());
    };
    let token = value
        .to_str()
        .ok()
        .and_then(bearer_token)
        .ok_or_else(unauthorized)?;
    match state
        .store
        .bootstrap_admin_by_hash(&crate::bootstrap::token_hash(token))
        .await?
    {
        Some(_) => Ok(Principal::bootstrap_admin()),
        None => Err(unauthorized()),
    }
}

/// The token of a `Bearer` credential; the scheme name is matched without
/// regard to case (RFC 9110 §11.1).
fn bearer_token(value: &str) -> Option<&str> {
    let (scheme, rest) = value.trim_start().split_once(' ')?;
    let token = rest.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// The caller, who must be the admin.
pub async fn admin(state: &AppState, headers: &HeaderMap) -> Result<Principal, Error> {
    let p = principal(state, headers).await?;
    if p.is_admin() {
        Ok(p)
    } else {
        Err(unauthorized())
    }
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

#[cfg(test)]
mod tests {
    use super::bearer_token;

    #[test]
    fn the_bearer_scheme_is_matched_without_regard_to_case() {
        for v in [
            "Bearer osr_x",
            "bearer osr_x",
            "BEARER  osr_x ",
            "beArEr osr_x",
        ] {
            assert_eq!(bearer_token(v), Some("osr_x"), "{v}");
        }
        for v in [
            "Basic osr_x",
            "Bearer",
            "Bearer ",
            "Bearerosr_x",
            "Token osr_x",
        ] {
            assert_eq!(bearer_token(v), None, "{v}");
        }
    }
}

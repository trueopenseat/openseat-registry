//! The HTTP edge (spine AD-14): health, the management API under
//! `/api/v1`, and ecosystem routes under `/{org}/{repo}/…`. No business
//! logic: handlers call the domain services. Every error is the one
//! envelope (management API) or the repository type's native shape with
//! `X-OpenSeat-Error` (ecosystem routes).

mod api;
mod eco;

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
        .nest("/api/v1", api::router())
        .fallback(eco::handle)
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
        if self.0.code == RegistryCode::AuthUnauthorized {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(CHALLENGE),
            );
        }
        resp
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
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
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

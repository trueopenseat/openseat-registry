//! `/api/v1/jobs/*` (job-lease.yaml): long-poll lease, heartbeat, result,
//! for external workers (E03 adapters, E06 runners). In E01 the caller
//! authenticates with the bootstrap admin token (AD-43); E02 adds worker
//! tokens and `(jobs:lease, pool/<name>)` grants.

use super::{ApiError, State, admin};
use axum::body::Bytes;
use axum::extract::{Path, State as St};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use registry_types::{Error, RegistryCode};
use registry_worker_kit::{JobResult, LeaseClient, LeaseRequest};
use serde::Deserialize;
use serde_json::json;

type ApiResult = Result<Response, ApiError>;

fn body<T: serde::de::DeserializeOwned>(raw: &Bytes) -> Result<T, Error> {
    let mut de = serde_json::Deserializer::from_slice(raw);
    serde_path_to_error::deserialize(&mut de).map_err(|e| {
        Error::new(
            RegistryCode::RequestInvalid,
            "the request body is not valid",
        )
        .with_detail(json!({ "field": e.path().to_string(), "problem": e.inner().to_string() }))
    })
}

pub(super) async fn lease(St(state): St<State>, headers: HeaderMap, raw: Bytes) -> ApiResult {
    admin(&state, &headers).await?;
    let req: LeaseRequest = body(&raw)?;
    let jobs = state.lease.lease(req).await?;
    Ok((StatusCode::OK, axum::Json(json!({ "jobs": jobs }))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Beat {
    fencing: i64,
}

pub(super) async fn heartbeat(
    St(state): St<State>,
    headers: HeaderMap,
    Path(id): Path<String>,
    raw: Bytes,
) -> ApiResult {
    admin(&state, &headers).await?;
    let b: Beat = body(&raw)?;
    let h = state.lease.heartbeat(&id, b.fencing).await?;
    Ok((StatusCode::OK, axum::Json(h)).into_response())
}

pub(super) async fn result(
    St(state): St<State>,
    headers: HeaderMap,
    Path(id): Path<String>,
    raw: Bytes,
) -> ApiResult {
    admin(&state, &headers).await?;
    let r: JobResult = body(&raw)?;
    let status = state.lease.result(&id, r).await?;
    Ok((StatusCode::OK, axum::Json(json!({ "status": status }))).into_response())
}

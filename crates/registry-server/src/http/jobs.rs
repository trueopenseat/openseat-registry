//! `/api/v1/jobs/*` (job-lease.yaml): long-poll lease, heartbeat, result,
//! for external workers (E03 adapters, E06 runners). A worker token
//! granted `(jobs:lease, pool/<name>)` sees only its pools' jobs, and
//! posts a scan job's result only with `(jobs:lease, scanner/<adapter>)`
//! for its adapter (story 3.3 review F11), and leases only those
//! adapters' scan jobs (story 3.4); the
//! bootstrap admin and `admin` on `*` see every job (E02 AD-56). Any other
//! caller is refused: `401` without a valid credential, else `403`.

use super::{ApiError, State, caller};
use crate::lease::Pools;
use axum::body::Bytes;
use axum::extract::{Path, State as St};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use registry_auth::caller::forbidden;
use registry_auth::{Action, Target};
use registry_types::{Error, RegistryCode};
use registry_worker_kit::{JobResult, LeaseRequest};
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

/// The pools the caller may lease from, or why it may not lease.
fn pools_of(c: &registry_auth::Caller) -> Result<Pools, Error> {
    if c.is_anonymous() {
        return Err(super::unauthorized());
    }
    match c.lease_pools() {
        Some(p) if p.is_empty() => Err(forbidden(Action::JobsLease, &Target::Pool("*"))),
        p => Ok(p),
    }
}

pub(super) async fn lease(St(state): St<State>, headers: HeaderMap, raw: Bytes) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let pools = pools_of(&c)?;
    let mut req: LeaseRequest = body(&raw)?;
    // A worker leases scan jobs only of the adapters it answers for
    // (`(jobs:lease, scanner/<name>)`; story 3.4): a capability
    // `adapter:<name>` it holds no grant for is dropped, so a push bridge
    // or adapter never takes a job whose result it could not post.
    // Review F19 (decided 2026-12-04): when every `adapter:` capability
    // it asked for is dropped the worker is refused (403, naming the
    // first), never left to starve on `[]`; each one dropped while others
    // remain is logged.
    if let Some(scanners) = c.lease_scanners() {
        let (kept, dropped) = granted(req.capabilities, &scanners);
        let asked = dropped.len() + kept.iter().filter(|c| c.starts_with("adapter:")).count();
        if asked > 0 && asked == dropped.len() {
            let name = dropped[0].strip_prefix("adapter:").unwrap_or_default();
            return Err(forbidden(Action::JobsLease, &Target::Scanner(name)).into());
        }
        for cap in &dropped {
            tracing::warn!(
                worker = %req.worker,
                capability = %cap,
                "a lease capability was dropped: the token holds no scanner/<adapter> grant for it"
            );
        }
        req.capabilities = kept;
    }
    let jobs = state.lease.lease_in(req, pools).await?;
    Ok((StatusCode::OK, axum::Json(json!({ "jobs": jobs }))).into_response())
}

/// The lease capabilities kept for a caller granted `scanners` (every
/// `adapter:<name>` it holds `scanner/<name>` for, and every capability
/// that names no adapter: E06 runners' own), and those dropped.
fn granted(capabilities: Vec<String>, scanners: &[String]) -> (Vec<String>, Vec<String>) {
    capabilities.into_iter().partition(|cap| {
        cap.strip_prefix("adapter:")
            .is_none_or(|name| scanners.iter().any(|s| s == name))
    })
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
    let c = caller(&state, &headers).await?;
    let pools = pools_of(&c)?;
    let b: Beat = body(&raw)?;
    let h = state
        .lease
        .heartbeat_for(&id, b.fencing, &pools, &c.lease_scanners())
        .await?;
    Ok((StatusCode::OK, axum::Json(h)).into_response())
}

pub(super) async fn result(
    St(state): St<State>,
    headers: HeaderMap,
    Path(id): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let pools = pools_of(&c)?;
    let r: JobResult = body(&raw)?;
    let status = state
        .lease
        .result_in(&id, r, &pools, &c.lease_scanners())
        .await?;
    Ok((StatusCode::OK, axum::Json(json!({ "status": status }))).into_response())
}

/// `PUT /jobs/{id}/outputs?fencing=N` (E06 build-job.yaml): a build job's
/// binary or log, streamed to the blob store while the caller holds the
/// job's lease; `201 {digest, size}`.
pub(super) async fn output(
    St(state): St<State>,
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
    body: axum::body::Body,
) -> ApiResult {
    use futures_util::StreamExt;
    let c = caller(&state, &headers).await?;
    let pools = pools_of(&c)?;
    let fencing = query
        .as_deref()
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("fencing=")))
        .and_then(|f| f.parse::<i64>().ok())
        .ok_or_else(|| {
            Error::new(RegistryCode::RequestInvalid, "the request is not valid").with_detail(
                json!({ "field": "fencing", "problem": "the lease's fencing number is required" }),
            )
        })?;
    let stream = body
        .into_data_stream()
        .map(|c| c.map_err(std::io::Error::other))
        .boxed();
    let out = state
        .lease
        .put_output_in(&id, fencing, &pools, stream)
        .await?;
    Ok((StatusCode::CREATED, axum::Json(out)).into_response())
}

#[cfg(test)]
mod tests {
    use super::granted;

    /// Review G11: adapter capabilities need their grant, even with none
    /// granted at all; other capabilities are kept.
    #[test]
    fn only_granted_adapters_are_leased() {
        let caps = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            granted(caps(&["adapter:a", "adapter:b", "os:linux"]), &caps(&["a"])),
            (caps(&["adapter:a", "os:linux"]), caps(&["adapter:b"]))
        );
        assert_eq!(
            granted(caps(&["adapter:a", "os:linux"]), &[]),
            (caps(&["os:linux"]), caps(&["adapter:a"]))
        );
    }
}

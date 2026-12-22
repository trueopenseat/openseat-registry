//! The bulk advisory API (E08 story 8.3; host-api-v1 `json_api`
//! `advisories`): a type's `POST` route of that name answers npm's
//! `/-/npm/v1/security/advisories/bulk` from the recorded OSV verdicts of
//! the files the view lists (registry-repo `advisories`). A read: the
//! repository's read gate applies, and the answer never varies by caller.
//!
//! Bounded (story 8.3 code review F163, F164): the body within
//! `limits.max_audit_body`, decoded and parsed off the async runtime, at
//! most `limits.max_concurrent_audits` answered at once, and each request
//! within `limits.audit_timeout` (its wait for a permit included), past
//! which it is `503 request.busy` with `Retry-After`.

use super::State;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt as _;
use registry_repo::advisories;
use registry_repo::views::View;
use registry_store::Repository;
use registry_types::{Error, RegistryCode, Visibility};
use serde_json::json;

/// Answers one bulk request; `base` is the view's path (`/{org}/{repo}`
/// or `/{org}/{repo}@{date}`).
pub(super) async fn answer(
    state: &State,
    r: &Repository,
    view: &View,
    base: &str,
    req: Request,
) -> Result<Response, Error> {
    let timeout = state.config.limits.audit_timeout.0;
    let answer = tokio::time::timeout(timeout, bounded(state, r, view, base, req))
        .await
        .map_err(|_| {
            Error::new(
                RegistryCode::RequestBusy,
                "the audit did not finish in time; retry shortly",
            )
            .with_detail(json!({
                "limit": state.config.limits.max_concurrent_audits,
                "retry_after": registry_repo::UPLOAD_RETRY_AFTER_SECS,
                "timeout_ms": u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            }))
        })??;
    // As search: a private repository's answer is never kept by a
    // shared cache.
    let cache = if r.visibility == Visibility::Public {
        "no-cache"
    } else {
        "private, no-cache"
    };
    let mut resp = (
        StatusCode::OK,
        [(header::CACHE_CONTROL, cache)],
        axum::Json(&answer.body),
    )
        .into_response();
    // npm prints `npm-notice` as a notice (npm-registry-fetch).
    if let Some(n) = answer.notice()
        && let Ok(v) = header::HeaderValue::from_str(&n)
    {
        resp.headers_mut().insert("npm-notice", v);
    }
    Ok(resp)
}

/// The answer, within the request limits and a permit.
async fn bounded(
    state: &State,
    r: &Repository,
    view: &View,
    base: &str,
    req: Request,
) -> Result<advisories::Answer, Error> {
    let limits = state.config.limits.audit();
    let encoding = req
        .headers()
        .get(header::CONTENT_ENCODING)
        .map(|v| v.to_str().unwrap_or("?").to_owned());
    let body = body_within(req, limits.max_body).await?;
    let _permit = state
        .audit_permits
        .acquire()
        .await
        .map_err(|_| Error::new(RegistryCode::RequestBusy, "audits are not answered now"))?;
    let request = tokio::task::spawn_blocking(move || {
        advisories::parse_request(&body, encoding.as_deref(), limits)
    })
    .await
    .map_err(|e| {
        Error::new(
            RegistryCode::RequestBusy,
            format!("reading the audit request stopped: {e}"),
        )
    })??;
    let root = format!("{}{base}", state.repos.public_url().trim_end_matches('/'));
    let url = move |name: &str| format!("{root}/{name}");
    state.repos.advisories_view(r, view, &request, &url).await
}

/// The body, at most `limit` bytes: more is `413 request.too_large`; a
/// body that cannot be read to its end (the client went away, a transport
/// error) is `400 request.invalid` (code review 8.3 F180).
async fn body_within(req: Request, limit: usize) -> Result<bytes::Bytes, Error> {
    let mut stream = req.into_body().into_data_stream();
    let mut out = bytes::BytesMut::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| {
            Error::new(
                RegistryCode::RequestInvalid,
                "the audit request's body could not be read",
            )
            .with_detail(json!({ "field": "body", "problem": "not read to its end" }))
        })?;
        if out.len().saturating_add(chunk.len()) > limit {
            return Err(Error::new(
                RegistryCode::RequestTooLarge,
                "the audit request is too large",
            )
            .with_detail(json!({ "limit": limit })));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(chunks: Vec<Result<&'static [u8], std::io::Error>>) -> Request {
        let stream = futures_util::stream::iter(
            chunks.into_iter().map(|c| c.map(bytes::Bytes::from_static)),
        );
        Request::new(axum::body::Body::from_stream(stream))
    }

    /// Code review 8.3 F180: only a body past the limit is too large; one
    /// that cannot be read to its end is a bad request.
    #[tokio::test]
    async fn body_errors_are_not_too_large() {
        let r = body_within(request(vec![Ok(b"{\"a\":"), Ok(b"[]}")]), 16).await;
        assert_eq!(r.unwrap(), bytes::Bytes::from_static(b"{\"a\":[]}"));
        let r = body_within(request(vec![Ok(b"0123456789"), Ok(b"0123456789")]), 16).await;
        assert_eq!(r.unwrap_err().code, RegistryCode::RequestTooLarge);
        let r = body_within(
            request(vec![
                Ok(b"{\"a\":"),
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "reset",
                )),
            ]),
            16,
        )
        .await;
        assert_eq!(r.unwrap_err().code, RegistryCode::RequestInvalid);
    }
}

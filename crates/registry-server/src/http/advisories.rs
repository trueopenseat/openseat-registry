//! The bulk advisory API (E08 story 8.3; host-api-v1 `json_api`
//! `advisories`): a type's `POST` route of that name answers npm's
//! `/-/npm/v1/security/advisories/bulk` from the recorded OSV verdicts of
//! the files the view lists (registry-repo `advisories`). A read: the
//! repository's read gate applies, and the answer never varies by caller.

use super::State;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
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
    let encoding = req
        .headers()
        .get(header::CONTENT_ENCODING)
        .map(|v| v.to_str().unwrap_or("?").to_owned());
    let body = axum::body::to_bytes(req.into_body(), advisories::MAX_BODY)
        .await
        .map_err(|_| {
            Error::new(
                RegistryCode::RequestTooLarge,
                "the audit request is too large",
            )
            .with_detail(json!({ "limit": advisories::MAX_BODY }))
        })?;
    let request = advisories::parse_request(&body, encoding.as_deref())?;
    let root = format!("{}{base}", state.repos.public_url().trim_end_matches('/'));
    let url = move |name: &str| format!("{root}/{name}");
    let answer = state.repos.advisories_view(r, view, &request, &url).await?;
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

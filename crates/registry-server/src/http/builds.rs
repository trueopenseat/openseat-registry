//! E06 story 6.3 (R7, R8): the build coverage report and the triage of
//! failed builds, admin only (`admin` on the installation).
//!
//! - `GET /builds/coverage`: per enabled target and R minor, the share of
//!   the imported snapshot's top N plus closure with a binary, and why each
//!   other package has none; `?format=markdown` is the dated RC-evidence
//!   export.
//! - `GET /builds/failures` (`target`, `class`, `state`, `superseded`,
//!   `limit`, `cursor`), `GET /builds/failures/{id}`: failed builds with
//!   their class and triage state.
//! - `POST /builds/failures/{id}/triage` `{note}`: triaged with a note,
//!   audited (`build.failure_triaged`).

use super::api::{ApiResult, body, invalid, json_response};
use super::{State, not_found, require};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State as St};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use registry_auth::{Action, Target};
use registry_build::failure::{Class, TriageRefused};
use registry_types::Error;
use registry_types::id::JobId;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;

pub fn router() -> Router<State> {
    Router::new()
        .route("/builds/coverage", get(coverage))
        .route("/builds/failures", get(list_failures))
        .route("/builds/failures/{id}", get(get_failure))
        .route("/builds/failures/{id}/triage", post(triage))
}

fn failure_id(text: &str) -> Result<JobId, Error> {
    text.parse().map_err(|_| not_found("build failure"))
}

async fn coverage(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let markdown = match q.get("format").map(String::as_str) {
        None | Some("json") => false,
        Some("markdown") => true,
        Some(_) => return Err(invalid("format", "json or markdown").into()),
    };
    let Some(report) = state.builds.coverage().await? else {
        return Err(not_found("coverage snapshot (`[build.coverage]`)").into());
    };
    if !markdown {
        return Ok(json_response(StatusCode::OK, report.to_json()));
    }
    let name = format!(
        "build-coverage-{}-ranking-{}.md",
        registry_types::time::utc_date(report.generated_at),
        report.date
    );
    let mut resp = (StatusCode::OK, report.evidence_markdown()).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/markdown; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}

async fn list_failures(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let limit = match q.get("limit") {
        None => 100,
        Some(l) => l
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=1000).contains(n))
            .ok_or_else(|| invalid("limit", "1 to 1000"))?,
    };
    let class = q
        .get("class")
        .map(|c| {
            Class::parse(c).ok_or_else(|| {
                invalid(
                    "class",
                    "system_requirement, compile, dependency_blocked, timeout or infrastructure",
                )
            })
        })
        .transpose()?;
    let triaged = match q.get("state").map(String::as_str) {
        None => None,
        Some("untriaged") => Some(false),
        Some("triaged") => Some(true),
        Some(_) => return Err(invalid("state", "untriaged or triaged").into()),
    };
    // Story 6.3 review F428: the failures of superseded versions (left out
    // of the shares) listed apart.
    let superseded = match q.get("superseded").map(String::as_str) {
        None => None,
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(_) => return Err(invalid("superseded", "true or false").into()),
    };
    let after = q.get("cursor").cloned().unwrap_or_default();
    let mut all = state
        .builds
        .failures(q.get("target").map(String::as_str))
        .await?;
    all.retain(|f| {
        class.is_none_or(|c| f.class == c)
            && triaged.is_none_or(|t| f.triaged() == t)
            && superseded.is_none_or(|s| f.superseded == s)
            && f.id.to_string() > after
    });
    all.sort_by_key(|f| f.id.to_string());
    let more = all.len() > limit;
    all.truncate(limit);
    let next = if more {
        all.last().map(|f| f.id.to_string())
    } else {
        None
    };
    let items: Vec<_> = all.iter().map(|f| f.to_json()).collect();
    Ok(json_response(
        StatusCode::OK,
        json!({ "items": items, "next_cursor": next }),
    ))
}

async fn get_failure(
    St(state): St<State>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let f = state
        .builds
        .failure(failure_id(&id)?)
        .await?
        .ok_or_else(|| not_found("build failure"))?;
    Ok(json_response(StatusCode::OK, f.to_json()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TriageReq {
    note: String,
}

async fn triage(
    St(state): St<State>,
    headers: HeaderMap,
    Path(id): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let c = require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let req: TriageReq = body(&raw)?;
    let id = failure_id(&id)?;
    match state.builds.triage(&c.principal, id, &req.note).await {
        Ok(f) => Ok(json_response(StatusCode::OK, f.to_json())),
        Err(TriageRefused::NotFound) => Err(not_found("build failure").into()),
        Err(TriageRefused::Note(problem)) => Err(invalid("note", problem).into()),
        Err(TriageRefused::Error(e)) => Err(e.into()),
    }
}

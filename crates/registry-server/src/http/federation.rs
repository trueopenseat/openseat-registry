//! Federation rules under `/api/v1/federation-rules` (api-v1 E02 copy:
//! `listFederationRules`, `createFederationRule`, `getFederationRule`,
//! `updateFederationRule`, `deleteFederationRule`; arch-epic-e02 AD-54).
//! Validation and storage live in `registry_auth::federation`.

use super::{ApiError, State, caller};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State as St};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use registry_auth::federation::format_ttl;
use registry_store::{FederationRule, OrgRepo};
use registry_types::time::rfc3339;
use registry_types::{Error, RegistryCode};
use serde_json::{Value, json};
use std::collections::HashMap;

type ApiResult = Result<Response, ApiError>;

pub fn router() -> Router<State> {
    Router::new()
        .route("/federation-rules", get(list).post(create))
        .route(
            "/federation-rules/{rule_id}",
            get(get_rule).patch(update).delete(delete),
        )
}

fn json_body(raw: &Bytes) -> Result<Value, Error> {
    serde_json::from_slice(raw).map_err(|e| {
        Error::new(
            RegistryCode::RequestInvalid,
            "the request body is not valid",
        )
        .with_detail(json!({ "field": "body", "problem": e.to_string() }))
    })
}

async fn org_name(state: &State, r: &FederationRule) -> Result<Option<String>, Error> {
    Ok(match r.scope_org_id {
        None => None,
        Some(id) => state.store.org(id).await?.map(|o| o.name),
    })
}

/// A rule as the API shows it (api-v1 `FederationRule`).
async fn rule_json(state: &State, r: &FederationRule) -> Result<Value, Error> {
    Ok(json!({
        "id": r.id.to_string(),
        "created_at": rfc3339(r.created_at),
        "updated_at": rfc3339(r.updated_at),
        "revision": r.revision,
        "name": r.name,
        "kind": r.kind,
        "issuer": r.issuer,
        "audience": r.audience,
        "matchers": r.matchers,
        "grants": r.grants,
        "max_ttl": format_ttl(r.max_ttl_ms),
        "org": org_name(state, r).await?,
        "priority": r.priority,
        "enabled": r.enabled,
        "created_by": { "kind": r.created_by_kind, "id": r.created_by_id },
        "jwks_checked_at": rfc3339(r.jwks_checked_at),
    }))
}

async fn list(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let kind = q.get("kind").map(String::as_str);
    if kind.is_some_and(|k| k != "ci" && k != "hub") {
        return Err(ApiError(
            Error::new(RegistryCode::RequestInvalid, "the request is not valid")
                .with_detail(json!({ "field": "kind", "problem": "ci or hub" })),
        ));
    }
    let org = match q.get("org") {
        None => None,
        Some(name) => match state.store.org_by_name(name).await? {
            Some(o) => Some(o.id),
            // No such organisation: no rule is scoped to it.
            None => return Ok((StatusCode::OK, axum::Json(json!({ "items": [] }))).into_response()),
        },
    };
    let rules = state.federation.list(&c, kind, org).await?;
    let mut items = Vec::with_capacity(rules.len());
    for r in &rules {
        items.push(rule_json(&state, r).await?);
    }
    Ok((StatusCode::OK, axum::Json(json!({ "items": items }))).into_response())
}

async fn create(St(state): St<State>, headers: HeaderMap, raw: Bytes) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let body = json_body(&raw)?;
    let r = state
        .federation
        .create(&c, &body, state.clock.now())
        .await?;
    Ok((
        StatusCode::CREATED,
        axum::Json(rule_json(&state, &r).await?),
    )
        .into_response())
}

async fn get_rule(St(state): St<State>, headers: HeaderMap, Path(id): Path<String>) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let r = state.federation.get(&c, &id).await?;
    Ok((StatusCode::OK, axum::Json(rule_json(&state, &r).await?)).into_response())
}

async fn update(
    St(state): St<State>,
    headers: HeaderMap,
    Path(id): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let body = json_body(&raw)?;
    let old = state.federation.get(&c, &id).await?;
    let org = org_name(&state, &old).await?;
    let r = state
        .federation
        .update(&c, &id, &body, state.clock.now(), org.as_deref())
        .await?;
    Ok((StatusCode::OK, axum::Json(rule_json(&state, &r).await?)).into_response())
}

async fn delete(St(state): St<State>, headers: HeaderMap, Path(id): Path<String>) -> ApiResult {
    let c = caller(&state, &headers).await?;
    state.federation.delete(&c, &id, state.clock.now()).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

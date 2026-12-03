//! E03 story 3.3 routes of `/api/v1` (api-v1.openapi.yaml E03 copy):
//! adapters and their announced epochs, a decision's manual rescan, and
//! repository exemptions (AD-62, AD-65, AD-67).

use super::api::{
    ApiResult, decision_json, find_decision, find_repo, invalid, json_response, repo_target,
};
use super::{State, caller, not_found};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State as St};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use registry_auth::caller::forbidden;
use registry_auth::{Action, Target};
use registry_lifecycle::NewExemption;
use registry_store::{Exemption, LifecycleRepo, TrustRepo};
use registry_types::id::RowId;
use registry_types::time::rfc3339;
use registry_types::{Digest, Error, RegistryCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;

pub fn router() -> Router<State> {
    Router::new()
        .route("/scanners", get(list_scanners))
        .route("/scanners/{name}/state", put(announce))
        .route("/decisions/{id}/rescan", post(rescan))
        .route(
            "/orgs/{org}/repos/{repo}/exemptions",
            get(list_exemptions).post(grant),
        )
        .route(
            "/orgs/{org}/repos/{repo}/exemptions/{id}",
            axum::routing::delete(revoke),
        )
}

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

pub(super) fn exemption_json(e: &Exemption) -> Value {
    json!({
        "id": e.id.to_string(),
        "repo_id": e.repo_id.to_string(),
        "digest": e.digest.to_string(),
        "finding": e.finding_id,
        "adapter": e.adapter,
        "finding_kind": e.finding_kind,
        "reason": e.reason,
        "expires_at": rfc3339(e.expires_at),
        "approver": { "kind": e.approver_kind, "id": e.approver_id },
        "state": e.state,
        "created_at": rfc3339(e.created_at),
        "ended_at": e.ended_at.map(rfc3339),
        "ended_by": e.ended_by_kind.as_ref().map(|k| json!({ "kind": k, "id": e.ended_by_id })),
    })
}

/// `GET /scanners`: registrations, announced state and recent rescan
/// runs. Needs `admin` on `*`.
async fn list_scanners(St(state): St<State>, headers: HeaderMap) -> ApiResult {
    let c = caller(&state, &headers).await?;
    c.require(Action::Admin, &Target::Installation)?;
    let states: HashMap<String, registry_store::ScannerState> = state
        .store
        .scanner_states()
        .await?
        .into_iter()
        .map(|s| (s.name.clone(), s))
        .collect();
    let runs = state.store.rescan_runs(100).await?;
    let mut items = Vec::new();
    for s in state.lifecycle().scanners() {
        let embedded = state
            .config
            .scanners
            .get(&s.name)
            .is_some_and(|c| c.embedded);
        let st = states.get(&s.name);
        let open: Vec<Value> = runs
            .iter()
            .filter(|r| r.adapter == s.name)
            .map(|r| {
                json!({
                    "id": r.id.to_string(),
                    "version": r.adapter_version,
                    "db_epoch": r.db_epoch,
                    "state": r.state,
                    "enqueued": r.enqueued,
                    "created_at": rfc3339(r.created_at),
                    "finished_at": r.finished_at.map(rfc3339),
                })
            })
            .collect();
        items.push(json!({
            "name": s.name,
            "required": s.required,
            "media_types": s.media_types,
            "timeout_ms": s.timeout_ms,
            "egress": s.egress.as_str(),
            "egress_hosts": s.egress_hosts,
            "pool": s.pool,
            "embedded": embedded,
            "rescan": s.rescan,
            "state": st.map(|x| json!({
                "version": x.version,
                "db_epoch": x.db_epoch,
                "announced_at": rfc3339(x.announced_at),
            })),
            "rescan_runs": open,
        }));
    }
    Ok(json_response(StatusCode::OK, json!({ "items": items })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Announce {
    version: String,
    db_epoch: String,
}

/// `PUT /scanners/{name}/state` (AD-62): needs `jobs:lease` on the
/// adapter's pool and on `scanner/<name>` (its worker token; story 3.3
/// review F11) or `admin` on `*`.
async fn announce(
    St(state): St<State>,
    headers: HeaderMap,
    Path(name): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized().into());
    }
    let Some(reg) = state.lifecycle().scanner(&name).cloned() else {
        // The same answer for an unknown adapter to a caller who may not
        // announce any (no oracle) as for one who may.
        if c.lease_pools().is_some_and(|p| p.is_empty()) {
            return Err(forbidden(Action::JobsLease, &Target::Pool("*")).into());
        }
        return Err(not_found("scanner").into());
    };
    match c.lease_pools() {
        None => {}
        Some(p) if p.contains(&reg.pool) => {}
        Some(_) => return Err(forbidden(Action::JobsLease, &Target::Pool(&reg.pool)).into()),
    }
    // And the adapter itself: a worker of a pool several adapters share
    // announces only the one its token answers for (story 3.3 review F11).
    match c.lease_scanners() {
        None => {}
        Some(s) if s.contains(&name) => {}
        Some(_) => return Err(forbidden(Action::JobsLease, &Target::Scanner(&name)).into()),
    }
    let a: Announce = body(&raw)?;
    // Bounded like the epoch: both go into scanner_state, rescan runs,
    // job keys and events (story 3.3 review F15).
    if a.version.is_empty() || a.version.chars().count() > 200 {
        return Err(invalid("version", "1 to 200 characters").into());
    }
    if a.db_epoch.is_empty() || a.db_epoch.chars().count() > 200 {
        return Err(invalid("db_epoch", "1 to 200 characters").into());
    }
    let (changed, run) = state
        .lifecycle()
        .announce(&c.principal, &name, &a.version, &a.db_epoch)
        .await?;
    Ok(json_response(
        StatusCode::OK,
        json!({ "changed": changed, "rescan_run": run.map(|r| r.to_string()) }),
    ))
}

/// `POST /decisions/{id}/rescan`: needs `admin` on the repository.
async fn rescan(St(state): St<State>, headers: HeaderMap, Path(id): Path<String>) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let d = find_decision(&state, &c, &id, Action::Admin).await?;
    let jobs = state.lifecycle().rescan(d.id).await?;
    Ok(json_response(
        StatusCode::ACCEPTED,
        json!({ "jobs": jobs.iter().map(ToString::to_string).collect::<Vec<_>>() }),
    ))
}

/// The repository, for a caller who must administer it (a package
/// maintainer gets `403 auth.forbidden`).
async fn admin_repo(
    state: &State,
    headers: &HeaderMap,
    org: &str,
    repo: &str,
) -> Result<(registry_auth::Caller, registry_store::Repository), Error> {
    let c = caller(state, headers).await?;
    let (o, r) = find_repo(state, &c, org, repo).await?;
    c.require(Action::Admin, &repo_target(&o, &r))?;
    Ok((c, r))
}

async fn list_exemptions(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let (_, r) = admin_repo(&state, &headers, &org, &repo).await?;
    let st = match q.get("state").map(String::as_str) {
        None => None,
        Some(s @ ("active" | "expired" | "revoked")) => Some(s),
        Some(_) => return Err(invalid("state", "active, expired or revoked").into()),
    };
    let digest = match q.get("digest") {
        None => None,
        Some(d) => Some(
            d.parse::<Digest>()
                .map_err(|_| invalid("digest", "sha256:<64 hex>"))?,
        ),
    };
    let items: Vec<Value> = state
        .store
        .exemptions(Some(r.id), digest, st)
        .await?
        .iter()
        .map(exemption_json)
        .collect();
    Ok(json_response(StatusCode::OK, json!({ "items": items })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    digest: String,
    finding: String,
    #[serde(default)]
    adapter: Option<String>,
    reason: String,
    expires_in: String,
}

/// `<int>(h|d)` in milliseconds. Split on the suffix, not a byte
/// index: a multibyte last character is refused, never a panic (story
/// 3.3 review F16).
fn expires_in(text: &str) -> Option<i64> {
    let (n, per) = if let Some(n) = text.strip_suffix('h') {
        (n, 3_600_000)
    } else {
        (text.strip_suffix('d')?, 86_400_000)
    };
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: i64 = n.parse().ok()?;
    n.checked_mul(per)
}

/// `POST …/exemptions` (AD-67): needs `admin` on the repository.
async fn grant(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    raw: Bytes,
) -> ApiResult {
    let (c, r) = admin_repo(&state, &headers, &org, &repo).await?;
    let g: Grant = body(&raw)?;
    let digest: Digest = g
        .digest
        .parse()
        .map_err(|_| invalid("digest", "sha256:<64 hex>"))?;
    let reason_len = g.reason.chars().count();
    if !(3..=1000).contains(&reason_len) {
        return Err(invalid("reason", "3 to 1000 characters").into());
    }
    if g.finding.is_empty() {
        return Err(invalid("finding", "a finding id or alias").into());
    }
    let ttl = expires_in(&g.expires_in)
        .filter(|t| *t > 0)
        .ok_or_else(|| invalid("expires_in", "<int>h or <int>d"))?;
    let e = state
        .lifecycle()
        .grant_exemption(
            &c.principal,
            &r,
            NewExemption {
                digest,
                finding: g.finding,
                adapter: g.adapter,
                reason: g.reason,
                expires_in: ttl,
            },
        )
        .await?;
    // The decision as the grant left it.
    let decision = match state
        .store
        .current_for_digest(digest)
        .await?
        .into_iter()
        .find(|(d, _)| d.repo_id == r.id)
    {
        Some((d, _)) => Some(decision_json(&state, &d, false).await?),
        None => None,
    };
    let mut out = exemption_json(&e);
    out["decision"] = decision.unwrap_or(Value::Null);
    Ok(json_response(StatusCode::CREATED, out))
}

/// `DELETE …/exemptions/{id}`: needs `admin` on the repository.
async fn revoke(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo, id)): Path<(String, String, String)>,
) -> ApiResult {
    let (c, r) = admin_repo(&state, &headers, &org, &repo).await?;
    let id: RowId = id.parse().map_err(|_| not_found("exemption"))?;
    state
        .lifecycle()
        .revoke_exemption(&c.principal, &r, id)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiries_parse() {
        assert_eq!(expires_in("7d"), Some(7 * 86_400_000));
        assert_eq!(expires_in("12h"), Some(12 * 3_600_000));
        for bad in ["", "d", "7", "7m", "-1d", "1.5d", "x7d", "7é", "7日", "é"] {
            assert_eq!(expires_in(bad), None, "{bad}");
        }
    }
}

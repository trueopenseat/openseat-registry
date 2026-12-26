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
//!
//! E06 story 6.4 (R9; OQ-6): upstream binary import.
//!
//! - `GET /builds/import-sources`, `GET /builds/import-sources/{name}`:
//!   the saved sources, each with its terms check and its kind's legal
//!   review status.
//! - `PUT /builds/import-sources/{name}` `{kind, url, enabled, priority}`:
//!   saves a source (201 new, 200 updated), audited
//!   (`import_source.saved`); `enabled: true` without a passed terms check
//!   is refused 409 `config.terms_check_missing` (`check: "terms"`), and so
//!   is a source of a kind whose legal review has no recorded passing
//!   outcome (`check: "legal_review"`; owner decision F456).
//! - `POST /builds/import-sources/{name}/terms-check` `{outcome,
//!   reference, kind, url}`: records the check (who: the caller, when: now)
//!   of the kind and URL reviewed (409 `conflict.revision` when the source
//!   has others), audited (`import_source.terms_checked`); `failed` turns
//!   the source off.
//! - `POST /builds/imports`: queues a `build.import` of every public CRAN
//!   proxy now (202 `{queued}`); `GET /builds/imports` (`repository`,
//!   `outcome`): what was asked of the sources, and what they answered;
//!   `DELETE /builds/imports?repository=<org>/<repo>[&filename=][&source=]`
//!   (code review 6.4): clears refusals so the next run asks again (200
//!   `{deleted}`; an empty filter is refused, never read as "all"), audited (`binary.import_reset`); imports are kept.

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
use registry_build::import;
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
        .route("/builds/import-sources", get(list_sources))
        .route(
            "/builds/import-sources/{name}",
            get(get_source).put(save_source),
        )
        .route(
            "/builds/import-sources/{name}/terms-check",
            post(terms_check),
        )
        .route(
            "/builds/imports",
            get(list_imports).post(run_imports).delete(reset_imports),
        )
}

async fn list_sources(St(state): St<State>, headers: HeaderMap) -> ApiResult {
    require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let items: Vec<_> = state
        .builds
        .import_sources()
        .await?
        .iter()
        .map(|s| state.builds.source_json(s))
        .collect();
    let kinds: Vec<_> = import::LEGAL_REVIEWS
        .iter()
        .map(|(k, _)| json!({ "kind": k, "legal_review": state.builds.legal_review(k) }))
        .collect();
    Ok(json_response(
        StatusCode::OK,
        json!({ "items": items, "kinds": kinds }),
    ))
}

async fn get_source(
    St(state): St<State>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult {
    require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let s = state
        .builds
        .import_source(&name)
        .await?
        .ok_or_else(|| not_found("import source"))?;
    Ok(json_response(StatusCode::OK, state.builds.source_json(&s)))
}

async fn save_source(
    St(state): St<State>,
    headers: HeaderMap,
    Path(name): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let c = require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let req: import::SourceInput = body(&raw)?;
    let (s, created) = state
        .builds
        .save_import_source(&c.principal, &name, &req)
        .await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok(json_response(status, state.builds.source_json(&s)))
}

async fn terms_check(
    St(state): St<State>,
    headers: HeaderMap,
    Path(name): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let c = require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let req: import::TermsInput = body(&raw)?;
    let s = state
        .builds
        .record_terms_check(&c.principal, &name, &req)
        .await?
        .ok_or_else(|| not_found("import source"))?;
    Ok(json_response(StatusCode::OK, state.builds.source_json(&s)))
}

async fn run_imports(St(state): St<State>, headers: HeaderMap) -> ApiResult {
    require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let now = state.clock.now();
    let ob = state.builds.import_jobs(&format!("run:{now}")).await?;
    let queued = ob.jobs.len();
    if queued > 0 {
        registry_store::LifecycleRepo::write_outbox(&state.store, ob, now)
            .await
            .map_err(Error::from)?;
        state.jobs.notify_enqueued();
    }
    Ok(json_response(
        StatusCode::ACCEPTED,
        json!({ "queued": queued }),
    ))
}

async fn list_imports(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    use registry_store::{ImportRepo, OrgRepo, RepositoryRepo};
    require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let repo = match q.get("repository") {
        None => None,
        Some(full) => {
            let (org, name) = full
                .split_once('/')
                .ok_or_else(|| invalid("repository", "<org>/<repository>"))?;
            let r = match state.store.org_by_name(org).await? {
                Some(o) => state.store.repository_by_name(o.id, name).await?,
                None => None,
            };
            match r {
                Some(r) => Some(r.id),
                None => return Ok(json_response(StatusCode::OK, json!({ "items": [] }))),
            }
        }
    };
    let outcome = q.get("outcome").map(String::as_str);
    if outcome.is_some_and(|o| o != "imported" && o != "refused") {
        return Err(invalid("outcome", "imported or refused").into());
    }
    let mut names: HashMap<registry_types::id::RepoId, String> = HashMap::new();
    let mut items = Vec::new();
    for i in state.store.binary_imports(repo).await? {
        if outcome.is_some_and(|o| o != i.outcome) {
            continue;
        }
        if let std::collections::hash_map::Entry::Vacant(slot) = names.entry(i.repo_id) {
            let full = match state.store.repository(i.repo_id).await? {
                Some(r) => {
                    let org = state.store.org(r.org_id).await?.map(|o| o.name);
                    format!("{}/{}", org.unwrap_or_default(), r.name)
                }
                None => i.repo_id.to_string(),
            };
            slot.insert(full);
        }
        items.push(import::import_json(&i, &names[&i.repo_id]));
    }
    Ok(json_response(StatusCode::OK, json!({ "items": items })))
}

async fn reset_imports(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    use registry_store::{OrgRepo, RepositoryRepo};
    let c = require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let full = q
        .get("repository")
        .ok_or_else(|| invalid("repository", "<org>/<repository>"))?;
    let (org, name) = full
        .split_once('/')
        .ok_or_else(|| invalid("repository", "<org>/<repository>"))?;
    // An unset shell variable must not clear every refusal (R13).
    for filter in ["filename", "source"] {
        if q.get(filter).is_some_and(|v| v.trim().is_empty()) {
            return Err(invalid(filter, "must not be empty; leave it out for all").into());
        }
    }
    let repo = match state.store.org_by_name(org).await? {
        Some(o) => state.store.repository_by_name(o.id, name).await?,
        None => None,
    }
    .ok_or_else(|| not_found("repository"))?;
    let deleted = state
        .builds
        .reset_imports(
            &c.principal,
            &repo,
            q.get("filename").map(String::as_str),
            q.get("source").map(String::as_str),
        )
        .await?;
    Ok(json_response(StatusCode::OK, json!({ "deleted": deleted })))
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
    // Story 6.3 review F428, story 6.7: the failures of superseded versions
    // and builds (left out of the shares) listed apart.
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

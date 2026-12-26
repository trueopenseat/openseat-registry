//! The management API `/api/v1` (api-v1.openapi.yaml), the subset story
//! 1.1 needs: organisations, repositories, packages, files, decisions and
//! their admin transitions, events, jobs and meta.

use super::{ApiError, State, caller, not_found, require};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State as St};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use registry_auth::{Action, Caller, CallerKind, Target};
use registry_repo::proxy::{SeedPackage, SeedStatus};
use registry_repo::settings::RepoSettings;
use registry_repo::types::RepoType;
use registry_store::{
    Decision, EventRepo, JobRepo, LifecycleRepo, NewEvent, OrgRepo, Organisation, Outbox,
    PolicyRepo, Repository, RepositoryRepo, SnapshotRepo, StoreError, StoreMeta, UpstreamRepo,
    VirtualRepo,
};
use registry_types::event::{self as ev, subject};
use registry_types::id::{DecisionId, JobId, OrgId, RepoId, RowId};
use registry_types::name::{self, NameKind};
use registry_types::time::{format_duration, rfc3339, utc_date};
use registry_types::{
    DecisionState, Error, JobState, OrgState, RegistryCode, RepoKind, RepoState, Transition,
    Visibility,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::HashMap;

pub(super) type ApiResult = Result<Response, ApiError>;

pub fn router() -> Router<State> {
    Router::new()
        .route("/orgs", get(list_orgs).post(create_org))
        .route("/orgs/{org}", get(get_org).patch(update_org))
        .route("/orgs/{org}/repos", get(list_repos).post(create_repo))
        .route("/orgs/{org}/repos/{repo}", get(get_repo).patch(update_repo))
        .route("/orgs/{org}/repos/{repo}/packages", get(list_packages))
        .route("/orgs/{org}/repos/{repo}/files", get(list_files))
        // E07 story 7.2 (R7): SBOM sidecars of a published file.
        .route(
            "/orgs/{org}/repos/{repo}/packages/{package}/versions/{version}/files/{filename}/sboms",
            get(list_sboms).post(attach_sbom).layer(axum::extract::DefaultBodyLimit::max(
                registry_repo::sbom::MAX_SBOM + 1,
            )),
        )
        .route(
            "/orgs/{org}/repos/{repo}/packages/{package}/versions/{version}/files/{filename}/sboms/{digest}",
            get(get_sbom),
        )
        .route("/decisions/{id}", get(get_decision))
        .route("/decisions/{id}/transitions", post(transition))
        .route("/events", get(list_events))
        .route("/snapshots", get(list_snapshots))
        .route("/orgs/{org}/repos/{repo}/seeds", post(seed))
        // The story 1.2 path of `seedRepo`, kept for clients of it.
        .route("/orgs/{org}/repos/{repo}/seed", post(seed))
        .route("/orgs/{org}/repos/{repo}/seeds/{id}", get(get_seed))
        .route("/jobs", get(list_jobs))
        .route("/jobs/lease", post(super::jobs::lease))
        .route("/jobs/{id}/heartbeat", post(super::jobs::heartbeat))
        .route("/jobs/{id}/result", post(super::jobs::result))
        // E06: build outputs stream to the blob store, bounded by
        // `build.max_output` there rather than the JSON body limit.
        .route(
            "/jobs/{id}/outputs",
            axum::routing::put(super::jobs::output)
                .layer(axum::extract::DefaultBodyLimit::disable()),
        )
        .route("/meta", get(meta))
        .route(
            "/repo-types/{name}",
            axum::routing::put(load_repo_type).delete(restore_repo_type),
        )
        .merge(super::identity::router())
        .merge(super::federation::router())
        .merge(super::audit::router())
        .merge(super::policy::router())
        .merge(super::trust::router())
        .merge(super::builds::router())
        .merge(super::fleet::router())
        .fallback(no_route)
        .method_not_allowed_fallback(no_method)
}

async fn no_route() -> ApiError {
    ApiError(not_found("route"))
}

async fn no_method() -> ApiError {
    ApiError(Error::new(
        RegistryCode::RequestMethodNotAllowed,
        "the route does not take this method",
    ))
}

pub(super) fn json_response(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(v)).into_response()
}

/// Parses a JSON body strictly: an unknown or mistyped field is
/// `request.invalid` naming it.
pub(super) fn body<T: DeserializeOwned>(bytes: &Bytes) -> Result<T, Error> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    serde_path_to_error::deserialize(&mut de).map_err(|e| {
        let field = e.path().to_string();
        Error::new(
            RegistryCode::RequestInvalid,
            "the request body is not valid",
        )
        .with_detail(json!({ "field": field, "problem": e.inner().to_string() }))
    })
}

pub(super) fn invalid(field: &str, problem: &str) -> Error {
    Error::new(RegistryCode::RequestInvalid, "the request is not valid")
        .with_detail(json!({ "field": field, "problem": problem }))
}

/// Opaque cursors: base64url of the last key of the page before.
fn encode_cursor(key: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key)
}

fn decode_cursor(q: &HashMap<String, String>) -> Result<Option<String>, Error> {
    match q.get("cursor").filter(|c| !c.is_empty()) {
        None => Ok(None),
        Some(c) => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(c)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .map(Some)
            .ok_or_else(|| invalid("cursor", "not a cursor this API gave")),
    }
}

fn limit(q: &HashMap<String, String>, default: i64, max: i64) -> Result<i64, Error> {
    match q.get("limit") {
        None => Ok(default),
        Some(l) => l
            .parse::<i64>()
            .ok()
            .filter(|n| (1..=max).contains(n))
            .ok_or_else(|| invalid("limit", &format!("an integer from 1 to {max}"))),
    }
}

fn page(items: Vec<Value>, more: bool, last_key: Option<String>) -> Value {
    json!({
        "items": items,
        "next_cursor": if more { last_key.map(|k| encode_cursor(&k)) } else { None },
    })
}

fn org_json(o: &Organisation) -> Value {
    json!({
        "id": o.id.to_string(),
        "name": o.name,
        "display_name": o.display_name,
        "state": o.state.as_str(),
        "revision": o.revision,
        "created_at": rfc3339(o.created_at),
        "updated_at": rfc3339(o.updated_at),
    })
}

fn repo_json(state: &State, org: &Organisation, r: &Repository) -> Value {
    let t = state.repos.repo_type(r).ok();
    let mut effective = RepoSettings::parse(r.kind, &r.config)
        .map(|s| s.effective(r.kind, t.as_deref()))
        .unwrap_or_else(|_| json!({ "fail_open": false }));
    effective["observed_from"] = json!(r.observed_from);
    // Story 10.1: the format a family type's repository serves.
    if let Some(f) = RepoSettings::parse(r.kind, &r.config)
        .ok()
        .and_then(|s| effective_format(state, &r.repo_type, &s))
    {
        effective["format"] = json!(f);
    }
    if let Value::Object(t) = state.repos.effective_timings(r) {
        // The proxy's metadata refresh and sync: the repository's own,
        // else its type's defaults (story 5.1; E07 R4).
        for (k, v) in t {
            effective[k] = v;
        }
    }
    effective["base_url"] = json!(format!(
        "{}/{}/{}",
        state.public_url.trim_end_matches('/'),
        org.name,
        r.name
    ));
    json!({
        "id": r.id.to_string(),
        "org": org.name,
        "name": r.name,
        "kind": r.kind.as_str(),
        "repo_type": r.repo_type,
        "visibility": r.visibility.as_str(),
        "state": r.state.as_str(),
        "revision": r.revision,
        "config": r.config,
        "effective": effective,
        "created_at": rfc3339(r.created_at),
        "updated_at": rfc3339(r.updated_at),
    })
}

pub(super) async fn decision_json(
    state: &State,
    d: &Decision,
    with_verdicts: bool,
) -> Result<Value, Error> {
    let a = state
        .store
        .artifact(d.artifact_id)
        .await?
        .ok_or(StoreError::NotFound)?;
    let mut v = json!({
        "id": d.id.to_string(),
        "repo": d.repo_id.to_string(),
        "state": d.state.as_str(),
        "reason": d.reason,
        "flagged": d.flagged,
        "policy_revision": d.policy_revision,
        "revision": d.revision,
        "artifact": {
            "id": a.id.to_string(),
            "digest": a.digest.to_string(),
            "package": a.package,
            "version": a.version,
            "filename": a.filename,
            "size": a.size,
            "purl": a.purl,
            // E04: the script of the scripted type that validated it.
            "script_digest": a.script_digest,
        },
        "created_at": rfc3339(d.created_at),
        "updated_at": rfc3339(d.updated_at),
        // E03 (story 3.2): the min_age release time and the findings
        // behind the flagged annotation (AD-68).
        "not_before": d.not_before.map(rfc3339),
        // E06 story 6.1 (OQ-21, AD-69): what the decision rests on, and a
        // derived file's source decision.
        "publish_basis": d.publish_basis,
        "derived_from": d.derived_from.map(|s| s.to_string()),
        // E06 story 6.7: the rebuild that replaced the binary under its file
        // name (it may have been replaced since).
        "superseded_by": d.superseded_by.map(|s| s.to_string()),
    });
    // A built binary's provenance (build-job.yaml `Provenance`).
    if d.derived_from.is_some()
        && let Some(p) = state
            .builds
            .provenance(d.repo_id, &a.filename, a.digest)
            .await?
    {
        v["provenance"] = p;
    }
    // Story 6.5: why a source of a Bioconductor release is not built.
    if d.derived_from.is_none() && d.state == registry_types::DecisionState::Published {
        let missing = state.builds.missing_dependencies(d.repo_id, d.id).await?;
        if !missing.is_empty() {
            v["not_built"] = json!({
                "reason": registry_build::coverage::NOT_IN_REPOSITORY,
                "missing": missing,
            });
        }
    }
    // E06 story 6.4: an imported binary names the source it came from.
    if a.filename.contains("/imported/") {
        let rows = registry_store::ImportRepo::binary_imports_of_file(
            &state.store,
            d.repo_id,
            &a.filename,
        )
        .await?;
        if let Some(i) = rows
            .iter()
            .find(|i| i.filename == a.filename && i.digest == Some(a.digest))
        {
            v["imported_from"] = json!({ "source": i.source, "url": i.url });
        }
    }
    let flags = state.store.decision_flags(d.repo_id, d.artifact_id).await?;
    v["flags"] = json!(
        flags
            .iter()
            .map(|f| json!({
                "adapter": f.adapter,
                "id": f.finding_id,
                "kind": f.kind,
                "severity": f.severity,
            }))
            .collect::<Vec<_>>()
    );
    let mut waiting = Vec::new();
    match d.state {
        DecisionState::Scanning if d.not_before.is_some() => waiting.push("min_age"),
        DecisionState::Scanning => waiting.push("verdicts"),
        DecisionState::AwaitingReview => waiting.push("review"),
        _ => {}
    }
    v["waiting_for"] = json!(waiting);
    if with_verdicts {
        let approvals: Vec<Value> = state
            .store
            .approvals(d.id)
            .await?
            .into_iter()
            .map(|a| {
                json!({
                    "principal": { "kind": a.principal_kind, "id": a.principal_id },
                    "action": a.action,
                    "at": rfc3339(a.created_at),
                    "note": a.note,
                })
            })
            .collect();
        v["approvals"] = json!(approvals);
    }
    if with_verdicts {
        let verdicts: Vec<Value> = state
            .store
            .verdicts_for_digest(a.digest)
            .await?
            .into_iter()
            .map(|x| {
                json!({
                    "adapter": x.adapter,
                    "adapter_version": x.adapter_version,
                    "db_epoch": x.db_epoch,
                    "status": x.status,
                    "verdict": x.verdict,
                    "job_id": x.job_id.map(|j| j.to_string()),
                    "envelope": x.envelope,
                    "at": rfc3339(x.created_at),
                })
            })
            .collect();
        v["verdicts"] = json!(verdicts);
    }
    Ok(v)
}

pub(super) async fn find_org(state: &State, name: &str) -> Result<Organisation, Error> {
    state
        .store
        .org_by_name(name)
        .await?
        .ok_or_else(|| not_found("organisation"))
}

/// The repository behind a target of a repository object.
pub(super) fn repo_target<'a>(o: &'a Organisation, r: &'a Repository) -> Target<'a> {
    Target::Repo {
        org: &o.name,
        repo: &r.name,
        public: r.visibility == Visibility::Public,
    }
}

/// The repository, readable by `c`: a private one needs `read` on it, and
/// a caller without gets the same `401` whether it exists or not (INV-7);
/// only a caller reading the whole organisation sees a `404`.
pub(super) async fn find_repo(
    state: &State,
    c: &Caller,
    org: &str,
    repo: &str,
) -> Result<(Organisation, Repository), Error> {
    let o = state.store.org_by_name(org).await?;
    let r = match &o {
        Some(o) => state.store.repository_by_name(o.id, repo).await?,
        None => None,
    };
    match (o, r) {
        (Some(o), Some(r)) => {
            c.read_gate(&repo_target(&o, &r))?;
            Ok((o, r))
        }
        _ if c.kind != CallerKind::Worker && c.can(Action::Read, &Target::Org(org)) => {
            Err(not_found("repository"))
        }
        _ => Err(super::unauthorized()),
    }
}

/// A decision and the organisation and repository it lies in, for a
/// caller who must hold `action` there (on the decision's package for
/// package actions). An anonymous caller gets `401` before any lookup;
/// an unknown id is the same `401` as a decision the caller may not see,
/// unless the caller reads the whole installation (INV-7: no oracle).
pub(super) async fn find_decision(
    state: &State,
    c: &Caller,
    id: &str,
    action: Action,
) -> Result<Decision, Error> {
    if c.is_anonymous() {
        return Err(super::unauthorized());
    }
    let Some(d) = state.store.decision(decision_id(id)?).await? else {
        return Err(
            if c.kind != CallerKind::Worker && c.can(Action::Read, &Target::Installation) {
                not_found("decision")
            } else {
                super::unauthorized()
            },
        );
    };
    let r = state
        .store
        .repository(d.repo_id)
        .await?
        .ok_or(StoreError::NotFound)?;
    let o = state
        .store
        .org(r.org_id)
        .await?
        .ok_or(StoreError::NotFound)?;
    let public = r.visibility == Visibility::Public;
    let target = match action {
        Action::Yank | Action::Publish | Action::Stage | Action::Approve => Target::Package {
            org: &o.name,
            repo: &r.name,
            public,
            package: &d.package,
        },
        _ => repo_target(&o, &r),
    };
    c.require(action, &target)?;
    Ok(d)
}

async fn list_orgs(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    caller(&state, &headers).await?;
    let lim = limit(&q, 100, 500)?;
    let after = decode_cursor(&q)?;
    let mut orgs = state.store.list_orgs(after.as_deref(), lim + 1).await?;
    let more = orgs.len() > usize::try_from(lim).unwrap_or(0);
    orgs.truncate(usize::try_from(lim).unwrap_or(0));
    let last = orgs.last().map(|o| o.name.clone());
    let items = orgs.iter().map(org_json).collect();
    Ok(json_response(StatusCode::OK, page(items, more, last)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgCreate {
    name: String,
    #[serde(default)]
    display_name: Option<String>,
}

async fn create_org(St(state): St<State>, headers: HeaderMap, raw: Bytes) -> ApiResult {
    let p = require(&state, &headers, Action::Admin, &Target::Installation)
        .await?
        .principal;
    let req: OrgCreate = body(&raw)?;
    name::validate(NameKind::Org, &req.name)?;
    if req
        .display_name
        .as_ref()
        .is_some_and(|d| d.chars().count() > 200)
    {
        return Err(invalid("display_name", "at most 200 characters").into());
    }
    let now = state.clock.now();
    let org = Organisation {
        id: OrgId::new(),
        created_at: now,
        updated_at: now,
        revision: 1,
        name: req.name.clone(),
        display_name: req.display_name,
        state: OrgState::Active,
    };
    let mut ob = Outbox::new();
    ob.event(
        NewEvent::new(
            ev::ORGANISATION_CREATED,
            &p,
            subject::ORGANISATION,
            org.id,
            json!({ "name": org.name, "state": org.state.as_str() }),
        )
        .org(org.id),
    );
    match state.store.insert_org(&org, ob, now).await {
        Ok(_) => Ok(json_response(StatusCode::CREATED, org_json(&org))),
        Err(StoreError::NameTaken) => Err(name_taken(&req.name).into()),
        Err(e) => Err(e.into()),
    }
}

fn name_taken(name: &str) -> Error {
    Error::new(RegistryCode::ConflictNameTaken, "the name is already taken")
        .with_detail(json!({ "name": name }))
}

async fn get_org(St(state): St<State>, headers: HeaderMap, Path(org): Path<String>) -> ApiResult {
    caller(&state, &headers).await?;
    let o = find_org(&state, &org).await?;
    Ok(json_response(StatusCode::OK, org_json(&o)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgPatch {
    revision: i64,
    #[serde(default)]
    state: Option<OrgState>,
    #[serde(default)]
    display_name: Option<String>,
}

fn revision_conflict(current: i64) -> Error {
    Error::new(
        RegistryCode::ConflictRevision,
        "the object changed since it was read",
    )
    .with_detail(json!({ "current_revision": current }))
}

async fn update_org(
    St(state): St<State>,
    headers: HeaderMap,
    Path(org): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let p = require(&state, &headers, Action::Admin, &Target::Org(&org))
        .await?
        .principal;
    let req: OrgPatch = body(&raw)?;
    let o = find_org(&state, &org).await?;
    if o.revision != req.revision {
        return Err(revision_conflict(o.revision).into());
    }
    let mut changed = Vec::new();
    let mut next = o.clone();
    if let Some(s) = req.state.filter(|s| *s != o.state) {
        next.state = s;
        changed.push("state");
    }
    if let Some(d) = req.display_name {
        if d.chars().count() > 200 {
            return Err(invalid("display_name", "at most 200 characters").into());
        }
        if o.display_name.as_deref() != Some(d.as_str()) {
            next.display_name = Some(d);
            changed.push("display_name");
        }
    }
    if changed.is_empty() {
        // Nothing to change: no event, no new revision.
        return Ok(json_response(StatusCode::OK, org_json(&o)));
    }
    let mut ob = Outbox::new();
    ob.event(
        NewEvent::new(
            ev::ORGANISATION_UPDATED,
            &p,
            subject::ORGANISATION,
            o.id,
            json!({ "revision": o.revision + 1, "changed": changed }),
        )
        .org(o.id),
    );
    let stored = state
        .store
        .update_org(&next, ob, state.clock.now())
        .await
        .map_err(|e| match e {
            StoreError::Conflict => revision_conflict(o.revision),
            e => e.into(),
        })?;
    Ok(json_response(StatusCode::OK, org_json(&stored)))
}

async fn list_repos(
    St(state): St<State>,
    headers: HeaderMap,
    Path(org): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let o = find_org(&state, &org).await?;
    let lim = limit(&q, 100, 500)?;
    let mut after = decode_cursor(&q)?;
    let want = usize::try_from(lim).unwrap_or(0);
    let mut out = Vec::new();
    let mut more = false;
    // Private repositories are left out for anonymous callers; keep paging
    // until the page is full.
    loop {
        let batch = state
            .store
            .list_repositories(o.id, after.as_deref(), lim + 1)
            .await?;
        let exhausted = batch.len() <= want;
        for r in batch {
            after = Some(r.name.clone());
            if c.read_gate(&repo_target(&o, &r)).is_err() {
                continue;
            }
            if out.len() == want {
                more = true;
                break;
            }
            out.push(r);
        }
        if more || exhausted {
            break;
        }
    }
    let last = out.last().map(|r| r.name.clone());
    let items = out.iter().map(|r| repo_json(&state, &o, r)).collect();
    Ok(json_response(StatusCode::OK, page(items, more, last)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoCreate {
    name: String,
    kind: RepoKind,
    repo_type: String,
    #[serde(default)]
    visibility: Option<Visibility>,
    #[serde(default)]
    config: Option<Value>,
}

/// config-schema.json `x-repository-config`, strict, with allowlist
/// patterns in the type's normal form, plus the save-time rule of OQ-28:
/// a repository whose type no enabled required scanner covers is refused
/// unless it declares `allow_unscanned = true`.
///
/// `saved` is an update's stored settings (code review 10.3 E4, E5): a
/// format it names that is no longer loaded, and a git switch it has on
/// that its type no longer serves, are kept rather than refused, so the
/// repository's other settings can still change.
fn check_repo_config(
    state: &State,
    kind: RepoKind,
    repo_type: &str,
    config: &Value,
    saved: Option<&RepoSettings>,
) -> Result<RepoSettings, Error> {
    let settings = RepoSettings::parse(kind, config)?;
    let kept_format = saved.is_some_and(|s| s.format.is_some() && s.format == settings.format);
    if !kept_format {
        check_format(state, repo_type, &settings)?;
    }
    state.repos.check_proxy_timings(&settings)?;
    // An opt-in names registered content adapters only (AD-60).
    if let Some(bad) = settings.content_opt_in.iter().find(|n| {
        state
            .lifecycle()
            .scanner(n)
            .is_none_or(|s| s.egress != registry_lifecycle::Egress::Content)
    }) {
        return Err(
            Error::new(RegistryCode::RequestInvalid, "the request is not valid").with_detail(
                json!({
                    "field": "config.scanning.content_opt_in",
                    "problem": format!("`{bad}` is not a registered content adapter"),
                }),
            ),
        );
    }
    // Story 10.3: a family repository is checked against its format's
    // type (its media types, names and routes).
    let t = state
        .repos
        .types()
        .format_type(repo_type, settings.format.as_deref());
    if !saved.is_some_and(|s| s.git_marketplace) {
        check_git(t.as_deref(), &settings)?;
    }
    if let Some(t) = t {
        // Names are matched normalised (AD-45): a pattern the type would
        // write otherwise could never match (review F6).
        settings.check_allowlist(t.as_ref())?;
        // Story 5.2: the parameters the type declares (a Bioconductor
        // release and its R minor), each set, nothing else.
        settings.check_params(t.as_ref())?;
        // Review F1: the upstream suits the parameters (a release
        // repository proxies that release's base), on create and update.
        if let (Some(codec), Some(base)) = (t.upstream(), settings.upstream_url.as_deref())
            && let Err(problem) = codec.check_base(base, &settings.params)
        {
            return Err(
                Error::new(RegistryCode::RequestInvalid, "the request is not valid")
                    .with_detail(json!({ "field": "config.upstream.url", "problem": problem })),
            );
        }
        if kind == RepoKind::Proxy && t.upstream().is_none() {
            return Err(Error::new(
                RegistryCode::RepoKindMismatch,
                "this repository type cannot be proxied",
            )
            .with_detail(json!({ "kind": kind.as_str() })));
        }
        let media_types = t.manifest().media_types.clone();
        let covered = media_types
            .iter()
            .any(|m| !state.lifecycle().required_for(m).is_empty());
        // A virtual holds nothing of its own to scan: its members do.
        if kind != RepoKind::Virtual && !covered && !settings.allow_unscanned {
            return Err(Error::new(
                RegistryCode::RepoNoRequiredScanner,
                "no enabled required scanner covers this repository type; set allow_unscanned = true to publish unscanned (fail-open)",
            )
            .with_detail(json!({ "media_types": media_types })));
        }
    }
    Ok(settings)
}

/// Story 10.1: `config.format` of a family type (`agent-plugin`) is one of
/// its formats; unset, it is the family's first (`claude-code`), so a
/// repository saved before formats existed reads as before. Any other
/// type takes no format. Story 10.3: the formats are the family's
/// built-in ones and the loaded Starlark types declaring the family.
fn check_format(state: &State, repo_type: &str, settings: &RepoSettings) -> Result<(), Error> {
    let refuse = |problem: String| {
        Error::new(RegistryCode::RequestInvalid, "the request is not valid")
            .with_detail(json!({ "field": "config.format", "problem": problem }))
    };
    match (
        state.repos.types().formats(repo_type),
        settings.format.as_deref(),
    ) {
        (None, Some(_)) => Err(refuse(format!(
            "not for a {repo_type} repository: only a type with formats takes one"
        ))),
        (Some(known), Some(f)) if !known.iter().any(|k| k == f) => Err(refuse(format!(
            "not a format of the {repo_type} type; one of: {}",
            known.join(", ")
        ))),
        _ => Ok(()),
    }
}

/// Story 10.3: `config.git_marketplace` only for a type that declares a
/// read-only git view (`git` routes).
fn check_git(t: Option<&dyn RepoType>, settings: &RepoSettings) -> Result<(), Error> {
    let has_git = t.is_some_and(|t| {
        t.routes()
            .iter()
            .any(|r| matches!(r.kind, registry_repo::types::RouteKind::Git { .. }))
    });
    if settings.git_marketplace && !has_git {
        return Err(
            Error::new(RegistryCode::RequestInvalid, "the request is not valid").with_detail(
                json!({
                    "field": "config.git_marketplace",
                    "problem": "not for this repository: its type (or format) serves no git view",
                }),
            ),
        );
    }
    Ok(())
}

/// The format a repository of `repo_type` serves (story 10.1): its
/// `config.format`, else its family's first; `None` for a type without
/// formats.
pub(crate) fn effective_format(
    state: &State,
    repo_type: &str,
    settings: &RepoSettings,
) -> Option<String> {
    let known = state.repos.types().formats(repo_type)?;
    settings.format.clone().or_else(|| known.first().cloned())
}

/// The members a virtual's settings list, as repository ids, checked at
/// save (AD-12, AD-45): each exists in the organisation, is hosted or
/// proxy, has the virtual's repository type, and is not private when the
/// virtual is public. The first offending member is named. A member not
/// in `before` (the members already saved) is one `c` adds: it must pass
/// `c`'s read gate, or a virtual's admin would read another private
/// repository through it; a missing one answers the same `401` unless
/// `c` reads the organisation (no name oracle).
async fn virtual_members(
    state: &State,
    c: &Caller,
    org: &Organisation,
    repo_type: &str,
    visibility: Visibility,
    (settings, before): (&RepoSettings, &[String]),
) -> Result<Vec<RepoId>, Error> {
    let mut ids = Vec::new();
    for name in settings.member_names() {
        let refuse = |code, message: &str| {
            Error::new(code, message.to_owned()).with_detail(json!({ "member": name }))
        };
        let found = state.store.repository_by_name(org.id, name).await?;
        if !before.contains(name) {
            match &found {
                Some(m) => c.read_gate(&repo_target(org, m))?,
                None if c.kind == CallerKind::Worker
                    || !c.can(Action::Read, &Target::Org(&org.name)) =>
                {
                    return Err(super::unauthorized());
                }
                None => {}
            }
        }
        let Some(m) = found else {
            return Err(refuse(
                RegistryCode::RepoMemberNotFound,
                "a member does not exist in the organisation",
            ));
        };
        if m.kind == RepoKind::Virtual {
            return Err(refuse(
                RegistryCode::RepoNestedVirtual,
                "a member of a virtual repository cannot be virtual",
            ));
        }
        // Story 10.1: a family type's format is part of its type.
        let member_format = RepoSettings::parse(m.kind, &m.config)
            .map(|s| effective_format(state, &m.repo_type, &s))
            .unwrap_or_default();
        if m.repo_type != repo_type || member_format != effective_format(state, repo_type, settings)
        {
            return Err(refuse(
                RegistryCode::RepoMemberTypeMismatch,
                "a member has a different repository type",
            ));
        }
        // Story 5.2: one release per virtual, as per member.
        let member_params = RepoSettings::parse(m.kind, &m.config)
            .map(|s| s.params)
            .unwrap_or_default();
        if member_params != settings.params {
            return Err(refuse(
                RegistryCode::RepoMemberParamsMismatch,
                "a member's repository parameters differ from the virtual's",
            ));
        }
        if visibility == Visibility::Public && m.visibility == Visibility::Private {
            return Err(refuse(
                RegistryCode::RepoPrivateMemberInPublicVirtual,
                "a public virtual repository cannot list a private member",
            ));
        }
        ids.push(m.id);
    }
    Ok(ids)
}

/// A repository turning private while a public virtual lists it is
/// refused, as the virtual's own save would be (AD-12). This read and the
/// one in [`virtual_members`] answer early; the store checks the rule
/// again under its write lock, so two racing saves cannot both pass
/// (`StoreError::PrivateMemberInPublicVirtual`, the same code).
async fn refuse_private_member(state: &State, r: &Repository) -> Result<(), Error> {
    for v in state.store.virtuals_with_member(r.id).await? {
        if let Some(v) = state.store.repository(v).await?
            && v.visibility == Visibility::Public
        {
            return Err(Error::new(
                RegistryCode::RepoPrivateMemberInPublicVirtual,
                "a public virtual repository lists this repository",
            )
            .with_detail(json!({ "member": r.name, "virtual": v.name })));
        }
    }
    Ok(())
}

async fn create_repo(
    St(state): St<State>,
    headers: HeaderMap,
    Path(org): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let c = require(&state, &headers, Action::Admin, &Target::Org(&org)).await?;
    let req: RepoCreate = body(&raw)?;
    name::validate(NameKind::Repo, &req.name)?;
    let o = find_org(&state, &org).await?;
    if o.state == OrgState::Disabled {
        return Err(Error::new(RegistryCode::OrgDisabled, "the organisation is disabled").into());
    }
    match state.repos.types().get(&req.repo_type) {
        None => {
            return Err(Error::new(
                RegistryCode::RepoTypeUnknown,
                "the repository type is not registered in this binary",
            )
            .with_detail(json!({ "repo_type": req.repo_type }))
            .into());
        }
        // Story 10.3: a format is chosen in its family's repository.
        Some(t) if t.family().is_some() => {
            let family = t.family().unwrap_or_default().to_owned();
            return Err(
                Error::new(RegistryCode::RequestInvalid, "the request is not valid")
                    .with_detail(json!({
                        "field": "repo_type",
                        "problem": format!(
                            "`{}` is a format of the {family} type: create a {family} repository with config.format = \"{}\"",
                            req.repo_type, req.repo_type
                        ),
                    }))
                    .into(),
            );
        }
        Some(_) => {}
    }
    let config = req.config.unwrap_or_else(|| json!({}));
    let settings = check_repo_config(&state, req.kind, &req.repo_type, &config, None)?;
    let visibility = req.visibility.unwrap_or(Visibility::Public);
    let members = if req.kind == RepoKind::Virtual {
        Some(virtual_members(&state, &c, &o, &req.repo_type, visibility, (&settings, &[])).await?)
    } else {
        None
    };
    let now = state.clock.now();
    let r = Repository {
        id: RepoId::new(),
        created_at: now,
        updated_at: now,
        revision: 1,
        org_id: o.id,
        name: req.name.clone(),
        kind: req.kind,
        repo_type: req.repo_type.clone(),
        visibility,
        state: RepoState::Active,
        config: config.clone(),
        head_seq: 0,
        // A proxy is observed from its first upstream observation (AD-39).
        observed_from: (req.kind != RepoKind::Proxy).then(|| utc_date(now)),
    };
    let mut ob = Outbox::new();
    ob.event(
        NewEvent::new(
            ev::REPOSITORY_CREATED,
            &c.principal,
            subject::REPOSITORY,
            r.id,
            json!({
                "name": r.name,
                "kind": r.kind.as_str(),
                "repo_type": r.repo_type,
                "visibility": visibility.as_str(),
                "config": config,
                "fail_open": settings.fail_open(),
            }),
        )
        .repo(o.id, r.id),
    );
    let inserted = match &members {
        Some(ids) => {
            // A virtual's documents are rendered ahead of their reads
            // (story 4.2 review decision 4): every package its members
            // resolve, and its root, also rendered below.
            ob.job(registry_store::kinds::render_all_job(r.id));
            state.store.insert_virtual(&r, ids, ob, now).await
        }
        None => {
            // The root index answers from the start: rendered with no
            // packages, below, before the creation is acknowledged. The
            // job is the backstop if that render fails.
            ob.job(registry_store::kinds::render_job(r.id, None));
            // A proxy whose upstream has one index reads it now, so its
            // first client finds it listed (story 5.1).
            if state.repos.has_index(&r) {
                ob.job(registry_store::kinds::proxy_sync_job(r.id));
            }
            state.store.insert_repository(&r, ob, now).await
        }
    };
    match inserted {
        Ok(_) => {
            state.jobs.notify_enqueued();
            // Not left to the queued job alone: the scheduler's internal
            // workers can be arbitrarily late (no leader yet, a busy or
            // stalled queue, a failed attempt's backoff), and until they
            // ran the new repository's root answered 404.
            if let Err(e) = state.repos.render_root(&r).await {
                tracing::warn!(
                    repo = %r.id,
                    code = %e.code,
                    error = %e.message,
                    "rendering a new repository's root failed; its render job will retry"
                );
            }
            Ok(json_response(
                StatusCode::CREATED,
                repo_json(&state, &o, &r),
            ))
        }
        Err(StoreError::NameTaken) => Err(name_taken(&req.name).into()),
        Err(e) => Err(e.into()),
    }
}

async fn get_repo(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let (o, r) = find_repo(&state, &c, &org, &repo).await?;
    let mut v = repo_json(&state, &o, &r);
    // E09 story 3: what readers of its index are not told is missing.
    if c.require(Action::Admin, &repo_target(&o, &r)).is_ok() {
        let missing = state.repos.not_rendered(&r).await?;
        if missing.count > 0 {
            v["not_rendered"] = json!({
                "count": missing.count,
                "packages": missing.packages.iter().map(|(name, p)| json!({
                    "package": name,
                    "error": p.error,
                    "since": rfc3339(p.since),
                })).collect::<Vec<_>>(),
            });
        }
    }
    Ok(json_response(StatusCode::OK, v))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoPatch {
    revision: i64,
    #[serde(default)]
    visibility: Option<Visibility>,
    #[serde(default)]
    state: Option<RepoState>,
    #[serde(default)]
    config: Option<Value>,
}

async fn update_repo(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    raw: Bytes,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let (o, r) = find_repo(&state, &c, &org, &repo).await?;
    c.require(Action::Admin, &repo_target(&o, &r))?;
    let p = c.principal.clone();
    let req: RepoPatch = body(&raw)?;
    if r.revision != req.revision {
        return Err(revision_conflict(r.revision).into());
    }
    let mut next = r.clone();
    if let Some(v) = req.visibility {
        next.visibility = v;
    }
    if let Some(s) = req.state {
        next.state = s;
    }
    if let Some(mut c) = req.config {
        // Story 10.3: a saved format the update leaves out is checked as
        // kept (below), so the settings are those of the format's type.
        if let (Some(f), Some(obj)) = (
            registry_repo::configured_format(&r.config),
            c.as_object_mut(),
        ) && !obj.contains_key(registry_repo::FORMAT_FIELD)
        {
            obj.insert(registry_repo::FORMAT_FIELD.to_owned(), json!(f));
        }
        let stored = RepoSettings::parse(r.kind, &r.config).ok();
        let settings = check_repo_config(&state, r.kind, &r.repo_type, &c, stored.as_ref())?;
        // Story 5.2: parameters are fixed at creation (a release
        // repository stays that release; its virtuals stay consistent).
        let saved = RepoSettings::parse(r.kind, &r.config)
            .map(|s| s.params)
            .unwrap_or_default();
        // A parameter its type declares that the saved config lacks (the
        // type gained it since) may be set once (review F5); a set one
        // keeps its value.
        // The format's type for a family's repository (code review 10.3
        // B4).
        let declared = |k: &str| {
            state
                .repos
                .repo_type(&r)
                .is_ok_and(|t| t.manifest().params.iter().any(|d| d.name == k))
        };
        let changed = saved.iter().any(|(k, v)| settings.params.get(k) != Some(v))
            || settings
                .params
                .keys()
                .any(|k| !saved.contains_key(k) && !declared(k));
        if changed {
            return Err(
                Error::new(RegistryCode::RequestInvalid, "the request is not valid")
                    .with_detail(json!({
                        "field": "config.params",
                        "problem": "fixed when the repository is created",
                    }))
                    .into(),
            );
        }
        // Story 10.1: so is a family type's format. A format saved
        // explicitly stays saved when an update leaves it out (code
        // review 10.1 F264): the repository never follows a later change
        // of the family's default.
        let saved = RepoSettings::parse(r.kind, &r.config).ok();
        let mut kept = settings.clone();
        if kept.format.is_none() {
            kept.format = saved.as_ref().and_then(|s| s.format.clone());
            if let (Some(f), Some(obj)) = (&kept.format, c.as_object_mut()) {
                obj.insert("format".to_owned(), json!(f));
            }
        }
        let changed = saved.is_some_and(|s| {
            effective_format(&state, &r.repo_type, &kept)
                != effective_format(&state, &r.repo_type, &s)
        });
        if changed {
            return Err(
                Error::new(RegistryCode::RequestInvalid, "the request is not valid")
                    .with_detail(json!({
                        "field": "config.format",
                        "problem": "fixed when the repository is created",
                    }))
                    .into(),
            );
        }
        next.config = c;
    }
    let members = if r.kind == RepoKind::Virtual {
        let settings = RepoSettings::parse(next.kind, &next.config)?;
        let saved = RepoSettings::parse(r.kind, &r.config)?;
        Some(
            virtual_members(
                &state,
                &c,
                &o,
                &r.repo_type,
                next.visibility,
                (&settings, saved.member_names()),
            )
            .await?,
        )
    } else {
        if next.visibility == Visibility::Private && r.visibility != Visibility::Private {
            refuse_private_member(&state, &r).await?;
        }
        None
    };
    let fail_open = RepoSettings::parse(next.kind, &next.config)
        .map(|s| s.fail_open())
        .unwrap_or(false);
    if next.visibility == r.visibility && next.state == r.state && next.config == r.config {
        // Nothing to change: no event, no new revision.
        return Ok(json_response(StatusCode::OK, repo_json(&state, &o, &r)));
    }
    let view = |x: &Repository| json!({ "visibility": x.visibility.as_str(), "state": x.state.as_str(), "config": x.config });
    let mut ob = Outbox::new();
    // A virtual resolves through its own settings and its members': a save
    // of either renders the virtual's documents again.
    // Any other's own documents depend on two of them: what a proxy lists
    // (`index_mode`) and the type's parameters.
    let lists = |x: &Repository| {
        RepoSettings::parse(x.kind, &x.config)
            .ok()
            .map(|s| (s.index_mode, s.params))
    };
    let mut rerender = match r.kind {
        RepoKind::Virtual => vec![r.id],
        _ if lists(&r) != lists(&next) => vec![r.id],
        _ => Vec::new(),
    };
    rerender.extend(state.store.virtuals_with_member(r.id).await?);
    for v in rerender {
        ob.job(registry_store::kinds::render_all_job(v));
    }
    ob.event(
        NewEvent::new(
            ev::REPOSITORY_UPDATED,
            &p,
            subject::REPOSITORY,
            r.id,
            json!({ "revision": r.revision + 1, "before": view(&r), "after": view(&next), "fail_open": fail_open }),
        )
        .repo(o.id, r.id),
    );
    // E06 story 6.5: its sources are planned again when it gets binaries
    // and is active again.
    ob.extend(registry_build::on_repository_update(&r, &next));
    let saved = match &members {
        Some(ids) => {
            state
                .store
                .update_virtual(&next, ids, ob, state.clock.now())
                .await
        }
        None => {
            state
                .store
                .update_repository(&next, ob, state.clock.now())
                .await
        }
    };
    let stored = saved.map_err(|e| match e {
        StoreError::Conflict => revision_conflict(r.revision),
        e => e.into(),
    })?;
    state.jobs.notify_enqueued();
    let upstream = |x: &Repository| {
        RepoSettings::parse(x.kind, &x.config)
            .ok()
            .and_then(|s| s.upstream_url)
    };
    if r.kind != RepoKind::Virtual
        && (stored.visibility != r.visibility
            || registry_lifecycle::content_opt_in(&stored)
                != registry_lifecycle::content_opt_in(&r))
    {
        // A content adapter may now receive files it could not before
        // (opt-in added, made public): offer the scans the waiting files
        // may now have (AD-60). Removals are enforced at lease time. The
        // update is committed: a failure here is logged, never answered
        // as the update's (review F19); the next upload or opt-in change
        // offers them again.
        if let Err(e) = state.lifecycle().enqueue_eligible(&stored).await {
            tracing::warn!(repo = %stored.id, code = %e.code, error = %e.message, "offering scans after a repository change failed");
        }
    }
    if r.kind == RepoKind::Proxy && upstream(&r) != upstream(&stored) {
        // A new upstream: what the old one listed (and where its files
        // were) no longer counts; packages are read again on their next
        // request, and the root lists none until then.
        let mut ob = Outbox::new();
        ob.job(registry_store::kinds::render_job(r.id, None));
        state
            .store
            .forget_upstream(r.id, ob, state.clock.now())
            .await?;
        state.jobs.notify_enqueued();
    }
    Ok(json_response(
        StatusCode::OK,
        repo_json(&state, &o, &stored),
    ))
}

async fn list_packages(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let (_, r) = find_repo(&state, &c, &org, &repo).await?;
    let lim = limit(&q, 100, 500)?;
    let after = decode_cursor(&q)?;
    let mut rows = if r.kind == RepoKind::Virtual {
        // A virtual resolves its members (first member holding a name).
        let mut all = state.repos.virtual_packages(&r).await?;
        all.retain(|(n, _)| after.as_deref().is_none_or(|a| n.as_str() > a));
        all.truncate(usize::try_from(lim + 1).unwrap_or(usize::MAX));
        all
    } else {
        state
            .store
            .open_packages(r.id, after.as_deref(), lim + 1)
            .await?
    };
    let more = rows.len() > usize::try_from(lim).unwrap_or(0);
    rows.truncate(usize::try_from(lim).unwrap_or(0));
    let last = rows.last().map(|(n, _)| n.clone());
    let items = rows
        .into_iter()
        .map(|(name, files)| json!({ "name": name, "files": files }))
        .collect();
    Ok(json_response(StatusCode::OK, page(items, more, last)))
}

async fn list_files(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized().into());
    }
    let (o, r) = find_repo(&state, &c, &org, &repo).await?;
    c.require(Action::Admin, &repo_target(&o, &r))?;
    let lim = limit(&q, 100, 500)?;
    let after = decode_cursor(&q)?
        .map(|c| {
            c.parse::<DecisionId>()
                .map_err(|_| invalid("cursor", "not a cursor this API gave"))
        })
        .transpose()?;
    let st = q
        .get("state")
        .map(|s| DecisionState::parse(s).ok_or_else(|| invalid("state", "not a decision state")))
        .transpose()?;
    let mut rows = state
        .store
        .list_decisions(
            r.id,
            // An empty one is no filter.
            q.get("package")
                .map(String::as_str)
                .filter(|p| !p.is_empty()),
            st,
            after,
            lim + 1,
        )
        .await?;
    let more = rows.len() > usize::try_from(lim).unwrap_or(0);
    rows.truncate(usize::try_from(lim).unwrap_or(0));
    let last = rows.last().map(|d| d.id.to_string());
    let mut items = Vec::with_capacity(rows.len());
    let mut keys = Vec::with_capacity(rows.len());
    for d in &rows {
        let v = decision_json(&state, d, false).await?;
        keys.push(
            v["artifact"]["digest"]
                .as_str()
                .and_then(|x| x.parse().ok())
                .map(|digest| registry_store::FileKey {
                    repo_id: d.repo_id,
                    package: d.package.clone(),
                    version: d.version.clone(),
                    filename: d.filename.clone(),
                    digest,
                }),
        );
        items.push(v);
    }
    // Story 7.2: each file's own SBOMs and attestations (this repository's
    // file, never the same bytes elsewhere: code review F1, F2), in one
    // query each for the page.
    let files: Vec<registry_store::FileKey> = keys.iter().flatten().cloned().collect();
    let sboms = state.repos.sboms_of(&files).await?;
    let atts = state.repos.attestations_of(&files).await?;
    for (v, key) in items.iter_mut().zip(&keys) {
        let Some(key) = key else { continue };
        v["sboms"] = Value::from(
            sboms
                .iter()
                .filter(|s| &s.file == key)
                .map(registry_repo::sbom::sbom_json)
                .collect::<Vec<_>>(),
        );
        v["attestations"] = Value::from(
            atts.iter()
                .filter(|a| &a.file == key)
                .map(|a| {
                    json!({
                        "predicate_type": a.predicate_type,
                        "publisher": a.publisher,
                        "verified_at": rfc3339(a.verified_at),
                    })
                })
                .collect::<Vec<_>>(),
        );
    }
    Ok(json_response(StatusCode::OK, page(items, more, last)))
}

pub(super) fn decision_id(text: &str) -> Result<DecisionId, Error> {
    text.parse().map_err(|_| not_found("decision"))
}

async fn get_decision(
    St(state): St<State>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let d = find_decision(&state, &c, &id, Action::Admin).await?;
    Ok(json_response(
        StatusCode::OK,
        decision_json(&state, &d, true).await?,
    ))
}

/// The edges an admin may request in E01 (api-v1 `transitionDecision`).
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AdminTransition {
    Quarantine,
    Clear,
    Yank,
    Unyank,
    /// Release of a stage-only upload (E02 AD-57): the approve edge.
    Publish,
    /// E03 (AD-66): needs `approve` on the package.
    Approve,
    ReviewReject,
}

impl From<AdminTransition> for Transition {
    fn from(t: AdminTransition) -> Self {
        match t {
            AdminTransition::Quarantine => Transition::Quarantine,
            AdminTransition::Clear => Transition::Clear,
            AdminTransition::Yank => Transition::Yank,
            AdminTransition::Unyank => Transition::Unyank,
            AdminTransition::Publish | AdminTransition::Approve => Transition::Approve,
            AdminTransition::ReviewReject => Transition::ReviewReject,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionReq {
    transition: AdminTransition,
    revision: i64,
    #[serde(default)]
    note: Option<String>,
}

async fn transition(
    St(state): St<State>,
    headers: HeaderMap,
    Path(id): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized().into());
    }
    let req: TransitionReq = body(&raw)?;
    if req.note.as_ref().is_some_and(|n| n.chars().count() > 1000) {
        return Err(invalid("note", "at most 1000 characters").into());
    }
    // Quarantine and clear need `admin` on the repository; yank and
    // un-yank `yank` on the package; publish `publish` on the package
    // (api-v1 E02 transitionDecision); approve and review_reject `approve`
    // on the package (E03 AD-66).
    let action = match req.transition {
        AdminTransition::Quarantine | AdminTransition::Clear => Action::Admin,
        AdminTransition::Yank | AdminTransition::Unyank => Action::Yank,
        AdminTransition::Publish => Action::Publish,
        AdminTransition::Approve | AdminTransition::ReviewReject => Action::Approve,
    };
    let found = find_decision(&state, &c, &id, action).await?;
    if matches!(req.transition, AdminTransition::Publish) {
        let r = state
            .store
            .repository(found.repo_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let o = state
            .store
            .org(r.org_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        // Publishing on an enforcing repository takes a trusted-publishing
        // token too (AD-57).
        super::eco::trusted_publishing_gate(&c, &o, &r)?;
        let d = state
            .lifecycle()
            .release_hold(&c.principal, found.id, req.revision, req.note.as_deref())
            .await?;
        return Ok(json_response(
            StatusCode::OK,
            decision_json(&state, &d, true).await?,
        ));
    }
    // Clearing a decision still held for `publish` releases it: the same
    // trusted-publishing gate as `publish` applies (review F17, AD-57).
    if matches!(req.transition, AdminTransition::Clear)
        && state
            .store
            .publish_hold(found.id)
            .await?
            .is_some_and(|h| h.released_at.is_none())
    {
        let r = state
            .store
            .repository(found.repo_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let o = state
            .store
            .org(r.org_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        super::eco::trusted_publishing_gate(&c, &o, &r)?;
    }
    let p = c.principal;
    let d = match req.transition {
        AdminTransition::Approve | AdminTransition::ReviewReject => {
            let revoked = revoked_approvers(&state, &found).await?;
            state
                .lifecycle()
                .review(
                    &p,
                    decision_id(&id)?,
                    matches!(req.transition, AdminTransition::Approve),
                    req.revision,
                    req.note.as_deref(),
                    &revoked,
                )
                .await?
        }
        _ => {
            state
                .lifecycle()
                .transition(
                    &p,
                    decision_id(&id)?,
                    req.transition.into(),
                    req.revision,
                    req.note.as_deref(),
                )
                .await?
        }
    };
    Ok(json_response(
        StatusCode::OK,
        decision_json(&state, &d, true).await?,
    ))
}

/// The earlier approvers of `d` whose approvals no longer count: a user
/// disabled, deleted, or no longer holding `approve` on the package (story
/// 3.2 review F19; re-checked when the review completes, story 3.3). The
/// bootstrap admin keeps its rights.
async fn revoked_approvers(state: &State, d: &Decision) -> Result<Vec<String>, Error> {
    use registry_store::{IdentityRepo, PolicyRepo};
    let approvals = state.store.approvals(d.id).await?;
    if approvals.is_empty() {
        return Ok(Vec::new());
    }
    let r = state
        .store
        .repository(d.repo_id)
        .await?
        .ok_or(StoreError::NotFound)?;
    let o = state
        .store
        .org(r.org_id)
        .await?
        .ok_or(StoreError::NotFound)?;
    let target = Target::Package {
        org: &o.name,
        repo: &r.name,
        public: r.visibility == Visibility::Public,
        package: &d.package,
    };
    let mut out = Vec::new();
    for a in approvals {
        if a.action != "approve" || a.principal_kind != "user" || out.contains(&a.person_key) {
            continue;
        }
        let still = match a.principal_id.parse::<registry_types::id::RowId>() {
            Ok(uid) => match state.store.user(uid).await? {
                Some(u) if u.state == "active" => {
                    let bindings = state.store.role_bindings(uid).await?;
                    let now = Caller::session(
                        registry_types::Principal::user(&a.principal_id, None),
                        registry_auth::authn::owner_rights(&bindings),
                        String::new(),
                    );
                    now.can(Action::Approve, &target)
                }
                _ => false,
            },
            Err(_) => false,
        };
        if !still {
            out.push(a.person_key);
        }
    }
    Ok(out)
}

/// An event as a caller sees it: one who may not read `[decide]`
/// scripts whole (not an installation admin) gets a failed evaluation's
/// code without the script's raw error, `problem` (story 4.4 review F8,
/// owner decision).
pub(super) fn event_json_for(e: &registry_store::Event, scripts: bool) -> Value {
    let mut v = event_json(e);
    let failed = e.event_type == ev::POLICY_EVALUATION_FAILED
        || e.reason.as_deref() == Some(RegistryCode::PolicyEvaluationFailed.as_str());
    if !scripts && failed {
        let payload = &mut v["payload"];
        if let Some(m) = payload.as_object_mut() {
            m.remove("problem");
        }
        if let Some(m) = payload.get_mut("detail").and_then(Value::as_object_mut) {
            m.remove("problem");
        }
    }
    v
}

/// An event as the API shows it whole (events.yaml envelope).
pub(super) fn event_json(e: &registry_store::Event) -> Value {
    json!({
        "seq": e.seq,
        "id": e.id.to_string(),
        "type": e.event_type,
        "at": rfc3339(e.at),
        "principal": {
            "kind": e.principal.kind.as_str(),
            "id": e.principal.id,
            "token_id": e.principal.token_id,
        },
        "org_id": e.org_id.map(|i| i.to_string()),
        "repo_id": e.repo_id.map(|i| i.to_string()),
        "subject": { "kind": e.subject_kind, "id": e.subject_id },
        "digest": e.digest.map(|d| d.to_string()),
        "package": e.package,
        "reason": e.reason,
        "payload": e.payload,
    })
}

async fn list_events(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let after = match q.get("after") {
        None => 0,
        Some(a) => a
            .parse::<i64>()
            .ok()
            .filter(|n| *n >= 0)
            .ok_or_else(|| invalid("after", "a seq"))?,
    };
    let lim = limit(&q, 200, 1000)?;
    let repo = q
        .get("repo_id")
        .map(|r| r.parse::<RepoId>().map_err(|_| invalid("repo_id", "an id")))
        .transpose()?;
    let events = state
        .store
        .events_after(after, lim, repo, q.get("type").map(String::as_str))
        .await?;
    let last_seq = events.last().map_or(after, |e| e.seq);
    let items: Vec<Value> = events.iter().map(event_json).collect();
    Ok(json_response(
        StatusCode::OK,
        json!({ "items": items, "last_seq": last_seq }),
    ))
}

async fn list_jobs(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let lim = limit(&q, 100, 500)?;
    let st = q
        .get("state")
        .map(|s| JobState::parse(s).ok_or_else(|| invalid("state", "not a job state")))
        .transpose()?;
    let after = decode_cursor(&q)?
        .map(|c| {
            c.parse::<JobId>()
                .map_err(|_| invalid("cursor", "not a cursor this API gave"))
        })
        .transpose()?;
    let mut jobs = state
        .store
        .list_jobs(st, q.get("kind").map(String::as_str), after, lim + 1)
        .await?;
    let more = jobs.len() > usize::try_from(lim).unwrap_or(0);
    jobs.truncate(usize::try_from(lim).unwrap_or(0));
    let last = jobs.last().map(|j| j.id.to_string());
    let items = jobs
        .into_iter()
        .map(|j| {
            json!({
                "id": j.id.to_string(),
                "kind": j.kind,
                "pool": j.pool,
                "state": j.state.as_str(),
                "priority": j.priority,
                "attempts": j.attempts,
                "max_attempts": j.max_attempts,
                "not_before": rfc3339(j.not_before),
                "lease_holder": j.lease_holder,
                "lease_expires_at": j.lease_expires_at.map(rfc3339),
                "last_error": j.last_error,
                "created_at": rfc3339(j.created_at),
                // E03: what an operator (and the adapter kit) needs to
                // see a scan's subject, adapter and outcome.
                "idempotency_key": j.idempotency_key,
                "fencing": j.fencing,
                "subject_digest": j.subject_digest.map(|d| d.to_string()),
                "payload": j.payload,
                "result": j.result,
            })
        })
        .collect();
    Ok(json_response(StatusCode::OK, page(items, more, last)))
}

/// Closed UTC days (api-v1 `listSnapshotDays`), oldest first.
async fn list_snapshots(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    // Public, but a refused credential is never served as anonymous.
    caller(&state, &headers).await?;
    let date = |key: &str| -> Result<Option<&str>, Error> {
        match q.get(key).map(String::as_str) {
            None => Ok(None),
            Some(d) if registry_types::time::parse_utc_date(d).is_some() => Ok(Some(d)),
            Some(_) => Err(invalid(key, "a date YYYY-MM-DD")),
        }
    };
    let (from, to) = (date("from")?, date("to")?);
    let lim = limit(&q, 1000, 1000)?;
    let items: Vec<Value> = state
        .store
        .list_snapshot_days(from, to, lim)
        .await?
        .into_iter()
        .map(|d| json!({ "date": d.date, "last_seq": d.last_seq, "closed_at": rfc3339(d.closed_at) }))
        .collect();
    Ok(json_response(StatusCode::OK, json!({ "items": items })))
}

async fn meta(St(state): St<State>, headers: HeaderMap) -> ApiResult {
    // Public, but a refused credential is never served as anonymous.
    caller(&state, &headers).await?;
    let types: Vec<Value> = state
        .repos
        .types()
        .all()
        .iter()
        .map(|t| {
            let m = t.manifest();
            json!({
                "name": m.name,
                "default_hold": format_duration(m.default_hold),
                "script_digest": t.script_digest(),
                "family": t.family(),
            })
        })
        .collect();
    let roles: Vec<&str> = state
        .config
        .server
        .roles
        .iter()
        .map(|r| match r {
            crate::config::Role::Serve => "serve",
            crate::config::Role::Scheduler => "scheduler",
        })
        .collect();
    Ok(json_response(
        StatusCode::OK,
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "schema": state.store.schema_version(),
            "store": state.store.backend_name(),
            "blobs": "fs",
            "roles": roles,
            "scheduler_active": state.scheduler_active.load(std::sync::atomic::Ordering::SeqCst),
            "repo_types": types,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoTypeLoad {
    /// The Starlark script, as text (host-api-v1).
    script: String,
}

/// `PUT /api/v1/repo-types/{name}` (E04 story 4.2): loads or replaces a
/// Starlark repository type without a release. Installation admins only:
/// scripts are operator-installed (PRD OQ-45). `201` for a new type,
/// `200` for a replaced one; a changed script is an audited
/// `repo_type.loaded` event and re-renders the type's repositories.
async fn load_repo_type(
    St(state): St<State>,
    headers: HeaderMap,
    Path(name): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let c = require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let req: RepoTypeLoad = body(&raw)?;
    let (t, previous, queued) = state
        .extensions
        .load_api(
            &state.repos,
            &state.store,
            &state.clock,
            &c.principal,
            &name,
            &req.script,
        )
        .await?;
    let m = registry_repo::types::RepoType::manifest(t.as_ref());
    let status = if previous.is_some() {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok(json_response(
        status,
        json!({
            "name": m.name,
            "api": m.api,
            "source": "api",
            "script_digest": t.digest(),
            "previous_digest": previous,
            "default_hold": format_duration(m.default_hold),
            "rerender_repositories": queued,
        }),
    ))
}

/// `DELETE /api/v1/repo-types/{name}` (story 10.3, code review 10.1
/// F284): restores the bundled script of a bundled type an admin-API
/// script replaced. Installation admins only, as the PUT. `200` with the
/// bundled digest; `restored: false` when no API script was in force.
async fn restore_repo_type(
    St(state): St<State>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult {
    let c = require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let (digest, restored) = state
        .extensions
        .restore_bundled(
            &state.repos,
            &state.store,
            &state.clock,
            &c.principal,
            &name,
        )
        .await?;
    let (previous, queued) = match &restored {
        Some((p, q)) => (p.clone(), *q),
        None => (None, 0),
    };
    Ok(json_response(
        StatusCode::OK,
        json!({
            "name": name,
            "source": "bundled",
            "script_digest": digest,
            "previous_digest": previous,
            "restored": restored.is_some(),
            "rerender_repositories": queued,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedEntry {
    name: String,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedReq {
    #[serde(default)]
    packages: Option<Vec<SeedEntry>>,
    #[serde(default)]
    top: Option<u32>,
    /// Story 5.3: import the packages as a historical set dated this day.
    #[serde(default)]
    as_of: Option<String>,
}

fn seed_json(org: &str, repo: &str, st: &SeedStatus) -> Value {
    json!({
        "id": st.seed.id.to_string(),
        "org": org,
        "repo": repo,
        "state": st.state,
        "total": st.seed.planned.then_some(st.seed.total),
        "processed": st.progress.processed,
        "enqueued": st.progress.enqueued,
        "already_known": st.progress.already_known,
        "unknown": st.progress.unknown,
        "failed": st.progress.failed,
        "error": st.error,
        "as_of": st.seed.request.get("as_of"),
        "created_at": rfc3339(st.seed.created_at),
        "updated_at": rfc3339(st.seed.updated_at),
    })
}

/// `POST /orgs/{org}/repos/{repo}/seeds` (api-v1 `seedRepo`): records a
/// background seed of listed packages or of the upstream's top N and
/// answers `202` at once; the metadata reads and fetches run as jobs,
/// followed with `GET …/seeds/{id}`.
async fn seed(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    raw: Bytes,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized().into());
    }
    let (o, r) = find_repo(&state, &c, &org, &repo).await?;
    c.require(Action::Admin, &repo_target(&o, &r))?;
    let p = c.principal;
    let req: SeedReq = body(&raw)?;
    if r.kind != RepoKind::Proxy {
        return Err(Error::new(
            RegistryCode::RepoKindMismatch,
            "only a proxy repository can be seeded",
        )
        .with_detail(json!({ "kind": r.kind.as_str() }))
        .into());
    }
    let packages = match (req.packages, req.top) {
        (Some(p), None) if p.len() <= 10_000 => p,
        (None, Some(n)) if (1..=10_000).contains(&n) => Vec::new(),
        (Some(_), None) => return Err(invalid("packages", "at most 10000").into()),
        (None, Some(_)) => return Err(invalid("top", "an integer from 1 to 10000").into()),
        _ => return Err(invalid("packages", "exactly one of packages and top").into()),
    };
    let seed = state
        .repos
        .start_seed(
            &p,
            &r,
            packages
                .into_iter()
                .map(|e| SeedPackage {
                    name: e.name,
                    version: e.version,
                })
                .collect(),
            req.top,
            req.as_of.as_deref(),
        )
        .await?;
    let status = state
        .repos
        .seed_status(&r, seed.id)
        .await?
        .ok_or_else(|| not_found("seed"))?;
    let mut resp = json_response(StatusCode::ACCEPTED, seed_json(&o.name, &r.name, &status));
    if let Ok(v) = axum::http::HeaderValue::from_str(&format!(
        "/api/v1/orgs/{}/repos/{}/seeds/{}",
        o.name, r.name, seed.id
    )) {
        resp.headers_mut().insert(axum::http::header::LOCATION, v);
    }
    Ok(resp)
}

/// `GET /orgs/{org}/repos/{repo}/seeds/{id}` (api-v1 `getSeed`): how far a
/// seed got, and its report once `done`.
async fn get_seed(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo, id)): Path<(String, String, String)>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized().into());
    }
    let (o, r) = find_repo(&state, &c, &org, &repo).await?;
    c.require(Action::Admin, &repo_target(&o, &r))?;
    let id: RowId = id.parse().map_err(|_| not_found("seed"))?;
    let status = state
        .repos
        .seed_status(&r, id)
        .await?
        .ok_or_else(|| not_found("seed"))?;
    Ok(json_response(
        StatusCode::OK,
        seed_json(&o.name, &r.name, &status),
    ))
}

/// The repository and the package target of an SBOM route. Attaching
/// needs `publish` on the package; reading needs `read`. A caller who may
/// neither publish nor read gets the uniform `401` (INV-7).
async fn sbom_target(
    state: &State,
    c: &Caller,
    (org, repo): (&str, &str),
    package: &str,
    write: bool,
) -> Result<(Organisation, Repository, String), Error> {
    let o = state.store.org_by_name(org).await?;
    let r = match &o {
        Some(o) => state.store.repository_by_name(o.id, repo).await?,
        None => None,
    };
    let (Some(o), Some(r)) = (o, r) else {
        if c.kind != CallerKind::Worker && c.can(Action::Read, &Target::Org(org)) {
            return Err(not_found("repository"));
        }
        return Err(super::unauthorized());
    };
    let t = state.repos.repo_type(&r)?;
    let pkg = t.normalise_name(package).map_err(|e| e.into_error())?;
    let target = Target::Package {
        org: &o.name,
        repo: &r.name,
        public: r.visibility == Visibility::Public,
        package: &pkg,
    };
    let action = if write { Action::Publish } else { Action::Read };
    if !c.can(action, &target) {
        c.read_gate(&repo_target(&o, &r))?;
        c.require(action, &target)?;
    }
    if write && o.state == OrgState::Disabled {
        return Err(Error::new(
            RegistryCode::OrgDisabled,
            "the organisation is disabled; its repositories take no writes",
        ));
    }
    Ok((o, r, pkg))
}

type FilePath = Path<(String, String, String, String, String)>;

async fn attach_sbom(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo, package, version, filename)): FilePath,
    raw: Bytes,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized().into());
    }
    let (_, r, pkg) = sbom_target(&state, &c, (&org, &repo), &package, true).await?;
    let (s, created) = state
        .repos
        .attach_sbom(&c.principal, &r, (&pkg, &version, &filename), raw)
        .await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok(json_response(status, registry_repo::sbom::sbom_json(&s)))
}

async fn list_sboms(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo, package, version, filename)): FilePath,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let (_, r, pkg) = sbom_target(&state, &c, (&org, &repo), &package, false).await?;
    let items: Vec<Value> = state
        .repos
        .file_sboms(&r, (&pkg, &version, &filename))
        .await?
        .iter()
        .map(registry_repo::sbom::sbom_json)
        .collect();
    Ok(json_response(StatusCode::OK, json!({ "items": items })))
}

async fn get_sbom(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo, package, version, filename, digest)): Path<(
        String,
        String,
        String,
        String,
        String,
        String,
    )>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let (_, r, pkg) = sbom_target(&state, &c, (&org, &repo), &package, false).await?;
    let digest: registry_types::Digest = digest
        .parse()
        .map_err(|_| invalid("digest", "sha256:<64 hex>"))?;
    let inm = headers
        .get(axum::http::header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    let served = state
        .repos
        .sbom_document(&r, (&pkg, &version, &filename), digest, inm)
        .await?;
    Ok(super::eco::stored_response(&r, served, false))
}

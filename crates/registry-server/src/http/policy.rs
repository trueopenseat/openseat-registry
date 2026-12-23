//! E03 story 3.2 routes of `/api/v1` (api-v1.openapi.yaml E03 copy):
//! organisation and repository policy sets, policy revisions and the
//! review queue (AD-63, AD-66).

use super::api::{
    ApiResult, decision_json, find_org, find_repo, invalid, json_response, repo_target,
};
use super::{State, caller, not_found};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State as St};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use registry_auth::{Action, Caller, CallerKind, Target};
use registry_lifecycle::Effective;
use registry_lifecycle::policy::{self, CheckError, PolicySet, Stated};
use registry_store::kinds::reevaluate_repo_job;
use registry_store::{
    LifecycleRepo, NewEvent, OrgRepo, Organisation, Outbox, PolicyRepo, PolicyRevisionRow,
    PolicySetRow, Repository, RepositoryRepo, StoreError,
};
use registry_types::event::{self as ev, subject};
use registry_types::id::{DecisionId, RepoId, RowId};
use registry_types::time::rfc3339;
use registry_types::{DecisionState, Error, RegistryCode, Visibility};
use serde_json::{Value, json};
use std::collections::HashMap;

pub fn router() -> Router<State> {
    Router::new()
        .route(
            "/orgs/{org}/policy",
            get(get_org_policy).put(put_org_policy),
        )
        .route(
            "/orgs/{org}/repos/{repo}/policy",
            get(get_repo_policy)
                .put(put_repo_policy)
                .delete(delete_repo_policy),
        )
        .route("/policy-revisions/{revision}", get(get_revision))
        .route("/review-queue", get(review_queue))
}

/// Whether `c` may read `[decide]` scripts whole: their text and raw
/// errors are the operator's, an installation admin's (story 4.4 review
/// F8, owner decision; OQ-45). Everyone else sees a script's digest and
/// policy api only.
fn sees_scripts(c: &Caller) -> bool {
    c.kind != CallerKind::Worker && c.can(Action::Admin, &Target::Installation)
}

/// A set's TOML without its `[decide]` table, for a caller who may not
/// read the script; `None` when it states none (the text is shown as
/// saved).
fn source_without_script(source: &str) -> Option<String> {
    let mut t: toml::Table = source.parse().ok()?;
    t.remove("decide")?;
    Some(t.to_string())
}

fn set_json(row: &PolicySetRow, scripts: bool) -> Value {
    let normalised = serde_json::from_str::<Value>(&row.normalised).unwrap_or(Value::Null);
    let withheld = (!scripts)
        .then(|| source_without_script(&row.source))
        .flatten();
    let mut v = json!({
        "scope": if row.repo_id.is_some() { "repo" } else { "org" },
        "source": withheld.as_deref().unwrap_or(&row.source),
        "normalised": if scripts { normalised } else { policy::without_script(&normalised) },
        "revision": row.revision,
        "updated_at": rfc3339(row.updated_at),
    });
    if withheld.is_some() {
        // The source is shown without its `[decide]` table; `normalised`
        // keeps the script's digest and api.
        v["script_withheld"] = json!(true);
    }
    v
}

/// The TOML body of a policy save, parsed and validated (strict), with
/// every adapter it requires registered.
fn parse_body(state: &State, raw: &Bytes) -> Result<(String, Stated), Error> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| {
            Error::new(RegistryCode::PolicyInvalid, "the policy set is not valid")
                .with_detail(json!({ "field": "", "problem": "not UTF-8 text" }))
        })?
        .to_owned();
    let stated = Stated::parse(&text)?;
    for a in stated.required_adapters() {
        if state.lifecycle().scanner(&a).is_none() {
            return Err(Error::new(
                RegistryCode::PolicyUnknownAdapter,
                "required_adapters names an adapter that is not registered",
            )
            .with_detail(json!({ "adapter": a })));
        }
    }
    Ok((text, stated))
}

/// A change to a set's `[decide]` script (E04 story 4.4): attaching,
/// replacing or removing one is the operator's (PRD OQ-45: extensions are
/// operator-installed), so it needs `admin` on the installation; a new
/// script must load and declare a policy api this host runs.
async fn check_decide(
    state: &State,
    c: &registry_auth::Caller,
    before: Option<&Stated>,
    after: Option<&Stated>,
) -> Result<(), Error> {
    let b = before.and_then(Stated::decide);
    let a = after.and_then(Stated::decide);
    if b == a {
        return Ok(());
    }
    c.require(Action::Admin, &Target::Installation)?;
    let Some(a) = a else { return Ok(()) };
    let invalid = |field: &str, problem: String| {
        Error::new(RegistryCode::PolicyInvalid, "the policy set is not valid")
            .with_detail(json!({ "field": field, "problem": problem }))
    };
    match state.lifecycle().scripts().check(&a.script).await {
        Ok(api) => match a.api {
            Some(stated) if stated != api => Err(invalid(
                "decide.api",
                format!("the table states api {stated}; the script declares policy(api = {api})"),
            )),
            _ => Ok(()),
        },
        Err(CheckError::Unsupported { api }) => Err(Error::new(
            RegistryCode::ExtApiUnsupported,
            format!("the decide() script declares policy api {api}, which this host does not run"),
        )
        .with_detail(json!({ "api": api, "supported": registry_ext::Apis::POLICY.supported() }))),
        Err(CheckError::Invalid(m)) => Err(invalid("decide.script", m)),
        Err(CheckError::Fault(e)) => Err(e),
    }
}

/// The revision a save commits against: the caller's `If-Match`, else
/// the revision this request read (`Some(0)`: there was none). The checks
/// of the save (who may change `[decide]`, narrowing) were made against
/// the set as read, so a set changed meanwhile must refuse the write
/// (`conflict.revision`), never overwrite it: otherwise a save that read
/// no script could drop one attached meanwhile, without the installation
/// admin's right (story 4.4 review B7).
fn commit_against(expected: Option<i64>, read: Option<&PolicySetRow>) -> Option<i64> {
    expected.or(Some(read.map_or(0, |r| r.revision)))
}

/// `If-Match`: the set revision read last (compare-and-set).
fn if_match(headers: &HeaderMap) -> Result<Option<i64>, Error> {
    match headers.get("if-match") {
        None => Ok(None),
        Some(v) => v
            .to_str()
            .ok()
            .map(|t| t.trim().trim_matches('"'))
            .and_then(|t| t.parse::<i64>().ok())
            .filter(|n| *n >= 0)
            .map(Some)
            .ok_or_else(|| invalid("If-Match", "the revision of the set read last")),
    }
}

fn stated_of(row: Option<&PolicySetRow>) -> Result<Option<Stated>, Error> {
    row.map(|r| Stated::parse(&r.source)).transpose()
}

async fn repos_of(state: &State, org: &Organisation) -> Result<Vec<Repository>, Error> {
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = state
            .store
            .list_repositories(org.id, after.as_deref(), 200)
            .await?;
        let Some(last) = page.last() else {
            return Ok(out);
        };
        after = Some(last.name.clone());
        out.extend(page);
    }
}

fn revision_row(set: &PolicySet, now: i64) -> PolicyRevisionRow {
    PolicyRevisionRow {
        hash: set.revision().to_owned(),
        created_at: now,
        normalised: set.canonical(),
    }
}

fn conflict(e: StoreError) -> Error {
    match e {
        StoreError::Conflict => Error::new(
            RegistryCode::ConflictRevision,
            "the policy set changed since it was read",
        ),
        other => other.into(),
    }
}

async fn get_org_policy(
    St(state): St<State>,
    headers: HeaderMap,
    Path(org): Path<String>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    c.require(Action::Read, &Target::Org(&org))?;
    let o = find_org(&state, &org).await?;
    let row = state
        .store
        .policy_set(o.id, None)
        .await?
        .ok_or_else(|| not_found("policy_set"))?;
    Ok(json_response(
        StatusCode::OK,
        set_json(&row, sees_scripts(&c)),
    ))
}

/// Saves the organisation default (AD-63): every repository whose
/// effective revision changes gets a `policy.reevaluate` job (no scans).
async fn put_org_policy(
    St(state): St<State>,
    headers: HeaderMap,
    Path(org): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    c.require(Action::Admin, &Target::Org(&org))?;
    let o = find_org(&state, &org).await?;
    let (text, stated) = parse_body(&state, &raw)?;
    let expected = if_match(&headers)?;
    let now = state.clock.now();
    let existing = state.store.policy_set(o.id, None).await?;
    let old_org = stated_of(existing.as_ref())?;
    check_decide(&state, &c, old_org.as_ref(), Some(&stated)).await?;
    let org_set = PolicySet::org(Some(&stated));
    let mut revisions = vec![revision_row(&org_set, now)];
    let mut changed = Vec::new();
    let mut overridden = Vec::new();
    let mut ob = Outbox::new();
    for r in repos_of(&state, &o).await? {
        let own = state.store.policy_set(o.id, Some(r.id)).await?;
        let own = stated_of(own.as_ref())?;
        let before = Effective::of(old_org.clone(), own.clone());
        let after = Effective::of(Some(stated.clone()), own);
        if !after.overridden.is_empty() {
            overridden.push(json!({ "repo": r.name, "keys": after.overridden }));
        }
        if before.set.revision() != after.set.revision() {
            revisions.push(revision_row(&after.set, now));
            changed.push(json!({ "repo_id": r.id.to_string(), "revision": after.set.revision() }));
        }
        // Every repository is re-evaluated, changed or not: the sets above
        // were read before the write, so a repository set saved or
        // deleted meanwhile can make `changed` stale. The job reads the
        // sets as they are when it runs, after this commit (review R17).
        ob.job(reevaluate_repo_job(r.id));
    }
    let id = existing.as_ref().map_or_else(RowId::new, |e| e.id);
    let set_revision = existing.as_ref().map_or(1, |e| e.revision + 1);
    ob.event(
        NewEvent::new(
            ev::POLICY_UPDATED,
            &c.principal,
            subject::POLICY_SET,
            id,
            json!({
                "scope": "org",
                "set_revision": set_revision,
                "deleted": false,
                "effective_revision": org_set.revision(),
                "effective_revisions": changed,
            }),
        )
        .org(o.id),
    );
    let row = PolicySetRow {
        id,
        created_at: now,
        updated_at: now,
        revision: set_revision,
        org_id: o.id,
        repo_id: None,
        source: text,
        normalised: org_set.canonical(),
    };
    let expected = commit_against(expected, existing.as_ref());
    let stored = state
        .store
        .put_policy_set(&row, expected, &revisions, ob, now)
        .await
        .map_err(conflict)?;
    state.jobs.notify_enqueued();
    let mut out = set_json(&stored, sees_scripts(&c));
    out["effective_revision"] = json!(org_set.revision());
    out["overridden_keys"] = json!(overridden);
    Ok(json_response(StatusCode::OK, out))
}

/// The repository's sets and effective policy (api-v1 `RepoPolicy`).
async fn repo_policy_json(
    state: &State,
    o: &Organisation,
    r: &Repository,
    scripts: bool,
) -> Result<Value, Error> {
    let org_row = state.store.policy_set(o.id, None).await?;
    let own_row = state.store.policy_set(o.id, Some(r.id)).await?;
    let eff = Effective::of(stated_of(org_row.as_ref())?, stated_of(own_row.as_ref())?);
    // A family's repository is its format's media types (code review
    // 10.3 B4).
    let media: Vec<String> = state
        .repos
        .repo_type(r)
        .map(|t| t.manifest().media_types.clone())
        .unwrap_or_default();
    let mut required: Vec<String> = media
        .iter()
        .flat_map(|m| state.lifecycle().required_in(&eff.set, m))
        .map(|s| s.name.clone())
        .collect();
    required.sort();
    required.dedup();
    Ok(json!({
        "repo_set": own_row.as_ref().map(|s| set_json(s, scripts)),
        "org_set": org_row.as_ref().map(|s| set_json(s, scripts)),
        "effective": if scripts {
            eff.set.normalised().clone()
        } else {
            policy::without_script(eff.set.normalised())
        },
        "effective_revision": eff.set.revision(),
        "overridden_keys": eff.overridden,
        "required_adapters": required,
    }))
}

async fn get_repo_policy(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    let (o, r) = find_repo(&state, &c, &org, &repo).await?;
    c.require(Action::Read, &repo_target(&o, &r))?;
    Ok(json_response(
        StatusCode::OK,
        repo_policy_json(&state, &o, &r, sees_scripts(&c)).await?,
    ))
}

/// Saves or removes a repository set: a stated key looser than the
/// organisation's effective value is `policy.widens_default`.
async fn save_repo_policy(
    state: &State,
    headers: &HeaderMap,
    org: &str,
    repo: &str,
    body: Option<&Bytes>,
) -> Result<Value, Error> {
    let c = caller(state, headers).await?;
    let (o, r) = find_repo(state, &c, org, repo).await?;
    c.require(Action::Admin, &repo_target(&o, &r))?;
    let parsed = body.map(|b| parse_body(state, b)).transpose()?;
    let org_row = state.store.policy_set(o.id, None).await?;
    let org_stated = stated_of(org_row.as_ref())?;
    if let Some((_, stated)) = &parsed
        && let Some(w) = PolicySet::org(org_stated.as_ref())
            .widenings(stated)
            .into_iter()
            .next()
    {
        return Err(w.error());
    }
    let expected = if_match(headers)?;
    let now = state.clock.now();
    let existing = state.store.policy_set(o.id, Some(r.id)).await?;
    let old_own = stated_of(existing.as_ref())?;
    check_decide(state, &c, old_own.as_ref(), parsed.as_ref().map(|(_, s)| s)).await?;
    let before = Effective::of(org_stated.clone(), old_own);
    let after = Effective::of(org_stated, parsed.as_ref().map(|(_, s)| s.clone()));
    let mut ob = Outbox::new();
    let mut changed = Vec::new();
    let mut revisions = Vec::new();
    if before.set.revision() != after.set.revision() {
        revisions.push(revision_row(&after.set, now));
        changed.push(json!({ "repo_id": r.id.to_string(), "revision": after.set.revision() }));
    }
    // Always: the organisation's set was read before the write and may
    // have changed meanwhile (review R17); the job reads the sets as
    // they are after this commit.
    ob.job(reevaluate_repo_job(r.id));
    let id = existing.as_ref().map_or_else(RowId::new, |e| e.id);
    let set_revision = existing.as_ref().map_or(1, |e| e.revision + 1);
    ob.event(
        NewEvent::new(
            ev::POLICY_UPDATED,
            &c.principal,
            subject::POLICY_SET,
            id,
            json!({
                "scope": "repo",
                "set_revision": set_revision,
                "deleted": parsed.is_none(),
                "effective_revision": after.set.revision(),
                "effective_revisions": changed,
            }),
        )
        .repo(o.id, r.id),
    );
    let expected = commit_against(expected, existing.as_ref());
    match parsed {
        Some((text, _)) => {
            let row = PolicySetRow {
                id,
                created_at: now,
                updated_at: now,
                revision: set_revision,
                org_id: o.id,
                repo_id: Some(r.id),
                source: text,
                normalised: after.set.canonical(),
            };
            state
                .store
                .put_policy_set(&row, expected, &revisions, ob, now)
                .await
                .map_err(conflict)?;
        }
        None => {
            if existing.is_none() {
                return Err(not_found("policy_set"));
            }
            state
                .store
                .delete_policy_set(o.id, r.id, expected, &revisions, ob, now)
                .await
                .map_err(conflict)?;
        }
    }
    state.jobs.notify_enqueued();
    repo_policy_json(state, &o, &r, sees_scripts(&c)).await
}

async fn put_repo_policy(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
    raw: Bytes,
) -> ApiResult {
    let v = save_repo_policy(&state, &headers, &org, &repo, Some(&raw)).await?;
    Ok(json_response(StatusCode::OK, v))
}

async fn delete_repo_policy(
    St(state): St<State>,
    headers: HeaderMap,
    Path((org, repo)): Path<(String, String)>,
) -> ApiResult {
    save_repo_policy(&state, &headers, &org, &repo, None).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// An effective set by revision (immutable). Needs `admin` on `*`; the
/// built-in default is always known.
async fn get_revision(
    St(state): St<State>,
    headers: HeaderMap,
    Path(revision): Path<String>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    c.require(Action::Admin, &Target::Installation)?;
    let builtin = PolicySet::builtin();
    let (normalised, created_at) = if revision == builtin.revision() {
        (builtin.normalised().clone(), None)
    } else {
        let row = state
            .store
            .policy_revision(&revision)
            .await?
            .ok_or_else(|| not_found("policy_revision"))?;
        (
            serde_json::from_str(&row.normalised).unwrap_or(Value::Null),
            Some(rfc3339(row.created_at)),
        )
    };
    Ok(json_response(
        StatusCode::OK,
        json!({ "revision": revision, "normalised": normalised, "created_at": created_at }),
    ))
}

/// The review queue (AD-66): current `awaiting_review` decisions the
/// caller may approve (`approve` on the package's scope), oldest first. A
/// stage-only upload held for `publish` (reason `auth.publish_required`,
/// AD-57) waits for a publisher, not a reviewer, and is not listed.
async fn review_queue(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized().into());
    }
    let limit = match q.get("limit") {
        None => 200,
        Some(l) => l
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=1000).contains(n))
            .ok_or_else(|| invalid("limit", "an integer from 1 to 1000"))?,
    };
    let only_org = q.get("org").cloned();
    let only_repo = q.get("repo").cloned();
    let mut after: Option<DecisionId> = match q.get("cursor").filter(|c| !c.is_empty()) {
        None => None,
        Some(c) => Some(
            c.parse()
                .map_err(|_| invalid("cursor", "a next_cursor from this queue"))?,
        ),
    };
    // Pages of the installation's awaiting_review decisions, by id (the
    // queue alone, never every repository; review R20), kept where the
    // caller may approve.
    let mut repos: HashMap<RepoId, Option<(Organisation, Repository)>> = HashMap::new();
    let mut found = Vec::new();
    'pages: loop {
        let page = state
            .store
            .decisions_in_state(DecisionState::AwaitingReview, after, 200)
            .await?;
        let Some(last) = page.last() else { break };
        after = Some(last.id);
        for d in page {
            if d.reason.as_deref() == Some(RegistryCode::AuthPublishRequired.as_str()) {
                continue;
            }
            let pair = match repos.entry(d.repo_id) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let pair = match state.store.repository(d.repo_id).await? {
                        Some(r) => state.store.org(r.org_id).await?.map(|o| (o, r)),
                        None => None,
                    };
                    e.insert(pair)
                }
            };
            let Some((o, r)) = pair.as_ref() else {
                continue;
            };
            if only_org.as_ref().is_some_and(|n| *n != o.name)
                || only_repo.as_ref().is_some_and(|n| *n != r.name)
            {
                continue;
            }
            let t = Target::Package {
                org: &o.name,
                repo: &r.name,
                public: r.visibility == Visibility::Public,
                package: &d.package,
            };
            if c.kind != CallerKind::Worker && c.can(Action::Approve, &t) {
                found.push(d);
                if found.len() > limit {
                    break 'pages;
                }
            }
        }
    }
    let more = found.len() > limit;
    found.truncate(limit);
    let mut items = Vec::with_capacity(found.len());
    for d in &found {
        items.push(decision_json(&state, d, true).await?);
    }
    let next = if more {
        found.last().map(|d| d.id.to_string())
    } else {
        None
    };
    Ok(json_response(
        StatusCode::OK,
        json!({ "items": items, "next_cursor": next }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(revision: i64) -> PolicySetRow {
        PolicySetRow {
            id: RowId::new(),
            created_at: 0,
            updated_at: 0,
            revision,
            org_id: registry_types::id::OrgId::new(),
            repo_id: None,
            source: String::new(),
            normalised: String::new(),
        }
    }

    /// Review B7: a save without `If-Match` commits against the revision
    /// it read, so a set changed between the read (and the `[decide]`
    /// check made on it) and the write is refused, not overwritten.
    #[test]
    fn a_save_commits_against_what_it_read() {
        assert_eq!(commit_against(None, None), Some(0), "none was read");
        assert_eq!(commit_against(None, Some(&row(4))), Some(4));
        assert_eq!(
            commit_against(Some(2), Some(&row(4))),
            Some(2),
            "If-Match wins"
        );
    }
}

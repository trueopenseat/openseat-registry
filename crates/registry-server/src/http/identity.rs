//! Users, role bindings and tokens under `/api/v1` (api-v1 E02 copy:
//! `/users`, `/users/me`, `/users/{id}/roles`, `/tokens`; arch-epic-e02
//! AD-47, AD-48, AD-50). In story 2.1 managing users and bindings needs
//! `admin` on `*`; a user manages their own tokens.

use super::{ApiError, State, caller, not_found, require};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State as St};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use base64::Engine;
use registry_auth::authn::{kinds, owner_rights};
use registry_auth::caller::within;
use registry_auth::grant::to_json;
use registry_auth::{Action, Caller, CallerKind, Grant, Resource, Role, Target};
use registry_store::{
    IdentityRepo, NewEvent, OrgRepo, Outbox, RepositoryRepo, RoleBinding, StoreError, TokenFilter,
    TokenRow, User,
};
use registry_types::event::{self as ev, subject};
use registry_types::id::{OrgId, RepoId, RowId};
use registry_types::time::rfc3339;
use registry_types::{Error, Millis, RegistryCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::HashMap;

type ApiResult = Result<Response, ApiError>;

pub fn router() -> Router<State> {
    Router::new()
        .route("/users", get(list_users).post(create_user))
        .route("/users/me", get(me))
        .route("/users/{user_id}", get(get_user))
        .route("/users/{user_id}/roles", get(list_roles).post(grant_role))
        .route("/users/{user_id}/roles/{binding_id}", delete(revoke_role))
        .route("/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{token_id}", get(get_token).delete(revoke_token))
}

fn body<T: DeserializeOwned>(bytes: &Bytes) -> Result<T, Error> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    serde_path_to_error::deserialize(&mut de).map_err(|e| {
        invalid(&e.path().to_string(), &e.inner().to_string())
            .with_message("the request body is not valid")
    })
}

trait WithMessage {
    fn with_message(self, m: &str) -> Self;
}

impl WithMessage for Error {
    fn with_message(mut self, m: &str) -> Self {
        m.clone_into(&mut self.message);
        self
    }
}

fn invalid(field: &str, problem: &str) -> Error {
    Error::new(RegistryCode::RequestInvalid, "the request is not valid")
        .with_detail(json!({ "field": field, "problem": problem }))
}

fn limit(q: &HashMap<String, String>) -> Result<usize, Error> {
    match q.get("limit") {
        None => Ok(100),
        Some(l) => l
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=500).contains(n))
            .ok_or_else(|| invalid("limit", "an integer from 1 to 500")),
    }
}

fn cursor(q: &HashMap<String, String>) -> Result<Option<String>, Error> {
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

fn page(items: Vec<Value>, next: Option<&str>) -> Response {
    let next = next.map(|k| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(k.as_bytes()));
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "next_cursor": next })),
    )
        .into_response()
}

/// `admin` on `*` (installation).
fn is_installation_admin(c: &Caller) -> bool {
    c.kind != CallerKind::Worker && c.can(Action::Admin, &Target::Installation)
}

/// The caller must be an installation admin (A3, story 2.1).
fn require_admin(c: &Caller) -> Result<(), Error> {
    c.require(Action::Admin, &Target::Installation)
}

/// The caller of a `/tokens` route: never a `julia_access` token (code
/// review 9.1 F127). Such a token sits in plaintext in every depot's
/// `auth.toml` and only reads; it neither mints a token that outlives its
/// refresh token nor lists or revokes its owner's.
async fn token_caller(state: &State, headers: &HeaderMap) -> Result<Caller, Error> {
    let c = caller(state, headers).await?;
    if c.kind == CallerKind::JuliaAccess {
        return Err(registry_auth::caller::forbidden(
            Action::Admin,
            &Target::Installation,
        ));
    }
    Ok(c)
}

/// The user id of a caller using a personal token.
fn own_user(c: &Caller) -> Option<&str> {
    (c.kind == CallerKind::User)
        .then_some(c.principal.id.as_deref())
        .flatten()
}

fn user_json(u: &User) -> Value {
    json!({
        "id": u.id.to_string(),
        "login": u.login,
        "display_name": u.display_name,
        "email": u.email,
        "state": u.state,
        "idp": u.idp_issuer.as_ref().zip(u.idp_subject.as_ref())
            .map(|(i, s)| json!({ "issuer": i, "subject": s })),
        "last_login_at": u.last_login_at.map(rfc3339),
        "revision": u.revision,
        "created_at": rfc3339(u.created_at),
        "updated_at": rfc3339(u.updated_at),
    })
}

fn binding_json(b: &RoleBinding) -> Value {
    let grants = Role::parse(&b.role)
        .zip(Resource::parse(&b.resource))
        .and_then(|(r, on)| r.expand(&on).ok())
        .unwrap_or_default();
    json!({
        "id": b.id.to_string(),
        "user_id": b.user_id.to_string(),
        "role": b.role,
        "resource": b.resource,
        "source": b.source,
        "grants": to_json(&grants),
        "created_at": rfc3339(b.created_at),
    })
}

fn token_state(t: &TokenRow, now: Millis) -> &'static str {
    if t.revoked_at.is_some() {
        "revoked"
    } else if t.expires_at.is_some_and(|e| now >= e) {
        "expired"
    } else {
        "active"
    }
}

/// A token as listings show it: never its value, only `osr_…<last4>`.
fn token_json(t: &TokenRow, now: Millis) -> Value {
    json!({
        "id": t.id.to_string(),
        "kind": t.kind,
        "name": t.name,
        "hint": t.hint,
        "owner": { "kind": t.owner_kind, "id": t.owner_id },
        "grants": t.grants,
        "state": token_state(t, now),
        "expires_at": t.expires_at.map(rfc3339),
        "revoked_at": t.revoked_at.map(rfc3339),
        "federated": t.fed_issuer.as_ref().map(|issuer| json!({
            "issuer": issuer,
            "subject": t.fed_subject,
            "rule_id": t.owner_id,
            "jti": t.fed_jti,
            "claims": t.fed_claims,
        })),
        "created_at": rfc3339(t.created_at),
        "created_by": { "kind": t.created_by_kind, "id": t.created_by_id },
    })
}

fn row_id(text: &str, kind: &str) -> Result<RowId, Error> {
    text.parse().map_err(|_| not_found(kind))
}

async fn find_user(state: &State, id: &str) -> Result<User, Error> {
    state
        .store
        .user(row_id(id, "user")?)
        .await?
        .ok_or_else(|| not_found("user"))
}

/// The caller may see `user_id`: themself, or an installation admin.
async fn caller_for_user(
    state: &State,
    headers: &HeaderMap,
    user_id: &str,
) -> Result<Caller, Error> {
    let c = caller(state, headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized());
    }
    if own_user(&c) == Some(user_id) {
        return Ok(c);
    }
    require_admin(&c)?;
    Ok(c)
}

async fn list_users(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = caller(&state, &headers).await?;
    require_admin(&c)?;
    let lim = limit(&q)?;
    let after = cursor(&q)?;
    let mut users = state
        .store
        .list_users(
            q.get("q").map(String::as_str),
            after.as_deref(),
            i64::try_from(lim + 1).unwrap_or(i64::MAX),
        )
        .await?;
    let more = users.len() > lim;
    users.truncate(lim);
    let next = more
        .then(|| users.last().map(|u| u.login.clone()))
        .flatten();
    Ok(page(users.iter().map(user_json).collect(), next.as_deref()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserCreate {
    login: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

async fn create_user(St(state): St<State>, headers: HeaderMap, raw: Bytes) -> ApiResult {
    let c = require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let req: UserCreate = body(&raw)?;
    if !registry_auth::valid_login(&req.login) {
        return Err(invalid("login", "must match ^[a-z0-9][a-z0-9._@-]{0,127}$").into());
    }
    if req
        .display_name
        .as_ref()
        .is_some_and(|d| d.chars().count() > 200)
    {
        return Err(invalid("display_name", "at most 200 characters").into());
    }
    if req.email.as_ref().is_some_and(|e| {
        e.len() > 320
            || e.split_once('@')
                .is_none_or(|(a, d)| a.is_empty() || d.is_empty())
    }) {
        return Err(invalid("email", "an email address").into());
    }
    let now = state.clock.now();
    let u = User {
        id: RowId::new(),
        created_at: now,
        updated_at: now,
        revision: 1,
        login: req.login.clone(),
        display_name: req.display_name,
        email: req.email,
        state: "active".to_owned(),
        idp_issuer: None,
        idp_subject: None,
        last_login_at: None,
    };
    let mut ob = Outbox::new();
    ob.event(NewEvent::new(
        ev::USER_CREATED,
        &c.principal,
        subject::USER,
        u.id,
        json!({ "login": u.login, "source": "api", "idp": null }),
    ));
    match state.store.insert_user(&u, ob, now).await {
        Ok(()) => Ok((StatusCode::CREATED, axum::Json(user_json(&u))).into_response()),
        Err(StoreError::NameTaken) => Err(Error::new(
            RegistryCode::ConflictNameTaken,
            "the login is already taken",
        )
        .with_detail(json!({ "name": req.login }))
        .into()),
        Err(e) => Err(e.into()),
    }
}

/// `GET /users/me`: the caller and the rights of this request.
async fn me(St(state): St<State>, headers: HeaderMap) -> ApiResult {
    let c = caller(&state, &headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized().into());
    }
    // The token's grants ∩ the owner's current rights (AD-50): what this
    // credential can do now.
    let rights = c.effective_grants();
    let p = &c.principal;
    Ok((
        StatusCode::OK,
        axum::Json(json!({
            "principal": { "kind": p.kind.as_str(), "id": p.id, "token_id": p.token_id },
            "rights": to_json(&rights),
            "session": c.session_id().map(|id| json!({ "id": id })),
        })),
    )
        .into_response())
}

async fn get_user(
    St(state): St<State>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> ApiResult {
    caller_for_user(&state, &headers, &user_id).await?;
    let u = find_user(&state, &user_id).await?;
    Ok((StatusCode::OK, axum::Json(user_json(&u))).into_response())
}

async fn list_roles(
    St(state): St<State>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
) -> ApiResult {
    caller_for_user(&state, &headers, &user_id).await?;
    let u = find_user(&state, &user_id).await?;
    let items: Vec<Value> = state
        .store
        .role_bindings(u.id)
        .await?
        .iter()
        .map(binding_json)
        .collect();
    Ok((StatusCode::OK, axum::Json(json!({ "items": items }))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleGrant {
    role: String,
    resource: String,
}

/// The organisation and repository a resource names, when they exist
/// (events.yaml `role.granted`: org_id/repo_id set from the resource).
async fn resource_ids(
    state: &State,
    r: &Resource,
) -> Result<(Option<OrgId>, Option<RepoId>), Error> {
    let (org, repo) = match r {
        Resource::Org(o) => (o, None),
        Resource::Repo(o, r) | Resource::Package(o, r, _) => (o, Some(r)),
        Resource::Installation | Resource::Pool(_) | Resource::Scanner(_) => {
            return Ok((None, None));
        }
    };
    let Some(o) = state.store.org_by_name(org).await? else {
        return Ok((None, None));
    };
    let repo_id = match repo {
        Some(r) => state.store.repository_by_name(o.id, r).await?.map(|r| r.id),
        None => None,
    };
    Ok((Some(o.id), repo_id))
}

fn with_ids(mut e: NewEvent, (org, repo): (Option<OrgId>, Option<RepoId>)) -> NewEvent {
    e.org_id = org;
    e.repo_id = repo;
    e
}

async fn grant_role(
    St(state): St<State>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    raw: Bytes,
) -> ApiResult {
    let c = require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let req: RoleGrant = body(&raw)?;
    let role = Role::parse(&req.role).ok_or_else(|| {
        registry_auth::invalid_grant(
            "role",
            "one of admin, repository_maintainer, package_maintainer, publisher, reader",
        )
    })?;
    let on = Resource::parse(&req.resource).ok_or_else(|| {
        registry_auth::invalid_grant(
            "resource",
            "not a resource: *, <org>/*, <org>/<repo> or <org>/<repo>/<glob>",
        )
    })?;
    let grants = role.expand(&on)?;
    c.covers(&grants)?;
    let u = find_user(&state, &user_id).await?;
    let now = state.clock.now();
    let b = RoleBinding {
        id: RowId::new(),
        created_at: now,
        user_id: u.id,
        role: role.as_str().to_owned(),
        resource: on.to_string(),
        source: "api".to_owned(),
        granted_by_kind: c.principal.kind.as_str().to_owned(),
        granted_by_id: c.principal.id.clone(),
    };
    let ids = resource_ids(&state, &on).await?;
    let mut ob = Outbox::new();
    ob.event(with_ids(
        NewEvent::new(
            ev::ROLE_GRANTED,
            &c.principal,
            subject::ROLE_BINDING,
            b.id,
            json!({ "user_id": u.id.to_string(), "role": b.role, "resource": b.resource, "source": "api" }),
        ),
        ids,
    ));
    match state.store.insert_role_binding(&b, ob, now).await {
        Ok(()) => Ok((StatusCode::CREATED, axum::Json(binding_json(&b))).into_response()),
        Err(StoreError::NameTaken) => Err(Error::new(
            RegistryCode::ConflictNameTaken,
            "the user already holds this role on this resource",
        )
        .with_detail(json!({ "name": format!("{} {}", b.role, b.resource) }))
        .into()),
        Err(StoreError::InUse) => Err(not_found("user").into()),
        Err(e) => Err(e.into()),
    }
}

async fn revoke_role(
    St(state): St<State>,
    headers: HeaderMap,
    Path((user_id, binding_id)): Path<(String, String)>,
) -> ApiResult {
    let c = require(&state, &headers, Action::Admin, &Target::Installation).await?;
    let b = state
        .store
        .role_binding(row_id(&binding_id, "role_binding")?)
        .await?
        .filter(|b| b.user_id.to_string() == user_id)
        .ok_or_else(|| not_found("role_binding"))?;
    let ids = match Resource::parse(&b.resource) {
        Some(r) => resource_ids(&state, &r).await?,
        None => (None, None),
    };
    let mut ob = Outbox::new();
    ob.event(with_ids(
        NewEvent::new(
            ev::ROLE_REVOKED,
            &c.principal,
            subject::ROLE_BINDING,
            b.id,
            json!({ "user_id": user_id, "role": b.role, "resource": b.resource, "source": b.source }),
        ),
        ids,
    ));
    match state
        .store
        .delete_role_binding(b.id, ob, state.clock.now())
        .await
    {
        Ok(()) => Ok(StatusCode::NO_CONTENT.into_response()),
        Err(StoreError::NotFound) => Err(not_found("role_binding").into()),
        Err(e) => Err(e.into()),
    }
}

async fn list_tokens(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let c = token_caller(&state, &headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized().into());
    }
    let kind = q.get("kind").cloned();
    if kind.as_deref().is_some_and(|k| {
        ![
            "personal",
            "trusted_publishing",
            "hub_job",
            "julia_refresh",
            "julia_access",
            "worker",
        ]
        .contains(&k)
    }) {
        return Err(invalid("kind", "a token kind").into());
    }
    let want_state = q.get("state").cloned();
    if want_state
        .as_deref()
        .is_some_and(|s| !["active", "expired", "revoked"].contains(&s))
    {
        return Err(invalid("state", "active, expired or revoked").into());
    }
    let filter = match (q.get("owner"), own_user(&c)) {
        (Some(owner), Some(me)) if owner == me => TokenFilter {
            owner_kind: Some("user".to_owned()),
            owner_id: Some(owner.clone()),
            kind,
        },
        (Some(owner), _) => {
            require_admin(&c)?;
            TokenFilter {
                owner_kind: Some("user".to_owned()),
                owner_id: Some(owner.clone()),
                kind,
            }
        }
        // Code review 9.1 F152: a user's own access tokens, those whose
        // refresh token the user owns (below; an admin sees all).
        (None, Some(_))
            if kind.as_deref() == Some("julia_access") && !is_installation_admin(&c) =>
        {
            TokenFilter {
                kind,
                ..TokenFilter::default()
            }
        }
        // An access token's owner is its refresh token (story 9.1).
        (None, _) if matches!(kind.as_deref(), Some("worker" | "julia_access")) => {
            require_admin(&c)?;
            TokenFilter {
                kind,
                ..TokenFilter::default()
            }
        }
        // Without `owner`: the caller's own tokens (none for the
        // bootstrap admin or a worker).
        (None, Some(me)) => TokenFilter {
            owner_kind: Some("user".to_owned()),
            owner_id: Some(me.to_owned()),
            kind,
        },
        (None, None) => return Ok(page(Vec::new(), None)),
    };
    // Code review 9.1 F152: a user (not an admin) listing `julia_access`
    // sees those minted from a refresh token the user owns.
    let parents: Option<std::collections::HashSet<String>> = match own_user(&c) {
        Some(me)
            if filter.kind.as_deref() == Some(kinds::JULIA_ACCESS)
                && filter.owner_kind.is_none()
                && !is_installation_admin(&c) =>
        {
            let mut ids = std::collections::HashSet::new();
            let mine = TokenFilter {
                owner_kind: Some("user".to_owned()),
                owner_id: Some(me.to_owned()),
                kind: Some(kinds::JULIA_REFRESH.to_owned()),
            };
            let mut after = None;
            loop {
                let batch = state.store.list_tokens(&mine, after, 500).await?;
                let done = batch.len() < 500;
                for t in batch {
                    after = Some(t.id);
                    ids.insert(t.id.to_string());
                }
                if done {
                    break;
                }
            }
            Some(ids)
        }
        _ => None,
    };
    let lim = limit(&q)?;
    let mut after: Option<RowId> = cursor(&q)?
        .map(|c| {
            c.parse()
                .map_err(|_| invalid("cursor", "not a cursor this API gave"))
        })
        .transpose()?;
    let now = state.clock.now();
    let mut out = Vec::new();
    let mut more = false;
    // The state is derived (expiry is never written): filter here and
    // keep paging until the page is full.
    loop {
        let batch = state
            .store
            .list_tokens(&filter, after, i64::try_from(lim + 1).unwrap_or(i64::MAX))
            .await?;
        let exhausted = batch.len() <= lim;
        for t in batch {
            after = Some(t.id);
            if parents
                .as_ref()
                .is_some_and(|p| !t.owner_id.as_ref().is_some_and(|o| p.contains(o)))
            {
                continue;
            }
            if want_state
                .as_deref()
                .is_some_and(|s| s != token_state(&t, now))
            {
                continue;
            }
            if out.len() == lim {
                more = true;
                break;
            }
            out.push(t);
        }
        if more || exhausted {
            break;
        }
    }
    let next = more.then(|| out.last().map(|t| t.id.to_string())).flatten();
    Ok(page(
        out.iter().map(|t| token_json(t, now)).collect(),
        next.as_deref(),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenCreate {
    kind: String,
    name: String,
    #[serde(default)]
    owner: Option<String>,
    grants: Value,
    #[serde(default)]
    expires_in: Option<String>,
}

/// `<int>(m|h|d)` in ms (api-v1 `TokenCreate.expires_in`).
fn parse_expires_in(text: &str) -> Option<Millis> {
    let split = text.find(|c: char| !c.is_ascii_digit())?;
    let (n, unit) = text.split_at(split);
    let n: i64 = n.parse().ok().filter(|n| *n > 0)?;
    let ms = match unit {
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    n.checked_mul(ms)
}

async fn create_token(St(state): St<State>, headers: HeaderMap, raw: Bytes) -> ApiResult {
    let c = token_caller(&state, &headers).await?;
    if c.is_anonymous() {
        return Err(super::unauthorized().into());
    }
    let req: TokenCreate = body(&raw)?;
    let name_len = req.name.chars().count();
    if name_len == 0 || name_len > 100 {
        return Err(invalid("name", "1 to 100 characters").into());
    }
    let grants = Grant::parse_list(&req.grants, "grants")?;
    if grants.is_empty() || grants.len() > 100 {
        return Err(invalid("grants", "1 to 100 grants").into());
    }
    let ttl = req
        .expires_in
        .as_deref()
        .map(|t| {
            parse_expires_in(t)
                .ok_or_else(|| invalid("expires_in", "a duration like 30m, 12h or 90d"))
        })
        .transpose()?;
    let now = state.clock.now();
    let (owner_kind, owner_id, expires_at) = match req.kind.as_str() {
        kinds::PERSONAL | kinds::JULIA_REFRESH => {
            // E09 story 9.1: a Julia refresh token reads, and only reads
            // (tokens-federation.yaml `julia_refresh`).
            if req.kind == kinds::JULIA_REFRESH
                && let Some(g) = grants.iter().find(|g| g.action != Action::Read)
            {
                return Err(registry_auth::invalid_grant(
                    "grants",
                    &format!(
                        "{} {}: a julia_refresh token holds read grants only",
                        g.action, g.resource
                    ),
                )
                .into());
            }
            if let Some(g) = grants.iter().find(|g| g.action == Action::JobsLease) {
                return Err(registry_auth::invalid_grant(
                    "grants",
                    &format!(
                        "{} {}: jobs:lease belongs to worker tokens",
                        g.action, g.resource
                    ),
                )
                .into());
            }
            let owner_id = match (&req.owner, own_user(&c)) {
                (Some(o), _) => o.clone(),
                (None, Some(me)) => me.to_owned(),
                (None, None) => {
                    return Err(invalid(
                        "owner",
                        "this caller owns no personal tokens: name the owner",
                    )
                    .into());
                }
            };
            if own_user(&c) != Some(owner_id.as_str()) {
                // Issuing for someone else needs admin on every granted
                // resource, checked before the owner is looked up: no
                // caller without it learns which users exist.
                let admin: Vec<Grant> = grants
                    .iter()
                    .map(|g| Grant::new(Action::Admin, g.resource.clone()))
                    .collect();
                c.covers(&admin)?;
            }
            let owner = find_user(&state, &owner_id).await?;
            if owner.state != "active" {
                return Err(invalid("owner", "the user is disabled").into());
            }
            // Within the owner's current rights, and the caller's.
            let bindings = state.store.role_bindings(owner.id).await?;
            within(&owner_rights(&bindings), &grants)?;
            c.covers(&grants)?;
            // Code review 9.1 F152: a julia_refresh token's own maximum
            // when set, else the personal one.
            let tokens = &state.config.auth.tokens;
            let (max_key, max_cfg) = match (req.kind.as_str(), tokens.julia_refresh_max_ttl) {
                (kinds::JULIA_REFRESH, Some(m)) => ("julia_refresh_max_ttl", Some(m)),
                _ => ("personal_max_ttl", tokens.personal_max_ttl),
            };
            let max = max_cfg.map(|d| i64::try_from(d.0.as_millis()).unwrap_or(i64::MAX));
            let ttl = match (ttl, max) {
                (Some(t), Some(m)) if t > m => {
                    let shown = max_cfg
                        .and_then(|d| serde_json::to_value(d).ok())
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    return Err(invalid(
                        "expires_in",
                        &format!("at most auth.tokens.{max_key} ({shown})"),
                    )
                    .into());
                }
                (Some(t), _) => Some(t),
                (None, m) => m,
            };
            (
                "user",
                Some(owner.id.to_string()),
                ttl.map(|t| now.saturating_add(t)),
            )
        }
        kinds::WORKER => {
            require_admin(&c)?;
            if req.owner.is_some() {
                return Err(invalid("owner", "a worker token belongs to the installation").into());
            }
            if let Some(g) = grants.iter().find(|g| g.action != Action::JobsLease) {
                return Err(registry_auth::invalid_grant(
                    "grants",
                    &format!(
                        "{} {}: a worker token holds jobs:lease on pools only",
                        g.action, g.resource
                    ),
                )
                .into());
            }
            ("installation", None, ttl.map(|t| now.saturating_add(t)))
        }
        _ => {
            return Err(registry_auth::invalid_grant(
                "kind",
                "the API issues personal, julia_refresh and worker tokens; other kinds come from /oauth/token",
            )
            .into());
        }
    };
    // A token never outlives the token that issues it (code review
    // 2026-12-02, F2): without `expires_in` it inherits the issuing
    // token's expiry; an `expires_in` that ends later is refused.
    let expires_at = match (c.expires_at(), expires_at) {
        (None, e) => e,
        (Some(parent), Some(e)) if e > parent => {
            if ttl.is_some() {
                return Err(invalid(
                    "expires_in",
                    "at most the remaining lifetime of the issuing token",
                )
                .into());
            }
            Some(parent)
        }
        (Some(parent), e) => Some(e.unwrap_or(parent)),
    };
    let value = openseat_token::generate()
        .map_err(|e| Error::new(RegistryCode::StoreUnavailable, e.to_string()))?;
    let row = TokenRow {
        id: RowId::new(),
        created_at: now,
        kind: req.kind.clone(),
        name: req.name.clone(),
        hash: openseat_token::hash(&value),
        hint: openseat_token::hint(&value),
        grants: to_json(&grants),
        owner_kind: owner_kind.to_owned(),
        owner_id: owner_id.clone(),
        expires_at,
        revoked_at: None,
        revoked_by_kind: None,
        revoked_by_id: None,
        created_by_kind: c.principal.kind.as_str().to_owned(),
        created_by_id: c.principal.id.clone(),
        fed_issuer: None,
        fed_subject: None,
        fed_jti: None,
        fed_claims: None,
        fed_binding: None,
    };
    let mut ob = Outbox::new();
    ob.event(NewEvent::new(
        ev::TOKEN_ISSUED,
        &c.principal,
        subject::TOKEN,
        row.id,
        json!({
            "kind": row.kind,
            "name": row.name,
            "hint": row.hint,
            "owner": { "kind": owner_kind, "id": owner_id },
            "grants": row.grants,
            "expires_at": expires_at,
            "federated": null,
        }),
    ));
    state.store.insert_token(&row, ob, now).await?;
    let mut out = token_json(&row, now);
    // The only time the value is shown.
    out["token"] = json!(value);
    if row.kind == kinds::JULIA_REFRESH {
        // Story 9.1: the depot's `servers/<host>/auth.toml`. The empty
        // access token is past its `expires_at`, so Pkg refreshes before
        // its first request.
        out["auth_toml"] = json!(julia_auth_toml(state.repos.public_url(), &value));
    }
    Ok((StatusCode::CREATED, axum::Json(out)).into_response())
}

/// The `refresh_url` of `julia_refresh` tokens (story 9.1).
pub(super) fn julia_refresh_url(public_url: &str) -> String {
    format!("{}/oauth/julia/refresh", public_url.trim_end_matches('/'))
}

/// A Julia depot's `auth.toml` for a new `julia_refresh` token.
fn julia_auth_toml(public_url: &str, refresh: &str) -> String {
    format!(
        "access_token = \"\"\nexpires_at = 0\nrefresh_token = \"{refresh}\"\nrefresh_url = \"{}\"\n",
        julia_refresh_url(public_url)
    )
}

/// The token, when the caller may manage it: its owner, or an
/// installation admin. Anyone else gets `404` (no oracle).
async fn managed_token(state: &State, c: &Caller, id: &str) -> Result<TokenRow, Error> {
    if c.is_anonymous() {
        return Err(super::unauthorized());
    }
    let t = state
        .store
        .token(row_id(id, "token")?)
        .await?
        .ok_or_else(|| not_found("token"))?;
    let owns =
        t.owner_kind == "user" && t.owner_id.as_deref() == own_user(c) && own_user(c).is_some();
    if owns || is_installation_admin(c) {
        Ok(t)
    } else {
        Err(not_found("token"))
    }
}

async fn get_token(
    St(state): St<State>,
    headers: HeaderMap,
    Path(token_id): Path<String>,
) -> ApiResult {
    let c = token_caller(&state, &headers).await?;
    let t = managed_token(&state, &c, &token_id).await?;
    Ok((
        StatusCode::OK,
        axum::Json(token_json(&t, state.clock.now())),
    )
        .into_response())
}

async fn revoke_token(
    St(state): St<State>,
    headers: HeaderMap,
    Path(token_id): Path<String>,
) -> ApiResult {
    let c = token_caller(&state, &headers).await?;
    let t = managed_token(&state, &c, &token_id).await?;
    let mut ob = Outbox::new();
    ob.event(NewEvent::new(
        ev::TOKEN_REVOKED,
        &c.principal,
        subject::TOKEN,
        t.id,
        json!({ "kind": t.kind, "hint": t.hint, "via": "api" }),
    ));
    // Revoking a revoked token is 204 with no event.
    state
        .store
        .revoke_token(t.id, &c.principal, ob, state.clock.now())
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::parse_expires_in;

    #[test]
    fn expires_in_counts_minutes_hours_and_days() {
        assert_eq!(parse_expires_in("1m"), Some(60_000));
        assert_eq!(parse_expires_in("30m"), Some(1_800_000));
        assert_eq!(parse_expires_in("12h"), Some(43_200_000));
        assert_eq!(parse_expires_in("90d"), Some(7_776_000_000));
        for bad in [
            "",
            "d",
            "0d",
            "0m",
            "1w",
            "1s",
            "1.5h",
            "-1d",
            "1 d",
            "1dd",
            "99999999999999999999d",
        ] {
            assert_eq!(parse_expires_in(bad), None, "{bad:?}");
        }
    }
}

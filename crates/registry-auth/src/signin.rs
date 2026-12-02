//! Console sign-in through the organisation's OIDC IdP (AD-49, AD-51;
//! oauth-token-exchange.yaml `/login`, `/callback`, `/logout`).
//!
//! The authorization code flow with PKCE S256: the state and the nonce
//! are stored only as SHA-256 in `oidc_logins` (single use, short TTL)
//! and the verifier stays server-side, so any replica can finish a
//! sign-in. Every failure of the callback is the identical `401` and
//! leaves no session. A sign-in writes the user (found by IdP subject,
//! linked by verified email or, with `signin.link_by_username`, by login,
//! or created), replaces the user's `idp` role bindings as a set from the
//! group claim, and creates the session, all in one transaction with their
//! events. The login claim is lower-cased and must then be a valid login;
//! emails match ignoring ASCII case (story 2.2 review F11).
//!
//! At most [`MAX_PENDING`] sign-ins are pending at once; past it
//! `/oauth/login` answers `503 request.busy`. Expired ones are swept by
//! the scheduler's housekeeping ([`sweep`]), never per request (story 2.2
//! review F10).

use crate::grant::Resource;
use crate::role::Role;
use crate::unauthorized;
use openseat_oidc::{Expect, Fetch, Provider};
use openseat_telemetry::Metrics;
use registry_store::{
    NewEvent, OidcLogin, Outbox, RoleBinding, SessionRow, SignInUser, SignInWrite, Store,
    StoreError, User,
};
use registry_types::event::{self as ev, subject};
use registry_types::id::{OrgId, RepoId, RowId};
use registry_types::{Error, Millis, Principal, RegistryCode};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

/// A group mapped to a role on a resource (`auth.oidc.roles`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRole {
    pub group: String,
    pub role: Role,
    pub resource: Resource,
}

/// `[auth.oidc]`, resolved (the client secret read from its file).
#[derive(Clone, Debug)]
pub struct OidcSettings {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// `<server.public_url>/oauth/callback`.
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub login_claim: String,
    /// `signin.link_by_username` (owner ruling OQ-46, default off): a
    /// first sign-in may link the unlinked local user whose login equals
    /// the login claim. Linking by verified email does not depend on it.
    pub link_by_username: bool,
    pub group_claim: String,
    pub create_users: bool,
    pub session_ttl: Millis,
    pub login_ttl: Millis,
    pub roles: Vec<GroupRole>,
    /// ID token algorithms accepted.
    pub algorithms: Vec<String>,
}

/// A finished sign-in.
#[derive(Clone, Debug)]
pub struct SignedIn {
    /// The cookie value (shown once; only its SHA-256 is stored).
    pub session: String,
    pub expires_at: Millis,
    pub return_to: String,
    pub user_id: RowId,
}

/// A started sign-in: the IdP URL to redirect to, and the `state` the
/// browser must bring back to the callback (it holds it in a cookie).
#[derive(Clone, Debug)]
pub struct Started {
    pub url: String,
    pub state: String,
}

/// Where a browser lands after signing in, without a `return_to`.
pub const DEFAULT_RETURN: &str = "/ui/";

/// How long a sign-in or session row is kept after it ended.
const ENDED_KEPT: Millis = 30 * 24 * 3_600_000;

/// The most sign-ins pending (started, unexpired) at once; past it
/// `/oauth/login` answers `503 request.busy` (story 2.2 review F10).
pub const MAX_PENDING: i64 = 10_000;

/// Deletes expired pending sign-ins, and sessions that ended or expired
/// more than 30 days ago. The scheduler's housekeeping runs it (story 2.2
/// review F10).
pub async fn sweep<S: Store>(store: &S, now: Millis) -> Result<(), StoreError> {
    store
        .sweep_sign_ins(now, now.saturating_sub(ENDED_KEPT))
        .await
}

/// A login an IdP claim names, in local form: lower-cased, and `None`
/// unless it is then a valid login (story 2.2 review F11).
pub fn local_login(claim: &str) -> Option<String> {
    let l = claim.to_lowercase();
    crate::valid_login(&l).then_some(l)
}

/// Clock leeway for ID tokens, in seconds.
const LEEWAY_S: i64 = 30;

/// The console sign-in service.
#[derive(Clone)]
pub struct SignIn<S> {
    store: S,
    settings: Arc<OidcSettings>,
    fetch: Arc<dyn Fetch>,
    provider: Arc<tokio::sync::Mutex<Option<Arc<Provider>>>>,
    metrics: Metrics,
}

/// `return_to` when it is a path on this origin, else the default.
pub fn safe_return(return_to: Option<&str>) -> String {
    match return_to {
        Some(p)
            if p.starts_with('/')
                && !p.starts_with("//")
                && !p.contains('\\')
                && p.len() <= 2048
                && !p.chars().any(char::is_control) =>
        {
            p.to_owned()
        }
        _ => DEFAULT_RETURN.to_owned(),
    }
}

fn unreachable(issuer: &str, problem: &str) -> Error {
    Error::new(
        RegistryCode::AuthIssuerUnreachable,
        "the identity provider cannot be reached",
    )
    .with_detail(json!({ "issuer": issuer, "step": "discovery", "problem": problem }))
}

fn random() -> Result<String, Error> {
    openseat_oidc::pkce::random().map_err(|e| {
        Error::new(
            RegistryCode::StoreUnavailable,
            format!("no randomness: {e}"),
        )
    })
}

/// The values of a claim that is a string or an array of strings.
fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

impl<S: Store> SignIn<S> {
    pub fn new(store: S, settings: OidcSettings, fetch: Arc<dyn Fetch>, metrics: Metrics) -> Self {
        Self {
            store,
            settings: Arc::new(settings),
            fetch,
            provider: Arc::default(),
            metrics,
        }
    }

    pub fn settings(&self) -> &OidcSettings {
        &self.settings
    }

    /// The issuer's endpoints and keys, discovered at first use.
    async fn provider(&self) -> Result<Arc<Provider>, Error> {
        let mut slot = self.provider.lock().await;
        if let Some(p) = slot.as_ref() {
            return Ok(p.clone());
        }
        let (fetch, issuer) = (self.fetch.clone(), self.settings.issuer.clone());
        let p = tokio::task::spawn_blocking(move || Provider::discover(fetch.as_ref(), &issuer))
            .await
            .map_err(|e| unreachable(&self.settings.issuer, &e.to_string()))?
            .map_err(|e| unreachable(&self.settings.issuer, &e.to_string()))?;
        let p = Arc::new(p);
        *slot = Some(p.clone());
        Ok(p)
    }

    /// Starts a sign-in: the IdP authorization URL to redirect to, and the
    /// state that binds the sign-in to the browser.
    pub async fn start(&self, return_to: Option<&str>, now: Millis) -> Result<Started, Error> {
        let p = self.provider().await?;
        if self.store.pending_oidc_logins(now).await? >= MAX_PENDING {
            tracing::warn!(
                limit = MAX_PENDING,
                "a sign-in was refused: too many sign-ins are pending"
            );
            return Err(Error::new(
                RegistryCode::RequestBusy,
                "too many sign-ins are pending; try again shortly",
            )
            .with_detail(json!({ "reason": "pending_sign_ins", "limit": MAX_PENDING })));
        }
        let (state, nonce, verifier) = (random()?, random()?, random()?);
        self.store
            .insert_oidc_login(&OidcLogin {
                state_hash: openseat_token::hash(&state),
                created_at: now,
                expires_at: now.saturating_add(self.settings.login_ttl),
                nonce_hash: openseat_token::hash(&nonce),
                code_verifier: verifier.clone(),
                return_to: Some(safe_return(return_to)),
            })
            .await?;
        let s = &self.settings;
        let url = p.authorize_url(
            &s.client_id,
            &s.redirect_uri,
            &s.scopes,
            &state,
            &nonce,
            &openseat_oidc::pkce::challenge(&verifier),
        );
        Ok(Started { url, state })
    }

    /// Finishes a sign-in from the IdP's redirect. `bound` is the state
    /// the browser holds from its own `/oauth/login` (the sign-in cookie):
    /// a callback whose `state` is not the browser's is refused before the
    /// sign-in is taken (login CSRF, AD-51). Any failure is the identical
    /// `401` (logged with its reason), and no session exists; only a store
    /// outage answers otherwise (`store.unavailable`).
    pub async fn complete(
        &self,
        state: &str,
        bound: Option<&str>,
        code: Option<&str>,
        idp_error: Option<&str>,
        now: Millis,
    ) -> Result<SignedIn, Error> {
        match self.try_complete(state, bound, code, idp_error, now).await {
            Ok(done) => Ok(done),
            Err(Ok(why)) => {
                tracing::info!(reason = why, "a sign-in was refused");
                self.metrics.auth_failed("signin");
                Err(unauthorized())
            }
            Err(Err(e)) => Err(e),
        }
    }

    async fn try_complete(
        &self,
        state: &str,
        bound: Option<&str>,
        code: Option<&str>,
        idp_error: Option<&str>,
        now: Millis,
    ) -> Result<SignedIn, Result<String, Error>> {
        let refuse = |m: &str| Err(Ok(m.to_owned()));
        if state.is_empty() || state.len() > 512 {
            return refuse("no state");
        }
        // Compared as hashes: equal-length values, no early exit on the
        // secret's bytes.
        if bound.map(openseat_token::hash) != Some(openseat_token::hash(state)) {
            return refuse("the state is not the one this browser started");
        }
        let Some(login) = self
            .store
            .take_oidc_login(&openseat_token::hash(state), now)
            .await
            .map_err(|e| Err(e.into()))?
        else {
            return refuse("unknown or expired state");
        };
        if let Some(e) = idp_error {
            return refuse(&format!("the IdP answered {e}"));
        }
        let Some(code) = code.filter(|c| !c.is_empty()) else {
            return refuse("no code");
        };
        let p = self
            .provider()
            .await
            .map_err(|e| Ok(format!("discovery: {}", e.message)))?;
        let s = self.settings.clone();
        let fetch = self.fetch.clone();
        let (code, verifier) = (code.to_owned(), login.code_verifier.clone());
        let claims = tokio::task::spawn_blocking(move || {
            let id_token = p.exchange_code(
                fetch.as_ref(),
                (&s.client_id, &s.client_secret),
                &code,
                &verifier,
                &s.redirect_uri,
            )?;
            let algs: Vec<&str> = s.algorithms.iter().map(String::as_str).collect();
            p.verify(fetch.as_ref(), &id_token, &algs, Duration::from_secs(60))
        })
        .await
        .map_err(|e| Ok(e.to_string()))?
        .map_err(|e| Ok(e.to_string()))?;
        let nonce = claims["nonce"].as_str().unwrap_or("");
        if openseat_token::hash(nonce) != login.nonce_hash {
            return refuse("nonce does not match");
        }
        // The nonce was compared above (only its hash is stored).
        openseat_oidc::check_id_claims(
            &claims,
            &Expect {
                issuer: &self.settings.issuer,
                client_id: &self.settings.client_id,
                nonce: None,
                now: now / 1000,
                leeway: LEEWAY_S,
            },
        )
        .map_err(|e| Ok(e.to_string()))?;
        let mut tries = 0;
        loop {
            match self.write_sign_in(&claims, &login, now).await {
                Err(Err(Error {
                    code: RegistryCode::ConflictRevision,
                    ..
                })) => {
                    tries += 1;
                    if tries > 3 {
                        return refuse("the sign-in lost its race three more times");
                    }
                }
                other => return other,
            }
        }
    }

    /// Resolves the user and the binding changes, then writes the sign-in
    /// (a lost race is `conflict.revision`, retried by the caller).
    async fn write_sign_in(
        &self,
        claims: &Value,
        login: &OidcLogin,
        now: Millis,
    ) -> Result<SignedIn, Result<String, Error>> {
        let s = &self.settings;
        let store_err = |e: StoreError| -> Result<String, Error> {
            Err(match e {
                StoreError::Conflict => Error::new(RegistryCode::ConflictRevision, "sign-in race"),
                other => other.into(),
            })
        };
        let sub = claims["sub"].as_str().unwrap_or_default().to_owned();
        let verified_email = claims["email"]
            .as_str()
            .filter(|_| claims["email_verified"].as_bool() == Some(true))
            .map(str::to_owned);
        let groups: BTreeSet<String> = strings(&claims[&s.group_claim]).into_iter().collect();
        let me = |id: RowId| Principal::user(&id.to_string(), None);
        let mut ob = Outbox::new();

        let (user_id, who) = match self
            .store
            .user_by_idp(&s.issuer, &sub)
            .await
            .map_err(store_err)?
        {
            Some(u) if u.state == "active" => (u.id, SignInUser::Existing(u.id)),
            Some(_) => return Err(Ok("the user is disabled".into())),
            None => {
                // Claims in local form before lookup and creation (F11).
                let login_value = match claims[&s.login_claim].as_str().filter(|l| !l.is_empty()) {
                    Some(l) => Some(
                        local_login(l)
                            .ok_or_else(|| Ok("the login claim is not a valid login".to_owned()))?,
                    ),
                    None => None,
                };
                let by_login = match &login_value {
                    Some(l) => self.store.user_by_login(l).await.map_err(store_err)?,
                    None => None,
                };
                // Linking by login only with `signin.link_by_username`
                // (OQ-46): where people choose the claim, it would hand
                // them the local account of that name.
                let local = match &by_login {
                    Some(u) if s.link_by_username => {
                        if u.idp_issuer.is_none() && u.state == "active" {
                            Some((u.clone(), "login"))
                        } else {
                            return Err(Ok(
                                "the login claim names a user linked elsewhere or disabled".into(),
                            ));
                        }
                    }
                    _ => None,
                };
                let local = match (local, &verified_email) {
                    (Some(l), _) => Some(l),
                    (None, Some(e)) => {
                        let mut found: Vec<User> = self
                            .store
                            .users_by_email(e)
                            .await
                            .map_err(store_err)?
                            .into_iter()
                            .filter(|u| u.idp_issuer.is_none() && u.state == "active")
                            .collect();
                        if found.len() > 1 {
                            // Whom the person is cannot be told: an
                            // admin links them (never the oldest).
                            return Err(
                                Ok("the verified email matches several local users".into()),
                            );
                        }
                        found.pop().map(|u| (u, "email"))
                    }
                    (None, None) => None,
                };
                match local {
                    Some((u, matched_on)) => {
                        ob.event(NewEvent::new(
                            ev::USER_LINKED,
                            &me(u.id),
                            subject::USER,
                            u.id,
                            json!({ "issuer": s.issuer, "subject": sub, "matched_on": matched_on }),
                        ));
                        (
                            u.id,
                            SignInUser::Link {
                                id: u.id,
                                issuer: s.issuer.clone(),
                                subject: sub.clone(),
                            },
                        )
                    }
                    None if s.create_users => {
                        let new_login = match login_value {
                            Some(l) => {
                                if by_login.is_some() {
                                    return Err(Ok(
                                        "the login claim names an existing user (linking by username is off)"
                                            .into(),
                                    ));
                                }
                                l
                            }
                            // No login claim: the subject, which may be
                            // invalid or another user's login.
                            None => {
                                let l = local_login(&sub).ok_or_else(|| {
                                    Ok("no login claim, and the subject is not a valid login"
                                        .to_owned())
                                })?;
                                if self
                                    .store
                                    .user_by_login(&l)
                                    .await
                                    .map_err(store_err)?
                                    .is_some()
                                {
                                    return Err(Ok("the subject is another user's login".into()));
                                }
                                l
                            }
                        };
                        let u = User {
                            id: RowId::new(),
                            created_at: now,
                            updated_at: now,
                            revision: 1,
                            login: new_login,
                            display_name: claims["name"].as_str().map(str::to_owned),
                            email: verified_email.clone(),
                            state: "active".to_owned(),
                            idp_issuer: Some(s.issuer.clone()),
                            idp_subject: Some(sub.clone()),
                            last_login_at: Some(now),
                        };
                        ob.event(NewEvent::new(
                            ev::USER_CREATED,
                            &me(u.id),
                            subject::USER,
                            u.id,
                            json!({ "login": u.login, "source": "oidc",
                                    "idp": { "issuer": s.issuer, "subject": sub } }),
                        ));
                        (u.id, SignInUser::Create(u))
                    }
                    None => return Err(Ok("no local user and create_users is off".into())),
                }
            }
        };

        // The `idp` bindings follow the group claim as a set (AD-49).
        let mut wanted: Vec<(String, String)> = Vec::new();
        let mut mapped: BTreeSet<String> = BTreeSet::new();
        for gr in &s.roles {
            if groups.contains(&gr.group) {
                mapped.insert(gr.group.clone());
                let pair = (gr.role.as_str().to_owned(), gr.resource.to_string());
                if !wanted.contains(&pair) {
                    wanted.push(pair);
                }
            }
        }
        let current: Vec<RoleBinding> = match &who {
            SignInUser::Create(_) => Vec::new(),
            _ => self
                .store
                .role_bindings(user_id)
                .await
                .map_err(store_err)?
                .into_iter()
                .filter(|b| b.source == "idp")
                .collect(),
        };
        let mut remove = Vec::new();
        for b in &current {
            if !wanted.contains(&(b.role.clone(), b.resource.clone())) {
                remove.push(b.id);
                let ids = self.resource_ids(&b.resource).await.map_err(store_err)?;
                ob.event(with_ids(
                    NewEvent::new(
                        ev::ROLE_REVOKED,
                        &me(user_id),
                        subject::ROLE_BINDING,
                        b.id,
                        json!({ "user_id": user_id.to_string(), "role": b.role,
                                "resource": b.resource, "source": "idp" }),
                    ),
                    ids,
                ));
            }
        }
        let mut add = Vec::new();
        for (role, resource) in &wanted {
            if current
                .iter()
                .any(|b| &b.role == role && &b.resource == resource)
            {
                continue;
            }
            let b = RoleBinding {
                id: RowId::new(),
                created_at: now,
                user_id,
                role: role.clone(),
                resource: resource.clone(),
                source: "idp".to_owned(),
                granted_by_kind: "user".to_owned(),
                granted_by_id: Some(user_id.to_string()),
            };
            let ids = self.resource_ids(resource).await.map_err(store_err)?;
            ob.event(with_ids(
                NewEvent::new(
                    ev::ROLE_GRANTED,
                    &me(user_id),
                    subject::ROLE_BINDING,
                    b.id,
                    json!({ "user_id": user_id.to_string(), "role": role,
                            "resource": resource, "source": "idp" }),
                ),
                ids,
            ));
            add.push(b);
        }

        let value = random().map_err(Err)?;
        let expires_at = now.saturating_add(s.session_ttl);
        let session = SessionRow {
            id: RowId::new(),
            hash: openseat_token::hash(&value),
            user_id,
            created_at: now,
            expires_at,
            ended_at: None,
            idp_issuer: s.issuer.clone(),
        };
        ob.event(NewEvent::new(
            ev::SESSION_CREATED,
            &me(user_id),
            subject::SESSION,
            session.id,
            json!({ "user_id": user_id.to_string(), "issuer": s.issuer,
                    "expires_at": expires_at, "groups": mapped }),
        ));
        self.store
            .sign_in(
                &SignInWrite {
                    user: who,
                    add,
                    remove,
                    session,
                },
                ob,
                now,
            )
            .await
            .map_err(store_err)?;
        Ok(SignedIn {
            session: value,
            expires_at,
            return_to: login
                .return_to
                .clone()
                .unwrap_or_else(|| DEFAULT_RETURN.to_owned()),
            user_id,
        })
    }

    /// The organisation and repository a resource names, when they exist.
    async fn resource_ids(
        &self,
        resource: &str,
    ) -> Result<(Option<OrgId>, Option<RepoId>), StoreError> {
        let (org, repo) = match Resource::parse(resource) {
            Some(Resource::Org(o)) => (o, None),
            Some(Resource::Repo(o, r) | Resource::Package(o, r, _)) => (o, Some(r)),
            _ => return Ok((None, None)),
        };
        let Some(o) = self.store.org_by_name(&org).await? else {
            return Ok((None, None));
        };
        let r = match repo {
            Some(r) => self.store.repository_by_name(o.id, &r).await?.map(|r| r.id),
            None => None,
        };
        Ok((Some(o.id), r))
    }

    /// Ends the caller's session (sign-out): `session.ended`, cause
    /// `logout`. Ending an ended session writes nothing.
    pub async fn sign_out(
        &self,
        session_id: &str,
        user_id: &str,
        now: Millis,
    ) -> Result<(), Error> {
        let Ok(id) = session_id.parse::<RowId>() else {
            return Ok(());
        };
        let mut ob = Outbox::new();
        ob.event(NewEvent::new(
            ev::SESSION_ENDED,
            &Principal::user(user_id, None),
            subject::SESSION,
            id,
            json!({ "user_id": user_id, "cause": "logout" }),
        ));
        self.store.end_session(id, ob, now).await?;
        Ok(())
    }
}

fn with_ids(mut e: NewEvent, (org, repo): (Option<OrgId>, Option<RepoId>)) -> NewEvent {
    e.org_id = org;
    e.repo_id = repo;
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_to_stays_on_this_origin() {
        assert_eq!(safe_return(Some("/ui/repos?x=1")), "/ui/repos?x=1");
        for bad in [
            None,
            Some(""),
            Some("https://evil.example/"),
            Some("//evil.example/"),
            Some("/\\evil"),
            Some("ui/"),
            Some("/a\nb"),
        ] {
            assert_eq!(safe_return(bad), DEFAULT_RETURN, "{bad:?}");
        }
    }

    #[test]
    fn login_claims_are_lower_cased_then_checked() {
        assert_eq!(
            local_login("Ana.Lima@Corp.Example").as_deref(),
            Some("ana.lima@corp.example")
        );
        assert_eq!(local_login("bo").as_deref(), Some("bo"));
        for bad in ["", "-ana", "ana lima", "ana/x", "ånä", &"a".repeat(129)] {
            assert_eq!(local_login(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn claims_hold_one_or_many_strings() {
        assert_eq!(strings(&json!("a")), ["a"]);
        assert_eq!(strings(&json!(["a", 1, "b"])), ["a", "b"]);
        assert!(strings(&json!(null)).is_empty());
    }
}

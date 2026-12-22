//! The one credential resolver (AD-46, AD-47, AD-50): every request's
//! `Authorization` header goes through [`Authn::resolve`], and nothing
//! else reads it.

use crate::caller::{Caller, CallerKind};
use crate::grant::{Grant, Resource};
use crate::role::Role;
use crate::unauthorized;
use base64::Engine;
use openseat_telemetry::Metrics;
use registry_store::{BootstrapRepo, FederationRepo, IdentityRepo, TokenRow};
use registry_types::id::RowId;
use registry_types::{Error, Millis, Principal};
use std::time::Instant;

/// Token kinds (tokens-federation.yaml `x-token.kinds`).
pub mod kinds {
    pub const PERSONAL: &str = "personal";
    pub const WORKER: &str = "worker";
    /// Minted by `/oauth/token` from a `ci` rule (story 2.3).
    pub const TRUSTED_PUBLISHING: &str = "trusted_publishing";
    /// Minted from a `hub` rule (E02: read only; E11 profiles it).
    pub const HUB_JOB: &str = "hub_job";
    /// E09 story 9.1: a user's read-only token that a Julia depot's
    /// `auth.toml` holds as `refresh_token`. It is never a caller: it
    /// only mints [`JULIA_ACCESS`] tokens at `refresh_url`.
    pub const JULIA_REFRESH: &str = "julia_refresh";
    /// E09 story 9.1: a short-lived token minted from a `julia_refresh`
    /// one (its owner, `owner_kind = "token"`): the refresh token's grants,
    /// cut off when it is revoked or expires.
    pub const JULIA_ACCESS: &str = "julia_access";
}

/// Resolves credentials against the store, per request (no cache).
#[derive(Clone)]
pub struct Authn<S> {
    store: S,
    metrics: Metrics,
}

/// Why a credential was refused (`registry.auth.failures{reason}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    Unknown,
    Expired,
    Revoked,
    /// The owner is gone or disabled.
    Disabled,
}

impl Refusal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed",
            Refusal::Unknown => "unknown",
            Refusal::Expired => "expired",
            Refusal::Revoked => "revoked",
            Refusal::Disabled => "disabled",
        }
    }
}

/// Basic credentials in the standard alphabet, padded or not (some
/// clients leave the `=` off).
const BASIC: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
);

/// The token in an `Authorization` value: `Bearer <token>`, or `Basic`
/// with the token as the password and any username. Scheme names are
/// matched without regard to case (RFC 9110 §11.1). `None`: malformed.
pub fn credential(value: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(value).ok()?.trim();
    let (scheme, rest) = text.split_once(|c: char| c.is_ascii_whitespace())?;
    let rest = rest.trim();
    let token = if scheme.eq_ignore_ascii_case("bearer") {
        rest.to_owned()
    } else if scheme.eq_ignore_ascii_case("basic") {
        let raw = BASIC.decode(rest).ok()?;
        let pair = String::from_utf8(raw).ok()?;
        let (_, password) = pair.split_once(':')?;
        password.to_owned()
    } else {
        return None;
    };
    openseat_token::plausible(&token).then_some(token)
}

/// Whether a session cookie value has the form this registry gives one:
/// 43 base64url characters (32 random bytes).
pub fn session_value_plausible(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The grants a user's role bindings expand to (their owner rights).
pub fn owner_rights(bindings: &[registry_store::RoleBinding]) -> Vec<Grant> {
    let mut out = Vec::new();
    for b in bindings {
        let expanded = Role::parse(&b.role)
            .zip(Resource::parse(&b.resource))
            .map(|(role, on)| role.expand(&on));
        match expanded {
            Some(Ok(g)) => out.extend(g),
            _ => {
                tracing::warn!(binding = %b.id, role = %b.role, resource = %b.resource, "a stored role binding does not expand; ignored")
            }
        }
    }
    out
}

impl<S: IdentityRepo + BootstrapRepo + FederationRepo> Authn<S> {
    pub fn new(store: S, metrics: Metrics) -> Self {
        Self { store, metrics }
    }

    /// The caller of a request with this `Authorization` header value:
    /// anonymous without one; otherwise the token's caller, or the one
    /// identical `401` for a malformed, unknown, expired, revoked or
    /// disowned credential (never anonymous, INV-8).
    pub async fn resolve(
        &self,
        authorization: Option<&[u8]>,
        now: Millis,
    ) -> Result<Caller, Error> {
        self.resolve_request(authorization, None, now).await
    }

    /// As [`Authn::resolve`], with the console session cookie's value
    /// (AD-51): `Authorization` wins when both are sent; a session that
    /// is unknown, ended, expired or whose user is not active is the
    /// identical `401`, never anonymous.
    pub async fn resolve_request(
        &self,
        authorization: Option<&[u8]>,
        session: Option<&str>,
        now: Millis,
    ) -> Result<Caller, Error> {
        let started = Instant::now();
        let out = match (authorization, session) {
            (Some(value), _) => self.lookup(value, now).await,
            (None, Some(cookie)) => self.session_caller(cookie, now).await,
            (None, None) => return Ok(Caller::anonymous()),
        };
        let result = match &out {
            Ok(_) => "ok",
            Err(Ok(r)) => {
                self.metrics.auth_failed(r.as_str());
                r.as_str()
            }
            Err(Err(_)) => "error",
        };
        self.metrics.auth_lookup(started.elapsed(), result);
        // A refusal is the identical 401; a store failure is its own error
        // (503), never anonymous access.
        out.map_err(|e| match e {
            Ok(_) => unauthorized(),
            Err(e) => e,
        })
    }

    async fn lookup(&self, value: &[u8], now: Millis) -> Result<Caller, Result<Refusal, Error>> {
        let token = credential(value).ok_or(Ok(Refusal::Malformed))?;
        let hash = openseat_token::hash(&token);
        match self
            .store
            .token_by_hash(&hash)
            .await
            .map_err(|e| Err(e.into()))?
        {
            Some(row) => self.token_caller(&row, now).await,
            None => match self
                .store
                .bootstrap_admin_by_hash(&hash)
                .await
                .map_err(|e| Err(e.into()))?
            {
                Some(_) => Ok(Caller::bootstrap_admin()),
                None => Err(Ok(Refusal::Unknown)),
            },
        }
    }

    async fn session_caller(
        &self,
        value: &str,
        now: Millis,
    ) -> Result<Caller, Result<Refusal, Error>> {
        if !session_value_plausible(value) {
            return Err(Ok(Refusal::Malformed));
        }
        let row = self
            .store
            .session_by_hash(&openseat_token::hash(value))
            .await
            .map_err(|e| Err(e.into()))?
            .ok_or(Ok(Refusal::Unknown))?;
        if row.ended_at.is_some() {
            return Err(Ok(Refusal::Revoked));
        }
        if now >= row.expires_at {
            return Err(Ok(Refusal::Expired));
        }
        let user = self
            .store
            .user(row.user_id)
            .await
            .map_err(|e| Err(e.into()))?
            .filter(|u| u.state == "active")
            .ok_or(Ok(Refusal::Disabled))?;
        let bindings = self
            .store
            .role_bindings(user.id)
            .await
            .map_err(|e| Err(e.into()))?;
        Ok(Caller::session(
            Principal::user(&user.id.to_string(), None),
            owner_rights(&bindings),
            row.id.to_string(),
        ))
    }

    async fn token_caller(
        &self,
        row: &TokenRow,
        now: Millis,
    ) -> Result<Caller, Result<Refusal, Error>> {
        if row.revoked_at.is_some() {
            return Err(Ok(Refusal::Revoked));
        }
        if row.expires_at.is_some_and(|e| now >= e) {
            return Err(Ok(Refusal::Expired));
        }
        let grants = Grant::parse_list(&row.grants, "grants").map_err(|e| {
            // A data problem, not a caller's mistake: say so, then refuse.
            tracing::warn!(token = %row.id, error = %e.message, "a stored token's grants do not parse; refused");
            Ok(Refusal::Unknown)
        })?;
        let token_id = row.id.to_string();
        match (row.kind.as_str(), row.owner_kind.as_str()) {
            (kinds::PERSONAL, "user") => {
                let user_id: RowId = row
                    .owner_id
                    .as_deref()
                    .and_then(|i| i.parse().ok())
                    .ok_or(Ok(Refusal::Disabled))?;
                let user = self
                    .store
                    .user(user_id)
                    .await
                    .map_err(|e| Err(e.into()))?
                    .filter(|u| u.state == "active")
                    .ok_or(Ok(Refusal::Disabled))?;
                let bindings = self
                    .store
                    .role_bindings(user.id)
                    .await
                    .map_err(|e| Err(e.into()))?;
                Ok(Caller::user(
                    Principal::user(&user.id.to_string(), Some(&token_id)),
                    grants,
                    owner_rights(&bindings),
                )
                .expiring(row.expires_at))
            }
            (kinds::WORKER, "installation") => {
                Ok(Caller::worker(Principal::worker_token(&token_id), grants)
                    .expiring(row.expires_at))
            }
            (kind @ (kinds::TRUSTED_PUBLISHING | kinds::HUB_JOB), "federation_rule") => {
                // Owner rights: the rule's current grants while it exists
                // and is enabled (AD-50); else the token is disowned.
                let rule_id: RowId = row
                    .owner_id
                    .as_deref()
                    .and_then(|i| i.parse().ok())
                    .ok_or(Ok(Refusal::Disabled))?;
                let rule = self
                    .store
                    .federation_rule(rule_id)
                    .await
                    .map_err(|e| Err(e.into()))?
                    .filter(|r| r.enabled)
                    .ok_or(Ok(Refusal::Disabled))?;
                let owner = Grant::parse_list(&rule.grants, "grants").map_err(|e| {
                    tracing::warn!(rule = %rule.id, error = %e.message, "a stored rule's grants do not parse; refused");
                    Ok(Refusal::Disabled)
                })?;
                let rule_id = rule.id.to_string();
                let (kind, principal) = if kind == kinds::TRUSTED_PUBLISHING {
                    (
                        CallerKind::Federated,
                        Principal::federated(&rule_id, &token_id),
                    )
                } else {
                    (
                        CallerKind::HubJob,
                        Principal::hub_workload(&rule_id, &token_id),
                    )
                };
                Ok(Caller::federated(kind, principal, grants, owner).expiring(row.expires_at))
            }
            (kinds::JULIA_ACCESS, "token") => {
                let parent = self.live_refresh(row.owner_id.as_deref(), now).await?;
                let (principal, owner) = self.refresh_owner(&parent).await?;
                let principal =
                    Principal::user(principal.id.as_deref().unwrap_or_default(), Some(&token_id));
                let expires = match (row.expires_at, parent.expires_at) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                Ok(Caller::julia_access(principal, grants, owner).expiring(expires))
            }
            // A `julia_refresh` token only mints access tokens (story 9.1).
            _ => Err(Ok(Refusal::Unknown)),
        }
    }

    /// The live `julia_refresh` row with this id.
    async fn live_refresh(
        &self,
        id: Option<&str>,
        now: Millis,
    ) -> Result<TokenRow, Result<Refusal, Error>> {
        let id: RowId = id
            .and_then(|i| i.parse().ok())
            .ok_or(Ok(Refusal::Disabled))?;
        let row = self
            .store
            .token(id)
            .await
            .map_err(|e| Err(e.into()))?
            .filter(|r| r.kind == kinds::JULIA_REFRESH && r.owner_kind == "user")
            .ok_or(Ok(Refusal::Disabled))?;
        if row.revoked_at.is_some() {
            return Err(Ok(Refusal::Revoked));
        }
        if row.expires_at.is_some_and(|e| now >= e) {
            return Err(Ok(Refusal::Expired));
        }
        Ok(row)
    }

    /// A refresh token's owner (an active user) and the owner's current
    /// rights.
    async fn refresh_owner(
        &self,
        row: &TokenRow,
    ) -> Result<(Principal, Vec<Grant>), Result<Refusal, Error>> {
        let user_id: RowId = row
            .owner_id
            .as_deref()
            .and_then(|i| i.parse().ok())
            .ok_or(Ok(Refusal::Disabled))?;
        let user = self
            .store
            .user(user_id)
            .await
            .map_err(|e| Err(e.into()))?
            .filter(|u| u.state == "active")
            .ok_or(Ok(Refusal::Disabled))?;
        let bindings = self
            .store
            .role_bindings(user.id)
            .await
            .map_err(|e| Err(e.into()))?;
        Ok((
            Principal::user(&user.id.to_string(), Some(&row.id.to_string())),
            owner_rights(&bindings),
        ))
    }

    /// The live `julia_refresh` token presented at `refresh_url` (story
    /// 9.1), as `Authorization` (Bearer, or Basic with it as password):
    /// its row and its principal (the owner, through it). Anything else
    /// (another kind, revoked, expired, a disabled owner) is the one `401`.
    pub async fn julia_refresh(
        &self,
        authorization: Option<&[u8]>,
        now: Millis,
    ) -> Result<(TokenRow, Principal), Error> {
        let out = async {
            let token = authorization
                .and_then(credential)
                .ok_or(Ok(Refusal::Malformed))?;
            let row = self
                .store
                .token_by_hash(&openseat_token::hash(&token))
                .await
                .map_err(|e| Err(e.into()))?
                .filter(|r| r.kind == kinds::JULIA_REFRESH)
                .ok_or(Ok(Refusal::Unknown))?;
            let row = self.live_refresh(Some(&row.id.to_string()), now).await?;
            let (principal, _) = self.refresh_owner(&row).await?;
            Ok::<_, Result<Refusal, Error>>((row, principal))
        }
        .await;
        if let Err(Ok(r)) = &out {
            self.metrics.auth_failed(r.as_str());
        }
        out.map_err(|e| match e {
            Ok(_) => unauthorized(),
            Err(e) => e,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

    const T: &str = "osr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn bearer_and_basic_with_any_username_case_insensitive() {
        for v in [
            format!("Bearer {T}"),
            format!("bearer {T}"),
            format!("BEARER  {T} "),
            format!("Basic {}", STANDARD.encode(format!("anyone:{T}"))),
            format!("bAsIc {}", STANDARD.encode(format!(":{T}"))),
            format!("Basic {}", STANDARD.encode(format!("__token__:{T}"))),
            // Without the `=` padding.
            format!("Basic {}", STANDARD_NO_PAD.encode(format!("ab:{T}"))),
        ] {
            assert_eq!(credential(v.as_bytes()).as_deref(), Some(T), "{v}");
        }
    }

    #[test]
    fn anything_else_is_malformed() {
        for v in [
            String::new(),
            "Bearer".to_owned(),
            "Bearer ".to_owned(),
            format!("Bearer{T}"),
            format!("Token {T}"),
            "Bearer osr_x".to_owned(),
            "Bearer osr_short.token".to_owned(),
            "Bearer not-a-token-at-all-xxxxxxxxxxxxxxxxxxxxxxxxxx".to_owned(),
            "Basic !!!".to_owned(),
            format!("Basic {}", STANDARD.encode(T)),
            format!("Basic {}", STANDARD.encode("user:password")),
        ] {
            assert_eq!(credential(v.as_bytes()), None, "{v:?}");
        }
        assert_eq!(credential(&[0xff, 0xfe]), None);
    }
}

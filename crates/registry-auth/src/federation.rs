//! Federation rules and the RFC 8693 token exchange (E02 story 2.3;
//! AD-54, AD-55; tokens-federation.yaml `x-federation`,
//! oauth-token-exchange.yaml).
//!
//! A rule is checked when it is saved, in a fixed order, all or nothing:
//! shape, kind limits, scope, the creator's rights, then the issuer's
//! discovery document and JWKS, fetched live and cached. An exchange
//! verifies the subject token against the issuer's keys (one JWKS refetch
//! per interval for an unknown key), its times and audience, matches the
//! enabled rules by priority, and mints an opaque `osr_` token owned by the
//! rule, recording the `jti` in the same transaction so a replay mints
//! nothing. The registry issues no JWTs (AD-15).

use crate::authn::kinds;
use crate::caller::{Caller, CallerKind, Target, exceeds};
use crate::grant::{Action, Grant, Resource, to_json};
use crate::unauthorized;
use openseat_oidc::{Fetch, IssuerKeys, KeysVerifyError, jws};
use openseat_telemetry::Metrics;
use registry_store::{
    FederationJti, FederationRule, IssuerJwks, NewEvent, Outbox, Store, StoreError, TokenFilter,
    TokenRow,
};
use registry_types::event::{self as ev, subject};
use registry_types::id::{OrgId, RowId};
use registry_types::{Error, Millis, Principal, RegistryCode, name};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// `ci` or `hub`.
pub const CI: &str = "ci";
pub const HUB: &str = "hub";

/// RFC 8693 values.
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const SUBJECT_TYPES: &[&str] = &[
    "urn:ietf:params:oauth:token-type:id_token",
    "urn:ietf:params:oauth:token-type:jwt",
];

/// Clock leeway for subject tokens, in seconds.
const LEEWAY_S: i64 = 30;

/// The largest subject token read.
const MAX_SUBJECT: usize = 16_384;

/// `[auth.federation]`, resolved.
#[derive(Clone, Debug)]
pub struct FederationSettings {
    /// Cap and default of a `ci` rule's token lifetime (15 min).
    pub ci_max_ttl: Millis,
    /// Cap and default for `hub` rules until E11 profiles them.
    pub hub_max_ttl: Millis,
    /// An unknown `kid` refetches an issuer's JWKS at most this often.
    pub jwks_min_refresh: Duration,
    /// Subject token algorithms accepted (never `none` or `HS*`).
    pub algorithms: Vec<String>,
    /// The issuers a rule may name, each with the claims that identify a
    /// subject (`auth.federation.issuers`; review F2, F6).
    pub issuers: Vec<TrustedIssuer>,
}

/// An issuer rules may trust, and the claims a rule must pin with an
/// `equals` matcher (at least one) so it never trusts every subject.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedIssuer {
    pub issuer: String,
    pub subject_claims: Vec<String>,
}

/// GitHub Actions' issuer, trusted by default.
pub const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// The claims that pin a GitHub Actions subject to a repository or owner.
pub const GITHUB_SUBJECT_CLAIMS: &[&str] = &[
    "repository",
    "repository_id",
    "repository_owner",
    "repository_owner_id",
    "sub",
];

impl TrustedIssuer {
    /// GitHub Actions' entry.
    pub fn github() -> Self {
        Self {
            issuer: GITHUB_ISSUER.to_owned(),
            subject_claims: GITHUB_SUBJECT_CLAIMS
                .iter()
                .map(|c| (*c).to_owned())
                .collect(),
        }
    }
}

impl Default for FederationSettings {
    fn default() -> Self {
        Self {
            ci_max_ttl: 15 * 60_000,
            hub_max_ttl: 3_600_000,
            jwks_min_refresh: Duration::from_secs(60),
            algorithms: vec!["RS256".to_owned(), "ES256".to_owned()],
            issuers: vec![TrustedIssuer::github()],
        }
    }
}

/// An `/oauth/token` refusal: the RFC 6749 §5.2 `error`, the precise
/// `auth.*` code (sent in `X-OpenSeat-Error`) and one sentence that never
/// echoes a token.
#[derive(Clone, Debug, PartialEq)]
pub struct OAuthError {
    pub error: &'static str,
    pub code: RegistryCode,
    pub description: String,
    /// A store failure: answered `503 store.unavailable`, not an OAuth
    /// refusal.
    pub unavailable: Option<Error>,
}

impl OAuthError {
    fn new(error: &'static str, code: RegistryCode, description: impl Into<String>) -> Self {
        Self {
            error,
            code,
            description: description.into(),
            unavailable: None,
        }
    }

    fn request(description: impl Into<String>) -> Self {
        Self::new(
            "invalid_request",
            RegistryCode::AuthInvalidRequest,
            description,
        )
    }

    fn grant(code: RegistryCode, description: impl Into<String>) -> Self {
        Self::new("invalid_grant", code, description)
    }

    /// The `registry.auth.failures` reason.
    pub fn reason(&self) -> &'static str {
        match self.code {
            RegistryCode::AuthFederationExpired => "exchange_expired",
            RegistryCode::AuthFederationReplay => "exchange_replay",
            RegistryCode::AuthFederationBadSignature => "exchange_bad_signature",
            RegistryCode::AuthFederationWrongAudience => "exchange_wrong_audience",
            RegistryCode::AuthFederationNoRule => "exchange_no_rule",
            RegistryCode::AuthFederationUntrustedIssuer => "exchange_untrusted_issuer",
            RegistryCode::AuthIssuerUnreachable => "exchange_issuer_unreachable",
            RegistryCode::AuthGrantExceedsRights => "exchange_scope",
            _ => "exchange_request",
        }
    }
}

impl From<StoreError> for OAuthError {
    fn from(e: StoreError) -> Self {
        let mut o = Self::request("the registry cannot answer now");
        o.unavailable = Some(e.into());
        o
    }
}

/// A minted token, shown once.
#[derive(Clone, Debug)]
pub struct Minted {
    pub access_token: String,
    pub expires_in: i64,
    pub scope: String,
}

fn invalid_rule(field: &str, problem: &str) -> Error {
    Error::new(
        RegistryCode::AuthInvalidRule,
        "the federation rule is not valid",
    )
    .with_detail(json!({ "field": field, "problem": problem }))
}

fn issuer_unreachable(issuer: &str, step: &str, problem: &str) -> Error {
    Error::new(
        RegistryCode::AuthIssuerUnreachable,
        "the issuer's discovery document or keys cannot be read",
    )
    .with_detail(json!({ "issuer": issuer, "step": step, "problem": problem }))
}

/// A duration `<int>(s|m|h)` in ms (api-v1 `FederationRuleCreate.max_ttl`).
pub fn parse_ttl(text: &str) -> Option<Millis> {
    let unit = match text.as_bytes().last()? {
        b's' => 1_000,
        b'm' => 60_000,
        b'h' => 3_600_000,
        _ => return None,
    };
    let digits = &text[..text.len() - 1];
    if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: i64 = digits.parse().ok()?;
    (n > 0).then(|| n * unit)
}

/// A rule's TTL as the API shows it: whole hours, minutes or seconds.
pub fn format_ttl(ms: Millis) -> String {
    if ms % 3_600_000 == 0 {
        format!("{}h", ms / 3_600_000)
    } else if ms % 60_000 == 0 {
        format!("{}m", ms / 60_000)
    } else {
        format!("{}s", ms / 1_000)
    }
}

/// Whether `claim` names a top-level claim (`^[A-Za-z0-9_.:-]{1,64}$`).
fn valid_claim(claim: &str) -> bool {
    !claim.is_empty()
        && claim.len() <= 64
        && claim
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

/// A claim matcher's glob: `*` any run without `/`, `**` any run, `?` one
/// character. Linear in `glob × value` (a set of reachable glob positions
/// per character, no backtracking), so a rule with many wildcards cannot
/// stall an exchange on a long claim (review F3).
pub fn claim_glob(glob: &str, value: &str) -> bool {
    #[derive(Clone, Copy)]
    enum Tok {
        Lit(char),
        One,
        Star,
        Any,
    }
    let mut toks = Vec::new();
    let mut it = glob.chars().peekable();
    while let Some(c) = it.next() {
        toks.push(match c {
            '*' if it.peek() == Some(&'*') => {
                it.next();
                Tok::Any
            }
            '*' => Tok::Star,
            '?' => Tok::One,
            c => Tok::Lit(c),
        });
    }
    // `at[j]`: the first `j` tokens match what was read so far. A star
    // also matches nothing, so it passes its predecessor on.
    let close = |at: &mut Vec<bool>| {
        for (j, t) in toks.iter().enumerate() {
            if at[j] && matches!(t, Tok::Star | Tok::Any) {
                at[j + 1] = true;
            }
        }
    };
    let mut at = vec![false; toks.len() + 1];
    at[0] = true;
    close(&mut at);
    for ch in value.chars() {
        let mut next = vec![false; toks.len() + 1];
        for (j, t) in toks.iter().enumerate() {
            next[j + 1] |= match t {
                Tok::Lit(c) => at[j] && *c == ch,
                Tok::One => at[j],
                Tok::Star => at[j + 1] && ch != '/',
                Tok::Any => at[j + 1],
            };
        }
        close(&mut next);
        if !next.contains(&true) {
            return false;
        }
        at = next;
    }
    at[toks.len()]
}

/// Checks a matcher list (shape step): 1–16 objects `{claim, equals}` or
/// `{claim, glob}`.
fn check_matchers(v: &Value) -> Result<(), Error> {
    let list = v
        .as_array()
        .ok_or_else(|| invalid_rule("matchers", "a list of {claim, equals | glob}"))?;
    if list.is_empty() || list.len() > 16 {
        return Err(invalid_rule("matchers", "1 to 16 matchers"));
    }
    for (i, m) in list.iter().enumerate() {
        let f = format!("matchers[{i}]");
        let obj = m
            .as_object()
            .ok_or_else(|| invalid_rule(&f, "an object {claim, equals | glob}"))?;
        if let Some(k) = obj
            .keys()
            .find(|k| !["claim", "equals", "glob"].contains(&k.as_str()))
        {
            return Err(invalid_rule(&format!("{f}.{k}"), "not a matcher field"));
        }
        let claim = obj.get("claim").and_then(Value::as_str).unwrap_or("");
        if !valid_claim(claim) {
            return Err(invalid_rule(
                &format!("{f}.claim"),
                "a top-level claim name: 1-64 of A-Z a-z 0-9 _ . : -",
            ));
        }
        let values: Vec<(&str, &Value)> = ["equals", "glob"]
            .iter()
            .filter_map(|k| obj.get(*k).map(|v| (*k, v)))
            .collect();
        match values.as_slice() {
            [(k, v)] => match v.as_str() {
                Some(t) if !t.is_empty() && t.len() <= 512 && !t.chars().any(char::is_control) => {}
                _ => {
                    return Err(invalid_rule(
                        &format!("{f}.{k}"),
                        "a non-empty string of at most 512 characters",
                    ));
                }
            },
            _ => return Err(invalid_rule(&f, "exactly one of equals or glob")),
        }
    }
    Ok(())
}

/// The id-token claims an uploaded attestation's signer is bound to (story
/// 7.2 code review F5, F6; tokens-federation.yaml `binding claims`):
/// GitHub Actions' workflow, ref and immutable repository and owner ids,
/// GitLab CI's equivalents. Recorded on a trusted-publishing token beside
/// the matched claims, whether or not the rule matched them.
pub const BINDING_CLAIMS: &[&str] = &[
    "job_workflow_ref",
    "workflow_ref",
    "ref",
    "ref_type",
    "repository_id",
    "repository_owner_id",
    "ci_config_ref_uri",
    "project_id",
    "namespace_id",
];

/// The [`BINDING_CLAIMS`] of `claims` that are strings or integers (as
/// strings), or `None` when there are none.
pub fn binding_claims(claims: &Value) -> Option<Value> {
    let mut out = serde_json::Map::new();
    for k in BINDING_CLAIMS {
        let v = match &claims[*k] {
            Value::String(s) if s.len() <= 1024 => s.clone(),
            Value::Number(n) if n.is_u64() || n.is_i64() => n.to_string(),
            _ => continue,
        };
        out.insert((*k).to_owned(), Value::from(v));
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

/// The claims a rule's `matchers` match in an id-token's `claims`, as the
/// exchange records them on the token row (`claims`), or `None` when the
/// rule does not match. Public so tests record a token exactly as the
/// exchange would (story 7.2 code review F21).
pub fn matched_claims(matchers: &Value, claims: &Value) -> Option<Map<String, Value>> {
    matches(matchers, claims)
}

/// Whether every matcher matches a string-valued top-level claim of
/// `claims`; the matched claims come back for the token row.
fn matches(matchers: &Value, claims: &Value) -> Option<Map<String, Value>> {
    let mut seen = Map::new();
    for m in matchers.as_array()? {
        let claim = m["claim"].as_str()?;
        let value = claims.get(claim)?.as_str()?;
        let ok = match (m.get("equals"), m.get("glob")) {
            (Some(e), _) => e.as_str() == Some(value),
            (None, Some(g)) => claim_glob(g.as_str()?, value),
            _ => false,
        };
        if !ok {
            return None;
        }
        seen.insert(claim.to_owned(), Value::from(value));
    }
    Some(seen)
}

fn audience_holds(aud: &Value, want: &str) -> bool {
    match aud {
        Value::String(a) => a == want,
        Value::Array(a) => a.iter().any(|v| v.as_str() == Some(want)),
        _ => false,
    }
}

/// The checked fields of a rule save.
struct Checked {
    name: String,
    kind: String,
    issuer: String,
    audience: String,
    matchers: Value,
    grants: Vec<Grant>,
    max_ttl_ms: Millis,
    org: Option<(OrgId, String)>,
    priority: i64,
    enabled: bool,
}

/// The federation service: rules, the exchange and revocation.
#[derive(Clone)]
pub struct Federation<S> {
    store: S,
    settings: Arc<FederationSettings>,
    fetch: Arc<dyn Fetch>,
    keys: Arc<tokio::sync::Mutex<HashMap<String, Arc<IssuerKeys>>>>,
    metrics: Metrics,
}

impl<S: Store> Federation<S> {
    pub fn new(
        store: S,
        settings: FederationSettings,
        fetch: Arc<dyn Fetch>,
        metrics: Metrics,
    ) -> Self {
        Self {
            store,
            settings: Arc::new(settings),
            fetch,
            keys: Arc::default(),
            metrics,
        }
    }

    pub fn settings(&self) -> &FederationSettings {
        &self.settings
    }

    fn algorithms(&self) -> Vec<String> {
        self.settings.algorithms.clone()
    }

    /// The allowlist entry of `issuer`, if it is trusted.
    fn trusted(&self, issuer: &str) -> Option<&TrustedIssuer> {
        self.settings.issuers.iter().find(|t| t.issuer == issuer)
    }

    /// The token lifetime cap of a rule kind, as configured now.
    fn cap(&self, kind: &str) -> Millis {
        if kind == HUB {
            self.settings.hub_max_ttl
        } else {
            self.settings.ci_max_ttl
        }
    }

    // ---- rules ----

    /// Whether `c` may see and change `rule`: `admin` on `*` for an
    /// installation rule; else `admin` covering every grant's resource
    /// (Design note A2).
    pub fn manages(&self, c: &Caller, rule: &FederationRule) -> bool {
        if c.is_anonymous() || c.kind == CallerKind::Worker {
            return false;
        }
        if rule.scope_org_id.is_none() && !c.can(Action::Admin, &Target::Installation) {
            return false;
        }
        Grant::parse_list(&rule.grants, "grants").is_ok_and(|gs| {
            gs.iter().all(|g| {
                c.covers(&[Grant::new(Action::Admin, g.resource.clone())])
                    .is_ok()
            })
        })
    }

    /// Steps 1-4 of `x-federation.validation` on a whole rule body.
    async fn check(&self, c: &Caller, body: &Map<String, Value>) -> Result<Checked, Error> {
        const FIELDS: &[&str] = &[
            "name", "kind", "issuer", "audience", "matchers", "grants", "max_ttl", "org",
            "priority", "enabled",
        ];
        if let Some(k) = body.keys().find(|k| !FIELDS.contains(&k.as_str())) {
            return Err(invalid_rule(k, "not a field of a federation rule"));
        }
        let text = |f: &str| body.get(f).and_then(Value::as_str);
        // 1. Shape.
        let name = text("name").unwrap_or("");
        let name_ok = !name.is_empty()
            && name.len() <= 63
            && name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
        if !name_ok {
            return Err(invalid_rule("name", "^[a-z0-9][a-z0-9._-]{0,62}$"));
        }
        let kind = match text("kind") {
            Some(k @ (CI | HUB)) => k.to_owned(),
            _ => return Err(invalid_rule("kind", "ci or hub")),
        };
        let issuer = text("issuer").unwrap_or("");
        if !openseat_oidc::acceptable_url(issuer) || issuer.len() > 512 {
            return Err(invalid_rule(
                "issuer",
                "an https:// URL (http:// only on a loopback host)",
            ));
        }
        let audience = text("audience").unwrap_or("");
        if audience.is_empty() || audience.len() > 512 {
            return Err(invalid_rule("audience", "a non-empty string"));
        }
        let matchers = body.get("matchers").cloned().unwrap_or(Value::Null);
        check_matchers(&matchers)?;

        let raw_grants = body.get("grants").cloned().unwrap_or(Value::Null);
        let grants = Grant::parse_list(&raw_grants, "grants").map_err(|e| {
            let d = e.detail.unwrap_or(Value::Null);
            invalid_rule(
                d["field"].as_str().unwrap_or("grants"),
                d["problem"]
                    .as_str()
                    .unwrap_or("a list of {action, resource}"),
            )
        })?;
        if grants.is_empty() || grants.len() > 32 {
            return Err(invalid_rule("grants", "1 to 32 grants"));
        }
        let max_ttl = match body.get("max_ttl") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .and_then(parse_ttl)
                    .ok_or_else(|| invalid_rule("max_ttl", "a duration like 900s, 15m or 1h"))?,
            ),
        };
        let priority = match body.get("priority") {
            None | Some(Value::Null) => 100,
            Some(v) => v
                .as_i64()
                .filter(|p| (0..=1000).contains(p))
                .ok_or_else(|| invalid_rule("priority", "an integer from 0 to 1000"))?,
        };
        let enabled = match body.get("enabled") {
            None | Some(Value::Null) => true,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| invalid_rule("enabled", "true or false"))?,
        };
        // An enabled rule names an issuer on the installation's list, with
        // one answer for any other (no fetch, no detail of why; review F6),
        // and pins a subject: an `equals` matcher on one of the issuer's
        // subject claims (review F2). A disabled rule trusts nothing, so
        // it can always be saved disabled; enabling it checks both.
        if enabled {
            let Some(trusted) = self.trusted(issuer) else {
                return Err(invalid_rule(
                    "issuer",
                    "not an issuer this installation trusts (auth.federation.issuers)",
                ));
            };
            let pinned = matchers.as_array().is_some_and(|ms| {
                ms.iter().any(|m| {
                    m.get("equals").is_some()
                        && m["claim"]
                            .as_str()
                            .is_some_and(|c| trusted.subject_claims.iter().any(|s| s == c))
                })
            });
            if !pinned {
                return Err(invalid_rule(
                    "matchers",
                    &format!(
                        "pin the subject: an equals matcher on one of {}",
                        trusted.subject_claims.join(", ")
                    ),
                ));
            }
        }
        let org_name = match body.get("org") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .filter(|o| name::check(o).is_ok())
                    .ok_or_else(|| invalid_rule("org", "an organisation name or null"))?,
            ),
        };
        // 2. Kind limits.
        let (allowed, cap): (&[Action], Millis) = if kind == CI {
            (
                &[
                    Action::Read,
                    Action::Stage,
                    Action::Publish,
                    Action::DistTag,
                ],
                self.settings.ci_max_ttl,
            )
        } else {
            (&[Action::Read], self.settings.hub_max_ttl)
        };
        if let Some((i, g)) = grants
            .iter()
            .enumerate()
            .find(|(_, g)| !allowed.contains(&g.action))
        {
            let names: Vec<&str> = allowed.iter().map(|a| a.as_str()).collect();
            return Err(invalid_rule(
                &format!("grants[{i}].action"),
                &format!(
                    "a {kind} rule grants {} only, not {}",
                    names.join(", "),
                    g.action
                ),
            ));
        }
        let max_ttl_ms = match max_ttl {
            Some(t) if t > cap => {
                return Err(invalid_rule(
                    "max_ttl",
                    &format!("at most {} for a {kind} rule", format_ttl(cap)),
                ));
            }
            Some(t) => t,
            None => cap,
        };
        // 3. Scope.
        let org = match org_name {
            None => None,
            Some(o) => {
                if let Some((i, _)) = grants.iter().enumerate().find(|(_, g)| {
                    !matches!(&g.resource,
                        Resource::Org(x) | Resource::Repo(x, _) | Resource::Package(x, _, _) if x == o)
                }) {
                    return Err(invalid_rule(
                        &format!("grants[{i}].resource"),
                        "a rule scoped to an organisation grants inside it only",
                    ));
                }
                Some(o.to_owned())
            }
        };
        // 4. The creator's rights: an installation rule needs `admin` on
        // `*`; every grant needs `admin` over its resource (A2).
        if c.is_anonymous() {
            return Err(unauthorized());
        }
        if org.is_none() && !c.can(Action::Admin, &Target::Installation) {
            return Err(exceeds(&Grant::new(Action::Admin, Resource::Installation)));
        }
        for g in &grants {
            if c.covers(&[Grant::new(Action::Admin, g.resource.clone())])
                .is_err()
            {
                return Err(exceeds(g));
            }
        }
        let org = match org {
            None => None,
            Some(o) => {
                let found = self
                    .store
                    .org_by_name(&o)
                    .await?
                    .ok_or_else(|| invalid_rule("org", "no such organisation"))?;
                Some((found.id, o))
            }
        };
        Ok(Checked {
            name: name.to_owned(),
            kind,
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            matchers,
            grants,
            max_ttl_ms,
            org,
            priority,
            enabled,
        })
    }

    /// Step 5: the issuer's discovery document and JWKS, fetched now.
    async fn fetch_keys(&self, issuer: &str, now: Millis) -> Result<IssuerJwks, Error> {
        let (fetch, iss, algs) = (self.fetch.clone(), issuer.to_owned(), self.algorithms());
        let found = tokio::task::spawn_blocking(move || {
            let algs: Vec<&str> = algs.iter().map(String::as_str).collect();
            IssuerKeys::discover(fetch.as_ref(), &iss, &algs)
        })
        .await
        .map_err(|e| issuer_unreachable(issuer, "discovery", &e.to_string()))?
        .map_err(|e| issuer_unreachable(issuer, e.step, &e.problem))?;
        let row = IssuerJwks {
            issuer: issuer.to_owned(),
            discovery: found.discovery,
            jwks: found.jwks,
            fetched_at: now,
        };
        self.keys
            .lock()
            .await
            .insert(issuer.to_owned(), Arc::new(found.keys));
        Ok(row)
    }

    /// The event payload of a rule.
    fn payload(rule: &FederationRule, org: Option<&str>) -> Value {
        json!({
            "name": rule.name,
            "kind": rule.kind,
            "issuer": rule.issuer,
            "audience": rule.audience,
            "matchers": rule.matchers,
            "grants": rule.grants,
            "max_ttl_ms": rule.max_ttl_ms,
            "org": org,
            "priority": rule.priority,
            "enabled": rule.enabled,
        })
    }

    /// Saves a new rule (`createFederationRule`): validated in the fixed
    /// order, nothing written on any failure; `federation_rule.created`.
    pub async fn create(
        &self,
        c: &Caller,
        body: &Value,
        now: Millis,
    ) -> Result<FederationRule, Error> {
        let obj = body
            .as_object()
            .ok_or_else(|| invalid_rule("body", "a JSON object"))?;
        for f in ["name", "kind", "issuer", "audience", "matchers", "grants"] {
            if !obj.contains_key(f) {
                return Err(invalid_rule(f, "required"));
            }
        }
        let k = self.check(c, obj).await?;
        let keys = self.fetch_keys(&k.issuer, now).await?;
        let rule = FederationRule {
            id: RowId::new(),
            created_at: now,
            updated_at: now,
            revision: 1,
            name: k.name,
            kind: k.kind,
            issuer: k.issuer,
            audience: k.audience,
            matchers: k.matchers,
            grants: to_json(&k.grants),
            max_ttl_ms: k.max_ttl_ms,
            scope_org_id: k.org.as_ref().map(|(id, _)| *id),
            priority: k.priority,
            enabled: k.enabled,
            created_by_kind: c.principal.kind.as_str().to_owned(),
            created_by_id: c.principal.id.clone(),
            jwks_checked_at: now,
        };
        let mut e = NewEvent::new(
            ev::FEDERATION_RULE_CREATED,
            &c.principal,
            subject::FEDERATION_RULE,
            rule.id,
            Self::payload(&rule, k.org.as_ref().map(|(_, n)| n.as_str())),
        );
        if let Some((id, _)) = &k.org {
            e = e.org(*id);
        }
        let mut ob = Outbox::new();
        ob.event(e);
        self.store
            .insert_federation_rule(&rule, &keys, ob, now)
            .await
            .map_err(|e| match e {
                StoreError::NameTaken => Error::new(
                    RegistryCode::ConflictNameTaken,
                    "a federation rule of that name exists in this scope",
                )
                .with_detail(json!({ "name": rule.name })),
                e => e.into(),
            })?;
        Ok(rule)
    }

    /// The rule, when `c` manages it; anyone else gets `404`.
    pub async fn get(&self, c: &Caller, id: &str) -> Result<FederationRule, Error> {
        if c.is_anonymous() {
            return Err(unauthorized());
        }
        let not_found = || {
            Error::new(RegistryCode::RequestNotFound, "no such federation rule")
                .with_detail(json!({ "kind": "federation_rule" }))
        };
        let id: RowId = id.parse().map_err(|_| not_found())?;
        match self.store.federation_rule(id).await? {
            Some(r) if self.manages(c, &r) => Ok(r),
            _ => Err(not_found()),
        }
    }

    /// The rules `c` manages, optionally of one kind or organisation.
    pub async fn list(
        &self,
        c: &Caller,
        kind: Option<&str>,
        org: Option<OrgId>,
    ) -> Result<Vec<FederationRule>, Error> {
        if c.is_anonymous() {
            return Err(unauthorized());
        }
        Ok(self
            .store
            .list_federation_rules()
            .await?
            .into_iter()
            .filter(|r| kind.is_none_or(|k| r.kind == k))
            .filter(|r| org.is_none_or(|o| r.scope_org_id == Some(o)))
            .filter(|r| self.manages(c, r))
            .collect())
    }

    /// Changes a rule (`updateFederationRule`): the merged rule passes the
    /// same validation as a new one, issuer fetch included;
    /// `federation_rule.updated`.
    pub async fn update(
        &self,
        c: &Caller,
        id: &str,
        body: &Value,
        now: Millis,
        org_name: Option<&str>,
    ) -> Result<FederationRule, Error> {
        let old = self.get(c, id).await?;
        let patch = body
            .as_object()
            .ok_or_else(|| invalid_rule("body", "a JSON object"))?;
        const PATCHABLE: &[&str] = &[
            "revision", "audience", "matchers", "grants", "max_ttl", "priority", "enabled",
        ];
        if let Some(k) = patch.keys().find(|k| !PATCHABLE.contains(&k.as_str())) {
            return Err(invalid_rule(k, "not a field a rule update changes"));
        }
        let revision = patch
            .get("revision")
            .and_then(Value::as_i64)
            .ok_or_else(|| invalid_rule("revision", "required: the revision read last"))?;
        if revision != old.revision {
            return Err(Error::new(
                RegistryCode::ConflictRevision,
                "the federation rule changed since it was read",
            )
            .with_detail(json!({ "current_revision": old.revision })));
        }
        let mut merged = Map::new();
        merged.insert("name".into(), json!(old.name));
        merged.insert("kind".into(), json!(old.kind));
        merged.insert("issuer".into(), json!(old.issuer));
        merged.insert("audience".into(), json!(old.audience));
        merged.insert("matchers".into(), old.matchers.clone());
        merged.insert("grants".into(), old.grants.clone());
        // A stored TTL above a since-lowered cap is read as the cap, so an
        // update that leaves `max_ttl` out still saves (review F5).
        merged.insert(
            "max_ttl".into(),
            json!(format_ttl(old.max_ttl_ms.min(self.cap(&old.kind)))),
        );
        merged.insert("org".into(), json!(org_name));
        merged.insert("priority".into(), json!(old.priority));
        merged.insert("enabled".into(), json!(old.enabled));
        for (k, v) in patch {
            if k == "revision" {
                continue;
            }
            // `null` is not a value of any patchable field: it would read
            // as "the default" (an `enabled: null` would re-enable the
            // rule), so it is refused (review F9).
            if v.is_null() {
                return Err(invalid_rule(k, "not null: leave the field out to keep it"));
            }
            merged.insert(k.clone(), v.clone());
        }
        let k = self.check(c, &merged).await?;
        // A disabled rule mints nothing, so saving one needs no issuer
        // fetch (an admin can disable during an issuer outage); enabling
        // fetches again (review F13).
        let keys = if k.enabled {
            Some(self.fetch_keys(&k.issuer, now).await?)
        } else {
            None
        };
        let next = FederationRule {
            updated_at: now,
            revision: old.revision + 1,
            audience: k.audience,
            matchers: k.matchers,
            grants: to_json(&k.grants),
            max_ttl_ms: k.max_ttl_ms,
            priority: k.priority,
            enabled: k.enabled,
            jwks_checked_at: if keys.is_some() {
                now
            } else {
                old.jwks_checked_at
            },
            ..old.clone()
        };
        // Disabling revokes what the rule minted, in the same transaction;
        // re-enabling brings nothing back (review F8, AD-50).
        let disabling = old.enabled && !next.enabled;
        let mut ob = Outbox::new();
        if disabling {
            for t in self.minted(old.id).await? {
                if t.revoked_at.is_none() {
                    ob.event(NewEvent::new(
                        ev::TOKEN_REVOKED,
                        &c.principal,
                        subject::TOKEN,
                        t.id,
                        json!({ "kind": t.kind, "hint": t.hint, "via": "rule_disabled" }),
                    ));
                }
            }
        }
        let mut e = NewEvent::new(
            ev::FEDERATION_RULE_UPDATED,
            &c.principal,
            subject::FEDERATION_RULE,
            old.id,
            json!({
                "revision": next.revision,
                "before": Self::payload(&old, org_name),
                "after": Self::payload(&next, org_name),
            }),
        );
        if let Some(o) = old.scope_org_id {
            e = e.org(o);
        }
        ob.event(e);
        self.store
            .update_federation_rule(
                &next,
                keys.as_ref(),
                disabling.then_some(&c.principal),
                ob,
                now,
            )
            .await
            .map_err(|e| match e {
                StoreError::Conflict => Error::new(
                    RegistryCode::ConflictRevision,
                    "the federation rule changed since it was read",
                ),
                e => e.into(),
            })
    }

    /// Every token rule `id` minted, page by page.
    async fn minted(&self, id: RowId) -> Result<Vec<TokenRow>, Error> {
        let filter = TokenFilter {
            owner_kind: Some("federation_rule".to_owned()),
            owner_id: Some(id.to_string()),
            kind: None,
        };
        let mut minted = Vec::new();
        let mut after = None;
        loop {
            let page = self.store.list_tokens(&filter, after, 1_000).await?;
            let Some(last) = page.last() else { break };
            after = Some(last.id);
            minted.extend(page);
        }
        Ok(minted)
    }

    /// Deletes a rule: every token it minted fails on its next request
    /// and is marked revoked in the same transaction (`token.revoked` with
    /// `via: rule_deleted`, then `federation_rule.deleted`).
    pub async fn delete(&self, c: &Caller, id: &str, now: Millis) -> Result<(), Error> {
        let rule = self.get(c, id).await?;
        // The delete revokes every token the rule minted, so each gets its
        // event (review F8 of the first pass).
        let minted = self.minted(rule.id).await?;
        let mut ob = Outbox::new();
        for t in minted.iter().filter(|t| t.revoked_at.is_none()) {
            ob.event(NewEvent::new(
                ev::TOKEN_REVOKED,
                &c.principal,
                subject::TOKEN,
                t.id,
                json!({ "kind": t.kind, "hint": t.hint, "via": "rule_deleted" }),
            ));
        }
        let mut e = NewEvent::new(
            ev::FEDERATION_RULE_DELETED,
            &c.principal,
            subject::FEDERATION_RULE,
            rule.id,
            json!({ "name": rule.name }),
        );
        if let Some(o) = rule.scope_org_id {
            e = e.org(o);
        }
        ob.event(e);
        self.store
            .delete_federation_rule(rule.id, &c.principal, ob, now)
            .await?;
        Ok(())
    }

    // ---- the exchange ----

    /// The keys of `issuer`: in memory while the stored discovery
    /// document still names their `jwks_uri` (another process may have
    /// rediscovered the issuer: review F11), else the cached documents,
    /// else fetched now.
    async fn keys_for(&self, issuer: &str, now: Millis) -> Result<Arc<IssuerKeys>, OAuthError> {
        let stored = self.store.issuer_jwks(issuer).await?;
        if let Some(k) = self.keys.lock().await.get(issuer)
            && stored
                .as_ref()
                .is_none_or(|s| s.discovery["jwks_uri"].as_str() == Some(k.jwks_uri.as_str()))
        {
            return Ok(k.clone());
        }
        if let Some(cached) = stored
            && let Some(k) = IssuerKeys::from_cached(issuer, &cached.discovery, &cached.jwks)
        {
            let k = Arc::new(k);
            self.keys.lock().await.insert(issuer.to_owned(), k.clone());
            return Ok(k);
        }
        let row = self.fetch_keys(issuer, now).await.map_err(|e| {
            tracing::warn!(issuer = ?issuer, error = ?e.detail, "fetching an issuer's keys failed");
            OAuthError::grant(
                RegistryCode::AuthIssuerUnreachable,
                "the issuer's keys cannot be read now",
            )
        })?;
        self.store.put_issuer_jwks(&row).await?;
        self.keys
            .lock()
            .await
            .get(issuer)
            .cloned()
            .ok_or_else(|| OAuthError::request("the issuer's keys are not loaded"))
    }

    /// `POST /oauth/token` (RFC 8693): the form's parameters in order.
    /// Errors are refusals in the RFC 6749 shape; nothing is written for
    /// any of them.
    pub async fn exchange(
        &self,
        form: &[(String, String)],
        now: Millis,
    ) -> Result<Minted, OAuthError> {
        let out = self.try_exchange(form, now).await;
        if let Err(e) = &out
            && e.unavailable.is_none()
        {
            // Debug-escaped: a description may quote a form field.
            tracing::info!(code = %e.code, reason = ?e.description, "a token exchange was refused");
            self.metrics.auth_failed(e.reason());
        }
        out
    }

    async fn try_exchange(
        &self,
        form: &[(String, String)],
        now: Millis,
    ) -> Result<Minted, OAuthError> {
        let mut params: HashMap<&str, &str> = HashMap::new();
        for (k, v) in form {
            if params.insert(k.as_str(), v.as_str()).is_some() {
                return Err(OAuthError::request(format!("`{k}` is sent twice")));
            }
        }
        let p = |k: &str| params.get(k).copied();
        match p("grant_type") {
            Some(GRANT_TYPE) => {}
            Some(_) => {
                return Err(OAuthError::request(
                    "grant_type must be urn:ietf:params:oauth:grant-type:token-exchange",
                ));
            }
            None => return Err(OAuthError::request("grant_type is required")),
        }
        if p("actor_token").is_some() || p("actor_token_type").is_some() {
            return Err(OAuthError::new(
                "invalid_request",
                RegistryCode::AuthFederationActorUnsupported,
                "actor_token is not accepted yet",
            ));
        }
        let subject = p("subject_token")
            .filter(|t| !t.is_empty())
            .ok_or_else(|| OAuthError::request("subject_token is required"))?;
        if subject.len() > MAX_SUBJECT {
            return Err(OAuthError::request("subject_token is too long"));
        }
        if !p("subject_token_type").is_some_and(|t| SUBJECT_TYPES.contains(&t)) {
            return Err(OAuthError::request(
                "subject_token_type must be an id_token or jwt token type",
            ));
        }
        if p("requested_token_type").is_some_and(|t| t != ACCESS_TOKEN_TYPE) {
            return Err(OAuthError::request(
                "requested_token_type must be the access_token type",
            ));
        }
        let resource = match p("resource") {
            None => None,
            Some(r) => Some(
                Resource::parse(r)
                    .filter(|r| matches!(r, Resource::Repo(..)))
                    .ok_or_else(|| OAuthError::request("resource must be <org>/<repo>"))?,
            ),
        };
        let wanted = match p("scope") {
            None => None,
            Some(s) => Some(parse_scope(s)?),
        };
        // Which rules: by the (unverified) issuer, then verified.
        let peek = openseat_oidc::jws::peek_claims(subject)
            .ok_or_else(|| OAuthError::request("subject_token is not a JWT"))?;
        let iss = peek["iss"]
            .as_str()
            .ok_or_else(|| OAuthError::request("subject_token has no iss"))?
            .to_owned();
        // An issuer taken off the list is trusted by no rule any more.
        let rules = if self.trusted(&iss).is_some() {
            self.store.federation_rules_for_issuer(&iss).await?
        } else {
            Vec::new()
        };
        if rules.is_empty() {
            return Err(OAuthError::grant(
                RegistryCode::AuthFederationUntrustedIssuer,
                "no rule trusts this issuer",
            ));
        }
        let keys = self.keys_for(&iss, now).await?;
        let (fetch, token, algs, min) = (
            self.fetch.clone(),
            subject.to_owned(),
            self.algorithms(),
            self.settings.jwks_min_refresh,
        );
        let k = keys.clone();
        let verified = tokio::task::spawn_blocking(move || {
            let algs: Vec<&str> = algs.iter().map(String::as_str).collect();
            k.verify(fetch.as_ref(), &token, &algs, min)
        })
        .await
        .map_err(|e| OAuthError::request(e.to_string()))?;
        let claims = match verified {
            Ok((claims, refreshed)) => {
                if let Some(jwks) = refreshed
                    && let Some(cached) = self.store.issuer_jwks(&iss).await?
                {
                    let row = IssuerJwks {
                        jwks,
                        fetched_at: now,
                        ..cached
                    };
                    if let Err(e) = self.store.put_issuer_jwks(&row).await {
                        tracing::warn!(issuer = %iss, error = %e, "caching a refreshed JWKS failed");
                    }
                }
                claims
            }
            Err(KeysVerifyError::Unreachable(e)) => {
                // The fetch error names hosts and addresses: logged, never
                // answered (review F4).
                tracing::warn!(issuer = ?iss, error = ?e.to_string(), "refetching an issuer's JWKS failed");
                return Err(OAuthError::grant(
                    RegistryCode::AuthIssuerUnreachable,
                    "the issuer's keys cannot be read now",
                ));
            }
            Err(KeysVerifyError::Token(e)) => {
                // Fixed sentences: the header's own `alg` is never echoed.
                let why = match e {
                    jws::VerifyError::Malformed(_) => "the subject token is malformed",
                    jws::VerifyError::Algorithm(_) => {
                        "the subject token's algorithm is not allowed"
                    }
                    jws::VerifyError::UnknownKey => "no key of the issuer signed the subject token",
                    jws::VerifyError::BadSignature => {
                        "the subject token's signature does not verify"
                    }
                };
                return Err(OAuthError::grant(
                    RegistryCode::AuthFederationBadSignature,
                    why,
                ));
            }
        };
        if claims["iss"].as_str() != Some(iss.as_str()) {
            return Err(OAuthError::grant(
                RegistryCode::AuthFederationBadSignature,
                "the subject token's iss changed",
            ));
        }
        // Times, with leeway.
        let now_s = now / 1000;
        let exp = numeric_date(&claims["exp"])
            .ok_or_else(|| OAuthError::grant(RegistryCode::AuthFederationExpired, "no exp"))?;
        if now_s > exp.saturating_add(LEEWAY_S) {
            return Err(OAuthError::grant(
                RegistryCode::AuthFederationExpired,
                "the subject token has expired",
            ));
        }
        for c in ["nbf", "iat"] {
            // RFC 7519 NumericDate may have a fraction; a value that is no
            // number is refused, never skipped (review F2).
            let Some(v) = claims.get(c) else { continue };
            let t = numeric_date(v).ok_or_else(|| {
                OAuthError::grant(
                    RegistryCode::AuthFederationExpired,
                    format!("{c} is not a NumericDate"),
                )
            })?;
            if t > now_s.saturating_add(LEEWAY_S) {
                return Err(OAuthError::grant(
                    RegistryCode::AuthFederationExpired,
                    "the subject token is not valid yet",
                ));
            }
        }
        // Audience, then matchers, by priority.
        let for_aud: Vec<&FederationRule> = rules
            .iter()
            .filter(|r| audience_holds(&claims["aud"], &r.audience))
            .collect();
        if for_aud.is_empty() {
            return Err(OAuthError::new(
                "invalid_target",
                RegistryCode::AuthFederationWrongAudience,
                "the subject token is for another audience",
            ));
        }
        let found = for_aud.iter().find_map(|r| {
            // A rule with a grant over the repository, or inside it (a
            // package grant, as CI rules usually have; gap G6).
            let covers_resource = resource.as_ref().is_none_or(|want| {
                Grant::parse_list(&r.grants, "grants").is_ok_and(|gs| {
                    gs.iter()
                        .any(|g| g.resource.includes(want) || want.includes(&g.resource))
                })
            });
            if !covers_resource {
                return None;
            }
            matches(&r.matchers, &claims).map(|m| (*r, m))
        });
        let Some((rule, matched)) = found else {
            return Err(OAuthError::grant(
                RegistryCode::AuthFederationNoRule,
                "no rule matches the subject token's claims",
            ));
        };
        if p("audience").is_some_and(|a| a != rule.audience) {
            return Err(OAuthError::new(
                "invalid_target",
                RegistryCode::AuthFederationWrongAudience,
                "audience is not the matched rule's",
            ));
        }
        let jti = claims["jti"]
            .as_str()
            .filter(|j| !j.is_empty() && j.len() <= 256)
            .ok_or_else(|| OAuthError::request("the subject token has no jti"))?;
        // The token row and `token.issued` name the subject (review F10).
        let sub = claims["sub"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 1024)
            .ok_or_else(|| OAuthError::request("the subject token has no sub"))?
            .to_owned();
        let rule_grants = Grant::parse_list(&rule.grants, "grants")
            .map_err(|_| OAuthError::grant(RegistryCode::AuthFederationNoRule, "a broken rule"))?;
        let grants = match wanted {
            None => rule_grants,
            Some(w) => {
                if let Some(g) = w
                    .iter()
                    .find(|g| !rule_grants.iter().any(|h| h.includes(g)))
                {
                    return Err(OAuthError::new(
                        "invalid_scope",
                        RegistryCode::AuthGrantExceedsRights,
                        format!("{} {} is not granted by the rule", g.action, g.resource),
                    ));
                }
                w
            }
        };
        // Mint.
        let value = openseat_token::generate().map_err(|e| {
            let mut o = OAuthError::request("no randomness");
            o.unavailable = Some(Error::new(RegistryCode::StoreUnavailable, e.to_string()));
            o
        })?;
        let (kind, principal_of): (&str, fn(&str, &str) -> Principal) = if rule.kind == HUB {
            (kinds::HUB_JOB, Principal::hub_workload)
        } else {
            (kinds::TRUSTED_PUBLISHING, Principal::federated)
        };
        let id = RowId::new();
        let principal = principal_of(&rule.id.to_string(), &id.to_string());
        // The rule's TTL, never longer than the kind's current cap, which
        // an operator may have lowered since the rule was saved (review F5).
        let ttl = rule.max_ttl_ms.min(self.cap(&rule.kind));
        let expires_at = now.saturating_add(ttl);
        let mut name: String = format!("{} {}", rule.name, sub);
        name.truncate(name.char_indices().nth(200).map_or(name.len(), |(i, _)| i));
        let row = TokenRow {
            id,
            created_at: now,
            kind: kind.to_owned(),
            name,
            hash: openseat_token::hash(&value),
            hint: openseat_token::hint(&value),
            grants: to_json(&grants),
            owner_kind: "federation_rule".to_owned(),
            owner_id: Some(rule.id.to_string()),
            expires_at: Some(expires_at),
            revoked_at: None,
            revoked_by_kind: None,
            revoked_by_id: None,
            created_by_kind: principal.kind.as_str().to_owned(),
            created_by_id: principal.id.clone(),
            fed_issuer: Some(iss.clone()),
            fed_subject: Some(sub.clone()),
            fed_jti: Some(jti.to_owned()),
            fed_claims: Some(Value::Object(matched)),
            fed_binding: binding_claims(&claims),
        };
        let mut e = NewEvent::new(
            ev::TOKEN_ISSUED,
            &principal,
            subject::TOKEN,
            row.id,
            json!({
                "kind": row.kind,
                "name": row.name,
                "hint": row.hint,
                "owner": { "kind": "federation_rule", "id": rule.id.to_string() },
                "grants": row.grants,
                "expires_at": expires_at,
                "federated": {
                    "issuer": iss,
                    "subject": sub,
                    "rule_id": rule.id.to_string(),
                    "jti": jti,
                },
            }),
        );
        if let Some(o) = rule.scope_org_id {
            e = e.org(o);
        }
        let mut ob = Outbox::new();
        ob.event(e);
        let jti_row = FederationJti {
            issuer: iss.clone(),
            jti: jti.to_owned(),
            expires_at: exp.saturating_mul(1000),
        };
        match self
            .store
            .mint_federated_token(&jti_row, &row, ob, now)
            .await
        {
            Ok(()) => {}
            Err(StoreError::NameTaken) => {
                return Err(OAuthError::grant(
                    RegistryCode::AuthFederationReplay,
                    "the subject token was exchanged before",
                ));
            }
            Err(e) => return Err(e.into()),
        }
        Ok(Minted {
            access_token: value,
            expires_in: ttl / 1000,
            scope: grants
                .iter()
                .map(|g| format!("{}:{}", g.action, g.resource))
                .collect::<Vec<_>>()
                .join(" "),
        })
    }

    /// Deletes `jti` rows an hour after their subject token expired.
    pub async fn sweep(&self, now: Millis) -> Result<u64, StoreError> {
        self.store
            .sweep_federation_jti(now.saturating_sub(3_600_000))
            .await
    }
}

/// An RFC 7519 NumericDate in whole seconds: an integer, or a finite
/// number with a fraction (rounded down).
fn numeric_date(v: &Value) -> Option<i64> {
    if let Some(i) = v.as_i64() {
        return Some(i);
    }
    let f = v.as_f64().filter(|f| f.is_finite())?.floor();
    // Within ±2^53 the conversion is exact; beyond, no date is meant.
    (f.abs() <= 9_007_199_254_740_992.0).then_some(f as i64)
}

/// `scope`: space-separated `<action>:<resource>` items.
fn parse_scope(text: &str) -> Result<Vec<Grant>, OAuthError> {
    let mut out = Vec::new();
    for item in text.split(' ').filter(|i| !i.is_empty()) {
        let (a, r) = match item.strip_prefix("jobs:lease:") {
            Some(r) => ("jobs:lease", r),
            None => item
                .split_once(':')
                .ok_or_else(|| OAuthError::request("scope items are <action>:<resource>"))?,
        };
        let g = Grant::parse(a, r, "scope").map_err(|_| {
            OAuthError::new(
                "invalid_scope",
                RegistryCode::AuthGrantExceedsRights,
                format!("`{item}` is not a grant"),
            )
        })?;
        out.push(g);
    }
    if out.is_empty() {
        return Err(OAuthError::request("scope is empty"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_claims_are_recorded_whether_or_not_matched() {
        // Story 7.2 review F5, F6: what an attestation's signer binds to.
        let claims = json!({
            "sub": "repo:acme/acmeutils:ref:refs/heads/main",
            "repository": "acme/acmeutils",
            "job_workflow_ref": "acme/acmeutils/.github/workflows/release.yml@refs/heads/main",
            "ref": "refs/heads/main",
            "repository_id": "1001",
            "repository_owner_id": 1000,
            "project_id": ["not", "a", "string"],
        });
        assert_eq!(
            binding_claims(&claims),
            Some(json!({
                "job_workflow_ref": "acme/acmeutils/.github/workflows/release.yml@refs/heads/main",
                "ref": "refs/heads/main",
                "repository_id": "1001",
                "repository_owner_id": "1000",
            }))
        );
        assert_eq!(binding_claims(&json!({ "sub": "x" })), None);
    }

    #[test]
    fn claim_globs_follow_the_api_grammar() {
        for (g, v, ok) in [
            ("acme/*", "acme/acmeutils", true),
            ("acme/*", "acme/a/b", false),
            ("acme/**", "acme/a/b", true),
            ("refs/heads/*", "refs/heads/main", true),
            ("refs/tags/v?.*", "refs/tags/v1.2", true),
            ("refs/tags/v?.*", "refs/tags/v12.2", false),
            ("*", "", true),
            ("main", "main", true),
            ("main", "mainx", false),
        ] {
            assert_eq!(claim_glob(g, v), ok, "{g} vs {v}");
        }
    }

    /// Review F3: many wildcards against a long claim finish at once (the
    /// backtracking matcher took exponential time here).
    #[test]
    fn a_glob_with_many_wildcards_is_linear() {
        let glob = "**a".repeat(12) + "b";
        let value = "a".repeat(4_000);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(claim_glob(&glob, &value));
        });
        let got = rx.recv_timeout(std::time::Duration::from_secs(5));
        assert_eq!(got, Ok(false), "matched within 5 s");
        let star = "*a".repeat(12) + "b";
        assert!(!claim_glob(&star, &"a".repeat(4_000)));
        assert!(claim_glob(&star, &("a".repeat(4_000) + "b")));
        // `***` is `**` then `*`; `?` takes a `/`.
        for (g, v, ok) in [
            ("a***", "a/b/c", true),
            ("a?b", "a/b", true),
            ("**", "", true),
            ("a*", "a/", false),
            ("*/**", "x/y/z", true),
        ] {
            assert_eq!(claim_glob(g, v), ok, "{g} vs {v}");
        }
    }

    /// Review F2: NumericDate claims with a fraction are read, not skipped.
    #[test]
    fn numeric_dates_take_fractions() {
        assert_eq!(numeric_date(&json!(1_700_000_000)), Some(1_700_000_000));
        assert_eq!(numeric_date(&json!(1_700_000_000.9)), Some(1_700_000_000));
        assert_eq!(numeric_date(&json!(-1.5)), Some(-2));
        for bad in [json!("1700000000"), json!(null), json!(1e300), json!([1])] {
            assert_eq!(numeric_date(&bad), None, "{bad}");
        }
    }

    /// Gap G12: `aud` may be a string or a list holding the audience.
    #[test]
    fn an_audience_list_holds_the_rule_audience() {
        assert!(audience_holds(
            &json!("openseat-registry"),
            "openseat-registry"
        ));
        assert!(audience_holds(
            &json!(["x", "openseat-registry"]),
            "openseat-registry"
        ));
        for bad in [json!(["x"]), json!(5), json!(null), json!("x"), json!([5])] {
            assert!(!audience_holds(&bad, "openseat-registry"), "{bad}");
        }
    }

    #[test]
    fn matchers_need_every_string_claim() {
        let m = json!([
            { "claim": "repository", "equals": "acme/acmeutils" },
            { "claim": "ref", "glob": "refs/heads/*" },
        ]);
        let ok = json!({ "repository": "acme/acmeutils", "ref": "refs/heads/main", "x": 1 });
        let got = matches(&m, &ok).unwrap();
        assert_eq!(
            Value::Object(got),
            json!({ "repository": "acme/acmeutils", "ref": "refs/heads/main" })
        );
        for bad in [
            json!({ "repository": "acme/other", "ref": "refs/heads/main" }),
            json!({ "repository": "acme/acmeutils" }),
            json!({ "repository": "acme/acmeutils", "ref": 7 }),
            json!({ "repository": "acme/acmeutils", "ref": "refs/tags/v1" }),
        ] {
            assert!(matches(&m, &bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn matcher_shapes_are_checked() {
        assert!(check_matchers(&json!([{ "claim": "ref", "glob": "refs/*" }])).is_ok());
        for (bad, field) in [
            (json!([]), "matchers"),
            (json!("x"), "matchers"),
            (json!([{ "claim": "ref" }]), "matchers[0]"),
            (
                json!([{ "claim": "ref", "equals": "a", "glob": "b" }]),
                "matchers[0]",
            ),
            (
                json!([{ "claim": "bad claim", "equals": "a" }]),
                "matchers[0].claim",
            ),
            (
                json!([{ "claim": "ref", "equals": "" }]),
                "matchers[0].equals",
            ),
            (
                json!([{ "claim": "ref", "regex": "a" }]),
                "matchers[0].regex",
            ),
        ] {
            let e = check_matchers(&bad).unwrap_err();
            assert_eq!(e.code, RegistryCode::AuthInvalidRule);
            assert_eq!(e.detail.unwrap()["field"], field, "{bad}");
        }
    }

    #[test]
    fn ttls_and_scopes_parse() {
        assert_eq!(parse_ttl("15m"), Some(900_000));
        assert_eq!(parse_ttl("900s"), Some(900_000));
        assert_eq!(parse_ttl("1h"), Some(3_600_000));
        for bad in ["", "m", "0m", "15", "1d", "-1m", "1.5m"] {
            assert_eq!(parse_ttl(bad), None, "{bad}");
        }
        assert_eq!(format_ttl(900_000), "15m");
        assert_eq!(format_ttl(3_600_000), "1h");
        assert_eq!(format_ttl(90_000), "90s");
        let s = parse_scope("stage:acme/internal/acmeutils  publish:acme/internal").unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[1], Grant::parse("publish", "acme/internal", "s").unwrap());
        assert_eq!(
            parse_scope("nonsense").unwrap_err().error,
            "invalid_request"
        );
        assert_eq!(
            parse_scope("fly:acme/x").unwrap_err().error,
            "invalid_scope"
        );
    }
}

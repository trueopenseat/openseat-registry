//! OpenID Connect, product-neutral (spine AD-15, AD-24; arch-epic-e02
//! AD-51, AD-54): the registry's console sign-in uses it now, trusted
//! publishing (story 2.3) and the Hub reuse the verifier.
//!
//! * [`jws`]: JWKS parsing and compact JWS verification on `ring`, over an
//!   allow-list of algorithms (never `none` or `HS*`).
//! * [`pkce`]: random values, the S256 code challenge.
//! * [`Provider`]: issuer discovery, the JWKS with one refetch for an
//!   unknown key per interval, the authorization URL, the code exchange
//!   and the ID token checks (iss, aud, nonce, exp).
//!
//! The API is blocking: HTTP goes through a [`Fetch`] (by default
//! [`UreqFetch`], rustls with ring and the platform roots). Async callers
//! run it on their blocking pool.

pub mod jws;
pub mod pkce;

use serde_json::Value;
use std::io::Read;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Why an OIDC step failed. The message never holds a secret or a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OidcError {
    /// The issuer, its discovery document or its JWKS could not be read,
    /// or is inconsistent.
    Unreachable(String),
    /// The IdP refused a request (for example a code exchange).
    Refused(String),
    /// A token failed verification (signature, algorithm, claims).
    Invalid(String),
}

impl std::fmt::Display for OidcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OidcError::Unreachable(m) => write!(f, "issuer unreachable: {m}"),
            OidcError::Refused(m) => write!(f, "refused by the identity provider: {m}"),
            OidcError::Invalid(m) => write!(f, "invalid token: {m}"),
        }
    }
}

impl std::error::Error for OidcError {}

pub type Result<T> = std::result::Result<T, OidcError>;

/// Blocking HTTP for discovery, JWKS and the token endpoint.
pub trait Fetch: Send + Sync {
    /// GET a JSON document (2xx only).
    fn get_json(&self, url: &str) -> Result<Value>;
    /// POST a form; the status and the JSON body (any status).
    fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
        basic: Option<(&str, &str)>,
    ) -> Result<(u16, Value)>;
}

/// The largest document read from an issuer.
const MAX_DOC: u64 = 1 << 20;

/// [`Fetch`] over `ureq`: rustls with ring, the platform's roots, 5 s
/// connect and response timeouts by default, no redirects.
#[derive(Clone)]
pub struct UreqFetch {
    agent: ureq::Agent,
}

impl UreqFetch {
    pub fn new(timeout: Duration) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(timeout))
            .user_agent("openseat-oidc")
            .build()
            .into();
        Self { agent }
    }

    fn read(url: &str, mut resp: ureq::http::Response<ureq::Body>) -> Result<(u16, Value)> {
        let status = resp.status().as_u16();
        let mut body = Vec::new();
        resp.body_mut()
            .as_reader()
            .take(MAX_DOC + 1)
            .read_to_end(&mut body)
            .map_err(|e| OidcError::Unreachable(format!("{url}: {e}")))?;
        if u64::try_from(body.len()).unwrap_or(u64::MAX) > MAX_DOC {
            return Err(OidcError::Unreachable(format!(
                "{url}: the document is too large"
            )));
        }
        let v = serde_json::from_slice(&body)
            .map_err(|e| OidcError::Unreachable(format!("{url}: not JSON: {e}")))?;
        Ok((status, v))
    }
}

impl Default for UreqFetch {
    fn default() -> Self {
        Self::new(Duration::from_secs(5))
    }
}

impl Fetch for UreqFetch {
    fn get_json(&self, url: &str) -> Result<Value> {
        let resp = self
            .agent
            .get(url)
            .header("accept", "application/json")
            .call()
            .map_err(|e| OidcError::Unreachable(format!("{url}: {e}")))?;
        let (status, v) = Self::read(url, resp)?;
        if !(200..300).contains(&status) {
            return Err(OidcError::Unreachable(format!("{url}: status {status}")));
        }
        Ok(v)
    }

    fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
        basic: Option<(&str, &str)>,
    ) -> Result<(u16, Value)> {
        let mut req = self.agent.post(url).header("accept", "application/json");
        if let Some((user, password)) = basic {
            req = req.header("authorization", basic_auth(user, password));
        }
        let resp = req
            .send_form(form.iter().copied())
            .map_err(|e| OidcError::Unreachable(format!("{url}: {e}")))?;
        Self::read(url, resp)
    }
}

/// `Basic` credentials for a client (RFC 6749 §2.3.1: the id and secret
/// are form-urlencoded first).
pub fn basic_auth(user: &str, password: &str) -> String {
    use base64::Engine;
    let raw = format!("{}:{}", form_encode(user), form_encode(password));
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
}

/// Percent-encodes everything but the RFC 3986 unreserved characters.
pub fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn form_encode(s: &str) -> String {
    pct(s).replace("%20", "+")
}

/// Whether `url` is an acceptable issuer or endpoint: `https://`, or
/// `http://` on a loopback host (a local test issuer).
pub fn acceptable_url(url: &str) -> bool {
    if url.starts_with("https://") {
        return url.len() > "https://".len();
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host.rsplit_once(':').map_or(host, |(h, _)| h),
    };
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// An issuer's endpoints and keys.
pub struct Provider {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    keys: Mutex<(jws::Jwks, Instant)>,
}

/// What an ID token must say (OIDC Core §3.1.3.7).
pub struct Expect<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    /// The nonce sent with the authorization request; `None` when the
    /// caller compares it itself (for example against a stored hash).
    pub nonce: Option<&'a str>,
    /// Now, in seconds since the epoch.
    pub now: i64,
    /// Clock leeway in seconds.
    pub leeway: i64,
}

impl Provider {
    /// Reads `<issuer>/.well-known/openid-configuration` and the JWKS; the
    /// document must name exactly `issuer`.
    pub fn discover(fetch: &dyn Fetch, issuer: &str) -> Result<Self> {
        if !acceptable_url(issuer) {
            return Err(OidcError::Unreachable(format!(
                "{issuer}: an issuer is an https:// URL (http:// only on a loopback host)"
            )));
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let doc = fetch.get_json(&url)?;
        let field = |name: &str| -> Result<String> {
            let v = doc[name]
                .as_str()
                .ok_or_else(|| OidcError::Unreachable(format!("{url}: no `{name}`")))?;
            Ok(v.to_owned())
        };
        let named = field("issuer")?;
        if named != issuer {
            return Err(OidcError::Unreachable(format!(
                "{url}: names issuer {named}, not {issuer}"
            )));
        }
        let p = Self {
            issuer: named,
            authorization_endpoint: field("authorization_endpoint")?,
            token_endpoint: field("token_endpoint")?,
            jwks_uri: field("jwks_uri")?,
            keys: Mutex::new((jws::Jwks::default(), Instant::now())),
        };
        for e in [&p.authorization_endpoint, &p.token_endpoint, &p.jwks_uri] {
            if !acceptable_url(e) {
                return Err(OidcError::Unreachable(format!(
                    "{url}: endpoint {e} is not https://"
                )));
            }
        }
        p.refresh(fetch)?;
        Ok(p)
    }

    fn refresh(&self, fetch: &dyn Fetch) -> Result<()> {
        let keys = jws::Jwks::parse(&fetch.get_json(&self.jwks_uri)?)
            .map_err(|e| OidcError::Unreachable(format!("{}: {e}", self.jwks_uri)))?;
        *self.keys.lock().unwrap_or_else(PoisonError::into_inner) = (keys, Instant::now());
        Ok(())
    }

    /// Verifies a compact JWS against the issuer's keys; an unknown `kid`
    /// refetches the JWKS once when the last fetch is older than
    /// `min_refresh`. Returns the claims.
    pub fn verify(
        &self,
        fetch: &dyn Fetch,
        token: &str,
        algorithms: &[&str],
        min_refresh: Duration,
    ) -> Result<Value> {
        let first = {
            let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            jws::verify(token, &keys.0, algorithms)
        };
        match first {
            Err(jws::VerifyError::UnknownKey) => {
                // One refetch per interval: the attempt is claimed under the
                // lock that checks staleness, before fetching, so concurrent
                // tokens and a failing fetch do not refetch again.
                let claimed = {
                    let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
                    let stale = keys.1.elapsed() >= min_refresh;
                    if stale {
                        keys.1 = Instant::now();
                    }
                    stale
                };
                if !claimed {
                    return Err(OidcError::Invalid("no key for the token's kid".into()));
                }
                self.refresh(fetch)?;
                let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
                jws::verify(token, &keys.0, algorithms)
                    .map_err(|e| OidcError::Invalid(e.to_string()))
            }
            other => other.map_err(|e| OidcError::Invalid(e.to_string())),
        }
    }

    /// The authorization request URL (code flow, PKCE S256).
    pub fn authorize_url(
        &self,
        client_id: &str,
        redirect_uri: &str,
        scopes: &[String],
        state: &str,
        nonce: &str,
        challenge: &str,
    ) -> String {
        let mut scope = vec!["openid".to_owned()];
        scope.extend(scopes.iter().filter(|s| *s != "openid").cloned());
        let sep = if self.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        format!(
            "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            self.authorization_endpoint,
            pct(client_id),
            pct(redirect_uri),
            pct(&scope.join(" ")),
            pct(state),
            pct(nonce),
            pct(challenge),
        )
    }

    /// Exchanges an authorization code with its PKCE verifier
    /// (client_secret_basic); the `id_token`.
    pub fn exchange_code(
        &self,
        fetch: &dyn Fetch,
        client: (&str, &str),
        code: &str,
        verifier: &str,
        redirect_uri: &str,
    ) -> Result<String> {
        let (status, body) = fetch.post_form(
            &self.token_endpoint,
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("code_verifier", verifier),
                ("client_id", client.0),
            ],
            Some(client),
        )?;
        if !(200..300).contains(&status) {
            let why = body["error"].as_str().unwrap_or("error");
            return Err(OidcError::Refused(format!(
                "token endpoint answered {status} {why}"
            )));
        }
        body["id_token"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| OidcError::Refused("no id_token in the token response".into()))
    }
}

/// Why a federated issuer's keys could not be read: the step
/// (`discovery` or `jwks`) and the problem, in words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeysError {
    pub step: &'static str,
    pub problem: String,
}

impl std::fmt::Display for KeysError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.step, self.problem)
    }
}

/// Why a federated token did not verify against its issuer's keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeysVerifyError {
    /// The token, its algorithm, its key or its signature.
    Token(jws::VerifyError),
    /// The JWKS refetch for an unknown key failed.
    Unreachable(KeysError),
}

/// A federated issuer's signing keys (trusted publishing; the Hub reuses
/// it): discovery needs only `issuer` and `jwks_uri` (a CI issuer such as
/// GitHub Actions has no authorization or token endpoint), and an unknown
/// `kid` refetches the JWKS at most once per interval.
pub struct IssuerKeys {
    pub issuer: String,
    pub jwks_uri: String,
    /// The keys, and when they were last fetched (`None`: loaded from a
    /// cache, so the first unknown key may refetch at once).
    keys: Mutex<(jws::Jwks, Option<Instant>)>,
}

/// What [`IssuerKeys::discover`] read: the keys and both documents (to
/// cache them).
pub struct DiscoveredKeys {
    pub keys: IssuerKeys,
    pub discovery: Value,
    pub jwks: Value,
}

fn keys_error(step: &'static str, problem: impl Into<String>) -> KeysError {
    KeysError {
        step,
        problem: problem.into(),
    }
}

impl IssuerKeys {
    /// Reads `<issuer>/.well-known/openid-configuration`, which must name
    /// exactly `issuer` and an acceptable `jwks_uri`, then the JWKS, which
    /// must hold a key for one of `algorithms`.
    pub fn discover(
        fetch: &dyn Fetch,
        issuer: &str,
        algorithms: &[&str],
    ) -> std::result::Result<DiscoveredKeys, KeysError> {
        if !acceptable_url(issuer) {
            return Err(keys_error(
                "discovery",
                "an issuer is an https:// URL (http:// only on a loopback host)",
            ));
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let discovery = fetch
            .get_json(&url)
            .map_err(|e| keys_error("discovery", e.to_string()))?;
        if discovery["issuer"].as_str() != Some(issuer) {
            return Err(keys_error(
                "discovery",
                "the discovery document names another issuer",
            ));
        }
        let jwks_uri = discovery["jwks_uri"]
            .as_str()
            .filter(|u| acceptable_url(u))
            .ok_or_else(|| keys_error("discovery", "no https:// jwks_uri"))?
            .to_owned();
        let jwks = fetch
            .get_json(&jwks_uri)
            .map_err(|e| keys_error("jwks", e.to_string()))?;
        let parsed = jws::Jwks::parse(&jwks).map_err(|e| keys_error("jwks", e))?;
        if !parsed.has_key_for(algorithms) {
            return Err(keys_error(
                "jwks",
                format!(
                    "no key for an allowed algorithm ({})",
                    algorithms.join(", ")
                ),
            ));
        }
        Ok(DiscoveredKeys {
            keys: IssuerKeys {
                issuer: issuer.to_owned(),
                jwks_uri,
                keys: Mutex::new((parsed, Some(Instant::now()))),
            },
            discovery,
            jwks,
        })
    }

    /// Keys from cached documents (read back after a restart); `None`
    /// when they do not parse.
    pub fn from_cached(issuer: &str, discovery: &Value, jwks: &Value) -> Option<Self> {
        let jwks_uri = discovery["jwks_uri"]
            .as_str()
            .filter(|u| acceptable_url(u))?
            .to_owned();
        let parsed = jws::Jwks::parse(jwks).ok()?;
        Some(IssuerKeys {
            issuer: issuer.to_owned(),
            jwks_uri,
            keys: Mutex::new((parsed, None)),
        })
    }

    /// Verifies a compact JWS with these keys and returns its claims. An
    /// unknown `kid` refetches the JWKS once when the last fetch is at
    /// least `min_refresh` old (claimed under the lock, so concurrent
    /// tokens do not refetch again), and then the new JWKS document comes
    /// back too, to be cached.
    pub fn verify(
        &self,
        fetch: &dyn Fetch,
        token: &str,
        algorithms: &[&str],
        min_refresh: Duration,
    ) -> std::result::Result<(Value, Option<Value>), KeysVerifyError> {
        let first = {
            let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            jws::verify(token, &keys.0, algorithms)
        };
        match first {
            Err(jws::VerifyError::UnknownKey) => {
                let claimed = {
                    let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
                    let stale = keys.1.is_none_or(|t| t.elapsed() >= min_refresh);
                    if stale {
                        keys.1 = Some(Instant::now());
                    }
                    stale
                };
                if !claimed {
                    return Err(KeysVerifyError::Token(jws::VerifyError::UnknownKey));
                }
                let doc = fetch
                    .get_json(&self.jwks_uri)
                    .map_err(|e| KeysVerifyError::Unreachable(keys_error("jwks", e.to_string())))?;
                let parsed = jws::Jwks::parse(&doc)
                    .map_err(|e| KeysVerifyError::Unreachable(keys_error("jwks", e)))?;
                // A refreshed set with no usable key (an issuer's blip) is
                // not taken: the keys held stay (review F7).
                if !parsed.has_key_for(algorithms) {
                    return Err(KeysVerifyError::Unreachable(keys_error(
                        "jwks",
                        "the refreshed JWKS has no key for an allowed algorithm",
                    )));
                }
                let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
                keys.0 = parsed;
                jws::verify(token, &keys.0, algorithms)
                    .map(|claims| (claims, Some(doc)))
                    .map_err(KeysVerifyError::Token)
            }
            other => other.map(|c| (c, None)).map_err(KeysVerifyError::Token),
        }
    }
}

/// Checks an ID token's claims (signature already verified).
pub fn check_id_claims(claims: &Value, e: &Expect<'_>) -> Result<()> {
    let bad = |m: &str| Err(OidcError::Invalid(m.to_owned()));
    if claims["iss"].as_str() != Some(e.issuer) {
        return bad("iss is not the configured issuer");
    }
    let aud_ok = match &claims["aud"] {
        Value::String(a) => a == e.client_id,
        Value::Array(a) => a.iter().any(|v| v.as_str() == Some(e.client_id)),
        _ => false,
    };
    if !aud_ok {
        return bad("aud does not hold the client id");
    }
    if let Some(azp) = claims.get("azp")
        && azp.as_str() != Some(e.client_id)
    {
        return bad("azp is not the client id");
    }
    let Some(exp) = claims["exp"].as_i64() else {
        return bad("no exp");
    };
    if e.now > exp.saturating_add(e.leeway) {
        return bad("expired");
    }
    if let Some(nbf) = claims.get("nbf").and_then(Value::as_i64)
        && nbf > e.now.saturating_add(e.leeway)
    {
        return bad("not yet valid");
    }
    if claims["sub"].as_str().is_none_or(str::is_empty) {
        return bad("no sub");
    }
    if let Some(nonce) = e.nonce
        && claims["nonce"].as_str() != Some(nonce)
    {
        return bad("nonce does not match");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn expect() -> Expect<'static> {
        Expect {
            issuer: "https://idp.example",
            client_id: "registry",
            nonce: Some("n-1"),
            now: 1_000,
            leeway: 30,
        }
    }

    fn good() -> Value {
        json!({ "iss": "https://idp.example", "aud": "registry", "sub": "u1",
                "exp": 1_100, "iat": 990, "nonce": "n-1" })
    }

    #[test]
    fn id_claims_are_checked() {
        assert_eq!(check_id_claims(&good(), &expect()), Ok(()));
        let mut arr = good();
        arr["aud"] = json!(["other", "registry"]);
        assert_eq!(check_id_claims(&arr, &expect()), Ok(()));
        let mut leeway = good();
        leeway["exp"] = json!(980);
        assert_eq!(check_id_claims(&leeway, &expect()), Ok(()));
        for (k, v) in [
            ("iss", json!("https://evil.example")),
            ("aud", json!("other")),
            ("aud", json!(["other"])),
            ("azp", json!("other")),
            ("exp", json!(960)),
            ("exp", Value::Null),
            ("nbf", json!(1_100)),
            ("sub", json!("")),
            ("nonce", json!("n-2")),
            ("nonce", Value::Null),
        ] {
            let mut c = good();
            c[k] = v.clone();
            assert!(check_id_claims(&c, &expect()).is_err(), "{k} = {v}");
        }
        // A caller that checks the nonce itself.
        let mut other = good();
        other["nonce"] = json!("n-2");
        let no_nonce = Expect {
            nonce: None,
            ..expect()
        };
        assert_eq!(check_id_claims(&other, &no_nonce), Ok(()));
    }

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ISSUER: &str = "https://idp.example";

    /// An in-memory issuer: a discovery document and a JWKS that a test
    /// can replace, counting JWKS fetches.
    struct FakeIdp {
        discovery: Mutex<Value>,
        jwks: Mutex<Option<Value>>,
        jwks_fetches: AtomicUsize,
    }

    impl FakeIdp {
        fn new(jwks: Value) -> Self {
            Self {
                discovery: Mutex::new(json!({
                    "issuer": ISSUER,
                    "authorization_endpoint": format!("{ISSUER}/authorize"),
                    "token_endpoint": format!("{ISSUER}/token"),
                    "jwks_uri": format!("{ISSUER}/jwks"),
                })),
                jwks: Mutex::new(Some(jwks)),
                jwks_fetches: AtomicUsize::new(0),
            }
        }
    }

    impl Fetch for FakeIdp {
        fn get_json(&self, url: &str) -> Result<Value> {
            if url == format!("{ISSUER}/.well-known/openid-configuration") {
                return Ok(self.discovery.lock().unwrap().clone());
            }
            if url == format!("{ISSUER}/jwks") {
                self.jwks_fetches.fetch_add(1, Ordering::SeqCst);
                return self
                    .jwks
                    .lock()
                    .unwrap()
                    .clone()
                    .ok_or_else(|| OidcError::Unreachable("jwks down".into()));
            }
            Err(OidcError::Unreachable(format!("{url}: not served")))
        }

        fn post_form(
            &self,
            url: &str,
            _: &[(&str, &str)],
            _: Option<(&str, &str)>,
        ) -> Result<(u16, Value)> {
            Err(OidcError::Unreachable(format!("{url}: not served")))
        }
    }

    fn key(kid: &str) -> (EcdsaKeyPair, Value) {
        let rng = SystemRandom::new();
        let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pk8.as_ref(), &rng).unwrap();
        let p = kp.public_key().as_ref();
        let b = |x: &[u8]| URL_SAFE_NO_PAD.encode(x);
        let jwk = json!({ "kty": "EC", "crv": "P-256", "kid": kid, "use": "sig",
                          "x": b(&p[1..33]), "y": b(&p[33..65]) });
        (kp, jwk)
    }

    fn token(kp: &EcdsaKeyPair, kid: &str) -> String {
        let b = |x: &[u8]| URL_SAFE_NO_PAD.encode(x);
        let input = format!(
            "{}.{}",
            b(json!({ "alg": "ES256", "kid": kid }).to_string().as_bytes()),
            b(json!({ "sub": "u1" }).to_string().as_bytes())
        );
        let sig = kp.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
        format!("{input}.{}", b(sig.as_ref()))
    }

    #[test]
    fn a_rotated_key_is_fetched_once_per_interval() {
        let (old, old_jwk) = key("k1");
        let idp = FakeIdp::new(json!({ "keys": [old_jwk.clone()] }));
        let p = Provider::discover(&idp, ISSUER).unwrap();
        assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 1);
        let algs = ["ES256"];
        assert!(
            p.verify(&idp, &token(&old, "k1"), &algs, Duration::ZERO)
                .is_ok()
        );

        // The IdP rotates to k2.
        let (new, new_jwk) = key("k2");
        *idp.jwks.lock().unwrap() = Some(json!({ "keys": [old_jwk, new_jwk] }));
        let rotated = token(&new, "k2");
        // Inside the interval: refused, nothing fetched.
        let r = p.verify(&idp, &rotated, &algs, Duration::from_secs(3600));
        assert!(matches!(r, Err(OidcError::Invalid(_))), "{r:?}");
        assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 1);
        // Past it: one refetch, and the new key verifies.
        assert!(p.verify(&idp, &rotated, &algs, Duration::ZERO).is_ok());
        assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 2);
        // A known kid never refetches.
        assert!(p.verify(&idp, &rotated, &algs, Duration::ZERO).is_ok());
        assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_failing_refetch_still_counts_against_the_interval() {
        let (_, jwk) = key("k1");
        let idp = FakeIdp::new(json!({ "keys": [jwk] }));
        let p = Provider::discover(&idp, ISSUER).unwrap();
        *idp.jwks.lock().unwrap() = None;
        let (other, _) = key("k9");
        let t = token(&other, "k9");
        // Wait out a short interval, then a failing refetch.
        let every = Duration::from_millis(30);
        std::thread::sleep(every);
        assert!(matches!(
            p.verify(&idp, &t, &["ES256"], every),
            Err(OidcError::Unreachable(_))
        ));
        assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 2);
        // The failed attempt holds the interval: no fetch per token.
        for _ in 0..5 {
            assert!(matches!(
                p.verify(&idp, &t, &["ES256"], Duration::from_secs(3600)),
                Err(OidcError::Invalid(_))
            ));
        }
        assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn discovery_needs_the_same_issuer_and_https_endpoints() {
        let (_, jwk) = key("k1");
        let idp = FakeIdp::new(json!({ "keys": [jwk] }));
        assert!(Provider::discover(&idp, ISSUER).is_ok());
        // Another issuer named in the document (IdP mix-up).
        idp.discovery.lock().unwrap()["issuer"] = json!("https://evil.example");
        let e = Provider::discover(&idp, ISSUER).err().unwrap();
        assert!(
            matches!(e, OidcError::Unreachable(ref m) if m.contains("names issuer")),
            "{e}"
        );
        idp.discovery.lock().unwrap()["issuer"] = json!(ISSUER);
        // A plain-http endpoint on a public host.
        idp.discovery.lock().unwrap()["token_endpoint"] = json!("http://idp.example/token");
        let e = Provider::discover(&idp, ISSUER).err().unwrap();
        assert!(
            matches!(e, OidcError::Unreachable(ref m) if m.contains("not https")),
            "{e}"
        );
        idp.discovery.lock().unwrap()["token_endpoint"] = json!(format!("{ISSUER}/token"));
        // A document without a JWKS URL; a JWKS that cannot be read.
        let saved = idp.discovery.lock().unwrap().clone();
        idp.discovery.lock().unwrap()["jwks_uri"] = Value::Null;
        assert!(Provider::discover(&idp, ISSUER).is_err());
        *idp.discovery.lock().unwrap() = saved;
        *idp.jwks.lock().unwrap() = None;
        assert!(Provider::discover(&idp, ISSUER).is_err());
        // An issuer that is not https.
        assert!(Provider::discover(&idp, "http://idp.example").is_err());
    }

    #[test]
    fn issuers_are_https_or_loopback_http() {
        for ok in [
            "https://idp.example",
            "http://127.0.0.1:5556/dex",
            "http://localhost:8080",
            "http://[::1]:9/x",
        ] {
            assert!(acceptable_url(ok), "{ok}");
        }
        for bad in [
            "http://idp.example",
            "http://10.0.0.1/",
            "ftp://x",
            "https://",
            "idp.example",
        ] {
            assert!(!acceptable_url(bad), "{bad}");
        }
    }

    #[test]
    fn percent_and_basic_encoding() {
        assert_eq!(pct("a b/c~d"), "a%20b%2Fc~d");
        // RFC 6749 §2.3.1: form-encoded, then base64.
        assert_eq!(basic_auth("a b", "p:w"), {
            use base64::Engine;
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("a+b:p%3Aw")
            )
        });
    }

    #[test]
    fn issuer_keys_need_only_a_jwks_uri_and_refetch_once_for_a_rotated_key() {
        let (old, old_jwk) = key("k1");
        let (new, new_jwk) = key("k2");
        let (never, _) = key("k3");
        let idp = FakeIdp::new(json!({ "keys": [old_jwk] }));
        // A CI issuer's discovery: no authorization or token endpoint.
        *idp.discovery.lock().unwrap() =
            json!({ "issuer": ISSUER, "jwks_uri": format!("{ISSUER}/jwks") });
        let algs = ["ES256"];
        let found = IssuerKeys::discover(&idp, ISSUER, &algs).unwrap();
        assert_eq!(found.jwks["keys"][0]["kid"], "k1");
        let keys = found.keys;
        assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 1);
        let (claims, refreshed) = keys
            .verify(&idp, &token(&old, "k1"), &algs, Duration::from_secs(60))
            .unwrap();
        assert_eq!((claims["sub"].as_str(), refreshed), (Some("u1"), None));
        // Rotated: k2 replaces k1.
        *idp.jwks.lock().unwrap() = Some(json!({ "keys": [new_jwk] }));
        let (_, refreshed) = keys
            .verify(&idp, &token(&new, "k2"), &algs, Duration::ZERO)
            .unwrap();
        assert_eq!(refreshed.unwrap()["keys"][0]["kid"], "k2");
        assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 2, "one refetch");
        // A key never published is refused, after at most one refetch per
        // interval.
        assert_eq!(
            keys.verify(&idp, &token(&never, "k3"), &algs, Duration::from_secs(60))
                .unwrap_err(),
            KeysVerifyError::Token(jws::VerifyError::UnknownKey)
        );
        assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 2, "throttled");
        // The old key is gone.
        assert!(
            keys.verify(&idp, &token(&old, "k1"), &algs, Duration::ZERO)
                .is_err()
        );
    }

    /// Review F7: a refetch answered with no usable key (an issuer's
    /// blip, or a forced refetch at the wrong moment) keeps the keys held.
    #[test]
    fn an_empty_refreshed_jwks_keeps_the_keys_held() {
        let (old, old_jwk) = key("k1");
        let (junk, _) = key("junk");
        let idp = FakeIdp::new(json!({ "keys": [old_jwk] }));
        *idp.discovery.lock().unwrap() =
            json!({ "issuer": ISSUER, "jwks_uri": format!("{ISSUER}/jwks") });
        let algs = ["ES256"];
        let keys = IssuerKeys::discover(&idp, ISSUER, &algs).unwrap().keys;
        *idp.jwks.lock().unwrap() = Some(json!({ "keys": [] }));
        let e = keys
            .verify(&idp, &token(&junk, "junk"), &algs, Duration::ZERO)
            .unwrap_err();
        assert!(matches!(e, KeysVerifyError::Unreachable(_)), "{e:?}");
        assert_eq!(idp.jwks_fetches.load(Ordering::SeqCst), 2, "it refetched");
        let (claims, _) = keys
            .verify(&idp, &token(&old, "k1"), &algs, Duration::ZERO)
            .unwrap();
        assert_eq!(claims["sub"], "u1", "k1 is still held");
    }

    #[test]
    fn issuer_keys_refuse_an_issuer_without_usable_keys() {
        let (_, jwk) = key("k1");
        let idp = FakeIdp::new(json!({ "keys": [jwk] }));
        let e = IssuerKeys::discover(&idp, ISSUER, &["RS256"])
            .err()
            .unwrap();
        assert_eq!(e.step, "jwks");
        *idp.jwks.lock().unwrap() = None;
        assert_eq!(
            IssuerKeys::discover(&idp, ISSUER, &["ES256"])
                .err()
                .unwrap()
                .step,
            "jwks"
        );
        *idp.discovery.lock().unwrap() = json!({ "issuer": "https://other.example" });
        assert_eq!(
            IssuerKeys::discover(&idp, ISSUER, &["ES256"])
                .err()
                .unwrap()
                .step,
            "discovery"
        );
        assert_eq!(
            IssuerKeys::discover(&idp, "http://idp.example", &["ES256"])
                .err()
                .unwrap()
                .step,
            "discovery"
        );
        // Cached documents load back; their first unknown key may refetch.
        let cached = IssuerKeys::from_cached(
            ISSUER,
            &json!({ "jwks_uri": format!("{ISSUER}/jwks") }),
            &json!({ "keys": [] }),
        );
        assert!(cached.is_some());
        assert!(IssuerKeys::from_cached(ISSUER, &json!({}), &json!({ "keys": [] })).is_none());
    }

    #[test]
    fn peek_claims_reads_the_payload_without_verifying() {
        let (kp, _) = key("k1");
        assert_eq!(jws::peek_claims(&token(&kp, "k1")).unwrap()["sub"], "u1");
        assert!(jws::peek_claims("a.b").is_none());
        assert!(jws::peek_claims("a.!!.c").is_none());
    }
}

//! A local OpenID Connect provider for tests (story 2.2): discovery, a
//! JWKS with one ES256 key, an authorization endpoint that signs the
//! current test user in at once, and a token endpoint that checks the
//! client secret and the PKCE S256 verifier before it signs an ID token.
//! No real IdP is ever contacted.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::Digest as _;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub const CLIENT_ID: &str = "registry";
pub const CLIENT_SECRET: &str = "test-client-secret";

/// Who the IdP signs in next.
#[derive(Clone, Debug)]
pub struct IdpUser {
    pub sub: String,
    /// `preferred_username`; empty sends none.
    pub login: String,
    pub email: String,
    pub email_verified: bool,
    pub groups: Vec<String>,
}

struct Grant {
    challenge: String,
    nonce: String,
    redirect_uri: String,
    user: IdpUser,
}

struct Inner {
    issuer: String,
    key: EcdsaKeyPair,
    user: Option<IdpUser>,
    codes: HashMap<String, Grant>,
    /// Signs ID tokens with this `iss` instead of the issuer's own.
    iss_override: Option<String>,
    /// Signs ID tokens with this `nonce` instead of the request's.
    nonce_override: Option<String>,
    /// Token requests seen.
    token_requests: usize,
}

#[derive(Clone)]
pub struct Idp {
    inner: Arc<Mutex<Inner>>,
    pub issuer: String,
}

fn b64(x: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(x)
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
                out.push(u8::from_str_radix(h, 16).unwrap_or(b'?'));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `application/x-www-form-urlencoded` (or a query string) as a map.
pub fn form(text: &str) -> HashMap<String, String> {
    text.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (pct_decode(k), pct_decode(v))
        })
        .collect()
}

/// The query of a URL as a map.
pub fn query_of(url: &str) -> HashMap<String, String> {
    url.split_once('?')
        .map(|(_, q)| form(q))
        .unwrap_or_default()
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

impl Idp {
    pub async fn start() -> Idp {
        let rng = SystemRandom::new();
        let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pk8.as_ref(), &rng).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let idp = Idp {
            inner: Arc::new(Mutex::new(Inner {
                issuer: issuer.clone(),
                key,
                user: None,
                codes: HashMap::new(),
                iss_override: None,
                nonce_override: None,
                token_requests: 0,
            })),
            issuer,
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .with_state(idp.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        idp
    }

    /// The person signed in by the next authorization request.
    pub fn sign_in_as(&self, user: IdpUser) {
        self.inner.lock().unwrap().user = Some(user);
    }

    pub fn set_groups(&self, groups: &[&str]) {
        if let Some(u) = self.inner.lock().unwrap().user.as_mut() {
            u.groups = groups.iter().map(|g| (*g).to_owned()).collect();
        }
    }

    pub fn issue_as(&self, iss: Option<&str>) {
        self.inner.lock().unwrap().iss_override = iss.map(str::to_owned);
    }

    pub fn nonce_as(&self, nonce: Option<&str>) {
        self.inner.lock().unwrap().nonce_override = nonce.map(str::to_owned);
    }

    pub fn token_requests(&self) -> usize {
        self.inner.lock().unwrap().token_requests
    }

    /// The `[auth.oidc]` table of a registry using this IdP, its secret
    /// written under `dir`.
    pub fn config(&self, dir: &std::path::Path) -> String {
        self.config_with(dir, "")
    }

    /// As [`Idp::config`], with `extra` keys in `[auth.oidc]`.
    pub fn config_with(&self, dir: &std::path::Path, extra: &str) -> String {
        let secret = dir.join("oidc-client-secret");
        std::fs::write(&secret, format!("{CLIENT_SECRET}\n")).unwrap();
        format!(
            r#"
[auth.oidc]
issuer = "{}"
client_id = "{CLIENT_ID}"
client_secret_file = "{}"
{extra}
[[auth.oidc.roles]]
group = "registry-admins"
role = "admin"
resource = "acme/*"
[[auth.oidc.roles]]
group = "internal-readers"
role = "reader"
resource = "acme/internal"
"#,
            self.issuer,
            secret.display()
        )
    }
}

async fn discovery(State(idp): State<Idp>) -> Response {
    let i = &idp.issuer;
    axum::Json(json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "jwks_uri": format!("{i}/jwks"),
        "response_types_supported": ["code"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "code_challenge_methods_supported": ["S256"],
    }))
    .into_response()
}

async fn jwks(State(idp): State<Idp>) -> Response {
    let inner = idp.inner.lock().unwrap();
    let p = inner.key.public_key().as_ref();
    axum::Json(json!({ "keys": [{
        "kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256",
        "x": b64(&p[1..33]), "y": b64(&p[33..65]),
    }]}))
    .into_response()
}

async fn authorize(State(idp): State<Idp>, Query(q): Query<HashMap<String, String>>) -> Response {
    let ok = q.get("response_type").map(String::as_str) == Some("code")
        && q.get("client_id").map(String::as_str) == Some(CLIENT_ID)
        && q.get("code_challenge_method").map(String::as_str) == Some("S256")
        && q.get("scope")
            .is_some_and(|s| s.split(' ').any(|x| x == "openid"));
    if !ok {
        return (StatusCode::BAD_REQUEST, "bad authorization request").into_response();
    }
    let mut inner = idp.inner.lock().unwrap();
    let Some(user) = inner.user.clone() else {
        return (StatusCode::UNAUTHORIZED, "nobody signs in").into_response();
    };
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).unwrap();
    let code = b64(&raw);
    let redirect_uri = q["redirect_uri"].clone();
    inner.codes.insert(
        code.clone(),
        Grant {
            challenge: q["code_challenge"].clone(),
            nonce: q["nonce"].clone(),
            redirect_uri: redirect_uri.clone(),
            user,
        },
    );
    let to = format!(
        "{redirect_uri}?code={}&state={}",
        pct(&code),
        pct(&q["state"])
    );
    (StatusCode::FOUND, [(header::LOCATION, to)]).into_response()
}

fn oauth_error(error: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        axum::Json(json!({ "error": error })),
    )
        .into_response()
}

async fn token(State(idp): State<Idp>, headers: HeaderMap, body: Bytes) -> Response {
    let f = form(std::str::from_utf8(&body).unwrap_or(""));
    let mut inner = idp.inner.lock().unwrap();
    inner.token_requests += 1;
    let want = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
    );
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(want.as_str())
    {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": "invalid_client" })),
        )
            .into_response();
    }
    if f.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return oauth_error("unsupported_grant_type");
    }
    let Some(grant) = f.get("code").and_then(|c| inner.codes.remove(c)) else {
        return oauth_error("invalid_grant");
    };
    if f.get("redirect_uri") != Some(&grant.redirect_uri) {
        return oauth_error("invalid_grant");
    }
    let verifier = f.get("code_verifier").cloned().unwrap_or_default();
    if b64(&sha2::Sha256::digest(verifier.as_bytes())) != grant.challenge {
        // A wrong PKCE verifier.
        return oauth_error("invalid_grant");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let u = &grant.user;
    let mut claims: Value = json!({
        "iss": inner.iss_override.clone().unwrap_or_else(|| inner.issuer.clone()),
        "sub": u.sub,
        "aud": CLIENT_ID,
        "iat": now,
        "exp": now + 300,
        "nonce": inner.nonce_override.clone().unwrap_or_else(|| grant.nonce.clone()),
        "email": u.email,
        "email_verified": u.email_verified,
        "groups": u.groups,
    });
    if !u.login.is_empty() {
        claims["preferred_username"] = json!(u.login);
    }
    let input = format!(
        "{}.{}",
        b64(json!({ "alg": "ES256", "kid": "k1", "typ": "JWT" })
            .to_string()
            .as_bytes()),
        b64(claims.to_string().as_bytes())
    );
    let sig = inner
        .key
        .sign(&SystemRandom::new(), input.as_bytes())
        .unwrap();
    let id_token = format!("{input}.{}", b64(sig.as_ref()));
    axum::Json(json!({ "access_token": "opaque", "token_type": "Bearer", "expires_in": 300, "id_token": id_token }))
        .into_response()
}

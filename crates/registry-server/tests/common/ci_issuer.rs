//! A local CI OIDC issuer for tests (story 2.3), shaped like GitHub
//! Actions': a discovery document with only `issuer` and `jwks_uri`, and a
//! JWKS of ES256 keys a test publishes, rotates or takes down. It signs
//! id-tokens with any key it holds, published or not. No real issuer is
//! contacted.

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// The audience CI jobs ask GitHub for.
pub const AUDIENCE: &str = "openseat-registry";

struct Inner {
    keys: HashMap<String, EcdsaKeyPair>,
    published: Vec<String>,
    /// Discovery and JWKS answer 503.
    down: bool,
}

#[derive(Clone)]
pub struct CiIssuer {
    inner: Arc<Mutex<Inner>>,
    jwks_fetches: Arc<AtomicUsize>,
    pub issuer: String,
}

static JTI: AtomicU64 = AtomicU64::new(1);

fn b64(x: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(x)
}

fn new_key() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pk8.as_ref(), &rng).unwrap()
}

async fn discovery(State(i): State<CiIssuer>) -> Response {
    if i.inner.lock().unwrap().down {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    axum::Json(json!({
        "issuer": i.issuer,
        "jwks_uri": format!("{}/.well-known/jwks", i.issuer),
        "subject_types_supported": ["public", "pairwise"],
        "response_types_supported": ["id_token"],
        "id_token_signing_alg_values_supported": ["ES256"],
    }))
    .into_response()
}

async fn jwks(State(i): State<CiIssuer>) -> Response {
    let inner = i.inner.lock().unwrap();
    if inner.down {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    i.jwks_fetches.fetch_add(1, Ordering::SeqCst);
    let keys: Vec<Value> = inner
        .published
        .iter()
        .map(|kid| {
            let p = inner.keys[kid].public_key().as_ref().to_vec();
            json!({ "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
                    "x": b64(&p[1..33]), "y": b64(&p[33..65]) })
        })
        .collect();
    axum::Json(json!({ "keys": keys })).into_response()
}

impl CiIssuer {
    /// An issuer on a loopback port with key `k1` published.
    pub async fn start() -> CiIssuer {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let mut keys = HashMap::new();
        keys.insert("k1".to_owned(), new_key());
        let i = CiIssuer {
            inner: Arc::new(Mutex::new(Inner {
                keys,
                published: vec!["k1".to_owned()],
                down: false,
            })),
            jwks_fetches: Arc::default(),
            issuer,
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/.well-known/jwks", get(jwks))
            .with_state(i.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        i
    }

    /// Holds a new key `kid` (unpublished until [`CiIssuer::publish`]).
    pub fn add_key(&self, kid: &str) {
        self.inner
            .lock()
            .unwrap()
            .keys
            .insert(kid.to_owned(), new_key());
    }

    /// The JWKS lists exactly these keys from now on.
    pub fn publish(&self, kids: &[&str]) {
        self.inner.lock().unwrap().published = kids.iter().map(|k| (*k).to_owned()).collect();
    }

    pub fn set_down(&self, down: bool) {
        self.inner.lock().unwrap().down = down;
    }

    pub fn jwks_fetches(&self) -> usize {
        self.jwks_fetches.load(Ordering::SeqCst)
    }

    /// GitHub-like id-token claims of a push to `main` of
    /// `acme/acmeutils`, valid for 5 minutes from `now_s`, with a fresh
    /// `jti`; `extra` replaces or adds claims (`null` removes one).
    pub fn claims(&self, now_s: i64, extra: Value) -> Value {
        let n = JTI.fetch_add(1, Ordering::SeqCst);
        let mut c = json!({
            "iss": self.issuer,
            "aud": AUDIENCE,
            "sub": "repo:acme/acmeutils:ref:refs/heads/main",
            "repository": "acme/acmeutils",
            "repository_owner": "acme",
            "ref": "refs/heads/main",
            "workflow": "release",
            // GitHub's binding claims (story 7.2 review F5, F6), as the
            // test Sigstore's `Signer::github` records them.
            "job_workflow_ref": "acme/acmeutils/.github/workflows/release.yml@refs/heads/main",
            "workflow_ref": "acme/acmeutils/.github/workflows/release.yml@refs/heads/main",
            "repository_id": "1001",
            "repository_owner_id": "1000",
            "event_name": "push",
            "jti": format!("jti-{n}-{}", std::process::id()),
            "iat": now_s,
            "nbf": now_s,
            "exp": now_s + 300,
        });
        if let (Some(c), Some(extra)) = (c.as_object_mut(), extra.as_object()) {
            for (k, v) in extra {
                if v.is_null() {
                    c.remove(k);
                } else {
                    c.insert(k.clone(), v.clone());
                }
            }
        }
        c
    }

    /// A compact ES256 JWS of `claims` signed with `kid`.
    pub fn sign(&self, kid: &str, claims: &Value) -> String {
        let inner = self.inner.lock().unwrap();
        let input = format!(
            "{}.{}",
            b64(json!({ "alg": "ES256", "typ": "JWT", "kid": kid })
                .to_string()
                .as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let sig = inner.keys[kid]
            .sign(&SystemRandom::new(), input.as_bytes())
            .unwrap();
        format!("{input}.{}", b64(sig.as_ref()))
    }

    /// A signed id-token with `k1` (see [`CiIssuer::claims`]).
    pub fn id_token(&self, extra: Value) -> String {
        let now_s = registry_types::time::now_ms() / 1000;
        self.sign("k1", &self.claims(now_s, extra))
    }
}

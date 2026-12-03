//! Story 2.3 crit 1-6 (E02 R5, R6, R7; AD-54, AD-55, AD-57): federation
//! rules checked at save, the RFC 8693 exchange of a CI job's id-token for
//! a 15-minute `osr_` token, its refusals, per-action grants with the
//! publish hold, the enforce switch, RFC 7009 revocation and the
//! read-only `hub` kind. The CI issuer is local (`common::ci_issuer`),
//! never GitHub; crit 7 is `github_oidc.rs`. On SQLite and (with
//! `REGISTRY_TEST_POSTGRES_URL`) Postgres.

#![cfg(feature = "test-fixtures")]

mod common;

use common::ci_issuer::{AUDIENCE, CiIssuer};
use common::{Backend, Reg, backends};
use registry_auth::{Action, Target};
use registry_types::time::OffsetClock;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;

const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";

/// A registry whose clock the test can move; unknown keys refetch the
/// JWKS at once (`jwks_min_refresh = "0s"`) so rotation is seen; `ci` is
/// its one trusted issuer (`auth.federation.issuers`).
async fn start(b: Backend, ci: &CiIssuer) -> (Reg, Arc<OffsetClock>) {
    let (reg, clock, _) = start_with(b, ci, "").await;
    (reg, clock)
}

/// As [`start`], with `extra` lines in `[auth.federation]`; the config
/// text comes back for a restart.
async fn start_with(b: Backend, ci: &CiIssuer, extra: &str) -> (Reg, Arc<OffsetClock>, String) {
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "{}\n[auth.federation]\njwks_min_refresh = \"0s\"\n{extra}\n{}",
        common::config_text(b, dir.path()).await,
        issuers(&[ci])
    );
    let clock = Arc::new(OffsetClock::at(registry_types::time::now_ms()));
    let reg = common::start_text_clocked(
        b,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    (reg, clock, text)
}

/// `[[auth.federation.issuers]]` entries trusting `cis` with GitHub-like
/// subject claims.
fn issuers(cis: &[&CiIssuer]) -> String {
    cis.iter()
        .map(|ci| {
            format!(
                "[[auth.federation.issuers]]\nissuer = \"{}\"\nsubject_claims = [\"repository\", \"repository_owner\", \"sub\"]\n",
                ci.issuer
            )
        })
        .collect()
}

fn grants(list: &[(&str, &str)]) -> Value {
    Value::Array(
        list.iter()
            .map(|(a, r)| json!({ "action": a, "resource": r }))
            .collect(),
    )
}

async fn call(
    reg: &Reg,
    method: reqwest::Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> common::Resp {
    let mut rb = reg.http.request(method, format!("{}{path}", reg.base));
    if let Some(t) = token {
        rb = rb.bearer_auth(t);
    }
    if let Some(b) = body {
        rb = rb.json(&b);
    }
    reg.send(rb).await
}

async fn ok(reg: &Reg, method: reqwest::Method, path: &str, body: Value) -> Value {
    let r = call(reg, method, path, Some(&reg.token), Some(body)).await;
    assert!(r.status.is_success(), "{path}: {} {}", r.status, r.json());
    r.json()
}

/// Org `acme`, private hosted `acme/internal`, and alice: admin on
/// `acme/*` with an admin personal token. Returns alice's token.
async fn setup(reg: &Reg) -> String {
    ok(
        reg,
        reqwest::Method::POST,
        "/api/v1/orgs",
        json!({ "name": "acme" }),
    )
    .await;
    ok(
        reg,
        reqwest::Method::POST,
        "/api/v1/orgs/acme/repos",
        json!({ "name": "internal", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
    )
    .await;
    let alice = ok(
        reg,
        reqwest::Method::POST,
        "/api/v1/users",
        json!({ "login": "alice" }),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    ok(
        reg,
        reqwest::Method::POST,
        &format!("/api/v1/users/{alice}/roles"),
        json!({ "role": "admin", "resource": "acme/*" }),
    )
    .await;
    ok(
        reg,
        reqwest::Method::POST,
        "/api/v1/tokens",
        json!({ "kind": "personal", "name": "alice", "owner": alice, "grants": grants(&[("admin", "acme/*")]) }),
    )
    .await["token"]
    .as_str()
    .unwrap()
    .to_owned()
}

fn rule_body(ci: &CiIssuer, name: &str, kind: &str, g: &[(&str, &str)]) -> Value {
    json!({
        "name": name,
        "kind": kind,
        "org": "acme",
        "issuer": ci.issuer,
        "audience": AUDIENCE,
        "matchers": [
            { "claim": "repository", "equals": "acme/acmeutils" },
            { "claim": "ref", "glob": "refs/heads/*" },
        ],
        "grants": grants(g),
    })
}

async fn save_rule(reg: &Reg, token: &str, body: Value) -> common::Resp {
    call(
        reg,
        reqwest::Method::POST,
        "/api/v1/federation-rules",
        Some(token),
        Some(body),
    )
    .await
}

/// `POST /oauth/token` with these form fields.
async fn exchange_form(reg: &Reg, fields: &[(&str, &str)]) -> common::Resp {
    let body: String = fields
        .iter()
        .map(|(k, v)| format!("{k}={}", pct(v)))
        .collect::<Vec<_>>()
        .join("&");
    reg.send(
        reg.http
            .post(format!("{}/oauth/token", reg.base))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body),
    )
    .await
}

async fn exchange(reg: &Reg, id_token: &str) -> common::Resp {
    exchange_form(
        reg,
        &[
            ("grant_type", EXCHANGE),
            ("subject_token", id_token),
            ("subject_token_type", ID_TOKEN),
        ],
    )
    .await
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

async fn upload_with(reg: &Reg, token: &str, name: &str, version: &str) -> common::Resp {
    reg.send(
        reg.http
            .put(format!(
                "{}/acme/internal/upload/{name}/{version}/{name}-{version}.tar.gz",
                reg.base
            ))
            .bearer_auth(token)
            .body(registry_testkit::stub_archive(name, version, None, None)),
    )
    .await
}

/// `token` with its payload replaced by `claims`, the signature kept.
fn tamper(token: &str, claims: &Value) -> String {
    let parts: Vec<&str> = token.split('.').collect();
    format!(
        "{}.{}.{}",
        parts[0],
        b64(claims.to_string().as_bytes()),
        parts[2]
    )
}

/// `token` with its header replaced by `header`, the signature kept.
fn with_header(token: &str, header: &Value) -> String {
    let parts: Vec<&str> = token.split('.').collect();
    format!(
        "{}.{}.{}",
        b64(header.to_string().as_bytes()),
        parts[1],
        parts[2]
    )
}

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn now_s(reg: &Reg) -> i64 {
    reg.state().clock.now() / 1000
}

async fn events_of(reg: &Reg, after: i64, ty: &str) -> Vec<Value> {
    reg.events(after)
        .await
        .into_iter()
        .filter(|e| e["type"] == ty)
        .collect()
}

async fn rule_count(reg: &Reg) -> usize {
    reg.admin_get("/api/v1/federation-rules").await.json()["items"]
        .as_array()
        .unwrap()
        .len()
}

async fn federated_tokens(reg: &Reg) -> usize {
    reg.admin_get("/api/v1/tokens?kind=trusted_publishing&limit=500")
        .await
        .json()["items"]
        .as_array()
        .map_or(0, Vec::len)
}

/// Crit 1: a rule is saved only after the issuer's discovery document and
/// JWKS were read, and is refused with the `auth.*` code of its cause,
/// writing nothing, otherwise. Crit 6: a `hub` rule grants `read` only.
#[tokio::test(flavor = "multi_thread")]
async fn rules_are_checked_when_saved() {
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, _) = start(b, &ci).await;
        let alice = setup(&reg).await;
        let before = reg.last_seq().await;
        let fetches = ci.jwks_fetches();
        let r = save_rule(
            &reg,
            &alice,
            rule_body(
                &ci,
                "acmeutils-release",
                "ci",
                &[
                    ("stage", "acme/internal/acmeutils"),
                    ("publish", "acme/internal/acmeutils"),
                ],
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let rule = r.json();
        assert_eq!(rule["max_ttl"], "15m", "ci rules default to 15 minutes");
        assert_eq!(rule["org"], "acme");
        assert_eq!(ci.jwks_fetches(), fetches + 1, "the JWKS was read at save");
        let created = events_of(&reg, before, "federation_rule.created").await;
        assert_eq!(created.len(), 1);
        assert_eq!(created[0]["principal"]["kind"], "user");
        assert!(created[0]["at"].is_string());
        assert_eq!(created[0]["subject"]["id"], rule["id"]);

        assert_eq!(rule_count(&reg).await, 1);
        let refuse = |body: Value, status: StatusCode, code: &'static str| {
            let (reg, alice) = (&reg, alice.clone());
            async move {
                let r = save_rule(reg, &alice, body.clone()).await;
                assert_eq!(r.status, status, "{body}: {}", r.json());
                assert_eq!(r.json()["code"], code, "{body}: {}", r.json());
                r.json()
            }
        };
        // Review F6: an issuer off `auth.federation.issuers` is refused with
        // one answer and never fetched (here nothing answers on port 1,
        // and another live issuer is simply not listed).
        let other = CiIssuer::start().await;
        for issuer in ["http://127.0.0.1:1", other.issuer.as_str()] {
            let mut body = rule_body(
                &ci,
                "unlisted",
                "ci",
                &[("stage", "acme/internal/acmeutils")],
            );
            body["issuer"] = json!(issuer);
            let e = refuse(body, StatusCode::BAD_REQUEST, "auth.invalid_rule").await;
            assert_eq!(e["detail"]["field"], "issuer");
            assert_eq!(
                e["detail"]["problem"],
                "not an issuer this installation trusts (auth.federation.issuers)"
            );
        }
        assert_eq!(other.jwks_fetches(), 0, "never fetched");
        // Review F2: a rule pins the subject with an equals matcher on one
        // of the issuer's subject claims.
        for matchers in [
            json!([{ "claim": "ref", "glob": "refs/heads/*" }]),
            json!([{ "claim": "ref", "equals": "refs/heads/main" }]),
            json!([{ "claim": "repository", "glob": "**" }]),
            json!([{ "claim": "workflow", "equals": "release" }]),
        ] {
            let mut body = rule_body(
                &ci,
                "unpinned",
                "ci",
                &[("stage", "acme/internal/acmeutils")],
            );
            body["matchers"] = matchers.clone();
            let e = refuse(body, StatusCode::BAD_REQUEST, "auth.invalid_rule").await;
            assert_eq!(e["detail"]["field"], "matchers", "{matchers}");
        }
        // The owner alone, or `sub`, pins it.
        for (name, claim, value) in [
            ("by-owner", "repository_owner", "acme"),
            ("by-sub", "sub", "repo:acme/acmeutils:ref:refs/heads/main"),
        ] {
            let mut body = rule_body(&ci, name, "ci", &[("stage", "acme/internal/acmeutils")]);
            body["matchers"] = json!([{ "claim": claim, "equals": value }]);
            let r = save_rule(&reg, &alice, body).await;
            assert_eq!(r.status, StatusCode::CREATED, "{name}: {}", r.json());
            let id = r.json()["id"].as_str().unwrap().to_owned();
            let r = call(
                &reg,
                reqwest::Method::DELETE,
                &format!("/api/v1/federation-rules/{id}"),
                Some(&alice),
                None,
            )
            .await;
            assert_eq!(r.status, StatusCode::NO_CONTENT);
        }
        let seq = reg.last_seq().await;
        // The issuer answers no longer: discovery fails.
        ci.set_down(true);
        refuse(
            rule_body(&ci, "down2", "ci", &[("stage", "acme/internal/acmeutils")]),
            StatusCode::BAD_REQUEST,
            "auth.issuer_unreachable",
        )
        .await;
        ci.set_down(false);
        // A JWKS without a usable key.
        ci.publish(&[]);
        let e = refuse(
            rule_body(&ci, "nokeys", "ci", &[("stage", "acme/internal/acmeutils")]),
            StatusCode::BAD_REQUEST,
            "auth.issuer_unreachable",
        )
        .await;
        assert_eq!(e["detail"]["step"], "jwks");
        ci.publish(&["k1"]);
        // A malformed matcher.
        let mut body = rule_body(
            &ci,
            "badmatch",
            "ci",
            &[("stage", "acme/internal/acmeutils")],
        );
        body["matchers"] = json!([{ "claim": "repository", "regex": "acme/.*" }]);
        let e = refuse(body, StatusCode::BAD_REQUEST, "auth.invalid_rule").await;
        assert_eq!(e["detail"]["field"], "matchers[0].regex");
        // Grants beyond the creator: bob maintains acme/internal only.
        let bob = ok(
            &reg,
            reqwest::Method::POST,
            "/api/v1/users",
            json!({ "login": "bob" }),
        )
        .await["id"]
            .as_str()
            .unwrap()
            .to_owned();
        ok(
            &reg,
            reqwest::Method::POST,
            &format!("/api/v1/users/{bob}/roles"),
            json!({ "role": "repository_maintainer", "resource": "acme/internal" }),
        )
        .await;
        let bob_token = ok(
            &reg,
            reqwest::Method::POST,
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": "bob", "owner": bob, "grants": grants(&[("admin", "acme/internal")]) }),
        )
        .await["token"]
        .as_str()
        .unwrap()
        .to_owned();
        let r = save_rule(
            &reg,
            &bob_token,
            rule_body(&ci, "beyond", "ci", &[("stage", "acme/other/acmeutils")]),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.grant_exceeds_rights");
        assert_eq!(
            r.json()["detail"]["grant"]["resource"],
            "acme/other/acmeutils"
        );
        // Bob may save one for his own repository.
        let r = save_rule(
            &reg,
            &bob_token,
            rule_body(&ci, "bobs", "ci", &[("stage", "acme/internal/tools")]),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let bobs = r.json()["id"].as_str().unwrap().to_owned();
        // Kind limits: no jobs or admin actions, and at most 15 minutes.
        let e = refuse(
            rule_body(&ci, "toowide", "ci", &[("admin", "acme/internal")]),
            StatusCode::BAD_REQUEST,
            "auth.invalid_rule",
        )
        .await;
        assert_eq!(e["detail"]["field"], "grants[0].action");
        let mut body = rule_body(
            &ci,
            "toolong",
            "ci",
            &[("stage", "acme/internal/acmeutils")],
        );
        body["max_ttl"] = json!("16m");
        refuse(body, StatusCode::BAD_REQUEST, "auth.invalid_rule").await;
        // Scope: an acme rule grants inside acme only.
        refuse(
            rule_body(&ci, "outside", "ci", &[("stage", "beta/internal/x")]),
            StatusCode::BAD_REQUEST,
            "auth.invalid_rule",
        )
        .await;
        // The name is unique in its scope.
        let r = save_rule(
            &reg,
            &alice,
            rule_body(
                &ci,
                "acmeutils-release",
                "ci",
                &[("stage", "acme/internal/acmeutils")],
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        // Crit 6: a hub rule beyond read is refused.
        let e = refuse(
            rule_body(
                &ci,
                "hub-stage",
                "hub",
                &[
                    ("read", "acme/internal"),
                    ("stage", "acme/internal/acmeutils"),
                ],
            ),
            StatusCode::BAD_REQUEST,
            "auth.invalid_rule",
        )
        .await;
        assert_eq!(e["detail"]["field"], "grants[1].action");
        assert_eq!(rule_count(&reg).await, 2, "only bob's rule was added");
        let after: Vec<Value> = reg.events(seq).await;
        assert!(
            after
                .iter()
                .filter(|e| e["type"] == "federation_rule.created")
                .all(|e| e["subject"]["id"] == bobs.as_str()),
            "no refused save wrote an event: {after:?}"
        );
        // Bob administers acme/internal, so he sees both rules (each
        // grants inside it); a rule for another repository he would not.
        let mine = call(
            &reg,
            reqwest::Method::GET,
            "/api/v1/federation-rules",
            Some(&bob_token),
            None,
        )
        .await
        .json();
        assert_eq!(mine["items"].as_array().unwrap().len(), 2);
        let r = call(
            &reg,
            reqwest::Method::GET,
            &format!("/api/v1/federation-rules/{}", rule["id"].as_str().unwrap()),
            Some(&bob_token),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::OK);
        let r = save_rule(
            &reg,
            &alice,
            rule_body(
                &ci,
                "other-repo",
                "ci",
                &[("stage", "acme/other/acmeutils")],
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let other = r.json()["id"].as_str().unwrap().to_owned();
        let r = call(
            &reg,
            reqwest::Method::GET,
            &format!("/api/v1/federation-rules/{other}"),
            Some(&bob_token),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "not bob's to see");
        let r = call(
            &reg,
            reqwest::Method::GET,
            "/api/v1/federation-rules",
            None,
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);

        // Crit 6: a hub rule granting read only is saved and exchanges
        // like a ci rule, for a read-only hub_job token.
        let mut hub = rule_body(&ci, "hub-read", "hub", &[("read", "acme/internal")]);
        hub["matchers"] = json!([
            { "claim": "repository", "equals": "acme/hub" },
            { "claim": "workflow", "equals": "hub-build" },
        ]);
        let r = save_rule(&reg, &alice, hub).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(r.json()["max_ttl"], "1h");
        let id_token = ci.sign(
            "k1",
            &ci.claims(
                now_s(&reg),
                json!({ "workflow": "hub-build", "repository": "acme/hub" }),
            ),
        );
        let r = exchange(&reg, &id_token).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["expires_in"], 3600, "the hub cap (1h)");
        let t = r.json()["access_token"].as_str().unwrap().to_owned();
        let me = call(
            &reg,
            reqwest::Method::GET,
            "/api/v1/users/me",
            Some(&t),
            None,
        )
        .await
        .json();
        assert_eq!(me["principal"]["kind"], "hub_workload");
        assert_eq!(me["rights"], grants(&[("read", "acme/internal")]));
        let r = upload_with(&reg, &t, "acmeutils", "0.1").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        reg.stop().await;
    }
}

/// Crit 2: a CI job's id-token exchanges for a 15-minute token with
/// exactly the rule's grants, which uploads; the upload's events name a
/// `federated` principal whose token names issuer, subject and rule.
#[tokio::test(flavor = "multi_thread")]
async fn a_ci_job_exchanges_its_id_token_and_publishes() {
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, clock) = start(b, &ci).await;
        let alice = setup(&reg).await;
        let g = [
            ("stage", "acme/internal/acmeutils"),
            ("publish", "acme/internal/acmeutils"),
        ];
        let r = save_rule(&reg, &alice, rule_body(&ci, "release", "ci", &g)).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let rule_id = r.json()["id"].as_str().unwrap().to_owned();
        let before = reg.last_seq().await;
        let r = exchange(&reg, &ci.id_token(json!({}))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.header("cache-control"), Some("no-store"));
        let out = r.json();
        assert_eq!(out["token_type"], "Bearer");
        assert_eq!(
            out["issued_token_type"],
            "urn:ietf:params:oauth:token-type:access_token"
        );
        assert_eq!(out["expires_in"], 900, "15 minutes");
        assert_eq!(
            out["scope"],
            "stage:acme/internal/acmeutils publish:acme/internal/acmeutils"
        );
        let t = out["access_token"].as_str().unwrap().to_owned();
        assert!(
            t.starts_with("osr_") && t.len() == 47,
            "an opaque osr_ token"
        );
        assert_eq!(t.matches('.').count(), 0, "not a JWT");
        let me = call(
            &reg,
            reqwest::Method::GET,
            "/api/v1/users/me",
            Some(&t),
            None,
        )
        .await
        .json();
        assert_eq!(me["rights"], grants(&g), "only the rule's grants");
        assert_eq!(me["principal"]["kind"], "federated");
        assert_eq!(me["principal"]["id"], rule_id.as_str());
        let token_id = me["principal"]["token_id"].as_str().unwrap().to_owned();
        // The token row names issuer, subject and rule; it lives 15 min.
        let row = reg
            .admin_get(&format!("/api/v1/tokens/{token_id}"))
            .await
            .json();
        assert_eq!(row["kind"], "trusted_publishing");
        assert_eq!(row["federated"]["issuer"], ci.issuer.as_str());
        assert_eq!(
            row["federated"]["subject"],
            "repo:acme/acmeutils:ref:refs/heads/main"
        );
        assert_eq!(row["federated"]["rule_id"], rule_id.as_str());
        assert_eq!(
            row["federated"]["claims"],
            json!({ "repository": "acme/acmeutils", "ref": "refs/heads/main" })
        );
        let issued = events_of(&reg, before, "token.issued").await;
        assert_eq!(issued.len(), 1);
        assert_eq!(issued[0]["principal"]["kind"], "federated");
        assert_eq!(
            issued[0]["payload"]["federated"]["rule_id"],
            rule_id.as_str()
        );
        assert!(issued[0]["payload"].get("token").is_none());
        // It uploads acmeutils, published as the policy allows.
        let r = upload_with(&reg, &t, "acmeutils", "1.0").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let decision = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&decision, "published").await;
        let staged = events_of(&reg, before, "artifact.staged").await;
        assert_eq!(staged.len(), 1);
        let p = &staged[0]["principal"];
        assert_eq!(p["kind"], "federated");
        assert_eq!(p["id"], rule_id.as_str());
        assert_eq!(p["token_id"], token_id.as_str());
        // Nothing else: another package, or reading the repository.
        let r = upload_with(&reg, &t, "othertool", "1.0").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        let r = call(
            &reg,
            reqwest::Method::GET,
            "/acme/internal/simple/",
            Some(&t),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        // A write it cannot route learns nothing of the repository's type.
        let r = call(
            &reg,
            reqwest::Method::PUT,
            "/acme/internal/nonsense",
            Some(&t),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert_eq!(r.header("x-openseat-error"), Some("auth.unauthorized"));
        // After 15 minutes it is the identical 401.
        clock.set(reg.state().clock.now() + 15 * 60_000 + 1_000);
        let r = upload_with(&reg, &t, "acmeutils", "1.1").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let r = call(
            &reg,
            reqwest::Method::GET,
            "/api/v1/users/me",
            Some(&t),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        reg.stop().await;
    }
}

/// Crit 3: a replayed `jti`, another audience, an expired token, an
/// unknown key and claims no rule matches are each refused in the RFC
/// 6749 shape, and no token is issued. The high-risk check: a JWKS
/// rotated after the rule was saved is followed after one refetch, and a
/// key never published is never accepted.
#[tokio::test(flavor = "multi_thread")]
async fn bad_exchanges_are_refused_and_rotation_is_followed() {
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, _) = start(b, &ci).await;
        let alice = setup(&reg).await;
        let g = [("stage", "acme/internal/acmeutils")];
        let r = save_rule(&reg, &alice, rule_body(&ci, "release", "ci", &g)).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let now = now_s(&reg);
        let good = ci.sign("k1", &ci.claims(now, json!({})));
        assert_eq!(exchange(&reg, &good).await.status, StatusCode::OK);
        let tokens = federated_tokens(&reg).await;
        let seq = reg.last_seq().await;
        ci.add_key("never");
        let cases: Vec<(&str, String, &str, &str)> = vec![
            (
                "replayed jti",
                good.clone(),
                "invalid_grant",
                "auth.federation_replay",
            ),
            (
                "another audience",
                ci.sign("k1", &ci.claims(now, json!({ "aud": "someone-else" }))),
                "invalid_target",
                "auth.federation_wrong_audience",
            ),
            (
                "expired",
                ci.sign("k1", &ci.claims(now - 1_000, json!({}))),
                "invalid_grant",
                "auth.federation_expired",
            ),
            (
                "not yet valid",
                ci.sign("k1", &ci.claims(now + 600, json!({}))),
                "invalid_grant",
                "auth.federation_expired",
            ),
            (
                "unknown key",
                ci.sign("never", &ci.claims(now, json!({}))),
                "invalid_grant",
                "auth.federation_bad_signature",
            ),
            (
                "no rule matches",
                ci.sign("k1", &ci.claims(now, json!({ "repository": "acme/evil" }))),
                "invalid_grant",
                "auth.federation_no_rule",
            ),
            (
                "a tag ref",
                ci.sign("k1", &ci.claims(now, json!({ "ref": "refs/tags/v1/x" }))),
                "invalid_grant",
                "auth.federation_no_rule",
            ),
            (
                "an untrusted issuer",
                ci.sign(
                    "k1",
                    &ci.claims(now, json!({ "iss": "https://elsewhere.example" })),
                ),
                "invalid_grant",
                "auth.federation_untrusted_issuer",
            ),
            (
                "no jti",
                ci.sign("k1", &ci.claims(now, json!({ "jti": null }))),
                "invalid_request",
                "auth.invalid_request",
            ),
            // Review F10: the token row and events name the subject.
            (
                "no sub",
                ci.sign("k1", &ci.claims(now, json!({ "sub": null }))),
                "invalid_request",
                "auth.invalid_request",
            ),
            // Review F2: a NumericDate with a fraction is still checked.
            (
                "not yet valid, fractional nbf",
                ci.sign("k1", &ci.claims(now, json!({ "nbf": now as f64 + 600.5 }))),
                "invalid_grant",
                "auth.federation_expired",
            ),
            (
                "an nbf that is no date",
                ci.sign("k1", &ci.claims(now, json!({ "nbf": "soon" }))),
                "invalid_grant",
                "auth.federation_expired",
            ),
            // Gap G1: claims changed under k1's real signature.
            (
                "tampered claims, known key",
                tamper(
                    &ci.sign("k1", &ci.claims(now, json!({ "repository": "acme/evil" }))),
                    &ci.claims(now, json!({})),
                ),
                "invalid_grant",
                "auth.federation_bad_signature",
            ),
            // Review F4: a header `alg` of the caller's choosing.
            (
                "an algorithm not allowed",
                with_header(
                    &ci.sign("k1", &ci.claims(now, json!({}))),
                    &json!({ "alg": format!("HS256\nforged log line {}", "x".repeat(2_000)), "kid": "k1" }),
                ),
                "invalid_grant",
                "auth.federation_bad_signature",
            ),
            (
                "not a JWT",
                "osr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                "invalid_request",
                "auth.invalid_request",
            ),
        ];
        for (what, token, error, code) in &cases {
            let r = exchange(&reg, token).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{what}: {}", r.json());
            assert_eq!(r.json()["error"], *error, "{what}: {}", r.json());
            assert_eq!(r.header("x-openseat-error"), Some(*code), "{what}");
            let d = r.json()["error_description"].as_str().unwrap().to_owned();
            assert!(
                d.len() < 200 && !d.contains('\n') && !d.contains("forged"),
                "{what}: the description echoes nothing: {d}"
            );
            assert!(r.json().get("access_token").is_none(), "{what}");
        }
        // A payload that is no JSON object is refused before any key.
        let mut parts: Vec<String> = ci
            .sign("k1", &ci.claims(now, json!({})))
            .split('.')
            .map(str::to_owned)
            .collect();
        parts[1] = parts[1].chars().rev().collect();
        let r = exchange(&reg, &parts.join(".")).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.header("x-openseat-error"), Some("auth.invalid_request"));
        // Wrong grant or token type, actor tokens, duplicates.
        let id = ci.id_token(json!({}));
        for (what, fields, code) in [
            (
                "grant type",
                vec![
                    ("grant_type", "client_credentials"),
                    ("subject_token", id.as_str()),
                    ("subject_token_type", ID_TOKEN),
                ],
                "auth.invalid_request",
            ),
            (
                "token type",
                vec![
                    ("grant_type", EXCHANGE),
                    ("subject_token", id.as_str()),
                    ("subject_token_type", "urn:x"),
                ],
                "auth.invalid_request",
            ),
            (
                "actor",
                vec![
                    ("grant_type", EXCHANGE),
                    ("subject_token", id.as_str()),
                    ("subject_token_type", ID_TOKEN),
                    ("actor_token", "x"),
                ],
                "auth.federation_actor_unsupported",
            ),
            (
                "twice",
                vec![
                    ("grant_type", EXCHANGE),
                    ("grant_type", EXCHANGE),
                    ("subject_token", id.as_str()),
                    ("subject_token_type", ID_TOKEN),
                ],
                "auth.invalid_request",
            ),
            (
                "scope beyond the rule",
                vec![
                    ("grant_type", EXCHANGE),
                    ("subject_token", id.as_str()),
                    ("subject_token_type", ID_TOKEN),
                    ("scope", "publish:acme/internal/acmeutils"),
                ],
                "auth.grant_exceeds_rights",
            ),
        ] {
            let r = exchange_form(&reg, &fields).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{what}");
            assert_eq!(
                r.header("x-openseat-error"),
                Some(code),
                "{what}: {}",
                r.json()
            );
        }
        assert_eq!(federated_tokens(&reg).await, tokens, "no token was issued");
        assert!(
            events_of(&reg, seq, "token.issued").await.is_empty(),
            "no token.issued"
        );

        // Rotation: k2 replaces k1 after the rule was saved.
        ci.add_key("k2");
        ci.publish(&["k2"]);
        let fetches = ci.jwks_fetches();
        let rotated = ci.sign("k2", &ci.claims(now_s(&reg), json!({})));
        let r = exchange(&reg, &rotated).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(ci.jwks_fetches(), fetches + 1, "exactly one refetch");
        let again = ci.sign("k2", &ci.claims(now_s(&reg), json!({})));
        assert_eq!(exchange(&reg, &again).await.status, StatusCode::OK);
        assert_eq!(ci.jwks_fetches(), fetches + 1, "the new key is cached");
        let never = ci.sign("never", &ci.claims(now_s(&reg), json!({})));
        let r = exchange(&reg, &never).await;
        assert_eq!(
            r.header("x-openseat-error"),
            Some("auth.federation_bad_signature")
        );
        let old = ci.sign("k1", &ci.claims(now_s(&reg), json!({})));
        let r = exchange(&reg, &old).await;
        assert_eq!(
            r.header("x-openseat-error"),
            Some("auth.federation_bad_signature"),
            "a key the issuer withdrew is no longer accepted"
        );
        // Review F2: fractional NumericDates in range are accepted.
        let n = now_s(&reg);
        let fractional = ci.sign(
            "k2",
            &ci.claims(
                n,
                json!({ "iat": n as f64 - 0.5, "nbf": n as f64 - 0.5, "exp": n as f64 + 300.25 }),
            ),
        );
        let r = exchange(&reg, &fractional).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        // Review F4: a failed refetch answers no address.
        ci.set_down(true);
        ci.add_key("k3");
        let r = exchange(&reg, &ci.sign("k3", &ci.claims(n, json!({})))).await;
        assert_eq!(
            r.header("x-openseat-error"),
            Some("auth.issuer_unreachable")
        );
        let d = r.json()["error_description"].as_str().unwrap().to_owned();
        assert!(!d.contains("127.0.0.1"), "{d}");
        reg.stop().await;
    }
}

/// Crit 4: a stage-only token stages (held for publish) and is refused
/// `publish` and `dist_tag` with `auth.forbidden`; a repository enforcing
/// trusted publishing refuses a personal token's upload, and admins only
/// with `admins_exempt`.
#[tokio::test(flavor = "multi_thread")]
async fn per_action_grants_and_the_enforce_switch() {
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, _) = start(b, &ci).await;
        let alice = setup(&reg).await;
        let r = save_rule(
            &reg,
            &alice,
            rule_body(
                &ci,
                "stage-only",
                "ci",
                &[("stage", "acme/internal/acmeutils")],
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let r = exchange(&reg, &ci.id_token(json!({}))).await;
        let t = r.json()["access_token"].as_str().unwrap().to_owned();
        // The stage succeeds and is held for someone with publish.
        let r = upload_with(&reg, &t, "acmeutils", "1.0").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let decision = r.json()["decision_id"].as_str().unwrap().to_owned();
        let d = reg.wait_state(&decision, "awaiting_review").await;
        assert_eq!(d["reason"], "auth.publish_required", "{d}");
        // publish: refused.
        let r = call(
            &reg,
            reqwest::Method::POST,
            &format!("/api/v1/decisions/{decision}/transitions"),
            Some(&t),
            Some(json!({ "transition": "publish", "revision": d["revision"] })),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.forbidden");
        assert_eq!(r.json()["detail"]["action"], "publish");
        // dist_tag (no E02 route; E08 enforces it there): the resolved
        // token is refused it.
        let state = reg.state();
        let c = state
            .auth
            .resolve(Some(format!("Bearer {t}").as_bytes()), state.clock.now())
            .await
            .unwrap();
        let pkg = Target::Package {
            org: "acme",
            repo: "internal",
            public: false,
            package: "acmeutils",
        };
        let e = c.require(Action::DistTag, &pkg).unwrap_err();
        assert_eq!(e.code.as_str(), "auth.forbidden");
        assert_eq!(e.detail.unwrap()["action"], "dist_tag");
        assert!(c.require(Action::Stage, &pkg).is_ok());
        // Someone with publish releases it.
        let r = reg.transition(&decision, "publish").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], "published");
        let r = reg.transition(&decision, "publish").await;
        assert_eq!(
            r.status,
            StatusCode::CONFLICT,
            "released once: {}",
            r.json()
        );

        // A personal publisher token uploads while enforcement is off.
        let carol = ok(
            &reg,
            reqwest::Method::POST,
            "/api/v1/users",
            json!({ "login": "carol" }),
        )
        .await["id"]
            .as_str()
            .unwrap()
            .to_owned();
        ok(
            &reg,
            reqwest::Method::POST,
            &format!("/api/v1/users/{carol}/roles"),
            json!({ "role": "publisher", "resource": "acme/internal" }),
        )
        .await;
        let personal = ok(
            &reg,
            reqwest::Method::POST,
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": "carol", "owner": carol,
                    "grants": grants(&[("read", "acme/internal"), ("stage", "acme/internal"), ("publish", "acme/internal")]) }),
        )
        .await["token"]
        .as_str()
        .unwrap()
        .to_owned();
        let r = upload_with(&reg, &personal, "acmeutils", "2.0").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        // Enforcement on (audited as repository.updated).
        let repo = reg
            .admin_get("/api/v1/orgs/acme/repos/internal")
            .await
            .json();
        let seq = reg.last_seq().await;
        let r = reg
            .send_patch(
                "/api/v1/orgs/acme/repos/internal",
                json!({ "revision": repo["revision"], "config": { "trusted_publishing": { "enforce": true } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(events_of(&reg, seq, "repository.updated").await.len(), 1);
        let r = upload_with(&reg, &personal, "acmeutils", "3.0").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.trusted_publishing_required");
        assert_eq!(
            r.header("x-openseat-error"),
            Some("auth.trusted_publishing_required")
        );
        assert_eq!(r.json()["detail"]["repo"], "acme/internal");
        // The bootstrap admin too, while admins are not exempt.
        let r = reg
            .put(
                "/acme/internal/upload/acmeutils/3.0/acmeutils-3.0.tar.gz",
                registry_testkit::stub_archive("acmeutils", "3.0", None, None),
                &[],
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.trusted_publishing_required");
        // The trusted-publishing token still stages.
        let r = upload_with(&reg, &t, "acmeutils", "3.0").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let held = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&held, "awaiting_review").await;
        // Releasing it on an enforcing repository also needs a trusted
        // publishing token, unless admins are exempt.
        let r = reg.transition(&held, "publish").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.trusted_publishing_required");
        let repo = reg
            .admin_get("/api/v1/orgs/acme/repos/internal")
            .await
            .json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/acme/repos/internal",
                json!({ "revision": repo["revision"], "config": { "trusted_publishing": { "enforce": true, "admins_exempt": true } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let r = reg.transition(&held, "publish").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let r = reg
            .put(
                "/acme/internal/upload/acmeutils/4.0/acmeutils-4.0.tar.gz",
                registry_testkit::stub_archive("acmeutils", "4.0", None, None),
                &[],
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "admins exempt: {}", r.json());
        let r = upload_with(&reg, &personal, "acmeutils", "5.0").await;
        assert_eq!(
            r.status,
            StatusCode::FORBIDDEN,
            "a publisher is not an admin"
        );
        reg.stop().await;
    }
}

/// Crit 5: the holder revokes an exchanged token through RFC 7009; the
/// next request with it is 401 and `token.revoked` is recorded. Deleting
/// the rule ends the tokens it minted.
#[tokio::test(flavor = "multi_thread")]
async fn revocation_through_rfc_7009_and_rule_deletion() {
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, _) = start(b, &ci).await;
        let alice = setup(&reg).await;
        let r = save_rule(
            &reg,
            &alice,
            rule_body(
                &ci,
                "release",
                "ci",
                &[("stage", "acme/internal/acmeutils")],
            ),
        )
        .await;
        let rule = r.json()["id"].as_str().unwrap().to_owned();
        let t = exchange(&reg, &ci.id_token(json!({}))).await.json()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let me = |t: String| {
            let reg = &reg;
            async move {
                call(
                    reg,
                    reqwest::Method::GET,
                    "/api/v1/users/me",
                    Some(&t),
                    None,
                )
                .await
                .status
            }
        };
        assert_eq!(me(t.clone()).await, StatusCode::OK);
        let revoke = |body: String| {
            let reg = &reg;
            async move {
                reg.send(
                    reg.http
                        .post(format!("{}/oauth/revoke", reg.base))
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(body),
                )
                .await
            }
        };
        let seq = reg.last_seq().await;
        let r = revoke(format!("token={t}&token_type_hint=access_token")).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(me(t.clone()).await, StatusCode::UNAUTHORIZED);
        let revoked = events_of(&reg, seq, "token.revoked").await;
        assert_eq!(revoked.len(), 1);
        assert_eq!(revoked[0]["payload"]["via"], "oauth_revoke");
        assert_eq!(revoked[0]["principal"]["kind"], "federated");
        // Again, or garbage: 200 and no event.
        let seq = reg.last_seq().await;
        assert_eq!(revoke(format!("token={t}")).await.status, StatusCode::OK);
        assert_eq!(
            revoke("token=garbage".to_owned()).await.status,
            StatusCode::OK
        );
        assert_eq!(
            revoke("token_type_hint=access_token".to_owned())
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
        assert!(events_of(&reg, seq, "token.revoked").await.is_empty());
        // Deleting the rule ends what it minted.
        let t2 = exchange(&reg, &ci.id_token(json!({}))).await.json()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(me(t2.clone()).await, StatusCode::OK);
        let seq = reg.last_seq().await;
        let r = call(
            &reg,
            reqwest::Method::DELETE,
            &format!("/api/v1/federation-rules/{rule}"),
            Some(&alice),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.json());
        assert_eq!(me(t2).await, StatusCode::UNAUTHORIZED);
        let ev = reg.events(seq).await;
        let types: Vec<&str> = ev.iter().filter_map(|e| e["type"].as_str()).collect();
        assert_eq!(
            types,
            ["token.revoked", "federation_rule.deleted"],
            "{ev:?}"
        );
        assert_eq!(ev[0]["payload"]["via"], "rule_deleted");
        reg.stop().await;
    }
}

/// A rule update is validated like a save; a disabled rule matches
/// nothing and its tokens stop working on their next request (AD-50).
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_update_is_checked_and_disabling_it_ends_its_tokens() {
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, _) = start(b, &ci).await;
        let alice = setup(&reg).await;
        let r = save_rule(
            &reg,
            &alice,
            rule_body(
                &ci,
                "release",
                "ci",
                &[("stage", "acme/internal/acmeutils")],
            ),
        )
        .await;
        let rule = r.json();
        let id = rule["id"].as_str().unwrap().to_owned();
        let t = exchange(&reg, &ci.id_token(json!({}))).await.json()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let patch = |body: Value| {
            let (reg, alice, id) = (&reg, alice.clone(), id.clone());
            async move {
                call(
                    reg,
                    reqwest::Method::PATCH,
                    &format!("/api/v1/federation-rules/{id}"),
                    Some(&alice),
                    Some(body),
                )
                .await
            }
        };
        let r =
            patch(json!({ "revision": 1, "grants": grants(&[("admin", "acme/internal")]) })).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.invalid_rule");
        let r = patch(json!({ "revision": 7, "enabled": false })).await;
        assert_eq!(r.status, StatusCode::CONFLICT);
        let seq = reg.last_seq().await;
        // Review F13: disabling needs no issuer fetch (it is down now).
        ci.set_down(true);
        let r = patch(json!({ "revision": 1, "enabled": false })).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["revision"], 2);
        assert_eq!(
            events_of(&reg, seq, "federation_rule.updated").await.len(),
            1
        );
        // Review F8: disabling revoked the token it minted, recorded.
        let ev = reg.events(seq).await;
        let types: Vec<&str> = ev.iter().filter_map(|e| e["type"].as_str()).collect();
        assert_eq!(
            types,
            ["token.revoked", "federation_rule.updated"],
            "{ev:?}"
        );
        assert_eq!(ev[0]["payload"]["via"], "rule_disabled");
        let r = call(
            &reg,
            reqwest::Method::GET,
            "/api/v1/users/me",
            Some(&t),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "the rule is disabled");
        let r = exchange(&reg, &ci.id_token(json!({}))).await;
        assert_eq!(
            r.header("x-openseat-error"),
            Some("auth.federation_untrusted_issuer")
        );
        // Review F9: `null` is no field value; `enabled: null` would have
        // re-enabled the rule.
        let r = patch(json!({ "revision": 2, "enabled": null })).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["detail"]["field"], "enabled");
        let got = reg
            .admin_get(&format!("/api/v1/federation-rules/{id}"))
            .await
            .json();
        assert_eq!(
            (got["enabled"].clone(), got["revision"].clone()),
            (json!(false), json!(2))
        );
        // Review F13: enabling fetches the issuer again.
        let r = patch(json!({ "revision": 2, "enabled": true })).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.issuer_unreachable");
        ci.set_down(false);
        // Review F8: re-enabling brings no token back.
        let r = patch(json!({ "revision": 2, "enabled": true })).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let r = call(
            &reg,
            reqwest::Method::GET,
            "/api/v1/users/me",
            Some(&t),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "still revoked");
        reg.stop().await;
    }
}

/// Gaps G4, G5, G7: a narrower `scope` mints only what it asks for; the
/// rule's own `max_ttl` bounds the token; narrowing the rule narrows the
/// tokens it minted on their next request (AD-50).
#[tokio::test(flavor = "multi_thread")]
async fn scope_ttl_and_rule_changes_bound_minted_tokens() {
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, clock) = start(b, &ci).await;
        let alice = setup(&reg).await;
        let both = [
            ("stage", "acme/internal/acmeutils"),
            ("publish", "acme/internal/acmeutils"),
        ];
        let mut body = rule_body(&ci, "release", "ci", &both);
        body["max_ttl"] = json!("5m");
        let r = save_rule(&reg, &alice, body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let id = r.json()["id"].as_str().unwrap().to_owned();
        let me = |t: String| {
            let reg = &reg;
            async move {
                call(
                    reg,
                    reqwest::Method::GET,
                    "/api/v1/users/me",
                    Some(&t),
                    None,
                )
                .await
            }
        };
        // G7: the rule's 5 minutes, not the 15-minute cap.
        let r = exchange(&reg, &ci.id_token(json!({}))).await;
        assert_eq!(r.json()["expires_in"], 300, "{}", r.json());
        let full = r.json()["access_token"].as_str().unwrap().to_owned();
        // G5: a narrower scope.
        let r = exchange_form(
            &reg,
            &[
                ("grant_type", EXCHANGE),
                ("subject_token", &ci.id_token(json!({}))),
                ("subject_token_type", ID_TOKEN),
                ("scope", "stage:acme/internal/acmeutils"),
            ],
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["scope"], "stage:acme/internal/acmeutils");
        let narrow = r.json()["access_token"].as_str().unwrap().to_owned();
        assert_eq!(
            me(narrow.clone()).await.json()["rights"],
            grants(&[("stage", "acme/internal/acmeutils")])
        );
        let r = upload_with(&reg, &narrow, "acmeutils", "1.0").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let d = reg
            .wait_state(r.json()["decision_id"].as_str().unwrap(), "awaiting_review")
            .await;
        assert_eq!(d["reason"], "auth.publish_required");
        // The full token publishes.
        assert_eq!(me(full.clone()).await.json()["rights"], grants(&both));
        let r = upload_with(&reg, &full, "acmeutils", "1.1").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        // G4: the rule narrowed to stage narrows the live full token.
        let r = call(
            &reg,
            reqwest::Method::PATCH,
            &format!("/api/v1/federation-rules/{id}"),
            Some(&alice),
            Some(
                json!({ "revision": 1, "grants": grants(&[("stage", "acme/internal/acmeutils")]) }),
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(
            me(full.clone()).await.json()["rights"],
            grants(&[("stage", "acme/internal/acmeutils")])
        );
        let r = upload_with(&reg, &full, "acmeutils", "1.2").await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let d = reg
            .wait_state(r.json()["decision_id"].as_str().unwrap(), "awaiting_review")
            .await;
        assert_eq!(d["reason"], "auth.publish_required", "held now");
        // G7: 5 minutes and a second later it is the identical 401.
        clock.set(reg.state().clock.now() + 5 * 60_000 + 1_000);
        assert_eq!(me(full).await.status, StatusCode::UNAUTHORIZED);
        reg.stop().await;
    }
}

/// Gap G6: `resource` considers only rules covering it; `audience`, when
/// sent, must be the matched rule's.
#[tokio::test(flavor = "multi_thread")]
async fn resource_and_audience_parameters_choose_and_check_the_rule() {
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, _) = start(b, &ci).await;
        let alice = setup(&reg).await;
        let mut first = rule_body(
            &ci,
            "internal",
            "ci",
            &[("stage", "acme/internal/acmeutils")],
        );
        first["priority"] = json!(10);
        let r = save_rule(&reg, &alice, first).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let mut second = rule_body(&ci, "other", "ci", &[("stage", "acme/other/acmeutils")]);
        second["priority"] = json!(20);
        let r = save_rule(&reg, &alice, second).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let with = |extra: Vec<(&'static str, &'static str)>| {
            let (reg, ci) = (&reg, &ci);
            async move {
                let t = ci.id_token(json!({}));
                let mut f = vec![
                    ("grant_type", EXCHANGE),
                    ("subject_token", t.as_str()),
                    ("subject_token_type", ID_TOKEN),
                ];
                f.extend(extra);
                exchange_form(reg, &f).await
            }
        };
        let r = with(vec![]).await;
        assert_eq!(
            r.json()["scope"],
            "stage:acme/internal/acmeutils",
            "priority"
        );
        let r = with(vec![("resource", "acme/other")]).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(
            r.json()["scope"],
            "stage:acme/other/acmeutils",
            "the resource's rule"
        );
        let r = with(vec![("resource", "acme/nowhere")]).await;
        assert_eq!(
            r.header("x-openseat-error"),
            Some("auth.federation_no_rule")
        );
        let r = with(vec![("resource", "acme")]).await;
        assert_eq!(r.json()["error"], "invalid_request");
        assert_eq!(r.header("x-openseat-error"), Some("auth.invalid_request"));
        let r = with(vec![("audience", "someone-else")]).await;
        assert_eq!(r.json()["error"], "invalid_target");
        assert_eq!(
            r.header("x-openseat-error"),
            Some("auth.federation_wrong_audience")
        );
        let r = with(vec![("audience", AUDIENCE)]).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.stop().await;
    }
}

/// Gap G2: `/oauth/token` answers `429 slow_down` with `Retry-After`
/// past `auth.federation.exchange_rate` per address and minute.
#[tokio::test(flavor = "multi_thread")]
async fn the_exchange_is_rate_limited_per_address() {
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, clock, _) = start_with(b, &ci, "exchange_rate = 2").await;
        let garbage = || exchange(&reg, "osr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(garbage().await.status, StatusCode::BAD_REQUEST);
        assert_eq!(garbage().await.status, StatusCode::BAD_REQUEST);
        let r = garbage().await;
        assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.json()["error"], "slow_down");
        assert_eq!(r.header("x-openseat-error"), Some("request.rate_limited"));
        assert_eq!(r.header("cache-control"), Some("no-store"));
        let wait: u64 = r.header("retry-after").unwrap().parse().unwrap();
        assert!((1..=60).contains(&wait), "{wait}");
        clock.set(reg.state().clock.now() + 60_000);
        assert_eq!(
            garbage().await.status,
            StatusCode::BAD_REQUEST,
            "a new minute"
        );
        reg.stop().await;
    }
}

/// Gap G11 and reviews F5, F11: after a restart the stored JWKS answers
/// with the issuer down, and a refresh is stored; a cap lowered since the
/// rule was saved bounds its tokens and its updates; keys follow the
/// stored discovery document when another process rediscovered it.
#[tokio::test(flavor = "multi_thread")]
async fn stored_keys_and_lowered_caps_after_a_restart() {
    use sqlx::Connection;
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, _, text) = start_with(b, &ci, "").await;
        let alice = setup(&reg).await;
        let r = save_rule(
            &reg,
            &alice,
            rule_body(
                &ci,
                "release",
                "ci",
                &[("stage", "acme/internal/acmeutils")],
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(r.json()["max_ttl"], "15m");
        let id = r.json()["id"].as_str().unwrap().to_owned();
        let reg = reg
            .restart(&text.replace(
                "[auth.federation]\n",
                "[auth.federation]\nci_max_ttl = \"5m\"\n",
            ))
            .await;
        // G11: no fetch, the issuer is down.
        ci.set_down(true);
        let fetches = ci.jwks_fetches();
        let r = exchange(&reg, &ci.id_token(json!({}))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(ci.jwks_fetches(), fetches);
        // F5: the lowered cap bounds the token...
        assert_eq!(r.json()["expires_in"], 300);
        // ...and an update that leaves max_ttl alone still saves.
        ci.set_down(false);
        let r = call(
            &reg,
            reqwest::Method::PATCH,
            &format!("/api/v1/federation-rules/{id}"),
            Some(&alice),
            Some(json!({ "revision": 1, "priority": 50 })),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["max_ttl"], "5m");
        // G11: a rotation's refetch is stored.
        ci.add_key("k2");
        ci.publish(&["k2"]);
        let n = registry_types::time::now_ms() / 1000;
        let r = exchange(&reg, &ci.sign("k2", &ci.claims(n, json!({})))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let rows = common::text_rows(&reg, "federation_jwks", &["issuer", "jwks"]).await;
        assert_eq!(rows.len(), 1);
        assert!(
            rows[0]["jwks"].as_deref().unwrap().contains("\"k2\""),
            "{rows:?}"
        );
        // F11: another process rediscovered the issuer at a new jwks_uri
        // (here: one that does not answer); this process follows it.
        let moved = json!({ "issuer": ci.issuer, "jwks_uri": "http://127.0.0.1:9/jwks" });
        let mut conn = common::writable_db(&reg).await;
        sqlx::query("UPDATE federation_jwks SET discovery = $1 WHERE issuer = $2")
            .bind(moved.to_string())
            .bind(ci.issuer.clone())
            .execute(&mut conn)
            .await
            .unwrap();
        conn.close().await.unwrap();
        ci.add_key("k3");
        ci.publish(&["k2", "k3"]);
        let r = exchange(&reg, &ci.sign("k3", &ci.claims(n, json!({})))).await;
        assert_eq!(
            r.header("x-openseat-error"),
            Some("auth.issuer_unreachable"),
            "the moved jwks_uri was read: {}",
            r.json()
        );
        reg.stop().await;
    }
}

/// Review F8: deleting a rule that minted more than 10,000 tokens records
/// `token.revoked` for every one of them, as it revokes them all.
#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_busy_rule_records_every_revocation() {
    use sqlx::{Connection, Row};
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, _) = start(b, &ci).await;
        let alice = setup(&reg).await;
        let r = save_rule(
            &reg,
            &alice,
            rule_body(&ci, "busy", "ci", &[("stage", "acme/internal/acmeutils")]),
        )
        .await;
        let rule = r.json()["id"].as_str().unwrap().to_owned();
        let t = exchange(&reg, &ci.id_token(json!({}))).await.json()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        // 10,000 more minted tokens, written straight to the table.
        let now = registry_types::time::now_ms();
        let mut conn = common::writable_db(&reg).await;
        for chunk in 0..20 {
            let rows: Vec<String> = (0..500)
                .map(|i| {
                    let n = chunk * 500 + i;
                    format!(
                        "('{}', {now}, 'trusted_publishing', 'busy {n}', '{n:064x}', 'osr_…{n:04}', \
                         '[{{\"action\":\"stage\",\"resource\":\"acme/internal/acmeutils\"}}]', \
                         'federation_rule', '{rule}', {}, 'federated', '{rule}')",
                        registry_types::id::RowId::new(),
                        now + 900_000,
                    )
                })
                .collect();
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO tokens (id, created_at, kind, name, hash, hint, grants, owner_kind, \
                 owner_id, expires_at, created_by_kind, created_by_id) VALUES {}",
                rows.join(", ")
            )))
            .execute(&mut conn)
            .await
            .unwrap();
        }
        conn.close().await.unwrap();
        let seq = reg.last_seq().await;
        let r = call(
            &reg,
            reqwest::Method::DELETE,
            &format!("/api/v1/federation-rules/{rule}"),
            Some(&alice),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.json());
        let mut conn = common::db(&reg).await;
        let n: i64 = sqlx::query(
            "SELECT COUNT(*) AS n FROM events WHERE type = 'token.revoked' AND seq > $1",
        )
        .bind(seq)
        .fetch_one(&mut conn)
        .await
        .unwrap()
        .try_get("n")
        .unwrap();
        conn.close().await.unwrap();
        assert_eq!(n, 10_001, "one event per revoked token");
        let r = call(
            &reg,
            reqwest::Method::GET,
            "/api/v1/users/me",
            Some(&t),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        reg.stop().await;
    }
}

/// A stage-only upload of `name` `version` whose stub scan takes ten
/// minutes, so it is still waiting for its verdict.
async fn upload_waiting(reg: &Reg, token: &str, name: &str, version: &str) -> String {
    let r = reg
        .send(
            reg.http
                .put(format!(
                    "{}/acme/internal/upload/{name}/{version}/{name}-{version}.tar.gz",
                    reg.base
                ))
                .bearer_auth(token)
                .body(registry_testkit::stub_archive(
                    name,
                    version,
                    None,
                    Some(600_000),
                )),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    r.json()["decision_id"].as_str().unwrap().to_owned()
}

/// Review F17 (AD-57): `clear` of a held upload that was quarantined is
/// its release: the trusted-publishing gate applies, and the clear and the
/// hold release are both recorded. The quarantine is a scanner failure (a
/// restart made the scanner optional while the scans waited): a malicious
/// verdict's quarantine is not cleared without an exemption (story 3.2
/// review F24).
#[tokio::test(flavor = "multi_thread")]
async fn clearing_a_held_upload_is_gated_and_releases_it() {
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, _, text) = start_with(b, &ci, "").await;
        let alice = setup(&reg).await;
        let r = save_rule(
            &reg,
            &alice,
            rule_body(
                &ci,
                "stage-only",
                "ci",
                &[("stage", "acme/internal/acmeutils")],
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let t = exchange(&reg, &ci.id_token(json!({}))).await.json()["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let first = upload_waiting(&reg, &t, "acmeutils", "1.0").await;
        let second = upload_waiting(&reg, &t, "acmeutils", "2.0").await;
        // A restart without the required scanner fails the waiting files
        // closed (review F4).
        let reg = reg
            .restart(&text.replace("required = true", "required = false"))
            .await;
        for id in [&first, &second] {
            let d = reg.decision(id).await;
            assert_eq!(d["state"], "quarantined", "{d}");
            assert_eq!(d["reason"], "lifecycle.scanner_unavailable", "{d}");
        }
        // The scanner is back: the quarantines stay until an admin clears
        // them, and the repository's config can change again.
        let reg = reg.restart(&text).await;
        // While the required verdict is missing a clear is refused (AD-65,
        // story 3.3: `POST …/rescan` is the way out); the scanner then
        // answers. A held upload stays quarantined until the clear.
        let r = reg.transition(&first, "clear").await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["code"], "policy.exemption_required");
        assert_eq!(r.json()["detail"]["reason"], "scanner_unavailable");
        for id in [&first, &second] {
            let digest = reg.decision(id).await["artifact"]["digest"]
                .as_str()
                .unwrap()
                .to_owned();
            reg.state()
                .lifecycle()
                .record_verdict(
                    None,
                    registry_lifecycle::NewVerdict {
                        digest: digest.parse().unwrap(),
                        adapter: "stub".into(),
                        adapter_version: "1".into(),
                        db_epoch: "0".into(),
                        status: "completed".into(),
                        verdict: "clean".into(),
                        envelope: json!({ "findings": [] }),
                    },
                )
                .await
                .unwrap();
            assert_eq!(reg.decision(id).await["state"], "quarantined", "held");
        }
        // Not enforcing: the admin's clear publishes and releases the hold.
        let seq = reg.last_seq().await;
        let r = reg.transition(&first, "clear").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], "published");
        let ev = reg.events(seq).await;
        assert!(
            ev.iter().any(|e| e["subject"]["id"] == first.as_str()
                && e["payload"]["detail"]["publish_hold"] == "released"),
            "the clear records the release: {ev:?}"
        );
        let holds =
            common::text_rows(&reg, "publish_holds", &["decision_id", "released_by_kind"]).await;
        let held = |id: &str| {
            holds
                .iter()
                .find(|h| h["decision_id"].as_deref() == Some(id))
                .unwrap()["released_by_kind"]
                .clone()
        };
        assert_eq!(held(&first).as_deref(), Some("bootstrap_admin"));
        assert_eq!(held(&second), None);
        // Enforcing, admins not exempt: the admin's clear is refused.
        let repo = reg
            .admin_get("/api/v1/orgs/acme/repos/internal")
            .await
            .json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/acme/repos/internal",
                json!({ "revision": repo["revision"], "config": { "trusted_publishing": { "enforce": true } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let r = reg.transition(&second, "clear").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.trusted_publishing_required");
        assert_eq!(reg.decision(&second).await["state"], "quarantined");
        reg.stop().await;
    }
}

/// Review F6: an issuer taken off `auth.federation.issuers` is trusted by
/// no rule any more, though its rules remain.
#[tokio::test(flavor = "multi_thread")]
async fn an_issuer_taken_off_the_list_trusts_nothing() {
    for b in backends() {
        let ci = CiIssuer::start().await;
        let (reg, _, text) = start_with(b, &ci, "").await;
        let alice = setup(&reg).await;
        let r = save_rule(
            &reg,
            &alice,
            rule_body(
                &ci,
                "release",
                "ci",
                &[("stage", "acme/internal/acmeutils")],
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(
            exchange(&reg, &ci.id_token(json!({}))).await.status,
            StatusCode::OK
        );
        let other = CiIssuer::start().await;
        let reg = reg
            .restart(&text.replace(&issuers(&[&ci]), &issuers(&[&other])))
            .await;
        let r = exchange(&reg, &ci.id_token(json!({}))).await;
        assert_eq!(
            r.header("x-openseat-error"),
            Some("auth.federation_untrusted_issuer"),
            "{}",
            r.json()
        );
        reg.stop().await;
    }
}

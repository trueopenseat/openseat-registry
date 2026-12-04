//! Story 2.1 (E02 R1–R3): scoped `osr_` tokens, grants, Basic and Bearer,
//! the byte-identical 401 on every non-public path, revocation, worker
//! tokens bound to a pool, and a sweep of every route with no credential,
//! a no-grant token and a worker token. On SQLite and on Postgres
//! (`REGISTRY_TEST_POSTGRES_URL`).

#![cfg(feature = "test-fixtures")]

mod common;

use base64::Engine;
use common::{Backend, Reg, Resp, backends, sha256_hex};
use registry_types::time::OffsetClock;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// How a request authenticates.
#[derive(Clone, Copy)]
enum Auth<'a> {
    None,
    Bearer(&'a str),
    /// The token as the Basic password, with this username.
    Basic(&'a str, &'a str),
    /// A literal `Authorization` value.
    Raw(&'a str),
}

async fn call(reg: &Reg, method: Method, path: &str, auth: Auth<'_>, body: Option<Value>) -> Resp {
    let mut rb = reg.http.request(method, format!("{}{path}", reg.base));
    rb = match auth {
        Auth::None => rb,
        Auth::Bearer(t) => rb.header("authorization", format!("Bearer {t}")),
        Auth::Basic(user, t) => rb.header(
            "authorization",
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{t}"))
            ),
        ),
        Auth::Raw(v) => rb.header("authorization", v),
    };
    if let Some(b) = body {
        rb = rb.json(&b);
    }
    reg.send(rb).await
}

async fn get(reg: &Reg, path: &str, auth: Auth<'_>) -> Resp {
    call(reg, Method::GET, path, auth, None).await
}

async fn admin(reg: &Reg, method: Method, path: &str, body: Value) -> Resp {
    call(reg, method, path, Auth::Bearer(&reg.token), Some(body)).await
}

async fn ok_json(reg: &Reg, method: Method, path: &str, body: Value) -> Value {
    let r = admin(reg, method, path, body).await;
    assert!(r.status.is_success(), "{path}: {} {}", r.status, r.json());
    r.json()
}

/// An archive upload of `name` `version` to `org/repo`.
async fn upload(
    reg: &Reg,
    org: &str,
    repo: &str,
    name: &str,
    version: &str,
    auth: Auth<'_>,
) -> Resp {
    let mut rb = reg
        .http
        .put(format!(
            "{}/{org}/{repo}/upload/{name}/{version}/{name}-{version}.tar.gz",
            reg.base
        ))
        .body(registry_testkit::stub_archive(name, version, None, None));
    rb = match auth {
        Auth::Bearer(t) => rb.bearer_auth(t),
        Auth::Basic(u, t) => rb.basic_auth(u, Some(t)),
        Auth::Raw(v) => rb.header("authorization", v),
        Auth::None => rb,
    };
    reg.send(rb).await
}

async fn org(reg: &Reg, name: &str) {
    ok_json(reg, Method::POST, "/api/v1/orgs", json!({ "name": name })).await;
}

async fn repo(reg: &Reg, org: &str, body: Value) {
    ok_json(
        reg,
        Method::POST,
        &format!("/api/v1/orgs/{org}/repos"),
        body,
    )
    .await;
}

async fn user(reg: &Reg, login: &str) -> String {
    ok_json(
        reg,
        Method::POST,
        "/api/v1/users",
        json!({ "login": login }),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn bind(reg: &Reg, user: &str, role: &str, resource: &str) -> String {
    ok_json(
        reg,
        Method::POST,
        &format!("/api/v1/users/{user}/roles"),
        json!({ "role": role, "resource": resource }),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Issues a token; returns (value, id).
async fn token(reg: &Reg, body: Value) -> (String, String) {
    let r = ok_json(reg, Method::POST, "/api/v1/tokens", body).await;
    (
        r["token"].as_str().unwrap().to_owned(),
        r["id"].as_str().unwrap().to_owned(),
    )
}

fn grants(list: &[(&str, &str)]) -> Value {
    Value::Array(
        list.iter()
            .map(|(a, r)| json!({ "action": a, "resource": r }))
            .collect(),
    )
}

/// Waits until `path` answers 200 to the admin.
async fn wait_ok(reg: &Reg, path: &str) {
    for _ in 0..400 {
        if get(reg, path, Auth::Bearer(&reg.token)).await.status == StatusCode::OK {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{path} never answered 200");
}

/// Every text column of every token row, as stored.
async fn stored_tokens(reg: &Reg) -> Vec<BTreeMap<String, Option<String>>> {
    use sqlx::{Connection, Row};
    sqlx::any::install_default_drivers();
    let url = match reg.backend {
        Backend::Sqlite => format!(
            "sqlite://{}?mode=ro",
            reg.dir.path().join("data").join("registry.db").display()
        ),
        Backend::Postgres => std::fs::read_to_string(reg.dir.path().join("db-url")).unwrap(),
    };
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    let cols = [
        "id",
        "kind",
        "name",
        "hash",
        "hint",
        "grants",
        "owner_kind",
        "owner_id",
        "created_by_kind",
        "created_by_id",
    ];
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM tokens",
        cols.join(", ")
    )))
    .fetch_all(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    rows.iter()
        .map(|r| {
            cols.iter()
                .map(|c| ((*c).to_owned(), r.try_get::<Option<String>, _>(*c).unwrap()))
                .collect()
        })
        .collect()
}

/// The parts of a 401 that must not vary: status, the headers but `date`,
/// and the body bytes.
fn fingerprint(r: &Resp) -> (StatusCode, Vec<(String, String)>, Vec<u8>) {
    let mut headers: Vec<(String, String)> = r
        .headers
        .iter()
        .filter(|(k, _)| k.as_str() != "date")
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap().to_owned()))
        .collect();
    headers.sort();
    (r.status, headers, r.body.clone())
}

fn assert_identical_401(r: &Resp, reference: &Resp, what: &str) {
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{what}: {}", r.json());
    assert_eq!(fingerprint(r), fingerprint(reference), "{what}");
    assert_eq!(
        r.header("www-authenticate"),
        Some("Basic realm=\"openseat-registry\", Bearer"),
        "{what}"
    );
    assert_eq!(r.header("x-openseat-error"), Some("auth.unauthorized"));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(
        r.json(),
        json!({ "code": "auth.unauthorized", "fault": "caller", "message": "this needs a valid credential" })
    );
}

/// Milliseconds of an RFC 3339 `YYYY-MM-DDTHH:MM:SS.mmmZ` time.
fn ms_of(text: &str) -> i64 {
    let n = |r: std::ops::Range<usize>| text[r].parse::<i64>().unwrap();
    registry_types::time::parse_utc_date(&text[..10]).unwrap()
        + n(11..13) * 3_600_000
        + n(14..16) * 60_000
        + n(17..19) * 1000
        + n(20..23)
}

/// How long an issued token lives (`expires_at - created_at`), if it
/// expires.
fn lifetime_ms(t: &Value) -> Option<i64> {
    let created = ms_of(t["created_at"].as_str().unwrap());
    t["expires_at"].as_str().map(|e| ms_of(e) - created)
}

/// Starts a registry whose clock tests can move.
async fn start_clocked(b: Backend) -> (Reg, Arc<OffsetClock>) {
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text(b, dir.path()).await;
    let clock = Arc::new(OffsetClock::at(registry_types::time::now_ms()));
    let reg = common::start_text_clocked(
        b,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    (reg, clock)
}

/// Crit 1 and 2: an admin issues a scoped personal token shown once; its
/// grants decide what it can do, and the owner's rights are read on every
/// request.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_crit2_scoped_tokens_are_shown_once_and_follow_the_owner() {
    for b in backends() {
        let reg = common::start(b).await;
        org(&reg, "acme").await;
        repo(
            &reg,
            "acme",
            json!({ "name": "internal", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
        )
        .await;
        let alice = user(&reg, "alice").await;
        bind(&reg, &alice, "reader", "acme/internal").await;
        let publisher = bind(&reg, &alice, "publisher", "acme/internal/acme*").await;
        let seq = reg.last_seq().await;
        let issued = ok_json(
            &reg,
            Method::POST,
            "/api/v1/tokens",
            json!({
                "kind": "personal",
                "name": "alice laptop",
                "owner": alice,
                "grants": grants(&[
                    ("read", "acme/internal"),
                    ("stage", "acme/internal/acme*"),
                    ("publish", "acme/internal/acme*"),
                ]),
            }),
        )
        .await;
        // Crit 1: shown once, in full.
        let tok = issued["token"].as_str().unwrap().to_owned();
        assert!(tok.starts_with("osr_") && tok.len() == 47, "{tok}");
        assert!(
            tok[4..]
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        );
        let hint = format!("osr_…{}", &tok[tok.len() - 4..]);
        assert_eq!(issued["hint"], hint);
        assert_eq!(
            issued["expires_at"],
            Value::Null,
            "no expiry by default (OQ-38)"
        );
        let id = issued["id"].as_str().unwrap().to_owned();
        // Listings show the hint, kind, grants, expiry and creator only.
        let listed = get(
            &reg,
            &format!("/api/v1/tokens?owner={alice}"),
            Auth::Bearer(&reg.token),
        )
        .await;
        assert_eq!(listed.status, StatusCode::OK);
        let item = &listed.json()["items"][0];
        assert_eq!(item["id"], id.as_str());
        assert_eq!(item["hint"], hint);
        assert_eq!(item["kind"], "personal");
        assert_eq!(item["state"], "active");
        assert_eq!(item["expires_at"], Value::Null);
        assert_eq!(
            item["created_by"],
            json!({ "kind": "bootstrap_admin", "id": "bootstrap" })
        );
        assert_eq!(item["grants"].as_array().unwrap().len(), 3);
        assert!(item.get("token").is_none());
        let one = get(
            &reg,
            &format!("/api/v1/tokens/{id}"),
            Auth::Bearer(&reg.token),
        )
        .await;
        assert!(one.json().get("token").is_none());
        let body_part = &tok[4..];
        for r in [&listed, &one] {
            assert!(!String::from_utf8_lossy(&r.body).contains(body_part));
        }
        // The store holds only the SHA-256.
        let rows = stored_tokens(&reg).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["hash"].as_deref(),
            Some(sha256_hex(tok.as_bytes()).as_str())
        );
        for (col, v) in &rows[0] {
            assert!(
                !v.as_deref().unwrap_or("").contains(body_part),
                "column {col} holds the token"
            );
        }
        // token.issued, with the admin as principal and no value.
        let events = reg.events(seq).await;
        let ev = events.iter().find(|e| e["type"] == "token.issued").unwrap();
        assert_eq!(ev["principal"]["kind"], "bootstrap_admin");
        assert_eq!(ev["subject"], json!({ "kind": "token", "id": id }));
        assert_eq!(ev["payload"]["hint"], hint);
        assert!(!ev.to_string().contains(body_part));

        // Crit 2: the download and the acmeutils upload succeed …
        let up = upload(
            &reg,
            "acme",
            "internal",
            "acmeutils",
            "1.0",
            Auth::Bearer(&tok),
        )
        .await;
        assert_eq!(up.status, StatusCode::CREATED, "{}", up.json());
        let decision = up.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&decision, "published").await;
        let staged = reg.events(seq).await;
        let mine = staged
            .iter()
            .find(|e| e["type"] == "artifact.staged")
            .unwrap();
        assert_eq!(
            mine["principal"],
            json!({ "kind": "user", "id": alice, "token_id": id }),
            "the upload is the user's, through this token"
        );
        let file = "/acme/internal/files/acmeutils/1.0/acmeutils-1.0.tar.gz";
        let dl = get(&reg, file, Auth::Bearer(&tok)).await;
        assert_eq!(dl.status, StatusCode::OK);
        assert_eq!(
            dl.body,
            registry_testkit::stub_archive("acmeutils", "1.0", None, None)
        );
        // … othertool is refused with auth.forbidden in the type's shape.
        let other = upload(
            &reg,
            "acme",
            "internal",
            "othertool",
            "1.0",
            Auth::Bearer(&tok),
        )
        .await;
        assert_eq!(other.status, StatusCode::FORBIDDEN);
        assert_eq!(other.header("x-openseat-error"), Some("auth.forbidden"));
        assert_eq!(other.json()["code"], "auth.forbidden");
        assert_eq!(
            other.json()["detail"],
            json!({ "action": "stage", "resource": "acme/internal/othertool" })
        );
        // Once the publisher role is gone, the same token's next upload is
        // refused: rights are the grants ∩ the owner's current rights.
        let r = call(
            &reg,
            Method::DELETE,
            &format!("/api/v1/users/{alice}/roles/{publisher}"),
            Auth::Bearer(&reg.token),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
        let again = upload(
            &reg,
            "acme",
            "internal",
            "acmeutils",
            "2.0",
            Auth::Bearer(&tok),
        )
        .await;
        assert_eq!(again.status, StatusCode::FORBIDDEN, "{}", again.json());
        assert_eq!(again.header("x-openseat-error"), Some("auth.forbidden"));
        assert_eq!(
            get(&reg, file, Auth::Bearer(&tok)).await.status,
            StatusCode::OK
        );
        let types: Vec<String> = reg
            .events(seq)
            .await
            .iter()
            .map(|e| e["type"].as_str().unwrap().to_owned())
            .collect();
        assert!(types.contains(&"role.revoked".to_owned()), "{types:?}");
        reg.stop().await;
    }
}

/// Issuing refuses grants outside the grammar or beyond the owner's
/// rights; nothing is written then.
#[tokio::test(flavor = "multi_thread")]
async fn issuing_checks_the_grammar_and_the_owner_rights() {
    for b in backends() {
        let reg = common::start(b).await;
        let alice = user(&reg, "alice").await;
        bind(&reg, &alice, "reader", "acme/internal").await;
        let seq = reg.last_seq().await;
        for (body, status, code) in [
            (
                json!({ "kind": "personal", "name": "x", "owner": alice, "grants": grants(&[("read", "acme/internal/acme*")]) }),
                StatusCode::BAD_REQUEST,
                "auth.invalid_grant",
            ),
            (
                json!({ "kind": "personal", "name": "x", "owner": alice, "grants": grants(&[("jobs:lease", "acme/internal")]) }),
                StatusCode::BAD_REQUEST,
                "auth.invalid_grant",
            ),
            (
                json!({ "kind": "worker", "name": "x", "grants": grants(&[("read", "acme/internal")]) }),
                StatusCode::BAD_REQUEST,
                "auth.invalid_grant",
            ),
            (
                json!({ "kind": "trusted_publishing", "name": "x", "grants": grants(&[("read", "acme/internal")]) }),
                StatusCode::BAD_REQUEST,
                "auth.invalid_grant",
            ),
            (
                json!({ "kind": "personal", "name": "x", "owner": alice, "grants": grants(&[("stage", "acme/internal")]) }),
                StatusCode::FORBIDDEN,
                "auth.grant_exceeds_rights",
            ),
            (
                json!({ "kind": "personal", "name": "x", "owner": alice, "grants": grants(&[("read", "acme/*")]) }),
                StatusCode::FORBIDDEN,
                "auth.grant_exceeds_rights",
            ),
            (
                json!({ "kind": "personal", "name": "x", "owner": alice, "grants": grants(&[("read", "acme/internal")]), "expires_in": "soon" }),
                StatusCode::BAD_REQUEST,
                "request.invalid",
            ),
        ] {
            let r = admin(&reg, Method::POST, "/api/v1/tokens", body.clone()).await;
            assert_eq!(r.status, status, "{body}: {}", r.json());
            assert_eq!(r.json()["code"], code, "{body}");
        }
        let r = admin(
            &reg,
            Method::POST,
            &format!("/api/v1/users/{alice}/roles"),
            json!({ "role": "publisher", "resource": "acme/*" }),
        )
        .await;
        assert_eq!(
            r.json()["code"],
            "auth.invalid_grant",
            "publisher is not bound on an org"
        );
        assert_eq!(reg.last_seq().await, seq, "nothing was written");
        // A user's own token can issue a narrower one for them, never a
        // wider one.
        let (tok, _) = token(
            &reg,
            json!({ "kind": "personal", "name": "x", "owner": alice, "grants": grants(&[("read", "acme/internal")]) }),
        )
        .await;
        let own = call(
            &reg,
            Method::POST,
            "/api/v1/tokens",
            Auth::Bearer(&tok),
            Some(json!({ "kind": "personal", "name": "ci", "grants": grants(&[("read", "acme/internal")]), "expires_in": "30d" })),
        )
        .await;
        assert_eq!(own.status, StatusCode::CREATED, "{}", own.json());
        assert_eq!(
            lifetime_ms(&own.json()),
            Some(30 * 86_400_000),
            "expires_in 30d is thirty days"
        );
        let wider = call(
            &reg,
            Method::POST,
            "/api/v1/tokens",
            Auth::Bearer(&tok),
            Some(json!({ "kind": "worker", "name": "w", "grants": grants(&[("jobs:lease", "pool/scanners")]) })),
        )
        .await;
        assert_eq!(wider.status, StatusCode::FORBIDDEN);
        assert_eq!(wider.json()["code"], "auth.forbidden");
        let me = get(&reg, "/api/v1/users/me", Auth::Bearer(&tok))
            .await
            .json();
        assert_eq!(me["principal"]["kind"], "user");
        assert_eq!(me["principal"]["id"], alice.as_str());
        assert_eq!(me["rights"], grants(&[("read", "acme/internal")]));
        reg.stop().await;
    }
}

/// A personal token's expiry is capped by `auth.tokens.personal_max_ttl`
/// when an admin sets one (OQ-38).
#[tokio::test(flavor = "multi_thread")]
async fn the_installation_maximum_caps_personal_tokens() {
    let reg = common::start_with(
        Backend::Sqlite,
        "[auth.tokens]\npersonal_max_ttl = \"48h\"\n",
    )
    .await;
    let alice = user(&reg, "alice").await;
    bind(&reg, &alice, "reader", "acme/internal").await;
    let body = |expires: Option<&str>| {
        let mut b = json!({ "kind": "personal", "name": "x", "owner": alice, "grants": grants(&[("read", "acme/internal")]) });
        if let Some(e) = expires {
            b["expires_in"] = json!(e);
        }
        b
    };
    let r = admin(&reg, Method::POST, "/api/v1/tokens", body(Some("3d"))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["detail"]["field"], "expires_in");
    assert_eq!(
        r.json()["message"],
        "the request is not valid",
        "{}",
        r.json()
    );
    assert_eq!(
        r.json()["detail"]["problem"],
        "at most auth.tokens.personal_max_ttl (48h)"
    );
    let r = ok_json(&reg, Method::POST, "/api/v1/tokens", body(None)).await;
    assert_eq!(
        lifetime_ms(&r),
        Some(48 * 3_600_000),
        "the maximum applies: {r}"
    );
    let r = ok_json(&reg, Method::POST, "/api/v1/tokens", body(Some("2d"))).await;
    assert_eq!(lifetime_ms(&r), Some(2 * 86_400_000));
    let r = ok_json(&reg, Method::POST, "/api/v1/tokens", body(Some("90m"))).await;
    assert_eq!(lifetime_ms(&r), Some(90 * 60_000));
    reg.stop().await;
}

/// A token never outlives the personal token that issues it (code review
/// 2026-12-02, F2): without `expires_in` the new token inherits the
/// issuing token's `expires_at`; an `expires_in` that ends later is
/// `400 request.invalid {field: expires_in}`; a shorter one is kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_never_outlives_the_token_that_issues_it() {
    for b in backends() {
        let (reg, clock) = start_clocked(b).await;
        let alice = user(&reg, "alice").await;
        bind(&reg, &alice, "reader", "acme/internal").await;
        let read = grants(&[("read", "acme/internal")]);
        let parent = ok_json(
            &reg,
            Method::POST,
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": "short", "owner": alice, "grants": read, "expires_in": "1h" }),
        )
        .await;
        let parent_expiry = parent["expires_at"].as_str().unwrap().to_owned();
        let tok = parent["token"].as_str().unwrap().to_owned();
        let issue = |expires: Option<&str>| {
            let mut body = json!({ "kind": "personal", "name": "child", "grants": read });
            if let Some(e) = expires {
                body["expires_in"] = json!(e);
            }
            body
        };
        let seq = reg.last_seq().await;
        // Longer than the parent: refused, nothing written.
        for longer in ["2h", "1d"] {
            let r = call(
                &reg,
                Method::POST,
                "/api/v1/tokens",
                Auth::Bearer(&tok),
                Some(issue(Some(longer))),
            )
            .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{longer}: {}", r.json());
            assert_eq!(r.json()["code"], "request.invalid");
            assert_eq!(r.json()["detail"]["field"], "expires_in");
        }
        assert_eq!(reg.last_seq().await, seq, "nothing was written");
        // No expires_in: the parent's expiry, to the millisecond.
        let child = call(
            &reg,
            Method::POST,
            "/api/v1/tokens",
            Auth::Bearer(&tok),
            Some(issue(None)),
        )
        .await;
        assert_eq!(child.status, StatusCode::CREATED, "{}", child.json());
        assert_eq!(
            child.json()["expires_at"].as_str(),
            Some(parent_expiry.as_str()),
            "the child inherits the parent's expires_at"
        );
        // Shorter than the parent: kept as asked.
        let short = call(
            &reg,
            Method::POST,
            "/api/v1/tokens",
            Auth::Bearer(&tok),
            Some(issue(Some("30m"))),
        )
        .await;
        assert_eq!(short.status, StatusCode::CREATED, "{}", short.json());
        assert_eq!(lifetime_ms(&short.json()), Some(30 * 60_000));
        // The inherited expiry is enforced: the child stops with the parent.
        let child_tok = child.json()["token"].as_str().unwrap().to_owned();
        let me = get(&reg, "/api/v1/users/me", Auth::Bearer(&child_tok)).await;
        assert_eq!(me.status, StatusCode::OK);
        clock.set(ms_of(&parent_expiry));
        for t in [&tok, &child_tok] {
            let me = get(&reg, "/api/v1/users/me", Auth::Bearer(t)).await;
            assert_eq!(me.status, StatusCode::UNAUTHORIZED);
        }
        reg.stop().await;
    }
}

/// Crit 3: one token, Basic with any username and Bearer, across two
/// organisations; the scheme name is matched without regard to case.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_basic_and_bearer_across_organisations() {
    for b in backends() {
        let reg = common::start(b).await;
        for o in ["acme", "beta"] {
            org(&reg, o).await;
            repo(
                &reg,
                o,
                json!({ "name": "private", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
            )
            .await;
            wait_ok(&reg, &format!("/{o}/private/simple/")).await;
        }
        let bob = user(&reg, "bob").await;
        bind(&reg, &bob, "reader", "acme/private").await;
        bind(&reg, &bob, "reader", "beta/*").await;
        let (tok, _) = token(
            &reg,
            json!({ "kind": "personal", "name": "x", "owner": bob, "grants": grants(&[("read", "acme/private"), ("read", "beta/*")]) }),
        )
        .await;
        let basic = |user: &str| {
            format!(
                "{} {}",
                if user.is_empty() { "bAsIc" } else { "Basic" },
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{tok}"))
            )
        };
        for o in ["acme", "beta"] {
            let path = format!("/{o}/private/simple/");
            for auth in [
                Auth::Basic("anyone", &tok),
                Auth::Basic("__token__", &tok),
                Auth::Raw(&basic("")),
                Auth::Bearer(&tok),
                Auth::Raw(&format!("bEaReR {tok}")),
                Auth::Raw(&format!("BEARER {tok}")),
            ] {
                let r = get(&reg, &path, auth).await;
                assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.json());
            }
            let r = get(
                &reg,
                &format!("/api/v1/orgs/{o}/repos/private"),
                Auth::Basic("x", &tok),
            )
            .await;
            assert_eq!(r.status, StatusCode::OK, "management API too");
        }
        reg.stop().await;
    }
}

/// Crit 4 and 5: every non-public path answers the same 401 to an
/// anonymous, malformed, expired, revoked and ungranted caller, existing
/// or not; a public repository serves the same bytes to every valid
/// caller; a revoked token fails on its next request.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_crit5_every_non_public_path_answers_the_same_401() {
    for b in backends() {
        let (reg, clock) = start_clocked(b).await;
        org(&reg, "acme").await;
        org(&reg, "beta").await;
        for body in [
            json!({ "name": "internal", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
            json!({ "name": "pub", "kind": "hosted", "repo_type": "stub" }),
            json!({ "name": "mirror", "kind": "proxy", "repo_type": "stub", "visibility": "private",
                    "config": { "upstream": { "url": "http://127.0.0.1:9/" } } }),
        ] {
            repo(&reg, "acme", body).await;
        }
        repo(
            &reg,
            "acme",
            json!({ "name": "virt", "kind": "virtual", "repo_type": "stub", "visibility": "private",
                    "config": { "members": ["internal"] } }),
        )
        .await;
        repo(
            &reg,
            "beta",
            json!({ "name": "theirs", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
        )
        .await;
        let pd = upload(
            &reg,
            "acme",
            "internal",
            "acmeutils",
            "1.0",
            Auth::Bearer(&reg.token),
        )
        .await;
        assert_eq!(pd.status, StatusCode::CREATED, "{}", pd.json());
        reg.wait_state(pd.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        let pubd = upload(&reg, "acme", "pub", "demo", "1.0", Auth::Bearer(&reg.token)).await;
        reg.wait_state(pubd.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        wait_ok(&reg, "/acme/pub/simple/demo/").await;

        // carol: a valid token with no grant on acme.
        let carol = user(&reg, "carol").await;
        bind(&reg, &carol, "reader", "beta/*").await;
        let (nogrant, _) = token(
            &reg,
            json!({ "kind": "personal", "name": "x", "owner": carol, "grants": grants(&[("read", "beta/*")]) }),
        )
        .await;
        // dave: a token that will expire, and one that will be revoked.
        let dave = user(&reg, "dave").await;
        bind(&reg, &dave, "reader", "acme/*").await;
        let read_acme = grants(&[("read", "acme/*")]);
        let (expiring, _) = token(
            &reg,
            json!({ "kind": "personal", "name": "short", "owner": dave, "grants": read_acme.clone(), "expires_in": "1m" }),
        )
        .await;
        let (revoked, revoked_id) = token(
            &reg,
            json!({ "kind": "personal", "name": "gone", "owner": dave, "grants": read_acme.clone() }),
        )
        .await;

        // Crit 5: in use, then revoked; the next request is a 401.
        let private_index = "/acme/internal/simple/";
        assert_eq!(
            get(&reg, private_index, Auth::Bearer(&revoked))
                .await
                .status,
            StatusCode::OK
        );
        assert_eq!(
            get(&reg, private_index, Auth::Bearer(&expiring))
                .await
                .status,
            StatusCode::OK
        );
        let seq = reg.last_seq().await;
        let r = call(
            &reg,
            Method::DELETE,
            &format!("/api/v1/tokens/{revoked_id}"),
            Auth::Bearer(&reg.token),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
        assert_eq!(
            get(&reg, private_index, Auth::Bearer(&revoked))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
        let events = reg.events(seq).await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["type"], "token.revoked");
        assert_eq!(events[0]["principal"]["kind"], "bootstrap_admin");
        assert_eq!(events[0]["subject"]["id"], revoked_id.as_str());
        assert!(events[0]["at"].is_string());
        let again = call(
            &reg,
            Method::DELETE,
            &format!("/api/v1/tokens/{revoked_id}"),
            Auth::Bearer(&reg.token),
            None,
        )
        .await;
        assert_eq!(again.status, StatusCode::NO_CONTENT);
        assert_eq!(
            reg.last_seq().await,
            seq + 1,
            "a second revoke records nothing"
        );
        // Expiry: two minutes later the short token is past its time.
        clock.set(registry_types::time::now_ms() + 120_000);

        let reference = get(&reg, "/nobody/nothing/simple/", Auth::None).await;
        let paths = [
            // hosted, proxy, virtual and dated, index and file paths
            "/acme/internal/simple/",
            "/acme/internal/simple/acmeutils/",
            "/acme/internal/files/acmeutils/1.0/acmeutils-1.0.tar.gz",
            "/acme/internal/no/such/route",
            "/acme/mirror/simple/",
            "/acme/mirror/simple/anything/",
            "/acme/mirror/files/anything/1.0/anything-1.0.tar.gz",
            "/acme/virt/simple/",
            "/acme/virt/files/acmeutils/1.0/acmeutils-1.0.tar.gz",
            "/acme/internal@2026-01-01/simple/",
            "/acme/mirror@2026-01-01/simple/",
            "/acme/virt@2026-01-01/simple/acmeutils/",
            "/acme/internal@not-a-date/simple/",
            // missing repositories and organisations
            "/acme/nope/simple/",
            "/acme/nope@2026-01-01/simple/",
            "/nobody/nothing/files/a/1/a-1.tar.gz",
            // the management API's objects of a private repository
            "/api/v1/orgs/acme/repos/internal",
            "/api/v1/orgs/acme/repos/internal/packages",
            "/api/v1/orgs/acme/repos/nope",
            "/api/v1/orgs/nobody/repos/nope/packages",
        ];
        let callers: [(&str, Auth); 7] = [
            ("anonymous", Auth::None),
            ("malformed bearer", Auth::Raw("Bearer not-a-token")),
            ("malformed basic", Auth::Raw("Basic !!!")),
            ("unknown scheme", Auth::Raw(&format!("Token {nogrant}"))),
            ("expired", Auth::Bearer(&expiring)),
            ("revoked", Auth::Bearer(&revoked)),
            ("no grant", Auth::Basic("carol", &nogrant)),
        ];
        for (who, auth) in callers {
            for path in paths {
                let r = get(&reg, path, auth).await;
                assert_identical_401(&r, &reference, &format!("{who} GET {path}"));
            }
            let up = upload(&reg, "acme", "internal", "acmeutils", "9.0", auth).await;
            assert_identical_401(&up, &reference, &format!("{who} upload"));
            let up = upload(&reg, "acme", "nope", "acmeutils", "9.0", auth).await;
            assert_identical_401(&up, &reference, &format!("{who} upload to a missing repo"));
        }
        // A public repository: the same bytes to anonymous and to every
        // valid caller; a refused credential is never served as anonymous.
        for path in ["/acme/pub/simple/", "/acme/pub/simple/demo/"] {
            let anon = get(&reg, path, Auth::None).await;
            assert_eq!(anon.status, StatusCode::OK);
            for auth in [Auth::Bearer(&nogrant), Auth::Bearer(&reg.token)] {
                let r = get(&reg, path, auth).await;
                assert_eq!(r.status, StatusCode::OK);
                assert_eq!(
                    r.body, anon.body,
                    "{path}: the index never varies by caller"
                );
                assert_eq!(r.header("etag"), anon.header("etag"));
            }
            let unknown = format!("osr_{}", "A".repeat(43));
            for auth in [
                Auth::Raw("Bearer not-a-token"),
                Auth::Bearer(&unknown),
                Auth::Bearer(&expiring),
                Auth::Bearer(&revoked),
            ] {
                assert_identical_401(&get(&reg, path, auth).await, &reference, path);
            }
        }
        // The public /api/v1 reads refuse a refused credential too: it is
        // never served as anonymous (INV-8).
        for path in [
            "/api/v1/meta",
            "/api/v1/snapshots",
            "/api/v1/orgs",
            "/api/v1/orgs/acme",
            "/api/v1/orgs/acme/repos",
        ] {
            assert!(
                get(&reg, path, Auth::None).await.status.is_success(),
                "{path}"
            );
            for (who, auth) in [
                ("malformed", Auth::Raw("Bearer not-a-token")),
                ("expired", Auth::Bearer(&expiring)),
                ("revoked", Auth::Bearer(&revoked)),
            ] {
                assert_identical_401(
                    &get(&reg, path, auth).await,
                    &reference,
                    &format!("{who} GET {path}"),
                );
            }
        }
        // A caller who can read a repository still gets 403
        // artifact.quarantined for a quarantined file (E01 AD-30).
        let id = pd.json()["decision_id"].as_str().unwrap().to_owned();
        assert_eq!(
            reg.transition(&id, "quarantine").await.status,
            StatusCode::OK
        );
        let (reader, _) = token(
            &reg,
            json!({ "kind": "personal", "name": "r", "owner": dave, "grants": read_acme }),
        )
        .await;
        let q = get(
            &reg,
            "/acme/internal/files/acmeutils/1.0/acmeutils-1.0.tar.gz",
            Auth::Bearer(&reader),
        )
        .await;
        assert_eq!(q.status, StatusCode::FORBIDDEN);
        assert_eq!(q.header("x-openseat-error"), Some("artifact.quarantined"));
        let q = get(
            &reg,
            "/acme/internal/files/acmeutils/1.0/acmeutils-1.0.tar.gz",
            Auth::Bearer(&nogrant),
        )
        .await;
        assert_identical_401(&q, &reference, "quarantined file, no grant");
        // An organisation's listing shows a private repository only to
        // whoever reads it.
        let names = |auth| {
            let reg = &reg;
            async move {
                let r = get(reg, "/api/v1/orgs/acme/repos", auth).await;
                assert_eq!(r.status, StatusCode::OK);
                let mut n: Vec<String> = r.json()["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| i["name"].as_str().unwrap().to_owned())
                    .collect();
                n.sort();
                n
            }
        };
        assert_eq!(names(Auth::Bearer(&nogrant)).await, ["pub"]);
        assert_eq!(names(Auth::None).await, ["pub"]);
        assert_eq!(
            names(Auth::Bearer(&reader)).await,
            ["internal", "mirror", "pub", "virt"]
        );
        // Only a reader of the whole organisation learns a repository is
        // missing.
        assert_eq!(
            get(&reg, "/acme/nope/simple/", Auth::Bearer(&reader))
                .await
                .status,
            StatusCode::NOT_FOUND
        );
        reg.stop().await;
    }
}

const WORKER_TIMINGS: &str = r#"
[jobs]
poll_interval = "50ms"
[scheduler]
renew_every = "200ms"
tick = "500ms"
"#;

/// Crit 6: a worker token bound to `pool/scanners` runs the external stub
/// adapter; a reader token cannot lease; the worker token cannot read or
/// upload; the bootstrap token still administers.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_worker_tokens_lease_their_pool_only() {
    for b in backends() {
        let reg = common::start_external(b, WORKER_TIMINGS).await;
        reg.repo("stubs").await;
        let (worker, worker_id) = token(
            &reg,
            json!({ "kind": "worker", "name": "scanner-1", "grants": grants(&[("jobs:lease", "pool/scanners"), ("jobs:lease", "scanner/stub")]) }),
        )
        .await;
        // A worker of the same pool answering for another adapter (story
        // 3.3 review F11).
        let (other_adapter, _) = token(
            &reg,
            json!({ "kind": "worker", "name": "scanner-2", "grants": grants(&[("jobs:lease", "pool/scanners"), ("jobs:lease", "scanner/osv")]) }),
        )
        .await;
        let (builder, _) = token(
            &reg,
            json!({ "kind": "worker", "name": "builder-1", "grants": grants(&[("jobs:lease", "pool/builders")]) }),
        )
        .await;
        // A worker of the scanners pool answering for no adapter (story
        // 3.4 review G11).
        let (pool_only, _) = token(
            &reg,
            json!({ "kind": "worker", "name": "scanner-3", "grants": grants(&[("jobs:lease", "pool/scanners")]) }),
        )
        .await;
        let alice = user(&reg, "alice").await;
        bind(&reg, &alice, "reader", "default/*").await;
        let (reader, _) = token(
            &reg,
            json!({ "kind": "personal", "name": "r", "owner": alice, "grants": grants(&[("read", "default/*")]) }),
        )
        .await;
        let lease_body = json!({ "kinds": ["scan"], "capabilities": ["adapter:stub"], "max": 1, "wait": "100ms", "worker": "w" });
        // A reader token is refused; no credential is a 401.
        let r = call(
            &reg,
            Method::POST,
            "/api/v1/jobs/lease",
            Auth::Bearer(&reader),
            Some(lease_body.clone()),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(r.json()["code"], "auth.forbidden");
        let r = call(
            &reg,
            Method::POST,
            "/api/v1/jobs/lease",
            Auth::None,
            Some(lease_body.clone()),
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);

        // Upload with the bootstrap token; a builders worker sees nothing.
        let up = upload(
            &reg,
            "default",
            "stubs",
            "demo",
            "1.0",
            Auth::Bearer(&reg.token),
        )
        .await;
        assert_eq!(up.status, StatusCode::CREATED);
        let id = up.json()["decision_id"].as_str().unwrap().to_owned();
        let r = call(
            &reg,
            Method::POST,
            "/api/v1/jobs/lease",
            Auth::Bearer(&builder),
            Some(lease_body.clone()),
        )
        .await;
        // It holds no grant on the adapter it asks for: refused (review
        // F19), and another pool's job stays invisible either way.
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["detail"]["resource"], "scanner/stub");
        let scan = reg.jobs("scan").await;
        assert_eq!(scan[0]["pool"], "scanners");
        let job = scan[0]["id"].as_str().unwrap().to_owned();
        let r = call(
            &reg,
            Method::POST,
            &format!("/api/v1/jobs/{job}/heartbeat"),
            Auth::Bearer(&builder),
            Some(json!({ "fencing": 1 })),
        )
        .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert_eq!(r.json()["code"], "jobs.not_found");
        // Nor can it post that job's result.
        let r = call(
            &reg,
            Method::POST,
            &format!("/api/v1/jobs/{job}/result"),
            Auth::Bearer(&builder),
            Some(json!({ "fencing": 1, "idempotency_key": "k", "outcome": "failed" })),
        )
        .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.json());
        assert_eq!(r.json()["code"], "jobs.not_found");
        let still = reg.jobs("scan").await;
        assert_eq!(still[0]["state"], scan[0]["state"], "the job is untouched");
        assert_eq!(still[0]["attempts"], scan[0]["attempts"]);

        // Nor does a worker of the job's pool lease it without a grant on
        // its adapter (story 3.4: the push bridge authenticates per
        // adapter).
        let r = call(
            &reg,
            Method::POST,
            "/api/v1/jobs/lease",
            Auth::Bearer(&other_adapter),
            Some(lease_body.clone()),
        )
        .await;
        // Review F19 (decided 2026-12-04): asking only for adapters it
        // holds no grant for is refused, naming the adapter.
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.forbidden");
        assert_eq!(r.json()["detail"]["resource"], "scanner/stub");
        assert_eq!(reg.jobs("scan").await[0]["attempts"], scan[0]["attempts"]);
        // Nor a worker of the pool granted no adapter at all (review G11).
        let r = call(
            &reg,
            Method::POST,
            "/api/v1/jobs/lease",
            Auth::Bearer(&pool_only),
            Some(lease_body.clone()),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(reg.jobs("scan").await[0]["attempts"], scan[0]["attempts"]);
        // Asking for its own adapter and another, it leases (the other is
        // dropped and logged): nothing of osv's is queued here.
        let mixed = json!({ "kinds": ["scan"], "capabilities": ["adapter:stub", "adapter:osv"], "max": 1, "wait": "100ms", "worker": "w" });
        let r = call(
            &reg,
            Method::POST,
            "/api/v1/jobs/lease",
            Auth::Bearer(&other_adapter),
            Some(mixed),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["jobs"], json!([]), "not its adapter's job");
        assert_eq!(reg.jobs("scan").await[0]["attempts"], scan[0]["attempts"]);
        // Nor does it keep another adapter's lease alive (review F18): a
        // heartbeat is refused like a result.
        for t in [&other_adapter, &pool_only] {
            let r = call(
                &reg,
                Method::POST,
                &format!("/api/v1/jobs/{job}/heartbeat"),
                Auth::Bearer(t),
                Some(json!({ "fencing": 1 })),
            )
            .await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
            assert_eq!(r.json()["detail"]["resource"], "scanner/stub");
        }

        // A worker of the job's pool not granted its adapter may not
        // record its verdict, whatever its lease (story 3.3 review F11).
        let r = call(
            &reg,
            Method::POST,
            &format!("/api/v1/jobs/{job}/result"),
            Auth::Bearer(&other_adapter),
            Some(json!({
                "fencing": 1,
                "idempotency_key": scan[0]["idempotency_key"],
                "outcome": "done",
                "result": {
                    "schema": "openseat.scan-result/v1",
                    "job_id": job,
                    "subject": { "digest": scan[0]["payload"]["digest"] },
                    "scanner": { "name": "stub", "version": "1", "db_version": "0" },
                    "status": "completed",
                    "verdict": "clean",
                    "findings": [],
                },
            })),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.forbidden");
        assert_eq!(r.json()["detail"]["resource"], "scanner/stub");
        assert_eq!(
            reg.decision(&id).await["state"],
            "scanning",
            "no verdict was recorded"
        );

        // The stub adapter, as an external worker with the worker token.
        let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
            &reg.base, &worker,
        ));
        let adapter = registry_testkit::StubAdapter::new(client, "stub", "1", "scanner-1");
        let (stop, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(adapter.run(rx));
        reg.wait_state(&id, "published").await;
        // The verdict is recorded before the job completes (lease.rs):
        // wait for the job too.
        let mut done = Vec::new();
        for _ in 0..200 {
            done = reg.jobs("scan").await;
            if done[0]["state"] == "done" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(done[0]["state"], "done", "{done:?}");
        assert_eq!(done[0]["lease_holder"], Value::Null);
        let _ = stop.send(true);

        // The worker token is not a client credential.
        let public_index = "/default/stubs/simple/";
        assert_eq!(
            get(&reg, public_index, Auth::None).await.status,
            StatusCode::OK
        );
        let reference = get(&reg, "/nobody/nothing/simple/", Auth::None).await;
        for path in [
            public_index,
            "/default/stubs/files/demo/1.0/demo-1.0.tar.gz",
        ] {
            assert_identical_401(
                &get(&reg, path, Auth::Bearer(&worker)).await,
                &reference,
                path,
            );
        }
        let up = upload(
            &reg,
            "default",
            "stubs",
            "demo",
            "2.0",
            Auth::Bearer(&worker),
        )
        .await;
        assert_identical_401(&up, &reference, "worker upload");
        let r = admin(
            &reg,
            Method::POST,
            "/api/v1/orgs",
            json!({ "name": "later" }),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::CREATED,
            "the bootstrap token still administers"
        );
        let r = call(
            &reg,
            Method::POST,
            "/api/v1/orgs",
            Auth::Bearer(&worker),
            Some(json!({ "name": "nope" })),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        let me = get(&reg, "/api/v1/users/me", Auth::Basic("w", &worker))
            .await
            .json();
        assert_eq!(
            me["principal"],
            json!({ "kind": "worker", "id": worker_id, "token_id": worker_id })
        );
        reg.stop().await;
    }
}

/// What a route answers a caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Want {
    /// Anyone may call it.
    Public,
    /// Any valid credential acts on itself (`/users/me`, own tokens).
    Own,
    /// It needs rights on a private repository: 401 without them.
    Private,
    /// It needs rights on a readable target: 401 anonymous, 403 without
    /// them.
    Rights,
}

/// The high-risk check: every route of api-v1 (E02 copy), job-lease and
/// the stub type, with no credential, a no-grant token and a worker
/// token; only public routes answer without 401 to no credential, and
/// none answers 2xx to a caller without rights on it.
#[tokio::test(flavor = "multi_thread")]
async fn route_sweep_no_route_serves_an_unauthorised_caller() {
    for b in backends() {
        let reg = common::start(b).await;
        org(&reg, "acme").await;
        repo(&reg, "acme", json!({ "name": "internal", "kind": "hosted", "repo_type": "stub", "visibility": "private" })).await;
        repo(
            &reg,
            "acme",
            json!({ "name": "pub", "kind": "hosted", "repo_type": "stub" }),
        )
        .await;
        let up = upload(
            &reg,
            "acme",
            "internal",
            "acmeutils",
            "1.0",
            Auth::Bearer(&reg.token),
        )
        .await;
        let decision = up.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&decision, "published").await;
        let pubd = upload(&reg, "acme", "pub", "demo", "1.0", Auth::Bearer(&reg.token)).await;
        let pub_decision = pubd.json()["decision_id"].as_str().unwrap().to_owned();
        let pub_digest = pubd.json()["digest"].as_str().unwrap().to_owned();
        reg.wait_state(&pub_decision, "published").await;
        wait_ok(&reg, "/acme/pub/simple/demo/").await;
        let job = reg.jobs("scan").await[0]["id"].as_str().unwrap().to_owned();
        let alice = user(&reg, "alice").await;
        let binding = bind(&reg, &alice, "reader", "acme/internal").await;
        let (_, alice_token) = token(
            &reg,
            json!({ "kind": "personal", "name": "x", "owner": alice, "grants": grants(&[("read", "acme/internal")]) }),
        )
        .await;
        let carol = user(&reg, "carol").await;
        bind(&reg, &carol, "reader", "beta/*").await;
        let (nogrant, _) = token(
            &reg,
            json!({ "kind": "personal", "name": "x", "owner": carol, "grants": grants(&[("read", "beta/*")]) }),
        )
        .await;
        let (worker, _) = token(
            &reg,
            json!({ "kind": "worker", "name": "w", "grants": grants(&[("jobs:lease", "pool/scanners")]) }),
        )
        .await;
        let seed = "0190f5d2-0000-7000-8000-000000000000";
        use Method as M;
        use Want::*;
        let lease = json!({ "kinds": ["scan"], "max": 1, "wait": "10ms", "worker": "w" });
        let routes: Vec<(Method, String, Want, Value)> = vec![
            // api-v1
            (M::GET, "/api/v1/orgs".into(), Public, json!(null)),
            (
                M::POST,
                "/api/v1/orgs".into(),
                Rights,
                json!({ "name": "new" }),
            ),
            (M::GET, "/api/v1/orgs/acme".into(), Public, json!(null)),
            (
                M::PATCH,
                "/api/v1/orgs/acme".into(),
                Rights,
                json!({ "revision": 1 }),
            ),
            (
                M::GET,
                "/api/v1/orgs/acme/repos".into(),
                Public,
                json!(null),
            ),
            (
                M::POST,
                "/api/v1/orgs/acme/repos".into(),
                Rights,
                json!({ "name": "n", "kind": "hosted", "repo_type": "stub" }),
            ),
            (
                M::GET,
                "/api/v1/orgs/acme/repos/pub".into(),
                Public,
                json!(null),
            ),
            (
                M::GET,
                "/api/v1/orgs/acme/repos/internal".into(),
                Private,
                json!(null),
            ),
            (
                M::PATCH,
                "/api/v1/orgs/acme/repos/pub".into(),
                Rights,
                json!({ "revision": 1 }),
            ),
            (
                M::PATCH,
                "/api/v1/orgs/acme/repos/internal".into(),
                Private,
                json!({ "revision": 1 }),
            ),
            (
                M::GET,
                "/api/v1/orgs/acme/repos/pub/packages".into(),
                Public,
                json!(null),
            ),
            (
                M::GET,
                "/api/v1/orgs/acme/repos/internal/packages".into(),
                Private,
                json!(null),
            ),
            (
                M::GET,
                "/api/v1/orgs/acme/repos/pub/files".into(),
                Rights,
                json!(null),
            ),
            (
                M::GET,
                "/api/v1/orgs/acme/repos/internal/files".into(),
                Private,
                json!(null),
            ),
            (
                M::POST,
                "/api/v1/orgs/acme/repos/internal/seeds".into(),
                Private,
                json!({ "top": 1 }),
            ),
            (
                M::POST,
                "/api/v1/orgs/acme/repos/internal/seed".into(),
                Private,
                json!({ "top": 1 }),
            ),
            (
                M::GET,
                format!("/api/v1/orgs/acme/repos/internal/seeds/{seed}"),
                Private,
                json!(null),
            ),
            (
                M::GET,
                format!("/api/v1/decisions/{decision}"),
                Private,
                json!(null),
            ),
            (
                M::GET,
                format!("/api/v1/decisions/{pub_decision}"),
                Rights,
                json!(null),
            ),
            (
                M::POST,
                format!("/api/v1/decisions/{decision}/transitions"),
                Private,
                json!({ "transition": "yank", "revision": 1 }),
            ),
            (
                M::POST,
                format!("/api/v1/decisions/{pub_decision}/transitions"),
                Rights,
                json!({ "transition": "quarantine", "revision": 1 }),
            ),
            (M::GET, "/api/v1/events".into(), Rights, json!(null)),
            (M::GET, "/api/v1/snapshots".into(), Public, json!(null)),
            (M::GET, "/api/v1/meta".into(), Public, json!(null)),
            (
                M::PUT,
                "/api/v1/repo-types/probe".into(),
                Rights,
                json!({ "script": "x" }),
            ),
            (M::GET, "/api/v1/users".into(), Rights, json!(null)),
            (
                M::POST,
                "/api/v1/users".into(),
                Rights,
                json!({ "login": "zed" }),
            ),
            (M::GET, "/api/v1/users/me".into(), Own, json!(null)),
            (
                M::GET,
                format!("/api/v1/users/{alice}"),
                Rights,
                json!(null),
            ),
            (
                M::GET,
                format!("/api/v1/users/{alice}/roles"),
                Rights,
                json!(null),
            ),
            (
                M::POST,
                format!("/api/v1/users/{alice}/roles"),
                Rights,
                json!({ "role": "reader", "resource": "acme/pub" }),
            ),
            (
                M::DELETE,
                format!("/api/v1/users/{alice}/roles/{binding}"),
                Rights,
                json!(null),
            ),
            (M::GET, "/api/v1/tokens".into(), Own, json!(null)),
            (
                M::POST,
                "/api/v1/tokens".into(),
                Rights,
                json!({ "kind": "worker", "name": "x", "grants": grants(&[("jobs:lease", "pool/x")]) }),
            ),
            (
                M::GET,
                format!("/api/v1/tokens/{alice_token}"),
                Rights,
                json!(null),
            ),
            (
                M::DELETE,
                format!("/api/v1/tokens/{alice_token}"),
                Rights,
                json!(null),
            ),
            // story 2.2: the audit and download logs
            (M::GET, "/api/v1/audit".into(), Rights, json!(null)),
            (M::GET, "/api/v1/audit?org=acme".into(), Rights, json!(null)),
            (
                M::GET,
                "/api/v1/audit?format=jsonl".into(),
                Rights,
                json!(null),
            ),
            (M::GET, "/api/v1/downloads".into(), Rights, json!(null)),
            (
                M::GET,
                "/api/v1/downloads?format=jsonl".into(),
                Rights,
                json!(null),
            ),
            // story 2.3: federation rules (rights are checked before the
            // issuer is fetched, so no issuer is needed here)
            (M::GET, "/api/v1/federation-rules".into(), Own, json!(null)),
            (
                M::POST,
                "/api/v1/federation-rules".into(),
                Rights,
                json!({
                    "name": "ci", "kind": "ci", "org": "acme",
                    "issuer": "https://token.actions.githubusercontent.com",
                    "audience": "openseat-registry",
                    "matchers": [{ "claim": "repository", "equals": "acme/acmeutils" }],
                    "grants": grants(&[("stage", "acme/internal/acmeutils")]),
                }),
            ),
            (
                M::GET,
                format!("/api/v1/federation-rules/{seed}"),
                Rights,
                json!(null),
            ),
            (
                M::PATCH,
                format!("/api/v1/federation-rules/{seed}"),
                Rights,
                json!({ "revision": 1 }),
            ),
            (
                M::DELETE,
                format!("/api/v1/federation-rules/{seed}"),
                Rights,
                json!(null),
            ),
            // job-lease
            (M::GET, "/api/v1/jobs".into(), Rights, json!(null)),
            (M::POST, "/api/v1/jobs/lease".into(), Rights, lease),
            (
                M::POST,
                format!("/api/v1/jobs/{job}/heartbeat"),
                Rights,
                json!({ "fencing": 1 }),
            ),
            (
                M::POST,
                format!("/api/v1/jobs/{job}/result"),
                Rights,
                json!({ "fencing": 1, "idempotency_key": "k", "outcome": "failed" }),
            ),
            // the stub type's routes, live and dated
            (M::GET, "/acme/pub/simple/".into(), Public, json!(null)),
            (M::GET, "/acme/pub/simple/demo/".into(), Public, json!(null)),
            (
                M::GET,
                "/acme/pub/files/demo/1.0/demo-1.0.tar.gz".into(),
                Public,
                json!(null),
            ),
            (
                M::PUT,
                "/acme/pub/upload/demo/2.0/demo-2.0.tar.gz".into(),
                Rights,
                json!(null),
            ),
            (
                M::GET,
                "/acme/internal/simple/".into(),
                Private,
                json!(null),
            ),
            (
                M::GET,
                "/acme/internal/simple/acmeutils/".into(),
                Private,
                json!(null),
            ),
            (
                M::GET,
                "/acme/internal/files/acmeutils/1.0/acmeutils-1.0.tar.gz".into(),
                Private,
                json!(null),
            ),
            (
                M::PUT,
                "/acme/internal/upload/acmeutils/2.0/acmeutils-2.0.tar.gz".into(),
                Private,
                json!(null),
            ),
            (
                M::GET,
                "/acme/internal@2026-01-01/simple/".into(),
                Private,
                json!(null),
            ),
            (
                M::GET,
                "/acme/internal@2026-01-01/files/acmeutils/1.0/acmeutils-1.0.tar.gz".into(),
                Private,
                json!(null),
            ),
            // E03 story 3.3.
            (M::GET, "/api/v1/scanners".into(), Rights, json!(null)),
            (
                M::PUT,
                "/api/v1/scanners/stub/state".into(),
                Rights,
                json!({ "version": "1", "db_epoch": "sweep" }),
            ),
            (
                M::POST,
                format!("/api/v1/decisions/{pub_decision}/rescan"),
                Rights,
                json!({}),
            ),
            (
                M::GET,
                "/api/v1/orgs/acme/repos/internal/exemptions".into(),
                Private,
                json!(null),
            ),
            (
                M::POST,
                "/api/v1/orgs/acme/repos/internal/exemptions".into(),
                Private,
                json!({ "digest": pub_digest, "finding": "X", "reason": "sweep", "expires_in": "1d" }),
            ),
            (
                M::DELETE,
                format!("/api/v1/orgs/acme/repos/internal/exemptions/{seed}"),
                Private,
                json!(null),
            ),
            (
                M::GET,
                "/api/v1/orgs/acme/repos/pub/exemptions".into(),
                Rights,
                json!(null),
            ),
            (
                M::GET,
                format!("/api/v1/digests/{pub_digest}"),
                Rights,
                json!(null),
            ),
            (
                M::GET,
                format!("/api/v1/digests/{pub_digest}/evidence"),
                Rights,
                json!(null),
            ),
            (
                M::GET,
                "/api/v1/gate-audit?from=2026-01-01T00:00:00Z&to=2027-01-01T00:00:00Z".into(),
                Rights,
                json!(null),
            ),
            (
                M::GET,
                "/api/v1/stats/quarantine".into(),
                Rights,
                json!(null),
            ),
        ];
        let mut table = Vec::new();
        for (method, path, want, body) in &routes {
            let send = |auth| {
                let body = (!body.is_null()).then(|| body.clone());
                call(&reg, method.clone(), path, auth, body)
            };
            let anon = send(Auth::None).await.status;
            let none = send(Auth::Bearer(&nogrant)).await.status;
            let work = send(Auth::Bearer(&worker)).await.status;
            table.push(format!(
                "{method} {path}: anonymous {anon}, no grant {none}, worker {work}"
            ));
            let eco = !path.starts_with("/api/");
            match want {
                Public => {
                    assert!(anon.is_success(), "{method} {path} is public: {anon}");
                    assert!(none.is_success(), "{method} {path}: {none}");
                    if eco {
                        assert_eq!(work, StatusCode::UNAUTHORIZED, "{method} {path}: worker");
                    }
                }
                Own => {
                    assert_eq!(anon, StatusCode::UNAUTHORIZED, "{method} {path}");
                    assert!(none.is_success() && work.is_success(), "{method} {path}");
                }
                Private => {
                    assert_eq!(anon, StatusCode::UNAUTHORIZED, "{method} {path}");
                    assert_eq!(none, StatusCode::UNAUTHORIZED, "{method} {path}: no grant");
                    assert_eq!(work, StatusCode::UNAUTHORIZED, "{method} {path}: worker");
                }
                Rights => {
                    assert_eq!(anon, StatusCode::UNAUTHORIZED, "{method} {path}");
                    assert!(
                        [StatusCode::FORBIDDEN, StatusCode::NOT_FOUND].contains(&none),
                        "{method} {path}: no grant {none}"
                    );
                    // A worker leases its pool's jobs and announces its
                    // adapter's epoch (AD-56, AD-62).
                    let worker_route = (path.starts_with("/api/v1/jobs/") && *method == M::POST)
                        || (path.starts_with("/api/v1/scanners/") && *method == M::PUT);
                    if eco {
                        assert_eq!(work, StatusCode::UNAUTHORIZED, "{method} {path}: worker");
                    } else if !worker_route {
                        // A worker token is 401 on every repository object
                        // and 403 elsewhere in /api/v1 (AD-56).
                        assert!(
                            [
                                StatusCode::UNAUTHORIZED,
                                StatusCode::FORBIDDEN,
                                StatusCode::NOT_FOUND
                            ]
                            .contains(&work),
                            "{method} {path}: worker {work}"
                        );
                    }
                }
            }
        }
        eprintln!("route sweep ({b:?}):\n{}", table.join("\n"));
        reg.stop().await;
    }
}

/// Crit 6 (upgrade): an E01 install whose operator chose a bootstrap token
/// outside the base64url alphabet keeps its admin access.
#[tokio::test(flavor = "multi_thread")]
async fn an_operator_bootstrap_token_keeps_working() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("admin.token");
    std::fs::write(&file, "osr_operator.chosen+token:1234567890abcdef\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let text = format!(
        "{}\n[bootstrap]\nadmin_token_file = \"{}\"\n",
        common::config_text(Backend::Sqlite, dir.path()).await,
        file.display()
    );
    let reg = common::start_text(Backend::Sqlite, dir, &text).await;
    assert_eq!(reg.token, "osr_operator.chosen+token:1234567890abcdef");
    let r = admin(
        &reg,
        Method::POST,
        "/api/v1/orgs",
        json!({ "name": "acme" }),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let r = get(&reg, "/api/v1/jobs", Auth::Basic("admin", &reg.token)).await;
    assert_eq!(r.status, StatusCode::OK);
    reg.stop().await;
}

/// A user's own token: it issues tokens only within its own grants and
/// only for its owner, lists and manages only its owner's tokens, and
/// `/users/me` shows the grants ∩ the owner's current rights. An upload
/// needs `publish` as well as `stage` in story 2.1; a name the type
/// refuses is that refusal, not a rights check.
#[tokio::test(flavor = "multi_thread")]
async fn users_issue_list_and_revoke_only_their_own_tokens() {
    for b in backends() {
        let reg = common::start(b).await;
        org(&reg, "acme").await;
        repo(
            &reg,
            "acme",
            json!({ "name": "internal", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
        )
        .await;
        let reference = get(&reg, "/nobody/nothing/simple/", Auth::None).await;
        let alice = user(&reg, "alice").await;
        bind(&reg, &alice, "reader", "acme/internal").await;
        bind(&reg, &alice, "publisher", "acme/internal/acme*").await;
        let bob = user(&reg, "bob").await;
        bind(&reg, &bob, "reader", "acme/internal").await;
        let issue = |owner: &str, g: &[(&str, &str)]| json!({ "kind": "personal", "name": "t", "owner": owner, "grants": grants(g) });
        let (reader, reader_id) = token(&reg, issue(&alice, &[("read", "acme/internal")])).await;
        let post = |auth: &str, body: Value| {
            let reg = &reg;
            let auth = auth.to_owned();
            async move {
                call(
                    reg,
                    Method::POST,
                    "/api/v1/tokens",
                    Auth::Bearer(&auth),
                    Some(body),
                )
                .await
            }
        };

        // Within the issuing token's grants, not only the owner's rights.
        let r = post(
            &reader,
            json!({ "kind": "personal", "name": "wider", "grants": grants(&[("stage", "acme/internal/acme*")]) }),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.grant_exceeds_rights");
        // For someone else only with admin on every granted resource; an
        // unknown owner is answered the same way (no user oracle).
        let r = post(&reader, issue(&bob, &[("read", "acme/internal")])).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.grant_exceeds_rights");
        let r = post(
            &reader,
            issue(
                "0190f5d2-0000-7000-8000-0000000000ff",
                &[("read", "acme/internal")],
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        assert_eq!(r.json()["code"], "auth.grant_exceeds_rights");
        let bobs = get(
            &reg,
            &format!("/api/v1/tokens?owner={bob}"),
            Auth::Bearer(&reg.token),
        )
        .await;
        assert_eq!(bobs.json()["items"], json!([]), "bob got no token");

        // A narrower glob, or one package, under the owner's glob.
        let (full, _) = token(
            &reg,
            issue(
                &alice,
                &[
                    ("read", "acme/internal"),
                    ("stage", "acme/internal/acme*"),
                    ("publish", "acme/internal/acme*"),
                ],
            ),
        )
        .await;
        token(
            &reg,
            issue(
                &alice,
                &[
                    ("read", "acme/internal"),
                    ("stage", "acme/internal/acmeutils"),
                    ("publish", "acme/internal/acmeutils"),
                ],
            ),
        )
        .await;
        let r = post(
            &full,
            json!({ "kind": "personal", "name": "narrow", "grants": grants(&[("stage", "acme/internal/acme-x*")]) }),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());

        // Stage without publish stages, held for someone with publish
        // (story 2.3, AD-57: the hold replaced 2.1's fail-closed refusal).
        let (stager, _) = token(
            &reg,
            issue(
                &alice,
                &[("read", "acme/internal"), ("stage", "acme/internal/acme*")],
            ),
        )
        .await;
        let seq = reg.last_seq().await;
        let up = upload(
            &reg,
            "acme",
            "internal",
            "acmeutils",
            "1.0",
            Auth::Bearer(&stager),
        )
        .await;
        assert_eq!(up.status, StatusCode::CREATED, "{}", up.json());
        let held = up.json()["decision_id"].as_str().unwrap().to_owned();
        let d = reg.wait_state(&held, "awaiting_review").await;
        assert_eq!(d["reason"], "auth.publish_required");
        assert!(
            reg.events(seq)
                .await
                .iter()
                .all(|e| e["type"] != "decision.published"),
            "nothing was published"
        );
        // A name the type refuses: the type's refusal, whatever the glob.
        let up = upload(
            &reg,
            "acme",
            "internal",
            "other!",
            "1.0",
            Auth::Bearer(&full),
        )
        .await;
        assert_eq!(
            up.header("x-openseat-error"),
            Some("artifact.invalid"),
            "{}",
            up.json()
        );

        // carol sees and manages her own tokens only.
        let carol = user(&reg, "carol").await;
        bind(&reg, &carol, "reader", "acme/internal").await;
        let (theirs, theirs_id) = token(&reg, issue(&carol, &[("read", "acme/internal")])).await;
        let listed = get(&reg, "/api/v1/tokens", Auth::Bearer(&theirs)).await;
        assert_eq!(listed.status, StatusCode::OK);
        let items = listed.json()["items"].as_array().unwrap().clone();
        assert_eq!(items.len(), 1, "{items:?}");
        assert_eq!(items[0]["id"], theirs_id.as_str());
        assert_eq!(items[0]["owner"], json!({ "kind": "user", "id": carol }));
        let r = get(
            &reg,
            &format!("/api/v1/tokens?owner={alice}"),
            Auth::Bearer(&theirs),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        let mine = get(&reg, "/api/v1/tokens", Auth::Bearer(&reader))
            .await
            .json();
        assert!(
            mine["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|t| t["owner"]["id"] == alice.as_str()),
            "{mine}"
        );

        // An owner gets and revokes their own token; nobody else sees it.
        let (spare, spare_id) = token(&reg, issue(&alice, &[("read", "acme/internal")])).await;
        let path = format!("/api/v1/tokens/{spare_id}");
        assert_eq!(
            get(&reg, &path, Auth::Bearer(&reader)).await.status,
            StatusCode::OK
        );
        assert_eq!(
            get(&reg, &path, Auth::Bearer(&theirs)).await.status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(&reg, Method::DELETE, &path, Auth::Bearer(&theirs), None)
                .await
                .status,
            StatusCode::NOT_FOUND
        );
        let seq = reg.last_seq().await;
        let r = call(&reg, Method::DELETE, &path, Auth::Bearer(&reader), None).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
        let events = reg.events(seq).await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["type"], "token.revoked");
        assert_eq!(
            events[0]["principal"],
            json!({ "kind": "user", "id": alice, "token_id": reader_id })
        );
        assert_identical_401(
            &get(&reg, "/acme/internal/simple/", Auth::Bearer(&spare)).await,
            &reference,
            "a token its owner revoked",
        );

        // /users/me: a token on acme/* whose owner now reads acme/internal
        // only can read acme/internal.
        let erin = user(&reg, "erin").await;
        let wide = bind(&reg, &erin, "reader", "acme/*").await;
        let (erins, _) = token(&reg, issue(&erin, &[("read", "acme/*")])).await;
        bind(&reg, &erin, "reader", "acme/internal").await;
        let r = call(
            &reg,
            Method::DELETE,
            &format!("/api/v1/users/{erin}/roles/{wide}"),
            Auth::Bearer(&reg.token),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
        assert_eq!(
            get(&reg, "/acme/internal/simple/", Auth::Bearer(&erins))
                .await
                .status,
            StatusCode::OK
        );
        let me = get(&reg, "/api/v1/users/me", Auth::Bearer(&erins))
            .await
            .json();
        assert_eq!(me["rights"], grants(&[("read", "acme/internal")]));
        reg.stop().await;
    }
}

/// The roles delegate their management actions: a package maintainer
/// yanks, a repository maintainer saves and quarantines; a virtual's
/// admin adds only members it can read; an unknown decision id is the
/// identical 401 to anyone who cannot read the installation.
#[tokio::test(flavor = "multi_thread")]
async fn roles_delegate_management_and_virtuals_take_only_readable_members() {
    for b in backends() {
        let reg = common::start(b).await;
        org(&reg, "acme").await;
        for body in [
            json!({ "name": "internal", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
            json!({ "name": "secret", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
            json!({ "name": "virt", "kind": "virtual", "repo_type": "stub", "visibility": "private",
                    "config": { "members": ["internal"] } }),
        ] {
            repo(&reg, "acme", body).await;
        }
        let reference = get(&reg, "/nobody/nothing/simple/", Auth::None).await;
        let up = upload(
            &reg,
            "acme",
            "internal",
            "acmeutils",
            "1.0",
            Auth::Bearer(&reg.token),
        )
        .await;
        assert_eq!(up.status, StatusCode::CREATED, "{}", up.json());
        let d = up.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&d, "published").await;
        let transition = |tok: &str, t: &str| {
            let (reg, tok, t, d) = (&reg, tok.to_owned(), t.to_owned(), d.clone());
            async move {
                let rev = reg.decision(&d).await["revision"].clone();
                call(
                    reg,
                    Method::POST,
                    &format!("/api/v1/decisions/{d}/transitions"),
                    Auth::Bearer(&tok),
                    Some(json!({ "transition": t, "revision": rev })),
                )
                .await
            }
        };

        let pete = user(&reg, "pete").await;
        bind(
            &reg,
            &pete,
            "package_maintainer",
            "acme/internal/acmeutils*",
        )
        .await;
        let (pm, _) = token(
            &reg,
            json!({ "kind": "personal", "name": "pm", "owner": pete,
                    "grants": grants(&[("read", "acme/internal"), ("yank", "acme/internal/acmeutils*")]) }),
        )
        .await;
        let r = transition(&pm, "yank").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], "yanked");
        let r = transition(&pm, "unyank").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], "published");
        let r = transition(&pm, "quarantine").await;
        assert_eq!(
            r.status,
            StatusCode::FORBIDDEN,
            "quarantine needs admin on the repository"
        );

        let mia = user(&reg, "mia").await;
        bind(&reg, &mia, "repository_maintainer", "acme/internal").await;
        let (rm, _) = token(
            &reg,
            json!({ "kind": "personal", "name": "rm", "owner": mia,
                    "grants": grants(&[("read", "acme/internal"), ("admin", "acme/internal")]) }),
        )
        .await;
        let rev = reg
            .admin_get("/api/v1/orgs/acme/repos/internal")
            .await
            .json()["revision"]
            .clone();
        let r = call(
            &reg,
            Method::PATCH,
            "/api/v1/orgs/acme/repos/internal",
            Auth::Bearer(&rm),
            Some(json!({ "revision": rev, "visibility": "private" })),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let r = transition(&rm, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], "quarantined");

        // An unknown decision: 404 only to a reader of the installation.
        let unknown = "/api/v1/decisions/0190f5d2-0000-7000-8000-0000000000ff";
        assert_identical_401(
            &get(&reg, unknown, Auth::Bearer(&pm)).await,
            &reference,
            "unknown decision",
        );
        assert_eq!(
            get(&reg, unknown, Auth::Bearer(&reg.token)).await.status,
            StatusCode::NOT_FOUND
        );

        // vic administers the virtual, reads nothing else.
        let vic = user(&reg, "vic").await;
        bind(&reg, &vic, "repository_maintainer", "acme/virt").await;
        let (va, _) = token(
            &reg,
            json!({ "kind": "personal", "name": "va", "owner": vic,
                    "grants": grants(&[("read", "acme/virt"), ("admin", "acme/virt")]) }),
        )
        .await;
        let save = |tok: &str, members: Value| {
            let (reg, tok) = (&reg, tok.to_owned());
            async move {
                let rev =
                    reg.admin_get("/api/v1/orgs/acme/repos/virt").await.json()["revision"].clone();
                call(
                    reg,
                    Method::PATCH,
                    "/api/v1/orgs/acme/repos/virt",
                    Auth::Bearer(&tok),
                    Some(json!({ "revision": rev, "config": { "members": members } })),
                )
                .await
            }
        };
        assert_identical_401(
            &save(&va, json!(["internal", "secret"])).await,
            &reference,
            "adding a private member the caller cannot read",
        );
        assert_identical_401(
            &save(&va, json!(["internal", "nope"])).await,
            &reference,
            "adding a missing member",
        );
        let r = save(&va, json!(["internal"])).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "members already saved stay: {}",
            r.json()
        );
        assert_identical_401(
            &get(&reg, "/acme/secret/simple/", Auth::Bearer(&va)).await,
            &reference,
            "vic cannot read secret",
        );
        let r = save(&reg.token, json!(["internal", "secret"])).await;
        assert_eq!(r.status, StatusCode::OK, "an admin may: {}", r.json());
        reg.stop().await;
    }
}

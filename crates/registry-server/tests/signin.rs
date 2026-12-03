//! Story 2.2 crit 1–3 (E02 R4; AD-49, AD-50, AD-51): staff sign in
//! through the organisation's OIDC IdP — here a local test issuer with
//! its own JWKS (`common::idp`), never a real IdP — get roles from their
//! groups, and manage their own tokens within their rights. On SQLite and
//! (with `REGISTRY_TEST_POSTGRES_URL`) Postgres.

#![cfg(feature = "test-fixtures")]

mod common;

use common::idp::{Idp, IdpUser, query_of};
use common::{Backend, Reg};
use reqwest::StatusCode;
use serde_json::{Value, json};

fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn location(r: &reqwest::Response) -> String {
    r.headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_else(|| panic!("no Location on {}", r.status()))
        .to_owned()
}

/// A started sign-in: the IdP's authorization URL, and the sign-in
/// cookie's value the browser keeps for the callback.
struct Login {
    authorize: String,
    bind: String,
}

/// The value of the cookie `name` a response sets.
fn set_cookie(r: &reqwest::Response, name: &str) -> Option<(String, String)> {
    r.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| {
            let value = c.strip_prefix(&format!("{name}="))?;
            Some((value.split(';').next().unwrap().to_owned(), c.to_owned()))
        })
}

/// `/oauth/login` → the IdP's authorization URL and the sign-in cookie.
async fn start_login(reg: &Reg) -> Login {
    start_login_to(reg, "/ui/repos").await
}

/// As [`start_login`], returning to `return_to` (sent URL-encoded).
async fn start_login_to(reg: &Reg, return_to: &str) -> Login {
    let encoded: String = return_to
        .bytes()
        .map(|c| match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                char::from(c).to_string()
            }
            c => format!("%{c:02X}"),
        })
        .collect();
    let r = browser()
        .get(format!("{}/oauth/login?return_to={encoded}", reg.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(r.headers()["cache-control"], "no-store");
    let to = location(&r);
    let q = query_of(&to);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["code_challenge"].len(), 43);
    assert!(q["scope"].split(' ').any(|s| s == "openid"));
    let (bind, attrs) = set_cookie(&r, "__Host-osr_signin").expect("the sign-in cookie");
    for attr in [
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Max-Age=600",
    ] {
        assert!(attrs.contains(attr), "{attrs}");
    }
    assert_eq!(bind, q["state"], "the browser holds the sign-in's state");
    Login {
        authorize: to,
        bind,
    }
}

/// The IdP signs the current user in → the registry callback URL.
async fn at_idp(authorize: &str) -> String {
    let r = browser().get(authorize).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::FOUND, "{}", r.text().await.unwrap());
    location(&r)
}

/// The browser comes back to `url` holding the sign-in cookie `bind`.
async fn callback(url: &str, bind: Option<&str>) -> reqwest::Response {
    let mut rb = browser().get(url);
    if let Some(b) = bind {
        rb = rb.header("cookie", format!("__Host-osr_signin={b}"));
    }
    rb.send().await.unwrap()
}

/// The whole flow in one browser → the callback's answer.
async fn flow(reg: &Reg) -> reqwest::Response {
    let l = start_login(reg).await;
    callback(&at_idp(&l.authorize).await, Some(&l.bind)).await
}

/// The callback's answer when it signed in: `200`, uncached, a page
/// that continues to `to` from this origin (story 2.2 review F9: the next
/// navigation is same-site, so the `SameSite=Strict` cookie goes with
/// it). The session cookie's value and the page.
async fn signed_in(r: reqwest::Response, to: &str) -> (String, String) {
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers().get("location").is_none());
    assert_eq!(r.headers()["cache-control"], "no-store");
    assert_eq!(r.headers()["content-type"], "text/html; charset=utf-8");
    let (value, cookie) = set_cookie(&r, "__Host-osr_session").expect("the session cookie");
    for attr in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
        assert!(cookie.contains(attr), "{cookie}");
    }
    let (cleared, _) = set_cookie(&r, "__Host-osr_signin").expect("the sign-in cookie cleared");
    assert!(cleared.is_empty());
    let page = r.text().await.unwrap();
    assert!(
        page.contains(&format!(
            r#"<meta http-equiv="refresh" content="0;url={to}">"#
        )),
        "{page}"
    );
    assert!(page.contains(&format!(r#"<a href="{to}">"#)), "{page}");
    (value, page)
}

/// The whole flow; the session cookie's value.
async fn sign_in(reg: &Reg) -> String {
    signed_in(flow(reg).await, "/ui/repos").await.0
}

/// A request signed in with the session cookie (and this registry's
/// Origin unless `origin` says otherwise).
fn with_session(
    reg: &Reg,
    rb: reqwest::RequestBuilder,
    cookie: &str,
    origin: Option<&str>,
) -> reqwest::RequestBuilder {
    let rb = rb.header("cookie", format!("__Host-osr_session={cookie}"));
    match origin {
        Some("") => rb,
        Some(o) => rb.header("origin", o),
        None => rb.header("origin", reg.base.as_str()),
    }
}

async fn session_post(reg: &Reg, cookie: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let r = with_session(
        reg,
        reg.http.post(format!("{}{path}", reg.base)).json(&body),
        cookie,
        None,
    )
    .send()
    .await
    .unwrap();
    let s = r.status();
    (s, r.json().await.unwrap_or(Value::Null))
}

async fn session_get(reg: &Reg, cookie: &str, path: &str) -> (StatusCode, Value) {
    let r = with_session(
        reg,
        reg.http.get(format!("{}{path}", reg.base)),
        cookie,
        Some(""),
    )
    .send()
    .await
    .unwrap();
    let s = r.status();
    (s, r.json().await.unwrap_or(Value::Null))
}

fn repo(name: &str) -> Value {
    json!({ "name": name, "kind": "hosted", "repo_type": "stub", "visibility": "private" })
}

async fn bearer_post(reg: &Reg, token: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let r = reg
        .http
        .post(format!("{}{path}", reg.base))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .unwrap();
    let s = r.status();
    (s, r.json().await.unwrap_or(Value::Null))
}

async fn sessions(reg: &Reg) -> Vec<std::collections::BTreeMap<String, Option<String>>> {
    common::text_rows(reg, "sessions", &["id", "hash", "user_id", "idp_issuer"]).await
}

/// A registry signing in through a fresh test IdP, with orgs `acme`
/// (repository `internal`, private) and `beta`.
async fn setup(b: Backend) -> (Reg, Idp) {
    setup_with(b, "", None).await
}

/// As [`setup`], with `oidc` keys added to `[auth.oidc]` and the registry
/// on `clock`.
async fn setup_with(
    b: Backend,
    oidc: &str,
    clock: Option<registry_types::time::SharedClock>,
) -> (Reg, Idp) {
    setup_full(b, oidc, "", clock).await
}

/// As [`setup_with`], with `tail` (other tables) after `[auth.oidc]`.
async fn setup_full(
    b: Backend,
    oidc: &str,
    tail: &str,
    clock: Option<registry_types::time::SharedClock>,
) -> (Reg, Idp) {
    let idp = Idp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "{}\n{}\n{tail}",
        common::config_text(b, dir.path()).await,
        idp.config_with(dir.path(), oidc)
    );
    let reg = match clock {
        None => common::start_text(b, dir, &text).await,
        Some(c) => {
            common::start_text_clocked(b, dir, &text, registry_server::app::type_registry(), c)
                .await
        }
    };
    for o in ["acme", "beta"] {
        assert_eq!(
            reg.post("/api/v1/orgs", json!({ "name": o })).await.status,
            StatusCode::CREATED
        );
    }
    assert_eq!(
        reg.post("/api/v1/orgs/acme/repos", repo("internal"))
            .await
            .status,
        StatusCode::CREATED
    );
    (reg, idp)
}

fn person(login: &str, groups: &[&str]) -> IdpUser {
    IdpUser {
        sub: format!("sub-{login}"),
        login: login.to_owned(),
        email: format!("{login}@corp.example"),
        email_verified: true,
        groups: groups.iter().map(|g| (*g).to_owned()).collect(),
    }
}

fn types_since(events: &[Value]) -> Vec<(String, Value)> {
    events
        .iter()
        .map(|e| (e["type"].as_str().unwrap().to_owned(), e["payload"].clone()))
        .collect()
}

/// Crit 1: sign-in with PKCE, a hashed session, group → admin on `acme`;
/// a wrong state, a wrong verifier or another issuer → 401 and no
/// session; the Origin check; sign-out.
#[tokio::test]
async fn crit1_sign_in_through_the_idp_creates_a_hashed_session_with_group_roles() {
    for b in common::backends() {
        let (reg, idp) = setup(b).await;
        let seq = reg.last_seq().await;
        idp.sign_in_as(person("ana", &["registry-admins", "unmapped"]));
        let cookie = sign_in(&reg).await;

        // Stored only as SHA-256.
        let rows = sessions(&reg).await;
        assert_eq!(rows.len(), 1, "{b:?}");
        assert_eq!(
            rows[0]["hash"].as_deref(),
            Some(common::sha256_hex(cookie.as_bytes()).as_str())
        );
        assert!(
            rows.iter()
                .all(|r| r.values().all(|v| v.as_deref() != Some(cookie.as_str())))
        );
        assert_eq!(rows[0]["idp_issuer"].as_deref(), Some(idp.issuer.as_str()));
        let user_id = rows[0]["user_id"].clone().unwrap();

        // The user's calls act as admin on acme.
        let (s, me) = session_get(&reg, &cookie, "/api/v1/users/me").await;
        assert_eq!(s, StatusCode::OK, "{me}");
        assert_eq!(me["principal"]["kind"], "user");
        assert_eq!(me["principal"]["id"], user_id.as_str());
        assert_eq!(me["principal"]["token_id"], Value::Null);
        assert_eq!(me["session"]["id"], rows[0]["id"].clone().unwrap().as_str());
        assert_eq!(
            me["rights"],
            json!([{ "action": "admin", "resource": "acme/*" }])
        );
        let (s, body) = session_post(
            &reg,
            &cookie,
            "/api/v1/orgs/acme/repos",
            repo("made-by-ana"),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
        let (s, body) = session_post(&reg, &cookie, "/api/v1/orgs/beta/repos", repo("nope")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "auth.forbidden");

        // Events: user.created (oidc), role.granted (idp), session.created,
        // then the repository the session made, with the user as principal.
        let events = reg.events(seq).await;
        let types = types_since(&events);
        assert_eq!(types[0].0, "user.created");
        assert_eq!(types[0].1["source"], "oidc");
        assert_eq!(types[1].0, "role.granted");
        assert_eq!(types[1].1["source"], "idp");
        assert_eq!(types[1].1["resource"], "acme/*");
        assert_eq!(types[2].0, "session.created");
        assert_eq!(types[2].1["groups"], json!(["registry-admins"]));
        assert_eq!(events[2]["subject"]["kind"], "session");
        let made = events
            .iter()
            .find(|e| e["type"] == "repository.created")
            .unwrap();
        assert_eq!(made["principal"]["kind"], "user");
        assert_eq!(made["principal"]["id"], user_id.as_str());
        assert_eq!(made["principal"]["token_id"], Value::Null);

        // CSRF: a cookie mutation without this registry's Origin.
        for origin in ["", "https://evil.example"] {
            let r = with_session(
                &reg,
                reg.http
                    .post(format!("{}/api/v1/orgs/acme/repos", reg.base))
                    .json(&repo("csrf")),
                &cookie,
                Some(origin),
            )
            .send()
            .await
            .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{origin:?}");
            let body: Value = r.json().await.unwrap();
            assert_eq!(body["code"], "auth.forbidden");
            assert_eq!(body["detail"]["reason"], "origin");
        }
        assert_eq!(
            reg.admin_get("/api/v1/orgs/acme/repos/csrf").await.status,
            StatusCode::NOT_FOUND
        );
        // A session is never a Bearer token.
        let r = reg
            .http
            .get(format!("{}/api/v1/users/me", reg.base))
            .bearer_auth(&cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        // An unknown session cookie is the 401, never anonymous.
        let (s, _) = session_get(&reg, &"x".repeat(43), "/api/v1/orgs").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        // A wrong state: 401, no session.
        let cb = at_idp(&start_login(&reg).await.authorize).await;
        let q = query_of(&cb);
        let forged = format!(
            "{}/oauth/callback?code={}&state=forged-state",
            reg.base, q["code"]
        );
        let r = callback(&forged, Some("forged-state")).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(r.headers()["x-openseat-error"], "auth.unauthorized");
        assert!(r.headers().get("set-cookie").is_none());
        // The same state twice: the first wins, the second is refused.
        let l = start_login(&reg).await;
        let fresh = at_idp(&l.authorize).await;
        assert_eq!(
            callback(&fresh, Some(&l.bind)).await.status(),
            StatusCode::OK
        );
        let again = callback(&fresh, Some(&l.bind)).await;
        assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(sessions(&reg).await.len(), 2);

        // A wrong PKCE verifier: login B's code delivered with login A's
        // state, so the registry sends A's verifier for B's code.
        let a = start_login(&reg).await;
        let b_cb = at_idp(&start_login(&reg).await.authorize).await;
        let state_a = query_of(&a.authorize)["state"].clone();
        let code_b = query_of(&b_cb)["code"].clone();
        let before = idp.token_requests();
        let r = callback(
            &format!(
                "{}/oauth/callback?code={}&state={}",
                reg.base, code_b, state_a
            ),
            Some(&a.bind),
        )
        .await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            idp.token_requests(),
            before + 1,
            "the IdP refused the verifier"
        );
        assert_eq!(sessions(&reg).await.len(), 2);

        // A token from another issuer.
        idp.issue_as(Some("http://127.0.0.1:1/other-issuer"));
        let r = flow(&reg).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        idp.issue_as(None);

        // An ID token carrying a nonce other than the one this sign-in
        // sent (a replayed token): 401, no session.
        idp.nonce_as(Some("a-nonce-from-another-sign-in"));
        let r = flow(&reg).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert!(r.headers().get("set-cookie").is_none());
        idp.nonce_as(None);
        assert_eq!(
            sessions(&reg).await.len(),
            2,
            "{b:?}: no session from a refused sign-in"
        );

        // Sign-out ends the session.
        let r = with_session(
            &reg,
            reg.http.post(format!("{}/oauth/logout", reg.base)),
            &cookie,
            None,
        )
        .send()
        .await
        .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        assert!(
            r.headers()["set-cookie"]
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
        let (s, _) = session_get(&reg, &cookie, "/api/v1/users/me").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert!(
            reg.events(seq)
                .await
                .iter()
                .any(|e| e["type"] == "session.ended" && e["payload"]["cause"] == "logout")
        );
        reg.stop().await;
    }
}

/// Without `[auth.oidc]` the sign-in routes do not exist.
#[tokio::test]
async fn without_oidc_the_sign_in_routes_are_404() {
    let reg = common::start(Backend::Sqlite).await;
    for path in ["/oauth/login", "/oauth/callback?state=x&code=y"] {
        let r = reg.get(path).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(r.json()["code"], "request.not_found");
    }
    reg.stop().await;
}

/// Crit 2: when the IdP drops the group, the next sign-in removes the
/// `idp` binding; the old session, the new one and a personal token
/// lose `admin` on the next request. API bindings stay.
#[tokio::test]
async fn crit2_group_changes_follow_the_person() {
    for b in common::backends() {
        let (reg, idp) = setup(b).await;
        idp.sign_in_as(person("ana", &["registry-admins"]));
        let first = sign_in(&reg).await;
        let (s, t) = session_post(
            &reg,
            &first,
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": "laptop",
                    "grants": [{ "action": "admin", "resource": "acme/*" }] }),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        let token = t["token"].as_str().unwrap().to_owned();
        assert_eq!(t["created_by"]["kind"], "user");
        let (s, body) = bearer_post(&reg, &token, "/api/v1/orgs/acme/repos", repo("one")).await;
        assert_eq!(s, StatusCode::CREATED, "{body}");
        // An admin binds a role through the API: sign-in never touches it.
        let user_id = t["owner"]["id"].as_str().unwrap().to_owned();
        let r = reg
            .post(
                &format!("/api/v1/users/{user_id}/roles"),
                json!({ "role": "reader", "resource": "acme/internal" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());

        let seq = reg.last_seq().await;
        idp.set_groups(&[]);
        let second = sign_in(&reg).await;
        let revoked: Vec<Value> = reg
            .events(seq)
            .await
            .into_iter()
            .filter(|e| e["type"] == "role.revoked")
            .collect();
        assert_eq!(revoked.len(), 1);
        assert_eq!(revoked[0]["payload"]["source"], "idp");
        assert_eq!(revoked[0]["payload"]["resource"], "acme/*");
        let bindings = reg
            .admin_get(&format!("/api/v1/users/{user_id}/roles"))
            .await
            .json();
        let kept: Vec<(&str, &str)> = bindings["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| (b["role"].as_str().unwrap(), b["source"].as_str().unwrap()))
            .collect();
        assert_eq!(kept, [("reader", "api")]);

        let (s, body) = bearer_post(&reg, &token, "/api/v1/orgs/acme/repos", repo("two")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{b:?} token: {body}");
        for cookie in [&first, &second] {
            let (s, body) =
                session_post(&reg, cookie, "/api/v1/orgs/acme/repos", repo("three")).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{b:?} session: {body}");
        }
        // The group comes back: so do the rights, on the same token.
        idp.set_groups(&["registry-admins"]);
        sign_in(&reg).await;
        let (s, _) = bearer_post(&reg, &token, "/api/v1/orgs/acme/repos", repo("four")).await;
        assert_eq!(s, StatusCode::CREATED);
        reg.stop().await;
    }
}

/// Crit 3: a signed-in reader issues a `read` token (shown once), is
/// refused a `publish` token, and lists and revokes only their own.
#[tokio::test]
async fn crit3_people_manage_only_their_own_tokens_within_their_rights() {
    for b in common::backends() {
        let (reg, idp) = setup(b).await;
        idp.sign_in_as(person("ana", &["registry-admins"]));
        let ana = sign_in(&reg).await;
        let (_, ana_token) = session_post(
            &reg,
            &ana,
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": "ana-ci",
                    "grants": [{ "action": "read", "resource": "acme/internal" }] }),
        )
        .await;
        idp.sign_in_as(person("bo", &["internal-readers"]));
        let bo = sign_in(&reg).await;

        let (s, t) = session_post(
            &reg,
            &bo,
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": "bo-read",
                    "grants": [{ "action": "read", "resource": "acme/internal" }] }),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        let value = t["token"].as_str().unwrap().to_owned();
        let id = t["id"].as_str().unwrap().to_owned();
        let (_, shown) = session_get(&reg, &bo, &format!("/api/v1/tokens/{id}")).await;
        assert_eq!(shown["token"], Value::Null, "shown once");
        assert_eq!(shown["hint"], format!("osr_…{}", &value[value.len() - 4..]));
        let r = reg
            .http
            .get(format!("{}/acme/internal/simple/", reg.base))
            .bearer_auth(&value)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);

        let (s, refused) = session_post(
            &reg,
            &bo,
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": "bo-publish",
                    "grants": [{ "action": "publish", "resource": "acme/internal" }] }),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{refused}");
        assert_eq!(refused["code"], "auth.grant_exceeds_rights");

        // Listing: only bo's own token.
        let (s, list) = session_get(&reg, &bo, "/api/v1/tokens").await;
        assert_eq!(s, StatusCode::OK);
        let names: Vec<&str> = list["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["bo-read"]);
        let ana_id = ana_token["id"].as_str().unwrap();
        let (s, _) = session_get(&reg, &bo, &format!("/api/v1/tokens/{ana_id}")).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = session_get(
            &reg,
            &bo,
            &format!(
                "/api/v1/tokens?owner={}",
                ana_token["owner"]["id"].as_str().unwrap()
            ),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let del = |tid: String| {
            with_session(
                &reg,
                reg.http.delete(format!("{}/api/v1/tokens/{tid}", reg.base)),
                &bo,
                None,
            )
            .send()
        };
        assert_eq!(
            del(ana_id.to_owned()).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            del(id.clone()).await.unwrap().status(),
            StatusCode::NO_CONTENT
        );
        let r = reg
            .http
            .get(format!("{}/acme/internal/simple/", reg.base))
            .bearer_auth(&value)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        // Ana's token is untouched.
        let r = reg
            .http
            .get(format!("{}/acme/internal/simple/", reg.base))
            .bearer_auth(ana_token["token"].as_str().unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        reg.stop().await;
    }
}

/// With `signin.link_by_username` (OQ-46), a first sign-in links a
/// local user (story 2.1) by login instead of creating a second one
/// (AD-51); the claim is lower-cased first (story 2.2 review F11).
#[tokio::test]
async fn with_link_by_username_a_local_user_is_linked_by_login() {
    let (reg, idp) = setup_full(
        Backend::Sqlite,
        "",
        "[signin]\nlink_by_username = true\n",
        None,
    )
    .await;
    let local = reg
        .post("/api/v1/users", json!({ "login": "carla" }))
        .await
        .json();
    let seq = reg.last_seq().await;
    idp.sign_in_as(IdpUser {
        login: "Carla".into(),
        email: "carla@elsewhere.example".into(),
        ..person("carla", &[])
    });
    let cookie = sign_in(&reg).await;
    let (_, me) = session_get(&reg, &cookie, "/api/v1/users/me").await;
    assert_eq!(me["principal"]["id"], local["id"]);
    let events = reg.events(seq).await;
    assert_eq!(events[0]["type"], "user.linked");
    assert_eq!(events[0]["payload"]["matched_on"], "login");
    let user = reg
        .admin_get(&format!("/api/v1/users/{}", local["id"].as_str().unwrap()))
        .await
        .json();
    assert_eq!(user["idp"]["subject"], "sub-carla");
    reg.stop().await;
}

/// Login CSRF (AD-51): a callback is only finished by the browser that
/// started its sign-in (the sign-in cookie holds the state). Refused
/// callbacks take nothing, so the right browser still finishes.
#[tokio::test]
async fn a_sign_in_is_finished_only_by_the_browser_that_started_it() {
    for b in common::backends() {
        let (reg, idp) = setup(b).await;
        idp.sign_in_as(person("ana", &["registry-admins"]));
        let victim = start_login(&reg).await;
        let attacker = start_login(&reg).await;
        let cb = at_idp(&attacker.authorize).await;
        let before = idp.token_requests();
        for bind in [None, Some(victim.bind.as_str()), Some("")] {
            let r = callback(&cb, bind).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{b:?} {bind:?}");
            assert_eq!(r.headers()["x-openseat-error"], "auth.unauthorized");
            assert!(r.headers().get("set-cookie").is_none());
        }
        assert_eq!(idp.token_requests(), before, "nothing reached the IdP");
        assert!(sessions(&reg).await.is_empty());
        let r = callback(&cb, Some(&attacker.bind)).await;
        assert_eq!(r.status(), StatusCode::OK, "{b:?}");
        assert_eq!(sessions(&reg).await.len(), 1);
        reg.stop().await;
    }
}

/// First sign-in links a local user by verified email (AD-51), never by
/// an unverified one, refuses when several local users share it, and
/// refuses a subject that is another user's login.
#[tokio::test]
async fn a_local_user_is_linked_by_verified_email_only_when_unambiguous() {
    for b in common::backends() {
        let (reg, idp) = setup(b).await;
        let user = |login: &str, email: &str| {
            reg.post("/api/v1/users", json!({ "login": login, "email": email }))
        };
        let dana = user("dana", "dana@corp.example").await.json();
        user("eve", "eve@corp.example").await;
        user("fay1", "fay@corp.example").await;
        user("fay2", "fay@corp.example").await;
        user("sub-gus", "gus@other.example").await;

        // Verified email, another login: linked.
        let seq = reg.last_seq().await;
        idp.sign_in_as(IdpUser {
            login: "dana-anderson".into(),
            ..person("dana", &[])
        });
        let cookie = sign_in(&reg).await;
        let (_, me) = session_get(&reg, &cookie, "/api/v1/users/me").await;
        assert_eq!(me["principal"]["id"], dana["id"], "{b:?}");
        let events = reg.events(seq).await;
        assert_eq!(events[0]["type"], "user.linked");
        assert_eq!(events[0]["payload"]["matched_on"], "email");

        // The same email, unverified: a new user, never eve.
        idp.sign_in_as(IdpUser {
            login: "eve-idp".into(),
            email_verified: false,
            ..person("eve", &[])
        });
        let cookie = sign_in(&reg).await;
        let (_, me) = session_get(&reg, &cookie, "/api/v1/users/me").await;
        let created = reg
            .admin_get(&format!(
                "/api/v1/users/{}",
                me["principal"]["id"].as_str().unwrap()
            ))
            .await
            .json();
        assert_eq!(created["login"], "eve-idp", "{b:?}");
        assert_eq!(
            created["email"],
            Value::Null,
            "an unverified email is not kept"
        );

        // Two local users share the verified email: refused.
        let n = sessions(&reg).await.len();
        idp.sign_in_as(IdpUser {
            login: "fay-idp".into(),
            ..person("fay", &[])
        });
        assert_eq!(flow(&reg).await.status(), StatusCode::UNAUTHORIZED, "{b:?}");
        // No login claim: the subject would be the login, and it is taken.
        idp.sign_in_as(IdpUser {
            login: String::new(),
            sub: "sub-gus".into(),
            ..person("gus", &[])
        });
        assert_eq!(flow(&reg).await.status(), StatusCode::UNAUTHORIZED, "{b:?}");
        assert_eq!(sessions(&reg).await.len(), n, "no session from a refusal");
        let logins: Vec<String> = reg.admin_get("/api/v1/users?limit=100").await.json()["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["login"].as_str().unwrap().to_owned())
            .collect();
        assert!(!logins.iter().any(|l| l == "fay-idp"), "{logins:?}");
        reg.stop().await;
    }
}

/// With `create_users = false` a person with no local user is refused
/// and nothing is created; a local user still links.
#[tokio::test]
async fn without_create_users_only_local_users_sign_in() {
    let (reg, idp) = setup_with(Backend::Sqlite, "create_users = false", None).await;
    reg.post(
        "/api/v1/users",
        json!({ "login": "ivy", "email": "ivy@corp.example" }),
    )
    .await;
    let seq = reg.last_seq().await;
    idp.sign_in_as(person("hal", &["registry-admins"]));
    let r = flow(&reg).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(sessions(&reg).await.is_empty());
    assert!(reg.events(seq).await.is_empty(), "nothing written");
    idp.sign_in_as(person("ivy", &[]));
    sign_in(&reg).await;
    assert_eq!(reg.events(seq).await[0]["type"], "user.linked");
    reg.stop().await;
}

/// A sign-in left at the IdP past `login_ttl` is refused before the code
/// is exchanged; a session past `session_ttl` is the 401, never
/// anonymous.
#[tokio::test]
async fn sign_ins_and_sessions_expire() {
    for b in common::backends() {
        let clock = std::sync::Arc::new(registry_types::time::OffsetClock::at(
            registry_types::time::now_ms(),
        ));
        let (reg, idp) = setup_with(b, "", Some(clock.clone())).await;
        idp.sign_in_as(person("ana", &["registry-admins"]));
        let cookie = sign_in(&reg).await;
        let (s, _) = session_get(&reg, &cookie, "/api/v1/users/me").await;
        assert_eq!(s, StatusCode::OK);

        let l = start_login(&reg).await;
        let cb = at_idp(&l.authorize).await;
        clock.set(registry_types::time::now_ms() + 11 * 60_000);
        let before = idp.token_requests();
        let r = callback(&cb, Some(&l.bind)).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{b:?}");
        assert_eq!(idp.token_requests(), before, "refused before the exchange");

        // Eleven minutes on, the session still works; past 12 h it ends.
        let (s, _) = session_get(&reg, &cookie, "/api/v1/users/me").await;
        assert_eq!(s, StatusCode::OK);
        clock.set(registry_types::time::now_ms() + 12 * 3_600_000 + 1_000);
        for path in ["/api/v1/users/me", "/api/v1/orgs"] {
            let (s, _) = session_get(&reg, &cookie, path).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{b:?} {path}");
        }
        reg.stop().await;
    }
}

/// `Authorization` wins over the session cookie (AD-46, AD-51): the
/// request acts as the token, and only then does the Origin check stand
/// aside; a refused token is the 401 even beside a live session.
#[tokio::test]
async fn authorization_wins_over_the_session_cookie() {
    for b in common::backends() {
        let (reg, idp) = setup(b).await;
        idp.sign_in_as(person("ana", &["registry-admins"]));
        let cookie = sign_in(&reg).await;
        let both = |rb: reqwest::RequestBuilder, token: &str| {
            rb.header("cookie", format!("__Host-osr_session={cookie}"))
                .bearer_auth(token)
        };
        let r = both(
            reg.http.get(format!("{}/api/v1/users/me", reg.base)),
            &reg.token,
        )
        .send()
        .await
        .unwrap();
        let me: Value = r.json().await.unwrap();
        assert_eq!(me["principal"]["kind"], "bootstrap_admin", "{b:?}");
        assert_eq!(me["session"], Value::Null);
        // No Origin: allowed only because the token is the credential;
        // the repository is the token's doing (beta is beyond ana).
        let r = both(
            reg.http
                .post(format!("{}/api/v1/orgs/beta/repos", reg.base))
                .json(&repo("by-token")),
            &reg.token,
        )
        .send()
        .await
        .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED, "{b:?}");
        let made = reg
            .events(0)
            .await
            .into_iter()
            .rfind(|e| e["type"] == "repository.created")
            .unwrap();
        assert_eq!(made["principal"]["kind"], "bootstrap_admin");
        // A refused token beside a live session: the 401.
        let r = both(
            reg.http.get(format!("{}/api/v1/users/me", reg.base)),
            &format!("osr_{}", "A".repeat(43)),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{b:?}");
        reg.stop().await;
    }
}

/// An empty client secret file is refused at startup, naming its key.
#[tokio::test]
async fn an_empty_client_secret_is_refused_at_startup() {
    let idp = Idp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "{}\n{}",
        common::config_text(Backend::Sqlite, dir.path()).await,
        idp.config(dir.path())
    );
    std::fs::write(dir.path().join("oidc-client-secret"), " \n").unwrap();
    let c = registry_server::config::parse(&text).unwrap();
    let e = registry_server::start_with_clock(
        c,
        registry_server::app::type_registry(),
        std::sync::Arc::new(registry_types::time::SystemClock),
    )
    .await
    .err()
    .expect("refused");
    assert_eq!(e.code.as_str(), "config.invalid");
    assert_eq!(e.detail.unwrap()["key"], "auth.oidc.client_secret_file");
}

/// OQ-46 (story 2.2 review F5): by default a login claim never links a
/// local user. The login is then taken, so the sign-in is refused and
/// nothing is written; the verified email still links.
#[tokio::test]
async fn by_default_a_login_claim_never_links_a_local_user() {
    for b in common::backends() {
        let (reg, idp) = setup(b).await;
        let root = reg
            .post(
                "/api/v1/users",
                json!({ "login": "root", "email": "root@corp.example" }),
            )
            .await
            .json();
        let r = reg
            .post(
                &format!("/api/v1/users/{}/roles", root["id"].as_str().unwrap()),
                json!({ "role": "admin", "resource": "*" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());

        // Someone who chose `root` as their username at the IdP.
        let seq = reg.last_seq().await;
        idp.sign_in_as(IdpUser {
            sub: "sub-mallory".into(),
            email: "mallory@corp.example".into(),
            ..person("root", &[])
        });
        let r = flow(&reg).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{b:?}");
        assert!(r.headers().get("set-cookie").is_none());
        assert!(sessions(&reg).await.is_empty());
        assert!(reg.events(seq).await.is_empty(), "{b:?}: nothing written");
        let user = reg
            .admin_get(&format!("/api/v1/users/{}", root["id"].as_str().unwrap()))
            .await
            .json();
        assert_eq!(user["idp"], Value::Null, "{b:?}: root stays unlinked");

        // The person whose verified email it is: linked.
        idp.sign_in_as(IdpUser {
            sub: "sub-root".into(),
            login: "root.admin".into(),
            ..person("root", &[])
        });
        let cookie = sign_in(&reg).await;
        let (_, me) = session_get(&reg, &cookie, "/api/v1/users/me").await;
        assert_eq!(me["principal"]["id"], root["id"], "{b:?}");
        let linked: Vec<Value> = reg
            .events(seq)
            .await
            .into_iter()
            .filter(|e| e["type"] == "user.linked")
            .collect();
        assert_eq!(linked.len(), 1);
        assert_eq!(linked[0]["payload"]["matched_on"], "email");
        reg.stop().await;
    }
}

/// Story 2.2 review F11: a login claim is lower-cased before lookup and
/// creation and refused when it is still not a valid login; a verified
/// email matches ignoring case, and several such matches still refuse.
#[tokio::test]
async fn idp_claims_are_normalised_before_lookup_and_creation() {
    for b in common::backends() {
        let (reg, idp) = setup(b).await;
        let user = |login: &str, email: &str| {
            reg.post("/api/v1/users", json!({ "login": login, "email": email }))
        };
        let jo = user("jo", "Jo.Lee@Corp.Example").await.json();
        user("kim1", "Kim@corp.example").await;
        user("kim2", "kim@CORP.EXAMPLE").await;
        let login_of = |cookie: String| {
            let reg = &reg;
            async move {
                let (_, me) = session_get(reg, &cookie, "/api/v1/users/me").await;
                reg.admin_get(&format!(
                    "/api/v1/users/{}",
                    me["principal"]["id"].as_str().unwrap()
                ))
                .await
                .json()
            }
        };

        // A mixed-case UPN: created lower-case.
        idp.sign_in_as(IdpUser {
            login: "Hal.Smith@Corp.Example".into(),
            ..person("hal", &[])
        });
        let hal = login_of(sign_in(&reg).await).await;
        assert_eq!(hal["login"], "hal.smith@corp.example", "{b:?}");

        // The same person again, the claim in other case: the same user.
        idp.sign_in_as(IdpUser {
            login: "HAL.SMITH@CORP.EXAMPLE".into(),
            ..person("hal", &[])
        });
        assert_eq!(login_of(sign_in(&reg).await).await["id"], hal["id"]);

        // A verified email in other case links the local user.
        let seq = reg.last_seq().await;
        idp.sign_in_as(IdpUser {
            login: "jo-idp".into(),
            email: "jo.lee@corp.example".into(),
            ..person("jo", &[])
        });
        assert_eq!(login_of(sign_in(&reg).await).await["id"], jo["id"], "{b:?}");
        assert_eq!(reg.events(seq).await[0]["payload"]["matched_on"], "email");

        // Refused, nothing written: a claim that is not a valid login even
        // lower-cased, and an email two local users share ignoring case.
        let n = sessions(&reg).await.len();
        let seq = reg.last_seq().await;
        for (login, email) in [
            ("Ana Lima", "ana@corp.example"),
            ("ana/lima", "ana@corp.example"),
            ("kim-idp", "KIM@corp.example"),
        ] {
            idp.sign_in_as(IdpUser {
                login: login.into(),
                email: email.into(),
                ..person("x", &[])
            });
            let r = flow(&reg).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{b:?} {login}");
        }
        assert_eq!(sessions(&reg).await.len(), n);
        assert!(reg.events(seq).await.is_empty(), "{b:?}: nothing written");
        reg.stop().await;
    }
}

/// Story 2.2 review F9: the callback answers `200` with an uncached page
/// that continues to `return_to` from this origin (so the `SameSite=Strict`
/// cookie goes with the next navigation). `return_to` must be a path on
/// this origin and is HTML-escaped where it is written.
#[tokio::test]
async fn the_callback_page_continues_only_to_this_origin_escaped() {
    let (reg, idp) = setup(Backend::Sqlite).await;
    idp.sign_in_as(person("ana", &[]));
    for (return_to, written) in [
        ("/ui/repos?a=1&b=2", "/ui/repos?a=1&amp;b=2"),
        (
            r#"/ui/"><script>alert(1)</script>"#,
            "/ui/&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;",
        ),
        ("/ui/x'onload='alert(1)", "/ui/x&#39;onload=&#39;alert(1)"),
        ("https://evil.example/", "/ui/"),
        ("//evil.example/", "/ui/"),
        ("/\\evil.example/", "/ui/"),
        ("javascript:alert(1)", "/ui/"),
        ("ui/relative", "/ui/"),
    ] {
        let l = start_login_to(&reg, return_to).await;
        let r = callback(&at_idp(&l.authorize).await, Some(&l.bind)).await;
        let (_, page) = signed_in(r, written).await;
        assert!(!page.contains("<script"), "{return_to}: {page}");
        assert!(!page.contains("evil.example"), "{return_to}: {page}");
    }
    reg.stop().await;
}

/// Story 2.2 review F10: `/oauth/login` no longer sweeps; the scheduler's
/// housekeeping does. At `MAX_PENDING` unexpired sign-ins `/oauth/login`
/// answers `503 request.busy` and stores nothing; expired ones do not
/// count, swept or not.
#[tokio::test(flavor = "multi_thread")]
async fn pending_sign_ins_are_capped_and_swept_by_the_scheduler() {
    use std::sync::atomic::Ordering;
    for b in common::backends() {
        let (reg, _idp) = setup(b).await;
        let state = reg.state();
        let started = std::time::Instant::now();
        while state.scheduler_ticks.load(Ordering::SeqCst) < 1 {
            assert!(started.elapsed() < std::time::Duration::from_secs(10));
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let pending = || async {
            common::text_rows(&reg, "oidc_logins", &["state_hash"])
                .await
                .len()
        };
        let mut conn = common::writable_db(&reg).await;
        let fill = |n: i64, expires_at: i64| {
            format!(
                "INSERT INTO oidc_logins (state_hash, created_at, expires_at, nonce_hash, \
                 code_verifier, return_to) \
                 WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < {n}) \
                 SELECT 'fill-{expires_at}-' || i, 0, {expires_at}, 'n', 'v', '/ui/' FROM k"
            )
        };
        // An expired sign-in survives `/oauth/login`.
        sqlx::query(sqlx::AssertSqlSafe(fill(1, 1)))
            .execute(&mut conn)
            .await
            .unwrap();
        start_login(&reg).await;
        assert_eq!(pending().await, 2, "{b:?}: no sweep per request");

        // Up to the cap (one is the real sign-in above).
        let max = registry_auth::signin::MAX_PENDING;
        let far = registry_types::time::now_ms() + 3_600_000;
        sqlx::query(sqlx::AssertSqlSafe(fill(max - 1, far)))
            .execute(&mut conn)
            .await
            .unwrap();
        let r = browser()
            .get(format!("{}/oauth/login?return_to=/ui/", reg.base))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE, "{b:?}");
        assert!(r.headers().get("retry-after").is_some());
        assert!(r.headers().get("set-cookie").is_none());
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["code"], "request.busy");
        assert_eq!(body["detail"]["reason"], "pending_sign_ins");
        assert_eq!(pending().await, usize::try_from(max).unwrap() + 1);

        // Expired, not yet swept: they no longer count.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE oidc_logins SET expires_at = 1 WHERE expires_at = {far}"
        )))
        .execute(&mut conn)
        .await
        .unwrap();
        drop(conn);
        start_login(&reg).await;

        // The scheduler's housekeeping sweeps the expired ones.
        assert_eq!(
            registry_server::scheduler::housekeeping(&state, true).await,
            Ok(())
        );
        assert_eq!(pending().await, 2, "{b:?}: the two live sign-ins");
        reg.stop().await;
    }
}

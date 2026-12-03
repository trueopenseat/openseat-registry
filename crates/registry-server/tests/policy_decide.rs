//! Story 4.4 (E04 R7): a Starlark `decide(ctx)` script attached to an E03
//! policy set refines its declarative outcome — never loosens it — sees
//! only verdicts, facts and exemptions, fails closed through `fail_mode`,
//! is part of the policy revision, and declares its own policy api. On
//! SQLite and on Postgres (`REGISTRY_TEST_POSTGRES_URL`).

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, Reg, Resp, backends};
use registry_testkit::{stub_archive, stub_archive_licensed};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

/// The embedded required stub, and `osv`: an advisory registration served
/// by an external stub worker, which the policy requires.
const SCANNERS: &str = r#"
[scanners.stub]
required = true
media_types = ["application/vnd.openseat.stub.archive"]
embedded = true
egress = "none"

[scanners.osv]
required = false
media_types = ["application/vnd.openseat.stub.archive"]
egress = "metadata"
"#;

/// Holds an unlisted licence for review; denies when its context holds
/// anything but verdicts, facts and exemptions, or lacks either verdict.
const SCRIPT_A: &str = r#"policy(api = 1)

ALLOWED = ["MIT", "Apache-2.0"]

def decide(ctx):
    if sorted(ctx.keys()) != ["api", "exemptions", "facts", "verdicts"]:
        return deny
    if [v["adapter"] for v in ctx["verdicts"]] != ["osv", "stub"]:
        return deny
    if ctx["exemptions"] != []:
        return deny
    if ctx["facts"].get("licence") in ALLOWED:
        return allow
    return needs_review
"#;

/// Allows Apache-2.0 only; denies the rest.
const SCRIPT_B: &str = r#"policy(api = 1)

def decide(ctx):
    return allow if ctx["facts"].get("licence") == "Apache-2.0" else deny
"#;

async fn start(b: Backend) -> Reg {
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text_with(b, dir.path(), SCANNERS).await;
    common::start_text(b, dir, &text).await
}

fn spawn_osv(reg: &Reg) -> tokio::sync::watch::Sender<bool> {
    let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
        &reg.base, &reg.token,
    ));
    let adapter = registry_testkit::StubAdapter::new(client, "osv", "1", "osv-worker");
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(adapter.run(rx));
    tx
}

fn policy_text(extra: &str, script: &str) -> String {
    format!(
        "api = 1\nrequired_adapters = [\"osv\"]\n{extra}\n[decide]\nscript = '''\n{script}'''\n"
    )
}

async fn put_policy(reg: &Reg, token: &str, repo: &str, toml: &str) -> Resp {
    reg.send(
        reg.http
            .put(format!(
                "{}/api/v1/orgs/default/repos/{repo}/policy",
                reg.base
            ))
            .bearer_auth(token)
            .header("content-type", "application/toml")
            .body(toml.to_owned()),
    )
    .await
}

async fn repo(reg: &Reg, name: &str) {
    reg.repo(name).await;
}

async fn upload(reg: &Reg, repo: &str, name: &str, bytes: Vec<u8>) -> String {
    let r = reg.upload(repo, name, "1.0", bytes).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    r.json()["decision_id"].as_str().unwrap().to_owned()
}

/// The decision of `id` once `check` holds.
async fn wait_for(reg: &Reg, id: &str, what: &str, check: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..600 {
        let d = reg.decision(id).await;
        if check(&d) {
            return d;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{id} never {what}: {}", reg.decision(id).await);
}

/// The last event of `ty` about decision `id`.
async fn event_of(reg: &Reg, id: &str, ty: &str) -> Value {
    reg.events(0)
        .await
        .into_iter()
        .rfind(|e| e["type"] == ty && e["subject"]["id"] == id)
        .unwrap_or_else(|| panic!("no {ty} for {id}"))
}

fn digest_of(script: &str) -> String {
    format!("sha256:{}", common::sha256_hex(script.as_bytes()))
}

/// Crit 1, 2 and 4: an unlisted licence waits for review and a listed one
/// is published, both under a revision that holds the script's digest
/// (the script itself checks it sees only verdicts, facts and
/// exemptions); replacing the script re-evaluates without a scan, moves
/// only along the diagram and is audited.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_crit2_crit4_a_script_refines_and_its_digest_is_the_revision() {
    for b in backends() {
        let reg = start(b).await;
        let _osv = spawn_osv(&reg);
        repo(&reg, "lic").await;
        let a = put_policy(&reg, &reg.token, "lic", &policy_text("", SCRIPT_A)).await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.json());
        let rev_a = a.json()["effective_revision"].as_str().unwrap().to_owned();
        assert_eq!(
            a.json()["effective"]["decide"]["digest"],
            digest_of(SCRIPT_A)
        );

        let gpl = upload(
            &reg,
            "lic",
            "gplpkg",
            stub_archive_licensed("gplpkg", "1.0", "GPL-3.0"),
        )
        .await;
        let mit = upload(
            &reg,
            "lic",
            "mitpkg",
            stub_archive_licensed("mitpkg", "1.0", "MIT"),
        )
        .await;
        let apache = upload(
            &reg,
            "lic",
            "apachepkg",
            stub_archive_licensed("apachepkg", "1.0", "Apache-2.0"),
        )
        .await;
        let held = wait_for(&reg, &gpl, "held", |d| d["state"] == "awaiting_review").await;
        assert_eq!(held["policy_revision"], rev_a.as_str());
        let why = event_of(&reg, &gpl, "decision.review_requested").await;
        assert_eq!(why["payload"]["detail"]["rule"], "decide", "{why}");
        for id in [&mit, &apache] {
            let d = wait_for(&reg, id, "published", |d| d["state"] == "published").await;
            assert_eq!(d["policy_revision"], rev_a.as_str());
        }
        // The revision is reproducible: it holds the script and its digest.
        let r = reg
            .admin_get(&format!("/api/v1/policy-revisions/{rev_a}"))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(
            r.json()["normalised"]["decide"]["digest"],
            digest_of(SCRIPT_A)
        );
        assert_eq!(r.json()["normalised"]["decide"]["script"], SCRIPT_A);

        // Crit 4: script B. No new scan; re-evaluation by policy.reevaluate.
        let scans = reg.jobs("scan").await.len();
        let seq = reg.last_seq().await;
        let bset = put_policy(&reg, &reg.token, "lic", &policy_text("", SCRIPT_B)).await;
        assert_eq!(bset.status, StatusCode::OK, "{}", bset.json());
        let rev_b = bset.json()["effective_revision"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(
            rev_a, rev_b,
            "the revision changes with the script's digest"
        );
        let q = wait_for(&reg, &mit, "quarantined", |d| d["state"] == "quarantined").await;
        assert_eq!(q["reason"], "policy.denied_finding");
        assert_eq!(q["policy_revision"], rev_b.as_str());
        for (id, state) in [(&apache, "published"), (&gpl, "awaiting_review")] {
            let d = wait_for(&reg, id, "on revision B", |d| {
                d["policy_revision"] == rev_b.as_str()
            })
            .await;
            assert_eq!(d["state"], state, "{d}");
        }
        reg.wait_jobs("policy.reevaluate", |jobs| {
            !jobs.is_empty() && jobs.iter().all(|j| j["state"] == "done")
        })
        .await;
        assert_eq!(reg.jobs("scan").await.len(), scans, "no new scan jobs");
        let events = reg.events(seq).await;
        assert!(!events.iter().any(|e| e["type"] == "decision.rejected"));
        let quarantined: Vec<&Value> = events
            .iter()
            .filter(|e| e["type"] == "decision.quarantined")
            .collect();
        assert_eq!(quarantined.len(), 1, "{quarantined:?}");
        assert_eq!(quarantined[0]["payload"]["from"], "published");
        assert_eq!(quarantined[0]["payload"]["detail"]["rule"], "decide");
        let updated: Vec<&Value> = events
            .iter()
            .filter(|e| e["type"] == "policy.updated")
            .collect();
        assert_eq!(updated.len(), 1, "the change is audited");
        assert_eq!(updated[0]["principal"]["kind"], "bootstrap_admin");
        assert_eq!(updated[0]["payload"]["effective_revision"], rev_b.as_str());
        reg.stop().await;
    }
}

/// A script never loosens a declarative outcome: a deny list still denies
/// and a review glob still reviews though the script says allow.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_never_loosens_the_declarative_outcome() {
    for b in backends() {
        let reg = start(b).await;
        let _osv = spawn_osv(&reg);
        repo(&reg, "tight").await;
        let all = "policy(api = 1)\n\ndef decide(ctx):\n    return allow\n";
        let r = put_policy(
            &reg,
            &reg.token,
            "tight",
            &policy_text(
                "[deny]\npackages = [\"bad*\"]\n[review]\npackages = [\"rev*\"]\n",
                all,
            ),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let bad = upload(
            &reg,
            "tight",
            "badpkg",
            stub_archive("badpkg", "1.0", None, None),
        )
        .await;
        let rev = upload(
            &reg,
            "tight",
            "revpkg",
            stub_archive("revpkg", "1.0", None, None),
        )
        .await;
        let ok = upload(
            &reg,
            "tight",
            "okpkg",
            stub_archive("okpkg", "1.0", None, None),
        )
        .await;
        let mal = upload(
            &reg,
            "tight",
            "malpkg",
            stub_archive("malpkg", "1.0", Some("malicious"), None),
        )
        .await;
        for (id, state) in [
            (&bad, "rejected"),
            (&rev, "awaiting_review"),
            (&ok, "published"),
            (&mal, "quarantined"),
        ] {
            wait_for(&reg, id, state, |d| d["state"] == state).await;
        }
        reg.stop().await;
    }
}

/// Crit 3: a script that raises, answers an unknown value or exceeds a
/// limit never publishes; the reason names the fault, and `fail_mode`
/// decides between review and rejection. Approval is blocked while the
/// script fails.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_a_failing_script_fails_closed() {
    for b in backends() {
        let reg = start(b).await;
        let _osv = spawn_osv(&reg);
        let raises = "policy(api = 1)\n\ndef decide(ctx):\n    return ctx[\"nope\"]\n";
        let unknown = "policy(api = 1)\n\ndef decide(ctx):\n    return 42\n";
        let mut ids = Vec::new();
        let spins = "policy(api = 1)\n\ndef decide(ctx):\n    for i in range(100000000):\n        pass\n    return allow\n";
        for (name, fail_mode, script, state, code) in [
            (
                "raises",
                "review",
                raises,
                "awaiting_review",
                "ext.script_error",
            ),
            ("unknown", "reject", unknown, "rejected", "ext.bad_result"),
            // Ticks run out first on any machine; a slow one may pass the
            // wall clock instead, which also holds for review (the
            // machine's fault never rejects): either way the limit.
            (
                "spins",
                "review",
                spins,
                "awaiting_review",
                "ext.limit_exceeded",
            ),
        ] {
            repo(&reg, name).await;
            let r = put_policy(
                &reg,
                &reg.token,
                name,
                &policy_text(&format!("fail_mode = \"{fail_mode}\""), script),
            )
            .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
            let id = upload(&reg, name, "pkg", stub_archive("pkg", "1.0", None, None)).await;
            let d = wait_for(&reg, &id, state, |d| d["state"] == state).await;
            assert_eq!(d["reason"], "policy.evaluation_failed", "{d}");
            let ty = if state == "rejected" {
                "decision.rejected"
            } else {
                "decision.review_requested"
            };
            let e = event_of(&reg, &id, ty).await;
            assert_eq!(e["payload"]["detail"]["code"], code, "{e}");
            assert_eq!(e["payload"]["detail"]["rule"], "decide");
            assert!(
                e["payload"]["detail"]["problem"]
                    .as_str()
                    .unwrap()
                    .starts_with("decide"),
                "{e}"
            );
            ids.push(id);
        }
        // A reviewer in scope cannot approve past a failing script.
        let t = person(&reg, "rev", "default/raises").await;
        let id = ids[0].clone();
        let d = reg.decision(&id).await;
        let r = reg
            .send(
                reg.http
                    .post(format!("{}/api/v1/decisions/{id}/transitions", reg.base))
                    .bearer_auth(&t)
                    .json(&json!({ "transition": "approve", "revision": d["revision"] })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["code"], "policy.approval_blocked");
        assert_eq!(r.json()["detail"]["outcome"], "failed");
        assert_eq!(reg.decision(&id).await["state"], "awaiting_review");
        reg.stop().await;
    }
}

/// A user bound as package maintainer with `approve` on `repo`'s
/// packages, and a token of theirs.
async fn person(reg: &Reg, login: &str, repo: &str) -> String {
    let u = reg.post("/api/v1/users", json!({ "login": login })).await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.json());
    let id = u.json()["id"].as_str().unwrap().to_owned();
    let b = reg
        .post(
            &format!("/api/v1/users/{id}/roles"),
            json!({ "role": "package_maintainer", "resource": format!("{repo}/*") }),
        )
        .await;
    assert!(b.status.is_success(), "{}", b.json());
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": login, "owner": id, "grants": [
                { "action": "read", "resource": repo },
                { "action": "approve", "resource": format!("{repo}/*") },
            ] }),
        )
        .await;
    assert!(t.status.is_success(), "{}", t.json());
    t.json()["token"].as_str().unwrap().to_owned()
}

/// An organisation admin (not the installation's).
async fn org_admin(reg: &Reg) -> String {
    let u = reg
        .post("/api/v1/users", json!({ "login": "orgadmin" }))
        .await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.json());
    let id = u.json()["id"].as_str().unwrap().to_owned();
    let b = reg
        .post(
            &format!("/api/v1/users/{id}/roles"),
            json!({ "role": "admin", "resource": "default/*" }),
        )
        .await;
    assert!(b.status.is_success(), "{}", b.json());
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": "orgadmin", "owner": id, "grants": [
                { "action": "admin", "resource": "default/*" },
            ] }),
        )
        .await;
    assert!(t.status.is_success(), "{}", t.json());
    t.json()["token"].as_str().unwrap().to_owned()
}

/// Crit 5: a script declaring a policy api the host does not run is
/// refused at save with an `ext.*` error, and the set keeps its revision.
/// Scripts are operator-installed (OQ-45): an organisation admin may save
/// a policy set but not attach, replace or remove a script.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_api_versions_and_only_the_operator_attaches_scripts() {
    for b in backends() {
        let reg = start(b).await;
        repo(&reg, "ver").await;
        let first = put_policy(&reg, &reg.token, "ver", &policy_text("", SCRIPT_A)).await;
        assert_eq!(first.status, StatusCode::OK, "{}", first.json());
        let rev = first.json()["effective_revision"]
            .as_str()
            .unwrap()
            .to_owned();
        let seq = reg.last_seq().await;
        for api in [0, 2] {
            let script = SCRIPT_A.replace("policy(api = 1)", &format!("policy(api = {api})"));
            let r = put_policy(&reg, &reg.token, "ver", &policy_text("", &script)).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
            assert_eq!(r.json()["code"], "ext.api_unsupported");
            assert_eq!(r.json()["detail"]["api"], api);
        }
        // A script that does not load, or names another api in its table.
        for (text, field) in [
            (policy_text("", "policy(api = 1)\n"), "decide.script"),
            (
                policy_text("", "def decide(ctx):\n    return allow\n"),
                "decide.script",
            ),
            (
                format!("api = 1\n[decide]\napi = 2\nscript = '''\n{SCRIPT_B}'''\n"),
                "decide.api",
            ),
        ] {
            let r = put_policy(&reg, &reg.token, "ver", &text).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
            assert_eq!(r.json()["code"], "policy.invalid");
            assert_eq!(r.json()["detail"]["field"], field, "{}", r.json());
        }
        let now = reg.admin_get("/api/v1/orgs/default/repos/ver/policy").await;
        assert_eq!(now.json()["effective_revision"], rev.as_str());
        assert!(
            !reg.events(seq)
                .await
                .iter()
                .any(|e| e["type"] == "policy.updated"),
            "a refused save changes nothing"
        );

        // OQ-45: an organisation admin cannot change the script...
        let admin = org_admin(&reg).await;
        for text in [policy_text("", SCRIPT_B), "api = 1\n".to_owned()] {
            let r = put_policy(&reg, &admin, "ver", &text).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
            assert_eq!(r.json()["code"], "auth.forbidden");
        }
        let r = reg
            .send(
                reg.http
                    .delete(format!("{}/api/v1/orgs/default/repos/ver/policy", reg.base))
                    .bearer_auth(&admin),
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        // ...but saves the rest of the set, the script unchanged.
        let r = put_policy(
            &reg,
            &admin,
            "ver",
            &policy_text("min_age = \"1h\"", SCRIPT_A),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(
            r.json()["effective"]["decide"]["digest"],
            digest_of(SCRIPT_A)
        );
        reg.stop().await;
    }
}

//! Story 3.2 (E03 R4–R6): declarative policy sets per organisation and
//! repository that only narrow, a revision on every decision, CVE →
//! flagged, malicious → never published, the review queue with approvers
//! in scope and the two-person rule, and re-evaluation on a policy change
//! without rescans. On SQLite and on Postgres
//! (`REGISTRY_TEST_POSTGRES_URL`).

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, Reg, Resp, backends};
use registry_lifecycle::NewVerdict;
use registry_lifecycle::policy::{PolicySet, Stated, canonical_json};
use registry_testkit::{stub_archive, stub_archive_finding};
use registry_types::time::{Clock, OffsetClock};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const DAY: i64 = 86_400_000;

/// The embedded required stub, and `osv`: an advisory registration served
/// by an external stub worker under that name, which a policy can require.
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

[scanners.slow]
required = false
media_types = ["application/vnd.openseat.stub.archive"]
egress = "none"
"#;

async fn start(b: Backend) -> (Reg, Arc<OffsetClock>) {
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text_with(b, dir.path(), SCANNERS).await;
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

/// The external `osv` worker (a stub adapter under that name).
fn spawn_osv(reg: &Reg) -> tokio::sync::watch::Sender<bool> {
    let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
        &reg.base, &reg.token,
    ));
    let adapter = registry_testkit::StubAdapter::new(client, "osv", "1", "osv-worker");
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(adapter.run(rx));
    tx
}

async fn send(
    reg: &Reg,
    method: reqwest::Method,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> Resp {
    let mut rb = reg
        .http
        .request(method, format!("{}{path}", reg.base))
        .bearer_auth(token);
    if let Some(b) = body {
        rb = rb.json(&b);
    }
    reg.send(rb).await
}

async fn put_policy(reg: &Reg, path: &str, toml: &str) -> Resp {
    reg.send(
        reg.http
            .put(format!("{}{path}", reg.base))
            .bearer_auth(&reg.token)
            .header("content-type", "application/toml")
            .body(toml.to_owned()),
    )
    .await
}

async fn org_repo(reg: &Reg, org: &str, repo: &str, visibility: &str) {
    let r = reg.post("/api/v1/orgs", json!({ "name": org })).await;
    assert!(
        r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT,
        "{}",
        r.json()
    );
    let r = reg
        .post(
            &format!("/api/v1/orgs/{org}/repos"),
            json!({ "name": repo, "kind": "hosted", "repo_type": "stub", "visibility": visibility }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

async fn upload(
    reg: &Reg,
    org: &str,
    repo: &str,
    name: &str,
    version: &str,
    bytes: Vec<u8>,
) -> String {
    let r = reg
        .send(
            reg.http
                .put(format!(
                    "{}/{org}/{repo}/upload/{name}/{version}/{name}-{version}.tar.gz",
                    reg.base
                ))
                .bearer_auth(&reg.token)
                .body(bytes),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    r.json()["decision_id"].as_str().unwrap().to_owned()
}

async fn events_of(reg: &Reg, after: i64, ty: &str) -> Vec<Value> {
    reg.events(after)
        .await
        .into_iter()
        .filter(|e| e["type"] == ty)
        .collect()
}

/// The decision of `id` once `check` holds.
async fn wait_for(reg: &Reg, id: &str, what: &str, check: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..400 {
        let d = reg.decision(id).await;
        if check(&d) {
            return d;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{id} never {what}: {}", reg.decision(id).await);
}

/// A user bound to `role` on `resource`, and a token of theirs with
/// `grants`.
async fn person(
    reg: &Reg,
    login: &str,
    role: &str,
    resource: &str,
    grants: &[(&str, &str)],
) -> String {
    let u = reg.post("/api/v1/users", json!({ "login": login })).await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.json());
    let id = u.json()["id"].as_str().unwrap().to_owned();
    let b = reg
        .post(
            &format!("/api/v1/users/{id}/roles"),
            json!({ "role": role, "resource": resource }),
        )
        .await;
    assert!(b.status.is_success(), "{}", b.json());
    let grants: Vec<Value> = grants
        .iter()
        .map(|(a, r)| json!({ "action": a, "resource": r }))
        .collect();
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": login, "owner": id, "grants": grants }),
        )
        .await;
    assert!(t.status.is_success(), "{}", t.json());
    t.json()["token"].as_str().unwrap().to_owned()
}

async fn review(reg: &Reg, token: &str, id: &str, transition: &str) -> Resp {
    let d = reg.decision(id).await;
    send(
        reg,
        reqwest::Method::POST,
        &format!("/api/v1/decisions/{id}/transitions"),
        token,
        Some(json!({ "transition": transition, "revision": d["revision"] })),
    )
    .await
}

/// Crit 1 and 2: an organisation default and a narrowing repository set
/// make one effective policy whose revision is the hash of its normalised
/// form; a widening save is refused; clean, critical and young uploads
/// are published, rejected and held, each decision naming its revision
/// and verdicts.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_crit2_policies_narrow_and_every_decision_records_why() {
    for b in backends() {
        let (reg, clock) = start(b).await;
        let _osv = spawn_osv(&reg);
        org_repo(&reg, "default", "apps", "public").await;
        let seq = reg.last_seq().await;
        let org_toml =
            "api = 1\nrequired_adapters = [\"osv\"]\n[vulnerabilities]\ndeny_at = \"critical\"\n";
        let r = put_policy(&reg, "/api/v1/orgs/default/policy", org_toml).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["scope"], "org");
        assert_eq!(r.json()["revision"], 1);
        let repo_toml = "api = 1\nmin_age = \"3d\"\n";
        let r = put_policy(&reg, "/api/v1/orgs/default/repos/apps/policy", repo_toml).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let p = r.json();
        // The effective policy has both rules.
        assert_eq!(p["effective"]["required_adapters"], json!(["osv"]));
        assert_eq!(p["effective"]["vulnerabilities"]["deny_at"], "critical");
        assert_eq!(p["effective"]["min_age"], "72h");
        assert_eq!(p["required_adapters"], json!(["osv", "stub"]));
        // Its revision is the sha256 of the normalised effective set.
        let revision = p["effective_revision"].as_str().unwrap().to_owned();
        assert_eq!(
            revision,
            format!(
                "sha256:{}",
                common::sha256_hex(canonical_json(&p["effective"]).as_bytes())
            )
        );
        let want = PolicySet::org(Some(&Stated::parse(org_toml).unwrap()))
            .overlay(Some(&Stated::parse(repo_toml).unwrap()))
            .0;
        assert_eq!(revision, want.revision());
        let stored = reg
            .admin_get(&format!("/api/v1/policy-revisions/{revision}"))
            .await;
        assert_eq!(stored.status, StatusCode::OK);
        assert_eq!(stored.json()["normalised"], p["effective"]);
        // Dropping `osv` widens the default: refused, nothing saved.
        let r = put_policy(
            &reg,
            "/api/v1/orgs/default/repos/apps/policy",
            "api = 1\nrequired_adapters = []\n",
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.json()["code"], "policy.widens_default", "{}", r.json());
        assert_eq!(r.json()["detail"]["field"], "required_adapters");
        assert_eq!(r.json()["detail"]["org_value"], json!(["osv"]));
        let now = reg
            .admin_get("/api/v1/orgs/default/repos/apps/policy")
            .await;
        assert_eq!(now.json()["effective_revision"], revision.as_str());
        // Other refusals of a save.
        // A `[decide]` table is accepted since E04 story 4.4; a script
        // that does not load is refused as such (story 4.4 review G11).
        for (toml, code, field) in [
            (
                "api = 1\nrequired_adapters = [\"nope\"]",
                "policy.unknown_adapter",
                None,
            ),
            (
                "api = 1\n[decide]\nscript = \"x\"",
                "policy.invalid",
                Some("decide.script"),
            ),
            ("api = 1\nbogus = 1", "policy.invalid", Some("bogus")),
        ] {
            let r = put_policy(&reg, "/api/v1/orgs/default/repos/apps/policy", toml).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{toml}");
            assert_eq!(r.json()["code"], code, "{toml}");
            if let Some(field) = field {
                assert_eq!(r.json()["detail"]["field"], field, "{toml}: {}", r.json());
            }
        }
        // Each save is an audited event.
        let saves = events_of(&reg, seq, "policy.updated").await;
        assert_eq!(saves.len(), 2, "{saves:?}");
        assert_eq!(saves[0]["payload"]["scope"], "org");
        assert_eq!(saves[1]["payload"]["scope"], "repo");
        assert_eq!(saves[1]["principal"]["kind"], "bootstrap_admin");
        assert_eq!(saves[1]["subject"]["kind"], "policy_set");

        // Crit 2. A clean file waits out the minimum age, then publishes.
        let born = clock.now();
        let clean = upload(
            &reg,
            "default",
            "apps",
            "cleanpkg",
            "1.0",
            stub_archive("cleanpkg", "1.0", None, None),
        )
        .await;
        let critical = upload(
            &reg,
            "default",
            "apps",
            "critpkg",
            "1.0",
            stub_archive_finding("critpkg", "1.0", "vuln", "critical", "CVE-2026-0001"),
        )
        .await;
        let d = wait_for(&reg, &critical, "rejected", |d| d["state"] == "rejected").await;
        assert_eq!(d["reason"], "lifecycle.policy_denied");
        assert_eq!(d["policy_revision"], revision.as_str());
        let held = wait_for(&reg, &clean, "held", |d| d["not_before"].is_string()).await;
        assert_eq!(held["state"], "scanning");
        assert_eq!(held["waiting_for"], json!(["min_age"]));
        let adapters: Vec<&str> = held["verdicts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["adapter"].as_str().unwrap())
            .collect();
        assert!(
            adapters.contains(&"osv") && adapters.contains(&"stub"),
            "{held}"
        );
        clock.set(born + 3 * DAY + 60_000);
        let published = wait_for(&reg, &clean, "published", |d| d["state"] == "published").await;
        assert_eq!(published["policy_revision"], revision.as_str());
        assert_eq!(published["verdicts"].as_array().unwrap().len(), 2);
        // A file younger than 3 days is not published.
        let young = upload(
            &reg,
            "default",
            "apps",
            "youngpkg",
            "1.0",
            stub_archive("youngpkg", "1.0", None, None),
        )
        .await;
        let y = wait_for(&reg, &young, "held", |d| d["not_before"].is_string()).await;
        assert_eq!(y["state"], "scanning");
        assert_eq!(y["policy_revision"], revision.as_str());
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(reg.decision(&young).await["state"], "scanning");
        assert_eq!(
            reg.get("/default/apps/files/youngpkg/1.0/youngpkg-1.0.tar.gz")
                .await
                .status,
            StatusCode::NOT_FOUND
        );
        // Each decision event names the revision it was made under, and the
        // rejection names the rule and finding.
        let rejected = events_of(&reg, seq, "decision.rejected").await;
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0]["payload"]["policy_revision"], revision.as_str());
        assert_eq!(
            rejected[0]["payload"]["detail"]["rule"],
            "vulnerabilities.deny_at"
        );
        assert_eq!(
            rejected[0]["payload"]["detail"]["findings"],
            json!(["CVE-2026-0001"])
        );
        let pubs = events_of(&reg, seq, "decision.published").await;
        assert_eq!(pubs.len(), 1);
        assert_eq!(pubs[0]["payload"]["policy_revision"], revision.as_str());
        reg.stop().await;
    }
}

/// Crit 3 and 4: under the default rules a new CVE on a published file
/// flags it (membership unchanged, `decision.flagged`, in the admin
/// notification feed); a malicious upload is never published.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_crit4_a_cve_flags_and_malicious_never_publishes() {
    for b in backends() {
        let (reg, _clock) = start(b).await;
        org_repo(&reg, "default", "apps", "public").await;
        let (id, digest) = reg.publish("apps", "libpkg", "1.0").await;
        let path = "/default/apps/files/libpkg/1.0/libpkg-1.0.tar.gz";
        assert_eq!(reg.get(path).await.status, StatusCode::OK);
        let seq = reg.last_seq().await;
        // A rescan's verdict adds a non-malicious CVE.
        reg.state()
            .lifecycle()
            .record_verdict(
                None,
                NewVerdict {
                    digest: digest.parse().unwrap(),
                    adapter: "stub".into(),
                    adapter_version: "1".into(),
                    db_epoch: "rescan-2".into(),
                    status: "completed".into(),
                    verdict: "findings".into(),
                    envelope: json!({ "findings": [
                        { "id": "CVE-2026-1111", "aliases": ["GHSA-x"], "kind": "vuln", "severity": "high" }
                    ] }),
                },
            )
            .await
            .unwrap();
        let d = reg.decision(&id).await;
        assert_eq!(d["state"], "published");
        assert_eq!(d["flagged"], true);
        assert_eq!(d["flags"][0]["id"], "CVE-2026-1111");
        assert_eq!(reg.get(path).await.status, StatusCode::OK, "still served");
        let flagged = events_of(&reg, seq, "decision.flagged").await;
        assert_eq!(flagged.len(), 1);
        assert_eq!(flagged[0]["payload"]["added"], json!(["CVE-2026-1111"]));
        assert_eq!(flagged[0]["payload"]["findings"][0]["severity"], "high");
        let all = reg.events(seq).await;
        assert!(
            !all.iter()
                .any(|e| e["type"].as_str().unwrap().starts_with("membership.")),
            "membership unchanged: {all:?}"
        );
        assert!(!all.iter().any(|e| e["type"] == "decision.quarantined"));
        // The admin notification feed shows it.
        let feed = reg
            .admin_get(&format!("/api/v1/notifications?after={seq}"))
            .await;
        assert_eq!(feed.status, StatusCode::OK);
        let items = feed.json()["items"].as_array().cloned().unwrap();
        assert!(
            items
                .iter()
                .any(|e| e["type"] == "decision.flagged" && e["subject"]["id"] == id.as_str()),
            "{items:?}"
        );
        // Unauthenticated callers get no feed.
        assert_eq!(
            reg.get("/api/v1/notifications").await.status,
            StatusCode::UNAUTHORIZED
        );
        // A newer verdict withdraws the CVE: the flag goes, with
        // `decision.unflagged` in the feed (review R62, G3).
        let seq_flag = reg.last_seq().await;
        reg.state()
            .lifecycle()
            .record_verdict(
                None,
                NewVerdict {
                    digest: digest.parse().unwrap(),
                    adapter: "stub".into(),
                    adapter_version: "1".into(),
                    db_epoch: "rescan-3".into(),
                    status: "completed".into(),
                    verdict: "clean".into(),
                    envelope: json!({ "findings": [] }),
                },
            )
            .await
            .unwrap();
        let d = reg.decision(&id).await;
        assert_eq!(d["state"], "published");
        assert_eq!(d["flagged"], false);
        assert_eq!(d["flags"], json!([]));
        let unflagged = events_of(&reg, seq_flag, "decision.unflagged").await;
        assert_eq!(unflagged.len(), 1, "{unflagged:?}");
        assert_eq!(unflagged[0]["payload"]["decision_id"], id.as_str());
        let feed = reg
            .admin_get(&format!("/api/v1/notifications?after={seq_flag}"))
            .await;
        assert!(
            feed.json()["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["type"] == "decision.unflagged"),
            "{}",
            feed.json()
        );

        // Crit 4: a malicious upload is never published.
        let seq = reg.last_seq().await;
        let bad = upload(
            &reg,
            "default",
            "apps",
            "evilpkg",
            "1.0",
            stub_archive("evilpkg", "1.0", Some("malicious"), None),
        )
        .await;
        let d = wait_for(&reg, &bad, "quarantined", |d| d["state"] == "quarantined").await;
        assert_eq!(d["reason"], "policy.malicious");
        let q = events_of(&reg, seq, "decision.quarantined").await;
        assert_eq!(q[0]["payload"]["detail"]["findings"][0]["id"], "STUB-MAL-1");
        assert!(events_of(&reg, seq, "decision.published").await.is_empty());
        assert_eq!(
            reg.get("/default/apps/files/evilpkg/1.0/evilpkg-1.0.tar.gz")
                .await
                .json()["code"],
            "artifact.quarantined"
        );
        reg.stop().await;
    }
}

/// Crit 5, 6 and 7: a review scope holds `acme*` files for an approver in
/// scope; an out-of-scope approver is refused; approval never stands in
/// for scanning; two-person needs two distinct people.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_crit6_crit7_reviewers_in_scope_approve_what_policy_holds() {
    for b in backends() {
        let (reg, _clock) = start(b).await;
        org_repo(&reg, "acme", "internal", "private").await;
        let r = put_policy(
            &reg,
            "/api/v1/orgs/acme/repos/internal/policy",
            "api = 1\n[review]\npackages = [\"acme*\"]\n",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let maint = person(
            &reg,
            "maint",
            "package_maintainer",
            "acme/internal/acme*",
            &[
                ("read", "acme/internal"),
                ("approve", "acme/internal/acme*"),
            ],
        )
        .await;
        let beta = person(
            &reg,
            "beta",
            "package_maintainer",
            "acme/internal/beta*",
            &[
                ("read", "acme/internal"),
                ("approve", "acme/internal/beta*"),
            ],
        )
        .await;
        let seq = reg.last_seq().await;
        let id = upload(
            &reg,
            "acme",
            "internal",
            "acmeutils",
            "1.2.0",
            stub_archive("acmeutils", "1.2.0", None, None),
        )
        .await;
        let d = wait_for(&reg, &id, "awaiting review", |d| {
            d["state"] == "awaiting_review"
        })
        .await;
        assert_eq!(d["waiting_for"], json!(["review"]));
        // Listed in the review queue of the approver in scope only.
        let q = send(
            &reg,
            reqwest::Method::GET,
            "/api/v1/review-queue",
            &maint,
            None,
        )
        .await;
        assert_eq!(q.status, StatusCode::OK);
        let items = q.json()["items"].as_array().cloned().unwrap();
        let ids: Vec<&str> = items.iter().map(|d| d["id"].as_str().unwrap()).collect();
        assert_eq!(ids, [id.as_str()]);
        let q = send(
            &reg,
            reqwest::Method::GET,
            "/api/v1/review-queue",
            &beta,
            None,
        )
        .await;
        assert_eq!(q.json()["items"], json!([]));
        // Downloads answer 403 artifact.awaiting_review.
        let path = "/acme/internal/files/acmeutils/1.2.0/acmeutils-1.2.0.tar.gz";
        let r = send(&reg, reqwest::Method::GET, path, &maint, None).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(
            r.header("x-openseat-error"),
            Some("artifact.awaiting_review")
        );
        // The beta* approver is refused, and nothing changes.
        let r = review(&reg, &beta, &id, "approve").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(r.json()["code"], "auth.forbidden");
        assert_eq!(reg.decision(&id).await["revision"], d["revision"]);
        // The acme* maintainer's approval publishes it.
        let r = review(&reg, &maint, &id, "approve").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], "published");
        assert_eq!(
            send(&reg, reqwest::Method::GET, path, &maint, None)
                .await
                .status,
            StatusCode::OK
        );
        // A rejection is audited with its approver too.
        let other = upload(
            &reg,
            "acme",
            "internal",
            "acmetools",
            "1.0",
            stub_archive("acmetools", "1.0", None, None),
        )
        .await;
        wait_for(&reg, &other, "awaiting review", |d| {
            d["state"] == "awaiting_review"
        })
        .await;
        let r = review(&reg, &maint, &other, "review_reject").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], "rejected");
        let recorded = events_of(&reg, seq, "decision.approval_recorded").await;
        assert_eq!(recorded.len(), 2, "{recorded:?}");
        assert_eq!(recorded[0]["payload"]["action"], "approve");
        assert_eq!(recorded[1]["payload"]["action"], "reject");
        for e in &recorded {
            assert_eq!(e["principal"]["kind"], "user");
        }
        let maint_id = recorded[0]["principal"]["id"].clone();
        let published = events_of(&reg, seq, "decision.published").await;
        assert_eq!(
            published[0]["principal"]["id"], maint_id,
            "the approver is on the publish"
        );
        let approvals = reg.decision(&id).await["approvals"].clone();
        assert_eq!(approvals[0]["principal"]["id"], maint_id);
        // The rejection names its approver too (review R70, G11).
        assert_eq!(recorded[1]["principal"]["id"], maint_id);
        let rejected = events_of(&reg, seq, "decision.rejected").await;
        let rejected: Vec<&Value> = rejected
            .iter()
            .filter(|e| e["subject"]["id"] == other.as_str())
            .collect();
        assert_eq!(rejected.len(), 1);
        assert_eq!(rejected[0]["principal"]["kind"], "user");
        assert_eq!(rejected[0]["principal"]["id"], maint_id);
        let rejections = reg.decision(&other).await["approvals"].clone();
        assert_eq!(rejections[0]["action"], "reject");
        assert_eq!(rejections[0]["principal"]["id"], maint_id);

        // Crit 6: approval never replaces scanning.
        let slow = upload(
            &reg,
            "acme",
            "internal",
            "acmeslow",
            "1.0",
            stub_archive("acmeslow", "1.0", None, Some(4_000)),
        )
        .await;
        let s = reg.decision(&slow).await;
        assert_eq!(s["state"], "scanning");
        let r = review(&reg, &maint, &slow, "approve").await;
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert_eq!(r.json()["code"], "lifecycle.invalid_transition");
        assert_eq!(
            reg.decision(&slow).await["revision"],
            s["revision"],
            "nothing changes"
        );
        // A required verdict missing: the policy now requires `slow`, an
        // adapter with no worker.
        let waiting = upload(
            &reg,
            "acme",
            "internal",
            "acmewait",
            "1.0",
            stub_archive("acmewait", "1.0", None, None),
        )
        .await;
        wait_for(&reg, &waiting, "awaiting review", |d| {
            d["state"] == "awaiting_review"
        })
        .await;
        let r = put_policy(
            &reg,
            "/api/v1/orgs/acme/repos/internal/policy",
            "api = 1\nrequired_adapters = [\"slow\"]\n[review]\npackages = [\"acme*\"]\n",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let rev = r.json()["effective_revision"].clone();
        let before = wait_for(&reg, &waiting, "re-evaluated", |d| {
            d["policy_revision"] == rev
        })
        .await;
        assert_eq!(before["state"], "awaiting_review");
        let r = review(&reg, &maint, &waiting, "approve").await;
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert_eq!(r.json()["code"], "lifecycle.invalid_transition");
        let after = reg.decision(&waiting).await;
        assert_eq!(after["state"], "awaiting_review");
        assert_eq!(after["revision"], before["revision"], "nothing changes");

        // Crit 7: the two-person rule.
        org_repo(&reg, "acme", "pair", "private").await;
        let r = put_policy(
            &reg,
            "/api/v1/orgs/acme/repos/pair/policy",
            "api = 1\n[review]\npackages = [\"acme*\"]\ntwo_person = true\n",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let first = person(
            &reg,
            "first",
            "package_maintainer",
            "acme/pair/acme*",
            &[("read", "acme/pair"), ("approve", "acme/pair/acme*")],
        )
        .await;
        let second = person(
            &reg,
            "second",
            "package_maintainer",
            "acme/pair/acme*",
            &[("read", "acme/pair"), ("approve", "acme/pair/acme*")],
        )
        .await;
        let id = upload(
            &reg,
            "acme",
            "pair",
            "acmepair",
            "1.0",
            stub_archive("acmepair", "1.0", None, None),
        )
        .await;
        wait_for(&reg, &id, "awaiting review", |d| {
            d["state"] == "awaiting_review"
        })
        .await;
        for _ in 0..2 {
            let r = review(&reg, &first, &id, "approve").await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
            assert_eq!(
                r.json()["state"],
                "awaiting_review",
                "one person is not two"
            );
        }
        assert_eq!(
            reg.decision(&id).await["approvals"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let r = review(&reg, &second, &id, "approve").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], "published");
        assert_eq!(
            reg.decision(&id).await["approvals"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        reg.stop().await;
    }
}

/// Crit 8: a policy change re-evaluates published, awaiting-review and
/// quarantined decisions without rescans: the published file the new
/// revision denies is quarantined (never rejected), and every decision
/// records revision B.
#[tokio::test(flavor = "multi_thread")]
async fn crit8_a_policy_change_reevaluates_without_rescanning() {
    for b in backends() {
        let (reg, _clock) = start(b).await;
        org_repo(&reg, "default", "evolve", "public").await;
        let a = put_policy(
            &reg,
            "/api/v1/orgs/default/repos/evolve/policy",
            "api = 1\n[review]\npackages = [\"rev*\"]\n",
        )
        .await;
        assert_eq!(a.status, StatusCode::OK, "{}", a.json());
        let rev_a = a.json()["effective_revision"].as_str().unwrap().to_owned();
        let clean = upload(
            &reg,
            "default",
            "evolve",
            "cleanpkg",
            "1.0",
            stub_archive("cleanpkg", "1.0", None, None),
        )
        .await;
        let vuln = upload(
            &reg,
            "default",
            "evolve",
            "vulnpkg",
            "1.0",
            stub_archive_finding("vulnpkg", "1.0", "vuln", "high", "CVE-2026-2222"),
        )
        .await;
        let held = upload(
            &reg,
            "default",
            "evolve",
            "revpkg",
            "1.0",
            stub_archive("revpkg", "1.0", None, None),
        )
        .await;
        let bad = upload(
            &reg,
            "default",
            "evolve",
            "badpkg",
            "1.0",
            stub_archive("badpkg", "1.0", Some("malicious"), None),
        )
        .await;
        for (id, state) in [
            (&clean, "published"),
            (&vuln, "published"),
            (&held, "awaiting_review"),
            (&bad, "quarantined"),
        ] {
            let d = wait_for(&reg, id, state, |d| d["state"] == state).await;
            assert_eq!(d["policy_revision"], rev_a.as_str());
        }
        assert_eq!(reg.decision(&vuln).await["flagged"], true);
        let scans = reg.jobs("scan").await.len();
        let seq = reg.last_seq().await;
        let b_rev = put_policy(
            &reg,
            "/api/v1/orgs/default/repos/evolve/policy",
            "api = 1\n[review]\npackages = [\"rev*\"]\n[deny]\nfindings = [\"CVE-2026-2222\"]\n",
        )
        .await;
        assert_eq!(b_rev.status, StatusCode::OK, "{}", b_rev.json());
        let rev_b = b_rev.json()["effective_revision"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(rev_a, rev_b);
        let q = wait_for(&reg, &vuln, "quarantined", |d| d["state"] == "quarantined").await;
        assert_eq!(q["reason"], "policy.denied_finding");
        assert_eq!(q["policy_revision"], rev_b.as_str());
        for (id, state) in [
            (&clean, "published"),
            (&held, "awaiting_review"),
            (&bad, "quarantined"),
        ] {
            let d = wait_for(&reg, id, "on revision B", |d| {
                d["policy_revision"] == rev_b.as_str()
            })
            .await;
            assert_eq!(d["state"], state, "{d}");
        }
        // The re-evaluation ran as a policy.reevaluate job, with no scan.
        // The job writes each decision in its own commit and is marked
        // done only after its handler returns, so decisions on B can be
        // seen while the job is still leased: wait for it to finish.
        let mut jobs = Vec::new();
        for _ in 0..400 {
            jobs = reg.jobs("policy.reevaluate").await;
            if !jobs.is_empty() && jobs.iter().all(|j| j["state"] == "done") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !jobs.is_empty() && jobs.iter().all(|j| j["state"] == "done"),
            "{jobs:?}"
        );
        assert_eq!(reg.jobs("scan").await.len(), scans, "no new scan jobs");
        // Moves only along the diagram: published → quarantined, never
        // rejected; each decision re-evaluated to B first.
        let events = reg.events(seq).await;
        assert!(!events.iter().any(|e| e["type"] == "decision.rejected"));
        let quarantined: Vec<&Value> = events
            .iter()
            .filter(|e| e["type"] == "decision.quarantined")
            .collect();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(quarantined[0]["payload"]["from"], "published");
        assert_eq!(quarantined[0]["payload"]["policy_revision"], rev_b.as_str());
        assert_eq!(
            quarantined[0]["payload"]["detail"]["findings"],
            json!(["CVE-2026-2222"])
        );
        let reevaluated: Vec<&Value> = events
            .iter()
            .filter(|e| e["type"] == "decision.reevaluated")
            .collect();
        assert_eq!(reevaluated.len(), 4, "{reevaluated:?}");
        for e in &reevaluated {
            assert_eq!(e["payload"]["previous_revision"], rev_a.as_str());
            assert_eq!(e["payload"]["policy_revision"], rev_b.as_str());
        }
        let first_q = events
            .iter()
            .position(|e| e["type"] == "decision.quarantined")
            .unwrap();
        let its_reeval = events
            .iter()
            .position(|e| {
                e["type"] == "decision.reevaluated" && e["subject"]["id"] == vuln.as_str()
            })
            .unwrap();
        assert!(its_reeval < first_q, "decision.reevaluated comes first");
        assert_eq!(
            reg.get("/default/evolve/files/vulnpkg/1.0/vulnpkg-1.0.tar.gz")
                .await
                .json()["code"],
            "artifact.quarantined"
        );

        // Review R61 (G2): revision C drops the denial. The policy
        // quarantine clears (membership reopened); an admin quarantine of
        // a clean file and the malicious one stay.
        let r = reg.transition(&clean, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["reason"], "lifecycle.admin_quarantine");
        let c_rev = put_policy(
            &reg,
            "/api/v1/orgs/default/repos/evolve/policy",
            "api = 1\n[review]\npackages = [\"rev*\"]\n[vulnerabilities]\nflag_at = \"low\"\n",
        )
        .await;
        assert_eq!(c_rev.status, StatusCode::OK, "{}", c_rev.json());
        let rev_c = c_rev.json()["effective_revision"]
            .as_str()
            .unwrap()
            .to_owned();
        let cleared = wait_for(&reg, &vuln, "cleared", |d| d["state"] == "published").await;
        assert_eq!(cleared["policy_revision"], rev_c.as_str());
        assert_eq!(cleared["flagged"], true, "still flagged");
        assert_eq!(
            reg.get("/default/evolve/files/vulnpkg/1.0/vulnpkg-1.0.tar.gz")
                .await
                .status,
            StatusCode::OK
        );
        for (id, reason) in [
            (&clean, "lifecycle.admin_quarantine"),
            (&bad, "policy.malicious"),
        ] {
            let d = wait_for(&reg, id, "on revision C", |d| {
                d["policy_revision"] == rev_c.as_str()
            })
            .await;
            assert_eq!(d["state"], "quarantined", "{d}");
            assert_eq!(d["reason"], reason, "{d}");
        }
        reg.stop().await;
    }
}

/// Review R60 (G1): an approval while the policy now denies the file is
/// `policy.approval_blocked`, and nothing changes. Review R47: the queue's
/// cursor is a decision id.
#[tokio::test(flavor = "multi_thread")]
async fn an_approval_is_blocked_while_the_policy_denies() {
    for b in backends() {
        let (reg, _clock) = start(b).await;
        org_repo(&reg, "acme", "internal", "private").await;
        let held = "api = 1\n[review]\npackages = [\"acme*\"]\n";
        let r = put_policy(&reg, "/api/v1/orgs/acme/repos/internal/policy", held).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let maint = person(
            &reg,
            "maint",
            "package_maintainer",
            "acme/internal/acme*",
            &[
                ("read", "acme/internal"),
                ("approve", "acme/internal/acme*"),
            ],
        )
        .await;
        let id = upload(
            &reg,
            "acme",
            "internal",
            "acmesec",
            "1.0",
            stub_archive_finding("acmesec", "1.0", "secret", "high", "SECRET-1"),
        )
        .await;
        wait_for(&reg, &id, "awaiting review", |d| {
            d["state"] == "awaiting_review"
        })
        .await;
        let r = put_policy(
            &reg,
            "/api/v1/orgs/acme/repos/internal/policy",
            &format!("{held}[deny]\nfindings = [\"SECRET-1\"]\n"),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let rev = r.json()["effective_revision"].clone();
        let before = wait_for(&reg, &id, "re-evaluated", |d| d["policy_revision"] == rev).await;
        assert_eq!(
            before["state"], "awaiting_review",
            "review never moves by itself"
        );
        let r = review(&reg, &maint, &id, "approve").await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["code"], "policy.approval_blocked");
        assert_eq!(r.json()["detail"]["outcome"], "deny");
        assert_eq!(r.json()["detail"]["findings"], json!(["SECRET-1"]));
        let after = reg.decision(&id).await;
        assert_eq!(after["state"], "awaiting_review");
        assert_eq!(after["revision"], before["revision"], "nothing changes");
        assert_eq!(after["approvals"], json!([]));
        // The review queue pages by decision id; anything else is refused.
        let q = send(
            &reg,
            reqwest::Method::GET,
            "/api/v1/review-queue?cursor=not-an-id",
            &maint,
            None,
        )
        .await;
        assert_eq!(q.status, StatusCode::BAD_REQUEST, "{}", q.json());
        assert_eq!(q.json()["code"], "request.invalid");
        let q = send(
            &reg,
            reqwest::Method::GET,
            &format!("/api/v1/review-queue?org=acme&repo=internal&cursor={id}"),
            &maint,
            None,
        )
        .await;
        assert_eq!(q.status, StatusCode::OK, "{}", q.json());
        assert_eq!(q.json()["items"], json!([]), "after the only item");
        let q = send(
            &reg,
            reqwest::Method::GET,
            "/api/v1/review-queue?org=acme&repo=internal",
            &maint,
            None,
        )
        .await;
        assert_eq!(q.json()["items"][0]["id"], id.as_str());
        reg.stop().await;
    }
}

async fn policy_request(
    reg: &Reg,
    method: reqwest::Method,
    path: &str,
    if_match: Option<&str>,
    toml: Option<&str>,
) -> Resp {
    let mut rb = reg
        .http
        .request(method, format!("{}{path}", reg.base))
        .bearer_auth(&reg.token);
    if let Some(m) = if_match {
        rb = rb.header("if-match", m);
    }
    if let Some(t) = toml {
        rb = rb
            .header("content-type", "application/toml")
            .body(t.to_owned());
    }
    reg.send(rb).await
}

/// Review R65, R66 and R45 (G6, G7, O2): policy saves and deletes are
/// compare-and-set on `If-Match`; a delete restores the organisation's
/// effective policy and re-evaluates.
#[tokio::test(flavor = "multi_thread")]
async fn policy_saves_and_deletes_are_compare_and_set() {
    for b in backends() {
        let (reg, _clock) = start(b).await;
        org_repo(&reg, "default", "cas", "public").await;
        let path = "/api/v1/orgs/default/repos/cas/policy";
        let put = reqwest::Method::PUT;
        let del = reqwest::Method::DELETE;
        let r = policy_request(
            &reg,
            put.clone(),
            path,
            None,
            Some("api = 1\nmin_age = \"1h\"\n"),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["repo_set"]["revision"], 1);
        // A stale revision loses; a malformed one is refused.
        let r = policy_request(
            &reg,
            put.clone(),
            path,
            Some("0"),
            Some("api = 1\nmin_age = \"2h\"\n"),
        )
        .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["code"], "conflict.revision");
        let r = policy_request(
            &reg,
            put.clone(),
            path,
            Some("abc"),
            Some("api = 1\nmin_age = \"2h\"\n"),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["code"], "request.invalid");
        assert_eq!(r.json()["detail"]["field"], "If-Match");
        let now = reg.admin_get(path).await.json();
        assert_eq!(now["repo_set"]["revision"], 1, "nothing saved");
        assert_eq!(now["effective"]["min_age"], "1h");
        // The current one, quoted as an ETag, wins.
        let r = policy_request(
            &reg,
            put.clone(),
            path,
            Some("\"1\""),
            Some("api = 1\nmin_age = \"2h\"\n"),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["repo_set"]["revision"], 2);
        // A stale delete loses (O2) and removes nothing.
        let r = policy_request(&reg, del.clone(), path, Some("1"), None).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["code"], "conflict.revision");
        assert_eq!(reg.admin_get(path).await.json()["repo_set"]["revision"], 2);
        // A current delete: 204, audited, the built-in default again, and
        // the repository re-evaluated.
        let seq = reg.last_seq().await;
        let r = policy_request(&reg, del.clone(), path, Some("2"), None).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.json());
        let saved = events_of(&reg, seq, "policy.updated").await;
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0]["payload"]["deleted"], true);
        assert_eq!(saved[0]["payload"]["scope"], "repo");
        let now = reg.admin_get(path).await.json();
        assert_eq!(now["repo_set"], Value::Null);
        assert_eq!(now["effective_revision"], PolicySet::builtin().revision());
        assert!(!reg.jobs("policy.reevaluate").await.is_empty());
        let r = policy_request(&reg, del, path, None, None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.json());
        reg.stop().await;
    }
}

/// Review R64 (G5) and R17: an organisation default save re-evaluates its
/// repositories, every one of them (a set read before the write may be
/// stale), and denies a published file's finding there.
#[tokio::test(flavor = "multi_thread")]
async fn an_org_default_change_reevaluates_its_repositories() {
    for b in backends() {
        let (reg, _clock) = start(b).await;
        org_repo(&reg, "default", "apps", "public").await;
        org_repo(&reg, "default", "quiet", "public").await;
        let quiet_id = reg
            .admin_get("/api/v1/orgs/default/repos/quiet")
            .await
            .json()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let vuln = upload(
            &reg,
            "default",
            "apps",
            "vulnpkg",
            "1.0",
            stub_archive_finding("vulnpkg", "1.0", "vuln", "high", "CVE-2026-3333"),
        )
        .await;
        let d = wait_for(&reg, &vuln, "published", |d| d["state"] == "published").await;
        assert_eq!(d["flagged"], true);
        // Stating only defaults changes no effective revision; the
        // repositories are re-evaluated all the same.
        let r = put_policy(
            &reg,
            "/api/v1/orgs/default/policy",
            "api = 1\n[vulnerabilities]\ndeny_at = \"never\"\n",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(
            r.json()["effective_revision"],
            PolicySet::builtin().revision()
        );
        let jobs = reg.jobs("policy.reevaluate").await;
        assert!(
            jobs.iter()
                .any(|j| j["payload"]["repo_id"] == quiet_id.as_str()),
            "{jobs:?}"
        );
        // A denial in the default quarantines the published file.
        let seq = reg.last_seq().await;
        let r = put_policy(
            &reg,
            "/api/v1/orgs/default/policy",
            "api = 1\n[deny]\nfindings = [\"CVE-2026-3333\"]\n",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let rev = r.json()["effective_revision"].as_str().unwrap().to_owned();
        let saved = events_of(&reg, seq, "policy.updated").await;
        assert_eq!(saved[0]["payload"]["scope"], "org");
        assert_eq!(
            saved[0]["payload"]["effective_revisions"]
                .as_array()
                .unwrap()
                .len(),
            2,
            "both repositories' revisions changed"
        );
        let q = wait_for(&reg, &vuln, "quarantined", |d| d["state"] == "quarantined").await;
        assert_eq!(q["reason"], "policy.denied_finding");
        assert_eq!(q["policy_revision"], rev.as_str());
        reg.stop().await;
    }
}

/// Review R63 (G4): the first start of a story 3.2 binary moves decisions
/// made under a built-in revision to their repository's effective policy
/// (AD-65 rollout), once.
#[tokio::test(flavor = "multi_thread")]
async fn the_first_start_moves_builtin_decisions_to_the_declarative_policy() {
    use registry_store::{
        DecisionExtra, LifecycleRepo, MembershipOp, Outbox, PolicyRepo, TransitionWrite,
    };
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), SCANNERS).await;
        let reg = common::start_text(b, dir, &text).await;
        org_repo(&reg, "default", "apps", "public").await;
        let (id, _) = reg.publish("apps", "oldpkg", "1.0").await;
        // As an E02 binary left it: published under the built-in policy.
        let store = reg.state().store.clone();
        let d = store.decision(id.parse().unwrap()).await.unwrap().unwrap();
        let old = "builtin:required-clean@2";
        store
            .transition(
                &[TransitionWrite {
                    decision_id: d.id,
                    from: d.state,
                    to: d.state,
                    reason: None,
                    expected_revision: Some(d.revision),
                    membership: MembershipOp::None,
                    extra: DecisionExtra {
                        policy_revision: Some(old.to_owned()),
                        ..DecisionExtra::default()
                    },
                }],
                Outbox::new(),
                d.updated_at,
            )
            .await
            .unwrap();
        // The registry must be the only one holding the database.
        drop(store);
        assert_eq!(reg.decision(&id).await["policy_revision"], old);
        let seq = reg.last_seq().await;
        let reg = reg.restart(&text).await;
        let builtin = PolicySet::builtin().revision().to_owned();
        let moved = wait_for(&reg, &id, "re-evaluated", |d| {
            d["policy_revision"] == builtin.as_str()
        })
        .await;
        assert_eq!(moved["state"], "published");
        let reeval = events_of(&reg, seq, "decision.reevaluated").await;
        assert_eq!(reeval.len(), 1, "{reeval:?}");
        assert_eq!(reeval[0]["payload"]["previous_revision"], old);
        // Nothing is left under a built-in revision: a later start has
        // nothing to move.
        let left = reg
            .state()
            .store
            .repos_with_builtin_decisions()
            .await
            .unwrap();
        assert!(left.is_empty(), "{left:?}");
        let reg = reg.restart(&text).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            events_of(&reg, seq, "decision.reevaluated").await.len(),
            1,
            "moved once"
        );
        reg.stop().await;
    }
}

/// Review F7: a stored policy that requires an adapter the configuration
/// no longer registers stops the server from starting (it would silently
/// stop gating).
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_requiring_an_unregistered_adapter_refuses_the_start() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), SCANNERS).await;
        let reg = common::start_text(b, dir, &text).await;
        org_repo(&reg, "default", "apps", "public").await;
        let r = put_policy(
            &reg,
            "/api/v1/orgs/default/repos/apps/policy",
            "api = 1\nrequired_adapters = [\"osv\"]\n",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let without = text.replace(
            "[scanners.osv]\nrequired = false\nmedia_types = [\"application/vnd.openseat.stub.archive\"]\negress = \"metadata\"\n",
            "",
        );
        assert_ne!(without, text);
        let (code, message) = reg.restart_refused(&without).await;
        assert_eq!(code, "config.invalid", "{message}");
        assert!(message.contains("`osv`"), "{message}");
    }
}

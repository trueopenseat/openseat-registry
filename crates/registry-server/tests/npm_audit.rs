//! E08 story 8.3 (R6, R7), protocol level: npm's bulk advisory API
//! answers from the recorded OSV verdicts of the files a view lists
//! (hosted, virtual and dated), a version without one is never clean,
//! and UJ-4 runs npm-shaped: a malicious-packages feed hit quarantines a
//! published npm version on every path, its downloaders are exported and
//! the gate audit finds every served npm download backed. The OSV adapter
//! runs embedded over data and a feed this test serves; nothing reaches
//! osv.dev or GitHub. On SQLite and on Postgres
//! (`REGISTRY_TEST_POSTGRES_URL`). The real `npm audit` and `npm install`
//! runs are in `npm_clients.rs`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::npm::{self, NPM_ACCEPT, npm_error};
use common::osv::{self, Feed};
use common::{Reg, Resp, backends};
use registry_eco_npm::fixture::Pkg;
use registry_types::time::parse_utc_date;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::Duration;

const DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;
const GHSA: &str = "GHSA-35jh-r3h4-6jhm";

fn midnight() -> i64 {
    parse_utc_date(DAY).unwrap()
}

async fn virtual_npm(reg: &Reg, name: &str, members: &[&str]) {
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "virtual", "repo_type": "npm",
                    "config": { "members": members } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

/// The advisories of `name` in a bulk answer.
fn advisories<'a>(v: &'a Value, name: &str) -> Vec<&'a Value> {
    v[name]
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

fn ok(r: &Resp) -> Value {
    assert_eq!(
        r.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    r.json()
}

/// A user reading `resource` and a personal token of theirs: (user id,
/// token).
async fn reader(reg: &Reg, login: &str, resource: &str) -> (String, String) {
    let u = reg.post("/api/v1/users", json!({ "login": login })).await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.json());
    let id = u.json()["id"].as_str().unwrap().to_owned();
    let b = reg
        .post(
            &format!("/api/v1/users/{id}/roles"),
            json!({ "role": "reader", "resource": resource }),
        )
        .await;
    assert!(b.status.is_success(), "{}", b.json());
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": login, "owner": id,
                    "grants": [{ "action": "read", "resource": resource }] }),
        )
        .await;
    assert!(t.status.is_success(), "{}", t.json());
    (id, t.json()["token"].as_str().unwrap().to_owned())
}

async fn get_as(reg: &Reg, path: &str, token: &str) -> Resp {
    reg.send(
        reg.http
            .get(format!("{}{path}", reg.base))
            .bearer_auth(token),
    )
    .await
}

/// The decision once `check` holds (bounded: feed refresh, epoch,
/// fan-out and rescan run in between).
async fn wait_decision(reg: &Reg, id: &str, what: &str, check: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..1600 {
        let d = reg.decision(id).await;
        if check(&d) {
            return d;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{id} never {what}: {}", reg.decision(id).await);
}

/// Crit 1 and 2 (R6): lodash 4.17.20 has an OSV `vuln` finding (flagged,
/// still published) and 4.17.21 is clean; the bulk answer lists the
/// advisory for 4.17.20 with its id, severity, title, URL and range, and
/// nothing for 4.17.21, on the hosted, virtual and both dated paths; a
/// version without an OSV verdict here is a not-scanned `low` advisory
/// and an `npm-notice`;
/// the answer follows the repository's visibility, writes nothing, and
/// refuses bad requests npm-shaped.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_crit2_bulk_advisories_project_recorded_osv_verdicts() {
    for b in backends() {
        let db = tempfile::tempdir().unwrap();
        osv::write_entry(db.path(), "lodash.json", &osv::lodash_advisory());
        let feed = Feed::start().await;
        let (reg, clock) = osv::start(b, db.path(), &feed, midnight() + 22 * HOUR, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        npm::repo(&reg, "secret", "hosted", "private", json!({})).await;
        virtual_npm(&reg, "all", &["js"]).await;
        let vulnerable = npm::publish(&reg, "js", &Pkg::new("lodash", "4.17.20")).await;
        let fixed = npm::publish(&reg, "js", &Pkg::new("lodash", "4.17.21")).await;
        npm::publish(&reg, "secret", &Pkg::new("lodash", "4.17.20")).await;
        // Flagged is an annotation (AD-6): published, installable.
        let d = reg.decision(&vulnerable).await;
        assert_eq!(
            (d["state"].as_str(), d["flagged"].as_bool()),
            (Some("published"), Some(true)),
            "{d}"
        );
        let d = reg.decision(&fixed).await;
        assert_eq!(
            (d["state"].as_str(), d["flagged"].as_bool()),
            (Some("published"), Some(false)),
            "{d}"
        );
        let tgz = npm::tarball_path("js", &Pkg::new("lodash", "4.17.20"));
        assert_eq!(reg.get(&tgz).await.status, StatusCode::OK);
        // The day closes with both listed.
        clock.set(midnight() + DAY_MS + HOUR);
        npm::publish(&reg, "js", &Pkg::new("later", "1.0.0")).await;
        reg.wait_closed(DAY).await;

        let request = json!({ "lodash": ["4.17.20", "4.17.21"], "not-here": ["1.0.0"] });
        for base in [
            "/default/js".to_owned(),
            "/default/all".to_owned(),
            format!("/default/js@{DAY}"),
            format!("/default/all@{DAY}"),
        ] {
            let r = osv::bulk(&reg, &base, None, &request).await;
            let v = ok(&r);
            assert_eq!(r.header("cache-control"), Some("no-cache"), "{base}");
            let lodash = advisories(&v, "lodash");
            assert_eq!(lodash.len(), 1, "{base}: {v}");
            let a = lodash[0];
            assert_eq!(a["id"], GHSA, "{base}: {a}");
            assert_eq!(a["severity"], "high");
            assert_eq!(a["title"], "Command Injection in lodash");
            assert_eq!(a["url"], format!("https://osv.dev/vulnerability/{GHSA}"));
            assert_eq!(a["vulnerable_versions"], "<4.17.21 || 4.17.20");
            assert_eq!(a["aliases"], json!(["CVE-2021-23337"]));
            // Crit 2: no verdict here is never clean.
            let unknown = advisories(&v, "not-here");
            assert_eq!(unknown.len(), 1, "{base}: {v}");
            assert_eq!(unknown[0]["id"], "OPENSEAT-UNSCANNED-not-here@1.0.0");
            assert_eq!(unknown[0]["severity"], "low");
            assert_eq!(
                r.header("npm-notice"),
                Some(
                    "OpenSeat: 1 package version without an OSV verdict here, reported as not scanned: not-here@1.0.0"
                ),
                "{base}"
            );
            assert_eq!(unknown[0]["vulnerable_versions"], "1.0.0");
            assert!(
                unknown[0]["title"]
                    .as_str()
                    .unwrap()
                    .starts_with("Not scanned")
            );
        }
        // Clean alone: an empty answer (npm reads it as no advisories).
        let r = osv::bulk(&reg, "/default/js", None, &json!({ "lodash": ["4.17.21"] })).await;
        assert_eq!(ok(&r), json!({}));
        assert_eq!(r.header("npm-notice"), None);
        // A version the repository lists only on a later day is unknown
        // to the earlier day.
        let v = ok(&osv::bulk(
            &reg,
            &format!("/default/js@{DAY}"),
            None,
            &json!({ "later": ["1.0.0"] }),
        )
        .await);
        assert_eq!(
            advisories(&v, "later")[0]["id"],
            "OPENSEAT-UNSCANNED-later@1.0.0",
            "{v}"
        );
        let v = ok(&osv::bulk(&reg, "/default/js", None, &json!({ "later": ["1.0.0"] })).await);
        assert_eq!(v, json!({}), "scanned clean live");

        // A private repository: the uniform 401 first; a reader's answer
        // is kept by no shared cache.
        let r = osv::bulk(&reg, "/default/secret", None, &request).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let r = osv::bulk(&reg, "/default/secret", Some(&reg.token), &request).await;
        let v = ok(&r);
        assert_eq!(r.header("cache-control"), Some("private, no-cache"));
        assert_eq!(advisories(&v, "lodash")[0]["id"], GHSA);

        // A projection: answering writes nothing.
        reg.settle().await;
        let seq = reg.last_seq().await;
        for _ in 0..3 {
            ok(&osv::bulk(&reg, "/default/js", None, &request).await);
        }
        reg.settle().await;
        assert_eq!(reg.last_seq().await, seq, "no event written");

        // Refusals, npm-shaped.
        let url = format!("{}/default/js/-/npm/v1/security/advisories/bulk", reg.base);
        let r = reg.send(reg.http.post(&url).body("not json")).await;
        npm_error(&r, StatusCode::BAD_REQUEST, "request.invalid");
        let r = reg
            .send(
                reg.http
                    .post(&url)
                    .header("content-encoding", "br")
                    .body("{}"),
            )
            .await;
        npm_error(&r, StatusCode::BAD_REQUEST, "request.invalid");
        let r = reg
            .send(
                reg.http
                    .post(&url)
                    .header("content-encoding", "gzip")
                    .body("{}"),
            )
            .await;
        npm_error(&r, StatusCode::BAD_REQUEST, "request.invalid");
        let r = reg
            .send(reg.http.post(&url).body(vec![b' '; (4 << 20) + 1]))
            .await;
        npm_error(&r, StatusCode::PAYLOAD_TOO_LARGE, "request.too_large");
        let r = reg
            .get("/default/js/-/npm/v1/security/advisories/bulk")
            .await;
        npm_error(
            &r,
            StatusCode::METHOD_NOT_ALLOWED,
            "request.method_not_allowed",
        );
        reg.stop().await;
    }
}

/// Crit 3 and 4 (R7, UJ-4 npm-shaped): `@acme/utils` 1.0.0 published to
/// a hosted repository, reachable through a virtual and a closed dated
/// view, downloaded by two principals; the malicious-packages feed flags
/// it, and every path answers npm-shaped `403 artifact.quarantined`, the
/// dated packument still lists it, admins are notified, the downloads
/// export lists both principals with times, the gate audit finds every
/// served download backed, and the bulk answer reports the malware to a
/// project that installed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crit3_crit4_a_feed_hit_quarantines_an_npm_version_everywhere() {
    for b in backends() {
        let db = tempfile::tempdir().unwrap();
        let feed = Feed::start().await;
        let (reg, clock) = osv::start(b, db.path(), &feed, midnight() + 22 * HOUR, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        virtual_npm(&reg, "all", &["js"]).await;
        let p = Pkg::new("@acme/utils", "1.0.0");
        let id = npm::publish(&reg, "js", &p).await;
        let digest = reg.decision(&id).await["artifact"]["digest"]
            .as_str()
            .unwrap()
            .to_owned();
        clock.set(midnight() + DAY_MS + HOUR);
        npm::publish(&reg, "js", &Pkg::new("later", "1.0.0")).await;
        reg.wait_closed(DAY).await;

        let hosted_path = npm::tarball_path("js", &p);
        let virtual_path = npm::tarball_path("all", &p);
        let dated_path = npm::tarball_path(&format!("js@{DAY}"), &p);
        let dated_doc = format!("/default/js@{DAY}/@acme%2futils");
        let (alice, alice_tok) = reader(&reg, "alice", "default/js").await;
        let (bob, bob_tok) = reader(&reg, "bob", "default/all").await;
        assert_eq!(
            get_as(&reg, &hosted_path, &alice_tok).await.status,
            StatusCode::OK
        );
        assert_eq!(
            get_as(&reg, &virtual_path, &bob_tok).await.status,
            StatusCode::OK
        );
        assert_eq!(reg.get(&dated_path).await.status, StatusCode::OK);
        let v = ok(&osv::bulk(
            &reg,
            "/default/js",
            None,
            &json!({ "@acme/utils": ["1.0.0"] }),
        )
        .await);
        assert_eq!(v, json!({}), "clean before the feed hit");

        let seq = reg.last_seq().await;
        feed.list(osv::malicious("MAL-2026-8301", "@acme/utils"));
        osv::refresh_feeds(&reg).await;
        let q = wait_decision(&reg, &id, "quarantined", |d| d["state"] == "quarantined").await;
        assert_eq!(q["reason"], "policy.malicious");
        for path in [&hosted_path, &virtual_path, &dated_path] {
            let r = reg.get(path).await;
            npm_error(&r, StatusCode::FORBIDDEN, "artifact.quarantined");
        }
        // The index is history: the day still lists it.
        let doc = npm::packument(&reg, &dated_doc, NPM_ACCEPT).await;
        assert!(npm::versions(&ok(&doc)).contains(&"1.0.0".to_owned()));
        // The live packument no longer does (its only version gone, the
        // package answers 404).
        let mut gone = false;
        for _ in 0..800 {
            let r = npm::packument(&reg, "/default/js/@acme%2futils", NPM_ACCEPT).await;
            if r.status == StatusCode::NOT_FOUND
                || (r.status == StatusCode::OK && r.json()["versions"].get("1.0.0").is_none())
            {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(gone, "the live packument still lists 1.0.0");
        // Admins are notified.
        let items = reg
            .admin_get(&format!("/api/v1/notifications?after={seq}"))
            .await
            .json()["items"]
            .as_array()
            .cloned()
            .unwrap();
        assert!(
            items.iter().any(|e| e["type"] == "decision.quarantined"
                && e["digest"] == digest.as_str()
                && e["reason"] == "policy.malicious"),
            "{items:?}"
        );
        // The downloaders, with times.
        let who = reg
            .wait_json_admin(&format!("/api/v1/downloads?digest={digest}"), |v| {
                v["items"].as_array().is_some_and(|i| i.len() >= 2)
            })
            .await;
        for (user, repo) in [(&alice, "js"), (&bob, "all")] {
            let row = who["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["principal"]["id"] == user.as_str())
                .unwrap_or_else(|| panic!("{user} in {who}"));
            assert!(
                row["at"].as_str().is_some_and(|t| t.starts_with("20")),
                "{row}"
            );
            assert!(row["repo"] == repo || row["served_repo"] == repo, "{row}");
        }
        let ev = reg
            .admin_get(&format!("/api/v1/digests/{digest}/evidence"))
            .await;
        assert_eq!(ev.status, StatusCode::OK);
        let text = String::from_utf8_lossy(&ev.body).into_owned();
        assert!(text.contains(&alice) && text.contains(&bob));
        // Crit 4: every served npm download was backed.
        let path = format!(
            "/api/v1/gate-audit?from={}&to={}&detail=true",
            registry_types::time::rfc3339(midnight() - DAY_MS),
            registry_types::time::rfc3339(midnight() + 3 * DAY_MS)
        );
        let audit = reg
            .wait_json_admin(&path, |v| v["downloads"].as_i64().unwrap_or(0) >= 3)
            .await;
        assert_eq!(audit["unbacked_downloads"], 0, "{audit}");
        assert!(
            audit["by_basis"]["backed"].as_i64().unwrap() >= 3,
            "{audit}"
        );
        // A project that installed it is told what it holds: live (from
        // the quarantined file's verdict), virtual and dated.
        for base in [
            "/default/js".to_owned(),
            "/default/all".to_owned(),
            format!("/default/js@{DAY}"),
        ] {
            let v = ok(&osv::bulk(&reg, &base, None, &json!({ "@acme/utils": ["1.0.0"] })).await);
            let a = advisories(&v, "@acme/utils");
            assert_eq!(a.len(), 1, "{base}: {v}");
            assert_eq!(a[0]["id"], "MAL-2026-8301");
            assert_eq!(a[0]["severity"], "critical");
            assert_eq!(a[0]["vulnerable_versions"], "* || 1.0.0");
        }
        reg.stop().await;
    }
}

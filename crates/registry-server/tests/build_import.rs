//! E06 story 6.4 (R9; OQ-6; spine AD-18): R binaries imported from vetted
//! upstream sources through the full gate, on SQLite and Postgres
//! (`REGISTRY_TEST_POSTGRES_URL`), through HTTP, against fake upstreams on
//! 127.0.0.1 only (CRAN-like sources and import sources), with the
//! embedded OSV adapter over the malicious-feed fixture (`evilr`).
//!
//! - crit 1: a source is enabled only with a passed terms check (who,
//!   when, reference), refused `config.terms_check_missing` without one;
//!   every change audited.
//! - crit 2: an imported binary is staged, scanned and published (basis
//!   `verdicts`, never `derived`) before the canonical and PPM paths list
//!   and serve it, its source recorded; a binary the malicious feed flags
//!   is never listed or served; a required-adapter outage quarantines it
//!   `scanner_unavailable`; a private proxy is never imported for and no
//!   request to a source carries a body (INV-10).
//! - crit 3 and 4 (ruling F451): of a built and an imported binary of one
//!   key, the first member is listed and served, the other kept unlisted
//!   until the first leaves membership; a hold on the first leaves the
//!   key with no binary; the coverage report counts what is served, by
//!   origin; the planner builds nothing where an import serves.
//! - Ruling F452: an import is listed and served only while its source is
//!   published or yanked. Ruling F453: imports are marked in the index,
//!   and an `openseat` source's marked entries are not imported.
//! - crit 5: the release notes list each source kind's legal status, and
//!   no source ships enabled. Owner decision F456: a kind whose legal
//!   review has no recorded passing outcome can be neither enabled nor
//!   asked; the tests of the import itself set the status of their kinds
//!   ([`legal`], a test-fixtures hook), the F456 tests run on the
//!   release's own.
//! - The high-risk check: 100 fixture r-universe binaries with one
//!   tampered checksum: it is refused, never listed, and the gate audit
//!   counts every served import download as backed.

#![cfg(feature = "test-fixtures")]

mod common;

use common::Reg;
use common::backends;
use common::build::TARGET;
use common::cran_upstream::{CranUpstream, md5_hex};
use common::import_upstream::{ImportUpstream, posit_dir, r_universe_dir};
use common::sample::Sampler;
use common::sched::{self, R45, binary_path, ppm_path};
use registry_runner::fake::FakeEngine;
use registry_types::time::Clock;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// No ranked tier: a day's ranking would plan and fetch on its own.
const POLICY: &str = r#"policy = ["hosted", "on_demand"]"#;

const SOURCES: &str = "/api/v1/builds/import-sources";

async fn put_json(reg: &Reg, path: &str, body: Value) -> common::Resp {
    reg.put(
        path,
        serde_json::to_vec(&body).unwrap(),
        &[("content-type", "application/json")],
    )
    .await
}

/// Takes `status` as the legal review of r-universe and Posit in `reg`
/// (`None`: the release's own). Only a test-fixtures build can.
fn legal(reg: &Reg, status: Option<&'static str>) {
    for kind in ["r-universe", "posit-ppm"] {
        reg.state().builds.test_set_legal_review(kind, status);
    }
}

/// Saves `name` (`kind` at `url`), records a passed terms check and
/// enables it, with the third-party kinds' legal review taken as passed.
async fn enable(reg: &Reg, name: &str, kind: &str, url: &str, priority: i64) {
    legal(reg, Some("passed"));
    let path = format!("{SOURCES}/{name}");
    let r = put_json(
        reg,
        &path,
        json!({ "kind": kind, "url": url, "priority": priority }),
    )
    .await;
    assert!(r.status.is_success(), "{}", r.json());
    let r = reg
        .post(
            &format!("{path}/terms-check"),
            json!({ "outcome": "passed", "reference": format!("LEGAL-{name}"),
                    "kind": kind, "url": url }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let r = put_json(
        reg,
        &path,
        json!({ "kind": kind, "url": url, "enabled": true, "priority": priority }),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
}

/// The start of this UTC hour, for the registry's clock. Housekeeping queues
/// one import a proxy and hour, so with the clock at "now" a test running
/// over the full hour gets another run of the imports, which asks the sources
/// again. From the start of an hour only a test that moves the clock does.
fn this_hour() -> Option<i64> {
    let now = registry_types::time::now_ms();
    Some(now - now.rem_euclid(3_600_000))
}

/// Waits until no import, fetch, scan or plan job is queued, leased or
/// waiting to retry (twice in a row; bounded: 120 s).
async fn settle(reg: &Reg) {
    let until = Instant::now() + Duration::from_secs(120);
    let mut calm = 0;
    while calm < 2 {
        let mut busy = false;
        for k in [
            "build.import",
            "proxy.fetch",
            "scan",
            "build.plan",
            "build.demand",
            "proxy.seed",
            "proxy.seed_package",
        ] {
            busy |= reg
                .jobs(k)
                .await
                .iter()
                .any(|j| matches!(j["state"].as_str(), Some("queued" | "leased" | "failed")));
        }
        calm = if busy { 0 } else { calm + 1 };
        assert!(
            Instant::now() < until,
            "imports never settled: {:#?}",
            reg.jobs("build.import").await
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    reg.settle().await;
}

/// Waits (bounded: 30 s) until the hour's own `build.import` (queued by
/// housekeeping once a source is usable and a public proxy exists) has
/// run, so a test's own runs are not raced by it; then settles.
async fn hour_job_done(reg: &Reg) {
    let end = Instant::now() + Duration::from_secs(30);
    while !reg.jobs("build.import").await.iter().any(|j| {
        j["state"] == "done" && !j["idempotency_key"].as_str().unwrap_or("").contains("run")
    }) {
        assert!(
            Instant::now() < end,
            "{:#?}",
            reg.jobs("build.import").await
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    settle(reg).await;
}

/// Runs the imports now and waits until they and what they staged settle.
async fn import_now(reg: &Reg) -> i64 {
    let r = reg.post("/api/v1/builds/imports", json!({})).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
    settle(reg).await;
    r.json()["queued"].as_i64().unwrap()
}

/// Fetches the newest version of each of `names` into the proxy `repo`
/// (a seed: no client download) and waits until they are decided.
async fn fetch_sources(reg: &Reg, repo: &str, names: &[String]) {
    let packages: Vec<Value> = names.iter().map(|n| json!({ "name": n })).collect();
    let r = reg
        .post(
            &format!("/api/v1/orgs/default/repos/{repo}/seeds"),
            json!({ "packages": packages }),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
    settle(reg).await;
}

/// The import records, as the API lists them.
async fn imports(reg: &Reg, query: &str) -> Vec<Value> {
    let r = reg
        .admin_get(&format!("/api/v1/builds/imports{query}"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    r.json()["items"].as_array().cloned().unwrap_or_default()
}

/// The current decision of `package`'s file `filename` in `repo`.
async fn decision_of(reg: &Reg, repo: &str, package: &str, filename: &str) -> Option<Value> {
    reg.files(repo, package)
        .await
        .into_iter()
        .find(|d| d["artifact"]["filename"] == filename)
}

fn imported_name(package: &str, version: &str) -> String {
    format!("{TARGET}/4.5/imported/{package}_{version}.tar.gz")
}

fn bin_index(repo: &str) -> String {
    format!("/default/{repo}/bin/linux/{TARGET}/4.5/src/contrib/PACKAGES")
}

/// The events of `ty` after `seq`.
async fn events_of(reg: &Reg, after: i64, ty: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut cursor = after;
    loop {
        let page = reg.events(cursor).await;
        let Some(last) = page.last() else { return out };
        cursor = last["seq"].as_i64().unwrap();
        out.extend(page.into_iter().filter(|e| e["type"] == ty));
    }
}

/// Crit 1 (R9): an admin cannot enable a source of any kind without a
/// recorded terms check: the save is refused 409 `config.terms_check_missing`
/// naming the check. With a passed check (who, when, reference) it is
/// enabled; both changes are audit events. A failed check turns an enabled
/// source off; a non-admin is refused; bad input is refused.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_a_source_is_enabled_only_with_a_passed_terms_check() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        legal(&reg, Some("passed"));
        let seq = reg.last_seq().await;
        for (name, kind, url) in [
            ("os", "openseat", "https://other.example/acme/cran"),
            ("ru", "r-universe", "https://cran.r-universe.dev"),
            ("ppm", "posit-ppm", "https://p3m.dev/cran"),
        ] {
            let path = format!("{SOURCES}/{name}");
            let r = put_json(
                &reg,
                &path,
                json!({ "kind": kind, "url": url, "enabled": true }),
            )
            .await;
            assert_eq!(r.status, StatusCode::CONFLICT, "{kind}: {}", r.json());
            assert_eq!(r.json()["code"], "config.terms_check_missing");
            assert_eq!(r.json()["detail"]["source"], name);
            assert_eq!(r.json()["detail"]["check"], "terms");
            assert_eq!(reg.admin_get(&path).await.status, StatusCode::NOT_FOUND);
            // Saved disabled, then the check, then enabled.
            let r = put_json(&reg, &path, json!({ "kind": kind, "url": url })).await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
            assert_eq!(r.json()["enabled"], false);
            assert_eq!(r.json()["terms_check"], Value::Null);
            let r = put_json(
                &reg,
                &path,
                json!({ "kind": kind, "url": url, "enabled": true }),
            )
            .await;
            assert_eq!(r.json()["code"], "config.terms_check_missing");
            let r = reg
                .post(
                    &format!("{path}/terms-check"),
                    json!({ "outcome": "passed", "reference": "LEGAL-42 (terms of 2026-12-01)",
                            "kind": kind, "url": url }),
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
            let t = &r.json()["terms_check"];
            assert_eq!(t["outcome"], "passed");
            assert_eq!(t["reference"], "LEGAL-42 (terms of 2026-12-01)");
            assert_eq!(t["by"]["kind"], "bootstrap_admin", "{t}");
            assert!(t["at"].as_str().unwrap().ends_with('Z'), "{t}");
            let r = put_json(
                &reg,
                &path,
                json!({ "kind": kind, "url": url, "enabled": true }),
            )
            .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
            assert_eq!(r.json()["enabled"], true);
            assert_eq!(r.json()["terms_check"]["outcome"], "passed");
        }
        let saved = events_of(&reg, seq, "import_source.saved").await;
        assert_eq!(saved.len(), 6, "{saved:#?}");
        let enabled: Vec<_> = saved
            .iter()
            .filter(|e| e["payload"]["enabled"] == true)
            .collect();
        assert_eq!(enabled.len(), 3);
        assert_eq!(enabled[0]["subject"]["kind"], "import_source");
        assert_eq!(enabled[0]["payload"]["previous"]["enabled"], false);
        let checked = events_of(&reg, seq, "import_source.terms_checked").await;
        assert_eq!(checked.len(), 3);
        assert_eq!(checked[0]["payload"]["outcome"], "passed");
        assert_eq!(
            checked[0]["payload"]["reference"],
            "LEGAL-42 (terms of 2026-12-01)"
        );
        assert_eq!(
            checked[0]["payload"]["url"],
            "https://other.example/acme/cran"
        );
        assert!(checked[0]["principal"].is_object(), "{}", checked[0]);
        // A failed check turns the source off, audited as such.
        let r = reg
            .post(
                &format!("{SOURCES}/ru/terms-check"),
                json!({ "outcome": "failed", "reference": "LEGAL-43",
                        "kind": "r-universe", "url": "https://cran.r-universe.dev" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["enabled"], false);
        let checked = events_of(&reg, seq, "import_source.terms_checked").await;
        assert_eq!(checked[3]["payload"]["disabled"], true);
        let r = put_json(
            &reg,
            &format!("{SOURCES}/ru"),
            json!({ "kind": "r-universe", "url": "https://cran.r-universe.dev", "enabled": true }),
        )
        .await;
        assert_eq!(r.json()["code"], "config.terms_check_missing");
        assert_eq!(r.json()["detail"]["outcome"], "failed");
        // The list: each source and each kind's legal status.
        let list = reg.admin_get(SOURCES).await.json();
        let names: Vec<_> = list["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| (s["name"].as_str().unwrap(), s["enabled"].as_bool().unwrap()))
            .collect();
        assert_eq!(names, [("os", true), ("ppm", true), ("ru", false)]);
        // Refusals: input, unknown source, a caller without admin.
        for (body, field) in [
            (
                json!({ "kind": "cran", "url": "https://x.example" }),
                "kind",
            ),
            (
                json!({ "kind": "openseat", "url": "ftp://x.example" }),
                "url",
            ),
            (
                json!({ "kind": "openseat", "url": "https://u:p@x.example" }),
                "url",
            ),
            (
                json!({ "kind": "openseat", "url": "https://x.example", "priority": -1 }),
                "priority",
            ),
        ] {
            let r = put_json(&reg, &format!("{SOURCES}/bad"), body).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
            assert_eq!(r.json()["detail"]["field"], field);
        }
        let r = put_json(
            &reg,
            &format!("{SOURCES}/Bad_Name"),
            json!({ "kind": "openseat", "url": "https://x.example" }),
        )
        .await;
        assert_eq!(r.json()["detail"]["field"], "name");
        for (body, field) in [
            (
                json!({ "outcome": "maybe", "reference": "x", "kind": "openseat", "url": "https://x" }),
                "outcome",
            ),
            (
                json!({ "outcome": "passed", "reference": " ", "kind": "openseat", "url": "https://x" }),
                "reference",
            ),
        ] {
            let r = reg.post(&format!("{SOURCES}/os/terms-check"), body).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
            assert_eq!(r.json()["detail"]["field"], field);
        }
        let r = reg
            .post(
                &format!("{SOURCES}/nope/terms-check"),
                json!({ "outcome": "passed", "reference": "x", "kind": "openseat", "url": "https://x" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        let anon = reg.get(SOURCES).await;
        assert_eq!(anon.status, StatusCode::UNAUTHORIZED);

        // Code review 6.4 (I1): a check holds for the kind and URL it was
        // made for. Re-pointing an enabled source elsewhere is refused and
        // changes nothing; saving it re-pointed clears the check and the
        // source is saved disabled, audited as such.
        let os = format!("{SOURCES}/os");
        let seq = reg.last_seq().await;
        let r = reg.admin_get(&os).await.json();
        assert_eq!(r["terms_check"]["kind"], "openseat", "{r}");
        assert_eq!(r["terms_check"]["url"], "https://other.example/acme/cran");
        for body in [
            json!({ "kind": "r-universe", "url": "https://cran.r-universe.dev", "enabled": true }),
            json!({ "kind": "openseat", "url": "https://another.example/acme/cran", "enabled": true }),
            json!({ "kind": "posit-ppm", "url": "https://other.example/acme/cran", "enabled": true }),
        ] {
            let r = put_json(&reg, &os, body.clone()).await;
            assert_eq!(r.status, StatusCode::CONFLICT, "{body}: {}", r.json());
            assert_eq!(r.json()["code"], "config.terms_check_missing");
            assert_eq!(
                r.json()["detail"]["reason"],
                "kind_or_url_changed",
                "{}",
                r.json()
            );
        }
        let kept = reg.admin_get(&os).await.json();
        assert_eq!(
            (
                &kept["enabled"],
                &kept["url"],
                &kept["terms_check"]["outcome"]
            ),
            (
                &json!(true),
                &json!("https://other.example/acme/cran"),
                &json!("passed")
            ),
            "{kept}"
        );
        let r = put_json(
            &reg,
            &os,
            json!({ "kind": "openseat", "url": "https://another.example/acme/cran" }),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["enabled"], false);
        assert_eq!(r.json()["terms_check"], Value::Null, "cleared");
        let saved = events_of(&reg, seq, "import_source.saved").await;
        assert_eq!(saved.len(), 1, "{saved:#?}");
        assert_eq!(saved[0]["payload"]["terms_cleared"], true);
        // Follow-up review R7: the check is of the kind and URL its reviewer
        // states. The source was re-pointed after the review: refused, and
        // nothing is recorded; so is a check that does not say.
        let seq = reg.last_seq().await;
        for (kind, url) in [
            ("openseat", "https://other.example/acme/cran"),
            ("posit-ppm", "https://another.example/acme/cran"),
        ] {
            let r = reg
                .post(
                    &format!("{os}/terms-check"),
                    json!({ "outcome": "passed", "reference": "LEGAL-44", "kind": kind, "url": url }),
                )
                .await;
            assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
            assert_eq!(r.json()["code"], "conflict.revision");
            assert_eq!(
                r.json()["detail"],
                json!({ "current_revision": reg.admin_get(&os).await.json()["revision"],
                        "source": "os", "reason": "kind_or_url_changed", "kind": "openseat",
                        "url": "https://another.example/acme/cran" })
            );
        }
        let r = reg
            .post(
                &format!("{os}/terms-check"),
                json!({ "outcome": "passed", "reference": "LEGAL-44" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(reg.admin_get(&os).await.json()["terms_check"], Value::Null);
        assert!(
            events_of(&reg, seq, "import_source.terms_checked")
                .await
                .is_empty()
        );
        // A priority change keeps the check.
        let r = put_json(
            &reg,
            &format!("{SOURCES}/ppm"),
            json!({ "kind": "posit-ppm", "url": "https://p3m.dev/cran", "enabled": true, "priority": 7 }),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["terms_check"]["outcome"], "passed");
        // Code review 6.4 (I8): https only (http to a loopback host only).
        for url in ["http://mirror.example/cran", "http://10.1.2.3/cran"] {
            let r = put_json(
                &reg,
                &format!("{SOURCES}/plain"),
                json!({ "kind": "openseat", "url": url }),
            )
            .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{url}: {}", r.json());
            assert_eq!(r.json()["detail"]["field"], "url");
        }

        // Code review 6.4 (V4): an authenticated caller who is not an
        // installation admin (an organisation admin) is refused 403 on
        // every route, and nothing is audited.
        let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
        assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
        let u = reg
            .post("/api/v1/users", json!({ "login": "orgadmin" }))
            .await
            .json();
        let uid = u["id"].as_str().unwrap().to_owned();
        let r = reg
            .post(
                &format!("/api/v1/users/{uid}/roles"),
                json!({ "role": "admin", "resource": "default/*" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let t = reg
            .post(
                "/api/v1/tokens",
                json!({ "kind": "personal", "name": "orgadmin", "owner": uid,
                        "grants": [{ "action": "admin", "resource": "default/*" }] }),
            )
            .await;
        assert_eq!(t.status, StatusCode::CREATED, "{}", t.json());
        let token = t.json()["token"].as_str().unwrap().to_owned();
        let seq = reg.last_seq().await;
        let http = reqwest::Client::new();
        let url = |p: &str| format!("{}{p}", reg.base);
        let calls = [
            http.get(url(SOURCES)),
            http.get(url(&os)),
            http.put(url(&os))
                .header("content-type", "application/json")
                .body(r#"{"kind":"openseat","url":"https://x.example"}"#),
            http.post(url(&format!("{os}/terms-check")))
                .header("content-type", "application/json")
                .body(r#"{"outcome":"passed","reference":"x"}"#),
            http.post(url("/api/v1/builds/imports"))
                .header("content-type", "application/json")
                .body("{}"),
            http.get(url("/api/v1/builds/imports")),
            http.delete(url("/api/v1/builds/imports?repository=default/cran")),
        ];
        for rb in calls {
            let r = rb.bearer_auth(&token).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{:?}", r.url().path());
        }
        let after = reg.events(seq).await;
        assert!(
            !after.iter().any(|e| {
                e["type"].as_str().is_some_and(|t| {
                    t.starts_with("import_source.") || t.starts_with("binary.import")
                })
            }),
            "{after:#?}"
        );
        reg.stop().await;
    }
}

/// Crit 2 (R9): binaries offered by an r-universe and a Posit source for
/// packages a public CRAN proxy serves with none are staged, scanned and
/// decided by policy (basis `verdicts`) before the canonical and PPM paths
/// list and serve them, each import recording its source; `evilr`'s source
/// is exempted, its binary is flagged by the malicious feed and never
/// listed or served. A private proxy is never imported for, and no request
/// to a source carries a body (INV-10).
#[tokio::test(flavor = "multi_thread")]
async fn crit2_imported_binaries_pass_the_full_gate_before_they_are_listed() {
    for b in backends() {
        let up = CranUpstream::start().await;
        let mut tarballs = std::collections::HashMap::new();
        for p in ["appa", "appb", "evilr", "secretpkg"] {
            tarballs.insert(p, up.add_package(p, "1.0", ""));
        }
        let src = ImportUpstream::start().await;
        let appa = src.add_binary(&r_universe_dir("4.5"), "appa", "1.0", "4.5.1");
        let evilr = src.add_binary(&r_universe_dir("4.5"), "evilr", "1.0", "4.5.1");
        src.add_binary(&r_universe_dir("4.5"), "secretpkg", "1.0", "4.5.1");
        // Posit offers appb, and appa too: the r-universe source comes
        // first (priority), so appa is asked of it only.
        let appb = src.add_binary(&posit_dir("4.5"), "appb", "1.0", "4.5.2");
        src.add_binary(&posit_dir("4.5"), "appa", "1.0", "4.5.2");
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        // A private proxy holding a package the source offers.
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "internal", "kind": "proxy", "repo_type": "cran",
                        "visibility": "private", "config": { "upstream": { "url": up.url } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        fetch_sources(
            &reg,
            "cran",
            &["appa".into(), "appb".into(), "evilr".into()],
        )
        .await;
        fetch_sources(&reg, "internal", &["secretpkg".into()]).await;
        let evil_src = reg
            .wait_file_state("cran", "evilr", "1.0", "quarantined")
            .await;
        assert_eq!(evil_src["reason"], "policy.malicious");
        // An admin exempts the source (a false positive): it is published.
        let r = reg
            .post(
                "/api/v1/orgs/default/repos/cran/exemptions",
                json!({ "digest": evil_src["artifact"]["digest"], "finding": "MAL-2030-0001",
                        "reason": "a false positive, reviewed", "expires_in": "7d" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_file_state("cran", "evilr", "1.0", "published")
            .await;
        reg.wait_file_state("internal", "secretpkg", "1.0", "published")
            .await;
        // Nothing imported before a source is enabled.
        assert_eq!(import_now(&reg).await, 0);
        assert!(src.requests().is_empty(), "{:?}", src.requests());
        assert_eq!(
            reg.get(&binary_path("cran", "4.5", "appa", "1.0"))
                .await
                .status,
            StatusCode::NOT_FOUND
        );

        let seq = reg.last_seq().await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        enable(&reg, "ppm", "posit-ppm", &src.url, 20).await;
        // The hour's own run may have begun with `ru` alone enabled, and a
        // run asked for meanwhile leaves it the work: let it end first.
        hour_job_done(&reg).await;
        assert_eq!(import_now(&reg).await, 1, "the public proxy only");

        // appa (r-universe) and appb (Posit): published through the gate.
        for (pkg, bytes, source) in [("appa", &appa, "ru"), ("appb", &appb, "ppm")] {
            let file = imported_name(pkg, "1.0");
            let files = reg.files("cran", pkg).await;
            let d = files
                .iter()
                .find(|d| d["artifact"]["filename"] == file.as_str())
                .cloned()
                .unwrap_or_else(|| panic!("{pkg}: {files:#?}"));
            assert_eq!(d["state"], "published", "{d}");
            assert_eq!(d["publish_basis"], "verdicts", "OQ-21: never derived: {d}");
            assert_eq!(d["derived_from"], Value::Null);
            assert_eq!(d["imported_from"]["source"], source, "{d}");
            assert!(
                d["imported_from"]["url"]
                    .as_str()
                    .unwrap()
                    .starts_with(&src.url),
                "{d}"
            );
            // Staged, scanned (a verdict), then published, in that order.
            let digest = d["artifact"]["digest"].clone();
            let evs: Vec<Value> = reg
                .events(seq)
                .await
                .into_iter()
                .filter(|e| e["digest"] == digest)
                .collect();
            let at = |ty: &str| {
                evs.iter()
                    .position(|e| e["type"] == ty)
                    .unwrap_or_else(|| panic!("{pkg} {ty}: {evs:#?}"))
            };
            assert!(at("artifact.staged") < at("decision.published"), "{evs:#?}");
            // Code review 6.4 (V2): this digest's own verdict, between.
            assert!(
                at("artifact.staged") < at("verdict.recorded")
                    && at("verdict.recorded") < at("decision.published"),
                "{pkg}: {evs:#?}"
            );
            let staged = &evs[at("artifact.staged")];
            assert_eq!(staged["payload"]["source"], "import", "{staged}");
            // The canonical path and the PPM path for R's User-Agent.
            let got = reg.get(&binary_path("cran", "4.5", pkg, "1.0")).await;
            assert_eq!(got.status, StatusCode::OK, "{pkg}");
            assert_eq!(&got.body, bytes, "{pkg}: the imported bytes");
            let ppm = reg
                .get_with(&ppm_path("cran", pkg, "1.0"), &[("user-agent", R45)])
                .await;
            assert_eq!(ppm.status, StatusCode::OK);
            assert_eq!(ppm.header("x-package-type"), Some("binary"), "{pkg}");
            assert_eq!(&ppm.body, bytes);
        }
        let verdicts = events_of(&reg, seq, "verdict.recorded").await;
        assert!(
            verdicts.len() >= 3,
            "every imported file was scanned: {verdicts:#?}"
        );
        let index = reg.get(&bin_index("cran")).await;
        let text = String::from_utf8_lossy(&index.body).into_owned();
        assert!(text.contains("Package: appa\n"), "{text}");
        assert!(
            text.contains(&format!("MD5sum: {}\n", md5_hex(&appa))),
            "{text}"
        );
        assert!(
            text.contains(&format!("MD5sum: {}\n", md5_hex(&appb))),
            "{text}"
        );
        let recorded = imports(&reg, "?repository=default/cran").await;
        let by: Vec<_> = recorded
            .iter()
            .map(|i| {
                (
                    i["package"].as_str().unwrap(),
                    i["source"].as_str().unwrap(),
                    i["outcome"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            by,
            [
                ("appa", "ru", "imported"),
                ("appb", "ppm", "imported"),
                ("evilr", "ru", "imported")
            ]
        );
        assert_eq!(
            events_of(&reg, seq, "binary.imported").await.len(),
            3,
            "one event per import"
        );
        // Posit was never asked for appa: the first source had it.
        assert_eq!(
            src.hits(&format!("{}/appa_1.0.tar.gz", posit_dir("4.5"))),
            0
        );

        // evilr's binary: the exemption was its source's; the feed flags
        // the binary, which is quarantined, never listed, never served.
        let evil = decision_of(&reg, "cran", "evilr", &imported_name("evilr", "1.0"))
            .await
            .unwrap();
        assert_eq!(evil["state"], "quarantined", "{evil}");
        assert_eq!(evil["reason"], "policy.malicious");
        assert!(!text.contains("evilr"), "{text}");
        // Code review 6.4 (I4): the canonical name holds no member, and
        // the refused import is not named there (its own decision is);
        // the PPM path still serves the published source.
        let got = reg.get(&binary_path("cran", "4.5", "evilr", "1.0")).await;
        assert_eq!(got.status, StatusCode::NOT_FOUND);
        assert!(!got.body.starts_with(&[0x1f, 0x8b]), "no archive bytes");
        let ppm = reg
            .get_with(&ppm_path("cran", "evilr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(ppm.status, StatusCode::OK, "the source is served");
        assert_eq!(ppm.header("x-package-type"), Some("source"));
        assert_eq!(&ppm.body, &tarballs["evilr"]);
        // Code review 6.4 (V10): an exemption of the binary publishes it
        // with basis `exemption`, still never `derived`; then it is listed
        // and served.
        let r = reg
            .post(
                "/api/v1/orgs/default/repos/cran/exemptions",
                json!({ "digest": evil["artifact"]["digest"], "finding": "MAL-2030-0001",
                        "reason": "a false positive, reviewed", "expires_in": "7d" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let until = Instant::now() + Duration::from_secs(60);
        let evil = loop {
            let d = decision_of(&reg, "cran", "evilr", &imported_name("evilr", "1.0"))
                .await
                .unwrap();
            if d["state"] == "published" {
                break d;
            }
            assert!(Instant::now() < until, "never published: {d}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(evil["publish_basis"], "exemption", "{evil}");
        assert_eq!(evil["derived_from"], Value::Null);
        reg.settle().await;
        let got = reg.get(&binary_path("cran", "4.5", "evilr", "1.0")).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, evilr);

        // INV-10: the private proxy's package was never asked for; every
        // request to the sources was a GET without a body.
        assert_eq!(src.hits("secretpkg"), 0, "{:?}", src.requests());
        // Code review 6.4 (V9): no job, the hour's or an admin's, is ever
        // queued for the private proxy.
        let internal = repo_id(&reg, "internal").await.to_string();
        let jobs = reg.jobs("build.import").await;
        assert!(
            !jobs.iter().any(|j| j["idempotency_key"]
                .as_str()
                .unwrap_or("")
                .contains(&internal)),
            "{jobs:#?}"
        );
        assert!(
            imports(&reg, "?repository=default/internal")
                .await
                .is_empty()
        );
        for (method, path, body) in src.requests() {
            assert_eq!((method.as_str(), body), ("GET", 0), "{path}");
        }
        // Code review 6.4 (V9): no credential of any kind went out.
        for r in src.log() {
            for (k, _) in &r.headers {
                assert!(
                    !matches!(
                        k.as_str(),
                        "authorization" | "cookie" | "proxy-authorization"
                    ),
                    "{} sent {k}",
                    r.path
                );
            }
        }
        // A second run asks for nothing already imported.
        let before = src.requests().len();
        import_now(&reg).await;
        let again: Vec<_> = src.requests()[before..]
            .iter()
            .filter(|(_, p, _)| p.ends_with(".tar.gz"))
            .cloned()
            .collect();
        assert!(again.is_empty(), "{again:?}");

        // Code review 6.4 (B1): an imported binary is the registry's own;
        // serving it never waits on, or fails with, the CRAN upstream.
        up.stop();
        tokio::time::sleep(Duration::from_millis(2_100)).await;
        let got = reg.get(&binary_path("cran", "4.5", "appa", "1.0")).await;
        assert_eq!(got.status, StatusCode::OK, "with the upstream down");
        assert_eq!(got.body, appa);
        let ppm = reg
            .get_with(&ppm_path("cran", "appa", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(ppm.header("x-package-type"), Some("binary"));
        assert_eq!(ppm.body, appa);
        reg.stop().await;
    }
}

/// A worker that leases the `binscan` adapter's scans and fails every one
/// at once: the adapter is down.
fn spawn_down_adapter(reg: &Reg) -> tokio::sync::watch::Sender<bool> {
    use registry_worker_kit::{
        HttpLeaseClient, JobError, JobOutcome, JobResult, LeaseClient, LeaseRequest,
    };
    let client = HttpLeaseClient::new(&reg.base, &reg.token);
    let (tx, mut rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        while !*rx.borrow() {
            let req = LeaseRequest {
                kinds: vec!["scan".into()],
                capabilities: vec!["adapter:binscan".into()],
                max: 4,
                wait: "200ms".into(),
                worker: "down".into(),
            };
            let jobs = tokio::select! {
                j = client.lease(req) => j.unwrap_or_default(),
                _ = rx.changed() => break,
            };
            for j in jobs {
                let _ = client
                    .result(
                        &j.id,
                        JobResult {
                            fencing: j.fencing,
                            idempotency_key: j.idempotency_key.clone(),
                            outcome: JobOutcome::Failed,
                            result: None,
                            error: Some(JobError {
                                code: "adapter.unavailable".into(),
                                message: "the scanner is down".into(),
                            }),
                        },
                    )
                    .await;
            }
        }
    });
    tx
}

/// Crit 2 (INV-6): an adapter required for binaries is down; the imported
/// binary's scan fails every attempt, it is quarantined
/// `scanner_unavailable`, never listed or served.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_a_required_adapter_outage_quarantines_an_import_scanner_unavailable() {
    for b in backends() {
        let up = CranUpstream::start().await;
        let source = up.add_package("appa", "1.0", "");
        let src = ImportUpstream::start().await;
        src.add_binary(&r_universe_dir("4.5"), "appa", "1.0", "4.5.1");
        let binscan = format!(
            "\n[scanners.binscan]\nrequired = true\nmedia_types = [\"{}\"]\negress = \"none\"\n",
            sched::BIN_MT
        );
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, &binscan, this_hour()).await;
        let _down = spawn_down_adapter(&reg);
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appa".into()]).await;
        reg.wait_file_state("cran", "appa", "1.0", "published")
            .await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        import_now(&reg).await;
        let file = imported_name("appa", "1.0");
        let until = Instant::now() + Duration::from_secs(90);
        let d = loop {
            let d = decision_of(&reg, "cran", "appa", &file).await;
            if let Some(d) = d.filter(|d| d["state"] == "quarantined") {
                break d;
            }
            assert!(
                Instant::now() < until,
                "never quarantined: {:#?}",
                reg.jobs("scan").await
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(d["reason"], "lifecycle.scanner_unavailable", "{d}");
        let dead = reg.jobs("scan").await;
        assert!(
            dead.iter().any(|j| j["state"] == "dead"
                && j["idempotency_key"].as_str().unwrap().contains(":binscan:")),
            "{dead:#?}"
        );
        reg.settle().await;
        let index = reg.get(&bin_index("cran")).await;
        assert!(
            !String::from_utf8_lossy(&index.body).contains("appa"),
            "never listed"
        );
        let got = reg.get(&binary_path("cran", "4.5", "appa", "1.0")).await;
        assert_eq!(got.status, StatusCode::NOT_FOUND);
        assert!(!got.body.starts_with(&[0x1f, 0x8b]), "no archive bytes");
        // Code review 6.4 (I4, V6): the published source is still served
        // on the PPM path.
        let ppm = reg
            .get_with(&ppm_path("cran", "appa", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(ppm.status, StatusCode::OK);
        assert_eq!(ppm.header("x-package-type"), Some("source"));
        assert_eq!(ppm.body, source);
        reg.stop().await;
    }
}

/// Crit 3 and 4 (R9; ruling F451): `appr`'s on-demand build is queued,
/// then its binary is imported and served; when the build lands, the
/// import, the key's first member, stays listed and served at the
/// canonical and PPM paths with the same MD5sum, and the built one is
/// published and kept, unlisted. Once the import leaves membership (a
/// quarantine), the built one serves. `apps`, imported first, gets no
/// build when a client's demand plans it (the import saved it). The
/// coverage report counts what is served and breaks the share down by
/// origin.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_crit4_the_first_member_is_served_and_coverage_by_origin() {
    for b in backends() {
        let up = CranUpstream::start().await;
        for p in ["appr", "apps", "appq"] {
            up.add_package(p, "1.0", "");
        }
        let src = ImportUpstream::start().await;
        let imported = src.add_binary(&r_universe_dir("4.5"), "appr", "1.0", "4.5.1");
        let apps = src.add_binary(&r_universe_dir("4.5"), "apps", "1.0", "4.5.1");
        let dir = tempfile::tempdir().unwrap();
        let (ranking, packages) = (dir.path().join("ranking.csv"), dir.path().join("PACKAGES"));
        std::fs::write(
            &ranking,
            "# source: test\n# date: 2026-12-01\nappr\napps\nappq\n",
        )
        .unwrap();
        std::fs::write(
            &packages,
            "Package: appr\nVersion: 1.0\n\nPackage: apps\nVersion: 1.0\n\nPackage: appq\nVersion: 1.0\n",
        )
        .unwrap();
        let build = format!(
            "{POLICY}\ncoverage = {{ ranking = \"{}\", packages = \"{}\", top = 3 }}",
            ranking.display(),
            packages.display()
        );
        let (reg, _clock) = sched::start(b, &["4.5"], &build, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appr".into(), "apps".into(), "appq".into()]).await;
        // R falls back to appr's source: its on-demand build is queued.
        let got = reg
            .get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(got.header("x-package-type"), Some("source"));
        let jobs = sched::wait_builds(&reg, 60, |j| sched::of(j, "appr").len() == 1).await;
        assert_eq!(sched::one(&jobs, "appr")["state"], "queued");

        // The import lands first: the imported binary is served.
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        import_now(&reg).await;
        let canonical = binary_path("cran", "4.5", "appr", "1.0");
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, imported);

        // A demand for apps plans it: no build, an import serves it.
        let day = registry_types::time::utc_date(reg.state().clock.now());
        let repo = reg
            .admin_get("/api/v1/orgs/default/repos/cran")
            .await
            .json()["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let mut ob = registry_store::Outbox::new();
        ob.job(registry_store::kinds::build_demand_job(
            repo, "apps", "1.0", TARGET, "4.5", &day,
        ));
        registry_store::LifecycleRepo::write_outbox(
            &reg.state().store,
            ob,
            reg.state().clock.now(),
        )
        .await
        .unwrap();
        settle(&reg).await;
        assert!(
            sched::of(&reg.jobs("build").await, "apps").is_empty(),
            "{:#?}",
            reg.jobs("build").await
        );
        assert_eq!(
            reg.get(&binary_path("cran", "4.5", "apps", "1.0"))
                .await
                .body,
            apps
        );

        // The build lands (queued before the import): ruling F451, the
        // first member is the key's only binary. The built one is
        // published and kept, unlisted; the import stays listed and
        // served, with the same MD5sum before and after.
        let index_before =
            String::from_utf8_lossy(&reg.get(&bin_index("cran")).await.body).into_owned();
        assert!(
            index_before.contains(&format!("MD5sum: {}\n", md5_hex(&imported))),
            "{index_before}"
        );
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        assert_eq!(sched::run_one(&reg, &runner).await.as_deref(), Some("appr"));
        reg.settle().await;
        settle(&reg).await;
        let built = reg
            .files("cran", "appr")
            .await
            .into_iter()
            .find(|d| d["artifact"]["filename"] == format!("{TARGET}/4.5/appr_1.0.tar.gz"))
            .expect("the built binary");
        assert_eq!(built["state"], "published");
        assert_eq!(built["publish_basis"], "derived");
        let built_digest = {
            let kept = decision_of(&reg, "cran", "appr", &imported_name("appr", "1.0"))
                .await
                .unwrap();
            assert_eq!(kept["state"], "published", "kept: {kept}");
            built["artifact"]["digest"].as_str().unwrap().to_owned()
        };
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, imported, "the first member is served");
        let ppm = reg
            .get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(ppm.header("x-package-type"), Some("binary"));
        assert_eq!(ppm.body, imported);
        let index = String::from_utf8_lossy(&reg.get(&bin_index("cran")).await.body).into_owned();
        assert_eq!(index.matches("Package: appr\n").count(), 1, "{index}");
        assert_eq!(index, index_before, "the same listing, MD5sum included");

        // Crit 4: what is served counts, by origin (the built binary is
        // not served, so it does not count).
        let report = reg.admin_get("/api/v1/builds/coverage").await.json();
        let m = &report["targets"][0]["r_minors"][0];
        assert_eq!(m["r_minor"], "4.5", "{report}");
        assert_eq!(
            (m["covered"].as_i64(), m["packages"].as_i64()),
            (Some(2), Some(3))
        );
        assert_eq!(m["by_origin"]["built"]["covered"], 0, "{m}");
        assert_eq!(m["by_origin"]["import:ru"]["covered"], 2, "{m}");
        let share = m["by_origin"]["import:ru"]["share"].as_f64().unwrap();
        assert!((share - 2.0 / 3.0).abs() < 1e-9, "{m}");
        let md = reg
            .admin_get("/api/v1/builds/coverage?format=markdown")
            .await;
        let md = String::from_utf8_lossy(&md.body).into_owned();
        assert!(
            md.contains("R 4.5 covered by origin: built 0 (0.00 %), import:ru 2 (66.67 %)"),
            "{md}"
        );

        // The served one leaves membership (an audited quarantine): the
        // other takes over, listed and served, on both paths.
        let first = decision_of(&reg, "cran", "appr", &imported_name("appr", "1.0"))
            .await
            .unwrap();
        let r = reg
            .transition(first["id"].as_str().unwrap(), "quarantine")
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(first["id"].as_str().unwrap(), "quarantined")
            .await;
        reg.settle().await;
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::OK, "the built binary serves");
        assert_ne!(got.body, imported);
        assert_eq!(
            format!("sha256:{}", common::sha256_hex(&got.body)),
            built_digest
        );
        let index = reg
            .wait_text(&bin_index("cran"), |t| t.contains(&md5_hex(&got.body)))
            .await;
        assert_eq!(index.matches("Package: appr\n").count(), 1, "{index}");
        assert!(!index.contains(&md5_hex(&imported)), "{index}");
        let ppm = reg
            .get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(ppm.header("x-package-type"), Some("binary"));
        assert_eq!(ppm.body, got.body);
        // Code review 6.4 (V11): a quarantined import covers nothing; the
        // built one that now serves counts.
        let apps_import = decision_of(&reg, "cran", "apps", &imported_name("apps", "1.0"))
            .await
            .unwrap();
        let r = reg
            .transition(apps_import["id"].as_str().unwrap(), "quarantine")
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(apps_import["id"].as_str().unwrap(), "quarantined")
            .await;
        let report = reg.admin_get("/api/v1/builds/coverage").await.json();
        let m = &report["targets"][0]["r_minors"][0];
        assert_eq!(m["covered"], 1, "{m}");
        assert_eq!(m["by_origin"]["built"]["covered"], 1, "{m}");
        assert_eq!(
            m["by_origin"]["import:ru"]["covered"].as_i64().unwrap_or(0),
            0,
            "{m}"
        );
        reg.stop().await;
    }
}

/// Story 6.7 with ruling F451: a rebuild never replaces an import and never
/// moves the key. Behind an import it stays unlisted; in front of one it
/// keeps the built binary's place, so the import does not step in.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_keeps_the_built_binarys_place_beside_an_import() {
    use common::supersede::{digest_of, holder, rebuilt, supersede};
    use registry_lifecycle::SupersedeCause;
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("appr", "1.0", "");
        let src = ImportUpstream::start().await;
        let imported = src.add_binary(&r_universe_dir("4.5"), "appr", "1.0", "4.5.1");
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appr".into()]).await;
        reg.get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        sched::wait_builds(&reg, 60, |j| sched::of(j, "appr").len() == 1).await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        import_now(&reg).await;
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        assert_eq!(sched::run_one(&reg, &runner).await.as_deref(), Some("appr"));
        reg.settle().await;
        settle(&reg).await;
        let canonical = binary_path("cran", "4.5", "appr", "1.0");
        let name = format!("{TARGET}/4.5/appr_1.0.tar.gz");
        let source = holder(&reg, "cran", "appr", "appr_1.0.tar.gz").await;
        let source = digest_of(&reg, &source).await;
        let serves = async |bytes: &[u8], what: &str| {
            let index = reg
                .wait_text(&bin_index("cran"), |t| t.contains(&md5_hex(bytes)))
                .await;
            assert_eq!(index.matches("Package: appr\n").count(), 1, "{index}");
            let got = reg.get(&canonical).await;
            assert_eq!(got.status, StatusCode::OK, "{what}");
            assert!(got.body == bytes, "{what}");
        };
        serves(&imported, "the import is first").await;

        // An import gives its name to no rebuild.
        let import = holder(&reg, "cran", "appr", &imported_name("appr", "1.0")).await;
        let second = rebuilt(&reg, "appr", "4.5.2", source, &[]).await;
        let e = supersede(&reg, "cran", &import, &second, SupersedeCause::Image)
            .await
            .unwrap_err();
        assert_eq!(e.code.as_str(), "artifact.version_exists");

        // The import first: the rebuild takes the built one's second place.
        let built = holder(&reg, "cran", "appr", &name).await;
        let built = supersede(&reg, "cran", &built, &second, SupersedeCause::Image)
            .await
            .unwrap();
        reg.settle().await;
        serves(&imported, "a rebuild behind the import").await;

        // The import left and came back: the built one is first, and a
        // rebuild of it stays first.
        let id = import.id.to_string();
        for (t, state) in [("quarantine", "quarantined"), ("clear", "published")] {
            let r = reg.transition(&id, t).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
            reg.wait_state(&id, state).await;
        }
        reg.settle().await;
        serves(&second, "the built binary is first").await;
        let third = rebuilt(&reg, "appr", "4.5.3", source, &[]).await;
        supersede(&reg, "cran", &built, &third, SupersedeCause::Image)
            .await
            .unwrap();
        reg.settle().await;
        serves(&third, "its rebuild keeps the place").await;
        reg.stop().await;
    }
}

/// The table of the scope's section 1.5, by the planner itself: another image
/// digest and a quarantined dependency each want the built binary again.
/// While the import serves, nothing is built. The source quarantined, nothing
/// either. The built binary first, it is replaced and keeps its place; held,
/// it is replaced too, and the import never steps in.
#[tokio::test(flavor = "multi_thread")]
async fn the_planner_rebuilds_behind_no_import() {
    use common::build::{image, wait_text};
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("appd", "1.0", "");
        up.add_package("appr", "1.0", "Imports: appd\n");
        let src = ImportUpstream::start().await;
        let imported = src.add_binary(&r_universe_dir("4.5"), "appr", "1.0", "4.5.1");
        let (reg, clock, text) = sched::start_text(b, &["4.5"], POLICY, "", None).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appd".into(), "appr".into()]).await;
        reg.get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        sched::wait_builds(&reg, 60, |j| sched::of(j, "appr").len() == 1).await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        import_now(&reg).await;
        let build = async |reg: &Reg, r: &str| {
            let fake = FakeEngine::new().r_version("4.5", r);
            let (runner, _work) = sched::runner(reg, &fake, &["4.5"]).await;
            while sched::run_one(reg, &runner).await.is_some() {}
            sched::quiet(reg).await;
            reg.settle().await;
        };
        build(&reg, "4.5.1").await;
        let live = binary_path("cran", "4.5", "appr", "1.0");
        let file = format!("{TARGET}/4.5/appr_1.0.tar.gz");
        let id = async |reg: &Reg, name: &str| {
            let d = decision_of(reg, "cran", "appr", name).await.unwrap();
            d["id"].as_str().unwrap().to_owned()
        };
        let moved = async |reg: &Reg, id: &str, t: &str, state: &str| {
            let r = reg.transition(id, t).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
            reg.wait_state(id, state).await;
            sched::quiet(reg).await;
            reg.settle().await;
        };
        let serves = async |reg: &Reg, bytes: &[u8]| {
            let got = reg.get(&live).await;
            assert_eq!(got.status, StatusCode::OK);
            assert!(got.body == bytes, "{b:?}: other bytes");
            let md5 = md5_hex(bytes);
            let t = wait_text(reg, &bin_index("cran"), 30, |t| t.contains(&md5)).await;
            assert_eq!(t.matches("Package: appr\n").count(), 1, "{t}");
        };
        let builds = async |reg: &Reg| sched::of(&reg.jobs("build").await, "appr").len();
        let first = id(&reg, &file).await;
        serves(&reg, &imported).await;

        // Another image: `appd` alone is built again, whose binary serves.
        let again = text.replace(
            image("4.5"),
            &format!("registry.invalid/fake-r@sha256:{:064}", 99),
        );
        let reg = reg.restart_clocked(&again, clock.clone()).await;
        sched::wait_builds(&reg, 60, |j| sched::of(j, "appd").len() == 2).await;
        sched::quiet(&reg).await;
        assert_eq!(builds(&reg).await, 1, "{b:?}: the import serves");
        let reg = reg.restart_clocked(&text, clock.clone()).await;
        sched::quiet(&reg).await;

        // Not serving, for its source is quarantined: nothing is planned.
        let source = id(&reg, "appr_1.0.tar.gz").await;
        let appd = decision_of(&reg, "cran", "appd", "appd_1.0.tar.gz").await;
        let appd = appd.unwrap()["id"].as_str().unwrap().to_owned();
        moved(&reg, &source, "quarantine", "quarantined").await;
        up.add_package("appd", "1.1", "");
        // The proxy asks its upstream again.
        clock.set(registry_types::time::Clock::now(&*clock) + 3_600_000);
        reg.wait_text(&ppm_path("cran", "appd", "1.1"), |_| true)
            .await;
        moved(&reg, &appd, "quarantine", "quarantined").await;
        assert_eq!(builds(&reg).await, 1, "{b:?}: its source is quarantined");
        assert_eq!(id(&reg, &file).await, first);
        assert_ne!(reg.get(&live).await.status, StatusCode::OK);
        moved(&reg, &appd, "clear", "published").await;
        moved(&reg, &source, "clear", "published").await;
        serves(&reg, &imported).await;

        // The import left and came back: the built binary is first. Held, it
        // is built again and takes its own place, not the import.
        let import = id(&reg, &imported_name("appr", "1.0")).await;
        moved(&reg, &import, "quarantine", "quarantined").await;
        moved(&reg, &import, "clear", "published").await;
        let built = reg.get(&live).await.body;
        assert_ne!(built, imported);
        moved(&reg, &appd, "quarantine", "quarantined").await;
        assert_eq!(reg.get(&live).await.status, StatusCode::FORBIDDEN);
        sched::wait_builds(&reg, 30, |j| sched::of(j, "appr").len() == 2).await;
        build(&reg, "4.5.2").await;
        let second = reg.get(&live).await.body;
        assert!(second != built && second != imported, "{b:?}");
        serves(&reg, &second).await;
        assert_ne!(id(&reg, &file).await, first);
        assert_eq!(id(&reg, &imported_name("appr", "1.0")).await, import);
        reg.stop().await;
        up.stop();
    }
}

/// Ruling F451 (and the defect it found): a built binary held for a
/// dependency next to a published import. While the import is the
/// key's first member, it is listed and served (the listing and the path
/// agree). Once the built binary is the first (the import left
/// membership and came back), a hold on it leaves the key with no binary:
/// nothing listed, the path refused with the hold, and the import, still
/// published, does not step in. Clearing the hold serves the built one.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_first_binary_leaves_its_key_without_one() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("appd", "1.0", "");
        up.add_package("appr", "1.0", "Imports: appd\n");
        let src = ImportUpstream::start().await;
        let imported = src.add_binary(&r_universe_dir("4.5"), "appr", "1.0", "4.5.1");
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appd".into(), "appr".into()]).await;
        let got = reg
            .get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(got.header("x-package-type"), Some("source"));
        sched::wait_builds(&reg, 60, |j| sched::of(j, "appr").len() == 1).await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        import_now(&reg).await;
        let canonical = binary_path("cran", "4.5", "appr", "1.0");
        assert_eq!(reg.get(&canonical).await.body, imported);
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        let mut built = None;
        for _ in 0..4 {
            match sched::run_one(&reg, &runner).await.as_deref() {
                Some("appr") => {
                    built = Some(());
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
        assert!(built.is_some(), "{:#?}", reg.jobs("build").await);
        reg.settle().await;
        settle(&reg).await;
        let built = decision_of(
            &reg,
            "cran",
            "appr",
            &format!("{TARGET}/4.5/appr_1.0.tar.gz"),
        )
        .await
        .expect("the built binary");
        assert_eq!(built["state"], "published");
        let appd = decision_of(&reg, "cran", "appd", "appd_1.0.tar.gz")
            .await
            .unwrap();
        let appd = appd["id"].as_str().unwrap().to_owned();

        // The import is first: a hold on the built binary changes nothing
        // (the defect: the listing gave the import, the path the built
        // binary's 403).
        let r = reg.transition(&appd, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&appd, "quarantined").await;
        reg.settle().await;
        let index = reg
            .wait_text(&bin_index("cran"), |t| t.contains("Package: appr\n"))
            .await;
        assert!(index.contains(&md5_hex(&imported)), "{index}");
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::OK, "listed, so served");
        assert_eq!(got.body, imported);
        let r = reg.transition(&appd, "clear").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&appd, "published").await;

        // The import leaves membership and comes back: the built binary is
        // the first member now.
        let first = decision_of(&reg, "cran", "appr", &imported_name("appr", "1.0"))
            .await
            .unwrap();
        let first = first["id"].as_str().unwrap().to_owned();
        let r = reg.transition(&first, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&first, "quarantined").await;
        let r = reg.transition(&first, "clear").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&first, "published").await;
        reg.settle().await;
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_ne!(got.body, imported, "the built binary, first now");
        let built_body = got.body.clone();
        let index = reg
            .wait_text(&bin_index("cran"), |t| t.contains(&md5_hex(&built_body)))
            .await;
        assert!(!index.contains(&md5_hex(&imported)), "{index}");

        // A hold on the first: the key has no binary.
        let r = reg.transition(&appd, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&appd, "quarantined").await;
        reg.settle().await;
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::FORBIDDEN, "the hold is the answer");
        assert_eq!(got.header("x-openseat-error"), Some("artifact.quarantined"));
        let ppm = reg
            .get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(
            ppm.status,
            StatusCode::FORBIDDEN,
            "the hold's own answer: the import does not step in"
        );
        assert_eq!(ppm.header("x-openseat-error"), Some("artifact.quarantined"));
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let r = reg.get(&bin_index("cran")).await;
            let text = String::from_utf8_lossy(&r.body).into_owned();
            if !text.contains("Package: appr\n") {
                break;
            }
            assert!(Instant::now() < end, "still listed: {text}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let kept = decision_of(&reg, "cran", "appr", &imported_name("appr", "1.0"))
            .await
            .unwrap();
        assert_eq!(kept["state"], "published", "kept: {kept}");
        let r = reg.transition(&appd, "clear").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&appd, "published").await;
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, built_body);
        reg.wait_text(&bin_index("cran"), |t| t.contains(&md5_hex(&built_body)))
            .await;
        reg.stop().await;
    }
}

/// Ruling F452: an import is listed and served only while the source of
/// its package and version is published or yanked. With the source
/// quarantined, it leaves the binary `PACKAGES`, the canonical path
/// answers 403 `artifact.quarantined` (reason `source_quarantined`), the
/// PPM path does not serve it, coverage drops it and the planner may
/// build the key again; released, it returns.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_is_held_while_its_source_is_quarantined() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("appr", "1.0", "");
        let src = ImportUpstream::start().await;
        let imported = src.add_binary(&r_universe_dir("4.5"), "appr", "1.0", "4.5.1");
        let dir = tempfile::tempdir().unwrap();
        let (ranking, packages) = (dir.path().join("ranking.csv"), dir.path().join("PACKAGES"));
        std::fs::write(&ranking, "# source: test\n# date: 2026-12-01\nappr\n").unwrap();
        std::fs::write(&packages, "Package: appr\nVersion: 1.0\n").unwrap();
        let build = format!(
            "{POLICY}\ncoverage = {{ ranking = \"{}\", packages = \"{}\", top = 1 }}",
            ranking.display(),
            packages.display()
        );
        let (reg, _clock) = sched::start(b, &["4.5"], &build, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appr".into()]).await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        hour_job_done(&reg).await;
        let canonical = binary_path("cran", "4.5", "appr", "1.0");
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, imported);
        let covered = |r: Value| r["targets"][0]["r_minors"][0]["covered"].as_i64();
        assert_eq!(
            covered(reg.admin_get("/api/v1/builds/coverage").await.json()),
            Some(1)
        );
        let source = decision_of(&reg, "cran", "appr", "appr_1.0.tar.gz")
            .await
            .unwrap();
        let source = source["id"].as_str().unwrap().to_owned();
        let r = reg.transition(&source, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&source, "quarantined").await;
        reg.settle().await;
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::FORBIDDEN);
        assert_eq!(got.header("x-openseat-error"), Some("artifact.quarantined"));
        let st = reg.state();
        let repo =
            registry_store::RepositoryRepo::repository(&st.store, repo_id(&reg, "cran").await)
                .await
                .unwrap()
                .unwrap();
        let held = st
            .lifecycle()
            .resolve_download(&repo, "appr", "1.0", &imported_name("appr", "1.0"), None)
            .await
            .err()
            .unwrap()
            .detail
            .unwrap();
        assert_eq!(held["reason"], "source_quarantined", "{held}");
        let ppm = reg
            .get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(
            ppm.status,
            StatusCode::FORBIDDEN,
            "the PPM path does not serve it, nor the quarantined source"
        );
        assert_eq!(ppm.header("x-openseat-error"), Some("artifact.quarantined"));
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let r = reg.get(&bin_index("cran")).await;
            let text = String::from_utf8_lossy(&r.body).into_owned();
            if !text.contains("Package: appr\n") {
                break;
            }
            assert!(Instant::now() < end, "still listed: {text}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            covered(reg.admin_get("/api/v1/builds/coverage").await.json()),
            Some(0)
        );
        let kept = decision_of(&reg, "cran", "appr", &imported_name("appr", "1.0"))
            .await
            .unwrap();
        assert_eq!(kept["state"], "published", "its own decision: {kept}");
        let r = reg.transition(&source, "clear").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&source, "published").await;
        reg.settle().await;
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, imported);
        reg.wait_text(&bin_index("cran"), |t| t.contains(&md5_hex(&imported)))
            .await;
        assert_eq!(
            covered(reg.admin_get("/api/v1/builds/coverage").await.json()),
            Some(1)
        );
        reg.stop().await;
    }
}

/// Ruling F453: this registry marks the binaries it imported
/// (`OpenSeat-Origin: import`, built ones unmarked), and an `openseat`
/// source's marked entries are not imported: of another registry
/// listing one built and one marked binary, only the built one is asked
/// for.
#[tokio::test(flavor = "multi_thread")]
async fn an_openseat_source_gives_only_the_binaries_built_there() {
    for b in backends() {
        let up = CranUpstream::start().await;
        for p in ["appb", "appm"] {
            up.add_package(p, "1.0", "");
        }
        let src = ImportUpstream::start().await;
        let dir = common::import_upstream::openseat_dir("4.5");
        let built = src.add_binary(&dir, "appb", "1.0", "4.5.1");
        src.add_binary(&dir, "appm", "1.0", "4.5.1");
        src.mark(&dir, "appm", "1.0", "OpenSeat-Origin: import");
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appb".into(), "appm".into()]).await;
        enable(&reg, "os", "openseat", &src.url, 10).await;
        hour_job_done(&reg).await;
        import_now(&reg).await;
        assert_eq!(src.hits("appb_1.0.tar.gz"), 1, "{:#?}", src.requests());
        assert_eq!(src.hits("appm_1.0.tar.gz"), 0, "{:#?}", src.requests());
        assert!(
            imports(&reg, "")
                .await
                .iter()
                .all(|i| i["filename"].as_str().is_some_and(|f| !f.contains("appm"))),
            "no record for a skipped entry"
        );
        // This registry's index marks the import it now serves.
        let got = reg.get(&binary_path("cran", "4.5", "appb", "1.0")).await;
        assert_eq!(got.body, built);
        let index = reg
            .wait_text(&bin_index("cran"), |t| t.contains("Package: appb\n"))
            .await;
        assert!(
            index.contains(&format!("MD5sum: {}\n", md5_hex(&built))),
            "{index}"
        );
        assert!(index.contains("\nOpenSeat-Origin: import\n"), "{index}");
        reg.stop().await;
    }
}

/// Crit 5 (OQ-6): the release notes list each source kind's legal status
/// as the code records it (r-universe and Posit: not recorded), and a
/// fresh installation has no source, so none ships enabled; the list says
/// each kind's status.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_the_release_lists_each_sources_status_and_none_ships_enabled() {
    let notes = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/RELEASE-NOTES.md"),
    )
    .unwrap();
    for (kind, status) in registry_build::import::LEGAL_REVIEWS {
        let row = format!("| `{kind}` | `{status}` |");
        assert!(notes.contains(&row), "the release notes lack {row}");
    }
    assert!(
        notes.contains("ships disabled"),
        "the release notes say sources without a passed check ship disabled"
    );
    // F456: and that a kind not recorded can't be enabled in this release.
    assert!(notes.contains("cannot be enabled in this release.**"));
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        let list = reg.admin_get(SOURCES).await.json();
        assert_eq!(list["items"], json!([]));
        let kinds = list["kinds"].as_array().unwrap();
        assert_eq!(kinds.len(), 3);
        for k in kinds {
            if k["kind"] != "openseat" {
                assert_eq!(k["legal_review"], "not_recorded", "{k}");
            }
        }
        assert_eq!(
            reg.post("/api/v1/builds/imports", json!({})).await.json()["queued"],
            0
        );
        reg.stop().await;
    }
}

/// Owner decision F456: as released (r-universe and Posit `not_recorded`),
/// a source of either kind is refused enabling with a passed terms check of
/// the installation, and the refusal names the legal review, not the terms
/// check; `openseat` is unaffected. `failed` blocks the same way.
#[tokio::test(flavor = "multi_thread")]
async fn f456_a_kind_without_a_recorded_legal_review_is_never_enabled() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        for (name, kind, url) in [
            ("ru", "r-universe", "https://cran.r-universe.dev"),
            ("ppm", "posit-ppm", "https://p3m.dev/cran"),
            ("os", "openseat", "https://other.example/acme/cran"),
        ] {
            let path = format!("{SOURCES}/{name}");
            let on = json!({ "kind": kind, "url": url, "enabled": true });
            let r = put_json(&reg, &path, json!({ "kind": kind, "url": url })).await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
            let r = reg
                .post(
                    &format!("{path}/terms-check"),
                    json!({ "outcome": "passed", "reference": "LEGAL-1", "kind": kind, "url": url }),
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
            assert_eq!(r.json()["terms_check"]["outcome"], "passed");
            let r = put_json(&reg, &path, on.clone()).await;
            if kind == "openseat" {
                assert_eq!(r.status, StatusCode::OK, "{}", r.json());
                assert_eq!(r.json()["enabled"], true);
                continue;
            }
            for (status, outcome) in [(None, "not_recorded"), (Some("failed"), "failed")] {
                legal(&reg, status);
                let r = put_json(&reg, &path, on.clone()).await;
                assert_eq!(r.status, StatusCode::CONFLICT, "{kind}: {}", r.json());
                assert_eq!(r.json()["code"], "config.terms_check_missing");
                assert_eq!(
                    r.json()["detail"],
                    json!({ "source": name, "check": "legal_review",
                            "kind": kind, "outcome": outcome })
                );
            }
            legal(&reg, None);
            let kept = reg.admin_get(&path).await.json();
            assert_eq!(kept["enabled"], false, "{kept}");
            assert_eq!(kept["legal_review"], "not_recorded", "{kept}");
        }
        reg.stop().await;
    }
}

/// Owner decision F456: a source already enabled in the database (saved
/// before the rule, its terms check passed) of a kind whose legal review is
/// not recorded is not asked for anything: no run is queued for it, a run
/// queued already leaves it, and one going on stops at its next check.
#[tokio::test(flavor = "multi_thread")]
async fn f456_an_enabled_source_without_a_recorded_legal_review_is_not_asked() {
    use registry_store::{ImportRepo, ImportSource, Outbox, TermsCheck};
    for b in backends() {
        let up = CranUpstream::start().await;
        let src = ImportUpstream::start().await;
        let names = ["appa", "appb"];
        for p in names {
            up.add_package(p, "1.0", "");
            for dir in [r_universe_dir("4.5"), posit_dir("4.5")] {
                src.add_binary(&dir, p, "1.0", "4.5.1");
            }
        }
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appa".into(), "appb".into()]).await;
        let repo = repo_id(&reg, "cran").await;
        let store = reg.state().store.clone();
        let at = reg.state().clock.now();
        for (name, kind) in [("ru", "r-universe"), ("ppm", "posit-ppm")] {
            let s = ImportSource {
                name: name.into(),
                kind: kind.into(),
                url: src.url.clone(),
                enabled: true,
                priority: 10,
                terms: Some(TermsCheck {
                    outcome: "passed".into(),
                    reference: "LEGAL-1".into(),
                    by: registry_types::Principal::system(),
                    at,
                    kind: kind.into(),
                    url: src.url.clone(),
                }),
                revision: 1,
                created_at: at,
                updated_at: at,
            };
            let mut ob = Outbox::new();
            ob.job(registry_store::kinds::build_import_job(
                repo,
                &format!("run:{name}"),
            ));
            store.save_import_source(&s, None, ob, at).await.unwrap();
        }
        settle(&reg).await;
        let jobs = reg.jobs("build.import").await;
        assert_eq!(jobs.len(), 2, "only the two queued here: {jobs:#?}");
        assert!(jobs.iter().all(|j| j["state"] == "done"), "{jobs:#?}");
        assert_eq!(import_now(&reg).await, 0, "none is queued");
        assert!(src.requests().is_empty(), "{:?}", src.requests());
        assert!(imports(&reg, "").await.is_empty());

        // Mid-run: the review is taken as passed until appa's file is on
        // its way. The run asks neither source for appb.
        let gate = src.hold("appa_1.0.tar.gz");
        legal(&reg, Some("passed"));
        let r = reg.post("/api/v1/builds/imports", json!({})).await;
        assert_eq!(r.json()["queued"], 1, "{}", r.json());
        until("appa asked", || src.arrived("appa_1.0.tar.gz") == 1).await;
        legal(&reg, None);
        gate.notify_waiters();
        settle(&reg).await;
        assert_eq!(src.arrived("appb_1.0.tar.gz"), 0);
        reg.stop().await;
    }
}

/// The story's high-risk check: 100 fixture r-universe binaries, one with
/// a tampered checksum. The tampered file is refused (never staged, never
/// listed, not asked for again), the 99 others are imported through the
/// gate, and once each is downloaded the gate audit counts every served
/// import download as backed.
#[tokio::test(flavor = "multi_thread")]
async fn high_risk_100_imports_with_one_tampered_checksum() {
    for b in backends() {
        let up = CranUpstream::start().await;
        let src = ImportUpstream::start().await;
        let names: Vec<String> = (0..100).map(|i| format!("pkg{i:03}")).collect();
        let mut bytes = Vec::new();
        for n in &names {
            up.add_package(n, "1.0", "");
            bytes.push(src.add_binary(&r_universe_dir("4.5"), n, "1.0", "4.5.1"));
        }
        // Code review 6.4 (E4): a file the index gives no MD5sum for.
        up.add_package("nosum", "1.0", "");
        src.add_binary(&r_universe_dir("4.5"), "nosum", "1.0", "4.5.1");
        src.drop_md5(&r_universe_dir("4.5"), "nosum", "1.0");
        let tampered = "pkg042";
        src.tamper(
            &r_universe_dir("4.5"),
            tampered,
            "1.0",
            registry_eco_r::fixture::binary_package(tampered, "1.0", "4.5.0"),
        );
        let (reg, clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        let mut all = names.clone();
        all.push("nosum".to_owned());
        fetch_sources(&reg, "cran", &all).await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        let seq = reg.last_seq().await;
        hour_job_done(&reg).await;
        import_now(&reg).await;

        let recorded = imports(&reg, "").await;
        assert_eq!(recorded.len(), 100, "{recorded:#?}");
        let refused: Vec<_> = recorded
            .iter()
            .filter(|i| i["outcome"] == "refused")
            .collect();
        assert_eq!(refused.len(), 1, "{refused:#?}");
        assert_eq!(refused[0]["package"], tampered);
        assert!(
            refused[0]["error"]
                .as_str()
                .unwrap()
                .starts_with("proxy.upstream_digest_mismatch"),
            "{}",
            refused[0]
        );
        assert_eq!(refused[0]["digest"], Value::Null);
        let refusal = events_of(&reg, seq, "binary.import_refused").await;
        assert_eq!(refusal.len(), 1);
        assert_eq!(refusal[0]["reason"], "proxy.upstream_digest_mismatch");
        assert!(
            decision_of(&reg, "cran", tampered, &imported_name(tampered, "1.0"))
                .await
                .is_none(),
            "never staged"
        );
        let index = String::from_utf8_lossy(&reg.get(&bin_index("cran")).await.body).into_owned();
        assert_eq!(index.matches("Package: ").count(), 99, "{index}");
        assert!(!index.contains(tampered), "{index}");

        // Every served import, downloaded (logged downloads).
        let from = clock.now();
        tokio::time::sleep(Duration::from_millis(5)).await;
        let mut served = 0;
        for (n, want) in names.iter().zip(&bytes) {
            let got = reg.admin_get(&binary_path("cran", "4.5", n, "1.0")).await;
            if n == tampered {
                assert_eq!(got.status, StatusCode::NOT_FOUND, "{n}");
                continue;
            }
            assert_eq!(got.status, StatusCode::OK, "{n}");
            assert_eq!(&got.body, want, "{n}");
            served += 1;
        }
        assert_eq!(served, 99);
        let path = format!(
            "/api/v1/gate-audit?from={}&to={}&detail=true",
            registry_types::time::rfc3339(from),
            registry_types::time::rfc3339(clock.now() + 3_600_000)
        );
        let audit = reg
            .wait_json_admin(&path, |v| v["downloads"].as_i64().unwrap_or(0) >= 99)
            .await;
        assert_eq!(audit["downloads"], 99, "{audit}");
        assert_eq!(audit["by_basis"]["backed"], 99, "{audit}");
        assert_eq!(audit["unbacked_downloads"], 0, "{audit}");
        assert_eq!(audit["backed_share"], 1.0, "{audit}");
        assert_eq!(audit["unbacked"], json!([]), "{audit}");
        assert_eq!(audit["complete"], true);
        // Code review 6.4 (V8): every one backed by its own verdicts.
        assert_eq!(audit["by_basis"]["derived_backed"], 0, "{audit}");
        // The file without an MD5sum is neither fetched nor recorded.
        assert_eq!(src.hits("nosum_1.0.tar.gz"), 0);
        assert!(!recorded.iter().any(|i| i["package"] == "nosum"));
        // The tampered file is not asked for again while the index gives
        // the same MD5sum; the index itself is read conditionally (E1).
        let file = format!("{tampered}_1.0.tar.gz");
        let before = src.hits(&file);
        assert_eq!(before, 1);
        let log_from = src.log().len();
        import_now(&reg).await;
        assert_eq!(src.hits(&file), before);
        let reads: Vec<_> = src.log()[log_from..]
            .iter()
            .filter(|r| r.path.ends_with("/PACKAGES"))
            .cloned()
            .collect();
        assert!(!reads.is_empty());
        for r in &reads {
            assert_eq!(r.status, 304, "{r:?}");
            assert!(r.headers.iter().any(|(k, _)| k == "if-none-match"), "{r:?}");
        }
        // Code review 6.4 (B9): an admin clears the refusal; the next run
        // asks again (and refuses again: the bytes still differ).
        let seq = reg.last_seq().await;
        // Follow-up review R13: an empty filter (an unset variable) is
        // refused, never read as "all".
        for (query, field) in [
            ("&filename=", "filename"),
            ("&source=", "source"),
            ("&source=ru&filename=%20", "filename"),
        ] {
            let r = reg
                .send(
                    reqwest::Client::new()
                        .delete(format!(
                            "{}/api/v1/builds/imports?repository=default/cran{query}",
                            reg.base
                        ))
                        .bearer_auth(&reg.token),
                )
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{query}: {}", r.json());
            assert_eq!(r.json()["detail"]["field"], field);
        }
        assert_eq!(imports(&reg, "?outcome=refused").await.len(), 1, "kept");
        let r = reg
            .send(
                reqwest::Client::new()
                    .delete(format!(
                        "{}/api/v1/builds/imports?repository=default/cran&source=ru&filename={}",
                        reg.base,
                        imported_name(tampered, "1.0")
                    ))
                    .bearer_auth(&reg.token),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["deleted"], 1);
        assert_eq!(events_of(&reg, seq, "binary.import_reset").await.len(), 1);
        import_now(&reg).await;
        assert_eq!(src.hits(&file), before + 1);
        let again = imports(&reg, "?outcome=refused").await;
        assert_eq!(again.len(), 1, "{again:#?}");
        assert_eq!(again[0]["asked_md5"], md5_hex(&bytes[42]));
        // The source rebuilds the file (its index's MD5sum changes): it is
        // asked again and imported.
        let rebuilt = src.add_binary(&r_universe_dir("4.5"), tampered, "1.0", "4.5.2");
        import_now(&reg).await;
        assert_eq!(src.hits(&file), before + 2);
        let got = reg.get(&binary_path("cran", "4.5", tampered, "1.0")).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, rebuilt);
        assert!(imports(&reg, "?outcome=refused").await.is_empty());
        reg.stop().await;
    }
}

/// Waits (bounded: 60 s) until `check` holds.
async fn until(what: &str, mut check: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while !check() {
        assert!(Instant::now() < end, "never: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The repository id of `name` in `default`.
async fn repo_id(reg: &Reg, name: &str) -> registry_types::id::RepoId {
    reg.admin_get(&format!("/api/v1/orgs/default/repos/{name}"))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// Code review 6.4 (V1, INV-4): while an imported binary's required scan
/// is pending (no adapter answers it), it is neither listed nor served at
/// the canonical or the PPM path; once the adapter answers, it is.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_an_import_is_neither_listed_nor_served_while_its_scan_is_pending() {
    for b in backends() {
        let up = CranUpstream::start().await;
        let source = up.add_package("appa", "1.0", "");
        let src = ImportUpstream::start().await;
        let appa = src.add_binary(&r_universe_dir("4.5"), "appa", "1.0", "4.5.1");
        let binscan = format!(
            "\n[scanners.binscan]\nrequired = true\nmedia_types = [\"{}\"]\negress = \"none\"\n",
            sched::BIN_MT
        );
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, &binscan, this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appa".into()]).await;
        reg.wait_file_state("cran", "appa", "1.0", "published")
            .await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        let r = reg.post("/api/v1/builds/imports", json!({})).await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
        let file = imported_name("appa", "1.0");
        let end = Instant::now() + Duration::from_secs(60);
        let d = loop {
            if let Some(d) = decision_of(&reg, "cran", "appa", &file).await {
                break d;
            }
            assert!(Instant::now() < end, "never staged");
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        // Pending: checked over a while, as a render would have run by now.
        for _ in 0..10 {
            let d = decision_of(&reg, "cran", "appa", &file).await.unwrap();
            assert!(
                d["state"] != "published" && d["state"] != "quarantined",
                "still pending: {d}"
            );
            let index = reg.get(&bin_index("cran")).await;
            assert!(
                !String::from_utf8_lossy(&index.body).contains("Package: appa"),
                "not listed while pending"
            );
            let got = reg.get(&binary_path("cran", "4.5", "appa", "1.0")).await;
            assert_eq!(got.status, StatusCode::NOT_FOUND, "{d}");
            assert!(!got.body.starts_with(&[0x1f, 0x8b]));
            let ppm = reg
                .get_with(&ppm_path("cran", "appa", "1.0"), &[("user-agent", R45)])
                .await;
            assert_eq!(ppm.header("x-package-type"), Some("source"));
            assert_eq!(ppm.body, source);
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_ne!(d["state"], "published");
        // The adapter answers: published, then listed and served.
        let client = std::sync::Arc::new(registry_worker_kit::HttpLeaseClient::new(
            &reg.base, &reg.token,
        ));
        let adapter = registry_testkit::StubAdapter::new(client, "binscan", "1", "binscan")
            .scripted(registry_testkit::Script {
                verdict: Some("clean".into()),
                ..Default::default()
            });
        let (stop, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(adapter.run(rx));
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let d = decision_of(&reg, "cran", "appa", &file).await.unwrap();
            if d["state"] == "published" {
                break;
            }
            assert!(Instant::now() < end, "never published: {d}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        reg.wait_text(&bin_index("cran"), |t| t.contains("Package: appa"))
            .await;
        let got = reg.get(&binary_path("cran", "4.5", "appa", "1.0")).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, appa);
        let _ = stop.send(true);
        reg.stop().await;
    }
}

/// Code review 6.4 (B3, B4, B8, V7): a run holds a cluster-wide lease on
/// its repository (a run elsewhere holding it leaves the work), and checks
/// again before each file that its source is still usable and the
/// repository still public: a terms check failed mid-run, or the
/// repository made private mid-run, stops the asking.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_stops_asking_once_its_source_or_repository_no_longer_qualifies() {
    use registry_store::LeaseRepo;
    for b in backends() {
        let up = CranUpstream::start().await;
        let names = ["appa", "appb", "appc", "appd"];
        let src = ImportUpstream::start().await;
        for p in names {
            up.add_package(p, "1.0", "");
            src.add_binary(&r_universe_dir("4.5"), p, "1.0", "4.5.1");
        }
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        let all: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        fetch_sources(&reg, "cran", &all).await;
        let lease = format!("build.import:{}", repo_id(&reg, "cran").await);
        let store = reg.state().store.clone();
        let clock = reg.state().clock.clone();
        // Another replica's run holds the lease: this one's runs (the
        // hour's, then an admin's) leave it the work.
        assert!(
            store
                .acquire_lease(&lease, "elsewhere", 120_000, clock.now())
                .await
                .unwrap()
                .is_some()
        );
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        // The hour's own job (queued by housekeeping) runs, and leaves it.
        hour_job_done(&reg).await;
        import_now(&reg).await;
        assert!(src.requests().is_empty(), "{:?}", src.requests());
        assert!(imports(&reg, "").await.is_empty());
        store
            .release_lease(&lease, "elsewhere", clock.now())
            .await
            .unwrap();

        // The terms check fails while appa's file is on its way.
        let gate = src.hold("appa_1.0.tar.gz");
        let r = reg.post("/api/v1/builds/imports", json!({})).await;
        assert_eq!(r.status, StatusCode::ACCEPTED);
        until("appa asked", || src.arrived("appa_1.0.tar.gz") == 1).await;
        let r = reg
            .post(
                &format!("{SOURCES}/ru/terms-check"),
                json!({ "outcome": "failed", "reference": "LEGAL-9",
                        "kind": "r-universe", "url": src.url }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        gate.notify_waiters();
        settle(&reg).await;
        for p in ["appb", "appc", "appd"] {
            assert_eq!(src.arrived(&format!("{p}_1.0.tar.gz")), 0, "{p}");
        }

        // Passed again; the repository is made private while appb's file
        // is on its way.
        let r = reg
            .post(
                &format!("{SOURCES}/ru/terms-check"),
                json!({ "outcome": "passed", "reference": "LEGAL-10",
                        "kind": "r-universe", "url": src.url }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK);
        let r = put_json(
            &reg,
            &format!("{SOURCES}/ru"),
            json!({ "kind": "r-universe", "url": src.url, "enabled": true, "priority": 10 }),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let gate = src.hold("appb_1.0.tar.gz");
        let r = reg.post("/api/v1/builds/imports", json!({})).await;
        assert_eq!(r.status, StatusCode::ACCEPTED);
        until("appb asked", || src.arrived("appb_1.0.tar.gz") == 1).await;
        let repo = reg
            .admin_get("/api/v1/orgs/default/repos/cran")
            .await
            .json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/cran",
                json!({ "revision": repo["revision"], "visibility": "private" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        gate.notify_waiters();
        settle(&reg).await;
        for p in ["appc", "appd"] {
            assert_eq!(src.arrived(&format!("{p}_1.0.tar.gz")), 0, "{p}");
        }
        reg.stop().await;
    }
}

/// Code review 6.4 (E5): a file whose source sends its headers and then
/// nothing is given up after `[build] import_stall`, recorded nowhere;
/// the rest of the run goes on, and the next run asks again.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_stalls_is_given_up_for_the_run() {
    for b in backends() {
        let up = CranUpstream::start().await;
        let src = ImportUpstream::start().await;
        let mut bytes = Vec::new();
        for p in ["appa", "appb"] {
            up.add_package(p, "1.0", "");
            bytes.push(src.add_binary(&r_universe_dir("4.5"), p, "1.0", "4.5.1"));
        }
        // Code review 6.4 (I13e): bytes the type refuses (built for R 4.4,
        // offered for 4.5) are refused under the type's code, audited.
        up.add_package("appw", "1.0", "");
        src.add_binary(&r_universe_dir("4.5"), "appw", "1.0", "4.4.1");
        src.stall("appa_1.0.tar.gz");
        let build = format!("{POLICY}\nimport_stall = \"1s\"");
        let (reg, _clock) = sched::start(b, &["4.5"], &build, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appa".into(), "appb".into(), "appw".into()]).await;
        let seq = reg.last_seq().await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        hour_job_done(&reg).await;
        import_now(&reg).await;
        let got: Vec<_> = imports(&reg, "")
            .await
            .iter()
            .map(|i| {
                (
                    i["package"].as_str().unwrap().to_owned(),
                    i["outcome"].clone(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("appb".to_owned(), json!("imported")),
                ("appw".to_owned(), json!("refused"))
            ],
            "{got:?}"
        );
        let refused = events_of(&reg, seq, "binary.import_refused").await;
        assert_eq!(refused.len(), 1, "{refused:#?}");
        assert_eq!(refused[0]["reason"], "artifact.invalid", "{}", refused[0]);
        assert_eq!(
            refused[0]["payload"]["filename"],
            imported_name("appw", "1.0")
        );
        src.unstall();
        import_now(&reg).await;
        let got = reg.get(&binary_path("cran", "4.5", "appa", "1.0")).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, bytes[0]);
        reg.stop().await;
    }
}

/// Code review 6.4 (B7, E10): only each package's current source version
/// (newest, not yanked) is imported for, not every version held.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_current_version_of_a_package_is_imported_for() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("appv", "1.0", "");
        up.add_package("appv", "2.0", "");
        let src = ImportUpstream::start().await;
        src.add_binary(&r_universe_dir("4.5"), "appv", "1.0", "4.5.1");
        let v2 = src.add_binary(&r_universe_dir("4.5"), "appv", "2.0", "4.5.1");
        // Follow-up review R15: the newest version held is one the upstream
        // archived; its current one is older.
        up.add_package("appx", "1.0", "");
        up.add_package("appx", "2.0", "");
        up.withdraw("appx", "2.0");
        let x1 = src.add_binary(&r_universe_dir("4.5"), "appx", "1.0", "4.5.1");
        src.add_binary(&r_universe_dir("4.5"), "appx", "2.0", "4.5.1");
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appv".into(), "appx".into()]).await;
        for file in ["appx_1.0.tar.gz", "Archive/appx/appx_2.0.tar.gz"] {
            reg.get(&format!("/default/cran/src/contrib/{file}")).await;
        }
        for v in ["1.0", "2.0"] {
            reg.wait_file_state("cran", "appx", v, "published").await;
        }
        reg.get("/default/cran/src/contrib/Archive/appv/appv_1.0.tar.gz")
            .await;
        reg.wait_file_state("cran", "appv", "1.0", "published")
            .await;
        reg.wait_file_state("cran", "appv", "2.0", "published")
            .await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        import_now(&reg).await;
        assert_eq!(src.hits("appv_1.0.tar.gz"), 0, "{:?}", src.requests());
        assert_eq!(src.hits("appv_2.0.tar.gz"), 1);
        let got = reg.get(&binary_path("cran", "4.5", "appv", "2.0")).await;
        assert_eq!(got.body, v2);
        assert_eq!(src.hits("appx_2.0.tar.gz"), 0, "archived upstream");
        assert_eq!(src.hits("appx_1.0.tar.gz"), 1);
        let got = reg.get(&binary_path("cran", "4.5", "appx", "1.0")).await;
        assert_eq!(got.body, x1);
        // Code review 6.4 (V10): a policy change re-decides the import,
        // which stays on its verdicts, never `derived`.
        let r = reg
            .send(
                reg.http
                    .put(format!(
                        "{}/api/v1/orgs/default/repos/cran/policy",
                        reg.base
                    ))
                    .bearer_auth(&reg.token)
                    .header("content-type", "application/toml")
                    .body("api = 1\n[review]\npackages = [\"zz-none*\"]\n"),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let rev = r.json()["effective_revision"].as_str().unwrap().to_owned();
        let file = imported_name("appv", "2.0");
        let end = Instant::now() + Duration::from_secs(60);
        let d = loop {
            let d = decision_of(&reg, "cran", "appv", &file).await.unwrap();
            if d["policy_revision"] == rev.as_str() {
                break d;
            }
            assert!(Instant::now() < end, "never re-decided: {d}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(d["state"], "published", "{d}");
        assert_eq!(d["publish_basis"], "verdicts", "{d}");
        assert_eq!(d["derived_from"], Value::Null);
        reg.stop().await;
    }
}

/// Code review 6.4 (V5b, INV-3): a dated view keeps the bytes it listed.
/// The import serves `appr` on a day that then closes; the build lands the
/// next day. The live path keeps the import (the first member, ruling
/// F451), and the day's view serves the imported one too, with the
/// imported MD5sum in its `PACKAGES`.
#[tokio::test(flavor = "multi_thread")]
async fn a_dated_view_keeps_the_imported_binary_it_listed() {
    const DAY: &str = "2030-04-14";
    const HOUR: i64 = 3_600_000;
    let midnight = registry_types::time::parse_utc_date(DAY).unwrap();
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("appr", "1.0", "");
        let src = ImportUpstream::start().await;
        let imported = src.add_binary(&r_universe_dir("4.5"), "appr", "1.0", "4.5.1");
        let (reg, clock) = sched::start(b, &["4.5"], POLICY, "", Some(midnight + 22 * HOUR)).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appr".into()]).await;
        let got = reg
            .get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(got.header("x-package-type"), Some("source"));
        sched::wait_builds(&reg, 60, |j| sched::of(j, "appr").len() == 1).await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        import_now(&reg).await;
        let live = binary_path("cran", "4.5", "appr", "1.0");
        assert_eq!(reg.get(&live).await.body, imported);
        clock.set(midnight + 24 * HOUR + HOUR / 2);
        reg.wait_closed(DAY).await;
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        assert_eq!(sched::run_one(&reg, &runner).await.as_deref(), Some("appr"));
        reg.settle().await;
        let got = reg.get(&live).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, imported, "live: the first member (ruling F451)");
        let dated = live.replace("/default/cran/", &format!("/default/cran@{DAY}/"));
        let got = reg.get(&dated).await;
        assert_eq!(got.status, StatusCode::OK, "{dated}");
        assert_eq!(got.body, imported, "the day's view: the bytes it listed");
        let index = reg
            .get(&bin_index("cran").replace("/default/cran/", &format!("/default/cran@{DAY}/")))
            .await;
        let index = String::from_utf8_lossy(&index.body).into_owned();
        assert!(index.contains(&md5_hex(&imported)), "{index}");

        // Ruling F451: the next day closes with both binaries members;
        // its view lists and serves the first one only.
        const DAY2: &str = "2030-04-15";
        clock.set(midnight + 48 * HOUR + HOUR / 2);
        reg.wait_closed(DAY2).await;
        let at = |p: &str, day: &str| p.replace("/default/cran/", &format!("/default/cran@{day}/"));
        let got = reg.get(&at(&live, DAY2)).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, imported, "{DAY2}: the first member");
        let index = reg.get(&at(&bin_index("cran"), DAY2)).await;
        let index = String::from_utf8_lossy(&index.body).into_owned();
        assert_eq!(index.matches("Package: appr\n").count(), 1, "{index}");
        assert!(index.contains(&md5_hex(&imported)), "{index}");

        // Ruling F452: a day that closes with the source quarantined lists
        // no import of it.
        let source = decision_of(&reg, "cran", "appr", "appr_1.0.tar.gz")
            .await
            .unwrap();
        let source = source["id"].as_str().unwrap().to_owned();
        let r = reg.transition(&source, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&source, "quarantined").await;
        reg.settle().await;
        const DAY3: &str = "2030-04-16";
        clock.set(midnight + 72 * HOUR + HOUR / 2);
        reg.wait_closed(DAY3).await;
        let index = reg.get(&at(&bin_index("cran"), DAY3)).await;
        let index = String::from_utf8_lossy(&index.body).into_owned();
        assert!(!index.contains("Package: appr\n"), "{index}");
        // Follow-up review R16, R4: the gate on a dated download is live
        // (refused while the source is quarantined, on every day; served
        // again once it is cleared), the day's listing is what was written
        // when the day was rendered (deferred work
        // `dated-listing-gate-drift`).
        for day in [DAY, DAY3] {
            let got = reg.get(&at(&live, day)).await;
            assert_eq!(got.status, StatusCode::FORBIDDEN, "{day}");
            assert_eq!(got.header("x-openseat-error"), Some("artifact.quarantined"));
        }
        let r = reg.transition(&source, "clear").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&source, "published").await;
        reg.settle().await;
        for day in [DAY, DAY3] {
            let got = reg.get(&at(&live, day)).await;
            assert_eq!(got.status, StatusCode::OK, "{day}");
            assert_eq!(got.body, imported, "{day}");
        }
        let index = reg.get(&at(&bin_index("cran"), DAY3)).await;
        let index = String::from_utf8_lossy(&index.body).into_owned();
        assert!(!index.contains("Package: appr\n"), "as written: {index}");
        reg.stop().await;
    }
}

/// The binary index at `path`; empty when the target lists nothing (404).
async fn text(reg: &Reg, path: &str) -> String {
    let r = reg.get(path).await;
    if r.status == StatusCode::NOT_FOUND {
        return String::new();
    }
    assert_eq!(r.status, StatusCode::OK, "{path}");
    String::from_utf8_lossy(&r.body).into_owned()
}

/// Follow-up review R1, R10, R16: a yank or an unyank never changes which
/// binary a key serves. With an import (first) and a build both members,
/// yanking the import keeps its bytes at the canonical and PPM paths and
/// lists nothing in its place (the built one does not step in), in the
/// repository, through a virtual, and in the days closed meanwhile;
/// unyanking it lists it again. Only a departure moves the key: once
/// quarantined and cleared, the import comes back behind the built one.
/// An import whose source is yanked still serves.
#[tokio::test(flavor = "multi_thread")]
async fn a_yank_keeps_the_keys_binary_and_a_quarantine_does_not() {
    const DAY: &str = "2030-04-14";
    const DAY2: &str = "2030-04-15";
    const HOUR: i64 = 3_600_000;
    let midnight = registry_types::time::parse_utc_date(DAY).unwrap();
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("appr", "1.0", "");
        let src = ImportUpstream::start().await;
        let imported = src.add_binary(&r_universe_dir("4.5"), "appr", "1.0", "4.5.1");
        let (reg, clock) = sched::start(b, &["4.5"], POLICY, "", Some(midnight + 22 * HOUR)).await;
        sched::proxy(&reg, "cran", &up.url).await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "all", "kind": "virtual", "repo_type": "cran",
                        "visibility": "public", "config": { "members": ["cran"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        fetch_sources(&reg, "cran", &["appr".into()]).await;
        let got = reg
            .get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(got.header("x-package-type"), Some("source"));
        sched::wait_builds(&reg, 60, |j| sched::of(j, "appr").len() == 1).await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        import_now(&reg).await;
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        assert_eq!(sched::run_one(&reg, &runner).await.as_deref(), Some("appr"));
        reg.settle().await;
        settle(&reg).await;
        let id_of = |d: Value| d["id"].as_str().unwrap().to_owned();
        let import = id_of(
            decision_of(&reg, "cran", "appr", &imported_name("appr", "1.0"))
                .await
                .unwrap(),
        );
        let built = decision_of(
            &reg,
            "cran",
            "appr",
            &format!("{TARGET}/4.5/appr_1.0.tar.gz"),
        )
        .await
        .unwrap();
        assert_eq!(built["state"], "published");
        let listed = format!("MD5sum: {}\n", md5_hex(&imported));

        // `day` of the repository and of the virtual, or both live.
        let at = |p: String, day: Option<&str>| match day {
            None => p,
            Some(d) => p.replacen("cran/", &format!("cran@{d}/"), 1).replacen(
                "/all/",
                &format!("/all@{d}/"),
                1,
            ),
        };
        let serves = async |day: Option<&str>, bytes: &[u8], why: &str| {
            for repo in ["cran", "all"] {
                let path = at(binary_path(repo, "4.5", "appr", "1.0"), day);
                let got = reg.get(&path).await;
                assert_eq!(got.status, StatusCode::OK, "{why}: {path}");
                assert_eq!(got.body, bytes, "{why}: {path}");
            }
            if day.is_none() {
                let ppm = reg
                    .get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
                    .await;
                assert_eq!(ppm.header("x-package-type"), Some("binary"), "{why}");
                assert_eq!(ppm.body, bytes, "{why}: the PPM path");
            }
        };
        let step = async |id: &str, transition: &str, state: &str| {
            let r = reg.transition(id, transition).await;
            assert_eq!(r.status, StatusCode::OK, "{transition}: {}", r.json());
            reg.wait_state(id, state).await;
            reg.settle().await;
        };

        serves(None, &imported, "before").await;
        step(&import, "yank", "yanked").await;
        serves(None, &imported, "yanked").await;
        for repo in ["cran", "all"] {
            let index = text(&reg, &bin_index(repo)).await;
            assert!(
                !index.contains("Package: appr\n"),
                "{repo}: the built binary does not step in: {index}"
            );
        }
        let bins = registry_store::BuildRepo::published_binaries(&reg.state().store, TARGET)
            .await
            .unwrap();
        assert!(bins.is_empty(), "a yanked key covers nothing: {bins:?}");
        clock.set(midnight + 24 * HOUR + HOUR / 2);
        reg.wait_closed(DAY).await;
        serves(Some(DAY), &imported, "the day of the yank").await;

        step(&import, "unyank", "published").await;
        serves(None, &imported, "unyanked").await;
        for repo in ["cran", "all"] {
            reg.wait_text(&bin_index(repo), |t| t.contains(&listed))
                .await;
        }
        let bins = registry_store::BuildRepo::published_binaries(&reg.state().store, TARGET)
            .await
            .unwrap();
        assert_eq!(bins.len(), 1);
        assert_eq!(bins[0].imported_from.as_deref(), Some("ru"));
        clock.set(midnight + 48 * HOUR + HOUR / 2);
        reg.wait_closed(DAY2).await;
        serves(Some(DAY2), &imported, "the day after").await;
        for repo in ["cran", "all"] {
            let index = text(&reg, &at(bin_index(repo), Some(DAY2))).await;
            assert!(index.contains(&listed), "{repo}: {index}");
            let index = text(&reg, &at(bin_index(repo), Some(DAY))).await;
            assert!(!index.contains("Package: appr\n"), "{repo}: {index}");
        }

        // A yanked source: its import still serves (ruling F452).
        let source = id_of(
            decision_of(&reg, "cran", "appr", "appr_1.0.tar.gz")
                .await
                .unwrap(),
        );
        step(&source, "yank", "yanked").await;
        serves(None, &imported, "the source yanked").await;
        step(&source, "unyank", "published").await;

        // Quarantined, then cleared: the import returns behind the build,
        // so the key stays with the binary it moved to; a yank of the
        // import then changes nothing.
        step(&import, "quarantine", "quarantined").await;
        let after = reg.get(&binary_path("cran", "4.5", "appr", "1.0")).await;
        assert_eq!(after.status, StatusCode::OK);
        assert_eq!(
            format!("sha256:{}", common::sha256_hex(&after.body)),
            built["artifact"]["digest"].as_str().unwrap()
        );
        step(&import, "clear", "published").await;
        serves(None, &after.body, "the import back").await;
        step(&import, "yank", "yanked").await;
        step(&import, "unyank", "published").await;
        serves(None, &after.body, "the import yanked and unyanked").await;
        serves(Some(DAY), &imported, "the past keeps its binary").await;
        reg.stop().await;
    }
}

/// Story 6.5 follow-up F2: a repository may hold a built and an imported
/// binary of one file name (ruling F451); the install sample's `--sysreqs`
/// goes by the one that is served. While that is the import, no record says
/// what it needs; once it is the build, its recorded packages are installed.
#[tokio::test(flavor = "multi_thread")]
async fn the_install_sample_reads_the_record_of_the_served_binary() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("appr", "1.0", "SystemRequirements: libxml2\n");
        let src = ImportUpstream::start().await;
        let imported = src.add_binary(&r_universe_dir("4.5"), "appr", "1.0", "4.5.1");
        let (reg, _) = sched::start(b, &["4.5"], POLICY, "", None).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appr".into()]).await;
        reg.get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        sched::wait_builds(&reg, 60, |j| sched::of(j, "appr").len() == 1).await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        import_now(&reg).await;
        let (runner, _work) = sched::runner(&reg, &FakeEngine::new(), &["4.5"]).await;
        assert_eq!(sched::run_one(&reg, &runner).await.as_deref(), Some("appr"));
        reg.settle().await;
        settle(&reg).await;
        for name in [
            imported_name("appr", "1.0"),
            format!("{TARGET}/4.5/appr_1.0.tar.gz"),
        ] {
            let d = decision_of(&reg, "cran", "appr", &name).await.unwrap();
            assert_eq!(d["state"], "published", "{name}: both are members");
        }
        let served = reg.get(&binary_path("cran", "4.5", "appr", "1.0")).await;
        assert_eq!(served.body, imported);
        let sampler = Sampler::new(&reg, "default/cran", &["appr"]);
        let (code, said, calls) = sampler.run(&reg, None).await;
        assert_eq!(code, 0, "{said}");
        assert!(!calls.contains("apt-get"), "{calls}");
        assert!(said.contains("appr\t1.0\tno_sysreqs_record\t"), "{said}");

        // The import leaves membership and comes back behind the build.
        let import = decision_of(&reg, "cran", "appr", &imported_name("appr", "1.0"))
            .await
            .unwrap();
        let import = import["id"].as_str().unwrap();
        for (transition, state) in [("quarantine", "quarantined"), ("clear", "published")] {
            let r = reg.transition(import, transition).await;
            assert_eq!(r.status, StatusCode::OK, "{transition}: {}", r.json());
            reg.wait_state(import, state).await;
            reg.settle().await;
        }
        let served = reg.get(&binary_path("cran", "4.5", "appr", "1.0")).await;
        assert_ne!(served.body, imported);
        let (code, said, calls) = sampler.run(&reg, None).await;
        assert_eq!(code, 0, "{said}");
        assert!(
            calls.contains("apt-get install -y --no-install-recommends libxml2-dev\nR appr\n"),
            "{calls}"
        );
        assert!(said.contains("appr\t1.0\tok\t"), "{said}");
        reg.stop().await;
    }
}

/// Follow-up review R2: a file stored under an import's name with no
/// import record (its run died between the staging and the record) is
/// neither listed nor served, though published; the next run fetches it
/// again, records it, and it is listed and served.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_without_its_record_is_not_served_until_it_is_recorded() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("appr", "1.0", "");
        let src = ImportUpstream::start().await;
        let imported = src.add_binary(&r_universe_dir("4.5"), "appr", "1.0", "4.5.1");
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appr".into()]).await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        hour_job_done(&reg).await;
        let canonical = binary_path("cran", "4.5", "appr", "1.0");
        assert_eq!(reg.get(&canonical).await.body, imported);
        assert_eq!(src.hits("appr_1.0.tar.gz"), 1);

        {
            use sqlx::Connection;
            let mut db = common::writable_db(&reg).await;
            let n = sqlx::query("DELETE FROM binary_imports")
                .execute(&mut db)
                .await
                .unwrap()
                .rows_affected();
            assert_eq!(n, 1);
            db.close().await.unwrap();
        }
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::NOT_FOUND, "no record, not served");
        let ppm = reg
            .get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(ppm.status, StatusCode::OK);
        assert_eq!(ppm.header("x-package-type"), Some("source"));
        let repo = repo_id(&reg, "cran").await;
        let mut ob = registry_store::Outbox::new();
        ob.job(registry_store::kinds::render_job(repo, Some("appr")));
        ob.job(registry_store::kinds::render_job(repo, None));
        registry_store::LifecycleRepo::write_outbox(
            &reg.state().store,
            ob,
            reg.state().clock.now(),
        )
        .await
        .unwrap();
        reg.settle().await;
        let index = text(&reg, &bin_index("cran")).await;
        assert!(!index.contains("Package: appr\n"), "{index}");

        import_now(&reg).await;
        assert_eq!(src.hits("appr_1.0.tar.gz"), 2, "fetched again");
        let rows = imports(&reg, "").await;
        assert_eq!(rows.len(), 1, "{rows:#?}");
        assert_eq!(rows[0]["outcome"], "imported");
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.body, imported);
        reg.wait_text(&bin_index("cran"), |t| t.contains(&md5_hex(&imported)))
            .await;
        // Recorded: asked no more.
        import_now(&reg).await;
        assert_eq!(src.hits("appr_1.0.tar.gz"), 2);
        reg.stop().await;
    }
}

/// Follow-up review R8, R9, R11: a run is cut short, its job failing (so
/// it runs again) and never completing, when the scheduler stops and when
/// its lease runs out; and a retry that finds the lease of its own dead
/// attempt waits for it and does the work.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_cut_short_fails_and_its_retry_does_the_work() {
    use registry_store::{JobRepo, LeaseRepo};
    for b in backends() {
        let up = CranUpstream::start().await;
        let src = ImportUpstream::start().await;
        for p in ["appa", "appb", "appc"] {
            up.add_package(p, "1.0", "");
            src.add_binary(&r_universe_dir("4.5"), p, "1.0", "4.5.1");
        }
        let (reg, clock) = sched::start(b, &["4.5"], POLICY, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appa".into()]).await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        hour_job_done(&reg).await;
        assert_eq!(src.arrived("appa_1.0.tar.gz"), 1);
        fetch_sources(&reg, "cran", &["appb".into()]).await;

        let store = reg.state().store.clone();
        let builds = reg.state().builds.clone();
        let lease = format!("build.import:{}", repo_id(&reg, "cran").await);
        let id = reg.jobs("build.import").await[0]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let job = store.job(id).await.unwrap().unwrap();
        let run = |stop: tokio::sync::watch::Receiver<bool>| {
            let (builds, job) = (builds.clone(), job.clone());
            tokio::spawn(async move { builds.import(&job, stop).await })
        };
        let within = Duration::from_secs(10);

        // The scheduler stops while appb's file is on its way.
        src.hold("appb_1.0.tar.gz");
        let (stop, rx) = tokio::sync::watch::channel(false);
        let r = run(rx);
        until("appb asked", || src.arrived("appb_1.0.tar.gz") == 1).await;
        stop.send(true).unwrap();
        let out = tokio::time::timeout(within, r).await.expect("prompt");
        assert_eq!(out.unwrap().unwrap_err().code.as_str(), "jobs.lease_lost");
        assert_eq!(
            store.lease_holder(&lease, clock.now()).await.unwrap(),
            None,
            "released"
        );

        // Its lease runs out while the file is on its way.
        let (_stop, rx) = tokio::sync::watch::channel(false);
        let r = run(rx);
        until("appb asked again", || src.arrived("appb_1.0.tar.gz") == 2).await;
        clock.set(clock.now() + 61_000);
        let out = tokio::time::timeout(within, r).await.expect("prompt");
        assert_eq!(out.unwrap().unwrap_err().code.as_str(), "jobs.lease_lost");
        src.release_holds();

        // The job's earlier attempt died holding the lease: the retry waits
        // for it to run out, then imports.
        store
            .acquire_lease(&lease, &format!("{id}:dead"), 3_000, clock.now())
            .await
            .unwrap()
            .expect("free");
        let (_stop, rx) = tokio::sync::watch::channel(false);
        let out = tokio::time::timeout(within * 3, run(rx))
            .await
            .expect("ends");
        out.unwrap().unwrap();
        settle(&reg).await;
        assert_eq!(src.arrived("appb_1.0.tar.gz"), 3);
        let got = reg.get(&binary_path("cran", "4.5", "appb", "1.0")).await;
        assert_eq!(got.status, StatusCode::OK);

        // The registry's own shutdown does not wait for a run's file.
        fetch_sources(&reg, "cran", &["appc".into()]).await;
        src.hold("appc_1.0.tar.gz");
        let r = reg.post("/api/v1/builds/imports", json!({})).await;
        assert_eq!(r.json()["queued"], 1, "{}", r.json());
        until("appc asked", || src.arrived("appc_1.0.tar.gz") == 1).await;
        tokio::time::timeout(Duration::from_secs(20), reg.stop())
            .await
            .expect("the shutdown waits for no import");
        src.release_holds();
    }
}

/// Follow-up review R11: a source that fails to answer three files in a
/// row is left for the run, and the next source is asked for the rest.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_that_keeps_stalling_is_left_for_the_run() {
    for b in backends() {
        let up = CranUpstream::start().await;
        let (slow, good) = (ImportUpstream::start().await, ImportUpstream::start().await);
        let names: Vec<String> = (0..6).map(|i| format!("appk{i}")).collect();
        for n in &names {
            up.add_package(n, "1.0", "");
            slow.add_binary(&r_universe_dir("4.5"), n, "1.0", "4.5.1");
            good.add_binary(&r_universe_dir("4.5"), n, "1.0", "4.5.2");
        }
        slow.stall("appk");
        let build = format!("{POLICY}\nimport_stall = \"1s\"");
        let (reg, _clock) = sched::start(b, &["4.5"], &build, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &names).await;
        // The hour's own run, with `slow` alone.
        enable(&reg, "slow", "r-universe", &slow.url, 10).await;
        hour_job_done(&reg).await;
        assert_eq!(slow.arrived("appk"), 3, "left after three");
        assert!(imports(&reg, "").await.is_empty());
        enable(&reg, "good", "r-universe", &good.url, 20).await;
        import_now(&reg).await;
        assert_eq!(slow.arrived("appk"), 6, "asked again by the next run");
        let rows = imports(&reg, "").await;
        assert_eq!(rows.len(), 6, "{rows:#?}");
        assert!(
            rows.iter()
                .all(|r| r["source"] == "good" && r["outcome"] == "imported"),
            "{rows:#?}"
        );
        reg.stop().await;
    }
}

/// An import job may run twice: a run whose lease ran out (a store that
/// stood still) may have done its work all the same. The second asks no
/// source again for what the first imported or refused, and writes nothing
/// of it twice; only what failed is asked again.
#[tokio::test(flavor = "multi_thread")]
async fn a_job_that_runs_again_repeats_nothing_that_was_done() {
    for b in backends() {
        let (up, src) = (CranUpstream::start().await, ImportUpstream::start().await);
        for n in ["appa", "appb", "appc"] {
            up.add_package(n, "1.0", "");
        }
        let dir = r_universe_dir("4.5");
        src.add_binary(&dir, "appa", "1.0", "4.5.1");
        src.add_binary(&dir, "appb", "1.0", "4.5.1");
        let other = registry_eco_r::fixture::binary_package("appb", "1.0", "4.5.0");
        src.tamper(&dir, "appb", "1.0", other);
        src.add_binary(&dir, "appc", "1.0", "4.5.1");
        src.stall("appc_1.0.tar.gz");
        let build = format!("{POLICY}\nimport_stall = \"1s\"");
        let (reg, _clock) = sched::start(b, &["4.5"], &build, "", this_hour()).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &["appa".into(), "appb".into(), "appc".into()]).await;
        let seq = reg.last_seq().await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        hour_job_done(&reg).await;
        let asked = |n: &str| src.arrived(&format!("{n}_1.0.tar.gz"));
        assert_eq!((asked("appa"), asked("appb"), asked("appc")), (1, 1, 1));
        let first = imports(&reg, "").await;
        assert_eq!(first.len(), 2, "{first:#?}");

        // The same job again, as the reaper leaves one whose completion was
        // refused for its lease.
        let jobs = reg.jobs("build.import").await;
        assert_eq!(jobs.len(), 1, "{jobs:#?}");
        let mut db = common::writable_db(&reg).await;
        let n = sqlx::query(
            "UPDATE jobs SET state = 'failed', finished_at = NULL, not_before = 0
             WHERE kind = 'build.import' AND state = 'done'",
        )
        .execute(&mut db)
        .await
        .unwrap()
        .rows_affected();
        assert_eq!(n, 1);
        sqlx::Connection::close(db).await.unwrap();
        until("asked again", || asked("appc") == 2).await;
        settle(&reg).await;
        assert_eq!(reg.jobs("build.import").await[0]["attempts"], 2);
        assert_eq!((asked("appa"), asked("appb"), asked("appc")), (1, 1, 2));
        assert_eq!(imports(&reg, "").await, first);
        for ty in ["binary.imported", "binary.import_refused"] {
            assert_eq!(events_of(&reg, seq, ty).await.len(), 1, "{ty}");
        }
        reg.stop().await;
    }
}

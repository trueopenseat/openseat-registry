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
//! - crit 3 and 4: a built binary is served over an imported one for the
//!   same key, the imported one kept; the coverage report counts both by
//!   origin; the planner builds nothing where an import serves.
//! - crit 5: the release notes list each source kind's legal status, and
//!   no source ships enabled.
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

/// Saves `name` (`kind` at `url`), records a passed terms check and
/// enables it.
async fn enable(reg: &Reg, name: &str, kind: &str, url: &str, priority: i64) {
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
            json!({ "outcome": "passed", "reference": format!("LEGAL-{name}") }),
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
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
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
                    json!({ "outcome": "passed", "reference": "LEGAL-42 (terms of 2026-12-01)" }),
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
        assert!(checked[0]["principal"].is_object(), "{}", checked[0]);
        // A failed check turns the source off, audited as such.
        let r = reg
            .post(
                &format!("{SOURCES}/ru/terms-check"),
                json!({ "outcome": "failed", "reference": "LEGAL-43" }),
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
            (json!({ "outcome": "maybe", "reference": "x" }), "outcome"),
            (
                json!({ "outcome": "passed", "reference": " " }),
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
                json!({ "outcome": "passed", "reference": "x" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        let anon = reg.get(SOURCES).await;
        assert_eq!(anon.status, StatusCode::UNAUTHORIZED);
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
        for p in ["appa", "appb", "evilr", "secretpkg"] {
            up.add_package(p, "1.0", "");
        }
        let src = ImportUpstream::start().await;
        let appa = src.add_binary(&r_universe_dir("4.5"), "appa", "1.0", "4.5.1");
        src.add_binary(&r_universe_dir("4.5"), "evilr", "1.0", "4.5.1");
        src.add_binary(&r_universe_dir("4.5"), "secretpkg", "1.0", "4.5.1");
        // Posit offers appb, and appa too: the r-universe source comes
        // first (priority), so appa is asked of it only.
        let appb = src.add_binary(&posit_dir("4.5"), "appb", "1.0", "4.5.2");
        src.add_binary(&posit_dir("4.5"), "appa", "1.0", "4.5.2");
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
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

        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        enable(&reg, "ppm", "posit-ppm", &src.url, 20).await;
        let seq = reg.last_seq().await;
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
        let got = reg.get(&binary_path("cran", "4.5", "evilr", "1.0")).await;
        assert_eq!(got.status, StatusCode::FORBIDDEN);
        assert_eq!(got.header("x-openseat-error"), Some("artifact.quarantined"));
        assert!(!got.body.starts_with(&[0x1f, 0x8b]), "no archive bytes");
        let ppm = reg
            .get_with(&ppm_path("cran", "evilr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_ne!(ppm.header("x-package-type"), Some("binary"));

        // INV-10: the private proxy's package was never asked for; every
        // request to the sources was a GET without a body.
        assert_eq!(src.hits("secretpkg"), 0, "{:?}", src.requests());
        assert!(
            imports(&reg, "?repository=default/internal")
                .await
                .is_empty()
        );
        for (method, path, body) in src.requests() {
            assert_eq!((method.as_str(), body), ("GET", 0), "{path}");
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
        up.add_package("appa", "1.0", "");
        let src = ImportUpstream::start().await;
        src.add_binary(&r_universe_dir("4.5"), "appa", "1.0", "4.5.1");
        let binscan = format!(
            "\n[scanners.binscan]\nrequired = true\nmedia_types = [\"{}\"]\negress = \"none\"\n",
            sched::BIN_MT
        );
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, &binscan, None).await;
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
        assert_eq!(got.status, StatusCode::FORBIDDEN);
        assert_eq!(got.header("x-openseat-error"), Some("artifact.quarantined"));
        assert!(!got.body.starts_with(&[0x1f, 0x8b]), "no archive bytes");
        reg.stop().await;
    }
}

/// Crit 3 and 4 (R9): `appr`'s on-demand build is queued, then its binary
/// is imported and served; when the build lands, the built binary is listed
/// and served at the canonical and PPM paths (built over imported), and the
/// imported one stays published, unlisted. `apps`, imported first, gets no
/// build when a client's demand plans it (the import saved it). The
/// coverage report counts both and breaks the share down by origin.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_crit4_built_over_imported_and_coverage_by_origin() {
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
        let (reg, _clock) = sched::start(b, &["4.5"], &build, "", None).await;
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

        // The build lands: built over imported.
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        assert_eq!(sched::run_one(&reg, &runner).await.as_deref(), Some("appr"));
        reg.settle().await;
        let built = reg
            .files("cran", "appr")
            .await
            .into_iter()
            .find(|d| d["artifact"]["filename"] == format!("{TARGET}/4.5/appr_1.0.tar.gz"))
            .expect("the built binary");
        assert_eq!(built["state"], "published");
        assert_eq!(built["publish_basis"], "derived");
        let kept = decision_of(&reg, "cran", "appr", &imported_name("appr", "1.0"))
            .await
            .unwrap();
        assert_eq!(kept["state"], "published", "kept: {kept}");
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_ne!(got.body, imported, "the built binary is served");
        assert_eq!(
            format!("sha256:{}", common::sha256_hex(&got.body)),
            built["artifact"]["digest"].as_str().unwrap()
        );
        let ppm = reg
            .get_with(&ppm_path("cran", "appr", "1.0"), &[("user-agent", R45)])
            .await;
        assert_eq!(ppm.header("x-package-type"), Some("binary"));
        assert_eq!(ppm.body, got.body);
        let index = String::from_utf8_lossy(&reg.get(&bin_index("cran")).await.body).into_owned();
        assert_eq!(index.matches("Package: appr\n").count(), 1, "{index}");
        assert!(
            index.contains(&format!("MD5sum: {}\n", md5_hex(&got.body))),
            "{index}"
        );
        assert!(!index.contains(&md5_hex(&imported)), "{index}");

        // Crit 4: both count, by origin.
        let report = reg.admin_get("/api/v1/builds/coverage").await.json();
        let m = &report["targets"][0]["r_minors"][0];
        assert_eq!(m["r_minor"], "4.5", "{report}");
        assert_eq!(
            (m["covered"].as_i64(), m["packages"].as_i64()),
            (Some(2), Some(3))
        );
        assert_eq!(m["by_origin"]["built"]["covered"], 1, "{m}");
        assert_eq!(m["by_origin"]["import:ru"]["covered"], 1, "{m}");
        let share = m["by_origin"]["import:ru"]["share"].as_f64().unwrap();
        assert!((share - 1.0 / 3.0).abs() < 1e-9, "{m}");
        let md = reg
            .admin_get("/api/v1/builds/coverage?format=markdown")
            .await;
        let md = String::from_utf8_lossy(&md.body).into_owned();
        assert!(
            md.contains("R 4.5 covered by origin: built 1 (33.33 %), import:ru 1 (33.33 %)"),
            "{md}"
        );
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
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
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
        let tampered = "pkg042";
        src.tamper(
            &r_universe_dir("4.5"),
            tampered,
            "1.0",
            registry_eco_r::fixture::binary_package(tampered, "1.0", "4.5.0"),
        );
        let (reg, clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        sched::proxy(&reg, "cran", &up.url).await;
        fetch_sources(&reg, "cran", &names).await;
        enable(&reg, "ru", "r-universe", &src.url, 10).await;
        let seq = reg.last_seq().await;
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
        // The tampered file is not asked for again.
        let before = src.hits(&format!("{tampered}_1.0.tar.gz"));
        assert_eq!(before, 1);
        import_now(&reg).await;
        assert_eq!(src.hits(&format!("{tampered}_1.0.tar.gz")), before);
        reg.stop().await;
    }
}

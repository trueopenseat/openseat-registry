//! E06 story 6.3 (R7, R8): the coverage report and the triage of failed
//! builds, on SQLite and Postgres, with the fake engine.
//!
//! - crit 1: `GET /api/v1/builds/coverage` over an imported, dated
//!   snapshot answers per target and R minor (count, share, the packages
//!   without a binary with their reason, the ranking source and date), and
//!   `registry.build.coverage{target}` exports the same share;
//! - crit 2: fixture builds failing for a missing system library, a compile
//!   error, a blocked dependency, a timeout and a runner crash are classed,
//!   start untriaged and are triaged through `/api/v1` (audited);
//!   `registry.build.untriaged_failures` is untriaged over attempted;
//! - crit 3: a build dead for infrastructure is retried with backoff, never
//!   negative-cached, and the build it blocked is planned again; a compile
//!   failure stays in the negative cache;
//! - a lost lease is an infrastructure attempt the metrics show, and a
//!   refused heartbeat names its reason (deferred ci-podman-crit5-leaselost);
//! - crit 4 tooling at fixture scale: the RC-evidence export over the
//!   recorded CRAN sample, and the install-sample procedure
//!   (`scripts/coverage-install-sample.sh`) on binaries built with this
//!   host's R (when R is here; `REGISTRY_TEST_REQUIRE_R=1` requires it).
//!   The real top-5,000 reference run is the owner's (pre-ship gate).
//!
//! Its own test binary: it installs the process-wide meter provider, and
//! its tests run one at a time (each reads gauges its registry exports).

#![cfg(feature = "test-fixtures")]

mod common;

use common::build::{TARGET, image, worker_token};
use common::sched::{self, hosted, of, one, publish, quiet, wait_builds};
use common::{Backend, Reg, backends, config_text_timed, start_text_clocked};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use registry_runner::Runner;
use registry_runner::fake::FakeEngine;
use registry_types::time::OffsetClock;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// The tests of this binary run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Meters {
    provider: SdkMeterProvider,
    exporter: InMemoryMetricExporter,
}

/// The process-wide meter provider, installed once.
fn meters() -> &'static Meters {
    static M: OnceLock<Meters> = OnceLock::new();
    M.get_or_init(|| {
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        opentelemetry::global::set_meter_provider(provider.clone());
        Meters { provider, exporter }
    })
}

/// The newest exported value of gauge `name` at the point whose attributes
/// include `attrs`.
fn gauge(name: &str, attrs: &[(&str, &str)]) -> Option<f64> {
    let m = meters();
    m.provider.force_flush().unwrap();
    let mut last = None;
    for rm in m.exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for metric in sm.metrics().filter(|x| x.name() == name) {
                let matches = |kv: &mut dyn Iterator<Item = &opentelemetry::KeyValue>| {
                    let kv: Vec<_> = kv
                        .map(|kv| (kv.key.as_str().to_owned(), kv.value.to_string()))
                        .collect();
                    attrs
                        .iter()
                        .all(|(k, v)| kv.iter().any(|(a, b)| a == k && b == v))
                };
                match metric.data() {
                    AggregatedMetrics::F64(MetricData::Gauge(g)) => {
                        for p in g.data_points() {
                            if matches(&mut p.attributes()) {
                                last = Some(p.value());
                            }
                        }
                    }
                    AggregatedMetrics::I64(MetricData::Gauge(g)) => {
                        for p in g.data_points() {
                            if matches(&mut p.attributes()) {
                                last = Some(p.value() as f64);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    last
}

/// Waits (up to 60 s) until gauge `name` at `attrs` is `want`.
async fn wait_gauge(name: &str, attrs: &[(&str, &str)], want: f64) {
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let got = gauge(name, attrs);
        if got.is_some_and(|g| (g - want).abs() < 1e-9) {
            return;
        }
        assert!(
            Instant::now() < until,
            "{name} {attrs:?}: {got:?}, wanted {want}"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// Fast timings; `lease_ttl` as given.
fn timings(lease_ttl: &str) -> String {
    format!(
        r#"
[proxy]
min_metadata_refresh = "1s"
min_sync = "1s"
[jobs]
poll_interval = "50ms"
backoff_base = "50ms"
backoff_max = "200ms"
lease_ttl = "{lease_ttl}"
[scheduler]
renew_every = "200ms"
tick = "300ms"
[first_fetch]
retry_after = "1s"
"#
    )
}

/// A registry building R 4.5 on the target with `build` lines in `[build]`.
async fn start(b: Backend, build: &str, lease_ttl: &str) -> Reg {
    start_minors(b, &["4.5"], build, lease_ttl).await
}

async fn start_minors(b: Backend, minors: &[&str], build: &str, lease_ttl: &str) -> Reg {
    let dir = tempfile::tempdir().unwrap();
    let scanners = sched::osv(dir.path());
    let mut text = config_text_timed(b, dir.path(), &scanners, &timings(lease_ttl)).await;
    text.push_str(&common::build::build_section(minors, build));
    let clock = Arc::new(OffsetClock::at(registry_types::time::now_ms()));
    start_text_clocked(b, dir, &text, registry_server::app::type_registry(), clock).await
}

/// The `[build]` line of a snapshot written to `dir`.
fn snapshot(dir: &Path, ranking: &str, packages: &str, top: u32) -> String {
    let (r, p) = (dir.join("ranking.csv"), dir.join("PACKAGES"));
    std::fs::write(&r, ranking).unwrap();
    std::fs::write(&p, packages).unwrap();
    format!(
        "coverage = {{ ranking = \"{}\", packages = \"{}\", top = {top} }}",
        r.display(),
        p.display()
    )
}

/// Runs build jobs until none is leasable three times in a row and none
/// is leased or waiting out a retry (bounded: 120 s).
async fn run_all(reg: &Reg, runner: &Runner) {
    let until = Instant::now() + Duration::from_secs(120);
    let mut idle = 0;
    while idle < 3 {
        assert!(
            Instant::now() < until,
            "builds never settled: {:#?}",
            reg.jobs("build").await
        );
        match runner.run_once("1s").await.expect("a lease") {
            Some(_) => idle = 0,
            None => {
                let busy = reg.jobs("build").await.iter().any(|j| {
                    matches!(j["state"].as_str(), Some("leased" | "failed"))
                        || (j["state"] == "queued" && !sched::parked(j))
                });
                idle = if busy { 0 } else { idle + 1 };
            }
        }
    }
}

fn find<'a>(items: &'a [Value], package: &str) -> &'a Value {
    items
        .iter()
        .find(|f| f["package"] == package)
        .unwrap_or_else(|| panic!("{package}: {items:#?}"))
}

async fn failures(reg: &Reg, query: &str) -> Vec<Value> {
    let r = reg
        .admin_get(&format!("/api/v1/builds/failures{query}"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    r.json()["items"].as_array().unwrap().clone()
}

fn minor<'a>(report: &'a Value, m: &str) -> &'a Value {
    report["targets"][0]["r_minors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["r_minor"] == m)
        .unwrap()
}

const RANKING: &str = "# source: fixture ranking (story 6.3 test)\n\
# date: 2026-12-01\n\
package,count\n\
appa,100\nappb,90\nappc,80\nappd,70\napptime,60\nappcrash,50\nappe,40\n";

/// appb's index entry names a package outside the index (a Bioconductor
/// one): listed, not counted. appe is never published (not yet built).
const PACKAGES: &str = "Package: appa\nVersion: 1.0\nImports: depx\n\n\
Package: appb\nVersion: 1.0\nImports: BiocGenerics\n\n\
Package: appc\nVersion: 1.0\n\n\
Package: appd\nVersion: 1.0\nImports: depz\n\n\
Package: apptime\nVersion: 1.0\n\n\
Package: appcrash\nVersion: 1.0\n\n\
Package: appe\nVersion: 1.0\n\n\
Package: depx\nVersion: 1.0\n\n\
Package: depz\nVersion: 1.0\n";

/// How a missing system library shows in a real build's log.
const MISSING_HEADER: &str = "xml.c:3:10: fatal error: libxml/parser.h: No such file or directory\n\
compilation terminated.\nERROR: compilation failed for package 'depz'";

#[tokio::test(flavor = "multi_thread")]
async fn crit1_crit2_the_report_answers_and_failures_are_classed_and_triaged() {
    let _serial = SERIAL.lock().await;
    meters();
    for b in backends() {
        let files = tempfile::tempdir().unwrap();
        let reg = start(b, &snapshot(files.path(), RANKING, PACKAGES, 5_000), "15s").await;
        hosted(&reg, "internal-r").await;
        // No build yet: the report answers, every package not yet built.
        let r = reg.admin_get("/api/v1/builds/coverage").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(minor(&r.json(), "4.5")["covered"], 0);

        for (p, extra) in [
            ("depx", ""),
            ("depz", ""),
            ("appa", "Imports: depx\n"),
            ("appb", ""),
            ("appc", ""),
            ("appd", "Imports: depz\n"),
            ("apptime", ""),
            ("appcrash", ""),
        ] {
            publish(&reg, "internal-r", p, "1.0", extra).await;
        }
        wait_builds(&reg, 60, |j| j.len() == 8).await;
        quiet(&reg).await;
        let fake = FakeEngine::new()
            .failing(&["appc"])
            .log_failure("depz", MISSING_HEADER)
            .times_out(&["apptime"])
            .exit_code("appcrash", 125);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_all(&reg, &runner).await;

        // Crit 1: per target and R minor, with reasons and the source.
        let r = reg.admin_get("/api/v1/builds/coverage").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let report = r.json();
        assert_eq!(
            report["ranking"]["source"],
            "fixture ranking (story 6.3 test)"
        );
        assert_eq!(report["ranking"]["date"], "2026-12-01");
        assert_eq!(report["closure"]["packages"], 9);
        assert_eq!(report["closure"]["outside_index"], json!(["BiocGenerics"]));
        assert_eq!(report["targets"][0]["target"], TARGET);
        let m = minor(&report, "4.5");
        assert_eq!(m["current"], true);
        assert_eq!(
            (m["covered"].as_u64(), m["packages"].as_u64()),
            (Some(3), Some(9))
        );
        assert!((m["share"].as_f64().unwrap() - 3.0 / 9.0).abs() < 1e-9);
        assert_eq!(m["passable"], false);
        let missing = m["missing"].as_array().unwrap();
        let reason = |p: &str| find(missing, p)["reason"].as_str().unwrap().to_owned();
        assert_eq!(reason("appc"), "failed");
        assert_eq!(find(missing, "appc")["class"], "compile");
        assert_eq!(reason("depz"), "failed");
        assert_eq!(find(missing, "depz")["class"], "system_requirement");
        assert_eq!(reason("apptime"), "failed");
        assert_eq!(reason("appcrash"), "failed");
        assert_eq!(find(missing, "appcrash")["class"], "infrastructure");
        assert_eq!(reason("appd"), "blocked_by");
        assert_eq!(find(missing, "appd")["blocked_by"]["package"], "depz");
        assert_eq!(reason("appe"), "not_yet_built");
        assert_eq!(find(missing, "appe")["job"], "none");
        assert_eq!(m["by_reason"]["failed"], 4);
        let sample: Vec<&str> = m["install_sample"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["package"].as_str().unwrap())
            .collect();
        let mut sorted = sample.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, ["appa", "appb", "depx"], "covered binaries only");
        wait_gauge(
            openseat_telemetry::names::BUILD_COVERAGE,
            &[("target", TARGET), ("r_minor", "4.5")],
            3.0 / 9.0,
        )
        .await;

        // Crit 2: every class, each untriaged; the blocked one was never
        // attempted.
        let all = failures(&reg, "").await;
        assert_eq!(all.len(), 5, "{all:#?}");
        for (p, class, attempted) in [
            ("depz", "system_requirement", true),
            ("appc", "compile", true),
            ("appd", "dependency_blocked", false),
            ("apptime", "timeout", true),
            ("appcrash", "infrastructure", true),
        ] {
            let f = find(&all, p);
            assert_eq!(f["class"], class, "{f:#}");
            assert_eq!(f["attempted"], attempted, "{f:#}");
            assert_eq!(f["state"], "untriaged", "{f:#}");
        }
        assert_eq!(find(&all, "depz")["rule"], "1:missing_header");
        assert_eq!(find(&all, "appc")["rule"], "1:default");
        assert_eq!(find(&all, "apptime")["rule"], "1:timeout");
        assert!(
            find(&all, "appcrash")["message"]
                .as_str()
                .unwrap()
                .contains("runner.infrastructure"),
            "{:#}",
            find(&all, "appcrash")
        );
        // Attempted: depx, depz, appa, appb, appc, apptime, appcrash (7);
        // untriaged among them: depz, appc, apptime, appcrash.
        let stats = &report["targets"][0]["failures"];
        assert_eq!(
            (stats["attempted"].as_u64(), stats["untriaged"].as_u64()),
            (Some(7), Some(4))
        );
        wait_gauge(
            openseat_telemetry::names::BUILD_UNTRIAGED_FAILURES,
            &[("target", TARGET)],
            4.0 / 7.0,
        )
        .await;
        assert_eq!(
            failures(&reg, "?class=compile").await.len(),
            1,
            "filtered by class"
        );

        // Triage through /api/v1, audited.
        let id = find(&all, "appc")["id"].as_str().unwrap().to_owned();
        let path = format!("/api/v1/builds/failures/{id}/triage");
        let r = reg.post(&path, json!({ "note": "" })).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        let r = reg.post(&path, json!({ "note": "x".repeat(1001) })).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        let r = reg
            .post(
                &format!(
                    "/api/v1/builds/failures/{}/triage",
                    registry_types::id::JobId::new()
                ),
                json!({ "note": "n" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.json());
        let worker = worker_token(&reg, "not-an-admin").await;
        let r = reg
            .send(
                reg.http
                    .post(format!("{}{path}", reg.base))
                    .bearer_auth(&worker)
                    .json(&json!({ "note": "n" })),
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
        let r = reg
            .post(&path, json!({ "note": "upstream bug: fails on gcc 13" }))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let f = r.json();
        assert_eq!(f["state"], "triaged");
        assert_eq!(f["triage"]["note"], "upstream bug: fails on gcc 13");
        assert_eq!(f["triage"]["by"]["kind"], "bootstrap_admin");
        let got = reg
            .admin_get(&format!("/api/v1/builds/failures/{id}"))
            .await;
        assert_eq!(got.json()["state"], "triaged");
        let ev = reg
            .admin_get("/api/v1/events?type=build.failure_triaged")
            .await
            .json();
        let ev = &ev["items"].as_array().unwrap()[0];
        assert_eq!(ev["subject"]["kind"], "build_failure", "{ev:#}");
        assert_eq!(ev["subject"]["id"], id.as_str());
        assert_eq!(ev["payload"]["class"], "compile");
        assert_eq!(ev["payload"]["note"], "upstream bug: fails on gcc 13");
        assert_eq!(failures(&reg, "?state=untriaged").await.len(), 4);
        assert_eq!(failures(&reg, "?state=triaged").await.len(), 1);
        wait_gauge(
            openseat_telemetry::names::BUILD_UNTRIAGED_FAILURES,
            &[("target", TARGET)],
            3.0 / 7.0,
        )
        .await;
        wait_gauge(
            openseat_telemetry::names::BUILD_FAILURES,
            &[
                ("target", TARGET),
                ("class", "compile"),
                ("state", "triaged"),
            ],
            1.0,
        )
        .await;

        // The RC-evidence export: dated, naming its ranking source.
        let r = reg
            .admin_get("/api/v1/builds/coverage?format=markdown")
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(
            r.header("content-type")
                .unwrap()
                .starts_with("text/markdown")
        );
        assert!(
            r.header("content-disposition")
                .unwrap()
                .contains("ranking-2026-12-01.md")
        );
        let md = common::build::text(&r);
        assert!(
            md.contains("- Ranking source: fixture ranking (story 6.3 test)"),
            "{md}"
        );
        assert!(md.contains("- Ranking date: 2026-12-01"), "{md}");
        assert!(
            md.contains("| 4.5 | yes | 3 | 9 | 33.33 % | not met |"),
            "{md}"
        );
        assert!(md.contains("| compile | 0 | 1 |"), "{md}");
        // Only admins read it.
        let r = reg.get("/api/v1/builds/coverage").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        reg.stop().await;
    }
}

/// Crit 3: a build dead for infrastructure (every attempt's engine
/// failed) is not negative-cached: once `retry_after` has passed it is
/// queued again, and the build it blocked is planned again; both build. A
/// compile failure stays failed. Each infrastructure attempt shows in
/// `registry.build.infrastructure_attempts{reason="runner"}`.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_infrastructure_failures_retry_and_package_failures_do_not() {
    let _serial = SERIAL.lock().await;
    meters();
    for b in backends() {
        let reg = start(b, "retry_after = \"1s\"\nretry_max = \"2s\"", "15s").await;
        hosted(&reg, "internal-r").await;
        // No snapshot imported: no report, the failures still listed.
        let r = reg.admin_get("/api/v1/builds/coverage").await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.json());
        assert_eq!(r.json()["code"], "request.not_found");
        publish(&reg, "internal-r", "flakydep", "1.0", "").await;
        publish(
            &reg,
            "internal-r",
            "usesflaky",
            "1.0",
            "Imports: flakydep\n",
        )
        .await;
        publish(&reg, "internal-r", "broken", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 3).await;
        quiet(&reg).await;
        // A runner whose engine fails flakydep's builds (exit 125).
        let bad = FakeEngine::new()
            .exit_code("flakydep", 125)
            .failing(&["broken"]);
        let (runner, _w1) = sched::runner(&reg, &bad, &["4.5"]).await;
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let jobs = reg.jobs("build").await;
            if one(&jobs, "flakydep")["state"] == "dead" {
                break;
            }
            assert!(Instant::now() < until, "{jobs:#?}");
            runner.run_once("1s").await.unwrap();
        }
        // Dead, no key: an infrastructure failure, never the negative
        // cache; its dependant blocked by it.
        let all = failures(&reg, "").await;
        let dead = find(&all, "flakydep").clone();
        assert_eq!(dead["class"], "infrastructure", "{dead:#}");
        assert_eq!(find(&all, "usesflaky")["class"], "dependency_blocked");
        assert_eq!(find(&all, "usesflaky")["blocked_by"]["package"], "flakydep");
        assert_eq!(find(&all, "broken")["class"], "compile");
        wait_gauge(
            openseat_telemetry::names::BUILD_INFRASTRUCTURE_ATTEMPTS,
            &[("target", TARGET), ("reason", "runner")],
            3.0,
        )
        .await;
        // The retry sweep queues it again after its backoff; the dependant
        // is planned again and parked on it.
        let failed_at = ms_of(dead["failed_at"].as_str().unwrap());
        let jobs = wait_builds(&reg, 60, |j| {
            one(j, "flakydep")["state"] == "queued" && sched::parked(one(j, "usesflaky"))
        })
        .await;
        let retried = one(&jobs, "flakydep");
        let at = ms_of(retried["not_before"].as_str().unwrap());
        assert!(at >= failed_at + 1_000, "the backoff: {at} vs {failed_at}");
        assert_eq!(retried["attempts"], 0);
        assert!(failures(&reg, "?class=infrastructure").await.is_empty());
        // A working runner builds both; the compile failure is not retried.
        let good = FakeEngine::new().failing(&["broken"]);
        let (runner, _w2) = sched::runner(&reg, &good, &["4.5"]).await;
        run_all(&reg, &runner).await;
        let jobs = reg.jobs("build").await;
        for p in ["flakydep", "usesflaky"] {
            assert_eq!(one(&jobs, p)["state"], "done", "{p}: {jobs:#?}");
        }
        assert_eq!(one(&jobs, "broken")["attempts"], 1, "never retried");
        let all = failures(&reg, "").await;
        assert_eq!(all.len(), 1, "{all:#?}");
        assert_eq!(find(&all, "broken")["class"], "compile");
        // The binaries are published.
        let r = reg
            .get(&sched::binary_path("internal-r", "4.5", "usesflaky", "1.0"))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(of(&jobs, "flakydep").len() == 1);
        reg.stop().await;
    }
}

/// The milliseconds of a `YYYY-MM-DDTHH:MM:SS.mmmZ` time.
fn ms_of(t: &str) -> i64 {
    let day = registry_types::time::parse_utc_date(&t[..10]).unwrap();
    let n = |r: std::ops::Range<usize>| t[r].parse::<i64>().unwrap();
    day + n(11..13) * 3_600_000 + n(14..16) * 60_000 + n(17..19) * 1_000 + n(20..23)
}

/// Leases `build` jobs as an admin (every pool), waiting `wait`.
async fn lease(reg: &Reg, wait: &str) -> Vec<Value> {
    let digest = image("4.5").rsplit_once('@').unwrap().1;
    let r = reg
        .post(
            "/api/v1/jobs/lease",
            json!({
                "kinds": ["build"],
                "capabilities": [registry_worker_kit::build::capability(TARGET, "4.5", digest)],
                "max": 1,
                "wait": wait,
                "worker": "vanishing-runner",
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    r.json()["jobs"].as_array().unwrap().clone()
}

async fn heartbeat(reg: &Reg, j: &Value) -> common::Resp {
    let path = format!("/api/v1/jobs/{}/heartbeat", j["id"].as_str().unwrap());
    reg.post(&path, json!({ "fencing": j["fencing"] })).await
}

/// Deferred ci-podman-crit5-leaselost: a runner that vanishes loses its
/// lease; the attempt counts in `registry.build.infrastructure_attempts
/// {reason="lease_lost"}` (a later retry does not hide it), the job dead
/// after its attempts classes `infrastructure`, and a refused heartbeat
/// names its reason: `expired` while the job is not leased again,
/// `fencing` once another lease holds it. Leases of 2 s: nothing here
/// heartbeats.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_lease_is_an_infrastructure_failure_and_its_refusal_names_why() {
    let _serial = SERIAL.lock().await;
    meters();
    for b in backends() {
        let reg = start(b, "", "2s").await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "vanishing", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 1).await;
        quiet(&reg).await;
        let mut leases = Vec::new();
        let until = Instant::now() + Duration::from_secs(90);
        while leases.len() < 3 {
            assert!(Instant::now() < until, "{:#?}", reg.jobs("build").await);
            leases.extend(lease(&reg, "1s").await);
        }
        // The second lease holds a newer fencing number than the first.
        let r = heartbeat(&reg, &leases[0]).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["detail"]["reason"], "fencing", "{}", r.json());
        let dead = wait_builds(&reg, 60, |j| one(j, "vanishing")["state"] == "dead").await;
        assert_eq!(one(&dead, "vanishing")["last_error"], "lease expired");
        let r = heartbeat(&reg, &leases[2]).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["detail"]["reason"], "expired", "{}", r.json());
        let all = failures(&reg, "").await;
        assert_eq!(find(&all, "vanishing")["class"], "infrastructure");
        // A job that finished meanwhile (here: called off) refuses its
        // holder's heartbeat as `ended`.
        publish(&reg, "internal-r", "ending", "1.0", "").await;
        wait_builds(&reg, 60, |j| of(j, "ending").len() == 1).await;
        quiet(&reg).await;
        let until = Instant::now() + Duration::from_secs(30);
        let held = loop {
            if let Some(j) = lease(&reg, "1s").await.into_iter().next() {
                break j;
            }
            assert!(Instant::now() < until, "{:#?}", reg.jobs("build").await);
        };
        let r = reg
            .post(
                &format!("/api/v1/jobs/{}/result", held["id"].as_str().unwrap()),
                json!({ "fencing": held["fencing"], "idempotency_key": held["idempotency_key"],
                        "outcome": "cancelled" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let r = heartbeat(&reg, &held).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["detail"]["reason"], "ended", "{}", r.json());
        wait_gauge(
            openseat_telemetry::names::BUILD_INFRASTRUCTURE_ATTEMPTS,
            &[("target", TARGET), ("reason", "lease_lost")],
            3.0,
        )
        .await;
        reg.stop().await;
    }
}

const FIXTURE_TOP: &str = include_str!("../../registry-build/tests/fixtures/coverage/top.csv");
const FIXTURE_PACKAGES: &str =
    include_str!("../../registry-build/tests/fixtures/coverage/PACKAGES");

/// Crit 4's tooling at fixture scale: the recorded CRAN sample (cranlogs'
/// top 100, their real 141-package closure) as the imported snapshot,
/// three of its packages built; the evidence export names the recorded
/// source and date and the 85 % / 3 % thresholds. With R on this host,
/// the install-sample procedure installs each sampled binary into an
/// empty library and confirms it installed as the binary (its `Built`
/// line is the binary's, not a new build's).
#[tokio::test(flavor = "multi_thread")]
async fn crit4_tooling_the_evidence_export_and_the_install_sample_at_fixture_scale() {
    let _serial = SERIAL.lock().await;
    meters();
    let rscript = std::process::Command::new("Rscript")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let required = std::env::var("REGISTRY_TEST_REQUIRE_R").is_ok_and(|v| v == "1");
    assert!(
        rscript || !required,
        "REGISTRY_TEST_REQUIRE_R=1 but Rscript is not on PATH"
    );
    // With R, the binaries are built with this host's R (R 4.3 here and
    // in CI): the target builds that minor only.
    let host_minor = if rscript {
        host_r_minor()
    } else {
        "4.5".to_owned()
    };
    for b in backends() {
        let files = tempfile::tempdir().unwrap();
        let releases = format!(
            "r_releases = {{ \"4.1\" = \"2021-05-18\", \"4.2\" = \"2022-04-22\", \"{host_minor}\" = \"2023-04-21\" }}"
        );
        let build = format!(
            "{}\n{releases}",
            snapshot(files.path(), FIXTURE_TOP, FIXTURE_PACKAGES, 5_000)
        );
        let reg = start_minors(b, &[host_minor.as_str()], &build, "15s").await;
        hosted(&reg, "internal-r").await;
        // Three real names of the sample, as fixture sources.
        for p in ["rlang", "glue", "magrittr"] {
            publish(&reg, "internal-r", p, "1.0", "").await;
        }
        wait_builds(&reg, 60, |j| j.len() == 3).await;
        quiet(&reg).await;
        let fake = if rscript {
            FakeEngine::new().host_r()
        } else {
            FakeEngine::new()
        };
        let (runner, _work) = sched::runner(&reg, &fake, &[host_minor.as_str()]).await;
        run_all(&reg, &runner).await;
        let report = reg.admin_get("/api/v1/builds/coverage").await.json();
        assert_eq!(report["ranking"]["date"], "2026-12-23");
        assert_eq!(report["ranking"]["ranked"], 100);
        assert_eq!(report["closure"]["packages"], 141);
        let m = minor(&report, &host_minor);
        assert_eq!(m["covered"], 3);
        assert_eq!(m["by_reason"]["not_yet_built"], 138);
        let r = reg
            .admin_get("/api/v1/builds/coverage?format=markdown")
            .await;
        let md = common::build::text(&r);
        assert!(
            md.contains("- Ranking source: cranlogs.r-pkg.org /top/last-month/100"),
            "{md}"
        );
        assert!(md.contains("- Ranking date: 2026-12-23"), "{md}");
        assert!(
            md.contains("top 5000 ranked (100 named) plus closure = 141 packages"),
            "{md}"
        );
        assert!(md.contains("OKR-2 Passable >= 85.00 %"), "{md}");
        assert!(md.contains("untriaged failures < 3.00 %"), "{md}");
        if rscript {
            install_sample(&reg, &host_minor).await;
        } else {
            eprintln!("Rscript is not on this host: the install-sample procedure not run");
        }
        reg.stop().await;
    }
}

/// This host's R minor (`4.3` for R 4.3.3).
fn host_r_minor() -> String {
    let out = std::process::Command::new("Rscript")
        .args(["-e", "cat(R.version$major, '.', strsplit(R.version$minor, '.', fixed = TRUE)[[1]][1], sep = '')"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Runs `scripts/coverage-install-sample.sh` on this host's R (`host`
/// engine: an empty library per package instead of a clean container).
async fn install_sample(reg: &Reg, minor: &str) {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/coverage-install-sample.sh");
    let out_dir = tempfile::tempdir().unwrap();
    let report = out_dir.path().join("install-sample.tsv");
    let (base, token, minor) = (reg.base.clone(), reg.token.clone(), minor.to_owned());
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("bash")
            .arg(&script)
            .args(["--registry", &base, "--repo", "default/internal-r"])
            .args(["--target", TARGET, "--minor", &minor, "--sample", "50"])
            .args(["--engine", "host", "--out"])
            .arg(&report)
            .env("OSR_TOKEN", token)
            .output()
            .map(|o| (o, std::fs::read_to_string(&report).unwrap_or_default()))
    })
    .await
    .unwrap()
    .unwrap();
    let (o, tsv) = out;
    let log = format!(
        "{}\n{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "{log}");
    let rows: Vec<&str> = tsv.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(rows.len(), 3, "{tsv}\n{log}");
    for p in ["rlang", "glue", "magrittr"] {
        assert!(
            rows.iter()
                .any(|r| r.starts_with(&format!("{p}\t1.0\tok\t"))),
            "{p}: {tsv}\n{log}"
        );
    }
}

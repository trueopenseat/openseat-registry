//! E06 story 6.3 (R7, R8): the coverage report and the triage of failed
//! builds, on SQLite and Postgres, with the fake engine.
//!
//! - crit 1: `GET /api/v1/builds/coverage` over an imported, dated
//!   snapshot answers per target and R minor (count, share, the packages
//!   without a binary with their reason, the ranking source and date), and
//!   `registry.build.coverage{target}` exports the current R minor's share
//!   and `registry.build.minor_coverage{target,r_minor}` each minor's;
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
    start_timed(b, minors, build, &timings(lease_ttl)).await.0
}

/// A registry with these timings, and its config text without `[build]`
/// (to restart it with another).
async fn start_timed(b: Backend, minors: &[&str], build: &str, timings: &str) -> (Reg, String) {
    let dir = tempfile::tempdir().unwrap();
    let scanners = sched::osv(dir.path());
    let base = config_text_timed(b, dir.path(), &scanners, timings).await;
    let text = format!("{base}{}", common::build::build_section(minors, build));
    let clock = Arc::new(OffsetClock::at(registry_types::time::now_ms()));
    let reg = start_text_clocked(b, dir, &text, registry_server::app::type_registry(), clock).await;
    (reg, base)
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

/// The shipped release table's newest R minor (story 6.3 review F422).
const NEWEST: &str = "4.6";

/// How a missing system library shows in a real build's log.
const MISSING_HEADER: &str = "xml.c:3:10: fatal error: libxml/parser.h: No such file or directory\n\
compilation terminated.\nERROR: compilation failed for package 'depz'";

#[tokio::test(flavor = "multi_thread")]
async fn crit1_crit2_the_report_answers_and_failures_are_classed_and_triaged() {
    let _serial = SERIAL.lock().await;
    meters();
    for b in backends() {
        let files = tempfile::tempdir().unwrap();
        // Story 6.3 review F422: the release table's newest minor is the
        // current one; this target builds it.
        let reg = start_minors(
            b,
            &[NEWEST],
            &snapshot(files.path(), RANKING, PACKAGES, 5_000),
            "15s",
        )
        .await;
        hosted(&reg, "internal-r").await;
        // No build yet: the report answers, every package not yet built.
        let r = reg.admin_get("/api/v1/builds/coverage").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(minor(&r.json(), NEWEST)["covered"], 0);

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
        let (runner, _work) = sched::runner(&reg, &fake, &[NEWEST]).await;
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
        let m = minor(&report, NEWEST);
        assert_eq!(m["current"], true);
        assert_eq!(m["configured"], true);
        assert_eq!(report["targets"][0]["current_r_minor"], NEWEST);
        assert_eq!(report["current_r_minor"]["r_minor"], NEWEST);
        assert_eq!(report["current_r_minor"]["release_table"], "shipped");
        assert_eq!(
            report["targets"][0]["r_minors"].as_array().unwrap().len(),
            1,
            "no unconfigured row: the current minor is built"
        );
        assert_eq!(
            (m["covered"].as_u64(), m["packages"].as_u64()),
            (Some(3), Some(9))
        );
        assert!((m["share"].as_f64().unwrap() - 3.0 / 9.0).abs() < 1e-9);
        // Story 6.3 review: a 7-name ranking is fixture scale, no verdict.
        assert_eq!(report["ranking"]["scale"], "fixture");
        assert_eq!(m["passable"], Value::Null);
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
        // Story 6.3 review F424: `{target}` is the current minor's share;
        // `minor_coverage{target,r_minor}` each configured minor's.
        wait_gauge(
            openseat_telemetry::names::BUILD_COVERAGE,
            &[("target", TARGET)],
            3.0 / 9.0,
        )
        .await;
        wait_gauge(
            openseat_telemetry::names::BUILD_MINOR_COVERAGE,
            &[("target", TARGET), ("r_minor", NEWEST)],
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
        // A build that did not fail is no failure (plan matrix: 404).
        let jobs = reg.jobs("build").await;
        let built = one(&jobs, "appa")["id"].as_str().unwrap().to_owned();
        let r = reg
            .admin_get(&format!("/api/v1/builds/failures/{built}"))
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.json());
        let r = reg
            .post(
                &format!("/api/v1/builds/failures/{built}/triage"),
                json!({ "note": "n" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.json());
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
            md.contains("| 4.6 | yes | 3 | 9 | 33.33 % | not assessable (fixture scale) |"),
            "{md}"
        );
        assert!(
            md.contains("- Scale: fixture scale (top 5000 of 7 ranked names"),
            "{md}"
        );
        assert!(md.contains("| compile | 0 | 1 |"), "{md}");
        // Only admins read it.
        let r = reg.get("/api/v1/builds/coverage").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        reg.stop().await;
    }
}

/// Story 6.3 review F422, F424: a target building only an older minor
/// (4.5) while R's current one is 4.6 (the shipped release table): the
/// report lists 4.6 unconfigured, nothing covered, and 4.5 not current;
/// the evidence names the current minor and its table and says OKR-2 is not
/// met; `registry.build.coverage{target}` reads 0 while
/// `registry.build.minor_coverage{target,r_minor="4.5"}` reads 4.5's share.
#[tokio::test(flavor = "multi_thread")]
async fn the_current_r_minor_without_an_image_reads_not_met() {
    let _serial = SERIAL.lock().await;
    meters();
    for b in backends() {
        let files = tempfile::tempdir().unwrap();
        let reg = start(b, &snapshot(files.path(), RANKING, PACKAGES, 5_000), "15s").await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "appc", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 1).await;
        quiet(&reg).await;
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_all(&reg, &runner).await;
        let until = Instant::now() + Duration::from_secs(60);
        let report = loop {
            let r = reg.admin_get("/api/v1/builds/coverage").await.json();
            if minor(&r, "4.5")["covered"] == 1 {
                break r;
            }
            assert!(Instant::now() < until, "appc never covered: {r:#}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(report["targets"][0]["current_r_minor"], NEWEST);
        let old = minor(&report, "4.5");
        assert_eq!(
            (old["current"].as_bool(), old["configured"].as_bool()),
            (Some(false), Some(true))
        );
        let cur = minor(&report, NEWEST);
        assert_eq!(
            (
                cur["current"].as_bool(),
                cur["configured"].as_bool(),
                cur["covered"].as_u64(),
                cur["packages"].as_u64(),
            ),
            (Some(true), Some(false), Some(0), Some(9)),
            "{cur:#}"
        );
        assert_eq!(cur["share"], 0.0);
        assert_eq!(cur["missing"], json!([]));
        assert_eq!(cur["install_sample"], json!([]));
        assert_eq!(cur["passable"], Value::Null, "fixture scale");
        let md = common::build::text(
            &reg.admin_get("/api/v1/builds/coverage?format=markdown")
                .await,
        );
        assert!(
            md.contains("- Current R minor: 4.6 (released 2026-04-24; release table: shipped)"),
            "{md}"
        );
        assert!(
            md.contains("No image for the current R minor on this target: OKR-2 Passable not met"),
            "{md}"
        );
        assert!(md.contains("| 4.6 | yes (no image) | 0 | 9 |"), "{md}");
        assert!(md.contains("| 4.5 | no | 1 | 9 |"), "{md}");
        wait_gauge(
            openseat_telemetry::names::BUILD_COVERAGE,
            &[("target", TARGET)],
            0.0,
        )
        .await;
        wait_gauge(
            openseat_telemetry::names::BUILD_MINOR_COVERAGE,
            &[("target", TARGET), ("r_minor", "4.5")],
            1.0 / 9.0,
        )
        .await;
        reg.stop().await;
    }
}

/// Story 6.3 review F428: a failure of a version a newer one supersedes
/// (appc 1.0 after 1.1 failed too) is listed `superseded`, filtered with
/// `?superseded=`, counted in no share, and counted apart in the report's
/// failures (`superseded`) and the evidence.
#[tokio::test(flavor = "multi_thread")]
async fn superseded_failures_are_counted_apart_and_filtered() {
    let _serial = SERIAL.lock().await;
    meters();
    for b in backends() {
        let files = tempfile::tempdir().unwrap();
        let reg = start(b, &snapshot(files.path(), RANKING, PACKAGES, 5_000), "15s").await;
        hosted(&reg, "internal-r").await;
        let fake = FakeEngine::new().failing(&["appc"]);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        publish(&reg, "internal-r", "appc", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 1).await;
        quiet(&reg).await;
        run_all(&reg, &runner).await;
        publish(&reg, "internal-r", "appc", "1.1", "").await;
        wait_builds(&reg, 60, |j| j.len() == 2).await;
        quiet(&reg).await;
        run_all(&reg, &runner).await;
        let all = failures(&reg, "").await;
        assert_eq!(all.len(), 2, "{all:#?}");
        let old = failures(&reg, "?superseded=true").await;
        assert_eq!(old.len(), 1, "{old:#?}");
        assert_eq!(
            (old[0]["version"].as_str(), old[0]["superseded"].as_bool()),
            (Some("1.0"), Some(true))
        );
        let new = failures(&reg, "?superseded=false&state=untriaged").await;
        assert_eq!(new.len(), 1, "{new:#?}");
        assert_eq!(new[0]["version"], "1.1");
        let r = reg
            .admin_get("/api/v1/builds/failures?superseded=yes")
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        let report = reg.admin_get("/api/v1/builds/coverage").await.json();
        let f = &report["targets"][0]["failures"];
        assert_eq!(
            (
                f["attempted"].as_u64(),
                f["failed"].as_u64(),
                f["superseded"].as_u64()
            ),
            (Some(1), Some(1), Some(1)),
            "{f:#}"
        );
        let md = common::build::text(
            &reg.admin_get("/api/v1/builds/coverage?format=markdown")
                .await,
        );
        assert!(
            md.contains("; 1 failures of superseded versions not counted."),
            "{md}"
        );
        reg.stop().await;
    }
}

/// Crit 3: a build dead for infrastructure (every attempt's engine
/// failed) is not negative-cached: once `retry_after` has passed it is
/// queued again, and the build it blocked is planned again; both build. A
/// compile failure stays failed, and so does the build it blocked (its
/// key failed: the negative cache) through every sweep. Each
/// infrastructure attempt shows in
/// `registry.build.infrastructure_attempts{reason="runner"}`. The backoff
/// (4 s) is above a sweep's period (1.8 s): a retry that ignored it would
/// come at the first sweep.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_infrastructure_failures_retry_and_package_failures_do_not() {
    let _serial = SERIAL.lock().await;
    meters();
    for b in backends() {
        let reg = start(b, "retry_after = \"4s\"\nretry_max = \"8s\"", "15s").await;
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
        publish(&reg, "internal-r", "usesbroken", "1.0", "Imports: broken\n").await;
        wait_builds(&reg, 60, |j| j.len() == 4).await;
        quiet(&reg).await;
        // A runner whose engine fails flakydep's builds (exit 125).
        let bad = FakeEngine::new()
            .exit_code("flakydep", 125)
            .failing(&["broken"]);
        let (runner, _w1) = sched::runner(&reg, &bad, &["4.5"]).await;
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let jobs = reg.jobs("build").await;
            if one(&jobs, "flakydep")["state"] == "dead"
                && one(&jobs, "usesbroken")["state"] == "dead"
            {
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
        let blocked = find(&all, "usesbroken").clone();
        assert_eq!(blocked["blocked_by"]["reason"], "key_failed", "{blocked:#}");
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
        assert!(at >= failed_at + 4_000, "the backoff: {at} vs {failed_at}");
        assert_eq!(retried["attempts"], 0);
        assert!(failures(&reg, "?class=infrastructure").await.is_empty());
        // The failure it was is no longer one: 404 (plan matrix).
        let r = reg
            .post(
                &format!(
                    "/api/v1/builds/failures/{}/triage",
                    dead["id"].as_str().unwrap()
                ),
                json!({ "note": "n" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.json());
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
        assert_eq!(all.len(), 2, "{all:#?}");
        assert_eq!(find(&all, "broken")["class"], "compile");
        // Blocked by a failed key through every sweep: never re-planned.
        assert_eq!(one(&jobs, "usesbroken")["state"], "dead");
        assert_eq!(find(&all, "usesbroken")["failed_at"], blocked["failed_at"]);
        // The binaries are published.
        let r = reg
            .get(&sched::binary_path("internal-r", "4.5", "usesflaky", "1.0"))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(of(&jobs, "flakydep").len() == 1);
        reg.stop().await;
    }
}

/// Runs `bad` builds until `package`'s build job is dead (bounded: 60 s).
async fn until_dead(reg: &Reg, runner: &Runner, package: &str) {
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let jobs = reg.jobs("build").await;
        if one(&jobs, package)["state"] == "dead" {
            return;
        }
        assert!(Instant::now() < until, "{jobs:#?}");
        runner.run_once("1s").await.unwrap();
    }
}

/// Story 6.3 review (B1): a retry's re-plan of the builds its dependency
/// blocked is derived again by every sweep, so a re-plan lost after the
/// retry committed (here: the retry made without one, as a failed re-plan,
/// outbox write or crash leaves it) is made good by the next sweep, and
/// both build.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_replan_after_a_retry_is_planned_by_the_next_sweep() {
    let _serial = SERIAL.lock().await;
    meters();
    for b in backends() {
        // No scheduled retry comes due here: the test retries by hand.
        let reg = start(b, "retry_after = \"1h\"", "15s").await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "flakydep", "1.0", "").await;
        publish(
            &reg,
            "internal-r",
            "usesflaky",
            "1.0",
            "Imports: flakydep\n",
        )
        .await;
        wait_builds(&reg, 60, |j| j.len() == 2).await;
        quiet(&reg).await;
        let bad = FakeEngine::new().exit_code("flakydep", 125);
        let (runner, _w1) = sched::runner(&reg, &bad, &["4.5"]).await;
        until_dead(&reg, &runner, "flakydep").await;
        let all = failures(&reg, "").await;
        assert_eq!(find(&all, "usesflaky")["class"], "dependency_blocked");
        let dead = find(&all, "flakydep").clone();
        let id: registry_types::id::JobId = dead["id"].as_str().unwrap().parse().unwrap();
        let failed_at = ms_of(dead["failed_at"].as_str().unwrap());
        let state = reg.state();
        assert!(
            registry_store::BuildRepo::retry_dead_build(
                &state.store,
                id,
                failed_at,
                registry_types::time::now_ms()
            )
            .await
            .unwrap()
        );
        drop(state);
        let jobs = wait_builds(&reg, 30, |j| sched::parked(one(j, "usesflaky"))).await;
        assert_eq!(one(&jobs, "flakydep")["state"], "queued");
        let good = FakeEngine::new();
        let (runner, _w2) = sched::runner(&reg, &good, &["4.5"]).await;
        run_all(&reg, &runner).await;
        let jobs = reg.jobs("build").await;
        for p in ["flakydep", "usesflaky"] {
            assert_eq!(one(&jobs, p)["state"], "done", "{p}: {jobs:#?}");
        }
        assert!(failures(&reg, "").await.is_empty());
        reg.stop().await;
    }
}

/// Story 6.3 review (B5): a build dead for infrastructure on an R minor
/// (or image) no longer configured is not queued again (no runner would
/// lease it); configured again, it is. Since story 6.5 the `build.scope`
/// pass also queues it once when its minor comes back, so the scheduled
/// retry is shown on its next death, with that pass over (code review 6.5
/// V1).
#[tokio::test(flavor = "multi_thread")]
async fn a_dead_build_no_longer_configured_is_not_retried() {
    let _serial = SERIAL.lock().await;
    meters();
    for b in backends() {
        let (reg, base) = start_timed(b, &["4.5"], "retry_after = \"1h\"", &timings("15s")).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "flakydep", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 1).await;
        quiet(&reg).await;
        let bad = FakeEngine::new().exit_code("flakydep", 125);
        let (runner, _w1) = sched::runner(&reg, &bad, &["4.5"]).await;
        until_dead(&reg, &runner, "flakydep").await;
        drop(runner);
        let dead = find(&failures(&reg, "").await, "flakydep").clone();
        let path = format!("/api/v1/builds/failures/{}", dead["id"].as_str().unwrap());
        let retry = "retry_after = \"1s\"\nretry_max = \"2s\"";
        let reg = reg
            .restart(&format!(
                "{base}{}",
                common::build::build_section(&["4.4"], retry)
            ))
            .await;
        // Four sweeps (1.8 s apart) with the retry due.
        tokio::time::sleep(Duration::from_secs(8)).await;
        let r = reg.admin_get(&path).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["failed_at"], dead["failed_at"], "{}", r.json());
        assert_eq!(r.json()["retries"], 0);
        let reg = reg
            .restart(&format!(
                "{base}{}",
                common::build::build_section(&["4.5"], retry)
            ))
            .await;
        // Story 6.5: 4.4, configured in between, has a build of its own:
        // exactly one job for each minor.
        let r45 = |jobs: &[Value]| -> Value {
            let mut of: Vec<&Value> = jobs
                .iter()
                .filter(|j| j["payload"]["source"]["package"] == "flakydep")
                .collect();
            of.sort_by_key(|j| j["payload"]["r_minor"].to_string());
            let minors: Vec<&Value> = of.iter().map(|j| &j["payload"]["r_minor"]).collect();
            assert_eq!(minors, ["4.4", "4.5"], "{jobs:#?}");
            of[1].clone()
        };
        let jobs = wait_builds(&reg, 30, |j| r45(j)["state"] == "queued").await;
        assert_eq!(r45(&jobs)["attempts"], 0);
        quiet(&reg).await;
        let key = r45(&jobs)["idempotency_key"].clone();
        let retries = async || {
            let state = reg.state();
            let all = registry_store::BuildRepo::build_subjects(&state.store, None);
            let all = all.await.unwrap();
            all.iter().find(|s| key == s.cache_key).unwrap().retries
        };
        let before = retries().await;
        // Dead again on the minor configured now: only the retry sweep
        // queues it from here.
        let (runner, _w2) = sched::runner(&reg, &bad, &["4.5"]).await;
        let until = Instant::now() + Duration::from_secs(60);
        while retries().await == before {
            assert!(Instant::now() < until, "never retried: {before} retries");
            // Fails what is queued; a dead build waits for the sweep.
            if r45(&reg.jobs("build").await)["state"] != "dead" {
                runner.run_once("1s").await.unwrap();
            } else {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        let scope = reg.jobs("build.scope").await;
        assert!(scope.iter().all(|j| j["state"] == "done"), "{scope:#?}");
        drop(runner);
        reg.stop().await;
    }
}

/// Story 6.3 review (B6): a result the registry refuses ends no attempt;
/// the lease's expiry then ends it `lease_lost` (an infrastructure
/// attempt), as for a runner that vanished.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_result_leaves_its_attempt_to_the_lease() {
    let _serial = SERIAL.lock().await;
    meters();
    for b in backends() {
        let reg = start(b, "", "2s").await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "refused", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 1).await;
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
                        "outcome": "done", "result": { "status": "nonsense" } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        let id = held["id"].as_str().unwrap().to_owned();
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            let rows = common::text_rows(&reg, "build_attempts", &["job_id", "outcome"]).await;
            let outcome = rows
                .iter()
                .find(|r| r["job_id"].as_deref() == Some(id.as_str()))
                .and_then(|r| r["outcome"].clone());
            if outcome.as_deref() == Some("lease_lost") {
                break;
            }
            assert!(Instant::now() < until, "{rows:#?}");
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        reg.stop().await;
    }
}

/// Story 6.3 review (V6): a heartbeat after its lease ran out, before the
/// reaper took the job (no scheduler tick comes here), is refused as
/// `expired`, the case the deferred ci-podman-crit5-leaselost needs told
/// apart from `ended`.
#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_past_its_lease_before_the_reaper_names_expired() {
    let _serial = SERIAL.lock().await;
    meters();
    for b in backends() {
        let slow = timings("2s").replace("tick = \"300ms\"", "tick = \"1h\"");
        let (reg, _) = start_timed(b, &["4.5"], "", &slow).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "expiring", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 1).await;
        quiet(&reg).await;
        let until = Instant::now() + Duration::from_secs(30);
        let held = loop {
            if let Some(j) = lease(&reg, "1s").await.into_iter().next() {
                break j;
            }
            assert!(Instant::now() < until, "{:#?}", reg.jobs("build").await);
        };
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        let r = heartbeat(&reg, &held).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["detail"]["reason"], "expired", "{}", r.json());
        assert!(
            r.json()["detail"]["lease_expires_at"].is_string(),
            "{}",
            r.json()
        );
        let jobs = reg.jobs("build").await;
        assert_eq!(one(&jobs, "expiring")["state"], "leased", "not reaped yet");
        reg.stop().await;
    }
}

/// Story 6.3 review (B3, I8): the install-sample script installs each
/// sampled binary from the repository the report names for it, and
/// reports a binary that installed but lacks a runtime library on the
/// clean system apart (`needs_system_library`), not as a failed install
/// and not as confirmed: the summary counts ok, load unverified and failed
/// rows (review F429). The registry and R are stubs (`curl`, `Rscript` first on PATH).
#[test]
fn the_install_sample_names_a_missing_system_library_apart() {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let report = json!({
        "ranking": { "date": "2026-12-01", "source": "stub", "scale": "fixture" },
        "targets": [{ "target": TARGET, "r_minors": [{ "r_minor": "4.5", "install_sample": [
            { "package": "plain", "version": "1.10.0", "repository": "default/first" },
            { "package": "xmlish", "version": "2.0", "repository": "default/second" },
        ] }] }],
    });
    std::fs::write(dir.path().join("report.json"), report.to_string()).unwrap();
    let stub = |name: &str, body: String| {
        use std::os::unix::fs::PermissionsExt;
        let p = bin.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    stub(
        "curl",
        format!(
            "#!/usr/bin/env bash\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && cp '{}' \"$2\"; shift; done\n",
            dir.path().join("report.json").display()
        ),
    );
    // Answers as the R check does; a repository other than the entry's
    // fails.
    stub(
        "Rscript",
        format!(
            "#!/usr/bin/env bash\ncase \"$*\" in *getRversion*) echo 4.3.3; exit 0 ;; esac\n\
             case \"$4\" in\n\
             plain) [ \"$3\" = 'http://reg/default/first/bin/linux/{TARGET}/4.5' ] && printf 'ok\\tR 4.3.3; ; 2026-12-01; unix\\n' || printf 'failed\\twrong repository %s\\n' \"$3\" ;;\n\
             xmlish) printf \"failed\\tpackage or namespace load failed for 'xmlish': unable to load shared object '/l/xmlish.so': libxml2.so.2: cannot open shared object file: No such file or directory\\n\" ;;\n\
             esac\n"
        ),
    );
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/coverage-install-sample.sh");
    let out = dir.path().join("sample.tsv");
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let o = std::process::Command::new("bash")
        .arg(&script)
        .args([
            "--registry",
            "http://reg",
            "--target",
            TARGET,
            "--minor",
            "4.5",
        ])
        .args(["--engine", "host", "--out"])
        .arg(&out)
        .env("OSR_TOKEN", "t")
        .env("PATH", path)
        .output()
        .unwrap();
    let tsv = std::fs::read_to_string(&out).unwrap_or_default();
    let log = format!(
        "{tsv}\n{}\n{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "{log}");
    assert!(tsv.contains("plain\t1.10.0\tok\t"), "{log}");
    assert!(tsv.contains("xmlish\t2.0\tneeds_system_library\t"), "{log}");
    assert!(tsv.contains("(fixture scale)"), "{log}");
    // Story 6.3 review F429: three counts, and the unverified load said.
    assert!(
        tsv.contains("# summary: 1 ok, 1 needs_system_library (installed, load unverified), 0 failed of 2 sampled"),
        "{log}"
    );
    assert!(
        tsv.contains(
            "# 1 rows installed but did not load for a missing system library: not confirmed"
        ),
        "{log}"
    );
}

/// An executable script, written by a child shell: a descriptor this
/// process had open for writing could be inherited by another test
/// thread's fork, and running the script would fail (ETXTBSY).
fn program(path: &Path, body: &str) {
    use std::io::Write as _;
    let mut sh = std::process::Command::new("/bin/sh")
        .args(["-c", "cat >\"$0\" && chmod 755 \"$0\""])
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let text = format!("#!/usr/bin/env bash\n{body}");
    sh.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    assert!(sh.wait().unwrap().success());
}

/// Stand-ins, in `dir/bin`, for the engine (which runs the command it is
/// given here) and for what runs in the container; what they are asked goes
/// to `dir/calls`. `dir/image-arch` is the architecture of every image.
fn container_stubs(dir: &Path) {
    let (d, bin) = (dir.display(), dir.join("bin"));
    program(
        &bin.join("podman"),
        &format!(
            "case \"$1 $2\" in\n\
             'image inspect') [ \"$3\" != --format ] || cat '{d}/image-arch'; exit 0 ;;\n\
             esac\n\
             echo \"podman $4\" >> '{d}/calls'\n\
             [ \"$1 $2 $3\" = 'run --rm --network=host' ] || exit 125\nshift 4\nexec \"$@\"\n"
        ),
    );
    for pm in ["apt-get", "dnf"] {
        program(
            &bin.join(pm),
            &format!(
                "echo \"{pm} $*\" >> '{d}/calls'\ncase \"$*\" in *nosuch*) exit 100 ;; esac\n"
            ),
        );
    }
    program(&bin.join("rpm"), "exit 1\n");
    program(
        &bin.join("Rscript"),
        &format!("echo \"R $4\" >> '{d}/calls'\nprintf 'ok\\tR 4.5.3\\n'\n"),
    );
}

/// Story 6.5 (deferred install-sample-sysreqs, ruling F429): with
/// `--sysreqs` each sampled binary's container first gets the system
/// packages its build recorded, by the target's package manager; one with
/// none gets nothing, one whose packages do not install fails, and the
/// report says it is not a clean system. The registry, the engine and
/// what runs in the container are stubs; the engine's runs the command it
/// is given here.
#[test]
fn the_install_sample_installs_recorded_system_requirements_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().display().to_string();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        a => a,
    };
    let other = if arch == "arm64" { "x86_64" } else { "arm64" };
    let image_arch = |a: &str| std::fs::write(dir.path().join("image-arch"), a).unwrap();
    image_arch(if arch == "arm64" { "arm64" } else { "amd64" });
    let (ubuntu, rhel) = (format!("ubuntu-22.04-{arch}"), format!("rhel-8-{arch}"));
    let sample = |p: &str| json!({ "package": p, "version": "1.0", "repository": "default/r" });
    let targets: Vec<Value> = [&ubuntu, &rhel]
        .iter()
        .map(|t| {
            json!({ "target": t, "r_minors": [{ "r_minor": "4.5",
                "install_sample": [sample("xmlish"), sample("plain"), sample("broken"), sample("bought"), sample("absent")] }] })
        })
        .collect();
    std::fs::write(
        dir.path().join("coverage"),
        json!({ "ranking": { "date": "2026-12-01", "source": "stub" }, "targets": targets })
            .to_string(),
    )
    .unwrap();
    // The files of each package, on two pages: another target's build of
    // the same version first, with other packages.
    let file = |t: &str, p: &str, packages: Value| {
        json!({ "artifact": { "filename": format!("{t}/4.5/{p}_1.0.tar.gz") },
                "provenance": { "sysreqs": { "packages": packages } } })
    };
    for (p, on_ubuntu, on_rhel) in [
        (
            "xmlish",
            json!(["libxml2-dev", "zlib1g-dev"]),
            json!(["libxml2-devel"]),
        ),
        ("plain", json!([]), json!([])),
        ("broken", json!(["nosuch"]), json!(["$(touch /tmp/x)"])),
        ("bought", Value::Null, Value::Null),
        ("absent", Value::Null, Value::Null),
    ] {
        let source = json!({ "artifact": { "filename": format!("{p}_1.0.tar.gz") } });
        let pages = [
            json!({ "items": [source, file("ubuntu-24.04-x86_64", p, json!(["wrong"]))], "next_cursor": "2" }),
            json!({ "items": [file(&ubuntu, p, on_ubuntu), file(&rhel, p, on_rhel)], "next_cursor": null }),
        ];
        // An imported binary (no build, so no record), and one no page holds.
        let none = json!({ "items": [], "next_cursor": null });
        let pages = match p {
            "bought" => {
                let imported = |t: &str| json!({ "artifact": { "filename": format!("{t}/4.5/imported/{p}_1.0.tar.gz") } });
                let items = json!([imported(&ubuntu), imported(&rhel)]);
                [json!({ "items": items, "next_cursor": null }), none]
            }
            "absent" => [none.clone(), none],
            _ => pages,
        };
        for (i, page) in pages.iter().enumerate() {
            std::fs::write(dir.path().join(format!("{p}-{}", i + 1)), page.to_string()).unwrap();
        }
    }
    container_stubs(dir.path());
    let stub = |name: &str, body: &str| program(&bin.join(name), body);
    stub(
        "curl",
        &format!(
            "for a in \"$@\"; do case \"$a\" in http*) url=\"$a\" ;; esac; done\n\
             case \"$url\" in\n\
             */builds/coverage) while [ \"$1\" != -o ]; do shift; done; cp '{d}/coverage' \"$2\" ;;\n\
             */orgs/default/repos/r/files?package=*) p=\"${{url#*package=}}\"; p=\"${{p%%&*}}\"\n\
             case \"$url\" in *cursor=2) cat \"{d}/$p-2\" ;; *) cat \"{d}/$p-1\" ;; esac ;;\n\
             *) exit 22 ;;\n\
             esac\n"
        ),
    );
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/coverage-install-sample.sh");
    let run = |target: &str, engine: &str| {
        let _ = std::fs::remove_file(dir.path().join("calls"));
        let out = dir.path().join("sample.tsv");
        let o = std::process::Command::new("bash")
            .arg(&script)
            .args(["--registry", "http://reg", "--target", target])
            .args(["--minor", "4.5", "--engine", engine, "--sysreqs", "--out"])
            .arg(&out)
            .env("OSR_TOKEN", "t")
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        (
            o.status.code().unwrap(),
            std::fs::read_to_string(&out).unwrap_or_default(),
            std::fs::read_to_string(dir.path().join("calls")).unwrap_or_default(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let (code, tsv, calls, err) = run(&ubuntu, "podman");
    let image = "podman docker.io/posit/r-base:4.5-jammy";
    let apt = "apt-get install -y --no-install-recommends";
    assert_eq!(
        calls.lines().collect::<Vec<_>>(),
        [
            image,
            "apt-get update",
            &format!("{apt} libxml2-dev zlib1g-dev"),
            "R xmlish",
            image,
            "R plain",
            image,
            "apt-get update",
            &format!("{apt} nosuch"),
            image,
            "R bought",
        ],
        "{tsv}\n{err}"
    );
    assert_eq!(code, 1, "rows failed: {tsv}");
    // Review E3: no record is never "needs nothing".
    assert!(
        tsv.contains("bought\t1.0\tno_sysreqs_record\tR 4.5.3"),
        "{tsv}"
    );
    assert!(
        tsv.contains("absent\t1.0\tfailed\tdefault/r lists no such binary"),
        "{tsv}"
    );
    assert!(
        tsv.contains("# summary: 2 ok, 0 needs_system_library (installed, load unverified), 2 failed of 5 sampled"),
        "{tsv}"
    );
    assert!(tsv.contains("# 1 rows no_sysreqs_record"), "{tsv}");
    assert!(
        tsv.contains("# --sysreqs: each container first got"),
        "{tsv}"
    );
    assert!(
        tsv.contains("xmlish\t1.0\tok\t") && tsv.contains("plain\t1.0\tok\t"),
        "{tsv}"
    );
    assert!(
        tsv.contains("broken\t1.0\tfailed\tits system requirements did not install: nosuch"),
        "{tsv}"
    );
    let (_, tsv, calls, err) = run(&rhel, "podman");
    let image = "podman docker.io/posit/r-base:4.5-rockylinux8";
    assert_eq!(
        calls.lines().collect::<Vec<_>>(),
        [
            image,
            "dnf install -y epel-release",
            "dnf --enablerepo=epel --enablerepo=powertools --setopt=install_weak_deps=False install -y libxml2-devel",
            "R xmlish",
            image,
            "R plain",
            image,
            "R bought",
        ],
        "{tsv}\n{err}"
    );
    assert!(
        tsv.contains("broken\t1.0\tfailed\ta recorded system requirement is not a package name"),
        "{tsv}"
    );
    // Never on the host itself, and never a target of another architecture.
    for (target, engine, why) in [
        (ubuntu.as_str(), "host", "not with --engine host"),
        (&format!("rhel-9-{other}"), "podman", "nothing is emulated"),
    ] {
        let (code, _, calls, err) = run(target, engine);
        assert_eq!((code, calls.as_str()), (2, ""), "{err}");
        assert!(err.contains(why), "{err}");
    }
    // Nor an image of another architecture, whatever the target says.
    image_arch(if other == "arm64" { "arm64" } else { "amd64" });
    let (code, _, calls, err) = run(&ubuntu, "podman");
    assert_eq!((code, calls.as_str()), (2, ""), "{err}");
    assert!(err.contains("nothing is emulated"), "{err}");
}

/// Review V2: `--sysreqs` reads what this registry answers for a binary the
/// (fake) runner built: its recorded packages, or none, from the hosted
/// repository. A virtual repository over it lists no files: its rows fail,
/// rather than pass under a header that says the packages were installed.
#[tokio::test(flavor = "multi_thread")]
async fn the_install_sample_reads_the_records_this_registry_serves() {
    let _serial = SERIAL.lock().await;
    for b in backends() {
        let reg = start_minors(b, &["4.5"], "", "15s").await;
        hosted(&reg, "internal-r").await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "all", "kind": "virtual", "repo_type": "cran",
                    "visibility": "public", "config": { "members": ["internal-r"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        publish(
            &reg,
            "internal-r",
            "xmlish",
            "1.0",
            "SystemRequirements: libxml2\n",
        )
        .await;
        publish(&reg, "internal-r", "plain", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 2).await;
        quiet(&reg).await;
        let (runner, _work) = sched::runner(&reg, &FakeEngine::new(), &["4.5"]).await;
        run_all(&reg, &runner).await;
        let dir = tempfile::tempdir().unwrap();
        let (d, bin) = (dir.path().display().to_string(), dir.path().join("bin"));
        std::fs::create_dir(&bin).unwrap();
        container_stubs(dir.path());
        std::fs::write(dir.path().join("image-arch"), "amd64").unwrap();
        // The sampled target is x86_64; the engine is a stand-in.
        program(&bin.join("uname"), "echo x86_64\n");
        // The report alone is made up (a ranking is not this test's); every
        // other request goes to the registry.
        let sample =
            |p: &str| json!({ "package": p, "version": "1.0", "repository": "default/internal-r" });
        std::fs::write(
            dir.path().join("coverage"),
            json!({ "ranking": { "date": "2026-12-01", "source": "stub" },
                "targets": [{ "target": TARGET, "r_minors": [{ "r_minor": "4.5",
                    "install_sample": [sample("xmlish"), sample("plain")] }] }] })
            .to_string(),
        )
        .unwrap();
        let path = std::env::var("PATH").unwrap();
        program(
            &bin.join("curl"),
            &format!(
                "case \"$*\" in *builds/coverage*)\n\
                 while [ \"$1\" != -o ]; do shift; done; cp '{d}/coverage' \"$2\"; exit ;;\n\
                 esac\nexport PATH='{path}'\nexec curl \"$@\"\n"
            ),
        );
        let run = async |repo: Option<&str>| {
            let _ = std::fs::remove_file(dir.path().join("calls"));
            let out = dir.path().join("sample.tsv");
            let mut c = std::process::Command::new("bash");
            c.arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../scripts/coverage-install-sample.sh"),
            )
            .args(["--registry", &reg.base, "--target", TARGET])
            .args(["--minor", "4.5", "--sysreqs", "--out"])
            .arg(&out)
            .env("OSR_TOKEN", &reg.token)
            .env("PATH", format!("{}:{path}", bin.display()));
            if let Some(r) = repo {
                c.args(["--repo", r]);
            }
            let o = tokio::task::spawn_blocking(move || c.output().unwrap())
                .await
                .unwrap();
            let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_default();
            (
                o.status.code().unwrap(),
                format!("{}{}", read(&out), String::from_utf8_lossy(&o.stderr)),
                read(&dir.path().join("calls")),
            )
        };
        let (code, said, calls) = run(None).await;
        assert_eq!(code, 0, "{said}");
        let image = "podman docker.io/rstudio/r-base:4.5-noble";
        assert_eq!(
            calls.lines().collect::<Vec<_>>(),
            [
                image,
                "apt-get update",
                "apt-get install -y --no-install-recommends libxml2-dev",
                "R xmlish",
                image,
                "R plain",
            ],
            "{said}"
        );
        assert!(said.contains("# summary: 2 ok, 0 needs"), "{said}");
        let (code, said, calls) = run(Some("default/all")).await;
        assert_eq!((code, calls.as_str()), (1, ""), "{said}");
        assert_eq!(
            said.matches("default/all lists no such binary").count(),
            2,
            "{said}"
        );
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
        // holder's heartbeat as `ended`, also when an earlier attempt's
        // lease ran out.
        publish(&reg, "internal-r", "ending", "1.0", "").await;
        wait_builds(&reg, 60, |j| of(j, "ending").len() == 1).await;
        quiet(&reg).await;
        let until = Instant::now() + Duration::from_secs(30);
        let held = loop {
            if let Some(j) = lease(&reg, "1s").await.into_iter().next()
                && j["fencing"] == 2
            {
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
            4.0,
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
        assert!(
            md.contains("- Scale: fixture scale (top 5000 of 100 ranked names"),
            "{md}"
        );
        assert!(
            !md.contains("| met |"),
            "fixture scale gives no verdict: {md}"
        );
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
            // No --repo: each binary from the repository the report names.
            .args(["--registry", &base])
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

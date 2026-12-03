//! Story 4.2 crit 5 (R4, R8; the cached-index counter-metric): with a
//! Starlark-typed repository, serving cached index documents never runs a
//! script, its virtual and dated views included (review decision 4,
//! decided by the project owner: they are pre-rendered on change), cached-index p95 stays at most 100 ms while uploads to that
//! repository validate and render, and `registry.ext.call.duration
//! {function}` and `registry.ext.limit_exceeded{function, limit}` are
//! exported. Reports to `<CARGO_TARGET_TMPDIR>/conformance/
//! ext-load-report.json`. Its own test binary: it installs the
//! process-wide meter provider.

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, config_text, start_text_clocked};
use opentelemetry::KeyValue;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use registry_testkit::stub_archive;
use reqwest::StatusCode;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The day whose views are read (any past day works).
const DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;

/// Packages published before the run, whose docs are served.
const PACKAGES: usize = 20;
/// Uploads during the run.
const UPLOADS: usize = 40;
const UPLOADERS: usize = 4;
const READERS: usize = 8;

fn p95(mut ms: Vec<f64>) -> f64 {
    ms.sort_by(f64::total_cmp);
    let rank = (ms.len() * 95).div_ceil(100).max(1);
    ms[rank - 1]
}

const SPINNER: &str = r#"
repo_type(
    name = "spinner",
    api = 1,
    media_types = ["application/vnd.openseat.stub.archive"],
    purl_type = "generic",
    routes = [
        {"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"},
        {"method": "PUT", "pattern": "upload/{package}/{version}/{filename}", "kind": "upload"},
    ],
)

def validate(u):
    for i in range(1000000000):
        pass

def facts(a):
    return {"purl": a["purl"]}

def render_package(ctx, package, files):
    return []

def render_root(ctx, names):
    return [doc(key = "simple/", media_type = "application/json", json = {"packages": names})]
"#;

async fn idle_jobs(reg: &common::Reg) {
    for _ in 0..400 {
        let busy = reg
            .jobs("index.render")
            .await
            .into_iter()
            .chain(reg.jobs("scan").await)
            .any(|j| matches!(j["state"].as_str(), Some("queued" | "leased" | "failed")));
        if !busy {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("jobs did not settle");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cached_index_serving_runs_no_script_and_holds_its_p95_during_uploads() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());

    let dir = tempfile::tempdir().unwrap();
    let star = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/extension-kit/stub/stub.star");
    let spinner = dir.path().join("spinner.star");
    std::fs::write(&spinner, SPINNER).unwrap();
    let text = format!(
        "{}\n[extensions.repo_types.stubstar]\nscript = \"{}\"\n[extensions.repo_types.spinner]\nscript = \"{}\"\n",
        config_text(Backend::Sqlite, dir.path()).await,
        star.display(),
        spinner.display()
    );
    let midnight = registry_types::time::parse_utc_date(DAY).unwrap();
    let clock = Arc::new(registry_types::time::OffsetClock::at(midnight + 22 * HOUR));
    let reg = Arc::new(
        start_text_clocked(
            Backend::Sqlite,
            dir,
            &text,
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await,
    );
    reg.repo("stubs").await;
    for (name, t) in [("stars", "stubstar"), ("spins", "spinner")] {
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": name, "kind": "hosted", "repo_type": t }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
    }
    for i in 0..PACKAGES {
        let name = format!("pkg{i}");
        let r = reg
            .upload(
                "stars",
                &name,
                "1.0",
                stub_archive(&name, "1.0", None, None),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
    }
    for i in 0..PACKAGES {
        reg.wait_json(&format!("/default/stars/simple/pkg{i}/"), |v| {
            v["files"].is_array()
        })
        .await;
    }
    // A limit breach, for the counter.
    let r = reg
        .upload("spins", "x", "1.0", stub_archive("x", "1.0", None, None))
        .await;
    assert_eq!(r.json()["detail"]["type_code"], "ext.limit_exceeded");
    // A virtual over the Starlark repository, and a closed day: their
    // views are rendered by jobs now, not by the reads below.
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": "vstars", "kind": "virtual", "repo_type": "stubstar",
                    "config": { "members": ["stars"] } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    clock.set(midnight + 25 * HOUR);
    reg.wait_closed(DAY).await;
    idle_jobs(&reg).await;

    // Serving only: not one Starlark call, however many docs are served.
    let calls = registry_ext::calls();
    let mut served = 0;
    for round in 0..10 {
        for i in 0..PACKAGES {
            let path = format!("/default/stars/simple/pkg{i}/");
            let r = reg.get(&path).await;
            assert_eq!(r.status, StatusCode::OK);
            let etag = r.header("etag").unwrap().to_owned();
            if round % 2 == 0 {
                let r = reg.get_with(&path, &[("if-none-match", &etag)]).await;
                assert_eq!(r.status, StatusCode::NOT_MODIFIED);
            }
            served += 2;
        }
        assert_eq!(
            reg.get("/default/stars/simple/").await.status,
            StatusCode::OK
        );
    }
    assert_eq!(
        registry_ext::calls(),
        calls,
        "{served} cached index reads ran no Starlark call"
    );

    // Virtual and dated views: not one Starlark call either.
    let mut views = 0;
    for round in 0..4 {
        for i in 0..PACKAGES {
            let pkg = format!("pkg{i}");
            for path in [
                format!("/default/vstars/simple/{pkg}/"),
                format!("/default/vstars@{DAY}/simple/{pkg}/"),
                format!("/default/stars@{DAY}/simple/{pkg}/"),
            ] {
                let r = reg.get(&path).await;
                assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.json());
                assert_eq!(r.json()["files"][0]["version"], "1.0", "{path}");
                if round == 0 {
                    let etag = r.header("etag").unwrap().to_owned();
                    let r = reg.get_with(&path, &[("if-none-match", &etag)]).await;
                    assert_eq!(r.status, StatusCode::NOT_MODIFIED, "{path}");
                    views += 1;
                }
                views += 1;
            }
        }
        for path in [
            "/default/vstars/simple/".to_owned(),
            format!("/default/vstars@{DAY}/simple/"),
            format!("/default/stars@{DAY}/simple/"),
        ] {
            let r = reg.get(&path).await;
            assert_eq!(r.status, StatusCode::OK, "{path}");
            assert_eq!(
                r.json()["packages"].as_array().map(Vec::len),
                Some(PACKAGES),
                "{path}"
            );
            views += 1;
        }
    }
    assert_eq!(
        registry_ext::calls(),
        calls,
        "{views} virtual and dated view reads ran no Starlark call"
    );

    // Uploads to the Starlark repository while readers hammer its cached
    // docs: the readers' p95 stays at most 100 ms.
    let started = Instant::now();
    let mut uploaders = Vec::new();
    for u in 0..UPLOADERS {
        let reg = reg.clone();
        uploaders.push(tokio::spawn(async move {
            let mut ids = Vec::new();
            for n in (u..UPLOADS).step_by(UPLOADERS) {
                let name = format!("new{n}");
                loop {
                    let r = reg
                        .upload(
                            "stars",
                            &name,
                            "1.0",
                            stub_archive(&name, "1.0", None, None),
                        )
                        .await;
                    // A full extension pool says so; the client retries.
                    if r.status == StatusCode::SERVICE_UNAVAILABLE {
                        // Only a full pool is retried: a wall-clock
                        // breach (also 503) fails the run.
                        assert_eq!(r.json()["code"], "request.busy", "{}", r.json());
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
                    ids.push(r.json()["decision_id"].as_str().unwrap().to_owned());
                    break;
                }
            }
            ids
        }));
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut readers = Vec::new();
    for r in 0..READERS {
        let reg = reg.clone();
        let stop = stop.clone();
        readers.push(tokio::spawn(async move {
            let mut ms = Vec::new();
            let mut i = r;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let path = format!("/default/stars/simple/pkg{}/", i % PACKAGES);
                let t = Instant::now();
                let resp = reg.get(&path).await;
                ms.push(t.elapsed().as_secs_f64() * 1000.0);
                assert_eq!(resp.status, StatusCode::OK);
                i += READERS;
            }
            ms
        }));
    }
    let mut ids = Vec::new();
    for u in uploaders {
        ids.extend(u.await.unwrap());
    }
    for id in &ids {
        reg.wait_state(id, "published").await;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut ms = Vec::new();
    for r in readers {
        ms.extend(r.await.unwrap());
    }
    let elapsed = started.elapsed();
    let reads = ms.len();
    let p95_ms = p95(ms);

    provider.force_flush().unwrap();
    let mut calls_by_function: BTreeMap<String, u64> = BTreeMap::new();
    let mut breaches: BTreeMap<String, u64> = BTreeMap::new();
    fn attr<'a>(mut attrs: impl Iterator<Item = &'a KeyValue>, key: &str) -> String {
        attrs
            .find(|kv| kv.key.as_str() == key)
            .map(|kv| kv.value.to_string())
            .unwrap_or_default()
    }
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                match (m.name(), m.data()) {
                    (n, AggregatedMetrics::F64(MetricData::Histogram(h)))
                        if n == openseat_telemetry::names::EXT_CALL_DURATION =>
                    {
                        assert_eq!(m.unit(), "s");
                        for p in h.data_points() {
                            let f = attr(p.attributes(), "function");
                            *calls_by_function.entry(f).or_default() = p.count();
                        }
                    }
                    (n, AggregatedMetrics::U64(MetricData::Sum(s)))
                        if n == openseat_telemetry::names::EXT_LIMIT_EXCEEDED =>
                    {
                        for p in s.data_points() {
                            let key = format!(
                                "{}/{}",
                                attr(p.attributes(), "function"),
                                attr(p.attributes(), "limit")
                            );
                            *breaches.entry(key).or_default() = p.value();
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let report = json!({
        "repo_type": "stubstar",
        "cached_docs": PACKAGES,
        "serve_only_reads": served,
        "serve_only_starlark_calls": 0,
        "view_reads": views,
        "view_starlark_calls": 0,
        "uploads": ids.len(),
        "reads_during_uploads": reads,
        "p95_ms": p95_ms,
        "seconds": elapsed.as_secs_f64(),
        "ext_calls": calls_by_function,
        "ext_limit_exceeded": breaches,
    });
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("ext-load-report.json"),
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .unwrap();
    eprintln!("{report}");

    assert_eq!(ids.len(), UPLOADS);
    assert!(reads >= 100, "{report}");
    assert!(p95_ms <= 100.0, "cached-index p95 during uploads: {report}");
    for f in ["validate", "facts", "render_package", "render_root"] {
        assert!(
            calls_by_function.get(f).is_some_and(|n| *n > 0),
            "{f}: {report}"
        );
    }
    assert!(
        breaches.get("validate/ticks").is_some_and(|n| *n >= 1),
        "{report}"
    );
    match Arc::try_unwrap(reg) {
        Ok(reg) => reg.stop().await,
        Err(_) => panic!("the registry is still shared"),
    }
}

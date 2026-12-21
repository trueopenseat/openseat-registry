//! Code review 8.1 F55 (R6, OKR-6 "installs succeeding"): real `npm
//! install` under load through an npm proxy at its default 30 s hold, on
//! SQLite and (with `REGISTRY_TEST_POSTGRES_URL`) Postgres. Eight pinned
//! npm processes run at once, each installing five never-seen packages
//! (40 first fetches); the scanner answers after the load suite's npm
//! `scan_delay`. Every process exits 0 with every package installed, and
//! the server's `registry.first_fetch.duration{repo_type="npm"}` p95 of
//! served first fetches is at most 30 s. Its own test binary: it installs
//! the process-wide meter provider. One scanner runs for the whole run
//! (deferred-work N1: a stopped scanner's lease poll stalls the next).

#![cfg(feature = "test-fixtures")]

mod common;

use common::backends;
use common::npm::{self, FakeNpm};
use common::npm_clients::*;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use registry_eco_npm::fixture::Pkg;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const PROCESSES: usize = 8;
const PER_PROCESS: usize = 5;

/// The npm runs' `scan_delay` of `conformance/load/npm.toml`.
fn scan_delay() -> Duration {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/load/npm.toml");
    let doc: toml::Value = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let text = doc["runs"][0]["scan_delay"].as_str().unwrap().to_owned();
    let ms: u64 = match text.strip_suffix("ms") {
        Some(n) => n.parse().unwrap(),
        None => text.strip_suffix('s').unwrap().parse::<u64>().unwrap() * 1000,
    };
    Duration::from_millis(ms)
}

/// The served npm first fetches the server measured: (count, p95 in ms,
/// the upper bound of the bucket holding the 95th-percentile sample).
fn served_npm(exporter: &InMemoryMetricExporter) -> (u64, Option<u64>) {
    let mut out = (0, None);
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() != openseat_telemetry::names::FIRST_FETCH_DURATION {
                    continue;
                }
                let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data() else {
                    continue;
                };
                for p in h.data_points() {
                    let attr = |k: &str| {
                        p.attributes()
                            .find(|kv| kv.key.as_str() == k)
                            .map(|kv| kv.value.to_string())
                    };
                    if attr("repo_type").as_deref() != Some("npm")
                        || attr("outcome").as_deref() != Some("served")
                    {
                        continue;
                    }
                    let bounds: Vec<f64> = p.bounds().collect();
                    let buckets: Vec<u64> = p.bucket_counts().collect();
                    let rank = (p.count() * 95).div_ceil(100).max(1);
                    let mut seen = 0;
                    let mut p95 = None;
                    for (i, n) in buckets.iter().enumerate() {
                        seen += n;
                        if seen >= rank {
                            p95 = bounds.get(i).map(|b| (b * 1000.0).round() as u64);
                            break;
                        }
                    }
                    // Cumulative temporality: the latest point.
                    out = (p.count(), p95);
                }
            }
        }
    }
    out
}

/// The scanner of the run: every tarball clean after `delay`.
fn scan_after(reg: &common::Reg, delay: Duration) -> tokio::sync::watch::Sender<bool> {
    let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
        &reg.base, &reg.token,
    ));
    let adapter = registry_testkit::StubAdapter::new(client, "stub", "1", "npm-test").scripted(
        registry_testkit::Script {
            delay: Some(delay),
            ..Default::default()
        },
    );
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(adapter.run(rx));
    tx
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_npm_installs_through_the_proxy_hold() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());
    clients();
    let delay = scan_delay();
    let mut summary = Vec::new();
    for b in backends() {
        let up = FakeNpm::start().await;
        let (reg, _) = npm::start(b, false, "").await;
        let created = npm::proxy(&reg, "npm-proxy", &up, json!({})).await;
        assert_eq!(created["effective"]["hold"], "30s");
        let _scanner = scan_after(&reg, delay);
        let (served_before, _) = {
            provider.force_flush().unwrap();
            served_npm(&exporter)
        };
        let url = format!("{}/default/npm-proxy/", reg.base);
        let work = tempfile::tempdir().unwrap();
        let home = work.path().to_path_buf();
        let mut runs = Vec::new();
        let started = std::time::Instant::now();
        for p in 0..PROCESSES {
            let names: Vec<String> = (0..PER_PROCESS)
                .map(|i| format!("load-{b:?}-{p}-{i}").to_lowercase())
                .collect();
            for n in &names {
                up.add(&Pkg::new(n, "1.0.0"));
            }
            let dir = project(&home, "npm", &url, None);
            let (h, d, ns) = (home.clone(), dir.clone(), names.clone());
            runs.push(tokio::spawn(async move {
                let mut args: Vec<String> =
                    vec!["install".into(), "--no-audit".into(), "--no-fund".into()];
                args.extend(ns.iter().cloned());
                let r = client_run(&h, &d, "npm", args).await;
                (d, ns, r)
            }));
        }
        let mut ms = Vec::new();
        for t in runs {
            let (dir, names, r) = t.await.unwrap();
            check(b, "npm", "load-concurrent-install", &r, true);
            for n in &names {
                assert_eq!(installed(&dir, n).as_deref(), Some("1.0.0"), "{n}");
            }
            ms.push(r.ms);
        }
        let wall = started.elapsed();
        provider.force_flush().unwrap();
        let (served, p95) = served_npm(&exporter);
        // Requests that waited on a first fetch; a tarball its packument
        // read's pre-scan already stored is served without one (every
        // package is installed above either way).
        let fetched = served - served_before;
        assert!(fetched > 0, "{b:?}: no first fetch measured");
        let p95 = p95.expect("a bounded bucket");
        assert!(p95 <= 30_000, "{b:?}: server p95 {p95} ms");
        ms.sort_unstable();
        summary.push(json!({
            "backend": format!("{b:?}"),
            "processes": PROCESSES, "packages_each": PER_PROCESS,
            "scan_delay_ms": delay.as_millis() as u64,
            "first_fetches_served": fetched,
            "server_p95_ms_bucket_bound": p95,
            "client_install_ms": ms, "wall_ms": wall.as_millis() as u64,
        }));
        reg.stop().await;
        up.stop();
    }
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("npm-clients-load-summary.json"),
        serde_json::to_vec_pretty(&Value::Array(summary.clone())).unwrap(),
    )
    .unwrap();
    eprintln!(
        "npm load: {}",
        serde_json::to_string_pretty(&summary).unwrap()
    );
}

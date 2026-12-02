//! The load suite v1 (R13; story 1.2 crit 10): first fetches of
//! never-seen files through a proxy, concurrently, per run file in
//! `conformance/load/`; reports first-fetch p95 per repository type and
//! outcome to `<CARGO_TARGET_TMPDIR>/conformance/load-report.json`, from
//! the client's clock and from the server's
//! `registry.first_fetch.duration` histogram. Its own test binary: it
//! installs the process-wide meter provider.

#![cfg(feature = "test-fixtures")]

mod common;

use common::upstream::StubUpstream;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoadFile {
    repo_type: String,
    runs: Vec<LoadRun>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoadRun {
    name: String,
    files: usize,
    concurrency: usize,
    hold: String,
    scan_delay: String,
}

fn dur(text: &str) -> Duration {
    registry_types::time::parse_duration(text).unwrap()
}

/// The p95 of some durations (nearest rank), in ms.
fn p95(mut ms: Vec<u64>) -> u64 {
    ms.sort_unstable();
    let rank = (ms.len() * 95).div_ceil(100).max(1);
    ms[rank - 1]
}

/// The server's first-fetch histogram: (repo_type, outcome) → count.
fn server_counts(exporter: &InMemoryMetricExporter) -> BTreeMap<(String, String), u64> {
    let mut out = BTreeMap::new();
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() != openseat_telemetry::names::FIRST_FETCH_DURATION {
                    continue;
                }
                if let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data() {
                    for p in h.data_points() {
                        let a: BTreeMap<String, String> = p
                            .attributes()
                            .map(|kv| (kv.key.to_string(), kv.value.to_string()))
                            .collect();
                        let key = (
                            a.get("repo_type").cloned().unwrap_or_default(),
                            a.get("outcome").cloned().unwrap_or_default(),
                        );
                        // Cumulative temporality: keep the latest count.
                        out.insert(key, p.count());
                    }
                }
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn load_suite_reports_first_fetch_p95_per_type_and_outcome() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/load");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    paths.sort();
    assert!(!paths.is_empty());
    let types = registry_server::app::type_registry();
    // (repo_type, outcome) → client-side durations in ms.
    let mut samples: BTreeMap<(String, String), Vec<u64>> = BTreeMap::new();
    let mut runs = Vec::new();
    for path in paths {
        let file: LoadFile = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        if types.get(&file.repo_type).is_none() {
            continue;
        }
        let up = StubUpstream::start().await;
        let reg = Arc::new(
            common::start_external(
                common::Backend::Sqlite,
                "[first_fetch]\nretry_after = \"1s\"\n",
            )
            .await,
        );
        let _adapter = reg.spawn_adapter();
        for (i, run) in file.runs.iter().enumerate() {
            let repo = format!("load-{i}");
            reg.proxy(
                &repo,
                &up.url,
                json!({ "first_fetch": { "hold": run.hold } }),
            )
            .await;
            let delay = u64::try_from(dur(&run.scan_delay).as_millis()).unwrap();
            for f in 0..run.files {
                up.add_stub(&format!("l{i}f{f}"), "1.0", None, delay);
            }
            let sem = Arc::new(tokio::sync::Semaphore::new(run.concurrency.max(1)));
            let started = Instant::now();
            let tasks: Vec<_> = (0..run.files)
                .map(|f| {
                    let (reg, sem, repo) = (reg.clone(), sem.clone(), repo.clone());
                    tokio::spawn(async move {
                        let _p = sem.acquire_owned().await.unwrap();
                        let name = format!("l{i}f{f}");
                        let t0 = Instant::now();
                        let r = reg
                            .get(&format!(
                                "/default/{repo}/files/{name}/1.0/{name}-1.0.tar.gz"
                            ))
                            .await;
                        let outcome = match r.status.as_u16() {
                            200 => "served",
                            503 => "pending_503",
                            other => panic!("unexpected {other}: {:?}", r.json()),
                        };
                        (outcome, u64::try_from(t0.elapsed().as_millis()).unwrap())
                    })
                })
                .collect();
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for t in tasks {
                let (outcome, ms) = t.await.unwrap();
                *counts.entry(outcome).or_default() += 1;
                samples
                    .entry((file.repo_type.clone(), outcome.to_owned()))
                    .or_default()
                    .push(ms);
            }
            runs.push(json!({
                "repo_type": file.repo_type,
                "run": run.name,
                "files": run.files,
                "concurrency": run.concurrency,
                "hold": run.hold,
                "scan_delay": run.scan_delay,
                "outcomes": counts,
                "wall_ms": u64::try_from(started.elapsed().as_millis()).unwrap(),
            }));
        }
        let reg = Arc::try_unwrap(reg).ok().unwrap();
        reg.stop().await;
        up.stop();
    }
    provider.force_flush().unwrap();
    let server = server_counts(&exporter);
    let mut p95s = Vec::new();
    for ((t, outcome), ms) in &samples {
        let n = ms.len();
        p95s.push(json!({
            "repo_type": t,
            "outcome": outcome,
            "samples": n,
            "p95_ms": p95(ms.clone()),
            "server_samples": server.get(&(t.clone(), outcome.clone())).copied().unwrap_or(0),
        }));
    }
    let doc = json!({ "first_fetch_p95": p95s, "runs": runs });
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("load-report.json"),
        serde_json::to_vec_pretty(&doc).unwrap(),
    )
    .unwrap();
    eprintln!(
        "load suite: {}",
        serde_json::to_string_pretty(&doc["first_fetch_p95"]).unwrap()
    );

    // Both outcomes measured, by the client and by the server.
    let row = |outcome: &str| -> Value {
        p95s.iter()
            .find(|r| r["repo_type"] == "stub" && r["outcome"] == outcome)
            .cloned()
            .unwrap_or_else(|| panic!("no {outcome} samples: {p95s:?}"))
    };
    let served = row("served");
    let pending = row("pending_503");
    assert!(served["server_samples"].as_u64().unwrap() >= served["samples"].as_u64().unwrap());
    assert!(pending["server_samples"].as_u64().unwrap() >= pending["samples"].as_u64().unwrap());
    // Within its hold, a served first fetch takes less than the hold.
    assert!(served["p95_ms"].as_u64().unwrap() < 30_000);
}

#[test]
fn p95_is_the_nearest_rank() {
    assert_eq!(p95((1..=100).collect()), 95);
    assert_eq!(p95(vec![7]), 7);
    assert_eq!(p95((1..=20).collect()), 19);
}

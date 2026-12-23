//! The scan-latency load run (story 3.1 crit 9; E03 R14, AD-72): first
//! fetches of never-seen files through a stub proxy with `osv` (embedded,
//! fixture data) as the only required adapter, per hold of
//! `conformance/adapter/budget.toml`. Reports `registry.scan.duration`
//! p95/p99 per adapter and egress against the budget, and first-fetch p95
//! and install success per hold, to
//! `<CARGO_TARGET_TMPDIR>/conformance/load-scan-report.json`. Its own test
//! binary: it installs the process-wide meter provider.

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
struct BudgetFile {
    budget: Budget,
    runs: Vec<Run>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Budget {
    p95_ms: u64,
    p99_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    name: String,
    hold: String,
    files: usize,
    concurrency: usize,
}

/// A percentile (nearest rank) of some durations, in ms.
fn pct(mut ms: Vec<u64>, p: usize) -> u64 {
    ms.sort_unstable();
    let rank = (ms.len() * p).div_ceil(100).max(1);
    ms[rank - 1]
}

/// The upper bound of the bucket holding percentile `p` (ms), from a
/// cumulative histogram point; `None` in the open last bucket.
fn bucket_pct(count: u64, bounds: &[f64], buckets: &[u64], p: u64) -> Option<u64> {
    if count == 0 {
        return None;
    }
    let rank = (count * p).div_ceil(100).max(1);
    let mut seen = 0;
    for (i, n) in buckets.iter().enumerate() {
        seen += n;
        if seen >= rank {
            return bounds.get(i).map(|b| (b * 1000.0).round() as u64);
        }
    }
    None
}

/// (adapter, egress, priority band).
type Labels = (String, String, String);
/// (count, bucket bounds, bucket counts).
type Hist = (u64, Vec<f64>, Vec<u64>);

/// `registry.scan.duration` points by their labels.
fn scan_hists(exporter: &InMemoryMetricExporter) -> BTreeMap<Labels, Hist> {
    let mut out = BTreeMap::new();
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() != openseat_telemetry::names::SCAN_DURATION {
                    continue;
                }
                if let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data() {
                    for p in h.data_points() {
                        let a: BTreeMap<String, String> = p
                            .attributes()
                            .map(|kv| (kv.key.to_string(), kv.value.to_string()))
                            .collect();
                        let key = (
                            a.get("adapter").cloned().unwrap_or_default(),
                            a.get("egress").cloned().unwrap_or_default(),
                            a.get("priority_band").cloned().unwrap_or_default(),
                        );
                        out.insert(
                            key,
                            (p.count(), p.bounds().collect(), p.bucket_counts().collect()),
                        );
                    }
                }
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn scan_latency_stays_within_its_budget_per_hold() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());

    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/adapter/budget.toml");
    let file: BudgetFile = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("osv-db");
    std::fs::create_dir_all(&db).unwrap();
    std::fs::write(
        db.join("MAL-2026-0007.json"),
        serde_json::to_vec(&json!({
            "id": "MAL-2026-0007",
            "affected": [{ "package": { "ecosystem": "OpenSeat-Stub", "name": "never-fetched" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }]
        }))
        .unwrap(),
    )
    .unwrap();
    let scanners = format!(
        "[scanners.osv]\nrequired = true\nmedia_types = [\"application/vnd.openseat.stub.archive\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\n[scanners.osv.settings.ecosystems]\ngeneric = \"OpenSeat-Stub\"\n",
        db.display()
    );
    let text = format!(
        "{}\n[first_fetch]\nretry_after = \"1s\"\n",
        common::config_text_with(common::Backend::Sqlite, dir.path(), &scanners).await
    );
    let reg = Arc::new(common::start_text(common::Backend::Sqlite, dir, &text).await);
    let up = StubUpstream::start().await;

    let mut runs = Vec::new();
    for (i, run) in file.runs.iter().enumerate() {
        let repo = format!("scan-{i}");
        reg.proxy(
            &repo,
            &up.url,
            json!({ "first_fetch": { "hold": run.hold } }),
        )
        .await;
        for f in 0..run.files {
            up.add_stub(&format!("s{i}f{f}"), "1.0", None, 0);
        }
        let sem = Arc::new(tokio::sync::Semaphore::new(run.concurrency.max(1)));
        let tasks: Vec<_> = (0..run.files)
            .map(|f| {
                let (reg, sem, repo) = (reg.clone(), sem.clone(), repo.clone());
                tokio::spawn(async move {
                    let _p = sem.acquire_owned().await.unwrap();
                    let name = format!("s{i}f{f}");
                    let path = format!("/default/{repo}/files/{name}/1.0/{name}-1.0.tar.gz");
                    let t0 = Instant::now();
                    let first = reg.get(&path).await;
                    let ms = u64::try_from(t0.elapsed().as_millis()).unwrap();
                    // An install retries a 503 after Retry-After, as pip
                    // and npm do, up to three times.
                    let mut ok = first.status.as_u16() == 200;
                    for _ in 0..3 {
                        if ok {
                            break;
                        }
                        let wait = first
                            .header("retry-after")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(1);
                        tokio::time::sleep(Duration::from_secs(wait)).await;
                        ok = reg.get(&path).await.status.as_u16() == 200;
                    }
                    (first.status.as_u16(), ms, ok)
                })
            })
            .collect();
        let mut first_ms = Vec::new();
        let mut installed = 0;
        let mut statuses: BTreeMap<u16, usize> = BTreeMap::new();
        for t in tasks {
            let (status, ms, ok) = t.await.unwrap();
            *statuses.entry(status).or_default() += 1;
            first_ms.push(ms);
            installed += usize::from(ok);
        }
        runs.push(json!({
            "run": run.name,
            "hold": run.hold,
            "files": run.files,
            "first_fetch_p95_ms": pct(first_ms, 95),
            "first_answers": statuses,
            "install_success": installed as f64 / run.files as f64,
        }));
    }
    // A file's scan records its duration after its verdict, which is what
    // releases the client's hold (`lease.rs`: `record_verdict`, then
    // `complete`, then the metric): the last clients can be served before
    // the last samples are recorded. Flushed until every file's first-fetch
    // scan is there, to a deadline (code review 9.2 F353).
    let files: usize = file.runs.iter().map(|r| r.files).sum();
    let first_fetch_scans = |h: &BTreeMap<Labels, Hist>| -> u64 {
        h.iter()
            .filter(|((a, e, band), _)| a == "osv" && e == "metadata" && band == "first_fetch")
            .map(|(_, (count, _, _))| *count)
            .sum()
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let hists = loop {
        provider.force_flush().unwrap();
        let h = scan_hists(&exporter);
        if first_fetch_scans(&h) >= files as u64 || Instant::now() >= deadline {
            break h;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let mut scans = Vec::new();
    for ((adapter, egress, band), (count, bounds, buckets)) in &hists {
        scans.push(json!({
            "adapter": adapter,
            "egress": egress,
            "priority_band": band,
            "samples": count,
            "p95_ms": bucket_pct(*count, bounds, buckets, 95),
            "p99_ms": bucket_pct(*count, bounds, buckets, 99),
            "budget_p95_ms": file.budget.p95_ms,
            "budget_p99_ms": file.budget.p99_ms,
        }));
    }
    let doc = json!({ "scan_duration": scans, "runs": runs });
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("load-scan-report.json"),
        serde_json::to_vec_pretty(&doc).unwrap(),
    )
    .unwrap();
    eprintln!(
        "scan load run: {}",
        serde_json::to_string_pretty(&doc).unwrap()
    );

    // Every first fetch was scanned by osv (metadata) at first-fetch
    // priority, within the budget; every install succeeded within its
    // hold's p95.
    let osv: Vec<&Value> = scans
        .iter()
        .filter(|s| s["adapter"] == "osv" && s["egress"] == "metadata")
        .collect();
    let samples: u64 = osv.iter().map(|s| s["samples"].as_u64().unwrap()).sum();
    assert!(samples >= files as u64, "{samples} scans for {files} files");
    // Review F28: at first-fetch priority, as the metric labels it.
    let first_fetch: u64 = osv
        .iter()
        .filter(|s| s["priority_band"] == "first_fetch")
        .map(|s| s["samples"].as_u64().unwrap())
        .sum();
    assert!(
        first_fetch >= files as u64,
        "{first_fetch} first-fetch scans for {files} files: {osv:?}"
    );
    for s in &osv {
        let p95 = s["p95_ms"].as_u64().expect("a bounded bucket");
        let p99 = s["p99_ms"].as_u64().expect("a bounded bucket");
        assert!(p95 <= file.budget.p95_ms, "{s}");
        assert!(p99 <= file.budget.p99_ms, "{s}");
    }
    for (r, run) in runs.iter().zip(&file.runs) {
        let hold = registry_types::time::parse_duration(&run.hold).unwrap();
        assert_eq!(r["install_success"], 1.0, "{r}");
        assert!(
            r["first_fetch_p95_ms"].as_u64().unwrap() < u64::try_from(hold.as_millis()).unwrap(),
            "{r}"
        );
    }
    up.stop();
    let reg = Arc::try_unwrap(reg).ok().unwrap();
    reg.stop().await;
}

#[test]
fn percentiles_are_nearest_rank_and_bucket_bounds() {
    assert_eq!(pct((1..=100).collect(), 95), 95);
    assert_eq!(pct(vec![7], 99), 7);
    assert_eq!(
        bucket_pct(20, &[0.1, 1.0, 5.0], &[10, 8, 2, 0], 95),
        Some(5000)
    );
    assert_eq!(bucket_pct(1, &[0.1], &[0, 1], 95), None);
    assert_eq!(bucket_pct(0, &[], &[], 95), None);
}

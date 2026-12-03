//! The load suite's download-log run (story 2.2 crit 7; E02 R9, AD-53,
//! AD-58): private downloads at the auth run's standard rate (400
//! requests, 8 at a time) on SQLite and on Postgres
//! (`REGISTRY_TEST_POSTGRES_URL`). Reports, per backend, the p95 of
//! `registry.download_log.commit.duration` against AD-19's 50 ms budget,
//! and the cached-index p95 alone, during as many unlogged downloads
//! (anonymous, public: counted, never committed) and during the logged
//! ones: logged against unlogged is what download logging costs the index
//! (the index path never waits on the log), to
//! `<CARGO_TARGET_TMPDIR>/conformance/load-download-log-report.json`.
//! Its own test binary: it installs the process-wide meter provider.

#![cfg(feature = "test-fixtures")]

mod common;

use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use reqwest::StatusCode;
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

const DOWNLOADS: usize = 400;
const CONCURRENCY: usize = 8;
const INDEX_REQUESTS: usize = 200;
const INDEX_CONCURRENCY: usize = 2;
/// AD-19: at most 50 ms added to a private download, at p95.
const BUDGET_MS: f64 = 50.0;
/// Load phases per backend; the gate is on their median.
const RUNS: usize = 3;

/// The middle value (of an odd count).
fn median(v: &[f64]) -> f64 {
    let mut v = v.to_vec();
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// Writes Postgres's dirty pages now, so a load phase does not start
/// with a checkpoint pending (its full-page writes and fsyncs land
/// mid-run otherwise).
async fn checkpoint() {
    use sqlx::Connection;
    sqlx::any::install_default_drivers();
    let url = common::postgres_url().expect("the Postgres run has its URL");
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::raw_sql("CHECKPOINT")
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
}

/// A histogram's `result = ok` point (count, bounds in s, bucket counts),
/// cumulative: the latest point wins.
fn hist(exporter: &InMemoryMetricExporter, name: &str) -> (u64, Vec<f64>, Vec<u64>) {
    let mut out = (0, Vec::new(), Vec::new());
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() != name {
                    continue;
                }
                if let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data() {
                    for p in h.data_points() {
                        let ok = p
                            .attributes()
                            .all(|kv| kv.key.as_str() != "result" || kv.value.as_str() == "ok");
                        if ok {
                            out = (p.count(), p.bounds().collect(), p.bucket_counts().collect());
                        }
                    }
                }
            }
        }
    }
    out
}

fn bucket_p95_ms(count: u64, bounds: &[f64], buckets: &[u64]) -> Option<f64> {
    if count == 0 {
        return None;
    }
    let rank = (count * 95).div_ceil(100).max(1);
    let mut seen = 0;
    for (i, n) in buckets.iter().enumerate() {
        seen += n;
        if seen >= rank {
            return bounds.get(i).map(|b| b * 1000.0);
        }
    }
    None
}

fn p95_ms(mut ms: Vec<f64>) -> f64 {
    ms.sort_by(f64::total_cmp);
    let rank = (ms.len() * 95).div_ceil(100).max(1);
    ms[rank - 1]
}

/// `n` GETs of `url`, `conc` at a time (anonymous with an empty token);
/// each request's time in ms.
async fn run(http: &reqwest::Client, url: &str, token: &str, n: usize, conc: usize) -> Vec<f64> {
    let token = Arc::new(token.to_owned());
    let mut tasks = Vec::new();
    for w in 0..conc {
        let (http, url, token) = (http.clone(), url.to_owned(), token.clone());
        tasks.push(tokio::spawn(async move {
            let mut ms = Vec::new();
            for _ in (w..n).step_by(conc) {
                let t = Instant::now();
                let mut rb = http.get(&url);
                if !token.is_empty() {
                    rb = rb.bearer_auth(token.as_str());
                }
                let r = rb.send().await.unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                r.bytes().await.unwrap();
                ms.push(t.elapsed().as_secs_f64() * 1000.0);
            }
            ms
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn load_suite_reports_download_log_commit_p95_per_backend() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());
    let commit = openseat_telemetry::names::DOWNLOAD_LOG_COMMIT_DURATION;

    let mut runs = Vec::new();
    for b in common::backends() {
        let reg = common::start(b).await;
        let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
        assert_eq!(r.status, StatusCode::CREATED);
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "internal", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
        reg.publish("internal", "pkg", "1.0").await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "open", "kind": "hosted", "repo_type": "stub", "visibility": "public" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
        reg.publish("open", "pkg", "1.0").await;
        let user = reg
            .post("/api/v1/users", json!({ "login": "load" }))
            .await
            .json()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        reg.post(
            &format!("/api/v1/users/{user}/roles"),
            json!({ "role": "reader", "resource": "default/internal" }),
        )
        .await;
        let token = reg
            .post(
                "/api/v1/tokens",
                json!({ "kind": "personal", "name": "load", "owner": user,
                        "grants": [{ "action": "read", "resource": "default/internal" }] }),
            )
            .await
            .json()["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let file = format!("{}/default/internal/files/pkg/1.0/pkg-1.0.tar.gz", reg.base);
        let index = format!("{}/default/internal/simple/pkg/", reg.base);
        let open_file = format!("{}/default/open/files/pkg/1.0/pkg-1.0.tar.gz", reg.base);
        // Warm-up.
        run(&reg.http, &file, &token, 4, 1).await;
        run(&reg.http, &index, &token, 20, 1).await;

        // The gate: the load phase runs RUNS times and each assertion is
        // on the median of the runs' values. One run's p95 is 20 or so
        // commits (groups of a few), so a single stall of the CI machine's
        // disk, such as Postgres's timed checkpoint starting mid-run (seen
        // at 250 ms on main and on branches alike), moves it a whole
        // bucket; the median of three runs, each starting from a
        // checkpoint already written, measures the writer, not that one
        // stall. The budget (AD-19, 50 ms) is unchanged; every run is
        // printed.
        let mut commit_p95s = Vec::new();
        let mut during_p95s = Vec::new();
        let mut unlogged_p95s = Vec::new();
        let mut alone_p95s = Vec::new();
        for i in 0..RUNS {
            if b == common::Backend::Postgres {
                checkpoint().await;
            }
            // The cached-index baseline with no downloads.
            let alone =
                p95_ms(run(&reg.http, &index, &token, INDEX_REQUESTS, INDEX_CONCURRENCY).await);

            // The same download load, unlogged: anonymous public downloads
            // are only counted.
            provider.force_flush().unwrap();
            let (u0, _, _) = hist(&exporter, commit);
            let (_, during_unlogged) = tokio::join!(
                run(&reg.http, &open_file, "", DOWNLOADS, CONCURRENCY),
                run(&reg.http, &index, &token, INDEX_REQUESTS, INDEX_CONCURRENCY),
            );
            provider.force_flush().unwrap();
            assert_eq!(
                hist(&exporter, commit).0,
                u0,
                "{b:?}: anonymous public downloads commit nothing"
            );
            let unlogged_p95 = p95_ms(during_unlogged);

            provider.force_flush().unwrap();
            let (c0, _, before) = hist(&exporter, commit);
            let t0 = Instant::now();
            let (downloads, during) = tokio::join!(
                run(&reg.http, &file, &token, DOWNLOADS, CONCURRENCY),
                run(&reg.http, &index, &token, INDEX_REQUESTS, INDEX_CONCURRENCY),
            );
            let wall = t0.elapsed();
            provider.force_flush().unwrap();
            let (c1, bounds, after) = hist(&exporter, commit);
            let count = c1 - c0;
            assert_eq!(
                count,
                u64::try_from(DOWNLOADS).unwrap(),
                "{b:?}: one commit per download, none for the index"
            );
            let delta: Vec<u64> = after
                .iter()
                .enumerate()
                .map(|(i, n)| n - before.get(i).copied().unwrap_or(0))
                .collect();
            let commit_p95 = bucket_p95_ms(count, &bounds, &delta);
            let during_p95 = p95_ms(during);
            let one = json!({
                "backend": format!("{b:?}").to_lowercase(),
                "run": i + 1,
                "downloads": DOWNLOADS,
                "concurrency": CONCURRENCY,
                "commit_p95_ms": commit_p95,
                "commit_budget_p95_ms": BUDGET_MS,
                "download_client_p95_ms": p95_ms(downloads),
                "index_p95_ms_alone": alone,
                "index_p95_ms_during_unlogged_downloads": unlogged_p95,
                "index_p95_ms_during_downloads": during_p95,
                "wall_ms": u64::try_from(wall.as_millis()).unwrap_or(u64::MAX),
            });
            eprintln!("download log run: {one}");
            commit_p95s.push(commit_p95.unwrap_or(f64::INFINITY));
            during_p95s.push(during_p95);
            unlogged_p95s.push(unlogged_p95);
            alone_p95s.push(alone);
        }
        let p95 = median(&commit_p95s);
        let during_p95 = median(&during_p95s);
        let unlogged_p95 = median(&unlogged_p95s);
        let alone = median(&alone_p95s);
        let run = json!({
            "backend": format!("{b:?}").to_lowercase(),
            "runs": RUNS,
            "downloads": DOWNLOADS,
            "concurrency": CONCURRENCY,
            "commit_p95_ms": p95,
            "commit_p95_ms_runs": commit_p95s,
            "commit_budget_p95_ms": BUDGET_MS,
            "index_p95_ms_alone": alone,
            "index_p95_ms_during_unlogged_downloads": unlogged_p95,
            "index_p95_ms_during_downloads": during_p95,
        });
        eprintln!("download log (median of {RUNS} runs): {run}");
        assert!(p95 <= BUDGET_MS, "{b:?}: commit p95 over budget: {run}");
        // Index serving does not wait for the log: under the same
        // download load its p95 with logging stays near its p95 without
        // (lenient bound for shared CI machines), and near its baseline.
        assert!(
            during_p95 <= unlogged_p95 * 2.0 + 10.0,
            "{b:?}: cached index slowed by download logging: {run}"
        );
        assert!(
            during_p95 <= alone * 3.0 + 10.0,
            "{b:?}: cached index slowed under download load: {run}"
        );
        runs.push(run);
        reg.stop().await;
    }
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("load-download-log-report.json"),
        serde_json::to_vec_pretty(&json!({ "download_log_commit_p95": runs })).unwrap(),
    )
    .unwrap();
}

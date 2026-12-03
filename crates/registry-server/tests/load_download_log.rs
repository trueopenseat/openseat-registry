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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

const DOWNLOADS: usize = 400;
const CONCURRENCY: usize = 8;
const INDEX_REQUESTS: usize = 200;
const INDEX_CONCURRENCY: usize = 2;
/// AD-19: at most 50 ms added to a private download, at p95.
const BUDGET_MS: f64 = 50.0;
/// Load phases per backend; the gate is on their median.
const RUNS: usize = 3;
/// The calibrated gate: a run passes when its commit p95 is within
/// `max(BUDGET_MS, baseline p95 * SLACK_FACTOR + SLACK_MS)`.
const SLACK_FACTOR: f64 = 2.0;
const SLACK_MS: f64 = 10.0;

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

/// The calibration probe, run alongside the logged load until `stop`:
/// one-row INSERT+COMMITs on the registry's own writer pool (the one the
/// download log commits through), one at a time, each followed by a pause
/// of the writer's `commit_window`, so it adds about as many commits as
/// the writer makes and meets the same WAL flushes (fsyncs) at the same
/// moments. Each sample is its commit time (s) and the wall time it
/// covers (commit plus pause).
async fn probe(pool: sqlx::AnyPool, stop: Arc<AtomicBool>) -> Vec<(f64, f64)> {
    let pause = registry_auth::download_log::WriterConfig::default().window;
    let mut out = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let t = Instant::now();
        let mut tx = pool.begin().await.unwrap();
        sqlx::raw_sql("INSERT INTO load_calibration_probe (n) VALUES (1)")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let commit = t.elapsed().as_secs_f64();
        tokio::time::sleep(pause).await;
        out.push((commit, t.elapsed().as_secs_f64()));
    }
    out
}

/// The probe's time-weighted p95 in ms, bucketed on the commit
/// histogram's `bounds` (in s) as the load's p95 is: the commit time a
/// commit starting at a random moment of the load would have met. A
/// download client waits through every stall (all `CONCURRENCY` of them
/// at once), so a stall weighs by its length in the load's p95, as it
/// does here, where one sample a stall would read it as a single
/// outlier. A p95 past the last bound reads as that bound.
fn probe_p95_ms(samples: &[(f64, f64)], bounds: &[f64]) -> f64 {
    let mut weight = vec![0.0; bounds.len() + 1];
    for (commit, covered) in samples {
        weight[bounds.partition_point(|b| b < commit)] += covered;
    }
    let total: f64 = weight.iter().sum();
    let mut seen = 0.0;
    for (i, w) in weight.iter().enumerate() {
        seen += w;
        if seen >= total * 0.95 {
            if let Some(b) = bounds.get(i) {
                return b * 1000.0;
            }
            break;
        }
    }
    bounds.last().copied().unwrap_or(0.0) * 1000.0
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
        provider.force_flush().unwrap();
        let (_, bounds, _) = hist(&exporter, commit);
        assert!(!bounds.is_empty(), "{b:?}: the warm-up committed");
        let pool = reg.state().store.writer_pool().clone();
        sqlx::raw_sql("CREATE TABLE IF NOT EXISTS load_calibration_probe (n INTEGER NOT NULL)")
            .execute(&pool)
            .await
            .unwrap();

        // The gate: the load phase runs RUNS times and each assertion is
        // on the median of the runs' values. One run's p95 is 20 or so
        // commits (groups of a few), so a single stall of the CI machine's
        // disk, such as Postgres's timed checkpoint starting mid-run (seen
        // at 250 ms on main and on branches alike), moves it a whole
        // bucket; the median of three runs, each starting from a
        // checkpoint already written, measures the writer, not that one
        // stall.
        //
        // Calibrated gate (approved by the project owner, 2026-12-03): CI
        // runners sometimes run slow for a whole job, Postgres commit p95
        // reading 75-250 ms on unchanged code against a normal 25-30 ms,
        // which no median of runs absorbs. The cause is the machine's
        // disk: the commit histogram (enqueue to acknowledgement) is
        // window plus INSERTs plus COMMIT, and in slow runs the COMMIT's
        // WAL fsync (SQLite's checkpoint fsync) takes 100-600 ms while the
        // window, the pool and the INSERTs stay under a millisecond, and
        // the slow commits coincide with slow fdatasyncs of an unrelated
        // file on the same disk (82 of 87 in one run). A probe before or after the load misses those
        // stalls, so the probe runs during the load: one-row
        // INSERT+COMMITs through the same pool, paced at the commit
        // window, and its p95 is weighted by time (as the load's p95 is
        // by its stalled clients), bucketed on the same bounds. A run
        // passes when its commit p95 is within max(50 ms, baseline * 2 +
        // 10 ms), and the gate is on the median of the runs. A writer
        // regression (queueing, batching, pool or lock waits) slows the
        // load and not the probe, and still fails. The absolute budget
        // (AD-19, 50 ms) is unchanged and always reported: `nfr_verified`
        // says whether the commit p95 met it, and a pass decided by the
        // relaxed branch prints "NFR 50 ms not verified on this runner".
        // Every run is printed.
        let mut commit_p95s = Vec::new();
        let mut baseline_p95s = Vec::new();
        let mut effective_budgets = Vec::new();
        // Per run, commit p95 less its effective budget: <= 0 passes.
        let mut margins = Vec::new();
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
            let stop = Arc::new(AtomicBool::new(false));
            let probing = tokio::spawn(probe(pool.clone(), stop.clone()));
            let t0 = Instant::now();
            let (downloads, during) = tokio::join!(
                run(&reg.http, &file, &token, DOWNLOADS, CONCURRENCY),
                run(&reg.http, &index, &token, INDEX_REQUESTS, INDEX_CONCURRENCY),
            );
            let wall = t0.elapsed();
            stop.store(true, Ordering::Relaxed);
            let samples = probing.await.unwrap();
            provider.force_flush().unwrap();
            let (c1, run_bounds, after) = hist(&exporter, commit);
            assert_eq!(run_bounds, bounds, "{b:?}: the commit histogram's bounds");
            let baseline_p95 = probe_p95_ms(&samples, &bounds);
            let effective_budget = BUDGET_MS.max(baseline_p95 * SLACK_FACTOR + SLACK_MS);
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
            let commit_p95_or_inf = commit_p95.unwrap_or(f64::INFINITY);
            let one = json!({
                "backend": format!("{b:?}").to_lowercase(),
                "run": i + 1,
                "downloads": DOWNLOADS,
                "concurrency": CONCURRENCY,
                "commit_p95_ms": commit_p95,
                "commit_budget_p95_ms": BUDGET_MS,
                "baseline_p95_ms": baseline_p95,
                "baseline_samples": samples.len(),
                "effective_budget_ms": effective_budget,
                "nfr_verified": commit_p95_or_inf <= BUDGET_MS,
                "pass": commit_p95_or_inf <= effective_budget,
                "download_client_p95_ms": p95_ms(downloads),
                "index_p95_ms_alone": alone,
                "index_p95_ms_during_unlogged_downloads": unlogged_p95,
                "index_p95_ms_during_downloads": during_p95,
                "wall_ms": u64::try_from(wall.as_millis()).unwrap_or(u64::MAX),
            });
            eprintln!("download log run: {one}");
            if commit_p95_or_inf > BUDGET_MS && commit_p95_or_inf <= effective_budget {
                eprintln!(
                    "download log run {} ({b:?}): NFR 50 ms not verified on this runner",
                    i + 1
                );
            }
            commit_p95s.push(commit_p95_or_inf);
            baseline_p95s.push(baseline_p95);
            effective_budgets.push(effective_budget);
            margins.push(commit_p95_or_inf - effective_budget);
            during_p95s.push(during_p95);
            unlogged_p95s.push(unlogged_p95);
            alone_p95s.push(alone);
        }
        let p95 = median(&commit_p95s);
        let baseline_p95 = median(&baseline_p95s);
        let effective_budget = median(&effective_budgets);
        let nfr_verified = p95 <= BUDGET_MS;
        // The median run passes its own rule (two of three runs do).
        let gate_pass = median(&margins) <= 0.0;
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
            "baseline_p95_ms": baseline_p95,
            "baseline_p95_ms_runs": baseline_p95s,
            "effective_budget_ms": effective_budget,
            "effective_budget_ms_runs": effective_budgets,
            "nfr_verified": nfr_verified,
            "pass": gate_pass,
            "index_p95_ms_alone": alone,
            "index_p95_ms_during_unlogged_downloads": unlogged_p95,
            "index_p95_ms_during_downloads": during_p95,
        });
        eprintln!("download log (median of {RUNS} runs): {run}");
        assert!(
            gate_pass,
            "{b:?}: commit p95 over the calibrated budget: {run}"
        );
        if !nfr_verified {
            eprintln!(
                "download log ({b:?}): NFR 50 ms not verified on this runner \
                 (commit p95 {p95} ms, baseline p95 {baseline_p95} ms, \
                 effective budget {effective_budget} ms)"
            );
        }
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

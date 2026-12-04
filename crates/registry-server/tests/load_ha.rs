//! The load suite v2 (R12, R13; story 1.4 crit 6 and 7), on installs of
//! the `openseat-registry` binary:
//!
//! - first-fetch p95 per repository type and outcome on both backends
//!   (SQLite + local blobs, one process; Postgres + S3, three replicas with
//!   requests on a serve-only replica, so every hold is woken across
//!   replicas), with the run files of `conformance/load/`, and the
//!   cross-replica wake lag (decision committed → bytes served) the 250 ms
//!   event follower gives;
//! - cached-index p95 on the HA install while rescan-kind scan jobs
//!   (priority 80, a new database epoch) run, which must be ≤ 100 ms;
//! - event-commit throughput of concurrent writers on Postgres, with a
//!   cursor consumer that must see every `seq` once and in order (OQ-18).
//!
//! The report goes to `<CARGO_TARGET_TMPDIR>/conformance/load-ha-report.json`.
//! Needs `REGISTRY_TEST_POSTGRES_URL` and `REGISTRY_TEST_S3_ENDPOINT` for
//! the HA parts; the SQLite part always runs.

#![cfg(feature = "test-fixtures")]

mod common;

use common::replica::{HaCluster, Replica, hand_to_nobody};
use common::upstream::StubUpstream;
use common::{EXTERNAL_STUB_SCANNER, Reg, STUB_SCANNER};
use registry_store::{EventRepo, JobRepo, LifecycleRepo, NewEvent, Outbox, SqlStore};
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const TIMINGS: &str = r#"
[jobs]
poll_interval = "50ms"
[scheduler]
renew_every = "500ms"
tick = "1s"
[first_fetch]
retry_after = "1s"
[events]
follow_interval = "250ms"
"#;

/// `events.follow_interval` in [`TIMINGS`], the poll the cross-replica wake
/// lag is measured against.
const FOLLOW_INTERVAL_MS: u64 = 250;

/// The cached-index rail (spine SLO rails; counter-metric).
const INDEX_P95_LIMIT_MS: u64 = 100;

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
    /// Read by the v1 suite's pypi runs (`load.rs`); this suite drives the
    /// stub files only.
    #[serde(default, rename = "scan_delays")]
    _scan_delays: Vec<String>,
    #[serde(default, rename = "retry")]
    _retry: bool,
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The p95 of some durations (nearest rank), in ms.
fn p95(mut v: Vec<u64>) -> u64 {
    v.sort_unstable();
    let rank = (v.len() * 95).div_ceil(100).max(1);
    v[rank - 1]
}

fn load_files() -> Vec<LoadFile> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/load");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|p| toml::from_str(&std::fs::read_to_string(p).unwrap()).unwrap())
        .collect()
}

/// First fetches of never-seen files per run file through `client`;
/// returns (repo_type, outcome) → client durations, the runs, and each
/// served file's completion time (ms since the epoch) by package.
async fn first_fetches(
    client: &Reg,
    up: &StubUpstream,
    label: &str,
) -> (
    BTreeMap<(String, String), Vec<u64>>,
    Vec<Value>,
    BTreeMap<String, i64>,
) {
    let types = registry_server::app::type_registry();
    let mut samples: BTreeMap<(String, String), Vec<u64>> = BTreeMap::new();
    let mut runs = Vec::new();
    let mut served_at = BTreeMap::new();
    for file in load_files() {
        // This suite drives the stub upstream and stub proxies only; the
        // `pypi` file's runs are driven by the load suite v1 (load.rs) over
        // a PyPI-shaped upstream (E07 story 7.1).
        if types.get(&file.repo_type).is_none() || file.repo_type != "stub" {
            continue;
        }
        for (i, run) in file.runs.iter().enumerate() {
            let repo = format!("{label}-load-{i}");
            client
                .proxy(
                    &repo,
                    &up.url,
                    json!({ "first_fetch": { "hold": run.hold } }),
                )
                .await;
            let delay = ms(registry_types::time::parse_duration(&run.scan_delay).unwrap());
            for f in 0..run.files {
                up.add_stub(&format!("{label}{i}f{f}"), "1.0", None, delay);
            }
            let sem = Arc::new(tokio::sync::Semaphore::new(run.concurrency.max(1)));
            let started = Instant::now();
            let tasks: Vec<_> = (0..run.files)
                .map(|f| {
                    let sem = sem.clone();
                    let http = client.http.clone();
                    let url = format!(
                        "{}/default/{repo}/files/{label}{i}f{f}/1.0/{label}{i}f{f}-1.0.tar.gz",
                        client.base
                    );
                    let name = format!("{label}{i}f{f}");
                    tokio::spawn(async move {
                        let _p = sem.acquire_owned().await.unwrap();
                        let t0 = Instant::now();
                        let r = http.get(url).send().await.unwrap();
                        let status = r.status();
                        let _ = r.bytes().await.unwrap();
                        let outcome = match status.as_u16() {
                            200 => "served",
                            503 => "pending_503",
                            other => panic!("unexpected {other}"),
                        };
                        (
                            name,
                            outcome,
                            ms(t0.elapsed()),
                            registry_types::time::now_ms(),
                        )
                    })
                })
                .collect();
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for t in tasks {
                let (name, outcome, took, done_at) = t.await.unwrap();
                *counts.entry(outcome).or_default() += 1;
                if outcome == "served" {
                    served_at.insert(name, done_at);
                }
                samples
                    .entry((file.repo_type.clone(), outcome.to_owned()))
                    .or_default()
                    .push(took);
            }
            runs.push(json!({
                "repo_type": file.repo_type, "run": run.name, "files": run.files,
                "concurrency": run.concurrency, "hold": run.hold, "scan_delay": run.scan_delay,
                "outcomes": counts, "wall_ms": ms(started.elapsed()),
            }));
        }
    }
    (samples, runs, served_at)
}

fn p95_rows(backend: &str, samples: &BTreeMap<(String, String), Vec<u64>>) -> Vec<Value> {
    samples
        .iter()
        .map(|((t, outcome), v)| {
            json!({ "backend": backend, "repo_type": t, "outcome": outcome,
                    "samples": v.len(), "p95_ms": p95(v.clone()) })
        })
        .collect()
}

/// Every event of the install.
async fn all_events(reg: &Reg) -> Vec<Value> {
    let mut out = Vec::new();
    let mut after = 0;
    loop {
        let page = reg.events(after).await;
        let Some(last) = page.last() else {
            return out;
        };
        after = last["seq"].as_i64().unwrap();
        out.extend(page);
    }
}

/// RFC 3339 → ms since the epoch (the events' `at`, UTC `…Z`).
fn at_ms(text: &str) -> i64 {
    let (date, time) = text.trim_end_matches('Z').split_once('T').unwrap();
    let midnight = registry_types::time::parse_utc_date(date).unwrap();
    let mut parts = time.split(':');
    let h: i64 = parts.next().unwrap().parse().unwrap();
    let m: i64 = parts.next().unwrap().parse().unwrap();
    let s: f64 = parts.next().unwrap().parse().unwrap();
    midnight + (h * 3600 + m * 60) * 1000 + (s * 1000.0).round() as i64
}

/// Story 1.4 crit 7: concurrent writers append events on Postgres while a
/// cursor consumer follows; every `seq` is seen once, in order.
async fn event_throughput(store: &SqlStore) -> Value {
    const WRITERS: usize = 16;
    let run_for = Duration::from_secs(3);
    let base = store.last_seq().await.unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let consumer = {
        let (store, stop) = (store.clone(), stop.clone());
        tokio::spawn(async move {
            let mut cursor = base;
            let mut seen = 0u64;
            let mut skipped = 0u64;
            loop {
                let done = stop.load(std::sync::atomic::Ordering::SeqCst);
                let page = store.events_after(cursor, 1000, None, None).await.unwrap();
                for e in &page {
                    if e.seq != cursor + 1 {
                        skipped += 1;
                    }
                    cursor = e.seq;
                    // Rescans still finishing and the scheduler write
                    // events in the same window; every seq is checked,
                    // only this suite's events are counted.
                    if e.event_type == "load.event" {
                        seen += 1;
                    }
                }
                if done && page.is_empty() {
                    return (seen, skipped, cursor);
                }
                if page.is_empty() {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        })
    };
    let started = Instant::now();
    let writers: Vec<_> = (0..WRITERS)
        .map(|w| {
            let store = store.clone();
            tokio::spawn(async move {
                let (mut txs, mut events) = (0u64, 0u64);
                while started.elapsed() < run_for {
                    let n = 1 + (txs as usize + w) % 3;
                    let mut ob = Outbox::new();
                    for k in 0..n {
                        ob.event(NewEvent::new(
                            "load.event",
                            &registry_types::Principal::system(),
                            "load",
                            format!("w{w}-{txs}-{k}"),
                            json!({ "writer": w }),
                        ));
                    }
                    store
                        .write_outbox(ob, registry_types::time::now_ms())
                        .await
                        .unwrap();
                    txs += 1;
                    events += n as u64;
                }
                (txs, events)
            })
        })
        .collect();
    let (mut txs, mut events) = (0u64, 0u64);
    for w in writers {
        let (t, e) = w.await.unwrap();
        txs += t;
        events += e;
    }
    let elapsed = started.elapsed().as_secs_f64();
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let (seen, skipped, last) = consumer.await.unwrap();
    assert_eq!(skipped, 0, "a cursor consumer skipped a seq");
    assert_eq!(seen, events, "the consumer saw every event once");
    assert!(last >= base + i64::try_from(events).unwrap());
    json!({
        "backend": "postgres", "writers": WRITERS, "seconds": (elapsed * 10.0).round() / 10.0,
        "transactions": txs, "events": events,
        "events_per_second": (events as f64 / elapsed).round(),
        "transactions_per_second": (txs as f64 / elapsed).round(),
        "consumer_seen": seen, "consumer_skipped": skipped,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn load_suite_v2() {
    let mut first_fetch_p95 = Vec::new();
    let mut runs = Vec::new();

    // SQLite + local blobs, one process.
    {
        let up = StubUpstream::start().await;
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("registry.toml");
        std::fs::write(
            &config,
            format!(
                "[server]\nlisten = \"127.0.0.1:0\"\n[data]\ndir = \"{}\"\n[telemetry]\nlog_format = \"text\"\n{TIMINGS}\n{STUB_SCANNER}",
                dir.path().join("data").display()
            ),
        )
        .unwrap();
        hand_to_nobody(dir.path());
        let one = Replica::spawn(
            "sqlite",
            &config,
            "serve,scheduler",
            &dir.path().join("log"),
        );
        let token = std::fs::read_to_string(dir.path().join("data/bootstrap-admin.token")).unwrap();
        let client = Reg::remote(&one.base, token.trim(), common::Backend::Sqlite);
        let (samples, r, _) = first_fetches(&client, &up, "s").await;
        first_fetch_p95.extend(p95_rows("sqlite+fs", &samples));
        runs.extend(r.into_iter().map(|mut v| {
            v["backend"] = json!("sqlite+fs");
            v
        }));
        drop(one);
        up.stop();
    }

    let mut report = json!({});
    let mut index_p95_ms = None;
    if let Some(c) = HaCluster::new("load").await {
        let up = StubUpstream::start().await;
        // r0 serves only (no scheduler, no scanner); r1 and r2 also hold
        // the scheduler role and an embedded scanner.
        let r0 = c.spawn("r0", "serve", TIMINGS, EXTERNAL_STUB_SCANNER);
        let r1 = c.spawn("r1", "serve,scheduler", TIMINGS, STUB_SCANNER);
        let r2 = c.spawn("r2", "serve,scheduler", TIMINGS, STUB_SCANNER);
        c.wait_holder(Duration::from_secs(10), |_| true).await;
        let (c0, c1, c2) = (c.client(&r0), c.client(&r1), c.client(&r2));

        // First fetches held on r0, decided elsewhere.
        let (samples, r, served_at) = first_fetches(&c0, &up, "h").await;
        first_fetch_p95.extend(p95_rows("postgres+s3 (3 replicas)", &samples));
        runs.extend(r.into_iter().map(|mut v| {
            v["backend"] = json!("postgres+s3 (3 replicas)");
            v
        }));
        // Cross-replica wake lag: the decision's commit to the bytes.
        let events = all_events(&c1).await;
        let mut lags = Vec::new();
        for e in events.iter().filter(|e| e["type"] == "decision.published") {
            if let Some(done) = e["package"].as_str().and_then(|p| served_at.get(p)) {
                lags.push(u64::try_from((done - at_ms(e["at"].as_str().unwrap())).max(0)).unwrap());
            }
        }
        assert!(!lags.is_empty());
        let wake = json!({ "samples": lags.len(), "p95_ms": p95(lags.clone()),
                           "max_ms": lags.iter().max(), "follow_interval_ms": FOLLOW_INTERVAL_MS });

        // Cached-index p95 while rescans run, once the first-fetch runs'
        // scans (the past-hold run leaves some behind) are done.
        let store = c.store().await;
        let drained = Instant::now();
        loop {
            let queued = store.queue_depth("scan").await.unwrap();
            let leased = store
                .list_jobs(
                    Some(registry_types::JobState::Leased),
                    Some("scan"),
                    None,
                    10,
                )
                .await
                .unwrap()
                .len();
            if queued == 0 && leased == 0 {
                break;
            }
            assert!(
                drained.elapsed() < Duration::from_secs(120),
                "scans never drained"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        c1.repo("hosted").await;
        let packages = 20;
        let mut digests = Vec::new();
        for p in 0..packages {
            let (_, d) = c1.publish("hosted", &format!("idx{p}"), "1.0").await;
            digests.push(d);
        }
        for p in 0..packages {
            c2.wait_json(&format!("/default/hosted/simple/idx{p}/"), |v| {
                v["files"].is_array()
            })
            .await;
        }
        let mut ob = Outbox::new();
        let per_digest = 15;
        for d in &digests {
            let digest: registry_types::Digest = d.parse().unwrap();
            for k in 0..per_digest {
                ob.jobs.push(registry_store::kinds::scan_job(
                    digest,
                    "stub",
                    "1",
                    &format!("rescan-{k}"),
                    registry_types::event::priority::RESCAN,
                    json!({ "digest": d, "media_type": registry_testkit::STUB_MEDIA_TYPE,
                            "facts": { "extra": { "scan_delay_ms": 40 } },
                            "adapter": "stub", "blob_url": null }),
                    60_000,
                ));
            }
        }
        let rescans = ob.jobs.len();
        store
            .write_outbox(ob, registry_types::time::now_ms())
            .await
            .unwrap();
        let queued_before = store.queue_depth("scan").await.unwrap();
        assert!(queued_before > 0, "rescans queued");
        let clients: Arc<Vec<(String, reqwest::Client)>> = Arc::new(
            [&c0, &c1, &c2]
                .iter()
                .map(|c| (c.base.clone(), c.http.clone()))
                .collect(),
        );
        let index_ms = Arc::new(std::sync::Mutex::new(Vec::new()));
        let started = Instant::now();
        let tasks: Vec<_> = (0..8)
            .map(|t| {
                let clients = clients.clone();
                let index_ms = index_ms.clone();
                tokio::spawn(async move {
                    for i in 0..75 {
                        let (base, http) = &clients[(t + i) % 3];
                        let path = format!("/default/hosted/simple/idx{}/", (t * 7 + i) % packages);
                        let t0 = Instant::now();
                        let r = http.get(format!("{base}{path}")).send().await.unwrap();
                        assert_eq!(r.status(), StatusCode::OK);
                        let _ = r.bytes().await.unwrap();
                        index_ms.lock().unwrap().push(ms(t0.elapsed()));
                    }
                })
            })
            .collect();
        for t in tasks {
            t.await.unwrap();
        }
        let wall = started.elapsed();
        let queued_after = store.queue_depth("scan").await.unwrap();
        let done = store
            .list_jobs(
                Some(registry_types::JobState::Done),
                Some("scan"),
                None,
                10_000,
            )
            .await
            .unwrap()
            .len();
        let index_samples = index_ms.lock().unwrap().clone();
        let index_p95 = p95(index_samples.clone());
        assert!(
            queued_after < queued_before,
            "rescans ran during the measurement ({queued_before} → {queued_after})"
        );
        let cached_index = json!({
            "backend": "postgres+s3 (3 replicas)", "requests": index_samples.len(),
            "p95_ms": index_p95, "max_ms": index_samples.iter().max(),
            "limit_ms": INDEX_P95_LIMIT_MS, "wall_ms": ms(wall),
            "rescans_enqueued": rescans, "rescans_queued_before": queued_before,
            "rescans_queued_after": queued_after, "scan_jobs_done": done,
        });

        // Event-commit throughput on Postgres (OQ-18).
        let throughput = event_throughput(&store).await;
        store.close().await;
        drop((r0, r1, r2));
        up.stop();
        report = json!({ "cached_index_during_rescans": cached_index,
                         "cross_replica_wake": wake, "event_commit": throughput });
        index_p95_ms = Some(index_p95);
    }

    // The report is written before any limit is asserted, so a failing run
    // still leaves it for CI to keep.
    report["first_fetch_p95"] = json!(first_fetch_p95);
    report["runs"] = json!(runs);
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("load-ha-report.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    eprintln!(
        "load suite v2: {}",
        serde_json::to_string_pretty(&report).unwrap()
    );
    if let Some(p95) = index_p95_ms {
        assert!(
            p95 <= INDEX_P95_LIMIT_MS,
            "cached-index p95 {p95} ms during rescans (limit {INDEX_P95_LIMIT_MS} ms)"
        );
    }
    // First-fetch p95 is reported per backend, type and outcome: SQLite
    // always, Postgres + S3 when the HA install ran.
    let mut backends = vec!["sqlite+fs"];
    if report.get("event_commit").is_some() {
        backends.push("postgres+s3 (3 replicas)");
    }
    for backend in backends {
        assert!(
            first_fetch_p95
                .iter()
                .any(|r| r["backend"] == backend && r["outcome"] == "served"),
            "{first_fetch_p95:?}"
        );
    }
}

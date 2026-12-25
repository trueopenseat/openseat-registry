//! Story 1.4 crit 3 and 4: an HA install of separate `serve` processes
//! over Postgres and S3 (see `common::replica`). Skipped without
//! `REGISTRY_TEST_POSTGRES_URL` and `REGISTRY_TEST_S3_ENDPOINT`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::replica::{HaCluster, Replica, uid_of};
use common::upstream::StubUpstream;
use common::{EXTERNAL_STUB_SCANNER, Reg, STUB_SCANNER};
use registry_store::{Fence, JobRepo, SnapshotRepo, StoreError};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Scheduler lease 3 s renewed every 500 ms; job leases 5 s so a killed
/// process's internal jobs come back quickly.
const TTL: Duration = Duration::from_secs(3);
const RENEW: Duration = Duration::from_millis(500);
const TIMINGS: &str = r#"
[jobs]
poll_interval = "50ms"
lease_ttl = "5s"
[scheduler]
lease_ttl = "3s"
renew_every = "500ms"
tick = "500ms"
[events]
follow_interval = "100ms"
"#;

fn file_path(repo: &str, name: &str, version: &str) -> String {
    format!("/default/{repo}/files/{name}/{version}/{name}-{version}.tar.gz")
}

/// Fetches a file until it is served (503 + Retry-After and 404 are retried),
/// within `within`, starting at `bases[first]` and moving to the next
/// replica when one does not answer, as a load balancer would.
async fn fetch_until_served(
    bases: &[String],
    first: usize,
    path: &str,
    within: Duration,
) -> Vec<u8> {
    let http = reqwest::Client::new();
    let started = Instant::now();
    let mut at = first;
    loop {
        match http
            .get(format!("{}{path}", bases[at % bases.len()]))
            .send()
            .await
        {
            Ok(r) if r.status() == StatusCode::OK => match r.bytes().await {
                Ok(b) => return b.to_vec(),
                Err(_) => at += 1,
            },
            // 503: still held or pending; 404: the proxy's upstream listing
            // is re-read at most every 2 s, so a just-added file can be
            // unknown for a moment.
            Ok(r)
                if r.status() == StatusCode::SERVICE_UNAVAILABLE
                    || r.status() == StatusCode::NOT_FOUND => {}
            Ok(r) => panic!("{path}: {}", r.status()),
            Err(_) => at += 1,
        }
        assert!(started.elapsed() < within, "{path} not served in time");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Every event of the install, read through `reg`.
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

fn count_by(
    events: &[Value],
    event_type: &str,
    key: impl Fn(&Value) -> String,
) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for e in events.iter().filter(|e| e["type"] == event_type) {
        *out.entry(key(e)).or_default() += 1;
    }
    out
}

/// Crit 3: three replicas with the scheduler role; the active scheduler
/// is killed mid-workload. Exactly one other process takes over within the
/// lease TTL (plus the standby's renew interval, which is when it looks), a
/// write carrying the old fencing number is refused, a paused ex-scheduler
/// that wakes up changes nothing, and no job completes twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crit3_one_scheduler_is_handed_over_safely() {
    let Some(c) = HaCluster::new("ha3").await else {
        return;
    };
    let up = StubUpstream::start().await;
    let mut replicas: Vec<Replica> = ["r0", "r1", "r2"]
        .iter()
        .map(|n| c.spawn(n, "serve,scheduler", TIMINGS, STUB_SCANNER))
        .collect();
    for r in &replicas {
        assert_ne!(
            uid_of(&r.pid().to_string()),
            Some(0),
            "{} runs as root",
            r.name
        );
    }
    let (first, fencing0, _) = c.wait_holder(Duration::from_secs(10), |_| true).await;
    let clients: Vec<Reg> = replicas.iter().map(|r| c.client(r)).collect();
    clients[0]
        .proxy("px", &up.url, json!({ "first_fetch": { "hold": "30s" } }))
        .await;
    // A workload in flight across the hand-over: first fetches through
    // every replica, each scan taking 800 ms.
    let n = 12;
    for i in 0..n {
        up.add_stub(&format!("p{i}"), "1.0", None, 800);
    }
    let bases: Vec<String> = replicas.iter().map(|r| r.base.clone()).collect();
    let mut fetches = Vec::new();
    for i in 0..n {
        let bases = bases.clone();
        fetches.push(tokio::spawn(async move {
            let name = format!("p{i}");
            fetch_until_served(
                &bases,
                i,
                &file_path("px", &name, "1.0"),
                Duration::from_secs(90),
            )
            .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Kill the active scheduler.
    let victim = replicas.iter().position(|r| r.name == first).unwrap();
    replicas[victim].kill();
    let killed_at = Instant::now();
    let killed_ms = registry_types::time::now_ms();
    let left = c.lease_row().await.unwrap();
    let (taken, _) = c.wait_lease(Duration::from_secs(30), |h| h != first).await;
    let took = killed_at.elapsed();
    let seen_ms = registry_types::time::now_ms();
    let (second, fencing1) = (taken.holder.clone(), taken.fencing);
    // The split says where the time went: a standby that asked late (its
    // loop, or no attempt that found the lease expired), or one that asked
    // in time and was seen late (the row, the commit, this test's read).
    assert!(
        took <= TTL + RENEW + Duration::from_millis(250),
        "takeover after {took:?} (lease TTL {TTL:?}, renew {RENEW:?}): the killed {first}'s lease \
         ({left:?}) expired {} ms after the kill; {second} asked for it {} ms after that expiry \
         ({taken:?}) and this test saw it {} ms after it was asked for{}",
        left.expires_at - killed_ms,
        taken.updated_at - left.expires_at,
        seen_ms - taken.updated_at,
        replicas
            .iter()
            .filter(|r| r.name != first)
            .map(|r| format!("\n--- {} (log tail)\n{}", r.name, r.log_tail(60)))
            .collect::<String>()
    );
    assert_eq!(fencing1, fencing0 + 1, "exactly one hand-over");
    // It stays with that one process.
    tokio::time::sleep(TTL).await;
    let (holder, fencing, _) = c.scheduler_lease().await.unwrap();
    assert_eq!((holder.as_str(), fencing), (second.as_str(), fencing1));

    // Writes carrying the old fencing number are refused and change nothing.
    let store = c.store().await;
    let now = registry_types::time::now_ms();
    let stale = Fence {
        lease: "scheduler",
        fencing: fencing0,
    };
    let backoff = |_: i64, _| 1_000;
    assert_eq!(
        store.reap_expired(now, &backoff, Some(stale)).await,
        Err(StoreError::FencedOut)
    );
    assert_eq!(
        store
            .close_snapshot_day("2001-01-01", 978_393_600_000, "scheduler", fencing0, now)
            .await,
        Err(StoreError::FencedOut),
        "a stale ex-scheduler cannot close a day (story 1.3 note)"
    );
    assert!(store.snapshot_day("2001-01-01").await.unwrap().is_none());

    // Every first fetch is served.
    for f in fetches {
        assert!(!f.await.unwrap().is_empty());
    }

    // A paused ex-scheduler: stop the current holder past its TTL, let the
    // third replica take over, then wake it. It must not write as the
    // scheduler again under its old number.
    let paused = replicas.iter().position(|r| r.name == second).unwrap();
    replicas[paused].signal("STOP");
    let (third, fencing2, _) = c
        .wait_holder(Duration::from_secs(30), |h| h != second)
        .await;
    assert_eq!(fencing2, fencing1 + 1);
    replicas[paused].signal("CONT");
    let woke = Instant::now();
    while woke.elapsed() < Duration::from_secs(3) {
        let (holder, fencing, _) = c.scheduler_lease().await.unwrap();
        assert_eq!(
            (holder.as_str(), fencing),
            (third.as_str(), fencing2),
            "the woken process took nothing"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let log = replicas[paused].log_text();
    assert!(
        log.contains("scheduler stopping its work"),
        "the woken ex-scheduler stood down: {log}"
    );

    // Every job ends. A scan's verdict commits before its job completes
    // (`lease.rs`, `scan_result`), and the verdict is what serves the file:
    // the replica killed or paused above may have stopped between the two.
    // Its job's lease then runs out, and the job is retried and finds the
    // verdict stored. The events are read after that retry, so a second
    // verdict or publication by it would be counted below.
    let deadline = Instant::now() + Duration::from_secs(60);
    for kind in ["proxy.fetch", "scan"] {
        loop {
            let jobs = store.list_jobs(None, Some(kind), None, 1000).await.unwrap();
            let open: Vec<_> = jobs
                .iter()
                .filter(|j| j.state != registry_types::JobState::Done)
                .collect();
            if open.is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{kind} jobs never ended: {open:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    // No job completed twice: one fetch, one verdict and one publication
    // per file, whatever replica or scheduler ran them.
    let reader = &clients[(victim + 1) % 3];
    let reader = if (victim + 1) % 3 == paused {
        &clients[(victim + 2) % 3]
    } else {
        reader
    };
    let events = all_events(reader).await;
    let staged = count_by(&events, "artifact.staged", |e| e["package"].to_string());
    let published = count_by(&events, "decision.published", |e| {
        e["subject"]["id"].to_string()
    });
    let verdicts = count_by(&events, "verdict.recorded", |e| e["digest"].to_string());
    assert_eq!(staged.len(), n, "{staged:?}");
    assert!(staged.values().all(|&k| k == 1), "{staged:?}");
    assert_eq!(published.len(), n, "{published:?}");
    assert!(published.values().all(|&k| k == 1), "{published:?}");
    assert_eq!(verdicts.len(), n, "{verdicts:?}");
    assert!(verdicts.values().all(|&k| k == 1), "{verdicts:?}");
    let jobs = store
        .list_jobs(None, Some("scan"), None, 1000)
        .await
        .unwrap();
    assert_eq!(jobs.len(), n);
    assert!(
        jobs.iter()
            .all(|j| j.state == registry_types::JobState::Done),
        "{jobs:?}"
    );
    let fetch_jobs = store
        .list_jobs(None, Some("proxy.fetch"), None, 1000)
        .await
        .unwrap();
    assert_eq!(fetch_jobs.len(), n);
    assert!(
        fetch_jobs
            .iter()
            .all(|j| j.state == registry_types::JobState::Done)
    );
    store.close().await;
    up.stop();
}

/// Crit 4: a first fetch held on replica A (serve role only, no adapter)
/// wakes and streams once replica B (scheduler and the embedded scanner)
/// records the publishing decision, and the package index of every
/// replica lists the new version without a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crit4_replicas_stay_consistent() {
    let Some(c) = HaCluster::new("ha4").await else {
        return;
    };
    let up = StubUpstream::start().await;
    let a = c.spawn("ra", "serve", TIMINGS, EXTERNAL_STUB_SCANNER);
    let b = c.spawn("rb", "serve,scheduler", TIMINGS, STUB_SCANNER);
    let cc = c.spawn("rc", "serve", TIMINGS, EXTERNAL_STUB_SCANNER);
    let (holder, _, _) = c.wait_holder(Duration::from_secs(10), |_| true).await;
    assert_eq!(holder, "rb", "only B has the scheduler role");
    let (ra, rb, rc) = (c.client(&a), c.client(&b), c.client(&cc));
    ra.proxy(
        "px",
        &up.url,
        json!({ "first_fetch": { "hold": "30s" }, "proxy": { "index_mode": "scanned_only" } }),
    )
    .await;
    let index = "/default/px/simple/pkg/";
    up.add_stub("pkg", "1.0", None, 1500);
    // (Reading the package index first would pre-scan the file: the
    // fetch below is the first request for it.)
    let t0 = Instant::now();
    let held = ra.get(&file_path("px", "pkg", "1.0")).await;
    let waited = t0.elapsed();
    assert_eq!(held.status, StatusCode::OK, "{:?}", held.json());
    assert!(
        waited >= Duration::from_millis(1400),
        "held across the scan ({waited:?})"
    );
    assert_eq!(
        registry_testkit::stub_archive("pkg", "1.0", None, Some(1500)),
        held.body
    );
    // The decision was recorded by B: A runs no scanner and no scheduler.
    let events = all_events(&ra).await;
    assert!(events.iter().any(|e| e["type"] == "decision.published"));

    // Every replica serves the rendered index with the version, and the
    // same ETag, without a restart; a second version shows up everywhere.
    let mut etags = Vec::new();
    for r in [&ra, &rb, &rc] {
        let v = r
            .wait_json(index, |v| {
                v["files"].as_array().is_some_and(|f| f.len() == 1)
            })
            .await;
        assert_eq!(v["files"][0]["version"], "1.0");
        etags.push(r.get(index).await.header("etag").unwrap().to_owned());
    }
    assert!(etags.windows(2).all(|w| w[0] == w[1]), "{etags:?}");
    up.add_stub("pkg", "2.0", None, 0);
    fetch_until_served(
        std::slice::from_ref(&rc.base),
        0,
        &file_path("px", "pkg", "2.0"),
        Duration::from_secs(30),
    )
    .await;
    for r in [&ra, &rb, &rc] {
        let v = r
            .wait_json(index, |v| {
                v["files"].as_array().is_some_and(|f| f.len() == 2)
            })
            .await;
        assert_eq!(v["files"][1]["version"], "2.0", "{v}");
        let etag = r.get(index).await.header("etag").unwrap().to_owned();
        assert_ne!(etag, etags[0], "a new document");
        let r304 = r.get_with(index, &[("if-none-match", &etag)]).await;
        assert_eq!(r304.status, StatusCode::NOT_MODIFIED);
    }
    drop((a, b, cc));
    up.stop();
}

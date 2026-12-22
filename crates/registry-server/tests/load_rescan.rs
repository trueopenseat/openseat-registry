//! The rescan load run (story 3.3 crit 3; E03 R9, R13, AD-62; counter
//! metric "cached-index p95 ≤ 100 ms during rescans"): 1,000 published
//! digests, the embedded `osv` adapter's data epoch advancing, and
//! `rescan.fanout` enqueueing rescans at rescan priority under
//! `rescan.max_rate`. Reports how fast rescans started, the first fetch
//! that arrived meanwhile, and the cached-index p95 while they ran, to
//! `<CARGO_TARGET_TMPDIR>/conformance/load-rescan-report.json`; checks the
//! E03 instruments (`registry.quarantine.released_clean`,
//! `registry.quarantine.false_rate`, `registry.scan.exec.duration`). Its
//! own test binary: it installs the process-wide meter provider. SQLite.

#![cfg(feature = "test-fixtures")]

mod common;

use common::upstream::StubUpstream;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use registry_store::{JobRepo, LifecycleRepo, RepositoryRepo, TrustRepo};
use registry_types::DecisionState;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const FILES: usize = 1000;
/// Rescans started per minute: 1,000 take about ten seconds.
const MAX_RATE: i64 = 6000;
const STUB: &str = "application/vnd.openseat.stub.archive";

fn entry(id: &str, name: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": id,
        "affected": [{ "package": { "ecosystem": "OpenSeat-Stub", "name": name },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }]
    }))
    .unwrap()
}

/// A percentile (nearest rank) of some durations, in ms.
fn pct(mut ms: Vec<u64>, p: usize) -> u64 {
    ms.sort_unstable();
    let rank = (ms.len() * p).div_ceil(100).max(1);
    ms[rank - 1]
}

/// The sum of a counter's points, or of a histogram's counts.
fn total(exporter: &InMemoryMetricExporter, name: &str) -> (u64, Option<f64>) {
    let mut sum = 0;
    let mut gauge = None;
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() != name {
                    continue;
                }
                match m.data() {
                    AggregatedMetrics::U64(MetricData::Sum(s)) => {
                        sum = s.data_points().map(|p| p.value()).sum();
                    }
                    AggregatedMetrics::F64(MetricData::Histogram(h)) => {
                        sum = h.data_points().map(|p| p.count()).sum();
                    }
                    AggregatedMetrics::F64(MetricData::Gauge(g)) => {
                        gauge = g.data_points().map(|p| p.value()).last();
                    }
                    _ => {}
                }
            }
        }
    }
    (sum, gauge)
}

/// Every scan job, page by page.
async fn scan_jobs(store: &registry_store::SqlStore) -> Vec<registry_store::Job> {
    let mut out = Vec::new();
    let mut after = None;
    loop {
        let page = store
            .list_jobs(None, Some("scan"), after, 1000)
            .await
            .unwrap();
        let Some(last) = page.last() else { return out };
        after = Some(last.id);
        out.extend(page);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn rescans_follow_the_epoch_within_the_rate_and_never_slow_first_fetches() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("osv-db");
    std::fs::create_dir_all(&db).unwrap();
    std::fs::write(
        db.join("MAL-2026-1000.json"),
        entry("MAL-2026-1000", "nobody"),
    )
    .unwrap();
    let scanners = format!(
        "[scanners.osv]\nrequired = true\nmedia_types = [\"{STUB}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\n[scanners.osv.settings.ecosystems]\ngeneric = \"OpenSeat-Stub\"\n",
        db.display()
    );
    let one_tick = common::TIMINGS.replace("tick = \"500ms\"", "tick = \"1h\"");
    assert_ne!(one_tick, common::TIMINGS, "the shared tick changed");
    let text = format!(
        "{}\n[first_fetch]\nretry_after = \"1s\"\n[rescan]\nmax_rate = {MAX_RATE}\npage_size = 250\n",
        common::config_text_timed(
            common::Backend::Sqlite,
            dir.path(),
            &scanners,
            // One scheduler tick, at start: its sweeps would otherwise race
            // the check below that a request never sets the 30-day gauge
            // (a sweep every 3 s at the shared 500 ms tick). The test runs
            // housekeeping itself when it needs it.
            &one_tick,
        )
        .await
    );
    let reg = Arc::new(common::start_text(common::Backend::Sqlite, dir, &text).await);
    reg.repo("apps").await;

    // 1,000 published digests.
    let sem = Arc::new(tokio::sync::Semaphore::new(4));
    let tasks: Vec<_> = (0..FILES)
        .map(|i| {
            let (reg, sem) = (reg.clone(), sem.clone());
            tokio::spawn(async move {
                let _p = sem.acquire_owned().await.unwrap();
                let name = format!("p{i}");
                let r = reg
                    .upload(
                        "apps",
                        &name,
                        "1.0",
                        registry_testkit::stub_archive(&name, "1.0", None, None),
                    )
                    .await;
                assert_eq!(r.status.as_u16(), 201, "{}", r.json());
            })
        })
        .collect();
    for t in tasks {
        t.await.unwrap();
    }
    let state = reg.state();
    let org = registry_store::OrgRepo::org_by_name(&state.store, "default")
        .await
        .unwrap()
        .unwrap();
    let repo = state
        .store
        .repository_by_name(org.id, "apps")
        .await
        .unwrap()
        .unwrap();
    let published = || async {
        let mut n = 0;
        let mut after = None;
        loop {
            let page = state
                .store
                .list_decisions(repo.id, None, Some(DecisionState::Published), after, 500)
                .await
                .unwrap();
            let Some(last) = page.last() else { return n };
            after = Some(last.id);
            n += page.len();
        }
    };
    let t = Instant::now();
    while published().await < FILES {
        assert!(
            t.elapsed() < Duration::from_secs(300),
            "the uploads never published"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    reg.settle().await;
    let up = StubUpstream::start().await;
    up.add_stub("fresh", "1.0", None, 0);
    reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "30s" } }))
        .await;

    // The data epoch advances: a new entry, read now.
    let before = state.store.scanner_state("osv").await.unwrap().unwrap();
    std::fs::write(
        db.join("MAL-2026-1001.json"),
        entry("MAL-2026-1001", "nobody-else"),
    )
    .unwrap();
    let adapters = state.embedded_osv.lock().unwrap().clone();
    for a in adapters {
        tokio::task::spawn_blocking(move || a.refresh())
            .await
            .unwrap()
            .unwrap();
    }
    let t = Instant::now();
    let after = loop {
        let now = state.store.scanner_state("osv").await.unwrap().unwrap();
        if now.db_epoch != before.db_epoch {
            break now;
        }
        assert!(
            t.elapsed() < Duration::from_secs(30),
            "the epoch was never announced"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let runs = state.store.rescan_runs(10).await.unwrap();
    let run = runs
        .iter()
        .find(|r| r.db_epoch == after.db_epoch)
        .cloned()
        .expect("a rescan run for the new epoch");

    // While rescans run: cached index reads, and one first fetch.
    let mut index_ms = Vec::new();
    let mut first_fetch = None;
    let mut pending_at_first_fetch = 0;
    let rescans_done = || async {
        let mut done = 0;
        let jobs = scan_jobs(&state.store).await;
        let mine: Vec<_> = jobs
            .iter()
            .filter(|j| {
                j.payload["cause"] == "rescan" && j.payload["db_epoch"] == after.db_epoch.as_str()
            })
            .collect();
        for j in &mine {
            if j.state == registry_types::JobState::Done {
                done += 1;
            }
        }
        (mine.len(), done)
    };
    let t0 = Instant::now();
    let mut i = 0usize;
    loop {
        let path = format!("/default/apps/simple/p{}/", (i * 7919) % FILES);
        let s = Instant::now();
        let r = reg.get(&path).await;
        index_ms.push(u64::try_from(s.elapsed().as_millis()).unwrap());
        assert_eq!(r.status.as_u16(), 200, "{path}");
        i += 1;
        if first_fetch.is_none() && t0.elapsed() > Duration::from_secs(1) {
            let s = Instant::now();
            let r = reg
                .get("/default/px/files/fresh/1.0/fresh-1.0.tar.gz")
                .await;
            assert_eq!(
                r.status.as_u16(),
                200,
                "{}",
                String::from_utf8_lossy(&r.body)
            );
            first_fetch = Some(u64::try_from(s.elapsed().as_millis()).unwrap());
            let (all, done) = rescans_done().await;
            pending_at_first_fetch = FILES.max(all) - done;
        }
        if i.is_multiple_of(50) {
            let (all, done) = rescans_done().await;
            if all >= FILES && done >= FILES {
                break;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(120),
                "rescans never finished: {done}/{all}"
            );
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let elapsed = t0.elapsed();

    // How fast they started: rescan verdicts of the new epoch over time.
    let mut verdict_at = Vec::new();
    for j in scan_jobs(&state.store).await.iter().filter(|j| {
        j.payload["cause"] == "rescan" && j.payload["db_epoch"] == after.db_epoch.as_str()
    }) {
        verdict_at.push(j.not_before);
    }
    verdict_at.sort_unstable();
    let span_ms = verdict_at.last().unwrap() - verdict_at.first().unwrap();
    let mut verdicts_after = Vec::new();
    let mut digests = Vec::new();
    let mut a2 = None;
    loop {
        let page = state
            .store
            .list_decisions(repo.id, None, None, a2, 500)
            .await
            .unwrap();
        let Some(last) = page.last() else { break };
        a2 = Some(last.id);
        for d in &page {
            digests.push(
                state
                    .store
                    .artifact(d.artifact_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .digest,
            );
        }
    }
    for d in &digests {
        for v in state.store.verdicts_for_digest(*d).await.unwrap() {
            if v.db_epoch == after.db_epoch {
                verdicts_after.push(v.created_at - run.created_at);
            }
        }
    }
    verdicts_after.sort_unstable();
    // At most `rate` per second after the run started, with one page of
    // slack for jobs the first fan-out made due at once.
    let per_sec = MAX_RATE / 60;
    let in_first_two = verdicts_after.iter().filter(|ms| **ms < 2000).count();
    let p95 = pct(index_ms.clone(), 95);
    let doc = json!({
        "files": FILES,
        "max_rate_per_min": MAX_RATE,
        "rescans": verdicts_after.len(),
        "not_before_span_ms": span_ms,
        "rescan_verdicts_in_first_2s": in_first_two,
        "rescans_ms": elapsed.as_millis() as u64,
        "first_fetch_ms": first_fetch,
        "rescans_pending_at_first_fetch": pending_at_first_fetch,
        "cached_index_reads": index_ms.len(),
        "cached_index_p95_ms": p95,
    });
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("load-rescan-report.json"),
        serde_json::to_vec_pretty(&doc).unwrap(),
    )
    .unwrap();
    eprintln!(
        "rescan load run: {}",
        serde_json::to_string_pretty(&doc).unwrap()
    );

    assert_eq!(
        verdicts_after.len(),
        FILES,
        "every digest was rescanned: {doc}"
    );
    // No faster than the rate: the last may start no sooner than
    // (n-1) / rate after the run (the first ones start when the fan-out
    // ran, at once if it ran late).
    let min_span = i64::try_from(FILES - 1).unwrap() * 60_000 / MAX_RATE;
    assert!(
        *verdict_at.last().unwrap() >= run.created_at + min_span,
        "{doc}"
    );
    assert!(
        in_first_two <= usize::try_from(2 * per_sec + per_sec).unwrap(),
        "{doc}"
    );
    // ...and in every second of the run, not only the first two (review
    // G4): verdicts in any 1 s window, with the same slack.
    let busiest = verdicts_after
        .iter()
        .enumerate()
        .map(|(i, t)| {
            verdicts_after[i..]
                .iter()
                .take_while(|u| **u < t + 1000)
                .count()
        })
        .max()
        .unwrap_or(0);
    assert!(
        busiest <= usize::try_from(2 * per_sec).unwrap(),
        "{busiest} rescans in one second: {doc}"
    );
    // A first fetch arriving meanwhile overtook every queued rescan: it
    // was scanned while hundreds still waited.
    assert!(pending_at_first_fetch > FILES / 4, "{doc}");
    assert!(first_fetch.unwrap() < 5000, "{doc}");
    // The counter-metric: cached-index p95 ≤ 100 ms while rescans ran.
    assert!(p95 <= 100, "{doc}");

    // Instruments: a policy quarantine released by a newer verdict, the
    // false-quarantine rate, and scan execution times.
    let lc = state.lifecycle().clone();
    let d0 = digests[0];
    let v = |epoch: &str, verdict: &str, findings: Value| registry_lifecycle::NewVerdict {
        digest: d0,
        adapter: "osv".into(),
        adapter_version: "x".into(),
        db_epoch: epoch.into(),
        status: "completed".into(),
        verdict: verdict.into(),
        envelope: json!({ "findings": findings }),
    };
    // Verdicts count at the epoch announced (story 3.3 review F1): the
    // adapter announces each before it answers at it.
    let admin = registry_types::Principal::bootstrap_admin();
    lc.announce(&admin, "osv", "x", "fq-1").await.unwrap();
    lc.record_verdict(
        None,
        v(
            "fq-1",
            "malicious",
            json!([{ "id": "MAL-FQ", "kind": "malware", "severity": "critical" }]),
        ),
    )
    .await
    .unwrap();
    lc.announce(&admin, "osv", "x", "fq-2").await.unwrap();
    lc.record_verdict(None, v("fq-2", "clean", json!([])))
        .await
        .unwrap();
    let stats = reg.admin_get("/api/v1/stats/quarantine").await.json();
    assert_eq!(stats["released_clean"], 1, "{stats}");
    // The 30-day gauge is the housekeeping sweep's: a request (for any
    // window) never sets it (story 3.3 review F37).
    let _ = reg.admin_get("/api/v1/stats/quarantine?window=1d").await;
    provider.force_flush().unwrap();
    let (_, by_request) = total(&exporter, openseat_telemetry::names::QUARANTINE_FALSE_RATE);
    assert_ne!(by_request, Some(1.0), "set by a request");
    registry_server::scheduler::housekeeping(&state, true)
        .await
        .unwrap();
    provider.force_flush().unwrap();
    let (released, _) = total(
        &exporter,
        openseat_telemetry::names::QUARANTINE_RELEASED_CLEAN,
    );
    assert_eq!(released, 1);
    let (_, rate) = total(&exporter, openseat_telemetry::names::QUARANTINE_FALSE_RATE);
    assert_eq!(rate, Some(1.0));
    // OKR-4 at serve time (review G11): a serve_then_scan download counts
    // one fail-open download; the verdict-backed first fetch above none.
    up.add_stub("streamed", "1.0", None, 0);
    reg.proxy(
        "streams",
        &up.url,
        json!({ "first_fetch": { "serve_then_scan": true } }),
    )
    .await;
    let r = reg
        .get("/default/streams/files/streamed/1.0/streamed-1.0.tar.gz")
        .await;
    assert_eq!(
        r.status.as_u16(),
        200,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    provider.force_flush().unwrap();
    let (unbacked, _) = total(
        &exporter,
        openseat_telemetry::names::GATE_UNBACKED_DOWNLOADS,
    );
    assert_eq!(unbacked, 1, "one fail-open download");
    let (executed, _) = total(&exporter, openseat_telemetry::names::SCAN_EXEC_DURATION);
    assert!(
        executed >= FILES as u64,
        "{executed} scan executions measured"
    );
    up.stop();
    let reg = Arc::try_unwrap(reg).ok().unwrap();
    reg.stop().await;
}

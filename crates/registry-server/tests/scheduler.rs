//! Story 1.4 (code review): the scheduler tick's housekeeping and its
//! fence, through a running registry. The dead-scan sweep quarantines what
//! a crash between `job.dead` and its quarantine left waiting (1.2 note,
//! INV-6); the staging sweep removes staging older than
//! `blobs.staging_ttl` and keeps younger staging; a scheduler whose lease
//! has passed to a newer holder reaps nothing and stands down (AD-40), and
//! does no housekeeping (AD-40 as amended 2026-12-02, review F5). On
//! SQLite and Postgres (`REGISTRY_TEST_POSTGRES_URL`).

#![cfg(feature = "test-fixtures")]

mod common;

use common::{EXTERNAL_STUB_SCANNER, Reg, backends, config_text_timed, start_external};
use registry_store::{JobRepo, LeaseQuery, LeaseRepo, LifecycleRepo, Outbox};
use registry_types::JobState;
use registry_types::time::{Clock, OffsetClock, now_ms};
use reqwest::StatusCode;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};

/// A 200 ms tick, so housekeeping (every 6th tick) runs every 1.2 s.
const TIMINGS: &str = r#"
[jobs]
poll_interval = "50ms"
[scheduler]
renew_every = "200ms"
tick = "200ms"
"#;

async fn eventually(within: Duration, what: &str, mut check: impl AsyncFnMut() -> bool) {
    let started = Instant::now();
    while !check().await {
        assert!(started.elapsed() < within, "{what} within {within:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A scan job that went `dead` without the quarantine that follows it (the
/// store's `fail_job`, not the lease API, so `after_dead` never runs): the
/// scheduler's sweep quarantines the file it left in `scanning`.
#[tokio::test(flavor = "multi_thread")]
async fn the_dead_scan_sweep_quarantines_what_still_waits() {
    for b in backends() {
        let reg = start_external(b, TIMINGS).await;
        reg.repo("stubs").await;
        let up = reg
            .upload(
                "stubs",
                "crashed",
                "1.0",
                registry_testkit::stub_archive("crashed", "1.0", None, None),
            )
            .await;
        assert_eq!(up.status, StatusCode::CREATED, "{}", up.json());
        let decision = up.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&decision, "scanning").await;
        let store = reg.state().store.clone();
        let q = LeaseQuery {
            kinds: vec!["scan".to_owned()],
            capabilities: vec!["adapter:stub".to_owned()],
            max: 1,
            holder: "crashing-worker".to_owned(),
            ttl: 60_000,
            pools: None,
        };
        let mut died = false;
        for _ in 0..20 {
            let Some(job) = store.lease_jobs(&q, now_ms()).await.unwrap().pop() else {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            };
            let after = store
                .fail_job(job.id, job.fencing, "worker crashed", 0, now_ms())
                .await
                .unwrap();
            if after.state == JobState::Dead {
                died = true;
                break;
            }
        }
        assert!(died, "the scan job went dead");
        let started = Instant::now();
        let d = loop {
            let d = reg.decision(&decision).await;
            if d["state"] == "quarantined" {
                break d;
            }
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "the sweep never quarantined it: {d}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(d["reason"], "lifecycle.scanner_unavailable", "{d}");
        reg.stop().await;
    }
}

fn set_mtime(path: &std::path::Path, at: SystemTime) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(at)
        .unwrap();
}

/// Staging older than `blobs.staging_ttl` (default 24h) is deleted by the
/// running scheduler, a finished staging object and a multipart part
/// alike; younger staging (an upload in flight) is kept.
#[tokio::test(flavor = "multi_thread")]
async fn the_staging_sweep_removes_only_old_staging() {
    for b in backends() {
        let reg = start_external(b, TIMINGS).await;
        let staging = reg.blob_dir().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let day_ago = SystemTime::now() - Duration::from_secs(25 * 3600);
        let old = staging.join("01a00000-0000-7000-8000-00000000000a");
        let old_part = staging.join("01a00000-0000-7000-8000-00000000000b#1");
        let young = staging.join("01a00000-0000-7000-8000-00000000000c");
        let young_part = staging.join("01a00000-0000-7000-8000-00000000000d#1");
        for p in [&old, &old_part, &young, &young_part] {
            std::fs::write(p, b"staged bytes").unwrap();
        }
        set_mtime(&old, day_ago);
        set_mtime(&old_part, day_ago);
        eventually(Duration::from_secs(10), "old staging removed", async || {
            !old.exists() && !old_part.exists()
        })
        .await;
        // Another sweep or two later, the young staging is still there.
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        assert!(young.exists() && young_part.exists(), "young staging kept");
        reg.stop().await;
    }
}

/// AD-40: a scheduler whose lease another holder now has (it was paused
/// past its TTL) changes nothing on its next tick and stands down. The
/// renew interval is an hour, so only the fenced tick can stand it down.
#[tokio::test(flavor = "multi_thread")]
async fn a_deposed_scheduler_reaps_nothing_and_stands_down() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let timings = r#"
[jobs]
poll_interval = "50ms"
[scheduler]
lease_ttl = "2h"
renew_every = "1h"
tick = "200ms"
"#;
        let text = config_text_timed(b, dir.path(), EXTERNAL_STUB_SCANNER, timings).await;
        let t0 = now_ms();
        let clock = Arc::new(OffsetClock::at(t0));
        let reg: Reg = common::start_text_clocked(
            b,
            dir,
            &text,
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await;
        let state = reg.state();
        eventually(Duration::from_secs(5), "the scheduler active", async || {
            state.scheduler_active.load(Ordering::SeqCst)
        })
        .await;
        let store = state.store.clone();
        let (holder, fencing) = {
            let mine = state.scheduler_fencing.load(Ordering::SeqCst);
            (state.instance.clone(), mine)
        };

        // A worker's job whose lease runs out an hour from now.
        let digest = registry_blob::digest_of(b"deposed");
        let mut ob = Outbox::new();
        ob.jobs.push(registry_store::kinds::scan_job(
            digest,
            "elsewhere",
            "1",
            "0",
            registry_types::event::priority::RESCAN,
            json!({ "digest": digest.to_string() }),
            60_000,
        ));
        store.write_outbox(ob, clock.now()).await.unwrap();
        let q = LeaseQuery {
            kinds: vec!["scan".to_owned()],
            capabilities: vec!["adapter:elsewhere".to_owned()],
            max: 1,
            holder: "worker".to_owned(),
            ttl: 3_600_000,
            pools: None,
        };
        let job = store
            .lease_jobs(&q, clock.now())
            .await
            .unwrap()
            .pop()
            .unwrap();

        // Three hours on: the scheduler's lease (2h) and the job's (1h)
        // have both run out, and another process holds the scheduler lease.
        clock.set(t0 + 3 * 3_600_000);
        let newer = store
            .acquire_lease("scheduler", "newer", 7_200_000, clock.now())
            .await
            .unwrap()
            .expect("the newer holder takes the expired lease");
        assert_eq!(newer.fencing, fencing + 1);
        eventually(
            Duration::from_secs(5),
            "the deposed scheduler stood down",
            async || !state.scheduler_active.load(Ordering::SeqCst),
        )
        .await;
        // Its ticks reaped nothing: the expired job lease is as it was.
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        let after = store.job(job.id).await.unwrap().unwrap();
        assert_eq!(after.state, JobState::Leased, "{after:?}");
        assert_eq!((after.attempts, after.fencing), (job.attempts, job.fencing));
        let lease = store
            .acquire_lease("scheduler", "newer", 7_200_000, clock.now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lease.fencing, newer.fencing, "the newer holder kept it");
        assert_ne!(holder, "newer");
        reg.stop().await;
    }
}

/// AD-40 as amended 2026-12-02 (story 1.4 review F5): housekeeping is
/// unfenced but checks the scheduler fence once first. While the fence
/// holds it sweeps old staging; once another process holds the scheduler
/// lease it sweeps nothing and reports the scheduler fenced out. A
/// starting scheduler ticks once (housekeeping and its staging sweep
/// included) right after it wins the election, then every hour here: the
/// test waits for that first tick to finish, so only the direct calls
/// below run housekeeping.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_scheduler_skips_housekeeping() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let timings = r#"
[jobs]
poll_interval = "50ms"
[scheduler]
lease_ttl = "2h"
renew_every = "1h"
tick = "1h"
"#;
        let text = config_text_timed(b, dir.path(), EXTERNAL_STUB_SCANNER, timings).await;
        let t0 = now_ms();
        let clock = Arc::new(OffsetClock::at(t0));
        let reg: Reg = common::start_text_clocked(
            b,
            dir,
            &text,
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await;
        let state = reg.state();
        eventually(
            Duration::from_secs(5),
            "the scheduler active, its first tick done",
            async || {
                state.scheduler_active.load(Ordering::SeqCst)
                    && state.scheduler_ticks.load(Ordering::SeqCst) >= 1
            },
        )
        .await;
        let fencing = state.scheduler_fencing.load(Ordering::SeqCst);
        let staging = reg.blob_dir().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let day_ago = SystemTime::now() - Duration::from_secs(25 * 3600);

        // The fence holds: housekeeping sweeps old staging.
        let swept = staging.join("01a00000-0000-7000-8000-0000000000f1");
        std::fs::write(&swept, b"staged bytes").unwrap();
        set_mtime(&swept, day_ago);
        assert_eq!(
            registry_server::scheduler::housekeeping(&state, true).await,
            Ok(())
        );
        assert!(!swept.exists(), "the current scheduler swept old staging");

        // Three hours on another process holds the scheduler lease.
        let kept = staging.join("01a00000-0000-7000-8000-0000000000f2");
        std::fs::write(&kept, b"staged bytes").unwrap();
        set_mtime(&kept, day_ago);
        clock.set(t0 + 3 * 3_600_000);
        let newer = state
            .store
            .acquire_lease("scheduler", "newer", 7_200_000, clock.now())
            .await
            .unwrap()
            .expect("the newer holder takes the expired lease");
        assert_eq!(newer.fencing, fencing + 1);
        assert_eq!(
            registry_server::scheduler::housekeeping(&state, true).await,
            Err(registry_server::scheduler::FencedOut)
        );
        assert!(kept.exists(), "the stale scheduler swept nothing");
        assert_eq!(
            state.scheduler_ticks.load(Ordering::SeqCst),
            1,
            "no background tick ran during the test"
        );
        reg.stop().await;
    }
}

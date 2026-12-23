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
            cap: None,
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
            cap: None,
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

/// A scheduler that stands down while one of its workers is leasing never
/// strands the job that lease takes. The render worker's lease commit is
/// held at COMMIT (a deferred trigger waiting on an advisory lock the test
/// holds) while the scheduler is fenced out; then the commit goes through.
/// The worker runs the job it leased. Dropped instead, the job stayed
/// leased to a worker that no longer runs for `jobs.lease_ttl` (60 s), and
/// every re-render enqueued meanwhile only re-armed it: the index froze
/// (CI: virtual_snapshots::crit6, whose clock jump fences the scheduler out
/// while renders are being leased). Postgres only: SQLite cannot hold a
/// commit.
#[tokio::test(flavor = "multi_thread")]
async fn a_stand_down_never_strands_the_lease_in_flight() {
    use registry_store::{OrgRepo, RepositoryRepo};
    use sqlx::Row;
    if common::postgres_url().is_none() {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: Postgres run skipped");
        return;
    }
    let timings = r#"
[jobs]
poll_interval = "50ms"
[scheduler]
lease_ttl = "2h"
renew_every = "1h"
tick = "200ms"
"#;
    let reg = start_external(common::Backend::Postgres, timings).await;
    reg.repo("h").await;
    let state = reg.state();
    eventually(Duration::from_secs(5), "the scheduler active", async || {
        state.scheduler_active.load(Ordering::SeqCst)
    })
    .await;
    let store = state.store.clone();
    let org = store.org_by_name("default").await.unwrap().unwrap();
    let repo = store
        .repository_by_name(org.id, "h")
        .await
        .unwrap()
        .unwrap();
    let render = registry_store::kinds::render_job(repo.id, Some("pkg"));
    // The registry's own renders are done: only the one below is leased.
    eventually(Duration::from_secs(5), "no render pending", async || {
        store
            .list_jobs(None, Some("index.render"), None, 100)
            .await
            .unwrap()
            .iter()
            .all(|j| j.state == JobState::Done)
    })
    .await;

    // Taking a render lease waits at COMMIT while the test holds `key`.
    let key = now_ms() % 1_000_000_000 + 1;
    let mut gate = common::writable_db(&reg).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION render_lease_gate() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN PERFORM pg_advisory_xact_lock_shared({key}); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER render_lease_gate AFTER UPDATE ON jobs
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
            WHEN (NEW.kind = 'index.render' AND NEW.state = 'leased' AND OLD.state <> 'leased')
            EXECUTE FUNCTION render_lease_gate();
         SELECT pg_advisory_lock({key});"
    )))
    .execute(&mut gate)
    .await
    .unwrap();
    let mut ob = Outbox::new();
    ob.job(render.clone());
    store.write_outbox(ob, now_ms()).await.unwrap();
    state.jobs.notify_enqueued();
    let mut probe = common::writable_db(&reg).await;
    eventually(Duration::from_secs(5), "a lease commit held", async || {
        sqlx::query(
            "SELECT COUNT(*) AS n FROM pg_locks
             WHERE locktype = 'advisory' AND NOT granted AND objid::bigint = $1",
        )
        .bind(key)
        .fetch_one(&mut probe)
        .await
        .unwrap()
        .get::<i64, _>("n")
            == 1
    })
    .await;

    // Another process takes the scheduler lease: the next tick is fenced
    // out and stands this one down, its workers with it.
    sqlx::query(
        "UPDATE leases SET holder = 'newer', fencing = fencing + 1, revision = revision + 1
         WHERE name = 'scheduler'",
    )
    .execute(&mut probe)
    .await
    .unwrap();
    // Stood down, or waiting for the worker that holds the lease call.
    let started = Instant::now();
    while state.scheduler_active.load(Ordering::SeqCst)
        && started.elapsed() < Duration::from_secs(2)
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The commit goes through: the job is leased to that worker, which
    // runs it, though its scheduler stood down meanwhile.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SELECT pg_advisory_unlock({key})"
    )))
    .execute(&mut gate)
    .await
    .unwrap();
    let started = Instant::now();
    let job = loop {
        let job = store
            .job_by_key("index.render", &render.idempotency_key)
            .await
            .unwrap()
            .unwrap();
        if job.state == JobState::Done || started.elapsed() > Duration::from_secs(5) {
            break job;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(
        job.state,
        JobState::Done,
        "the leased job was run, not stranded with its lease: {job:?}"
    );
    assert!(
        !state.scheduler_active.load(Ordering::SeqCst),
        "the scheduler stood down"
    );
    drop((gate, probe));
    reg.stop().await;
}

/// Story 7.1 code review F16: a proxy's sync counts as queued only once
/// its job was written, so a failed write leaves it due at the next tick
/// instead of a whole cadence later.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_sync_stays_due_until_it_is_queued() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let timings = "[jobs]\npoll_interval = \"50ms\"\n[scheduler]\nlease_ttl = \"2h\"\nrenew_every = \"1h\"\ntick = \"1h\"\n";
        let text = config_text_timed(b, dir.path(), EXTERNAL_STUB_SCANNER, timings).await;
        let reg: Reg = common::start_text(b, dir, &text).await;
        let state = reg.state();
        eventually(Duration::from_secs(5), "the first tick done", async || {
            state.scheduler_ticks.load(Ordering::SeqCst) >= 1
        })
        .await;
        reg.repo("stubs").await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "px", "kind": "proxy", "repo_type": "stub",
                        "config": { "upstream": { "url": "http://127.0.0.1:9/up" },
                                    "proxy": { "sync": "1h" } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let id: registry_types::id::RepoId = r.json()["id"].as_str().unwrap().parse().unwrap();
        let due = async || {
            state
                .repos
                .due_syncs()
                .await
                .unwrap()
                .iter()
                .filter(|(r, _)| *r == id)
                .count()
        };
        assert_eq!(due().await, 1);
        assert_eq!(due().await, 1, "listed, not queued: still due");
        state.repos.syncs_queued(&[id]);
        assert_eq!(due().await, 0, "queued: due again a cadence later");
        reg.stop().await;
    }
}

/// Story 6.3 review F426: the build sweeps run off the scheduler's loop.
/// A pass slowed past several ticks (the test fixture's delay) leaves the
/// loop ticking (and renewing the lease) meanwhile, the passes due while
/// it runs are skipped, and it finishes on its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_build_sweep_does_not_hold_the_scheduler_loop() {
    for b in backends() {
        let reg = start_external(b, TIMINGS).await;
        let state = reg.state();
        eventually(Duration::from_secs(10), "a first build sweep", async || {
            state.build_sweeps.load(Ordering::SeqCst) >= 1
        })
        .await;
        state
            .test_build_sweep_delay_ms
            .store(8_000, Ordering::SeqCst);
        let done = state.build_sweeps.load(Ordering::SeqCst);
        let ticks = state.scheduler_ticks.load(Ordering::SeqCst);
        // The next pass starts within 1.2 s and sleeps 8 s; inline, the
        // loop would stop ticking until it ends. 12 ticks take 2.4 s.
        eventually(
            Duration::from_secs(7),
            "the loop ticking during the slow pass",
            async || state.scheduler_ticks.load(Ordering::SeqCst) >= ticks + 12,
        )
        .await;
        assert_eq!(
            state.build_sweeps.load(Ordering::SeqCst),
            done,
            "the slow pass still runs"
        );
        assert!(state.scheduler_active.load(Ordering::SeqCst));
        state.test_build_sweep_delay_ms.store(0, Ordering::SeqCst);
        eventually(Duration::from_secs(15), "the slow pass done", async || {
            state.build_sweeps.load(Ordering::SeqCst) > done
        })
        .await;
        reg.stop().await;
    }
}

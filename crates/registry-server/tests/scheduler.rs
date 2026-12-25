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
use registry_server::scheduler::{Hold, TestDelays};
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

/// How long a test here waits for what must come, where how soon it comes
/// is not the point: only against waiting for ever.
const LONG: Duration = Duration::from_secs(120);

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

/// A registry whose clock the test moves, with these `[scheduler]` timings.
async fn start_clocked(b: common::Backend, scheduler: &str) -> (Reg, Arc<OffsetClock>) {
    keep_warnings();
    let dir = tempfile::tempdir().unwrap();
    let timings = format!("[jobs]\npoll_interval = \"50ms\"\n[scheduler]\n{scheduler}\n");
    let text = config_text_timed(b, dir.path(), EXTERNAL_STUB_SCANNER, &timings).await;
    let clock = Arc::new(OffsetClock::at(now_ms()));
    let types = registry_server::app::type_registry();
    let reg = common::start_text_clocked(b, dir, &text, types, clock.clone()).await;
    let state = reg.state();
    eventually(LONG, "a first tick done", async || {
        state.scheduler_active.load(Ordering::SeqCst)
            && state.scheduler_ticks.load(Ordering::SeqCst) >= 1
    })
    .await;
    (reg, clock)
}

/// Whether the scheduler of `reg` logged `event` with `field`. The tests
/// share one log; an instance's name is its server's own.
fn logged(reg: &Reg, event: &str, field: &str) -> bool {
    logged_with(reg, event, &[field])
}

fn logged_with(reg: &Reg, event: &str, fields: &[&str]) -> bool {
    let instance = format!("instance={} ", reg.state().instance);
    let event = format!("event=\"{event}\"");
    String::from_utf8_lossy(&LOG.lock().unwrap())
        .lines()
        .any(|l| {
            l.contains(&instance) && l.contains(&event) && fields.iter().all(|f| l.contains(f))
        })
}

static LOG: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

struct LogWriter;

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn keep_warnings() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_env_filter("registry_server::scheduler=warn")
            .with_writer(|| LogWriter)
            .init();
    });
}

/// The scheduler lease's row: holder and fencing number.
async fn lease_row(reg: &Reg) -> (String, i64) {
    use sqlx::Row;
    let mut db = common::writable_db(reg).await;
    let row = sqlx::query("SELECT holder, fencing FROM leases WHERE name = 'scheduler'")
        .fetch_one(&mut db)
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

/// A job of `kind` with nothing to do for its handler.
fn idle_job(kind: &str, key: &str) -> registry_store::NewJob {
    let mut job = registry_store::kinds::snapshot_render_job("2001-01-01");
    job.kind = kind.to_owned();
    job.idempotency_key = key.to_owned();
    job.payload = json!({});
    job
}

/// A scan leased by a worker that is gone, for a minute.
async fn abandoned_scan(reg: &Reg, now: i64) -> registry_store::Job {
    let store = &reg.state().store;
    let digest = registry_blob::digest_of(b"abandoned");
    let mut ob = Outbox::new();
    ob.job(registry_store::kinds::scan_job(
        digest,
        "elsewhere",
        "1",
        "0",
        registry_types::event::priority::RESCAN,
        json!({ "digest": digest.to_string() }),
        60_000,
    ));
    store.write_outbox(ob, now).await.unwrap();
    let q = LeaseQuery {
        kinds: vec!["scan".to_owned()],
        capabilities: vec!["adapter:elsewhere".to_owned()],
        max: 1,
        holder: "gone".to_owned(),
        ttl: 60_000,
        pools: None,
        cap: None,
    };
    store.lease_jobs(&q, now).await.unwrap().pop().unwrap()
}

/// Every renewal of the lease takes four times as long as the interval
/// between two (a slow store). The scheduler goes on ticking: the ticks'
/// work is not put off by the renewals that are due meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn ticks_go_on_while_every_renewal_is_slower_than_its_interval() {
    for b in backends() {
        let (reg, clock) = start_clocked(b, "renew_every = \"100ms\"\ntick = \"100ms\"").await;
        let state = reg.state();
        state.test_scheduler.renew.set(400);
        // Past the renewals begun before.
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        let job = abandoned_scan(&reg, clock.now() - 120_000).await;
        ticked(&reg, 10).await;
        eventually(LONG, "the scan reaped", async || {
            let after = state.store.job(job.id).await.unwrap().unwrap();
            after.state != JobState::Leased
        })
        .await;
        assert!(state.scheduler_active.load(Ordering::SeqCst));
        assert_eq!(lease_row(&reg).await.1, 1, "one term throughout");
        assert!(logged(&reg, "scheduler.renew_slow", ""));
        reg.stop().await;
    }
}

/// Thirty days are due at once and closing them takes longer than the
/// lease's TTL. The lease is renewed meanwhile (its fencing number rises
/// once, for the jump that let it run out), the other work goes on before
/// the days are done, and each day is closed once with its renders queued.
#[tokio::test(flavor = "multi_thread")]
async fn closing_many_days_holds_up_neither_the_lease_nor_the_other_work() {
    for b in backends() {
        let (reg, clock) = start_clocked(
            b,
            "lease_ttl = \"15s\"\nrenew_every = \"200ms\"\ntick = \"200ms\"",
        )
        .await;
        let state = reg.state();
        let store = &state.store;
        let term = lease_row(&reg).await.1;
        let job = abandoned_scan(&reg, clock.now()).await;
        state.test_scheduler.close_day.set(600);
        clock.set(clock.now() + 30 * 86_400_000);
        let closed = async || {
            registry_store::SnapshotRepo::list_snapshot_days(store, None, None, 100)
                .await
                .unwrap()
        };
        eventually(LONG, "the scan reaped", async || {
            store.job(job.id).await.unwrap().unwrap().state != JobState::Leased
        })
        .await;
        let days = closed().await.len();
        assert!(days < 30, "reaped while days were being closed: {days}");
        eventually(LONG, "the days closed", async || closed().await.len() >= 30).await;
        let days = closed().await;
        assert_eq!(days.len(), 30, "{days:?}");
        assert!(logged(&reg, "scheduler.tick_behind", "lane=\"days\""));
        let (holder, fencing) = lease_row(&reg).await;
        assert_eq!(holder, state.instance);
        assert!(fencing <= term + 1, "the lease never ran out: {fencing}");
        assert!(days.iter().all(|d| d.fencing == fencing), "{days:?}");
        for d in &days {
            let key = format!("render:@{}", d.date);
            let job = store.job_by_key("index.render", &key).await.unwrap();
            assert!(job.is_some(), "{key} queued");
        }
        reg.stop().await;
    }
}

/// The lease passes to another process while days are being closed: the
/// day in turn is refused, and none after it is tried.
#[tokio::test(flavor = "multi_thread")]
async fn closing_days_ends_with_the_lease() {
    for b in backends() {
        // Only the fenced write can tell: the next renewal is an hour off.
        let (reg, clock) = start_clocked(
            b,
            "lease_ttl = \"2h\"\nrenew_every = \"1h\"\ntick = \"100ms\"",
        )
        .await;
        let state = reg.state();
        let store = &state.store;
        // The clock moves in one step with the lease kept valid.
        let far = clock.now() + 30 * 86_400_000;
        store
            .acquire_lease("scheduler", &state.instance, 60 * 86_400_000, clock.now())
            .await
            .unwrap()
            .unwrap();
        state.test_scheduler.close_day.set(300);
        clock.set(far);
        let closed = async || {
            registry_store::SnapshotRepo::list_snapshot_days(store, None, None, 100)
                .await
                .unwrap()
                .len()
        };
        eventually(LONG, "two days closed", async || closed().await >= 2).await;
        let mut db = common::writable_db(&reg).await;
        sqlx::query(
            "UPDATE leases SET holder = 'newer', fencing = fencing + 1 WHERE name = 'scheduler'",
        )
        .execute(&mut db)
        .await
        .unwrap();
        let left = closed().await;
        assert!(left < 30, "{left}");
        eventually(LONG, "stood down", async || {
            !state.scheduler_active.load(Ordering::SeqCst)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert_eq!(closed().await, left, "no day closed after the hand-over");
        reg.stop().await;
    }
}

/// The store stops answering the requests for the lease: the scheduler
/// stops its work when the lease it had runs out, not when the store
/// answers again; then it goes on under a new number.
#[tokio::test(flavor = "multi_thread")]
async fn a_scheduler_stops_when_its_lease_runs_out_unrenewed() {
    for b in backends() {
        let (reg, _clock) = start_clocked(
            b,
            "lease_ttl = \"1s\"\nrenew_every = \"100ms\"\ntick = \"1h\"",
        )
        .await;
        let state = reg.state();
        state.test_scheduler.renew.set(3_600_000);
        eventually(LONG, "stood down", async || {
            !state.scheduler_active.load(Ordering::SeqCst)
        })
        .await;
        // The request that waits was made within that lease, whose last
        // tenth of a second it could still renew.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let term = lease_row(&reg).await.1;
        // The request is given up, and another made.
        eventually(LONG, "a warning", async || {
            logged(&reg, "scheduler.renew_unanswered", "")
        })
        .await;
        state.test_scheduler.renew.set(0);
        eventually(LONG, "active again", async || {
            state.scheduler_active.load(Ordering::SeqCst)
        })
        .await;
        assert!(lease_row(&reg).await.1 > term, "under a new number");
        reg.stop().await;
    }
}

/// The lease's TTL as shipped: no test here waits for it, and no load
/// makes a renewal miss it. A pass is stuck after twice that.
const USUAL: &str = "lease_ttl = \"15s\"\nrenew_every = \"100ms\"\ntick = \"100ms\"";
const TTL: Duration = Duration::from_secs(15);

async fn active(reg: &Reg, what: &str) {
    eventually(LONG, what, async || {
        reg.state().scheduler_active.load(Ordering::SeqCst)
    })
    .await;
}

/// Waits until `reg` gives the lease up for `lane`; returns once it does
/// not compete.
async fn given_up(reg: &Reg, lane: &str) {
    eventually(LONG, &format!("{lane}: given up"), async || {
        logged_with(
            reg,
            "scheduler.stuck",
            &[&format!("lanes=[\"{lane}\"]"), "giving the lease up"],
        ) && !reg.state().scheduler_active.load(Ordering::SeqCst)
    })
    .await;
}

/// The lease has run out: another process takes it. At once, because this
/// one does not ask for it any more.
async fn another_takes_it(reg: &Reg, clock: &OffsetClock) -> i64 {
    clock.set(clock.now() + 16_000);
    let store = &reg.state().store;
    let taken = store.acquire_lease("scheduler", "other", 1_000, clock.now());
    let fencing = taken.await.unwrap().expect("the lease is free").fencing;
    clock.set(clock.now() + 2_000);
    fencing
}

/// The lease is renewed apart from the work, and only its holder does any
/// of it. So a pass that never ends, of whichever lane, gives the lease up
/// and another process can take it; once it is let go, this one works
/// again.
#[tokio::test(flavor = "multi_thread")]
async fn a_pass_stuck_in_any_lane_gives_the_lease_up() {
    for b in backends() {
        let (reg, clock) = start_clocked(b, USUAL).await;
        let state = reg.state();
        for lane in TestDelays::lane_names() {
            state.test_scheduler.lane(lane).hold(Hold::Hang);
            given_up(&reg, lane).await;
            let fencing = another_takes_it(&reg, &clock).await;
            state.test_scheduler.lane(lane).hold(Hold::None);
            // It stays out for two TTLs.
            state.test_scheduler.skip(TTL * 2);
            active(&reg, "active again").await;
            assert_eq!(lease_row(&reg).await, (state.instance.clone(), fencing + 1));
        }
        reg.stop().await;
    }
}

/// As above, for a statement the database really does not answer: another
/// session holds the table (the probe of the review of PR #45). Postgres
/// only: SQLite has one writer, whose lock ends a waiting statement.
#[tokio::test(flavor = "multi_thread")]
async fn an_unanswered_statement_gives_the_lease_up() {
    if common::postgres_url().is_none() {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: Postgres run skipped");
        return;
    }
    let (reg, clock) = start_clocked(common::Backend::Postgres, USUAL).await;
    let state = reg.state();
    let mut db = common::writable_db(&reg).await;
    for sql in ["BEGIN", "LOCK TABLE exemptions IN ACCESS EXCLUSIVE MODE"] {
        sqlx::query(sql).execute(&mut db).await.unwrap();
    }
    eventually(LONG, "the sweep waiting for the table", async || {
        sqlx::query(
            "SELECT 1 FROM pg_locks WHERE NOT granted AND relation = 'exemptions'::regclass",
        )
        .fetch_optional(&mut db)
        .await
        .unwrap()
        .is_some()
    })
    .await;
    // Time passes for the pass that holds it, which only the statement's
    // answer could wake.
    state.test_scheduler.lane("decisions").skip(TTL * 3);
    given_up(&reg, "decisions").await;
    another_takes_it(&reg, &clock).await;
    sqlx::query("ROLLBACK").execute(&mut db).await.unwrap();
    state.test_scheduler.skip(TTL * 2);
    active(&reg, "active again").await;
    reg.stop().await;
}

/// `reg`'s loop has ticked `n` times more, whatever the lanes do.
async fn ticked(reg: &Reg, n: u64) {
    let state = reg.state();
    let from = state.scheduler_ticks.load(Ordering::SeqCst);
    eventually(LONG, "ticks", async || {
        state.scheduler_ticks.load(Ordering::SeqCst) >= from + n
    })
    .await;
}

/// Nobody else takes the lease, or whoever does is stopped by the same: a
/// lane has it given up once an hour, not again and again. In between this
/// process keeps it, says so, and does the other work.
#[tokio::test(flavor = "multi_thread")]
async fn a_stuck_pass_gives_the_lease_up_once_an_hour() {
    for b in backends() {
        let (reg, clock) = start_clocked(b, USUAL).await;
        let state = reg.state();
        state.test_scheduler.lane("queues").hold(Hold::Hang);
        given_up(&reg, "queues").await;
        state.test_scheduler.skip(TTL * 2);
        active(&reg, "the lease taken back").await;
        assert!(logged(&reg, "scheduler.stuck", "the other work goes on"));
        let row = lease_row(&reg).await;
        let job = abandoned_scan(&reg, clock.now() - 120_000).await;
        // Time enough to be stuck many times over.
        state.test_scheduler.skip(TTL * 100);
        state.test_scheduler.lane("queues").skip(TTL * 100);
        ticked(&reg, 30).await;
        assert!(state.scheduler_active.load(Ordering::SeqCst));
        assert_eq!(lease_row(&reg).await, row);
        let j = state.store.job(job.id).await.unwrap().unwrap();
        assert_ne!(j.state, JobState::Leased, "the other work: {j:?}");
        assert!(logged(&reg, "scheduler.tick_behind", "lane=\"queues\""));
        // An hour after the first time, another process gets a chance once
        // more.
        state.test_scheduler.skip(TTL * 30);
        eventually(LONG, "given up again", async || {
            !state.scheduler_active.load(Ordering::SeqCst)
        })
        .await;
        state.test_scheduler.lane("queues").hold(Hold::None);
        reg.stop().await;
    }
}

/// A pass that takes many times as long as a stuck one may, but goes on all
/// the while, keeps the lease.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_pass_that_goes_on_keeps_the_lease() {
    for b in backends() {
        let (reg, _clock) = start_clocked(b, USUAL).await;
        let state = reg.state();
        let row = lease_row(&reg).await;
        for lane in ["staging", "queues"] {
            state.test_scheduler.lane(lane).hold(Hold::Busy);
        }
        eventually(LONG, "both behind", async || {
            ["staging", "queues"]
                .iter()
                .all(|l| logged(&reg, "scheduler.tick_behind", &format!("lane=\"{l}\"")))
        })
        .await;
        ticked(&reg, 20).await;
        assert!(!logged(&reg, "scheduler.stuck", ""), "{b:?}");
        assert_eq!(lease_row(&reg).await, row);
        for lane in ["staging", "queues"] {
            state.test_scheduler.lane(lane).hold(Hold::None);
        }
        reg.stop().await;
    }
}

/// One operation of a pass takes longer than a stuck one may, every time,
/// and ends. The lease is given up for it once an hour at most, and in
/// between the steps after it are done: here the sweep of old staging,
/// which follows the slow operation.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_step_does_not_keep_the_later_ones_from_being_done() {
    for b in backends() {
        let (reg, _clock) = start_clocked(b, USUAL).await;
        let state = reg.state();
        let term = lease_row(&reg).await.1;
        let lane = state.test_scheduler.lane("staging");
        lane.hold(Hold::Slow);
        given_up(&reg, "staging").await;
        let old = reg.blob_dir().join("staging");
        std::fs::create_dir_all(&old).unwrap();
        let old = old.join("01a00000-0000-7000-8000-0000000000f3");
        std::fs::write(&old, b"staged bytes").unwrap();
        set_mtime(&old, SystemTime::now() - Duration::from_secs(25 * 3600));
        state.test_scheduler.skip(TTL * 2);
        eventually(LONG, "the later step done", async || !old.exists()).await;
        // Slow again and again, and the lease stays.
        let passed = || lane.passed.load(Ordering::SeqCst);
        let from = passed();
        eventually(LONG, "four more slow passes", async || passed() >= from + 4).await;
        let (holder, fencing) = lease_row(&reg).await;
        assert_eq!(holder, state.instance);
        assert!(fencing <= term + 1, "handed over once at most: {fencing}");
        assert!(state.scheduler_active.load(Ordering::SeqCst));
        lane.hold(Hold::None);
        reg.stop().await;
    }
}

/// The build sweeps write without a fence, so they begin only while the
/// store says that the lease is held.
#[tokio::test(flavor = "multi_thread")]
async fn the_build_sweeps_begin_only_under_the_lease() {
    use registry_server::scheduler::{FencedOut, build_sweeps_held};
    for b in backends() {
        let (reg, _clock) =
            start_clocked(b, "lease_ttl = \"2h\"\nrenew_every = \"1h\"\ntick = \"1h\"").await;
        let state = reg.state();
        let swept = || state.build_sweeps.load(Ordering::SeqCst);
        eventually(LONG, "the first sweep", async || swept() == 1).await;
        let term = lease_row(&reg).await.1;
        assert_eq!(build_sweeps_held(&state, term - 1).await, Err(FencedOut));
        assert_eq!(swept(), 1, "not begun under an old number");
        assert_eq!(build_sweeps_held(&state, term).await, Ok(()));
        assert_eq!(swept(), 2);
        reg.stop().await;
    }
}

/// A worker busy with a long job when the lease is lost holds up nothing
/// but itself: the scheduler that gets the lease back ticks, and the other
/// kinds' jobs run, while that job goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_worker_does_not_hold_up_the_next_term() {
    for b in backends() {
        let (reg, clock) = start_clocked(b, &format!("{USUAL}\nworkers = 1")).await;
        let state = reg.state();
        let store = &state.store;
        state.test_scheduler.render.set(3_600_000);
        let queue = async |job: registry_store::NewJob| {
            let mut ob = Outbox::new();
            ob.job(job);
            store.write_outbox(ob, clock.now()).await.unwrap();
            state.jobs.notify_enqueued();
        };
        queue(registry_store::kinds::snapshot_render_job("2001-01-01")).await;
        let state_of =
            async |kind: &str, key: &str| store.job_by_key(kind, key).await.unwrap().unwrap().state;
        eventually(LONG, "a render at work", async || {
            state_of("index.render", "render:@2001-01-01").await == JobState::Leased
        })
        .await;
        // Another process gets the lease for a moment: this one's requests
        // wait. The clock's step is shorter than a job's lease.
        state.test_scheduler.renew.set(3_600_000);
        let other = another_takes_it(&reg, &clock).await;
        eventually(LONG, "stood down", async || {
            !state.scheduler_active.load(Ordering::SeqCst)
        })
        .await;
        state.test_scheduler.renew.set(0);
        queue(idle_job("policy.reevaluate", "after")).await;
        eventually(LONG, "the other job done", async || {
            state_of("policy.reevaluate", "after").await == JobState::Done
        })
        .await;
        assert_eq!(
            state_of("index.render", "render:@2001-01-01").await,
            JobState::Leased,
            "the render goes on"
        );
        assert_eq!(lease_row(&reg).await.1, other + 1);
        let ticks = state.scheduler_ticks.load(Ordering::SeqCst);
        eventually(LONG, "ticks", async || {
            state.scheduler_ticks.load(Ordering::SeqCst) >= ticks + 3
        })
        .await;
        state.test_scheduler.render.set(0);
        reg.stop().await;
    }
}

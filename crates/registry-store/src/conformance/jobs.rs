//! The job table (AD-32, AD-33; job-lease.yaml).

use super::*;
use crate::repo::StoreError;
use registry_types::JobState;

pub async fn enqueue_dedupes_and_raises_priority<S: Store>(s: &S) {
    enqueue(s, vec![new_job("scan", "scan:a", 50, Dedupe::Forever)], T0).await;
    enqueue(s, vec![new_job("scan", "scan:a", 80, Dedupe::Forever)], T0).await;
    let j = s.job_by_key("scan", "scan:a").await.unwrap().unwrap();
    assert_eq!(j.priority, 50, "priority never falls");
    enqueue(s, vec![new_job("scan", "scan:a", 0, Dedupe::Forever)], T0).await;
    let j = s.job_by_key("scan", "scan:a").await.unwrap().unwrap();
    assert_eq!(j.priority, 0, "a first fetch lifts a queued job");
    assert_eq!(j.state, JobState::Queued);
    assert_eq!(
        s.list_jobs(None, Some("scan"), None, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(s.queue_depth("scan").await.unwrap(), 1);

    // Forever: a done job is never queued again.
    let leased = s
        .lease_jobs(&lease_query(&["scan"], &[], 1), T0)
        .await
        .unwrap();
    s.complete_job(
        leased[0].id,
        leased[0].fencing,
        "scan:a",
        None,
        Outbox::new(),
        T0,
    )
    .await
    .unwrap();
    enqueue(s, vec![new_job("scan", "scan:a", 0, Dedupe::Forever)], T0).await;
    assert_eq!(
        s.job_by_key("scan", "scan:a").await.unwrap().unwrap().state,
        JobState::Done
    );
    assert_eq!(s.queue_depth("scan").await.unwrap(), 0);
}

pub async fn rearm_kinds_run_again<S: Store>(s: &S) {
    let render = || new_job("index.render", "render:r:/", 20, Dedupe::Rearm);
    enqueue(s, vec![render()], T0).await;
    enqueue(s, vec![render()], T0).await;
    assert_eq!(s.queue_depth("index.render").await.unwrap(), 1, "coalesced");
    let q = lease_query(&["index.render"], &[], 5);
    let j = s.lease_jobs(&q, T0).await.unwrap().remove(0);
    // Enqueued while running: it runs once more after this run.
    enqueue(s, vec![render()], T0 + 1).await;
    s.complete_job(
        j.id,
        j.fencing,
        &j.idempotency_key,
        None,
        Outbox::new(),
        T0 + 2,
    )
    .await
    .unwrap();
    let again = s.job(j.id).await.unwrap().unwrap();
    assert_eq!(again.state, JobState::Queued);
    assert!(!again.rearm);
    let j2 = s.lease_jobs(&q, T0 + 3).await.unwrap().remove(0);
    assert_eq!(j2.id, j.id);
    assert_eq!(j2.fencing, j.fencing + 1);
    s.complete_job(
        j2.id,
        j2.fencing,
        &j2.idempotency_key,
        None,
        Outbox::new(),
        T0 + 4,
    )
    .await
    .unwrap();
    assert_eq!(s.job(j.id).await.unwrap().unwrap().state, JobState::Done);
    // Enqueued after it finished: queued again.
    enqueue(s, vec![render()], T0 + 5).await;
    assert_eq!(s.job(j.id).await.unwrap().unwrap().state, JobState::Queued);

    // Rearm: a dead render is queued again by the next enqueue, so a run of
    // failures never freezes its index.
    let mut doomed = new_job("index.render", "render:r:pkg", 20, Dedupe::Rearm);
    doomed.max_attempts = 1;
    enqueue(s, vec![doomed.clone()], T0).await;
    let d = s
        .lease_jobs(&q, T0)
        .await
        .unwrap()
        .into_iter()
        .find(|j| j.idempotency_key == "render:r:pkg")
        .unwrap();
    let dead = s.fail_job(d.id, d.fencing, "boom", 1000, T0).await.unwrap();
    assert_eq!(dead.state, JobState::Dead);
    enqueue(s, vec![doomed], T0 + 10).await;
    let back = s.job(d.id).await.unwrap().unwrap();
    assert_eq!(back.state, JobState::Queued);
    assert_eq!(back.attempts, 0);
    assert_eq!(back.last_error, None);

    // Rearm-on-dead: only a dead job comes back.
    let mut fetch = new_job("proxy.fetch", "fetch:x", 50, Dedupe::RearmOnDead);
    fetch.max_attempts = 1;
    enqueue(s, vec![fetch.clone()], T0).await;
    let f = s
        .lease_jobs(&lease_query(&["proxy.fetch"], &[], 1), T0)
        .await
        .unwrap()
        .remove(0);
    let dead = s.fail_job(f.id, f.fencing, "boom", 1000, T0).await.unwrap();
    assert_eq!(dead.state, JobState::Dead);
    enqueue(s, vec![fetch], T0 + 10).await;
    let back = s.job(f.id).await.unwrap().unwrap();
    assert_eq!(back.state, JobState::Queued);
    assert_eq!(back.attempts, 0);
}

/// A render that failed or lost its lease waits out a retry backoff; a
/// change enqueued meanwhile is new work and must not wait for it (CI
/// flake of PR #6 and #7: a test's clock jump expired a render's lease,
/// the reaper backed it off ~5 s, and the next change's render waited).
pub async fn a_change_never_waits_out_a_failed_renders_backoff<S: Store>(s: &S) {
    let render = || new_job("index.render", "render:r:b", 20, Dedupe::Rearm);
    let q = lease_query(&["index.render"], &[], 1);
    let backoff = |_: i64, _| 5_000;

    // Lost its lease (reaped): an enqueue afterwards runs it now.
    enqueue(s, vec![render()], T0).await;
    let j = s.lease_jobs(&q, T0).await.unwrap().remove(0);
    let reaped = s.reap_expired(T0 + 60_000, &backoff, None).await.unwrap();
    assert_eq!(reaped[0].not_before, T0 + 65_000, "a plain retry backs off");
    assert!(s.lease_jobs(&q, T0 + 60_001).await.unwrap().is_empty());
    enqueue(s, vec![render()], T0 + 60_002).await;
    let again = s.job(j.id).await.unwrap().unwrap();
    assert_eq!(again.state, JobState::Failed);
    assert_eq!(again.not_before, T0 + 60_002);
    assert_eq!(
        again.attempts, 1,
        "attempts stay: a broken render still dies"
    );
    let j2 = s.lease_jobs(&q, T0 + 60_002).await.unwrap().remove(0);
    assert_eq!(j2.id, j.id);

    // Failed: likewise.
    s.fail_job(j2.id, j2.fencing, "boom", 5_000, T0 + 60_003)
        .await
        .unwrap();
    assert!(s.lease_jobs(&q, T0 + 60_004).await.unwrap().is_empty());
    enqueue(s, vec![render()], T0 + 60_005).await;
    let j3 = s.lease_jobs(&q, T0 + 60_005).await.unwrap().remove(0);
    assert_eq!(j3.attempts, 3);

    // Enqueued while running (re-armed), then the run lost its lease: no
    // backoff either.
    let mut other = new_job("index.render", "render:r:c", 20, Dedupe::Rearm);
    other.max_attempts = 5;
    enqueue(s, vec![other.clone()], T0).await;
    let k = s.lease_jobs(&q, T0).await.unwrap().remove(0);
    assert_eq!(k.idempotency_key, "render:r:c");
    enqueue(s, vec![other], T0 + 1).await;
    let reaped = s.reap_expired(T0 + 70_000, &backoff, None).await.unwrap();
    let k2 = reaped.iter().find(|r| r.id == k.id).unwrap();
    assert_eq!(k2.not_before, T0 + 70_000);
    assert!(!k2.rearm);

    // A forever kind still backs off whatever is enqueued.
    let scan = || new_job("scan", "scan:b", 20, Dedupe::Forever);
    enqueue(s, vec![scan()], T0).await;
    let sq = lease_query(&["scan"], &[], 1);
    let sj = s.lease_jobs(&sq, T0).await.unwrap().remove(0);
    s.fail_job(sj.id, sj.fencing, "boom", 5_000, T0)
        .await
        .unwrap();
    enqueue(s, vec![scan()], T0 + 1).await;
    assert!(s.lease_jobs(&sq, T0 + 1).await.unwrap().is_empty());
}

pub async fn leases_follow_priority_capabilities_and_fencing<S: Store>(s: &S) {
    let mut needs_stub = new_job("scan", "scan:caps", 0, Dedupe::Forever);
    needs_stub.capabilities_required = vec!["adapter:stub".to_owned()];
    enqueue(
        s,
        vec![
            new_job("scan", "scan:low", 80, Dedupe::Forever),
            new_job("scan", "scan:mid", 10, Dedupe::Forever),
            needs_stub,
            new_job("index.render", "render:x", 0, Dedupe::Rearm),
        ],
        T0,
    )
    .await;
    // Without the capability the stub-only job is skipped.
    let got = s
        .lease_jobs(&lease_query(&["scan"], &[], 1), T0)
        .await
        .unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].idempotency_key, "scan:mid");
    assert_eq!(got[0].state, JobState::Leased);
    assert_eq!(got[0].fencing, 1);
    assert_eq!(got[0].attempts, 1);
    assert_eq!(got[0].lease_holder.as_deref(), Some("worker-1"));
    assert_eq!(got[0].lease_expires_at, Some(T0 + 60_000));
    let got = s
        .lease_jobs(&lease_query(&["scan"], &["adapter:stub"], 5), T0)
        .await
        .unwrap();
    let keys: Vec<&str> = got.iter().map(|j| j.idempotency_key.as_str()).collect();
    assert_eq!(keys, ["scan:caps", "scan:low"], "priority order");
    assert!(
        s.lease_jobs(&lease_query(&["scan"], &["adapter:stub"], 5), T0)
            .await
            .unwrap()
            .is_empty(),
        "a leased job is not leased again"
    );
    assert!(
        s.lease_jobs(&lease_query(&["nothing"], &[], 5), T0)
            .await
            .unwrap()
            .is_empty()
    );
}

/// Jobs the caller cannot run, however many and however urgent, never
/// hide the ones it can.
pub async fn unleasable_jobs_never_starve_leasable_ones<S: Store>(s: &S) {
    let blocked: Vec<NewJob> = (0..450)
        .map(|i| {
            let mut j = new_job("scan", &format!("scan:other:{i}"), 0, Dedupe::Forever);
            j.capabilities_required = vec!["adapter:other".to_owned()];
            j
        })
        .collect();
    enqueue(s, blocked, T0).await;
    let mut mine = new_job("scan", "scan:mine", 90, Dedupe::Forever);
    mine.capabilities_required = vec!["adapter:stub".to_owned()];
    enqueue(s, vec![mine], T0).await;
    let got = s
        .lease_jobs(&lease_query(&["scan"], &["adapter:stub"], 4), T0)
        .await
        .unwrap();
    let keys: Vec<&str> = got.iter().map(|j| j.idempotency_key.as_str()).collect();
    assert_eq!(keys, ["scan:mine"]);
    assert_eq!(s.queue_depth("scan").await.unwrap(), 450);
}

pub async fn results_are_fenced_and_idempotent<S: Store>(s: &S) {
    enqueue(s, vec![new_job("scan", "scan:f", 10, Dedupe::Forever)], T0).await;
    let q = lease_query(&["scan"], &[], 1);
    let j = s.lease_jobs(&q, T0).await.unwrap().remove(0);
    let hb = s
        .heartbeat_job(j.id, j.fencing, 60_000, T0 + 30_000)
        .await
        .unwrap();
    assert_eq!(hb.lease_expires_at, Some(T0 + 90_000));
    assert_eq!(
        s.heartbeat_job(j.id, j.fencing + 1, 60_000, T0).await,
        Err(StoreError::LeaseLost {
            current_fencing: j.fencing
        })
    );
    assert_eq!(
        s.complete_job(j.id, j.fencing, "scan:f", None, Outbox::new(), T0 + 90_000)
            .await,
        Err(StoreError::LeaseLost {
            current_fencing: j.fencing
        }),
        "an expired lease cannot complete"
    );
    assert_eq!(
        s.complete_job(j.id, j.fencing - 1, "scan:f", None, Outbox::new(), T0)
            .await,
        Err(StoreError::LeaseLost {
            current_fencing: j.fencing
        })
    );
    let mut ob = Outbox::new();
    ob.event(event("verdict.recorded", j.id));
    let before = s.last_seq().await.unwrap();
    assert_eq!(
        s.complete_job(
            j.id,
            j.fencing,
            "scan:f",
            Some(serde_json::json!({"verdict": "clean"})),
            ob,
            T0 + 1
        )
        .await,
        Ok(Completion::Recorded)
    );
    assert_eq!(s.last_seq().await.unwrap(), before + 1);
    let done = s.job(j.id).await.unwrap().unwrap();
    assert_eq!(done.state, JobState::Done);
    assert_eq!(done.result, Some(serde_json::json!({"verdict": "clean"})));
    assert_eq!(done.finished_at, Some(T0 + 1));
    assert_eq!(
        s.complete_job(
            j.id,
            999,
            "scan:f",
            None,
            outbox(vec![event("x.y", 1)]),
            T0 + 2
        )
        .await,
        Ok(Completion::AlreadyDone),
        "a retried result changes nothing"
    );
    assert_eq!(s.last_seq().await.unwrap(), before + 1);
    assert_eq!(
        s.complete_job(
            registry_types::id::JobId::new(),
            1,
            "k",
            None,
            Outbox::new(),
            T0
        )
        .await,
        Err(StoreError::NotFound)
    );
}

pub async fn failures_back_off_then_die<S: Store>(s: &S) {
    let mut job = new_job("scan", "scan:d", 10, Dedupe::Forever);
    job.max_attempts = 2;
    job.subject_digest = Some(digest(9));
    enqueue(s, vec![job], T0).await;
    let q = lease_query(&["scan"], &[], 1);
    let j = s.lease_jobs(&q, T0).await.unwrap().remove(0);
    let failed = s
        .fail_job(j.id, j.fencing, "adapter error", 5_000, T0)
        .await
        .unwrap();
    assert_eq!(failed.state, JobState::Failed);
    assert_eq!(failed.not_before, T0 + 5_000);
    assert_eq!(failed.last_error.as_deref(), Some("adapter error"));
    assert!(
        s.lease_jobs(&q, T0 + 4_999).await.unwrap().is_empty(),
        "backs off"
    );
    let j2 = s.lease_jobs(&q, T0 + 5_000).await.unwrap().remove(0);
    assert_eq!(j2.attempts, 2);
    let before = s.last_seq().await.unwrap();
    let dead = s
        .fail_job(j2.id, j2.fencing, "adapter error", 5_000, T0 + 6_000)
        .await
        .unwrap();
    assert_eq!(dead.state, JobState::Dead);
    let events = s.events_after(before, 10, None, None).await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "job.dead");
    assert_eq!(events[0].digest, Some(digest(9)));
    assert_eq!(events[0].payload["attempts"], 2);
    assert!(s.lease_jobs(&q, T0 + 99_999).await.unwrap().is_empty());
}

pub async fn the_reaper_fails_expired_leases<S: Store>(s: &S) {
    let mut job = new_job("scan", "scan:r", 10, Dedupe::Forever);
    job.max_attempts = 2;
    enqueue(s, vec![job], T0).await;
    let q = lease_query(&["scan"], &[], 1);
    let j = s.lease_jobs(&q, T0).await.unwrap().remove(0);
    let backoff = |attempts: i64, _| attempts * 1_000;
    assert!(
        s.reap_expired(T0 + 59_999, &backoff, None)
            .await
            .unwrap()
            .is_empty()
    );
    let reaped = s.reap_expired(T0 + 60_000, &backoff, None).await.unwrap();
    assert_eq!(reaped.len(), 1);
    assert_eq!(reaped[0].state, JobState::Failed);
    assert_eq!(reaped[0].not_before, T0 + 61_000);
    assert_eq!(
        s.complete_job(j.id, j.fencing, "scan:r", None, Outbox::new(), T0 + 60_001)
            .await,
        Err(StoreError::LeaseLost {
            current_fencing: j.fencing
        }),
        "the old holder lost the job"
    );
    let j2 = s.lease_jobs(&q, T0 + 61_000).await.unwrap().remove(0);
    assert_eq!(j2.fencing, j.fencing + 1);
    let reaped = s.reap_expired(T0 + 200_000, &backoff, None).await.unwrap();
    assert_eq!(reaped[0].state, JobState::Dead);
}

/// AD-40, story 1.4 crit 3: the reaper is a scheduler-only write. Under a
/// fencing number that no longer holds the scheduler lease it changes
/// nothing; under the current one it reaps.
pub async fn a_stale_scheduler_cannot_reap<S: Store>(s: &S) {
    use crate::model::Fence;
    let job = new_job("scan", "scan:fenced", 10, Dedupe::Forever);
    enqueue(s, vec![job], T0).await;
    let q = lease_query(&["scan"], &[], 1);
    let j = s.lease_jobs(&q, T0).await.unwrap().remove(0);
    let backoff = |_: i64, _| 1_000;
    let old = s
        .acquire_lease("scheduler", "a", 15_000, T0)
        .await
        .unwrap()
        .unwrap();
    // `a` stops renewing; `b` takes over after the lease expired.
    let new = s
        .acquire_lease("scheduler", "b", 15_000, T0 + 15_000)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(new.fencing, old.fencing + 1);
    let stale = Fence {
        lease: "scheduler",
        fencing: old.fencing,
    };
    assert_eq!(
        s.reap_expired(T0 + 70_000, &backoff, Some(stale)).await,
        Err(StoreError::FencedOut)
    );
    let still = s.job(j.id).await.unwrap().unwrap();
    assert_eq!(still.state, JobState::Leased, "nothing changed");
    assert_eq!(still.revision, j.revision);
    // An expired lease fences out its own holder too.
    let current = Fence {
        lease: "scheduler",
        fencing: new.fencing,
    };
    assert_eq!(
        s.reap_expired(T0 + 30_000, &backoff, Some(current)).await,
        Err(StoreError::FencedOut),
        "b's lease expired at T0+30s"
    );
    s.acquire_lease("scheduler", "b", 60_000, T0 + 29_000)
        .await
        .unwrap()
        .unwrap();
    let reaped = s
        .reap_expired(T0 + 70_000, &backoff, Some(current))
        .await
        .unwrap();
    assert_eq!(reaped.len(), 1);
    assert_eq!(reaped[0].state, JobState::Failed);
    // The read-only check (story 1.4 review F5) agrees with the writes.
    assert!(s.fence_holds(current, T0 + 70_000).await.unwrap());
    assert!(!s.fence_holds(stale, T0 + 70_000).await.unwrap());
    assert!(
        !s.fence_holds(current, T0 + 89_000).await.unwrap(),
        "b's renewed lease expired at T0+89s"
    );
    let other = Fence {
        lease: "elsewhere",
        fencing: new.fencing,
    };
    assert!(
        !s.fence_holds(other, T0 + 70_000).await.unwrap(),
        "no such lease"
    );
}

/// Story 1.2 note: a digest whose scan died while a decision still waits
/// on it is found by the scheduler's sweep; one whose scan is still to
/// run, or with nothing waiting, is not.
pub async fn dead_scans_with_waiting_decisions_are_found<S: Store>(s: &S) {
    use crate::model::{MembershipOp, StageOutcome};
    use registry_types::DecisionState;
    let (_o, r) = super::org_and_repo(s, "dead-sweep").await;
    // Digest 21 waits in scanning; 22 waits too, but a retry is queued;
    // 23's scan died with nothing waiting (published).
    for (n, pkg) in [(21u8, "a"), (22, "b")] {
        let w = super::stage_write(&r, pkg, "1.0", digest(n));
        let StageOutcome::Created(dec) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
            panic!("staged");
        };
        s.transition(
            &[super::step(
                &dec,
                DecisionState::Staged,
                DecisionState::Scanning,
                MembershipOp::None,
            )],
            Outbox::new(),
            T0,
        )
        .await
        .unwrap();
    }
    super::publish(s, &r, "c", "1.0", digest(23)).await;
    let mut jobs = Vec::new();
    for (n, key) in [
        (21u8, "scan:21"),
        (22, "scan:22"),
        (22, "scan:22b"),
        (23, "scan:23"),
    ] {
        let mut j = new_job("scan", key, 10, Dedupe::Forever);
        // 22b fails into a retry still to run; the others die at once.
        j.max_attempts = if key == "scan:22b" { 3 } else { 1 };
        j.subject_digest = Some(digest(n));
        jobs.push(j);
    }
    enqueue(s, jobs, T0).await;
    assert!(s.dead_scans_waiting(10).await.unwrap().is_empty());
    let q = lease_query(&["scan"], &[], 10);
    for j in s.lease_jobs(&q, T0).await.unwrap() {
        s.fail_job(j.id, j.fencing, "boom", 1_000, T0)
            .await
            .unwrap();
    }
    assert_eq!(s.dead_scans_waiting(10).await.unwrap(), [digest(21)]);
    assert!(s.dead_scans_waiting(0).await.unwrap().is_empty());
}

/// A first-fetch scan (priority 0) is leased before queued rescans (80),
/// pre-scans (50) and internal work (20), whatever their age; a first
/// fetch lifts a pre-scan's fetch to 0 (story 1.2 crit 6, AD-32).
pub async fn first_fetch_work_outranks_everything<S: Store>(s: &S) {
    enqueue(
        s,
        vec![
            new_job("scan", "scan:rescan", 80, Dedupe::Forever),
            new_job("scan", "scan:prescan", 50, Dedupe::Forever),
            new_job("index.render", "render:r:/", 20, Dedupe::Rearm),
        ],
        T0 - 10_000,
    )
    .await;
    enqueue(
        s,
        vec![new_job("scan", "scan:first", 0, Dedupe::Forever)],
        T0,
    )
    .await;
    let got = s
        .lease_jobs(&lease_query(&["scan", "index.render"], &[], 1), T0)
        .await
        .unwrap();
    assert_eq!(got[0].idempotency_key, "scan:first");
    let got = s
        .lease_jobs(&lease_query(&["scan", "index.render"], &[], 1), T0)
        .await
        .unwrap();
    assert_eq!(got[0].idempotency_key, "render:r:/");

    let repo = registry_types::id::RepoId::new();
    let pre = crate::kinds::fetch_job(repo, "p", "1", "p-1.tar.gz", 50, "prescan");
    enqueue(s, vec![pre.clone()], T0).await;
    let first = crate::kinds::fetch_job(repo, "p", "1", "p-1.tar.gz", 0, "proxy_fetch");
    enqueue(s, vec![first], T0).await;
    let j = s
        .job_by_key("proxy.fetch", &pre.idempotency_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(j.priority, 0, "a first request lifts a pre-scan's fetch");
    assert_eq!(j.max_attempts, 3);
}

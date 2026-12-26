//! Failed build keys reopened (rulings F511 to F520; migration 0027): a
//! reopen has one effect whoever writes it, never touches a build that is
//! running or built, and an examined failure stays the same failure.

use super::{Dedupe, T0, digest, enqueue, lease_query, new_job, org_and_repo, publish_file};
use crate::model::{
    BuildKey, BuildState, BuildWrite, Job, NewJob, Outbox, PARKED, SYSREQS_EXAMINED,
};
use crate::repo::Store;
use registry_types::JobState;
use registry_types::id::DecisionId;
use serde_json::json;

/// The build job of `key`, as a plan at `payload` asks for it.
fn build(key: &str, payload: &str, priority: i64) -> NewJob {
    let mut j = new_job("build", key, priority, Dedupe::RearmOnDead);
    j.payload = json!({ "source": { "package": "p", "version": "1.0" },
        "target": "t", "r_minor": "4.5", "list": payload });
    j
}

fn failed(key: &str, job: &Job, at: i64) -> BuildKey {
    BuildKey {
        cache_key: key.to_owned(),
        source_digest: digest(1),
        package: "p".into(),
        version: "1.0".into(),
        target: "t".into(),
        r_minor: "4.5".into(),
        image_digest: "sha256:aa".into(),
        state: BuildState::Failed,
        binary: None,
        provenance: None,
        failure: Some(json!({ "class": "system_requirement", "at": at })),
        job_id: Some(job.id),
        created_at: at,
        updated_at: at,
    }
}

/// Leases the job of `key` and records its failure at `at`; the job stays
/// leased.
async fn fail<S: Store>(s: &S, key: &str, at: i64) -> Job {
    let mut q = lease_query(&["build"], &[], 1);
    q.ttl = 1_000_000;
    let job = s.lease_jobs(&q, at).await.unwrap().remove(0);
    assert_eq!(job.idempotency_key, key);
    s.record_build_key(&failed(key, &job, at), job.fencing, Outbox::new(), at)
        .await
        .unwrap();
    job
}

async fn done<S: Store>(s: &S, job: &Job, at: i64) {
    let r = Some(json!({ "status": "failed" }));
    let ob = Outbox::new();
    let c = s
        .complete_job(job.id, job.fencing, &job.idempotency_key, r, ob, at)
        .await
        .unwrap();
    assert!(!matches!(c, crate::Completion::AlreadyDone));
}

fn reopen(key: &str, failed_at: i64, fingerprint: &str, job: NewJob) -> Outbox {
    let mut ob = Outbox::new();
    ob.build(BuildWrite::Reopen {
        cache_key: key.to_owned(),
        failed_at,
        fingerprint: fingerprint.to_owned(),
        job: Box::new(job),
    });
    ob
}

async fn job<S: Store>(s: &S, key: &str) -> Job {
    s.job_by_key("build", key).await.unwrap().unwrap()
}

async fn rounds<S: Store>(s: &S, key: &str) -> i64 {
    s.fill_build_subjects().await.unwrap();
    let all = s.build_subjects(None).await.unwrap();
    all.iter().find(|x| x.cache_key == key).unwrap().retries
}

/// Ruling F514: the write's guards and what it does to the job.
pub async fn failed_keys_are_reopened_once<S: Store>(s: &S) {
    enqueue(s, vec![build("k1", "old", 60)], T0).await;
    let j = fail(s, "k1", T0 + 1).await;
    done(s, &j, T0 + 2).await;

    // Another failure than the one on record: nothing at all.
    let mut new = build("k1", "new", 80);
    new.pool = Some("pool-b".into());
    new.capabilities_required = vec!["build:t:4.5:x".into()];
    new.timeout_ms = 7;
    s.write_outbox(reopen("k1", T0, "f-old", new.clone()), T0 + 3)
        .await
        .unwrap();
    assert!(s.build_key("k1").await.unwrap().is_some());
    assert!(s.build_reopens("k1").await.unwrap().is_empty());
    assert_eq!(job(s, "k1").await.state, JobState::Done);
    assert_eq!(rounds(s, "k1").await, 0);

    // Two plans at once: one effect.
    let (a, b) = tokio::join!(
        s.write_outbox(reopen("k1", T0 + 1, "f-old", new.clone()), T0 + 4),
        s.write_outbox(reopen("k1", T0 + 1, "f-old", new.clone()), T0 + 4),
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(s.build_key("k1").await.unwrap(), None);
    let kept = s.build_reopens("k1").await.unwrap();
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(
        (kept[0].fingerprint.as_str(), kept[0].failed_at),
        ("f-old", T0 + 1)
    );
    assert_eq!(kept[0].failure["at"], T0 + 1, "the failure as it was");
    assert_eq!(kept[0].reopened_at, T0 + 4);
    assert_eq!(rounds(s, "k1").await, 1);
    let queued = job(s, "k1").await;
    assert_eq!(queued.id, j.id, "the same job");
    assert_eq!(queued.state, JobState::Queued);
    assert_eq!(queued.payload["list"], "new");
    assert_eq!(queued.priority, 80, "the band asked for now");
    assert_eq!(queued.pool.as_deref(), Some("pool-b"));
    assert_eq!(queued.capabilities_required, ["build:t:4.5:x"]);
    assert_eq!((queued.timeout_ms, queued.attempts), (7, 0));
    assert_eq!(queued.not_before, T0 + 4, "leasable now");
    assert_eq!((&queued.result, &queued.last_error), (&None, &None));
    assert_eq!(queued.finished_at, None);

    // Failed again: reopened with a third list, parked this time. The list
    // on record keeps its first row.
    let mut q = lease_query(&["build"], &["build:t:4.5:x"], 1);
    q.ttl = 1_000_000;
    let j = s.lease_jobs(&q, T0 + 5).await.unwrap().remove(0);
    s.record_build_key(&failed("k1", &j, T0 + 5), j.fencing, Outbox::new(), T0 + 5)
        .await
        .unwrap();
    done(s, &j, T0 + 6).await;
    let mut parked = build("k1", "third", 60);
    parked.not_before = Some(PARKED);
    s.write_outbox(reopen("k1", T0 + 5, "f-old", parked.clone()), T0 + 7)
        .await
        .unwrap();
    let kept = s.build_reopens("k1").await.unwrap();
    assert_eq!((kept.len(), kept[0].failed_at), (1, T0 + 1));
    assert_eq!(job(s, "k1").await.not_before, PARKED);
    assert_eq!(rounds(s, "k1").await, 2);
}

/// Ruling F514: nothing is reopened under a runner. A leased job's key was
/// recorded and its completion is still to come: with the row gone it would
/// end `done` with no key. A job that waits (for its lease or a retry) or
/// went dead takes the new plan. A key with a binary is never reopened,
/// built or refused since.
pub async fn running_and_built_keys_are_not_reopened<S: Store>(s: &S) {
    enqueue(s, vec![build("k1", "old", 60)], T0).await;
    let leased = fail(s, "k1", T0 + 1).await;
    let mut ob = Outbox::new();
    ob.build(BuildWrite::Examined {
        cache_key: "k1".into(),
        failed_at: T0 + 1,
        stamp: "2:a".into(),
    });
    s.write_outbox(ob, T0 + 1).await.unwrap();
    let k1 = reopen("k1", T0 + 1, "f", build("k1", "new", 60));
    s.write_outbox(k1.clone(), T0 + 2).await.unwrap();
    let kept = s.build_key("k1").await.unwrap().unwrap();
    assert_eq!(kept, failed("k1", &leased, T0 + 1), "to be examined again");
    assert!(s.build_reopens("k1").await.unwrap().is_empty());
    assert_eq!(rounds(s, "k1").await, 0);
    let now = job(s, "k1").await;
    assert_eq!(now.state, JobState::Leased);
    assert_eq!(
        (now.fencing, &now.payload),
        (leased.fencing, &leased.payload)
    );
    // Its completion lost, it waits for a retry: it runs with the new list.
    s.fail_job(leased.id, leased.fencing, "lost", 0, T0 + 4)
        .await
        .unwrap();
    s.write_outbox(k1, T0 + 5).await.unwrap();
    assert_eq!(s.build_key("k1").await.unwrap(), None);
    let now = job(s, "k1").await;
    assert_eq!((now.state, now.attempts), (JobState::Queued, 0));
    assert_eq!(now.payload["list"], "new");
    // The same for one that went dead so.
    let mut j = build("k2", "old", 10);
    j.max_attempts = 1;
    enqueue(s, vec![j], T0 + 6).await;
    let j = fail(s, "k2", T0 + 6).await;
    s.fail_job(j.id, j.fencing, "lost", 0, T0 + 7)
        .await
        .unwrap();
    s.write_outbox(reopen("k2", T0 + 6, "f", build("k2", "new", 10)), T0 + 8)
        .await
        .unwrap();
    assert_eq!(s.build_key("k2").await.unwrap(), None);
    let now = job(s, "k2").await;
    assert_eq!((now.state, now.attempts), (JobState::Queued, 0));
    assert_eq!(now.payload["list"], "new");

    // Built, then refused where it was published: the row stays, and with
    // it what the gate knows of the binary's dependencies.
    enqueue(s, vec![build("k3", "old", 5)], T0 + 9).await;
    let j = s
        .lease_jobs(&lease_query(&["build"], &[], 1), T0 + 9)
        .await
        .unwrap()
        .remove(0);
    let mut k = failed("k3", &j, T0 + 9);
    k.state = BuildState::Built;
    k.failure = None;
    k.binary = Some((digest(2), 10));
    k.provenance = Some(json!({ "deps": [{ "digest": digest(3).to_string() }] }));
    s.record_build_key(&k, j.fencing, Outbox::new(), T0 + 9)
        .await
        .unwrap();
    done(s, &j, T0 + 9).await;
    for refused in [false, true] {
        let mut at = T0 + 9;
        if refused {
            at = T0 + 10;
            let why = json!({ "class": "compile" });
            assert!(s.fail_build_key("k3", &why, at).await.unwrap());
        }
        let before = s.build_key("k3").await.unwrap();
        s.write_outbox(reopen("k3", at, "f", build("k3", "new", 5)), T0 + 11)
            .await
            .unwrap();
        assert_eq!(s.build_key("k3").await.unwrap(), before, "{refused}");
        assert_eq!(job(s, "k3").await.state, JobState::Done);
    }
    assert!(s.build_reopens("k3").await.unwrap().is_empty());
}

/// Ruling F515: the stamp is all that changes; only the failure read.
pub async fn an_examined_failure_stays_the_same<S: Store>(s: &S) {
    enqueue(s, vec![build("k1", "old", 60)], T0).await;
    fail(s, "k1", T0 + 1).await;
    let before = s.build_key("k1").await.unwrap().unwrap();
    let write = async |at: i64, stamp: &str| {
        let mut ob = Outbox::new();
        ob.build(BuildWrite::Examined {
            cache_key: "k1".into(),
            failed_at: at,
            stamp: stamp.into(),
        });
        s.write_outbox(ob, T0 + 9).await.unwrap();
        s.build_key("k1").await.unwrap().unwrap()
    };
    assert_eq!(write(T0, "2:a").await, before, "another failure");
    for stamp in ["2:a", "2:b"] {
        let mut want = before.clone();
        want.failure.as_mut().unwrap()[SYSREQS_EXAMINED] = json!(stamp);
        assert_eq!(write(T0 + 1, stamp).await, want);
    }
}

/// Ruling F516: a dependency published between a plan's read and its
/// commit finds no watch to fire, so the plan is queued again instead.
pub async fn a_source_published_meanwhile_is_not_missed<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "since").await;
    let file = |v: &str| format!("depp_{v}.tar.gz");
    publish_file(s, &r, "depp", "1.0", Some(&file("1.0")), digest(40)).await;
    let seen = s.repository(r.id).await.unwrap().unwrap().head_seq;
    assert!(seen > 0);
    let watch = async |decision| {
        let mut ob = Outbox::new();
        ob.build(BuildWrite::WatchSince {
            repo: r.id,
            package: "depp".into(),
            decision,
            seen,
        });
        s.write_outbox(ob, T0 + 1).await.unwrap();
        let replan = s
            .job_by_key("build.plan", &format!("build.plan:{decision}:replan"))
            .await
            .unwrap();
        let watching = s.build_watches(r.id, "depp").await.unwrap();
        (watching.contains(&decision), replan.is_some())
    };
    assert_eq!(watch(DecisionId::new()).await, (true, false));
    // Another package, and a file that is no source, are nothing new.
    publish_file(s, &r, "other", "1.0", Some("other_1.0.tar.gz"), digest(41)).await;
    publish_file(
        s,
        &r,
        "depp",
        "1.0",
        Some("t/4.5/depp_1.0.tar.gz"),
        digest(42),
    )
    .await;
    assert_eq!(watch(DecisionId::new()).await, (true, false));
    publish_file(s, &r, "depp", "2.0", Some(&file("2.0")), digest(43)).await;
    assert_eq!(watch(DecisionId::new()).await, (false, true));
}

/// Ruling F519: the sweep's count of a blocked build's re-plans is written
/// to the dead instance it read, which stays the same one; the last
/// comparison of each failed key is found by its key.
pub async fn replans_and_examinations_are_kept<S: Store>(s: &S) {
    let mut parked = build("k2", "x", 60);
    parked.not_before = Some(PARKED);
    enqueue(s, vec![build("k1", "x", 50), parked], T0).await;
    let mut ob = Outbox::new();
    ob.build(BuildWrite::Wait {
        cache_key: "k2".into(),
        deps: vec![crate::BuildDep {
            cache_key: "k1".into(),
            package: "p".into(),
            version: "1.0".into(),
        }],
        payload: json!({}),
    });
    s.write_outbox(ob, T0).await.unwrap();
    fail(s, "k1", T0 + 1).await;
    let dead = job(s, "k2").await;
    assert_eq!(dead.state, JobState::Dead);
    let count = async |at: i64, now: i64| {
        let mut ob = Outbox::new();
        ob.build(BuildWrite::Replanned {
            cache_key: "k2".into(),
            finished_at: at,
        });
        s.write_outbox(ob, now).await.unwrap();
        job(s, "k2").await
    };
    assert_eq!(count(T0, T0 + 5).await, dead, "another instance");
    for n in 1..=2 {
        let mut want = dead.clone();
        let result = want.result.as_mut().unwrap();
        result["replans"] = json!(n);
        result["replanned_at"] = json!(T0 + 5 + n);
        assert_eq!(count(T0 + 1, T0 + 5 + n).await, want);
    }
    assert!(s.build_examinations().await.unwrap().is_empty());
    let examine = crate::kinds::build_examine_job;
    enqueue(s, vec![examine("k1", "2:a"), examine("k2", "2:a")], T0 + 9).await;
    let asked = s.build_examinations().await.unwrap();
    let queued = crate::BuildExamination {
        cache_key: "k1".into(),
        state: JobState::Queued,
        finished_at: None,
        stamp: "2:a".into(),
    };
    assert_eq!(asked, [queued], "of failed keys");
}

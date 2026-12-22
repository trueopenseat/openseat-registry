//! E06 story 6.1: build keys are written once (the first result wins), a
//! built key can turn failed, and job outputs belong to their job.

use super::{Dedupe, T0, digest, enqueue, lease_query, new_job};
use crate::model::{Blob, BuildKey, BuildState, Job};
use crate::repo::{Store, StoreError};

/// A build job leased now (lease 60 s).
async fn leased<S: Store>(s: &S, key: &str) -> Job {
    enqueue(s, vec![new_job("build", key, 60, Dedupe::RearmOnDead)], T0).await;
    s.lease_jobs(&lease_query(&["build"], &[], 1), T0)
        .await
        .unwrap()
        .remove(0)
}

fn key(cache_key: &str, state: BuildState, binary: Option<u8>, job: &Job) -> BuildKey {
    BuildKey {
        cache_key: cache_key.to_owned(),
        source_digest: digest(1),
        package: "acmeutils".into(),
        version: "1.2.0".into(),
        target: "ubuntu-24.04-x86_64".into(),
        r_minor: "4.5".into(),
        image_digest: "sha256:aa".into(),
        state,
        binary: binary.map(|n| (digest(n), 10)),
        provenance: binary.map(|_| serde_json::json!({ "r_version": "4.5.1" })),
        failure: None,
        job_id: Some(job.id),
        created_at: T0,
        updated_at: T0,
    }
}

pub async fn build_keys_are_written_once<S: Store>(s: &S) {
    let j1 = leased(s, "build:k1").await;
    let (f1, now) = (j1.fencing, T0 + 1);
    let first = s
        .record_build_key(&key("build:k1", BuildState::Built, Some(2), &j1), f1, now)
        .await
        .unwrap();
    assert_eq!(first.binary, Some((digest(2), 10)));
    // A late second result for the key changes nothing.
    let again = s
        .record_build_key(&key("build:k1", BuildState::Built, Some(3), &j1), f1, now)
        .await
        .unwrap();
    assert_eq!(again, first);
    assert_eq!(s.build_key("build:k1").await.unwrap(), Some(first.clone()));
    assert_eq!(s.build_by_binary(digest(2)).await.unwrap(), Some(first));
    assert_eq!(s.build_by_binary(digest(3)).await.unwrap(), None);
    let j2 = leased(s, "build:k2").await;
    let failed = s
        .record_build_key(
            &key("build:k2", BuildState::Failed, None, &j2),
            j2.fencing,
            now,
        )
        .await
        .unwrap();
    assert_eq!(failed.state, BuildState::Failed);
    assert_eq!(s.builds_of_source(digest(1)).await.unwrap().len(), 2);
    let why = serde_json::json!({ "class": "compile" });
    assert!(s.fail_build_key("build:k1", &why, T0 + 1).await.unwrap());
    assert!(
        !s.fail_build_key("build:k1", &why, T0 + 2).await.unwrap(),
        "once"
    );
    let k1 = s.build_key("build:k1").await.unwrap().unwrap();
    assert_eq!((k1.state, k1.failure), (BuildState::Failed, Some(why)));
    assert_eq!(
        s.build_by_binary(digest(2)).await.unwrap(),
        None,
        "built only"
    );

    let blob = Blob {
        digest: digest(9),
        size: 42,
        created_at: T0,
    };
    s.put_job_output(j1.id, f1, &blob, now).await.unwrap();
    s.put_job_output(j1.id, f1, &blob, now).await.unwrap();
    assert_eq!(s.job_output(j1.id, digest(9)).await.unwrap(), Some(42));
    assert_eq!(s.job_output(j2.id, digest(9)).await.unwrap(), None);
}

/// Story 6.1 review F59: a key and an output are written only under the
/// job's current lease, checked in the writing transaction.
pub async fn build_writes_are_fenced<S: Store>(s: &S) {
    let j = leased(s, "build:k3").await;
    let blob = Blob {
        digest: digest(8),
        size: 7,
        created_at: T0,
    };
    let k = key("build:k3", BuildState::Built, Some(4), &j);
    for (fencing, now) in [(j.fencing + 1, T0 + 1), (j.fencing, T0 + 60_001)] {
        let e = s.record_build_key(&k, fencing, now).await.unwrap_err();
        assert!(matches!(e, StoreError::LeaseLost { .. }), "{e:?}");
        let e = s
            .put_job_output(j.id, fencing, &blob, now)
            .await
            .unwrap_err();
        assert!(matches!(e, StoreError::LeaseLost { .. }), "{e:?}");
    }
    assert_eq!(s.build_key("build:k3").await.unwrap(), None);
    assert_eq!(s.job_output(j.id, digest(8)).await.unwrap(), None);
    assert!(s.record_build_key(&k, j.fencing, T0 + 1).await.is_ok());
}

fn dep(key: &str) -> crate::model::BuildDep {
    crate::model::BuildDep {
        cache_key: key.to_owned(),
        package: format!("pkg-{key}"),
        version: "1.0".into(),
    }
}

fn parked_job(key: &str) -> crate::model::NewJob {
    let mut j = new_job("build", key, 60, Dedupe::RearmOnDead);
    j.not_before = Some(crate::model::PARKED);
    j
}

/// Story 6.2: a parked build is leased only once every key it waits on is
/// built, and is blocked (dead, `build.blocked_by`, never leased) by one
/// that failed, whether it failed before the wait was written or after.
pub async fn build_waits_release_and_block<S: Store>(s: &S) {
    use crate::model::{BUILD_BLOCKED_BY, BuildWrite, Outbox};
    use registry_types::JobState;
    let mut ob = Outbox::new();
    ob.job(new_job("build", "build:d1", 60, Dedupe::RearmOnDead));
    ob.job(new_job("build", "build:d2", 60, Dedupe::RearmOnDead));
    ob.job(parked_job("build:w"));
    ob.build(BuildWrite::Wait {
        cache_key: "build:w".into(),
        deps: vec![dep("build:d1"), dep("build:d2")],
        payload: serde_json::json!({}),
    });
    s.write_outbox(ob, T0).await.unwrap();
    let got = s
        .lease_jobs(&lease_query(&["build"], &[], 10), T0)
        .await
        .unwrap();
    let mut keys: Vec<&str> = got.iter().map(|j| j.idempotency_key.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["build:d1", "build:d2"], "the waiter is parked");
    let (d1, d2) = (&got[0], &got[1]);
    for (i, j) in [d1, d2].into_iter().enumerate() {
        s.record_build_key(
            &key(
                &j.idempotency_key,
                BuildState::Built,
                Some(20 + u8::try_from(i).unwrap()),
                j,
            ),
            j.fencing,
            T0 + 1,
        )
        .await
        .unwrap();
        let next = s
            .lease_jobs(&lease_query(&["build"], &[], 10), T0 + 2)
            .await
            .unwrap();
        if i == 0 {
            assert!(next.is_empty(), "one dependency is still unbuilt");
        } else {
            assert_eq!(next.len(), 1, "released with its last dependency");
            assert_eq!(next[0].idempotency_key, "build:w");
        }
    }

    // A dependency failing blocks its waiter.
    let mut ob = Outbox::new();
    ob.job(new_job("build", "build:d3", 60, Dedupe::RearmOnDead));
    ob.job(parked_job("build:w2"));
    ob.build(BuildWrite::Wait {
        cache_key: "build:w2".into(),
        deps: vec![dep("build:d3")],
        payload: serde_json::json!({}),
    });
    s.write_outbox(ob, T0).await.unwrap();
    let d3 = s
        .lease_jobs(&lease_query(&["build"], &[], 10), T0 + 3)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(d3.idempotency_key, "build:d3");
    s.record_build_key(
        &key("build:d3", BuildState::Failed, None, &d3),
        d3.fencing,
        T0 + 4,
    )
    .await
    .unwrap();
    let w2 = s.job_by_key("build", "build:w2").await.unwrap().unwrap();
    assert_eq!(w2.state, JobState::Dead);
    assert_eq!(w2.attempts, 0, "never attempted");
    assert!(
        w2.last_error
            .as_deref()
            .unwrap()
            .starts_with(BUILD_BLOCKED_BY),
        "{:?}",
        w2.last_error
    );
    assert_eq!(
        w2.result.as_ref().unwrap()["blocked_by"]["cache_key"],
        "build:d3"
    );

    // A wait on a key failed already blocks at once; on keys all built, it
    // releases at once; a job not parked is left alone.
    let mut ob = Outbox::new();
    ob.job(parked_job("build:w3"));
    ob.build(BuildWrite::Wait {
        cache_key: "build:w3".into(),
        deps: vec![dep("build:d1"), dep("build:d3")],
        payload: serde_json::json!({}),
    });
    ob.job(parked_job("build:w4"));
    ob.build(BuildWrite::Wait {
        cache_key: "build:w4".into(),
        deps: vec![dep("build:d1"), dep("build:d2")],
        payload: serde_json::json!({}),
    });
    ob.job(new_job("build", "build:w5", 60, Dedupe::RearmOnDead));
    ob.build(BuildWrite::Wait {
        cache_key: "build:w5".into(),
        deps: vec![dep("build:never")],
        payload: serde_json::json!({}),
    });
    s.write_outbox(ob, T0 + 5).await.unwrap();
    let w3 = s.job_by_key("build", "build:w3").await.unwrap().unwrap();
    assert_eq!(w3.state, JobState::Dead);
    let got = s
        .lease_jobs(&lease_query(&["build"], &[], 10), T0 + 6)
        .await
        .unwrap();
    let mut keys: Vec<&str> = got.iter().map(|j| j.idempotency_key.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["build:w4", "build:w5"]);
}

/// Story 6.2: `build.max_concurrent` and the daily budget's band limit,
/// applied to the capped kind only.
pub async fn build_lease_caps_hold<S: Store>(s: &S) {
    use crate::model::LeaseCap;
    let mut jobs = Vec::new();
    for i in 0..3 {
        jobs.push(new_job(
            "build",
            &format!("build:h{i}"),
            60,
            Dedupe::RearmOnDead,
        ));
        jobs.push(new_job(
            "build",
            &format!("build:r{i}"),
            66,
            Dedupe::RearmOnDead,
        ));
    }
    jobs.push(new_job("scan", "scan:x", 70, Dedupe::Forever));
    enqueue(s, jobs, T0).await;
    let capped = |max_leased: Option<usize>, max_priority: Option<i64>| {
        let mut q = lease_query(&["build", "scan"], &[], 10);
        q.cap = Some(LeaseCap {
            kind: "build".into(),
            max_leased,
            max_priority,
        });
        q
    };
    let got = s.lease_jobs(&capped(Some(4), None), T0).await.unwrap();
    let builds = got.iter().filter(|j| j.kind == "build").count();
    assert_eq!(builds, 4, "{got:?}");
    assert_eq!(got.iter().filter(|j| j.kind == "scan").count(), 1);
    assert!(
        s.lease_jobs(&capped(Some(4), None), T0)
            .await
            .unwrap()
            .is_empty(),
        "four are leased"
    );
    // Once those leases expired they no longer count; the budget limits
    // the band: of r1, r2 (66) and h3 (60), only h3.
    let later = T0 + 120_000;
    enqueue(
        s,
        vec![new_job("build", "build:h3", 60, Dedupe::RearmOnDead)],
        later,
    )
    .await;
    let got = s
        .lease_jobs(&capped(Some(4), Some(62)), later)
        .await
        .unwrap();
    let keys: Vec<&str> = got.iter().map(|j| j.idempotency_key.as_str()).collect();
    assert_eq!(keys, ["build:h3"]);
}

/// Story 6.2: requests keep the better tier, watches are dropped per
/// package, attempts add up CPU time.
pub async fn build_requests_watches_and_attempts<S: Store>(s: &S) {
    use crate::model::{BuildRequest, BuildWrite, Outbox};
    use registry_types::id::{DecisionId, JobId, RepoId};
    let (repo, d) = (RepoId::new(), DecisionId::new());
    let req = |tier: &str| {
        BuildWrite::Request(BuildRequest {
            repo,
            package: "appr".into(),
            version: "*".into(),
            target: "ubuntu-24.04-x86_64".into(),
            r_minor: "4.5".into(),
            tier: tier.into(),
        })
    };
    let mut ob = Outbox::new();
    ob.build(req("ranked"));
    ob.build(req("on_demand"));
    ob.build(req("ranked"));
    ob.build(BuildWrite::Watch {
        repo,
        package: "depa".into(),
        decision: d,
    });
    s.write_outbox(ob, T0).await.unwrap();
    let got = s.build_requests(repo, "appr").await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].tier, "on_demand");
    assert_eq!(s.build_watches(repo, "depa").await.unwrap(), [d]);
    let mut ob = Outbox::new();
    ob.build(BuildWrite::Unwatch {
        repo,
        package: "depa".into(),
    });
    s.write_outbox(ob, T0).await.unwrap();
    assert!(s.build_watches(repo, "depa").await.unwrap().is_empty());

    let (j1, j2) = (JobId::new(), JobId::new());
    s.start_build_attempt(j1, 1, 2, 10_000, T0).await.unwrap();
    s.start_build_attempt(j2, 1, 1, 10_000, T0).await.unwrap();
    // j1 runs 1 s at 2 CPUs; j2 is still running at T0 + 3 s.
    s.finish_build_attempt(j1, T0 + 1_000).await.unwrap();
    assert_eq!(s.build_cpu_ms(T0, T0 + 3_000).await.unwrap(), 2_000 + 3_000);
    // An unfinished attempt counts up to its timeout; a new attempt ends
    // the previous one.
    assert_eq!(
        s.build_cpu_ms(T0, T0 + 60_000).await.unwrap(),
        2_000 + 10_000
    );
    s.start_build_attempt(j2, 2, 1, 10_000, T0 + 4_000)
        .await
        .unwrap();
    assert_eq!(
        s.build_cpu_ms(T0, T0 + 5_000).await.unwrap(),
        2_000 + 4_000 + 1_000
    );
    assert_eq!(s.build_cpu_ms(T0 + 1, T0 + 5_000).await.unwrap(), 1_000);
}

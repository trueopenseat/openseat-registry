//! E06 story 6.1: build keys are written once (the first result wins), a
//! built key can turn failed, and job outputs belong to their job.

use super::{Dedupe, T0, digest, enqueue, lease_query, new_job};
use crate::model::{Blob, BuildKey, BuildState, Job, NewJob, Outbox};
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
        .record_build_key(
            &key("build:k1", BuildState::Built, Some(2), &j1),
            f1,
            Outbox::new(),
            now,
        )
        .await
        .unwrap();
    assert_eq!(first.binary, Some((digest(2), 10)));
    // A late second result for the key changes nothing.
    let again = s
        .record_build_key(
            &key("build:k1", BuildState::Built, Some(3), &j1),
            f1,
            Outbox::new(),
            now,
        )
        .await
        .unwrap();
    assert_eq!(again, first);
    assert_eq!(s.build_key("build:k1").await.unwrap(), Some(first.clone()));
    assert_eq!(s.builds_by_binary(digest(2)).await.unwrap(), [first]);
    assert!(s.builds_by_binary(digest(3)).await.unwrap().is_empty());
    let j2 = leased(s, "build:k2").await;
    let failed = s
        .record_build_key(
            &key("build:k2", BuildState::Failed, None, &j2),
            j2.fencing,
            Outbox::new(),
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
        s.builds_by_binary(digest(2)).await.unwrap(),
        [],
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
        let e = s
            .record_build_key(&k, fencing, Outbox::new(), now)
            .await
            .unwrap_err();
        assert!(matches!(e, StoreError::LeaseLost { .. }), "{e:?}");
        let e = s
            .put_job_output(j.id, fencing, &blob, now)
            .await
            .unwrap_err();
        assert!(matches!(e, StoreError::LeaseLost { .. }), "{e:?}");
    }
    assert_eq!(s.build_key("build:k3").await.unwrap(), None);
    assert_eq!(s.job_output(j.id, digest(8)).await.unwrap(), None);
    assert!(
        s.record_build_key(&k, j.fencing, Outbox::new(), T0 + 1)
            .await
            .is_ok()
    );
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
            Outbox::new(),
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
        Outbox::new(),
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

/// What a plan's writes left of each build of `keys`, `prefix` taken out:
/// two sets of builds that went the same way compare equal.
async fn left<S: Store>(s: &S, prefix: &str, keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for k in keys {
        let j = s.job_by_key("build", &format!("{prefix}{k}")).await;
        let j = j.unwrap().unwrap_or_else(|| panic!("{prefix}{k}"));
        out.push(
            format!(
                "{k}: {:?} band {} attempts {} from {} payload {} pool {:?} caps {:?} error {:?} result {:?}",
                j.state,
                j.priority,
                j.attempts,
                j.not_before,
                j.payload,
                j.pool,
                j.capabilities_required,
                j.last_error,
                j.result
            )
            .replace(prefix, ""),
        );
    }
    let mut subjects: Vec<String> = s
        .build_subjects(None)
        .await
        .unwrap()
        .iter()
        .filter(|b| b.cache_key.starts_with(prefix))
        .map(|b| format!("{} of {} {}", b.cache_key, b.package, b.version).replace(prefix, ""))
        .collect();
    subjects.sort();
    out.extend(subjects);
    out
}

/// Story 6.5 (F483): the builds and waits of one plan are written in sets.
/// They end as they do written one by one, whatever is there already: new
/// ones, parked ones asked for again, alike or not, raised ones, dead ones
/// queued again, and waits that release, block, or block one another.
pub async fn builds_written_in_sets_end_alike<S: Store>(s: &S) {
    use crate::model::{BuildDep, BuildWrite, Outbox};
    const NEW: &[&str] = &[
        "waits", "chain", "free", "alone", "blocked", "after-it", "on-dead", "on-none", "leased",
    ];
    const OLD: &[&str] = &["again", "changed", "moved", "raised", "requeued", "running"];
    let payload = |k: &str, n: i64| {
        serde_json::json!({ "source": { "package": k, "version": "1.0" },
            "target": "ubuntu-24.04-x86_64", "r_minor": "4.5", "n": n })
    };
    // One wait: the job parked, its dependencies and its payload.
    let wait = |p: &str, k: &str, on: &[&str], n: i64, band: i64| {
        let mut job = parked_job(&format!("{p}{k}"));
        job.priority = band;
        job.payload = payload(k, n);
        let w = BuildWrite::Wait {
            cache_key: format!("{p}{k}"),
            deps: on
                .iter()
                .map(|d| BuildDep {
                    package: (*d).to_owned(),
                    ..dep(&format!("{p}{d}"))
                })
                .collect(),
            payload: payload(k, n),
        };
        (job, w)
    };
    // Leased now, whatever else is queued.
    let lease = async |k: String| {
        let all = lease_query(&["build"], &[], 100);
        let got = s.lease_jobs(&all, T0 + 2).await.unwrap();
        got.into_iter().find(|j| j.idempotency_key == k).unwrap()
    };
    let begun = async |k: String| {
        let job = new_job("build", &k, 60, Dedupe::RearmOnDead);
        enqueue(s, vec![job], T0).await;
        lease(k).await
    };
    let mut ends = Vec::new();
    for (p, together) in [("each/", false), ("sets/", true)] {
        // What is there: a built, a failed, a dead, a queued and a leased
        // build, and those of an earlier plan.
        for (k, state) in [("built", BuildState::Built), ("failed", BuildState::Failed)] {
            let j = begun(format!("{p}{k}")).await;
            let binary = (state == BuildState::Built).then_some(if together { 71 } else { 72 });
            let b = key(&j.idempotency_key, state, binary, &j);
            s.record_build_key(&b, j.fencing, Outbox::new(), T0 + 2)
                .await
                .unwrap();
        }
        let j = begun(format!("{p}dead")).await;
        s.kill_job(j.id, j.fencing, "build.inputs_unpublished", T0)
            .await
            .unwrap();
        let running = begun(format!("{p}running")).await;
        let queued = new_job("build", &format!("{p}queued"), 60, Dedupe::RearmOnDead);
        enqueue(s, vec![queued], T0).await;
        let mut ob = Outbox::new();
        for (k, on) in [
            ("again", &["queued"][..]),
            ("changed", &["queued"]),
            ("moved", &["running"]),
            ("raised", &["queued"]),
            ("requeued", &["dead"]),
        ] {
            let (job, w) = wait(p, k, on, 1, 63);
            ob.job(job);
            ob.build(w);
        }
        s.write_outbox(ob, T0).await.unwrap();

        // The plan. Written one by one, every job is there before its wait.
        let plan = [
            wait(p, "waits", &["built", "queued"], 1, 63),
            wait(p, "chain", &["waits", "running"], 1, 63),
            wait(p, "free", &["built"], 1, 63),
            wait(p, "alone", &[], 1, 63),
            wait(p, "blocked", &["queued", "failed"], 1, 63),
            wait(p, "after-it", &["blocked"], 1, 63),
            wait(p, "on-dead", &["dead"], 1, 63),
            wait(p, "on-none", &["never"], 1, 63),
            wait(p, "leased", &["requeued"], 1, 63),
            wait(p, "again", &["queued"], 1, 63),
            wait(p, "changed", &["queued"], 2, 63),
            wait(p, "moved", &["queued"], 1, 63),
            wait(p, "raised", &["queued"], 1, 60),
            wait(p, "requeued", &["queued"], 1, 63),
            wait(p, "running", &["queued"], 1, 63),
        ];
        if together {
            let mut ob = Outbox::new();
            for (job, w) in plan {
                ob.job(job);
                ob.build(w);
            }
            s.write_outbox(ob, T0 + 1).await.unwrap();
        } else {
            let (jobs, waits): (Vec<_>, Vec<_>) = plan.into_iter().unzip();
            for j in jobs {
                enqueue(s, vec![j], T0 + 1).await;
            }
            for w in waits {
                let mut ob = Outbox::new();
                ob.build(w);
                s.write_outbox(ob, T0 + 1).await.unwrap();
            }
        }
        let keys: Vec<&str> = NEW.iter().chain(OLD).copied().collect();
        let planned = left(s, p, &keys).await;
        // The edges: what each waits on, by what its end lets go.
        let mut after = Vec::new();
        let queued = lease(format!("{p}queued")).await;
        for j in [queued, running] {
            let b = key(&j.idempotency_key, BuildState::Built, Some(73), &j);
            s.record_build_key(&b, j.fencing, Outbox::new(), T0 + 3)
                .await
                .unwrap();
            after.extend(left(s, p, &keys).await);
        }
        ends.push((planned, after));
    }
    let (set, one) = (ends.pop().unwrap(), ends.pop().unwrap());
    assert_eq!(set.0, one.0);
    assert_eq!(set.1, one.1);
    // Built, failed, dead, leased and waiting ones, for counting.
    s.fill_build_subjects().await.unwrap();
    counted_alike(s, "ubuntu-24.04-x86_64").await;
}

/// The build subjects of `target` read for counting: all of them, with what
/// is counted.
async fn counted_alike<S: Store>(s: &S, target: &str) {
    let mut counted = s.build_subjects_counted(target).await.unwrap();
    counted.sort_by(|a, b| a.cache_key.cmp(&b.cache_key));
    let whole = s.build_subjects(Some(target)).await.unwrap();
    let built = |b: &crate::model::BuildSubject| b.key_state.is_some();
    let brief = |all: &[crate::model::BuildSubject]| -> Vec<String> {
        let one = |b: &crate::model::BuildSubject| {
            let tries = if b.key_state.is_some() { 0 } else { b.attempts };
            format!(
                "{} {} {} {} {} planned {} built {} tries {tries}",
                b.cache_key,
                b.package,
                b.version,
                b.target,
                b.r_minor,
                b.created_at,
                built(b)
            )
        };
        all.iter().map(one).collect()
    };
    assert!(!whole.is_empty());
    assert_eq!(brief(&counted), brief(&whole));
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
            spare_from: None,
            per_capability: vec![],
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
        missing: false,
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
        decisions: vec![d],
    });
    s.write_outbox(ob, T0).await.unwrap();
    assert!(s.build_watches(repo, "depa").await.unwrap().is_empty());

    let (j1, j2) = (JobId::new(), JobId::new());
    s.start_build_attempt(j1, 1, 2, 10_000, T0).await.unwrap();
    s.start_build_attempt(j2, 1, 1, 10_000, T0).await.unwrap();
    // j1 runs 1 s at 2 CPUs; j2 is still running at T0 + 3 s.
    s.end_build_attempt(j1, 1, "built", None, T0 + 1_000)
        .await
        .unwrap();
    assert_eq!(
        s.build_cpu_ms(T0, T0 + 3_000, 0).await.unwrap(),
        2_000 + 3_000
    );
    // An unfinished attempt counts up to its timeout; a new attempt ends
    // the previous one.
    assert_eq!(
        s.build_cpu_ms(T0, T0 + 60_000, 0).await.unwrap(),
        2_000 + 10_000
    );
    s.start_build_attempt(j2, 2, 1, 10_000, T0 + 4_000)
        .await
        .unwrap();
    assert_eq!(
        s.build_cpu_ms(T0, T0 + 5_000, 0).await.unwrap(),
        2_000 + 4_000 + 1_000
    );
    assert_eq!(s.build_cpu_ms(T0 + 1, T0 + 5_000, 0).await.unwrap(), 1_000);
}

/// Story 6.2 review F201: a dependency whose build job ends with no key
/// recorded (dead: killed or out of attempts; done: cancelled) blocks its
/// waiters instead of leaving them parked for good, a wait written on such
/// a key blocks at once, and a job blocked so blocks its own waiters.
pub async fn build_waits_end_with_a_dead_dependency<S: Store>(s: &S) {
    use crate::model::{BuildWrite, Outbox};
    use registry_types::JobState;
    let wait = |ob: &mut Outbox, w: &str, on: &str| {
        ob.job(parked_job(w));
        ob.build(BuildWrite::Wait {
            cache_key: w.into(),
            deps: vec![dep(on)],
            payload: serde_json::json!({}),
        });
    };
    let blocked = |j: &Job, by: &str| {
        assert_eq!(j.state, JobState::Dead, "{j:?}");
        assert_eq!(j.attempts, 0, "never attempted");
        let b = &j.result.as_ref().unwrap()["blocked_by"];
        assert_eq!(b["cache_key"], by, "{j:?}");
        assert_eq!(b["reason"], "job_ended", "{j:?}");
    };
    let mut ob = Outbox::new();
    ob.job(new_job("build", "build:x1", 60, Dedupe::RearmOnDead));
    wait(&mut ob, "build:y1", "build:x1");
    s.write_outbox(ob, T0).await.unwrap();
    let x1 = s
        .lease_jobs(&lease_query(&["build"], &[], 10), T0)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(x1.idempotency_key, "build:x1");
    s.kill_job(x1.id, x1.fencing, "build.inputs_unpublished", T0 + 1)
        .await
        .unwrap();
    blocked(
        &s.job_by_key("build", "build:y1").await.unwrap().unwrap(),
        "build:x1",
    );
    // A wait written later on the dead key blocks at once.
    let mut ob = Outbox::new();
    wait(&mut ob, "build:y2", "build:x1");
    s.write_outbox(ob, T0 + 2).await.unwrap();
    blocked(
        &s.job_by_key("build", "build:y2").await.unwrap().unwrap(),
        "build:x1",
    );
    // Cancelled: done with no key.
    let mut ob = Outbox::new();
    ob.job(new_job("build", "build:x3", 60, Dedupe::RearmOnDead));
    wait(&mut ob, "build:y3", "build:x3");
    s.write_outbox(ob, T0 + 3).await.unwrap();
    let x3 = s
        .lease_jobs(&lease_query(&["build"], &[], 10), T0 + 3)
        .await
        .unwrap()
        .remove(0);
    s.complete_job(x3.id, x3.fencing, "build:x3", None, Outbox::new(), T0 + 4)
        .await
        .unwrap();
    blocked(
        &s.job_by_key("build", "build:y3").await.unwrap().unwrap(),
        "build:x3",
    );
    // Out of attempts; z4 waits on y4 only (another repository's view of
    // the closure): blocked by y4 in turn.
    let mut ob = Outbox::new();
    let mut x4 = new_job("build", "build:x4", 60, Dedupe::RearmOnDead);
    x4.max_attempts = 1;
    ob.job(x4);
    wait(&mut ob, "build:y4", "build:x4");
    wait(&mut ob, "build:z4", "build:y4");
    s.write_outbox(ob, T0 + 5).await.unwrap();
    let x4 = s
        .lease_jobs(&lease_query(&["build"], &[], 10), T0 + 5)
        .await
        .unwrap()
        .remove(0);
    let after = s
        .fail_job(x4.id, x4.fencing, "lease expired", 0, T0 + 6)
        .await
        .unwrap();
    assert_eq!(after.state, JobState::Dead);
    blocked(
        &s.job_by_key("build", "build:y4").await.unwrap().unwrap(),
        "build:x4",
    );
    blocked(
        &s.job_by_key("build", "build:z4").await.unwrap().unwrap(),
        "build:y4",
    );
    // A dependency whose key is recorded releases as before.
    let mut ob = Outbox::new();
    ob.job(new_job("build", "build:x5", 60, Dedupe::RearmOnDead));
    wait(&mut ob, "build:y5", "build:x5");
    s.write_outbox(ob, T0 + 7).await.unwrap();
    let x5 = s
        .lease_jobs(&lease_query(&["build"], &[], 10), T0 + 7)
        .await
        .unwrap()
        .remove(0);
    s.record_build_key(
        &key("build:x5", BuildState::Built, Some(50), &x5),
        x5.fencing,
        Outbox::new(),
        T0 + 8,
    )
    .await
    .unwrap();
    s.complete_job(x5.id, x5.fencing, "build:x5", None, Outbox::new(), T0 + 8)
        .await
        .unwrap();
    let y5 = s.job_by_key("build", "build:y5").await.unwrap().unwrap();
    assert_eq!(y5.state, JobState::Queued);
    assert_eq!(y5.not_before, T0 + 8, "released");
}

/// Story 6.2 review F202: a plan that found a package missing, committing
/// after that package was published, queues its re-plan at once instead
/// of a watch nobody fires; dropping watches drops only those the plan
/// read.
pub async fn build_watches_are_not_lost<S: Store>(s: &S) {
    use super::{org_and_repo, publish_file};
    use crate::model::{BuildWrite, Outbox};
    use registry_types::id::DecisionId;
    let (_, r) = org_and_repo(s, "watched").await;
    let (x, y, z) = (DecisionId::new(), DecisionId::new(), DecisionId::new());
    let watch = |decision, missing| BuildWrite::Watch {
        repo: r.id,
        package: "depp".into(),
        decision,
        missing,
    };
    let mut ob = Outbox::new();
    ob.build(watch(x, true));
    s.write_outbox(ob, T0).await.unwrap();
    assert_eq!(s.build_watches(r.id, "depp").await.unwrap(), [x]);
    // y watches after the plan of depp read [x]: its Unwatch keeps y.
    let mut ob = Outbox::new();
    ob.build(watch(y, false));
    ob.build(BuildWrite::Unwatch {
        repo: r.id,
        package: "depp".into(),
        decisions: vec![x],
    });
    s.write_outbox(ob, T0 + 1).await.unwrap();
    assert_eq!(s.build_watches(r.id, "depp").await.unwrap(), [y]);
    publish_file(s, &r, "depp", "1.0", Some("depp_1.0.tar.gz"), digest(40)).await;
    let mut ob = Outbox::new();
    ob.build(watch(z, true));
    s.write_outbox(ob, T0 + 2).await.unwrap();
    assert_eq!(s.build_watches(r.id, "depp").await.unwrap(), [y]);
    let replan = s
        .job_by_key("build.plan", &format!("build.plan:{z}:replan"))
        .await
        .unwrap();
    assert!(replan.is_some(), "queued at once");
}

/// Story 6.2 review F228, F229: an attempt counts no longer than its
/// timeout, even when only its job's next grant ended it, and an attempt
/// running across the start of the day counts from then.
pub async fn build_attempts_are_clamped<S: Store>(s: &S) {
    use registry_types::id::JobId;
    let j = JobId::new();
    s.start_build_attempt(j, 1, 1, 10_000, T0).await.unwrap();
    // Its runner died; the next grant, an hour later, ends it.
    s.start_build_attempt(j, 2, 1, 10_000, T0 + 3_600_000)
        .await
        .unwrap();
    assert_eq!(s.build_cpu_ms(T0, T0 + 3_600_000, 0).await.unwrap(), 10_000);
    // Midnight at `day`: k began 5 s before and runs on.
    let day = T0 + 10_000_000;
    let k = JobId::new();
    s.start_build_attempt(k, 1, 2, 60_000, day - 5_000)
        .await
        .unwrap();
    assert_eq!(
        s.build_cpu_ms(day, day + 10_000, 60_000).await.unwrap(),
        2 * 10_000
    );
}

/// Story 6.2 review F232: ranked requests not written again by the latest
/// ranking are dropped; other tiers stay.
pub async fn build_ranked_requests_are_pruned<S: Store>(s: &S) {
    use crate::model::{BuildRequest, BuildWrite, Outbox};
    use registry_types::id::RepoId;
    let repo = RepoId::new();
    let req = |package: &str, tier: &str| {
        BuildWrite::Request(BuildRequest {
            repo,
            package: package.into(),
            version: "*".into(),
            target: "ubuntu-24.04-x86_64".into(),
            r_minor: "4.5".into(),
            tier: tier.into(),
        })
    };
    let mut ob = Outbox::new();
    ob.build(req("gone", "ranked"));
    ob.build(req("kept", "ranked"));
    ob.build(req("asked", "on_demand"));
    // Story 6.5: a request of a target or minor the ranking does not write
    // now (switched off) is kept.
    for (target, minor) in [("rhel-8-arm64", "4.5"), ("ubuntu-24.04-x86_64", "4.3")] {
        ob.build(BuildWrite::Request(BuildRequest {
            repo,
            package: "off".into(),
            version: "*".into(),
            target: target.into(),
            r_minor: minor.into(),
            tier: "ranked".into(),
        }));
    }
    s.write_outbox(ob, T0).await.unwrap();
    let mut ob = Outbox::new();
    ob.build(req("kept", "ranked"));
    ob.build(BuildWrite::PruneRequests {
        repo,
        tier: "ranked".into(),
        before: T0 + 10,
        scope: vec![("ubuntu-24.04-x86_64".into(), "4.5".into())],
    });
    s.write_outbox(ob, T0 + 10).await.unwrap();
    assert!(
        s.requested_sources(repo, None).await.unwrap().is_empty(),
        "requested, nothing published"
    );
    requested_sources_are_the_published_ones(s).await;
    assert!(s.build_requests(repo, "gone").await.unwrap().is_empty());
    assert_eq!(s.build_requests(repo, "kept").await.unwrap().len(), 1);
    assert_eq!(s.build_requests(repo, "off").await.unwrap().len(), 2);
    assert_eq!(s.build_requests(repo, "asked").await.unwrap().len(), 1);
}

/// A request names a repository's published, non-derived source files: its
/// own version's, or every version's for `*`; read for one package, or for
/// all requests of any version.
async fn requested_sources_are_the_published_ones<S: Store>(s: &S) {
    use super::{digest, org_and_repo, publish_file};
    use crate::model::{BuildRequest, BuildWrite, Outbox};
    let (_, r) = org_and_repo(s, "requested").await;
    let (_, other) = org_and_repo(s, "requested-other").await;
    let mut ob = Outbox::new();
    for (package, version) in [("any", "*"), ("one", "1.0"), ("none", "*")] {
        for minor in ["4.4", "4.5"] {
            ob.build(BuildWrite::Request(BuildRequest {
                repo: r.id,
                package: package.into(),
                version: version.into(),
                target: "t".into(),
                r_minor: minor.into(),
                tier: "ranked".into(),
            }));
        }
    }
    s.write_outbox(ob, T0).await.unwrap();
    let mut ids = Vec::new();
    for (i, (package, version)) in [
        ("any", "1.0"),
        ("any", "2.0"),
        ("one", "1.0"),
        ("one", "2.0"),
    ]
    .into_iter()
    .enumerate()
    {
        let file = format!("{package}_{version}.tar.gz");
        let n = u8::try_from(i).unwrap() + 40;
        ids.push(
            publish_file(s, &r, package, version, Some(&file), digest(n))
                .await
                .id,
        );
    }
    // Not sources of a request: a binary of `any`, and another repository's.
    publish_file(
        s,
        &r,
        "any",
        "3.0",
        Some("t/4.5/any_3.0.tar.gz"),
        digest(50),
    )
    .await;
    publish_file(
        s,
        &other,
        "none",
        "1.0",
        Some("none_1.0.tar.gz"),
        digest(51),
    )
    .await;
    let row =
        |q: &str, p: &str, v: &str, i: usize| (q.to_owned(), p.to_owned(), v.to_owned(), ids[i]);
    assert_eq!(
        s.requested_sources(r.id, None).await.unwrap(),
        [row("*", "any", "1.0", 0), row("*", "any", "2.0", 1)]
    );
    assert_eq!(
        s.requested_sources(r.id, Some("one")).await.unwrap(),
        [row("1.0", "one", "1.0", 2)]
    );
    assert!(
        s.requested_sources(r.id, Some("none"))
            .await
            .unwrap()
            .is_empty()
    );
}

/// Story 6.2 review F220: leasers racing for the last places of
/// `build.max_concurrent` (several runners, several replicas) never take
/// more than the cap between them.
pub async fn build_lease_caps_hold_concurrently<S: Store + Send + Sync>(s: &S) {
    use crate::model::LeaseCap;
    for round in 0..5 {
        let jobs = (0..8)
            .map(|i| {
                new_job(
                    "build",
                    &format!("build:c{round}:{i}"),
                    60,
                    Dedupe::RearmOnDead,
                )
            })
            .collect();
        // Each round's leases have expired by the next one's time.
        let now = T0 + round * 1_000_000;
        enqueue(s, jobs, now).await;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let mut tasks = Vec::new();
        for w in 0..8 {
            let s = s.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                let mut q = lease_query(&["build"], &[], 4);
                q.holder = format!("runner-{w}");
                q.cap = Some(LeaseCap {
                    kind: "build".into(),
                    max_leased: Some(4),
                    max_priority: None,
                    spare_from: None,
                    per_capability: vec![],
                });
                barrier.wait().await;
                s.lease_jobs(&q, now).await.unwrap().len()
            }));
        }
        let mut total = 0;
        for t in tasks {
            total += t.await.unwrap();
        }
        assert_eq!(total, 4, "round {round}: four leased between them");
    }
}

/// E06 story 6.3: every planned build has its subject; failures are read
/// from keys and dead jobs with their retries and attempts; a triage is
/// written only for the failure as it is, with its event; a dead build is
/// queued again once (counted); attempts end with their outcome, and one a
/// new grant ends lost its lease.
pub async fn build_subjects_triage_and_retry<S: Store>(s: &S) {
    use crate::model::{BuildTriage, BuildWrite, NewEvent, Outbox};
    use registry_types::{JobState, Principal};
    let payload = |p: &str| {
        serde_json::json!({
            "source": { "package": p, "version": "1.0" },
            "target": "ubuntu-24.04-x86_64",
            "r_minor": "4.5",
        })
    };
    let mut ob = Outbox::new();
    for (k, p) in [("build:s1", "pkga"), ("build:s2", "pkgb")] {
        let mut j = new_job("build", k, 60, Dedupe::RearmOnDead);
        j.max_attempts = 1;
        ob.job(j);
        ob.build(BuildWrite::Wait {
            cache_key: k.into(),
            deps: vec![],
            payload: payload(p),
        });
    }
    s.write_outbox(ob, T0).await.unwrap();
    let all = s.build_subjects(None).await.unwrap();
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(all[0].package, "pkga");
    assert_eq!(all[0].job_state, Some(JobState::Queued));
    assert!(
        s.build_subjects(Some("other")).await.unwrap().is_empty(),
        "by target"
    );
    // s1: attempted, its key failed (compile); s2: leased, its lease lost
    // twice (a grant ends the open attempt), then dead.
    let leased = s
        .lease_jobs(&lease_query(&["build"], &[], 2), T0)
        .await
        .unwrap();
    for j in &leased {
        s.start_build_attempt(j.id, j.fencing, 2, 10_000, T0)
            .await
            .unwrap();
    }
    let j1 = leased
        .iter()
        .find(|j| j.idempotency_key == "build:s1")
        .unwrap();
    let j2 = leased
        .iter()
        .find(|j| j.idempotency_key == "build:s2")
        .unwrap();
    let mut k1 = key("build:s1", BuildState::Failed, None, j1);
    k1.failure = Some(serde_json::json!({ "class": "compile", "message": "x" }));
    k1.updated_at = T0 + 5;
    s.record_build_key(&k1, j1.fencing, Outbox::new(), T0 + 5)
        .await
        .unwrap();
    s.end_build_attempt(j1.id, j1.fencing, "failed", None, T0 + 5)
        .await
        .unwrap();
    s.start_build_attempt(j2.id, j2.fencing + 1, 2, 10_000, T0 + 6)
        .await
        .unwrap();
    // Story 6.3 review: ending the attempt of an earlier fencing number
    // (the reaper of a lease the job outlived) leaves the newer one open.
    s.end_build_attempt(
        j2.id,
        j2.fencing,
        "lease_lost",
        Some("lease expired"),
        T0 + 6,
    )
    .await
    .unwrap();
    assert_eq!(
        s.build_cpu_ms(T0 + 6, T0 + 9_006, 0).await.unwrap(),
        2 * 9_000,
        "the attempt of fencing + 1 still runs"
    );
    let dead = s
        .fail_job(j2.id, j2.fencing, "lease expired", 0, T0 + 7)
        .await
        .unwrap();
    assert_eq!(dead.state, JobState::Dead);
    s.end_build_attempt(
        j2.id,
        j2.fencing + 1,
        "lease_lost",
        Some("lease expired"),
        T0 + 7,
    )
    .await
    .unwrap();
    let mut outcomes = s.build_attempt_outcomes(T0).await.unwrap();
    outcomes.sort();
    assert_eq!(
        outcomes,
        [
            ("ubuntu-24.04-x86_64".to_owned(), "failed".to_owned(), 1),
            ("ubuntu-24.04-x86_64".to_owned(), "lease_lost".to_owned(), 2),
        ]
    );
    let s1 = s.build_subject_of_job(j1.id).await.unwrap().unwrap();
    assert_eq!(
        (s1.key_state, s1.key_updated_at, s1.attempts),
        (Some(BuildState::Failed), Some(T0 + 5), 1)
    );
    let s2 = s.build_subject_of_job(j2.id).await.unwrap().unwrap();
    assert_eq!(
        (s2.key_state, s2.job_state, s2.finished_at, s2.attempts),
        (None, Some(JobState::Dead), Some(T0 + 7), 2)
    );
    assert_eq!(s2.last_error.as_deref(), Some("lease expired"));
    // What a sweep may have to do something about, and nothing else.
    let unsettled = async || {
        let all = s.unsettled_builds().await.unwrap();
        all.into_iter().map(|b| b.cache_key).collect::<Vec<_>>()
    };
    assert_eq!(unsettled().await, ["build:s1", "build:s2"]);
    enqueue(s, vec![target_build("build:z9", "rhel-8-arm64", 60)], T0).await;
    let mut ob = Outbox::new();
    ob.build(BuildWrite::Wait {
        cache_key: "build:z9".into(),
        deps: vec![],
        payload: payload("pkgc"),
    });
    s.write_outbox(ob, T0).await.unwrap();
    assert_eq!(s.build_subjects(None).await.unwrap().len(), 3);
    assert_eq!(unsettled().await, ["build:s1", "build:s2"], "it only waits");
    counted_alike(s, "ubuntu-24.04-x86_64").await;
    // Triage: only the failure as it is now.
    let t = |job, at| BuildTriage {
        job_id: job,
        failed_at: at,
        note: "known: upstream bug".into(),
        principal: Principal::bootstrap_admin(),
        triaged_at: T0 + 8,
    };
    let event = |job: registry_types::id::JobId| {
        let mut ob = Outbox::new();
        ob.event(NewEvent::new(
            "build.failure_triaged",
            &Principal::bootstrap_admin(),
            "build_failure",
            job,
            serde_json::json!({}),
        ));
        ob
    };
    assert!(
        !s.triage_build_failure(&t(j1.id, T0 + 4), None, event(j1.id), T0 + 8)
            .await
            .unwrap(),
        "another failure"
    );
    assert!(
        s.triage_build_failure(&t(j1.id, T0 + 5), None, event(j1.id), T0 + 8)
            .await
            .unwrap()
    );
    assert!(
        s.triage_build_failure(&t(j2.id, T0 + 7), None, event(j2.id), T0 + 8)
            .await
            .unwrap()
    );
    // Story 6.3 review: a note is replaced only by a caller that read it
    // (its audit event names it as the previous note).
    let mut again = t(j1.id, T0 + 5);
    again.note = "a second opinion".into();
    assert!(
        !s.triage_build_failure(&again, None, event(j1.id), T0 + 8)
            .await
            .unwrap(),
        "written meanwhile: not overwritten blind"
    );
    assert!(
        !s.triage_build_failure(&again, Some("another note"), event(j1.id), T0 + 8)
            .await
            .unwrap()
    );
    let triages = s.build_triages(None).await.unwrap();
    assert_eq!(triages.len(), 2, "{triages:?}");
    assert_eq!(
        triages.iter().find(|x| x.job_id == j1.id).unwrap().note,
        "known: upstream bug"
    );
    assert!(
        s.triage_build_failure(&again, Some("known: upstream bug"), event(j1.id), T0 + 8)
            .await
            .unwrap()
    );
    let triages = s.build_triages(None).await.unwrap();
    assert_eq!(
        triages.iter().find(|x| x.job_id == j1.id).unwrap().note,
        "a second opinion"
    );
    // Retry: once per dead instance; the key's rounds count; a failed key
    // is never re-armed. The second call with the same `failed_at` is what
    // a sweep pass that outlived the scheduler's lease would make while a
    // newer scheduler's pass already retried it (story 6.3 review F426):
    // it retries nothing.
    assert!(!s.retry_dead_build(j1.id, T0 + 5, T0 + 9).await.unwrap());
    assert!(!s.retry_dead_build(j2.id, T0 + 6, T0 + 9).await.unwrap());
    assert!(s.retry_dead_build(j2.id, T0 + 7, T0 + 9).await.unwrap());
    assert!(!s.retry_dead_build(j2.id, T0 + 7, T0 + 9).await.unwrap());
    let s2 = s.build_subject_of_job(j2.id).await.unwrap().unwrap();
    assert_eq!(
        (s2.job_state, s2.retries, s2.last_error),
        (Some(JobState::Queued), 1, None)
    );
    let j = s.job(j2.id).await.unwrap().unwrap();
    assert_eq!((j.attempts, j.not_before), (0, T0 + 9));
    assert_eq!(
        unsettled().await,
        ["build:s1", "build:s2"],
        "retried before"
    );
    // The triage of the earlier failure stays (it was that failure's).
    assert!(
        !s.triage_build_failure(
            &t(j2.id, T0 + 7),
            Some("known: upstream bug"),
            event(j2.id),
            T0 + 10
        )
        .await
        .unwrap(),
        "no longer failed"
    );
    // Story 6.3 review (backoff per round): dead again after its retry,
    // the build is retried once more and its key counts two rounds.
    let again = s
        .lease_jobs(&lease_query(&["build"], &[], 1), T0 + 10)
        .await
        .unwrap();
    assert_eq!(again.len(), 1, "{again:?}");
    let dead = s
        .fail_job(again[0].id, again[0].fencing, "lease expired", 0, T0 + 11)
        .await
        .unwrap();
    assert_eq!(dead.state, JobState::Dead);
    assert!(s.retry_dead_build(j2.id, T0 + 11, T0 + 12).await.unwrap());
    let s2 = s.build_subject_of_job(j2.id).await.unwrap().unwrap();
    assert_eq!((s2.job_state, s2.retries), (Some(JobState::Queued), 2));
    // Story 6.3 review: a build job and a key planned without a subject
    // (an older node's) get one; those with one are left alone.
    let mut ob = Outbox::new();
    let mut j3 = new_job("build", "build:s3", 60, Dedupe::RearmOnDead);
    j3.payload = payload("pkgc");
    ob.job(j3);
    s.write_outbox(ob, T0 + 13).await.unwrap();
    let before = s.build_subjects(None).await.unwrap();
    assert!(!before.iter().any(|x| x.cache_key == "build:s3"));
    assert_eq!(s.fill_build_subjects().await.unwrap(), 1);
    let after = s.build_subjects(None).await.unwrap();
    assert_eq!(after.len(), before.len() + 1, "{after:?}");
    assert!(
        after
            .iter()
            .any(|x| x.cache_key == "build:s3" && x.package == "pkgc")
    );
    assert_eq!(s.fill_build_subjects().await.unwrap(), 0, "once");
}

/// Story 6.5: a build of `target` as the planner queues it, with its one
/// capability and its (shared) pool.
fn target_build(key: &str, target: &str, priority: i64) -> crate::model::NewJob {
    let mut j = new_job("build", key, priority, Dedupe::RearmOnDead);
    j.capabilities_required = vec![capability_of(target)];
    j.pool = Some("build".into());
    j
}

fn capability_of(target: &str) -> String {
    format!("build:{target}:4.5:sha256:{target}")
}

/// Story 6.5 (R10): with builds of both architectures in one pool, callers
/// that offer one architecture's capabilities, leasing at once, never get a
/// build of the other, whatever is left over.
pub async fn builds_never_cross_architectures<S: Store + Send + Sync>(s: &S) {
    let (x86, arm) = ("ubuntu-24.04-x86_64", "ubuntu-24.04-arm64");
    let jobs = (0..6)
        .flat_map(|i| {
            [
                target_build(&format!("build:x{i}"), x86, 60),
                target_build(&format!("build:a{i}"), arm, 60),
            ]
        })
        .collect();
    enqueue(s, jobs, T0).await;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = Vec::new();
    for w in 0..8 {
        let (s, barrier) = (s.clone(), barrier.clone());
        tasks.push(tokio::spawn(async move {
            let target = if w < 6 { x86 } else { arm };
            let mut q = lease_query(&["build"], &[], 2);
            q.capabilities = vec![capability_of(target)];
            q.pools = Some(vec!["build".into()]);
            q.holder = format!("runner-{w}");
            barrier.wait().await;
            let mut got = Vec::new();
            for _ in 0..4 {
                got.extend(s.lease_jobs(&q, T0).await.unwrap());
            }
            for j in &got {
                assert_eq!(j.capabilities_required, [capability_of(target)], "{j:?}");
            }
            (target, got.len())
        }));
    }
    let mut leased = std::collections::BTreeMap::new();
    for t in tasks {
        let (target, n) = t.await.unwrap();
        *leased.entry(target).or_insert(0) += n;
    }
    assert_eq!(leased[x86], 6, "every x86_64 build, and no other");
    assert_eq!(leased[arm], 6);
}

/// Story 6.5: a target at its own cap leases nothing more while another
/// target does, also when more of its builds than a lease page holds are
/// ahead; the installation's cap stays above both; leasers racing never
/// pass a target's cap.
pub async fn build_target_caps_hold<S: Store + Send + Sync>(s: &S) {
    use crate::model::LeaseCap;
    let (flood, other) = ("ubuntu-24.04-x86_64", "rhel-8-arm64");
    let mut jobs: Vec<_> = (0..250)
        .map(|i| target_build(&format!("build:f{i:03}"), flood, 60))
        .collect();
    jobs.extend((0..4).map(|i| target_build(&format!("build:o{i}"), other, 66)));
    enqueue(s, jobs, T0).await;
    let capped = |max: usize, per: &[(&str, usize)]| {
        let mut q = lease_query(&["build"], &[], max);
        q.capabilities = vec![capability_of(flood), capability_of(other)];
        q.pools = Some(vec!["build".into()]);
        q.cap = Some(LeaseCap {
            kind: "build".into(),
            max_leased: Some(5),
            max_priority: None,
            spare_from: None,
            per_capability: per
                .iter()
                .map(|(t, n)| (format!("build:{t}:"), *n))
                .collect(),
        });
        q
    };
    let count = |got: &[crate::model::Job], target: &str| {
        got.iter()
            .filter(|j| j.capabilities_required == [capability_of(target)])
            .count()
    };
    let got = s.lease_jobs(&capped(1, &[(flood, 1)]), T0).await.unwrap();
    assert_eq!((got.len(), count(&got, flood)), (1, 1));
    let got = s
        .lease_jobs(&capped(10, &[(flood, 1), (other, 3)]), T0)
        .await
        .unwrap();
    assert_eq!(
        (count(&got, flood), count(&got, other)),
        (0, 3),
        "the flooded target is at its cap, the other goes on to its own"
    );
    // The installation's fifth place, for whichever target has room.
    let got = s
        .lease_jobs(&capped(10, &[(flood, 2), (other, 3)]), T0)
        .await
        .unwrap();
    assert_eq!((count(&got, flood), count(&got, other)), (1, 0));
    assert!(
        s.lease_jobs(&capped(10, &[(flood, 9), (other, 9)]), T0)
            .await
            .unwrap()
            .is_empty(),
        "five run at once"
    );
    // Those leases have expired; eight race for the target's two places.
    let later = T0 + 1_000_000;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = Vec::new();
    for w in 0..8 {
        let (s, barrier) = (s.clone(), barrier.clone());
        let mut q = capped(3, &[(flood, 2), (other, 0)]);
        q.holder = format!("runner-{w}");
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            s.lease_jobs(&q, later).await.unwrap().len()
        }));
    }
    let mut total = 0;
    for t in tasks {
        total += t.await.unwrap();
    }
    assert_eq!(total, 2, "two of the target leased between them");
    // With no installation cap the targets' own still hold.
    let mut q = capped(10, &[(flood, 2), (other, 1)]);
    q.cap.as_mut().unwrap().max_leased = None;
    let got = s.lease_jobs(&q, later).await.unwrap();
    assert_eq!((count(&got, flood), count(&got, other)), (0, 1));
}

/// Story 6.5 (R11): queued, parked and retry-waiting builds out of scope go
/// dead with no key and lose their waits; leased ones and those in scope
/// are left; planning one again queues it afresh; a fence no longer held
/// cancels nothing.
pub async fn builds_out_of_scope_are_cancelled<S: Store>(s: &S) {
    use crate::model::{
        BUILD_OUT_OF_SCOPE, BuildDep, BuildWrite, Fence, Outbox, PARKED, ScopeEntered,
    };
    use crate::repo::StoreError;
    use registry_types::JobState;
    let (gone, kept) = ("rhel-8-arm64", "ubuntu-24.04-x86_64");
    let mut parked = target_build("build:parked", gone, 60);
    parked.not_before = Some(PARKED);
    let wait = |key: &str| BuildWrite::Wait {
        cache_key: key.into(),
        deps: vec![BuildDep {
            cache_key: "build:queued".into(),
            package: "depa".into(),
            version: "1.0".into(),
        }],
        payload: serde_json::json!({}),
    };
    // The first two leased: one runs on, one fails and waits for a retry.
    enqueue(
        s,
        vec![
            target_build("build:leased", gone, 10),
            target_build("build:retrying", gone, 11),
        ],
        T0,
    )
    .await;
    let mut q = lease_query(&["build"], &[], 2);
    q.capabilities = vec![capability_of(gone)];
    let leased = s.lease_jobs(&q, T0).await.unwrap();
    assert_eq!(leased.len(), 2);
    s.fail_job(leased[1].id, leased[1].fencing, "x", 60_000, T0)
        .await
        .unwrap();
    let mut ob = Outbox::new();
    ob.job(target_build("build:queued", gone, 60));
    ob.job(parked.clone());
    ob.job(target_build("build:kept", kept, 60));
    ob.build(wait("build:parked"));
    s.write_outbox(ob, T0).await.unwrap();

    let scope = [capability_of(kept)];
    let stale = Fence {
        lease: "scheduler",
        fencing: 7,
    };
    assert_eq!(
        s.enter_build_scope(&scope, Some(stale), T0 + 1).await,
        Err(StoreError::FencedOut)
    );
    let lease = s
        .acquire_lease("scheduler", "node", 60_000, T0)
        .await
        .unwrap()
        .unwrap();
    let fence = Fence {
        lease: "scheduler",
        fencing: lease.fencing,
    };
    assert_eq!(
        s.enter_build_scope(&scope, Some(fence), T0 + 1)
            .await
            .unwrap(),
        ScopeEntered {
            cancelled: [(capability_of(gone), 3)].into(),
            queued: true,
        }
    );
    let state = async |key: &str| {
        let j = s.job_by_key("build", key).await.unwrap().unwrap();
        (j.state, j.last_error, j.result)
    };
    for key in ["build:queued", "build:parked", "build:retrying"] {
        let (st, e, r) = state(key).await;
        assert_eq!(st, JobState::Dead, "{key}");
        assert!(e.unwrap().starts_with(BUILD_OUT_OF_SCOPE), "{key}");
        assert_eq!(r.unwrap()["cancelled"]["reason"], "out_of_scope");
        assert!(s.build_key(key).await.unwrap().is_none(), "{key}: no key");
    }
    assert_eq!(state("build:kept").await.0, JobState::Queued);
    assert_eq!(state("build:leased").await.0, JobState::Leased);
    assert_eq!(
        s.enter_build_scope(&scope, None, T0 + 2).await.unwrap(),
        ScopeEntered::default(),
        "once"
    );
    // Planned again: queued with fresh attempts, parked again on the other.
    let mut ob = Outbox::new();
    ob.job(target_build("build:queued", gone, 60));
    ob.job(parked);
    ob.build(wait("build:parked"));
    s.write_outbox(ob.clone(), T0 + 3).await.unwrap();
    assert_eq!(state("build:queued").await.0, JobState::Queued);
    let p = s
        .job_by_key("build", "build:parked")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((p.state, p.not_before), (JobState::Queued, PARKED));
    // A node of another configuration planned them: cancelled in the scope
    // recorded before too.
    let late = s.enter_build_scope(&scope, None, T0 + 4).await.unwrap();
    assert_eq!(late.cancelled, [(capability_of(gone), 2)].into());
    assert!(!late.queued);
    s.write_outbox(ob, T0 + 5).await.unwrap();
    // Everything out of scope (every target switched off).
    let all = s.enter_build_scope(&[], None, T0 + 6).await.unwrap();
    assert_eq!(
        all.cancelled,
        [(capability_of(gone), 2), (capability_of(kept), 1)].into(),
        "counted by what they required"
    );
}

/// Story 6.5 (code review V2): an image replaced under a target and R minor
/// that stay configured leaves the scope: builds waiting for the old digest
/// are cancelled, those of the new one kept, and the pass is queued.
pub async fn builds_of_a_replaced_image_are_cancelled<S: Store>(s: &S) {
    use registry_types::JobState;
    let of = |c: char| format!("build:rhel-8-arm64:4.5:sha256:{}", c.to_string().repeat(64));
    let (old, new) = (of('a'), of('b'));
    let build = |key: &str, cap: &str| {
        let mut j = target_build(key, "rhel-8-arm64", 60);
        j.capabilities_required = vec![cap.to_owned()];
        j
    };
    enqueue(
        s,
        vec![build("build:old", &old), build("build:new", &new)],
        T0,
    )
    .await;
    let before = s
        .enter_build_scope(&[new.clone(), old.clone()], None, T0)
        .await
        .unwrap();
    assert!(before.cancelled.is_empty() && before.queued);
    let entered = s.enter_build_scope(&[new], None, T0 + 1).await.unwrap();
    assert_eq!(entered.cancelled, [(old, 1)].into());
    for (key, state) in [
        ("build:old", JobState::Dead),
        ("build:new", JobState::Queued),
    ] {
        let j = s.job_by_key("build", key).await.unwrap().unwrap();
        assert_eq!(j.state, state, "{key}");
    }
}

/// Story 6.5 (code review E4): a dead build queued again is the job asked
/// for now: a runner of its target's new pool gets it, with the limit
/// configured now.
pub async fn a_rearmed_build_takes_its_new_pool<S: Store>(s: &S) {
    let target = "rhel-8-arm64";
    let build = |pool: &str, timeout: i64| {
        let mut j = target_build("build:moved", target, 60);
        j.pool = Some(pool.into());
        j.timeout_ms = timeout;
        j
    };
    enqueue(s, vec![build("old-pool", 1_000)], T0).await;
    s.enter_build_scope(&[], None, T0 + 1).await.unwrap();
    enqueue(s, vec![build("new-pool", 2_000)], T0 + 2).await;
    let lease = async |pool: &str| {
        let mut q = lease_query(&["build"], &[], 1);
        q.capabilities = vec![capability_of(target)];
        q.pools = Some(vec![pool.into()]);
        s.lease_jobs(&q, T0 + 3).await.unwrap()
    };
    assert!(lease("old-pool").await.is_empty(), "not the old pool's");
    let got = lease("new-pool").await;
    assert_eq!(got.len(), 1, "the new pool's");
    assert_eq!(got[0].timeout_ms, 2_000);
}

/// Story 6.5: the sources a `build.scope` pass plans, page by page: every
/// published source of an active hosted repository, and of a proxy only
/// those a request names.
pub async fn plannable_sources_are_paged<S: Store>(s: &S) {
    use super::{digest, org_and_repo, publish_file, repo};
    use crate::model::{BuildRequest, BuildWrite, Outbox};
    let (org, r) = org_and_repo(s, "plannable").await;
    // In a proxy only the version a request names, or any for `*`.
    let mut proxy = repo(&org, "plannable-proxy");
    proxy.kind = registry_types::RepoKind::Proxy;
    s.insert_repository(&proxy, Outbox::new(), T0)
        .await
        .unwrap();
    let mut want = Vec::new();
    for (i, (package, file)) in [
        ("one", "one_1.0.tar.gz"),
        ("two", "two_1.0.tar.gz"),
        ("three", "ubuntu-24.04-x86_64/4.5/three_1.0.tar.gz"),
        ("four", "four_1.0.tar.gz"),
    ]
    .into_iter()
    .enumerate()
    {
        let n = u8::try_from(i).unwrap() + 200;
        let id = publish_file(s, &r, package, "1.0", Some(file), digest(n))
            .await
            .id;
        if !file.contains('/') {
            want.push(id);
        }
    }
    let mut ob = Outbox::new();
    for (package, version) in [("asked", "2.0"), ("newest", "*")] {
        ob.build(BuildWrite::Request(BuildRequest {
            repo: proxy.id,
            package: package.into(),
            version: version.into(),
            target: "ubuntu-24.04-x86_64".into(),
            r_minor: "4.5".into(),
            tier: "ranked".into(),
        }));
    }
    s.write_outbox(ob, T0).await.unwrap();
    for (i, (package, version, wanted)) in [
        ("asked", "1.0", false),
        ("asked", "2.0", true),
        ("newest", "1.0", true),
        ("mirrored", "1.0", false),
    ]
    .into_iter()
    .enumerate()
    {
        let file = format!("{package}_{version}.tar.gz");
        let n = u8::try_from(i).unwrap() + 210;
        let id = publish_file(s, &proxy, package, version, Some(&file), digest(n))
            .await
            .id;
        if wanted {
            want.push(id);
        }
    }
    want.sort_by_key(ToString::to_string);
    let of = [planned(&r.repo_type)];
    let page = |after, limit| s.plannable_sources(&of, after, limit);
    let mut got = page(None, 2).await.unwrap();
    assert_eq!(got.len(), 2);
    got.extend(page(got.last().copied(), 10).await.unwrap());
    assert_eq!(got, want, "in id order; no binary, nothing unasked");
    assert!(page(got.last().copied(), 2).await.unwrap().is_empty());
    assert!(
        s.plannable_sources(&[planned("another")], None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    // A source behind more binaries than one look goes through.
    let past = got.last().copied();
    for i in 0..505u32 {
        let file = format!("ubuntu-24.04-x86_64/4.5/bin{i}_1.0.tar.gz");
        let mut raw = [77u8; 32];
        raw[..4].copy_from_slice(&i.to_be_bytes());
        let of = registry_types::Digest::from_bytes(raw);
        publish_file(s, &r, &format!("bin{i}"), "1.0", Some(&file), of).await;
    }
    let far = publish_file(s, &r, "far", "1.0", Some("far_1.0.tar.gz"), digest(215)).await;
    assert_eq!(page(past, 2).await.unwrap(), [far.id]);
}

/// Story 6.5: what a plan reads in sets: the files of many versions, with
/// their states, in one repository; and the recorded builds of many keys.
pub async fn what_a_plan_reads_is_read_in_sets<S: Store>(s: &S) {
    use super::{digest, org_and_repo, publish_file, stage_write, step};
    use crate::model::{MembershipOp, Outbox, StageOutcome};
    use registry_types::DecisionState;
    let (_, r) = org_and_repo(s, "in-sets").await;
    let (_, other) = org_and_repo(s, "in-sets-too").await;
    publish_file(s, &r, "one", "1.0", Some("one_1.0"), digest(220)).await;
    publish_file(s, &r, "one", "2.0", Some("one_2.0"), digest(221)).await;
    publish_file(s, &r, "two", "1.0", Some("two_1.0"), digest(222)).await;
    publish_file(s, &r, "two", "1.0", Some("bin/two_1.0"), digest(223)).await;
    publish_file(s, &r, "more", "1.0", Some("more_1.0"), digest(224)).await;
    publish_file(s, &other, "one", "1.0", Some("other"), digest(225)).await;
    let w = stage_write(&r, "no", "1.0", digest(226));
    let StageOutcome::Created(d) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("staged");
    };
    let refuse = step(
        &d,
        DecisionState::Staged,
        DecisionState::Rejected,
        MembershipOp::None,
    );
    s.transition(&[refuse], Outbox::new(), T0 + 1)
        .await
        .unwrap();
    let asked = [("one", "1.0"), ("two", "1.0"), ("no", "1.0"), ("none", "1")];
    let mut got = s.files_of_versions(r.id, &asked).await.unwrap();
    got.sort_by(|a, b| a.0.cmp(&b.0));
    let published = |f: &str| (f.to_owned(), DecisionState::Published);
    let refused = (d.filename.clone(), DecisionState::Rejected);
    let mut want = vec![
        published("bin/two_1.0"),
        refused,
        published("one_1.0"),
        published("two_1.0"),
    ];
    want.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(got, want, "not another version, nor another repository's");
    assert!(s.files_of_versions(r.id, &[]).await.unwrap().is_empty());

    let j = leased(s, "build:set1").await;
    let b = key("build:set1", BuildState::Built, Some(91), &j);
    s.record_build_key(&b, j.fencing, Outbox::new(), T0)
        .await
        .unwrap();
    let j = leased(s, "build:set2").await;
    let f = key("build:set2", BuildState::Failed, None, &j);
    s.record_build_key(&f, j.fencing, Outbox::new(), T0)
        .await
        .unwrap();
    // More than one statement names.
    let many: Vec<String> = (0..1_200).map(|i| format!("build:unset{i}")).collect();
    let mut asked: Vec<&str> = many.iter().map(String::as_str).collect();
    asked.insert(0, "build:set1");
    asked.push("build:set2");
    let mut got = s.build_keys(&asked).await.unwrap();
    got.sort_by(|a, b| a.cache_key.cmp(&b.cache_key));
    assert_eq!(got, [b, f]);
}

/// Story 6.5: a lease and the cancelling sweep racing for the same builds:
/// each build goes to one of them, so what a runner was given is never
/// cancelled under it. The sweep starts once one build is leased, with up
/// to eleven more of the sixteen being asked for one at a time, so both
/// sides take some in every round (code review 6.5 B5).
pub async fn cancelling_and_leasing_race_apart<S: Store + Send + Sync>(s: &S) {
    use registry_types::JobState;
    let target = "rhel-8-arm64";
    for round in 0..5i64 {
        let now = T0 + round * 1_000_000;
        let key = |i: usize| format!("build:race{round}:{i}");
        let jobs = (0..16).map(|i| target_build(&key(i), target, 60)).collect();
        enqueue(s, jobs, now).await;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(4));
        let (first, mut leased_one) = tokio::sync::mpsc::unbounded_channel();
        let mut leasers = Vec::new();
        for w in 0..4 {
            let (s, barrier, first) = (s.clone(), barrier.clone(), first.clone());
            let mut q = lease_query(&["build"], &[], 1);
            q.capabilities = vec![capability_of(target)];
            q.holder = format!("runner-{w}");
            leasers.push(tokio::spawn(async move {
                barrier.wait().await;
                let mut keys = Vec::new();
                for _ in 0..3 {
                    for j in s.lease_jobs(&q, now).await.unwrap() {
                        keys.push(j.idempotency_key);
                        let _ = first.send(());
                    }
                }
                keys
            }));
        }
        tokio::time::timeout(std::time::Duration::from_secs(60), leased_one.recv())
            .await
            .expect("a first build leased");
        let entered = s.enter_build_scope(&[], None, now).await.unwrap();
        let cancelled: u64 = entered.cancelled.values().sum();
        let mut leased = std::collections::BTreeSet::new();
        for l in leasers {
            for k in l.await.unwrap() {
                assert!(leased.insert(k), "leased twice");
            }
        }
        assert!(
            !leased.is_empty() && cancelled >= 4,
            "round {round}: both sides took builds ({} leased, {cancelled} cancelled)",
            leased.len()
        );
        let mut dead = 0;
        for i in 0..16 {
            let j = s.job_by_key("build", &key(i)).await.unwrap().unwrap();
            let wanted = if leased.contains(&key(i)) {
                JobState::Leased
            } else {
                dead += 1;
                JobState::Dead
            };
            assert_eq!(j.state, wanted, "round {round}: {j:?}");
        }
        assert_eq!(dead, cancelled, "round {round}");
    }
}

/// Story 6.5: the scope in force is recorded in the commit that cancels
/// what left it, so a target switched off and on again before the
/// `build.scope` job ever ran (or in the middle of its pass) has its
/// sources planned from the first one again; a scope that only shrank
/// plans nothing.
pub async fn the_build_scope_follows_the_configuration<S: Store>(s: &S) {
    use crate::kinds::BUILD_SCOPE_KEY;
    use crate::model::{BuildScope, Outbox};
    use registry_types::JobState;
    let (a, b) = (
        capability_of("rhel-8-arm64"),
        capability_of("ubuntu-24.04-x86_64"),
    );
    let (both, one) = (vec![a.clone(), b.clone()], vec![b.clone()]);
    let enter = async |scope: &[String], at: i64| {
        s.enter_build_scope(scope, None, T0 + at)
            .await
            .unwrap()
            .queued
    };
    let job = async || s.job_by_key("build.scope", BUILD_SCOPE_KEY).await.unwrap();
    let pass = async || {
        let j = job().await.unwrap();
        (j.state, BuildScope::of(j.result.as_ref()).unwrap())
    };
    let is = |generation, scope: &[String], after, complete| BuildScope {
        generation,
        scope: scope.to_vec(),
        after,
        at: None,
        complete,
    };
    // Runs the queued job once, leaving `state` as its handler would, and
    // queued again while unfinished.
    let run = async |state: BuildScope, at: i64| {
        let j = s
            .lease_jobs(&lease_query(&["build.scope"], &[], 1), T0 + at)
            .await
            .unwrap()
            .pop()
            .unwrap();
        let mut ob = Outbox::new();
        if !state.complete {
            ob.job(crate::kinds::build_scope_job());
        }
        s.complete_job(
            j.id,
            j.fencing,
            &j.idempotency_key,
            Some(state.to_json()),
            ob,
            T0 + at,
        )
        .await
        .unwrap();
    };
    assert!(!enter(&[], 0).await);
    assert!(job().await.is_none(), "nothing was ever built");
    assert!(enter(&both, 1).await);
    assert_eq!(pass().await, (JobState::Queued, is(1, &both, None, false)));
    assert!(!enter(&both, 2).await, "waiting already");
    // A page done, the next queued; then off and on with no run between.
    let cursor = registry_types::id::DecisionId::new();
    run(is(1, &both, Some(cursor), false), 3).await;
    assert_eq!(
        pass().await,
        (JobState::Queued, is(1, &both, Some(cursor), false)),
        "the re-armed job keeps its cursor"
    );
    enter(&one, 4).await;
    assert_eq!(
        pass().await,
        (JobState::Queued, is(2, &one, None, false)),
        "the pass was cut short: the smaller scope is not planned either"
    );
    enter(&both, 5).await;
    assert_eq!(
        pass().await,
        (JobState::Queued, is(3, &both, None, false)),
        "from the first source again"
    );
    run(is(3, &both, None, true), 6).await;
    assert!(!enter(&both, 7).await, "planned");
    assert!(!enter(&one, 8).await, "shrunk: nothing to plan");
    assert_eq!(pass().await, (JobState::Done, is(4, &one, None, true)));
    assert!(enter(&both, 9).await, "grown again");
    assert_eq!(pass().await, (JobState::Queued, is(5, &both, None, false)));
}

/// Story 6.5 (code review V3): a `build.scope` pass that went dead (its
/// attempts ran out) is queued again by the next sweep, and goes on from
/// its cursor.
pub async fn a_dead_scope_pass_goes_on_from_its_cursor<S: Store>(s: &S) {
    use crate::kinds::{BUILD_SCOPE_KEY, build_scope_job};
    use crate::model::{BuildScope, Outbox};
    use registry_types::JobState;
    let scope = vec![capability_of("rhel-8-arm64")];
    let enter = async |at: i64| {
        s.enter_build_scope(&scope, None, T0 + at)
            .await
            .unwrap()
            .queued
    };
    let lease = async |at: i64| {
        s.lease_jobs(&lease_query(&["build.scope"], &[], 1), T0 + at)
            .await
            .unwrap()
            .pop()
            .unwrap()
    };
    assert!(enter(0).await);
    let j = lease(1).await;
    let mut page = BuildScope::of(j.result.as_ref()).unwrap();
    page.after = Some(registry_types::id::DecisionId::new());
    let mut ob = Outbox::new();
    ob.job(build_scope_job());
    let key = j.idempotency_key.clone();
    s.complete_job(j.id, j.fencing, &key, Some(page.to_json()), ob, T0 + 1)
        .await
        .unwrap();
    // The next page fails until its attempts run out.
    let mut at = 2;
    loop {
        let j = lease(at).await;
        let j = s
            .fail_job(j.id, j.fencing, "fixture", 0, T0 + at)
            .await
            .unwrap();
        if j.state == JobState::Dead {
            break;
        }
        assert!(at < 20, "never dead: {j:?}");
        at += 1;
    }
    assert!(enter(30).await, "queued again");
    assert!(!enter(31).await, "once");
    let j = s
        .job_by_key("build.scope", BUILD_SCOPE_KEY)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((j.state, j.attempts), (JobState::Queued, 0));
    assert_eq!(BuildScope::of(j.result.as_ref()), Some(page));
}

/// Story 6.5 (code review E1, V7): a scope recorded while a run of the pass
/// is in flight stays: that run's page (its state and what it queues) is
/// dropped, whichever page it was and whatever the scope is by then, and
/// what was cancelled is planned from the first source again.
pub async fn a_scope_recorded_during_a_run_is_not_written_over<S: Store>(s: &S) {
    use crate::kinds::{BUILD_SCOPE_KEY, build_scope_job};
    use crate::model::{BuildScope, Outbox};
    use registry_types::JobState;
    let (gone, kept) = ("rhel-8-arm64", "ubuntu-24.04-x86_64");
    let both = vec![capability_of(gone), capability_of(kept)];
    let one = vec![capability_of(kept)];
    let cursor = registry_types::id::DecisionId::new();
    let mut at = 0;
    // (the page in flight is the last, the target is back before it ends)
    for (round, (last, back)) in [(false, true), (true, true), (true, false)]
        .into_iter()
        .enumerate()
    {
        let mut now = || {
            at += 1;
            T0 + at
        };
        let job = async || {
            let j = s.job_by_key("build.scope", BUILD_SCOPE_KEY).await;
            let j = j.unwrap().unwrap();
            let scope = BuildScope::of(j.result.as_ref()).unwrap();
            (j.state, scope)
        };
        let lease = async |now: i64| {
            s.lease_jobs(&lease_query(&["build.scope"], &[], 1), now)
                .await
                .unwrap()
                .pop()
                .unwrap()
        };
        let complete = async |j: &crate::model::Job, state: &BuildScope, build: &str, now: i64| {
            let mut ob = Outbox::new();
            ob.job(target_build(build, gone, 60));
            if !state.complete {
                ob.job(build_scope_job());
            }
            let key = &j.idempotency_key;
            s.complete_job(j.id, j.fencing, key, Some(state.to_json()), ob, now)
                .await
                .unwrap();
        };
        // The first page queues a build of the target and leaves a cursor.
        s.enter_build_scope(&both, None, now()).await.unwrap();
        let first = format!("build:first{round}");
        let j = lease(now()).await;
        let mut page = BuildScope::of(j.result.as_ref()).unwrap();
        assert_eq!((&page.scope, page.after), (&both, None), "round {round}");
        page.after = Some(cursor);
        complete(&j, &page, &first, now()).await;
        // The second is leased; meanwhile the target goes (its build is
        // cancelled) and, in some rounds, comes back.
        let j = lease(now()).await;
        assert_eq!(BuildScope::of(j.result.as_ref()), Some(page.clone()));
        let off = s.enter_build_scope(&one, None, now()).await.unwrap();
        assert_eq!(off.cancelled, [(capability_of(gone), 1)].into());
        if back {
            assert!(
                s.enter_build_scope(&both, None, now())
                    .await
                    .unwrap()
                    .queued
            );
        }
        let recorded = job().await.1;
        page.complete = last;
        page.after = (!last).then_some(cursor);
        let second = format!("build:second{round}");
        complete(&j, &page, &second, now()).await;
        assert_eq!(
            job().await,
            (JobState::Queued, recorded),
            "round {round}: the newer scope stays, and its pass is due"
        );
        assert!(
            s.job_by_key("build", &second).await.unwrap().is_none(),
            "round {round}: the older scope's page queues nothing"
        );
        if !back {
            assert!(
                s.enter_build_scope(&both, None, now())
                    .await
                    .unwrap()
                    .queued
            );
        }
        let (state, scope) = job().await;
        assert_eq!(state, JobState::Queued, "round {round}");
        assert_eq!(
            (&scope.scope, scope.after, scope.complete),
            (&both, None, false),
            "round {round}: planned from the first source again"
        );
        let j = s.job_by_key("build", &first).await.unwrap().unwrap();
        assert_eq!(j.state, JobState::Dead, "cancelled until then");
        // Settled for the next round.
        let j = lease(now()).await;
        let mut done = scope;
        done.complete = true;
        complete(&j, &done, &first, now()).await;
        assert_eq!(
            s.job_by_key("build", &first).await.unwrap().unwrap().state,
            JobState::Queued,
            "round {round}: planned again"
        );
        s.enter_build_scope(&[], None, now()).await.unwrap();
    }
}

/// Story 6.5 (ruling F481): `RestartScope` starts the pass for the recorded
/// scope from the first source again, whatever became of the last one: a
/// run in flight is dropped and the job runs again. With no scope recorded,
/// or an empty one, it changes nothing.
pub async fn a_scope_pass_restarts<S: Store>(s: &S) {
    use crate::kinds::{BUILD_SCOPE_KEY, build_scope_job};
    use crate::model::{BuildScope, BuildWrite, Outbox};
    use registry_types::JobState;
    let scope = vec![capability_of("rhel-8-arm64")];
    let restart = async |at: i64| {
        let mut ob = Outbox::new();
        ob.build(BuildWrite::RestartScope { needs: None });
        s.write_outbox(ob, T0 + at).await.unwrap();
    };
    let row = async || s.job_by_key("build.scope", BUILD_SCOPE_KEY).await.unwrap();
    let pass = async || {
        let j = row().await.unwrap();
        (j.state, BuildScope::of(j.result.as_ref()).unwrap())
    };
    let is = |generation, after, complete| BuildScope {
        generation,
        scope: scope.clone(),
        after,
        at: None,
        complete,
    };
    let lease = async |at: i64| {
        s.lease_jobs(&lease_query(&["build.scope"], &[], 1), T0 + at)
            .await
            .unwrap()
            .pop()
            .unwrap()
    };
    // Ends the run of `j` in `state`; its page queues the build `key`.
    let complete = async |j: &Job, state: BuildScope, key: &str, at: i64| {
        let mut ob = Outbox::new();
        ob.job(target_build(key, "rhel-8-arm64", 63));
        if !state.complete {
            ob.job(build_scope_job());
        }
        let of = &j.idempotency_key;
        s.complete_job(j.id, j.fencing, of, Some(state.to_json()), ob, T0 + at)
            .await
            .unwrap();
    };
    let planned = async |key: &str| s.job_by_key("build", key).await.unwrap().is_some();
    restart(0).await;
    assert!(row().await.is_none(), "nothing is built here");

    s.enter_build_scope(&scope, None, T0 + 1).await.unwrap();
    // While it waits, in the middle of the sources, and of one source.
    let cursor = registry_types::id::DecisionId::new();
    let j = lease(2).await;
    let inside = BuildScope {
        at: Some((cursor, ("rhel-8-arm64".into(), "4.5".into()))),
        ..is(1, Some(cursor), false)
    };
    complete(&j, inside.clone(), "build:p1", 2).await;
    assert_eq!(pass().await, (JobState::Queued, inside), "kept");
    restart(3).await;
    assert_eq!(pass().await, (JobState::Queued, is(2, None, false)));
    // While its last run is in flight: its page and its end are dropped.
    let j = lease(4).await;
    restart(5).await;
    assert_eq!(pass().await, (JobState::Leased, is(3, None, false)));
    complete(&j, is(2, None, true), "build:p2", 6).await;
    assert_eq!(pass().await, (JobState::Queued, is(3, None, false)));
    assert!(!planned("build:p2").await, "planned again by the new pass");
    // Complete.
    let j = lease(7).await;
    complete(&j, is(3, None, true), "build:p3", 7).await;
    assert_eq!(pass().await, (JobState::Done, is(3, None, true)));
    assert!(planned("build:p3").await);
    restart(8).await;
    assert_eq!(pass().await, (JobState::Queued, is(4, None, false)));
    // Dead.
    let j = lease(9).await;
    s.kill_job(j.id, j.fencing, "fixture", T0 + 9)
        .await
        .unwrap();
    restart(10).await;
    assert_eq!(pass().await, (JobState::Queued, is(5, None, false)));
    // The scheduler's next sweep finds its own scope being planned.
    let entered = s.enter_build_scope(&scope, None, T0 + 11).await.unwrap();
    assert!(!entered.queued);
    assert_eq!(pass().await, (JobState::Queued, is(5, None, false)));

    // Every target switched off: nothing to plan.
    let j = lease(12).await;
    complete(&j, is(5, None, true), "build:p5", 12).await;
    s.enter_build_scope(&[], None, T0 + 13).await.unwrap();
    let off = row().await;
    restart(14).await;
    assert_eq!(row().await, off);
}

/// Story 6.5 (ruling F484): `PlanIfScoped` queues the source's
/// `build.plan`, as a publication on a node with targets does, only while
/// the recorded scope is not empty.
pub async fn plans_follow_the_recorded_scope<S: Store>(s: &S) {
    use crate::kinds::build_plan_job;
    use crate::model::{BuildWrite, Outbox};
    use registry_types::id::{DecisionId, RepoId};
    let repo = RepoId::new();
    let publish = async |at: i64| {
        let decision = DecisionId::new();
        let mut ob = Outbox::new();
        ob.build(BuildWrite::PlanIfScoped {
            repo,
            decision,
            needs: None,
        });
        s.write_outbox(ob, T0 + at).await.unwrap();
        let want = build_plan_job(repo, decision);
        let got = s.job_by_key("build.plan", &want.idempotency_key).await;
        got.unwrap().map(|j| {
            assert_eq!((j.priority, &j.payload), (want.priority, &want.payload));
            j.state
        })
    };
    let queued = Some(registry_types::JobState::Queued);
    assert_eq!(publish(0).await, None, "nothing was ever built");
    let scope = [capability_of("rhel-8-arm64")];
    s.enter_build_scope(&scope, None, T0 + 1).await.unwrap();
    assert_eq!(publish(2).await, queued, "while the pass waits");
    let j = s
        .lease_jobs(&lease_query(&["build.scope"], &[], 1), T0 + 3)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(publish(3).await, queued, "while it runs");
    let mut state = crate::model::BuildScope::of(j.result.as_ref()).unwrap();
    state.complete = true;
    let key = &j.idempotency_key;
    let done = Some(state.to_json());
    s.complete_job(j.id, j.fencing, key, done, Outbox::new(), T0 + 4)
        .await
        .unwrap();
    assert_eq!(publish(5).await, queued, "and after it");
    s.enter_build_scope(&[], None, T0 + 6).await.unwrap();
    assert_eq!(publish(7).await, None, "every target is off");
}

/// Story 6.5 (ruling F482): cancelling a build takes its band away, so the
/// plan that queues it again sets it; a build still queued is only raised.
pub async fn a_cancelled_build_loses_its_band<S: Store>(s: &S) {
    use registry_types::JobState;
    use registry_types::event::priority;
    let target = "rhel-8-arm64";
    let build = |key: &str, band: i64| target_build(key, target, band);
    let of = async |key: &str| {
        let j = s.job_by_key("build", key).await.unwrap().unwrap();
        (j.state, j.priority)
    };
    let backlog = priority::BUILD_BACKLOG;
    enqueue(s, vec![build("build:a", 60), build("build:b", 60)], T0).await;
    enqueue(s, vec![build("build:a", backlog)], T0 + 1).await;
    assert_eq!(of("build:a").await, (JobState::Queued, 60), "keeps its own");
    s.enter_build_scope(&[], None, T0 + 2).await.unwrap();
    for key in ["build:a", "build:b"] {
        assert_eq!(
            of(key).await,
            (JobState::Dead, priority::BUILD_CANCELLED),
            "{key}"
        );
    }
    enqueue(s, vec![build("build:a", backlog)], T0 + 3).await;
    assert_eq!(of("build:a").await, (JobState::Queued, backlog));
    enqueue(s, vec![build("build:b", 66)], T0 + 3).await;
    assert_eq!(of("build:b").await, (JobState::Queued, 66));
    enqueue(s, vec![build("build:a", 60)], T0 + 4).await;
    assert_eq!(of("build:a").await, (JobState::Queued, 60), "raised again");
}

/// Story 6.5 (ruling F484): a scope recorded while a node without targets
/// publishes: whichever commits first, the source is planned. Either its
/// commit saw the scope and queued the plan, or the pass that the scope
/// starts finds it published.
pub async fn a_scope_and_a_publication_never_miss_each_other<S: Store + Send + Sync>(s: &S) {
    use super::{digest, event, org_and_repo, stage_write, step};
    use crate::model::{BuildWrite, MembershipOp, Outbox, StageOutcome};
    use registry_types::DecisionState::{Published, Scanning, Staged};
    let (_, r) = org_and_repo(s, "racing").await;
    let scope = vec![capability_of("rhel-8-arm64")];
    for round in 0..16u8 {
        s.enter_build_scope(&[], None, T0).await.unwrap();
        let version = format!("1.{round}");
        let mut w = stage_write(&r, "raced", &version, digest(round + 100));
        let file = format!("raced_{version}.tar.gz");
        w.artifact.filename = file.clone();
        w.decision.filename = file;
        let StageOutcome::Created(d) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
            panic!("a new decision");
        };
        let scanning = step(&d, Staged, Scanning, MembershipOp::None);
        s.transition(&[scanning], Outbox::new(), T0).await.unwrap();
        let mut ob = Outbox::new();
        ob.event(event("decision.published", d.id));
        let e = ob.event(event("membership.added", d.id));
        ob.build(BuildWrite::PlanIfScoped {
            repo: r.id,
            decision: d.id,
            needs: None,
        });
        let open = MembershipOp::Open {
            id: registry_types::id::MembershipId::new(),
            event: e,
            yanked: false,
        };
        let publish = [step(&d, Scanning, Published, open)];
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let (other, gate, wanted) = (s.clone(), barrier.clone(), scope.clone());
        let scheduler = tokio::spawn(async move {
            gate.wait().await;
            other.enter_build_scope(&wanted, None, T0).await.unwrap();
            // The first read of the pass that was just queued.
            other
                .plannable_sources(&[planned("stub")], None, 100)
                .await
                .unwrap()
        });
        barrier.wait().await;
        s.transition(&publish, ob, T0).await.unwrap();
        let read = scheduler.await.unwrap();
        let key = format!("build.plan:{}", d.id);
        let queued = s.job_by_key("build.plan", &key).await.unwrap().is_some();
        assert!(
            queued || read.contains(&d.id),
            "round {round}: neither the publication nor the pass plans it"
        );
    }
}

/// Story 6.5 crit 3: the full sweep's band leaves the last free place to
/// the others; switched off, what waits in it goes dead with no key, under
/// the scheduler's fence, and its walks begin again; what another band
/// wants, and what is leased, stay.
pub async fn the_sweeps_band_spares_a_place_and_is_cancelled<S: Store>(s: &S) {
    use crate::model::{BUILD_OUT_OF_SCOPE, BuildDep, BuildWrite, Fence, LeaseCap, Outbox};
    use crate::repo::StoreError;
    use registry_types::JobState;
    use registry_types::event::{kind, priority};
    use registry_types::id::RepoId;
    let build = |key: &str, band: i64| new_job("build", key, band, Dedupe::RearmOnDead);
    let swept = priority::BUILD_SWEEP;
    let names = ["build:s1", "build:s2", "build:s3", "build:s4"];
    enqueue(s, names.iter().map(|k| build(k, swept)).collect(), T0).await;
    let waiting = async |band: i64| -> i64 {
        let by = s.waiting_builds(band).await.unwrap();
        by.values().sum()
    };
    assert_eq!(waiting(swept).await, 4);
    assert_eq!(waiting(priority::BUILD).await, 0);
    let lease = async |max_leased: Option<usize>, max: usize| {
        let mut q = lease_query(&["build"], &[], max);
        q.cap = Some(LeaseCap {
            kind: "build".into(),
            max_leased,
            max_priority: None,
            spare_from: Some(swept),
            per_capability: vec![],
        });
        let got = s.lease_jobs(&q, T0).await.unwrap();
        got.into_iter()
            .map(|j| j.idempotency_key)
            .collect::<Vec<_>>()
    };
    assert_eq!(lease(Some(3), 10).await.len(), 2, "one place is spared");
    assert!(lease(Some(3), 10).await.is_empty());
    enqueue(s, vec![build("build:h", priority::BUILD)], T0).await;
    assert_eq!(lease(Some(3), 10).await, ["build:h"], "and taken");
    assert_eq!(waiting(swept).await, 2, "none leased");

    // Off: one more waits on a swept one, and another band wants one.
    let proxy = RepoId::new();
    let mut ob = Outbox::new();
    let mut parked = build("build:s5", swept);
    parked.not_before = Some(crate::model::PARKED);
    ob.job(parked);
    ob.build(BuildWrite::Wait {
        cache_key: "build:s5".into(),
        deps: vec![BuildDep {
            cache_key: "build:s4".into(),
            package: "depa".into(),
            version: "1.0".into(),
        }],
        payload: serde_json::json!({}),
    });
    ob.job(build("build:r", priority::BUILD_RANKED));
    ob.job(crate::kinds::build_full_sweep_job(proxy));
    s.write_outbox(ob, T0).await.unwrap();
    let got = s
        .lease_jobs(&lease_query(&[kind::BUILD_FULL_SWEEP], &[], 1), T0)
        .await
        .unwrap();
    let state = serde_json::json!({ "day": "2030-03-01", "after": "zoo", "complete": true,
        "fetched": 7, "looked": 9, "queued": 5 });
    s.complete_job(
        got[0].id,
        got[0].fencing,
        &got[0].idempotency_key,
        Some(state),
        Outbox::new(),
        T0,
    )
    .await
    .unwrap();
    let stale = Fence {
        lease: "scheduler",
        fencing: 7,
    };
    assert_eq!(
        s.cancel_sweep_builds(Some(stale), T0 + 1).await,
        Err(StoreError::FencedOut)
    );
    assert_eq!(waiting(swept).await, 3, "untouched");
    assert_eq!(s.cancel_sweep_builds(None, T0 + 1).await.unwrap(), 3);
    assert_eq!(s.cancel_sweep_builds(None, T0 + 2).await.unwrap(), 0);
    let job = async |key: &str| s.job_by_key("build", key).await.unwrap().unwrap();
    let mut dead = 0;
    for key in names.iter().chain(&["build:s5"]) {
        let j = job(key).await;
        if j.state == JobState::Dead {
            dead += 1;
            assert!(j.last_error.unwrap().starts_with(BUILD_OUT_OF_SCOPE));
            assert_eq!(j.result.unwrap()["cancelled"]["reason"], "sweep_off");
            assert_eq!(j.priority, priority::BUILD_CANCELLED);
            assert!(s.build_key(key).await.unwrap().is_none(), "{key}: no key");
        } else {
            assert_eq!(j.state, JobState::Leased, "{key}");
        }
    }
    assert_eq!(dead, 3);
    assert_eq!(job("build:r").await.state, JobState::Queued);
    let walk = s
        .job_by_key(
            kind::BUILD_FULL_SWEEP,
            &crate::kinds::build_full_sweep_key(proxy),
        )
        .await
        .unwrap()
        .unwrap()
        .result
        .unwrap();
    assert_eq!(walk["after"], serde_json::Value::Null);
    assert_eq!(
        (&walk["complete"], &walk["fetched"]),
        (&false.into(), &7.into())
    );
    // Wanted again by another tier, one is queued afresh in its band.
    enqueue(s, vec![build("build:s5", priority::BUILD_RANKED)], T0 + 3).await;
    let j = job("build:s5").await;
    assert_eq!(
        (j.state, j.priority),
        (JobState::Queued, priority::BUILD_RANKED)
    );
}

/// Story 6.5 (review of PR 4, S1): a build needed as a dependency only is
/// requeued when it is dead for what a plan ends, never past the backoff of
/// one dead for infrastructure, whose band is raised all the same. Waiting
/// builds are counted by what they require.
pub async fn a_dependency_dead_for_infrastructure_keeps_its_backoff<S: Store>(s: &S) {
    use crate::model::{BUILD_BLOCKED_BY, BUILD_INPUTS_UNPUBLISHED, BUILD_OUT_OF_SCOPE, Outbox};
    use registry_types::JobState;
    let (arm, x86) = ("rhel-9-arm64", "ubuntu-24.04-x86_64");
    let build = |key: &str, target: &str, band: i64, dedupe: Dedupe| {
        let mut j = target_build(key, target, band);
        j.max_attempts = 1;
        j.dedupe = dedupe;
        j
    };
    let ends = [
        ("build:lost", "runner.infrastructure: gone", false),
        ("build:expired", "lease expired", false),
        ("build:blocked", BUILD_BLOCKED_BY, true),
        ("build:cancelled", BUILD_OUT_OF_SCOPE, true),
        ("build:inputs", BUILD_INPUTS_UNPUBLISHED, true),
    ];
    let all = |band: i64, dedupe: Dedupe| -> Vec<NewJob> {
        let mut out = Vec::new();
        for (key, _, _) in ends {
            out.push(build(key, arm, band, dedupe));
        }
        out
    };
    enqueue(s, all(68, Dedupe::RearmOnDead), T0).await;
    enqueue(
        s,
        vec![build("build:other", x86, 68, Dedupe::RearmOnDead)],
        T0,
    )
    .await;
    let by = s.waiting_builds(68).await.unwrap();
    assert_eq!(
        by.into_iter().collect::<Vec<_>>(),
        [(capability_of(arm), 5), (capability_of(x86), 1)]
    );
    let mut q = lease_query(&["build"], &[], 10);
    q.capabilities = vec![capability_of(arm)];
    for j in s.lease_jobs(&q, T0).await.unwrap() {
        let (_, why, _) = ends.iter().find(|e| e.0 == j.idempotency_key).unwrap();
        let j = s.fail_job(j.id, j.fencing, why, 0, T0).await.unwrap();
        assert_eq!(j.state, JobState::Dead);
    }
    // Needed by another build, twice, and wanted itself by the last plan.
    for _ in 0..2 {
        enqueue(s, all(66, Dedupe::RearmOnPlanDead), T0 + 1).await;
        for (key, _, requeued) in ends {
            let j = s.job_by_key("build", key).await.unwrap().unwrap();
            let want = if requeued {
                JobState::Queued
            } else {
                JobState::Dead
            };
            assert_eq!((j.state, j.priority), (want, 66), "{key}");
        }
    }
    let mut ob = Outbox::new();
    ob.job(build("build:lost", arm, 66, Dedupe::RearmOnPlanDead));
    ob.job(build("build:lost", arm, 60, Dedupe::RearmOnDead));
    ob.job(build("build:lost", arm, 63, Dedupe::RearmOnPlanDead));
    ob.drop_repeats();
    assert_eq!(
        ob.jobs.len(),
        1,
        "written once, as the plan of its own asks"
    );
    s.write_outbox(ob, T0 + 2).await.unwrap();
    let j = s.job_by_key("build", "build:lost").await.unwrap().unwrap();
    assert_eq!((j.state, j.priority), (JobState::Queued, 60));
}

/// The top-level sources of `repo_type` repositories, as `cran`'s.
fn planned(repo_type: &str) -> crate::model::PlannedSources {
    crate::model::PlannedSources {
        repo_type: repo_type.to_owned(),
        dir: String::new(),
        all_of_proxies: false,
    }
}

/// Story 6.5 crit 2: a scope that builds Bioconductor releases too. With
/// the entry gone their waiting builds are cancelled and no others, though
/// they need the same runner; back, the pass is queued. The writes that
/// ask for it (`needs`) do nothing without it.
pub async fn the_bioconductor_switch_is_part_of_the_scope<S: Store>(s: &S) {
    use crate::kinds::{BUILD_SCOPE_KEY, build_plan_job};
    use crate::model::{BIOCONDUCTOR_SCOPE, BuildScope, BuildWrite, Outbox};
    use registry_types::JobState;
    use registry_types::id::{DecisionId, RepoId};
    let target = "rhel-8-arm64";
    let cap = capability_of(target);
    let (off, on) = (
        vec![cap.clone()],
        vec![BIOCONDUCTOR_SCOPE.to_owned(), cap.clone()],
    );
    let base = "build:aa:4.5:rhel-8:arm64:sha256%3Abb:-";
    let release = format!("{base}:bioc-3.22");
    let pass = async || {
        let j = s.job_by_key("build.scope", BUILD_SCOPE_KEY).await;
        let j = j.unwrap().unwrap();
        let raw = j.result.clone().unwrap();
        (j.state, BuildScope::of(j.result.as_ref()).unwrap(), raw)
    };
    let done = async |at: i64| {
        let j = s
            .lease_jobs(&lease_query(&["build.scope"], &[], 1), T0 + at)
            .await
            .unwrap()
            .pop()
            .unwrap();
        let mut state = BuildScope::of(j.result.as_ref()).unwrap();
        state.complete = true;
        let (key, state) = (&j.idempotency_key, Some(state.to_json()));
        s.complete_job(j.id, j.fencing, key, state, Outbox::new(), T0 + at)
            .await
            .unwrap();
    };
    // What a scope without it recorded (or a node that does not know it).
    s.enter_build_scope(&off, None, T0).await.unwrap();
    done(1).await;
    let writes = async |at: i64| {
        let (repo, decision) = (RepoId::new(), DecisionId::new());
        let needs = Some(BIOCONDUCTOR_SCOPE.to_owned());
        let before = pass().await.1.generation;
        let mut ob = Outbox::new();
        ob.build(BuildWrite::PlanIfScoped {
            repo,
            decision,
            needs: needs.clone(),
        });
        ob.build(BuildWrite::RestartScope { needs });
        s.write_outbox(ob, T0 + at).await.unwrap();
        let key = build_plan_job(repo, decision).idempotency_key;
        let planned = s.job_by_key("build.plan", &key).await.unwrap().is_some();
        (planned, pass().await.1.generation - before)
    };
    assert_eq!(writes(2).await, (false, 0), "releases are not built");

    assert!(s.enter_build_scope(&on, None, T0 + 3).await.unwrap().queued);
    let (state, scope, raw) = pass().await;
    assert_eq!((state, &scope.scope), (JobState::Queued, &on));
    // Targets stay apart from the switch in what is stored.
    assert_eq!(raw["scope"], serde_json::json!([cap]));
    assert_eq!(raw["bioconductor"], true);
    done(4).await;
    assert_eq!(writes(5).await, (true, 1));
    done(6).await;
    enqueue(
        s,
        vec![
            target_build(base, target, 60),
            target_build(&release, target, 60),
        ],
        T0 + 7,
    )
    .await;
    let same = s.enter_build_scope(&on, None, T0 + 8).await.unwrap();
    assert!(same.cancelled.is_empty() && !same.queued);
    let entered = s.enter_build_scope(&off, None, T0 + 9).await.unwrap();
    assert_eq!(entered.cancelled, [(capability_of(target), 1)].into());
    assert!(!entered.queued, "it only shrank");
    for (key, state) in [(base, JobState::Queued), (&*release, JobState::Dead)] {
        let j = s.job_by_key("build", key).await.unwrap().unwrap();
        assert_eq!(j.state, state, "{key}");
    }
    assert_eq!(pass().await.2["bioconductor"], false);
    assert!(
        s.enter_build_scope(&on, None, T0 + 10)
            .await
            .unwrap()
            .queued
    );
}

/// Story 6.5 crit 2: the sources a pass plans of Bioconductor releases:
/// one tree's, and every one of a proxy; `cran` sources beside them, in
/// one order. A missing dependency is found in any tree, and a binary is
/// never taken for one. An on-demand request counts on the day it was
/// first made.
pub async fn release_sources_are_planned_and_found<S: Store>(s: &S) {
    use super::{digest, org_and_repo, publish_file, repo};
    use crate::model::{BuildRequest, BuildWrite, Outbox, PlannedSources};
    use registry_types::RepoKind;
    let (org, cran) = org_and_repo(s, "plain").await;
    let mut ids = std::collections::BTreeMap::new();
    let release = async |name: &str, kind: RepoKind| {
        let mut r = repo(&org, name);
        (r.kind, r.repo_type) = (kind, "bioconductor".into());
        s.insert_repository(&r, Outbox::new(), T0).await.unwrap();
        r
    };
    let hosted = release("release-hosted", RepoKind::Hosted).await;
    let proxy = release("release-proxy", RepoKind::Proxy).await;
    for (i, (r, package, file)) in [
        (&cran, "plain", "plain_1.0.tar.gz"),
        (&hosted, "soft", "bioc/soft_1.0.tar.gz"),
        (&hosted, "ann", "data/annotation/ann_1.0.tar.gz"),
        (&proxy, "mirrored", "bioc/mirrored_1.0.tar.gz"),
        (
            &hosted,
            "built",
            "bioc/ubuntu-24.04-x86_64+4.5+built_1.0.tar.gz",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let n = u8::try_from(i).unwrap() + 220;
        let d = publish_file(s, r, package, "1.0", Some(file), digest(n)).await;
        ids.insert(package, d.id);
    }
    let releases = PlannedSources {
        repo_type: "bioconductor".into(),
        dir: "bioc/".into(),
        all_of_proxies: true,
    };
    let sorted = |names: &[&str]| {
        let mut out: Vec<_> = names.iter().map(|n| ids[n]).collect();
        out.sort_by_key(ToString::to_string);
        out
    };
    let of = [planned(&cran.repo_type), releases.clone()];
    let got = s.plannable_sources(&of, None, 10).await.unwrap();
    assert_eq!(got, sorted(&["plain", "soft", "mirrored"]));
    let got = s.plannable_sources(&of[..1], None, 10).await.unwrap();
    assert_eq!(got, sorted(&["plain"]));
    let mut named = releases;
    named.all_of_proxies = false;
    let got = s.plannable_sources(&[named], None, 10).await.unwrap();
    assert_eq!(got, sorted(&["soft"]), "no request names the proxy's");

    // A plan read these as missing: one published by now is planned again
    // at once, one that is not is watched.
    let watcher = ids["soft"];
    for (package, held) in [("ann", true), ("soft", true), ("built", false)] {
        let mut ob = Outbox::new();
        ob.build(BuildWrite::Watch {
            repo: hosted.id,
            package: package.into(),
            decision: watcher,
            missing: true,
        });
        s.write_outbox(ob, T0 + 1).await.unwrap();
        let watched = s.build_watches(hosted.id, package).await.unwrap();
        assert_eq!(watched.is_empty(), held, "{package}");
    }
    // The same for a dependency of a build left failed: a source newer than
    // the plan's reading is found in any tree (ruling F516).
    for (package, seen, newer) in [
        ("ann", 0, true),
        ("soft", 0, true),
        ("ann", i64::MAX, false),
        ("built", 0, false),
    ] {
        let decision = registry_types::id::DecisionId::new();
        let mut ob = Outbox::new();
        ob.build(BuildWrite::WatchSince {
            repo: hosted.id,
            package: package.into(),
            decision,
            seen,
        });
        s.write_outbox(ob, T0 + 1).await.unwrap();
        let replan = crate::kinds::build_replan_job(hosted.id, decision);
        let queued = s.job_by_key(&replan.kind, &replan.idempotency_key);
        assert_eq!(queued.await.unwrap().is_some(), newer, "{package} {seen}");
    }

    // What a source waits for: names the repository holds no source of.
    let one = ["bioc/ubuntu-24.04-x86_64+4.5+".to_owned()];
    let two = [one[0].clone(), "bioc/rhel-9-arm64+4.5+".to_owned()];
    let waits_on = async |repo: &registry_types::id::RepoId, d, on: &[String]| {
        let got = s.missing_sources(*repo, d, on).await.unwrap();
        got.into_iter()
            .map(|w| (w.package, w.version, w.missing))
            .collect::<Vec<_>>()
    };
    let waits = async |repo: &registry_types::id::RepoId, d| waits_on(repo, d, &one).await;
    let missing = [("soft".to_owned(), "1.0".to_owned(), "built".to_owned())];
    assert_eq!(waits(&hosted.id, None).await, missing);
    assert_eq!(waits(&hosted.id, Some(watcher)).await, missing);
    assert_eq!(waits(&hosted.id, Some(ids["ann"])).await, []);
    assert_eq!(waits(&proxy.id, None).await, []);
    let mut ob = Outbox::new();
    ob.build(BuildWrite::Watch {
        repo: hosted.id,
        package: "ann".into(),
        decision: watcher,
        missing: false,
    });
    s.write_outbox(ob, T0 + 2).await.unwrap();
    assert_eq!(
        waits(&hosted.id, None).await,
        missing,
        "a dependency it holds is watched, not missing"
    );
    // With its binaries it waits for nothing: with each wanted one, and of
    // its own version.
    for (n, file, on_one, on_two) in [
        (230, "bioc/ubuntu-24.04-x86_64+4.5+soft_0.9.tar.gz", 1, 1),
        (231, "bioc/ubuntu-24.04-x86_64+4.5+soft_1.0.tar.gz", 0, 1),
        (232, "bioc/rhel-9-arm64+4.5+soft_1.0.tar.gz", 0, 0),
    ] {
        let version = if n == 230 { "0.9" } else { "1.0" };
        publish_file(s, &hosted, "soft", version, Some(file), digest(n)).await;
        for (on, want) in [(&one[..], on_one), (&two[..], on_two), (&[], 0)] {
            let got = waits_on(&hosted.id, Some(watcher), on).await;
            assert_eq!(got.len(), want, "{file} {on:?}");
        }
    }

    let request = |version: &str| {
        BuildWrite::Request(BuildRequest {
            repo: proxy.id,
            package: "mirrored".into(),
            version: version.into(),
            target: "ubuntu-24.04-x86_64".into(),
            r_minor: "4.5".into(),
            tier: "on_demand".into(),
        })
    };
    for (version, at) in [("1.0", 10), ("1.1", 20), ("1.0", 30)] {
        let mut ob = Outbox::new();
        ob.build(request(version));
        s.write_outbox(ob, T0 + at).await.unwrap();
    }
    for (since, n) in [(0, 2), (10, 2), (11, 1), (21, 0)] {
        let got = s.build_requests_since(proxy.id, T0 + since).await;
        assert_eq!(got.unwrap(), n, "since {since}");
    }
    assert_eq!(s.build_requests_since(hosted.id, T0).await.unwrap(), 0);
}

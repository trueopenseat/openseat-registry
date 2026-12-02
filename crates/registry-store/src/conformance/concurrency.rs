//! Concurrent writers: the guarantees that need the database, not code
//! paths.

use super::*;
use crate::repo::StoreError;
use std::collections::BTreeSet;

pub async fn one_row_two_writers<S: Store + Send + Sync>(s: &S) {
    let o = org("race");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..8 {
        let s = s.clone();
        let mut mine = o.clone();
        mine.display_name = Some(format!("writer {i}"));
        tasks.push(tokio::spawn(async move {
            s.update_org(
                &mine,
                outbox(vec![event("organisation.updated", mine.id)]),
                T0,
            )
            .await
        }));
    }
    let mut won = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => won += 1,
            Err(StoreError::Conflict) => {}
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(won, 1, "exactly one compare-and-set wins");
    assert_eq!(s.org(o.id).await.unwrap().unwrap().revision, 2);
    assert_eq!(
        s.events_after(0, 100, None, Some("organisation.updated"))
            .await
            .unwrap()
            .len(),
        1,
        "losers write no event"
    );
}

pub async fn concurrent_events_get_distinct_consecutive_seqs<S: Store + Send + Sync>(s: &S) {
    let before = s.last_seq().await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..16 {
        let s = s.clone();
        tasks.push(tokio::spawn(async move {
            let events = (0..5)
                .map(|k| event("c.test", format!("{i}-{k}")))
                .collect();
            s.write_outbox(outbox(events), T0 + i).await.unwrap()
        }));
    }
    let mut all = BTreeSet::new();
    for t in tasks {
        let seqs = t.await.unwrap();
        for pair in seqs.windows(2) {
            assert_eq!(pair[1], pair[0] + 1, "one change's events are one block");
        }
        all.extend(seqs);
    }
    let expected: BTreeSet<i64> = (before + 1..=before + 80).collect();
    assert_eq!(all, expected, "gap-free and distinct");
    let events = s.events_after(before, 1000, None, None).await.unwrap();
    assert_eq!(events.len(), 80);
    for pair in events.windows(2) {
        assert!(pair[1].at >= pair[0].at, "at is monotone in seq");
    }
}

pub async fn concurrent_leases_grant_each_job_once<S: Store + Send + Sync>(s: &S) {
    let jobs = (0..20)
        .map(|i| new_job("scan", &format!("scan:{i}"), 10, Dedupe::Forever))
        .collect();
    enqueue(s, jobs, T0).await;
    let mut tasks = Vec::new();
    for w in 0..4 {
        let s = s.clone();
        tasks.push(tokio::spawn(async move {
            let mut q = lease_query(&["scan"], &[], 3);
            q.holder = format!("worker-{w}");
            let mut mine = Vec::new();
            loop {
                let got = s.lease_jobs(&q, T0).await.unwrap();
                if got.is_empty() {
                    break;
                }
                mine.extend(got.into_iter().map(|j| j.id));
            }
            mine
        }));
    }
    let mut seen = BTreeSet::new();
    for t in tasks {
        for id in t.await.unwrap() {
            assert!(seen.insert(id), "a job was leased twice");
        }
    }
    assert_eq!(seen.len(), 20);
}

/// Leasers taking one job each do not lock each other out: with as many
/// jobs as leasers, every leaser gets one at the first try (on Postgres a
/// leaser locks only the row it takes).
pub async fn concurrent_leasers_each_get_a_job<S: Store + Send + Sync>(s: &S) {
    for round in 0..5 {
        let jobs = (0..4)
            .map(|i| {
                new_job(
                    "index.render",
                    &format!("render:{round}:{i}"),
                    20,
                    Dedupe::Rearm,
                )
            })
            .collect();
        enqueue(s, jobs, T0).await;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(4));
        let mut tasks = Vec::new();
        for w in 0..4 {
            let s = s.clone();
            let barrier = barrier.clone();
            tasks.push(tokio::spawn(async move {
                let mut q = lease_query(&["index.render"], &[], 1);
                q.holder = format!("render-{w}");
                barrier.wait().await;
                s.lease_jobs(&q, T0).await.unwrap().len()
            }));
        }
        let mut total = 0;
        for t in tasks {
            total += t.await.unwrap();
        }
        assert_eq!(total, 4, "round {round}: every leaser got a job");
    }
}

pub async fn one_file_two_digests_one_claim<S: Store + Send + Sync>(s: &S) {
    let (_, r) = org_and_repo(s, "claims").await;
    let mut tasks = Vec::new();
    for n in 20..28u8 {
        let s = s.clone();
        let w = stage_write(&r, "pkg", "1.0", digest(n));
        tasks.push(tokio::spawn(
            async move { s.stage(&w, Outbox::new(), T0).await },
        ));
    }
    let mut created = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(StageOutcome::Created(_)) => created += 1,
            Ok(StageOutcome::Claimed { .. }) | Err(StoreError::Conflict) => {}
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(created, 1, "one digest holds the file");
}

pub async fn one_lease_two_holders<S: Store + Send + Sync>(s: &S) {
    let mut tasks = Vec::new();
    for h in 0..6 {
        let s = s.clone();
        tasks.push(tokio::spawn(async move {
            s.acquire_lease("scheduler", &format!("h{h}"), 15_000, T0)
                .await
                .unwrap()
        }));
    }
    let mut holders = 0;
    for t in tasks {
        if t.await.unwrap().is_some() {
            holders += 1;
        }
    }
    assert_eq!(holders, 1);
}

/// Event-writing transactions on one repository (a config change and
/// publications that move its `head_seq`) never deadlock: every one locks
/// the event counter first.
pub async fn writers_of_one_repository_do_not_deadlock<S: Store + Send + Sync>(s: &S) {
    let (_, r) = org_and_repo(s, "busy").await;
    let mut tasks = Vec::new();
    for i in 0..6u8 {
        let s = s.clone();
        let r = r.clone();
        tasks.push(tokio::spawn(async move {
            publish(&s, &r, &format!("p{i}"), "1", digest(40 + i)).await;
        }));
    }
    for i in 0..6 {
        let s = s.clone();
        let id = r.id;
        tasks.push(tokio::spawn(async move {
            loop {
                let mut cur = s.repository(id).await.unwrap().unwrap();
                cur.config = serde_json::json!({ "allowlist": [format!("p{i}*")] });
                let ob = outbox(vec![event("repository.updated", id)]);
                match s.update_repository(&cur, ob, T0).await {
                    Ok(_) => break,
                    Err(StoreError::Conflict) => continue,
                    Err(e) => panic!("{e}"),
                }
            }
        }));
    }
    for t in tasks {
        t.await.expect("no writer failed");
    }
    assert_eq!(s.open_packages(r.id, None, 100).await.unwrap().len(), 6);
    assert_eq!(s.repository(r.id).await.unwrap().unwrap().revision, 7);
}

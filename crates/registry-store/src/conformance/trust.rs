//! E03 story 3.1 (arch-epic-e03 Data schema, AD-59..AD-61): scanner
//! registrations saved by compare-and-set, report blob rows, every current
//! decision of a digest, and a leased job moved straight to `dead`.

use super::*;
use crate::repo::StoreError;
use registry_types::JobState;
use std::collections::BTreeMap;

pub async fn scanner_registrations_are_compare_and_set<S: Store>(s: &S) {
    let none = BTreeMap::new();
    assert_eq!(s.scanner_registrations().await.unwrap(), none);
    let one: BTreeMap<String, String> =
        [("osv".to_owned(), "{\"required\":true}".to_owned())].into();
    let before = s.last_seq().await.unwrap();
    s.replace_scanner_registrations(
        &none,
        &one,
        outbox(vec![event("scanner.registered", "osv")]),
        T0,
    )
    .await
    .unwrap();
    assert_eq!(s.scanner_registrations().await.unwrap(), one);
    assert_eq!(s.last_seq().await.unwrap(), before + 1, "with its event");
    // A writer that read before the change loses, and writes no event.
    assert_eq!(
        s.replace_scanner_registrations(
            &none,
            &one,
            outbox(vec![event("scanner.registered", "osv")]),
            T0
        )
        .await,
        Err(StoreError::Conflict)
    );
    assert_eq!(s.last_seq().await.unwrap(), before + 1);
    let two: BTreeMap<String, String> = [
        ("osv".to_owned(), "{\"required\":false}".to_owned()),
        ("extra".to_owned(), "{}".to_owned()),
    ]
    .into();
    s.replace_scanner_registrations(&one, &two, Outbox::new(), T0 + 1)
        .await
        .unwrap();
    assert_eq!(s.scanner_registrations().await.unwrap(), two);
    s.replace_scanner_registrations(&two, &none, Outbox::new(), T0 + 2)
        .await
        .unwrap();
    assert_eq!(s.scanner_registrations().await.unwrap(), none);
}

pub async fn report_blobs_and_decisions_of_a_digest<S: Store>(s: &S) {
    let b = Blob {
        digest: digest(91),
        size: 7,
        created_at: T0,
    };
    s.put_blobs(&[b.clone(), b.clone()]).await.unwrap();
    s.put_blobs(std::slice::from_ref(&b)).await.unwrap();
    assert_eq!(s.blob(b.digest).await.unwrap(), Some(b));
    s.put_blobs(&[]).await.unwrap();

    let (_, r1) = org_and_repo(s, "one").await;
    let (_, r2) = org_and_repo(s, "two").await;
    let d = digest(92);
    let published = publish(s, &r1, "pkg", "1.0", d).await;
    let mut w = stage_write(&r2, "pkg", "1.0", d);
    // The same file and bytes: the one artifact row (AD-28).
    w.artifact = s.artifact(published.artifact_id).await.unwrap().unwrap();
    w.decision.artifact_id = w.artifact.id;
    let StageOutcome::Created(staged) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("expected a new decision");
    };
    let all = s.current_for_digest(d).await.unwrap();
    let ids: Vec<_> = all.iter().map(|(d, _)| d.id).collect();
    let mut want = vec![published.id, staged.id];
    want.sort();
    assert_eq!(ids, want, "every current decision, in any state");
    assert!(all.iter().all(|(_, a)| a.digest == d));
    assert!(s.scanning_for_digest(d).await.unwrap().is_empty());
    assert!(s.current_for_digest(digest(93)).await.unwrap().is_empty());
}

pub async fn a_leased_job_can_be_killed<S: Store>(s: &S) {
    enqueue(
        s,
        vec![new_job("scan", "scan:kill", 0, Dedupe::Forever)],
        T0,
    )
    .await;
    let j = s
        .lease_jobs(&lease_query(&["scan"], &[], 1), T0)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(j.attempts, 1);
    assert_eq!(
        s.kill_job(j.id, j.fencing + 1, "jobs.egress_refused", T0)
            .await,
        Err(StoreError::LeaseLost {
            current_fencing: j.fencing
        })
    );
    let before = s.last_seq().await.unwrap();
    let dead = s
        .kill_job(j.id, j.fencing, "jobs.egress_refused", T0 + 1)
        .await
        .unwrap();
    assert_eq!(dead.state, JobState::Dead, "dead on its first attempt");
    assert_eq!(dead.last_error.as_deref(), Some("jobs.egress_refused"));
    assert_eq!(s.last_seq().await.unwrap(), before + 1, "job.dead written");
    assert!(
        s.lease_jobs(&lease_query(&["scan"], &[], 1), T0 + 10)
            .await
            .unwrap()
            .is_empty()
    );
}

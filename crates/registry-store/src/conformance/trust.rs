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

/// E03 story 3.2 (AD-63, AD-66, AD-68): policy sets saved by
/// compare-and-set per scope with their revisions and events; a
/// state-keeping write moving the policy revision, flags, `not_before`
/// and an approval, idempotent per person.
pub async fn policy_sets_flags_and_approvals<S: Store>(s: &S) {
    use crate::model::{Approval, DecisionExtra, Flag, PolicyRevisionRow, PolicySetRow};
    use registry_types::id::RowId;
    let (o, r) = org_and_repo(s, "pol").await;
    let set = |repo: Option<RepoId>, source: &str| PolicySetRow {
        id: RowId::new(),
        created_at: T0,
        updated_at: T0,
        revision: 0,
        org_id: o.id,
        repo_id: repo,
        source: source.to_owned(),
        normalised: "{}".to_owned(),
    };
    let rev = PolicyRevisionRow {
        hash: "sha256:aa".to_owned(),
        created_at: T0,
        normalised: "{\"api\":1}".to_owned(),
    };
    let before = s.last_seq().await.unwrap();
    let org_set = s
        .put_policy_set(
            &set(None, "api = 1"),
            Some(0),
            &[rev.clone(), rev.clone()],
            outbox(vec![event("policy.updated", "org")]),
            T0,
        )
        .await
        .unwrap();
    assert_eq!(org_set.revision, 1);
    assert_eq!(s.last_seq().await.unwrap(), before + 1, "with its event");
    assert_eq!(
        s.policy_revision("sha256:aa").await.unwrap(),
        Some(rev.clone())
    );
    assert_eq!(s.policy_revision("sha256:bb").await.unwrap(), None);
    // A stale compare-and-set loses and writes nothing.
    assert_eq!(
        s.put_policy_set(
            &set(None, "api = 1\n"),
            Some(0),
            &[],
            outbox(vec![event("policy.updated", "x")]),
            T0
        )
        .await,
        Err(StoreError::Conflict)
    );
    assert_eq!(s.last_seq().await.unwrap(), before + 1);
    let org_set = s
        .put_policy_set(
            &set(None, "api = 1\n# two"),
            Some(1),
            &[],
            Outbox::new(),
            T0 + 1,
        )
        .await
        .unwrap();
    assert_eq!(
        (org_set.revision, org_set.source.as_str()),
        (2, "api = 1\n# two")
    );
    assert_eq!(org_set.repo_id, None);
    // The repository's own set is a separate scope.
    assert_eq!(s.policy_set(o.id, Some(r.id)).await.unwrap(), None);
    let repo_set = s
        .put_policy_set(
            &set(Some(r.id), "api = 1\nmin_age = \"1d\""),
            None,
            &[],
            Outbox::new(),
            T0,
        )
        .await
        .unwrap();
    assert_eq!(repo_set.repo_id, Some(r.id));
    assert_eq!(s.policy_sets_of_org(o.id).await.unwrap().len(), 2);
    assert_eq!(
        s.policy_set(o.id, None).await.unwrap().unwrap().source,
        "api = 1\n# two"
    );
    // A delete with a stale expected revision changes nothing (review
    // R45, If-Match).
    assert_eq!(
        s.delete_policy_set(
            o.id,
            r.id,
            Some(repo_set.revision + 1),
            &[],
            Outbox::new(),
            T0
        )
        .await,
        Err(StoreError::Conflict)
    );
    assert!(s.policy_set(o.id, Some(r.id)).await.unwrap().is_some());
    s.delete_policy_set(o.id, r.id, Some(repo_set.revision), &[], Outbox::new(), T0)
        .await
        .unwrap();
    assert_eq!(s.policy_set(o.id, Some(r.id)).await.unwrap(), None);
    assert_eq!(
        s.delete_policy_set(o.id, r.id, None, &[], Outbox::new(), T0)
            .await,
        Err(StoreError::NotFound)
    );

    // A state-keeping write on a published decision.
    let d = publish(s, &r, "pkg", "1.0", digest(95)).await;
    let flag = |id: &str| Flag {
        adapter: "osv".to_owned(),
        finding_id: id.to_owned(),
        kind: "vuln".to_owned(),
        severity: "high".to_owned(),
    };
    let mut w = step(
        &d,
        DecisionState::Published,
        DecisionState::Published,
        MembershipOp::None,
    );
    w.extra = DecisionExtra {
        policy_revision: Some("sha256:aa".to_owned()),
        flags: Some(vec![flag("B"), flag("A")]),
        not_before: Some(Some(T0 + 5)),
        approval: None,
    };
    let out = s.transition(&[w], Outbox::new(), T0 + 2).await.unwrap();
    assert_eq!(out[0].state, DecisionState::Published);
    assert_eq!(out[0].policy_revision, "sha256:aa");
    assert!(out[0].flagged);
    assert_eq!(out[0].not_before, Some(T0 + 5));
    assert_eq!(out[0].reason, d.reason, "the reason is kept");
    assert_eq!(out[0].revision, d.revision + 1);
    assert_eq!(
        s.decision_flags(r.id, d.artifact_id).await.unwrap(),
        vec![flag("A"), flag("B")]
    );
    // Flags replace; an empty set clears the annotation.
    let mut w = step(
        &out[0],
        DecisionState::Published,
        DecisionState::Published,
        MembershipOp::None,
    );
    w.extra.flags = Some(Vec::new());
    w.extra.not_before = Some(None);
    let out = s.transition(&[w], Outbox::new(), T0 + 3).await.unwrap();
    assert!(!out[0].flagged);
    assert_eq!(out[0].not_before, None);
    assert_eq!(out[0].policy_revision, "sha256:aa", "kept when not given");
    assert!(
        s.decision_flags(r.id, d.artifact_id)
            .await
            .unwrap()
            .is_empty()
    );
    // Approvals: one row per person and action.
    for i in 0..2 {
        let mut w = step(
            &out[0],
            DecisionState::Published,
            DecisionState::Published,
            MembershipOp::None,
        );
        w.extra.approval = Some(Approval {
            id: RowId::new(),
            created_at: T0 + i,
            repo_id: r.id,
            artifact_id: d.artifact_id,
            decision_id: d.id,
            action: "approve".to_owned(),
            principal_kind: "user".to_owned(),
            principal_id: "u1".to_owned(),
            person_key: "user:u1".to_owned(),
            note: None,
            basis: "sha256:b1".to_owned(),
        });
        // The compare-and-set on the state alone.
        s.transition(&[w], Outbox::new(), T0 + 4).await.unwrap();
    }
    let a = s.approvals(d.id).await.unwrap();
    assert_eq!(a.len(), 1, "the same person approves once");
    assert_eq!(a[0].person_key, "user:u1");
    assert_eq!(a[0].basis, "sha256:b1");
    // On another basis (policy revision and verdicts), the same person's
    // approval is a row of its own (review F19).
    let mut w = step(
        &out[0],
        DecisionState::Published,
        DecisionState::Published,
        MembershipOp::None,
    );
    w.extra.approval = Some(Approval {
        id: RowId::new(),
        created_at: T0 + 9,
        repo_id: r.id,
        artifact_id: d.artifact_id,
        decision_id: d.id,
        action: "approve".to_owned(),
        principal_kind: "user".to_owned(),
        principal_id: "u1".to_owned(),
        person_key: "user:u1".to_owned(),
        note: None,
        basis: "sha256:b2".to_owned(),
    });
    s.transition(&[w], Outbox::new(), T0 + 9).await.unwrap();
    let a = s.approvals(d.id).await.unwrap();
    assert_eq!(a.len(), 2);
    assert_eq!(a[1].basis, "sha256:b2");

    // Every repository's current decisions in one state, by id (the
    // review queue; review R20).
    let d2 = publish(s, &r, "pkg", "2.0", digest(96)).await;
    let all = s
        .decisions_in_state(DecisionState::Published, None, 100)
        .await
        .unwrap();
    assert!(
        all.iter()
            .all(|x| x.state == DecisionState::Published && x.current)
    );
    assert!(all.iter().any(|x| x.id == d.id) && all.iter().any(|x| x.id == d2.id));
    let (first, second) = if d.id.to_string() < d2.id.to_string() {
        (d.id, d2.id)
    } else {
        (d2.id, d.id)
    };
    let page = s
        .decisions_in_state(DecisionState::Published, Some(first), 100)
        .await
        .unwrap();
    assert!(page.iter().any(|x| x.id == second));
    assert!(!page.iter().any(|x| x.id == first));
    assert!(
        s.decisions_in_state(DecisionState::AwaitingReview, None, 100)
            .await
            .unwrap()
            .iter()
            .all(|x| x.state == DecisionState::AwaitingReview && x.repo_id != r.id)
    );

    // The AD-65 rollout finds repositories holding current decisions under
    // a `builtin:` revision (review R63, G4): d2 is one, d is not.
    let builtin = s.repos_with_builtin_decisions().await.unwrap();
    assert!(builtin.contains(&r.id), "{builtin:?}");
    let mut w = step(
        &d2,
        DecisionState::Published,
        DecisionState::Published,
        MembershipOp::None,
    );
    w.extra.policy_revision = Some("sha256:bb".to_owned());
    s.transition(&[w], Outbox::new(), T0 + 5).await.unwrap();
    // A staged decision under a builtin revision does not count.
    let staged = stage_write(&r, "pkg", "3.0", digest(97));
    s.stage(&staged, Outbox::new(), T0).await.unwrap();
    assert!(
        !s.repos_with_builtin_decisions()
            .await
            .unwrap()
            .contains(&r.id)
    );

    // Due min_age holds (the release sweep, review F11).
    let held = stage_write(&r, "pkg", "4.0", digest(98));
    let StageOutcome::Created(h) = s.stage(&held, Outbox::new(), T0).await.unwrap() else {
        panic!("a new decision");
    };
    let mut w = step(
        &h,
        DecisionState::Staged,
        DecisionState::Scanning,
        MembershipOp::None,
    );
    w.extra.not_before = Some(Some(T0 + 50));
    s.transition(&[w], Outbox::new(), T0).await.unwrap();
    assert!(
        !s.due_holds(T0 + 49, 100)
            .await
            .unwrap()
            .contains(&digest(98))
    );
    assert!(
        s.due_holds(T0 + 50, 100)
            .await
            .unwrap()
            .contains(&digest(98))
    );
}

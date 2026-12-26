//! E03 story 3.1 (arch-epic-e03 Data schema, AD-59..AD-61): scanner
//! registrations saved by compare-and-set, report blob rows, every current
//! decision of a digest, and a leased job moved straight to `dead`.

use super::*;
use crate::repo::StoreError;
use registry_types::JobState;
use registry_types::id::RowId;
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
    // The same bytes under another name, and other bytes, wait for a scan.
    for (package, of) in [("same", d), ("other", digest(94))] {
        let w = stage_write(&r1, package, "1.0", of);
        let StageOutcome::Created(new) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
            panic!("expected a new decision");
        };
        let scan = step(
            &new,
            DecisionState::Staged,
            DecisionState::Scanning,
            MembershipOp::None,
        );
        s.transition(&[scan], Outbox::new(), T0 + 1).await.unwrap();
        let waiting = s.scanning_for_digest(of).await.unwrap();
        let ids: Vec<_> = waiting.iter().map(|(d, a)| (d.id, a.digest)).collect();
        assert_eq!(ids, [(new.id, of)], "of this digest alone");
    }
    assert_eq!(s.current_for_digest(d).await.unwrap().len(), 3);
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
        publish_basis: None,
        published_required: None,
        judged: None,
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

/// Story 3.3 (AD-62, AD-67, AD-69): announced scanner state by
/// compare-and-set, rescan runs superseded by a newer epoch and paged by
/// digest, exemptions ended once, and the basis a decision entered
/// `published` on.
pub async fn announcements_runs_and_exemptions<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "trusty").await;
    let a = publish(s, &r, "a", "1.0", digest(31)).await;
    assert_eq!(
        a.publish_basis.as_deref(),
        Some("verdicts"),
        "the default basis"
    );
    assert_eq!(a.published_required, None, "none given");
    // The required adapters ride with the basis (story 3.3 review F9).
    let mut w = step(
        &a,
        DecisionState::Published,
        DecisionState::Published,
        MembershipOp::None,
    );
    w.extra.publish_basis = Some("exemption".into());
    w.extra.published_required = Some(vec!["osv".into(), "stub".into()]);
    let a = s
        .transition(&[w], Outbox::new(), T0)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(a.publish_basis.as_deref(), Some("exemption"));
    assert_eq!(
        a.published_required,
        Some(vec!["osv".to_owned(), "stub".to_owned()])
    );
    let b = publish(s, &r, "b", "1.0", digest(32)).await;
    let state = |epoch: &str| ScannerState {
        name: "osv".into(),
        version: "1".into(),
        db_epoch: epoch.into(),
        announced_at: T0,
        announced_by_kind: "worker".into(),
        announced_by_id: None,
    };
    let run = |epoch: &str| RescanRun {
        id: RowId::new(),
        created_at: T0,
        adapter: "osv".into(),
        adapter_version: "1".into(),
        db_epoch: epoch.into(),
        cursor: None,
        enqueued: 0,
        state: "running".into(),
        finished_at: None,
    };
    let announce = |st: ScannerState, expected: Option<(String, String)>, rr: RescanRun| {
        let mut ob = Outbox::new();
        ob.trust(TrustWrite::Scanner {
            state: st,
            expected,
        });
        ob.trust(TrustWrite::RescanRun(rr));
        ob
    };
    let r1 = run("e1");
    s.write_outbox(announce(state("e1"), None, r1.clone()), T0)
        .await
        .unwrap();
    assert_eq!(s.scanner_state("osv").await.unwrap(), Some(state("e1")));
    // A stale compare-and-set writes nothing.
    assert_eq!(
        s.write_outbox(announce(state("e2"), None, run("e2")), T0)
            .await,
        Err(StoreError::Conflict)
    );
    assert_eq!(s.rescan_runs(10).await.unwrap().len(), 1);
    let r2 = run("e2");
    s.write_outbox(
        announce(state("e2"), Some(("1".into(), "e1".into())), r2.clone()),
        T0 + 1,
    )
    .await
    .unwrap();
    assert_eq!(s.scanner_states().await.unwrap(), vec![state("e2")]);
    assert_eq!(
        s.rescan_run(r1.id).await.unwrap().unwrap().state,
        "superseded",
        "a newer epoch supersedes the running run"
    );
    // Paging: both digests, then the one after the cursor; a verdict at
    // the run's epoch leaves the page.
    let media = vec!["application/vnd.openseat.stub.archive".to_owned()];
    let all = s
        .rescan_page("osv", "1", "e2", T0, &media, None, 10)
        .await
        .unwrap();
    let mut want = vec![a_digest(s, &a).await, a_digest(s, &b).await];
    want.sort_by_key(ToString::to_string);
    let mut got = all.clone();
    got.sort_by_key(ToString::to_string);
    assert_eq!(got, want);
    let first = all[0].to_string();
    let rest = s
        .rescan_page("osv", "1", "e2", T0, &media, Some(&first), 10)
        .await
        .unwrap();
    assert_eq!(rest, vec![all[1]]);
    assert!(
        s.rescan_page("osv", "1", "e2", T0, &[], None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    let mut ob = Outbox::new();
    ob.trust(TrustWrite::AdvanceRun {
        id: r2.id,
        cursor: Some(first.clone()),
        enqueued: 1,
        done: true,
        at: T0 + 2,
    });
    s.write_outbox(ob.clone(), T0 + 2).await.unwrap();
    let done = s.rescan_run(r2.id).await.unwrap().unwrap();
    assert_eq!((done.state.as_str(), done.enqueued), ("done", 1));
    assert_eq!(s.write_outbox(ob, T0 + 3).await, Err(StoreError::Conflict));

    // Exemptions: granted, listed, due, ended once.
    let e = Exemption {
        id: RowId::new(),
        created_at: T0,
        repo_id: r.id,
        digest: digest(31),
        finding_id: "MAL-1".into(),
        adapter: Some("osv".into()),
        finding_kind: Some("malware".into()),
        reason: "false positive".into(),
        expires_at: T0 + 100,
        approver_kind: "user".into(),
        approver_id: Some("u1".into()),
        state: "active".into(),
        ended_at: None,
        ended_by_kind: None,
        ended_by_id: None,
    };
    let mut ob = Outbox::new();
    ob.trust(TrustWrite::Exemption(e.clone()));
    s.write_outbox(ob, T0).await.unwrap();
    assert_eq!(s.exemption(e.id).await.unwrap(), Some(e.clone()));
    assert_eq!(
        s.exemptions(Some(r.id), Some(digest(31)), Some("active"))
            .await
            .unwrap(),
        vec![e.clone()]
    );
    assert!(
        s.exemptions(None, Some(digest(32)), None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(s.due_exemptions(T0 + 99, 10).await.unwrap().is_empty());
    assert_eq!(
        s.due_exemptions(T0 + 100, 10).await.unwrap(),
        vec![e.clone()]
    );
    assert!(e.active_at(T0 + 50) && !e.active_at(T0 + 100));
    let end = TrustWrite::EndExemption {
        id: e.id,
        state: "expired".into(),
        by_kind: "system".into(),
        by_id: None,
        at: T0 + 100,
    };
    let mut ob = Outbox::new();
    ob.trust(end.clone());
    s.write_outbox(ob.clone(), T0 + 100).await.unwrap();
    let ended = s.exemption(e.id).await.unwrap().unwrap();
    assert_eq!(ended.state, "expired");
    assert_eq!(ended.ended_at, Some(T0 + 100));
    assert_eq!(
        s.write_outbox(ob, T0 + 101).await,
        Err(StoreError::Conflict)
    );
}

async fn a_digest<S: Store>(s: &S, d: &Decision) -> Digest {
    s.artifact(d.artifact_id).await.unwrap().unwrap().digest
}

/// Story 3.3 review F2, F12: an epoch announced again starts a new run
/// and the earlier run keeps its row; a `scanning` decision is in a run's
/// page.
pub async fn announced_runs_keep_their_history<S: Store>(s: &S) {
    let state = |epoch: &str| ScannerState {
        name: "osv".into(),
        version: "1".into(),
        db_epoch: epoch.into(),
        announced_at: T0,
        announced_by_kind: "worker".into(),
        announced_by_id: None,
    };
    let run = |epoch: &str| RescanRun {
        id: RowId::new(),
        created_at: T0,
        adapter: "osv".into(),
        adapter_version: "1".into(),
        db_epoch: epoch.into(),
        cursor: None,
        enqueued: 0,
        state: "running".into(),
        finished_at: None,
    };
    let announce = |epoch: &str, expected: Option<(String, String)>, rr: RescanRun| {
        let mut ob = Outbox::new();
        ob.trust(TrustWrite::Scanner {
            state: state(epoch),
            expected,
        });
        ob.trust(TrustWrite::RescanRun(rr));
        ob
    };
    let mut prev: Option<(String, String)> = None;
    // F12: e1, e2, then e1 again: three runs, the first keeps its row.
    let (r1, r2, r3) = (run("e1"), run("e2"), run("e1"));
    for (epoch, r) in [("e1", &r1), ("e2", &r2), ("e1", &r3)] {
        s.write_outbox(announce(epoch, prev.clone(), r.clone()), T0 + 1)
            .await
            .unwrap();
        prev = Some(("1".into(), epoch.into()));
    }
    let first = s
        .rescan_run(r1.id)
        .await
        .unwrap()
        .expect("the first run is kept");
    assert_eq!(first.state, "superseded");
    assert_eq!(
        s.rescan_run(r2.id).await.unwrap().unwrap().state,
        "superseded"
    );
    assert_eq!(s.rescan_run(r3.id).await.unwrap().unwrap().state, "running");
    let open = s.running_rescan_runs().await.unwrap();
    assert_eq!(open.iter().map(|r| r.id).collect::<Vec<_>>(), vec![r3.id]);
    // F2: a decision still `scanning` is rescanned too.
    let (_, repo) = org_and_repo(s, "held").await;
    let w = stage_write(&repo, "held", "1.0", digest(41));
    let StageOutcome::Created(d) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("expected a new decision");
    };
    s.transition(
        &[step(
            &d,
            DecisionState::Staged,
            DecisionState::Scanning,
            MembershipOp::None,
        )],
        Outbox::new(),
        T0,
    )
    .await
    .unwrap();
    let media = vec!["application/vnd.openseat.stub.archive".to_owned()];
    let page = s
        .rescan_page("osv", "1", "e1", T0, &media, None, 10)
        .await
        .unwrap();
    assert!(page.contains(&digest(41)), "{page:?}");
}

/// Story 7.2 (code review F1, F2, F3, F8, F38): attestations and SBOMs are
/// about one file of one repository and its digest, never the bytes
/// alone; another for the same file and type is a conflict (not a silent
/// drop); an attestation written with a stage that is rolled back is not
/// stored.
pub async fn attestations_and_sboms_are_keyed_by_file<S: Store>(s: &S) {
    let (_, r1) = org_and_repo(s, "att-one").await;
    let (_, r2) = org_and_repo(s, "att-two").await;
    let file = |r: &Repository, name: &str, d: u8| FileKey {
        repo_id: r.id,
        package: "pkg".into(),
        version: "1.0".into(),
        filename: name.into(),
        digest: digest(d),
    };
    let att = |f: &FileKey, pt: &str, bundle: u8, at: i64| Attestation {
        id: RowId::new(),
        created_at: at,
        file: f.clone(),
        predicate_type: pt.into(),
        bundle_digest: digest(bundle),
        publisher: serde_json::json!({ "kind": "GitHub", "repository": "acme/acmeutils" }),
        verified_at: at,
        integrated_time: 1_730_932_628,
        log_index: 147_137_144,
        created_by_kind: "federated".into(),
        created_by_id: Some("rule".into()),
    };
    let publish_v1 = "https://docs.pypi.org/attestations/publish/v1";
    let f1 = file(&r1, "pkg-1.0.tar.gz", 41);
    let first = att(&f1, publish_v1, 42, T0);
    let mut ob = Outbox::new();
    ob.trust(TrustWrite::Attestation(first.clone()));
    s.write_outbox(ob, T0).await.unwrap();
    // Another for the same file and type: a conflict, nothing written.
    let before = s.last_seq().await.unwrap();
    let mut ob = outbox(vec![event("attestation.recorded", "x")]);
    ob.trust(TrustWrite::Attestation(att(&f1, publish_v1, 43, T0 + 1)));
    assert_eq!(s.write_outbox(ob, T0 + 1).await, Err(StoreError::Conflict));
    assert_eq!(s.last_seq().await.unwrap(), before, "and no event");
    let slsa = att(&f1, "https://slsa.dev/provenance/v1", 44, T0 + 2);
    let mut ob = Outbox::new();
    ob.trust(TrustWrite::Attestation(slsa.clone()));
    s.write_outbox(ob, T0 + 2).await.unwrap();
    // The same bytes in another repository, and under another name: their
    // own records, never this file's.
    let f2 = file(&r2, "pkg-1.0.tar.gz", 41);
    let other_name = file(&r1, "pkg-1.0-renamed.tar.gz", 41);
    let theirs = att(&f2, publish_v1, 45, T0 + 3);
    let mut ob = Outbox::new();
    ob.trust(TrustWrite::Attestation(theirs.clone()));
    s.write_outbox(ob, T0 + 3).await.unwrap();
    assert_eq!(
        s.attestations(std::slice::from_ref(&f1)).await.unwrap(),
        vec![first.clone(), slsa.clone()]
    );
    assert_eq!(
        s.attestations(std::slice::from_ref(&f2)).await.unwrap(),
        vec![theirs.clone()]
    );
    assert!(s.attestations(&[other_name]).await.unwrap().is_empty());
    assert_eq!(
        s.attestations(&[f2.clone(), f1.clone(), file(&r1, "x", 46)])
            .await
            .unwrap(),
        vec![first, slsa, theirs]
    );
    assert!(s.attestations(&[]).await.unwrap().is_empty());
    // Written with a stage that does not commit (the file is claimed by
    // other bytes): not stored.
    let held = publish(s, &r1, "claimed", "1.0", digest(48)).await;
    let w = stage_write(&r1, "claimed", "1.0", digest(49));
    let staged_file = FileKey {
        repo_id: r1.id,
        package: "claimed".into(),
        version: "1.0".into(),
        filename: w.decision.filename.clone(),
        digest: digest(49),
    };
    let mut ob = Outbox::new();
    ob.trust(TrustWrite::Attestation(att(
        &staged_file,
        publish_v1,
        50,
        T0,
    )));
    assert!(matches!(
        s.stage(&w, ob, T0).await.unwrap(),
        StageOutcome::Claimed { .. }
    ));
    assert!(s.attestations(&[staged_file]).await.unwrap().is_empty());
    let _ = held;

    let sbom = |f: &FileKey| Sbom {
        id: RowId::new(),
        created_at: T0,
        file: f.clone(),
        digest: digest(47),
        format: "cyclonedx".into(),
        spec_version: "1.6".into(),
        media_type: "application/vnd.cyclonedx+json".into(),
        size: 120,
        created_by_kind: "user".into(),
        created_by_id: Some("u1".into()),
    };
    let mut ob = Outbox::new();
    ob.trust(TrustWrite::Sbom(sbom(&f1)));
    s.write_outbox(ob, T0).await.unwrap();
    let mut ob = Outbox::new();
    ob.trust(TrustWrite::Sbom(sbom(&f1)));
    assert_eq!(s.write_outbox(ob, T0).await, Err(StoreError::Conflict));
    let got = s.sboms(std::slice::from_ref(&f1)).await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].digest, got[0].format.as_str()),
        (digest(47), "cyclonedx")
    );
    // Another repository's file of the same bytes has none.
    assert!(s.sboms(&[f2]).await.unwrap().is_empty());
}

/// A write that says what its bytes were judged by is made only while that
/// is unchanged: a verdict recorded, an exemption granted or a policy saved
/// since is a conflict, and nothing is written. What a published derived
/// file was never judged by is listed ([`LifecycleRepo::unjudged_derived`]).
///
/// [`LifecycleRepo::unjudged_derived`]: crate::LifecycleRepo::unjudged_derived
pub async fn a_write_holds_only_while_it_is_judged_the_same<S: Store>(s: &S) {
    use crate::model::{DecisionExtra, Judged, PolicySetRow};
    use registry_types::id::{RowId, VerdictId};
    let (o, repo) = org_and_repo(s, "judged").await;
    let (_, elsewhere) = org_and_repo(s, "judged-elsewhere").await;
    let source = publish(s, &repo, "src", "1.0", digest(180)).await;
    let d = digest(181);
    let mut w = stage_write(&repo, "bin", "1.0", d);
    w.decision.derived_from = Some(source.id);
    let StageOutcome::Created(staged) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("expected a new decision");
    };
    let validate = |judged: &Judged| {
        let mut w = step(
            &staged,
            DecisionState::Staged,
            DecisionState::Scanning,
            MembershipOp::None,
        );
        w.extra = DecisionExtra {
            judged: Some(judged.clone()),
            ..DecisionExtra::default()
        };
        [w]
    };
    let refused = async |judged: &Judged| {
        assert_eq!(
            s.transition(&validate(judged), Outbox::new(), T0 + 1).await,
            Err(StoreError::Conflict)
        );
        assert_eq!(s.decision(staged.id).await.unwrap().unwrap(), staged);
    };
    let mut judged = Judged::default();
    let verdict = |digest, status: &str| Verdict {
        id: VerdictId::new(),
        created_at: T0,
        digest,
        adapter: "osv".to_owned(),
        adapter_version: "1".to_owned(),
        db_epoch: "e1".to_owned(),
        status: status.to_owned(),
        verdict: "malicious".to_owned(),
        job_id: None,
        envelope: serde_json::json!({}),
    };
    // Another digest's verdict is not this one's.
    let other = verdict(digest(182), "completed");
    s.record_verdict(&other, &[], Outbox::new(), T0)
        .await
        .unwrap();
    let v = verdict(d, "completed");
    s.record_verdict(&v, &[], Outbox::new(), T0).await.unwrap();
    refused(&judged).await;
    judged.verdicts.insert(v.id);

    // The organisation's and the repository's own; not another's.
    let mut db_rows = Vec::new();
    for (repo_id, org_id) in [
        (None, o.id),
        (Some(repo.id), o.id),
        (Some(elsewhere.id), o.id),
    ] {
        let set = PolicySetRow {
            id: RowId::new(),
            created_at: T0,
            updated_at: T0,
            revision: 1,
            org_id,
            repo_id,
            source: "api = 1".to_owned(),
            normalised: "{}".to_owned(),
        };
        let row = s
            .put_policy_set(&set, None, &[], Outbox::new(), T0)
            .await
            .unwrap();
        if repo_id != Some(elsewhere.id) {
            refused(&judged).await;
            judged.policy.insert((row.id, row.revision));
        }
        db_rows.push(set);
    }
    // Saved again, it is the same row at another revision.
    let row = s
        .put_policy_set(&db_rows[1], Some(1), &[], Outbox::new(), T0)
        .await
        .unwrap();
    refused(&judged).await;
    judged.policy.remove(&(row.id, 1));
    judged.policy.insert((row.id, row.revision));

    // Scanner data announced since.
    let state = crate::model::ScannerState {
        name: "osv".to_owned(),
        version: "1".to_owned(),
        db_epoch: "e2".to_owned(),
        announced_at: T0,
        announced_by_kind: "system".to_owned(),
        announced_by_id: None,
    };
    let mut ob = Outbox::new();
    ob.trust(TrustWrite::Scanner {
        state,
        expected: None,
    });
    s.write_outbox(ob, T0).await.unwrap();
    refused(&judged).await;
    judged
        .epochs
        .insert(("osv".to_owned(), "1".to_owned(), "e2".to_owned()));

    // Judged by what is there now, it is written.
    let out = s
        .transition(&validate(&judged), Outbox::new(), T0 + 2)
        .await
        .unwrap();
    assert_eq!(out[0].state, DecisionState::Scanning);

    // Published with no adapter named: listed, in order of digest, after
    // the cursor; not once it names one, and never for want of a verdict.
    let publish = |required: Option<Vec<String>>, from: &Decision| {
        let mut w = step(
            from,
            from.state,
            DecisionState::Published,
            if from.state == DecisionState::Published {
                MembershipOp::None
            } else {
                MembershipOp::Open {
                    id: registry_types::id::MembershipId::new(),
                    event: 0,
                    yanked: false,
                }
            },
        );
        w.extra.publish_basis = Some("derived".to_owned());
        w.extra.published_required = required;
        [w]
    };
    let ours = async |after| {
        let page = s.unjudged_derived(after, 10).await.unwrap();
        page.contains(&d)
    };
    assert!(!ours(None).await, "not published");
    let mut ob = Outbox::new();
    ob.event(event("decision.published", staged.id));
    let p = s
        .transition(&publish(Some(Vec::new()), &out[0]), ob, T0 + 3)
        .await
        .unwrap();
    assert!(ours(None).await);
    assert!(!ours(Some(d)).await, "after the cursor");
    assert!(s.unjudged_derived(None, 0).await.unwrap().is_empty());
    s.transition(
        &publish(Some(vec!["osv".to_owned()]), &p[0]),
        Outbox::new(),
        T0 + 4,
    )
    .await
    .unwrap();
    assert!(!ours(None).await, "judged");
    // A malicious verdict of an adapter it does not name: judged again.
    let second = Verdict {
        adapter: "second".to_owned(),
        ..verdict(d, "completed")
    };
    let clean = Verdict {
        adapter: "third".to_owned(),
        verdict: "clean".to_owned(),
        ..verdict(d, "completed")
    };
    s.record_verdict(&clean, &[], Outbox::new(), T0)
        .await
        .unwrap();
    assert!(!ours(None).await, "clean");
    s.record_verdict(&second, &[], Outbox::new(), T0)
        .await
        .unwrap();
    assert!(ours(None).await, "malicious");

    // What is left staged is listed by age, after the cursor.
    let mut w = stage_write(&repo, "left", "1.0", digest(183));
    w.decision.derived_from = Some(source.id);
    let StageOutcome::Created(left) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("expected a new decision");
    };
    let w = stage_write(&repo, "upload", "1.0", digest(184));
    s.stage(&w, Outbox::new(), T0).await.unwrap();
    let staged = async |before, after| s.staged_derived(before, after, 10).await.unwrap();
    assert_eq!(staged(T0, None).await, [], "too young");
    assert_eq!(staged(T0 + 1, None).await, [(left.clone(), digest(183))]);
    assert_eq!(staged(T0 + 1, Some(left.id)).await, []);
}

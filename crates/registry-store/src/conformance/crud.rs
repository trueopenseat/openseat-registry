//! Create, read, update; ordering and atomicity of the outbox.

use super::*;
use crate::model::Render;
use crate::repo::StoreError;
use registry_types::id::{MembershipId, RowId, VerdictId};

const SCHEMA_TOML: &str = include_str!("../../schema.toml");

/// Both backends hold exactly the logical schema of `schema.toml` (AD-27).
pub async fn schema_matches_schema_toml<S: Store>(s: &S) {
    let table: toml::Table = toml::from_str(SCHEMA_TOML).expect("schema.toml parses");
    let mut want = Vec::new();
    for (t, cols) in table["tables"].as_table().expect("[tables]") {
        for (c, kind) in cols.as_table().expect("columns") {
            let kind = kind.as_str().expect("kind");
            want.push(ColumnInfo {
                table: t.clone(),
                column: c.clone(),
                kind: kind.trim_end_matches('?').to_owned(),
                nullable: kind.ends_with('?'),
            });
        }
    }
    want.sort();
    let got = s.describe_schema().await.unwrap();
    assert_eq!(got, want, "live schema differs from schema.toml");
}

/// Migrations are forward-only, embedded and recorded with
/// `min_compatible` (AD-27).
pub async fn migrations_are_recorded<S: Store>(s: &S) {
    let applied = s.applied_migrations().await.unwrap();
    assert!(!applied.is_empty());
    let numbers: Vec<i64> = applied.iter().map(|m| m.number).collect();
    // Applied in order from 1 up to the newest the binary embeds. A
    // number may be missing (0009 was reserved for story 2.3, which merged
    // after 0010 and took 0011): numbers are renumbered at merge, never
    // reused.
    assert_eq!(numbers.first(), Some(&1));
    assert_eq!(numbers.last(), Some(&s.schema_version()));
    assert!(numbers.windows(2).all(|w| w[0] < w[1]), "{numbers:?}");
    for m in &applied {
        assert!(m.min_compatible >= 1 && m.min_compatible <= m.number);
        assert!(m.applied_at > 0);
    }
}

pub async fn organisations<S: Store>(s: &S) {
    let o = org("default");
    let mut ob = Outbox::new();
    ob.event(event("organisation.created", o.id).org(o.id));
    let seqs = s.insert_org(&o, ob, T0).await.unwrap();
    assert_eq!(seqs.len(), 1);
    assert_eq!(s.org(o.id).await.unwrap().as_ref(), Some(&o));
    assert_eq!(s.org_by_name("default").await.unwrap().as_ref(), Some(&o));
    assert_eq!(s.org_by_name("nope").await.unwrap(), None);
    assert_eq!(
        s.insert_org(&org("default"), Outbox::new(), T0).await,
        Err(StoreError::NameTaken)
    );
    for n in ["b-org", "a-org", "c-org"] {
        s.insert_org(&org(n), Outbox::new(), T0).await.unwrap();
    }
    let page: Vec<String> = s
        .list_orgs(None, 2)
        .await
        .unwrap()
        .into_iter()
        .map(|o| o.name)
        .collect();
    assert_eq!(page, ["a-org", "b-org"]);
    let next: Vec<String> = s
        .list_orgs(Some("b-org"), 10)
        .await
        .unwrap()
        .into_iter()
        .map(|o| o.name)
        .collect();
    assert_eq!(next, ["c-org", "default"]);

    let mut changed = o.clone();
    changed.display_name = Some("Default".to_owned());
    let stored = s.update_org(&changed, Outbox::new(), T0 + 1).await.unwrap();
    assert_eq!(stored.revision, 2);
    assert_eq!(stored.updated_at, T0 + 1);
    assert_eq!(stored.display_name.as_deref(), Some("Default"));
    assert_eq!(
        s.update_org(&changed, Outbox::new(), T0 + 2).await,
        Err(StoreError::Conflict),
        "a stale revision is refused"
    );
    let mut ghost = org("ghost");
    ghost.revision = 1;
    assert_eq!(
        s.update_org(&ghost, Outbox::new(), T0).await,
        Err(StoreError::NotFound)
    );
}

pub async fn repositories<S: Store>(s: &S) {
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let r = repo(&o, "stubs");
    let mut ob = Outbox::new();
    ob.event(event("repository.created", r.id).repo(o.id, r.id));
    s.insert_repository(&r, ob, T0).await.unwrap();
    assert_eq!(s.repository(r.id).await.unwrap().as_ref(), Some(&r));
    assert_eq!(
        s.repository_by_name(o.id, "stubs").await.unwrap().as_ref(),
        Some(&r)
    );
    assert_eq!(
        s.insert_repository(&repo(&o, "stubs"), Outbox::new(), T0)
            .await,
        Err(StoreError::NameTaken)
    );
    let other = org("other");
    s.insert_org(&other, Outbox::new(), T0).await.unwrap();
    s.insert_repository(&repo(&other, "stubs"), Outbox::new(), T0)
        .await
        .expect("names are unique per organisation");
    assert_eq!(
        s.insert_repository(&repo(&org("missing"), "x"), Outbox::new(), T0)
            .await,
        Err(StoreError::InUse),
        "a repository needs its organisation"
    );
    s.insert_repository(&repo(&o, "alpha"), Outbox::new(), T0)
        .await
        .unwrap();
    let names: Vec<String> = s
        .list_repositories(o.id, None, 10)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(names, ["alpha", "stubs"]);

    let mut changed = r.clone();
    changed.visibility = Visibility::Private;
    changed.config = serde_json::json!({"allowlist": ["a*"]});
    let stored = s
        .update_repository(&changed, Outbox::new(), T0 + 5)
        .await
        .unwrap();
    assert_eq!(stored.revision, 2);
    assert_eq!(stored.visibility, Visibility::Private);
    assert_eq!(stored.config["allowlist"][0], "a*");
    assert_eq!(
        s.update_repository(&changed, Outbox::new(), T0 + 6).await,
        Err(StoreError::Conflict)
    );
}

pub async fn staging_and_file_claims<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "one").await;
    let (_, r2) = org_and_repo(s, "two").await;
    let w = stage_write(&r, "pkg", "1.0", digest(1));
    let StageOutcome::Created(d) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("first stage creates");
    };
    assert_eq!(d.state, DecisionState::Staged);
    assert!(d.current);
    assert_eq!(s.decision(d.id).await.unwrap().as_ref(), Some(&d));
    assert_eq!(
        s.artifact(w.artifact.id).await.unwrap().as_ref(),
        Some(&w.artifact)
    );
    assert_eq!(s.blob(digest(1)).await.unwrap().unwrap().size, 10);

    // The same artifact again: the existing decision, nothing new.
    let mut again = stage_write(&r, "pkg", "1.0", digest(1));
    again.artifact.id = w.artifact.id;
    again.decision.artifact_id = w.artifact.id;
    assert_eq!(
        s.stage(&again, Outbox::new(), T0).await.unwrap(),
        StageOutcome::Existing(d.clone())
    );
    // A fresh artifact id for a stored artifact is a conflict to re-read.
    let fresh = stage_write(&r, "pkg", "1.0", digest(1));
    assert_eq!(
        s.stage(&fresh, Outbox::new(), T0).await,
        Err(StoreError::Conflict)
    );

    // Another digest for the same file is refused while the claim holds.
    let other = stage_write(&r, "pkg", "1.0", digest(2));
    match s.stage(&other, Outbox::new(), T0).await.unwrap() {
        StageOutcome::Claimed {
            holder,
            digest: held,
        } => {
            assert_eq!(holder.id, d.id);
            assert_eq!(held, digest(1));
        }
        o => panic!("expected a claim, got {o:?}"),
    }
    assert_eq!(s.artifact(other.artifact.id).await.unwrap(), None);

    // The same bytes in another repository: one blob, one artifact, a new
    // decision.
    let mut elsewhere = stage_write(&r2, "pkg", "1.0", digest(1));
    elsewhere.artifact.id = w.artifact.id;
    elsewhere.decision.artifact_id = w.artifact.id;
    assert!(matches!(
        s.stage(&elsewhere, Outbox::new(), T0).await.unwrap(),
        StageOutcome::Created(_)
    ));

    // Only a rejected decision releases the claim.
    s.transition(
        &[step(
            &d,
            DecisionState::Staged,
            DecisionState::Rejected,
            MembershipOp::None,
        )],
        Outbox::new(),
        T0,
    )
    .await
    .unwrap();
    assert!(matches!(
        s.stage(&other, Outbox::new(), T0).await.unwrap(),
        StageOutcome::Created(_)
    ));
    let listed = s
        .list_decisions(r.id, Some("pkg"), None, None, 10)
        .await
        .unwrap();
    assert_eq!(listed.len(), 2);
    let staged = s
        .list_decisions(r.id, None, Some(DecisionState::Staged), None, 10)
        .await
        .unwrap();
    assert_eq!(staged.len(), 1);
    assert_eq!(staged[0].artifact_id, other.artifact.id);
}

pub async fn transitions_and_membership<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "hosted").await;
    let d = publish(s, &r, "pkg", "1.0", digest(3)).await;
    assert_eq!(d.state, DecisionState::Published);
    assert_eq!(d.revision, 3);
    let file = s
        .open_member_file(r.id, "pkg", "1.0", "pkg-1.0.tar.gz")
        .await
        .unwrap()
        .expect("published opens membership");
    assert_eq!(file.digest, digest(3));
    assert!(!file.membership.yanked);
    let head = s.repository(r.id).await.unwrap().unwrap().head_seq;
    assert_eq!(head, file.membership.added_seq);
    assert_eq!(head, s.last_seq().await.unwrap());

    // Yank: close and reopen with the flag, in one seq block.
    let mut ob = Outbox::new();
    ob.event(event("decision.yanked", d.id));
    let close = ob.event(event("membership.removed", d.id));
    let open = ob.event(event("membership.added", d.id));
    let yanked = s
        .transition(
            &[TransitionWrite {
                decision_id: d.id,
                from: DecisionState::Published,
                to: DecisionState::Yanked,
                reason: None,
                expected_revision: Some(d.revision),
                membership: MembershipOp::Reopen {
                    close_event: close,
                    id: MembershipId::new(),
                    open_event: open,
                    yanked: true,
                },
                extra: Default::default(),
            }],
            ob,
            T0 + 1,
        )
        .await
        .unwrap();
    assert_eq!(yanked[0].state, DecisionState::Yanked);
    let rows = s.memberships_of_decision(d.id).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].removed_seq, Some(rows[1].added_seq - 1));
    assert!(rows[1].yanked && rows[1].removed_seq.is_none());
    let files = s.open_member_files(r.id, "pkg").await.unwrap();
    assert_eq!(files.len(), 1);
    assert!(files[0].membership.yanked);

    // A stale revision, or a transition from the wrong state, changes
    // nothing.
    let stale = TransitionWrite {
        decision_id: d.id,
        from: DecisionState::Yanked,
        to: DecisionState::Published,
        reason: None,
        expected_revision: Some(d.revision),
        membership: MembershipOp::None,
        extra: Default::default(),
    };
    assert_eq!(
        s.transition(&[stale], outbox(vec![event("decision.unyanked", d.id)]), T0)
            .await,
        Err(StoreError::Conflict)
    );

    // Quarantine closes the membership; nothing is open any more.
    let mut ob = Outbox::new();
    ob.event(event("decision.quarantined", d.id));
    let close = ob.event(event("membership.removed", d.id));
    s.transition(
        &[TransitionWrite {
            decision_id: d.id,
            from: DecisionState::Yanked,
            to: DecisionState::Quarantined,
            reason: Some("lifecycle.scanner_unavailable".to_owned()),
            expected_revision: None,
            membership: MembershipOp::Close { event: close },
            extra: Default::default(),
        }],
        ob,
        T0 + 2,
    )
    .await
    .unwrap();
    assert_eq!(
        s.open_member_file(r.id, "pkg", "1.0", "pkg-1.0.tar.gz")
            .await
            .unwrap(),
        None
    );
    assert!(s.open_packages(r.id, None, 10).await.unwrap().is_empty());
    let q = s.decision(d.id).await.unwrap().unwrap();
    assert_eq!(q.reason.as_deref(), Some("lifecycle.scanner_unavailable"));

    let _ = publish(s, &r, "b", "1", digest(4)).await;
    let _ = publish(s, &r, "b", "2", digest(5)).await;
    let _ = publish(s, &r, "a", "1", digest(6)).await;
    assert_eq!(
        s.open_packages(r.id, None, 10).await.unwrap(),
        [("a".to_owned(), 1), ("b".to_owned(), 2)]
    );
    assert_eq!(
        s.open_packages(r.id, Some("a"), 10).await.unwrap(),
        [("b".to_owned(), 2)]
    );
}

pub async fn verdicts<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "scanned").await;
    let w = stage_write(&r, "pkg", "1.0", digest(7));
    let StageOutcome::Created(d) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!()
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
    let scanning = s.scanning_for_digest(digest(7)).await.unwrap();
    assert_eq!(scanning.len(), 1);
    assert_eq!(scanning[0].0.id, d.id);
    assert_eq!(scanning[0].1, w.artifact);
    let v = Verdict {
        id: VerdictId::new(),
        created_at: T0,
        digest: digest(7),
        adapter: "stub".to_owned(),
        adapter_version: "1".to_owned(),
        db_epoch: "0".to_owned(),
        status: "completed".to_owned(),
        verdict: "clean".to_owned(),
        job_id: None,
        envelope: serde_json::json!({"verdict": "clean"}),
    };
    let mut ob = Outbox::new();
    ob.event(event("verdict.recorded", v.id));
    ob.event(event("decision.published", d.id));
    let e = ob.event(event("membership.added", d.id));
    let out = s
        .record_verdict(
            &v,
            &[step(
                &d,
                DecisionState::Scanning,
                DecisionState::Published,
                MembershipOp::Open {
                    id: MembershipId::new(),
                    event: e,
                    yanked: false,
                },
            )],
            ob,
            T0,
        )
        .await
        .unwrap();
    assert_eq!(out[0].state, DecisionState::Published);
    assert_eq!(
        s.verdicts_for_digest(digest(7)).await.unwrap(),
        std::slice::from_ref(&v)
    );
    assert_eq!(s.verdict(v.id).await.unwrap(), Some(v.clone()));
    assert!(s.scanning_for_digest(digest(7)).await.unwrap().is_empty());
    let mut dup = v.clone();
    dup.id = VerdictId::new();
    assert_eq!(
        s.record_verdict(&dup, &[], Outbox::new(), T0).await,
        Err(StoreError::Conflict),
        "one verdict per digest, adapter, version and db epoch"
    );
}

pub async fn events_are_ordered_and_filtered<S: Store>(s: &S) {
    let (o, r) = org_and_repo(s, "evented").await;
    let before = s.last_seq().await.unwrap();
    let mut ob = Outbox::new();
    for t in ["a.one", "a.two", "a.three"] {
        ob.event(event(t, r.id).repo(o.id, r.id));
    }
    let seqs = s.write_outbox(ob, T0 + 100).await.unwrap();
    assert_eq!(seqs, [before + 1, before + 2, before + 3]);
    // A caller whose clock is behind still writes a later `at`.
    let late = s
        .write_outbox(outbox(vec![event("b.one", "x")]), T0 + 50)
        .await
        .unwrap();
    assert_eq!(late, [before + 4]);
    let all = s.events_after(before, 100, None, None).await.unwrap();
    assert_eq!(all.len(), 4);
    for pair in all.windows(2) {
        assert_eq!(pair[1].seq, pair[0].seq + 1, "seqs are gap-free");
        assert!(pair[1].at >= pair[0].at, "at never moves back");
    }
    assert_eq!(all[3].at, T0 + 100);
    assert_eq!(all[0].principal, Principal::system());
    assert_eq!(all[0].repo_id, Some(r.id));
    assert_eq!(
        s.events_after(before, 100, Some(r.id), None)
            .await
            .unwrap()
            .len(),
        3
    );
    let two = s
        .events_after(before, 100, None, Some("a.two"))
        .await
        .unwrap();
    assert_eq!(two.len(), 1);
    assert_eq!(two[0].seq, before + 2);
    assert_eq!(
        s.events_after(before, 2, None, None).await.unwrap().len(),
        2
    );
    assert_eq!(s.last_seq().await.unwrap(), before + 4);
}

/// A change that fails writes none of its events or jobs (AD-25).
pub async fn a_failed_change_writes_no_event_or_job<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "atomic").await;
    let w = stage_write(&r, "pkg", "1.0", digest(8));
    let StageOutcome::Created(d) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!()
    };
    let before = s.last_seq().await.unwrap();
    let ob = Outbox {
        events: vec![event("decision.published", d.id)],
        jobs: vec![new_job("index.render", "render:x", 20, Dedupe::Rearm)],
        trust: vec![],
        builds: vec![],
        result: None,
        links: None,
    };
    // Off the stored state: staged, not scanning.
    let r = s
        .transition(
            &[step(
                &d,
                DecisionState::Scanning,
                DecisionState::Published,
                MembershipOp::None,
            )],
            ob,
            T0,
        )
        .await;
    assert_eq!(r, Err(StoreError::Conflict));
    assert_eq!(s.last_seq().await.unwrap(), before);
    assert_eq!(
        s.job_by_key("index.render", "render:x").await.unwrap(),
        None
    );
    assert_eq!(
        s.decision(d.id).await.unwrap().unwrap().state,
        DecisionState::Staged
    );
}

/// A render's documents are taken only while nothing changed what its
/// package lists: each change by itself, and only of its package.
pub async fn documents_of_a_changed_package_are_not_taken<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "changing").await;
    let packages = ["pkg".to_owned(), "other".to_owned()];
    let seen = async || s.package_states(&[r.id], &packages).await.unwrap();
    let mut n = 0;
    // The packages refused of a render that saw `then`.
    let mut put = async |then: PackageStates| -> Vec<String> {
        n += 1;
        let docs = packages.iter().map(|p| {
            let doc = IndexDoc {
                id: RowId::new(),
                repo_id: r.id,
                doc_key: format!("changing/{n}"),
                variant: format!("part:{p}"),
                digest: digest(77),
                media_type: "text/plain".to_owned(),
                rendered_seq: n,
                script_digest: None,
                updated_at: T0,
            };
            let blob = Blob {
                digest: digest(77),
                size: 1,
                created_at: T0,
            };
            (p.clone(), vec![(doc, blob)])
        });
        let refused = s.put_package_docs(&[r.id], then, docs.collect()).await;
        let refused: Vec<String> = refused.unwrap().into_iter().collect();
        for p in &packages {
            let stored = s
                .index_doc(r.id, &format!("changing/{n}"), &format!("part:{p}"))
                .await
                .unwrap();
            assert_eq!(stored.is_some(), !refused.contains(p), "{n} {p}");
        }
        refused
    };
    assert_eq!(put(seen().await).await, [""; 0]);

    // Its upstream lists a file; again, later; and none any more.
    let file = ObservedFile {
        version: "1.0".to_owned(),
        filename: "pkg-1.0.tar.gz".to_owned(),
        url: "http://upstream.invalid/pkg".to_owned(),
        upstream_sha256: None,
        meta: serde_json::Value::Null,
        announced: Default::default(),
    };
    for (at, files) in [(1, vec![file.clone()]), (2, vec![file]), (3, Vec::new())] {
        let then = seen().await;
        s.observe_upstream_listed(r.id, "pkg", &files, Outbox::new(), T0 + at)
            .await
            .unwrap();
        assert_eq!(put(then).await, ["pkg"], "observed at {at}");
        assert_eq!(put(seen().await).await, [""; 0]);
    }
    // A file of it is fetched, rejected, and another takes its place.
    let then = seen().await;
    let w = stage_write(&r, "pkg", "1.0", digest(78));
    let StageOutcome::Created(d) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("staged");
    };
    assert_eq!(put(then).await, ["pkg"], "staged");
    let (then, staged) = (seen().await, d);
    let reject = step(
        &staged,
        DecisionState::Staged,
        DecisionState::Rejected,
        MembershipOp::None,
    );
    s.transition(&[reject], Outbox::new(), T0).await.unwrap();
    let rejected = seen().await;
    assert_eq!(put(then.clone()).await, ["pkg"], "rejected");
    let w = stage_write(&r, "pkg", "1.0", digest(79));
    s.stage(&w, Outbox::new(), T0).await.unwrap();
    assert_eq!(put(then).await, ["pkg"], "claimed again");
    assert_eq!(put(rejected).await, ["pkg"]);
    assert_eq!(put(seen().await).await, [""; 0]);
    // One that came and was rejected between two looks leaves no claim.
    let then = seen().await;
    let w = stage_write(&r, "other", "1.0", digest(80));
    let StageOutcome::Created(d) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("staged");
    };
    let reject = step(
        &d,
        DecisionState::Staged,
        DecisionState::Rejected,
        MembershipOp::None,
    );
    s.transition(&[reject], Outbox::new(), T0).await.unwrap();
    assert_eq!(put(then).await, ["other"]);
    // Settings are of every package.
    let mut then = seen().await;
    then.settings -= 1;
    assert_eq!(put(then).await, ["other", "pkg"]);
}

pub async fn index_docs<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "indexed").await;
    let doc = |seq: i64, d: Digest| IndexDoc {
        id: RowId::new(),
        repo_id: r.id,
        doc_key: "simple/pkg/".to_owned(),
        variant: "json".to_owned(),
        digest: d,
        media_type: "application/json".to_owned(),
        rendered_seq: seq,
        script_digest: None,
        updated_at: T0,
    };
    let blob = |d: Digest| Blob {
        digest: d,
        size: 2,
        created_at: T0,
    };
    s.put_index_doc(&doc(5, digest(10)), &blob(digest(10)))
        .await
        .unwrap();
    s.put_index_doc(&doc(7, digest(11)), &blob(digest(11)))
        .await
        .unwrap();
    s.put_index_doc(&doc(6, digest(12)), &blob(digest(12)))
        .await
        .unwrap();
    let stored = s
        .index_doc(r.id, "simple/pkg/", "json")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.digest, digest(11), "an older render never wins");
    assert_eq!(stored.rendered_seq, 7);
    assert_eq!(s.list_index_docs(r.id).await.unwrap().len(), 1);
    // Several in one transaction: each by the same rule, and all or none.
    let mut other = doc(8, digest(13));
    other.doc_key = "simple/other/".to_owned();
    s.put_index_docs(&[
        (doc(6, digest(12)), blob(digest(12))),
        (other.clone(), blob(digest(13))),
    ])
    .await
    .unwrap();
    let of = async |key: &str| s.index_doc(r.id, key, "json").await.unwrap();
    assert_eq!(of("simple/pkg/").await.unwrap().digest, digest(11));
    assert_eq!(of("simple/other/").await.unwrap().digest, digest(13));
    let mut nowhere = doc(9, digest(11));
    nowhere.repo_id = registry_types::id::RepoId::new();
    other.rendered_seq = 9;
    other.digest = digest(11);
    let refused = [(other, blob(digest(11))), (nowhere, blob(digest(11)))];
    s.put_index_docs(&refused).await.unwrap_err();
    let left = of("simple/other/").await.unwrap();
    assert_eq!(left.digest, digest(13), "none without the other");
    s.delete_index_doc(r.id, "simple/other/", "json", Render { seq: 8, order: 9 })
        .await
        .unwrap();
    // A delete from a render older than the stored doc leaves it alone
    // (a stale render run never removes a newer one's doc).
    s.delete_index_doc(r.id, "simple/pkg/", "json", Render { seq: 6, order: 9 })
        .await
        .unwrap();
    assert_eq!(
        s.index_doc(r.id, "simple/pkg/", "json")
            .await
            .unwrap()
            .map(|d| d.digest),
        Some(digest(11)),
        "an older delete never wins"
    );
    s.delete_index_doc(r.id, "simple/pkg/", "json", Render { seq: 7, order: 0 })
        .await
        .unwrap();
    assert_eq!(
        s.index_doc(r.id, "simple/pkg/", "json").await.unwrap(),
        None
    );
    // Every variant of one key, in order; other keys are not listed.
    for (key, variant, n) in [
        ("simple/pkg/", "html", 20),
        ("simple/pkg/", "default", 21),
        ("simple/pkg2/", "default", 22),
        ("simple/pkg/x", "default", 23),
    ] {
        let d = IndexDoc {
            doc_key: key.to_owned(),
            variant: variant.to_owned(),
            ..doc(8, digest(n))
        };
        s.put_index_doc(&d, &blob(digest(n))).await.unwrap();
    }
    assert_eq!(
        s.index_doc_variants(r.id, "simple/pkg/").await.unwrap(),
        ["default", "html"]
    );
    assert!(
        s.index_doc_variants(r.id, "simple/none/")
            .await
            .unwrap()
            .is_empty()
    );
}

/// Of two renders at one seq the one that began later is kept, whichever
/// stores or deletes last; a seq still comes before an order; and rows with
/// no order (written by a build from before renders had one) give way at
/// their seq, and take a row that has one, as they did.
pub async fn index_docs_follow_render_order<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "ordered").await;
    let doc = |id: RowId, seq: i64, n: u8| IndexDoc {
        id,
        repo_id: r.id,
        doc_key: "registries".to_owned(),
        variant: "default".to_owned(),
        digest: digest(n),
        media_type: "text/plain".to_owned(),
        rendered_seq: seq,
        script_digest: None,
        updated_at: T0,
    };
    let put = |id: RowId, seq: i64, n: u8| {
        let (d, b) = (
            doc(id, seq, n),
            Blob {
                digest: digest(n),
                size: 2,
                created_at: T0,
            },
        );
        async move { s.put_index_doc(&d, &b).await.unwrap() }
    };
    let now = || async {
        s.index_doc(r.id, "registries", "default")
            .await
            .unwrap()
            .map(|d| (d.digest, d.place()))
    };
    let delete = |render: Render| async move {
        s.delete_index_doc(r.id, "registries", "default", render)
            .await
            .unwrap();
    };
    let early = s.begin_render(T0).await.unwrap();
    let late = s.begin_render(T0).await.unwrap();
    assert_eq!(early.seq, late.seq, "no event between them");
    assert!(
        late.order > early.order,
        "even at one time: {early:?} {late:?}"
    );

    put(late.doc_id(), late.seq, 60).await;
    put(early.doc_id(), early.seq, 61).await;
    assert_eq!(
        now().await,
        Some((digest(60), late)),
        "stored last, begun first"
    );
    delete(early).await;
    assert_eq!(
        now().await,
        Some((digest(60), late)),
        "deleted by one begun first"
    );
    // The render in place stores again what it stored.
    put(late.doc_id(), late.seq, 62).await;
    assert_eq!(now().await, Some((digest(62), late)));
    // A later seq wins whatever the orders.
    let next = Render {
        seq: late.seq + 1,
        order: early.order,
    };
    put(next.doc_id(), next.seq, 63).await;
    put(late.doc_id(), late.seq, 64).await;
    assert_eq!(now().await, Some((digest(63), next)));
    // Without an order: the last to store at a seq, on either side.
    put(RowId::new(), next.seq, 65).await;
    assert_eq!(now().await.map(|x| x.0), Some(digest(65)));
    put(next.doc_id(), next.seq, 66).await;
    assert_eq!(now().await, Some((digest(66), next)));
    put(RowId::new(), next.seq, 67).await;
    delete(next).await;
    assert_eq!(now().await, None);
    // The largest orders a clock gives keep their order as text.
    let far = |order: i64| Render { seq: 9, order };
    put(far(0xffff_ffff).doc_id(), 9, 68).await;
    put(far(0x1_0000_0000).doc_id(), 9, 69).await;
    put(far(0xffff_ffff).doc_id(), 9, 70).await;
    assert_eq!(now().await, Some((digest(69), far(0x1_0000_0000))));
    // Bytewise, also where a collation has letters of two (`aa`).
    put(far(0x1_aa00_0000).doc_id(), 9, 71).await;
    delete(far(0x1_0000_0000)).await;
    put(far(0x1_ab00_0000).doc_id(), 9, 72).await;
    assert_eq!(now().await, Some((digest(72), far(0x1_ab00_0000))));
    put(far(0x1_aa00_0000).doc_id(), 9, 73).await;
    delete(far(0x1_aa00_0000)).await;
    assert_eq!(now().await, Some((digest(72), far(0x1_ab00_0000))));
    delete(far(0x1_ab00_0000)).await;
    assert_eq!(now().await, None);
}

/// Every render of the fleet has an order of its own, rising, and takes no
/// `seq`: the events written meanwhile are numbered without a gap, their
/// times never falling (AD-26).
pub async fn render_orders_are_distinct_and_take_no_seq<S: Store + Send + Sync>(s: &S) {
    let before = s.last_seq().await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..8_i64 {
        let s = s.clone();
        tasks.push(tokio::spawn(async move {
            let mut seen = Vec::new();
            for k in 0..10 {
                // Nodes whose clocks differ.
                let render = s.begin_render(T0 + i * 1_000).await.unwrap();
                seen.push(render);
                let e = event("render.test", format!("{i}-{k}"));
                s.write_outbox(outbox(vec![e]), T0).await.unwrap();
            }
            seen
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        let seen = t.await.unwrap();
        assert!(
            seen.windows(2)
                .all(|w| w[0] < w[1] && w[0].order < w[1].order)
        );
        all.extend(seen);
    }
    all.sort_by_key(|r| r.order);
    assert!(
        all.windows(2)
            .all(|w| w[0].order < w[1].order && w[0].seq <= w[1].seq)
    );
    let events = s.events_after(before, 1000, None, None).await.unwrap();
    let seqs: Vec<i64> = events.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, (before + 1..=before + 80).collect::<Vec<_>>());
    assert!(events.windows(2).all(|w| w[0].at <= w[1].at));
}

pub async fn bootstrap_admin<S: Store>(s: &S) {
    assert_eq!(s.bootstrap_admin_count().await.unwrap(), 0);
    let a = BootstrapAdmin {
        id: RowId::new(),
        created_at: T0,
        token_hash: "ab".repeat(32),
        hint: "osr_…wxyz".to_owned(),
    };
    s.replace_bootstrap_admin(&a).await.unwrap();
    let again = BootstrapAdmin {
        id: RowId::new(),
        ..a.clone()
    };
    s.replace_bootstrap_admin(&again).await.unwrap();
    assert_eq!(s.bootstrap_admin_count().await.unwrap(), 1);
    assert_eq!(
        s.bootstrap_admin_by_hash(&a.token_hash).await.unwrap(),
        Some(a.clone()),
        "the same token keeps its row"
    );
    assert_eq!(s.bootstrap_admin_by_hash("00").await.unwrap(), None);
    // A new token replaces the old one: the old hash stops working.
    let rotated = BootstrapAdmin {
        id: RowId::new(),
        created_at: T0 + 1,
        token_hash: "cd".repeat(32),
        hint: "osr_…abcd".to_owned(),
    };
    s.replace_bootstrap_admin(&rotated).await.unwrap();
    assert_eq!(s.bootstrap_admin_count().await.unwrap(), 1);
    assert_eq!(
        s.bootstrap_admin_by_hash(&a.token_hash).await.unwrap(),
        None
    );
    assert_eq!(
        s.bootstrap_admin_by_hash(&rotated.token_hash)
            .await
            .unwrap(),
        Some(rotated)
    );
}

/// Hub lease semantics (AD-20).
pub async fn leases<S: Store>(s: &S) {
    let a = s
        .acquire_lease("scheduler", "a", 15_000, T0)
        .await
        .unwrap()
        .expect("free lease");
    assert_eq!(a.fencing, 1);
    let renewed = s
        .acquire_lease("scheduler", "a", 15_000, T0 + 5_000)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(renewed.fencing, 1, "renewal keeps the fencing number");
    assert_eq!(
        s.acquire_lease("scheduler", "b", 15_000, T0 + 6_000)
            .await
            .unwrap(),
        None
    );
    let b = s
        .acquire_lease("scheduler", "b", 15_000, T0 + 20_001)
        .await
        .unwrap()
        .expect("expired lease passes");
    assert_eq!(b.fencing, 2);
    // Who holds it, while it is valid (story 6.4 follow-up review, R9).
    let holder = |name: &'static str, now| async move { s.lease_holder(name, now).await.unwrap() };
    assert_eq!(holder("scheduler", T0 + 20_002).await.as_deref(), Some("b"));
    assert_eq!(holder("scheduler", T0 + 20_001 + 15_000).await, None);
    assert_eq!(holder("no-such-lease", T0).await, None);
    s.release_lease("scheduler", "b", T0 + 20_002)
        .await
        .unwrap();
    assert_eq!(holder("scheduler", T0 + 20_002).await, None);
    let a2 = s
        .acquire_lease("scheduler", "a", 15_000, T0 + 20_003)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a2.fencing, 3);
}

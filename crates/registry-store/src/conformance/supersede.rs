//! E06 story 6.7 (owner decision F244; INV-3 as amended for derived binaries
//! only): a rebuild takes a built binary's file name over in one
//! transaction, and nothing else ever does.

use super::{
    Dedupe, T0, digest, enqueue, event, lease_query, new_job, org_and_repo, outbox, publish,
    publish_file, stage_write, step,
};
use crate::model::*;
use crate::repo::{Store, StoreError};
use registry_types::id::{DecisionId, MembershipId, RowId, VerdictId};
use registry_types::{DecisionState, Digest, RepoKind};
use serde_json::json;

const FILE: &str = "ubuntu-24.04-x86_64/4.5/appr_1.0.tar.gz";

/// A decision published as `filename` of 1.0 of the package of `source`,
/// derived from it.
pub(super) async fn publish_built<S: Store>(
    s: &S,
    repo: &Repository,
    source: &Decision,
    filename: &str,
    d: Digest,
) -> Decision {
    let mut w = stage_write(repo, &source.package, "1.0", d);
    w.artifact.filename = filename.to_owned();
    w.decision.filename = filename.to_owned();
    w.decision.derived_from = Some(source.id);
    let StageOutcome::Created(dec) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("expected a new decision");
    };
    let up = step(
        &dec,
        DecisionState::Staged,
        DecisionState::Scanning,
        MembershipOp::None,
    );
    s.transition(&[up], Outbox::new(), T0).await.unwrap();
    let open = MembershipOp::Open {
        id: MembershipId::new(),
        event: 0,
        yanked: false,
    };
    let up = step(
        &dec,
        DecisionState::Scanning,
        DecisionState::Published,
        open,
    );
    s.transition(&[up], outbox(vec![event("membership.added", dec.id)]), T0)
        .await
        .unwrap()
        .remove(0)
}

/// The source of appr 1.0 and its built binary (digests `n` and `n + 1`).
async fn source_and_binary<S: Store>(s: &S, repo: &Repository, n: u8) -> (Decision, Decision) {
    let source = publish_file(s, repo, "appr", "1.0", Some("appr_1.0.tar.gz"), digest(n)).await;
    let built = publish_built(s, repo, &source, FILE, digest(n + 1)).await;
    (source, built)
}

/// The rebuild `d` takes the name of `old` over.
pub(super) async fn supersede_by<S: Store>(s: &S, repo: &Repository, old: &Decision, d: Digest) {
    supersede(s, &by_new(repo, old, d), T0 + 5).await;
}

/// The digest of a binary in `repo` that another replaced (of three from `n`).
pub(super) async fn replaced<S: Store>(s: &S, repo: &Repository, n: u8) -> u8 {
    let (_, old) = source_and_binary(s, repo, n).await;
    supersede(s, &by_new(repo, &old, digest(n + 2)), T0 + 5).await;
    n + 1
}

/// A rebuild of bytes `d` over `old` as the caller read it.
fn by_new(repo: &Repository, old: &Decision, d: Digest) -> SupersedeWrite {
    let mut w = stage_write(repo, &old.package, &old.version, d);
    w.artifact.filename = old.filename.clone();
    w.decision.filename = old.filename.clone();
    w.decision.derived_from = old.derived_from;
    w.decision.state = old.state;
    w.decision.publish_basis = Some("derived".to_owned());
    w.decision.published_required = Some(Vec::new());
    write_of(
        old,
        Superseding::New {
            blob: w.blob,
            artifact: Box::new(w.artifact),
            decision: Box::new(w.decision),
        },
    )
}

fn by_returning(old: &Decision, back: &Decision) -> SupersedeWrite {
    write_of(
        old,
        Superseding::Returning {
            id: back.id,
            revision: back.revision,
            state: old.state,
        },
    )
}

fn write_of(old: &Decision, by: Superseding) -> SupersedeWrite {
    SupersedeWrite {
        old: old.id,
        old_revision: old.revision,
        by,
        judged: Judged::default(),
        membership: MembershipId::new(),
        close_event: 0,
        open_event: 1,
    }
}

fn events(old: &Decision) -> Outbox {
    outbox(vec![
        event("membership.removed", old.id),
        event("membership.added", old.id),
        event("binary.superseded", old.id),
    ])
}

async fn supersede<S: Store>(s: &S, w: &SupersedeWrite, now: i64) -> Decision {
    match s.supersede_derived(w, events_of(w), now).await.unwrap() {
        SupersedeOutcome::Superseded(d) => *d,
        other => panic!("{other:?}"),
    }
}

fn events_of(w: &SupersedeWrite) -> Outbox {
    outbox(
        [
            "membership.removed",
            "membership.added",
            "binary.superseded",
        ]
        .map(|t| event(t, w.old))
        .to_vec(),
    )
}

async fn superseded<S: Store>(s: &S, r: &Repository) -> Vec<Decision> {
    let mut all = s.judged_decisions(r.id, None, 100).await.unwrap();
    all.retain(|d| d.superseded_by.is_some());
    all
}

async fn reread<S: Store>(s: &S, d: &Decision) -> Decision {
    s.decision(d.id).await.unwrap().unwrap()
}

/// E09 story 4: a superseded file can still be downloaded, by a dated view,
/// so what it names is still wanted.
pub async fn a_superseded_file_is_read_for_what_it_names<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "cran").await;
    let (source, old) = source_and_binary(s, &r, 1).await;
    let new = supersede(s, &by_new(&r, &old, digest(3)), T0).await;
    assert_eq!(superseded(s, &r).await.len(), 1);
    let mut all = [&source, &old, &new].map(|d| d.artifact_id).to_vec();
    all.sort_by_key(ToString::to_string);
    let unread = s.unread_files("stub", 1, T0, 10).await.unwrap();
    assert_eq!(unread, all);
    for repo in [None, Some(r.id)] {
        let c = s.link_coverage("stub", 1, repo).await.unwrap();
        assert_eq!(c.unread, 3, "{repo:?}");
    }
}

/// The name moves whole: the old decision keeps its state and names its
/// successor, the new one holds the name and the old one's place in its
/// key, both membership events carry one time, and at no `seq` but the one
/// between them is there no binary.
pub async fn a_rebuild_takes_the_name_over<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "super").await;
    let (_, b1) = source_and_binary(s, &r, 1).await;
    let before = s.last_seq().await.unwrap();
    let place = |f: Option<MemberFile>| f.unwrap().membership.key_seq;
    let first = place(s.open_member_file(r.id, "appr", "1.0", FILE).await.unwrap());
    let b2 = supersede(s, &by_new(&r, &b1, digest(3)), T0 + 5).await;
    assert_eq!(b2.state, DecisionState::Published);
    assert!(b2.current && b2.superseded_by.is_none());
    assert_eq!(b2.publish_basis.as_deref(), Some("derived"));
    assert_eq!(b2.published_required, Some(vec![]));
    assert_eq!(b2.derived_from, b1.derived_from);

    let old = reread(s, &b1).await;
    assert!(!old.current, "the name is another binary's");
    assert_eq!(old.superseded_by, Some(b2.id));
    assert_eq!(old.state, DecisionState::Published, "its state is its own");
    assert_eq!(old.revision, b1.revision + 1);

    let open = s
        .open_member_file(r.id, "appr", "1.0", FILE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(open.digest, digest(3));
    assert_eq!(open.membership.decision_id, b2.id);
    assert_eq!(open.membership.key_seq, first, "the old one's place");
    assert!(open.membership.added_seq > before);
    assert_eq!(
        s.open_member_files(r.id, "appr").await.unwrap().len(),
        2,
        "the source and one binary"
    );
    let holder = s
        .current_decision_for_file(r.id, "appr", "1.0", FILE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(holder.id, b2.id);

    // The past keeps the old bytes, in their place.
    let then = s
        .member_file_at(r.id, "appr", "1.0", FILE, before)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(then.digest, digest(2));
    assert_eq!(then.membership.key_seq, first);
    let now = s.last_seq().await.unwrap();
    let at = s
        .member_file_at(r.id, "appr", "1.0", FILE, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(at.digest, digest(3));
    assert_eq!(
        s.repository(r.id).await.unwrap().unwrap().head_seq,
        open.membership.added_seq
    );

    // A day closes on event time: both rows change at one.
    let events = s.events_after(before, 10, None, None).await.unwrap();
    let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(
        types,
        [
            "membership.removed",
            "membership.added",
            "binary.superseded"
        ]
    );
    assert!(events.iter().all(|e| e.at == events[0].at), "{events:?}");

    // What judges the old bytes still finds their decision; the listings of
    // current decisions do not.
    let found = s.current_for_digest(digest(2)).await.unwrap();
    assert_eq!(found.iter().map(|(d, _)| d.id).collect::<Vec<_>>(), [b1.id]);
    let ids = |v: Vec<Decision>| v.into_iter().map(|d| d.id).collect::<Vec<_>>();
    assert_eq!(ids(superseded(s, &r).await), [b1.id]);
    let listed = ids(s
        .list_decisions(r.id, Some("appr"), None, None, 10)
        .await
        .unwrap());
    assert!(listed.contains(&b2.id) && !listed.contains(&b1.id));
    let media = ["application/vnd.openseat.stub.archive".to_owned()];
    let page = s
        .rescan_page("osv", "1", "e2", T0 + 9, &media, None, 100)
        .await
        .unwrap();
    assert!(page.contains(&digest(2)), "its bytes are scanned again too");
}

/// Everything the store says of appr 1.0, to show that nothing was written.
async fn all_of<S: Store>(s: &S, r: &Repository, seen: &[&Decision]) -> Vec<String> {
    let mut out = vec![
        format!("{:?}", s.last_seq().await.unwrap()),
        format!("{:?}", s.open_member_files(r.id, "appr").await.unwrap()),
        format!(
            "{:?}",
            s.list_decisions(r.id, Some("appr"), None, None, 100)
                .await
                .unwrap()
        ),
        format!("{:?}", superseded(s, r).await),
    ];
    for d in seen {
        out.push(format!("{:?}", s.decision(d.id).await.unwrap()));
        out.push(format!(
            "{:?}",
            s.memberships_of_decision(d.id).await.unwrap()
        ));
    }
    out
}

/// A lost race writes nothing at all: the old binary was yanked or
/// quarantined, or another rebuild took the name, since the caller read it.
pub async fn a_lost_race_writes_nothing<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "races").await;
    let (_, b1) = source_and_binary(s, &r, 11).await;
    let conflict = async |w: &SupersedeWrite, why: &str| {
        let was = all_of(s, &r, &[&b1]).await;
        let got = s.supersede_derived(w, events_of(w), T0 + 5).await;
        assert_eq!(got, Err(StoreError::Conflict), "{why}");
        assert_eq!(all_of(s, &r, &[&b1]).await, was, "{why}");
        if let Superseding::New { blob, .. } = &w.by {
            assert_eq!(s.blob(blob.digest).await.unwrap(), None, "{why}");
        }
    };
    let mut stale = by_new(&r, &b1, digest(13));
    stale.old_revision -= 1;
    conflict(&stale, "read at an earlier revision").await;

    // Yanked since.
    let planned = by_new(&r, &b1, digest(13));
    let reopen = MembershipOp::Reopen {
        close_event: 0,
        id: MembershipId::new(),
        open_event: 1,
        yanked: true,
    };
    let yank = step(&b1, DecisionState::Published, DecisionState::Yanked, reopen);
    let yanked = s
        .transition(&[yank], events(&b1), T0 + 1)
        .await
        .unwrap()
        .remove(0);
    conflict(&planned, "yanked since").await;
    // Read as yanked, a rebuild that would publish is no successor of it.
    let mut unyanks = by_new(&r, &yanked, digest(13));
    if let Superseding::New { decision, .. } = &mut unyanks.by {
        decision.state = DecisionState::Published;
    }
    conflict(&unyanks, "it would undo the yank").await;
    // As yanked as the old one, it is.
    let b2 = supersede(s, &by_new(&r, &yanked, digest(14)), T0 + 2).await;
    assert_eq!(b2.state, DecisionState::Yanked);
    let open = s
        .open_member_file(r.id, "appr", "1.0", FILE)
        .await
        .unwrap()
        .unwrap();
    assert!(open.membership.yanked);

    // Unyanked, the new one still does not bring withdrawn bytes back as
    // available: whoever withdrew them said nothing of the new ones.
    let reopen = MembershipOp::Reopen {
        close_event: 0,
        id: MembershipId::new(),
        open_event: 1,
        yanked: false,
    };
    let unyank = step(&b2, DecisionState::Yanked, DecisionState::Published, reopen);
    let b2 = s
        .transition(&[unyank], events(&b2), T0 + 3)
        .await
        .unwrap()
        .remove(0);
    let a = reread(s, &b1).await;
    conflict(&by_returning(&b2, &a), "it would undo the yank").await;
    let mut back = by_returning(&b2, &a);
    if let Superseding::Returning { state, .. } = &mut back.by {
        *state = DecisionState::Yanked;
    }
    let a = supersede(s, &back, T0 + 4).await;
    assert_eq!((a.id, a.state), (b1.id, DecisionState::Yanked));

    // Another rebuild took the name since.
    conflict(&by_new(&r, &yanked, digest(13)), "superseded since").await;

    // Quarantined, before and since.
    let (_, r) = org_and_repo(s, "races2").await;
    let (_, b1) = source_and_binary(s, &r, 21).await;
    let planned = by_new(&r, &b1, digest(23));
    let close = MembershipOp::Close { event: 0 };
    let hold = step(
        &b1,
        DecisionState::Published,
        DecisionState::Quarantined,
        close,
    );
    let held = s
        .transition(&[hold], outbox(vec![event("m", b1.id)]), T0 + 1)
        .await
        .unwrap()
        .remove(0);
    for w in [planned, by_new(&r, &held, digest(23))] {
        let was = all_of(s, &r, &[&b1]).await;
        let got = s.supersede_derived(&w, events_of(&w), T0 + 5).await;
        assert_eq!(got, Err(StoreError::Conflict), "a quarantined binary stays");
        assert_eq!(all_of(s, &r, &[&b1]).await, was);
    }
}

/// The source is read in the same transaction: one quarantined (or yanked)
/// since the caller read it gets no new binary.
pub async fn an_unpublished_source_gets_no_rebuild<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "sources").await;
    let (source, b1) = source_and_binary(s, &r, 31).await;
    let planned = by_new(&r, &b1, digest(33));
    let close = MembershipOp::Close { event: 0 };
    let hold = step(
        &source,
        DecisionState::Published,
        DecisionState::Quarantined,
        close,
    );
    s.transition(&[hold], outbox(vec![event("m", source.id)]), T0 + 1)
        .await
        .unwrap();
    let was = all_of(s, &r, &[&b1]).await;
    let got = s
        .supersede_derived(&planned, events_of(&planned), T0 + 2)
        .await;
    assert_eq!(got, Ok(SupersedeOutcome::SourceNotPublished));
    assert_eq!(all_of(s, &r, &[&b1]).await, was);
    assert_eq!(s.blob(digest(33)).await.unwrap(), None);
}

/// INV-3 stands for everything but built binaries: an upload, a proxied file
/// and an imported binary never give their name up, and a built binary gives
/// it only to another build of its own source under the same name.
pub async fn only_built_binaries_are_superseded<S: Store>(s: &S) {
    let (org, r) = org_and_repo(s, "inv3").await;
    let (source, b1) = source_and_binary(s, &r, 41).await;
    let mut proxy = super::repo(&org, "inv3-proxy");
    proxy.kind = RepoKind::Proxy;
    s.insert_repository(&proxy, Outbox::new(), T0)
        .await
        .unwrap();
    let proxied = publish(s, &proxy, "appr", "1.0", digest(44)).await;
    let imported = "ubuntu-24.04-x86_64/4.5/imported/appr_1.0.tar.gz";
    let import = publish_file(s, &proxy, "appr", "1.0", Some(imported), digest(45)).await;
    let refused = async |repo: &Repository, w: SupersedeWrite, what: &str| {
        let seen = [&source, &b1, &proxied, &import];
        let was = all_of(s, repo, &seen).await;
        let got = s.supersede_derived(&w, events_of(&w), T0 + 5).await;
        assert_eq!(got, Ok(SupersedeOutcome::NotDerived), "{what}");
        assert_eq!(all_of(s, repo, &seen).await, was, "{what}");
        assert_eq!(s.blob(digest(49)).await.unwrap(), None, "{what}");
    };
    for (repo, old, what) in [
        (&r, &source, "an upload"),
        (&proxy, &proxied, "a proxied file"),
        (&proxy, &import, "an imported binary"),
    ] {
        refused(repo, by_new(repo, old, digest(49)), what).await;
        // Nor to a file that claims to be built.
        let mut w = by_new(repo, old, digest(49));
        if let Superseding::New { decision, .. } = &mut w.by {
            decision.derived_from = Some(source.id);
        }
        refused(repo, w, what).await;
    }
    // The other way round: only a build of the same source, as the same file.
    let change = |f: &dyn Fn(&mut Decision)| {
        let mut w = by_new(&r, &b1, digest(49));
        if let Superseding::New { decision, .. } = &mut w.by {
            f(decision);
        }
        w
    };
    refused(&r, change(&|d| d.derived_from = None), "by an upload").await;
    refused(
        &r,
        change(&|d| d.derived_from = Some(DecisionId::new())),
        "by a build of another source",
    )
    .await;
    refused(
        &r,
        change(&|d| d.filename = "ubuntu-24.04-x86_64/4.4/appr_1.0.tar.gz".into()),
        "by another file",
    )
    .await;
}

/// Bytes that held the name before come back with their own decision, never
/// a second one; not when they were quarantined meanwhile. A write planned
/// before they came back never strips the name's binary of its membership.
pub async fn a_superseded_binary_comes_back<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "back").await;
    let (_, b1) = source_and_binary(s, &r, 51).await;
    let b2 = supersede(s, &by_new(&r, &b1, digest(53)), T0 + 1).await;
    let old = reread(s, &b1).await;
    // Known bytes are never written a second decision.
    let twice = by_new(&r, &b2, digest(52));
    let mut twice = twice;
    if let Superseding::New {
        artifact, decision, ..
    } = &mut twice.by
    {
        **artifact = s.artifact(b1.artifact_id).await.unwrap().unwrap();
        decision.artifact_id = artifact.id;
        decision.policy_revision = "a later one".into();
    }
    let got = s.supersede_derived(&twice, events_of(&twice), T0 + 2).await;
    assert_eq!(got, Err(StoreError::Conflict));

    let back = supersede(s, &by_returning(&b2, &old), T0 + 2).await;
    assert_eq!(back.id, b1.id, "its own decision");
    assert!(back.current && back.superseded_by.is_none());
    assert_eq!(reread(s, &b2).await.superseded_by, Some(b1.id));
    let open = s
        .open_member_file(r.id, "appr", "1.0", FILE)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(open.digest, digest(52));
    let rows = s.memberships_of_decision(b1.id).await.unwrap();
    assert_eq!(rows.len(), 2, "a row per stay");
    assert_eq!(rows[0].key_seq, rows[1].key_seq, "in one place");

    // A quarantine planned while it was superseded (no membership to close)
    // is of a revision that is gone.
    let quarantine = |d: &Decision| {
        let mut w = step(
            d,
            DecisionState::Published,
            DecisionState::Quarantined,
            MembershipOp::None,
        );
        w.expected_revision = Some(d.revision);
        w
    };
    let got = s
        .transition(&[quarantine(&old)], Outbox::new(), T0 + 3)
        .await;
    assert_eq!(got, Err(StoreError::Conflict));

    // One planned while it held the name, with its membership, changes
    // nothing once it does not; without, it holds the bytes.
    let b2 = reread(s, &b2).await;
    for op in [
        MembershipOp::Close { event: 0 },
        MembershipOp::Open {
            id: MembershipId::new(),
            event: 0,
            yanked: false,
        },
    ] {
        let w = step(
            &b2,
            DecisionState::Published,
            DecisionState::Quarantined,
            op,
        );
        let got = s
            .transition(&[w], outbox(vec![event("m", b2.id)]), T0 + 3)
            .await;
        assert_eq!(got, Err(StoreError::Conflict));
        assert_eq!(reread(s, &b2).await, b2);
    }
    let held = s
        .transition(&[quarantine(&b2)], Outbox::new(), T0 + 3)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(held.state, DecisionState::Quarantined);
    assert_eq!(held.superseded_by, Some(b1.id));

    // Quarantined, it does not come back.
    let w = by_returning(&back, &held);
    let was = all_of(s, &r, &[&b1, &b2]).await;
    let got = s.supersede_derived(&w, events_of(&w), T0 + 4).await;
    assert_eq!(got, Err(StoreError::Conflict));
    assert_eq!(all_of(s, &r, &[&b1, &b2]).await, was);

    // Nor does a clear that would open its membership, also when the name
    // has no binary to stand in the way.
    let close = MembershipOp::Close { event: 0 };
    let hold = step(
        &back,
        DecisionState::Published,
        DecisionState::Quarantined,
        close,
    );
    s.transition(&[hold], outbox(vec![event("m", back.id)]), T0 + 5)
        .await
        .unwrap();
    let open = MembershipOp::Open {
        id: MembershipId::new(),
        event: 0,
        yanked: false,
    };
    let clear = step(
        &held,
        DecisionState::Quarantined,
        DecisionState::Published,
        open,
    );
    let got = s
        .transition(&[clear], outbox(vec![event("m", held.id)]), T0 + 6)
        .await;
    assert_eq!(got, Err(StoreError::Conflict));
    assert_eq!(reread(s, &held).await, held);
}

/// The dependency hold is of a decision's own bytes: superseded or not, a
/// binary built with a quarantined dependency is held, and one built
/// without it is not.
pub async fn a_hold_follows_the_bytes<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "holds").await;
    let (_, b1) = source_and_binary(s, &r, 61).await;
    let dep = publish(s, &r, "depa", "1.0", digest(64)).await;
    for (cache_key, binary, deps) in [
        ("build:h1", 62, vec![digest(64)]),
        ("build:h2", 63, vec![digest(65)]),
    ] {
        enqueue(
            s,
            vec![new_job("build", cache_key, 60, Dedupe::RearmOnDead)],
            T0,
        )
        .await;
        let job = s
            .lease_jobs(&lease_query(&["build"], &[], 1), T0)
            .await
            .unwrap()
            .remove(0);
        let deps: Vec<_> = deps
            .iter()
            .map(|d| json!({ "digest": d.to_string() }))
            .collect();
        let key = BuildKey {
            cache_key: cache_key.into(),
            source_digest: digest(61),
            package: "appr".into(),
            version: "1.0".into(),
            target: "ubuntu-24.04-x86_64".into(),
            r_minor: "4.5".into(),
            image_digest: "sha256:aa".into(),
            state: BuildState::Built,
            binary: Some((digest(binary), 10)),
            provenance: Some(json!({ "deps": deps })),
            failure: None,
            job_id: Some(job.id),
            created_at: T0,
            updated_at: T0,
        };
        s.record_build_key(&key, job.fencing, Outbox::new(), T0 + 1)
            .await
            .unwrap();
    }
    let b2 = supersede(s, &by_new(&r, &b1, digest(63)), T0 + 2).await;
    let held = async |d: &Decision| s.derived_dependency_quarantined(d.id).await.unwrap();
    assert_eq!((held(&b1).await, held(&b2).await), (None, None));
    let close = MembershipOp::Close { event: 0 };
    let hold = step(
        &dep,
        DecisionState::Published,
        DecisionState::Quarantined,
        close,
    );
    s.transition(&[hold], outbox(vec![event("m", dep.id)]), T0 + 3)
        .await
        .unwrap();
    assert_eq!((held(&b1).await, held(&b2).await), (Some(digest(64)), None));
}

/// The verdicts and exemptions the caller judged the bytes by are compared in
/// the commit: one recorded in between is never published over. A verdict
/// recorded after the commit finds the new decision.
pub async fn a_verdict_in_between_is_seen<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "judged").await;
    let (_, b1) = source_and_binary(s, &r, 71).await;
    let new = digest(73);
    let verdict = |epoch: &str| Verdict {
        id: VerdictId::new(),
        created_at: T0,
        digest: new,
        adapter: "osv".into(),
        adapter_version: "1".into(),
        db_epoch: epoch.into(),
        status: "completed".into(),
        verdict: "malicious".into(),
        job_id: None,
        envelope: json!({}),
    };
    let refused = async |w: &SupersedeWrite, why: &str| {
        let was = all_of(s, &r, &[&b1]).await;
        let got = s.supersede_derived(w, events_of(w), T0 + 5).await;
        assert_eq!(got, Ok(SupersedeOutcome::JudgedAgain), "{why}");
        assert_eq!(all_of(s, &r, &[&b1]).await, was, "{why}");
    };
    let mut w = by_new(&r, &b1, new);
    let v = verdict("e1");
    s.record_verdict(&v, &[], Outbox::new(), T0 + 1)
        .await
        .unwrap();
    refused(&w, "a verdict came").await;
    w.judged.verdicts.insert(v.id);

    let x = Exemption {
        id: RowId::new(),
        created_at: T0,
        repo_id: r.id,
        digest: new,
        finding_id: "MAL-1".into(),
        adapter: None,
        finding_kind: Some("malware".into()),
        reason: "false positive".into(),
        expires_at: T0 + 1000,
        approver_kind: "user".into(),
        approver_id: None,
        state: "active".into(),
        ended_at: None,
        ended_by_kind: None,
        ended_by_id: None,
    };
    let mut ob = Outbox::new();
    ob.trust(TrustWrite::Exemption(x.clone()));
    s.write_outbox(ob, T0 + 2).await.unwrap();
    w.judged.exemptions.insert(x.id);
    let judged = w.clone();
    let mut ob = Outbox::new();
    ob.trust(TrustWrite::EndExemption {
        id: x.id,
        state: "revoked".into(),
        by_kind: "user".into(),
        by_id: None,
        at: T0 + 3,
    });
    s.write_outbox(ob, T0 + 3).await.unwrap();
    refused(&judged, "an exemption went").await;
    w.judged.exemptions.clear();
    let b2 = supersede(s, &w, T0 + 6).await;
    s.record_verdict(&verdict("e2"), &[], Outbox::new(), T0 + 7)
        .await
        .unwrap();
    let found = s.current_for_digest(new).await.unwrap();
    assert_eq!(found[0].0.id, b2.id);
}

/// A listing of what a policy must judge misses no decision that is
/// superseded, or comes back, between two of its pages.
pub async fn a_move_between_two_pages_is_not_missed<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "pages").await;
    let (source, b1) = source_and_binary(s, &r, 81).await;
    let b2 = supersede(s, &by_new(&r, &b1, digest(83)), T0 + 1).await;
    // The pages before and after each move, one decision at a time.
    let mut seen = Vec::new();
    let mut after = None;
    for move_ in 0..4 {
        let page = s.judged_decisions(r.id, after, 1).await.unwrap();
        let Some(d) = page.first() else { break };
        seen.push(d.id);
        after = Some(d.id);
        let (old, back) = (reread(s, &b2).await, reread(s, &b1).await);
        let (old, back) = if old.current {
            (old, back)
        } else {
            (back, old)
        };
        supersede(s, &by_returning(&old, &back), T0 + 2 + move_).await;
    }
    seen.sort();
    let mut all = vec![source.id, b1.id, b2.id];
    all.sort();
    assert_eq!(seen, all);
}

/// Two nodes rebuild one name at once, while its yank, its source's
/// quarantine and an import's publication run: one rebuild at most wins, and
/// whatever the order, the name ends with exactly one current decision, one
/// open membership of it, and no binary newer than a source that left.
pub async fn one_name_two_rebuilds<S: Store + Send + Sync>(s: &S) {
    for round in 0..6u8 {
        let (_, r) = org_and_repo(s, &format!("two{round}")).await;
        let base = 100 + round * 10;
        let (source, b1) = source_and_binary(s, &r, base).await;
        let mut tasks = Vec::new();
        for n in 2..6u8 {
            let (s, w) = (s.clone(), by_new(&r, &b1, digest(base + n)));
            tasks.push(tokio::spawn(async move {
                s.supersede_derived(&w, events_of(&w), T0 + 1).await
            }));
        }
        let quarantine = (round % 2 == 1).then(|| {
            let (s, source) = (s.clone(), source.clone());
            tokio::spawn(async move {
                let close = MembershipOp::Close { event: 0 };
                let hold = step(
                    &source,
                    DecisionState::Published,
                    DecisionState::Quarantined,
                    close,
                );
                s.transition(&[hold], outbox(vec![event("m", source.id)]), T0 + 1)
                    .await
            })
        });
        let yank = (round % 3 == 2).then(|| {
            let (s, b1) = (s.clone(), b1.clone());
            tokio::spawn(async move {
                let reopen = MembershipOp::Reopen {
                    close_event: 0,
                    id: MembershipId::new(),
                    open_event: 1,
                    yanked: true,
                };
                let w = step(&b1, DecisionState::Published, DecisionState::Yanked, reopen);
                s.transition(&[w], events(&b1), T0 + 1).await
            })
        });
        let import = {
            let (s, r) = (s.clone(), r.clone());
            tokio::spawn(async move {
                let name = "ubuntu-24.04-x86_64/4.5/imported/appr_1.0.tar.gz";
                publish_file(&s, &r, "appr", "1.0", Some(name), digest(base + 6)).await
            })
        };
        let mut won = 0;
        for t in tasks {
            match t.await.unwrap() {
                Ok(SupersedeOutcome::Superseded(_)) => won += 1,
                Ok(SupersedeOutcome::SourceNotPublished) if round % 2 == 1 => {}
                Err(StoreError::Conflict) => {}
                other => panic!("{other:?}"),
            }
        }
        if let Some(q) = quarantine {
            q.await.unwrap().unwrap();
        }
        let yanked = match yank {
            Some(y) => y.await.unwrap().is_ok(),
            None => false,
        };
        import.await.unwrap();
        assert!(won <= 1, "round {round}: {won} rebuilds won");
        if yanked {
            assert_eq!(won, 0, "round {round}: the yank and a rebuild both won");
        } else if round % 2 == 0 {
            assert_eq!(won, 1, "round {round}");
        }
        let holder = s
            .current_decision_for_file(r.id, "appr", "1.0", FILE)
            .await
            .unwrap()
            .unwrap();
        let members: Vec<MemberFile> = s
            .open_member_files(r.id, "appr")
            .await
            .unwrap()
            .into_iter()
            .filter(|f| f.membership.filename == FILE)
            .collect();
        assert_eq!(members.len(), 1, "round {round}");
        assert_eq!(members[0].membership.decision_id, holder.id);
        let superseded = superseded(s, &r).await;
        assert_eq!(superseded.len(), won, "round {round}");
        assert_eq!(holder.id == b1.id, won == 0, "round {round}");
        // F451: the import never overtakes the built binary.
        let import = s
            .open_member_file(
                r.id,
                "appr",
                "1.0",
                "ubuntu-24.04-x86_64/4.5/imported/appr_1.0.tar.gz",
            )
            .await
            .unwrap()
            .unwrap();
        assert!(members[0].membership.key_seq < import.membership.key_seq);
    }
}

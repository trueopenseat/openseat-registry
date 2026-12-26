//! What stored files name (E09 story 4; migration 0031).

use super::{T0, digest, event, org_and_repo, outbox, publish, stage_write, step};
use crate::model::*;
use crate::repo::*;
use registry_types::DecisionState;
use registry_types::id::MembershipId;
use serde_json::json;
use std::future::Future;

fn link(target: &str) -> FileLink {
    FileLink {
        kind: "julia_artifact".to_owned(),
        target: target.to_owned(),
        meta: json!([{ "name": "x", "os": "linux" }]),
    }
}

fn all(targets: &[String]) -> Vec<FileLink> {
    targets.iter().map(|t| link(t)).collect()
}

fn these(targets: &[String]) -> FileLinks {
    FileLinks {
        links: all(targets),
        gap: None,
    }
}

fn gap(kind: GapKind) -> LinkGap {
    LinkGap {
        kind,
        reason: "why".to_owned(),
    }
}

fn some_of(targets: &[String], kind: GapKind) -> FileLinks {
    FileLinks {
        links: all(targets),
        gap: Some(gap(kind)),
    }
}

fn with(l: FileLinks) -> Outbox {
    Outbox {
        links: Some((1, l)),
        ..Outbox::default()
    }
}

fn unread(known: Vec<FileLink>) -> LinkAnswer {
    LinkAnswer::Unknown {
        known,
        why: Unknown::Unread,
    }
}

/// Links are written with the staging or not at all, and stay with the file
/// whatever repository holds it. "Names nothing" is an answer of its own,
/// apart from everything that is not known.
pub async fn links_are_written_with_the_staging<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "jl").await;
    // More than one INSERT's worth.
    let many: Vec<String> = (0..450).map(|i| format!("{i:040x}")).collect();
    let answer = async |id| s.file_links(id, 1).await.unwrap();
    let w = stage_write(&r, "a", "1", digest(1));
    let a = w.artifact.id;
    assert_eq!(answer(a).await, unread(Vec::new()));
    s.stage(&w, with(these(&many)), T0).await.unwrap();
    assert_eq!(answer(a).await, LinkAnswer::These(all(&many)));
    let none = stage_write(&r, "b", "1", digest(2));
    s.stage(&none, with(FileLinks::default()), T0)
        .await
        .unwrap();
    assert_eq!(answer(none.artifact.id).await, LinkAnswer::Nothing);

    // A claimed file writes nothing, its links included.
    let other = stage_write(&r, "a", "1", digest(3));
    assert!(matches!(
        s.stage(&other, with(these(&many)), T0).await.unwrap(),
        StageOutcome::Claimed { .. }
    ));
    assert_eq!(answer(other.artifact.id).await, unread(Vec::new()));

    // The same file in another repository: one record.
    let (_, r2) = org_and_repo(s, "jl2").await;
    let mut again = stage_write(&r2, "a", "1", digest(1));
    again.artifact = w.artifact.clone();
    again.decision.artifact_id = a;
    s.stage(&again, with(these(&many[..1])), T0 + 1)
        .await
        .unwrap();
    assert_eq!(answer(a).await, LinkAnswer::These(all(&many)));

    // Staged by an older build, then again by this one: the decision is
    // there already, and the links are written all the same.
    let old = stage_write(&r, "c", "1", digest(4));
    s.stage(&old, Outbox::new(), T0).await.unwrap();
    assert!(matches!(
        s.stage(&old, with(these(&many[..2])), T0).await.unwrap(),
        StageOutcome::Existing(_)
    ));
    assert_eq!(
        answer(old.artifact.id).await,
        LinkAnswer::These(all(&many[..2]))
    );
}

/// Which record stays: a gap is filled by the same reader, a record without
/// one only by a newer reader, and never by an older. What an older reader
/// found is known, and unread all the same.
pub async fn a_better_reader_reads_again<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "jl").await;
    let id = publish(s, &r, "a", "1", digest(1)).await.artifact_id;
    let t: Vec<String> = (0..3).map(|i| format!("{i:040x}")).collect();
    let write = async |reader, l: &FileLinks| s.record_links(id, reader, l, T0).await.unwrap();
    let covered = async |reader| s.link_coverage("stub", reader, None).await.unwrap();
    let count = |unread, unreadable, dynamic| LinkCoverage {
        unread,
        unreadable,
        dynamic,
    };
    assert!(!count(0, 0, 1).all_known() && count(0, 0, 0).all_known());

    for (kind, counts) in [
        (GapKind::Unreadable, count(0, 1, 0)),
        (GapKind::Dynamic, count(0, 0, 1)),
    ] {
        assert!(write(1, &some_of(&t[..1], kind)).await);
        assert_eq!(
            s.file_links(id, 1).await.unwrap(),
            LinkAnswer::Unknown {
                known: all(&t[..1]),
                why: Unknown::Gap(gap(kind)),
            }
        );
        assert_eq!(covered(1).await, counts);
    }
    assert!(write(1, &these(&t[..2])).await);
    assert_eq!(covered(1).await, count(0, 0, 0));
    assert!(!write(1, &these(&t)).await, "complete");
    assert!(!write(1, &some_of(&t, GapKind::Dynamic)).await);

    // Reader 2 comes.
    assert_eq!(s.file_links(id, 2).await.unwrap(), unread(all(&t[..2])));
    assert_eq!(covered(2).await, count(1, 0, 0));
    assert_eq!(s.unread_files("stub", 2, T0, 10).await.unwrap(), [id]);
    assert!(write(2, &some_of(&t, GapKind::Unreadable)).await);
    assert_eq!(covered(2).await, count(0, 1, 0));
    assert!(s.unread_files("stub", 2, T0, 10).await.unwrap().is_empty());
    // A node of the older build, beside it or after a rollback.
    assert!(!write(1, &these(&t[..1])).await, "an older reader");
    assert_eq!(covered(1).await, count(0, 1, 0));
    assert!(write(2, &these(&t)).await);
    assert_eq!(
        s.file_links(id, 1).await.unwrap(),
        LinkAnswer::These(all(&t))
    );
}

/// The backfill's reads: files some repository holds and nobody read, those
/// with an open job or one just dead left out; coverage by repository.
pub async fn unread_files_are_found_until_read<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "jl").await;
    let (_, r2) = org_and_repo(s, "jl2").await;
    let (a, b, c) = (
        publish(s, &r, "a", "1", digest(1)).await.artifact_id,
        publish(s, &r, "b", "1", digest(2)).await.artifact_id,
        publish(s, &r2, "c", "1", digest(3)).await.artifact_id,
    );
    // Refused files are no repository's.
    let bad = stage_write(&r, "bad", "1", digest(4));
    s.stage(&bad, Outbox::new(), T0).await.unwrap();
    s.transition(
        &[step(
            &bad.decision,
            DecisionState::Staged,
            DecisionState::Rejected,
            MembershipOp::None,
        )],
        Outbox::new(),
        T0,
    )
    .await
    .unwrap();
    let unread = |after, limit| s.unread_files("stub", 1, after, limit);
    let left = async |repo: Option<&Repository>| {
        let c = s.link_coverage("stub", 1, repo.map(|r| r.id));
        c.await.unwrap().unread
    };
    let mut all = vec![a, b, c];
    all.sort_by_key(ToString::to_string);
    assert_eq!(unread(T0, 10).await.unwrap(), all);
    assert_eq!(unread(T0, 2).await.unwrap(), all[..2]);
    assert!(s.unread_files("other", 1, T0, 10).await.unwrap().is_empty());
    assert_eq!((left(None).await, left(Some(&r)).await), (3, 2));

    // An open job for `a`; it dies; later it is found again.
    let mut ob = Outbox::new();
    let mut job = crate::kinds::links_scan_job(a);
    job.max_attempts = 1;
    ob.job(job);
    s.write_outbox(ob, T0).await.unwrap();
    assert!(!unread(T0, 10).await.unwrap().contains(&a));
    let q = LeaseQuery {
        kinds: vec!["links.scan".to_owned()],
        capabilities: vec![],
        max: 1,
        holder: "w".to_owned(),
        ttl: 60_000,
        pools: None,
        cap: None,
    };
    let j = s.lease_jobs(&q, T0).await.unwrap().pop().unwrap();
    assert!(!unread(T0, 10).await.unwrap().contains(&a), "leased");
    s.fail_job(j.id, j.fencing, "no blob", 0, T0 + 10)
        .await
        .unwrap();
    assert!(!unread(T0, 10).await.unwrap().contains(&a), "just dead");
    assert!(unread(T0 + 10, 10).await.unwrap().contains(&a));

    // Read: found no more, with a gap or without.
    s.record_links(a, 1, &FileLinks::default(), T0)
        .await
        .unwrap();
    s.record_links(b, 1, &some_of(&[], GapKind::Unreadable), T0)
        .await
        .unwrap();
    assert_eq!(unread(T0 + 10, 10).await.unwrap(), [c]);
    assert_eq!((left(None).await, left(Some(&r)).await), (1, 0));
}

/// The gate's two questions (story 4, pull request 4b-1).
pub async fn holds<S, F, Fut>(open: &F)
where
    S: Store,
    F: Fn() -> Fut,
    Fut: Future<Output = S>,
{
    a_quarantined_target_holds_what_names_it(&open().await).await;
    an_unknown_file_is_held_by_what_is_known(&open().await).await;
    a_quarantined_namer_holds_its_targets(&open().await).await;
}

const NAMES: LinkNames = LinkNames {
    kind: "julia_artifact",
    prefix: "artifact-",
};

fn among(repos: &[&Repository]) -> LinkScope {
    LinkScope {
        names: NAMES,
        repos: repos.iter().map(|r| r.id).collect(),
    }
}

/// Publishes the target `t` in `r`.
async fn target<S: Store>(s: &S, r: &Repository, t: &str, d: u8) -> Decision {
    publish(s, r, &format!("artifact-{t}"), t, digest(d)).await
}

async fn go<S: Store>(s: &S, d: &Decision, from: DecisionState, to: DecisionState) {
    let id = MembershipId::new();
    let op = match to {
        DecisionState::Quarantined => MembershipOp::Close { event: 0 },
        DecisionState::Published => MembershipOp::Open {
            id,
            event: 0,
            yanked: false,
        },
        _ => MembershipOp::None,
    };
    s.transition(&[step(d, from, to, op)], outbox(vec![event("m", d.id)]), T0)
        .await
        .unwrap();
}

async fn quarantine<S: Store>(s: &S, d: &Decision) {
    go(s, d, DecisionState::Published, DecisionState::Quarantined).await;
}

/// A file is held by the current quarantine of what it names, in the
/// repositories asked about and no other, for as long as it lasts. What else
/// the file may name does not matter.
async fn a_quarantined_target_holds_what_names_it<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "jl").await;
    let (_, r2) = org_and_repo(s, "jl2").await;
    let t: Vec<String> = (0..4).map(|i| format!("{i:040x}")).collect();
    let id = publish(s, &r, "a", "1", digest(1)).await.artifact_id;
    let held = async |repos: &[&Repository]| {
        let l = s.quarantined_link(id, &among(repos)).await.unwrap();
        l.map(|l| l.target)
    };
    s.record_links(id, 1, &these(&t[..3]), T0).await.unwrap();
    let in_r = target(s, &r, &t[2], 2).await;
    // The other repository has other bytes of that name.
    target(s, &r2, &t[2], 22).await;
    let unnamed = target(s, &r, &t[3], 3).await;
    quarantine(s, &unnamed).await;
    assert_eq!(held(&[&r, &r2]).await, None, "nothing it names");
    quarantine(s, &in_r).await;
    assert_eq!(held(&[&r]).await.as_ref(), Some(&t[2]));
    assert_eq!(held(&[&r2, &r]).await.as_ref(), Some(&t[2]));
    assert_eq!(held(&[&r2]).await, None, "another repository's");
    assert_eq!(held(&[]).await, None);
    // Another kind of link to the same text, and another package of a name
    // that ends in it.
    let mut other = among(&[&r]);
    other.names.kind = "other";
    assert_eq!(s.quarantined_link(id, &other).await.unwrap(), None);
    other = among(&[&r]);
    other.names.prefix = "x-";
    assert_eq!(s.quarantined_link(id, &other).await.unwrap(), None);

    // Of several the first by target, with what the file says of it.
    let first = target(s, &r, &t[0], 4).await;
    quarantine(s, &first).await;
    let l = s.quarantined_link(id, &among(&[&r])).await.unwrap();
    assert_eq!(l, Some(link(&t[0])));

    // Published again: no other step is needed. A refused target is no
    // quarantined one.
    let was = DecisionState::Quarantined;
    go(s, &first, was, DecisionState::Published).await;
    assert_eq!(held(&[&r]).await.as_ref(), Some(&t[2]));
    go(s, &in_r, was, DecisionState::Rejected).await;
    assert_eq!(held(&[&r]).await, None, "lifted, and rejected");
}

/// What a file is known to name holds it, though it may name others: read by
/// an older reader, or not to the end. Of a file nobody read nothing is known.
async fn an_unknown_file_is_held_by_what_is_known<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "jl").await;
    let t: Vec<String> = (0..2).map(|i| format!("{i:040x}")).collect();
    let id = publish(s, &r, "a", "1", digest(1)).await.artifact_id;
    let bad = target(s, &r, &t[0], 2).await;
    quarantine(s, &bad).await;
    let held = async || {
        let l = s.quarantined_link(id, &among(&[&r])).await.unwrap();
        l.map(|l| l.target)
    };
    assert_eq!(held().await, None, "not read");
    s.record_links(id, 1, &some_of(&t[1..], GapKind::Dynamic), T0)
        .await
        .unwrap();
    assert_eq!(held().await, None, "it may name it, and is not known to");
    for kind in [GapKind::Unreadable, GapKind::Dynamic] {
        s.record_links(id, 1, &some_of(&t[..1], kind), T0)
            .await
            .unwrap();
        assert_eq!(held().await.as_ref(), Some(&t[0]), "{kind:?}");
    }
    s.record_links(id, 1, &these(&t), T0).await.unwrap();
    let old = s.file_links(id, 2).await.unwrap();
    assert!(matches!(old, LinkAnswer::Unknown { .. }));
    assert_eq!(held().await.as_ref(), Some(&t[0]), "an older reader's");
}

/// A target is held by any quarantined file that names it in the
/// repositories asked about; a clean one beside it changes nothing.
async fn a_quarantined_namer_holds_its_targets<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "jl").await;
    let (_, r2) = org_and_repo(s, "jl2").await;
    let t: Vec<String> = (0..2).map(|i| format!("{i:040x}")).collect();
    let mut files = Vec::new();
    for (i, (repo, package, version)) in [
        (&r, "a", "1"),
        (&r, "a", "2"),
        (&r, "b", "1"),
        (&r2, "c", "1"),
    ]
    .into_iter()
    .enumerate()
    {
        let d = publish(s, repo, package, version, digest(i as u8 + 1)).await;
        let named = if package == "b" { &t[..] } else { &t[..1] };
        s.record_links(d.artifact_id, 1, &these(named), T0)
            .await
            .unwrap();
        files.push(d);
    }
    let by =
        async |t: &str, repos: &[&Repository]| s.quarantined_namer(t, &among(repos)).await.unwrap();
    let namer = |package: &str, version: &str| {
        Some(Namer {
            package: package.to_owned(),
            version: version.to_owned(),
            filename: format!("{package}-{version}.tar.gz"),
        })
    };
    assert_eq!(by(&t[0], &[&r, &r2]).await, None, "none is quarantined");
    quarantine(s, &files[3]).await;
    assert_eq!(by(&t[0], &[&r]).await, None, "another repository's");
    assert_eq!(by(&t[0], &[&r, &r2]).await, namer("c", "1"));
    quarantine(s, &files[2]).await;
    assert_eq!(by(&t[0], &[&r2, &r]).await, namer("b", "1"));
    quarantine(s, &files[1]).await;
    assert_eq!(by(&t[0], &[&r, &r2]).await, namer("a", "2"), "the first");
    assert_eq!(by(&t[1], &[&r, &r2]).await, namer("b", "1"));
    assert_eq!(by(&t[0], &[]).await, None);
    let mut other = among(&[&r]);
    other.names.kind = "other";
    assert_eq!(s.quarantined_namer(&t[0], &other).await.unwrap(), None);
}

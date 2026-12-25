//! What stored files name (E09 story 4; migration 0027).

use super::{T0, digest, org_and_repo, publish, stage_write, step};
use crate::model::*;
use crate::repo::*;
use registry_types::DecisionState;
use serde_json::json;

fn link(target: &str) -> FileLink {
    FileLink {
        kind: "julia_artifact".to_owned(),
        target: target.to_owned(),
        meta: json!([{ "name": "x", "os": "linux" }]),
    }
}

fn links(targets: &[String]) -> FileLinks {
    FileLinks {
        links: targets.iter().map(|t| link(t)).collect(),
        problem: None,
        meta: json!({ "dynamic_selector": true }),
    }
}

fn with(l: &FileLinks) -> Outbox {
    Outbox {
        links: Some(l.clone()),
        ..Outbox::default()
    }
}

/// Links are written with the staging or not at all, stay with the file
/// whatever repository holds it, and a complete record is never replaced.
/// "Names nothing" and "not read" are different answers.
pub async fn links_are_written_with_the_staging<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "jl").await;
    // More than one INSERT's worth.
    let many: Vec<String> = (0..450).map(|i| format!("{i:040x}")).collect();
    let w = stage_write(&r, "a", "1", digest(1));
    assert_eq!(s.file_links(w.artifact.id).await.unwrap(), None);
    s.stage(&w, with(&links(&many)), T0).await.unwrap();
    assert_eq!(
        s.file_links(w.artifact.id).await.unwrap(),
        Some(links(&many))
    );
    let none = stage_write(&r, "b", "1", digest(2));
    s.stage(&none, with(&FileLinks::default()), T0)
        .await
        .unwrap();
    assert_eq!(
        s.file_links(none.artifact.id).await.unwrap(),
        Some(FileLinks::default())
    );

    // A claimed file writes nothing, its links included.
    let other = stage_write(&r, "a", "1", digest(3));
    assert!(matches!(
        s.stage(&other, with(&links(&many)), T0).await.unwrap(),
        StageOutcome::Claimed { .. }
    ));
    assert_eq!(s.file_links(other.artifact.id).await.unwrap(), None);

    // The same file in another repository: one record.
    let (_, r2) = org_and_repo(s, "jl2").await;
    let mut again = stage_write(&r2, "a", "1", digest(1));
    again.artifact = w.artifact.clone();
    again.decision.artifact_id = w.artifact.id;
    s.stage(&again, with(&links(&many[..1])), T0 + 1)
        .await
        .unwrap();
    assert_eq!(
        s.file_links(w.artifact.id).await.unwrap(),
        Some(links(&many))
    );
    assert!(
        !s.record_links(w.artifact.id, &links(&many[..1]), T0)
            .await
            .unwrap()
    );

    // Staged by an older build, then again by this one: the decision is
    // there already, and the links are written all the same. An incomplete
    // record is replaced, by a complete one for good.
    let old = stage_write(&r, "c", "1", digest(4));
    s.stage(&old, Outbox::new(), T0).await.unwrap();
    let partial = FileLinks {
        problem: Some("too large".to_owned()),
        ..links(&many[..2])
    };
    assert!(matches!(
        s.stage(&old, with(&partial), T0).await.unwrap(),
        StageOutcome::Existing(_)
    ));
    assert_eq!(
        s.file_links(old.artifact.id).await.unwrap(),
        Some(partial.clone())
    );
    let whole = links(&many[1..3]);
    assert!(s.record_links(old.artifact.id, &whole, T0).await.unwrap());
    assert!(!s.record_links(old.artifact.id, &partial, T0).await.unwrap());
    assert_eq!(s.file_links(old.artifact.id).await.unwrap(), Some(whole));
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
    let unread = |after, limit| s.unread_files("stub", after, limit);
    let coverage = async |repo: Option<&Repository>| {
        let c = s.link_coverage("stub", repo.map(|r| r.id)).await.unwrap();
        (c.unread, c.incomplete)
    };
    let mut all = vec![a, b, c];
    all.sort_by_key(ToString::to_string);
    assert_eq!(unread(T0, 10).await.unwrap(), all);
    assert_eq!(unread(T0, 2).await.unwrap(), all[..2]);
    assert!(s.unread_files("other", T0, 10).await.unwrap().is_empty());
    assert_eq!(coverage(None).await, (3, 0));
    assert_eq!(coverage(Some(&r)).await, (2, 0));

    // An open job for `a`; it dies; an hour on it is found again.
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

    // Read: found no more, counted where it is incomplete.
    s.record_links(a, &FileLinks::default(), T0).await.unwrap();
    let odd = FileLinks {
        problem: Some("not TOML".to_owned()),
        ..FileLinks::default()
    };
    s.record_links(b, &odd, T0).await.unwrap();
    assert_eq!(unread(T0 + 10, 10).await.unwrap(), [c]);
    assert_eq!(coverage(Some(&r)).await, (0, 1));
    assert_eq!(coverage(None).await, (1, 1));
}

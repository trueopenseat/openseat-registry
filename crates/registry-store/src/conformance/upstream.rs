//! Upstream observations of proxy repositories and the current decision of
//! a file (AD-38; story 1.2).

use super::*;
use crate::kinds::render_job;
use registry_types::RepoKind;

fn seen(version: &str, filename: &str, sha: Option<&str>) -> ObservedFile {
    ObservedFile {
        version: version.to_owned(),
        filename: filename.to_owned(),
        url: format!("http://upstream.invalid/{filename}"),
        upstream_sha256: sha.map(str::to_owned),
    }
}

/// A proxy repository has no `observed_from` until its first observation;
/// observations upsert by file, keep files no longer listed, and commit
/// their outbox with them.
pub async fn upstream_observations<S: Store>(s: &S) {
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let mut r = repo(&o, "proxy");
    r.kind = RepoKind::Proxy;
    r.observed_from = None;
    s.insert_repository(&r, Outbox::new(), T0).await.unwrap();
    assert_eq!(s.upstream_files(r.id, "pkg").await.unwrap(), vec![]);

    let mut ob = Outbox::new();
    ob.job(render_job(r.id, Some("pkg")));
    s.observe_upstream(
        r.id,
        "pkg",
        &[
            seen("1.0", "pkg-1.0.tar.gz", Some("aa")),
            seen("2.0", "pkg-2.0.tar.gz", None),
        ],
        ob,
        T0,
    )
    .await
    .unwrap();
    assert_eq!(
        s.repository(r.id).await.unwrap().unwrap().observed_from,
        Some(registry_types::time::utc_date(T0)),
        "first observation day"
    );
    assert_eq!(s.queue_depth("index.render").await.unwrap(), 1, "outbox");
    let files = s.upstream_files(r.id, "pkg").await.unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].version, "1.0");
    assert_eq!(files[0].upstream_sha256.as_deref(), Some("aa"));
    assert_eq!((files[0].observed_at, files[0].refreshed_at), (T0, T0));
    assert_eq!(files[1].upstream_sha256, None);

    // A later observation refreshes what is listed and keeps the rest.
    s.observe_upstream(
        r.id,
        "pkg",
        &[seen("2.0", "pkg-2.0.tar.gz", Some("bb"))],
        Outbox::new(),
        T0 + 86_400_000,
    )
    .await
    .unwrap();
    let f2 = s
        .upstream_file(r.id, "pkg", "2.0", "pkg-2.0.tar.gz")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f2.upstream_sha256.as_deref(), Some("bb"));
    assert_eq!((f2.observed_at, f2.refreshed_at), (T0, T0 + 86_400_000));
    assert_eq!(s.upstream_files(r.id, "pkg").await.unwrap().len(), 2);
    assert_eq!(
        s.repository(r.id).await.unwrap().unwrap().observed_from,
        Some(registry_types::time::utc_date(T0)),
        "observed_from never moves"
    );
    assert_eq!(
        s.upstream_file(r.id, "pkg", "3.0", "pkg-3.0.tar.gz")
            .await
            .unwrap(),
        None
    );

    for p in ["zeta", "alpha"] {
        s.observe_upstream(
            r.id,
            p,
            &[seen("1", &format!("{p}-1.tar.gz"), None)],
            Outbox::new(),
            T0,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        s.upstream_packages(r.id, None, 10).await.unwrap(),
        ["alpha", "pkg", "zeta"]
    );
    assert_eq!(
        s.upstream_packages(r.id, Some("alpha"), 1).await.unwrap(),
        ["pkg"]
    );
}

/// The current decision of a file is its claim holder, else its latest
/// rejected decision.
pub async fn current_decision_of_a_file<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "files").await;
    let file = "pkg-1.0.tar.gz";
    assert_eq!(
        s.current_decision_for_file(r.id, "pkg", "1.0", file)
            .await
            .unwrap(),
        None
    );
    let w = stage_write(&r, "pkg", "1.0", digest(11));
    let StageOutcome::Created(d) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("staged");
    };
    let got = s
        .current_decision_for_file(r.id, "pkg", "1.0", file)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.id, d.id);
    s.transition(
        &[step(
            &d,
            DecisionState::Staged,
            DecisionState::Rejected,
            MembershipOp::None,
        )],
        Outbox::new(),
        T0 + 1,
    )
    .await
    .unwrap();
    let got = s
        .current_decision_for_file(r.id, "pkg", "1.0", file)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.state, DecisionState::Rejected);
    // A new claim on the released file wins over the rejected one.
    let w2 = stage_write(&r, "pkg", "1.0", digest(12));
    let StageOutcome::Created(d2) = s.stage(&w2, Outbox::new(), T0 + 2).await.unwrap() else {
        panic!("staged again");
    };
    let got = s
        .current_decision_for_file(r.id, "pkg", "1.0", file)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.id, d2.id);
}

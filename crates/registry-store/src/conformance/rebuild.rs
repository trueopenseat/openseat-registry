//! E06 story 6.7: what the planner reads and writes to replace a built
//! binary: the plans a built key brings, what holds a binary, and the
//! refusals told once.

use super::{Dedupe, T0, digest, enqueue, lease_query, new_job, org_and_repo, publish_file, step};
use crate::model::*;
use crate::repo::{Store, StoreError};
use registry_types::DecisionState;
use registry_types::event::{BINARY_SUPERSEDE_REFUSED, BINARY_SUPERSEDED, subject};
use registry_types::id::DecisionId;
use serde_json::json;

const JOB: &str = "build:made";

/// The built key `build:<package>` of `package` 1.0 (source digest `n`),
/// whose binary is `n + 1`, built with `deps`; written with `plans`, under
/// the job's own fencing token plus `off`.
async fn built<S: Store>(
    s: &S,
    package: &str,
    n: u8,
    deps: &[u8],
    plans: Outbox,
    off: i64,
) -> Result<BuildKey, StoreError> {
    let cache_key = format!("build:{package}");
    let job = new_job("build", &cache_key, 60, Dedupe::RearmOnDead);
    enqueue(s, vec![job], T0).await;
    let leased = s.lease_jobs(&lease_query(&["build"], &[], 1), T0).await;
    let job = leased.unwrap().remove(0);
    let deps: Vec<_> = deps
        .iter()
        .map(|d| json!({ "digest": digest(*d).to_string() }))
        .collect();
    let key = BuildKey {
        cache_key,
        source_digest: digest(n),
        package: package.into(),
        version: "1.0".into(),
        target: "ubuntu-24.04-x86_64".into(),
        r_minor: "4.5".into(),
        image_digest: "sha256:aa".into(),
        state: BuildState::Built,
        binary: Some((digest(n + 1), 10)),
        provenance: Some(json!({ "deps": deps })),
        failure: None,
        job_id: Some(job.id),
        created_at: T0,
        updated_at: T0,
    };
    s.record_build_key(&key, job.fencing + off, plans, T0 + 1)
        .await
}

/// A built key and the plans it brings are written together or not at all.
pub async fn a_built_key_commits_its_plans<S: Store>(s: &S) {
    let plans = || {
        let mut ob = Outbox::new();
        ob.job(new_job("build.plan", JOB, 60, Dedupe::Rearm));
        ob
    };
    let queued = async || s.job_by_key("build.plan", JOB).await.unwrap().is_some();
    let late = built(s, "appr", 1, &[], plans(), 1).await;
    assert!(
        matches!(late, Err(StoreError::LeaseLost { .. })),
        "{late:?}"
    );
    assert!(!queued().await, "a lost lease writes neither");
    assert!(s.build_key("build:appr").await.unwrap().is_none());
    built(s, "appx", 3, &[], plans(), 0).await.unwrap();
    assert!(queued().await);
}

/// What holds a binary, asked by its key, and the sources of the binaries a
/// dependency holds, a page at a time: of the repository asked for only.
pub async fn what_holds_a_binary<S: Store>(s: &S) {
    let (_, r) = org_and_repo(s, "holders").await;
    let (_, other) = org_and_repo(s, "holders-too").await;
    let (a, b) = (240, 241);
    let mut of = Vec::new();
    for (package, n) in [("depa", a), ("depb", b)] {
        for repo in [&r, &other] {
            let file = format!("{}/{package}", repo.name);
            of.push(publish_file(s, repo, package, "1.0", Some(&file), digest(n)).await);
        }
    }
    let mut sources = Vec::new();
    for (i, package) in ["one", "two", "three", "four", "five"].iter().enumerate() {
        let n = 10 + 2 * u8::try_from(i).unwrap();
        // `five` is built with the other one alone.
        let deps: &[u8] = if *package == "five" { &[b] } else { &[a, b] };
        built(s, package, n, deps, Outbox::new(), 0).await.unwrap();
        for repo in [&r, &other] {
            // An artifact is one (digest, file name): each repository has its
            // own names here.
            let file = format!("{}/{package}", repo.name);
            let source = publish_file(s, repo, package, "1.0", Some(&file), digest(n)).await;
            let file = format!("ubuntu-24.04-x86_64/4.5/{file}");
            super::supersede::publish_built(s, repo, &source, &file, digest(n + 1)).await;
            if repo.id == r.id && *package != "five" {
                sources.push((*package, source.id));
            }
        }
    }
    // In the order of the keys, `build:<package>` here.
    sources.sort_by_key(|(package, _)| *package);
    let sources: Vec<DecisionId> = sources.into_iter().map(|(_, id)| id).collect();
    let page = async |after: &str, limit| {
        s.sources_built_with(r.id, digest(a), after, limit)
            .await
            .unwrap()
    };
    assert_eq!(page("", 10).await, (sources.clone(), None));
    let (first, next) = page("", 3).await;
    assert_eq!(first, sources[..3]);
    let next = next.expect("one is left");
    assert_eq!(page(&next, 3).await, (sources[3..].to_vec(), None));
    // One that ends with the last source is the last.
    assert_eq!(page("", 4).await, (sources.clone(), None));
    assert_eq!(page("build:zzz", 3).await, (vec![], None));

    let missing = async |repo: &Repository, key: &str| s.build_missing(repo.id, key).await.unwrap();
    assert!(missing(&r, "build:one").await.is_empty());
    let holders = async |repo: &Repository| s.build_holders(repo.id, "build:one").await.unwrap();
    assert!(holders(&r).await.is_empty(), "both are published");
    for (d, holds) in [
        (&of[2], vec![digest(b)]),
        (&of[0], vec![digest(a), digest(b)]),
    ] {
        let close = MembershipOp::Close { event: 0 };
        let hold = step(
            d,
            DecisionState::Published,
            DecisionState::Quarantined,
            close,
        );
        s.transition(
            &[hold],
            super::outbox(vec![super::event("m", d.id)]),
            T0 + 3,
        )
        .await
        .unwrap();
        assert_eq!(holders(&r).await, holds);
        assert_eq!(missing(&r, "build:one").await, holds, "not published");
    }
    assert!(
        holders(&other).await.is_empty(),
        "each repository has its own"
    );
    assert!(missing(&other, "build:one").await.is_empty());
    // One the repository never had, and one whose decision, though it says
    // `published`, is not current.
    let gone = super::supersede::replaced(s, &other, 200).await;
    built(s, "six", 30, &[a, 250, gone], Outbox::new(), 0)
        .await
        .unwrap();
    let of = |keys: &[&str]| -> Vec<String> { keys.iter().map(|k| (*k).to_owned()).collect() };
    let not = async |repo: &Repository, keys: &[&str]| {
        let mut got = s.unpublishable(repo.id, &of(keys)).await.unwrap();
        got.sort();
        got
    };
    let asked = ["build:one", "build:five", "build:six", "build:none"];
    assert_eq!(not(&other, &asked).await, ["build:six"]);
    // Both dependencies are quarantined in the first repository.
    let all = ["build:five", "build:one", "build:six"];
    assert_eq!(not(&r, &asked).await, all);
    assert!(not(&r, &[]).await.is_empty());
    let mut absent = vec![digest(gone), digest(250)];
    absent.sort_by_key(ToString::to_string);
    assert_eq!(missing(&other, "build:six").await, absent);
    assert!(missing(&other, "build:none").await.is_empty());
}

/// The report of refused rebuilds: those whose binary has its name still, also
/// by a decision that was made for the same bytes since.
pub async fn refusals_are_read_while_they_stand<S: Store>(s: &S) {
    let (org, r) = org_and_repo(s, "standing").await;
    let (_, source) = org_and_repo(s, "standing-too").await;
    let file = |p: &str| format!("ubuntu-24.04-x86_64/4.5/{p}_1.0.tar.gz");
    let mut all = Vec::new();
    for (package, n) in [("kept", 120), ("gone", 130), ("also", 140)] {
        let repo = if package == "also" { &source } else { &r };
        let name = format!("{package}_1.0.tar.gz");
        let src = publish_file(s, repo, package, "1.0", Some(&name), digest(n)).await;
        let built =
            super::supersede::publish_built(s, repo, &src, &file(package), digest(n + 1)).await;
        let mut e = NewEvent::new(
            BINARY_SUPERSEDE_REFUSED,
            &registry_types::Principal::system(),
            subject::DECISION,
            built.id,
            json!({ "served_digest": digest(n + 1).to_string(), "new_key": package }),
        )
        .repo(org.id, repo.id)
        .digest(digest(n + 2))
        .package(package);
        e.reason = Some("policy.malicious".into());
        let mut ob = Outbox::new();
        ob.build(BuildWrite::Refused(Box::new(e)));
        s.write_outbox(ob, T0 + i64::from(n)).await.unwrap();
        all.push(built);
    }
    let read = async || {
        let rows = s.refused_rebuilds().await.unwrap();
        rows.into_iter()
            .map(|x| (x.repo, x.decision, x.payload["new_key"].clone(), x.reason))
            .collect::<Vec<_>>()
    };
    let is = |d: &Decision, key: &str| (d.repo_id, d.id, json!(key), "policy.malicious".to_owned());
    let three = [
        is(&all[0], "kept"),
        is(&all[1], "gone"),
        is(&all[2], "also"),
    ];
    assert_eq!(read().await, three);
    super::supersede::supersede_by(s, &r, &all[1], digest(133)).await;
    let close = MembershipOp::Close { event: 0 };
    let (from, to) = (DecisionState::Published, DecisionState::Quarantined);
    let q = step(&all[2], from, to, close);
    s.transition(
        &[q],
        super::outbox(vec![super::event("m", all[2].id)]),
        T0 + 200,
    )
    .await
    .unwrap();
    assert_eq!(read().await, three[..1], "replaced, and quarantined itself");
}

/// Ruling F786: the same refusal at every plan is one event; another reason,
/// another binary served, another repository and a refusal after a success are
/// each their own.
pub async fn a_refusal_is_told_once<S: Store + Send + Sync>(s: &S) {
    let (org, r) = org_and_repo(s, "refusals").await;
    let (_, second) = org_and_repo(s, "refusals-too").await;
    let event = |repo: &Repository, ty: &str, new: u8, code: &str, served: u8| {
        let mut e = NewEvent::new(
            ty,
            &registry_types::Principal::system(),
            subject::DECISION,
            "d",
            json!({ "served_digest": digest(served).to_string() }),
        )
        .repo(org.id, repo.id)
        .digest(digest(new))
        .package("appr");
        e.reason = Some(code.to_owned());
        e
    };
    let refuse = async |repo: &Repository, new: u8, code: &str, served: u8| {
        let mut ob = Outbox::new();
        let e = event(repo, BINARY_SUPERSEDE_REFUSED, new, code, served);
        // Twice in one plan is once too.
        ob.build(BuildWrite::Refused(Box::new(e.clone())));
        ob.build(BuildWrite::Refused(Box::new(e)));
        s.write_outbox(ob, T0).await.unwrap();
    };
    let told = async || {
        let all = s.events_after(0, 1000, None, Some(BINARY_SUPERSEDE_REFUSED));
        all.await.unwrap().len()
    };
    let (review, denied) = ("artifact.awaiting_review", "policy.denied_finding");
    for _ in 0..3 {
        refuse(&r, 1, review, 9).await;
    }
    assert_eq!(told().await, 1);
    refuse(&r, 1, denied, 9).await;
    assert_eq!(told().await, 2, "another reason");
    refuse(&r, 1, denied, 8).await;
    assert_eq!(told().await, 3, "another binary is served");
    refuse(&second, 1, denied, 8).await;
    refuse(&second, 1, denied, 8).await;
    assert_eq!(told().await, 4, "another repository");
    refuse(&r, 1, denied, 8).await;
    refuse(&r, 2, denied, 8).await;
    assert_eq!(told().await, 5, "another rebuild");
    // It was let in, was replaced, and is refused when it comes back.
    let mut ob = Outbox::new();
    ob.event(event(&r, BINARY_SUPERSEDED, 1, "x", 8));
    s.write_outbox(ob, T0).await.unwrap();
    refuse(&r, 1, denied, 8).await;
    refuse(&r, 1, denied, 8).await;
    assert_eq!(told().await, 6);
    // Two plans at once.
    for round in 0..10 {
        let before = told().await;
        let n = 20 + round;
        tokio::join!(refuse(&r, n, review, 9), refuse(&r, n, review, 9));
        assert_eq!(told().await, before + 1, "round {round}");
    }
    // Its place among the events is its own: the caller's keep theirs.
    let mut ob = Outbox::new();
    ob.build(BuildWrite::Refused(Box::new(event(
        &r,
        BINARY_SUPERSEDE_REFUSED,
        99,
        review,
        9,
    ))));
    ob.event(super::event("fixture", DecisionId::new()));
    let seq = s.last_seq().await.unwrap();
    s.write_outbox(ob, T0).await.unwrap();
    let got = s.events_after(seq, 10, None, None).await.unwrap();
    let types: Vec<&str> = got.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(types, ["fixture", BINARY_SUPERSEDE_REFUSED]);
}

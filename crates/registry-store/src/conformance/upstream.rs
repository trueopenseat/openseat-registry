//! Upstream observations of proxy repositories and the current decision of
//! a file (AD-38; story 1.2).

use super::*;
use crate::kinds::render_job;
use registry_types::RepoKind;
use registry_types::id::RowId;

fn seen(version: &str, filename: &str, sha: Option<&str>) -> ObservedFile {
    ObservedFile {
        version: version.to_owned(),
        filename: filename.to_owned(),
        url: format!("http://upstream.invalid/{filename}"),
        upstream_sha256: sha.map(str::to_owned),
        meta: serde_json::Value::Null,
        announced: UpstreamMeta::default(),
    }
}

/// A proxy repository has no `observed_from` until its first observation;
/// observations upsert by file, drop files no longer listed, record the
/// package's check time found or not, and commit their outbox with them.
pub async fn upstream_observations<S: Store>(s: &S) {
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let mut r = repo(&o, "proxy");
    r.kind = RepoKind::Proxy;
    r.observed_from = None;
    s.insert_repository(&r, Outbox::new(), T0).await.unwrap();
    assert_eq!(s.upstream_files(r.id, "pkg").await.unwrap(), vec![]);
    assert_eq!(s.upstream_checked_at(r.id, "pkg").await.unwrap(), None);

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
    assert_eq!(s.upstream_checked_at(r.id, "pkg").await.unwrap(), Some(T0));

    // A later observation refreshes what is listed and drops the rest.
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
    assert_eq!(
        f2.announced,
        UpstreamMeta::default(),
        "an upstream that says nothing more"
    );

    // What the upstream says besides the digest is kept, and refreshed
    // with it (migration 0015; story 7.1 review F4, F20, F28).
    let mut said = seen("2.0", "pkg-2.0.tar.gz", Some("bb"));
    said.announced = UpstreamMeta {
        size: Some(4096),
        yanked: Some("broken build".to_owned()),
        upload_time: Some(T0 - 1000),
        prerelease: true,
        facts_extra: [("requires_python".to_owned(), ">=3.9".to_owned())].into(),
    };
    s.observe_upstream(r.id, "pkg", &[said.clone()], Outbox::new(), T0 + 86_400_000)
        .await
        .unwrap();
    let got = s
        .upstream_file(r.id, "pkg", "2.0", "pkg-2.0.tar.gz")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.announced, said.announced);
    said.announced = UpstreamMeta {
        yanked: Some(String::new()),
        ..UpstreamMeta::default()
    };
    s.observe_upstream(r.id, "pkg", &[said.clone()], Outbox::new(), T0 + 86_400_000)
        .await
        .unwrap();
    let got = s.upstream_files(r.id, "pkg").await.unwrap();
    assert_eq!(
        got[0].announced, said.announced,
        "yanked with no reason; the rest cleared"
    );
    assert_eq!(s.upstream_files(r.id, "pkg").await.unwrap().len(), 1);
    assert_eq!(
        s.upstream_file(r.id, "pkg", "1.0", "pkg-1.0.tar.gz")
            .await
            .unwrap(),
        None,
        "no longer listed upstream"
    );
    assert_eq!(
        s.upstream_checked_at(r.id, "pkg").await.unwrap(),
        Some(T0 + 86_400_000)
    );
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

    // A package the upstream does not have is checked all the same.
    s.observe_upstream(r.id, "ghost", &[], Outbox::new(), T0 + 5)
        .await
        .unwrap();
    assert_eq!(
        s.upstream_checked_at(r.id, "ghost").await.unwrap(),
        Some(T0 + 5)
    );
    assert_eq!(s.upstream_files(r.id, "ghost").await.unwrap(), vec![]);
    // And one it stopped having loses its files.
    s.observe_upstream(r.id, "zeta", &[], Outbox::new(), T0 + 6)
        .await
        .unwrap();
    assert_eq!(s.upstream_files(r.id, "zeta").await.unwrap(), vec![]);
    assert_eq!(
        s.upstream_packages(r.id, None, 10).await.unwrap(),
        ["alpha", "pkg"]
    );

    // A new upstream: everything observed is forgotten, with the outbox.
    let mut ob = Outbox::new();
    ob.job(render_job(r.id, None));
    s.forget_upstream(r.id, ob, T0 + 7).await.unwrap();
    assert_eq!(
        s.upstream_packages(r.id, None, 10).await.unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(s.upstream_checked_at(r.id, "pkg").await.unwrap(), None);
    assert_eq!(s.upstream_checked_at(r.id, "ghost").await.unwrap(), None);
    assert_eq!(s.queue_depth("index.render").await.unwrap(), 2, "outbox");
}

/// A background seed: inserted unplanned with its planning job, planned
/// once with one job per package, and summed as its packages finish; a
/// package whose job is dead counts as failed.
pub async fn seeds<S: Store>(s: &S) {
    use crate::kinds::{seed_job, seed_package_job};
    use registry_types::id::RowId;
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let mut r = repo(&o, "proxy");
    r.kind = RepoKind::Proxy;
    s.insert_repository(&r, Outbox::new(), T0).await.unwrap();
    let id = RowId::new();
    let seed = Seed {
        id,
        created_at: T0,
        updated_at: T0,
        repo_id: r.id,
        request: serde_json::json!({ "top": 3 }),
        planned: false,
        total: 0,
    };
    let mut ob = Outbox::new();
    ob.job(seed_job(r.id, id));
    s.insert_seed(&seed, ob, T0).await.unwrap();
    assert_eq!(s.seed(id).await.unwrap(), Some(seed.clone()));
    assert_eq!(s.seed(RowId::new()).await.unwrap(), None);
    assert_eq!(s.queue_depth("proxy.seed").await.unwrap(), 1);
    assert_eq!(s.seed_progress(id).await.unwrap(), SeedProgress::default());

    let items: Vec<SeedItem> = ["a", "b==2", "c"]
        .iter()
        .enumerate()
        .map(|(i, label)| {
            let idx = i64::try_from(i).unwrap();
            let (package, version) = match label.split_once("==") {
                Some((p, v)) => (p.to_owned(), Some(v.to_owned())),
                None => ((*label).to_owned(), None),
            };
            SeedItem {
                idx,
                label: (*label).to_owned(),
                package,
                version,
                job_key: seed_package_job(r.id, id, idx).idempotency_key,
            }
        })
        .collect();
    let mut ob = Outbox::new();
    for i in &items {
        ob.job(seed_package_job(r.id, id, i.idx));
    }
    assert!(s.plan_seed(id, &items, ob.clone(), T0 + 1).await.unwrap());
    assert!(
        !s.plan_seed(id, &items, ob, T0 + 2).await.unwrap(),
        "planned once"
    );
    let planned = s.seed(id).await.unwrap().unwrap();
    assert!(planned.planned);
    assert_eq!(planned.total, 3);
    assert_eq!(s.queue_depth("proxy.seed_package").await.unwrap(), 3);
    assert_eq!(s.seed_item(id, 1).await.unwrap(), Some(items[1].clone()));
    assert_eq!(s.seed_item(id, 3).await.unwrap(), None);

    let mut ob = Outbox::new();
    ob.job(crate::kinds::fetch_job(
        r.id,
        "a",
        "1",
        "a-1.tar.gz",
        50,
        "seed",
    ));
    let a = SeedOutcome {
        enqueued: 1,
        already_known: 2,
        unknown: false,
    };
    s.finish_seed_item(id, 0, a, ob, T0 + 3).await.unwrap();
    assert_eq!(s.queue_depth("proxy.fetch").await.unwrap(), 1, "outbox");
    // Idempotent: a retried package overwrites its outcome.
    s.finish_seed_item(id, 0, a, Outbox::new(), T0 + 4)
        .await
        .unwrap();
    let unknown = SeedOutcome {
        unknown: true,
        ..SeedOutcome::default()
    };
    s.finish_seed_item(id, 1, unknown, Outbox::new(), T0 + 5)
        .await
        .unwrap();
    // Package c's job goes dead.
    let query = LeaseQuery {
        kinds: vec!["proxy.seed_package".into()],
        capabilities: vec![],
        max: 32,
        holder: "w".into(),
        ttl: 60_000,
        pools: None,
        cap: None,
    };
    let leased = s.lease_jobs(&query, T0 + 6).await.unwrap();
    let c = leased
        .iter()
        .find(|j| j.idempotency_key == items[2].job_key)
        .unwrap();
    let mut c = c.clone();
    for n in 0..3 {
        s.fail_job(c.id, c.fencing, "boom", 0, T0 + 7 + n)
            .await
            .unwrap();
        if let Some(again) = s
            .lease_jobs(&query, T0 + 8 + n)
            .await
            .unwrap()
            .into_iter()
            .find(|j| j.id == c.id)
        {
            c = again;
        }
    }
    assert_eq!(
        s.job(c.id).await.unwrap().unwrap().state,
        registry_types::JobState::Dead
    );
    assert_eq!(
        s.seed_progress(id).await.unwrap(),
        SeedProgress {
            processed: 3,
            enqueued: 1,
            already_known: 2,
            unknown: vec!["b==2".into()],
            failed: vec!["c".into()],
        }
    );
    assert_eq!(s.seed(id).await.unwrap().unwrap().updated_at, T0 + 5);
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
    let decided = async || s.decided_packages(r.id).await.unwrap();
    assert!(decided().await.is_empty());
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
    assert_eq!(decided().await, ["pkg"], "whatever the decision");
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
    assert_eq!(decided().await, ["pkg"], "each once");
    let (_, other) = org_and_repo(s, "undecided").await;
    assert!(s.decided_packages(other.id).await.unwrap().is_empty());
    // The package's decisions, refused ones among them, page by page.
    let third = stage_write(&r, "another", "1.0", digest(13));
    s.stage(&third, Outbox::new(), T0 + 3).await.unwrap();
    let page = async |package, state, after, limit| {
        let got = s.list_decisions(r.id, package, state, after, limit).await;
        got.unwrap().iter().map(|d| d.id).collect::<Vec<_>>()
    };
    let mut both = [d.id, d2.id];
    both.sort_by_key(ToString::to_string);
    let pkg = Some("pkg");
    assert_eq!(page(pkg, None, None, 10).await, both);
    assert_eq!(page(pkg, None, None, 1).await, both[..1]);
    assert_eq!(page(pkg, None, Some(both[0]), 10).await, both[1..]);
    let refused = Some(DecisionState::Rejected);
    assert_eq!(page(pkg, refused, None, 10).await, [d.id]);
    assert_eq!(page(None, None, None, 10).await.len(), 3);
}

/// Story 5.1: an observation keeps what the upstream index said about the
/// file (`meta`), a whole repository's observations read in one call, the
/// packages' parts of aggregate docs are listed apart from served docs,
/// and a decision that is not derived has no source state.
pub async fn upstream_meta_parts_and_sources<S: Store>(s: &S) {
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let mut r = repo(&o, "cran-proxy");
    r.kind = RepoKind::Proxy;
    s.insert_repository(&r, Outbox::new(), T0).await.unwrap();
    let meta = serde_json::json!({ "Imports": "R6, glue (>= 1.0)", "MD5sum": "ab" });
    let mut f = seen("1.0.0", "praise_1.0.0.tar.gz", None);
    f.meta = meta.clone();
    s.observe_upstream(r.id, "praise", &[f], Outbox::new(), T0)
        .await
        .unwrap();
    s.observe_upstream(
        r.id,
        "Rcpp",
        &[seen("1.0.12", "Rcpp_1.0.12.tar.gz", None)],
        Outbox::new(),
        T0,
    )
    .await
    .unwrap();
    let all = s.all_upstream_files(r.id).await.unwrap();
    assert_eq!(all.len(), 2);
    let praise = all.iter().find(|f| f.package == "praise").unwrap();
    assert_eq!(praise.meta, meta, "meta round-trips");
    let rcpp = all.iter().find(|f| f.package == "Rcpp").unwrap();
    assert_eq!(rcpp.meta, serde_json::Value::Null, "no meta reads as null");
    // An index sync reads what is known a group of packages at a time, and
    // makes the groups by what they weigh.
    let names = |n: &[&str]| -> Vec<String> { n.iter().map(|n| (*n).to_owned()).collect() };
    let some = s
        .upstream_files_among(r.id, &names(&["praise", "absent"]))
        .await
        .unwrap();
    assert_eq!(some, std::slice::from_ref(praise));
    let both = s
        .upstream_files_among(r.id, &names(&["praise", "Rcpp"]))
        .await
        .unwrap();
    assert_eq!(both.len(), 2);
    let mut weights = s.upstream_weights(r.id).await.unwrap();
    weights.sort();
    let text = meta.to_string().len() as u64;
    assert_eq!(
        weights,
        [
            ("Rcpp".to_owned(), 1024),
            ("praise".to_owned(), 1024 + text)
        ]
    );
    for (package, weight) in [("Rcpp", 1024), ("praise", 1024 + text), ("absent", 0)] {
        assert_eq!(s.upstream_weight(r.id, package).await.unwrap(), weight);
    }

    let doc = |key: &str, variant: &str, d: Digest| IndexDoc {
        id: RowId::new(),
        repo_id: r.id,
        doc_key: key.to_owned(),
        variant: variant.to_owned(),
        digest: d,
        media_type: "text/plain".to_owned(),
        rendered_seq: 1,
        script_digest: None,
        updated_at: T0,
    };
    let blob = |d: Digest| Blob {
        digest: d,
        size: 2,
        created_at: T0,
    };
    for (key, variant, n) in [
        ("src/contrib/PACKAGES", "default", 40),
        ("src/contrib/PACKAGES", "part:praise", 41),
        ("src/contrib/PACKAGES", "part:Rcpp", 42),
        ("bin/linux/t/4.5/src/contrib/PACKAGES", "part:praise", 43),
        ("src/contrib/Archive/praise/", "default", 44),
        // Story 9.1: alias docs are neither parts nor another package's.
        ("package/u/t1", "@alias:praise", 46),
        ("package/u/t0", "@alias:praise", 47),
        ("package/u/t2", "@alias:Rcpp", 48),
    ] {
        s.put_index_doc(&doc(key, variant, digest(n)), &blob(digest(n)))
            .await
            .unwrap();
    }
    let parts = s.index_doc_parts(r.id).await.unwrap();
    let mut got: Vec<(String, String)> = parts
        .iter()
        .map(|d| (d.doc_key.clone(), d.variant.clone()))
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            (
                "bin/linux/t/4.5/src/contrib/PACKAGES".to_owned(),
                "part:praise".to_owned()
            ),
            ("src/contrib/PACKAGES".to_owned(), "part:Rcpp".to_owned()),
            ("src/contrib/PACKAGES".to_owned(), "part:praise".to_owned()),
        ]
    );
    let mine: Vec<String> = s
        .package_parts(r.id, "praise")
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.doc_key)
        .collect();
    assert_eq!(
        mine,
        [
            "bin/linux/t/4.5/src/contrib/PACKAGES",
            "src/contrib/PACKAGES"
        ],
        "one package's parts only"
    );
    let theirs = repo(&o, "another");
    s.insert_repository(&theirs, Outbox::new(), T0)
        .await
        .unwrap();
    let mut d = doc("package/u/t1", "@alias:praise", digest(46));
    d.repo_id = theirs.id;
    s.put_index_doc(&d, &blob(digest(46))).await.unwrap();
    let mut everywhere: Vec<_> = s
        .index_doc_everywhere("package/u/t1", "@alias:praise")
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.repo_id)
        .collect();
    everywhere.sort();
    let mut both = vec![r.id, theirs.id];
    both.sort();
    assert_eq!(everywhere, both, "each repository's");
    let aliases: Vec<String> = s
        .index_docs_of_variant(r.id, "@alias:praise")
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.doc_key)
        .collect();
    assert_eq!(
        aliases,
        ["package/u/t0", "package/u/t1"],
        "one variant, by key"
    );

    let (_, h) = org_and_repo(s, "hosted-r").await;
    let w = stage_write(&h, "pkg", "1.0", digest(45));
    let StageOutcome::Created(d) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("staged");
    };
    assert_eq!(s.derived_source_state(d.id).await.unwrap(), None);
    // Story 9.1 (code review F150): what the repository claims, by purl.
    assert_eq!(
        s.claimed_purls(h.id).await.unwrap(),
        [("pkg".to_owned(), "pkg:generic/pkg@1.0".to_owned())]
    );
    assert!(s.claimed_purls(r.id).await.unwrap().is_empty());
}

/// Story 5.3: a historical import's seed and row are written together;
/// the latest import on or before a date is found; its versions are kept
/// once each; and a binary demand counts once per key a day, its event
/// written only then.
pub async fn imports_and_binary_demand<S: Store>(s: &S) {
    let o = org("acme");
    s.insert_org(&o, Outbox::new(), T0).await.unwrap();
    let mut r = repo(&o, "cran-proxy");
    r.kind = RepoKind::Proxy;
    s.insert_repository(&r, Outbox::new(), T0).await.unwrap();
    let mut imports = Vec::new();
    for (i, date) in ["2030-03-01", "2030-03-10", "2030-03-10"]
        .iter()
        .enumerate()
    {
        let seed = Seed {
            id: RowId::new(),
            created_at: T0,
            updated_at: T0,
            repo_id: r.id,
            request: serde_json::json!({ "packages": [], "as_of": date }),
            planned: false,
            total: 0,
        };
        let at = T0 + i64::try_from(i).unwrap();
        let imp = SnapshotImport {
            id: RowId::new(),
            repo_id: r.id,
            date: (*date).to_owned(),
            seed_id: seed.id,
            view_key: None,
            created_at: at,
            updated_at: at,
        };
        let mut ob = Outbox::new();
        ob.event(event("snapshot.import_started", imp.id).repo(o.id, r.id));
        s.insert_import_seed(&seed, &imp, ob, at).await.unwrap();
        assert_eq!(s.seed(seed.id).await.unwrap(), Some(seed.clone()));
        assert_eq!(
            s.snapshot_import_of_seed(seed.id).await.unwrap(),
            Some(imp.clone())
        );
        imports.push(imp);
    }
    assert_eq!(
        s.snapshot_import(imports[0].id).await.unwrap(),
        Some(imports[0].clone())
    );
    assert_eq!(
        s.snapshot_import_at(r.id, "2030-02-28").await.unwrap(),
        None
    );
    assert_eq!(
        s.snapshot_import_at(r.id, "2030-03-09").await.unwrap(),
        Some(imports[0].clone())
    );
    // Two imports of one date: the newer wins.
    assert_eq!(
        s.snapshot_import_at(r.id, "2030-04-01").await.unwrap(),
        Some(imports[2].clone())
    );
    let other = repo(&o, "other");
    s.insert_repository(&other, Outbox::new(), T0)
        .await
        .unwrap();
    assert_eq!(
        s.snapshot_import_at(other.id, "2030-04-01").await.unwrap(),
        None
    );

    let pairs = |v: &[(&str, &str)]| -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    };
    let id = imports[0].id;
    s.add_import_versions(id, &pairs(&[("xml2", "1.3.6"), ("Rcpp", "1.0.12")]))
        .await
        .unwrap();
    s.add_import_versions(id, &pairs(&[("xml2", "1.3.6")]))
        .await
        .unwrap();
    s.add_import_versions(id, &[]).await.unwrap();
    assert_eq!(
        s.import_versions(id).await.unwrap(),
        pairs(&[("Rcpp", "1.0.12"), ("xml2", "1.3.6")])
    );
    assert_eq!(
        s.imports_with_package(r.id, "xml2").await.unwrap(),
        vec![id]
    );
    assert!(
        s.imports_with_package(r.id, "cli")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        s.imports_with_package(other.id, "xml2")
            .await
            .unwrap()
            .is_empty()
    );
    // Review F15: of two imports of one date, only the newer re-renders.
    for (imp, pkg) in [(&imports[1], "xml2"), (&imports[2], "xml2")] {
        s.add_import_versions(imp.id, &pairs(&[(pkg, "1.3.6")]))
            .await
            .unwrap();
    }
    assert_eq!(s.imports_with_package(r.id, "xml2").await.unwrap(), {
        let mut v = vec![id, imports[2].id];
        v.sort();
        v
    });

    // Review F7: the newest seq's key wins whatever order renders end in,
    // and the losing generation's view docs are deleted.
    let view_doc = |key: &str| ViewDoc {
        id: RowId::new(),
        repo_id: r.id,
        view_key: key.to_owned(),
        doc_key: "src/contrib/PACKAGES".to_owned(),
        variant: "default".to_owned(),
        digest: digest(9),
        media_type: "text/plain".to_owned(),
        created_at: T0,
        last_used_at: T0,
    };
    let blob = Blob {
        digest: digest(9),
        size: 2,
        created_at: T0,
    };
    let has = |key: &'static str| async move {
        s.view_doc(r.id, key, "src/contrib/PACKAGES", "default")
            .await
            .unwrap()
            .is_some()
    };
    for key in ["i:key:5", "i:key:3", "i:key:7"] {
        s.put_view_doc(&view_doc(key), &blob).await.unwrap();
    }
    let at = |seq, order| crate::model::Render { seq, order };
    assert!(
        s.set_import_view_key(id, "i:key:5", at(5, 0), T0 + 9)
            .await
            .unwrap()
    );
    let got = s.snapshot_import(id).await.unwrap().unwrap();
    assert_eq!(got.view_key.as_deref(), Some("i:key:5"));
    assert_eq!(got.updated_at, T0 + 9);
    // A slower render of an older seq loses, and its docs go.
    assert!(
        !s.set_import_view_key(id, "i:key:3", at(3, 0), T0 + 10)
            .await
            .unwrap()
    );
    assert_eq!(
        s.snapshot_import(id)
            .await
            .unwrap()
            .unwrap()
            .view_key
            .as_deref(),
        Some("i:key:5")
    );
    assert!(!has("i:key:3").await);
    assert!(has("i:key:5").await);
    // A newer one replaces it, and the replaced docs go.
    assert!(
        s.set_import_view_key(id, "i:key:7", at(7, 0), T0 + 11)
            .await
            .unwrap()
    );
    assert!(!has("i:key:5").await);
    assert!(has("i:key:7").await);
    // The same key again keeps its docs.
    assert!(
        s.set_import_view_key(id, "i:key:7", at(7, 0), T0 + 12)
            .await
            .unwrap()
    );
    assert!(has("i:key:7").await);
    // At one seq the render that began later is kept: its key names its
    // order.
    for key in ["i:x:7.4:t", "i:x:7.5:t"] {
        s.put_view_doc(&view_doc(key), &blob).await.unwrap();
    }
    assert!(
        s.set_import_view_key(id, "i:x:7.5:t", at(7, 5), T0 + 13)
            .await
            .unwrap()
    );
    assert!(
        !s.set_import_view_key(id, "i:x:7.4:t", at(7, 4), T0 + 14)
            .await
            .unwrap()
    );
    assert!(has("i:x:7.5:t").await && !has("i:x:7.4:t").await);
    // The generation in place is never evicted, however long unused.
    s.evict_view_docs(T0 + 1_000_000, 1_000).await.unwrap();
    assert!(has("i:x:7.5:t").await);

    let demand = |day: &str, wanted: &str| BinaryDemand {
        repo_id: r.id,
        package: "xml2".to_owned(),
        version: "1.3.6".to_owned(),
        wanted: wanted.to_owned(),
        day: day.to_owned(),
    };
    let ev = || event("binary.requested", "xml2").repo(o.id, r.id);
    let before = s.last_seq().await.unwrap();
    let w45 = r#"{"r_minor":"4.5","target":"ubuntu-24.04-x86_64"}"#;
    let w44 = r#"{"r_minor":"4.4","target":"ubuntu-24.04-x86_64"}"#;
    let w43 = r#"{"r_minor":"4.3","target":"ubuntu-24.04-x86_64"}"#;
    let cap = 2;
    let rec = |d: BinaryDemand| async move {
        s.record_binary_demand(
            &d,
            {
                let mut ob = Outbox::new();
                ob.event(ev());
                ob
            },
            cap,
            T0,
        )
        .await
        .unwrap()
    };
    assert!(rec(demand("2030-03-11", w45)).await);
    assert!(!rec(demand("2030-03-11", w45)).await);
    assert!(rec(demand("2030-03-11", w44)).await);
    // Review F6: at most `cap` keys a repository a day.
    assert!(!rec(demand("2030-03-11", w43)).await);
    assert!(rec(demand("2030-03-12", w45)).await);
    assert_eq!(s.last_seq().await.unwrap(), before + 3);
    let events = s
        .events_after(before, 10, None, Some("binary.requested"))
        .await
        .unwrap();
    assert_eq!(events.len(), 3);
    // Earlier days' rows are gone once a later day records: the table
    // holds one day (an old key may record again on a new day only).
    assert!(rec(demand("2030-03-12", w43)).await);
    assert!(
        !rec(demand("2030-03-12", w44)).await,
        "cap reached for 03-12"
    );
    assert!(rec(demand("2030-03-13", w44)).await);
    assert_eq!(s.last_seq().await.unwrap(), before + 5);
    // The rows of 2030-03-12 are gone: its key is new again (only a
    // writer with a stale clock could ask).
    assert!(
        rec(demand("2030-03-12", w45)).await,
        "earlier days are pruned"
    );
}

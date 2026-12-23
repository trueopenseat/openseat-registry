//! E06 story 6.4 (migration 0026): import sources and imported binaries.

use super::{T0, digest, event, org_and_repo, publish_file};
use crate::model::*;
use crate::repo::*;
use registry_types::{Principal, PrincipalKind};

fn source(name: &str) -> ImportSource {
    ImportSource {
        name: name.to_owned(),
        kind: "r-universe".to_owned(),
        url: "https://cran.r-universe.dev".to_owned(),
        enabled: false,
        priority: 100,
        terms: None,
        revision: 1,
        created_at: T0,
        updated_at: T0,
    }
}

fn row(repo: registry_types::id::RepoId, filename: &str, src: &str, outcome: &str) -> BinaryImport {
    BinaryImport {
        repo_id: repo,
        filename: filename.to_owned(),
        source: src.to_owned(),
        package: "pkg".to_owned(),
        version: "1.0".to_owned(),
        target: "t".to_owned(),
        r_minor: "4.5".to_owned(),
        url: format!("https://{src}/pkg_1.0.tar.gz"),
        digest: (outcome == "imported").then(|| digest(7)),
        outcome: outcome.to_owned(),
        error: (outcome == "refused").then(|| "md5 differs".to_owned()),
        created_at: T0,
    }
}

/// A source is created once; an update needs the revision it read; the
/// terms check round-trips with who and when; each write commits its
/// event. Import records replace their own source's record of a file and
/// an imported published binary is listed with its source.
pub async fn import_sources_and_binary_imports<S: Store>(s: &S) {
    let before = s.last_seq().await.unwrap();
    let mut a = source("ru");
    s.save_import_source(
        &a,
        None,
        super::outbox(vec![event("import_source.saved", "ru")]),
        T0,
    )
    .await
    .unwrap();
    assert!(matches!(
        s.save_import_source(&a, None, Outbox::new(), T0).await,
        Err(StoreError::Conflict)
    ));
    assert_eq!(s.import_source("ru").await.unwrap(), Some(a.clone()));
    assert_eq!(s.import_source("nope").await.unwrap(), None);
    let by = Principal {
        kind: PrincipalKind::User,
        id: Some("u-1".to_owned()),
        token_id: None,
    };
    let mut b = a.clone();
    b.terms = Some(TermsCheck {
        outcome: "passed".to_owned(),
        reference: "LEGAL-1".to_owned(),
        by: by.clone(),
        at: T0 + 5,
    });
    b.enabled = true;
    b.revision = 2;
    b.updated_at = T0 + 5;
    s.save_import_source(
        &b,
        Some(1),
        super::outbox(vec![event("import_source.saved", "ru")]),
        T0,
    )
    .await
    .unwrap();
    // A writer holding the old revision is refused, writing nothing.
    a.url = "https://elsewhere.example".to_owned();
    a.revision = 2;
    assert!(matches!(
        s.save_import_source(&a, Some(1), super::outbox(vec![event("x", "ru")]), T0)
            .await,
        Err(StoreError::Conflict)
    ));
    let got = s.import_source("ru").await.unwrap().unwrap();
    assert_eq!(got, b);
    assert_eq!(got.terms.unwrap().by, by);
    s.save_import_source(&source("aa"), None, Outbox::new(), T0)
        .await
        .unwrap();
    let names: Vec<String> = s
        .import_sources()
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    assert_eq!(names, ["aa", "ru"]);
    let events = s.events_after(before, 100, None, None).await.unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.event_type == "import_source.saved")
            .count(),
        2
    );
    assert!(!events.iter().any(|e| e.event_type == "x"));

    // Import records: one per (repository, file, source), replaced.
    let (_, r) = org_and_repo(s, "imports").await;
    let (_, other) = org_and_repo(s, "imports-other").await;
    let file = "t/4.5/imported/pkg_1.0.tar.gz";
    s.record_binary_import(&row(r.id, file, "ru", "refused"), Outbox::new(), T0)
        .await
        .unwrap();
    s.record_binary_import(&row(r.id, file, "ppm", "imported"), Outbox::new(), T0)
        .await
        .unwrap();
    s.record_binary_import(&row(other.id, file, "ru", "refused"), Outbox::new(), T0)
        .await
        .unwrap();
    let mine = s.binary_imports(Some(r.id)).await.unwrap();
    assert_eq!(
        mine.iter()
            .map(|i| (i.source.as_str(), i.outcome.as_str()))
            .collect::<Vec<_>>(),
        [("ppm", "imported"), ("ru", "refused")]
    );
    assert_eq!(mine[0].digest, Some(digest(7)));
    assert_eq!(mine[1].error.as_deref(), Some("md5 differs"));
    assert_eq!(s.binary_imports(None).await.unwrap().len(), 3);
    let of_file = s.binary_imports_of_file(other.id, file).await.unwrap();
    assert_eq!(of_file.len(), 1);
    assert_eq!(of_file[0].repo_id, other.id);
    assert!(
        s.binary_imports_of_file(r.id, "t/4.5/imported/x_1.0.tar.gz")
            .await
            .unwrap()
            .is_empty()
    );
    let mut again = row(r.id, file, "ru", "imported");
    again.created_at = T0 + 9;
    s.record_binary_import(&again, Outbox::new(), T0)
        .await
        .unwrap();
    let mine = s.binary_imports(Some(r.id)).await.unwrap();
    assert_eq!(mine.len(), 2);
    assert_eq!(mine[1].outcome, "imported");
    assert_eq!(mine[1].created_at, T0 + 9);

    // A published imported file is a binary of its target, with its source
    // (a non-derived file with no import record is not).
    publish_file(s, &r, "pkg", "1.0", Some(file), digest(7)).await;
    publish_file(s, &r, "pkg", "1.0", Some("t/4.5/pkg_1.0.tar.gz"), digest(8)).await;
    let bins = s.published_binaries("t").await.unwrap();
    assert_eq!(
        bins,
        [PublishedBinary {
            package: "pkg".to_owned(),
            version: "1.0".to_owned(),
            r_minor: "4.5".to_owned(),
            repository: "acme/imports".to_owned(),
            imported_from: Some("ppm".to_owned()),
        }],
        "{bins:#?}"
    );
}

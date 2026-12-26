//! Runs the store conformance suite on SQLite, and on Postgres when
//! `REGISTRY_TEST_POSTGRES_URL` names a database the test may create
//! schemas in (CI sets it; a missing variable skips only the Postgres run,
//! and says so).

use registry_store::{JobRepo, LeaseQuery, SqlStore, StoreError, StoreMeta, StoreTarget};
use std::sync::Arc;

#[path = "support/pg_schema.rs"]
mod pg_schema;

const T0: i64 = 1_800_000_000_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_passes_the_conformance_suite() {
    let dirs = Arc::new(std::sync::Mutex::new(Vec::new()));
    registry_store::conformance::run(|| {
        let dirs = dirs.clone();
        async move {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("registry.db");
            dirs.lock().unwrap().push(dir);
            SqlStore::open(&StoreTarget::Sqlite { path, readers: 4 }, T0)
                .await
                .unwrap()
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_passes_the_conformance_suite() {
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: Postgres conformance skipped");
        return;
    };
    // Each store's schema is dropped when the suite is done with it all.
    let schemas = Arc::new(std::sync::Mutex::new(Vec::new()));
    registry_store::conformance::run(|| {
        let base = base.clone();
        let schemas = schemas.clone();
        async move {
            let (url, schema) = fresh_schema(&base).await;
            schemas.lock().unwrap().push(schema);
            open_postgres(url).await
        }
    })
    .await;
}

#[tokio::test]
async fn sqlite_reopens_without_reapplying_and_refuses_a_newer_schema() {
    let dir = tempfile::tempdir().unwrap();
    let target = StoreTarget::Sqlite {
        path: dir.path().join("registry.db"),
        readers: 2,
    };
    let s = SqlStore::open(&target, T0).await.unwrap();
    assert!(
        matches!(
            SqlStore::open(&target, T0).await,
            Err(StoreError::Unavailable(_))
        ),
        "a second process is kept off the file"
    );
    s.record_fake_migration(99, 1, T0).await.unwrap();
    s.close().await;
    drop(s);
    let s = SqlStore::open(&target, T0 + 1).await.unwrap();
    let applied = s.applied_migrations().await.unwrap();
    assert_eq!(applied[0].applied_at, T0, "0001 is not applied again");
    assert_eq!(
        applied.iter().map(|m| m.number).collect::<Vec<_>>(),
        [
            1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 14, 15, 16, 17, 19, 21, 25, 26, 27, 28, 29, 30, 31,
            99
        ],
        "an additive newer migration is compatible"
    );
    s.record_fake_migration(100, 100, T0).await.unwrap();
    s.close().await;
    drop(s);
    assert_eq!(
        SqlStore::open(&target, T0).await.err(),
        Some(StoreError::SchemaTooNew {
            db: 100,
            binary: 31
        })
    );
}

#[tokio::test]
async fn postgres_reopens_without_reapplying_and_refuses_a_newer_schema() {
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    let (url, _schema) = fresh_schema(&base).await;
    let target = StoreTarget::Postgres {
        url: url.clone(),
        max_connections: 4,
    };
    let s = SqlStore::open(&target, T0).await.unwrap();
    let again = SqlStore::open(&target, T0 + 1).await.unwrap();
    assert_eq!(again.applied_migrations().await.unwrap()[0].applied_at, T0);
    s.record_fake_migration(100, 100, T0).await.unwrap();
    assert_eq!(
        SqlStore::open(&target, T0).await.err(),
        Some(StoreError::SchemaTooNew {
            db: 100,
            binary: 31
        })
    );
}

/// Migrations 1 to 5 of each backend, as a schema-5 binary applied them.
const SQLITE_UP_TO_5: [&str; 5] = [
    include_str!("../migrations/sqlite/0001_core.sql"),
    include_str!("../migrations/sqlite/0002_proxy.sql"),
    include_str!("../migrations/sqlite/0003_upstream_checks_and_seeds.sql"),
    include_str!("../migrations/sqlite/0004_virtual_snapshots.sql"),
    include_str!("../migrations/sqlite/0005_virtual_config_history.sql"),
];
const POSTGRES_UP_TO_5: [&str; 5] = [
    include_str!("../migrations/postgres/0001_core.sql"),
    include_str!("../migrations/postgres/0002_proxy.sql"),
    include_str!("../migrations/postgres/0003_upstream_checks_and_seeds.sql"),
    include_str!("../migrations/postgres/0004_virtual_snapshots.sql"),
    include_str!("../migrations/postgres/0005_virtual_config_history.sql"),
];

/// A database at schema 5 holding a queued scan job and a queued render
/// job, as an E01 binary left it.
async fn schema_5_with_jobs(url: &str, migrations: &[&str], int: &str, strict: &str) {
    use sqlx::Connection;
    sqlx::any::install_default_drivers();
    let mut conn = sqlx::AnyConnection::connect(url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE schema_migrations (number {int} PRIMARY KEY NOT NULL, \
         applied_at {int} NOT NULL, min_compatible {int} NOT NULL){strict}"
    )))
    .execute(&mut conn)
    .await
    .unwrap();
    for (i, sql) in migrations.iter().enumerate() {
        sqlx::raw_sql(sqlx::AssertSqlSafe(*sql))
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO schema_migrations (number, applied_at, min_compatible) VALUES ($1, $2, 1)",
        )
        .bind(i64::try_from(i).unwrap() + 1)
        .bind(T0)
        .execute(&mut conn)
        .await
        .unwrap();
    }
    for (id, kind, key) in [
        ("0190f5d2-0000-7000-8000-000000000001", "scan", "scan:old"),
        (
            "0190f5d2-0000-7000-8000-000000000002",
            "render",
            "render:old",
        ),
    ] {
        sqlx::query(
            "INSERT INTO jobs (id, created_at, updated_at, revision, kind, idempotency_key, \
             priority, state, attempts, max_attempts, not_before, capabilities_required, payload, \
             fencing, timeout_ms, rearm) \
             VALUES ($1, $2, $2, 1, $3, $4, 0, 'queued', 0, 3, 0, '[]', '{}', 0, 60000, 0)",
        )
        .bind(id)
        .bind(T0)
        .bind(kind)
        .bind(key)
        .execute(&mut conn)
        .await
        .unwrap();
    }
    conn.close().await.unwrap();
}

/// Migration 0006 puts the scan jobs queued before the upgrade in pool
/// `scanners` (AD-56), so a scanners worker token leases them; other
/// kinds stay pool-less.
async fn queued_scans_join_the_scanners_pool(s: &SqlStore) {
    let scan = s.job_by_key("scan", "scan:old").await.unwrap().unwrap();
    assert_eq!(scan.pool.as_deref(), Some("scanners"));
    let render = s.job_by_key("render", "render:old").await.unwrap().unwrap();
    assert_eq!(render.pool, None);
    let q = LeaseQuery {
        kinds: vec!["scan".to_owned(), "render".to_owned()],
        capabilities: Vec::new(),
        max: 5,
        holder: "worker-1".to_owned(),
        ttl: 60_000,
        pools: Some(vec!["scanners".to_owned()]),
        cap: None,
    };
    let got = s.lease_jobs(&q, T0 + 1).await.unwrap();
    let keys: Vec<&str> = got.iter().map(|j| j.idempotency_key.as_str()).collect();
    assert_eq!(keys, ["scan:old"]);
}

#[tokio::test]
async fn sqlite_upgrade_to_0006_puts_queued_scans_in_the_scanners_pool() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.db");
    let url = format!("sqlite://{}?mode=rwc", path.display());
    schema_5_with_jobs(&url, &SQLITE_UP_TO_5, "INTEGER", " STRICT").await;
    let s = SqlStore::open(&StoreTarget::Sqlite { path, readers: 2 }, T0)
        .await
        .unwrap();
    queued_scans_join_the_scanners_pool(&s).await;
}

#[tokio::test]
async fn postgres_upgrade_to_0006_puts_queued_scans_in_the_scanners_pool() {
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    let (url, _schema) = fresh_schema(&base).await;
    schema_5_with_jobs(&url, &POSTGRES_UP_TO_5, "BIGINT", "").await;
    let s = SqlStore::open(
        &StoreTarget::Postgres {
            url,
            max_connections: 4,
        },
        T0,
    )
    .await
    .unwrap();
    queued_scans_join_the_scanners_pool(&s).await;
}

/// Story 6.2 review F221: a store upgraded to migration 0021 holds the
/// dependency digests of the keys built before it (their provenance
/// `deps`), as the gate's dependency hold reads them; a key without a
/// provenance has none. `s` is at the newest schema: 0021's tables are
/// dropped and its row removed, keys written as an older binary wrote
/// them, and the store is opened again by `reopen`, which applies 0021.
async fn build_deps_are_backfilled<F, Fut>(s: SqlStore, reopen: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = SqlStore>,
{
    let pool = s.writer_pool();
    for sql in [
        "DROP TABLE build_waits",
        "DROP TABLE build_watches",
        "DROP TABLE build_requests",
        "DROP TABLE build_attempts",
        "DROP TABLE build_deps",
        "DELETE FROM schema_migrations WHERE number = 21",
        // 0025 alters `build_attempts`, which 0021 makes again: it is
        // applied again too.
        "DROP TABLE build_subjects",
        "DROP TABLE build_triage",
        "DROP TABLE build_retries",
        "DELETE FROM schema_migrations WHERE number = 25",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await
            .unwrap();
    }
    let deps = r#"{"r_version":"4.5.1","deps":[{"package":"a","digest":"sha256:aa"},{"package":"b","digest":"sha256:bb"}]}"#;
    for (key, state, provenance) in [
        ("k-built", "built", Some(deps)),
        // Built, published, then refused by another repository (F200).
        ("k-failed", "failed", Some(deps)),
        ("k-none", "failed", None),
    ] {
        sqlx::query(
            "INSERT INTO build_keys (cache_key, source_digest, package, version, target, r_minor,
                image_digest, state, binary_digest, binary_size, provenance, failure, job_id,
                created_at, updated_at)
             VALUES ($1, 'sha256:11', 'p', '1.0', 't', '4.5', 'sha256:ee', $2, NULL, NULL, $3,
                NULL, NULL, $4, $4)",
        )
        .bind(key)
        .bind(state)
        .bind(provenance)
        .bind(T0)
        .execute(pool)
        .await
        .unwrap();
    }
    s.close().await;
    drop(s);
    let s = reopen().await;
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT cache_key, digest FROM build_deps ORDER BY cache_key, digest")
            .fetch_all(s.writer_pool())
            .await
            .unwrap();
    let want = [
        ("k-built", "sha256:aa"),
        ("k-built", "sha256:bb"),
        ("k-failed", "sha256:aa"),
        ("k-failed", "sha256:bb"),
    ];
    assert_eq!(
        rows,
        want.map(|(k, d)| (k.to_owned(), d.to_owned())).to_vec()
    );
}

#[tokio::test]
async fn sqlite_upgrade_to_0021_backfills_build_deps() {
    let dir = tempfile::tempdir().unwrap();
    let target = StoreTarget::Sqlite {
        path: dir.path().join("registry.db"),
        readers: 2,
    };
    let s = SqlStore::open(&target, T0).await.unwrap();
    build_deps_are_backfilled(s, || async { SqlStore::open(&target, T0).await.unwrap() }).await;
}

#[tokio::test]
async fn postgres_upgrade_to_0021_backfills_build_deps() {
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    let (url, _schema) = fresh_schema(&base).await;
    let s = open_postgres(url.clone()).await;
    build_deps_are_backfilled(s, || open_postgres(url)).await;
}

/// E06 story 6.3: a store upgraded to migration 0025 knows what the build
/// keys and build jobs written before it build (`build_subjects`, read by
/// the failure list and the coverage report); other jobs and payloads
/// without a subject are left out. `s` is at the newest schema: 0025's
/// tables are dropped and its row removed, then `reopen` applies it again.
async fn build_subjects_are_backfilled<F, Fut>(s: SqlStore, reopen: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = SqlStore>,
{
    let pool = s.writer_pool();
    for sql in [
        "DROP TABLE build_subjects",
        "DROP TABLE build_triage",
        "DROP TABLE build_retries",
        "ALTER TABLE build_attempts DROP COLUMN outcome",
        "ALTER TABLE build_attempts DROP COLUMN error",
        "DELETE FROM schema_migrations WHERE number = 25",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO build_keys (cache_key, source_digest, package, version, target, r_minor,
            image_digest, state, binary_digest, binary_size, provenance, failure, job_id,
            created_at, updated_at)
         VALUES ('k-key', 'sha256:11', 'keyed', '2.0', 't', '4.4', 'sha256:ee', 'failed', NULL,
            NULL, NULL, NULL, NULL, $1, $1)",
    )
    .bind(T0)
    .execute(pool)
    .await
    .unwrap();
    let payload = r#"{"source":{"package":"jobbed","version":"1.0"},"target":"t","r_minor":"4.5"}"#;
    // Story 6.3 review: a payload Postgres' `jsonb` refuses (a `\u0000`
    // escape, as serde_json writes a NUL) and one that is not JSON at all,
    // on another kind, never stop the migration.
    let nul = r#"{"source":{"package":"nul","version":"1.0","title":"a\u0000b"},"target":"t","r_minor":"4.5"}"#;
    for (id, kind, key, payload) in [
        ("j1", "build", "k-job", payload),
        ("j2", "build", "k-bare", r#"{"cache_key":"k-bare"}"#),
        ("j3", "index.render", "k-render", payload),
        ("j4", "build", "k-nul", nul),
        ("j5", "proxy.sync", "k-text", "not json"),
    ] {
        sqlx::query(
            "INSERT INTO jobs (id, created_at, updated_at, revision, kind, idempotency_key,
                priority, state, attempts, max_attempts, not_before, capabilities_required,
                payload, repo_id, subject_digest, fencing, lease_holder, lease_expires_at,
                timeout_ms, rearm, result, last_error, finished_at, pool)
             VALUES ($1, $2, $2, 1, $3, $4, 60, 'queued', 0, 3, $2, '[]', $5, NULL, NULL, 0,
                NULL, NULL, 1000, 0, NULL, NULL, NULL, NULL)",
        )
        .bind(id)
        .bind(T0)
        .bind(kind)
        .bind(key)
        .bind(payload)
        .execute(pool)
        .await
        .unwrap();
    }
    s.close().await;
    drop(s);
    let s = reopen().await;
    let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT cache_key, package, version, target, r_minor FROM build_subjects
         ORDER BY cache_key",
    )
    .fetch_all(s.writer_pool())
    .await
    .unwrap();
    let row = |k: &str, p: &str, v: &str, t: &str, m: &str| {
        (
            k.to_owned(),
            p.to_owned(),
            v.to_owned(),
            t.to_owned(),
            m.to_owned(),
        )
    };
    assert_eq!(
        rows,
        [
            row("k-job", "jobbed", "1.0", "t", "4.5"),
            row("k-key", "keyed", "2.0", "t", "4.4"),
            row("k-nul", "nul", "1.0", "t", "4.5"),
        ]
    );
}

#[tokio::test]
async fn sqlite_upgrade_to_0025_backfills_build_subjects() {
    let dir = tempfile::tempdir().unwrap();
    let target = StoreTarget::Sqlite {
        path: dir.path().join("registry.db"),
        readers: 2,
    };
    let s = SqlStore::open(&target, T0).await.unwrap();
    build_subjects_are_backfilled(s, || async { SqlStore::open(&target, T0).await.unwrap() }).await;
}

#[tokio::test]
async fn postgres_upgrade_to_0025_backfills_build_subjects() {
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    let (url, _schema) = fresh_schema(&base).await;
    let s = open_postgres(url.clone()).await;
    build_subjects_are_backfilled(s, || open_postgres(url)).await;
}

/// E06 story 6.4: migration 0026 is additive: a store at 0025 holding
/// builds gains the empty import tables and keeps its rows. `s` is at the
/// newest schema: 0026's tables are dropped and its row removed, then
/// `reopen` applies it again.
async fn binary_imports_are_added<F, Fut>(s: SqlStore, reopen: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = SqlStore>,
{
    use registry_store::ImportRepo;
    let pool = s.writer_pool();
    for sql in [
        "DROP TABLE binary_imports",
        "DROP TABLE import_sources",
        "ALTER TABLE membership DROP COLUMN key_seq",
        "DELETE FROM schema_migrations WHERE number = 26",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO build_subjects (cache_key, package, version, target, r_minor, created_at)
         VALUES ('k', 'p', '1.0', 't', '4.5', $1)",
    )
    .bind(T0)
    .execute(pool)
    .await
    .unwrap();
    s.close().await;
    drop(s);
    let s = reopen().await;
    assert!(s.import_sources().await.unwrap().is_empty());
    assert!(s.binary_imports(None).await.unwrap().is_empty());
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM build_subjects")
        .fetch_one(s.writer_pool())
        .await
        .unwrap();
    assert_eq!(n, 1);
    let applied: Vec<i64> = s
        .applied_migrations()
        .await
        .unwrap()
        .iter()
        .map(|m| m.number)
        .collect();
    assert!(applied.contains(&26), "{applied:?}");
    assert_eq!(applied.last(), Some(&31));
}

#[tokio::test]
async fn sqlite_upgrade_to_0026_adds_the_import_tables() {
    let dir = tempfile::tempdir().unwrap();
    let target = StoreTarget::Sqlite {
        path: dir.path().join("registry.db"),
        readers: 2,
    };
    let s = SqlStore::open(&target, T0).await.unwrap();
    binary_imports_are_added(s, || async { SqlStore::open(&target, T0).await.unwrap() }).await;
}

#[tokio::test]
async fn postgres_upgrade_to_0026_adds_the_import_tables() {
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    let (url, _schema) = fresh_schema(&base).await;
    let s = open_postgres(url.clone()).await;
    binary_imports_are_added(s, || open_postgres(url)).await;
}

/// E09 story 3: migration 0028 is an index alone: a store at 0026 gains it
/// and keeps its observations, which are then found by URL through it. `s`
/// is at the newest schema: the index is dropped and its row removed, then
/// `reopen` applies it again. `prebuilt`: over an index an operator built
/// beforehand, as the release notes say.
async fn observed_urls_are_indexed<F, Fut>(s: SqlStore, prebuilt: bool, reopen: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = SqlStore>,
{
    use registry_store::{Backend, UpstreamRepo};
    use registry_types::id::{OrgId, RepoId, RowId};
    use sqlx::Row;
    let (org, repo) = (OrgId::new(), RepoId::new());
    let url = "http://upstream.invalid/package/u/t";
    for sql in [
        "DROP INDEX upstream_files_by_url".to_owned(),
        "DELETE FROM schema_migrations WHERE number = 28".to_owned(),
        format!(
            "INSERT INTO organisations (id, created_at, updated_at, revision, name, state)
             VALUES ('{org}', 1, 1, 1, 'o', 'active')"
        ),
        format!(
            "INSERT INTO repositories (id, created_at, updated_at, revision, org_id, name, kind,
                repo_type, visibility, state, config, head_seq)
             VALUES ('{repo}', 1, 1, 1, '{org}', 'r', 'proxy', 't', 'public', 'active', '{{}}', 0)"
        ),
        format!(
            "INSERT INTO upstream_files (id, repo_id, package, version, filename, url,
                observed_at, refreshed_at)
             VALUES ('{}', '{repo}', 'p', '1', 'f', '{url}', 1, 1)",
            RowId::new()
        ),
        // The sync record, which says where the index was read.
        format!(
            "INSERT INTO upstream_files (id, repo_id, package, version, filename, url,
                observed_at, refreshed_at)
             VALUES ('{}', '{repo}', '', '', '', '{}/index', 1, 1)",
            RowId::new(),
            url.rsplit_once('/').unwrap().0
        ),
        match (prebuilt, s.backend()) {
            (false, _) => "SELECT 1".to_owned(),
            (true, b) => format!(
                "CREATE INDEX {}upstream_files_by_url ON upstream_files
                 (repo_id, substr(url, 1, 512))",
                if b == Backend::Postgres {
                    "CONCURRENTLY "
                } else {
                    ""
                }
            ),
        },
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(s.writer_pool())
            .await
            .unwrap();
    }
    s.close().await;
    drop(s);
    let s = reopen().await;
    let name = url.rsplit_once('/').unwrap().1;
    let found = s.upstream_files_by_url(repo, name, 9).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].package, "p");
    // The statement as it is run, with nothing known of the table, uses the
    // index for the files and reads no more than one key of any other.
    let mut tx = s.writer_pool().begin().await.unwrap();
    let explain = match s.backend() {
        Backend::Sqlite => "EXPLAIN QUERY PLAN",
        Backend::Postgres => {
            sqlx::query("SET LOCAL enable_seqscan = off")
                .execute(&mut *tx)
                .await
                .unwrap();
            "EXPLAIN"
        }
    };
    let sql = format!("{explain} {}", SqlStore::upstream_files_by_url_sql());
    let plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(repo.to_string())
        .bind(name.to_owned())
        .bind(9_i64)
        .fetch_all(&mut *tx)
        .await
        .unwrap()
        .iter()
        .map(|r| r.try_get::<String, _>(r.len() - 1).unwrap())
        .collect();
    assert!(
        plan.iter().any(|l| l.contains("upstream_files_by_url")),
        "{plan:#?}"
    );
    if s.backend() == Backend::Sqlite {
        for l in plan.iter().filter(|l| l.starts_with("SEARCH")) {
            let whole = "(repo_id=? AND package=? AND version=? AND filename=?)";
            assert!(
                l.contains("upstream_files_by_url") || l.contains(whole),
                "{plan:#?}"
            );
        }
        assert!(
            !plan.iter().any(|l| l.starts_with("SCAN upstream")),
            "{plan:#?}"
        );
    }
}

#[tokio::test]
async fn sqlite_upgrade_to_0028_indexes_observed_urls() {
    for prebuilt in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let target = StoreTarget::Sqlite {
            path: dir.path().join("registry.db"),
            readers: 2,
        };
        let s = SqlStore::open(&target, T0).await.unwrap();
        observed_urls_are_indexed(s, prebuilt, || async {
            SqlStore::open(&target, T0).await.unwrap()
        })
        .await;
    }
}

#[tokio::test]
async fn postgres_upgrade_to_0028_indexes_observed_urls() {
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    for prebuilt in [false, true] {
        let (url, _schema) = fresh_schema(&base).await;
        let s = open_postgres(url.clone()).await;
        observed_urls_are_indexed(s, prebuilt, || open_postgres(url)).await;
    }
}

/// The gate asks what holds a file for every download (E09 story 4), so both
/// questions are answered by index alone, however large the repository:
/// 100,000 files with a link each, one target that 5,000 of them name, 5,000
/// targets in quarantine and 5,000 namers of another in quarantine. SQLite
/// is asked without statistics, which the server never gathers.
async fn holds_are_read_by_index(s: SqlStore) {
    use registry_store::{Backend, LifecycleRepo, LinkNames, LinkRepo, LinkScope};
    use registry_types::id::{OrgId, RepoId};
    use sqlx::Row;
    let (org, repo, other) = (OrgId::new(), RepoId::new(), RepoId::new());
    let sqlite = s.backend() == Backend::Sqlite;
    // `i` of 1 to `n`, and `v` as `width` digits.
    let up_to = |n: u32| {
        if sqlite {
            format!(
                "(WITH RECURSIVE g(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM g WHERE i < {n})
                  SELECT i FROM g) g"
            )
        } else {
            format!("generate_series(1, {n}) AS g(i)")
        }
    };
    let digits = |v: &str, width: usize| {
        if sqlite {
            format!("printf('%0{width}d', {v})")
        } else {
            format!("lpad(({v})::text, {width}, '0')")
        }
    };
    // Files 1 to 100,000 are packages; 100,001 to 105,000 the targets 1 to
    // 5,000, all quarantined.
    let uuid = |v: &str, of: char| format!("'0190a0b0-0000-7000-{of}000-' || {}", digits(v, 12));
    let (id, decision) = (uuid("i", '8'), uuid("i", '9'));
    let target = |v: &str| digits(v, 40);
    let name = format!(
        "CASE WHEN i > 100000 THEN 'artifact-' || {} ELSE 'P' || i END",
        target("i - 100000")
    );
    let digest = format!("'sha256:' || {}", digits("i", 64));
    let all = up_to(105_000);
    // The packages 1 to 5,000 name target 9001 and are quarantined; 5,001 to
    // 10,000 name 9002 and are not; the others name one of their own.
    let state = "CASE WHEN i <= 5000 OR i > 100000 THEN 'quarantined' ELSE 'published' END";
    let named = format!(
        "CASE WHEN i <= 5000 THEN {} WHEN i <= 10000 THEN {} ELSE {} END",
        target("9001"),
        target("9002"),
        target("i")
    );
    let mut sql = vec![format!(
        "INSERT INTO organisations (id, created_at, updated_at, revision, name, state)
         VALUES ('{org}', 1, 1, 1, 'o', 'active')"
    )];
    for (r, n) in [(repo, "r"), (other, "other")] {
        sql.push(format!(
            "INSERT INTO repositories (id, created_at, updated_at, revision, org_id, name, kind,
                repo_type, visibility, state, config, head_seq)
             VALUES ('{r}', 1, 1, 1, '{org}', '{n}', 'proxy', 't', 'public', 'active', '{{}}', 0)"
        ));
    }
    sql.extend([
        format!("INSERT INTO blobs (digest, size, created_at) SELECT {digest}, 1, 1 FROM {all}"),
        format!(
            "INSERT INTO artifacts (id, created_at, digest, repo_type, package, version, filename,
                media_type, size, purl, facts)
             SELECT {id}, 1, {digest}, 't', {name}, '1', 'f', 'm', 1, 'p', '{{}}' FROM {all}"
        ),
        format!(
            "INSERT INTO decisions (id, created_at, updated_at, revision, repo_id, artifact_id,
                package, version, filename, policy_revision, flagged, state, current)
             SELECT {decision}, 1, 1, 1, '{repo}', {id}, {name}, '1', 'f', 'p', 0, {state}, 1
             FROM {all}"
        ),
        format!(
            "INSERT INTO file_links (artifact_id, kind, target, meta)
             SELECT {id}, 'k', {named}, '[]' FROM {}",
            up_to(100_000)
        ),
        // File 20,000 names 60 more, the last of them quarantined; 20,001
        // names one whose only quarantine is of a superseded decision.
        format!(
            "INSERT INTO file_links (artifact_id, kind, target, meta)
             SELECT {}, 'k', {}, '[]' FROM {}",
            uuid("20000", '8'),
            target("CASE WHEN i = 60 THEN 77 ELSE 200000 + i END"),
            up_to(60)
        ),
        // 20,002 names 61, and none is quarantined.
        format!(
            "INSERT INTO file_links (artifact_id, kind, target, meta)
             SELECT {}, 'k', {}, '[]' FROM {}",
            uuid("20002", '8'),
            target("300000 + i"),
            up_to(60)
        ),
        format!(
            "INSERT INTO file_links (artifact_id, kind, target, meta)
             VALUES ({}, 'k', {}, '[]')",
            uuid("20001", '8'),
            target("78")
        ),
        format!(
            "UPDATE decisions SET current = 2 WHERE id = {}",
            uuid("100078", '9')
        ),
    ]);
    for sql in sql {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(s.writer_pool())
            .await
            .unwrap();
    }
    if !sqlite {
        // As autovacuum does.
        for t in ["decisions", "file_links"] {
            sqlx::query(sqlx::AssertSqlSafe(format!("ANALYZE {t}")))
                .execute(s.writer_pool())
                .await
                .unwrap();
        }
    }

    let artifact = |i: u32| format!("0190a0b0-0000-7000-8000-{i:012}");
    let scope = |repos: &[RepoId]| LinkScope {
        names: LinkNames {
            kind: "k",
            prefix: "artifact-",
        },
        repos: repos.to_vec(),
    };
    let both = [other, repo];
    for (repos, name) in [(&both[1..], "one repository"), (&both[..], "two")] {
        let ids = repos.iter().map(ToString::to_string);
        let link: Vec<String> = [artifact(20_000), "k".into(), "artifact-".into()]
            .into_iter()
            .chain(ids.clone())
            .collect();
        let namer: Vec<String> = ["k".to_owned(), format!("{:040}", 9001)]
            .into_iter()
            .chain(ids)
            .collect();
        // A read narrowed by one of these is of what the answer needs; by the
        // repository alone it would be of all its files.
        for (sql, binds, narrow) in [
            (
                SqlStore::quarantined_link_sql(repos.len()),
                link,
                &["artifact_id", "package"][..],
            ),
            (
                SqlStore::quarantined_namer_sql(repos.len()),
                namer,
                // Postgres may begin with the quarantined decisions.
                if sqlite {
                    &["target", "artifact_id"][..]
                } else {
                    &["target", "artifact_id", "state"][..]
                },
            ),
        ] {
            let explain = if sqlite {
                "EXPLAIN QUERY PLAN"
            } else {
                "EXPLAIN"
            };
            let sql = sqlx::AssertSqlSafe(format!("{explain} {sql}"));
            let mut q = sqlx::query(sql);
            for b in binds {
                q = q.bind(b);
            }
            let plan: Vec<String> = q
                .fetch_all(s.writer_pool())
                .await
                .unwrap()
                .iter()
                .map(|r| r.try_get::<String, _>(r.len() - 1).unwrap())
                .collect();
            println!("{name}:\n{}", plan.join("\n"));
            let (read, by) = if sqlite {
                ("SEARCH", "=?")
            } else {
                ("Index Cond", " = ")
            };
            let reads: Vec<&String> = plan.iter().filter(|l| l.contains(read)).collect();
            assert_eq!(reads.len(), 2, "{plan:#?}");
            for l in reads {
                let good = |c: &&str| l.contains(&format!("{c}{by}"));
                assert!(narrow.iter().any(good), "{l}: {plan:#?}");
            }
            let whole = |l: &String| l.starts_with("SCAN") || l.contains("Seq Scan");
            assert!(!plan.iter().any(whole), "{plan:#?}");
        }
    }

    // What they answer, and how long that takes (printed, not asserted).
    let timed = async |what: &str, file: u32, want: Option<u32>| {
        let id = artifact(file).parse().unwrap();
        let one = scope(&[repo]);
        let from = std::time::Instant::now();
        for _ in 0..200 {
            let l = s.quarantined_link(id, &one).await.unwrap();
            assert_eq!(
                l.map(|l| l.target),
                want.map(|t| format!("{t:040}")),
                "{what}"
            );
        }
        println!("{what}: {:?}", from.elapsed() / 200);
    };
    // The gate's first read, to compare.
    let from = std::time::Instant::now();
    for _ in 0..200 {
        let id = format!("0190a0b0-0000-7000-9000-{:012}", 30_000);
        assert!(s.decision(id.parse().unwrap()).await.unwrap().is_some());
    }
    println!("one decision by its id: {:?}", from.elapsed() / 200);
    timed("a file that names nothing", 100_001, None).await;
    timed("one that names one target", 30_000, None).await;
    timed("one that names 61, the first held", 20_000, Some(77)).await;
    timed("one that names 61, none held", 20_002, None).await;
    timed("one whose target was superseded", 20_001, None).await;
    for (target, want) in [
        (9001, true),
        (9002, false),
        (30_000, false),
        (300_000, false),
    ] {
        let one = scope(&[repo]);
        let from = std::time::Instant::now();
        for _ in 0..20 {
            let n = s
                .quarantined_namer(&format!("{target:040}"), &one)
                .await
                .unwrap();
            assert_eq!(n.is_some(), want, "{target}");
        }
        println!("the namers of {target}: {:?}", from.elapsed() / 20);
    }
}

#[tokio::test]
async fn sqlite_holds_are_read_by_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.db");
    let target = StoreTarget::Sqlite { path, readers: 2 };
    holds_are_read_by_index(SqlStore::open(&target, T0).await.unwrap()).await;
}

#[tokio::test]
async fn postgres_holds_are_read_by_index() {
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    let (url, _schema) = fresh_schema(&base).await;
    holds_are_read_by_index(open_postgres(url).await).await;
}

/// E06 story 6.7: migration 0029 is additive: the decisions of a store at
/// 0026 stay as they are, current and superseded by none. `s` is at the
/// newest schema: 0029's column is dropped and its row removed, then
/// `reopen` applies it again.
async fn superseded_binaries_are_added<F, Fut>(s: SqlStore, reopen: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = SqlStore>,
{
    use registry_store::LifecycleRepo;
    use registry_types::Digest;
    use registry_types::id::{ArtifactId, DecisionId, OrgId, RepoId};
    let (org, repo) = (OrgId::new().to_string(), RepoId::new());
    let (artifact, decision) = (ArtifactId::new().to_string(), DecisionId::new());
    let digest = Digest::from_bytes([7; 32]).to_string();
    let pool = s.writer_pool();
    for sql in [
        "ALTER TABLE decisions DROP COLUMN superseded_by_decision_id".to_owned(),
        "DELETE FROM schema_migrations WHERE number = 29".to_owned(),
        format!(
            "INSERT INTO organisations (id, created_at, updated_at, revision, name, state)
             VALUES ('{org}', 1, 1, 1, 'o', 'active')"
        ),
        format!(
            "INSERT INTO repositories (id, created_at, updated_at, revision, org_id, name, kind,
                repo_type, visibility, state, config, head_seq)
             VALUES ('{repo}', 1, 1, 1, '{org}', 'r', 'hosted', 'cran', 'public', 'active', '{{}}', 0)"
        ),
        format!("INSERT INTO blobs (digest, size, created_at) VALUES ('{digest}', 1, 1)"),
        format!(
            "INSERT INTO artifacts (id, created_at, digest, repo_type, package, version, filename,
                media_type, size, purl, facts)
             VALUES ('{artifact}', 1, '{digest}', 'cran', 'p', '1.0', 'f', 'm', 1, 'u', '{{}}')"
        ),
        format!(
            "INSERT INTO decisions (id, created_at, updated_at, revision, repo_id, artifact_id,
                policy_revision, current, state, flagged, package, version, filename)
             VALUES ('{decision}', 1, 1, 3, '{repo}', '{artifact}', 'b', 1, 'published', 0,
                'p', '1.0', 'f')"
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await
            .unwrap();
    }
    s.close().await;
    drop(s);
    let s = reopen().await;
    let d = s.decision(decision).await.unwrap().unwrap();
    assert!(d.current);
    assert_eq!((d.revision, d.superseded_by), (3, None));
    let all = s.judged_decisions(repo, None, 10).await.unwrap();
    assert_eq!(all.len(), 1);
    let applied = s.applied_migrations().await.unwrap();
    assert!(applied.iter().any(|m| m.number == 29));
}

#[tokio::test]
async fn sqlite_upgrade_to_0029_keeps_the_decisions() {
    let dir = tempfile::tempdir().unwrap();
    let target = StoreTarget::Sqlite {
        path: dir.path().join("registry.db"),
        readers: 2,
    };
    let s = SqlStore::open(&target, T0).await.unwrap();
    superseded_binaries_are_added(s, || async { SqlStore::open(&target, T0).await.unwrap() }).await;
}

#[tokio::test]
async fn postgres_upgrade_to_0029_keeps_the_decisions() {
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    let (url, _schema) = fresh_schema(&base).await;
    let s = open_postgres(url.clone()).await;
    superseded_binaries_are_added(s, || open_postgres(url)).await;
}

/// E09 story 4: migration 0031 is additive: a store at 0030 holding a file
/// gains the link tables, and the file is known as not read yet, never as
/// naming nothing. `s` is at the newest schema: the tables are dropped and the row
/// removed, then `reopen` applies it again.
async fn stored_files_are_unread<F, Fut>(s: SqlStore, reopen: F)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = SqlStore>,
{
    use registry_store::{
        Artifact, Blob, Decision, LifecycleRepo, LinkAnswer, LinkCoverage, LinkRepo, OrgRepo,
        Organisation, Outbox, Repository, RepositoryRepo, StageWrite, Unknown,
    };
    use registry_types::id::{ArtifactId, DecisionId, OrgId, RepoId};
    use registry_types::{DecisionState, Digest, OrgState, RepoKind, RepoState, Visibility};
    let org = Organisation {
        id: OrgId::new(),
        created_at: T0,
        updated_at: T0,
        revision: 1,
        name: "acme".to_owned(),
        display_name: None,
        state: OrgState::Active,
    };
    s.insert_org(&org, Outbox::new(), T0).await.unwrap();
    let repo = Repository {
        id: RepoId::new(),
        created_at: T0,
        updated_at: T0,
        revision: 1,
        org_id: org.id,
        name: "jl".to_owned(),
        kind: RepoKind::Hosted,
        repo_type: "julia".to_owned(),
        visibility: Visibility::Public,
        state: RepoState::Active,
        config: serde_json::json!({}),
        head_seq: 0,
        observed_from: None,
    };
    s.insert_repository(&repo, Outbox::new(), T0).await.unwrap();
    let digest = Digest::from_bytes([7; 32]);
    let artifact = Artifact {
        id: ArtifactId::new(),
        created_at: T0,
        digest,
        repo_type: "julia".to_owned(),
        package: "A".to_owned(),
        version: "1.0.0".to_owned(),
        filename: "A-1.0.0.tar.gz".to_owned(),
        media_type: "t".to_owned(),
        size: 1,
        purl: "pkg:julia/A@1.0.0".to_owned(),
        facts: serde_json::json!({}),
        script_digest: None,
    };
    let id = artifact.id;
    let write = StageWrite {
        blob: Blob {
            digest,
            size: 1,
            created_at: T0,
        },
        decision: Decision {
            id: DecisionId::new(),
            created_at: T0,
            updated_at: T0,
            revision: 1,
            repo_id: repo.id,
            artifact_id: id,
            policy_revision: "p".to_owned(),
            current: true,
            state: DecisionState::Staged,
            reason: None,
            flagged: false,
            package: artifact.package.clone(),
            version: artifact.version.clone(),
            filename: artifact.filename.clone(),
            not_before: None,
            publish_basis: None,
            published_required: None,
            derived_from: None,
            superseded_by: None,
        },
        artifact,
        hold: None,
    };
    s.stage(&write, Outbox::new(), T0).await.unwrap();
    for sql in [
        "DROP TABLE file_links",
        "DROP TABLE file_link_scans",
        "DROP INDEX decisions_artifact",
        "DELETE FROM schema_migrations WHERE number = 31",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(s.writer_pool())
            .await
            .unwrap();
    }
    s.close().await;
    drop(s);
    let s = reopen().await;
    assert_eq!(
        s.file_links(id, 1).await.unwrap(),
        LinkAnswer::Unknown {
            known: Vec::new(),
            why: Unknown::Unread
        }
    );
    assert_eq!(s.unread_files("julia", 1, T0, 10).await.unwrap(), [id]);
    assert_eq!(
        s.link_coverage("julia", 1, Some(repo.id)).await.unwrap(),
        LinkCoverage {
            unread: 1,
            ..LinkCoverage::default()
        }
    );
}

#[tokio::test]
async fn sqlite_upgrade_to_0031_finds_the_stored_files_unread() {
    let dir = tempfile::tempdir().unwrap();
    let target = StoreTarget::Sqlite {
        path: dir.path().join("registry.db"),
        readers: 2,
    };
    let s = SqlStore::open(&target, T0).await.unwrap();
    stored_files_are_unread(s, || async { SqlStore::open(&target, T0).await.unwrap() }).await;
}

#[tokio::test]
async fn postgres_upgrade_to_0031_finds_the_stored_files_unread() {
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    let (url, _schema) = fresh_schema(&base).await;
    let s = open_postgres(url.clone()).await;
    stored_files_are_unread(s, || open_postgres(url)).await;
}

fn postgres_url() -> Option<String> {
    std::env::var("REGISTRY_TEST_POSTGRES_URL")
        .ok()
        .filter(|u| !u.is_empty())
}

/// A new schema in the test database and a URL whose connections use it;
/// the schema is dropped with the last clone of the handle.
async fn fresh_schema(base: &str) -> (String, Arc<pg_schema::Schema>) {
    let schema = pg_schema::fresh(base).await;
    (schema.url(), schema)
}

async fn open_postgres(url: String) -> SqlStore {
    SqlStore::open(
        &StoreTarget::Postgres {
            url,
            max_connections: 8,
        },
        T0,
    )
    .await
    .unwrap()
}

/// Postgres: documents follow the order of renders whatever the database's
/// collation. In Danish `aa` is a letter after `z`.
#[tokio::test(flavor = "multi_thread")]
async fn postgres_orders_renders_bytewise_under_any_collation() {
    use sqlx::Connection;
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    let (url, _schema) = fresh_schema(&base).await;
    let s = open_postgres(url.clone()).await;
    let mut conn = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::raw_sql("ALTER TABLE index_docs ALTER COLUMN id TYPE TEXT COLLATE \"da-x-icu\"")
        .execute(&mut conn)
        .await
        .unwrap();
    let danish: bool = sqlx::query_scalar("SELECT 'aa' COLLATE \"da-x-icu\" > 'ab'")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert!(danish, "the collation orders `aa` as Danish does");
    registry_store::conformance::render_order(&s).await;
}

/// Postgres: a change that enqueues an `index.render` already queued holds
/// that job until it commits. Leased in between, the render would run on
/// the state before the change while the change's enqueue saw the job
/// queued and re-armed nothing: the change would never be rendered. Here
/// the change's commit waits (a deferred trigger on an advisory lock the
/// test holds) while a worker leases; it gets nothing until the commit,
/// then the job.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_lease_never_takes_a_render_from_an_uncommitted_change() {
    use registry_store::kinds::render_job;
    use registry_store::{LifecycleRepo, NewJob, Outbox};
    use sqlx::Connection;
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    let (url, _schema) = fresh_schema(&base).await;
    let s = SqlStore::open(
        &StoreTarget::Postgres {
            url: url.clone(),
            max_connections: 8,
        },
        T0,
    )
    .await
    .unwrap();
    let render = render_job(registry_types::id::RepoId::new(), Some("pkg"));
    let mut ob = Outbox::new();
    ob.job(render.clone());
    s.write_outbox(ob, T0).await.unwrap();

    // The change's commit waits for `key`: a deferred trigger on the job
    // only it inserts (one no worker here can lease).
    let key = (T0 + i64::from(std::process::id())) % 1_000_000_000 + 1;
    let gate_job = NewJob {
        idempotency_key: format!("gate:{key}"),
        capabilities_required: vec!["adapter:nobody".to_owned()],
        ..render.clone()
    };
    let mut gate = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION commit_gate() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN PERFORM pg_advisory_xact_lock_shared({key}); RETURN NULL; END $$;
         CREATE CONSTRAINT TRIGGER commit_gate AFTER INSERT ON jobs
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
            WHEN (NEW.idempotency_key = 'gate:{key}')
            EXECUTE FUNCTION commit_gate();
         SELECT pg_advisory_lock({key});"
    )))
    .execute(&mut gate)
    .await
    .unwrap();
    let change = {
        let s = s.clone();
        let mut ob = Outbox::new();
        ob.job(render.clone());
        ob.job(gate_job);
        tokio::spawn(async move { s.write_outbox(ob, T0 + 10).await })
    };
    let mut probe = sqlx::AnyConnection::connect(&url).await.unwrap();
    let started = std::time::Instant::now();
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_locks
             WHERE locktype = 'advisory' AND NOT granted AND objid::bigint = $1",
        )
        .bind(key)
        .fetch_one(&mut probe)
        .await
        .unwrap();
        if waiting == 1 {
            break;
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the change reached its commit"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let q = LeaseQuery {
        kinds: vec!["index.render".to_owned()],
        capabilities: vec![],
        max: 4,
        holder: "render-0".to_owned(),
        ttl: 60_000,
        pools: None,
        cap: None,
    };
    let early = s.lease_jobs(&q, T0 + 20).await.unwrap();
    assert!(
        early.is_empty(),
        "nothing is leased before the change commits: {early:?}"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SELECT pg_advisory_unlock({key})"
    )))
    .execute(&mut gate)
    .await
    .unwrap();
    change.await.unwrap().unwrap();
    let after = s.lease_jobs(&q, T0 + 30).await.unwrap();
    assert_eq!(
        after
            .iter()
            .map(|j| j.idempotency_key.as_str())
            .collect::<Vec<_>>(),
        [render.idempotency_key.as_str()],
        "the render is leased once the change committed"
    );
    drop((gate, probe));
    s.close().await;
}

/// The test-schema harness itself: names, what the sweep removes.
mod schema_harness {
    use super::pg_schema::*;

    #[test]
    fn names_parse_and_only_leftovers_are_stale() {
        let now = now_ns();
        let me = std::process::id();
        let mine = format!("e{now:019}{me}");
        assert_eq!(parse(&mine), Some((now, Some(me))));
        let dead = format!("e{now:019}4000000");
        let old = format!("e{:019}{me}", now - MAX_AGE.as_nanos() - 1);
        let old_t = format!("t{:016x}{me}0", now - MAX_AGE.as_nanos() - 1);
        let new_t = format!("t{now:016x}{me}0");
        let alive = |pid: u32| Some(pid != 4_000_000);
        assert!(!is_stale(&mine, now, &alive), "this process's own");
        assert!(is_stale(&dead, now, &alive), "its process is gone");
        assert!(!is_stale(&dead, now, &|_| None), "cannot tell: kept");
        assert!(is_stale(&old, now, &alive), "older than MAX_AGE");
        assert!(is_stale(&old_t, now, &alive));
        assert!(!is_stale(&new_t, now, &alive), "a young t-name is kept");
        for other in [
            "public",
            "e123",
            "ru17000000001234",
            "e1234567890123456789x",
        ] {
            assert!(!is_stale(other, now, &|_| Some(false)), "{other}");
        }
    }

    #[test]
    fn local_urls() {
        assert!(is_local("postgres://postgres@127.0.0.1:5432/x"));
        assert!(is_local("postgres://u:p@localhost/x?sslmode=disable"));
        assert!(is_local("postgres://[::1]:5432/x"));
        assert!(is_local("postgres:///x?host=/run/postgresql"));
        assert!(!is_local("postgres://u@db.example:5432/x"));
    }

    #[test]
    fn names_are_unique_within_a_process() {
        let a = next_name();
        let b = next_name();
        assert_ne!(a, b);
        assert!(parse(&a).is_some());
    }
}

/// Postgres: a test's schema is dropped when its handle goes, also when the
/// test panics; a dead run's leftovers are swept, a live run's kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_test_schemas_are_dropped_and_leftovers_swept() {
    use sqlx::Connection;
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    async fn exists(base: &str, name: &str) -> bool {
        let mut c = sqlx::PgConnection::connect(base).await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_namespace WHERE nspname = $1")
            .bind(name)
            .fetch_one(&mut c)
            .await
            .unwrap();
        let _ = c.close().await;
        n == 1
    }
    async fn create(base: &str, name: &str) {
        let mut c = sqlx::PgConnection::connect(base).await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE SCHEMA {name}; CREATE TABLE {name}.t (x INT)"
        )))
        .execute(&mut c)
        .await
        .unwrap();
        let _ = c.close().await;
    }

    // Dropped with the last handle, and while a panic unwinds.
    let (url, schema) = fresh_schema(&base).await;
    let name = schema.name().to_owned();
    let s = open_postgres(url).await;
    let again = schema.clone();
    assert!(exists(&base, &name).await);
    drop(schema);
    assert!(exists(&base, &name).await, "a handle is still held");
    drop(again);
    assert!(!exists(&base, &name).await, "dropped with the last handle");
    s.close().await;
    let b = base.clone();
    let panicked = tokio::spawn(async move {
        let (_, schema) = fresh_schema(&b).await;
        let name = schema.name().to_owned();
        let _schema = schema;
        panic!("{name}");
    })
    .await
    .unwrap_err()
    .into_panic();
    let name = panicked.downcast_ref::<String>().unwrap();
    assert!(!exists(&base, name).await, "dropped on panic");

    // A killed run (its pid is no process) is swept; this run, and a live
    // process's (pid 1), are kept.
    let now = pg_schema::now_ns();
    let dead = format!("e{now:019}4194305");
    let live = format!("e{now:019}1");
    let (_, mine) = fresh_schema(&base).await;
    create(&base, &dead).await;
    create(&base, &live).await;
    if pg_schema::is_local(&base) {
        pg_schema::sweep(&base).await;
        assert!(!exists(&base, &dead).await, "a dead run's schema is swept");
        assert!(exists(&base, &live).await, "a live run's schema is kept");
        assert!(exists(&base, mine.name()).await, "this run's is kept");
    }
    pg_schema::drop_schema(&base, &dead).await.unwrap();
    pg_schema::drop_schema(&base, &live).await.unwrap();
}

/// Every SQLite table is `STRICT` (review F16): a column takes only its
/// declared type, as Postgres does (AD-27).
#[tokio::test]
async fn every_sqlite_table_is_strict() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.db");
    SqlStore::open(
        &StoreTarget::Sqlite {
            path: path.clone(),
            readers: 1,
        },
        T0,
    )
    .await
    .unwrap();
    let url = format!("sqlite://{}", path.display());
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(&url).await.unwrap();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(rows.iter().any(|(n, _)| n == "binary_demands"));
    let loose: Vec<&str> = rows
        .iter()
        .filter(|(_, sql)| !sql.trim_end().ends_with("STRICT"))
        .map(|(n, _)| n.as_str())
        .collect();
    assert!(loose.is_empty(), "tables without STRICT: {loose:?}");
}

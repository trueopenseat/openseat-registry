//! Runs the store conformance suite on SQLite, and on Postgres when
//! `REGISTRY_TEST_POSTGRES_URL` names a database the test may create
//! schemas in (CI sets it; a missing variable skips only the Postgres run,
//! and says so).

use registry_store::{SqlStore, StoreError, StoreMeta, StoreTarget};
use std::sync::Arc;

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
    registry_store::conformance::run(|| {
        let base = base.clone();
        async move { open_fresh_postgres(&base).await }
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
        [1, 2, 3, 4, 5, 6, 99],
        "an additive newer migration is compatible"
    );
    s.record_fake_migration(100, 100, T0).await.unwrap();
    s.close().await;
    drop(s);
    assert_eq!(
        SqlStore::open(&target, T0).await.err(),
        Some(StoreError::SchemaTooNew { db: 100, binary: 6 })
    );
}

#[tokio::test]
async fn postgres_reopens_without_reapplying_and_refuses_a_newer_schema() {
    let Some(base) = postgres_url() else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return;
    };
    let (url, _) = fresh_schema(&base).await;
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
        Some(StoreError::SchemaTooNew { db: 100, binary: 6 })
    );
}

fn postgres_url() -> Option<String> {
    std::env::var("REGISTRY_TEST_POSTGRES_URL")
        .ok()
        .filter(|u| !u.is_empty())
}

/// A new schema in the test database and a URL whose connections use it.
async fn fresh_schema(base: &str) -> (String, String) {
    use sqlx::Connection;
    sqlx::any::install_default_drivers();
    let schema = format!("t{}", uuid_like());
    let mut conn = sqlx::AnyConnection::connect(base).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    let sep = if base.contains('?') { '&' } else { '?' };
    (
        format!("{base}{sep}options=-c%20search_path%3D{schema}"),
        schema,
    )
}

async fn open_fresh_postgres(base: &str) -> SqlStore {
    let (url, _) = fresh_schema(base).await;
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

fn uuid_like() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{nanos:x}{}{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

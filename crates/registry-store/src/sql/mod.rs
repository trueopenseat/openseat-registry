//! The SQL implementation of the store, for SQLite and Postgres.
//!
//! One body of portable SQL (spine AD-3: `INSERT … ON CONFLICT …
//! RETURNING`, JSON as text, partial indexes) runs on both backends through
//! sqlx's `Any` driver, with `$N` placeholders that both accept. The few
//! dialect differences stay here: `max` versus `GREATEST` in the event
//! counter, `FOR UPDATE SKIP LOCKED` in the job claim, the advisory lock that
//! serialises migrations on Postgres, and schema introspection.
//!
//! SQLite keeps the Hub's shape: one writer connection (every write waits
//! its turn here, never `SQLITE_BUSY`), a read-only pool, WAL, and a lock
//! file that keeps a second process off the database.

mod build;
mod bulk;
mod downloads;
mod federation;
mod fleet;
mod identity;
mod imports;
mod jobs;
mod lifecycle;
mod links;
mod meta;
mod orgs;
mod policies;
mod rows;
mod scanners;
mod seeds;
mod trust;
mod upstream;
mod views;

use crate::model::{AppliedMigration, NewEvent, NewJob, Opening, Outbox};
use crate::repo::{StoreError, StoreResult};
use registry_types::Millis;
use registry_types::id::{EventId, RowId};
use sqlx::any::{AnyPoolOptions, AnyRow};
use sqlx::{Any, AnyPool, Executor, Row, Transaction};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The migrations of one backend, in order: (number, SQL). Forward-only:
/// a file is never changed after a release contains it. Each file starts
/// with `-- min_compatible: N`.
const SQLITE_MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../../migrations/sqlite/0001_core.sql")),
    (2, include_str!("../../migrations/sqlite/0002_proxy.sql")),
    (
        3,
        include_str!("../../migrations/sqlite/0003_upstream_checks_and_seeds.sql"),
    ),
    (
        4,
        include_str!("../../migrations/sqlite/0004_virtual_snapshots.sql"),
    ),
    (
        5,
        include_str!("../../migrations/sqlite/0005_virtual_config_history.sql"),
    ),
    (6, include_str!("../../migrations/sqlite/0006_identity.sql")),
    (
        7,
        include_str!("../../migrations/sqlite/0007_sessions_and_logs.sql"),
    ),
    (8, include_str!("../../migrations/sqlite/0008_trust.sql")),
    // 0009 was reserved for story 2.3, which merged after 0010 and took
    // 0011; 0009 stays unused. A number is always higher than every one
    // merged before it (`cargo xtask migrations`): a store runs a lower one
    // too, but a build that lacks it would pass for one that has it.
    (
        10,
        include_str!("../../migrations/sqlite/0010_policies.sql"),
    ),
    (
        11,
        include_str!("../../migrations/sqlite/0011_federation.sql"),
    ),
    (
        12,
        include_str!("../../migrations/sqlite/0012_feed_quarantine.sql"),
    ),
    // 0013 was left to story 4.3; 0014 is story 5.1's, 0015 story 7.1's,
    // 0016 story 7.2's (0017 is story 5.2's).
    (
        14,
        include_str!("../../migrations/sqlite/0014_upstream_meta.sql"),
    ),
    (
        15,
        include_str!("../../migrations/sqlite/0015_upstream_file_metadata.sql"),
    ),
    (
        16,
        include_str!("../../migrations/sqlite/0016_attestations_and_sboms.sql"),
    ),
    (
        17,
        include_str!("../../migrations/sqlite/0017_ppm_demand_and_imports.sql"),
    ),
    // 0018 is reserved for E08 story 8.1; 0019 is E06 story 6.1's.
    (19, include_str!("../../migrations/sqlite/0019_builds.sql")),
    // 0020 is E09 story 9.1's; 0021 is E06 story 6.2's.
    (
        21,
        include_str!("../../migrations/sqlite/0021_build_scheduling.sql"),
    ),
    // 0022 to 0024 are unused; 0025 is E06 story 6.3's.
    (
        25,
        include_str!("../../migrations/sqlite/0025_build_triage.sql"),
    ),
    // 0026 is E06 story 6.4's.
    (
        26,
        include_str!("../../migrations/sqlite/0026_binary_imports.sql"),
    ),
    // 0027: failed build keys reopened (rulings F511 to F520).
    (
        27,
        include_str!("../../migrations/sqlite/0027_build_reopens.sql"),
    ),
    // 0028 is E09 story 3's.
    (
        28,
        include_str!("../../migrations/sqlite/0028_upstream_files_by_url.sql"),
    ),
    // 0029 is E06 story 6.7's.
    (
        29,
        include_str!("../../migrations/sqlite/0029_superseded_binaries.sql"),
    ),
    // 0030 is the fleet floor's (story 6.7); a renumbering at merge changes
    // `level::FLEET` with it.
    (
        30,
        include_str!("../../migrations/sqlite/0030_fleet_nodes.sql"),
    ),
    // 0031 is E09 story 4's.
    (
        31,
        include_str!("../../migrations/sqlite/0031_file_links.sql"),
    ),
];
const POSTGRES_MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../../migrations/postgres/0001_core.sql")),
    (2, include_str!("../../migrations/postgres/0002_proxy.sql")),
    (
        3,
        include_str!("../../migrations/postgres/0003_upstream_checks_and_seeds.sql"),
    ),
    (
        4,
        include_str!("../../migrations/postgres/0004_virtual_snapshots.sql"),
    ),
    (
        5,
        include_str!("../../migrations/postgres/0005_virtual_config_history.sql"),
    ),
    (
        6,
        include_str!("../../migrations/postgres/0006_identity.sql"),
    ),
    (
        7,
        include_str!("../../migrations/postgres/0007_sessions_and_logs.sql"),
    ),
    (8, include_str!("../../migrations/postgres/0008_trust.sql")),
    (
        10,
        include_str!("../../migrations/postgres/0010_policies.sql"),
    ),
    (
        11,
        include_str!("../../migrations/postgres/0011_federation.sql"),
    ),
    (
        12,
        include_str!("../../migrations/postgres/0012_feed_quarantine.sql"),
    ),
    // 0013 was left to story 4.3; 0014 is story 5.1's, 0015 story 7.1's,
    // 0016 story 7.2's (0017 is story 5.2's).
    (
        14,
        include_str!("../../migrations/postgres/0014_upstream_meta.sql"),
    ),
    (
        15,
        include_str!("../../migrations/postgres/0015_upstream_file_metadata.sql"),
    ),
    (
        16,
        include_str!("../../migrations/postgres/0016_attestations_and_sboms.sql"),
    ),
    (
        17,
        include_str!("../../migrations/postgres/0017_ppm_demand_and_imports.sql"),
    ),
    // 0018 is reserved for E08 story 8.1; 0019 is E06 story 6.1's.
    (
        19,
        include_str!("../../migrations/postgres/0019_builds.sql"),
    ),
    // 0020 is E09 story 9.1's; 0021 is E06 story 6.2's.
    (
        21,
        include_str!("../../migrations/postgres/0021_build_scheduling.sql"),
    ),
    // 0022 to 0024 are unused; 0025 is E06 story 6.3's.
    (
        25,
        include_str!("../../migrations/postgres/0025_build_triage.sql"),
    ),
    // 0026 is E06 story 6.4's.
    (
        26,
        include_str!("../../migrations/postgres/0026_binary_imports.sql"),
    ),
    // 0027: failed build keys reopened (rulings F511 to F520).
    (
        27,
        include_str!("../../migrations/postgres/0027_build_reopens.sql"),
    ),
    // 0028 is E09 story 3's.
    (
        28,
        include_str!("../../migrations/postgres/0028_upstream_files_by_url.sql"),
    ),
    // 0029 is E06 story 6.7's.
    (
        29,
        include_str!("../../migrations/postgres/0029_superseded_binaries.sql"),
    ),
    // 0030 is the fleet floor's (story 6.7); a renumbering at merge changes
    // `level::FLEET` with it.
    (
        30,
        include_str!("../../migrations/postgres/0030_fleet_nodes.sql"),
    ),
    // 0031 is E09 story 4's.
    (
        31,
        include_str!("../../migrations/postgres/0031_file_links.sql"),
    ),
];

/// Serialises migrations between Postgres replicas (`pg_advisory_xact_lock`).
const MIGRATION_LOCK: i64 = 0x6f73_7272_6d69_6772;

/// Postgres ends a session whose transaction has stood still for so long
/// (nothing here waits for anything but the database inside one). So what a
/// paused process had open can not be committed once it is no longer counted
/// (`NODE_LIVE_MS`) and the fleet floor may have passed it.
const IDLE: &str = "SET idle_in_transaction_session_timeout = '30s'";

/// Which database a store runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

impl Backend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Backend::Sqlite => "sqlite",
            Backend::Postgres => "postgres",
        }
    }

    fn migrations(self) -> &'static [(i64, &'static str)] {
        match self {
            Backend::Sqlite => SQLITE_MIGRATIONS,
            Backend::Postgres => POSTGRES_MIGRATIONS,
        }
    }
}

/// Where the store lives.
#[derive(Clone, Debug)]
pub enum StoreTarget {
    /// One SQLite file, used by this process alone.
    Sqlite { path: PathBuf, readers: u32 },
    /// A Postgres database (URL with credentials; never logged).
    Postgres { url: String, max_connections: u32 },
}

/// A store over SQLite or Postgres.
#[derive(Clone)]
pub struct SqlStore {
    pub(crate) backend: Backend,
    pub(crate) writer: AnyPool,
    pub(crate) readers: AnyPool,
    /// This process as `nodes` records it.
    pub(crate) node: Arc<Node>,
    /// Asked before every write ([`WriteGate`]).
    gate: Arc<std::sync::OnceLock<WriteGate>>,
    _process_lock: Option<Arc<File>>,
}

/// Whether this process may write now: `Ok`, or why not. A process the fleet
/// floor may have passed (E06 story 6.7) must not go on with a job or a
/// sweep it began before; here every step of each passes by.
pub type WriteGate =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = StoreResult<()>> + Send>> + Send + Sync>;

/// The process that opened the store.
pub(crate) struct Node {
    pub(crate) id: RowId,
    pub(crate) opening: Opening,
    /// What `level` starts from: the newest migration it knows.
    pub(crate) newest: i64,
    /// [`SqlStore::node_level`].
    level: std::sync::atomic::AtomicI64,
    /// The lowest migration below `newest` that the store has and this build
    /// does not; 0: none.
    missing: std::sync::atomic::AtomicI64,
}

impl Node {
    pub(crate) fn level(&self) -> i64 {
        self.level.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether this build has migration `number`.
    fn knows(&self, backend: Backend, number: i64) -> bool {
        if number == self.opening.test_lacks.unwrap_or(i64::MIN) {
            return false;
        }
        number <= self.opening.test_level.unwrap_or(i64::MIN)
            || backend.migrations().iter().any(|(n, _)| *n == number)
    }

    /// Takes the numbers `applied` to the store: the level ends below the
    /// first one this build does not have. A number merged after a higher one
    /// is applied all the same, by the builds that have it, and one that has
    /// only the higher does not know its data. Never up again: what a store
    /// has applied stays.
    pub(crate) fn see(&self, backend: Backend, applied: &[i64]) -> i64 {
        let missing = applied.iter().filter(|n| !self.knows(backend, **n)).min();
        if let Some(missing) = missing {
            if *missing < self.newest {
                self.missing
                    .store(*missing, std::sync::atomic::Ordering::SeqCst);
            }
            let below = applied.iter().filter(|n| *n < missing).max();
            let level = below.copied().unwrap_or(0).min(self.newest);
            self.level
                .fetch_min(level, std::sync::atomic::Ordering::SeqCst);
        }
        self.level()
    }

    fn new(backend: Backend, opening: &Opening) -> Self {
        let newest = opening
            .test_level
            .unwrap_or_else(|| SqlStore::newest_migration(backend));
        Self {
            id: RowId::new(),
            newest,
            level: newest.into(),
            missing: 0.into(),
            opening: opening.clone(),
        }
    }
}

impl std::fmt::Debug for SqlStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlStore")
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}

impl SqlStore {
    /// Opens the store, creating a SQLite file if absent, and applies
    /// pending migrations. Fails with [`StoreError::SchemaTooNew`] if the
    /// database holds a migration this binary cannot run on, and with
    /// [`StoreError::Unavailable`] if another process has the SQLite file.
    pub async fn open(target: &StoreTarget, now: Millis) -> StoreResult<SqlStore> {
        Self::open_as(target, &Opening::default(), now).await
    }

    /// [`Self::open`] by a process that says who it is. It is recorded in
    /// `nodes` before this returns, whoever it is, so that the fleet floor
    /// never rises past a process that has the store open.
    pub async fn open_as(
        target: &StoreTarget,
        opening: &Opening,
        now: Millis,
    ) -> StoreResult<SqlStore> {
        sqlx::any::install_default_drivers();
        let store = match target {
            StoreTarget::Sqlite { path, readers } => {
                Self::open_sqlite(path, *readers, opening, now).await?
            }
            StoreTarget::Postgres {
                url,
                max_connections,
            } => Self::open_postgres(url, *max_connections, opening, now).await?,
        };
        // Migrated and recorded are two commits: the record waits for a
        // raise in progress, which may itself wait for a table a migration
        // holds. The floor is read again with the record, and nothing is
        // served in between.
        let floor = store.beat(now).await?;
        if floor > store.node_level() {
            let e = store.too_new(floor);
            store.close().await;
            return Err(e);
        }
        Ok(store)
    }

    async fn open_sqlite(
        path: &Path,
        readers: u32,
        opening: &Opening,
        now: Millis,
    ) -> StoreResult<SqlStore> {
        let node = Node::new(Backend::Sqlite, opening);
        let process_lock = lock_for_this_process(path)?;
        let url = format!("sqlite://{}", encode_path(path));
        let writer = AnyPoolOptions::new()
            .max_connections(1)
            .after_connect(|conn, _| {
                Box::pin(async move {
                    conn.execute(
                        "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; \
                         PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;",
                    )
                    .await?;
                    Ok(())
                })
            })
            .connect(&format!("{url}?mode=rwc"))
            .await
            .map_err(map_error)?;
        migrate(&writer, Backend::Sqlite, node.newest, now).await?;
        let readers = AnyPoolOptions::new()
            .max_connections(readers.max(1))
            .after_connect(|conn, _| {
                Box::pin(async move {
                    conn.execute("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")
                        .await?;
                    Ok(())
                })
            })
            .connect(&format!("{url}?mode=ro"))
            .await
            .map_err(map_error)?;
        Ok(SqlStore {
            backend: Backend::Sqlite,
            writer,
            readers,
            node: Arc::new(node),
            gate: Arc::default(),
            _process_lock: Some(Arc::new(process_lock)),
        })
    }

    async fn open_postgres(
        url: &str,
        max: u32,
        opening: &Opening,
        now: Millis,
    ) -> StoreResult<SqlStore> {
        let node = Node::new(Backend::Postgres, opening);
        let pool = AnyPoolOptions::new()
            .max_connections(max.max(2))
            .acquire_timeout(Duration::from_secs(10))
            .after_connect(|conn, _| {
                Box::pin(async move {
                    conn.execute(IDLE).await?;
                    Ok(())
                })
            })
            .connect(url)
            .await
            .map_err(|e| StoreError::Unavailable(redact_url_error(&e.to_string(), url)))?;
        migrate(&pool, Backend::Postgres, node.newest, now).await?;
        Ok(SqlStore {
            backend: Backend::Postgres,
            writer: pool.clone(),
            readers: pool,
            node: Arc::new(node),
            gate: Arc::default(),
            _process_lock: None,
        })
    }

    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// This process's level in this store: the newest migration it knows, or
    /// the one before the first that the store has and it does not.
    pub fn node_level(&self) -> i64 {
        self.node.level()
    }

    /// Why a process of this build may not have this store open, whose floor
    /// is `floor`.
    pub fn too_new(&self, floor: i64) -> StoreError {
        let missing = self.node.missing.load(std::sync::atomic::Ordering::SeqCst);
        StoreError::SchemaTooNew {
            db: floor,
            binary: self.node_level(),
            missing: (missing > 0 && floor <= self.node.newest).then_some(missing),
        }
    }

    /// The newest migration this binary knows.
    pub fn newest_migration(backend: Backend) -> i64 {
        let m = backend.migrations();
        m[m.len() - 1].0
    }

    /// Closes the connections. Outstanding clones stop working.
    pub async fn close(&self) {
        self.writer.close().await;
        self.readers.close().await;
    }

    /// For the load suite's calibration probe: the writer pool, the one
    /// the download log commits through.
    #[doc(hidden)]
    pub fn writer_pool(&self) -> &AnyPool {
        &self.writer
    }

    /// For tests of the migration rules: records a migration as applied
    /// without running it.
    #[doc(hidden)]
    pub async fn record_fake_migration(
        &self,
        number: i64,
        min_compatible: i64,
        now: Millis,
    ) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO schema_migrations (number, applied_at, min_compatible) VALUES ($1, $2, $3)",
        )
        .bind(number)
        .bind(now)
        .bind(min_compatible)
        .execute(&self.writer)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    /// Sets, once, what every clone of this store asks before it writes.
    pub fn set_write_gate(&self, gate: WriteGate) {
        let _ = self.gate.set(gate);
    }

    pub(crate) async fn may_write(&self) -> StoreResult<()> {
        match self.gate.get() {
            Some(gate) => gate().await,
            None => Ok(()),
        }
    }

    pub(crate) async fn begin(&self) -> StoreResult<Transaction<'static, Any>> {
        self.may_write().await?;
        self.begin_ungated().await
    }

    /// [`Self::begin`] for what a process below the floor may still write:
    /// its own record, and the log of the downloads it has served.
    pub(crate) async fn begin_ungated(&self) -> StoreResult<Transaction<'static, Any>> {
        openseat_telemetry::store_transaction();
        self.writer.begin().await.map_err(map_error)
    }

    /// Begins a transaction that may write events. On Postgres it takes the
    /// event counter row's lock first, so every such transaction locks rows
    /// in one order (counter, then domain rows) and two of them can never
    /// deadlock; commit order stays `seq` order (AD-26). SQLite has one
    /// writer and needs nothing.
    pub(crate) async fn begin_write(&self) -> StoreResult<Transaction<'static, Any>> {
        let mut tx = self.begin().await?;
        if self.backend == Backend::Postgres {
            sqlx::query("SELECT value FROM event_seq WHERE id = 1 FOR UPDATE")
                .execute(&mut *tx)
                .await
                .map_err(map_error)?;
        }
        Ok(tx)
    }

    /// The fence of a scheduler-only write (AD-40), checked inside its
    /// transaction: the lease must be held with this fencing number and
    /// unexpired, else [`StoreError::FencedOut`]. On Postgres the lease row
    /// is share-locked, so a takeover (`acquire_lease` updates the row)
    /// waits until this transaction ends and cannot slip in between the
    /// check and the write; SQLite has one writer.
    pub(crate) async fn check_fence(
        &self,
        tx: &mut Transaction<'static, Any>,
        fence: crate::model::Fence<'_>,
        now: Millis,
    ) -> StoreResult<()> {
        let lock = match self.backend {
            Backend::Postgres => " FOR SHARE",
            Backend::Sqlite => "",
        };
        let held = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT fencing FROM leases WHERE name = $1 AND fencing = $2 AND expires_at > $3{lock}"
        )))
        .bind(fence.lease.to_owned())
        .bind(fence.fencing)
        .bind(now)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_error)?;
        if held.is_none() {
            return Err(StoreError::FencedOut);
        }
        Ok(())
    }

    /// Written after a text operand: compares by its bytes. SQLite does
    /// (its columns' `BINARY`); Postgres goes by the database's collation,
    /// and some order hex digits differently (Danish has `aa` after `z`).
    pub(crate) fn bytewise(&self) -> &'static str {
        match self.backend {
            Backend::Sqlite => "",
            Backend::Postgres => " COLLATE \"C\"",
        }
    }

    /// `max(a, b)` of two integers in this dialect.
    pub(crate) fn greatest(&self) -> &'static str {
        match self.backend {
            Backend::Sqlite => "max",
            Backend::Postgres => "GREATEST",
        }
    }
}

/// Percent-encodes the characters SQLite URLs treat specially.
fn encode_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '%' | ' ' | '"' | '#' | '<' | '>' | '?' | '`' | '{' | '}' => {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            c if c.is_control() => {
                let mut buf = [0u8; 4];
                for b in c.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// Keeps the password of a connection URL out of an error message.
fn redact_url_error(message: &str, url: &str) -> String {
    if url.is_empty() {
        message.to_owned()
    } else {
        message.replace(url, "<database url>")
    }
}

/// Takes the lock that keeps a second process off the SQLite file (Hub).
fn lock_for_this_process(path: &Path) -> StoreResult<File> {
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".lock");
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| {
            StoreError::Unavailable(format!(
                "cannot open the lock file {}: {e}",
                Path::new(&lock_path).display()
            ))
        })?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(StoreError::Unavailable(format!(
            "another process has the database {} open",
            path.display()
        ))),
        Err(TryLockError::Error(e)) => Err(StoreError::Unavailable(format!(
            "cannot lock the database {}: {e}",
            path.display()
        ))),
    }
}

/// The `min_compatible` a migration file declares on its first line.
fn min_compatible(sql: &str) -> i64 {
    sql.lines()
        .next()
        .and_then(|l| l.strip_prefix("-- min_compatible:"))
        .and_then(|n| n.trim().parse().ok())
        .unwrap_or(i64::MAX)
}

/// Applies pending migrations, each with its record in one transaction
/// (AD-27). On Postgres the whole run holds an advisory lock, so one
/// replica migrates and the others wait and then find nothing to do.
async fn migrate(pool: &AnyPool, backend: Backend, level: i64, now: Millis) -> StoreResult<()> {
    let mut tx = pool.begin().await.map_err(map_error)?;
    if backend == Backend::Postgres {
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(MIGRATION_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
    }
    let int = match backend {
        Backend::Sqlite => "INTEGER",
        Backend::Postgres => "BIGINT",
    };
    let strict = if backend == Backend::Sqlite {
        " STRICT"
    } else {
        ""
    };
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            number {int} PRIMARY KEY NOT NULL,
            applied_at {int} NOT NULL,
            min_compatible {int} NOT NULL
        ){strict}"
    )))
    .execute(&mut *tx)
    .await
    .map_err(map_error)?;
    let applied = applied_migrations_on(&mut *tx).await?;
    let floor = applied.iter().map(|m| m.min_compatible).max();
    if let Some(floor) = floor.filter(|f| *f > level) {
        return Err(StoreError::SchemaTooNew {
            db: floor,
            binary: level,
            missing: None,
        });
    }
    let done: Vec<i64> = applied.iter().map(|m| m.number).collect();
    for (number, sql) in backend.migrations() {
        if done.contains(number) {
            continue;
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(*sql))
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query(
            "INSERT INTO schema_migrations (number, applied_at, min_compatible) VALUES ($1, $2, $3)",
        )
        .bind(*number)
        .bind(now)
        .bind(min_compatible(sql))
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
    }
    if applied.is_empty() {
        // A store born tracked: nothing that is not recorded in `nodes` has
        // opened it, and from now on nothing can.
        fleet::set_floor(&mut tx, crate::level::FLEET).await?;
    }
    tx.commit().await.map_err(map_error)?;
    Ok(())
}

pub(crate) async fn applied_migrations_on<'c, E>(on: E) -> StoreResult<Vec<AppliedMigration>>
where
    E: Executor<'c, Database = Any>,
{
    let rows = sqlx::query(
        "SELECT number, applied_at, min_compatible FROM schema_migrations ORDER BY number",
    )
    .fetch_all(on)
    .await
    .map_err(map_error)?;
    rows.iter()
        .map(|r| {
            Ok(AppliedMigration {
                number: get(r, "number")?,
                applied_at: get(r, "applied_at")?,
                min_compatible: get(r, "min_compatible")?,
            })
        })
        .collect()
}

/// SQLite's result code for a full disk; Postgres' SQLSTATE `disk_full`.
const SQLITE_FULL: &str = "13";
const PG_DISK_FULL: &str = "53100";

pub(crate) fn map_error(e: sqlx::Error) -> StoreError {
    if let sqlx::Error::Database(db) = &e {
        if db.is_unique_violation() {
            return StoreError::NameTaken;
        }
        if db.is_foreign_key_violation() {
            return StoreError::InUse;
        }
        let code = db.code();
        if code.as_deref() == Some(SQLITE_FULL) || code.as_deref() == Some(PG_DISK_FULL) {
            return StoreError::NoSpace;
        }
    }
    StoreError::Unavailable(e.to_string())
}

pub(crate) fn get<'r, T>(row: &'r AnyRow, column: &str) -> StoreResult<T>
where
    T: sqlx::Decode<'r, Any> + sqlx::Type<Any>,
{
    row.try_get(column).map_err(map_error)
}

/// A stored value that does not have the form its column must have.
pub(crate) fn corrupt(column: &str, value: &str) -> StoreError {
    StoreError::Unavailable(format!(
        "the database holds an invalid value in `{column}`: `{value}`"
    ))
}

/// Reads a text column and parses it.
pub(crate) fn parsed<T: std::str::FromStr>(row: &AnyRow, column: &str) -> StoreResult<T> {
    let text: String = get(row, column)?;
    text.parse().map_err(|_| corrupt(column, &text))
}

/// Reads a nullable text column and parses it.
pub(crate) fn parsed_opt<T: std::str::FromStr>(
    row: &AnyRow,
    column: &str,
) -> StoreResult<Option<T>> {
    let text: Option<String> = get(row, column)?;
    text.map(|t| t.parse().map_err(|_| corrupt(column, &t)))
        .transpose()
}

/// Reads a text column that holds one of a fixed set of words.
pub(crate) fn word<T>(row: &AnyRow, column: &str, parse: fn(&str) -> Option<T>) -> StoreResult<T> {
    let text: String = get(row, column)?;
    parse(&text).ok_or_else(|| corrupt(column, &text))
}

/// Reads a text column that holds JSON.
pub(crate) fn json(row: &AnyRow, column: &str) -> StoreResult<serde_json::Value> {
    let text: String = get(row, column)?;
    serde_json::from_str(&text).map_err(|_| corrupt(column, &text))
}

pub(crate) fn json_opt(row: &AnyRow, column: &str) -> StoreResult<Option<serde_json::Value>> {
    let text: Option<String> = get(row, column)?;
    text.map(|t| serde_json::from_str(&t).map_err(|_| corrupt(column, &t)))
        .transpose()
}

pub(crate) fn flag(row: &AnyRow, column: &str) -> StoreResult<bool> {
    let v: i64 = get(row, column)?;
    Ok(v != 0)
}

/// Writes the outbox inside `tx`: takes `events.len()` consecutive seqs from
/// the one counter row (AD-26), appends the events with `at` never behind
/// the previous event's, and enqueues the jobs. Returns the seqs in event
/// order.
pub(crate) async fn write_outbox(
    store: &SqlStore,
    tx: &mut Transaction<'static, Any>,
    outbox: &Outbox,
    now: Millis,
) -> StoreResult<Vec<i64>> {
    trust::apply(tx, &outbox.trust).await?;
    // After the caller's own, whose places in the list it knows.
    let refusals = build::untold_refusals(tx, &outbox.builds).await?;
    let events: Vec<&NewEvent> = outbox.events.iter().chain(&refusals).collect();
    let mut seqs = Vec::with_capacity(events.len());
    if !events.is_empty() {
        let n = i64::try_from(events.len()).unwrap_or(i64::MAX);
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE event_seq SET value = value + $1, last_at = {}(last_at, $2)
             WHERE id = 1 RETURNING value, last_at",
            store.greatest()
        )))
        .bind(n)
        .bind(now)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_error)?;
        let last: i64 = get(&row, "value")?;
        let at: i64 = get(&row, "last_at")?;
        for (i, e) in events.into_iter().enumerate() {
            let seq = last - n + 1 + i64::try_from(i).unwrap_or(0);
            insert_event(tx, seq, at, e).await?;
            seqs.push(seq);
        }
    }
    // A plan of a large closure asks for hundreds of builds, and every
    // write of the installation waits for this transaction: they are
    // written in sets (story 6.5, F483).
    let (builds, others): (Vec<&NewJob>, Vec<&NewJob>) =
        outbox.jobs.iter().partition(|j| jobs::in_sets(j));
    for job in others {
        jobs::enqueue(tx, job, now).await?;
    }
    // Boxed: most outboxes write neither, and every writer's future would
    // hold the state of both.
    let new = Box::pin(jobs::enqueue_builds(tx, &builds, now)).await?;
    Box::pin(build::apply(tx, &outbox.builds, &new, now)).await?;
    Ok(seqs)
}

async fn insert_event(
    tx: &mut Transaction<'static, Any>,
    seq: i64,
    at: Millis,
    e: &NewEvent,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO events (seq, id, type, at, principal_kind, principal_id, org_id, repo_id,
            subject_kind, subject_id, digest, package, reason, payload, principal_token_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
    )
    .bind(seq)
    .bind(EventId::new().to_string())
    .bind(e.event_type.clone())
    .bind(at)
    .bind(e.principal.kind.as_str())
    .bind(e.principal.id.clone())
    .bind(e.org_id.map(|i| i.to_string()))
    .bind(e.repo_id.map(|i| i.to_string()))
    .bind(e.subject_kind.clone())
    .bind(e.subject_id.clone())
    .bind(e.digest.map(|d| d.to_string()))
    .bind(e.package.clone())
    .bind(e.reason.clone())
    .bind(e.payload.to_string())
    .bind(e.principal.token_id.clone())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

/// An outbox holding only a `job.dead` event for `job`.
pub(crate) fn dead_event(job: &crate::model::Job, error: &str) -> NewEvent {
    let mut e = NewEvent::new(
        registry_types::event::JOB_DEAD,
        &registry_types::Principal::scheduler(),
        registry_types::event::subject::JOB,
        job.id,
        serde_json::json!({
            "job_id": job.id.to_string(),
            "kind": job.kind,
            "attempts": job.attempts,
            "last_error": error,
        }),
    );
    e.repo_id = job.repo_id;
    e.digest = job.subject_digest;
    // Code review 10.2 F295: a dead package render names its package, so
    // the event says which documents stay as they were.
    e.package = job
        .payload
        .get("package")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    e
}

pub(crate) use rows::*;

#[doc(hidden)]
pub use lifecycle::digest_statements;

#[cfg(test)]
mod tests {
    use super::*;

    /// AD-20, AD-27 (story 1.4 rolling upgrades): a replica of the previous
    /// build keeps running while the next one migrates, so every migration
    /// after the first declares a `min_compatible` below its own number,
    /// and both backends declare the same.
    #[test]
    fn every_migration_keeps_the_previous_build_running() {
        for backend in [Backend::Sqlite, Backend::Postgres] {
            let m = backend.migrations();
            let mut prev = 0;
            for (n, sql) in m {
                // In order; a number may be skipped (0009, reserved for
                // story 2.3, which merged as 0011), never reused.
                assert!(*n > prev, "{backend:?} {n} numbered in order");
                prev = *n;
                let mc = min_compatible(sql);
                assert!(mc >= 1, "{backend:?} {n} declares min_compatible");
                if *n > 1 {
                    assert!(mc < *n, "{backend:?} migration {n} has min_compatible {mc}");
                }
            }
        }
        let pairs = SQLITE_MIGRATIONS.iter().zip(POSTGRES_MIGRATIONS);
        assert_eq!(SQLITE_MIGRATIONS.len(), POSTGRES_MIGRATIONS.len());
        for ((n, s), (m, p)) in pairs {
            assert_eq!((n, min_compatible(s)), (m, min_compatible(p)));
        }
    }

    /// AD-28 (E06 story 6.7): a superseded decision has `current = 2`, and a
    /// dated view still serves its bytes. A query that says `current = 1`
    /// passes it by: right for what holds a file name now, wrong for
    /// whatever holds, judges or scans bytes that can still be downloaded
    /// (`current IN (1, 2)`). So each new one is a choice: make it, then
    /// change the number here.
    #[test]
    fn a_query_of_current_decisions_is_a_choice() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/sql");
        let mut found = std::collections::BTreeMap::new();
        for f in std::fs::read_dir(dir).unwrap() {
            let f = f.unwrap();
            let name = f.file_name().into_string().unwrap();
            let text = std::fs::read_to_string(f.path()).unwrap();
            // This file's own words are not queries.
            let n = text.matches("current = 1").count();
            if n > 0 && name != "mod.rs" {
                found.insert(name, n);
            }
        }
        let chosen = [
            ("build.rs", 16),
            ("imports.rs", 1),
            ("jobs.rs", 1),
            ("lifecycle.rs", 15),
            ("meta.rs", 1),
            ("policies.rs", 1),
            ("views.rs", 2),
        ];
        assert_eq!(
            found,
            chosen.map(|(f, n)| (f.to_owned(), n)).into(),
            "a query with `current = 1` came or went: see this test's comment"
        );
    }

    /// Story 6.5: what a build plan asks for each file, the scheduler on
    /// each tick, the scope pass for each page and a package render is served by an index
    /// whatever the store holds.
    /// Neither may read all decisions of a repository, or all jobs.
    #[tokio::test]
    async fn frequent_queries_have_their_index() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.db");
        let target = StoreTarget::Sqlite { path, readers: 1 };
        let s = SqlStore::open(&target, 1).await.unwrap();
        for (sql, indexes) in [
            (
                lifecycle::current_file_sql(),
                &["decisions_file_claim", "decisions_repo_state"][..],
            ),
            (
                lifecycle::decisions_sql(true),
                &["decisions_file_claim", "decisions_repo_state"][..],
            ),
            (jobs::expired_sql(), &["jobs_reap"][..]),
            (jobs::LEASED_OF_KIND.to_owned(), &["jobs_reap"][..]),
            // The primary key, from the last id on.
            (
                build::plannable_sql(&[crate::PlannedSources {
                    repo_type: "cran".to_owned(),
                    dir: String::new(),
                    all_of_proxies: false,
                }]),
                &["decisions USING INDEX sqlite_autoindex_decisions_1 (id>?)"][..],
            ),
        ] {
            let plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
                "EXPLAIN QUERY PLAN {}",
                (1..6).fold(sql, |q, n| q.replace(&format!("${n}"), "'1'"))
            )))
            .fetch_all(&s.readers)
            .await
            .unwrap()
            .iter()
            .map(|r| r.try_get::<String, _>("detail").unwrap())
            .collect();
            let used = |i: &str| plan.iter().any(|l| l.contains("SEARCH") && l.contains(i));
            assert!(indexes.iter().all(|i| used(i)), "{plan:#?}");
        }
    }

    /// Story 6.7: what the planner asks for each binary that a quarantine
    /// holds, and for each page of them, reads no table whole whatever the
    /// store holds. (On Postgres, whose plans depend on the data, the walk was
    /// measured: see the plan of the story.)
    #[tokio::test]
    async fn what_a_quarantine_asks_has_its_index() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.db");
        let target = StoreTarget::Sqlite { path, readers: 1 };
        let s = SqlStore::open(&target, 1).await.unwrap();
        for sql in [
            build::HOLDERS.to_owned(),
            build::HELD_BY.to_owned(),
            build::MISSING.to_owned(),
            // The coverage report's: the events by their type, and for each
            // the decisions and dependencies by their keys.
            build::REFUSED.to_owned(),
            build::unpublishable_sql(2),
            build::built_with_sql(false),
            build::built_with_sql(true),
        ] {
            let sql = (1..4).fold(sql, |q, n| q.replace(&format!("${n}"), "'1'"));
            let rows = sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")))
                .fetch_all(&s.readers)
                .await
                .unwrap();
            let plan: Vec<String> = rows.iter().map(|r| get(r, "detail").unwrap()).collect();
            assert!(plan.iter().any(|l| l.contains("SEARCH")), "{plan:#?}");
            // The window itself (`w`) is read whole.
            let scans = plan
                .iter()
                .filter(|l| l.starts_with("SCAN") && *l != "SCAN w");
            assert_eq!(scans.count(), 0, "{plan:#?}");
            // What a repository quarantines or does not publish of a build is
            // asked by the digest of each dependency, never by going through
            // all that it quarantines or publishes.
            if sql.contains("CROSS JOIN") {
                let by_digest = |l: &String| l.contains("artifacts_digest (digest=?)");
                assert!(plan.iter().any(by_digest), "{plan:#?}");
            }
            // Of many builds, in the order of the keys, with nothing to sort.
            if sql.contains("|| ''") {
                let by = plan.iter().find(|l| l.contains("build_deps")).unwrap();
                assert!(by.contains("(cache_key>?)"), "{plan:#?}");
            }
        }
    }
}

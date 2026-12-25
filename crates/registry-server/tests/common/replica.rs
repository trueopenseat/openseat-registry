//! An HA install for tests (story 1.4): several `openseat-registry serve`
//! processes of the test-fixtures binary over one fresh Postgres schema and
//! one S3 prefix on the S3-compatible test service. Needs
//! `REGISTRY_TEST_POSTGRES_URL` and `REGISTRY_TEST_S3_ENDPOINT` (with
//! `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`), else [`HaCluster::new`]
//! returns `None` and the caller skips (it fails instead when
//! `REGISTRY_TEST_REQUIRE_HA` is set; `registry_blob::conformance::skip`).
//! When the tests run as root the processes run as `nobody` (65534): the
//! registry is always started as a non-root user.

use super::pg_schema::Schema;
use super::{Backend, Reg, postgres_url};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const BIN: &str = env!("CARGO_BIN_EXE_openseat-registry");
pub const TOKEN: &str = "osr_hahahahahahahahahahahahahahahahahahahaha";
/// The uid processes run as when the tests run as root.
pub const NOBODY: u32 = 65534;

/// Whether this test process runs as root (`/proc/self/status` Uid).
pub fn running_as_root() -> bool {
    uid_of("self") == Some(0)
}

/// The real uid of a process, from `/proc/<pid>/status`.
pub fn uid_of(pid: &str) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|u| u.parse().ok())
}

/// The S3-compatible service of the tests, when configured.
pub fn s3_endpoint() -> Option<String> {
    std::env::var("REGISTRY_TEST_S3_ENDPOINT")
        .ok()
        .filter(|e| !e.is_empty())
}

pub fn s3_bucket() -> String {
    std::env::var("REGISTRY_TEST_S3_BUCKET")
        .ok()
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| "registry-test".to_owned())
}

/// Gives `path` (recursively) to `nobody` when running as root.
pub fn hand_to_nobody(path: &Path) {
    if !running_as_root() {
        return;
    }
    let ok = Command::new("chown")
        .args(["-R", &format!("{NOBODY}:{NOBODY}")])
        .arg(path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(ok, "chown {}", path.display());
}

/// The `[store]`, `[bootstrap]`, `[blob_urls]` and `[blobs]` tables of one
/// HA install, shared by its replicas.
pub struct HaCluster {
    pub dir: tempfile::TempDir,
    /// The Postgres URL with this install's schema.
    pub db_url: String,
    pub prefix: String,
    /// Dropped with the cluster and its last replica.
    pub schema: Arc<Schema>,
}

impl HaCluster {
    /// A fresh install (schema and S3 prefix), or `None` without Postgres
    /// or S3 configured.
    pub async fn new(label: &str) -> Option<HaCluster> {
        let (Some(base), Some(_)) = (postgres_url(), s3_endpoint()) else {
            registry_blob::conformance::skip(
                "REGISTRY_TEST_POSTGRES_URL or REGISTRY_TEST_S3_ENDPOINT",
            );
            return None;
        };
        let dir = tempfile::tempdir().unwrap();
        let schema = super::fresh_schema(&base).await;
        let db_url = schema.url();
        std::fs::write(dir.path().join("db-url"), &db_url).unwrap();
        std::fs::write(dir.path().join("admin.token"), TOKEN).unwrap();
        std::fs::write(dir.path().join("k1.key"), "cd".repeat(32)).unwrap();
        let prefix = format!(
            "{label}-{}-{}",
            std::process::id(),
            registry_types::id::RowId::new()
        );
        Some(HaCluster {
            dir,
            db_url,
            prefix,
            schema,
        })
    }

    /// The shared tables (no `[server]`, `[data]` or scanners).
    pub fn shared_text(&self) -> String {
        let d = self.dir.path();
        format!(
            r#"
[store]
backend = "postgres"
url_file = "{db}"
[bootstrap]
admin_token_file = "{token}"
[[blob_urls.keys]]
kid = "k1"
file = "{key}"
[blobs]
backend = "s3"
[blobs.s3]
bucket = "{bucket}"
prefix = "{prefix}"
endpoint = "{endpoint}"
path_style = true
[telemetry]
log_format = "text"
"#,
            db = d.join("db-url").display(),
            token = d.join("admin.token").display(),
            key = d.join("k1.key").display(),
            bucket = s3_bucket(),
            prefix = self.prefix,
            endpoint = s3_endpoint().unwrap(),
        )
    }

    /// The whole config of replica `name` (`timings` holds `[jobs]` and
    /// `[scheduler]`; `scanners` the scanner tables).
    pub fn config_text(&self, name: &str, timings: &str, scanners: &str) -> String {
        format!(
            "[server]\nlisten = \"127.0.0.1:0\"\ninstance_name = \"{name}\"\n[data]\ndir = \"{data}\"\n{timings}\n{scanners}\n{shared}",
            data = self.dir.path().join(name).display(),
            shared = self.shared_text()
        )
    }

    /// Starts replica `name` with these roles as a separate process.
    pub fn spawn(&self, name: &str, roles: &str, timings: &str, scanners: &str) -> Replica {
        let config = self.dir.path().join(format!("{name}.toml"));
        std::fs::write(&config, self.config_text(name, timings, scanners)).unwrap();
        hand_to_nobody(self.dir.path());
        let mut r = Replica::spawn(
            name,
            &config,
            roles,
            &self.dir.path().join(format!("{name}.log")),
        );
        r.schema = Some(self.schema.clone());
        r
    }

    /// A store handle on this install's schema (for fencing checks).
    pub async fn store(&self) -> registry_store::SqlStore {
        registry_store::SqlStore::open(
            &registry_store::StoreTarget::Postgres {
                url: self.db_url.clone(),
                max_connections: 2,
            },
            registry_types::time::now_ms(),
        )
        .await
        .unwrap()
    }

    /// The scheduler lease: (holder, fencing, expires_at).
    pub async fn scheduler_lease(&self) -> Option<(String, i64, i64)> {
        self.lease_row()
            .await
            .map(|l| (l.holder, l.fencing, l.expires_at))
    }

    /// The scheduler lease's row.
    pub async fn lease_row(&self) -> Option<LeaseRow> {
        use sqlx::{Connection, Row};
        // Idempotent; the harness no longer registers the Any drivers as a
        // side effect of creating the schema.
        sqlx::any::install_default_drivers();
        let mut conn = sqlx::AnyConnection::connect(&self.db_url).await.unwrap();
        let row = sqlx::query(
            "SELECT holder, fencing, expires_at, updated_at FROM leases WHERE name = 'scheduler'",
        )
        .fetch_optional(&mut conn)
        .await
        .unwrap();
        let _ = conn.close().await;
        row.map(|r| LeaseRow {
            holder: r.get(0),
            fencing: r.get(1),
            expires_at: r.get(2),
            updated_at: r.get(3),
        })
    }

    /// Waits for a valid scheduler lease held by a holder `ok` accepts.
    pub async fn wait_holder(
        &self,
        within: Duration,
        ok: impl Fn(&str) -> bool,
    ) -> (String, i64, Duration) {
        let (l, took) = self.wait_lease(within, ok).await;
        (l.holder, l.fencing, took)
    }

    /// As [`HaCluster::wait_holder`], with the lease row that was seen.
    pub async fn wait_lease(
        &self,
        within: Duration,
        ok: impl Fn(&str) -> bool,
    ) -> (LeaseRow, Duration) {
        let started = Instant::now();
        loop {
            if let Some(l) = self.lease_row().await
                && l.expires_at > registry_types::time::now_ms()
                && ok(&l.holder)
            {
                return (l, started.elapsed());
            }
            assert!(
                started.elapsed() < within,
                "no acceptable scheduler within {within:?}: {:?}",
                self.scheduler_lease().await
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// A client of replica `r` as the bootstrap admin.
    pub fn client(&self, r: &Replica) -> Reg {
        Reg::remote(&r.base, TOKEN, Backend::Postgres)
    }
}

/// A row of `leases`, its times on the registry's clock (ms).
#[derive(Clone, Debug)]
pub struct LeaseRow {
    pub holder: String,
    pub fencing: i64,
    pub expires_at: i64,
    /// When its holder asked for it last (`now` of the write, read before
    /// it waited for a connection, the row or the commit).
    pub updated_at: i64,
}

/// One `openseat-registry serve` process.
pub struct Replica {
    pub name: String,
    pub base: String,
    pub child: Child,
    pub log: PathBuf,
    /// The schema of its install, kept until this process is stopped.
    pub schema: Option<Arc<Schema>>,
}

impl Replica {
    /// Starts the binary with `config` and `roles` (e.g. `serve,scheduler`),
    /// as `nobody` when running as root, and waits for its address.
    pub fn spawn(name: &str, config: &Path, roles: &str, log: &Path) -> Replica {
        Self::spawn_with(name, config, roles, log, &[("OPENSEAT_LOG", "info")])
    }

    /// [`Replica::spawn`] with these environment variables.
    pub fn spawn_with(
        name: &str,
        config: &Path,
        roles: &str,
        log: &Path,
        env: &[(&str, &str)],
    ) -> Replica {
        Self::spawn_bin(Path::new(BIN), name, config, roles, log, env)
    }

    /// [`Replica::spawn_with`] of another build of the binary.
    pub fn spawn_bin(
        bin: &Path,
        name: &str,
        config: &Path,
        roles: &str,
        log: &Path,
        env: &[(&str, &str)],
    ) -> Replica {
        use std::os::unix::process::CommandExt;
        let err = std::fs::File::create(log).unwrap();
        let mut cmd = Command::new(bin);
        cmd.args(["serve", "--config"])
            .arg(config)
            .args(["--role", roles])
            .envs(env.iter().copied())
            .stdout(Stdio::piped())
            .stderr(err);
        if running_as_root() {
            cmd.uid(NOBODY).gid(NOBODY);
        }
        let mut child = cmd.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut lines = BufReader::new(stdout).lines();
        let first = match lines.next() {
            Some(Ok(l)) => l,
            _ => panic!(
                "{name} did not start: {}",
                std::fs::read_to_string(log).unwrap_or_default()
            ),
        };
        let addr = first
            .strip_prefix("openseat-registry listening on http://")
            .unwrap_or_else(|| panic!("{name}: unexpected first line {first}"))
            .to_owned();
        // Keep reading so the child never blocks on a full pipe.
        std::thread::spawn(move || for _ in lines {});
        Replica {
            name: name.to_owned(),
            base: format!("http://{addr}"),
            child,
            log: log.to_path_buf(),
            schema: None,
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// SIGKILL: no shutdown, no lease release.
    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Sends a signal by name (`STOP`, `CONT`, `TERM`).
    pub fn signal(&self, sig: &str) {
        let ok = Command::new("kill")
            .arg(format!("-{sig}"))
            .arg(self.pid().to_string())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "kill -{sig} {}", self.pid());
    }

    pub fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// The last `n` lines of its log.
    pub fn log_tail(&self, n: usize) -> String {
        let text = self.log_text();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(n)..].join("\n")
    }
}

impl Drop for Replica {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .arg("-CONT")
            .arg(self.child.id().to_string())
            .stderr(Stdio::null())
            .status();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

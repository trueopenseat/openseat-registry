//! Per-test Postgres schemas, shared by the store conformance tests and the
//! registry-server test harness (`#[path]`-included by both).
//!
//! [`fresh`] creates `e<epoch-ns><pid>` (19 digits of nanoseconds, then the
//! test process's pid) and returns a [`Schema`]; when its last `Arc` is
//! dropped (also while a panic unwinds) it runs `DROP SCHEMA … CASCADE`.
//!
//! A process that dies without unwinding (SIGKILL, abort, a timeout) leaves
//! its schemas behind, so the first [`fresh`] of each process sweeps
//! leftovers first. It only ever touches names this harness makes:
//!
//! * `e<19 digits><pid>` older than [`MAX_AGE`], or whose pid is no longer
//!   a running process when the database is on this machine (a loopback or
//!   socket URL): a concurrent run's schemas carry a live pid and are kept;
//! * `t<16 hex digits>…`, the store tests' earlier names, older than
//!   [`MAX_AGE`].

#![allow(dead_code)]

use sqlx::Connection;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Schemas older than this are swept whatever their pid.
pub const MAX_AGE: Duration = Duration::from_secs(3 * 60 * 60);

/// A test schema; dropped from the database when this is dropped.
pub struct Schema {
    base: String,
    name: String,
}

impl Schema {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `base` with this schema as the search path of its connections.
    pub fn url(&self) -> String {
        let sep = if self.base.contains('?') { '&' } else { '?' };
        format!("{}{sep}options=-c%20search_path%3D{}", self.base, self.name)
    }
}

impl std::fmt::Debug for Schema {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Schema").field(&self.name).finish()
    }
}

impl Drop for Schema {
    /// Drop runs in async code (often on the test's runtime thread), so the
    /// DROP runs on a thread of its own with its own runtime, and this
    /// waits for it. It never panics: a failure is reported, and the next
    /// run's sweep removes what is left.
    fn drop(&mut self) {
        let base = self.base.clone();
        let name = self.name.clone();
        let done = std::thread::Builder::new()
            .name(format!("drop-{name}"))
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                rt.block_on(drop_schema(&base, &name))
            })
            .map_err(|e| e.to_string())
            .and_then(|h| h.join().unwrap_or_else(|_| Err("panicked".into())));
        if let Err(e) = done {
            eprintln!("test schema {} was not dropped: {e}", self.name);
        }
    }
}

/// Creates a new schema in the database at `base` (sweeping leftovers
/// first, once per process).
pub async fn fresh(base: &str) -> Arc<Schema> {
    static SWEPT: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    SWEPT.get_or_init(|| sweep(base)).await;
    let name = next_name();
    let mut conn = connect(base).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {name}")))
        .execute(&mut conn)
        .await
        .unwrap();
    let _ = conn.close().await;
    Arc::new(Schema {
        base: base.to_owned(),
        name,
    })
}

pub fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

/// `e<ns><pid>`, the nanoseconds strictly increasing within the process so
/// two schemas never share a name.
pub fn next_name() -> String {
    static LAST: Mutex<u128> = Mutex::new(0);
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let ns = now_ns().max(*last + 1);
    *last = ns;
    format!("e{ns:019}{}", std::process::id())
}

/// What a harness schema name says: (created at, ns since the epoch; the
/// pid that made it, when the name records one).
pub fn parse(name: &str) -> Option<(u128, Option<u32>)> {
    if let Some(rest) = name.strip_prefix('e') {
        if rest.len() < 20 || !rest.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let ns = rest[..19].parse().ok()?;
        return Some((ns, Some(rest[19..].parse().ok()?)));
    }
    let rest = name.strip_prefix('t')?;
    if rest.len() < 17 || !rest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((u128::from_str_radix(&rest[..16], 16).ok()?, None))
}

/// Whether a schema named `name` is a leftover to sweep, at `now` (ns),
/// with `alive` telling whether a pid runs (`None`: cannot tell here).
pub fn is_stale(name: &str, now: u128, alive: &dyn Fn(u32) -> Option<bool>) -> bool {
    let Some((ns, pid)) = parse(name) else {
        return false;
    };
    if now.saturating_sub(ns) > MAX_AGE.as_nanos() {
        return true;
    }
    match pid {
        Some(pid) if pid != std::process::id() => alive(pid) == Some(false),
        _ => false,
    }
}

/// Whether `pid` runs on this machine; `None` without `/proc` or when the
/// database is elsewhere (pids from another machine mean nothing here).
fn pid_alive(local_db: bool, pid: u32) -> Option<bool> {
    let proc = std::path::Path::new("/proc");
    if !local_db || !proc.join("self").exists() {
        return None;
    }
    Some(proc.join(pid.to_string()).exists())
}

/// Whether the URL names a server on this machine (loopback or a socket).
pub fn is_local(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    host.is_empty() || host == "localhost" || host == "::1" || host.starts_with("127.")
}

/// Drops the leftovers of earlier runs (see the module doc).
pub async fn sweep(base: &str) {
    let Ok(mut conn) = connect(base).await else {
        return;
    };
    let names: Vec<String> = match sqlx::query_scalar(
        "SELECT nspname::text FROM pg_namespace \
         WHERE nspname ~ '^e[0-9]{20,}$' OR nspname ~ '^t[0-9a-f]{17,}$'",
    )
    .fetch_all(&mut conn)
    .await
    {
        Ok(n) => n,
        Err(e) => {
            eprintln!("test schema sweep: {e}");
            return;
        }
    };
    let _ = conn.close().await;
    let local = is_local(base);
    let now = now_ns();
    let stale: Vec<String> = names
        .into_iter()
        .filter(|n| is_stale(n, now, &|pid| pid_alive(local, pid)))
        .collect();
    if stale.is_empty() {
        return;
    }
    let mut dropped = 0;
    for name in &stale {
        if drop_schema(base, name).await.is_ok() {
            dropped += 1;
        }
    }
    eprintln!(
        "test schema sweep: dropped {dropped} of {} leftover schemas",
        stale.len()
    );
}

/// Connects, waiting while the server has no connection slot free (other
/// test runs share it).
async fn connect(base: &str) -> Result<sqlx::PgConnection, sqlx::Error> {
    let mut wait = Duration::from_millis(100);
    let mut tries = 0;
    loop {
        match sqlx::PgConnection::connect(base).await {
            Err(e) if tries < 60 && is_busy(&e) => {
                tries += 1;
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(2));
            }
            r => return r,
        }
    }
}

fn is_busy(e: &sqlx::Error) -> bool {
    match e {
        // too_many_connections, cannot_connect_now
        sqlx::Error::Database(d) => matches!(d.code().as_deref(), Some("53300" | "57P03")),
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut => true,
        _ => false,
    }
}

/// `DROP SCHEMA … CASCADE`. A session still holding a lock in the schema
/// (a server of the test that never shut down, mid-transaction) is ended
/// after a short wait, as it belongs to the test that owned the schema.
pub async fn drop_schema(base: &str, name: &str) -> Result<(), String> {
    let mut conn = connect(base).await.map_err(|e| e.to_string())?;
    let mut last = String::new();
    for _ in 0..5 {
        let r = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "SET lock_timeout = '3s'; DROP SCHEMA IF EXISTS {name} CASCADE"
        )))
        .execute(&mut conn)
        .await;
        match r {
            Ok(_) => {
                let _ = conn.close().await;
                return Ok(());
            }
            Err(e) => last = e.to_string(),
        }
        // Lock holders in the schema (not this session).
        let _ = sqlx::query(
            "SELECT pg_terminate_backend(l.pid) FROM pg_locks l \
             JOIN pg_class c ON c.oid = l.relation \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = $1 AND l.pid <> pg_backend_pid()",
        )
        .bind(name)
        .execute(&mut conn)
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _ = conn.close().await;
    Err(last)
}

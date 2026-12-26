//! `jobs`: enqueue with dedupe, lease with fencing, results, reaping
//! (arch-epic E01 AD-32, AD-33; job-lease.yaml).

use super::bulk::{self, Cell, Kind, Rows};
use super::{
    Backend, SqlStore, dead_event, get, json, json_opt, map_error, parsed, parsed_opt, word,
    write_outbox,
};
use crate::model::{
    BUILD_BLOCKED_BY, BUILD_INPUTS_UNPUBLISHED, BUILD_OUT_OF_SCOPE, BuildScope, Completion, Dedupe,
    Job, LeaseCap, LeaseQuery, NewJob, Outbox,
};
use crate::repo::{JobRepo, StoreError, StoreResult};
use registry_types::event::kind;
use registry_types::id::JobId;
use registry_types::{JobState, Millis};
use serde_json::Value;
use sqlx::any::AnyRow;
use sqlx::{Any, Transaction};
use std::collections::HashSet;

const JOB_COLS: &str = "id, created_at, updated_at, revision, kind, idempotency_key, priority, \
    state, attempts, max_attempts, not_before, capabilities_required, payload, repo_id, \
    subject_digest, fencing, lease_holder, lease_expires_at, timeout_ms, rearm, result, \
    last_error, finished_at, pool";

pub(crate) fn job_from(r: &AnyRow) -> StoreResult<Job> {
    let caps = json(r, "capabilities_required")?;
    Ok(Job {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
        revision: get(r, "revision")?,
        kind: get(r, "kind")?,
        idempotency_key: get(r, "idempotency_key")?,
        priority: get(r, "priority")?,
        state: word(r, "state", JobState::parse)?,
        attempts: get(r, "attempts")?,
        max_attempts: get(r, "max_attempts")?,
        not_before: get(r, "not_before")?,
        capabilities_required: caps
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default(),
        payload: json(r, "payload")?,
        repo_id: parsed_opt(r, "repo_id")?,
        subject_digest: parsed_opt(r, "subject_digest")?,
        fencing: get(r, "fencing")?,
        lease_holder: get(r, "lease_holder")?,
        lease_expires_at: get(r, "lease_expires_at")?,
        timeout_ms: get(r, "timeout_ms")?,
        rearm: get::<i64>(r, "rearm")? != 0,
        result: json_opt(r, "result")?,
        last_error: get(r, "last_error")?,
        finished_at: get(r, "finished_at")?,
        pool: get(r, "pool")?,
    })
}

/// Serialises capped leases on Postgres (`pg_advisory_xact_lock`; E06
/// story 6.2 `build.max_concurrent`).
const LEASE_CAP_LOCK: i64 = 0x6f73_7262_7569_6c64;

/// Enqueues inside `tx` (job-lease.yaml `enqueue_rules`): a new key is
/// inserted; an existing one only has its priority raised (lowered number)
/// and is re-armed as its dedupe rule says.
pub(crate) async fn enqueue(
    tx: &mut Transaction<'static, Any>,
    job: &NewJob,
    now: Millis,
) -> StoreResult<()> {
    let inserted = sqlx::query(
        "INSERT INTO jobs (id, created_at, updated_at, revision, kind, idempotency_key, priority,
            state, attempts, max_attempts, not_before, capabilities_required, payload, repo_id,
            subject_digest, fencing, lease_holder, lease_expires_at, timeout_ms, rearm, result,
            last_error, finished_at, pool)
         VALUES ($1, $2, $2, 1, $3, $4, $5, 'queued', 0, $6, $13, $7, $8, $9, $10, 0, NULL, NULL,
            $11, 0, NULL, NULL, NULL, $12)
         ON CONFLICT (kind, idempotency_key) DO NOTHING",
    )
    .bind(JobId::new().to_string())
    .bind(now)
    .bind(job.kind.clone())
    .bind(job.idempotency_key.clone())
    .bind(job.priority)
    .bind(job.max_attempts)
    .bind(Value::from(job.capabilities_required.clone()).to_string())
    .bind(job.payload.to_string())
    .bind(job.repo_id.map(|r| r.to_string()))
    .bind(job.subject_digest.map(|d| d.to_string()))
    .bind(job.timeout_ms)
    .bind(job.pool.clone())
    .bind(job.not_before.map_or(now, |t| t.max(now)))
    .execute(&mut **tx)
    .await
    .map_err(map_error)?
    .rows_affected();
    if inserted == 1 {
        return Ok(());
    }
    if job.dedupe == Dedupe::Rearm {
        // Lock the row first (Postgres; SQLite has one writer). A lease
        // taking it right now commits before the checks below, which then
        // see it leased and re-arm it; a lease after this waits (skips it)
        // until this change commits. Unlocked, a queued job could be leased
        // and run on the state before this change while every check below
        // saw it queued: nothing re-armed it, and the change never rendered.
        sqlx::query("UPDATE jobs SET revision = revision WHERE kind = $1 AND idempotency_key = $2")
            .bind(job.kind.clone())
            .bind(job.idempotency_key.clone())
            .execute(&mut **tx)
            .await
            .map_err(map_error)?;
    }
    sqlx::query(
        "UPDATE jobs SET priority = $1, updated_at = $2, revision = revision + 1
         WHERE kind = $3 AND idempotency_key = $4 AND priority > $1",
    )
    .bind(job.priority)
    .bind(now)
    .bind(job.kind.clone())
    .bind(job.idempotency_key.clone())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    // A dead render is re-armed too: otherwise one run of failures would
    // freeze its index for good (job-lease.yaml `enqueue_rules`).
    let requeue_from: &[&str] = match job.dedupe {
        Dedupe::Forever => &[],
        Dedupe::Rearm => &["done", "dead"],
        Dedupe::RearmOnDead | Dedupe::RearmOnPlanDead => &["dead"],
    };
    // Constants, never input.
    let why = if job.dedupe == Dedupe::RearmOnPlanDead {
        format!(
            " AND (last_error LIKE '{BUILD_BLOCKED_BY}%' OR last_error LIKE '{BUILD_OUT_OF_SCOPE}%'
                OR last_error LIKE '{BUILD_INPUTS_UNPUBLISHED}%')"
        )
    } else {
        String::new()
    };
    // It is the job asked for now: who may lease it and for how long too
    // (code review 6.5 E4: a build queued again after its target's pool
    // changed would otherwise wait in the old pool, where nobody leases).
    // A re-armed job keeps the delay it asks for (story 5.1: a debounced
    // root render), never less than now.
    let not_before = job.not_before.map_or(now, |t| t.max(now));
    for from in requeue_from {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE jobs SET state = 'queued', attempts = 0, not_before = $6, payload = $2,
                pool = $7, capabilities_required = $8, timeout_ms = $9,
                lease_holder = NULL, lease_expires_at = NULL, finished_at = NULL,
                last_error = NULL, updated_at = $1, revision = revision + 1
             WHERE kind = $3 AND idempotency_key = $4 AND state = $5{why}"
        )))
        .bind(now)
        .bind(job.payload.to_string())
        .bind(job.kind.clone())
        .bind(job.idempotency_key.clone())
        .bind(*from)
        .bind(not_before)
        .bind(job.pool.clone())
        .bind(Value::from(job.capabilities_required.clone()).to_string())
        .bind(job.timeout_ms)
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    }
    if job.dedupe == Dedupe::Rearm {
        // A run that failed (or lost its lease) and waits out its retry
        // backoff rendered the state before this change, if it rendered
        // anything: the change is new work, not a retry, so it runs now.
        // Otherwise every change in the meantime would wait for an earlier
        // failure's backoff (up to `jobs.backoff_max`). Its attempts stay,
        // so a render that keeps failing still goes dead.
        sqlx::query(
            "UPDATE jobs SET not_before = $1, payload = $2, updated_at = $1,
                revision = revision + 1
             WHERE kind = $3 AND idempotency_key = $4 AND state = 'failed' AND not_before > $1",
        )
        .bind(now)
        .bind(job.payload.to_string())
        .bind(job.kind.clone())
        .bind(job.idempotency_key.clone())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
        // A run in progress may have read the state before this change:
        // it runs once more when it finishes.
        sqlx::query(
            "UPDATE jobs SET rearm = 1, updated_at = $1, revision = revision + 1
             WHERE kind = $2 AND idempotency_key = $3 AND state = 'leased'",
        )
        .bind(now)
        .bind(job.kind.clone())
        .bind(job.idempotency_key.clone())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    }
    Ok(())
}

/// The columns [`enqueue_all`] writes; the others start `NULL`.
const NEW_JOB_COLS: [(&str, Kind); 19] = [
    ("id", Kind::Text),
    ("created_at", Kind::Int),
    ("updated_at", Kind::Int),
    ("revision", Kind::Int),
    ("kind", Kind::Text),
    ("idempotency_key", Kind::Text),
    ("priority", Kind::Int),
    ("state", Kind::Text),
    ("attempts", Kind::Int),
    ("max_attempts", Kind::Int),
    ("not_before", Kind::Int),
    ("capabilities_required", Kind::Text),
    ("payload", Kind::Text),
    ("repo_id", Kind::Text),
    ("subject_digest", Kind::Text),
    ("fencing", Kind::Int),
    ("timeout_ms", Kind::Int),
    ("rearm", Kind::Int),
    ("pool", Kind::Text),
];

/// The jobs [`enqueue_all`] takes, laid out for it, and the rest, for
/// [`enqueue`]: a job that does not re-arm ([`Dedupe::Rearm`]), and one
/// whose `(kind, idempotency_key)` came before (one statement cannot touch
/// a row twice).
pub(crate) fn rearm_rows<'j>(
    store: &SqlStore,
    jobs: impl Iterator<Item = &'j NewJob>,
    now: Millis,
) -> (Rows, Vec<&'j NewJob>) {
    let mut seen = std::collections::BTreeSet::new();
    let (bulk, rest): (Vec<_>, Vec<_>) = jobs.partition(|j| {
        j.dedupe == Dedupe::Rearm && seen.insert((j.kind.as_str(), j.idempotency_key.as_str()))
    });
    let rows = bulk
        .into_iter()
        .map(|j| {
            vec![
                Cell::text(JobId::new().to_string()),
                Cell::int(now),
                Cell::int(now),
                Cell::int(1),
                Cell::text(j.kind.clone()),
                Cell::text(j.idempotency_key.clone()),
                Cell::int(j.priority),
                Cell::text("queued"),
                Cell::int(0),
                Cell::int(j.max_attempts),
                Cell::int(j.not_before.map_or(now, |t| t.max(now))),
                Cell::text(Value::from(j.capabilities_required.clone()).to_string()),
                Cell::text(j.payload.to_string()),
                Cell::Text(j.repo_id.map(|r| r.to_string())),
                Cell::Text(j.subject_digest.map(|d| d.to_string())),
                Cell::int(0),
                Cell::int(j.timeout_ms),
                Cell::int(0),
                Cell::Text(j.pool.clone()),
            ]
        })
        .collect();
    (Rows::of(store, rows), rest)
}

/// As [`enqueue`] for each job of `rows`, in few statements (E09 story 3).
/// The rules are [`enqueue`]'s for [`Dedupe::Rearm`], over the job's row as
/// it is once locked: the conflict locks it on Postgres, so a lease taking
/// it right now is seen, as there.
pub(crate) async fn enqueue_all(tx: &mut Transaction<'static, Any>, rows: Rows) -> StoreResult<()> {
    // `excluded.updated_at` is the time of this write, `raised` a lowered
    // priority number, `over` a run that ended, `waits` one that waits out
    // a retry's backoff.
    let raised = "jobs.priority > excluded.priority";
    let over = "jobs.state IN ('done', 'dead')";
    let waits = "jobs.state = 'failed' AND jobs.not_before > excluded.updated_at";
    let on_conflict = format!(
        "ON CONFLICT (kind, idempotency_key) DO UPDATE SET
            priority = CASE WHEN {raised} THEN excluded.priority ELSE jobs.priority END,
            state = CASE WHEN {over} THEN 'queued' ELSE jobs.state END,
            attempts = CASE WHEN {over} THEN 0 ELSE jobs.attempts END,
            not_before = CASE WHEN {over} THEN excluded.not_before
                WHEN {waits} THEN excluded.updated_at ELSE jobs.not_before END,
            payload = CASE WHEN {over} OR ({waits}) THEN excluded.payload ELSE jobs.payload END,
            pool = CASE WHEN {over} THEN excluded.pool ELSE jobs.pool END,
            capabilities_required = CASE WHEN {over} THEN excluded.capabilities_required
                ELSE jobs.capabilities_required END,
            timeout_ms = CASE WHEN {over} THEN excluded.timeout_ms ELSE jobs.timeout_ms END,
            lease_holder = CASE WHEN {over} THEN NULL ELSE jobs.lease_holder END,
            lease_expires_at = CASE WHEN {over} THEN NULL ELSE jobs.lease_expires_at END,
            finished_at = CASE WHEN {over} THEN NULL ELSE jobs.finished_at END,
            last_error = CASE WHEN {over} THEN NULL ELSE jobs.last_error END,
            rearm = CASE WHEN jobs.state = 'leased' THEN 1 ELSE jobs.rearm END,
            updated_at = excluded.updated_at,
            revision = jobs.revision + CASE WHEN {raised} THEN 1 ELSE 0 END
                + CASE WHEN {over} OR ({waits}) OR jobs.state = 'leased' THEN 1 ELSE 0 END
         WHERE {raised} OR {over} OR ({waits}) OR jobs.state = 'leased'"
    );
    bulk::insert(tx, "jobs", &NEW_JOB_COLS, rows, &on_conflict).await
}

/// Whether [`enqueue_builds`] takes `job`: a build that is queued again only
/// once dead, as every plan asks for it.
pub(crate) fn in_sets(job: &NewJob) -> bool {
    job.kind == kind::BUILD
        && matches!(
            job.dedupe,
            Dedupe::RearmOnDead | Dedupe::RearmOnPlanDead | Dedupe::Forever
        )
}

/// The most rows one statement of [`enqueue_builds`] names.
const ROWS: usize = 200;

/// [`enqueue`] for many jobs of [`in_sets`], in a few statements for each two
/// hundred: the new ones are inserted together, the others raised to their
/// band together, and only those found dead go through [`enqueue`] one by
/// one. The keys of those inserted. Every writer that ends a build runs in
/// a `begin_write` transaction, as this does, so none dies meanwhile.
pub(crate) async fn enqueue_builds(
    tx: &mut Transaction<'static, Any>,
    jobs: &[&NewJob],
    now: Millis,
) -> StoreResult<HashSet<String>> {
    let mut new = HashSet::new();
    let mut seen = HashSet::new();
    if !jobs.iter().all(|j| seen.insert(j.idempotency_key.as_str())) {
        // A key asked for twice, not alike: in order, as they were asked.
        for j in jobs {
            enqueue(tx, j, now).await?;
        }
        return Ok(new);
    }
    let list = |n: usize, from: usize| -> String {
        let at: Vec<String> = (from..from + n).map(|i| format!("${i}")).collect();
        at.join(", ")
    };
    for part in jobs.chunks(ROWS) {
        let rows: Vec<String> = (0..part.len())
            .map(|i| {
                let c = |n: usize| 2 + i * 11 + n;
                format!(
                    "(${}, $1, $1, 1, $2, ${}, ${}, 'queued', 0, ${}, ${}, ${}, ${}, ${}, ${},
                        0, NULL, NULL, ${}, 0, NULL, NULL, NULL, ${})",
                    c(1),
                    c(2),
                    c(3),
                    c(4),
                    c(5),
                    c(6),
                    c(7),
                    c(8),
                    c(9),
                    c(10),
                    c(11)
                )
            })
            .collect();
        let sql = format!(
            "INSERT INTO jobs (id, created_at, updated_at, revision, kind, idempotency_key,
                priority, state, attempts, max_attempts, not_before, capabilities_required,
                payload, repo_id, subject_digest, fencing, lease_holder, lease_expires_at,
                timeout_ms, rearm, result, last_error, finished_at, pool)
             VALUES {}
             ON CONFLICT (kind, idempotency_key) DO NOTHING RETURNING idempotency_key",
            rows.join(", ")
        );
        let mut q = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(now)
            .bind(kind::BUILD);
        for j in part {
            q = q
                .bind(JobId::new().to_string())
                .bind(j.idempotency_key.clone())
                .bind(j.priority)
                .bind(j.max_attempts)
                .bind(j.not_before.map_or(now, |t| t.max(now)))
                .bind(Value::from(j.capabilities_required.clone()).to_string())
                .bind(j.payload.to_string())
                .bind(j.repo_id.map(|r| r.to_string()))
                .bind(j.subject_digest.map(|d| d.to_string()))
                .bind(j.timeout_ms)
                .bind(j.pool.clone());
        }
        let inserted: Vec<String> = q.fetch_all(&mut **tx).await.map_err(map_error)?;
        new.extend(inserted);
        let there: Vec<&&NewJob> = part
            .iter()
            .filter(|j| !new.contains(&j.idempotency_key))
            .collect();
        let mut bands: std::collections::BTreeMap<i64, Vec<&str>> =
            std::collections::BTreeMap::new();
        for j in &there {
            bands
                .entry(j.priority)
                .or_default()
                .push(&j.idempotency_key);
        }
        for (band, keys) in &bands {
            let sql = format!(
                "UPDATE jobs SET priority = $1, updated_at = $2, revision = revision + 1
                 WHERE kind = $3 AND priority > $1 AND idempotency_key IN ({})",
                list(keys.len(), 4)
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(*band)
                .bind(now)
                .bind(kind::BUILD);
            for k in keys {
                q = q.bind((*k).to_owned());
            }
            q.execute(&mut **tx).await.map_err(map_error)?;
        }
        if there.is_empty() {
            continue;
        }
        let sql = format!(
            "SELECT idempotency_key FROM jobs WHERE kind = $1 AND state = 'dead'
                AND idempotency_key IN ({})",
            list(there.len(), 2)
        );
        let mut q = sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).bind(kind::BUILD);
        for j in &there {
            q = q.bind(j.idempotency_key.clone());
        }
        let dead: Vec<String> = q.fetch_all(&mut **tx).await.map_err(map_error)?;
        for j in there {
            if dead.contains(&j.idempotency_key) {
                enqueue(tx, j, now).await?;
            }
        }
    }
    Ok(new)
}

/// Whether `result` is of a `build.scope` run that read an older scope than
/// the one `job` holds now (E06 story 6.5, code review E1). Written, it
/// would put the older scope and its cursor over the newer one, and what
/// the newer one cancelled would count as planned for good.
fn outlived_scope(job: &Job, result: Option<&Value>) -> bool {
    let generation = |r: Option<&Value>| BuildScope::of(r).map(|s| s.generation);
    job.kind == kind::BUILD_SCOPE && generation(job.result.as_ref()) != generation(result)
}

/// The highest priority number of `cap`'s kind leased now, with `leased` of
/// it leased: `max_priority`, and below `spare_from` while no more than one
/// place is free (E06 story 6.5).
fn band_of(cap: &LeaseCap, leased: usize) -> Option<i64> {
    let spare = cap
        .spare_from
        .filter(|_| cap.max_leased.is_some_and(|m| m > 1 && leased + 1 >= m))
        .map(|p| p - 1);
    match (cap.max_priority, spare) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Which of `cap`'s capability prefixes a job requiring `caps` counts in.
fn prefix_of(cap: &LeaseCap, caps: &Value) -> Option<usize> {
    let first = caps.get(0)?.as_str()?;
    cap.per_capability
        .iter()
        .position(|(prefix, _)| first.starts_with(prefix.as_str()))
}

/// The `LIKE` pattern (escape `!`) of a stored `capabilities_required`
/// whose first capability starts with `prefix`: `["<prefix>…`.
fn capability_like(prefix: &str) -> String {
    let mut out = String::from("[\"");
    for c in prefix.chars() {
        if matches!(c, '!' | '%' | '_') {
            out.push('!');
        }
        out.push(c);
    }
    out.push('%');
    out
}

impl SqlStore {
    async fn job_in(tx: &mut Transaction<'static, Any>, id: JobId) -> StoreResult<Option<Job>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {JOB_COLS} FROM jobs WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_error)?;
        row.as_ref().map(job_from).transpose()
    }

    /// The job, if `fencing` is its current number and its lease is valid.
    pub(super) async fn leased_job(
        tx: &mut Transaction<'static, Any>,
        id: JobId,
        fencing: i64,
        now: Millis,
    ) -> StoreResult<Job> {
        let job = Self::job_in(tx, id).await?.ok_or(StoreError::NotFound)?;
        let valid = job.state == JobState::Leased
            && job.fencing == fencing
            && job.lease_expires_at.is_some_and(|e| e > now);
        if valid {
            Ok(job)
        } else {
            Err(StoreError::LeaseLost {
                current_fencing: job.fencing,
            })
        }
    }

    /// Fails `job` inside `tx`: retry after `backoff`, or dead at
    /// `max_attempts` with a `job.dead` event.
    async fn fail_in(
        &self,
        tx: &mut Transaction<'static, Any>,
        job: &Job,
        error: &str,
        backoff: Millis,
        now: Millis,
    ) -> StoreResult<Job> {
        let dead = job.attempts >= job.max_attempts;
        let state = if dead {
            JobState::Dead
        } else {
            JobState::Failed
        };
        // A change enqueued while this run was in progress (`rearm`) is new
        // work, not a retry: as an enqueue after the failure would (see
        // `enqueue`), it runs again now instead of after the backoff.
        let not_before = if job.rearm {
            now
        } else {
            now.saturating_add(backoff)
        };
        sqlx::query(
            "UPDATE jobs SET state = $1, not_before = $2, lease_holder = NULL,
                lease_expires_at = NULL, last_error = $3, finished_at = $4, rearm = 0,
                updated_at = $5, revision = revision + 1
             WHERE id = $6",
        )
        .bind(state.as_str())
        .bind(not_before)
        .bind(error.to_owned())
        .bind(if dead { Some(now) } else { None })
        .bind(now)
        .bind(job.id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
        if dead {
            let outbox = Outbox {
                events: vec![dead_event(job, error)],
                jobs: vec![],
                trust: vec![],
                builds: vec![],
                result: None,
                links: None,
            };
            write_outbox(self, tx, &outbox, now).await?;
            if job.kind == registry_types::event::kind::BUILD {
                super::build::build_job_ended(tx, &job.idempotency_key, now).await?;
            }
        }
        Self::job_in(tx, job.id).await?.ok_or(StoreError::NotFound)
    }
}

/// What the leased jobs of a kind require, read by `jobs_reap`. Every lease
/// of a capped kind asks, in its write transaction; with `kind` as it is,
/// SQLite read every job of the kind (story 6.5).
pub(crate) const LEASED_OF_KIND: &str = "SELECT capabilities_required FROM jobs
     WHERE kind || '' = $1 AND state = 'leased' AND lease_expires_at > $2";

/// The leases that ran out, the oldest first: in the order of `jobs_reap`.
/// Asked in the order of their ids, SQLite read every job (story 6.5).
pub(crate) fn expired_sql() -> String {
    format!(
        "SELECT {JOB_COLS} FROM jobs WHERE state = 'leased' AND lease_expires_at <= $1
         ORDER BY lease_expires_at, id LIMIT 500"
    )
}

impl JobRepo for SqlStore {
    async fn lease_jobs(&self, q: &LeaseQuery, now: Millis) -> StoreResult<Vec<Job>> {
        if q.kinds.is_empty() || q.max == 0 || q.pools.as_ref().is_some_and(Vec::is_empty) {
            return Ok(Vec::new());
        }
        // Candidates are read page by page in lease order without locks;
        // only a job that fits the caller's capabilities is claimed, and on
        // Postgres only that row is locked (`SKIP LOCKED`), so jobs nobody
        // here can run never hide the ones behind them, and concurrent
        // leasers never block each other on rows they do not take.
        const PAGE: i64 = 200;
        let kinds: Vec<String> = (0..q.kinds.len()).map(|i| format!("${}", i + 6)).collect();
        // A pool-scoped caller (a worker token, E02 AD-56) sees only the
        // jobs of its pools; a pool-less row is an admin's alone.
        let pools: Vec<String> = q
            .pools
            .iter()
            .flatten()
            .enumerate()
            .map(|(i, _)| format!("${}", i + 6 + q.kinds.len()))
            .collect();
        let pool_filter = if q.pools.is_some() {
            format!(" AND pool IN ({})", pools.join(", "))
        } else {
            String::new()
        };
        // E06 story 6.2 review F207: what the cap excludes is left out of
        // the page itself, so a full cap never pages through every queued
        // job of its kind under the lock. `$n` after the pools.
        let cap_at = 6 + q.kinds.len() + q.pools.as_ref().map_or(0, Vec::len);
        // `prefixes`: how many capability prefixes are at their own cap
        // (story 6.5), bound after the rest.
        let page_sql = |exclude_kind: bool, max_priority: bool, prefixes: usize| {
            let mut cap_filter = String::new();
            if exclude_kind {
                cap_filter.push_str(&format!(" AND kind <> ${cap_at}"));
            } else {
                let mut next = cap_at + 1;
                if max_priority {
                    cap_filter.push_str(&format!(
                        " AND NOT (kind = ${cap_at} AND priority > ${next})"
                    ));
                    next += 1;
                }
                for i in 0..prefixes {
                    cap_filter.push_str(&format!(
                        " AND NOT (kind = ${cap_at} AND capabilities_required LIKE ${} ESCAPE '!')",
                        next + i
                    ));
                }
            }
            format!(
                "SELECT id, kind, priority, not_before, capabilities_required FROM jobs
                 WHERE state IN ('queued', 'failed') AND not_before <= $1 AND kind IN ({}){pool_filter}
                    AND ($2 = 0 OR priority > $3 OR (priority = $3 AND (not_before > $4
                        OR (not_before = $4 AND id > $5)))){cap_filter}
                 ORDER BY priority, not_before, id LIMIT {PAGE}",
                kinds.join(", ")
            )
        };
        let claim_target = match self.backend {
            Backend::Postgres => {
                "(SELECT id FROM jobs WHERE id = $4 AND state IN ('queued', 'failed')
                    FOR UPDATE SKIP LOCKED)"
            }
            Backend::Sqlite => "$4",
        };
        let claim_sql = format!(
            "UPDATE jobs SET state = 'leased', fencing = fencing + 1, attempts = attempts + 1,
                lease_holder = $1, lease_expires_at = $2, updated_at = $3,
                revision = revision + 1
             WHERE id = {claim_target} AND state IN ('queued', 'failed')
             RETURNING {JOB_COLS}"
        );
        let mut tx = self.begin().await?;
        // E06 story 6.2: the cap's kind leased now, counted under one lock
        // on Postgres so concurrent leasers cannot both take the last
        // place (SQLite has one writer).
        let mut capped_leased = 0usize;
        // Leased now of each capability prefix with its own cap.
        let mut prefix_leased = vec![0usize; q.cap.as_ref().map_or(0, |c| c.per_capability.len())];
        if let Some(cap) = q
            .cap
            .as_ref()
            .filter(|c| c.max_leased.is_some() || !c.per_capability.is_empty())
        {
            if self.backend == Backend::Postgres {
                sqlx::query("SELECT pg_advisory_xact_lock($1)")
                    .bind(LEASE_CAP_LOCK)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_error)?;
            }
            let rows = sqlx::query(LEASED_OF_KIND)
                .bind(cap.kind.clone())
                .bind(now)
                .fetch_all(&mut *tx)
                .await
                .map_err(map_error)?;
            capped_leased = rows.len();
            for r in &rows {
                if let Some(i) = prefix_of(cap, &json(r, "capabilities_required")?) {
                    prefix_leased[i] += 1;
                }
            }
        }
        let mut leased = Vec::new();
        let mut after: Option<(i64, i64, String)> = None;
        'pages: loop {
            let (p, nb, id) = after.clone().unwrap_or((0, 0, String::new()));
            let cap = q.cap.as_ref();
            let full = cap.is_some_and(|c| c.max_leased.is_some_and(|m| capped_leased >= m));
            let band = cap.and_then(|c| band_of(c, capped_leased));
            let banded = band.is_some();
            if full && q.kinds.iter().all(|k| cap.is_some_and(|c| &c.kind == k)) {
                break;
            }
            let full_prefixes: Vec<String> = cap
                .into_iter()
                .flat_map(|c| c.per_capability.iter().zip(&prefix_leased))
                .filter(|((_, max), leased)| *leased >= max)
                .map(|((prefix, _), _)| capability_like(prefix))
                .collect();
            let sql = page_sql(full, banded, full_prefixes.len());
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(now)
                .bind(i64::from(after.is_some()))
                .bind(p)
                .bind(nb)
                .bind(id);
            for k in &q.kinds {
                query = query.bind(k.clone());
            }
            for p in q.pools.iter().flatten() {
                query = query.bind(p.clone());
            }
            if let Some(c) = cap.filter(|_| full || banded || !full_prefixes.is_empty()) {
                query = query.bind(c.kind.clone());
                if !full {
                    if let Some(m) = band {
                        query = query.bind(m);
                    }
                    for p in full_prefixes {
                        query = query.bind(p);
                    }
                }
            }
            let candidates = query.fetch_all(&mut *tx).await.map_err(map_error)?;
            for row in &candidates {
                if leased.len() >= q.max {
                    break 'pages;
                }
                let id: String = get(row, "id")?;
                let priority: i64 = get(row, "priority")?;
                after = Some((priority, get(row, "not_before")?, id.clone()));
                let kind: String = get(row, "kind")?;
                let capped = q.cap.as_ref().filter(|c| c.kind == kind);
                if let Some(cap) = capped
                    && (band_of(cap, capped_leased).is_some_and(|m| priority > m)
                        || cap.max_leased.is_some_and(|m| capped_leased >= m))
                {
                    continue;
                }
                let caps = json(row, "capabilities_required")?;
                // A prefix that reached its cap within this page.
                let prefix = capped.and_then(|c| prefix_of(c, &caps));
                if let (Some(c), Some(i)) = (capped, prefix)
                    && prefix_leased[i] >= c.per_capability[i].1
                {
                    continue;
                }
                let fits = caps
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .all(|c| q.capabilities.iter().any(|have| have == c));
                if !fits {
                    continue;
                }
                let row = sqlx::query(sqlx::AssertSqlSafe(claim_sql.clone()))
                    .bind(q.holder.clone())
                    .bind(now.saturating_add(q.ttl))
                    .bind(now)
                    .bind(id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(map_error)?;
                if let Some(row) = row {
                    if capped.is_some() {
                        capped_leased += 1;
                    }
                    if let Some(i) = prefix {
                        prefix_leased[i] += 1;
                    }
                    leased.push(job_from(&row)?);
                }
            }
            if leased.len() >= q.max || i64::try_from(candidates.len()).unwrap_or(0) < PAGE {
                break;
            }
        }
        tx.commit().await.map_err(map_error)?;
        Ok(leased)
    }

    async fn heartbeat_job(
        &self,
        id: JobId,
        fencing: i64,
        ttl: Millis,
        now: Millis,
    ) -> StoreResult<Job> {
        let mut tx = self.begin().await?;
        Self::leased_job(&mut tx, id, fencing, now).await?;
        sqlx::query(
            "UPDATE jobs SET lease_expires_at = $1, updated_at = $2, revision = revision + 1
             WHERE id = $3",
        )
        .bind(now.saturating_add(ttl))
        .bind(now)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        let job = Self::job_in(&mut tx, id)
            .await?
            .ok_or(StoreError::NotFound)?;
        tx.commit().await.map_err(map_error)?;
        Ok(job)
    }

    async fn complete_job(
        &self,
        id: JobId,
        fencing: i64,
        idempotency_key: &str,
        result: Option<Value>,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<Completion> {
        let mut tx = self.begin_write().await?;
        let job = Self::job_in(&mut tx, id)
            .await?
            .ok_or(StoreError::NotFound)?;
        if job.state == JobState::Done && job.idempotency_key == idempotency_key {
            tx.rollback().await.map_err(map_error)?;
            return Ok(Completion::AlreadyDone);
        }
        let job = Self::leased_job(&mut tx, id, fencing, now).await?;
        let (result, outbox) = if outlived_scope(&job, result.as_ref()) {
            // The new scope's pass plans what this page would have.
            (job.result.clone(), Outbox::new())
        } else {
            (result, outbox)
        };
        let (state, finished) = if job.rearm {
            (JobState::Queued, None)
        } else {
            (JobState::Done, Some(now))
        };
        sqlx::query(
            "UPDATE jobs SET state = $1, result = $2, finished_at = $3, lease_holder = NULL,
                lease_expires_at = NULL, rearm = 0, attempts = CASE WHEN $1 = 'queued' THEN 0
                ELSE attempts END, not_before = $4, updated_at = $4, revision = revision + 1
             WHERE id = $5",
        )
        .bind(state.as_str())
        .bind(result.map(|r| r.to_string()))
        .bind(finished)
        .bind(now)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        if state == JobState::Done && job.kind == registry_types::event::kind::BUILD {
            // Done with no key (a cancelled build): story 6.2 review F201.
            super::build::build_job_ended(&mut tx, &job.idempotency_key, now).await?;
        }
        tx.commit().await.map_err(map_error)?;
        Ok(Completion::Recorded)
    }

    async fn fail_job(
        &self,
        id: JobId,
        fencing: i64,
        error: &str,
        backoff: Millis,
        now: Millis,
    ) -> StoreResult<Job> {
        let mut tx = self.begin_write().await?;
        let job = Self::leased_job(&mut tx, id, fencing, now).await?;
        let out = self.fail_in(&mut tx, &job, error, backoff, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(out)
    }

    async fn kill_job(
        &self,
        id: JobId,
        fencing: i64,
        error: &str,
        now: Millis,
    ) -> StoreResult<Job> {
        let mut tx = self.begin_write().await?;
        let mut job = Self::leased_job(&mut tx, id, fencing, now).await?;
        // Dead at once: the attempt count no longer matters.
        job.attempts = job.attempts.max(job.max_attempts);
        let out = self.fail_in(&mut tx, &job, error, 0, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(out)
    }

    async fn reap_expired(
        &self,
        now: Millis,
        backoff: &(dyn Fn(i64, JobId) -> Millis + Send + Sync),
        fence: Option<crate::model::Fence<'_>>,
    ) -> StoreResult<Vec<Job>> {
        let mut tx = self.begin_write().await?;
        if let Some(f) = fence {
            self.check_fence(&mut tx, f, now).await?;
        }
        let rows = sqlx::query(sqlx::AssertSqlSafe(expired_sql()))
            .bind(now)
            .fetch_all(&mut *tx)
            .await
            .map_err(map_error)?;
        let expired: Vec<Job> = rows.iter().map(job_from).collect::<StoreResult<_>>()?;
        let mut out = Vec::with_capacity(expired.len());
        for job in &expired {
            let delay = backoff(job.attempts, job.id);
            out.push(
                self.fail_in(&mut tx, job, "lease expired", delay, now)
                    .await?,
            );
        }
        tx.commit().await.map_err(map_error)?;
        Ok(out)
    }

    async fn job(&self, id: JobId) -> StoreResult<Option<Job>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {JOB_COLS} FROM jobs WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(job_from).transpose()
    }

    async fn job_by_key(&self, kind: &str, key: &str) -> StoreResult<Option<Job>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {JOB_COLS} FROM jobs WHERE kind = $1 AND idempotency_key = $2"
        )))
        .bind(kind.to_owned())
        .bind(key.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(job_from).transpose()
    }

    async fn list_jobs(
        &self,
        state: Option<JobState>,
        kind: Option<&str>,
        after: Option<JobId>,
        limit: i64,
    ) -> StoreResult<Vec<Job>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {JOB_COLS} FROM jobs
             WHERE id > $1 AND ($2 = '' OR state = $2) AND ($3 = '' OR kind = $3)
             ORDER BY id LIMIT $4"
        )))
        .bind(after.map(|a| a.to_string()).unwrap_or_default())
        .bind(state.map(|s| s.as_str()).unwrap_or(""))
        .bind(kind.unwrap_or("").to_owned())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(job_from).collect()
    }

    async fn queue_depth(&self, kind: &str) -> StoreResult<i64> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM jobs WHERE kind = $1 AND state IN ('queued', 'failed')",
        )
        .bind(kind.to_owned())
        .fetch_one(&self.readers)
        .await
        .map_err(map_error)
    }

    async fn dead_scans_waiting(&self, limit: i64) -> StoreResult<Vec<registry_types::Digest>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT j.subject_digest FROM jobs j
             WHERE j.kind = 'scan' AND j.state = 'dead' AND j.subject_digest IS NOT NULL
                AND EXISTS (SELECT 1 FROM artifacts a JOIN decisions d ON d.artifact_id = a.id
                    WHERE a.digest = j.subject_digest AND d.current = 1
                        AND d.state = 'scanning')
                AND NOT EXISTS (SELECT 1 FROM jobs k
                    WHERE k.kind = 'scan' AND k.subject_digest = j.subject_digest
                        AND k.state IN ('queued', 'leased', 'failed'))
             ORDER BY j.subject_digest LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|t| t.parse().map_err(|_| super::corrupt("subject_digest", t)))
            .collect()
    }
}

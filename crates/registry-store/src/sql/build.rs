//! `build_keys` and `job_outputs` (E06 AD-18, migration 0019): the outcome
//! of each R binary cache key, and the blobs runners uploaded for their
//! build jobs.

use super::{SqlStore, get, json_opt, map_error, parsed, parsed_opt, word};
use crate::model::{
    BUILD_BLOCKED_BY, Blob, BuildDep, BuildKey, BuildRequest, BuildState, BuildWrite, PARKED,
};
use crate::repo::{BuildRepo, StoreError, StoreResult};
use registry_types::id::{DecisionId, JobId, RepoId};
use registry_types::{Digest, Millis};
use serde_json::{Value, json};
use sqlx::any::AnyRow;
use sqlx::{Any, Transaction};

/// Applies an outbox's build scheduler writes inside `tx`, after its jobs
/// (E06 story 6.2). Every writer of build keys and of these rows runs in a
/// `begin_write` transaction, so on Postgres they are serialised by the
/// event counter's lock (and SQLite has one writer): a wait is never
/// written beside a dependency recorded concurrently.
pub(crate) async fn apply(
    tx: &mut Transaction<'static, Any>,
    writes: &[BuildWrite],
    now: Millis,
) -> StoreResult<()> {
    for w in writes {
        match w {
            BuildWrite::Wait {
                cache_key,
                deps,
                payload,
            } => wait(tx, cache_key, deps, payload, now).await?,
            BuildWrite::Watch {
                repo,
                package,
                decision,
            } => {
                sqlx::query(
                    "INSERT INTO build_watches (repo_id, package, decision_id, created_at)
                     VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
                )
                .bind(repo.to_string())
                .bind(package.clone())
                .bind(decision.to_string())
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(map_error)?;
            }
            BuildWrite::Unwatch { repo, package } => {
                sqlx::query("DELETE FROM build_watches WHERE repo_id = $1 AND package = $2")
                    .bind(repo.to_string())
                    .bind(package.clone())
                    .execute(&mut **tx)
                    .await
                    .map_err(map_error)?;
            }
            BuildWrite::Request(r) => {
                // `on_demand` sorts before `ranked`: the better band stays.
                sqlx::query(
                    "INSERT INTO build_requests (repo_id, package, version, target, r_minor, tier,
                        created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
                     ON CONFLICT (repo_id, package, version, target, r_minor) DO UPDATE SET
                        tier = CASE WHEN excluded.tier < build_requests.tier
                            THEN excluded.tier ELSE build_requests.tier END,
                        updated_at = excluded.updated_at",
                )
                .bind(r.repo.to_string())
                .bind(r.package.clone())
                .bind(r.version.clone())
                .bind(r.target.clone())
                .bind(r.r_minor.clone())
                .bind(r.tier.clone())
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(map_error)?;
            }
        }
    }
    Ok(())
}

/// Whether the build job of `key` is queued and parked.
async fn parked(tx: &mut Transaction<'static, Any>, key: &str) -> StoreResult<bool> {
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs
         WHERE kind = 'build' AND idempotency_key = $1 AND state = 'queued' AND not_before >= $2",
    )
    .bind(key.to_owned())
    .bind(PARKED)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(n > 0)
}

async fn wait(
    tx: &mut Transaction<'static, Any>,
    key: &str,
    deps: &[BuildDep],
    payload: &Value,
    now: Millis,
) -> StoreResult<()> {
    // A job already released, running or finished is left as it is.
    if !parked(tx, key).await? {
        return Ok(());
    }
    // A parked job builds with what the latest plan resolved.
    sqlx::query(
        "UPDATE jobs SET payload = $1, updated_at = $2, revision = revision + 1
         WHERE kind = 'build' AND idempotency_key = $3 AND state = 'queued'",
    )
    .bind(payload.to_string())
    .bind(now)
    .bind(key.to_owned())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    sqlx::query("DELETE FROM build_waits WHERE cache_key = $1")
        .bind(key.to_owned())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    let mut waiting = 0;
    for d in deps {
        let state: Option<String> =
            sqlx::query_scalar("SELECT state FROM build_keys WHERE cache_key = $1")
                .bind(d.cache_key.clone())
                .fetch_optional(&mut **tx)
                .await
                .map_err(map_error)?;
        match state.as_deref() {
            Some("built") => {}
            Some(_) => {
                sqlx::query("DELETE FROM build_waits WHERE cache_key = $1")
                    .bind(key.to_owned())
                    .execute(&mut **tx)
                    .await
                    .map_err(map_error)?;
                return block(tx, key, d, now).await;
            }
            None => {
                sqlx::query(
                    "INSERT INTO build_waits (cache_key, dep_key, created_at) VALUES ($1, $2, $3)
                     ON CONFLICT DO NOTHING",
                )
                .bind(key.to_owned())
                .bind(d.cache_key.clone())
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(map_error)?;
                waiting += 1;
            }
        }
    }
    if waiting == 0 {
        release(tx, key, now).await?;
    }
    Ok(())
}

/// A parked build job becomes leasable now.
async fn release(tx: &mut Transaction<'static, Any>, key: &str, now: Millis) -> StoreResult<()> {
    sqlx::query(
        "UPDATE jobs SET not_before = $1, updated_at = $1, revision = revision + 1
         WHERE kind = 'build' AND idempotency_key = $2 AND state = 'queued' AND not_before >= $3",
    )
    .bind(now)
    .bind(key.to_owned())
    .bind(PARKED)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

/// A parked build job is blocked by the failed `dep`: dead, never
/// attempted, its result naming the key (E06 R5 `blocked_by`).
async fn block(
    tx: &mut Transaction<'static, Any>,
    key: &str,
    dep: &BuildDep,
    now: Millis,
) -> StoreResult<()> {
    let result = json!({
        "blocked_by": {
            "cache_key": dep.cache_key,
            "package": dep.package,
            "version": dep.version,
        }
    });
    sqlx::query(
        "UPDATE jobs SET state = 'dead', last_error = $1, result = $2, finished_at = $3,
            not_before = $3, updated_at = $3, revision = revision + 1
         WHERE kind = 'build' AND idempotency_key = $4 AND state = 'queued' AND not_before >= $5",
    )
    .bind(format!(
        "{BUILD_BLOCKED_BY}: {} {} ({})",
        dep.package, dep.version, dep.cache_key
    ))
    .bind(result.to_string())
    .bind(now)
    .bind(key.to_owned())
    .bind(PARKED)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

/// A key just recorded (or turned failed): its waiters are released when
/// it was the last they waited on, or blocked by it.
async fn resolve(
    tx: &mut Transaction<'static, Any>,
    key: &BuildKey,
    now: Millis,
) -> StoreResult<()> {
    let waiters: Vec<String> = sqlx::query_scalar(
        "SELECT cache_key FROM build_waits WHERE dep_key = $1 ORDER BY cache_key",
    )
    .bind(key.cache_key.clone())
    .fetch_all(&mut **tx)
    .await
    .map_err(map_error)?;
    sqlx::query("DELETE FROM build_waits WHERE dep_key = $1")
        .bind(key.cache_key.clone())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    let dep = BuildDep {
        cache_key: key.cache_key.clone(),
        package: key.package.clone(),
        version: key.version.clone(),
    };
    for w in waiters {
        if key.state == BuildState::Failed {
            sqlx::query("DELETE FROM build_waits WHERE cache_key = $1")
                .bind(w.clone())
                .execute(&mut **tx)
                .await
                .map_err(map_error)?;
            block(tx, &w, &dep, now).await?;
            continue;
        }
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM build_waits WHERE cache_key = $1")
            .bind(w.clone())
            .fetch_one(&mut **tx)
            .await
            .map_err(map_error)?;
        if left == 0 {
            release(tx, &w, now).await?;
        }
    }
    Ok(())
}

/// The dependency digests of a built key's provenance, for the gate.
async fn record_deps(tx: &mut Transaction<'static, Any>, key: &BuildKey) -> StoreResult<()> {
    let digests: Vec<String> = key
        .provenance
        .as_ref()
        .and_then(|p| p["deps"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|d| d["digest"].as_str().map(str::to_owned))
        .collect();
    for d in digests {
        sqlx::query(
            "INSERT INTO build_deps (cache_key, digest) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(key.cache_key.clone())
        .bind(d)
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    }
    Ok(())
}

const KEY_COLS: &str = "cache_key, source_digest, package, version, target, r_minor, \
    image_digest, state, binary_digest, binary_size, provenance, failure, job_id, \
    created_at, updated_at";

fn key_from(r: &AnyRow) -> StoreResult<BuildKey> {
    let digest: Option<Digest> = parsed_opt(r, "binary_digest")?;
    let size: Option<i64> = get(r, "binary_size")?;
    Ok(BuildKey {
        cache_key: get(r, "cache_key")?,
        source_digest: parsed(r, "source_digest")?,
        package: get(r, "package")?,
        version: get(r, "version")?,
        target: get(r, "target")?,
        r_minor: get(r, "r_minor")?,
        image_digest: get(r, "image_digest")?,
        state: word(r, "state", BuildState::parse)?,
        binary: digest.zip(size),
        provenance: json_opt(r, "provenance")?,
        failure: json_opt(r, "failure")?,
        job_id: parsed_opt(r, "job_id")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
    })
}

fn text(v: &Option<Value>) -> Option<String> {
    v.as_ref().map(Value::to_string)
}

impl SqlStore {
    async fn keys_where(&self, cond: &str, bind: String) -> StoreResult<Vec<BuildKey>> {
        let sql = format!("SELECT {KEY_COLS} FROM build_keys WHERE {cond} ORDER BY cache_key");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(bind)
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter().map(key_from).collect()
    }
}

impl BuildRepo for SqlStore {
    async fn record_build_key(
        &self,
        key: &BuildKey,
        fencing: i64,
        now: Millis,
    ) -> StoreResult<BuildKey> {
        let job = key.job_id.ok_or(StoreError::NotFound)?;
        let mut tx = self.begin_write().await?;
        // Fenced in the writing transaction (story 6.1 review F59).
        Self::leased_job(&mut tx, job, fencing, now).await?;
        sqlx::query(
            "INSERT INTO build_keys (cache_key, source_digest, package, version, target, r_minor,
                image_digest, state, binary_digest, binary_size, provenance, failure, job_id,
                created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
             ON CONFLICT (cache_key) DO NOTHING",
        )
        .bind(key.cache_key.clone())
        .bind(key.source_digest.to_string())
        .bind(key.package.clone())
        .bind(key.version.clone())
        .bind(key.target.clone())
        .bind(key.r_minor.clone())
        .bind(key.image_digest.clone())
        .bind(key.state.as_str())
        .bind(key.binary.map(|(d, _)| d.to_string()))
        .bind(key.binary.map(|(_, s)| s))
        .bind(text(&key.provenance))
        .bind(text(&key.failure))
        .bind(key.job_id.map(|j| j.to_string()))
        .bind(key.created_at)
        .bind(key.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        let sql = format!("SELECT {KEY_COLS} FROM build_keys WHERE cache_key = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(key.cache_key.clone())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_error)?;
        let stored = key_from(&row)?;
        if stored.state == BuildState::Built {
            record_deps(&mut tx, &stored).await?;
        }
        resolve(&mut tx, &stored, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(stored)
    }

    async fn build_key(&self, cache_key: &str) -> StoreResult<Option<BuildKey>> {
        Ok(self
            .keys_where("cache_key = $1", cache_key.to_owned())
            .await?
            .into_iter()
            .next())
    }

    async fn fail_build_key(
        &self,
        cache_key: &str,
        failure: &Value,
        now: Millis,
    ) -> StoreResult<bool> {
        let mut tx = self.begin_write().await?;
        let n = sqlx::query(
            "UPDATE build_keys SET state = 'failed', failure = $1, updated_at = $2
             WHERE cache_key = $3 AND state = 'built'",
        )
        .bind(failure.to_string())
        .bind(now)
        .bind(cache_key.to_owned())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if n == 1 {
            let sql = format!("SELECT {KEY_COLS} FROM build_keys WHERE cache_key = $1");
            let row = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(cache_key.to_owned())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_error)?;
            resolve(&mut tx, &key_from(&row)?, now).await?;
        }
        tx.commit().await.map_err(map_error)?;
        Ok(n == 1)
    }

    async fn build_by_binary(&self, digest: Digest) -> StoreResult<Option<BuildKey>> {
        Ok(self
            .keys_where("binary_digest = $1 AND state = 'built'", digest.to_string())
            .await?
            .into_iter()
            .next())
    }

    async fn builds_of_source(&self, source: Digest) -> StoreResult<Vec<BuildKey>> {
        self.keys_where("source_digest = $1", source.to_string())
            .await
    }

    async fn put_job_output(
        &self,
        job: JobId,
        fencing: i64,
        blob: &Blob,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        Self::leased_job(&mut tx, job, fencing, now).await?;
        sqlx::query(
            "INSERT INTO blobs (digest, size, created_at) VALUES ($1, $2, $3)
             ON CONFLICT (digest) DO NOTHING",
        )
        .bind(blob.digest.to_string())
        .bind(blob.size)
        .bind(blob.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        sqlx::query(
            "INSERT INTO job_outputs (job_id, digest, size, created_at) VALUES ($1, $2, $3, $4)
             ON CONFLICT (job_id, digest) DO NOTHING",
        )
        .bind(job.to_string())
        .bind(blob.digest.to_string())
        .bind(blob.size)
        .bind(blob.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn job_output(&self, job: JobId, digest: Digest) -> StoreResult<Option<i64>> {
        let row = sqlx::query("SELECT size FROM job_outputs WHERE job_id = $1 AND digest = $2")
            .bind(job.to_string())
            .bind(digest.to_string())
            .fetch_optional(&self.readers)
            .await
            .map_err(map_error)?;
        row.as_ref().map(|r| get(r, "size")).transpose()
    }

    async fn build_requests(&self, repo: RepoId, package: &str) -> StoreResult<Vec<BuildRequest>> {
        let rows = sqlx::query(
            "SELECT version, target, r_minor, tier FROM build_requests
             WHERE repo_id = $1 AND package = $2 ORDER BY version, target, r_minor",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| {
                Ok(BuildRequest {
                    repo,
                    package: package.to_owned(),
                    version: get(r, "version")?,
                    target: get(r, "target")?,
                    r_minor: get(r, "r_minor")?,
                    tier: get(r, "tier")?,
                })
            })
            .collect()
    }

    async fn build_watches(&self, repo: RepoId, package: &str) -> StoreResult<Vec<DecisionId>> {
        let rows = sqlx::query(
            "SELECT decision_id FROM build_watches WHERE repo_id = $1 AND package = $2
             ORDER BY decision_id",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(|r| parsed(r, "decision_id")).collect()
    }

    async fn start_build_attempt(
        &self,
        job: JobId,
        fencing: i64,
        cpus: i64,
        timeout_ms: i64,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "UPDATE build_attempts SET finished_at = $1 WHERE job_id = $2 AND finished_at IS NULL",
        )
        .bind(now)
        .bind(job.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        sqlx::query(
            "INSERT INTO build_attempts (job_id, fencing, started_at, finished_at, cpus, timeout_ms)
             VALUES ($1, $2, $3, NULL, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(job.to_string())
        .bind(fencing)
        .bind(now)
        .bind(cpus)
        .bind(timeout_ms)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn finish_build_attempt(&self, job: JobId, now: Millis) -> StoreResult<()> {
        sqlx::query(
            "UPDATE build_attempts SET finished_at = $1 WHERE job_id = $2 AND finished_at IS NULL",
        )
        .bind(now)
        .bind(job.to_string())
        .execute(&self.writer)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn build_cpu_ms(&self, since: Millis, now: Millis) -> StoreResult<i64> {
        let rows = sqlx::query(
            "SELECT started_at, finished_at, cpus, timeout_ms FROM build_attempts
             WHERE started_at >= $1",
        )
        .bind(since)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let mut total: i64 = 0;
        for r in &rows {
            let start: i64 = get(r, "started_at")?;
            let end: Option<i64> = get(r, "finished_at")?;
            let cpus: i64 = get(r, "cpus")?;
            let timeout: i64 = get(r, "timeout_ms")?;
            let end = end.unwrap_or_else(|| now.min(start.saturating_add(timeout)));
            total = total.saturating_add(end.saturating_sub(start).max(0).saturating_mul(cpus));
        }
        Ok(total)
    }

    async fn download_ranking(
        &self,
        repo: RepoId,
        repo_type: &str,
        since_day: &str,
        since: Millis,
        limit: i64,
    ) -> StoreResult<Vec<(String, i64)>> {
        let rows = sqlx::query(
            "SELECT a.package AS package, CAST(SUM(x.n) AS BIGINT) AS n FROM (
                SELECT digest, count AS n FROM download_agg WHERE repo_id = $1 AND day >= $2
                UNION ALL
                SELECT digest, 1 AS n FROM download_log
                    WHERE repo_id = $1 AND at >= $3 AND digest IS NOT NULL
             ) x
             JOIN (SELECT DISTINCT digest, package FROM artifacts WHERE repo_type = $4) a
                ON a.digest = x.digest
             GROUP BY a.package ORDER BY n DESC, a.package LIMIT $5",
        )
        .bind(repo.to_string())
        .bind(since_day.to_owned())
        .bind(since)
        .bind(repo_type.to_owned())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| Ok((get(r, "package")?, get(r, "n")?)))
            .collect()
    }

    async fn first_download(&self, repo: RepoId) -> StoreResult<Option<Millis>> {
        let day: Option<String> =
            sqlx::query_scalar("SELECT MIN(day) FROM download_agg WHERE repo_id = $1")
                .bind(repo.to_string())
                .fetch_one(&self.readers)
                .await
                .map_err(map_error)?;
        let at: Option<i64> =
            sqlx::query_scalar("SELECT MIN(at) FROM download_log WHERE repo_id = $1")
                .bind(repo.to_string())
                .fetch_one(&self.readers)
                .await
                .map_err(map_error)?;
        let day = day.and_then(|d| registry_types::time::parse_utc_date(&d));
        Ok(match (day, at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        })
    }

    async fn derived_dependency_quarantined(
        &self,
        decision: DecisionId,
    ) -> StoreResult<Option<Digest>> {
        let digest: Option<String> = sqlx::query_scalar(
            "SELECT bd.digest FROM decisions d
             JOIN artifacts a ON a.id = d.artifact_id
             JOIN build_keys k ON k.binary_digest = a.digest AND k.state = 'built'
             JOIN build_deps bd ON bd.cache_key = k.cache_key
             JOIN artifacts da ON da.digest = bd.digest
             JOIN decisions dd ON dd.artifact_id = da.id AND dd.repo_id = d.repo_id
                AND dd.current = 1 AND dd.state = 'quarantined'
             WHERE d.id = $1 AND d.derived_from_decision_id IS NOT NULL
             ORDER BY bd.digest LIMIT 1",
        )
        .bind(decision.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        digest
            .map(|d| d.parse().map_err(|_| super::corrupt("digest", &d)))
            .transpose()
    }

    async fn derived_packages_built_with(
        &self,
        repo: RepoId,
        digest: Digest,
    ) -> StoreResult<Vec<String>> {
        sqlx::query_scalar(
            "SELECT DISTINCT d.package FROM build_deps bd
             JOIN build_keys k ON k.cache_key = bd.cache_key AND k.state = 'built'
             JOIN artifacts a ON a.digest = k.binary_digest
             JOIN decisions d ON d.artifact_id = a.id AND d.repo_id = $1 AND d.current = 1
                AND d.derived_from_decision_id IS NOT NULL
             WHERE bd.digest = $2 ORDER BY d.package",
        )
        .bind(repo.to_string())
        .bind(digest.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)
    }
}

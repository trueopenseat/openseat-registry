//! `build_keys` and `job_outputs` (E06 AD-18, migration 0019): the outcome
//! of each R binary cache key, and the blobs runners uploaded for their
//! build jobs.

use super::{SqlStore, get, json_opt, map_error, parsed, parsed_opt, word};
use crate::model::{Blob, BuildKey, BuildState};
use crate::repo::{BuildRepo, StoreError, StoreResult};
use registry_types::id::JobId;
use registry_types::{Digest, Millis};
use serde_json::Value;
use sqlx::any::AnyRow;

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
}

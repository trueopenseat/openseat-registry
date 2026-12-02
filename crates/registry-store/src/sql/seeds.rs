//! `seeds` and `seed_items`: background seeds of proxy repositories
//! (api-v1 `seedRepo`, `getSeed`).

use super::{SqlStore, flag, get, json, map_error, parsed, write_outbox};
use crate::model::{Outbox, Seed, SeedItem, SeedOutcome, SeedProgress};
use crate::repo::{SeedRepo, StoreResult};
use registry_types::Millis;
use registry_types::event::kind;
use registry_types::id::RowId;
use sqlx::any::AnyRow;

const SEED_COLS: &str = "id, created_at, updated_at, repo_id, request, planned, total";

fn seed_from(r: &AnyRow) -> StoreResult<Seed> {
    Ok(Seed {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
        repo_id: parsed(r, "repo_id")?,
        request: json(r, "request")?,
        planned: flag(r, "planned")?,
        total: get(r, "total")?,
    })
}

impl SeedRepo for SqlStore {
    async fn insert_seed(&self, seed: &Seed, outbox: Outbox, now: Millis) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO seeds (id, created_at, updated_at, repo_id, request, planned, total)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(seed.id.to_string())
        .bind(seed.created_at)
        .bind(seed.updated_at)
        .bind(seed.repo_id.to_string())
        .bind(seed.request.to_string())
        .bind(i64::from(seed.planned))
        .bind(seed.total)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn seed(&self, id: RowId) -> StoreResult<Option<Seed>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SEED_COLS} FROM seeds WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(seed_from).transpose()
    }

    async fn plan_seed(
        &self,
        id: RowId,
        items: &[SeedItem],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<bool> {
        let mut tx = self.begin_write().await?;
        let planned = sqlx::query(
            "UPDATE seeds SET planned = 1, total = $1, updated_at = $2 WHERE id = $3 AND planned = 0",
        )
        .bind(i64::try_from(items.len()).unwrap_or(i64::MAX))
        .bind(now)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if planned != 1 {
            return Ok(false);
        }
        for item in items {
            sqlx::query(
                "INSERT INTO seed_items (seed_id, idx, label, package, version, job_key, done,
                    enqueued, already_known, unknown, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, 0, 0, 0, 0, $7)",
            )
            .bind(id.to_string())
            .bind(item.idx)
            .bind(item.label.clone())
            .bind(item.package.clone())
            .bind(item.version.clone())
            .bind(item.job_key.clone())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(true)
    }

    async fn finish_seed_item(
        &self,
        id: RowId,
        idx: i64,
        outcome: SeedOutcome,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "UPDATE seed_items SET done = 1, enqueued = $1, already_known = $2, unknown = $3,
                updated_at = $4
             WHERE seed_id = $5 AND idx = $6",
        )
        .bind(outcome.enqueued)
        .bind(outcome.already_known)
        .bind(i64::from(outcome.unknown))
        .bind(now)
        .bind(id.to_string())
        .bind(idx)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        sqlx::query("UPDATE seeds SET updated_at = $1 WHERE id = $2")
            .bind(now)
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn seed_item(&self, id: RowId, idx: i64) -> StoreResult<Option<SeedItem>> {
        let row = sqlx::query(
            "SELECT idx, label, package, version, job_key FROM seed_items
             WHERE seed_id = $1 AND idx = $2",
        )
        .bind(id.to_string())
        .bind(idx)
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref()
            .map(|r| {
                Ok(SeedItem {
                    idx: get(r, "idx")?,
                    label: get(r, "label")?,
                    package: get(r, "package")?,
                    version: get(r, "version")?,
                    job_key: get(r, "job_key")?,
                })
            })
            .transpose()
    }

    async fn seed_progress(&self, id: RowId) -> StoreResult<SeedProgress> {
        let rows = sqlx::query(
            "SELECT i.label, i.done, i.enqueued, i.already_known, i.unknown, j.state AS job_state
             FROM seed_items i
             LEFT JOIN jobs j ON j.kind = $2 AND j.idempotency_key = i.job_key
             WHERE i.seed_id = $1
             ORDER BY i.idx",
        )
        .bind(id.to_string())
        .bind(kind::PROXY_SEED_PACKAGE)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let mut p = SeedProgress::default();
        for r in &rows {
            let label: String = get(r, "label")?;
            let job_state: Option<String> = get(r, "job_state")?;
            if flag(r, "done")? {
                p.processed += 1;
                p.enqueued += get::<i64>(r, "enqueued")?;
                p.already_known += get::<i64>(r, "already_known")?;
                if flag(r, "unknown")? {
                    p.unknown.push(label);
                }
            } else if job_state.as_deref() == Some("dead") {
                p.processed += 1;
                p.failed.push(label);
            }
        }
        Ok(p)
    }
}

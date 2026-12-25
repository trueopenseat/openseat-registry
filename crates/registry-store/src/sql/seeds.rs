//! `seeds` and `seed_items`: background seeds of proxy repositories
//! (api-v1 `seedRepo`, `getSeed`).

use super::{SqlStore, flag, get, json, map_error, parsed, write_outbox};
use crate::model::{
    BinaryDemand, Outbox, Render, Seed, SeedItem, SeedOutcome, SeedProgress, SnapshotImport,
};
use crate::repo::{SeedRepo, StoreResult};
use registry_types::Millis;
use registry_types::event::kind;
use registry_types::id::{RepoId, RowId};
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

const IMPORT_COLS: &str = "id, repo_id, date, seed_id, view_key, created_at, updated_at";

fn import_from(r: &AnyRow) -> StoreResult<SnapshotImport> {
    Ok(SnapshotImport {
        id: parsed(r, "id")?,
        repo_id: parsed(r, "repo_id")?,
        date: get(r, "date")?,
        seed_id: parsed(r, "seed_id")?,
        view_key: get(r, "view_key")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
    })
}

impl SqlStore {
    async fn import_where(
        &self,
        cond: &str,
        binds: &[String],
    ) -> StoreResult<Option<SnapshotImport>> {
        let sql = format!("SELECT {IMPORT_COLS} FROM snapshot_imports WHERE {cond}");
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
        for b in binds {
            q = q.bind(b.clone());
        }
        let row = q.fetch_optional(&self.readers).await.map_err(map_error)?;
        row.as_ref().map(import_from).transpose()
    }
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

    async fn insert_import_seed(
        &self,
        seed: &Seed,
        import: &SnapshotImport,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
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
        sqlx::query(
            "INSERT INTO snapshot_imports (id, repo_id, date, seed_id, view_key, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(import.id.to_string())
        .bind(import.repo_id.to_string())
        .bind(import.date.clone())
        .bind(import.seed_id.to_string())
        .bind(import.view_key.clone())
        .bind(import.created_at)
        .bind(import.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn snapshot_import(&self, id: RowId) -> StoreResult<Option<SnapshotImport>> {
        self.import_where("id = $1", &[id.to_string()]).await
    }

    async fn snapshot_import_of_seed(&self, seed: RowId) -> StoreResult<Option<SnapshotImport>> {
        self.import_where("seed_id = $1", &[seed.to_string()]).await
    }

    async fn snapshot_import_at(
        &self,
        repo: RepoId,
        date: &str,
    ) -> StoreResult<Option<SnapshotImport>> {
        // Fixed-width `YYYY-MM-DD`: text order is date order under any
        // collation (see `list_snapshot_days`). The newest import of the
        // latest date wins.
        self.import_where(
            "repo_id = $1 AND date <= $2 ORDER BY date DESC, created_at DESC, id DESC LIMIT 1",
            &[repo.to_string(), date.to_owned()],
        )
        .await
    }

    async fn add_import_versions(
        &self,
        import: RowId,
        versions: &[(String, String)],
    ) -> StoreResult<()> {
        if versions.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin_write().await?;
        for (package, version) in versions {
            sqlx::query(
                "INSERT INTO snapshot_import_versions (import_id, package, version)
                 VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            )
            .bind(import.to_string())
            .bind(package.clone())
            .bind(version.clone())
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn import_versions(&self, import: RowId) -> StoreResult<Vec<(String, String)>> {
        let rows = sqlx::query(
            "SELECT package, version FROM snapshot_import_versions WHERE import_id = $1",
        )
        .bind(import.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let mut out = rows
            .iter()
            .map(|r| Ok((get(r, "package")?, get(r, "version")?)))
            .collect::<StoreResult<Vec<(String, String)>>>()?;
        // Bytewise, whatever the database's collation.
        out.sort();
        Ok(out)
    }

    async fn imports_with_package(&self, repo: RepoId, package: &str) -> StoreResult<Vec<RowId>> {
        // Review F15: an import a newer one of its date supersedes is read
        // by no request (`snapshot_import_at`), so it is not re-rendered.
        let rows = sqlx::query(
            "SELECT DISTINCT i.id AS id FROM snapshot_import_versions v
             JOIN snapshot_imports i ON i.id = v.import_id
             WHERE v.package = $1 AND i.repo_id = $2
               AND NOT EXISTS (
                 SELECT 1 FROM snapshot_imports n
                 WHERE n.repo_id = i.repo_id AND n.date = i.date
                   AND (n.created_at > i.created_at
                        OR (n.created_at = i.created_at AND n.id > i.id)))",
        )
        .bind(package.to_owned())
        .bind(repo.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let mut out = rows
            .iter()
            .map(|r| parsed(r, "id"))
            .collect::<StoreResult<Vec<RowId>>>()?;
        out.sort();
        Ok(out)
    }

    async fn set_import_view_key(
        &self,
        import: RowId,
        view_key: &str,
        render: Render,
        now: Millis,
    ) -> StoreResult<bool> {
        // Review F7: the render that began last wins whatever order the
        // renders finish in, and the generation that lost is deleted (its
        // blobs are left to blob garbage collection).
        let mut tx = self.begin_write().await?;
        let row =
            sqlx::query("SELECT repo_id, view_key, view_seq FROM snapshot_imports WHERE id = $1")
                .bind(import.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_error)?;
        let Some(row) = row else {
            return Ok(false);
        };
        let repo: String = get(&row, "repo_id")?;
        let old_key: Option<String> = get(&row, "view_key")?;
        let old_seq: Option<i64> = get(&row, "view_seq")?;
        // The generation in place names its render's order in its key
        // (`i:<import>:<seq>.<order>:<tag>`); one by a build from before
        // that has none and gives way at an equal seq.
        let old_order = old_key
            .as_deref()
            .and_then(|k| k.split(':').nth(2)?.split_once('.')?.1.parse().ok())
            .unwrap_or(0);
        let adopted = old_seq.is_none_or(|seq| {
            render
                >= Render {
                    seq,
                    order: old_order,
                }
        });
        let discard = if adopted {
            sqlx::query(
                "UPDATE snapshot_imports SET view_key = $1, view_seq = $2, updated_at = $3 WHERE id = $4",
            )
            .bind(view_key.to_owned())
            .bind(render.seq)
            .bind(now)
            .bind(import.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
            old_key.filter(|k| k != view_key)
        } else {
            Some(view_key.to_owned()).filter(|k| old_key.as_deref() != Some(k.as_str()))
        };
        if let Some(key) = discard {
            sqlx::query("DELETE FROM view_cache WHERE repo_id = $1 AND view_key = $2")
                .bind(repo)
                .bind(key)
                .execute(&mut *tx)
                .await
                .map_err(map_error)?;
        }
        tx.commit().await.map_err(map_error)?;
        Ok(adopted)
    }

    async fn record_binary_demand(
        &self,
        demand: &BinaryDemand,
        ob: Outbox,
        cap: u32,
        now: Millis,
    ) -> StoreResult<bool> {
        // Review F6: a key recorded today is answered from the readers,
        // without taking the writer.
        let seen = sqlx::query(
            "SELECT 1 AS one FROM binary_demands
             WHERE repo_id = $1 AND package = $2 AND version = $3 AND wanted = $4 AND day = $5",
        )
        .bind(demand.repo_id.to_string())
        .bind(demand.package.clone())
        .bind(demand.version.clone())
        .bind(demand.wanted.clone())
        .bind(demand.day.clone())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        if seen.is_some() {
            return Ok(false);
        }
        let mut tx = self.begin_write().await?;
        // Rows only deduplicate within a day (the events are the record):
        // earlier days' rows go, so the table holds one day at most.
        sqlx::query("DELETE FROM binary_demands WHERE day < $1")
            .bind(demand.day.clone())
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        let held: i64 =
            sqlx::query("SELECT COUNT(*) AS n FROM binary_demands WHERE day = $1 AND repo_id = $2")
                .bind(demand.day.clone())
                .bind(demand.repo_id.to_string())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_error)
                .and_then(|r| get(&r, "n"))?;
        if held >= i64::from(cap) {
            tx.commit().await.map_err(map_error)?;
            return Ok(false);
        }
        let added = sqlx::query(
            "INSERT INTO binary_demands (repo_id, package, version, wanted, day, created_at)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(demand.repo_id.to_string())
        .bind(demand.package.clone())
        .bind(demand.version.clone())
        .bind(demand.wanted.clone())
        .bind(demand.day.clone())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if added != 1 {
            tx.commit().await.map_err(map_error)?;
            return Ok(false);
        }
        write_outbox(self, &mut tx, &ob, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(true)
    }
}

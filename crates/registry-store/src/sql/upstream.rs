//! `upstream_files`: what proxy repositories observed upstream (AD-38).

use super::{SqlStore, get, json_opt, map_error, parsed, write_outbox};
use crate::model::{ObservedFile, Outbox, UpstreamFile, UpstreamMeta};
use crate::repo::{StoreResult, UpstreamRepo};
use registry_types::Millis;
use registry_types::id::{RepoId, RowId};
use registry_types::time::utc_date;
use sqlx::any::AnyRow;

const UPSTREAM_COLS: &str = "id, repo_id, package, version, filename, url, upstream_sha256, \
    observed_at, refreshed_at, meta, size, yanked, yank_reason, upload_time, prerelease, \
    facts_extra";

fn upstream_from(r: &AnyRow) -> StoreResult<UpstreamFile> {
    Ok(UpstreamFile {
        id: parsed(r, "id")?,
        repo_id: parsed(r, "repo_id")?,
        package: get(r, "package")?,
        version: get(r, "version")?,
        filename: get(r, "filename")?,
        url: get(r, "url")?,
        upstream_sha256: get(r, "upstream_sha256")?,
        observed_at: get(r, "observed_at")?,
        refreshed_at: get(r, "refreshed_at")?,
        meta: json_opt(r, "meta")?.unwrap_or(serde_json::Value::Null),
        announced: UpstreamMeta {
            size: get(r, "size")?,
            yanked: match get::<Option<i64>>(r, "yanked")? {
                Some(1) => Some(get::<Option<String>>(r, "yank_reason")?.unwrap_or_default()),
                _ => None,
            },
            upload_time: get(r, "upload_time")?,
            prerelease: get::<Option<i64>>(r, "prerelease")? == Some(1),
            facts_extra: get::<Option<String>>(r, "facts_extra")?
                .and_then(|t| serde_json::from_str(&t).ok())
                .unwrap_or_default(),
        },
    })
}

impl SqlStore {
    /// Records one package's observed files; with `checked`, also the
    /// package's check time.
    async fn observe(
        &self,
        repo: RepoId,
        package: &str,
        files: &[ObservedFile],
        outbox: Outbox,
        now: Millis,
        checked: bool,
    ) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        // Files the upstream no longer lists are gone (yanked, deleted).
        let known = sqlx::query(
            "SELECT version, filename FROM upstream_files WHERE repo_id = $1 AND package = $2",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_all(&mut *tx)
        .await
        .map_err(map_error)?;
        for row in &known {
            let (version, filename): (String, String) =
                (get(row, "version")?, get(row, "filename")?);
            if files
                .iter()
                .any(|f| f.version == version && f.filename == filename)
            {
                continue;
            }
            sqlx::query(
                "DELETE FROM upstream_files
                 WHERE repo_id = $1 AND package = $2 AND version = $3 AND filename = $4",
            )
            .bind(repo.to_string())
            .bind(package.to_owned())
            .bind(version)
            .bind(filename)
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        if checked {
            sqlx::query(
            "INSERT INTO upstream_checks (repo_id, package, checked_at, found) VALUES ($1, $2, $3, $4)
             ON CONFLICT (repo_id, package) DO UPDATE
                SET checked_at = excluded.checked_at, found = excluded.found",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .bind(now)
        .bind(i64::from(!files.is_empty()))
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        }
        for f in files {
            sqlx::query(
                "INSERT INTO upstream_files (id, repo_id, package, version, filename, url,
                    upstream_sha256, observed_at, refreshed_at, meta, size, yanked, yank_reason,
                    upload_time, prerelease, facts_extra)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, $9, $10, $11, $12, $13, $14, $15)
                 ON CONFLICT (repo_id, package, version, filename) DO UPDATE
                    SET url = excluded.url, upstream_sha256 = excluded.upstream_sha256,
                        refreshed_at = excluded.refreshed_at, meta = excluded.meta,
                        size = excluded.size,
                        yanked = excluded.yanked, yank_reason = excluded.yank_reason,
                        upload_time = excluded.upload_time,
                        prerelease = excluded.prerelease, facts_extra = excluded.facts_extra",
            )
            .bind(RowId::new().to_string())
            .bind(repo.to_string())
            .bind(package.to_owned())
            .bind(f.version.clone())
            .bind(f.filename.clone())
            .bind(f.url.clone())
            .bind(f.upstream_sha256.clone())
            .bind(now)
            .bind((!f.meta.is_null()).then(|| f.meta.to_string()))
            .bind(f.announced.size)
            .bind(i64::from(f.announced.yanked.is_some()))
            .bind(f.announced.yanked.clone().filter(|r| !r.is_empty()))
            .bind(f.announced.upload_time)
            .bind(i64::from(f.announced.prerelease))
            .bind(
                (!f.announced.facts_extra.is_empty())
                    .then(|| serde_json::to_string(&f.announced.facts_extra).unwrap_or_default()),
            )
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        if !files.is_empty() {
            sqlx::query(
                "UPDATE repositories SET observed_from = $1 WHERE id = $2 AND observed_from IS NULL",
            )
            .bind(utc_date(now))
            .bind(repo.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }
}

impl UpstreamRepo for SqlStore {
    async fn observe_upstream(
        &self,
        repo: RepoId,
        package: &str,
        files: &[ObservedFile],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        self.observe(repo, package, files, outbox, now, true).await
    }

    async fn observe_upstream_listed(
        &self,
        repo: RepoId,
        package: &str,
        files: &[ObservedFile],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        self.observe(repo, package, files, outbox, now, false).await
    }

    async fn upstream_file(
        &self,
        repo: RepoId,
        package: &str,
        version: &str,
        filename: &str,
    ) -> StoreResult<Option<UpstreamFile>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {UPSTREAM_COLS} FROM upstream_files
             WHERE repo_id = $1 AND package = $2 AND version = $3 AND filename = $4"
        )))
        .bind(repo.to_string())
        .bind(package.to_owned())
        .bind(version.to_owned())
        .bind(filename.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(upstream_from).transpose()
    }

    async fn upstream_files(&self, repo: RepoId, package: &str) -> StoreResult<Vec<UpstreamFile>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {UPSTREAM_COLS} FROM upstream_files WHERE repo_id = $1 AND package = $2
             ORDER BY version, filename"
        )))
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(upstream_from).collect()
    }

    async fn all_upstream_files(&self, repo: RepoId) -> StoreResult<Vec<UpstreamFile>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {UPSTREAM_COLS} FROM upstream_files WHERE repo_id = $1
             ORDER BY package, version, filename"
        )))
        .bind(repo.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(upstream_from).collect()
    }

    async fn upstream_checked_at(
        &self,
        repo: RepoId,
        package: &str,
    ) -> StoreResult<Option<Millis>> {
        let row = sqlx::query(
            "SELECT checked_at FROM upstream_checks WHERE repo_id = $1 AND package = $2",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(|r| get(r, "checked_at")).transpose()
    }

    async fn forget_upstream(&self, repo: RepoId, outbox: Outbox, now: Millis) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        for table in ["upstream_files", "upstream_checks"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE repo_id = $1"
            )))
            .bind(repo.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn upstream_packages(
        &self,
        repo: RepoId,
        after: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<String>> {
        let rows = sqlx::query(
            "SELECT DISTINCT package FROM upstream_files WHERE repo_id = $1 AND package > $2
             ORDER BY package LIMIT $3",
        )
        .bind(repo.to_string())
        .bind(after.unwrap_or("").to_owned())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(|r| get(r, "package")).collect()
    }
}

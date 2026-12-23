//! Upstream binary import (E06 story 6.4; migration 0026): import sources
//! and the files imported from them.

use super::{SqlStore, get, map_error, parsed, parsed_opt, write_outbox};
use crate::model::{BinaryImport, ImportSource, Outbox, TermsCheck};
use crate::repo::{ImportRepo, StoreError, StoreResult};
use registry_types::id::RepoId;
use registry_types::{Millis, Principal, PrincipalKind};
use sqlx::any::AnyRow;

const SOURCE_COLUMNS: &str = "name, kind, url, enabled, priority, terms_outcome, terms_reference,
    terms_by_kind, terms_by_id, terms_at, revision, created_at, updated_at";

fn source_row(r: &AnyRow) -> StoreResult<ImportSource> {
    let outcome: Option<String> = get(r, "terms_outcome")?;
    let terms = match outcome {
        None => None,
        Some(outcome) => {
            let kind: String = get::<Option<String>>(r, "terms_by_kind")?.unwrap_or_default();
            Some(TermsCheck {
                outcome,
                reference: get::<Option<String>>(r, "terms_reference")?.unwrap_or_default(),
                by: Principal {
                    kind: PrincipalKind::parse(&kind)
                        .ok_or_else(|| super::corrupt("terms_by_kind", &kind))?,
                    id: get(r, "terms_by_id")?,
                    token_id: None,
                },
                at: get::<Option<i64>>(r, "terms_at")?.unwrap_or_default(),
            })
        }
    };
    Ok(ImportSource {
        name: get(r, "name")?,
        kind: get(r, "kind")?,
        url: get(r, "url")?,
        enabled: get::<i64>(r, "enabled")? != 0,
        priority: get(r, "priority")?,
        terms,
        revision: get(r, "revision")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
    })
}

fn import_row(r: &AnyRow) -> StoreResult<BinaryImport> {
    Ok(BinaryImport {
        repo_id: parsed(r, "repo_id")?,
        filename: get(r, "filename")?,
        source: get(r, "source")?,
        package: get(r, "package")?,
        version: get(r, "version")?,
        target: get(r, "target")?,
        r_minor: get(r, "r_minor")?,
        url: get(r, "url")?,
        digest: parsed_opt(r, "digest")?,
        outcome: get(r, "outcome")?,
        error: get(r, "error")?,
        created_at: get(r, "created_at")?,
    })
}

impl ImportRepo for SqlStore {
    async fn import_sources(&self) -> StoreResult<Vec<ImportSource>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SOURCE_COLUMNS} FROM import_sources ORDER BY name"
        )))
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(source_row).collect()
    }

    async fn import_source(&self, name: &str) -> StoreResult<Option<ImportSource>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SOURCE_COLUMNS} FROM import_sources WHERE name = $1"
        )))
        .bind(name.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(source_row).transpose()
    }

    async fn save_import_source(
        &self,
        s: &ImportSource,
        expected: Option<i64>,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        let t = s.terms.as_ref();
        let insert =
            "INSERT INTO import_sources (name, kind, url, enabled, priority, terms_outcome,
                terms_reference, terms_by_kind, terms_by_id, terms_at, revision, created_at,
                updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT (name) DO NOTHING";
        let update = "UPDATE import_sources SET kind = $2, url = $3, enabled = $4, priority = $5,
                terms_outcome = $6, terms_reference = $7, terms_by_kind = $8, terms_by_id = $9,
                terms_at = $10, revision = $11, created_at = $12, updated_at = $13
             WHERE name = $1 AND revision = $14";
        let q = sqlx::query(if expected.is_none() { insert } else { update })
            .bind(s.name.clone())
            .bind(s.kind.clone())
            .bind(s.url.clone())
            .bind(i64::from(s.enabled))
            .bind(s.priority)
            .bind(t.map(|t| t.outcome.clone()))
            .bind(t.map(|t| t.reference.clone()))
            .bind(t.map(|t| t.by.kind.as_str().to_owned()))
            .bind(t.and_then(|t| t.by.id.clone()))
            .bind(t.map(|t| t.at))
            .bind(s.revision)
            .bind(s.created_at)
            .bind(s.updated_at);
        let q = match expected {
            Some(rev) => q.bind(rev),
            None => q,
        };
        let n = q
            .execute(&mut *tx)
            .await
            .map_err(map_error)?
            .rows_affected();
        if n == 0 {
            tx.rollback().await.map_err(map_error)?;
            return Err(StoreError::Conflict);
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn record_binary_import(
        &self,
        row: &BinaryImport,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO binary_imports (repo_id, filename, source, package, version, target,
                r_minor, url, digest, outcome, error, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             ON CONFLICT (repo_id, filename, source) DO UPDATE SET url = excluded.url,
                digest = excluded.digest, outcome = excluded.outcome, error = excluded.error,
                created_at = excluded.created_at",
        )
        .bind(row.repo_id.to_string())
        .bind(row.filename.clone())
        .bind(row.source.clone())
        .bind(row.package.clone())
        .bind(row.version.clone())
        .bind(row.target.clone())
        .bind(row.r_minor.clone())
        .bind(row.url.clone())
        .bind(row.digest.map(|d| d.to_string()))
        .bind(row.outcome.clone())
        .bind(row.error.clone())
        .bind(row.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn binary_imports(&self, repo: Option<RepoId>) -> StoreResult<Vec<BinaryImport>> {
        let rows = sqlx::query(
            "SELECT repo_id, filename, source, package, version, target, r_minor, url, digest,
                outcome, error, created_at
             FROM binary_imports WHERE ($1 = '' OR repo_id = $1)
             ORDER BY repo_id, filename, source",
        )
        .bind(repo.map(|r| r.to_string()).unwrap_or_default())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(import_row).collect()
    }

    async fn binary_imports_of_file(
        &self,
        repo: RepoId,
        filename: &str,
    ) -> StoreResult<Vec<BinaryImport>> {
        let rows = sqlx::query(
            "SELECT repo_id, filename, source, package, version, target, r_minor, url, digest,
                outcome, error, created_at
             FROM binary_imports WHERE repo_id = $1 AND filename = $2 ORDER BY source",
        )
        .bind(repo.to_string())
        .bind(filename.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(import_row).collect()
    }
}

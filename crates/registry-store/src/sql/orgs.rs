//! `organisations` and `repositories`.

use super::{ORG_COLS, REPO_COLS, SqlStore, map_error, org_from, repo_from, write_outbox};
use crate::model::{Organisation, Outbox, Repository};
use crate::repo::{OrgRepo, RepositoryRepo, StoreError, StoreResult};
use registry_types::Millis;
use registry_types::id::{OrgId, RepoId};
use sqlx::{Any, Transaction};

impl OrgRepo for SqlStore {
    async fn insert_org(
        &self,
        org: &Organisation,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<Vec<i64>> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO organisations (id, created_at, updated_at, revision, name, display_name, state)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(org.id.to_string())
        .bind(org.created_at)
        .bind(org.updated_at)
        .bind(org.revision)
        .bind(org.name.clone())
        .bind(org.display_name.clone())
        .bind(org.state.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        let seqs = write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(seqs)
    }

    async fn org(&self, id: OrgId) -> StoreResult<Option<Organisation>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ORG_COLS} FROM organisations WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(org_from).transpose()
    }

    async fn org_by_name(&self, name: &str) -> StoreResult<Option<Organisation>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ORG_COLS} FROM organisations WHERE name = $1"
        )))
        .bind(name.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(org_from).transpose()
    }

    async fn list_orgs(&self, after: Option<&str>, limit: i64) -> StoreResult<Vec<Organisation>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ORG_COLS} FROM organisations WHERE name > $1 ORDER BY name LIMIT $2"
        )))
        .bind(after.unwrap_or("").to_owned())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(org_from).collect()
    }

    async fn update_org(
        &self,
        org: &Organisation,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<Organisation> {
        let mut tx = self.begin_write().await?;
        let changed = sqlx::query(
            "UPDATE organisations SET display_name = $1, state = $2, updated_at = $3,
                revision = revision + 1
             WHERE id = $4 AND revision = $5",
        )
        .bind(org.display_name.clone())
        .bind(org.state.as_str())
        .bind(now)
        .bind(org.id.to_string())
        .bind(org.revision)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if changed == 0 {
            let exists = sqlx::query("SELECT id FROM organisations WHERE id = $1")
                .bind(org.id.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_error)?;
            return Err(if exists.is_some() {
                StoreError::Conflict
            } else {
                StoreError::NotFound
            });
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ORG_COLS} FROM organisations WHERE id = $1"
        )))
        .bind(org.id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_error)?;
        let stored = org_from(&row)?;
        tx.commit().await.map_err(map_error)?;
        Ok(stored)
    }
}

impl RepositoryRepo for SqlStore {
    async fn insert_repository(
        &self,
        repo: &Repository,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<Vec<i64>> {
        let mut tx = self.begin_write().await?;
        insert_repository_tx(&mut tx, repo).await?;
        let seqs = write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(seqs)
    }

    async fn repository(&self, id: RepoId) -> StoreResult<Option<Repository>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {REPO_COLS} FROM repositories WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(repo_from).transpose()
    }

    async fn repository_by_name(&self, org: OrgId, name: &str) -> StoreResult<Option<Repository>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {REPO_COLS} FROM repositories WHERE org_id = $1 AND name = $2"
        )))
        .bind(org.to_string())
        .bind(name.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(repo_from).transpose()
    }

    async fn list_repositories(
        &self,
        org: OrgId,
        after: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<Repository>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {REPO_COLS} FROM repositories WHERE org_id = $1 AND name > $2
             ORDER BY name LIMIT $3"
        )))
        .bind(org.to_string())
        .bind(after.unwrap_or("").to_owned())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(repo_from).collect()
    }

    async fn update_repository(
        &self,
        repo: &Repository,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<Repository> {
        let mut tx = self.begin_write().await?;
        update_repository_tx(&mut tx, repo, now).await?;
        super::views::refuse_private_member_tx(&mut tx, repo).await?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        super::views::record_listing_virtuals_tx(&mut tx, repo.id).await?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {REPO_COLS} FROM repositories WHERE id = $1"
        )))
        .bind(repo.id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_error)?;
        let stored = repo_from(&row)?;
        tx.commit().await.map_err(map_error)?;
        Ok(stored)
    }
}

/// Inserts the repository row inside `tx`.
pub(crate) async fn insert_repository_tx(
    tx: &mut Transaction<'static, Any>,
    repo: &Repository,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO repositories (id, created_at, updated_at, revision, org_id, name, kind,
                repo_type, visibility, state, config, head_seq, observed_from)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(repo.id.to_string())
    .bind(repo.created_at)
    .bind(repo.updated_at)
    .bind(repo.revision)
    .bind(repo.org_id.to_string())
    .bind(repo.name.clone())
    .bind(repo.kind.as_str())
    .bind(repo.repo_type.clone())
    .bind(repo.visibility.as_str())
    .bind(repo.state.as_str())
    .bind(repo.config.to_string())
    .bind(repo.head_seq)
    .bind(repo.observed_from.clone())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

/// Compare-and-set of the repository row on `revision`, inside `tx`.
pub(crate) async fn update_repository_tx(
    tx: &mut Transaction<'static, Any>,
    repo: &Repository,
    now: Millis,
) -> StoreResult<()> {
    let changed = sqlx::query(
        "UPDATE repositories SET visibility = $1, state = $2, config = $3, updated_at = $4,
                revision = revision + 1
             WHERE id = $5 AND revision = $6",
    )
    .bind(repo.visibility.as_str())
    .bind(repo.state.as_str())
    .bind(repo.config.to_string())
    .bind(now)
    .bind(repo.id.to_string())
    .bind(repo.revision)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?
    .rows_affected();
    if changed == 0 {
        let exists = sqlx::query("SELECT id FROM repositories WHERE id = $1")
            .bind(repo.id.to_string())
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_error)?;
        return Err(if exists.is_some() {
            StoreError::Conflict
        } else {
            StoreError::NotFound
        });
    }
    Ok(())
}

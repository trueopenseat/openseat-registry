//! Policy sets, effective revisions, approvals and flags (E03 story 3.2;
//! AD-63, AD-66, AD-68).

use super::{SqlStore, get, map_error, parsed, parsed_opt, write_outbox};
use crate::model::{Approval, Flag, Outbox, PolicyRevisionRow, PolicySetRow};
use crate::repo::{PolicyRepo, StoreError, StoreResult};
use registry_types::Millis;
use registry_types::id::{ArtifactId, DecisionId, OrgId, RepoId};
use sqlx::any::AnyRow;
use sqlx::{Any, Transaction};

const SET_COLS: &str = "id, created_at, updated_at, revision, org_id, repo_id, source, normalised";

fn set_from(r: &AnyRow) -> StoreResult<PolicySetRow> {
    Ok(PolicySetRow {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
        revision: get(r, "revision")?,
        org_id: parsed(r, "org_id")?,
        repo_id: parsed_opt(r, "repo_id")?,
        source: get(r, "source")?,
        normalised: get(r, "normalised")?,
    })
}

const APPROVAL_COLS: &str = "id, created_at, repo_id, artifact_id, decision_id, action, \
    principal_kind, principal_id, person_key, note, basis";

fn approval_from(r: &AnyRow) -> StoreResult<Approval> {
    Ok(Approval {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        repo_id: parsed(r, "repo_id")?,
        artifact_id: parsed(r, "artifact_id")?,
        decision_id: parsed(r, "decision_id")?,
        action: get(r, "action")?,
        principal_kind: get(r, "principal_kind")?,
        principal_id: get(r, "principal_id")?,
        person_key: get(r, "person_key")?,
        note: get(r, "note")?,
        basis: get(r, "basis")?,
    })
}

async fn set_in(
    tx: &mut Transaction<'static, Any>,
    org: OrgId,
    repo: Option<RepoId>,
) -> StoreResult<Option<PolicySetRow>> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SET_COLS} FROM policy_sets WHERE org_id = $1 AND coalesce(repo_id, '') = $2"
    )))
    .bind(org.to_string())
    .bind(repo.map(|r| r.to_string()).unwrap_or_default())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_error)?;
    row.as_ref().map(set_from).transpose()
}

async fn put_revisions(
    tx: &mut Transaction<'static, Any>,
    revisions: &[PolicyRevisionRow],
) -> StoreResult<()> {
    for r in revisions {
        sqlx::query(
            "INSERT INTO policy_revisions (hash, created_at, normalised) VALUES ($1, $2, $3)
             ON CONFLICT (hash) DO NOTHING",
        )
        .bind(r.hash.clone())
        .bind(r.created_at)
        .bind(r.normalised.clone())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    }
    Ok(())
}

/// Replaces the flag rows of a file (inside a transition's transaction).
pub(super) async fn replace_flags(
    tx: &mut Transaction<'static, Any>,
    repo: RepoId,
    artifact: ArtifactId,
    flags: &[Flag],
    now: Millis,
) -> StoreResult<()> {
    sqlx::query("DELETE FROM decision_flags WHERE repo_id = $1 AND artifact_id = $2")
        .bind(repo.to_string())
        .bind(artifact.to_string())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    for f in flags {
        sqlx::query(
            "INSERT INTO decision_flags (repo_id, artifact_id, adapter, finding_id, kind,
                severity, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (repo_id, artifact_id, adapter, finding_id) DO NOTHING",
        )
        .bind(repo.to_string())
        .bind(artifact.to_string())
        .bind(f.adapter.clone())
        .bind(f.finding_id.clone())
        .bind(f.kind.clone())
        .bind(f.severity.clone())
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    }
    Ok(())
}

/// Records an approval (inside a transition's transaction); a repeat by
/// the same person and action is a no-op.
pub(super) async fn insert_approval(
    tx: &mut Transaction<'static, Any>,
    a: &Approval,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO approvals (id, created_at, repo_id, artifact_id, decision_id, action,
            principal_kind, principal_id, person_key, note, basis)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (decision_id, person_key, action, basis) DO NOTHING",
    )
    .bind(a.id.to_string())
    .bind(a.created_at)
    .bind(a.repo_id.to_string())
    .bind(a.artifact_id.to_string())
    .bind(a.decision_id.to_string())
    .bind(a.action.clone())
    .bind(a.principal_kind.clone())
    .bind(a.principal_id.clone())
    .bind(a.person_key.clone())
    .bind(a.note.clone())
    .bind(a.basis.clone())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

impl PolicyRepo for SqlStore {
    async fn policy_set(
        &self,
        org: OrgId,
        repo: Option<RepoId>,
    ) -> StoreResult<Option<PolicySetRow>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SET_COLS} FROM policy_sets WHERE org_id = $1 AND coalesce(repo_id, '') = $2"
        )))
        .bind(org.to_string())
        .bind(repo.map(|r| r.to_string()).unwrap_or_default())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(set_from).transpose()
    }

    async fn policy_sets_of_org(&self, org: OrgId) -> StoreResult<Vec<PolicySetRow>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SET_COLS} FROM policy_sets WHERE org_id = $1 ORDER BY id"
        )))
        .bind(org.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(set_from).collect()
    }

    async fn put_policy_set(
        &self,
        set: &PolicySetRow,
        expected: Option<i64>,
        revisions: &[PolicyRevisionRow],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<PolicySetRow> {
        let mut tx = self.begin_write().await?;
        let existing = set_in(&mut tx, set.org_id, set.repo_id).await?;
        let current = existing.as_ref().map_or(0, |e| e.revision);
        if expected.is_some_and(|e| e != current) {
            tx.rollback().await.map_err(map_error)?;
            return Err(StoreError::Conflict);
        }
        match &existing {
            Some(e) => {
                sqlx::query(
                    "UPDATE policy_sets SET source = $1, normalised = $2, updated_at = $3,
                        revision = revision + 1
                     WHERE id = $4 AND revision = $5",
                )
                .bind(set.source.clone())
                .bind(set.normalised.clone())
                .bind(now)
                .bind(e.id.to_string())
                .bind(e.revision)
                .execute(&mut *tx)
                .await
                .map_err(map_error)?;
            }
            None => {
                sqlx::query(
                    "INSERT INTO policy_sets (id, created_at, updated_at, revision, org_id,
                        repo_id, source, normalised)
                     VALUES ($1, $2, $2, 1, $3, $4, $5, $6)",
                )
                .bind(set.id.to_string())
                .bind(now)
                .bind(set.org_id.to_string())
                .bind(set.repo_id.map(|r| r.to_string()))
                .bind(set.source.clone())
                .bind(set.normalised.clone())
                .execute(&mut *tx)
                .await
                .map_err(|e| match map_error(e) {
                    StoreError::NameTaken => StoreError::Conflict,
                    other => other,
                })?;
            }
        }
        put_revisions(&mut tx, revisions).await?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        let stored = set_in(&mut tx, set.org_id, set.repo_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        tx.commit().await.map_err(map_error)?;
        Ok(stored)
    }

    async fn delete_policy_set(
        &self,
        org: OrgId,
        repo: RepoId,
        expected: Option<i64>,
        revisions: &[PolicyRevisionRow],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        let existing = set_in(&mut tx, org, Some(repo)).await?;
        if let (Some(want), Some(e)) = (expected, &existing)
            && want != e.revision
        {
            tx.rollback().await.map_err(map_error)?;
            return Err(StoreError::Conflict);
        }
        let gone = sqlx::query("DELETE FROM policy_sets WHERE org_id = $1 AND repo_id = $2")
            .bind(org.to_string())
            .bind(repo.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_error)?
            .rows_affected();
        if gone == 0 {
            tx.rollback().await.map_err(map_error)?;
            return Err(StoreError::NotFound);
        }
        put_revisions(&mut tx, revisions).await?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn policy_revision(&self, hash: &str) -> StoreResult<Option<PolicyRevisionRow>> {
        let row = sqlx::query(
            "SELECT hash, created_at, normalised FROM policy_revisions WHERE hash = $1",
        )
        .bind(hash.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref()
            .map(|r| {
                Ok(PolicyRevisionRow {
                    hash: get(r, "hash")?,
                    created_at: get(r, "created_at")?,
                    normalised: get(r, "normalised")?,
                })
            })
            .transpose()
    }

    async fn approvals(&self, decision: DecisionId) -> StoreResult<Vec<Approval>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {APPROVAL_COLS} FROM approvals WHERE decision_id = $1 ORDER BY created_at, id"
        )))
        .bind(decision.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(approval_from).collect()
    }

    async fn repos_with_builtin_decisions(&self) -> StoreResult<Vec<RepoId>> {
        let rows = sqlx::query(
            "SELECT DISTINCT repo_id FROM decisions
             WHERE current = 1 AND state NOT IN ('staged', 'rejected')
               AND substr(policy_revision, 1, 8) = 'builtin:'",
        )
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(|r| parsed(r, "repo_id")).collect()
    }

    async fn decision_flags(&self, repo: RepoId, artifact: ArtifactId) -> StoreResult<Vec<Flag>> {
        let rows = sqlx::query(
            "SELECT adapter, finding_id, kind, severity FROM decision_flags
             WHERE repo_id = $1 AND artifact_id = $2",
        )
        .bind(repo.to_string())
        .bind(artifact.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let mut out: Vec<Flag> = rows
            .iter()
            .map(|r| {
                Ok(Flag {
                    adapter: get(r, "adapter")?,
                    finding_id: get(r, "finding_id")?,
                    kind: get(r, "kind")?,
                    severity: get(r, "severity")?,
                })
            })
            .collect::<StoreResult<_>>()?;
        // Ordered here, not by the database's collation.
        out.sort();
        Ok(out)
    }
}

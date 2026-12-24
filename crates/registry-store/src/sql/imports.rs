//! Upstream binary import (E06 story 6.4; migration 0026): import sources
//! and the files imported from them.

use super::{SqlStore, get, map_error, parsed, parsed_opt, write_outbox};
use crate::model::{BinaryImport, ImportSource, Outbox, TermsCheck};
use crate::repo::{ImportRepo, LifecycleRepo, StoreError, StoreResult};
use registry_types::DecisionState;
use registry_types::id::RepoId;
use registry_types::{Millis, Principal, PrincipalKind};
use sqlx::any::AnyRow;
use std::collections::{BTreeMap, HashMap};

const SOURCE_COLUMNS: &str = "name, kind, url, enabled, priority, terms_outcome, terms_reference,
    terms_by_kind, terms_by_id, terms_at, terms_kind, terms_url, revision, created_at, updated_at";

const IMPORT_COLUMNS: &str = "repo_id, filename, source, package, version, target, r_minor,
    source_filename, url, digest, outcome, error, asked_md5, created_at";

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
                kind: get::<Option<String>>(r, "terms_kind")?.unwrap_or_default(),
                url: get::<Option<String>>(r, "terms_url")?.unwrap_or_default(),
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
        source_filename: get(r, "source_filename")?,
        url: get(r, "url")?,
        digest: parsed_opt(r, "digest")?,
        outcome: get(r, "outcome")?,
        error: get(r, "error")?,
        asked_md5: get(r, "asked_md5")?,
        created_at: get(r, "created_at")?,
    })
}

impl SqlStore {
    /// The state of the source file's current decision of every `imported`
    /// record (of `repo` and `package` when given), by repository and
    /// stored file name, in one statement: the claim holder's, else
    /// rejected (as [`ImportRepo::import_source_state`] reads it).
    pub(super) async fn import_states(
        &self,
        of: Option<(RepoId, &str)>,
    ) -> StoreResult<HashMap<(String, String), DecisionState>> {
        let narrow = match of {
            Some(_) => "AND bi.repo_id = $1 AND bi.package = $2",
            None => "",
        };
        let mut q = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT bi.repo_id AS repo_id, bi.filename AS filename, d.state AS state
             FROM binary_imports bi
             LEFT JOIN decisions d ON d.repo_id = bi.repo_id AND d.package = bi.package
                AND d.version = bi.version AND d.filename = bi.source_filename
                AND d.current = 1 AND d.state <> 'rejected'
             WHERE bi.outcome = 'imported' {narrow}"
        )));
        if let Some((repo, package)) = of {
            q = q.bind(repo.to_string()).bind(package.to_owned());
        }
        let rows = q.fetch_all(&self.readers).await.map_err(map_error)?;
        let mut out = HashMap::new();
        for r in &rows {
            let state = match get::<Option<String>>(r, "state")? {
                Some(s) => DecisionState::parse(&s).ok_or_else(|| super::corrupt("state", &s))?,
                None => DecisionState::Rejected,
            };
            out.insert((get(r, "repo_id")?, get(r, "filename")?), state);
        }
        Ok(out)
    }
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
                terms_reference, terms_by_kind, terms_by_id, terms_at, terms_kind, terms_url,
                revision, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
             ON CONFLICT (name) DO NOTHING";
        let update = "UPDATE import_sources SET kind = $2, url = $3, enabled = $4, priority = $5,
                terms_outcome = $6, terms_reference = $7, terms_by_kind = $8, terms_by_id = $9,
                terms_at = $10, terms_kind = $11, terms_url = $12, revision = $13,
                created_at = $14, updated_at = $15
             WHERE name = $1 AND revision = $16";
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
            .bind(t.map(|t| t.kind.clone()))
            .bind(t.map(|t| t.url.clone()))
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
    ) -> StoreResult<bool> {
        let mut tx = self.begin_write().await?;
        // Code review 6.4: a refusal never replaces an `imported` record
        // (two runs racing, the second refused for the first's bytes).
        let n = sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO binary_imports ({IMPORT_COLUMNS})
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
             ON CONFLICT (repo_id, filename, source) DO UPDATE SET url = excluded.url,
                source_filename = excluded.source_filename,
                digest = excluded.digest, outcome = excluded.outcome, error = excluded.error,
                asked_md5 = excluded.asked_md5, created_at = excluded.created_at
             WHERE binary_imports.outcome <> 'imported' OR excluded.outcome = 'imported'"
        )))
        .bind(row.repo_id.to_string())
        .bind(row.filename.clone())
        .bind(row.source.clone())
        .bind(row.package.clone())
        .bind(row.version.clone())
        .bind(row.target.clone())
        .bind(row.r_minor.clone())
        .bind(row.source_filename.clone())
        .bind(row.url.clone())
        .bind(row.digest.map(|d| d.to_string()))
        .bind(row.outcome.clone())
        .bind(row.error.clone())
        .bind(row.asked_md5.clone())
        .bind(row.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if n == 0 {
            tx.rollback().await.map_err(map_error)?;
            return Ok(false);
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(true)
    }

    async fn reset_binary_imports(
        &self,
        repo: RepoId,
        filename: Option<&str>,
        source: Option<&str>,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<u64> {
        let mut tx = self.begin_write().await?;
        let n = sqlx::query(
            "DELETE FROM binary_imports WHERE repo_id = $1 AND outcome = 'refused'
                AND ($2 = '' OR filename = $2) AND ($3 = '' OR source = $3)",
        )
        .bind(repo.to_string())
        .bind(filename.unwrap_or_default().to_owned())
        .bind(source.unwrap_or_default().to_owned())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if n > 0 {
            write_outbox(self, &mut tx, &outbox, now).await?;
        }
        tx.commit().await.map_err(map_error)?;
        Ok(n)
    }

    async fn binary_imports(&self, repo: Option<RepoId>) -> StoreResult<Vec<BinaryImport>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {IMPORT_COLUMNS}
             FROM binary_imports WHERE ($1 = '' OR repo_id = $1)
             ORDER BY repo_id, filename, source"
        )))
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
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {IMPORT_COLUMNS}
             FROM binary_imports WHERE repo_id = $1 AND filename = $2 ORDER BY source"
        )))
        .bind(repo.to_string())
        .bind(filename.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(import_row).collect()
    }

    async fn import_source_state(
        &self,
        repo: RepoId,
        package: &str,
        version: &str,
        filename: &str,
    ) -> StoreResult<Option<DecisionState>> {
        let source: Option<String> = sqlx::query_scalar(
            "SELECT MIN(source_filename) FROM binary_imports
             WHERE repo_id = $1 AND package = $2 AND version = $3 AND filename = $4
               AND outcome = 'imported'",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .bind(version.to_owned())
        .bind(filename.to_owned())
        .fetch_one(&self.readers)
        .await
        .map_err(map_error)?;
        let Some(source) = source else {
            return Ok(None);
        };
        // The source file's current decision (as the gate reads a file's):
        // the claim holder, else the latest rejected one; none: rejected.
        Ok(Some(
            self.current_decision_for_file(repo, package, version, &source)
                .await?
                .map_or(DecisionState::Rejected, |d| d.state),
        ))
    }

    async fn import_source_states(
        &self,
        repo: RepoId,
        package: &str,
    ) -> StoreResult<BTreeMap<String, DecisionState>> {
        Ok(self
            .import_states(Some((repo, package)))
            .await?
            .into_iter()
            .map(|((_, filename), state)| (filename, state))
            .collect())
    }
}

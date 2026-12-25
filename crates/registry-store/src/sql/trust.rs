//! E03 story 3.3 (AD-62, AD-67): `scanner_state`, `rescan_runs` and
//! `exemptions`. Their writes ride on an outbox ([`TrustWrite`]), so an
//! announcement, a grant, a revocation or an expiry commits with the
//! re-evaluation and events it causes.

use super::{SqlStore, get, json, map_error, parsed};
use crate::model::{Attestation, Exemption, FileKey, RescanRun, Sbom, ScannerState, TrustWrite};
use crate::repo::{StoreError, StoreResult, TrustRepo};
use registry_types::id::{RepoId, RowId};
use registry_types::{Digest, Millis};
use sqlx::any::AnyRow;
use sqlx::{Any, Transaction};

const SCANNER_COLS: &str =
    "name, version, db_epoch, announced_at, announced_by_kind, announced_by_id";
const RUN_COLS: &str =
    "id, created_at, adapter, adapter_version, db_epoch, cursor, enqueued, state, finished_at";
const EXEMPTION_COLS: &str = "id, created_at, repo_id, digest, finding_id, adapter, finding_kind, \
    reason, expires_at, approver_kind, approver_id, state, ended_at, ended_by_kind, ended_by_id";

const ATTESTATION_COLS: &str = "id, created_at, repo_id, package, version, filename, \
    subject_digest, predicate_type, bundle_digest, publisher, verified_at, integrated_time, \
    log_index, created_by_kind, created_by_id";
const SBOM_COLS: &str = "id, created_at, repo_id, package, version, filename, subject_digest, \
    digest, format, spec_version, media_type, size, created_by_kind, created_by_id";

fn file_from(r: &AnyRow) -> StoreResult<FileKey> {
    Ok(FileKey {
        repo_id: parsed(r, "repo_id")?,
        package: get(r, "package")?,
        version: get(r, "version")?,
        filename: get(r, "filename")?,
        digest: parsed(r, "subject_digest")?,
    })
}

/// A unique violation of a file's attestation or SBOM is a conflict the
/// caller resolves (it is never dropped silently: review F8, F38).
fn conflict_error(e: sqlx::Error) -> StoreError {
    match map_error(e) {
        StoreError::NameTaken => StoreError::Conflict,
        other => other,
    }
}

fn attestation_from(r: &AnyRow) -> StoreResult<Attestation> {
    Ok(Attestation {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        file: file_from(r)?,
        predicate_type: get(r, "predicate_type")?,
        bundle_digest: parsed(r, "bundle_digest")?,
        publisher: json(r, "publisher")?,
        verified_at: get(r, "verified_at")?,
        integrated_time: get(r, "integrated_time")?,
        log_index: get(r, "log_index")?,
        created_by_kind: get(r, "created_by_kind")?,
        created_by_id: get(r, "created_by_id")?,
    })
}

fn sbom_from(r: &AnyRow) -> StoreResult<Sbom> {
    Ok(Sbom {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        file: file_from(r)?,
        digest: parsed(r, "digest")?,
        format: get(r, "format")?,
        spec_version: get(r, "spec_version")?,
        media_type: get(r, "media_type")?,
        size: get(r, "size")?,
        created_by_kind: get(r, "created_by_kind")?,
        created_by_id: get(r, "created_by_id")?,
    })
}

fn scanner_from(r: &AnyRow) -> StoreResult<ScannerState> {
    Ok(ScannerState {
        name: get(r, "name")?,
        version: get(r, "version")?,
        db_epoch: get(r, "db_epoch")?,
        announced_at: get(r, "announced_at")?,
        announced_by_kind: get(r, "announced_by_kind")?,
        announced_by_id: get(r, "announced_by_id")?,
    })
}

fn run_from(r: &AnyRow) -> StoreResult<RescanRun> {
    Ok(RescanRun {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        adapter: get(r, "adapter")?,
        adapter_version: get(r, "adapter_version")?,
        db_epoch: get(r, "db_epoch")?,
        cursor: get(r, "cursor")?,
        enqueued: get(r, "enqueued")?,
        state: get(r, "state")?,
        finished_at: get(r, "finished_at")?,
    })
}

fn exemption_from(r: &AnyRow) -> StoreResult<Exemption> {
    Ok(Exemption {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        repo_id: parsed(r, "repo_id")?,
        digest: parsed(r, "digest")?,
        finding_id: get(r, "finding_id")?,
        adapter: get(r, "adapter")?,
        finding_kind: get(r, "finding_kind")?,
        reason: get(r, "reason")?,
        expires_at: get(r, "expires_at")?,
        approver_kind: get(r, "approver_kind")?,
        approver_id: get(r, "approver_id")?,
        state: get(r, "state")?,
        ended_at: get(r, "ended_at")?,
        ended_by_kind: get(r, "ended_by_kind")?,
        ended_by_id: get(r, "ended_by_id")?,
    })
}

/// Applies an outbox's trust writes inside `tx`; a lost compare-and-set is
/// [`StoreError::Conflict`] (the whole transaction rolls back).
pub(crate) async fn apply(
    tx: &mut Transaction<'static, Any>,
    writes: &[TrustWrite],
) -> StoreResult<()> {
    for w in writes {
        match w {
            TrustWrite::Exemption(e) => {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO exemptions ({EXEMPTION_COLS})
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"
                )))
                .bind(e.id.to_string())
                .bind(e.created_at)
                .bind(e.repo_id.to_string())
                .bind(e.digest.to_string())
                .bind(e.finding_id.clone())
                .bind(e.adapter.clone())
                .bind(e.finding_kind.clone())
                .bind(e.reason.clone())
                .bind(e.expires_at)
                .bind(e.approver_kind.clone())
                .bind(e.approver_id.clone())
                .bind(e.state.clone())
                .bind(e.ended_at)
                .bind(e.ended_by_kind.clone())
                .bind(e.ended_by_id.clone())
                .execute(&mut **tx)
                .await
                .map_err(map_error)?;
            }
            TrustWrite::Attestation(a) => {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO attestations ({ATTESTATION_COLS})
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"
                )))
                .bind(a.id.to_string())
                .bind(a.created_at)
                .bind(a.file.repo_id.to_string())
                .bind(a.file.package.clone())
                .bind(a.file.version.clone())
                .bind(a.file.filename.clone())
                .bind(a.file.digest.to_string())
                .bind(a.predicate_type.clone())
                .bind(a.bundle_digest.to_string())
                .bind(a.publisher.to_string())
                .bind(a.verified_at)
                .bind(a.integrated_time)
                .bind(a.log_index)
                .bind(a.created_by_kind.clone())
                .bind(a.created_by_id.clone())
                .execute(&mut **tx)
                .await
                .map_err(conflict_error)?;
            }
            TrustWrite::Sbom(b) => {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO sboms ({SBOM_COLS})
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)"
                )))
                .bind(b.id.to_string())
                .bind(b.created_at)
                .bind(b.file.repo_id.to_string())
                .bind(b.file.package.clone())
                .bind(b.file.version.clone())
                .bind(b.file.filename.clone())
                .bind(b.file.digest.to_string())
                .bind(b.digest.to_string())
                .bind(b.format.clone())
                .bind(b.spec_version.clone())
                .bind(b.media_type.clone())
                .bind(b.size)
                .bind(b.created_by_kind.clone())
                .bind(b.created_by_id.clone())
                .execute(&mut **tx)
                .await
                .map_err(conflict_error)?;
            }
            TrustWrite::EndExemption {
                id,
                state,
                by_kind,
                by_id,
                at,
            } => {
                let changed = sqlx::query(
                    "UPDATE exemptions SET state = $1, ended_at = $2, ended_by_kind = $3,
                        ended_by_id = $4
                     WHERE id = $5 AND state = 'active'",
                )
                .bind(state.clone())
                .bind(*at)
                .bind(by_kind.clone())
                .bind(by_id.clone())
                .bind(id.to_string())
                .execute(&mut **tx)
                .await
                .map_err(map_error)?
                .rows_affected();
                if changed == 0 {
                    return Err(StoreError::Conflict);
                }
            }
            TrustWrite::Scanner { state, expected } => {
                let row = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT {SCANNER_COLS} FROM scanner_state WHERE name = $1"
                )))
                .bind(state.name.clone())
                .fetch_optional(&mut **tx)
                .await
                .map_err(map_error)?;
                let now = row
                    .as_ref()
                    .map(scanner_from)
                    .transpose()?
                    .map(|s| (s.version, s.db_epoch));
                if now != *expected {
                    return Err(StoreError::Conflict);
                }
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO scanner_state ({SCANNER_COLS}) VALUES ($1, $2, $3, $4, $5, $6)
                     ON CONFLICT (name) DO UPDATE SET version = $2, db_epoch = $3,
                        announced_at = $4, announced_by_kind = $5, announced_by_id = $6"
                )))
                .bind(state.name.clone())
                .bind(state.version.clone())
                .bind(state.db_epoch.clone())
                .bind(state.announced_at)
                .bind(state.announced_by_kind.clone())
                .bind(state.announced_by_id.clone())
                .execute(&mut **tx)
                .await
                .map_err(map_error)?;
            }
            TrustWrite::RescanRun(r) => {
                sqlx::query(
                    "UPDATE rescan_runs SET state = 'superseded', finished_at = $1
                     WHERE adapter = $2 AND state = 'running'",
                )
                .bind(r.created_at)
                .bind(r.adapter.clone())
                .execute(&mut **tx)
                .await
                .map_err(map_error)?;
                // A new row per run, even for an epoch announced before:
                // an earlier run and its events keep their id (story 3.3
                // review F12).
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO rescan_runs ({RUN_COLS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"
                )))
                .bind(r.id.to_string())
                .bind(r.created_at)
                .bind(r.adapter.clone())
                .bind(r.adapter_version.clone())
                .bind(r.db_epoch.clone())
                .bind(r.cursor.clone())
                .bind(r.enqueued)
                .bind(r.state.clone())
                .bind(r.finished_at)
                .execute(&mut **tx)
                .await
                .map_err(map_error)?;
            }
            TrustWrite::AdvanceRun {
                id,
                cursor,
                enqueued,
                done,
                at,
            } => {
                let changed = sqlx::query(
                    "UPDATE rescan_runs SET cursor = $1, enqueued = enqueued + $2,
                        state = CASE WHEN $3 = 1 THEN 'done' ELSE state END,
                        finished_at = CASE WHEN $3 = 1 THEN $4 ELSE finished_at END
                     WHERE id = $5 AND state = 'running'",
                )
                .bind(cursor.clone())
                .bind(*enqueued)
                .bind(i64::from(*done))
                .bind(*at)
                .bind(id.to_string())
                .execute(&mut **tx)
                .await
                .map_err(map_error)?
                .rows_affected();
                if changed == 0 {
                    return Err(StoreError::Conflict);
                }
            }
        }
    }
    Ok(())
}

impl SqlStore {
    /// The rows of `table` whose subject digest is one of `files`' (500
    /// per query; the caller keeps the rows of exactly those files).
    async fn rows_of_files(
        &self,
        table: &str,
        cols: &str,
        files: &[FileKey],
    ) -> StoreResult<Vec<AnyRow>> {
        let mut digests: Vec<Digest> = files.iter().map(|f| f.digest).collect();
        digests.sort();
        digests.dedup();
        let mut out = Vec::new();
        for chunk in digests.chunks(500) {
            let marks: Vec<String> = (1..=chunk.len()).map(|i| format!("${i}")).collect();
            let sql = format!(
                "SELECT {cols} FROM {table} WHERE subject_digest IN ({})",
                marks.join(", ")
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
            for d in chunk {
                q = q.bind(d.to_string());
            }
            out.extend(q.fetch_all(&self.readers).await.map_err(map_error)?);
        }
        Ok(out)
    }
}

impl TrustRepo for SqlStore {
    async fn attestations(&self, files: &[FileKey]) -> StoreResult<Vec<Attestation>> {
        let rows = self
            .rows_of_files("attestations", ATTESTATION_COLS, files)
            .await?;
        let files: std::collections::BTreeSet<&FileKey> = files.iter().collect();
        let mut out: Vec<Attestation> = rows
            .iter()
            .map(attestation_from)
            .collect::<StoreResult<Vec<_>>>()?
            .into_iter()
            .filter(|a| files.contains(&a.file))
            .collect();
        out.sort_by_key(|a| (a.created_at, a.id.to_string()));
        Ok(out)
    }

    async fn sboms(&self, files: &[FileKey]) -> StoreResult<Vec<Sbom>> {
        let rows = self.rows_of_files("sboms", SBOM_COLS, files).await?;
        let files: std::collections::BTreeSet<&FileKey> = files.iter().collect();
        let mut out: Vec<Sbom> = rows
            .iter()
            .map(sbom_from)
            .collect::<StoreResult<Vec<_>>>()?
            .into_iter()
            .filter(|b| files.contains(&b.file))
            .collect();
        out.sort_by_key(|a| (a.created_at, a.id.to_string()));
        Ok(out)
    }

    async fn scanner_state(&self, name: &str) -> StoreResult<Option<ScannerState>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SCANNER_COLS} FROM scanner_state WHERE name = $1"
        )))
        .bind(name.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(scanner_from).transpose()
    }

    async fn scanner_states(&self) -> StoreResult<Vec<ScannerState>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SCANNER_COLS} FROM scanner_state"
        )))
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let mut out: Vec<ScannerState> =
            rows.iter().map(scanner_from).collect::<StoreResult<_>>()?;
        // Ordered here, not by the database's collation.
        out.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        Ok(out)
    }

    async fn rescan_run(&self, id: RowId) -> StoreResult<Option<RescanRun>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {RUN_COLS} FROM rescan_runs WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(run_from).transpose()
    }

    async fn rescan_runs(&self, limit: i64) -> StoreResult<Vec<RescanRun>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {RUN_COLS} FROM rescan_runs ORDER BY created_at DESC LIMIT $1"
        )))
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(run_from).collect()
    }

    async fn running_rescan_runs(&self) -> StoreResult<Vec<RescanRun>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {RUN_COLS} FROM rescan_runs WHERE state = 'running' ORDER BY created_at"
        )))
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(run_from).collect()
    }

    async fn last_rescan_slot(&self) -> StoreResult<Option<Millis>> {
        let row = sqlx::query(
            "SELECT MAX(not_before) AS slot FROM jobs
             WHERE kind = 'scan' AND priority = $1 AND state IN ('queued', 'failed')",
        )
        .bind(registry_types::event::priority::RESCAN)
        .fetch_one(&self.readers)
        .await
        .map_err(map_error)?;
        get(&row, "slot")
    }

    #[allow(clippy::too_many_arguments)]
    async fn rescan_page(
        &self,
        adapter: &str,
        version: &str,
        epoch: &str,
        since: Millis,
        media_types: &[String],
        after: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<Digest>> {
        if media_types.is_empty() {
            return Ok(Vec::new());
        }
        let types: Vec<String> = (0..media_types.len())
            .map(|i| format!("${}", i + 7))
            .collect();
        let sql = format!(
            "SELECT DISTINCT a.digest FROM decisions d JOIN artifacts a ON a.id = d.artifact_id
             WHERE d.current IN (1, 2)
               AND (d.state IN ('scanning', 'published', 'yanked', 'awaiting_review')
                    OR (d.state = 'quarantined'
                        AND (d.reason IS NULL OR d.reason <> 'lifecycle.admin_quarantine')))
               AND a.digest > $1
               AND NOT EXISTS (SELECT 1 FROM verdicts v WHERE v.digest = a.digest
                    AND v.adapter = $2 AND v.adapter_version = $3 AND v.db_epoch = $4
                    AND v.created_at >= $6)
               AND a.media_type IN ({})
             ORDER BY a.digest LIMIT $5",
            types.join(", ")
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(after.unwrap_or("").to_owned())
            .bind(adapter.to_owned())
            .bind(version.to_owned())
            .bind(epoch.to_owned())
            .bind(limit)
            .bind(since);
        for m in media_types {
            q = q.bind(m.clone());
        }
        let rows = q.fetch_all(&self.readers).await.map_err(map_error)?;
        rows.iter().map(|r| parsed(r, "digest")).collect()
    }

    async fn exemption(&self, id: RowId) -> StoreResult<Option<Exemption>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {EXEMPTION_COLS} FROM exemptions WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(exemption_from).transpose()
    }

    async fn exemptions(
        &self,
        repo: Option<RepoId>,
        digest: Option<Digest>,
        state: Option<&str>,
    ) -> StoreResult<Vec<Exemption>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {EXEMPTION_COLS} FROM exemptions
             WHERE ($1 = '' OR repo_id = $1) AND ($2 = '' OR digest = $2)
               AND ($3 = '' OR state = $3)
             ORDER BY created_at, id"
        )))
        .bind(repo.map(|r| r.to_string()).unwrap_or_default())
        .bind(digest.map(|d| d.to_string()).unwrap_or_default())
        .bind(state.unwrap_or("").to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(exemption_from).collect()
    }

    async fn due_exemptions(&self, now: Millis, limit: i64) -> StoreResult<Vec<Exemption>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {EXEMPTION_COLS} FROM exemptions
             WHERE state = 'active' AND expires_at <= $1
             ORDER BY expires_at, id LIMIT $2"
        )))
        .bind(now)
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(exemption_from).collect()
    }
}

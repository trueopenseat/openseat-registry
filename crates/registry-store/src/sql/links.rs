//! What stored files name (E09 story 4; migration 0027).

use super::{SqlStore, get, map_error, parsed};
use crate::model::{FileLink, FileLinks, LinkCoverage, UnreadFile};
use crate::repo::{LinkRepo, StoreError, StoreResult};
use registry_types::Millis;
use registry_types::event::kind;
use registry_types::id::{ArtifactId, RepoId};
use sqlx::{Any, Transaction};

/// Rows per `INSERT`: a file can name thousands, and the staging's
/// transaction holds the event counter.
const ROWS: usize = 200;

/// The files repositories hold: `d` a current decision that is not
/// `rejected`, `a` its artifact, `s` its scan row or NULL.
const HELD: &str = "FROM artifacts a LEFT JOIN file_link_scans s ON s.artifact_id = a.id
    WHERE a.repo_type = $1 AND EXISTS (
        SELECT 1 FROM decisions d WHERE d.artifact_id = a.id AND d.current = 1
            AND d.state <> 'rejected' AND ($2 = '' OR d.repo_id = $2))";

/// Writes what `artifact` names, unless a complete record is there.
pub(super) async fn write_links(
    tx: &mut Transaction<'static, Any>,
    artifact: ArtifactId,
    links: &FileLinks,
    now: Millis,
) -> StoreResult<bool> {
    // The scan row is the lock: of two writers of one file the second waits
    // here, then finds the record.
    let wrote = sqlx::query(
        "INSERT INTO file_link_scans (artifact_id, scanned_at, complete, links, problem, meta)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (artifact_id) DO UPDATE SET scanned_at = excluded.scanned_at,
            complete = excluded.complete, links = excluded.links, problem = excluded.problem,
            meta = excluded.meta
         WHERE file_link_scans.complete = 0",
    )
    .bind(artifact.to_string())
    .bind(now)
    .bind(i64::from(links.problem.is_none()))
    .bind(i64::try_from(links.links.len()).unwrap_or(i64::MAX))
    .bind(links.problem.clone())
    .bind(links.meta.to_string())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?
    .rows_affected();
    if wrote == 0 {
        return Ok(false);
    }
    sqlx::query("DELETE FROM file_links WHERE artifact_id = $1")
        .bind(artifact.to_string())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    for rows in links.links.chunks(ROWS) {
        let values: Vec<String> = (0..rows.len())
            .map(|i| format!("($1, ${}, ${}, ${})", i * 3 + 2, i * 3 + 3, i * 3 + 4))
            .collect();
        let sql = format!(
            "INSERT INTO file_links (artifact_id, kind, target, meta) VALUES {}",
            values.join(", ")
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(artifact.to_string());
        for l in rows {
            q = q
                .bind(l.kind.clone())
                .bind(l.target.clone())
                .bind(l.meta.to_string());
        }
        q.execute(&mut **tx).await.map_err(map_error)?;
    }
    Ok(true)
}

fn json(row: &sqlx::any::AnyRow) -> StoreResult<serde_json::Value> {
    let text: String = get(row, "meta")?;
    serde_json::from_str(&text).map_err(|_| super::corrupt("meta", &text))
}

impl LinkRepo for SqlStore {
    async fn record_links(
        &self,
        artifact: ArtifactId,
        links: &FileLinks,
        now: Millis,
    ) -> StoreResult<bool> {
        let mut tx = self.begin().await?;
        let wrote = write_links(&mut tx, artifact, links, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(wrote)
    }

    async fn file_links(&self, artifact: ArtifactId) -> StoreResult<Option<FileLinks>> {
        // One statement: a record replaced between two would mix both.
        let rows = sqlx::query(
            "SELECT s.complete AS complete, s.problem AS problem, s.meta AS scan_meta,
                l.kind AS kind, l.target AS target, l.meta AS meta
             FROM file_link_scans s LEFT JOIN file_links l ON l.artifact_id = s.artifact_id
             WHERE s.artifact_id = $1 ORDER BY l.kind, l.target",
        )
        .bind(artifact.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let Some(first) = rows.first() else {
            return Ok(None);
        };
        let meta: String = get(first, "scan_meta")?;
        let mut out = FileLinks {
            links: Vec::new(),
            problem: get(first, "problem")?,
            meta: serde_json::from_str(&meta).map_err(|_| super::corrupt("meta", &meta))?,
        };
        if get::<i64>(first, "complete")? == 0 && out.problem.is_none() {
            return Err(StoreError::Unavailable(format!(
                "the incomplete links of {artifact} do not say why"
            )));
        }
        for r in &rows {
            if let Some(kind) = get::<Option<String>>(r, "kind")? {
                out.links.push(FileLink {
                    kind,
                    target: get(r, "target")?,
                    meta: json(r)?,
                });
            }
        }
        Ok(Some(out))
    }

    async fn unread_files(
        &self,
        repo_type: &str,
        retry_dead: Millis,
        limit: i64,
    ) -> StoreResult<Vec<UnreadFile>> {
        // A done job without a scan row (its file was read as nothing a
        // repository held) is no reason to leave the file out.
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT a.id AS id, a.repo_type AS repo_type, a.package AS package {HELD}
                AND s.artifact_id IS NULL
                AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.kind = $3
                    AND j.idempotency_key = $4 || a.id
                    AND (j.state IN ('queued', 'leased', 'failed')
                        OR (j.state = 'dead' AND j.finished_at > $5)))
             ORDER BY a.id LIMIT $6"
        )))
        .bind(repo_type.to_owned())
        .bind(String::new())
        .bind(kind::LINKS_SCAN.to_owned())
        .bind(crate::kinds::LINKS_SCAN_KEY.to_owned())
        .bind(retry_dead)
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| {
                Ok(UnreadFile {
                    artifact_id: parsed(r, "id")?,
                    repo_type: get(r, "repo_type")?,
                    package: get(r, "package")?,
                })
            })
            .collect()
    }

    async fn link_coverage(
        &self,
        repo_type: &str,
        repo: Option<RepoId>,
    ) -> StoreResult<LinkCoverage> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(CASE WHEN s.artifact_id IS NULL THEN 1 END) AS unread,
                COUNT(CASE WHEN s.complete = 0 THEN 1 END) AS incomplete {HELD}"
        )))
        .bind(repo_type.to_owned())
        .bind(repo.map(|r| r.to_string()).unwrap_or_default())
        .fetch_one(&self.readers)
        .await
        .map_err(map_error)?;
        Ok(LinkCoverage {
            unread: get(&row, "unread")?,
            incomplete: get(&row, "incomplete")?,
        })
    }
}

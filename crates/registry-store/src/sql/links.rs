//! What stored files name (E09 story 4; migration 0031).

use super::{SqlStore, get, map_error, parsed};
use crate::model::{
    FileLink, FileLinks, GapKind, LinkAnswer, LinkCoverage, LinkGap, LinkScope, Namer, Unknown,
};
use crate::repo::{LinkRepo, StoreResult};
use registry_types::Millis;
use registry_types::event::kind;
use registry_types::id::{ArtifactId, RepoId};
use sqlx::{Any, Transaction};

/// Rows per `INSERT`: a file can name thousands, and the staging's
/// transaction holds the event counter.
const ROWS: usize = 200;

/// The files of a type (`$1`) some repository holds (a decision that is
/// current or superseded, whose bytes a dated view still serves, and not
/// `rejected`): `a` its artifact, `s` its scan row or NULL.
const HELD: &str = "FROM artifacts a LEFT JOIN file_link_scans s ON s.artifact_id = a.id
    WHERE a.repo_type = $1 AND EXISTS (SELECT 1 FROM decisions d
        WHERE d.artifact_id = a.id AND d.current IN (1, 2) AND d.state <> 'rejected')";

/// As [`HELD`], of one repository (`$2`).
const HELD_BY: &str = "FROM decisions d JOIN artifacts a ON a.id = d.artifact_id
    LEFT JOIN file_link_scans s ON s.artifact_id = a.id
    WHERE a.repo_type = $1 AND d.repo_id = $2 AND d.current IN (1, 2) AND d.state <> 'rejected'";

/// Writes what `artifact` names, unless a record is there that stays
/// ([`LinkRepo::record_links`]).
pub(super) async fn write_links(
    tx: &mut Transaction<'static, Any>,
    artifact: ArtifactId,
    reader: i64,
    links: &FileLinks,
    now: Millis,
) -> StoreResult<bool> {
    // The scan row is the lock: of two writers of one file the second waits
    // here, then finds the record.
    let wrote = sqlx::query(
        "INSERT INTO file_link_scans (artifact_id, scanned_at, reader, links, gap, reason)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (artifact_id) DO UPDATE SET scanned_at = excluded.scanned_at,
            reader = excluded.reader, links = excluded.links, gap = excluded.gap,
            reason = excluded.reason
         WHERE file_link_scans.reader < excluded.reader
            OR (file_link_scans.reader = excluded.reader AND file_link_scans.gap IS NOT NULL)",
    )
    .bind(artifact.to_string())
    .bind(now)
    .bind(reader)
    .bind(i64::try_from(links.links.len()).unwrap_or(i64::MAX))
    .bind(links.gap.as_ref().map(|g| g.kind.as_str().to_owned()))
    .bind(links.gap.as_ref().map(|g| g.reason.clone()))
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

fn link(row: &sqlx::any::AnyRow, kind: String) -> StoreResult<FileLink> {
    let meta: String = get(row, "meta")?;
    Ok(FileLink {
        kind,
        target: get(row, "target")?,
        meta: serde_json::from_str(&meta).map_err(|_| super::corrupt("meta", &meta))?,
    })
}

/// `$from` and the placeholders after it, one for each of `n` values.
fn placeholders(from: usize, n: usize) -> String {
    let all: Vec<String> = (from..from + n).map(|i| format!("${i}")).collect();
    all.join(", ")
}

impl SqlStore {
    /// The statement of `quarantined_link` for `repos` repositories, for the
    /// test that explains it. What holds the name now is asked, here and in
    /// [`Self::quarantined_namer_sql`]: only an R binary is ever superseded,
    /// and no link points to one or comes from one.
    ///
    /// The gate runs it for each download, so for each link it must read the
    /// decisions of that name and nothing else. `state <> 'rejected'` is
    /// there for the partial index on the name (SQLite uses it only where
    /// its condition is written out). The state is compared as an
    /// expression, which no index has: SQLite, without statistics, would
    /// read every quarantined decision of the repository for each link.
    #[doc(hidden)]
    pub fn quarantined_link_sql(repos: usize) -> String {
        format!(
            "SELECT l.kind AS kind, l.target AS target, l.meta AS meta FROM file_links l
             WHERE l.artifact_id = $1 AND l.kind = $2 AND EXISTS (SELECT 1 FROM decisions d
                WHERE d.repo_id IN ({}) AND d.package = $3 || l.target
                    AND d.current = 1 AND d.state <> 'rejected'
                    AND d.state || '' = 'quarantined')
             ORDER BY l.target LIMIT 1",
            placeholders(4, repos)
        )
    }

    /// As [`Self::quarantined_link_sql`], of `quarantined_namer`: the
    /// target's namers, and a decision for each (SQLite takes a `CROSS JOIN`
    /// in the order written), or the quarantined decisions where Postgres
    /// knows that they are fewer. The order is by expressions, which no
    /// index has: Postgres would read the repository's decisions by name
    /// until it met the first that fits, all of them when none does.
    #[doc(hidden)]
    pub fn quarantined_namer_sql(repos: usize) -> String {
        format!(
            "SELECT d.package AS package, d.version AS version, d.filename AS filename
             FROM file_links l CROSS JOIN decisions d
             WHERE l.kind = $1 AND l.target = $2 AND d.artifact_id = l.artifact_id
                AND d.repo_id IN ({}) AND d.current = 1 AND d.state = 'quarantined'
             ORDER BY d.package || '', d.version || '', d.filename || '' LIMIT 1",
            placeholders(3, repos)
        )
    }
}

impl LinkRepo for SqlStore {
    async fn record_links(
        &self,
        artifact: ArtifactId,
        reader: i64,
        links: &FileLinks,
        now: Millis,
    ) -> StoreResult<bool> {
        let mut tx = self.begin().await?;
        let wrote = write_links(&mut tx, artifact, reader, links, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(wrote)
    }

    async fn file_links(&self, artifact: ArtifactId, reader: i64) -> StoreResult<LinkAnswer> {
        // One statement: a record replaced between two would mix both.
        let rows = sqlx::query(
            "SELECT s.reader AS reader, s.gap AS gap, s.reason AS reason,
                l.kind AS kind, l.target AS target, l.meta AS meta
             FROM file_link_scans s LEFT JOIN file_links l ON l.artifact_id = s.artifact_id
             WHERE s.artifact_id = $1 ORDER BY l.kind, l.target",
        )
        .bind(artifact.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let mut known = Vec::new();
        for r in &rows {
            if let Some(kind) = get::<Option<String>>(r, "kind")? {
                known.push(link(r, kind)?);
            }
        }
        let Some(first) = rows.first() else {
            let why = Unknown::Unread;
            return Ok(LinkAnswer::Unknown { known, why });
        };
        let gap: Option<String> = get(first, "gap")?;
        let why = if get::<i64>(first, "reader")? < reader {
            Unknown::Unread
        } else {
            match gap {
                None if known.is_empty() => return Ok(LinkAnswer::Nothing),
                None => return Ok(LinkAnswer::These(known)),
                Some(g) => Unknown::Gap(LinkGap {
                    // One a newer build knows is a gap all the same.
                    kind: if g == GapKind::Dynamic.as_str() {
                        GapKind::Dynamic
                    } else {
                        GapKind::Unreadable
                    },
                    reason: get::<Option<String>>(first, "reason")?.unwrap_or_default(),
                }),
            }
        };
        Ok(LinkAnswer::Unknown { known, why })
    }

    async fn quarantined_link(
        &self,
        artifact: ArtifactId,
        scope: &LinkScope,
    ) -> StoreResult<Option<FileLink>> {
        if scope.repos.is_empty() {
            return Ok(None);
        }
        let sql = Self::quarantined_link_sql(scope.repos.len());
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(artifact.to_string())
            .bind(scope.names.kind)
            .bind(scope.names.prefix);
        for r in &scope.repos {
            q = q.bind(r.to_string());
        }
        let row = q.fetch_optional(&self.readers).await.map_err(map_error)?;
        row.map(|r| link(&r, get(&r, "kind")?)).transpose()
    }

    async fn quarantined_namer(
        &self,
        target: &str,
        scope: &LinkScope,
    ) -> StoreResult<Option<Namer>> {
        if scope.repos.is_empty() {
            return Ok(None);
        }
        let sql = Self::quarantined_namer_sql(scope.repos.len());
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(scope.names.kind)
            .bind(target.to_owned());
        for r in &scope.repos {
            q = q.bind(r.to_string());
        }
        let row = q.fetch_optional(&self.readers).await.map_err(map_error)?;
        row.map(|r| {
            Ok(Namer {
                package: get(&r, "package")?,
                version: get(&r, "version")?,
                filename: get(&r, "filename")?,
            })
        })
        .transpose()
    }

    async fn unread_files(
        &self,
        repo_type: &str,
        reader: i64,
        retry_dead: Millis,
        limit: i64,
    ) -> StoreResult<Vec<ArtifactId>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT a.id AS id {HELD}
                AND (s.artifact_id IS NULL OR s.reader < $6)
                AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.kind = $2
                    AND j.idempotency_key = $3 || a.id
                    AND (j.state IN ('queued', 'leased', 'failed')
                        OR (j.state = 'dead' AND j.finished_at > $4)))
             ORDER BY a.id LIMIT $5"
        )))
        .bind(repo_type.to_owned())
        .bind(kind::LINKS_SCAN.to_owned())
        .bind(crate::kinds::LINKS_SCAN_KEY.to_owned())
        .bind(retry_dead)
        .bind(limit)
        .bind(reader)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(|r| parsed(r, "id")).collect()
    }

    async fn link_coverage(
        &self,
        repo_type: &str,
        reader: i64,
        repo: Option<RepoId>,
    ) -> StoreResult<LinkCoverage> {
        // `$1` and `$2` are the type and, when given, the repository.
        let (held, n) = if repo.is_some() {
            (HELD_BY, 3)
        } else {
            (HELD, 2)
        };
        let known = format!("s.reader >= ${n}");
        let gap = |g: GapKind| {
            format!(
                "COUNT(CASE WHEN {known} AND s.gap = '{}' THEN 1 END)",
                g.as_str()
            )
        };
        let (unreadable, dynamic) = (
            format!("COUNT(CASE WHEN {known} AND s.gap IS NOT NULL THEN 1 END)"),
            gap(GapKind::Dynamic),
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(CASE WHEN s.artifact_id IS NULL OR s.reader < ${n} THEN 1 END) AS unread,
                {unreadable} AS gaps, {dynamic} AS dynamic {held}"
        )))
        .bind(repo_type.to_owned());
        if let Some(r) = repo {
            q = q.bind(r.to_string());
        }
        let row = q
            .bind(reader)
            .fetch_one(&self.readers)
            .await
            .map_err(map_error)?;
        let dynamic: i64 = get(&row, "dynamic")?;
        Ok(LinkCoverage {
            unread: get(&row, "unread")?,
            unreadable: get::<i64>(&row, "gaps")? - dynamic,
            dynamic,
        })
    }
}

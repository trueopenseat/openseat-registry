//! `download_log` and `download_agg` (E02 AD-53), and the filter builder
//! the audit and download searches share. A search's SQL holds only the
//! filters given, every value bound, so each one can use its index.

use super::{SqlStore, get, map_error, parsed, parsed_opt};
use crate::model::{DownloadAgg, DownloadFilter, DownloadRow};
use crate::repo::{DownloadRepo, StoreResult};
use registry_types::id::RowId;
use registry_types::{Millis, Principal, PrincipalKind};
use sqlx::any::AnyRow;

/// A value bound to a `$n` placeholder.
pub(crate) enum Bind {
    Text(String),
    Int(i64),
}

/// `WHERE` clauses joined by `AND`, with their values in order.
#[derive(Default)]
pub(crate) struct Where {
    clauses: Vec<String>,
    pub(crate) binds: Vec<Bind>,
}

impl Where {
    /// Adds `template`, whose `{}` is replaced by the next placeholder.
    pub(crate) fn add(&mut self, template: &str, value: Bind) {
        self.binds.push(value);
        self.clauses
            .push(template.replace("{}", &format!("${}", self.binds.len())));
    }

    pub(crate) fn text(&mut self, template: &str, value: Option<&str>) {
        if let Some(v) = value {
            self.add(template, Bind::Text(v.to_owned()));
        }
    }

    pub(crate) fn int(&mut self, template: &str, value: Option<i64>) {
        if let Some(v) = value {
            self.add(template, Bind::Int(v));
        }
    }

    /// The next placeholder number.
    pub(crate) fn next(&self) -> usize {
        self.binds.len() + 1
    }

    pub(crate) fn sql(&self) -> String {
        if self.clauses.is_empty() {
            "1 = 1".to_owned()
        } else {
            self.clauses.join(" AND ")
        }
    }

    pub(crate) fn bind<'q>(
        &self,
        mut q: sqlx::query::Query<'q, sqlx::Any, sqlx::any::AnyArguments>,
    ) -> sqlx::query::Query<'q, sqlx::Any, sqlx::any::AnyArguments> {
        for b in &self.binds {
            q = match b {
                Bind::Text(t) => q.bind(t.clone()),
                Bind::Int(i) => q.bind(*i),
            };
        }
        q
    }
}

const ROW_COLS: &str = "id, at, principal_kind, principal_id, token_id, org_id, repo_id, \
    served_repo_id, view, digest, path, decision_id, client, source_ip, ranged";

fn row_from(r: &AnyRow) -> StoreResult<DownloadRow> {
    let kind: String = get(r, "principal_kind")?;
    let ranged: i64 = get(r, "ranged")?;
    Ok(DownloadRow {
        id: parsed(r, "id")?,
        at: get(r, "at")?,
        principal: Principal {
            kind: PrincipalKind::parse(&kind)
                .ok_or_else(|| super::corrupt("principal_kind", &kind))?,
            id: get(r, "principal_id")?,
            token_id: get(r, "token_id")?,
        },
        org_id: parsed(r, "org_id")?,
        repo_id: parsed(r, "repo_id")?,
        served_repo_id: parsed(r, "served_repo_id")?,
        view: get(r, "view")?,
        digest: parsed_opt(r, "digest")?,
        path: get(r, "path")?,
        decision_id: parsed_opt(r, "decision_id")?,
        client: get(r, "client")?,
        source_ip: get(r, "source_ip")?,
        ranged: ranged != 0,
    })
}

fn agg_from(r: &AnyRow) -> StoreResult<DownloadAgg> {
    let decision: String = get(r, "decision_id")?;
    Ok(DownloadAgg {
        day: get(r, "day")?,
        repo_id: parsed(r, "repo_id")?,
        digest: parsed(r, "digest")?,
        decision_id: if decision.is_empty() {
            None
        } else {
            Some(
                decision
                    .parse()
                    .map_err(|_| super::corrupt("decision_id", &decision))?,
            )
        },
        count: get(r, "count")?,
    })
}

/// The UTC day (`YYYY-MM-DD`) of `at`.
fn day_of(at: Millis) -> String {
    registry_types::time::utc_date(at)
}

impl DownloadRepo for SqlStore {
    async fn insert_downloads(&self, rows: &[DownloadRow]) -> StoreResult<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin_ungated().await?;
        for d in rows {
            sqlx::query(
                "INSERT INTO download_log (id, at, principal_kind, principal_id, token_id, org_id,
                    repo_id, served_repo_id, view, digest, path, decision_id, client, source_ip,
                    ranged)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
            )
            .bind(d.id.to_string())
            .bind(d.at)
            .bind(d.principal.kind.as_str())
            .bind(d.principal.id.clone())
            .bind(d.principal.token_id.clone())
            .bind(d.org_id.to_string())
            .bind(d.repo_id.to_string())
            .bind(d.served_repo_id.to_string())
            .bind(d.view.clone())
            .bind(d.digest.map(|x| x.to_string()))
            .bind(d.path.clone())
            .bind(d.decision_id.map(|x| x.to_string()))
            .bind(d.client.clone())
            .bind(d.source_ip.clone())
            .bind(i64::from(d.ranged))
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn add_download_counts(&self, counts: &[DownloadAgg]) -> StoreResult<()> {
        if counts.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin_ungated().await?;
        for c in counts {
            sqlx::query(
                "INSERT INTO download_agg (day, repo_id, digest, decision_id, count)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (day, repo_id, digest, decision_id)
                 DO UPDATE SET count = download_agg.count + excluded.count",
            )
            .bind(c.day.clone())
            .bind(c.repo_id.to_string())
            .bind(c.digest.to_string())
            .bind(c.decision_id.map(|d| d.to_string()).unwrap_or_default())
            .bind(c.count)
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn search_downloads(
        &self,
        f: &DownloadFilter,
        after: Option<(Millis, RowId)>,
        limit: i64,
    ) -> StoreResult<Vec<DownloadRow>> {
        let mut w = Where::default();
        w.text("digest = {}", f.digest.map(|d| d.to_string()).as_deref());
        w.text("principal_id = {}", f.principal_id.as_deref());
        w.text("token_id = {}", f.token_id.as_deref());
        w.text("org_id = {}", f.org_id.map(|o| o.to_string()).as_deref());
        w.text("repo_id = {}", f.repo_id.map(|r| r.to_string()).as_deref());
        w.int("at >= {}", f.from);
        w.int("at < {}", f.to);
        if let Some((at, id)) = after {
            let (a, b) = (w.next(), w.next() + 1);
            w.binds.push(Bind::Int(at));
            w.binds.push(Bind::Text(id.to_string()));
            w.clauses
                .push(format!("(at > ${a} OR (at = ${a} AND id > ${b}))"));
        }
        let n = w.next();
        let sql = format!(
            "SELECT {ROW_COLS} FROM download_log WHERE {} ORDER BY at, id LIMIT ${n}",
            w.sql()
        );
        let rows = w
            .bind(sqlx::query(sqlx::AssertSqlSafe(sql)))
            .bind(limit)
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter().map(row_from).collect()
    }

    async fn search_download_counts(&self, f: &DownloadFilter) -> StoreResult<Vec<DownloadAgg>> {
        if f.principal_id.is_some() || f.token_id.is_some() {
            // Aggregates are anonymous.
            return Ok(Vec::new());
        }
        let mut w = Where::default();
        w.text("digest = {}", f.digest.map(|d| d.to_string()).as_deref());
        w.text("repo_id = {}", f.repo_id.map(|r| r.to_string()).as_deref());
        w.text(
            "repo_id IN (SELECT id FROM repositories WHERE org_id = {})",
            f.org_id.map(|o| o.to_string()).as_deref(),
        );
        let sql = format!(
            "SELECT day, repo_id, digest, decision_id, count FROM download_agg WHERE {}",
            w.sql()
        );
        let rows = w
            .bind(sqlx::query(sqlx::AssertSqlSafe(sql)))
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        // Days are compared here, not in SQL: no collation decides it.
        let (lo, hi) = (f.from.map(day_of), f.to.map(|t| day_of(t - 1)));
        let mut out: Vec<DownloadAgg> = rows
            .iter()
            .map(agg_from)
            .collect::<StoreResult<Vec<_>>>()?
            .into_iter()
            .filter(|a| lo.as_ref().is_none_or(|l| a.day.as_str() >= l.as_str()))
            .filter(|a| hi.as_ref().is_none_or(|h| a.day.as_str() <= h.as_str()))
            .collect();
        out.sort_by(|a, b| (&a.day, a.repo_id.to_string()).cmp(&(&b.day, b.repo_id.to_string())));
        Ok(out)
    }
}

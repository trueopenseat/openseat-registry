//! `upstream_files`: what proxy repositories observed upstream (AD-38).

use super::bulk::{self, Cell, Kind, Rows};
use super::{SqlStore, get, jobs, json_opt, map_error, parsed, write_outbox};
use crate::model::{NewUpstream, ObservedFile, Outbox, UpstreamFile, UpstreamMeta};
use crate::repo::{StoreResult, UpstreamRepo};
use registry_types::Millis;
use registry_types::id::{RepoId, RowId};
use registry_types::time::utc_date;
use sqlx::any::AnyRow;
use sqlx::{Any, Transaction};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Instant;

const UPSTREAM_COLS: &str = "id, repo_id, package, version, filename, url, upstream_sha256, \
    observed_at, refreshed_at, meta, size, yanked, yank_reason, upload_time, prerelease, \
    facts_extra";

/// What an observation of a file known already refreshes.
const UPSTREAM_CONFLICT: &str = "ON CONFLICT (repo_id, package, version, filename) DO UPDATE
    SET url = excluded.url, upstream_sha256 = excluded.upstream_sha256,
        refreshed_at = excluded.refreshed_at, meta = excluded.meta, size = excluded.size,
        yanked = excluded.yanked, yank_reason = excluded.yank_reason,
        upload_time = excluded.upload_time, prerelease = excluded.prerelease,
        facts_extra = excluded.facts_extra";

/// The columns of an observation's insert, and their types.
const NEW_FILE_COLS: [(&str, Kind); 16] = [
    ("id", Kind::Text),
    ("repo_id", Kind::Text),
    ("package", Kind::Text),
    ("version", Kind::Text),
    ("filename", Kind::Text),
    ("url", Kind::Text),
    ("upstream_sha256", Kind::Text),
    ("observed_at", Kind::Int),
    ("refreshed_at", Kind::Int),
    ("meta", Kind::Text),
    ("size", Kind::Int),
    ("yanked", Kind::Int),
    ("yank_reason", Kind::Text),
    ("upload_time", Kind::Int),
    ("prerelease", Kind::Int),
    ("facts_extra", Kind::Text),
];

/// What one package's observation says of it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Observation {
    /// All its files, read from its own documents.
    Package,
    /// All its files, read from the repository's index.
    Listed,
    /// Some of its files, read from its own documents.
    Added,
}

/// Packages named in one statement, at most.
pub(super) const NAMED: usize = 500;

/// The files of `packages` as [`NEW_FILE_COLS`]; the last of two with one
/// key, as when each is written in turn.
fn new_file_rows<'a>(
    repo: RepoId,
    packages: impl Iterator<Item = (&'a str, &'a [ObservedFile])>,
    now: Millis,
) -> Vec<Vec<Cell>> {
    let mut files = BTreeMap::new();
    for (package, observed) in packages {
        for f in observed {
            files.insert((package, f.version.as_str(), &f.filename), f);
        }
    }
    let repo = repo.to_string();
    files
        .into_iter()
        .map(|((package, version, filename), f)| {
            let said = &f.announced;
            vec![
                Cell::text(RowId::new().to_string()),
                Cell::text(repo.clone()),
                Cell::text(package),
                Cell::text(version),
                Cell::text(filename),
                Cell::text(f.url.clone()),
                Cell::Text(f.upstream_sha256.clone()),
                Cell::int(now),
                Cell::int(now),
                Cell::Text((!f.meta.is_null()).then(|| f.meta.to_string())),
                Cell::Int(said.size),
                Cell::int(i64::from(said.yanked.is_some())),
                Cell::Text(said.yanked.clone().filter(|r| !r.is_empty())),
                Cell::Int(said.upload_time),
                Cell::int(i64::from(said.prerelease)),
                Cell::Text(
                    (!said.facts_extra.is_empty())
                        .then(|| serde_json::to_string(&said.facts_extra).unwrap_or_default()),
                ),
            ]
        })
        .collect()
}

/// `$2, $3, …`: a parameter per name, after the repository's.
pub(super) fn named(n: usize) -> String {
    let names: Vec<String> = (0..n).map(|i| format!("${}", i + 2)).collect();
    names.join(", ")
}

/// The version and name of each file.
fn names_of(files: &[ObservedFile]) -> HashSet<(&str, &str)> {
    files
        .iter()
        .map(|f| (f.version.as_str(), f.filename.as_str()))
        .collect()
}

/// The ids of the `known` files (id, version, filename) not in `listed`.
fn not_among(known: Vec<[String; 3]>, listed: &HashSet<(&str, &str)>) -> Vec<String> {
    known
        .into_iter()
        .filter(|[_, version, filename]| !listed.contains(&(version.as_str(), filename.as_str())))
        .map(|[id, _, _]| id)
        .collect()
}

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
    /// The statement of `upstream_files_by_url`, for the test that explains
    /// it. The sync record is the observation of the reserved name "". Its
    /// URL without what follows the last `/` is the directory: the
    /// characters after it are trimmed, being any but `/`. The index holds
    /// a URL's start (migration 0028).
    ///
    /// It sorts nothing: for an order by package SQLite, which has no
    /// statistics, reads every file of the repository through the index
    /// that has that order.
    #[doc(hidden)]
    pub fn upstream_files_by_url_sql() -> String {
        format!(
            "WITH wanted AS (
                SELECT rtrim(url, replace(url, '/', '')) || $2 AS url FROM upstream_files
                WHERE repo_id = $1 AND package = '' AND version = '' AND filename = '')
             SELECT {UPSTREAM_COLS} FROM upstream_files
             WHERE repo_id = $1 AND package <> ''
                AND substr(url, 1, 512) = (SELECT substr(url, 1, 512) FROM wanted)
                AND url = (SELECT url FROM wanted)
             LIMIT $3"
        )
    }

    /// Records one package's observed files, as `what` says, and whether
    /// any is known then.
    async fn observe(
        &self,
        repo: RepoId,
        package: &str,
        files: &[ObservedFile],
        outbox: Outbox,
        now: Millis,
        what: Observation,
    ) -> StoreResult<bool> {
        // Laid out first: from here to the commit every other writer waits,
        // and a package can have tens of thousands of files.
        let listed = names_of(files);
        let rows = new_file_rows(repo, std::iter::once((package, files)), now);
        let rows = Rows::of(self, rows);
        let mut tx = self.begin_write().await?;
        let known = sqlx::query(
            "SELECT id, version, filename FROM upstream_files WHERE repo_id = $1 AND package = $2",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_all(&mut *tx)
        .await
        .map_err(map_error)?;
        let kept = what == Observation::Added;
        let found = !files.is_empty() || (kept && !known.is_empty());
        // Files the upstream no longer lists are gone (yanked, deleted).
        let gone = if kept {
            Vec::new()
        } else {
            let row = |r| Ok([get(r, "id")?, get(r, "version")?, get(r, "filename")?]);
            let known: StoreResult<Vec<[String; 3]>> = known.iter().map(row).collect();
            not_among(known?, &listed)
        };
        for some in gone.chunks(NAMED) {
            let mut q = sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM upstream_files WHERE repo_id = $1 AND id IN ({})",
                named(some.len())
            )))
            .persistent(false)
            .bind(repo.to_string());
            for id in some {
                q = q.bind(id.clone());
            }
            q.execute(&mut *tx).await.map_err(map_error)?;
        }
        if what != Observation::Listed {
            sqlx::query(
            "INSERT INTO upstream_checks (repo_id, package, checked_at, found) VALUES ($1, $2, $3, $4)
             ON CONFLICT (repo_id, package) DO UPDATE
                SET checked_at = excluded.checked_at, found = excluded.found",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .bind(now)
        .bind(i64::from(found))
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        }
        bulk::insert(
            &mut tx,
            "upstream_files",
            &NEW_FILE_COLS,
            rows,
            UPSTREAM_CONFLICT,
        )
        .await?;
        if !files.is_empty() {
            Self::observed_from(&mut tx, repo, now).await?;
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(found)
    }

    /// The repository's first observation day, if it had none.
    async fn observed_from(
        tx: &mut Transaction<'static, Any>,
        repo: RepoId,
        now: Millis,
    ) -> StoreResult<()> {
        sqlx::query(
            "UPDATE repositories SET observed_from = $1 WHERE id = $2 AND observed_from IS NULL",
        )
        .bind(utc_date(now))
        .bind(repo.to_string())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    /// Which of `packages` have an observed file now.
    async fn observed_among(
        tx: &mut Transaction<'static, Any>,
        repo: RepoId,
        packages: &[&NewUpstream],
    ) -> StoreResult<BTreeSet<String>> {
        let mut out = BTreeSet::new();
        for some in packages.chunks(NAMED) {
            let mut q = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT DISTINCT package FROM upstream_files
                 WHERE repo_id = $1 AND package IN ({})",
                named(some.len())
            )))
            // Planned for this call: a plan kept from when the table was
            // empty reads all of it once it is not.
            .persistent(false)
            .bind(repo.to_string());
            for p in some {
                q = q.bind(p.package.clone());
            }
            for row in &q.fetch_all(&mut **tx).await.map_err(map_error)? {
                out.insert(get(row, "package")?);
            }
        }
        Ok(out)
    }

    /// The observed files of `packages`, each package's in the order of
    /// [`UpstreamRepo::upstream_files`].
    async fn files_of(
        &self,
        repo: RepoId,
        packages: BTreeSet<String>,
    ) -> StoreResult<Vec<(String, Vec<UpstreamFile>)>> {
        let mut out: BTreeMap<String, Vec<UpstreamFile>> =
            packages.into_iter().map(|p| (p, Vec::new())).collect();
        let names: Vec<String> = out.keys().cloned().collect();
        for some in names.chunks(NAMED) {
            let mut q = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT {UPSTREAM_COLS} FROM upstream_files
                 WHERE repo_id = $1 AND package IN ({}) ORDER BY package, version, filename",
                named(some.len())
            )))
            .persistent(false)
            .bind(repo.to_string());
            for p in some {
                q = q.bind(p.clone());
            }
            for row in &q.fetch_all(&self.readers).await.map_err(map_error)? {
                let f = upstream_from(row)?;
                out.entry(f.package.clone()).or_default().push(f);
            }
        }
        Ok(out.into_iter().collect())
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
        self.observe(repo, package, files, outbox, now, Observation::Package)
            .await
            .map(drop)
    }

    async fn observe_upstream_listed(
        &self,
        repo: RepoId,
        package: &str,
        files: &[ObservedFile],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        self.observe(repo, package, files, outbox, now, Observation::Listed)
            .await
            .map(drop)
    }

    async fn observe_upstream_added(
        &self,
        repo: RepoId,
        package: &str,
        files: &[ObservedFile],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<bool> {
        self.observe(repo, package, files, outbox, now, Observation::Added)
            .await
    }

    async fn observe_new_upstream(
        &self,
        repo: RepoId,
        packages: &[NewUpstream],
        now: Millis,
    ) -> StoreResult<Vec<(String, Vec<UpstreamFile>)>> {
        let mut new: Vec<&NewUpstream> = packages.iter().collect();
        let mut there = BTreeSet::new();
        while !new.is_empty() {
            // Laid out first: from here to the commit every other writer
            // waits.
            let packages = new.iter().map(|p| (p.package.as_str(), p.files.as_slice()));
            let rows = new_file_rows(repo, packages, now);
            let files = !rows.is_empty();
            let rows = Rows::of(self, rows);
            let (queue, one_by_one) = jobs::rearm_rows(self, new.iter().flat_map(|p| &p.jobs), now);
            let mut tx = self.begin_write().await?;
            let held = Instant::now();
            let observed = Self::observed_among(&mut tx, repo, &new).await?;
            if !observed.is_empty() {
                tx.rollback().await.map_err(map_error)?;
                new.retain(|p| !observed.contains(&p.package));
                there.extend(observed);
                continue;
            }
            // No row can be in the way: each is of a package without one,
            // and who writes one has the same lock. The clause is the
            // per-package write's, should that ever not hold.
            bulk::insert(
                &mut tx,
                "upstream_files",
                &NEW_FILE_COLS,
                rows,
                UPSTREAM_CONFLICT,
            )
            .await?;
            if files {
                Self::observed_from(&mut tx, repo, now).await?;
            }
            jobs::enqueue_all(&mut tx, queue).await?;
            for job in one_by_one {
                jobs::enqueue(&mut tx, job, now).await?;
            }
            tx.commit().await.map_err(map_error)?;
            openseat_telemetry::store_bulk_write(held.elapsed());
            break;
        }
        if there.is_empty() {
            return Ok(Vec::new());
        }
        self.files_of(repo, there).await
    }

    async fn has_upstream_files(&self, repo: RepoId, package: &str) -> StoreResult<bool> {
        let row = sqlx::query(
            "SELECT id FROM upstream_files WHERE repo_id = $1 AND package = $2 LIMIT 1",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        Ok(row.is_some())
    }

    async fn upstream_files_by_url(
        &self,
        repo: RepoId,
        path: &str,
        most: usize,
    ) -> StoreResult<Vec<UpstreamFile>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(Self::upstream_files_by_url_sql()))
            .bind(repo.to_string())
            .bind(path.to_owned())
            .bind(i64::try_from(most).unwrap_or(i64::MAX))
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        let files: StoreResult<Vec<UpstreamFile>> = rows.iter().map(upstream_from).collect();
        let mut files = files?;
        files.sort_by(|a, b| {
            let key = |f: &UpstreamFile| (f.package.clone(), f.version.clone(), f.filename.clone());
            key(a).cmp(&key(b))
        });
        Ok(files)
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

    async fn upstream_files_among(
        &self,
        repo: RepoId,
        packages: &[String],
    ) -> StoreResult<Vec<UpstreamFile>> {
        let packages = packages.iter().cloned().collect();
        let files = self.files_of(repo, packages).await?;
        Ok(files.into_iter().flat_map(|(_, f)| f).collect())
    }

    async fn upstream_weights(&self, repo: RepoId) -> StoreResult<Vec<(String, u64)>> {
        let rows = sqlx::query(
            "SELECT package, CAST(COUNT(*) * 1024 + COALESCE(SUM(OCTET_LENGTH(meta)), 0) AS BIGINT) AS weight
             FROM upstream_files WHERE repo_id = $1 GROUP BY package ORDER BY package",
        )
        .bind(repo.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| Ok((get(r, "package")?, get::<i64>(r, "weight")?.unsigned_abs())))
            .collect()
    }

    async fn upstream_weight(&self, repo: RepoId, package: &str) -> StoreResult<u64> {
        let row = sqlx::query(
            "SELECT CAST(COUNT(*) * 1024 + COALESCE(SUM(OCTET_LENGTH(meta)), 0) AS BIGINT) AS weight
             FROM upstream_files WHERE repo_id = $1 AND package = $2",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_one(&self.readers)
        .await
        .map_err(map_error)?;
        Ok(get::<i64>(&row, "weight")?.unsigned_abs())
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A package can have tens of thousands of files, and every other
    /// writer waits for this: with each compared with every other, these
    /// are 90 billion comparisons, minutes of work. It takes well below a
    /// second.
    #[test]
    fn files_that_are_gone_are_looked_up_not_searched_for() {
        const FILES: usize = 300_000;
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let file = |i: usize| ObservedFile {
                version: "1".to_owned(),
                filename: format!("{i:0>9}"),
                url: String::new(),
                upstream_sha256: None,
                meta: serde_json::Value::Null,
                announced: UpstreamMeta::default(),
            };
            // The first is gone, the last is new.
            let files: Vec<ObservedFile> = (1..=FILES).map(file).collect();
            let known = (0..FILES).map(|i| [i.to_string(), "1".to_owned(), format!("{i:0>9}")]);
            let gone = not_among(known.collect(), &names_of(&files));
            let _ = done.send(gone);
        });
        let gone = wait.recv_timeout(std::time::Duration::from_secs(60));
        assert_eq!(gone.expect("within a minute"), ["0"]);
    }
}

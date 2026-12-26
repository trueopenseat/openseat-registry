//! `index_docs`, `events`, `leases`, `bootstrap_admin` and facts about the
//! store.

use super::bulk::{self, Cell, Kind, Rows};
use super::upstream::{NAMED, named};
use super::{
    Backend, EVENT_COLS, INDEX_DOC_COLS, SqlStore, applied_migrations_on, bootstrap_from,
    event_from, get, index_doc_from, map_error,
};
use crate::model::{
    AppliedMigration, Blob, BootstrapAdmin, ColumnInfo, Event, IndexDoc, Lease, PackageStates,
    Render, ViewDoc,
};
use crate::repo::{BootstrapRepo, EventRepo, IndexDocRepo, LeaseRepo, StoreMeta, StoreResult};
use registry_types::Millis;
use registry_types::id::{RepoId, RowId};
use sqlx::{Any, Transaction};
use std::collections::{BTreeMap, BTreeSet};

/// The columns of an index document's insert, and their types.
const INDEX_DOC_KINDS: [(&str, Kind); 9] = [
    ("id", Kind::Text),
    ("repo_id", Kind::Text),
    ("doc_key", Kind::Text),
    ("variant", Kind::Text),
    ("digest", Kind::Text),
    ("media_type", Kind::Text),
    ("rendered_seq", Kind::Int),
    ("script_digest", Kind::Text),
    ("updated_at", Kind::Int),
];

impl SqlStore {
    /// The rows of [`IndexDocRepo::put_index_docs`].
    async fn insert_docs(
        &self,
        tx: &mut Transaction<'static, Any>,
        docs: &[(IndexDoc, Blob)],
    ) -> StoreResult<()> {
        // Every such transaction locks rows in one order, so that two of
        // them cannot deadlock. Of two with one key the last stays, as when
        // each is written in turn.
        let blobs: BTreeMap<String, &Blob> = docs
            .iter()
            .map(|(_, b)| (b.digest.to_string(), b))
            .collect();
        let docs: BTreeMap<_, &IndexDoc> = docs
            .iter()
            .map(|(d, _)| ((d.repo_id, &d.doc_key, &d.variant), d))
            .collect();
        let blobs = blobs
            .into_iter()
            .map(|(digest, b)| {
                vec![
                    Cell::text(digest),
                    Cell::int(b.size),
                    Cell::int(b.created_at),
                ]
            })
            .collect();
        let docs = docs
            .into_values()
            .map(|d| {
                vec![
                    Cell::text(d.id.to_string()),
                    Cell::text(d.repo_id.to_string()),
                    Cell::text(d.doc_key.clone()),
                    Cell::text(d.variant.clone()),
                    Cell::text(d.digest.to_string()),
                    Cell::text(d.media_type.clone()),
                    Cell::int(d.rendered_seq),
                    Cell::Text(d.script_digest.clone()),
                    Cell::int(d.updated_at),
                ]
            })
            .collect();
        let (blobs, docs) = (Rows::of(self, blobs), Rows::of(self, docs));
        bulk::insert(
            tx,
            "blobs",
            &[
                ("digest", Kind::Text),
                ("size", Kind::Int),
                ("created_at", Kind::Int),
            ],
            blobs,
            "ON CONFLICT (digest) DO NOTHING",
        )
        .await?;
        let newer = format!(
            "ON CONFLICT (repo_id, doc_key, variant) DO UPDATE SET
                id = excluded.id, digest = excluded.digest, media_type = excluded.media_type,
                rendered_seq = excluded.rendered_seq, script_digest = excluded.script_digest,
                updated_at = excluded.updated_at
             WHERE index_docs.rendered_seq < excluded.rendered_seq
                OR (index_docs.rendered_seq = excluded.rendered_seq
                    AND (substr(index_docs.id, 15, 1) <> '8'
                         OR substr(excluded.id, 15, 1) <> '8'
                         OR substr(index_docs.id, 1, 13){bytewise} <= substr(excluded.id, 1, 13)))",
            bytewise = self.bytewise()
        );
        bulk::insert(tx, "index_docs", &INDEX_DOC_KINDS, docs, &newer).await?;
        Ok(())
    }

    async fn states_in(
        conn: &mut sqlx::AnyConnection,
        repos: &[RepoId],
        packages: &[String],
    ) -> StoreResult<PackageStates> {
        let mut out = PackageStates::default();
        for repo in repos {
            let settings = sqlx::query("SELECT revision FROM repositories WHERE id = $1")
                .bind(repo.to_string())
                .fetch_optional(&mut *conn)
                .await
                .map_err(map_error)?;
            if let Some(row) = &settings {
                out.settings += get::<i64>(row, "revision")?;
            }
            for some in packages.chunks(NAMED) {
                let names = named(some.len());
                // The claims by their index, and the rejected, which are few
                // and not in it.
                let decisions = format!(
                    "SELECT package, count(*) AS n, CAST(sum(revision) AS BIGINT) AS revisions,
                        max(id) AS newest FROM decisions
                     WHERE repo_id = $1 AND current = 1 AND state <> 'rejected'
                        AND package IN ({names}) GROUP BY package"
                );
                let rejected = decisions.replace("state <>", "state =");
                let files = format!(
                    "SELECT package, count(*) AS n, max(refreshed_at) AS refreshed_at
                     FROM upstream_files WHERE repo_id = $1 AND package IN ({names})
                     GROUP BY package"
                );
                for (sql, of_files) in [(decisions, false), (rejected, false), (files, true)] {
                    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql))
                        .persistent(false)
                        .bind(repo.to_string());
                    for p in some {
                        q = q.bind(p.clone());
                    }
                    for row in &q.fetch_all(&mut *conn).await.map_err(map_error)? {
                        let state = out.packages.entry(get(row, "package")?).or_default();
                        if of_files {
                            state.files += get::<i64>(row, "n")?;
                            state.refreshed_at = state.refreshed_at.max(get(row, "refreshed_at")?);
                        } else {
                            state.decisions += get::<i64>(row, "n")?;
                            state.revisions += get::<i64>(row, "revisions")?;
                            state.newest = state.newest.take().max(get(row, "newest")?);
                        }
                    }
                }
            }
        }
        Ok(out)
    }
}

/// The order of index documents (`put_index_doc`, `delete_index_doc`): by
/// `rendered_seq`, then by the order an ordered id begins with
/// ([`Render::doc_id`]: characters 1 to 13, compared bytewise whatever the
/// database's collation; character 15 is its version).
/// A row a build from before that order wrote has an id without one, and
/// gives way at an equal seq, as it does to that build.
impl IndexDocRepo for SqlStore {
    async fn begin_render(&self, now: Millis) -> StoreResult<Render> {
        self.may_write().await?;
        // `last_at` rises by at least 1 per render, so no two renders of
        // the fleet share an order; `value` stays, so `seq` has no gap
        // (AD-26: later events take a time no earlier, as from each other).
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE event_seq SET last_at = {}(last_at + 1, $1)
             WHERE id = 1 RETURNING value, last_at",
            self.greatest()
        )))
        .bind(now)
        .fetch_one(&self.writer)
        .await
        .map_err(map_error)?;
        Ok(Render {
            seq: get(&row, "value")?,
            order: get(&row, "last_at")?,
        })
    }

    async fn put_index_doc(&self, doc: &IndexDoc, blob: &Blob) -> StoreResult<()> {
        self.put_index_docs(&[(doc.clone(), blob.clone())]).await
    }

    async fn put_index_docs(&self, docs: &[(IndexDoc, Blob)]) -> StoreResult<()> {
        let mut tx = self.begin().await?;
        self.insert_docs(&mut tx, docs).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn package_states(
        &self,
        repos: &[RepoId],
        packages: &[String],
    ) -> StoreResult<PackageStates> {
        let mut conn = self.readers.acquire().await.map_err(map_error)?;
        Self::states_in(&mut conn, repos, packages).await
    }

    async fn put_package_docs(
        &self,
        repos: &[RepoId],
        seen: PackageStates,
        mut docs: Vec<(String, Vec<(IndexDoc, Blob)>)>,
    ) -> StoreResult<BTreeSet<String>> {
        let mut refused = BTreeSet::new();
        while !docs.is_empty() {
            let names: Vec<String> = docs.iter().map(|(p, _)| p.clone()).collect();
            let rows: Vec<_> = docs.iter().flat_map(|(_, d)| d).cloned().collect();
            let mut tx = self.begin().await?;
            self.insert_docs(&mut tx, &rows).await?;
            // Last, and for as long as the look takes: who writes an event
            // or begins a render waits. None of them waits for a row of
            // this transaction meanwhile: they write no index document, nor
            // a blob with the bytes of one.
            if self.backend == Backend::Postgres {
                sqlx::query("SELECT value FROM event_seq WHERE id = 1 FOR SHARE")
                    .execute(&mut *tx)
                    .await
                    .map_err(map_error)?;
            }
            let now = Self::states_in(&mut tx, repos, &names).await?;
            let of = |s: &PackageStates, p: &str| s.packages.get(p).cloned().unwrap_or_default();
            let changed = |p: &String| now.settings != seen.settings || of(&now, p) != of(&seen, p);
            let others: BTreeSet<String> = names.into_iter().filter(changed).collect();
            if others.is_empty() {
                tx.commit().await.map_err(map_error)?;
                break;
            }
            tx.rollback().await.map_err(map_error)?;
            docs.retain(|(p, _)| !others.contains(p));
            refused.extend(others);
        }
        Ok(refused)
    }

    async fn delete_index_doc(
        &self,
        repo: RepoId,
        doc_key: &str,
        variant: &str,
        render: Render,
    ) -> StoreResult<()> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM index_docs
             WHERE repo_id = $1 AND doc_key = $2 AND variant = $3
                AND (rendered_seq < $4
                     OR (rendered_seq = $4
                         AND (substr(id, 15, 1) <> '8' OR substr(id, 1, 13){bytewise} <= $5)))",
            bytewise = self.bytewise()
        )))
        .bind(repo.to_string())
        .bind(doc_key.to_owned())
        .bind(variant.to_owned())
        .bind(render.seq)
        .bind(render.doc_id().to_string()[..13].to_owned())
        .execute(&self.writer)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn index_doc(
        &self,
        repo: RepoId,
        doc_key: &str,
        variant: &str,
    ) -> StoreResult<Option<IndexDoc>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {INDEX_DOC_COLS} FROM index_docs
             WHERE repo_id = $1 AND doc_key = $2 AND variant = $3"
        )))
        .bind(repo.to_string())
        .bind(doc_key.to_owned())
        .bind(variant.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(index_doc_from).transpose()
    }

    async fn index_doc_variants(&self, repo: RepoId, doc_key: &str) -> StoreResult<Vec<String>> {
        let rows = sqlx::query(
            "SELECT variant FROM index_docs WHERE repo_id = $1 AND doc_key = $2 ORDER BY variant",
        )
        .bind(repo.to_string())
        .bind(doc_key.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(|r| get::<String>(r, "variant")).collect()
    }

    async fn index_doc_parts(&self, repo: RepoId) -> StoreResult<Vec<IndexDoc>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {INDEX_DOC_COLS} FROM index_docs
             WHERE repo_id = $1 AND variant LIKE 'part:%'
             ORDER BY doc_key, variant"
        )))
        .bind(repo.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(index_doc_from).collect()
    }

    async fn package_parts(&self, repo: RepoId, package: &str) -> StoreResult<Vec<IndexDoc>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {INDEX_DOC_COLS} FROM index_docs
             WHERE repo_id = $1 AND variant = $2
             ORDER BY doc_key"
        )))
        .bind(repo.to_string())
        .bind(format!("part:{package}"))
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(index_doc_from).collect()
    }

    async fn index_doc_everywhere(
        &self,
        doc_key: &str,
        variant: &str,
    ) -> StoreResult<Vec<IndexDoc>> {
        // `CROSS JOIN` has SQLite go through the repositories first.
        let cols: Vec<String> = INDEX_DOC_COLS
            .split(',')
            .map(|c| format!("d.{}", c.trim()))
            .collect();
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {} FROM repositories r CROSS JOIN index_docs d
             WHERE d.repo_id = r.id AND d.doc_key = $1 AND d.variant = $2
             ORDER BY r.id",
            cols.join(", ")
        )))
        .bind(doc_key.to_owned())
        .bind(variant.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(index_doc_from).collect()
    }

    async fn index_docs_of_variant(
        &self,
        repo: RepoId,
        variant: &str,
    ) -> StoreResult<Vec<IndexDoc>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {INDEX_DOC_COLS} FROM index_docs
             WHERE repo_id = $1 AND variant = $2
             ORDER BY doc_key"
        )))
        .bind(repo.to_string())
        .bind(variant)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(index_doc_from).collect()
    }

    async fn list_index_docs(&self, repo: RepoId) -> StoreResult<Vec<IndexDoc>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {INDEX_DOC_COLS} FROM index_docs WHERE repo_id = $1 ORDER BY doc_key, variant"
        )))
        .bind(repo.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(index_doc_from).collect()
    }

    async fn put_view_doc(&self, doc: &ViewDoc, blob: &Blob) -> StoreResult<()> {
        self.put_view_doc_impl(doc, blob).await
    }

    async fn view_doc(
        &self,
        repo: RepoId,
        view_key: &str,
        doc_key: &str,
        variant: &str,
    ) -> StoreResult<Option<ViewDoc>> {
        self.view_doc_impl(repo, view_key, doc_key, variant).await
    }

    async fn list_view_docs(&self, repo: RepoId) -> StoreResult<Vec<ViewDoc>> {
        self.list_view_docs_impl(repo).await
    }

    async fn touch_view_doc(&self, id: RowId, now: Millis) -> StoreResult<()> {
        self.touch_view_doc_impl(id, now).await
    }

    async fn evict_view_docs(&self, unused_before: Millis, limit: i64) -> StoreResult<u64> {
        self.evict_view_docs_impl(unused_before, limit).await
    }
}

impl EventRepo for SqlStore {
    async fn events_after(
        &self,
        after: i64,
        limit: i64,
        repo: Option<RepoId>,
        event_type: Option<&str>,
    ) -> StoreResult<Vec<Event>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {EVENT_COLS} FROM events
             WHERE seq > $1 AND ($2 = '' OR repo_id = $2) AND ($3 = '' OR type = $3)
             ORDER BY seq LIMIT $4"
        )))
        .bind(after)
        .bind(repo.map(|r| r.to_string()).unwrap_or_default())
        .bind(event_type.unwrap_or("").to_owned())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(event_from).collect()
    }

    async fn search_events(
        &self,
        f: &crate::model::AuditFilter,
        after: i64,
        limit: i64,
    ) -> StoreResult<Vec<Event>> {
        use super::downloads::{Bind, Where};
        let mut w = Where::default();
        w.add("seq > {}", Bind::Int(after));
        w.text("principal_kind = {}", f.principal_kind.as_deref());
        w.text("principal_id = {}", f.principal_id.as_deref());
        w.text("principal_token_id = {}", f.token_id.as_deref());
        w.text("subject_kind = {}", f.subject_kind.as_deref());
        w.text("subject_id = {}", f.subject_id.as_deref());
        w.text("type = {}", f.event_type.as_deref());
        if let Some(p) = &f.type_prefix {
            // A prefix by equality on a substring: no LIKE pattern to
            // escape and no collation range.
            let n = i64::try_from(p.chars().count()).unwrap_or(i64::MAX);
            w.add(
                &format!("substr(type, 1, {n}) = {{}}"),
                Bind::Text(p.clone()),
            );
        }
        w.text("org_id = {}", f.org_id.map(|o| o.to_string()).as_deref());
        w.text("repo_id = {}", f.repo_id.map(|r| r.to_string()).as_deref());
        w.text("digest = {}", f.digest.map(|d| d.to_string()).as_deref());
        w.int("at >= {}", f.from);
        w.int("at < {}", f.to);
        let n = w.next();
        let sql = format!(
            "SELECT {EVENT_COLS} FROM events WHERE {} ORDER BY seq LIMIT ${n}",
            w.sql()
        );
        let rows = w
            .bind(sqlx::query(sqlx::AssertSqlSafe(sql)))
            .bind(limit)
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter().map(event_from).collect()
    }

    async fn last_seq(&self) -> StoreResult<i64> {
        sqlx::query_scalar("SELECT value FROM event_seq WHERE id = 1")
            .fetch_one(&self.readers)
            .await
            .map_err(map_error)
    }
}

impl LeaseRepo for SqlStore {
    async fn acquire_lease(
        &self,
        name: &str,
        holder: &str,
        ttl: Millis,
        now: Millis,
    ) -> StoreResult<Option<Lease>> {
        self.may_write().await?;
        let expires_at = now.saturating_add(ttl);
        // One statement decides (Hub `leases.rs`): it inserts a free lease,
        // renews the holder's own, takes over an expired one, and changes
        // nothing while another holder's lease is valid. The fencing number
        // rises only when the lease passes to a holder.
        let row = sqlx::query(
            "INSERT INTO leases (id, created_at, updated_at, revision, name, holder, fencing,
                expires_at)
             VALUES ($1, $2, $2, 1, $3, $4, 1, $5)
             ON CONFLICT (name) DO UPDATE SET
                fencing = CASE WHEN leases.holder = excluded.holder
                               AND leases.expires_at > $2
                          THEN leases.fencing ELSE leases.fencing + 1 END,
                holder = excluded.holder,
                expires_at = excluded.expires_at,
                updated_at = $2,
                revision = leases.revision + 1
             WHERE leases.holder = excluded.holder OR leases.expires_at <= $2
             RETURNING fencing",
        )
        .bind(RowId::new().to_string())
        .bind(now)
        .bind(name.to_owned())
        .bind(holder.to_owned())
        .bind(expires_at)
        .fetch_optional(&self.writer)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Lease {
                name: name.to_owned(),
                holder: holder.to_owned(),
                fencing: get(&r, "fencing")?,
                expires_at,
            })
        })
        .transpose()
    }

    async fn release_lease(&self, name: &str, holder: &str, now: Millis) -> StoreResult<()> {
        // Released means expired now; the row stays so the fencing number
        // keeps rising across holders.
        sqlx::query(
            "UPDATE leases SET expires_at = $1, updated_at = $1, revision = revision + 1
             WHERE name = $2 AND holder = $3 AND expires_at > $1",
        )
        .bind(now)
        .bind(name.to_owned())
        .bind(holder.to_owned())
        .execute(&self.writer)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn lease_holder(&self, name: &str, now: Millis) -> StoreResult<Option<String>> {
        // On the writer pool, as `fence_holds`.
        sqlx::query_scalar("SELECT holder FROM leases WHERE name = $1 AND expires_at > $2")
            .bind(name.to_owned())
            .bind(now)
            .fetch_optional(&self.writer)
            .await
            .map_err(map_error)
    }

    async fn fence_holds(&self, fence: crate::model::Fence<'_>, now: Millis) -> StoreResult<bool> {
        // A step of the scheduler asks this first: nor may it take one below
        // the fleet floor.
        self.may_write().await?;
        // On the writer pool, so a takeover just committed is seen.
        let held = sqlx::query(
            "SELECT fencing FROM leases WHERE name = $1 AND fencing = $2 AND expires_at > $3",
        )
        .bind(fence.lease.to_owned())
        .bind(fence.fencing)
        .bind(now)
        .fetch_optional(&self.writer)
        .await
        .map_err(map_error)?;
        Ok(held.is_some())
    }
}

impl BootstrapRepo for SqlStore {
    async fn replace_bootstrap_admin(&self, admin: &BootstrapAdmin) -> StoreResult<()> {
        let mut tx = self.begin().await?;
        sqlx::query("DELETE FROM bootstrap_admin WHERE token_hash <> $1")
            .bind(admin.token_hash.clone())
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query(
            "INSERT INTO bootstrap_admin (id, created_at, token_hash, hint) VALUES ($1, $2, $3, $4)
             ON CONFLICT (token_hash) DO NOTHING",
        )
        .bind(admin.id.to_string())
        .bind(admin.created_at)
        .bind(admin.token_hash.clone())
        .bind(admin.hint.clone())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn bootstrap_admin_by_hash(
        &self,
        token_hash: &str,
    ) -> StoreResult<Option<BootstrapAdmin>> {
        let row = sqlx::query(
            "SELECT id, created_at, token_hash, hint FROM bootstrap_admin WHERE token_hash = $1",
        )
        .bind(token_hash.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(bootstrap_from).transpose()
    }

    async fn bootstrap_admin_count(&self) -> StoreResult<i64> {
        sqlx::query_scalar("SELECT COUNT(*) FROM bootstrap_admin")
            .fetch_one(&self.readers)
            .await
            .map_err(map_error)
    }
}

impl StoreMeta for SqlStore {
    async fn ping(&self) -> bool {
        sqlx::query("SELECT 1").execute(&self.readers).await.is_ok()
    }

    fn backend_name(&self) -> &'static str {
        self.backend.as_str()
    }

    fn schema_version(&self) -> i64 {
        SqlStore::newest_migration(self.backend)
    }

    async fn applied_migrations(&self) -> StoreResult<Vec<AppliedMigration>> {
        applied_migrations_on(&self.readers).await
    }

    async fn describe_schema(&self) -> StoreResult<Vec<ColumnInfo>> {
        let sql = match self.backend {
            Backend::Sqlite => {
                "SELECT m.name AS tbl, p.name AS col, p.type AS typ,
                    CASE WHEN p.\"notnull\" = 0 THEN 'YES' ELSE 'NO' END AS nullable
                 FROM sqlite_master m JOIN pragma_table_info(m.name) p
                 WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'"
            }
            Backend::Postgres => {
                "SELECT table_name::text AS tbl, column_name::text AS col,
                    data_type::text AS typ, is_nullable::text AS nullable
                 FROM information_schema.columns WHERE table_schema = current_schema()"
            }
        };
        let rows = sqlx::query(sql)
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let typ: String = get(r, "typ")?;
            let kind = match typ.to_ascii_lowercase().as_str() {
                "integer" | "bigint" => "int",
                "text" => "text",
                other => other,
            }
            .to_owned();
            let nullable: String = get(r, "nullable")?;
            out.push(ColumnInfo {
                table: get(r, "tbl")?,
                column: get(r, "col")?,
                kind,
                nullable: nullable == "YES",
            });
        }
        out.sort();
        Ok(out)
    }
}

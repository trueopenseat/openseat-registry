//! Story 1.3: virtual members (AD-45), memberships at a past `seq`, the
//! view cache (AD-37) and closed UTC days (AD-17, AD-39).

use super::orgs::{insert_repository_tx, update_repository_tx};
use super::{
    MEMBER_FILE_COLS, REPO_COLS, SqlStore, get, map_error, member_file_from, parsed, repo_from,
    write_outbox,
};
use crate::model::{
    Blob, MemberFile, NewEvent, Outbox, Repository, SnapshotDay, ViewDoc, VirtualConfig,
};
use crate::repo::{SnapshotRepo, StoreError, StoreResult, VirtualRepo};
use registry_types::event::{SNAPSHOT_CLOSED, subject};
use registry_types::id::{RepoId, RowId};
use registry_types::{Millis, RepoKind, Visibility};
use sqlx::any::AnyRow;
use sqlx::{Any, Transaction};

/// A membership row is open at `seq` when it was added at or before it and
/// not removed by it (AD-17).
const OPEN_AT: &str = "m.added_seq <= $S AND (m.removed_seq IS NULL OR m.removed_seq > $S)";

fn open_at(n: usize) -> String {
    OPEN_AT.replace("$S", &format!("${n}"))
}

impl SqlStore {
    pub(crate) async fn member_file_at_impl(
        &self,
        repo: RepoId,
        package: &str,
        version: &str,
        filename: &str,
        seq: i64,
    ) -> StoreResult<Option<MemberFile>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {MEMBER_FILE_COLS} FROM membership m JOIN artifacts a ON a.id = m.artifact_id
             WHERE m.repo_id = $1 AND m.package = $2 AND m.version = $3 AND m.filename = $4
               AND {}
             ORDER BY m.added_seq DESC LIMIT 1",
            open_at(5)
        )))
        .bind(repo.to_string())
        .bind(package.to_owned())
        .bind(version.to_owned())
        .bind(filename.to_owned())
        .bind(seq)
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(member_file_from).transpose()
    }

    pub(crate) async fn member_files_at_impl(
        &self,
        repo: RepoId,
        package: &str,
        seq: i64,
    ) -> StoreResult<Vec<MemberFile>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {MEMBER_FILE_COLS} FROM membership m JOIN artifacts a ON a.id = m.artifact_id
             WHERE m.repo_id = $1 AND m.package = $2 AND {}
             ORDER BY m.version, m.filename",
            open_at(3)
        )))
        .bind(repo.to_string())
        .bind(package.to_owned())
        .bind(seq)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(member_file_from).collect()
    }

    pub(crate) async fn packages_at_impl(
        &self,
        repo: RepoId,
        seq: i64,
        after: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<(String, i64)>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT m.package AS package, COUNT(*) AS files FROM membership m
             WHERE m.repo_id = $1 AND {} AND m.package > $3
             GROUP BY m.package ORDER BY m.package LIMIT $4",
            open_at(2)
        )))
        .bind(repo.to_string())
        .bind(seq)
        .bind(after.unwrap_or("").to_owned())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| Ok((get(r, "package")?, get(r, "files")?)))
            .collect()
    }

    /// `claims_package` / `claimed_packages`: names with a current decision
    /// that is not `rejected` (now), or with a membership added by `at`
    /// whose file's current decision is not `rejected` (at a past `seq`).
    pub(crate) async fn claimed_packages_impl(
        &self,
        repo: RepoId,
        package: Option<&str>,
        at: Option<i64>,
        after: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<String>> {
        let sql = match at {
            None => {
                "SELECT DISTINCT d.package AS package FROM decisions d
                 WHERE d.repo_id = $1 AND d.current = 1 AND d.state <> 'rejected'
                   AND ($2 = '' OR d.package = $2) AND d.package > $3
                 ORDER BY d.package LIMIT $4"
            }
            Some(_) => {
                "SELECT DISTINCT m.package AS package FROM membership m
                 JOIN decisions d ON d.repo_id = m.repo_id AND d.package = m.package
                   AND d.version = m.version AND d.filename = m.filename
                   AND d.current = 1 AND d.state <> 'rejected'
                 WHERE m.repo_id = $1 AND ($2 = '' OR m.package = $2) AND m.package > $3
                   AND m.added_seq <= $5
                 ORDER BY m.package LIMIT $4"
            }
        };
        let mut q = sqlx::query(sql)
            .bind(repo.to_string())
            .bind(package.unwrap_or("").to_owned())
            .bind(after.unwrap_or("").to_owned())
            .bind(limit);
        if let Some(seq) = at {
            q = q.bind(seq);
        }
        let rows = q.fetch_all(&self.readers).await.map_err(map_error)?;
        rows.iter().map(|r| get(r, "package")).collect()
    }

    pub(crate) async fn put_view_doc_impl(&self, doc: &ViewDoc, blob: &Blob) -> StoreResult<()> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "INSERT INTO blobs (digest, size, created_at) VALUES ($1, $2, $3)
             ON CONFLICT (digest) DO NOTHING",
        )
        .bind(blob.digest.to_string())
        .bind(blob.size)
        .bind(blob.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        sqlx::query(
            "INSERT INTO view_cache (id, repo_id, view_key, doc_key, variant, digest, media_type,
                created_at, last_used_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (repo_id, view_key, doc_key, variant) DO NOTHING",
        )
        .bind(doc.id.to_string())
        .bind(doc.repo_id.to_string())
        .bind(doc.view_key.clone())
        .bind(doc.doc_key.clone())
        .bind(doc.variant.clone())
        .bind(doc.digest.to_string())
        .bind(doc.media_type.clone())
        .bind(doc.created_at)
        .bind(doc.last_used_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    pub(crate) async fn view_doc_impl(
        &self,
        repo: RepoId,
        view_key: &str,
        doc_key: &str,
        variant: &str,
    ) -> StoreResult<Option<ViewDoc>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {VIEW_DOC_COLS}
             FROM view_cache WHERE repo_id = $1 AND view_key = $2 AND doc_key = $3 AND variant = $4"
        )))
        .bind(repo.to_string())
        .bind(view_key.to_owned())
        .bind(doc_key.to_owned())
        .bind(variant.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(view_doc_from).transpose()
    }

    pub(crate) async fn list_view_docs_impl(&self, repo: RepoId) -> StoreResult<Vec<ViewDoc>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {VIEW_DOC_COLS} FROM view_cache WHERE repo_id = $1
             ORDER BY view_key, doc_key, variant"
        )))
        .bind(repo.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(view_doc_from).collect()
    }

    pub(crate) async fn touch_view_doc_impl(&self, id: RowId, now: Millis) -> StoreResult<()> {
        let mut tx = self.begin().await?;
        sqlx::query("UPDATE view_cache SET last_used_at = $2 WHERE id = $1 AND last_used_at < $2")
            .bind(id.to_string())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    pub(crate) async fn evict_view_docs_impl(
        &self,
        unused_before: Millis,
        limit: i64,
    ) -> StoreResult<u64> {
        let mut tx = self.begin().await?;
        let n = sqlx::query(
            "DELETE FROM view_cache WHERE id IN (
                SELECT id FROM view_cache
                WHERE last_used_at < $1
                    AND (view_key LIKE 'v:%'
                         OR (view_key LIKE 'i:%' AND NOT EXISTS (
                             SELECT 1 FROM snapshot_imports i
                             WHERE i.repo_id = view_cache.repo_id
                                 AND i.view_key = view_cache.view_key)))
                ORDER BY last_used_at, id LIMIT $2)",
        )
        .bind(unused_before)
        .bind(limit)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        tx.commit().await.map_err(map_error)?;
        Ok(n)
    }
}

const VIEW_DOC_COLS: &str = "id, repo_id, view_key, doc_key, variant, digest, media_type, \
    created_at, last_used_at";

fn view_doc_from(r: &AnyRow) -> StoreResult<ViewDoc> {
    Ok(ViewDoc {
        id: parsed(r, "id")?,
        repo_id: parsed(r, "repo_id")?,
        view_key: get(r, "view_key")?,
        doc_key: get(r, "doc_key")?,
        variant: get(r, "variant")?,
        digest: parsed(r, "digest")?,
        media_type: get(r, "media_type")?,
        created_at: get(r, "created_at")?,
        last_used_at: get(r, "last_used_at")?,
    })
}

/// Replaces the members of `virtual_id` with `members`, in order.
async fn set_members(
    tx: &mut Transaction<'static, Any>,
    virtual_id: RepoId,
    members: &[RepoId],
) -> StoreResult<()> {
    sqlx::query("DELETE FROM virtual_members WHERE virtual_id = $1")
        .bind(virtual_id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    for (i, m) in members.iter().enumerate() {
        sqlx::query(
            "INSERT INTO virtual_members (id, virtual_id, position, member_id)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(RowId::new().to_string())
        .bind(virtual_id.to_string())
        .bind(i64::try_from(i).unwrap_or(i64::MAX))
        .bind(m.to_string())
        .execute(&mut **tx)
        .await
        .map_err(|e| match map_error(e) {
            // The same member twice.
            StoreError::NameTaken => StoreError::Conflict,
            other => other,
        })?;
    }
    Ok(())
}

/// Spine AD-12 under the write lock (review F3): a public virtual lists no
/// private member. For a virtual, its members are read; for any other
/// repository turning private, the public virtuals listing it.
pub(crate) async fn refuse_private_member_tx(
    tx: &mut Transaction<'static, Any>,
    repo: &Repository,
) -> StoreResult<()> {
    let refused = match (repo.kind, repo.visibility) {
        (RepoKind::Virtual, Visibility::Public) => sqlx::query(
            "SELECT r.name AS member, '' AS virtual_name FROM virtual_members vm
             JOIN repositories r ON r.id = vm.member_id
             WHERE vm.virtual_id = $1 AND r.visibility = 'private'
             ORDER BY vm.position LIMIT 1",
        ),
        (RepoKind::Virtual, _) | (_, Visibility::Public) => return Ok(()),
        _ => sqlx::query(
            "SELECT r.name AS member, v.name AS virtual_name FROM virtual_members vm
             JOIN repositories r ON r.id = vm.member_id
             JOIN repositories v ON v.id = vm.virtual_id
             WHERE vm.member_id = $1 AND v.visibility = 'public'
             ORDER BY v.name LIMIT 1",
        ),
    }
    .bind(repo.id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_error)?;
    match refused {
        None => Ok(()),
        Some(row) => {
            let virtual_name: String = get(&row, "virtual_name")?;
            Err(StoreError::PrivateMemberInPublicVirtual {
                member: get(&row, "member")?,
                virtual_repo: (!virtual_name.is_empty()).then_some(virtual_name),
            })
        }
    }
}

/// Records the virtual's configuration as it stands in `tx` (its config,
/// its members in order with theirs), at the highest `seq` written so far:
/// the seq of the change's own event when it wrote one (review F4).
pub(crate) async fn record_virtual_config_tx(
    tx: &mut Transaction<'static, Any>,
    virtual_id: RepoId,
) -> StoreResult<()> {
    let seq: i64 = get(
        &sqlx::query("SELECT value FROM event_seq WHERE id = 1")
            .fetch_one(&mut **tx)
            .await
            .map_err(map_error)?,
        "value",
    )?;
    let own: String = get(
        &sqlx::query("SELECT config FROM repositories WHERE id = $1")
            .bind(virtual_id.to_string())
            .fetch_one(&mut **tx)
            .await
            .map_err(map_error)?,
        "config",
    )?;
    let rows = sqlx::query(
        "SELECT r.id AS id, r.config AS config FROM virtual_members vm
         JOIN repositories r ON r.id = vm.member_id
         WHERE vm.virtual_id = $1 ORDER BY vm.position",
    )
    .bind(virtual_id.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(map_error)?;
    let parse = |text: &str| {
        serde_json::from_str::<serde_json::Value>(text)
            .map_err(|e| StoreError::Unavailable(format!("a stored config does not parse: {e}")))
    };
    let mut members = Vec::new();
    for r in &rows {
        let id: String = get(r, "id")?;
        let config: String = get(r, "config")?;
        members.push(serde_json::json!({ "id": id, "config": parse(&config)? }));
    }
    let doc = serde_json::json!({ "config": parse(&own)?, "members": members });
    sqlx::query(
        "INSERT INTO virtual_config (id, virtual_id, seq, config) VALUES ($1, $2, $3, $4)
         ON CONFLICT (virtual_id, seq) DO UPDATE SET config = excluded.config",
    )
    .bind(RowId::new().to_string())
    .bind(virtual_id.to_string())
    .bind(seq)
    .bind(doc.to_string())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

/// Records the configuration of every virtual listing `member` (its
/// config is part of theirs).
pub(crate) async fn record_listing_virtuals_tx(
    tx: &mut Transaction<'static, Any>,
    member: RepoId,
) -> StoreResult<()> {
    let rows = sqlx::query("SELECT virtual_id FROM virtual_members WHERE member_id = $1")
        .bind(member.to_string())
        .fetch_all(&mut **tx)
        .await
        .map_err(map_error)?;
    for r in &rows {
        let v: RepoId = parsed(r, "virtual_id")?;
        record_virtual_config_tx(tx, v).await?;
    }
    Ok(())
}

impl VirtualRepo for SqlStore {
    async fn insert_virtual(
        &self,
        repo: &Repository,
        members: &[RepoId],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<Vec<i64>> {
        let mut tx = self.begin_write().await?;
        insert_repository_tx(&mut tx, repo).await?;
        set_members(&mut tx, repo.id, members).await?;
        refuse_private_member_tx(&mut tx, repo).await?;
        let seqs = write_outbox(self, &mut tx, &outbox, now).await?;
        record_virtual_config_tx(&mut tx, repo.id).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(seqs)
    }

    async fn update_virtual(
        &self,
        repo: &Repository,
        members: &[RepoId],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<Repository> {
        let mut tx = self.begin_write().await?;
        update_repository_tx(&mut tx, repo, now).await?;
        set_members(&mut tx, repo.id, members).await?;
        refuse_private_member_tx(&mut tx, repo).await?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        record_virtual_config_tx(&mut tx, repo.id).await?;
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

    async fn virtual_members(&self, virtual_id: RepoId) -> StoreResult<Vec<RepoId>> {
        let rows = sqlx::query(
            "SELECT member_id FROM virtual_members WHERE virtual_id = $1 ORDER BY position",
        )
        .bind(virtual_id.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(|r| parsed(r, "member_id")).collect()
    }

    async fn virtual_config_at(
        &self,
        virtual_id: RepoId,
        seq: i64,
    ) -> StoreResult<Option<VirtualConfig>> {
        let row = sqlx::query(
            "SELECT seq, config FROM virtual_config WHERE virtual_id = $1 AND seq <= $2
             ORDER BY seq DESC LIMIT 1",
        )
        .bind(virtual_id.to_string())
        .bind(seq)
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let text: String = get(&row, "config")?;
        let bad = |why: String| StoreError::Unavailable(format!("a virtual_config row: {why}"));
        let doc: serde_json::Value = serde_json::from_str(&text).map_err(|e| bad(e.to_string()))?;
        let mut members = Vec::new();
        for m in doc["members"].as_array().cloned().unwrap_or_default() {
            let id = m["id"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| bad("a member without an id".to_owned()))?;
            members.push((id, m["config"].clone()));
        }
        Ok(Some(VirtualConfig {
            seq: get(&row, "seq")?,
            config: doc["config"].clone(),
            members,
        }))
    }

    async fn virtuals_with_member(&self, member: RepoId) -> StoreResult<Vec<RepoId>> {
        let rows = sqlx::query(
            "SELECT virtual_id FROM virtual_members WHERE member_id = $1 ORDER BY virtual_id",
        )
        .bind(member.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(|r| parsed(r, "virtual_id")).collect()
    }
}

const DAY_COLS: &str = "date, last_seq, closed_at, fencing";

fn day_from(r: &AnyRow) -> StoreResult<SnapshotDay> {
    Ok(SnapshotDay {
        date: get(r, "date")?,
        last_seq: get(r, "last_seq")?,
        closed_at: get(r, "closed_at")?,
        fencing: get(r, "fencing")?,
    })
}

impl SnapshotRepo for SqlStore {
    async fn snapshot_day(&self, date: &str) -> StoreResult<Option<SnapshotDay>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {DAY_COLS} FROM snapshot_day WHERE date = $1"
        )))
        .bind(date.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(day_from).transpose()
    }

    async fn last_snapshot_day(&self) -> StoreResult<Option<SnapshotDay>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {DAY_COLS} FROM snapshot_day ORDER BY date DESC LIMIT 1"
        )))
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(day_from).transpose()
    }

    async fn list_snapshot_days(
        &self,
        from: Option<&str>,
        to: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<SnapshotDay>> {
        // Dates are fixed-width `YYYY-MM-DD` (digits and hyphens at fixed
        // places), so text order is date order under any collation. An
        // open bound adds no condition: a sentinel such as "~" for "after
        // every date" holds only under bytewise collation (SQLite, a
        // Postgres database created with C), not under a linguistic one
        // such as en_US.UTF-8, where punctuation sorts before digits.
        let mut bounds = Vec::new();
        let mut binds = Vec::new();
        for (op, bound) in [(">=", from), ("<=", to)] {
            if let Some(d) = bound {
                binds.push(d.to_owned());
                bounds.push(format!("date {op} ${}", binds.len()));
            }
        }
        let filter = if bounds.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", bounds.join(" AND "))
        };
        let sql = format!(
            "SELECT {DAY_COLS} FROM snapshot_day {filter} ORDER BY date LIMIT ${}",
            binds.len() + 1
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
        for d in binds {
            q = q.bind(d);
        }
        let rows = q
            .bind(limit)
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter().map(day_from).collect()
    }

    async fn first_event_at(&self) -> StoreResult<Option<Millis>> {
        let row = sqlx::query("SELECT at FROM events ORDER BY seq LIMIT 1")
            .fetch_optional(&self.readers)
            .await
            .map_err(map_error)?;
        row.as_ref().map(|r| get(r, "at")).transpose()
    }

    async fn close_snapshot_day(
        &self,
        date: &str,
        before: Millis,
        lease: &str,
        fencing: i64,
        now: Millis,
    ) -> StoreResult<Option<SnapshotDay>> {
        // The counter row is locked first (begin_write), so no event can
        // commit between reading `last_seq` and the close (AD-26): every
        // later event is at or after this transaction's `at`, which is not
        // before `before` because the scheduler closes only past days.
        let mut tx = self.begin_write().await?;
        self.check_fence(&mut tx, crate::model::Fence { lease, fencing }, now)
            .await?;
        let row = sqlx::query("SELECT COALESCE(MAX(seq), 0) AS last FROM events WHERE at < $1")
            .bind(before)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_error)?;
        let last_seq: i64 = get(&row, "last")?;
        let inserted = sqlx::query(
            "INSERT INTO snapshot_day (date, last_seq, closed_at, fencing) VALUES ($1, $2, $3, $4)
             ON CONFLICT (date) DO NOTHING",
        )
        .bind(date.to_owned())
        .bind(last_seq)
        .bind(now)
        .bind(fencing)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if inserted == 0 {
            return Ok(None);
        }
        let mut ob = Outbox::new();
        ob.event(NewEvent::new(
            SNAPSHOT_CLOSED,
            &registry_types::Principal::scheduler(),
            subject::SNAPSHOT_DAY,
            date,
            serde_json::json!({ "date": date, "last_seq": last_seq, "fencing": fencing }),
        ));
        // With the close, so that a scheduler that ends right after it
        // leaves no closed day without its views.
        ob.job(crate::kinds::snapshot_render_job(date));
        write_outbox(self, &mut tx, &ob, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(Some(SnapshotDay {
            date: date.to_owned(),
            last_seq,
            closed_at: now,
            fencing,
        }))
    }
}

//! `users`, `role_bindings` and `tokens` (E02 AD-47..AD-50).

use super::{SqlStore, get, json, map_error, parsed, write_outbox};
use crate::model::{Outbox, RoleBinding, TokenFilter, TokenRow, User};
use crate::repo::{IdentityRepo, StoreError, StoreResult};
use registry_types::id::RowId;
use registry_types::{Millis, Principal};
use sqlx::any::AnyRow;

const USER_COLS: &str = "id, created_at, updated_at, revision, login, display_name, email, \
    state, idp_issuer, idp_subject, last_login_at";
const BINDING_COLS: &str =
    "id, created_at, user_id, role, resource, source, granted_by_kind, granted_by_id";
const TOKEN_COLS: &str = "id, created_at, kind, name, hash, hint, grants, owner_kind, owner_id, \
    expires_at, revoked_at, revoked_by_kind, revoked_by_id, created_by_kind, created_by_id";

fn user_from(r: &AnyRow) -> StoreResult<User> {
    Ok(User {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
        revision: get(r, "revision")?,
        login: get(r, "login")?,
        display_name: get(r, "display_name")?,
        email: get(r, "email")?,
        state: get(r, "state")?,
        idp_issuer: get(r, "idp_issuer")?,
        idp_subject: get(r, "idp_subject")?,
        last_login_at: get(r, "last_login_at")?,
    })
}

fn binding_from(r: &AnyRow) -> StoreResult<RoleBinding> {
    Ok(RoleBinding {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        user_id: parsed(r, "user_id")?,
        role: get(r, "role")?,
        resource: get(r, "resource")?,
        source: get(r, "source")?,
        granted_by_kind: get(r, "granted_by_kind")?,
        granted_by_id: get(r, "granted_by_id")?,
    })
}

fn token_from(r: &AnyRow) -> StoreResult<TokenRow> {
    Ok(TokenRow {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        kind: get(r, "kind")?,
        name: get(r, "name")?,
        hash: get(r, "hash")?,
        hint: get(r, "hint")?,
        grants: json(r, "grants")?,
        owner_kind: get(r, "owner_kind")?,
        owner_id: get(r, "owner_id")?,
        expires_at: get(r, "expires_at")?,
        revoked_at: get(r, "revoked_at")?,
        revoked_by_kind: get(r, "revoked_by_kind")?,
        revoked_by_id: get(r, "revoked_by_id")?,
        created_by_kind: get(r, "created_by_kind")?,
        created_by_id: get(r, "created_by_id")?,
    })
}

impl IdentityRepo for SqlStore {
    async fn insert_user(&self, u: &User, outbox: Outbox, now: Millis) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO users (id, created_at, updated_at, revision, login, display_name, email,
                state, idp_issuer, idp_subject, last_login_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(u.id.to_string())
        .bind(u.created_at)
        .bind(u.updated_at)
        .bind(u.revision)
        .bind(u.login.clone())
        .bind(u.display_name.clone())
        .bind(u.email.clone())
        .bind(u.state.clone())
        .bind(u.idp_issuer.clone())
        .bind(u.idp_subject.clone())
        .bind(u.last_login_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn user(&self, id: RowId) -> StoreResult<Option<User>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {USER_COLS} FROM users WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(user_from).transpose()
    }

    async fn list_users(
        &self,
        prefix: Option<&str>,
        after: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<User>> {
        // The prefix is matched in Rust: no LIKE patterns to escape, and no
        // collation-dependent range bound (CI's Postgres is en_US.utf8).
        let prefix = prefix.unwrap_or("");
        let mut out = Vec::new();
        let mut cursor = after.unwrap_or("").to_owned();
        let want = usize::try_from(limit).unwrap_or(0);
        loop {
            let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT {USER_COLS} FROM users WHERE login > $1 ORDER BY login LIMIT 500"
            )))
            .bind(cursor.clone())
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
            let n = rows.len();
            for r in &rows {
                let u = user_from(r)?;
                cursor.clone_from(&u.login);
                if u.login.starts_with(prefix) {
                    out.push(u);
                    if out.len() == want {
                        return Ok(out);
                    }
                }
            }
            if n < 500 {
                return Ok(out);
            }
        }
    }

    async fn insert_role_binding(
        &self,
        b: &RoleBinding,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        let user: Option<String> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1")
            .bind(b.user_id.to_string())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_error)?;
        if user.is_none() {
            return Err(StoreError::InUse);
        }
        sqlx::query(
            "INSERT INTO role_bindings (id, created_at, user_id, role, resource, source,
                granted_by_kind, granted_by_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(b.id.to_string())
        .bind(b.created_at)
        .bind(b.user_id.to_string())
        .bind(b.role.clone())
        .bind(b.resource.clone())
        .bind(b.source.clone())
        .bind(b.granted_by_kind.clone())
        .bind(b.granted_by_id.clone())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn delete_role_binding(&self, id: RowId, outbox: Outbox, now: Millis) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        let gone = sqlx::query("DELETE FROM role_bindings WHERE id = $1")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_error)?
            .rows_affected();
        if gone == 0 {
            return Err(StoreError::NotFound);
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn role_binding(&self, id: RowId) -> StoreResult<Option<RoleBinding>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {BINDING_COLS} FROM role_bindings WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(binding_from).transpose()
    }

    async fn role_bindings(&self, user: RowId) -> StoreResult<Vec<RoleBinding>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {BINDING_COLS} FROM role_bindings WHERE user_id = $1 ORDER BY created_at, id"
        )))
        .bind(user.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(binding_from).collect()
    }

    async fn insert_token(&self, t: &TokenRow, outbox: Outbox, now: Millis) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO tokens (id, created_at, kind, name, hash, hint, grants, owner_kind,
                owner_id, expires_at, revoked_at, revoked_by_kind, revoked_by_id,
                created_by_kind, created_by_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(t.id.to_string())
        .bind(t.created_at)
        .bind(t.kind.clone())
        .bind(t.name.clone())
        .bind(t.hash.clone())
        .bind(t.hint.clone())
        .bind(t.grants.to_string())
        .bind(t.owner_kind.clone())
        .bind(t.owner_id.clone())
        .bind(t.expires_at)
        .bind(t.revoked_at)
        .bind(t.revoked_by_kind.clone())
        .bind(t.revoked_by_id.clone())
        .bind(t.created_by_kind.clone())
        .bind(t.created_by_id.clone())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn token(&self, id: RowId) -> StoreResult<Option<TokenRow>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TOKEN_COLS} FROM tokens WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(token_from).transpose()
    }

    async fn token_by_hash(&self, hash: &str) -> StoreResult<Option<TokenRow>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TOKEN_COLS} FROM tokens WHERE hash = $1"
        )))
        .bind(hash.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(token_from).transpose()
    }

    async fn list_tokens(
        &self,
        f: &TokenFilter,
        after: Option<RowId>,
        limit: i64,
    ) -> StoreResult<Vec<TokenRow>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TOKEN_COLS} FROM tokens
             WHERE id > $1 AND ($2 = '' OR owner_kind = $2) AND ($3 = '' OR owner_id = $3)
                AND ($4 = '' OR kind = $4)
             ORDER BY id LIMIT $5"
        )))
        .bind(after.map(|a| a.to_string()).unwrap_or_default())
        .bind(f.owner_kind.clone().unwrap_or_default())
        .bind(f.owner_id.clone().unwrap_or_default())
        .bind(f.kind.clone().unwrap_or_default())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(token_from).collect()
    }

    async fn revoke_token(
        &self,
        id: RowId,
        by: &Principal,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<bool> {
        let mut tx = self.begin_write().await?;
        let changed = sqlx::query(
            "UPDATE tokens SET revoked_at = $1, revoked_by_kind = $2, revoked_by_id = $3
             WHERE id = $4 AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(by.kind.as_str())
        .bind(by.id.clone())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if changed == 0 {
            let exists: Option<String> = sqlx::query_scalar("SELECT id FROM tokens WHERE id = $1")
                .bind(id.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_error)?;
            tx.rollback().await.map_err(map_error)?;
            return if exists.is_some() {
                Ok(false)
            } else {
                Err(StoreError::NotFound)
            };
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(true)
    }
}

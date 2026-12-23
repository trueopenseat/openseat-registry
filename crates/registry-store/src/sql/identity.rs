//! `users`, `role_bindings` and `tokens` (E02 AD-47..AD-50).

use super::{SqlStore, get, json, json_opt, map_error, parsed, write_outbox};
use crate::model::{
    OidcLogin, Outbox, RoleBinding, SessionRow, SignInUser, SignInWrite, TokenFilter, TokenRow,
    User,
};
use crate::repo::{IdentityRepo, StoreError, StoreResult};
use registry_types::id::RowId;
use registry_types::{Millis, Principal};
use sqlx::any::AnyRow;

const USER_COLS: &str = "id, created_at, updated_at, revision, login, display_name, email, \
    state, idp_issuer, idp_subject, last_login_at";
const BINDING_COLS: &str =
    "id, created_at, user_id, role, resource, source, granted_by_kind, granted_by_id";
const TOKEN_COLS: &str = "id, created_at, kind, name, hash, hint, grants, owner_kind, owner_id, \
    expires_at, revoked_at, revoked_by_kind, revoked_by_id, created_by_kind, created_by_id, \
    fed_issuer, fed_subject, fed_jti, fed_claims, fed_binding";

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

const SESSION_COLS: &str = "id, hash, user_id, created_at, expires_at, ended_at, idp_issuer";
const LOGIN_COLS: &str = "state_hash, created_at, expires_at, nonce_hash, code_verifier, return_to";

fn session_from(r: &AnyRow) -> StoreResult<SessionRow> {
    Ok(SessionRow {
        id: parsed(r, "id")?,
        hash: get(r, "hash")?,
        user_id: parsed(r, "user_id")?,
        created_at: get(r, "created_at")?,
        expires_at: get(r, "expires_at")?,
        ended_at: get(r, "ended_at")?,
        idp_issuer: get(r, "idp_issuer")?,
    })
}

fn login_from(r: &AnyRow) -> StoreResult<OidcLogin> {
    Ok(OidcLogin {
        state_hash: get(r, "state_hash")?,
        created_at: get(r, "created_at")?,
        expires_at: get(r, "expires_at")?,
        nonce_hash: get(r, "nonce_hash")?,
        code_verifier: get(r, "code_verifier")?,
        return_to: get(r, "return_to")?,
    })
}

async fn insert_user_tx(
    tx: &mut sqlx::Transaction<'static, sqlx::Any>,
    u: &User,
) -> StoreResult<()> {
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
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

async fn insert_binding_tx(
    tx: &mut sqlx::Transaction<'static, sqlx::Any>,
    b: &RoleBinding,
) -> StoreResult<()> {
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
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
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
        fed_issuer: get(r, "fed_issuer")?,
        fed_subject: get(r, "fed_subject")?,
        fed_jti: get(r, "fed_jti")?,
        fed_claims: json_opt(r, "fed_claims")?,
        fed_binding: json_opt(r, "fed_binding")?,
    })
}

/// Inserts a token row inside `tx`.
pub(super) async fn insert_token_tx(
    tx: &mut sqlx::Transaction<'static, sqlx::Any>,
    t: &TokenRow,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO tokens (id, created_at, kind, name, hash, hint, grants, owner_kind,
            owner_id, expires_at, revoked_at, revoked_by_kind, revoked_by_id,
            created_by_kind, created_by_id, fed_issuer, fed_subject, fed_jti, fed_claims,
            fed_binding)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
            $18, $19, $20)",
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
    .bind(t.fed_issuer.clone())
    .bind(t.fed_subject.clone())
    .bind(t.fed_jti.clone())
    .bind(t.fed_claims.as_ref().map(ToString::to_string))
    .bind(t.fed_binding.as_ref().map(ToString::to_string))
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

impl IdentityRepo for SqlStore {
    async fn insert_user(&self, u: &User, outbox: Outbox, now: Millis) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        insert_user_tx(&mut tx, u).await?;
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
        insert_binding_tx(&mut tx, b).await?;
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
        insert_token_tx(&mut tx, t).await?;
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
        // Story 9.1 (code review F137): the tokens it owns (`julia_access`
        // tokens of a `julia_refresh` one) go with it, as a disabled
        // rule's do: refused from now on, and listed so.
        sqlx::query(
            "UPDATE tokens SET revoked_at = $1, revoked_by_kind = $2, revoked_by_id = $3
             WHERE owner_kind = 'token' AND owner_id = $4 AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(by.kind.as_str())
        .bind(by.id.clone())
        .bind(id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(true)
    }

    async fn sweep_expired_tokens(&self, kinds: &[&str], before: Millis) -> StoreResult<u64> {
        if kinds.is_empty() {
            return Ok(0);
        }
        let mut tx = self.begin_write().await?;
        let mut n = 0;
        for k in kinds {
            n += sqlx::query(
                "DELETE FROM tokens WHERE kind = $1 AND expires_at IS NOT NULL AND expires_at < $2",
            )
            .bind((*k).to_owned())
            .bind(before)
            .execute(&mut *tx)
            .await
            .map_err(map_error)?
            .rows_affected();
        }
        tx.commit().await.map_err(map_error)?;
        Ok(n)
    }

    async fn user_by_idp(&self, issuer: &str, subject: &str) -> StoreResult<Option<User>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {USER_COLS} FROM users WHERE idp_issuer = $1 AND idp_subject = $2"
        )))
        .bind(issuer.to_owned())
        .bind(subject.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(user_from).transpose()
    }

    async fn user_by_login(&self, login: &str) -> StoreResult<Option<User>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {USER_COLS} FROM users WHERE login = $1"
        )))
        .bind(login.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(user_from).transpose()
    }

    async fn users_by_email(&self, email: &str) -> StoreResult<Vec<User>> {
        // `lower` folds more than ASCII on Postgres and only ASCII on
        // SQLite; the filter below makes both ASCII-only.
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {USER_COLS} FROM users WHERE lower(email) = lower($1) ORDER BY created_at, id"
        )))
        .bind(email.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let users = rows
            .iter()
            .map(user_from)
            .collect::<StoreResult<Vec<User>>>()?;
        Ok(users
            .into_iter()
            .filter(|u| {
                u.email
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(email))
            })
            .collect())
    }

    async fn insert_oidc_login(&self, l: &OidcLogin) -> StoreResult<()> {
        sqlx::query(
            "INSERT INTO oidc_logins (state_hash, created_at, expires_at, nonce_hash,
                code_verifier, return_to)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(l.state_hash.clone())
        .bind(l.created_at)
        .bind(l.expires_at)
        .bind(l.nonce_hash.clone())
        .bind(l.code_verifier.clone())
        .bind(l.return_to.clone())
        .execute(&self.writer)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn take_oidc_login(
        &self,
        state_hash: &str,
        now: Millis,
    ) -> StoreResult<Option<OidcLogin>> {
        // One statement: two callbacks with the same state cannot both
        // take it.
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM oidc_logins WHERE state_hash = $1 RETURNING {LOGIN_COLS}"
        )))
        .bind(state_hash.to_owned())
        .fetch_optional(&self.writer)
        .await
        .map_err(map_error)?;
        Ok(row
            .as_ref()
            .map(login_from)
            .transpose()?
            .filter(|l| l.expires_at > now))
    }

    async fn pending_oidc_logins(&self, now: Millis) -> StoreResult<i64> {
        sqlx::query_scalar("SELECT COUNT(*) FROM oidc_logins WHERE expires_at > $1")
            .bind(now)
            .fetch_one(&self.readers)
            .await
            .map_err(map_error)
    }

    async fn sweep_sign_ins(&self, now: Millis, sessions_before: Millis) -> StoreResult<()> {
        sqlx::query("DELETE FROM oidc_logins WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.writer)
            .await
            .map_err(map_error)?;
        sqlx::query(
            "DELETE FROM sessions WHERE expires_at < $1 OR (ended_at IS NOT NULL AND ended_at < $1)",
        )
        .bind(sessions_before)
        .execute(&self.writer)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn sign_in(&self, w: &SignInWrite, outbox: Outbox, now: Millis) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        let conflict = |e: StoreError| match e {
            StoreError::NameTaken | StoreError::NotFound => StoreError::Conflict,
            other => other,
        };
        match &w.user {
            SignInUser::Create(u) => insert_user_tx(&mut tx, u).await.map_err(conflict)?,
            SignInUser::Link {
                id,
                issuer,
                subject,
            } => {
                let n = sqlx::query(
                    "UPDATE users SET idp_issuer = $1, idp_subject = $2, last_login_at = $3,
                        updated_at = $3, revision = revision + 1
                     WHERE id = $4 AND idp_issuer IS NULL AND state = 'active'",
                )
                .bind(issuer.clone())
                .bind(subject.clone())
                .bind(now)
                .bind(id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(|e| conflict(map_error(e)))?
                .rows_affected();
                if n == 0 {
                    return Err(StoreError::Conflict);
                }
            }
            SignInUser::Existing(id) => {
                let n = sqlx::query(
                    "UPDATE users SET last_login_at = $1 WHERE id = $2 AND state = 'active'",
                )
                .bind(now)
                .bind(id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(map_error)?
                .rows_affected();
                if n == 0 {
                    return Err(StoreError::Conflict);
                }
            }
        }
        for id in &w.remove {
            let n = sqlx::query("DELETE FROM role_bindings WHERE id = $1 AND source = 'idp'")
                .bind(id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(map_error)?
                .rows_affected();
            if n == 0 {
                return Err(StoreError::Conflict);
            }
        }
        for b in &w.add {
            insert_binding_tx(&mut tx, b).await.map_err(conflict)?;
        }
        let ses = &w.session;
        sqlx::query(
            "INSERT INTO sessions (id, hash, user_id, created_at, expires_at, ended_at, idp_issuer)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(ses.id.to_string())
        .bind(ses.hash.clone())
        .bind(ses.user_id.to_string())
        .bind(ses.created_at)
        .bind(ses.expires_at)
        .bind(ses.ended_at)
        .bind(ses.idp_issuer.clone())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn session_by_hash(&self, hash: &str) -> StoreResult<Option<SessionRow>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {SESSION_COLS} FROM sessions WHERE hash = $1"
        )))
        .bind(hash.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(session_from).transpose()
    }

    async fn end_session(&self, id: RowId, outbox: Outbox, now: Millis) -> StoreResult<bool> {
        let mut tx = self.begin_write().await?;
        let n = sqlx::query("UPDATE sessions SET ended_at = $1 WHERE id = $2 AND ended_at IS NULL")
            .bind(now)
            .bind(id.to_string())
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
}

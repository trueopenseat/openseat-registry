//! `federation_rules`, `federation_jwks`, `federation_jti` and the
//! federated tokens minted from them (E02 story 2.3; AD-54, AD-55).

use super::identity::insert_token_tx;
use super::{SqlStore, flag, get, json, map_error, parsed, parsed_opt, write_outbox};
use crate::model::{FederationJti, FederationRule, IssuerJwks, Outbox, TokenRow};
use crate::repo::{FederationRepo, StoreError, StoreResult};
use registry_types::id::RowId;
use registry_types::{Millis, Principal};
use sqlx::any::AnyRow;

const RULE_COLS: &str = "id, created_at, updated_at, revision, name, kind, issuer, audience, \
    matchers, grants, max_ttl_ms, scope_org_id, priority, enabled, created_by_kind, \
    created_by_id, jwks_checked_at";

fn rule_from(r: &AnyRow) -> StoreResult<FederationRule> {
    Ok(FederationRule {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
        revision: get(r, "revision")?,
        name: get(r, "name")?,
        kind: get(r, "kind")?,
        issuer: get(r, "issuer")?,
        audience: get(r, "audience")?,
        matchers: json(r, "matchers")?,
        grants: json(r, "grants")?,
        max_ttl_ms: get(r, "max_ttl_ms")?,
        scope_org_id: parsed_opt(r, "scope_org_id")?,
        priority: get(r, "priority")?,
        enabled: flag(r, "enabled")?,
        created_by_kind: get(r, "created_by_kind")?,
        created_by_id: get(r, "created_by_id")?,
        jwks_checked_at: get(r, "jwks_checked_at")?,
    })
}

/// Marks every unrevoked token minted by rule `id` revoked by `by`.
async fn revoke_minted_tx(
    tx: &mut sqlx::Transaction<'static, sqlx::Any>,
    id: RowId,
    by: &Principal,
    now: Millis,
) -> StoreResult<()> {
    sqlx::query(
        "UPDATE tokens SET revoked_at = $1, revoked_by_kind = $2, revoked_by_id = $3
         WHERE owner_kind = 'federation_rule' AND owner_id = $4 AND revoked_at IS NULL",
    )
    .bind(now)
    .bind(by.kind.as_str())
    .bind(by.id.clone())
    .bind(id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

async fn put_jwks_tx(
    tx: &mut sqlx::Transaction<'static, sqlx::Any>,
    k: &IssuerJwks,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO federation_jwks (issuer, discovery, jwks, fetched_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (issuer) DO UPDATE SET discovery = excluded.discovery,
            jwks = excluded.jwks, fetched_at = excluded.fetched_at",
    )
    .bind(k.issuer.clone())
    .bind(k.discovery.to_string())
    .bind(k.jwks.to_string())
    .bind(k.fetched_at)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

impl FederationRepo for SqlStore {
    async fn insert_federation_rule(
        &self,
        r: &FederationRule,
        keys: &IssuerJwks,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO federation_rules (id, created_at, updated_at, revision, name, kind,
                issuer, audience, matchers, grants, max_ttl_ms, scope_org_id, priority, enabled,
                created_by_kind, created_by_id, jwks_checked_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        )
        .bind(r.id.to_string())
        .bind(r.created_at)
        .bind(r.updated_at)
        .bind(r.revision)
        .bind(r.name.clone())
        .bind(r.kind.clone())
        .bind(r.issuer.clone())
        .bind(r.audience.clone())
        .bind(r.matchers.to_string())
        .bind(r.grants.to_string())
        .bind(r.max_ttl_ms)
        .bind(r.scope_org_id.map(|o| o.to_string()))
        .bind(r.priority)
        .bind(i64::from(r.enabled))
        .bind(r.created_by_kind.clone())
        .bind(r.created_by_id.clone())
        .bind(r.jwks_checked_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        put_jwks_tx(&mut tx, keys).await?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn update_federation_rule(
        &self,
        r: &FederationRule,
        keys: Option<&IssuerJwks>,
        revoke_by: Option<&Principal>,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<FederationRule> {
        let mut tx = self.begin_write().await?;
        let changed = sqlx::query(
            "UPDATE federation_rules SET updated_at = $1, revision = $2, audience = $3,
                matchers = $4, grants = $5, max_ttl_ms = $6, priority = $7, enabled = $8,
                jwks_checked_at = $9
             WHERE id = $10 AND revision = $11",
        )
        .bind(r.updated_at)
        .bind(r.revision)
        .bind(r.audience.clone())
        .bind(r.matchers.to_string())
        .bind(r.grants.to_string())
        .bind(r.max_ttl_ms)
        .bind(r.priority)
        .bind(i64::from(r.enabled))
        .bind(r.jwks_checked_at)
        .bind(r.id.to_string())
        .bind(r.revision - 1)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if changed == 0 {
            let exists: Option<String> =
                sqlx::query_scalar("SELECT id FROM federation_rules WHERE id = $1")
                    .bind(r.id.to_string())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(map_error)?;
            tx.rollback().await.map_err(map_error)?;
            return Err(if exists.is_some() {
                StoreError::Conflict
            } else {
                StoreError::NotFound
            });
        }
        if let Some(keys) = keys {
            put_jwks_tx(&mut tx, keys).await?;
        }
        if let Some(by) = revoke_by {
            revoke_minted_tx(&mut tx, r.id, by, now).await?;
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {RULE_COLS} FROM federation_rules WHERE id = $1"
        )))
        .bind(r.id.to_string())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_error)?;
        let stored = rule_from(&row)?;
        tx.commit().await.map_err(map_error)?;
        Ok(stored)
    }

    async fn delete_federation_rule(
        &self,
        id: RowId,
        by: &Principal,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        let gone = sqlx::query("DELETE FROM federation_rules WHERE id = $1")
            .bind(id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(map_error)?
            .rows_affected();
        if gone == 0 {
            tx.rollback().await.map_err(map_error)?;
            return Err(StoreError::NotFound);
        }
        revoke_minted_tx(&mut tx, id, by, now).await?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn federation_rule(&self, id: RowId) -> StoreResult<Option<FederationRule>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {RULE_COLS} FROM federation_rules WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(rule_from).transpose()
    }

    async fn list_federation_rules(&self) -> StoreResult<Vec<FederationRule>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {RULE_COLS} FROM federation_rules ORDER BY priority, id"
        )))
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(rule_from).collect()
    }

    async fn federation_rules_for_issuer(&self, issuer: &str) -> StoreResult<Vec<FederationRule>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {RULE_COLS} FROM federation_rules WHERE issuer = $1 AND enabled = 1
             ORDER BY priority, id"
        )))
        .bind(issuer.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(rule_from).collect()
    }

    async fn issuer_jwks(&self, issuer: &str) -> StoreResult<Option<IssuerJwks>> {
        let row = sqlx::query(
            "SELECT issuer, discovery, jwks, fetched_at FROM federation_jwks WHERE issuer = $1",
        )
        .bind(issuer.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(IssuerJwks {
                issuer: get(&r, "issuer")?,
                discovery: json(&r, "discovery")?,
                jwks: json(&r, "jwks")?,
                fetched_at: get(&r, "fetched_at")?,
            })
        })
        .transpose()
    }

    async fn put_issuer_jwks(&self, keys: &IssuerJwks) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        put_jwks_tx(&mut tx, keys).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn mint_federated_token(
        &self,
        jti: &FederationJti,
        token: &TokenRow,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        sqlx::query("INSERT INTO federation_jti (issuer, jti, expires_at) VALUES ($1, $2, $3)")
            .bind(jti.issuer.clone())
            .bind(jti.jti.clone())
            .bind(jti.expires_at)
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        insert_token_tx(&mut tx, token).await?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn sweep_federation_jti(&self, before: Millis) -> StoreResult<u64> {
        let mut tx = self.begin_write().await?;
        let n = sqlx::query("DELETE FROM federation_jti WHERE expires_at < $1")
            .bind(before)
            .execute(&mut *tx)
            .await
            .map_err(map_error)?
            .rows_affected();
        tx.commit().await.map_err(map_error)?;
        Ok(n)
    }
}

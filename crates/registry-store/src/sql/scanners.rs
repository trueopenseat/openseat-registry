//! `scanner_registrations`: the adapter registrations last seen at start
//! (E03 AD-59; story 3.1 crit 1).

use super::{SqlStore, get, map_error, write_outbox};
use crate::model::Outbox;
use crate::repo::{ScannerRepo, StoreError, StoreResult};
use registry_types::Millis;
use sqlx::{Any, Transaction};
use std::collections::BTreeMap;

async fn read_all(tx: &mut Transaction<'static, Any>) -> StoreResult<BTreeMap<String, String>> {
    let rows = sqlx::query("SELECT name, registration FROM scanner_registrations ORDER BY name")
        .fetch_all(&mut **tx)
        .await
        .map_err(map_error)?;
    rows.iter()
        .map(|r| Ok((get(r, "name")?, get(r, "registration")?)))
        .collect()
}

impl ScannerRepo for SqlStore {
    async fn scanner_registrations(&self) -> StoreResult<BTreeMap<String, String>> {
        let rows =
            sqlx::query("SELECT name, registration FROM scanner_registrations ORDER BY name")
                .fetch_all(&self.readers)
                .await
                .map_err(map_error)?;
        rows.iter()
            .map(|r| Ok((get(r, "name")?, get(r, "registration")?)))
            .collect()
    }

    async fn replace_scanner_registrations(
        &self,
        expected: &BTreeMap<String, String>,
        next: &BTreeMap<String, String>,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<()> {
        // The event lock of a write transaction serialises replicas that
        // start together; the second one sees the first one's rows.
        let mut tx = self.begin_write().await?;
        if read_all(&mut tx).await? != *expected {
            tx.rollback().await.map_err(map_error)?;
            return Err(StoreError::Conflict);
        }
        for name in expected.keys().filter(|n| !next.contains_key(*n)) {
            sqlx::query("DELETE FROM scanner_registrations WHERE name = $1")
                .bind(name.clone())
                .execute(&mut *tx)
                .await
                .map_err(map_error)?;
        }
        for (name, reg) in next {
            if expected.get(name) == Some(reg) {
                continue;
            }
            sqlx::query(
                "INSERT INTO scanner_registrations (name, registration, updated_at)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (name) DO UPDATE SET registration = $2, updated_at = $3",
            )
            .bind(name.clone())
            .bind(reg.clone())
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }
}

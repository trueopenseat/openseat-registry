//! The fleet floor (E06 story 6.7, rulings F535 to F539).
//!
//! On Postgres a raise and a heartbeat exclude each other by an advisory lock
//! ([`FLEET_LOCK`]): a raise counts every process whose look at the floor came
//! before it, and every later look sees the raised floor. The lock is its own,
//! not the migrations': a long migration must not keep the running processes
//! from looking. Who waits for it holds no other lock but, for a raise, those
//! of the write it is part of, which no holder waits for.
//!
//! "Seen" is told by the database's clock, one for all processes. How long a
//! process may answer on one look is told by its own (`NODE_FRESH_MS`), well
//! inside the time after which the others stop counting it (`NODE_LIVE_MS`).

use super::{Backend, SqlStore, get, map_error, parsed, write_outbox};
use crate::level::FLEET;
use crate::model::{Fleet, FleetNode, FleetWait, NODE_LIVE_MS, NewEvent, NotFinalized, Outbox};
use crate::repo::{FleetRepo, StoreError, StoreResult};
use registry_types::{Millis, Principal};
use sqlx::{Any, Executor, Transaction};

/// Serialises raises of the floor against looks at it, for this store's
/// schema (a database may hold several installations).
const FLEET_LOCK: i32 = 0x666c_6f6f;

/// A process unseen for this long is not listed any more.
const FORGET_MS: i64 = 7 * 86_400_000;

/// The floor: the highest `min_compatible`, as a start reads it.
async fn floor_on<'c, E>(on: E) -> StoreResult<i64>
where
    E: Executor<'c, Database = Any>,
{
    let floor: Option<i64> =
        sqlx::query_scalar("SELECT MAX(min_compatible) FROM schema_migrations")
            .fetch_one(on)
            .await
            .map_err(map_error)?;
    Ok(floor.unwrap_or(0))
}

/// Raises the floor to `level`, the number of an applied migration.
pub(super) async fn set_floor(tx: &mut Transaction<'static, Any>, level: i64) -> StoreResult<()> {
    let n = sqlx::query(
        "UPDATE schema_migrations SET min_compatible = number
         WHERE number = $1 AND min_compatible < number",
    )
    .bind(level)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?
    .rows_affected();
    if n == 1 {
        Ok(())
    } else {
        Err(StoreError::NotFound)
    }
}

impl SqlStore {
    /// "Now" as the processes are timed: the database's clock on Postgres.
    fn fleet_now(&self, now: Millis) -> String {
        match self.backend {
            Backend::Sqlite => now.to_string(),
            Backend::Postgres => {
                "CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000 AS BIGINT)".to_owned()
            }
        }
    }

    async fn fleet_lock(
        &self,
        tx: &mut Transaction<'static, Any>,
        shared: bool,
    ) -> StoreResult<()> {
        if self.backend == Backend::Postgres {
            sqlx::query(if shared {
                "SELECT pg_advisory_xact_lock_shared($1, hashtext(current_schema()))"
            } else {
                "SELECT pg_advisory_xact_lock($1, hashtext(current_schema()))"
            })
            .bind(FLEET_LOCK)
            .execute(&mut **tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    pub(super) async fn beat(&self, now: Millis) -> StoreResult<i64> {
        let mut tx = self.begin().await?;
        self.fleet_lock(&mut tx, true).await?;
        let at = self.fleet_now(now);
        let n = &self.node;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO nodes (id, instance, roles, level, started_at, seen_at)
             VALUES ($1, $2, $3, $4, {at}, {at})
             ON CONFLICT (id) DO UPDATE SET seen_at = excluded.seen_at"
        )))
        .bind(n.id.to_string())
        .bind(n.opening.instance.clone())
        .bind(n.opening.roles.clone())
        .bind(n.level)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        // A SQLite store has one process: the others' rows are of ended ones.
        let gone = match self.backend {
            Backend::Sqlite => format!("id <> '{}'", n.id),
            Backend::Postgres => format!("seen_at < {at} - {FORGET_MS}"),
        };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM nodes WHERE {gone}"
        )))
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        let floor = floor_on(&mut *tx).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(floor)
    }

    async fn nodes_on<'c, E>(&self, on: E, now: Millis) -> StoreResult<Vec<FleetNode>>
    where
        E: Executor<'c, Database = Any>,
    {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT id, instance, roles, level, started_at, seen_at, {} AS at FROM nodes",
            self.fleet_now(now)
        )))
        .fetch_all(on)
        .await
        .map_err(map_error)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            let (at, seen_at): (i64, i64) = (get(r, "at")?, get(r, "seen_at")?);
            out.push(FleetNode {
                id: parsed(r, "id")?,
                instance: get(r, "instance")?,
                roles: get(r, "roles")?,
                level: get(r, "level")?,
                started_at: get(r, "started_at")?,
                seen_at,
                // A row from the future (the database's clock went back) is
                // of a process that lives.
                live: self.backend == Backend::Sqlite || seen_at > at - NODE_LIVE_MS,
            });
        }
        out.sort_by(|a, b| {
            (!a.live, &a.instance, a.started_at, a.id.to_string()).cmp(&(
                !b.live,
                &b.instance,
                b.started_at,
                b.id.to_string(),
            ))
        });
        Ok(out)
    }

    /// What keeps the floor at `floor` from rising to `needs` now.
    fn waits(
        &self,
        needs: i64,
        floor: i64,
        nodes: &[FleetNode],
        operator: Option<bool>,
    ) -> Option<NotFinalized> {
        if floor >= needs {
            return None;
        }
        let wait = |why, blocked_by| {
            Some(NotFinalized {
                needs,
                floor,
                why,
                blocked_by,
            })
        };
        if operator.is_none() && !self.node.opening.auto_finalize {
            return wait(FleetWait::Manual, Vec::new());
        }
        // The lock file proves a SQLite store's one process.
        if self.backend == Backend::Sqlite {
            return None;
        }
        let older: Vec<String> = nodes
            .iter()
            .filter(|n| n.live && n.level < needs)
            .map(|n| n.instance.clone())
            .collect();
        if !older.is_empty() {
            return wait(FleetWait::OlderNodes, older);
        }
        if floor < FLEET && operator != Some(true) {
            return wait(FleetWait::Untracked, Vec::new());
        }
        None
    }

    /// Inside the transaction of the write that needs it: the floor is at
    /// least `level`, or rises to it with that write, or the write is refused.
    /// `operator`: `fleet finalize`, and whether it vouches for the processes
    /// that are not recorded. Returns the floor.
    pub(super) async fn require_level_tx(
        &self,
        tx: &mut Transaction<'static, Any>,
        level: i64,
        operator: Option<(&Principal, bool)>,
        now: Millis,
    ) -> StoreResult<i64> {
        // Never past this process, nor to a number the store does not have.
        if level > self.node.level {
            return Err(StoreError::NotFound);
        }
        // Risen already: no lock (it never goes down).
        let floor = floor_on(&mut **tx).await?;
        if floor >= level {
            return Ok(floor);
        }
        self.fleet_lock(tx, false).await?;
        let floor = floor_on(&mut **tx).await?;
        let nodes = self.nodes_on(&mut **tx, now).await?;
        if let Some(w) = self.waits(level, floor, &nodes, operator.map(|(_, all)| all)) {
            return Err(StoreError::FleetNotFinalized(w));
        }
        if floor >= level {
            return Ok(floor);
        }
        set_floor(tx, level).await?;
        let system = Principal::system();
        let (by, cause) = match (operator, self.backend) {
            (Some((p, _)), _) => (p, "operator"),
            (None, Backend::Sqlite) => (&system, "single_node"),
            (None, Backend::Postgres) => (&system, "all_nodes"),
        };
        let mut ob = Outbox::new();
        ob.event(NewEvent::new(
            registry_types::event::FLEET_LEVEL_RAISED,
            by,
            registry_types::event::subject::FLEET,
            "installation",
            serde_json::json!({
                "from": floor,
                "to": level,
                "cause": cause,
                "instance": self.node.opening.instance,
            }),
        ));
        write_outbox(self, tx, &ob, now).await?;
        Ok(level)
    }
}

impl FleetRepo for SqlStore {
    async fn fleet(&self) -> StoreResult<Fleet> {
        let floor = floor_on(&self.readers).await?;
        Ok(Fleet {
            floor,
            id: self.node.id,
            level: self.node.level,
            tracked: floor >= FLEET,
            nodes: self.nodes_on(&self.readers, 0).await?,
        })
    }

    async fn heartbeat(&self, now: Millis) -> StoreResult<i64> {
        self.beat(now).await
    }

    async fn leave(&self) -> StoreResult<()> {
        sqlx::query("DELETE FROM nodes WHERE id = $1")
            .bind(self.node.id.to_string())
            .execute(&self.writer)
            .await
            .map_err(map_error)?;
        Ok(())
    }

    async fn level_waits(&self, level: i64, now: Millis) -> StoreResult<Option<NotFinalized>> {
        let floor = floor_on(&self.readers).await?;
        let nodes = self.nodes_on(&self.readers, now).await?;
        Ok(self.waits(level, floor, &nodes, None))
    }

    async fn require_level(&self, level: i64, now: Millis) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        self.require_level_tx(&mut tx, level, None, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn finalize_fleet(
        &self,
        to: i64,
        all_nodes_upgraded: bool,
        by: &Principal,
        now: Millis,
    ) -> StoreResult<i64> {
        let mut tx = self.begin_write().await?;
        let floor = self
            .require_level_tx(&mut tx, to, Some((by, all_nodes_upgraded)), now)
            .await?;
        tx.commit().await.map_err(map_error)?;
        Ok(floor)
    }
}

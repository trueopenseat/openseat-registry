//! This node and the fleet floor (E06 story 6.7, ruling F535): it says that
//! it lives, looks at the floor, and stops answering when it has not looked
//! for too long or finds the floor raised past it.

use openseat_telemetry::Metrics;
use registry_store::level::FEATURES;
use registry_store::{Backend, Fleet, FleetRepo, NODE_FRESH_MS, NotFinalized, SqlStore};
use registry_types::time::{SharedClock, rfc3339};
use registry_types::{Error, Millis, RegistryCode, Result};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// How often a node looks at the floor.
const EVERY: Duration = Duration::from_secs(10);

/// How long one look may take: it waits for a connection behind the node's
/// own load, and must fail well before the next one is due to matter.
const LOOK: Duration = Duration::from_secs(8);

/// When the last look began, by both clocks. The monotonic one stands still
/// while a machine sleeps, the wall clock may be set back: the older counts.
#[derive(Clone, Copy)]
struct Look {
    at: Instant,
    wall: Millis,
}

pub struct FleetGuard {
    store: SqlStore,
    clock: SharedClock,
    metrics: Metrics,
    level: i64,
    last: Mutex<Look>,
    /// One look at a time, however many requests wait for it.
    looking: tokio::sync::Mutex<()>,
    /// The floor that ended this node.
    fenced: watch::Sender<Option<i64>>,
}

impl FleetGuard {
    /// The guard of a store just opened (opening it looked at the floor).
    pub fn new(store: SqlStore, clock: SharedClock, metrics: Metrics, opened: Instant) -> Self {
        let wall = clock.now();
        Self {
            level: store.node_level(),
            store,
            clock,
            metrics,
            last: Mutex::new(Look { at: opened, wall }),
            looking: tokio::sync::Mutex::new(()),
            fenced: watch::Sender::new(None),
        }
    }

    /// A SQLite store has one process, proved by its lock file: nobody else
    /// raises its floor, and a laptop that slept goes on.
    fn alone(&self) -> bool {
        self.store.backend() == Backend::Sqlite
    }

    fn fresh(&self) -> bool {
        let last = *self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let wall = self.clock.now().saturating_sub(last.wall);
        let run = i64::try_from(last.at.elapsed().as_millis()).unwrap_or(i64::MAX);
        wall.max(run) < NODE_FRESH_MS
    }

    /// Says that this node lives and looks at the floor.
    async fn look(&self) -> Result<()> {
        // From before the question: the others count from its answer.
        let began = Look {
            at: Instant::now(),
            wall: self.clock.now(),
        };
        let floor = tokio::time::timeout(LOOK, self.store.heartbeat(began.wall))
            .await
            .map_err(|_| {
                Error::new(
                    RegistryCode::StoreUnavailable,
                    "the store did not answer in time",
                )
            })??;
        if floor > self.level {
            if self.fenced.send_replace(Some(floor)).is_none() {
                tracing::error!(
                    floor,
                    level = self.level,
                    event = "fleet.fenced",
                    "a newer release has raised the fleet floor past this node: it stops"
                );
            }
            return Err(self.too_old(floor));
        }
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = began;
        Ok(())
    }

    fn too_old(&self, floor: i64) -> Error {
        registry_store::StoreError::SchemaTooNew {
            db: floor,
            binary: self.level,
        }
        .into()
    }

    /// Whether this node may answer a request now. One whose last look is
    /// too old looks again first.
    pub async fn admit(&self) -> Result<()> {
        if let Some(floor) = *self.fenced.borrow() {
            return Err(self.too_old(floor));
        }
        if self.alone() || self.fresh() {
            return Ok(());
        }
        let _one = self.looking.lock().await;
        if self.fresh() {
            return Ok(());
        }
        match self.look().await {
            Ok(()) => Ok(()),
            Err(e) if e.code == RegistryCode::StoreSchemaTooNew => Err(e),
            Err(e) => {
                tracing::warn!(code = %e.code, error = %e.message, event = "fleet.stale", "the fleet floor cannot be read: this node answers nothing until it can");
                Err(Error::new(
                    RegistryCode::FleetNodeStale,
                    "this node cannot tell whether a newer release has replaced it; retry shortly",
                ))
            }
        }
    }

    /// `ok`, `stale` or `fenced`, for `/readyz`.
    pub fn word(&self) -> &'static str {
        if self.fenced.borrow().is_some() {
            "fenced"
        } else if self.alone() || self.fresh() {
            "ok"
        } else {
            "stale"
        }
    }

    /// Resolves once this node is fenced, with why it stops.
    pub async fn ended(&self) -> Error {
        let mut rx = self.fenced.subscribe();
        // The sender lives as long as `self`.
        let floor = rx.wait_for(Option::is_some).await.ok().and_then(|f| *f);
        self.too_old(floor.unwrap_or(0))
    }

    /// Looks every [`EVERY`] until `stop` or the end of this node. A SQLite
    /// store's node has nobody to tell.
    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        loop {
            if let Ok(f) = self.store.fleet().await {
                let waiting = self
                    .features(f.floor)
                    .await
                    .map_or(0, |w| w.iter().filter(|(_, wait)| wait.is_some()).count());
                self.metrics.fleet(f.floor, f.level, waiting);
            }
            tokio::select! {
                _ = stop.wait_for(|s| *s) => return,
                () = tokio::time::sleep(EVERY) => {}
            }
            if self.alone() {
                continue;
            }
            let _one = self.looking.lock().await;
            match self.look().await {
                Ok(()) => {}
                Err(e) if e.code == RegistryCode::StoreSchemaTooNew => return,
                Err(e) => {
                    tracing::warn!(code = %e.code, error = %e.message, "looking at the fleet floor failed");
                }
            }
        }
    }

    /// Every gated feature, with what it waits for: nothing at or above its
    /// level, and nothing when its first use would raise the floor.
    async fn features(
        &self,
        floor: i64,
    ) -> Result<Vec<(registry_store::level::Feature, Option<NotFinalized>)>> {
        let mut out = Vec::new();
        for f in FEATURES {
            let wait = if floor >= f.level {
                None
            } else {
                self.store.level_waits(f.level, self.clock.now()).await?
            };
            out.push((*f, wait));
        }
        Ok(out)
    }

    /// `GET /api/v1/fleet`.
    pub async fn status(&self) -> Result<Value> {
        let f = self.store.fleet().await?;
        let features = self.features(f.floor).await?;
        let list: Vec<Value> = features
            .iter()
            .map(|(x, wait)| {
                json!({
                    "name": x.name,
                    "level": x.level,
                    "active": f.floor >= x.level,
                    "waits_for": wait.as_ref().map(|w| json!({
                        "why": w.why.as_str(), "blocked_by": w.blocked_by,
                    })),
                })
            })
            .collect();
        let nodes: Vec<Value> = f
            .nodes
            .iter()
            .map(|n| {
                json!({
                    "id": n.id.to_string(),
                    "instance": n.instance,
                    "roles": n.roles.split(',').filter(|r| !r.is_empty()).collect::<Vec<_>>(),
                    "level": n.level,
                    "started_at": rfc3339(n.started_at),
                    "last_seen_at": rfc3339(n.seen_at),
                    "live": n.live,
                    "this_node": n.id == f.id,
                })
            })
            .collect();
        Ok(json!({
            "floor": f.floor,
            "level": f.level,
            "tracked": f.tracked,
            "nodes": nodes,
            "features": list,
            "next": next(&f, features.iter().filter_map(|(_, w)| w.as_ref())),
        }))
    }
}

/// The operator's next step, in one sentence.
fn next<'a>(f: &Fleet, mut waits: impl Iterator<Item = &'a NotFinalized>) -> String {
    use registry_store::FleetWait;
    let Some(w) = waits.next() else {
        return if f.floor >= f.level {
            "Nothing to do: every feature is on.".to_owned()
        } else {
            "Nothing to do: the floor rises at the first use of a feature that needs it.".to_owned()
        };
    };
    match w.why {
        FleetWait::OlderNodes => format!(
            "Upgrade or stop {}; a stopped node counts for 90 seconds more.",
            w.blocked_by.join(", ")
        ),
        FleetWait::Manual => {
            "Run `openseat-registry fleet finalize` once no rollback is wanted.".to_owned()
        }
        FleetWait::Untracked => "Stop (do not pause) every node older than this release, then run `openseat-registry fleet finalize --all-nodes-upgraded`.".to_owned(),
    }
}

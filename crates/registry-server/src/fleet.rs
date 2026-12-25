//! This node and the fleet floor (E06 story 6.7, ruling F535): it says that
//! it lives, looks at the floor, and stops answering when it has not looked
//! for too long or finds the floor raised past it.

use openseat_telemetry::Metrics;
use registry_store::level::FEATURES;
use registry_store::{
    Backend, Fleet, FleetRepo, NODE_FRESH_MS, NotFinalized, SqlStore, StoreError, StoreResult,
};
use registry_types::time::{SharedClock, rfc3339};
use registry_types::{Error, Millis, Result};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, watch};

/// How often a node looks at the floor.
const EVERY: Duration = Duration::from_secs(10);

/// How soon it looks again after a look that failed.
const RETRY: Duration = Duration::from_secs(3);

/// How long a look may take to record this node, and then, if that failed,
/// to read the floor: it waits for a connection behind the node's own load.
/// Both, and the time to the next look, stay below `NODE_FRESH_MS`.
const RECORD: Duration = Duration::from_secs(4);
const READ: Duration = Duration::from_secs(4);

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
    last: Mutex<Look>,
    /// One look at a time, however many requests wait for it.
    looking: tokio::sync::Mutex<()>,
    /// The last look failed: until [`FleetGuard::run`] has seen the floor
    /// again, who asks is answered at once.
    failing: AtomicBool,
    failed: Notify,
    /// The floor that ended this node.
    fenced: watch::Sender<Option<i64>>,
}

impl FleetGuard {
    /// The guard of a store just opened (opening it looked at the floor).
    /// From now on the store writes only what [`Self::admit`] lets in: the
    /// scheduler, its jobs and the end of a long request ask as a new one.
    pub fn new(
        store: SqlStore,
        clock: SharedClock,
        metrics: Metrics,
        opened: Instant,
    ) -> Arc<Self> {
        let wall = clock.now();
        let guard = Arc::new(Self {
            store,
            clock,
            metrics,
            last: Mutex::new(Look { at: opened, wall }),
            looking: tokio::sync::Mutex::new(()),
            failing: AtomicBool::new(false),
            failed: Notify::new(),
            fenced: watch::Sender::new(None),
        });
        let gate = Arc::downgrade(&guard);
        guard.store.set_write_gate(Arc::new(move || {
            let guard = gate.upgrade();
            Box::pin(async move {
                match guard {
                    Some(g) => g.admit().await,
                    None => Ok(()),
                }
            })
        }));
        guard
    }

    fn level(&self) -> i64 {
        self.store.node_level()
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

    /// Says that this node lives and looks at the floor; if it cannot say so,
    /// it reads the floor, and goes on while nobody can raise it.
    async fn look(&self) -> StoreResult<()> {
        // From before the question: the others count from its answer.
        let began = Look {
            at: Instant::now(),
            wall: self.clock.now(),
        };
        let recorded = within(RECORD, self.store.heartbeat(began.wall)).await;
        let floor = match recorded {
            Ok(floor) => floor,
            Err(why) => {
                let read = within(READ, self.store.read_floor()).await?;
                if read.floor <= self.level() && !read.holds {
                    return Err(why);
                }
                tracing::warn!(error = %why, event = "fleet.unrecorded", "this node cannot record itself in the database; it reads the fleet floor and goes on while no newer release can raise it");
                read.floor
            }
        };
        if floor > self.level() {
            if self.fenced.send_replace(Some(floor)).is_none() {
                tracing::error!(
                    floor,
                    level = self.level(),
                    event = "fleet.fenced",
                    "a newer release has raised the fleet floor past this node: it stops"
                );
            }
            return Err(self.too_old(floor));
        }
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = began;
        Ok(())
    }

    /// A look for whoever asks, unless one that ended meanwhile has told.
    async fn look_once(&self) -> StoreResult<()> {
        let one = self.looking.lock().await;
        if let Some(told) = self.told() {
            return told;
        }
        if self.failing.load(Ordering::SeqCst) {
            return Err(StoreError::NodeStale);
        }
        self.look_noted(one).await
    }

    /// The look of [`Self::run`].
    async fn look_now(&self) -> StoreResult<()> {
        let one = self.looking.lock().await;
        self.look_noted(one).await
    }

    /// [`Self::look`], and what the next who ask are told.
    async fn look_noted(&self, _one: tokio::sync::MutexGuard<'_, ()>) -> StoreResult<()> {
        match self.look().await {
            Err(e @ StoreError::SchemaTooNew { .. }) => Err(e),
            Err(e) => {
                // Its last look may still hold: only `told` says.
                tracing::warn!(error = %e, event = "fleet.stale", "looking at the fleet floor failed: from 30 seconds after the last look this node answers nothing until one succeeds");
                self.failing.store(true, Ordering::SeqCst);
                self.failed.notify_one();
                Err(StoreError::NodeStale)
            }
            Ok(()) => {
                self.failing.store(false, Ordering::SeqCst);
                Ok(())
            }
        }
    }

    fn too_old(&self, floor: i64) -> StoreError {
        StoreError::SchemaTooNew {
            db: floor,
            binary: self.level(),
        }
    }

    /// What is known without a look.
    fn told(&self) -> Option<StoreResult<()>> {
        if let Some(floor) = *self.fenced.borrow() {
            return Some(Err(self.too_old(floor)));
        }
        (self.alone() || self.fresh()).then_some(Ok(()))
    }

    /// Whether this node may answer a request, or write, now. One whose last
    /// look is too old looks again first: one look for all who ask, and they
    /// share its failure.
    pub async fn admit(self: &Arc<Self>) -> StoreResult<()> {
        if let Some(told) = self.told() {
            return told;
        }
        if self.failing.load(Ordering::SeqCst) {
            return Err(StoreError::NodeStale);
        }
        // On a task of its own: a client that gives up does not stop it.
        let guard = self.clone();
        tokio::spawn(async move { guard.look_once().await })
            .await
            .unwrap_or(Err(StoreError::NodeStale))
    }

    /// Resolves once this node is fenced, with why it stops.
    pub async fn ended(&self) -> Error {
        let mut rx = self.fenced.subscribe();
        // The sender lives as long as `self`.
        let floor = rx.wait_for(Option::is_some).await.ok().and_then(|f| *f);
        self.too_old(floor.unwrap_or(0)).into()
    }

    /// Looks every [`EVERY`] until `stop` or the end of this node. A SQLite
    /// store's node has nobody to tell.
    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        self.measure().await;
        loop {
            let pause = if self.failing.load(Ordering::SeqCst) {
                RETRY
            } else {
                EVERY
            };
            tokio::select! {
                _ = stop.wait_for(|s| *s) => return,
                () = self.failed.notified() => continue,
                () = tokio::time::sleep(pause) => {}
            }
            let looked = if self.alone() {
                Ok(())
            } else {
                self.look_now().await
            };
            match looked {
                Ok(()) => self.measure().await,
                Err(StoreError::SchemaTooNew { .. }) => return,
                Err(_) => {}
            }
        }
    }

    /// The floor and what waits for it, as metrics; never long.
    async fn measure(&self) {
        let ask = async {
            let f = self.store.fleet().await.ok()?;
            let features = self.features(f.floor).await.ok()?;
            let waiting = features.iter().filter(|(_, wait)| wait.is_some()).count();
            self.metrics.fleet(f.floor, f.level, waiting);
            Some(())
        };
        let _ = tokio::time::timeout(READ, ask).await;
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
        let wait = if f.floor < f.level {
            self.store.level_waits(f.level, self.clock.now()).await?
        } else {
            None
        };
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
            "next": next(&f, wait.as_ref()),
        }))
    }
}

/// `what`, given up after `limit`.
async fn within<T>(limit: Duration, what: impl Future<Output = StoreResult<T>>) -> StoreResult<T> {
    tokio::time::timeout(limit, what).await.unwrap_or_else(|_| {
        Err(StoreError::Unavailable(
            "the database did not answer in time".to_owned(),
        ))
    })
}

/// The operator's next step, in one sentence.
/// `wait`: what keeps the floor from rising to this node's level.
fn next(f: &Fleet, wait: Option<&NotFinalized>) -> String {
    use registry_store::FleetWait;
    let Some(w) = wait else {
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
        FleetWait::Settling => "Nothing to do: the floor can rise once this node has watched the fleet for 90 seconds without a gap.".to_owned(),
        FleetWait::Manual => {
            "Run `openseat-registry fleet finalize` once no rollback is wanted.".to_owned()
        }
        FleetWait::Untracked => "Stop (do not pause) every node older than this release, then run `openseat-registry fleet finalize --all-nodes-upgraded`.".to_owned(),
    }
}

//! One at a time across the fleet (E09 story 3): work that several requests
//! and nodes would each do whole, when one of them doing it serves all. A
//! turn is a store lease renewed while it is held; the others wait for it
//! and then find the work done. A turn whose holder died ends with its
//! lease, and the next in line takes the work up where it was left.
//!
//! It saves work and keeps nothing correct: a holder stalled past its lease
//! works beside its successor, and a node of an earlier build takes no turn.

use registry_store::{Store, StoreResult};
use registry_types::Millis;
use registry_types::id::RowId;
use registry_types::time::SharedClock;
use std::time::Duration;

/// How long after its holder died a turn can be taken.
const TTL: Millis = 15_000;
const RENEW: Duration = Duration::from_secs(5);
/// How often one waiting asks.
const ASK: Duration = Duration::from_millis(100);

pub(crate) struct Turn<S: Store + Send + Sync> {
    store: S,
    clock: SharedClock,
    name: String,
    /// Empty once released.
    holder: String,
    renew: tokio::task::JoinHandle<()>,
}

impl<S: Store + Send + Sync> Turn<S> {
    /// Waits for the turn `name`.
    pub(crate) async fn take(store: &S, clock: &SharedClock, name: String) -> StoreResult<Self> {
        let holder = RowId::new().to_string();
        while store
            .acquire_lease(&name, &holder, TTL, clock.now())
            .await?
            .is_none()
        {
            tokio::time::sleep(ASK).await;
        }
        let renew = {
            let (store, clock, name, holder) =
                (store.clone(), clock.clone(), name.clone(), holder.clone());
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(RENEW).await;
                    if let Err(e) = store.acquire_lease(&name, &holder, TTL, clock.now()).await {
                        tracing::warn!(lease = %name, error = %e, "renewing a turn failed");
                    }
                }
            })
        };
        Ok(Self {
            store: store.clone(),
            clock: clock.clone(),
            name,
            holder,
            renew,
        })
    }

    /// Ends the turn; it would end by itself, a lease's time later.
    pub(crate) async fn end(mut self) {
        self.renew.abort();
        let holder = std::mem::take(&mut self.holder);
        if let Err(e) = self
            .store
            .release_lease(&self.name, &holder, self.clock.now())
            .await
        {
            tracing::warn!(lease = %self.name, error = %e, "ending a turn failed; its lease expires");
        }
    }
}

impl<S: Store + Send + Sync> Drop for Turn<S> {
    /// Work dropped before its end (a job that lost its lease) ends its
    /// turn too.
    fn drop(&mut self) {
        self.renew.abort();
        if self.holder.is_empty() {
            return;
        }
        let (store, clock) = (self.store.clone(), self.clock.clone());
        let (name, holder) = (
            std::mem::take(&mut self.name),
            std::mem::take(&mut self.holder),
        );
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = store.release_lease(&name, &holder, clock.now()).await;
            });
        }
    }
}

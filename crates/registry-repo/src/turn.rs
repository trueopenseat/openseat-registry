//! One at a time across the fleet (E09 story 3): work that several requests
//! and nodes would each do whole, when one of them doing it serves all. A
//! turn is a store lease renewed while it is held; the others wait for it
//! and then find the work done. A turn whose holder died ends with its
//! lease, and the next in line takes the work up where it was left.
//!
//! It saves work and keeps nothing correct by itself: a holder stalled past
//! its lease works beside its successor until it asks ([`Turn::still_held`]),
//! and a node of an earlier build takes no turn.

use registry_store::{Store, StoreResult};
use registry_types::Millis;
use registry_types::id::RowId;
use registry_types::time::SharedClock;
use registry_types::{Error, RegistryCode, Result};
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
    /// The lease's number: it rises when the lease changes hands.
    fencing: i64,
    renew: tokio::task::JoinHandle<()>,
}

impl<S: Store + Send + Sync> Turn<S> {
    /// Waits for the turn `name`.
    pub(crate) async fn take(store: &S, clock: &SharedClock, name: String) -> StoreResult<Self> {
        let holder = RowId::new().to_string();
        let fencing = loop {
            let lease = store
                .acquire_lease(&name, &holder, TTL, clock.now())
                .await?;
            if let Some(lease) = lease {
                break lease.fencing;
            }
            tokio::time::sleep(ASK).await;
        };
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
            fencing,
            renew,
        })
    }

    /// An error when the turn was not held all the time since it was taken:
    /// its lease ran out while this process was stalled, and another may
    /// have done the work since, even if the lease is free again. For work
    /// that must not be done from what was read before. It says nothing of
    /// the time after it.
    pub(crate) async fn still_held(&self) -> Result<()> {
        let lease = self
            .store
            .acquire_lease(&self.name, &self.holder, TTL, self.clock.now())
            .await?;
        if lease.is_some_and(|l| l.fencing == self.fencing) {
            return Ok(());
        }
        tracing::warn!(lease = %self.name, "a turn was lost; its work ends here");
        Err(Error::new(
            RegistryCode::ProxyFirstFetchPending,
            "another node took the first sync over",
        ))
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

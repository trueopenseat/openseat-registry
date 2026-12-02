//! The scheduler role (spine AD-1, AD-20): every eligible process competes
//! for the `scheduler` lease; the holder runs the reaper tick and the
//! in-process internal workers. A single process trivially wins.

use crate::app::AppState;
use registry_jobs::InternalHandler;
use registry_repo::Repos;
use registry_store::{Job, LeaseRepo, Outbox, SqlStore};
use registry_types::Result;
use registry_types::event::kind;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::watch;

pub const LEASE: &str = "scheduler";

struct RenderHandler(Repos<SqlStore>);

impl InternalHandler for RenderHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.render(job))
    }
}

/// `proxy.fetch`: upstream → staging → validation → scans (AD-38).
struct FetchHandler(Repos<SqlStore>);

impl InternalHandler for FetchHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.fetch(job))
    }
}

/// `proxy.seed`: lists a background seed's packages, one job each.
struct SeedPlanHandler(Repos<SqlStore>);

impl InternalHandler for SeedPlanHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.plan_seed(job))
    }
}

/// `proxy.seed_package`: one package of a seed, read and queued.
struct SeedPackageHandler(Repos<SqlStore>);

impl InternalHandler for SeedPackageHandler {
    fn handle<'a>(
        &'a self,
        job: &'a Job,
    ) -> Pin<Box<dyn Future<Output = Result<Outbox>> + Send + 'a>> {
        Box::pin(self.0.seed_package(job))
    }
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Runs the election and, while this process holds the lease, the
/// scheduler's work. Returns when `stop` turns true.
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let cfg = state.config.scheduler.clone();
    let mut renew = tokio::time::interval(cfg.renew_every.0);
    let mut tick = tokio::time::interval(cfg.tick.0);
    let mut workers: Option<(watch::Sender<bool>, Vec<tokio::task::JoinHandle<()>>)> = None;
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            _ = renew.tick() => {
                let held = state
                    .store
                    .acquire_lease(LEASE, &state.instance, ms(cfg.lease_ttl.0), state.clock.now())
                    .await;
                match held {
                    Ok(Some(lease)) => {
                        state.scheduler_fencing.store(lease.fencing, Ordering::SeqCst);
                        if workers.is_none() {
                            tracing::info!(instance = %state.instance, fencing = lease.fencing, "scheduler active");
                            workers = Some(start_workers(&state, cfg.workers));
                        }
                        state.scheduler_active.store(true, Ordering::SeqCst);
                    }
                    Ok(None) | Err(_) => {
                        if let Some((tx, handles)) = workers.take() {
                            tracing::warn!(instance = %state.instance, "scheduler lease lost; stopping its work");
                            let _ = tx.send(true);
                            for h in handles {
                                let _ = h.await;
                            }
                        }
                        state.scheduler_active.store(false, Ordering::SeqCst);
                    }
                }
            }
            _ = tick.tick() => {
                if state.scheduler_active.load(Ordering::SeqCst) {
                    match state.jobs.reap().await {
                        Ok(reaped) => {
                            for j in &reaped {
                                crate::lease::after_dead(state.lifecycle(), j).await;
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "reaping expired leases failed"),
                    }
                    state.jobs.record_queue_depths().await;
                    close_days(&state).await;
                    evict_view_cache(&state, cfg.view_cache_idle.0).await;
                }
            }
        }
    }
    if let Some((tx, handles)) = workers.take() {
        let _ = tx.send(true);
        for h in handles {
            let _ = h.await;
        }
    }
    let _ = state
        .store
        .release_lease(LEASE, &state.instance, state.clock.now())
        .await;
    state.scheduler_active.store(false, Ordering::SeqCst);
}

/// Closes the UTC days that ended since the last close (AD-17, AD-39):
/// on the first tick after midnight, or after a stop across several, each
/// day once, under this process's fencing number (AD-40).
async fn close_days(state: &AppState) {
    let fencing = state.scheduler_fencing.load(Ordering::SeqCst);
    match registry_lifecycle::snapshot::close_due_days(
        &state.store,
        state.clock.now(),
        LEASE,
        fencing,
    )
    .await
    {
        Ok(days) => {
            for d in days {
                tracing::info!(date = %d.date, last_seq = d.last_seq, "snapshot day closed");
            }
        }
        Err(e) => {
            tracing::warn!(code = %e.code, error = %e.message, "closing snapshot days failed")
        }
    }
}

/// Live virtual view docs unused for `idle` are evicted, a bounded batch
/// per tick (story 1.3 review F5); dated docs stay, and blobs are left to
/// blob garbage collection.
async fn evict_view_cache(state: &AppState, idle: Duration) {
    match state.repos.evict_view_docs(idle, 500).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(evicted = n, "unused view cache docs evicted"),
        Err(e) => {
            tracing::warn!(code = %e.code, error = %e.message, "evicting view cache docs failed")
        }
    }
}

fn start_workers(
    state: &Arc<AppState>,
    n: u32,
) -> (watch::Sender<bool>, Vec<tokio::task::JoinHandle<()>>) {
    let (tx, rx) = watch::channel(false);
    let render: Arc<dyn InternalHandler> = Arc::new(RenderHandler(state.repos.clone()));
    let fetch: Arc<dyn InternalHandler> = Arc::new(FetchHandler(state.repos.clone()));
    let seed: Arc<dyn InternalHandler> = Arc::new(SeedPlanHandler(state.repos.clone()));
    let seed_package: Arc<dyn InternalHandler> = Arc::new(SeedPackageHandler(state.repos.clone()));
    let mut handles = Vec::new();
    for (k, name, handler) in [
        (kind::INDEX_RENDER, "render", render),
        (kind::PROXY_FETCH, "fetch", fetch),
        (kind::PROXY_SEED, "seed", seed),
        (kind::PROXY_SEED_PACKAGE, "seed-package", seed_package),
    ] {
        for i in 0..n.max(1) {
            let jobs = state.jobs.clone();
            let handler = handler.clone();
            let rx = rx.clone();
            let holder = format!("{}/{name}-{i}", state.instance);
            handles.push(tokio::spawn(async move {
                jobs.run_internal(k, &holder, handler, rx).await;
            }));
        }
    }
    (tx, handles)
}

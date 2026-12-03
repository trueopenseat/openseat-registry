//! The extension pool (AD-36 amended; ADR-003 ruling 14): scripted
//! repository types run on a fixed set of dedicated threads, never on the
//! async runtime's workers and never on its unbounded blocking pool. A
//! call can block for its wall limit (2 s `validate`, 5 s `render_root`)
//! and hold up to its heap limit, so the number of calls at once is
//! bounded; when every thread is busy a call is refused at once with
//! `request.busy` rather than queued behind the others.

use crate::types::TypeError;
use registry_types::RegistryCode;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use tokio::sync::Semaphore;

/// Threads when the configuration names none.
pub const DEFAULT_THREADS: usize = 4;

type Job = Box<dyn FnOnce() + Send>;

/// A fixed pool of threads for scripted-type calls. Clones share it; its
/// threads end when the last clone is dropped.
#[derive(Clone)]
pub struct ExtPool {
    tx: mpsc::Sender<Job>,
    permits: Arc<Semaphore>,
    threads: usize,
}

impl ExtPool {
    /// A pool of `threads` threads (at least one). A job that panics
    /// ends its call with an error and leaves its thread serving; the
    /// pool counts only the threads that started.
    pub fn new(threads: usize) -> Self {
        let threads = threads.max(1);
        let (tx, rx) = mpsc::channel::<Job>();
        let rx = Arc::new(Mutex::new(rx));
        let mut started = 0;
        for i in 0..threads {
            let rx = Arc::clone(&rx);
            let spawned = std::thread::Builder::new()
                .name(format!("openseat-ext-{i}"))
                .spawn(move || {
                    loop {
                        let job = {
                            let rx = rx.lock().unwrap_or_else(|p| p.into_inner());
                            rx.recv()
                        };
                        match job {
                            // A panic drops the job's result sender, so its
                            // caller gets an error; the thread lives on.
                            Ok(job) => {
                                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                            }
                            // Every sender is gone: the pool was dropped.
                            Err(_) => return,
                        }
                    }
                });
            match spawned {
                Ok(_) => started += 1,
                Err(e) => {
                    tracing::error!(error = %e, "could not start an extension pool thread")
                }
            }
        }
        // As many calls at once as threads that run them: with none, every
        // call is refused busy rather than queued for no one.
        Self {
            tx,
            permits: Arc::new(Semaphore::new(started)),
            threads: started,
        }
    }

    pub fn threads(&self) -> usize {
        self.threads
    }

    /// Calls running now.
    pub fn busy(&self) -> usize {
        self.threads
            .saturating_sub(self.permits.available_permits())
    }

    /// Runs `f` on a pool thread and waits for it without blocking the
    /// runtime; `request.busy` at once when every thread is in use.
    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> Result<T, TypeError> + Send + 'static,
    ) -> Result<T, TypeError> {
        let permit = self.permits.clone().try_acquire_owned().map_err(|_| {
            TypeError::fault(
                RegistryCode::RequestBusy,
                format!(
                    "all {} extension threads are busy; retry shortly",
                    self.threads
                ),
            )
        })?;
        self.run_with(permit, f).await
    }

    /// As [`ExtPool::run`], but waits up to `wait` for a thread to come
    /// free before refusing with `request.busy`: for work that is queued
    /// rather than requested (a policy re-evaluation of many decisions,
    /// E04 story 4.4).
    pub async fn run_waiting<T: Send + 'static>(
        &self,
        wait: std::time::Duration,
        f: impl FnOnce() -> Result<T, TypeError> + Send + 'static,
    ) -> Result<T, TypeError> {
        let busy = || {
            TypeError::fault(
                RegistryCode::RequestBusy,
                format!(
                    "all {} extension threads stayed busy for {} ms",
                    self.threads,
                    wait.as_millis()
                ),
            )
        };
        // No thread started: nothing will ever free a place, so waiting
        // only delays the refusal.
        if self.threads == 0 {
            return Err(busy());
        }
        let permit = tokio::time::timeout(wait, self.permits.clone().acquire_owned())
            .await
            .map_err(|_| busy())?
            .map_err(|_| busy())?;
        self.run_with(permit, f).await
    }

    async fn run_with<T: Send + 'static>(
        &self,
        permit: tokio::sync::OwnedSemaphorePermit,
        f: impl FnOnce() -> Result<T, TypeError> + Send + 'static,
    ) -> Result<T, TypeError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let job: Job = Box::new(move || {
            let out = f();
            drop(permit);
            let _ = tx.send(out);
        });
        self.tx.send(job).map_err(|_| {
            TypeError::fault(RegistryCode::RequestBusy, "the extension pool is stopped")
        })?;
        rx.await.unwrap_or_else(|_| {
            Err(TypeError::fault(
                RegistryCode::ExtScriptError,
                "the extension call ended without a result",
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(flavor = "current_thread")]
    async fn calls_run_off_the_runtime_and_a_full_pool_refuses() {
        let pool = ExtPool::new(1);
        let here = std::thread::current().id();
        let there = pool.run(|| Ok(std::thread::current().id())).await.unwrap();
        assert_ne!(here, there, "the call ran on a pool thread");

        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let slow = {
            let pool = pool.clone();
            tokio::spawn(async move {
                pool.run(move || {
                    let _ = go_rx.recv_timeout(Duration::from_secs(10));
                    Ok(1)
                })
                .await
            })
        };
        while pool.busy() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let e = pool.run(|| Ok(2)).await.unwrap_err();
        assert_eq!(e.fault, Some(RegistryCode::RequestBusy));
        go_tx.send(()).unwrap();
        assert_eq!(slow.await.unwrap().unwrap(), 1);
        assert_eq!(pool.run(|| Ok(3)).await.unwrap(), 3);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_panicking_call_fails_and_the_thread_serves_on() {
        let pool = ExtPool::new(1);
        for _ in 0..3 {
            let e = pool
                .run(|| -> Result<u8, TypeError> { panic!("a bug in type glue") })
                .await
                .unwrap_err();
            assert_eq!(e.fault, Some(RegistryCode::ExtScriptError));
        }
        let ok = tokio::time::timeout(Duration::from_secs(5), pool.run(|| Ok(7))).await;
        assert_eq!(ok.expect("the pool still runs calls").unwrap(), 7);
    }

    /// `run_waiting` (story 4.4 review G6): waits for a place within its
    /// bound, refuses busy after it, and releases its place either way.
    #[tokio::test(flavor = "current_thread")]
    async fn a_waiting_call_runs_once_a_place_frees_and_refuses_after_its_wait() {
        let pool = ExtPool::new(1);
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let slow = {
            let pool = pool.clone();
            tokio::spawn(async move {
                pool.run(move || {
                    let _ = go_rx.recv_timeout(Duration::from_secs(10));
                    Ok(1)
                })
                .await
            })
        };
        while pool.busy() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // Full for longer than the wait: busy.
        let e = pool
            .run_waiting(Duration::from_millis(50), || Ok(2))
            .await
            .unwrap_err();
        assert_eq!(e.fault, Some(RegistryCode::RequestBusy));
        // A place frees within the wait: the call runs.
        let waiting = {
            let pool = pool.clone();
            tokio::spawn(async move { pool.run_waiting(Duration::from_secs(10), || Ok(3)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        go_tx.send(()).unwrap();
        assert_eq!(slow.await.unwrap().unwrap(), 1);
        assert_eq!(waiting.await.unwrap().unwrap(), 3);
        assert_eq!(pool.busy(), 0, "every place was released");
        assert_eq!(pool.run(|| Ok(4)).await.unwrap(), 4);
    }

    /// With no thread started, a waiting call is refused at once rather
    /// than after its whole wait (story 4.4 review B18).
    #[tokio::test(flavor = "current_thread")]
    async fn a_pool_without_threads_refuses_a_waiting_call_at_once() {
        // As `new` leaves it when no thread could be spawned.
        let (tx, _rx) = mpsc::channel::<Job>();
        let pool = ExtPool {
            tx,
            permits: Arc::new(Semaphore::new(0)),
            threads: 0,
        };
        let started = std::time::Instant::now();
        let e = pool
            .run_waiting(Duration::from_secs(5), || Ok(1))
            .await
            .unwrap_err();
        assert_eq!(e.fault, Some(RegistryCode::RequestBusy));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
    }
}

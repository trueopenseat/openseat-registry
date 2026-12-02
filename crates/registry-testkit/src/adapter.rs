//! The embedded `none`-class stub scanner adapter. It reads no bytes and
//! has no egress: its verdict comes from the artifact's facts
//! (`STUB.toml` `verdict`, `scan_delay_ms`), so tests steer it.

use registry_worker_kit::{JobOutcome, JobResult, LeaseClient, LeaseRequest, LeasedJob};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// How waiting out a scan ended.
enum Waited {
    Done,
    Cancelled,
    Stopped,
}

pub struct StubAdapter {
    client: Arc<dyn LeaseClient>,
    name: String,
    version: String,
    worker: String,
}

impl StubAdapter {
    pub fn new(client: Arc<dyn LeaseClient>, name: &str, version: &str, worker: &str) -> Self {
        Self {
            client,
            name: name.to_owned(),
            version: version.to_owned(),
            worker: worker.to_owned(),
        }
    }

    /// Waits out a scan of `delay`, heartbeating at a third of the lease
    /// so a long scan keeps its job. `Done` when it ran out; `Cancelled`
    /// when the registry no longer needs it; `Stopped` when `stop` turned
    /// true or the lease was lost (the job is then someone else's).
    async fn scan_for(
        &self,
        job: &LeasedJob,
        delay: Duration,
        stop: &mut watch::Receiver<bool>,
    ) -> Waited {
        let ttl = u64::try_from(job.lease_ttl_ms).unwrap_or(60_000).max(3);
        let every = Duration::from_millis(ttl / 3);
        let done = tokio::time::sleep(delay);
        tokio::pin!(done);
        let mut beat = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        loop {
            tokio::select! {
                _ = &mut done => return Waited::Done,
                _ = stop.changed() => return Waited::Stopped,
                _ = beat.tick() => {
                    match self.client.heartbeat(&job.id, job.fencing).await {
                        Ok(h) if h.cancel => return Waited::Cancelled,
                        Ok(_) => {}
                        Err(e) if e.code == registry_types::RegistryCode::JobsLeaseLost => return Waited::Stopped,
                        Err(e) => tracing::warn!(job = %job.id, error = %e, "stub adapter heartbeat failed"),
                    }
                }
            }
        }
    }

    /// Leases and answers scan jobs until `stop` turns true.
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        while !*stop.borrow() {
            let req = LeaseRequest {
                kinds: vec!["scan".to_owned()],
                capabilities: vec![format!("adapter:{}", self.name)],
                max: 4,
                wait: "1s".to_owned(),
                worker: self.worker.clone(),
            };
            let jobs = tokio::select! {
                r = self.client.lease(req) => r,
                _ = stop.changed() => break,
            };
            let jobs = match jobs {
                Ok(j) => j,
                Err(e) => {
                    tracing::warn!(error = %e, "stub adapter could not lease");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    continue;
                }
            };
            for job in jobs {
                // Read the bytes the way a real adapter does, by the job's
                // signed URL, and check they are the digest scanned.
                if let Some(url) = job.payload["blob_url"].as_str() {
                    let want = job.payload["digest"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    let read = self
                        .client
                        .read_blob(url, registry_worker_kit::BlobLimits::for_job(&job))
                        .await;
                    let ok = match read.as_ref().map(|f| {
                        let mut bytes = Vec::new();
                        std::io::Read::read_to_end(&mut &*f, &mut bytes).map(|_| bytes)
                    }) {
                        Ok(Ok(bytes)) => format!("sha256:{}", sha256_hex(&bytes)) == want,
                        _ => false,
                    };
                    if !ok {
                        tracing::warn!(job = %job.id, "the signed blob URL did not give the job's bytes");
                        let failed = JobResult {
                            fencing: job.fencing,
                            idempotency_key: job.idempotency_key.clone(),
                            outcome: JobOutcome::Failed,
                            result: None,
                            error: Some(registry_worker_kit::JobError {
                                code: "stub.blob_unreadable".to_owned(),
                                message: read
                                    .err()
                                    .map(|e| e.to_string())
                                    .unwrap_or_else(|| "digest mismatch".to_owned()),
                            }),
                        };
                        let _ = self.client.result(&job.id, failed).await;
                        continue;
                    }
                }
                let extra = &job.payload["facts"]["extra"];
                let verdict = extra["verdict"].as_str().unwrap_or("clean").to_owned();
                let delay = extra["scan_delay_ms"].as_u64().unwrap_or(0);
                if delay > 0 {
                    match self
                        .scan_for(&job, Duration::from_millis(delay), &mut stop)
                        .await
                    {
                        Waited::Done => {}
                        // Stopping, or the lease is gone: post nothing.
                        Waited::Stopped => continue,
                        // Nothing waits on the digest any more.
                        Waited::Cancelled => {
                            let cancelled = JobResult {
                                fencing: job.fencing,
                                idempotency_key: job.idempotency_key.clone(),
                                outcome: JobOutcome::Cancelled,
                                result: None,
                                error: None,
                            };
                            let _ = self.client.result(&job.id, cancelled).await;
                            continue;
                        }
                    }
                }
                let result = JobResult {
                    fencing: job.fencing,
                    idempotency_key: job.idempotency_key.clone(),
                    outcome: JobOutcome::Done,
                    result: Some(json!({
                        "scanner": { "name": self.name, "version": self.version, "db_version": "0" },
                        "status": "completed",
                        "verdict": verdict,
                    })),
                    error: None,
                };
                if let Err(e) = self.client.result(&job.id, result).await {
                    tracing::warn!(job = %job.id, error = %e, "stub adapter could not post a result");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_types::Result;
    use registry_worker_kit::{BoxFuture, Heartbeat, ResultStatus};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Hands out one slow job once; counts heartbeats and results.
    #[derive(Default)]
    struct OneSlowJob {
        given: Mutex<bool>,
        beats: AtomicUsize,
        results: AtomicUsize,
    }

    impl LeaseClient for OneSlowJob {
        fn lease(&self, _req: LeaseRequest) -> BoxFuture<'_, Result<Vec<LeasedJob>>> {
            Box::pin(async move {
                let first = !std::mem::replace(&mut *self.given.lock().unwrap(), true);
                if !first {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    return Ok(vec![]);
                }
                Ok(vec![LeasedJob {
                    id: "j1".into(),
                    kind: "scan".into(),
                    pool: "scanners".into(),
                    fencing: 1,
                    attempt: 1,
                    lease_expires_at: String::new(),
                    lease_ttl_ms: 150,
                    timeout_ms: 60_000,
                    idempotency_key: "scan:x".into(),
                    payload: json!({ "facts": { "extra": { "scan_delay_ms": 60_000 } } }),
                }])
            })
        }

        fn heartbeat(&self, _job: &str, _fencing: i64) -> BoxFuture<'_, Result<Heartbeat>> {
            self.beats.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Ok(Heartbeat {
                    lease_expires_at: String::new(),
                    cancel: false,
                })
            })
        }

        fn result(&self, _job: &str, _r: JobResult) -> BoxFuture<'_, Result<ResultStatus>> {
            self.results.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(ResultStatus::Recorded) })
        }

        fn read_blob(
            &self,
            _url: &str,
            _limits: registry_worker_kit::BlobLimits,
        ) -> BoxFuture<'_, Result<std::fs::File>> {
            Box::pin(async { Ok(tempfile::tempfile().unwrap()) })
        }
    }

    #[tokio::test]
    async fn a_slow_scan_heartbeats_and_stops_when_told() {
        let client = Arc::new(OneSlowJob::default());
        let adapter = StubAdapter::new(client.clone(), "stub", "1", "w");
        let (stop, rx) = watch::channel(false);
        let run = tokio::spawn(adapter.run(rx));
        tokio::time::sleep(Duration::from_millis(400)).await;
        let _ = stop.send(true);
        tokio::time::timeout(Duration::from_secs(2), run)
            .await
            .expect("the adapter stops during a scan")
            .unwrap();
        assert!(
            client.beats.load(Ordering::SeqCst) >= 2,
            "the lease was renewed while scanning"
        );
        assert_eq!(client.results.load(Ordering::SeqCst), 0, "no result posted");
    }
}

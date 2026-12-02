//! The embedded `none`-class stub scanner adapter. It reads no bytes and
//! has no egress: its verdict comes from the artifact's facts
//! (`STUB.toml` `verdict`, `scan_delay_ms`), so tests steer it.

use registry_worker_kit::{JobOutcome, JobResult, LeaseClient, LeaseRequest};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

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
                let extra = &job.payload["facts"]["extra"];
                let verdict = extra["verdict"].as_str().unwrap_or("clean").to_owned();
                let delay = extra["scan_delay_ms"].as_u64().unwrap_or(0);
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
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

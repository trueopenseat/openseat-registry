//! The lease client SDK (spine AD-8, AD-23; job-lease.yaml).
//!
//! Adapters and runners reach the registry only through a [`LeaseClient`]:
//! lease, heartbeat, post a result. [`InProcessLeaseClient`] serves an
//! adapter embedded in the server (egress `none` or `metadata` only); the
//! HTTP client over `/api/v1/jobs/*` arrives with story 1.2. Both speak the
//! same wire types, so an adapter is the same code either way.

use registry_types::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// `POST /jobs/lease` body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRequest {
    pub kinds: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default = "one")]
    pub max: u32,
    /// `<int>(ms|s)`, clamped to `jobs.long_poll_max`.
    #[serde(default = "thirty_seconds")]
    pub wait: String,
    pub worker: String,
}

fn one() -> u32 {
    1
}

fn thirty_seconds() -> String {
    "30s".to_owned()
}

/// A leased job.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LeasedJob {
    pub id: String,
    pub kind: String,
    pub fencing: i64,
    pub attempt: i64,
    pub lease_expires_at: String,
    pub lease_ttl_ms: i64,
    pub timeout_ms: i64,
    pub idempotency_key: String,
    pub payload: Value,
}

/// How a job ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobOutcome {
    Done,
    Failed,
    Cancelled,
}

/// A failure reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobError {
    pub code: String,
    pub message: String,
}

/// `POST /jobs/{id}/result` body.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobResult {
    pub fencing: i64,
    pub idempotency_key: String,
    pub outcome: JobOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JobError>,
}

/// The answer to a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultStatus {
    Recorded,
    AlreadyDone,
}

/// The answer to a heartbeat.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub lease_expires_at: String,
    #[serde(default)]
    pub cancel: bool,
}

/// What every lease client does.
pub trait LeaseClient: Send + Sync {
    fn lease(&self, req: LeaseRequest) -> BoxFuture<'_, Result<Vec<LeasedJob>>>;
    fn heartbeat(&self, job_id: &str, fencing: i64) -> BoxFuture<'_, Result<Heartbeat>>;
    fn result(&self, job_id: &str, result: JobResult) -> BoxFuture<'_, Result<ResultStatus>>;
}

/// A lease client for an adapter embedded in the server: calls go to the
/// server's job service directly, through the same contract.
#[derive(Clone)]
pub struct InProcessLeaseClient {
    backend: Arc<dyn LeaseClient>,
}

impl InProcessLeaseClient {
    /// `backend` is the server's implementation over its job service.
    pub fn new(backend: Arc<dyn LeaseClient>) -> Self {
        Self { backend }
    }
}

impl LeaseClient for InProcessLeaseClient {
    fn lease(&self, req: LeaseRequest) -> BoxFuture<'_, Result<Vec<LeasedJob>>> {
        self.backend.lease(req)
    }

    fn heartbeat(&self, job_id: &str, fencing: i64) -> BoxFuture<'_, Result<Heartbeat>> {
        self.backend.heartbeat(job_id, fencing)
    }

    fn result(&self, job_id: &str, result: JobResult) -> BoxFuture<'_, Result<ResultStatus>> {
        self.backend.result(job_id, result)
    }
}

/// Parses `<int>(ms|s)`.
pub fn parse_wait(text: &str) -> Option<std::time::Duration> {
    if let Some(n) = text.strip_suffix("ms") {
        return n.parse().ok().map(std::time::Duration::from_millis);
    }
    text.strip_suffix('s')
        .and_then(|n| n.parse().ok())
        .map(std::time::Duration::from_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_types_follow_job_lease_yaml() {
        let r: LeaseRequest =
            serde_json::from_value(serde_json::json!({"kinds": ["scan"], "worker": "w"})).unwrap();
        assert_eq!(r.max, 1);
        assert_eq!(
            parse_wait(&r.wait),
            Some(std::time::Duration::from_secs(30))
        );
        assert_eq!(
            parse_wait("250ms"),
            Some(std::time::Duration::from_millis(250))
        );
        assert!(
            serde_json::from_value::<LeaseRequest>(
                serde_json::json!({"kinds": [], "worker": "w", "x": 1})
            )
            .is_err()
        );
        let res = JobResult {
            fencing: 2,
            idempotency_key: "k".into(),
            outcome: JobOutcome::Done,
            result: None,
            error: None,
        };
        assert_eq!(
            serde_json::to_value(&res).unwrap(),
            serde_json::json!({"fencing": 2, "idempotency_key": "k", "outcome": "done"})
        );
    }
}

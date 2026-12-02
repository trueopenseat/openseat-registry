//! The lease client SDK (spine AD-8, AD-23; job-lease.yaml).
//!
//! Adapters and runners reach the registry only through a [`LeaseClient`]:
//! lease, heartbeat, post a result, read the job's blob by its signed URL.
//! [`InProcessLeaseClient`] serves an adapter embedded in the server
//! (egress `none` or `metadata` only); [`HttpLeaseClient`] speaks
//! `/api/v1/jobs/*` from another process. Both speak the same wire types,
//! so an adapter is the same code either way.

use registry_types::{Error, RegistryCode, Result};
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
    /// Reads the bytes behind a job's signed blob URL (signed-blob-url.md).
    fn read_blob(&self, url: &str) -> BoxFuture<'_, Result<Vec<u8>>>;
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

    fn read_blob(&self, url: &str) -> BoxFuture<'_, Result<Vec<u8>>> {
        self.backend.read_blob(url)
    }
}

/// A lease client over HTTP: `/api/v1/jobs/*` with a bearer token (the
/// bootstrap admin in E01; an `osr_` worker token from E02). Each call
/// runs on a thread of its own, so it never blocks an async runtime.
#[derive(Clone)]
pub struct HttpLeaseClient {
    agent: ureq::Agent,
    base: String,
    token: String,
}

fn unreachable(e: impl std::fmt::Display) -> Error {
    Error::new(
        RegistryCode::StoreUnavailable,
        format!("cannot reach the registry: {e}"),
    )
}

impl HttpLeaseClient {
    /// `base` is the registry's URL, e.g. `http://127.0.0.1:8470`.
    pub fn new(base: &str, token: &str) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(std::time::Duration::from_secs(90)))
            .build()
            .into();
        Self {
            agent,
            base: base.trim_end_matches('/').to_owned(),
            token: token.to_owned(),
        }
    }

    /// Runs `f` on a thread and awaits its answer.
    fn off_thread<T: Send + 'static>(
        &self,
        f: impl FnOnce(ureq::Agent, String, String) -> Result<T> + Send + 'static,
    ) -> BoxFuture<'static, Result<T>> {
        let (tx, rx) = futures_channel::oneshot::channel();
        let (agent, base, token) = (self.agent.clone(), self.base.clone(), self.token.clone());
        std::thread::spawn(move || {
            let _ = tx.send(f(agent, base, token));
        });
        Box::pin(async move { rx.await.map_err(unreachable)? })
    }
}

/// The JSON body of a 2xx answer, or the error envelope of any other.
fn answer<T: serde::de::DeserializeOwned>(
    resp: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<T> {
    let mut resp = resp.map_err(unreachable)?;
    let status = resp.status().as_u16();
    let body: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
    if status < 300 {
        return serde_json::from_value(body).map_err(unreachable);
    }
    Err(serde_json::from_value::<Error>(body).unwrap_or_else(|_| {
        Error::new(
            RegistryCode::StoreUnavailable,
            format!("the registry answered {status}"),
        )
    }))
}

#[derive(Deserialize)]
struct Leased {
    jobs: Vec<LeasedJob>,
}

#[derive(Deserialize)]
struct Posted {
    status: ResultStatus,
}

impl LeaseClient for HttpLeaseClient {
    fn lease(&self, req: LeaseRequest) -> BoxFuture<'_, Result<Vec<LeasedJob>>> {
        self.off_thread(move |agent, base, token| {
            let r: Leased = answer(
                agent
                    .post(&format!("{base}/api/v1/jobs/lease"))
                    .header("Authorization", &format!("Bearer {token}"))
                    .send_json(&req),
            )?;
            Ok(r.jobs)
        })
    }

    fn heartbeat(&self, job_id: &str, fencing: i64) -> BoxFuture<'_, Result<Heartbeat>> {
        let id = job_id.to_owned();
        self.off_thread(move |agent, base, token| {
            answer(
                agent
                    .post(&format!("{base}/api/v1/jobs/{id}/heartbeat"))
                    .header("Authorization", &format!("Bearer {token}"))
                    .send_json(serde_json::json!({ "fencing": fencing })),
            )
        })
    }

    fn result(&self, job_id: &str, result: JobResult) -> BoxFuture<'_, Result<ResultStatus>> {
        let id = job_id.to_owned();
        self.off_thread(move |agent, base, token| {
            let r: Posted = answer(
                agent
                    .post(&format!("{base}/api/v1/jobs/{id}/result"))
                    .header("Authorization", &format!("Bearer {token}"))
                    .send_json(&result),
            )?;
            Ok(r.status)
        })
    }

    fn read_blob(&self, url: &str) -> BoxFuture<'_, Result<Vec<u8>>> {
        let url = url.to_owned();
        // The signed URL is the credential; no token is sent with it.
        self.off_thread(move |agent, _, _| {
            let mut resp = agent.get(&url).call().map_err(unreachable)?;
            let status = resp.status().as_u16();
            if status >= 300 {
                let body: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
                return Err(serde_json::from_value::<Error>(body).unwrap_or_else(|_| {
                    Error::new(
                        RegistryCode::BlobUrlInvalid,
                        format!("the blob URL answered {status}"),
                    )
                }));
            }
            resp.body_mut()
                .with_config()
                .limit(u64::MAX)
                .read_to_vec()
                .map_err(unreachable)
        })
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

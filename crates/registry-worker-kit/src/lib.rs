//! The lease client SDK (spine AD-8, AD-23; job-lease.yaml).
//!
//! Adapters and runners reach the registry only through a [`LeaseClient`]:
//! lease, heartbeat, post a result, read the job's blob by its signed URL.
//! [`InProcessLeaseClient`] serves an adapter embedded in the server
//! (egress `none` or `metadata` only); [`HttpLeaseClient`] speaks
//! `/api/v1/jobs/*` from another process. Both speak the same wire types,
//! so an adapter is the same code either way.

pub mod build;
pub mod envelope;
pub mod isolation;
pub mod scan_worker;

use registry_types::{Error, RegistryCode, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::future::Future;
use std::io::{Read, Seek, SeekFrom};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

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
    /// The job's pool (job-lease.yaml E02); empty from a pre-E02 server.
    #[serde(default)]
    pub pool: String,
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

/// The answer to an announcement (api-v1 `announceScannerState`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announced {
    /// Whether the (version, epoch) differed from the one recorded.
    pub changed: bool,
    /// The rescan run the change started, if any.
    #[serde(default)]
    pub rescan_run: Option<String>,
}

/// The answer to a heartbeat.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub lease_expires_at: String,
    #[serde(default)]
    pub cancel: bool,
}

/// The bounds of one blob read: at most `max_bytes`, done within
/// `timeout` (taken from the job, so a large file on a slow link gets the
/// time its job has).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobLimits {
    pub max_bytes: u64,
    pub timeout: Duration,
}

impl BlobLimits {
    /// A scan job's limits: its payload's `size`, and its `timeout_ms`.
    pub fn for_job(job: &LeasedJob) -> Self {
        Self {
            max_bytes: job.payload["size"].as_u64().unwrap_or(u64::MAX),
            timeout: Duration::from_millis(u64::try_from(job.timeout_ms).unwrap_or(0).max(1)),
        }
    }
}

fn too_large(max: u64) -> Error {
    Error::new(
        RegistryCode::RequestTooLarge,
        "the blob is larger than its job says",
    )
    .with_detail(serde_json::json!({ "limit_bytes": max }))
}

/// Copies `from` into a new anonymous temporary file, refusing more than
/// `max` bytes; returns the file rewound to its start.
pub fn spool(mut from: impl Read, max: u64) -> Result<std::fs::File> {
    let io = |e: std::io::Error| {
        Error::new(
            RegistryCode::BlobUnavailable,
            format!("reading the blob: {e}"),
        )
    };
    let mut file = tempfile::tempfile().map_err(io)?;
    let n = std::io::copy(&mut (&mut from).take(max.saturating_add(1)), &mut file).map_err(io)?;
    if n > max {
        return Err(too_large(max));
    }
    file.seek(SeekFrom::Start(0)).map_err(io)?;
    Ok(file)
}

/// What every lease client does.
pub trait LeaseClient: Send + Sync {
    fn lease(&self, req: LeaseRequest) -> BoxFuture<'_, Result<Vec<LeasedJob>>>;
    fn heartbeat(&self, job_id: &str, fencing: i64) -> BoxFuture<'_, Result<Heartbeat>>;
    fn result(&self, job_id: &str, result: JobResult) -> BoxFuture<'_, Result<ResultStatus>>;
    /// Reads the bytes behind a job's signed blob URL (signed-blob-url.md)
    /// into a temporary file, never into memory whole, within `limits`.
    /// The file is rewound and goes away when dropped.
    fn read_blob(&self, url: &str, limits: BlobLimits) -> BoxFuture<'_, Result<std::fs::File>>;
    /// Announces the adapter's version and data epoch
    /// (scanner-adapter.yaml `epochs`; `PUT /api/v1/scanners/{name}/state`):
    /// at start and whenever its data changes.
    fn announce(
        &self,
        name: &str,
        version: &str,
        db_epoch: &str,
    ) -> BoxFuture<'_, Result<Announced>>;
    /// Uploads a job output (E06: a build's binary or log; build-job.yaml
    /// `PUT /jobs/{id}/outputs`), fenced as a result is. Clients that run
    /// no build need not offer it.
    fn put_output(
        &self,
        job_id: &str,
        fencing: i64,
        file: std::fs::File,
    ) -> BoxFuture<'_, Result<build::Output>> {
        let _ = (job_id, fencing, file);
        Box::pin(async {
            Err(Error::new(
                RegistryCode::RequestMethodNotAllowed,
                "this lease client uploads no job outputs",
            ))
        })
    }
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

    fn read_blob(&self, url: &str, limits: BlobLimits) -> BoxFuture<'_, Result<std::fs::File>> {
        self.backend.read_blob(url, limits)
    }

    fn announce(
        &self,
        name: &str,
        version: &str,
        db_epoch: &str,
    ) -> BoxFuture<'_, Result<Announced>> {
        self.backend.announce(name, version, db_epoch)
    }

    fn put_output(
        &self,
        job_id: &str,
        fencing: i64,
        file: std::fs::File,
    ) -> BoxFuture<'_, Result<build::Output>> {
        self.backend.put_output(job_id, fencing, file)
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

    fn read_blob(&self, url: &str, limits: BlobLimits) -> BoxFuture<'_, Result<std::fs::File>> {
        let url = url.to_owned();
        // The signed URL is the credential; no token is sent with it. The
        // body streams to a file, bounded by the job's size and timeout
        // instead of the agent's 90 s for API calls.
        self.off_thread(move |agent, _, _| {
            let mut resp = agent
                .get(&url)
                .config()
                .timeout_global(Some(limits.timeout))
                .build()
                .call()
                .map_err(unreachable)?;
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
            let reader = resp.into_body().into_with_config().limit(u64::MAX).reader();
            spool(reader, limits.max_bytes)
        })
    }

    fn announce(
        &self,
        name: &str,
        version: &str,
        db_epoch: &str,
    ) -> BoxFuture<'_, Result<Announced>> {
        let body = serde_json::json!({ "version": version, "db_epoch": db_epoch });
        let name = name.to_owned();
        self.off_thread(move |agent, base, token| {
            answer(
                agent
                    .put(&format!("{base}/api/v1/scanners/{name}/state"))
                    .header("Authorization", &format!("Bearer {token}"))
                    .send_json(&body),
            )
        })
    }

    fn put_output(
        &self,
        job_id: &str,
        fencing: i64,
        file: std::fs::File,
    ) -> BoxFuture<'_, Result<build::Output>> {
        let id = job_id.to_owned();
        // Streamed from the file; a binary may take longer than an API
        // call's 90 s on a slow link.
        self.off_thread(move |agent, base, token| {
            answer(
                agent
                    .put(&format!(
                        "{base}/api/v1/jobs/{id}/outputs?fencing={fencing}"
                    ))
                    .config()
                    .timeout_global(Some(std::time::Duration::from_secs(3600)))
                    .build()
                    .header("Authorization", &format!("Bearer {token}"))
                    .header("Content-Type", "application/octet-stream")
                    .send(file),
            )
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

    /// Serves one HTTP answer of `len` bytes on a local port, in `chunks`
    /// pieces with `gap` between them; returns its URL.
    fn serve_once(len: usize, chunks: usize, gap: Duration) -> String {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/-/blobs/sha256/x", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let Ok((mut conn, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 4096];
            let _ = conn.read(&mut buf);
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {len}\r\ncontent-type: application/octet-stream\r\nconnection: close\r\n\r\n"
            );
            if conn.write_all(head.as_bytes()).is_err() {
                return;
            }
            let body = vec![7u8; len];
            for piece in body.chunks(len.div_ceil(chunks.max(1)).max(1)) {
                std::thread::sleep(gap);
                if conn.write_all(piece).is_err() {
                    return;
                }
                let _ = conn.flush();
            }
        });
        url
    }

    /// A blob read streams to a file, bounded by the job's size and timed
    /// by the job's timeout, not by the client's 90 s for API calls.
    #[tokio::test]
    async fn read_blob_spools_within_the_jobs_limits() {
        let client = HttpLeaseClient::new("http://127.0.0.1:1", "osr_x");
        let limits = |max_bytes, ms| BlobLimits {
            max_bytes,
            timeout: Duration::from_millis(ms),
        };
        let url = serve_once(300_000, 3, Duration::from_millis(10));
        let mut f = client
            .read_blob(&url, limits(300_000, 10_000))
            .await
            .unwrap();
        let mut got = Vec::new();
        f.read_to_end(&mut got).unwrap();
        assert_eq!(got.len(), 300_000);
        assert!(got.iter().all(|b| *b == 7));

        let url = serve_once(1000, 1, Duration::ZERO);
        let e = client
            .read_blob(&url, limits(999, 10_000))
            .await
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::RequestTooLarge);

        let url = serve_once(1000, 4, Duration::from_millis(300));
        assert!(
            client.read_blob(&url, limits(1000, 400)).await.is_err(),
            "a body slower than the job's timeout fails"
        );
        let url = serve_once(1000, 4, Duration::from_millis(300));
        assert!(
            client.read_blob(&url, limits(1000, 10_000)).await.is_ok(),
            "and one within it passes"
        );
    }

    #[test]
    fn limits_come_from_the_job() {
        let job = LeasedJob {
            id: "j".into(),
            kind: "scan".into(),
            pool: "scanners".into(),
            fencing: 1,
            attempt: 1,
            lease_expires_at: String::new(),
            lease_ttl_ms: 60_000,
            timeout_ms: 120_000,
            idempotency_key: "k".into(),
            payload: serde_json::json!({ "size": 1234 }),
        };
        assert_eq!(
            BlobLimits::for_job(&job),
            BlobLimits {
                max_bytes: 1234,
                timeout: Duration::from_secs(120)
            }
        );
    }
}

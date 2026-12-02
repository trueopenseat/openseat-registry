//! The server side of the lease contract (job-lease.yaml): one
//! implementation of the worker kit's `LeaseClient` over the job service
//! and the lifecycle, used in process by embedded adapters and over
//! `/api/v1/jobs/*` by external workers. Scan jobs leave with a signed,
//! expiring, digest-bound blob URL (signed-blob-url.md); results are fenced
//! and idempotent (AD-33); a scan that goes dead quarantines what waits on
//! it (R7).

use registry_jobs::{Executor, Jobs, spec};
use registry_lifecycle::{Lifecycle, NewVerdict};
use registry_repo::Repos;
use registry_store::{Completion, Job, JobRepo, LifecycleRepo, Outbox, SqlStore};
use registry_types::event::kind;
use registry_types::id::JobId;
use registry_types::time::{SharedClock, rfc3339};
use registry_types::{Error, JobState, RegistryCode, Result};
use registry_worker_kit::{
    BlobLimits, BoxFuture, Heartbeat, JobOutcome, JobResult, LeaseClient, LeaseRequest, LeasedJob,
    ResultStatus, parse_wait,
};
use serde_json::Value;
use std::time::Duration;

pub struct LeaseBackend {
    pub store: SqlStore,
    pub jobs: Jobs<SqlStore>,
    pub lifecycle: Lifecycle<SqlStore>,
    pub repos: Repos<SqlStore>,
    pub clock: SharedClock,
    /// Added to a job's timeout for its blob URL's lifetime.
    pub url_margin: Duration,
}

/// After a job went `dead`: a dead scan quarantines every decision still
/// waiting on its digest (`lifecycle.scanner_unavailable`, INV-6).
pub async fn after_dead(lifecycle: &Lifecycle<SqlStore>, job: &Job) {
    if job.state != JobState::Dead || job.kind != kind::SCAN {
        return;
    }
    let Some(digest) = job.subject_digest else {
        return;
    };
    match lifecycle.scan_dead_digest(digest).await {
        Ok(q) if !q.is_empty() => {
            tracing::warn!(job = %job.id, %digest, quarantined = q.len(), "a required scan went dead; quarantined what waited on it");
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(job = %job.id, error = %e, "quarantining after a dead scan failed")
        }
    }
}

fn job_id(text: &str) -> Result<JobId> {
    text.parse()
        .map_err(|_| Error::new(RegistryCode::JobsNotFound, "no such job"))
}

fn result_invalid(field: &str) -> Error {
    Error::new(
        RegistryCode::JobsResultInvalid,
        "the result does not fit the scan result envelope",
    )
    .with_detail(serde_json::json!({ "field": field }))
}

impl LeaseBackend {
    async fn post_result(&self, id: &str, r: JobResult) -> Result<ResultStatus> {
        let id = job_id(id)?;
        let job = self
            .store
            .job(id)
            .await?
            .ok_or_else(|| Error::new(RegistryCode::JobsNotFound, "no such job"))?;
        if job.state == JobState::Done && job.idempotency_key == r.idempotency_key {
            return Ok(ResultStatus::AlreadyDone);
        }
        let lost = || {
            Error::new(RegistryCode::JobsLeaseLost, "the lease was lost")
                .with_detail(serde_json::json!({ "current_fencing": job.fencing }))
        };
        let valid = job.state == JobState::Leased
            && job.fencing == r.fencing
            && job.lease_expires_at.is_some_and(|e| e > self.clock.now());
        if !valid {
            return Err(lost());
        }
        match r.outcome {
            JobOutcome::Failed => {
                let why = r.error.map_or_else(|| "failed".to_owned(), |e| e.code);
                let after = self.jobs.fail(&job, r.fencing, &why).await?;
                after_dead(&self.lifecycle, &after).await;
                Ok(ResultStatus::Recorded)
            }
            JobOutcome::Cancelled => {
                self.jobs
                    .complete(&job, r.fencing, &r.idempotency_key, None, Outbox::new())
                    .await?;
                Ok(ResultStatus::Recorded)
            }
            JobOutcome::Done if job.kind == registry_types::event::kind::SCAN => {
                let result = r.result.clone().ok_or_else(|| result_invalid("result"))?;
                let text = |v: &Value, f: &str| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| result_invalid(f))
                };
                let version = text(&result["scanner"]["version"], "scanner.version")?;
                let db = result["scanner"]["db_version"]
                    .as_str()
                    .unwrap_or("0")
                    .to_owned();
                let status = text(&result["status"], "status")?;
                let verdict = text(&result["verdict"], "verdict")?;
                if !["completed", "failed", "unsupported"].contains(&status.as_str()) {
                    return Err(result_invalid("status"));
                }
                if !["clean", "findings", "malicious", "error"].contains(&verdict.as_str()) {
                    return Err(result_invalid("verdict"));
                }
                if status != "completed" || verdict == "error" {
                    // An error result is retried as a job failure (AD-31).
                    let after = self.jobs.fail(&job, r.fencing, "scan.error").await?;
                    after_dead(&self.lifecycle, &after).await;
                    return Ok(ResultStatus::Recorded);
                }
                let adapter = job.payload["adapter"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let digest = job.subject_digest.ok_or_else(|| result_invalid("digest"))?;
                // The verdict first: a crash before the completion leaves a
                // job that is retried and finds the verdict stored.
                self.lifecycle
                    .record_verdict(
                        Some(job.id),
                        NewVerdict {
                            digest,
                            adapter,
                            adapter_version: version,
                            db_epoch: db,
                            status,
                            verdict,
                            envelope: result.clone(),
                        },
                    )
                    .await?;
                let done = self
                    .jobs
                    .complete(
                        &job,
                        r.fencing,
                        &r.idempotency_key,
                        Some(result),
                        Outbox::new(),
                    )
                    .await?;
                Ok(match done {
                    Completion::Recorded => ResultStatus::Recorded,
                    Completion::AlreadyDone => ResultStatus::AlreadyDone,
                })
            }
            JobOutcome::Done => {
                self.jobs
                    .complete(&job, r.fencing, &r.idempotency_key, r.result, Outbox::new())
                    .await?;
                Ok(ResultStatus::Recorded)
            }
        }
    }
}

fn request_invalid(field: &str, problem: &str) -> Error {
    Error::new(RegistryCode::RequestInvalid, "the request is not valid")
        .with_detail(serde_json::json!({ "field": field, "problem": problem }))
}

/// Checks a lease request against job-lease.yaml `LeaseRequest`: external
/// kinds only (internal ones are claimed in process), `max` 1–32, `wait`
/// `<int>(ms|s)`, a worker name of at most 128 characters.
pub fn check_lease_request(req: &LeaseRequest) -> Result<Duration> {
    if req.kinds.is_empty() {
        return Err(request_invalid("kinds", "at least one kind"));
    }
    for k in &req.kinds {
        if spec(k).is_none_or(|s| s.executor != Executor::External) {
            return Err(Error::new(
                RegistryCode::JobsUnknownKind,
                "the kind is not leasable here",
            )
            .with_detail(serde_json::json!({ "kind": k })));
        }
    }
    if !(1..=32).contains(&req.max) {
        return Err(request_invalid("max", "an integer from 1 to 32"));
    }
    if req.worker.is_empty() || req.worker.chars().count() > 128 {
        return Err(request_invalid("worker", "1 to 128 characters"));
    }
    parse_wait(&req.wait).ok_or_else(|| request_invalid("wait", "a duration like 250ms or 30s"))
}

impl LeaseBackend {
    /// A scan job's payload with its signed blob URL: valid for the job's
    /// timeout plus `blob_urls.margin` from this grant.
    fn with_blob_url(&self, j: &Job) -> serde_json::Value {
        let mut payload = j.payload.clone();
        if let (Some(signer), Some(digest)) = (self.repos.signer(), j.subject_digest)
            && j.kind == kind::SCAN
        {
            let margin = i64::try_from(self.url_margin.as_millis()).unwrap_or(0);
            let exp = self
                .clock
                .now()
                .saturating_add(j.timeout_ms)
                .saturating_add(margin);
            payload["blob_url"] = serde_json::Value::from(signer.url(
                self.repos.public_url(),
                digest,
                &j.id.to_string(),
                exp,
            ));
        }
        payload
    }

    /// Whether the work of a leased job is no longer needed: a scan whose
    /// digest no decision waits on any more.
    async fn cancelled(&self, j: &Job) -> Result<bool> {
        if j.kind != kind::SCAN {
            return Ok(false);
        }
        let Some(digest) = j.subject_digest else {
            return Ok(false);
        };
        Ok(self.store.scanning_for_digest(digest).await?.is_empty())
    }
}

/// The pools a caller may lease from: `None` for every pool (embedded
/// adapters, the bootstrap admin, `admin` on `*`), else these (a worker
/// token's `jobs:lease` grants, AD-56).
pub type Pools = Option<Vec<String>>;

fn not_found() -> Error {
    Error::new(RegistryCode::JobsNotFound, "no such job")
}

impl LeaseBackend {
    /// The job, when the caller may see it: a job of a pool outside
    /// `pools` answers `404 jobs.not_found`, as an unknown id does (no
    /// oracle).
    async fn visible_job(&self, id: JobId, pools: &Pools) -> Result<Job> {
        let job = self.store.job(id).await?.ok_or_else(not_found)?;
        match pools {
            None => Ok(job),
            Some(p) if job.pool.as_ref().is_some_and(|j| p.contains(j)) => Ok(job),
            Some(_) => Err(not_found()),
        }
    }

    /// Leases for a caller limited to `pools`.
    pub async fn lease_in(&self, req: LeaseRequest, pools: Pools) -> Result<Vec<LeasedJob>> {
        let wait = check_lease_request(&req)?;
        let max = usize::try_from(req.max).unwrap_or(1);
        let jobs = self
            .jobs
            .lease(
                &req.kinds,
                &req.capabilities,
                max,
                &req.worker,
                wait,
                pools.as_deref(),
            )
            .await?;
        let ttl = i64::try_from(self.jobs.config().lease_ttl.as_millis()).unwrap_or(i64::MAX);
        Ok(jobs
            .into_iter()
            .map(|j| LeasedJob {
                id: j.id.to_string(),
                payload: self.with_blob_url(&j),
                kind: j.kind,
                pool: j.pool.unwrap_or_default(),
                fencing: j.fencing,
                attempt: j.attempts,
                lease_expires_at: rfc3339(j.lease_expires_at.unwrap_or_default()),
                lease_ttl_ms: ttl,
                timeout_ms: j.timeout_ms,
                idempotency_key: j.idempotency_key,
            })
            .collect())
    }

    /// A heartbeat by a caller limited to `pools`.
    pub async fn heartbeat_in(&self, job: &str, fencing: i64, pools: &Pools) -> Result<Heartbeat> {
        let id = job_id(job)?;
        self.visible_job(id, pools).await?;
        let j = self.jobs.heartbeat(id, fencing).await?;
        Ok(Heartbeat {
            lease_expires_at: rfc3339(j.lease_expires_at.unwrap_or_default()),
            cancel: self.cancelled(&j).await?,
        })
    }

    /// A result posted by a caller limited to `pools`.
    pub async fn result_in(&self, job: &str, r: JobResult, pools: &Pools) -> Result<ResultStatus> {
        self.visible_job(job_id(job)?, pools).await?;
        self.post_result(job, r).await
    }
}

impl LeaseClient for LeaseBackend {
    fn lease(&self, req: LeaseRequest) -> BoxFuture<'_, Result<Vec<LeasedJob>>> {
        Box::pin(async move { self.lease_in(req, None).await })
    }

    fn heartbeat(&self, job: &str, fencing: i64) -> BoxFuture<'_, Result<Heartbeat>> {
        let job = job.to_owned();
        Box::pin(async move { self.heartbeat_in(&job, fencing, &None).await })
    }

    fn read_blob(&self, url: &str, limits: BlobLimits) -> BoxFuture<'_, Result<std::fs::File>> {
        let url = url.to_owned();
        Box::pin(async move {
            use futures_util::StreamExt;
            use tokio::io::{AsyncSeekExt, AsyncWriteExt};
            let after = url
                .split_once(registry_blob::signed::PATH_PREFIX)
                .map(|(_, rest)| rest)
                .ok_or_else(|| Error::new(RegistryCode::BlobUrlInvalid, "not a blob URL"))?;
            let (hex, query) = match after.split_once('?') {
                Some((h, q)) => (h, Some(q)),
                None => (after, None),
            };
            let mut body = self.repos.open_signed(hex, query, None).await?;
            if body.total > limits.max_bytes {
                return Err(Error::new(
                    RegistryCode::RequestTooLarge,
                    "the blob is larger than its job says",
                )
                .with_detail(serde_json::json!({ "limit_bytes": limits.max_bytes })));
            }
            let io = |e: std::io::Error| {
                Error::new(
                    RegistryCode::BlobUnavailable,
                    format!("reading the blob: {e}"),
                )
            };
            // To a file, as the HTTP client does: never the whole blob in
            // memory.
            let spool = async {
                let mut file = tokio::fs::File::from_std(tempfile::tempfile().map_err(io)?);
                while let Some(chunk) = body.stream.next().await {
                    file.write_all(&chunk.map_err(io)?).await.map_err(io)?;
                }
                file.flush().await.map_err(io)?;
                file.rewind().await.map_err(io)?;
                Ok::<_, Error>(file.into_std().await)
            };
            tokio::time::timeout(limits.timeout, spool)
                .await
                .map_err(|_| io(std::io::Error::other("the job's timeout passed")))?
        })
    }

    fn result(&self, job: &str, result: JobResult) -> BoxFuture<'_, Result<ResultStatus>> {
        let job = job.to_owned();
        Box::pin(async move { self.post_result(&job, result).await })
    }
}

//! The server side of the lease contract for embedded adapters: an
//! implementation of the worker kit's `LeaseClient` over the job service
//! and the lifecycle (job-lease.yaml semantics, in process). Story 1.2
//! serves the same backend over `/api/v1/jobs/*`.
#![cfg_attr(not(feature = "test-fixtures"), allow(dead_code))]

use registry_jobs::Jobs;
use registry_lifecycle::{Lifecycle, NewVerdict};
use registry_store::{Completion, JobRepo, Outbox, SqlStore};
use registry_types::id::JobId;
use registry_types::time::{SharedClock, rfc3339};
use registry_types::{Error, JobState, RegistryCode, Result};
use registry_worker_kit::{
    BoxFuture, Heartbeat, JobOutcome, JobResult, LeaseClient, LeaseRequest, LeasedJob,
    ResultStatus, parse_wait,
};
use serde_json::Value;
use std::time::Duration;

pub struct LeaseBackend {
    pub store: SqlStore,
    pub jobs: Jobs<SqlStore>,
    pub lifecycle: Lifecycle<SqlStore>,
    pub clock: SharedClock,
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
                self.jobs.fail(&job, r.fencing, &why).await?;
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
                    self.jobs.fail(&job, r.fencing, "scan.error").await?;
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

impl LeaseClient for LeaseBackend {
    fn lease(&self, req: LeaseRequest) -> BoxFuture<'_, Result<Vec<LeasedJob>>> {
        Box::pin(async move {
            let wait = parse_wait(&req.wait).unwrap_or(Duration::from_secs(30));
            let max = usize::try_from(req.max).unwrap_or(1);
            let jobs = self
                .jobs
                .lease(&req.kinds, &req.capabilities, max, &req.worker, wait)
                .await?;
            let ttl = i64::try_from(self.jobs.config().lease_ttl.as_millis()).unwrap_or(i64::MAX);
            Ok(jobs
                .into_iter()
                .map(|j| LeasedJob {
                    id: j.id.to_string(),
                    kind: j.kind,
                    fencing: j.fencing,
                    attempt: j.attempts,
                    lease_expires_at: rfc3339(j.lease_expires_at.unwrap_or_default()),
                    lease_ttl_ms: ttl,
                    timeout_ms: j.timeout_ms,
                    idempotency_key: j.idempotency_key,
                    payload: j.payload,
                })
                .collect())
        })
    }

    fn heartbeat(&self, job: &str, fencing: i64) -> BoxFuture<'_, Result<Heartbeat>> {
        let job = job.to_owned();
        Box::pin(async move {
            let j = self.jobs.heartbeat(job_id(&job)?, fencing).await?;
            Ok(Heartbeat {
                lease_expires_at: rfc3339(j.lease_expires_at.unwrap_or_default()),
                cancel: false,
            })
        })
    }

    fn result(&self, job: &str, result: JobResult) -> BoxFuture<'_, Result<ResultStatus>> {
        let job = job.to_owned();
        Box::pin(async move { self.post_result(&job, result).await })
    }
}

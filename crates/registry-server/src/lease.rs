//! The server side of the lease contract (job-lease.yaml): one
//! implementation of the worker kit's `LeaseClient` over the job service
//! and the lifecycle, used in process by embedded adapters and over
//! `/api/v1/jobs/*` by external workers. Scan jobs leave with a signed,
//! expiring, digest-bound blob URL (signed-blob-url.md); results are fenced
//! and idempotent (AD-33); a scan that goes dead quarantines what waits on
//! it (R7).

use openseat_telemetry::Metrics;
use registry_blob::BlobStore;
use registry_jobs::{Executor, Jobs, spec};
use registry_lifecycle::{Egress, Lifecycle, NewVerdict, priority_band};
use registry_repo::Repos;
use registry_store::{Blob, Completion, Job, JobRepo, LifecycleRepo, Outbox, SqlStore};
use registry_types::event::kind;
use registry_types::id::JobId;
use registry_types::time::{SharedClock, rfc3339};
use registry_types::{Error, JobState, RegistryCode, Result};
use registry_worker_kit::envelope::{Envelope, ScanStatus};
use registry_worker_kit::{
    BlobLimits, BoxFuture, Heartbeat, JobOutcome, JobResult, LeaseClient, LeaseRequest, LeasedJob,
    ResultStatus, parse_wait,
};
use serde_json::Value;
use std::time::Duration;

pub struct LeaseBackend {
    /// E06: build results and outputs.
    pub builds: registry_build::Builds<SqlStore>,
    pub store: SqlStore,
    pub jobs: Jobs<SqlStore>,
    pub lifecycle: Lifecycle<SqlStore>,
    pub repos: Repos<SqlStore>,
    pub clock: SharedClock,
    /// Added to a job's timeout for its blob URL's lifetime.
    pub url_margin: Duration,
    /// Where an embedded adapter's copy of a blob lies while it reads it:
    /// below the data directory, as the system's `/tmp` need not be there.
    pub scratch: std::path::PathBuf,
    /// Where scan reports are written (AD-61).
    pub blobs: BlobStore,
    pub metrics: Metrics,
    /// When this process handed out each scan job it still waits on, for
    /// `registry.scan.exec.duration` (a result posted to another replica
    /// records no sample).
    pub leased_at: std::sync::Mutex<std::collections::HashMap<JobId, i64>>,
    /// Test fixtures (the adapter kit's harness hooks, story 3.3): every
    /// signed blob read waits this long first (a slow-scan fixture for the
    /// `heartbeat` scenario)…
    #[cfg(feature = "test-fixtures")]
    pub test_blob_delay_ms: std::sync::atomic::AtomicU64,
    /// …and this many next scan leases get an already expired blob URL
    /// (the `blob_url` scenario).
    #[cfg(feature = "test-fixtures")]
    pub test_expired_urls: std::sync::atomic::AtomicU64,
}

impl LeaseBackend {
    /// The test fixtures' blob read delay (none in a release build).
    pub async fn test_blob_delay(&self) {
        #[cfg(feature = "test-fixtures")]
        {
            let ms = self
                .test_blob_delay_ms
                .load(std::sync::atomic::Ordering::SeqCst);
            if ms > 0 {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
        }
    }

    /// Whether the test fixtures ask for this URL to be expired already.
    fn test_expired_url(&self) -> bool {
        #[cfg(feature = "test-fixtures")]
        {
            use std::sync::atomic::Ordering;
            return self
                .test_expired_urls
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
        }
        #[allow(unreachable_code)]
        false
    }
}

/// After a job went `dead`: a dead scan by a required adapter quarantines
/// every decision still waiting on its verdict (`lifecycle.scanner_unavailable`,
/// INV-6); an advisory adapter's dead scan moves nothing (R1).
pub async fn after_dead(lifecycle: &Lifecycle<SqlStore>, job: &Job) {
    if job.state != JobState::Dead || job.kind != kind::SCAN {
        return;
    }
    let Some(digest) = job.subject_digest else {
        return;
    };
    let quarantined = match job.payload["adapter"].as_str() {
        // Every attempt answered from data at another epoch (story 3.3
        // review F4): what waits on it, and what it re-judged, fails
        // closed.
        Some(adapter) if job.last_error.as_deref() == Some(STALE_EPOCH) => {
            lifecycle.scan_stale_for(digest, adapter).await
        }
        Some(adapter) => lifecycle.scan_dead_for(digest, adapter).await,
        None => lifecycle.scan_dead_digest(digest).await,
    };
    match quarantined {
        Ok(q) if !q.is_empty() => {
            tracing::warn!(job = %job.id, %digest, quarantined = q.len(), reason = job.last_error.as_deref().unwrap_or(""), "a required scan went dead; quarantined what waited on it");
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(job = %job.id, error = %e, "quarantining after a dead scan failed")
        }
    }
}

/// What a job keeps of why its worker failed: the code, and for a scan
/// that could not have its file's bytes also the reason, as nothing else
/// says what to put right (a full disk, a directory that cannot be
/// written).
fn said(job: &Job, e: &registry_worker_kit::JobError) -> String {
    if job.kind != kind::SCAN || !e.code.ends_with(".blob_unreadable") || e.message.is_empty() {
        return e.code.clone();
    }
    registry_types::text::one_line(&format!("{}: {}", e.code, e.message), 600)
}

/// A file as a byte stream, 256 KiB at a time.
fn tokio_util_stream(
    file: tokio::fs::File,
) -> impl futures_util::Stream<Item = std::io::Result<bytes::Bytes>> + Send {
    use tokio::io::AsyncReadExt;
    futures_util::stream::unfold(Some(file), |state| async move {
        let mut file = state?;
        let mut buf = vec![0u8; 256 << 10];
        match file.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok(bytes::Bytes::from(buf)), Some(file)))
            }
            Err(e) => Some((Err(e), None)),
        }
    })
}

/// The job error of a scan result refused for its data epoch (story 3.3
/// review F4).
pub const STALE_EPOCH: &str = "scan.stale_epoch";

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
        // How a build attempt ended (E06 story 6.3): a runner's
        // infrastructure failure shows in the metrics even when its retry
        // builds. Recorded once the result is taken (story 6.3 review): a
        // result refused leaves the attempt open, so its lease's expiry
        // counts it `lease_lost`.
        let (outcome, error) = match r.outcome {
            JobOutcome::Failed => (
                "infrastructure",
                r.error
                    .as_ref()
                    .map(|e| format!("{}: {}", e.code, e.message)),
            ),
            JobOutcome::Cancelled => ("cancelled", None),
            JobOutcome::Done => {
                let failed = r.result.as_ref().is_some_and(|v| v["status"] == "failed");
                (if failed { "failed" } else { "built" }, None)
            }
        };
        let ended = |outcome: &'static str| {
            let error = error.clone();
            let job = &job;
            async move {
                if job.kind == kind::BUILD {
                    self.end_build_attempt(job, r.fencing, outcome, error.as_deref())
                        .await;
                }
            }
        };
        match r.outcome {
            JobOutcome::Failed => {
                let why = r
                    .error
                    .as_ref()
                    .map_or_else(|| "failed".to_owned(), |e| said(&job, e));
                let after = self.jobs.fail(&job, r.fencing, &why).await?;
                ended(outcome).await;
                after_dead(&self.lifecycle, &after).await;
                Ok(ResultStatus::Recorded)
            }
            JobOutcome::Cancelled => {
                self.jobs
                    .complete(&job, r.fencing, &r.idempotency_key, None, Outbox::new())
                    .await?;
                ended(outcome).await;
                Ok(ResultStatus::Recorded)
            }
            JobOutcome::Done if job.kind == registry_types::event::kind::SCAN => {
                self.scan_result(&job, &r).await
            }
            JobOutcome::Done if job.kind == kind::BUILD => {
                // Checked and published before the completion: a crash in
                // between re-runs the job, whose result finds the key.
                let stored = match self
                    .builds
                    .accept(&job, r.fencing, r.result.as_ref())
                    .await?
                {
                    registry_build::Accepted::Complete(stored) => stored,
                    registry_build::Accepted::InputsUnpublished(digests) => {
                        self.inputs_unpublished(&job, r.fencing, &digests).await?;
                        ended("inputs_unpublished").await;
                        return Ok(ResultStatus::Recorded);
                    }
                };
                let done = self
                    .jobs
                    .complete(
                        &job,
                        r.fencing,
                        &r.idempotency_key,
                        Some(stored),
                        Outbox::new(),
                    )
                    .await?;
                ended(outcome).await;
                // The key may have released parked builds (story 6.2
                // review F239): waiting runners lease them now.
                self.jobs.notify_enqueued();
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

    /// Ends the build attempt of `job` under `fencing` as `outcome`
    /// (logged, never failing the caller).
    async fn end_build_attempt(&self, job: &Job, fencing: i64, outcome: &str, error: Option<&str>) {
        if let Err(e) = registry_store::BuildRepo::end_build_attempt(
            &self.store,
            job.id,
            fencing,
            outcome,
            error,
            self.clock.now(),
        )
        .await
        {
            tracing::warn!(job = %job.id, error = %e, "ending a build attempt failed");
        }
    }
}

impl LeaseBackend {
    /// A scan job's `done` result (AD-61): the whole envelope is checked
    /// against result-envelope.schema.json and the job; `failed` is a job
    /// failure (retried, then dead); `unsupported` completes the job with
    /// no verdict and fails closed what waits on a required adapter;
    /// `completed` stores its reports as blobs, then the verdict (with the
    /// reports replaced by `report_blobs`), then completes.
    async fn scan_result(&self, job: &Job, r: &JobResult) -> Result<ResultStatus> {
        let result = r.result.clone().ok_or_else(|| result_invalid("result"))?;
        let env = Envelope::parse(&result).map_err(|f| result_invalid(&f))?;
        let adapter = job.payload["adapter"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let digest = job.subject_digest.ok_or_else(|| result_invalid("digest"))?;
        if env.subject.digest != digest.to_string() {
            return Err(result_invalid("subject.digest"));
        }
        if env.scanner.name != adapter {
            return Err(result_invalid("scanner.name"));
        }
        if env.job_id != job.id.to_string() {
            return Err(result_invalid("job_id"));
        }
        let complete = |stored: Value| async move {
            let done = self
                .jobs
                .complete(
                    job,
                    r.fencing,
                    &r.idempotency_key,
                    Some(stored),
                    Outbox::new(),
                )
                .await?;
            Ok::<_, Error>(match done {
                Completion::Recorded => ResultStatus::Recorded,
                Completion::AlreadyDone => ResultStatus::AlreadyDone,
            })
        };
        match env.status {
            ScanStatus::Failed => {
                // A scanner error is retried as a job failure (AD-31).
                let after = self.jobs.fail(job, r.fencing, "scan.error").await?;
                after_dead(&self.lifecycle, &after).await;
                Ok(ResultStatus::Recorded)
            }
            ScanStatus::Unsupported => {
                // Not retried: the same file stays unsupported. Fail closed
                // first; a crash before the completion repeats it. Its
                // reports are blobs too, never inline in the job row.
                let stored = self.store_reports(&env, &result).await?;
                self.lifecycle.scan_unsupported(digest, &adapter).await?;
                complete(stored).await
            }
            ScanStatus::Completed if self.stale(job, &adapter, &env.scanner.db_version).await? => {
                // Answered from data at an epoch that is neither the job's
                // nor the announced one (a replica whose feed lags): not
                // recorded, retried; once the attempts run out the job is
                // dead and fails closed (story 3.3 review F4, INV-6).
                tracing::warn!(job = %job.id, %adapter, db_version = %env.scanner.db_version, "a scan answered from data at another epoch; retried");
                let after = self.jobs.fail(job, r.fencing, STALE_EPOCH).await?;
                after_dead(&self.lifecycle, &after).await;
                Ok(ResultStatus::Recorded)
            }
            ScanStatus::Completed => {
                let stored = self.store_reports(&env, &result).await?;
                // The verdict first: a crash before the completion leaves a
                // job that is retried and finds the verdict stored.
                self.lifecycle
                    .record_verdict(
                        Some(job.id),
                        NewVerdict {
                            digest,
                            adapter: adapter.clone(),
                            adapter_version: env.scanner.version.clone(),
                            db_epoch: env.scanner.db_version.clone(),
                            status: env.status.as_str().to_owned(),
                            verdict: env.verdict.as_str().to_owned(),
                            envelope: stored.clone(),
                        },
                    )
                    .await?;
                let waited = self.clock.now().saturating_sub(job.created_at);
                let status = complete(stored).await?;
                // One sample per scan: a duplicate post of the same result
                // answers already_done and records none (review F35).
                if status == ResultStatus::Recorded {
                    let egress = self
                        .lifecycle
                        .scanner(&adapter)
                        .map_or("unknown", |s| s.egress.as_str());
                    let leased = self
                        .leased_at
                        .lock()
                        .ok()
                        .and_then(|mut m| m.remove(&job.id));
                    if let Some(at) = leased {
                        let ran = self.clock.now().saturating_sub(at);
                        self.metrics.scan_executed(
                            Duration::from_millis(u64::try_from(ran).unwrap_or(0)),
                            &adapter,
                            egress,
                        );
                    }
                    self.metrics.scan_finished(
                        Duration::from_millis(u64::try_from(waited).unwrap_or(0)),
                        &adapter,
                        egress,
                        priority_band(job.priority),
                    );
                }
                Ok(status)
            }
        }
    }

    /// Whether a completed scan answered at `db_version` is stale: the
    /// adapter announced an epoch, and `db_version` is neither it nor the
    /// epoch the job was keyed at (story 3.3 review F4). Epochs are opaque,
    /// so an answer at the job's own older epoch is taken (F1 ranks it
    /// below the announced epoch's).
    async fn stale(&self, job: &Job, adapter: &str, db_version: &str) -> Result<bool> {
        if job.payload["db_epoch"].as_str() == Some(db_version) {
            return Ok(false);
        }
        Ok(
            registry_store::TrustRepo::scanner_state(&self.store, adapter)
                .await?
                .is_some_and(|s| s.db_epoch != db_version),
        )
    }

    /// Writes each report as a blob and returns the envelope to store,
    /// its `reports` replaced by `report_blobs: [{media_type, digest,
    /// size}]`.
    async fn store_reports(&self, env: &Envelope, result: &Value) -> Result<Value> {
        let mut stored = result.clone();
        if env.reports.is_empty() {
            return Ok(stored);
        }
        let now = self.clock.now();
        let mut rows = Vec::new();
        let mut refs = Vec::new();
        for report in &env.reports {
            let bytes = report.bytes().ok_or_else(|| result_invalid("reports"))?;
            let blob = self.blobs.put_doc(bytes::Bytes::from(bytes)).await?;
            let size = i64::try_from(blob.size()).unwrap_or(i64::MAX);
            rows.push(Blob {
                digest: blob.digest(),
                size,
                created_at: now,
            });
            refs.push(serde_json::json!({
                "media_type": report.media_type,
                "digest": blob.digest().to_string(),
                "size": size,
            }));
        }
        self.store.put_blobs(&rows).await?;
        // The bytes are blobs now; the verdict keeps where they are, under
        // a key of its own, so the stored envelope still reads as v1.
        if let Some(obj) = stored.as_object_mut() {
            obj.remove("reports");
            obj.insert("report_blobs".to_owned(), Value::from(refs));
        }
        Ok(stored)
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
        let mut payload = if j.kind == kind::BUILD {
            registry_build::home::payload(j)
        } else {
            j.payload.clone()
        };
        // The registration's egress as it is now (story 3.4 review F15):
        // the adapter checks where it sends content against these.
        if j.kind == kind::SCAN
            && let Some(s) = payload["adapter"]
                .as_str()
                .and_then(|a| self.lifecycle.scanner(a))
        {
            payload["egress"] = serde_json::Value::from(s.egress.as_str());
            payload["egress_hosts"] = serde_json::json!(s.egress_hosts);
        }
        // E06: a build reads its source and each dependency by a URL
        // issued for this job, valid as long as a scan's.
        if let Some(signer) = self.repos.signer()
            && j.kind == kind::BUILD
        {
            let margin = i64::try_from(self.url_margin.as_millis()).unwrap_or(0);
            let exp = self
                .clock
                .now()
                .saturating_add(j.timeout_ms)
                .saturating_add(margin);
            let id = j.id.to_string();
            let sign = |input: &mut Value| {
                if let Some(digest) = input["digest"]
                    .as_str()
                    .and_then(|d| d.parse::<registry_types::Digest>().ok())
                {
                    input["blob_url"] =
                        Value::from(signer.url(self.repos.public_url(), digest, &id, exp));
                }
            };
            sign(&mut payload["source"]);
            if let Some(deps) = payload["deps"].as_array_mut() {
                deps.iter_mut().for_each(sign);
            }
        }
        if let (Some(signer), Some(digest)) = (self.repos.signer(), j.subject_digest)
            && j.kind == kind::SCAN
        {
            let margin = i64::try_from(self.url_margin.as_millis()).unwrap_or(0);
            let exp = if self.test_expired_url() {
                self.clock.now().saturating_sub(1000)
            } else {
                self.clock
                    .now()
                    .saturating_add(j.timeout_ms)
                    .saturating_add(margin)
            };
            payload["blob_url"] = serde_json::Value::from(signer.url(
                self.repos.public_url(),
                digest,
                &j.id.to_string(),
                exp,
            ));
        }
        payload
    }

    /// The lease-time egress re-check (AD-60, INV-10): a `content`
    /// adapter's scan whose digest no eligible repository holds any more
    /// (made private, opt-in removed) is moved to `dead` with
    /// `jobs.egress_refused` instead of being handed out; the dead-scan
    /// path then fails closed what waits on it.
    ///
    /// The class is the registration's as it is now (a registration
    /// changed to `content` after the job was queued is checked); an
    /// adapter no longer registered is judged by the class its job was
    /// queued with, and is never eligible (review F7).
    async fn egress_refused(&self, j: &Job) -> Result<bool> {
        if j.kind != kind::SCAN {
            return Ok(false);
        }
        let (Some(digest), Some(adapter)) = (j.subject_digest, j.payload["adapter"].as_str())
        else {
            return Ok(false);
        };
        let content = self.lifecycle.scanner(adapter).map_or_else(
            || j.payload["egress"].as_str() == Some("content"),
            |s| s.egress == Egress::Content,
        );
        if !content {
            return Ok(false);
        }
        if self.lifecycle.content_eligible(digest, adapter).await? {
            return Ok(false);
        }
        let dead = self
            .store
            .kill_job(
                j.id,
                j.fencing,
                RegistryCode::JobsEgressRefused.as_str(),
                self.clock.now(),
            )
            .await?;
        tracing::warn!(job = %j.id, %adapter, "a content scan may no longer receive its file; moved to dead");
        after_dead(&self.lifecycle, &dead).await;
        Ok(true)
    }

    /// A build job whose inputs are no longer published where its source is
    /// (a dependency quarantined while it waited; story 6.1 review F69):
    /// moved to `dead` with `build.inputs_unpublished` (nothing is recorded
    /// against its key) and its source planned again, whose fresh closure
    /// re-arms the key's job.
    async fn inputs_unpublished(&self, j: &Job, fencing: i64, digests: &[String]) -> Result<()> {
        let error = format!(
            "{} {}",
            RegistryCode::BuildInputsUnpublished.as_str(),
            serde_json::json!({ "digests": digests })
        );
        self.store
            .kill_job(j.id, fencing, &error, self.clock.now())
            .await?;
        tracing::warn!(job = %j.id, ?digests, "a build's inputs are no longer published; moved to dead and planned again");
        if let Some(source) = j.subject_digest {
            let ob = self.builds.replan(source).await?;
            self.store.write_outbox(ob, self.clock.now()).await?;
        }
        Ok(())
    }

    /// The lease-time check of a build job's inputs (F69): `true` when it
    /// was moved to `dead` instead of being handed out.
    async fn build_inputs_refused(&self, j: &Job) -> Result<bool> {
        if j.kind != kind::BUILD {
            return Ok(false);
        }
        match self.builds.unpublished_inputs(j).await? {
            None => Ok(false),
            Some(digests) => {
                self.inputs_unpublished(j, j.fencing, &digests).await?;
                Ok(true)
            }
        }
    }

    /// A rescan of an epoch the adapter has moved past (AD-62: a newer
    /// epoch supersedes a run; its unstarted jobs are skipped at lease):
    /// completed `skipped` instead of handed out. Returns whether it was.
    async fn superseded(&self, j: &Job) -> Result<bool> {
        if j.kind != kind::SCAN || j.payload["cause"] != "rescan" {
            return Ok(false);
        }
        let Some(adapter) = j.payload["adapter"].as_str() else {
            return Ok(false);
        };
        let Some(now) = registry_store::TrustRepo::scanner_state(&self.store, adapter).await?
        else {
            return Ok(false);
        };
        if j.payload["db_epoch"] == now.db_epoch.as_str() {
            return Ok(false);
        }
        self.jobs
            .complete(
                j,
                j.fencing,
                &j.idempotency_key,
                Some(serde_json::json!({ "skipped": "superseded", "db_epoch": now.db_epoch })),
                Outbox::new(),
            )
            .await?;
        Ok(true)
    }

    /// Whether the work of a leased job is no longer needed: a scan whose
    /// digest no decision waits on any more. A rescan (or a manual one) is
    /// never called off: it re-judges what is already decided (AD-62).
    async fn cancelled(&self, j: &Job) -> Result<bool> {
        if j.kind != kind::SCAN {
            return Ok(false);
        }
        if matches!(j.payload["cause"].as_str(), Some("rescan" | "manual")) {
            return Ok(false);
        }
        // An advisory verdict is recorded whenever it arrives (R1), so an
        // advisory scan is never called off.
        let advisory = j.payload["adapter"]
            .as_str()
            .and_then(|a| self.lifecycle.scanner(a))
            .is_some_and(|s| !s.required);
        if advisory {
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

    /// The build cost caps of the next lease attempt (E06 story 6.2):
    /// `build.max_concurrent` and the targets' own caps always; past `build.daily_cpu_hours` today
    /// (UTC), only the hosted and on-demand bands. The full sweep (story
    /// 6.5) stops earlier, at three quarters of the day's budget and at the
    /// last free slot: what it spent and holds is not there for a ranking,
    /// a new target's backlog or a publication that comes later that day.
    fn build_cap(
        &self,
    ) -> impl Fn() -> BoxFuture<'static, Option<registry_store::LeaseCap>> + Send + Sync + use<>
    {
        let (store, clock) = (self.store.clone(), self.clock.clone());
        let cfg = self.builds.config();
        let max_leased = cfg.max_concurrent.and_then(|m| usize::try_from(m).ok());
        // Story 6.5: each target's own cap, by the capability its jobs
        // require (`build:<target>:…`).
        let per_capability: Vec<(String, usize)> = cfg
            .targets
            .iter()
            .filter_map(|t| {
                let max = usize::try_from(t.max_concurrent?).ok()?;
                Some((format!("{}:{}:", kind::BUILD, t.name), max))
            })
            .collect();
        let budget_ms = cfg.daily_cpu_hours.map(|h| (h * 3_600_000.0) as i64);
        // An attempt begun the day before counts from midnight (F229).
        let lookback = cfg.timeout_ms;
        move || {
            let (store, clock) = (store.clone(), clock.clone());
            let per_capability = per_capability.clone();
            Box::pin(async move {
                let mut max_priority = None;
                if let Some(budget) = budget_ms {
                    let now = clock.now();
                    let day = registry_types::time::utc_midnight(now);
                    match registry_store::BuildRepo::build_cpu_ms(&store, day, now, lookback).await
                    {
                        Ok(used) if used >= budget => {
                            max_priority = Some(registry_types::event::priority::BUILD_ON_DEMAND);
                        }
                        Ok(used) if used >= budget - budget / 4 => {
                            max_priority = Some(registry_types::event::priority::BUILD_SWEEP - 1);
                        }
                        Ok(_) => {}
                        // Unknown spend: the budget holds (ranked waits).
                        Err(e) => {
                            tracing::warn!(error = %e, "reading the day's build CPU time failed; ranked builds wait");
                            max_priority = Some(registry_types::event::priority::BUILD_ON_DEMAND);
                        }
                    }
                }
                Some(registry_store::LeaseCap {
                    kind: kind::BUILD.to_owned(),
                    max_leased,
                    max_priority,
                    spare_from: Some(registry_types::event::priority::BUILD_SWEEP),
                    per_capability,
                })
            })
        }
    }

    /// Leases for a caller limited to `pools`.
    pub async fn lease_in(&self, req: LeaseRequest, pools: Pools) -> Result<Vec<LeasedJob>> {
        let wait = check_lease_request(&req)?;
        let max = usize::try_from(req.max).unwrap_or(1);
        let jobs = if req.kinds.iter().any(|k| k == kind::BUILD) {
            let cap = self.build_cap();
            self.jobs
                .lease_capped(
                    &req.kinds,
                    &req.capabilities,
                    max,
                    &req.worker,
                    wait,
                    pools.as_deref(),
                    &cap,
                )
                .await?
        } else {
            self.jobs
                .lease(
                    &req.kinds,
                    &req.capabilities,
                    max,
                    &req.worker,
                    wait,
                    pools.as_deref(),
                )
                .await?
        };
        let ttl = i64::try_from(self.jobs.config().lease_ttl.as_millis()).unwrap_or(i64::MAX);
        let mut granted = Vec::with_capacity(jobs.len());
        for j in jobs {
            match self.superseded(&j).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(job = %j.id, code = %e.code, error = %e.message, "the epoch check failed; the job is leased");
                }
            }
            match self.egress_refused(&j).await {
                Ok(true) => {}
                Ok(false) => match self.build_inputs_refused(&j).await {
                    Ok(true) => {}
                    Ok(false) => granted.push(j),
                    Err(e) => {
                        tracing::warn!(job = %j.id, code = %e.code, error = %e.message, "the build inputs check failed; the job is held back");
                    }
                },
                // Not handed out (egress fails closed), and not the whole
                // batch's error: the others are leased already. This one's
                // lease runs out and it is checked again (review F17).
                Err(e) => {
                    tracing::warn!(job = %j.id, code = %e.code, error = %e.message, "the egress check failed; the job is held back");
                }
            }
        }
        if let Ok(mut at) = self.leased_at.lock() {
            let now = self.clock.now();
            // A bounded map: entries of results posted elsewhere go.
            if at.len() > 10_000 {
                at.clear();
            }
            for j in granted.iter().filter(|j| j.kind == kind::SCAN) {
                at.insert(j.id, now);
            }
        }
        // E06 story 6.2: each build attempt counts against the day's
        // CPU-hour budget from its grant.
        let cpus = i64::from(self.builds.config().cpus);
        for j in granted.iter().filter(|j| j.kind == kind::BUILD) {
            if let Err(e) = registry_store::BuildRepo::start_build_attempt(
                &self.store,
                j.id,
                j.fencing,
                cpus,
                j.timeout_ms,
                self.clock.now(),
            )
            .await
            {
                tracing::warn!(job = %j.id, error = %e, "recording a build attempt failed");
            }
        }
        Ok(granted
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

    /// A refused heartbeat's error with why it was refused (E06 story 6.3,
    /// deferred ci-podman-crit5-leaselost), logged here as the worker logs
    /// it: `expired` (the lease ran out, the job was reaped or not yet),
    /// `fencing` (the job was leased again: another fencing number holds
    /// it), or `ended` (the job finished meanwhile).
    async fn refused_heartbeat(&self, id: JobId, fencing: i64, e: Error) -> Error {
        let now = self.clock.now();
        let Ok(Some(j)) = self.store.job(id).await else {
            return e;
        };
        let reason = if j.fencing != fencing {
            "fencing"
        } else if j.state == JobState::Leased
            // A finished job keeps the error of an earlier attempt.
            || (j.state != JobState::Done && j.last_error.as_deref() == Some("lease expired"))
        {
            "expired"
        } else {
            "ended"
        };
        let expires = j.lease_expires_at.map(rfc3339);
        tracing::warn!(
            job = %j.id,
            kind = %j.kind,
            fencing,
            current_fencing = j.fencing,
            state = j.state.as_str(),
            reason,
            lease_expires_at = expires.as_deref().unwrap_or(""),
            last_error = j.last_error.as_deref().unwrap_or(""),
            now = %rfc3339(now),
            event = "jobs.heartbeat_refused",
            "a heartbeat was refused"
        );
        Error::new(RegistryCode::JobsLeaseLost, "the lease was lost").with_detail(
            serde_json::json!({
                "current_fencing": j.fencing,
                "reason": reason,
                "lease_expires_at": expires,
            }),
        )
    }

    /// A heartbeat by a caller limited to `pools`.
    pub async fn heartbeat_in(&self, job: &str, fencing: i64, pools: &Pools) -> Result<Heartbeat> {
        self.heartbeat_for(job, fencing, pools, &None).await
    }

    /// A heartbeat by a caller limited to `pools` and, for a scan job, to
    /// the adapters `scanners` names (`None`: any): as for results (story
    /// 3.3 review F11), a worker keeps alive only the leases of the
    /// adapters its token answers for (story 3.4 review F18).
    pub async fn heartbeat_for(
        &self,
        job: &str,
        fencing: i64,
        pools: &Pools,
        scanners: &Option<Vec<String>>,
    ) -> Result<Heartbeat> {
        let id = job_id(job)?;
        let v = self.visible_job(id, pools).await?;
        Self::answers_for(&v, scanners)?;
        let j = match self.jobs.heartbeat(id, fencing).await {
            Ok(j) => j,
            Err(e) if e.code == RegistryCode::JobsLeaseLost => {
                return Err(self.refused_heartbeat(id, fencing, e).await);
            }
            Err(e) => return Err(e),
        };
        Ok(Heartbeat {
            lease_expires_at: rfc3339(j.lease_expires_at.unwrap_or_default()),
            cancel: self.cancelled(&j).await?,
        })
    }

    /// A result posted by a caller limited to `pools`, and, for a scan
    /// job, to the adapters `scanners` names (`None`: any; story 3.3
    /// review F11): a worker records verdicts only for the adapter its
    /// token answers for.
    pub async fn result_in(
        &self,
        job: &str,
        r: JobResult,
        pools: &Pools,
        scanners: &Option<Vec<String>>,
    ) -> Result<ResultStatus> {
        let j = self.visible_job(job_id(job)?, pools).await?;
        Self::answers_for(&j, scanners)?;
        self.post_result(job, r).await
    }

    /// A build job's output (`PUT /jobs/{id}/outputs`, build-job.yaml) by
    /// a caller limited to `pools`: stored and recorded as the job's while
    /// `fencing` holds its lease.
    pub async fn put_output_in(
        &self,
        job: &str,
        fencing: i64,
        pools: &Pools,
        body: registry_repo::ByteStream,
    ) -> Result<registry_worker_kit::build::Output> {
        let j = self.visible_job(job_id(job)?, pools).await?;
        self.builds.put_output(&j, fencing, body).await
    }

    /// `403` unless a scan job's adapter is one of `scanners` (`None`:
    /// any).
    fn answers_for(j: &Job, scanners: &Option<Vec<String>>) -> Result<()> {
        if j.kind == kind::SCAN
            && let Some(s) = scanners
        {
            let adapter = j.payload["adapter"].as_str().unwrap_or_default();
            if !s.iter().any(|n| n == adapter) {
                return Err(registry_auth::caller::forbidden(
                    registry_auth::Action::JobsLease,
                    &registry_auth::Target::Scanner(adapter),
                ));
            }
        }
        Ok(())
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
            self.test_blob_delay().await;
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
            let disk = |e: std::io::Error| {
                Error::new(
                    RegistryCode::DataUnavailable,
                    format!("a temporary file in {}: {e}", self.scratch.display()),
                )
            };
            let spool = async {
                let file = registry_repo::texts::scratch_file(&self.scratch).map_err(disk)?;
                let mut file = tokio::fs::File::from_std(file);
                while let Some(chunk) = body.stream.next().await {
                    file.write_all(&chunk.map_err(io)?).await.map_err(disk)?;
                }
                file.flush().await.map_err(disk)?;
                file.rewind().await.map_err(disk)?;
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

    fn put_output(
        &self,
        job: &str,
        fencing: i64,
        file: std::fs::File,
    ) -> BoxFuture<'_, Result<registry_worker_kit::build::Output>> {
        let job = job.to_owned();
        Box::pin(async move {
            use futures_util::StreamExt;
            let file = tokio::fs::File::from_std(file);
            let stream = tokio_util_stream(file).boxed();
            self.put_output_in(&job, fencing, &None, stream).await
        })
    }

    /// An embedded adapter's announcement (AD-62), as itself.
    fn announce(
        &self,
        name: &str,
        version: &str,
        db_epoch: &str,
    ) -> BoxFuture<'_, Result<registry_worker_kit::Announced>> {
        let (name, version, db_epoch) = (name.to_owned(), version.to_owned(), db_epoch.to_owned());
        Box::pin(async move {
            let (changed, run) = self
                .lifecycle
                .announce(
                    &registry_types::Principal::worker(&name),
                    &name,
                    &version,
                    &db_epoch,
                )
                .await?;
            Ok(registry_worker_kit::Announced {
                changed,
                rescan_run: run.map(|r| r.to_string()),
            })
        })
    }
}

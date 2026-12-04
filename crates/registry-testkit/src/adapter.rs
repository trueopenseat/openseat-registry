//! The embedded `none`-class stub scanner adapter. It has no egress: it
//! reads the job's bytes by their signed URL only to check the digest, and
//! its verdict comes from the artifact's facts (`STUB.toml` `verdict`,
//! `scan_delay_ms`), so tests steer it. It answers with the full v1 result
//! envelope (result-envelope.schema.json), and `unsupported` for a media
//! type other than the stub type's. A scripted stub ([`Script`]) answers
//! as told instead, under any adapter name (advisory and egress tests).

use crate::stub::STUB_MEDIA_TYPE;
use registry_worker_kit::envelope::{Envelope, Finding, FindingKind, Severity, malware};

use registry_worker_kit::{JobOutcome, JobResult, LeaseClient, LeaseRequest, LeasedJob};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// A fixed answer, for tests that need an adapter other than the stub's
/// facts to steer: its verdict, a delay, or a failure on every attempt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Script {
    /// `clean`, `findings` or `malicious`; `None`: from the facts.
    pub verdict: Option<String>,
    /// Waits this long first (heartbeating).
    pub delay: Option<Duration>,
    /// Waits this long for a file whose facts name this package, before
    /// `delay` (a load run whose scans straddle a hold).
    pub delays: std::collections::BTreeMap<String, Duration>,
    /// Every attempt fails (`outcome: failed`).
    pub fail: bool,
}

/// The findings a stub verdict stands for. A `findings` verdict is one
/// finding: by default of kind `policy` (which the default policy denies,
/// so "findings → rejected" holds as in E01), or as the archive's facts
/// say (`finding_kind`, `severity`, `finding_id`; story 3.2).
fn findings_for(verdict: &str, extra: &serde_json::Value) -> Vec<Finding> {
    let text = |k: &str, d: &str| extra[k].as_str().unwrap_or(d).to_owned();
    match verdict {
        "malicious" => vec![malware(
            "STUB-MAL-1",
            "the stub archive declares itself malicious",
        )],
        "findings" => vec![Finding {
            id: text("finding_id", "STUB-VULN-1"),
            aliases: Vec::new(),
            // A fixture typo is the fixture's bug: never silently a
            // (denied) `policy` finding (review R73).
            kind: parsed::<FindingKind>("finding_kind", &text("finding_kind", "policy")),
            severity: parsed::<Severity>("severity", &text("severity", "high")),
            cvss: None,
            location: None,
            message: "the stub archive declares a finding".to_owned(),
            fixed_in: Vec::new(),
            url: None,
            stage: None,
            extra: serde_json::Map::new(),
        }],
        _ => Vec::new(),
    }
}

/// A STUB.toml enum value, or a panic naming the bad one.
fn parsed<T: serde::de::DeserializeOwned>(key: &str, value: &str) -> T {
    serde_json::from_value(serde_json::json!(value))
        .unwrap_or_else(|_| panic!("STUB.toml {key} = {value:?} is not a valid value"))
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
    script: Option<Script>,
    /// Jobs leased at once (each answered in turn).
    lease_max: u32,
}

impl StubAdapter {
    pub fn new(client: Arc<dyn LeaseClient>, name: &str, version: &str, worker: &str) -> Self {
        Self {
            client,
            name: name.to_owned(),
            version: version.to_owned(),
            worker: worker.to_owned(),
            script: None,
            lease_max: 4,
        }
    }

    /// Leases at most `n` jobs at a time (default 4): one per adapter makes
    /// a fleet of adapters scan in parallel.
    #[must_use]
    pub fn leasing(mut self, n: u32) -> Self {
        self.lease_max = n.max(1);
        self
    }

    /// Answers as `script` says instead of from the facts.
    #[must_use]
    pub fn scripted(mut self, script: Script) -> Self {
        self.script = Some(script);
        self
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
                max: self.lease_max,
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
                    // A slow read keeps its lease too (the kit's
                    // `heartbeat` scenario slows blob reads).
                    let read = self
                        .client
                        .read_blob(url, registry_worker_kit::BlobLimits::for_job(&job));
                    tokio::pin!(read);
                    let ttl = u64::try_from(job.lease_ttl_ms).unwrap_or(60_000).max(3);
                    let every = Duration::from_millis(ttl / 3);
                    let mut beat =
                        tokio::time::interval_at(tokio::time::Instant::now() + every, every);
                    let read = loop {
                        tokio::select! {
                            r = &mut read => break r,
                            _ = beat.tick() => {
                                if let Err(e) = self.client.heartbeat(&job.id, job.fencing).await {
                                    tracing::warn!(job = %job.id, error = %e, "stub adapter heartbeat failed");
                                }
                            }
                        }
                    };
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
                let script = self.script.clone().unwrap_or_default();
                let verdict = script
                    .verdict
                    .clone()
                    .unwrap_or_else(|| extra["verdict"].as_str().unwrap_or("clean").to_owned());
                let named = job.payload["facts"]["name"]
                    .as_str()
                    .and_then(|n| script.delays.get(n))
                    .copied();
                let delay = named.or(script.delay).unwrap_or(Duration::from_millis(
                    extra["scan_delay_ms"].as_u64().unwrap_or(0),
                ));
                if !delay.is_zero() {
                    match self.scan_for(&job, delay, &mut stop).await {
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
                if script.fail {
                    let failed = JobResult {
                        fencing: job.fencing,
                        idempotency_key: job.idempotency_key.clone(),
                        outcome: JobOutcome::Failed,
                        result: None,
                        error: Some(registry_worker_kit::JobError {
                            code: "stub.scripted_failure".to_owned(),
                            message: "this stub is scripted to fail".to_owned(),
                        }),
                    };
                    let _ = self.client.result(&job.id, failed).await;
                    continue;
                }
                // The stub holds no data: it answers at the epoch its job
                // was keyed at (the announced one), so its answer is never
                // stale (story 3.3 review F4).
                let epoch = job.payload["db_epoch"].as_str().unwrap_or("0").to_owned();
                let envelope = Envelope::for_job(&job, &self.name, &self.version, &epoch);
                let envelope = if self.script.is_none()
                    && job.payload["media_type"].as_str() != Some(STUB_MEDIA_TYPE)
                {
                    envelope.unsupported("the stub adapter scans stub archives only")
                } else {
                    envelope.completed(findings_for(&verdict, extra))
                };
                let result = envelope.into_result(&job);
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
    use serde_json::json;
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

        fn announce(
            &self,
            _: &str,
            _: &str,
            _: &str,
        ) -> registry_worker_kit::BoxFuture<
            '_,
            registry_types::Result<registry_worker_kit::Announced>,
        > {
            Box::pin(async {
                Ok(registry_worker_kit::Announced {
                    changed: false,
                    rescan_run: None,
                })
            })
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

#[cfg(test)]
mod fixture_tests {
    use super::*;

    #[test]
    fn stub_findings_follow_the_facts() {
        let f = findings_for(
            "findings",
            &serde_json::json!({ "finding_kind": "vuln", "severity": "critical", "finding_id": "CVE-1" }),
        );
        assert_eq!(f[0].kind, FindingKind::Vuln);
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].id, "CVE-1");
        assert_eq!(
            findings_for("findings", &serde_json::json!({}))[0].kind,
            FindingKind::Policy
        );
    }

    /// Review R73: a typo in a fixture is not a silent `policy` finding.
    #[test]
    #[should_panic(expected = "finding_kind")]
    fn a_fixture_typo_is_refused() {
        findings_for(
            "findings",
            &serde_json::json!({ "finding_kind": "vulnerability" }),
        );
    }
}

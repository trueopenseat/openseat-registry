//! The lease loop of an adapter that wraps a scanning tool (arch-epic E03
//! AD-70, AD-71): GuardDog, SkillSpector and the push bridge share it.
//!
//! A [`ScanWorker`] serves one or more registrations ([`Stage`]s, one per
//! `[scanners.<name>]`; AD-59 registers an adapter once per egress class).
//! It announces each stage's `(version, db_epoch)` before it leases
//! anything (scanner-adapter.yaml `epochs`), leases `adapter:<name>` jobs,
//! reads each job's bytes only through its signed URL into a temporary
//! file, checks they are the job's digest, and hands them to the [`Scan`]
//! under the job's timeout while heartbeating every third of the lease
//! (a heartbeat answering `cancel` ends the work `cancelled`). A result the
//! registry refuses (a lost lease) is dropped, never retried as new work.

use crate::envelope::Envelope;
use crate::{BlobLimits, BoxFuture, JobError, JobOutcome, JobResult, LeaseClient, LeasedJob};
use sha2::Digest as _;
use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// One registration a worker answers for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stage {
    /// The registration name (`[scanners.<name>]`).
    pub name: String,
    /// The adapter version it announces and reports.
    pub version: String,
    /// The data epoch it announces and answers with (`scanner.db_version`).
    pub db_epoch: String,
}

/// Why a scan attempt failed: a job failure (retried, then dead).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub code: String,
    pub message: String,
}

impl Failure {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
        }
    }
}

/// What a tool adapter does with one job.
pub trait Scan: Send + Sync + 'static {
    /// `Some(why)` when the stage cannot scan this job at all (its media
    /// type): answered `unsupported` without reading the bytes.
    fn unsupported(&self, stage: &Stage, job: &LeasedJob) -> Option<String>;

    /// Scans the job's bytes (`bytes`, rewound, already checked to be the
    /// job's digest) for `stage`. Dropping the future must stop the work
    /// (a tool process is killed): it is dropped at the job's timeout and
    /// on a heartbeat `cancel`.
    fn scan(
        &self,
        stage: &Stage,
        job: &LeasedJob,
        bytes: std::fs::File,
    ) -> BoxFuture<'_, Result<Envelope, Failure>>;

    /// Reads the bytes itself instead (the push bridge hands the signed
    /// URL to its scanner): when true the worker neither reads nor checks
    /// them and `scan` gets an empty file.
    fn reads_bytes_itself(&self) -> bool {
        false
    }
}

/// A lease worker over a [`Scan`].
#[derive(Clone)]
pub struct ScanWorker {
    client: Arc<dyn LeaseClient>,
    stages: Vec<Stage>,
    worker: String,
    max: u32,
    prefix: String,
    scan: Arc<dyn Scan>,
}

fn result(job: &LeasedJob, outcome: JobOutcome, error: Option<JobError>) -> JobResult {
    JobResult {
        fencing: job.fencing,
        idempotency_key: job.idempotency_key.clone(),
        outcome,
        result: None,
        error,
    }
}

/// The failed result of `job`.
pub fn failed(job: &LeasedJob, code: &str, message: impl Into<String>) -> JobResult {
    result(
        job,
        JobOutcome::Failed,
        Some(JobError {
            code: code.to_owned(),
            message: message.into().chars().take(2000).collect(),
        }),
    )
}

/// The job's timeout.
pub fn job_timeout(job: &LeasedJob) -> Duration {
    Duration::from_millis(u64::try_from(job.timeout_ms).unwrap_or(0).max(1))
}

/// `sha256:<hex>` of a file, read from its start; leaves it rewound.
pub fn file_digest(file: &mut std::fs::File) -> std::io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(format!("sha256:{}", hex::encode(h.finalize())))
}

impl ScanWorker {
    /// `prefix` names its error codes (`<prefix>.blob_unreadable`,
    /// `<prefix>.digest_mismatch`, `<prefix>.timeout`); `max` is how many
    /// jobs it works on at once.
    pub fn new(
        client: Arc<dyn LeaseClient>,
        stages: Vec<Stage>,
        worker: &str,
        prefix: &str,
        max: u32,
        scan: Arc<dyn Scan>,
    ) -> Self {
        Self {
            client,
            stages,
            worker: worker.to_owned(),
            max: max.max(1),
            prefix: prefix.to_owned(),
            scan,
        }
    }

    pub fn stages(&self) -> &[Stage] {
        &self.stages
    }

    fn code(&self, what: &str) -> String {
        format!("{}.{what}", self.prefix)
    }

    /// The job's bytes by its signed URL, checked against its digest.
    async fn bytes(&self, job: &LeasedJob) -> Result<std::fs::File, Failure> {
        let unreadable = |m: String| Failure::new(&self.code("blob_unreadable"), m);
        let Some(url) = job.payload["blob_url"].as_str() else {
            return Err(unreadable("the job carries no blob URL".to_owned()));
        };
        let want = job.payload["digest"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let file = self
            .client
            .read_blob(url, BlobLimits::for_job(job))
            .await
            .map_err(|e| unreadable(e.to_string()))?;
        let (file, got) = tokio::task::spawn_blocking(move || {
            let mut f = file;
            let d = file_digest(&mut f)?;
            Ok::<_, std::io::Error>((f, d))
        })
        .await
        .map_err(|e| unreadable(e.to_string()))?
        .map_err(|e| unreadable(e.to_string()))?;
        if got != want {
            return Err(Failure::new(
                &self.code("digest_mismatch"),
                format!("the blob URL gave {got}, not {want}"),
            ));
        }
        Ok(file)
    }

    /// Answers one job for `stage`, within its timeout.
    pub async fn answer(&self, stage: &Stage, job: &LeasedJob) -> JobResult {
        if let Some(why) = self.scan.unsupported(stage, job) {
            return Envelope::for_job(job, &stage.name, &stage.version, &stage.db_epoch)
                .unsupported(&why)
                .into_result(job);
        }
        let work = async {
            let file = if self.scan.reads_bytes_itself() {
                tempfile::tempfile().map_err(|e| Failure::new(&self.code("io"), e.to_string()))?
            } else {
                self.bytes(job).await?
            };
            self.scan.scan(stage, job, file).await
        };
        match tokio::time::timeout(job_timeout(job), work).await {
            Ok(Ok(env)) => env.into_result(job),
            Ok(Err(f)) => failed(job, &f.code, f.message),
            Err(_) => failed(job, &self.code("timeout"), "the scan ran past its timeout"),
        }
    }

    /// Answers one job while keeping its lease (a heartbeat every third of
    /// the lease TTL); a heartbeat answering `cancel` ends it `cancelled`.
    pub async fn work(&self, stage: &Stage, job: &LeasedJob) -> JobResult {
        let ttl = u64::try_from(job.lease_ttl_ms).unwrap_or(0);
        let every = Duration::from_millis((ttl / 3).max(50));
        let answer = self.answer(stage, job);
        tokio::pin!(answer);
        loop {
            tokio::select! {
                r = &mut answer => return r,
                () = tokio::time::sleep(every) => {
                    match self.client.heartbeat(&job.id, job.fencing).await {
                        Ok(h) if h.cancel => return result(job, JobOutcome::Cancelled, None),
                        Ok(_) => {}
                        // The lease is gone (re-leased under another fencing
                        // number, or the job ended): the work stops, and
                        // the tool with it (push-bridge.yaml `lease_lost`:
                        // drop the job). Its result would be refused.
                        Err(e) if lease_lost(&e) => {
                            tracing_warn(&format!("job {}: lease lost: {e}; dropping it", job.id));
                            return failed(job, &self.code("lease_lost"), e.to_string());
                        }
                        Err(e) => tracing_warn(&format!("job {}: heartbeat failed: {e}", job.id)),
                    }
                }
            }
        }
    }

    /// Announces every stage, retrying until each is taken; `false` when
    /// `stop` turned true first.
    async fn announce_all(&self, stop: &mut watch::Receiver<bool>) -> bool {
        for s in &self.stages {
            loop {
                match self.client.announce(&s.name, &s.version, &s.db_epoch).await {
                    Ok(_) => break,
                    Err(e) => tracing_warn(&format!(
                        "{}: could not announce epoch {}: {e}; trying again",
                        s.name, s.db_epoch
                    )),
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(500)) => {}
                    _ = stop.changed() => return false,
                }
                if *stop.borrow() {
                    return false;
                }
            }
        }
        true
    }

    /// Leases and answers jobs until `stop` turns true. Nothing is leased
    /// before every stage's epoch is announced (a result at an epoch the
    /// registry does not know would be refused as stale).
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        if !self.announce_all(&mut stop).await {
            return;
        }
        let capabilities: Vec<String> = self
            .stages
            .iter()
            .map(|s| format!("adapter:{}", s.name))
            .collect();
        // Jobs in hand. A free slot is leased again as soon as it frees,
        // whatever the others still take (no head-of-line blocking).
        let mut batch = tokio::task::JoinSet::new();
        while !*stop.borrow() {
            while batch.try_join_next().is_some() {}
            let free = self
                .max
                .saturating_sub(u32::try_from(batch.len()).unwrap_or(u32::MAX));
            if free == 0 {
                tokio::select! {
                    _ = batch.join_next() => {}
                    _ = stop.changed() => break,
                }
                continue;
            }
            let req = crate::LeaseRequest {
                kinds: vec!["scan".to_owned()],
                capabilities: capabilities.clone(),
                max: free,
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
                    tracing_warn(&format!("could not lease: {e}"));
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_millis(250)) => {}
                        _ = stop.changed() => break,
                    }
                    continue;
                }
            };
            for job in jobs {
                let me = self.clone();
                batch.spawn(async move {
                    let adapter = job.payload["adapter"].as_str().unwrap_or_default();
                    let r = match me.stages.iter().find(|s| s.name == adapter) {
                        Some(stage) => me.work(stage, &job).await,
                        None => failed(
                            &job,
                            &me.code("not_served"),
                            format!("this worker does not serve adapter `{adapter}`"),
                        ),
                    };
                    if let Err(e) = me.client.result(&job.id, r).await {
                        tracing_warn(&format!("job {}: the result was not taken: {e}", job.id));
                    }
                });
            }
        }
        while batch.join_next().await.is_some() {}
    }
}

/// Whether a heartbeat error says the lease is gone (`jobs.lease_lost`,
/// `jobs.not_found`), not that the registry is briefly unreachable.
fn lease_lost(e: &registry_types::Error) -> bool {
    matches!(
        e.code,
        registry_types::RegistryCode::JobsLeaseLost | registry_types::RegistryCode::JobsNotFound
    )
}

/// Warnings go to stderr (the worker kit has no logging dependency; the
/// adapter binaries capture stderr).
fn tracing_warn(m: &str) {
    eprintln!("warn: {m}");
}

/// What a tool run printed and how it ended.
#[derive(Debug)]
pub struct ToolRun {
    pub status: std::process::ExitStatus,
    pub stdout: Vec<u8>,
    /// The last 4 KiB of stderr.
    pub stderr_tail: String,
}

/// The process group of a tool run: every process it started is killed
/// when the run ends, however it ends (the tool exited, its output was too
/// large, or the future was dropped at the job's timeout or on cancel).
/// GuardDog and SkillSpector start sub-processes (semgrep, Python workers,
/// model clients) that would otherwise outlive the job, still reading its
/// bytes and holding the tool's pipes open.
struct Group(Option<nix::unistd::Pid>);

impl Group {
    fn kill(&self) {
        if let Some(pid) = self.0 {
            // ESRCH (the group is gone already) is fine.
            let _ = nix::sys::signal::killpg(pid, nix::sys::signal::Signal::SIGKILL);
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Runs a tool to completion: no stdin, stdout kept up to `max_stdout`
/// bytes (more is a failure), stderr's tail kept. The tool runs in a
/// process group of its own; the whole group is killed once the tool
/// exits, on too much output, and when the returned future is dropped
/// (the job's timeout or cancel).
pub async fn run_tool(
    mut cmd: tokio::process::Command,
    max_stdout: usize,
) -> Result<ToolRun, Failure> {
    use tokio::io::AsyncReadExt;
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| Failure::new("tool.not_started", format!("cannot start the tool: {e}")))?;
    let group = Group(
        child
            .id()
            .and_then(|p| i32::try_from(p).ok())
            .map(nix::unistd::Pid::from_raw),
    );
    let mut out = child.stdout.take().expect("piped stdout");
    let mut err = child.stderr.take().expect("piped stderr");
    let read_out = async {
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let n = out.read(&mut chunk).await?;
            if n == 0 {
                return Ok::<_, std::io::Error>((buf, false));
            }
            if buf.len() + n > max_stdout {
                // Nobody reads the rest: stop the tool, or it blocks
                // writing and its stderr never ends.
                group.kill();
                return Ok((buf, true));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    };
    let read_err = async {
        let mut tail: Vec<u8> = Vec::new();
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            let n = err.read(&mut chunk).await?;
            if n == 0 {
                return Ok::<_, std::io::Error>(tail);
            }
            tail.extend_from_slice(&chunk[..n]);
            if tail.len() > 4096 {
                tail.drain(..tail.len() - 4096);
            }
        }
    };
    let wait = async {
        let status = child.wait().await;
        // The tool is done: what it left running goes too, so the pipes
        // it shared end (what it wrote stays readable).
        group.kill();
        status
    };
    let io = |e: std::io::Error| Failure::new("tool.io", e.to_string());
    let (o, e, status) = tokio::join!(read_out, read_err, wait);
    let (stdout, over) = o.map_err(io)?;
    let stderr_tail = String::from_utf8_lossy(&e.map_err(io)?).into_owned();
    if over {
        return Err(Failure::new(
            "tool.output_too_large",
            format!("the tool printed more than {max_stdout} bytes"),
        ));
    }
    let status = status.map_err(io)?;
    Ok(ToolRun {
        status,
        stdout,
        stderr_tail,
    })
}

/// Truncates to at most `n` characters.
pub fn truncate(text: &str, n: usize) -> String {
    text.chars().take(n).collect()
}

/// The first 12 hex digits of SHA-256 of `text`: a stable short id part.
pub fn short_hash(text: &str) -> String {
    hex::encode(sha2::Sha256::digest(text.as_bytes()))[..12].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Announced, Heartbeat, LeaseRequest, ResultStatus};
    use registry_types::Result;
    use std::sync::Mutex;

    /// A lease client serving one job whose blob is `bytes`.
    struct One {
        job: Mutex<Option<LeasedJob>>,
        /// Jobs for the leases after the first, one per lease.
        more: Mutex<Vec<LeasedJob>>,
        bytes: Vec<u8>,
        cancel: bool,
        /// The heartbeat answers that the lease is lost.
        lost: bool,
        results: Mutex<Vec<JobResult>>,
        announced: Mutex<Vec<String>>,
    }

    impl LeaseClient for One {
        fn lease(&self, _: LeaseRequest) -> BoxFuture<'_, Result<Vec<LeasedJob>>> {
            let j = self.job.lock().unwrap().take().or_else(|| {
                let mut more = self.more.lock().unwrap();
                (!more.is_empty()).then(|| more.remove(0))
            });
            Box::pin(async move {
                if j.is_none() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Ok(j.into_iter().collect())
            })
        }
        fn heartbeat(&self, _: &str, _: i64) -> BoxFuture<'_, Result<Heartbeat>> {
            let cancel = self.cancel;
            let lost = self.lost;
            Box::pin(async move {
                if lost {
                    return Err(registry_types::Error::new(
                        registry_types::RegistryCode::JobsLeaseLost,
                        "the lease was lost",
                    ));
                }
                Ok(Heartbeat {
                    lease_expires_at: String::new(),
                    cancel,
                })
            })
        }
        fn result(&self, _: &str, r: JobResult) -> BoxFuture<'_, Result<ResultStatus>> {
            self.results.lock().unwrap().push(r);
            Box::pin(async { Ok(ResultStatus::Recorded) })
        }
        fn read_blob(&self, _: &str, _: BlobLimits) -> BoxFuture<'_, Result<std::fs::File>> {
            let b = self.bytes.clone();
            Box::pin(async move { crate::spool(&b[..], u64::MAX) })
        }
        fn announce(&self, n: &str, _: &str, e: &str) -> BoxFuture<'_, Result<Announced>> {
            self.announced.lock().unwrap().push(format!("{n}@{e}"));
            Box::pin(async {
                Ok(Announced {
                    changed: true,
                    rescan_run: None,
                })
            })
        }
    }

    struct Slow(Duration);

    impl Scan for Slow {
        fn unsupported(&self, _: &Stage, job: &LeasedJob) -> Option<String> {
            (job.payload["media_type"] == "x/other").then(|| "not mine".to_owned())
        }
        fn scan(
            &self,
            s: &Stage,
            job: &LeasedJob,
            _: std::fs::File,
        ) -> BoxFuture<'_, std::result::Result<Envelope, Failure>> {
            let env = Envelope::for_job(job, &s.name, &s.version, &s.db_epoch).completed(vec![]);
            let d = job.payload["sleep_ms"]
                .as_u64()
                .map_or(self.0, Duration::from_millis);
            Box::pin(async move {
                tokio::time::sleep(d).await;
                Ok(env)
            })
        }
    }

    fn job(bytes: &[u8], media: &str, timeout_ms: i64) -> LeasedJob {
        LeasedJob {
            id: "01890a5d-ac96-774b-bcce-b302099a8057".into(),
            kind: "scan".into(),
            pool: "scanners".into(),
            fencing: 4,
            attempt: 1,
            lease_expires_at: String::new(),
            lease_ttl_ms: 150,
            timeout_ms,
            idempotency_key: "k".into(),
            payload: serde_json::json!({
                "adapter": "t", "digest": format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes))),
                "blob_url": "http://x/-/blobs/sha256/y", "media_type": media,
            }),
        }
    }

    fn client(j: LeasedJob, bytes: &[u8], cancel: bool) -> Arc<One> {
        Arc::new(One {
            job: Mutex::new(Some(j)),
            more: Mutex::new(Vec::new()),
            bytes: bytes.to_vec(),
            cancel,
            lost: false,
            results: Mutex::new(Vec::new()),
            announced: Mutex::new(Vec::new()),
        })
    }

    fn stage() -> Stage {
        Stage {
            name: "t".into(),
            version: "1".into(),
            db_epoch: "e1".into(),
        }
    }

    async fn run_one(c: Arc<One>, scan: Duration) -> JobResult {
        let w = ScanWorker::new(c.clone(), vec![stage()], "w", "t", 2, Arc::new(Slow(scan)));
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(w.run(rx));
        for _ in 0..400 {
            let first = c.results.lock().unwrap().first().cloned();
            if let Some(r) = first {
                let _ = tx.send(true);
                let _ = task.await;
                return r;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no result");
    }

    #[tokio::test]
    async fn announces_then_answers_with_the_epoch() {
        let c = client(job(b"abc", "x/mine", 5000), b"abc", false);
        let r = run_one(c.clone(), Duration::from_millis(1)).await;
        assert_eq!(*c.announced.lock().unwrap(), ["t@e1"]);
        assert_eq!(r.outcome, JobOutcome::Done);
        let env = r.result.unwrap();
        assert_eq!(env["scanner"]["db_version"], "e1");
        assert_eq!(env["verdict"], "clean");
        assert_eq!(r.fencing, 4);
    }

    #[tokio::test]
    async fn a_wrong_digest_fails_the_attempt() {
        let mut j = job(b"abc", "x/mine", 5000);
        j.payload["digest"] = serde_json::json!(format!("sha256:{}", "0".repeat(64)));
        let r = run_one(client(j, b"abc", false), Duration::from_millis(1)).await;
        assert_eq!(r.outcome, JobOutcome::Failed);
        assert_eq!(r.error.unwrap().code, "t.digest_mismatch");
    }

    #[tokio::test]
    async fn uncovered_media_types_are_unsupported() {
        let r = run_one(
            client(job(b"abc", "x/other", 5000), b"abc", false),
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(r.outcome, JobOutcome::Done);
        assert_eq!(r.result.unwrap()["status"], "unsupported");
    }

    #[tokio::test]
    async fn a_scan_past_its_timeout_fails_and_a_cancel_ends_it() {
        let r = run_one(
            client(job(b"abc", "x/mine", 300), b"abc", false),
            Duration::from_secs(30),
        )
        .await;
        assert_eq!(r.error.unwrap().code, "t.timeout");
        let r = run_one(
            client(job(b"abc", "x/mine", 60_000), b"abc", true),
            Duration::from_secs(30),
        )
        .await;
        assert_eq!(r.outcome, JobOutcome::Cancelled);
    }

    #[tokio::test]
    async fn tools_run_with_bounded_output() {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", "printf hello; echo oops >&2; exit 3"]);
        let r = run_tool(c, 100).await.unwrap();
        assert_eq!(r.stdout, b"hello");
        assert_eq!(r.stderr_tail.trim(), "oops");
        assert_eq!(r.status.code(), Some(3));
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", "head -c 5000 /dev/zero"]);
        assert_eq!(
            run_tool(c, 100).await.unwrap_err().code,
            "tool.output_too_large"
        );
    }

    /// A [`Scan`] running a shell script as its tool (`$PIDFILE` set).
    struct Shell {
        script: String,
        pidfile: std::path::PathBuf,
    }

    impl Scan for Shell {
        fn unsupported(&self, _: &Stage, _: &LeasedJob) -> Option<String> {
            None
        }
        fn scan(
            &self,
            s: &Stage,
            job: &LeasedJob,
            _: std::fs::File,
        ) -> BoxFuture<'_, std::result::Result<Envelope, Failure>> {
            let env = Envelope::for_job(job, &s.name, &s.version, &s.db_epoch).completed(vec![]);
            let mut c = tokio::process::Command::new("sh");
            c.args(["-c", &self.script]).env("PIDFILE", &self.pidfile);
            Box::pin(async move {
                run_tool(c, 1 << 20).await?;
                Ok(env)
            })
        }
    }

    /// Whether `pid` runs (a killed orphan nobody reaped yet is a zombie:
    /// not running).
    fn alive(pid: &str) -> bool {
        std::fs::read_to_string(format!("/proc/{}/stat", pid.trim())).is_ok_and(|st| {
            st.rsplit_once(") ")
                .and_then(|(_, rest)| rest.chars().next())
                .is_some_and(|state| state != 'Z' && state != 'X')
        })
    }

    /// Review G3, F10: a tool past the job's timeout is killed with every
    /// process it started (GuardDog's semgrep, SkillSpector's workers).
    #[tokio::test]
    async fn a_timed_out_tool_is_killed_with_its_children() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let shell = Shell {
            script: "sleep 30 & echo $! >\"$PIDFILE\"; wait".into(),
            pidfile: pidfile.clone(),
        };
        let c = client(job(b"abc", "x/mine", 400), b"abc", false);
        let w = ScanWorker::new(c.clone(), vec![stage()], "w", "t", 2, Arc::new(shell));
        let r = w.answer(&stage(), &job(b"abc", "x/mine", 400)).await;
        assert_eq!(r.error.unwrap().code, "t.timeout");
        let pid = std::fs::read_to_string(&pidfile).unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(2);
        while alive(&pid) && std::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!alive(&pid), "the tool's child {pid} outlived the timeout");
    }

    /// Review F10 (E4): a tool that exits while a child of its keeps its
    /// pipes open is done when it exits, not when the child is.
    #[tokio::test]
    async fn a_tool_is_done_when_it_exits() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let mut c = tokio::process::Command::new("sh");
        c.args([
            "-c",
            "sleep 30 & echo $! >\"$PIDFILE\"; printf done; exit 0",
        ])
        .env("PIDFILE", &pidfile);
        let r = tokio::time::timeout(Duration::from_secs(5), run_tool(c, 100))
            .await
            .expect("not held by the child's pipes")
            .unwrap();
        assert_eq!(r.stdout, b"done");
        let pid = std::fs::read_to_string(&pidfile).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!alive(&pid), "the child {pid} outlived the tool");
    }

    /// Review F23 (E3): a tool that keeps printing past the bound is
    /// stopped, and the run answers `tool.output_too_large` at once.
    #[tokio::test]
    async fn endless_output_is_cut_off() {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", "yes"]);
        let r = tokio::time::timeout(Duration::from_secs(5), run_tool(c, 1024))
            .await
            .expect("no deadlock on a full pipe");
        assert_eq!(r.unwrap_err().code, "tool.output_too_large");
    }

    /// Review F30 (E26): a slow job does not keep the free slot idle: the
    /// next job is leased and answered while the slow one runs.
    #[tokio::test]
    async fn a_slow_job_does_not_block_the_free_slot() {
        let mut slow = job(b"abc", "x/mine", 60_000);
        slow.id = "slow".into();
        slow.payload["sleep_ms"] = serde_json::json!(3000);
        let mut fast = job(b"abc", "x/mine", 60_000);
        fast.id = "fast".into();
        fast.payload["sleep_ms"] = serde_json::json!(1);
        let c = client(slow, b"abc", false);
        c.more.lock().unwrap().push(fast);
        let w = ScanWorker::new(
            c.clone(),
            vec![stage()],
            "w",
            "t",
            2,
            Arc::new(Slow(Duration::from_millis(1))),
        );
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(w.run(rx));
        let end = std::time::Instant::now() + Duration::from_secs(2);
        while c.results.lock().unwrap().is_empty() && std::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let first = c
            .results
            .lock()
            .unwrap()
            .first()
            .map(|r| r.idempotency_key.clone());
        let _ = tx.send(true);
        let _ = task.await;
        assert!(first.is_some(), "the fast job waited for the slow one");
    }

    /// Review F31 (E27): a heartbeat answering that the lease is lost
    /// stops the work (push-bridge.yaml `lease_lost`).
    #[tokio::test]
    async fn a_lost_lease_stops_the_work() {
        let c = Arc::new(One {
            job: Mutex::new(Some(job(b"abc", "x/mine", 60_000))),
            more: Mutex::new(Vec::new()),
            bytes: b"abc".to_vec(),
            cancel: false,
            lost: true,
            results: Mutex::new(Vec::new()),
            announced: Mutex::new(Vec::new()),
        });
        let r = tokio::time::timeout(Duration::from_secs(5), run_one(c, Duration::from_secs(30)))
            .await
            .expect("the work stopped when the lease was lost");
        assert_eq!(r.error.unwrap().code, "t.lease_lost");
    }
}

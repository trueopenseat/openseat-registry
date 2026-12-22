//! `openseat-registry-runner` (E06 story 6.1; spine AD-18, ADR-002,
//! INV-2; build-job.yaml): leases `build` jobs over `/api/v1/jobs/*`,
//! reads the source and each dependency by the signed blob URL issued for
//! the job, installs the resolved system requirements, builds the binary
//! with `R CMD INSTALL --build` in a container with no network, a
//! read-only root and no capabilities, uploads the binary and the build
//! log as job outputs, and posts the result with its provenance. It
//! heartbeats while it works; a job whose lease it lost, that the
//! registry called off, or that was running when the runner was told to
//! stop has its containers removed before the runner goes on.
//!
//! The registry never builds; this is the only build executor.

pub mod config;
pub mod engine;
#[cfg(feature = "test-fixtures")]
pub mod fake;

use config::RunnerConfig;
use engine::{Engine, EngineInfo, Limits, Mount, RunSpec};
use registry_types::{Error, RegistryCode};
use registry_worker_kit::build::{
    BuildPayload, BuildResult, BuildStatus, Failure, FailureClass, InstalledDep, Output, Provenance,
};
use registry_worker_kit::{
    BlobLimits, JobError, JobOutcome, JobResult, LeaseClient, LeaseRequest, LeasedJob, ResultStatus,
};
use sha2::{Digest as _, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

/// The job error code of a failure of the runner's own (an engine that
/// failed, an image that would not pull, an input that would not read):
/// the job is retried, and the key is never marked failed for it.
pub const INFRASTRUCTURE: &str = "runner.infrastructure";

/// The build script, run in the container from the pinned image: each
/// dependency installed from its source in order, then the package built
/// as a binary into `/build/out`. Inputs have fixed names, so nothing the
/// payload says reaches the shell.
pub const BUILD_SCRIPT: &str = r#"set -eu
export TMPDIR=/build/tmp HOME=/build/home R_LIBS_USER=/build/lib
echo "== $(R --version | head -n 1)"
while IFS= read -r f; do
  [ -n "$f" ] || continue
  echo "== installing dependency $f"
  R CMD INSTALL --library=/build/lib "/build/in/deps/$f"
done < /build/deps.txt
echo "== building"
cd /build/out
R CMD INSTALL --build --library=/build/lib /build/in/source.tar.gz
"#;

/// The system-requirements script's exit when the distribution has no
/// such package (the only exit of that phase that is the package's:
/// every other failure is the archive's or the engine's).
const SYSREQS_UNRESOLVED: i32 = 91;

/// The part of a job's directory mounted at `/build`: inputs, the build
/// script, the library and the output. The build log is written beside
/// it, out of the package's reach.
const MOUNT: &str = "build";

/// How a job ended for the runner.
#[derive(Clone, Debug, PartialEq)]
pub enum JobEnd {
    /// The result was posted (`built`, `failed`, `cancelled`, or an
    /// infrastructure failure as `outcome: failed`).
    Posted(BuildStatusOrRetry, ResultStatus),
    /// The lease was lost (heartbeat or post answered `jobs.lease_lost`):
    /// the containers were removed, nothing posted.
    LeaseLost,
    /// The registry could not be told.
    Unposted(String),
}

/// What was posted.
#[derive(Clone, Debug, PartialEq)]
pub enum BuildStatusOrRetry {
    Built,
    Failed(FailureClass),
    /// `outcome: failed`: retried by the registry.
    Retry(String),
    /// `outcome: cancelled`: the registry called the build off.
    Cancelled,
}

/// The runner.
pub struct Runner {
    client: Arc<dyn LeaseClient>,
    engine: Arc<dyn Engine>,
    cfg: RunnerConfig,
    info: EngineInfo,
    worker: String,
    limits: Limits,
}

/// What a job's work came to, before it is posted.
enum Executed {
    Built { binary: PathBuf, r_version: String },
    Failed(Failure),
}

/// Why a job was left before its work ended.
enum Left {
    LeaseLost,
    CalledOff,
    Stopped,
}

fn infra(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 << 10];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("sha256:{}", hex::encode(h.finalize())))
}

/// Opens a file a build left: a regular file only, never through a
/// symbolic link and never waiting on a FIFO (package code wrote that
/// directory; story 6.1 review F56).
pub fn open_output(path: &Path) -> std::io::Result<std::fs::File> {
    use nix::fcntl::OFlag;
    use std::os::unix::fs::OpenOptionsExt;
    let not_regular = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a regular file", path.display()),
        )
    };
    if !std::fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(not_regular());
    }
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
        .open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(not_regular());
    }
    Ok(f)
}

/// The R version a binary was built with: its `<pkg>/DESCRIPTION`'s
/// `Built: R 4.5.1; …`.
pub fn built_r_version(binary: &Path) -> Option<String> {
    let f = open_output(binary).ok()?;
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(f));
    for entry in ar.entries().ok()? {
        let mut e = entry.ok()?;
        let path = e.path().ok()?.to_string_lossy().into_owned();
        let parts: Vec<&str> = path.trim_start_matches("./").split('/').collect();
        if parts.len() != 2 || parts[1] != "DESCRIPTION" {
            continue;
        }
        let mut text = String::new();
        e.by_ref().take(1 << 20).read_to_string(&mut text).ok()?;
        return text.lines().find_map(|l| {
            let rest = l.strip_prefix("Built:")?.trim().strip_prefix("R ")?;
            Some(rest.split(';').next()?.trim().to_owned())
        });
    }
    None
}

/// This host's name: `HOSTNAME` when the environment has it (a shell
/// does), else the kernel's (a service has no `HOSTNAME`; story 6.1
/// review F86).
pub fn host_name(env: Option<String>) -> Option<String> {
    env.filter(|h| !h.trim().is_empty())
        .or_else(|| {
            ["/proc/sys/kernel/hostname", "/etc/hostname"]
                .iter()
                .find_map(|p| std::fs::read_to_string(p).ok())
        })
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
}

/// Whether a job id from the registry is a plain id (a UUID's characters)
/// that may name a directory and a container (story 6.1 review F82).
fn plain_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// `text` without the characters a container name may not hold.
fn name_part(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(40)
        .collect()
}

/// Removes a job's directory, first making each directory in it the
/// owner's to change again (package code runs as the runner's user and
/// may have taken its own permissions away; symbolic links are not
/// followed).
fn clean(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![dir.to_owned()];
    while let Some(d) = stack.pop() {
        let Ok(m) = std::fs::symlink_metadata(&d) else {
            continue;
        };
        if !m.is_dir() {
            continue;
        }
        let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
        if let Ok(entries) = std::fs::read_dir(&d) {
            stack.extend(entries.flatten().map(|e| e.path()));
        }
    }
    if let Err(e) = std::fs::remove_dir_all(dir)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(dir = %dir.display(), error = %e, "a job directory could not be removed");
    }
}

impl Runner {
    /// A runner over `client` and `engine`; refused unless the engine runs
    /// rootless (or is the test engine that waives it).
    pub fn new(
        client: Arc<dyn LeaseClient>,
        engine: Arc<dyn Engine>,
        cfg: RunnerConfig,
    ) -> Result<Self, String> {
        let info = engine.info()?;
        if !info.rootless && !engine.rootless_waived() {
            return Err(format!(
                "{} does not run rootless: builds run only in rootless containers (run the runner as an unprivileged user with rootless podman)",
                info.describe()
            ));
        }
        let worker = cfg.worker.clone().unwrap_or_else(|| {
            host_name(std::env::var("HOSTNAME").ok())
                .unwrap_or_else(|| "openseat-registry-runner".to_owned())
        });
        std::fs::create_dir_all(&cfg.work_dir)
            .map_err(|e| format!("work_dir {}: {e}", cfg.work_dir.display()))?;
        let limits = Limits {
            memory: info.cgroup_limits.then_some(8 << 30),
            pids: info.cgroup_limits.then_some(4096),
            ..Limits::default()
        };
        Ok(Self {
            client,
            engine,
            cfg,
            info,
            worker,
            limits,
        })
    }

    pub fn engine_info(&self) -> &EngineInfo {
        &self.info
    }

    /// The limits each container of this runner gets.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// The prefix of this runner's container names.
    pub fn container_prefix(&self) -> String {
        format!("osr-build-{}-", name_part(&self.worker))
    }

    /// The lease request: one `build` job this host has an image for.
    pub fn lease_request(&self, wait: &str) -> LeaseRequest {
        LeaseRequest {
            kinds: vec![registry_worker_kit::build::KIND.to_owned()],
            capabilities: self.cfg.capabilities(),
            max: 1,
            wait: wait.to_owned(),
            worker: self.worker.clone(),
        }
    }

    /// Removes the containers a run of this runner left behind (it was
    /// killed, so nothing stopped them).
    pub async fn sweep(&self) {
        let engine = self.engine.clone();
        let prefix = self.container_prefix();
        let _ = tokio::task::spawn_blocking(move || {
            for name in engine.containers(&prefix) {
                tracing::warn!(container = %name, "removing a container left by an earlier run");
                engine.remove(&name);
            }
        })
        .await;
    }

    /// Leases and runs jobs until `stop` turns true; a job running then is
    /// stopped and posted as an infrastructure failure (retried).
    pub async fn run(&self, mut stop: watch::Receiver<bool>) {
        self.sweep().await;
        let wait = format!("{}s", self.cfg.poll_seconds.clamp(1, 30));
        while !*stop.borrow() {
            let leased = tokio::select! {
                r = self.client.lease(self.lease_request(&wait)) => r,
                _ = stop.changed() => break,
            };
            match leased {
                Ok(jobs) => {
                    for job in jobs {
                        let id = job.id.clone();
                        let end = self.run_job_until(job, stop.clone()).await;
                        tracing::info!(job = %id, ?end, "build job ended");
                    }
                }
                Err(e) => {
                    tracing::warn!(code = %e.code, error = %e.message, "leasing failed; retrying");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }

    /// Leases at most one job (waiting up to `wait`) and runs it.
    pub async fn run_once(&self, wait: &str) -> Result<Option<JobEnd>, Error> {
        let jobs = self.client.lease(self.lease_request(wait)).await?;
        match jobs.into_iter().next() {
            Some(job) => Ok(Some(self.run_job(job).await)),
            None => Ok(None),
        }
    }

    /// Runs one leased job to its posted result, heartbeating meanwhile.
    pub async fn run_job(&self, job: LeasedJob) -> JobEnd {
        let (_never, stop) = watch::channel(false);
        self.run_job_until(job, stop).await
    }

    /// [`Self::run_job`], left when `stop` turns true.
    pub async fn run_job_until(&self, job: LeasedJob, mut stop: watch::Receiver<bool>) -> JobEnd {
        if !plain_id(&job.id) {
            return JobEnd::Unposted(format!("the job id {:?} is not a plain id", job.id));
        }
        let dir = self
            .cfg
            .work_dir
            .join(format!("job-{}-{}", job.id, job.fencing));
        let name = format!(
            "{}{}-{}",
            self.container_prefix(),
            name_part(&job.id),
            job.fencing
        );
        let every =
            Duration::from_millis(u64::try_from(job.lease_ttl_ms / 3).unwrap_or(1000).max(100));
        let mut tick = tokio::time::interval(every);
        tick.tick().await;
        let cancel = Arc::new(AtomicBool::new(false));
        // Every blocking task of the job holds a sender: the channel closes
        // once the last of them returns.
        let (busy, mut idle) = mpsc::channel::<()>(1);
        let mut work = Box::pin(self.work(&job, &dir, &name, cancel.clone(), busy));
        let left = loop {
            tokio::select! {
                end = &mut work => break Ok(end),
                changed = stop.changed() => {
                    // A stop sender dropped is a stop too.
                    if changed.is_err() || *stop.borrow() {
                        break Err(Left::Stopped);
                    }
                }
                _ = tick.tick() => {
                    match self.client.heartbeat(&job.id, job.fencing).await {
                        Ok(h) if h.cancel => break Err(Left::CalledOff),
                        Ok(_) => {}
                        Err(e) if e.code == RegistryCode::JobsLeaseLost || e.code == RegistryCode::JobsNotFound => {
                            break Err(Left::LeaseLost);
                        }
                        Err(e) => tracing::warn!(job = %job.id, code = %e.code, "a heartbeat failed"),
                    }
                }
            }
        };
        let end = match left {
            Ok(end) => end,
            Err(why) => {
                // Stop the build where it is, then wait for its thread:
                // nothing of this job may run once the runner goes on.
                cancel.store(true, Ordering::SeqCst);
                drop(work);
                let engine = self.engine.clone();
                let n = name.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    engine.remove(&n);
                    engine.remove(&format!("{n}-sysreqs"));
                })
                .await;
                while idle.recv().await.is_some() {}
                match why {
                    Left::LeaseLost => {
                        tracing::warn!(job = %job.id, "the lease was lost; the build was stopped");
                        JobEnd::LeaseLost
                    }
                    Left::CalledOff => {
                        tracing::info!(job = %job.id, "the registry called the build off");
                        let body = JobResult {
                            fencing: job.fencing,
                            idempotency_key: job.idempotency_key.clone(),
                            outcome: JobOutcome::Cancelled,
                            result: None,
                            error: None,
                        };
                        self.post(&job, body, BuildStatusOrRetry::Cancelled).await
                    }
                    Left::Stopped => self.retry(&job, "the runner was stopped").await,
                }
            }
        };
        let d = dir.clone();
        let _ = tokio::task::spawn_blocking(move || clean(&d)).await;
        end
    }

    /// Fetch, build, upload, post.
    async fn work(
        &self,
        job: &LeasedJob,
        dir: &Path,
        name: &str,
        cancel: Arc<AtomicBool>,
        busy: mpsc::Sender<()>,
    ) -> JobEnd {
        let p: BuildPayload = match serde_json::from_value(job.payload.clone()) {
            Ok(p) => p,
            Err(e) => {
                return self
                    .retry(job, &format!("the payload is not a build payload: {e}"))
                    .await;
            }
        };
        let Some(image) = self
            .cfg
            .image_for(&p.target, &p.r_minor, &p.image_digest)
            .map(str::to_owned)
        else {
            return self
                .retry(
                    job,
                    &format!(
                        "no image {} configured for {} R {}",
                        p.image_digest, p.target, p.r_minor
                    ),
                )
                .await;
        };
        // One limit for the whole attempt (story 6.1 review F84).
        let timeout = Duration::from_millis(u64::try_from(job.timeout_ms).unwrap_or(0).max(1000));
        let deadline = Instant::now() + timeout;
        let log = dir.join("build.log");
        if let Err(e) = self.prepare(job, &p, dir, deadline, &busy).await {
            return self.retry(job, &e).await;
        }
        let executed = if p.unresolved.is_empty() {
            let engine = self.engine.clone();
            let limits = self.limits;
            let (p2, dir2, name2) = (p.clone(), dir.to_owned(), name.to_owned());
            let busy = busy.clone();
            match tokio::task::spawn_blocking(move || {
                let _busy = busy;
                execute(
                    engine.as_ref(),
                    &Job {
                        p: &p2,
                        image: &image,
                        dir: &dir2,
                        name: &name2,
                        timeout,
                        deadline,
                        cancel: &cancel,
                        limits,
                    },
                )
            })
            .await
            {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => return self.retry(job, &e).await,
                Err(e) => {
                    return self
                        .retry(job, &format!("the build thread failed: {e}"))
                        .await;
                }
            }
        } else {
            let message = format!(
                "the repository holds no source of: {}",
                p.unresolved.join(", ")
            );
            append(&log, &format!("== {message}\n"));
            Executed::Failed(Failure {
                class: FailureClass::Dependency,
                message,
            })
        };
        drop(busy);
        let log_out = match self.upload(job, &log).await {
            Ok(o) => o,
            Err(end) => return end,
        };
        let (status, binary, provenance, failure, posted) = match executed {
            Executed::Built { binary, r_version } => {
                let out = match self.upload(job, &binary).await {
                    Ok(o) => o,
                    Err(end) => return end,
                };
                let prov = Provenance {
                    cache_key: p.cache_key.clone(),
                    target: p.target.clone(),
                    r_minor: p.r_minor.clone(),
                    image: p.image.clone(),
                    image_digest: p.image_digest.clone(),
                    r_version,
                    source_digest: p.source.digest.clone(),
                    deps: p
                        .deps
                        .iter()
                        .map(|d| InstalledDep {
                            package: d.package.clone(),
                            version: d.version.clone(),
                            digest: d.digest.clone(),
                        })
                        .collect(),
                    linking_to: p.linking_to.clone(),
                    sysreqs: p.sysreqs.clone(),
                    log: log_out.clone(),
                    runner: format!(
                        "{} (openseat-registry-runner {})",
                        self.worker,
                        env!("CARGO_PKG_VERSION")
                    ),
                    engine: self.info.describe(),
                };
                (
                    BuildStatus::Built,
                    Some(out),
                    Some(prov),
                    None,
                    BuildStatusOrRetry::Built,
                )
            }
            Executed::Failed(f) => {
                let class = f.class;
                (
                    BuildStatus::Failed,
                    None,
                    None,
                    Some(f),
                    BuildStatusOrRetry::Failed(class),
                )
            }
        };
        let result = BuildResult {
            cache_key: p.cache_key.clone(),
            status,
            binary,
            log: log_out,
            provenance,
            failure,
        };
        let body = JobResult {
            fencing: job.fencing,
            idempotency_key: job.idempotency_key.clone(),
            outcome: JobOutcome::Done,
            result: Some(serde_json::to_value(&result).unwrap_or_default()),
            error: None,
        };
        self.post(job, body, posted).await
    }

    async fn post(&self, job: &LeasedJob, body: JobResult, what: BuildStatusOrRetry) -> JobEnd {
        match self.client.result(&job.id, body).await {
            Ok(s) => JobEnd::Posted(what, s),
            Err(e) if e.code == RegistryCode::JobsLeaseLost => JobEnd::LeaseLost,
            Err(e) => JobEnd::Unposted(format!("{}: {}", e.code, e.message)),
        }
    }

    /// Posts `outcome: failed` (an infrastructure failure: retried).
    async fn retry(&self, job: &LeasedJob, message: &str) -> JobEnd {
        tracing::warn!(job = %job.id, error = %message, "the build could not run");
        let body = JobResult {
            fencing: job.fencing,
            idempotency_key: job.idempotency_key.clone(),
            outcome: JobOutcome::Failed,
            result: None,
            error: Some(JobError {
                code: INFRASTRUCTURE.to_owned(),
                message: message.to_owned(),
            }),
        };
        self.post(job, body, BuildStatusOrRetry::Retry(message.to_owned()))
            .await
    }

    async fn upload(&self, job: &LeasedJob, path: &Path) -> Result<Output, JobEnd> {
        let file = open_output(path)
            .map_err(|e| JobEnd::Unposted(format!("reading {}: {e}", path.display())))?;
        match self.client.put_output(&job.id, job.fencing, file).await {
            Ok(o) => Ok(o),
            Err(e) if e.code == RegistryCode::JobsLeaseLost => Err(JobEnd::LeaseLost),
            Err(e) => Err(JobEnd::Unposted(format!(
                "uploading an output: {}: {}",
                e.code, e.message
            ))),
        }
    }

    /// The job's directory: inputs read by their signed URLs (each checked
    /// against its digest), the payload, the dependency list and the build
    /// script. A signed URL is never written down (signed-blob-url.md).
    async fn prepare(
        &self,
        job: &LeasedJob,
        p: &BuildPayload,
        dir: &Path,
        deadline: Instant,
        busy: &mpsc::Sender<()>,
    ) -> Result<(), String> {
        for d in ["in/deps", "lib", "out", "tmp", "home"] {
            std::fs::create_dir_all(dir.join(MOUNT).join(d)).map_err(infra)?;
        }
        let log = dir.join("build.log");
        append(
            &log,
            &format!(
                "== openseat-registry-runner {} on {} ({})\n== job {} attempt {}: {} {} for {} R {}\n== image {}\n",
                env!("CARGO_PKG_VERSION"),
                self.worker,
                self.info.describe(),
                job.id,
                job.attempt,
                p.source.package,
                p.source.version,
                p.target,
                p.r_minor,
                p.image
            ),
        );
        let mut names = Vec::new();
        let mount = dir.join(MOUNT);
        let inputs = std::iter::once((&p.source, mount.join("in/source.tar.gz"))).chain(
            p.deps.iter().enumerate().map(|(i, d)| {
                let n = format!("dep-{i:04}.tar.gz");
                names.push(n.clone());
                (d, mount.join("in/deps").join(n))
            }),
        );
        for (input, dest) in inputs.collect::<Vec<_>>() {
            let url = input
                .blob_url
                .as_deref()
                .ok_or_else(|| format!("{} has no blob URL", input.filename))?;
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(format!(
                    "the attempt's limit passed while reading {}",
                    input.filename
                ));
            }
            let mut file = self
                .client
                .read_blob(
                    url,
                    BlobLimits {
                        max_bytes: input.size,
                        timeout: left,
                    },
                )
                .await
                .map_err(|e| {
                    format!(
                        "reading {}: {}: {}",
                        input.filename,
                        e.code,
                        redact_signed(&e.message)
                    )
                })?;
            // Off the task that heartbeats (story 6.1 review F81).
            let held = busy.clone();
            let to = dest.clone();
            let got = tokio::task::spawn_blocking(move || {
                let _held = held;
                let mut out = std::fs::File::create(&to)?;
                std::io::copy(&mut file, &mut out)?;
                sha256_file(&to)
            })
            .await
            .map_err(infra)?
            .map_err(infra)?;
            if got != input.digest {
                return Err(format!(
                    "{} read as {got}, not {}",
                    input.filename, input.digest
                ));
            }
            append(
                &log,
                &format!(
                    "== input {} {} {}\n",
                    input.package, input.version, input.digest
                ),
            );
        }
        let mut stored = p.clone();
        stored.source.blob_url = None;
        for d in &mut stored.deps {
            d.blob_url = None;
        }
        std::fs::write(
            mount.join("job.json"),
            serde_json::to_vec_pretty(&stored).map_err(infra)?,
        )
        .map_err(infra)?;
        std::fs::write(mount.join("deps.txt"), names.join("\n") + "\n").map_err(infra)?;
        std::fs::write(mount.join("build.sh"), BUILD_SCRIPT).map_err(infra)?;
        Ok(())
    }
}

/// `text` with the query of every signed blob URL in it removed: a
/// transport error may quote the URL, and a signed URL is never logged or
/// posted (signed-blob-url.md).
pub fn redact_signed(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("/-/blobs/sha256/") {
        let (head, tail) = rest.split_at(i);
        out.push_str(head);
        let end = tail
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ')')
            .unwrap_or(tail.len());
        let url = &tail[..end];
        out.push_str(url.split('?').next().unwrap_or(url));
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

fn append(log: &Path, text: &str) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
    {
        let _ = f.write_all(text.as_bytes());
    }
}

/// The container part of a job, as the blocking thread sees it.
struct Job<'a> {
    p: &'a BuildPayload,
    /// The runner's own reference of the payload's image digest.
    image: &'a str,
    dir: &'a Path,
    name: &'a str,
    /// The attempt's whole limit, and when it ends.
    timeout: Duration,
    deadline: Instant,
    cancel: &'a AtomicBool,
    limits: Limits,
}

impl Job<'_> {
    fn left(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    fn cancelled(&self) -> Result<(), String> {
        if self.cancel.load(Ordering::SeqCst) {
            Err("the build was called off".into())
        } else {
            Ok(())
        }
    }
}

/// The image with the job's system requirements installed: the pinned
/// image itself when there are none, else a local image committed from a
/// container that ran only the distribution's package manager (with a
/// network: it reaches the distribution's archive, and runs no package
/// code), cached by image digest and package list. Only a package the
/// distribution does not have is the package's failure; an archive that
/// cannot be reached, a fetch that fails or a timeout is the runner's
/// (story 6.1 review F57).
fn sysreqs_image(engine: &dyn Engine, j: &Job<'_>) -> Result<Result<String, Failure>, String> {
    let p = j.p;
    let packages = &p.sysreqs.packages;
    if packages.is_empty() {
        return Ok(Ok(j.image.to_owned()));
    }
    // Names the vendored rules give are plain words (registry-repo
    // sysreqs, story 5.3 review F11); anything else is refused here too.
    if let Some(bad) = packages.iter().find(|n| {
        n.is_empty()
            || n.starts_with('-')
            || !n
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+-_:".contains(&b))
    }) {
        return Ok(Err(Failure {
            class: FailureClass::SystemRequirement,
            message: format!("`{bad}` is not a package name"),
        }));
    }
    let mut h = Sha256::new();
    h.update(p.image_digest.as_bytes());
    for n in packages {
        h.update(b"\n");
        h.update(n.as_bytes());
    }
    let tag = format!(
        "localhost/openseat-sysreqs:{}",
        &hex::encode(h.finalize())[..24]
    );
    let log = j.dir.join("build.log");
    if engine.image_exists(&tag)? {
        append(
            &log,
            &format!(
                "== system requirements {} (cached {tag})\n",
                packages.join(" ")
            ),
        );
        return Ok(Ok(tag));
    }
    append(
        &log,
        &format!(
            "== installing system requirements: {}\n",
            packages.join(" ")
        ),
    );
    let list = packages.join(" ");
    let container = format!("{}-sysreqs", j.name);
    let spec = RunSpec {
        name: container.clone(),
        image: j.image.to_owned(),
        network: true,
        locked_down: false,
        keep: true,
        mounts: Vec::new(),
        workdir: "/".into(),
        env: vec![("DEBIAN_FRONTEND".into(), "noninteractive".into())],
        argv: vec![
            "sh".into(),
            "-c".into(),
            format!(
                "apt-get update -qq || exit 90\n\
                 apt-get install -s --no-install-recommends {list} >/dev/null || exit {SYSREQS_UNRESOLVED}\n\
                 apt-get install -y --no-install-recommends {list} || exit 92\n"
            ),
        ],
        timeout: j.left(),
        log: log.clone(),
        limits: j.limits,
    };
    let outcome = engine.run(&spec, j.cancel);
    let result = match outcome {
        Ok(o) if o.success() => engine.commit(&container, &tag).map(|()| Ok(tag)),
        Ok(o) if o.exit == Some(SYSREQS_UNRESOLVED) => Ok(Err(Failure {
            class: FailureClass::SystemRequirement,
            message: format!("the distribution has no package of {list}"),
        })),
        Ok(o) if o.cancelled => Err("the build was called off".into()),
        Ok(o) => Err(format!(
            "installing the system requirements {list} failed (exit {:?}{})",
            o.exit,
            if o.timed_out {
                ", the attempt's limit"
            } else {
                ""
            }
        )),
        Err(e) => Err(e),
    };
    engine.remove(&container);
    result
}

/// The container part of a job: the image, its system requirements, then
/// the build itself, offline and read-only.
fn execute(engine: &dyn Engine, j: &Job<'_>) -> Result<Executed, String> {
    j.cancelled()?;
    engine.ensure_image(j.image)?;
    j.cancelled()?;
    let image = match sysreqs_image(engine, j)? {
        Ok(i) => i,
        Err(f) => return Ok(Executed::Failed(f)),
    };
    j.cancelled()?;
    let left = j.left();
    if left.is_zero() {
        return Err("the attempt's limit passed before the build started".into());
    }
    let log = j.dir.join("build.log");
    let spec = RunSpec {
        name: j.name.to_owned(),
        image,
        network: false,
        locked_down: true,
        keep: false,
        mounts: vec![Mount {
            host: j.dir.join(MOUNT),
            container: "/build".into(),
            read_only: false,
        }],
        workdir: "/build".into(),
        env: Vec::new(),
        argv: vec!["sh".into(), "/build/build.sh".into()],
        timeout: left,
        log: log.clone(),
        limits: j.limits,
    };
    let o = engine.run(&spec, j.cancel)?;
    if o.cancelled {
        return Err("the build was called off".into());
    }
    if o.timed_out {
        // The package's only when its build had the most of the attempt;
        // otherwise slow inputs or a slow archive spent it.
        if left >= j.timeout / 2 {
            return Ok(Executed::Failed(Failure {
                class: FailureClass::Timeout,
                message: format!("the build passed its {} s limit", left.as_secs()),
            }));
        }
        return Err(format!(
            "the attempt's {} s limit ran out with {} s left for the build",
            j.timeout.as_secs(),
            left.as_secs()
        ));
    }
    if o.log_full {
        return Ok(Executed::Failed(Failure {
            class: FailureClass::Compile,
            message: format!(
                "the build's output passed the log's {} MiB limit",
                j.limits.log >> 20
            ),
        }));
    }
    let tail = || {
        let text = engine::tail(&log, 64 << 10);
        let lines: Vec<&str> = text.lines().rev().take(20).collect();
        lines.into_iter().rev().collect::<Vec<_>>().join("\n")
    };
    if o.engine_failed() {
        return Err(format!(
            "the engine ended the build (exit {:?}): {}",
            o.exit,
            tail()
        ));
    }
    if !o.success() {
        return Ok(Executed::Failed(Failure {
            class: FailureClass::Compile,
            message: format!("R CMD INSTALL failed (exit {:?}): {}", o.exit, tail()),
        }));
    }
    let p = j.p;
    let out = j.dir.join(MOUNT).join("out");
    let no_binary = |message: String| {
        Ok(Executed::Failed(Failure {
            class: FailureClass::Compile,
            message,
        }))
    };
    if !std::fs::symlink_metadata(&out).is_ok_and(|m| m.is_dir()) {
        return no_binary("/build/out is not a directory".into());
    }
    let prefix = format!("{}_{}_R_", p.source.package, p.source.version);
    let binary = std::fs::read_dir(&out)
        .map_err(infra)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|f| {
            f.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".tar.gz"))
        });
    let Some(binary) = binary else {
        return no_binary("the build wrote no binary".into());
    };
    if !std::fs::symlink_metadata(&binary).is_ok_and(|m| m.file_type().is_file()) {
        return no_binary(format!(
            "{} is not a regular file",
            binary.file_name().unwrap_or_default().to_string_lossy()
        ));
    }
    let Some(r_version) = built_r_version(&binary) else {
        return no_binary("the binary's DESCRIPTION names no `Built: R …`".into());
    };
    Ok(Executed::Built { binary, r_version })
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::RunOutcome;

    /// An engine that is podman as root.
    struct Rootful;

    impl Engine for Rootful {
        fn info(&self) -> Result<EngineInfo, String> {
            Ok(EngineInfo {
                name: "podman".into(),
                version: "5.0.3".into(),
                rootless: false,
                cgroup_limits: true,
            })
        }
        fn ensure_image(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn image_exists(&self, _: &str) -> Result<bool, String> {
            Ok(true)
        }
        fn run(&self, _: &RunSpec, _: &AtomicBool) -> Result<RunOutcome, String> {
            Err("never".into())
        }
        fn commit(&self, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn remove(&self, _: &str) {}
    }

    fn cfg(dir: &Path) -> RunnerConfig {
        RunnerConfig::parse(&format!(
            "registry = \"http://127.0.0.1:1\"\nwork_dir = \"{}\"\n[[targets]]\nname = \"ubuntu-24.04-x86_64\"\n[targets.images]\n\"4.5\" = \"r@sha256:{}\"\n",
            dir.display(),
            "a".repeat(64)
        ))
        .unwrap()
    }

    #[test]
    fn a_runner_refuses_an_engine_that_is_not_rootless() {
        let dir = tempfile::tempdir().unwrap();
        let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
            "http://127.0.0.1:1",
            "t",
        ));
        let err = Runner::new(client.clone(), Arc::new(Rootful), cfg(dir.path()))
            .err()
            .expect("refused");
        assert!(err.contains("rootless"), "{err}");
        let ok = Runner::new(client, Arc::new(fake::FakeEngine::new()), cfg(dir.path())).unwrap();
        let req = ok.lease_request("1s");
        assert_eq!(req.kinds, ["build"]);
        assert_eq!(
            req.capabilities,
            [format!(
                "build:ubuntu-24.04-x86_64:4.5:sha256:{}",
                "a".repeat(64)
            )]
        );
    }

    #[test]
    fn signed_urls_never_reach_a_message() {
        let m = "cannot reach the registry: http://h/-/blobs/sha256/ab?job=j&exp=1&kid=k1&sig=s: refused";
        assert_eq!(
            redact_signed(m),
            "cannot reach the registry: http://h/-/blobs/sha256/ab refused"
        );
        assert_eq!(redact_signed("plain"), "plain");
    }

    #[test]
    fn the_r_version_is_read_from_the_binary() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("b.tar.gz");
        let f = std::fs::File::create(&path).unwrap();
        let mut t = tar::Builder::new(flate2::write::GzEncoder::new(
            f,
            flate2::Compression::default(),
        ));
        let desc =
            b"Package: a\nVersion: 1\nBuilt: R 4.5.1; x86_64-pc-linux-gnu; 2026-01-01; unix\n";
        let mut h = tar::Header::new_gnu();
        h.set_size(desc.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        t.append_data(&mut h, "a/DESCRIPTION", &desc[..]).unwrap();
        t.into_inner().unwrap().finish().unwrap();
        assert_eq!(built_r_version(&path).as_deref(), Some("4.5.1"));
    }

    // --- the runner over a stub registry (story 6.1 review) ---------------

    use registry_worker_kit::build::{BuildInput, Sysreqs};
    use registry_worker_kit::{Announced, BoxFuture, Heartbeat};
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// What the stub registry answers a heartbeat.
    #[derive(Clone, Copy, PartialEq)]
    enum Beat {
        Fine,
        LeaseLost,
        CallOff,
    }

    /// A registry with one job: it records results and outputs, answers
    /// heartbeats as told after `after` of them, and serves the inputs
    /// (`slow`: through a FIFO written over about a second).
    struct Stub {
        job: Mutex<Option<LeasedJob>>,
        source: Vec<u8>,
        beat: Beat,
        after: usize,
        slow: bool,
        beats: AtomicUsize,
        /// When each heartbeat came, and when the slow input's bytes
        /// started and stopped arriving.
        beat_times: Mutex<Vec<Instant>>,
        writing: Arc<Mutex<(Option<Instant>, Option<Instant>)>>,
        results: Mutex<Vec<JobResult>>,
        outputs: Mutex<Vec<u64>>,
        dir: tempfile::TempDir,
    }

    fn source(package: &str) -> Vec<u8> {
        let mut t = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let desc = format!("Package: {package}\nVersion: 1.0\nLicense: MIT\n");
        let mut h = tar::Header::new_gnu();
        h.set_size(desc.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        t.append_data(&mut h, format!("{package}/DESCRIPTION"), desc.as_bytes())
            .unwrap();
        t.into_inner().unwrap().finish().unwrap()
    }

    fn sha(bytes: &[u8]) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
    }

    impl Stub {
        fn new(package: &str, image: &str, packages: &[&str], timeout_ms: i64) -> Arc<Self> {
            let source = source(package);
            let payload = BuildPayload {
                cache_key: "build:k".into(),
                target: "ubuntu-24.04-x86_64".into(),
                r_minor: "4.5".into(),
                image: image.into(),
                image_digest: DIGEST.into(),
                source: BuildInput {
                    package: package.into(),
                    version: "1.0".into(),
                    filename: format!("{package}_1.0.tar.gz"),
                    digest: sha(&source),
                    size: source.len() as u64,
                    blob_url: Some("http://registry/-/blobs/sha256/x?sig=s".into()),
                },
                deps: Vec::new(),
                unresolved: Vec::new(),
                linking_to: Default::default(),
                sysreqs: Sysreqs {
                    rules_version: "1".into(),
                    rules: Vec::new(),
                    packages: packages.iter().map(|p| (*p).to_owned()).collect(),
                },
            };
            Arc::new(Self {
                job: Mutex::new(Some(LeasedJob {
                    id: "0193b1c2-0000-7000-8000-000000000001".into(),
                    kind: "build".into(),
                    pool: "build-ubuntu-24.04-x86_64".into(),
                    fencing: 1,
                    attempt: 1,
                    lease_expires_at: String::new(),
                    lease_ttl_ms: 300,
                    timeout_ms,
                    idempotency_key: "build:k".into(),
                    payload: serde_json::to_value(payload).unwrap(),
                })),
                source,
                beat: Beat::Fine,
                after: 0,
                slow: false,
                beats: AtomicUsize::new(0),
                beat_times: Mutex::new(Vec::new()),
                writing: Arc::new(Mutex::new((None, None))),
                results: Mutex::new(Vec::new()),
                outputs: Mutex::new(Vec::new()),
                dir: tempfile::tempdir().unwrap(),
            })
        }

        fn with(self: Arc<Self>, f: impl FnOnce(&mut Self)) -> Arc<Self> {
            let mut s = Arc::into_inner(self).unwrap();
            f(&mut s);
            Arc::new(s)
        }

        fn outcomes(&self) -> Vec<JobOutcome> {
            self.results
                .lock()
                .unwrap()
                .iter()
                .map(|r| r.outcome)
                .collect()
        }
    }

    impl LeaseClient for Stub {
        fn lease(&self, _: LeaseRequest) -> BoxFuture<'_, Result<Vec<LeasedJob>, Error>> {
            let job = self.job.lock().unwrap().take();
            Box::pin(async move { Ok(job.into_iter().collect()) })
        }
        fn heartbeat(&self, _: &str, _: i64) -> BoxFuture<'_, Result<Heartbeat, Error>> {
            let n = self.beats.fetch_add(1, Ordering::SeqCst) + 1;
            self.beat_times.lock().unwrap().push(Instant::now());
            let beat = if n > self.after {
                self.beat
            } else {
                Beat::Fine
            };
            Box::pin(async move {
                match beat {
                    Beat::LeaseLost => Err(Error::new(RegistryCode::JobsLeaseLost, "lost")),
                    b => Ok(Heartbeat {
                        lease_expires_at: String::new(),
                        cancel: b == Beat::CallOff,
                    }),
                }
            })
        }
        fn result(&self, _: &str, r: JobResult) -> BoxFuture<'_, Result<ResultStatus, Error>> {
            self.results.lock().unwrap().push(r);
            Box::pin(async { Ok(ResultStatus::Recorded) })
        }
        fn read_blob(&self, _: &str, _: BlobLimits) -> BoxFuture<'_, Result<std::fs::File, Error>> {
            let bytes = self.source.clone();
            let path = self
                .dir
                .path()
                .join(format!("blob-{}", self.beats.load(Ordering::SeqCst)));
            let slow = self.slow;
            let writing = self.writing.clone();
            Box::pin(async move {
                if !slow {
                    std::fs::write(&path, &bytes).unwrap();
                    return Ok(std::fs::File::open(&path).unwrap());
                }
                nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
                let w = path.clone();
                std::thread::spawn(move || {
                    let mut f = std::fs::OpenOptions::new().write(true).open(&w).unwrap();
                    writing.lock().unwrap().0 = Some(Instant::now());
                    for chunk in bytes.chunks(bytes.len().div_ceil(10)) {
                        std::thread::sleep(Duration::from_millis(100));
                        f.write_all(chunk).unwrap();
                    }
                    writing.lock().unwrap().1 = Some(Instant::now());
                });
                Ok(std::fs::File::open(&path).unwrap())
            })
        }
        fn announce(&self, _: &str, _: &str, _: &str) -> BoxFuture<'_, Result<Announced, Error>> {
            Box::pin(async { Err(Error::new(RegistryCode::JobsNotFound, "no")) })
        }
        fn put_output(
            &self,
            _: &str,
            _: i64,
            file: std::fs::File,
        ) -> BoxFuture<'_, Result<Output, Error>> {
            let size = file.metadata().map(|m| m.len()).unwrap_or(0);
            self.outputs.lock().unwrap().push(size);
            Box::pin(async move {
                Ok(Output {
                    digest: DIGEST.into(),
                    size,
                })
            })
        }
    }

    fn runner(stub: &Arc<Stub>, engine: &fake::FakeEngine, work: &Path) -> Runner {
        let cfg = RunnerConfig::parse(&format!(
            "registry = \"http://registry\"\nworker = \"w\"\nwork_dir = \"{}\"\n[[targets]]\nname = \"ubuntu-24.04-x86_64\"\n[targets.images]\n\"4.5\" = \"r@{DIGEST}\"\n",
            work.display()
        ))
        .unwrap();
        Runner::new(stub.clone(), Arc::new(engine.clone()), cfg).unwrap()
    }

    async fn one(stub: &Arc<Stub>, engine: &fake::FakeEngine) -> JobEnd {
        let work = tempfile::tempdir().unwrap();
        let r = runner(stub, engine, work.path());
        let end = tokio::time::timeout(Duration::from_secs(20), r.run_once("1s"))
            .await
            .expect("the job ended")
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read_dir(work.path()).unwrap().count(),
            0,
            "the job's directory is removed"
        );
        end
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_lease_stops_the_build_before_the_runner_goes_on() {
        let stub = Stub::new("held", &format!("r@{DIGEST}"), &[], 60_000).with(|s| {
            s.beat = Beat::LeaseLost;
            s.after = 3;
        });
        let engine = fake::FakeEngine::new();
        engine.hold();
        let end = one(&stub, &engine).await;
        assert_eq!(end, JobEnd::LeaseLost);
        assert_eq!(engine.waiting(), 0, "the build thread returned first");
        assert!(stub.results.lock().unwrap().is_empty(), "nothing posted");
        assert!(stub.outputs.lock().unwrap().is_empty(), "nothing uploaded");
        let removed = engine.removed();
        assert!(
            removed.iter().any(|n| n.starts_with("osr-build-w-")),
            "{removed:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lease_lost_while_system_requirements_install_starts_no_build() {
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &["libxml2-dev"], 60_000).with(|s| {
            s.beat = Beat::LeaseLost;
            s.after = 2;
        });
        let engine = fake::FakeEngine::new().sysreqs(0, Duration::from_millis(1500));
        let end = one(&stub, &engine).await;
        assert_eq!(end, JobEnd::LeaseLost);
        // Whatever the install phase was doing, no build starts after the
        // runner left the job.
        tokio::time::sleep(Duration::from_millis(2000)).await;
        let runs = engine.runs();
        assert_eq!(runs.len(), 1, "only the install phase ran: {runs:#?}");
        assert!(runs[0].network);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_build_the_registry_calls_off_is_stopped_and_posted_cancelled() {
        let stub = Stub::new("held", &format!("r@{DIGEST}"), &[], 60_000).with(|s| {
            s.beat = Beat::CallOff;
            s.after = 3;
        });
        let engine = fake::FakeEngine::new();
        engine.hold();
        let end = one(&stub, &engine).await;
        assert_eq!(
            end,
            JobEnd::Posted(BuildStatusOrRetry::Cancelled, ResultStatus::Recorded)
        );
        assert_eq!(engine.waiting(), 0);
        assert_eq!(stub.outcomes(), [JobOutcome::Cancelled]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopped_runner_stops_its_build_and_posts_it_for_a_retry() {
        let stub = Stub::new("held", &format!("r@{DIGEST}"), &[], 60_000);
        let engine = fake::FakeEngine::new();
        engine.hold();
        let work = tempfile::tempdir().unwrap();
        let r = runner(&stub, &engine, work.path());
        let job = stub.job.lock().unwrap().take().unwrap();
        let (tx, rx) = watch::channel(false);
        let e2 = engine.clone();
        tokio::spawn(async move {
            while e2.waiting() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = tx.send(true);
        });
        let end = tokio::time::timeout(Duration::from_secs(20), r.run_job_until(job, rx))
            .await
            .unwrap();
        assert!(
            matches!(end, JobEnd::Posted(BuildStatusOrRetry::Retry(_), _)),
            "{end:?}"
        );
        assert_eq!(engine.waiting(), 0);
        assert_eq!(stub.outcomes(), [JobOutcome::Failed]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn leftover_containers_of_this_runner_are_removed_at_start() {
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000);
        let engine = fake::FakeEngine::new();
        engine.leftover("osr-build-w-0193-1");
        engine.leftover("osr-build-w-0193-1-sysreqs");
        engine.leftover("osr-build-other-0193-1");
        let work = tempfile::tempdir().unwrap();
        runner(&stub, &engine, work.path()).sweep().await;
        assert_eq!(
            engine.removed().into_iter().collect::<Vec<_>>(),
            ["osr-build-w-0193-1", "osr-build-w-0193-1-sysreqs"]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn engine_and_archive_failures_are_retried_not_recorded() {
        for (engine, retried) in [
            (fake::FakeEngine::new().exit_code("a", 125), true),
            (fake::FakeEngine::new().exit_code("a", 137), true),
            (fake::FakeEngine::new().failing(&["a"]), false),
        ] {
            let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000);
            let end = one(&stub, &engine).await;
            if retried {
                assert!(
                    matches!(end, JobEnd::Posted(BuildStatusOrRetry::Retry(_), _)),
                    "{end:?}"
                );
                assert_eq!(stub.outcomes(), [JobOutcome::Failed]);
            } else {
                assert_eq!(
                    end,
                    JobEnd::Posted(
                        BuildStatusOrRetry::Failed(FailureClass::Compile),
                        ResultStatus::Recorded
                    )
                );
            }
        }
        for (code, retried) in [(90, true), (92, true), (SYSREQS_UNRESOLVED, false)] {
            let engine = fake::FakeEngine::new().sysreqs(code, Duration::ZERO);
            let stub = Stub::new("a", &format!("r@{DIGEST}"), &["libxml2-dev"], 60_000);
            let end = one(&stub, &engine).await;
            if retried {
                assert!(
                    matches!(end, JobEnd::Posted(BuildStatusOrRetry::Retry(_), _)),
                    "exit {code}: {end:?}"
                );
            } else {
                assert_eq!(
                    end,
                    JobEnd::Posted(
                        BuildStatusOrRetry::Failed(FailureClass::SystemRequirement),
                        ResultStatus::Recorded
                    )
                );
            }
        }
        let engine = fake::FakeEngine::new();
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &["libxml2-dev"], 60_000);
        one(&stub, &engine).await;
        let script = engine.runs()[0].argv.join(" ");
        assert!(script.contains("apt-get install -s"), "{script}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_fifo_or_symlink_left_as_the_binary_is_never_read() {
        let secret = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(secret.path(), source("a")).unwrap();
        for plant in [
            fake::Plant::Fifo,
            fake::Plant::Symlink(secret.path().to_owned()),
        ] {
            let engine = fake::FakeEngine::new().plant(plant.clone());
            let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000);
            let end = one(&stub, &engine).await;
            assert_eq!(
                end,
                JobEnd::Posted(
                    BuildStatusOrRetry::Failed(FailureClass::Compile),
                    ResultStatus::Recorded
                ),
                "{plant:?}"
            );
            assert_eq!(stub.outputs.lock().unwrap().len(), 1, "only the log");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_attempt_has_one_limit_for_all_its_phases() {
        let engine = fake::FakeEngine::new().sysreqs(0, Duration::from_millis(1500));
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &["libxml2-dev"], 3_000);
        one(&stub, &engine).await;
        let runs = engine.runs();
        assert_eq!(runs.len(), 2);
        assert!(runs[0].timeout <= Duration::from_secs(3));
        assert!(
            runs[1].timeout <= Duration::from_millis(1600),
            "the build gets what is left: {:?}",
            runs[1].timeout
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_runner_runs_its_own_reference_of_the_leased_digest() {
        let engine = fake::FakeEngine::new();
        let stub = Stub::new("a", &format!("docker.io/library/r@{DIGEST}"), &[], 60_000);
        let end = one(&stub, &engine).await;
        assert_eq!(
            end,
            JobEnd::Posted(BuildStatusOrRetry::Built, ResultStatus::Recorded)
        );
        assert_eq!(engine.runs()[0].image, format!("r@{DIGEST}"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn inputs_are_copied_off_the_heartbeating_task() {
        let engine = fake::FakeEngine::new();
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000).with(|s| s.slow = true);
        one(&stub, &engine).await;
        // About a second of copying at one heartbeat per 100 ms: they come
        // while the bytes arrive, not in a burst once the copy is done.
        let (Some(from), Some(to)) = *stub.writing.lock().unwrap() else {
            panic!("the input was never written");
        };
        let during = stub
            .beat_times
            .lock()
            .unwrap()
            .iter()
            .filter(|t| {
                **t > from + Duration::from_millis(200) && **t + Duration::from_millis(200) < to
            })
            .count();
        assert!(during >= 3, "heartbeats while copying: {during}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_job_id_that_is_not_plain_names_no_directory() {
        let engine = fake::FakeEngine::new();
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000);
        let mut job = stub.job.lock().unwrap().take().unwrap();
        job.id = "../../escape".into();
        let work = tempfile::tempdir().unwrap();
        let r = runner(&stub, &engine, work.path());
        let end = r.run_job(job).await;
        assert!(matches!(end, JobEnd::Unposted(_)), "{end:?}");
        assert!(engine.runs().is_empty());
        assert!(!work.path().join("../../escape").exists());
        assert!(stub.results.lock().unwrap().is_empty());
    }

    #[test]
    fn a_job_directory_the_build_locked_is_still_removed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let job = dir.path().join("job");
        let locked = job.join("build/lib/pkg");
        std::fs::create_dir_all(locked.join("inner")).unwrap();
        std::fs::write(locked.join("inner/file"), b"x").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        clean(&job);
        assert!(!job.exists());
    }

    #[test]
    fn a_service_without_hostname_names_its_host() {
        let kernel = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        assert_eq!(host_name(None).as_deref(), Some(kernel.trim()));
        assert_eq!(host_name(Some("h1".into())).as_deref(), Some("h1"));
    }

    #[test]
    fn only_regular_files_are_opened_as_outputs() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
        let link = dir.path().join("link");
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(open_output(&file).is_ok());
        assert!(open_output(&fifo).is_err());
        assert!(open_output(&link).is_err());
    }
}

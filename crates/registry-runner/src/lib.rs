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

pub mod classify;
pub mod config;
pub mod engine;
#[cfg(feature = "test-fixtures")]
pub mod fake;
pub mod target;

use config::RunnerConfig;
use engine::{Engine, EngineInfo, Limits, Mount, RunSpec};
use registry_types::{Error, RegistryCode};
use registry_worker_kit::build::{
    BuildPayload, BuildResult, BuildStatus, Failure, FailureClass, InstalledDep, InstalledPackage,
    Output, Provenance,
};
use registry_worker_kit::{
    BlobLimits, JobError, JobOutcome, JobResult, LeaseClient, LeaseRequest, LeasedJob, ResultStatus,
};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use target::Target;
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

/// Its exit when the distribution has the packages but the set does not
/// install: retried as infrastructure, but this host is not at fault.
const SYSREQS_BROKEN: i32 = 93;

/// Infrastructure failures in a row after which the runner pauses leasing,
/// and how long (F65).
pub const PAUSE_AFTER: u32 = 3;
const PAUSE_FIRST: Duration = Duration::from_secs(60);
const PAUSE_MAX: Duration = Duration::from_secs(15 * 60);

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
    /// The same for the registry, but the fault lies with the job or with
    /// its target's image, not with this host: it does not count towards
    /// the pause ([`PAUSE_AFTER`]), which would stop the other targets too.
    RetryElsewhere(String),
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
    /// Digests of images found to be of another architecture: no more
    /// jobs are leased for them until the runner is started again.
    foreign: Mutex<BTreeSet<String>>,
    /// The jobs whose result is on its way to the registry now.
    posting: Mutex<std::collections::HashSet<String>>,
}

/// A job in [`Runner::posting`], until dropped.
struct Posting<'a>(&'a Runner, String);

impl Drop for Posting<'_> {
    fn drop(&mut self) {
        self.0.posting_now().remove(&self.1);
    }
}

/// Why a build could not run (nothing is recorded against its key).
#[derive(Debug, PartialEq)]
enum Infra {
    /// This host, its engine or what it reaches.
    Host(String),
    /// The job itself: its system requirements do not install together.
    Job(String),
    /// The target's image is of another architecture.
    Image(String),
}

impl From<String> for Infra {
    fn from(m: String) -> Self {
        Infra::Host(m)
    }
}

impl From<&str> for Infra {
    fn from(m: &str) -> Self {
        Infra::Host(m.to_owned())
    }
}

impl std::fmt::Display for Infra {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Infra::Host(m) | Infra::Job(m) | Infra::Image(m)) = self;
        f.write_str(m)
    }
}

/// Why the registry refused a heartbeat, from its 409's detail (E06 story
/// 6.3: `reason` `expired`, `fencing` or `ended`, `current_fencing`,
/// `lease_expires_at`); `unknown` and empty when it does not say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
    pub current_fencing: String,
    pub lease_expires_at: String,
}

impl Refusal {
    pub fn of(e: &Error) -> Self {
        let d = e.detail.clone().unwrap_or_default();
        Self {
            reason: d["reason"].as_str().unwrap_or("unknown").to_owned(),
            current_fencing: d["current_fencing"].to_string(),
            lease_expires_at: d["lease_expires_at"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        }
    }

    /// Whether the registry says that `job` is over (`ended`), and no
    /// other lease was given since.
    fn ended(&self, job: &LeasedJob) -> bool {
        self.reason == "ended" && self.current_fencing == job.fencing.to_string()
    }
}

/// Whether `e` is a registry refusing a failure's `rule` (a release before
/// E06 story 6.3: `Failure` takes no unknown field).
fn refuses_rule(e: &Error) -> bool {
    e.code == RegistryCode::JobsResultInvalid
        && e.detail.as_ref().is_some_and(|d| {
            d["problem"]
                .as_str()
                .is_some_and(|p| p.contains("unknown field `rule`"))
        })
}

/// `body` with its failure's `rule` folded into the message, for a registry
/// that predates rules; `None` when it names no rule.
fn without_rule(body: &JobResult) -> Option<JobResult> {
    let mut result = body.result.clone()?;
    let failure = result.get_mut("failure")?.as_object_mut()?;
    let rule = failure.remove("rule")?;
    let rule = rule.as_str()?.to_owned();
    let message = failure
        .get("message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let message = format!("{message} (rule {rule})");
    failure.insert("message".into(), message.into());
    let mut older = body.clone();
    older.result = Some(result);
    Some(older)
}

/// What a job's work came to, before it is posted.
enum Executed {
    Built {
        binary: PathBuf,
        r_version: String,
        sysreqs: Option<SysInfo>,
    },
    Failed(Failure),
}

/// Why a job was left before its work ended.
enum Left {
    LeaseLost,
    CalledOff,
    Stopped,
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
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

/// Refuses a host whose kernel, engine or targets are of two platforms.
fn check_platforms(cfg: &RunnerConfig, host: &str, info: &EngineInfo) -> Result<(), String> {
    let engine = info.platform.as_deref().ok_or_else(|| {
        format!(
            "{} does not say which platform it runs containers of",
            info.describe()
        )
    })?;
    if engine != host {
        return Err(format!(
            "the container engine runs {engine}, but this host is {host}: a build runs only on its own architecture"
        ));
    }
    for t in &cfg.targets {
        let want = Target::parse(&t.name)?.platform;
        if want != host {
            return Err(format!(
                "targets: `{}` is built on {want}, but this host is {host}: builds are never emulated; run a runner on a host of that architecture",
                t.name
            ));
        }
    }
    Ok(())
}

impl Runner {
    /// A runner over `client` and `engine`; refused unless the engine runs
    /// rootless (or is the test engine that waives it), and unless the
    /// host, its engine and every configured target are of one platform
    /// (E06 story 6.5): a runner never offers a capability it could only
    /// serve by emulation.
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
        check_platforms(&cfg, &engine.host_platform()?, &info)?;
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
            foreign: Mutex::new(BTreeSet::new()),
            posting: Default::default(),
        })
    }

    fn posting_now(&self) -> std::sync::MutexGuard<'_, std::collections::HashSet<String>> {
        self.posting.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn engine_info(&self) -> &EngineInfo {
        &self.info
    }

    /// The limits each container of this runner gets.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// The prefix of this runner's container names. The worker part keeps
    /// only letters, digits and `-`, so the `_` after it ends it: runner
    /// `w`'s prefix never matches runner `w-2`'s containers, which its
    /// start-up sweep would otherwise remove.
    pub fn container_prefix(&self) -> String {
        format!("osr-build-{}_", name_part(&self.worker))
    }

    /// The lease request: one `build` job this host has an image for (one
    /// found to be of another architecture is left out).
    pub fn lease_request(&self, wait: &str) -> LeaseRequest {
        let mut capabilities = self.cfg.capabilities();
        if let Ok(foreign) = self.foreign.lock() {
            capabilities.retain(|c| !foreign.iter().any(|d| c.ends_with(d.as_str())));
        }
        LeaseRequest {
            kinds: vec![registry_worker_kit::build::KIND.to_owned()],
            capabilities,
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
        let configured: Vec<String> = self
            .cfg
            .targets
            .iter()
            .flat_map(|t| t.images.values())
            .filter_map(|i| config::image_digest(i).map(str::to_owned))
            .collect();
        let _ = tokio::task::spawn_blocking(move || {
            for name in engine.containers(&prefix) {
                tracing::warn!(container = %name, "removing a container left by an earlier run");
                engine.remove(&name);
            }
            // System-requirements images of an image no longer configured
            // (F71), or made another way.
            for (tag, base) in engine.labelled_images(SYSREQS_LABEL) {
                if tag.starts_with(SYSREQS_REPO)
                    && (!configured.contains(&base) || other_recipe(&tag))
                {
                    tracing::info!(image = %tag, %base, "removing a system-requirements image no longer used");
                    engine.remove_image(&tag);
                }
            }
        })
        .await;
    }

    /// Leases and runs jobs until `stop` turns true; a job running then is
    /// stopped and posted as an infrastructure failure (retried). After
    /// [`PAUSE_AFTER`] infrastructure failures in a row the runner stops
    /// leasing for a while (60 s, doubling to 15 min; reset by any job that
    /// ends otherwise), so a broken host does not burn every job's
    /// attempts (story 6.1 review F65).
    pub async fn run(&self, mut stop: watch::Receiver<bool>) {
        self.sweep().await;
        let wait = format!("{}s", self.cfg.poll_seconds.clamp(1, 30));
        let mut failed_in_a_row = 0u32;
        let mut pause = PAUSE_FIRST;
        while !*stop.borrow() {
            if failed_in_a_row >= PAUSE_AFTER {
                tracing::warn!(
                    event = "runner.paused",
                    seconds = pause.as_secs(),
                    failures = failed_in_a_row,
                    "infrastructure failures in a row; leasing paused"
                );
                tokio::select! {
                    () = tokio::time::sleep(pause) => {}
                    _ = stop.changed() => break,
                }
                pause = (pause * 2).min(PAUSE_MAX);
                failed_in_a_row = PAUSE_AFTER - 1;
            }
            let request = self.lease_request(&wait);
            if request.capabilities.is_empty() {
                tracing::error!(
                    event = "runner.no_image_left",
                    "every configured image is of another architecture: nothing is leased; correct the configuration and start the runner again"
                );
                tokio::select! {
                    () = tokio::time::sleep(PAUSE_MAX) => {}
                    _ = stop.changed() => break,
                }
                continue;
            }
            let leased = tokio::select! {
                r = self.client.lease(request) => r,
                _ = stop.changed() => break,
            };
            match leased {
                Ok(jobs) => {
                    for job in jobs {
                        let id = job.id.clone();
                        let end = self.run_job_until(job, stop.clone()).await;
                        tracing::info!(job = %id, ?end, "build job ended");
                        match end {
                            JobEnd::Posted(BuildStatusOrRetry::Retry(_), _) => failed_in_a_row += 1,
                            // Says nothing of this host, either way.
                            JobEnd::Posted(BuildStatusOrRetry::RetryElsewhere(_), _) => {}
                            _ => {
                                failed_in_a_row = 0;
                                pause = PAUSE_FIRST;
                            }
                        }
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
        // The lease was granted (renewed) last when the job was leased.
        let mut last_ok = Instant::now();
        let cancel = Arc::new(AtomicBool::new(false));
        // Every blocking task of the job holds a sender: the channel closes
        // once the last of them returns.
        let (busy, mut idle) = mpsc::channel::<()>(1);
        let mut work = Box::pin(self.work(&job, &dir, &name, cancel.clone(), busy));
        // The heartbeats in flight, each on its own task, and when each was
        // sent (dropped with the loop: none outlives the job).
        let mut beats: tokio::task::JoinSet<(
            Instant,
            Result<registry_worker_kit::Heartbeat, Error>,
        )> = tokio::task::JoinSet::new();
        let mut sent_at: Vec<(Instant, tokio::task::AbortHandle)> = Vec::new();
        let ttl = Duration::from_millis(u64::try_from(job.lease_ttl_ms).unwrap_or(0)).max(every);
        let left = loop {
            tokio::select! {
                end = &mut work => break Ok(end),
                changed = stop.changed() => {
                    // A stop sender dropped is a stop too.
                    if changed.is_err() || *stop.borrow() {
                        break Err(Left::Stopped);
                    }
                }
                Some(done) = beats.join_next(), if !beats.is_empty() => {
                    // An aborted heartbeat (older than the lease) has no
                    // answer to read.
                    let Ok((sent, beat)) = done else { continue };
                    let rtt = millis(sent.elapsed());
                    let since_ok = millis(last_ok.elapsed());
                    match beat {
                        Ok(h) => {
                            last_ok = Instant::now();
                            if rtt > millis(every) / 2 {
                                tracing::warn!(job = %job.id, rtt_ms = rtt, since_ok_ms = since_ok, every_ms = millis(every), event = "runner.heartbeat_slow", "a heartbeat took more than half its interval");
                            } else {
                                tracing::debug!(job = %job.id, rtt_ms = rtt, event = "runner.heartbeat", "heartbeat");
                            }
                            if h.cancel {
                                break Err(Left::CalledOff);
                            }
                        }
                        // This job's result is being posted: the registry may
                        // have recorded it, its answer still on the way, and
                        // a heartbeat then finds the job over. The answer
                        // says how it ended; leaving now would report a
                        // recorded build as a lost lease. With no result on
                        // its way `ended` is a lost lease like any other: the
                        // registry says so too, under this number, of a job
                        // whose lease ran out and that was then cancelled or
                        // queued again.
                        Err(e) if Refusal::of(&e).ended(&job) && self.posting_now().contains(&job.id) => {
                            tracing::debug!(job = %job.id, rtt_ms = rtt, event = "runner.heartbeat_after_result", "the job ended; its result's answer is awaited");
                        }
                        Err(e) if e.code == RegistryCode::JobsLeaseLost || e.code == RegistryCode::JobsNotFound => {
                            let r = Refusal::of(&e);
                            tracing::warn!(
                                job = %job.id,
                                fencing = job.fencing,
                                code = %e.code,
                                reason = r.reason,
                                current_fencing = %r.current_fencing,
                                lease_expires_at = r.lease_expires_at,
                                rtt_ms = rtt,
                                since_ok_ms = since_ok,
                                lease_ttl_ms = job.lease_ttl_ms,
                                event = "runner.lease_lost",
                                "the registry refused the heartbeat"
                            );
                            break Err(Left::LeaseLost);
                        }
                        Err(e) => tracing::warn!(job = %job.id, code = %e.code, error = %e.message, rtt_ms = rtt, since_ok_ms = since_ok, event = "runner.heartbeat_failed", "a heartbeat failed"),
                    }
                }
                _ = tick.tick() => {
                    // E06 story 6.3 (deferred ci-podman-crit5-leaselost):
                    // each heartbeat's round trip, and the registry's reason
                    // when it refuses one, are logged. A heartbeat runs on
                    // its own task (story 6.3 review): one with no answer
                    // within its interval is left to finish (a late renewal
                    // still renews) while the next one is sent on time; one
                    // older than the lease can renew nothing and is dropped.
                    sent_at.retain(|(at, h)| {
                        if h.is_finished() {
                            false
                        } else if at.elapsed() >= ttl {
                            h.abort();
                            false
                        } else {
                            true
                        }
                    });
                    if let Some((at, _)) = sent_at.iter().find(|(at, _)| at.elapsed() >= every) {
                        tracing::warn!(job = %job.id, waited_ms = millis(at.elapsed()), since_ok_ms = millis(last_ok.elapsed()), in_flight = sent_at.len(), lease_ttl_ms = job.lease_ttl_ms, event = "runner.heartbeat_unanswered", "a heartbeat got no answer within its interval");
                    }
                    let (client, id, fencing) = (self.client.clone(), job.id.clone(), job.fencing);
                    let sent = Instant::now();
                    let h = beats.spawn(async move { (sent, client.heartbeat(&id, fencing).await) });
                    sent_at.push((sent, h));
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
                    .retry(job, format!("the payload is not a build payload: {e}"))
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
                    format!(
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
            return self.retry(job, e).await;
        }
        let executed = if p.unresolved.is_empty() {
            let engine = self.engine.clone();
            let mut limits = self.limits;
            // Story 6.2: the CPUs the server budgets the build at.
            if self.info.cpu_limit {
                limits.cpus = p.cpus;
            } else if let Some(c) = p.cpus {
                // Story 6.2 review F230: the server's CPU-hour budget
                // counts `c` CPUs for this build, which may use more.
                tracing::warn!(job = %job.id, cpus = c, event = "build.cpus_unbounded", "the engine has no cpu controller: the build runs without --cpus and the daily budget undercounts it");
            }
            let dir_limit = config::parse_size(&self.cfg.job_dir_limit).unwrap_or(16 << 30);
            let sysreqs_ttl = config::parse_age(&self.cfg.sysreqs_image_ttl)
                .unwrap_or(Duration::from_secs(7 * 86_400));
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
                        dir_limit,
                        sysreqs_ttl,
                    },
                )
            })
            .await
            {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => {
                    if let (Infra::Image(m), Ok(mut foreign)) = (&e, self.foreign.lock()) {
                        tracing::error!(target = %p.target, r_minor = %p.r_minor, digest = %p.image_digest, error = %m, event = "runner.image_refused", "no more jobs are leased for this image until the runner is started again");
                        foreign.insert(p.image_digest.clone());
                    }
                    return self.retry(job, e).await;
                }
                Err(e) => {
                    return self
                        .retry(job, format!("the build thread failed: {e}"))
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
                rule: Some(classify::rule("unresolved_in_payload")),
            })
        };
        drop(busy);
        let log_out = match self.upload(job, &log).await {
            Ok(o) => o,
            Err(end) => return end,
        };
        // What the build ran in, as this runner saw it (F71). A failure
        // states it too (story 6.5: the registry checks the platform of
        // either), with no R version: none was read from a binary.
        let provenance = |r_version: String, sysreqs| Provenance {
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
            sysreqs,
            log: log_out.clone(),
            runner: format!(
                "{} (openseat-registry-runner {})",
                self.worker,
                env!("CARGO_PKG_VERSION")
            ),
            engine: self.info.describe(),
        };
        let (status, binary, provenance, failure, posted) = match executed {
            Executed::Built {
                binary,
                r_version,
                sysreqs,
            } => {
                let out = match self.upload(job, &binary).await {
                    Ok(o) => o,
                    Err(end) => return end,
                };
                let mut sys = p.sysreqs.clone();
                if let Some(info) = sysreqs {
                    sys.manifest = match self.upload(job, &info.manifest).await {
                        Ok(o) => Some(o),
                        Err(end) => return end,
                    };
                    sys.image_id = Some(info.image_id);
                    sys.image_created = Some(registry_types::time::rfc3339(
                        i64::try_from(info.created)
                            .unwrap_or(0)
                            .saturating_mul(1000),
                    ));
                    sys.installed = info.installed;
                }
                (
                    BuildStatus::Built,
                    Some(out),
                    Some(provenance(r_version, sys)),
                    None,
                    BuildStatusOrRetry::Built,
                )
            }
            Executed::Failed(f) => {
                let class = f.class;
                (
                    BuildStatus::Failed,
                    None,
                    Some(provenance(String::new(), p.sysreqs.clone())),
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
        self.posting_now().insert(job.id.clone());
        let _posting = Posting(self, job.id.clone());
        let older = without_rule(&body);
        let end = |r: Result<ResultStatus, Error>, what| match r {
            Ok(s) => JobEnd::Posted(what, s),
            Err(e) if e.code == RegistryCode::JobsLeaseLost => JobEnd::LeaseLost,
            Err(e) => JobEnd::Unposted(format!("{}: {}", e.code, e.message)),
        };
        match self.client.result(&job.id, body).await {
            // A registry older than the failure rules (before E06 story
            // 6.3) refuses the field: the failure is posted again without
            // it, the rule kept in its message (story 6.3 review), so the
            // package failure still reaches the negative cache.
            Err(e) if refuses_rule(&e) => match older {
                Some(older) => {
                    tracing::warn!(job = %job.id, event = "runner.rule_refused", "the registry predates failure rules: the failure is posted again with its rule in the message");
                    end(self.client.result(&job.id, older).await, what)
                }
                None => end(Err(e), what),
            },
            r => end(r, what),
        }
    }

    /// Posts `outcome: failed` (an infrastructure failure: retried).
    async fn retry(&self, job: &LeasedJob, why: impl Into<Infra>) -> JobEnd {
        let why = why.into();
        let message = why.to_string();
        tracing::warn!(job = %job.id, error = %message, "the build could not run");
        let body = JobResult {
            fencing: job.fencing,
            idempotency_key: job.idempotency_key.clone(),
            outcome: JobOutcome::Failed,
            result: None,
            error: Some(JobError {
                code: INFRASTRUCTURE.to_owned(),
                message: message.clone(),
            }),
        };
        let what = match why {
            Infra::Host(_) => BuildStatusOrRetry::Retry(message),
            Infra::Job(_) | Infra::Image(_) => BuildStatusOrRetry::RetryElsewhere(message),
        };
        self.post(job, body, what).await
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
    /// The most `/build` may hold (F90), and how long a system-requirements
    /// image is used (F71).
    dir_limit: u64,
    sysreqs_ttl: Duration,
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
/// container that ran only the distribution's package manager (apt for
/// Ubuntu, dnf for Rocky Linux; with a network: it reaches the
/// distribution's archive, and runs no package code), cached by image digest and package list. Only a package the
/// distribution does not have is the package's failure; an archive that
/// cannot be reached, a fetch that fails or a timeout is the runner's
/// (story 6.1 review F57).
fn sysreqs_image(
    engine: &dyn Engine,
    j: &Job<'_>,
) -> Result<Result<(String, Option<SysInfo>), Failure>, Infra> {
    let p = j.p;
    let packages = &p.sysreqs.packages;
    let manager = Target::parse(&p.target)?.packages;
    if packages.is_empty() {
        return Ok(Ok((j.image.to_owned(), None)));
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
            rule: Some(classify::rule("sysreqs_name")),
        }));
    }
    let tag = sysreqs_tag(&p.image_digest, packages);
    let log = j.dir.join("build.log");
    // A cached image is used while it is younger than the TTL; an older
    // one (or one without its record) is built again (F71).
    let mut old = None;
    if engine.image_exists(&tag)? {
        match read_sysreqs(engine, j, &tag)? {
            Some(info) if now_secs().saturating_sub(info.created) < secs(j.sysreqs_ttl) => {
                append(
                    &log,
                    &format!(
                        "== system requirements {} (cached {tag}, {})\n",
                        packages.join(" "),
                        info.image_id
                    ),
                );
                return Ok(Ok((tag, Some(info))));
            }
            Some(info) => {
                append(
                    &log,
                    &format!("== {tag} is older than sysreqs_image_ttl: refreshing\n"),
                );
                old = Some(info);
            }
            None => append(
                &log,
                &format!("== {tag} has no package record: rebuilding\n"),
            ),
        }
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
        // None: it would be committed with the layer (see `script`).
        env: Vec::new(),
        argv: vec!["sh".into(), "-c".into(), manager.script(&list)],
        timeout: j.left(),
        log: log.clone(),
        limits: j.limits,
        watch_dir: None,
    };
    let outcome = engine.run(&spec, j.cancel);
    let labels = [(SYSREQS_LABEL, p.image_digest.as_str())];
    let result = match outcome {
        Ok(o) if o.success() => j
            .cancelled()
            .and_then(|()| engine.commit(&container, &tag, &labels))
            .and_then(|()| read_sysreqs(engine, j, &tag))
            .and_then(|i| i.ok_or_else(|| format!("{tag} has no package record")))
            .map(|i| Ok((tag.clone(), Some(i))))
            .map_err(Infra::from),
        Ok(o) if o.exit == Some(SYSREQS_UNRESOLVED) => Ok(Err(Failure {
            class: FailureClass::SystemRequirement,
            message: format!("the distribution has no package of {list}"),
            rule: Some(classify::rule("sysreqs_unavailable")),
        })),
        Ok(o) if o.cancelled => Err("the build was called off".into()),
        // What the package manager said, for the registry's list of failed
        // builds: this end uploads no log.
        Ok(o) if o.exit == Some(SYSREQS_BROKEN) => Err(Infra::Job(format!(
            "the system requirements {list} do not install together: {}",
            manager_said(&log)
        ))),
        Ok(o) => Err(Infra::Host(format!(
            "installing the system requirements {list} failed (exit {:?}{}): {}",
            o.exit,
            if o.timed_out {
                ", the attempt's limit"
            } else {
                ""
            },
            manager_said(&log)
        ))),
        Err(e) => Err(e.into()),
    };
    engine.remove(&container);
    match (result, old) {
        // The refresh could not reach the archive: the image it would have
        // replaced is used, as its record says (F71).
        (Err(e), Some(info)) if !j.cancel.load(Ordering::SeqCst) => {
            tracing::warn!(%tag, error = %e, "refreshing a system-requirements image failed; the cached one is used");
            append(
                &log,
                &format!("== refreshing {tag} failed ({e}); the cached image is used\n"),
            );
            Ok(Ok((tag, Some(info))))
        }
        (r, _) => r,
    }
}

/// The end of what the package manager wrote: at most 20 lines and 2 KiB,
/// without the credentials a mirror's URL may carry.
fn manager_said(log: &Path) -> String {
    let text = engine::tail(log, 2048);
    let mut lines: Vec<&str> = text.lines().rev().take(20).collect();
    lines.reverse();
    let mut out = String::new();
    let text = lines.join("\n");
    let mut rest = text.as_str();
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let host = tail
            .find(|c: char| c == '/' || c.is_whitespace())
            .unwrap_or(tail.len());
        rest = match tail[..host].rfind('@') {
            Some(at) => &tail[at + 1..],
            None => tail,
        };
    }
    out.push_str(rest);
    out
}

/// Where a system-requirements image records when, and what, it installed.
const SYSREQS_CREATED: &str = "/var/lib/openseat-sysreqs.created";
const SYSREQS_MANIFEST: &str = "/var/lib/openseat-sysreqs.manifest";
/// The label naming the image digest a system-requirements image was
/// committed from.
pub const SYSREQS_LABEL: &str = "org.openseat.sysreqs.base";
/// The repository of the committed system-requirements images.
pub const SYSREQS_REPO: &str = "localhost/openseat-sysreqs";

/// How the system-requirements layer is made. It is in the layer's tag, so
/// a change of the phase that changes what it leaves behind never meets a
/// layer made before (2: no environment of the phase in the image).
const SYSREQS_RECIPE: u32 = 2;

/// Whether a tag is of a layer made another way than this version does.
fn other_recipe(tag: &str) -> bool {
    let Some(name) = tag
        .strip_prefix(SYSREQS_REPO)
        .and_then(|t| t.strip_prefix(':'))
    else {
        return false;
    };
    let (recipe, hash) = match name.split_once('-') {
        Some((r, h)) => (r.strip_prefix('r').and_then(|r| r.parse().ok()), h),
        None => (Some(1), name),
    };
    hash.len() == 24
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
        && recipe.is_some_and(|r: u32| r != SYSREQS_RECIPE)
}

/// The committed image's tag of an image digest and package list.
fn sysreqs_tag(image_digest: &str, packages: &[String]) -> String {
    let mut h = Sha256::new();
    h.update(image_digest.as_bytes());
    for n in packages {
        h.update(b"\n");
        h.update(n.as_bytes());
    }
    format!(
        "{SYSREQS_REPO}:r{SYSREQS_RECIPE}-{}",
        &hex::encode(h.finalize())[..24]
    )
}

/// A system-requirements image as the build ran in it (F71).
#[derive(Clone, Debug)]
struct SysInfo {
    image_id: String,
    /// When its packages were installed, epoch seconds.
    created: u64,
    installed: Vec<InstalledPackage>,
    /// Its whole package list (`dpkg-query -W`, or `rpm -qa` on Rocky
    /// Linux: name, tab, version), in the job's directory.
    manifest: PathBuf,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn secs(d: Duration) -> u64 {
    d.as_secs()
}

/// Reads a system-requirements image's record with a short offline run
/// that executes no package code: `None` when it has none.
fn read_sysreqs(engine: &dyn Engine, j: &Job<'_>, tag: &str) -> Result<Option<SysInfo>, String> {
    let raw = j.dir.join("sysreqs.read");
    let _ = std::fs::remove_file(&raw);
    let spec = RunSpec {
        name: format!("{}-record", j.name),
        image: tag.to_owned(),
        network: false,
        locked_down: true,
        keep: false,
        mounts: Vec::new(),
        workdir: "/".into(),
        env: Vec::new(),
        argv: vec![
            "cat".into(),
            SYSREQS_CREATED.into(),
            SYSREQS_MANIFEST.into(),
        ],
        timeout: j.left().min(Duration::from_secs(120)),
        log: raw.clone(),
        limits: j.limits,
        watch_dir: None,
    };
    let o = engine.run(&spec, j.cancel)?;
    if o.cancelled {
        return Err("the build was called off".into());
    }
    if !o.success() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&raw).map_err(infra)?;
    let mut lines = text.lines();
    let Some(created) = lines.next().and_then(|l| l.trim().parse::<u64>().ok()) else {
        return Ok(None);
    };
    let manifest: Vec<(String, String)> = lines
        .filter_map(|l| {
            let (n, v) = l.split_once('\t')?;
            Some((n.trim().to_owned(), v.trim().to_owned()))
        })
        .collect();
    let installed =
        j.p.sysreqs
            .packages
            .iter()
            .filter_map(|want| {
                manifest
                    .iter()
                    .find(|(n, _)| n == want || n.split(':').next() == Some(want.as_str()))
                    .map(|(_, v)| InstalledPackage {
                        package: want.clone(),
                        version: v.clone(),
                    })
            })
            .collect();
    let path = j.dir.join("sysreqs.manifest");
    let body: String = manifest
        .iter()
        .map(|(n, v)| format!("{n}\t{v}\n"))
        .collect();
    std::fs::write(&path, body).map_err(infra)?;
    let image_id = engine
        .image_id(tag)?
        .ok_or_else(|| format!("{tag} has no image ID"))?;
    Ok(Some(SysInfo {
        image_id,
        created,
        installed,
        manifest: path,
    }))
}

/// The container part of a job: the image, its system requirements, then
/// the build itself, offline and read-only.
fn execute(engine: &dyn Engine, j: &Job<'_>) -> Result<Executed, Infra> {
    j.cancelled()?;
    engine.ensure_image(j.image)?;
    j.cancelled()?;
    // E06 story 6.5: the image's platform is the target's, or the build
    // would run emulated (or not at all). The configuration's fault, so an
    // infrastructure failure: nothing is recorded against the key.
    let (want, has) = (
        Target::parse(&j.p.target)?.platform,
        engine.image_platform(j.image)?,
    );
    if has != want {
        return Err(Infra::Image(format!(
            "the image {} is for {has}, but {} is built on {want}: pin the image of the target's own architecture",
            j.image, j.p.target
        )));
    }
    let (image, sysreqs) = match sysreqs_image(engine, j)? {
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
        watch_dir: Some((j.dir.join(MOUNT), j.dir_limit)),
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
                rule: Some(classify::rule("timeout")),
            }));
        }
        return Err(format!(
            "the attempt's {} s limit ran out with {} s left for the build",
            j.timeout.as_secs(),
            left.as_secs()
        )
        .into());
    }
    if o.dir_full {
        return Ok(Executed::Failed(Failure {
            class: FailureClass::Compile,
            message: format!(
                "the build passed its directory limit ({})",
                size_text(j.dir_limit)
            ),
            rule: Some(classify::rule("dir_limit")),
        }));
    }
    if o.log_full {
        return Ok(Executed::Failed(Failure {
            class: FailureClass::Compile,
            message: format!(
                "the build's output passed the log's {} MiB limit",
                j.limits.log >> 20
            ),
            rule: Some(classify::rule("log_limit")),
        }));
    }
    let tail = || {
        let text = engine::tail(&log, 64 << 10);
        let lines: Vec<&str> = text.lines().rev().take(20).collect();
        lines.into_iter().rev().collect::<Vec<_>>().join("\n")
    };
    if o.engine_failed() {
        return Err(format!("the engine ended the build (exit {:?}): {}", o.exit, tail()).into());
    }
    if !o.success() {
        // E06 story 6.3: the class from the log, by the versioned rules.
        let (class, rule) = classify::failed_build(&engine::tail(&log, 64 << 10));
        return Ok(Executed::Failed(Failure {
            class,
            message: format!("R CMD INSTALL failed (exit {:?}): {}", o.exit, tail()),
            rule: Some(rule),
        }));
    }
    let p = j.p;
    let out = j.dir.join(MOUNT).join("out");
    let no_binary = |message: String| {
        Ok(Executed::Failed(Failure {
            class: FailureClass::Compile,
            message,
            rule: Some(classify::rule("no_binary")),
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
    Ok(Executed::Built {
        binary,
        r_version,
        sysreqs,
    })
}

/// `16 GiB`, `512 MiB`, or bytes.
fn size_text(n: u64) -> String {
    for (shift, unit) in [(30, "GiB"), (20, "MiB"), (10, "KiB")] {
        if n >= 1 << shift && n.is_multiple_of(1 << shift) {
            return format!("{} {unit}", n >> shift);
        }
    }
    format!("{n} B")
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
                cpu_limit: true,
                platform: Some(target::AMD64.into()),
            })
        }
        fn image_platform(&self, _: &str) -> Result<String, String> {
            Ok(target::AMD64.into())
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
        fn commit(&self, _: &str, _: &str, _: &[(&str, &str)]) -> Result<(), String> {
            Ok(())
        }
        fn image_id(&self, _: &str) -> Result<Option<String>, String> {
            Ok(None)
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

    fn cfg_for(dir: &Path, target: &str) -> RunnerConfig {
        let mut c = cfg(dir);
        c.targets[0].name = target.to_owned();
        c
    }

    /// Story 6.5 (test 4): a runner never starts with a target of another
    /// architecture than its host's, so it never offers that capability;
    /// nor with an engine that is a client of another architecture's.
    #[test]
    fn a_runner_starts_only_on_the_architecture_of_its_targets() {
        let dir = tempfile::tempdir().unwrap();
        let start = |engine: fake::FakeEngine, target: &str| {
            let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
                "http://127.0.0.1:1",
                "t",
            ));
            Runner::new(client, Arc::new(engine), cfg_for(dir.path(), target)).err()
        };
        let on = |p: &str| fake::FakeEngine::new().on_platform(p);
        for (host, ours, theirs) in [
            (target::AMD64, "rhel-9-x86_64", "rhel-9-arm64"),
            (target::ARM64, "ubuntu-22.04-arm64", "ubuntu-22.04-x86_64"),
        ] {
            assert_eq!(start(on(host), ours), None);
            let e = start(on(host), theirs).expect("refused");
            assert!(e.contains(theirs) && e.contains(host), "{e}");
        }
        let e = start(
            on(target::ARM64).on_host(target::AMD64),
            "ubuntu-24.04-arm64",
        )
        .expect("refused");
        assert!(e.contains("the container engine runs linux/arm64"), "{e}");
        let e = start(on(target::AMD64), "debian-12-x86_64").expect("refused");
        assert!(e.contains("not built by this runner"), "{e}");
    }

    /// Story 6.5 (test 6): an image of another architecture than the
    /// target's runs nothing and ends the attempt as infrastructure.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_image_of_another_architecture_is_never_run() {
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &["libxml2-dev"], 60_000);
        let engine = fake::FakeEngine::new().images_for(target::ARM64);
        let end = one(&stub, &engine).await;
        let JobEnd::Posted(BuildStatusOrRetry::RetryElsewhere(m), _) = end else {
            panic!("{end:?}");
        };
        assert!(m.contains("is for linux/arm64"), "{m}");
        assert_eq!(stub.outcomes(), [JobOutcome::Failed]);
        assert!(engine.runs().is_empty(), "{:#?}", engine.runs());
    }

    /// Story 6.5: a `rhel-*` target's system requirements are installed by
    /// dnf, in the same phases and with the same record as Ubuntu's, and a
    /// result, built or failed, names the platform it ran on.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_rhel_target_installs_with_dnf() {
        for (exit, failed) in [(0, false), (SYSREQS_UNRESOLVED, true)] {
            let stub = Stub::new("a", &format!("r@{DIGEST}"), &["libxml2-devel"], 60_000);
            {
                let mut job = stub.job.lock().unwrap();
                job.as_mut().unwrap().payload["target"] = "rhel-8-arm64".into();
            }
            let engine = fake::FakeEngine::new()
                .on_platform(target::ARM64)
                .sysreqs(exit, Duration::ZERO);
            let work = tempfile::tempdir().unwrap();
            let mut c = cfg_for(work.path(), "rhel-8-arm64");
            c.targets[0].images = [("4.5".to_owned(), format!("r@{DIGEST}"))].into();
            let r = Runner::new(stub.clone(), Arc::new(engine.clone()), c).unwrap();
            r.run_once("1s").await.unwrap().unwrap();
            let install = &engine.runs()[0];
            // Review E1: an environment given to this container would be
            // committed with the layer and reach the offline build.
            assert_eq!(install.env, [], "{install:#?}");
            assert_eq!(failed, engine.commits() == 0);
            assert!(install.network && install.mounts.is_empty());
            let script = install.argv.join(" ");
            assert!(script.contains("--enablerepo=powertools"), "{script}");
            assert!(script.contains(" install -y libxml2-devel ||"), "{script}");
            assert!(!script.contains("apt-get"), "{script}");
            let result = stub.results.lock().unwrap()[0].result.clone().unwrap();
            let p = &result["provenance"];
            assert_eq!(p["engine"], "fake 0, rootless, linux/arm64", "{result}");
            if failed {
                assert_eq!(result["failure"]["class"], "system_requirement");
            } else {
                assert_eq!(p["sysreqs"]["installed"][0]["package"], "libxml2-devel");
                assert!(p["sysreqs"]["manifest"].is_object(), "{p}");
            }
        }
    }

    /// A result the registry refuses is posted once and said to be
    /// unposted, with the registry's code; the runner goes on.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_result_ends_unposted() {
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000).with(|s| s.refuses = true);
        let end = one(&stub, &fake::FakeEngine::new().failing(&["a"])).await;
        assert!(
            matches!(&end, JobEnd::Unposted(e) if e.contains("jobs.result_invalid")),
            "{end:?}"
        );
        assert_eq!(stub.outcomes(), [JobOutcome::Done]);
    }

    /// Runs `n` copies of a job under [`Runner::run`] until `done` results
    /// are posted; the results' messages and the runner.
    async fn run_all(
        engine: &fake::FakeEngine,
        packages: &[&str],
        n: usize,
        done: usize,
    ) -> (Arc<Stub>, Vec<String>) {
        let stub = Stub::new("a", &format!("r@{DIGEST}"), packages, 60_000);
        {
            let base = stub.job.lock().unwrap().take().unwrap();
            let mut q = stub.queue.lock().unwrap();
            for i in 0..n {
                let mut j = base.clone();
                j.id = format!("0193b1c2-0000-7000-8000-00000000002{i}");
                q.push(j);
            }
        }
        let work = tempfile::tempdir().unwrap();
        let r = Arc::new(runner(&stub, engine, work.path()));
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(async move { r.run(rx).await });
        for _ in 0..500 {
            if stub.results.lock().unwrap().len() >= done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Time for one more, were it leased.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the runner stops")
            .unwrap();
        let said = stub
            .results
            .lock()
            .unwrap()
            .iter()
            .filter_map(|r| r.error.as_ref().map(|e| e.message.clone()))
            .collect();
        (stub, said)
    }

    /// Review I2: system requirements that do not install together are the
    /// job's, retried, and never pause this host's other targets; the
    /// registry is told what the package manager said.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_set_that_does_not_install_pauses_no_host() {
        let engine = fake::FakeEngine::new().sysreqs(SYSREQS_BROKEN, Duration::ZERO);
        let n = PAUSE_AFTER as usize + 2;
        let (stub, said) = run_all(&engine, &["libxml2-dev"], n, n).await;
        assert_eq!(said.len(), n, "every job was tried: {said:#?}");
        assert!(stub.outcomes().iter().all(|o| *o == JobOutcome::Failed));
        assert!(
            said[0].contains("do not install together: ") && said[0].contains("(fake)"),
            "{said:#?}"
        );
        // An archive that cannot be reached still pauses it.
        let engine = fake::FakeEngine::new().sysreqs(90, Duration::ZERO);
        let paused = PAUSE_AFTER as usize;
        let (_, said) = run_all(&engine, &["libxml2-dev"], n, paused).await;
        assert_eq!(said.len(), paused, "{said:#?}");
        assert!(said[0].contains("(exit Some(90)): "), "{said:#?}");
    }

    /// Review E5: an image of another architecture stops its own target
    /// only: its capability is offered no more, and nothing is paused.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_foreign_image_is_not_leased_for_again() {
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000);
        let work = tempfile::tempdir().unwrap();
        let mut c = cfg(work.path());
        let other = format!("sha256:{}", "b".repeat(64));
        c.targets[0].images = [
            ("4.5".to_owned(), format!("r@{DIGEST}")),
            ("4.4".to_owned(), format!("r@{other}")),
        ]
        .into();
        let engine = fake::FakeEngine::new().images_for(target::ARM64);
        let r = Runner::new(stub.clone(), Arc::new(engine), c).unwrap();
        assert_eq!(r.lease_request("1s").capabilities.len(), 2);
        let end = r.run_once("1s").await.unwrap().unwrap();
        assert!(
            matches!(
                end,
                JobEnd::Posted(BuildStatusOrRetry::RetryElsewhere(_), _)
            ),
            "{end:?}"
        );
        assert_eq!(
            r.lease_request("1s").capabilities,
            [format!("build:ubuntu-24.04-x86_64:4.4:{other}")]
        );
        // The last image refused: nothing is leased.
        let engine = fake::FakeEngine::new().images_for(target::ARM64);
        let (stub, said) = run_all(&engine, &[], 3, 1).await;
        assert_eq!(said.len(), 1, "{said:#?}");
        assert_eq!(stub.leases.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn what_the_package_manager_said_is_bounded_and_holds_no_password() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let mut text = "noise\n".repeat(5000);
        text.push_str("Error: https://user:pw@mirror.example/a/x@y failed, ftp://h/b\n");
        std::fs::write(&log, text).unwrap();
        let said = manager_said(&log);
        assert!(
            said.ends_with("Error: https://mirror.example/a/x@y failed, ftp://h/b"),
            "{said}"
        );
        assert!(said.len() <= 2048 && said.lines().count() == 20);
    }

    /// Review E1: a layer made before the recipe changed is never used
    /// again and is removed at start.
    #[test]
    fn a_layers_tag_names_how_it_was_made() {
        let tag = sysreqs_tag(DIGEST, &["libxml2-devel".to_owned()]);
        assert!(tag.starts_with("localhost/openseat-sysreqs:r2-"), "{tag}");
        assert!(!other_recipe(&tag));
        let hash = "0123456789abcdef01234567";
        for (tag, other) in [
            (format!("localhost/openseat-sysreqs:{hash}"), true),
            (format!("localhost/openseat-sysreqs:r1-{hash}"), true),
            (format!("localhost/openseat-sysreqs:r2-{hash}"), false),
            (format!("docker.io/someone/else:{hash}"), false),
            ("localhost/openseat-sysreqs:kept".to_owned(), false),
        ] {
            assert_eq!(other_recipe(&tag), other, "{tag}");
        }
    }

    /// Story 6.5 (test 11): what is no plain package name never reaches the
    /// package manager's shell, on either distribution.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_name_that_is_no_package_name_reaches_no_shell() {
        for (target, bad) in [
            ("ubuntu-24.04-x86_64", "libxml2-dev;id"),
            ("rhel-9-x86_64", "$(id)"),
            ("rhel-9-x86_64", "--nogpgcheck"),
        ] {
            let stub = Stub::new("a", &format!("r@{DIGEST}"), &[bad], 60_000);
            stub.job.lock().unwrap().as_mut().unwrap().payload["target"] = target.into();
            let engine = fake::FakeEngine::new();
            let work = tempfile::tempdir().unwrap();
            let mut c = cfg_for(work.path(), target);
            c.targets[0].images = [("4.5".to_owned(), format!("r@{DIGEST}"))].into();
            let r = Runner::new(stub.clone(), Arc::new(engine.clone()), c).unwrap();
            let end = r.run_once("1s").await.unwrap().unwrap();
            assert_eq!(
                end,
                JobEnd::Posted(
                    BuildStatusOrRetry::Failed(FailureClass::SystemRequirement),
                    ResultStatus::Recorded
                ),
                "{bad}"
            );
            assert!(engine.runs().is_empty(), "{bad}: {:#?}", engine.runs());
        }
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
    use std::sync::atomic::AtomicUsize;

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// What the stub registry answers a heartbeat.
    #[derive(Clone, Copy, PartialEq)]
    enum Beat {
        Fine,
        LeaseLost,
        CallOff,
        /// The heartbeat after `after` never answers; later ones do.
        Hang,
        /// The heartbeat after `after` answers after 200 ms (two intervals of
        /// a 300 ms lease, within the lease); the others at once.
        Late,
        /// Once a result is in, heartbeats are refused (`ended`), and the
        /// result's answer takes 350 ms: more than three intervals.
        Ended,
    }

    /// A registry with one job: it records results and outputs, answers
    /// heartbeats as told after `after` of them, and serves the inputs
    /// (`slow`: through a FIFO written over about a second).
    struct Stub {
        job: Mutex<Option<LeasedJob>>,
        /// Jobs handed out after `job`, one per lease; and lease calls.
        queue: Mutex<Vec<LeasedJob>>,
        leases: AtomicUsize,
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
        /// Late heartbeats that ran to their answer (a renewal committed).
        late_answered: Arc<AtomicUsize>,
        /// Refuses a failure naming a `rule`, as a registry before story
        /// 6.3 does (`Failure` takes no unknown field).
        before_rules: bool,
        /// Refuses every result (`jobs.result_invalid`), as a registry does
        /// one that names another platform than the target's.
        refuses: bool,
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
                    ..Sysreqs::default()
                },
                cpus: None,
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
                queue: Mutex::new(Vec::new()),
                leases: AtomicUsize::new(0),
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
                late_answered: Arc::new(AtomicUsize::new(0)),
                before_rules: false,
                refuses: false,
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
            self.leases.fetch_add(1, Ordering::SeqCst);
            let job = self
                .job
                .lock()
                .unwrap()
                .take()
                .or_else(|| self.queue.lock().unwrap().pop());
            Box::pin(async move { Ok(job.into_iter().collect()) })
        }
        fn heartbeat(&self, _: &str, _: i64) -> BoxFuture<'_, Result<Heartbeat, Error>> {
            let n = self.beats.fetch_add(1, Ordering::SeqCst) + 1;
            self.beat_times.lock().unwrap().push(Instant::now());
            let beat = match self.beat {
                Beat::Hang if n == self.after + 1 => Beat::Hang,
                Beat::Hang => Beat::Fine,
                Beat::Late if n == self.after + 1 => Beat::Late,
                Beat::Late => Beat::Fine,
                b if n > self.after => b,
                _ => Beat::Fine,
            };
            let late = self.late_answered.clone();
            if beat == Beat::Ended && !self.results.lock().unwrap().is_empty() {
                late.fetch_add(1, Ordering::SeqCst);
                return Box::pin(async {
                    Err(Error::new(RegistryCode::JobsLeaseLost, "over").with_detail(
                        serde_json::json!({ "reason": "ended", "current_fencing": 1 }),
                    ))
                });
            }
            Box::pin(async move {
                if beat == Beat::Hang {
                    std::future::pending::<()>().await;
                }
                if beat == Beat::Late {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    late.fetch_add(1, Ordering::SeqCst);
                }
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
            let ruled = r
                .result
                .as_ref()
                .is_some_and(|v| v["failure"].get("rule").is_some());
            self.results.lock().unwrap().push(r);
            if self.refuses {
                return Box::pin(async {
                    Err(Error::new(RegistryCode::JobsResultInvalid, "refused")
                        .with_detail(serde_json::json!({ "field": "provenance.engine" })))
                });
            }
            if self.before_rules && ruled {
                return Box::pin(async {
                    Err(Error::new(
                        RegistryCode::JobsResultInvalid,
                        "the result does not fit the build result",
                    )
                    .with_detail(serde_json::json!({
                        "field": "failure",
                        "problem": "unknown field `rule`, expected `class` or `message`",
                    })))
                });
            }
            let slow = self.beat == Beat::Ended;
            Box::pin(async move {
                if slow {
                    tokio::time::sleep(Duration::from_millis(350)).await;
                }
                Ok(ResultStatus::Recorded)
            })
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

    /// Story 6.5: a heartbeat refused because the job's own result was just
    /// recorded is no lost lease: the result's answer is what counts.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_heartbeat_behind_the_result_is_no_lost_lease() {
        let stub = Stub::new("pkg", &format!("r@{DIGEST}"), &[], 60_000).with(|s| {
            s.beat = Beat::Ended;
        });
        let end = one(&stub, &fake::FakeEngine::new()).await;
        assert_eq!(
            end,
            JobEnd::Posted(BuildStatusOrRetry::Built, ResultStatus::Recorded)
        );
        assert!(
            stub.late_answered.load(Ordering::SeqCst) > 0,
            "a heartbeat was refused while the result was on its way"
        );
        assert_eq!(stub.outcomes(), [JobOutcome::Done], "posted once");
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
            removed.iter().any(|n| n.starts_with("osr-build-w_")),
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
        assert!(runs[0].network, "{runs:#?}");
        assert!(
            runs.iter().all(|r| r.mounts.is_empty()),
            "no build ran: {runs:#?}"
        );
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
        engine.leftover("osr-build-w_0193-1");
        engine.leftover("osr-build-w_0193-1-sysreqs");
        engine.leftover("osr-build-other_0193-1");
        // Another runner whose name starts with this one's (`w-2`).
        engine.leftover("osr-build-w-2_0193-1");
        let work = tempfile::tempdir().unwrap();
        runner(&stub, &engine, work.path()).sweep().await;
        assert_eq!(
            engine.removed().into_iter().collect::<Vec<_>>(),
            ["osr-build-w_0193-1", "osr-build-w_0193-1-sysreqs"]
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
        assert_eq!(runs.len(), 3, "install, its record, the build");
        assert!(runs[0].timeout <= Duration::from_secs(3));
        let build = runs.last().unwrap();
        assert!(!build.mounts.is_empty());
        assert!(
            build.timeout <= Duration::from_millis(1600),
            "the build gets what is left: {:?}",
            build.timeout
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

    /// E06 story 6.3 (deferred ci-podman-crit5-leaselost): a heartbeat
    /// the registry never answers does not hold back the next ones (the
    /// lease would run out behind it); the build goes on and is posted.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unanswered_heartbeat_does_not_stop_the_next_ones() {
        let engine = fake::FakeEngine::new();
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000).with(|s| {
            s.slow = true;
            s.beat = Beat::Hang;
            s.after = 1;
        });
        let end = one(&stub, &engine).await;
        assert!(
            matches!(end, JobEnd::Posted(BuildStatusOrRetry::Built, _)),
            "{end:?}"
        );
        let beats = stub.beat_times.lock().unwrap().len();
        assert!(
            beats >= 4,
            "heartbeats went on after the one unanswered: {beats}"
        );
    }

    /// Story 6.3 review: a heartbeat answered after its interval but
    /// within the lease still renews it (it runs to its answer on its own
    /// task, not cancelled at the interval), and the next ones go on.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_late_heartbeat_runs_to_its_answer() {
        let engine = fake::FakeEngine::new();
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000).with(|s| {
            s.slow = true;
            s.beat = Beat::Late;
            s.after = 1;
        });
        let end = one(&stub, &engine).await;
        assert!(
            matches!(end, JobEnd::Posted(BuildStatusOrRetry::Built, _)),
            "{end:?}"
        );
        assert_eq!(
            stub.late_answered.load(Ordering::SeqCst),
            1,
            "the late heartbeat was answered"
        );
        assert!(stub.beat_times.lock().unwrap().len() >= 4);
    }

    /// Story 6.3 review: the reason a refused heartbeat's 409 gives, as the
    /// registry's `refused_heartbeat` writes it.
    #[test]
    fn a_refusal_names_its_reason() {
        let e = Error::new(RegistryCode::JobsLeaseLost, "the lease was lost").with_detail(
            serde_json::json!({
                "current_fencing": 3,
                "reason": "expired",
                "lease_expires_at": "2026-12-23T10:00:00.000Z",
            }),
        );
        assert_eq!(
            Refusal::of(&e),
            Refusal {
                reason: "expired".into(),
                current_fencing: "3".into(),
                lease_expires_at: "2026-12-23T10:00:00.000Z".into(),
            }
        );
        let bare = Refusal::of(&Error::new(RegistryCode::JobsLeaseLost, "lost"));
        assert_eq!(
            (bare.reason.as_str(), bare.lease_expires_at.as_str()),
            ("unknown", "")
        );
    }

    /// Story 6.3 review (upgrade order): a registry before story 6.3
    /// refuses a failure's `rule`; the runner posts the failure again with
    /// the rule in its message, so it is still recorded (negative cache).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_registry_before_rules_still_gets_the_failure() {
        let engine = fake::FakeEngine::new().failing(&["a"]);
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000).with(|s| {
            s.before_rules = true;
        });
        let end = one(&stub, &engine).await;
        assert_eq!(
            end,
            JobEnd::Posted(
                BuildStatusOrRetry::Failed(FailureClass::Compile),
                ResultStatus::Recorded
            )
        );
        let results = stub.results.lock().unwrap();
        assert_eq!(results.len(), 2, "{results:?}");
        let f = &results[1].result.as_ref().unwrap()["failure"];
        assert!(f.get("rule").is_none(), "{f}");
        assert!(
            f["message"].as_str().unwrap().ends_with("(rule 1:default)"),
            "{f}"
        );
        assert_eq!(f["class"], "compile");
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

    #[tokio::test(flavor = "multi_thread")]
    async fn a_cached_system_requirements_image_is_refreshed_after_its_ttl() {
        let pkgs = ["libxml2-dev"];
        // Young: built once, then reused.
        let engine = fake::FakeEngine::new();
        for _ in 0..2 {
            let stub = Stub::new("a", &format!("r@{DIGEST}"), &pkgs, 60_000);
            let end = one(&stub, &engine).await;
            assert_eq!(
                end,
                JobEnd::Posted(BuildStatusOrRetry::Built, ResultStatus::Recorded)
            );
        }
        assert_eq!(engine.commits(), 1);
        // Older than the TTL (7d): built again.
        let engine = fake::FakeEngine::new().sysreqs_age(Duration::from_secs(8 * 86_400));
        for _ in 0..2 {
            let stub = Stub::new("a", &format!("r@{DIGEST}"), &pkgs, 60_000);
            one(&stub, &engine).await;
        }
        assert_eq!(engine.commits(), 2);
        // A refresh the archive refuses: the old image is used, as its
        // record says.
        engine.set_sysreqs_exit(90);
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &pkgs, 60_000);
        let end = one(&stub, &engine).await;
        assert_eq!(
            end,
            JobEnd::Posted(BuildStatusOrRetry::Built, ResultStatus::Recorded)
        );
        assert_eq!(engine.commits(), 2);
        let r = stub.results.lock().unwrap()[0].result.clone().unwrap();
        let sys = &r["provenance"]["sysreqs"];
        assert!(
            sys["image_id"].as_str().unwrap().starts_with("sha256:"),
            "{sys}"
        );
        assert_eq!(sys["installed"][0]["package"], "libxml2-dev");
        assert_eq!(sys["installed"][0]["version"], "1.0-fake2");
        assert!(sys["manifest"].is_object(), "{sys}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn system_requirements_images_of_unconfigured_images_are_removed_at_start() {
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000);
        let engine = fake::FakeEngine::new();
        let other = format!("sha256:{}", "b".repeat(64));
        engine.labelled("localhost/openseat-sysreqs:kept", SYSREQS_LABEL, DIGEST);
        engine.labelled("localhost/openseat-sysreqs:gone", SYSREQS_LABEL, &other);
        engine.labelled("docker.io/someone/else:1", SYSREQS_LABEL, &other);
        // Of the configured image, but made as an earlier version did.
        let old = "localhost/openseat-sysreqs:0123456789abcdef01234567";
        engine.labelled(old, SYSREQS_LABEL, DIGEST);
        let work = tempfile::tempdir().unwrap();
        runner(&stub, &engine, work.path()).sweep().await;
        assert_eq!(
            engine.images(),
            [
                "docker.io/someone/else:1",
                "localhost/openseat-sysreqs:kept"
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_build_that_fills_its_directory_fails_compile() {
        let engine = fake::FakeEngine::new().fills_dir(&["a"]);
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000);
        let end = one(&stub, &engine).await;
        assert_eq!(
            end,
            JobEnd::Posted(
                BuildStatusOrRetry::Failed(FailureClass::Compile),
                ResultStatus::Recorded
            )
        );
        let r = stub.results.lock().unwrap()[0].result.clone().unwrap();
        let m = r["failure"]["message"].as_str().unwrap();
        assert_eq!(m, "the build passed its directory limit (16 GiB)");
        let build = engine
            .runs()
            .into_iter()
            .find(|r| !r.mounts.is_empty())
            .unwrap();
        let (dir, max) = build.watch_dir.unwrap();
        assert!(dir.ends_with("build") && max == 16 << 30, "{dir:?} {max}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn infrastructure_failures_in_a_row_pause_leasing() {
        let stub = Stub::new("a", &format!("r@{DIGEST}"), &[], 60_000);
        {
            // Jobs whose image this host does not have: each an
            // infrastructure failure.
            let base = stub.job.lock().unwrap().take().unwrap();
            let mut q = stub.queue.lock().unwrap();
            for i in 0..4 {
                let mut j = base.clone();
                j.id = format!("0193b1c2-0000-7000-8000-00000000001{i}");
                j.payload["image_digest"] =
                    serde_json::Value::from(format!("sha256:{}", "c".repeat(64)));
                q.push(j);
            }
        }
        let engine = fake::FakeEngine::new();
        let work = tempfile::tempdir().unwrap();
        let r = Arc::new(runner(&stub, &engine, work.path()));
        let (tx, rx) = watch::channel(false);
        let r2 = r.clone();
        let task = tokio::spawn(async move { r2.run(rx).await });
        for _ in 0..100 {
            if stub.results.lock().unwrap().len() >= PAUSE_AFTER as usize {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert_eq!(
            stub.results.lock().unwrap().len(),
            PAUSE_AFTER as usize,
            "paused after three"
        );
        assert_eq!(
            stub.leases.load(Ordering::SeqCst),
            PAUSE_AFTER as usize,
            "no lease while paused"
        );
        let _ = tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("a stop ends the pause")
            .unwrap();
    }
}

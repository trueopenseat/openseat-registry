//! `openseat-registry-runner` (E06 story 6.1; spine AD-18, ADR-002,
//! INV-2; build-job.yaml): leases `build` jobs over `/api/v1/jobs/*`,
//! reads the source and each dependency by the signed blob URL issued for
//! the job, installs the resolved system requirements, builds the binary
//! with `R CMD INSTALL --build` in a container with no network, a
//! read-only root and no capabilities, uploads the binary and the build
//! log as job outputs, and posts the result with its provenance. It
//! heartbeats while it works and abandons a job whose lease it lost.
//!
//! The registry never builds; this is the only build executor.

pub mod config;
pub mod engine;
#[cfg(feature = "test-fixtures")]
pub mod fake;

use config::RunnerConfig;
use engine::{Engine, EngineInfo, Mount, RunSpec};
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
use std::time::Duration;
use tokio::sync::watch;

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

/// The part of a job's directory mounted at `/build`: inputs, the build
/// script, the library and the output. The build log is written beside
/// it, out of the package's reach.
const MOUNT: &str = "build";

/// How a job ended for the runner.
#[derive(Clone, Debug, PartialEq)]
pub enum JobEnd {
    /// The result was posted (`built`, `failed`, or an infrastructure
    /// failure as `outcome: failed`).
    Posted(BuildStatusOrRetry, ResultStatus),
    /// The lease was lost (heartbeat or post answered `jobs.lease_lost`):
    /// the work was dropped, nothing posted.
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
}

/// The runner.
pub struct Runner {
    client: Arc<dyn LeaseClient>,
    engine: Arc<dyn Engine>,
    cfg: RunnerConfig,
    info: EngineInfo,
    worker: String,
}

/// What a job's work came to, before it is posted.
enum Executed {
    Built { binary: PathBuf, r_version: String },
    Failed(Failure),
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

/// The R version a binary was built with: its `<pkg>/DESCRIPTION`'s
/// `Built: R 4.5.1; …`.
pub fn built_r_version(binary: &Path) -> Option<String> {
    let f = std::fs::File::open(binary).ok()?;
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
            std::env::var("HOSTNAME").unwrap_or_else(|_| "openseat-registry-runner".to_owned())
        });
        std::fs::create_dir_all(&cfg.work_dir)
            .map_err(|e| format!("work_dir {}: {e}", cfg.work_dir.display()))?;
        Ok(Self {
            client,
            engine,
            cfg,
            info,
            worker,
        })
    }

    pub fn engine_info(&self) -> &EngineInfo {
        &self.info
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

    /// Leases and runs jobs until `stop` turns true.
    pub async fn run(&self, mut stop: watch::Receiver<bool>) {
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
                        let end = self.run_job(job).await;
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
        let dir = self
            .cfg
            .work_dir
            .join(format!("job-{}-{}", job.id, job.fencing));
        let name = format!(
            "osr-build-{}-{}",
            job.id
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect::<String>(),
            job.fencing
        );
        let every =
            Duration::from_millis(u64::try_from(job.lease_ttl_ms / 3).unwrap_or(1000).max(100));
        let mut tick = tokio::time::interval(every);
        tick.tick().await;
        let work = self.work(&job, &dir, &name);
        tokio::pin!(work);
        let end = loop {
            tokio::select! {
                end = &mut work => break end,
                _ = tick.tick() => {
                    match self.client.heartbeat(&job.id, job.fencing).await {
                        Ok(h) if h.cancel => {
                            tracing::info!(job = %job.id, "the registry called the build off");
                        }
                        Ok(_) => {}
                        Err(e) if e.code == RegistryCode::JobsLeaseLost || e.code == RegistryCode::JobsNotFound => {
                            tracing::warn!(job = %job.id, "the lease was lost; the build is dropped");
                            let engine = self.engine.clone();
                            let n = name.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                engine.remove(&n);
                                engine.remove(&format!("{n}-sysreqs"));
                            })
                            .await;
                            break JobEnd::LeaseLost;
                        }
                        Err(e) => tracing::warn!(job = %job.id, code = %e.code, "a heartbeat failed"),
                    }
                }
            }
        };
        let _ = std::fs::remove_dir_all(&dir);
        end
    }

    /// Fetch, build, upload, post.
    async fn work(&self, job: &LeasedJob, dir: &Path, name: &str) -> JobEnd {
        let p: BuildPayload = match serde_json::from_value(job.payload.clone()) {
            Ok(p) => p,
            Err(e) => {
                return self
                    .retry(job, &format!("the payload is not a build payload: {e}"))
                    .await;
            }
        };
        if !self.cfg.has_image(&p.target, &p.r_minor, &p.image) {
            return self
                .retry(
                    job,
                    &format!(
                        "no image {} configured for {} R {}",
                        p.image, p.target, p.r_minor
                    ),
                )
                .await;
        }
        let log = dir.join("build.log");
        if let Err(e) = self.prepare(job, &p, dir).await {
            return self.retry(job, &e).await;
        }
        let executed = if p.unresolved.is_empty() {
            let engine = self.engine.clone();
            let (p2, dir2, name2) = (p.clone(), dir.to_owned(), name.to_owned());
            let timeout =
                Duration::from_millis(u64::try_from(job.timeout_ms).unwrap_or(0).max(1000));
            match tokio::task::spawn_blocking(move || {
                execute(engine.as_ref(), &p2, &dir2, &name2, timeout)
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
        let file = std::fs::File::open(path)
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
    async fn prepare(&self, job: &LeasedJob, p: &BuildPayload, dir: &Path) -> Result<(), String> {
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
        let timeout = Duration::from_millis(u64::try_from(job.timeout_ms).unwrap_or(0).max(1000));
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
            let mut file = self
                .client
                .read_blob(
                    url,
                    BlobLimits {
                        max_bytes: input.size,
                        timeout,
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
            let mut out = std::fs::File::create(&dest).map_err(infra)?;
            std::io::copy(&mut file, &mut out).map_err(infra)?;
            let got = sha256_file(&dest).map_err(infra)?;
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

/// The image with the job's system requirements installed: the pinned
/// image itself when there are none, else a local image committed from a
/// container that ran only the distribution's package manager (with a
/// network: it reaches the distribution's archive, and runs no package
/// code), cached by image and package list.
fn sysreqs_image(
    engine: &dyn Engine,
    p: &BuildPayload,
    dir: &Path,
    name: &str,
    timeout: Duration,
) -> Result<Result<String, Failure>, String> {
    let packages = &p.sysreqs.packages;
    if packages.is_empty() {
        return Ok(Ok(p.image.clone()));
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
    h.update(p.image.as_bytes());
    for n in packages {
        h.update(b"\n");
        h.update(n.as_bytes());
    }
    let tag = format!(
        "localhost/openseat-sysreqs:{}",
        &hex::encode(h.finalize())[..24]
    );
    if engine.image_exists(&tag)? {
        append(
            &dir.join("build.log"),
            &format!(
                "== system requirements {} (cached {tag})\n",
                packages.join(" ")
            ),
        );
        return Ok(Ok(tag));
    }
    let log = dir.join("build.log");
    append(
        &log,
        &format!(
            "== installing system requirements: {}\n",
            packages.join(" ")
        ),
    );
    let container = format!("{name}-sysreqs");
    let spec = RunSpec {
        name: container.clone(),
        image: p.image.clone(),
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
                "apt-get update -qq && apt-get install -y --no-install-recommends {}",
                packages.join(" ")
            ),
        ],
        timeout,
        log: log.clone(),
    };
    let outcome = engine.run(&spec);
    let result = match outcome {
        Ok(o) if o.success() => engine.commit(&container, &tag).map(|()| Ok(tag)),
        Ok(o) => Ok(Err(Failure {
            class: if o.timed_out {
                FailureClass::Timeout
            } else {
                FailureClass::SystemRequirement
            },
            message: format!(
                "installing {} failed (exit {:?})",
                packages.join(" "),
                o.exit
            ),
        })),
        Err(e) => Err(e),
    };
    engine.remove(&container);
    result
}

/// The container part of a job: the image, its system requirements, then
/// the build itself, offline and read-only.
fn execute(
    engine: &dyn Engine,
    p: &BuildPayload,
    dir: &Path,
    name: &str,
    timeout: Duration,
) -> Result<Executed, String> {
    engine.ensure_image(&p.image)?;
    let image = match sysreqs_image(engine, p, dir, name, timeout)? {
        Ok(i) => i,
        Err(f) => return Ok(Executed::Failed(f)),
    };
    let log = dir.join("build.log");
    let spec = RunSpec {
        name: name.to_owned(),
        image,
        network: false,
        locked_down: true,
        keep: false,
        mounts: vec![Mount {
            host: dir.join(MOUNT),
            container: "/build".into(),
            read_only: false,
        }],
        workdir: "/build".into(),
        env: Vec::new(),
        argv: vec!["sh".into(), "/build/build.sh".into()],
        timeout,
        log: log.clone(),
    };
    let o = engine.run(&spec)?;
    if o.timed_out {
        return Ok(Executed::Failed(Failure {
            class: FailureClass::Timeout,
            message: format!("the build passed its {} s limit", timeout.as_secs()),
        }));
    }
    if !o.success() {
        let text = engine::excerpt(&log, 1 << 20);
        let tail: Vec<&str> = text.lines().rev().take(20).collect();
        return Ok(Executed::Failed(Failure {
            class: FailureClass::Compile,
            message: format!(
                "R CMD INSTALL failed (exit {:?}): {}",
                o.exit,
                tail.into_iter().rev().collect::<Vec<_>>().join("\n")
            ),
        }));
    }
    let prefix = format!("{}_{}_R_", p.source.package, p.source.version);
    let binary = std::fs::read_dir(dir.join(MOUNT).join("out"))
        .map_err(infra)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|f| {
            f.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".tar.gz"))
        });
    let Some(binary) = binary else {
        return Ok(Executed::Failed(Failure {
            class: FailureClass::Compile,
            message: "the build wrote no binary".into(),
        }));
    };
    let Some(r_version) = built_r_version(&binary) else {
        return Ok(Executed::Failed(Failure {
            class: FailureClass::Compile,
            message: "the binary's DESCRIPTION names no `Built: R …`".into(),
        }));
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
            })
        }
        fn ensure_image(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn image_exists(&self, _: &str) -> Result<bool, String> {
            Ok(true)
        }
        fn run(&self, _: &RunSpec) -> Result<RunOutcome, String> {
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
}

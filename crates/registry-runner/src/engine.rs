//! Container engines. The runner builds only through an [`Engine`]: the
//! real one drives the podman CLI ([`CliEngine`]); tests use a
//! deterministic fake (`fake::FakeEngine`, feature `test-fixtures`).
//!
//! A build container gets no network (`--network=none`), a read-only root
//! filesystem, no capabilities and no new privileges; only `/build` (the
//! job's directory on the host) is writable. Podman must run rootless:
//! [`crate::Runner::new`] refuses an engine that is not, so the container's
//! root is the runner's unprivileged user on the host.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The bounds put on what a container runs (story 6.1 review F60, F61).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `--ulimit nproc`: processes of the container's user.
    pub nproc: u64,
    /// `--ulimit fsize`: the largest file it may write, in bytes.
    pub fsize: u64,
    /// `--memory` (and `--memory-swap`, so no swap), when the engine has
    /// the cgroup memory controller (rootless podman needs it delegated).
    pub memory: Option<u64>,
    /// `--pids-limit`, when the engine has the cgroup pids controller.
    pub pids: Option<u64>,
    /// `--cpus`: the job's `cpus` (story 6.2, `[build] cpus`), when the
    /// engine has the cgroup cpu controller.
    pub cpus: Option<u32>,
    /// The most bytes of its output kept in the log; past it the container
    /// is removed and the run ends `log_full`.
    pub log: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            nproc: 4096,
            fsize: 4 << 30,
            memory: None,
            pids: None,
            cpus: None,
            log: 64 << 20,
        }
    }
}

/// A bind mount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub host: PathBuf,
    pub container: String,
    pub read_only: bool,
}

/// One container run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSpec {
    /// The container's name (one per job and phase), for kill and commit.
    pub name: String,
    pub image: String,
    /// `false`: `--network=none`. Only the system-requirements phase, which
    /// runs the distribution's package manager and no package code, has a
    /// network.
    pub network: bool,
    /// A read-only root filesystem, no capabilities (the build phase).
    pub locked_down: bool,
    /// Keep the container after it exits (to commit it).
    pub keep: bool,
    pub mounts: Vec<Mount>,
    pub workdir: String,
    pub env: Vec<(String, String)>,
    pub argv: Vec<String>,
    pub timeout: Duration,
    /// Where its stdout and stderr go (at most `limits.log` bytes of them).
    pub log: PathBuf,
    pub limits: Limits,
    /// A host directory whose size (blocks of every entry, links not
    /// followed) and entry count the run may not pass: checked every
    /// [`DIR_CHECK_EVERY`]; past it the container is removed and the run
    /// ends `dir_full` (story 6.1 review F90).
    pub watch_dir: Option<(PathBuf, u64)>,
}

/// How often a watched directory is measured (a soft bound: a run may
/// pass its limit by what it writes in this time).
pub const DIR_CHECK_EVERY: Duration = Duration::from_secs(5);

/// The most entries a watched directory may hold.
pub const DIR_MAX_ENTRIES: u64 = 2_000_000;

/// Whether `root` holds more than `max` bytes (allocated blocks) or
/// [`DIR_MAX_ENTRIES`] entries. Links are not followed; a directory that
/// cannot be read is made the owner's to read (package code runs as the
/// runner's user), and one that still cannot counts as over.
pub fn dir_over(root: &std::path::Path, max: u64) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (mut bytes, mut entries) = (0u64, 0u64);
    let mut stack = vec![root.to_owned()];
    while let Some(d) = stack.pop() {
        let read = std::fs::read_dir(&d).or_else(|_| {
            let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
            std::fs::read_dir(&d)
        });
        let Ok(read) = read else {
            return true;
        };
        for e in read.flatten() {
            let Ok(m) = std::fs::symlink_metadata(e.path()) else {
                continue;
            };
            bytes = bytes.saturating_add(m.blocks().saturating_mul(512));
            entries += 1;
            if bytes > max || entries > DIR_MAX_ENTRIES {
                return true;
            }
            if m.is_dir() {
                stack.push(e.path());
            }
        }
    }
    false
}

/// How a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunOutcome {
    /// The exit code; `None` when killed.
    pub exit: Option<i32>,
    pub timed_out: bool,
    /// Its output passed `limits.log`: the container was removed.
    pub log_full: bool,
    /// The run was called off (the cancel flag): the container was removed.
    pub cancelled: bool,
    /// Its watched directory passed its limit: the container was removed.
    pub dir_full: bool,
}

impl RunOutcome {
    /// An exit code, nothing else.
    pub fn exited(code: i32) -> Self {
        Self {
            exit: Some(code),
            timed_out: false,
            log_full: false,
            cancelled: false,
            dir_full: false,
        }
    }

    pub fn success(&self) -> bool {
        self.exit == Some(0)
            && !self.timed_out
            && !self.log_full
            && !self.cancelled
            && !self.dir_full
    }

    /// Whether the engine or the host ended the run, not what ran in it:
    /// podman and docker exit 125 when the container could not be made,
    /// 126/127 when its command could not run, 137 when it was killed
    /// (the kernel's OOM killer, or a kill from outside: the runner's own
    /// kills are `timed_out`, `log_full` or `cancelled`), and no code when
    /// the CLI itself died of a signal (story 6.1 review F57).
    pub fn engine_failed(&self) -> bool {
        !self.timed_out
            && !self.log_full
            && !self.cancelled
            && !self.dir_full
            && matches!(self.exit, None | Some(125..=127) | Some(137))
    }
}

/// What the engine says of itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineInfo {
    pub name: String,
    pub version: String,
    pub rootless: bool,
    /// Whether the cgroup memory and pids controllers are available to the
    /// engine's containers (`--memory`, `--pids-limit` work).
    pub cgroup_limits: bool,
    /// Whether the cgroup cpu controller is (`--cpus` works; story 6.2).
    pub cpu_limit: bool,
    /// The container platform it runs natively (`linux/amd64`,
    /// `linux/arm64`; E06 story 6.5): the runner starts only on the
    /// platform of its targets, and the registry refuses a result from
    /// another one, or, for an arm64 target, from one that names none.
    pub platform: Option<String>,
}

impl EngineInfo {
    /// `podman 5.0.3, rootless`, with the platform when known: `podman
    /// 5.0.3, rootless, linux/arm64`.
    pub fn describe(&self) -> String {
        let mut out = format!(
            "{} {}, {}",
            self.name,
            self.version,
            if self.rootless { "rootless" } else { "rootful" }
        );
        if let Some(p) = &self.platform {
            out.push_str(", ");
            out.push_str(p);
        }
        out
    }
}

/// A container engine. Errors are the engine's own failures (it is
/// missing, an image cannot be pulled): the runner's infrastructure, never
/// the package's.
pub trait Engine: Send + Sync {
    fn info(&self) -> Result<EngineInfo, String>;
    /// Pulls `image` unless it is present.
    fn ensure_image(&self, image: &str) -> Result<(), String>;
    fn image_exists(&self, image: &str) -> Result<bool, String>;
    /// Runs a container to its end, or removes it at `spec.timeout`, once
    /// its output passes `spec.limits.log`, or once `cancel` turns true.
    fn run(&self, spec: &RunSpec, cancel: &AtomicBool) -> Result<RunOutcome, String>;
    /// Commits a stopped container `name` (run with `keep`) as `image`,
    /// with `labels`, and without the proxy settings it ran with.
    fn commit(&self, name: &str, image: &str, labels: &[(&str, &str)]) -> Result<(), String>;
    /// The ID (`sha256:<hex>`) of a local image, if it exists.
    fn image_id(&self, image: &str) -> Result<Option<String>, String>;
    /// The platform (`linux/arm64`) a local image is for (E06 story 6.5).
    fn image_platform(&self, image: &str) -> Result<String, String>;
    /// The host's platform as its kernel says it, beside what the engine
    /// says of itself: the engine may be a client of another machine's.
    fn host_platform(&self) -> Result<String, String> {
        crate::target::system_platform()
    }
    /// The local images labelled `label`, with that label's value.
    fn labelled_images(&self, label: &str) -> Vec<(String, String)> {
        let _ = label;
        Vec::new()
    }
    /// Removes a local image (best effort).
    fn remove_image(&self, image: &str) {
        let _ = image;
    }
    /// Removes a container, killing it if it runs (best effort).
    fn remove(&self, name: &str);
    /// The containers, running or not, whose name starts with `prefix`
    /// (a runner's own, left by a run that died; removed at start).
    fn containers(&self, prefix: &str) -> Vec<String> {
        let _ = prefix;
        Vec::new()
    }
    /// Whether this engine may run without rootless mode: only the test
    /// engine of a test-fixtures build says so.
    fn rootless_waived(&self) -> bool {
        false
    }
}

/// The variables that name a proxy, its credentials included. Podman gives
/// every container the host's own unless told not to, `podman commit`
/// writes a container's environment into the image, and an operator may
/// set them for all containers (`containers.conf`).
pub const PROXY_VARIABLES: &[&str] = &[
    "http_proxy",
    "https_proxy",
    "ftp_proxy",
    "all_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "FTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
];

/// Which CLI a [`CliEngine`] drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cli {
    Podman,
    /// Docker's CLI, for tests on hosts without podman only
    /// ([`CliEngine::docker_for_tests`]).
    Docker,
}

/// An engine driving the podman CLI.
#[derive(Clone, Debug)]
pub struct CliEngine {
    program: PathBuf,
    cli: Cli,
    waive_rootless: bool,
}

fn output(mut c: Command) -> Result<String, String> {
    let out = c
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {:?}: {e}", c.get_program()))?;
    if !out.status.success() {
        return Err(format!(
            "{:?} {:?} failed: {}",
            c.get_program(),
            c.get_args().collect::<Vec<_>>(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

impl CliEngine {
    /// Podman at `program` (`podman` on `PATH` by default).
    pub fn podman(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            cli: Cli::Podman,
            waive_rootless: false,
        }
    }

    /// Docker's CLI with the rootless requirement waived: only for tests
    /// on a host without podman (the CI job runs podman rootless).
    #[cfg(feature = "test-fixtures")]
    pub fn docker_for_tests() -> Self {
        Self {
            program: "docker".into(),
            cli: Cli::Docker,
            waive_rootless: true,
        }
    }

    fn cmd(&self) -> Command {
        Command::new(&self.program)
    }

    /// The arguments of `run` for `spec` (after the program name).
    pub fn run_args(&self, spec: &RunSpec) -> Vec<String> {
        let mut a: Vec<String> = vec!["run".into()];
        if !spec.keep {
            a.push("--rm".into());
        }
        a.push(format!("--name={}", spec.name));
        // The image was pulled before (`ensure_image`): a run never reaches
        // a registry.
        a.push("--pull=never".into());
        if !spec.network {
            a.push("--network=none".into());
            // What has no network needs no proxy, and never sees its
            // credentials: not the host's, not `containers.conf`'s, not the
            // image's.
            if self.cli == Cli::Podman {
                a.push("--http-proxy=false".into());
                a.extend(PROXY_VARIABLES.iter().map(|v| format!("--unsetenv={v}")));
            }
        }
        if spec.locked_down {
            a.push("--read-only".into());
            if self.cli == Cli::Podman {
                // Podman's --read-only mounts writable tmpfs on /tmp,
                // /var/tmp and /run unless told not to.
                a.push("--read-only-tmpfs=false".into());
            }
            a.push("--cap-drop=all".into());
        }
        a.push("--security-opt=no-new-privileges".into());
        let l = &spec.limits;
        a.push(format!("--ulimit=nproc={0}:{0}", l.nproc));
        a.push(format!("--ulimit=fsize={0}:{0}", l.fsize));
        if let Some(m) = l.memory {
            a.push(format!("--memory={m}"));
            a.push(format!("--memory-swap={m}"));
        }
        if let Some(p) = l.pids {
            a.push(format!("--pids-limit={p}"));
        }
        if let Some(c) = l.cpus {
            a.push(format!("--cpus={c}"));
        }
        for m in &spec.mounts {
            a.push("--volume".into());
            a.push(format!(
                "{}:{}:{}",
                m.host.display(),
                m.container,
                if m.read_only { "ro" } else { "rw" }
            ));
        }
        a.push(format!("--workdir={}", spec.workdir));
        for (k, v) in &spec.env {
            a.push("--env".into());
            a.push(format!("{k}={v}"));
        }
        a.push(spec.image.clone());
        a.extend(spec.argv.iter().cloned());
        a
    }
}

impl Engine for CliEngine {
    fn info(&self) -> Result<EngineInfo, String> {
        let mut c = self.cmd();
        match self.cli {
            Cli::Podman => {
                c.args([
                    "info",
                    "--format",
                    "{{.Host.Security.Rootless}} {{.Version.Version}} {{.Host.CgroupControllers}} {{.Host.OS}}/{{.Host.Arch}}",
                ]);
                Ok(podman_info(&output(c)?))
            }
            Cli::Docker => {
                c.args([
                    "info",
                    "--format",
                    "{{.ServerVersion}} {{.OSType}}/{{.Architecture}} {{.SecurityOptions}}",
                ]);
                Ok(docker_info(&output(c)?))
            }
        }
    }

    fn image_exists(&self, image: &str) -> Result<bool, String> {
        let mut c = self.cmd();
        c.args(["image", "inspect", "--format", "{{.Id}}", image]);
        Ok(c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("cannot run {:?}: {e}", self.program))?
            .success())
    }

    fn ensure_image(&self, image: &str) -> Result<(), String> {
        if self.image_exists(image)? {
            return Ok(());
        }
        let mut c = self.cmd();
        c.args(["pull", "--quiet", image]);
        output(c).map(|_| ())
    }

    fn run(&self, spec: &RunSpec, cancel: &AtomicBool) -> Result<RunOutcome, String> {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&spec.log)
            .map_err(|e| format!("cannot open the log: {e}"))?;
        let mut child = self
            .cmd()
            .args(self.run_args(spec))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot run {:?}: {e}", self.program))?;
        let sink = LogSink::new(log, spec.limits.log);
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let mut copiers = 0;
        if let Some(out) = child.stdout.take() {
            sink.copy_from(out, done_tx.clone());
            copiers += 1;
        }
        if let Some(err) = child.stderr.take() {
            sink.copy_from(err, done_tx.clone());
            copiers += 1;
        }
        drop(done_tx);
        let started = Instant::now();
        let mut measured = Instant::now();
        let mut outcome = RunOutcome::exited(0);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    outcome.exit = status.code();
                    break;
                }
                Ok(None) => {
                    let why = if cancel.load(Ordering::SeqCst) {
                        Some(&mut outcome.cancelled)
                    } else if sink.full() {
                        Some(&mut outcome.log_full)
                    } else if let Some((dir, max)) = &spec.watch_dir
                        && measured.elapsed() >= DIR_CHECK_EVERY
                        && {
                            measured = Instant::now();
                            dir_over(dir, *max)
                        }
                    {
                        Some(&mut outcome.dir_full)
                    } else if started.elapsed() >= spec.timeout {
                        Some(&mut outcome.timed_out)
                    } else {
                        None
                    };
                    if let Some(flag) = why {
                        *flag = true;
                        self.remove(&spec.name);
                        let _ = child.kill();
                        let _ = child.wait();
                        outcome.exit = None;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    self.remove(&spec.name);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("waiting for the container: {e}"));
                }
            }
        }
        // The copiers end when the CLI's pipes close; a pipe something
        // else still holds is not waited for past a few seconds.
        for _ in 0..copiers {
            if done_rx.recv_timeout(Duration::from_secs(5)).is_err() {
                break;
            }
        }
        if sink.full() {
            outcome.log_full = true;
            sink.note(&format!(
                "\n== the output passed the log's {} byte limit; the rest was dropped\n",
                spec.limits.log
            ));
        }
        Ok(outcome)
    }

    fn containers(&self, prefix: &str) -> Vec<String> {
        let mut c = self.cmd();
        c.args([
            "ps",
            "--all",
            "--filter",
            &format!("name={prefix}"),
            "--format",
            "{{.Names}}",
        ]);
        output(c)
            .map(|text| {
                text.lines()
                    .map(str::trim)
                    .filter(|n| n.starts_with(prefix))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn commit(&self, name: &str, image: &str, labels: &[(&str, &str)]) -> Result<(), String> {
        let mut c = self.cmd();
        c.arg("commit");
        for (k, v) in labels {
            c.args(["--change", &format!("LABEL {k}={v}")]);
        }
        // A commit can only blank a variable, not drop it.
        for v in PROXY_VARIABLES {
            c.args(["--change", &format!("ENV {v}=")]);
        }
        c.args([name, image]);
        output(c).map(|_| ())
    }

    fn image_id(&self, image: &str) -> Result<Option<String>, String> {
        if !self.image_exists(image)? {
            return Ok(None);
        }
        let mut c = self.cmd();
        c.args(["image", "inspect", "--format", "{{.Id}}", image]);
        let id = output(c)?;
        let hex = id.strip_prefix("sha256:").unwrap_or(&id);
        Ok(Some(format!("sha256:{hex}")))
    }

    fn image_platform(&self, image: &str) -> Result<String, String> {
        let mut c = self.cmd();
        c.args([
            "image",
            "inspect",
            "--format",
            "{{.Os}}/{{.Architecture}}",
            image,
        ]);
        let text = output(c)?;
        platform_word(&text).ok_or_else(|| format!("{image} names no platform: {text:?}"))
    }

    fn labelled_images(&self, label: &str) -> Vec<(String, String)> {
        let mut c = self.cmd();
        c.args([
            "images",
            "--filter",
            &format!("label={label}"),
            "--format",
            "{{.Repository}}:{{.Tag}}",
        ]);
        let Ok(text) = output(c) else {
            return Vec::new();
        };
        text.lines()
            .map(str::trim)
            .filter(|t| !t.is_empty() && !t.ends_with(":<none>"))
            .filter_map(|tag| {
                let mut c = self.cmd();
                c.args([
                    "image",
                    "inspect",
                    "--format",
                    &format!("{{{{index .Config.Labels \"{label}\"}}}}"),
                    tag,
                ]);
                output(c).ok().map(|v| (tag.to_owned(), v))
            })
            .collect()
    }

    fn remove_image(&self, image: &str) {
        let _ = self
            .cmd()
            .args(["rmi", image])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn remove(&self, name: &str) {
        let _ = self
            .cmd()
            .args(["rm", "--force", name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn rootless_waived(&self) -> bool {
        self.waive_rootless
    }
}

/// `<os>/<architecture>` in the one spelling of
/// [`crate::target::platform_of`]; `None` when either is missing.
fn platform_word(text: &str) -> Option<String> {
    let (os, arch) = text.trim().split_once('/')?;
    (!os.is_empty() && !arch.is_empty()).then(|| crate::target::platform_of(os, arch))
}

/// `docker info` as formatted by [`CliEngine::info`]:
/// `<version> <os>/<arch> [<security option> …]`.
fn docker_info(text: &str) -> EngineInfo {
    let mut parts = text.splitn(3, ' ');
    let version = parts.next().unwrap_or("").to_owned();
    let platform = parts.next().and_then(platform_word);
    let rootless = parts.next().unwrap_or("").contains("rootless");
    EngineInfo {
        name: "docker".into(),
        version,
        rootless,
        // A rootful daemon owns the cgroup tree.
        cgroup_limits: !rootless,
        cpu_limit: !rootless,
        platform,
    }
}

/// `podman info` as formatted by [`CliEngine::info`]:
/// `<rootless> <version> [<controller> …] <os>/<arch>`.
fn podman_info(text: &str) -> EngineInfo {
    let mut words = text.split_whitespace();
    let rootless = words.next() == Some("true");
    let version = words.next().unwrap_or("").to_owned();
    let platform = text.split_whitespace().last().and_then(platform_word);
    let controllers: Vec<&str> = words
        .flat_map(|w| w.trim_matches(|c| c == '[' || c == ']').split(','))
        .collect();
    EngineInfo {
        name: "podman".into(),
        version,
        rootless,
        cgroup_limits: controllers.contains(&"memory") && controllers.contains(&"pids"),
        cpu_limit: controllers.contains(&"cpu"),
        platform,
    }
}

/// A run's log: what the container prints, up to a limit, from both of
/// its pipes.
#[derive(Clone)]
struct LogSink {
    file: Arc<Mutex<std::fs::File>>,
    written: Arc<AtomicU64>,
    full: Arc<AtomicBool>,
    max: u64,
}

impl LogSink {
    fn new(file: std::fs::File, max: u64) -> Self {
        Self {
            file: Arc::new(Mutex::new(file)),
            written: Arc::new(AtomicU64::new(0)),
            full: Arc::new(AtomicBool::new(false)),
            max,
        }
    }

    fn full(&self) -> bool {
        self.full.load(Ordering::SeqCst)
    }

    fn note(&self, text: &str) {
        if let Ok(mut f) = self.file.lock() {
            let _ = f.write_all(text.as_bytes());
        }
    }

    /// Copies `from` into the log on a thread of its own until it ends;
    /// past the limit the rest is read and dropped.
    fn copy_from(&self, mut from: impl Read + Send + 'static, done: std::sync::mpsc::Sender<()>) {
        let sink = self.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 64 << 10];
            loop {
                let n = match from.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let before = sink.written.fetch_add(n as u64, Ordering::SeqCst);
                let room = sink.max.saturating_sub(before);
                if room > 0 {
                    let keep = usize::try_from(room).unwrap_or(usize::MAX).min(n);
                    if let Ok(mut f) = sink.file.lock() {
                        let _ = f.write_all(&buf[..keep]);
                    }
                }
                if before + n as u64 > sink.max {
                    sink.full.store(true, Ordering::SeqCst);
                }
            }
            let _ = done.send(());
        });
    }
}

/// The last `max` bytes of a file, lossy UTF-8 (log excerpts: a failure
/// is at the end of its log).
pub fn tail(path: &std::path::Path, max: usize) -> String {
    let mut buf = Vec::new();
    if let Ok(mut f) = std::fs::File::open(path) {
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let from = len.saturating_sub(max as u64);
        if f.seek(SeekFrom::Start(from)).is_ok() {
            let _ = f.take(max as u64).read_to_end(&mut buf);
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> RunSpec {
        RunSpec {
            name: "osr-build-1".into(),
            image: "docker.io/rstudio/r-base@sha256:ab".into(),
            network: false,
            locked_down: true,
            keep: false,
            mounts: vec![Mount {
                host: "/work/1".into(),
                container: "/build".into(),
                read_only: false,
            }],
            workdir: "/build/out".into(),
            env: vec![("TMPDIR".into(), "/build/tmp".into())],
            argv: vec!["sh".into(), "/build/build.sh".into()],
            timeout: Duration::from_secs(5),
            log: "/work/1/log".into(),
            limits: Limits::default(),
            watch_dir: None,
        }
    }

    #[test]
    fn a_build_runs_offline_read_only_without_capabilities() {
        let a = CliEngine::podman("podman").run_args(&spec());
        for flag in [
            "--rm",
            "--network=none",
            "--read-only",
            "--read-only-tmpfs=false",
            "--cap-drop=all",
            "--security-opt=no-new-privileges",
            "--pull=never",
        ] {
            assert!(a.contains(&flag.to_owned()), "{flag}: {a:?}");
        }
        let image = a.iter().position(|x| x.starts_with("docker.io/")).unwrap();
        assert_eq!(
            &a[image + 1..],
            ["sh", "/build/build.sh"],
            "the command follows the image"
        );
        assert!(a.contains(&"/work/1:/build:rw".to_owned()), "{a:?}");
        assert!(
            a.iter()
                .all(|x| !x.contains("--privileged") && !x.contains("--network=host"))
        );
    }

    #[test]
    fn only_the_system_requirements_phase_has_a_network() {
        let mut s = spec();
        s.network = true;
        s.locked_down = false;
        s.keep = true;
        let a = CliEngine::podman("podman").run_args(&s);
        assert!(!a.iter().any(|x| x.starts_with("--network")), "{a:?}");
        assert!(!a.contains(&"--rm".to_owned()));
        assert!(!a.contains(&"--read-only".to_owned()));
    }

    /// Follow-up F5: only the package manager's container gets the host's
    /// proxy settings, and what is committed of it has none.
    #[test]
    fn proxy_settings_reach_neither_the_build_nor_the_layer() {
        let proxies = |a: &[String]| {
            a.iter()
                .filter(|x| x.starts_with("--http-proxy") || x.starts_with("--unsetenv"))
                .count()
        };
        let a = CliEngine::podman("podman").run_args(&spec());
        assert!(a.contains(&"--http-proxy=false".to_owned()), "{a:?}");
        for v in ["https_proxy", "HTTPS_PROXY", "ftp_proxy", "all_proxy"] {
            assert!(a.contains(&format!("--unsetenv={v}")), "{v}: {a:?}");
        }
        let mut s = spec();
        s.network = true;
        assert_eq!(proxies(&CliEngine::podman("podman").run_args(&s)), 0);

        let dir = tempfile::tempdir().unwrap();
        let asked = dir.path().join("asked");
        let e = fake_cli(
            dir.path(),
            &format!("exit 9\nelse\necho \"$*\" > '{}'", asked.display()),
        );
        e.commit("c", "i", &[("l", "v")]).unwrap();
        let asked = std::fs::read_to_string(asked).unwrap();
        assert!(asked.starts_with("commit --change LABEL l=v "), "{asked}");
        assert!(asked.ends_with(" c i\n"), "{asked}");
        for v in PROXY_VARIABLES {
            assert!(asked.contains(&format!(" --change ENV {v}= ")), "{asked}");
        }
    }

    #[test]
    fn package_code_runs_under_process_file_and_memory_limits() {
        let a = CliEngine::podman("podman").run_args(&spec());
        assert!(a.contains(&"--ulimit=nproc=4096:4096".to_owned()), "{a:?}");
        assert!(
            a.contains(&format!("--ulimit=fsize={0}:{0}", 4u64 << 30)),
            "{a:?}"
        );
        assert!(
            !a.iter()
                .any(|x| x.starts_with("--memory") || x.starts_with("--pids"))
        );
        let mut s = spec();
        s.limits.memory = Some(8 << 30);
        s.limits.pids = Some(4096);
        let a = CliEngine::podman("podman").run_args(&s);
        for f in [
            format!("--memory={}", 8u64 << 30),
            format!("--memory-swap={}", 8u64 << 30),
            "--pids-limit=4096".to_owned(),
        ] {
            assert!(a.contains(&f), "{f}: {a:?}");
        }
        let image = a.iter().position(|x| x.starts_with("docker.io/")).unwrap();
        assert!(a[..image].iter().any(|x| x.starts_with("--ulimit")));
        assert!(!a.iter().any(|x| x.starts_with("--cpus")));
        // Story 6.2: the job's CPUs, before the image.
        s.limits.cpus = Some(2);
        let a = CliEngine::podman("podman").run_args(&s);
        let image = a.iter().position(|x| x.starts_with("docker.io/")).unwrap();
        assert!(a[..image].contains(&"--cpus=2".to_owned()), "{a:?}");
    }

    #[test]
    fn podman_reports_its_cgroup_controllers() {
        let i = podman_info("true 5.0.3 [cpu io memory pids]");
        assert!(i.rootless && i.cgroup_limits && i.cpu_limit && i.version == "5.0.3");
        assert_eq!(i.describe(), "podman 5.0.3, rootless");
        let on = EngineInfo {
            platform: Some("linux/arm64".into()),
            ..i
        };
        assert_eq!(on.describe(), "podman 5.0.3, rootless, linux/arm64");
        let i = podman_info("true 5.0.3 [cpu io memory pids] linux/arm64");
        assert!(i.cgroup_limits && i.cpu_limit);
        assert_eq!(i.describe(), "podman 5.0.3, rootless, linux/arm64");
        let i = podman_info("true 4.9.3 [] linux/amd64");
        assert_eq!(i.describe(), "podman 4.9.3, rootless, linux/amd64");
        let i = docker_info("29.9.3 linux/x86_64 [name=seccomp,profile=builtin]");
        assert_eq!(i.describe(), "docker 29.9.3, rootful, linux/amd64");
        let i = docker_info("29.9.3 linux/aarch64 [name=rootless]");
        assert_eq!(i.describe(), "docker 29.9.3, rootless, linux/arm64");
        let i = podman_info("true 4.9.3 [memory]");
        assert!(!i.cgroup_limits && !i.cpu_limit);
        let i = podman_info("true 4.9.3 []");
        assert!(!i.cgroup_limits);
    }

    /// What `podman image inspect` says is asked for and read in one
    /// spelling; an image that names none is an error, never a guess.
    #[test]
    fn an_images_platform_is_what_the_engine_inspects() {
        for (says, want) in [
            ("linux/arm64", Some("linux/arm64")),
            ("linux/x86_64", Some("linux/amd64")),
            ("/", None),
            ("", None),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let e = fake_cli(
                dir.path(),
                &format!(
                    "exit 9\nelif [ \"$*\" = \"image inspect --format {{{{.Os}}}}/{{{{.Architecture}}}} r@d\" ]; then\necho '{says}'\nelse\nexit 9"
                ),
            );
            assert_eq!(e.image_platform("r@d").ok().as_deref(), want, "{says}");
        }
    }

    /// A stand-in for podman: `run` does what `$FAKE_RUN` says, every
    /// other command succeeds.
    fn fake_cli(dir: &std::path::Path, run: &str) -> CliEngine {
        use std::io::Write;
        let path = dir.join("podman");
        // A child shell writes the script: had this process opened it for
        // writing, another test thread's fork could inherit that descriptor
        // and running the script would fail with ETXTBSY ("Text file busy",
        // seen on CI).
        let mut sh = std::process::Command::new("/bin/sh")
            .args(["-c", "cat >\"$0\" && chmod 755 \"$0\""])
            .arg(&path)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        sh.stdin
            .take()
            .unwrap()
            .write_all(
                format!("#!/bin/sh\nif [ \"$1\" = run ]; then\n{run}\nfi\nexit 0\n").as_bytes(),
            )
            .unwrap();
        assert!(sh.wait().unwrap().success(), "writing {}", path.display());
        CliEngine::podman(path)
    }

    #[test]
    fn a_run_whose_output_passes_the_log_limit_is_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let e = fake_cli(dir.path(), "exec yes 'printed forever'");
        let mut s = spec();
        s.log = dir.path().join("log");
        s.limits.log = 1 << 20;
        let o = e.run(&s, &AtomicBool::new(false)).unwrap();
        assert!(o.log_full && !o.timed_out && !o.success(), "{o:?}");
        let len = std::fs::metadata(&s.log).unwrap().len();
        assert!(len <= (1 << 20) + 200, "{len}");
        assert!(tail(&s.log, 200).contains("byte limit; the rest was dropped"));
    }

    #[test]
    fn a_cancelled_run_is_removed_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let e = fake_cli(dir.path(), "exec sleep 30");
        let mut s = spec();
        s.log = dir.path().join("log");
        s.timeout = Duration::from_secs(60);
        let cancel = Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            c.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let o = e.run(&s, &cancel).unwrap();
        assert!(o.cancelled && !o.success(), "{o:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn engine_exits_are_not_the_packages() {
        let dir = tempfile::tempdir().unwrap();
        for (code, engine) in [
            (125, true),
            (126, true),
            (127, true),
            (137, true),
            (1, false),
        ] {
            let e = fake_cli(dir.path(), &format!("exit {code}"));
            let mut s = spec();
            s.log = dir.path().join("log");
            let o = e.run(&s, &AtomicBool::new(false)).unwrap();
            assert_eq!(o.exit, Some(code));
            assert_eq!(o.engine_failed(), engine, "exit {code}");
        }
    }

    #[test]
    fn the_excerpt_is_the_end_of_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let mut text = "compiling\n".repeat(200_000);
        text.push_str("ERROR: the real error\n");
        std::fs::write(&log, text).unwrap();
        assert!(tail(&log, 4096).ends_with("ERROR: the real error\n"));
        assert!(tail(&log, 4096).len() <= 4096);
    }

    #[test]
    fn a_run_that_fills_its_directory_past_the_limit_is_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let build = dir.path().join("build");
        std::fs::create_dir_all(&build).unwrap();
        let e = fake_cli(
            dir.path(),
            &format!(
                "head -c 3000000 /dev/urandom > {}/big\nexec sleep 30",
                build.display()
            ),
        );
        let mut s = spec();
        s.log = dir.path().join("log");
        s.timeout = Duration::from_secs(60);
        s.watch_dir = Some((build.clone(), 1 << 20));
        let started = Instant::now();
        let o = e.run(&s, &AtomicBool::new(false)).unwrap();
        assert!(o.dir_full && !o.success() && !o.engine_failed(), "{o:?}");
        assert!(started.elapsed() < Duration::from_secs(20));
        assert!(!dir_over(&build, 8 << 20));
    }
}

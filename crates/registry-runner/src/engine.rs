//! Container engines. The runner builds only through an [`Engine`]: the
//! real one drives the podman CLI ([`CliEngine`]); tests use a
//! deterministic fake (`fake::FakeEngine`, feature `test-fixtures`).
//!
//! A build container gets no network (`--network=none`), a read-only root
//! filesystem, no capabilities and no new privileges; only `/build` (the
//! job's directory on the host) is writable. Podman must run rootless:
//! [`crate::Runner::new`] refuses an engine that is not, so the container's
//! root is the runner's unprivileged user on the host.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
    /// Where its stdout and stderr go.
    pub log: PathBuf,
}

/// How a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunOutcome {
    /// The exit code; `None` when killed.
    pub exit: Option<i32>,
    pub timed_out: bool,
}

impl RunOutcome {
    pub fn success(&self) -> bool {
        self.exit == Some(0) && !self.timed_out
    }
}

/// What the engine says of itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineInfo {
    pub name: String,
    pub version: String,
    pub rootless: bool,
}

impl EngineInfo {
    /// `podman 5.0.3, rootless`.
    pub fn describe(&self) -> String {
        format!(
            "{} {}, {}",
            self.name,
            self.version,
            if self.rootless { "rootless" } else { "rootful" }
        )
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
    /// Runs a container to its end, or kills it at `spec.timeout`.
    fn run(&self, spec: &RunSpec) -> Result<RunOutcome, String>;
    /// Commits a stopped container `name` (run with `keep`) as `image`.
    fn commit(&self, name: &str, image: &str) -> Result<(), String>;
    /// Removes a container, killing it if it runs (best effort).
    fn remove(&self, name: &str);
    /// Whether this engine may run without rootless mode: only the test
    /// engine of a test-fixtures build says so.
    fn rootless_waived(&self) -> bool {
        false
    }
}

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
        a.push("--pids-limit=4096".into());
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
                    "{{.Host.Security.Rootless}} {{.Version.Version}}",
                ]);
                let text = output(c)?;
                let (rootless, version) = text.split_once(' ').unwrap_or((text.as_str(), ""));
                Ok(EngineInfo {
                    name: "podman".into(),
                    version: version.to_owned(),
                    rootless: rootless == "true",
                })
            }
            Cli::Docker => {
                c.args([
                    "info",
                    "--format",
                    "{{.ServerVersion}} {{.SecurityOptions}}",
                ]);
                let text = output(c)?;
                let (version, options) = text.split_once(' ').unwrap_or((text.as_str(), ""));
                Ok(EngineInfo {
                    name: "docker".into(),
                    version: version.to_owned(),
                    rootless: options.contains("rootless"),
                })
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

    fn run(&self, spec: &RunSpec) -> Result<RunOutcome, String> {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&spec.log)
            .map_err(|e| format!("cannot open the log: {e}"))?;
        let err = log
            .try_clone()
            .map_err(|e| format!("cannot open the log: {e}"))?;
        let mut child = self
            .cmd()
            .args(self.run_args(spec))
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(err)
            .spawn()
            .map_err(|e| format!("cannot run {:?}: {e}", self.program))?;
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return Ok(RunOutcome {
                        exit: status.code(),
                        timed_out: false,
                    });
                }
                Ok(None) if started.elapsed() >= spec.timeout => {
                    self.remove(&spec.name);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(RunOutcome {
                        exit: None,
                        timed_out: true,
                    });
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(200)),
                Err(e) => return Err(format!("waiting for the container: {e}")),
            }
        }
    }

    fn commit(&self, name: &str, image: &str) -> Result<(), String> {
        let mut c = self.cmd();
        c.args(["commit", name, image]);
        output(c).map(|_| ())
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

/// The first `max` bytes of a file, lossy UTF-8 (log excerpts).
pub fn excerpt(path: &std::path::Path, max: usize) -> String {
    let mut buf = Vec::new();
    if let Ok(f) = std::fs::File::open(path) {
        let _ = f.take(max as u64).read_to_end(&mut buf);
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
}

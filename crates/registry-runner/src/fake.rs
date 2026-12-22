//! A deterministic engine for tests (feature `test-fixtures`; never in a
//! release build). It records every run and, for a build, turns the
//! job's source in `/build` into a binary-shaped tarball as
//! `R CMD INSTALL --build` would name it: `<pkg>/DESCRIPTION` with a
//! `Built: R <version>; …` line. It checks what a real build would: each
//! dependency the DESCRIPTION names must have been fetched into
//! `/build/in/deps` (only signed URLs put it there), and the run must be
//! offline and read-only. It cannot show isolation itself: the real
//! engines' tests do (`REGISTRY_TEST_CONTAINER_ENGINE`).

use crate::engine::{Engine, EngineInfo, RunOutcome, RunSpec};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

#[derive(Default)]
struct State {
    runs: Vec<RunSpec>,
    images: BTreeSet<String>,
    killed: BTreeSet<String>,
    /// A held build waits until released (or its container is removed).
    held: bool,
    /// Builds now waiting on the hold.
    waiting: usize,
    /// Containers left by an earlier run (`leftover`), until removed.
    leftovers: BTreeSet<String>,
}

/// The fake engine.
#[derive(Clone, Default)]
pub struct FakeEngine {
    state: Arc<(Mutex<State>, Condvar)>,
    /// Packages whose build fails like a compile error.
    failing: Arc<BTreeSet<String>>,
    /// The full R version of each minor (default `<minor>.0`).
    versions: Arc<BTreeMap<String, String>>,
    /// Build with the host's `R CMD INSTALL --build` instead of writing a
    /// binary-shaped tarball (a test whose clients load the binary, on a
    /// host with no container engine; never isolated).
    host_r: bool,
    /// Packages whose build run exits with this code (an engine's exit,
    /// e.g. 125), whatever the package.
    exits: Arc<BTreeMap<String, i32>>,
    /// The system-requirements run's exit code (default 0) and how long it
    /// takes.
    sysreqs_exit: i32,
    sysreqs_delay: Duration,
    /// What a build leaves at the binary's name instead of the binary.
    plant: Option<Plant>,
    /// Incompressible bytes added to each binary (a large binary).
    padding: usize,
}

/// Something package code may leave at the binary's name in `/build/out`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plant {
    /// A FIFO, which blocks whoever opens it to read.
    Fifo,
    /// A symbolic link to a file of the host.
    Symlink(std::path::PathBuf),
}

/// The packages every R image has.
const BUILT_IN: &[&str] = &[
    "base",
    "compiler",
    "datasets",
    "graphics",
    "grDevices",
    "grid",
    "methods",
    "parallel",
    "splines",
    "stats",
    "stats4",
    "tcltk",
    "tools",
    "utils",
    "boot",
    "class",
    "cluster",
    "codetools",
    "foreign",
    "KernSmooth",
    "lattice",
    "MASS",
    "Matrix",
    "mgcv",
    "nlme",
    "nnet",
    "rpart",
    "spatial",
    "survival",
];

impl FakeEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds of these packages fail (exit 1, a compile error in the log).
    #[must_use]
    pub fn failing(mut self, packages: &[&str]) -> Self {
        self.failing = Arc::new(packages.iter().map(|p| (*p).to_owned()).collect());
        self
    }

    /// The R version reported for `minor` (`4.5` → `4.5.1`).
    #[must_use]
    pub fn r_version(mut self, minor: &str, version: &str) -> Self {
        let mut v = (*self.versions).clone();
        v.insert(minor.to_owned(), version.to_owned());
        self.versions = Arc::new(v);
        self
    }

    /// Builds with the host's R (see the field).
    #[must_use]
    pub fn host_r(mut self) -> Self {
        self.host_r = true;
        self
    }

    /// The build run of `package` exits `code` (an engine failure such as
    /// podman's 125, or 137 for a kill).
    #[must_use]
    pub fn exit_code(mut self, package: &str, code: i32) -> Self {
        let mut e = (*self.exits).clone();
        e.insert(package.to_owned(), code);
        self.exits = Arc::new(e);
        self
    }

    /// The system-requirements run exits `code` after `delay`.
    #[must_use]
    pub fn sysreqs(mut self, code: i32, delay: Duration) -> Self {
        self.sysreqs_exit = code;
        self.sysreqs_delay = delay;
        self
    }

    /// Builds leave `plant` at the binary's name.
    #[must_use]
    pub fn plant(mut self, plant: Plant) -> Self {
        self.plant = Some(plant);
        self
    }

    /// Each binary carries `bytes` more (incompressible).
    #[must_use]
    pub fn pad_binary(mut self, bytes: usize) -> Self {
        self.padding = bytes;
        self
    }

    /// A container named `name` left behind (a runner that died).
    pub fn leftover(&self, name: &str) {
        self.state
            .0
            .lock()
            .unwrap()
            .leftovers
            .insert(name.to_owned());
    }

    /// The containers removed so far.
    pub fn removed(&self) -> BTreeSet<String> {
        self.state.0.lock().unwrap().killed.clone()
    }

    /// Every run so far.
    pub fn runs(&self) -> Vec<RunSpec> {
        self.state.0.lock().unwrap().runs.clone()
    }

    /// Holds every build that starts from now until [`Self::release`].
    pub fn hold(&self) {
        self.state.0.lock().unwrap().held = true;
    }

    pub fn release(&self) {
        self.state.0.lock().unwrap().held = false;
        self.state.1.notify_all();
    }

    /// How many builds wait on the hold now.
    pub fn waiting(&self) -> usize {
        self.state.0.lock().unwrap().waiting
    }

    fn build(&self, spec: &RunSpec, cancel: &AtomicBool) -> Result<RunOutcome, String> {
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&spec.log)
            .map_err(|e| e.to_string())?;
        let fail = |log: &mut std::fs::File, msg: &str| {
            let _ = writeln!(log, "{msg}");
            Ok(RunOutcome::exited(1))
        };
        if spec.network || !spec.locked_down {
            return fail(&mut log, "fake: a build must run offline and read-only");
        }
        let Some(dir) = spec
            .mounts
            .iter()
            .find(|m| m.container == "/build" && !m.read_only)
            .map(|m| m.host.clone())
        else {
            return fail(&mut log, "fake: no /build mount");
        };
        {
            let (lock, cv) = &*self.state;
            let mut s = lock.lock().unwrap();
            if s.held {
                s.waiting += 1;
                while s.held && !s.killed.contains(&spec.name) && !cancel.load(Ordering::SeqCst) {
                    s = cv.wait_timeout(s, Duration::from_millis(50)).unwrap().0;
                }
                s.waiting -= 1;
                if cancel.load(Ordering::SeqCst) {
                    return Ok(RunOutcome {
                        exit: None,
                        cancelled: true,
                        ..RunOutcome::exited(0)
                    });
                }
                if s.killed.contains(&spec.name) {
                    return Ok(RunOutcome {
                        exit: Some(137),
                        ..RunOutcome::exited(0)
                    });
                }
            }
        }
        let job: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join("job.json")).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let minor = job["r_minor"].as_str().unwrap_or("4.5").to_owned();
        let r_version = self
            .versions
            .get(&minor)
            .cloned()
            .unwrap_or_else(|| format!("{minor}.0"));
        let _ = writeln!(log, "== R version {r_version} (fake)");
        let Some((name, desc)) = description(&dir.join("in/source.tar.gz")) else {
            return fail(&mut log, "fake: the source has no DESCRIPTION");
        };
        let mut have: BTreeSet<String> = BTreeSet::new();
        if let Ok(entries) = std::fs::read_dir(dir.join("in/deps")) {
            for e in entries.flatten() {
                if let Some((n, _)) = description(&e.path()) {
                    let _ = writeln!(log, "== installing dependency {n} (fake)");
                    have.insert(n);
                }
            }
        }
        for field in ["Depends", "Imports", "LinkingTo"] {
            for dep in field_names(&desc, field) {
                if !BUILT_IN.contains(&dep.as_str()) && !have.contains(&dep) {
                    return fail(
                        &mut log,
                        &format!("ERROR: dependency '{dep}' is not available"),
                    );
                }
            }
        }
        if let Some(code) = self.exits.get(&name) {
            let _ = writeln!(log, "fake: the engine exits {code}");
            return Ok(RunOutcome::exited(*code));
        }
        if self.failing.contains(&name) {
            return fail(
                &mut log,
                &format!("fake: {name}.c:1: error: expected ';' (compile error)"),
            );
        }
        if self.host_r {
            return host_build(&dir, &name, &mut log);
        }
        let version = field(&desc, "Version").unwrap_or_default();
        let built = format!(
            "{}\nBuilt: R {r_version}; x86_64-pc-linux-gnu; 2026-12-01 00:00:00 UTC; unix\n",
            desc.trim_end()
        );
        let out = dir
            .join("out")
            .join(format!("{name}_{version}_R_x86_64-pc-linux-gnu.tar.gz"));
        match &self.plant {
            Some(Plant::Fifo) => {
                nix::unistd::mkfifo(&out, nix::sys::stat::Mode::S_IRWXU)
                    .map_err(|e| e.to_string())?;
                return Ok(RunOutcome::exited(0));
            }
            Some(Plant::Symlink(to)) => {
                std::os::unix::fs::symlink(to, &out).map_err(|e| e.to_string())?;
                return Ok(RunOutcome::exited(0));
            }
            None => {}
        }
        let file = std::fs::File::create(&out).map_err(|e| e.to_string())?;
        let mut tar = tar::Builder::new(flate2::write::GzEncoder::new(
            file,
            flate2::Compression::default(),
        ));
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let padding: Vec<u8> = (0..self.padding)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[0]
            })
            .collect();
        let mut files = vec![
            (format!("{name}/DESCRIPTION"), built.as_bytes().to_vec()),
            (format!("{name}/NAMESPACE"), b"# fake binary\n".to_vec()),
            (format!("{name}/R/{name}"), b"binary".to_vec()),
        ];
        if !padding.is_empty() {
            files.push((format!("{name}/libs/{name}.so"), padding));
        }
        for (path, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_entry_type(tar::EntryType::Regular);
            h.set_mode(0o644);
            h.set_mtime(1_700_000_000);
            h.set_cksum();
            tar.append_data(&mut h, path, data.as_slice())
                .map_err(|e| e.to_string())?;
        }
        tar.into_inner()
            .and_then(|gz| gz.finish())
            .map_err(|e| e.to_string())?;
        let _ = writeln!(log, "== built {} (fake)", out.display());
        Ok(RunOutcome::exited(0))
    }
}

/// `R CMD INSTALL` on the host: each fetched dependency into the job's
/// library, then the source as a binary into `out` (as the build script
/// does in a container), checking every install landed in that library.
fn host_build(dir: &Path, name: &str, log: &mut std::fs::File) -> Result<RunOutcome, String> {
    let lib = dir.join("lib");
    let install = |args: &[String], cwd: &Path, log: &mut std::fs::File| -> Result<bool, String> {
        let out = std::process::Command::new("R")
            .args(["CMD", "INSTALL"])
            .args(args)
            // `--library=DIR`: a bare `--library DIR` falls back to the
            // site library.
            .arg(format!("--library={}", lib.display()))
            .current_dir(cwd)
            .env("R_LIBS_USER", &lib)
            .env("TMPDIR", dir.join("tmp"))
            .output()
            .map_err(|e| format!("cannot run R: {e}"))?;
        let _ = log.write_all(&out.stdout);
        let _ = log.write_all(&out.stderr);
        Ok(out.status.success())
    };
    let mut deps: Vec<_> = std::fs::read_dir(dir.join("in/deps"))
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .collect();
    deps.sort();
    for d in deps {
        let Some((dep, _)) = description(&d) else {
            continue;
        };
        if !install(&[d.display().to_string()], dir, log)?
            || !lib.join(&dep).join("DESCRIPTION").is_file()
        {
            let _ = writeln!(log, "fake: {dep} was not installed into {}", lib.display());
            return Ok(RunOutcome::exited(1));
        }
    }
    let src = dir.join("in/source.tar.gz").display().to_string();
    let ok = install(&["--build".to_owned(), src], &dir.join("out"), log)?;
    let landed = lib.join(name).join("DESCRIPTION").is_file();
    if !landed {
        let _ = writeln!(log, "fake: {name} was not installed into {}", lib.display());
    }
    Ok(RunOutcome::exited(if ok && landed { 0 } else { 1 }))
}

/// A package tarball's name and `DESCRIPTION`.
fn description(path: &Path) -> Option<(String, String)> {
    let f = std::fs::File::open(path).ok()?;
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(f));
    for entry in ar.entries().ok()? {
        let mut e = entry.ok()?;
        let p = e.path().ok()?.to_string_lossy().into_owned();
        let parts: Vec<&str> = p.split('/').collect();
        if parts.len() == 2 && parts[1] == "DESCRIPTION" {
            let mut text = String::new();
            e.read_to_string(&mut text).ok()?;
            let name = field(&text, "Package")?;
            return Some((name, text));
        }
    }
    None
}

fn field(desc: &str, name: &str) -> Option<String> {
    let mut out: Option<String> = None;
    for line in desc.lines() {
        if let Some(v) = &mut out {
            if line.starts_with([' ', '\t']) {
                v.push(' ');
                v.push_str(line.trim());
                continue;
            }
            break;
        }
        if let Some(rest) = line.strip_prefix(&format!("{name}:")) {
            out = Some(rest.trim().to_owned());
        }
    }
    out
}

fn field_names(desc: &str, name: &str) -> Vec<String> {
    field(desc, name)
        .unwrap_or_default()
        .split(',')
        .filter_map(|p| {
            let n = p
                .trim()
                .split(|c: char| c == '(' || c.is_whitespace())
                .next()?
                .trim();
            (!n.is_empty() && n != "R").then(|| n.to_owned())
        })
        .collect()
}

impl Engine for FakeEngine {
    fn info(&self) -> Result<EngineInfo, String> {
        Ok(EngineInfo {
            name: "fake".into(),
            version: "0".into(),
            rootless: true,
            cgroup_limits: false,
        })
    }

    fn ensure_image(&self, image: &str) -> Result<(), String> {
        self.state.0.lock().unwrap().images.insert(image.to_owned());
        Ok(())
    }

    fn image_exists(&self, image: &str) -> Result<bool, String> {
        Ok(self.state.0.lock().unwrap().images.contains(image))
    }

    fn run(&self, spec: &RunSpec, cancel: &AtomicBool) -> Result<RunOutcome, String> {
        self.state.0.lock().unwrap().runs.push(spec.clone());
        if cancel.load(Ordering::SeqCst) {
            return Ok(RunOutcome {
                exit: None,
                cancelled: true,
                ..RunOutcome::exited(0)
            });
        }
        if spec.network {
            // The system-requirements phase: the package manager only.
            let mut log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&spec.log)
                .map_err(|e| e.to_string())?;
            let _ = writeln!(log, "== {} (fake)", spec.argv.join(" "));
            std::thread::sleep(self.sysreqs_delay);
            return Ok(RunOutcome::exited(self.sysreqs_exit));
        }
        self.build(spec, cancel)
    }

    fn commit(&self, _name: &str, image: &str) -> Result<(), String> {
        self.state.0.lock().unwrap().images.insert(image.to_owned());
        Ok(())
    }

    fn remove(&self, name: &str) {
        let mut s = self.state.0.lock().unwrap();
        s.killed.insert(name.to_owned());
        s.leftovers.remove(name);
        drop(s);
        self.state.1.notify_all();
    }

    fn containers(&self, prefix: &str) -> Vec<String> {
        let s = self.state.0.lock().unwrap();
        s.leftovers
            .iter()
            .filter(|n| n.starts_with(prefix))
            .cloned()
            .collect()
    }
}

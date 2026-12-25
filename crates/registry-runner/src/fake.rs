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

/// A local image of the fake engine.
#[derive(Clone, Debug, Default)]
struct Image {
    id: String,
    /// For a committed system-requirements image: when (epoch seconds)
    /// and what (name, tab, version lines) it installed.
    created: Option<i64>,
    manifest: String,
    labels: BTreeMap<String, String>,
}

#[derive(Default)]
struct State {
    runs: Vec<RunSpec>,
    images: BTreeMap<String, Image>,
    /// The last system-requirements run's packages (for its commit).
    installing: Vec<String>,
    /// The system-requirements run's exit code (default 0).
    sysreqs_exit: i32,
    commits: usize,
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
    /// How long the system-requirements run takes, and how old an image it
    /// commits says it is.
    sysreqs_delay: Duration,
    sysreqs_age: Duration,
    /// What a build leaves at the binary's name instead of the binary.
    plant: Option<Plant>,
    /// Incompressible bytes added to each binary (a large binary).
    padding: usize,
    /// Packages whose build fills `/build` past its limit.
    fills: Arc<BTreeSet<String>>,
    /// Packages whose build exits 1 after writing this to the log (E06
    /// story 6.3: a failure as a real build's log shows it).
    logs: Arc<BTreeMap<String, String>>,
    /// The distribution packages each package compiles against: a build
    /// that installs one from source fails without them (ruling F519).
    needs: Arc<BTreeMap<String, Vec<String>>>,
    /// Packages whose build passes its limit (the run ends `timed_out`).
    timeouts: Arc<BTreeSet<String>>,
    /// The container platform the engine says it runs, whatever this host
    /// is (`None`: `linux/amd64`).
    platform: Option<String>,
    /// The host's platform, when it is not the engine's.
    host: Option<String>,
    /// The platform every image is for, when it is not the engine's.
    images_for: Option<String>,
    /// The platform a build writes into `Built` (`None`: x86_64 Linux's).
    built_for: Option<String>,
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

    /// The engine runs containers of `platform` (`linux/amd64`,
    /// `linux/arm64`) and says so, and its builds are for it.
    #[must_use]
    pub fn on_platform(mut self, platform: &str) -> Self {
        self.platform = Some(platform.to_owned());
        self.built_for = platform
            .ends_with("/arm64")
            .then(|| "aarch64-unknown-linux-gnu".to_owned());
        self
    }

    /// The engine is a client of another machine: the host is `platform`.
    #[must_use]
    pub fn on_host(mut self, platform: &str) -> Self {
        self.host = Some(platform.to_owned());
        self
    }

    /// Every image is for `platform`.
    #[must_use]
    pub fn images_for(mut self, platform: &str) -> Self {
        self.images_for = Some(platform.to_owned());
        self
    }

    fn platform(&self) -> &str {
        self.platform.as_deref().unwrap_or(crate::target::AMD64)
    }

    /// Builds write `platform` into `Built` whatever the engine says it is
    /// (empty: a package with no compiled code).
    #[must_use]
    pub fn built_for(mut self, platform: &str) -> Self {
        self.built_for = Some(platform.to_owned());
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
        self.state.0.lock().unwrap().sysreqs_exit = code;
        self.sysreqs_delay = delay;
        self
    }

    /// From now, the system-requirements run exits `code`.
    pub fn set_sysreqs_exit(&self, code: i32) {
        self.state.0.lock().unwrap().sysreqs_exit = code;
    }

    /// Committed system-requirements images say they were made `age` ago.
    #[must_use]
    pub fn sysreqs_age(mut self, age: Duration) -> Self {
        self.sysreqs_age = age;
        self
    }

    /// How many images were committed.
    pub fn commits(&self) -> usize {
        self.state.0.lock().unwrap().commits
    }

    /// The local images' names.
    pub fn images(&self) -> Vec<String> {
        self.state
            .0
            .lock()
            .unwrap()
            .images
            .keys()
            .cloned()
            .collect()
    }

    /// A local image labelled `label=value` (one an earlier run left).
    pub fn labelled(&self, image: &str, label: &str, value: &str) {
        let mut s = self.state.0.lock().unwrap();
        let i = s.images.entry(image.to_owned()).or_default();
        i.labels.insert(label.to_owned(), value.to_owned());
    }

    /// Builds leave `plant` at the binary's name.
    #[must_use]
    pub fn plant(mut self, plant: Plant) -> Self {
        self.plant = Some(plant);
        self
    }

    /// Builds of these packages fill their directory past its limit (the
    /// run ends `dir_full`).
    #[must_use]
    pub fn fills_dir(mut self, packages: &[&str]) -> Self {
        self.fills = Arc::new(packages.iter().map(|p| (*p).to_owned()).collect());
        self
    }

    /// The build of `package` fails (exit 1) with `log` in its log.
    #[must_use]
    pub fn log_failure(mut self, package: &str, log: &str) -> Self {
        let mut l = (*self.logs).clone();
        l.insert(package.to_owned(), log.to_owned());
        self.logs = Arc::new(l);
        self
    }

    /// Compiling `package`, as the source or as a dependency installed for
    /// another, needs these distribution packages in the image: without one
    /// the build fails as a missing header does.
    #[must_use]
    pub fn needs(mut self, package: &str, system: &[&str]) -> Self {
        let mut n = (*self.needs).clone();
        n.insert(
            package.to_owned(),
            system.iter().map(|s| (*s).to_owned()).collect(),
        );
        self.needs = Arc::new(n);
        self
    }

    /// Builds of these packages pass their limit (`timed_out`).
    #[must_use]
    pub fn times_out(mut self, packages: &[&str]) -> Self {
        self.timeouts = Arc::new(packages.iter().map(|p| (*p).to_owned()).collect());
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
        // Every source here is compiled: the dependencies, then the package.
        let system: BTreeSet<String> = self
            .state
            .0
            .lock()
            .unwrap()
            .images
            .get(&spec.image)
            .map(|i| i.manifest.lines())
            .into_iter()
            .flatten()
            .filter_map(|l| l.split('\t').next())
            .map(str::to_owned)
            .collect();
        for p in have.iter().chain([&name]) {
            for s in self.needs.get(p).into_iter().flatten() {
                if !system.contains(s) {
                    return fail(
                        &mut log,
                        &format!(
                            "{p}.c:1:10: fatal error: {s}.h: No such file or directory\nERROR: compilation failed for package '{p}'"
                        ),
                    );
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
        if self.fills.contains(&name) {
            let _ = writeln!(log, "fake: filling /build");
            return Ok(RunOutcome {
                exit: None,
                dir_full: true,
                ..RunOutcome::exited(0)
            });
        }
        if let Some(text) = self.logs.get(&name) {
            return fail(&mut log, text);
        }
        if self.timeouts.contains(&name) {
            let _ = writeln!(log, "fake: the build runs past its limit");
            return Ok(RunOutcome {
                exit: None,
                timed_out: true,
                ..RunOutcome::exited(0)
            });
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
        let platform = self.built_for.as_deref().unwrap_or("x86_64-pc-linux-gnu");
        let built = format!(
            "{}\nBuilt: R {r_version}; {platform}; 2026-12-01 00:00:00 UTC; unix\n",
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
            cpu_limit: false,
            platform: Some(self.platform().to_owned()),
        })
    }

    fn host_platform(&self) -> Result<String, String> {
        Ok(self
            .host
            .clone()
            .unwrap_or_else(|| self.platform().to_owned()))
    }

    fn image_platform(&self, image: &str) -> Result<String, String> {
        if !self.image_exists(image)? {
            return Err(format!("no image {image}"));
        }
        Ok(self
            .images_for
            .clone()
            .unwrap_or_else(|| self.platform().to_owned()))
    }

    fn ensure_image(&self, image: &str) -> Result<(), String> {
        let mut s = self.state.0.lock().unwrap();
        s.images.entry(image.to_owned()).or_insert_with(|| Image {
            id: fake_id(image, 0),
            ..Image::default()
        });
        Ok(())
    }

    fn image_exists(&self, image: &str) -> Result<bool, String> {
        Ok(self.state.0.lock().unwrap().images.contains_key(image))
    }

    fn image_id(&self, image: &str) -> Result<Option<String>, String> {
        Ok(self
            .state
            .0
            .lock()
            .unwrap()
            .images
            .get(image)
            .map(|i| i.id.clone()))
    }

    fn labelled_images(&self, label: &str) -> Vec<(String, String)> {
        let s = self.state.0.lock().unwrap();
        s.images
            .iter()
            .filter_map(|(n, i)| i.labels.get(label).map(|v| (n.clone(), v.clone())))
            .collect()
    }

    fn remove_image(&self, image: &str) {
        self.state.0.lock().unwrap().images.remove(image);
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
            let mut s = self.state.0.lock().unwrap();
            s.installing = installed_by(&spec.argv.join(" "));
            return Ok(RunOutcome::exited(s.sysreqs_exit));
        }
        if spec
            .argv
            .iter()
            .any(|a| a.contains("openseat-sysreqs.manifest"))
        {
            // Reading a system-requirements image's record (no package code).
            let s = self.state.0.lock().unwrap();
            let Some(i) = s.images.get(&spec.image).filter(|i| i.created.is_some()) else {
                return Ok(RunOutcome::exited(1));
            };
            let mut log = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&spec.log)
                .map_err(|e| e.to_string())?;
            let _ = write!(log, "{}\n{}", i.created.unwrap_or(0), i.manifest);
            return Ok(RunOutcome::exited(0));
        }
        self.build(spec, cancel)
    }

    fn commit(&self, _name: &str, image: &str, labels: &[(&str, &str)]) -> Result<(), String> {
        let mut s = self.state.0.lock().unwrap();
        s.commits += 1;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .saturating_sub(self.sysreqs_age)
            .as_secs();
        let manifest: String = ["libc6".to_owned()]
            .iter()
            .chain(s.installing.iter())
            .map(|p| format!("{p}\t1.0-fake{}\n", s.commits))
            .collect();
        let commits = s.commits;
        s.images.insert(
            image.to_owned(),
            Image {
                id: fake_id(image, commits),
                created: Some(i64::try_from(now).unwrap_or(0)),
                manifest,
                labels: labels
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            },
        );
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

/// A fake image ID: `sha256:` and the hex of the name and generation.
fn fake_id(image: &str, generation: usize) -> String {
    use sha2::{Digest as _, Sha256};
    format!(
        "sha256:{}",
        hex::encode(Sha256::digest(format!("{image}#{generation}").as_bytes()))
    )
}

/// The packages a system-requirements script installs: the list of its last
/// `install -y`, whichever the package manager.
fn installed_by(script: &str) -> Vec<String> {
    script
        .rsplit(" install -y ")
        .next()
        .and_then(|rest| rest.split(" ||").next())
        .unwrap_or("")
        .split_whitespace()
        .filter(|w| !w.starts_with('-'))
        .map(str::to_owned)
        .collect()
}

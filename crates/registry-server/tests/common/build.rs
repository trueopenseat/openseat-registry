//! E06 story 6.1: the build farm in tests. A registry with `[build]`
//! targets, a worker token for the target's pool, and
//! `openseat-registry-runner` (its library, over HTTP) with one of:
//!
//! - the deterministic fake engine (default);
//! - podman (`REGISTRY_TEST_CONTAINER_ENGINE=podman`, rootless; the CI
//!   `runner-podman` job, where `REGISTRY_TEST_REQUIRE_PODMAN=1` makes a
//!   missing or rootful podman a failure);
//! - docker (`REGISTRY_TEST_CONTAINER_ENGINE=docker`, rootless waived: a
//!   developer host without podman).
//!
//! The images are Posit's R builds, pinned by digest: Ubuntu 24.04 x86_64
//! ([`IMAGES`]) and the other targets of the matrix ([`MATRIX_IMAGES`]).

use super::{Reg, Resp};
use registry_runner::Runner;
use registry_runner::config::RunnerConfig;
use registry_runner::engine::{CliEngine, Engine};
use registry_runner::fake::FakeEngine;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub const TARGET: &str = "ubuntu-24.04-x86_64";
pub const POOL: &str = "build-ubuntu-24.04-x86_64";

/// `rstudio/r-base:<minor>-noble`, pinned (resolved 2026-12-21).
pub const IMAGES: &[(&str, &str)] = &[
    (
        "4.3",
        "docker.io/rstudio/r-base@sha256:422c63402d426349304a7b9d38f42687ec8ab92b8ee427e805f8d931bd77b781",
    ),
    (
        "4.4",
        "docker.io/rstudio/r-base@sha256:dd0753f50198214a321e5f7a16dc9be87225672f3fb45d1406f362baf7cc488d",
    ),
    (
        "4.5",
        "docker.io/rstudio/r-base@sha256:74c91c8f736b02afbb7ed19a7fbd330d0efa75680ae84ecbb6388d09583e65ae",
    ),
    (
        "4.6",
        "docker.io/rstudio/r-base@sha256:1cf551bf5e2ac4995e57355a4899191d9e958d481630a9ef5927fef922b2142e",
    ),
];

/// R 4.5's image of each other target (E06 story 6.5): the object of
/// Posit's per-architecture tag, never the multi-arch index, so a digest
/// is of one architecture. Each was read from registry-1.docker.io at the
/// time beside it: the digest header equals the SHA-256 of the manifest,
/// the manifest fetched again by the digest is the same bytes, and the
/// platform, `/etc/os-release` and `/opt/R` were read from the config and
/// the layers without running them (each layer's own digest checked). The
/// `rhel-*` images are Rocky Linux. A target whose image was never run on
/// its own architecture is only as good as those checks: the CI jobs
/// `matrix-x86_64` and `matrix-arm64` are what builds in them.
pub const MATRIX_IMAGES: &[(&str, &str)] = &[
    // posit/r-base:4.5-jammy-amd64, resolved 2026-12-24T19:19:43+00:00:
    // linux/amd64, ubuntu 22.04, R 4.5.3.
    (
        "ubuntu-22.04-x86_64",
        "docker.io/posit/r-base@sha256:7f5aeccf0aa9318416200cc66c0fb77f90e0a83b8c8f7a22c8aa8e09f0d7a9cc",
    ),
    // posit/r-base:4.5-rockylinux9-amd64, resolved 2026-12-24T19:19:57+00:00:
    // linux/amd64, rocky 9.9, R 4.5.3.
    (
        "rhel-9-x86_64",
        "docker.io/posit/r-base@sha256:a9dc88962c5247d5e21309620dd6e747d427ceadcf799b1e24df67f09db024f8",
    ),
    // posit/r-base:4.5-rockylinux8-amd64, resolved 2026-12-24T19:20:10+00:00:
    // linux/amd64, rocky 8.10, R 4.5.3.
    (
        "rhel-8-x86_64",
        "docker.io/posit/r-base@sha256:b9698591cfaa2c4fee8117847b1c313a0984761f60f1a0681540105bc1051fcd",
    ),
    // posit/r-base:4.5-noble-arm64, resolved 2026-12-24T19:20:25+00:00:
    // linux/arm64, ubuntu 24.04, R 4.5.3.
    (
        "ubuntu-24.04-arm64",
        "docker.io/posit/r-base@sha256:69e623bddb1bf2f372aeb4a276359d5fe1b9d90d15f47101ae2cd96104c2f4ac",
    ),
    // posit/r-base:4.5-jammy-arm64, resolved 2026-12-24T19:20:36+00:00:
    // linux/arm64, ubuntu 22.04, R 4.5.3.
    (
        "ubuntu-22.04-arm64",
        "docker.io/posit/r-base@sha256:c2076e79fafdacd6acd1b33888efe43186053355f016df04d5a99ad99bb51b61",
    ),
    // posit/r-base:4.5-rockylinux9-arm64, resolved 2026-12-24T19:20:47+00:00:
    // linux/arm64, rocky 9.9, R 4.5.3.
    (
        "rhel-9-arm64",
        "docker.io/posit/r-base@sha256:4e619416fdb0d0ac1e1ef0ea5129b8db7f5d87feff7c934e6a4aa14ebefe97e4",
    ),
    // posit/r-base:4.5-rockylinux8-arm64, resolved 2026-12-24T19:21:01+00:00:
    // linux/arm64, rocky 8.10, R 4.5.3.
    (
        "rhel-8-arm64",
        "docker.io/posit/r-base@sha256:07c1354818d614bf68c7303875a0363c5bff9dc3783f4591b90ee1e770167531",
    ),
];

/// The image of `target` for R 4.5.
pub fn matrix_image(target: &str) -> &'static str {
    if target == TARGET {
        return image("4.5");
    }
    MATRIX_IMAGES
        .iter()
        .find(|(t, _)| *t == target)
        .map(|(_, i)| *i)
        .unwrap_or_else(|| panic!("no test image for {target}"))
}

pub fn image(minor: &str) -> &'static str {
    IMAGES
        .iter()
        .find(|(m, _)| *m == minor)
        .map(|(_, i)| *i)
        .unwrap_or_else(|| panic!("no test image for R {minor}"))
}

/// The R minor the single-minor build tests use: `REGISTRY_TEST_BUILD_MINOR`
/// (one of [`IMAGES`]), else 4.5. A host whose engine holds only another
/// minor's image runs them on that one.
pub fn single_minor() -> &'static str {
    let m = std::env::var("REGISTRY_TEST_BUILD_MINOR").unwrap_or_else(|_| "4.5".to_owned());
    IMAGES
        .iter()
        .map(|(m, _)| *m)
        .find(|x| *x == m)
        .unwrap_or_else(|| panic!("REGISTRY_TEST_BUILD_MINOR={m}: no test image"))
}

/// Which engine the tests build with.
#[derive(Clone)]
pub enum TestEngine {
    Fake(Box<FakeEngine>),
    Real(Arc<CliEngine>, &'static str),
}

impl TestEngine {
    /// From `REGISTRY_TEST_CONTAINER_ENGINE` (unset: the fake).
    pub fn from_env() -> Self {
        let require_podman = std::env::var("REGISTRY_TEST_REQUIRE_PODMAN").as_deref() == Ok("1");
        match std::env::var("REGISTRY_TEST_CONTAINER_ENGINE").as_deref() {
            Ok("podman") => {
                let e = CliEngine::podman("podman");
                match e.info() {
                    Ok(i) if i.rootless => {}
                    Ok(i) => panic!("podman is not rootless here: {}", i.describe()),
                    Err(e) => panic!("REGISTRY_TEST_CONTAINER_ENGINE=podman, but podman: {e}"),
                }
                TestEngine::Real(Arc::new(e), "podman")
            }
            _ if require_podman => {
                panic!("REGISTRY_TEST_REQUIRE_PODMAN=1 needs REGISTRY_TEST_CONTAINER_ENGINE=podman")
            }
            Ok("docker") => TestEngine::Real(Arc::new(CliEngine::docker_for_tests()), "docker"),
            Ok("") | Err(_) => {
                TestEngine::Fake(Box::new(FakeEngine::new().r_version("4.5", "4.5.1")))
            }
            Ok(other) => panic!("REGISTRY_TEST_CONTAINER_ENGINE={other}: podman or docker"),
        }
    }

    pub fn is_real(&self) -> bool {
        matches!(self, TestEngine::Real(..))
    }

    pub fn engine(&self) -> Arc<dyn Engine> {
        match self {
            TestEngine::Fake(f) => Arc::new(FakeEngine::clone(f)),
            TestEngine::Real(e, _) => e.clone(),
        }
    }

    pub fn fake(&self) -> Option<&FakeEngine> {
        match self {
            TestEngine::Fake(f) => Some(f),
            TestEngine::Real(..) => None,
        }
    }

    /// The CLI of a real engine.
    pub fn program(&self) -> Option<&'static str> {
        match self {
            TestEngine::Real(_, p) => Some(p),
            TestEngine::Fake(_) => None,
        }
    }
}

/// A `[build]` section enabling the target with these R minors' images
/// (and `extra` lines in `[build]`).
pub fn build_section(minors: &[&str], extra: &str) -> String {
    let images: String = minors
        .iter()
        .map(|m| format!("\"{m}\" = \"{}\"\n", image(m)))
        .collect();
    format!(
        "\n[build]\ntimeout = \"20m\"\n{extra}\n[[build.targets]]\nname = \"{TARGET}\"\n[build.targets.images]\n{images}"
    )
}

/// A worker token granted `(jobs:lease, pool/<POOL>)`.
pub async fn worker_token(reg: &Reg, name: &str) -> String {
    let r = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "worker", "name": name,
                    "grants": [{ "action": "jobs:lease", "resource": format!("pool/{POOL}") }] }),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::CREATED,
        "a worker token: {}",
        r.json()
    );
    r.json()["token"].as_str().unwrap().to_owned()
}

/// A runner of `minors` with `engine`, leasing from `reg` over HTTP as
/// `worker`, working under `work`.
pub fn runner(
    reg: &Reg,
    token: &str,
    engine: Arc<dyn Engine>,
    minors: &[&str],
    worker: &str,
    work: &Path,
) -> Runner {
    let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(&reg.base, token));
    runner_with(reg, client, engine, minors, worker, work)
}

/// As [`runner`], over `client`.
#[allow(dead_code)]
pub fn runner_with(
    reg: &Reg,
    client: Arc<dyn registry_worker_kit::LeaseClient>,
    engine: Arc<dyn Engine>,
    minors: &[&str],
    worker: &str,
    work: &Path,
) -> Runner {
    let images: String = minors
        .iter()
        .map(|m| format!("\"{m}\" = \"{}\"\n", image(m)))
        .collect();
    // Each runner gets its own name: test runners share the host's engine,
    // and a runner's start-up sweep removes containers under its name.
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let worker = format!(
        "{worker}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let cfg = RunnerConfig::parse(&format!(
        "registry = \"{}\"\nworker = \"{worker}\"\nwork_dir = \"{}\"\npoll_seconds = 1\n[[targets]]\nname = \"{TARGET}\"\n[targets.images]\n{images}",
        reg.base,
        work.display()
    ))
    .unwrap();
    Runner::new(client, engine, cfg).expect("a runner")
}

/// Runs `runner` until the returned sender is sent `true` or dropped.
pub fn spawn(
    runner: Runner,
) -> (
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = tokio::sync::watch::channel(false);
    let h = tokio::spawn(async move { runner.run(rx).await });
    (tx, h)
}

/// The builds, and every other job that is not done, for a wait that failed:
/// kind, key, state, attempts, lease end, last error.
async fn unfinished(reg: &Reg) -> String {
    type Row = (String, String, String, i64, Option<i64>, Option<String>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT kind, idempotency_key, state, attempts, lease_expires_at, last_error FROM jobs
         WHERE kind = 'build' OR state <> 'done' ORDER BY kind, id",
    )
    .fetch_all(reg.state().store.writer_pool())
    .await
    .unwrap_or_default();
    let now = reg.state().clock.now();
    format!("jobs at {now}: {rows:?}")
}

/// Waits (up to `secs`) until `check` holds for the text an admin reads
/// at `path`; real builds take minutes.
pub async fn wait_text(reg: &Reg, path: &str, secs: u64, check: impl Fn(&str) -> bool) -> String {
    let until = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let r = reg.admin_get(path).await;
        let text = String::from_utf8_lossy(&r.body).into_owned();
        if r.status == StatusCode::OK && check(&text) {
            return text;
        }
        if std::time::Instant::now() > until {
            let jobs = unfinished(reg).await;
            panic!("{path} never held: {} {text}\n{jobs}", r.status);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The build jobs, waiting (up to `secs`) until `check` holds.
pub async fn wait_builds(reg: &Reg, secs: u64, check: impl Fn(&[Value]) -> bool) -> Vec<Value> {
    let until = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let jobs = reg.jobs("build").await;
        if check(&jobs) {
            return jobs;
        }
        if std::time::Instant::now() > until {
            panic!("build jobs never held: {jobs:#?}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The canonical binary directory of a repository and R minor.
pub fn bin_base(repo: &str, minor: &str) -> String {
    format!("/default/{repo}/bin/linux/{TARGET}/{minor}/src/contrib")
}

/// The current decisions of `package` in `repo` whose file is a binary.
pub async fn binaries(reg: &Reg, repo: &str, package: &str) -> Vec<Value> {
    reg.files(repo, package)
        .await
        .into_iter()
        .filter(|f| {
            f["artifact"]["filename"]
                .as_str()
                .is_some_and(|n| n.contains('/'))
        })
        .collect()
}

/// Installs `package` with `install.packages` from `repos` in a container
/// of the R minor's image (host network, to reach the test registry), and
/// returns its `Built` field and whether `library()` loaded it.
pub fn install_in_image(program: &str, minor: &str, repos: &str, package: &str) -> (String, bool) {
    let script = format!(
        r#"lib <- file.path(tempdir(), "lib"); dir.create(lib)
install.packages("{package}", repos = "{repos}", lib = lib)
cat("BUILT=", packageDescription("{package}", lib.loc = lib)$Built, "\n", sep = "")
ok <- requireNamespace("{package}", lib.loc = lib, quietly = TRUE)
cat("LOADED=", ok, "\n", sep = "")"#
    );
    let out = std::process::Command::new(program)
        .args([
            "run",
            "--rm",
            "--network=host",
            "--pull=never",
            image(minor),
            "Rscript",
            "-e",
        ])
        .arg(&script)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let built = text
        .lines()
        .find_map(|l| l.strip_prefix("BUILT="))
        .unwrap_or_else(|| panic!("install.packages on R {minor}: {text}"))
        .to_owned();
    let loaded = text.lines().any(|l| l == "LOADED=TRUE");
    (built, loaded)
}

/// A source package with R code run when it is installed (`code` in
/// `R/zzz.R`), for the offline and read-only checks.
pub fn source_with_code(name: &str, version: &str, code: &str) -> Vec<u8> {
    source_with(name, version, "", code)
}

/// [`source_with_code`] with `extra` DESCRIPTION fields.
pub fn source_with(name: &str, version: &str, extra: &str, code: &str) -> Vec<u8> {
    let desc = format!(
        "{}Packaged: 2026-12-01 00:00:00 UTC; test\n",
        registry_eco_r::fixture::description(name, version, extra)
    );
    registry_eco_r::fixture::raw_package(&[
        (&format!("{name}/DESCRIPTION"), desc.as_bytes()),
        (&format!("{name}/NAMESPACE"), b"\n"),
        (
            &format!("{name}/LICENSE"),
            b"YEAR: 2026\nCOPYRIGHT HOLDER: Test\n",
        ),
        (&format!("{name}/R/zzz.R"), code.as_bytes()),
    ])
}

/// The response body as text.
pub fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

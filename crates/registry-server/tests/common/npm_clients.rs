//! The pinned npm, pnpm and yarn of `conformance/client/npm/package.json`
//! run as real programs (E08 story 8.1 crit 6), shared by the client
//! conformance binaries: `npm_clients` and `npm_clients_load` (which
//! installs the process-wide meter provider, so runs on its own). Results
//! go to `<CARGO_TARGET_TMPDIR>/conformance/<binary>-report.json`.

use super::{Backend, Reg};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const CLIENTS: [&str; 3] = ["npm", "pnpm", "yarn"];

pub fn pins() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/client/npm/package.json")
}

/// The directory holding the pinned clients, installed once per pin file
/// (its text is the stamp).
pub fn clients() -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let text = std::fs::read_to_string(pins()).unwrap();
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("npm-clients");
        let stamp = dir.join("osr-pins.json");
        if std::fs::read_to_string(&stamp).ok().as_deref() == Some(text.as_str()) {
            return dir;
        }
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("package.json"), &text).unwrap();
        let npm = std::env::var("NPM").unwrap_or_else(|_| "npm".to_owned());
        let out = Command::new(&npm)
            .args([
                "install",
                "--no-package-lock",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                "--registry",
                "https://registry.npmjs.org/",
            ])
            .current_dir(&dir)
            .output()
            .unwrap_or_else(|e| panic!("running {npm} (Node and npm are needed): {e}"));
        assert!(
            out.status.success(),
            "installing the pinned clients (needs registry.npmjs.org): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::write(&stamp, text).unwrap();
        dir
    })
    .clone()
}

/// The pinned version of a client, from its own package.json.
pub fn version_of(client: &str) -> String {
    let pkg = match client {
        "yarn" => "@yarnpkg/cli-dist",
        c => c,
    };
    let p: Value = serde_json::from_slice(
        &std::fs::read(
            clients()
                .join("node_modules")
                .join(pkg)
                .join("package.json"),
        )
        .unwrap(),
    )
    .unwrap();
    p["version"].as_str().unwrap().to_owned()
}

/// What one client run did.
pub struct Run {
    pub ok: bool,
    /// The exit code (`None` when killed by a signal).
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub ms: u128,
}

/// Runs a pinned client in `project` with an environment of its own: no
/// proxies, no user config but `home`'s, no CI immutability.
pub async fn client(home: &Path, project: &Path, program: &str, args: Vec<String>) -> Run {
    // Each through its entry point: npm and yarn are Node scripts; pnpm 12
    // is a native binary behind a shebang-less `sh` placeholder (installs
    // without lifecycle scripts keep it).
    let modules = clients().join("node_modules");
    let (runner, entry) = match program {
        "npm" => ("node", modules.join("npm/bin/npm-cli.js")),
        "pnpm" => ("sh", modules.join("pnpm/pnpm")),
        "yarn" => ("node", modules.join("@yarnpkg/cli-dist/bin/yarn.js")),
        other => panic!("no client {other}"),
    };
    let (home, project) = (home.to_path_buf(), project.to_path_buf());
    tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let mut cmd = Command::new(runner);
        cmd.arg(&entry).args(&args).current_dir(&project);
        for (k, _) in std::env::vars() {
            let upper = k.to_ascii_uppercase();
            if upper.ends_with("_PROXY")
                || upper.starts_with("NPM_CONFIG_")
                || upper.starts_with("PNPM_")
                || upper.starts_with("YARN_")
                || upper == "CI"
                || upper == "COREPACK_ENABLE_STRICT"
            {
                cmd.env_remove(&k);
            }
        }
        cmd.env("HOME", &home)
            .env("NO_PROXY", "*")
            .env("npm_config_userconfig", home.join(".npmrc"))
            .env("npm_config_cache", home.join("npm-cache"))
            .env("npm_config_update_notifier", "false")
            .env("npm_config_audit", "false")
            .env("npm_config_fund", "false")
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("YARN_GLOBAL_FOLDER", home.join("yarn-global"))
            .env("YARN_ENABLE_TELEMETRY", "0")
            .env("COREPACK_ENABLE_STRICT", "0");
        let out: Output = cmd.output().unwrap();
        Run {
            ok: out.status.success(),
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            ms: started.elapsed().as_millis(),
        }
    })
    .await
    .unwrap()
}

/// The scenario results, written once all tests of this binary are done.
pub fn report() -> &'static Mutex<Vec<Value>> {
    static R: OnceLock<Mutex<Vec<Value>>> = OnceLock::new();
    R.get_or_init(Mutex::default)
}

pub fn record(b: Backend, client: &str, scenario: &str, run: &Run, ok: bool) {
    let mut r = report().lock().unwrap();
    r.push(json!({
        "backend": format!("{b:?}"), "client": client, "version": version_of(client),
        "scenario": scenario, "passed": ok, "ms": run.ms,
    }));
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join(format!(
            "{}-report.json",
            env!("CARGO_CRATE_NAME").replace('_', "-")
        )),
        serde_json::to_vec_pretty(&json!({ "results": *r })).unwrap(),
    )
    .unwrap();
}

/// Asserts a run went as `expect` and records it.
pub fn check(b: Backend, client: &str, scenario: &str, run: &Run, expect: bool) {
    record(b, client, scenario, run, run.ok == expect);
    assert_eq!(
        run.ok, expect,
        "{client} {scenario}\nstdout:\n{}\nstderr:\n{}",
        run.stdout, run.stderr
    );
}

/// The registry URL of `repo` (`…/default/npm@2030-03-10/` for a view).
pub fn registry_url(reg: &Reg, repo: &str) -> String {
    format!("{}/default/{repo}/", reg.base)
}

/// A new project for `client` installing from `url`, with `token` as its
/// `_authToken` when given; its directory.
pub fn project(home: &Path, client: &str, url: &str, token: Option<&str>) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = home.join(format!("{client}-{n}"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("package.json"),
        r#"{"name": "app", "version": "1.0.0", "private": true}"#,
    )
    .unwrap();
    // `//host/path/:_authToken`: the token npm and pnpm send as Bearer to
    // that registry, tarballs included.
    let nerf = url.trim_start_matches("http:");
    let mut npmrc = format!(
        "registry={url}\nstore-dir={}\nfetch-retry-mintimeout=2000\n",
        home.join("pnpm-store").display()
    );
    if let Some(t) = token {
        npmrc.push_str(&format!("{nerf}:_authToken={t}\n"));
    }
    std::fs::write(dir.join(".npmrc"), npmrc).unwrap();
    if client == "yarn" {
        let mut yml = format!(
            "npmRegistryServer: \"{url}\"\nunsafeHttpWhitelist:\n  - \"127.0.0.1\"\nnodeLinker: node-modules\nenableGlobalCache: false\nenableTelemetry: false\nenableImmutableInstalls: false\nenableScripts: false\nhttpRetry: 3\nnpmMinimalAgeGate: 0\n"
        );
        if let Some(t) = token {
            yml.push_str(&format!("npmAuthToken: \"{t}\"\nnpmAlwaysAuth: true\n"));
        }
        std::fs::write(dir.join(".yarnrc.yml"), yml).unwrap();
        std::fs::write(dir.join("yarn.lock"), "").unwrap();
    }
    dir
}

/// Takes the test tuning of retries out of `project`: each client then
/// retries a 503 as it does out of the box.
pub fn default_retries(project: &Path) {
    for (file, line) in [
        (".npmrc", "fetch-retry-mintimeout=2000\n"),
        (".yarnrc.yml", "httpRetry: 3\n"),
    ] {
        let path = project.join(file);
        if let Ok(text) = std::fs::read_to_string(&path) {
            std::fs::write(&path, text.replace(line, "")).unwrap();
        }
    }
}

/// `npm install <spec>`, `pnpm add <spec>` or `yarn add <spec>`.
pub async fn install(home: &Path, project: &Path, client: &str, spec: &str) -> Run {
    let args: Vec<String> = match client {
        "npm" => vec![
            "install".into(),
            "--no-audit".into(),
            "--no-fund".into(),
            spec.into(),
        ],
        _ => vec!["add".into(), spec.into()],
    };
    client_run(home, project, client, args).await
}

pub async fn client_run(home: &Path, project: &Path, program: &str, args: Vec<String>) -> Run {
    client(home, project, program, args).await
}

/// The version of `package` the project installed (`node_modules`).
pub fn installed(project: &Path, package: &str) -> Option<String> {
    let p: Value = serde_json::from_slice(
        &std::fs::read(
            project
                .join("node_modules")
                .join(package)
                .join("package.json"),
        )
        .ok()?,
    )
    .ok()?;
    p["version"].as_str().map(str::to_owned)
}

/// The client's lockfile text.
pub fn lockfile(project: &Path, client: &str) -> String {
    let name = match client {
        "npm" => "package-lock.json",
        "pnpm" => "pnpm-lock.yaml",
        _ => "yarn.lock",
    };
    std::fs::read_to_string(project.join(name)).unwrap_or_default()
}

/// Waits until `n` requests are held for a first fetch on `reg`.
pub async fn wait_held(reg: &Reg, n: usize) {
    for _ in 0..4800 {
        if reg.state().repos.held_now() == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never {n} held requests: {}", reg.state().repos.held_now());
}

//! E08 story 8.1 crit 6: client conformance with the pinned npm, pnpm and
//! yarn (berry) of `conformance/client/npm/package.json`, run as the real
//! programs on the runner's Node against a registry started here, on
//! SQLite and (with `REGISTRY_TEST_POSTGRES_URL`) Postgres. Scenarios:
//! install (scoped and unscoped, a dependency, a pre-release left alone),
//! auth (`_authToken` as a Bearer token; without it the uniform `401`),
//! search, snapshot and virtual, and the npm proxy's hold versus the
//! client's timeout (a 503 at the 30 s hold, then npm's own retry served).
//! The clients are installed with the runner's `npm` into
//! `CARGO_TARGET_TMPDIR` on first use (from registry.npmjs.org: the run
//! needs it, and fails, never skips, without it). Results are written to
//! `<CARGO_TARGET_TMPDIR>/conformance/npm-clients-report.json`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::npm::{self, FakeNpm, wait_packument};
use common::{Backend, Reg, backends};
use registry_eco_npm::fixture::Pkg;
use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const CLIENTS: [&str; 3] = ["npm", "pnpm", "yarn"];

fn pins() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/client/npm/package.json")
}

/// The directory holding the pinned clients, installed once per pin file
/// (its text is the stamp).
fn clients() -> PathBuf {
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
fn version_of(client: &str) -> String {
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
struct Run {
    ok: bool,
    stdout: String,
    stderr: String,
    ms: u128,
}

/// Runs a pinned client in `project` with an environment of its own: no
/// proxies, no user config but `home`'s, no CI immutability.
async fn client(home: &Path, project: &Path, program: &str, args: Vec<String>) -> Run {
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
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            ms: started.elapsed().as_millis(),
        }
    })
    .await
    .unwrap()
}

/// The scenario results, written once all tests of this binary are done.
fn report() -> &'static Mutex<Vec<Value>> {
    static R: OnceLock<Mutex<Vec<Value>>> = OnceLock::new();
    R.get_or_init(Mutex::default)
}

fn record(b: Backend, client: &str, scenario: &str, run: &Run, ok: bool) {
    let mut r = report().lock().unwrap();
    r.push(json!({
        "backend": format!("{b:?}"), "client": client, "version": version_of(client),
        "scenario": scenario, "passed": ok, "ms": run.ms,
    }));
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("npm-clients-report.json"),
        serde_json::to_vec_pretty(&json!({ "results": *r })).unwrap(),
    )
    .unwrap();
}

/// Asserts a run went as `expect` and records it.
fn check(b: Backend, client: &str, scenario: &str, run: &Run, expect: bool) {
    record(b, client, scenario, run, run.ok == expect);
    assert_eq!(
        run.ok, expect,
        "{client} {scenario}\nstdout:\n{}\nstderr:\n{}",
        run.stdout, run.stderr
    );
}

/// The registry URL of `repo` (`…/default/npm@2030-03-10/` for a view).
fn registry_url(reg: &Reg, repo: &str) -> String {
    format!("{}/default/{repo}/", reg.base)
}

/// A new project for `client` installing from `url`, with `token` as its
/// `_authToken` when given; its directory.
fn project(home: &Path, client: &str, url: &str, token: Option<&str>) -> PathBuf {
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
fn default_retries(project: &Path) {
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
async fn install(home: &Path, project: &Path, client: &str, spec: &str) -> Run {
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

async fn client_run(home: &Path, project: &Path, program: &str, args: Vec<String>) -> Run {
    client(home, project, program, args).await
}

/// The version of `package` the project installed (`node_modules`).
fn installed(project: &Path, package: &str) -> Option<String> {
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
fn lockfile(project: &Path, client: &str) -> String {
    let name = match client {
        "npm" => "package-lock.json",
        "pnpm" => "pnpm-lock.yaml",
        _ => "yarn.lock",
    };
    std::fs::read_to_string(project.join(name)).unwrap_or_default()
}

/// Packages for the install scenarios: `@acme/utils` 1.0.0 depending on
/// `left-pad-x` `^1.0.0`, which has 1.0.0 and a later pre-release.
fn fixtures() -> Vec<Pkg> {
    vec![
        Pkg::new("left-pad-x", "1.0.0").description("pads for acme"),
        Pkg::new("left-pad-x", "1.1.0-rc.1"),
        Pkg::new("@acme/utils", "1.0.0")
            .description("Acme utilities")
            .keywords(&["acme"])
            .dep("left-pad-x", "^1.0.0"),
    ]
}

/// Install, auth and search: each client installs a scoped package and
/// its dependency from a public repository, and from a private one with
/// its `_authToken`; without one the uniform 401 refuses it; `npm search`
/// finds it.
#[tokio::test(flavor = "multi_thread")]
async fn install_auth_and_search_with_real_clients() {
    clients();
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        npm::repo(&reg, "secret", "hosted", "private", json!({})).await;
        for repo in ["js", "secret"] {
            for p in fixtures() {
                npm::publish(&reg, repo, &p).await;
            }
        }
        let reader = common::pypi::token(
            &reg,
            "reader",
            "reader",
            "default/secret",
            &[("read", "default/secret")],
        )
        .await;
        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        for c in CLIENTS {
            let dir = project(home, c, &registry_url(&reg, "js"), None);
            let r = install(home, &dir, c, "@acme/utils").await;
            check(b, c, "install", &r, true);
            assert_eq!(
                installed(&dir, "@acme/utils").as_deref(),
                Some("1.0.0"),
                "{c}"
            );
            let lock = lockfile(&dir, c);
            assert!(lock.contains("left-pad-x"), "{c}: {lock}");
            assert!(
                !lock.contains("1.1.0-rc.1"),
                "{c}: a pre-release is never picked: {lock}"
            );
            let required = Command::new("node")
                .args(["-e", "console.log(require('@acme/utils').version)"])
                .current_dir(&dir)
                .output()
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&required.stdout).trim(),
                "1.0.0",
                "{c}"
            );
            // Private: with the token as `_authToken` (Bearer).
            let dir = project(home, c, &registry_url(&reg, "secret"), Some(&reader));
            let r = install(home, &dir, c, "@acme/utils").await;
            check(b, c, "auth-token", &r, true);
            assert_eq!(
                installed(&dir, "@acme/utils").as_deref(),
                Some("1.0.0"),
                "{c}"
            );
            // Without it: refused with the uniform 401 (a home of its own,
            // so no cache answers for the registry).
            let bare = tempfile::tempdir().unwrap();
            let dir = project(bare.path(), c, &registry_url(&reg, "secret"), None);
            let r = install(bare.path(), &dir, c, "@acme/utils").await;
            check(b, c, "auth-none-401", &r, false);
            let out = format!("{}{}", r.stdout, r.stderr);
            // npm `E401`, pnpm `ERR_PNPM_FETCH_401`, yarn `YN0041`
            // (its code for a 401: "Invalid authentication").
            assert!(out.contains("401") || out.contains("YN0041"), "{c}: {out}");
        }
        // npm search reads `/-/v1/search`.
        let dir = project(home, "npm", &registry_url(&reg, "js"), None);
        let r = client_run(
            home,
            &dir,
            "npm",
            vec!["search".into(), "--json".into(), "acme".into()],
        )
        .await;
        check(b, "npm", "search", &r, true);
        let found: Value = serde_json::from_str(&r.stdout).unwrap_or(Value::Null);
        let names: Vec<&str> = found
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p["name"].as_str())
            .collect();
        assert_eq!(names, ["@acme/utils", "left-pad-x"], "{}", r.stdout);
        // Code review 8.1 (G4): `npm install` as it runs out of the box,
        // its audit on (the bulk-advisory route is story 8.3's), installs.
        for (repo, token) in [("js", None), ("secret", Some(reader.as_str()))] {
            let dir = project(home, "npm", &registry_url(&reg, repo), token);
            let r = client_run(
                home,
                &dir,
                "npm",
                vec![
                    "install".into(),
                    "--audit".into(),
                    "--no-fund".into(),
                    "@acme/utils".into(),
                ],
            )
            .await;
            check(b, "npm", &format!("install-with-audit-{repo}"), &r, true);
            assert_eq!(
                installed(&dir, "@acme/utils").as_deref(),
                Some("1.0.0"),
                "{repo}"
            );
        }
        reg.stop().await;
    }
}

const DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;

/// Through a virtual (hosted, then a proxy) and its dated view: the
/// hosted name wins over the proxy's; a name only the upstream has comes
/// through the proxy; the day's view installs the day's version.
#[tokio::test(flavor = "multi_thread")]
async fn virtual_and_snapshot_with_real_clients() {
    clients();
    for b in backends() {
        let midnight = parse_utc_date(DAY).unwrap();
        let clock = Arc::new(OffsetClock::at(midnight + 22 * HOUR));
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), &npm::scanner()).await;
        let reg = common::start_text_clocked(
            b,
            dir,
            &text,
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await;
        let _scan = npm::scan(&reg);
        let up = FakeNpm::start().await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        npm::proxy(&reg, "npm-proxy", &up, json!({})).await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "npm", "kind": "virtual", "repo_type": "npm",
                        "config": { "members": ["js", "npm-proxy"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        up.add(&Pkg::new("@acme/utils", "9.0.0"));
        up.add(&Pkg::new("from-upstream", "1.0.0"));
        npm::publish(&reg, "js", &Pkg::new("@acme/utils", "1.0.0")).await;
        // After midnight: a new version; the day closes.
        clock.set(midnight + DAY_MS + HOUR);
        npm::publish(&reg, "js", &Pkg::new("@acme/utils", "1.1.0")).await;
        reg.wait_closed(DAY).await;
        wait_packument(&reg, "/default/npm/@acme%2futils", |d| {
            npm::versions(d) == ["1.0.0", "1.1.0"]
        })
        .await;
        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        for c in CLIENTS {
            let live = project(home, c, &registry_url(&reg, "npm"), None);
            let r = install(home, &live, c, "@acme/utils").await;
            check(b, c, "virtual-hosted-shadows-proxy", &r, true);
            assert_eq!(
                installed(&live, "@acme/utils").as_deref(),
                Some("1.1.0"),
                "{c}"
            );
            let r = install(home, &live, c, "from-upstream").await;
            check(b, c, "virtual-through-proxy", &r, true);
            assert_eq!(
                installed(&live, "from-upstream").as_deref(),
                Some("1.0.0"),
                "{c}"
            );
            let dated = project(home, c, &registry_url(&reg, &format!("npm@{DAY}")), None);
            let r = install(home, &dated, c, "@acme/utils").await;
            check(b, c, "snapshot", &r, true);
            assert_eq!(
                installed(&dated, "@acme/utils").as_deref(),
                Some("1.0.0"),
                "{c}"
            );
        }
        reg.stop().await;
        up.stop();
    }
}

/// Waits until `n` requests are held for a first fetch on `reg`.
async fn wait_held(reg: &Reg, n: usize) {
    for _ in 0..4800 {
        if reg.state().repos.held_now() == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never {n} held requests: {}", reg.state().repos.held_now());
}

/// A never-seen package through the npm proxy at the 30 s default hold:
/// with an upstream slower than the hold each client's tarball request is
/// held for the hold and answered 503 (inside its own timeout), and the
/// client's own retry, at its default settings, is served once the fetch
/// is done; with a prompt upstream each client's first fetch is served in
/// one request.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_hold_versus_timeout_with_real_clients() {
    clients();
    for b in backends() {
        let up = FakeNpm::start().await;
        let (reg, _) = npm::start(b, false, "[first_fetch]\nretry_after = \"1s\"\n").await;
        let created = npm::proxy(&reg, "npm-proxy", &up, json!({})).await;
        assert_eq!(created["effective"]["hold"], "30s");
        let work = tempfile::tempdir().unwrap();
        let home = work.path().to_path_buf();
        let url = registry_url(&reg, "npm-proxy");
        // Code review 8.1 (G3): each client, with its own default retry
        // settings, meets the 503 at the hold and is served on its retry.
        // The upstream answers its tarball after 35 s, so the first fetch
        // outlasts the hold; one scanner runs throughout (a stopped one's
        // pending lease poll would take the next scan with it).
        let _scanner = npm::scan(&reg);
        for c in CLIENTS {
            let name = format!("slow-{c}");
            up.add(&Pkg::new(&name, "1.0.0"));
            let dir = project(&home, c, &url, None);
            default_retries(&dir);
            up.set_file_delay(35_000);
            let run = {
                let (h, d, n) = (home.clone(), dir.clone(), name.clone());
                tokio::spawn(async move { install(&h, &d, c, &n).await })
            };
            wait_held(&reg, 1).await;
            let held = Instant::now();
            wait_held(&reg, 0).await;
            assert!(
                held.elapsed() >= Duration::from_secs(29),
                "{c}: the 30 s hold ran out: {:?}",
                held.elapsed()
            );
            up.set_file_delay(0);
            let r = run.await.unwrap();
            check(b, c, "503-retry-after-hold", &r, true);
            assert!(
                r.ms >= 30_000,
                "{c} waited out the hold first ({} ms)",
                r.ms
            );
            assert_eq!(installed(&dir, &name).as_deref(), Some("1.0.0"), "{c}");
        }
        for c in CLIENTS {
            let name = format!("fast-{c}");
            up.add(&Pkg::new(&name, "1.0.0"));
            let dir = project(&home, c, &url, None);
            let r = install(&home, &dir, c, &name).await;
            check(b, c, "served-within-hold", &r, true);
            assert!(r.ms < 30_000, "{c}: {} ms", r.ms);
            assert_eq!(installed(&dir, &name).as_deref(), Some("1.0.0"), "{c}");
        }
        reg.stop().await;
        up.stop();
    }
}

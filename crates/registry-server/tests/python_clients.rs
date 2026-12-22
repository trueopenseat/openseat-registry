//! E07 story 7.1 crit 7: client conformance with the pinned pip, uv and
//! twine of `conformance/client/python/requirements.txt`, run as the real
//! programs against a registry started here, on SQLite and (with
//! `REGISTRY_TEST_POSTGRES_URL`) Postgres. Scenarios: upload (twine and
//! `uv publish`), install, auth (the token as the Basic password with any
//! username, and netrc), yank, snapshot, and the 503 retry within the 12 s
//! hold; and (story 7.2 crit 5) provenance: a trusted-publishing
//! `twine upload --attestations`, a tampered attestation's rejection, and
//! an Integrity API read that `pypi-attestations verify` accepts. The
//! clients are installed into a virtual environment under
//! `CARGO_TARGET_TMPDIR` on first use (from PyPI: the run needs it, and
//! fails, never skips, without it). Results are written to
//! `<CARGO_TARGET_TMPDIR>/conformance/python-clients-report.json`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::pypi::{self, FakePypi, filenames, wait_page};
use common::{Backend, Reg, backends};
use registry_eco_pypi::fixture::Dist;
use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

fn requirements() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/client/python/requirements.txt")
}

/// The virtual environment holding the pinned clients, made once per
/// requirements file (its text is the stamp).
fn venv() -> PathBuf {
    static VENV: OnceLock<PathBuf> = OnceLock::new();
    VENV.get_or_init(|| {
        let reqs = std::fs::read_to_string(requirements()).unwrap();
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("python-clients-venv");
        let stamp = dir.join("osr-requirements.txt");
        if std::fs::read_to_string(&stamp).ok().as_deref() == Some(reqs.as_str()) {
            return dir;
        }
        let _ = std::fs::remove_dir_all(&dir);
        let python = std::env::var("PYTHON").unwrap_or_else(|_| "python3".to_owned());
        let out = Command::new(&python)
            .args(["-m", "venv"])
            .arg(&dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "venv: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = Command::new(dir.join("bin/python"))
            .args([
                "-m",
                "pip",
                "install",
                "--quiet",
                "--disable-pip-version-check",
                "-r",
            ])
            .arg(requirements())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "installing the pinned clients (needs PyPI): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::write(&stamp, reqs).unwrap();
        dir
    })
    .clone()
}

/// What one client run did.
struct Run {
    ok: bool,
    stdout: String,
    stderr: String,
    ms: u128,
}

/// Runs a client of the venv with an environment of its own: no proxies,
/// no user or site config, `home` as HOME (for `.netrc`).
async fn client(home: &Path, program: &str, args: Vec<String>) -> Run {
    let bin = venv().join("bin").join(program);
    let home = home.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let mut cmd = Command::new(&bin);
        cmd.args(&args);
        for (k, _) in std::env::vars() {
            let upper = k.to_ascii_uppercase();
            if upper.ends_with("_PROXY")
                || upper.starts_with("PIP_")
                || upper.starts_with("UV_")
                || upper.starts_with("TWINE_")
                || upper == "NETRC"
            {
                cmd.env_remove(&k);
            }
        }
        cmd.env("HOME", &home)
            .env("NO_PROXY", "*")
            .env("PIP_CONFIG_FILE", "/dev/null")
            .env("PIP_DISABLE_PIP_VERSION_CHECK", "1")
            .env("PIP_NO_INPUT", "1")
            .env("UV_NO_CONFIG", "1")
            .env("UV_CACHE_DIR", home.join("uv-cache"))
            .env("PYTHON_KEYRING_BACKEND", "keyring.backends.null.Keyring")
            .env("XDG_CONFIG_HOME", home.join("config"));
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
        "backend": format!("{b:?}"), "client": client, "scenario": scenario,
        "passed": ok, "ms": run.ms,
    }));
    let doc = json!({
        "clients": std::fs::read_to_string(requirements()).unwrap(),
        "results": *r,
    });
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("python-clients-report.json"),
        serde_json::to_vec_pretty(&doc).unwrap(),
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

/// The index URL of a repository, with `user:token@` when given.
fn index(reg: &Reg, repo: &str, cred: Option<(&str, &str)>) -> String {
    let host = reg.base.trim_start_matches("http://");
    match cred {
        Some((u, t)) => format!("http://{u}:{t}@{host}/default/{repo}/simple/"),
        None => format!("http://{host}/default/{repo}/simple/"),
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

/// `pip install --target <dir> <req>` from `index`.
async fn pip_install(home: &Path, index: &str, req: &str, target: &Path) -> Run {
    let mut a = s(&[
        "install",
        "--no-deps",
        "--no-cache-dir",
        "--index-url",
        index,
        "--target",
    ]);
    a.push(target.display().to_string());
    a.push(req.to_owned());
    client(home, "pip", a).await
}

/// `uv pip install --target <dir> <req>` from `index`.
async fn uv_install(home: &Path, index: &str, req: &str, target: &Path) -> Run {
    let mut a = s(&[
        "pip",
        "install",
        "--no-deps",
        "--no-cache",
        "--index-url",
        index,
        "--python",
    ]);
    a.push(venv().join("bin/python").display().to_string());
    a.push("--target".to_owned());
    a.push(target.display().to_string());
    a.push(req.to_owned());
    client(home, "uv", a).await
}

/// The version a `--target` install left, from the module's `VERSION`.
fn installed(target: &Path, module: &str) -> Option<String> {
    let text = std::fs::read_to_string(target.join(module).join("__init__.py")).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("VERSION = "))
        .map(|v| v.trim_matches('"').to_owned())
}

/// Writes a distribution's files into `dir`; their paths.
fn write_dist(dir: &Path, d: &Dist, sdist: bool) -> Vec<String> {
    let mut out = Vec::new();
    let w = dir.join(d.wheel_name());
    std::fs::write(&w, d.wheel()).unwrap();
    out.push(w.display().to_string());
    if sdist {
        let p = dir.join(d.sdist_name());
        std::fs::write(&p, d.sdist()).unwrap();
        out.push(p.display().to_string());
    }
    out
}

/// Waits until every file of `project` in `repo` is published.
async fn wait_published(reg: &Reg, repo: &str, project: &str, n: usize) {
    for _ in 0..800 {
        let files = reg.files(repo, project).await;
        if files.len() >= n
            && files
                .iter()
                .all(|f| f["state"] == "published" || f["state"] == "yanked")
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "{project} in {repo} never published: {:?}",
        reg.files(repo, project).await
    );
}

/// twine and `uv publish` upload; pip and uv install, pinned and not,
/// with the token as the Basic password under any username and from
/// `.netrc`; a yank keeps a file for an exact pin only; `Requires-Python`
/// is honoured.
#[tokio::test(flavor = "multi_thread")]
async fn upload_install_auth_and_yank_with_real_clients() {
    venv();
    for b in backends() {
        let (reg, _scan) = pypi::start(b, true, "").await;
        pypi::repo(&reg, "py", "hosted", "private", json!({})).await;
        let token = pypi::token(
            &reg,
            "ci",
            "publisher",
            "default/py",
            &[
                ("read", "default/py"),
                ("stage", "default/py"),
                ("publish", "default/py"),
            ],
        )
        .await;
        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        let legacy = format!("{}/default/py/legacy/", reg.base);
        // twine: a wheel and an sdist.
        let one = Dist::new("Acme_Utils", "1.0").requires_python(">=3.8");
        let mut a = s(&[
            "upload",
            "--non-interactive",
            "--disable-progress-bar",
            "--repository-url",
        ]);
        a.extend([
            legacy.clone(),
            "-u".into(),
            "__token__".into(),
            "-p".into(),
            token.clone(),
        ]);
        a.extend(write_dist(home, &one, true));
        let r = client(home, "twine", a).await;
        check(b, "twine", "upload", &r, true);
        wait_published(&reg, "py", "acme-utils", 2).await;
        // twine again with the same files: the same bytes are accepted.
        let mut a = s(&[
            "upload",
            "--non-interactive",
            "--disable-progress-bar",
            "--repository-url",
        ]);
        a.extend([
            legacy.clone(),
            "-u".into(),
            "__token__".into(),
            "-p".into(),
            token.clone(),
        ]);
        a.extend(write_dist(home, &one, false));
        check(
            b,
            "twine",
            "re-upload-same-bytes",
            &client(home, "twine", a).await,
            true,
        );
        // twine with other bytes under the published filename: refused.
        let rebuilt = Dist::new("Acme_Utils", "1.0")
            .requires_python(">=3.8")
            .payload("rebuilt");
        let other_dir = home.join("rebuilt");
        std::fs::create_dir_all(&other_dir).unwrap();
        let mut a = s(&[
            "upload",
            "--non-interactive",
            "--disable-progress-bar",
            "--repository-url",
        ]);
        a.extend([
            legacy.clone(),
            "-u".into(),
            "__token__".into(),
            "-p".into(),
            token.clone(),
        ]);
        a.extend(write_dist(&other_dir, &rebuilt, false));
        let r = client(home, "twine", a).await;
        check(b, "twine", "re-upload-other-bytes-refused", &r, false);
        assert!(
            r.stderr.contains("409") || r.stdout.contains("409"),
            "{}",
            r.stderr
        );
        // uv publish: a newer version, any username. (uv publishes only
        // files with normalised names.)
        let two = Dist::new("acme_utils", "1.1").requires_python(">=3.8");
        let mut a = s(&["publish", "--publish-url"]);
        a.extend([
            legacy.clone(),
            "--username".into(),
            "whoever".into(),
            "--password".into(),
            token.clone(),
        ]);
        a.extend(write_dist(home, &two, false));
        let r = client(home, "uv", a).await;
        check(b, "uv", "publish", &r, true);
        assert!(!r.stderr.contains("skipping"), "{}", r.stderr);
        // A version no supported Python can install.
        let future = Dist::new("Acme_Utils", "1.2").requires_python(">=99");
        let mut a = s(&[
            "upload",
            "--non-interactive",
            "--disable-progress-bar",
            "--repository-url",
        ]);
        a.extend([
            legacy.clone(),
            "-u".into(),
            "__token__".into(),
            "-p".into(),
            token.clone(),
        ]);
        a.extend(write_dist(home, &future, false));
        check(
            b,
            "twine",
            "upload-requires-python",
            &client(home, "twine", a).await,
            true,
        );
        wait_published(&reg, "py", "acme-utils", 4).await;
        wait_page(&reg, "/default/py/simple/acme-utils/", |_| true).await;

        // Anonymous: the private repository refuses.
        let anon = index(&reg, "py", None);
        let t = home.join("t-anon");
        check(
            b,
            "pip",
            "anonymous-refused",
            &pip_install(home, &anon, "acme-utils", &t).await,
            false,
        );
        // The token as the Basic password, any username; Requires-Python
        // skips 1.2.
        let with_token = index(&reg, "py", Some(("anyone", &token)));
        let t = home.join("t-pip");
        let r = pip_install(home, &with_token, "acme-utils", &t).await;
        check(b, "pip", "install-basic-any-username", &r, true);
        assert_eq!(installed(&t, "acme_utils").as_deref(), Some("1.1"));
        let t = home.join("t-uv");
        let r = uv_install(home, &with_token, "acme-utils", &t).await;
        check(b, "uv", "install-basic-any-username", &r, true);
        assert_eq!(installed(&t, "acme_utils").as_deref(), Some("1.1"));
        // From .netrc.
        let host = reg.base.trim_start_matches("http://");
        let host = host.split(':').next().unwrap();
        std::fs::write(
            home.join(".netrc"),
            format!("machine {host}\nlogin netrc-user\npassword {token}\n"),
        )
        .unwrap();
        let t = home.join("t-pip-netrc");
        let r = pip_install(home, &anon, "acme-utils==1.0", &t).await;
        check(b, "pip", "install-netrc", &r, true);
        assert_eq!(installed(&t, "acme_utils").as_deref(), Some("1.0"));
        let t = home.join("t-uv-netrc");
        let r = uv_install(home, &anon, "acme-utils==1.0", &t).await;
        check(b, "uv", "install-netrc", &r, true);
        assert_eq!(installed(&t, "acme_utils").as_deref(), Some("1.0"));
        std::fs::remove_file(home.join(".netrc")).unwrap();

        // Yank 1.1 with a reason: unpinned installs take 1.0; an exact pin
        // still installs 1.1, and pip names the reason.
        let d = reg
            .files("py", "acme-utils")
            .await
            .into_iter()
            .find(|d| d["artifact"]["version"] == "1.1")
            .unwrap();
        let id = d["id"].as_str().unwrap();
        let r = reg
            .post(
                &format!("/api/v1/decisions/{id}/transitions"),
                json!({ "transition": "yank", "revision": d["revision"], "note": "broken build" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        wait_page(&reg, "/default/py/simple/acme-utils/", |p| {
            p["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["yanked"] == "broken build")
        })
        .await;
        for (c, scenario) in [("pip", "yanked-skipped"), ("uv", "yanked-skipped")] {
            let t = home.join(format!("t-{c}-yank"));
            let r = if c == "pip" {
                pip_install(home, &with_token, "acme-utils", &t).await
            } else {
                uv_install(home, &with_token, "acme-utils", &t).await
            };
            check(b, c, scenario, &r, true);
            assert_eq!(installed(&t, "acme_utils").as_deref(), Some("1.0"), "{c}");
            let t = home.join(format!("t-{c}-pin"));
            let r = if c == "pip" {
                pip_install(home, &with_token, "acme-utils==1.1", &t).await
            } else {
                uv_install(home, &with_token, "acme-utils==1.1", &t).await
            };
            check(b, c, "yanked-exact-pin", &r, true);
            assert_eq!(installed(&t, "acme_utils").as_deref(), Some("1.1"), "{c}");
            if c == "pip" {
                assert!(
                    r.stderr.contains("broken build"),
                    "pip names the reason: {}",
                    r.stderr
                );
            }
        }
        reg.stop().await;
    }
}

/// Waits until `n` requests are held for a first fetch on `reg`.
async fn wait_held(reg: &Reg, n: usize) {
    for _ in 0..2400 {
        if reg.state().repos.held_now() == n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never {n} held requests: {}", reg.state().repos.held_now());
}

/// A never-seen file through the PyPI proxy at the 12 s default hold,
/// per client on a registry of its own: with no scanner running the hold
/// ends in a 503 with Retry-After, and the client's own retry is served
/// once a scanner runs; with the scanner running, a first fetch is served
/// in one request.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_first_fetch_within_the_hold_with_real_clients() {
    venv();
    for b in backends() {
        for c in ["pip", "uv"] {
            let up = FakePypi::start().await;
            let (reg, _) = pypi::start(b, false, "[first_fetch]\nretry_after = \"1s\"\n").await;
            let created = pypi::repo(
                &reg,
                "pypi-proxy",
                "proxy",
                "public",
                json!({ "upstream": { "url": up.url } }),
            )
            .await;
            assert_eq!(created["effective"]["hold"], "12s");
            let work = tempfile::tempdir().unwrap();
            let home = work.path().to_path_buf();
            let idx = index(&reg, "pypi-proxy", None);
            let install = |name: &str| {
                let (h, i, req) = (home.clone(), idx.clone(), format!("{name}==1.0"));
                let t = home.join(format!("t-{name}"));
                async move {
                    if c == "pip" {
                        pip_install(&h, &i, &req, &t).await
                    } else {
                        uv_install(&h, &i, &req, &t).await
                    }
                }
            };
            let slow = Dist::new("slow", "1.0");
            up.add(&slow);
            let run = tokio::spawn(install("slow"));
            // The client's file request is held, then refused: no scanner
            // runs, so the hold cannot end any other way.
            wait_held(&reg, 1).await;
            let held = std::time::Instant::now();
            wait_held(&reg, 0).await;
            // The server ends the hold itself, inside pip's 15 s timeout:
            // a longer hold would be the client giving up instead.
            assert!(
                held.elapsed() < std::time::Duration::from_secs(14),
                "{c}: the hold ended after {:?}",
                held.elapsed()
            );
            let _scanner = pypi::scan(&reg);
            let r = run.await.unwrap();
            check(b, c, "503-retry-within-hold", &r, true);
            assert!(
                r.ms >= 12_000,
                "{c} waited out the hold first ({} ms)",
                r.ms
            );
            assert_eq!(
                installed(&home.join("t-slow"), "slow").as_deref(),
                Some("1.0")
            );
            let fast = Dist::new("fast", "1.0");
            up.add(&fast);
            let r = install("fast").await;
            check(b, c, "served-within-hold", &r, true);
            assert!(r.ms < 12_000, "{c}: {} ms", r.ms);
            assert_eq!(
                installed(&home.join("t-fast"), "fast").as_deref(),
                Some("1.0")
            );
            reg.stop().await;
            up.stop();
        }
    }
}

const DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;

/// Through a virtual (hosted, then the proxy) and its dated view: the
/// hosted name wins; the day's view installs the day's version; a file
/// quarantined since is refused to pip and uv on every path.
#[tokio::test(flavor = "multi_thread")]
async fn virtual_and_snapshot_with_real_clients() {
    venv();
    for b in backends() {
        let midnight = parse_utc_date(DAY).unwrap();
        let clock = Arc::new(OffsetClock::at(midnight + 22 * HOUR));
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), &pypi::scanner()).await;
        let reg = common::start_text_clocked(
            b,
            dir,
            &text,
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await;
        let _scan = pypi::scan(&reg);
        let up = FakePypi::start().await;
        pypi::repo(&reg, "py", "hosted", "public", json!({})).await;
        pypi::repo(
            &reg,
            "pypi-proxy",
            "proxy",
            "public",
            json!({ "upstream": { "url": up.url } }),
        )
        .await;
        pypi::repo(
            &reg,
            "python",
            "virtual",
            "public",
            json!({ "members": ["py", "pypi-proxy"] }),
        )
        .await;
        up.add(&Dist::new("acme", "9.0"));
        up.add(&Dist::new("other", "1.0"));
        let ids = pypi::publish(&reg, "py", &Dist::new("acme", "1.0"), false).await;
        wait_page(&reg, "/default/python/simple/acme/", |p| {
            filenames(p).len() == 1
        })
        .await;
        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        let live = index(&reg, "python", None);
        for c in ["pip", "uv"] {
            let t = home.join(format!("t-{c}-shadow"));
            let r = if c == "pip" {
                pip_install(home, &live, "acme", &t).await
            } else {
                uv_install(home, &live, "acme", &t).await
            };
            check(b, c, "virtual-hosted-shadows-proxy", &r, true);
            assert_eq!(installed(&t, "acme").as_deref(), Some("1.0"), "{c}");
            let t = home.join(format!("t-{c}-other"));
            let r = if c == "pip" {
                pip_install(home, &live, "other", &t).await
            } else {
                uv_install(home, &live, "other", &t).await
            };
            check(b, c, "virtual-from-proxy", &r, true);
            assert_eq!(installed(&t, "other").as_deref(), Some("1.0"), "{c}");
        }
        clock.set(midnight + DAY_MS + HOUR);
        pypi::publish(&reg, "py", &Dist::new("acme", "1.1"), false).await;
        reg.wait_closed(DAY).await;
        wait_page(&reg, "/default/python/simple/acme/", |p| {
            filenames(p).len() == 2
        })
        .await;
        let dated = index(&reg, &format!("python@{DAY}"), None);
        for c in ["pip", "uv"] {
            let t = home.join(format!("t-{c}-dated"));
            let r = if c == "pip" {
                pip_install(home, &dated, "acme", &t).await
            } else {
                uv_install(home, &dated, "acme", &t).await
            };
            check(b, c, "snapshot-installs-the-days-version", &r, true);
            assert_eq!(installed(&t, "acme").as_deref(), Some("1.0"), "{c}");
            let t = home.join(format!("t-{c}-now"));
            let r = if c == "pip" {
                pip_install(home, &live, "acme", &t).await
            } else {
                uv_install(home, &live, "acme", &t).await
            };
            check(b, c, "live-installs-the-newest", &r, true);
            assert_eq!(installed(&t, "acme").as_deref(), Some("1.1"), "{c}");
        }
        let r = reg.transition(&ids[0], "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        for c in ["pip", "uv"] {
            let t = home.join(format!("t-{c}-quarantined"));
            let r = if c == "pip" {
                pip_install(home, &dated, "acme==1.0", &t).await
            } else {
                uv_install(home, &dated, "acme==1.0", &t).await
            };
            check(b, c, "snapshot-refuses-quarantined", &r, false);
            assert_eq!(installed(&t, "acme"), None, "{c}");
        }
        reg.stop().await;
        up.stop();
    }
}

/// Story 7.2 crit 5 (R8): the Python provenance scenarios with the real
/// clients. twine `--attestations` publishes with a trusted-publishing
/// token and the page points at each file's provenance; a tampered
/// attestation on the first file of a two-file upload stops twine and
/// stages neither; `sampleproject` 4.0.0, signed by Sigstore's
/// public-good instance, uploads with its real attestations and
/// `pypi-attestations verify pypi` accepts the file and the provenance the
/// Integrity API serves; pip installs it.
#[tokio::test(flavor = "multi_thread")]
async fn provenance_with_real_clients() {
    use common::attest;
    for b in backends() {
        let s = attest::start(b).await;
        let reg = &s.reg;
        pypi::repo(reg, "py", "hosted", "public", json!({})).await;
        let home_dir = tempfile::tempdir().unwrap();
        let home = home_dir.path();
        let legacy = format!("{}/default/py/legacy/", reg.base);
        let twine = |token: &str, files: Vec<String>, verbose: bool| {
            let mut a = s_args(&[
                "upload",
                "--attestations",
                "--non-interactive",
                "--disable-progress-bar",
            ]);
            if verbose {
                a.push("--verbose".into());
            }
            a.extend([
                "--repository-url".into(),
                legacy.clone(),
                "-u".into(),
                "__token__".into(),
                "-p".into(),
                token.to_owned(),
            ]);
            a.extend(files);
            a
        };
        let tok = attest::tp_token(reg, &s.ci, json!({})).await;
        let who = attest::acme_signer(&s.ci);
        // Each file with its `.publish.attestation` beside it.
        let write = |dir: &Path, name: &str, bytes: &[u8], att: &Value| -> Vec<String> {
            std::fs::create_dir_all(dir).unwrap();
            let f = dir.join(name);
            std::fs::write(&f, bytes).unwrap();
            let a = dir.join(format!("{name}.publish.attestation"));
            std::fs::write(&a, att.to_string()).unwrap();
            vec![f.display().to_string(), a.display().to_string()]
        };
        // Upload with attestations.
        let d = Dist::new("acmeutils", "1.0");
        let dir = home.join("dist1");
        let mut files = Vec::new();
        for (n, bytes) in [(d.wheel_name(), d.wheel()), (d.sdist_name(), d.sdist())] {
            files.extend(write(
                &dir,
                &n,
                &bytes,
                &attest::attest(&s.sig, &who, &n, &bytes),
            ));
        }
        let r = client(home, "twine", twine(&tok, files, false)).await;
        check(b, "twine", "upload-attestations", &r, true);
        let page = wait_page(reg, "/default/py/simple/acmeutils/", |p| {
            filenames(p).len() == 2
                && p["files"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|f| f["provenance"].is_string())
        })
        .await;
        for f in page["files"].as_array().unwrap() {
            let r = reg.get(f["provenance"].as_str().unwrap()).await;
            assert_eq!(r.status, StatusCode::OK);
        }
        // A tampered attestation on the first of two files (twine sends
        // wheels first): twine stops there and neither file of 2.0 is
        // staged.
        let d2 = Dist::new("acmeutils", "2.0");
        let dir = home.join("dist2");
        let mut bad = attest::attest(&s.sig, &who, &d2.wheel_name(), &d2.wheel());
        bad["envelope"]["statement"] =
            json!(base64_flip(bad["envelope"]["statement"].as_str().unwrap()));
        let mut files = write(&dir, &d2.wheel_name(), &d2.wheel(), &bad);
        files.extend(write(
            &dir,
            &d2.sdist_name(),
            &d2.sdist(),
            &attest::attest(&s.sig, &who, &d2.sdist_name(), &d2.sdist()),
        ));
        let r = client(home, "twine", twine(&tok, files, true)).await;
        check(b, "twine", "tampered-attestation-refused", &r, false);
        let out = format!("{}{}", r.stdout, r.stderr);
        assert!(
            out.contains("400") && out.contains("attestation.invalid"),
            "{out}"
        );
        assert!(
            reg.files("py", "acmeutils")
                .await
                .iter()
                .all(|f| f["artifact"]["version"] == "1.0"),
            "nothing of 2.0 is staged: {:?}\n{out}",
            reg.files("py", "acmeutils").await
        );
        // Sigstore's public-good attestations, verified as served.
        let gh = attest::github_token(reg).await;
        let dir = home.join("dist3");
        let mut files = Vec::new();
        for n in [attest::SAMPLE_WHEEL, attest::SAMPLE_SDIST] {
            let (bytes, att) = attest::sample(n);
            files.extend(write(&dir, n, &bytes, &att));
        }
        let r = client(home, "twine", twine(&gh, files, false)).await;
        check(b, "twine", "upload-public-good-attestations", &r, true);
        let page = wait_page(reg, "/default/py/simple/sampleproject/", |p| {
            filenames(p).len() == 2
                && p["files"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|f| f["provenance"].is_string())
        })
        .await;
        let dl = home.join("downloaded");
        std::fs::create_dir_all(&dl).unwrap();
        for f in page["files"].as_array().unwrap() {
            let name = f["filename"].as_str().unwrap();
            let file = reg.get(f["url"].as_str().unwrap()).await;
            assert_eq!(file.status, StatusCode::OK);
            std::fs::write(dl.join(name), &file.body).unwrap();
            let prov = reg.get(f["provenance"].as_str().unwrap()).await;
            assert_eq!(prov.status, StatusCode::OK);
            let pf = dl.join(format!("{name}.provenance.json"));
            std::fs::write(&pf, &prov.body).unwrap();
            let r = client(
                home,
                "pypi-attestations",
                vec![
                    "verify".into(),
                    "pypi".into(),
                    "--repository".into(),
                    "https://github.com/pypa/sampleproject".into(),
                    "--provenance-file".into(),
                    pf.display().to_string(),
                    dl.join(name).display().to_string(),
                ],
            )
            .await;
            check(b, "pypi-attestations", "integrity-api-verify", &r, true);
            // It reports on stderr.
            let said = format!("{}{}", r.stdout, r.stderr);
            assert!(said.contains(&format!("OK: {name}")), "{said}");
        }
        // Installers keep working with the key present.
        let target = home.join("site");
        let r = client(
            home,
            "pip",
            vec![
                "install".into(),
                "--no-deps".into(),
                "--target".into(),
                target.display().to_string(),
                "--index-url".into(),
                index(reg, "py", None),
                "sampleproject==4.0.0".into(),
            ],
        )
        .await;
        check(b, "pip", "install-attested", &r, true);
        s.reg.stop().await;
    }
}

/// sigstore-python's own verification, over the pinned trust config
/// `root`, of attestation `att` for `dist` signed by `identity` with tokens
/// from `issuer` (code review G6: the test Sigstore is checked by a
/// verifier other than the one under test).
const SIGSTORE_XCHECK: &str = r#"
import json, sys
from pathlib import Path
from pypi_attestations import Attestation, Distribution
from sigstore.models import TrustedRoot
from sigstore.verify import Verifier, policy
att_path, root_path, dist_path, identity, issuer = sys.argv[1:6]
att = Attestation.model_validate_json(Path(att_path).read_text())
dist = Distribution.from_file(Path(dist_path))
verifier = Verifier(trusted_root=TrustedRoot.from_file(root_path))
ptype, payload = verifier.verify_dsse(att.to_bundle(), policy.Identity(identity=identity, issuer=issuer))
st = json.loads(payload)
assert ptype == "application/vnd.in-toto+json", ptype
assert st["subject"][0]["name"] == dist.name, st
assert st["subject"][0]["digest"]["sha256"] == dist.digest, st
print("OK", st["predicateType"])
"#;

/// G6: attestations of the test Sigstore (as every `attestations.rs`
/// upload is signed) verify with sigstore-python, the reference
/// implementation, from its chain, SCT, inclusion proof, checkpoint and
/// SET; one with its SET altered does not.
#[tokio::test(flavor = "multi_thread")]
async fn the_test_sigstore_verifies_with_sigstore_python() {
    use openseat_sigstore::testsigner::{Sign, Signer, TestSigstore};
    use sha2::Digest as _;
    for b in backends() {
        let home_dir = tempfile::tempdir().unwrap();
        let home = home_dir.path();
        let sig = TestSigstore::new();
        let issuer = "https://token.actions.githubusercontent.com";
        let who = Signer::github(issuer, "acme/acmeutils", "release.yml", "refs/heads/main");
        let d = Dist::new("acmeutils", "1.0");
        let (name, bytes) = (d.wheel_name(), d.wheel());
        let att = sig.attest(&Sign {
            filename: &name,
            sha256: sha2::Sha256::digest(&bytes).into(),
            predicate_type: openseat_sigstore::PYPI_PUBLISH_V1,
            signer: &who,
            integrated_time: None,
            statement: None,
            knobs: Default::default(),
        });
        let mut bad = att.clone();
        let set = &mut bad["verification_material"]["transparency_entries"][0]["inclusionPromise"]
            ["signedEntryTimestamp"];
        *set = json!(base64_flip(set.as_str().unwrap()));
        std::fs::write(home.join("xcheck.py"), SIGSTORE_XCHECK).unwrap();
        std::fs::write(home.join("root.json"), sig.trusted_root_json()).unwrap();
        std::fs::write(home.join(&name), &bytes).unwrap();
        for (file, a, expect) in [("good.json", &att, true), ("bad.json", &bad, false)] {
            std::fs::write(home.join(file), a.to_string()).unwrap();
            let r = client(
                home,
                "python",
                vec![
                    "-I".into(),
                    home.join("xcheck.py").display().to_string(),
                    home.join(file).display().to_string(),
                    home.join("root.json").display().to_string(),
                    home.join(&name).display().to_string(),
                    who.san.clone(),
                    issuer.into(),
                ],
            )
            .await;
            let scenario = if expect {
                "sigstore-python-verifies-test-sigstore"
            } else {
                "sigstore-python-refuses-tampered-set"
            };
            check(b, "sigstore-python", scenario, &r, expect);
        }
    }
}

/// sigstore-python's verdict on each case of a JSON list (`att`, `root`,
/// `name`, `sha256`, `predicates`): its DSSE verification (chain, SCT,
/// transparency log) and the statement checks `openseat-sigstore` makes
/// (in-toto v1, one subject with the file's name and sha256, an accepted
/// predicate type). Prints a JSON list of booleans.
const SIGSTORE_BATCH: &str = r#"
import json, sys
from pathlib import Path
from pypi_attestations import Attestation
from sigstore.models import TrustedRoot
from sigstore.verify import Verifier, policy
cases = json.loads(Path(sys.argv[1]).read_text())
verifiers = {}
out = []
for c in cases:
    try:
        v = verifiers.get(c["root"])
        if v is None:
            v = verifiers[c["root"]] = Verifier(trusted_root=TrustedRoot.from_file(c["root"]))
        att = Attestation.model_validate_json(json.dumps(c["att"]))
        ptype, payload = v.verify_dsse(att.to_bundle(), policy.UnsafeNoOp())
        st = json.loads(payload)
        ok = (ptype == "application/vnd.in-toto+json"
              and st["_type"] == "https://in-toto.io/Statement/v1"
              and len(st["subject"]) == 1
              and st["subject"][0]["name"] == c["name"]
              and st["subject"][0]["digest"]["sha256"] == c["sha256"]
              and st["predicateType"] in c["predicates"])
    except Exception:
        ok = False
    out.append(ok)
print(json.dumps(out))
"#;

/// Mutants of an attestation across its fields: every string field
/// emptied, halved, a byte of its base64 bytes flipped (first, middle,
/// last), a decimal moved by one; every object key removed; and the same
/// over the fields of the Rekor entry body (re-encoded).
fn mutants(att: &Value) -> Vec<Value> {
    use base64::Engine;
    let e = base64::engine::general_purpose::STANDARD;
    fn leaves(v: &Value, at: &mut Vec<String>, out: &mut Vec<(Vec<String>, bool)>) {
        match v {
            Value::String(_) => out.push((at.clone(), true)),
            Value::Object(m) => {
                out.push((at.clone(), false));
                for (k, x) in m {
                    at.push(k.clone());
                    leaves(x, at, out);
                    at.pop();
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    at.push(i.to_string());
                    leaves(x, at, out);
                    at.pop();
                }
            }
            _ => {}
        }
    }
    fn get<'v>(v: &'v mut Value, path: &[String]) -> &'v mut Value {
        path.iter().fold(v, |v, p| match p.parse::<usize>() {
            Ok(i) => &mut v[i],
            Err(_) => &mut v[p.as_str()],
        })
    }
    let string_mutants = |text: &str| -> Vec<String> {
        let mut out = vec![String::new(), text[..text.len() / 2].to_owned()];
        if let Ok(b) = e.decode(text)
            && !b.is_empty()
        {
            for i in [0, b.len() / 2, b.len() - 1] {
                let mut m = b.clone();
                m[i] ^= 1;
                out.push(e.encode(m));
            }
        }
        if let Ok(n) = text.parse::<u64>() {
            out.push((n + 1).to_string());
            out.push(n.saturating_sub(1).to_string());
        }
        out
    };
    let mut paths = Vec::new();
    leaves(att, &mut Vec::new(), &mut paths);
    let mut out = Vec::new();
    for (path, is_string) in &paths {
        if *is_string {
            let text = get(&mut att.clone(), path)
                .as_str()
                .unwrap_or_default()
                .to_owned();
            for m in string_mutants(&text) {
                let mut a = att.clone();
                *get(&mut a, path) = Value::from(m);
                out.push(a);
            }
        } else if let Some((key, parent)) = path.split_last() {
            let mut a = att.clone();
            if let Some(o) = get(&mut a, parent).as_object_mut() {
                o.remove(key);
                out.push(a);
            }
        }
    }
    // Inside the logged body.
    let body_path = [
        "verification_material",
        "transparency_entries",
        "0",
        "canonicalizedBody",
    ];
    let body_path: Vec<String> = body_path.iter().map(|s| (*s).to_owned()).collect();
    if let Some(b64) = get(&mut att.clone(), &body_path)
        .as_str()
        .map(str::to_owned)
        && let Ok(body) = serde_json::from_slice::<Value>(&e.decode(&b64).unwrap_or_default())
    {
        let mut inner = Vec::new();
        leaves(&body, &mut Vec::new(), &mut inner);
        for (path, is_string) in inner.iter().filter(|(_, s)| *s) {
            let _ = is_string;
            let text = get(&mut body.clone(), path)
                .as_str()
                .unwrap_or_default()
                .to_owned();
            for m in string_mutants(&text) {
                let mut b = body.clone();
                *get(&mut b, path) = Value::from(m);
                let mut a = att.clone();
                *get(&mut a, &body_path) = Value::from(e.encode(b.to_string()));
                out.push(a);
            }
        }
    }
    out
}

/// ADR-006 (decision D1): a mutation-corpus differential test. Mutants of
/// the real `sampleproject` 4.0.0 attestations (public-good root) and of
/// test-Sigstore attestations (every knob) across their fields: whatever
/// `openseat-sigstore` accepts, sigstore-python accepts too. Ours may
/// refuse more (it is stricter); it never accepts what the reference
/// refuses.
#[tokio::test(flavor = "multi_thread")]
async fn ours_never_accepts_what_sigstore_python_refuses() {
    use common::attest;
    use openseat_sigstore::testsigner::{Knobs, Sct, Sign, Signer, TestSigstore};
    use openseat_sigstore::{Expect, PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1, TrustRoot};
    use sha2::Digest as _;
    let predicates = [PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1];
    for b in backends() {
        let home_dir = tempfile::tempdir().unwrap();
        let home = home_dir.path();
        let public_root = home.join("public-good.json");
        std::fs::write(&public_root, openseat_sigstore::root::PUBLIC_GOOD).unwrap();
        let sig = TestSigstore::new();
        let test_root = home.join("test-root.json");
        std::fs::write(&test_root, sig.trusted_root_json()).unwrap();
        // (attestation, root file, root, file name, sha256)
        let mut bases: Vec<(Value, PathBuf, TrustRoot, String, [u8; 32])> = Vec::new();
        for name in [attest::SAMPLE_WHEEL, attest::SAMPLE_SDIST] {
            let (bytes, att) = attest::sample(name);
            bases.push((
                att,
                public_root.clone(),
                TrustRoot::public_good().unwrap(),
                name.to_owned(),
                sha2::Sha256::digest(&bytes).into(),
            ));
        }
        let who = Signer::github(
            "https://token.actions.githubusercontent.com",
            "acme/acmeutils",
            "release.yml",
            "refs/heads/main",
        );
        let d = Dist::new("acmeutils", "1.0");
        let sha: [u8; 32] = sha2::Sha256::digest(d.wheel()).into();
        for knobs in [
            Knobs::default(),
            Knobs {
                sct: Sct::Stale,
                ..Knobs::default()
            },
            Knobs {
                sct: Sct::WrongAlgorithm,
                ..Knobs::default()
            },
            Knobs {
                code_signing: false,
                ..Knobs::default()
            },
        ] {
            let att = sig.attest(&Sign {
                filename: &d.wheel_name(),
                sha256: sha,
                predicate_type: PYPI_PUBLISH_V1,
                signer: &who,
                integrated_time: None,
                statement: None,
                knobs,
            });
            bases.push((
                att,
                test_root.clone(),
                TrustRoot::from_json(sig.trusted_root_json().as_bytes()).unwrap(),
                d.wheel_name(),
                sha,
            ));
        }
        let mut cases = Vec::new();
        let mut ours = Vec::new();
        for (att, root_file, root, name, sha) in &bases {
            let expect = Expect {
                filename: name,
                digest: openseat_sigstore::SubjectDigest::Sha256(*sha),
                predicate_types: &predicates,
            };
            for m in std::iter::once(att.clone()).chain(mutants(att)) {
                ours.push(openseat_sigstore::verify(&m, root, &expect).is_ok());
                cases.push(json!({
                    "att": m,
                    "root": root_file.display().to_string(),
                    "name": name,
                    "sha256": hex::encode(sha),
                    "predicates": predicates,
                }));
            }
        }
        let cases_file = home.join("cases.json");
        std::fs::write(&cases_file, Value::from(cases.clone()).to_string()).unwrap();
        std::fs::write(home.join("batch.py"), SIGSTORE_BATCH).unwrap();
        let r = client(
            home,
            "python",
            vec![
                "-I".into(),
                home.join("batch.py").display().to_string(),
                cases_file.display().to_string(),
            ],
        )
        .await;
        check(
            b,
            "sigstore-python",
            "mutation-corpus-differential",
            &r,
            true,
        );
        let theirs: Vec<bool> = serde_json::from_str(r.stdout.trim()).unwrap();
        assert_eq!(theirs.len(), ours.len());
        let both = ours.iter().zip(&theirs).filter(|(a, b)| **a && **b).count();
        let looser: Vec<usize> = (0..ours.len()).filter(|&i| ours[i] && !theirs[i]).collect();
        assert!(
            looser.is_empty(),
            "openseat-sigstore accepted {} case(s) sigstore-python refuses; first: {}",
            looser.len(),
            cases[looser[0]]
        );
        // The real and default test attestations verify on both sides, and
        // the corpus is large.
        assert!(both >= 3, "{both}");
        assert!(ours.len() > 500, "{}", ours.len());
        eprintln!(
            "mutation corpus: {} cases, {} accepted by both, {} refused by ours only",
            ours.len(),
            both,
            (0..ours.len()).filter(|&i| !ours[i] && theirs[i]).count()
        );
    }
}

fn s_args(v: &[&str]) -> Vec<String> {
    s(v)
}

/// The base64 text with one byte of what it encodes flipped.
fn base64_flip(b64: &str) -> String {
    use base64::Engine;
    let e = base64::engine::general_purpose::STANDARD;
    let mut raw = e.decode(b64).unwrap();
    let n = raw.len() / 2;
    raw[n] ^= 1;
    e.encode(raw)
}

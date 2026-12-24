//! Story 1.1 criteria 1–3 through the `openseat-registry` binary itself.

#![cfg(feature = "test-fixtures")]

mod common;

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_openseat-registry");

fn get(url: &str) -> (u16, String) {
    registry_blob::install_crypto_provider();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        match reqwest::get(url).await {
            Ok(r) => (r.status().as_u16(), r.text().await.unwrap_or_default()),
            Err(_) => (0, String::new()),
        }
    })
}

/// Whether the default port can be bound now, waiting up to 5 s for
/// another run to let go of it.
fn default_port_free() -> bool {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) {
        if std::net::TcpListener::bind("127.0.0.1:8470").is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// Crit 1: zero-config single process as an ordinary user.
#[test]
fn crit1_serve_with_no_config_runs_everything_in_one_process() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    // The default listen address is checked from `check` with no config;
    // `serve` uses it too unless something else holds the port, in which
    // case it takes a free one so the rest of the criterion still runs.
    let (code, out, err) = run(&["check", "--data", data.to_str().unwrap()], dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("listen = \"127.0.0.1:8470\""), "{out}");
    let on_default = default_port_free();
    if !on_default {
        eprintln!("127.0.0.1:8470 is busy: serving on a free port instead");
    }
    let mut cmd = Command::new(BIN);
    cmd.args(["serve", "--data"]).arg(&data);
    if !on_default {
        cmd.args(["--listen", "127.0.0.1:0"]);
    }
    let mut child = cmd
        .env("OPENSEAT_LOG", "warn")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut lines = BufReader::new(stdout).lines();
    let first = lines.next().unwrap().unwrap();
    let addr = first
        .strip_prefix("openseat-registry listening on http://")
        .unwrap_or_else(|| panic!("unexpected first line: {first}"))
        .to_owned();
    if on_default {
        assert_eq!(addr, "127.0.0.1:8470", "the default unprivileged port");
    }
    let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();
    assert!(port >= 1024);
    let base = format!("http://{addr}");

    assert_eq!(get(&format!("{base}/healthz")), (200, "ok".to_owned()));
    let (status, body) = get(&format!("{base}/readyz"));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, r#"{"blobs":"ok","store":"ok"}"#);
    // Embedded SQLite and a local blob directory under --data.
    assert!(data.join("registry.db").is_file());
    assert!(data.join("blobs").is_dir());
    let token = data.join("bootstrap-admin.token");
    assert!(token.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&token).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // The scheduler role runs in this process.
    let started = Instant::now();
    loop {
        let (_, meta) = get(&format!("{base}/api/v1/meta"));
        let v: serde_json::Value = serde_json::from_str(&meta).unwrap();
        assert_eq!(v["store"], "sqlite");
        assert_eq!(v["blobs"], "fs");
        assert_eq!(v["roles"], serde_json::json!(["serve", "scheduler"]));
        if v["scheduler_active"] == true {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "scheduler never became active"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // /readyz follows blob directory reachability.
    std::fs::remove_dir_all(data.join("blobs")).unwrap();
    let (status, body) = get(&format!("{base}/readyz"));
    assert_eq!(status, 503);
    assert_eq!(body, r#"{"blobs":"error","store":"ok"}"#);
    assert_eq!(
        get(&format!("{base}/healthz")).0,
        200,
        "liveness is not readiness"
    );

    let term = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(term.success());
    let exit = child.wait().unwrap();
    assert!(exit.success(), "{exit:?}");
}

fn run(args: &[&str], dir: &Path) -> (i32, String, String) {
    let out = Command::new(BIN)
        .args(args)
        .current_dir(dir)
        .env("OPENSEAT_LOG", "warn")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_owned(args: &[String], dir: &Path) -> (i32, String, String) {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run(&refs, dir)
}

/// Crit 2: strict config checked before start.
#[test]
fn crit2_check_and_serve_refuse_an_unknown_key() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("bad.toml");
    std::fs::write(
        &bad,
        "[server]\nlisten = \"127.0.0.1:0\"\ncolour = \"blue\"\n",
    )
    .unwrap();
    let data = dir.path().join("data");
    let data = data.to_str().unwrap();
    let bad = bad.to_str().unwrap();

    let (code, _, err) = run(&["check", "--config", bad, "--data", data], dir.path());
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("config.unknown_key"), "{err}");
    assert!(err.contains("server.colour"), "{err}");

    let (code, out, err) = run(&["serve", "--config", bad, "--data", data], dir.path());
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("config.unknown_key") && err.contains("server.colour"),
        "{err}"
    );
    assert!(!out.contains("listening"));
    assert!(
        !Path::new(data).join("registry.db").exists(),
        "nothing started"
    );

    let good = dir.path().join("good.toml");
    std::fs::write(&good, "[server]\nlisten = \"127.0.0.1:0\"\n").unwrap();
    let (code, out, err) = run(
        &["check", "--config", good.to_str().unwrap(), "--data", data],
        dir.path(),
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("listen = \"127.0.0.1:0\""), "{out}");
    let (code, _, err) = run(&["check", "--config", "/nonexistent.toml"], dir.path());
    assert_eq!(code, 2, "{err}");
}

/// Crit 3: the matching admin subcommands call /api/v1.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_admin_subcommands_create_and_list_through_the_api() {
    let reg = common::start(common::Backend::Sqlite).await;
    let base = reg.base.clone();
    let token = reg.running.as_ref().unwrap().token_file.clone();
    let cwd = reg.dir.path().to_path_buf();
    let (org, repo, list, refused) = tokio::task::spawn_blocking(move || {
        let t = token.to_str().unwrap();
        let conn = ["--url", base.as_str(), "--token-file", t];
        let with = |a: &[&'static str]| -> Vec<String> {
            a.iter()
                .chain(conn.iter())
                .map(|s| (*s).to_owned())
                .collect()
        };
        (
            run_owned(&with(&["org", "create", "default"]), &cwd),
            run_owned(
                &with(&["repo", "create", "default", "stubs", "--type", "stub"]),
                &cwd,
            ),
            run_owned(&with(&["repo", "list", "default"]), &cwd),
            run_owned(
                &with(&["repo", "create", "default", "ui", "--type", "stub"]),
                &cwd,
            ),
        )
    })
    .await
    .unwrap();
    assert_eq!(org.0, 0, "{}", org.2);
    assert!(org.1.contains("\"name\": \"default\""));
    assert_eq!(repo.0, 0, "{}", repo.2);
    assert_eq!(list.0, 0, "{}", list.2);
    let v: serde_json::Value = serde_json::from_str(&list.1).unwrap();
    assert_eq!(v["items"][0]["name"], "stubs");
    assert_eq!(refused.0, 1);
    assert!(refused.2.contains("repo.invalid_name"), "{}", refused.2);
    // The API sees what the CLI made.
    let api = reg.get("/api/v1/orgs/default/repos").await.json();
    assert_eq!(api["items"][0]["repo_type"], "stub");

    // `list` follows the cursor past the API's first page (100).
    for i in 0..120 {
        let r = reg
            .post(
                "/api/v1/orgs",
                serde_json::json!({ "name": format!("org{i:03}") }),
            )
            .await;
        assert_eq!(r.status, reqwest::StatusCode::CREATED);
    }
    let base = reg.base.clone();
    let token = reg.running.as_ref().unwrap().token_file.clone();
    let cwd = reg.dir.path().to_path_buf();
    let listed = tokio::task::spawn_blocking(move || {
        run_owned(
            &[
                "org".to_owned(),
                "list".to_owned(),
                "--url".to_owned(),
                base,
                "--token-file".to_owned(),
                token.to_str().unwrap().to_owned(),
            ],
            &cwd,
        )
    })
    .await
    .unwrap();
    assert_eq!(listed.0, 0, "{}", listed.2);
    let v: serde_json::Value = serde_json::from_str(&listed.1).unwrap();
    let names: Vec<&str> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 121, "every organisation, over two pages");
    assert_eq!(names[0], "default");
    assert_eq!(names[120], "org119");
    assert_eq!(v["next_cursor"], serde_json::Value::Null);
    reg.stop().await;
}

fn put(url: &str, token: &str, body: Vec<u8>) -> (u16, serde_json::Value) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        registry_blob::install_crypto_provider();
        let r = reqwest::Client::new()
            .put(url)
            .bearer_auth(token)
            .body(body)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or_default())
    })
}

fn get_bytes(url: &str) -> (u16, Vec<u8>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        registry_blob::install_crypto_provider();
        let r = reqwest::get(url).await.unwrap();
        (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
    })
}

/// The whole single-process journey through the binary: `serve` with the
/// stub scanner, the admin CLI, an upload, the gate, the index and the
/// download (story 1.1 crit 1, 3, 4, 6, 7 end to end).
#[test]
fn the_stub_journey_runs_through_the_binary() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let cfg = dir.path().join("registry.toml");
    std::fs::write(
        &cfg,
        format!(
            "[server]\nlisten = \"127.0.0.1:0\"\n[data]\ndir = \"{}\"\n[jobs]\npoll_interval = \"50ms\"\n[scheduler]\nrenew_every = \"200ms\"\ntick = \"500ms\"\n{}",
            data.display(),
            common::STUB_SCANNER
        ),
    )
    .unwrap();
    let mut child = Command::new(BIN)
        .args(["serve", "--config"])
        .arg(&cfg)
        .env("OPENSEAT_LOG", "warn")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let first = lines.next().unwrap().unwrap();
    let base = first
        .strip_prefix("openseat-registry listening on ")
        .unwrap_or_else(|| panic!("unexpected first line: {first}"))
        .to_owned();
    let token_file = data.join("bootstrap-admin.token");
    let tf = token_file.to_str().unwrap();
    let conn = ["--url", base.as_str(), "--token-file", tf];
    let cli = |args: &[&str]| {
        let all: Vec<&str> = args.iter().chain(conn.iter()).copied().collect();
        run(&all, dir.path())
    };
    let (code, _, err) = cli(&["org", "create", "default"]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = cli(&["repo", "create", "default", "stubs", "--type", "stub"]);
    assert_eq!(code, 0, "{err}");

    let archive = registry_testkit::stub_archive("demo", "1.0", None, None);
    let token = std::fs::read_to_string(&token_file).unwrap();
    let (status, up) = put(
        &format!("{base}/default/stubs/upload/demo/1.0/demo-1.0.tar.gz"),
        token.trim(),
        archive.clone(),
    );
    assert_eq!(status, 201, "{up}");
    assert_eq!(
        up["digest"],
        format!("sha256:{}", common::sha256_hex(&archive))
    );

    // Published by the embedded stub scanner, then listed and served.
    let started = Instant::now();
    loop {
        let (status, body) = get(&format!("{base}/default/stubs/simple/demo/"));
        if status == 200 {
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            if v["files"].as_array().is_some_and(|f| f.len() == 1) {
                assert_eq!(v["files"][0]["sha256"], common::sha256_hex(&archive));
                break;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "never published: {status} {body}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    loop {
        let (_, root) = get(&format!("{base}/default/stubs/simple/"));
        if root == r#"{"packages":["demo"]}"# {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "root never listed demo: {root}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let (status, bytes) = get_bytes(&format!(
        "{base}/default/stubs/files/demo/1.0/demo-1.0.tar.gz"
    ));
    assert_eq!(status, 200);
    assert_eq!(bytes, archive);

    let term = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(term.success());
    assert!(child.wait().unwrap().success());
}

/// Story 1.2 crit 3: `check` reports each repository type's default
/// first-fetch hold (pypi 12 s, every other type 30 s).
#[test]
fn check_reports_the_default_hold_of_each_type() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.toml");
    std::fs::write(&good, "[server]\nlisten = \"127.0.0.1:0\"\n").unwrap();
    let (code, out, err) = run(&["check", "--config", good.to_str().unwrap()], dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("default first-fetch hold"), "{out}");
    assert!(out.contains("#   stub 30s"), "{out}");
}

/// Story 1.2 crit 8: `seed --from top-<N>` through the binary, against a
/// proxy over a local stub upstream.
#[tokio::test(flavor = "multi_thread")]
async fn seed_runs_through_the_binary() {
    let up = common::upstream::StubUpstream::start().await;
    up.add_stub("popular", "1.0", None, 0);
    let reg = common::start(common::Backend::Sqlite).await;
    reg.proxy("px", &up.url, serde_json::json!({})).await;
    let token = reg.running.as_ref().unwrap().token_file.clone();
    let args: Vec<String> = vec![
        "seed".into(),
        "default".into(),
        "px".into(),
        "--from".into(),
        "top-5".into(),
        "--url".into(),
        reg.base.clone(),
        "--token-file".into(),
        token.to_string_lossy().into_owned(),
    ];
    let cwd = reg.dir.path().to_path_buf();
    let (code, out, err) = tokio::task::spawn_blocking(move || run_owned(&args, &cwd))
        .await
        .unwrap();
    assert_eq!(code, 0, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["state"], "done", "{v}");
    assert_eq!(v["enqueued"], 1, "{v}");
    reg.wait_file_state("px", "popular", "1.0", "published")
        .await;
    let mut lock = reg.dir.path().to_path_buf();
    lock.push("bad.lock");
    std::fs::write(&lock, "a b\n").unwrap();
    let args: Vec<String> = vec![
        "seed".into(),
        "default".into(),
        "px".into(),
        "--from".into(),
        "lockfile".into(),
        lock.to_string_lossy().into_owned(),
        "--url".into(),
        reg.base.clone(),
        "--token-file".into(),
        token.to_string_lossy().into_owned(),
    ];
    let cwd = reg.dir.path().to_path_buf();
    let (code, _, err) = tokio::task::spawn_blocking(move || run_owned(&args, &cwd))
        .await
        .unwrap();
    assert_ne!(code, 0);
    assert!(err.contains("request.invalid"), "{err}");
    reg.stop().await;
    up.stop();
}

/// Story 2.2 high-risk check (AD-53): the process is killed between a
/// download's log commit and its first body byte. The row is in the
/// database and the client received nothing, not even a status line.
#[test]
fn a_crash_after_the_log_commit_leaves_the_row_and_sends_no_byte() {
    use std::io::{Read, Write};
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let cfg = dir.path().join("registry.toml");
    std::fs::write(
        &cfg,
        format!(
            "[server]\nlisten = \"127.0.0.1:0\"\n[data]\ndir = \"{}\"\n[jobs]\npoll_interval = \"50ms\"\n[scheduler]\nrenew_every = \"200ms\"\ntick = \"500ms\"\n{}",
            data.display(),
            common::STUB_SCANNER
        ),
    )
    .unwrap();
    let mut child = Command::new(BIN)
        .args(["serve", "--config"])
        .arg(&cfg)
        .env("OPENSEAT_LOG", "warn")
        .env("OPENSEAT_TEST_ABORT_AFTER_DOWNLOAD_LOG", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let first = lines.next().unwrap().unwrap();
    let base = first
        .strip_prefix("openseat-registry listening on ")
        .unwrap_or_else(|| panic!("unexpected first line: {first}"))
        .to_owned();
    let token_file = data.join("bootstrap-admin.token");
    let tf = token_file.to_str().unwrap();
    let conn = ["--url", base.as_str(), "--token-file", tf];
    let cli = |args: &[&str]| {
        let all: Vec<&str> = args.iter().chain(conn.iter()).copied().collect();
        run(&all, dir.path())
    };
    let (code, _, err) = cli(&["org", "create", "default"]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = cli(&[
        "repo",
        "create",
        "default",
        "private",
        "--type",
        "stub",
        "--visibility",
        "private",
    ]);
    assert_eq!(code, 0, "{err}");
    let archive = registry_testkit::stub_archive("demo", "1.0", None, None);
    let token = std::fs::read_to_string(&token_file).unwrap();
    let token = token.trim();
    let (status, up) = put(
        &format!("{base}/default/private/upload/demo/1.0/demo-1.0.tar.gz"),
        token,
        archive,
    );
    assert_eq!(status, 201, "{up}");
    // Published: its index lists it (index routes never log).
    let started = Instant::now();
    let auth_get = |url: &str| {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            registry_blob::install_crypto_provider();
            let r = reqwest::Client::new()
                .get(url)
                .bearer_auth(token)
                .send()
                .await
                .unwrap();
            (r.status().as_u16(), r.text().await.unwrap_or_default())
        })
    };
    loop {
        let (status, body) = auth_get(&format!("{base}/default/private/simple/demo/"));
        if status == 200 && body.contains("demo-1.0.tar.gz") {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "never published: {status} {body}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // The download: the process aborts right after the row commits.
    let addr = base.strip_prefix("http://").unwrap();
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    write!(
        s,
        "GET /default/private/files/demo/1.0/demo-1.0.tar.gz HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nUser-Agent: crash-test\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    assert!(
        got.is_empty(),
        "nothing may be sent: {}",
        String::from_utf8_lossy(&got)
    );
    let exit = child.wait().unwrap();
    assert!(!exit.success(), "the process was aborted: {exit:?}");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let rows: Vec<(String, String, String)> = rt.block_on(async {
        use sqlx::Connection;
        sqlx::any::install_default_drivers();
        let mut conn = sqlx::AnyConnection::connect(&format!(
            "sqlite://{}",
            data.join("registry.db").display()
        ))
        .await
        .unwrap();
        sqlx::query_as("SELECT principal_kind, path, client FROM download_log")
            .fetch_all(&mut conn)
            .await
            .unwrap()
    });
    assert_eq!(
        rows,
        [(
            "bootstrap_admin".to_owned(),
            "files/demo/1.0/demo-1.0.tar.gz".to_owned(),
            "crash-test".to_owned()
        )]
    );
}

/// Spike 4.1 review: `check` loads `[extensions.repo_types]` as `serve`
/// does, refuses what `serve` would refuse and lists the loaded types.
#[test]
fn check_loads_extension_types_like_serve() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let data = data.to_str().unwrap();
    let bad = dir.path().join("bad.toml");
    std::fs::write(
        &bad,
        "[server]\nlisten = \"127.0.0.1:0\"\n[extensions.repo_types.stubstar]\nscript = \"/nonexistent.star\"\n",
    )
    .unwrap();
    let bad = bad.to_str().unwrap();
    for cmd in ["check", "serve"] {
        let (code, out, err) = run(&[cmd, "--config", bad, "--data", data], dir.path());
        assert_eq!(code, 2, "{cmd}: {err}");
        assert!(
            err.contains("config.invalid") && err.contains("extensions.repo_types.stubstar.script"),
            "{cmd}: {err}"
        );
        assert!(!out.contains("listening"), "{cmd}");
    }

    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/extension-kit/stub/stub.star")
        .canonicalize()
        .unwrap();
    let good = dir.path().join("good.toml");
    std::fs::write(
        &good,
        format!(
            // The load's wall clock at its cap: on a loaded machine the
            // shipped 500 ms can pass while the script does nothing wrong.
            "[server]\nlisten = \"127.0.0.1:0\"\n[extensions.repo_types.stubstar]\nscript = {:?}\n\
             [extensions.repo_types.stubstar.limits.load]\nwall = \"2s\"\n",
            script.to_str().unwrap()
        ),
    )
    .unwrap();
    let (code, out, err) = run(
        &["check", "--config", good.to_str().unwrap(), "--data", data],
        dir.path(),
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("#   stubstar 30s"), "{out}");
}

//! Story 1.1 criteria 1–3 through the `openseat-registry` binary itself.

#![cfg(feature = "test-fixtures")]

mod common;

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_openseat-registry");

fn get(url: &str) -> (u16, String) {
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

/// Crit 1: zero-config single process as an ordinary user.
#[test]
fn crit1_serve_with_no_config_runs_everything_in_one_process() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let mut child = Command::new(BIN)
        .args(["serve", "--data"])
        .arg(&data)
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
    assert_eq!(addr, "127.0.0.1:8470", "the default unprivileged port");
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
    reg.stop().await;
}

//! Story 1.4 crit 1 (R9, R13; PRD UJ-1 with the stub type): the same
//! scripted journey on two installs — SQLite with local blobs, and
//! Postgres with S3-compatible blobs — each started as a non-root user
//! through the `openseat-registry` binary. A proxy repository is created,
//! a never-seen package is installed through it (its first fetch scanned by
//! the embedded stub adapter and served), and the API responses and events
//! of both runs are identical once ids, times and addresses are
//! normalised. The Postgres + S3 run needs `REGISTRY_TEST_POSTGRES_URL`
//! and `REGISTRY_TEST_S3_ENDPOINT`; the SQLite run always happens.

#![cfg(feature = "test-fixtures")]

mod common;

use common::replica::{BIN, HaCluster, NOBODY, Replica, hand_to_nobody, running_as_root, uid_of};
use common::upstream::StubUpstream;
use common::{Reg, STUB_SCANNER};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

const TIMINGS: &str = r#"
[jobs]
poll_interval = "50ms"
[scheduler]
renew_every = "200ms"
tick = "500ms"
"#;

/// Runs the CLI as the same non-root user as the server.
fn cli(args: &[&str], url: &str, token_file: &Path) -> Value {
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .args(["--url", url, "--token-file"])
        .arg(token_file);
    if running_as_root() {
        cmd.uid(NOBODY).gid(NOBODY);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

/// Replaces what differs between two runs of the same journey: ids,
/// times, addresses and the install-specific job lease holders.
fn normalise(v: &Value, base: &str) -> Value {
    match v {
        Value::String(s) => {
            let s = s.replace(base, "<base>");
            let is_uuid = s.len() == 36 && s.chars().filter(|c| *c == '-').count() == 4;
            let is_time = s.len() >= 20 && s.as_bytes().get(4) == Some(&b'-') && s.contains('T');
            if is_uuid {
                json!("<id>")
            } else if is_time {
                json!("<time>")
            } else {
                json!(s)
            }
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| normalise(x, base)).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| {
                    let x = match k.as_str() {
                        "seq" | "last_seq" | "revision" | "head_seq" | "rendered_seq" => {
                            json!("<n>")
                        }
                        _ => normalise(x, base),
                    };
                    (k.clone(), x)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// What one run of the journey shows: API responses and events.
struct Transcript {
    responses: Vec<(String, Value)>,
    events: Vec<Value>,
}

/// The journey against a running install.
async fn journey(server: &Replica, token_file: &Path, upstream: &str) -> Transcript {
    let reg = Reg::remote(
        &server.base,
        std::fs::read_to_string(token_file).unwrap().trim(),
        common::Backend::Sqlite,
    );
    let mut responses = Vec::new();
    // The admin creates the organisation with the CLI and a proxy
    // repository over the stub upstream through the API.
    let org = cli(&["org", "create", "default"], &server.base, token_file);
    responses.push(("org create".to_owned(), org));
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": "stub-proxy", "kind": "proxy", "repo_type": "stub",
                    "config": { "upstream": { "url": upstream } } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    responses.push(("repo create".to_owned(), r.json()));
    let listed = cli(&["repo", "list", "default"], &server.base, token_file);
    responses.push(("repo list".to_owned(), listed));

    // The installer asks for a never-seen file, as a client that honours
    // 503 + Retry-After would, and checks the bytes against the index.
    let path = "/default/stub-proxy/files/ujpkg/1.0/ujpkg-1.0.tar.gz";
    let started = Instant::now();
    let body = loop {
        let r = reg.get(path).await;
        match r.status {
            StatusCode::OK => break r.body,
            StatusCode::SERVICE_UNAVAILABLE => {
                assert!(r.header("retry-after").is_some());
            }
            other => panic!("{other}: {:?}", r.json()),
        }
        assert!(started.elapsed() < Duration::from_secs(60), "never served");
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    let expected = registry_testkit::stub_archive("ujpkg", "1.0", None, Some(300));
    assert_eq!(body, expected, "the installed bytes are the upstream's");
    let index = reg
        .wait_json("/default/stub-proxy/simple/ujpkg/", |v| {
            v["files"].as_array().is_some_and(|f| !f.is_empty())
        })
        .await;
    assert_eq!(
        index["files"][0]["sha256"].as_str(),
        Some(common::sha256_hex(&body).as_str()),
        "{index}"
    );
    responses.push(("package index".to_owned(), index));
    let files = reg.files("stub-proxy", "ujpkg").await;
    responses.push(("files".to_owned(), json!(files)));
    let decision = reg
        .decision(files[0]["id"].as_str().unwrap())
        .await;
    assert_eq!(decision["state"], "published");
    responses.push(("decision".to_owned(), decision));
    // Wait for the root index too, so both runs end in the same state.
    reg.wait_json("/default/stub-proxy/simple/", |v| {
        v["packages"].as_array().is_some_and(|p| !p.is_empty())
    })
    .await;
    let events = reg.events(0).await;
    Transcript {
        responses: responses
            .into_iter()
            .map(|(k, v)| (k, normalise(&v, &server.base)))
            .collect(),
        events: events
            .iter()
            .filter(|e| e["type"] != "snapshot.closed")
            .map(|e| normalise(e, &server.base))
            .collect(),
    }
}

/// Starts the server as a non-root user and checks that it is one.
fn start(name: &str, config: &Path, log: &Path) -> Replica {
    let server = Replica::spawn(name, config, "serve,scheduler", log);
    let uid = uid_of(&server.pid().to_string()).unwrap();
    assert_ne!(uid, 0, "the registry runs as an ordinary user");
    server
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crit1_uj1_runs_the_same_on_both_backends() {
    let up = StubUpstream::start().await;
    up.add_stub("ujpkg", "1.0", None, 300);

    // SQLite with local blobs: `serve` with a config naming only the
    // listen address, the data directory and the stub scanner.
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let config = dir.path().join("registry.toml");
    std::fs::write(
        &config,
        format!(
            "[server]\nlisten = \"127.0.0.1:0\"\ninstance_name = \"uj1\"\n[data]\ndir = \"{}\"\n[telemetry]\nlog_format = \"text\"\n{TIMINGS}\n{STUB_SCANNER}",
            data.display()
        ),
    )
    .unwrap();
    hand_to_nobody(dir.path());
    let sqlite = start("uj1", &config, &dir.path().join("sqlite.log"));
    let token = data.join("bootstrap-admin.token");
    let one = journey(&sqlite, &token, &up.url).await;
    assert!(
        one.events.iter().any(|e| e["type"] == "decision.published"),
        "{:?}",
        one.events
    );
    drop(sqlite);

    // Postgres with S3: the same journey on an HA-shaped install.
    let Some(c) = HaCluster::new("uj1").await else {
        up.stop();
        return;
    };
    let pg = {
        let config = c.dir.path().join("uj1.toml");
        std::fs::write(&config, c.config_text("uj1", TIMINGS, STUB_SCANNER)).unwrap();
        hand_to_nobody(c.dir.path());
        start("uj1", &config, &c.dir.path().join("uj1.log"))
    };
    let two = journey(&pg, &c.dir.path().join("admin.token"), &up.url).await;
    drop(pg);
    up.stop();

    for ((k1, a), (k2, b)) in one.responses.iter().zip(&two.responses) {
        assert_eq!(k1, k2);
        assert_eq!(a, b, "{k1} differs between SQLite and Postgres + S3");
    }
    assert_eq!(one.responses.len(), two.responses.len());
    let types = |t: &Transcript| -> Vec<String> {
        t.events
            .iter()
            .map(|e| e["type"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        types(&one),
        types(&two),
        "the same events in the same order"
    );
    assert_eq!(one.events, two.events, "identical events");
}

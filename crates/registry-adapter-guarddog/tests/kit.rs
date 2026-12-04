//! Story 3.4 crit 1 (E03 R10, R11): GuardDog runs out of process and
//! passes the adapter conformance kit on fixture PyPI and npm archives,
//! one of each a known-malicious sample flagged with `malware` findings;
//! a registration of GuardDog with `embedded = true` is refused by
//! `check`. The tool is the real `guarddog` when `REGISTRY_TEST_GUARDDOG`
//! names it (CI's real-tools job), else a replay of GuardDog 3.2.0 outputs
//! recorded on the same fixtures.

#[path = "../../../conformance/adapter/harness/in_process.rs"]
mod harness;

use harness::{ProcessHarness, assert_passed, out_dir, show};
use registry_adapter_kit::fixtures::{self, FixtureType};
use registry_adapter_kit::{Subject, run};
use std::path::Path;
use std::time::Duration;

fn spawn_guarddog(tool: &Path) -> harness::Spawn {
    let tool = tool.to_owned();
    Box::new(move |base, token_file, _work| {
        let mut c =
            std::process::Command::new(env!("CARGO_BIN_EXE_openseat-registry-adapter-guarddog"));
        c.args(["--registry", base, "--token-file"])
            .arg(token_file)
            .arg("--guarddog")
            .arg(&tool)
            // GuardDog's sandbox, else a namespace, isolate the scans; a CI
            // host with neither is allowed explicitly (review F12).
            .args(["--worker", "test-guarddog", "--allow-unisolated"]);
        if std::env::var_os("REGISTRY_TEST_GUARDDOG_NO_SANDBOX").is_some() {
            c.arg("--no-sandbox");
        }
        c.stdout(std::process::Stdio::null())
            .spawn()
            .expect("the adapter binary starts")
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn guarddog_passes_the_kit_out_of_process() {
    let root = tempfile::tempdir().unwrap();
    let (tool, real) = fixtures::tool_or_replay(
        "guarddog",
        "REGISTRY_TEST_GUARDDOG",
        &root.path().join("tool"),
    );
    let mut h = ProcessHarness::new(root.path(), spawn_guarddog(&tool));
    let mut s = Subject::new("guarddog", "guarddog", "none", false);
    s.fixtures = vec![
        FixtureType::pypi(),
        FixtureType::pypi_wheel(),
        FixtureType::npm(),
    ];
    s.tool = if real {
        registry_adapter_kit::REAL
    } else {
        registry_adapter_kit::REPLAY
    }
    .to_owned();
    if real {
        s.wait = Duration::from_secs(90);
    }
    let r = run(&mut h, &s, &root.path().join("kit"), &out_dir()).await;
    assert_passed(&r);
    assert_eq!(r.version, registry_adapter_guarddog::VERSION);
    // Both malicious samples were judged malicious: the envelope
    // scenario's detail names the verdict each bad sample got.
    let detail = &r.scenarios["envelope"].detail;
    assert!(
        detail.contains("kitpypi: clean published, bad malicious"),
        "{}",
        show(&r)
    );
    assert!(
        detail.contains("kitnpm: clean published, bad malicious"),
        "{}",
        show(&r)
    );
    // Review F38: and the malicious wheel.
    assert!(
        detail.contains("kitwheel: clean published, bad malicious"),
        "{}",
        show(&r)
    );
}

/// The malicious sample's verdict carries malware findings naming
/// GuardDog's rules, and its raw report; the server process ran no
/// package code (the adapter is another process; the server links no
/// adapter but OSV: `xtask check-deps`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_malicious_sample_has_malware_findings() {
    use registry_adapter_kit::client::Client;
    let root = tempfile::tempdir().unwrap();
    let (tool, real) = fixtures::tool_or_replay(
        "guarddog",
        "REGISTRY_TEST_GUARDDOG",
        &root.path().join("tool"),
    );
    let config = format!(
        "{}\n[extensions.repo_types.kitpypi]\nscript = \"{}\"\n[scanners.guarddog]\nrequired = true\nmedia_types = [\"{}\"]\negress = \"none\"\n",
        registry_adapter_kit::TIMINGS,
        root.path().join("kitpypi.star").display(),
        fixtures::PYPI_MEDIA_TYPE
    );
    std::fs::write(root.path().join("kitpypi.star"), FixtureType::pypi().star).unwrap();
    let mut h = ProcessHarness::new(root.path(), spawn_guarddog(&tool));
    use registry_adapter_kit::Harness;
    let ep = h.start(config).await;
    let c = Client::new(&ep.base, &ep.admin_token);
    c.hosted("py", "kitpypi", false).await;
    let token = c.worker_token("scanners", "guarddog").await;
    h.start_adapter(ep.clone(), token).await;
    let (id, _) = c
        .upload(
            "py",
            "kit-evil",
            "1.0",
            fixtures::pypi_sdist("kit-evil", "1.0", true),
        )
        .await;
    let wait = if real {
        Duration::from_secs(90)
    } else {
        registry_adapter_kit::WAIT
    };
    let d = c
        .wait_decision(&id, wait, |d| {
            d["state"] != "scanning" && d["state"] != "staged"
        })
        .await
        .expect("the malicious sample is decided");
    assert_eq!(d["state"], "quarantined", "{d}");
    let v = &d["verdicts"][0];
    assert_eq!(v["verdict"], "malicious", "{d}");
    let findings = v["envelope"]["findings"].as_array().unwrap();
    assert!(findings.iter().all(|f| f["kind"] == "malware"), "{d}");
    assert!(
        findings.iter().any(|f| f["id"]
            .as_str()
            .unwrap()
            .starts_with("guarddog:threat-setup-network-in-install:")),
        "{d}"
    );
    assert_eq!(v["envelope"]["scanner"]["db_version"], "guarddog:3.2.0");
    assert_eq!(
        v["envelope"]["report_blobs"][0]["media_type"],
        registry_adapter_guarddog::REPORT_MEDIA_TYPE,
        "{d}"
    );
    h.stop_adapter().await;
    h.stop().await;
}

/// Crit 1 And: `embedded = true` for GuardDog is refused by the config
/// rules `check` applies (the server links no GuardDog).
#[test]
fn an_embedded_guarddog_is_refused_by_check() {
    let text = "[server]\nlisten = \"127.0.0.1:0\"\n[scanners.guarddog]\nrequired = true\nmedia_types = [\"application/vnd.openseat.pypi.sdist\", \"application/vnd.openseat.npm.tarball\"]\negress = \"none\"\nembedded = true\n";
    let c = registry_server::config::parse(text).expect("the file parses");
    let e = registry_server::app::check_config(&c).unwrap_err();
    assert_eq!(e.code.to_string(), "config.invalid");
    assert_eq!(e.detail.unwrap()["key"], "scanners.guarddog.embedded");
    let ok = text.replace("embedded = true\n", "");
    let c = registry_server::config::parse(&ok).unwrap();
    registry_server::app::check_config(&c).expect("an external guarddog is fine");
}

/// Starts the adapter binary on the replay against an unreachable
/// registry, `GUARDDOG_REPLAY_NO_SANDBOX` making GuardDog's sandbox
/// unavailable when `no_sandbox`, and returns its stderr lines until it
/// exits or prints a line containing `until`.
fn startup_lines(no_sandbox: bool, args: &[&str], until: &str) -> (Option<i32>, Vec<String>) {
    let root = tempfile::tempdir().unwrap();
    let tool = fixtures::replay("guarddog", &root.path().join("tool"));
    let token = root.path().join("t");
    std::fs::write(&token, "osr_x").unwrap();
    let mut c =
        std::process::Command::new(env!("CARGO_BIN_EXE_openseat-registry-adapter-guarddog"));
    c.args(["--registry", "http://127.0.0.1:9", "--token-file"])
        .arg(&token)
        .arg("--guarddog")
        .arg(&tool)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    if no_sandbox {
        c.env("GUARDDOG_REPLAY_NO_SANDBOX", "1");
    }
    let mut child = c.spawn().unwrap();
    let lines = read_until(&mut child, until);
    let status = child.wait().unwrap();
    (status.code(), lines)
}

/// Review F12 (decided 2026-12-04): scans run in GuardDog's sandbox when
/// it works; without it and without a network namespace the adapter does
/// not start unless the operator passes `--allow-unisolated`, and then it
/// says that scans run without egress isolation.
#[test]
fn guarddog_scans_run_isolated_or_the_operator_says_so() {
    let (_, lines) = startup_lines(false, &[], "scans run isolated");
    assert!(
        lines.iter().any(|l| l.contains("isolated: ToolSandbox")),
        "{lines:?}"
    );
    let no_ns = ["--unshare", "/nonexistent/unshare"];
    // Read to the end: the process exits by itself.
    let (code, lines) = startup_lines(true, &no_ns, "\u{0}");
    assert_eq!(code, Some(2), "refused to start: {lines:?}");
    assert!(
        lines.iter().any(|l| l.contains("pass --allow-unisolated")),
        "{lines:?}"
    );
    let mut allowed = no_ns.to_vec();
    allowed.push("--allow-unisolated");
    let (_, lines) = startup_lines(true, &allowed, "without egress isolation");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("runs without egress isolation")),
        "{lines:?}"
    );
}

/// The child's stderr lines until it exits, prints a line containing
/// `until`, or 60 s pass (then it is killed): a test fails, never hangs.
fn read_until(child: &mut std::process::Child, until: &str) -> Vec<String> {
    use std::io::BufRead;
    let err = std::io::BufReader::new(child.stderr.take().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for l in err.lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut lines = Vec::new();
    loop {
        let left = end.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok(l) => {
                let done = l.contains(until);
                lines.push(l);
                if done {
                    break;
                }
            }
            // Exited (stderr closed), or out of time.
            Err(_) => break,
        }
    }
    let _ = child.kill();
    lines
}

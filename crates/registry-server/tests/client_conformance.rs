//! The client conformance harness (R13; spine Pre-ship verification gates;
//! story 1.2 crit 10). Reads every scenario file in
//! `conformance/client/scenarios/`, runs each scenario with each pinned
//! client against a proxy of the file's repository type over a local stub
//! upstream, and records per client and scenario how the hold met the
//! client's timeout and whether a `503` was retried to success. The report
//! is written to `<CARGO_TARGET_TMPDIR>/conformance/client-report.json`.
//!
//! The harness is data-driven: ecosystem epics add scenario files (and pin
//! their clients there) without changing this file. E01's only driver is a
//! scripted HTTP client; a file naming a type or driver this binary lacks
//! is reported as skipped.

#![cfg(feature = "test-fixtures")]

mod common;

use common::upstream::StubUpstream;
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScenarioFile {
    repo_type: String,
    clients: Vec<Client>,
    scenarios: Vec<Scenario>,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Client {
    name: String,
    driver: String,
    version: String,
    timeout: String,
    max_retries: u32,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Scenario {
    name: String,
    hold: String,
    scan_delay: String,
    #[serde(default)]
    client_timeout: Option<String>,
    expect: String,
}

fn dur(text: &str) -> Duration {
    registry_types::time::parse_duration(text)
        .unwrap_or_else(|| panic!("`{text}` is not a duration"))
}

fn conformance_dir(kind: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance")
        .join(kind)
}

/// What one client run saw.
#[derive(Debug)]
struct Run {
    first_status: u16,
    attempts: u32,
    /// `served`, `client_timeout` or `exhausted`.
    outcome: &'static str,
    elapsed: Duration,
}

/// The scripted HTTP client: GET with its timeout; on `503` honour
/// `Retry-After` and try again, up to `max_retries` times.
async fn scripted_http(url: &str, timeout: Duration, max_retries: u32) -> Run {
    let http = reqwest::Client::builder().timeout(timeout).build().unwrap();
    let t0 = Instant::now();
    let mut first_status = 0;
    for attempt in 1..=max_retries + 1 {
        let r = match http.get(url).send().await {
            Ok(r) => r,
            Err(e) if e.is_timeout() => {
                return Run {
                    first_status,
                    attempts: attempt,
                    outcome: "client_timeout",
                    elapsed: t0.elapsed(),
                };
            }
            Err(e) => panic!("{url}: {e}"),
        };
        let status = r.status();
        if attempt == 1 {
            first_status = status.as_u16();
        }
        if status == StatusCode::OK {
            r.bytes().await.unwrap();
            return Run {
                first_status,
                attempts: attempt,
                outcome: "served",
                elapsed: t0.elapsed(),
            };
        }
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{url}");
        let wait: u64 = r
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .expect("a 503 carries Retry-After");
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
    Run {
        first_status,
        attempts: max_retries + 1,
        outcome: "exhausted",
        elapsed: t0.elapsed(),
    }
}

/// The record of one (client, scenario), and whether it met `expect`.
fn record(file: &ScenarioFile, c: &Client, s: &Scenario, run: &Run) -> (Value, bool) {
    let hold = dur(&s.hold);
    let timeout = dur(s.client_timeout.as_deref().unwrap_or(&c.timeout));
    let mut flags = Vec::new();
    let hold_vs_timeout = if timeout < hold {
        flags.push("client_timeout_below_hold");
        "client_timeout_below_hold"
    } else {
        "ok"
    };
    if run.outcome == "client_timeout" {
        flags.push("client_gave_up_while_held");
    }
    let retry_503 = match (run.first_status, run.outcome) {
        (200, "served") => "not_needed",
        (503, "served") => "retried_and_served",
        (_, "exhausted") => "exhausted",
        _ => "not_reached",
    };
    let pass = match s.expect.as_str() {
        "served_within_hold" => run.outcome == "served" && run.attempts == 1,
        "served_after_retry" => {
            run.outcome == "served" && run.first_status == 503 && run.attempts > 1
        }
        "flagged_client_timeout" => {
            flags.contains(&"client_timeout_below_hold") && run.outcome == "client_timeout"
        }
        other => panic!("unknown expectation `{other}` in scenario {}", s.name),
    };
    (
        json!({
            "repo_type": file.repo_type,
            "client": c.name,
            "client_version": c.version,
            "scenario": s.name,
            "hold": s.hold,
            "client_timeout": registry_types::time::format_duration(timeout),
            "hold_vs_timeout": hold_vs_timeout,
            "first_status": run.first_status,
            "attempts": run.attempts,
            "retry_503": retry_503,
            "outcome": run.outcome,
            "elapsed_ms": u64::try_from(run.elapsed.as_millis()).unwrap_or(u64::MAX),
            "flags": flags,
            "expect": s.expect,
            "pass": pass,
        }),
        pass,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn client_conformance_harness() {
    let mut files: Vec<PathBuf> = std::fs::read_dir(conformance_dir("client/scenarios"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no scenario files");
    let types = registry_server::app::type_registry();
    let mut report = Vec::new();
    let mut skipped = Vec::new();
    let mut failed = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        let file: ScenarioFile =
            toml::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        if types.get(&file.repo_type).is_none() {
            skipped.push(json!({ "file": path.display().to_string(), "why": "repository type not in this binary" }));
            continue;
        }
        let up = StubUpstream::start().await;
        let reg = common::start_external(
            common::Backend::Sqlite,
            "[first_fetch]\nretry_after = \"1s\"\n",
        )
        .await;
        let _adapter = reg.spawn_adapter();
        for (i, s) in file.scenarios.iter().enumerate() {
            for (j, c) in file.clients.iter().enumerate() {
                if c.driver != "scripted-http" {
                    skipped.push(
                        json!({ "client": c.name, "scenario": s.name, "why": "driver not in E01" }),
                    );
                    continue;
                }
                let package = format!("h{i}c{j}");
                let delay = u64::try_from(dur(&s.scan_delay).as_millis()).unwrap();
                up.add_stub(&package, "1.0", None, delay);
                let repo = format!("hold-{i}-{j}");
                reg.proxy(&repo, &up.url, json!({ "first_fetch": { "hold": s.hold } }))
                    .await;
                let url = format!(
                    "{}/default/{repo}/files/{package}/1.0/{package}-1.0.tar.gz",
                    reg.base
                );
                let timeout = dur(s.client_timeout.as_deref().unwrap_or(&c.timeout));
                let run = scripted_http(&url, timeout, c.max_retries).await;
                let (rec, pass) = record(&file, c, s, &run);
                eprintln!("client conformance: {rec}");
                if !pass {
                    failed.push(rec.clone());
                }
                report.push(rec);
            }
        }
        reg.stop().await;
        up.stop();
    }
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    let doc = json!({ "results": report, "skipped": skipped });
    std::fs::write(
        out.join("client-report.json"),
        serde_json::to_vec_pretty(&doc).unwrap(),
    )
    .unwrap();
    eprintln!(
        "client conformance report: {}",
        out.join("client-report.json").display()
    );
    assert!(failed.is_empty(), "scenarios not met: {failed:#?}");
    // The high-risk check (ADR-001 follow-up): a client whose timeout is
    // below the hold is flagged.
    assert!(
        report.iter().any(|r| r["flags"]
            .as_array()
            .unwrap()
            .contains(&json!("client_timeout_below_hold"))),
        "no scenario exercised a client timeout below the hold"
    );
}

/// The harness's own rules: the flag follows the timeouts, not the file.
#[test]
fn the_harness_flags_a_timeout_below_the_hold_by_itself() {
    let file = ScenarioFile {
        repo_type: "stub".into(),
        clients: vec![],
        scenarios: vec![],
    };
    let c = Client {
        name: "c".into(),
        driver: "scripted-http".into(),
        version: "1".into(),
        timeout: "1s".into(),
        max_retries: 0,
    };
    let s = Scenario {
        name: "s".into(),
        hold: "30s".into(),
        scan_delay: "0s".into(),
        client_timeout: None,
        expect: "served_within_hold".into(),
    };
    let run = Run {
        first_status: 0,
        attempts: 1,
        outcome: "client_timeout",
        elapsed: Duration::from_secs(1),
    };
    let (rec, pass) = record(&file, &c, &s, &run);
    assert!(
        !pass,
        "a timed-out client never passes a served expectation"
    );
    assert_eq!(rec["hold_vs_timeout"], "client_timeout_below_hold");
    assert_eq!(
        rec["flags"],
        json!(["client_timeout_below_hold", "client_gave_up_while_held"])
    );
}

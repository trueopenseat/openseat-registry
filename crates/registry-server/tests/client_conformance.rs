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
    #[serde(default)]
    scenarios: Vec<Scenario>,
    /// Dated-snapshot scenarios (story 1.3 crit 8), run by
    /// [`snapshot_conformance_harness`].
    #[serde(default)]
    snapshot_scenarios: Vec<SnapshotScenario>,
}

/// A dated-snapshot scenario: files published on the scenario's day
/// (`before`) and after its midnight (`after`), files quarantined after it
/// through the lifecycle service, and what a client must see.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct SnapshotScenario {
    name: String,
    /// `hosted`, `virtual` (over a hosted member) or `proxy`.
    view: String,
    /// The package the checks read.
    package: String,
    /// `name==version`, published (hosted) or held upstream (proxy) on the
    /// day.
    #[serde(default)]
    before: Vec<String>,
    /// `name==version`, published after the day's midnight.
    #[serde(default)]
    after: Vec<String>,
    /// `name==version`, quarantined after the day's midnight.
    #[serde(default)]
    quarantine: Vec<String>,
    /// `dated_index_is_history`, `download_gate_is_live` or
    /// `before_observation_is_an_error`.
    expect: String,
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
        snapshot_scenarios: vec![],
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

/// The day snapshot scenarios run on, and an hour.
const SNAPSHOT_DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;

fn name_version(text: &str) -> (&str, &str) {
    text.split_once("==")
        .unwrap_or_else(|| panic!("`{text}` is not name==version"))
}

/// One check of a snapshot scenario: what was asked, what came back.
fn check(what: String, status: u16, code: Option<&str>, ok: bool) -> Value {
    json!({ "check": what, "status": status, "code": code, "ok": ok })
}

/// The scripted HTTP client's GET (with its timeout), as the harness
/// records it.
async fn scripted_get(
    http: &reqwest::Client,
    base: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (u16, reqwest::header::HeaderMap, Vec<u8>) {
    let mut rb = http.get(format!("{base}{path}"));
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    // A client error (timeout, refused connection) is a failed check
    // with status 0, not a harness panic.
    let r = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            return (
                0,
                reqwest::header::HeaderMap::new(),
                e.to_string().into_bytes(),
            );
        }
    };
    let status = r.status().as_u16();
    let h = r.headers().clone();
    match r.bytes().await {
        Ok(b) => (status, h, b.to_vec()),
        Err(e) => (0, h, e.to_string().into_bytes()),
    }
}

fn listed(body: &[u8], key: &str, field: Option<&str>) -> Vec<String> {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    v[key]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| match field {
                    Some(f) => x[f].as_str().unwrap_or_default().to_owned(),
                    None => x.as_str().unwrap_or_default().to_owned(),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Runs one snapshot scenario with one client on a registry of its own,
/// whose clock starts on the scenario day at 22:00 UTC and crosses
/// midnight; returns its record and whether it met `expect`.
async fn run_snapshot(file: &ScenarioFile, c: &Client, s: &SnapshotScenario) -> (Value, bool) {
    use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date, utc_date};
    let midnight = parse_utc_date(SNAPSHOT_DAY).unwrap();
    let clock = std::sync::Arc::new(OffsetClock::at(midnight + 22 * HOUR));
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text(common::Backend::Sqlite, dir.path()).await;
    let reg = common::start_text_clocked(
        common::Backend::Sqlite,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    let up = StubUpstream::start().await;
    let repo = match s.view.as_str() {
        "hosted" => "h",
        "virtual" => "v",
        "proxy" => "px",
        other => panic!("unknown view `{other}` in scenario {}", s.name),
    };
    assert!(
        s.view != "proxy" || (s.after.is_empty() && s.quarantine.is_empty()),
        "snapshot scenario {}: a proxy view takes only `before` (held upstream); \
         `after` and `quarantine` publish to the hosted repository",
        s.name
    );
    if s.view == "proxy" {
        for f in &s.before {
            let (n, v) = name_version(f);
            up.add_stub(n, v, None, 0);
        }
        reg.proxy("px", &up.url, json!({})).await;
        // The first read on the day is the proxy's first observation.
        reg.get(&format!("/default/px/simple/{}/", s.package)).await;
    } else {
        reg.repo("h").await;
        if s.view == "virtual" {
            reg.create_virtual("v", &["h"], json!({})).await;
        }
        for f in &s.before {
            let (n, v) = name_version(f);
            reg.publish("h", n, v).await;
        }
    }
    clock.set(midnight + DAY_MS + HOUR);
    for f in &s.after {
        let (n, v) = name_version(f);
        reg.publish("h", n, v).await;
    }
    for f in &s.quarantine {
        let (n, v) = name_version(f);
        let d = reg.wait_file_state("h", n, v, "published").await;
        let r = reg
            .transition(d["id"].as_str().unwrap(), "quarantine")
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    }
    reg.wait_closed(SNAPSHOT_DAY).await;

    let timeout = dur(&c.timeout);
    let http = reqwest::Client::builder().timeout(timeout).build().unwrap();
    let get = |path: String| {
        let http = http.clone();
        let base = reg.base.clone();
        async move { scripted_get(&http, &base, &path, &[]).await }
    };
    let code = |h: &reqwest::header::HeaderMap| {
        h.get("x-openseat-error")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let dated = format!("/default/{repo}@{SNAPSHOT_DAY}");
    let (upstream_docs, upstream_files) = (up.doc_hits(), up.file_hits());
    let mut checks = Vec::new();
    match s.expect.as_str() {
        "dated_index_is_history" => {
            // Compared as sets: the scenario lists versions in any order.
            let mut want: Vec<String> = s
                .before
                .iter()
                .map(|f| name_version(f))
                .filter(|(n, _)| *n == s.package)
                .map(|(_, v)| v.to_owned())
                .collect();
            want.sort();
            let path = format!("{dated}/simple/{}/", s.package);
            let (st, h, body) = get(path.clone()).await;
            let mut got = listed(&body, "files", Some("version"));
            got.sort();
            checks.push(check(
                format!("GET {path} lists {want:?}"),
                st,
                code(&h).as_deref(),
                st == 200 && got == want,
            ));
            let mut names: Vec<String> = s
                .before
                .iter()
                .map(|f| name_version(f).0.to_owned())
                .collect();
            names.sort();
            names.dedup();
            let (st, h, root) = get(format!("{dated}/simple/")).await;
            let mut got = listed(&root, "packages", None);
            got.sort();
            checks.push(check(
                format!("GET {dated}/simple/ lists {names:?}"),
                st,
                code(&h).as_deref(),
                st == 200 && got == names,
            ));
            let tag = h
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let (st, h2, again) = get(format!("{dated}/simple/")).await;
            let same =
                again == root && h2.get("etag").and_then(|v| v.to_str().ok()) == Some(tag.as_str());
            checks.push(check(
                "a repeat gets the same content-addressed doc".into(),
                st,
                None,
                same,
            ));
            let (st, _, _) = scripted_get(
                &http,
                &reg.base,
                &format!("{dated}/simple/"),
                &[("if-none-match", &tag)],
            )
            .await;
            checks.push(check(
                "If-None-Match answers 304".into(),
                st,
                None,
                st == 304,
            ));
        }
        "download_gate_is_live" => {
            for f in &s.quarantine {
                let (n, v) = name_version(f);
                let (st, h, body) = get(format!("{dated}/simple/{n}/")).await;
                let got = listed(&body, "files", Some("version"));
                checks.push(check(
                    format!("{n} {v} listed at {SNAPSHOT_DAY}"),
                    st,
                    code(&h).as_deref(),
                    got.iter().any(|x| x == v),
                ));
                let mut paths = vec![
                    format!("/default/{repo}/files/{n}/{v}/{n}-{v}.tar.gz"),
                    format!("{dated}/files/{n}/{v}/{n}-{v}.tar.gz"),
                ];
                if repo != "h" {
                    paths.push(format!("/default/h/files/{n}/{v}/{n}-{v}.tar.gz"));
                    paths.push(format!(
                        "/default/h@{SNAPSHOT_DAY}/files/{n}/{v}/{n}-{v}.tar.gz"
                    ));
                }
                for p in paths {
                    let (st, h, body) = get(p.clone()).await;
                    let shaped: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let ok = st == 403
                        && code(&h).as_deref() == Some("artifact.quarantined")
                        && shaped["code"] == "artifact.quarantined";
                    checks.push(check(
                        format!("GET {p} refused"),
                        st,
                        code(&h).as_deref(),
                        ok,
                    ));
                }
            }
        }
        "before_observation_is_an_error" => {
            let day_before = utc_date(midnight - DAY_MS);
            for p in [
                format!("/default/{repo}@{day_before}/simple/{}/", s.package),
                format!("/default/{repo}@{day_before}/simple/"),
            ] {
                let (st, h, _) = get(p.clone()).await;
                let ok = st == 404 && code(&h).as_deref() == Some("snapshot.before_observation");
                checks.push(check(format!("GET {p}"), st, code(&h).as_deref(), ok));
            }
            let quiet = (up.doc_hits(), up.file_hits()) == (upstream_docs, upstream_files);
            checks.push(check("no upstream contacted".into(), 0, None, quiet));
        }
        other => panic!(
            "unknown expectation `{other}` in snapshot scenario {}",
            s.name
        ),
    }
    reg.stop().await;
    up.stop();
    let pass = !checks.is_empty() && checks.iter().all(|c| c["ok"] == true);
    (
        json!({
            "repo_type": file.repo_type,
            "client": c.name,
            "client_version": c.version,
            "scenario": s.name,
            "view": s.view,
            "expect": s.expect,
            "day": SNAPSHOT_DAY,
            "checks": checks,
            "pass": pass,
        }),
        pass,
    )
}

/// Story 1.3 crit 8 (R13): the dated-snapshot scenarios of every scenario
/// file run with each pinned client; ecosystem epics (E05, E07–E09) add
/// theirs as data. The report goes to `snapshot-report.json` beside the
/// hold report.
#[tokio::test(flavor = "multi_thread")]
async fn snapshot_conformance_harness() {
    let mut files: Vec<PathBuf> = std::fs::read_dir(conformance_dir("client/scenarios"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    files.sort();
    let types = registry_server::app::type_registry();
    let (mut report, mut skipped, mut failed) = (Vec::new(), Vec::new(), Vec::new());
    let mut expectations = std::collections::BTreeSet::new();
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        let file: ScenarioFile =
            toml::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        if types.get(&file.repo_type).is_none() {
            skipped.push(json!({ "file": path.display().to_string(), "why": "repository type not in this binary" }));
            continue;
        }
        for s in &file.snapshot_scenarios {
            for c in &file.clients {
                if c.driver != "scripted-http" {
                    skipped.push(
                        json!({ "client": c.name, "scenario": s.name, "why": "driver not in E01" }),
                    );
                    continue;
                }
                let (rec, pass) = run_snapshot(&file, c, s).await;
                eprintln!("snapshot conformance: {rec}");
                if pass {
                    expectations.insert(s.expect.clone());
                } else {
                    failed.push(rec.clone());
                }
                report.push(rec);
            }
        }
    }
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("snapshot-report.json"),
        serde_json::to_vec_pretty(&json!({ "results": report, "skipped": skipped })).unwrap(),
    )
    .unwrap();
    assert!(failed.is_empty(), "snapshot scenarios not met: {failed:#?}");
    // Story 1.3 criteria 5–7 each run as a stub-type scenario.
    for e in [
        "dated_index_is_history",
        "download_gate_is_live",
        "before_observation_is_an_error",
    ] {
        assert!(expectations.contains(e), "no passing `{e}` scenario");
    }
}

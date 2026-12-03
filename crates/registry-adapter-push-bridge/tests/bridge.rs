//! Story 3.4 crit 4 (E03 R3, R11; AD-70): an HTTP-only scanner that
//! exposes only `POST /scan` and a report poll joins through
//! `openseat-registry-adapter-push-bridge`. The bridge leases the job,
//! submits the signed blob URL, polls, and posts the translated envelope
//! under the job's fencing number; the conformance kit passes against the
//! bridged scanner (timeout and outage scenarios included). Also: a
//! scanner that is down or never ready fails the attempt and, at the end,
//! fails closed; Harbor 1.1 reports are translated; and the bridge
//! authenticates per adapter (a token without `scanner/<name>` never
//! leases that adapter's jobs).

#[path = "../../../conformance/adapter/harness/in_process.rs"]
mod harness;

use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use harness::{ProcessHarness, assert_passed, out_dir};
use registry_adapter_kit::client::Client;
use registry_adapter_kit::fixtures::{self, STUB_MEDIA_TYPE};
use registry_adapter_kit::{Harness, Subject, TIMINGS, WAIT, run};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How the fixture scanner behaves; changed while it runs.
#[derive(Clone, Debug)]
struct Behaviour {
    /// Answer every call with this status (an outage).
    fail: Option<u16>,
    /// Never have a report ready.
    never_ready: bool,
    /// Polls answered 302 before a report is ready.
    polls_before_ready: u32,
    harbor: bool,
    /// `POST /scan` answers 422 for every type (it lists the stub type).
    reject_422: bool,
    /// `POST /scan` answers 503 (Retry-After 1) this many times first.
    busy_posts: u32,
    /// The data epoch `/metadata` names.
    db: String,
}

#[derive(Default)]
struct ScanState {
    polls: u32,
    /// The digest the scan was asked for.
    digest: String,
    /// `Ok((name, version, stub verdict))`, or why the bytes were unread.
    result: Option<Result<(String, String, String), String>>,
}

#[derive(Default)]
struct Fixture {
    behaviour: Mutex<Option<Behaviour>>,
    scans: Mutex<HashMap<String, ScanState>>,
    /// Every `POST /scan` body.
    submitted: Mutex<Vec<Value>>,
    /// Every `POST /scan` call, busy ones included.
    posts: Mutex<u32>,
}

type Shared = Arc<Fixture>;

fn behaviour(f: &Fixture) -> Behaviour {
    f.behaviour.lock().unwrap().clone().unwrap()
}

/// Reads a stub archive by its signed URL: `(name, version, verdict)`.
async fn read_stub(url: &str, digest: &str) -> Result<(String, String, String), String> {
    use std::io::Read;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let r = http.get(url).send().await.map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("the blob URL answered {}", r.status()));
    }
    let bytes = r.bytes().await.map_err(|e| e.to_string())?;
    let mut f = tempfile::tempfile().unwrap();
    std::io::Write::write_all(&mut f, &bytes).unwrap();
    let got = registry_worker_kit::scan_worker::file_digest(&mut f).unwrap();
    if got != digest {
        return Err(format!("the bytes are {got}, not {digest}"));
    }
    let mut a = tar::Archive::new(flate2::read::GzDecoder::new(&bytes[..]));
    for e in a.entries().map_err(|e| e.to_string())? {
        let mut e = e.map_err(|e| e.to_string())?;
        if e.path().map_err(|e| e.to_string())?.to_str() == Some("STUB.toml") {
            let mut text = String::new();
            e.read_to_string(&mut text).map_err(|e| e.to_string())?;
            let field = |k: &str| {
                text.lines()
                    .find_map(|l| l.strip_prefix(&format!("{k} = \"")))
                    .map(|v| v.trim_end_matches('"').to_owned())
                    .unwrap_or_default()
            };
            return Ok((field("name"), field("version"), field("verdict")));
        }
    }
    Err("no STUB.toml".to_owned())
}

async fn metadata(State(f): State<Shared>) -> Response {
    if let Some(s) = behaviour(&f).fail {
        return StatusCode::from_u16(s).unwrap().into_response();
    }
    axum::Json(json!({
        "scanner": { "name": "fixture-scanner", "vendor": "openseat-test", "version": "1.4.0" },
        "capabilities": [{
            "consumes_mime_types": [STUB_MEDIA_TYPE],
            "produces_mime_types": [registry_adapter_push_bridge::NATIVE, registry_adapter_push_bridge::HARBOR_1_1],
        }],
        "properties": { registry_adapter_push_bridge::HARBOR_DB_PROPERTY: behaviour(&f).db },
    }))
    .into_response()
}

async fn submit(State(f): State<Shared>, axum::Json(body): axum::Json<Value>) -> Response {
    let b = behaviour(&f);
    if let Some(s) = b.fail {
        return StatusCode::from_u16(s).unwrap().into_response();
    }
    let n = {
        let mut posts = f.posts.lock().unwrap();
        *posts += 1;
        *posts
    };
    if n <= b.busy_posts {
        return (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "1")]).into_response();
    }
    f.submitted.lock().unwrap().push(body.clone());
    if b.reject_422 || body["artifact"]["mime_type"] != STUB_MEDIA_TYPE {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    let id = format!("scan-{}", f.submitted.lock().unwrap().len());
    f.scans.lock().unwrap().insert(
        id.clone(),
        ScanState {
            digest: body["artifact"]["digest"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            ..ScanState::default()
        },
    );
    let (url, digest) = (
        body["artifact"]["url"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        body["artifact"]["digest"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    );
    let (f2, id2) = (f.clone(), id.clone());
    tokio::spawn(async move {
        let r = read_stub(&url, &digest).await;
        if let Some(s) = f2.scans.lock().unwrap().get_mut(&id2) {
            s.result = Some(r);
        }
    });
    (StatusCode::ACCEPTED, axum::Json(json!({ "id": id }))).into_response()
}

async fn report(
    State(f): State<Shared>,
    UrlPath(id): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    let b = behaviour(&f);
    if let Some(s) = b.fail {
        return StatusCode::from_u16(s).unwrap().into_response();
    }
    let mut scans = f.scans.lock().unwrap();
    let Some(s) = scans.get_mut(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    s.polls += 1;
    let ready = !b.never_ready && s.polls > b.polls_before_ready;
    let digest = s.digest.clone();
    let Some(result) = s.result.clone().filter(|_| ready) else {
        return StatusCode::FOUND.into_response();
    };
    let (name, version, verdict) = match result {
        Ok(r) => r,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };
    let accept = headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if b.harbor {
        assert_eq!(accept, registry_adapter_push_bridge::HARBOR_1_1);
        let vulns = if verdict == "clean" {
            json!([])
        } else {
            json!([{ "id": "CVE-2026-0042", "package": name, "version": version, "fix_version": "9.9",
                     "severity": "High", "description": "a fixture vulnerability",
                     "links": ["https://cve.example/CVE-2026-0042"] }])
        };
        return axum::Json(json!({
            "generated_at": "2026-12-03T00:00:00Z",
            "scanner": { "name": "fixture-scanner", "vendor": "openseat-test", "version": "1.4.0" },
            "severity": if verdict == "clean" { "None" } else { "High" },
            "vulnerabilities": vulns,
        }))
        .into_response();
    }
    assert_eq!(accept, registry_adapter_push_bridge::NATIVE);
    let findings = match verdict.as_str() {
        "malicious" => {
            json!([{ "id": "FIXTURE-MAL-1", "kind": "malware", "severity": "critical", "message": "a fixture malware sample" }])
        }
        "findings" => {
            json!([{ "id": "CVE-2026-0042", "kind": "vuln", "severity": "high", "message": "a fixture vulnerability" }])
        }
        _ => json!([]),
    };
    let verdict = if verdict == "malicious" || verdict == "findings" {
        verdict
    } else {
        "clean".to_owned()
    };
    axum::Json(json!({
        "schema": "openseat.scan-result/v1",
        "job_id": "00000000-0000-0000-0000-000000000000",
        "subject": { "digest": digest },
        "scanner": { "name": "fixture-scanner", "version": "1.4.0", "db_version": "2026-12-01T06:00:00Z" },
        "status": "completed", "verdict": verdict, "findings": findings,
    }))
    .into_response()
}

/// Starts the fixture Harbor-style scanner; returns its API base.
async fn start_scanner(b: Behaviour) -> (Shared, String) {
    let f: Shared = Arc::new(Fixture::default());
    *f.behaviour.lock().unwrap() = Some(b);
    let app = axum::Router::new()
        .route("/api/v1/metadata", get(metadata))
        .route("/api/v1/scan", post(submit))
        .route("/api/v1/scan/{id}/report", get(report))
        .with_state(f.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (f, format!("http://{addr}/api/v1"))
}

fn native() -> Behaviour {
    Behaviour {
        fail: None,
        never_ready: false,
        polls_before_ready: 2,
        harbor: false,
        reject_422: false,
        busy_posts: 0,
        db: "2026-12-01T06:00:00Z".to_owned(),
    }
}

/// One `[[bridged]]` entry: `(adapter, scanner base, own token file)`.
type Entry = (String, String, Option<String>);

/// Spawns the bridge for `entries`, with the kit's token as the top-level
/// one.
fn spawn_bridge(entries: Vec<Entry>, harbor: bool) -> harness::Spawn {
    spawn_bridge_with(entries, harbor, "")
}

/// [`spawn_bridge`] with `extra` top-level TOML (`metadata_refresh`).
fn spawn_bridge_with(entries: Vec<Entry>, harbor: bool, extra: &'static str) -> harness::Spawn {
    Box::new(move |base, token_file, work| {
        let media = if harbor {
            registry_adapter_push_bridge::HARBOR_1_1
        } else {
            registry_adapter_push_bridge::NATIVE
        };
        let mut toml = format!(
            "registry_url = \"{base}\"\ntoken_file = \"{}\"\nworker = \"test-bridge\"\n{extra}",
            token_file.display()
        );
        for (adapter, scanner, token) in &entries {
            toml.push_str(&format!(
                "[[bridged]]\nadapter = \"{adapter}\"\nscanner_base = \"{scanner}\"\nreport_media_type = \"{media}\"\npoll_interval = \"100ms\"\n"
            ));
            if let Some(t) = token {
                toml.push_str(&format!("token_file = \"{t}\"\n"));
            }
        }
        let path = work.join("bridge.toml");
        std::fs::write(&path, toml).unwrap();
        std::process::Command::new(env!("CARGO_BIN_EXE_openseat-registry-adapter-push-bridge"))
            .arg("--config")
            .arg(&path)
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("the bridge starts")
    })
}

const ADAPTER: &str = "harbor-fixture";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bridged_scanner_passes_the_kit() {
    let root = tempfile::tempdir().unwrap();
    let (scanner, base) = start_scanner(native()).await;
    let mut h = ProcessHarness::new(
        root.path(),
        spawn_bridge(vec![(ADAPTER.to_owned(), base, None)], false),
    );
    let mut s = Subject::new("push-bridge-harbor-fixture", ADAPTER, "content", false);
    s.registration = "egress_hosts = [\"scanner.test\"]\n".to_owned();
    let r = run(&mut h, &s, &root.path().join("kit"), &out_dir()).await;
    assert_passed(&r);
    // The scanner got signed blob URLs (never bytes) with the digest, and
    // the job id to dedupe on.
    let submitted = scanner.submitted.lock().unwrap().clone();
    assert!(!submitted.is_empty());
    for b in &submitted {
        let url = b["artifact"]["url"].as_str().unwrap();
        assert!(url.contains("/-/blobs/sha256/") && url.contains('?'), "{b}");
        assert!(
            b["artifact"]["digest"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
        assert!(
            b["request_id"].as_str().is_some_and(|i| i.len() == 36),
            "{b}"
        );
    }
}

/// A registry with the bridged adapters registered required for the stub
/// type, egress content; the bridge over them.
async fn setup(
    root: &Path,
    adapters: &[&str],
    timeout: &str,
    spawn: harness::Spawn,
) -> (ProcessHarness, Client) {
    let mut config = TIMINGS.to_owned();
    for a in adapters {
        config.push_str(&format!(
            "[scanners.{a}]\nrequired = true\nmedia_types = [\"{STUB_MEDIA_TYPE}\"]\negress = \"content\"\negress_hosts = [\"scanner.test\"]\ntimeout = \"{timeout}\"\n"
        ));
    }
    let mut h = ProcessHarness::new(root, spawn);
    let ep = h.start(config).await;
    let c = Client::new(&ep.base, &ep.admin_token);
    c.hosted("pub", "stub", false).await;
    (h, c)
}

async fn last_error(c: &Client, digest: &str, adapter: &str, code: &str) -> Value {
    let end = tokio::time::Instant::now() + WAIT * 2;
    loop {
        let job = c
            .scans_of(digest, adapter)
            .await
            .first()
            .cloned()
            .unwrap_or_default();
        if job["last_error"].to_string().contains(code) || tokio::time::Instant::now() >= end {
            return job;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A scanner that answers 5xx: each attempt fails `jobs.scanner_error`,
/// and once the attempts run out the file is quarantined
/// `lifecycle.scanner_unavailable` (INV-6), never published. (An
/// unreachable scanner is the same failure: the lib's unit tests.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scanner_outage_fails_closed() {
    let root = tempfile::tempdir().unwrap();
    let (scanner, base) = start_scanner(native()).await;
    let (mut h, c) = setup(
        root.path(),
        &[ADAPTER],
        "60s",
        spawn_bridge(vec![(ADAPTER.to_owned(), base, None)], false),
    )
    .await;
    let token = c.worker_token("scanners", ADAPTER).await;
    h.start_adapter(
        registry_adapter_kit::Endpoint {
            base: c.base.clone(),
            admin_token: c.token.clone(),
        },
        token.clone(),
    )
    .await;
    // Up first, so the bridge reads /metadata and announces; then down.
    let (ok, _) = c
        .upload(
            "pub",
            "up",
            "1.0",
            fixtures::stub_archive("up", "1.0", "clean"),
        )
        .await;
    c.wait_state(&ok, "published", WAIT)
        .await
        .expect("published while up");
    scanner.behaviour.lock().unwrap().as_mut().unwrap().fail = Some(500);
    let (id, digest) = c
        .upload(
            "pub",
            "down",
            "1.0",
            fixtures::stub_archive("down", "1.0", "clean"),
        )
        .await;
    let job = last_error(&c, &digest, ADAPTER, "jobs.scanner_error").await;
    assert!(
        job["last_error"].to_string().contains("jobs.scanner_error"),
        "{job}"
    );
    let d = c
        .wait_state(&id, "quarantined", WAIT * 2)
        .await
        .expect("fails closed");
    assert_eq!(d["reason"], "lifecycle.scanner_unavailable", "{d}");
    assert!(d["verdicts"].as_array().unwrap().is_empty(), "{d}");

    h.stop_adapter().await;
    h.stop().await;
}

/// A scanner whose report is never ready: the bridge stops polling before
/// the job's timeout and fails the attempt (`push_bridge.poll_timeout`);
/// when the scanner answers again the retry publishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn polling_stops_before_the_timeout() {
    let root = tempfile::tempdir().unwrap();
    let (scanner, base) = start_scanner(Behaviour {
        never_ready: true,
        ..native()
    })
    .await;
    let (mut h, c) = setup(
        root.path(),
        &[ADAPTER],
        "6s",
        spawn_bridge(vec![(ADAPTER.to_owned(), base, None)], false),
    )
    .await;
    let token = c.worker_token("scanners", ADAPTER).await;
    h.start_adapter(
        registry_adapter_kit::Endpoint {
            base: c.base.clone(),
            admin_token: c.token.clone(),
        },
        token,
    )
    .await;
    let (id, digest) = c
        .upload(
            "pub",
            "slow",
            "1.0",
            fixtures::stub_archive("slow", "1.0", "clean"),
        )
        .await;
    let job = last_error(&c, &digest, ADAPTER, "push_bridge.poll_timeout").await;
    assert!(
        job["last_error"]
            .to_string()
            .contains("push_bridge.poll_timeout"),
        "{job}"
    );
    assert_eq!(c.decision(&id).await["state"], "scanning");
    scanner
        .behaviour
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .never_ready = false;
    let d = c
        .wait_state(&id, "published", WAIT * 2)
        .await
        .expect("the retry publishes");
    assert_eq!(d["verdicts"].as_array().unwrap().len(), 1, "{d}");
    h.stop_adapter().await;
    h.stop().await;
}

/// A Harbor 1.1 report is translated: a `vuln` finding at
/// `package@version` with its fix and link; the raw report is kept; the
/// CVE flags the published file (it does not quarantine it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn harbor_reports_are_translated() {
    let root = tempfile::tempdir().unwrap();
    let (_scanner, base) = start_scanner(Behaviour {
        harbor: true,
        ..native()
    })
    .await;
    let (mut h, c) = setup(
        root.path(),
        &[ADAPTER],
        "60s",
        spawn_bridge(vec![(ADAPTER.to_owned(), base, None)], true),
    )
    .await;
    let token = c.worker_token("scanners", ADAPTER).await;
    h.start_adapter(
        registry_adapter_kit::Endpoint {
            base: c.base.clone(),
            admin_token: c.token.clone(),
        },
        token,
    )
    .await;
    let (id, _) = c
        .upload(
            "pub",
            "cvepkg",
            "1.0",
            fixtures::stub_archive("cvepkg", "1.0", "findings"),
        )
        .await;
    let d = c
        .wait_state(&id, "published", WAIT)
        .await
        .expect("a CVE publishes");
    let v = &d["verdicts"][0];
    assert_eq!(v["verdict"], "findings", "{d}");
    let f = &v["envelope"]["findings"][0];
    assert_eq!(f["id"], "CVE-2026-0042");
    assert_eq!(f["kind"], "vuln");
    assert_eq!(f["location"], "cvepkg@1.0");
    assert_eq!(f["fixed_in"], json!(["9.9"]));
    assert_eq!(v["envelope"]["scanner"]["name"], ADAPTER);
    assert_eq!(
        v["envelope"]["scanner"]["db_version"],
        "2026-12-01T06:00:00Z"
    );
    assert_eq!(
        v["envelope"]["report_blobs"][0]["media_type"],
        registry_adapter_push_bridge::HARBOR_1_1
    );
    assert_eq!(d["flagged"], true, "{d}");
    h.stop_adapter().await;
    h.stop().await;
}

/// The bridge authenticates per adapter (story 3.3's per-adapter grants):
/// with a token granted `scanner/bridged-a` only, it answers `bridged-a`
/// and never leases (nor announces for) `bridged-b`; given `bridged-b`'s
/// own token in its `[[bridged]]` entry, it answers that one too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bridge_authenticates_per_adapter() {
    let root = tempfile::tempdir().unwrap();
    let (_scanner, base) = start_scanner(native()).await;
    let b_token_file = root.path().join("b.token");
    let entries = vec![
        ("bridged-a".to_owned(), base.clone(), None),
        ("bridged-b".to_owned(), base.clone(), None),
    ];
    let (mut h, c) = setup(
        root.path(),
        &["bridged-a", "bridged-b"],
        "60s",
        spawn_bridge(entries, false),
    )
    .await;
    let a_token = c.worker_token("scanners", "bridged-a").await;
    h.start_adapter(
        registry_adapter_kit::Endpoint {
            base: c.base.clone(),
            admin_token: c.token.clone(),
        },
        a_token.clone(),
    )
    .await;
    let (id, digest) = c
        .upload(
            "pub",
            "both",
            "1.0",
            fixtures::stub_archive("both", "1.0", "clean"),
        )
        .await;
    let d = c
        .wait_decision(&id, WAIT, |d| {
            d["verdicts"].as_array().is_some_and(|v| !v.is_empty())
        })
        .await
        .expect("bridged-a answers");
    assert_eq!(d["verdicts"][0]["adapter"], "bridged-a", "{d}");
    assert_eq!(
        d["state"], "scanning",
        "bridged-b's verdict is still missing"
    );
    let b_jobs = c.scans_of(&digest, "bridged-b").await;
    assert_eq!(b_jobs[0]["attempts"], 0, "never leased: {b_jobs:?}");
    let scanners = c.get("/api/v1/scanners").await.body;
    let b_state = scanners["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "bridged-b")
        .map(|i| i["state"].clone())
        .unwrap_or_default();
    assert!(
        b_state.is_null(),
        "no announcement without the grant: {b_state}"
    );

    // bridged-b's own token in its entry.
    h.stop_adapter().await;
    let b_token = c.worker_token("scanners", "bridged-b").await;
    std::fs::write(&b_token_file, b_token).unwrap();
    let entries = vec![
        ("bridged-a".to_owned(), base.clone(), None),
        (
            "bridged-b".to_owned(),
            base,
            Some(b_token_file.display().to_string()),
        ),
    ];
    let mut h2 = ProcessHarness::new(&root.path().join("second"), spawn_bridge(entries, false));
    h2.start_adapter(
        registry_adapter_kit::Endpoint {
            base: c.base.clone(),
            admin_token: c.token.clone(),
        },
        a_token,
    )
    .await;
    let d = c
        .wait_state(&id, "published", WAIT)
        .await
        .expect("both answered");
    assert_eq!(d["verdicts"].as_array().unwrap().len(), 2, "{d}");
    h2.stop_adapter().await;
    h.stop().await;
}

/// Starts the bridge over [`ADAPTER`] at `scanner` on a registry where
/// it is required with `timeout`.
async fn bridged(
    root: &Path,
    scanner: String,
    timeout: &str,
    extra: &'static str,
) -> (ProcessHarness, Client) {
    let (mut h, c) = setup(
        root,
        &[ADAPTER],
        timeout,
        spawn_bridge_with(vec![(ADAPTER.to_owned(), scanner, None)], false, extra),
    )
    .await;
    let token = c.worker_token("scanners", ADAPTER).await;
    h.start_adapter(
        registry_adapter_kit::Endpoint {
            base: c.base.clone(),
            admin_token: c.token.clone(),
        },
        token,
    )
    .await;
    (h, c)
}

/// Review G7: a scanner that lists the type but answers `POST /scan` 422
/// gives `unsupported` on the first attempt, never a retry; the required
/// adapter's decision fails closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_422_is_unsupported_not_retried() {
    let root = tempfile::tempdir().unwrap();
    let (_scanner, base) = start_scanner(Behaviour {
        reject_422: true,
        ..native()
    })
    .await;
    let (mut h, c) = bridged(root.path(), base, "60s", "").await;
    let (id, digest) = c
        .upload(
            "pub",
            "u",
            "1.0",
            fixtures::stub_archive("u", "1.0", "clean"),
        )
        .await;
    let job = wait_done(&c, &digest).await;
    assert_eq!(job["state"], "done", "{job}");
    assert_eq!(job["attempts"], 1, "{job}");
    assert_eq!(job["result"]["status"], "unsupported", "{job}");
    let d = c.decision(&id).await;
    assert_ne!(d["state"], "published", "{d}");
    h.stop_adapter().await;
    h.stop().await;
}

/// The bridged adapter's scan job of `digest` once done (or the last seen).
async fn wait_done(c: &Client, digest: &str) -> Value {
    let end = tokio::time::Instant::now() + WAIT;
    loop {
        let job = c
            .scans_of(digest, ADAPTER)
            .await
            .first()
            .cloned()
            .unwrap_or_default();
        if job["state"] == "done" || tokio::time::Instant::now() >= end {
            return job;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Review G8: a busy scanner (503, Retry-After) is asked again within the
/// job's timeout: the file publishes on its first attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_scanner_is_asked_again() {
    let root = tempfile::tempdir().unwrap();
    let (scanner, base) = start_scanner(Behaviour {
        busy_posts: 2,
        ..native()
    })
    .await;
    let (mut h, c) = bridged(root.path(), base, "60s", "").await;
    let (id, digest) = c
        .upload(
            "pub",
            "b",
            "1.0",
            fixtures::stub_archive("b", "1.0", "clean"),
        )
        .await;
    c.wait_state(&id, "published", WAIT)
        .await
        .expect("published after the scanner was busy");
    assert_eq!(*scanner.posts.lock().unwrap(), 3);
    let job = wait_done(&c, &digest).await;
    assert_eq!(job["attempts"], 1, "{job}");
    h.stop_adapter().await;
    h.stop().await;
}

/// Whether a scanner item lists a rescan run at the new epoch.
fn new_run(item: &Value) -> bool {
    item["rescan_runs"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|r| r["db_epoch"] == "2026-12-02T06:00:00Z")
}

/// Review G9: a new data epoch in the scanner's `/metadata` restarts the
/// adapter's worker, which announces it: the registry knows the epoch and
/// starts a rescan run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_scanner_epoch_is_announced() {
    let root = tempfile::tempdir().unwrap();
    let (scanner, base) = start_scanner(native()).await;
    let (mut h, c) = bridged(root.path(), base, "60s", "metadata_refresh = \"1s\"\n").await;
    let (id, _) = c
        .upload(
            "pub",
            "e",
            "1.0",
            fixtures::stub_archive("e", "1.0", "clean"),
        )
        .await;
    c.wait_state(&id, "published", WAIT)
        .await
        .expect("published");
    scanner.behaviour.lock().unwrap().as_mut().unwrap().db = "2026-12-02T06:00:00Z".to_owned();
    let end = tokio::time::Instant::now() + WAIT;
    let item = loop {
        let items = c.get("/api/v1/scanners").await.body;
        let item = items["items"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|i| i["name"] == ADAPTER)
            .cloned()
            .unwrap_or_default();
        if item["state"]["db_epoch"] == "2026-12-02T06:00:00Z" && new_run(&item)
            || tokio::time::Instant::now() >= end
        {
            break item;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(item["state"]["db_epoch"], "2026-12-02T06:00:00Z", "{item}");
    assert!(new_run(&item), "a rescan run at the new epoch: {item}");
    h.stop_adapter().await;
    h.stop().await;
}

/// Review G10: while the scanner's `/metadata` fails from the start the
/// bridge leases nothing: the job waits without spending attempts and the
/// decision stays scanning; once the scanner answers, the file publishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scanner_down_at_start_holds_the_jobs() {
    let root = tempfile::tempdir().unwrap();
    let (scanner, base) = start_scanner(Behaviour {
        fail: Some(500),
        ..native()
    })
    .await;
    let (mut h, c) = bridged(root.path(), base, "60s", "").await;
    let (id, digest) = c
        .upload(
            "pub",
            "d",
            "1.0",
            fixtures::stub_archive("d", "1.0", "clean"),
        )
        .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let job = c.scans_of(&digest, ADAPTER).await[0].clone();
    assert_eq!(job["attempts"], 0, "{job}");
    assert_eq!(c.decision(&id).await["state"], "scanning");
    scanner.behaviour.lock().unwrap().as_mut().unwrap().fail = None;
    c.wait_state(&id, "published", WAIT)
        .await
        .expect("published once the scanner answers");
    h.stop_adapter().await;
    h.stop().await;
}

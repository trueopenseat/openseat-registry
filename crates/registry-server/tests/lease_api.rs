//! Story 1.2 criteria 6 and 7: the job lease API (`/api/v1/jobs/*`) is
//! fenced and at-least-once, and workers read through signed, expiring,
//! digest-bound URLs; on SQLite and Postgres (`REGISTRY_TEST_POSTGRES_URL`).

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Reg, backends, sha256_hex, start_external};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const TIMINGS: &str = r#"
[jobs]
poll_interval = "50ms"
lease_ttl = "600ms"
backoff_base = "50ms"
backoff_max = "100ms"
[scheduler]
renew_every = "100ms"
lease_ttl = "2s"
tick = "200ms"
"#;

fn lease_body(worker: &str, wait: &str) -> Value {
    json!({ "kinds": ["scan"], "capabilities": ["adapter:stub"], "max": 1, "wait": wait, "worker": worker })
}

async fn lease(reg: &Reg, worker: &str, wait: &str) -> Vec<Value> {
    let r = reg
        .post("/api/v1/jobs/lease", lease_body(worker, wait))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    r.json()["jobs"].as_array().cloned().unwrap()
}

/// A v1 result envelope (result-envelope.schema.json) for a leased job.
fn envelope(job: &Value, status: &str, verdict: &str) -> Value {
    json!({
        "schema": "openseat.scan-result/v1",
        "job_id": job["id"],
        "subject": { "digest": job["payload"]["digest"] },
        "scanner": { "name": "stub", "version": "1", "db_version": "0" },
        "status": status,
        "verdict": verdict,
        "findings": [],
    })
}

fn clean_result(job: &Value, fencing: &Value) -> Value {
    json!({
        "fencing": fencing,
        "idempotency_key": job["idempotency_key"],
        "outcome": "done",
        "result": envelope(job, "completed", "clean"),
    })
}

/// Crit 6: long-poll, expiry and re-lease with a new fencing number, the
/// stale result refused, a duplicate result accepted once, heartbeats.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_leases_are_fenced_and_results_at_least_once() {
    for b in backends() {
        let reg = start_external(b, TIMINGS).await;
        reg.repo("stubs").await;

        // Only the bootstrap credential leases in E01.
        let r = reg
            .post_anonymous("/api/v1/jobs/lease", lease_body("w", "1s"))
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        // Internal or unknown kinds are not leasable over HTTP (E06 story
        // 6.1 registered `build`, an external kind; its plan is internal).
        for k in ["index.render", "proxy.fetch", "build.plan", "no.such.kind"] {
            let r = reg
                .post("/api/v1/jobs/lease", json!({ "kinds": [k], "worker": "w" }))
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{k}");
            assert_eq!(r.json()["code"], "jobs.unknown_kind", "{k}");
        }
        for bad in [
            json!({ "kinds": ["scan"], "worker": "w", "max": 0 }),
            json!({ "kinds": ["scan"], "worker": "w", "max": 33 }),
            json!({ "kinds": ["scan"], "worker": "w", "wait": "soon" }),
            json!({ "kinds": ["scan"], "worker": "w", "surprise": 1 }),
            json!({ "kinds": [], "worker": "w" }),
        ] {
            let r = reg.post("/api/v1/jobs/lease", bad.clone()).await;
            assert_eq!(r.json()["code"], "request.invalid", "{bad}");
        }

        // A long-poll waiting before any work exists returns when the
        // upload enqueues its scan.
        let poll = {
            let (base, token) = (reg.base.clone(), reg.token.clone());
            tokio::spawn(async move {
                let t0 = Instant::now();
                registry_blob::install_crypto_provider();
                let r = reqwest::Client::new()
                    .post(format!("{base}/api/v1/jobs/lease"))
                    .bearer_auth(token)
                    .json(&lease_body("worker-a", "10s"))
                    .send()
                    .await
                    .unwrap();
                (t0.elapsed(), r.json::<Value>().await.unwrap())
            })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        let up = reg
            .upload(
                "stubs",
                "demo",
                "1.0",
                registry_testkit::stub_archive("demo", "1.0", None, None),
            )
            .await;
        let decision = up.json()["decision_id"].as_str().unwrap().to_owned();
        let (waited, got) = poll.await.unwrap();
        let a = got["jobs"][0].clone();
        assert_eq!(a["kind"], "scan");
        assert_eq!(a["attempt"], 1);
        assert!(
            waited >= Duration::from_millis(250) && waited < Duration::from_secs(5),
            "{waited:?}"
        );
        let f1 = a["fencing"].clone();
        let id = a["id"].as_str().unwrap().to_owned();

        // A heartbeat extends the lease; a stale fencing number is refused.
        let hb = reg
            .post(
                &format!("/api/v1/jobs/{id}/heartbeat"),
                json!({ "fencing": f1 }),
            )
            .await;
        assert_eq!(hb.status, StatusCode::OK, "{}", hb.json());
        assert!(
            hb.json()["lease_expires_at"].as_str().unwrap()
                > a["lease_expires_at"].as_str().unwrap(),
            "extended"
        );
        assert_eq!(hb.json()["cancel"], false);
        let r = reg
            .post(
                &format!("/api/v1/jobs/{id}/heartbeat"),
                json!({ "fencing": 999 }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert_eq!(r.json()["code"], "jobs.lease_lost");
        let r = reg
            .post(
                &format!(
                    "/api/v1/jobs/{}/heartbeat",
                    "0190a0b0-0000-7000-8000-000000000001"
                ),
                json!({ "fencing": 1 }),
            )
            .await;
        assert_eq!(r.json()["code"], "jobs.not_found");

        // Worker A lets its lease expire; worker B leases the job again.
        let b_job = loop {
            let got = lease(&reg, "worker-b", "1s").await;
            if let Some(j) = got.into_iter().next() {
                break j;
            }
        };
        assert_eq!(b_job["id"], a["id"]);
        let f2 = b_job["fencing"].clone();
        assert!(
            f2.as_i64() > f1.as_i64(),
            "a new grant, a new fencing number"
        );
        assert_eq!(b_job["attempt"], 2);

        // A's late result carries the old fencing number: refused.
        let r = reg
            .post(&format!("/api/v1/jobs/{id}/result"), clean_result(&a, &f1))
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert_eq!(r.json()["code"], "jobs.lease_lost");
        assert_eq!(r.json()["detail"]["current_fencing"], f2);
        assert_eq!(reg.decision(&decision).await["state"], "scanning");

        // B's result is recorded once; the same result again is accepted
        // without effect.
        let r = reg
            .post(
                &format!("/api/v1/jobs/{id}/result"),
                clean_result(&b_job, &f2),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["status"], "recorded");
        let r = reg
            .post(
                &format!("/api/v1/jobs/{id}/result"),
                clean_result(&b_job, &f2),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.json()["status"], "already_done");
        reg.wait_state(&decision, "published").await;
        let verdicts = reg
            .events(0)
            .await
            .iter()
            .filter(|e| e["type"] == "verdict.recorded")
            .count();
        assert_eq!(verdicts, 1, "one verdict for two results");
        // A result that does not fit the envelope.
        let up2 = reg
            .upload(
                "stubs",
                "demo",
                "2.0",
                registry_testkit::stub_archive("demo", "2.0", None, None),
            )
            .await;
        assert_eq!(up2.status, StatusCode::CREATED);
        let j = lease(&reg, "worker-c", "2s").await.remove(0);
        let r = reg
            .post(
                &format!("/api/v1/jobs/{}/result", j["id"].as_str().unwrap()),
                json!({ "fencing": j["fencing"], "idempotency_key": j["idempotency_key"],
                        "outcome": "done", "result": { "status": "completed" } }),
            )
            .await;
        assert_eq!(r.json()["code"], "jobs.result_invalid");
        // Story 3.1 (AD-61): the envelope must be about this job's digest,
        // by this job's adapter, for this job; each mismatch names its
        // field and records nothing.
        let id = j["id"].as_str().unwrap();
        for (field, change) in [
            (
                "subject.digest",
                json!({ "subject": { "digest": format!("sha256:{}", "0".repeat(64)) } }),
            ),
            (
                "scanner.name",
                json!({ "scanner": { "name": "other", "version": "1", "db_version": "0" } }),
            ),
            (
                "job_id",
                json!({ "job_id": "01890a5d-ac96-774b-bcce-b302099a8057" }),
            ),
            ("findings", json!({ "verdict": "malicious" })),
        ] {
            let mut env = envelope(&j, "completed", "clean");
            for (k, v) in change.as_object().unwrap() {
                env[k] = v.clone();
            }
            let r = reg
                .post(
                    &format!("/api/v1/jobs/{id}/result"),
                    json!({ "fencing": j["fencing"], "idempotency_key": j["idempotency_key"],
                            "outcome": "done", "result": env }),
                )
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{field}");
            assert_eq!(r.json()["code"], "jobs.result_invalid", "{field}");
            assert_eq!(r.json()["detail"]["field"], field);
        }
        assert_eq!(
            reg.events(0)
                .await
                .iter()
                .filter(|e| e["type"] == "verdict.recorded")
                .count(),
            1,
            "no verdict from a refused result"
        );
        reg.stop().await;
    }
}

/// Story 3.4 review F15 (decided 2026-12-04): a leased scan job names its
/// registration's egress and the hosts it may send content to, as the
/// registration is at lease time.
#[tokio::test(flavor = "multi_thread")]
async fn leased_scans_name_their_egress_hosts() {
    for b in backends() {
        let extra = format!(
            "{TIMINGS}\n[scanners.stub]\nrequired = true\nmedia_types = [\"application/vnd.openseat.stub.archive\"]\negress = \"content\"\negress_hosts = [\"scanner.example\"]\n"
        );
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_timed(b, dir.path(), "", &extra).await;
        let reg = common::start_text(b, dir, &text).await;
        reg.repo("stubs").await;
        let bytes = registry_testkit::stub_archive("demo", "1.0", None, None);
        reg.upload("stubs", "demo", "1.0", bytes).await;
        let job = lease(&reg, "reader", "5s").await.remove(0);
        assert_eq!(job["payload"]["egress"], "content", "{job}");
        assert_eq!(
            job["payload"]["egress_hosts"],
            json!(["scanner.example"]),
            "{job}"
        );
        reg.stop().await;
    }
}

/// Crit 7: the URL in a leased scan job reads the exact bytes; after its
/// TTL, or with the digest changed, it is refused; the payload carries no
/// bytes; without its query the path is like any unknown path.
#[tokio::test(flavor = "multi_thread")]
async fn crit7_workers_read_through_signed_expiring_urls() {
    for b in backends() {
        let extra = format!(
            "{TIMINGS}\n[blob_urls]\nmargin = \"0s\"\n[scanners.stub]\nrequired = true\nmedia_types = [\"application/vnd.openseat.stub.archive\"]\negress = \"none\"\ntimeout = \"1500ms\"\n"
        );
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_timed(b, dir.path(), "", &extra).await;
        let reg = common::start_text(b, dir, &text).await;
        reg.repo("stubs").await;
        let bytes = registry_testkit::stub_archive("demo", "1.0", None, None);
        reg.upload("stubs", "demo", "1.0", bytes.clone()).await;
        let job = lease(&reg, "reader", "5s").await.remove(0);
        let payload = job["payload"].as_object().unwrap();
        let keys: Vec<&str> = payload.keys().map(String::as_str).collect();
        for k in &keys {
            assert!(
                [
                    "digest",
                    "media_type",
                    "size",
                    "purl",
                    "facts",
                    "adapter",
                    "egress",
                    "egress_hosts",
                    "db_epoch",
                    "cause",
                    "blob_url"
                ]
                .contains(k),
                "unexpected payload field {k}"
            );
        }
        assert_eq!(job["timeout_ms"], 1500);
        // Story 3.4 review F15: the registration's egress and the hosts it
        // may send content to (none for egress `none`).
        assert_eq!(payload["egress"], "none");
        assert_eq!(payload["egress_hosts"], json!([]));
        let url = payload["blob_url"].as_str().unwrap().to_owned();
        assert!(
            url.starts_with(&format!("{}/-/blobs/sha256/", reg.base)),
            "{url}"
        );
        let digest = payload["digest"].as_str().unwrap();
        assert_eq!(digest, format!("sha256:{}", sha256_hex(&bytes)));

        registry_blob::install_crypto_provider();
        let http = reqwest::Client::new();
        let r = http.get(&url).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
        assert_eq!(r.bytes().await.unwrap().to_vec(), bytes, "the exact bytes");
        // A range read works too.
        let r = http
            .get(&url)
            .header("range", "bytes=0-9")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(r.bytes().await.unwrap().len(), 10);
        // A range outside the blob is the caller's 416, not a store error;
        // so is a trailing '&' no reason to refuse the URL.
        for range in [format!("bytes={}-", bytes.len()), "bytes=9-2".to_owned()] {
            let r = http
                .get(format!("{url}&"))
                .header("range", &range)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::RANGE_NOT_SATISFIABLE, "{range}");
            assert_eq!(
                r.headers().get("content-range").unwrap().to_str().unwrap(),
                format!("bytes */{}", bytes.len())
            );
            assert_eq!(
                r.json::<Value>().await.unwrap()["code"],
                "request.range_not_satisfiable"
            );
        }

        // The digest changed: invalid, whatever the rest says.
        let hex = digest.trim_start_matches("sha256:");
        let flipped = format!(
            "{}{}",
            if hex.starts_with('0') { "1" } else { "0" },
            &hex[1..]
        );
        let altered = url.replacen(hex, &flipped, 1);
        let r = http.get(&altered).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(r.json::<Value>().await.unwrap()["code"], "blob.url_invalid");
        let job_changed = url.replacen("job=", "job=x", 1);
        let r = http.get(&job_changed).send().await.unwrap();
        assert_eq!(r.json::<Value>().await.unwrap()["code"], "blob.url_invalid");

        // No query: exactly an unknown path.
        let bare = url.split('?').next().unwrap();
        let r = http.get(bare).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let unknown = http
            .get(format!("{}/-/nothing/here", reg.base))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            r.json::<Value>().await.unwrap(),
            unknown.json::<Value>().await.unwrap()
        );

        // After the TTL (timeout 1.5 s + margin 0): expired.
        tokio::time::sleep(Duration::from_millis(1700)).await;
        let r = http.get(&url).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(r.json::<Value>().await.unwrap()["code"], "blob.url_expired");
        reg.stop().await;
    }
}

/// The generated signing key is private to its owner (0600).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_generated_blob_url_key_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let reg = common::start(common::Backend::Sqlite).await;
    let key = reg.dir.path().join("data/keys/blob-url-k1.key");
    let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let text = std::fs::read_to_string(&key).unwrap();
    assert_eq!(text.trim().len(), 64, "32 bytes as hex");
    reg.stop().await;
}

/// Leases the next scan job, waiting for its backoff to pass.
async fn next_scan(reg: &Reg) -> Value {
    for _ in 0..100 {
        if let Some(j) = lease(reg, "worker-f", "1s").await.into_iter().next() {
            return j;
        }
    }
    panic!("no scan job became leasable");
}

/// G2: a scan reported `failed` (or an error verdict) at every attempt goes
/// dead after `max_attempts`, and its file is quarantined with
/// `lifecycle.scanner_unavailable`, through the result route (not the
/// reaper).
#[tokio::test(flavor = "multi_thread")]
async fn a_scan_failed_until_dead_quarantines_its_file() {
    for b in backends() {
        let reg = start_external(b, TIMINGS).await;
        reg.repo("stubs").await;
        let up = reg
            .upload(
                "stubs",
                "broken",
                "1.0",
                registry_testkit::stub_archive("broken", "1.0", None, None),
            )
            .await;
        let decision = up.json()["decision_id"].as_str().unwrap().to_owned();
        for attempt in 1..=5 {
            let job = next_scan(&reg).await;
            assert_eq!(job["attempt"], attempt);
            let body = if attempt % 2 == 1 {
                json!({
                    "fencing": job["fencing"],
                    "idempotency_key": job["idempotency_key"],
                    "outcome": "failed",
                    "error": { "code": "stub.broke", "message": "no" },
                })
            } else {
                // The verdict path: an error result is a failure too.
                json!({
                    "fencing": job["fencing"],
                    "idempotency_key": job["idempotency_key"],
                    "outcome": "done",
                    "result": envelope(&job, "failed", "error"),
                })
            };
            let r = reg
                .post(
                    &format!("/api/v1/jobs/{}/result", job["id"].as_str().unwrap()),
                    body,
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
            assert_eq!(r.json()["status"], "recorded");
        }
        let d = reg.wait_state(&decision, "quarantined").await;
        assert_eq!(d["reason"], "lifecycle.scanner_unavailable");
        let scan = reg.jobs("scan").await.remove(0);
        assert_eq!(scan["state"], "dead");
        assert_eq!(scan["attempts"], 5);
        let r = reg
            .get("/default/stubs/files/broken/1.0/broken-1.0.tar.gz")
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(r.json()["code"], "artifact.quarantined");
        reg.stop().await;
    }
}

/// Review F22: an `unsupported` result completes its job without a retry,
/// fails the waiting decision closed (cause `unsupported`), and its raw
/// report is stored as a blob, never inline in the job row.
#[tokio::test(flavor = "multi_thread")]
async fn an_unsupported_result_stores_its_report_as_a_blob() {
    use base64::Engine as _;
    for b in backends() {
        let reg = start_external(b, TIMINGS).await;
        reg.repo("stubs").await;
        let up = reg
            .upload(
                "stubs",
                "odd",
                "1.0",
                registry_testkit::stub_archive("odd", "1.0", None, None),
            )
            .await;
        let decision = up.json()["decision_id"].as_str().unwrap().to_owned();
        let job = next_scan(&reg).await;
        let mut env = envelope(&job, "unsupported", "error");
        env["reports"] = json!([{
            "media_type": "text/plain",
            "content": base64::engine::general_purpose::STANDARD.encode(b"cannot read this"),
        }]);
        let r = reg
            .post(
                &format!("/api/v1/jobs/{}/result", job["id"].as_str().unwrap()),
                json!({ "fencing": job["fencing"], "idempotency_key": job["idempotency_key"],
                        "outcome": "done", "result": env }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let d = reg.wait_state(&decision, "quarantined").await;
        assert_eq!(d["reason"], "lifecycle.scanner_unavailable");
        let scan = reg.jobs("scan").await.remove(0);
        assert_eq!(scan["state"], "done");
        assert_eq!(scan["attempts"], 1);
        assert!(scan["result"].get("reports").is_none(), "{scan}");
        let blobs = scan["result"]["report_blobs"].as_array().unwrap();
        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0]["media_type"], "text/plain");
        assert_eq!(blobs[0]["size"], 16);
        assert!(blobs[0]["digest"].as_str().unwrap().starts_with("sha256:"));
        reg.stop().await;
    }
}

/// G3: a heartbeat for a scan no decision waits on any more answers
/// `cancel: true`.
#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_tells_a_scan_nobody_waits_for_to_cancel() {
    use registry_store::{LifecycleRepo, MembershipOp, Outbox, TransitionWrite};
    use registry_types::DecisionState;
    for b in backends() {
        let reg = start_external(b, TIMINGS).await;
        reg.repo("stubs").await;
        let up = reg
            .upload(
                "stubs",
                "moved",
                "1.0",
                registry_testkit::stub_archive("moved", "1.0", None, None),
            )
            .await;
        let decision = up.json()["decision_id"].as_str().unwrap().to_owned();
        let job = next_scan(&reg).await;
        let id = job["id"].as_str().unwrap().to_owned();
        let hb_path = format!("/api/v1/jobs/{id}/heartbeat");
        let hb_body = json!({ "fencing": job["fencing"] });
        let r = reg.post(&hb_path, hb_body.clone()).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["cancel"], false, "the decision still waits");
        // The decision moves out of scanning (as a policy rejection would).
        let store = reg.state().store.clone();
        store
            .transition(
                &[TransitionWrite {
                    decision_id: decision.parse().unwrap(),
                    from: DecisionState::Scanning,
                    to: DecisionState::Rejected,
                    reason: None,
                    expected_revision: None,
                    membership: MembershipOp::None,
                    extra: Default::default(),
                }],
                Outbox::new(),
                registry_types::time::now_ms(),
            )
            .await
            .unwrap();
        let r = reg.post(&hb_path, hb_body.clone()).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["cancel"], true, "nobody waits for this scan");
        reg.stop().await;
    }
}

// ---- Story 3.3 code review (G3, G6, G7): rescans at the lease ----

/// TIMINGS with a rescan rate high enough that every rescan is due at
/// once, and a job lease that never runs out between a lease and its
/// result. These tests never let a lease expire; with TIMINGS' 600ms
/// (meant for crit 6's expiry) a slow runner took longer than that
/// between `next_scan` and its result post, and the result was refused
/// `jobs.lease_lost` at the job's own fencing number.
fn rescan_timings(max_rate: u32) -> String {
    let timings = TIMINGS.replace("lease_ttl = \"600ms\"", "lease_ttl = \"60s\"");
    assert_ne!(timings, TIMINGS, "TIMINGS sets jobs.lease_ttl");
    format!("{timings}[rescan]\nmax_rate = {max_rate}\npage_size = 100\n")
}

/// Uploads `name` 1.0 to `stubs` and publishes it on a clean verdict
/// posted by this test (the stub is an external worker nobody runs).
async fn published(reg: &Reg, name: &str) -> String {
    let up = reg
        .upload(
            "stubs",
            name,
            "1.0",
            registry_testkit::stub_archive(name, "1.0", None, None),
        )
        .await;
    let decision = up.json()["decision_id"].as_str().unwrap().to_owned();
    let job = next_scan(reg).await;
    let r = reg
        .post(
            &format!("/api/v1/jobs/{}/result", job["id"].as_str().unwrap()),
            clean_result(&job, &job["fencing"]),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    reg.wait_state(&decision, "published").await;
    decision
}

/// Announces `epoch` for the stub as the admin.
async fn announce(reg: &Reg, epoch: &str) {
    let r = reg
        .send(
            reg.http
                .put(format!("{}/api/v1/scanners/stub/state", reg.base))
                .bearer_auth(&reg.token)
                .json(&json!({ "version": "1", "db_epoch": epoch })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
}

/// The rescan scan jobs at `epoch`, once `n` exist.
async fn rescans_at(reg: &Reg, epoch: &str, n: usize) -> Vec<Value> {
    for _ in 0..400 {
        let jobs: Vec<Value> = reg
            .jobs("scan")
            .await
            .into_iter()
            .filter(|j| j["payload"]["cause"] == "rescan" && j["payload"]["db_epoch"] == epoch)
            .collect();
        if jobs.len() >= n {
            return jobs;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the {epoch} rescans were never enqueued");
}

/// G3 (crit 3, OKR-6): with every rescan due, an upload's scan arriving
/// after them is leased first.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_scan_is_leased_before_due_rescans() {
    for b in backends() {
        let reg = start_external(b, &rescan_timings(60_000)).await;
        reg.repo("stubs").await;
        for n in ["r1", "r2", "r3"] {
            published(&reg, n).await;
        }
        announce(&reg, "e1").await;
        rescans_at(&reg, "e1", 3).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        reg.upload(
            "stubs",
            "urgent",
            "1.0",
            registry_testkit::stub_archive("urgent", "1.0", None, None),
        )
        .await;
        let first = next_scan(&reg).await;
        assert_eq!(first["payload"]["cause"], "upload", "{first}");
        let second = next_scan(&reg).await;
        assert_eq!(second["payload"]["cause"], "rescan", "{second}");
        reg.stop().await;
    }
}

/// G6: a rescan of an epoch a newer announcement superseded is completed
/// `skipped` at the lease, never handed out; the newer run's is.
#[tokio::test(flavor = "multi_thread")]
async fn a_superseded_rescan_is_skipped_at_the_lease() {
    for b in backends() {
        let reg = start_external(b, &rescan_timings(60_000)).await;
        reg.repo("stubs").await;
        published(&reg, "old").await;
        announce(&reg, "e1").await;
        rescans_at(&reg, "e1", 1).await;
        announce(&reg, "e2").await;
        rescans_at(&reg, "e2", 1).await;
        let job = next_scan(&reg).await;
        assert_eq!(job["payload"]["db_epoch"], "e2", "{job}");
        let stale = rescans_at(&reg, "e1", 1).await.remove(0);
        assert_eq!(stale["state"], "done", "{stale}");
        assert_eq!(stale["result"]["skipped"], "superseded", "{stale}");
        reg.stop().await;
    }
}

/// G7: a rescan of a published file (no decision waits on it) is never
/// told to cancel by its heartbeat.
#[tokio::test(flavor = "multi_thread")]
async fn a_rescan_is_never_called_off_by_its_heartbeat() {
    for b in backends() {
        let reg = start_external(b, &rescan_timings(60_000)).await;
        reg.repo("stubs").await;
        published(&reg, "kept").await;
        announce(&reg, "e1").await;
        rescans_at(&reg, "e1", 1).await;
        let job = next_scan(&reg).await;
        assert_eq!(job["payload"]["cause"], "rescan", "{job}");
        let r = reg
            .post(
                &format!("/api/v1/jobs/{}/heartbeat", job["id"].as_str().unwrap()),
                json!({ "fencing": job["fencing"] }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(
            r.json()["cancel"],
            false,
            "a rescan re-judges what is published"
        );
        reg.stop().await;
    }
}

/// A completed stub result for `job` answered from data at `epoch`.
fn clean_at(job: &Value, epoch: &str) -> Value {
    let mut env = envelope(job, "completed", "clean");
    env["scanner"]["db_version"] = json!(epoch);
    json!({
        "fencing": job["fencing"],
        "idempotency_key": job["idempotency_key"],
        "outcome": "done",
        "result": env,
    })
}

/// Answers the next `attempts` leases of a scan from data at `epoch`.
async fn answer_at(reg: &Reg, epoch: &str, attempts: i64) {
    for attempt in 1..=attempts {
        let job = next_scan(reg).await;
        assert_eq!(job["attempt"], attempt, "{job}");
        let r = reg
            .post(
                &format!("/api/v1/jobs/{}/result", job["id"].as_str().unwrap()),
                clean_at(&job, epoch),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    }
}

/// Story 3.3 review F4: a result answered from data at an epoch that is
/// neither its job's nor the announced one (a replica whose feed lags) is
/// never recorded; it is retried, and once the attempts run out the scan
/// is dead and fails closed: a waiting upload and a published file it
/// re-judged both end `lifecycle.scanner_unavailable`, and only a verdict
/// at the announced epoch releases the published one.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_epoch_answer_is_retried_then_fails_closed() {
    for b in backends() {
        let reg = start_external(b, &rescan_timings(60_000)).await;
        reg.repo("stubs").await;
        let kept = published(&reg, "kept").await;
        announce(&reg, "e1").await;
        rescans_at(&reg, "e1", 1).await;
        // The rescan of the published file, answered at e0 every time.
        answer_at(&reg, "e0", 5).await;
        let d = reg.wait_state(&kept, "quarantined").await;
        assert_eq!(d["reason"], "lifecycle.scanner_unavailable", "{d}");
        let rescan = rescans_at(&reg, "e1", 1).await.remove(0);
        assert_eq!(rescan["state"], "dead", "{rescan}");
        // A re-evaluation (a policy change) finds only the verdict from
        // before e1: it releases nothing.
        let r = reg
            .send(
                reg.http
                    .put(format!(
                        "{}/api/v1/orgs/default/repos/stubs/policy",
                        reg.base
                    ))
                    .bearer_auth(&reg.token)
                    .header("content-type", "application/toml")
                    .body("api = 1\n[exemptions]\nmax_ttl = \"7d\"\n"),
            )
            .await;
        assert!(r.status.is_success(), "{}", r.json());
        let before = d["policy_revision"].clone();
        let moved = reg
            .wait_json_admin(&format!("/api/v1/decisions/{kept}"), |v| {
                v["policy_revision"] != before
            })
            .await;
        assert_eq!(moved["state"], "quarantined", "{moved}");
        let digest = rescan["payload"]["digest"].as_str().unwrap().to_owned();
        let v = reg.admin_get(&format!("/api/v1/digests/{digest}")).await;
        assert!(
            v.json()["verdicts"]
                .as_array()
                .unwrap()
                .iter()
                .all(|x| x["db_epoch"] != "e0"),
            "no stale verdict was recorded: {}",
            v.json()
        );

        // An upload whose scan is keyed at e1, answered at e0.
        let up = reg
            .upload(
                "stubs",
                "lagging",
                "1.0",
                registry_testkit::stub_archive("lagging", "1.0", None, None),
            )
            .await;
        let waiting = up.json()["decision_id"].as_str().unwrap().to_owned();
        answer_at(&reg, "e0", 5).await;
        let d = reg.wait_state(&waiting, "quarantined").await;
        assert_eq!(d["reason"], "lifecycle.scanner_unavailable", "{d}");

        // A manual rescan answered at the announced epoch releases it.
        let r = reg
            .post(&format!("/api/v1/decisions/{kept}/rescan"), json!({}))
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
        let job = next_scan(&reg).await;
        assert_eq!(job["payload"]["db_epoch"], "e1", "{job}");
        let r = reg
            .post(
                &format!("/api/v1/jobs/{}/result", job["id"].as_str().unwrap()),
                clean_at(&job, "e1"),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&kept, "published").await;
        reg.stop().await;
    }
}

//! Story 1.2: a proxy repository holds a first fetch until the gate
//! decides (criteria 1–5, 8, 9), end to end through HTTP against a local
//! stub upstream, on SQLite and Postgres (`REGISTRY_TEST_POSTGRES_URL`).

#![cfg(feature = "test-fixtures")]

mod common;

use common::upstream::StubUpstream;
use common::{Backend, Reg, backends, sha256_hex, start, start_external};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

fn file_path(repo: &str, name: &str, version: &str) -> String {
    format!("/default/{repo}/files/{name}/{version}/{name}-{version}.tar.gz")
}

/// Short lease and backoff timings, so dead jobs arrive in seconds.
const FAST_JOBS: &str = r#"
[jobs]
poll_interval = "50ms"
lease_ttl = "400ms"
backoff_base = "50ms"
backoff_max = "100ms"
[scheduler]
renew_every = "100ms"
lease_ttl = "2s"
tick = "200ms"
[first_fetch]
retry_after = "1s"
"#;

async fn start_proxy_registry(b: Backend, extra: &str) -> (Reg, StubUpstream) {
    let up = StubUpstream::start().await;
    let reg = start_external(b, extra).await;
    (reg, up)
}

/// Crit 1: an adapter answering in 1 s; the held request streams the file
/// once published, within the hold.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_a_fast_scan_streams_the_bytes_within_the_hold() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, "").await;
        let _adapter = reg.spawn_adapter();
        let bytes = up.add_stub("demo", "1.0", None, 1000);
        reg.proxy("px", &up.url, json!({})).await;

        let t0 = Instant::now();
        let r = reg.get(&file_path("px", "demo", "1.0")).await;
        let took = t0.elapsed();
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
        assert_eq!(r.body, bytes, "the exact upstream bytes");
        assert_eq!(
            r.header("etag").unwrap(),
            format!("\"sha256:{}\"", sha256_hex(&bytes))
        );
        assert!(
            took >= Duration::from_millis(900),
            "held for the scan ({took:?})"
        );
        assert!(took < Duration::from_secs(30), "within the hold ({took:?})");
        let d = reg.wait_file_state("px", "demo", "1.0", "published").await;
        let events = reg.events(0).await;
        let staged = events
            .iter()
            .find(|e| e["type"] == "artifact.staged" && e["payload"]["decision_id"] == d["id"])
            .unwrap();
        assert_eq!(staged["payload"]["source"], "proxy_fetch");
        // The scan ran at first-fetch priority, over the HTTP lease API.
        let scans = reg.jobs("scan").await;
        assert_eq!(scans[0]["priority"], 0);
        assert_eq!(scans[0]["state"], "done");
        // Decided now: the next request is no first fetch.
        let hits = up.file_hits();
        let r = reg.get(&file_path("px", "demo", "1.0")).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(up.file_hits(), hits, "served from the registry");
        reg.stop().await;
        up.stop();
    }
}

/// Crit 2: hold 2 s, scan 5 s → 503 with Retry-After and the pending code,
/// then the retry after publication streams the file; hold 0 → at once.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_a_slow_scan_answers_503_then_serves_the_retry() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, FAST_JOBS).await;
        let _adapter = reg.spawn_adapter();
        let bytes = up.add_stub("slow", "1.0", None, 5000);
        reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "2s" } }))
            .await;

        let t0 = Instant::now();
        let r = reg.get(&file_path("px", "slow", "1.0")).await;
        let took = t0.elapsed();
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.json());
        assert_eq!(
            r.header("x-openseat-error"),
            Some("proxy.first_fetch_pending")
        );
        let retry: u64 = r.header("retry-after").unwrap().parse().unwrap();
        assert_eq!(retry, 1, "first_fetch.retry_after");
        let e = r.json();
        assert_eq!(e["code"], "proxy.first_fetch_pending");
        assert_eq!(e["fault"], "registry");
        assert_eq!(e["detail"]["held"], true);
        assert!(
            took >= Duration::from_millis(1900) && took < Duration::from_secs(4),
            "held for the hold ({took:?})"
        );
        // The client retries after Retry-After until the file streams.
        let mut tries = 0;
        let served = loop {
            tokio::time::sleep(Duration::from_secs(retry)).await;
            tries += 1;
            let r = reg.get(&file_path("px", "slow", "1.0")).await;
            if r.status == StatusCode::OK {
                break r;
            }
            assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
            assert!(tries < 20, "never published");
        };
        assert_eq!(served.body, bytes);
        assert_eq!(
            up.file_hits(),
            1,
            "one upstream fetch for every request (single flight)"
        );

        // Hold 0: an immediate 503, nothing held.
        let repo = reg.get("/api/v1/orgs/default/repos/px").await.json();
        let mut config = repo["config"].clone();
        config["first_fetch"]["hold"] = json!("0s");
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/px",
                json!({ "revision": repo["revision"], "config": config }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["effective"]["hold"], "0s");
        up.add_stub("slow", "2.0", None, 5000);
        let t0 = Instant::now();
        let r = reg.get(&file_path("px", "slow", "2.0")).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.json()["detail"]["held"], false);
        assert!(r.header("retry-after").is_some());
        assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
        // The fetch was still queued: the file gets decided anyway.
        reg.wait_file_state("px", "slow", "2.0", "published").await;
        reg.stop().await;
        up.stop();
    }
}

/// Crit 3: with no hold set, a `pypi` repository holds 12 s and every
/// other type 30 s, read through `/api/v1`.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_per_type_hold_defaults() {
    use std::sync::Arc;
    let mut types = registry_repo::TypeRegistry::new();
    types.register(Arc::new(registry_testkit::StubType::new()));
    types.register(Arc::new(registry_testkit::StubType::named("pypi")));
    types.register(Arc::new(registry_testkit::StubType::named("cran")));
    let up = StubUpstream::start().await;
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text(Backend::Sqlite, dir.path()).await;
    let reg = common::start_text_with_types(Backend::Sqlite, dir, &text, types).await;
    reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    for (t, hold) in [("pypi", "12s"), ("stub", "30s"), ("cran", "30s")] {
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": format!("{t}-proxy"), "kind": "proxy", "repo_type": t,
                        "config": { "upstream": { "url": up.url } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(r.json()["effective"]["hold"], hold, "{t}");
        let got = reg
            .get(&format!("/api/v1/orgs/default/repos/{t}-proxy"))
            .await
            .json();
        assert_eq!(got["effective"]["hold"], hold, "{t}");
        assert_eq!(got["effective"]["index_mode"], "upstream");
        assert_eq!(got["effective"]["fail_open"], false);
        assert_eq!(got["effective"]["observed_from"], Value::Null);
    }
    let meta = reg.get("/api/v1/meta").await.json();
    let holds: Vec<(String, String)> = meta["repo_types"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_owned(),
                t["default_hold"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(holds.contains(&("pypi".into(), "12s".into())), "{holds:?}");
    assert!(holds.contains(&("stub".into(), "30s".into())), "{holds:?}");
    // A repository's own hold wins.
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": "own", "kind": "proxy", "repo_type": "pypi",
                    "config": { "upstream": { "url": up.url }, "first_fetch": { "hold": "3s" } } }),
        )
        .await;
    assert_eq!(r.json()["effective"]["hold"], "3s");
    reg.stop().await;
    up.stop();
}

/// Crit 4: `max_held = 2` and three concurrent first fetches: the third
/// gets an immediate 503, and the two held ones still complete.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_held_requests_are_capped() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, "[first_fetch]\nmax_held = 2\n").await;
        let _adapter = reg.spawn_adapter();
        for n in ["a", "b", "c"] {
            up.add_stub(n, "1.0", None, 1500);
        }
        reg.proxy("px", &up.url, json!({})).await;
        let reg = std::sync::Arc::new(reg);
        let held: Vec<_> = ["a", "b"]
            .into_iter()
            .map(|n| {
                let reg = reg.clone();
                tokio::spawn(async move { reg.get(&file_path("px", n, "1.0")).await })
            })
            .collect();
        let state = reg.state();
        for _ in 0..400 {
            if state.repos.held_now() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(state.repos.held_now(), 2, "two requests are held");
        let t0 = Instant::now();
        let third = reg.get(&file_path("px", "c", "1.0")).await;
        assert_eq!(third.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(third.json()["code"], "proxy.first_fetch_pending");
        assert_eq!(third.json()["detail"]["held"], false, "refused by the cap");
        assert!(third.header("retry-after").is_some());
        assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
        for h in held {
            let r = h.await.unwrap();
            assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
        }
        assert_eq!(state.repos.held_now(), 0);
        let reg = std::sync::Arc::try_unwrap(reg).ok().unwrap();
        reg.stop().await;
        up.stop();
    }
}

/// A worker that leases scan jobs and never answers or heartbeats.
fn spawn_silent_worker(reg: &Reg) -> tokio::sync::watch::Sender<bool> {
    use registry_worker_kit::{HttpLeaseClient, LeaseClient, LeaseRequest};
    let client = HttpLeaseClient::new(&reg.base, &reg.token);
    let (tx, mut rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        while !*rx.borrow() {
            let req = LeaseRequest {
                kinds: vec!["scan".into()],
                capabilities: vec!["adapter:stub".into()],
                max: 4,
                wait: "200ms".into(),
                worker: "silent".into(),
            };
            tokio::select! {
                _ = client.lease(req) => {}
                _ = rx.changed() => break,
            }
        }
    });
    tx
}

/// Crit 5: a required adapter that never answers: no bytes, ever; after
/// `max_attempts` the scan is dead and the decision quarantined with
/// `scanner_unavailable`; a later request gets the type's refusal.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_a_dead_scan_quarantines_and_never_serves_bytes() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, FAST_JOBS).await;
        let _silent = spawn_silent_worker(&reg);
        up.add_stub("never", "1.0", None, 0);
        reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "1s" } }))
            .await;
        let r = reg.get(&file_path("px", "never", "1.0")).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!r.body.starts_with(&[0x1f, 0x8b]), "no archive bytes");
        let d = reg
            .wait_file_state("px", "never", "1.0", "quarantined")
            .await;
        assert_eq!(d["reason"], "lifecycle.scanner_unavailable");
        let scan = reg.jobs("scan").await.remove(0);
        assert_eq!(scan["state"], "dead");
        assert_eq!(scan["attempts"], scan["max_attempts"]);
        assert_eq!(scan["max_attempts"], 5);
        let types: Vec<String> = reg
            .events(0)
            .await
            .iter()
            .map(|e| e["type"].as_str().unwrap().to_owned())
            .collect();
        let dead = types.iter().position(|t| t == "job.dead").unwrap();
        let quarantined = types
            .iter()
            .position(|t| t == "decision.quarantined")
            .unwrap();
        assert!(dead < quarantined, "{types:?}");
        // Later requests: the type's refusal, never the file.
        for _ in 0..2 {
            let r = reg.get(&file_path("px", "never", "1.0")).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
            assert_eq!(r.header("x-openseat-error"), Some("artifact.quarantined"));
            assert_eq!(
                r.json()["detail"]["reason"],
                "lifecycle.scanner_unavailable"
            );
        }
        // Quarantined files leave the upstream-mode listing.
        let doc = reg.get("/default/px/simple/never/").await;
        assert_eq!(doc.status, StatusCode::NOT_FOUND, "{:?}", doc.json());
        reg.stop().await;
        up.stop();
    }
}

/// Crit 8: reading a package's index pre-scans its newest version; seed
/// queues the same for listed packages and the upstream's top N; a later
/// first request for such a file is served without a hold.
#[tokio::test(flavor = "multi_thread")]
async fn crit8_prescan_and_seed_decide_files_before_their_first_request() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, "").await;
        let _adapter = reg.spawn_adapter();
        up.add_stub("demo", "1.0", None, 0);
        let newest = up.add_stub("demo", "1.10", None, 0);
        up.add_stub("demo", "1.9", None, 0);
        up.add_stub("locked", "1.0", None, 0);
        up.add_stub("locked", "2.0", None, 0);
        up.add_stub("popular", "3.0", None, 0);
        reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "0s" } }))
            .await;

        // The index lists what upstream has (upstream index mode).
        let doc = reg.get("/default/px/simple/demo/").await;
        assert_eq!(doc.status, StatusCode::OK, "{:?}", doc.json());
        let versions: Vec<String> = doc.json()["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["version"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(versions.len(), 3, "{versions:?}");
        assert!(
            doc.json()["files"][0]["url"]
                .as_str()
                .unwrap()
                .starts_with("/default/px/files/demo/")
        );
        // The newest version (1.10 by version order) is fetched at 50.
        let d = reg.wait_file_state("px", "demo", "1.10", "published").await;
        let fetches = reg.jobs("proxy.fetch").await;
        assert_eq!(fetches.len(), 1, "only the newest: {fetches:?}");
        assert_eq!(fetches[0]["priority"], 50);
        let staged = reg
            .events(0)
            .await
            .into_iter()
            .find(|e| e["type"] == "artifact.staged" && e["payload"]["decision_id"] == d["id"])
            .unwrap();
        assert_eq!(staged["payload"]["source"], "prescan");
        // Served without a hold (hold 0 would answer 503 otherwise).
        let r = reg.get(&file_path("px", "demo", "1.10")).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, newest);
        // An older version is a first fetch: hold 0 → 503.
        let r = reg.get(&file_path("px", "demo", "1.0")).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);

        // Seed from a lockfile, through the CLI's client-side parser.
        let lock = reg.dir.path().join("stub.lock");
        std::fs::write(&lock, "# a stub lockfile\nlocked==1.0\nmissing==9\n").unwrap();
        let (base, token) = (reg.base.clone(), reg.token.clone());
        let out = tokio::task::spawn_blocking(move || {
            let client = registry_cli::Client::new(&base, Some(token));
            registry_cli::run_seed(
                &client,
                &registry_cli::SeedCommand {
                    org: "default".into(),
                    repo: "px".into(),
                    from: "lockfile".into(),
                    file: Some(lock),
                },
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(out["enqueued"], 1, "{out}");
        assert_eq!(out["unknown"], json!(["missing==9"]));
        reg.wait_file_state("px", "locked", "1.0", "published")
            .await;
        assert!(
            reg.files("px", "locked")
                .await
                .iter()
                .all(|d| d["artifact"]["version"] != "2.0"),
            "only the locked version"
        );
        let r = reg.get(&file_path("px", "locked", "1.0")).await;
        assert_eq!(r.status, StatusCode::OK);

        // Seed the top N: the stub upstream's root lists its packages.
        let r = reg
            .post("/api/v1/orgs/default/repos/px/seed", json!({ "top": 3 }))
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
        reg.wait_file_state("px", "popular", "3.0", "published")
            .await;
        let r = reg.get(&file_path("px", "popular", "3.0")).await;
        assert_eq!(r.status, StatusCode::OK);
        let again = reg
            .post(
                "/api/v1/orgs/default/repos/px/seed",
                json!({ "packages": [{ "name": "popular" }] }),
            )
            .await
            .json();
        assert_eq!(
            (again["enqueued"].clone(), again["already_known"].clone()),
            (json!(0), json!(1))
        );

        // Seeding is for proxies only.
        reg.repo("hosted").await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos/hosted/seed",
                json!({ "top": 1 }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert_eq!(r.json()["code"], "repo.kind_mismatch");
        let r = reg
            .post(
                "/api/v1/orgs/default/repos/px/seed",
                json!({ "top": 1, "packages": [] }),
            )
            .await;
        assert_eq!(r.json()["code"], "request.invalid");
        reg.stop().await;
        up.stop();
    }
}

/// Crit 9: `serve_then_scan` serves a never-seen file at once; turning it
/// on is a `repository.updated` event with principal and time; the
/// repository reports itself fail-open.
#[tokio::test(flavor = "multi_thread")]
async fn crit9_serve_then_scan_is_fail_open_and_audited() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, "").await;
        let _adapter = reg.spawn_adapter();
        let bytes = up.add_stub("open", "1.0", None, 5000);
        let created = reg.proxy("px", &up.url, json!({})).await;
        assert_eq!(created["effective"]["fail_open"], false);
        let before = reg.last_seq().await;
        let mut config = created["config"].clone();
        config["first_fetch"] = json!({ "serve_then_scan": true });
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/px",
                json!({ "revision": created["revision"], "config": config }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["effective"]["fail_open"], true);
        let got = reg.get("/api/v1/orgs/default/repos/px").await.json();
        assert_eq!(got["effective"]["fail_open"], true);
        assert_eq!(got["effective"]["serve_then_scan"], true);
        let updated: Vec<Value> = reg
            .events(before)
            .await
            .into_iter()
            .filter(|e| e["type"] == "repository.updated")
            .collect();
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0]["principal"]["kind"], "bootstrap_admin");
        assert!(updated[0]["at"].as_str().unwrap().ends_with('Z'));
        assert_eq!(updated[0]["payload"]["fail_open"], true);
        assert_eq!(
            updated[0]["payload"]["after"]["config"]["first_fetch"]["serve_then_scan"],
            true
        );

        let t0 = Instant::now();
        let r = reg.get(&file_path("px", "open", "1.0")).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, bytes);
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "served at once ({:?})",
            t0.elapsed()
        );
        // The gate still decides afterwards.
        reg.wait_file_state("px", "open", "1.0", "published").await;
        reg.stop().await;
        up.stop();
    }
}

/// OQ-28: a repository no required scanner covers is refused unless it
/// declares `allow_unscanned = true`, which publishes unscanned, reports
/// fail-open and is recorded in the creation event.
#[tokio::test(flavor = "multi_thread")]
async fn allow_unscanned_is_the_only_way_to_save_without_a_scanner() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), "").await;
        let reg = common::start_text(b, dir, &text).await;
        reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "plain", "kind": "hosted", "repo_type": "stub" }),
            )
            .await;
        assert_eq!(r.json()["code"], "repo.no_required_scanner");
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "open", "kind": "hosted", "repo_type": "stub",
                        "config": { "allow_unscanned": true } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(r.json()["effective"]["fail_open"], true);
        let created = reg
            .events(0)
            .await
            .into_iter()
            .find(|e| e["type"] == "repository.created")
            .unwrap();
        assert_eq!(created["payload"]["fail_open"], true);
        assert_eq!(created["principal"]["kind"], "bootstrap_admin");
        let (id, _) = reg.publish("open", "demo", "1.0").await;
        let d = reg.decision(&id).await;
        assert_eq!(d["state"], "published");
        assert_eq!(d["verdicts"], json!([]), "published unscanned");
        // Turning the flag off again is refused while nothing covers it.
        let repo = reg.get("/api/v1/orgs/default/repos/open").await.json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/open",
                json!({ "revision": repo["revision"], "config": {} }),
            )
            .await;
        assert_eq!(r.json()["code"], "repo.no_required_scanner");
        reg.stop().await;
    }
}

/// Proxy configuration and failure paths: upstream URL rules, unknown
/// packages, an unreachable upstream, a lying upstream, and the
/// `scanned_only` index mode.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_configuration_and_upstream_failures() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, FAST_JOBS).await;
        let _adapter = reg.spawn_adapter();
        reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
        for config in [json!({}), json!({ "upstream": { "url": "ftp://example" } })] {
            let r = reg
                .post(
                    "/api/v1/orgs/default/repos",
                    json!({ "name": "bad", "kind": "proxy", "repo_type": "stub", "config": config }),
                )
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST);
            assert_eq!(r.json()["code"], "repo.upstream_invalid");
        }
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "virt", "kind": "virtual", "repo_type": "stub" }),
            )
            .await;
        assert_eq!(
            r.json()["code"],
            "repo.kind_mismatch",
            "virtuals: story 1.3"
        );
        reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "5s" } }))
            .await;
        let r = reg
            .put(
                "/default/px/upload/x/1.0/x-1.0.tar.gz",
                registry_testkit::stub_archive("x", "1.0", None, None),
                &[],
            )
            .await;
        assert_eq!(
            r.json()["code"],
            "repo.kind_mismatch",
            "no uploads to a proxy"
        );

        // Unknown upstream package or file.
        let r = reg.get(&file_path("px", "ghost", "1.0")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert_eq!(r.json()["code"], "artifact.not_found");
        assert_eq!(
            reg.get("/default/px/simple/ghost/").await.status,
            StatusCode::NOT_FOUND
        );

        // The upstream announces a digest its bytes do not have: the fetch
        // fails, no decision is made, nothing is served.
        up.add_stub("liar", "1.0", None, 0);
        up.lie_about("liar-1.0.tar.gz");
        let r = reg.get(&file_path("px", "liar", "1.0")).await;
        assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{:?}", r.json());
        assert_eq!(r.json()["code"], "proxy.upstream_unreachable");
        assert_eq!(r.json()["fault"], "upstream");
        assert!(reg.files("px", "liar").await.is_empty());
        let fetch = reg
            .jobs("proxy.fetch")
            .await
            .into_iter()
            .find(|j| j["state"] == "dead")
            .unwrap();
        assert_eq!(fetch["last_error"], "proxy.upstream_digest_mismatch");

        // An unreachable upstream for a never-seen package.
        up.set_down(true);
        let r = reg.get(&file_path("px", "fresh", "1.0")).await;
        assert_eq!(r.status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            r.header("x-openseat-error"),
            Some("proxy.upstream_unreachable")
        );
        up.set_down(false);

        // scanned_only lists published files only; a denied file leaves an
        // upstream-mode listing.
        up.add_stub("mixed", "1.0", None, 0);
        up.add_stub("mixed", "2.0", Some("malicious"), 0);
        reg.proxy(
            "strict",
            &up.url,
            json!({ "proxy": { "index_mode": "scanned_only" } }),
        )
        .await;
        let r = reg.get("/default/strict/simple/mixed/").await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "nothing published yet");
        assert_eq!(
            reg.get(&file_path("strict", "mixed", "1.0")).await.status,
            StatusCode::OK
        );
        let r = reg.get(&file_path("strict", "mixed", "2.0")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{:?}", r.json());
        let listed = reg
            .wait_json("/default/strict/simple/mixed/", |v| v["files"].is_array())
            .await;
        assert_eq!(listed["files"].as_array().unwrap().len(), 1);
        assert_eq!(listed["files"][0]["version"], "1.0");
        let open = reg
            .wait_json("/default/px/simple/mixed/", |v| {
                v["files"].as_array().is_some_and(|f| f.len() == 2)
            })
            .await;
        assert_eq!(open["files"].as_array().unwrap().len(), 2);
        reg.get(&file_path("px", "mixed", "2.0")).await;
        reg.wait_file_state("px", "mixed", "2.0", "rejected").await;
        reg.wait_json("/default/px/simple/mixed/", |v| {
            v["files"].as_array().is_some_and(|f| f.len() == 1)
        })
        .await;
        let root = reg
            .wait_json("/default/px/simple/", |v| {
                v["packages"].as_array().is_some_and(|p| !p.is_empty())
            })
            .await;
        assert!(
            root["packages"]
                .as_array()
                .unwrap()
                .contains(&json!("mixed"))
        );
        // A proxy's observation day is its first upstream observation.
        let px = reg.get("/api/v1/orgs/default/repos/px").await.json();
        assert!(px["effective"]["observed_from"].is_string());
        reg.stop().await;
        up.stop();
    }
}

/// A hosted upload still publishes only after its scan (INV-4 unchanged).
#[tokio::test(flavor = "multi_thread")]
async fn hosted_uploads_still_wait_for_their_scan() {
    let reg = start(Backend::Sqlite).await;
    reg.repo("stubs").await;
    let r = reg
        .upload(
            "stubs",
            "slowpoke",
            "1.0",
            registry_testkit::stub_archive("slowpoke", "1.0", None, Some(800)),
        )
        .await;
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    let early = reg
        .get("/default/stubs/files/slowpoke/1.0/slowpoke-1.0.tar.gz")
        .await;
    assert_eq!(early.status, StatusCode::NOT_FOUND, "not before published");
    reg.wait_state(&id, "published").await;
    let late = reg
        .get("/default/stubs/files/slowpoke/1.0/slowpoke-1.0.tar.gz")
        .await;
    assert_eq!(late.status, StatusCode::OK);
    reg.stop().await;
}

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
        let scans = reg
            .wait_jobs("scan", |j| j.first().is_some_and(|s| s["state"] == "done"))
            .await;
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
        // Quarantined files leave the upstream-mode listing (re-rendered
        // by a background index.render job, so wait for it).
        let mut doc = reg.get("/default/px/simple/never/").await;
        for _ in 0..200 {
            if doc.status == StatusCode::NOT_FOUND {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
            doc = reg.get("/default/px/simple/never/").await;
        }
        assert_eq!(doc.status, StatusCode::NOT_FOUND, "{:?}", doc.json());
        reg.stop().await;
        up.stop();
    }
}

/// Polls a seed until it is done or failed.
async fn wait_seed(reg: &Reg, repo: &str, id: &str) -> Value {
    let path = format!("/api/v1/orgs/default/repos/{repo}/seeds/{id}");
    for _ in 0..1200 {
        let v = reg.admin_get(&path).await.json();
        if v["state"] == "done" || v["state"] == "failed" {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "seed {id} never ended: {}",
        reg.admin_get(&path).await.json()
    );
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
                    as_of: None,
                },
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(out["state"], "done", "the CLI follows the seed to its end");
        assert_eq!(out["enqueued"], 1, "{out}");
        assert_eq!(out["unknown"], json!(["missing==9"]));
        assert_eq!(
            (out["total"].clone(), out["processed"].clone()),
            (json!(2), json!(2))
        );
        let d = reg
            .wait_file_state("px", "locked", "1.0", "published")
            .await;
        let staged = reg
            .events(0)
            .await
            .into_iter()
            .find(|e| e["type"] == "artifact.staged" && e["payload"]["decision_id"] == d["id"])
            .unwrap();
        assert_eq!(staged["payload"]["source"], "seed", "the seed's own label");
        assert!(
            reg.files("px", "locked")
                .await
                .iter()
                .all(|d| d["artifact"]["version"] != "2.0"),
            "only the locked version"
        );
        let r = reg.get(&file_path("px", "locked", "1.0")).await;
        assert_eq!(r.status, StatusCode::OK);

        // Seed the top N: the stub upstream's root lists its packages. The
        // answer comes at once; the work runs as jobs.
        let r = reg
            .post("/api/v1/orgs/default/repos/px/seeds", json!({ "top": 3 }))
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
        let started = r.json();
        assert_eq!(started["state"], "queued", "{started}");
        assert_eq!(started["total"], Value::Null);
        let id = started["id"].as_str().unwrap().to_owned();
        assert_eq!(
            r.header("location"),
            Some(format!("/api/v1/orgs/default/repos/px/seeds/{id}").as_str())
        );
        let started_event = reg
            .events(0)
            .await
            .into_iter()
            .find(|e| e["type"] == "seed.started" && e["subject"]["id"] == id.as_str())
            .unwrap();
        assert_eq!(started_event["principal"]["kind"], "bootstrap_admin");
        assert_eq!(started_event["payload"]["top"], 3);
        let done = wait_seed(&reg, "px", &id).await;
        assert_eq!(done["state"], "done", "{done}");
        assert_eq!(done["total"], 3, "demo, locked, popular");
        reg.wait_file_state("px", "popular", "3.0", "published")
            .await;
        let r = reg.get(&file_path("px", "popular", "3.0")).await;
        assert_eq!(r.status, StatusCode::OK);
        // The story 1.2 path still starts a seed.
        let r = reg
            .post(
                "/api/v1/orgs/default/repos/px/seed",
                json!({ "packages": [{ "name": "popular" }] }),
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
        let again = wait_seed(&reg, "px", r.json()["id"].as_str().unwrap()).await;
        assert_eq!(
            (again["enqueued"].clone(), again["already_known"].clone()),
            (json!(0), json!(1))
        );
        // A seed is read in its own repository only.
        reg.repo("hosted").await;
        for path in [
            format!("/api/v1/orgs/default/repos/hosted/seeds/{id}"),
            "/api/v1/orgs/default/repos/px/seeds/not-a-seed".to_owned(),
            format!(
                "/api/v1/orgs/default/repos/px/seeds/{}",
                registry_types::id::RowId::new()
            ),
        ] {
            let r = reg.admin_get(&path).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        }
        assert_eq!(
            reg.get(&format!("/api/v1/orgs/default/repos/px/seeds/{id}"))
                .await
                .status,
            StatusCode::UNAUTHORIZED,
            "admin only"
        );

        // Seeding is for proxies only.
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

/// A scanner in the server that cannot write its copy of a file scans
/// nothing: nothing is served unscanned for it, what `serve_then_scan` gave
/// out before is withdrawn, and the dead job names the directory, which a
/// client is not told.
#[tokio::test(flavor = "multi_thread")]
async fn a_scanner_that_cannot_write_withdraws_and_says_why() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        // Fast retries, and leases that a busy machine keeps.
        let jobs = FAST_JOBS.replacen("lease_ttl = \"400ms\"", "lease_ttl = \"30s\"", 1);
        let text = common::config_text_timed(b, dir.path(), common::STUB_SCANNER, &jobs).await;
        let reg = common::start_text(b, dir, &text).await;
        let up = StubUpstream::start().await;
        let tmp = reg.state().config.data.dir.join("tmp");
        std::fs::remove_dir(&tmp).unwrap();
        std::fs::write(&tmp, "a file in its place").unwrap();
        for (repo, config, at_once) in [
            ("px", json!({}), false),
            ("lax", json!({ "allow_unscanned": true }), false),
            (
                "open",
                json!({ "first_fetch": { "serve_then_scan": true } }),
                true,
            ),
        ] {
            let bytes = up.add_stub(repo, "1.0", None, 0);
            reg.proxy(repo, &up.url, config).await;
            let path = file_path(repo, repo, "1.0");
            let r = reg.get(&path).await;
            assert_eq!(r.status == StatusCode::OK, at_once, "{b:?} {repo}");
            assert_eq!(r.body == bytes, at_once, "{b:?} {repo}");
            let d = reg.wait_file_state(repo, repo, "1.0", "quarantined").await;
            assert_eq!(d["reason"], "lifecycle.scanner_unavailable", "{b:?}");
            let r = reg.get(&path).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{b:?} {repo}");
            // Administrators of the installation alone see the reason.
            let said = String::from_utf8_lossy(&r.body).into_owned();
            assert!(!said.contains(&*tmp.to_string_lossy()), "{said}");
        }
        let scans = reg.jobs("scan").await;
        assert_eq!(scans.len(), 3);
        for scan in scans {
            assert_eq!(scan["state"], "dead");
            let why = scan["last_error"].as_str().unwrap();
            assert!(why.starts_with("stub.blob_unreadable: "), "{why}");
            assert!(why.contains(&*tmp.to_string_lossy()), "{why}");
        }
        std::fs::remove_file(&tmp).unwrap();
        let bytes = up.add_stub("later", "1.0", None, 0);
        let path = file_path("px", "later", "1.0");
        reg.get(&path).await;
        reg.wait_file_state("px", "later", "1.0", "published").await;
        assert_eq!(reg.get(&path).await.body, bytes, "{b:?}");
        assert_eq!(tmp.read_dir().unwrap().count(), 0, "nothing is left");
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
        // AD-53: fail-open bytes are logged with the digest the upstream
        // announced (no decision yet): the anonymous download is counted,
        // an authenticated one is a row naming the serving repository.
        let digest = format!("sha256:{}", common::sha256_hex(&bytes));
        let mut aggs = Value::Null;
        for _ in 0..100 {
            aggs = reg
                .admin_get(&format!("/api/v1/downloads?digest={digest}"))
                .await
                .json()["aggregates"]
                .clone();
            if aggs.as_array().is_some_and(|a| !a.is_empty()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(aggs[0]["count"], 1, "{b:?}: {aggs}");
        assert_eq!(aggs[0]["repo"], "px");
        assert_eq!(aggs[0]["decision_id"], Value::Null);
        let logged = up.add_stub("logged", "1.0", None, 0);
        let r = reg.admin_get(&file_path("px", "logged", "1.0")).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, logged);
        let ld = format!("sha256:{}", common::sha256_hex(&logged));
        let rows = reg
            .admin_get(&format!("/api/v1/downloads?digest={ld}&aggregates=false"))
            .await
            .json();
        let rows = rows["items"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{b:?}: {rows:?}");
        assert_eq!(rows[0]["served_repo"], "px");
        assert_eq!(rows[0]["decision_id"], Value::Null);
        assert_eq!(rows[0]["digest"], ld.as_str());
        // An upstream that announces no digest: the anonymous download
        // cannot be counted, so it is a row (never dropped).
        up.add_stub("hidden", "1.0", None, 0);
        up.hide_digest("hidden-1.0.tar.gz");
        assert_eq!(
            reg.get(&file_path("px", "hidden", "1.0")).await.status,
            StatusCode::OK
        );
        let rows = reg
            .admin_get("/api/v1/downloads?repo=default/px&aggregates=false")
            .await
            .json();
        let anon: Vec<&Value> = rows["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["principal"]["kind"] == "anonymous")
            .collect();
        assert_eq!(anon.len(), 1, "{b:?}: {rows}");
        assert_eq!(anon[0]["path"], "files/hidden/1.0/hidden-1.0.tar.gz");
        assert_eq!(anon[0]["digest"], Value::Null);

        // A HEAD costs the upstream nothing: the only GET is the gate's.
        up.add_stub("head", "1.0", None, 0);
        let hits = up.file_hits();
        let r = reg
            .send(
                reg.http
                    .head(format!("{}{}", reg.base, file_path("px", "head", "1.0"))),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(r.body.is_empty());
        reg.wait_file_state("px", "head", "1.0", "published").await;
        assert_eq!(up.file_hits() - hits, 1, "the fetch's GET only");

        // Bytes that are not what the upstream announced are cut off
        // before their end: the client never holds the whole body.
        up.add_stub("forged", "1.0", None, 0);
        up.lie_about("forged-1.0.tar.gz");
        let r = reg
            .http
            .get(format!("{}{}", reg.base, file_path("px", "forged", "1.0")))
            .send()
            .await;
        match r {
            // The connection may close before the head is even read.
            Err(_) => {}
            Ok(r) => assert!(r.bytes().await.is_err(), "the body is aborted"),
        }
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
        // A virtual holds nothing of its own to scan: it saves over an
        // unscanned member without declaring allow_unscanned itself.
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "v", "kind": "virtual", "repo_type": "stub",
                        "config": { "members": ["open"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(r.json()["effective"]["fail_open"], false);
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
        assert_eq!(r.status, StatusCode::CREATED, "virtuals since story 1.3");
        let r = reg
            .put(
                "/default/virt/upload/x/1.0/x-1.0.tar.gz",
                registry_testkit::stub_archive("x", "1.0", None, None),
                &[],
            )
            .await;
        assert_eq!(
            r.json()["code"],
            "repo.kind_mismatch",
            "no uploads to a virtual"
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
        // A seed whose top list the upstream cannot give fails, and says
        // why; it was answered without the upstream.
        let r = reg
            .post("/api/v1/orgs/default/repos/px/seeds", json!({ "top": 2 }))
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
        let failed = wait_seed(&reg, "px", r.json()["id"].as_str().unwrap()).await;
        assert_eq!(failed["state"], "failed", "{failed}");
        assert_eq!(failed["error"], "proxy.upstream_unreachable");
        up.set_down(false);

        // scanned_only lists published files only; a denied file leaves an
        // upstream-mode listing. Policy findings are held for review by
        // default (story 3.4 review F33, owner decision); px denies them,
        // as a repository may.
        let r = reg
            .send(
                reg.http
                    .put(format!("{}/api/v1/orgs/default/repos/px/policy", reg.base))
                    .bearer_auth(&reg.token)
                    .header("content-type", "application/toml")
                    .body("api = 1\n[other_findings]\npolicy = \"deny\"\n"),
            )
            .await;
        assert!(r.status.is_success(), "{}", r.json());
        up.add_stub("mixed", "1.0", None, 0);
        up.add_stub("mixed", "2.0", Some("findings"), 0);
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
        // Its finding (kind policy) holds it for review (story 3.4 review
        // F33): never served.
        let r = reg.get(&file_path("strict", "mixed", "2.0")).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
        assert_eq!(r.json()["code"], "artifact.awaiting_review");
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

/// G1 and F2: a first request lifts a pre-scan's scans to first-fetch
/// priority, whether the scans exist already or the pre-scan's fetch is
/// still running when the request comes (its scans then start at 0).
#[tokio::test(flavor = "multi_thread")]
async fn a_first_request_lifts_a_prescans_scans() {
    for b in backends() {
        // No adapter: scans stay queued, so their priority can be read.
        let (reg, up) = start_proxy_registry(b, FAST_JOBS).await;
        up.add_stub("early", "1.0", None, 0);
        up.add_stub("inflight", "1.0", None, 0);
        reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "1s" } }))
            .await;

        // The pre-scan's scans exist (priority 50) before the request.
        let r = reg.get("/default/px/simple/early/").await;
        assert_eq!(r.status, StatusCode::OK);
        reg.wait_file_state("px", "early", "1.0", "scanning").await;
        assert_eq!(scan_priorities(&reg).await, vec![50]);
        let r = reg.get(&file_path("px", "early", "1.0")).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "no adapter");
        assert_eq!(scan_priorities(&reg).await, vec![0], "lifted");

        // The pre-scan's fetch is still reading the upstream when the
        // request comes: the scans it then creates start at 0.
        up.set_file_delay(1500);
        let r = reg.get("/default/px/simple/inflight/").await;
        assert_eq!(r.status, StatusCode::OK);
        for _ in 0..400 {
            if reg
                .jobs("proxy.fetch")
                .await
                .iter()
                .any(|j| j["state"] == "leased" && j["priority"] == 50)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let r = reg.get(&file_path("px", "inflight", "1.0")).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            reg.files("px", "inflight").await.is_empty(),
            "returned before the fetch ended"
        );
        reg.wait_file_state("px", "inflight", "1.0", "scanning")
            .await;
        assert_eq!(
            scan_priorities(&reg).await,
            vec![0, 0],
            "both at first-fetch priority"
        );
        reg.stop().await;
        up.stop();
    }
}

/// The priorities of every scan job, sorted.
async fn scan_priorities(reg: &Reg) -> Vec<i64> {
    let mut p: Vec<i64> = reg
        .jobs("scan")
        .await
        .iter()
        .map(|j| j["priority"].as_i64().unwrap())
        .collect();
    p.sort_unstable();
    p
}

/// G4: a held request is woken by the decision change itself, not by its
/// poll: with `events.follow_interval` at 10 s, a 1 s scan is still served
/// within 3 s.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_request_wakes_on_the_decision_not_the_poll() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, "[events]\nfollow_interval = \"10s\"\n").await;
        let _adapter = reg.spawn_adapter();
        let bytes = up.add_stub("woken", "1.0", None, 1000);
        reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "30s" } }))
            .await;
        let t0 = Instant::now();
        let r = reg.get(&file_path("px", "woken", "1.0")).await;
        let took = t0.elapsed();
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
        assert_eq!(r.body, bytes);
        assert!(
            took < Duration::from_secs(3),
            "woken at publication ({took:?})"
        );
        reg.stop().await;
        up.stop();
    }
}

/// G6 and F1: a package is read upstream at most every 2 s for requests
/// of files it does not list, and at most once per metadata TTL for its
/// index, whether the upstream has it or not.
#[tokio::test(flavor = "multi_thread")]
async fn upstream_reads_are_throttled_for_known_and_unknown_packages() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, "").await;
        up.add_stub("known", "1.0", None, 0);
        reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "2s" } }))
            .await;
        assert_eq!(
            reg.get("/default/px/simple/known/").await.status,
            StatusCode::OK
        );

        // A missing version of a known package, twice at once.
        let hits = up.doc_hits();
        for _ in 0..2 {
            let r = reg.get(&file_path("px", "known", "9.9")).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND);
        }
        assert!(up.doc_hits() - hits <= 1, "{}", up.doc_hits() - hits);

        // A package the upstream does not have: one read, then nothing.
        let hits = up.doc_hits();
        for _ in 0..3 {
            let r = reg.get(&file_path("px", "ghost", "1.0")).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND);
            assert_eq!(r.json()["code"], "artifact.not_found");
        }
        assert_eq!(
            up.doc_hits() - hits,
            1,
            "the 2 s gap holds for an absent package"
        );
        for _ in 0..3 {
            let r = reg.get("/default/px/simple/ghost/").await;
            assert_eq!(r.status, StatusCode::NOT_FOUND);
        }
        assert_eq!(up.doc_hits() - hits, 1, "and so does the metadata TTL");

        // After the gap a new request asks again: it may have appeared.
        up.add_stub("ghost", "1.0", None, 0);
        tokio::time::sleep(Duration::from_millis(2100)).await;
        let r = reg.get(&file_path("px", "ghost", "1.0")).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.json());
        assert_eq!(up.doc_hits() - hits, 2);
        reg.stop().await;
        up.stop();
    }
}

/// R23: a request after a dead fetch tries the upstream again; and the
/// hold covers a slow upstream metadata read, whose fetch is queued when
/// it ends.
#[tokio::test(flavor = "multi_thread")]
async fn dead_fetches_rearm_and_the_hold_covers_metadata() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, FAST_JOBS).await;
        let _adapter = reg.spawn_adapter();
        let bytes = up.add_stub("flaky", "1.0", None, 0);
        reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "5s" } }))
            .await;
        up.set_files_down(true);
        let r = reg.get(&file_path("px", "flaky", "1.0")).await;
        assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{:?}", r.json());
        assert_eq!(r.json()["code"], "proxy.upstream_unreachable");
        let dead = reg.jobs("proxy.fetch").await;
        assert_eq!(dead[0]["state"], "dead");
        // Viewing the index does not re-arm it (the pre-scan leaves a dead
        // fetch to a first request); a request does.
        let hits = up.file_hits();
        assert_eq!(
            reg.get("/default/px/simple/flaky/").await.status,
            StatusCode::OK
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(reg.jobs("proxy.fetch").await[0]["state"], "dead");
        assert_eq!(up.file_hits(), hits, "no upstream GET from a view");
        up.set_files_down(false);
        let r = reg.get(&file_path("px", "flaky", "1.0")).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
        assert_eq!(r.body, bytes, "re-armed and fetched");

        // The package document takes longer than the hold.
        up.add_stub("slowdoc", "1.0", None, 0);
        up.set_doc_delay(2500);
        reg.proxy("short", &up.url, json!({ "first_fetch": { "hold": "1s" } }))
            .await;
        let t0 = Instant::now();
        let r = reg.get(&file_path("short", "slowdoc", "1.0")).await;
        let took = t0.elapsed();
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.json());
        assert_eq!(r.json()["detail"]["held"], false);
        assert!(
            took < Duration::from_millis(2000),
            "the hold, not the read ({took:?})"
        );
        up.set_doc_delay(0);
        // The read went on, and queued the fetch the request asked for.
        reg.wait_file_state("short", "slowdoc", "1.0", "published")
            .await;
        let r = reg.get(&file_path("short", "slowdoc", "1.0")).await;
        assert_eq!(r.status, StatusCode::OK);
        reg.stop().await;
        up.stop();
    }
}

/// The stub type, rendering each file's size and facts into its package
/// document too, so a test can read them.
struct Telling(registry_testkit::StubType);

impl registry_repo::types::RepoType for Telling {
    fn manifest(&self) -> &registry_repo::types::Manifest {
        self.0.manifest()
    }
    fn routes(&self) -> &[registry_repo::types::Route] {
        self.0.routes()
    }
    fn normalise_name(&self, raw: &str) -> Result<String, registry_repo::types::TypeError> {
        self.0.normalise_name(raw)
    }
    fn validate(
        &self,
        input: &registry_repo::types::UploadInput,
        archive: &registry_repo::types::ArchiveReader,
    ) -> Result<registry_repo::types::ValidatedArtifact, registry_repo::types::TypeError> {
        self.0.validate(input, archive)
    }
    fn facts(
        &self,
        a: &registry_repo::types::ValidatedArtifact,
        archive: &registry_repo::types::ArchiveReader,
    ) -> Result<Value, registry_repo::types::TypeError> {
        self.0.facts(a, archive)
    }
    fn render_package(
        &self,
        ctx: &registry_repo::types::RenderCtx,
        package: &str,
        files: &[registry_repo::types::MemberFileView],
    ) -> Result<Vec<registry_repo::types::Doc>, registry_repo::types::TypeError> {
        let body = json!({
            "name": package,
            "files": files.iter().map(|f| json!({
                "version": f.version,
                "sha256": f.digest.map(|d| d.hex()),
                "size": f.size,
                "facts": f.facts,
            })).collect::<Vec<_>>(),
        });
        let mut docs = self.0.render_package(ctx, package, files)?;
        docs[0].bytes = serde_json::to_vec(&body).unwrap();
        Ok(docs)
    }
    fn render_root(
        &self,
        ctx: &registry_repo::types::RenderCtx,
        packages: &[String],
    ) -> Result<Vec<registry_repo::types::Doc>, registry_repo::types::TypeError> {
        self.0.render_root(ctx, packages)
    }
    fn package_doc_keys(&self, package: &str) -> Vec<(String, String)> {
        self.0.package_doc_keys(package)
    }
    fn shape_error(&self, e: &registry_types::Error) -> registry_repo::types::ShapedError {
        self.0.shape_error(e)
    }
    fn upstream(&self) -> Option<&dyn registry_repo::types::UpstreamCodec> {
        self.0.upstream()
    }
}

/// I1: the edges of the `upstream` index mode: a file whose upstream
/// announces no digest is listed with none and its bytes stay gated (story
/// 4.2 crit 6, deferred from story 1.2); a file known only
/// upstream is listed with size 0 and no facts; a file waiting for review
/// stays listed but serves no bytes.
#[tokio::test(flavor = "multi_thread")]
async fn the_upstream_index_mode_at_its_edges() {
    use registry_store::{LifecycleRepo, MembershipOp, Outbox, TransitionWrite};
    use registry_types::DecisionState;
    for b in backends() {
        let mut types = registry_repo::TypeRegistry::new();
        types.register(std::sync::Arc::new(Telling(
            registry_testkit::StubType::new(),
        )));
        let up = StubUpstream::start().await;
        let dir = tempfile::tempdir().unwrap();
        let text =
            common::config_text_timed(b, dir.path(), common::EXTERNAL_STUB_SCANNER, FAST_JOBS)
                .await;
        let reg = common::start_text_with_types(b, dir, &text, types).await;
        let one = up.add_stub("edge", "1.0", None, 0);
        up.add_stub("edge", "2.0", None, 0);
        up.add_stub("edge", "3.0", None, 0);
        up.hide_digest("edge-2.0.tar.gz");
        reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "0s" } }))
            .await;
        // Waited for, not read once: a busy store answers a read 503
        // (`store.unavailable`) and the next one serves the document.
        let doc = reg
            .wait_json("/default/px/simple/edge/", |v| {
                v["files"].as_array().is_some_and(|f| f.len() == 3)
            })
            .await;
        let files = doc["files"].as_array().unwrap().clone();
        let versions: Vec<&str> = files
            .iter()
            .map(|f| f["version"].as_str().unwrap())
            .collect();
        assert_eq!(versions, ["1.0", "2.0", "3.0"], "2.0 announces no digest");
        for f in &files {
            assert_eq!(f["size"], 0, "unknown until fetched");
            assert_eq!(f["facts"], json!({}));
        }
        assert_eq!(files[0]["sha256"], sha256_hex(&one), "the announced digest");
        assert_eq!(files[1]["sha256"], Value::Null, "listed with no digest");
        // Listed, not served: its bytes wait for the gate like any other.
        first_fetch_pending(&reg, &file_path("px", "edge", "2.0")).await;

        // 1.0 is fetched (no adapter: it stays scanning), then waits for
        // review: still listed, no bytes. Only a `proxy.first_fetch_pending`
        // answer queued its fetch: any other 503 (a busy store) did not,
        // so the request is repeated until it did.
        first_fetch_pending(&reg, &file_path("px", "edge", "1.0")).await;
        let d = reg.wait_file_state("px", "edge", "1.0", "scanning").await;
        // The fetch commits the decision before its job is marked done:
        // wait for the job, so no run of it is still in flight when the
        // decision is moved below.
        reg.wait_jobs("proxy.fetch", |jobs| {
            jobs.iter()
                .any(|j| j["payload"]["version"] == "1.0" && j["state"] == "done")
        })
        .await;
        let store = reg.state().store.clone();
        let mut ob = Outbox::new();
        let repo: registry_types::id::RepoId =
            reg.get("/api/v1/orgs/default/repos/px").await.json()["id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
        ob.job(registry_store::kinds::render_job(repo, Some("edge")));
        store
            .transition(
                &[TransitionWrite {
                    decision_id: d["id"].as_str().unwrap().parse().unwrap(),
                    from: DecisionState::Scanning,
                    to: DecisionState::AwaitingReview,
                    reason: None,
                    expected_revision: None,
                    membership: MembershipOp::None,
                    extra: Default::default(),
                }],
                ob,
                registry_types::time::now_ms(),
            )
            .await
            .unwrap();
        reg.state().jobs.notify_enqueued();
        let r = reg.get(&file_path("px", "edge", "1.0")).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.json());
        assert_eq!(r.json()["code"], "artifact.awaiting_review");
        // The move queued a render: read the document once it ran.
        reg.settle().await;
        reg.wait_json("/default/px/simple/edge/", |v| {
            v["files"]
                .as_array()
                .is_some_and(|f| f.iter().any(|f| f["version"] == "1.0"))
        })
        .await;
        reg.stop().await;
        up.stop();
    }
}

/// Requests `path` until it answers `503 proxy.first_fetch_pending`, the
/// answer that queued the file's fetch; a busy store's `503
/// store.unavailable` queued nothing.
async fn first_fetch_pending(reg: &common::Reg, path: &str) {
    for _ in 0..200 {
        let r = reg.get(path).await;
        if r.status == StatusCode::SERVICE_UNAVAILABLE
            && r.json()["code"] == "proxy.first_fetch_pending"
        {
            return;
        }
        assert!(
            r.status == StatusCode::SERVICE_UNAVAILABLE && r.json()["code"] == "store.unavailable",
            "{path}: {} {:?}",
            r.status,
            r.json()
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("{path} never answered proxy.first_fetch_pending");
}

/// I5 (OQ-28): a proxy no required scanner covers is refused unless it
/// declares `allow_unscanned`; then a first fetch publishes unscanned and
/// serves the bytes.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_with_allow_unscanned_serves_its_first_fetch() {
    for b in backends() {
        let up = StubUpstream::start().await;
        let bytes = up.add_stub("bare", "1.0", None, 0);
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), "").await;
        let reg = common::start_text(b, dir, &text).await;
        reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
        let create = |config: Value| json!({ "name": "px", "kind": "proxy", "repo_type": "stub", "config": config });
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                create(json!({ "upstream": { "url": up.url } })),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.json()["code"], "repo.no_required_scanner");
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                create(json!({ "upstream": { "url": up.url }, "allow_unscanned": true })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(r.json()["effective"]["fail_open"], true);
        let r = reg.get(&file_path("px", "bare", "1.0")).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
        assert_eq!(r.body, bytes);
        let d = reg.files("px", "bare").await.remove(0);
        assert_eq!(d["state"], "published");
        let d = reg.decision(d["id"].as_str().unwrap()).await;
        assert_eq!(d["verdicts"], json!([]), "published unscanned");
        reg.stop().await;
        up.stop();
    }
}

/// I2: in `scanned_only` mode, asking for a package's index pre-scans it
/// even though its document does not exist yet, so an index-following
/// client gets it listed once published.
#[tokio::test(flavor = "multi_thread")]
async fn a_scanned_only_index_prescans_before_it_lists_anything() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, "").await;
        let _adapter = reg.spawn_adapter();
        up.add_stub("fresh", "1.0", None, 0);
        reg.proxy(
            "strict",
            &up.url,
            json!({ "proxy": { "index_mode": "scanned_only" } }),
        )
        .await;
        let r = reg.get("/default/strict/simple/fresh/").await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "nothing published yet");
        let listed = reg
            .wait_json("/default/strict/simple/fresh/", |v| v["files"].is_array())
            .await;
        assert_eq!(listed["files"][0]["version"], "1.0");
        let fetch = reg.jobs("proxy.fetch").await.remove(0);
        assert_eq!(fetch["priority"], 50, "a pre-scan, not a first fetch");
        reg.stop().await;
        up.stop();
    }
}

/// R12: a file the upstream stopped listing leaves the observations (and
/// the listing) at the next read; a new upstream URL replaces what the old
/// one listed at once.
#[tokio::test(flavor = "multi_thread")]
async fn observations_follow_the_upstream() {
    for b in backends() {
        let (reg, up) = start_proxy_registry(b, "").await;
        up.add_stub("shrink", "1.0", None, 0);
        up.add_stub("shrink", "2.0", None, 0);
        let created = reg
            .proxy("px", &up.url, json!({ "first_fetch": { "hold": "2s" } }))
            .await;
        let doc = reg.get("/default/px/simple/shrink/").await.json();
        assert_eq!(doc["files"].as_array().unwrap().len(), 2);
        up.remove("shrink", "2.0");
        tokio::time::sleep(Duration::from_millis(2100)).await;
        // A request for a file it does not know reads the package again.
        let r = reg.get(&file_path("px", "shrink", "3.0")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        let r = reg.get(&file_path("px", "shrink", "2.0")).await;
        assert_eq!(
            r.status,
            StatusCode::NOT_FOUND,
            "no longer upstream: {:?}",
            r.json()
        );
        reg.wait_json("/default/px/simple/shrink/", |v| {
            v["files"].as_array().is_some_and(|f| f.len() == 1)
        })
        .await;

        // A new upstream: its own listing, not the old one's, right away.
        let other = StubUpstream::start().await;
        other.add_stub("shrink", "5.0", None, 0);
        let mut config = created["config"].clone();
        config["upstream"]["url"] = json!(other.url);
        let repo = reg.get("/api/v1/orgs/default/repos/px").await.json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/px",
                json!({ "revision": repo["revision"], "config": config }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let doc = reg.get("/default/px/simple/shrink/").await.json();
        let versions: Vec<&str> = doc["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["version"].as_str().unwrap())
            .collect();
        assert_eq!(versions, ["5.0"]);
        let hits = up.file_hits();
        let r = reg.get(&file_path("px", "shrink", "1.0")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "the old upstream's file");
        assert_eq!(up.file_hits(), hits);
        reg.stop().await;
        up.stop();
        other.stop();
    }
}

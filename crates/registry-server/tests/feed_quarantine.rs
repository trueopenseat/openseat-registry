//! Story 3.3 (E03 R7, R8, R9, R12, R13; UJ-4 with the stub type): a
//! malicious-feed update quarantines a published digest on every hosted,
//! virtual and dated path; admins are notified and export who downloaded
//! it; exemptions release a false positive and expire; a clean rescan
//! clears and counts as a false quarantine; admin quarantine and clear;
//! the gate audit proves every served download was backed. On SQLite and
//! on Postgres (`REGISTRY_TEST_POSTGRES_URL`), where criterion 1 runs on
//! three serving replicas. The OSV adapter runs embedded over a feed this
//! test serves; nothing reaches osv.dev or GitHub.

#![cfg(feature = "test-fixtures")]

mod common;

use common::upstream::StubUpstream;
use common::{Backend, Reg, Resp, backends, config_text_timed, start_text_clocked};
use registry_lifecycle::NewVerdict;
use registry_testkit::stub_archive;
use registry_types::time::{Clock, OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const STUB: &str = "application/vnd.openseat.stub.archive";
const DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;

/// Short job and scheduler timings.
const FAST: &str = r#"
[jobs]
poll_interval = "50ms"
backoff_base = "50ms"
backoff_max = "200ms"
lease_ttl = "2s"
[scheduler]
renew_every = "200ms"
tick = "300ms"
"#;

fn midnight() -> i64 {
    parse_utc_date(DAY).unwrap()
}

/// One OSV entry listing `name` of the stub type's ecosystem as malicious.
fn mal_entry(id: &str, name: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": id,
        "summary": format!("Malicious code in {name}"),
        "affected": [{ "package": { "ecosystem": "OpenSeat-Stub", "name": name },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }]
    }))
    .unwrap()
}

/// The malicious-packages feed: one `.json` OSV entry this test changes.
struct Feed {
    url: String,
    body: Arc<Mutex<Vec<u8>>>,
}

impl Feed {
    async fn start() -> Feed {
        use axum::routing::get;
        let body = Arc::new(Mutex::new(mal_entry("MAL-2026-0001", "nothing-here")));
        let served = body.clone();
        let app = axum::Router::new().route(
            "/mal.json",
            get(move || {
                let b = served.lock().unwrap().clone();
                async move { b }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mal.json", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Feed { url, body }
    }

    fn list(&self, entry: Vec<u8>) {
        *self.body.lock().unwrap() = entry;
    }
}

/// `[scanners.osv]`: required, embedded, fed by `feed`.
fn osv_embedded(db: &std::path::Path, feed: &str) -> String {
    format!(
        "[scanners.osv]\nrequired = true\nmedia_types = [\"{STUB}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\nfeeds = [\"{feed}\"]\nrefresh = \"6h\"\n[scanners.osv.settings.ecosystems]\ngeneric = \"OpenSeat-Stub\"\n",
        db.display()
    )
}

/// The same registration served by no worker of this process (the other
/// replicas: the first one's embedded adapter leases for all).
const OSV_ELSEWHERE: &str = "[scanners.osv]\nrequired = true\nmedia_types = [\"application/vnd.openseat.stub.archive\"]\negress = \"metadata\"\n";

/// The embedded required stub (exemption, review and gate scenarios).
const STUB_SCANNERS: &str = r#"
[scanners.stub]
required = true
media_types = ["application/vnd.openseat.stub.archive"]
embedded = true
egress = "none"
"#;

async fn start_clocked(b: Backend, scanners: &str, at: i64) -> (Reg, Arc<OffsetClock>, String) {
    let dir = tempfile::tempdir().unwrap();
    let text = config_text_timed(b, dir.path(), scanners, FAST).await;
    let clock = Arc::new(OffsetClock::at(at));
    let reg = start_text_clocked(
        b,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    (reg, clock, text)
}

/// As [`start_clocked`], with a `public_url` every replica shares.
async fn start_clocked_at_url(
    b: Backend,
    scanners: &str,
    at: i64,
) -> (Reg, Arc<OffsetClock>, String) {
    let dir = tempfile::tempdir().unwrap();
    let text = config_text_timed(b, dir.path(), scanners, FAST)
        .await
        .replacen(
            "listen = \"127.0.0.1:0\"",
            "listen = \"127.0.0.1:0\"\npublic_url = \"http://registry.test\"",
            1,
        );
    let clock = Arc::new(OffsetClock::at(at));
    let reg = start_text_clocked(
        b,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    (reg, clock, text)
}

async fn hosted(reg: &Reg, name: &str, visibility: &str, config: Value) {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "hosted", "repo_type": "stub",
                    "visibility": visibility, "config": config }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

async fn upload(
    reg: &Reg,
    repo: &str,
    name: &str,
    version: &str,
    bytes: Vec<u8>,
) -> (String, String) {
    let r = reg.upload(repo, name, version, bytes).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    (
        r.json()["decision_id"].as_str().unwrap().to_owned(),
        r.json()["digest"].as_str().unwrap().to_owned(),
    )
}

/// The decision once `check` holds (up to 30 s: feed refresh, epoch,
/// fan-out and rescan run in between).
async fn wait_decision(reg: &Reg, id: &str, what: &str, check: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..1200 {
        let d = reg.decision(id).await;
        if check(&d) {
            return d;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{id} never {what}: {}", reg.decision(id).await);
}

async fn events_of(reg: &Reg, after: i64, ty: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut cursor = after;
    loop {
        let page = reg.events(cursor).await;
        let Some(last) = page.last() else { return out };
        cursor = last["seq"].as_i64().unwrap();
        out.extend(page.into_iter().filter(|e| e["type"] == ty));
    }
}

/// A user bound to `role` on `resource`, and a personal token of theirs
/// with `grants`: (user id, binding id, token).
async fn person(
    reg: &Reg,
    login: &str,
    role: &str,
    resource: &str,
    grants: &[(&str, &str)],
) -> (String, String, String) {
    let u = reg.post("/api/v1/users", json!({ "login": login })).await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.json());
    let id = u.json()["id"].as_str().unwrap().to_owned();
    let b = reg
        .post(
            &format!("/api/v1/users/{id}/roles"),
            json!({ "role": role, "resource": resource }),
        )
        .await;
    assert!(b.status.is_success(), "{}", b.json());
    let binding = b.json()["id"].as_str().unwrap_or_default().to_owned();
    let grants: Vec<Value> = grants
        .iter()
        .map(|(a, r)| json!({ "action": a, "resource": r }))
        .collect();
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": login, "owner": id, "grants": grants }),
        )
        .await;
    assert!(t.status.is_success(), "{}", t.json());
    (id, binding, t.json()["token"].as_str().unwrap().to_owned())
}

async fn send(
    reg: &Reg,
    method: reqwest::Method,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Resp {
    let mut rb = reg.http.request(method, format!("{}{path}", reg.base));
    if let Some(t) = token {
        rb = rb.bearer_auth(t);
    }
    if let Some(b) = body {
        rb = rb.json(&b);
    }
    reg.send(rb).await
}

fn refused(r: &Resp, status: StatusCode, code: &str) {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["code"], code, "{}", r.json());
}

/// Refreshes every embedded OSV adapter of `reg` now (its feeds are
/// fetched again; the run loop announces the new epoch).
async fn refresh_feeds(reg: &Reg) {
    let adapters = reg.state().embedded_osv.lock().unwrap().clone();
    assert!(!adapters.is_empty(), "an embedded OSV adapter runs");
    for a in adapters {
        tokio::task::spawn_blocking(move || a.refresh())
            .await
            .unwrap()
            .unwrap();
    }
}

/// Crit 1 and 2 (UJ-4): a malicious-feed update quarantines a digest
/// published in a public hosted repository, through a public virtual and
/// in a closed dated view, and in a private repository; downloads answer
/// 403 on every path (401 first for an unauthorised caller of the private
/// one); the dated index still lists it; admins are notified; the
/// evidence export lists every logged download, the anonymous counts and
/// the decision history. On Postgres, three serving replicas: none serves
/// the digest once the quarantine committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crit1_crit2_a_feed_hit_quarantines_everywhere_and_admins_export_the_evidence() {
    for b in backends() {
        let feed = Feed::start().await;
        let db = tempfile::tempdir().unwrap();
        let scanners = osv_embedded(db.path(), &feed.url);
        // Replicas of one install share its public URL (dated views are
        // keyed by the render context, which names it).
        let scanners = format!(
            "{scanners}
"
        );
        let (reg, clock, text) = start_clocked_at_url(b, &scanners, midnight() + 22 * HOUR).await;
        // Postgres: two more serving replicas on the same database.
        let mut others = Vec::new();
        if b == Backend::Postgres {
            let elsewhere = text.replace(&scanners, OSV_ELSEWHERE);
            for _ in 0..2 {
                let c = registry_server::config::parse(&elsewhere).unwrap();
                others.push(
                    registry_server::start_with_clock(
                        c,
                        registry_server::app::type_registry(),
                        clock.clone(),
                    )
                    .await
                    .unwrap(),
                );
            }
        }
        let remotes: Vec<Reg> = others
            .iter()
            .map(|r| Reg::remote(&format!("http://{}", r.addr), &reg.token, b))
            .collect();
        let replicas: Vec<&Reg> = std::iter::once(&reg).chain(remotes.iter()).collect();

        hosted(&reg, "apps", "public", json!({})).await;
        hosted(&reg, "secret", "private", json!({})).await;
        let v = reg.create_virtual("pub", &["apps"], json!({})).await;
        assert_eq!(v.status, StatusCode::CREATED, "{}", v.json());
        let bytes = stub_archive("uj4", "1.0", None, None);
        let (id, digest) = upload(&reg, "apps", "uj4", "1.0", bytes.clone()).await;
        let (secret_id, secret_digest) = upload(&reg, "secret", "uj4", "1.0", bytes).await;
        assert_eq!(digest, secret_digest, "the same bytes in both");
        let d = reg.wait_state(&id, "published").await;
        assert!(
            d["policy_revision"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
        reg.wait_state(&secret_id, "published").await;
        // Yesterday closes with the file listed.
        clock.set(midnight() + DAY_MS + HOUR);
        upload(
            &reg,
            "apps",
            "later",
            "1.0",
            stub_archive("later", "1.0", None, None),
        )
        .await;
        reg.wait_closed(DAY).await;

        let hosted_path = "/default/apps/files/uj4/1.0/uj4-1.0.tar.gz";
        let virtual_path = "/default/pub/files/uj4/1.0/uj4-1.0.tar.gz";
        let dated_path = format!("/default/apps@{DAY}/files/uj4/1.0/uj4-1.0.tar.gz");
        let dated_index = format!("/default/apps@{DAY}/simple/uj4/");
        let secret_path = "/default/secret/files/uj4/1.0/uj4-1.0.tar.gz";
        // Downloaded earlier: by two tokens, and anonymously.
        let (alice, _, alice_tok) = person(
            &reg,
            "alice",
            "reader",
            "default/apps",
            &[("read", "default/apps")],
        )
        .await;
        let (bob, _, bob_tok) = person(
            &reg,
            "bob",
            "reader",
            "default/apps",
            &[("read", "default/apps")],
        )
        .await;
        for (t, path) in [(&alice_tok, hosted_path), (&bob_tok, virtual_path)] {
            let r = send(&reg, reqwest::Method::GET, path, Some(t), None).await;
            assert_eq!(r.status, StatusCode::OK, "{path}");
        }
        for path in [hosted_path, hosted_path, dated_path.as_str()] {
            assert_eq!(reg.get(path).await.status, StatusCode::OK, "{path}");
        }
        assert_eq!(reg.admin_get(secret_path).await.status, StatusCode::OK);
        // Every replica served it before the feed hit (whatever it might
        // cache is warm; review G1, G2).
        reg.settle().await;
        for r in &replicas {
            for path in [hosted_path, virtual_path, dated_path.as_str()] {
                assert_eq!(r.get(path).await.status, StatusCode::OK, "{path}");
            }
            assert_eq!(r.get(&dated_index).await.status, StatusCode::OK);
        }

        // The feed lists the package; the adapter reads it, announces the
        // new epoch, and the rescan quarantines every decision.
        let seq = reg.last_seq().await;
        feed.list(mal_entry("MAL-2026-3301", "uj4"));
        refresh_feeds(&reg).await;
        let q = wait_decision(&reg, &id, "quarantined", |d| d["state"] == "quarantined").await;
        // No replica serves it once the quarantine committed (the gate
        // reads the store; nothing caches a decision).
        for r in &replicas {
            for path in [hosted_path, virtual_path, dated_path.as_str()] {
                let resp = r.get(path).await;
                refused(&resp, StatusCode::FORBIDDEN, "artifact.quarantined");
                assert_eq!(
                    resp.json()["detail"]["reason"],
                    "policy.malicious",
                    "{path}"
                );
                assert_eq!(resp.json()["detail"]["digest"], digest.as_str());
            }
            // INV-7: the private repository answers 401 before anything.
            assert_eq!(r.get(secret_path).await.status, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(q["reason"], "policy.malicious");
        let s = wait_decision(&reg, &secret_id, "quarantined", |d| {
            d["state"] == "quarantined"
        })
        .await;
        assert_eq!(s["reason"], "policy.malicious");
        refused(
            &reg.admin_get(secret_path).await,
            StatusCode::FORBIDDEN,
            "artifact.quarantined",
        );
        // The index is history: the dated view still lists the file, on
        // every replica, at once (no settle, no retry; review G2).
        for r in &replicas {
            let idx = r.get(&dated_index).await;
            assert_eq!(
                idx.status,
                StatusCode::OK,
                "{}",
                String::from_utf8_lossy(&idx.body)
            );
            assert!(
                String::from_utf8_lossy(&idx.body).contains("uj4-1.0.tar.gz"),
                "{}",
                String::from_utf8_lossy(&idx.body)
            );
        }
        // Membership closed; the epoch change, its rescan and the
        // quarantines are events; admins are notified of both repositories.
        let epochs = events_of(&reg, seq, "scanner.epoch_changed").await;
        assert_eq!(epochs.len(), 1, "{epochs:?}");
        assert!(epochs[0]["payload"]["rescan_run"].is_string());
        let removed = events_of(&reg, seq, "membership.removed").await;
        assert!(
            removed
                .iter()
                .any(|e| e["payload"]["decision_id"] == id.as_str()
                    && e["payload"]["cause"] == "quarantined"),
            "{removed:?}"
        );
        let rescans: Vec<Value> = reg
            .jobs("scan")
            .await
            .into_iter()
            .filter(|j| {
                j["payload"]["cause"] == "rescan" && j["payload"]["digest"] == digest.as_str()
            })
            .collect();
        assert!(!rescans.is_empty());
        assert!(rescans.iter().all(|j| j["priority"] == 80));
        let feed_items = reg
            .admin_get(&format!("/api/v1/notifications?after={seq}"))
            .await
            .json()["items"]
            .as_array()
            .cloned()
            .unwrap();
        let quarantined: Vec<&Value> = feed_items
            .iter()
            .filter(|e| e["type"] == "decision.quarantined")
            .collect();
        assert_eq!(quarantined.len(), 2, "{feed_items:?}");
        for e in &quarantined {
            assert_eq!(e["digest"], digest.as_str());
            assert_eq!(e["reason"], "policy.malicious");
        }
        let repos: std::collections::BTreeSet<&str> = quarantined
            .iter()
            .map(|e| e["repo_id"].as_str().unwrap())
            .collect();
        assert_eq!(repos.len(), 2, "both repositories are named");
        assert!(
            feed_items
                .iter()
                .any(|e| e["type"] == "scanner.epoch_changed")
        );

        // Crit 2: who downloaded it, as evidence.
        let who = reg
            .wait_json_admin(&format!("/api/v1/downloads?digest={digest}"), |v| {
                !v["aggregates"].as_array().unwrap().is_empty()
            })
            .await;
        let principals: std::collections::BTreeSet<String> = who["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["principal"]["id"].as_str().map(str::to_owned))
            .collect();
        assert!(
            principals.contains(&alice) && principals.contains(&bob),
            "{who}"
        );
        let ev = reg
            .admin_get(&format!("/api/v1/digests/{digest}/evidence"))
            .await;
        assert_eq!(ev.status, StatusCode::OK);
        assert_eq!(ev.header("content-type"), Some("application/x-ndjson"));
        let lines: Vec<Value> = String::from_utf8_lossy(&ev.body)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines[0]["kind"], "digest");
        assert_eq!(lines[0]["decisions"].as_array().unwrap().len(), 2);
        let kinds = |k: &str| lines.iter().filter(|l| l["kind"] == k).count();
        assert!(kinds("verdict") >= 2, "the clean and the malicious verdict");
        assert!(kinds("policy_revision") >= 1);
        let downloads: Vec<&Value> = lines.iter().filter(|l| l["kind"] == "download").collect();
        for d in &downloads {
            for f in ["principal", "repo", "path", "at", "client"] {
                assert!(!d[f].is_null(), "{f} in {d}");
            }
        }
        assert!(
            downloads
                .iter()
                .any(|d| d["principal"]["id"] == alice.as_str() && d["repo"] == "apps")
        );
        assert!(
            downloads
                .iter()
                .any(|d| d["principal"]["id"] == bob.as_str() && d["repo"] == "pub")
        );
        assert!(kinds("aggregate") >= 1, "the anonymous counts");
        let types: Vec<&str> = lines
            .iter()
            .filter(|l| l["kind"] == "event")
            .map(|l| l["event"]["type"].as_str().unwrap())
            .collect();
        for t in [
            "artifact.staged",
            "verdict.recorded",
            "decision.published",
            "decision.quarantined",
        ] {
            assert!(types.contains(&t), "{t} in {types:?}");
        }
        let seqs: Vec<i64> = lines
            .iter()
            .filter(|l| l["kind"] == "event")
            .map(|l| l["event"]["seq"].as_i64().unwrap())
            .collect();
        assert!(seqs.windows(2).all(|w| w[0] < w[1]), "in seq order");
        // Bytes stay (INV-3): only the purge deletes them.
        assert!(
            common::files_under(&reg.blob_dir())
                .iter()
                .any(|f| f.contains(&digest["sha256:".len()..])),
            "the quarantined bytes are kept"
        );
        // Nobody without admin sees the evidence (no oracle).
        let r = send(
            &reg,
            reqwest::Method::GET,
            &format!("/api/v1/digests/{digest}/evidence"),
            Some(&alice_tok),
            None,
        )
        .await;
        refused(&r, StatusCode::NOT_FOUND, "request.not_found");

        // Crit 5 end to end (review G15): the feed withdraws the entry; the
        // adapter announces the new epoch, its rescans answer clean, and
        // both decisions are released as false quarantines.
        let seq = reg.last_seq().await;
        feed.list(mal_entry("MAL-2026-0002", "nothing-here"));
        refresh_feeds(&reg).await;
        for d in [&id, &secret_id] {
            wait_decision(&reg, d, "released", |d| d["state"] == "published").await;
        }
        assert_eq!(
            events_of(&reg, seq, "scanner.epoch_changed").await.len(),
            1,
            "a second epoch"
        );
        let released = events_of(&reg, seq, "decision.published").await;
        assert_eq!(released.len(), 2, "{released:?}");
        assert!(
            released
                .iter()
                .all(|e| e["payload"]["detail"]["released"] == "clean")
        );
        let stats = reg
            .admin_get("/api/v1/stats/quarantine?window=30d")
            .await
            .json();
        assert_eq!(stats["released_clean"], 2, "{stats}");
        assert_eq!(reg.get(hosted_path).await.status, StatusCode::OK);

        // The gate audit after the scenario (review G9): the downloads
        // before the feed hit were backed by the verdicts of their time,
        // whatever happened to the decision later.
        let audit = gate_audit(&reg, midnight() - DAY_MS, midnight() + 3 * DAY_MS, 6).await;
        assert_eq!(audit["unbacked_downloads"], 0, "{audit}");
        assert!(
            audit["by_basis"]["backed"].as_i64().unwrap() >= 5,
            "{audit}"
        );
        for r in others {
            r.shutdown().await;
        }
        reg.stop().await;
    }
}

/// The gate audit over [from, to), with the unbacked rows, once it
/// counts at least `min` downloads (the anonymous counts are flushed by
/// the download-log writer).
async fn gate_audit(reg: &Reg, from: i64, to: i64, min: i64) -> Value {
    let path = format!(
        "/api/v1/gate-audit?from={}&to={}&detail=true",
        registry_types::time::rfc3339(from),
        registry_types::time::rfc3339(to)
    );
    reg.wait_json_admin(&path, |v| v["downloads"].as_i64().unwrap_or(0) >= min)
        .await
}

/// Crit 4 (R7): an admin's exemption releases a false positive and is
/// audited; a package maintainer is refused; the expiry (clock injected)
/// quarantines again, and so does a revocation, at once.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_exemptions_release_a_false_positive_and_expire() {
    for b in backends() {
        let (reg, clock, _) = start_clocked(b, STUB_SCANNERS, registry_types::time::now_ms()).await;
        hosted(&reg, "apps", "public", json!({})).await;
        let (id, digest) = reg.publish("apps", "fp", "1.0").await;
        let path = "/default/apps/files/fp/1.0/fp-1.0.tar.gz";
        let started = clock.now();
        // Served while its verdicts backed it (the gate audit below).
        assert_eq!(reg.admin_get(path).await.status, StatusCode::OK);
        assert_eq!(reg.get(path).await.status, StatusCode::OK);
        // A rescan finds it malicious: a false positive.
        reg.state()
            .lifecycle()
            .record_verdict(
                None,
                NewVerdict {
                    digest: digest.parse().unwrap(),
                    adapter: "stub".into(),
                    adapter_version: "1".into(),
                    db_epoch: "e2".into(),
                    status: "completed".into(),
                    verdict: "malicious".into(),
                    envelope: json!({ "findings": [
                        { "id": "MAL-FP-1", "aliases": ["GHSA-fp"], "kind": "malware", "severity": "critical" }
                    ] }),
                },
            )
            .await
            .unwrap();
        let d = reg.wait_state(&id, "quarantined").await;
        assert_eq!(d["reason"], "policy.malicious");
        let exemptions = "/api/v1/orgs/default/repos/apps/exemptions";
        let grant = |finding: &str, expires: &str| json!({ "digest": digest, "finding": finding, "reason": "a false positive, reviewed", "expires_in": expires });
        // A package maintainer may not.
        let (_, _, maint) = person(
            &reg,
            "maint",
            "package_maintainer",
            "default/apps/fp",
            &[("read", "default/apps"), ("yank", "default/apps/fp")],
        )
        .await;
        let r = send(
            &reg,
            reqwest::Method::POST,
            exemptions,
            Some(&maint),
            Some(grant("MAL-FP-1", "7d")),
        )
        .await;
        refused(&r, StatusCode::FORBIDDEN, "auth.forbidden");
        // Unknown finding, and an expiry beyond max_ttl (2160h).
        refused(
            &reg.post(exemptions, grant("MAL-NOPE", "7d")).await,
            StatusCode::BAD_REQUEST,
            "policy.finding_unknown",
        );
        refused(
            &reg.post(exemptions, grant("MAL-FP-1", "100d")).await,
            StatusCode::BAD_REQUEST,
            "policy.exemption_too_long",
        );
        assert_eq!(reg.decision(&id).await["state"], "quarantined");
        // The admin's exemption, by alias: published, audited.
        let seq = reg.last_seq().await;
        let r = reg.post(exemptions, grant("GHSA-fp", "7d")).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let ex = r.json();
        assert_eq!(ex["state"], "active");
        assert_eq!(ex["decision"]["state"], "published");
        assert_eq!(reg.get(path).await.status, StatusCode::OK);
        let granted = events_of(&reg, seq, "exemption.granted").await;
        assert_eq!(granted.len(), 1);
        assert_eq!(granted[0]["payload"]["finding"], "GHSA-fp");
        assert_eq!(granted[0]["digest"], digest.as_str());
        let published = events_of(&reg, seq, "decision.published").await;
        assert_eq!(published[0]["payload"]["detail"]["released"], "exemption");
        let listed = reg
            .admin_get(&format!("{exemptions}?state=active"))
            .await
            .json();
        assert_eq!(listed["items"].as_array().unwrap().len(), 1);
        // Served under the exemption.
        assert_eq!(reg.admin_get(path).await.status, StatusCode::OK);
        // Just before the 7 days: still in force (review G12).
        let granted_at = clock.now();
        clock.set(granted_at + 7 * DAY_MS - HOUR);
        reg.settle().await;
        assert_eq!(reg.decision(&id).await["state"], "published");
        assert_eq!(reg.get(path).await.status, StatusCode::OK);
        // The expiry passes: the scheduler quarantines it again.
        clock.set(granted_at + 8 * DAY_MS);
        let d = wait_decision(&reg, &id, "quarantined again", |d| {
            d["state"] == "quarantined"
        })
        .await;
        assert_eq!(d["reason"], "policy.malicious");
        refused(
            &reg.get(path).await,
            StatusCode::FORBIDDEN,
            "artifact.quarantined",
        );
        let expired = events_of(&reg, seq, "exemption.expired").await;
        assert_eq!(expired.len(), 1, "{expired:?}");
        let listed = reg
            .admin_get(&format!("{exemptions}?state=expired"))
            .await
            .json();
        assert_eq!(listed["items"].as_array().unwrap().len(), 1);
        // Granted again, then revoked: quarantined at once.
        let r = reg.post(exemptions, grant("MAL-FP-1", "7d")).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(reg.decision(&id).await["state"], "published");
        let ex_id = r.json()["id"].as_str().unwrap().to_owned();
        let r = send(
            &reg,
            reqwest::Method::DELETE,
            &format!("{exemptions}/{ex_id}"),
            Some(&maint),
            None,
        )
        .await;
        refused(&r, StatusCode::FORBIDDEN, "auth.forbidden");
        let r = send(
            &reg,
            reqwest::Method::DELETE,
            &format!("{exemptions}/{ex_id}"),
            Some(&reg.token),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
        let d = reg.decision(&id).await;
        assert_eq!(d["state"], "quarantined", "at once");
        assert_eq!(events_of(&reg, seq, "exemption.revoked").await.len(), 1);
        // The gate audit after it all (review G9): what was served before
        // the rescan was backed by its verdicts, what was served under the
        // exemption by the exemption, though the decision now is
        // quarantined and its basis changed since.
        let audit = gate_audit(&reg, started - DAY_MS, clock.now() + DAY_MS, 4).await;
        assert_eq!(audit["unbacked_downloads"], 0, "{audit}");
        assert!(
            audit["by_basis"]["backed"].as_i64().unwrap() >= 1,
            "{audit}"
        );
        assert!(
            audit["by_basis"]["exempted"].as_i64().unwrap() >= 1,
            "{audit}"
        );
        reg.stop().await;
    }
}

/// Crit 5 (R8, R13): a digest quarantined by a rescan finding that a
/// later DB epoch withdraws is released by the next clean rescan, counted
/// `released_clean`; the false-quarantine rate is reported.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_a_clean_rescan_clears_and_counts_as_a_false_quarantine() {
    for b in backends() {
        let (reg, _clock, _) =
            start_clocked(b, STUB_SCANNERS, registry_types::time::now_ms()).await;
        hosted(&reg, "apps", "public", json!({})).await;
        let (id, digest) = reg.publish("apps", "flaky", "1.0").await;
        let (kept, kept_digest) = reg.publish("apps", "kept", "1.0").await;
        let verdict = |d: &str, epoch: &str, v: &str, findings: Value| NewVerdict {
            digest: d.parse().unwrap(),
            adapter: "stub".into(),
            adapter_version: "1".into(),
            db_epoch: epoch.into(),
            status: "completed".into(),
            verdict: v.into(),
            envelope: json!({ "findings": findings }),
        };
        let lc = reg.state().lifecycle().clone();
        let mal = json!([{ "id": "MAL-9", "kind": "malware", "severity": "critical" }]);
        lc.record_verdict(None, verdict(&digest, "e2", "malicious", mal.clone()))
            .await
            .unwrap();
        lc.record_verdict(None, verdict(&kept_digest, "e2", "malicious", mal))
            .await
            .unwrap();
        reg.wait_state(&id, "quarantined").await;
        reg.wait_state(&kept, "quarantined").await;
        let stats = reg.admin_get("/api/v1/stats/quarantine").await.json();
        assert_eq!(stats["released_clean"], 0);
        let before_q = stats["quarantined"].as_u64().unwrap();
        assert!(before_q >= 2);
        // The next epoch withdraws the finding of one of them.
        let seq = reg.last_seq().await;
        lc.record_verdict(None, verdict(&digest, "e3", "clean", json!([])))
            .await
            .unwrap();
        let d = reg.wait_state(&id, "published").await;
        assert_eq!(d["state"], "published");
        assert_eq!(reg.decision(&kept).await["state"], "quarantined");
        let published = events_of(&reg, seq, "decision.published").await;
        assert_eq!(published.len(), 1);
        assert_eq!(published[0]["payload"]["detail"]["released"], "clean");
        let stats = reg
            .admin_get("/api/v1/stats/quarantine?window=30d")
            .await
            .json();
        assert_eq!(stats["released_clean"], 1, "{stats}");
        assert_eq!(stats["quarantined"].as_u64().unwrap(), before_q);
        let rate = stats["rate"].as_f64().unwrap();
        assert!((rate - 1.0 / before_q as f64).abs() < 1e-9, "{stats}");
        refused(
            &reg.admin_get("/api/v1/stats/quarantine?window=3x").await,
            StatusCode::BAD_REQUEST,
            "request.invalid",
        );
        // A policy change alone never releases a malicious quarantine as
        // clean: an admin may clear only once no denial is left.
        let r = reg.transition(&kept, "clear").await;
        refused(&r, StatusCode::CONFLICT, "policy.exemption_required");
        reg.stop().await;
    }
}

/// Crit 6 (R8): an admin quarantines a published decision with a note and
/// later clears it: both apply on the hosted, virtual and dated paths, and
/// the notes are in the audit log. While a required verdict is missing a
/// clear is refused; a manual rescan is the way out, and the later
/// verdict releases the `scanner_unavailable` quarantine.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_admin_quarantine_and_clear() {
    for b in backends() {
        let scanners = format!(
            "{STUB_SCANNERS}\n[scanners.slow]\nrequired = true\nmedia_types = [\"{STUB}\"]\negress = \"none\"\n"
        );
        let (reg, clock, _) = start_clocked(b, &scanners, midnight() + 22 * HOUR).await;
        hosted(&reg, "apps", "public", json!({})).await;
        let v = reg.create_virtual("pub", &["apps"], json!({})).await;
        assert_eq!(v.status, StatusCode::CREATED);
        // `slow` is served by a worker of this test.
        let client = Arc::new(registry_worker_kit::InProcessLeaseClient::new(
            reg.state().lease.clone(),
        ));
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(
            registry_testkit::StubAdapter::new(client.clone(), "slow", "1", "slow-1").run(rx),
        );
        let (id, _) = reg.publish("apps", "adm", "1.0").await;
        clock.set(midnight() + DAY_MS + HOUR);
        reg.publish("apps", "later", "1.0").await;
        reg.wait_closed(DAY).await;
        let paths = [
            "/default/apps/files/adm/1.0/adm-1.0.tar.gz".to_owned(),
            "/default/pub/files/adm/1.0/adm-1.0.tar.gz".to_owned(),
            format!("/default/apps@{DAY}/files/adm/1.0/adm-1.0.tar.gz"),
        ];
        let seq = reg.last_seq().await;
        let d = reg.decision(&id).await;
        let r = reg
            .post(
                &format!("/api/v1/decisions/{id}/transitions"),
                json!({ "transition": "quarantine", "revision": d["revision"], "note": "incident 42" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        for p in &paths {
            refused(
                &reg.get(p).await,
                StatusCode::FORBIDDEN,
                "artifact.quarantined",
            );
        }
        let d = reg.decision(&id).await;
        let r = reg
            .post(
                &format!("/api/v1/decisions/{id}/transitions"),
                json!({ "transition": "clear", "revision": d["revision"], "note": "incident 42 closed" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        for p in &paths {
            assert_eq!(reg.get(p).await.status, StatusCode::OK, "{p}");
        }
        let audit = reg
            .admin_get(&format!("/api/v1/audit?after={seq}&type=decision.*"))
            .await
            .json();
        let notes: Vec<&str> = audit["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["payload"]["note"].as_str())
            .collect();
        assert!(
            notes.contains(&"incident 42") && notes.contains(&"incident 42 closed"),
            "{notes:?}"
        );

        // A required verdict missing: `slow` stops, its scan dies.
        tx.send(true).unwrap();
        let (down, _) = upload(
            &reg,
            "apps",
            "down",
            "1.0",
            stub_archive("down", "1.0", None, None),
        )
        .await;
        for _ in 0..40 {
            let jobs: Vec<Value> = reg
                .admin_get("/api/v1/jobs?kind=scan&limit=500")
                .await
                .json()["items"]
                .as_array()
                .cloned()
                .unwrap();
            let Some(j) = jobs.iter().find(|j| {
                j["payload"]["adapter"] == "slow" && j["state"] != "dead" && j["state"] != "done"
            }) else {
                if reg.decision(&down).await["state"] == "quarantined" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let _ = j;
            let leased = reg
                .post(
                    "/api/v1/jobs/lease",
                    json!({ "kinds": ["scan"], "capabilities": ["adapter:slow"], "max": 1, "wait": "1s", "worker": "crash" }),
                )
                .await
                .json();
            if let Some(l) = leased["jobs"].as_array().and_then(|a| a.first()) {
                reg.post(
                    &format!("/api/v1/jobs/{}/result", l["id"].as_str().unwrap()),
                    json!({ "fencing": l["fencing"], "idempotency_key": l["idempotency_key"],
                            "outcome": "failed", "error": { "code": "test.crash", "message": "down" } }),
                )
                .await;
            }
        }
        let d = reg.wait_state(&down, "quarantined").await;
        assert_eq!(d["reason"], "lifecycle.scanner_unavailable");
        let r = reg.transition(&down, "clear").await;
        refused(&r, StatusCode::CONFLICT, "policy.exemption_required");
        assert_eq!(r.json()["detail"]["reason"], "scanner_unavailable");
        // The adapter is back; a rescan brings the verdict, which
        // releases the quarantine (a later verdict clears it).
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(registry_testkit::StubAdapter::new(client, "slow", "1", "slow-2").run(rx));
        let r = reg
            .post(&format!("/api/v1/decisions/{down}/rescan"), json!({}))
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
        assert_eq!(
            r.json()["jobs"].as_array().unwrap().len(),
            2,
            "both required adapters"
        );
        let d = wait_decision(&reg, &down, "published", |d| d["state"] == "published").await;
        assert_eq!(d["state"], "published");
        tx.send(true).unwrap();
        reg.stop().await;
    }
}

/// Crit 7 (R12, OKR-4, OQ-21, OQ-28): after the scenarios, the gate audit
/// classifies every logged download and anonymous count: all backed by a
/// published decision with every required verdict, an exemption, or a
/// backed source (a derived fixture); `unbacked` is 0; a repository with
/// `allow_unscanned` and a proxy with `serve_then_scan` are listed
/// fail-open, their downloads apart.
#[tokio::test(flavor = "multi_thread")]
async fn crit7_the_gate_audit_proves_what_was_served() {
    for b in backends() {
        let (reg, _clock, _) =
            start_clocked(b, STUB_SCANNERS, registry_types::time::now_ms()).await;
        let t0 = registry_types::time::rfc3339(registry_types::time::now_ms() - 60_000);
        hosted(&reg, "apps", "public", json!({})).await;
        hosted(&reg, "open", "public", json!({ "allow_unscanned": true })).await;
        let (_, reader) = {
            let (_, _, t) = person(
                &reg,
                "reader",
                "reader",
                "default/apps",
                &[("read", "default/apps")],
            )
            .await;
            ((), t)
        };
        // Backed by verdicts.
        reg.publish("apps", "plain", "1.0").await;
        // Backed by an exemption.
        let (ex_id, ex_digest) = reg.publish("apps", "exempt", "1.0").await;
        reg.state()
            .lifecycle()
            .record_verdict(
                None,
                NewVerdict {
                    digest: ex_digest.parse().unwrap(),
                    adapter: "stub".into(),
                    adapter_version: "1".into(),
                    db_epoch: "e2".into(),
                    status: "completed".into(),
                    verdict: "malicious".into(),
                    envelope: json!({ "findings": [{ "id": "MAL-X", "kind": "malware", "severity": "critical" }] }),
                },
            )
            .await
            .unwrap();
        reg.wait_state(&ex_id, "quarantined").await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos/apps/exemptions",
                json!({ "digest": ex_digest, "finding": "MAL-X", "reason": "reviewed by security", "expires_in": "2d" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        // A derived artifact linked to the backed `plain` (E06 writes the
        // link; the fixture sets it).
        let (derived_id, _) = reg.publish("apps", "derived", "1.0").await;
        let plain_id = reg.files("apps", "plain").await[0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        {
            use sqlx::Connection;
            let mut db = common::writable_db(&reg).await;
            sqlx::query("UPDATE decisions SET derived_from_decision_id = $1, publish_basis = 'derived' WHERE id = $2")
                .bind(plain_id.clone())
                .bind(derived_id.clone())
                .execute(&mut db)
                .await
                .unwrap();
            db.close().await.unwrap();
        }
        // A fail-open repository's download of a file no adapter covers
        // (review G10: what allow_unscanned really publishes unscanned;
        // the fixture moves the type out of the stub's coverage).
        let (loose_id, _) = reg.publish("open", "loose", "1.0").await;
        {
            use sqlx::Connection;
            let mut db = common::writable_db(&reg).await;
            sqlx::query(
                "UPDATE artifacts SET media_type = 'application/x-uncovered'
                 WHERE id = (SELECT artifact_id FROM decisions WHERE id = $1)",
            )
            .bind(loose_id.clone())
            .execute(&mut db)
            .await
            .unwrap();
            // Published so: no adapter was required (review F9).
            sqlx::query("UPDATE decisions SET published_required = '[]' WHERE id = $1")
                .bind(loose_id.clone())
                .execute(&mut db)
                .await
                .unwrap();
            db.close().await.unwrap();
        }
        // A serve_then_scan proxy's first fetch.
        let up = StubUpstream::start().await;
        up.add("stream", "1.0", stub_archive("stream", "1.0", None, None));
        reg.proxy(
            "px",
            &up.url,
            json!({ "first_fetch": { "serve_then_scan": true } }),
        )
        .await;
        for path in [
            "/default/apps/files/plain/1.0/plain-1.0.tar.gz",
            "/default/apps/files/exempt/1.0/exempt-1.0.tar.gz",
            "/default/apps/files/derived/1.0/derived-1.0.tar.gz",
            "/default/open/files/loose/1.0/loose-1.0.tar.gz",
        ] {
            let r = send(&reg, reqwest::Method::GET, path, Some(&reader), None).await;
            assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.json());
            assert_eq!(
                reg.get(path).await.status,
                StatusCode::OK,
                "anonymous {path}"
            );
        }
        let r = send(
            &reg,
            reqwest::Method::GET,
            "/default/px/files/stream/1.0/stream-1.0.tar.gz",
            Some(&reader),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::OK);
        let t1 = registry_types::time::rfc3339(registry_types::time::now_ms() + 60_000);
        let path = format!("/api/v1/gate-audit?from={t0}&to={t1}&detail=true");
        // The anonymous counts are flushed by the download-log writer.
        let audit = reg
            .wait_json_admin(&path, |v| v["downloads"].as_i64().unwrap_or(0) >= 9)
            .await;
        let by = &audit["by_basis"];
        assert_eq!(audit["unbacked_downloads"], 0, "{audit}");
        assert_eq!(by["unbacked"], 0, "{audit}");
        assert_eq!(audit["backed_share"], 1.0, "{audit}");
        assert!(by["backed"].as_i64().unwrap() >= 2, "{audit}");
        assert_eq!(by["exempted"], 2, "{audit}");
        assert_eq!(
            by["fail_open"], 3,
            "the unscanned file twice, the proxy once: {audit}"
        );
        assert_eq!(by["derived_backed"], 2, "{audit}");
        assert!(by["fail_open"].as_i64().unwrap() >= 3, "{audit}");
        let open: Vec<&Value> = audit["fail_open_repositories"]
            .as_array()
            .unwrap()
            .iter()
            .collect();
        let find = |name: &str| open.iter().find(|r| r["repo"] == name).copied();
        let px = find("default/px").expect("the serve_then_scan proxy is listed");
        assert!(
            px["reasons"]
                .as_array()
                .unwrap()
                .contains(&json!("serve_then_scan"))
        );
        assert!(px["downloads"].as_i64().unwrap() >= 1);
        let loose = find("default/open").expect("the allow_unscanned repository is listed");
        assert_eq!(loose["downloads"], 2, "{audit}");
        assert!(
            loose["reasons"]
                .as_array()
                .unwrap()
                .contains(&json!("allow_unscanned"))
        );
        assert!(find("default/apps").is_none(), "{audit}");
        // Only an installation admin runs it.
        let r = send(&reg, reqwest::Method::GET, &path, Some(&reader), None).await;
        refused(&r, StatusCode::FORBIDDEN, "auth.forbidden");
        up.stop();
        reg.stop().await;
    }
}

/// Story 3.2 review F19, re-checked here: an approval stops counting once
/// its approver lost `approve` on the package.
#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_approvers_approval_no_longer_counts() {
    for b in backends() {
        let (reg, _clock, _) =
            start_clocked(b, STUB_SCANNERS, registry_types::time::now_ms()).await;
        hosted(&reg, "apps", "private", json!({})).await;
        let r = reg
            .send(
                reg.http
                    .put(format!(
                        "{}/api/v1/orgs/default/repos/apps/policy",
                        reg.base
                    ))
                    .bearer_auth(&reg.token)
                    .header("content-type", "application/toml")
                    .body("api = 1\n[review]\npackages = [\"rev*\"]\ntwo_person = true\n"),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let grants = [("read", "default/apps"), ("approve", "default/apps/rev*")];
        let (a_id, a_binding, a) = person(
            &reg,
            "ann",
            "package_maintainer",
            "default/apps/rev*",
            &grants,
        )
        .await;
        let (_, _, bea) = person(
            &reg,
            "bea",
            "package_maintainer",
            "default/apps/rev*",
            &grants,
        )
        .await;
        let (_, _, cid) = person(
            &reg,
            "cid",
            "package_maintainer",
            "default/apps/rev*",
            &grants,
        )
        .await;
        let (id, _) = upload(
            &reg,
            "apps",
            "review-me",
            "1.0",
            stub_archive("review-me", "1.0", None, None),
        )
        .await;
        reg.wait_state(&id, "awaiting_review").await;
        let approve = |t: String| {
            let reg = &reg;
            let id = id.clone();
            async move {
                let d = reg.decision(&id).await;
                send(
                    reg,
                    reqwest::Method::POST,
                    &format!("/api/v1/decisions/{id}/transitions"),
                    Some(&t),
                    Some(json!({ "transition": "approve", "revision": d["revision"] })),
                )
                .await
            }
        };
        let r = approve(a.clone()).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], "awaiting_review");
        // Ann loses the role.
        let r = send(
            &reg,
            reqwest::Method::DELETE,
            &format!("/api/v1/users/{a_id}/roles/{a_binding}"),
            Some(&reg.token),
            None,
        )
        .await;
        assert!(r.status.is_success(), "{}", r.status);
        let r = approve(bea).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(
            r.json()["state"],
            "awaiting_review",
            "Ann's approval no longer counts"
        );
        let r = approve(cid).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], "published");
        reg.stop().await;
    }
}

/// A malicious stub verdict at `epoch` listing `ids`.
fn malicious(digest: &str, epoch: &str, ids: &[&str]) -> NewVerdict {
    NewVerdict {
        digest: digest.parse().unwrap(),
        adapter: "stub".into(),
        adapter_version: "1".into(),
        db_epoch: epoch.into(),
        status: "completed".into(),
        verdict: "malicious".into(),
        envelope: json!({ "findings": ids.iter().map(|i| json!({ "id": i, "kind": "malware", "severity": "critical" })).collect::<Vec<_>>() }),
    }
}

/// A download-log row of decision `id` at `at` (a fixture: the gate never
/// served these; the audit must say so).
async fn logged_download(reg: &Reg, id: &str, at: i64) {
    use sqlx::{Connection, Row};
    let mut db = common::writable_db(reg).await;
    let row = sqlx::query(
        "SELECT d.repo_id, r.org_id, a.digest FROM decisions d
         JOIN repositories r ON r.id = d.repo_id JOIN artifacts a ON a.id = d.artifact_id
         WHERE d.id = $1",
    )
    .bind(id.to_owned())
    .fetch_one(&mut db)
    .await
    .unwrap();
    let (repo, org, digest): (String, String, String) = (row.get(0), row.get(1), row.get(2));
    sqlx::query(
        "INSERT INTO download_log (id, at, principal_kind, principal_id, token_id, org_id,
            repo_id, served_repo_id, view, digest, path, decision_id, client, source_ip, ranged)
         VALUES ($1, $2, 'user', 'fixture', NULL, $3, $4, $4, NULL, $5, $6, $7, 'fixture',
            '127.0.0.1', 0)",
    )
    .bind(registry_types::id::RowId::new().to_string())
    .bind(at)
    .bind(org)
    .bind(repo)
    .bind(digest)
    .bind(format!("fixture/{id}"))
    .bind(id.to_owned())
    .execute(&mut db)
    .await
    .unwrap();
    db.close().await.unwrap();
}

/// Review G8 (F8): the gate audit reports what nothing backed: a download
/// before the required verdict, a download of a digest a feed hit had
/// quarantined (no exemption), a derived file whose source was such a
/// digest, and a file no adapter covers in a repository that is not
/// fail-open.
#[tokio::test(flavor = "multi_thread")]
async fn the_gate_audit_reports_unbacked_downloads() {
    for b in backends() {
        let (reg, clock, _) = start_clocked(b, STUB_SCANNERS, registry_types::time::now_ms()).await;
        hosted(&reg, "apps", "public", json!({})).await;
        let lc = reg.state().lifecycle().clone();
        let t0 = clock.now();
        // Before its verdict.
        let (early, _) = reg.publish("apps", "early", "1.0").await;
        logged_download(&reg, &early, t0 - 60_000).await;
        // After a feed hit quarantined it.
        let (bad, bad_digest) = reg.publish("apps", "bad", "1.0").await;
        lc.record_verdict(None, malicious(&bad_digest, "e2", &["MAL-B"]))
            .await
            .unwrap();
        reg.wait_state(&bad, "quarantined").await;
        logged_download(&reg, &bad, clock.now()).await;
        // A derived file of that source.
        let (derived, _) = reg.publish("apps", "derived", "1.0").await;
        // No adapter covers its type, and the repository is not fail-open.
        let (uncovered, _) = reg.publish("apps", "uncovered", "1.0").await;
        {
            use sqlx::Connection;
            let mut db = common::writable_db(&reg).await;
            sqlx::query("UPDATE decisions SET derived_from_decision_id = $1, publish_basis = 'derived' WHERE id = $2")
                .bind(bad.clone())
                .bind(derived.clone())
                .execute(&mut db)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE artifacts SET media_type = 'application/x-uncovered'
                 WHERE id = (SELECT artifact_id FROM decisions WHERE id = $1)",
            )
            .bind(uncovered.clone())
            .execute(&mut db)
            .await
            .unwrap();
            // Published so: no adapter was required (review F9).
            sqlx::query("UPDATE decisions SET published_required = '[]' WHERE id = $1")
                .bind(uncovered.clone())
                .execute(&mut db)
                .await
                .unwrap();
            db.close().await.unwrap();
        }
        logged_download(&reg, &derived, clock.now()).await;
        logged_download(&reg, &uncovered, clock.now()).await;
        let audit = gate_audit(&reg, t0 - DAY_MS, clock.now() + DAY_MS, 4).await;
        assert_eq!(audit["unbacked_downloads"], 4, "{audit}");
        assert_eq!(audit["backed_share"], 0.0, "{audit}");
        let listed: std::collections::BTreeSet<&str> = audit["unbacked"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["class"] == "unbacked")
            .filter_map(|r| r["decision_id"].as_str())
            .collect();
        let want: std::collections::BTreeSet<&str> = [
            early.as_str(),
            bad.as_str(),
            derived.as_str(),
            uncovered.as_str(),
        ]
        .into();
        assert_eq!(listed, want, "{audit}");
        // An empty or inverted window is refused (review F38).
        let at = registry_types::time::rfc3339(t0);
        refused(
            &reg.admin_get(&format!("/api/v1/gate-audit?from={at}&to={at}"))
                .await,
            StatusCode::BAD_REQUEST,
            "request.invalid",
        );
        reg.stop().await;
    }
}

/// Review G13 and G16: an exemption releases its own repository's
/// decision only, and a file yanked before the feed hit goes back to
/// `yanked`, never `published`, when an exemption releases it.
#[tokio::test(flavor = "multi_thread")]
async fn an_exemption_releases_its_repository_only_and_keeps_a_yank() {
    for b in backends() {
        let (reg, _clock, _) =
            start_clocked(b, STUB_SCANNERS, registry_types::time::now_ms()).await;
        hosted(&reg, "apps", "public", json!({})).await;
        hosted(&reg, "other", "public", json!({})).await;
        let (here, digest) = reg.publish("apps", "both", "1.0").await;
        let (there, there_digest) = reg.publish("other", "both", "1.0").await;
        assert_eq!(digest, there_digest, "the same bytes");
        let (yanked, yanked_digest) = reg.publish("apps", "gone", "1.0").await;
        let r = reg.transition(&yanked, "yank").await;
        assert!(r.status.is_success(), "{}", r.json());
        let lc = reg.state().lifecycle().clone();
        lc.record_verdict(None, malicious(&digest, "e2", &["MAL-S"]))
            .await
            .unwrap();
        lc.record_verdict(None, malicious(&yanked_digest, "e2", &["MAL-Y"]))
            .await
            .unwrap();
        for d in [&here, &there, &yanked] {
            reg.wait_state(d, "quarantined").await;
        }
        let grant = |digest: &str, finding: &str| json!({ "digest": digest, "finding": finding, "reason": "a false positive", "expires_in": "2d" });
        let r = reg
            .post(
                "/api/v1/orgs/default/repos/apps/exemptions",
                grant(&digest, "MAL-S"),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(reg.decision(&here).await["state"], "published");
        assert_eq!(
            reg.decision(&there).await["state"],
            "quarantined",
            "another repository's decision stays"
        );
        refused(
            &reg.get("/default/other/files/both/1.0/both-1.0.tar.gz")
                .await,
            StatusCode::FORBIDDEN,
            "artifact.quarantined",
        );
        let r = reg
            .post(
                "/api/v1/orgs/default/repos/apps/exemptions",
                grant(&yanked_digest, "MAL-Y"),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(
            reg.decision(&yanked).await["state"],
            "yanked",
            "yanked again"
        );
        reg.stop().await;
    }
}

/// Review G14 (and F15): who may announce an adapter's epoch, and what an
/// announcement writes: a worker of another pool is refused, the same
/// values again change nothing, an unknown adapter is 404, an over-long
/// version is refused.
#[tokio::test(flavor = "multi_thread")]
async fn announcements_are_scoped_to_the_adapters_pool() {
    for b in backends() {
        let (reg, _clock, _) =
            start_clocked(b, STUB_SCANNERS, registry_types::time::now_ms()).await;
        let t = reg
            .post(
                "/api/v1/tokens",
                json!({ "kind": "worker", "name": "elsewhere", "grants": [{ "action": "jobs:lease", "resource": "pool/x" }] }),
            )
            .await;
        assert!(t.status.is_success(), "{}", t.json());
        let other = t.json()["token"].as_str().unwrap().to_owned();
        let put = |token: &str, name: &str, body: Value| {
            let token = token.to_owned();
            let path = format!("/api/v1/scanners/{name}/state");
            let reg = &reg;
            async move { send(reg, reqwest::Method::PUT, &path, Some(&token), Some(body)).await }
        };
        let state = json!({ "version": "1", "db_epoch": "e7" });
        refused(
            &put(&other, "stub", state.clone()).await,
            StatusCode::FORBIDDEN,
            "auth.forbidden",
        );
        // A worker of the stub's pool announces only the adapter its token
        // answers for (review F11).
        let worker = |name: &'static str, adapter: &'static str| {
            let reg = &reg;
            async move {
                let t = reg
                    .post(
                        "/api/v1/tokens",
                        json!({ "kind": "worker", "name": name, "grants": [
                            { "action": "jobs:lease", "resource": "pool/scanners" },
                            { "action": "jobs:lease", "resource": format!("scanner/{adapter}") },
                        ] }),
                    )
                    .await;
                assert!(t.status.is_success(), "{}", t.json());
                t.json()["token"].as_str().unwrap().to_owned()
            }
        };
        let osv_worker = worker("osv-worker", "osv").await;
        let r = put(&osv_worker, "stub", state.clone()).await;
        refused(&r, StatusCode::FORBIDDEN, "auth.forbidden");
        assert_eq!(r.json()["detail"]["resource"], "scanner/stub");
        let stub_worker = worker("stub-worker", "stub").await;
        let ok = put(
            &stub_worker,
            "stub",
            json!({ "version": "1", "db_epoch": "e6" }),
        )
        .await;
        assert_eq!(ok.status, StatusCode::OK, "{}", ok.json());
        let seq = reg.last_seq().await;
        let first = put(&reg.token, "stub", state.clone()).await;
        assert_eq!(first.status, StatusCode::OK, "{}", first.json());
        assert_eq!(first.json()["changed"], true);
        let again = put(&reg.token, "stub", state.clone()).await;
        assert_eq!(again.json()["changed"], false, "{}", again.json());
        assert_eq!(events_of(&reg, seq, "scanner.epoch_changed").await.len(), 1);
        refused(
            &put(&reg.token, "nope", state).await,
            StatusCode::NOT_FOUND,
            "request.not_found",
        );
        refused(
            &put(
                &reg.token,
                "stub",
                json!({ "version": "v".repeat(201), "db_epoch": "e8" }),
            )
            .await,
            StatusCode::BAD_REQUEST,
            "request.invalid",
        );
        reg.stop().await;
    }
}

/// Review F4: replicas whose embedded OSV adapters hold data at different
/// epochs never both answer: only the holder of the adapter's lease
/// announces and leases, so the announced epoch never flips between them
/// and every verdict comes from one replica's data. Postgres only (two
/// serving processes on one database).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_replicas_embedded_adapter_announces_and_leases() {
    for b in backends().into_iter().filter(|b| *b == Backend::Postgres) {
        let feed = Feed::start().await;
        let lagging = Feed::start().await;
        lagging.list(mal_entry("MAL-2026-0002", "something-else"));
        let db = tempfile::tempdir().unwrap();
        let other_db = tempfile::tempdir().unwrap();
        let scanners = osv_embedded(db.path(), &feed.url);
        let (reg, clock, text) =
            start_clocked_at_url(b, &scanners, registry_types::time::now_ms()).await;
        let other_text = text.replace(&scanners, &osv_embedded(other_db.path(), &lagging.url));
        let other = registry_server::start_with_clock(
            registry_server::config::parse(&other_text).unwrap(),
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await
        .unwrap();
        // Both adapters loaded their (different) data.
        let ready = |s: &registry_server::app::AppState| {
            s.embedded_osv
                .lock()
                .unwrap()
                .iter()
                .map(|a| a.status())
                .find(|st| st.state == registry_adapter_osv::DataState::Ready)
        };
        let mut epochs = (None, None);
        for _ in 0..400 {
            epochs = (ready(&reg.state()), ready(&other.state));
            if epochs.0.is_some() && epochs.1.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let (Some(mine), Some(theirs)) = epochs else {
            panic!("both adapters load their data");
        };
        assert_ne!(mine.epoch, theirs.epoch, "the replicas' data differ");
        // Files are scanned meanwhile (leases run on the holder).
        hosted(&reg, "apps", "public", json!({})).await;
        for n in ["one", "two", "three"] {
            reg.publish("apps", n, "1.0").await;
        }
        let announced = events_of(&reg, 0, "scanner.epoch_changed").await;
        assert_eq!(announced.len(), 1, "one announcer: {announced:?}");
        other.shutdown().await;
        reg.stop().await;
    }
}

/// Review F7: a grant that names no adapter stores the adapter whose
/// verdict holds the finding; an exemption granted for a vulnerability
/// never clears malware that shares its id or alias, and one granted for
/// the malware finding does (OQ-31).
#[tokio::test(flavor = "multi_thread")]
async fn a_vulnerability_exemption_never_clears_malware() {
    for b in backends() {
        let (reg, _clock, _) =
            start_clocked(b, STUB_SCANNERS, registry_types::time::now_ms()).await;
        hosted(&reg, "apps", "public", json!({})).await;
        let (id, digest) = reg.publish("apps", "shared", "1.0").await;
        let lc = reg.state().lifecycle().clone();
        // A low vulnerability: published, and exempted all the same.
        lc.record_verdict(
            None,
            NewVerdict {
                digest: digest.parse().unwrap(),
                adapter: "stub".into(),
                adapter_version: "1".into(),
                db_epoch: "e1".into(),
                status: "completed".into(),
                verdict: "findings".into(),
                envelope: json!({ "findings": [{ "id": "GHSA-9", "kind": "vuln", "severity": "low" }] }),
            },
        )
        .await
        .unwrap();
        assert_eq!(reg.decision(&id).await["state"], "published");
        let grant = |finding: &str| json!({ "digest": digest, "finding": finding, "reason": "a false positive", "expires_in": "2d" });
        let r = reg
            .post(
                "/api/v1/orgs/default/repos/apps/exemptions",
                grant("GHSA-9"),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(r.json()["adapter"], "stub", "the matched adapter is stored");
        assert_eq!(r.json()["finding_kind"], "vuln");
        // The feed now calls it malware, aliased to that vulnerability.
        lc.record_verdict(
            None,
            NewVerdict {
                digest: digest.parse().unwrap(),
                adapter: "stub".into(),
                adapter_version: "1".into(),
                db_epoch: "e2".into(),
                status: "completed".into(),
                verdict: "malicious".into(),
                envelope: json!({ "findings": [{ "id": "MAL-9", "aliases": ["GHSA-9"], "kind": "malware", "severity": "critical" }] }),
            },
        )
        .await
        .unwrap();
        let q = reg.wait_state(&id, "quarantined").await;
        assert_eq!(q["reason"], "policy.malicious", "{q}");
        // A grant naming the malware finding clears it.
        let r = reg
            .post("/api/v1/orgs/default/repos/apps/exemptions", grant("MAL-9"))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(r.json()["finding_kind"], "malware");
        assert_eq!(r.json()["decision"]["state"], "published", "{}", r.json());
        reg.stop().await;
    }
}

/// A stub verdict written straight to the store at `at` (a fixture: no
/// evaluation follows, so the decision keeps its state).
async fn verdict_fixture(reg: &Reg, digest: &str, epoch: &str, verdict: &str, at: i64) {
    use sqlx::Connection;
    let mut db = common::writable_db(reg).await;
    let findings = if verdict == "malicious" {
        json!({ "findings": [{ "id": "MAL-F", "kind": "malware", "severity": "critical" }] })
    } else {
        json!({ "findings": [] })
    };
    sqlx::query(
        "INSERT INTO verdicts (id, created_at, digest, adapter, adapter_version, db_epoch,
            status, verdict, job_id, envelope)
         VALUES ($1, $2, $3, 'stub', '1', $4, 'completed', $5, NULL, $6)",
    )
    .bind(registry_types::id::RowId::new().to_string())
    .bind(at)
    .bind(digest.to_owned())
    .bind(epoch.to_owned())
    .bind(verdict.to_owned())
    .bind(findings.to_string())
    .execute(&mut db)
    .await
    .unwrap();
    db.close().await.unwrap();
}

/// An anonymous aggregate of `count` downloads of decision `id` on `day`.
async fn aggregate(reg: &Reg, id: &str, digest: &str, day: &str, count: i64) {
    use registry_store::{DownloadAgg, DownloadRepo, LifecycleRepo};
    let store = reg.state().store.clone();
    let d = store.decision(id.parse().unwrap()).await.unwrap().unwrap();
    store
        .add_download_counts(&[DownloadAgg {
            day: day.to_owned(),
            repo_id: d.repo_id,
            digest: digest.parse().unwrap(),
            decision_id: Some(d.id),
            count,
        }])
        .await
        .unwrap();
}

/// Review F9: the gate audit judges a download by the required adapters
/// the decision was published under, not by today's scanner config: a
/// file published on the stub's clean verdict stays backed after its type
/// left every adapter's coverage.
#[tokio::test(flavor = "multi_thread")]
async fn the_gate_audit_uses_the_required_set_recorded_at_publish() {
    for b in backends() {
        let (reg, clock, _) = start_clocked(b, STUB_SCANNERS, registry_types::time::now_ms()).await;
        hosted(&reg, "apps", "public", json!({})).await;
        let t0 = clock.now();
        let (id, _) = reg.publish("apps", "moved", "1.0").await;
        {
            use sqlx::{Connection, Row};
            let mut db = common::writable_db(&reg).await;
            let row = sqlx::query("SELECT published_required FROM decisions WHERE id = $1")
                .bind(id.clone())
                .fetch_one(&mut db)
                .await
                .unwrap();
            let recorded: Option<String> = row.get(0);
            assert_eq!(recorded.as_deref(), Some("[\"stub\"]"));
            // Today no adapter covers its type any more.
            sqlx::query(
                "UPDATE artifacts SET media_type = 'application/x-uncovered'
                 WHERE id = (SELECT artifact_id FROM decisions WHERE id = $1)",
            )
            .bind(id.clone())
            .execute(&mut db)
            .await
            .unwrap();
            db.close().await.unwrap();
        }
        logged_download(&reg, &id, clock.now()).await;
        let audit = gate_audit(&reg, t0 - HOUR, clock.now() + HOUR, 1).await;
        assert_eq!(audit["unbacked_downloads"], 0, "{audit}");
        assert_eq!(audit["by_basis"]["backed"], 1, "{audit}");
        reg.stop().await;
    }
}

/// Review F10: a day's anonymous aggregate is judged strictly, by the
/// worst class the decision had at any moment of the day it was served:
/// a malicious verdict in force for part of a day (the decision still
/// published) makes the day's aggregate unbacked, though a clean verdict
/// backs it again by the day's end. A day the decision was not served
/// backs nothing.
#[tokio::test(flavor = "multi_thread")]
async fn day_aggregates_are_judged_by_their_worst_served_moment() {
    for b in backends() {
        let (reg, clock, _) = start_clocked(b, STUB_SCANNERS, midnight() + 8 * HOUR).await;
        hosted(&reg, "apps", "public", json!({})).await;
        let (steady, steady_digest) = reg.publish("apps", "steady", "1.0").await;
        let (flip, flip_digest) = reg.publish("apps", "flip", "1.0").await;
        let t = clock.now();
        verdict_fixture(&reg, &flip_digest, "x1", "malicious", t + HOUR).await;
        verdict_fixture(&reg, &flip_digest, "x2", "clean", t + 2 * HOUR).await;
        assert_eq!(reg.decision(&flip).await["state"], "published");
        aggregate(&reg, &steady, &steady_digest, DAY, 3).await;
        aggregate(&reg, &flip, &flip_digest, DAY, 2).await;
        // The day before: published only later.
        aggregate(&reg, &steady, &steady_digest, "2030-03-09", 4).await;
        let audit = gate_audit(&reg, midnight() - DAY_MS, midnight() + DAY_MS, 9).await;
        assert_eq!(audit["by_basis"]["backed"], 3, "{audit}");
        assert_eq!(audit["unbacked_downloads"], 6, "{audit}");
        let days: std::collections::BTreeSet<(String, String)> = audit["unbacked"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["decision_id"].as_str().unwrap().to_owned(),
                    r["day"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            days,
            [
                (flip.clone(), DAY.to_owned()),
                (steady.clone(), "2030-03-09".to_owned())
            ]
            .into()
        );
        reg.stop().await;
    }
}

/// Review F14: the gate audit reads a bounded window and row count; a
/// truncated audit says it is incomplete and gives no coverage share, and
/// its detail list is capped; the evidence export ends with an
/// `incomplete` line when it holds fewer rows than exist.
#[tokio::test(flavor = "multi_thread")]
async fn a_truncated_gate_audit_is_marked_incomplete() {
    for b in backends() {
        let scanners = format!(
            "{STUB_SCANNERS}\n[gate_audit]\nmax_window_days = 3\nmax_rows = 2\nmax_detail = 1\nevidence_max_rows = 2\n"
        );
        let (reg, clock, _) = start_clocked(b, &scanners, registry_types::time::now_ms()).await;
        hosted(&reg, "apps", "public", json!({})).await;
        let t0 = clock.now();
        let (id, digest) = reg.publish("apps", "many", "1.0").await;
        for i in 0..3 {
            logged_download(&reg, &id, t0 - 1000 * (i + 1)).await;
        }
        let at = |t: i64| registry_types::time::rfc3339(t);
        // A window longer than max_window_days is refused.
        refused(
            &reg.admin_get(&format!(
                "/api/v1/gate-audit?from={}&to={}",
                at(t0 - 4 * DAY_MS),
                at(t0)
            ))
            .await,
            StatusCode::BAD_REQUEST,
            "request.invalid",
        );
        let r = reg
            .admin_get(&format!(
                "/api/v1/gate-audit?from={}&to={}&detail=true",
                at(t0 - HOUR),
                at(t0 + HOUR)
            ))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let a = r.json();
        assert_eq!(a["complete"], false, "{a}");
        assert_eq!(a["backed_share"], Value::Null, "{a}");
        assert_eq!(a["downloads"], 2, "{a}");
        assert_eq!(a["unbacked_downloads"], 2, "before the verdict: {a}");
        assert_eq!(a["unbacked"].as_array().unwrap().len(), 1, "{a}");
        assert_eq!(a["unbacked_truncated"], true, "{a}");
        // A complete one says so and gives its share.
        let r = reg
            .admin_get(&format!(
                "/api/v1/gate-audit?from={}&to={}",
                at(t0 - 1500),
                at(t0 + HOUR)
            ))
            .await;
        assert_eq!(r.json()["complete"], true, "{}", r.json());
        assert_eq!(r.json()["backed_share"], 0.0, "{}", r.json());
        // The evidence export holds two rows, then says it is incomplete.
        let text = reg
            .http
            .get(format!("{}/api/v1/digests/{digest}/evidence", reg.base))
            .bearer_auth(&reg.token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let last = lines.last().unwrap();
        assert_eq!(last["kind"], "incomplete", "{text}");
        assert_eq!(last["rows"], 2, "{text}");
        reg.stop().await;
    }
}

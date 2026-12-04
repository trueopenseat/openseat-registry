//! Story 3.1 crit 2 and 3 (R2, R10): the OSV adapter scans hosted uploads
//! through the lease API, as its own process with an E02 worker token and
//! embedded, with the same verdicts and envelopes; feeds refresh from
//! URLs an operator sets (served here from 127.0.0.1: tests never reach
//! osv.dev or GitHub).

mod common;

use common::{osv_settings, spawn_osv, start_registry};
use registry_adapter_kit::client::Client;
use registry_adapter_kit::{fixtures, validate_envelope};
use registry_store::LifecycleRepo;
use registry_types::Digest;
use serde_json::{Value, json};
use std::path::Path;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(20);

const OSV: &str = r#"
[jobs]
poll_interval = "50ms"
[scanners.osv]
required = true
media_types = ["application/vnd.openseat.stub.archive"]
egress = "metadata"
"#;

/// The verdict envelope `adapter` left on a decision.
fn envelope(d: &Value, adapter: &str) -> Value {
    d["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["adapter"] == adapter)
        .unwrap_or_else(|| panic!("no {adapter} verdict: {d}"))
        .clone()
}

/// An envelope without what differs between runs: its job and its times.
fn normalised(env: &Value) -> Value {
    let mut e = env.clone();
    for k in ["job_id", "started_at", "finished_at"] {
        e.as_object_mut().unwrap().remove(k);
    }
    e
}

/// Uploads the clean and the malicious fixture; checks the clean one is
/// published and the malicious one quarantined (`policy.malicious`, OQ-31)
/// and never published; returns both verdicts.
async fn two_uploads(c: &Client, data: &Path, store: &registry_store::SqlStore) -> (Value, Value) {
    c.hosted("hosted", "stub", false).await;
    let (good, _) = c
        .upload(
            "hosted",
            "kit-clean",
            "1.0",
            fixtures::stub_archive("kit-clean", "1.0", "clean"),
        )
        .await;
    let (bad, bad_digest) = c
        .upload(
            "hosted",
            fixtures::MALICIOUS_PACKAGE,
            "1.0",
            fixtures::stub_archive(fixtures::MALICIOUS_PACKAGE, "1.0", "clean"),
        )
        .await;
    let good = c.wait_state(&good, "published", WAIT).await.unwrap();
    let bad = c.wait_state(&bad, "quarantined", WAIT).await.unwrap();
    assert_eq!(bad["reason"], "policy.malicious");
    let published: Vec<Value> = c
        .events("decision.published")
        .await
        .into_iter()
        .filter(|e| e["payload"]["decision_id"] == bad["id"])
        .collect();
    assert!(
        published.is_empty(),
        "the malicious file was never published"
    );
    let r = c
        .get_anonymous(&format!(
            "/kit/hosted/files/{0}/1.0/{0}-1.0.tar.gz",
            fixtures::MALICIOUS_PACKAGE
        ))
        .await;
    assert_eq!(r.status.as_u16(), 403);
    assert_eq!(r.body["code"], "artifact.quarantined");
    // The quarantine names the malware finding (events.yaml E03).
    let q = c.events("decision.quarantined").await;
    let q = q
        .iter()
        .find(|e| e["payload"]["decision_id"] == bad["id"])
        .unwrap();
    assert_eq!(q["payload"]["detail"]["findings"][0]["id"], "MAL-2026-0001");
    assert_eq!(bad["artifact"]["digest"], bad_digest.as_str());

    let blobs = registry_blob::BlobStore::local(&data.join("blobs")).unwrap();
    let mut out = Vec::new();
    for d in [&good, &bad] {
        let v = envelope(d, "osv");
        // Keyed by (digest, adapter, adapter version, DB epoch).
        assert_eq!(v["adapter_version"], registry_adapter_osv::VERSION);
        assert!(v["db_epoch"].as_str().unwrap().starts_with("osv:"), "{v}");
        let env = &v["envelope"];
        assert_eq!(env["scanner"]["db_version"], v["db_epoch"]);
        validate_envelope(env).unwrap_or_else(|e| panic!("{e:?}: {env}"));
        // The raw report is a blob; the verdict keeps where it is.
        let r = &env["report_blobs"][0];
        assert_eq!(r["media_type"], registry_adapter_osv::REPORT_MEDIA_TYPE);
        let digest: Digest = r["digest"].as_str().unwrap().parse().unwrap();
        let row = store.blob(digest).await.unwrap().expect("a blob row");
        assert_eq!(Some(row.size), r["size"].as_i64());
        assert!(blobs.exists(&digest).await.unwrap(), "the report bytes");
        assert!(env.get("reports").is_none(), "no base64 kept on the row");
        out.push(v);
    }
    assert_eq!(out[0]["verdict"], "clean");
    assert_eq!(out[1]["verdict"], "malicious");
    assert_eq!(out[1]["envelope"]["findings"][0]["kind"], "malware");
    let unique: std::collections::BTreeSet<String> = store
        .verdicts_for_digest(bad_digest.parse().unwrap())
        .await
        .unwrap()
        .iter()
        .map(|v| {
            format!(
                "{}|{}|{}|{}",
                v.digest, v.adapter, v.adapter_version, v.db_epoch
            )
        })
        .collect();
    assert_eq!(unique.len(), 1, "one verdict row per key");
    (out.remove(0), out.remove(0))
}

/// Crit 2 and 3: the binary with a worker token, then embedded with no
/// second process, give the same verdicts, decisions and envelopes apart
/// from job ids and times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_osv_adapter_gates_uploads_as_a_process_and_embedded() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("osv-db");
    fixtures::osv_fixture_db(&db).unwrap();

    // Its own process, with an E02 worker token for its pool.
    let data = root.path().join("binary");
    let (running, ep) = start_registry(&data, OSV).await;
    let c = Client::new(&ep.base, &ep.admin_token);
    let token = c.worker_token("scanners", "osv").await;
    let mut child = spawn_osv(&ep.base, &token, &db, root.path());
    let (clean_b, bad_b) = two_uploads(&c, &data, &running.state.store).await;
    // The verdict was posted by the worker token, over HTTP.
    let recorded = c.events("verdict.recorded").await;
    assert_eq!(recorded.len(), 2);
    let _ = child.kill();
    let _ = child.wait();
    running.shutdown().await;

    // Embedded: the same config with embedded = true and its settings.
    let data = root.path().join("embedded");
    let cfg = format!("{OSV}embedded = true\n{}", osv_settings("osv", &db));
    let (running, ep) = start_registry(&data, &cfg).await;
    let c = Client::new(&ep.base, &ep.admin_token);
    let (clean_e, bad_e) = two_uploads(&c, &data, &running.state.store).await;
    running.shutdown().await;

    assert_eq!(clean_b["db_epoch"], clean_e["db_epoch"]);
    assert_eq!(
        normalised(&clean_b["envelope"]),
        normalised(&clean_e["envelope"])
    );
    assert_eq!(
        normalised(&bad_b["envelope"]),
        normalised(&bad_e["envelope"])
    );
    assert_ne!(clean_b["envelope"]["job_id"], clean_e["envelope"]["job_id"]);
}

/// A minimal HTTP server answering `path` with `body` (one feed archive).
async fn serve(files: Vec<(&'static str, Vec<u8>)>) -> String {
    use axum::routing::get;
    let mut app = axum::Router::new();
    for (path, body) in files {
        app = app.route(path, get(move || async move { body.clone() }));
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    url
}

/// Feeds are operator URLs: a malicious-packages `.tar.gz` and an OSV
/// `.json` entry fetched at start, from a local server, gate uploads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn feeds_refresh_from_configured_urls() {
    let entry = |id: &str, name: &str| {
        serde_json::to_vec(&json!({
            "id": id,
            "affected": [{ "package": { "ecosystem": fixtures::STUB_ECOSYSTEM, "name": name },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }]
        }))
        .unwrap()
    };
    let tgz = fixtures::tar_gz(&[
        (
            "malicious-packages-main/osv/malicious/x/MAL-2026-0100.json",
            &entry("MAL-2026-0100", "feed-evil"),
        ),
        ("malicious-packages-main/README.md", b"x"),
    ]);
    let base = serve(vec![
        ("/main.tar.gz", tgz),
        (
            "/GHSA-feed.json",
            entry("GHSA-feed-0001", "feed-vulnerable"),
        ),
    ])
    .await;
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("osv-db");
    let cfg = format!(
        "{OSV}embedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\nfeeds = [\"{base}/main.tar.gz\", \"{base}/GHSA-feed.json\"]\nrefresh = \"1h\"\n[scanners.osv.settings.ecosystems]\ngeneric = \"{}\"\n",
        db.display(),
        fixtures::STUB_ECOSYSTEM
    );
    let data = root.path().join("data");
    let (running, ep) = start_registry(&data, &cfg).await;
    let c = Client::new(&ep.base, &ep.admin_token);
    c.hosted("hosted", "stub", false).await;
    // The first refresh ends before the adapter leases (review F1): the
    // very first scan already reports the fetched data's epoch, never
    // the empty one, without waiting for the fetch.
    let (probe, _) = c
        .upload(
            "hosted",
            "probe",
            "1.0",
            fixtures::stub_archive("probe", "1.0", "clean"),
        )
        .await;
    let d = c
        .wait_state(&probe, "published", WAIT)
        .await
        .expect("a clean probe publishes");
    assert!(
        db.join("feeds").join("feed-1").exists(),
        "the feeds were fetched"
    );
    let epoch = d["verdicts"][0]["db_epoch"].as_str().unwrap();
    assert!(epoch.starts_with("osv:") && epoch != "osv:empty", "{epoch}");
    let (evil, _) = c
        .upload(
            "hosted",
            "feed-evil",
            "1.0",
            fixtures::stub_archive("feed-evil", "1.0", "clean"),
        )
        .await;
    let (vuln, _) = c
        .upload(
            "hosted",
            "feed-vulnerable",
            "2.0",
            fixtures::stub_archive("feed-vulnerable", "2.0", "clean"),
        )
        .await;
    let evil = c.wait_state(&evil, "quarantined", WAIT).await.unwrap();
    assert_eq!(evil["reason"], "policy.malicious");
    // A plain vulnerability is a finding the default policy flags, never
    // rejects or quarantines (story 3.2, R5: CVE → flagged).
    let vuln = c.wait_state(&vuln, "published", WAIT).await.unwrap();
    assert_eq!(
        envelope(&vuln, "osv")["envelope"]["findings"][0]["id"],
        "GHSA-feed-0001"
    );
    assert_eq!(vuln["flagged"], true, "{vuln}");
    assert_eq!(vuln["flags"][0]["id"], "GHSA-feed-0001");
    running.shutdown().await;
}

/// Review F1 (decided): an embedded adapter with no data (an empty
/// `db_dir`, no feeds) leases nothing: an upload waits in `scanning` with
/// no verdict instead of being published clean.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_data_never_answers_clean() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("osv-db");
    std::fs::create_dir_all(&db).unwrap();
    let data = root.path().join("data");
    let cfg = format!("{OSV}embedded = true\n{}", osv_settings("osv", &db));
    let (running, ep) = start_registry(&data, &cfg).await;
    let c = Client::new(&ep.base, &ep.admin_token);
    c.hosted("hosted", "stub", false).await;
    let (d, _) = c
        .upload(
            "hosted",
            "waits",
            "1.0",
            fixtures::stub_archive("waits", "1.0", "clean"),
        )
        .await;
    let waited = c.wait_state(&d, "published", Duration::from_secs(2)).await;
    let last = waited.expect_err("published from empty data");
    assert_eq!(last["state"], "scanning", "{last}");
    assert!(c.events("verdict.recorded").await.is_empty(), "no verdict");
    running.shutdown().await;
}

//! Story 3.1 (E03 R1, R2, R11): adapter registrations and their audit,
//! verdicts shared across repositories, advisory adapters that never
//! gate, content egress only for public or opted-in repositories, and
//! fail-closed while the required adapter is down (on Postgres with two
//! serving replicas). The OSV adapter runs embedded over a fixture
//! database written here; nothing reaches osv.dev or GitHub.

#![cfg(feature = "test-fixtures")]

mod common;

use common::upstream::StubUpstream;
use common::{Backend, Reg, backends, config_text_timed, start_text};
use registry_testkit::{Script, StubAdapter, stub_archive};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const STUB: &str = "application/vnd.openseat.stub.archive";

/// Short job timings: retries and dead scans within seconds.
const FAST: &str = r#"
[jobs]
poll_interval = "50ms"
backoff_base = "50ms"
backoff_max = "200ms"
lease_ttl = "2s"
[scheduler]
renew_every = "200ms"
tick = "300ms"
[first_fetch]
retry_after = "1s"
"#;

/// A fixture OSV database: `evil` is a known-malicious package of the
/// fixture ecosystem the stub type's purls map to.
fn osv_db(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("MAL-2026-0042.json"),
        serde_json::to_vec(&json!({
            "id": "MAL-2026-0042",
            "summary": "Malicious code in evil",
            "affected": [{ "package": { "ecosystem": "OpenSeat-Stub", "name": "evil" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }]
        }))
        .unwrap(),
    )
    .unwrap();
}

/// `[scanners.osv]`, required, embedded, over the fixture database.
fn osv_embedded(db: &Path) -> String {
    format!(
        "[scanners.osv]\nrequired = true\nmedia_types = [\"{STUB}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\n[scanners.osv.settings.ecosystems]\ngeneric = \"OpenSeat-Stub\"\n",
        db.display()
    )
}

async fn start_with(b: Backend, scanners: &str) -> (Reg, String) {
    let dir = tempfile::tempdir().unwrap();
    osv_db(&dir.path().join("osv-db"));
    let scanners = scanners.replace("{DB}", &dir.path().join("osv-db").display().to_string());
    let text = config_text_timed(b, dir.path(), &scanners, FAST).await;
    (start_text(b, dir, &text).await, text)
}

/// Runs `adapter` in this process over the registry's lease service, as
/// an external adapter would over HTTP; stops with the returned sender.
fn spawn(reg: &Reg, adapter: StubAdapter) -> tokio::sync::watch::Sender<bool> {
    let _ = reg;
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(adapter.run(rx));
    tx
}

fn client(reg: &Reg) -> Arc<registry_worker_kit::InProcessLeaseClient> {
    Arc::new(registry_worker_kit::InProcessLeaseClient::new(
        reg.state().lease.clone(),
    ))
}

async fn org(reg: &Reg) {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
}

async fn hosted(reg: &Reg, name: &str, private: bool) {
    org(reg).await;
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "hosted", "repo_type": "stub",
                    "visibility": if private { "private" } else { "public" } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

async fn upload(reg: &Reg, repo: &str, name: &str, version: &str) -> (String, String) {
    let r = reg
        .upload(repo, name, version, stub_archive(name, version, None, None))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    (
        r.json()["decision_id"].as_str().unwrap().to_owned(),
        r.json()["digest"].as_str().unwrap().to_owned(),
    )
}

/// The scan jobs of `adapter` on `digest`.
async fn scans(reg: &Reg, digest: &str, adapter: &str) -> Vec<Value> {
    reg.jobs("scan")
        .await
        .into_iter()
        .filter(|j| j["subject_digest"] == digest && j["payload"]["adapter"] == adapter)
        .collect()
}

fn verdict<'a>(d: &'a Value, adapter: &str) -> Option<&'a Value> {
    d["verdicts"]
        .as_array()?
        .iter()
        .find(|v| v["adapter"] == adapter)
}

async fn events_of(reg: &Reg, t: &str) -> Vec<Value> {
    reg.events(0)
        .await
        .into_iter()
        .filter(|e| e["type"] == t)
        .collect()
}

/// Crit 1: `check` lists each adapter with its role, effective timeout
/// and egress; an embedded registration of egress `content` is refused
/// naming the key.
#[test]
fn crit1_check_lists_adapters_and_refuses_embedded_content() {
    let dir = tempfile::tempdir().unwrap();
    let ok = dir.path().join("ok.toml");
    std::fs::write(
        &ok,
        format!(
            "[scanners.osv]\nrequired = true\nmedia_types = [\"{STUB}\"]\negress = \"metadata\"\n\
             [scanners.advisory-test]\nrequired = false\nmedia_types = [\"{STUB}\"]\negress = \"none\"\ntimeout = \"90s\"\n"
        ),
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_openseat-registry"))
        .args(["check", "--config"])
        .arg(&ok)
        .arg("--data")
        .arg(dir.path().join("data"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("#   osv required timeout=1m egress=metadata pool=scanners"),
        "{stdout}"
    );
    assert!(
        stdout.contains("#   advisory-test advisory timeout=90s egress=none pool=scanners"),
        "{stdout}"
    );

    let bad = dir.path().join("bad.toml");
    std::fs::write(
        &bad,
        format!(
            "[scanners.osv]\nrequired = true\nmedia_types = [\"{STUB}\"]\nembedded = true\negress = \"content\"\negress_hosts = [\"scanner.example\"]\n"
        ),
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_openseat-registry"))
        .args(["check", "--config"])
        .arg(&bad)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("config.invalid"), "{stderr}");
    assert!(stderr.contains("scanners.osv.embedded"), "{stderr}");

    // Review F27 (gap): `check` applies the embedded OSV adapter's own
    // settings rules, as `serve` does at start; F33: settings on an
    // embedded adapter that reads none are refused.
    for (settings, key) in [
        (
            "[scanners.osv.settings]\ncolour = 1\n",
            "scanners.osv.settings.colour",
        ),
        (
            "[scanners.osv.settings]\nrefresh = \"5s\"\n",
            "scanners.osv.settings.refresh",
        ),
        (
            "[scanners.osv.settings]\nfeeds = [\"htps://x/all.zip\"]\n",
            "scanners.osv.settings.feeds",
        ),
    ] {
        let file = dir.path().join("settings.toml");
        std::fs::write(
            &file,
            format!(
                "[scanners.osv]\nrequired = true\nmedia_types = [\"{STUB}\"]\nembedded = true\n{settings}"
            ),
        )
        .unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_openseat-registry"))
            .args(["check", "--config"])
            .arg(&file)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{settings}: {stderr}");
        assert!(stderr.contains("config.invalid"), "{stderr}");
        assert!(stderr.contains(key), "{key}: {stderr}");
    }
    let stub: registry_server::config::Config = toml::from_str(&format!(
        "[scanners.stub]\nrequired = true\nmedia_types = [\"{STUB}\"]\nembedded = true\n[scanners.stub.settings]\nx = 1\n"
    ))
    .unwrap();
    let e = registry_server::app::check_config(&stub).unwrap_err();
    assert_eq!(e.detail.unwrap()["key"], "scanners.stub.settings");

    // Review F8: the audit copy of a registration keeps no credential or
    // signature from a settings URL; the rest of the URL stays.
    let osv: registry_server::config::Config = toml::from_str(&format!(
        "[scanners.osv]\nrequired = true\nmedia_types = [\"{STUB}\"]\nembedded = true\n[scanners.osv.settings]\nfeeds = [\"https://user:secret@feeds.example/a/all.zip?sig=abc#x\", \"https://feeds.example/b.json\"]\ndb_dir = \"/var/osv\"\n"
    ))
    .unwrap();
    let audit = registry_server::app::audit_registration(&osv.scanners["osv"]);
    assert_eq!(
        audit["settings"]["feeds"],
        json!([
            "https://redacted@feeds.example/a/all.zip?redacted",
            "https://feeds.example/b.json"
        ])
    );
    assert_eq!(audit["settings"]["db_dir"], "/var/osv");
    assert!(!audit.to_string().contains("secret"));
}

/// Crit 1: a registration change is recorded once, when it takes effect
/// (the start that sees it), with principal and time.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_registration_changes_are_recorded_when_they_take_effect() {
    for b in backends() {
        let two = format!(
            "[scanners.osv]\nrequired = true\nmedia_types = [\"{STUB}\"]\n\
             [scanners.advisory-test]\nrequired = false\nmedia_types = [\"{STUB}\"]\negress = \"none\"\n"
        );
        let (reg, text) = start_with(b, &two).await;
        let registered = events_of(&reg, "scanner.registered").await;
        let names: Vec<&str> = registered
            .iter()
            .map(|e| e["payload"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["advisory-test", "osv"], "{registered:?}");
        for e in &registered {
            assert_eq!(e["principal"]["kind"], "system");
            assert!(e["at"].as_str().is_some_and(|a| a.ends_with('Z')), "{e}");
            assert_eq!(e["subject"]["kind"], "scanner");
        }
        assert_eq!(
            registered[1]["payload"]["registration"]["egress"],
            "metadata"
        );

        // The same config again: nothing new.
        let reg = reg.restart(&text).await;
        assert_eq!(events_of(&reg, "scanner.registered").await.len(), 2);
        assert!(events_of(&reg, "scanner.updated").await.is_empty());

        // A changed timeout and a removed adapter, at the next start.
        let changed = text.replace(
            &format!(
                "[scanners.advisory-test]\nrequired = false\nmedia_types = [\"{STUB}\"]\negress = \"none\"\n"
            ),
            "",
        );
        let changed = changed.replace(
            &format!("[scanners.osv]\nrequired = true\nmedia_types = [\"{STUB}\"]\n"),
            &format!(
                "[scanners.osv]\nrequired = true\nmedia_types = [\"{STUB}\"]\ntimeout = \"30s\"\n"
            ),
        );
        assert_ne!(changed, text);
        let reg = reg.restart(&changed).await;
        let updated = events_of(&reg, "scanner.updated").await;
        assert_eq!(updated.len(), 1, "{updated:?}");
        assert_eq!(updated[0]["payload"]["before"]["timeout"], "1m");
        assert_eq!(updated[0]["payload"]["after"]["timeout"], "30s");
        let removed = events_of(&reg, "scanner.removed").await;
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0]["payload"]["name"], "advisory-test");
        reg.stop().await;
    }
}

/// Crit 4: a digest scanned clean by `osv` is not scanned again when the
/// same file reaches another repository by a proxy first fetch; that
/// repository publishes from the stored verdict within its hold.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_a_verdict_is_shared_with_a_proxy_first_fetch() {
    for b in backends() {
        let (reg, _) = start_with(b, &osv_embedded(Path::new("{DB}"))).await;
        verdict_shared_by_a_first_fetch(reg).await;
    }
}

/// Crit 4 for a file uploaded before the adapter's first epoch (its data
/// still loading; the race CI met on a slow runner): its one scan, keyed
/// at epoch "0", is answered at the epoch then announced, and a proxy
/// first fetch shares that verdict without a scan of its own.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_a_verdict_is_shared_when_uploaded_before_the_first_epoch() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("osv-db");
        std::fs::create_dir_all(&db).unwrap();
        let text = config_text_timed(b, dir.path(), &osv_embedded(&db), FAST).await;
        let reg = start_text(b, dir, &text).await;
        verdict_shared_by_a_first_fetch(reg).await;
    }
}

/// Uploads `shared` 1.0 to a hosted repository, waits for its `osv`
/// verdict, then fetches the same file through a proxy: no new scan job,
/// and the proxy publishes from the one shared verdict. While `osv` has
/// no data (an empty fixture directory), the upload is made first and
/// the data written and loaded after it.
async fn verdict_shared_by_a_first_fetch(reg: Reg) {
    let db = reg.dir.path().join("osv-db");
    let late = !db.join("MAL-2026-0042.json").exists();
    hosted(&reg, "hosted", false).await;
    let (id, digest) = upload(&reg, "hosted", "shared", "1.0").await;
    if late {
        assert!(
            scans(&reg, &digest, "osv").await[0]["idempotency_key"]
                .as_str()
                .unwrap()
                .ends_with(":0"),
            "keyed before any epoch"
        );
        osv_db(&db);
        let adapters = reg.state().embedded_osv.lock().unwrap().clone();
        for a in adapters {
            a.refresh().unwrap();
        }
    }
    let d = reg.wait_state(&id, "published").await;
    assert_eq!(verdict(&d, "osv").unwrap()["verdict"], "clean");
    let jobs_before = reg.jobs("scan").await.len();
    assert_eq!(scans(&reg, &digest, "osv").await.len(), 1);

    let up = StubUpstream::start().await;
    up.add("shared", "1.0", stub_archive("shared", "1.0", None, None));
    reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "12s" } }))
        .await;
    let t0 = Instant::now();
    let r = reg
        .get("/default/px/files/shared/1.0/shared-1.0.tar.gz")
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
    assert!(t0.elapsed() < Duration::from_secs(12), "within the hold");
    assert_eq!(format!("sha256:{}", common::sha256_hex(&r.body)), digest);
    assert_eq!(reg.jobs("scan").await.len(), jobs_before, "no new scan job");
    let px = reg
        .wait_file_state("px", "shared", "1.0", "published")
        .await;
    let px = reg.decision(px["id"].as_str().unwrap()).await;
    let osv: Vec<&Value> = px["verdicts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["adapter"] == "osv")
        .collect();
    assert_eq!(osv.len(), 1, "the one shared verdict");
    assert_eq!(osv[0]["job_id"], verdict(&d, "osv").unwrap()["job_id"]);
    up.stop();
    reg.stop().await;
}

/// Crit 5: an advisory adapter answering slowly, or failing, never holds
/// or moves a decision; its verdict is recorded when it arrives.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_advisory_adapters_never_gate() {
    for b in backends() {
        let scanners = format!(
            "{}\n[scanners.advisory-test]\nrequired = false\nmedia_types = [\"{STUB}\"]\negress = \"none\"\n",
            osv_embedded(Path::new("{DB}"))
        );
        let (reg, _) = start_with(b, &scanners).await;
        hosted(&reg, "hosted", false).await;
        let slow = Duration::from_secs(4);
        let stop = spawn(
            &reg,
            StubAdapter::new(client(&reg), "advisory-test", "1", "advisory").scripted(Script {
                verdict: Some("findings".into()),
                delay: Some(slow),
                fail: false,
                delays: Default::default(),
            }),
        );
        let t0 = Instant::now();
        let (id, digest) = upload(&reg, "hosted", "advised", "1.0").await;
        let d = reg.wait_state(&id, "published").await;
        assert!(
            t0.elapsed() < slow,
            "published on the required verdict alone"
        );
        assert!(verdict(&d, "advisory-test").is_none(), "not in yet");
        assert_eq!(scans(&reg, &digest, "advisory-test").await.len(), 1);
        // The advisory verdict lands later and moves nothing.
        let mut found = None;
        for _ in 0..400 {
            let d = reg.decision(&id).await;
            if let Some(v) = verdict(&d, "advisory-test") {
                found = Some((d.clone(), v.clone()));
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let (d, v) = found.expect("the advisory verdict was recorded");
        assert_eq!(v["verdict"], "findings");
        assert_eq!(d["state"], "published");
        assert_eq!(d["revision"], reg.decision(&id).await["revision"]);
        let _ = stop.send(true);

        // A failing advisory adapter: its scan dies, the decision stays.
        let stop = spawn(
            &reg,
            StubAdapter::new(client(&reg), "advisory-test", "1", "advisory").scripted(Script {
                verdict: None,
                delay: None,
                fail: true,
                delays: Default::default(),
            }),
        );
        let (id, digest) = upload(&reg, "hosted", "advised", "2.0").await;
        reg.wait_state(&id, "published").await;
        let mut dead = false;
        for _ in 0..600 {
            if scans(&reg, &digest, "advisory-test").await[0]["state"] == "dead" {
                dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(dead, "the advisory scan went dead");
        tokio::time::sleep(Duration::from_millis(400)).await;
        let d = reg.decision(&id).await;
        assert_eq!(
            d["state"], "published",
            "a dead advisory scan moves nothing"
        );
        assert!(
            events_of(&reg, "decision.quarantined").await.is_empty(),
            "nothing was quarantined"
        );
        let _ = stop.send(true);
        reg.stop().await;
    }
}

/// Crit 6 (INV-10, AD-60): a `content` adapter is leased only what a
/// public repository, or a private one that opted in, holds.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_content_never_leaves_a_private_repository_without_opt_in() {
    for b in backends() {
        let content = |required: bool| {
            format!(
                "{}\n[scanners.content-test]\nrequired = {required}\nmedia_types = [\"{STUB}\"]\negress = \"content\"\negress_hosts = [\"scanner.example\"]\n",
                osv_embedded(Path::new("{DB}"))
            )
        };
        let (reg, text) = start_with(b, &content(false)).await;
        hosted(&reg, "pub", false).await;
        hosted(&reg, "priv", true).await;
        let adapter = || StubAdapter::new(client(&reg), "content-test", "1", "content");
        let stop = spawn(&reg, adapter());

        // Advisory: the private file never waits on it and gets no job.
        let (pub_a, pub_a_digest) = upload(&reg, "pub", "a", "1.0").await;
        let (priv_b, priv_b_digest) = upload(&reg, "priv", "b", "1.0").await;
        reg.wait_state(&priv_b, "published").await;
        reg.wait_state(&pub_a, "published").await;
        assert!(scans(&reg, &priv_b_digest, "content-test").await.is_empty());
        let mut leased = false;
        for _ in 0..400 {
            let j = scans(&reg, &pub_a_digest, "content-test").await;
            if j.first().is_some_and(|j| j["state"] == "done") {
                leased = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(leased, "the public file's content scan ran");
        let _ = stop.send(true);

        // Required: the private file fails closed, naming the cause.
        let text_required = text.replace(
            "[scanners.content-test]\nrequired = false",
            "[scanners.content-test]\nrequired = true",
        );
        assert_ne!(text_required, text);
        let reg = reg.restart(&text_required).await;
        let adapter = || StubAdapter::new(client(&reg), "content-test", "1", "content");
        let stop = spawn(&reg, adapter());
        let (priv_c, priv_c_digest) = upload(&reg, "priv", "c", "1.0").await;
        let d = reg.wait_state(&priv_c, "quarantined").await;
        assert_eq!(d["reason"], "lifecycle.scanner_unavailable");
        let q = events_of(&reg, "decision.quarantined").await;
        let q = q
            .iter()
            .find(|e| e["payload"]["decision_id"] == priv_c.as_str())
            .unwrap();
        assert_eq!(
            q["payload"]["detail"],
            json!({ "adapter": "content-test", "cause": "egress_not_permitted" })
        );
        assert!(scans(&reg, &priv_c_digest, "content-test").await.is_empty());
        // The adapters it may reach still scan it (story 3.4 crit 3: the
        // static stage scans a private skill its semantic stage never
        // sees; AD-60: a metadata adapter receives private jobs), and
        // their verdicts never release it (story 3.4 review O5: proved on
        // every backend).
        let mut osv_done = false;
        for _ in 0..400 {
            let j = scans(&reg, &priv_c_digest, "osv").await;
            if j.first().is_some_and(|j| j["state"] == "done") {
                osv_done = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(osv_done, "the eligible metadata adapter scanned it");
        let d = reg.decision(&priv_c).await;
        assert_eq!(d["state"], "quarantined", "{d}");
        assert_eq!(d["reason"], "lifecycle.scanner_unavailable", "{d}");
        let (pub_d, _) = upload(&reg, "pub", "d", "1.0").await;
        let d = reg.wait_state(&pub_d, "published").await;
        assert!(verdict(&d, "content-test").is_some(), "required and leased");

        // An opt-in names a registered content adapter only.
        let r = reg.admin_get("/api/v1/orgs/default/repos/priv").await;
        let rev = r.json()["revision"].clone();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/priv",
                json!({ "revision": rev, "config": { "scanning": { "content_opt_in": ["osv"] } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            r.json()["detail"]["field"],
            "config.scanning.content_opt_in"
        );
        // The opt-in is an audited config change; the next upload is
        // leased to the adapter.
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/priv",
                json!({ "revision": rev, "config": { "scanning": { "content_opt_in": ["content-test"] } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let updated = events_of(&reg, "repository.updated").await;
        let last = updated.last().unwrap();
        assert_eq!(
            last["payload"]["after"]["config"]["scanning"]["content_opt_in"],
            json!(["content-test"])
        );
        assert_eq!(last["principal"]["kind"], "bootstrap_admin");
        let (priv_e, _) = upload(&reg, "priv", "e", "1.0").await;
        let d = reg.wait_state(&priv_e, "published").await;
        assert_eq!(verdict(&d, "content-test").unwrap()["verdict"], "clean");
        let _ = stop.send(true);

        // Lease time: a public file's content scan queued, then the
        // repository turns private without opt-in: the job is refused.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (pub_f, pub_f_digest) = upload(&reg, "pub", "f", "1.0").await;
        let r = reg.admin_get("/api/v1/orgs/default/repos/pub").await;
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/pub",
                json!({ "revision": r.json()["revision"], "visibility": "private" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let stop = spawn(&reg, adapter());
        let d = reg.wait_state(&pub_f, "quarantined").await;
        assert_eq!(d["reason"], "lifecycle.scanner_unavailable");
        // Refused at lease (the job is held only between the lease and
        // its refusal, never handed out); the decision itself already
        // failed closed when its required verdicts were evaluated.
        let mut job = Value::Null;
        for _ in 0..400 {
            job = scans(&reg, &pub_f_digest, "content-test").await.remove(0);
            if job["state"] == "dead" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(job["state"], "dead", "{job}");
        assert_eq!(job["last_error"], "jobs.egress_refused");
        let _ = stop.send(true);
        reg.stop().await;
    }
}

/// Review F26 (gap): an opt-in added while a private file is still
/// scanning offers that file to the content adapter through the
/// repository PATCH. Review F7: an adapter re-registered as `content`
/// after its job was queued is refused at lease for a private repository
/// without opt-in, although the job was queued as `metadata`.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_opt_in_offers_waiting_files_and_lease_checks_the_current_registration() {
    for b in backends() {
        let scanners = format!(
            "[scanners.gate]\nrequired = true\nmedia_types = [\"{STUB}\"]\negress = \"none\"\n\
             [scanners.content-test]\nrequired = false\nmedia_types = [\"{STUB}\"]\negress = \"content\"\negress_hosts = [\"scanner.example\"]\n\
             [scanners.turncoat]\nrequired = false\nmedia_types = [\"{STUB}\"]\negress = \"metadata\"\n"
        );
        let (reg, text) = start_with(b, &scanners).await;
        hosted(&reg, "priv", true).await;
        // `gate` has no worker yet: the file waits in scanning.
        let (priv_a, digest) = upload(&reg, "priv", "a", "1.0").await;
        assert!(scans(&reg, &digest, "content-test").await.is_empty());
        assert_eq!(
            scans(&reg, &digest, "turncoat").await.len(),
            1,
            "metadata is leased private files"
        );
        let r = reg.admin_get("/api/v1/orgs/default/repos/priv").await;
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/priv",
                json!({ "revision": r.json()["revision"], "config": { "scanning": { "content_opt_in": ["content-test"] } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(
            scans(&reg, &digest, "content-test").await.len(),
            1,
            "the opt-in offered the waiting file"
        );
        let stop_content = spawn(
            &reg,
            StubAdapter::new(client(&reg), "content-test", "1", "content"),
        );
        let stop_gate = spawn(&reg, StubAdapter::new(client(&reg), "gate", "1", "gate"));
        let d = reg.wait_state(&priv_a, "published").await;
        let mut advisory = None;
        for _ in 0..400 {
            let d = reg
                .admin_get(&format!("/api/v1/decisions/{priv_a}"))
                .await
                .json();
            if let Some(v) = verdict(&d, "content-test") {
                advisory = Some(v.clone());
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(advisory.unwrap()["verdict"], "clean", "{d}");
        let _ = stop_content.send(true);

        // `turncoat` queued as metadata for a private file without
        // opt-in, then re-registered as content: refused at lease.
        hosted(&reg, "priv2", true).await;
        let (_, digest2) = upload(&reg, "priv2", "b", "1.0").await;
        let queued = scans(&reg, &digest2, "turncoat").await;
        assert_eq!(queued[0]["payload"]["egress"], "metadata");
        let _ = stop_gate.send(true);
        let changed = text.replace(
            "[scanners.turncoat]\nrequired = false\nmedia_types = [\"application/vnd.openseat.stub.archive\"]\negress = \"metadata\"\n",
            "[scanners.turncoat]\nrequired = false\nmedia_types = [\"application/vnd.openseat.stub.archive\"]\negress = \"content\"\negress_hosts = [\"scanner.example\"]\n",
        );
        assert_ne!(changed, text);
        let reg = reg.restart(&changed).await;
        let stop = spawn(
            &reg,
            StubAdapter::new(client(&reg), "turncoat", "1", "turncoat"),
        );
        let mut job = Value::Null;
        for _ in 0..400 {
            job = scans(&reg, &digest2, "turncoat").await.remove(0);
            if job["state"] == "dead" || job["state"] == "done" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(job["state"], "dead", "{job}");
        assert_eq!(job["last_error"], "jobs.egress_refused");
        let _ = stop.send(true);
        reg.stop().await;
    }
}

/// Every `osv` scan job, leased and failed by a stand-in worker until it
/// is dead (an adapter that crashes on every attempt).
async fn crash_until_dead(reg: &Reg) {
    for _ in 0..60 {
        let jobs: Vec<Value> = reg
            .jobs("scan")
            .await
            .into_iter()
            .filter(|j| j["payload"]["adapter"] == "osv")
            .collect();
        if !jobs.is_empty() && jobs.iter().all(|j| j["state"] == "dead") {
            return;
        }
        let r = reg
            .post(
                "/api/v1/jobs/lease",
                json!({ "kinds": ["scan"], "capabilities": ["adapter:osv"], "max": 4,
                        "wait": "500ms", "worker": "crashing" }),
            )
            .await;
        for j in r.json()["jobs"].as_array().cloned().unwrap_or_default() {
            reg.post(
                &format!("/api/v1/jobs/{}/result", j["id"].as_str().unwrap()),
                json!({ "fencing": j["fencing"], "idempotency_key": j["idempotency_key"],
                        "outcome": "failed", "error": { "code": "osv.crashed", "message": "down" } }),
            )
            .await;
        }
    }
    panic!("the scans never died: {:?}", reg.jobs("scan").await);
}

/// Crit 7 (R11, INV-6): with the required adapter stopped nothing is
/// published; a first fetch answers 503 with Retry-After within its hold;
/// once the scan is dead the decision is quarantined
/// `lifecycle.scanner_unavailable`. On Postgres the uploads and first
/// fetches go through two serving replicas, and neither publishes.
#[tokio::test(flavor = "multi_thread")]
async fn crit7_nothing_is_published_while_the_required_adapter_is_down() {
    for b in backends() {
        // Registered, external, and not running.
        let osv_down = format!("[scanners.osv]\nrequired = true\nmedia_types = [\"{STUB}\"]\n");
        let (reg, text) = start_with(b, &osv_down).await;
        // A second serving replica on the same Postgres database.
        let second = if b == Backend::Postgres {
            let c = registry_server::config::parse(&text).unwrap();
            let running =
                registry_server::start_with_types(c, registry_server::app::type_registry())
                    .await
                    .unwrap();
            Some(running)
        } else {
            None
        };
        let other = second
            .as_ref()
            .map(|r| Reg::remote(&format!("http://{}", r.addr), &reg.token, b));
        let replicas: Vec<&Reg> = std::iter::once(&reg).chain(other.as_ref()).collect();

        hosted(&reg, "hosted", false).await;
        let up = StubUpstream::start().await;
        reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "2s" } }))
            .await;
        let mut uploads = Vec::new();
        let mut fetches = Vec::new();
        for (i, r) in replicas.iter().enumerate() {
            uploads.push(upload(r, "hosted", &format!("up{i}"), "1.0").await);
            let name = format!("ff{i}");
            up.add(&name, "1.0", stub_archive(&name, "1.0", None, None));
            let t0 = Instant::now();
            let resp = r
                .get(&format!("/default/px/files/{name}/1.0/{name}-1.0.tar.gz"))
                .await;
            let held = t0.elapsed();
            assert_eq!(
                resp.status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{:?}",
                resp.json()
            );
            assert_eq!(resp.header("retry-after"), Some("1"));
            assert_eq!(
                resp.header("x-openseat-error"),
                Some("proxy.first_fetch_pending")
            );
            assert!(
                held < Duration::from_secs(4),
                "answered within the hold: {held:?}"
            );
            fetches.push(name);
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        for (id, _) in &uploads {
            assert_eq!(reg.decision(id).await["state"], "scanning");
        }
        // Every scan dies (a crashing adapter); every decision fails
        // closed, on every replica.
        crash_until_dead(&reg).await;
        for (id, _) in &uploads {
            let d = reg.wait_state(id, "quarantined").await;
            assert_eq!(d["reason"], "lifecycle.scanner_unavailable");
        }
        for name in &fetches {
            let d = reg.wait_file_state("px", name, "1.0", "quarantined").await;
            assert_eq!(d["reason"], "lifecycle.scanner_unavailable");
            for r in &replicas {
                let resp = r
                    .get(&format!("/default/px/files/{name}/1.0/{name}-1.0.tar.gz"))
                    .await;
                assert_eq!(resp.status, StatusCode::FORBIDDEN);
                assert_eq!(resp.json()["code"], "artifact.quarantined");
            }
        }
        let q = events_of(&reg, "decision.quarantined").await;
        assert!(
            q.iter().all(|e| e["payload"]["detail"]["cause"] == "dead"
                && e["payload"]["detail"]["adapter"] == "osv"),
            "{q:?}"
        );
        assert!(
            events_of(&reg, "decision.published").await.is_empty(),
            "no replica published anything"
        );
        if let Some(r) = second {
            r.shutdown().await;
        }
        up.stop();
        reg.stop().await;
    }
}

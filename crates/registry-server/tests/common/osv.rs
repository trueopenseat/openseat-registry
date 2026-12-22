//! The embedded OSV adapter over npm tarballs (E08 story 8.3): its
//! operator data in `db_dir`, and a malicious-packages feed served here
//! on 127.0.0.1 (never osv.dev or GitHub), with a registry on an
//! injected clock so days close when a test says.

use super::{Backend, Reg, config_text_timed, start_text_clocked};
use registry_types::time::OffsetClock;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Short job and scheduler timings (feed refresh, epoch, fan-out and
/// rescan run within a test).
pub const FAST: &str = r#"
[jobs]
poll_interval = "50ms"
backoff_base = "50ms"
backoff_max = "200ms"
lease_ttl = "2s"
[scheduler]
renew_every = "200ms"
tick = "300ms"
"#;

/// An OSV record of `name` (ecosystem npm) affecting what `affected`
/// says (`versions` and/or `ranges` of the package).
pub fn record(id: &str, name: &str, summary: &str, affected: Value, extra: Value) -> Value {
    let mut a = json!({ "package": { "ecosystem": "npm", "name": name } });
    for (k, v) in affected.as_object().unwrap() {
        a[k] = v.clone();
    }
    let mut r = json!({ "id": id, "summary": summary, "affected": [a] });
    for (k, v) in extra.as_object().unwrap() {
        r[k] = v.clone();
    }
    r
}

/// A malicious-packages entry listing `name` (every version).
pub fn malicious(id: &str, name: &str) -> Vec<u8> {
    serde_json::to_vec(&record(
        id,
        name,
        &format!("Malicious code in {name} (npm)"),
        json!({ "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }] }] }),
        json!({}),
    ))
    .unwrap()
}

/// lodash's prototype pollution advisory (as GHSA-35jh-r3h4-6jhm, cut
/// down): versions before 4.17.21, high.
pub fn lodash_advisory() -> Value {
    record(
        "GHSA-35jh-r3h4-6jhm",
        "lodash",
        "Command Injection in lodash",
        json!({ "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "4.17.21" }] }] }),
        json!({ "aliases": ["CVE-2021-23337"], "database_specific": { "severity": "HIGH" } }),
    )
}

/// Writes an operator OSV entry into `db`.
pub fn write_entry(db: &Path, file: &str, entry: &Value) {
    std::fs::write(db.join(file), serde_json::to_vec(entry).unwrap()).unwrap();
}

/// The malicious-packages feed: one `.json` OSV entry a test changes.
pub struct Feed {
    pub url: String,
    body: Arc<Mutex<Vec<u8>>>,
}

impl Feed {
    pub async fn start() -> Feed {
        use axum::routing::get;
        let body = Arc::new(Mutex::new(malicious("MAL-2026-0001", "nothing-here")));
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

    pub fn list(&self, entry: Vec<u8>) {
        *self.body.lock().unwrap() = entry;
    }
}

/// `[scanners.osv]`: required for npm tarballs, embedded, its data in
/// `db` and fed by `feed`.
pub fn scanners(db: &Path, feed: &str) -> String {
    format!(
        "[scanners.osv]\nrequired = true\nmedia_types = [\"{}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\nfeeds = [\"{feed}\"]\nrefresh = \"6h\"\n",
        registry_eco_npm::TARBALL_MEDIA_TYPE,
        db.display()
    )
}

/// A registry with [`scanners`] and `extra` config, its clock at `at`.
pub async fn start(
    b: Backend,
    db: &Path,
    feed: &Feed,
    at: i64,
    extra: &str,
) -> (Reg, Arc<OffsetClock>) {
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "{}\n{extra}",
        config_text_timed(b, dir.path(), &scanners(db, &feed.url), FAST).await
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
    (reg, clock)
}

/// Refreshes every embedded OSV adapter of `reg` now (its feeds are
/// fetched again; the run loop announces the new epoch).
pub async fn refresh_feeds(reg: &Reg) {
    let adapters = reg.state().embedded_osv.lock().unwrap().clone();
    assert!(!adapters.is_empty(), "an embedded OSV adapter runs");
    for a in adapters {
        tokio::task::spawn_blocking(move || a.refresh())
            .await
            .unwrap()
            .unwrap();
    }
}

/// POSTs npm's bulk advisory request (gzip, as npm sends it) to the view
/// at `base` (`/default/js`, `/default/js@2030-03-10`) with `token`.
pub async fn bulk(reg: &Reg, base: &str, token: Option<&str>, body: &Value) -> super::Resp {
    use std::io::Write as _;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(&serde_json::to_vec(body).unwrap()).unwrap();
    let mut rb = reg
        .http
        .post(format!(
            "{}{base}/-/npm/v1/security/advisories/bulk",
            reg.base
        ))
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .body(e.finish().unwrap());
    if let Some(t) = token {
        rb = rb.bearer_auth(t);
    }
    reg.send(rb).await
}

//! A local stub upstream for proxy tests: serves the stub type's upstream
//! protocol (`simple/`, `simple/{package}/`, `files/…`) from memory on
//! 127.0.0.1, counts requests, and can be told to fail. Proxy tests never
//! touch the real internet.

use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Inner {
    /// package → version → archive bytes
    packages: Mutex<BTreeMap<String, BTreeMap<String, Vec<u8>>>>,
    /// The sha256 announced for a file, when it differs from its bytes.
    lies: Mutex<BTreeMap<String, String>>,
    doc_hits: AtomicUsize,
    file_hits: AtomicUsize,
    down: AtomicBool,
    /// Files answer 500 (documents still answer).
    files_down: AtomicBool,
    /// Milliseconds a package document takes to answer.
    doc_delay_ms: AtomicU64,
    /// Milliseconds a file takes to answer.
    file_delay_ms: AtomicU64,
}

#[derive(Clone)]
pub struct StubUpstream {
    inner: Arc<Inner>,
    pub url: String,
    stop: Arc<tokio::sync::Notify>,
}

fn sha(bytes: &[u8]) -> String {
    super::sha256_hex(bytes)
}

impl StubUpstream {
    pub async fn start() -> StubUpstream {
        let inner = Arc::new(Inner::default());
        let app = Router::new()
            .route("/simple/", get(root))
            .route("/simple/{package}/", get(package))
            .route("/files/{package}/{version}/{filename}", get(file))
            .with_state(inner.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(tokio::sync::Notify::new());
        let s = stop.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move { s.notified().await })
                .await;
        });
        StubUpstream { inner, url, stop }
    }

    /// Publishes `name` `version` upstream with these archive bytes.
    pub fn add(&self, name: &str, version: &str, archive: Vec<u8>) {
        self.inner
            .packages
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_default()
            .insert(version.to_owned(), archive);
    }

    /// Publishes a stub archive whose adapter answers after `delay_ms`.
    pub fn add_stub(
        &self,
        name: &str,
        version: &str,
        verdict: Option<&str>,
        delay_ms: u64,
    ) -> Vec<u8> {
        let a = registry_testkit::stub_archive(name, version, verdict, Some(delay_ms));
        self.add(name, version, a.clone());
        a
    }

    /// Announces a wrong sha256 for a file.
    pub fn lie_about(&self, filename: &str) {
        self.inner
            .lies
            .lock()
            .unwrap()
            .insert(filename.to_owned(), "00".repeat(32));
    }

    /// Announces no sha256 for a file.
    pub fn hide_digest(&self, filename: &str) {
        self.inner
            .lies
            .lock()
            .unwrap()
            .insert(filename.to_owned(), String::new());
    }

    /// Files (not documents) answer 500 while `down`.
    pub fn set_files_down(&self, down: bool) {
        self.inner.files_down.store(down, Ordering::SeqCst);
    }

    /// Announces a file's true sha256 again.
    pub fn tell_truth(&self, filename: &str) {
        self.inner.lies.lock().unwrap().remove(filename);
    }

    /// Removes a version from upstream.
    pub fn remove(&self, name: &str, version: &str) {
        if let Some(v) = self.inner.packages.lock().unwrap().get_mut(name) {
            v.remove(version);
        }
    }

    /// Package documents answer after `ms`.
    pub fn set_doc_delay(&self, ms: u64) {
        self.inner.doc_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// Files answer after `ms`.
    pub fn set_file_delay(&self, ms: u64) {
        self.inner.file_delay_ms.store(ms, Ordering::SeqCst);
    }

    pub fn set_down(&self, down: bool) {
        self.inner.down.store(down, Ordering::SeqCst);
    }

    pub fn doc_hits(&self) -> usize {
        self.inner.doc_hits.load(Ordering::SeqCst)
    }

    pub fn file_hits(&self) -> usize {
        self.inner.file_hits.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.stop.notify_waiters();
    }
}

fn down() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, "upstream down").into_response()
}

async fn root(State(s): State<Arc<Inner>>) -> Response {
    if s.down.load(Ordering::SeqCst) {
        return down();
    }
    s.doc_hits.fetch_add(1, Ordering::SeqCst);
    let names: Vec<String> = s.packages.lock().unwrap().keys().cloned().collect();
    axum::Json(json!({ "packages": names })).into_response()
}

async fn package(State(s): State<Arc<Inner>>, Path(name): Path<String>) -> Response {
    if s.down.load(Ordering::SeqCst) {
        return down();
    }
    s.doc_hits.fetch_add(1, Ordering::SeqCst);
    let delay = s.doc_delay_ms.load(Ordering::SeqCst);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    let packages = s.packages.lock().unwrap();
    let Some(versions) = packages.get(&name) else {
        return (StatusCode::NOT_FOUND, "no such package").into_response();
    };
    let lies = s.lies.lock().unwrap();
    let files: Vec<_> = versions
        .iter()
        .map(|(v, bytes)| {
            let filename = format!("{name}-{v}.tar.gz");
            json!({
                "version": v,
                "filename": filename,
                "sha256": match lies.get(&filename) {
                    Some(l) if l.is_empty() => serde_json::Value::Null,
                    Some(l) => json!(l),
                    None => json!(sha(bytes)),
                },
                "url": format!("/files/{name}/{v}/{filename}"),
                "yanked": false,
            })
        })
        .collect();
    axum::Json(json!({ "name": name, "files": files })).into_response()
}

async fn file(
    State(s): State<Arc<Inner>>,
    Path((name, version, _filename)): Path<(String, String, String)>,
) -> Response {
    if s.down.load(Ordering::SeqCst) {
        return down();
    }
    s.file_hits.fetch_add(1, Ordering::SeqCst);
    if s.files_down.load(Ordering::SeqCst) {
        return down();
    }
    let delay = s.file_delay_ms.load(Ordering::SeqCst);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    match s
        .packages
        .lock()
        .unwrap()
        .get(&name)
        .and_then(|v| v.get(&version))
    {
        Some(b) => b.clone().into_response(),
        None => (StatusCode::NOT_FOUND, "no such file").into_response(),
    }
}

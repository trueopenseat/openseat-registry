//! A local Pkg server for `julia` proxy tests (story 9.2): serves a
//! General-shaped registry (`registries`, the registry tarball by its tree
//! hash), package tarballs at `package/{uuid}/{hash}` and artifacts at
//! `artifact/{hash}`, from memory on 127.0.0.1, as `pkg.julialang.org`
//! serves General. It counts requests, can slow its files and can serve
//! other bytes under a hash.

#![allow(dead_code)]

use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use registry_eco_julia::fixture::{Pkg, UpstreamRegistry, tree_hash_of};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Inner {
    registry: Mutex<UpstreamRegistry>,
    /// Every registry tarball served so far, by tree hash (a client that
    /// read `registries` before a change still gets its tarball).
    tarballs: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Package and artifact bytes by tree hash.
    files: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Bytes served in place of a hash's own.
    swapped: Mutex<BTreeMap<String, Vec<u8>>>,
    file_delay_ms: AtomicU64,
    hits: Mutex<BTreeMap<String, usize>>,
}

#[derive(Clone)]
pub struct FakePkgServer {
    inner: Arc<Inner>,
    pub url: String,
    stop: Arc<tokio::sync::Notify>,
}

impl FakePkgServer {
    pub async fn start() -> FakePkgServer {
        let inner = Arc::new(Inner::default());
        let app = Router::new()
            .route("/registries", get(registries))
            .route("/registry/{uuid}/{hash}", get(registry))
            .route("/package/{uuid}/{hash}", get(file))
            .route("/artifact/{hash}", get(artifact))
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
        FakePkgServer { inner, url, stop }
    }

    pub fn stop(&self) {
        self.stop.notify_waiters();
    }

    /// Registers `p` (a new version) in the registry and serves its
    /// tarball; its tree hash.
    pub fn add(&self, p: &Pkg) -> String {
        let bytes = p.tarball();
        let hash = tree_hash_of(&bytes);
        self.inner.files.lock().unwrap().insert(hash.clone(), bytes);
        self.inner.registry.lock().unwrap().add(p.clone());
        hash
    }

    pub fn yank(&self, name: &str, version: &str) {
        self.inner.registry.lock().unwrap().yank(name, version);
    }

    /// Serves an artifact under its tree hash.
    pub fn add_artifact(&self, hash: &str, bytes: Vec<u8>) {
        self.inner
            .files
            .lock()
            .unwrap()
            .insert(hash.to_owned(), bytes);
    }

    /// Serves `bytes` in place of `hash`'s own.
    pub fn swap(&self, hash: &str, bytes: Vec<u8>) {
        self.inner
            .swapped
            .lock()
            .unwrap()
            .insert(hash.to_owned(), bytes);
    }

    pub fn delay_files(&self, ms: u64) {
        self.inner.file_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// Requests of `path` (e.g. `/registries`, `/artifact/<hash>`).
    pub fn hits(&self, path: &str) -> usize {
        self.inner
            .hits
            .lock()
            .unwrap()
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    /// The registry tarball the server names now: (tree hash, bytes).
    pub fn current(&self) -> (String, Vec<u8>) {
        current(&self.inner)
    }
}

fn hit(inner: &Inner, path: String) {
    *inner.hits.lock().unwrap().entry(path).or_default() += 1;
}

fn current(inner: &Inner) -> (String, Vec<u8>) {
    let (hash, bytes) = inner.registry.lock().unwrap().tarball();
    inner
        .tarballs
        .lock()
        .unwrap()
        .insert(hash.clone(), bytes.clone());
    (hash, bytes)
}

async fn registries(State(inner): State<Arc<Inner>>) -> Response {
    hit(&inner, "/registries".to_owned());
    let (hash, _) = current(&inner);
    let uuid = inner.registry.lock().unwrap().uuid.clone();
    format!("/registry/{uuid}/{hash}\n").into_response()
}

async fn registry(
    State(inner): State<Arc<Inner>>,
    Path((uuid, hash)): Path<(String, String)>,
) -> Response {
    hit(&inner, format!("/registry/{uuid}/{hash}"));
    match inner.tarballs.lock().unwrap().get(&hash) {
        Some(b) => b.clone().into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn serve(inner: &Inner, path: String, hash: &str) -> Response {
    hit(inner, path);
    let delay = inner.file_delay_ms.load(Ordering::SeqCst);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    if let Some(b) = inner.swapped.lock().unwrap().get(hash) {
        return b.clone().into_response();
    }
    match inner.files.lock().unwrap().get(hash) {
        Some(b) => b.clone().into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn file(
    State(inner): State<Arc<Inner>>,
    Path((uuid, hash)): Path<(String, String)>,
) -> Response {
    serve(&inner, format!("/package/{uuid}/{hash}"), &hash).await
}

async fn artifact(State(inner): State<Arc<Inner>>, Path(hash): Path<String>) -> Response {
    serve(&inner, format!("/artifact/{hash}"), &hash).await
}

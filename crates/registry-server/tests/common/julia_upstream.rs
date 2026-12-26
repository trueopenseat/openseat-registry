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
use registry_eco_julia::fixture::{
    self as fx, Member, Pkg, UpstreamRegistry, artifacts_toml, tree_hash_of,
};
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
    /// `registries` answers `503` while set (an upstream down).
    registries_down: std::sync::atomic::AtomicBool,
    /// How long `registries` takes to answer (an upstream slower than a
    /// hold).
    registries_delay_ms: AtomicU64,
    /// Lines `registries` names after its own registry (an upstream
    /// listing several registries).
    also_listed: Mutex<Vec<String>>,
    /// Registry files served in place of the built registry's (a
    /// recorded sample of the real General).
    raw: Mutex<Option<BTreeMap<String, Vec<u8>>>>,
    /// A registry tarball packed beforehand, served in place of the built
    /// registry's: (its registry's UUID, its tree hash, its bytes).
    packed: Mutex<Option<(String, String, bytes::Bytes)>>,
    hits: Mutex<BTreeMap<String, usize>>,
    /// How the registry tarball is sent.
    pace: Mutex<Pace>,
    /// Requests of a registry tarball that are being answered, and the
    /// most there were at once.
    flying: AtomicU64,
    most_flying: AtomicU64,
}

/// How an upstream sends a body.
#[derive(Clone, Copy, Default)]
pub enum Pace {
    #[default]
    Whole,
    /// With its length named first.
    Sized,
    /// After this many ms.
    Late(u64),
    /// Sixteen bytes every 100 ms.
    Trickle,
    /// Half of it, and no more.
    Stall,
}

/// One request that is being answered.
struct Flying(Arc<Inner>);

impl Flying {
    fn new(inner: &Arc<Inner>) -> Self {
        let now = inner.flying.fetch_add(1, Ordering::SeqCst) + 1;
        inner.most_flying.fetch_max(now, Ordering::SeqCst);
        Self(inner.clone())
    }
}

impl Drop for Flying {
    fn drop(&mut self) {
        self.0.flying.fetch_sub(1, Ordering::SeqCst);
    }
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

    /// The files of the registry it builds now, by path.
    pub fn registry_files(&self) -> BTreeMap<String, Vec<u8>> {
        self.inner.registry.lock().unwrap().files()
    }

    /// Serves a registry of exactly these files (path → bytes).
    pub fn serve_registry_files(&self, files: BTreeMap<String, Vec<u8>>) {
        *self.inner.raw.lock().unwrap() = Some(files);
    }

    /// Serves this registry tarball as it is: at General's scale packing
    /// it takes seconds, which no read of `registries` should wait for.
    pub fn serve_packed(&self, uuid: &str, hash: &str, tarball: Vec<u8>) {
        *self.inner.packed.lock().unwrap() =
            Some((uuid.to_owned(), hash.to_owned(), tarball.into()));
    }

    /// While `down`, `registries` answers `503`.
    pub fn registries_down(&self, down: bool) {
        self.inner.registries_down.store(down, Ordering::SeqCst);
    }

    /// `registries` answers after `ms` from each request, or once this is
    /// set to 0.
    pub fn delay_registries(&self, ms: u64) {
        self.inner.registries_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// `registries` names `line` too, after its own registry.
    pub fn also_list(&self, line: &str) {
        self.inner.also_listed.lock().unwrap().push(line.to_owned());
    }

    pub fn delay_files(&self, ms: u64) {
        self.inner.file_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// From now on, sends the registry tarball so.
    pub fn pace(&self, pace: Pace) {
        *self.inner.pace.lock().unwrap() = pace;
    }

    /// Requests of a registry tarball that are being answered now.
    pub fn flying(&self) -> u64 {
        self.inner.flying.load(Ordering::SeqCst)
    }

    /// The most there ever were at once.
    pub fn most_flying(&self) -> u64 {
        self.inner.most_flying.load(Ordering::SeqCst)
    }

    /// Requests of `path` (e.g. `/registries`, `/artifact/<hash>`; a HEAD
    /// of an artifact as `HEAD /artifact/<hash>`).
    pub fn hits(&self, path: &str) -> usize {
        self.inner
            .hits
            .lock()
            .unwrap()
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    /// Requests of any path.
    pub fn requests(&self) -> usize {
        self.inner.hits.lock().unwrap().values().sum()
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
    let raw = inner.raw.lock().unwrap().clone();
    let (hash, bytes) = match raw {
        Some(files) => {
            let hash = registry_eco_julia::tree::tree_of_files(files.iter().map(|(p, b)| {
                (
                    p.as_str(),
                    registry_eco_julia::tree::MODE_FILE,
                    b.as_slice(),
                )
            }))
            .unwrap();
            (hash, registry_eco_julia::render::tarball(&files).unwrap())
        }
        None => inner.registry.lock().unwrap().tarball(),
    };
    inner
        .tarballs
        .lock()
        .unwrap()
        .insert(hash.clone(), bytes.clone());
    (hash, bytes)
}

async fn registries(State(inner): State<Arc<Inner>>) -> Response {
    hit(&inner, "/registries".to_owned());
    let started = std::time::Instant::now();
    if inner.registries_delay_ms.load(Ordering::SeqCst) > 0
        && !inner.registries_down.load(Ordering::SeqCst)
    {
        // A slow upstream answers its headers and then its body late: the
        // proxy's sync stays pending for the whole delay. Holding the
        // headers instead would end it at the proxy's response timeout
        // (60 s, `upstream.rs`), and a read held at that moment would get
        // that failure, not the pending answer (story 10.3 CI).
        let body = futures_util::stream::once(async move {
            wait_out(&inner, started).await;
            Ok::<_, std::convert::Infallible>(bytes::Bytes::from(registries_text(&inner)))
        });
        return axum::body::Body::from_stream(body).into_response();
    }
    wait_out(&inner, started).await;
    if inner.registries_down.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    registries_text(&inner).into_response()
}

/// Until the delay has passed since `started`, or is lifted (set to 0).
async fn wait_out(inner: &Inner, started: std::time::Instant) {
    loop {
        let delay = inner.registries_delay_ms.load(Ordering::SeqCst);
        if started.elapsed().as_millis() >= u128::from(delay) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

fn registries_text(inner: &Inner) -> String {
    if let Some((uuid, hash, _)) = &*inner.packed.lock().unwrap() {
        return format!("/registry/{uuid}/{hash}\n");
    }
    let (hash, _) = current(inner);
    let raw_uuid = inner.raw.lock().unwrap().as_ref().and_then(|f| {
        let t: toml::Table = String::from_utf8_lossy(f.get("Registry.toml")?)
            .parse()
            .ok()?;
        t.get("uuid")?.as_str().map(str::to_owned)
    });
    let uuid = raw_uuid.unwrap_or_else(|| inner.registry.lock().unwrap().uuid.clone());
    let mut text = format!("/registry/{uuid}/{hash}\n");
    for line in inner.also_listed.lock().unwrap().iter() {
        text.push_str(line);
        text.push('\n');
    }
    text
}

async fn registry(
    State(inner): State<Arc<Inner>>,
    Path((uuid, hash)): Path<(String, String)>,
) -> Response {
    hit(&inner, format!("/registry/{uuid}/{hash}"));
    let flying = Flying::new(&inner);
    let packed = inner.packed.lock().unwrap().clone();
    let body = match packed {
        Some((_, packed, body)) if packed == hash => Some(body),
        _ => {
            let known = inner.tarballs.lock().unwrap().get(&hash).cloned();
            known.map(bytes::Bytes::from)
        }
    };
    let Some(mut body) = body else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let pace = *inner.pace.lock().unwrap();
    if let Pace::Sized = pace {
        return body.into_response();
    }
    let ms = std::time::Duration::from_millis;
    let half = body.len() / 2;
    let sent = futures_util::stream::unfold(flying, move |flying| {
        let next = match pace {
            Pace::Whole | Pace::Sized | Pace::Late(_) => body.split_to(body.len()),
            Pace::Trickle => body.split_to(body.len().min(16)),
            Pace::Stall => body.split_to(body.len().saturating_sub(half)),
        };
        async move {
            match pace {
                Pace::Whole | Pace::Sized => {}
                Pace::Late(n) => tokio::time::sleep(ms(n)).await,
                Pace::Trickle => tokio::time::sleep(ms(100)).await,
                Pace::Stall if next.is_empty() => std::future::pending().await,
                Pace::Stall => {}
            }
            (!next.is_empty()).then_some((Ok::<_, std::convert::Infallible>(next), flying))
        }
    });
    axum::body::Body::from_stream(sent).into_response()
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

/// A HEAD counts apart (`HEAD /artifact/<hash>`): the proxy asks whether
/// the upstream has an artifact before observing it (code review 9.2 F345).
async fn artifact(
    State(inner): State<Arc<Inner>>,
    method: axum::http::Method,
    Path(hash): Path<String>,
) -> Response {
    let path = if method == axum::http::Method::HEAD {
        format!("HEAD /artifact/{hash}")
    } else {
        format!("/artifact/{hash}")
    };
    serve(&inner, path, &hash).await
}

pub const EX: &str = "4bd1f9c2-6a3e-4c5d-8e7f-0a1b2c3d4e5f";
pub const DEP: &str = "5ce2a0d3-7b4f-4d6e-9f80-1b2c3d4e5f60";
pub const HELLO: &str = "6df3b1e4-8c50-4e7f-a091-2c3d4e5f6071";

/// What the fixture General holds.
pub struct General {
    pub up: FakePkgServer,
    /// Tree hashes by `name version`.
    pub trees: std::collections::BTreeMap<String, String>,
    pub artifact: String,
    pub artifact_bytes: Vec<u8>,
}

impl General {
    pub fn tree(&self, name: &str, version: &str) -> &str {
        &self.trees[&format!("{name} {version}")]
    }
}

/// The host an artifact's `Artifacts.toml` names as its download (Pkg's
/// own fallback when a Pkg server refuses the artifact; code review 9.2
/// F341): it counts requests, and serves the artifact's bytes only when
/// told to (else `404`, as a host the deployment's egress refuses).
#[derive(Clone)]
pub struct FallbackHost {
    pub url: String,
    bytes: Arc<Mutex<Option<Vec<u8>>>>,
    hits: Arc<AtomicU64>,
}

impl FallbackHost {
    pub async fn start() -> FallbackHost {
        let bytes: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
        let hits = Arc::new(AtomicU64::new(0));
        let (b, h) = (bytes.clone(), hits.clone());
        let app = Router::new().route(
            "/hello.tar.gz",
            get(move || {
                h.fetch_add(1, Ordering::SeqCst);
                let served = b.lock().unwrap().clone();
                async move {
                    match served {
                        Some(x) => x.into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hello.tar.gz", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        FallbackHost { url, bytes, hits }
    }

    /// Serves `bytes` from now on.
    pub fn serve(&self, bytes: Vec<u8>) {
        *self.bytes.lock().unwrap() = Some(bytes);
    }

    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::SeqCst)
    }
}

/// A fixture General: `Dep`, `Example` (0.1.0 yanked, 0.2.0 depending on
/// `Dep`, a `0.3.0+0` build) and `HelloArt`, whose `Artifacts.toml` names
/// one platform-independent artifact (its download on a closed port).
pub async fn general() -> General {
    general_with_fallback("http://127.0.0.1:9/hello.tar.gz").await
}

/// [`general`], `HelloArt`'s artifact naming `fallback` as its download.
pub async fn general_with_fallback(fallback: &str) -> General {
    let up = FakePkgServer::start().await;
    let (artifact, artifact_bytes) = fx::artifact(&[
        fx::file("share/hello.txt", "hello from an artifact\n"),
        Member::File {
            path: "bin/hello".into(),
            mode: 0o755,
            bytes: b"#!/bin/sh\necho hello\n".to_vec(),
        },
    ]);
    up.add_artifact(&artifact, artifact_bytes.clone());
    let mut trees = std::collections::BTreeMap::new();
    let pkgs = [
        Pkg::new("Dep", DEP, "0.1.0"),
        Pkg::new("Example", EX, "0.1.0").dep("Dep", DEP, Some("0.1")),
        Pkg::new("Example", EX, "0.2.0").dep("Dep", DEP, Some("0.1")),
        Pkg::new("Example", EX, "0.3.0+0").compat("julia", "1.6"),
        Pkg::new("HelloArt", HELLO, "1.0.0").with(fx::file(
            "Artifacts.toml",
            &artifacts_toml(
                "hello",
                &artifact,
                fallback,
                &super::sha256_hex(&artifact_bytes),
            ),
        )),
    ];
    for p in &pkgs {
        trees.insert(format!("{} {}", p.name, p.version), up.add(p));
    }
    up.yank("Example", "0.1.0");
    General {
        up,
        trees,
        artifact,
        artifact_bytes,
    }
}

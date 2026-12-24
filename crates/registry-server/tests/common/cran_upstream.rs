//! A local CRAN-like upstream for `cran` proxy tests (story 5.1): serves
//! `src/contrib/PACKAGES` (and `.gz`) listing each package's newest
//! version, the source tarballs, and `src/contrib/Archive/<pkg>/` listing
//! and serving the older ones, from memory on 127.0.0.1, laid out as
//! CRAN's own mirrors are. It counts requests and can slow its files.

#![allow(dead_code)]

use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Inner {
    /// package → version → tarball bytes
    packages: Mutex<BTreeMap<String, BTreeMap<String, Vec<u8>>>>,
    /// Extra stanza fields per package (`Imports: R6\n`).
    fields: Mutex<BTreeMap<String, String>>,
    index_hits: AtomicUsize,
    file_hits: Mutex<BTreeMap<String, usize>>,
    file_delay_ms: AtomicU64,
    index_delay_ms: AtomicU64,
    /// `Archive/<pkg>/` listings answer 404 (a mirror that lost them).
    archive_down: std::sync::atomic::AtomicBool,
    /// Packages CRAN removed: no longer in `PACKAGES`, every version under
    /// `Archive/` only.
    delisted: Mutex<std::collections::BTreeSet<String>>,
    /// `<name>_<version>` moved to `Archive/` though newest.
    withdrawn: Mutex<std::collections::BTreeSet<String>>,
    /// Files served with other bytes than their index's `MD5sum` says.
    swapped: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Story 5.3: when each `<name>_<version>` was published
    /// (`YYYY-MM-DD HH:MM`): the current version's `Published:` field and
    /// the archive listings' "Last modified" column.
    published: Mutex<BTreeMap<String, String>>,
    /// Every path requested, in order (story 5.3: no snapshot service).
    paths: Mutex<Vec<String>>,
    /// Review F4/F5: serve as CRAN does: no `Published:` in `PACKAGES`,
    /// and `Archive/<pkg>/` as Apache's HTML table.
    like_cran: std::sync::atomic::AtomicBool,
}

#[derive(Clone)]
pub struct CranUpstream {
    inner: Arc<Inner>,
    pub url: String,
    stop: Arc<tokio::sync::Notify>,
}

pub fn md5_hex(bytes: &[u8]) -> String {
    use md5::Digest;
    hex::encode(md5::Md5::digest(bytes))
}

fn version_key(v: &str) -> Vec<u64> {
    v.split(['.', '-'])
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

impl CranUpstream {
    pub async fn start() -> CranUpstream {
        let inner = Arc::new(Inner::default());
        let log = inner.clone();
        let contrib = Router::new()
            .route("/src/contrib/PACKAGES", get(packages))
            .route("/src/contrib/PACKAGES.gz", get(packages_gz))
            .route("/src/contrib/{file}", get(current_file))
            .route("/src/contrib/Archive/{package}/", get(archive_listing))
            .route("/src/contrib/Archive/{package}/{file}", get(archived_file));
        // Story 5.3: the same content at a PPM-shaped URL (the one UJ-7
        // leaves), `<url>/cran/__linux__/noble/latest`.
        let app = contrib
            .clone()
            .nest("/cran/__linux__/noble/latest", contrib)
            .with_state(inner.clone())
            .layer(axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| {
                    let log = log.clone();
                    async move {
                        log.paths.lock().unwrap().push(req.uri().path().to_owned());
                        next.run(req).await
                    }
                },
            ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(tokio::sync::Notify::new());
        let s = stop.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move { s.notified().await })
                .await;
        });
        CranUpstream { inner, url, stop }
    }

    /// Publishes a source package upstream; its newest version is current.
    pub fn add(&self, name: &str, version: &str, tarball: Vec<u8>) {
        self.inner
            .packages
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_default()
            .insert(version.to_owned(), tarball);
    }

    /// Publishes a fixture source package; returns its bytes.
    pub fn add_package(&self, name: &str, version: &str, extra: &str) -> Vec<u8> {
        let bytes = registry_eco_r::fixture::source_package(name, version, extra);
        self.add(name, version, bytes.clone());
        if !extra.is_empty() {
            self.inner
                .fields
                .lock()
                .unwrap()
                .insert(name.to_owned(), extra.to_owned());
        }
        bytes
    }

    /// Story 5.3: `name` `version` was published at `at` (`YYYY-MM-DD
    /// HH:MM`, UTC).
    pub fn set_published(&self, name: &str, version: &str, at: &str) {
        self.inner
            .published
            .lock()
            .unwrap()
            .insert(format!("{name}_{version}"), at.to_owned());
    }

    /// Every path requested so far.
    pub fn paths(&self) -> Vec<String> {
        self.inner.paths.lock().unwrap().clone()
    }

    pub fn set_file_delay(&self, ms: u64) {
        self.inner.file_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// Slows each `PACKAGES` read by `ms`.
    pub fn set_index_delay(&self, ms: u64) {
        self.inner.index_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// Removes `name` from the index; its versions move to `Archive/`.
    pub fn delist(&self, name: &str) {
        self.inner.delisted.lock().unwrap().insert(name.to_owned());
    }

    /// Moves one version to `Archive/`: the newest other one is current.
    pub fn withdraw(&self, name: &str, version: &str) {
        self.inner
            .withdrawn
            .lock()
            .unwrap()
            .insert(format!("{name}_{version}"));
    }

    /// Serves `bytes` for `<name>_<version>.tar.gz` while the index keeps
    /// the MD5sum of the original.
    pub fn swap_file(&self, name: &str, version: &str, bytes: Vec<u8>) {
        self.inner
            .swapped
            .lock()
            .unwrap()
            .insert(format!("{name}_{version}"), bytes);
    }

    /// Makes every `Archive/<pkg>/` listing answer 404.
    /// Serve `PACKAGES` and the Archive listings as real CRAN does (no
    /// `Published:`, an HTML table listing).
    pub fn set_like_cran(&self, on: bool) {
        self.inner.like_cran.store(on, Ordering::SeqCst);
    }

    pub fn set_archive_down(&self, down: bool) {
        self.inner.archive_down.store(down, Ordering::SeqCst);
    }

    pub fn index_hits(&self) -> usize {
        self.inner.index_hits.load(Ordering::SeqCst)
    }

    /// Requests for files of `package`, current or archived.
    pub fn file_hits(&self, package: &str) -> usize {
        self.inner
            .file_hits
            .lock()
            .unwrap()
            .get(package)
            .copied()
            .unwrap_or(0)
    }

    pub fn stop(&self) {
        self.stop.notify_waiters();
    }
}

/// The version of `name` listed as current: the newest not withdrawn.
fn current_of(s: &Inner, name: &str, versions: &BTreeMap<String, Vec<u8>>) -> Option<String> {
    let withdrawn = s.withdrawn.lock().unwrap();
    versions
        .keys()
        .filter(|v| !withdrawn.contains(&format!("{name}_{v}")))
        .max_by_key(|v| version_key(v))
        .cloned()
}

fn index_text(s: &Inner) -> String {
    let packages = s.packages.lock().unwrap();
    let fields = s.fields.lock().unwrap();
    let delisted = s.delisted.lock().unwrap();
    let mut out = String::new();
    for (name, versions) in packages.iter() {
        if delisted.contains(name) {
            continue;
        }
        let Some(v) = current_of(s, name, versions) else {
            continue;
        };
        let bytes = &versions[&v];
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&format!("Package: {name}\nVersion: {v}\n"));
        if let Some(f) = fields.get(name) {
            out.push_str(f);
        }
        out.push_str("License: MIT + file LICENSE\nNeedsCompilation: no\n");
        out.push_str(&format!("MD5sum: {}\n", md5_hex(bytes)));
        if let Some(at) = s.published.lock().unwrap().get(&format!("{name}_{v}"))
            && !s.like_cran.load(Ordering::SeqCst)
        {
            out.push_str(&format!("Published: {at}:00 UTC\n"));
        }
    }
    out
}

async fn index_delay(s: &Inner) {
    let delay = s.index_delay_ms.load(Ordering::SeqCst);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
}

async fn packages(State(s): State<Arc<Inner>>) -> Response {
    s.index_hits.fetch_add(1, Ordering::SeqCst);
    index_delay(&s).await;
    index_text(&s).into_response()
}

async fn packages_gz(State(s): State<Arc<Inner>>) -> Response {
    use std::io::Write;
    s.index_hits.fetch_add(1, Ordering::SeqCst);
    index_delay(&s).await;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(index_text(&s).as_bytes()).unwrap();
    e.finish().unwrap().into_response()
}

/// `<name>_<version>.tar.gz` split at the first `_`.
fn split(file: &str) -> Option<(String, String)> {
    let stem = file.strip_suffix(".tar.gz")?;
    let (n, v) = stem.split_once('_')?;
    Some((n.to_owned(), v.to_owned()))
}

async fn serve_file(s: &Inner, name: &str, version: &str, archived: bool) -> Response {
    *s.file_hits
        .lock()
        .unwrap()
        .entry(name.to_owned())
        .or_default() += 1;
    let delay = s.file_delay_ms.load(Ordering::SeqCst);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    let packages = s.packages.lock().unwrap();
    let Some(versions) = packages.get(name) else {
        return (StatusCode::NOT_FOUND, "no such package").into_response();
    };
    let newest = current_of(s, name, versions).unwrap_or_default();
    // As on CRAN: the current version under src/contrib/, the others under
    // Archive/ only (every version of a removed package).
    let current = newest == version && !s.delisted.lock().unwrap().contains(name);
    if current == archived {
        return (StatusCode::NOT_FOUND, "not here").into_response();
    }
    if let Some(b) = s.swapped.lock().unwrap().get(&format!("{name}_{version}")) {
        return b.clone().into_response();
    }
    match versions.get(version) {
        Some(b) => b.clone().into_response(),
        None => (StatusCode::NOT_FOUND, "no such file").into_response(),
    }
}

async fn current_file(State(s): State<Arc<Inner>>, Path(file): Path<String>) -> Response {
    match split(&file) {
        Some((n, v)) => serve_file(&s, &n, &v, false).await,
        None => (StatusCode::NOT_FOUND, "no such file").into_response(),
    }
}

async fn archived_file(
    State(s): State<Arc<Inner>>,
    Path((package, file)): Path<(String, String)>,
) -> Response {
    match split(&file) {
        Some((n, v)) if n == package => serve_file(&s, &n, &v, true).await,
        _ => (StatusCode::NOT_FOUND, "no such file").into_response(),
    }
}

async fn archive_listing(State(s): State<Arc<Inner>>, Path(package): Path<String>) -> Response {
    if s.archive_down.load(Ordering::SeqCst) {
        return (StatusCode::NOT_FOUND, "lost").into_response();
    }
    let packages = s.packages.lock().unwrap();
    let Some(versions) = packages.get(&package) else {
        return (StatusCode::NOT_FOUND, "no such package").into_response();
    };
    let newest = current_of(&s, &package, versions).unwrap_or_default();
    let removed = s.delisted.lock().unwrap().contains(&package);
    let older: Vec<&String> = versions
        .keys()
        .filter(|v| removed || **v != newest)
        .collect();
    if older.is_empty() {
        return (StatusCode::NOT_FOUND, "never archived").into_response();
    }
    let mut html = String::from("<html><body><pre>\n<a href=\"../\">Parent Directory</a>\n");
    let published = s.published.lock().unwrap();
    for v in older {
        let f = format!("{package}_{v}.tar.gz");
        let at = published
            .get(&format!("{package}_{v}"))
            .map_or("2026-01-01 12:00", String::as_str);
        if s.like_cran.load(Ordering::SeqCst) {
            html.push_str(&format!(
                "<tr><td valign=\"top\"><img src=\"/icons/compressed.gif\" alt=\"[   ]\"></td><td><a href=\"{f}\">{f}</a></td><td align=\"right\">{at}  </td><td align=\"right\">1.2K</td><td>&nbsp;</td></tr>\n"
            ));
        } else {
            html.push_str(&format!("<a href=\"{f}\">{f}</a> {at} 1.2K\n"));
        }
    }
    html.push_str("</pre></body></html>\n");
    ([(axum::http::header::CONTENT_TYPE, "text/html")], html).into_response()
}

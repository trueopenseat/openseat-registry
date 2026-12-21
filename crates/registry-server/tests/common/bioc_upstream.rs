//! A local bioconductor.org for `bioconductor` proxy tests (story 5.2):
//! serves `/packages/<release>/<tree>/src/contrib/PACKAGES` (and `.gz`)
//! listing each package's newest version in that release's tree, and the
//! source tarballs (the newest at the tree, older ones under
//! `Archive/<package>/`), from memory on 127.0.0.1, laid out as
//! bioconductor.org is. A small synthetic release (story 5.2 assumption):
//! CI stays offline. It counts file requests and records every path asked.

#![allow(dead_code)]

use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// (release, tree) → package → version → (bytes, extra stanza fields)
type Trees = BTreeMap<(String, String), BTreeMap<String, BTreeMap<String, (Vec<u8>, String)>>>;

#[derive(Default)]
struct Inner {
    trees: Mutex<Trees>,
    file_hits: Mutex<BTreeMap<String, usize>>,
    file_delay_ms: AtomicU64,
    /// (release, tree) → the status its index answers instead.
    tree_status: Mutex<BTreeMap<(String, String), u16>>,
    /// Every path asked, in order.
    requests: Mutex<Vec<String>>,
}

#[derive(Clone)]
pub struct BiocUpstream {
    inner: Arc<Inner>,
    /// The server's base (`http://127.0.0.1:<port>`); a release's base,
    /// the proxy's upstream URL, is [`BiocUpstream::release_url`].
    pub url: String,
    stop: Arc<tokio::sync::Notify>,
}

fn version_key(v: &str) -> Vec<u64> {
    v.split(['.', '-'])
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

impl BiocUpstream {
    pub async fn start() -> BiocUpstream {
        let inner = Arc::new(Inner::default());
        let app = Router::new()
            .route("/packages/{release}/{*rest}", get(serve))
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
        BiocUpstream { inner, url, stop }
    }

    /// The base of `release` (`…/packages/3.22`).
    pub fn release_url(&self, release: &str) -> String {
        format!("{}/packages/{release}", self.url)
    }

    /// Publishes a fixture source package in `release`'s `tree` with
    /// `extra` DESCRIPTION and stanza fields; returns its bytes.
    pub fn add_package(
        &self,
        release: &str,
        tree: &str,
        name: &str,
        version: &str,
        extra: &str,
    ) -> Vec<u8> {
        let bytes = registry_eco_r::fixture::source_package(name, version, extra);
        self.inner
            .trees
            .lock()
            .unwrap()
            .entry((release.to_owned(), tree.to_owned()))
            .or_default()
            .entry(name.to_owned())
            .or_default()
            .insert(version.to_owned(), (bytes.clone(), extra.to_owned()));
        bytes
    }

    /// Makes `release`'s `tree` index answer `status` (`None`: as usual).
    pub fn set_tree_status(&self, release: &str, tree: &str, status: Option<u16>) {
        let mut m = self.inner.tree_status.lock().unwrap();
        let k = (release.to_owned(), tree.to_owned());
        match status {
            Some(s) => m.insert(k, s),
            None => m.remove(&k),
        };
    }

    /// Every path asked so far (`/packages/<release>/…`).
    pub fn requests(&self) -> Vec<String> {
        self.inner.requests.lock().unwrap().clone()
    }

    pub fn set_file_delay(&self, ms: u64) {
        self.inner.file_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// Requests for files of `package`.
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

fn md5_hex(bytes: &[u8]) -> String {
    use md5::Digest;
    hex::encode(md5::Md5::digest(bytes))
}

fn index_text(s: &Inner, release: &str, tree: &str) -> Option<String> {
    let trees = s.trees.lock().unwrap();
    let packages = trees.get(&(release.to_owned(), tree.to_owned()))?;
    let mut out = String::new();
    for (name, versions) in packages {
        let Some((v, (bytes, extra))) = versions.iter().max_by_key(|(v, _)| version_key(v)) else {
            continue;
        };
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&format!("Package: {name}\nVersion: {v}\n{extra}"));
        out.push_str("License: MIT + file LICENSE\nNeedsCompilation: no\n");
        out.push_str(&format!("MD5sum: {}\n", md5_hex(bytes)));
    }
    Some(out)
}

async fn serve(
    State(s): State<Arc<Inner>>,
    Path((release, rest)): Path<(String, String)>,
) -> Response {
    s.requests
        .lock()
        .unwrap()
        .push(format!("/packages/{release}/{rest}"));
    let Some((tree, doc)) = rest.split_once("/src/contrib/") else {
        return (StatusCode::NOT_FOUND, "no such path").into_response();
    };
    match doc {
        "PACKAGES" | "PACKAGES.gz" => {
            let status = s
                .tree_status
                .lock()
                .unwrap()
                .get(&(release.clone(), tree.to_owned()))
                .copied();
            if let Some(code) = status {
                return (StatusCode::from_u16(code).unwrap(), "set by the test").into_response();
            }
            let Some(text) = index_text(&s, &release, tree) else {
                return (StatusCode::NOT_FOUND, "no such tree").into_response();
            };
            if doc == "PACKAGES" {
                return text.into_response();
            }
            use std::io::Write;
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(text.as_bytes()).unwrap();
            e.finish().unwrap().into_response()
        }
        file => {
            // `Archive/<package>/<file>`: a version older than the newest.
            let (archived, file) = match file.strip_prefix("Archive/") {
                Some(rest) => match rest.split_once('/') {
                    Some((_, f)) => (true, f),
                    None => return (StatusCode::NOT_FOUND, "no such file").into_response(),
                },
                None => (false, file),
            };
            let Some((name, version)) = file
                .strip_suffix(".tar.gz")
                .and_then(|stem| stem.split_once('_'))
            else {
                return (StatusCode::NOT_FOUND, "no such file").into_response();
            };
            *s.file_hits
                .lock()
                .unwrap()
                .entry(name.to_owned())
                .or_default() += 1;
            let delay = s.file_delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            let trees = s.trees.lock().unwrap();
            let versions = trees
                .get(&(release.clone(), tree.to_owned()))
                .and_then(|p| p.get(name));
            let newest = versions
                .and_then(|v| v.keys().max_by_key(|v| version_key(v)))
                .map(String::as_str);
            // The newest at the tree, every other under its Archive.
            match versions.and_then(|v| v.get(version)) {
                Some((bytes, _)) if archived != (newest == Some(version)) => {
                    bytes.clone().into_response()
                }
                _ => (StatusCode::NOT_FOUND, "no such file").into_response(),
            }
        }
    }
}

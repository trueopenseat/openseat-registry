//! E06 story 6.4: a fake upstream binary import source (another OpenSeat
//! registry, r-universe or Posit Package Manager): CRAN-like binary
//! directories, each a `PACKAGES` listing `Package`, `Version` and
//! `MD5sum` and the files beside it, served from memory on 127.0.0.1. It
//! records every request (method, path, body length) and can serve other
//! bytes than its index's `MD5sum` says (a tampered file).

#![allow(dead_code)]

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// A binary file of one directory.
#[derive(Clone)]
struct File {
    bytes: Vec<u8>,
    /// What `PACKAGES` says (`None`: no `MD5sum` line).
    md5: Option<String>,
}

/// A directory's files by (package, version).
type Dir = BTreeMap<(String, String), File>;

#[derive(Default)]
struct Inner {
    /// directory (no leading or trailing `/`) → (package, version) → file
    dirs: Mutex<BTreeMap<String, Dir>>,
    /// `(method, path, body bytes)` of every request, in order.
    requests: Mutex<Vec<(String, String, usize)>>,
}

#[derive(Clone)]
pub struct ImportUpstream {
    inner: Arc<Inner>,
    pub url: String,
}

/// The r-universe directory of Ubuntu 24.04 x86_64 binaries for R `minor`.
pub fn r_universe_dir(minor: &str) -> String {
    format!("bin/linux/noble-x86_64/{minor}/src/contrib")
}

/// The Posit Package Manager binary repository of Ubuntu 24.04 x86_64 for
/// R `minor` (under the repository URL).
pub fn posit_dir(minor: &str) -> String {
    format!("latest/bin/linux/{minor}-noble/contrib/{minor}")
}

/// Another OpenSeat registry's canonical binary directory (under the
/// repository URL).
pub fn openseat_dir(minor: &str) -> String {
    format!("bin/linux/ubuntu-24.04-x86_64/{minor}/src/contrib")
}

impl ImportUpstream {
    pub async fn start() -> ImportUpstream {
        let inner = Arc::new(Inner::default());
        let app = Router::new().fallback(serve).with_state(inner.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        ImportUpstream { inner, url }
    }

    /// Lists `bytes` as `<package>_<version>.tar.gz` in `dir`, with their
    /// own MD5sum.
    pub fn add(&self, dir: &str, package: &str, version: &str, bytes: Vec<u8>) {
        let md5 = Some(super::cran_upstream::md5_hex(&bytes));
        self.put(dir, package, version, File { bytes, md5 });
    }

    /// Lists a binary of R `r_version` (`4.5.1`) for `package` `version`
    /// in `dir`; returns its bytes.
    pub fn add_binary(&self, dir: &str, package: &str, version: &str, r_version: &str) -> Vec<u8> {
        let bytes = registry_eco_r::fixture::binary_package(package, version, r_version);
        self.add(dir, package, version, bytes.clone());
        bytes
    }

    /// Serves `bytes` for the file while the index keeps the MD5sum it had.
    pub fn tamper(&self, dir: &str, package: &str, version: &str, bytes: Vec<u8>) {
        let mut dirs = self.inner.dirs.lock().unwrap();
        let f = dirs
            .get_mut(dir)
            .and_then(|d| d.get_mut(&(package.to_owned(), version.to_owned())))
            .expect("a listed file");
        f.bytes = bytes;
    }

    /// Drops the file's `MD5sum` line from the index.
    pub fn drop_md5(&self, dir: &str, package: &str, version: &str) {
        let mut dirs = self.inner.dirs.lock().unwrap();
        if let Some(f) = dirs
            .get_mut(dir)
            .and_then(|d| d.get_mut(&(package.to_owned(), version.to_owned())))
        {
            f.md5 = None;
        }
    }

    fn put(&self, dir: &str, package: &str, version: &str, f: File) {
        self.inner
            .dirs
            .lock()
            .unwrap()
            .entry(dir.trim_matches('/').to_owned())
            .or_default()
            .insert((package.to_owned(), version.to_owned()), f);
    }

    /// Every request so far: `(method, path, body bytes)`.
    pub fn requests(&self) -> Vec<(String, String, usize)> {
        self.inner.requests.lock().unwrap().clone()
    }

    /// Requests whose path names `needle`.
    pub fn hits(&self, needle: &str) -> usize {
        self.requests()
            .iter()
            .filter(|(_, p, _)| p.contains(needle))
            .count()
    }
}

async fn serve(State(s): State<Arc<Inner>>, req: Request) -> Response {
    let method = req.method().to_string();
    let path = req.uri().path().trim_start_matches('/').to_owned();
    let body = axum::body::to_bytes(req.into_body(), 1 << 20)
        .await
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    s.requests
        .lock()
        .unwrap()
        .push((method.clone(), format!("/{path}"), body));
    if method != "GET" {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some((dir, file)) = path.rsplit_once('/') else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let dirs = s.dirs.lock().unwrap();
    let Some(listed) = dirs.get(dir) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if file == "PACKAGES" {
        let mut out = String::new();
        for ((p, v), f) in listed {
            out.push_str(&format!("Package: {p}\nVersion: {v}\n"));
            if let Some(m) = &f.md5 {
                out.push_str(&format!("MD5sum: {m}\n"));
            }
            out.push('\n');
        }
        return out.into_response();
    }
    for ((p, v), f) in listed {
        if file == format!("{p}_{v}.tar.gz") {
            return f.bytes.clone().into_response();
        }
    }
    StatusCode::NOT_FOUND.into_response()
}

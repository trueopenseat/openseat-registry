//! E06 story 6.4: a fake upstream binary import source (another OpenSeat
//! registry, r-universe or Posit Package Manager): CRAN-like binary
//! directories, each a `PACKAGES` listing `Package`, `Version` and
//! `MD5sum` and the files beside it, served from memory on 127.0.0.1. It
//! records every request (method, path, body length, headers, status) and
//! can serve other bytes than its index's `MD5sum` says (a tampered file),
//! answer a `PACKAGES` conditional GET with 304 (its `ETag` is the MD5 of
//! its text), hold a file's answer until released, or send a file's
//! headers and then stall.

#![allow(dead_code)]

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// A binary file of one directory.
#[derive(Clone)]
struct File {
    bytes: Vec<u8>,
    /// What `PACKAGES` says (`None`: no `MD5sum` line).
    md5: Option<String>,
    /// More stanza lines (`OpenSeat-Origin: import`).
    extra: Vec<String>,
}

/// A directory's files by (package, version).
type Dir = BTreeMap<(String, String), File>;

/// One request as received, and the status answered.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub body: usize,
    /// Lowercase names.
    pub headers: Vec<(String, String)>,
    pub status: u16,
}

#[derive(Default)]
struct Inner {
    /// directory (no leading or trailing `/`) → (package, version) → file
    dirs: Mutex<BTreeMap<String, Dir>>,
    /// Every request, in order, once answered.
    log: Mutex<Vec<Seen>>,
    /// Every request's path, in order, as it arrived (before its answer).
    arrived: Mutex<Vec<String>>,
    /// Path parts whose files are answered only once released.
    holds: Mutex<Vec<(String, Arc<tokio::sync::Notify>)>>,
    /// Path parts whose files send their headers, then nothing.
    stalls: Mutex<Vec<String>>,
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
        self.put(
            dir,
            package,
            version,
            File {
                bytes,
                md5,
                extra: Vec::new(),
            },
        );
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

    /// Lists a binary of R `r_version` built for `platform` (the second
    /// field of `Built`); returns its bytes.
    pub fn add_binary_for(
        &self,
        dir: &str,
        package: &str,
        version: &str,
        r_version: &str,
        platform: &str,
    ) -> Vec<u8> {
        let bytes =
            registry_eco_r::fixture::binary_package_for(package, version, r_version, platform);
        self.add(dir, package, version, bytes.clone());
        bytes
    }

    /// Adds `line` (`OpenSeat-Origin: import`) to the file's index stanza.
    pub fn mark(&self, dir: &str, package: &str, version: &str, line: &str) {
        let mut dirs = self.inner.dirs.lock().unwrap();
        dirs.get_mut(dir)
            .and_then(|d| d.get_mut(&(package.to_owned(), version.to_owned())))
            .expect("a listed file")
            .extra
            .push(line.to_owned());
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
        self.log()
            .into_iter()
            .map(|r| (r.method, r.path, r.body))
            .collect()
    }

    /// Requests whose path names `needle` that arrived, answered or not.
    pub fn arrived(&self, needle: &str) -> usize {
        self.inner
            .arrived
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.contains(needle))
            .count()
    }

    /// Every request so far, with its headers and the status answered.
    pub fn log(&self) -> Vec<Seen> {
        self.inner.log.lock().unwrap().clone()
    }

    /// Holds the answer to a file whose path names `needle` until the
    /// returned notifier is notified (`notify_waiters`).
    pub fn hold(&self, needle: &str) -> Arc<tokio::sync::Notify> {
        let n = Arc::new(tokio::sync::Notify::new());
        self.inner
            .holds
            .lock()
            .unwrap()
            .push((needle.to_owned(), n.clone()));
        n
    }

    /// Answers every held file, now and from now on.
    pub fn release_holds(&self) {
        for (_, n) in self.inner.holds.lock().unwrap().drain(..) {
            n.notify_waiters();
        }
    }

    /// A file whose path names `needle` sends its headers and a few bytes,
    /// then nothing (until `unstall`).
    pub fn stall(&self, needle: &str) {
        self.inner.stalls.lock().unwrap().push(needle.to_owned());
    }

    pub fn unstall(&self) {
        self.inner.stalls.lock().unwrap().clear();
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
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let body = axum::body::to_bytes(req.into_body(), 1 << 20)
        .await
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    s.arrived.lock().unwrap().push(format!("/{path}"));
    let resp = answer(&s, &method, &path, &headers).await;
    s.log.lock().unwrap().push(Seen {
        method,
        path: format!("/{path}"),
        body,
        headers,
        status: resp.status().as_u16(),
    });
    resp
}

async fn answer(s: &Inner, method: &str, path: &str, headers: &[(String, String)]) -> Response {
    if method != "GET" {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some((dir, file)) = path.rsplit_once('/') else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let listed = {
        let dirs = s.dirs.lock().unwrap();
        let Some(listed) = dirs.get(dir) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        listed.clone()
    };
    if file == "PACKAGES" {
        let mut out = String::new();
        for ((p, v), f) in &listed {
            out.push_str(&format!("Package: {p}\nVersion: {v}\n"));
            if let Some(m) = &f.md5 {
                out.push_str(&format!("MD5sum: {m}\n"));
            }
            for l in &f.extra {
                out.push_str(&format!("{l}\n"));
            }
            out.push('\n');
        }
        let etag = format!("\"{}\"", super::cran_upstream::md5_hex(out.as_bytes()));
        if headers
            .iter()
            .any(|(k, v)| k == "if-none-match" && *v == etag)
        {
            return (StatusCode::NOT_MODIFIED, [("etag", etag)]).into_response();
        }
        return ([("etag", etag)], out).into_response();
    }
    for ((p, v), f) in &listed {
        if file == format!("{p}_{v}.tar.gz") {
            let hold = s
                .holds
                .lock()
                .unwrap()
                .iter()
                .find(|(n, _)| path.contains(n.as_str()))
                .map(|(_, n)| n.clone());
            if let Some(n) = hold {
                n.notified().await;
            }
            if s.stalls
                .lock()
                .unwrap()
                .iter()
                .any(|n| path.contains(n.as_str()))
            {
                let head = f.bytes[..f.bytes.len().min(16)].to_vec();
                let stream = futures_util::stream::once(async move {
                    Ok::<_, std::io::Error>(bytes::Bytes::from(head))
                })
                .chain(futures_util::stream::pending());
                return axum::body::Body::from_stream(stream).into_response();
            }
            return f.bytes.clone().into_response();
        }
    }
    StatusCode::NOT_FOUND.into_response()
}

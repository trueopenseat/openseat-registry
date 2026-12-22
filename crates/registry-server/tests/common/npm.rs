//! npm fixtures for the `npm` type's tests: a local npm-registry-shaped
//! upstream (abbreviated packuments and tarballs, on 127.0.0.1, never the
//! internet), tarball uploads, repositories and packument reads.

use super::{Backend, Reg, Resp};
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use registry_eco_npm::fixture::Pkg;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub const TARBALL: &str = registry_eco_npm::TARBALL_MEDIA_TYPE;
/// npm's own `Accept` on packument reads.
pub const NPM_ACCEPT: &str =
    "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*";
pub const ABBREVIATED: &str = "application/vnd.npm.install-v1+json";

/// A required scanner over npm tarballs, run by the tests as an external
/// worker ([`scan`]): nothing is decided while none runs.
pub fn scanner() -> String {
    format!("[scanners.stub]\nrequired = true\nmedia_types = [\"{TARBALL}\"]\negress = \"none\"\n")
}

/// A registry with the npm scanner and `extra` config; with `scanning`,
/// its scanner runs from the start.
pub async fn start(
    b: Backend,
    scanning: bool,
    extra: &str,
) -> (Reg, Option<tokio::sync::watch::Sender<bool>>) {
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "{}\n{extra}",
        super::config_text_with(b, dir.path(), &scanner()).await
    );
    let reg = super::start_text(b, dir, &text).await;
    let stop = scanning.then(|| scan(&reg));
    (reg, stop)
}

/// Runs the stub adapter as the registry's scanner: every tarball scans
/// clean at once. Stops with the returned sender (or when dropped).
pub fn scan(reg: &Reg) -> tokio::sync::watch::Sender<bool> {
    let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
        &reg.base, &reg.token,
    ));
    let adapter = registry_testkit::StubAdapter::new(client, "stub", "1", "npm-test")
        .scripted(registry_testkit::Script::default());
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(adapter.run(rx));
    tx
}

/// Creates org `default` (once) and an `npm` repository.
pub async fn repo(reg: &Reg, name: &str, kind: &str, visibility: &str, config: Value) -> Value {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status.is_success() || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": kind, "repo_type": "npm",
                    "visibility": visibility, "config": config }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    r.json()
}

/// A proxy over `up`, `extra` merged into its config.
pub async fn proxy(reg: &Reg, name: &str, up: &FakeNpm, extra: Value) -> Value {
    let mut config = json!({ "upstream": { "url": up.url } });
    if let (Some(c), Some(e)) = (config.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            c.insert(k.clone(), v.clone());
        }
    }
    repo(reg, name, "proxy", "public", config).await
}

/// The tarball path of a package in `repo`: `/default/{repo}/@s/n/-/n-1.0.0.tgz`.
pub fn tarball_path(repo: &str, p: &Pkg) -> String {
    format!("/default/{repo}/{}/-/{}", p.name, p.filename())
}

/// PUTs a package's tarball at its own URL with `token` (story 8.1's
/// fixture upload; story 8.2 brings `npm publish`).
pub async fn upload(reg: &Reg, repo: &str, token: &str, p: &Pkg) -> Resp {
    reg.send(
        reg.http
            .put(format!("{}{}", reg.base, tarball_path(repo, p)))
            .bearer_auth(token)
            .body(p.tarball()),
    )
    .await
}

/// Uploads with the bootstrap token and waits for the decision to be
/// published; its id.
pub async fn publish(reg: &Reg, repo: &str, p: &Pkg) -> String {
    let r = upload(reg, repo, &reg.token, p).await;
    assert_eq!(
        r.status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    reg.wait_state(&id, "published").await;
    // Published is not yet listed: the packument renders after the
    // decision. A client asked at once could get 404 (seen with pnpm on
    // CI), so wait until the packument lists the version.
    let path = format!("/default/{repo}/{}", p.name.replace('/', "%2f"));
    wait_packument(reg, &path, |d| d["versions"].get(&p.version).is_some()).await;
    id
}

/// A package's path in `repo` as npm writes it: `/default/{repo}/@s%2fn`
/// (story 8.2).
pub fn doc_path(repo: &str, name: &str) -> String {
    format!("/default/{repo}/{}", registry_eco_npm::name::encoded(name))
}

/// `PUT`s a package document (`npm publish`, `npm deprecate`) with `token`.
pub async fn put_doc(reg: &Reg, repo: &str, token: &str, name: &str, body: &Value) -> Resp {
    reg.send(
        reg.http
            .put(format!("{}{}", reg.base, doc_path(repo, name)))
            .bearer_auth(token)
            .header("content-type", "application/json")
            .body(body.to_string()),
    )
    .await
}

/// `npm publish` of `p` as the admin with `tags`; waits until published.
pub async fn publish_doc(reg: &Reg, repo: &str, p: &Pkg, tags: &[&str]) -> String {
    let r = put_doc(reg, repo, &reg.token, &p.name, &p.publish_body(tags, None)).await;
    assert_eq!(
        r.status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    reg.wait_state(&id, "published").await;
    // As `publish`: wait for the render to list the version.
    wait_packument(reg, &doc_path(repo, &p.name), |d| {
        d["versions"].get(&p.version).is_some()
    })
    .await;
    id
}

/// `npm dist-tag add` (`Some(version)`) or `rm` (`None`) with `token`.
pub async fn dist_tag(
    reg: &Reg,
    repo: &str,
    token: &str,
    name: &str,
    tag: &str,
    version: Option<&str>,
) -> Resp {
    let url = format!(
        "{}/default/{repo}/-/package/{}/dist-tags/{tag}",
        reg.base,
        registry_eco_npm::name::encoded(name)
    );
    let rb = match version {
        Some(v) => reg
            .http
            .put(url)
            .header("content-type", "application/json")
            .body(json!(v).to_string()),
        None => reg.http.delete(url),
    };
    reg.send(rb.bearer_auth(token)).await
}

/// A packument read as the admin with `accept`.
pub async fn packument(reg: &Reg, path: &str, accept: &str) -> Resp {
    reg.send(
        reg.http
            .get(format!("{}{path}", reg.base))
            .bearer_auth(&reg.token)
            .header("accept", accept),
    )
    .await
}

/// Waits until the abbreviated packument at `path` satisfies `check`.
pub async fn wait_packument(reg: &Reg, path: &str, check: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..800 {
        let r = packument(reg, path, NPM_ACCEPT).await;
        if r.status == StatusCode::OK && check(&r.json()) {
            return r.json();
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let r = packument(reg, path, NPM_ACCEPT).await;
    panic!(
        "{path} never held: {} {}",
        r.status,
        String::from_utf8_lossy(&r.body)
    );
}

/// The versions a packument lists, oldest first by text.
pub fn versions(p: &Value) -> Vec<String> {
    p["versions"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, _)| k.clone())
        .collect()
}

/// npm's `dist.integrity` of `bytes`.
pub fn integrity(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(bytes))
    )
}

/// A refusal in the npm registry's shape, the code in `X-OpenSeat-Error`.
pub fn npm_error(r: &Resp, status: StatusCode, code: &str) {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.header("content-type"), Some("application/json"));
    assert_eq!(r.header("x-openseat-error"), Some(code));
    let b = r.json();
    assert_eq!(b["code"], code, "{b}");
    assert!(b["error"].is_string(), "{b}");
}

#[derive(Default)]
struct Inner {
    /// name → version → package
    packages: Mutex<BTreeMap<String, BTreeMap<String, Pkg>>>,
    /// name → tag → version
    tags: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
    doc_hits: AtomicUsize,
    file_hits: AtomicUsize,
    /// Each tarball response waits this long first (ms).
    file_delay: AtomicU64,
    /// Tarball file names served with other bytes than the packument's
    /// integrity describes.
    lies: Mutex<std::collections::BTreeSet<String>>,
    url: Mutex<String>,
}

/// An npm-registry-shaped upstream on 127.0.0.1: `/{name}` and
/// `/@scope%2fname` (abbreviated packuments), `/tarballs/{name}/{file}`.
#[derive(Clone)]
pub struct FakeNpm {
    inner: Arc<Inner>,
    pub url: String,
    stop: Arc<tokio::sync::Notify>,
}

fn decode(s: &str) -> String {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 3 <= b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

async fn serve(State(i): State<Arc<Inner>>, uri: Uri, headers: HeaderMap) -> Response {
    let path = uri.path().trim_start_matches('/');
    if let Some(rest) = path.strip_prefix("tarballs/") {
        i.file_hits.fetch_add(1, Ordering::SeqCst);
        let delay = i.file_delay.load(Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        let Some((name, file)) = rest.rsplit_once('/') else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let name = decode(name);
        let packages = i.packages.lock().unwrap();
        let lie = i.lies.lock().unwrap().contains(file);
        let found = packages
            .get(&name)
            .and_then(|vs| vs.values().find(|p| p.filename() == file))
            .map(|p| {
                if lie {
                    p.clone().payload("not what the packument says").tarball()
                } else {
                    p.tarball()
                }
            });
        return match found {
            Some(b) => b.into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    i.doc_hits.fetch_add(1, Ordering::SeqCst);
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        accept.contains("application/vnd.npm.install-v1+json"),
        "the proxy asks for the abbreviated packument: {accept}"
    );
    let name = decode(path);
    let packages = i.packages.lock().unwrap();
    let Some(vs) = packages.get(&name) else {
        return (StatusCode::NOT_FOUND, "{\"error\":\"Not found\"}").into_response();
    };
    let url = i.url.lock().unwrap().clone();
    let mut versions = serde_json::Map::new();
    for (v, p) in vs {
        let bytes = p.tarball();
        let mut m = p.manifest();
        let shasum = {
            use sha1::Digest as _;
            hex::encode(sha1::Sha1::digest(&bytes))
        };
        let tarball = format!(
            "{url}/tarballs/{}/{}",
            registry_eco_npm::name::encoded(&name),
            p.filename()
        );
        m["dist"] = json!({
            "tarball": tarball,
            "integrity": integrity(&bytes),
            "shasum": shasum,
        });
        versions.insert(v.clone(), m);
    }
    let mut tags = i
        .tags
        .lock()
        .unwrap()
        .get(&name)
        .cloned()
        .unwrap_or_default();
    if !tags.contains_key("latest") {
        // As npm publish tags: the newest version that is not a
        // pre-release.
        let mut vs: Vec<&String> = vs
            .keys()
            .filter(|v| !registry_eco_npm::version::is_prerelease(v))
            .collect();
        vs.sort_by(|a, b| registry_eco_npm::version::compare(a, b));
        if let Some(v) = vs.last() {
            tags.insert("latest".to_owned(), (*v).clone());
        }
    }
    (
        [(header::CONTENT_TYPE, ABBREVIATED)],
        serde_json::to_vec(&json!({
            "name": name, "modified": "2026-12-01T00:00:00.000Z",
            "dist-tags": tags, "versions": versions,
        }))
        .unwrap(),
    )
        .into_response()
}

impl FakeNpm {
    pub async fn start() -> FakeNpm {
        let inner = Arc::new(Inner::default());
        let app = Router::new()
            .fallback(axum::routing::get(serve))
            .with_state(inner.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        *inner.url.lock().unwrap() = url.clone();
        let stop = Arc::new(tokio::sync::Notify::new());
        let s = stop.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move { s.notified().await })
                .await;
        });
        FakeNpm { inner, url, stop }
    }

    /// Publishes a package version upstream.
    pub fn add(&self, p: &Pkg) {
        self.inner
            .packages
            .lock()
            .unwrap()
            .entry(p.name.clone())
            .or_default()
            .insert(p.version.clone(), p.clone());
    }

    /// Points `tag` of `name` at `version` upstream.
    pub fn tag(&self, name: &str, tag: &str, version: &str) {
        self.inner
            .tags
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_default()
            .insert(tag.to_owned(), version.to_owned());
    }

    /// From now on, serves `filename` with other bytes than its packument
    /// entry's integrity describes.
    pub fn lie_about(&self, filename: &str) {
        self.inner.lies.lock().unwrap().insert(filename.to_owned());
    }

    pub fn set_file_delay(&self, ms: u64) {
        self.inner.file_delay.store(ms, Ordering::SeqCst);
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

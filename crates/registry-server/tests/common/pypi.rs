//! Python fixtures for the `pypi` type's tests: a local PyPI-shaped
//! upstream (Simple API JSON pages and files, on 127.0.0.1, never the
//! internet), the legacy upload form, tokens and repositories.

use super::{Backend, Reg, Resp};
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use registry_eco_pypi::fixture::Dist;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub const WHEEL: &str = registry_eco_pypi::WHEEL_MEDIA_TYPE;
pub const SDIST: &str = registry_eco_pypi::SDIST_MEDIA_TYPE;

/// A required scanner over the pypi media types, run by the tests as an
/// external worker ([`scan`]): nothing is decided while none runs.
pub fn scanner() -> String {
    format!(
        "[scanners.stub]\nrequired = true\nmedia_types = [\"{WHEEL}\", \"{SDIST}\"]\negress = \"none\"\n"
    )
}

/// Config that lets a test's proxies refresh and sync every second (the
/// installation's `[proxy]` floors are 1 min and 1 h).
pub const FAST_PROXY: &str = "[proxy]\nmin_metadata_refresh = \"1s\"\nmin_sync = \"1s\"\n";

/// A registry with the pypi scanner and `extra` config; with `scanning`,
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

/// Runs the stub adapter as the registry's scanner: every pypi file scans
/// clean at once. Stops with the returned sender (or when dropped).
pub fn scan(reg: &Reg) -> tokio::sync::watch::Sender<bool> {
    let client = std::sync::Arc::new(registry_worker_kit::HttpLeaseClient::new(
        &reg.base, &reg.token,
    ));
    let adapter = registry_testkit::StubAdapter::new(client, "stub", "1", "pypi-test")
        .scripted(registry_testkit::Script::default());
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(adapter.run(rx));
    tx
}

/// Creates org `default` (once) and a `pypi` repository.
pub async fn repo(reg: &Reg, name: &str, kind: &str, visibility: &str, config: Value) -> Value {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status.is_success() || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": kind, "repo_type": "pypi",
                    "visibility": visibility, "config": config }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    r.json()
}

/// A user holding `role` on `resource`, and a token of theirs with
/// `grants` (`[(action, resource)]`).
pub async fn token(
    reg: &Reg,
    login: &str,
    role: &str,
    resource: &str,
    grants: &[(&str, &str)],
) -> String {
    let u = reg.post("/api/v1/users", json!({ "login": login })).await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.json());
    let id = u.json()["id"].as_str().unwrap().to_owned();
    let b = reg
        .post(
            &format!("/api/v1/users/{id}/roles"),
            json!({ "role": role, "resource": resource }),
        )
        .await;
    assert!(b.status.is_success(), "{}", b.json());
    let grants: Vec<Value> = grants
        .iter()
        .map(|(a, r)| json!({ "action": a, "resource": r }))
        .collect();
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": login, "owner": id, "grants": grants }),
        )
        .await;
    assert!(t.status.is_success(), "{}", t.json());
    t.json()["token"].as_str().unwrap().to_owned()
}

/// The legacy upload form twine sends: metadata fields, then `content`.
pub fn form(
    name: &str,
    version: &str,
    filename: &str,
    bytes: &[u8],
    sha256: Option<&str>,
) -> (String, Vec<u8>) {
    form_with(name, version, filename, bytes, sha256, &[])
}

/// [`form`] with `extra` fields after the metadata, before `content`
/// (twine sends `attestations` there; story 7.2).
pub fn form_with(
    name: &str,
    version: &str,
    filename: &str,
    bytes: &[u8],
    sha256: Option<&str>,
    extra: &[(&str, &str)],
) -> (String, Vec<u8>) {
    let boundary = "osr-test-boundary-7f3a";
    let mut body = Vec::new();
    let mut field = |k: &str, v: &str| {
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                .as_bytes(),
        );
    };
    field(":action", "file_upload");
    field("protocol_version", "1");
    field("metadata_version", "2.3");
    field("name", name);
    field("version", version);
    field(
        "filetype",
        if filename.ends_with(".whl") {
            "bdist_wheel"
        } else {
            "sdist"
        },
    );
    field(
        "pyversion",
        if filename.ends_with(".whl") {
            "py3"
        } else {
            "source"
        },
    );
    field("classifiers", "Programming Language :: Python :: 3");
    field("classifiers", "License :: OSI Approved");
    if let Some(h) = sha256 {
        field("sha256_digest", h);
    }
    for (k, v) in extra {
        field(k, v);
    }
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"content\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// POSTs the legacy upload form to `repo` with Basic `__token__:<token>`.
pub async fn upload(
    reg: &Reg,
    repo: &str,
    token: &str,
    name: &str,
    version: &str,
    filename: &str,
    bytes: &[u8],
) -> Resp {
    let (ct, body) = form(
        name,
        version,
        filename,
        bytes,
        Some(&super::sha256_hex(bytes)),
    );
    reg.send(
        reg.http
            .post(format!("{}/default/{repo}/legacy/", reg.base))
            .basic_auth("__token__", Some(token))
            .header(header::CONTENT_TYPE, ct)
            .body(body),
    )
    .await
}

/// Uploads a distribution's wheel (and sdist with `sdist`) with the
/// bootstrap token and waits for each to be published; the decision ids.
pub async fn publish(reg: &Reg, repo: &str, d: &Dist, sdist: bool) -> Vec<String> {
    let mut files = vec![(d.wheel_name(), d.wheel())];
    if sdist {
        files.push((d.sdist_name(), d.sdist()));
    }
    let mut ids = Vec::new();
    for (filename, bytes) in files {
        let r = upload(
            reg, repo, &reg.token, &d.name, &d.version, &filename, &bytes,
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&id, "published").await;
        ids.push(id);
    }
    ids
}

/// The JSON variant of a Simple API page, read as the admin.
pub async fn json_page(reg: &Reg, path: &str) -> Resp {
    reg.send(
        reg.http
            .get(format!("{}{path}", reg.base))
            .bearer_auth(&reg.token)
            .header("accept", "application/vnd.pypi.simple.v1+json"),
    )
    .await
}

/// Waits until the JSON page at `path` satisfies `check`.
pub async fn wait_page(reg: &Reg, path: &str, check: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..400 {
        let r = json_page(reg, path).await;
        if r.status == StatusCode::OK && check(&r.json()) {
            return r.json();
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let r = json_page(reg, path).await;
    panic!(
        "{path} never held: {} {}",
        r.status,
        String::from_utf8_lossy(&r.body)
    );
}

/// Filenames a JSON project page lists.
pub fn filenames(page: &Value) -> Vec<String> {
    page["files"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| f["filename"].as_str().unwrap_or_default().to_owned())
        .collect()
}

#[derive(Default)]
struct Inner {
    /// project (normalised) → filename → bytes
    projects: Mutex<BTreeMap<String, BTreeMap<String, Vec<u8>>>>,
    page_hits: AtomicUsize,
    file_hits: AtomicUsize,
    /// Answer project pages in PEP 503 HTML only (an older index).
    html: std::sync::atomic::AtomicBool,
    /// filename → what its page entry says besides name, URL and hash
    /// (`yanked`, `requires-python`, `size`, `upload-time`).
    meta: Mutex<BTreeMap<String, Value>>,
    /// project → a page served as it is, and its content type.
    pages: Mutex<BTreeMap<String, (&'static str, bytes::Bytes)>>,
    /// Written to while project pages are not answered.
    held: Arc<tokio::sync::RwLock<()>>,
}

/// A PyPI-shaped upstream on 127.0.0.1: `/simple/{project}/` (PEP 691
/// JSON) and `/files/{filename}`.
#[derive(Clone)]
pub struct FakePypi {
    inner: Arc<Inner>,
    pub url: String,
    stop: Arc<tokio::sync::Notify>,
}

async fn page(
    State(i): State<Arc<Inner>>,
    Path(project): Path<String>,
    headers: HeaderMap,
) -> Response {
    i.page_hits.fetch_add(1, Ordering::SeqCst);
    drop(i.held.read().await);
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        accept.contains("application/vnd.pypi.simple.v1+json"),
        "the proxy asks for JSON first: {accept}"
    );
    if let Some((kind, page)) = i.pages.lock().unwrap().get(&project) {
        return ([(header::CONTENT_TYPE, *kind)], page.clone()).into_response();
    }
    let projects = i.projects.lock().unwrap();
    let Some(files) = projects.get(&project) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let meta = i.meta.lock().unwrap();
    if i.html.load(Ordering::SeqCst) {
        // PEP 503: relative hrefs, the hash in the fragment.
        let mut body = String::from("<!DOCTYPE html>\n<html><body>\n");
        for (f, b) in files {
            let mut attrs = String::new();
            if let Some(m) = meta.get(f) {
                match &m["yanked"] {
                    Value::String(r) => attrs.push_str(&format!(" data-yanked=\"{r}\"")),
                    Value::Bool(true) => attrs.push_str(" data-yanked"),
                    _ => {}
                }
                if let Some(r) = m["requires-python"].as_str() {
                    attrs.push_str(&format!(
                        " data-requires-python=\"{}\"",
                        r.replace('>', "&gt;")
                    ));
                }
            }
            body.push_str(&format!(
                "<a href=\"../../files/{f}#sha256={}\"{attrs}>{f}</a><br/>\n",
                super::sha256_hex(b)
            ));
        }
        body.push_str("</body></html>\n");
        return ([(header::CONTENT_TYPE, "text/html")], body).into_response();
    }
    let files: Vec<Value> = files
        .iter()
        .map(|(f, b)| {
            let mut e = json!({ "filename": f, "url": format!("/files/{f}"),
                    "hashes": { "sha256": super::sha256_hex(b) } });
            if let Some(Value::Object(m)) = meta.get(f) {
                for (k, v) in m {
                    e[k] = v.clone();
                }
            }
            e
        })
        .collect();
    (
        [(header::CONTENT_TYPE, "application/vnd.pypi.simple.v1+json")],
        serde_json::to_vec(
            &json!({ "meta": { "api-version": "1.1" }, "name": project, "files": files }),
        )
        .unwrap(),
    )
        .into_response()
}

async fn file(State(i): State<Arc<Inner>>, Path(filename): Path<String>) -> Response {
    i.file_hits.fetch_add(1, Ordering::SeqCst);
    let projects = i.projects.lock().unwrap();
    for files in projects.values() {
        if let Some(b) = files.get(&filename) {
            return b.clone().into_response();
        }
    }
    StatusCode::NOT_FOUND.into_response()
}

impl FakePypi {
    pub async fn start() -> FakePypi {
        let inner = Arc::new(Inner::default());
        let app = Router::new()
            .route("/simple/{project}/", get(page))
            .route("/files/{filename}", get(file))
            .with_state(inner.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/simple", listener.local_addr().unwrap());
        let stop = Arc::new(tokio::sync::Notify::new());
        let s = stop.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move { s.notified().await })
                .await;
        });
        FakePypi { inner, url, stop }
    }

    /// Publishes a distribution's wheel and sdist upstream.
    pub fn add(&self, d: &Dist) {
        let project = registry_eco_pypi::name::normalise(&d.name).unwrap();
        let mut p = self.inner.projects.lock().unwrap();
        let files = p.entry(project).or_default();
        files.insert(d.wheel_name(), d.wheel());
        files.insert(d.sdist_name(), d.sdist());
    }

    /// What the page says of `filename` besides its name, URL and hash,
    /// from now on (`{"yanked": "why", "upload-time": "…"}`).
    pub fn set_meta(&self, filename: &str, meta: Value) {
        self.inner
            .meta
            .lock()
            .unwrap()
            .insert(filename.to_owned(), meta);
    }

    /// Serves `page` for `project` from now on.
    pub fn set_page(&self, project: &str, kind: &'static str, page: Vec<u8>) {
        let mut pages = self.inner.pages.lock().unwrap();
        pages.insert(project.to_owned(), (kind, page.into()));
    }

    /// Answers no project page until the returned guard is dropped.
    pub async fn hold_pages(&self) -> tokio::sync::OwnedRwLockWriteGuard<()> {
        self.inner.held.clone().write_owned().await
    }

    /// From now on, answers project pages in HTML only.
    pub fn serve_html(&self) {
        self.inner.html.store(true, Ordering::SeqCst);
    }

    pub fn page_hits(&self) -> usize {
        self.inner.page_hits.load(Ordering::SeqCst)
    }

    pub fn file_hits(&self) -> usize {
        self.inner.file_hits.load(Ordering::SeqCst)
    }

    pub fn stop(&self) {
        self.stop.notify_waiters();
    }
}

/// Waits until `check` holds for the admin JSON at `path`.
pub async fn wait_admin(reg: &Reg, path: &str, check: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..800 {
        let r = reg.admin_get(path).await;
        if r.status == StatusCode::OK && check(&r.json()) {
            return r.json();
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("{path} never held: {}", reg.admin_get(path).await.json());
}

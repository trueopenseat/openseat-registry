//! A registry started in process for a test, on SQLite or (when
//! `REGISTRY_TEST_POSTGRES_URL` is set) on a fresh Postgres schema.

#![allow(dead_code)]

pub mod attest;
pub mod bioc_upstream;
pub mod build;
pub mod ci_issuer;
pub mod cran_upstream;
pub mod idp;
pub mod import_upstream;
pub mod julia;
pub mod julia_upstream;
pub mod npm;
pub mod npm_clients;
pub mod osv;
pub mod pypi;
pub mod replica;
pub mod sample;
pub mod sched;
pub mod supersede;
pub mod upstream;

use registry_server::Running;
use registry_server::config::{self, Config};
use reqwest::StatusCode;
use reqwest::header::HeaderMap;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

/// SQLite always; Postgres when the test database is configured.
pub fn backends() -> Vec<Backend> {
    let mut b = vec![Backend::Sqlite];
    if postgres_url().is_some() {
        b.push(Backend::Postgres);
    } else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: Postgres run skipped");
    }
    b
}

pub fn postgres_url() -> Option<String> {
    std::env::var("REGISTRY_TEST_POSTGRES_URL")
        .ok()
        .filter(|u| !u.is_empty())
}

pub const STUB_SCANNER: &str = r#"
[scanners.stub]
required = true
media_types = ["application/vnd.openseat.stub.archive"]
embedded = true
egress = "none"
"#;

#[path = "../../../registry-store/tests/support/pg_schema.rs"]
pub mod pg_schema;

/// A new schema in the test database (`e<epoch-ns><pid>`), dropped with
/// the last clone of the handle; its URL is [`pg_schema::Schema::url`].
pub async fn fresh_schema(base: &str) -> std::sync::Arc<pg_schema::Schema> {
    pg_schema::fresh(base).await
}

/// The schemas that [`config_text_timed`] made, by the `db-url` file that
/// names each. The schema belongs to that file's directory: it is dropped
/// once a [`Reg`] holding that directory has been dropped (the directory
/// with it) and no other `Reg` started on it is still alive.
static OWNED: std::sync::Mutex<
    std::collections::BTreeMap<PathBuf, std::sync::Arc<pg_schema::Schema>>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

fn owned() -> std::sync::MutexGuard<
    'static,
    std::collections::BTreeMap<PathBuf, std::sync::Arc<pg_schema::Schema>>,
> {
    OWNED.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct Reg {
    pub running: Option<Running>,
    pub base: String,
    pub token: String,
    pub http: reqwest::Client,
    pub dir: tempfile::TempDir,
    pub backend: Backend,
    /// The Postgres schema this registry runs on, kept until it is dropped.
    pub schema: Option<std::sync::Arc<pg_schema::Schema>>,
}

impl Drop for Reg {
    /// Stops the registry; when `dir` is the directory whose `db-url` made
    /// the schema, removes the directory and lets the schema go. The
    /// schema is dropped once no other `Reg` on it is alive.
    fn drop(&mut self) {
        drop(self.running.take());
        let db_url = self.dir.path().join("db-url");
        let owner = owned().remove(&db_url);
        if owner.is_some() {
            let dir = std::mem::replace(&mut self.dir, empty_dir());
            drop(dir);
        }
        drop(self.schema.take());
        drop(owner);
    }
}

/// A placeholder for a moved-out directory (never holds a `db-url`).
fn empty_dir() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

/// A required stub scanner served by an external worker over
/// `/api/v1/jobs/*` (see [`Reg::spawn_adapter`]).
pub const EXTERNAL_STUB_SCANNER: &str = r#"
[scanners.stub]
required = true
media_types = ["application/vnd.openseat.stub.archive"]
egress = "none"
"#;

/// The config text for a test registry in `dir`.
pub async fn config_text(backend: Backend, dir: &Path) -> String {
    config_text_with(backend, dir, STUB_SCANNER).await
}

/// The job and scheduler timings of test registries.
pub const TIMINGS: &str = r#"
[jobs]
poll_interval = "50ms"
[scheduler]
renew_every = "200ms"
tick = "500ms"
"#;

/// As [`config_text`], with `scanners` as the scanner tables.
pub async fn config_text_with(backend: Backend, dir: &Path, scanners: &str) -> String {
    config_text_timed(backend, dir, scanners, TIMINGS).await
}

/// As [`config_text_with`], with `timings` (`[jobs]`, `[scheduler]`, …) in
/// place of [`TIMINGS`].
pub async fn config_text_timed(
    backend: Backend,
    dir: &Path,
    scanners: &str,
    timings: &str,
) -> String {
    let mut text = format!(
        r#"
[server]
listen = "127.0.0.1:0"
[data]
dir = "{data}"
{timings}
[telemetry]
log_format = "text"
{scanners}
"#,
        data = dir.join("data").display()
    );
    if backend == Backend::Postgres {
        let schema = fresh_schema(&postgres_url().unwrap()).await;
        std::fs::write(dir.join("db-url"), schema.url()).unwrap();
        owned().insert(dir.join("db-url"), schema);
        std::fs::write(
            dir.join("admin.token"),
            "osr_testtesttesttesttesttesttesttesttesttest",
        )
        .unwrap();
        std::fs::write(dir.join("k1.key"), "ab".repeat(32)).unwrap();
        text.push_str(&format!(
            r#"
[store]
backend = "postgres"
url_file = "{}"
[bootstrap]
admin_token_file = "{}"
[[blob_urls.keys]]
kid = "k1"
file = "{}"
"#,
            dir.join("db-url").display(),
            dir.join("admin.token").display(),
            dir.join("k1.key").display()
        ));
    }
    text
}

pub async fn start(backend: Backend) -> Reg {
    start_with(backend, "").await
}

pub async fn start_with(backend: Backend, extra: &str) -> Reg {
    let dir = tempfile::tempdir().unwrap();
    let text = format!("{}\n{extra}", config_text(backend, dir.path()).await);
    start_text(backend, dir, &text).await
}

/// Starts a registry whose stub scanner is an external worker, with
/// `extra` config appended (an `extra` holding `[jobs]` replaces
/// [`TIMINGS`]); spawn the worker with [`Reg::spawn_adapter`].
pub async fn start_external(backend: Backend, extra: &str) -> Reg {
    let dir = tempfile::tempdir().unwrap();
    let text = if extra.contains("[jobs]") {
        config_text_timed(backend, dir.path(), EXTERNAL_STUB_SCANNER, extra).await
    } else {
        format!(
            "{}\n{extra}",
            config_text_with(backend, dir.path(), EXTERNAL_STUB_SCANNER).await
        )
    };
    start_text(backend, dir, &text).await
}

/// Starts a registry in `dir` with exactly this config text.
pub async fn start_text(backend: Backend, dir: tempfile::TempDir, text: &str) -> Reg {
    start_text_with_types(backend, dir, text, registry_server::app::type_registry()).await
}

/// As [`start_text`], with these repository types.
pub async fn start_text_with_types(
    backend: Backend,
    dir: tempfile::TempDir,
    text: &str,
    types: registry_repo::TypeRegistry,
) -> Reg {
    start_text_clocked(
        backend,
        dir,
        text,
        types,
        std::sync::Arc::new(registry_types::time::SystemClock),
    )
    .await
}

/// As [`start_text_with_types`], with `clock` as the registry's "now".
pub async fn start_text_clocked(
    backend: Backend,
    dir: tempfile::TempDir,
    text: &str,
    types: registry_repo::TypeRegistry,
    clock: registry_types::time::SharedClock,
) -> Reg {
    start_text_apis(backend, dir, text, types, clock, registry_ext::Apis::HOST).await
}

/// As [`start_text_clocked`], running the Host API range `apis`.
pub async fn start_text_apis(
    backend: Backend,
    dir: tempfile::TempDir,
    text: &str,
    types: registry_repo::TypeRegistry,
    clock: registry_types::time::SharedClock,
    apis: registry_ext::Apis,
) -> Reg {
    let c: Config = config::parse(text).unwrap();
    let schema = c
        .store
        .url_file
        .as_ref()
        .and_then(|f| owned().get(f).cloned());
    let running = registry_server::start_with_apis(c, types, clock, apis)
        .await
        .expect("the registry starts");
    let token = std::fs::read_to_string(&running.token_file)
        .unwrap()
        .trim()
        .to_owned();
    Reg {
        base: format!("http://{}", running.addr),
        running: Some(running),
        token,
        http: reqwest::Client::new(),
        dir,
        backend,
        schema,
    }
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

impl Reg {
    /// A client of a registry running elsewhere (another process).
    pub fn remote(base: &str, token: &str, backend: Backend) -> Reg {
        registry_blob::install_crypto_provider();
        Reg {
            running: None,
            base: base.to_owned(),
            token: token.to_owned(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            dir: tempfile::tempdir().unwrap(),
            backend,
            schema: None,
        }
    }

    pub fn blob_dir(&self) -> PathBuf {
        self.dir.path().join("data").join("blobs")
    }

    pub async fn send(&self, rb: reqwest::RequestBuilder) -> Resp {
        let r = rb.send().await.unwrap();
        Resp {
            status: r.status(),
            headers: r.headers().clone(),
            body: r.bytes().await.unwrap().to_vec(),
        }
    }

    pub async fn get(&self, path: &str) -> Resp {
        self.send(self.http.get(format!("{}{path}", self.base)))
            .await
    }

    pub async fn get_with(&self, path: &str, headers: &[(&str, &str)]) -> Resp {
        let mut rb = self.http.get(format!("{}{path}", self.base));
        for (k, v) in headers {
            rb = rb.header(*k, *v);
        }
        self.send(rb).await
    }

    pub async fn admin_get(&self, path: &str) -> Resp {
        self.send(
            self.http
                .get(format!("{}{path}", self.base))
                .bearer_auth(&self.token),
        )
        .await
    }

    pub async fn post(&self, path: &str, body: Value) -> Resp {
        self.send(
            self.http
                .post(format!("{}{path}", self.base))
                .bearer_auth(&self.token)
                .json(&body),
        )
        .await
    }

    pub async fn send_patch(&self, path: &str, body: Value) -> Resp {
        self.send(
            self.http
                .patch(format!("{}{path}", self.base))
                .bearer_auth(&self.token)
                .json(&body),
        )
        .await
    }

    pub async fn post_anonymous(&self, path: &str, body: Value) -> Resp {
        self.send(self.http.post(format!("{}{path}", self.base)).json(&body))
            .await
    }

    pub async fn upload(&self, repo: &str, name: &str, version: &str, bytes: Vec<u8>) -> Resp {
        self.send(
            self.http
                .put(format!(
                    "{}/default/{repo}/upload/{name}/{version}/{name}-{version}.tar.gz",
                    self.base
                ))
                .bearer_auth(&self.token)
                .body(bytes),
        )
        .await
    }

    /// Creates org `default` (once) and a hosted stub repository.
    pub async fn repo(&self, name: &str) {
        let r = self
            .post("/api/v1/orgs", json!({ "name": "default" }))
            .await;
        assert!(
            r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT,
            "{:?}",
            r.json()
        );
        let r = self
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": name, "kind": "hosted", "repo_type": "stub" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    }

    pub async fn decision(&self, id: &str) -> Value {
        self.admin_get(&format!("/api/v1/decisions/{id}"))
            .await
            .json()
    }

    /// Waits until the decision reaches `state`.
    pub async fn wait_state(&self, id: &str, state: &str) -> Value {
        for _ in 0..200 {
            let d = self.decision(id).await;
            if d["state"] == state {
                return d;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "decision {id} never reached {state}: {}",
            self.decision(id).await
        );
    }

    /// Waits until `check` holds for the JSON at `path`.
    pub async fn wait_json(&self, path: &str, check: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..200 {
            let r = self.get(path).await;
            if r.status == StatusCode::OK && check(&r.json()) {
                return r.json();
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{path} never held: {}", self.get(path).await.json());
    }

    /// Waits until `check` holds for the text at `path` (story 5.1: CRAN
    /// `PACKAGES` and archive listings are text).
    pub async fn wait_text(&self, path: &str, check: impl Fn(&str) -> bool) -> String {
        for _ in 0..400 {
            let r = self.get(path).await;
            let text = String::from_utf8_lossy(&r.body).into_owned();
            if r.status == StatusCode::OK && check(&text) {
                return text;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let r = self.get(path).await;
        panic!(
            "{path} never held: {} {}",
            r.status,
            String::from_utf8_lossy(&r.body)
        );
    }

    /// Waits (up to 30 s) until `check` holds for the JSON an admin reads
    /// at `path`.
    pub async fn wait_json_admin(&self, path: &str, check: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..1200 {
            let r = self.admin_get(path).await;
            if r.status == StatusCode::OK && check(&r.json()) {
                return r.json();
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{path} never held: {}", self.admin_get(path).await.json());
    }

    /// Uploads and waits until published; returns the decision id and
    /// digest.
    pub async fn publish(&self, repo: &str, name: &str, version: &str) -> (String, String) {
        let r = self
            .upload(
                repo,
                name,
                version,
                registry_testkit::stub_archive(name, version, None, None),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        self.wait_state(&id, "published").await;
        (id, r.json()["digest"].as_str().unwrap().to_owned())
    }

    pub async fn events(&self, after: i64) -> Vec<Value> {
        self.admin_get(&format!("/api/v1/events?after={after}&limit=1000"))
            .await
            .json()["items"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    pub async fn last_seq(&self) -> i64 {
        self.admin_get("/api/v1/events?after=0&limit=1000")
            .await
            .json()["last_seq"]
            .as_i64()
            .unwrap()
    }

    pub async fn stop(mut self) {
        if let Some(r) = self.running.take() {
            r.shutdown().await;
        }
    }

    /// Stops the registry and starts it again on the same data with
    /// `text` as its config (SQLite: `config_text` is the same each time).
    pub async fn restart(mut self, text: &str) -> Reg {
        if let Some(r) = self.running.take() {
            r.shutdown().await;
        }
        let backend = self.backend;
        let dir = std::mem::replace(&mut self.dir, tempfile::tempdir().unwrap());
        start_text(backend, dir, text).await
    }

    /// As [`Self::restart`], with `clock` as the registry's "now".
    #[allow(dead_code)]
    pub async fn restart_clocked(
        mut self,
        text: &str,
        clock: registry_types::time::SharedClock,
    ) -> Reg {
        if let Some(r) = self.running.take() {
            r.shutdown().await;
        }
        let backend = self.backend;
        let dir = std::mem::replace(&mut self.dir, tempfile::tempdir().unwrap());
        let types = registry_server::app::type_registry();
        start_text_clocked(backend, dir, text, types, clock).await
    }

    /// Stops the registry and tries to start it again on the same data
    /// with `text`, expecting the start to be refused: its error code and
    /// message.
    #[allow(dead_code)]
    pub async fn restart_refused(mut self, text: &str) -> (String, String) {
        if let Some(r) = self.running.take() {
            r.shutdown().await;
        }
        let c: Config = config::parse(text).unwrap();
        match registry_server::start_with_clock(
            c,
            registry_server::app::type_registry(),
            std::sync::Arc::new(registry_types::time::SystemClock),
        )
        .await
        {
            Ok(_) => panic!("the registry started"),
            Err(e) => (e.code.as_str().to_owned(), e.message.to_string()),
        }
    }

    pub async fn put(&self, path: &str, body: Vec<u8>, headers: &[(&str, &str)]) -> Resp {
        let mut rb = self
            .http
            .put(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .body(body);
        for (k, v) in headers {
            rb = rb.header(*k, *v);
        }
        self.send(rb).await
    }

    /// The running registry's state.
    pub fn state(&self) -> std::sync::Arc<registry_server::app::AppState> {
        self.running.as_ref().unwrap().state.clone()
    }

    /// Starts the stub scanner adapter as an external worker: it leases
    /// over HTTP, reads each blob by its signed URL and answers after the
    /// archive's `scan_delay_ms`. Stops with the returned sender.
    pub fn spawn_adapter(&self) -> tokio::sync::watch::Sender<bool> {
        let client = std::sync::Arc::new(registry_worker_kit::HttpLeaseClient::new(
            &self.base,
            &self.token,
        ));
        let adapter = registry_testkit::StubAdapter::new(client, "stub", "1", "external-stub");
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(adapter.run(rx));
        tx
    }

    /// Creates org `default` (once) and a proxy repository over `upstream`
    /// with extra config fields merged in.
    pub async fn proxy(&self, name: &str, upstream: &str, config: Value) -> Value {
        let r = self
            .post("/api/v1/orgs", json!({ "name": "default" }))
            .await;
        assert!(
            r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT,
            "{:?}",
            r.json()
        );
        let mut c = json!({ "upstream": { "url": upstream } });
        if let (Some(c), Some(extra)) = (c.as_object_mut(), config.as_object()) {
            for (k, v) in extra {
                c.insert(k.clone(), v.clone());
            }
        }
        let r = self
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": name, "kind": "proxy", "repo_type": "stub", "config": c }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        r.json()
    }

    /// A job by kind and key, from the admin jobs list.
    pub async fn jobs(&self, kind: &str) -> Vec<Value> {
        self.admin_get(&format!("/api/v1/jobs?kind={kind}&limit=500"))
            .await
            .json()["items"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    /// Waits until no `index.render` job is queued, running or waiting to
    /// retry: index documents, virtual and dated views included, are
    /// rendered ahead of their reads (story 4.2 review decision 4), so a
    /// test reads a view once its renders are done.
    pub async fn settle(&self) {
        // One pass over every render job, in id order: a job's run that
        // queues others gives them later ids, so a pass that finds none
        // waiting saw them all; two quiet passes in a row, for good measure.
        let mut quiet = 0;
        for _ in 0..1200 {
            if self.renders_waiting().await {
                quiet = 0;
            } else {
                quiet += 1;
                if quiet == 2 {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "render jobs did not settle: {:?}",
            self.jobs("index.render").await
        );
    }

    /// Whether any `index.render` job is queued, running or waiting to
    /// retry.
    async fn renders_waiting(&self) -> bool {
        let mut cursor: Option<String> = None;
        loop {
            let mut path = "/api/v1/jobs?kind=index.render&limit=500".to_owned();
            if let Some(c) = &cursor {
                path.push_str(&format!("&cursor={c}"));
            }
            let page = self.admin_get(&path).await.json();
            let items = page["items"].as_array().cloned().unwrap_or_default();
            if items
                .iter()
                .any(|j| matches!(j["state"].as_str(), Some("queued" | "leased" | "failed")))
            {
                return true;
            }
            match page["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_owned()),
                None => return false,
            }
        }
    }

    /// Waits until the jobs of `kind` satisfy `check`. A decision commits
    /// before its job is marked `done`, so a test that saw the decision
    /// change waits here rather than reading the jobs once.
    pub async fn wait_jobs(&self, kind: &str, check: impl Fn(&[Value]) -> bool) -> Vec<Value> {
        for _ in 0..400 {
            let jobs = self.jobs(kind).await;
            if check(&jobs) {
                return jobs;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let jobs = self.jobs(kind).await;
        panic!("{kind} jobs never held: {jobs:?}");
    }

    /// The current decisions of a repository's package.
    pub async fn files(&self, repo: &str, package: &str) -> Vec<Value> {
        self.admin_get(&format!(
            "/api/v1/orgs/default/repos/{repo}/files?package={package}"
        ))
        .await
        .json()["items"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    /// Waits until the file's decision in `repo` reaches `state`.
    pub async fn wait_file_state(
        &self,
        repo: &str,
        package: &str,
        version: &str,
        state: &str,
    ) -> Value {
        for _ in 0..600 {
            if let Some(d) = self
                .files(repo, package)
                .await
                .into_iter()
                .find(|d| d["artifact"]["version"] == version && d["state"] == state)
            {
                return d;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "{package} {version} in {repo} never reached {state}: {:?}",
            self.files(repo, package).await
        );
    }
}

/// Every file under `dir`, relative.
pub fn files_under(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p.strip_prefix(dir).unwrap().to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

impl Reg {
    /// Creates org `default` (once) and a virtual stub repository listing
    /// `members`, with extra config fields merged in; returns the response.
    pub async fn create_virtual(&self, name: &str, members: &[&str], config: Value) -> Resp {
        let r = self
            .post("/api/v1/orgs", json!({ "name": "default" }))
            .await;
        assert!(
            r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT,
            "{:?}",
            r.json()
        );
        let mut c = json!({ "members": members });
        if let (Some(c), Some(extra)) = (c.as_object_mut(), config.as_object()) {
            for (k, v) in extra {
                c.insert(k.clone(), v.clone());
            }
        }
        self.post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "virtual", "repo_type": "stub", "config": c }),
        )
        .await
    }

    /// Moves a decision along an admin edge (api-v1 `transitionDecision`).
    pub async fn transition(&self, id: &str, transition: &str) -> Resp {
        let d = self.decision(id).await;
        self.post(
            &format!("/api/v1/decisions/{id}/transitions"),
            json!({ "transition": transition, "revision": d["revision"] }),
        )
        .await
    }

    /// Waits until the closed day's views are rendered: its render job,
    /// queued once the day closed, and every render it led to are done
    /// (story 4.2 review decision 4). In-process registries only.
    pub async fn wait_day_rendered(&self, date: &str) {
        use registry_store::JobRepo;
        if self.running.is_none() {
            return;
        }
        let state = self.state();
        let key = format!("render:@{date}");
        for _ in 0..400 {
            if state
                .store
                .job_by_key("index.render", &key)
                .await
                .unwrap()
                .is_some()
            {
                self.settle().await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{date}'s views were never queued for rendering");
    }

    /// Waits until `/api/v1/snapshots` lists `date`, then until its views
    /// are rendered.
    pub async fn wait_closed(&self, date: &str) -> Value {
        for _ in 0..400 {
            let r = self.get("/api/v1/snapshots").await.json();
            if let Some(d) = r["items"]
                .as_array()
                .and_then(|i| i.iter().find(|d| d["date"] == date))
            {
                self.wait_day_rendered(date).await;
                return d.clone();
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "{date} never closed: {}",
            self.get("/api/v1/snapshots").await.json()
        );
    }
}

/// A connection to the registry's own database (read-only on SQLite).
pub async fn db(reg: &Reg) -> sqlx::AnyConnection {
    use sqlx::Connection;
    sqlx::any::install_default_drivers();
    let url = match reg.backend {
        Backend::Sqlite => format!(
            "sqlite://{}?mode=ro",
            reg.dir.path().join("data").join("registry.db").display()
        ),
        Backend::Postgres => std::fs::read_to_string(reg.dir.path().join("db-url")).unwrap(),
    };
    sqlx::AnyConnection::connect(&url).await.unwrap()
}

/// A writable connection to the registry's own database.
pub async fn writable_db(reg: &Reg) -> sqlx::AnyConnection {
    use sqlx::Connection;
    sqlx::any::install_default_drivers();
    let url = match reg.backend {
        Backend::Sqlite => format!(
            "sqlite://{}",
            reg.dir.path().join("data").join("registry.db").display()
        ),
        Backend::Postgres => std::fs::read_to_string(reg.dir.path().join("db-url")).unwrap(),
    };
    sqlx::AnyConnection::connect(&url).await.unwrap()
}

/// The text columns `cols` of every row of `table`, as stored.
pub async fn text_rows(
    reg: &Reg,
    table: &str,
    cols: &[&str],
) -> Vec<std::collections::BTreeMap<String, Option<String>>> {
    use sqlx::{Connection, Row};
    let mut conn = db(reg).await;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM {table}",
        cols.join(", ")
    )))
    .fetch_all(&mut conn)
    .await
    .unwrap();
    conn.close().await.unwrap();
    rows.iter()
        .map(|r| {
            cols.iter()
                .map(|c| ((*c).to_owned(), r.try_get::<Option<String>, _>(*c).unwrap()))
                .collect()
        })
        .collect()
}

//! A small client of a registry's `/api/v1` and stub routes, as the kit
//! (and adapter tests) drive it: the bootstrap admin token, plain HTTP on
//! 127.0.0.1.

use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::Duration;

/// An HTTP answer, read whole.
#[derive(Clone, Debug)]
pub struct Answer {
    pub status: StatusCode,
    pub body: Value,
    pub retry_after: Option<String>,
}

/// A registry, by its base URL and the bootstrap admin token.
#[derive(Clone)]
pub struct Client {
    pub base: String,
    pub token: String,
    http: reqwest::Client,
}

/// The organisation the kit creates its repositories in.
pub const ORG: &str = "kit";

impl Client {
    pub fn new(base: &str, token: &str) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
            token: token.to_owned(),
            http: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("an HTTP client"),
        }
    }

    async fn send(&self, rb: reqwest::RequestBuilder) -> Answer {
        match rb.send().await {
            Ok(r) => {
                let status = r.status();
                let retry_after = r
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let bytes = r.bytes().await.unwrap_or_default();
                Answer {
                    status,
                    body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
                    retry_after,
                }
            }
            Err(e) => Answer {
                status: StatusCode::SERVICE_UNAVAILABLE,
                body: json!({ "code": "kit.unreachable", "message": e.to_string() }),
                retry_after: None,
            },
        }
    }

    pub async fn get(&self, path: &str) -> Answer {
        self.send(
            self.http
                .get(format!("{}{path}", self.base))
                .bearer_auth(&self.token),
        )
        .await
    }

    /// A GET without credentials (what a package client sends to a
    /// public repository).
    pub async fn get_anonymous(&self, path: &str) -> Answer {
        self.send(self.http.get(format!("{}{path}", self.base)))
            .await
    }

    pub async fn post(&self, path: &str, body: Value) -> Answer {
        self.send(
            self.http
                .post(format!("{}{path}", self.base))
                .bearer_auth(&self.token)
                .json(&body),
        )
        .await
    }

    pub async fn put(&self, path: &str, body: Value) -> Answer {
        self.send(
            self.http
                .put(format!("{}{path}", self.base))
                .bearer_auth(&self.token)
                .json(&body),
        )
        .await
    }

    /// A PUT of raw bytes (an ecosystem upload route; story 10.1: an
    /// agent plugin zip).
    pub async fn put_bytes(&self, path: &str, bytes: Vec<u8>) -> Answer {
        self.send(
            self.http
                .put(format!("{}{path}", self.base))
                .bearer_auth(&self.token)
                .body(bytes),
        )
        .await
    }

    pub async fn patch(&self, path: &str, body: Value) -> Answer {
        self.send(
            self.http
                .patch(format!("{}{path}", self.base))
                .bearer_auth(&self.token)
                .json(&body),
        )
        .await
    }

    /// Creates the kit organisation (once).
    pub async fn org(&self) {
        let r = self.post("/api/v1/orgs", json!({ "name": ORG })).await;
        assert!(
            r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT,
            "creating the organisation: {}",
            r.body
        );
    }

    /// Creates a repository in the kit organisation; returns its JSON.
    pub async fn repo(&self, name: &str, body: Value) -> Value {
        self.org().await;
        let mut b = body;
        b["name"] = json!(name);
        let r = self.post(&format!("/api/v1/orgs/{ORG}/repos"), b).await;
        assert_eq!(r.status, StatusCode::CREATED, "creating {name}: {}", r.body);
        r.body
    }

    /// A hosted repository of `repo_type`, public or private.
    pub async fn hosted(&self, name: &str, repo_type: &str, private: bool) -> Value {
        self.repo(
            name,
            json!({
                "kind": "hosted",
                "repo_type": repo_type,
                "visibility": if private { "private" } else { "public" },
            }),
        )
        .await
    }

    /// Changes a repository's config (compare-and-set on its revision).
    pub async fn set_config(&self, repo: &str, config: Value) -> Answer {
        let r = self.get(&format!("/api/v1/orgs/{ORG}/repos/{repo}")).await;
        self.patch(
            &format!("/api/v1/orgs/{ORG}/repos/{repo}"),
            json!({ "revision": r.body["revision"], "config": config }),
        )
        .await
    }

    /// Uploads a stub-route archive; returns `(decision id, digest)`.
    pub async fn upload(
        &self,
        repo: &str,
        name: &str,
        version: &str,
        bytes: Vec<u8>,
    ) -> (String, String) {
        let r = self
            .send(
                self.http
                    .put(format!(
                        "{}/{ORG}/{repo}/upload/{name}/{version}/{name}-{version}.tar.gz",
                        self.base
                    ))
                    .bearer_auth(&self.token)
                    .body(bytes),
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::CREATED,
            "uploading {name}: {}",
            r.body
        );
        (
            r.body["decision_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            r.body["digest"].as_str().unwrap_or_default().to_owned(),
        )
    }

    pub async fn decision(&self, id: &str) -> Value {
        self.get(&format!("/api/v1/decisions/{id}")).await.body
    }

    /// Waits up to `limit` until `check` holds for the decision; returns
    /// it, or `Err` with the last one seen.
    pub async fn wait_decision(
        &self,
        id: &str,
        limit: Duration,
        check: impl Fn(&Value) -> bool,
    ) -> Result<Value, Value> {
        let end = tokio::time::Instant::now() + limit;
        loop {
            let d = self.decision(id).await;
            if check(&d) {
                return Ok(d);
            }
            if tokio::time::Instant::now() >= end {
                return Err(d);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Waits up to `limit` for the decision to reach `state`.
    pub async fn wait_state(&self, id: &str, state: &str, limit: Duration) -> Result<Value, Value> {
        self.wait_decision(id, limit, |d| d["state"] == state).await
    }

    /// The scan jobs (admin list), every page.
    pub async fn scan_jobs(&self) -> Vec<Value> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let path = match &cursor {
                Some(c) => format!("/api/v1/jobs?kind=scan&limit=500&cursor={c}"),
                None => "/api/v1/jobs?kind=scan&limit=500".to_owned(),
            };
            let r = self.get(&path).await;
            out.extend(r.body["items"].as_array().cloned().unwrap_or_default());
            match r.body["next_cursor"].as_str() {
                Some(c) if !c.is_empty() => cursor = Some(c.to_owned()),
                _ => return out,
            }
        }
    }

    /// The scan jobs of `digest` by `adapter`.
    pub async fn scans_of(&self, digest: &str, adapter: &str) -> Vec<Value> {
        self.scan_jobs()
            .await
            .into_iter()
            .filter(|j| j["payload"]["digest"] == digest && j["payload"]["adapter"] == adapter)
            .collect()
    }

    /// Leases scan jobs of `adapter` as the admin (the kit standing in for
    /// a worker that crashes or answers late).
    pub async fn lease(&self, adapter: &str, wait: &str) -> Vec<Value> {
        self.lease_up_to(adapter, wait, 1).await
    }

    /// Leases up to `max` scan jobs for `adapter` at once.
    pub async fn lease_up_to(&self, adapter: &str, wait: &str, max: u32) -> Vec<Value> {
        let r = self
            .post(
                "/api/v1/jobs/lease",
                json!({ "kinds": ["scan"], "capabilities": [format!("adapter:{adapter}")],
                        "max": max, "wait": wait, "worker": "conformance-kit" }),
            )
            .await;
        r.body["jobs"].as_array().cloned().unwrap_or_default()
    }

    pub async fn post_result(&self, job: &str, body: Value) -> Answer {
        self.post(&format!("/api/v1/jobs/{job}/result"), body).await
    }

    /// A worker token granted `(jobs:lease, pool/<pool>)` (E02 AD-56) and
    /// `(jobs:lease, scanner/<adapter>)`, the adapter it answers for (story
    /// 3.3 review F11).
    pub async fn worker_token(&self, pool: &str, adapter: &str) -> String {
        let r = self
            .post(
                "/api/v1/tokens",
                json!({ "kind": "worker", "name": format!("kit-{pool}"),
                        "grants": [
                            { "action": "jobs:lease", "resource": format!("pool/{pool}") },
                            { "action": "jobs:lease", "resource": format!("scanner/{adapter}") },
                        ] }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "a worker token: {}", r.body);
        r.body["token"].as_str().unwrap_or_default().to_owned()
    }

    /// Every event of `event_type`, oldest first, page by page.
    pub async fn events(&self, event_type: &str) -> Vec<Value> {
        let mut out = Vec::new();
        let mut after = 0;
        loop {
            let r = self
                .get(&format!(
                    "/api/v1/events?after={after}&limit=1000&type={event_type}"
                ))
                .await;
            let items = r.body["items"].as_array().cloned().unwrap_or_default();
            let last = r.body["last_seq"].as_i64().unwrap_or(after);
            let full = items.len() == 1000;
            out.extend(items);
            if !full || last <= after {
                return out;
            }
            after = last;
        }
    }
}

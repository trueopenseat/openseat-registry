//! The kit's [`Harness`] for an adapter that runs as its own process: a
//! registry started in this test process on SQLite (data kept across
//! restarts), and the adapter binary spawned by a closure with the
//! worker token the kit made. Shared by the adapter crates' tests with
//! `#[path]` (the kit itself never links the registry).

#![allow(dead_code)]

use registry_adapter_kit::{Endpoint, Harness};
use registry_server::Running;
use registry_worker_kit::BoxFuture;
use std::path::{Path, PathBuf};

/// Starts a registry in `data` with `config` appended to the base config.
pub async fn start_registry(data: &Path, config: &str) -> (Running, Endpoint) {
    let text = format!(
        "[server]\nlisten = \"127.0.0.1:0\"\n[data]\ndir = \"{}\"\n[telemetry]\nlog_format = \"text\"\n{config}\n",
        data.display()
    );
    let c = registry_server::config::parse(&text).expect("a valid config");
    let running = registry_server::start_with_types(c, registry_server::app::type_registry())
        .await
        .expect("the registry starts");
    let token = std::fs::read_to_string(&running.token_file)
        .unwrap()
        .trim()
        .to_owned();
    let ep = Endpoint {
        base: format!("http://{}", running.addr),
        admin_token: token,
    };
    (running, ep)
}

/// Spawns the adapter: `(registry base URL, token file, work dir)`.
pub type Spawn = Box<dyn FnMut(&str, &Path, &Path) -> std::process::Child + Send>;

pub struct ProcessHarness {
    pub data: PathBuf,
    pub work: PathBuf,
    spawn: Spawn,
    pub running: Option<Running>,
    adapter: Option<std::process::Child>,
}

impl ProcessHarness {
    pub fn new(root: &Path, spawn: Spawn) -> Self {
        Self {
            data: root.join("data"),
            work: root.join("work"),
            spawn,
            running: None,
            adapter: None,
        }
    }
}

impl Drop for ProcessHarness {
    fn drop(&mut self) {
        if let Some(mut c) = self.adapter.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Harness for ProcessHarness {
    fn start(&mut self, config: String) -> BoxFuture<'_, Endpoint> {
        Box::pin(async move {
            if let Some(r) = self.running.take() {
                r.shutdown().await;
            }
            let (running, ep) = start_registry(&self.data, &config).await;
            self.running = Some(running);
            ep
        })
    }

    fn stop(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Some(r) = self.running.take() {
                r.shutdown().await;
            }
        })
    }

    fn start_adapter(&mut self, ep: Endpoint, token: String) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            std::fs::create_dir_all(&self.work).unwrap();
            let token_file = self.work.join("worker.token");
            std::fs::write(&token_file, token).unwrap();
            self.adapter = Some((self.spawn)(&ep.base, &token_file, &self.work));
        })
    }

    fn stop_adapter(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Some(mut c) = self.adapter.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        })
    }

    fn slow_blob_reads(&mut self, delay: Option<std::time::Duration>) -> BoxFuture<'_, ()> {
        let ms = delay.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        if let Some(r) = &self.running {
            r.state
                .lease
                .test_blob_delay_ms
                .store(ms, std::sync::atomic::Ordering::SeqCst);
        }
        Box::pin(async {})
    }

    fn expire_blob_urls(&mut self, n: u32) -> BoxFuture<'_, ()> {
        if let Some(r) = &self.running {
            r.state
                .lease
                .test_expired_urls
                .store(u64::from(n), std::sync::atomic::Ordering::SeqCst);
        }
        Box::pin(async {})
    }
}

/// `<target>/conformance/adapter`, where CI uploads the reports from
/// (`CARGO_TARGET_DIR` relative to the workspace root, else `target/`).
pub fn out_dir() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .map_or_else(|| root.join("target"), |t| root.join(t));
    target.join("conformance/adapter")
}

/// The report, pretty, for an assertion message.
pub fn show(r: &registry_adapter_kit::Report) -> String {
    serde_json::to_string_pretty(r).unwrap()
}

/// Every scenario of the kit.
pub const SCENARIOS: &[&str] = &[
    "envelope",
    "fencing",
    "idempotency",
    "timeout",
    "unsupported",
    "outage",
    "egress",
    "heartbeat",
    "blob_url",
    "epoch",
];

/// Asserts the report passed with every scenario run and passing.
pub fn assert_passed(r: &registry_adapter_kit::Report) {
    assert!(r.passed(), "{}", show(r));
    for name in SCENARIOS {
        assert_eq!(r.scenarios[name].result, "pass", "{name}: {}", show(r));
    }
}

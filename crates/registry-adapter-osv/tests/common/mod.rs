//! A registry started in process on SQLite, and the OSV adapter run as
//! its own process (the built `openseat-registry-adapter-osv`) or
//! embedded, as the conformance kit's [`Harness`].

#![allow(dead_code)]

use registry_adapter_kit::{Endpoint, Harness, fixtures};
use registry_server::Running;
use registry_worker_kit::BoxFuture;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::watch;

/// The settings table of an embedded OSV adapter over `db_dir`.
pub fn osv_settings(name: &str, db_dir: &Path) -> String {
    format!(
        "[scanners.{name}.settings]\ndb_dir = \"{}\"\n[scanners.{name}.settings.ecosystems]\ngeneric = \"{}\"\n",
        db_dir.display(),
        fixtures::STUB_ECOSYSTEM
    )
}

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

/// The adapter as its own process: the binary Cargo built for these tests.
pub fn spawn_osv(base: &str, token: &str, db_dir: &Path, work: &Path) -> std::process::Child {
    let token_file = work.join("osv.token");
    std::fs::write(&token_file, token).unwrap();
    std::process::Command::new(env!("CARGO_BIN_EXE_openseat-registry-adapter-osv"))
        .args(["--registry", base, "--token-file"])
        .arg(&token_file)
        .arg("--db-dir")
        .arg(db_dir)
        .args([
            "--ecosystem",
            &format!("generic={}", fixtures::STUB_ECOSYSTEM),
            "--worker",
            "test-osv",
        ])
        .env("RUST_LOG", "warn")
        .stdout(std::process::Stdio::null())
        .spawn()
        .expect("the adapter binary starts")
}

/// How the adapter under test runs.
pub enum Mode {
    /// `openseat-registry-adapter-osv` with a worker token.
    OsvBinary { db_dir: PathBuf },
    /// Embedded in the server (OSV or the stub): started with the registry.
    Embedded,
    /// The stub adapter as an external lease worker over HTTP (registered
    /// as a `content` adapter by the kit run).
    StubExternal { name: String },
}

enum Running_ {
    Child(std::process::Child),
    Task(watch::Sender<bool>, tokio::task::JoinHandle<()>),
}

pub struct InProcess {
    pub data: PathBuf,
    pub work: PathBuf,
    mode: Mode,
    running: Option<Running>,
    adapter: Option<Running_>,
}

impl InProcess {
    pub fn new(root: &Path, mode: Mode) -> Self {
        Self {
            data: root.join("data"),
            work: root.join("work"),
            mode,
            running: None,
            adapter: None,
        }
    }
}

impl Harness for InProcess {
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
            self.adapter = match &self.mode {
                Mode::Embedded => None,
                Mode::OsvBinary { db_dir } => Some(Running_::Child(spawn_osv(
                    &ep.base, &token, db_dir, &self.work,
                ))),
                Mode::StubExternal { name } => {
                    let client =
                        Arc::new(registry_worker_kit::HttpLeaseClient::new(&ep.base, &token));
                    let adapter = registry_testkit::StubAdapter::new(client, name, "1", "kit-stub");
                    let (tx, rx) = watch::channel(false);
                    Some(Running_::Task(tx, tokio::spawn(adapter.run(rx))))
                }
            };
        })
    }

    fn stop_adapter(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            match self.adapter.take() {
                Some(Running_::Child(mut c)) => {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                Some(Running_::Task(tx, task)) => {
                    let _ = tx.send(true);
                    let _ = task.await;
                }
                None => {}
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

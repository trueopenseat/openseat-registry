//! Start-up: wires store, blobs, lifecycle, repository types, jobs, the
//! bootstrap admin, embedded adapters, the HTTP listener and the scheduler
//! into one process (spine AD-1).

use crate::config::{Config, Role, StoreBackend};
use crate::{bootstrap, http, scheduler};
use openseat_telemetry::Metrics;
use registry_blob::BlobStore;
use registry_jobs::{JobConfig, Jobs};
use registry_lifecycle::policy::RequiredClean;
use registry_lifecycle::{Lifecycle, ScannerReg};
use registry_repo::{Repos, TypeRegistry};
use registry_store::{SqlStore, StoreMeta, StoreTarget};
use registry_types::time::{SharedClock, SystemClock};
use registry_types::{Error, RegistryCode};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Adapters this binary can run in process.
pub fn embeddable_adapters() -> &'static [&'static str] {
    if cfg!(feature = "test-fixtures") {
        &["stub"]
    } else {
        &[]
    }
}

/// Repository types compiled into this binary.
pub fn type_registry() -> TypeRegistry {
    #[allow(unused_mut)]
    let mut types = TypeRegistry::new();
    #[cfg(feature = "test-fixtures")]
    types.register(Arc::new(registry_testkit::StubType::new()));
    types
}

/// Everything a request handler can reach.
pub struct AppState {
    pub config: Config,
    pub store: SqlStore,
    blobs: BlobStore,
    pub repos: Repos<SqlStore>,
    pub jobs: Jobs<SqlStore>,
    pub clock: SharedClock,
    pub instance: String,
    pub public_url: String,
    pub scheduler_active: AtomicBool,
    pub scheduler_fencing: AtomicI64,
    pub token_file: PathBuf,
}

impl AppState {
    pub fn lifecycle(&self) -> &Lifecycle<SqlStore> {
        self.repos.lifecycle()
    }

    /// Whether the store and the blob store each answer within 2 s.
    pub async fn readiness(&self) -> (bool, bool) {
        let limit = Duration::from_secs(2);
        let store = tokio::time::timeout(limit, self.store.ping())
            .await
            .unwrap_or(false);
        let blobs = tokio::time::timeout(limit, self.blobs.probe())
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);
        (store, blobs)
    }

    pub fn has_role(&self, r: Role) -> bool {
        self.config.server.roles.contains(&r)
    }
}

/// A running registry.
pub struct Running {
    pub addr: SocketAddr,
    pub token_file: PathBuf,
    pub state: Arc<AppState>,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Running {
    /// Stops serving and the background work, and waits for them.
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        for t in self.tasks {
            let _ = t.await;
        }
        self.state.store.close().await;
    }

    /// Runs until ctrl-c or SIGTERM, then shuts down.
    pub async fn wait_for_signal(self) {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            tokio::select! {
                _ = ctrl_c => {}
                _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending().await } } => {}
            }
        }
        #[cfg(not(unix))]
        let _ = ctrl_c.await;
        self.shutdown().await;
    }
}

fn instance_name(config: &Config) -> String {
    if let Some(n) = &config.server.instance_name {
        return n.clone();
    }
    let host = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "openseat-registry".to_owned());
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    format!("{host}-{}", hex::encode(b))
}

fn store_target(config: &Config) -> Result<StoreTarget, Error> {
    Ok(match config.store.backend {
        StoreBackend::Sqlite => StoreTarget::Sqlite {
            path: config.data.dir.join("registry.db"),
            readers: config.store.sqlite_readers,
        },
        StoreBackend::Postgres => {
            let url = match (&config.store.url_file, &config.store.url_env) {
                (Some(f), _) => std::fs::read_to_string(f)
                    .map(|u| u.trim().to_owned())
                    .map_err(|e| {
                        Error::new(
                            RegistryCode::ConfigInvalid,
                            format!("cannot read store.url_file: {e}"),
                        )
                    })?,
                (None, Some(v)) => std::env::var(v).map_err(|_| {
                    Error::new(
                        RegistryCode::ConfigInvalid,
                        format!("the environment variable {v} is not set"),
                    )
                })?,
                (None, None) => {
                    return Err(Error::new(
                        RegistryCode::ConfigInvalid,
                        "no Postgres URL configured",
                    ));
                }
            };
            StoreTarget::Postgres {
                url,
                max_connections: config.store.max_connections,
            }
        }
    })
}

/// Quarantines, at start, every decision still waiting for a scan that no
/// required adapter in this config covers: with the scanner gone it would
/// otherwise wait forever (fail closed, OQ-28, INV-6).
async fn fail_closed_uncovered(
    store: &SqlStore,
    lifecycle: &Lifecycle<SqlStore>,
) -> Result<(), Error> {
    use registry_store::{OrgRepo, RepositoryRepo};
    let mut org_after: Option<String> = None;
    loop {
        let orgs = store.list_orgs(org_after.as_deref(), 200).await?;
        let Some(last) = orgs.last() else {
            return Ok(());
        };
        org_after = Some(last.name.clone());
        for o in &orgs {
            let mut repo_after: Option<String> = None;
            loop {
                let repos = store
                    .list_repositories(o.id, repo_after.as_deref(), 200)
                    .await?;
                let Some(last) = repos.last() else {
                    break;
                };
                repo_after = Some(last.name.clone());
                for r in &repos {
                    let n = lifecycle.fail_closed_uncovered(r).await?;
                    if n > 0 {
                        tracing::warn!(
                            org = %o.name,
                            repo = %r.name,
                            quarantined = n,
                            "no required scanner covers these waiting files any more; quarantined them"
                        );
                    }
                }
            }
        }
    }
}

/// Starts the registry with `config` (already checked).
pub async fn start(config: Config) -> Result<Running, Error> {
    config.check(embeddable_adapters())?;
    let clock: SharedClock = Arc::new(SystemClock);
    let fresh = !config.data.dir.exists();
    std::fs::create_dir_all(&config.data.dir).map_err(|e| {
        Error::new(
            RegistryCode::ConfigInvalid,
            format!(
                "cannot create the data directory {}: {e}",
                config.data.dir.display()
            ),
        )
    })?;
    // A data directory this process creates is its own (0700); one that
    // exists keeps the permissions its owner gave it.
    #[cfg(unix)]
    if fresh {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&config.data.dir, std::fs::Permissions::from_mode(0o700));
    }
    let store = SqlStore::open(&store_target(&config)?, clock.now()).await?;
    let blobs = BlobStore::local(&config.blob_dir())?;
    let token_file = bootstrap::ensure(
        &store,
        &config.data.dir,
        config.bootstrap.admin_token_file.as_deref(),
        clock.now(),
    )
    .await?;

    let types = type_registry();
    let scanners: Vec<ScannerReg> = config
        .scanners
        .iter()
        .map(|(name, s)| ScannerReg {
            name: name.clone(),
            required: s.required,
            media_types: s.media_types.clone(),
            version: s.version.clone().unwrap_or_else(|| "1".to_owned()),
            timeout_ms: i64::try_from(s.timeout.0.as_millis()).unwrap_or(60_000),
        })
        .collect();
    let metrics = Metrics::global();
    let jobs = Jobs::new(
        store.clone(),
        JobConfig {
            lease_ttl: config.jobs.lease_ttl.0,
            long_poll_max: config.jobs.long_poll_max.0,
            backoff_base: config.jobs.backoff_base.0,
            backoff_max: config.jobs.backoff_max.0,
            poll_interval: config.jobs.poll_interval.0,
        },
        clock.clone(),
        metrics.clone(),
    );
    let notify_jobs = jobs.clone();
    let lifecycle = Lifecycle::new(
        store.clone(),
        blobs.clone(),
        Arc::new(RequiredClean),
        scanners,
        clock.clone(),
    )
    .on_enqueue(Arc::new(move || notify_jobs.notify_enqueued()));

    fail_closed_uncovered(&store, &lifecycle).await?;

    let listener = tokio::net::TcpListener::bind(&config.server.listen)
        .await
        .map_err(|e| {
            Error::new(
                RegistryCode::ConfigInvalid,
                format!("cannot listen on {}: {e}", config.server.listen),
            )
            .with_detail(serde_json::json!({ "key": "server.listen", "problem": e.to_string() }))
        })?;
    let addr = listener.local_addr().map_err(|e| {
        Error::new(
            RegistryCode::ConfigInvalid,
            format!("no local address: {e}"),
        )
    })?;
    let public_url = config
        .server
        .public_url
        .clone()
        .unwrap_or_else(|| format!("http://{addr}"));
    let repos = Repos::new(
        store.clone(),
        blobs.clone(),
        lifecycle,
        types,
        clock.clone(),
        metrics,
        config.limits.max_upload.0,
        usize::try_from(config.limits.max_concurrent_uploads).unwrap_or(usize::MAX),
        public_url.clone(),
    );
    let instance = instance_name(&config);
    let state = Arc::new(AppState {
        config: config.clone(),
        store: store.clone(),
        blobs,
        repos,
        jobs: jobs.clone(),
        clock: clock.clone(),
        instance,
        public_url,
        scheduler_active: AtomicBool::new(false),
        scheduler_fencing: AtomicI64::new(0),
        token_file: token_file.clone(),
    });

    let (stop, stop_rx) = watch::channel(false);
    let mut tasks = Vec::new();

    // Without the serve role the listener answers the health probes only.
    let router = if state.has_role(Role::Serve) {
        http::router(state.clone())
    } else {
        http::probes_router(state.clone())
    };
    let mut http_stop = stop_rx.clone();
    tasks.push(tokio::spawn(async move {
        let served = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = http_stop.wait_for(|s| *s).await;
            })
            .await;
        if let Err(e) = served {
            tracing::error!(error = %e, "the HTTP server stopped");
        }
    }));

    if state.has_role(Role::Scheduler) {
        let s = state.clone();
        let rx = stop_rx.clone();
        tasks.push(tokio::spawn(scheduler::run(s, rx)));
    }

    #[cfg(feature = "test-fixtures")]
    for (name, s) in &config.scanners {
        if s.embedded && name == "stub" {
            let backend = Arc::new(crate::lease::LeaseBackend {
                store: store.clone(),
                jobs: jobs.clone(),
                lifecycle: state.lifecycle().clone(),
                clock: clock.clone(),
            });
            let client = Arc::new(registry_worker_kit::InProcessLeaseClient::new(backend));
            let adapter = registry_testkit::StubAdapter::new(
                client,
                name,
                s.version.as_deref().unwrap_or("1"),
                &format!("{}/adapter-{name}", state.instance),
            );
            tasks.push(tokio::spawn(adapter.run(stop_rx.clone())));
        }
    }

    tracing::info!(
        %addr,
        store = store.backend_name(),
        data = %config.data.dir.display(),
        "openseat-registry listening"
    );
    Ok(Running {
        addr,
        token_file,
        state,
        stop,
        tasks,
    })
}

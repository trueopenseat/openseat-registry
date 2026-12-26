//! Start-up: wires store, blobs, lifecycle, repository types, jobs, the
//! bootstrap admin, embedded adapters, the HTTP listener and the scheduler
//! into one process (spine AD-1).

use crate::config::{BlobBackend, Config, Role, StoreBackend};
use crate::{bootstrap, http, scheduler};
use openseat_telemetry::Metrics;
use registry_blob::BlobStore;
use registry_blob::signed::{Signer, SigningKey};
use registry_jobs::{JobConfig, Jobs};
use registry_lifecycle::{Egress, Lifecycle, ScannerReg};
use registry_repo::proxy::ProxyConfig;
use registry_repo::{Repos, TypeRegistry};
use registry_store::{SqlStore, StoreMeta, StoreTarget};
use registry_types::time::{SharedClock, SystemClock};
use registry_types::{Error, RegistryCode};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64};
use std::time::Duration;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

/// Adapters this binary can run in process (AD-23): the OSV adapter
/// (feature `embedded-osv`, on by default) and, in test builds, the stub.
pub fn embeddable_adapters() -> &'static [&'static str] {
    match (
        cfg!(feature = "embedded-osv"),
        cfg!(feature = "test-fixtures"),
    ) {
        (true, true) => &["osv", "stub"],
        (true, false) => &["osv"],
        (false, true) => &["stub"],
        (false, false) => &[],
    }
}

/// The embedded OSV adapter's settings for `name` (`[scanners.<name>.settings]`;
/// its data under `{data}/scanners/<name>` unless `db_dir` says otherwise).
#[cfg(feature = "embedded-osv")]
fn osv_settings(config: &Config, name: &str) -> Result<registry_adapter_osv::Settings, Error> {
    let s = config.scanners.get(name);
    registry_adapter_osv::Settings::from_toml(
        s.and_then(|s| s.settings.as_ref()),
        config.data.dir.join("scanners").join(name),
    )
    .map_err(|(k, problem)| {
        let key = format!("scanners.{name}.settings.{k}");
        Error::new(RegistryCode::ConfigInvalid, format!("`{key}`: {problem}"))
            .with_detail(serde_json::json!({ "key": key, "problem": problem }))
    })
}

/// Every config rule, as `check` and `serve` apply them: the file's own
/// (AD-42), then the settings of the embedded adapters it names.
pub fn check_config(config: &Config) -> Result<(), Error> {
    config.check(embeddable_adapters())?;
    // Only the embedded OSV adapter reads settings; on any other they
    // would be ignored silently (review F33).
    for (name, s) in &config.scanners {
        if s.embedded && s.settings.is_some() && name != "osv" {
            let key = format!("scanners.{name}.settings");
            return Err(Error::new(
                RegistryCode::ConfigInvalid,
                format!("`{key}`: this embedded adapter reads no settings"),
            )
            .with_detail(serde_json::json!({ "key": key, "problem": "this embedded adapter reads no settings" })));
        }
    }
    #[cfg(feature = "embedded-osv")]
    for (name, s) in &config.scanners {
        if s.embedded && name == "osv" {
            osv_settings(config, name)?;
        }
    }
    Ok(())
}

/// Repository types compiled into this binary.
pub fn type_registry() -> TypeRegistry {
    let mut types = TypeRegistry::new();
    types.register(Arc::new(registry_eco_pypi::PypiType::new()));
    // E05 story 5.1: R (native; ADR-003).
    types.register(Arc::new(registry_eco_r::CranType::new()));
    // Story 5.2: one repository per Bioconductor release.
    types.register(Arc::new(registry_eco_r::BioconductorType::new()));
    // E08 story 8.1: npm (native; AD-11).
    types.register(Arc::new(registry_eco_npm::NpmType::new()));
    // E09 story 9.1: Julia (native; AD-11).
    types.register(Arc::new(registry_eco_julia::JuliaType::new()));
    #[cfg(feature = "test-fixtures")]
    types.register(Arc::new(registry_testkit::StubType::new()));
    // Story 10.3: the family types, whose further formats are Starlark
    // types loaded without a release (`family = "agent-plugin"`).
    for (family, builtin) in registry_eco_agent::FAMILIES {
        types.declare_family(family, builtin);
    }
    types
}

/// Adds the Starlark repository types of `[extensions.repo_types]` to
/// `types` (E04): each script is read and loaded now, so a type is added or
/// replaced by config and a restart, never a release.
pub fn load_extension_types(config: &Config, types: &mut TypeRegistry) -> Result<(), Error> {
    crate::extensions::load_config_types(config, types)
}

/// Everything a request handler can reach.
pub struct AppState {
    pub config: Config,
    pub store: SqlStore,
    /// Only the scheduler's housekeeping (staging sweep) and `/readyz`
    /// use it here; reads go through grants (AD-35).
    pub(crate) blobs: BlobStore,
    pub repos: Repos<SqlStore>,
    pub jobs: Jobs<SqlStore>,
    pub clock: SharedClock,
    pub instance: String,
    /// This node and the fleet floor (E06 story 6.7).
    pub fleet: Arc<crate::fleet::FleetGuard>,
    pub public_url: String,
    pub scheduler_active: AtomicBool,
    pub scheduler_fencing: AtomicI64,
    /// Scheduler ticks this process has finished: every pass they started
    /// has ended.
    pub scheduler_ticks: AtomicU64,
    /// E09 story 4: how far reading the links of older files has come.
    pub link_backfill: tokio::sync::Mutex<scheduler::LinkBackfill>,
    /// Build sweep passes (dead-build retries and build metrics) this
    /// process has finished, off the scheduler loop (story 6.3 review
    /// F426).
    pub build_sweeps: AtomicU64,
    /// The same for `resume_staged_binaries`.
    pub staged_binaries: std::sync::Mutex<(
        Option<registry_types::id::DecisionId>,
        registry_types::Millis,
    )>,
    /// Where the scheduler's next page of `judge_derived` starts, and not
    /// before when.
    pub judged_derived: std::sync::Mutex<(Option<registry_types::Digest>, registry_types::Millis)>,
    /// Test fixture: each build sweep pass waits this long first (a slow
    /// sweep at the reference scale).
    #[cfg(feature = "test-fixtures")]
    pub test_build_sweep_delay_ms: AtomicU64,
    #[cfg(feature = "test-fixtures")]
    pub test_scheduler: scheduler::TestDelays,
    pub token_file: PathBuf,
    /// The lease contract, served in process and over `/api/v1/jobs/*`.
    pub lease: Arc<crate::lease::LeaseBackend>,
    /// R binary builds (E06): planning, results, provenance.
    pub builds: registry_build::Builds<SqlStore>,
    /// The credential resolver (E02 AD-46).
    pub auth: registry_auth::Authn<SqlStore>,
    /// Starlark repository types loaded without a release (E04).
    pub extensions: Arc<crate::extensions::Extensions>,
    /// Console sign-in (AD-51), when `[auth.oidc]` is configured.
    pub signin: Option<registry_auth::signin::SignIn<SqlStore>>,
    /// Federation rules and the token exchange (AD-54, AD-55).
    pub federation: registry_auth::federation::Federation<SqlStore>,
    /// `/oauth/token` requests per source IP (`auth.federation.exchange_rate`).
    pub exchange_limit: crate::http::ExchangeLimit,
    /// The download log writer (AD-53).
    pub downloads: registry_auth::download_log::DownloadLog,
    /// The Sigstore trust root uploaded attestations are verified against
    /// (story 7.2; `[attestations] trusted_root`, else public good).
    pub trust_root: Arc<openseat_sigstore::TrustRoot>,
    /// Attestation verifications that may run at once, off the async
    /// runtime (story 7.2 code review F15): one per core.
    pub attest_permits: Arc<tokio::sync::Semaphore>,
    /// Bulk advisory requests answered at once (story 8.3 code review
    /// F163; `limits.max_concurrent_audits`).
    pub audit_permits: Arc<tokio::sync::Semaphore>,
    /// `download_log.trust_forwarded`, parsed.
    pub trusted_proxies: Vec<crate::config::Cidr>,
    /// The embedded OSV adapters running in this process (an operator's
    /// or a test's handle to refresh their data now).
    #[cfg(feature = "embedded-osv")]
    pub embedded_osv: std::sync::Mutex<Vec<registry_adapter_osv::OsvAdapter>>,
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
    /// The looks at the fleet floor, which end after all the rest.
    looks: (watch::Sender<bool>, JoinHandle<()>),
}

impl Running {
    /// Stops serving and the background work, and waits for them.
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        for t in self.tasks {
            let _ = t.await;
        }
        // A download may take hours to end, and is served until then.
        let _ = self.looks.0.send(true);
        let _ = self.looks.1.await;
        // Serves nothing any more: the others need not wait for this node.
        // Without it they do, for as long as an unseen node counts.
        if let Err(e) = registry_store::FleetRepo::leave(&self.state.store).await {
            tracing::warn!(error = %e, "this node's record stays until it is no longer counted");
        }
        self.state.store.close().await;
    }

    /// Runs until ctrl-c or SIGTERM, then shuts down. A node the fleet has
    /// left behind (E06 story 6.7) ends by itself, with the error its start
    /// would be refused with.
    pub async fn wait_for_signal(self) -> Result<(), Error> {
        let fleet = self.state.fleet.clone();
        let ended = tokio::select! {
            () = signalled() => Ok(()),
            e = fleet.ended() => Err(e),
        };
        self.shutdown().await;
        ended
    }
}

/// Ctrl-c or SIGTERM.
async fn signalled() {
    {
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

/// The adapter registrations of `config` (scanner-adapter.yaml
/// `registration`; AD-59).
pub fn scanner_regs(config: &Config) -> Vec<ScannerReg> {
    config
        .scanners
        .iter()
        .map(|(name, s)| ScannerReg {
            name: name.clone(),
            required: s.required,
            media_types: s.media_types.clone(),
            version: s.version.clone().unwrap_or_else(|| "1".to_owned()),
            timeout_ms: i64::try_from(s.timeout.0.as_millis()).unwrap_or(60_000),
            egress: match s.egress {
                crate::config::Egress::None => Egress::None,
                crate::config::Egress::Metadata => Egress::Metadata,
                crate::config::Egress::Content => Egress::Content,
            },
            egress_hosts: s.egress_hosts.clone(),
            pool: s.pool.clone(),
            rescan: s.rescan,
        })
        .collect()
}

/// A registration as the audit keeps it (`scanner_registrations` and the
/// `scanner.*` events): the effective table, with every URL in its
/// adapter `settings` stripped of user info, query and fragment, which
/// may hold credentials or signatures (review F8). A change of the rest
/// of a URL is still recorded.
pub fn audit_registration(s: &crate::config::ScannerCfg) -> serde_json::Value {
    fn redact_url(text: &str) -> Option<String> {
        let (scheme, rest) = text.split_once("://")?;
        let cut = rest.find(['?', '#']).unwrap_or(rest.len());
        let (main, tail) = rest.split_at(cut);
        let (authority, path) = match main.find('/') {
            Some(i) => main.split_at(i),
            None => (main, ""),
        };
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        if host.len() == authority.len() && tail.is_empty() {
            return None;
        }
        let user = if host.len() == authority.len() {
            ""
        } else {
            "redacted@"
        };
        let tail = if tail.is_empty() { "" } else { "?redacted" };
        Some(format!("{scheme}://{user}{host}{path}{tail}"))
    }
    fn walk(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::String(t) => {
                if let Some(r) = redact_url(t) {
                    *t = r;
                }
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(walk),
            serde_json::Value::Object(o) => o.values_mut().for_each(walk),
            _ => {}
        }
    }
    let mut v = serde_json::to_value(s).unwrap_or_default();
    if let Some(settings) = v.get_mut("settings") {
        walk(settings);
    }
    v
}

/// Records, once, a change of the adapter registrations since the last
/// start (story 3.1 crit 1; AD-59): `scanner.registered`, `.updated` and
/// `.removed` with principal system, in the transaction that saves them.
/// Replicas starting together write each change once (compare-and-set).
async fn record_scanner_registrations(
    store: &SqlStore,
    config: &Config,
    now: registry_types::Millis,
) -> Result<(), Error> {
    use registry_store::{NewEvent, Outbox, ScannerRepo, StoreError};
    use registry_types::Principal;
    use registry_types::event::{self as ev, subject};
    use std::collections::BTreeMap;
    let as_json = |s: &crate::config::ScannerCfg| audit_registration(s);
    let next: BTreeMap<String, String> = config
        .scanners
        .iter()
        .map(|(n, s)| (n.clone(), as_json(s).to_string()))
        .collect();
    let parse = |t: &str| serde_json::from_str::<serde_json::Value>(t).unwrap_or_default();
    for _ in 0..5 {
        let saved = store.scanner_registrations().await?;
        if saved == next {
            return Ok(());
        }
        let p = Principal::system();
        let mut ob = Outbox::new();
        for (name, reg) in &next {
            let payload = match saved.get(name) {
                None => Some((
                    ev::SCANNER_REGISTERED,
                    serde_json::json!({ "name": name, "registration": parse(reg) }),
                )),
                Some(old) if old != reg => Some((
                    ev::SCANNER_UPDATED,
                    serde_json::json!({ "name": name, "before": parse(old), "after": parse(reg) }),
                )),
                Some(_) => None,
            };
            if let Some((t, payload)) = payload {
                ob.event(NewEvent::new(t, &p, subject::SCANNER, name, payload));
            }
        }
        for name in saved.keys().filter(|n| !next.contains_key(*n)) {
            ob.event(NewEvent::new(
                ev::SCANNER_REMOVED,
                &p,
                subject::SCANNER,
                name,
                serde_json::json!({ "name": name }),
            ));
        }
        match store
            .replace_scanner_registrations(&saved, &next, ob, now)
            .await
        {
            Ok(()) => return Ok(()),
            Err(StoreError::Conflict) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(StoreError::Conflict.into())
}

/// Quarantines, at start, every decision still waiting for a scan that no
/// required adapter in this config covers: with the scanner gone it would
/// otherwise wait forever (fail closed, OQ-28, INV-6).
/// Refuses to start while a stored policy set requires an adapter this
/// configuration does not register: it would silently stop gating (AD-63
/// "minus nothing", INV-6; story 3.2 review F7). A set that does not
/// parse is left to fail_mode (review F12).
async fn policies_name_registered_adapters(
    store: &SqlStore,
    lifecycle: &Lifecycle<SqlStore>,
) -> Result<(), Error> {
    use registry_store::{OrgRepo, PolicyRepo};
    let mut after: Option<String> = None;
    loop {
        let orgs = store.list_orgs(after.as_deref(), 200).await?;
        let Some(last) = orgs.last() else {
            return Ok(());
        };
        after = Some(last.name.clone());
        for o in &orgs {
            for set in store.policy_sets_of_org(o.id).await? {
                let Ok(stated) = registry_lifecycle::policy::Stated::parse(&set.source) else {
                    continue;
                };
                for a in stated.required_adapters() {
                    if lifecycle.scanner(&a).is_none() {
                        let scope = match set.repo_id {
                            Some(r) => format!("repository {r} of organisation {}", o.name),
                            None => format!("organisation {}", o.name),
                        };
                        return Err(Error::new(
                            RegistryCode::ConfigInvalid,
                            format!(
                                "the policy of {scope} requires adapter `{a}`, which is not registered"
                            ),
                        )
                        .with_detail(serde_json::json!({
                            "key": format!("scanners.{a}"),
                            "problem": format!("required by the policy of {scope}"),
                        })));
                    }
                }
            }
        }
    }
}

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

/// The first start of a story 3.2 binary moves decisions made under a
/// built-in revision to their repository's effective policy (AD-65
/// rollout): one `policy.reevaluate` job per such repository, run by the
/// scheduler. Idempotent: later starts find none.
async fn reevaluate_builtin(store: &SqlStore, now: i64) -> Result<(), Error> {
    use registry_store::{LifecycleRepo, PolicyRepo};
    let repos = store.repos_with_builtin_decisions().await?;
    if repos.is_empty() {
        return Ok(());
    }
    let mut ob = registry_store::Outbox::new();
    for r in &repos {
        ob.job(registry_store::kinds::reevaluate_repo_job(*r));
    }
    store.write_outbox(ob, now).await?;
    tracing::info!(
        repositories = repos.len(),
        "decisions under a built-in policy revision are re-evaluated under the declarative policies"
    );
    Ok(())
}

fn key_error(path: &std::path::Path, e: impl std::fmt::Display) -> Error {
    Error::new(
        RegistryCode::ConfigInvalid,
        format!("blob URL key {}: {e}", path.display()),
    )
    .with_detail(serde_json::json!({ "key": "blob_urls.keys", "problem": e.to_string() }))
}

/// The blob URL signer (signed-blob-url.md § Keys): the configured key
/// files, or with none a key generated once at
/// `{data}/keys/blob-url-k1.key` (0600, 32 random bytes as hex).
pub fn blob_url_signer(config: &Config) -> Result<Signer, Error> {
    let mut keys = Vec::new();
    if config.blob_urls.keys.is_empty() {
        let dir = config.data.dir.join("keys");
        let path = dir.join("blob-url-k1.key");
        if !path.exists() {
            std::fs::create_dir_all(&dir).map_err(|e| key_error(&dir, e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            }
            let mut raw = [0u8; 32];
            getrandom::fill(&mut raw).map_err(|e| key_error(&path, e))?;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            use std::io::Write;
            let mut f = opts.open(&path).map_err(|e| key_error(&path, e))?;
            writeln!(f, "{}", hex::encode(raw)).map_err(|e| key_error(&path, e))?;
            tracing::info!(path = %path.display(), "generated the blob URL signing key");
        }
        let text = std::fs::read_to_string(&path).map_err(|e| key_error(&path, e))?;
        keys.push(
            SigningKey::from_file_text("k1", &text).map_err(|e| key_error(&path, e.message))?,
        );
    } else {
        for k in &config.blob_urls.keys {
            let text = std::fs::read_to_string(&k.file).map_err(|e| key_error(&k.file, e))?;
            keys.push(
                SigningKey::from_file_text(&k.kid, &text)
                    .map_err(|e| key_error(&k.file, e.message))?,
            );
        }
    }
    Signer::new(keys)
}

/// The console sign-in service of `[auth.oidc]` (its client secret read
/// from its file now).
fn oidc_signin(
    o: &crate::config::OidcCfg,
    link_by_username: bool,
    store: &SqlStore,
    public_url: &str,
) -> Result<registry_auth::signin::SignIn<SqlStore>, Error> {
    let secret = std::fs::read_to_string(&o.client_secret_file)
        .map(|s| s.trim().to_owned())
        .map_err(|e| {
            Error::new(
                RegistryCode::ConfigInvalid,
                format!(
                    "cannot read auth.oidc.client_secret_file {}: {e}",
                    o.client_secret_file.display()
                ),
            )
            .with_detail(serde_json::json!({ "key": "auth.oidc.client_secret_file", "problem": e.to_string() }))
        })?;
    if secret.is_empty() {
        return Err(Error::new(
            RegistryCode::ConfigInvalid,
            format!(
                "auth.oidc.client_secret_file {} is empty",
                o.client_secret_file.display()
            ),
        )
        .with_detail(serde_json::json!({ "key": "auth.oidc.client_secret_file", "problem": "the file is empty" })));
    }
    let ms = |d: crate::config::Dur| i64::try_from(d.0.as_millis()).unwrap_or(i64::MAX);
    let roles = o
        .roles
        .iter()
        .filter_map(|r| {
            Some(registry_auth::signin::GroupRole {
                group: r.group.clone(),
                role: registry_auth::Role::parse(&r.role)?,
                resource: registry_auth::Resource::parse(&r.resource)?,
            })
        })
        .collect();
    Ok(registry_auth::signin::SignIn::new(
        store.clone(),
        registry_auth::signin::OidcSettings {
            issuer: o.issuer.clone(),
            client_id: o.client_id.clone(),
            client_secret: secret,
            redirect_uri: format!("{}/oauth/callback", public_url.trim_end_matches('/')),
            scopes: o.scopes.clone(),
            login_claim: o.login_claim.clone(),
            link_by_username,
            group_claim: o.group_claim.clone(),
            create_users: o.create_users,
            session_ttl: ms(o.session_ttl),
            login_ttl: ms(o.login_ttl),
            roles,
            algorithms: vec!["RS256".to_owned(), "ES256".to_owned()],
        },
        Arc::new(openseat_oidc::UreqFetch::default()),
        Metrics::global(),
    ))
}

/// The federation service of `[auth.federation]` (story 2.3).
fn federation(
    config: &Config,
    store: &SqlStore,
) -> registry_auth::federation::Federation<SqlStore> {
    let f = &config.auth.federation;
    let ms = |d: crate::config::Dur| i64::try_from(d.0.as_millis()).unwrap_or(i64::MAX);
    registry_auth::federation::Federation::new(
        store.clone(),
        registry_auth::federation::FederationSettings {
            ci_max_ttl: ms(f.ci_max_ttl),
            hub_max_ttl: ms(f.hub_max_ttl),
            jwks_min_refresh: f.jwks_min_refresh.0,
            algorithms: f.algorithms.clone(),
            issuers: f
                .issuers
                .iter()
                .map(|t| registry_auth::federation::TrustedIssuer {
                    issuer: t.issuer.clone(),
                    subject_claims: t.subject_claims.clone(),
                })
                .collect(),
        },
        Arc::new(openseat_oidc::UreqFetch::new(f.fetch_timeout.0)),
        Metrics::global(),
    )
}

/// Where renders keep temporary files: in the data directory, the one place
/// every installation has (the OCI image has no `/tmp`). One that cannot be
/// written is said here, not by the first render that needs it. A full disk
/// is a warning: what is rendered already is served without such a file.
fn scratch_dir(data: &std::path::Path) -> Result<PathBuf, Error> {
    let dir = data.join("tmp");
    let tried = registry_repo::texts::scratch_file(&dir)
        .and_then(|mut file| std::io::Write::write_all(&mut file, b"x"));
    writable(&dir, tried)?;
    Ok(dir)
}

fn writable(dir: &std::path::Path, tried: std::io::Result<()>) -> Result<(), Error> {
    use std::io::ErrorKind::{QuotaExceeded, StorageFull};
    let Err(e) = tried else { return Ok(()) };
    if matches!(e.kind(), StorageFull | QuotaExceeded) {
        tracing::warn!(dir = %dir.display(), error = %e, "no space for temporary files: renders that need one fail until there is");
        return Ok(());
    }
    Err(Error::new(
        RegistryCode::ConfigInvalid,
        format!("cannot write temporary files in {}: {e}", dir.display()),
    )
    .with_detail(serde_json::json!({ "key": "data.dir", "problem": e.to_string() })))
}

/// Starts the registry with `config` (already checked).
pub async fn start(config: Config) -> Result<Running, Error> {
    start_with_types(config, type_registry()).await
}

/// Starts the registry with these repository types instead of the
/// binary's own (tests prove per-type behaviour with test-fixture types).
pub async fn start_with_types(config: Config, types: TypeRegistry) -> Result<Running, Error> {
    start_with_clock(config, types, Arc::new(SystemClock)).await
}

/// As [`start_with_types`], with `clock` as the source of "now" (tests
/// move time across midnight with it).
pub async fn start_with_clock(
    config: Config,
    types: TypeRegistry,
    clock: SharedClock,
) -> Result<Running, Error> {
    start_with_apis(config, types, clock, registry_ext::Apis::HOST).await
}

/// As [`start_with_clock`], running the Host API range `apis` for its
/// Starlark types: [`registry_ext::Apis::HOST`] in a release; tests run
/// the test-only N/N−1 pair to serve an api-N and an api-N−1 type at once.
pub async fn start_with_apis(
    config: Config,
    types: TypeRegistry,
    clock: SharedClock,
    apis: registry_ext::Apis,
) -> Result<Running, Error> {
    check_config(&config)?;
    let extensions = Arc::new(crate::extensions::Extensions::new(&config, &types, apis));
    extensions.load_config(&config, &types)?;
    registry_blob::install_crypto_provider();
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
    let scratch = scratch_dir(&config.data.dir)?;
    let instance = instance_name(&config);
    let roles: Vec<&str> = config.server.roles.iter().map(|r| r.as_str()).collect();
    let opening = registry_store::Opening {
        instance: instance.clone(),
        roles: roles.join(","),
        auto_finalize: config.fleet.finalize == crate::config::Finalize::Auto,
        ..Default::default()
    };
    let opened = std::time::Instant::now();
    let store = SqlStore::open_as(&store_target(&config)?, &opening, clock.now()).await?;
    let fleet =
        crate::fleet::FleetGuard::new(store.clone(), clock.clone(), Metrics::global(), opened);
    let blobs = match (config.blobs.backend, config.s3_options()) {
        (BlobBackend::S3, Some(o)) => BlobStore::s3(&o)?,
        _ => BlobStore::local(&config.blob_dir())?,
    };
    let token_file = bootstrap::ensure(
        &store,
        &config.data.dir,
        config.bootstrap.admin_token_file.as_deref(),
        clock.now(),
    )
    .await?;

    let signer = blob_url_signer(&config)?;
    let scanners = scanner_regs(&config);
    record_scanner_registrations(&store, &config, clock.now()).await?;
    let metrics = Metrics::global();
    let auth = registry_auth::Authn::new(store.clone(), metrics.clone());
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
    // Held first fetches on this replica wake on every decision move here;
    // other replicas' moves reach them by polling (AD-38).
    let wake = Arc::new(Notify::new());
    let woken = wake.clone();
    // Policy globs are normalised as each repository type normalises
    // package names (story 3.2 review F10).
    let names = types.clone();
    let released = metrics.clone();
    // One extension pool for the process: scripted types and policy
    // decide() scripts share its threads (E04 story 4.4).
    let ext_pool = registry_repo::ext_pool::ExtPool::new(config.extensions.threads());
    // E06 story 6.1: a hosted R source's publication plans its builds in
    // the same transaction.
    let build_cfg = config.build.parsed()?;
    let plan_cfg = Arc::new(build_cfg.clone());
    let demand_cfg = plan_cfg.clone();
    let demand_clock = clock.clone();
    let lifecycle = Lifecycle::new(store.clone(), blobs.clone(), scanners, clock.clone())
        .rescan_cfg(registry_lifecycle::RescanCfg {
            max_rate: i64::from(config.rescan.max_rate),
            page_size: i64::from(config.rescan.page_size),
        })
        .on_released_clean(Arc::new(move |n| released.released_clean(n)))
        .decide_runner(Arc::new(crate::extensions::PolicyRunner::new(
            extensions.pool().clone(),
            ext_pool.clone(),
        )))
        .on_enqueue(Arc::new(move || notify_jobs.notify_enqueued()))
        .on_change(Arc::new(move || woken.notify_waiters()))
        .name_normaliser(Arc::new(move |ty, n| {
            names.get(ty).and_then(|t| t.normalise_name(n).ok())
        }))
        .publish_jobs(Arc::new(move |repo, d| {
            registry_build::plan_on_publish(&plan_cfg, repo, d)
        }));

    policies_name_registered_adapters(&store, &lifecycle).await?;
    fail_closed_uncovered(&store, &lifecycle).await?;
    reevaluate_builtin(&store, clock.now()).await?;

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
    registry_repo::weight::allow(config.limits.max_parsed_doc.0);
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
        &scratch,
    )
    .with_max_package_doc(config.limits.max_package_doc.0)
    .with_store_connections(match config.store.backend {
        StoreBackend::Sqlite => config.store.sqlite_readers,
        StoreBackend::Postgres => config.store.max_connections,
    })
    .with_proxy(
        ProxyConfig {
            max_held: usize::try_from(config.first_fetch.max_held).unwrap_or(usize::MAX),
            retry_after: config.first_fetch.retry_after.0,
            prescan_versions: usize::try_from(config.first_fetch.prescan_versions)
                .unwrap_or(usize::MAX),
            follow_interval: config.events.follow_interval.0,
            min_metadata_refresh: config.proxy.min_metadata_refresh.0,
            min_sync: config.proxy.min_sync.0,
            max_index: config.proxy.max_index.0,
            index_timeout: config.proxy.index_timeout.0,
            max_files: usize::try_from(config.limits.max_upstream_files).unwrap_or(usize::MAX),
            type_timings: [
                (
                    "cran".to_owned(),
                    registry_repo::proxy::TypeTimings {
                        metadata_refresh: config.cran.proxy.metadata_refresh.0,
                        sync: config.cran.proxy.sync.0,
                        top_list: config.cran.proxy.top_list.clone(),
                    },
                ),
                // Story 5.2: Bioconductor proxies keep CRAN's timings (one
                // `[cran.proxy]` section for R); there is no top list.
                (
                    "bioconductor".to_owned(),
                    registry_repo::proxy::TypeTimings {
                        metadata_refresh: config.cran.proxy.metadata_refresh.0,
                        sync: config.cran.proxy.sync.0,
                        top_list: None,
                    },
                ),
                (
                    "pypi".to_owned(),
                    registry_repo::proxy::TypeTimings {
                        metadata_refresh: config.pypi.proxy.metadata_refresh.0,
                        sync: config.pypi.proxy.sync.0,
                        top_list: None,
                    },
                ),
                (
                    "julia".to_owned(),
                    registry_repo::proxy::TypeTimings {
                        metadata_refresh: config.julia.proxy.metadata_refresh.0,
                        sync: config.julia.proxy.sync.0,
                        top_list: None,
                    },
                ),
            ]
            .into_iter()
            .collect(),
            ..ProxyConfig::default()
        },
        wake,
        {
            let jobs = jobs.clone();
            Arc::new(move || jobs.notify_enqueued())
        },
    )
    .with_signer(signer)
    .with_ext_pool(ext_pool)
    // Story 7.2 (preview): provenance listed and served only when on.
    .with_provenance(config.attestations.enabled)
    // E06 story 6.2: a binary demand record queues its on-demand build
    // request in the same transaction.
    .with_demand_jobs(Arc::new(move |repo, package, version, wanted| {
        let day = registry_types::time::utc_date(demand_clock.now());
        registry_build::demand_job_for(&demand_cfg, repo, package, version, wanted, &day)
            .into_iter()
            .collect()
    }));
    extensions.start(&repos, &store, &clock).await?;
    let builds =
        registry_build::Builds::new(store.clone(), repos.clone(), build_cfg, clock.clone());
    let lease = Arc::new(crate::lease::LeaseBackend {
        builds: builds.clone(),
        store: store.clone(),
        jobs: jobs.clone(),
        lifecycle: repos.lifecycle().clone(),
        repos: repos.clone(),
        clock: clock.clone(),
        url_margin: config.blob_urls.margin.0,
        scratch,
        blobs: blobs.clone(),
        metrics: Metrics::global(),
        leased_at: std::sync::Mutex::default(),
        #[cfg(feature = "test-fixtures")]
        test_blob_delay_ms: std::sync::atomic::AtomicU64::new(0),
        #[cfg(feature = "test-fixtures")]
        test_expired_urls: std::sync::atomic::AtomicU64::new(0),
    });
    let (stop, stop_rx) = watch::channel(false);
    // The download-log writer stops after the HTTP server has drained:
    // requests still served during a graceful shutdown get their rows.
    let (log_stop, log_stop_rx) = watch::channel(false);
    let mut tasks = Vec::new();
    let signin = match &config.auth.oidc {
        None => None,
        Some(o) => Some(oidc_signin(
            o,
            config.signin.link_by_username,
            &store,
            &public_url,
        )?),
    };
    let federation = federation(&config, &store);
    let (downloads, writers) = registry_auth::download_log::DownloadLog::start(
        store.clone(),
        registry_auth::download_log::WriterConfig {
            window: config.download_log.commit_window.0,
            max_batch: usize::try_from(config.download_log.max_batch).unwrap_or(512),
            flush_every: Duration::from_secs(1),
        },
        Metrics::global(),
        log_stop_rx,
    );
    let trusted_proxies = config
        .download_log
        .trust_forwarded
        .iter()
        .filter_map(|c| crate::config::Cidr::parse(c))
        .collect();
    let trust_root = Arc::new(config.attestations.load()?);
    let attest_permits = Arc::new(tokio::sync::Semaphore::new(
        std::thread::available_parallelism().map_or(2, std::num::NonZero::get),
    ));
    let audit_permits = Arc::new(tokio::sync::Semaphore::new(
        usize::try_from(config.limits.max_concurrent_audits).unwrap_or(usize::MAX),
    ));
    let state = Arc::new(AppState {
        trust_root,
        attest_permits,
        audit_permits,
        config: config.clone(),
        store: store.clone(),
        blobs,
        repos,
        jobs: jobs.clone(),
        clock: clock.clone(),
        instance,
        fleet: fleet.clone(),
        public_url,
        scheduler_active: AtomicBool::new(false),
        scheduler_fencing: AtomicI64::new(0),
        scheduler_ticks: AtomicU64::new(0),
        link_backfill: Default::default(),
        build_sweeps: AtomicU64::new(0),
        judged_derived: std::sync::Mutex::default(),
        staged_binaries: std::sync::Mutex::default(),
        #[cfg(feature = "test-fixtures")]
        test_build_sweep_delay_ms: AtomicU64::new(0),
        #[cfg(feature = "test-fixtures")]
        test_scheduler: scheduler::TestDelays::default(),
        auth,
        signin,
        federation,
        exchange_limit: crate::http::ExchangeLimit::new(config.auth.federation.exchange_rate),
        downloads,
        trusted_proxies,
        token_file: token_file.clone(),
        lease,
        builds,
        extensions,
        #[cfg(feature = "embedded-osv")]
        embedded_osv: std::sync::Mutex::default(),
    });

    // Without the serve role the listener answers the health probes only.
    let router = if state.has_role(Role::Serve) {
        http::router(state.clone())
    } else {
        http::probes_router(state.clone())
    };
    let mut http_stop = stop_rx.clone();
    tasks.push(tokio::spawn(async move {
        let served = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = http_stop.wait_for(|s| *s).await;
        })
        .await;
        if let Err(e) = served {
            tracing::error!(error = %e, "the HTTP server stopped");
        }
        let _ = log_stop.send(true);
        for w in writers {
            let _ = w.await;
        }
    }));

    let (looks_stop, looks_rx) = watch::channel(false);
    let looks = (looks_stop, tokio::spawn(fleet.run(looks_rx)));

    // Types the admin API loaded on another process reach this one by
    // following their events.
    {
        let s = state.clone();
        let mut rx = stop_rx.clone();
        let every = config
            .events
            .follow_interval
            .0
            .max(std::time::Duration::from_millis(250));
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.wait_for(|s| *s) => return,
                    () = tokio::time::sleep(every) => {}
                }
                if let Err(e) = s.extensions.follow(&s.repos, &s.store).await {
                    tracing::warn!(code = %e.code, error = %e.message, "following repository type loads failed");
                }
            }
        }));
    }

    // Story 7.2 (decision D5): the trust root's age, once a minute; the
    // ops guide alerts on it (packaging/README.md).
    {
        let s = state.clone();
        let mut rx = stop_rx.clone();
        let pinned_at = config.attestations.pinned_at();
        tasks.push(tokio::spawn(async move {
            loop {
                let now = s.clock.now() / 1000;
                let age = u64::try_from(now.saturating_sub(pinned_at)).unwrap_or_default();
                s.lease
                    .metrics
                    .attestations_root_age(std::time::Duration::from_secs(age));
                tokio::select! {
                    _ = rx.wait_for(|s| *s) => return,
                    () = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                }
            }
        }));
    }

    if state.has_role(Role::Scheduler) {
        let s = state.clone();
        let rx = stop_rx.clone();
        tasks.push(tokio::spawn(scheduler::run(s, rx)));
    }

    // The embedded OSV adapter (AD-23): the same lease contract, in
    // process; it reads job metadata and hashes bytes, never runs them.
    #[cfg(feature = "embedded-osv")]
    for (name, s) in &config.scanners {
        if s.embedded && name == "osv" {
            let client = Arc::new(registry_worker_kit::InProcessLeaseClient::new(
                state.lease.clone(),
            ));
            let settings = osv_settings(&config, name)?;
            let adapter = registry_adapter_osv::OsvAdapter::new(
                client,
                name,
                &format!("{}/adapter-{name}", state.instance),
                settings,
            )
            .map_err(|e| {
                let key = format!("scanners.{name}.settings.db_dir");
                Error::new(RegistryCode::ConfigInvalid, format!("`{key}`: {e}"))
                    .with_detail(serde_json::json!({ "key": key, "problem": e }))
            })?;
            // Its data age and readiness as gauges (review F1, F14).
            let metrics = state.lease.metrics.clone();
            // One replica's embedded adapter announces and leases: the
            // holder of the store lease `adapter:<name>` (story 3.3 review
            // F4). The others keep their data fresh and stand by, so no
            // two answer from data at different epochs.
            let held = Arc::new(std::sync::atomic::AtomicBool::new(false));
            // Tried once before the adapter starts, so a lone replica
            // announces at once.
            try_adapter_lease(&state, name, &held).await;
            tasks.push(tokio::spawn(hold_adapter_lease(
                state.clone(),
                name.clone(),
                held.clone(),
                stop_rx.clone(),
            )));
            let adapter = adapter
                .with_observer(Arc::new(move |name, st| {
                    metrics.scan_data(name, st.age, st.state.as_str());
                }))
                .with_gate(Arc::new(move || {
                    held.load(std::sync::atomic::Ordering::SeqCst)
                }));
            if let Ok(mut held) = state.embedded_osv.lock() {
                held.push(adapter.clone());
            }
            tasks.push(tokio::spawn(adapter.run(stop_rx.clone())));
        }
    }

    #[cfg(feature = "test-fixtures")]
    for (name, s) in &config.scanners {
        if s.embedded && name == "stub" {
            let client = Arc::new(registry_worker_kit::InProcessLeaseClient::new(
                state.lease.clone(),
            ));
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
        looks,
    })
}

/// The store lease an embedded adapter holds while it answers for every
/// replica (story 3.3 review F4).
pub fn adapter_lease(name: &str) -> String {
    format!("adapter:{name}")
}

/// One attempt to acquire or renew `adapter:<name>`; sets `held`.
#[cfg(feature = "embedded-osv")]
async fn try_adapter_lease(state: &AppState, name: &str, held: &std::sync::atomic::AtomicBool) {
    use registry_store::LeaseRepo;
    use std::sync::atomic::Ordering;
    let ttl = i64::try_from(state.config.scheduler.lease_ttl.0.as_millis()).unwrap_or(i64::MAX);
    let got = state
        .store
        .acquire_lease(
            &adapter_lease(name),
            &format!("{}/adapter-{name}", state.instance),
            ttl,
            state.clock.now(),
        )
        .await;
    let now_held = matches!(got, Ok(Some(_)));
    if now_held != held.swap(now_held, Ordering::SeqCst) {
        tracing::info!(adapter = %name, held = now_held, "embedded adapter lease");
    }
}

/// Acquires and renews `adapter:<name>` on the scheduler's timings,
/// setting `held` while this process holds it; released at stop.
#[cfg(feature = "embedded-osv")]
async fn hold_adapter_lease(
    state: Arc<AppState>,
    name: String,
    held: Arc<std::sync::atomic::AtomicBool>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    use registry_store::LeaseRepo;
    use std::sync::atomic::Ordering;
    let mut renew = tokio::time::interval(state.config.scheduler.renew_every.0);
    loop {
        tokio::select! {
            _ = stop.wait_for(|s| *s) => break,
            _ = renew.tick() => {}
        }
        try_adapter_lease(&state, &name, &held).await;
    }
    let lease = adapter_lease(&name);
    let holder = format!("{}/adapter-{name}", state.instance);
    held.store(false, Ordering::SeqCst);
    let _ = state
        .store
        .release_lease(&lease, &holder, state.clock.now())
        .await;
}

#[cfg(test)]
mod scratch_tests {
    use super::*;

    /// A start on a full disk serves what is rendered; any other reason
    /// why nothing can be written refuses it.
    #[test]
    fn a_full_disk_alone_does_not_refuse_the_start() {
        let dir = std::path::Path::new("/data/tmp");
        // As the system reports them: ENOSPC, EDQUOT, EACCES, EROFS.
        for (code, starts) in [(28, true), (122, true), (13, false), (30, false)] {
            let tried = Err(std::io::Error::from_raw_os_error(code));
            let done = writable(dir, tried);
            assert_eq!(done.is_ok(), starts, "{code}: {done:?}");
        }
    }
}

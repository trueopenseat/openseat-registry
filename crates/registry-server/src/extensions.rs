//! Starlark repository types loaded without a release (E04 R4, story 4.2):
//! from `[extensions.repo_types]` at start, or through the admin API at
//! any time. Every load that changes a type's script is an audited
//! `repo_type.loaded` event (principal, time, `sha256:` digest, the digest
//! it replaced) written with one `index.render` job per repository of the
//! type, so their docs are rendered again by the new script; stored
//! artifacts keep the digest that validated them.
//!
//! A script loaded through the API is kept as a blob addressed by its
//! digest and replayed from the events at start; other processes pick it
//! up by following the events. Scripts are operator-installed only (PRD
//! OQ-45): config is the operator's, the API takes an installation admin.
//!
//! `[extensions.repo_types]` must be identical on every process of one
//! installation (the same names, the same scripts): a config-managed type
//! is owned per process, and each process records its own config script
//! at start. A process that follows a load of a config-managed type with
//! another digest than the one it holds, or a config load of a type it
//! does not configure, logs a warning and keeps what it has; which process
//! alone records config loads is left to the HA work (deferred-work).

use crate::config::Config;
use registry_ext::policy::{Answer, PolicyFault, PolicyLimits, PolicyLoadError, PolicyScript};
use registry_ext::{Apis, ExtLimits, LoadError, Pool, StarlarkType};
use registry_lifecycle::policy::{
    BoxFuture, CheckError, DecideRunner, DecideScript, ScriptAnswer, ScriptFault,
};
use registry_repo::types::RepoType;
use registry_repo::{Repos, TypeRegistry};
use registry_store::{EventRepo, LifecycleRepo, NewEvent, Outbox, SqlStore, kinds};
use registry_types::event::{self as ev, subject};
use registry_types::time::SharedClock;
use registry_types::{Digest, Error, Principal, RegistryCode};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

/// The longest script the admin API takes.
pub const MAX_SCRIPT: usize = 1 << 20;

/// Where a type's script came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Config,
    Api,
    /// A script compiled into the binary (story 10.1: the agent types),
    /// loaded at start before `[extensions.repo_types]`.
    Bundled,
}

impl Source {
    fn as_str(self) -> &'static str {
        match self {
            Source::Config => "config",
            Source::Api => "api",
            Source::Bundled => "bundled",
        }
    }
}

/// The process's extension state.
pub struct Extensions {
    pool: Pool,
    /// The Host API range this registry runs (`Apis::HOST` in a release;
    /// tests run the test-only N/N−1 pair).
    apis: Apis,
    /// Types `[extensions.repo_types]` declares: the API leaves them be.
    config_types: BTreeSet<String>,
    /// Bundled types this process serves its own script of (story
    /// 10.1): neither the configuration nor, so far, the API replaced
    /// them. Config and the API may replace a bundled type, so a format
    /// changes without a release.
    bundled: std::sync::Mutex<BTreeSet<String>>,
    /// This release's bundled types, to serve again when a record says so
    /// (code review 10.1 F260).
    bundled_types: std::sync::Mutex<BTreeMap<String, Arc<dyn RepoType>>>,
    /// Bundled types serving in place of an admin-API script that could
    /// not be loaded, with that script's digest: recorded as bundled loads
    /// (F260), so the audit trail names the script that runs.
    fallbacks: std::sync::Mutex<Vec<(String, String)>>,
    /// The clock `start` ran with, for the records `follow` writes.
    clock: std::sync::OnceLock<SharedClock>,
    /// Types compiled into the binary.
    native: BTreeSet<String>,
    /// The last `repo_type.loaded` event applied here.
    seen: AtomicI64,
    /// Admin-API loads run one at a time here, so the event order and
    /// the order the types are replaced in agree.
    loading: tokio::sync::Mutex<()>,
    /// Failed attempts to apply a recorded load, by digest: a load that
    /// keeps failing for a passing reason is given up after
    /// [`MAX_APPLY_ATTEMPTS`] polls instead of being retried forever.
    attempts: std::sync::Mutex<HashMap<String, u32>>,
    /// Config-managed types another process recorded differently, by
    /// name: the digest it recorded (warned once per digest).
    mismatched: std::sync::Mutex<BTreeMap<String, String>>,
}

/// Polls a recorded load is retried for before it is given up (logged).
pub const MAX_APPLY_ATTEMPTS: u32 = 20;

fn config_error(key: &str, problem: String) -> Error {
    Error::new(RegistryCode::ConfigInvalid, format!("`{key}`: {problem}"))
        .with_detail(json!({ "key": key, "problem": problem }))
}

/// Loads `text` as the type `name`: the script must declare that name, and
/// a type compiled into the binary cannot be replaced.
#[allow(clippy::too_many_arguments)]
fn load_named(
    pool: &Pool,
    native: &BTreeSet<String>,
    types: &TypeRegistry,
    name: &str,
    file_name: &str,
    text: &str,
    limits: ExtLimits,
    apis: Apis,
) -> Result<StarlarkType, LoadError> {
    if native.contains(name) {
        return Err(format!("`{name}` is already a type of this binary").into());
    }
    let t = StarlarkType::try_load_at(pool, file_name, text, limits, apis)?;
    if t.manifest().name != name {
        return Err(format!(
            "the script declares type `{}`, not `{name}`",
            t.manifest().name
        )
        .into());
    }
    check_family(types, name, t.family())?;
    Ok(t)
}

/// The wall clock of a bundled script's load, and how long a start goes on
/// asking for a place to load it in: only against a start that would hang
/// for ever. The two add up, per script: a last attempt begun just before
/// the 60 s are over may wait 5 s for its thread to start and then 60.1 s
/// for the load, about 125 s; the three scripts load one after another, so
/// a start takes at most about 375 s over them.
const BUNDLED_LOAD_WAIT: Duration = Duration::from_secs(60);

/// The limits of a bundled script: the shipped ones, but for the wall clock
/// of its load. That one bounds a script nobody has tried yet. This
/// release's own were loaded by its tests, and what they do is bounded by
/// the counted limits (steps, heap), which do not depend on the machine; a
/// load that takes long can only mean a machine that is slow to run it. The
/// operator can change neither, so it is no reason to refuse the start.
fn bundled_limits() -> ExtLimits {
    let mut l = ExtLimits::default();
    l.load.wall = BUNDLED_LOAD_WAIT;
    l
}

/// Loads a script compiled into this binary, waiting for a place in the
/// pool. Never for a script from the configuration or the admin API.
fn load_bundled(
    pool: &Pool,
    native: &BTreeSet<String>,
    types: &TypeRegistry,
    b: &registry_eco_agent::Bundled,
    apis: Apis,
) -> Result<StarlarkType, Error> {
    let give_up = Instant::now() + BUNDLED_LOAD_WAIT;
    loop {
        let limits = bundled_limits();
        let e = match load_named(
            pool,
            native,
            types,
            b.name,
            b.file_name,
            b.text,
            limits,
            apis,
        ) {
            Ok(t) => return Ok(t),
            Err(e) => e,
        };
        match e.fault {
            // Nothing ran: no thread was free, or the machine did not
            // create or start one.
            Some(RegistryCode::RequestBusy) if Instant::now() < give_up => {
                tracing::warn!(repo_type = %b.name, error = %e, "waiting to load a bundled Starlark repository type");
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => {
                let what = format!("bundled repository type {}", b.name);
                return Err(bundled_error(&what, e));
            }
        }
    }
}

/// Why a bundled script does not load. A limit that depends on the machine
/// keeps its own code: the configuration is not at fault.
fn bundled_error(what: &str, e: registry_ext::LoadError) -> Error {
    match e.fault {
        Some(code) => Error::new(code, format!("{what}: {}", e.message)),
        None => config_error(what, e.message),
    }
}

/// Why a script from the configuration does not load. Its wall clock is the
/// configuration's to set (`limits.load.wall`, up to the host cap) and
/// stays a configuration error; that no thread ran it is the machine's
/// fault.
fn configured_error(key: &str, e: registry_ext::LoadError) -> Error {
    match e.fault {
        Some(code @ RegistryCode::RequestBusy) => Error::new(code, format!("{key}: {}", e.message)),
        _ => config_error(key, e.message),
    }
}

/// Story 10.3: a format (a type declaring `family`) belongs to a family
/// this registry has, is named neither like a family nor like a built-in
/// format, and a type keeps the family it was loaded with (repositories
/// name it in `config.format`).
fn check_family(types: &TypeRegistry, name: &str, family: Option<&str>) -> Result<(), LoadError> {
    if let Some(f) = family {
        if !types.is_family(f) {
            return Err(format!("`family = \"{f}\"` names no family type of this registry").into());
        }
        if types.is_family(name) || types.is_builtin_format(name) {
            return Err(format!(
                "`{name}` is a family type or a built-in format: a format of the {f} family takes another name"
            )
            .into());
        }
    }
    // A bundled type keeps its family too, also when the configuration
    // replaces it (its bundled script is then never loaded; code review
    // 10.3 B3): the bundled types are no formats.
    if family.is_some() && registry_eco_agent::BUNDLED.iter().any(|b| b.name == name) {
        return Err(format!(
            "`{name}` is bundled with this release without a family: a script of that name declares none (a format takes another name)"
        )
        .into());
    }
    if let Some(held) = types.get(name)
        && held.family() != family
    {
        return Err(format!(
            "`{name}` is loaded with `family = {:?}`: a new script keeps the family (repositories name the format)",
            held.family()
        )
        .into());
    }
    Ok(())
}

/// A load's error for the extension pool: a fault keeps its code (busy,
/// a wall clock), so the caller can tell it from a bad script.
fn load_type_error(e: LoadError) -> registry_repo::types::TypeError {
    match (e.fault, e.api_unsupported) {
        (Some(code), _) => registry_repo::types::TypeError::fault(code, e.message),
        (None, Some(_)) => registry_repo::types::TypeError::new(
            RegistryCode::ExtApiUnsupported.as_str(),
            e.message,
        ),
        (None, None) => registry_repo::types::TypeError::new("ext.load", e.message),
    }
}

impl Extensions {
    /// The extension state for `types` (the binary's own, before any
    /// script) and `config`.
    /// `apis` is the Host API range it runs: [`Apis::HOST`] in a release.
    pub fn new(config: &Config, types: &TypeRegistry, apis: Apis) -> Self {
        Self {
            pool: Pool::new(config.extensions.threads()),
            apis,
            config_types: config.extensions.repo_types.keys().cloned().collect(),
            bundled: Default::default(),
            bundled_types: Default::default(),
            fallbacks: Default::default(),
            clock: Default::default(),
            native: types
                .all()
                .iter()
                .filter(|t| t.script_digest().is_none())
                .map(|t| t.manifest().name.clone())
                .collect(),
            seen: AtomicI64::new(0),
            loading: tokio::sync::Mutex::new(()),
            attempts: Default::default(),
            mismatched: Default::default(),
        }
    }

    /// The config-managed types whose recorded script differs from this
    /// process's configuration (name → the digest recorded elsewhere).
    /// Each was logged as a warning when it was seen.
    pub fn config_mismatches(&self) -> BTreeMap<String, String> {
        self.mismatched
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Warns, once per digest, that another process recorded `digest` for
    /// `name` against this process's configuration.
    fn mismatch(&self, name: &str, digest: &str, held: Option<&str>) {
        let mut m = self.mismatched.lock().unwrap_or_else(|p| p.into_inner());
        if m.get(name).map(String::as_str) == Some(digest) {
            return;
        }
        m.insert(name.to_owned(), digest.to_owned());
        if self.config_types.contains(name) {
            tracing::warn!(repo_type = %name, recorded_digest = %digest, held_digest = ?held, "another process recorded another script for a type this process's [extensions.repo_types] manages; the config must be identical on every process; keeping this process's script");
        } else {
            tracing::warn!(repo_type = %name, recorded_digest = %digest, "another process's [extensions.repo_types] manages a type this process does not configure; the config must be identical on every process; the type is not loaded here");
        }
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    fn bundled_set(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.bundled.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Adds the bundled types (story 10.1), then the types of
    /// `[extensions.repo_types]`, to `types`: each script is loaded now, so
    /// a bad one stops the start (`config.invalid`). A config type named
    /// like a bundled one replaces it.
    pub fn load_config(&self, config: &Config, types: &TypeRegistry) -> Result<(), Error> {
        for b in registry_eco_agent::BUNDLED {
            if self.config_types.contains(b.name) {
                continue;
            }
            let t = load_bundled(&self.pool, &self.native, types, b, self.apis)?;
            tracing::debug!(repo_type = %b.name, script_digest = %t.digest(), "loaded a bundled Starlark repository type");
            let t: Arc<dyn RepoType> = Arc::new(t);
            types.replace(t.clone());
            self.bundled_set().insert(b.name.to_owned());
            self.bundled_types
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(b.name.to_owned(), t);
        }
        for (name, ext) in &config.extensions.repo_types {
            let key = format!("extensions.repo_types.{name}.script");
            let text = std::fs::read_to_string(&ext.script).map_err(|e| {
                config_error(&key, format!("cannot read {}: {e}", ext.script.display()))
            })?;
            let file_name = ext
                .script
                .file_name()
                .map_or_else(|| name.clone(), |f| f.to_string_lossy().into_owned());
            let limits = ext
                .ext_limits()
                .map_err(|p| config_error(&format!("extensions.repo_types.{name}.limits"), p))?;
            let t = load_named(
                &self.pool,
                &self.native,
                types,
                name,
                &file_name,
                &text,
                limits,
                self.apis,
            )
            .map_err(|e| configured_error(&key, e))?;
            tracing::info!(repo_type = %name, script_digest = %t.digest(), "loaded a Starlark repository type from config");
            types.replace(Arc::new(t));
        }
        Ok(())
    }

    /// The latest `repo_type.loaded` event per type after `after`, and the
    /// highest seq read.
    async fn latest_loads(
        store: &SqlStore,
        mut after: i64,
    ) -> Result<(BTreeMap<String, Value>, i64), Error> {
        let mut latest = BTreeMap::new();
        loop {
            let page = store
                .events_after(after, 500, None, Some(ev::REPO_TYPE_LOADED))
                .await?;
            let Some(last) = page.last().map(|e| e.seq) else {
                break;
            };
            for e in page {
                if let Some(name) = e.payload.get("name").and_then(Value::as_str) {
                    latest.insert(name.to_owned(), e.payload.clone());
                }
            }
            after = last;
        }
        Ok((latest, after))
    }

    /// At start, after the store opened: records each config type whose
    /// script differs from the last one recorded (and re-renders its
    /// repositories), then restores the types the admin API loaded.
    pub async fn start(
        &self,
        repos: &Repos<SqlStore>,
        store: &SqlStore,
        clock: &SharedClock,
    ) -> Result<(), Error> {
        let _ = self.clock.set(clock.clone());
        let (mut latest, seq) = Self::latest_loads(store, 0).await?;
        for name in &self.config_types {
            let Some(t) = repos.types().get(name) else {
                continue;
            };
            let digest = t.script_digest().unwrap_or_default().to_owned();
            let previous = latest
                .get(name)
                .and_then(|p| p.get("script_digest"))
                .and_then(Value::as_str);
            if previous != Some(digest.as_str()) {
                let previous = previous.map(str::to_owned);
                self.record(
                    repos,
                    store,
                    clock,
                    &Principal::system(),
                    name,
                    &digest,
                    previous.as_deref(),
                    Source::Config,
                    t.family(),
                )
                .await?;
            }
        }
        // Story 10.1: a bundled script that differs from the last one
        // recorded is recorded (and re-renders its repositories: a release
        // with a new format script), unless an admin-API load is the last
        // record, which `apply` restores below.
        let bundled: Vec<String> = self.bundled_set().iter().cloned().collect();
        for name in &bundled {
            let Some(t) = repos.types().get(name) else {
                continue;
            };
            let digest = t.script_digest().unwrap_or_default().to_owned();
            let last = latest.get(name);
            let previous = last
                .and_then(|p| p.get("script_digest"))
                .and_then(Value::as_str);
            let source = last.and_then(|p| p.get("source")).and_then(Value::as_str);
            if source == Some(Source::Api.as_str()) {
                // Code review 10.1 F260: an admin's script stays in force
                // across releases; say so when this release ships another.
                if previous != Some(digest.as_str()) {
                    tracing::warn!(repo_type = %name, bundled_digest = %digest, api_digest = previous.unwrap_or_default(), "an admin-API script replaces this bundled repository type: this release's bundled script is not used");
                }
                continue;
            }
            if previous != Some(digest.as_str()) {
                let previous = previous.map(str::to_owned);
                self.record(
                    repos,
                    store,
                    clock,
                    &Principal::system(),
                    name,
                    &digest,
                    previous.as_deref(),
                    Source::Bundled,
                    t.family(),
                )
                .await?;
                // What `apply` sees is this record, not the one it
                // follows (F261: an earlier config record is no mismatch).
                latest.insert(
                    name.clone(),
                    json!({ "name": name, "script_digest": digest, "source": Source::Bundled.as_str() }),
                );
            }
        }
        // This process's config wins at its own start (recorded above): an
        // earlier record of a type it configures is no mismatch.
        let mut others = latest;
        others.retain(|name, _| !self.config_types.contains(name));
        if self.apply(repos, &others).await {
            self.seen.fetch_max(seq, Ordering::SeqCst);
        }
        self.record_fallbacks(repos, store).await
    }

    /// Records, as bundled loads, the bundled types serving in place of an
    /// admin-API script that could not be loaded (code review 10.1 F260):
    /// the audit trail then names the script that runs, and the next start
    /// does not try the failed script again.
    async fn record_fallbacks(
        &self,
        repos: &Repos<SqlStore>,
        store: &SqlStore,
    ) -> Result<(), Error> {
        let pending: Vec<(String, String)> =
            std::mem::take(&mut *self.fallbacks.lock().unwrap_or_else(|p| p.into_inner()));
        let Some(clock) = self.clock.get() else {
            return Ok(());
        };
        for (name, failed) in pending {
            let Some(t) = repos.types().get(&name) else {
                continue;
            };
            let digest = t.script_digest().unwrap_or_default().to_owned();
            self.record(
                repos,
                store,
                clock,
                &Principal::system(),
                &name,
                &digest,
                Some(&failed),
                Source::Bundled,
                t.family(),
            )
            .await?;
        }
        Ok(())
    }

    /// Loads the API-sourced types of `latest` this process does not hold
    /// at that digest. False when one could not be loaded for a passing
    /// reason (a busy pool, an unreadable blob): the caller tries again.
    async fn apply(&self, repos: &Repos<SqlStore>, latest: &BTreeMap<String, Value>) -> bool {
        let mut done = true;
        for (name, p) in latest {
            let Some(digest) = p.get("script_digest").and_then(Value::as_str) else {
                continue;
            };
            let source = p.get("source").and_then(Value::as_str);
            if self.config_types.contains(name) {
                // Owned by this process's config: kept, but a process
                // configured otherwise is the operator's to fix.
                let held = repos.types().get(name);
                let held = held.as_ref().and_then(|t| t.script_digest());
                if held != Some(digest) {
                    self.mismatch(name, digest, held);
                }
                continue;
            }
            // Code review 10.1 F260: a bundled load recorded since (a
            // release, or another process's fallback) is served again here
            // when it is this release's script.
            if source == Some(Source::Bundled.as_str()) {
                let own = self
                    .bundled_types
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(name)
                    .cloned();
                let held = repos.types().get(name);
                let held = held.as_ref().and_then(|t| t.script_digest());
                if let Some(t) = own
                    && t.script_digest() == Some(digest)
                    && held != Some(digest)
                {
                    tracing::info!(repo_type = %name, script_digest = %digest, "serving the bundled Starlark repository type again, as recorded");
                    repos.types().replace(t);
                    self.bundled_set().insert(name.clone());
                }
                continue;
            }
            if source != Some(Source::Api.as_str()) {
                if source == Some(Source::Config.as_str()) {
                    self.mismatch(name, digest, None);
                }
                continue;
            }
            let held = repos.types().get(name);
            if held.as_ref().and_then(|t| t.script_digest()) == Some(digest) {
                continue;
            }
            // A failure for a passing reason (busy, an unreadable blob).
            let mut passing = false;
            let loaded = async {
                let blob = digest
                    .strip_prefix("sha256:")
                    .and_then(Digest::from_hex)
                    .ok_or_else(|| format!("`{digest}` is not a script digest"))?;
                let text = repos.read_script(blob).await.map_err(|e| {
                    passing = true;
                    e.message
                })?;
                // Loading runs the script: off the runtime.
                let (pool, native, owned, apis) = (
                    self.pool.clone(),
                    self.native.clone(),
                    name.clone(),
                    self.apis,
                );
                let types = repos.types().clone();
                repos
                    .ext_pool()
                    .run(move || {
                        load_named(
                            &pool,
                            &native,
                            &types,
                            &owned,
                            &format!("{owned}.star"),
                            &text,
                            ExtLimits::default(),
                            apis,
                        )
                        .map_err(load_type_error)
                    })
                    .await
                    .map_err(|e| {
                        if e.fault.is_some() {
                            passing = true;
                        }
                        e.message
                    })
            }
            .await;
            match loaded {
                Ok(t) => {
                    tracing::info!(repo_type = %name, script_digest = %digest, "loaded a Starlark repository type recorded by the admin API");
                    repos.types().replace(Arc::new(t));
                    self.bundled_set().remove(name);
                    self.attempts_of(digest, false);
                }
                Err(e) => {
                    tracing::error!(repo_type = %name, script_digest = %digest, error = %e, "a recorded Starlark repository type could not be loaded");
                    let mut given_up = !passing;
                    if passing {
                        if self.attempts_of(digest, true) >= MAX_APPLY_ATTEMPTS {
                            tracing::error!(repo_type = %name, script_digest = %digest, attempts = MAX_APPLY_ATTEMPTS, "giving up on a recorded Starlark repository type until the next load or restart");
                            self.attempts_of(digest, false);
                            given_up = true;
                        } else {
                            done = false;
                        }
                    }
                    // Code review 10.1 F260: the bundled script serves in
                    // its place; say so, and record it once given up.
                    if self.bundled_set().contains(name) {
                        if given_up {
                            tracing::error!(repo_type = %name, script_digest = %digest, "serving the bundled script in place of the admin-API script that could not be loaded; recorded as a bundled load");
                            self.fallbacks
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .push((name.clone(), digest.to_owned()));
                        } else {
                            tracing::warn!(repo_type = %name, script_digest = %digest, "serving the bundled script until the admin-API script loads");
                        }
                    }
                }
            }
        }
        done
    }

    /// Counts a failed attempt to apply `digest` (`failed`), or forgets
    /// it; the attempts so far.
    fn attempts_of(&self, digest: &str, failed: bool) -> u32 {
        let mut a = self.attempts.lock().unwrap_or_else(|p| p.into_inner());
        if failed {
            let n = a.entry(digest.to_owned()).or_insert(0);
            *n += 1;
            *n
        } else {
            a.remove(digest);
            0
        }
    }

    /// Applies the loads other processes recorded since the last call.
    /// Fails `request.busy` when one could not be applied yet (it is tried
    /// again on the next call), so a caller that must run the latest
    /// script (a render job) can retry.
    pub async fn follow(&self, repos: &Repos<SqlStore>, store: &SqlStore) -> Result<(), Error> {
        // Read first: events are numbered in commit order (one counter
        // row), so every event up to `head` is visible now and the next
        // call starts after it, however long nothing is loaded.
        let head = store.last_seq().await?;
        let after = self.seen.load(Ordering::SeqCst);
        let (latest, seq) = Self::latest_loads(store, after).await?;
        let applied = latest.is_empty() || self.apply(repos, &latest).await;
        self.record_fallbacks(repos, store).await?;
        if !applied {
            return Err(Error::new(
                RegistryCode::RequestBusy,
                "a recorded repository type load is not applied here yet",
            ));
        }
        self.seen.fetch_max(seq.max(head), Ordering::SeqCst);
        Ok(())
    }

    /// Writes the audit event and one re-render job per repository of the
    /// type, in one transaction. Returns the repositories queued.
    #[allow(clippy::too_many_arguments)]
    async fn record(
        &self,
        repos: &Repos<SqlStore>,
        store: &SqlStore,
        clock: &SharedClock,
        principal: &Principal,
        name: &str,
        digest: &str,
        previous: Option<&str>,
        source: Source,
        family: Option<&str>,
    ) -> Result<usize, Error> {
        // Story 10.3: a format's load names its family, and re-renders the
        // family's repositories naming it.
        let targets = repos.repositories_of(name, family).await?;
        let mut ob = Outbox::new();
        let family = family.map(str::to_owned);
        let mut event = NewEvent::new(
            ev::REPO_TYPE_LOADED,
            principal,
            subject::REPO_TYPE,
            name,
            json!({
                "name": name,
                "script_digest": digest,
                "previous_digest": previous,
                "source": source.as_str(),
                "api": 1,
                "repositories": targets.len(),
                "family": family,
            }),
        );
        if let Some(d) = digest.strip_prefix("sha256:").and_then(Digest::from_hex) {
            event = event.digest(d);
        }
        ob.event(event);
        for r in &targets {
            ob.job(kinds::render_all_job(r.id));
        }
        // `seen` is left as it is: loads of other processes before this one
        // may not be applied here yet, and following re-reads this one as
        // already held.
        store.write_outbox(ob, clock.now()).await?;
        Ok(targets.len())
    }

    /// The admin API's load (`PUT /api/v1/repo-types/{name}`): checks and
    /// loads `text`, keeps it, records the event and the re-renders, then
    /// serves the type here at once. Returns the type, the digest it
    /// replaced and the repositories queued for re-rendering.
    pub async fn load_api(
        &self,
        repos: &Repos<SqlStore>,
        store: &SqlStore,
        clock: &SharedClock,
        principal: &Principal,
        name: &str,
        text: &str,
    ) -> Result<(Arc<StarlarkType>, Option<String>, usize), Error> {
        let invalid = |field: &str, problem: String| {
            Error::new(
                RegistryCode::RequestInvalid,
                "the repository type was not loaded",
            )
            .with_detail(json!({ "field": field, "problem": problem }))
        };
        if self.config_types.contains(name) {
            return Err(Error::new(
                RegistryCode::ConflictRevision,
                "the repository type is managed by the configuration; change its script there",
            )
            .with_detail(json!({ "repo_type": name, "source": "config" })));
        }
        if text.len() > MAX_SCRIPT {
            return Err(invalid("script", format!("longer than {MAX_SCRIPT} bytes")));
        }
        // One load at a time: the event order is the order the types are
        // replaced in, and each event names the digest it replaced.
        let _one = self.loading.lock().await;
        // Loading runs a script: off the async runtime, like every call.
        let (pool, native, apis) = (self.pool.clone(), self.native.clone(), self.apis);
        let (owned_name, owned_text) = (name.to_owned(), text.to_owned());
        let types = repos.types().clone();
        let t = repos
            .ext_pool()
            .run(move || {
                load_named(
                    &pool,
                    &native,
                    &types,
                    &owned_name,
                    &format!("{owned_name}.star"),
                    &owned_text,
                    ExtLimits::default(),
                    apis,
                )
                .map_err(load_type_error)
            })
            .await
            .map_err(|e| match e.fault {
                Some(_) => e.into_error(),
                // An api this host does not run (host-api-v1 Versioning).
                None if e.code == RegistryCode::ExtApiUnsupported.as_str() => Error::new(
                    RegistryCode::ExtApiUnsupported,
                    "the script declares a Host API version this host does not run",
                )
                .with_detail(json!({
                    "field": "script",
                    "problem": e.message,
                    "supported": self.apis.supported(),
                })),
                None => invalid("script", e.message),
            })?;
        let t = Arc::new(t);
        // The digest replaced is the last one recorded, wherever it was
        // loaded (this process may not have followed another's load yet).
        let (latest, _) = Self::latest_loads(store, 0).await?;
        let previous = latest
            .get(name)
            .and_then(|p| p.get("script_digest"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let kept = repos.put_script(text).await?;
        debug_assert_eq!(format!("sha256:{}", kept.hex()), t.digest());
        let queued = if previous.as_deref() == Some(t.digest()) {
            0
        } else {
            self.record(
                repos,
                store,
                clock,
                principal,
                name,
                t.digest(),
                previous.as_deref(),
                Source::Api,
                t.family(),
            )
            .await?
        };
        repos.types().replace(t.clone());
        self.bundled_set().remove(name);
        Ok((t, previous, queued))
    }

    /// The admin API's restore (`DELETE /api/v1/repo-types/{name}`, story
    /// 10.3, code review 10.1 F284): a bundled type an admin-API script
    /// replaced serves this release's bundled script again, recorded as a
    /// bundled load naming the principal and the digest it replaced, its
    /// repositories queued for re-rendering; other processes follow the
    /// record (F260). Returns the bundled digest, the digest replaced and
    /// the repositories queued, or `None` when no API script was in force
    /// (nothing recorded). A name this release does not bundle is
    /// `request.invalid` (checked first); a bundled one the configuration
    /// replaces `conflict.revision`.
    pub async fn restore_bundled(
        &self,
        repos: &Repos<SqlStore>,
        store: &SqlStore,
        clock: &SharedClock,
        principal: &Principal,
        name: &str,
    ) -> Result<(String, Option<(Option<String>, usize)>), Error> {
        // A name not bundled first (`400`, also when the configuration
        // manages it), then a bundled one the configuration replaces
        // (`409`), as the ticket orders them (code review 10.3 I5).
        if !registry_eco_agent::BUNDLED.iter().any(|b| b.name == name) {
            return Err(Error::new(
                RegistryCode::RequestInvalid,
                "the repository type is not bundled with this release: there is no bundled script to restore",
            )
            .with_detail(json!({ "field": "name", "repo_type": name })));
        }
        if self.config_types.contains(name) {
            return Err(Error::new(
                RegistryCode::ConflictRevision,
                "the repository type is managed by the configuration; change its script there",
            )
            .with_detail(json!({ "repo_type": name, "source": "config" })));
        }
        let own = self
            .bundled_types
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(name)
            .cloned();
        let Some(own) = own else {
            return Err(Error::new(
                RegistryCode::RequestInvalid,
                "the repository type is not bundled with this release: there is no bundled script to restore",
            )
            .with_detail(json!({ "field": "name", "repo_type": name })));
        };
        let digest = own.script_digest().unwrap_or_default().to_owned();
        let _one = self.loading.lock().await;
        let (latest, _) = Self::latest_loads(store, 0).await?;
        let last = latest.get(name);
        let previous = last
            .and_then(|p| p.get("script_digest"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let api = last.and_then(|p| p.get("source")).and_then(Value::as_str)
            == Some(Source::Api.as_str());
        let held = repos.types().get(name);
        let held = held.as_ref().and_then(|t| t.script_digest());
        if !api && held == Some(digest.as_str()) {
            return Ok((digest, None));
        }
        let queued = self
            .record(
                repos,
                store,
                clock,
                principal,
                name,
                &digest,
                previous.as_deref(),
                Source::Bundled,
                own.family(),
            )
            .await?;
        repos.types().replace(own);
        self.bundled_set().insert(name.to_owned());
        Ok((digest, Some((previous, queued))))
    }

    /// Whether `name` is a type the configuration manages.
    pub fn from_config(&self, name: &str) -> bool {
        self.config_types.contains(name)
    }
}

/// Loads `[extensions.repo_types]` into `types` as the server does at start
/// (`registry-server check` uses it too).
pub fn load_config_types(config: &Config, types: &TypeRegistry) -> Result<(), Error> {
    Extensions::new(config, types, Apis::HOST).load_config(config, types)
}

/// How long a `decide()` call waits for an extension thread before it is
/// a machine fault (`request.busy`): a re-evaluation runs one call per
/// decision, back to back.
pub const POLICY_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Loaded policy scripts kept per process, by digest.
const POLICY_CACHE: usize = 64;

/// Runs policy `decide()` scripts (E04 story 4.4; policy-api-v1.md) for
/// the lifecycle: loaded once per digest, every load and call on the
/// extension pool, off the async runtime.
pub struct PolicyRunner {
    pool: Pool,
    ext_pool: registry_repo::ext_pool::ExtPool,
    cache: std::sync::Mutex<HashMap<String, Arc<PolicyScript>>>,
}

fn script_fault(f: PolicyFault) -> ScriptFault {
    ScriptFault {
        code: f.code.as_str().to_owned(),
        message: f.message,
        transient: f.transient,
    }
}

/// A failure of the extension pool itself (busy, stopped, a call that
/// ended without a result because its thread panicked or dropped it) as a
/// machine fault: not the script's, so never `fail_mode`'s to reject
/// (ADR-003 ruling 9). The script's own faults come back as its result.
fn pool_fault(e: registry_repo::types::TypeError) -> ScriptFault {
    ScriptFault {
        transient: true,
        code: e.code,
        message: e.message,
    }
}

impl PolicyRunner {
    pub fn new(pool: Pool, ext_pool: registry_repo::ext_pool::ExtPool) -> Self {
        Self {
            pool,
            ext_pool,
            cache: Default::default(),
        }
    }

    async fn load(&self, text: Arc<str>) -> Result<PolicyScript, PolicyLoadError> {
        let pool = self.pool.clone();
        self.ext_pool
            .run_waiting(POLICY_WAIT, move || {
                Ok(PolicyScript::load_in(&pool, &text, PolicyLimits::default()))
            })
            .await
            .unwrap_or_else(|e| {
                Err(PolicyLoadError::Fault(PolicyFault {
                    code: e.fault.unwrap_or(RegistryCode::RequestBusy),
                    message: e.message,
                    transient: true,
                }))
            })
    }

    async fn script(&self, s: &DecideScript) -> Result<Arc<PolicyScript>, ScriptFault> {
        if let Some(p) = self
            .cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&s.digest)
        {
            return Ok(Arc::clone(p));
        }
        let loaded = self
            .load(Arc::clone(&s.script))
            .await
            .map_err(|e| match e {
                PolicyLoadError::Fault(f) => script_fault(f),
                // A stored script that no longer loads (a host that dropped
                // its api) is the script's fault: fail_mode decides.
                other => ScriptFault {
                    code: RegistryCode::ExtScriptError.as_str().to_owned(),
                    message: format!("load: {other}"),
                    transient: false,
                },
            })?;
        let loaded = Arc::new(loaded);
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.len() >= POLICY_CACHE {
            cache.clear();
        }
        cache.insert(s.digest.clone(), Arc::clone(&loaded));
        Ok(loaded)
    }
}

impl DecideRunner for PolicyRunner {
    fn check<'a>(&'a self, script: &'a str) -> BoxFuture<'a, Result<i64, CheckError>> {
        Box::pin(async move {
            match self.load(script.into()).await {
                Ok(p) => Ok(p.api()),
                Err(PolicyLoadError::Unsupported { api, .. }) => {
                    Err(CheckError::Unsupported { api })
                }
                Err(PolicyLoadError::Invalid(m)) => Err(CheckError::Invalid(m)),
                Err(PolicyLoadError::Fault(f)) => {
                    Err(CheckError::Fault(Error::new(f.code, f.message)))
                }
            }
        })
    }

    fn decide<'a>(
        &'a self,
        script: &'a DecideScript,
        ctx: Value,
    ) -> BoxFuture<'a, Result<ScriptAnswer, ScriptFault>> {
        Box::pin(async move {
            let p = self.script(script).await?;
            let answer = self
                .ext_pool
                .run_waiting(POLICY_WAIT, move || Ok(p.decide(ctx)))
                .await
                .map_err(pool_fault)?
                .map_err(script_fault)?;
            Ok(match answer {
                Answer::Allow => ScriptAnswer::Allow,
                Answer::Deny => ScriptAnswer::Deny,
                Answer::NeedsReview => ScriptAnswer::NeedsReview,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_repo::ext_pool::ExtPool;
    use registry_repo::types::TypeError;

    /// Code review 10.3 B3: a script named like a bundled type cannot
    /// make it a format, also when the bundled one is not loaded (a
    /// config script replaces it).
    #[test]
    fn a_bundled_type_never_takes_a_family() {
        let types = TypeRegistry::new();
        types.declare_family("agent-plugin", &["claude-code"]);
        for name in ["mcp", "agent-skills"] {
            let e = check_family(&types, name, Some("agent-plugin")).unwrap_err();
            assert!(e.message.contains("bundled"), "{}", e.message);
            assert!(check_family(&types, name, None).is_ok());
        }
        assert!(check_family(&types, "example-agent", Some("agent-plugin")).is_ok());
    }

    /// A bundled script has the limits of any other, but for the wall
    /// clock of its load.
    #[test]
    fn a_bundled_script_is_spared_only_the_wall_clock_of_its_load() {
        let mut l = bundled_limits();
        assert_eq!(l.load.wall, BUNDLED_LOAD_WAIT);
        l.load.wall = ExtLimits::default().load.wall;
        assert_eq!(l, ExtLimits::default());
    }

    /// The machine's fault is not reported as the configuration's.
    #[test]
    fn a_bundled_script_the_machine_did_not_load_is_no_config_error() {
        let failed = |fault| {
            let message = "why".to_owned();
            let e = registry_ext::LoadError {
                message,
                fault,
                api_unsupported: None,
            };
            bundled_error("bundled repository type agent-plugin", e)
        };
        for code in [RegistryCode::ExtLimitExceeded, RegistryCode::RequestBusy] {
            assert_eq!(failed(Some(code)).code.as_str(), code.as_str());
        }
        assert_eq!(failed(None).code.as_str(), "config.invalid");
    }

    fn script(text: &str) -> DecideScript {
        DecideScript {
            digest: registry_lifecycle::policy::script_digest(text),
            script: text.into(),
            api: None,
        }
    }

    /// Review G7, B3: every failure of the pool itself is the machine's
    /// fault, a call that ended without a result (a panic) included; the
    /// script's own faults come back as its result.
    #[test]
    fn a_pool_failure_is_the_machines_fault() {
        for e in [
            TypeError::fault(RegistryCode::RequestBusy, "busy"),
            TypeError::fault(RegistryCode::RequestBusy, "the extension pool is stopped"),
            TypeError::fault(
                RegistryCode::ExtScriptError,
                "the extension call ended without a result",
            ),
        ] {
            let f = pool_fault(e.clone());
            assert!(f.transient, "{e:?}");
            assert_eq!(f.code, e.code);
        }
    }

    /// Review G8: a stored script that no longer loads is the script's
    /// (the operator's) fault, named `ext.script_error` with a `load:`
    /// problem; the lifecycle holds it for review, never rejects
    /// (`policy::fault_rejects`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stored_script_that_no_longer_loads_is_the_operators_fault() {
        let runner = PolicyRunner::new(Pool::new(1), ExtPool::new(1));
        for text in [
            "policy(api = 1)\n",
            "policy(api = 2)\ndef decide(ctx):\n    return allow\n",
        ] {
            let f = runner.decide(&script(text), json!({})).await.unwrap_err();
            assert_eq!(f.code, "ext.script_error", "{f:?}");
            assert!(!f.transient, "{f:?}");
            assert!(f.message.starts_with("load: "), "{f:?}");
            assert!(!registry_lifecycle::policy::fault_rejects(
                &f.code,
                f.transient
            ));
        }
        // A good script answers through the same runner.
        let ok = "policy(api = 1)\ndef decide(ctx):\n    return needs_review\n";
        assert_eq!(
            runner.decide(&script(ok), json!({})).await.unwrap(),
            ScriptAnswer::NeedsReview
        );
    }
}

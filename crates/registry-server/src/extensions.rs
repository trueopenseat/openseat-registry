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

use crate::config::Config;
use registry_ext::{ExtLimits, Pool, StarlarkType};
use registry_repo::types::RepoType;
use registry_repo::{Repos, TypeRegistry};
use registry_store::{EventRepo, LifecycleRepo, NewEvent, Outbox, SqlStore, kinds};
use registry_types::event::{self as ev, subject};
use registry_types::time::SharedClock;
use registry_types::{Digest, Error, Principal, RegistryCode};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

/// The longest script the admin API takes.
pub const MAX_SCRIPT: usize = 1 << 20;

/// Where a type's script came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Config,
    Api,
}

impl Source {
    fn as_str(self) -> &'static str {
        match self {
            Source::Config => "config",
            Source::Api => "api",
        }
    }
}

/// The process's extension state.
pub struct Extensions {
    pool: Pool,
    /// Types `[extensions.repo_types]` declares: the API leaves them be.
    config_types: BTreeSet<String>,
    /// Types compiled into the binary.
    native: BTreeSet<String>,
    /// The last `repo_type.loaded` event applied here.
    seen: AtomicI64,
}

fn config_error(key: &str, problem: String) -> Error {
    Error::new(RegistryCode::ConfigInvalid, format!("`{key}`: {problem}"))
        .with_detail(json!({ "key": key, "problem": problem }))
}

/// Loads `text` as the type `name`: the script must declare that name, and
/// a type compiled into the binary cannot be replaced.
fn load_named(
    pool: &Pool,
    native: &BTreeSet<String>,
    name: &str,
    file_name: &str,
    text: &str,
    limits: ExtLimits,
) -> Result<StarlarkType, String> {
    if native.contains(name) {
        return Err(format!("`{name}` is already a type of this binary"));
    }
    let t = StarlarkType::load_in(pool, file_name, text, limits)?;
    if t.manifest().name != name {
        return Err(format!(
            "the script declares type `{}`, not `{name}`",
            t.manifest().name
        ));
    }
    Ok(t)
}

impl Extensions {
    /// The extension state for `types` (the binary's own, before any
    /// script) and `config`.
    pub fn new(config: &Config, types: &TypeRegistry) -> Self {
        Self {
            pool: Pool::new(config.extensions.threads()),
            config_types: config.extensions.repo_types.keys().cloned().collect(),
            native: types
                .all()
                .iter()
                .filter(|t| t.script_digest().is_none())
                .map(|t| t.manifest().name.clone())
                .collect(),
            seen: AtomicI64::new(0),
        }
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// Adds the types of `[extensions.repo_types]` to `types`: each script
    /// is read and loaded now, so a bad one stops the start
    /// (`config.invalid`).
    pub fn load_config(&self, config: &Config, types: &TypeRegistry) -> Result<(), Error> {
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
            let t = load_named(&self.pool, &self.native, name, &file_name, &text, limits)
                .map_err(|p| config_error(&key, p))?;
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
        let (latest, seq) = Self::latest_loads(store, 0).await?;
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
                )
                .await?;
            }
        }
        if self.apply(repos, &latest).await {
            self.seen.fetch_max(seq, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Loads the API-sourced types of `latest` this process does not hold
    /// at that digest. False when one could not be loaded for a passing
    /// reason (a busy pool, an unreadable blob): the caller tries again.
    async fn apply(&self, repos: &Repos<SqlStore>, latest: &BTreeMap<String, Value>) -> bool {
        let mut done = true;
        for (name, p) in latest {
            if p.get("source").and_then(Value::as_str) != Some(Source::Api.as_str())
                || self.config_types.contains(name)
            {
                continue;
            }
            let Some(digest) = p.get("script_digest").and_then(Value::as_str) else {
                continue;
            };
            let held = repos.types().get(name);
            if held.as_ref().and_then(|t| t.script_digest()) == Some(digest) {
                continue;
            }
            let loaded = async {
                let blob = digest
                    .strip_prefix("sha256:")
                    .and_then(Digest::from_hex)
                    .ok_or_else(|| format!("`{digest}` is not a script digest"))?;
                let text = repos.read_script(blob).await.map_err(|e| {
                    done = false;
                    e.message
                })?;
                // Loading runs the script: off the runtime.
                let (pool, native, owned) = (self.pool.clone(), self.native.clone(), name.clone());
                repos
                    .ext_pool()
                    .run(move || {
                        load_named(
                            &pool,
                            &native,
                            &owned,
                            &format!("{owned}.star"),
                            &text,
                            ExtLimits::default(),
                        )
                        .map_err(|e| registry_repo::types::TypeError::new("ext.load", e))
                    })
                    .await
                    .map_err(|e| {
                        if e.fault.is_some() {
                            done = false;
                        }
                        e.message
                    })
            }
            .await;
            match loaded {
                Ok(t) => {
                    tracing::info!(repo_type = %name, script_digest = %digest, "loaded a Starlark repository type recorded by the admin API");
                    repos.types().replace(Arc::new(t));
                }
                Err(e) => {
                    tracing::error!(repo_type = %name, script_digest = %digest, error = %e, "a recorded Starlark repository type could not be loaded");
                }
            }
        }
        done
    }

    /// Applies the loads other processes recorded since the last call.
    pub async fn follow(&self, repos: &Repos<SqlStore>, store: &SqlStore) -> Result<(), Error> {
        // Read first: events are numbered in commit order (one counter
        // row), so every event up to `head` is visible now and the next
        // call starts after it, however long nothing is loaded.
        let head = store.last_seq().await?;
        let after = self.seen.load(Ordering::SeqCst);
        let (latest, seq) = Self::latest_loads(store, after).await?;
        if !latest.is_empty() && !self.apply(repos, &latest).await {
            return Ok(());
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
    ) -> Result<usize, Error> {
        let targets = repos.repositories_of_type(name).await?;
        let mut ob = Outbox::new();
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
        // Loading runs a script: off the async runtime, like every call.
        let (pool, native) = (self.pool.clone(), self.native.clone());
        let (owned_name, owned_text) = (name.to_owned(), text.to_owned());
        let t = repos
            .ext_pool()
            .run(move || {
                load_named(
                    &pool,
                    &native,
                    &owned_name,
                    &format!("{owned_name}.star"),
                    &owned_text,
                    ExtLimits::default(),
                )
                .map_err(|e| registry_repo::types::TypeError::new("ext.load", e))
            })
            .await
            .map_err(|e| match e.fault {
                Some(_) => e.into_error(),
                None => invalid("script", e.message),
            })?;
        let t = Arc::new(t);
        let previous = repos
            .types()
            .get(name)
            .and_then(|p| p.script_digest().map(str::to_owned));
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
            )
            .await?
        };
        repos.types().replace(t.clone());
        Ok((t, previous, queued))
    }

    /// Whether `name` is a type the configuration manages.
    pub fn from_config(&self, name: &str) -> bool {
        self.config_types.contains(name)
    }
}

/// Loads `[extensions.repo_types]` into `types` as the server does at start
/// (`registry-server check` uses it too).
pub fn load_config_types(config: &Config, types: &TypeRegistry) -> Result<(), Error> {
    Extensions::new(config, types).load_config(config, types)
}

//! Host API v1 (ADR-003; spine AD-11): a Starlark repository type is a
//! manifest plus pure functions — `validate(upload)`, `facts(artifact)`,
//! `render_package(ctx, package, files)` and `render_root(ctx, names)` —
//! behind the same [`RepoType`] trait as native types. The host owns HTTP,
//! auth, ranges, ETags, caching, name normalisation and error shapes.
//!
//! This crate never imports `starlark`: it speaks JSON to the
//! `openseat-starlark-host` facade (spike 4.1's crate-ownership ruling).
//!
//! A limit breach is fatal: the call fails with `ext.limit_exceeded`, so the
//! upload is rejected and nothing undecided is served.

mod archive;
mod host;
pub mod kit;
pub mod manifest;
pub mod policy;
#[cfg(feature = "test-fixtures")]
pub mod stall;
pub mod surface;
mod text;
mod versions;

pub use archive::{MAX_ENTRIES, MAX_READ, MAX_UNPACKED};
use host::{Phase, RegistryHost};
pub use manifest::Apis;
use manifest::{NameRule, Refused};
pub use openseat_starlark_host::Pool;
use openseat_starlark_host::{Failure, Json, LimitKind, Limits, Outcome, Script};
use openseat_telemetry::Metrics;
use registry_repo::types::*;
use registry_types::{Error, RegistryCode};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The type code of a call that reached a limit.
pub const LIMIT_EXCEEDED: &str = "ext.limit_exceeded";
/// The type code of a script error (a bug in the script).
pub const SCRIPT_ERROR: &str = "ext.script_error";
/// The type code of a returned value of the wrong shape.
pub const BAD_RESULT: &str = "ext.bad_result";
/// The type code of a refusal whose purl names another package or
/// version than the upload (host-api-v1 What the host checks).
pub const PURL_MISMATCH: &str = "ext.purl_mismatch";

/// The prelude a repository-type script sees (Host API v1's names).
pub const PRELUDE: &str = include_str!("prelude.star");
/// The functions a repository-type script defines.
pub const FUNCTIONS: &[&str] = &["validate", "facts", "render_package", "render_root"];
/// The keys of a facts dict (host-api-v1 Facts).
pub const FACT_KEYS: &[&str] = &[
    "purl",
    "name",
    "version",
    "licence",
    "dependencies",
    "publisher",
    "entry_points",
    "declared_permissions",
    "extra",
];

/// Per-function limits (host-api-v1 Limits). Defaults may be raised within
/// api 1, never lowered; an operator sets them per type, below
/// [`ExtLimits::caps`].
///
/// Can a loaded host report `ext.limit_exceeded` for a script that did
/// nothing wrong? Yes, but only for the wall clock. It is time passed from
/// when the evaluation starts running, not CPU time, so a host too busy to
/// run a started evaluation for the rest of its limit ends it as
/// `wall_clock limit`. (An evaluation the host never started within 5 s is
/// `request.busy`.) It is the machine's fault, never a verdict: a top-level
/// 503, no `rejected` decision, and the same request may be retried. The
/// tick, heap, result and read limits are counted and do not depend on
/// load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtLimits {
    pub load: Limits,
    pub validate: Limits,
    pub facts: Limits,
    pub render_package: Limits,
    pub render_root: Limits,
}

const MIB: u64 = 1 << 20;

fn limits(ticks: u64, heap: u64, wall: Duration, nodes: usize, text: usize, read: u64) -> Limits {
    Limits {
        ticks,
        heap,
        wall,
        result_nodes: nodes,
        result_text: text,
        read,
    }
}

impl Default for ExtLimits {
    fn default() -> Self {
        let ms = Duration::from_millis;
        Self {
            load: limits(100_000, 16 * MIB, ms(500), 1, 0, 0),
            validate: limits(1_000_000, 64 * MIB, ms(2000), 100, 64 << 10, 512 * MIB),
            facts: limits(
                1_000_000,
                64 * MIB,
                ms(2000),
                10_000,
                MIB as usize,
                512 * MIB,
            ),
            render_package: limits(2_000_000, 64 * MIB, ms(1000), 200_000, 16 * MIB as usize, 0),
            render_root: limits(
                5_000_000,
                256 * MIB,
                ms(5000),
                1_000_000,
                64 * MIB as usize,
                0,
            ),
        }
    }
}

/// One function's limits as configuration gives them: each one absent
/// keeps the default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LimitOverrides {
    pub ticks: Option<u64>,
    pub heap: Option<u64>,
    pub wall: Option<Duration>,
    pub result_nodes: Option<usize>,
    pub result_text: Option<usize>,
    pub read: Option<u64>,
}

impl ExtLimits {
    /// The most an operator may set (host caps): four times each default,
    /// and at most 1 GiB of heap and 30 s of wall clock per call.
    pub fn caps() -> Self {
        let d = Self::default();
        let cap = |l: &Limits| Limits {
            ticks: l.ticks * 4,
            heap: (l.heap * 4).min(openseat_starlark_host::MAX_HEAP),
            wall: (l.wall * 4).min(Duration::from_secs(30)),
            result_nodes: l.result_nodes * 4,
            result_text: l.result_text * 4,
            read: (l.read * 4).min(2048 * MIB),
        };
        Self {
            load: cap(&d.load),
            validate: cap(&d.validate),
            facts: cap(&d.facts),
            render_package: cap(&d.render_package),
            render_root: cap(&d.render_root),
        }
    }

    fn slot(&mut self, function: &str) -> Option<&mut Limits> {
        Some(match function {
            "load" => &mut self.load,
            "validate" => &mut self.validate,
            "facts" => &mut self.facts,
            "render_package" => &mut self.render_package,
            "render_root" => &mut self.render_root,
            _ => return None,
        })
    }

    /// The defaults with `overrides` (function name → its overrides),
    /// refused above [`ExtLimits::caps`] (ruling 6). Lower than a default
    /// is allowed: the operator trusts a type less than the host does.
    pub fn with_overrides(overrides: &[(String, LimitOverrides)]) -> Result<Self, String> {
        let mut out = Self::default();
        let mut caps = Self::caps();
        for (function, o) in overrides {
            let cap = caps
                .slot(function)
                .ok_or_else(|| {
                    format!("`{function}` is not one of load, {}", FUNCTIONS.join(", "))
                })?
                .clone();
            let l = out.slot(function).expect("same names");
            let over = |what: &str| format!("`{function}.{what}` is above the host cap");
            let zero = |what: &str| format!("`{function}.{what}` must be at least 1");
            if let Some(v) = o.ticks {
                if v == 0 {
                    return Err(zero("ticks"));
                }
                if v > cap.ticks {
                    return Err(over("ticks"));
                }
                l.ticks = v;
            }
            if let Some(v) = o.heap {
                if v == 0 {
                    return Err(zero("heap"));
                }
                if v > cap.heap {
                    return Err(format!(
                        "{} of {} MiB (a call's stack grows with its heap)",
                        over("heap"),
                        cap.heap / MIB
                    ));
                }
                l.heap = v;
            }
            if let Some(v) = o.wall {
                if v.is_zero() {
                    return Err(zero("wall"));
                }
                if v > cap.wall {
                    return Err(over("wall"));
                }
                l.wall = v;
            }
            if let Some(v) = o.result_nodes {
                if v > cap.result_nodes {
                    return Err(over("result_nodes"));
                }
                l.result_nodes = v;
            }
            if let Some(v) = o.result_text {
                if v > cap.result_text {
                    return Err(over("result_text"));
                }
                l.result_text = v;
            }
            if let Some(v) = o.read {
                if v > cap.read {
                    return Err(over("read"));
                }
                l.read = v;
            }
        }
        Ok(out)
    }

    /// The largest heap any call may hold: the pool's worst case per
    /// thread.
    pub fn max_heap(&self) -> u64 {
        [
            &self.load,
            &self.validate,
            &self.facts,
            &self.render_package,
            &self.render_root,
        ]
        .iter()
        .map(|l| l.heap)
        .max()
        .unwrap_or(0)
    }
}

/// Starlark calls made by this process, by every type (a cheap counter
/// for checks that no call runs on a path, besides the metrics).
static CALLS: AtomicU64 = AtomicU64::new(0);

/// Starlark function calls made by this process so far.
pub fn calls() -> u64 {
    CALLS.load(Ordering::SeqCst)
}

/// Why a script did not load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadError {
    pub message: String,
    /// Set when the failure is not the script's (a full pool, a wall clock
    /// passed): the code to answer with, and loading again may succeed.
    pub fault: Option<RegistryCode>,
    /// Set when the script declares an api the host does not run
    /// (`ext.api_unsupported`): the api it declares and the ones it runs.
    pub api_unsupported: Option<(u64, Vec<u64>)>,
}

impl LoadError {
    fn fault(code: RegistryCode, message: String) -> Self {
        Self {
            message,
            fault: Some(code),
            api_unsupported: None,
        }
    }
}

impl From<String> for LoadError {
    fn from(message: String) -> Self {
        Self {
            message,
            fault: None,
            api_unsupported: None,
        }
    }
}

impl From<&str> for LoadError {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// A Starlark repository type.
pub struct StarlarkType {
    script: Script,
    /// `sha256:<hex>` of the script (AD-36 amended).
    digest: String,
    manifest: Manifest,
    routes: Vec<Route>,
    names: NameRule,
    /// Story 10.3: the family the type is a format of.
    family: Option<String>,
    limits: ExtLimits,
    /// The apis of the host that loaded it (what its api lacks).
    apis: Apis,
    metrics: Metrics,
}

impl std::fmt::Debug for StarlarkType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StarlarkType")
            .field("name", &self.manifest.name)
            .field("digest", &self.digest)
            .finish()
    }
}

/// How a failed call surfaces (host-api-v1 Error codes; ADR-003 ruling 9):
/// a type's own refusal and a deterministic breach (ticks, heap, result,
/// read) judge the upload; a wall-clock breach, a script error, a result of
/// the wrong shape and a full pool do not.
fn failure_to_type_error(function: &str, f: Failure) -> TypeError {
    match f {
        Failure::Limit {
            kind: LimitKind::WallClock,
            message,
        } => TypeError::fault(
            RegistryCode::ExtLimitExceeded,
            format!("{function}: wall_clock limit: {message}"),
        ),
        Failure::Limit { kind, message } => TypeError::new(
            LIMIT_EXCEEDED,
            format!("{function}: {} limit: {message}", kind.as_str()),
        ),
        Failure::Fail { code, message } => TypeError::new(&code, message),
        Failure::Script(message) => TypeError::fault(
            RegistryCode::ExtScriptError,
            format!("{function}: {message}"),
        ),
        Failure::BadResult(message) => {
            TypeError::fault(RegistryCode::ExtBadResult, format!("{function}: {message}"))
        }
        Failure::Busy(message) => {
            TypeError::fault(RegistryCode::RequestBusy, format!("{function}: {message}"))
        }
    }
}

fn bad(function: &str, m: impl std::fmt::Display) -> TypeError {
    TypeError::fault(RegistryCode::ExtBadResult, format!("{function}: {m}"))
}

/// The name and version of a purl that starts with `prefix`
/// (`pkg:<type>/`), percent-decoded: the last path segment before the
/// version, and the version before any qualifiers or subpath. `None` when
/// it has no version, or an escape is malformed or not UTF-8.
///
/// `segments` is how many trailing path segments name the package: 1, or
/// 2 for a namespaced name (`names.namespace`, story 10.2: the MCP name
/// `io.github.acme/weather` is `pkg:generic/io.github.acme/weather@1.0.0`),
/// each decoded and joined by `/`.
fn purl_name_version(purl: &str, prefix: &str, segments: usize) -> Option<(String, String)> {
    let rest = purl.strip_prefix(prefix)?;
    let rest = rest.split_once('#').map_or(rest, |(r, _)| r);
    let rest = rest.split_once('?').map_or(rest, |(r, _)| r);
    let (path, version) = rest.rsplit_once('@')?;
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    if parts.len() < segments {
        return None;
    }
    let name = parts[parts.len() - segments..]
        .iter()
        .map(|p| percent_decode(p))
        .collect::<Option<Vec<_>>>()?;
    // A decoded `/` inside one segment would spell another split.
    if segments > 1 && name.iter().any(|n| n.contains('/') || n.is_empty()) {
        return None;
    }
    Some((name.join("/"), percent_decode(version)?))
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn string_field(o: &Json, key: &str) -> Option<String> {
    o.get(key).and_then(Json::as_str).map(str::to_owned)
}

/// The facts schema (host-api-v1 Facts; fixed by story 4.2): `purl`
/// required; `name`, `version`, `licence`, `publisher` strings;
/// `dependencies` a list of dicts each with a string `name` and string
/// values; `entry_points` and `declared_permissions` lists of strings;
/// `extra` a dict. Any other key is refused.
fn check_facts(facts: &Json, purl: &str) -> Result<(), String> {
    let o = facts.as_object().ok_or("must return a dict")?;
    for (k, v) in o {
        if !FACT_KEYS.contains(&k.as_str()) {
            return Err(format!("facts have no key `{k}`"));
        }
        let ok = match k.as_str() {
            "purl" => v.as_str() == Some(purl),
            "name" | "version" | "licence" | "publisher" => v.is_string(),
            "dependencies" => v.as_array().is_some_and(|deps| {
                deps.iter().all(|d| {
                    d.as_object().is_some_and(|d| {
                        d.get("name").is_some_and(Json::is_string)
                            && d.values().all(|x| x.is_string() || x.is_null())
                    })
                })
            }),
            "entry_points" | "declared_permissions" => v
                .as_array()
                .is_some_and(|items| items.iter().all(Json::is_string)),
            "extra" => v.is_object(),
            other => return Err(format!("facts have no key `{other}`")),
        };
        if !ok {
            return Err(if k == "purl" {
                "`purl` must be the artifact's purl".to_owned()
            } else {
                format!("`{k}` does not follow the facts schema")
            });
        }
    }
    if !o.contains_key("purl") {
        return Err("facts need `purl`".to_owned());
    }
    Ok(())
}

impl StarlarkType {
    /// Loads a script under the default limits, in the shared pool.
    pub fn load(file_name: &str, text: &str, limits: ExtLimits) -> Result<Self, String> {
        Self::load_in(&Pool::shared(), file_name, text, limits)
    }

    /// Loads a script whose evaluations run in `pool`. `file_name` names
    /// it in messages.
    pub fn load_in(
        pool: &Pool,
        file_name: &str,
        text: &str,
        limits: ExtLimits,
    ) -> Result<Self, String> {
        Self::try_load_in(pool, file_name, text, limits).map_err(|e| e.message)
    }

    /// As [`StarlarkType::load_in`], telling a failure that is not the
    /// script's (a full pool, a wall clock passed on a busy machine) from
    /// one that is: the caller may try the first kind again.
    pub fn try_load_in(
        pool: &Pool,
        file_name: &str,
        text: &str,
        limits: ExtLimits,
    ) -> Result<Self, LoadError> {
        Self::try_load_at(pool, file_name, text, limits, Apis::HOST)
    }

    /// As [`StarlarkType::try_load_in`], on a host running `apis` (N and
    /// N−1; the kit's tests run a test-only pair).
    pub fn try_load_at(
        pool: &Pool,
        file_name: &str,
        text: &str,
        limits: ExtLimits,
        apis: Apis,
    ) -> Result<Self, LoadError> {
        let out = Script::load_in(
            pool,
            file_name,
            text,
            PRELUDE,
            FUNCTIONS,
            &limits.load,
            RegistryHost::new(Phase::Load, apis),
        );
        let (script, host) = out.result.map_err(|f| match f {
            Failure::Limit {
                kind: LimitKind::WallClock,
                message,
            } => LoadError::fault(
                RegistryCode::ExtLimitExceeded,
                format!("{LIMIT_EXCEEDED}: wall_clock limit: {message}"),
            ),
            Failure::Busy(m) => LoadError::fault(RegistryCode::RequestBusy, m),
            Failure::Limit { kind, message } => {
                format!("{LIMIT_EXCEEDED}: {} limit: {message}", kind.as_str()).into()
            }
            Failure::Fail { code, message } => format!("{code}: {message}").into(),
            // A script for an api this host does not run may not even
            // compile here (it uses that api's names): its declared api,
            // read as a literal from the source, is the reason to give.
            Failure::Script(m) => {
                match openseat_starlark_host::declared_int(file_name, text, "repo_type", "api") {
                    Some(digits) => {
                        let api = digits.parse::<u64>().unwrap_or(u64::MAX);
                        if apis.runs(api) {
                            m.into()
                        } else {
                            LoadError {
                                message: apis.refusal("repo_type():", &digits),
                                fault: None,
                                api_unsupported: Some((api, apis.supported())),
                            }
                        }
                    }
                    None => m.into(),
                }
            }
            Failure::BadResult(m) => m.into(),
        })?;
        let declared = host
            .declared
            .ok_or_else(|| LoadError::from("the script does not call repo_type(...)"))?;
        let d = manifest::parse(&declared, &apis).map_err(|r| match r {
            Refused::Api(api, message) => LoadError {
                message,
                fault: None,
                api_unsupported: Some((api, apis.supported())),
            },
            Refused::Invalid(m) => LoadError::from(m),
        })?;
        Ok(Self {
            digest: format!("sha256:{}", script.digest()),
            script,
            manifest: d.manifest,
            routes: d.routes,
            names: d.names,
            family: d.family,
            limits,
            apis,
            metrics: Metrics::global(),
        })
    }

    /// `sha256:<hex>` of the script.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn limits(&self) -> &ExtLimits {
        &self.limits
    }

    fn host(&self, phase: Phase, archive: Option<&ArchiveReader>) -> RegistryHost {
        RegistryHost {
            phase,
            archive: archive.map(|a| archive::Archive::new(a.clone())),
            names: Some(self.names.clone()),
            declared: None,
            api: u64::from(self.manifest.api),
            apis: self.apis,
        }
    }

    /// Calls `function`, one of the four Host API functions, directly (the
    /// kit and the timing run use it). Any other name is a script error.
    pub fn call(
        &self,
        function: &str,
        args: Vec<Json>,
        archive: Option<&ArchiveReader>,
    ) -> Outcome<Json> {
        let (phase, limits) = match function {
            "validate" => (Phase::Validate, &self.limits.validate),
            "facts" => (Phase::Facts, &self.limits.facts),
            "render_package" => (Phase::Render, &self.limits.render_package),
            "render_root" => (Phase::Render, &self.limits.render_root),
            other => {
                return Outcome {
                    result: Err(Failure::Script(format!(
                        "`{other}` is not a Host API function; the host calls only {}",
                        FUNCTIONS.join(", ")
                    ))),
                    usage: Default::default(),
                };
            }
        };
        let host = self.host(phase, archive);
        let started = Instant::now();
        CALLS.fetch_add(1, Ordering::SeqCst);
        let out = self.script.call(function, args, limits, host);
        self.metrics.ext_call(started.elapsed(), function);
        if let Err(Failure::Limit { kind, .. }) = &out.result {
            self.metrics.ext_limit_exceeded(function, kind.as_str());
        }
        out
    }

    fn run(
        &self,
        function: &str,
        args: Vec<Json>,
        archive: Option<&ArchiveReader>,
    ) -> Result<Json, TypeError> {
        self.call(function, args, archive)
            .result
            .map_err(|f| failure_to_type_error(function, f))
    }

    /// `artifact(..., sidecars = {suffix: text})`: each suffix one the
    /// manifest declares, each value text (stored as its UTF-8 bytes).
    fn sidecars_of(&self, out: &Json) -> Result<Vec<Sidecar>, TypeError> {
        let map = match out.get("sidecars") {
            None | Some(Json::Null) => return Ok(Vec::new()),
            Some(Json::Object(m)) => m,
            Some(_) => {
                return Err(bad(
                    "validate",
                    "`sidecars` must be a dict of suffix to text",
                ));
            }
        };
        map.iter()
            .map(|(suffix, text)| {
                let decl = self
                    .manifest
                    .sidecars
                    .iter()
                    .find(|d| &d.suffix == suffix)
                    .ok_or_else(|| {
                        bad(
                            "validate",
                            format!("the sidecar `{suffix}` is not one the manifest declares"),
                        )
                    })?;
                let text = text.as_str().ok_or_else(|| {
                    bad("validate", format!("the sidecar `{suffix}` must be text"))
                })?;
                Ok(Sidecar {
                    suffix: suffix.clone(),
                    media_type: decl.media_type.clone(),
                    bytes: text.as_bytes().to_vec(),
                })
            })
            .collect()
    }

    fn render_ctx(ctx: &RenderCtx) -> Json {
        json!({ "base_path": ctx.base_path, "public_url": ctx.public_url, "params": ctx.params })
    }

    /// The doc keys a render may write: the package's own, or the root's
    /// (ruling 3: one package's render cannot overwrite another's docs).
    fn allowed_keys(&self, package: Option<&str>) -> Vec<String> {
        self.routes
            .iter()
            .filter_map(|r| match &r.kind {
                RouteKind::IndexDoc { key } => match (package, key.contains("{package}")) {
                    (Some(p), true) => Some(key.replace("{package}", p)),
                    (None, false) => Some(key.clone()),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }

    fn docs(
        &self,
        function: &str,
        package: Option<&str>,
        out: Json,
    ) -> Result<Vec<Doc>, TypeError> {
        let allowed = self.allowed_keys(package);
        let list = out
            .as_array()
            .ok_or_else(|| bad(function, "must return a list of doc(...)"))?;
        list.iter()
            .map(|d| {
                let key =
                    string_field(d, "key").ok_or_else(|| bad(function, "a doc needs a key"))?;
                // A package's part of an aggregate root document (story
                // 5.1) is keyed by the aggregate, variant `part`.
                let part = package.is_some()
                    && d.get("variant").and_then(Json::as_str) == Some(PART_VARIANT)
                    && self
                        .manifest
                        .aggregates
                        .iter()
                        .any(|a| a.matches(&key).is_some());
                if !allowed.contains(&key) && !part {
                    return Err(bad(
                        function,
                        format!("the route table declares no doc `{key}` for this render"),
                    ));
                }
                let bytes = match (d.get("json"), d.get("text")) {
                    (Some(j), None | Some(Json::Null)) if !j.is_null() => {
                        serde_json::to_vec(j).map_err(|e| bad(function, e))?
                    }
                    (None | Some(Json::Null), Some(Json::String(t))) => t.clone().into_bytes(),
                    _ => return Err(bad(function, "a doc has exactly one of json and text")),
                };
                let variant = match d.get("variant") {
                    None | Some(Json::Null) => "default".to_owned(),
                    Some(Json::String(v)) if !v.is_empty() => v.clone(),
                    Some(_) => {
                        return Err(bad(function, "a doc's variant must be a non-empty string"));
                    }
                };
                // A variant no request can select would never be served;
                // a part is never served, the host joins it (story 10.1:
                // a scripted type's parts were refused here).
                let declared = if part {
                    true
                } else if self.manifest.variants.is_empty() {
                    variant == "default"
                } else {
                    self.manifest.variants.iter().any(|v| v.name == variant)
                };
                if !declared {
                    return Err(bad(
                        function,
                        format!("the manifest declares no variant `{variant}`"),
                    ));
                }
                let media_type = string_field(d, "media_type")
                    .filter(|m| !m.is_empty())
                    .ok_or_else(|| bad(function, "a doc needs a media_type"))?;
                Ok(Doc {
                    key,
                    variant,
                    media_type,
                    bytes,
                })
            })
            .collect()
    }
}

impl RepoType for StarlarkType {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn routes(&self) -> &[Route] {
        &self.routes
    }

    fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
        self.names.normalise(raw).ok_or_else(|| {
            TypeError::new(
                &self.names.code,
                format!("`{raw}` is not a package name: {}", self.names.describe()),
            )
        })
    }

    fn validate(
        &self,
        up: &UploadInput,
        archive: &ArchiveReader,
    ) -> Result<ValidatedArtifact, TypeError> {
        let arg = json!({
            "package": up.package, "version": up.version,
            "filename": up.filename, "size": up.size,
            "source": up.source.as_str(),
        });
        let out = self.run("validate", vec![arg], Some(archive))?;
        let shape = || bad("validate", "must return artifact(...)");
        let a = ValidatedArtifact {
            package: string_field(&out, "package").ok_or_else(shape)?,
            version: string_field(&out, "version").ok_or_else(shape)?,
            filename: string_field(&out, "filename").ok_or_else(shape)?,
            media_type: string_field(&out, "media_type").ok_or_else(shape)?,
            purl: string_field(&out, "purl").ok_or_else(shape)?,
            sidecars: self.sidecars_of(&out)?,
        };
        // The host owns identity: a script cannot move an upload elsewhere.
        if a.package != up.package || a.version != up.version || a.filename != up.filename {
            return Err(bad(
                "validate",
                "the artifact names another package, version or file than the upload",
            ));
        }
        if !self.manifest.media_types.contains(&a.media_type) {
            return Err(bad(
                "validate",
                "the media type is not one the manifest declares",
            ));
        }
        let prefix = format!("pkg:{}/", self.manifest.purl_type);
        if !a.purl.starts_with(&prefix) || a.purl.len() == prefix.len() {
            return Err(bad(
                "validate",
                format!("the purl must start with `{prefix}`"),
            ));
        }
        // The purl names the upload, as the host does: a script that takes
        // the name or version from the archive cannot record another
        // package's identity. Deterministic for one script and one
        // archive, so a refusal.
        let segments = if self.names.namespace.is_some() { 2 } else { 1 };
        match purl_name_version(&a.purl, &prefix, segments) {
            Some((name, version)) if name == up.package && version == up.version => {}
            _ => {
                return Err(TypeError::new(
                    PURL_MISMATCH,
                    format!(
                        "the purl `{}` does not name the upload `{}` version `{}`",
                        a.purl, up.package, up.version
                    ),
                ));
            }
        }
        Ok(a)
    }

    fn facts(&self, a: &ValidatedArtifact, archive: &ArchiveReader) -> Result<Json, TypeError> {
        let arg = json!({
            "package": a.package, "version": a.version, "filename": a.filename,
            "media_type": a.media_type, "purl": a.purl,
        });
        let facts = self.run("facts", vec![arg], Some(archive))?;
        check_facts(&facts, &a.purl).map_err(|m| bad("facts", m))?;
        Ok(facts)
    }

    fn render_package(
        &self,
        ctx: &RenderCtx,
        package: &str,
        files: &[MemberFileView],
    ) -> Result<Vec<Doc>, TypeError> {
        let files: Vec<Json> = files
            .iter()
            .map(|f| {
                json!({
                    "version": f.version, "filename": f.filename,
                    "sha256": f.digest.map(|d| d.hex()),
                    "size": f.size, "yanked": f.yanked, "facts": f.facts,
                    "uploaded_at": f.uploaded_at, "yank_reason": f.yank_reason,
                    "yanked_at": f.yanked_at,
                    "provenance": f.provenance,
                })
            })
            .collect();
        let out = self.run(
            "render_package",
            vec![Self::render_ctx(ctx), json!(package), Json::Array(files)],
            None,
        )?;
        self.docs("render_package", Some(package), out)
    }

    fn render_root(&self, ctx: &RenderCtx, packages: &[String]) -> Result<Vec<Doc>, TypeError> {
        let out = self.run(
            "render_root",
            vec![Self::render_ctx(ctx), json!(packages)],
            None,
        )?;
        self.docs("render_root", None, out)
    }

    fn package_doc_keys(&self, package: &str) -> Vec<(String, String)> {
        self.allowed_keys(Some(package))
            .into_iter()
            .map(|k| (k, "default".to_owned()))
            .collect()
    }

    fn shape_error(&self, e: &Error) -> ShapedError {
        // Host-owned: extension types answer with the envelope (OQ-24).
        ShapedError {
            content_type: "application/json".to_owned(),
            body: serde_json::to_vec(e).unwrap_or_default(),
        }
    }

    fn script_digest(&self) -> Option<&str> {
        Some(&self.digest)
    }

    fn family(&self) -> Option<&str> {
        self.family.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overrides_stay_below_the_caps() {
        let l = ExtLimits::with_overrides(&[(
            "validate".into(),
            LimitOverrides {
                ticks: Some(2_000_000),
                wall: Some(Duration::from_secs(4)),
                ..Default::default()
            },
        )])
        .unwrap();
        assert_eq!(l.validate.ticks, 2_000_000);
        assert_eq!(l.validate.wall, Duration::from_secs(4));
        assert_eq!(l.facts, ExtLimits::default().facts);
        for (f, o) in [
            (
                "validate",
                LimitOverrides {
                    ticks: Some(u64::MAX),
                    ..Default::default()
                },
            ),
            (
                "render_root",
                LimitOverrides {
                    heap: Some(2 << 30),
                    ..Default::default()
                },
            ),
            (
                "facts",
                LimitOverrides {
                    wall: Some(Duration::from_secs(60)),
                    ..Default::default()
                },
            ),
            ("decide", LimitOverrides::default()),
        ] {
            assert!(ExtLimits::with_overrides(&[(f.into(), o)]).is_err(), "{f}");
        }
        // A heap over its cap is told what the cap is.
        let e = ExtLimits::with_overrides(&[(
            "load".into(),
            LimitOverrides {
                heap: Some(65 << 20),
                ..Default::default()
            },
        )])
        .unwrap_err();
        assert_eq!(
            e,
            "`load.heap` is above the host cap of 64 MiB (a call's stack grows with its heap)"
        );
        // Zero is refused as zero, not as over the cap.
        let e = ExtLimits::with_overrides(&[(
            "validate".into(),
            LimitOverrides {
                wall: Some(Duration::ZERO),
                ..Default::default()
            },
        )])
        .unwrap_err();
        assert_eq!(e, "`validate.wall` must be at least 1");
    }

    #[test]
    fn a_load_that_could_not_run_is_a_fault_not_the_scripts() {
        let text = "repo_type(name = 'x')\n";
        // A pool with its one place taken: busy, not a bad script.
        let pool = Pool::new(1);
        let busy = {
            let p = pool.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            let slow = std::thread::spawn(move || {
                let mut l = ExtLimits::default();
                l.load.ticks = 400_000_000;
                l.load.wall = Duration::from_secs(5);
                let spin = "def f():\n    for i in range(100000000):\n        pass\nf()\n";
                tx.send(()).unwrap();
                StarlarkType::try_load_in(&p, "spin.star", spin, l)
            });
            rx.recv().unwrap();
            while pool.live() == 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
            let e =
                StarlarkType::try_load_in(&pool, "x.star", text, ExtLimits::default()).unwrap_err();
            drop(slow); // runs on to its wall clock
            e
        };
        assert_eq!(busy.fault, Some(RegistryCode::RequestBusy), "{busy}");
        // A wall clock passed: the machine's fault.
        let mut l = ExtLimits::default();
        l.load.ticks = 400_000_000;
        l.load.wall = Duration::from_millis(50);
        let spin = "def f():\n    for i in range(100000000):\n        pass\nf()\n";
        let e = StarlarkType::try_load_in(&Pool::new(4), "spin.star", spin, l).unwrap_err();
        assert_eq!(e.fault, Some(RegistryCode::ExtLimitExceeded), "{e}");
        // A script that is wrong is the script's.
        // (Under a wall clock no loaded machine reaches: this is not about
        // it.)
        let mut l = ExtLimits::default();
        l.load.wall = Duration::from_secs(60);
        let e = StarlarkType::try_load_in(&Pool::new(4), "bad.star", "x = (", l).unwrap_err();
        assert_eq!(e.fault, None, "{e}");
    }

    #[test]
    fn a_purls_name_and_version_are_read_percent_decoded() {
        let p = "pkg:generic/";
        let nv = |purl: &str| purl_name_version(purl, p, 1);
        let pair = |n: &str, v: &str| Some((n.to_owned(), v.to_owned()));
        assert_eq!(nv("pkg:generic/demo@1.0"), pair("demo", "1.0"));
        assert_eq!(
            nv("pkg:generic/ns/demo@1.0%2Blocal"),
            pair("demo", "1.0+local")
        );
        assert_eq!(
            nv("pkg:generic/%40ns/d%C3%A9mo@1?arch=x#sub/p"),
            pair("démo", "1")
        );
        assert_eq!(nv("pkg:generic/demo"), None, "no version");
        assert_eq!(nv("pkg:generic/demo@1%2"), None, "a cut escape");
        assert_eq!(nv("pkg:generic/demo@%FF"), None, "not UTF-8");
        // Story 10.2: a namespaced name is the last two segments.
        let ns = |purl: &str| purl_name_version(purl, p, 2);
        assert_eq!(
            ns("pkg:generic/io.github.acme/weather@1.0.0"),
            pair("io.github.acme/weather", "1.0.0")
        );
        assert_eq!(ns("pkg:generic/weather@1.0.0"), None, "no namespace");
        assert_eq!(
            ns("pkg:generic/x/io.github.acme%2Fweather@1"),
            None,
            "a slash inside a segment"
        );
    }

    #[test]
    fn the_facts_schema_is_checked() {
        let purl = "pkg:generic/a@1";
        assert!(check_facts(&json!({"purl": purl}), purl).is_ok());
        assert!(
            check_facts(
                &json!({
                    "purl": purl, "name": "a", "version": "1", "licence": "MIT",
                    "publisher": "p", "dependencies": [{"name": "b", "requirement": ">=1"}],
                    "entry_points": ["x"], "declared_permissions": ["net"], "extra": {"k": 1},
                }),
                purl
            )
            .is_ok()
        );
        for bad in [
            json!({}),
            json!({"purl": "pkg:generic/other@1"}),
            json!({"purl": purl, "name": 1}),
            json!({"purl": purl, "dependencies": [{"version": "1"}]}),
            json!({"purl": purl, "entry_points": [1]}),
            json!({"purl": purl, "extra": []}),
            json!({"purl": purl, "colour": "red"}),
            json!([]),
        ] {
            assert!(check_facts(&bad, purl).is_err(), "{bad}");
        }
    }
}

//! Policy API v1 (spine AD-10; ADR-003 Policy; policy-api-v1.md): a
//! Starlark `decide(ctx) → "allow" | "deny" | "needs_review"` that refines
//! an E03 policy set's declarative outcome. Separate from Host API v1: a
//! policy script declares `policy(api = …)` at its top, defines `decide`,
//! and sees only its `ctx` (verdicts, facts and exemptions of one
//! artifact). It runs under the same facade, sandbox and kind of limits as
//! a repository type.

use crate::{CALLS, LIMIT_EXCEEDED};
use openseat_starlark_host::{Failure, Host, HostFault, Json, LimitKind, Limits, Meter, Script};
use openseat_telemetry::Metrics;
use registry_types::RegistryCode;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

pub use openseat_starlark_host::Pool;

const PRELUDE: &str = include_str!("policy_prelude.star");
const FUNCTIONS: &[&str] = &["decide"];

/// The policy APIs this host runs: N (and N−1 once a v2 exists).
pub const SUPPORTED_APIS: &[i64] = &[1];

/// The limits of a policy script (policy-api-v1.md Limits).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyLimits {
    pub load: Limits,
    pub decide: Limits,
}

impl Default for PolicyLimits {
    fn default() -> Self {
        Self {
            load: Limits {
                ticks: 100_000,
                heap: 16 << 20,
                wall: Duration::from_millis(500),
                result_nodes: 1,
                result_text: 0,
                read: 0,
            },
            decide: Limits {
                ticks: 1_000_000,
                heap: 64 << 20,
                wall: Duration::from_millis(1000),
                // Room for a wrong answer to arrive and be named
                // `ext.bad_result`, rather than a result-limit breach.
                result_nodes: 100,
                result_text: 4096,
                read: 0,
            },
        }
    }
}

/// What `decide(ctx)` answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Allow,
    Deny,
    NeedsReview,
}

/// Why a policy script gave no answer, or did not load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyFault {
    /// `ext.limit_exceeded`, `ext.script_error`, `ext.bad_result` or
    /// `request.busy`.
    pub code: RegistryCode,
    pub message: String,
    /// The machine's fault (a wall clock passed, a full pool), not the
    /// script's: the same call may succeed later (ADR-003 ruling 9).
    pub transient: bool,
}

/// Why a policy script did not load.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyLoadError {
    /// It declares a policy api this host does not run.
    Unsupported { api: i64 },
    /// The script is wrong.
    Invalid(String),
    /// Loading could not finish now (busy, wall clock): not the script's.
    Fault(PolicyFault),
}

impl std::fmt::Display for PolicyLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyLoadError::Unsupported { api } => write!(
                f,
                "the script declares policy api {api}; this host runs {SUPPORTED_APIS:?}"
            ),
            PolicyLoadError::Invalid(m) => f.write_str(m),
            PolicyLoadError::Fault(p) => f.write_str(&p.message),
        }
    }
}

/// A policy script's host: `policy(api = …)` at load; nothing at all in
/// `decide` (the script reads only its ctx).
struct PolicyHost {
    loading: bool,
    declared: Option<serde_json::Map<String, Json>>,
}

impl Host for PolicyHost {
    fn call(
        &mut self,
        name: &str,
        args: Vec<Json>,
        kwargs: serde_json::Map<String, Json>,
        _meter: &Meter<'_>,
    ) -> Result<Json, HostFault> {
        match name {
            "policy" => {
                if !self.loading {
                    return Err(HostFault::Error(
                        "policy() is called once, at the top of the script".to_owned(),
                    ));
                }
                if !args.is_empty() {
                    return Err(HostFault::Error(
                        "policy() takes keyword arguments only".to_owned(),
                    ));
                }
                if self.declared.replace(kwargs).is_some() {
                    return Err(HostFault::Error(
                        "policy() is called twice; a script declares one policy".to_owned(),
                    ));
                }
                Ok(Json::Null)
            }
            other => Err(HostFault::Error(format!(
                "there is no host function `{other}`"
            ))),
        }
    }
}

fn fault(code: RegistryCode, message: String, transient: bool) -> PolicyFault {
    PolicyFault {
        code,
        message,
        transient,
    }
}

/// How a failed `decide` surfaces: every failure is a fault of the policy
/// (it never answers for the script); wall clock and a full pool are the
/// machine's.
fn failure_to_fault(f: Failure) -> PolicyFault {
    match f {
        Failure::Limit {
            kind: LimitKind::WallClock,
            message,
        } => fault(
            RegistryCode::ExtLimitExceeded,
            format!("decide: wall_clock limit: {message}"),
            true,
        ),
        Failure::Limit { kind, message } => fault(
            RegistryCode::ExtLimitExceeded,
            format!("decide: {} limit: {message}", kind.as_str()),
            false,
        ),
        Failure::Busy(m) => fault(RegistryCode::RequestBusy, format!("decide: {m}"), true),
        Failure::BadResult(m) => fault(RegistryCode::ExtBadResult, format!("decide: {m}"), false),
        Failure::Script(m) => fault(RegistryCode::ExtScriptError, format!("decide: {m}"), false),
        // The policy prelude has no `fail`; a host refusal is a script
        // error.
        Failure::Fail { code, message } => fault(
            RegistryCode::ExtScriptError,
            format!("decide: {code}: {message}"),
            false,
        ),
    }
}

/// A loaded `decide()` script.
pub struct PolicyScript {
    script: Script,
    digest: String,
    api: i64,
    limits: PolicyLimits,
    metrics: Metrics,
}

impl std::fmt::Debug for PolicyScript {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyScript")
            .field("digest", &self.digest)
            .field("api", &self.api)
            .finish()
    }
}

impl PolicyScript {
    /// Loads `text` in `pool`: it must call `policy(api = N)` once with an
    /// api this host runs and define `decide`.
    pub fn load_in(pool: &Pool, text: &str, limits: PolicyLimits) -> Result<Self, PolicyLoadError> {
        let out = Script::load_in(
            pool,
            "decide.star",
            text,
            PRELUDE,
            FUNCTIONS,
            &limits.load,
            PolicyHost {
                loading: true,
                declared: None,
            },
        );
        let (script, host) = out.result.map_err(|f| match f {
            Failure::Limit {
                kind: LimitKind::WallClock,
                message,
            } => PolicyLoadError::Fault(fault(
                RegistryCode::ExtLimitExceeded,
                format!("{LIMIT_EXCEEDED}: load: wall_clock limit: {message}"),
                true,
            )),
            Failure::Busy(m) => PolicyLoadError::Fault(fault(RegistryCode::RequestBusy, m, true)),
            Failure::Limit { kind, message } => PolicyLoadError::Invalid(format!(
                "{LIMIT_EXCEEDED}: load: {} limit: {message}",
                kind.as_str()
            )),
            Failure::Fail { code, message } => {
                PolicyLoadError::Invalid(format!("{code}: {message}"))
            }
            Failure::Script(m) | Failure::BadResult(m) => PolicyLoadError::Invalid(m),
        })?;
        let declared = host.declared.ok_or_else(|| {
            PolicyLoadError::Invalid("the script does not call policy(api = ...)".to_owned())
        })?;
        if let Some(k) = declared.keys().find(|k| k.as_str() != "api") {
            return Err(PolicyLoadError::Invalid(format!(
                "policy() has no argument `{k}`"
            )));
        }
        let api = declared.get("api").and_then(Json::as_i64).ok_or_else(|| {
            PolicyLoadError::Invalid("policy(api = N) needs an integer api".into())
        })?;
        if !SUPPORTED_APIS.contains(&api) {
            return Err(PolicyLoadError::Unsupported { api });
        }
        Ok(Self {
            digest: format!("sha256:{}", script.digest()),
            script,
            api,
            limits,
            metrics: Metrics::global(),
        })
    }

    /// `sha256:<hex>` of the script text.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The policy api the script declares.
    pub fn api(&self) -> i64 {
        self.api
    }

    /// Calls `decide(ctx)`. Its answer must be one of the three strings.
    pub fn decide(&self, ctx: Json) -> Result<Answer, PolicyFault> {
        let started = Instant::now();
        CALLS.fetch_add(1, Ordering::SeqCst);
        let out = self.script.call(
            "decide",
            vec![ctx],
            &self.limits.decide,
            PolicyHost {
                loading: false,
                declared: None,
            },
        );
        self.metrics.ext_call(started.elapsed(), "decide");
        if let Err(Failure::Limit { kind, .. }) = &out.result {
            self.metrics.ext_limit_exceeded("decide", kind.as_str());
        }
        match out.result.map_err(failure_to_fault)? {
            Json::String(s) if s == "allow" => Ok(Answer::Allow),
            Json::String(s) if s == "deny" => Ok(Answer::Deny),
            Json::String(s) if s == "needs_review" => Ok(Answer::NeedsReview),
            other => Err(fault(
                RegistryCode::ExtBadResult,
                format!("decide: must return \"allow\", \"deny\" or \"needs_review\", not {other}"),
                false,
            )),
        }
    }
}

//! The declarative policy engine (spine AD-10; arch-epic E03 AD-63,
//! AD-64; contract policy.schema.json v1). It replaces E01's built-in
//! `required-clean` policy behind the lifecycle's policy port (E01 AD-31).
//!
//! A policy set is TOML saved per organisation (the default of its
//! repositories) or per repository. Parsing is strict: an unknown key, a
//! wrong type is `policy.invalid`. Every key
//! has a default; a repository set may only narrow its organisation's
//! effective value of a key it states (`policy.widens_default`), and an
//! omitted key inherits. The effective set's revision is
//! `sha256:` + hex(sha256(canonical JSON)), recorded on every decision.
//!
//! [`PolicySet::decide`] is pure: no I/O, no clock (`now` and the file's
//! birth time are passed in), so a decision is reproducible from
//! (revision, verdicts, facts).
//!
//! A set may attach a Starlark `decide(ctx)` script (`[decide]`, E04 story
//! 4.4, policy-api-v1.md). Its digest and text are part of the effective
//! set, so the revision changes with the script. It runs only after the
//! declarative steps answered `Allow`, and [`refine`] lets it keep that or
//! tighten it to `NeedsReview` or `Deny`, never anything looser; a script
//! that fails is [`Outcome::Failed`], which `fail_mode` decides.

use registry_store::{Exemption, Verdict};
use registry_types::{Error, Millis, RegistryCode};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

/// Every key of a policy set, dotted (`x-narrowing` in the contract), in
/// the order they are checked.
pub const KEYS: &[&str] = &[
    "required_adapters",
    "malicious.action",
    "vulnerabilities.deny_at",
    "vulnerabilities.on_published",
    "vulnerabilities.flag_at",
    "other_findings.secret",
    "other_findings.ai-risk",
    "other_findings.policy",
    "deny.packages",
    "deny.findings",
    "allow.packages",
    "min_age",
    "review.packages",
    "review.two_person",
    "exemptions.max_ttl",
    "fail_mode",
];

const SEVERITIES: &[&str] = &["low", "medium", "high", "critical"];
const ACTIONS: &[&str] = &["allow", "flag", "review", "deny"];
/// The finding kinds `other_findings` decides.
const OTHER_KINDS: &[&str] = &["secret", "ai-risk", "policy"];
const HOUR_MS: i64 = 3_600_000;

/// A severity's rank: `low` 1 … `critical` 4; `unknown`, `none` and
/// anything else rank nothing.
fn severity_rank(s: &str) -> Option<usize> {
    SEVERITIES.iter().position(|x| *x == s).map(|i| i + 1)
}

fn invalid(field: &str, problem: &str) -> Error {
    Error::new(RegistryCode::PolicyInvalid, "the policy set is not valid")
        .with_detail(json!({ "field": field, "problem": problem }))
}

/// The default of every key (policy.schema.json `default`s).
fn default_of(key: &str) -> Value {
    match key {
        "required_adapters" | "deny.packages" | "deny.findings" | "review.packages" => json!([]),
        "malicious.action" => json!("quarantine"),
        "vulnerabilities.deny_at" => json!("never"),
        "vulnerabilities.on_published" => json!("flag"),
        "vulnerabilities.flag_at" => json!("low"),
        // Story 3.4 review F33 (owner decision, 2026-12-04): a `policy`
        // finding (GuardDog's low and suspicious risk chains among them)
        // holds the file for a reviewer by default, never rejects it; a
        // repository can still set `deny`.
        "other_findings.secret" | "other_findings.ai-risk" | "other_findings.policy" => {
            json!("review")
        }
        "allow.packages" => Value::Null,
        "min_age" => json!("0h"),
        "review.two_person" => json!(false),
        "exemptions.max_ttl" => json!("2160h"),
        "fail_mode" => json!("review"),
        _ => Value::Null,
    }
}

/// `<n>h` or `<n>d` in milliseconds.
pub fn duration_ms(text: &str) -> Option<i64> {
    // `strip_suffix`, never a byte split: a multibyte last character
    // (`"3日"`) is simply not a duration (review R10).
    let (n, per_hour) = match (text.strip_suffix('h'), text.strip_suffix('d')) {
        (Some(n), _) => (n, 1),
        (None, Some(n)) => (n, 24),
        (None, None) => return None,
    };
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: i64 = n.parse().ok()?;
    n.checked_mul(per_hour)?.checked_mul(HOUR_MS)
}

/// A duration in its normal form, whole hours (`3d` → `72h`).
fn normal_duration(field: &str, v: &toml::Value) -> Result<Value, Error> {
    let text = v
        .as_str()
        .ok_or_else(|| invalid(field, "a duration like \"3d\" or \"12h\""))?;
    let ms =
        duration_ms(text).ok_or_else(|| invalid(field, "a duration like \"3d\" or \"12h\""))?;
    Ok(json!(format!("{}h", ms / HOUR_MS)))
}

fn one_of(field: &str, v: &toml::Value, allowed: &[&str]) -> Result<Value, Error> {
    let text = v
        .as_str()
        .map(str::to_ascii_lowercase)
        .filter(|t| allowed.contains(&t.as_str()))
        .ok_or_else(|| invalid(field, &format!("one of {}", allowed.join(", "))))?;
    Ok(json!(text))
}

/// A list of non-empty strings, sorted and deduplicated; `lower` for
/// package-name globs (names are type-normalised, lowercase).
fn string_list(field: &str, v: &toml::Value, lower: bool) -> Result<Value, Error> {
    let items = v
        .as_array()
        .ok_or_else(|| invalid(field, "a list of strings"))?;
    let mut out = Vec::with_capacity(items.len());
    for i in items {
        let s = i
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid(field, "a list of non-empty strings"))?;
        out.push(if lower {
            s.to_ascii_lowercase()
        } else {
            s.to_owned()
        });
    }
    out.sort();
    out.dedup();
    Ok(json!(out))
}

/// The normal form of one stated key's value.
fn normal_value(key: &str, v: &toml::Value) -> Result<Value, Error> {
    match key {
        "required_adapters" | "deny.findings" => string_list(key, v, false),
        "deny.packages" | "allow.packages" | "review.packages" => string_list(key, v, true),
        "malicious.action" => one_of(key, v, &["quarantine"]),
        "vulnerabilities.deny_at" => {
            one_of(key, v, &["low", "medium", "high", "critical", "never"])
        }
        "vulnerabilities.on_published" => one_of(key, v, &["flag", "quarantine"]),
        "vulnerabilities.flag_at" => one_of(key, v, SEVERITIES),
        "other_findings.secret" | "other_findings.ai-risk" | "other_findings.policy" => {
            one_of(key, v, ACTIONS)
        }
        "min_age" | "exemptions.max_ttl" => normal_duration(key, v),
        "review.two_person" => v
            .as_bool()
            .map(Value::Bool)
            .ok_or_else(|| invalid(key, "true or false")),
        "fail_mode" => one_of(key, v, &["review", "reject"]),
        _ => Err(invalid(key, "not a key of policy set v1")),
    }
}

/// The longest `decide` script a policy set holds.
pub const MAX_SCRIPT: usize = 1 << 20;

/// The normal form of a `[decide]` table (E04 story 4.4,
/// policy-api-v1.md): `{digest, script}`, plus `api` when the table states
/// it. The script's own `policy(api = …)` is checked when the set is
/// saved, where the script is loaded (`DecideRunner::check`).
fn decide_table(v: &toml::Value) -> Result<Value, Error> {
    let t = v.as_table().ok_or_else(|| invalid("decide", "a table"))?;
    let mut script = None;
    let mut api = None;
    for (k, v) in t {
        match k.as_str() {
            "script" => {
                let text = v
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| invalid("decide.script", "the Starlark text of decide()"))?;
                if text.len() > MAX_SCRIPT {
                    return Err(invalid(
                        "decide.script",
                        &format!("longer than {MAX_SCRIPT} bytes"),
                    ));
                }
                script = Some(text.to_owned());
            }
            "api" => {
                api = Some(
                    v.as_integer()
                        .ok_or_else(|| invalid("decide.api", "an integer"))?,
                );
            }
            other => {
                return Err(invalid(
                    &format!("decide.{other}"),
                    "not a key of policy set v1",
                ));
            }
        }
    }
    let script = script.ok_or_else(|| invalid("decide.script", "required with [decide]"))?;
    let mut out = json!({ "digest": script_digest(&script), "script": script });
    if let Some(api) = api {
        out["api"] = json!(api);
    }
    Ok(out)
}

/// `sha256:<hex>` of a script's text (as Host API v1 records a type's).
pub fn script_digest(text: &str) -> String {
    use sha2::Digest;
    format!(
        "sha256:{}",
        hex::encode(sha2::Sha256::digest(text.as_bytes()))
    )
}

/// The keys a set states, with their normal values: a parsed TOML policy
/// set (policy.schema.json), validated strictly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stated(pub BTreeMap<String, Value>);

impl Stated {
    /// Parses and validates a TOML policy set.
    pub fn parse(text: &str) -> Result<Stated, Error> {
        let table: toml::Table = text
            .parse()
            .map_err(|e: toml::de::Error| invalid("", &format!("not TOML: {}", e.message())))?;
        let mut out = BTreeMap::new();
        let mut api = None;
        for (k, v) in &table {
            match k.as_str() {
                "api" => api = Some(v.clone()),
                "decide" => {
                    out.insert(k.clone(), decide_table(v)?);
                }
                "required_adapters" | "min_age" | "fail_mode" => {
                    out.insert(k.clone(), normal_value(k, v)?);
                }
                "malicious" | "vulnerabilities" | "other_findings" | "deny" | "allow"
                | "review" | "exemptions" => {
                    let sub = v.as_table().ok_or_else(|| invalid(k, "a table"))?;
                    for (sk, sv) in sub {
                        let key = format!("{k}.{sk}");
                        if !KEYS.contains(&key.as_str()) {
                            return Err(invalid(&key, "not a key of policy set v1"));
                        }
                        out.insert(key.clone(), normal_value(&key, sv)?);
                    }
                }
                other => return Err(invalid(other, "not a key of policy set v1")),
            }
        }
        match api {
            Some(toml::Value::Integer(1)) => {}
            Some(_) => return Err(invalid("api", "must be 1")),
            None => return Err(invalid("api", "required: api = 1")),
        }
        Ok(Stated(out))
    }

    /// The `[decide]` script this set states, if any.
    pub fn decide(&self) -> Option<DecideScript> {
        DecideScript::of(self.0.get("decide")?)
    }

    /// The registration names `required_adapters` states.
    pub fn required_adapters(&self) -> Vec<String> {
        self.0
            .get("required_adapters")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    }
}

/// Whether `repo` is at least as strict as `org` for `key`
/// (policy.schema.json `x-narrowing`).
fn at_least_as_strict(key: &str, org: &Value, repo: &Value) -> bool {
    let strs = |v: &Value| -> Vec<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };
    let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
    let rank_in = |v: &Value, order: &[&str]| order.iter().position(|x| *x == text(v));
    match key {
        "required_adapters" | "deny.packages" | "deny.findings" | "review.packages" => {
            let r = strs(repo);
            strs(org).iter().all(|x| r.contains(x))
        }
        "allow.packages" => match (org.is_null(), repo.is_null()) {
            (_, true) => org.is_null(),
            (true, false) => true,
            (false, false) => {
                let o = strs(org);
                strs(repo).iter().all(|x| o.contains(x))
            }
        },
        "malicious.action" => repo == org,
        // A lower threshold is stricter; `never` is the loosest.
        "vulnerabilities.deny_at" => {
            let order = ["low", "medium", "high", "critical", "never"];
            rank_in(repo, &order) <= rank_in(org, &order)
        }
        "vulnerabilities.flag_at" => rank_in(repo, SEVERITIES) <= rank_in(org, SEVERITIES),
        "vulnerabilities.on_published" => {
            rank_in(repo, &["flag", "quarantine"]) >= rank_in(org, &["flag", "quarantine"])
        }
        "other_findings.secret" | "other_findings.ai-risk" | "other_findings.policy" => {
            rank_in(repo, ACTIONS) >= rank_in(org, ACTIONS)
        }
        "min_age" => duration_ms(&text(repo)) >= duration_ms(&text(org)),
        "exemptions.max_ttl" => duration_ms(&text(repo)) <= duration_ms(&text(org)),
        "review.two_person" => repo.as_bool() == Some(true) || org.as_bool() != Some(true),
        "fail_mode" => rank_in(repo, &["review", "reject"]) >= rank_in(org, &["review", "reject"]),
        _ => false,
    }
}

/// One policy key a repository set states looser than its organisation's
/// effective value (`policy.widens_default` detail).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Widening {
    pub field: String,
    pub org_value: Value,
    pub repo_value: Value,
}

impl Widening {
    pub fn error(&self) -> Error {
        Error::new(
            RegistryCode::PolicyWidensDefault,
            "a repository policy may only narrow its organisation's default",
        )
        .with_detail(json!({
            "field": self.field,
            "org_value": self.org_value,
            "repo_value": self.repo_value,
        }))
    }
}

/// A finding as policy reads it from a verdict's envelope.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FindingRef {
    pub adapter: String,
    pub id: String,
    pub aliases: Vec<String>,
    pub kind: String,
    pub severity: String,
}

impl FindingRef {
    pub fn to_json(&self) -> Value {
        json!({
            "adapter": self.adapter,
            "id": self.id,
            "kind": self.kind,
            "severity": self.severity,
        })
    }

    fn named(&self, names: &[String]) -> bool {
        names.contains(&self.id) || self.aliases.iter().any(|a| names.contains(a))
    }
}

/// What a policy decides for one decision (AD-64).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A required adapter has no completed verdict yet.
    Pending,
    /// Younger than `min_age`: waits in `scanning` until `until` (OQ-39).
    Wait { until: Millis },
    /// A malicious verdict or a `malware` finding: never published,
    /// quarantined (OQ-31).
    Quarantine {
        adapters: Vec<String>,
        findings: Vec<FindingRef>,
    },
    /// A denying rule: `rejected` for a new decision, `quarantined` for a
    /// published one (never `published → rejected`).
    Deny {
        rule: String,
        adapters: Vec<String>,
        findings: Vec<FindingRef>,
    },
    /// Allowed only after review by an approver in scope (AD-66).
    NeedsReview {
        rule: String,
        findings: Vec<FindingRef>,
        flags: Vec<FindingRef>,
    },
    /// Allowed; `flags` set the `flagged` annotation (AD-68).
    Allow { flags: Vec<FindingRef> },
    /// The policy could not reach an outcome: its `decide()` script failed
    /// (E04 story 4.4). `fail_mode` decides a new decision; `transient`
    /// (a wall clock passed, a full pool: the machine's fault, ADR-003
    /// ruling 9) holds it for review whatever `fail_mode` says.
    Failed {
        code: String,
        problem: String,
        transient: bool,
    },
}

impl Outcome {
    pub fn name(&self) -> &'static str {
        match self {
            Outcome::Pending => "pending",
            Outcome::Wait { .. } => "wait",
            Outcome::Quarantine { .. } => "quarantine",
            Outcome::Deny { .. } => "deny",
            Outcome::NeedsReview { .. } => "needs_review",
            Outcome::Allow { .. } => "allow",
            Outcome::Failed { .. } => "failed",
        }
    }
}

/// What a policy sees for one decision.
pub struct PolicyInput<'a> {
    /// Required adapters for the file: registrations with `required =
    /// true` ∪ the set's `required_adapters`, covering its media type.
    pub required: &'a [String],
    /// Every verdict of the digest (installation-wide, AD-6).
    pub verdicts: &'a [Verdict],
    /// The type-normalised package name.
    pub package: &'a str,
    /// A package glob normalised as the repository type normalises names
    /// (review F10): `deny.packages`, `allow.packages` and
    /// `review.packages` match through it.
    pub glob: &'a (dyn Fn(&str) -> String + Sync),
    /// When the file came to be (upstream publication or staging).
    pub born: Millis,
    pub now: Millis,
    /// The exemptions of this repository and digest active at `now`
    /// (AD-64 step 2, AD-67).
    pub exemptions: &'a [Exemption],
}

/// Whether `e` exempts `f`: its finding id or one of its aliases, and the
/// adapter when the exemption names one (AD-67). A malware finding is
/// exempted only by an exemption granted for a malware finding: an
/// exemption of a vulnerability never clears malware that shares an id
/// or alias with it (OQ-31; story 3.3 review F7).
pub fn exempts(e: &Exemption, f: &FindingRef) -> bool {
    e.adapter.as_ref().is_none_or(|a| *a == f.adapter)
        && (f.kind != "malware" || e.finding_kind.as_deref() == Some("malware"))
        && (e.finding_id == f.id || f.aliases.contains(&e.finding_id))
}

/// `*` (any run) and `?` (one character) over a lowercase name.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ni) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ni));
            pi += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// `pattern` with each literal run between `*` and `?` normalised by
/// `name` (a repository type's name normalisation); a run it refuses (a
/// fragment is not always a name) is lowercased instead.
pub fn normalise_glob(pattern: &str, name: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if !run.is_empty() {
            out.push_str(&name(run).unwrap_or_else(|| run.to_ascii_lowercase()));
            run.clear();
        }
    };
    for c in pattern.chars() {
        if c == '*' || c == '?' {
            flush(&mut run, &mut out);
            out.push(c);
        } else {
            run.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// An effective policy set: every key with its value, and its revision.
#[derive(Clone, Debug, PartialEq)]
pub struct PolicySet {
    values: BTreeMap<String, Value>,
    revision: String,
    normalised: Value,
}

/// Serialises `v` canonically (RFC 8785 for the values a policy holds:
/// objects with keys sorted, no whitespace, integers, booleans, strings).
pub fn canonical_json(v: &Value) -> String {
    fn sorted(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                let mut out = Map::new();
                for k in keys {
                    out.insert(k.clone(), sorted(&m[k]));
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    sorted(v).to_string()
}

impl PolicySet {
    /// The built-in default: every key at its default (a repository with
    /// neither set; replaces `builtin:required-clean@2`).
    pub fn builtin() -> PolicySet {
        Self::from_values(
            KEYS.iter()
                .map(|k| ((*k).to_owned(), default_of(k)))
                .collect(),
        )
    }

    /// The set a stored revision holds, from its normalised JSON (a key it
    /// lacks takes its default): the gate audit judges a download under
    /// the revision its decision was made under (story 3.3 review F8).
    pub fn from_normalised(normalised: &Value) -> PolicySet {
        Self::from_values(
            KEYS.iter()
                .map(|k| {
                    let v = match k.split_once('.') {
                        Some((table, sub)) => normalised.get(table).and_then(|t| t.get(sub)),
                        None => normalised.get(*k),
                    };
                    ((*k).to_owned(), v.cloned().unwrap_or_else(|| default_of(k)))
                })
                .collect(),
        )
    }

    /// The organisation's effective set: the defaults overlaid by what it
    /// states.
    pub fn org(stated: Option<&Stated>) -> PolicySet {
        let mut values: BTreeMap<String, Value> = KEYS
            .iter()
            .map(|k| ((*k).to_owned(), default_of(k)))
            .collect();
        if let Some(s) = stated {
            for (k, v) in &s.0 {
                values.insert(k.clone(), v.clone());
            }
        }
        Self::from_values(values)
    }

    /// The keys `repo` states looser than this (organisation) set, in
    /// [`KEYS`] order.
    pub fn widenings(&self, repo: &Stated) -> Vec<Widening> {
        KEYS.iter()
            .filter_map(|k| {
                let r = repo.0.get(*k)?;
                let o = &self.values[*k];
                (!at_least_as_strict(k, o, r)).then(|| Widening {
                    field: (*k).to_owned(),
                    org_value: o.clone(),
                    repo_value: r.clone(),
                })
            })
            .chain(self.decide_widening(repo))
            .collect()
    }

    /// A repository's `[decide]` script narrows only when the organisation
    /// has none or the same one: a script of its own would replace the
    /// organisation's refinement (E04 story 4.4).
    fn decide_widening(&self, repo: &Stated) -> Option<Widening> {
        let r = repo.0.get("decide")?;
        let o = self.values.get("decide")?;
        let digest = |v: &Value| v["digest"].clone();
        // The script is the same or not by its digest: a table that states
        // `api` and one that leaves it out still name one script.
        (digest(o) != digest(r)).then(|| Widening {
            field: "decide".to_owned(),
            org_value: digest(o),
            repo_value: digest(r),
        })
    }

    /// The repository's effective set: this (organisation) set overlaid
    /// by the keys `repo` states, where each is at least as strict; a key
    /// the organisation has since made stricter keeps the organisation's
    /// value and is returned as overridden (`x-narrowing.org_change`).
    pub fn overlay(&self, repo: Option<&Stated>) -> (PolicySet, Vec<String>) {
        let Some(repo) = repo else {
            return (self.clone(), Vec::new());
        };
        let mut values = self.values.clone();
        let mut overridden = Vec::new();
        for k in KEYS {
            let Some(r) = repo.0.get(*k) else { continue };
            if at_least_as_strict(k, &self.values[*k], r) {
                values.insert((*k).to_owned(), r.clone());
            } else {
                overridden.push((*k).to_owned());
            }
        }
        if let Some(r) = repo.0.get("decide") {
            if self.decide_widening(repo).is_some() {
                overridden.push("decide".to_owned());
            } else {
                values.insert("decide".to_owned(), r.clone());
            }
        }
        (Self::from_values(values), overridden)
    }

    fn from_values(values: BTreeMap<String, Value>) -> PolicySet {
        let mut root = Map::new();
        root.insert("api".to_owned(), json!(1));
        for (k, v) in &values {
            match k.split_once('.') {
                Some((table, sub)) => {
                    let t = root
                        .entry(table.to_owned())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(t) = t.as_object_mut() {
                        t.insert(sub.to_owned(), v.clone());
                    }
                }
                None => {
                    root.insert(k.clone(), v.clone());
                }
            }
        }
        let normalised = Value::Object(root);
        let text = canonical_json(&normalised);
        let revision = {
            use sha2::Digest;
            format!(
                "sha256:{}",
                hex::encode(sha2::Sha256::digest(text.as_bytes()))
            )
        };
        PolicySet {
            values,
            revision,
            normalised,
        }
    }

    /// `sha256:<hex>` of the canonical effective set (AD-63).
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// The effective set as JSON, defaults applied.
    pub fn normalised(&self) -> &Value {
        &self.normalised
    }

    /// Its canonical text (stored in `policy_revisions`).
    pub fn canonical(&self) -> String {
        canonical_json(&self.normalised)
    }

    fn text(&self, key: &str) -> &str {
        self.values.get(key).and_then(Value::as_str).unwrap_or("")
    }

    fn list(&self, key: &str) -> Vec<String> {
        self.values
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    }

    /// `fail_mode`: `review` or `reject`.
    pub fn fail_mode(&self) -> &str {
        match self.text("fail_mode") {
            "reject" => "reject",
            _ => "review",
        }
    }

    /// The `[decide]` script that refines this set's `Allow`, if any.
    pub fn decide_script(&self) -> Option<DecideScript> {
        DecideScript::of(self.values.get("decide")?)
    }

    /// `required_adapters`.
    pub fn required_adapters(&self) -> Vec<String> {
        self.list("required_adapters")
    }

    /// `review.two_person`.
    pub fn two_person(&self) -> bool {
        self.values
            .get("review.two_person")
            .and_then(Value::as_bool)
            == Some(true)
    }

    /// `exemptions.max_ttl` as written and in milliseconds (AD-67).
    pub fn exemption_max_ttl(&self) -> (String, i64) {
        let t = self.text("exemptions.max_ttl");
        (t.to_owned(), duration_ms(t).unwrap_or(0))
    }

    /// `min_age` in milliseconds.
    /// This set for a derived file (an E06 binary, OQ-21): the rules its
    /// source answered for it are off. The source waited out `min_age` and
    /// had the review `review.packages` asks for. Every rule about
    /// findings stays, `other_findings` reviews included.
    #[must_use]
    pub fn for_derived(&self) -> PolicySet {
        let mut set = self.clone();
        set.values.insert("min_age".to_owned(), Value::from("0d"));
        set.values
            .insert("review.packages".to_owned(), Value::Array(Vec::new()));
        set
    }

    pub fn min_age_ms(&self) -> i64 {
        duration_ms(self.text("min_age")).unwrap_or(0)
    }

    fn action_for(&self, kind: &str) -> &str {
        if OTHER_KINDS.contains(&kind) {
            self.text(&format!("other_findings.{kind}"))
        } else {
            "allow"
        }
    }

    /// Every finding of the latest completed verdict of each required
    /// adapter (AD-64 step 1), exemptions not applied; `None` while a
    /// required verdict is missing.
    fn findings_of(i: &PolicyInput<'_>) -> Option<Vec<FindingRef>> {
        // 1. Every required adapter needs a completed verdict; its latest
        // one counts (the only ones that gate: advisory never does, R1).
        let mut latest = Vec::with_capacity(i.required.len());
        for adapter in i.required {
            let v = i
                .verdicts
                .iter()
                .filter(|v| &v.adapter == adapter && v.status == "completed")
                .max_by_key(|v| (v.created_at, v.id));
            latest.push(v?);
        }
        let mut findings = Vec::new();
        let mut malicious_adapters = Vec::new();
        for v in &latest {
            let listed = v.envelope["findings"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if v.verdict == "malicious" {
                malicious_adapters.push(v.adapter.clone());
            }
            for f in &listed {
                let text = |k: &str| f[k].as_str().unwrap_or_default().to_owned();
                findings.push(FindingRef {
                    adapter: v.adapter.clone(),
                    id: text("id"),
                    aliases: f["aliases"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                    kind: text("kind"),
                    severity: text("severity").to_ascii_lowercase(),
                });
            }
            if v.verdict == "findings" && listed.is_empty() {
                // A finding the adapter did not describe: fail closed as
                // a policy finding (held for review by default).
                findings.push(FindingRef {
                    adapter: v.adapter.clone(),
                    id: format!("{}:findings", v.adapter),
                    aliases: Vec::new(),
                    kind: "policy".to_owned(),
                    severity: "unknown".to_owned(),
                });
            }
        }
        // A malicious verdict that describes no malware finding still is
        // one, under an id an exemption can name (AD-67).
        for a in &malicious_adapters {
            if !findings
                .iter()
                .any(|f| &f.adapter == a && f.kind == "malware")
            {
                findings.push(FindingRef {
                    adapter: a.clone(),
                    id: format!("{a}:malicious"),
                    aliases: Vec::new(),
                    kind: "malware".to_owned(),
                    severity: "critical".to_owned(),
                });
            }
        }
        findings.sort();
        Some(findings)
    }

    /// The findings an active exemption covers (AD-67: such a decision is
    /// published on the basis of an exemption).
    pub fn exempted(i: &PolicyInput<'_>) -> Vec<FindingRef> {
        Self::findings_of(i)
            .unwrap_or_default()
            .into_iter()
            .filter(|f| i.exemptions.iter().any(|e| exempts(e, f)))
            .collect()
    }

    /// Decides one decision in the fixed order of AD-64; `published`
    /// selects the rules for a decision that is (or was) published.
    pub fn decide(&self, i: &PolicyInput<'_>, published: bool) -> Outcome {
        // 1. Every required adapter needs a completed verdict; its latest
        // one counts (the only ones that gate: advisory never does, R1).
        let Some(mut findings) = Self::findings_of(i) else {
            return Outcome::Pending;
        };
        // 2. Findings an active exemption covers are dropped (AD-64).
        findings.retain(|f| !i.exemptions.iter().any(|e| exempts(e, f)));
        // 3. Malicious: a malware finding no exemption covers. A malicious
        // verdict whose every malware finding is exempted no longer is.
        let malware: Vec<FindingRef> = findings
            .iter()
            .filter(|f| f.kind == "malware")
            .cloned()
            .collect();
        let mut malicious_adapters: Vec<String> = Vec::new();
        for f in &malware {
            if !malicious_adapters.contains(&f.adapter) {
                malicious_adapters.push(f.adapter.clone());
            }
        }
        if !malicious_adapters.is_empty() {
            malicious_adapters.sort();
            return Outcome::Quarantine {
                adapters: malicious_adapters,
                findings: malware,
            };
        }
        let adapters_of = |fs: &[FindingRef]| {
            let mut a: Vec<String> = fs.iter().map(|f| f.adapter.clone()).collect();
            a.sort();
            a.dedup();
            a
        };
        let deny = |rule: &str, fs: Vec<FindingRef>| Outcome::Deny {
            rule: rule.to_owned(),
            adapters: adapters_of(&fs),
            findings: fs,
        };
        // 4. Package and finding lists.
        if self
            .list("deny.packages")
            .iter()
            .any(|g| glob_match(&(i.glob)(g), i.package))
        {
            return deny("deny.packages", Vec::new());
        }
        if let Some(allowed) = self.values.get("allow.packages").and_then(Value::as_array) {
            let allowed: Vec<&str> = allowed.iter().filter_map(Value::as_str).collect();
            if !allowed.iter().any(|g| glob_match(&(i.glob)(g), i.package)) {
                return deny("allow.packages", Vec::new());
            }
        }
        let denied_ids = self.list("deny.findings");
        let hits: Vec<FindingRef> = findings
            .iter()
            .filter(|f| f.named(&denied_ids))
            .cloned()
            .collect();
        if !hits.is_empty() {
            return deny("deny.findings", hits);
        }
        // 5. Vulnerabilities and other kinds.
        let vulns = |at: Option<usize>| -> Vec<FindingRef> {
            findings
                .iter()
                .filter(|f| f.kind == "vuln")
                .filter(|f| match at {
                    Some(at) => severity_rank(&f.severity).is_some_and(|r| r >= at),
                    None => true,
                })
                .cloned()
                .collect()
        };
        let deny_at = severity_rank(self.text("vulnerabilities.deny_at"));
        if published {
            if self.text("vulnerabilities.on_published") == "quarantine" {
                let hits = vulns(deny_at);
                if !hits.is_empty() {
                    return deny("vulnerabilities.on_published", hits);
                }
            }
        } else if let Some(at) = deny_at {
            let hits = vulns(Some(at));
            if !hits.is_empty() {
                return deny("vulnerabilities.deny_at", hits);
            }
        }
        // `other_findings = deny` denies a new decision only (AD-64 step
        // 5): on a published one only `on_published` applies (review R53).
        for kind in OTHER_KINDS.iter().filter(|_| !published) {
            if self.action_for(kind) == "deny" {
                let hits: Vec<FindingRef> = findings
                    .iter()
                    .filter(|f| f.kind == *kind)
                    .cloned()
                    .collect();
                if !hits.is_empty() {
                    return deny(&format!("other_findings.{kind}"), hits);
                }
            }
        }
        // 8's flags, needed by 7 as well.
        let flag_at = severity_rank(self.text("vulnerabilities.flag_at")).unwrap_or(1);
        let flags: Vec<FindingRef> = findings
            .iter()
            .filter(|f| {
                // A vuln of `unknown` severity flags too (R5: a new CVE
                // is flagged, whatever its feed knows of its severity);
                // `none` never flags.
                (f.kind == "vuln"
                    && (f.severity == "unknown"
                        || f.severity.is_empty()
                        || severity_rank(&f.severity).is_some_and(|r| r >= flag_at)))
                    || self.action_for(&f.kind) == "flag"
            })
            .cloned()
            .collect();
        if !published {
            // 6. Minimum age (OQ-39: waits in `scanning`).
            let min_age = self.min_age_ms();
            if min_age > 0 && i.now < i.born.saturating_add(min_age) {
                return Outcome::Wait {
                    until: i.born.saturating_add(min_age),
                };
            }
            // 7. Review.
            if self
                .list("review.packages")
                .iter()
                .any(|g| glob_match(&(i.glob)(g), i.package))
            {
                return Outcome::NeedsReview {
                    rule: "review.packages".to_owned(),
                    findings: Vec::new(),
                    flags,
                };
            }
            for kind in OTHER_KINDS {
                if self.action_for(kind) == "review" {
                    let hits: Vec<FindingRef> = findings
                        .iter()
                        .filter(|f| f.kind == *kind)
                        .cloned()
                        .collect();
                    if !hits.is_empty() {
                        return Outcome::NeedsReview {
                            rule: format!("other_findings.{kind}"),
                            findings: hits,
                            flags,
                        };
                    }
                }
            }
        }
        // 8.
        Outcome::Allow { flags }
    }
}

/// A policy set's `[decide]` script (E04 story 4.4; policy-api-v1.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecideScript {
    /// `sha256:<hex>` of the text.
    pub digest: String,
    pub script: std::sync::Arc<str>,
    /// The `api` the table states, if it states one.
    pub api: Option<i64>,
}

impl DecideScript {
    fn of(v: &Value) -> Option<DecideScript> {
        Some(DecideScript {
            digest: v["digest"].as_str()?.to_owned(),
            script: v["script"].as_str()?.into(),
            api: v["api"].as_i64(),
        })
    }
}

/// What a `decide(ctx)` script answered (policy API v1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptAnswer {
    Allow,
    NeedsReview,
    Deny,
}

/// Why a `decide(ctx)` script gave no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptFault {
    /// `ext.limit_exceeded`, `ext.script_error`, `ext.bad_result` or
    /// `request.busy`.
    pub code: String,
    pub message: String,
    /// The machine's fault, not the script's: a wall clock passed or the
    /// extension pool was full (ADR-003 ruling 9).
    pub transient: bool,
}

/// Why a script could not be attached at save.
#[derive(Clone, Debug)]
pub enum CheckError {
    /// The script declares a policy `api` the host does not run.
    Unsupported { api: i64 },
    /// It does not load: a Starlark error, no `decide`, no `policy(...)`.
    Invalid(String),
    /// It could not be loaded now (busy, wall clock): try again.
    Fault(Error),
}

/// A boxed future the [`DecideRunner`] port returns.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// The port through which the lifecycle runs `decide()` scripts (the
/// Starlark host lives in `registry-ext`, off the async runtime).
pub trait DecideRunner: Send + Sync {
    /// Loads `script` and returns the policy `api` it declares.
    fn check<'a>(&'a self, script: &'a str) -> BoxFuture<'a, Result<i64, CheckError>>;
    /// Calls `decide(ctx)`.
    fn decide<'a>(
        &'a self,
        script: &'a DecideScript,
        ctx: Value,
    ) -> BoxFuture<'a, Result<ScriptAnswer, ScriptFault>>;
}

/// The runner of a lifecycle given none: every script fails closed.
pub struct NoScripts;

impl DecideRunner for NoScripts {
    fn check<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<i64, CheckError>> {
        Box::pin(async {
            Err(CheckError::Invalid(
                "no Starlark host runs policy scripts here".into(),
            ))
        })
    }

    fn decide<'a>(
        &'a self,
        _: &'a DecideScript,
        _: Value,
    ) -> BoxFuture<'a, Result<ScriptAnswer, ScriptFault>> {
        Box::pin(async {
            Err(ScriptFault {
                code: RegistryCode::ExtScriptError.as_str().to_owned(),
                message: "no Starlark host runs policy scripts here".to_owned(),
                transient: false,
            })
        })
    }
}

/// The rule name a script's refinement records.
pub const DECIDE_RULE: &str = "decide";

/// Whether a script fault may reject a new decision under
/// `fail_mode = "reject"`: only a deterministic limit breach (ticks, heap,
/// result) of the script on this input. A script error, a bad result or a
/// script that no longer loads is the operator's fault, and a wall clock
/// or a full pool the machine's: neither leaves a `rejected` decision
/// (ADR-003 ruling 9).
pub fn fault_rejects(code: &str, transient: bool) -> bool {
    !transient && code == RegistryCode::ExtLimitExceeded.as_str()
}

/// How many times a new upload is evaluated again after a machine fault
/// of its `decide()` script (a wall clock, a full extension pool) before
/// it falls back to review (ADR-003 ruling 9: "retry"; story 4.4 review
/// F6). With [`MACHINE_RETRY_BASE`] the retries come 30 s, 1, 2, 4 and 8
/// minutes apart: about a quarter of an hour of a busy machine before a
/// person is asked.
pub const MACHINE_RETRIES: u32 = 5;

/// The delay before the first retry after a machine fault; each next one
/// doubles it.
pub const MACHINE_RETRY_BASE: Millis = 30_000;

/// The delay before retry `n` (1-based) after a machine fault:
/// `MACHINE_RETRY_BASE * 2^(n-1)`.
pub fn machine_retry_delay(n: u32) -> Millis {
    MACHINE_RETRY_BASE.saturating_mul(1 << (n.clamp(1, 16) - 1))
}

/// The policy `api` a `[decide]` script declares (`policy(api = N)`),
/// read from its text, for callers who may not see the script (story
/// 4.4 review F8). Every stored script passed the host's load at save,
/// which requires that call.
pub fn declared_api(script: &str) -> Option<i64> {
    script.lines().find_map(|l| {
        let rest = l.trim_start().strip_prefix("policy(")?;
        let rest = rest.trim_start().strip_prefix("api")?;
        let rest = rest.trim_start().strip_prefix('=')?.trim_start();
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    })
}

/// A normalised (or effective) set as a caller who is not an
/// installation admin sees it: a `[decide]` table is only its digest and
/// policy api, never the script text (story 4.4 review F8, owner
/// decision; OQ-45: scripts are the operator's).
pub fn without_script(normalised: &Value) -> Value {
    let mut v = normalised.clone();
    if let Some(d) = v.get_mut("decide").and_then(Value::as_object_mut) {
        let api = d.get("api").and_then(Value::as_i64).or_else(|| {
            d.get("script")
                .and_then(Value::as_str)
                .and_then(declared_api)
        });
        let digest = d.get("digest").cloned().unwrap_or(Value::Null);
        d.clear();
        d.insert("digest".into(), digest);
        d.insert("api".into(), json!(api));
    }
    v
}

/// Applies a script's answer to the declarative outcome: only `Allow` is
/// refined, and only to itself, `NeedsReview` or `Deny`; a fault is
/// `Failed`. Every other outcome stands as it is (AD-10; arch-epic E03:
/// the script "may only move Allow to NeedsReview or Deny").
pub fn refine(declarative: Outcome, answer: Result<ScriptAnswer, ScriptFault>) -> Outcome {
    let Outcome::Allow { flags } = declarative else {
        return declarative;
    };
    match answer {
        Ok(ScriptAnswer::Allow) => Outcome::Allow { flags },
        Ok(ScriptAnswer::NeedsReview) => Outcome::NeedsReview {
            rule: DECIDE_RULE.to_owned(),
            findings: Vec::new(),
            flags,
        },
        Ok(ScriptAnswer::Deny) => Outcome::Deny {
            rule: DECIDE_RULE.to_owned(),
            adapters: Vec::new(),
            findings: Vec::new(),
        },
        Err(f) => Outcome::Failed {
            code: f.code,
            problem: f.message,
            transient: f.transient,
        },
    }
}

/// The `ctx` of `decide(ctx)` (policy API v1): the artifact's verdicts
/// (each required adapter's latest completed one, by adapter: the ones
/// this repository's policy counts, AD-64), its facts and the exemptions
/// that apply to it, and nothing else: no principal, package list, time
/// or storage. A verdict of an adapter this repository does not require
/// (advisory, or required by another repository's policy) is left out:
/// whether it exists depends on other repositories' configuration. Each
/// exemption (the repository's and digest's active ones, AD-67) shows the
/// finding id or alias it names, the adapter it is limited to and the
/// finding kind it was granted for (`null` when unset), sorted, with no
/// reason, approver or time. `published` (code review 10.1 F282,
/// additive in policy API 1) says whether the decision is a published
/// file's (a re-evaluation: a deny then quarantines it) or a new one's.
pub fn decide_ctx(
    required: &[String],
    verdicts: &[Verdict],
    facts: &Value,
    exemptions: &[Exemption],
    published: bool,
) -> Value {
    let mut shown: Vec<(&str, Option<&str>, Option<&str>)> = exemptions
        .iter()
        .map(|e| {
            (
                e.finding_id.as_str(),
                e.adapter.as_deref(),
                e.finding_kind.as_deref(),
            )
        })
        .collect();
    shown.sort_unstable();
    shown.dedup();
    let exemptions: Vec<Value> = shown
        .into_iter()
        .map(|(id, adapter, kind)| json!({ "id": id, "adapter": adapter, "kind": kind }))
        .collect();
    let mut latest: BTreeMap<&str, &Verdict> = BTreeMap::new();
    for v in verdicts
        .iter()
        .filter(|v| v.status == "completed" && required.contains(&v.adapter))
    {
        match latest.get(v.adapter.as_str()) {
            Some(o) if (o.created_at, o.id) >= (v.created_at, v.id) => {}
            _ => {
                latest.insert(&v.adapter, v);
            }
        }
    }
    let verdicts: Vec<Value> = latest
        .values()
        .map(|v| {
            let findings: Vec<Value> = v.envelope["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|f| {
                    let text = |k: &str| f[k].as_str().unwrap_or_default().to_owned();
                    json!({
                        "id": text("id"),
                        "aliases": f["aliases"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>(),
                        "kind": text("kind"),
                        "severity": text("severity").to_ascii_lowercase(),
                    })
                })
                .collect();
            json!({ "adapter": v.adapter, "verdict": v.verdict, "findings": findings })
        })
        .collect();
    json!({
        "api": 1,
        "verdicts": verdicts,
        "facts": if facts.is_object() { facts.clone() } else { json!({}) },
        "exemptions": exemptions,
        "published": published,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_types::Digest;
    use registry_types::id::VerdictId;

    fn verdict(adapter: &str, verdict: &str, findings: Value, at: i64) -> Verdict {
        Verdict {
            id: VerdictId::new(),
            created_at: at,
            digest: Digest::from_bytes([1; 32]),
            adapter: adapter.into(),
            adapter_version: "1".into(),
            db_epoch: at.to_string(),
            status: "completed".into(),
            verdict: verdict.into(),
            job_id: None,
            envelope: json!({ "findings": findings }),
        }
    }

    fn vuln(id: &str, severity: &str) -> Value {
        json!({ "id": id, "kind": "vuln", "severity": severity, "aliases": [format!("CVE-{id}")] })
    }

    fn same(g: &str) -> String {
        g.to_owned()
    }

    fn set(text: &str) -> PolicySet {
        PolicySet::org(Some(&Stated::parse(text).unwrap()))
    }

    fn input<'a>(
        required: &'a [String],
        verdicts: &'a [Verdict],
        package: &'a str,
    ) -> PolicyInput<'a> {
        PolicyInput {
            required,
            verdicts,
            package,
            glob: &same,
            born: 0,
            now: 10 * 86_400_000,
            exemptions: &[],
        }
    }

    #[test]
    fn parsing_is_strict_and_normalises() {
        let s = Stated::parse(
            "api = 1\nrequired_adapters = [\"osv\", \"osv\", \"a\"]\nmin_age = \"3d\"\n[vulnerabilities]\ndeny_at = \"CRITICAL\"\n[review]\npackages = [\"Acme*\"]\n",
        )
        .unwrap();
        assert_eq!(s.0["required_adapters"], json!(["a", "osv"]));
        assert_eq!(s.0["min_age"], json!("72h"));
        assert_eq!(s.0["vulnerabilities.deny_at"], json!("critical"));
        assert_eq!(s.0["review.packages"], json!(["acme*"]));
        for (text, field) in [
            ("required_adapters = []", "api"),
            ("api = 2", "api"),
            ("api = 1\nnope = 1", "nope"),
            (
                "api = 1\n[vulnerabilities]\nnope = 1",
                "vulnerabilities.nope",
            ),
            (
                "api = 1\n[vulnerabilities]\ndeny_at = \"severe\"",
                "vulnerabilities.deny_at",
            ),
            ("api = 1\nmin_age = \"3w\"", "min_age"),
            ("api = 1\n[decide]\napi = 1", "decide.script"),
            ("api = 1\n[decide]\nscript = \"  \"", "decide.script"),
            ("api = 1\n[decide]\nscript = \"x\"\nnope = 1", "decide.nope"),
            (
                "api = 1\n[decide]\nscript = \"x\"\napi = \"1\"",
                "decide.api",
            ),
            ("api = 1\ndecide = 1", "decide"),
            (
                "api = 1\n[malicious]\naction = \"flag\"",
                "malicious.action",
            ),
            ("api = 1\nrequired_adapters = [1]", "required_adapters"),
            ("api = ", ""),
        ] {
            let e = Stated::parse(text).unwrap_err();
            assert_eq!(e.code, RegistryCode::PolicyInvalid, "{text}");
            assert_eq!(e.detail.unwrap()["field"], field, "{text}");
        }
    }

    #[test]
    fn the_revision_is_the_hash_of_the_canonical_effective_set() {
        let a = set("api = 1\nmin_age = \"3d\"\nrequired_adapters = [\"b\", \"a\"]");
        let b = set("api = 1\nrequired_adapters = [\"a\", \"b\", \"a\"]\nmin_age = \"72h\"");
        assert_eq!(
            a.revision(),
            b.revision(),
            "same effective set, same revision"
        );
        assert!(a.revision().starts_with("sha256:") && a.revision().len() == 71);
        assert_ne!(a.revision(), PolicySet::builtin().revision());
        // Stating a default changes nothing.
        assert_eq!(
            set("api = 1\n[vulnerabilities]\ndeny_at = \"never\"").revision(),
            PolicySet::builtin().revision()
        );
        let text = a.canonical();
        use sha2::Digest;
        assert_eq!(
            a.revision(),
            format!(
                "sha256:{}",
                hex::encode(sha2::Sha256::digest(text.as_bytes()))
            )
        );
        // Keys sorted, no whitespace (RFC 8785 for these values).
        assert!(
            text.starts_with("{\"allow\":{\"packages\":null},\"api\":1,"),
            "{text}"
        );
        assert!(!text.contains(' '));
    }

    #[test]
    fn repositories_only_narrow() {
        let org = set(
            "api = 1\nrequired_adapters = [\"osv\"]\nmin_age = \"1d\"\n[vulnerabilities]\ndeny_at = \"critical\"\non_published = \"quarantine\"\n[other_findings]\nsecret = \"deny\"\n[allow]\npackages = [\"a*\", \"b*\"]\n[review]\ntwo_person = true\n[exemptions]\nmax_ttl = \"30d\"\n",
        );
        let narrow = [
            "required_adapters = [\"osv\", \"extra\"]",
            "min_age = \"3d\"",
            "[vulnerabilities]\ndeny_at = \"high\"",
            "[vulnerabilities]\nflag_at = \"low\"",
            "[allow]\npackages = [\"a*\"]",
            "[review]\npackages = [\"acme*\"]\ntwo_person = true",
            "[exemptions]\nmax_ttl = \"7d\"",
            "fail_mode = \"reject\"",
            "[deny]\nfindings = [\"CVE-1\"]",
        ];
        for t in narrow {
            let s = Stated::parse(&format!("api = 1\n{t}")).unwrap();
            assert!(org.widenings(&s).is_empty(), "{t}");
        }
        let wide = [
            ("required_adapters = []", "required_adapters"),
            ("min_age = \"12h\"", "min_age"),
            (
                "[vulnerabilities]\ndeny_at = \"never\"",
                "vulnerabilities.deny_at",
            ),
            (
                "[vulnerabilities]\non_published = \"flag\"",
                "vulnerabilities.on_published",
            ),
            (
                "[other_findings]\nsecret = \"review\"",
                "other_findings.secret",
            ),
            ("[allow]\npackages = [\"a*\", \"c*\"]", "allow.packages"),
            ("[review]\ntwo_person = false", "review.two_person"),
            ("[exemptions]\nmax_ttl = \"90d\"", "exemptions.max_ttl"),
        ];
        for (t, field) in wide {
            let s = Stated::parse(&format!("api = 1\n{t}")).unwrap();
            let w = org.widenings(&s);
            assert_eq!(w.len(), 1, "{t}");
            assert_eq!(w[0].field, field);
            assert_eq!(w[0].error().code, RegistryCode::PolicyWidensDefault);
        }
        // The effective set has both, and a later stricter org overrides.
        let repo = Stated::parse("api = 1\nmin_age = \"3d\"").unwrap();
        let (eff, over) = org.overlay(Some(&repo));
        assert!(over.is_empty());
        assert_eq!(eff.min_age_ms(), 3 * 86_400_000);
        assert_eq!(eff.required_adapters(), ["osv"]);
        let stricter = set("api = 1\nmin_age = \"5d\"");
        let (eff, over) = stricter.overlay(Some(&repo));
        assert_eq!(over, ["min_age"]);
        assert_eq!(eff.min_age_ms(), 5 * 86_400_000);
    }

    #[test]
    fn globs_match_names() {
        assert!(glob_match("acme*", "acmeutils"));
        assert!(glob_match("acme*", "acme"));
        assert!(!glob_match("acme*", "beta"));
        assert!(glob_match("*utils", "acmeutils"));
        assert!(glob_match("a?me*", "acmex"));
        assert!(glob_match("*", ""));
        assert!(!glob_match("beta*", "acmeutils"));
    }

    fn exemption(finding: &str, adapter: Option<&str>) -> Exemption {
        exemption_of("malware", finding, adapter)
    }

    fn exemption_of(kind: &str, finding: &str, adapter: Option<&str>) -> Exemption {
        Exemption {
            id: registry_types::id::RowId::new(),
            created_at: 0,
            repo_id: registry_types::id::RepoId::new(),
            digest: Digest::from_bytes([1; 32]),
            finding_id: finding.into(),
            adapter: adapter.map(str::to_owned),
            finding_kind: Some(kind.to_owned()),
            reason: "false positive".into(),
            expires_at: i64::MAX,
            approver_kind: "user".into(),
            approver_id: Some("u".into()),
            state: "active".into(),
            ended_at: None,
            ended_by_kind: None,
            ended_by_id: None,
        }
    }

    /// AD-64 step 2 (story 3.3 crit 4): an exempted finding no longer
    /// counts, by id or alias and for the adapter it names; a malicious
    /// verdict is exempted through its malware findings, or its
    /// `<adapter>:malicious` id when it lists none.
    #[test]
    fn exemptions_drop_the_findings_they_name() {
        let req = vec!["osv".to_owned()];
        let base = set("api = 1\n[vulnerabilities]\ndeny_at = \"critical\"\n");
        let mal = [verdict(
            "osv",
            "malicious",
            json!([{ "id": "MAL-1", "kind": "malware", "severity": "critical" }]),
            1,
        )];
        let with = |ex: &'static [Exemption]| PolicyInput {
            exemptions: ex,
            ..input(&req, &mal, "p")
        };
        let by_id: &'static [Exemption] = Box::leak(Box::new([exemption("MAL-1", None)]));
        assert!(matches!(
            base.decide(&with(by_id), true),
            Outcome::Allow { .. }
        ));
        let other: &'static [Exemption] =
            Box::leak(Box::new([exemption("MAL-1", Some("guarddog"))]));
        assert!(matches!(
            base.decide(&with(other), true),
            Outcome::Quarantine { .. }
        ));
        // Alias, on a vuln that denies a new decision.
        let crit = [verdict(
            "osv",
            "findings",
            json!([vuln("1", "critical")]),
            1,
        )];
        let alias: &'static [Exemption] =
            Box::leak(Box::new([exemption_of("vuln", "CVE-1", Some("osv"))]));
        let i = PolicyInput {
            exemptions: alias,
            ..input(&req, &crit, "p")
        };
        assert!(matches!(base.decide(&i, false), Outcome::Allow { .. }));
        assert!(matches!(
            base.decide(&input(&req, &crit, "p"), false),
            Outcome::Deny { .. }
        ));
        // A malicious verdict that lists nothing.
        let bare = [verdict("osv", "malicious", json!([]), 1)];
        let q = base.decide(&input(&req, &bare, "p"), true);
        assert!(
            matches!(&q, Outcome::Quarantine { findings, .. } if findings[0].id == "osv:malicious"),
            "{q:?}"
        );
        let synthetic: &'static [Exemption] =
            Box::leak(Box::new([exemption("osv:malicious", None)]));
        let i = PolicyInput {
            exemptions: synthetic,
            ..input(&req, &bare, "p")
        };
        assert!(matches!(base.decide(&i, true), Outcome::Allow { .. }));
    }

    /// Story 3.3 review F7: an exemption granted for a vulnerability never
    /// clears a malware finding sharing its id or alias; one granted for
    /// the malware finding does (OQ-31).
    #[test]
    fn a_vulnerability_exemption_never_clears_malware() {
        let req = vec!["osv".to_owned()];
        let base = set("api = 1\n[vulnerabilities]\ndeny_at = \"critical\"\n");
        let mal = [verdict(
            "osv",
            "malicious",
            json!([{ "id": "MAL-1", "aliases": ["GHSA-1"], "kind": "malware", "severity": "critical" }]),
            1,
        )];
        let with = |ex: &'static [Exemption]| PolicyInput {
            exemptions: ex,
            ..input(&req, &mal, "p")
        };
        for (kind, finding) in [("vuln", "GHSA-1"), ("vuln", "MAL-1"), ("policy", "MAL-1")] {
            let ex: &'static [Exemption] =
                Box::leak(Box::new([exemption_of(kind, finding, Some("osv"))]));
            assert!(
                matches!(base.decide(&with(ex), true), Outcome::Quarantine { .. }),
                "{kind} {finding}"
            );
        }
        for finding in ["MAL-1", "GHSA-1"] {
            let ex: &'static [Exemption] =
                Box::leak(Box::new([exemption_of("malware", finding, Some("osv"))]));
            assert!(
                matches!(base.decide(&with(ex), true), Outcome::Allow { .. }),
                "{finding}"
            );
        }
    }

    /// Story 3.3 review F8: a stored revision's set is rebuilt as it was.
    #[test]
    fn a_normalised_set_round_trips() {
        let s = set("api = 1\nmin_age = \"3d\"\n[vulnerabilities]\ndeny_at = \"high\"\n");
        let back = PolicySet::from_normalised(s.normalised());
        assert_eq!(back.revision(), s.revision());
        assert_eq!(
            PolicySet::from_normalised(&json!({})).revision(),
            PolicySet::builtin().revision()
        );
    }

    #[test]
    fn decide_follows_the_ad64_order() {
        let req = vec!["osv".to_owned()];
        let base = set("api = 1\n[vulnerabilities]\ndeny_at = \"critical\"\n");
        // 1. Missing verdict.
        assert_eq!(base.decide(&input(&req, &[], "p"), false), Outcome::Pending);
        // 3. Malicious outranks everything.
        let mal = [verdict(
            "osv",
            "malicious",
            json!([{ "id": "MAL-1", "kind": "malware", "severity": "critical" }, vuln("1", "critical")]),
            1,
        )];
        assert!(matches!(
            base.decide(&input(&req, &mal, "p"), false),
            Outcome::Quarantine { .. }
        ));
        assert!(matches!(
            base.decide(&input(&req, &mal, "p"), true),
            Outcome::Quarantine { .. }
        ));
        // 5. A critical vuln denies a new decision; on a published one it
        // only flags by default (R5).
        let crit = [verdict(
            "osv",
            "findings",
            json!([vuln("1", "critical")]),
            1,
        )];
        match base.decide(&input(&req, &crit, "p"), false) {
            Outcome::Deny {
                rule,
                findings,
                adapters,
            } => {
                assert_eq!(rule, "vulnerabilities.deny_at");
                assert_eq!(findings[0].id, "1");
                assert_eq!(adapters, ["osv"]);
            }
            o => panic!("{o:?}"),
        }
        match base.decide(&input(&req, &crit, "p"), true) {
            Outcome::Allow { flags } => assert_eq!(flags[0].id, "1"),
            o => panic!("{o:?}"),
        }
        // An unknown severity still flags; `none` does not.
        let unknown = [verdict(
            "osv",
            "findings",
            json!([vuln("3", "unknown"), vuln("4", "none")]),
            1,
        )];
        assert!(matches!(
            PolicySet::builtin().decide(&input(&req, &unknown, "p"), false),
            Outcome::Allow { flags } if flags.len() == 1 && flags[0].id == "3"
        ));
        // The built-in default never denies a vuln: flagged.
        let high = [verdict("osv", "findings", json!([vuln("2", "high")]), 1)];
        assert!(matches!(
            PolicySet::builtin().decide(&input(&req, &high, "p"), false),
            Outcome::Allow { flags } if flags.len() == 1
        ));
        // 4. deny.findings by id or alias, published too.
        let by_alias = set("api = 1\n[deny]\nfindings = [\"CVE-2\"]");
        assert!(matches!(
            by_alias.decide(&input(&req, &high, "p"), true),
            Outcome::Deny { rule, .. } if rule == "deny.findings"
        ));
        let pkgs = set(
            "api = 1\n[deny]\npackages = [\"evil*\"]\n[allow]\npackages = [\"evil*\", \"good*\"]",
        );
        let clean = [verdict("osv", "clean", json!([]), 1)];
        assert!(
            matches!(pkgs.decide(&input(&req, &clean, "evilpkg"), false), Outcome::Deny { rule, .. } if rule == "deny.packages")
        );
        assert!(
            matches!(pkgs.decide(&input(&req, &clean, "other"), false), Outcome::Deny { rule, .. } if rule == "allow.packages")
        );
        assert!(matches!(
            pkgs.decide(&input(&req, &clean, "goodpkg"), false),
            Outcome::Allow { .. }
        ));
        // other_findings: policy and secret review by default (story 3.4
        // review F33, owner decision); a set can still deny policy.
        let pol = [verdict(
            "osv",
            "findings",
            json!([{ "id": "P", "kind": "policy", "severity": "high" }]),
            1,
        )];
        assert!(
            matches!(PolicySet::builtin().decide(&input(&req, &pol, "p"), false), Outcome::NeedsReview { rule, .. } if rule == "other_findings.policy")
        );
        let strict = set("api = 1\n[other_findings]\npolicy = \"deny\"");
        assert!(
            matches!(strict.decide(&input(&req, &pol, "p"), false), Outcome::Deny { rule, .. } if rule == "other_findings.policy")
        );
        let sec = [verdict(
            "osv",
            "findings",
            json!([{ "id": "S", "kind": "secret", "severity": "high" }]),
            1,
        )];
        assert!(
            matches!(PolicySet::builtin().decide(&input(&req, &sec, "p"), false), Outcome::NeedsReview { rule, .. } if rule == "other_findings.secret")
        );
        // An undescribed `findings` verdict fails closed: a policy
        // finding, held for review by default, denied where policy is.
        let bare = [verdict("osv", "findings", json!([]), 1)];
        assert!(matches!(
            PolicySet::builtin().decide(&input(&req, &bare, "p"), false),
            Outcome::NeedsReview { .. }
        ));
        assert!(matches!(
            strict.decide(&input(&req, &bare, "p"), false),
            Outcome::Deny { .. }
        ));
        // 6. Minimum age before review; 7. review scopes.
        let aged = set("api = 1\nmin_age = \"3d\"\n[review]\npackages = [\"acme*\"]");
        let young = PolicyInput {
            now: 86_400_000,
            ..input(&req, &clean, "acmeutils")
        };
        assert_eq!(
            aged.decide(&young, false),
            Outcome::Wait {
                until: 3 * 86_400_000
            }
        );
        assert!(
            matches!(aged.decide(&input(&req, &clean, "acmeutils"), false), Outcome::NeedsReview { rule, .. } if rule == "review.packages")
        );
        assert!(
            matches!(aged.decide(&input(&req, &clean, "other"), false), Outcome::Allow { flags } if flags.is_empty())
        );
        // A published decision is never sent back to wait or review.
        assert!(matches!(aged.decide(&young, true), Outcome::Allow { .. }));
        // An advisory (not required) adapter does not count.
        let advisory = [clean[0].clone(), verdict("x", "malicious", json!([]), 2)];
        assert!(matches!(
            base.decide(&input(&req, &advisory, "p"), false),
            Outcome::Allow { .. }
        ));
        // The latest completed verdict wins.
        let later = [crit[0].clone(), verdict("osv", "clean", json!([]), 5)];
        assert!(matches!(
            base.decide(&input(&req, &later, "p"), false),
            Outcome::Allow { .. }
        ));
        // on_published = quarantine with deny_at = never: any vuln.
        let strict = set("api = 1\n[vulnerabilities]\non_published = \"quarantine\"");
        assert!(
            matches!(strict.decide(&input(&req, &high, "p"), true), Outcome::Deny { rule, .. } if rule == "vulnerabilities.on_published")
        );
        assert!(matches!(
            strict.decide(&input(&req, &high, "p"), false),
            Outcome::Allow { .. }
        ));
    }

    /// Review R10: a duration whose last character is multibyte is
    /// `policy.invalid`, never a panic.
    #[test]
    fn a_multibyte_duration_is_invalid_not_a_panic() {
        for text in ["3日", "1ч", "é", "3hé"] {
            assert_eq!(duration_ms(text), None, "{text}");
            let e = Stated::parse(&format!("api = 1\nmin_age = \"{text}\"")).unwrap_err();
            assert_eq!(e.code, RegistryCode::PolicyInvalid, "{text}");
            assert_eq!(e.detail.unwrap()["field"], "min_age");
            let e =
                Stated::parse(&format!("api = 1\n[exemptions]\nmax_ttl = \"{text}\"")).unwrap_err();
            assert_eq!(e.detail.unwrap()["field"], "exemptions.max_ttl");
        }
        assert_eq!(duration_ms("2d"), Some(48 * HOUR_MS));
        assert_eq!(duration_ms("5h"), Some(5 * HOUR_MS));
        assert_eq!(duration_ms("h"), None);
    }

    /// Review R53 (AD-64 step 5): `other_findings = deny` denies a new
    /// decision; on a published one only `on_published` applies.
    #[test]
    fn other_findings_deny_only_new_decisions() {
        let req = vec!["osv".to_owned()];
        let deny = set("api = 1\n[other_findings]\nsecret = \"deny\"");
        let sec = [verdict(
            "osv",
            "findings",
            json!([{ "id": "S", "kind": "secret", "severity": "high" }]),
            1,
        )];
        assert!(matches!(
            deny.decide(&input(&req, &sec, "p"), false),
            Outcome::Deny { rule, .. } if rule == "other_findings.secret"
        ));
        assert!(matches!(
            deny.decide(&input(&req, &sec, "p"), true),
            Outcome::Allow { flags } if flags.is_empty()
        ));
        // The default `policy = deny` on a published file: allowed too.
        let pol = [verdict(
            "osv",
            "findings",
            json!([{ "id": "P", "kind": "policy", "severity": "high" }]),
            1,
        )];
        assert!(matches!(
            PolicySet::builtin().decide(&input(&req, &pol, "p"), true),
            Outcome::Allow { .. }
        ));
    }

    /// Review R68 (G9): the set-valued deny/review keys narrow as
    /// supersets, and `malicious.action` is fixed.
    #[test]
    fn set_valued_keys_narrow_as_supersets() {
        let org = set(
            "api = 1\n[deny]\nfindings = [\"CVE-1\"]\npackages = [\"evil*\"]\n[review]\npackages = [\"acme*\"]\n",
        );
        for (t, field) in [
            ("[deny]\nfindings = []", "deny.findings"),
            ("[deny]\nfindings = [\"CVE-2\"]", "deny.findings"),
            ("[deny]\npackages = []", "deny.packages"),
            ("[review]\npackages = []", "review.packages"),
            ("[review]\npackages = [\"beta*\"]", "review.packages"),
        ] {
            let s = Stated::parse(&format!("api = 1\n{t}")).unwrap();
            let w = org.widenings(&s);
            assert_eq!(w.len(), 1, "{t}");
            assert_eq!(w[0].field, field, "{t}");
        }
        for t in [
            "[deny]\nfindings = [\"CVE-1\", \"CVE-2\"]",
            "[deny]\npackages = [\"evil*\", \"bad*\"]",
            "[review]\npackages = [\"acme*\", \"beta*\"]",
            "[malicious]\naction = \"quarantine\"",
        ] {
            let s = Stated::parse(&format!("api = 1\n{t}")).unwrap();
            assert!(org.widenings(&s).is_empty(), "{t}");
        }
        // The overlay keeps the repository's superset.
        let repo = Stated::parse("api = 1\n[deny]\nfindings = [\"CVE-1\", \"CVE-2\"]").unwrap();
        let (eff, over) = org.overlay(Some(&repo));
        assert!(over.is_empty());
        assert_eq!(eff.list("deny.findings"), ["CVE-1", "CVE-2"]);
        // `malicious.action` is fixed: nothing else parses, and the
        // narrowing check compares it for equality.
        assert!(at_least_as_strict(
            "malicious.action",
            &json!("quarantine"),
            &json!("quarantine")
        ));
        assert!(!at_least_as_strict(
            "malicious.action",
            &json!("quarantine"),
            &json!("flag")
        ));
    }

    /// Review F10: globs are normalised as the type normalises names.
    #[test]
    fn globs_are_normalised_like_names() {
        let pep503 = |n: &str| -> Option<String> {
            Some(
                n.to_ascii_lowercase()
                    .split(['_', '.', '-'])
                    .collect::<Vec<_>>()
                    .join("-"),
            )
        };
        assert_eq!(normalise_glob("Evil_Pkg", pep503), "evil-pkg");
        assert_eq!(normalise_glob("evil_*_x?", pep503), "evil-*-x?");
        assert_eq!(normalise_glob("ABC*", |_| None), "abc*");
        let deny = set("api = 1\n[deny]\npackages = [\"evil_pkg\"]");
        let req = vec!["osv".to_owned()];
        let clean = [verdict("osv", "clean", json!([]), 1)];
        let norm = |g: &str| normalise_glob(g, pep503);
        let i = PolicyInput {
            glob: &norm,
            ..input(&req, &clean, "evil-pkg")
        };
        assert!(
            matches!(deny.decide(&i, false), Outcome::Deny { rule, .. } if rule == "deny.packages")
        );
        assert!(matches!(
            deny.decide(&input(&req, &clean, "evil-pkg"), false),
            Outcome::Allow { .. }
        ));
    }

    const ALLOW: &str = "policy(api = 1)\ndef decide(ctx):\n    return allow\n";
    const DENY: &str = "policy(api = 1)\ndef decide(ctx):\n    return deny\n";

    fn with_script(extra: &str, script: &str) -> Stated {
        Stated::parse(&format!(
            "api = 1\n{extra}\n[decide]\nscript = '''{script}'''\n"
        ))
        .unwrap()
    }

    #[test]
    fn a_decide_script_is_part_of_the_revision() {
        let plain = PolicySet::org(Some(&Stated::parse("api = 1").unwrap()));
        // A set without a script keeps the revision it had before E04.
        assert_eq!(plain.revision(), PolicySet::builtin().revision());
        assert!(plain.normalised().get("decide").is_none());
        let a = PolicySet::org(Some(&with_script("", ALLOW)));
        let b = PolicySet::org(Some(&with_script("", DENY)));
        assert_ne!(a.revision(), plain.revision());
        assert_ne!(a.revision(), b.revision());
        let d = a.decide_script().unwrap();
        assert_eq!(d.digest, script_digest(ALLOW));
        assert_eq!(&*d.script, ALLOW);
        assert_eq!(
            a.normalised()["decide"]["digest"],
            json!(script_digest(ALLOW))
        );
        assert_eq!(a.normalised()["decide"]["script"], json!(ALLOW));
        // The same script gives the same revision.
        assert_eq!(
            a.revision(),
            PolicySet::org(Some(&with_script("", ALLOW))).revision()
        );
    }

    #[test]
    fn a_repository_script_only_narrows() {
        let none = PolicySet::org(Some(&Stated::parse("api = 1").unwrap()));
        let org = PolicySet::org(Some(&with_script("", ALLOW)));
        // The organisation has none: the repository's applies.
        assert!(none.widenings(&with_script("", DENY)).is_empty());
        let (eff, over) = none.overlay(Some(&with_script("", DENY)));
        assert_eq!(eff.decide_script().unwrap().digest, script_digest(DENY));
        assert!(over.is_empty());
        // The same script as the organisation's narrows; another widens.
        assert!(
            org.widenings(&with_script("min_age = \"1h\"", ALLOW))
                .is_empty()
        );
        let w = org.widenings(&with_script("", DENY));
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].field, "decide");
        assert_eq!(w[0].org_value, json!(script_digest(ALLOW)));
        // An organisation change wins over a stale repository script.
        let (eff, over) = org.overlay(Some(&with_script("", DENY)));
        assert_eq!(eff.decide_script().unwrap().digest, script_digest(ALLOW));
        assert_eq!(over, vec!["decide".to_owned()]);
        // A repository set without a script inherits the organisation's.
        let (eff, _) = org.overlay(Some(&Stated::parse("api = 1").unwrap()));
        assert_eq!(eff.decide_script().unwrap().digest, script_digest(ALLOW));
        // The same script, its table stating `api` or not, is the same
        // script: no widening, not overridden (review B21).
        let with_api = Stated::parse(&format!(
            "api = 1\n[decide]\napi = 1\nscript = '''{ALLOW}'''\n"
        ))
        .unwrap();
        assert!(org.widenings(&with_api).is_empty());
        let (_, over) = org.overlay(Some(&with_api));
        assert!(over.is_empty(), "{over:?}");
        let org_api = PolicySet::org(Some(&with_api));
        assert!(org_api.widenings(&with_script("", ALLOW)).is_empty());
    }

    /// Review F6: machine-fault retries back off 30 s, 1, 2, 4, 8 min.
    #[test]
    fn machine_retries_back_off_by_doubling() {
        let d: Vec<Millis> = (1..=MACHINE_RETRIES).map(machine_retry_delay).collect();
        assert_eq!(d, vec![30_000, 60_000, 120_000, 240_000, 480_000]);
    }

    /// Review F8 (owner decision): callers who are not installation
    /// admins see a script's digest and api, never its text.
    #[test]
    fn without_the_script_only_digest_and_api_remain() {
        let script = "policy(api = 1)\n\ndef decide(ctx):\n    return allow\n";
        let text = format!("api = 1\nmin_age = \"1h\"\n[decide]\nscript = '''\n{script}'''\n");
        let set = PolicySet::org(Some(&Stated::parse(&text).unwrap()));
        let v = without_script(set.normalised());
        assert_eq!(
            v["decide"],
            json!({ "digest": script_digest(script), "api": 1 })
        );
        assert_eq!(v["min_age"], set.normalised()["min_age"]);
        assert!(!v.to_string().contains("return allow"));
        assert_eq!(declared_api("  policy( api=2 )\n"), Some(2));
        assert_eq!(declared_api("def decide(ctx):\n"), None);
        let plain = PolicySet::org(None);
        assert_eq!(without_script(plain.normalised()), *plain.normalised());
    }

    #[test]
    fn only_a_deterministic_limit_breach_may_reject() {
        // ADR-003 ruling 9: the operator's fault (a script error, a bad
        // result, a script that no longer loads) and the machine's never
        // leave a `rejected` decision; a ticks, heap or result breach may.
        assert!(fault_rejects("ext.limit_exceeded", false));
        assert!(!fault_rejects("ext.limit_exceeded", true));
        for code in ["ext.script_error", "ext.bad_result", "request.busy"] {
            assert!(!fault_rejects(code, false), "{code}");
            assert!(!fault_rejects(code, true), "{code}");
        }
    }

    fn outcomes() -> Vec<Outcome> {
        let f = FindingRef {
            adapter: "osv".into(),
            id: "X".into(),
            aliases: vec![],
            kind: "vuln".into(),
            severity: "low".into(),
        };
        vec![
            Outcome::Pending,
            Outcome::Wait { until: 5 },
            Outcome::Quarantine {
                adapters: vec!["osv".into()],
                findings: vec![f.clone()],
            },
            Outcome::Deny {
                rule: "deny.packages".into(),
                adapters: vec![],
                findings: vec![],
            },
            Outcome::NeedsReview {
                rule: "review.packages".into(),
                findings: vec![],
                flags: vec![],
            },
            Outcome::Allow { flags: vec![f] },
        ]
    }

    fn answers() -> Vec<Result<ScriptAnswer, ScriptFault>> {
        let fault = |transient| ScriptFault {
            code: "ext.script_error".into(),
            message: "decide: boom".into(),
            transient,
        };
        vec![
            Ok(ScriptAnswer::Allow),
            Ok(ScriptAnswer::NeedsReview),
            Ok(ScriptAnswer::Deny),
            Err(fault(false)),
            Err(fault(true)),
        ]
    }

    /// Every pair of declarative outcome and script answer: only `Allow`
    /// moves, and only to itself, `NeedsReview`, `Deny` or `Failed`; the
    /// flags survive a tightening to review (AD-10, never looser).
    #[test]
    fn a_script_only_tightens_an_allow() {
        for o in outcomes() {
            for a in answers() {
                let out = refine(o.clone(), a.clone());
                match (&o, &a) {
                    (Outcome::Allow { flags }, Ok(ScriptAnswer::Allow)) => {
                        assert_eq!(
                            out,
                            Outcome::Allow {
                                flags: flags.clone()
                            }
                        );
                    }
                    (Outcome::Allow { flags }, Ok(ScriptAnswer::NeedsReview)) => {
                        assert_eq!(
                            out,
                            Outcome::NeedsReview {
                                rule: DECIDE_RULE.into(),
                                findings: vec![],
                                flags: flags.clone()
                            }
                        );
                    }
                    (Outcome::Allow { .. }, Ok(ScriptAnswer::Deny)) => {
                        assert!(matches!(&out, Outcome::Deny { rule, .. } if rule == DECIDE_RULE));
                    }
                    (Outcome::Allow { .. }, Err(f)) => {
                        assert_eq!(
                            out,
                            Outcome::Failed {
                                code: f.code.clone(),
                                problem: f.message.clone(),
                                transient: f.transient
                            }
                        );
                    }
                    _ => assert_eq!(out, o, "{a:?} moved a non-allow outcome"),
                }
            }
        }
    }

    #[test]
    fn the_context_holds_verdicts_facts_and_exemptions_only() {
        let old = verdict("osv", "findings", json!([vuln("1", "high")]), 1);
        let newer = verdict("osv", "clean", json!([]), 2);
        let mut failed = verdict("stub", "clean", json!([]), 3);
        failed.status = "failed".into();
        let stub = verdict("stub", "findings", json!([vuln("2", "LOW")]), 1);
        // `other` is not required here (advisory, or another
        // repository's): its verdict is not this policy's to see.
        let other = verdict("other", "findings", json!([vuln("3", "high")]), 4);
        let ctx = decide_ctx(
            &["osv".to_owned(), "stub".to_owned()],
            &[old, stub, newer, failed, other],
            &json!({ "purl": "pkg:generic/a@1", "licence": "MIT" }),
            &[],
            false,
        );
        let keys: Vec<&String> = ctx.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            ["api", "exemptions", "facts", "published", "verdicts"]
        );
        assert_eq!(ctx["published"], false);
        assert_eq!(
            ctx["verdicts"],
            json!([
                { "adapter": "osv", "verdict": "clean", "findings": [] },
                { "adapter": "stub", "verdict": "findings", "findings": [
                    { "id": "2", "aliases": ["CVE-2"], "kind": "vuln", "severity": "low" }
                ] },
            ])
        );
        assert_eq!(ctx["facts"]["licence"], "MIT");
        assert_eq!(ctx["exemptions"], json!([]));
        assert_eq!(
            decide_ctx(&[], &[], &Value::Null, &[], false)["facts"],
            json!({})
        );
    }

    /// Story 4.3 crit 4 for the policy ctx: the keys of the dict a
    /// `decide()` script receives (ctx, a verdict, a finding) are the ones
    /// recorded for each policy api in api-surface.json; a key removed
    /// here fails, and a new one must be recorded.
    #[test]
    fn the_decide_ctx_keys_are_the_recorded_ones() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/extension-kit/api-surface.json");
        let recorded: Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let ctx = decide_ctx(
            &["osv".to_owned()],
            &[verdict("osv", "findings", json!([vuln("1", "high")]), 1)],
            &json!({}),
            &[],
            false,
        );
        let keys = |v: &Value| -> Value {
            let mut k: Vec<&String> = v.as_object().unwrap().keys().collect();
            k.sort();
            json!(k)
        };
        let observed = json!({
            "ctx": keys(&ctx),
            "verdict": keys(&ctx["verdicts"][0]),
            "finding": keys(&ctx["verdicts"][0]["findings"][0]),
        });
        for p in recorded["policy"].as_array().unwrap() {
            assert_eq!(p["inputs"], observed, "policy api {}", p["api"]);
        }
    }

    /// Story 3.3 meets 4.4: `ctx.exemptions` holds the active exemptions
    /// passed in, by finding, adapter and kind only (no reason, approver
    /// or expiry), sorted and without duplicates.
    #[test]
    fn the_context_shows_the_exemptions_that_apply() {
        let ctx = decide_ctx(
            &[],
            &[],
            &Value::Null,
            &[
                exemption_of("vuln", "GHSA-2", None),
                exemption("CVE-1", Some("osv")),
                exemption_of("vuln", "GHSA-2", None),
            ],
            false,
        );
        assert_eq!(
            ctx["exemptions"],
            json!([
                { "id": "CVE-1", "adapter": "osv", "kind": "malware" },
                { "id": "GHSA-2", "adapter": null, "kind": "vuln" },
            ])
        );
    }
}

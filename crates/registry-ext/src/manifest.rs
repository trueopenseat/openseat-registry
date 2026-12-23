//! The declaration a script makes with `repo_type(...)`: the manifest, the
//! route table and the name rule. Everything here is data the host
//! evaluates natively, so serving a request never runs Starlark (AD-13).

use openseat_starlark_host::Json;
use registry_repo::types::{
    Aggregate, BlobChoice, FormFields, Manifest, Method, ParamDecl, ParamForm, Preference, Route,
    RouteKind, SidecarDecl, UaRule, Variant, default_hold, segment_is_valid,
};

/// The api versions a host runs: N and N−1 (AD-11; host-api-v1
/// Versioning). A script declaring any other api is refused at load with
/// `ext.api_unsupported`, naming [`Apis::supported`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Apis {
    n: u64,
    oldest: u64,
    /// Host functions api `.1` and later no longer have (a removal is
    /// what makes a new api; scripts at an earlier api keep them).
    removed: &'static [(&'static str, u64)],
}

impl Apis {
    /// Host API of this release: api 1, the first, so N−1 is empty.
    pub const HOST: Apis = Apis {
        n: 1,
        oldest: 1,
        removed: &[],
    };

    /// Policy API of this release (policy-api-v1.md): api 1.
    pub const POLICY: Apis = Apis {
        n: 1,
        oldest: 1,
        removed: &[],
    };

    /// A test-only host at api 2 with api 1 as N−1 (story 4.3): what the
    /// host runs once a v2 exists. Its api 2 drops `archive.list`, the
    /// all-or-nothing listing `archive.entries` replaced, so an api-1
    /// script that still uses it proves N−1 is served on its own terms.
    #[cfg(feature = "test-fixtures")]
    pub const TEST_PAIR: Apis = Apis {
        n: 2,
        oldest: 1,
        removed: &[("archive.list", 2)],
    };

    /// N, the newest api.
    pub fn n(&self) -> u64 {
        self.n
    }

    /// The apis run, oldest first.
    pub fn supported(&self) -> Vec<u64> {
        (self.oldest..=self.n).collect()
    }

    pub fn runs(&self, api: u64) -> bool {
        (self.oldest..=self.n).contains(&api)
    }

    /// Whether a script at `api` lacks host function `name`.
    pub fn removed_at(&self, name: &str, api: u64) -> bool {
        self.removed
            .iter()
            .any(|(n, since)| *n == name && api >= *since)
    }

    /// The refusal of a script declaring `api`.
    pub fn refusal(&self, what: &str, api: impl std::fmt::Display) -> String {
        format!(
            "ext.api_unsupported: {what} api {api} is not supported; this host runs api {:?}",
            self.supported()
        )
    }
}

/// The keyword arguments of `repo_type(...)` (host-api-v1 Manifest).
pub const MANIFEST_KEYS: &[&str] = &[
    "name",
    "api",
    "media_types",
    "purl_type",
    "names",
    "routes",
    "aggregates",
    "variants",
    "redirect_unnormalised",
    "sidecars",
    "params",
    "family",
];
/// The keys of `names = {...}`.
/// `namespace`: story 10.2 (MCP registry names, `io.github.acme/weather`).
pub const NAME_KEYS: &[&str] = &["lowercase", "max_len", "extra", "code", "namespace"];
/// The keys a route may have (`key` with `index_doc`, `name` with
/// `json_api`, `filename` with `blob` and `upload`: story 5.1, `form` with
/// `form_upload`; `package` with `index_doc`, `blob` and `upload`: E08
/// story 8.1, and `json_api`: story 10.2).
pub const ROUTE_KEYS: &[&str] = &[
    "method", "pattern", "kind", "key", "name", "filename", "form", "headers", "prefer", "package",
];
/// The keys of one preference of a `blob` route's `prefer` list (story
/// 5.3): a `User-Agent` rule and the file, headers and demand it names.
pub const PREFER_KEYS: &[&str] = &["user_agent", "filename", "headers", "demand"];
/// The keys of a repository parameter (story 5.2, `params = [...]`).
pub const PARAM_KEYS: &[&str] = &["name", "form"];
/// The keys of an aggregate root document (story 5.1, `aggregates = [...]`).
/// `prefix` and `suffix` (story 10.1) frame the joined parts.
pub const AGGREGATE_KEYS: &[&str] = &[
    "key",
    "gzip_key",
    "media_type",
    "separator",
    "prefix",
    "suffix",
    "max_bytes",
];
/// The longest `prefix` or `suffix` of an aggregate.
pub const MAX_AGGREGATE_FRAME: usize = 4096;
/// The route kinds.
pub const ROUTE_KINDS: &[&str] = &[
    "index_doc",
    "blob",
    "upload",
    "json_api",
    "form_upload",
    "provenance",
    "git",
];
/// The endpoints a `git` route may be (story 10.3): the last segments of
/// its pattern, with the method each takes. `git-receive-pack` is
/// declared to be refused: the host never accepts a push.
pub const GIT_ENDPOINTS: &[(&str, &str)] = &[
    ("info/refs", "GET"),
    ("git-upload-pack", "POST"),
    ("git-receive-pack", "POST"),
];
/// The route methods.
pub const ROUTE_METHODS: &[&str] = &["GET", "PUT", "POST"];

/// How a type normalises package names, declared, never scripted: names
/// are normalised on every request path and allowlist check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameRule {
    pub lowercase: bool,
    pub max_len: usize,
    /// Characters allowed besides ASCII letters and digits (never first).
    pub extra: String,
    /// The refusal code (`<type>.invalid_name` unless declared).
    pub code: String,
    /// A namespaced rule (story 10.2): every name is `<namespace>/<name>`
    /// with exactly one `/`; the namespace holds ASCII letters, digits and
    /// these characters (never first), the name part follows `extra`.
    /// `max_len` bounds the whole name. `None`: no `/` is ever valid.
    pub namespace: Option<String>,
}

impl NameRule {
    pub fn normalise(&self, raw: &str) -> Option<String> {
        let n = if self.lowercase {
            raw.to_ascii_lowercase()
        } else {
            raw.to_owned()
        };
        let part = |p: &str, extra: &str| {
            !p.is_empty()
                && p.as_bytes()[0].is_ascii_alphanumeric()
                && p.bytes().all(|b| {
                    (if self.lowercase {
                        b.is_ascii_lowercase() || b.is_ascii_digit()
                    } else {
                        b.is_ascii_alphanumeric()
                    }) || extra.as_bytes().contains(&b)
                })
        };
        let ok = n.len() <= self.max_len
            && match &self.namespace {
                None => part(&n, &self.extra),
                Some(ns_extra) => n
                    .split_once('/')
                    .is_some_and(|(ns, name)| part(ns, ns_extra) && part(name, &self.extra)),
            };
        ok.then_some(n)
    }

    /// The rule in words, for a refusal's message (code review 10.2 F292,
    /// F293: a refusal names the rule it applies).
    pub fn describe(&self) -> String {
        let letters = if self.lowercase {
            "ASCII lowercase letters a-z"
        } else {
            "ASCII letters"
        };
        let part = |extra: &str| {
            if extra.is_empty() {
                format!("{letters} and digits")
            } else {
                format!("{letters}, digits and `{extra}`")
            }
        };
        let never_first = |extra: &str| {
            let chars: Vec<String> = extra.chars().map(|c| format!("`{c}`")).collect();
            match chars.len() {
                0 => String::new(),
                1 => format!(", never with {}", chars[0]),
                n => format!(
                    ", never with {} or {}",
                    chars[..n - 1].join(", "),
                    chars[n - 1]
                ),
            }
        };
        match &self.namespace {
            None => format!(
                "a name is at most {} {}, starting with a letter or digit{}",
                self.max_len,
                part(&self.extra),
                never_first(&self.extra)
            ),
            Some(ns) => {
                let mut all: Vec<char> = ns.chars().chain(self.extra.chars()).collect();
                all.sort_unstable();
                all.dedup();
                let all: String = all.into_iter().collect();
                format!(
                    "a name is `<namespace>/<name>`, at most {} characters: the namespace of {}, \
                     the name of {}; each part starts with a letter or digit{}",
                    self.max_len,
                    part(ns),
                    part(&self.extra),
                    never_first(&all)
                )
            }
        }
    }
}

/// Why a declaration was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It declares an api the host does not run.
    Api(u64, String),
    Invalid(String),
}

impl From<String> for Refused {
    fn from(m: String) -> Self {
        Refused::Invalid(m)
    }
}

impl From<&str> for Refused {
    fn from(m: &str) -> Self {
        Refused::Invalid(m.to_owned())
    }
}

impl Refused {
    pub fn message(&self) -> &str {
        match self {
            Refused::Api(_, m) | Refused::Invalid(m) => m,
        }
    }
}

/// A parsed declaration.
pub struct Declared {
    pub manifest: Manifest,
    pub routes: Vec<Route>,
    pub names: NameRule,
    /// Story 10.3: the family the type is a format of (`agent-plugin`):
    /// a repository of the family names it in `config.format`.
    pub family: Option<String>,
}

fn str_of<'a>(d: &'a serde_json::Map<String, Json>, key: &str) -> Result<&'a str, String> {
    d.get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| format!("repo_type(): `{key}` must be a string"))
}

fn is_type_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Refuses a key of `d` outside `keys`: a key the host does not know is
/// refused, so a newer script fails closed on an older host.
fn known_keys(d: &serde_json::Map<String, Json>, what: &str, keys: &[&str]) -> Result<(), String> {
    match d.keys().find(|k| !keys.contains(&k.as_str())) {
        Some(k) => Err(format!("repo_type(): {what} has no key `{k}`")),
        None => Ok(()),
    }
}

/// The placeholders a route may use.
/// `{snapshot}` (story 5.3) is the host's: `latest` or a date names the
/// view, as `@date` does.
const PLACEHOLDERS: &[&str] = &["{package}", "{version}", "{filename}", "{snapshot}"];

/// Checks a route pattern: relative, and each placeholder a lowercase name
/// (story 5.1: the native `cran` type's `{target}` and `{rminor}`), alone
/// in its segment or with text between it and the next.
fn check_pattern(pattern: &str) -> Result<(), String> {
    check_template(pattern, true)
}

/// Checks a `blob` or `upload` route's `filename` template: relative, its
/// segments neither empty nor `.` or `..`, each a valid template over the
/// route's own placeholders. A stored file name never climbs out of, or
/// lands beside, another package's names.
fn check_filename(pattern: &str, f: &str, package_template: bool) -> Result<(), String> {
    let mut declared = holes(pattern);
    if package_template {
        declared.push("package");
    }
    let refuse = |why: &str| Err(format!("repo_type(): route `{pattern}`: `filename` {why}"));
    if f.is_empty() || f.starts_with('/') {
        return refuse("must be a relative template");
    }
    for seg in f.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\\') {
            return refuse("may not hold an empty, `.` or `..` segment");
        }
        if !segment_is_valid(seg) {
            return refuse("must separate its placeholders by text");
        }
    }
    if holes(f).iter().any(|h| !declared.contains(h)) {
        return refuse("may use only the route's placeholders");
    }
    if !declared.contains(&"package") || !declared.contains(&"version") {
        return Err(format!(
            "repo_type(): route `{pattern}` with a `filename` needs {{package}} and {{version}}"
        ));
    }
    Ok(())
}

/// A route's `package` template (E08 story 8.1): a template over the
/// pattern's own placeholders, for a pattern that does not hold
/// `{package}` itself. The host fills it into the `package` parameter.
fn package_template(pattern: &str, v: Option<&Json>) -> Result<Option<String>, String> {
    let t = match v {
        None | Some(Json::Null) => return Ok(None),
        Some(Json::String(t)) => t,
        Some(_) => return Err("repo_type(): `package` must be a string".to_owned()),
    };
    let declared = holes(pattern);
    let refuse = |why: &str| Err(format!("repo_type(): route `{pattern}`: `package` {why}"));
    if declared.contains(&"package") {
        return refuse("is the pattern's own `{package}` already");
    }
    if t.is_empty() || holes(t).is_empty() || !t.split('/').all(segment_is_valid) {
        return refuse("must be a template over the route's placeholders");
    }
    if holes(t).iter().any(|h| !declared.contains(h)) {
        return refuse("may use only the route's placeholders");
    }
    Ok(Some(t.clone()))
}

/// Checks a route pattern or an aggregate key: relative, and every
/// placeholder one of [`PLACEHOLDERS`] (any lowercase name with `any_name`:
/// an aggregate key's own, filled from its parts), alone in its segment or
/// with text between it and the next (story 5.1:
/// `{package}_{version}.tar.gz`).
fn check_template(pattern: &str, any_name: bool) -> Result<(), String> {
    if pattern.starts_with('/') || pattern.split('/').any(|s| s == "..") {
        return Err(format!("repo_type(): route `{pattern}` must be relative"));
    }
    for seg in pattern.split('/') {
        if !(seg.contains('{') || seg.contains('}')) || PLACEHOLDERS.contains(&seg) {
            continue;
        }
        let names_ok = holes(seg).iter().all(|n| {
            PLACEHOLDERS.contains(&format!("{{{n}}}").as_str())
                || (any_name
                    && !n.is_empty()
                    && n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        });
        if !segment_is_valid(seg) || !names_ok {
            return Err(format!(
                "repo_type(): route `{pattern}`: `{seg}` is not a lowercase placeholder such as {}, nor text with them separated by text",
                PLACEHOLDERS.join(", ")
            ));
        }
    }
    Ok(())
}

/// A dict of text to text (`headers`, `demand`), in key order.
fn text_pairs(v: Option<&Json>, what: &str) -> Result<Vec<(String, String)>, String> {
    match v {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Object(m)) => m
            .iter()
            .map(|(k, v)| match v {
                Json::String(t) => Ok((k.clone(), t.clone())),
                _ => Err(format!("repo_type(): `{what}` values must be strings")),
            })
            .collect(),
        Some(_) => Err(format!("repo_type(): `{what}` must be a dict")),
    }
}

/// A `blob` route with `prefer` (story 5.3; host-api-v1 blob
/// preferences): its `filename` (needed) is the file served when no
/// preference applies or its file is missing; each preference names a
/// `User-Agent` rule, a file template over the pattern's placeholders and
/// the rule's captures, response headers and the demand recorded when it
/// falls back.
fn blob_choice(pattern: &str, r: &serde_json::Map<String, Json>) -> Result<BlobChoice, String> {
    let filename = match r.get("filename") {
        Some(Json::String(f)) => f.clone(),
        _ => {
            return Err(format!(
                "repo_type(): route `{pattern}`: `prefer` needs a `filename` template"
            ));
        }
    };
    check_filename(pattern, &filename, r.get("package").is_some())?;
    let list = r
        .get("prefer")
        .and_then(Json::as_array)
        .ok_or("repo_type(): `prefer` must be a list of dicts")?;
    if list.len() > 16 {
        return Err("repo_type(): `prefer` holds at most 16 preferences".to_owned());
    }
    let mut prefer = Vec::new();
    for p in list {
        let p = p
            .as_object()
            .ok_or("repo_type(): each preference is a dict")?;
        known_keys(p, "a preference", PREFER_KEYS)?;
        let user_agent = UaRule::new(str_of(p, "user_agent")?)
            .map_err(|e| format!("repo_type(): route `{pattern}`: {e}"))?;
        prefer.push(Preference {
            user_agent,
            filename: str_of(p, "filename")?.to_owned(),
            headers: text_pairs(p.get("headers"), "headers")?,
            demand: text_pairs(p.get("demand"), "demand")?,
        });
    }
    let c = BlobChoice {
        filename,
        headers: text_pairs(r.get("headers"), "headers")?,
        prefer,
    };
    c.check(pattern).map_err(|e| format!("repo_type(): {e}"))?;
    Ok(c)
}

/// The placeholder names of a template, in order.
fn holes(template: &str) -> Vec<&str> {
    template
        .split('{')
        .skip(1)
        .filter_map(|p| p.split_once('}').map(|(n, _)| n))
        .collect()
}

/// Checks `params = [...]` (story 5.2, host-api-v1 `params`): each a
/// lowercase name that is none of the host's own placeholders, declared
/// once, with a known form.
fn params(list: Option<&Json>) -> Result<Vec<ParamDecl>, String> {
    let Some(list) = list.filter(|l| !l.is_null()) else {
        return Ok(Vec::new());
    };
    let list = list
        .as_array()
        .ok_or("repo_type(): `params` must be a list of dicts")?;
    let mut out: Vec<ParamDecl> = Vec::new();
    for p in list {
        let p = p.as_object().ok_or("repo_type(): each param is a dict")?;
        known_keys(p, "a param", PARAM_KEYS)?;
        let name = str_of(p, "name")?;
        let lowercase = name.len() <= 32
            && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
            && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        if !lowercase || PLACEHOLDERS.contains(&format!("{{{name}}}").as_str()) {
            return Err(format!(
                "repo_type(): param `{name}` must be a lowercase name, starting with a letter, other than package, version and filename"
            ));
        }
        if out.iter().any(|d| d.name == name) {
            return Err(format!("repo_type(): param `{name}` is declared twice"));
        }
        let form = str_of(p, "form")?;
        let form = ParamForm::parse(form)
            .ok_or_else(|| format!("repo_type(): param form `{form}` is not minor_version"))?;
        out.push(ParamDecl {
            name: name.to_owned(),
            form,
        });
    }
    Ok(out)
}

/// Checks `aggregates = [...]` (story 5.1, host-api-v1 `aggregates`).
fn aggregates(list: Option<&Json>) -> Result<Vec<Aggregate>, String> {
    let Some(list) = list else {
        return Ok(Vec::new());
    };
    let list = list
        .as_array()
        .ok_or("repo_type(): `aggregates` must be a list of dicts")?;
    let mut out = Vec::new();
    for a in list {
        let a = a
            .as_object()
            .ok_or("repo_type(): each aggregate is a dict")?;
        known_keys(a, "an aggregate", AGGREGATE_KEYS)?;
        let key = str_of(a, "key")?.to_owned();
        check_template(&key, true)?;
        if key.is_empty() || key.contains("{package}") {
            return Err(format!(
                "repo_type(): aggregate `{key}` must be a root key (no {{package}})"
            ));
        }
        let gzip_key = match a.get("gzip_key") {
            None | Some(Json::Null) => None,
            Some(Json::String(g)) => {
                check_template(g, true)?;
                if holes(g) != holes(&key) || *g == key {
                    return Err(format!(
                        "repo_type(): aggregate `{key}`: `gzip_key` must be another key with the same placeholders"
                    ));
                }
                Some(g.clone())
            }
            Some(_) => return Err("repo_type(): `gzip_key` must be a string".to_owned()),
        };
        let text = |name: &str, max: usize| match a.get(name) {
            None | Some(Json::Null) => Ok(String::new()),
            Some(Json::String(s)) if s.len() <= max => Ok(s.clone()),
            Some(Json::String(_)) => Err(format!(
                "repo_type(): aggregate `{key}`: `{name}` is longer than {max} bytes"
            )),
            Some(_) => Err(format!("repo_type(): `{name}` must be a string")),
        };
        let separator = text("separator", usize::MAX)?;
        // Story 10.1: text around the joined parts, `{org}` and `{repo}`
        // replaced at assembly.
        let prefix = text("prefix", MAX_AGGREGATE_FRAME)?;
        let suffix = text("suffix", MAX_AGGREGATE_FRAME)?;
        // Story 10.3 (code review 10.1 F283): the largest document the
        // type's clients take; the host keeps the aggregate within it.
        let max_bytes = match a.get("max_bytes") {
            None | Some(Json::Null) => None,
            Some(v) => match v.as_u64() {
                Some(n) if n > 0 => Some(n),
                _ => {
                    return Err(format!(
                        "repo_type(): aggregate `{key}`: `max_bytes` must be a positive integer"
                    ));
                }
            },
        };
        out.push(Aggregate {
            key,
            gzip_key,
            media_type: str_of(a, "media_type")?.to_owned(),
            separator,
            prefix,
            suffix,
            max_bytes,
        });
    }
    Ok(out)
}

/// Checks a doc key: relative and not empty. `{package}` is the
/// placeholder a render fills in; any other must be the route's own, and
/// the key an aggregate's (or its `gzip_key`), which the host fills from
/// its parts (story 5.1: `bin/linux/{target}/{rminor}/src/contrib/PACKAGES`).
fn check_key(key: &str, pattern: &str, aggregates: &[Aggregate]) -> Result<(), String> {
    if key.is_empty() || key.starts_with('/') || key.split('/').any(|s| s == "..") {
        return Err(format!(
            "repo_type(): doc key `{key}` must be relative and not empty"
        ));
    }
    let others: Vec<&str> = holes(key).into_iter().filter(|h| *h != "package").collect();
    if others.is_empty() {
        if key.replace("{package}", "").contains(['{', '}']) {
            return Err(format!(
                "repo_type(): doc key `{key}` may hold no placeholder but {{package}}"
            ));
        }
        return Ok(());
    }
    let declared = holes(pattern);
    let aggregate = aggregates.iter().any(|a| a.covers(key));
    if !aggregate || others.iter().any(|h| !declared.contains(h)) || key.contains("{package}") {
        return Err(format!(
            "repo_type(): doc key `{key}` may hold no placeholder but {{package}}, unless it is an aggregate's key over the route's own placeholders"
        ));
    }
    check_template(key, true)
}

/// The punctuation a name rule may allow besides letters and digits: the
/// characters that need no escaping in a URL path segment and mean nothing to
/// the router (RFC 3986 unreserved and sub-delims, plus `:` and `@`). `/`, `?`,
/// `#`, `%`, `\`, `"`, `<`, `>`, `` ` `` and brackets are never allowed.
const NAME_EXTRA: &str = "-._~+@:!$&'()*,;=";

/// Checks and parses `names = {...}`.
fn name_rule(type_name: &str, n: &serde_json::Map<String, Json>) -> Result<NameRule, String> {
    known_keys(n, "`names`", NAME_KEYS)?;
    let lowercase = match n.get("lowercase") {
        None => true,
        Some(Json::Bool(b)) => *b,
        Some(_) => return Err("repo_type(): `names.lowercase` must be a bool".to_owned()),
    };
    let max_len = match n.get("max_len") {
        None => 100,
        // The host caps it at 256.
        Some(m) => match m.as_u64() {
            Some(m) if m > 0 => m.min(256) as usize,
            _ => return Err("repo_type(): `names.max_len` must be a positive integer".to_owned()),
        },
    };
    let extra = match n.get("extra") {
        None => "._-".to_owned(),
        Some(Json::String(e)) => {
            if let Some(c) = e.chars().find(|c| !NAME_EXTRA.contains(*c)) {
                return Err(format!(
                    "repo_type(): `names.extra` may hold only `{NAME_EXTRA}`, not `{c}`"
                ));
            }
            e.clone()
        }
        Some(_) => return Err("repo_type(): `names.extra` must be a string".to_owned()),
    };
    let code = match n.get("code") {
        None => format!("{type_name}.invalid_name"),
        Some(Json::String(c)) if !c.is_empty() && !c.starts_with("ext.") => c.clone(),
        Some(_) => {
            return Err(
                "repo_type(): `names.code` must be a code: a non-empty string outside `ext.*`"
                    .to_owned(),
            );
        }
    };
    // Story 10.2: a namespaced name (`<namespace>/<name>`); the namespace's
    // own punctuation is drawn from the same set as `extra`.
    let namespace = match n.get("namespace") {
        None | Some(Json::Null) => None,
        Some(Json::String(e)) => {
            if let Some(c) = e.chars().find(|c| !NAME_EXTRA.contains(*c)) {
                return Err(format!(
                    "repo_type(): `names.namespace` may hold only `{NAME_EXTRA}`, not `{c}`"
                ));
            }
            Some(e.clone())
        }
        Some(_) => return Err("repo_type(): `names.namespace` must be a string".to_owned()),
    };
    Ok(NameRule {
        lowercase,
        max_len,
        extra,
        code,
        namespace,
    })
}

/// A non-empty list of non-empty strings.
fn strings(v: Option<&Json>, what: &str) -> Result<Vec<String>, String> {
    v.and_then(Json::as_array)
        .and_then(|a| {
            a.iter()
                .map(|m| m.as_str().filter(|s| !s.is_empty()).map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("repo_type(): {what} must be a non-empty list of strings"))
}

/// A media type as `Accept` names it: `type/subtype`, lower case, no
/// parameters and no wildcard.
fn is_media_type(m: &str) -> bool {
    m.split_once('/').is_some_and(|(t, s)| {
        let ok = |x: &str| {
            !x.is_empty()
                && x.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$&-^_.+".contains(&b)
                })
        };
        ok(t) && ok(s)
    })
}

/// `variants = [{name, media_types, default?}, …]`: content negotiation is
/// the host's over this data (AD-13). Exactly one is the default.
fn variants(v: &Json) -> Result<Vec<Variant>, String> {
    let list = v
        .as_array()
        .filter(|l| !l.is_empty())
        .ok_or("repo_type(): `variants` must be a non-empty list of dicts")?;
    let mut out: Vec<Variant> = Vec::new();
    for x in list {
        let x = x.as_object().ok_or("repo_type(): each variant is a dict")?;
        known_keys(x, "a variant", &["name", "media_types", "default"])?;
        let name = str_of(x, "name")?.to_owned();
        if !is_type_name(&name) {
            return Err(format!("repo_type(): variant `{name}` is not a name"));
        }
        if out.iter().any(|o| o.name == name) {
            return Err(format!("repo_type(): variant `{name}` is declared twice"));
        }
        let media_types = strings(x.get("media_types"), "a variant's `media_types`")?;
        if let Some(m) = media_types.iter().find(|m| !is_media_type(m)) {
            return Err(format!(
                "repo_type(): `{m}` is not a media type (lower case, no parameters or wildcard)"
            ));
        }
        let default = match x.get("default") {
            None => false,
            Some(Json::Bool(b)) => *b,
            Some(_) => return Err("repo_type(): a variant's `default` must be a bool".to_owned()),
        };
        out.push(Variant {
            name,
            media_types,
            default,
        });
    }
    if out.iter().filter(|v| v.default).count() != 1 {
        return Err("repo_type(): exactly one variant is the default".to_owned());
    }
    Ok(out)
}

/// `sidecars = [{suffix, media_type}, …]`: a suffix starts with `.` and
/// holds lower-case letters, digits and `.` (at most 32 bytes).
fn sidecars(v: &Json) -> Result<Vec<SidecarDecl>, String> {
    let list = v
        .as_array()
        .ok_or("repo_type(): `sidecars` must be a list of dicts")?;
    let mut out: Vec<SidecarDecl> = Vec::new();
    for x in list {
        let x = x.as_object().ok_or("repo_type(): each sidecar is a dict")?;
        known_keys(x, "a sidecar", &["suffix", "media_type"])?;
        let suffix = str_of(x, "suffix")?.to_owned();
        let ok = suffix.len() >= 2
            && suffix.len() <= 32
            && suffix.starts_with('.')
            && suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.');
        if !ok {
            return Err(format!(
                "repo_type(): sidecar suffix `{suffix}` must be `.` then lower-case letters, digits and `.`"
            ));
        }
        if out.iter().any(|o| o.suffix == suffix) {
            return Err(format!("repo_type(): sidecar `{suffix}` is declared twice"));
        }
        let media_type = str_of(x, "media_type")?.to_owned();
        if media_type.is_empty() {
            return Err("repo_type(): a sidecar needs a media_type".to_owned());
        }
        out.push(SidecarDecl { suffix, media_type });
    }
    Ok(out)
}

/// A `form_upload` route's `form = {file, package, version, sha256?,
/// action?: {field, value}, attestations?}`: the names of the form's
/// fields (`attestations`: PEP 740 objects the host verifies; story 7.2).
fn form_fields(v: Option<&Json>) -> Result<FormFields, String> {
    let f = v
        .and_then(Json::as_object)
        .ok_or("repo_type(): a form_upload route needs `form`, a dict")?;
    known_keys(
        f,
        "`form`",
        &[
            "file",
            "package",
            "version",
            "sha256",
            "action",
            "attestations",
        ],
    )?;
    let field = |k: &str| -> Result<String, String> {
        let s = str_of(f, k)?;
        if s.is_empty() || s.len() > 64 {
            return Err(format!("repo_type(): `form.{k}` must be a field name"));
        }
        Ok(s.to_owned())
    };
    let sha256 = match f.get("sha256") {
        None | Some(Json::Null) => None,
        Some(_) => Some(field("sha256")?),
    };
    let action = match f.get("action") {
        None | Some(Json::Null) => None,
        Some(Json::Object(a)) => {
            known_keys(a, "`form.action`", &["field", "value"])?;
            Some((
                str_of(a, "field")?.to_owned(),
                str_of(a, "value")?.to_owned(),
            ))
        }
        Some(_) => return Err("repo_type(): `form.action` must be a dict".to_owned()),
    };
    let attestations = match f.get("attestations") {
        None | Some(Json::Null) => None,
        Some(_) => Some(field("attestations")?),
    };
    if attestations.is_some() && sha256.is_none() {
        return Err(
            "repo_type(): `form.attestations` needs `form.sha256` (attestations are verified against the declared digest)"
                .to_owned(),
        );
    }
    let out = FormFields {
        file: field("file")?,
        package: field("package")?,
        version: field("version")?,
        sha256,
        action,
        attestations,
    };
    let mut names = out.single();
    names.push(&out.file);
    let n = names.len();
    names.sort_unstable();
    names.dedup();
    if names.len() != n {
        return Err("repo_type(): `form` names one field twice".to_owned());
    }
    Ok(out)
}

/// Checks and parses `repo_type(...)`'s keyword arguments, for a host
/// running `apis`. An api it does not run is refused before anything else:
/// the rest of the declaration may follow another api's rules.
pub fn parse(d: &serde_json::Map<String, Json>, apis: &Apis) -> Result<Declared, Refused> {
    // Any integer: one past i64 or below zero is refused here too.
    if let Some(api) = d.get("api").filter(|v| v.is_i64() || v.is_u64())
        && !api.as_u64().is_some_and(|a| apis.runs(a))
    {
        return Err(Refused::Api(
            api.as_u64().unwrap_or(0),
            apis.refusal("repo_type():", api),
        ));
    }
    parse_declared(d).map_err(Refused::Invalid)
}

fn parse_declared(d: &serde_json::Map<String, Json>) -> Result<Declared, String> {
    if let Some(k) = d.keys().find(|k| !MANIFEST_KEYS.contains(&k.as_str())) {
        return Err(format!("repo_type() has no argument `{k}`"));
    }
    let name = str_of(d, "name")?;
    if !is_type_name(name) {
        return Err(format!("repo_type(): `{name}` is not a type name"));
    }
    let api = d
        .get("api")
        .and_then(Json::as_u64)
        .ok_or("repo_type(): `api` must be an integer")?;
    // `parse` refused an api the host does not run.
    let media_types: Vec<String> = d
        .get("media_types")
        .and_then(Json::as_array)
        .and_then(|a| {
            a.iter()
                .map(|m| m.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .filter(|v| !v.is_empty())
        .ok_or("repo_type(): `media_types` must be a non-empty list of strings")?;
    let purl_type = str_of(d, "purl_type")?.to_owned();

    let names = match d.get("names") {
        None => NameRule {
            lowercase: true,
            max_len: 100,
            extra: "._-".to_owned(),
            code: format!("{name}.invalid_name"),
            namespace: None,
        },
        Some(Json::Object(n)) => name_rule(name, n)?,
        Some(_) => return Err("repo_type(): `names` must be a dict".to_owned()),
    };

    let aggregates = aggregates(d.get("aggregates"))?;
    let params = params(d.get("params"))?;
    // A type that redirects unnormalised names rebuilds the path from the
    // doc key, so the key must hold every hole (review F4).
    let redirects = matches!(d.get("redirect_unnormalised"), Some(Json::Bool(true)));
    let mut routes = Vec::new();
    for r in d
        .get("routes")
        .and_then(Json::as_array)
        .ok_or("repo_type(): `routes` must be a list of dicts")?
    {
        let r = r.as_object().ok_or("repo_type(): each route is a dict")?;
        let extra_keys: &[&str] = match r.get("kind").and_then(Json::as_str) {
            Some("index_doc") => &["key"],
            Some("json_api") => &["name"],
            Some("form_upload") => &["form"],
            // Story 5.3: a blob route may prefer a file by User-Agent.
            Some("blob") => &["filename", "headers", "prefer"],
            Some("upload") => &["filename"],
            // Story 10.3: the document a generated git repository holds.
            Some("git") => &["key"],
            _ => &[],
        };
        // E08 story 8.1: a `package` template names the package of a path
        // that spells it in parts (npm's `@{scope}/{name}`); story 10.2:
        // a `json_api` route's too (MCP's `{ns}%2F{name}`).
        let package_key = matches!(
            r.get("kind").and_then(Json::as_str),
            Some("index_doc" | "blob" | "upload" | "json_api")
        )
        .then_some("package");
        let keys: Vec<&str> = ROUTE_KEYS[..3]
            .iter()
            .chain(extra_keys)
            .copied()
            .chain(package_key)
            .collect();
        known_keys(r, "a route", &keys)?;
        let method = match str_of(r, "method")? {
            "GET" => Method::Get,
            "PUT" => Method::Put,
            "POST" => Method::Post,
            m => return Err(format!("repo_type(): method {m} is not GET, PUT or POST")),
        };
        let pattern = str_of(r, "pattern")?.to_owned();
        check_pattern(&pattern)?;
        let package_template = package_template(&pattern, r.get("package"))?;
        // The holes a package template uses count as the package.
        let named_package = |h: &str| {
            package_template
                .as_deref()
                .is_some_and(|t| holes(t).contains(&h))
        };
        if routes
            .iter()
            .any(|x: &Route| x.method == method && x.pattern == pattern)
        {
            return Err(format!(
                "repo_type(): route {} `{pattern}` is declared twice",
                str_of(r, "method")?
            ));
        }
        let kind = match str_of(r, "kind")? {
            "index_doc" => {
                let key = str_of(r, "key")?.to_owned();
                check_key(&key, &pattern, &aggregates)?;
                let in_key = holes(&key);
                // A repository parameter's placeholder is bound by the host
                // (story 5.2): the key need not hold it, unless the type
                // redirects (the redirect is built from the key).
                if let Some(h) = holes(&pattern).into_iter().find(|h| {
                    !PLACEHOLDERS.contains(&format!("{{{h}}}").as_str())
                        && !in_key.contains(h)
                        && !(named_package(h) && in_key.contains(&"package"))
                        && (redirects || !params.iter().any(|p| p.name == *h))
                }) {
                    return Err(format!(
                        "repo_type(): route `{pattern}`: `{{{h}}}` must be filled into the doc key"
                    ));
                }
                RouteKind::IndexDoc { key }
            }
            // Story 5.1: a `filename` template names the stored file when
            // the path does not hold it whole.
            "blob" if r.get("prefer").is_some_and(|p| !p.is_null()) => {
                RouteKind::BlobChoice(Box::new(blob_choice(&pattern, r)?))
            }
            "blob" if r.get("headers").is_some_and(|h| !h.is_null()) => {
                return Err(format!(
                    "repo_type(): route `{pattern}`: `headers` needs `prefer`"
                ));
            }
            k @ ("blob" | "upload") => match r.get("filename") {
                None | Some(Json::Null) => {
                    // Without a template the path names the file: only
                    // the host's own placeholders.
                    if let Some(h) = holes(&pattern)
                        .into_iter()
                        .find(|h| !PLACEHOLDERS.contains(&format!("{{{h}}}").as_str()))
                    {
                        return Err(format!(
                            "repo_type(): route `{pattern}`: `{{{h}}}` needs a `filename` template"
                        ));
                    }
                    if k == "blob" {
                        RouteKind::Blob
                    } else {
                        RouteKind::Upload
                    }
                }
                Some(Json::String(f)) => {
                    check_filename(&pattern, f, package_template.is_some())?;
                    let filename = f.clone();
                    if k == "blob" {
                        RouteKind::BlobAt { filename }
                    } else {
                        RouteKind::UploadAt { filename }
                    }
                }
                Some(_) => return Err("repo_type(): `filename` must be a string".to_owned()),
            },
            "form_upload" => RouteKind::FormUpload(form_fields(r.get("form"))?),
            // Story 7.2: the PEP 740 provenance of the file the path names
            // (the host renders it from the stored attestations).
            "provenance" => {
                // A read (code review F39): the host serves it as a file's
                // download, never as a write.
                if method != Method::Get {
                    return Err(format!(
                        "repo_type(): route `{pattern}`: a provenance route is GET"
                    ));
                }
                for want in ["package", "version", "filename"] {
                    if !holes(&pattern).contains(&want) {
                        return Err(format!(
                            "repo_type(): route `{pattern}`: a provenance route names `{{{want}}}`"
                        ));
                    }
                }
                if let Some(h) = holes(&pattern)
                    .into_iter()
                    .find(|h| !PLACEHOLDERS.contains(&format!("{{{h}}}").as_str()))
                {
                    return Err(format!(
                        "repo_type(): route `{pattern}`: `{{{h}}}` is not a placeholder of a provenance route"
                    ));
                }
                RouteKind::Provenance
            }
            "json_api" => RouteKind::JsonApi {
                name: str_of(r, "name")?.to_owned(),
            },
            // Story 10.3: a read-only git repository the host generates,
            // holding the root document `key` at its own path.
            "git" => {
                let m = str_of(r, "method")?;
                let ok = GIT_ENDPOINTS.iter().any(|(end, want)| {
                    *want == m && (pattern == *end || pattern.ends_with(&format!("/{end}")))
                });
                if !ok || !holes(&pattern).is_empty() {
                    return Err(format!(
                        "repo_type(): route `{pattern}`: a git route is GET `<path>/info/refs`, POST `<path>/git-upload-pack` or POST `<path>/git-receive-pack`, without placeholders"
                    ));
                }
                let key = str_of(r, "key")?.to_owned();
                if key.is_empty()
                    || key.starts_with('/')
                    || key.contains('{')
                    || key
                        .split('/')
                        .any(|s| s.is_empty() || s == "." || s == ".." || s == ".git")
                {
                    return Err(format!(
                        "repo_type(): route `{pattern}`: a git route's `key` is a root document key (relative, no placeholder, no `.git` segment)"
                    ));
                }
                RouteKind::Git { key }
            }
            k => return Err(format!("repo_type(): route kind `{k}` is unknown")),
        };
        routes.push(Route {
            method,
            pattern,
            kind,
            package: package_template,
        });
    }
    Ok(Declared {
        manifest: Manifest {
            name: name.to_owned(),
            api: api as u32,
            media_types,
            default_hold: default_hold(name),
            purl_type,
            aggregates,
            params,
            variants: match d.get("variants") {
                None | Some(Json::Null) => Vec::new(),
                Some(v) => variants(v)?,
            },
            redirect_unnormalised: match d.get("redirect_unnormalised") {
                None => false,
                Some(Json::Bool(b)) => *b,
                Some(_) => {
                    return Err("repo_type(): `redirect_unnormalised` must be a bool".to_owned());
                }
            },
            sidecars: match d.get("sidecars") {
                None | Some(Json::Null) => Vec::new(),
                Some(v) => sidecars(v)?,
            },
        },
        routes,
        names,
        family: match d.get("family") {
            None | Some(Json::Null) => None,
            Some(Json::String(f)) if is_type_name(f) && f != name => Some(f.clone()),
            Some(_) => {
                return Err(
                    "repo_type(): `family` must name another type (the family it is a format of)"
                        .to_owned(),
                );
            }
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn declared(patch: Json) -> serde_json::Map<String, Json> {
        let mut d = json!({
            "name": "probe",
            "api": 1,
            "media_types": ["application/x-probe"],
            "purl_type": "generic",
            "routes": [
                {"method": "GET", "pattern": "simple/{package}/", "kind": "index_doc", "key": "simple/{package}/"},
                {"method": "PUT", "pattern": "upload/{package}/{version}/{filename}", "kind": "upload"},
            ],
        });
        for (k, v) in patch.as_object().unwrap() {
            d[k] = v.clone();
        }
        d.as_object().unwrap().clone()
    }

    fn refused(patch: Json) -> String {
        match parse(&declared(patch), &Apis::HOST) {
            Ok(_) => panic!("accepted"),
            Err(Refused::Api(_, e)) => e,
            Err(Refused::Invalid(e)) => e,
        }
    }

    /// Story 10.1: an aggregate's prefix and suffix are strings of at most
    /// 4 KiB.
    #[test]
    fn aggregate_frames_are_bounded_strings() {
        let agg = |prefix: Json| {
            declared(
                json!({ "aggregates": [{"key": "a.json", "media_type": "t", "prefix": prefix}] }),
            )
        };
        let m = parse(
            &agg(json!("{\"name\":\"{org}-{repo}\",\"plugins\":[")),
            &Apis::HOST,
        )
        .unwrap();
        assert_eq!(m.manifest.aggregates[0].suffix, "");
        assert!(parse(&agg(json!(1)), &Apis::HOST).is_err());
        assert!(
            parse(
                &agg(json!("x".repeat(MAX_AGGREGATE_FRAME + 1))),
                &Apis::HOST
            )
            .is_err()
        );
    }

    /// Story 10.3: `family` names another type; `max_bytes` is a positive
    /// integer; a git route is one of git's endpoints, without
    /// placeholders, its key a root document key.
    #[test]
    fn families_bounds_and_git_routes_are_checked() {
        let fam = |f: Json| declared(json!({ "family": f }));
        assert_eq!(
            parse(&fam(json!("agent-plugin")), &Apis::HOST)
                .unwrap()
                .family
                .as_deref(),
            Some("agent-plugin")
        );
        assert_eq!(
            parse(&declared(json!({})), &Apis::HOST).unwrap().family,
            None
        );
        for bad in [json!("probe"), json!("Not A Type"), json!(1)] {
            assert!(parse(&fam(bad.clone()), &Apis::HOST).is_err(), "{bad}");
        }
        let agg = |max: Json| {
            declared(
                json!({ "aggregates": [{"key": "a.json", "media_type": "t", "max_bytes": max}] }),
            )
        };
        assert_eq!(
            parse(&agg(json!(5242880)), &Apis::HOST)
                .unwrap()
                .manifest
                .aggregates[0]
                .max_bytes,
            Some(5242880)
        );
        for bad in [json!(0), json!(-1), json!("5"), json!(1.5)] {
            assert!(parse(&agg(bad.clone()), &Apis::HOST).is_err(), "{bad}");
        }
        let git = |m: &str, pattern: &str, key: &str| {
            declared(
                json!({ "routes": [{"method": m, "pattern": pattern, "kind": "git", "key": key}] }),
            )
        };
        for (m, p) in [
            ("GET", "marketplace.git/info/refs"),
            ("POST", "marketplace.git/git-upload-pack"),
            ("POST", "marketplace.git/git-receive-pack"),
        ] {
            let d = parse(&git(m, p, ".claude-plugin/marketplace.json"), &Apis::HOST).unwrap();
            assert!(
                matches!(&d.routes[0].kind, RouteKind::Git { key } if key == ".claude-plugin/marketplace.json")
            );
        }
        for (m, p, k) in [
            ("POST", "marketplace.git/info/refs", "a.json"),
            ("GET", "marketplace.git/git-upload-pack", "a.json"),
            ("GET", "marketplace.git/HEAD", "a.json"),
            ("GET", "{package}.git/info/refs", "a.json"),
            ("GET", "m.git/info/refs", "{package}.json"),
            ("GET", "m.git/info/refs", "/a.json"),
            ("GET", "m.git/info/refs", ".git/config"),
            ("GET", "m.git/info/refs", "a//b"),
        ] {
            assert!(parse(&git(m, p, k), &Apis::HOST).is_err(), "{m} {p} {k}");
        }
    }

    /// The key lists the surface check records are the ones the parser
    /// takes: every method and kind parses, every name key is known.
    #[test]
    fn the_recorded_keys_are_the_parsers() {
        for m in ROUTE_METHODS {
            for k in ROUTE_KINDS {
                let route = match *k {
                    "index_doc" => json!({"method": m, "pattern": "x/", "kind": k, "key": "x/"}),
                    "json_api" => json!({"method": m, "pattern": "x/", "kind": k, "name": "x"}),
                    "form_upload" => json!({"method": m, "pattern": "x/", "kind": k,
                        "form": {"file": "f", "package": "p", "version": "v",
                                 "sha256": "s", "attestations": "a"}}),
                    // A provenance route is GET only (review F39).
                    "provenance" if *m != "GET" => continue,
                    "provenance" => {
                        json!({"method": m, "pattern": "i/{package}/{version}/{filename}/p",
                        "kind": k})
                    }
                    // Story 10.3: a git route names its endpoint by its
                    // last segments (GET info/refs, POST the packs).
                    "git" if *m == "PUT" => continue,
                    "git" if *m == "GET" => {
                        json!({"method": m, "pattern": "m.git/info/refs", "kind": k, "key": "a.json"})
                    }
                    "git" => {
                        json!({"method": m, "pattern": "m.git/git-upload-pack", "kind": k, "key": "a.json"})
                    }
                    _ => json!({"method": m, "pattern": "x/", "kind": k}),
                };
                parse(&declared(json!({ "routes": [route] })), &Apis::HOST)
                    .unwrap_or_else(|e| panic!("{m} {k}: {e:?}"));
            }
        }
        let names = json!({"lowercase": true, "max_len": 8, "extra": "-", "code": "probe.bad", "namespace": "."});
        assert_eq!(names.as_object().unwrap().len(), NAME_KEYS.len());
        parse(&declared(json!({ "names": names })), &Apis::HOST).unwrap();
        let all = declared(json!({
            "names": {},
            "aggregates": [],
            "variants": [{"name": "a", "media_types": ["text/html"], "default": true}],
            "redirect_unnormalised": false,
            "sidecars": [],
            "params": [],
            "family": "agent-plugin",
        }));
        assert_eq!(all.len(), MANIFEST_KEYS.len());
        parse(&all, &Apis::HOST).unwrap();
        // Story 5.1: a blob route's `filename`, an aggregate's every key.
        // Story 10.1: its frame.
        let agg = json!({"key": "PACKAGES", "gzip_key": "PACKAGES.gz", "media_type": "t", "separator": "\n",
                         "prefix": "[{org}/{repo}:", "suffix": "]", "max_bytes": 1024});
        assert_eq!(agg.as_object().unwrap().len(), AGGREGATE_KEYS.len());
        let blob = json!({"method": "GET", "pattern": "f/{package}_{version}.tgz", "kind": "blob",
                          "filename": "{package}_{version}.tgz"});
        parse(
            &declared(json!({ "routes": [blob], "aggregates": [agg] })),
            &Apis::HOST,
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        assert!(ROUTE_KEYS.contains(&"filename"));
        // Story 5.2: a param's every key; its placeholder in an index route
        // need not reach the doc key.
        let param = json!({"name": "release", "form": "minor_version"});
        assert_eq!(param.as_object().unwrap().len(), PARAM_KEYS.len());
        let route = json!({"method": "GET", "pattern": "packages/{release}/PACKAGES",
                           "kind": "index_doc", "key": "PACKAGES"});
        let got = parse(
            &declared(json!({ "routes": [route], "params": [param] })),
            &Apis::HOST,
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(got.manifest.params[0].name, "release");
        // Review F4: a type that redirects builds the path from the key,
        // which then holds the parameter too.
        let redirecting = |redirect: bool| {
            parse(
                &declared(json!({
                    "routes": [{"method": "GET", "pattern": "packages/{release}/{package}/",
                                "kind": "index_doc", "key": "{package}/"}],
                    "params": [{"name": "release", "form": "minor_version"}],
                    "redirect_unnormalised": redirect,
                })),
                &Apis::HOST,
            )
        };
        assert!(redirecting(true).is_err());
        redirecting(false).unwrap_or_else(|e| panic!("{e:?}"));
    }

    /// E08 story 8.1: a route's `package` template names a package its
    /// path spells in parts.
    #[test]
    fn package_templates_are_checked() {
        let routes = json!([
            {"method": "GET", "pattern": "@{scope}/{name}", "kind": "index_doc",
             "key": "{package}", "package": "@{scope}/{name}"},
            {"method": "GET", "pattern": "@{scope}/{name}/-/{name}-{version}.tgz", "kind": "blob",
             "filename": "{name}-{version}.tgz", "package": "@{scope}/{name}"},
        ]);
        let got = parse(&declared(json!({ "routes": routes })), &Apis::HOST)
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(got.routes[1].package.as_deref(), Some("@{scope}/{name}"));
        let m = registry_repo::types::match_route(
            &got.routes,
            Method::Get,
            "@acme/utils/-/utils-1.0.0.tgz",
        )
        .unwrap();
        assert_eq!(
            (m.param("package"), m.filename().as_str()),
            ("@acme/utils", "utils-1.0.0.tgz")
        );
        let refused = |route: Json| {
            parse(&declared(json!({ "routes": [route] })), &Apis::HOST)
                .err()
                .map(|e| format!("{e:?}"))
                .unwrap_or_default()
        };
        let e = refused(
            json!({"method": "GET", "pattern": "@{scope}/{name}", "kind": "index_doc",
                               "key": "{package}", "package": "@{scope}/{other}"}),
        );
        assert!(e.contains("only the route's placeholders"), "{e}");
        let e = refused(
            json!({"method": "GET", "pattern": "{package}", "kind": "index_doc",
                               "key": "{package}", "package": "{package}"}),
        );
        assert!(e.contains("own `{package}`"), "{e}");
        // Story 10.2: a json_api route names its package too (MCP's
        // `%2F`-encoded `ns/name` in one segment).
        let got = parse(
            &declared(json!({ "routes": [
                {"method": "GET", "pattern": "v0.1/servers/{ns}%2F{name}/versions",
                 "kind": "json_api", "name": "mcp_servers", "package": "{ns}/{name}"},
            ] })),
            &Apis::HOST,
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        let m = registry_repo::types::match_route(
            &got.routes,
            Method::Get,
            "v0.1/servers/io.github.acme%2Fweather/versions",
        )
        .unwrap();
        assert_eq!(m.param("package"), "io.github.acme/weather");
        let e = refused(
            json!({"method": "GET", "pattern": "x/{a}", "kind": "json_api",
                               "name": "search", "package": "{b}"}),
        );
        assert!(e.contains("only the route's placeholders"), "{e}");
    }

    #[test]
    fn params_are_checked() {
        for (params, why) in [
            (json!({"name": "release"}), "a dict without form"),
            (
                json!([{"name": "package", "form": "minor_version"}]),
                "a host placeholder",
            ),
            (
                json!([{"name": "Release", "form": "minor_version"}]),
                "not lowercase",
            ),
            (json!([{"name": "r", "form": "semver"}]), "an unknown form"),
            (
                json!([{"name": "r", "form": "minor_version"}, {"name": "r", "form": "minor_version"}]),
                "declared twice",
            ),
            (
                json!([{"name": "r", "form": "minor_version", "x": 1}]),
                "an unknown key",
            ),
            (
                json!([{"name": "_", "form": "minor_version"}]),
                "no leading letter",
            ),
        ] {
            assert!(
                parse(&declared(json!({ "params": params })), &Apis::HOST).is_err(),
                "{why}"
            );
        }
    }

    /// Story 7.2 (code review F39, G14): a provenance route is GET and
    /// names the file; a form's attestations need its declared digest.
    #[test]
    fn provenance_routes_and_attested_forms_are_checked() {
        let refused = |route: Json| {
            parse(&declared(json!({ "routes": [route] })), &Apis::HOST)
                .err()
                .map(|e| format!("{e:?}"))
                .unwrap_or_default()
        };
        for m in ["PUT", "POST"] {
            let e = refused(json!({"method": m, "kind": "provenance",
                                   "pattern": "i/{package}/{version}/{filename}/p"}));
            assert!(e.contains("a provenance route is GET"), "{m}: {e}");
        }
        let e = refused(json!({"method": "GET", "kind": "provenance",
                               "pattern": "i/{package}/{filename}/p"}));
        assert!(e.contains("a provenance route names `{version}`"), "{e}");
        let e = refused(json!({"method": "GET", "kind": "provenance",
                               "pattern": "i/{package}/{version}/{filename}/{other}"}));
        assert!(e.contains("not a placeholder of a provenance route"), "{e}");
        let e = refused(
            json!({"method": "POST", "pattern": "x/", "kind": "form_upload",
            "form": {"file": "f", "package": "p", "version": "v", "attestations": "a"}}),
        );
        assert!(e.contains("`form.attestations` needs `form.sha256`"), "{e}");
    }

    #[test]
    fn an_api_outside_the_range_is_refused_naming_it() {
        for api in [json!(0), json!(2), json!(-1), json!(u64::MAX)] {
            match parse(&declared(json!({ "api": api })), &Apis::HOST) {
                Err(Refused::Api(_, m)) => {
                    assert!(m.starts_with("ext.api_unsupported"), "{m}");
                    assert!(m.contains("[1]"), "{m}");
                }
                other => panic!("api {api}: {:?}", other.err()),
            }
        }
    }

    /// The policy host has no removal gate yet (review F34, deferred to
    /// the Policy API 2 design story): a Policy API range that removes a
    /// name must add `removed_at` to the policy host first, so this fails
    /// until it does.
    #[test]
    fn the_policy_range_removes_nothing_until_its_host_has_the_gate() {
        assert!(
            Apis::POLICY.removed.is_empty(),
            "Apis::POLICY removes {:?}: give PolicyHost the removed_at gate RegistryHost has",
            Apis::POLICY.removed
        );
    }

    /// The api is checked before the rest of the declaration: a newer
    /// api's script with a key this api lacks is refused for its api.
    #[test]
    fn the_api_is_checked_before_the_other_keys() {
        match parse(&declared(json!({"api": 2, "newkey": 1})), &Apis::HOST) {
            Err(Refused::Api(2, m)) => assert!(m.starts_with("ext.api_unsupported"), "{m}"),
            other => panic!("{:?}", other.err()),
        }
    }

    #[test]
    fn a_plain_declaration_loads() {
        let d = parse(&declared(json!({})), &Apis::HOST).unwrap();
        assert_eq!(d.names.code, "probe.invalid_name");
        assert_eq!(d.routes.len(), 2);
    }

    #[test]
    fn unknown_keys_fail_closed() {
        assert!(refused(json!({"names": {"lowercase": true, "fold": "-_."}})).contains("`fold`"));
        let e = refused(json!({"routes": [
            {"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/", "cache": 1},
        ]}));
        assert!(e.contains("`cache`"), "{e}");
        let e = refused(json!({"routes": [
            {"method": "GET", "pattern": "f/{package}", "kind": "blob", "key": "x"},
        ]}));
        assert!(e.contains("`key`"), "{e}");
        assert!(
            refused(json!({"media_types": ["application/x-probe", 1]})).contains("media_types")
        );
    }

    #[test]
    fn the_name_rule_is_checked() {
        for names in [
            json!({"max_len": 0}),
            json!({"max_len": "8"}),
            json!({"lowercase": "yes"}),
            json!({"extra": "._a"}),
            json!({"extra": "._/"}),
            json!({"extra": "._?"}),
            json!({"extra": "#"}),
            json!({"extra": "%"}),
            json!({"extra": "\\"}),
            json!({"extra": 1}),
            json!({"code": ""}),
            json!({"code": "ext.limit_exceeded"}),
            json!({"namespace": "/"}),
            json!({"namespace": 1}),
        ] {
            let e = refused(json!({ "names": names.clone() }));
            assert!(e.contains("names."), "{names}: {e}");
        }
        let d = parse(
            &declared(json!({"names": {"max_len": 1000, "extra": "-~"}})),
            &Apis::HOST,
        )
        .unwrap();
        assert_eq!((d.names.max_len, d.names.extra.as_str()), (256, "-~"));
        let all = parse(
            &declared(json!({"names": {"extra": NAME_EXTRA}})),
            &Apis::HOST,
        )
        .unwrap();
        assert_eq!(all.names.extra, NAME_EXTRA);
        assert_eq!(all.names.namespace, None);
        assert_eq!(all.names.normalise("a/b"), None, "no namespace, no slash");
    }

    /// Story 10.2: a namespaced rule takes exactly one `/` between a
    /// namespace and a name, each by its own characters; `max_len` bounds
    /// the whole name.
    #[test]
    fn a_namespaced_name_rule_takes_one_slash() {
        let d = parse(
            &declared(json!({"names": {"lowercase": false, "max_len": 24,
                                       "extra": "._-", "namespace": ".-"}})),
            &Apis::HOST,
        )
        .unwrap();
        let n = |raw: &str| d.names.normalise(raw);
        assert_eq!(
            n("io.github.Acme/weather_1"),
            Some("io.github.Acme/weather_1".into())
        );
        for bad in [
            "weather",
            "a/b/c",
            "/weather",
            "io/",
            "io_x/weather",
            ".io/weather",
            "io/-weather",
            "io.github.acme/weather-xy",
            "io.github.acme/_internal",
            "io.github.acme/-x",
        ] {
            assert_eq!(n(bad), None, "{bad}");
        }
        // Code review 10.2 F293: the refusal names the rule, the parts'
        // first character included.
        assert_eq!(
            d.names.describe(),
            "a name is `<namespace>/<name>`, at most 24 characters: the namespace of ASCII \
             letters, digits and `.-`, the name of ASCII letters, digits and `._-`; each part \
             starts with a letter or digit, never with `-`, `.` or `_`"
        );
        let plain = parse(
            &declared(json!({"names": {"lowercase": true, "max_len": 64, "extra": "-"}})),
            &Apis::HOST,
        )
        .unwrap();
        assert_eq!(
            plain.names.describe(),
            "a name is at most 64 ASCII lowercase letters a-z, digits and `-`, starting with a \
             letter or digit, never with `-`"
        );
    }

    /// F23: variants, the redirect flag, sidecars and form uploads are
    /// manifest and route data the host acts on.
    #[test]
    fn negotiation_redirects_sidecars_and_forms_are_data() {
        let d = parse(
            &declared(json!({
            "variants": [
                {"name": "json", "media_types": ["application/vnd.x+json"]},
                {"name": "html", "media_types": ["text/html"], "default": true},
            ],
            "redirect_unnormalised": true,
            "sidecars": [{"suffix": ".metadata", "media_type": "text/plain"}],
            "routes": [
                {"method": "POST", "pattern": "legacy/", "kind": "form_upload",
                 "form": {"file": "content", "package": "name", "version": "version",
                          "sha256": "sha256_digest", "action": {"field": ":action", "value": "file_upload"}}},
            ],
            })),
            &Apis::HOST,
        )
        .unwrap();
        let m = &d.manifest;
        // Code review 9.1 F158: `alias` is an ordinary variant name; the
        // host's own alias variant (`@alias`) is no name a manifest takes.
        let aliased = parse(
            &declared(json!({"variants": [
                {"name": "alias", "media_types": ["a/b"], "default": true}]})),
            &Apis::HOST,
        )
        .unwrap();
        assert_eq!(aliased.manifest.default_variant(), "alias");
        assert!(
            refused(json!({"variants": [
                {"name": registry_repo::types::ALIAS_VARIANT, "media_types": ["a/b"], "default": true}]}))
            .contains("is not a name")
        );
        assert!(m.redirect_unnormalised);
        assert_eq!(m.default_variant(), "html");
        assert_eq!(m.negotiate(Some("application/vnd.x+json")).unwrap(), "json");
        assert_eq!(m.negotiate(None).unwrap(), "html");
        assert!(m.negotiate(Some("image/png")).is_err());
        assert_eq!(
            m.sidecar_of("a-1.whl.metadata"),
            Some(("a-1.whl".into(), ".metadata".into()))
        );
        let RouteKind::FormUpload(f) = &d.routes[0].kind else {
            panic!("{:?}", d.routes[0].kind)
        };
        assert_eq!(f.single(), ["name", "version", "sha256_digest", ":action"]);
        for (patch, why) in [
            (json!({"variants": []}), "variants"),
            (
                json!({"variants": [{"name": "a", "media_types": ["text/html"]}]}),
                "default",
            ),
            (
                json!({"variants": [{"name": "a", "media_types": ["text/*"], "default": true}]}),
                "media type",
            ),
            (
                json!({"variants": [{"name": "a", "media_types": ["text/html; q=1"], "default": true}]}),
                "media type",
            ),
            (
                json!({"variants": [
                {"name": "a", "media_types": ["a/b"], "default": true},
                {"name": "a", "media_types": ["a/c"]}]}),
                "twice",
            ),
            (
                json!({"redirect_unnormalised": "yes"}),
                "redirect_unnormalised",
            ),
            (
                json!({"sidecars": [{"suffix": "metadata", "media_type": "t/p"}]}),
                "suffix",
            ),
            (
                json!({"sidecars": [{"suffix": ".x/y", "media_type": "t/p"}]}),
                "suffix",
            ),
            (
                json!({"routes": [{"method": "POST", "pattern": "l/", "kind": "form_upload"}]}),
                "form",
            ),
            (
                json!({"routes": [{"method": "POST", "pattern": "l/", "kind": "form_upload",
                "form": {"file": "x", "package": "x", "version": "v"}}]}),
                "twice",
            ),
        ] {
            let e = refused(patch.clone());
            assert!(e.contains(why), "{patch}: {e}");
        }
    }

    #[test]
    fn routes_are_checked() {
        let route = |pattern: &str, key: &str| json!({"routes": [{"method": "GET", "pattern": pattern, "kind": "index_doc", "key": key}]});
        for (patch, why) in [
            (
                route("simple/{name}/", "simple/x/"),
                "filled into the doc key",
            ),
            (
                route("simple/x{name}/", "simple/x/"),
                "filled into the doc key",
            ),
            (
                route("simple/{Name}/", "simple/x/"),
                "lowercase placeholder",
            ),
            (
                route("simple/{package}{version}/", "simple/x/"),
                "lowercase placeholder",
            ),
            (route("/simple/", "simple/"), "relative"),
            (route("simple/", "/simple/"), "relative"),
            (route("simple/", "simple/../x"), "relative"),
            (route("simple/", ""), "relative"),
            (
                route("simple/{package}/", "simple/{version}/"),
                "placeholder",
            ),
        ] {
            let e = refused(patch.clone());
            assert!(e.contains(why), "{patch}: {e}");
        }
        let twice = json!({"routes": [
            {"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"},
            {"method": "GET", "pattern": "simple/", "kind": "blob"},
        ]});
        assert!(refused(twice).contains("twice"));
        let both = json!({"routes": [
            {"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"},
            {"method": "PUT", "pattern": "simple/", "kind": "upload"},
        ]});
        assert!(parse(&declared(both), &Apis::HOST).is_ok());
    }

    /// Story 5.1: text around placeholders in a segment, a blob or upload
    /// `filename` template, and aggregate root documents, as the native
    /// `cran` type declares them.
    #[test]
    fn templates_and_aggregates_parse() {
        let d = parse(&declared(json!({
            "routes": [
                {"method": "GET", "pattern": "src/contrib/{package}_{version}.tar.gz", "kind": "blob",
                 "filename": "{package}_{version}.tar.gz"},
                {"method": "PUT", "pattern": "src/contrib/{package}_{version}.tar.gz", "kind": "upload",
                 "filename": "{package}_{version}.tar.gz"},
            ],
            "aggregates": [{"key": "bin/{target}/PACKAGES", "gzip_key": "bin/{target}/PACKAGES.gz",
                            "media_type": "text/plain", "separator": "\n"}],
        })), &Apis::HOST)
        .unwrap();
        assert_eq!(
            d.routes[0].kind,
            RouteKind::BlobAt {
                filename: "{package}_{version}.tar.gz".into()
            }
        );
        assert!(matches!(d.routes[1].kind, RouteKind::UploadAt { .. }));
        assert_eq!(
            d.manifest.aggregates[0].gzip_key.as_deref(),
            Some("bin/{target}/PACKAGES.gz")
        );
        // The cran binary layout (story 5.1): route placeholders past the
        // host's own, and an aggregate key as an index doc.
        let d = parse(&declared(json!({
            "routes": [
                {"method": "GET", "pattern": "bin/{target}/{rminor}/PACKAGES", "kind": "index_doc",
                 "key": "bin/{target}/{rminor}/PACKAGES"},
                {"method": "GET", "pattern": "bin/{target}/{rminor}/{package}_{version}.tar.gz", "kind": "blob",
                 "filename": "{target}/{rminor}/{package}_{version}.tar.gz"},
            ],
            "aggregates": [{"key": "bin/{target}/{rminor}/PACKAGES", "media_type": "text/plain"}],
        })), &Apis::HOST)
        .unwrap();
        assert_eq!(d.routes.len(), 2);
        for (patch, why) in [
            (
                json!({"routes": [{"method": "GET", "pattern": "f/{package}", "kind": "blob", "filename": "{other}"}]}),
                "only the route's placeholders",
            ),
            (
                json!({"routes": [{"method": "GET", "pattern": "f/{filename}", "kind": "blob", "filename": "{filename}"}]}),
                "needs {package} and {version}",
            ),
            (
                json!({"aggregates": [{"key": "simple/{package}", "media_type": "t"}]}),
                "root key",
            ),
            (
                json!({"aggregates": [{"key": "a/{t}", "gzip_key": "a.gz", "media_type": "t"}]}),
                "same placeholders",
            ),
            // A stored file name stays inside its own names.
            (
                json!({"routes": [{"method": "GET", "pattern": "f/{package}_{version}.tgz", "kind": "blob",
                                   "filename": "../{package}_{version}.tgz"}]}),
                "`..` segment",
            ),
            (
                json!({"routes": [{"method": "GET", "pattern": "f/{package}_{version}.tgz", "kind": "blob",
                                   "filename": "/{package}_{version}.tgz"}]}),
                "relative template",
            ),
            (
                json!({"routes": [{"method": "PUT", "pattern": "f/{package}_{version}.tgz", "kind": "upload",
                                   "filename": "a//{package}_{version}.tgz"}]}),
                "`..` segment",
            ),
            (
                json!({"routes": [{"method": "GET", "pattern": "f/{package}_{version}.tgz", "kind": "blob",
                                   "filename": "{package}{version}.tgz"}]}),
                "separate its placeholders",
            ),
            // Placeholders past the host's own need a template or an
            // aggregate key.
            (
                json!({"routes": [{"method": "GET", "pattern": "b/{target}/{filename}", "kind": "blob"}]}),
                "needs a `filename` template",
            ),
            (
                json!({"routes": [{"method": "GET", "pattern": "b/{target}/PACKAGES", "kind": "index_doc",
                                   "key": "b/{target}/PACKAGES"}]}),
                "aggregate's key",
            ),
        ] {
            let e = refused(patch.clone());
            assert!(e.contains(why), "{patch}: {e}");
        }
    }

    /// Story 5.3: a `blob` route's `prefer` list is the native `cran`
    /// type's PPM selection, as data; `{snapshot}` is the host's.
    #[test]
    fn blob_preferences_and_the_snapshot_placeholder_parse() {
        let pref = json!({
            "user_agent": "R \\((?P<rminor>[0-9]+\\.[0-9]+)\\.[0-9]+ [^ ]+ x86_64",
            "filename": "t-x86_64/{rminor}/{package}_{version}.tgz",
            "headers": {"X-Package-Type": "binary"},
            "demand": {"target": "t-x86_64", "r_minor": "{rminor}"},
        });
        assert_eq!(pref.as_object().unwrap().len(), PREFER_KEYS.len());
        let route = json!({"method": "GET", "pattern": "l/{snapshot}/{package}_{version}.tgz",
            "kind": "blob", "filename": "{package}_{version}.tgz",
            "headers": {"X-Package-Type": "source"}, "prefer": [pref]});
        let got = parse(&declared(json!({ "routes": [route] })), &Apis::HOST).unwrap();
        let RouteKind::BlobChoice(c) = &got.routes[0].kind else {
            panic!("{:?}", got.routes[0].kind);
        };
        let params: std::collections::BTreeMap<String, String> =
            [("package", "p"), ("version", "1.0"), ("snapshot", "latest")]
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
        let (p, f) = c.candidates(
            &params,
            Some("R (4.5.1 x86_64-pc-linux-gnu x86_64 linux-gnu)"),
        );
        assert_eq!(p.unwrap().filename, "t-x86_64/4.5/p_1.0.tgz");
        assert_eq!(f.filename, "p_1.0.tgz");
        let index = json!({"method": "GET", "pattern": "l/{snapshot}/PACKAGES", "kind": "index_doc", "key": "PACKAGES"});
        parse(&declared(json!({ "routes": [index] })), &Apis::HOST).unwrap();
        let base = |p: Json| {
            json!({"routes": [{"method": "GET", "pattern": "l/{package}_{version}.tgz", "kind": "blob",
                "filename": "{package}_{version}.tgz", "prefer": [p]}]})
        };
        for (patch, why) in [
            (
                base(json!({"user_agent": "(", "filename": "x/{package}_{version}.tgz"})),
                "user_agent",
            ),
            (
                base(
                    json!({"user_agent": "(?P<package>x)", "filename": "x/{package}_{version}.tgz"}),
                ),
                "shadows a placeholder",
            ),
            (
                base(json!({"user_agent": "x", "filename": "{other}/{package}_{version}.tgz"})),
                "neither the pattern nor the rule",
            ),
            (
                base(json!({"user_agent": "x", "filename": "../{package}_{version}.tgz"})),
                "not a relative file name",
            ),
            (
                base(
                    json!({"user_agent": "x", "filename": "x/{package}_{version}.tgz",
                            "headers": {"Content-Type": "x"}}),
                ),
                "`x-` name",
            ),
            (
                base(
                    json!({"user_agent": "x", "filename": "x/{package}_{version}.tgz",
                            "demand": {"package": "x"}}),
                ),
                "demand key",
            ),
            (
                base(
                    json!({"user_agent": "x", "filename": "x/{package}_{version}.tgz", "other": 1}),
                ),
                "has no key `other`",
            ),
            (
                json!({"routes": [{"method": "GET", "pattern": "l/{package}_{version}.tgz", "kind": "blob",
                    "prefer": [{"user_agent": "x", "filename": "x/{package}_{version}.tgz"}]}]}),
                "needs a `filename` template",
            ),
            (
                json!({"routes": [{"method": "GET", "pattern": "l/{package}_{version}.tgz", "kind": "blob",
                    "filename": "{package}_{version}.tgz", "headers": {"X-A": "b"}}]}),
                "`headers` needs `prefer`",
            ),
            (
                json!({"params": [{"name": "snapshot", "form": "minor_version"}]}),
                "other than package",
            ),
        ] {
            let e = refused(patch.clone());
            assert!(e.contains(why), "{patch}: {e}");
        }
    }
}

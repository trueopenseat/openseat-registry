//! The declaration a script makes with `repo_type(...)`: the manifest, the
//! route table and the name rule. Everything here is data the host
//! evaluates natively, so serving a request never runs Starlark (AD-13).

use openseat_starlark_host::Json;
use registry_repo::types::{
    FormFields, Manifest, Method, Route, RouteKind, SidecarDecl, Variant, default_hold,
};

/// The Host API versions this host runs: N and N−1 (AD-11). Version 1 is
/// the first, so there is no N−1 yet.
pub const SUPPORTED_APIS: &[u64] = &[1];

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
}

impl NameRule {
    pub fn normalise(&self, raw: &str) -> Option<String> {
        let n = if self.lowercase {
            raw.to_ascii_lowercase()
        } else {
            raw.to_owned()
        };
        let ok = !n.is_empty()
            && n.len() <= self.max_len
            && n.as_bytes()[0].is_ascii_alphanumeric()
            && n.bytes().all(|b| {
                (if self.lowercase {
                    b.is_ascii_lowercase() || b.is_ascii_digit()
                } else {
                    b.is_ascii_alphanumeric()
                }) || self.extra.as_bytes().contains(&b)
            });
        ok.then_some(n)
    }
}

/// A parsed declaration.
pub struct Declared {
    pub manifest: Manifest,
    pub routes: Vec<Route>,
    pub names: NameRule,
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
const PLACEHOLDERS: &[&str] = &["{package}", "{version}", "{filename}"];

/// Checks a route pattern: relative, and each `{…}` a whole segment naming
/// a known placeholder.
fn check_pattern(pattern: &str) -> Result<(), String> {
    if pattern.starts_with('/') || pattern.split('/').any(|s| s == "..") {
        return Err(format!("repo_type(): route `{pattern}` must be relative"));
    }
    for seg in pattern.split('/') {
        if (seg.contains('{') || seg.contains('}')) && !PLACEHOLDERS.contains(&seg) {
            return Err(format!(
                "repo_type(): route `{pattern}`: `{seg}` is not one of {}",
                PLACEHOLDERS.join(", ")
            ));
        }
    }
    Ok(())
}

/// Checks a doc key: relative, not empty, and `{package}` its only
/// placeholder (the only one the host fills in).
fn check_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.starts_with('/') || key.split('/').any(|s| s == "..") {
        return Err(format!(
            "repo_type(): doc key `{key}` must be relative and not empty"
        ));
    }
    if key.replace("{package}", "").contains(['{', '}']) {
        return Err(format!(
            "repo_type(): doc key `{key}` may hold no placeholder but {{package}}"
        ));
    }
    Ok(())
}

/// The punctuation a name rule may allow besides letters and digits: the
/// characters that need no escaping in a URL path segment and mean nothing to
/// the router (RFC 3986 unreserved and sub-delims, plus `:` and `@`). `/`, `?`,
/// `#`, `%`, `\`, `"`, `<`, `>`, `` ` `` and brackets are never allowed.
const NAME_EXTRA: &str = "-._~+@:!$&'()*,;=";

/// Checks and parses `names = {...}`.
fn name_rule(type_name: &str, n: &serde_json::Map<String, Json>) -> Result<NameRule, String> {
    known_keys(n, "`names`", &["lowercase", "max_len", "extra", "code"])?;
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
    Ok(NameRule {
        lowercase,
        max_len,
        extra,
        code,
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
/// action?: {field, value}}`: the names of the form's fields.
fn form_fields(v: Option<&Json>) -> Result<FormFields, String> {
    let f = v
        .and_then(Json::as_object)
        .ok_or("repo_type(): a form_upload route needs `form`, a dict")?;
    known_keys(
        f,
        "`form`",
        &["file", "package", "version", "sha256", "action"],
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
    let out = FormFields {
        file: field("file")?,
        package: field("package")?,
        version: field("version")?,
        sha256,
        action,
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

/// Checks and parses `repo_type(...)`'s keyword arguments.
pub fn parse(d: &serde_json::Map<String, Json>) -> Result<Declared, String> {
    const KEYS: &[&str] = &[
        "name",
        "api",
        "media_types",
        "purl_type",
        "names",
        "routes",
        "variants",
        "redirect_unnormalised",
        "sidecars",
    ];
    if let Some(k) = d.keys().find(|k| !KEYS.contains(&k.as_str())) {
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
    if !SUPPORTED_APIS.contains(&api) {
        return Err(format!(
            "repo_type(): api {api} is not supported; this host runs api {SUPPORTED_APIS:?}"
        ));
    }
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
        },
        Some(Json::Object(n)) => name_rule(name, n)?,
        Some(_) => return Err("repo_type(): `names` must be a dict".to_owned()),
    };

    let mut routes = Vec::new();
    for r in d
        .get("routes")
        .and_then(Json::as_array)
        .ok_or("repo_type(): `routes` must be a list of dicts")?
    {
        let r = r.as_object().ok_or("repo_type(): each route is a dict")?;
        let extra_key = match r.get("kind").and_then(Json::as_str) {
            Some("index_doc") => Some("key"),
            Some("json_api") => Some("name"),
            Some("form_upload") => Some("form"),
            _ => None,
        };
        let keys: Vec<&str> = ["method", "pattern", "kind"]
            .into_iter()
            .chain(extra_key)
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
                check_key(&key)?;
                RouteKind::IndexDoc { key }
            }
            "blob" => RouteKind::Blob,
            "upload" => RouteKind::Upload,
            "form_upload" => RouteKind::FormUpload(form_fields(r.get("form"))?),
            "json_api" => RouteKind::JsonApi {
                name: str_of(r, "name")?.to_owned(),
            },
            k => return Err(format!("repo_type(): route kind `{k}` is unknown")),
        };
        routes.push(Route {
            method,
            pattern,
            kind,
        });
    }
    Ok(Declared {
        manifest: Manifest {
            name: name.to_owned(),
            api: api as u32,
            media_types,
            default_hold: default_hold(name),
            purl_type,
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
        match parse(&declared(patch)) {
            Ok(_) => panic!("accepted"),
            Err(e) => e,
        }
    }

    #[test]
    fn a_plain_declaration_loads() {
        let d = parse(&declared(json!({}))).unwrap();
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
        ] {
            let e = refused(json!({ "names": names.clone() }));
            assert!(e.contains("names."), "{names}: {e}");
        }
        let d = parse(&declared(
            json!({"names": {"max_len": 1000, "extra": "-~"}}),
        ))
        .unwrap();
        assert_eq!((d.names.max_len, d.names.extra.as_str()), (256, "-~"));
        let all = parse(&declared(json!({"names": {"extra": NAME_EXTRA}}))).unwrap();
        assert_eq!(all.names.extra, NAME_EXTRA);
    }

    /// F23: variants, the redirect flag, sidecars and form uploads are
    /// manifest and route data the host acts on.
    #[test]
    fn negotiation_redirects_sidecars_and_forms_are_data() {
        let d = parse(&declared(json!({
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
        })))
        .unwrap();
        let m = &d.manifest;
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
            (route("simple/{name}/", "simple/x/"), "not one of"),
            (route("simple/x{package}/", "simple/x/"), "not one of"),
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
        assert!(parse(&declared(both)).is_ok());
    }
}

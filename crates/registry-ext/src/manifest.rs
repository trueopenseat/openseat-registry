//! The declaration a script makes with `repo_type(...)`: the manifest, the
//! route table and the name rule. Everything here is data the host
//! evaluates natively, so serving a request never runs Starlark (AD-13).

use openseat_starlark_host::Json;
use registry_repo::types::{Manifest, Method, Route, RouteKind, default_hold};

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

/// Checks and parses `repo_type(...)`'s keyword arguments.
pub fn parse(d: &serde_json::Map<String, Json>) -> Result<Declared, String> {
    const KEYS: &[&str] = &["name", "api", "media_types", "purl_type", "names", "routes"];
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
        .map(|a| {
            a.iter()
                .filter_map(|m| m.as_str().map(str::to_owned))
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty())
        .ok_or("repo_type(): `media_types` must be a non-empty list of strings")?;
    let purl_type = str_of(d, "purl_type")?.to_owned();

    let names = match d.get("names") {
        None => NameRule {
            lowercase: true,
            max_len: 100,
            extra: "._-".to_owned(),
            code: format!("{name}.invalid_name"),
        },
        Some(Json::Object(n)) => NameRule {
            lowercase: n.get("lowercase").and_then(Json::as_bool).unwrap_or(true),
            max_len: n
                .get("max_len")
                .and_then(Json::as_u64)
                .map_or(100, |m| m.min(256) as usize),
            extra: n
                .get("extra")
                .and_then(Json::as_str)
                .unwrap_or("._-")
                .chars()
                .filter(|c| c.is_ascii_punctuation() && *c != '/')
                .collect(),
            code: n
                .get("code")
                .and_then(Json::as_str)
                .map_or_else(|| format!("{name}.invalid_name"), str::to_owned),
        },
        Some(_) => return Err("repo_type(): `names` must be a dict".to_owned()),
    };

    let mut routes = Vec::new();
    for r in d
        .get("routes")
        .and_then(Json::as_array)
        .ok_or("repo_type(): `routes` must be a list of dicts")?
    {
        let r = r.as_object().ok_or("repo_type(): each route is a dict")?;
        let method = match str_of(r, "method")? {
            "GET" => Method::Get,
            "PUT" => Method::Put,
            "POST" => Method::Post,
            m => return Err(format!("repo_type(): method {m} is not GET, PUT or POST")),
        };
        let pattern = str_of(r, "pattern")?.to_owned();
        if pattern.starts_with('/') || pattern.split('/').any(|s| s == "..") {
            return Err(format!("repo_type(): route `{pattern}` must be relative"));
        }
        let kind = match str_of(r, "kind")? {
            "index_doc" => RouteKind::IndexDoc {
                key: str_of(r, "key")?.to_owned(),
            },
            "blob" => RouteKind::Blob,
            "upload" => RouteKind::Upload,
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
        },
        routes,
        names,
    })
}

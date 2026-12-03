//! The API-surface check of the extension kit (story 4.3; E04 R5;
//! host-api-v1 Versioning): within an api, changes are additive only. The
//! surface a script sees — the prelude's host functions with their
//! parameters, the functions a script defines, the manifest keys and the
//! facts keys — is recorded in `conformance/extension-kit/api-surface.json`;
//! [`compare`] fails when a recorded name is gone or renamed, and asks for
//! an addition to be recorded so the next removal is caught too.

use crate::manifest::{Apis, MANIFEST_KEYS, NAME_KEYS, ROUTE_KEYS, ROUTE_KINDS, ROUTE_METHODS};
use crate::{FACT_KEYS, FUNCTIONS, PRELUDE, policy};
use serde_json::{Map, Value, json};

/// The names a prelude binds: `name → [parameters]` for functions (a
/// struct member is `struct.member`), and the names bound to anything
/// else (constants).
pub fn prelude_names(prelude: &str) -> (Map<String, Value>, Vec<String>) {
    let mut functions = Map::new();
    let mut constants = Vec::new();
    let mut within: Option<String> = None;
    for line in prelude.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if within.is_some() && trimmed == ")" {
            within = None;
            continue;
        }
        let nested = line.starts_with(' ');
        if let Some(rest) = trimmed.strip_prefix("def ").filter(|_| !nested) {
            if let Some((name, rest)) = rest.split_once('(') {
                let params = rest.rsplit_once(')').map_or("", |(p, _)| p);
                functions.insert(name.trim().to_owned(), json!(parameters(params)));
            }
            continue;
        }
        let Some((name, value)) = trimmed.split_once(" = ") else {
            continue;
        };
        let name = name.trim();
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let full = match (&within, nested) {
            (Some(s), true) => format!("{s}.{name}"),
            (_, true) => continue,
            (_, false) => name.to_owned(),
        };
        if value.starts_with("struct(") && !nested {
            within = Some(full);
        } else if let Some(rest) = value.strip_prefix("lambda") {
            let params = rest.split_once(':').map_or("", |(p, _)| p);
            functions.insert(full, json!(parameters(params)));
        } else {
            constants.push(full);
        }
    }
    constants.sort();
    (functions, constants)
}

/// Parameter names, defaults dropped (`**kw` kept as written).
fn parameters(list: &str) -> Vec<String> {
    list.split(',')
        .map(|p| p.split('=').next().unwrap_or_default().trim().to_owned())
        .filter(|p| !p.is_empty())
        .collect()
}

fn strings(items: &[&str]) -> Value {
    let mut v: Vec<&str> = items.to_vec();
    v.sort_unstable();
    json!(v)
}

/// The surface this host offers at N, for both script kinds.
pub fn current() -> Value {
    let (host_fns, host_consts) = prelude_names(PRELUDE);
    let (policy_fns, policy_consts) = prelude_names(policy::PRELUDE);
    json!({
        "host": {
            "api": Apis::HOST.n(),
            "functions": host_fns,
            "constants": host_consts,
            "script_functions": strings(FUNCTIONS),
            "manifest": strings(MANIFEST_KEYS),
            "names": strings(NAME_KEYS),
            "route_keys": strings(ROUTE_KEYS),
            "route_kinds": strings(ROUTE_KINDS),
            "route_methods": strings(ROUTE_METHODS),
            "facts": strings(FACT_KEYS),
        },
        "policy": {
            "api": Apis::POLICY.n(),
            "functions": policy_fns,
            "constants": policy_consts,
            "script_functions": strings(policy::FUNCTIONS),
            "manifest": strings(policy::POLICY_KEYS),
        },
    })
}

fn names(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect(),
        Value::Object(o) => o.keys().cloned().collect(),
        _ => Vec::new(),
    }
}

/// What breaks the additive rule between `recorded` and `current` (empty:
/// none). A recorded name that is gone, or a function whose parameters
/// changed, is a breaking change within the api; a new name must be
/// recorded.
pub fn compare(recorded: &Value, current: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    for kind in ["host", "policy"] {
        let (r, c) = (&recorded[kind], &current[kind]);
        if r["api"] != c["api"] {
            problems.push(format!(
                "{kind}: the surface file records api {}, the host runs api {}; record the new api's surface",
                r["api"], c["api"]
            ));
            continue;
        }
        let api = &c["api"];
        let mut sections: Vec<&String> = r
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, _)| k)
            .collect();
        for k in c.as_object().into_iter().flatten().map(|(k, _)| k) {
            if !sections.contains(&k) {
                sections.push(k);
            }
        }
        for section in sections.into_iter().filter(|s| *s != "api") {
            let (rs, cs) = (names(&r[section]), names(&c[section]));
            for n in &rs {
                if !cs.contains(n) {
                    problems.push(format!(
                        "{kind} api {api}: `{n}` ({section}) was removed or renamed; within an api changes are additive only, so this needs a new api"
                    ));
                } else if section == "functions" && r[section][n] != c[section][n] {
                    problems.push(format!(
                        "{kind} api {api}: the parameters of `{n}` changed from {} to {}; within an api changes are additive only",
                        r[section][n], c[section][n]
                    ));
                }
            }
            for n in cs.iter().filter(|n| !rs.contains(n)) {
                problems.push(format!(
                    "{kind} api {api}: `{n}` ({section}) is new; record it in conformance/extension-kit/api-surface.json"
                ));
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prelude_is_read_as_a_script_sees_it() {
        let (f, c) = prelude_names(PRELUDE);
        assert_eq!(f["archive.read"], json!(["path", "max", "inflate"]));
        assert_eq!(f["archive.format"], json!([]));
        assert_eq!(f["repo_type"], json!(["**kw"]));
        assert_eq!(
            f["doc"],
            json!(["key", "media_type", "json", "text", "variant"])
        );
        assert!(c.is_empty(), "{c:?}");
        let (f, c) = prelude_names(policy::PRELUDE);
        assert_eq!(f["policy"], json!(["**kw"]));
        assert_eq!(c, ["allow", "deny", "needs_review"]);
    }
}

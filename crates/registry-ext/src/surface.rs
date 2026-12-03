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
/// else (constants). A parameter is recorded as written, with its default
/// (`max=None`), so a default that changes or goes is a change too.
pub fn prelude_names(prelude: &str) -> (Map<String, Value>, Vec<String>) {
    let mut functions = Map::new();
    let mut constants = Vec::new();
    let mut within: Option<String> = None;
    let mut lines = prelude.lines();
    while let Some(line) = lines.next() {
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
                // A signature may span lines: read up to its `)`.
                let mut sig = rest.to_owned();
                while find_top(&format!("({sig}"), ')').is_none() {
                    match lines.next() {
                        Some(l) => {
                            sig.push(' ');
                            sig.push_str(l.trim());
                        }
                        None => break,
                    }
                }
                let wrapped = format!("({sig}");
                let params = find_top(&wrapped, ')').map_or("", |i| &wrapped[1..i]);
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
            let params = find_top(rest, ':').map_or("", |i| &rest[..i]);
            functions.insert(full, json!(parameters(params)));
        } else {
            constants.push(full);
        }
    }
    constants.sort();
    (functions, constants)
}

/// The byte offset of the first `ch` in `s` outside string literals and
/// brackets (`(` opens one level, so `find_top("(a, b)", ')')` finds the
/// closing one).
fn find_top(s: &str, ch: char) -> Option<usize> {
    split_points(s, ch).into_iter().next()
}

/// Offsets of every `ch` outside string literals and nested brackets.
fn split_points(s: &str, ch: char) -> Vec<usize> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if ch != c || depth > 1 => depth -= 1,
            _ if c == ch && depth == if ch == ')' { 1 } else { 0 } => out.push(i),
            _ => {}
        }
    }
    out
}

/// Parameters as written, whitespace around `=` dropped (`max=None`;
/// `**kw` kept).
fn parameters(list: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut from = 0;
    for at in split_points(list, ',').into_iter().chain([list.len()]) {
        let p = list[from..at].trim();
        from = (at + 1).min(list.len());
        if p.is_empty() {
            continue;
        }
        parts.push(match find_top(p, '=') {
            Some(i) => format!("{}={}", p[..i].trim(), p[i + 1..].trim()),
            None => p.to_owned(),
        });
    }
    parts
}

fn strings(items: &[&str]) -> Value {
    let mut v: Vec<&str> = items.to_vec();
    v.sort_unstable();
    json!(v)
}

/// The surface this release offers: one entry per api each script kind
/// runs (N and N−1).
pub fn current() -> Value {
    current_at(Apis::HOST, Apis::POLICY)
}

/// The surface of a host running `host` and `policy`: for each kind, one
/// surface per api it runs, oldest first, without the host functions that
/// api no longer has.
pub fn current_at(host: Apis, policy: Apis) -> Value {
    let (host_fns, host_consts) = prelude_names(PRELUDE);
    let (policy_fns, policy_consts) = prelude_names(policy::PRELUDE);
    let at = |fns: &Map<String, Value>, apis: Apis, api: u64| -> Value {
        Value::Object(
            fns.iter()
                .filter(|(n, _)| !apis.removed_at(n, api))
                .map(|(n, p)| (n.clone(), p.clone()))
                .collect(),
        )
    };
    let hosts: Vec<Value> = host
        .supported()
        .into_iter()
        .map(|api| {
            json!({
                "api": api,
                "functions": at(&host_fns, host, api),
                "constants": host_consts,
                "script_functions": strings(FUNCTIONS),
                "manifest": strings(MANIFEST_KEYS),
                "names": strings(NAME_KEYS),
                "route_keys": strings(ROUTE_KEYS),
                "route_kinds": strings(ROUTE_KINDS),
                "route_methods": strings(ROUTE_METHODS),
                "facts": strings(FACT_KEYS),
            })
        })
        .collect();
    let policies: Vec<Value> = policy
        .supported()
        .into_iter()
        .map(|api| {
            json!({
                "api": api,
                "functions": at(&policy_fns, policy, api),
                "constants": policy_consts,
                "script_functions": strings(policy::FUNCTIONS),
                "manifest": strings(policy::POLICY_KEYS),
            })
        })
        .collect();
    json!({ "host": hosts, "policy": policies })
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
/// none). Each api the host runs (N and N−1) is compared with the surface
/// recorded for that api: a recorded name that is gone, or a function
/// whose parameters changed, is a breaking change within the api; a new
/// name must be recorded, and so must an api with no recorded surface.
pub fn compare(recorded: &Value, current: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    for kind in ["host", "policy"] {
        let (Some(rec), Some(cur)) = (recorded[kind].as_array(), current[kind].as_array()) else {
            problems.push(format!(
                "{kind}: the surface file must hold a list of surfaces, one per api"
            ));
            continue;
        };
        for c in cur {
            let api = &c["api"];
            let Some(r) = rec.iter().find(|r| r["api"] == *api) else {
                problems.push(format!(
                    "{kind}: the host runs api {api}, which the surface file does not record; record api {api}'s surface beside the others"
                ));
                continue;
            };
            compare_one(kind, api, r, c, &mut problems);
        }
    }
    problems
}

fn compare_one(kind: &str, api: &Value, r: &Value, c: &Value, problems: &mut Vec<String>) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prelude_is_read_as_a_script_sees_it() {
        let (f, c) = prelude_names(PRELUDE);
        assert_eq!(
            f["archive.read"],
            json!(["path", "max=None", "inflate=None"])
        );
        assert_eq!(f["archive.format"], json!([]));
        assert_eq!(f["archive.git_tree_hash"], json!(["prefix=\"\""]));
        assert_eq!(f["repo_type"], json!(["**kw"]));
        assert_eq!(
            f["doc"],
            json!([
                "key",
                "media_type",
                "json=None",
                "text=None",
                "variant=\"default\""
            ])
        );
        assert!(c.is_empty(), "{c:?}");
        let (f, c) = prelude_names(policy::PRELUDE);
        assert_eq!(f["policy"], json!(["**kw"]));
        assert_eq!(c, ["allow", "deny", "needs_review"]);
    }

    /// Defaults are recorded, a default holding `,` `:` or `=` stays whole,
    /// and a signature over several lines keeps its parameters.
    #[test]
    fn parameters_keep_their_defaults_whole() {
        let prelude = r#"
s = struct(
    split = lambda text, sep = ":", keep = {"a": 1, "b": 2}: _host("s.split", text),
    pick = lambda x = "a,b=c": _host("s.pick", x),
)

def wide(
        first,
        second = (1, 2),
        third = None):
    return first
"#;
        let (f, c) = prelude_names(prelude);
        assert!(c.is_empty(), "{c:?}");
        assert_eq!(
            f["s.split"],
            json!(["text", "sep=\":\"", "keep={\"a\": 1, \"b\": 2}"])
        );
        assert_eq!(f["s.pick"], json!(["x=\"a,b=c\""]));
        assert_eq!(f["wide"], json!(["first", "second=(1, 2)", "third=None"]));
    }

    /// N−1 keeps its own recorded surface once N exists: a name removed
    /// from api 1 fails although api 2 never had it, and an api with no
    /// recorded surface fails.
    #[cfg(feature = "test-fixtures")]
    #[test]
    fn each_api_the_host_runs_is_checked() {
        let now = current_at(Apis::TEST_PAIR, Apis::POLICY);
        let hosts = now["host"].as_array().unwrap();
        assert_eq!(hosts.len(), 2);
        assert!(hosts[0]["functions"].get("archive.list").is_some());
        assert!(hosts[1]["functions"].get("archive.list").is_none());
        assert!(compare(&now, &now).is_empty());

        // Only api 2 recorded: api 1 (N−1) must be recorded too.
        let mut rec = now.clone();
        rec["host"] = json!([hosts[1].clone()]);
        let p = compare(&rec, &now);
        assert!(
            p.iter()
                .any(|m| m
                    .contains("host: the host runs api 1, which the surface file does not record")),
            "{p:#?}"
        );

        // A name api 1 recorded and the host no longer offers at api 1.
        let mut cur = now.clone();
        cur["host"][0]["functions"]
            .as_object_mut()
            .unwrap()
            .remove("archive.list");
        let p = compare(&now, &cur);
        assert!(
            p.iter()
                .any(|m| m.contains("host api 1: `archive.list` (functions) was removed")),
            "{p:#?}"
        );
    }
}

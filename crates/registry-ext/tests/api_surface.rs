//! Story 4.3 crit 4 (E04 R5): changes within an api stay additive. The
//! surface this host offers — host functions and their parameters, the
//! functions a script defines, manifest, name-rule, route and facts keys,
//! and the policy API's — equals the one recorded in
//! `conformance/extension-kit/api-surface.json`; removing or renaming any
//! recorded name fails.

use registry_ext::surface::{compare, current};
use serde_json::Value;
use std::path::PathBuf;

fn recorded() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/extension-kit/api-surface.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_surface_is_the_recorded_one() {
    let problems = compare(&recorded(), &current());
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn removing_or_renaming_a_name_fails() {
    let rec = recorded();
    let fns = |v: &Value| v["host"][0]["functions"].as_object().unwrap().clone();

    // A host function removed.
    let mut c = current();
    let mut f = fns(&c);
    f.remove("archive.read");
    c["host"][0]["functions"] = Value::Object(f);
    let p = compare(&rec, &c);
    assert!(
        p.iter()
            .any(|m| m.contains("`archive.read` (functions) was removed or renamed")),
        "{p:#?}"
    );

    // A host function renamed: the old name is gone, the new one is new.
    let mut c = current();
    let mut f = fns(&c);
    let v = f.remove("semver.compare").unwrap();
    f.insert("semver.cmp".into(), v);
    c["host"][0]["functions"] = Value::Object(f);
    let p = compare(&rec, &c);
    assert!(
        p.iter()
            .any(|m| m.contains("`semver.compare` (functions) was removed")),
        "{p:#?}"
    );
    assert!(
        p.iter()
            .any(|m| m.contains("`semver.cmp` (functions) is new")),
        "{p:#?}"
    );

    // A parameter renamed.
    let mut c = current();
    c["host"][0]["functions"]["archive.read"] =
        serde_json::json!(["path", "limit=None", "inflate=None"]);
    let p = compare(&rec, &c);
    assert!(
        p.iter()
            .any(|m| m.contains("parameters of `archive.read` changed")),
        "{p:#?}"
    );

    // A manifest field renamed, and a policy constant removed.
    let mut c = current();
    let m: Vec<Value> = c["host"][0]["manifest"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            if k == "purl_type" {
                "purl".into()
            } else {
                k.clone()
            }
        })
        .collect();
    c["host"][0]["manifest"] = Value::Array(m);
    c["policy"][0]["constants"] = serde_json::json!(["allow", "deny"]);
    let p = compare(&rec, &c);
    assert!(
        p.iter()
            .any(|m| m.contains("host api 1: `purl_type` (manifest) was removed")),
        "{p:#?}"
    );
    assert!(
        p.iter()
            .any(|m| m.contains("policy api 1: `needs_review` (constants) was removed")),
        "{p:#?}"
    );

    // A default dropped (an optional parameter made required) or changed.
    let mut c = current();
    c["host"][0]["functions"]["archive.read"] = serde_json::json!(["path", "max", "inflate=None"]);
    let p = compare(&rec, &c);
    assert!(
        p.iter()
            .any(|m| m.contains("parameters of `archive.read` changed")),
        "{p:#?}"
    );

    // An api bump needs its own recorded surface.
    let mut c = current();
    c["host"][0]["api"] = 2.into();
    let p = compare(&rec, &c);
    assert!(
        p.iter()
            .any(|m| m.contains("the host runs api 2, which the surface file does not record")),
        "{p:#?}"
    );
}

/// Every host function the prelude binds reaches a dispatch arm of the
/// host: a call from a script never answers "there is no host function",
/// so a prelude name whose arm was dropped or renamed fails here.
#[test]
fn every_recorded_host_function_is_dispatched() {
    use registry_ext::{ExtLimits, Pool, StarlarkType, kit};
    use registry_repo::types::{ArchiveReader, RepoType, UploadInput};
    let rec = recorded();
    let up = UploadInput {
        package: "demo".into(),
        version: "1.0".into(),
        filename: "demo-1.0.tar.gz".into(),
        size: 0,
    };
    let a = ArchiveReader::from_bytes(kit::tar_gz(&[("README", b"x")]));
    let bound: Vec<&str> = registry_ext::PRELUDE
        .split("_host(\"")
        .skip(1)
        .filter_map(|s| s.split('"').next())
        .collect();
    let mut checked = 0;
    for (name, params) in rec["host"][0]["functions"].as_object().unwrap() {
        if !bound.contains(&name.as_str()) {
            continue; // a def written in the prelude itself (doc, artifact)
        }
        let args: Vec<&str> = params
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| !p.as_str().unwrap().contains('=') && !p.as_str().unwrap().starts_with('*'))
            .map(|_| "\"x\"")
            .collect();
        let script = format!(
            r#"
repo_type(name = "probe", api = 1, media_types = ["application/x-p"], purl_type = "generic",
          routes = [{{"method": "PUT", "pattern": "upload/{{package}}/{{version}}/{{filename}}", "kind": "upload"}}])

def validate(u):
    {name}({args})
    return artifact(package = u["package"], version = u["version"], filename = u["filename"],
                    media_type = "application/x-p", purl = "pkg:generic/%s@%s" % (u["package"], u["version"]))

def facts(a):
    return {{"purl": a["purl"]}}

def render_package(ctx, package, files):
    return []

def render_root(ctx, names):
    return []
"#,
            args = args.join(", ")
        );
        let t =
            StarlarkType::try_load_in(&Pool::shared(), "probe.star", &script, ExtLimits::default())
                .unwrap_or_else(|e| panic!("{name}: {}", e.message));
        if let Err(e) = t.validate(&up, &a) {
            assert!(
                !e.message.contains("there is no host function"),
                "{name}: {}",
                e.message
            );
        }
        checked += 1;
    }
    assert_eq!(
        checked,
        bound.len(),
        "every _host name is recorded: {bound:?}"
    );
}

/// The guide documents every recorded function, and the sample and the
/// template use only recorded host functions (an author works from the
/// guide alone).
#[test]
fn the_guide_documents_the_recorded_surface() {
    let rec = recorded();
    let guide = registry_ext::kit::AUTHORING;
    let mut known: Vec<String> = Vec::new();
    for kind in ["host", "policy"] {
        for (name, _) in rec[kind][0]["functions"].as_object().unwrap() {
            assert!(
                guide.contains(&format!("{name}(")),
                "AUTHORING.md does not document `{name}`"
            );
            known.push(name.clone());
        }
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/extension-kit");
    for script in [
        "sample/datapack.star",
        "template/type.star",
        "policy-sample/licence-review.star",
    ] {
        let text = std::fs::read_to_string(root.join(script)).unwrap();
        for module in ["archive", "parse", "semver", "pep440", "name"] {
            for (i, _) in text.match_indices(&format!("{module}.")) {
                let before = text[..i].chars().last();
                if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
                    continue;
                }
                let call: String = text[i..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                    .collect();
                if text[i + call.len()..].starts_with('(') {
                    assert!(
                        known.contains(&call),
                        "{script} calls `{call}`, which is not recorded"
                    );
                }
            }
        }
    }
}

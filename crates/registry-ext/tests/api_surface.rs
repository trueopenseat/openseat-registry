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
    let fns = |v: &Value| v["host"]["functions"].as_object().unwrap().clone();

    // A host function removed.
    let mut c = current();
    let mut f = fns(&c);
    f.remove("archive.read");
    c["host"]["functions"] = Value::Object(f);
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
    c["host"]["functions"] = Value::Object(f);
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
    c["host"]["functions"]["archive.read"] = serde_json::json!(["path", "limit", "inflate"]);
    let p = compare(&rec, &c);
    assert!(
        p.iter()
            .any(|m| m.contains("parameters of `archive.read` changed")),
        "{p:#?}"
    );

    // A manifest field renamed, and a policy constant removed.
    let mut c = current();
    let m: Vec<Value> = c["host"]["manifest"]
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
    c["host"]["manifest"] = Value::Array(m);
    c["policy"]["constants"] = serde_json::json!(["allow", "deny"]);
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

    // An api bump needs its own recorded surface.
    let mut c = current();
    c["host"]["api"] = 2.into();
    let p = compare(&rec, &c);
    assert!(
        p.iter()
            .any(|m| m.contains("records api 1, the host runs api 2")),
        "{p:#?}"
    );
}

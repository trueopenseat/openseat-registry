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

fn limits_json(l: &openseat_starlark_host::Limits) -> Value {
    serde_json::json!({
        "ticks": l.ticks, "heap": l.heap, "wall_ms": l.wall.as_millis() as u64,
        "result_nodes": l.result_nodes, "result_text": l.result_text, "read": l.read,
    })
}

/// The keys of each dict a type's functions receive, observed from a
/// probe script that answers with them (`fail` carries them out).
fn observed_inputs() -> Value {
    use registry_ext::{ExtLimits, Pool, StarlarkType, kit};
    use registry_repo::types::*;
    let probe = r#"
repo_type(name = "probe", api = 1, media_types = ["application/x-p"], purl_type = "generic",
          routes = [{"method": "PUT", "pattern": "upload/{package}/{version}/{filename}", "kind": "upload"}])

def _keys(d):
    return ",".join(sorted(d.keys()))

def validate(u):
    fail("probe.keys", _keys(u))

def facts(a):
    fail("probe.keys", _keys(a))

def render_package(ctx, package, files):
    fail("probe.keys", _keys(ctx) + "|" + _keys(files[0]))

def render_root(ctx, names):
    fail("probe.keys", _keys(ctx))
"#;
    let t = StarlarkType::try_load_in(&Pool::shared(), "probe.star", probe, ExtLimits::default())
        .unwrap_or_else(|e| panic!("{}", e.message));
    let keys = |r: Result<(), TypeError>| -> String {
        let e = r.unwrap_err();
        assert_eq!(e.code, "probe.keys", "{}", e.message);
        e.message
    };
    let list = |s: &str| -> Value { serde_json::json!(s.split(',').collect::<Vec<_>>()) };
    let a = ArchiveReader::from_bytes(kit::tar_gz(&[("README", b"x")]));
    let up = UploadInput {
        package: "d".into(),
        version: "1".into(),
        filename: "d-1".into(),
        size: 1,
        source: UploadSource::default(),
        upstream_meta: None,
    };
    let art = ValidatedArtifact {
        package: "d".into(),
        version: "1".into(),
        filename: "d-1".into(),
        media_type: "application/x-p".into(),
        purl: "pkg:generic/d@1".into(),
        sidecars: Vec::new(),
    };
    let ctx = RenderCtx {
        base_path: "/b".into(),
        public_url: "http://x".into(),
        repo_id: String::new(),
        params: Default::default(),
        upstream_index: None,
    };
    let file = MemberFileView {
        version: "1".into(),
        filename: "d-1".into(),
        digest: None,
        size: 1,
        yanked: false,
        facts: serde_json::json!({}),
        uploaded_at: Some(1),
        yank_reason: None,
        yanked_at: None,
        provenance: false,
        tags: Vec::new(),
        deprecated: None,
    };
    let upload = keys(t.validate(&up, &a).map(|_| ()));
    let artifact = keys(t.facts(&art, &a).map(|_| ()));
    let pkg = keys(t.render_package(&ctx, "d", &[file]).map(|_| ()));
    let (render_ctx, files) = pkg.split_once('|').unwrap();
    let root_ctx = keys(t.render_root(&ctx, &["d".into()]).map(|_| ()));
    assert_eq!(render_ctx, root_ctx, "both renders get one ctx");
    serde_json::json!({
        "upload": list(&upload),
        "artifact": list(&artifact),
        "render_ctx": list(render_ctx),
        "files": list(files),
    })
}

/// The surface as the host offers it: the names `current()` reads, plus
/// the input dicts observed from a running script and the default
/// limits. The policy `ctx` keys are observed where the dict is built
/// (registry-lifecycle `decide_ctx` test against this file).
fn observed() -> Value {
    let mut c = current();
    let inputs = observed_inputs();
    let d = registry_ext::ExtLimits::default();
    let host_limits = serde_json::json!({
        "load": limits_json(&d.load), "validate": limits_json(&d.validate),
        "facts": limits_json(&d.facts), "render_package": limits_json(&d.render_package),
        "render_root": limits_json(&d.render_root),
    });
    for h in c["host"].as_array_mut().unwrap() {
        h["inputs"] = inputs.clone();
        h["limits"] = host_limits.clone();
    }
    let p = registry_ext::policy::PolicyLimits::default();
    let rec = recorded();
    for (i, h) in c["policy"].as_array_mut().unwrap().iter_mut().enumerate() {
        h["limits"] =
            serde_json::json!({ "load": limits_json(&p.load), "decide": limits_json(&p.decide) });
        h["inputs"] = rec["policy"][i]["inputs"].clone();
    }
    c
}

#[test]
fn the_surface_is_the_recorded_one() {
    let problems = compare(&recorded(), &observed());
    assert!(problems.is_empty(), "{problems:#?}");
}

/// Crit 4 for inputs and limits: a key removed from a dict a script
/// receives, or a lowered default limit, fails; a raised one must be
/// recorded.
#[test]
fn removing_an_input_key_or_lowering_a_limit_fails() {
    let rec = recorded();
    let mut c = observed();
    let keys: Vec<Value> = c["host"][0]["inputs"]["upload"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| *k != "size")
        .cloned()
        .collect();
    c["host"][0]["inputs"]["upload"] = Value::Array(keys);
    c["policy"][0]["inputs"]["ctx"] = serde_json::json!(["api", "facts", "verdicts"]);
    let ticks = c["host"][0]["limits"]["validate"]["ticks"]
        .as_u64()
        .unwrap();
    c["host"][0]["limits"]["validate"]["ticks"] = (ticks - 1).into();
    c["host"][0]["limits"]["render_root"]["heap"] = (c["host"][0]["limits"]["render_root"]["heap"]
        .as_u64()
        .unwrap()
        * 2)
    .into();
    let p = compare(&rec, &c);
    for want in [
        "host api 1: `upload.size` (inputs) was removed",
        "policy api 1: `ctx.exemptions` (inputs) was removed",
        "host api 1: the default limit `validate.ticks` was lowered",
        "host api 1: the default limit `render_root.heap` was raised",
    ] {
        assert!(p.iter().any(|m| m.contains(want)), "{want}: {p:#?}");
    }
}

#[test]
fn removing_or_renaming_a_name_fails() {
    let rec = recorded();
    let fns = |v: &Value| v["host"][0]["functions"].as_object().unwrap().clone();

    // A host function removed.
    let mut c = observed();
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
    let mut c = observed();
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
    let mut c = observed();
    c["host"][0]["functions"]["archive.read"] =
        serde_json::json!(["path", "limit=None", "inflate=None"]);
    let p = compare(&rec, &c);
    assert!(
        p.iter()
            .any(|m| m.contains("parameters of `archive.read` changed")),
        "{p:#?}"
    );

    // A manifest field renamed, and a policy constant removed.
    let mut c = observed();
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
    let mut c = observed();
    c["host"][0]["functions"]["archive.read"] = serde_json::json!(["path", "max", "inflate=None"]);
    let p = compare(&rec, &c);
    assert!(
        p.iter()
            .any(|m| m.contains("parameters of `archive.read` changed")),
        "{p:#?}"
    );

    // An api bump needs its own recorded surface.
    let mut c = observed();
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
    use registry_repo::types::{ArchiveReader, RepoType, UploadInput, UploadSource};
    let rec = recorded();
    let up = UploadInput {
        package: "demo".into(),
        version: "1.0".into(),
        filename: "demo-1.0.tar.gz".into(),
        size: 0,
        source: UploadSource::default(),
        upstream_meta: None,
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

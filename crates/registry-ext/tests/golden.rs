//! Spike 4.1 crit 3: the golden files of the extension kit, through the
//! `RepoType` trait, for the native stub (through the kit adapter) and the
//! Starlark stub. `UPDATE_GOLDEN=1` rewrites them from the native stub.

use registry_ext::{ExtLimits, StarlarkType, kit};
use registry_testkit::StubType;
use serde_json::Value;
use std::path::PathBuf;

fn kit_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/extension-kit/stub")
}

fn starlark_stub() -> StarlarkType {
    let text = std::fs::read_to_string(kit_dir().join("stub.star")).unwrap();
    StarlarkType::load("stub.star", &text, ExtLimits::default()).unwrap()
}

#[test]
fn both_stubs_implement_one_contract() {
    let cases: Value =
        serde_json::from_str(&std::fs::read_to_string(kit_dir().join("cases.json")).unwrap())
            .unwrap();
    let native = kit::run_all(&StubType::new(), &cases);
    let star = kit::run_all(&starlark_stub(), &cases);
    let golden = kit_dir().join("golden");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        for (name, out) in &native {
            let mut text = serde_json::to_string_pretty(out).unwrap();
            text.push('\n');
            std::fs::write(golden.join(format!("{name}.json")), text).unwrap();
        }
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(&golden)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    on_disk.sort();
    let mut named: Vec<String> = native.iter().map(|(n, _)| format!("{n}.json")).collect();
    named.sort();
    assert_eq!(
        on_disk, named,
        "every golden file has a case and every case a file"
    );
    for ((name, n), (_, s)) in native.iter().zip(&star) {
        let g: Value = serde_json::from_str(
            &std::fs::read_to_string(golden.join(format!("{name}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(n, &g, "native stub, case {name}");
        assert_eq!(s, &g, "Starlark stub, case {name}");
    }
}

/// Story 4.3 crit 2: one kit, three subjects. The Starlark stub, the
/// third-party sample and E01's native stub (through the `RepoType`
/// adapter) each pass their golden files, covering `validate`,
/// `render_package`, `render_root` and `facts`; so does the decide()
/// sample.
#[test]
fn one_kit_passes_starlark_native_and_third_party_types() {
    let root = kit_dir().join("..");
    let functions = |cases: &Value| -> Vec<String> {
        let mut f: Vec<String> = cases
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["function"].as_str().unwrap().to_owned())
            .collect();
        f.sort();
        f.dedup();
        f
    };
    for dir in ["stub", "sample", "policy-sample"] {
        let k = kit::load_dir(&root.join(dir), None).unwrap();
        let subject = kit::load_subject(&k.script, &k.cases, registry_ext::Apis::HOST).unwrap();
        let report = kit::check(&k.golden, &kit::outputs(&subject, &k.cases));
        assert!(report.ok(), "{dir}: {:#?}", report.failures);
        assert_eq!(
            report.passed.len(),
            k.cases.as_array().unwrap().len(),
            "{dir}"
        );
        if dir != "policy-sample" {
            for f in ["facts", "render_package", "render_root", "validate"] {
                assert!(functions(&k.cases).contains(&f.to_owned()), "{dir}: {f}");
            }
        }
    }
    // The native stub through the adapter, against the same golden files.
    let k = kit::load_dir(&kit_dir(), None).unwrap();
    let native = kit::Subject::Type(Box::new(StubType::new()));
    assert_eq!(native.digest(), None, "native: no script");
    let report = kit::check(&k.golden, &kit::outputs(&native, &k.cases));
    assert!(report.ok(), "native: {:#?}", report.failures);
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

/// Story 4.3 crit 2: a deliberately changed render output fails with a
/// diff naming the case and the doc, for the Starlark and the native stub;
/// a missing and an orphan golden file fail by name.
#[test]
fn a_changed_render_fails_naming_the_doc() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("stub");
    copy_dir(&kit_dir(), &dir);
    let path = dir.join("golden/render-package-two-files.json");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("demo-1.1.tar.gz"));
    std::fs::write(
        &path,
        text.replacen("demo-1.1.tar.gz", "demo-1.2.tar.gz", 1),
    )
    .unwrap();
    let k = kit::load_dir(&dir, None).unwrap();
    let star = kit::load_subject(&k.script, &k.cases, registry_ext::Apis::HOST).unwrap();
    let native = kit::Subject::Type(Box::new(StubType::new()));
    for (who, subject) in [("starlark", star), ("native", native)] {
        let r = kit::check(&k.golden, &kit::outputs(&subject, &k.cases));
        assert!(!r.ok(), "{who}");
        assert_eq!(r.failures.len(), 1, "{who}: {:#?}", r.failures);
        let f = &r.failures[0];
        assert!(
            f.starts_with("case `render-package-two-files`: doc `simple/demo/` (variant default): body differs"),
            "{who}: {f}"
        );
        assert!(
            f.contains("demo-1.2") && f.contains("demo-1.1"),
            "{who}: {f}"
        );
    }
    // A missing golden file and one no case names.
    std::fs::rename(&path, dir.join("golden/renamed.json")).unwrap();
    let star = kit::load_subject(&k.script, &k.cases, registry_ext::Apis::HOST).unwrap();
    let r = kit::check(&k.golden, &kit::outputs(&star, &k.cases));
    let all = r.failures.join("\n");
    assert!(all.contains("golden/renamed.json: no case"), "{all}");
    assert!(
        all.contains(
            "case `render-package-two-files`: golden/render-package-two-files.json is missing"
        ),
        "{all}"
    );
    // A project with no case, a case naming no kit function, a case name
    // that is a path, and decide cases mixed with a type's are refused.
    for (cases, why) in [
        ("[]", "has no case"),
        (
            r#"[{"name": "a", "function": "upload", "input": {}}]"#,
            "`upload` is not one of",
        ),
        (
            r#"[{"name": "../a", "function": "validate", "input": {}}]"#,
            "a case name is",
        ),
        (
            r#"[{"name": "a", "function": "decide", "input": {}}, {"name": "b", "function": "validate", "input": {}}]"#,
            "cannot share a project",
        ),
    ] {
        std::fs::write(dir.join("cases.json"), cases).unwrap();
        let e = kit::load_dir(&dir, None).err().unwrap();
        assert!(e.contains(why), "{cases}: {e}");
    }
    // A refusal that changes code fails naming both codes.
    let d = kit::diff(
        "x",
        &serde_json::json!({"err": "a.b"}),
        &serde_json::json!({"err": "a.c"}),
    );
    assert!(d[0].contains("a.b") && d[0].contains("a.c"), "{d:?}");
}

/// Story 4.3 crit 1 (library side): `ext new` writes a project that, once
/// its golden files are generated, passes the kit; it refuses a directory
/// that is not empty and a bad type name.
#[test]
fn a_new_project_passes_once_golden() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("my-type");
    let files = kit::new_project(&dir, "mytype").unwrap();
    assert_eq!(files.len(), 3);
    assert!(
        kit::new_project(&dir, "mytype")
            .unwrap_err()
            .contains("not empty")
    );
    assert!(kit::new_project(&tmp.path().join("x"), "My_Type").is_err());
    let k = kit::load_dir(&dir, None).unwrap();
    let subject = kit::load_subject(&k.script, &k.cases, registry_ext::Apis::HOST).unwrap();
    let out = kit::outputs(&subject, &k.cases);
    assert!(!kit::check(&k.golden, &out).ok(), "no golden files yet");
    kit::write_golden(&k.golden, &out).unwrap();
    let r = kit::check(&k.golden, &kit::outputs(&subject, &k.cases));
    assert!(r.ok(), "{:#?}", r.failures);
    // The template's cases exercise its refusals, not only the happy path.
    let golden = |n: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(k.golden.join(format!("{n}.json"))).unwrap())
            .unwrap()
    };
    assert_eq!(
        golden("validate-missing-meta")["err"],
        "mytype.missing_meta"
    );
    assert_eq!(golden("validate-ok")["ok"]["purl"], "pkg:generic/demo@1.0");
}

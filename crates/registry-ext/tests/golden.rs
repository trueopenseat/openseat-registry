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

fn template_golden(dir: &std::path::Path, type_name: &str) {
    let from = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/extension-kit/template/golden");
    std::fs::create_dir_all(dir).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let text = std::fs::read_to_string(e.path()).unwrap();
        std::fs::write(dir.join(e.file_name()), text.replace("__TYPE__", type_name)).unwrap();
    }
}

/// The template's committed golden files: a new project passes them
/// without regenerating, so a template whose outputs drift (a wrong doc
/// key, a script error in every case) fails.
#[test]
fn a_new_project_passes_the_committed_template_golden_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("t");
    kit::new_project(&dir, "mytype").unwrap();
    let k = kit::load_dir(&dir, None).unwrap();
    template_golden(&k.golden, "mytype");
    let subject = kit::load_subject(&k.script, &k.cases, registry_ext::Apis::HOST).unwrap();
    let r = kit::check(&k.golden, &kit::outputs(&subject, &k.cases));
    assert!(r.ok(), "{:#?}", r.failures);
    assert_eq!(r.passed.len(), k.cases.as_array().unwrap().len());
    // A template that renders another doc key fails against them.
    let script = std::fs::read_to_string(&k.script).unwrap();
    assert!(script.contains("\"index/\""), "the template's root key");
    std::fs::write(&k.script, script.replace("\"index/\"", "\"root/\"")).unwrap();
    let subject = kit::load_subject(&k.script, &k.cases, registry_ext::Apis::HOST).unwrap();
    assert!(!kit::check(&k.golden, &kit::outputs(&subject, &k.cases)).ok());
}

/// `ext golden` writes nothing through a symbolic link: not through a
/// linked `golden/` (whose orphans it would delete) nor a linked file.
#[cfg(unix)]
#[test]
fn golden_files_are_not_written_through_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let elsewhere = tmp.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("keep.json"), "{}").unwrap();
    std::fs::write(elsewhere.join("a.json"), "precious").unwrap();
    let out = vec![("a".to_owned(), serde_json::json!({"ok": 1}))];

    let linked = tmp.path().join("p1/golden");
    std::fs::create_dir_all(linked.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &linked).unwrap();
    let e = kit::write_golden(&linked, &out).unwrap_err();
    assert!(e.contains("symbolic link"), "{e}");
    assert!(
        elsewhere.join("keep.json").exists(),
        "an orphan was removed through the link"
    );
    assert_eq!(
        std::fs::read_to_string(elsewhere.join("a.json")).unwrap(),
        "precious"
    );

    let golden = tmp.path().join("p2/golden");
    std::fs::create_dir_all(&golden).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("a.json"), golden.join("a.json")).unwrap();
    let e = kit::write_golden(&golden, &out).unwrap_err();
    assert!(e.contains("symbolic link"), "{e}");
    assert_eq!(
        std::fs::read_to_string(elsewhere.join("a.json")).unwrap(),
        "precious"
    );
}

/// `ext golden` removes the golden files no case names, and only those.
#[test]
fn write_golden_removes_orphans_only() {
    let tmp = tempfile::tempdir().unwrap();
    let golden = tmp.path().join("golden");
    std::fs::create_dir(&golden).unwrap();
    std::fs::write(golden.join("stale.json"), "{}").unwrap();
    std::fs::write(golden.join("notes.txt"), "kept").unwrap();
    let out = vec![
        ("a".to_owned(), serde_json::json!({"ok": 1})),
        ("b".to_owned(), serde_json::json!({"err": "x.y"})),
    ];
    kit::write_golden(&golden, &out).unwrap();
    let mut names: Vec<String> = std::fs::read_dir(&golden)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["a.json", "b.json", "notes.txt"]);
    assert!(kit::check(&golden, &out).ok());
}

/// A machine fault (a wall clock passed, a full pool) depends on where
/// the kit ran: `ext golden` refuses to record it and writes nothing.
#[test]
fn a_machine_fault_is_not_recorded() {
    let tmp = tempfile::tempdir().unwrap();
    let golden = tmp.path().join("golden");
    let out = vec![
        ("a".to_owned(), serde_json::json!({"ok": 1})),
        (
            "slow".to_owned(),
            serde_json::json!({"err": "ext.limit_exceeded", "machine_fault": "wall_clock limit"}),
        ),
    ];
    let e = kit::write_golden(&golden, &out).unwrap_err();
    assert!(e.contains("case `slow`: the machine failed"), "{e}");
    assert!(!golden.join("a.json").exists());
    // A wall-clock breach of a real type carries the marker.
    let text = std::fs::read_to_string(kit_dir().join("stub.star")).unwrap();
    let limits = ExtLimits {
        render_root: openseat_starlark_host::Limits {
            wall: std::time::Duration::ZERO,
            ..ExtLimits::default().render_root
        },
        ..ExtLimits::default()
    };
    let t = StarlarkType::load("stub.star", &text, limits).unwrap();
    let case = serde_json::json!({"name": "r", "function": "render_root", "input": {
        "ctx": {"base_path": "/b", "public_url": "http://x"}, "names": ["a"]}});
    let got = kit::run(&t, &case);
    assert_eq!(got["err"], "ext.limit_exceeded", "{got}");
    assert!(got.get("machine_fault").is_some(), "{got}");
}

/// A doc whose bytes are not UTF-8 is recorded byte for byte: two bodies
/// that differ only in invalid bytes do not compare equal.
#[test]
fn a_binary_doc_compares_every_byte() {
    use registry_repo::types::*;
    struct Binary(Vec<u8>, StubType);
    impl RepoType for Binary {
        fn manifest(&self) -> &Manifest {
            self.1.manifest()
        }
        fn routes(&self) -> &[Route] {
            self.1.routes()
        }
        fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
            self.1.normalise_name(raw)
        }
        fn validate(
            &self,
            up: &UploadInput,
            a: &ArchiveReader,
        ) -> Result<ValidatedArtifact, TypeError> {
            self.1.validate(up, a)
        }
        fn facts(&self, v: &ValidatedArtifact, a: &ArchiveReader) -> Result<Value, TypeError> {
            self.1.facts(v, a)
        }
        fn render_package(
            &self,
            c: &RenderCtx,
            p: &str,
            f: &[MemberFileView],
        ) -> Result<Vec<Doc>, TypeError> {
            self.1.render_package(c, p, f)
        }
        fn package_doc_keys(&self, package: &str) -> Vec<(String, String)> {
            self.1.package_doc_keys(package)
        }
        fn shape_error(&self, e: &registry_types::Error) -> ShapedError {
            self.1.shape_error(e)
        }
        fn render_root(&self, _: &RenderCtx, _: &[String]) -> Result<Vec<Doc>, TypeError> {
            Ok(vec![Doc {
                key: "index.gz".into(),
                variant: "default".into(),
                media_type: "application/gzip".into(),
                bytes: self.0.clone(),
            }])
        }
    }
    let case = serde_json::json!({"name": "r", "function": "render_root", "input": {"names": []}});
    let a = kit::run(
        &Binary(vec![0x1f, 0x8b, 0xff, 0x01], StubType::new()),
        &case,
    );
    let b = kit::run(
        &Binary(vec![0x1f, 0x8b, 0xfe, 0x01], StubType::new()),
        &case,
    );
    assert_eq!(a["ok"][0]["body_hex"], "1f8bff01", "{a}");
    assert_ne!(a, b);
    let d = kit::diff("r", &a, &b);
    assert!(
        d.iter()
            .any(|m| m.contains("doc `index.gz`") && m.contains("bytes differ")),
        "{d:?}"
    );
    // Text stays text.
    let t = kit::run(&Binary(b"plain".to_vec(), StubType::new()), &case);
    assert_eq!(t["ok"][0]["body"], "plain");
}

/// The per-doc diff: a missing doc, an extra doc, a media type and the
/// order each fail by name; a body difference names its line.
#[test]
fn every_render_difference_is_named() {
    let doc = |k: &str, m: &str, b: &str| serde_json::json!({"key": k, "variant": "default", "media_type": m, "body": b});
    let want =
        serde_json::json!({"ok": [doc("a/", "text/html", "x\ny\n"), doc("b/", "text/html", "z")]});
    let cases = [
        (
            serde_json::json!({"ok": [doc("a/", "text/html", "x\ny\n")]}),
            "doc `b/` (variant default) is missing",
        ),
        (
            serde_json::json!({"ok": [doc("a/", "text/html", "x\ny\n"), doc("b/", "text/html", "z"), doc("c/", "text/html", "")]}),
            "doc `c/` (variant default) is not in the golden file",
        ),
        (
            serde_json::json!({"ok": [doc("a/", "text/plain", "x\ny\n"), doc("b/", "text/html", "z")]}),
            "doc `a/` (variant default): media type expected",
        ),
        (
            serde_json::json!({"ok": [doc("b/", "text/html", "z"), doc("a/", "text/html", "x\ny\n")]}),
            "the docs are in another order",
        ),
        (
            serde_json::json!({"ok": [doc("a/", "text/html", "x\nw\n"), doc("b/", "text/html", "z")]}),
            "body differs at line 2",
        ),
    ];
    for (got, why) in cases {
        let d = kit::diff("c", &want, &got);
        assert!(d.iter().any(|m| m.contains(why)), "{why}: {d:?}");
    }
}

/// Script selection: several `.star` files need `--script`, which is
/// read relative to the project; a directory named `*.star` is no script.
#[test]
fn the_script_is_chosen_in_the_project() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("p");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(
        dir.join("cases.json"),
        r#"[{"name": "a", "function": "normalise_name", "input": {"raw": "A"}}]"#,
    )
    .unwrap();
    std::fs::write(dir.join("a.star"), "").unwrap();
    std::fs::create_dir(dir.join("old.star")).unwrap();
    assert_eq!(
        kit::load_dir(&dir, None).unwrap().script,
        dir.join("a.star")
    );
    std::fs::write(dir.join("b.star"), "").unwrap();
    let e = kit::load_dir(&dir, None).err().unwrap();
    assert!(
        e.contains("several .star scripts; name one with --script"),
        "{e}"
    );
    let k = kit::load_dir(&dir, Some(std::path::Path::new("b.star"))).unwrap();
    assert_eq!(k.script, dir.join("b.star"));
}

/// Case files that would break the run are refused by name: names that
/// differ only in letter case (one golden file on macOS or Windows), hex
/// that does not decode, and archive sizes past the host's own bounds.
#[test]
fn bad_case_files_are_refused_by_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("p");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("t.star"), "").unwrap();
    let up = r#""upload": {"package": "d", "version": "1", "filename": "d", "size": 0}"#;
    for (cases, why) in [
        (
            r#"[{"name": "Foo", "function": "normalise_name", "input": {}}, {"name": "foo", "function": "normalise_name", "input": {}}]"#.to_owned(),
            "case `foo` is named twice",
        ),
        (
            format!(r#"[{{"name": "h", "function": "validate", "input": {{{up}, "archive": {{"entries": [["x", "zz1", "hex"]]}}}}}}]"#),
            "case `h`: archive entry `x` is not hex",
        ),
        (
            format!(r#"[{{"name": "p", "function": "validate", "input": {{{up}, "archive": {{"stub": {{"name": "d", "version": "1", "padding_bytes": 1000000000000}}}}}}}}]"#),
            "case `p`: archive stub `padding_bytes` must be a whole number up to",
        ),
        (
            format!(r#"[{{"name": "q", "function": "validate", "input": {{{up}, "archive": {{"stub": {{"name": "d", "version": "1", "padding": 100000000}}}}}}}}]"#),
            "case `q`: archive stub `padding` must be",
        ),
    ] {
        std::fs::write(dir.join("cases.json"), &cases).unwrap();
        let e = kit::load_dir(&dir, None).err().unwrap_or_else(|| panic!("accepted: {cases}"));
        assert!(e.contains(why), "{e}");
    }
}

/// A golden file that exists but cannot be read is not reported as
/// missing (running `ext golden` would not help).
#[test]
fn an_unreadable_golden_file_is_not_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let golden = tmp.path().join("golden");
    std::fs::create_dir_all(golden.join("a.json")).unwrap();
    let r = kit::check(&golden, &[("a".to_owned(), serde_json::json!({"ok": 1}))]);
    let all = r.failures.join("\n");
    assert!(all.contains("cannot read golden/a.json"), "{all}");
    assert!(!all.contains("is missing"), "{all}");
}

/// `ext new` starts a project in a fresh repository (dot-files only).
#[test]
fn a_new_project_starts_in_a_fresh_repository() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir(tmp.path().join(".git")).unwrap();
    std::fs::write(tmp.path().join(".gitignore"), "target/\n").unwrap();
    kit::new_project(tmp.path(), "mytype").unwrap();
    assert!(tmp.path().join("mytype.star").is_file());
}

/// What the guide promises matches the kit and the registry: the kit runs
/// with the default limits (an operator's may be lower), and a new type's
/// media types need a required scanner before uploads publish.
#[test]
fn the_guide_states_the_kits_limits_and_the_scanner_a_type_needs() {
    let g = kit::AUTHORING;
    assert!(
        !g.contains("exactly as the registry does"),
        "the kit uses the default limits"
    );
    assert!(g.contains("with the default limits"), "default limits");
    assert!(
        g.contains("must also configure a required scanner whose `media_types` include them"),
        "the scanner an upload of a new type needs"
    );
}

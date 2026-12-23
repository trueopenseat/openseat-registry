//! Story 4.3 crit 3 (E04 R5): the host runs API N and N−1 side by side and
//! refuses any other api at load with `ext.api_unsupported`, naming the
//! range. The release host runs api 1 only (N−1 is empty until v2), so the
//! kit proves the pair with a test-only host at api 2 whose api 1 is N−1
//! (`Apis::TEST_PAIR`; its api 2 drops `archive.list`).

use registry_ext::policy::{PolicyLimits, PolicyLoadError, PolicyScript};
use registry_ext::{Apis, ExtLimits, Pool, StarlarkType, kit};
use registry_repo::types::{ArchiveReader, RepoType, UploadInput};
use std::path::PathBuf;

fn kit_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/extension-kit")
}

fn text(rel: &str) -> String {
    std::fs::read_to_string(kit_root().join(rel)).unwrap()
}

fn load(text: &str, apis: Apis) -> Result<StarlarkType, registry_ext::LoadError> {
    StarlarkType::try_load_at(&Pool::shared(), "t.star", text, ExtLimits::default(), apis)
}

/// The stub at api N (2) and at api N−1 (1) both load on the pair host
/// and both pass the stub's golden files; so do the sample (api 1) and
/// its api-2 twin.
#[test]
fn n_and_n_minus_1_load_and_pass_side_by_side() {
    for dir in ["stub", "sample"] {
        let k = kit::load_dir(&kit_root().join(dir), None).unwrap();
        let v1 = std::fs::read_to_string(&k.script).unwrap();
        assert!(v1.contains("api = 1,"), "{dir}");
        let v2 = v1.replace("api = 1,", "api = 2,");
        let tmp = tempfile::tempdir().unwrap();
        let v2_path = tmp.path().join("v2.star");
        std::fs::write(&v2_path, &v2).unwrap();
        let n_minus_1 = kit::load_subject(&k.script, &k.cases, Apis::TEST_PAIR).unwrap();
        let n = kit::load_subject(&v2_path, &k.cases, Apis::TEST_PAIR).unwrap();
        for (api, s) in [(1, &n_minus_1), (2, &n)] {
            let r = kit::check(&k.golden, &kit::outputs(s, &k.cases));
            assert!(r.ok(), "{dir} at api {api}: {:#?}", r.failures);
        }
        let (a, b) = (
            load(&v1, Apis::TEST_PAIR).unwrap(),
            load(&v2, Apis::TEST_PAIR).unwrap(),
        );
        assert_eq!((a.manifest().api, b.manifest().api), (1, 2));
    }
}

/// Older and newer apis are refused at load, naming the supported range;
/// the release host refuses api 2.
#[test]
fn an_api_outside_n_and_n_minus_1_is_refused_naming_the_range() {
    let stub = text("stub/stub.star");
    for (apis, api, range) in [
        (Apis::TEST_PAIR, 0, "[1, 2]"),
        (Apis::TEST_PAIR, 3, "[1, 2]"),
        (Apis::HOST, 2, "[1]"),
        (Apis::HOST, 0, "[1]"),
    ] {
        let e = load(&stub.replace("api = 1,", &format!("api = {api},")), apis).unwrap_err();
        assert!(
            e.message.starts_with("ext.api_unsupported"),
            "{}",
            e.message
        );
        assert!(
            e.message.contains(&format!("api {api} is not supported")),
            "{}",
            e.message
        );
        assert!(e.message.contains(range), "{}", e.message);
        assert_eq!(e.api_unsupported, Some((api, apis.supported())));
        assert_eq!(e.fault, None, "the script's fault, not the machine's");
    }
    assert_eq!(Apis::HOST.supported(), [1]);
    assert_eq!(Apis::TEST_PAIR.supported(), [1, 2]);
}

/// N−1 is served on its own terms: an api-1 script may still call
/// `archive.list`, which the pair's api 2 dropped; the same call from an
/// api-2 script is a script error naming the api.
#[test]
fn n_minus_1_keeps_what_n_removed() {
    let script = |api: u32| {
        format!(
            r#"
repo_type(name = "lister", api = {api}, media_types = ["application/x-l"], purl_type = "generic",
          routes = [{{"method": "PUT", "pattern": "upload/{{package}}/{{version}}/{{filename}}", "kind": "upload"}}])

def validate(u):
    if archive.list() == None:
        fail("lister.unreadable", "no listing")
    return artifact(package = u["package"], version = u["version"], filename = u["filename"],
                    media_type = "application/x-l", purl = "pkg:generic/%s@%s" % (u["package"], u["version"]))

def facts(a):
    return {{"purl": a["purl"]}}

def render_package(ctx, package, files):
    return []

def render_root(ctx, names):
    return []
"#
        )
    };
    let up = UploadInput {
        package: "demo".into(),
        version: "1.0".into(),
        filename: "demo-1.0.tar.gz".into(),
        size: 0,
        source: Default::default(),
        upstream_meta: None,
    };
    let a = ArchiveReader::from_bytes(kit::tar_gz(&[("README", b"x")]));
    let v1 = load(&script(1), Apis::TEST_PAIR).unwrap();
    assert_eq!(v1.validate(&up, &a).unwrap().package, "demo");
    let v2 = load(&script(2), Apis::TEST_PAIR).unwrap();
    let e = v2.validate(&up, &a).unwrap_err();
    assert_eq!(e.code, "ext.script_error", "{e:?}");
    assert!(
        e.message.contains("archive.list() is not in api 2"),
        "{}",
        e.message
    );
    // On the release host api 1 keeps `archive.list`.
    let v1 = load(&script(1), Apis::HOST).unwrap();
    assert!(v1.validate(&up, &a).is_ok());
}

/// decide() scripts follow the same rule (deferred-work F15): the policy
/// sample passes the kit at N−1 on the pair host, an api-2 twin at N, and
/// 0 and 3 are refused naming the range.
#[test]
fn policy_scripts_run_at_n_and_n_minus_1() {
    let k = kit::load_dir(&kit_root().join("policy-sample"), None).unwrap();
    let v1 = std::fs::read_to_string(&k.script).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let v2_path = tmp.path().join("v2.star");
    std::fs::write(&v2_path, v1.replace("policy(api = 1)", "policy(api = 2)")).unwrap();
    for path in [&k.script, &v2_path] {
        let s = kit::load_subject(path, &k.cases, Apis::TEST_PAIR).unwrap();
        let r = kit::check(&k.golden, &kit::outputs(&s, &k.cases));
        assert!(r.ok(), "{}: {:#?}", path.display(), r.failures);
    }
    for (apis, api) in [
        (Apis::TEST_PAIR, 0),
        (Apis::TEST_PAIR, 3),
        (Apis::POLICY, 2),
    ] {
        let e = PolicyScript::load_at(
            &Pool::shared(),
            &v1.replace("policy(api = 1)", &format!("policy(api = {api})")),
            PolicyLimits::default(),
            apis,
        )
        .unwrap_err();
        assert_eq!(
            e,
            PolicyLoadError::Unsupported {
                api,
                supported: apis.supported()
            }
        );
        let m = e.to_string();
        assert!(m.starts_with("ext.api_unsupported"), "{m}");
        assert!(m.contains(&format!("{:?}", apis.supported())), "{m}");
    }
}

/// At load, once `repo_type(api = 1)` is declared, an N−1 script is gated
/// at its own api: a function N removed is not refused for being removed
/// (here `archive.list` then fails only because no archive is open).
#[test]
fn n_minus_1_is_gated_at_its_own_api_while_loading() {
    let stub = text("stub/stub.star");
    let script = format!("{stub}\n_listing = archive.list()\n");
    let e = load(&script, Apis::TEST_PAIR).unwrap_err();
    assert!(
        !e.message.contains("is not in api 2"),
        "an api-1 script is refused for api 2's removal: {}",
        e.message
    );
    assert!(
        e.message
            .contains("archive.list() is available only in validate and facts"),
        "{}",
        e.message
    );
    // An api-2 script is refused for the removal itself.
    let e = load(&script.replace("api = 1,", "api = 2,"), Apis::TEST_PAIR).unwrap_err();
    assert!(
        e.message.contains("archive.list() is not in api 2"),
        "{}",
        e.message
    );
}

/// A newer decide() script with an argument this api lacks is refused for
/// its api, as a type is (the api is checked first).
#[test]
fn a_newer_policy_with_a_new_argument_is_refused_for_its_api() {
    let e = PolicyScript::load_at(
        &Pool::shared(),
        "policy(api = 3, newkey = 1)\n\ndef decide(ctx):\n    return allow\n",
        PolicyLimits::default(),
        Apis::TEST_PAIR,
    )
    .unwrap_err();
    assert_eq!(
        e,
        PolicyLoadError::Unsupported {
            api: 3,
            supported: vec![1, 2]
        }
    );
}

/// The kit itself runs a case at the script's api: a project whose
/// `validate` calls `archive.list` passes its api-1 golden files at N−1,
/// its api-2 ones at N (a script error naming the removal), and each
/// fails the other's, so a kit that ran every case at one api would fail.
#[test]
fn the_kit_runs_each_case_at_the_scripts_api() {
    let script = |api: u32| {
        format!(
            r#"
repo_type(name = "lister", api = {api}, media_types = ["application/x-l"], purl_type = "generic",
          routes = [{{"method": "PUT", "pattern": "upload/{{package}}/{{version}}/{{filename}}", "kind": "upload"}}])

def validate(u):
    if len(archive.list()) != 2:
        fail("lister.count", "two members")
    return artifact(package = u["package"], version = u["version"], filename = u["filename"],
                    media_type = "application/x-l", purl = "pkg:generic/%s@%s" % (u["package"], u["version"]))

def facts(a):
    return {{"purl": a["purl"]}}

def render_package(ctx, package, files):
    return []

def render_root(ctx, names):
    return []
"#
        )
    };
    let cases = r#"[{"name": "lists", "function": "validate", "input": {
        "upload": {"package": "demo", "version": "1.0", "filename": "demo-1.0.tar.gz", "size": 0},
        "archive": {"entries": [["README", "x"], ["LICENSE", "y"]]}}}]"#;
    let golden_v1 = r#"{"ok": {"package": "demo", "version": "1.0", "filename": "demo-1.0.tar.gz", "media_type": "application/x-l", "purl": "pkg:generic/demo@1.0"}}"#;
    let golden_v2 = r#"{"err": "ext.script_error"}"#;
    let tmp = tempfile::tempdir().unwrap();
    let mut projects = Vec::new();
    for (api, golden) in [(1, golden_v1), (2, golden_v2)] {
        let dir = tmp.path().join(format!("api{api}"));
        std::fs::create_dir_all(dir.join("golden")).unwrap();
        std::fs::write(dir.join("t.star"), script(api)).unwrap();
        std::fs::write(dir.join("cases.json"), cases).unwrap();
        std::fs::write(dir.join("golden/lists.json"), golden).unwrap();
        projects.push(kit::load_dir(&dir, None).unwrap());
    }
    for (i, k) in projects.iter().enumerate() {
        let s = kit::load_subject(&k.script, &k.cases, Apis::TEST_PAIR).unwrap();
        let out = kit::outputs(&s, &k.cases);
        let r = kit::check(&k.golden, &out);
        assert!(r.ok(), "api {}: {:#?}", i + 1, r.failures);
        let other = &projects[1 - i].golden;
        assert!(
            !kit::check(other, &out).ok(),
            "api {} passes the other api's golden files",
            i + 1
        );
    }
}

/// A newer script that uses that api's names (unknown here) cannot even
/// compile on this host; it is still refused for its declared api, naming
/// the range. An api that is not a literal integer keeps the compile
/// error, and so does an in-range script with an unknown name.
#[test]
fn a_newer_script_using_new_names_is_refused_naming_the_range() {
    let stub = text("stub/stub.star");
    let with_new_name = |api: &str| {
        format!(
            "{}\ndef _later(u):\n    return blob.read(u)\n",
            stub.replace("api = 1,", &format!("api = {api},"))
        )
    };
    let e = load(&with_new_name("3"), Apis::TEST_PAIR).unwrap_err();
    assert_eq!(e.api_unsupported, Some((3, vec![1, 2])), "{}", e.message);
    assert!(
        e.message.starts_with("ext.api_unsupported"),
        "{}",
        e.message
    );
    assert!(e.message.contains("[1, 2]"), "{}", e.message);
    let e = load(&with_new_name("2"), Apis::HOST).unwrap_err();
    assert_eq!(e.api_unsupported, Some((2, vec![1])), "{}", e.message);
    for (api, apis) in [("1", Apis::HOST), ("1 + 2", Apis::TEST_PAIR)] {
        let e = load(&with_new_name(api), apis).unwrap_err();
        assert_eq!(e.api_unsupported, None, "api {api}: {}", e.message);
        assert!(e.message.contains("blob"), "{}", e.message);
    }
    // decide() scripts likewise.
    let e = PolicyScript::load_at(
        &Pool::shared(),
        "policy(api = 3)\n\ndef decide(ctx):\n    return verdict.of(ctx)\n",
        PolicyLimits::default(),
        Apis::TEST_PAIR,
    )
    .unwrap_err();
    assert_eq!(
        e,
        PolicyLoadError::Unsupported {
            api: 3,
            supported: vec![1, 2]
        }
    );
}

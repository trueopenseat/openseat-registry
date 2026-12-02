//! Spike 4.1 crit 2: the sandbox, and each limit of each function failing
//! with `ext.limit_exceeded`; manifest and api checks at load.

use openseat_starlark_host::Failure;
use openseat_starlark_host::Limits;
use registry_ext::{BAD_RESULT, ExtLimits, LIMIT_EXCEEDED, SCRIPT_ERROR, StarlarkType, kit};
use registry_repo::types::*;
use serde_json::json;
use std::time::Duration;

const HEAD: &str = r#"
repo_type(
    name = "probe",
    api = API,
    media_types = ["application/x-probe"],
    purl_type = "generic",
    routes = [{"method": "GET", "pattern": "simple/{package}/", "kind": "index_doc", "key": "simple/{package}/"}],
)

def _burn(kind):
    if kind == "ticks":
        n = 0
        for i in range(100000000):
            n += 1
    elif kind == "heap":
        a = []
        for i in range(100000):
            a.append("x" * 100000)
    elif kind == "wall_clock":
        s = "x" * 4000000
        for i in range(100000000):
            s.find("y")
    return None

def _art(u):
    return artifact(package = u["package"], version = u["version"], filename = u["filename"],
                    media_type = "application/x-probe", purl = "pkg:generic/" + u["package"])
"#;

/// Small limits, the same for every function, so each kind is reached
/// quickly; ticks and heap are counted, the wall clock is the host's.
fn small() -> ExtLimits {
    let l = Limits {
        ticks: 50_000,
        heap: 8 << 20,
        wall: Duration::from_millis(300),
        result_nodes: 1000,
        result_text: 64 << 10,
    };
    ExtLimits {
        load: l.clone(),
        validate: l.clone(),
        facts: l.clone(),
        render_package: l.clone(),
        render_root: l,
    }
}

fn probe(api: u32, body: &str, limits: ExtLimits) -> Result<StarlarkType, String> {
    let text = format!("API = {api}\n{HEAD}\n{body}");
    StarlarkType::load("probe.star", &text, limits)
}

fn script(validate: &str, facts: &str, package: &str, root: &str) -> String {
    format!(
        "def validate(u):\n    {validate}\n    return _art(u)\n\
         def facts(a):\n    {facts}\n    return {{}}\n\
         def render_package(ctx, package, files):\n    {package}\n    return []\n\
         def render_root(ctx, names):\n    {root}\n    return []\n"
    )
}

fn upload() -> UploadInput {
    UploadInput {
        package: "demo".into(),
        version: "1.0".into(),
        filename: "demo-1.0.tar.gz".into(),
        size: 1,
    }
}

fn ctx() -> RenderCtx {
    RenderCtx {
        base_path: "/o/r".into(),
        public_url: "http://x".into(),
    }
}

fn archive() -> Vec<u8> {
    kit::tar_gz(&[("STUB.toml", b"name = \"demo\"\nversion = \"1.0\"\n")])
}

/// Calls `function` of `t` through the trait; the refusal.
fn refusal(t: &StarlarkType, function: &str) -> TypeError {
    let bytes = archive();
    let a = BytesArchive(&bytes);
    match function {
        "validate" | "facts" => t.validate(&upload(), &a).map(|_| ()),
        "render_package" => t.render_package(&ctx(), "demo", &[]).map(|_| ()),
        _ => t.render_root(&ctx(), &["demo".into()]).map(|_| ()),
    }
    .expect_err("the call must fail")
}

#[test]
fn every_limit_of_every_function_is_fatal_and_named() {
    for function in ["validate", "facts", "render_package", "render_root"] {
        for kind in ["ticks", "heap", "wall_clock"] {
            let burn = format!("_burn(\"{kind}\")");
            let pick = |f: &str| if f == function { burn.as_str() } else { "pass" };
            let body = script(
                pick("validate"),
                pick("facts"),
                pick("render_package"),
                pick("render_root"),
            );
            let t = probe(1, &body, small()).unwrap();
            let e = refusal(&t, function);
            assert_eq!(e.code, LIMIT_EXCEEDED, "{function}/{kind}: {e:?}");
            assert!(
                e.message.starts_with(&format!("{function}: {kind} limit")),
                "{function}/{kind}: {}",
                e.message
            );
        }
    }
}

#[test]
fn a_breach_at_load_refuses_the_script() {
    let e = probe(1, "X = [0 for i in range(100000000)]\n", small()).unwrap_err();
    assert!(e.starts_with(LIMIT_EXCEEDED), "{e}");
}

#[test]
fn archives_are_reachable_only_in_validate_and_facts() {
    let body = script(
        "pass",
        "archive.list()",
        "archive.list()",
        "archive.read('STUB.toml')",
    );
    let t = probe(1, &body, ExtLimits::default()).unwrap();
    // facts runs inside validate, and reads the archive.
    let bytes = archive();
    t.validate(&upload(), &BytesArchive(&bytes)).unwrap();
    for f in ["render_package", "render_root"] {
        let e = refusal(&t, f);
        assert_eq!(e.code, SCRIPT_ERROR, "{f}");
        assert!(
            e.message.contains("only in validate and facts"),
            "{f}: {}",
            e.message
        );
    }
}

#[test]
fn inputs_carry_no_principal_and_no_other_package() {
    // A script can only see what it is given: the keys of each input.
    let body = script(
        "fail('keys', ','.join(sorted(u.keys())))",
        "pass",
        "fail('keys', ','.join(sorted(ctx.keys())) + '|' + package + '|' + str(len(files)))",
        "fail('keys', ','.join(sorted(ctx.keys())) + '|' + ','.join(names))",
    );
    let t = probe(1, &body, ExtLimits::default()).unwrap();
    assert_eq!(
        refusal(&t, "validate").message,
        "filename,package,size,version"
    );
    assert_eq!(
        refusal(&t, "render_package").message,
        "base_path,public_url|demo|0"
    );
    assert_eq!(
        refusal(&t, "render_root").message,
        "base_path,public_url|demo"
    );
}

#[test]
fn no_io_clock_randomness_load_or_print() {
    // Each name is refused because it is not bound (or, for `repo_type`,
    // because the host refuses it in a function), not for another error.
    for (probe_expr, what) in [
        ("time.now()", "time"),
        ("random.random()", "random"),
        ("open('/etc/passwd')", "open"),
        ("print('x')", "print"),
        ("http.get('http://example.com')", "http"),
        ("getenv('HOME')", "getenv"),
        ("_host('archive.list')", "_host"),
    ] {
        let body = script(probe_expr, "pass", "pass", "pass");
        let e = probe(1, &body, ExtLimits::default()).expect_err(what);
        assert!(
            e.contains("not found") && e.contains(&format!("`{what}`")),
            "{what}: {e}"
        );
    }
    let body = script("repo_type(name = 'x')", "pass", "pass", "pass");
    let t = probe(1, &body, ExtLimits::default()).unwrap();
    let e = refusal(&t, "validate");
    assert_eq!(e.code, SCRIPT_ERROR);
    assert!(e.message.contains("called once"), "{}", e.message);
    let e = StarlarkType::load(
        "l.star",
        &format!(
            "load('other.star', 'x')\nAPI = 1\n{HEAD}\n{}",
            script("pass", "pass", "pass", "pass")
        ),
        ExtLimits::default(),
    )
    .unwrap_err();
    assert!(e.contains("load"), "{e}");
}

#[test]
fn the_host_api_version_is_checked_at_load() {
    let body = script("pass", "pass", "pass", "pass");
    assert!(probe(1, &body, ExtLimits::default()).is_ok());
    for api in [0, 2] {
        let e = probe(api, &body, ExtLimits::default()).unwrap_err();
        assert!(e.contains("not supported"), "api {api}: {e}");
    }
}

#[test]
fn a_script_cannot_move_an_upload_or_skip_its_functions() {
    let t = probe(
        1,
        &script("u = dict(u, package = 'other')", "pass", "pass", "pass"),
        ExtLimits::default(),
    )
    .unwrap();
    assert_eq!(refusal(&t, "validate").code, BAD_RESULT);
    for moved in [
        "u = dict(u, version = '9')",
        "u = dict(u, filename = 'x.tar.gz')",
        "return dict(_art(u), media_type = 'text/html')",
    ] {
        let t = probe(
            1,
            &script(moved, "pass", "pass", "pass"),
            ExtLimits::default(),
        )
        .unwrap();
        assert_eq!(refusal(&t, "validate").code, BAD_RESULT, "{moved}");
    }
    let e = probe(1, "def validate(u):\n    pass\n", ExtLimits::default()).unwrap_err();
    assert!(e.contains("no function `facts`"), "{e}");
}

#[test]
fn names_and_doc_keys_are_declared_not_scripted() {
    let t = probe(
        1,
        &script("pass", "pass", "pass", "pass"),
        ExtLimits::default(),
    )
    .unwrap();
    assert_eq!(t.normalise_name("Demo_1").unwrap(), "demo_1");
    assert_eq!(
        t.normalise_name("-x").unwrap_err().code,
        "probe.invalid_name"
    );
    assert_eq!(
        t.package_doc_keys("demo"),
        [("simple/demo/".to_owned(), "default".to_owned())]
    );
    assert_eq!(t.manifest().default_hold, Duration::from_secs(30));
    assert!(t.upstream().is_none());
}

#[test]
fn a_doc_has_one_body_and_text_is_served_as_given() {
    let render = |body: &str| {
        let t = probe(
            1,
            &script("pass", "pass", "pass", &format!("return [{body}]")),
            ExtLimits::default(),
        )
        .unwrap();
        t.render_root(&ctx(), &["demo".into()])
    };
    let docs = render("doc(key = 'simple/', media_type = 'text/html', text = '<a>x</a>')").unwrap();
    assert_eq!(docs[0].bytes, b"<a>x</a>");
    assert_eq!(
        (docs[0].media_type.as_str(), docs[0].variant.as_str()),
        ("text/html", "default")
    );
    let docs = render(
        "doc(key = 'simple/', media_type = 'application/json', json = {'b': 1, 'a': [True]})",
    )
    .unwrap();
    assert_eq!(docs[0].bytes, br#"{"a":[true],"b":1}"#);
    for bad in [
        "doc(key = 'simple/', media_type = 'text/html', text = 'x', json = {})",
        "doc(key = 'simple/', media_type = 'text/html')",
        "doc(key = 'simple/', media_type = None, json = {})",
        "doc(key = None, media_type = 'text/html', text = 'x')",
        "'not a doc'",
    ] {
        let e = render(bad).unwrap_err();
        assert_eq!(e.code, BAD_RESULT, "{bad}: {e:?}");
    }
}

#[test]
fn host_codes_are_the_hosts() {
    for code in ["ext.limit_exceeded", "ext.bad_result", ""] {
        let t = probe(
            1,
            &script(&format!("fail('{code}', 'x')"), "pass", "pass", "pass"),
            ExtLimits::default(),
        )
        .unwrap();
        let e = refusal(&t, "validate");
        assert_eq!(e.code, SCRIPT_ERROR, "{code:?}: {e:?}");
    }
    let t = probe(
        1,
        &script("fail('probe.no', 'x')", "pass", "pass", "pass"),
        ExtLimits::default(),
    )
    .unwrap();
    assert_eq!(refusal(&t, "validate").code, "probe.no");
}

#[test]
fn parsers_hand_no_floats_and_count_nesting_outside_strings() {
    let t = probe(
        1,
        &script(
            "fail('probe.out', ','.join([str(x) for x in [\n        \
             type(parse.json('{\"a\": 1.5}')['a']), parse.json('{\"a\": 1.5}')['a'],\n        \
             parse.json('[18446744073709551615]')[0], parse.json('[-3]')[0],\n        \
             parse.toml('a = \"' + '[' * 100 + '\"') != None,\n        \
             parse.json('[\"' + '{' * 100 + '\"]') != None,\n        \
             parse.json('[' * 64 + ']' * 64) != None, parse.json('[' * 65 + ']' * 65) != None,\n        \
             parse.toml('a = ' + '[' * 64 + ']' * 64) != None, parse.toml('a = ' + '[' * 65 + ']' * 65) != None,\n    ]]))",
            "pass",
            "pass",
            "pass",
        ),
        ExtLimits::default(),
    )
    .unwrap();
    assert_eq!(
        refusal(&t, "validate").message,
        "string,1.5,18446744073709551615,-3,True,True,True,False,True,False"
    );
}

#[test]
fn two_uploads_of_one_file_keep_their_own_facts() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/extension-kit/stub");
    let text = std::fs::read_to_string(dir.join("stub.star")).unwrap();
    let t = StarlarkType::load("stub.star", &text, ExtLimits::default()).unwrap();
    let bytes = |verdict: &str| {
        kit::archive(&json!({"stub": {"name": "demo", "version": "1.0", "verdict": verdict}}))
    };
    let (a, b) = (bytes("malicious"), bytes("clean"));
    let va = t.validate(&upload(), &BytesArchive(&a)).unwrap();
    let vb = t.validate(&upload(), &BytesArchive(&b)).unwrap();
    assert_eq!(va, vb, "same coordinates");
    let verdict = |v: &ValidatedArtifact, bytes: &[u8]| {
        t.facts(v, &BytesArchive(bytes))["extra"]["verdict"].clone()
    };
    assert_eq!(verdict(&vb, &b), "clean");
    assert_eq!(verdict(&va, &a), "malicious");
}

#[test]
fn only_the_four_functions_can_be_called() {
    let body = format!(
        "{}def helper():\n    return 1\n",
        script("pass", "pass", "pass", "pass")
    );
    let t = probe(1, &body, ExtLimits::default()).unwrap();
    let r = t.call("helper", vec![], None).result;
    assert!(
        matches!(&r, Err(Failure::Script(m)) if m.contains("not a Host API function")),
        "{r:?}"
    );
}

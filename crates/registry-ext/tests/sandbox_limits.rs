//! Spike 4.1 crit 2 and story 4.2 crit 3: the sandbox, and each limit of
//! each function failing with `ext.limit_exceeded` (a refusal, except the
//! machine-dependent wall clock); result checks (doc keys, purl, facts
//! schema, shape) as `ext.bad_result`; manifest and api checks at load.

mod budget;

use openseat_starlark_host::Failure;
use openseat_starlark_host::Limits;
use registry_ext::{
    BAD_RESULT, ExtLimits, LIMIT_EXCEEDED, PURL_MISMATCH, SCRIPT_ERROR, StarlarkType, kit,
};
use registry_repo::types::*;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const HEAD: &str = r#"
repo_type(
    name = "probe",
    api = API,
    media_types = ["application/x-probe"],
    purl_type = "generic",
    routes = [
        {"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"},
        {"method": "GET", "pattern": "simple/{package}/", "kind": "index_doc", "key": "simple/{package}/"},
    ],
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
                    media_type = "application/x-probe",
                    purl = "pkg:generic/%s@%s" % (u["package"], u["version"]))

def _facts(a):
    return {"purl": a["purl"]}
"#;

/// Small limits, the same for every function, so each kind is reached
/// quickly; ticks and heap are counted. The wall clock is widened, so it
/// never stands in for the limit under test on a loaded machine.
fn small() -> ExtLimits {
    let l = Limits {
        ticks: 50_000,
        heap: 8 << 20,
        wall: Duration::ZERO, // widened below
        result_nodes: 1000,
        result_text: 64 << 10,
        read: 1 << 20,
    };
    budget::widen(ExtLimits {
        load: l.clone(),
        validate: l.clone(),
        facts: l.clone(),
        render_package: l.clone(),
        render_root: l,
    })
}

fn probe(api: u32, body: &str, limits: ExtLimits) -> Result<StarlarkType, String> {
    let text = format!("API = {api}\n{HEAD}\n{body}");
    StarlarkType::load("probe.star", &text, limits)
}

fn script(validate: &str, facts: &str, package: &str, root: &str) -> String {
    format!(
        "def validate(u):\n    {validate}\n    return _art(u)\n\
         def facts(a):\n    {facts}\n    return _facts(a)\n\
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
        source: Default::default(),
        upstream_meta: None,
    }
}

fn ctx() -> RenderCtx {
    RenderCtx {
        base_path: "/o/r".into(),
        public_url: "http://x".into(),
        repo_id: String::new(),
        params: Default::default(),
        upstream_index: None,
    }
}

fn archive() -> Vec<u8> {
    kit::tar_gz(&[("STUB.toml", b"name = \"demo\"\nversion = \"1.0\"\n")])
}

/// Calls `function` of `t` through the trait; the refusal.
fn refusal(t: &StarlarkType, function: &str) -> TypeError {
    let a = ArchiveReader::from_bytes(archive());
    match function {
        "validate" => t.validate(&upload(), &a).map(|_| ()),
        "facts" => t
            .validate(&upload(), &a)
            .and_then(|v| t.facts(&v, &a))
            .map(|_| ()),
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
            let mut limits = small();
            if kind == "wall_clock" {
                // Short for the function that burns it, and only there.
                let l = match function {
                    "validate" => &mut limits.validate,
                    "facts" => &mut limits.facts,
                    "render_package" => &mut limits.render_package,
                    _ => &mut limits.render_root,
                };
                l.wall = Duration::from_millis(300);
            }
            let t = probe(1, &body, limits).unwrap();
            let e = refusal(&t, function);
            assert_eq!(e.code, LIMIT_EXCEEDED, "{function}/{kind}: {e:?}");
            assert!(
                e.message.starts_with(&format!("{function}: {kind} limit")),
                "{function}/{kind}: {}",
                e.message
            );
            // Ticks and heap are deterministic for one script and one
            // archive: a refusal. The wall clock depends on the machine:
            // a fault, never a verdict against the upload.
            assert_eq!(e.is_refusal(), kind != "wall_clock", "{function}/{kind}");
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
    let t = probe(1, &body, budget::ext()).unwrap();
    let a = ArchiveReader::from_bytes(archive());
    let v = t.validate(&upload(), &a).unwrap();
    t.facts(&v, &a).unwrap();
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
    let t = probe(1, &body, budget::ext()).unwrap();
    assert_eq!(
        refusal(&t, "validate").message,
        "filename,package,size,source,version"
    );
    assert_eq!(
        refusal(&t, "render_package").message,
        "base_path,params,public_url|demo|0"
    );
    assert_eq!(
        refusal(&t, "render_root").message,
        "base_path,params,public_url|demo"
    );
}

/// Review F14 (story 5.2, ADR-003 parity): a Starlark render sees the
/// repository's parameter values in `ctx["params"]`, through the host and
/// through the conformance kit.
#[test]
fn renders_see_the_repository_params() {
    let body = "def validate(u):\n    return _art(u)\n\
                def facts(a):\n    return _facts(a)\n\
                def render_package(ctx, package, files):\n    fail('release', ctx['params']['release'])\n\
                def render_root(ctx, names):\n    \
                return [doc(key = 'simple/', media_type = 'text/plain', \
                text = ctx['params']['release'] + '/' + ctx['params']['r_minor'])]\n";
    let t = probe(1, body, budget::ext()).unwrap();
    let with = RenderCtx {
        params: [
            ("release".to_owned(), "3.22".to_owned()),
            ("r_minor".to_owned(), "4.5".to_owned()),
        ]
        .into(),
        ..ctx()
    };
    let e = t.render_package(&with, "demo", &[]).unwrap_err();
    assert_eq!(e.message, "3.22");
    let docs = t.render_root(&with, &["demo".into()]).unwrap();
    assert_eq!(docs[0].bytes, b"3.22/4.5");
    let got = kit::run(
        &t,
        &json!({ "function": "render_root", "input": {
            "ctx": { "base_path": "/o/r", "public_url": "http://x",
                     "params": { "release": "3.21", "r_minor": "4.4" } },
            "names": ["demo"] } }),
    );
    assert_eq!(got["ok"][0]["body"], "3.21/4.4", "{got}");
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
        let e = probe(1, &body, budget::ext()).expect_err(what);
        assert!(
            e.contains("not found") && e.contains(&format!("`{what}`")),
            "{what}: {e}"
        );
    }
    let body = script("repo_type(name = 'x')", "pass", "pass", "pass");
    let t = probe(1, &body, budget::ext()).unwrap();
    let e = refusal(&t, "validate");
    assert_eq!(e.code, SCRIPT_ERROR);
    assert!(e.message.contains("called once"), "{}", e.message);
    let e = StarlarkType::load(
        "l.star",
        &format!(
            "load('other.star', 'x')\nAPI = 1\n{HEAD}\n{}",
            script("pass", "pass", "pass", "pass")
        ),
        budget::ext(),
    )
    .unwrap_err();
    assert!(e.contains("load"), "{e}");
}

#[test]
fn the_host_api_version_is_checked_at_load() {
    let body = script("pass", "pass", "pass", "pass");
    assert!(probe(1, &body, budget::ext()).is_ok());
    for api in [0, 2] {
        let e = probe(api, &body, budget::ext()).unwrap_err();
        assert!(e.contains("not supported"), "api {api}: {e}");
    }
}

#[test]
fn a_script_cannot_move_an_upload_or_skip_its_functions() {
    let t = probe(
        1,
        &script("u = dict(u, package = 'other')", "pass", "pass", "pass"),
        budget::ext(),
    )
    .unwrap();
    assert_eq!(refusal(&t, "validate").code, BAD_RESULT);
    for moved in [
        "u = dict(u, version = '9')",
        "u = dict(u, filename = 'x.tar.gz')",
        "return dict(_art(u), media_type = 'text/html')",
    ] {
        let t = probe(1, &script(moved, "pass", "pass", "pass"), budget::ext()).unwrap();
        assert_eq!(refusal(&t, "validate").code, BAD_RESULT, "{moved}");
    }
    let e = probe(1, "def validate(u):\n    pass\n", budget::ext()).unwrap_err();
    assert!(e.contains("no function `facts`"), "{e}");
}

#[test]
fn names_and_doc_keys_are_declared_not_scripted() {
    let t = probe(1, &script("pass", "pass", "pass", "pass"), budget::ext()).unwrap();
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
            budget::ext(),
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
            budget::ext(),
        )
        .unwrap();
        let e = refusal(&t, "validate");
        assert_eq!(e.code, SCRIPT_ERROR, "{code:?}: {e:?}");
    }
    let t = probe(
        1,
        &script("fail('probe.no', 'x')", "pass", "pass", "pass"),
        budget::ext(),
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
        budget::ext(),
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
    let t = StarlarkType::load("stub.star", &text, budget::ext()).unwrap();
    let bytes = |verdict: &str| {
        kit::archive(&json!({"stub": {"name": "demo", "version": "1.0", "verdict": verdict}}))
    };
    let (a, b) = (bytes("malicious"), bytes("clean"));
    let (a, b) = (ArchiveReader::from_bytes(a), ArchiveReader::from_bytes(b));
    let va = t.validate(&upload(), &a).unwrap();
    let vb = t.validate(&upload(), &b).unwrap();
    assert_eq!(va, vb, "same coordinates");
    let verdict = |v: &ValidatedArtifact, a: &ArchiveReader| {
        t.facts(v, a).unwrap()["extra"]["verdict"].clone()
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
    let t = probe(1, &body, budget::ext()).unwrap();
    let r = t.call("helper", vec![], None).result;
    assert!(
        matches!(&r, Err(Failure::Script(m)) if m.contains("not a Host API function")),
        "{r:?}"
    );
}

#[test]
fn a_render_writes_only_the_doc_keys_the_route_table_declares_for_it() {
    // Ruling 3: one package's render cannot write another package's doc
    // or the root's, and no render writes a key the table lacks.
    for (package_body, root_body) in [
        (
            "return [doc(key = 'simple/other/', media_type = 'a/b', text = 'x')]",
            "pass",
        ),
        (
            "return [doc(key = 'simple/', media_type = 'a/b', text = 'x')]",
            "pass",
        ),
        (
            "return [doc(key = 'files/demo', media_type = 'a/b', text = 'x')]",
            "pass",
        ),
        (
            "pass",
            "return [doc(key = 'simple/demo/', media_type = 'a/b', text = 'x')]",
        ),
        (
            "pass",
            "return [doc(key = 'index.html', media_type = 'a/b', text = 'x')]",
        ),
    ] {
        let t = probe(
            1,
            &script("pass", "pass", package_body, root_body),
            budget::ext(),
        )
        .unwrap();
        let f = if package_body == "pass" {
            "render_root"
        } else {
            "render_package"
        };
        let e = refusal(&t, f);
        assert_eq!(e.code, BAD_RESULT, "{package_body} {root_body}: {e:?}");
        assert!(!e.is_refusal(), "an operator's fault");
        assert!(e.message.contains("declares no doc"), "{}", e.message);
    }
    let t = probe(
        1,
        &script(
            "pass",
            "pass",
            "return [doc(key = 'simple/demo/', media_type = 'a/b', text = 'x'), doc(key = 'simple/demo/', media_type = 'a/c', text = 'y', variant = 'html')]",
            "pass",
        ),
        budget::ext(),
    )
    .unwrap();
    // A variant the manifest does not declare is refused (F23): no
    // request could select it.
    let e = t.render_package(&ctx(), "demo", &[]).unwrap_err();
    assert_eq!(e.code, BAD_RESULT);
    assert!(
        e.message.contains("declares no variant `html`"),
        "{}",
        e.message
    );
}

/// F23: a render's file carries its upload time and yank note; and (code
/// review 10.2 F296) the yank's time.
#[test]
fn a_file_input_carries_its_upload_time_and_yank_note() {
    let body = script(
        "pass",
        "pass",
        "fail('keys', ','.join(sorted(files[0].keys())) + '|' + str(files[0]['uploaded_at']) + '|' + files[0]['yank_reason'] + '|' + str(files[0]['yanked_at']))",
        "pass",
    );
    let t = probe(1, &body, budget::ext()).unwrap();
    let f = registry_repo::types::MemberFileView {
        version: "1.0".into(),
        filename: "demo-1.0.tar.gz".into(),
        digest: None,
        size: 1,
        yanked: true,
        facts: serde_json::json!({}),
        uploaded_at: Some(1_764_720_000_123),
        yank_reason: Some("broken".into()),
        yanked_at: Some(1_764_806_400_456),
        provenance: false,
        tags: Vec::new(),
        deprecated: None,
    };
    let e = t.render_package(&ctx(), "demo", &[f]).unwrap_err();
    assert_eq!(
        e.message,
        "facts,filename,provenance,sha256,size,uploaded_at,version,yank_reason,yanked,yanked_at|1764720000123|broken|1764806400456"
    );
}

#[test]
fn purl_facts_and_result_shapes_are_checked() {
    for (validate, facts, why) in [
        (
            "return dict(_art(u), purl = 'pkg:npm/demo')",
            "pass",
            "purl",
        ),
        (
            "return dict(_art(u), purl = 'pkg:generic/')",
            "pass",
            "purl",
        ),
        (
            "pass",
            "return {'purl': a['purl'], 'licence': 3}",
            "licence",
        ),
        (
            "pass",
            "return {'purl': a['purl'], 'colour': 'red'}",
            "colour",
        ),
        ("pass", "return {'name': 'x'}", "purl"),
        (
            "pass",
            "return {'purl': a['purl'], 'extra': {'size': 1.5}}",
            "value",
        ),
        (
            "pass",
            "return {'purl': a['purl'], 'extra': {1: 2}}",
            "dict key",
        ),
        ("return 1.5", "pass", "value"),
    ] {
        let t = probe(1, &script(validate, facts, "pass", "pass"), budget::ext()).unwrap();
        let e = refusal(&t, "facts");
        assert_eq!(e.code, BAD_RESULT, "{validate} {facts}: {e:?}");
        assert!(!e.is_refusal());
        assert!(e.message.contains(why), "{why}: {}", e.message);
    }
    // A result too large is a limit, as before.
    let t = probe(
        1,
        &script(
            "pass",
            "return {'purl': a['purl'], 'extra': {'x': list(range(5000))}}",
            "pass",
            "pass",
        ),
        small(),
    )
    .unwrap();
    let e = refusal(&t, "facts");
    assert_eq!(e.code, LIMIT_EXCEEDED);
    assert!(
        e.message.starts_with("facts: result limit"),
        "{}",
        e.message
    );
}

#[test]
fn a_purl_must_name_the_uploads_package_and_version() {
    for (purl, ok) in [
        ("pkg:generic/demo@1.0", true),
        ("pkg:generic/ns/demo@1%2E0?arch=x", true),
        ("pkg:generic/other@1.0", false),
        ("pkg:generic/demo@2.0", false),
        ("pkg:generic/demo/x@1.0", false),
        ("pkg:generic/demo", false),
    ] {
        let t = probe(
            1,
            &script(
                &format!("return dict(_art(u), purl = '{purl}')"),
                "pass",
                "pass",
                "pass",
            ),
            budget::ext(),
        )
        .unwrap();
        let a = ArchiveReader::from_bytes(archive());
        let out = t.validate(&upload(), &a);
        if ok {
            assert!(out.is_ok(), "{purl}: {out:?}");
            continue;
        }
        let e = out.expect_err(purl);
        assert_eq!(e.code, PURL_MISMATCH, "{purl}: {e:?}");
        assert!(e.is_refusal(), "the upload is refused: {purl}");
        let e = e.into_error();
        assert_eq!(e.code.as_str(), "artifact.invalid");
        assert_eq!(e.detail.as_ref().unwrap()["type_code"], PURL_MISMATCH);
    }
}

#[test]
fn a_script_error_is_the_operators_fault() {
    let t = probe(
        1,
        &script("x = {}['missing']", "pass", "pass", "pass"),
        budget::ext(),
    )
    .unwrap();
    let e = refusal(&t, "validate");
    assert_eq!(e.code, SCRIPT_ERROR);
    assert!(!e.is_refusal());
    assert_eq!(
        e.clone().into_error().code.as_str(),
        "ext.script_error",
        "surfaced as itself, not as artifact.invalid"
    );
}

#[test]
fn bytes_read_from_the_archive_are_charged_to_the_read_limit() {
    let big = kit::tar_gz(&[
        ("a", &vec![b'x'; 1536 << 10]),
        ("b", &vec![b'y'; 600 << 10]),
    ]);
    let a = ArchiveReader::from_bytes(big);
    let t = probe(
        1,
        &script("archive.read('b', max = 1)", "pass", "pass", "pass"),
        small(),
    )
    .unwrap();
    // 1 MiB read limit: reaching `b` inflates more than that.
    let e = t.validate(&upload(), &a).unwrap_err();
    assert_eq!(e.code, LIMIT_EXCEEDED);
    assert!(
        e.message.starts_with("validate: read limit"),
        "{}",
        e.message
    );
    assert!(
        e.is_refusal(),
        "deterministic: the archive is the same each time"
    );
    let t = probe(
        1,
        &script("archive.read('a', max = 1)", "pass", "pass", "pass"),
        small(),
    )
    .unwrap();
    t.validate(&upload(), &a).unwrap();
    let used = t
        .call("validate", vec![json!({"package": "demo", "version": "1.0", "filename": "demo-1.0.tar.gz", "size": 1})], Some(&a))
        .usage;
    assert!(used.read >= 512, "{used:?}");
    assert!(used.read < 512 << 10, "stopped early: {used:?}");
}

#[test]
fn one_operation_can_allocate_past_the_heap_limit_before_it_is_stopped() {
    // The gap ADR-003's Sandbox section records: limits are checked
    // between statements, never inside one, so a single `*` allocates past
    // the heap limit and is stopped only after it. Scripts are therefore
    // operator-installed (OQ-45). This pins the behaviour: the call fails
    // with a limit, and the peak it reached is above the limit.
    let t = probe(
        1,
        // Sized from the input, so it is not folded at load.
        &script(
            "s = 'x' * (u['size'] << 26)\n    t = s + 'y'",
            "pass",
            "pass",
            "pass",
        ),
        // The heap is what stops it, not the wall clock (an abandoned call
        // reports no usage).
        small(),
    )
    .unwrap();
    let out = t.call(
        "validate",
        vec![
            json!({"package": "demo", "version": "1.0", "filename": "demo-1.0.tar.gz", "size": 1}),
        ],
        Some(&ArchiveReader::from_bytes(archive())),
    );
    assert!(
        matches!(out.result, Err(Failure::Limit { .. })),
        "{:?}",
        out.result
    );
    assert!(
        out.usage.peak_heap > small().validate.heap,
        "the single operation went past the limit first: {:?}",
        out.usage
    );
}

#[test]
fn bytes_read_from_a_zip_are_charged_to_the_read_limit() {
    let big = kit::zip(&[
        ("a", &vec![b'x'; 1536 << 10]),
        ("b", &vec![b'y'; 600 << 10]),
    ]);
    let a = ArchiveReader::from_bytes(big);
    let t = probe(
        1,
        &script("archive.sha256('a')", "pass", "pass", "pass"),
        small(),
    )
    .unwrap();
    // 1 MiB read limit: hashing `a` inflates more than that.
    let e = t.validate(&upload(), &a).unwrap_err();
    assert_eq!(e.code, LIMIT_EXCEEDED);
    assert!(
        e.message.starts_with("validate: read limit"),
        "{}",
        e.message
    );
    assert!(e.is_refusal());
}

/// Incompressible bytes: each 256 KiB ranged read is a fresh chunk.
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// An archive whose ranged reads are slow, like an object store under
/// load: all of them, or those made once it has been read to its end (a
/// second walk of one call goes over bytes the first charged, so only the
/// wall clock can stop it). It records when each slow read began.
struct Slow {
    bytes: Vec<u8>,
    pause: Duration,
    from_the_start: bool,
    high: AtomicU64,
    first: Mutex<Option<Instant>>,
    slow: Mutex<Vec<Instant>>,
}

impl Slow {
    fn new(bytes: Vec<u8>, pause: Duration, from_the_start: bool) -> Arc<Self> {
        Arc::new(Self {
            bytes,
            pause,
            from_the_start,
            high: AtomicU64::new(0),
            first: Mutex::new(None),
            slow: Mutex::new(Vec::new()),
        })
    }

    /// Waits for the evaluation to give its place back, then checks that
    /// it stopped at its deadline, whatever the machine's load. The first
    /// read began after the evaluation did, so the deadline is at most
    /// `wall` later; past it, only the one read whose check came just
    /// before may still begin. A walk that ran on until its caller gave up
    /// (100 ms later) would begin more.
    fn stopped_at(&self, wall: Duration, pool: &registry_ext::Pool) {
        let returned = Instant::now();
        let budget = budget::wall();
        while pool.live() > 0 {
            assert!(
                returned.elapsed() < budget,
                "the evaluation kept reading the archive"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let deadline = self.first.lock().unwrap().expect("a read") + wall;
        let slow = self.slow.lock().unwrap();
        assert!(!slow.is_empty(), "no slow read was reached");
        let late = slow.iter().filter(|began| **began > deadline).count();
        assert!(
            late <= 1,
            "{late} reads of {} began past the deadline",
            slow.len()
        );
    }
}

impl RangeSource for Slow {
    fn size(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let began = Instant::now();
        self.first.lock().unwrap().get_or_insert(began);
        if self.from_the_start || self.high.load(Ordering::SeqCst) >= self.size() {
            self.slow.lock().unwrap().push(began);
            std::thread::sleep(self.pause);
        }
        let n = self.bytes.read_at(offset, buf)?;
        self.high.fetch_max(offset + n as u64, Ordering::SeqCst);
        Ok(n)
    }
}

#[test]
fn a_host_function_stops_at_the_wall_clock_and_gives_its_place_back() {
    let bytes = kit::tar_gz(&[("noise", &noise(16 << 20)), ("last", b"x")]);
    let source = Slow::new(bytes, Duration::from_millis(40), true);
    let a = ArchiveReader::new(source.clone());
    let wall = Duration::from_millis(200);
    let mut limits = budget::ext();
    limits.validate.wall = wall;
    let pool = registry_ext::Pool::new(1);
    let text = format!(
        "API = 1\n{HEAD}\n{}",
        script("archive.list()", "pass", "pass", "pass")
    );
    let t = StarlarkType::load_in(&pool, "probe.star", &text, limits).unwrap();
    // One walk of the whole archive takes over two seconds of reads.
    let e = t.validate(&upload(), &a).unwrap_err();
    assert!(
        e.message.starts_with("validate: wall_clock limit"),
        "{}",
        e.message
    );
    source.stopped_at(wall, &pool);
}

#[test]
fn a_re_walk_that_charges_nothing_stops_at_the_wall_clock() {
    let bytes = kit::tar_gz(&[("noise", &noise(32 << 20))]);
    let load = |pool: &registry_ext::Pool, limits, validate: &str| {
        let text = format!(
            "API = 1\n{HEAD}\n{}",
            script(validate, "pass", "pass", "pass")
        );
        StarlarkType::load_in(pool, "probe.star", &text, limits).unwrap()
    };
    let pool = registry_ext::Pool::new(1);
    // The listing must end within the limit for the re-walk to be reached,
    // so the limit is scaled from how long a listing takes now.
    let listing = load(&pool, budget::ext(), "archive.entries()");
    let a = ArchiveReader::from_bytes(bytes.clone());
    let started = Instant::now();
    listing.validate(&upload(), &a).unwrap();
    let wall = (started.elapsed() * 8).max(Duration::from_millis(500));
    // The listing reads the archive once, quickly; each hash goes over the
    // same bytes again, uncharged, at 20 ms a 256 KiB read: over two and a
    // half seconds each, and hours for them all.
    let source = Slow::new(bytes, Duration::from_millis(20), false);
    let a = ArchiveReader::new(source.clone());
    let mut limits = budget::ext();
    limits.validate.wall = wall;
    let t = load(
        &pool,
        limits,
        "[archive.entries(), [archive.sha256(\"noise\") for i in range(10000)]]",
    );
    let e = t.validate(&upload(), &a).unwrap_err();
    assert!(
        e.message.starts_with("validate: wall_clock limit"),
        "{}",
        e.message
    );
    source.stopped_at(wall, &pool);
}

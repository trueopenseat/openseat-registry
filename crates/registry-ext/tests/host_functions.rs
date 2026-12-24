//! Story 4.2 crit 2: host functions do the byte work. A script lists and
//! reads entries of the same fixture in `.tar.gz` and in zip and calls
//! each parser and helper; each returns its documented value and every
//! byte read is charged. Then malformed archives (bombs, traversal names,
//! truncated members, corrupt headers) end in `None` or a limit, never a
//! panic.

mod budget;

use registry_ext::{ExtLimits, LIMIT_EXCEEDED, StarlarkType, kit};
use registry_repo::types::*;
use serde_json::{Value, json};

const FILES: &[(&str, &[u8])] = &[
    (
        "pkg/DESCRIPTION",
        b"Package: demo\nVersion: 1.2.3\nLicense: MIT\nDescription: A demo\n  package.\n",
    ),
    (
        "pkg/pyproject.toml",
        b"[project]\nname = \"demo\"\nversion = \"1.0rc1\"\n",
    ),
    (
        "pkg/package.json",
        b"{\"name\": \"demo\", \"version\": \"1.2.3-beta.1\"}",
    ),
    (
        "pkg/SKILL.md",
        b"---\nname: demo-skill\ndescription: Does things\n---\n# Demo\n",
    ),
    ("pkg/sub/x.txt", b"x"),
];

/// `git write-tree` of FILES, then `git ls-tree` for `pkg` (computed with
/// git 2.x; all files mode 100644).
const PKG_TREE: &str = "376635ffbac6948e4a9bab8dccaf8f75d05e0834";

const SCRIPT: &str = r#"
repo_type(
    name = "probe",
    api = 1,
    media_types = ["application/x-probe"],
    purl_type = "generic",
    routes = [{"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"}],
)

def validate(u):
    return artifact(package = u["package"], version = u["version"], filename = u["filename"],
                    media_type = "application/x-probe", purl = "pkg:generic/demo@1")

def facts(a):
    desc = parse.dcf(archive.read("pkg/DESCRIPTION"))
    py = parse.toml(archive.read("pkg/pyproject.toml"))
    js = parse.json(archive.read("pkg/package.json"))
    skill = parse.yaml_frontmatter(archive.read("pkg/SKILL.md"))
    first = archive.entries(limit = 2)
    found = archive.entries(until = "pkg/package.json")
    return {
        "purl": a["purl"],
        "name": desc[0]["Package"],
        "licence": desc[0]["License"],
        "extra": {
            "format": archive.format(),
            "paths": [e["path"] for e in archive.list()],
            "first": [e["path"] for e in first["entries"]] + [first["end"]],
            "until": [len(found["entries"]), found["end"]],
            "description": desc[0]["Description"],
            "py_version": py["project"]["version"],
            "py_normal": pep440.normalise(py["project"]["version"]),
            "py_order": pep440.compare(py["project"]["version"], "1.0"),
            "js_version": semver.parse(js["version"]),
            "js_order": semver.compare(js["version"], "1.2.3"),
            "skill": skill["meta"],
            "skill_body": skill["body"],
            "sha_member": archive.sha256("pkg/sub/x.txt"),
            "sha_text": sha256("x"),
            "tree": archive.git_tree_hash("pkg"),
            "tree_missing": archive.git_tree_hash("nope"),
            "missing": archive.read("pkg/none"),
            "cut": archive.read("pkg/DESCRIPTION", max = 7),
        },
    }

def render_package(ctx, package, files):
    return []

def render_root(ctx, names):
    return []
"#;

fn probe() -> StarlarkType {
    StarlarkType::load("probe.star", SCRIPT, budget::ext()).unwrap()
}

fn artifact() -> ValidatedArtifact {
    ValidatedArtifact {
        package: "demo".into(),
        version: "1".into(),
        filename: "demo-1.zip".into(),
        media_type: "application/x-probe".into(),
        purl: "pkg:generic/demo@1".into(),
        sidecars: Vec::new(),
    }
}

#[test]
fn each_host_function_returns_its_documented_value_in_both_formats() {
    let t = probe();
    for (format, bytes) in [("tar.gz", kit::tar_gz(FILES)), ("zip", kit::zip(FILES))] {
        let a = ArchiveReader::from_bytes(bytes);
        let facts = t.facts(&artifact(), &a).unwrap();
        assert_eq!(facts["name"], "demo", "{format}");
        assert_eq!(facts["licence"], "MIT", "{format}");
        let x = &facts["extra"];
        assert_eq!(x["format"], format);
        assert_eq!(
            x["paths"],
            json!([
                "pkg/DESCRIPTION",
                "pkg/pyproject.toml",
                "pkg/package.json",
                "pkg/SKILL.md",
                "pkg/sub/x.txt"
            ]),
            "{format}"
        );
        assert_eq!(
            x["first"],
            json!(["pkg/DESCRIPTION", "pkg/pyproject.toml", "limit"])
        );
        assert_eq!(x["until"], json!([3, "until"]));
        assert_eq!(x["description"], "A demo\npackage.");
        assert_eq!(x["py_version"], "1.0rc1");
        assert_eq!(x["py_normal"], "1.0rc1");
        assert_eq!(x["py_order"], -1);
        assert_eq!(
            x["js_version"],
            json!({"major": 1, "minor": 2, "patch": 3, "pre": "beta.1", "build": ""})
        );
        assert_eq!(x["js_order"], -1);
        assert_eq!(
            x["skill"],
            json!({"name": "demo-skill", "description": "Does things"})
        );
        assert_eq!(x["skill_body"], "# Demo\n");
        let x_sha = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881";
        assert_eq!(x["sha_member"], x_sha);
        assert_eq!(x["sha_text"], x_sha);
        assert_eq!(x["tree"], PKG_TREE, "{format}: git's own tree id");
        assert_eq!(x["tree_missing"], Value::Null);
        assert_eq!(x["missing"], Value::Null);
        assert_eq!(x["cut"], "Package");

        // Every byte the host read for the script was charged.
        let out = t.call(
            "facts",
            vec![json!({"package": "demo", "version": "1", "filename": "demo-1.zip", "media_type": "application/x-probe", "purl": "pkg:generic/demo@1"})],
            Some(&a),
        );
        assert!(out.result.is_ok());
        let inflated: u64 = FILES.iter().map(|(_, b)| b.len() as u64).sum();
        assert!(
            out.usage.read >= inflated,
            "{format}: read {} of at least {inflated}",
            out.usage.read
        );
    }
}

#[test]
fn archive_functions_exist_only_where_an_archive_does() {
    let t = probe();
    let e = t.render_root(
        &RenderCtx {
            base_path: "/o/r".into(),
            public_url: "http://x".into(),
            repo_id: String::new(),
            params: Default::default(),
            upstream_index: None,
        },
        &[],
    );
    assert!(e.is_ok(), "renders that read no archive run");
    let text = SCRIPT.replace(
        "def render_root(ctx, names):\n    return []",
        "def render_root(ctx, names):\n    return [doc(key = 'simple/', media_type = 'a/b', text = archive.format() or '')]",
    );
    let t = StarlarkType::load("p.star", &text, budget::ext()).unwrap();
    let e = t
        .render_root(
            &RenderCtx {
                base_path: "/o/r".into(),
                public_url: "http://x".into(),
                repo_id: String::new(),
                params: Default::default(),
                upstream_index: None,
            },
            &[],
        )
        .unwrap_err();
    assert!(
        e.message.contains("only in validate and facts"),
        "{}",
        e.message
    );
}

/// A script that touches the archive every way it can and never fails
/// itself: whatever the bytes, the call ends in a value or a limit.
const PROBE_ALL: &str = r#"
repo_type(
    name = "probe",
    api = 1,
    media_types = ["application/x-probe"],
    purl_type = "generic",
    routes = [{"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"}],
)

def validate(u):
    entries = archive.list() or []
    out = [archive.format(), len(entries), archive.entries(limit = 3)["end"]]
    for e in entries[:20]:
        t = archive.read(e["path"])
        out.append(t != None)
        out.append(archive.sha256(e["path"]) != None)
    out.append(archive.git_tree_hash() != None)
    out.append(archive.read("../../etc/passwd"))
    fail("probe.out", str(out))

def facts(a):
    return {"purl": a["purl"]}

def render_package(ctx, package, files):
    return []

def render_root(ctx, names):
    return []
"#;

fn tar_with(path: &str, data: &[u8], kind: tar::EntryType) -> Vec<u8> {
    let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_size(data.len() as u64);
    h.set_mode(0o644);
    // Names a careless extractor would write outside its directory: the
    // host only reads them as text.
    h.as_gnu_mut().unwrap().name[..path.len()].copy_from_slice(path.as_bytes());
    h.set_cksum();
    b.append(&h, data).unwrap();
    b.into_inner().unwrap().finish().unwrap()
}

/// Deterministic mutations of a few seeds.
fn mutants() -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let seeds = [
        ("tar", kit::tar_gz(FILES)),
        ("zip", kit::zip(FILES)),
        (
            "traversal",
            tar_with("../../etc/passwd", b"root", tar::EntryType::Regular),
        ),
        (
            "abs",
            tar_with("/etc/shadow", b"x", tar::EntryType::Regular),
        ),
        ("symlink", tar_with("link", b"", tar::EntryType::Symlink)),
        ("fifo", tar_with("fifo", b"", tar::EntryType::Fifo)),
        (
            "zip-traversal",
            kit::zip(&[("../../x", b"y"), ("a/../../b", b"z")]),
        ),
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for (name, seed) in seeds {
        out.push((name.to_owned(), seed.clone()));
        for cut in [1, 4, 10, 30, seed.len() / 2, seed.len().saturating_sub(1)] {
            out.push((
                format!("{name}-cut{cut}"),
                seed[..cut.min(seed.len())].to_vec(),
            ));
        }
        for i in 0..40 {
            let mut m = seed.clone();
            for _ in 0..1 + (i % 4) {
                let at = (next() as usize) % m.len();
                m[at] = next() as u8;
            }
            out.push((format!("{name}-flip{i}"), m));
        }
    }
    // A zip whose central directory lies about sizes (a bomb that claims
    // to be small), and one that claims to be huge.
    let mut liar = kit::zip(&[("bomb", &vec![0u8; 1 << 20])]);
    let cd = liar.len() - 22 - (46 + 4);
    liar[cd + 24..cd + 28].copy_from_slice(&10u32.to_le_bytes());
    out.push(("zip-small-liar".into(), liar.clone()));
    liar[cd + 24..cd + 28].copy_from_slice(&u32::MAX.to_le_bytes());
    out.push(("zip64-marker".into(), liar));
    // A gzip bomb: a small file whose one member inflates past every
    // bound.
    let bomb = {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut h = tar::Header::new_gnu();
        h.set_size(300 << 20);
        h.set_mode(0o644);
        h.set_path("zeros").unwrap();
        h.set_cksum();
        gz.write_all(h.as_bytes()).unwrap();
        let zeros = vec![0u8; 1 << 20];
        for _ in 0..300 {
            gz.write_all(&zeros).unwrap();
        }
        gz.finish().unwrap()
    };
    out.push(("gzip-bomb".into(), bomb));
    out
}

#[test]
fn malformed_archives_end_in_none_or_a_limit_never_a_panic() {
    // Walks that end only at the wall clock keep the shipped one.
    let mut limits = ExtLimits::default();
    limits.load.wall = budget::wall();
    let t = StarlarkType::load("all.star", PROBE_ALL, limits).unwrap();
    let up = UploadInput {
        package: "demo".into(),
        version: "1".into(),
        filename: "demo-1".into(),
        size: 0,
        source: Default::default(),
        upstream_meta: None,
    };
    let mut ended = 0;
    for (name, bytes) in mutants() {
        let e = t
            .validate(&up, &ArchiveReader::from_bytes(bytes))
            .expect_err("the probe always fails");
        assert!(
            e.code == "probe.out" || e.code == LIMIT_EXCEEDED,
            "{name}: {e:?}"
        );
        if name == "traversal" {
            // Listed and read as a name, never resolved.
            assert!(
                e.message.starts_with("[\"tar.gz\", 1, "),
                "{name}: {}",
                e.message
            );
        }
        if name == "gzip-bomb" {
            // Each walk stops at the unpack bound. Walking the same bytes
            // again is not charged again (once per byte per call), so the
            // read limit is never reached: the walks end, or the wall
            // clock ends them.
            assert!(
                !e.message.starts_with("validate: read limit"),
                "{}",
                e.message
            );
        }
        ended += 1;
    }
    assert!(ended > 300);
}

/// The bytes one call read, for a `validate` whose body is `body`.
fn read_by(body: &str, bytes: Vec<u8>) -> u64 {
    let text = SCRIPT.replace(
        "def validate(u):\n",
        &format!("def validate(u):\n    {body}\n"),
    );
    let t = StarlarkType::load("p.star", &text, budget::ext()).unwrap();
    let out = t.call(
        "validate",
        vec![json!({"package": "demo", "version": "1", "filename": "demo-1.zip", "size": 1})],
        Some(&ArchiveReader::from_bytes(bytes)),
    );
    assert!(out.result.is_ok(), "{body}: {:?}", out.result);
    out.usage.read
}

#[test]
fn each_read_is_charged_on_its_own() {
    // A member far larger than the archive (it compresses well), so no
    // other read the host makes (a zip's tail, its central directory) can
    // stand in for it.
    let big = vec![b'x'; 1 << 20];
    let files: &[(&str, &[u8])] = &[("pkg/a", b"small"), ("pkg/big", &big)];
    for (format, bytes) in [("tar.gz", kit::tar_gz(files)), ("zip", kit::zip(files))] {
        assert!(bytes.len() < 64 << 10, "{format}");
        let read = read_by("archive.read('pkg/big', max = 1048576)", bytes.clone());
        assert!(read >= 1 << 20, "{format}: archive.read charged {read}");
        let sha = read_by("archive.sha256('pkg/big')", bytes.clone());
        assert!(sha >= 1 << 20, "{format}: archive.sha256 charged {sha}");
        let tree = read_by("archive.git_tree_hash('pkg')", bytes.clone());
        assert!(tree >= 1 << 20, "{format}: git_tree_hash charged {tree}");
        // Naming the format reads no member.
        let none = read_by("archive.format()", bytes);
        assert!(none < 1024, "{format}: archive.format charged {none}");
    }
}

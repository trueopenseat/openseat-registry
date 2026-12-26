//! What a tarball can make the type do before it is refused: how deep it
//! recurses, and how much memory it takes. Each case runs in a process of
//! its own, whose stack is a thread's of 2 MiB (what the server's threads
//! have) and whose peak memory is the kernel's count, so no result depends
//! on how fast or busy the machine is.

#![cfg(target_os = "linux")]

use flate2::write::GzEncoder;
use registry_eco_julia::fixture::{self, Pkg};
use registry_eco_julia::upstream::Limits;
use registry_eco_julia::{JuliaType, tree, upstream};
use registry_repo::types::*;
use std::collections::BTreeMap;
use std::io::Read as _;
use std::process::Command;
use tar::EntryType;

/// Set for the process that takes one case in.
const CASE: &str = "JULIA_HOSTILE_CASE";
const U: &str = "7876af07-990d-54b4-ab0e-23690620f79a";
const H: &str = "0123456789abcdef0123456789abcdef01234567";
const MIB: usize = 1 << 20;

/// A gzipped tarball written as it is compressed, so that building it
/// takes no memory the case would be measured by.
struct Tar(tar::Builder<GzEncoder<Vec<u8>>>);

impl Tar {
    fn new() -> Self {
        let gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        Self(tar::Builder::new(gz))
    }

    fn member(&mut self, kind: EntryType, name: &str, size: usize, body: impl std::io::Read) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(0o644);
        h.set_size(size as u64);
        h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        h.set_cksum();
        self.0.append(&h, body.take(size as u64)).unwrap();
    }

    /// A member whose name (or, for `K`, whose link's target) comes in an
    /// extension member before it: `unit` repeated to `len` bytes.
    fn long(&mut self, extension: u8, unit: &str, len: usize, kind: EntryType) {
        let whole = unit.repeat((1 << 16) / unit.len() + 1);
        let body = Repeat(whole.as_bytes(), 0);
        self.member(EntryType::new(extension), "././@LongLink", len, body);
        self.member(kind, "short", 0, std::io::empty());
    }

    fn link(&mut self, name: &str, target: &str) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(EntryType::Link);
        h.set_mode(0o644);
        h.set_size(0);
        self.0.append_link(&mut h, name, target).unwrap();
    }

    /// A sparse member of 8 GiB, none of which is in the tarball.
    fn sparse(&mut self) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(EntryType::GNUSparse);
        h.set_mode(0o644);
        h.set_size(0);
        let gnu = h.as_gnu_mut().unwrap();
        gnu.name[0] = b's';
        gnu.sparse[0].offset.copy_from_slice(b"77777777777\0");
        gnu.sparse[0].numbytes.copy_from_slice(b"00000000000\0");
        gnu.realsize.copy_from_slice(b"77777777777\0");
        h.set_cksum();
        self.0.append(&h, std::io::empty()).unwrap();
    }

    fn file(&mut self, name: &str, text: &str) {
        self.member(EntryType::Regular, name, text.len(), text.as_bytes());
    }

    fn done(self) -> Vec<u8> {
        self.0.into_inner().unwrap().finish().unwrap()
    }
}

/// A unit read again and again.
struct Repeat<'a>(&'a [u8], usize);

impl std::io::Read for Repeat<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let rest = &self.0[self.1..];
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        self.1 = (self.1 + n) % self.0.len();
        Ok(n)
    }
}

/// A package whose tarball ends in a member with a long name or target.
fn package(extension: u8, unit: &str, len: usize, kind: EntryType) -> Vec<u8> {
    let mut t = Tar::new();
    let p = format!("name = \"A\"\nuuid = \"{U}\"\nversion = \"0.1.0\"\n");
    t.file("Project.toml", &p);
    t.long(extension, unit, len, kind);
    t.done()
}

fn project(more: &str) -> Vec<u8> {
    let p = format!("name = \"A\"\nuuid = \"{U}\"\nversion = \"0.1.0\"\n{more}");
    let mut t = Tar::new();
    t.file("Project.toml", &p);
    t.done()
}

fn uuid(i: usize) -> String {
    format!("7876af07-990d-54b4-ab0e-{i:012x}")
}

/// A registry of `packages` (name, path) and other files.
fn registry(packages: &[(String, String)], files: Vec<(String, String)>) -> Vec<u8> {
    let mut reg = format!("name = \"General\"\nuuid = \"{U}\"\n[packages]\n");
    for (i, (name, path)) in packages.iter().enumerate() {
        let id = uuid(i);
        reg.push_str(&format!(
            "\"{id}\" = {{ name = \"{name}\", path = \"{path}\" }}\n"
        ));
    }
    let mut t = Tar::new();
    t.file("Registry.toml", &reg);
    for (path, text) in files {
        t.file(&path, &text);
    }
    t.done()
}

fn one_package(files: Vec<(&str, String)>) -> Vec<u8> {
    let files = files.into_iter().map(|(f, t)| (format!("X/{f}"), t));
    registry(&[("X".to_owned(), "X".to_owned())], files.collect())
}

fn versions(n: usize) -> String {
    let one = |i| format!("[\"1.0.{i}\"]\ngit-tree-sha1 = \"{H}\"\n");
    (0..n).map(one).collect()
}

fn deps(n: usize) -> String {
    let all: String = (0..n).map(|i| format!("D{i} = \"{U}\"\n")).collect();
    format!("[\"*\"]\n{all}")
}

/// `n` packages of 5,400 versions, each with `deps` dependencies whose
/// compat is `compat`.
fn every_version_of(n: usize, deps: usize, compat: &str) -> Vec<u8> {
    let all: Vec<_> = (0..n).map(|i| (format!("P{i}"), "X".into())).collect();
    let lines: String = (0..deps)
        .map(|i| format!("D{i} = \"{compat}\"\n"))
        .collect();
    let files = vec![
        ("X/Versions.toml".to_owned(), versions(5_400)),
        ("X/Compat.toml".to_owned(), format!("[\"*\"]\n{lines}")),
    ];
    registry(&all, files)
}

/// Tables in tables: `k0.a.a.a… = 1`.
fn deep_keys(lines: usize) -> String {
    let deep = ".a".repeat(70);
    (0..lines).map(|i| format!("k{i}{deep}=1\n")).collect()
}

/// An upload of the tarball, then the same bytes from a proxy's upstream.
fn take_in(bytes: Vec<u8>) -> Result<(), String> {
    let up = |source| UploadInput {
        package: "A".into(),
        version: "0.1.0".into(),
        filename: "A-0.1.0.tar.gz".into(),
        size: bytes.len() as u64,
        source,
        upstream_meta: None,
    };
    let (client, fetched) = (up(UploadSource::Client), up(UploadSource::Upstream));
    let archive = ArchiveReader::from_bytes(bytes);
    let t = JuliaType::new();
    let uploaded = t.validate(&client, &archive).map(drop);
    let proxied = t.validate(&fetched, &archive).map(drop);
    uploaded.and(proxied).map_err(|e| e.message)
}

/// The check of a file as a proxy streams it from its upstream.
fn stream(bytes: &[u8]) -> Result<(), String> {
    let codec = upstream::PkgServer;
    let mut c = codec
        .fetch_check(&serde_json::json!({ "git_tree_sha1": H }))
        .unwrap();
    for chunk in bytes.chunks(8192) {
        c.update(chunk);
    }
    match c.finish() {
        Err(FetchRefusal::Unaccepted(m)) => Err(m),
        other => panic!("{other:?}"),
    }
}

fn read_registry(bytes: &[u8]) -> Result<(), String> {
    // As a sync reads it: a package at a time.
    upstream::parse_registry_pinned(bytes, None, &Limits::default())
        .map(|(index, _)| index.values().for_each(|p| drop(p.entries())))
        .map_err(|e| e.message)
}

type Case = (
    &'static str,
    usize,
    &'static str,
    fn() -> Result<(), String>,
);

/// Every case: its name, the most MiB it may take, what the refusal says,
/// and what takes it in.
/// All are refused, for what they are or (those read whole) for what they
/// lack.
const CASES: &[Case] = &[
    // Depth: a tree's nodes were hashed, compared and freed by recursion.
    ("a deep file", 64, "longer than", || {
        take_in(package(b'L', "a/", 100_001, EntryType::Regular))
    }),
    ("a deep directory", 64, "longer than", || {
        take_in(package(b'L', "a/", 100_000, EntryType::Directory))
    }),
    ("a deep file, fetched", 64, "longer than", || {
        stream(&package(b'L', "a/", 100_001, EntryType::Regular))
    }),
    ("a deep registry tree", 64, "longer than", || {
        let path = format!("{}a", "a/".repeat(50_000));
        tree::tree_of_files([(path.as_str(), tree::MODE_FILE, b"".as_slice())]).map(drop)
    }),
    ("deep values", 64, "tables", || {
        take_in(project(&format!("x = {}", "[".repeat(10_000))))
    }),
    // Memory: one long name, and many.
    ("a long name", 64, "headers", || {
        take_in(package(b'L', "a", 256 * MIB, EntryType::Regular))
    }),
    ("a long name, fetched", 64, "headers", || {
        stream(&package(b'L', "a", 256 * MIB, EntryType::Regular))
    }),
    ("a long link", 64, "headers", || {
        take_in(package(b'K', "a", 256 * MIB, EntryType::Symlink))
    }),
    ("a long pax header", 64, "headers", || {
        take_in(package(b'x', "a", 256 * MIB, EntryType::Regular))
    }),
    ("many long names", 128, "directories", || {
        let mut t = Tar::new();
        for i in 0..50_000 {
            let unit = format!("{i:0>200}/");
            t.long(b'L', &unit, 201 * 19 + 200, EntryType::Regular);
        }
        take_in(t.done())
    }),
    ("many directories", 96, "50000 directories", || {
        let mut t = Tar::new();
        for i in 0..20_000 {
            let path = format!("{i}{}", "/a".repeat(100));
            t.long(b'L', &path, path.len(), EntryType::Directory);
        }
        take_in(t.done())
    }),
    ("directories of long names", 96, "bytes of paths", || {
        let mut t = Tar::new();
        let rest = "\u{130}".repeat(2_000);
        for i in 0..20_000 {
            let name = format!("{i:05}{rest}");
            t.long(b'L', &name, name.len(), EntryType::Directory);
        }
        take_in(t.done())
    }),
    ("many large headers", 64, "headers", || {
        let mut t = Tar::new();
        let record = format!("100 comment={}\n", "x".repeat(87)).repeat(2_000);
        for i in 0..200 {
            let bytes = record.as_bytes();
            t.member(EntryType::XHeader, "pax", bytes.len(), bytes);
            t.file(&format!("{i}"), "");
        }
        take_in(t.done())
    }),
    // Past one limit alone: 1,000 bytes of name need no large header.
    ("many paths", 96, "bytes of paths", || {
        let mut t = Tar::new();
        for i in 0..20_000 {
            t.long(b'L', &format!("{i:0>1000}"), 1_000, EntryType::Regular);
        }
        take_in(t.done())
    }),
    ("deep paths", 64, "deeper than", || {
        take_in(package(b'L', "a/", 401, EntryType::Regular))
    }),
    ("many members", 96, "members", || {
        let mut t = Tar::new();
        for i in 0..100_001 {
            t.file(&format!("{i}"), "");
        }
        take_in(t.done())
    }),
    ("many copies", 96, "unpacks to more", || {
        let mut t = Tar::new();
        t.member(EntryType::Regular, "a", 10 * MIB, std::io::repeat(b'a'));
        for i in 0..110 {
            t.link(&format!("b{i}"), "a");
        }
        take_in(t.done())
    }),
    ("a directory of much data", 64, "unpacks to more", || {
        let mut t = Tar::new();
        t.member(
            EntryType::Directory,
            "a",
            1_100 * MIB,
            std::io::repeat(b'a'),
        );
        take_in(t.done())
    }),
    // A project file of tables in tables.
    ("a project of deep keys", 64, "parts", || {
        take_in(project(&deep_keys(1_700)))
    }),
    (
        "a registry file of deep keys",
        64,
        "Deps.toml: it holds more than",
        || {
            read_registry(&one_package(vec![
                ("Versions.toml", versions(1)),
                ("Deps.toml", deep_keys(6_000)),
            ]))
        },
    ),
    ("a Registry.toml of deep keys", 64, "tables", || {
        let mut t = Tar::new();
        let head = format!("name = \"General\"\nuuid = \"{U}\"\n");
        t.file("Registry.toml", &(head + &deep_keys(9_000)));
        read_registry(&t.done())
    }),
    // As large as is read at all, or nearly.
    ("a project of deep keys that is read", 64, "compat", || {
        take_in(project(&(deep_keys(29) + "[compat]\njulia = \"no\"\n")))
    }),
    (
        "a registry file of deep keys that is read",
        256,
        "Deps.toml: ",
        || {
            let keys = deep_keys(2_230) + &"[a]\n".repeat(2);
            read_registry(&one_package(vec![
                ("Versions.toml", versions(1)),
                ("Deps.toml", keys),
            ]))
        },
    ),
    (
        "a Registry.toml of deep keys that is read",
        192,
        "no uuid",
        || {
            let mut t = Tar::new();
            t.file("Registry.toml", &deep_keys(1_400));
            read_registry(&t.done())
        },
    ),
    (
        "a Registry.toml of values that is read",
        192,
        "no uuid",
        || {
            let mut t = Tar::new();
            let values: String = (0..330_000).map(|i| format!("k{i}=1\n")).collect();
            t.file("Registry.toml", &values);
            read_registry(&t.done())
        },
    ),
    ("a Registry.toml of lines", 64, "parts", || {
        let mut t = Tar::new();
        let lines = std::io::repeat(b'\n');
        t.member(EntryType::Regular, "Registry.toml", 8 * MIB, lines);
        read_registry(&t.done())
    }),
    // The most text there may be, all held until it is parsed.
    ("a registry of much text", 704, "unpacks to more", || {
        let mut t = Tar::new();
        for i in 0..2_000 {
            let name = format!("X/{i}/Versions.toml");
            t.member(EntryType::Regular, &name, MIB / 2, std::io::repeat(b'#'));
        }
        read_registry(&t.done())
    }),
    // Signs that are no value, each a part to the parser.
    ("a Registry.toml of brackets", 64, "parts", || {
        let mut t = Tar::new();
        t.file("Registry.toml", &"}".repeat(8 * MIB));
        read_registry(&t.done())
    }),
    ("a Registry.toml of words", 64, "parts", || {
        let mut t = Tar::new();
        t.file("Registry.toml", &"a ".repeat(4 * MIB));
        read_registry(&t.done())
    }),
    ("a Registry.toml of quotes", 64, "parts", || {
        let mut t = Tar::new();
        t.file("Registry.toml", &"\"\" ".repeat(2 * MIB));
        read_registry(&t.done())
    }),
    // A header that claims 8 GiB of holes, and a long name behind it.
    ("a registry's sparse member", 64, "Sparse", || {
        let mut t = Tar::new();
        t.sparse();
        t.long(b'L', "a", 600 * MIB, EntryType::Regular);
        read_registry(&t.done())
    }),
    ("a sparse member", 64, "Sparse", || {
        let mut t = Tar::new();
        t.sparse();
        t.long(b'L', "a", 600 * MIB, EntryType::Regular);
        take_in(t.done())
    }),
    ("a registry's long name", 64, "headers", || {
        read_registry(&package(b'L', "a", 256 * MIB, EntryType::Regular))
    }),
    // A few lines that stand for gigabytes: held as they are written, and
    // read a package at a time.
    (
        "one package of many versions and dependencies",
        64,
        "every version of X",
        || {
            read_registry(&one_package(vec![
                ("Versions.toml", versions(5_400)),
                ("Deps.toml", deps(2_950)),
            ]))
        },
    ),
    (
        "many packages of many versions and dependencies",
        256,
        "rendered to",
        || {
            let all: Vec<_> = (0..4_000).map(|i| (format!("P{i}"), "X".into())).collect();
            let files = vec![
                ("X/Versions.toml".to_owned(), versions(1_000)),
                ("X/Deps.toml".to_owned(), deps(100)),
            ];
            read_registry(&registry(&all, files))
        },
    ),
    // Few entries of much text: a render holds each version's several times.
    ("one long text in every version", 64, "rendered to", || {
        read_registry(&every_version_of(6, 1, &"1".repeat(21_000)))
    }),
    (
        "many dependencies in every version",
        64,
        "rendered to",
        || read_registry(&every_version_of(15, 130, U)),
    ),
    // Signs that a render writes as several bytes each.
    (
        "text to be escaped in every version",
        64,
        "rendered to",
        || read_registry(&every_version_of(3, 1, &"\\u0001".repeat(6_000))),
    ),
    ("versions of one package", 64, "more than", || {
        read_registry(&one_package(vec![("Versions.toml", versions(60_000))]))
    }),
];

/// The most memory this process ever held, in KiB.
fn peak() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    let kib = line.and_then(|l| l.split_whitespace().next()).unwrap();
    kib.parse().unwrap()
}

/// Every case is refused with an error, within its bound.
#[test]
fn a_hostile_tarball_is_refused_within_its_bounds() {
    let mut broken = Vec::new();
    for (case, most, ..) in CASES {
        // Within 2 GiB, whatever happens: a case that breaks its bound ends
        // its own process, not the machine.
        let out = Command::new("sh")
            .args([
                "-c",
                "ulimit -v 2097152; exec \"$0\" --exact one_case --nocapture",
            ])
            .arg(std::env::current_exe().unwrap())
            .env(CASE, case)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let line = text.lines().find(|l| l.contains(" KiB, "));
        eprintln!("{}", line.unwrap_or(case));
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let why = err.lines().find(|l| !l.is_empty()).unwrap_or_default();
            broken.push(format!("{case} (at most {most} MiB): {} {why}", out.status));
        }
    }
    assert!(broken.is_empty(), "{}", broken.join("\n"));
}

/// Run by the test above, in a process of its own.
#[test]
fn one_case() {
    let Ok(case) = std::env::var(CASE) else {
        return;
    };
    let (_, most, why, run) = CASES.iter().find(|(n, ..)| *n == case).unwrap();
    let before = peak();
    let got = std::thread::Builder::new()
        .stack_size(2 * MIB)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
    let took = peak() - before;
    println!("\n{case}: {took} KiB, {got:?}");
    assert!(took < most << 10, "{case}: {took} KiB, {got:?}");
    let said = got.expect_err("refused");
    assert!(said.contains(why), "{case}: {said}");
}

/// What the bounds must leave alone: deep and wide, but as packages are.
#[test]
fn an_ordinary_tarball_is_within_the_bounds() {
    let path = |i: usize| format!("{}f{i}.jl", format!("d{}/", i % 50).repeat(25));
    let mut p = Pkg::new("A", U, "0.1.0");
    p.extra = (0..10_000).map(|i| fixture::file(&path(i), "x")).collect();
    take_in(p.tarball()).unwrap();
    // Each file with more headers than its name needs, as an archive of
    // long paths or attributes has.
    let mut t = Tar::new();
    let names = format!("name = \"A\"\nuuid = \"{U}\"\nversion = \"0.1.0\"\n");
    t.file("Project.toml", &names);
    let record = format!("100 comment={}\n", "x".repeat(87)).repeat(7);
    for i in 0..30_000 {
        let bytes = record.as_bytes();
        t.member(EntryType::XHeader, "pax", bytes.len(), bytes);
        t.file(&format!("{i}"), "");
    }
    take_in(t.done()).unwrap();
    let files = BTreeMap::from([
        (
            "Registry.toml".to_owned(),
            format!(
                "name = \"General\"\nuuid = \"{U}\"\n[packages]\n\"{U}\" = {{ name = \"X\", path = \"X\" }}\n"
            )
            .into_bytes(),
        ),
        ("X/Versions.toml".to_owned(), versions(2_000).into_bytes()),
        ("X/Deps.toml".to_owned(), deps(100).into_bytes()),
    ]);
    let body = registry_eco_julia::render::tarball(&files).unwrap();
    assert_eq!(upstream::parse_registry(&body).unwrap()["X"].len(), 2_000);
}

/// A company's registry: many versions, each with many dependencies.
/// Versions only accumulate, so what is refused here stops a proxy for
/// good.
#[test]
fn a_registry_of_many_versions_and_dependencies_is_read() {
    let all: Vec<_> = (0..100)
        .map(|i| (format!("P{i}"), format!("P/P{i}")))
        .collect();
    let files = all.iter().flat_map(|(_, path)| {
        let compat: String = (0..35).map(|i| format!("D{i} = \"1\"\n")).collect();
        [
            (format!("{path}/Versions.toml"), versions(200)),
            (format!("{path}/Deps.toml"), deps(35)),
            (format!("{path}/Compat.toml"), format!("[\"*\"]\n{compat}")),
        ]
    });
    let index = upstream::parse_registry(&registry(&all, files.collect())).unwrap();
    assert_eq!(index.values().map(Vec::len).sum::<usize>(), 20_000);
}

/// What OpenSeat serves of a registry it can read back: a proxy of another
/// OpenSeat reads that. Each version is written out there, so General's
/// largest package takes many times what its own server says of it.
#[test]
fn the_largest_package_is_read_back_as_it_is_served() {
    use registry_eco_julia::fixture::general::{Generator, Scale};
    use registry_eco_julia::render;
    use registry_repo::types::{MemberFileView, PART_VARIANT, PartTexts, RenderCtx};
    let p = Generator::new(Scale {
        packages: 15_083,
        seed: 9,
    })
    .largest();
    let files = p.files.iter();
    let files = files.map(|(f, text)| (format!("{}/{f}", p.path), text.clone()));
    let body = registry(&[(p.name.clone(), p.path.clone())], files.collect());
    let index = upstream::parse_registry(&body).unwrap();
    let views: Vec<MemberFileView> = index[&p.name]
        .iter()
        .map(MemberFileView::of_upstream)
        .collect();
    assert!(views.len() > 500, "{} versions", views.len());
    let ctx = RenderCtx {
        base_path: "default/general".into(),
        public_url: "http://registry.test".into(),
        repo_id: "r".into(),
        params: Default::default(),
        upstream_index: Some(serde_json::json!({ "registry": { "uuid": U, "name": "General" } })),
    };
    let docs = render::package(&p.name, &views);
    let part = docs.iter().find(|d| d.variant == PART_VARIANT).unwrap();
    let own: serde_json::Value = serde_json::from_slice(&part.bytes).unwrap();
    let files = own["files"].as_object().unwrap().values();
    let largest = files.map(|t| t.as_str().unwrap().len()).max().unwrap();
    assert!(largest > 512 << 10, "{largest} bytes");
    let parts = PartTexts::of(
        &std::env::temp_dir(),
        [(p.name.clone(), part.bytes.clone())],
    )
    .unwrap();
    let served = render::derive(&ctx, &parts).unwrap();
    let again = upstream::parse_registry(&served[0].bytes).unwrap();
    assert_eq!(again[&p.name], index[&p.name]);
}

/// What `limits` says to a registry of 3 packages, 40 versions of each and
/// 10 dependencies in every version.
fn small_registry(limits: &Limits) -> Result<(), String> {
    let all: Vec<_> = (0..3)
        .map(|i| (format!("P{i}"), format!("P/P{i}")))
        .collect();
    let files = all.iter().flat_map(|(_, path)| {
        [
            (format!("{path}/Versions.toml"), versions(40)),
            (format!("{path}/Deps.toml"), deps(10)),
        ]
    });
    let body = registry(&all, files.collect());
    match upstream::parse_registry_pinned(&body, None, limits) {
        Ok(_) => Ok(()),
        Err(e) => {
            assert_eq!(e.code, "julia.bad_registry");
            Err(e.message)
        }
    }
}

type Limit = (&'static str, usize, fn(&mut Limits) -> &mut usize);

/// Each limit, with what General takes of it (December 2026) as an
/// OpenSeat proxy serves it, which is more than its own server's: each
/// version is written out.
const LIMITS: &[Limit] = &[
    ("every version of its packages", 961_000_000, |l| {
        &mut l.kept
    }),
    ("every version of P", 8_800_000, |l| &mut l.package),
    ("the memory it takes to hold", 512_000_000, |l| &mut l.held),
    ("the text it is rendered to", 187_688_996, |l| {
        &mut l.written
    }),
    ("members", 79_741, |l| &mut l.members),
    ("paths", 1_373_216, |l| &mut l.paths),
    ("Registry.toml is of more than", 1_417_698, |l| {
        &mut l.registry
    }),
    ("Registry.toml: it has more than", 407_148, |l| {
        &mut l.registry_parts
    }),
    ("Registry.toml: it holds more than", 15_083, |l| {
        &mut l.registry_tables
    }),
    ("Versions.toml is of more than", 1_190_130, |l| &mut l.file),
    ("Versions.toml: it has more than", 272_239, |l| {
        &mut l.file_parts
    }),
    ("Versions.toml: it holds more than", 36_274, |l| {
        &mut l.file_tables
    }),
    ("the bytes of its packages' files", 152_772_457, |l| {
        &mut l.parsed
    }),
    ("the parts of its packages' files", 43_433_184, |l| {
        &mut l.parsed_parts
    }),
    ("the ranges of its packages' versions", 32_754_938, |l| {
        &mut l.steps
    }),
];

/// Every limit holds, at the figure it is set to: a registry that takes
/// one more is refused with the limit's name and the setting that raises
/// it. The defaults leave General at least four times its size, and at most
/// 40 times; what bounds the memory, twice.
#[test]
fn every_limit_of_a_registry_holds() {
    let open = Limits::default();
    for (what, general, field) in LIMITS {
        let mut limits = open;
        let default = *field(&mut limits);
        let memory = [
            "every version of its packages",
            "the memory it takes to hold",
            "the text it is rendered to",
        ];
        let room = if memory.contains(what) { 2 } else { 4 };
        assert!(default >= general * room, "{what}: {default} for {general}");
        assert!(default <= general * 40, "{what}: {default} for {general}");
        // The least that takes the registry.
        let (mut refused, mut taken) = (0, default);
        while taken - refused > 1 {
            let mid = refused + (taken - refused) / 2;
            *field(&mut limits) = mid;
            match small_registry(&limits) {
                Ok(()) => taken = mid,
                Err(_) => refused = mid,
            }
        }
        *field(&mut limits) = refused;
        let e = small_registry(&limits).unwrap_err();
        assert!(e.contains(what), "{what}: {e}");
        assert!(e.contains("`[proxy] max_index`"), "{what}: {e}");
        assert!(refused > 0, "{what}: nothing counted");
        *field(&mut limits) = taken;
        assert_eq!(small_registry(&limits), Ok(()), "{what}");
    }
    let mut limits = open;
    assert!((4 * 155_230_652..=40 * 155_230_652).contains(&limits.unpacked));
    limits.unpacked = 5_000;
    let e = small_registry(&limits).unwrap_err();
    assert!(e.contains("unpacks to more than 5000 bytes"), "{e}");
}

/// One setting raises them all, and none gets smaller with it.
#[test]
fn one_setting_raises_every_limit() {
    let base = Limits::default();
    assert_eq!(Limits::within(base.kept as u64), base);
    let (mut four, mut small) = (Limits::within(8 << 30), Limits::within(1 << 20));
    for (what, _, field) in LIMITS {
        let default = *field(&mut Limits::default());
        assert_eq!(*field(&mut four) / 4, default, "{what}");
        let want = match *what {
            "every version of its packages" => 1 << 20,
            "every version of P" => 1 << 16,
            "the memory it takes to hold" => 1 << 19,
            "the text it is rendered to" => (1 << 20) / 5,
            _ => default,
        };
        assert_eq!(*field(&mut small), want, "{what}");
    }
    assert_eq!(four.unpacked, base.unpacked * 4);
    assert_eq!(small.unpacked, base.unpacked);
}

/// The registry a proxy mirrors most, when a copy is at hand:
/// `JULIA_REGISTRY=/path/to/registry.tar.gz cargo test … -- --ignored`.
#[test]
#[ignore = "takes a real registry's tarball"]
fn a_real_registry_is_within_the_bounds() {
    let body = std::fs::read(std::env::var("JULIA_REGISTRY").unwrap()).unwrap();
    let before = peak();
    let (index, _) = upstream::parse_registry_pinned(&body, None, &Limits::default()).unwrap();
    let versions: usize = index.values().map(|p| p.entries().len()).sum();
    let took = (peak() - before) >> 10;
    println!("{} packages, {versions} versions: {took} MiB", index.len());
}

/// The same, grown to twice its packages: every file is there again under
/// another name and UUID.
#[test]
#[ignore = "takes a real registry's tarball"]
fn a_real_registry_grown_twice_is_within_the_bounds() {
    let body = std::fs::read(std::env::var("JULIA_REGISTRY").unwrap()).unwrap();
    let mut files: BTreeMap<String, String> = BTreeMap::new();
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(&body[..]));
    for e in ar.entries().unwrap() {
        let mut e = e.unwrap();
        let path = e.path().unwrap().to_string_lossy().into_owned();
        let mut text = String::new();
        e.read_to_string(&mut text).unwrap();
        files.insert(path.trim_start_matches("./").to_owned(), text);
    }
    let mut reg = files.remove("Registry.toml").unwrap();
    let again: String = reg
        .lines()
        .filter(|l| l.contains(" = { name = \""))
        .map(|l| {
            let l = l.replacen(", path = \"", ", path = \"Z/", 1);
            let (id, rest) = l.split_once(" = { name = \"").unwrap();
            // Another UUID, as its first digit is turned round.
            let first = u8::from_str_radix(&id[..1], 16).unwrap() ^ 8;
            format!("{first:x}{} = {{ name = \"Z{rest}\n", &id[1..])
        })
        .collect();
    reg.push_str(&again);
    let mut t = Tar::new();
    t.file("Registry.toml", &reg);
    for (path, text) in &files {
        t.file(path, text);
        t.file(&format!("Z/{path}"), text);
    }
    let body = t.done();
    drop(files);
    let before = peak();
    let (index, _) = upstream::parse_registry_pinned(&body, None, &Limits::default()).unwrap();
    let versions: usize = index.values().map(|p| p.entries().len()).sum();
    let took = (peak() - before) >> 10;
    println!("{} packages, {versions} versions: {took} MiB", index.len());
}

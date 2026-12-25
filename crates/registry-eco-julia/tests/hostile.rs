//! What a tarball can make the type do before it is refused: how deep it
//! recurses, and how much memory it takes. Each case runs in a process of
//! its own, whose stack is a thread's of 2 MiB (what the server's threads
//! have) and whose peak memory is the kernel's count, so no result depends
//! on how fast or busy the machine is.

#![cfg(target_os = "linux")]

use flate2::write::GzEncoder;
use registry_eco_julia::fixture::{self, Pkg};
use registry_eco_julia::{JuliaType, tree, upstream};
use registry_repo::types::*;
use std::collections::BTreeMap;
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
    uploaded.and(proxied).map_err(|e| e.code)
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
    upstream::parse_registry(bytes)
        .map(drop)
        .map_err(|e| e.code)
}

type Case = (&'static str, usize, fn() -> Result<(), String>);

/// Every case: its name, the most MiB it may take, and what takes it in.
/// All are refused, for what they are or (those read whole) for what they
/// lack.
const CASES: &[Case] = &[
    // Depth: a tree's nodes were hashed, compared and freed by recursion.
    ("a deep file", 64, || {
        take_in(package(b'L', "a/", 100_001, EntryType::Regular))
    }),
    ("a deep directory", 64, || {
        take_in(package(b'L', "a/", 100_000, EntryType::Directory))
    }),
    ("a deep file, fetched", 64, || {
        stream(&package(b'L', "a/", 100_001, EntryType::Regular))
    }),
    ("a deep registry tree", 64, || {
        let path = format!("{}a", "a/".repeat(50_000));
        tree::tree_of_files([(path.as_str(), tree::MODE_FILE, b"".as_slice())]).map(drop)
    }),
    ("deep values", 64, || {
        take_in(project(&format!("x = {}", "[".repeat(200_000))))
    }),
    // Memory: one long name, and many.
    ("a long name", 64, || {
        take_in(package(b'L', "a", 256 * MIB, EntryType::Regular))
    }),
    ("a long name, fetched", 64, || {
        stream(&package(b'L', "a", 256 * MIB, EntryType::Regular))
    }),
    ("a long link", 64, || {
        take_in(package(b'K', "a", 256 * MIB, EntryType::Symlink))
    }),
    ("a long pax header", 64, || {
        take_in(package(b'x', "a", 256 * MIB, EntryType::Regular))
    }),
    ("many long names", 128, || {
        let mut t = Tar::new();
        for i in 0..50_000 {
            let unit = format!("{i:0>200}/");
            t.long(b'L', &unit, 201 * 19 + 200, EntryType::Regular);
        }
        take_in(t.done())
    }),
    ("many directories", 96, || {
        let mut t = Tar::new();
        for i in 0..20_000 {
            let path = format!("{i}{}", "/a".repeat(100));
            t.long(b'L', &path, path.len(), EntryType::Directory);
        }
        take_in(t.done())
    }),
    // A project file of tables in tables.
    ("a project of deep keys", 64, || {
        take_in(project(&deep_keys(1_700)))
    }),
    // A registry whose few lines stand for many entries.
    ("every dependency in every version", 128, || {
        let files = vec![
            ("Versions.toml", versions(1_500)),
            ("Deps.toml", deps(1_500)),
        ];
        read_registry(&one_package(files))
    }),
    ("one path for every package", 128, || {
        let all: Vec<_> = (0..400).map(|i| (format!("P{i}"), "X".into())).collect();
        let files = vec![
            ("X/Versions.toml".to_owned(), versions(100)),
            ("X/Deps.toml".to_owned(), deps(100)),
        ];
        read_registry(&registry(&all, files))
    }),
    ("a registry file of deep keys", 64, || {
        read_registry(&one_package(vec![
            ("Versions.toml", versions(1)),
            ("Deps.toml", deep_keys(6_000)),
        ]))
    }),
    ("a Registry.toml of deep keys", 64, || {
        let mut t = Tar::new();
        let head = format!("name = \"General\"\nuuid = \"{U}\"\n");
        t.file("Registry.toml", &(head + &deep_keys(9_000)));
        read_registry(&t.done())
    }),
    // As large as is read at all, or nearly.
    ("a project of deep keys that is read", 64, || {
        take_in(project(&(deep_keys(226) + "[compat]\njulia = \"no\"\n")))
    }),
    ("a registry file of deep keys that is read", 128, || {
        let keys = deep_keys(450) + &"[a]\n".repeat(2);
        read_registry(&one_package(vec![
            ("Versions.toml", versions(1)),
            ("Deps.toml", keys),
        ]))
    }),
    ("a Registry.toml of deep keys that is read", 192, || {
        let mut t = Tar::new();
        t.file("Registry.toml", &deep_keys(1_400));
        read_registry(&t.done())
    }),
    ("a Registry.toml of values that is read", 192, || {
        let mut t = Tar::new();
        let values: String = (0..249_000).map(|i| format!("k{i}=1\n")).collect();
        t.file("Registry.toml", &values);
        read_registry(&t.done())
    }),
    ("a Registry.toml of lines", 64, || {
        let mut t = Tar::new();
        let lines = std::io::repeat(b'\n');
        t.member(EntryType::Regular, "Registry.toml", 8 * MIB, lines);
        read_registry(&t.done())
    }),
    ("a registry of much text", 192, || {
        let mut t = Tar::new();
        for i in 0..2_000 {
            let name = format!("X/{i}/Versions.toml");
            t.member(EntryType::Regular, &name, MIB / 2, std::io::repeat(b'#'));
        }
        read_registry(&t.done())
    }),
    ("a registry's long name", 64, || {
        read_registry(&package(b'L', "a", 256 * MIB, EntryType::Regular))
    }),
    ("versions of one package", 64, || {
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
    for (case, most, _) in CASES {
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
    let (_, most, run) = CASES.iter().find(|(n, ..)| *n == case).unwrap();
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
    assert!(got.is_err(), "{case} was taken");
}

/// What the bounds must leave alone: deep and wide, but as packages are.
#[test]
fn an_ordinary_tarball_is_within_the_bounds() {
    let path = |i: usize| format!("{}f{i}.jl", format!("d{}/", i % 50).repeat(25));
    let mut p = Pkg::new("A", U, "0.1.0");
    p.extra = (0..10_000).map(|i| fixture::file(&path(i), "x")).collect();
    take_in(p.tarball()).unwrap();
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

/// The registry a proxy mirrors most, when a copy is at hand:
/// `JULIA_REGISTRY=/path/to/registry.tar.gz cargo test … -- --ignored`.
#[test]
#[ignore = "takes a real registry's tarball"]
fn a_real_registry_is_within_the_bounds() {
    let body = std::fs::read(std::env::var("JULIA_REGISTRY").unwrap()).unwrap();
    let before = peak();
    let index = upstream::parse_registry(&body).unwrap();
    let versions: usize = index.values().map(Vec::len).sum();
    let took = (peak() - before) >> 10;
    println!("{} packages, {versions} versions: {took} MiB", index.len());
}

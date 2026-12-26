//! The memory a tarball can make the type take (E09 story 4): the peak of
//! a process of its own per case, as the kernel counts it, so the result
//! does not depend on how fast or busy the machine is.

#![cfg(target_os = "linux")]

use registry_eco_julia::JuliaType;
use registry_eco_julia::fixture::*;
use registry_repo::types::*;
use std::process::Command;

/// Set for the process that takes one case in.
const CASE: &str = "JULIA_MEMORY_CASE";

/// The most memory this process ever held, in KiB.
fn peak() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    let kib = line.and_then(|l| l.split_whitespace().next()).unwrap();
    kib.parse().unwrap()
}

const U: &str = "7876af07-990d-54b4-ab0e-23690620f79a";
const H: &str = "0123456789abcdef0123456789abcdef01234567";
const FULL: usize = 1 << 20;

/// What an upload, a fetch and the backfill do with a tarball.
fn take_in(bytes: Vec<u8>) -> FileLinks {
    let t = JuliaType::new();
    let mut up = UploadInput {
        package: "A".into(),
        version: "0.1.0".into(),
        filename: "A-0.1.0.tar.gz".into(),
        size: bytes.len() as u64,
        source: UploadSource::Client,
        upstream_meta: None,
    };
    let archive = ArchiveReader::from_bytes(bytes);
    let _ = t.validate(&up, &archive);
    up.source = UploadSource::Upstream;
    let v = t.validate(&up, &archive).unwrap();
    let facts = t.facts(&v, &archive).unwrap();
    // As the store writes them.
    let links = t.links(&facts);
    let rows: Vec<String> = links.links.iter().map(|l| l.meta.to_string()).collect();
    drop((facts.to_string(), rows));
    links
}

fn cases() -> Vec<(&'static str, Vec<Member>)> {
    let fill = |unit: &str, n: usize| unit.repeat(n / unit.len());
    let entry = format!("{{git-tree-sha1=\"{H}\"}},");
    let hashes = |n: usize| -> String {
        (0..n)
            .map(|i| format!("{{git-tree-sha1=\"{i:040x}\"}},"))
            .collect()
    };
    let long = "n".repeat(FULL / 2);
    let deep = |i: usize| format!("k{i}{}=1\n", ".a".repeat(70));
    let one = |t: String| vec![file("Artifacts.toml", &t)];
    let platforms = |n: usize| {
        let p = "p".repeat(20_000);
        let e = format!("{{git-tree-sha1=\"{H}\",os=\"{p}\",arch=\"{p}\",libc=\"{p}\"}},");
        format!("a=[{}]", e.repeat(n))
    };
    let nested = |i: usize| {
        let dir = "d".repeat(200);
        file(
            &format!("{dir}{i}/Artifacts.toml"),
            &format!("a=[{}]", fill(&entry, FULL / 64 - 8)),
        )
    };
    vec![
        // The review's: half a megabyte of name, thousands of entries.
        (
            "a long name",
            one(format!("{long}=[{}]", fill(&entry, FULL / 2 - 8))),
        ),
        ("entries", one(format!("a=[{}]", fill(&entry, FULL - 8)))),
        ("hashes", one(format!("a=[{}]", hashes(4_000)))),
        ("long platforms", one(platforms(17))),
        ("tables", one(format!("a=[{}]", fill("{a=1},", FULL - 8)))),
        (
            "empty tables",
            one(format!("a=[{}]", fill("{},", FULL - 8))),
        ),
        ("values", one(format!("a=[{}]", fill("1,", FULL - 8)))),
        ("array tables", one(fill("[[a]]\n", FULL))),
        ("deep keys", one((0..6_000).map(deep).collect())),
        (
            "keys",
            one((0..80_000).map(|i| format!("k{i}=1\n")).collect()),
        ),
        // As many as are read at all.
        (
            "tables read",
            one(format!("a=[{}]", "{a=1},".repeat(21_000))),
        ),
        (
            "empty tables read",
            one(format!("a=[{}]", "{},".repeat(32_000))),
        ),
        ("values read", one(format!("a=[{}]", "1,".repeat(65_000)))),
        ("array tables read", one("[[a]]\n".repeat(32_000))),
        ("deep keys read", one((0..900).map(deep).collect())),
        (
            "keys read",
            one((0..65_000).map(|i| format!("k{i}=1\n")).collect()),
        ),
        ("lines", one(fill("\n", FULL))),
        ("comments", one(fill("#\n", FULL))),
        ("many files", (0..64).map(nested).collect()),
    ]
}

/// However a package's artifact files are filled, taking it in takes less
/// than 100 MiB, and its record less than 4 MiB; what did not fit is said
/// to be unknown.
#[test]
fn artifact_files_cannot_take_much_memory() {
    let run = |case: &str| {
        // Within 2 GiB, whatever happens: a case that breaks the bound ends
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
        assert!(
            out.status.success(),
            "{case}: {text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        text.lines()
            .find(|l| l.contains(" KiB "))
            .unwrap()
            .to_owned()
    };
    for (case, _) in cases() {
        eprintln!("{}", run(case));
    }
}

/// Run by the test above, in a process of its own.
#[test]
fn one_case() {
    let Ok(case) = std::env::var(CASE) else {
        return;
    };
    let mut p = Pkg::new("A", U, "0.1.0");
    p.extra = cases().into_iter().find(|(n, _)| *n == case).unwrap().1;
    let bytes = p.tarball();
    drop(p);
    let before = peak();
    let links = take_in(bytes);
    let most = peak() - before;
    let of = |l: &FileLink| l.target.len() + l.meta.to_string().len();
    let kept: usize = links.links.iter().map(of).sum();
    println!(
        "\n{case}: {most} KiB more than {before}, {} links in {} KiB, {:?}",
        links.links.len(),
        kept >> 10,
        links.gap.map(|g| g.reason)
    );
    assert!(most < 100 << 10, "{case}: {most} KiB");
    assert!(kept < 4 << 20, "{case}: {kept}");
}

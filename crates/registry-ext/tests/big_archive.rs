//! Story 4.2 crit 2, memory: a 1 GiB archive is validated by ranged reads
//! with no whole-archive buffer. The bound this story sets: validating it
//! raises the process's peak resident memory by less than 64 MiB. Its own
//! test binary, so no other test's allocations count.

use openseat_starlark_host::{Failure, LimitKind};
use registry_ext::{ExtLimits, StarlarkType};
use registry_repo::types::*;
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

/// The bound on peak memory growth while validating.
const BOUND: u64 = 64 << 20;

/// An archive on disk, read by ranges as the blob store serves them.
struct OnDisk(std::fs::File, u64);

impl RangeSource for OnDisk {
    fn size(&self) -> u64 {
        self.1
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read_at(buf, offset)
    }
}

/// Peak resident set of this process (`VmHWM`), in bytes.
fn peak_rss() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    let kib: u64 = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    kib * 1024
}

const SCRIPT: &str = r#"
repo_type(
    name = "big",
    api = 1,
    media_types = ["application/x-big"],
    purl_type = "generic",
    routes = [{"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"}],
)

def _manifest():
    r = archive.entries(until = "MANIFEST.toml")
    if r["end"] != "until":
        fail("big.no_manifest", r["end"])
    return parse.toml(archive.read("MANIFEST.toml"))

def validate(u):
    m = _manifest()
    if m["name"] != u["package"]:
        fail("big.mismatch", m["name"])
    return artifact(package = u["package"], version = u["version"], filename = u["filename"],
                    media_type = "application/x-big", purl = "pkg:generic/%s@%s" % (u["package"], u["version"]))

def facts(a):
    return {"purl": a["purl"], "name": _manifest()["name"]}

def render_package(ctx, package, files):
    return []

def render_root(ctx, names):
    return []
"#;

#[test]
fn a_one_gib_archive_validates_within_the_memory_bound() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.tar.gz");
    // MANIFEST.toml first, then 1 GiB of data, stored (gzip level 0) so
    // the archive itself is over 1 GiB; written in 1 MiB pieces.
    {
        let file = std::fs::File::create(&path).unwrap();
        let mut gz = flate2::write::GzEncoder::new(
            std::io::BufWriter::new(file),
            flate2::Compression::none(),
        );
        let manifest = b"name = \"big\"\nversion = \"1.0\"\n";
        let mut h = tar::Header::new_gnu();
        h.set_path("MANIFEST.toml").unwrap();
        h.set_size(manifest.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        gz.write_all(h.as_bytes()).unwrap();
        gz.write_all(manifest).unwrap();
        gz.write_all(&vec![0u8; 512 - manifest.len()]).unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_path("data.bin").unwrap();
        h.set_size(1 << 30);
        h.set_mode(0o644);
        h.set_cksum();
        gz.write_all(h.as_bytes()).unwrap();
        let mut piece = vec![0u8; 1 << 20];
        for i in 0..1024u32 {
            piece[..4].copy_from_slice(&i.to_le_bytes());
            gz.write_all(&piece).unwrap();
        }
        gz.write_all(&[0u8; 1024]).unwrap();
        gz.finish().unwrap().flush().unwrap();
    }
    let file = std::fs::File::open(&path).unwrap();
    let size = file.metadata().unwrap().len();
    assert!(size > 1 << 30, "the archive is over 1 GiB: {size}");
    let archive = ArchiveReader::new(Arc::new(OnDisk(file, size)));

    let t = StarlarkType::load("big.star", SCRIPT, ExtLimits::default()).unwrap();
    let up = UploadInput {
        package: "big".into(),
        version: "1.0".into(),
        filename: "big-1.0.tar.gz".into(),
        size,
        source: Default::default(),
        upstream_meta: None,
    };
    let before = peak_rss();
    let v = t.validate(&up, &archive).unwrap();
    let facts = t.facts(&v, &archive).unwrap();
    let grew = peak_rss().saturating_sub(before);
    assert_eq!(facts["name"], "big");
    assert!(
        grew < BOUND,
        "validating a {size}-byte archive raised peak memory by {grew} bytes"
    );

    // Scripts that walk into the 1 GiB member and stream through it,
    // never holding it: a listing that walks `n` bytes, then a second walk
    // over the same bytes (charged once). At the bound (`MAX_UNPACKED`)
    // the second walk is `archive.sha256`, cut by the bound. The read
    // limit and wall clock are raised to their caps.
    let mut limits = ExtLimits::default();
    limits.validate.read = ExtLimits::caps().validate.read;
    limits.validate.wall = ExtLimits::caps().validate.wall;
    let cap = limits.validate.wall;
    let walk = |n: u64| {
        let second = if n == registry_ext::MAX_UNPACKED {
            "    if archive.sha256(\"data.bin\") != None:\n        fail(\"big.hash\", \"past the bound\")\n".to_owned()
        } else {
            format!(
                "    if archive.entries(inflate = {n}) != r:\n        fail(\"big.rewalk\", \"differs\")\n"
            )
        };
        let walker = SCRIPT.replace(
            "def validate(u):\n    m = _manifest()",
            &format!(
                "def validate(u):\n    r = archive.entries(inflate = {n})\n    if r[\"end\"] != \"error\" or len(r[\"entries\"]) != 2:\n        fail(\"big.walk\", r[\"end\"])\n{second}    m = _manifest()"
            ),
        );
        assert_ne!(walker, SCRIPT);
        let t = StarlarkType::load("walk.star", &walker, limits.clone()).unwrap();
        let before = peak_rss();
        let started = std::time::Instant::now();
        let out = t.call(
            "validate",
            vec![serde_json::json!({
                "package": "big", "version": "1.0", "filename": "big-1.0.tar.gz", "size": size,
            })],
            Some(&archive),
        );
        let took = started.elapsed();
        // Whatever the outcome, streaming held no member.
        let grew = peak_rss().saturating_sub(before);
        assert!(
            grew < BOUND,
            "walking {n} bytes of the 1 GiB member raised peak memory by {grew} bytes ({:?})",
            out.result
        );
        (out, took)
    };

    // How fast this machine inflates, from one walk of `PROBE` bytes; the
    // walk is then sized to need about a quarter of the cap (two walks of
    // `n`, or a listing and a hash at the bound), so a slow or busy runner
    // walks less but still well past the memory bound.
    const PROBE: u64 = 32 << 20;
    let (_, probe) = walk(PROBE);
    let rate = PROBE as f64 / probe.as_secs_f64().max(1e-3);
    let mut n =
        ((rate * cap.as_secs_f64() / 8.0) as u64 >> 20 << 20).min(registry_ext::MAX_UNPACKED);
    eprintln!("inflating {rate:.0} bytes/s: walking {n} bytes");
    // A spike of load after the probe: walk half as far and try again.
    let mut tries = 0;
    let out = loop {
        assert!(
            n > BOUND,
            "this machine inflates {rate:.0} bytes/s: too slow to walk past the memory bound within {cap:?}"
        );
        let (out, took) = walk(n);
        match &out.result {
            Err(Failure::Limit {
                kind: LimitKind::WallClock,
                ..
            }) if tries < 2 => {
                eprintln!("walking {n} bytes ran out of time ({took:?}); walking half as far");
                tries += 1;
                n /= 2;
            }
            _ => break out,
        }
    };
    assert!(out.result.is_ok(), "walking {n} bytes: {:?}", out.result);
    // Both walks went through the large member to `n`; the second went
    // over bytes the first had inflated, so they are charged once.
    assert_eq!(out.usage.read, n, "charged once per byte: {:?}", out.usage);
}

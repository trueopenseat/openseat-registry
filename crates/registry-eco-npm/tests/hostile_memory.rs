//! Small files from outside do not take much memory: a tarball with a long
//! name, one of many manifests, and a packument of many objects.

use cap::Cap;
use flate2::write::GzEncoder;
use registry_repo::types::ArchiveReader;
use std::alloc::System;
use std::io::Read as _;

#[global_allocator]
static ALLOC: Cap<System> = Cap::new(System, usize::MAX);

/// A gzipped tarball whose one member has a name of `len` bytes, in a
/// member before it that the tar reader takes into memory whole.
fn long_name(len: u64) -> Vec<u8> {
    let gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut b = tar::Builder::new(gz);
    let mut member = |kind, name: &[u8], size: u64| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(0o644);
        h.set_size(size);
        h.as_old_mut().name[..name.len()].copy_from_slice(name);
        h.set_cksum();
        b.append(&h, std::io::repeat(b'a').take(size)).unwrap();
    };
    member(tar::EntryType::GNULongName, b"././@LongLink", len);
    member(tar::EntryType::Regular, b"a", 0);
    b.into_inner().unwrap().finish().unwrap()
}

/// What `f` took at most above what there was, in MiB.
fn took(f: impl FnOnce()) -> usize {
    let before = ALLOC.allocated();
    f();
    (ALLOC.max_allocated() - before) >> 20
}

#[test]
fn a_small_file_does_not_take_much_memory() {
    use registry_eco_npm::{codec::NpmCodec, tarball};
    use registry_repo::types::UpstreamCodec as _;
    let tar = ArchiveReader::from_bytes(long_name(200 << 20));
    let most = took(|| {
        assert_eq!(tarball::read(&tar).unwrap_err().code, "npm.not_a_tarball");
    });
    assert!(most < 8, "a long name: {most} MiB");
    // A thousand top directories, each with a manifest of 250 KB.
    let gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut b = tar::Builder::new(gz);
    let text = " ".repeat(250_000);
    for i in 0..1_000 {
        let mut h = tar::Header::new_gnu();
        h.set_mode(0o644);
        h.set_size(text.len() as u64);
        let path = format!("t{i}/package.json");
        b.append_data(&mut h, path, text.as_bytes()).unwrap();
    }
    let tar = ArchiveReader::from_bytes(b.into_inner().unwrap().finish().unwrap());
    let most = took(|| {
        let e = tarball::read(&tar).unwrap_err();
        assert_eq!(e.code, "npm.ambiguous_manifest");
    });
    assert!(most < 8, "many manifests: {most} MiB");
    for (what, body) in [
        (
            "time",
            r#"{"name":"a","versions":{},"time":{"x":[OBJECTS0]}}"#,
        ),
        (
            "tags",
            r#"{"name":"a","versions":{},"dist-tags":{"x":[OBJECTS0]}}"#,
        ),
        (
            "a version",
            r#"{"name":"a","versions":{"1.0.0":{"x":[OBJECTS0]}}}"#,
        ),
    ] {
        let body = body.replace("OBJECTS", &"{\"a\":0},".repeat(500_000));
        let most = took(|| {
            let e = NpmCodec.parse_package("a", body.as_bytes()).unwrap_err();
            assert_eq!(e.code, "npm.bad_packument");
        });
        assert!(most < 8, "{what}: {most} MiB");
    }
    // Many long top directories, each with a file that is looked for.
    let gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut b = tar::Builder::new(gz);
    let dir = "d".repeat(2_900);
    for i in 0..30_000 {
        let mut h = tar::Header::new_gnu();
        h.set_mode(0o644);
        h.set_size(0);
        b.append_data(&mut h, format!("{i}{dir}/binding.gyp"), &b""[..])
            .unwrap();
    }
    let tar = ArchiveReader::from_bytes(b.into_inner().unwrap().finish().unwrap());
    let most = took(|| {
        assert_eq!(
            tarball::read(&tar).unwrap_err().code,
            "npm.missing_manifest"
        );
    });
    assert!(most < 32, "many directories: {most} MiB");
    // A publish document: what is little in each member is much in all.
    let objects = "{\"a\":0},".repeat(70_000);
    let members: String = (0..16).map(|i| format!("\"k{i}\":[{objects}0],")).collect();
    let keys: String = (0..1_500_000).map(|i| format!("\"{i}\":0,")).collect();
    for (what, body) in [
        ("members", format!("{{{members}\"name\":\"a\"}}")),
        (
            "attachments",
            format!("{{\"name\":\"a\",\"_attachments\":{{{keys}\"x\":0}}}}"),
        ),
    ] {
        let most = took(|| {
            let e = registry_eco_npm::publish::package_write("a", body.as_bytes(), &[]);
            let e = e.unwrap_err();
            assert!(e.message.contains("max_parsed_doc"), "{what}: {e:?}");
        });
        assert!(most < 80, "{what}: {most} MiB");
    }
}

//! Small files from outside do not take much memory: an sdist with a long
//! name, and a simple index page of many objects.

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
    use registry_eco_pypi::codec::PypiCodec;
    use registry_eco_pypi::dist::{Kind, read_metadata};
    use registry_repo::types::UpstreamCodec as _;
    let tar = ArchiveReader::from_bytes(long_name(200 << 20));
    let most = took(|| assert!(read_metadata(Kind::Sdist, &tar).is_err()));
    assert!(most < 8, "a long name: {most} MiB");
    let file = r#"{"filename":"","url":"","hashes":{"a":""},"yanked":{"a":0}},"#;
    let body = format!(
        "{{\"files\":[{}{{\"filename\":\"\",\"url\":\"\",\"hashes\":{{}}}}]}}",
        file.repeat(100_000)
    );
    let most = took(|| {
        let e = PypiCodec.parse_package("a", body.as_bytes()).unwrap_err();
        assert_eq!(e.code, "pypi.bad_upstream");
    });
    assert!(most < 16, "a page of objects: {most} MiB");
    let body = format!("<html>{}", "<a>x</a>".repeat(1_500_000));
    let most = took(|| {
        let e = PypiCodec.parse_package("a", body.as_bytes()).unwrap_err();
        assert!(e.message.contains("max_parsed_doc"), "{e:?}");
    });
    assert!(most < 16, "a page of links: {most} MiB");
}

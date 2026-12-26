//! Small files from outside do not take much memory: a source package with
//! a long name, and an index of very many short stanzas.

use cap::Cap;
use flate2::write::GzEncoder;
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
    use registry_eco_r::{CranCodec, CranType};
    use registry_repo::types::*;
    use std::io::Write as _;
    let bytes = long_name(200 << 20);
    let up = UploadInput {
        package: "a".into(),
        version: "1.0".into(),
        filename: "a_1.0.tar.gz".into(),
        size: bytes.len() as u64,
        source: UploadSource::Client,
        upstream_meta: None,
    };
    let (t, tar) = (CranType::new(), ArchiveReader::from_bytes(bytes));
    let most = took(|| {
        assert_eq!(
            t.validate(&up, &tar).unwrap_err().code,
            "cran.not_an_archive"
        );
    });
    assert!(most < 8, "a long name: {most} MiB");
    let text: String = (0..500_000)
        .map(|i| format!("Package: a{i}\nVersion: 1.0\n\n"))
        .collect();
    let mut z = GzEncoder::new(Vec::new(), flate2::Compression::fast());
    z.write_all(text.as_bytes()).unwrap();
    drop(text);
    let index = z.finish().unwrap();
    let most = took(|| {
        let e = CranCodec.parse_index(&index).unwrap_err();
        assert!(e.message.contains("paragraphs"), "{e:?}");
    });
    assert!(most < 64, "short stanzas: {most} MiB");
    let links: String = (0..700_000)
        .map(|i| format!("href=\"a_{i}.tar.gz\""))
        .collect();
    let page = format!("<html>{links}");
    drop(links);
    let most = took(|| {
        let e = CranCodec.parse_package("a", page.as_bytes()).unwrap_err();
        assert!(e.message.contains("max_parsed_doc"), "{e:?}");
    });
    assert!(most < 32, "a listing of links: {most} MiB");
}

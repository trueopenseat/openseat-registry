//! Code review 8.1: an upstream packument is read one version at a time,
//! never held whole as one JSON tree, so a busy package's tens of MiB do
//! not cost several times that in memory per sync.

use cap::Cap;
use registry_eco_npm::codec::NpmCodec;
use registry_repo::types::UpstreamCodec as _;
use std::alloc::System;

#[global_allocator]
static ALLOC: Cap<System> = Cap::new(System, usize::MAX);

#[test]
fn a_packument_is_read_a_version_at_a_time() {
    // 64 versions, each with a 512 KiB README the registry drops: 32 MiB,
    // written straight into one buffer of its final size.
    let readme = "x".repeat(512 << 10);
    let version = |i: usize| {
        format!(
            r#""1.0.{i}":{{"name":"big","version":"1.0.{i}","readme":"{readme}","dist":{{"tarball":"https://registry.npmjs.org/big/-/big-1.0.{i}.tgz","shasum":"{}"}}}}"#,
            "a".repeat(40)
        )
    };
    let head = r#"{"name":"big","dist-tags":{},"versions":{"#;
    let len = head.len() + (0..64).map(|i| version(i).len() + 1).sum::<usize>() + 1;
    let mut body = String::with_capacity(len);
    body.push_str(head);
    for i in 0..64 {
        if i > 0 {
            body.push(',');
        }
        body.push_str(&version(i));
    }
    body.push_str("}}");
    drop(readme);
    let before = ALLOC.max_allocated();
    let entries = NpmCodec.parse_package("big", body.as_bytes()).unwrap();
    let extra = ALLOC.max_allocated().saturating_sub(before);
    assert_eq!(entries.len(), 64);
    assert!(
        extra < body.len() / 4,
        "reading a {} byte packument took the peak {extra} bytes higher",
        body.len()
    );
}

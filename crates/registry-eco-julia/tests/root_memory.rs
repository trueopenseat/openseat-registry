//! What the root of a registry takes in memory. By itself in its process,
//! whose peak it reads.
#![cfg(target_os = "linux")]

use registry_eco_julia::render;
use registry_repo::types::{PartTexts, RenderCtx};

/// The most memory this process has had, in MiB.
fn peak() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    let kib: String = line.chars().filter(char::is_ascii_digit).collect();
    kib.parse::<u64>().unwrap() >> 10
}

/// A registry's text can be far larger than the registry it came from,
/// which its proxy holds: the root is written package by package.
#[test]
fn a_root_is_not_held_as_text() {
    let mut parts = PartTexts::new(&std::env::temp_dir());
    for n in 0..64 {
        let text = format!("\"0.{n}\" = \"1\"\n").repeat((1 << 20) / 13);
        let part = serde_json::json!({
            "name": format!("P{n}"),
            "uuid": format!("7876af07-990d-54b4-ab0e-{n:012}"),
            "first": n,
            "files": { "Compat.toml": text },
        });
        parts
            .add(format!("P{n}"), part.to_string().as_bytes())
            .unwrap();
    }
    let ctx = RenderCtx {
        base_path: "/default/own".into(),
        public_url: "http://registry.test".into(),
        repo_id: "r".into(),
        params: Default::default(),
        upstream_index: None,
    };
    let before = peak();
    let docs = render::derive(&ctx, &parts).unwrap();
    assert_eq!(docs.len(), 2);
    let took = peak() - before;
    assert!(took < 16, "{took} MiB for 64 MiB of text");
}

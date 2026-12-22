//! Story 10.1 crit 6 (E10 R9): the bundled `agent-plugin` type in its
//! `claude-code` format passes the golden-file kit at the release host's
//! api and at N and N−1 on the test-only pair host, covering `validate`,
//! `render_package`, `render_root` and `facts`; and hostile archives
//! (zip bombs, traversal, links, repeated and oversized manifests) end in
//! a type code or `ext.limit_exceeded`, never a panic.
//! `UPDATE_GOLDEN=1` rewrites the golden files from the release host.

use registry_eco_agent::{AGENT_PLUGIN, kit_dir};
use registry_ext::{Apis, ExtLimits, Pool, StarlarkType, kit};
use registry_repo::types::{ArchiveReader, RepoType, UploadInput, UploadSource};
use serde_json::Value;

fn functions(cases: &Value) -> Vec<String> {
    let mut f: Vec<String> = cases
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["function"].as_str().unwrap().to_owned())
        .collect();
    f.sort();
    f.dedup();
    f
}

#[test]
fn the_claude_code_format_passes_the_kit_at_n_and_n_minus_1() {
    let k = kit::load_dir(&kit_dir(), None).unwrap();
    assert_eq!(
        std::fs::read_to_string(&k.script).unwrap(),
        AGENT_PLUGIN.text,
        "the bundled text is the kit project's script"
    );
    for f in ["facts", "render_package", "render_root", "validate"] {
        assert!(functions(&k.cases).contains(&f.to_owned()), "{f}");
    }
    let host = kit::load_subject(&k.script, &k.cases, Apis::HOST).unwrap();
    let out = kit::outputs(&host, &k.cases);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        kit::write_golden(&k.golden, &out).unwrap();
    }
    let r = kit::check(&k.golden, &out);
    assert!(r.ok(), "release host: {:#?}", r.failures);
    assert_eq!(r.passed.len(), k.cases.as_array().unwrap().len());
    // N−1 (api 1 on the pair host) and N (the same script at api 2).
    let tmp = tempfile_dir();
    let v2 = AGENT_PLUGIN.text.replace("api = 1,", "api = 2,");
    assert_ne!(v2, AGENT_PLUGIN.text);
    let v2_path = tmp.join("agent-plugin.star");
    std::fs::write(&v2_path, v2).unwrap();
    for (api, script) in [(1, k.script.clone()), (2, v2_path)] {
        let s = kit::load_subject(&script, &k.cases, Apis::TEST_PAIR).unwrap();
        let r = kit::check(&k.golden, &kit::outputs(&s, &k.cases));
        assert!(r.ok(), "pair host at api {api}: {:#?}", r.failures);
    }
}

fn tempfile_dir() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "registry-eco-agent-kit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn bundled() -> StarlarkType {
    StarlarkType::try_load_at(
        &Pool::shared(),
        AGENT_PLUGIN.file_name,
        AGENT_PLUGIN.text,
        ExtLimits::default(),
        Apis::HOST,
    )
    .unwrap()
}

fn upload(size: u64) -> UploadInput {
    UploadInput {
        package: "data-tools".into(),
        version: "1.0.0".into(),
        filename: "data-tools-1.0.0.zip".into(),
        size,
        source: UploadSource::Client,
    }
}

const MANIFEST: &[u8] = br#"{"name":"data-tools","version":"1.0.0"}"#;

/// A zip of `(path, bytes, unix mode)` members, stored or deflated.
fn zip(entries: &[(&str, &[u8], u32)], deflate: bool) -> Vec<u8> {
    use std::io::Write;
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (path, data, mode) in entries {
        let body = if deflate {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        } else {
            data.to_vec()
        };
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let offset = out.len() as u32;
        let name = path.as_bytes();
        let common = |b: &mut Vec<u8>| {
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&(if deflate { 8u16 } else { 0 }).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0x21u16.to_le_bytes());
            b.extend_from_slice(&crc.sum().to_le_bytes());
            b.extend_from_slice(&(body.len() as u32).to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
        };
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        common(&mut out);
        out.extend_from_slice(name);
        out.extend_from_slice(&body);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes());
        common(&mut central);
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&(mode << 16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let cd = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

const FILE: u32 = 0o100_644;

/// The type code `validate` (then `facts`) answers for `bytes`, or `ok`.
fn judge(t: &StarlarkType, bytes: Vec<u8>) -> String {
    let a = ArchiveReader::from_bytes(bytes);
    let size = a.size();
    match t.validate(&upload(size), &a).and_then(|v| t.facts(&v, &a)) {
        Ok(_) => "ok".to_owned(),
        Err(e) => {
            assert!(e.fault.is_none() || e.code == "ext.limit_exceeded", "{e:?}");
            e.code
        }
    }
}

/// The story's high-risk check: hostile archives fail with a type code or
/// `ext.limit_exceeded`, never a panic, a script error or a bad result.
#[test]
fn hostile_archives_fail_with_a_type_code_never_a_panic() {
    let t = bundled();
    let ok = zip(&[(".claude-plugin/plugin.json", MANIFEST, FILE)], true);
    assert_eq!(judge(&t, ok), "ok");
    // A zip bomb: a member that inflates past the host's 256 MiB bound.
    let bomb_body = vec![0u8; 300 << 20];
    let bomb = zip(
        &[
            (".claude-plugin/plugin.json", MANIFEST, FILE),
            ("bomb.bin", &bomb_body, FILE),
        ],
        true,
    );
    drop(bomb_body);
    assert!(bomb.len() < 2 << 20, "the bomb is small: {}", bomb.len());
    assert_eq!(judge(&t, bomb), "agent-plugin.too_large");
    // A smaller one, past Claude Code's ratio of 50.
    let zeros = vec![0u8; 16 << 20];
    let ratio = zip(
        &[
            (".claude-plugin/plugin.json", MANIFEST, FILE),
            ("zeros.bin", &zeros, FILE),
        ],
        true,
    );
    assert_eq!(judge(&t, ratio), "agent-plugin.zip_bomb");
    // A manifest that is a bomb by itself.
    let mut big = b"{\"name\":\"data-tools\",\"version\":\"1.0.0\",\"x\":\"".to_vec();
    big.resize(64 << 20, b'a');
    big.extend_from_slice(b"\"}");
    let code = judge(
        &t,
        zip(&[(".claude-plugin/plugin.json", &big, FILE)], false),
    );
    assert_eq!(code, "agent-plugin.bad_manifest");
    // Traversal, absolute, backslash and drive paths.
    for bad in ["../x", "a/../../x", "/etc/passwd", "a\\..\\x", "C:/x"] {
        let z = zip(
            &[
                (".claude-plugin/plugin.json", MANIFEST, FILE),
                (bad, b"x", FILE),
            ],
            false,
        );
        assert_eq!(judge(&t, z), "agent-plugin.unsafe_path", "{bad}");
    }
    // A symbolic link, and a device-like special file.
    for mode in [0o120_777u32, 0o060_644] {
        let z = zip(
            &[
                (".claude-plugin/plugin.json", MANIFEST, FILE),
                ("link", b"/etc/passwd", mode),
            ],
            false,
        );
        assert_eq!(judge(&t, z), "agent-plugin.unsafe_path", "{mode:o}");
    }
    // Duplicate manifests, also once normalised.
    for (a, b) in [
        (".claude-plugin/plugin.json", ".claude-plugin/plugin.json"),
        (".claude-plugin/plugin.json", "./.claude-plugin/plugin.json"),
        (".claude-plugin/plugin.json", ".claude-plugin//plugin.json"),
    ] {
        let z = zip(
            &[(a, MANIFEST, FILE), (b, br#"{"name":"evil"}"#, FILE)],
            false,
        );
        assert_eq!(judge(&t, z), "agent-plugin.unreadable", "{b}");
    }
    // Garbage and truncations of a valid zip.
    let good = zip(
        &[
            (".claude-plugin/plugin.json", MANIFEST, FILE),
            ("commands/x.md", b"x", FILE),
        ],
        true,
    );
    for cut in [0, 4, 22, good.len() / 2, good.len() - 1] {
        let code = judge(&t, good[..cut].to_vec());
        assert_ne!(code, "ok", "cut at {cut}");
    }
    let mut flipped = good.clone();
    for i in (0..flipped.len()).step_by(7) {
        flipped[i] ^= 0x5a;
        let _ = judge(&t, flipped.clone());
        flipped[i] ^= 0x5a;
    }
    // Hooks and MCP files that are themselves huge or hostile are left
    // out of the facts, not fatal.
    let hooks = vec![b'['; 1 << 20];
    let z = zip(
        &[
            (".claude-plugin/plugin.json", br#"{"name":"data-tools","version":"1.0.0","hooks":"../../etc/hooks.json","mcpServers":["./a.json","./a.json"]}"#, FILE),
            ("hooks/hooks.json", &hooks, FILE),
            ("a.json", br#"{"mcpServers":{"x":{}}}"#, FILE),
        ],
        false,
    );
    assert_eq!(judge(&t, z), "ok");
}

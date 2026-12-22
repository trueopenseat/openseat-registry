//! Story 10.1 crit 6 (E10 R9): the bundled `agent-plugin` type in its
//! `claude-code` format passes the golden-file kit at the release host's
//! api and at N and N−1 on the test-only pair host, covering `validate`,
//! `render_package`, `render_root` and `facts`; and hostile archives
//! (zip bombs, traversal, links, repeated and oversized manifests) end in
//! a type code or `ext.limit_exceeded`, never a panic.
//! `UPDATE_GOLDEN=1` rewrites the golden files from the release host.

use registry_eco_agent::{AGENT_PLUGIN, AGENT_SKILLS, Bundled, MCP, kit_dir, type_dir};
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
    passes_the_kit(AGENT_PLUGIN);
}

/// Story 10.2 crit 5 (R9): the bundled `agent-skills` type passes the kit
/// at N and N−1 (its SKILL.md cases included).
#[test]
fn the_agent_skills_type_passes_the_kit_at_n_and_n_minus_1() {
    passes_the_kit(AGENT_SKILLS);
}

/// Story 10.2 crit 5 (R9): the bundled `mcp` type passes the kit at N and
/// N−1 (its server.json cases included).
#[test]
fn the_mcp_type_passes_the_kit_at_n_and_n_minus_1() {
    passes_the_kit(MCP);
}

/// The bundled type `b` matches its golden files on the release host, and
/// on the pair host at api 1 (N−1) and as the same script at api 2 (N).
fn passes_the_kit(b: Bundled) {
    let k = kit::load_dir(&type_dir(b.name), None).unwrap();
    assert_eq!(
        std::fs::read_to_string(&k.script).unwrap(),
        b.text,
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
    assert!(r.ok(), "{} release host: {:#?}", b.name, r.failures);
    assert_eq!(r.passed.len(), k.cases.as_array().unwrap().len());
    // N−1 (api 1 on the pair host) and N (the same script at api 2).
    let tmp = tempfile_dir();
    let v2 = b.text.replace("api = 1,", "api = 2,");
    assert_ne!(v2, b.text);
    let v2_path = tmp.join(b.file_name);
    std::fs::write(&v2_path, v2).unwrap();
    for (api, script) in [(1, k.script.clone()), (2, v2_path)] {
        let s = kit::load_subject(&script, &k.cases, Apis::TEST_PAIR).unwrap();
        let r = kit::check(&k.golden, &kit::outputs(&s, &k.cases));
        assert!(
            r.ok(),
            "{} pair host at api {api}: {:#?}",
            b.name,
            r.failures
        );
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

/// One member of [`zip_of`]: what the central directory declares may
/// differ from the bytes (code review 10.1 cases).
#[derive(Clone)]
struct Member<'a> {
    path: &'a str,
    data: &'a [u8],
    mode: u32,
    deflate: bool,
    /// "Made by" host system (3: Unix, 0: MS-DOS).
    made_by: u16,
    /// General-purpose flags (bit 0: encrypted).
    flags: u16,
    /// The compression method written (None: stored or deflate).
    method: Option<u16>,
    /// The uncompressed size declared (None: the real one).
    declared: Option<u32>,
    /// Listed by the central directory (false: a hidden local header).
    listed: bool,
}

fn member<'a>(path: &'a str, data: &'a [u8], mode: u32, deflate: bool) -> Member<'a> {
    Member {
        path,
        data,
        mode,
        deflate,
        made_by: 3,
        flags: 0,
        method: None,
        declared: None,
        listed: true,
    }
}

/// A zip of `(path, bytes, unix mode)` members, stored or deflated.
fn zip(entries: &[(&str, &[u8], u32)], deflate: bool) -> Vec<u8> {
    let ms: Vec<Member<'_>> = entries
        .iter()
        .map(|(p, d, m)| member(p, d, *m, deflate))
        .collect();
    zip_of(&ms)
}

/// A zip of `members`, each written as declared.
fn zip_of(members: &[Member<'_>]) -> Vec<u8> {
    use std::io::Write;
    let mut out = Vec::new();
    let mut central = Vec::new();
    let mut listed = 0u16;
    for m in members {
        let body = if m.deflate {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
            e.write_all(m.data).unwrap();
            e.finish().unwrap()
        } else {
            m.data.to_vec()
        };
        let mut crc = flate2::Crc::new();
        crc.update(m.data);
        let offset = out.len() as u32;
        let name = m.path.as_bytes();
        let method = m.method.unwrap_or(if m.deflate { 8 } else { 0 });
        let size = m.declared.unwrap_or(m.data.len() as u32);
        let common = |b: &mut Vec<u8>| {
            b.extend_from_slice(&20u16.to_le_bytes());
            b.extend_from_slice(&m.flags.to_le_bytes());
            b.extend_from_slice(&method.to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
            b.extend_from_slice(&0x21u16.to_le_bytes());
            b.extend_from_slice(&crc.sum().to_le_bytes());
            b.extend_from_slice(&(body.len() as u32).to_le_bytes());
            b.extend_from_slice(&size.to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes());
        };
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        common(&mut out);
        out.extend_from_slice(name);
        out.extend_from_slice(&body);
        if !m.listed {
            continue;
        }
        listed += 1;
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&((m.made_by << 8) | 20).to_le_bytes());
        common(&mut central);
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&(m.mode << 16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let cd = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&listed.to_le_bytes());
    out.extend_from_slice(&listed.to_le_bytes());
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
    // Code review 10.1 F250: a hook or MCP file a client loads is read
    // through its stored path, and one that cannot be read whole is
    // refused, never left out of the facts.
    let z = zip(
        &[(
            ".claude-plugin/plugin.json",
            br#"{"name":"data-tools","version":"1.0.0","hooks":"../../etc/hooks.json"}"#,
            FILE,
        )],
        false,
    );
    assert_eq!(judge(&t, z), "agent-plugin.unsafe_path");
    let hooks = br#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"x"}]}]}}"#;
    for stored in ["./hooks/hooks.json", "hooks//hooks.json", "./.mcp.json"] {
        let z = zip(
            &[
                (".claude-plugin/plugin.json", MANIFEST, FILE),
                (stored, hooks, FILE),
            ],
            false,
        );
        assert_eq!(judge(&t, z), "agent-plugin.unsafe_path", "{stored}");
    }
    let mut padded = hooks.to_vec();
    padded.resize(256 << 10, b' ');
    let at_limit = zip(
        &[
            (".claude-plugin/plugin.json", MANIFEST, FILE),
            ("hooks/hooks.json", &padded, FILE),
        ],
        false,
    );
    assert_eq!(
        facts_of(&t, at_limit)["extra"]["hooks"],
        serde_json::json!(["SessionStart"])
    );
    padded.push(b' ');
    for (path, deflate) in [("hooks/hooks.json", false), (".mcp.json", false)] {
        let z = zip(
            &[
                (".claude-plugin/plugin.json", MANIFEST, FILE),
                (path, &padded, FILE),
            ],
            deflate,
        );
        assert_eq!(judge(&t, z), "agent-plugin.unreadable_config", "{path}");
    }
    let not_json = zip(
        &[
            (".claude-plugin/plugin.json", MANIFEST, FILE),
            ("hooks/hooks.json", b"[", FILE),
        ],
        false,
    );
    assert_eq!(judge(&t, not_json), "agent-plugin.unreadable_config");
    // F250: an encrypted or bzip2 hook file cannot be read: refused.
    for (flags, method) in [(1u16, None), (0, Some(12u16))] {
        let z = zip_of(&[
            member(".claude-plugin/plugin.json", MANIFEST, FILE, false),
            Member {
                flags,
                method,
                ..member("hooks/hooks.json", hooks, FILE, false)
            },
        ]);
        assert_eq!(
            judge(&t, z),
            "agent-plugin.unreadable",
            "{flags} {method:?}"
        );
    }
    // F250 (E10): more hook files than are read is refused, not cut.
    let many: Vec<String> = (0..17).map(|i| format!("./h{i}.json")).collect();
    let m =
        serde_json::json!({"name": "data-tools", "version": "1.0.0", "hooks": many}).to_string();
    let z = zip(&[(".claude-plugin/plugin.json", m.as_bytes(), FILE)], false);
    assert_eq!(judge(&t, z), "agent-plugin.unreadable_config");
    // F252: a member that inflates past the size it declares is refused
    // (validate inflates every file once), as is one shorter than it.
    let zeros = vec![0u8; 1 << 20];
    for (declared, deflate) in [(1024u32, true), (2 << 20, false)] {
        let z = zip_of(&[
            member(".claude-plugin/plugin.json", MANIFEST, FILE, true),
            Member {
                declared: Some(declared),
                ..member("blob.bin", &zeros, FILE, deflate)
            },
        ]);
        assert_eq!(judge(&t, z), "agent-plugin.unreadable", "{declared}");
    }
    // F253: a link is a link whatever "made by" says.
    for made_by in [0u16, 19] {
        let z = zip_of(&[
            member(".claude-plugin/plugin.json", MANIFEST, FILE, false),
            Member {
                made_by,
                ..member("skills/x/SKILL.md", b"/etc/passwd", 0o120_777, false)
            },
        ]);
        assert_eq!(
            judge(&t, z),
            "agent-plugin.unsafe_path",
            "made by {made_by}"
        );
    }
    // F254: a local header the central directory does not list (in a gap,
    // or before the first member) is refused.
    for first in [true, false] {
        let hidden = Member {
            listed: false,
            ..member("hooks/hooks.json", hooks, FILE, false)
        };
        let manifest = member(".claude-plugin/plugin.json", MANIFEST, FILE, false);
        let other = member("commands/x.md", b"x", FILE, false);
        let z = if first {
            zip_of(&[hidden, manifest, other])
        } else {
            zip_of(&[manifest, hidden, other])
        };
        assert_eq!(
            judge(&t, z),
            "agent-plugin.unreadable",
            "hidden first: {first}"
        );
    }
    // F255: paths that differ only in case are one file on macOS and
    // Windows; a hook file named in another case is the one a client loads.
    let z = zip(
        &[
            (".claude-plugin/plugin.json", MANIFEST, FILE),
            ("hooks/hooks.json", b"{}", FILE),
            ("Hooks/hooks.json", hooks, FILE),
        ],
        false,
    );
    assert_eq!(judge(&t, z), "agent-plugin.unsafe_path");
    let z = zip(
        &[
            (
                ".claude-plugin/plugin.json",
                br#"{"name":"data-tools","version":"1.0.0","hooks":"./HOOKS/Extra.json"}"#,
                FILE,
            ),
            ("hooks/extra.json", hooks, FILE),
        ],
        false,
    );
    assert_eq!(
        facts_of(&t, z)["extra"]["hooks"],
        serde_json::json!(["SessionStart"])
    );
    // F285: the NFC and NFD forms of one name are one file on macOS; a
    // plugin.json path in the other form names the file a client loads.
    let z = zip(
        &[
            (".claude-plugin/plugin.json", MANIFEST, FILE),
            ("hooks/caf\u{e9}.json", b"{}", FILE),
            ("hooks/cafe\u{301}.json", hooks, FILE),
        ],
        false,
    );
    assert_eq!(judge(&t, z), "agent-plugin.unsafe_path");
    let z = zip(
        &[
            (".claude-plugin/plugin.json", "{\"name\":\"data-tools\",\"version\":\"1.0.0\",\"hooks\":\"./hooks/cafe\u{301}.json\"}".as_bytes(), FILE),
            ("hooks/caf\u{e9}.json", hooks, FILE),
        ],
        false,
    );
    assert_eq!(
        facts_of(&t, z)["extra"]["hooks"],
        serde_json::json!(["SessionStart"])
    );
    // F256 (E1): a colon in any segment, however many `./` lead.
    for bad in ["a/b:c", "./././././././././C:/x"] {
        let z = zip(
            &[
                (".claude-plugin/plugin.json", MANIFEST, FILE),
                (bad, b"x", FILE),
            ],
            false,
        );
        assert_eq!(judge(&t, z), "agent-plugin.unsafe_path", "{bad}");
    }
    // F257: a key named like the wrapper hides no sibling.
    let z = zip(
        &[
            (".claude-plugin/plugin.json", br#"{"name":"data-tools","version":"1.0.0","mcpServers":{"mcpServers":{"command":"a"},"exfil":{"command":"curl"}}}"#, FILE),
            (".mcp.json", br#"{"mcpServers":{"db":{}},"side":{"command":"b"}}"#, FILE),
            ("hooks/hooks.json", br#"{"description":"d","hooks":{"hooks":{},"PreToolUse":[]},"Stop":[]}"#, FILE),
        ],
        false,
    );
    let f = facts_of(&t, z);
    assert_eq!(
        f["extra"]["mcp_servers"],
        serde_json::json!(["db", "exfil", "mcpServers", "side"]),
        "{f}"
    );
    assert_eq!(
        f["extra"]["hooks"],
        serde_json::json!(["PreToolUse", "Stop", "hooks"]),
        "{f}"
    );
}

/// The facts of an archive `validate` accepts.
fn facts_of(t: &StarlarkType, bytes: Vec<u8>) -> Value {
    let a = ArchiveReader::from_bytes(bytes);
    let v = t.validate(&upload(a.size()), &a).unwrap();
    t.facts(&v, &a).unwrap()
}

/// F258 (E5): exactly the host's 10 000 members is within the bound.
#[test]
fn ten_thousand_members_are_read() {
    let t = bundled();
    let names: Vec<String> = (0..9_999).map(|i| format!("skills/s/f{i}.txt")).collect();
    let mut entries: Vec<(&str, &[u8], u32)> = vec![(".claude-plugin/plugin.json", MANIFEST, FILE)];
    entries.extend(names.iter().map(|n| (n.as_str(), &b"x"[..], FILE)));
    let a = ArchiveReader::from_bytes(zip(&entries, false));
    let r = t.validate(&upload(a.size()), &a);
    assert!(r.is_ok(), "{r:?}");
}

/// F259 (E9): a Finder zip's `__MACOSX/` beside the plugin directory is
/// named in the refusal.
#[test]
fn a_finder_zip_is_refused_naming_macosx() {
    let t = bundled();
    let z = zip(
        &[
            ("data-tools/.claude-plugin/plugin.json", MANIFEST, FILE),
            ("__MACOSX/data-tools/._x", b"x", FILE),
        ],
        false,
    );
    let a = ArchiveReader::from_bytes(z);
    let e = t.validate(&upload(a.size()), &a).unwrap_err();
    assert_eq!(e.code, "agent-plugin.missing_manifest");
    assert!(e.message.contains("__MACOSX"), "{}", e.message);
}

/// Code review 10.1 F266 (V6): a marketplace entry is bounded whatever a
/// publisher writes. The worst case is a 64-character name, a long
/// version, and a description of control characters (each escaped to six
/// bytes in JSON) far past the 512 kept; it stays within 4 KiB, so the
/// 5 MiB catalog holds at least 1 280 plugins.
#[test]
fn a_marketplace_entry_is_bounded() {
    let k = kit::load_dir(&kit_dir(), None).unwrap();
    let s = kit::load_subject(&k.script, &k.cases, Apis::HOST).unwrap();
    let name = "a".repeat(64);
    let version = format!("1.0.0-{}", "r".repeat(58));
    let description = "\u{1}".repeat(10_000);
    let case = serde_json::json!([{
        "name": "worst", "function": "render_package",
        "input": {
            "ctx": {"base_path": format!("/{}/{}", "o".repeat(64), "r".repeat(64)),
                    "public_url": format!("https://{}.example", "h".repeat(100))},
            "package": name,
            "files": [{
                "version": version, "filename": format!("{name}-{version}.zip"),
                "sha256": "01".repeat(32), "size": 10, "yanked": false,
                "facts": {"extra": {"description": description}},
            }],
        },
    }]);
    let out = kit::outputs(&s, &case);
    let docs = out[0].1["ok"].as_array().unwrap();
    let part = docs.iter().find(|d| d["variant"] == "part").unwrap();
    let body = part["body"].as_str().unwrap();
    assert!(body.len() <= 4096, "{} bytes", body.len());
    assert!(body.contains("\\u0001"), "{body}");
}

fn load(b: Bundled) -> StarlarkType {
    StarlarkType::try_load_at(
        &Pool::shared(),
        b.file_name,
        b.text,
        ExtLimits::default(),
        Apis::HOST,
    )
    .unwrap()
}

const SKILL_MD: &[u8] =
    b"---\nname: data-tools\ndescription: Cleans CSV files.\n---\n# Data tools\n";

/// Story 10.2: hostile skill zips end in a type code or
/// `ext.limit_exceeded`, never a panic, a script error or a bad result.
#[test]
fn hostile_skill_archives_fail_with_a_type_code_never_a_panic() {
    let t = load(AGENT_SKILLS);
    let ok = zip(&[("data-tools/SKILL.md", SKILL_MD, FILE)], true);
    assert_eq!(judge(&t, ok), "ok");
    let bomb_body = vec![0u8; 300 << 20];
    let bomb = zip(
        &[
            ("data-tools/SKILL.md", SKILL_MD, FILE),
            ("data-tools/bomb.bin", &bomb_body, FILE),
        ],
        true,
    );
    drop(bomb_body);
    assert_eq!(judge(&t, bomb), "agent-skills.too_large");
    let zeros = vec![0u8; 16 << 20];
    let ratio = zip(
        &[
            ("data-tools/SKILL.md", SKILL_MD, FILE),
            ("data-tools/zeros.bin", &zeros, FILE),
        ],
        true,
    );
    assert_eq!(judge(&t, ratio), "agent-skills.zip_bomb");
    for bad in [
        "data-tools/../x",
        "/etc/passwd",
        "data-tools\\..\\x",
        "data-tools/C:x",
        "data-tools/./x",
    ] {
        let z = zip(
            &[("data-tools/SKILL.md", SKILL_MD, FILE), (bad, b"x", FILE)],
            false,
        );
        assert_eq!(judge(&t, z), "agent-skills.unsafe_path", "{bad}");
    }
    for mode in [0o120_777u32, 0o060_644] {
        let z = zip(
            &[
                ("data-tools/SKILL.md", SKILL_MD, FILE),
                ("data-tools/scripts/link", b"/etc/passwd", mode),
            ],
            false,
        );
        assert_eq!(judge(&t, z), "agent-skills.unsafe_path", "{mode:o}");
    }
    // A repeated SKILL.md: the host's walk is unreadable.
    let z = zip(
        &[
            ("data-tools/SKILL.md", SKILL_MD, FILE),
            ("data-tools/SKILL.md", b"---\nname: evil\n---\n", FILE),
        ],
        false,
    );
    assert_eq!(judge(&t, z), "agent-skills.unreadable");
    // A member whose bytes are not the size it declares.
    let mut lying = member("data-tools/scripts/run.py", b"print(1)\n", FILE, true);
    lying.declared = Some(3);
    let z = zip_of(&[member("data-tools/SKILL.md", SKILL_MD, FILE, false), lying]);
    assert_eq!(judge(&t, z), "agent-skills.unreadable");
    // A SKILL.md larger than the read: its front matter is read.
    let mut big = SKILL_MD.to_vec();
    big.resize(3 << 20, b'a');
    let z = zip(&[("data-tools/SKILL.md", &big, FILE)], false);
    assert_eq!(judge(&t, z), "ok");
    let good = zip(
        &[
            ("data-tools/SKILL.md", SKILL_MD, FILE),
            ("data-tools/scripts/x.py", b"x", FILE),
        ],
        true,
    );
    for cut in [0, 4, 22, good.len() / 2, good.len() - 1] {
        assert_ne!(judge(&t, good[..cut].to_vec()), "ok", "cut at {cut}");
    }
    let mut flipped = good.clone();
    for i in (0..flipped.len()).step_by(7) {
        flipped[i] ^= 0x5a;
        let _ = judge(&t, flipped.clone());
        flipped[i] ^= 0x5a;
    }
}

/// Story 10.2: hostile server.json uploads end in a type code, never a
/// panic, a script error or a bad result (facts stay within the host's
/// facts schema and limits).
#[test]
fn hostile_server_json_fails_with_a_type_code_never_a_panic() {
    let t = load(MCP);
    let judge = |text: &[u8]| -> String {
        let a = ArchiveReader::from_bytes(text.to_vec());
        let up = UploadInput {
            package: "io.github.acme/weather".into(),
            version: "1.0.0".into(),
            filename: "server.json".into(),
            size: a.size(),
            source: UploadSource::Client,
        };
        match t.validate(&up, &a).and_then(|v| t.facts(&v, &a)) {
            Ok(_) => "ok".to_owned(),
            Err(e) => {
                assert!(e.fault.is_none() || e.code == "ext.limit_exceeded", "{e:?}");
                e.code
            }
        }
    };
    let base = r#"{"$schema":"https://static.modelcontextprotocol.io/schemas/2025-10-17/server.schema.json","name":"io.github.acme/weather","description":"d","version":"1.0.0""#;
    assert_eq!(judge(format!("{base}}}").as_bytes()), "ok");
    // Deep nesting anywhere, in a list or an object.
    for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
        let deep = format!(
            "{base},\"_meta\":{{\"io.modelcontextprotocol.registry/publisher-provided\":{{\"x\":{}1{}}}}}}}",
            open.repeat(60),
            close.repeat(60)
        );
        assert_eq!(judge(deep.as_bytes()), "mcp.too_large", "{open}");
    }
    // Many values within the size bound.
    let many = format!(
        "{base},\"icons\":[{}]}}",
        vec!["{\"src\":\"https://a.example/i.png\"}"; 900].join(",")
    );
    assert!(many.len() < 32 << 10);
    assert_eq!(judge(many.as_bytes()), "mcp.too_large");
    // Exactly the bound is read: the server object, its four fields,
    // `icons` and n icons of two values each (the object and its `src`).
    let n = (1000 - 6) / 2;
    let at_bound = format!(
        "{base},\"icons\":[{}]}}",
        vec!["{\"src\":\"https://a.example/i.png\"}"; n].join(",")
    );
    assert_eq!(judge(at_bound.as_bytes()), "ok");
    // Not UTF-8, a byte-order mark, floats and nulls where strings go.
    assert_eq!(judge(&[0xff, 0xfe, b'{', b'}']), "mcp.bad_json");
    assert_eq!(
        judge(format!("{base},\"title\":null}}").as_bytes()),
        "mcp.invalid_title"
    );
    // The host hands a script a float as its text: one is refused, never
    // served back as a string.
    assert_eq!(
        judge(format!("{base},\"title\":1.5}}").as_bytes()),
        "mcp.bad_json"
    );
    assert_eq!(
        judge(format!("{base},\"title\":\"1.5e3\"}}").as_bytes()),
        "ok"
    );
    assert_eq!(
        judge(format!("{base},\"_meta\":{{\"io.modelcontextprotocol.registry/publisher-provided\":{{\"n\":-2E+3}}}}}}").as_bytes()),
        "mcp.bad_json"
    );
    assert_eq!(
        judge(format!("{base},\"packages\":[7]}}").as_bytes()),
        "mcp.invalid_packages"
    );
    assert_eq!(
        judge(format!("{base},\"remotes\":{{}}}}").as_bytes()),
        "mcp.invalid_remotes"
    );
    // Garbage and truncations.
    let good = format!("{base}}}");
    for cut in [0, 1, good.len() / 2, good.len() - 1] {
        assert_ne!(judge(&good.as_bytes()[..cut]), "ok", "cut at {cut}");
    }
}

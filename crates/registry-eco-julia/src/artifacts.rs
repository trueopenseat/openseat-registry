//! The artifacts a package names (E09 story 4): the `git-tree-sha1`s of its
//! artifact files, read as Julia reads them (1.13.5: `Artifacts.jl`,
//! `artifact_names`, `artifact_meta` and `find_artifacts_toml`; Pkg's
//! `Operations.jl`, `collect_artifacts`). In one directory,
//! `JuliaArtifacts.toml` wins over `Artifacts.toml`; a name is a table (any
//! platform) or an array of tables (one per platform).
//!
//! The files come from a tarball anyone may have written:
//!
//! - What cannot be read is said to be unknown ([`Artifacts::gap`]), never
//!   taken for a package that names nothing. So is what a
//!   `.pkg/select_artifacts.jl` would choose: Pkg uses its output instead,
//!   and it is never run here (INV-2).
//! - Memory is bounded over all files of a package, for what is read
//!   ([`MAX_VALUES`]) and for what is kept ([`MAX_KEPT`]): nothing is kept
//!   once per entry whose size is not bounded.
//!
//! Code that names an artifact in some other way (another file, a hash in
//! the source) is not seen.

use crate::bounds;
use crate::tree::{ArtifactFile, ArtifactFiles, Kept, MAX_ARTIFACT_FILES};
use registry_repo::types::GapKind;
use registry_types::text::one_line;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The version of this reader, stored with what it read: raised when it
/// comes to see what it did not, so that the files read before are read
/// again. 2: file names of any length (1 missed those over 128 bytes).
pub const READER: i64 = 2;

/// Most distinct hashes read from one package.
pub const MAX_LINKS: usize = 4096;
/// What the TOML of a package's artifact files may hold together: a real
/// entry has some 70 parts and 15 signs that could begin a table in 400
/// bytes.
const MAX_VALUES: bounds::Toml = bounds::Toml {
    tokens: 1 << 18,
    tables: 1 << 16,
};
/// Most bytes of entries kept, as counted by [`Entry::size`].
const MAX_KEPT: usize = 1 << 20;
/// Longest name, platform key and path kept of an entry; the rest is cut.
/// They describe a link, which is its hash.
const MAX_TEXT: usize = 128;

/// One entry naming a hash: its name and the platform it is for, as
/// written (absent: any).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub libc: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lazy: bool,
    /// The file it is in, when that is not at the root: Pkg does not
    /// install it, the package's code asks for it when it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

impl Entry {
    /// About what it takes in memory and as JSON.
    fn size(&self) -> usize {
        let of = |t: &Option<String>| t.as_ref().map_or(0, String::len);
        128 + self.name.len() + of(&self.os) + of(&self.arch) + of(&self.libc) + of(&self.file)
    }
}

/// An artifact named, and every entry that names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    /// Lowercase hex, as Pkg asks for it.
    pub hash: String,
    pub entries: Vec<Entry>,
}

/// Why a package may name others than its links.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    pub kind: GapKind,
    pub reason: String,
}

/// What a package's artifact files say: `extra.artifacts` of its facts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifacts {
    pub links: Vec<Named>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<Gap>,
    /// Entries without a usable `git-tree-sha1`. Julia installs nothing for
    /// them, so they leave no gap.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub invalid: usize,
    /// The package has a `.pkg/select_artifacts.jl`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dynamic_selector: bool,
    /// Why the root's file, which Pkg reads, was not read: a hosted upload
    /// is refused for it.
    #[serde(skip)]
    pub refused: Option<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn cut(text: &str) -> String {
    text.chars().take(MAX_TEXT).collect()
}

/// Reads the artifact files a walk kept; `None` for a package that has
/// neither one nor a selector.
pub fn read(files: &ArtifactFiles) -> Option<Artifacts> {
    if files.files.is_empty() && !files.more && !files.selector {
        return None;
    }
    let mut r = Reading::default();
    let mut unread: Option<String> = None;
    let mut refused = None;
    if files.more {
        unread = Some(format!(
            "it has more than {MAX_ARTIFACT_FILES} artifact files, or one with a very long path"
        ));
    }
    // The directories whose `JuliaArtifacts.toml`, spelled so, was read: it
    // alone counts there, wherever Julia runs.
    let mut settled = BTreeSet::new();
    // The root's first: what is left of the bounds is for the others.
    let mut in_order: Vec<_> = files.files.iter().collect();
    in_order.sort_by_key(|f| (!f.split().0.is_empty(), !f.julia));
    for f in in_order {
        let (dir, name) = f.split();
        if !f.julia && settled.contains(dir) {
            continue;
        }
        match r.file(f) {
            Ok(()) if name == "JuliaArtifacts.toml" => {
                settled.insert(dir);
            }
            Ok(()) => {}
            Err(e) => {
                let e = format!("`{}` was not read: {e}", one_line(&f.path, MAX_TEXT));
                if dir.is_empty() {
                    refused.get_or_insert_with(|| e.clone());
                }
                unread.get_or_insert(e);
            }
        }
    }
    let gap = |kind, reason| Gap { kind, reason };
    let gap = match unread {
        Some(why) => Some(gap(GapKind::Unreadable, why)),
        None => files.selector.then(|| {
            gap(
                GapKind::Dynamic,
                "its `.pkg/select_artifacts.jl` chooses artifacts when Pkg runs it".to_owned(),
            )
        }),
    };
    let named = |(hash, entries)| Named { hash, entries };
    Some(Artifacts {
        links: r.links.into_iter().map(named).collect(),
        gap,
        invalid: r.invalid,
        dynamic_selector: files.selector,
        refused,
    })
}

/// What was read of a package's files so far.
#[derive(Default)]
struct Reading {
    links: BTreeMap<String, Vec<Entry>>,
    invalid: usize,
    /// What the files read so far hold.
    held: bounds::Toml,
    kept: usize,
}

/// TOML's text as Julia's parser takes it, where that takes more than the
/// specification allows: a carriage return alone ends a line, a comment's
/// too (so what follows it counts), and control characters may stand in
/// strings and comments. Those read as spaces: no hash holds one.
fn tolerant(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(match c {
            '\r' if chars.peek() != Some(&'\n') => '\n',
            '\r' | '\n' | '\t' => c,
            c if c.is_ascii_control() => ' ',
            c => c,
        });
    }
    out
}

impl Reading {
    /// Adds what a file names. The parser bounds the depth of values and of
    /// dotted keys itself.
    fn file(&mut self, f: &ArtifactFile) -> Result<(), String> {
        let bytes = match &f.kept {
            Kept::Text(bytes) => bytes,
            Kept::TooLarge(size) => {
                return Err(format!(
                    "it has {size} bytes; at most {} are read of a package's artifact files",
                    crate::tree::MAX_ARTIFACTS
                ));
            }
            Kept::Link => return Err("it is a link".to_owned()),
        };
        let text = std::str::from_utf8(bytes).map_err(|_| "it is not UTF-8".to_owned())?;
        let text = tolerant(text);
        let here = bounds::Toml::of(&text);
        self.held.tokens += here.tokens;
        self.held.tables += here.tables;
        self.held.within(MAX_VALUES)?;
        let table = bounds::parse(&text).map_err(|e| {
            let why: String = e.chars().take(200).collect();
            format!("it is not TOML: {why}")
        })?;
        let file = (!f.split().0.is_empty()).then(|| cut(&f.path));
        for (name, value) in &table {
            let name = cut(name);
            match value {
                toml::Value::Array(entries) => {
                    for e in entries {
                        self.entry(&name, e, &file)?;
                    }
                }
                e => self.entry(&name, e, &file)?,
            }
        }
        Ok(())
    }

    fn entry(&mut self, name: &str, e: &toml::Value, file: &Option<String>) -> Result<(), String> {
        let hash = e
            .get("git-tree-sha1")
            .and_then(toml::Value::as_str)
            .filter(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        let Some(hash) = hash else {
            self.invalid += 1;
            return Ok(());
        };
        let hash = hash.to_ascii_lowercase();
        if self.links.len() == MAX_LINKS && !self.links.contains_key(&hash) {
            return Err(format!("the package names more than {MAX_LINKS} artifacts"));
        }
        let text = |k: &str| e.get(k).and_then(toml::Value::as_str).map(cut);
        let entry = Entry {
            name: name.to_owned(),
            os: text("os"),
            arch: text("arch"),
            libc: text("libc"),
            lazy: e.get("lazy").and_then(toml::Value::as_bool) == Some(true),
            file: file.clone(),
        };
        self.kept += entry.size();
        if self.kept > MAX_KEPT {
            return Err("the package's artifacts have too many entries".to_owned());
        }
        self.links.entry(hash).or_default().push(entry);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0123456789abcdef0123456789abcdef01234567";
    const B: &str = "89abcdef0123456789abcdef0123456789abcdef";

    fn at(path: &str, kept: Kept) -> ArtifactFile {
        ArtifactFile {
            path: path.to_owned(),
            julia: path.to_lowercase().ends_with("juliaartifacts.toml"),
            kept,
        }
    }

    fn files(files: Vec<ArtifactFile>) -> ArtifactFiles {
        ArtifactFiles {
            files,
            ..ArtifactFiles::default()
        }
    }

    fn plain(text: impl Into<Vec<u8>>) -> ArtifactFiles {
        files(vec![at("Artifacts.toml", Kept::Text(text.into()))])
    }

    fn naming(path: &str, hash: &str) -> ArtifactFile {
        let text = format!("[a]\ngit-tree-sha1 = \"{hash}\"\n");
        at(path, Kept::Text(text.into()))
    }

    fn unreadable(a: &Artifacts) -> &str {
        let gap = a.gap.as_ref().expect("a gap");
        assert_eq!(gap.kind, GapKind::Unreadable);
        &gap.reason
    }

    fn hashes(a: &Artifacts) -> Vec<&str> {
        a.links.iter().map(|l| l.hash.as_str()).collect()
    }

    /// The forms Pkg reads: a table for every platform, an array of tables
    /// with one per platform, `lazy`, one hash under several names, an
    /// uppercase hash.
    #[test]
    fn every_hash_is_read_with_its_platforms() {
        let up = B.to_uppercase();
        let a = read(&plain(format!(
            r#"
[data]
git-tree-sha1 = "{A}"
lazy = true

    [[data.download]]
    url = "https://example.org/v1.2.3/data.tar.gz"
    sha256 = "00"

[[tool]]
arch = "x86_64"
git-tree-sha1 = "{up}"
libc = "glibc"
os = "linux"
[[tool]]
arch = "aarch64"
git-tree-sha1 = "{A}"
os = "macos"
"#
        )))
        .unwrap();
        assert_eq!(hashes(&a), [A, B]);
        assert_eq!((a.gap.clone(), a.invalid), (None, 0));
        let entry = |name: &str, os: Option<&str>, arch: Option<&str>, libc: Option<&str>, lazy| {
            let own = |s: Option<&str>| s.map(str::to_owned);
            Entry {
                name: name.to_owned(),
                os: own(os),
                arch: own(arch),
                libc: own(libc),
                lazy,
                file: None,
            }
        };
        assert_eq!(
            a.links[0].entries,
            [
                entry("data", None, None, None, true),
                entry("tool", Some("macos"), Some("aarch64"), None, false),
            ]
        );
        assert_eq!(
            a.links[1].entries,
            [entry(
                "tool",
                Some("linux"),
                Some("x86_64"),
                Some("glibc"),
                false
            )]
        );
        let back: Artifacts = serde_json::from_value(serde_json::to_value(&a).unwrap()).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn a_package_without_an_artifact_file_says_nothing() {
        assert_eq!(read(&ArtifactFiles::default()), None);
        assert_eq!(read(&plain("")), Some(Artifacts::default()));
        let s = read(&ArtifactFiles {
            selector: true,
            ..ArtifactFiles::default()
        })
        .unwrap();
        assert!(s.dynamic_selector && s.links.is_empty());
        assert_eq!(s.gap.unwrap().kind, GapKind::Dynamic);
        assert_eq!(s.refused, None);
    }

    /// `JuliaArtifacts.toml` alone counts, in its own directory. A spelling
    /// only a case-insensitive file system takes for it does not hide the
    /// other.
    #[test]
    fn the_julia_file_wins_in_its_directory() {
        let of = |a, b| read(&files(vec![a, b])).unwrap();
        let both = |julia: &str, plain: &str| of(naming(plain, A), naming(julia, B));
        assert_eq!(hashes(&both("JuliaArtifacts.toml", "Artifacts.toml")), [B]);
        assert_eq!(
            hashes(&both("juliaartifacts.toml", "Artifacts.toml")),
            [A, B]
        );
        assert_eq!(
            hashes(&both("x/JuliaArtifacts.toml", "x/Artifacts.toml")),
            [B]
        );
        assert_eq!(
            hashes(&both("x/JuliaArtifacts.toml", "Artifacts.toml")),
            [A, B]
        );
        let a = of(
            naming("Artifacts.toml", A),
            at("JuliaArtifacts.toml", Kept::Link),
        );
        assert_eq!(hashes(&a), [A], "a link may lead nowhere: Pkg goes on");
        assert!(unreadable(&a).contains("a link"));
    }

    /// Files below the root are read, and say where they are. One that
    /// cannot be read leaves a gap; an upload is refused for the root's
    /// alone.
    #[test]
    fn files_below_the_root_are_read() {
        let a = read(&files(vec![
            naming("Artifacts.toml", A),
            naming("src/Artifacts.toml", B),
        ]));
        let a = a.unwrap();
        assert_eq!(hashes(&a), [A, B]);
        assert_eq!(a.links[0].entries[0].file, None);
        assert_eq!(
            a.links[1].entries[0].file.as_deref(),
            Some("src/Artifacts.toml")
        );
        assert_eq!(a.gap, None);
        let bad = |path: &str| read(&files(vec![at(path, Kept::Text(b"[".to_vec()))])).unwrap();
        let nested = bad("test/Artifacts.toml");
        assert!(unreadable(&nested).starts_with("`test/Artifacts.toml` was not read"));
        assert_eq!(nested.refused, None);
        assert!(bad("Artifacts.toml").refused.is_some());
        let more = ArtifactFiles {
            more: true,
            ..ArtifactFiles::default()
        };
        assert!(unreadable(&read(&more).unwrap()).contains("more than 64"));
    }

    /// Julia's parser takes these, so they are read (checked with 1.13.5).
    #[test]
    fn what_julia_reads_beyond_the_specification_is_read() {
        for before in [
            "# a\rb = 1",
            "x = \"a\u{1}b\"",
            "x = \"a\u{7f}b\"",
            "x = \"\"\"a\rb\"\"\"",
        ] {
            let a = read(&plain(format!("{before}\n[a]\ngit-tree-sha1 = \"{A}\"\n"))).unwrap();
            assert_eq!((hashes(&a), a.gap.clone()), (vec![A], None), "{before:?}");
        }
        // What follows a comment that a carriage return ends is there.
        let hidden = read(&plain(format!("# x\r[a]\rgit-tree-sha1 = \"{A}\"\r"))).unwrap();
        assert_eq!(hashes(&hidden), [A]);
        let crlf = read(&plain(format!("[a]\r\ngit-tree-sha1 = \"{A}\"\r\n"))).unwrap();
        assert_eq!((hashes(&crlf), crlf.gap.clone()), (vec![A], None));
    }

    /// Entries Pkg installs nothing for are counted and name nothing.
    #[test]
    fn entries_without_a_usable_hash_name_nothing() {
        let a = read(&plain(format!(
            "x = 1\n[a]\ngit-tree-sha1 = \"{}\"\n[b]\nos = \"linux\"\n[c]\ngit-tree-sha1 = 3\n[d.e]\ngit-tree-sha1 = \"{A}\"\n[f]\ngit-tree-sha1 = \"{B}\"\n",
            &A[1..]
        )))
        .unwrap();
        assert_eq!(hashes(&a), [B]);
        assert_eq!((a.gap, a.invalid), (None, 5));
    }

    /// Another spelling of a file's name, before it or after it, hides
    /// nothing: which one Julia opens depends on the file system.
    #[test]
    fn another_spelling_hides_no_artifact() {
        use crate::fixture::{file, tgz};
        let toml = |h: &str| format!("[a]\ngit-tree-sha1 = \"{h}\"\n");
        for (name, decoy) in [
            ("Artifacts.toml", "Artifact\u{17f}.toml"),
            ("Artifacts.toml", "Artifacts\u{200c}.toml"),
            ("JuliaArtifacts.toml", "JuliaArtifact\u{17f}.toml"),
            ("Artifacts.toml", "JuliaArtifact\u{17f}.toml"),
        ] {
            for dir in ["", "src/"] {
                for (decoys, want) in [(toml(A), vec![A, B]), (String::new(), vec![B])] {
                    let real = file(&format!("{dir}{name}"), &toml(B));
                    let other = file(&format!("{dir}{decoy}"), &decoys);
                    for members in [[real.clone(), other.clone()], [other, real]] {
                        let w = crate::tree::walk(tgz(&members).as_slice()).unwrap();
                        let a = super::read(&w.artifacts).unwrap();
                        let mut got = hashes(&a);
                        got.sort_unstable();
                        let mut want = want.clone();
                        want.sort_unstable();
                        assert_eq!(got, want, "{dir}{name} beside {decoy:?}");
                        assert_eq!(a.gap, None);
                    }
                }
            }
        }
    }

    /// A large file below the root, though it comes first, leaves the
    /// root's its room; and a path is shown as one plain line.
    #[test]
    fn the_roots_file_is_read_before_the_others() {
        use crate::fixture::{file, tgz};
        let root = format!("[a]\ngit-tree-sha1 = \"{A}\"\n#{}", "x".repeat(200_000));
        let large = format!("#{}", "x".repeat(900_000));
        let members = [
            file("a\u{1b}[31m\nb/Artifacts.toml", &large),
            file("Artifacts.toml", &root),
        ];
        let w = crate::tree::walk(tgz(&members).as_slice()).unwrap();
        let a = super::read(&w.artifacts).unwrap();
        assert_eq!((hashes(&a), a.refused.clone()), (vec![A], None));
        let why = unreadable(&a);
        assert!(
            why.starts_with("`a [31m b/Artifacts.toml` was not read"),
            "{why:?}"
        );
        // The bound on values too.
        let many = format!("x = [{}]\n", "1,".repeat(100_000));
        let members = [
            file("a/Artifacts.toml", &many),
            file(
                "Artifacts.toml",
                &format!("[a]\ngit-tree-sha1 = \"{A}\"\n{many}"),
            ),
        ];
        let w = crate::tree::walk(tgz(&members).as_slice()).unwrap();
        let a = super::read(&w.artifacts).unwrap();
        assert_eq!((hashes(&a), a.refused.clone()), (vec![A], None));
        assert!(unreadable(&a).contains("`a/Artifacts.toml`"));
    }

    /// What cannot be read is said so, whatever the file holds within its
    /// size: no nesting exhausts the stack.
    #[test]
    fn hostile_files_are_unread_not_empty() {
        let full = usize::try_from(crate::tree::MAX_ARTIFACTS).unwrap();
        let fill = |unit: &str| unit.repeat(full / unit.len());
        let many: String = (0..=MAX_LINKS)
            .map(|i| format!("[a{i}]\ngit-tree-sha1 = \"{i:040x}\"\n"))
            .collect();
        for (what, text) in [
            ("not TOML", "[a".to_owned()),
            ("twice", "[a]\n[a]\n".to_owned()),
            ("many", many),
            ("arrays", format!("a = {}", fill("["))),
            ("tables", format!("a = {}", fill("{a="))),
            ("a dotted key", format!("{}a = 1", fill("a."))),
            ("a dotted header", format!("[{}a]", fill("a."))),
            (
                "a dotted inline key",
                format!("a = {{ {}a = 1 }}", fill("a.")),
            ),
        ] {
            let a = read(&plain(text)).unwrap();
            assert!(!unreadable(&a).is_empty(), "{what}");
        }
        // Read whole, however odd.
        for unit in ["#\n", "\n"] {
            let text = unit.repeat(100_000);
            assert_eq!(read(&plain(text)).unwrap().gap, None, "{unit:?}");
        }
        let utf16 = read(&plain([0xff, 0xfe, 0x5b, 0x00])).unwrap();
        assert!(unreadable(&utf16).contains("UTF-8"));
    }
}

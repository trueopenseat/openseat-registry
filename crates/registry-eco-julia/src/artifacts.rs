//! The artifacts a package names (E09 story 4): the `git-tree-sha1`s of its
//! root artifact file, read as Pkg reads it (Julia 1.13.5: `Artifacts.jl`,
//! `artifact_names` and `artifact_meta`; `Operations.jl`,
//! `collect_artifacts`). `JuliaArtifacts.toml` wins over `Artifacts.toml`;
//! a name is a table (any platform) or an array of tables (one per
//! platform).
//!
//! The file comes from a tarball anyone may have written. What cannot be
//! read is said to be unread ([`Artifacts::problem`]), never taken for a
//! package that names nothing. A `.pkg/select_artifacts.jl`, whose output
//! Pkg would use instead, is noted and never run (INV-2).

use crate::tree::{ArtifactFiles, Kept};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Most distinct hashes read from one package.
pub const MAX_LINKS: usize = 4096;
/// Deepest nesting of keys and values read: a real file has four levels.
const MAX_DEPTH: usize = 32;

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
}

/// An artifact named, and every entry that names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    /// Lowercase hex, as Pkg asks for it.
    pub hash: String,
    pub entries: Vec<Entry>,
}

/// What a package's artifact file says: `extra.artifacts` of its facts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifacts {
    pub links: Vec<Named>,
    /// Why the links may not be all: the file, or one of them, was not
    /// read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// Entries without a usable `git-tree-sha1`. Pkg installs nothing for
    /// them, so they take nothing from the links' completeness.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub invalid: usize,
    /// The package has a `.pkg/select_artifacts.jl`: Pkg may ask for
    /// others than these.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dynamic_selector: bool,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Reads the artifact files a walk kept; `None` for a package that has
/// neither one nor a selector.
pub fn read(files: &ArtifactFiles) -> Option<Artifacts> {
    if files.julia.is_none() && files.plain.is_none() && !files.selector {
        return None;
    }
    let mut out = Artifacts {
        dynamic_selector: files.selector,
        ..Artifacts::default()
    };
    let mut links: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
    for (name, kept) in [&files.julia, &files.plain].into_iter().flatten() {
        let read = match kept {
            Kept::Text(bytes) => parse(bytes, &mut links, &mut out.invalid),
            Kept::TooLarge(size) => Err(format!(
                "it has {size} bytes, more than {}",
                crate::tree::MAX_ARTIFACTS
            )),
            Kept::Link => Err("it is a link".to_owned()),
        };
        match read {
            // It alone counts, wherever Pkg runs.
            Ok(()) if name == "JuliaArtifacts.toml" => break,
            Ok(()) => {}
            Err(e) => {
                out.problem
                    .get_or_insert_with(|| format!("`{name}` was not read: {e}"));
            }
        }
    }
    out.links = links
        .into_iter()
        .map(|(hash, entries)| Named { hash, entries })
        .collect();
    Some(out)
}

/// Refuses keys (`a.b.c`) and values nested deeper than [`MAX_DEPTH`],
/// before anything is built from them: the parser bounds nested values, and
/// a key's parts only by the file's size.
fn shallow(text: &str) -> Result<(), String> {
    for line in text.lines() {
        // Dots outside a key only make this stricter: no URL or version
        // has so many.
        let key = line.split('=').next().unwrap_or_default();
        if key.matches('.').count() > MAX_DEPTH {
            return Err(format!("a key has more than {MAX_DEPTH} parts"));
        }
    }
    Ok(())
}

fn parse(
    bytes: &[u8],
    links: &mut BTreeMap<String, Vec<Entry>>,
    invalid: &mut usize,
) -> Result<(), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "it is not UTF-8".to_owned())?;
    shallow(text)?;
    let table: toml::Table = text.parse().map_err(|e: toml::de::Error| {
        let why: String = e.message().chars().take(200).collect();
        format!("it is not TOML: {why}")
    })?;
    for (name, value) in &table {
        let entries: Vec<&toml::Value> = match value {
            toml::Value::Array(a) => a.iter().collect(),
            v => vec![v],
        };
        for e in entries {
            let hash = e
                .get("git-tree-sha1")
                .and_then(toml::Value::as_str)
                .filter(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()));
            let Some(hash) = hash else {
                *invalid += 1;
                continue;
            };
            let hash = hash.to_ascii_lowercase();
            if links.len() == MAX_LINKS && !links.contains_key(&hash) {
                return Err(format!("it names more than {MAX_LINKS} artifacts"));
            }
            let text = |k: &str| e.get(k).and_then(toml::Value::as_str).map(str::to_owned);
            links.entry(hash).or_default().push(Entry {
                name: name.clone(),
                os: text("os"),
                arch: text("arch"),
                libc: text("libc"),
                lazy: e.get("lazy").and_then(toml::Value::as_bool) == Some(true),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0123456789abcdef0123456789abcdef01234567";
    const B: &str = "89abcdef0123456789abcdef0123456789abcdef";

    fn plain(text: impl Into<Vec<u8>>) -> ArtifactFiles {
        ArtifactFiles {
            plain: Some(("Artifacts.toml".to_owned(), Kept::Text(text.into()))),
            ..ArtifactFiles::default()
        }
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
        assert_eq!((a.problem.clone(), a.invalid), (None, 0));
        let entry = |name: &str, os: Option<&str>, arch: Option<&str>, libc: Option<&str>, lazy| {
            let own = |s: Option<&str>| s.map(str::to_owned);
            Entry {
                name: name.to_owned(),
                os: own(os),
                arch: own(arch),
                libc: own(libc),
                lazy,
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
        });
        assert!(s.unwrap().dynamic_selector);
    }

    /// `JuliaArtifacts.toml` alone counts. A spelling only a
    /// case-insensitive file system takes for it does not hide the other.
    #[test]
    fn the_julia_file_wins() {
        let of = |name: &str| {
            let mut f = plain(format!("[a]\ngit-tree-sha1 = \"{A}\"\n"));
            let text = format!("[b]\ngit-tree-sha1 = \"{B}\"\n");
            f.julia = Some((name.to_owned(), Kept::Text(text.into())));
            read(&f).unwrap()
        };
        assert_eq!(hashes(&of("JuliaArtifacts.toml")), [B]);
        assert_eq!(hashes(&of("juliaartifacts.toml")), [A, B]);
        let mut f = plain(format!("[a]\ngit-tree-sha1 = \"{A}\"\n"));
        f.julia = Some(("JuliaArtifacts.toml".to_owned(), Kept::Link));
        let a = read(&f).unwrap();
        assert_eq!(hashes(&a), [A], "a link may lead nowhere: Pkg goes on");
        assert!(a.problem.unwrap().contains("a link"));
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
        assert_eq!((a.problem, a.invalid), (None, 5));
    }

    /// What cannot be read is said so, and quickly, whatever the file holds
    /// within its size.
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
            let from = std::time::Instant::now();
            let a = read(&plain(text)).unwrap();
            assert!(a.problem.is_some(), "{what}");
            eprintln!("{what}: {:?}, {:?}", from.elapsed(), a.problem);
        }
        // Read whole, however odd.
        for unit in ["[[a]]\n", "#\n", "\n"] {
            let from = std::time::Instant::now();
            assert_eq!(read(&plain(fill(unit))).unwrap().problem, None, "{unit:?}");
            eprintln!("{unit:?}: {:?}", from.elapsed());
        }
        let utf16 = read(&plain([0xff, 0xfe, 0x5b, 0x00])).unwrap();
        assert!(utf16.problem.unwrap().contains("UTF-8"));
    }
}

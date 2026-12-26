//! The git tree hash of a package tarball, as Pkg checks it: after
//! unpacking, `GitTools.tree_hash` of the directory must equal the
//! `git-tree-sha1` the registry names (and a registry tarball's
//! `Tar.tree_hash` its URL's hash).
//!
//! Regular files are blobs, mode `100755` when the owner may execute
//! them (Tar.jl keeps only that bit), else `100644`; symbolic links are
//! `120000` blobs of their target; hard links are copies of the file they
//! name, with the mode of their own header (Tar.jl's `tree_hash` and
//! `extract`); directories come from paths, and one with no file under it
//! is left out, as git and Pkg leave it. A tarball whose tree some reader
//! could see otherwise is refused rather than hashed: a path that repeats,
//! climbs out (`..`, `/x`), holds an empty or `.` segment, is not UTF-8,
//! or names a `.git` (Pkg's hash skips it); a member that is neither file,
//! directory nor link; an execute bit for group or others alone (the
//! Host API's `archive.git_tree_hash` would call it executable, Pkg not);
//! a hard link whose owner execute bit is not its target's (Pkg gives the
//! copy the link's mode, `git write-tree` of a `tar` checkout and
//! `archive.git_tree_hash` the target's: code review 9.1 F128); and two
//! paths that differ only by case or Unicode normalisation (one file on
//! macOS and Windows, so a tree hash those clients cannot reproduce: F143).
//!
//! A tree is hashed, compared and freed by recursion, so how deep a path
//! goes is bounded before anything is kept of it; so are the memory its
//! names and directories take in all, and what the tar reader reads into
//! memory by itself (`openseat_archive`).

use openseat_archive::{Go, Refused, over};
use std::collections::BTreeMap;
use std::io::Read;
use unicode_normalization::UnicodeNormalization as _;

/// Most members of a package tarball, and most bytes it unpacks to.
pub const MAX_ENTRIES: usize = 100_000;
pub const MAX_UNPACKED: u64 = 1 << 30;
/// Largest `Project.toml` read.
pub const MAX_PROJECT: u64 = 256 << 10;
/// Most bytes of artifact files kept of one package (E09 story 4), all of
/// them together, and most files.
pub const MAX_ARTIFACTS: u64 = 1 << 20;
pub const MAX_ARTIFACT_FILES: usize = 64;
/// Longest path of one that is kept.
const MAX_ARTIFACT_PATH: usize = 256;
const MAX_LINK: usize = 4096;
/// Longest path read, in bytes and in directories (Linux opens no path
/// longer than 4096 bytes).
pub const MAX_PATH: usize = 4096;
pub const MAX_DEPTH: usize = 128;
/// Most bytes of paths and most directories of a package tarball in all.
pub const MAX_PATHS: usize = 16 << 20;
pub const MAX_DIRS: usize = 50_000;

/// Git object modes.
pub const MODE_FILE: u32 = 0o100_644;
pub const MODE_EXEC: u32 = 0o100_755;
pub const MODE_LINK: u32 = 0o120_000;
const MODE_DIR: u32 = 0o040_000;

/// What one walk of a package tarball found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Walked {
    /// Hex SHA-1 of the top tree.
    pub tree_hash: String,
    /// The root `JuliaProject.toml`, else `Project.toml`: its name and
    /// text. `None` when there is neither as a regular file.
    pub project: Option<(String, String)>,
    pub artifacts: ArtifactFiles,
    pub files: usize,
    pub unpacked: u64,
}

/// The files that name a package's artifacts (E09 story 4). Pkg reads the
/// one at the root; `artifact"…"` in the package's code reads the nearest
/// one above the source file, at run time, wherever that is. Both look for
/// it with `isfile`: names compare here as a case-insensitive file system
/// (macOS, Windows) compares them, and a link is noted, not followed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactFiles {
    /// In the tarball's order, at most [`MAX_ARTIFACT_FILES`].
    pub files: Vec<ArtifactFile>,
    /// There are more, or one whose path is too long to keep.
    pub more: bool,
    /// There is a `.pkg/select_artifacts.jl`, or a link that may lead to
    /// one.
    pub selector: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactFile {
    pub path: String,
    /// A `JuliaArtifacts.toml`, not an `Artifacts.toml`.
    pub julia: bool,
    pub kept: Kept,
}

impl ArtifactFile {
    /// The directory it is in (empty: the root) and its name.
    pub fn split(&self) -> (&str, &str) {
        self.path.rsplit_once('/').unwrap_or(("", &self.path))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kept {
    Text(Vec<u8>),
    /// Of this size, more than there was of [`MAX_ARTIFACTS`]: not kept.
    TooLarge(u64),
    Link,
}

/// How a case-insensitive file system that does not tell Unicode
/// normalisation forms apart (APFS, HFS+, NTFS's case folding) compares a
/// name.
fn folded(name: &str) -> String {
    name.nfc().collect::<String>().to_lowercase()
}

/// A short name as the file systems that ignore the most compare it: as
/// [`folded`], with the long s folded to `s` (APFS folds case, which is more
/// than lowercasing; no other letter outside ASCII folds to one of the
/// names looked for) and without the characters HFS+ ignores (those git
/// looks for in a disguised `.git`).
fn loosely(name: &str) -> String {
    folded(name)
        .chars()
        .filter(|c| {
            !matches!(c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{206a}'..='\u{206f}' | '\u{feff}')
        })
        .map(|c| if c == 'ſ' { 's' } else { c })
        .collect()
}

/// Longest name compared: none looked for is longer, however it is spelled.
const MAX_NAME: usize = 128;

impl ArtifactFiles {
    /// Whether `path` is an artifact file to keep, and which. Every spelling
    /// in one directory is: which of them Julia opens depends on the file
    /// system it runs on, so what each names counts.
    fn wants(&mut self, path: &str) -> Option<bool> {
        let name = path.rsplit_once('/').map_or(path, |(_, name)| name);
        if name.len() > MAX_NAME {
            return None;
        }
        let julia = match loosely(name).as_str() {
            "juliaartifacts.toml" => true,
            "artifacts.toml" => false,
            _ => return None,
        };
        if path.len() > MAX_ARTIFACT_PATH || self.files.len() == MAX_ARTIFACT_FILES {
            self.more = true;
            return None;
        }
        Some(julia)
    }

    /// The bytes kept of the files `which` says.
    fn kept(&self, which: impl Fn(&ArtifactFile) -> bool) -> u64 {
        let of = |f: &ArtifactFile| match &f.kept {
            Kept::Text(t) => t.len() as u64,
            _ => 0,
        };
        self.files.iter().filter(|f| which(f)).map(of).sum()
    }

    /// What is left of [`MAX_ARTIFACTS`] for the file at `path`. The
    /// root's, which Pkg reads, do not wait for what others took.
    fn room(&self, path: &str) -> u64 {
        let root = !path.contains('/');
        MAX_ARTIFACTS - self.kept(|f| !root || f.split().0.is_empty())
    }

    /// Lets go of files below the root until all fit.
    fn fit(&mut self) {
        while self.kept(|_| true) > MAX_ARTIFACTS {
            let below = |f: &&mut ArtifactFile| {
                !f.split().0.is_empty() && matches!(&f.kept, Kept::Text(t) if !t.is_empty())
            };
            let Some(f) = self.files.iter_mut().rev().find(below) else {
                return;
            };
            if let Kept::Text(t) = &f.kept {
                f.kept = Kept::TooLarge(t.len() as u64);
            }
        }
    }

    fn keep(&mut self, path: &str, julia: bool, kept: Kept) {
        self.files.push(ArtifactFile {
            path: path.to_owned(),
            julia,
            kept,
        });
        self.fit();
    }

    /// Notes a file or a link at `path` that Pkg could take for the
    /// selector; `.pkg` itself may be a link to a directory that has it.
    fn note_selector(&mut self, path: &str, link: bool) {
        self.selector |= path.len() <= MAX_NAME
            && match loosely(path).as_str() {
                ".pkg/select_artifacts.jl" => true,
                ".pkg" => link,
                _ => false,
            };
    }

    fn note_link(&mut self, path: &str) {
        self.note_selector(path, true);
        if let Some(julia) = self.wants(path) {
            self.keep(path, julia, Kept::Link);
        }
    }
}

/// A node of the tree being built.
enum Node {
    Blob(u32, [u8; 20]),
    Dir(BTreeMap<String, Node>),
}

fn blob_id(bytes: &[u8]) -> [u8; 20] {
    use sha1::Digest as _;
    let mut h = sha1::Sha1::new();
    h.update(format!("blob {}\0", bytes.len()).as_bytes());
    h.update(bytes);
    h.finalize().into()
}

/// The git blob id of `size` bytes read from `r`, and the bytes when
/// `keep` allows that many (the project file).
fn blob_of(r: &mut dyn Read, size: u64, keep: u64) -> Result<([u8; 20], Option<Vec<u8>>), String> {
    use sha1::Digest as _;
    let mut h = sha1::Sha1::new();
    h.update(format!("blob {size}\0").as_bytes());
    let mut kept = (size <= keep).then(Vec::new);
    let mut buf = vec![0u8; 64 << 10];
    let mut total = 0u64;
    loop {
        let n = r
            .read(&mut buf)
            .map_err(|e| format!("reading the tarball: {e}"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        h.update(&buf[..n]);
        if let Some(k) = kept.as_mut() {
            k.extend_from_slice(&buf[..n]);
        }
    }
    if total != size {
        return Err("a member is shorter than its header says".to_owned());
    }
    Ok((h.finalize().into(), kept))
}

/// The path of a member, made relative (`./` dropped, a directory's
/// trailing `/` dropped); `Err` for one Pkg could unpack elsewhere or
/// hash otherwise. `Ok(None)` for the archive's root itself.
fn member_path(raw: &[u8]) -> Result<Option<String>, String> {
    if raw.len() > MAX_PATH {
        return Err(format!("a path is longer than {MAX_PATH} bytes"));
    }
    let text = std::str::from_utf8(raw).map_err(|_| "a member name is not UTF-8".to_owned())?;
    let mut t = text;
    while let Some(rest) = t.strip_prefix("./") {
        t = rest;
    }
    let t = t.trim_end_matches('/');
    if t.is_empty() || t == "." {
        return Ok(None);
    }
    if t.starts_with('/') {
        return Err(format!("`{text}` is an absolute path"));
    }
    if t.split('/').count() > MAX_DEPTH {
        return Err(format!("a path is deeper than {MAX_DEPTH} directories"));
    }
    for seg in t.split('/') {
        match seg {
            "" | "." => return Err(format!("`{text}` is not a plain path")),
            ".." => return Err(format!("`{text}` climbs out of the package")),
            ".git" => return Err(format!("`{text}`: a package tarball holds no `.git`")),
            _ if seg.contains('\0') => return Err(format!("`{text}` is not a plain path")),
            _ => {}
        }
    }
    Ok(Some(t.to_owned()))
}

/// The tree being built, and what its names take.
#[derive(Default)]
struct Tree {
    root: BTreeMap<String, Node>,
    dirs: usize,
    paths: usize,
}

impl Tree {
    /// The directory `path` names (`""`: the root), made when it is not
    /// there; `None` when a file is in its place.
    fn dir(&mut self, path: &str) -> Option<&mut BTreeMap<String, Node>> {
        let mut dir = &mut self.root;
        for s in path.split('/').filter(|s| !s.is_empty()) {
            let next = dir.entry(s.to_owned()).or_insert_with(|| {
                self.dirs += 1;
                Node::Dir(BTreeMap::new())
            });
            dir = match next {
                Node::Dir(d) => d,
                Node::Blob(..) => return None,
            };
        }
        Some(dir)
    }

    fn insert(&mut self, path: &str, node: Node) -> Result<(), String> {
        let (dir, leaf) = path.rsplit_once('/').unwrap_or(("", path));
        let dir = self
            .dir(dir)
            .ok_or_else(|| format!("`{path}` is under a file"))?;
        if dir.contains_key(leaf) {
            return Err(format!(
                "`{path}` is in the tarball twice or is both file and directory"
            ));
        }
        dir.insert(leaf.to_owned(), node);
        Ok(())
    }

    /// Counts one member's path, and refuses more names than a package
    /// tarball may have (a member adds at most its path's).
    fn count(&mut self, path: Option<&String>) -> Result<(), Refused> {
        self.paths += path.map_or(0, String::len);
        if self.paths > MAX_PATHS {
            return Err(over(format!(
                "the tarball has more than {MAX_PATHS} bytes of paths"
            )));
        }
        if self.dirs > MAX_DIRS {
            return Err(over(format!(
                "the tarball has more than {MAX_DIRS} directories"
            )));
        }
        Ok(())
    }
}

/// The id of a tree: entries in git's order (a directory sorts as
/// `name/`), directories with no file under them left out. `None` for an
/// empty tree.
fn tree_id(entries: &BTreeMap<String, Node>) -> Option<[u8; 20]> {
    use sha1::Digest as _;
    let mut rows: Vec<(Vec<u8>, u32, &str, [u8; 20])> = Vec::new();
    for (name, n) in entries {
        match n {
            Node::Blob(mode, id) => rows.push((name.as_bytes().to_vec(), *mode, name, *id)),
            Node::Dir(d) => {
                if let Some(id) = tree_id(d) {
                    let mut key = name.as_bytes().to_vec();
                    key.push(b'/');
                    rows.push((key, MODE_DIR, name, id));
                }
            }
        }
    }
    if rows.is_empty() {
        return None;
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let mut body = Vec::new();
    for (_, mode, name, id) in rows {
        body.extend_from_slice(format!("{mode:o} {name}\0").as_bytes());
        body.extend_from_slice(&id);
    }
    let mut h = sha1::Sha1::new();
    h.update(format!("tree {}\0", body.len()).as_bytes());
    h.update(&body);
    Some(h.finalize().into())
}

/// The tree hash of files given as (path, mode, bytes): a registry's.
pub fn tree_of_files<'a>(
    files: impl IntoIterator<Item = (&'a str, u32, &'a [u8])>,
) -> Result<String, String> {
    let mut tree = TreeHash::default();
    for (path, mode, bytes) in files {
        tree.add(path, mode, bytes)?;
    }
    tree.end()
}

/// A tree hash made file by file, of which it keeps the ids alone.
#[derive(Default)]
pub struct TreeHash(Tree);

impl TreeHash {
    pub fn add(&mut self, path: &str, mode: u32, bytes: &[u8]) -> Result<(), String> {
        let p = member_path(path.as_bytes())?.ok_or("an empty path")?;
        self.0.insert(&p, Node::Blob(mode, blob_id(bytes)))
    }

    pub fn end(self) -> Result<String, String> {
        tree_id(&self.0.root)
            .map(hex::encode)
            .ok_or_else(|| "the tree holds no file".to_owned())
    }
}

/// A member's git mode: executable when its owner may execute it.
fn file_mode(mode: u32) -> u32 {
    if mode & 0o100 != 0 {
        MODE_EXEC
    } else {
        MODE_FILE
    }
}

/// Refuses an execute bit for group or others alone.
fn exec_bits(p: &str, mode: u32) -> Result<(), String> {
    if mode & 0o100 == 0 && mode & 0o011 != 0 {
        return Err(format!(
            "`{p}` is executable by group or others but not its owner"
        ));
    }
    Ok(())
}

/// Counts `size` more unpacked bytes against [`MAX_UNPACKED`].
fn add_unpacked(unpacked: &mut u64, size: u64) -> Result<(), String> {
    *unpacked = unpacked.saturating_add(size);
    if *unpacked > MAX_UNPACKED {
        return Err(format!(
            "the tarball unpacks to more than {MAX_UNPACKED} bytes"
        ));
    }
    Ok(())
}

/// Refuses two names in one directory that differ only by case or by
/// Unicode normalisation form: a case-insensitive file system (macOS,
/// Windows) unpacks them to one.
fn case_twins<'a>(dir: &'a BTreeMap<String, Node>, at: &mut Vec<&'a str>) -> Result<(), String> {
    let mut seen: BTreeMap<String, &str> = BTreeMap::new();
    for (name, n) in dir {
        if let Some(other) = seen.insert(folded(name), name) {
            let path = |name: &str| {
                let mut path = at.clone();
                path.push(name);
                path.join("/")
            };
            return Err(format!(
                "`{}` and `{}` differ only by case or Unicode normalisation (one file on macOS and Windows)",
                path(name),
                path(other)
            ));
        }
        if let Node::Dir(d) = n {
            at.push(name);
            case_twins(d, at)?;
            at.pop();
        }
    }
    Ok(())
}

/// Walks a `.tar.gz`: its tree hash, root project file and artifact files.
pub fn walk(reader: impl Read) -> Result<Walked, String> {
    let mut tree = Tree::default();
    // Every regular file's blob and size, for hard links to copy.
    let mut blobs: BTreeMap<String, (u32, [u8; 20], u64)> = BTreeMap::new();
    let (mut julia_project, mut project) = (None, None);
    let mut artifacts = ArtifactFiles::default();
    let (mut files, mut unpacked) = (0usize, 0u64);
    openseat_archive::members(reader, MAX_ENTRIES, MAX_UNPACKED, |e| {
        let kind = e.header().entry_type();
        if matches!(kind, tar::EntryType::XGlobalHeader) {
            // `git archive`'s (the commit id): no member.
            return Ok(Go::On);
        }
        let path = member_path(&e.path_bytes())?;
        tree.count(path.as_ref())?;
        let mode = e
            .header()
            .mode()
            .map_err(|e| format!("a member's mode: {e}"))?;
        match kind {
            tar::EntryType::Directory => {
                if let Some(p) = path {
                    // A directory may hold files; on its own it adds nothing.
                    tree.dir(&p)
                        .ok_or_else(|| format!("`{p}` is both file and directory"))?;
                }
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let p = path.ok_or_else(|| "a file without a name".to_owned())?;
                exec_bits(&p, mode)?;
                let size = e.size();
                add_unpacked(&mut unpacked, size)?;
                let wanted = matches!(p.as_str(), "Project.toml" | "JuliaProject.toml");
                artifacts.note_selector(&p, false);
                let names_artifacts = artifacts.wants(&p);
                let keep = match (wanted, names_artifacts) {
                    (true, _) => MAX_PROJECT,
                    (_, Some(_)) => artifacts.room(&p),
                    _ => 0,
                };
                let (id, kept) = blob_of(e, size, keep)?;
                if let Some(julia) = names_artifacts {
                    let kept = kept.map_or(Kept::TooLarge(size), Kept::Text);
                    artifacts.keep(&p, julia, kept);
                } else if wanted {
                    let text = kept
                        .and_then(|b| String::from_utf8(b).ok())
                        .ok_or_else(|| format!("`{p}` is not UTF-8 text of at most 256 KiB"))?;
                    if p == "JuliaProject.toml" {
                        julia_project = Some((p.clone(), text));
                    } else {
                        project = Some((p.clone(), text));
                    }
                }
                let m = file_mode(mode);
                tree.insert(&p, Node::Blob(m, id))?;
                blobs.insert(p, (m, id, size));
                files += 1;
            }
            tar::EntryType::Symlink => {
                let p = path.ok_or_else(|| "a link without a name".to_owned())?;
                let target = e
                    .link_name_bytes()
                    .map(|t| t.into_owned())
                    .filter(|t| !t.is_empty() && t.len() <= MAX_LINK)
                    .ok_or_else(|| format!("`{p}` is a link without a usable target"))?;
                artifacts.note_link(&p);
                tree.insert(&p, Node::Blob(MODE_LINK, blob_id(&target)))?;
                files += 1;
            }
            tar::EntryType::Link => {
                let p = path.ok_or_else(|| "a link without a name".to_owned())?;
                let target = e
                    .link_name_bytes()
                    .ok_or_else(|| format!("`{p}` is a hard link without a target"))
                    .and_then(|t| member_path(&t))?
                    .ok_or_else(|| format!("`{p}` links to the root"))?;
                let (target_mode, id, size) = *blobs.get(&target).ok_or_else(|| {
                    format!("`{p}` links to `{target}`, which is not a file before it")
                })?;
                // Tar.jl extracts a copy with the link's own mode.
                exec_bits(&p, mode)?;
                let m = file_mode(mode);
                if m != target_mode {
                    return Err(Refused::from(format!(
                        "`{p}` is a hard link whose owner execute bit is not that of `{target}`"
                    )));
                }
                artifacts.note_link(&p);
                // Unpacked as a copy: its bytes count again.
                add_unpacked(&mut unpacked, size)?;
                tree.insert(&p, Node::Blob(m, id))?;
                blobs.insert(p, (m, id, size));
                files += 1;
            }
            other => {
                return Err(Refused::from(format!(
                    "a member of kind {other:?} is neither file, directory nor link"
                )));
            }
        }
        // The directories this member made.
        tree.count(None)?;
        Ok(Go::On)
    })
    .map_err(|e| e.why)?;

    case_twins(&tree.root, &mut Vec::new())?;
    let tree = tree_id(&tree.root).ok_or("the tarball holds no file")?;
    Ok(Walked {
        tree_hash: hex::encode(tree),
        project: julia_project.or(project),
        artifacts,
        files,
        unpacked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_and_order_follow_git() {
        // Ids against git itself: tests/tree_hashes.rs.
        let h = tree_of_files([
            ("a.txt", MODE_FILE, b"x\n".as_slice()),
            ("a/b", MODE_FILE, b"y\n".as_slice()),
        ])
        .unwrap();
        assert_eq!(h.len(), 40);
        // Order is by name with `a/` after `a.txt`; swapping input order
        // gives the same id.
        let h2 = tree_of_files([
            ("a/b", MODE_FILE, b"y\n".as_slice()),
            ("a.txt", MODE_FILE, b"x\n".as_slice()),
        ])
        .unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn paths_that_read_otherwise_are_refused() {
        for bad in ["/x", "a/../b", "a//b", "a/./b", ".git/config", "src/.git"] {
            assert!(member_path(bad.as_bytes()).is_err(), "{bad}");
        }
        for (path, taken) in [
            ("a".repeat(MAX_PATH), true),
            ("a".repeat(MAX_PATH + 1), false),
            ("a/".repeat(MAX_DEPTH), true),
            ("a/".repeat(MAX_DEPTH + 1), false),
        ] {
            assert_eq!(member_path(path.as_bytes()).is_ok(), taken, "{path}");
        }
        assert_eq!(
            member_path(b"./src/A.jl").unwrap().as_deref(),
            Some("src/A.jl")
        );
        assert_eq!(member_path(b"./").unwrap(), None);
        assert_eq!(member_path(b"src/").unwrap().as_deref(), Some("src"));
    }
}

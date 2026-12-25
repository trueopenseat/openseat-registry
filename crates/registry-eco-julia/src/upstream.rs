//! A Pkg server as a proxy's upstream (story 9.2; E09 R5): the General
//! registry served by `pkg.julialang.org`, or any server of the Pkg
//! protocol.
//!
//! Its one index is the registry tarball its `registries` names (the
//! first line: one registry per proxy). Every version the registry lists
//! is observed with what the registry says of it (UUID, tree hash, deps
//! and compat as Pkg reads them, the registry's identity), at
//! `package/{uuid}/{tree hash}`. Artifacts are in no registry: one is
//! observed when it is asked for, as the file of the pseudo-package
//! `artifact-<tree hash>`, at `artifact/{tree hash}`. A fetched file's
//! tree hash is checked against the one it was observed under before it
//! is kept. Pure, as every codec is: the host does the HTTP.

use crate::bounds::{self, over};
use crate::{name, tarball_name, tree};
use registry_repo::types::{
    FetchCheck, FetchRefusal, IndexRedirects, TypeError, UpstreamCodec, UpstreamEntry,
    UpstreamIndex,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io::Read;

/// The largest registry tarball read (General's: 12 MB).
pub const MAX_REGISTRY: u64 = 128 << 20;

/// What reading a registry may take. The figures named are General's of
/// December 2026. An operator raises them all with one setting
/// ([`Limits::within`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The memory the entries of a parsed registry may take, about, in
    /// bytes. A dependency is written once for a range of versions and
    /// kept for each, so a few lines can stand for gigabytes. 0.9 GiB.
    pub kept: usize,
    /// Members of the tarball, and what their data unpacks to: 79 781 and
    /// 30 MB.
    pub members: usize,
    pub unpacked: u64,
    /// The paths of the files read of it, in bytes: 1.4 MB.
    pub paths: usize,
    /// `Registry.toml`, in bytes, parts and tables: 1.4 MB, 377 206 and
    /// 15 088.
    pub registry: usize,
    pub registry_parts: usize,
    pub registry_tables: usize,
    /// One file of a package, the same: 46 KB, 13 948 and 2 376.
    pub file: usize,
    pub file_parts: usize,
    pub file_tables: usize,
    /// What is parsed of packages' files in all, in bytes and parts, a
    /// file counted as often as a package names it: 27 MB and 9.5 million.
    pub parsed: usize,
    pub parsed_parts: usize,
    /// Comparisons of a version with a range, and entries written for one:
    /// 12.2 million.
    pub steps: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            kept: 2 << 30,
            members: 500_000,
            unpacked: 128 << 20,
            paths: 16 << 20,
            registry: 8 << 20,
            registry_parts: 2_000_000,
            registry_tables: 100_000,
            file: 512 << 10,
            file_parts: 100_000,
            file_tables: 16_384,
            parsed: 256 << 20,
            parsed_parts: 64_000_000,
            steps: 100_000_000,
        }
    }
}

impl Limits {
    /// The limits for entries of about `kept` bytes: the others grow as it
    /// does past the default, and never get smaller.
    pub fn within(kept: u64) -> Self {
        let d = Self::default();
        let kept = usize::try_from(kept).unwrap_or(usize::MAX);
        let times = kept.div_ceil(d.kept).max(1);
        let more = |n: usize| n.saturating_mul(times);
        Self {
            kept,
            members: more(d.members),
            unpacked: d.unpacked.saturating_mul(times as u64),
            paths: more(d.paths),
            registry: more(d.registry),
            registry_parts: more(d.registry_parts),
            registry_tables: more(d.registry_tables),
            file: more(d.file),
            file_parts: more(d.file_parts),
            file_tables: more(d.file_tables),
            parsed: more(d.parsed),
            parsed_parts: more(d.parsed_parts),
            steps: more(d.steps),
        }
    }
}

/// What a version and one entry of it take besides their text, about.
const VERSION_SIZE: usize = 2048;
const ENTRY_SIZE: usize = 128;

/// The codec of the `julia` type.
#[derive(Clone, Copy, Debug, Default)]
pub struct PkgServer;

fn bad(m: impl Into<String>) -> TypeError {
    // The message is kept with the proxy: no more of the upstream's text
    // than says what is wrong.
    let m: String = m.into();
    TypeError::new(
        "julia.bad_registry",
        m.chars().take(500).collect::<String>(),
    )
}

/// A registry past one of its [`Limits`].
fn too_large(what: impl std::fmt::Display) -> TypeError {
    bad(format!(
        "the registry is too large: {what} (`[proxy] max_index` raises the limits)"
    ))
}

/// What is still allowed of one registry.
struct Budget {
    limits: Limits,
    parsed: usize,
    parts: usize,
    steps: usize,
    kept: usize,
}

fn spend(left: &mut usize, n: usize, what: &str) -> Result<(), TypeError> {
    *left = left.checked_sub(n).ok_or_else(|| too_large(what))?;
    Ok(())
}

impl Budget {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            parsed: limits.parsed,
            parts: limits.parsed_parts,
            steps: limits.steps,
            kept: limits.kept,
        }
    }

    /// One file of a package, parsed.
    fn parse(&mut self, path: &str, text: &str) -> Result<toml::Table, TypeError> {
        let toml = bounds::Toml::of(text);
        spend(
            &mut self.parsed,
            text.len(),
            "the bytes of its packages' files",
        )?;
        spend(
            &mut self.parts,
            toml.tokens,
            "the parts of its packages' files",
        )?;
        toml.within(bounds::Toml {
            tokens: self.limits.file_parts,
            tables: self.limits.file_tables,
        })
        .map_err(|e| too_large(format!("{path}: {e}")))?;
        bounds::parse(text).map_err(|e| bad(format!("{path}: {e}")))
    }

    fn work(&mut self, n: usize) -> Result<(), TypeError> {
        spend(&mut self.steps, n, "the ranges of its packages' versions")
    }

    fn keep(&mut self, n: usize) -> Result<(), TypeError> {
        spend(
            &mut self.kept,
            n,
            "what it says of every version of its packages",
        )
    }
}

/// A bound of a registry range as Pkg's `VersionBound` reads it: up to
/// three numbers, none (`*` or empty) for no bound.
fn bound(s: &str) -> Option<Vec<u64>> {
    let s = s.trim();
    if s.is_empty() || s == "*" {
        return Some(Vec::new());
    }
    let parts: Vec<u64> = s
        .split('.')
        .map(|p| p.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    (parts.len() <= 3).then_some(parts)
}

/// A registry range key (`"0.3-0.5"`, `"1"`, `"0.2.1-0"`, `"*"`): its low
/// and high bounds. `None` when Pkg would not read it.
pub fn range(key: &str) -> Option<(Vec<u64>, Vec<u64>)> {
    match key.split_once('-') {
        Some((lo, hi)) => Some((bound(lo)?, bound(hi)?)),
        None => {
            let b = bound(key)?;
            Some((b.clone(), b))
        }
    }
}

/// Whether `v` (`major.minor.patch`) is in the range `lo`–`hi`: each
/// bound compares as many components as it has (Pkg's `VersionBound`).
pub fn in_range(v: [u64; 3], (lo, hi): &(Vec<u64>, Vec<u64>)) -> bool {
    v[..lo.len()] >= lo[..] && v[..hi.len()] <= hi[..]
}

/// `major.minor.patch` of a version, ignoring pre-release and build.
fn numbers(v: &str) -> Option<[u64; 3]> {
    let base = name::base_version(v);
    let n: Vec<u64> = base
        .split('.')
        .map(|p| p.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    match n.as_slice() {
        [a, b, c] => Some([*a, *b, *c]),
        _ => None,
    }
}

/// A TOML value as JSON (strings and arrays of strings: compat entries).
fn json_of(v: &toml::Value) -> Value {
    match v {
        toml::Value::String(s) => json!(s),
        toml::Value::Array(a) => Value::Array(a.iter().map(json_of).collect()),
        other => json!(other.to_string()),
    }
}

/// The bytes of a value's text and about what holds it.
fn size_of(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len(),
        Value::Array(a) => a.iter().map(|v| ENTRY_SIZE / 2 + size_of(v)).sum(),
        _ => 0,
    }
}

/// One range-keyed registry file (`Deps.toml`, `Compat.toml`, …)
/// uncompressed: per version, every entry of every range holding it, as
/// Pkg reads the file (a later range's entry replaces an earlier one).
fn uncompress(
    path: &str,
    text: Option<&String>,
    versions: &[(String, [u64; 3])],
    budget: &mut Budget,
) -> Result<BTreeMap<String, Map<String, Value>>, TypeError> {
    let mut out: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let Some(text) = text else {
        return Ok(out);
    };
    for (key, entries) in &budget.parse(path, text)? {
        let Some(r) = range(key) else {
            continue;
        };
        let Some(entries) = entries.as_table() else {
            continue;
        };
        budget.work(versions.len())?;
        let entries: Vec<(&String, Value, usize)> = entries
            .iter()
            .map(|(dep, v)| {
                let v = json_of(v);
                let size = size_of(&v);
                (dep, v, size)
            })
            .collect();
        for (v, n) in versions {
            if in_range(*n, &r) {
                budget.work(entries.len())?;
                let m = out.entry(v.clone()).or_default();
                for (dep, value, size) in &entries {
                    if let Some(was) = m.get_mut(*dep) {
                        budget.keep(size.saturating_sub(size_of(was)))?;
                        *was = value.clone();
                    } else {
                        budget.keep(ENTRY_SIZE + dep.len() + size)?;
                        m.insert((*dep).clone(), value.clone());
                    }
                }
            }
        }
    }
    Ok(out)
}

/// The files a registry is read from.
fn is_read(path: &str) -> bool {
    path == "Registry.toml"
        || path.rsplit_once('/').is_some_and(|(_, f)| {
            matches!(
                f,
                "Versions.toml" | "Deps.toml" | "Compat.toml" | "WeakDeps.toml" | "WeakCompat.toml"
            )
        })
}

/// The text files of a gzipped registry tarball that are read, by path
/// (`./` dropped).
fn unpack(body: &[u8], limits: &Limits) -> Result<BTreeMap<String, String>, TypeError> {
    let mut out = BTreeMap::new();
    let mut paths = 0usize;
    bounds::members(body, limits.members, limits.unpacked, |e| {
        if !matches!(
            e.header().entry_type(),
            tar::EntryType::Regular | tar::EntryType::Continuous
        ) {
            return Ok(());
        }
        let path = String::from_utf8_lossy(&e.path_bytes()).into_owned();
        let path = path.trim_start_matches("./");
        if !is_read(path) {
            return Ok(());
        }
        paths += path.len();
        if path.len() > tree::MAX_PATH || paths > limits.paths {
            return Err(over("the paths of its files"));
        }
        let largest = if path == "Registry.toml" {
            limits.registry
        } else {
            limits.file
        };
        let mut text = Vec::new();
        // One byte more than it may have, whatever its header says.
        e.take(largest as u64 + 1)
            .read_to_end(&mut text)
            .map_err(|e| e.to_string())?;
        if text.len() > largest {
            return Err(over(format!("{path} is of more than {largest} bytes")));
        }
        text.shrink_to_fit();
        if let Ok(text) = String::from_utf8(text) {
            out.insert(path.to_owned(), text);
        }
        Ok(())
    })
    .map_err(|e| {
        if e.limit {
            too_large(e.why)
        } else {
            bad(format!("the registry tarball: {}", e.why))
        }
    })?;
    Ok(out)
}

/// What a registry says of its own identity, as a proxy's registry keeps
/// it: its UUID and name (no `repo`: Pkg must not turn to git past the
/// gate).
fn identity(registry: &toml::Table) -> Result<Value, TypeError> {
    let uuid = registry
        .get("uuid")
        .and_then(toml::Value::as_str)
        .and_then(name::uuid)
        .ok_or_else(|| bad("Registry.toml has no uuid"))?;
    let rname = registry
        .get("name")
        .and_then(toml::Value::as_str)
        .filter(|n| !n.is_empty())
        .ok_or_else(|| bad("Registry.toml has no name"))?;
    // Pkg keeps a registry under `registries/<name>` of the depot: a name
    // is an identifier, never a path (code review 9.2 F368).
    if !name::valid_name(rname) {
        return Err(bad(format!(
            "Registry.toml's name {rname:?} is no registry name"
        )));
    }
    // Its description is left out: it would be stored with every version
    // (General's is 400 bytes, times 176 000 versions).
    Ok(json!({ "uuid": uuid, "name": rname }))
}

/// Parses a registry tarball into the entries of every version it lists.
pub fn parse_registry(body: &[u8]) -> Result<UpstreamIndex, TypeError> {
    parse_registry_pinned(body, None, &Limits::default()).map(|(index, _)| index)
}

/// [`parse_registry`], and the registry's identity as a proxy's sync
/// record keeps it (`{"registry": {"uuid", "name"}}`; code review 9.2
/// F370). `pinned` is the record kept already: a registry of another UUID
/// is refused (`julia.bad_registry`), since a proxy mirrors one registry
/// for good (Pkg keeps a registry by its UUID; mirroring another takes a
/// new proxy). Its name follows the upstream. A registry past `limits` is
/// refused the same way.
pub fn parse_registry_pinned(
    body: &[u8],
    pinned: Option<&Value>,
    limits: &Limits,
) -> Result<(UpstreamIndex, Value), TypeError> {
    let files = unpack(body, limits)?;
    let reg = files
        .get("Registry.toml")
        .ok_or_else(|| bad("the registry tarball has no Registry.toml"))?;
    bounds::Toml::of(reg)
        .within(bounds::Toml {
            tokens: limits.registry_parts,
            tables: limits.registry_tables,
        })
        .map_err(|e| too_large(format!("Registry.toml: {e}")))?;
    let reg = bounds::parse(reg).map_err(|e| bad(format!("Registry.toml: {e}")))?;
    let mut budget = Budget::new(*limits);
    let id = identity(&reg)?;
    if let Some(was) = pinned.and_then(|p| p["registry"]["uuid"].as_str())
        && id["uuid"].as_str() != Some(was)
    {
        return Err(bad(format!(
            "the upstream's registry is {} ({}), not {was}, the one this proxy mirrors: mirroring another registry takes a new proxy",
            id["name"].as_str().unwrap_or_default(),
            id["uuid"].as_str().unwrap_or_default(),
        )));
    }
    let record = json!({ "registry": id });
    let mut out = UpstreamIndex::new();
    let Some(packages) = reg.get("packages").and_then(toml::Value::as_table) else {
        return Ok((out, record));
    };
    for (uuid, p) in packages {
        let (Some(uuid), Some(pname), Some(path)) = (
            name::uuid(uuid),
            p.get("name").and_then(toml::Value::as_str),
            p.get("path").and_then(toml::Value::as_str),
        ) else {
            continue;
        };
        if !name::valid_name(pname) {
            continue;
        }
        let path = path.trim_end_matches('/');
        let file = |f: &str| {
            let path = format!("{path}/{f}");
            let text = files.get(&path);
            (path, text)
        };
        let (path, Some(versions)) = file("Versions.toml") else {
            continue;
        };
        let versions = budget.parse(&path, versions)?;
        let listed: Vec<(String, [u64; 3])> = versions
            .keys()
            .filter_map(|v| numbers(v).map(|n| (v.clone(), n)))
            .filter(|(v, _)| name::upstream_version(v).is_some())
            .collect();
        for (v, _) in &listed {
            budget.keep(VERSION_SIZE + 4 * v.len() + pname.len())?;
        }
        let mut of_versions = |f: &str| {
            let (path, text) = file(f);
            uncompress(&path, text, &listed, &mut budget)
        };
        let deps = of_versions("Deps.toml")?;
        let compat = of_versions("Compat.toml")?;
        let weakdeps = of_versions("WeakDeps.toml")?;
        let weakcompat = of_versions("WeakCompat.toml")?;
        let mut entries = Vec::new();
        for (v, _) in &listed {
            let info = &versions[v];
            let Some(tree) = info
                .get("git-tree-sha1")
                .and_then(toml::Value::as_str)
                .filter(|h| name::tree_hash(h))
            else {
                continue;
            };
            let yanked = info
                .get("yanked")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            let of = |m: &BTreeMap<String, Map<String, Value>>| {
                Value::Object(m.get(v).cloned().unwrap_or_default())
            };
            entries.push(UpstreamEntry {
                version: v.clone(),
                filename: tarball_name(pname, v),
                // Relative to the registry tarball's URL
                // (`{base}/registry/{uuid}/{hash}`).
                url: format!("../../package/{uuid}/{tree}"),
                sha256: None,
                meta: json!({
                    "uuid": uuid,
                    "git_tree_sha1": tree,
                    "deps": of(&deps),
                    "compat": of(&compat),
                    "weakdeps": of(&weakdeps),
                    "weakcompat": of(&weakcompat),
                    "registry": id,
                }),
                size: None,
                yanked: yanked.then(String::new),
                upload_time: None,
                // A pre-release has one; `1.2.3+build-1` is a build
                // (code review 9.2 F371).
                prerelease: name::upstream_version(v).is_some_and(|x| !x.pre.is_empty()),
                facts_extra: BTreeMap::new(),
            });
        }
        if !entries.is_empty() {
            out.insert(pname.to_owned(), entries);
        }
    }
    Ok((out, record))
}

/// How many chunks a tree check queues for its walk before the stream
/// waits for it.
const TREE_CHECK_QUEUE: usize = 64;

/// Checks a fetched tarball's tree hash as it streams in, on a thread of
/// its own (the bytes are hashed as Pkg hashes them, never held whole).
struct TreeCheck {
    tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    walk: Option<std::thread::JoinHandle<Result<String, String>>>,
    want: String,
}

struct ChannelReader {
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
    at: usize,
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.at == self.buf.len() {
            match self.rx.recv() {
                Ok(b) => {
                    self.buf = b;
                    self.at = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len() - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl TreeCheck {
    fn new(want: &str) -> Self {
        // Bounded (code review 9.2 F369): a walk that falls behind holds
        // the stream back rather than queueing the whole file in memory.
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(TREE_CHECK_QUEUE);
        let walk = std::thread::spawn(move || {
            let mut r = ChannelReader {
                rx,
                buf: Vec::new(),
                at: 0,
            };
            let out = tree::walk(&mut r).map(|w| w.tree_hash);
            // Drain what is still sent, so the sender never blocks on us.
            let mut sink = [0u8; 8192];
            while r.read(&mut sink).is_ok_and(|n| n > 0) {}
            out
        });
        Self {
            tx: Some(tx),
            walk: Some(walk),
            want: want.to_owned(),
        }
    }
}

impl FetchCheck for TreeCheck {
    fn update(&mut self, chunk: &[u8]) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(chunk.to_vec());
        }
    }

    /// A tree the walker refuses is [`FetchRefusal::Unaccepted`] (code
    /// review 9.2 F348): `validate` runs the same walker and refuses it
    /// under its own code; only a tree hash that differs is a mismatch.
    fn finish(mut self: Box<Self>) -> Result<(), FetchRefusal> {
        drop(self.tx.take());
        let got = self
            .walk
            .take()
            .ok_or_else(|| FetchRefusal::Unaccepted("no tree hash".to_owned()))?
            .join()
            .map_err(|_| FetchRefusal::Unaccepted("the tree hash failed".to_owned()))?
            .map_err(FetchRefusal::Unaccepted)?;
        if got == self.want {
            Ok(())
        } else {
            Err(FetchRefusal::Mismatch(format!(
                "its tree hash is {got}, the upstream names {}",
                self.want
            )))
        }
    }
}

impl UpstreamCodec for PkgServer {
    /// No package has a document of its own: the registry lists them all.
    fn package_url(&self, base: &str, _package: &str) -> String {
        format!("{base}/registries")
    }

    fn package_urls(&self, _base: &str, _package: &str) -> Vec<String> {
        Vec::new()
    }

    fn parse_package(&self, _package: &str, _body: &[u8]) -> Result<Vec<UpstreamEntry>, TypeError> {
        Ok(Vec::new())
    }

    fn top_url(&self, _base: &str, _n: u32) -> Option<String> {
        None
    }

    fn parse_top(&self, _body: &[u8]) -> Result<Vec<String>, TypeError> {
        Ok(Vec::new())
    }

    fn version_order(&self, a: &str, b: &str) -> std::cmp::Ordering {
        name::compare_upstream(a, b)
    }

    fn index_url(&self, base: &str) -> Option<String> {
        Some(format!("{base}/registries"))
    }

    /// `registries` names the registry tarball to read: its first line,
    /// under the server's base (Pkg builds `$server$line`). How many
    /// registries it names is reported too: a proxy mirrors the first only
    /// (code review 9.2 F364).
    fn index_redirects(&self, url: &str, body: &[u8]) -> Option<IndexRedirects> {
        let base = url.strip_suffix("/registries")?;
        let text = String::from_utf8_lossy(body);
        let lines = || {
            let trimmed = text.lines().map(str::trim);
            trimmed.filter(|l| l.starts_with("/registry/"))
        };
        let listed = lines().count();
        // A `registries` naming no registry (empty, or an error page served
        // as 200) names no index; its body is no registry tarball (code
        // review 9.2 F365).
        let none = IndexRedirects {
            hrefs: Vec::new(),
            listed,
        };
        let Some(line) = lines().next() else {
            return Some(none);
        };
        let mut segs = line.trim_start_matches("/registry/").split('/');
        let (Some(u), Some(h), None) = (segs.next(), segs.next(), segs.next()) else {
            return Some(none);
        };
        if name::uuid(u).is_none() || !name::tree_hash(h) {
            return Some(none);
        }
        Some(IndexRedirects {
            hrefs: vec![format!("{base}{line}")],
            listed,
        })
    }

    fn parse_index(&self, body: &[u8]) -> Result<UpstreamIndex, TypeError> {
        parse_registry(body)
    }

    /// The registry's identity goes with the sync record, and a registry
    /// of another UUID than the one recorded is refused (code review 9.2
    /// F370), as is one past the [`Limits`] of `most`.
    fn parse_index_meta(
        &self,
        _url: &str,
        body: &[u8],
        pinned: Option<&Value>,
        most: u64,
    ) -> Result<(UpstreamIndex, Option<Value>), TypeError> {
        parse_registry_pinned(body, pinned, &Limits::within(most))
            .map(|(index, record)| (index, Some(record)))
    }

    fn max_doc(&self) -> Option<u64> {
        Some(MAX_REGISTRY)
    }

    fn fetch_check(&self, meta: &Value) -> Option<Box<dyn FetchCheck>> {
        let want = meta["git_tree_sha1"]
            .as_str()
            .filter(|h| name::tree_hash(h))?;
        Some(Box::new(TreeCheck::new(want)))
    }

    /// An artifact is named by its tree hash alone.
    fn synthesize(&self, base: &str, package: &str) -> Option<Vec<UpstreamEntry>> {
        let hash = name::artifact_hash(package)?;
        Some(vec![UpstreamEntry {
            version: hash.to_owned(),
            filename: format!("{hash}.tar.gz"),
            url: format!("{base}/artifact/{hash}"),
            sha256: None,
            meta: json!({ "artifact": hash, "git_tree_sha1": hash }),
            size: None,
            yanked: None,
            upload_time: None,
            prerelease: false,
            facts_extra: BTreeMap::new(),
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_read_as_pkg_reads_them() {
        let r = |k: &str, v: [u64; 3]| in_range(v, &range(k).unwrap());
        assert!(r("0.3-0.5", [0, 4, 9]));
        assert!(r("0.3-0.5", [0, 5, 99]));
        assert!(!r("0.3-0.5", [0, 6, 0]));
        assert!(!r("0.3-0.5", [0, 2, 9]));
        assert!(r("1", [1, 9, 9]));
        assert!(!r("1", [2, 0, 0]));
        assert!(r("0.2.1-0", [0, 9, 0]));
        assert!(!r("0.2.1-0", [0, 2, 0]));
        assert!(r("*", [7, 0, 0]));
        assert!(r("0-*", [7, 0, 0]));
        assert!(r("1.2.3", [1, 2, 3]));
        assert!(!r("1.2.3", [1, 2, 4]));
        assert!(range("a-b").is_none());
        assert!(range("1.2.3.4").is_none());
    }

    #[test]
    fn registries_names_its_first_registry_under_the_base() {
        let c = PkgServer;
        let h = "0123456789abcdef0123456789abcdef01234567";
        let body = format!(
            "/registry/23338594-aafe-5451-b93e-139f81909106/{h}\n/registry/11111111-2222-4333-8444-555555555555/{h}\n"
        );
        // Code review 9.2 F364: the first read, both counted.
        assert_eq!(
            c.index_redirects("http://up/x/registries", body.as_bytes()),
            Some(IndexRedirects {
                hrefs: vec![format!(
                    "http://up/x/registry/23338594-aafe-5451-b93e-139f81909106/{h}"
                )],
                listed: 2,
            })
        );
        let hrefs = |b: &[u8]| {
            c.index_redirects("http://up/x/registries", b)
                .map(|r| r.hrefs)
        };
        assert_eq!(hrefs(b"/registry/../../etc\n"), Some(Vec::new()));
        assert_eq!(
            c.index_redirects("http://up/x/other", body.as_bytes()),
            None
        );
        // Code review 9.2 F365: naming no registry is naming no index.
        for none in [&b""[..], b"<html>busy</html>\n"] {
            assert_eq!(hrefs(none), Some(Vec::new()));
        }
    }

    /// Code review 9.2 F369: more chunks than the tree check queues go
    /// through it, a good tree and a bad one alike.
    #[test]
    fn a_tree_check_takes_more_chunks_than_it_queues() {
        let mut x: u64 = 1;
        let noise: String = (0..20_000)
            .map(|_| {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                char::from(b'a' + u8::try_from(x >> 59).unwrap_or(0) % 26)
            })
            .collect();
        let (hash, bytes) =
            crate::fixture::artifact(&[crate::fixture::file("share/big.txt", &noise)]);
        let run = |want: &str| {
            let mut c = PkgServer
                .fetch_check(&json!({ "git_tree_sha1": want }))
                .unwrap();
            for chunk in bytes.chunks(1) {
                c.update(chunk);
            }
            c.finish()
        };
        assert!(bytes.len() > TREE_CHECK_QUEUE * 4);
        assert_eq!(run(&hash), Ok(()));
        assert!(matches!(
            run("0123456789abcdef0123456789abcdef01234567"),
            Err(FetchRefusal::Mismatch(_))
        ));
    }

    /// Code review 9.2 F348: a tree the walker refuses (case twins) is
    /// one this registry does not take, no mismatch of its tree hash.
    #[test]
    fn a_tree_the_walker_refuses_is_unaccepted_not_a_mismatch() {
        let bytes = crate::fixture::tgz(&[
            crate::fixture::file("include/Foo.h", "a\n"),
            crate::fixture::file("include/foo.h", "b\n"),
        ]);
        let mut c = PkgServer
            .fetch_check(&json!({ "git_tree_sha1": "0123456789abcdef0123456789abcdef01234567" }))
            .unwrap();
        c.update(&bytes);
        assert!(
            matches!(c.finish(), Err(FetchRefusal::Unaccepted(_))),
            "a refused tree"
        );
    }

    /// Code review 9.2 F370: the registry's identity is reported for the
    /// sync record, and a registry of another UUID than the one recorded
    /// is refused; another name is taken.
    #[test]
    fn a_proxy_mirrors_the_registry_its_first_sync_recorded() {
        let general = "23338594-aafe-5451-b93e-139f81909106";
        let other = "11111111-2222-4333-8444-555555555555";
        let reg = |name: &str, uuid: &str| {
            registry_of(&[(
                "Registry.toml",
                &format!("name = \"{name}\"\nuuid = \"{uuid}\"\n[packages]\n"),
            )])
        };
        let (_, record) = PkgServer
            .parse_index_meta("u", &reg("General", general), None, 2 << 30)
            .unwrap();
        let record = record.unwrap();
        assert_eq!(
            record,
            json!({ "registry": { "uuid": general, "name": "General" } })
        );
        let e = PkgServer
            .parse_index_meta("u", &reg("General", other), Some(&record), 2 << 30)
            .unwrap_err();
        assert_eq!(e.code, "julia.bad_registry");
        assert!(e.message.contains(other), "{}", e.message);
        let (_, renamed) = PkgServer
            .parse_index_meta("u", &reg("General2", general), Some(&record), 2 << 30)
            .unwrap();
        assert_eq!(renamed.unwrap()["registry"]["name"], "General2");
    }

    fn registry_of(files: &[(&str, &str)]) -> Vec<u8> {
        let files: BTreeMap<String, Vec<u8>> = files
            .iter()
            .map(|(p, t)| ((*p).to_owned(), t.as_bytes().to_vec()))
            .collect();
        crate::render::tarball(&files).unwrap()
    }

    /// Code review 9.2 F368: Pkg makes a registry's name a depot
    /// directory; a name that is no identifier is refused.
    #[test]
    fn a_registry_name_is_an_identifier() {
        let uuid = "23338594-aafe-5451-b93e-139f81909106";
        for bad_name in ["../evil", "a/b", "x\u{1}", "Gen eral"] {
            let reg = format!("name = {bad_name:?}\nuuid = \"{uuid}\"\n[packages]\n");
            let e = parse_registry(&registry_of(&[("Registry.toml", &reg)])).unwrap_err();
            assert_eq!(e.code, "julia.bad_registry", "{bad_name}");
        }
        let reg = format!("name = \"General\"\nuuid = \"{uuid}\"\n[packages]\n");
        assert!(parse_registry(&registry_of(&[("Registry.toml", &reg)])).is_ok());
    }

    /// Code review 9.2 F371: a build whose metadata has a hyphen is no
    /// pre-release; a pre-release is.
    #[test]
    fn a_hyphen_in_build_metadata_is_no_prerelease() {
        let uuid = "23338594-aafe-5451-b93e-139f81909106";
        let pkg = "7876af07-990d-54b4-ab0e-111111111111";
        let reg = format!(
            "name = \"General\"\nuuid = \"{uuid}\"\n[packages]\n\"{pkg}\" = {{ name = \"X\", path = \"X/X\" }}\n"
        );
        let h = "0123456789abcdef0123456789abcdef01234567";
        let versions = format!(
            "[\"1.2.3+build-1\"]\ngit-tree-sha1 = \"{h}\"\n[\"1.2.4-rc.1\"]\ngit-tree-sha1 = \"{h}\"\n"
        );
        let idx = parse_registry(&registry_of(&[
            ("Registry.toml", &reg),
            ("X/X/Versions.toml", &versions),
        ]))
        .unwrap();
        let pre = |v: &str| idx["X"].iter().find(|e| e.version == v).unwrap().prerelease;
        assert!(!pre("1.2.3+build-1"));
        assert!(pre("1.2.4-rc.1"));
    }

    #[test]
    fn artifacts_are_named_by_their_hash() {
        let h = "0123456789abcdef0123456789abcdef01234567";
        let e = PkgServer
            .synthesize("http://up", &name::artifact_package(h))
            .unwrap();
        assert_eq!(e[0].url, format!("http://up/artifact/{h}"));
        assert_eq!(e[0].version, h);
        assert!(PkgServer.synthesize("http://up", "Example").is_none());
    }
}

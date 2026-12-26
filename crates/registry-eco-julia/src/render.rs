//! The registry a hosted `julia` repository serves, rendered from its
//! open files (AD-13): one aggregate part and one alias per version from
//! each package's render, and, from the parts at every root render, the
//! registry tarball (named by its own tree hash) and `registries`.

use crate::name;
use crate::tree;
use registry_repo::types::{
    ALIAS_VARIANT, Doc, MemberFileView, MemberRoot, PART_VARIANT, RenderCtx,
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// The aggregate whose parts the registry is built from: one JSON line
/// per package. Stored, never routed.
pub const PARTS_KEY: &str = "-/julia/registry-parts";
pub const PARTS_TYPE: &str = "application/x-ndjson";
/// The list of the repository's registries (one line).
pub const REGISTRIES_KEY: &str = "registries";
/// Doc keys of registry tarballs and of package aliases.
pub const REGISTRY_KEY: &str = "registry/{uuid}/{hash}";
pub const PACKAGE_KEY: &str = "package/{uuid}/{hash}";
/// How long a registry tarball another has replaced is still served: a
/// client that read `registries` just before the change fetches it.
pub const SUPERSEDED_GRACE_MS: i64 = 10 * 60 * 1000;
/// The namespace of registry UUIDs (a fixed random UUID): a repository's
/// registry UUID is the v5 UUID of its id in it, so it never changes.
pub const REGISTRY_NAMESPACE: &str = "3c0a5e4e-91a4-4d3e-9a6e-0b3f1e6c2d58";

/// The registry UUID of the repository `ctx` renders.
pub fn registry_uuid(ctx: &RenderCtx) -> String {
    name::uuid_v5(REGISTRY_NAMESPACE, &ctx.repo_id)
}

/// A TOML basic string.
/// A TOML key: bare when it may be (every Julia package name, so hosted
/// output is unchanged), else quoted (code review 9.2 F367: a proxy's
/// dependency names are its upstream's table keys, any string).
fn toml_key(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        s.to_owned()
    } else {
        q(s)
    }
}

fn q(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A TOML value of a compat entry (string or array of strings).
fn tv(v: &Value) -> String {
    match v {
        Value::String(s) => q(s),
        Value::Array(a) => format!(
            "[{}]",
            a.iter()
                .filter_map(Value::as_str)
                .map(q)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        _ => q(""),
    }
}

/// One package version as a render reads it from facts.
struct Ver<'a> {
    version: &'a str,
    filename: &'a str,
    tree: &'a str,
    yanked: bool,
    /// Whether the repository has the file. What an upstream lists of a
    /// version that is not fetched has no digest: a Julia registry gives
    /// tree hashes.
    fetched: bool,
    extra: &'a Value,
    uploaded: i64,
}

/// A `Deps.toml`-shaped file: per version, `name = value`; `None` when no
/// version has any. Each version is keyed by its `major.minor.patch`, a
/// range Pkg reads (story 9.2: a proxy's `1.2.3+0` is no range; every
/// build of `1.2.3` reads the same data to Pkg, so they share one key,
/// their entries merged). A hosted version is `major.minor.patch` already.
fn per_version(vers: &[Ver], key: &str, value: impl Fn(&Value) -> String) -> Option<String> {
    let mut keyed: Vec<(String, Map<String, Value>)> = Vec::new();
    for v in vers {
        let Some(m) = v.extra[key].as_object().filter(|m| !m.is_empty()) else {
            continue;
        };
        let base = name::base_version(v.version);
        match keyed.iter_mut().find(|(k, _)| *k == base) {
            Some((_, merged)) => merged.extend(m.clone()),
            None => keyed.push((base, m.clone())),
        }
    }
    let mut out = String::new();
    for (k, m) in &keyed {
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(out, "[{}]", q(k));
        for (n, x) in m {
            let _ = writeln!(out, "{} = {}", toml_key(n), value(x));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// What a render reads of a file: what its upstream said (a proxied
/// file, fetched or not: story 9.2), else its own facts.
fn data(f: &MemberFileView) -> &Value {
    let up = &f.facts["upstream"];
    if up["git_tree_sha1"].is_string() {
        up
    } else {
        &f.facts["extra"]
    }
}

/// The versions of a package that its registry part lists, lowest first,
/// and its UUID: that of its earliest-uploaded file. A version that names
/// another is not listed (Pkg finds a package by UUID: one name, one UUID).
fn listed(files: &[MemberFileView]) -> Option<(String, Vec<Ver<'_>>)> {
    let mut vers: Vec<(Ver, &str)> = files
        .iter()
        .filter_map(|f| {
            let x = data(f);
            Some((
                Ver {
                    version: f.version.as_str(),
                    filename: f.filename.as_str(),
                    tree: x["git_tree_sha1"].as_str()?,
                    yanked: f.yanked,
                    fetched: f.digest.is_some(),
                    extra: x,
                    uploaded: f.uploaded_at.unwrap_or(i64::MAX),
                },
                x["uuid"].as_str()?,
            ))
        })
        .collect();
    let uuid = vers
        .iter()
        .min_by(|a, b| {
            a.0.uploaded
                .cmp(&b.0.uploaded)
                .then_with(|| name::compare_upstream(a.0.version, b.0.version))
        })
        .map(|v| v.1.to_owned())?;
    vers.retain(|v| v.1 == uuid);
    vers.sort_by(|a, b| name::compare_upstream(a.0.version, b.0.version));
    Some((uuid, vers.into_iter().map(|v| v.0).collect()))
}

/// The files that the path `package/<uuid>/<tree hash>` names among a
/// package's, highest version first: one tree can be several versions.
pub fn under_alias(key: &str, files: &[MemberFileView]) -> Vec<(String, String)> {
    let Some((uuid, vers)) = listed(files) else {
        return Vec::new();
    };
    vers.iter()
        .rev()
        .filter(|v| alias_key(&uuid, v.tree) == key)
        .map(|v| (v.version.to_owned(), v.filename.to_owned()))
        .collect()
}

fn alias_key(uuid: &str, tree: &str) -> String {
    format!("package/{uuid}/{tree}")
}

/// A package's docs: its part of the registry, and one alias for each
/// version the repository has the file of (`package/<uuid>/<tree-hash>` →
/// version and file). What a proxy did not fetch has none: its path is
/// found by [`under_alias`] when it is asked for (E09 story 3).
pub fn package(package: &str, files: &[MemberFileView]) -> Vec<Doc> {
    // Story 9.2: an artifact a proxy fetched has a part of its own that
    // no registry lists (so roots do not render it again).
    if let Some(hash) = name::artifact_hash(package) {
        if files.is_empty() {
            return Vec::new();
        }
        return vec![Doc {
            key: PARTS_KEY.to_owned(),
            variant: PART_VARIANT.to_owned(),
            media_type: PARTS_TYPE.to_owned(),
            bytes: json!({ "artifact": hash }).to_string().into_bytes(),
        }];
    }
    let Some((uuid, vers)) = listed(files) else {
        return Vec::new();
    };
    // The registry a proxied package came from (story 9.2).
    let registry = files
        .iter()
        .map(|f| &data(f)["registry"])
        .find(|r| r.is_object())
        .cloned();
    let mut docs = Vec::new();
    for v in vers.iter().filter(|v| v.fetched) {
        docs.push(Doc {
            key: alias_key(&uuid, v.tree),
            variant: ALIAS_VARIANT.to_owned(),
            media_type: "application/json".to_owned(),
            bytes: json!({ "version": v.version, "filename": v.filename })
                .to_string()
                .into_bytes(),
        });
    }
    let mut out: Map<String, Value> = Map::new();
    out.insert(
        "Package.toml".to_owned(),
        json!(format!("name = {}\nuuid = {}\n", q(package), q(&uuid))),
    );
    let mut versions = String::new();
    for v in &vers {
        if !versions.is_empty() {
            versions.push('\n');
        }
        let _ = writeln!(versions, "[{}]", q(v.version));
        let _ = writeln!(versions, "git-tree-sha1 = {}", q(v.tree));
        if v.yanked {
            versions.push_str("yanked = true\n");
        }
    }
    out.insert("Versions.toml".to_owned(), json!(versions));
    let uuid_of = |x: &Value| q(x.as_str().unwrap_or_default());
    for (file, key, f) in [
        ("Deps.toml", "deps", &uuid_of as &dyn Fn(&Value) -> String),
        ("Compat.toml", "compat", &tv),
        ("WeakDeps.toml", "weakdeps", &uuid_of),
        ("WeakCompat.toml", "weakcompat", &tv),
    ] {
        if let Some(text) = per_version(&vers, key, f) {
            out.insert(file.to_owned(), json!(text));
        }
    }
    let first = vers.iter().map(|v| v.uploaded).min().unwrap_or(i64::MAX);
    let mut part = json!({ "name": package, "uuid": uuid, "first": first, "files": out });
    if let Some(r) = registry {
        part["registry"] = r;
    }
    docs.push(Doc {
        key: PARTS_KEY.to_owned(),
        variant: PART_VARIANT.to_owned(),
        media_type: PARTS_TYPE.to_owned(),
        bytes: part.to_string().into_bytes(),
    });
    docs
}

/// The registry name (code review 9.1 F154): the base path's org and
/// repo with every character outside `[A-Za-z0-9_]` folded to `_`, joined
/// by `_`, then `_` and the registry UUID's first 8 hex digits
/// (`acme-data/internal-jl` → `acme_data_internal_jl_1f3a9c2e`). Pkg's REPL
/// takes a registry name only as `\w+` (`registry rm <name>`), and Pkg
/// silently replaces an installed registry of the same name, so the name
/// is a word and the suffix keeps two repositories' apart (`a-b/c` and
/// `a/b-c` fold alike); the UUID, like the suffix, survives a rename.
pub fn registry_name(ctx: &RenderCtx) -> String {
    let fold = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    // A dated view's registry is the live one's as of a day (story 9.2):
    // its name has no date.
    let words: Vec<String> = ctx
        .base_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.split_once('@').map_or(s, |(r, _)| r))
        .map(fold)
        .collect();
    let uuid = registry_uuid(ctx);
    let suffix = &uuid[..8];
    if words.is_empty() {
        format!("registry_{suffix}")
    } else {
        format!("{}_{suffix}", words.join("_"))
    }
}

/// A deterministic `.tar.gz` of `files` (path → bytes), directories
/// first-come, mode 0755 for directories and 0644 for files, time 0.
pub fn tarball(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, String> {
    let gz = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::default());
    let mut b = tar::Builder::new(gz);
    b.mode(tar::HeaderMode::Deterministic);
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    let err = |e: std::io::Error| format!("writing the registry tarball: {e}");
    for (path, bytes) in files {
        let mut prefix = String::new();
        for seg in path
            .split('/')
            .collect::<Vec<_>>()
            .split_last()
            .map_or(&[][..], |(_, d)| d)
        {
            prefix.push_str(seg);
            prefix.push('/');
            if dirs.insert(prefix.clone()) {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Directory);
                h.set_mode(0o755);
                h.set_size(0);
                h.set_mtime(0);
                b.append_data(&mut h, &prefix, std::io::empty())
                    .map_err(err)?;
            }
        }
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_mode(0o644);
        h.set_size(bytes.len() as u64);
        h.set_mtime(0);
        b.append_data(&mut h, path, bytes.as_slice()).map_err(err)?;
    }
    let gz = b.into_inner().map_err(err)?;
    gz.finish().map_err(err)
}

/// A registry's identity: its UUID, name and description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub uuid: String,
    pub name: String,
    pub description: String,
}

impl Identity {
    /// A hosted repository's registry (story 9.1), from its context.
    pub fn hosted(ctx: &RenderCtx) -> Self {
        Self {
            uuid: registry_uuid(ctx),
            name: registry_name(ctx),
            description: format!("OpenSeat Registry {}", ctx.base_path),
        }
    }

    /// The registry a render of `ctx` serves: a proxy's is its
    /// upstream's, as its sync record keeps it (code review 9.2 F370:
    /// pinned at the first sync, whatever its parts say), and `None` until
    /// that sync; any other repository's is its hosted one.
    pub fn of(ctx: &RenderCtx) -> Option<Self> {
        let Some(record) = &ctx.upstream_index else {
            return Some(Self::hosted(ctx));
        };
        let r = &record["registry"];
        let name = r["name"].as_str()?.to_owned();
        Some(Self {
            uuid: name::uuid(r["uuid"].as_str()?)?,
            description: format!("{name}, as OpenSeat Registry {} mirrors it", ctx.base_path),
            name,
        })
    }
}

/// The packages of an aggregate body (one JSON line each), earliest
/// claim first, then by name; an artifact's line is no package.
pub fn parse_parts(parts: &[u8]) -> Result<Vec<Value>, String> {
    let mut pkgs: Vec<Value> = Vec::new();
    for line in parts.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let v: Value = serde_json::from_slice(line).map_err(|e| format!("a registry part: {e}"))?;
        if v.get("artifact").is_some() {
            continue;
        }
        pkgs.push(v);
    }
    pkgs.sort_by(|a, b| {
        a["first"]
            .as_i64()
            .cmp(&b["first"].as_i64())
            .then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
    });
    Ok(pkgs)
}

/// The registry files of the parts (aggregate body: one JSON line per
/// package, in name order): `Registry.toml` and each package's files
/// under `<L>/<Name>/`. A package whose UUID an earlier-published package
/// holds is left out (the earliest claim wins; then by name).
pub fn registry_files(ctx: &RenderCtx, parts: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut pkgs = parse_parts(parts)?;
    let id = Identity::of(ctx).ok_or("a proxy that never synced has no registry")?;
    files_of(&id, pkgs.iter_mut())
}

/// A registry of identity `id` listing `pkgs` (in claim order), whose text
/// it takes out of them.
fn files_of<'a>(
    id: &Identity,
    pkgs: impl Iterator<Item = &'a mut Value>,
) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut files = BTreeMap::new();
    let mut listed: BTreeMap<String, (String, String)> = BTreeMap::new();
    for p in pkgs {
        let of = p["files"].take();
        let (Some(n), Some(u)) = (p["name"].as_str(), p["uuid"].as_str()) else {
            return Err("a registry part without name or uuid".to_owned());
        };
        if listed.contains_key(u) {
            continue;
        }
        let dir = name::registry_path(n);
        if let Value::Object(of) = of {
            for (f, text) in of {
                let text = match text {
                    Value::String(text) => text.into_bytes(),
                    _ => Vec::new(),
                };
                files.insert(format!("{dir}/{f}"), text);
            }
        }
        listed.insert(u.to_owned(), (n.to_owned(), dir));
    }
    let mut reg = String::new();
    let _ = writeln!(reg, "name = {}", q(&id.name));
    let _ = writeln!(reg, "uuid = {}", q(&id.uuid));
    let _ = writeln!(reg, "description = {}", q(&id.description));
    reg.push_str("\n[packages]\n");
    for (u, (n, dir)) in &listed {
        let _ = writeln!(reg, "{} = {{ name = {}, path = {} }}", q(u), q(n), q(dir));
    }
    files.insert("Registry.toml".to_owned(), reg.into_bytes());
    Ok(files)
}

/// The tarball document of a registry and the `registries` line naming it.
fn tarball_doc(id: &Identity, files: &BTreeMap<String, Vec<u8>>) -> Result<(Doc, String), String> {
    let hash = tree::tree_of_files(
        files
            .iter()
            .map(|(p, b)| (p.as_str(), tree::MODE_FILE, b.as_slice())),
    )?;
    Ok((
        Doc {
            key: format!("registry/{}/{hash}", id.uuid),
            variant: registry_repo::DEFAULT_VARIANT.to_owned(),
            media_type: "application/gzip".to_owned(),
            bytes: tarball(files)?,
        },
        format!("/registry/{}/{hash}\n", id.uuid),
    ))
}

fn registries_doc(lines: &str) -> Doc {
    Doc {
        key: REGISTRIES_KEY.to_owned(),
        variant: registry_repo::DEFAULT_VARIANT.to_owned(),
        media_type: "text/plain; charset=utf-8".to_owned(),
        bytes: lines.as_bytes().to_vec(),
    }
}

/// The parts aggregate among assembled documents (empty when none).
fn parts_of(assembled: &[Doc]) -> &[u8] {
    assembled
        .iter()
        .find(|d| d.key == PARTS_KEY && d.variant == registry_repo::DEFAULT_VARIANT)
        .map_or(&[][..], |d| d.bytes.as_slice())
}

/// The root documents derived from the assembled parts: the registry
/// tarball under `registry/<uuid>/<tree-hash>` and `registries` naming it.
/// A proxy that never synced has no registry identity yet (code review 9.2
/// F370): its `registries` names none (a read of it is held for the first
/// sync, then answers that sync's error, before any of this is served).
pub fn derive(ctx: &RenderCtx, assembled: &[Doc]) -> Result<Vec<Doc>, String> {
    let mut pkgs = parse_parts(parts_of(assembled))?;
    let Some(id) = Identity::of(ctx) else {
        return Ok(vec![registries_doc("")]);
    };
    let files = files_of(&id, pkgs.iter_mut())?;
    let (doc, line) = tarball_doc(&id, &files)?;
    Ok(vec![doc, registries_doc(&line)])
}

/// A virtual's root documents (story 9.2; AD-12, code review 9.1 F151):
/// each member's registry under the member's own identity, in member
/// order, never merged. A member's registry leaves out every package
/// whose name or UUID an earlier member holds (lists, or claims with a
/// file in any state but rejected): Pkg merges registries by UUID and
/// takes the highest version, so this is what keeps a public package from
/// standing in for a private one. A member whose registry UUID an earlier
/// member's has is left out (Pkg installs one registry per UUID), and so
/// is a proxy member that never synced: its registry is its upstream's,
/// and a hosted-style one in its place would be the one Pkg keeps (code
/// review 9.2 F342). A synced proxy member is listed under its upstream's
/// identity even when it lists nothing (nothing fetched yet in
/// `scanned_only`, or nothing its allowlists let through; F370): an empty
/// registry under the right UUID is the one Pkg should keep.
pub fn derive_virtual(_ctx: &RenderCtx, members: &[MemberRoot]) -> Result<Vec<Doc>, String> {
    let mut docs = Vec::new();
    let mut lines = String::new();
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut uuids: BTreeSet<String> = BTreeSet::new();
    let mut registries: BTreeSet<String> = BTreeSet::new();
    for m in members {
        let mut pkgs = parse_parts(parts_of(&m.assembled))?;
        // A proxy member's identity is its sync record's; a proxy member
        // without one (never synced) is no registry to list.
        let id = if m.proxy && m.ctx.upstream_index.is_none() {
            None
        } else {
            Identity::of(&m.ctx)
        };
        let kept: Vec<&mut Value> = pkgs
            .iter_mut()
            .filter(|p| {
                let n = p["name"].as_str().unwrap_or_default();
                let u = p["uuid"].as_str().unwrap_or_default();
                !names.contains(n) && !uuids.contains(u)
            })
            .collect();
        if let Some(id) = id
            && registries.insert(id.uuid.clone())
        {
            let files = files_of(&id, kept.into_iter())?;
            let (doc, line) = tarball_doc(&id, &files)?;
            docs.push(doc);
            lines.push_str(&line);
        }
        for p in &pkgs {
            if let Some(n) = p["name"].as_str() {
                names.insert(n.to_owned());
            }
            if let Some(u) = p["uuid"].as_str() {
                uuids.insert(u.to_owned());
            }
        }
        for (n, purl) in &m.claimed {
            names.insert(n.clone());
            if let Some(u) = name::purl_uuid(purl) {
                uuids.insert(u);
            }
        }
    }
    docs.push(registries_doc(&lines));
    Ok(docs)
}

#[cfg(test)]
mod review_tests {
    use super::*;

    /// Code review 9.2 F367: an upstream dependency name that is no bare
    /// key is written quoted, so the file stays the TOML it says.
    #[test]
    fn a_dependency_name_that_is_no_bare_key_is_quoted() {
        let extra = json!({ "deps": { "Good_1": "x", "a\"]\n[\"0.0.1\"]\nb": "y" } });
        let vers = [Ver {
            version: "1.0.0",
            filename: "X-1.0.0.tar.gz",
            tree: "0123456789abcdef0123456789abcdef01234567",
            yanked: false,
            fetched: false,
            extra: &extra,
            uploaded: 0,
        }];
        let text = per_version(&vers, "deps", |v| q(v.as_str().unwrap_or_default())).unwrap();
        let t: toml::Table = text.parse().expect("valid TOML");
        assert_eq!(t.len(), 1, "{text}");
        let deps = t["1.0.0"].as_table().unwrap();
        assert_eq!(deps["Good_1"].as_str(), Some("x"));
        assert_eq!(deps["a\"]\n[\"0.0.1\"]\nb"].as_str(), Some("y"));
        assert!(text.contains("Good_1 = "), "bare as before: {text}");
    }

    /// Code review 9.2 F371: with no upload times (proxied versions not
    /// fetched), the package's UUID is its lowest version's in upstream
    /// order, build versions included.
    #[test]
    fn with_no_upload_times_the_lowest_upstream_version_names_the_uuid() {
        let view = |version: &str, uuid: &str| MemberFileView {
            version: version.into(),
            filename: format!("X-{version}.tar.gz"),
            digest: None,
            size: 0,
            yanked: false,
            facts: json!({ "upstream": { "uuid": uuid,
                "git_tree_sha1": "0123456789abcdef0123456789abcdef01234567" } }),
            uploaded_at: None,
            yank_reason: None,
            yanked_at: None,
            provenance: false,
            tags: Vec::new(),
            deprecated: None,
        };
        let a = "7876af07-990d-54b4-ab0e-111111111111";
        let b = "7876af07-990d-54b4-ab0e-222222222222";
        let files = [view("1.0.0+0", b), view("0.9.0", a)];
        let tree = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            under_alias(&alias_key(a, tree), &files),
            [("0.9.0".to_owned(), "X-0.9.0.tar.gz".to_owned())]
        );
        assert_eq!(under_alias(&alias_key(b, tree), &files), []);
        let docs = package("X", &files);
        assert_eq!(docs.len(), 1, "the part alone");
        assert!(String::from_utf8_lossy(&docs[0].bytes).contains(a));
    }
}

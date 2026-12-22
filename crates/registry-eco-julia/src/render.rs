//! The registry a hosted `julia` repository serves, rendered from its
//! open files (AD-13): one aggregate part and one alias per version from
//! each package's render, and, from the parts at every root render, the
//! registry tarball (named by its own tree hash) and `registries`.

use crate::name;
use crate::tree;
use registry_repo::types::{ALIAS_VARIANT, Doc, MemberFileView, PART_VARIANT, RenderCtx};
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
    extra: &'a Value,
    uploaded: i64,
}

/// A `Deps.toml`-shaped file: per version, `name = value`; `None` when no
/// version has any.
fn per_version(vers: &[Ver], key: &str, value: impl Fn(&Value) -> String) -> Option<String> {
    let mut out = String::new();
    for v in vers {
        let Some(m) = v.extra[key].as_object().filter(|m| !m.is_empty()) else {
            continue;
        };
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(out, "[{}]", q(v.version));
        for (n, x) in m {
            let _ = writeln!(out, "{n} = {}", value(x));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// A package's docs: its part of the registry, and one alias per version
/// (`package/<uuid>/<tree-hash>` → version and file). The package's UUID
/// is its earliest-uploaded file's; a version that names another is left
/// out of both (Pkg finds a package by UUID: one name, one UUID).
pub fn package(package: &str, files: &[MemberFileView]) -> Vec<Doc> {
    let mut vers: Vec<(Ver, &str)> = files
        .iter()
        .filter_map(|f| {
            let x = &f.facts["extra"];
            Some((
                Ver {
                    version: f.version.as_str(),
                    filename: f.filename.as_str(),
                    tree: x["git_tree_sha1"].as_str()?,
                    yanked: f.yanked,
                    extra: x,
                    uploaded: f.uploaded_at.unwrap_or(i64::MAX),
                },
                x["uuid"].as_str()?,
            ))
        })
        .collect();
    let Some(uuid) = vers
        .iter()
        .min_by(|a, b| {
            a.0.uploaded
                .cmp(&b.0.uploaded)
                .then_with(|| name::compare(a.0.version, b.0.version))
        })
        .map(|v| v.1.to_owned())
    else {
        return Vec::new();
    };
    vers.retain(|v| v.1 == uuid);
    vers.sort_by(|a, b| name::compare(a.0.version, b.0.version));
    let vers: Vec<Ver> = vers.into_iter().map(|v| v.0).collect();
    let mut docs = Vec::new();
    for v in &vers {
        docs.push(Doc {
            key: format!("package/{uuid}/{}", v.tree),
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
    let part = json!({ "name": package, "uuid": uuid, "first": first, "files": out });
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
    let words: Vec<String> = ctx
        .base_path
        .split('/')
        .filter(|s| !s.is_empty())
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

/// The registry files of the parts (aggregate body: one JSON line per
/// package, in name order): `Registry.toml` and each package's files
/// under `<L>/<Name>/`. A package whose UUID an earlier-published package
/// holds is left out (the earliest claim wins; then by name).
pub fn registry_files(ctx: &RenderCtx, parts: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut pkgs: Vec<Value> = Vec::new();
    for line in parts.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        pkgs.push(serde_json::from_slice(line).map_err(|e| format!("a registry part: {e}"))?);
    }
    pkgs.sort_by(|a, b| {
        a["first"]
            .as_i64()
            .cmp(&b["first"].as_i64())
            .then_with(|| a["name"].as_str().cmp(&b["name"].as_str()))
    });
    let mut files = BTreeMap::new();
    let mut listed: BTreeMap<String, (String, String)> = BTreeMap::new();
    for p in &pkgs {
        let (Some(n), Some(u)) = (p["name"].as_str(), p["uuid"].as_str()) else {
            return Err("a registry part without name or uuid".to_owned());
        };
        if listed.contains_key(u) {
            continue;
        }
        let dir = name::registry_path(n);
        for (f, text) in p["files"].as_object().into_iter().flatten() {
            files.insert(
                format!("{dir}/{f}"),
                text.as_str().unwrap_or_default().as_bytes().to_vec(),
            );
        }
        listed.insert(u.to_owned(), (n.to_owned(), dir));
    }
    let mut reg = String::new();
    let _ = writeln!(reg, "name = {}", q(&registry_name(ctx)));
    let _ = writeln!(reg, "uuid = {}", q(&registry_uuid(ctx)));
    let _ = writeln!(
        reg,
        "description = {}",
        q(&format!("OpenSeat Registry {}", ctx.base_path))
    );
    reg.push_str("\n[packages]\n");
    for (u, (n, dir)) in &listed {
        let _ = writeln!(reg, "{} = {{ name = {}, path = {} }}", q(u), q(n), q(dir));
    }
    files.insert("Registry.toml".to_owned(), reg.into_bytes());
    Ok(files)
}

/// The root documents derived from the assembled parts: the registry
/// tarball under `registry/<uuid>/<tree-hash>` and `registries` naming it.
pub fn derive(ctx: &RenderCtx, assembled: &[Doc]) -> Result<Vec<Doc>, String> {
    let parts = assembled
        .iter()
        .find(|d| d.key == PARTS_KEY && d.variant == registry_repo::DEFAULT_VARIANT)
        .map_or(&[][..], |d| d.bytes.as_slice());
    let files = registry_files(ctx, parts)?;
    let hash = tree::tree_of_files(
        files
            .iter()
            .map(|(p, b)| (p.as_str(), tree::MODE_FILE, b.as_slice())),
    )?;
    let ruuid = registry_uuid(ctx);
    Ok(vec![
        Doc {
            key: format!("registry/{ruuid}/{hash}"),
            variant: registry_repo::DEFAULT_VARIANT.to_owned(),
            media_type: "application/gzip".to_owned(),
            bytes: tarball(&files)?,
        },
        Doc {
            key: REGISTRIES_KEY.to_owned(),
            variant: registry_repo::DEFAULT_VARIANT.to_owned(),
            media_type: "text/plain; charset=utf-8".to_owned(),
            bytes: format!("/registry/{ruuid}/{hash}\n").into_bytes(),
        },
    ])
}

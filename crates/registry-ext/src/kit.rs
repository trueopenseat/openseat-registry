//! The golden-file kit (ADR-003, epic R6; story 4.3): runs a case through
//! the [`RepoType`] trait, so the same case checks a Starlark type and,
//! through this adapter, a native one; `decide` cases run a policy script.
//! A case's output is canonical JSON: docs carry their body as text (as
//! `body_hex` when the bytes are not UTF-8); refusals compare by code
//! (messages are free text and differ between implementations), and a
//! machine fault is marked so it is never recorded. The SDK (`openseat-registry ext new|golden|check`,
//! conformance/extension-kit/AUTHORING.md) is a thin shell over
//! [`load_dir`], [`outputs`], [`write_golden`], [`check`] and
//! [`new_project`].
//!
//! Case file (`cases.json`): a list of
//! `{name, function, input}` where `function` is `normalise_name`,
//! `validate`, `facts`, `sidecars`, `render_package`, `render_root`,
//! `manifest` (the declared data the host acts on: variants, the redirect
//! flag, sidecars, form fields), `negotiate` (`{accept}`, the variant
//! the host picks from the manifest) or `decide` (input `{ctx}`, for a
//! policy script). An `upload` may give `source` (`client`, the default,
//! or `upstream`); a `render_package` file may give `uploaded_at`,
//! `yank_reason` and `yanked_at`. An `archive`
//! input is `{stub: {name, version, verdict?, scan_delay_ms?, padding?}}`
//! (`padding` empty members before `STUB.toml`),
//! `{entries: [[path, text, kind?], …]}` (`kind` is `dir`, or `hex` for
//! bytes written as hex in `text`), `{zip: [[path, text], …]}` or
//! `{raw: text}`. A stub's `padding` adds that many empty members before
//! `STUB.toml`, `padding_bytes` one member of that many bytes, and
//! `manifest_bytes` pads `STUB.toml` itself with a TOML comment to that
//! size; `tail` appends garbage after the archive's members.

use crate::policy::{Answer, PolicyLimits, PolicyScript};
use crate::{Apis, ExtLimits, Pool, StarlarkType};
use flate2::Compression;
use flate2::write::GzEncoder;
use registry_repo::types::*;
use registry_types::RegistryCode;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// A `.tar.gz` of `entries` (fixed mode and mtime, so bytes are stable).
pub fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
    for (path, data) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(0);
        h.set_cksum();
        b.append_data(&mut h, path, *data).expect("in-memory tar");
    }
    b.into_inner()
        .and_then(|gz| gz.finish())
        .expect("in-memory gzip")
}

/// A `.zip` of `entries`, deflated (fixed time, so bytes are stable).
pub fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (path, data) in entries {
        let mut deflated = flate2::write::DeflateEncoder::new(Vec::new(), Compression::default());
        deflated.write_all(data).expect("in-memory deflate");
        let deflated = deflated.finish().expect("in-memory deflate");
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let offset = out.len() as u32;
        let name = path.as_bytes();
        let common = |b: &mut Vec<u8>| {
            b.extend_from_slice(&20u16.to_le_bytes()); // version needed
            b.extend_from_slice(&0u16.to_le_bytes()); // flags
            b.extend_from_slice(&8u16.to_le_bytes()); // deflate
            b.extend_from_slice(&0u16.to_le_bytes()); // time
            b.extend_from_slice(&0x21u16.to_le_bytes()); // date
            b.extend_from_slice(&crc.sum().to_le_bytes());
            b.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
            b.extend_from_slice(&(data.len() as u32).to_le_bytes());
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&0u16.to_le_bytes()); // extra
        };
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        common(&mut out);
        out.extend_from_slice(name);
        out.extend_from_slice(&deflated);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes()); // made by unix
        common(&mut central);
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal
        let mode: u32 = if path.ends_with('/') {
            0o040_755
        } else {
            0o100_644
        };
        central.extend_from_slice(&(mode << 16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// A `.tar.gz` of `(path, bytes, is_dir)` members.
fn tar_gz_with_dirs(entries: &[(String, Vec<u8>, bool)]) -> Vec<u8> {
    let mut b = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
    for (path, data, dir) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(if *dir {
            tar::EntryType::Directory
        } else {
            tar::EntryType::Regular
        });
        h.set_size(data.len() as u64);
        h.set_mode(if *dir { 0o755 } else { 0o644 });
        h.set_mtime(0);
        h.set_cksum();
        b.append_data(&mut h, path, data.as_slice())
            .expect("in-memory tar");
    }
    b.into_inner()
        .and_then(|gz| gz.finish())
        .expect("in-memory gzip")
}

/// The bytes of a case's `archive` input.
pub fn archive(spec: &Value) -> Vec<u8> {
    if let Some(s) = spec.get("stub") {
        let mut t = toml::Table::new();
        for key in ["name", "version", "verdict"] {
            if let Some(v) = s.get(key).and_then(Value::as_str) {
                t.insert(key.to_owned(), toml::Value::String(v.to_owned()));
            }
        }
        if let Some(d) = s.get("scan_delay_ms").and_then(Value::as_i64) {
            t.insert("scan_delay_ms".to_owned(), toml::Value::Integer(d));
        }
        let mut text = toml::to_string(&t).expect("a table of strings and integers");
        if let Some(n) = s.get("manifest_bytes").and_then(Value::as_u64) {
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            if text.len() + 2 < n {
                text.push('#');
                text.push_str(&"x".repeat(n - text.len() - 2));
                text.push('\n');
            }
        }
        let padding = s.get("padding").and_then(Value::as_u64).unwrap_or(0);
        let mut members: Vec<(String, Vec<u8>, bool)> = (0..padding)
            .map(|i| (format!("pad/{i}"), Vec::new(), false))
            .collect();
        if let Some(n) = s.get("padding_bytes").and_then(Value::as_u64) {
            members.push((
                "pad.bin".to_owned(),
                vec![0u8; usize::try_from(n).unwrap_or(0)],
                false,
            ));
        }
        members.push(("STUB.toml".to_owned(), text.into_bytes(), false));
        members.push(("README".to_owned(), b"a stub package\n".to_vec(), false));
        let mut bytes = tar_gz_with_dirs(&members);
        if let Some(tail) = s.get("tail").and_then(Value::as_str) {
            // Garbage where the end-of-archive blocks were: the stream
            // ends in a corrupt member after STUB.toml.
            let mut plain = Vec::new();
            std::io::Read::read_to_end(
                &mut flate2::read::GzDecoder::new(bytes.as_slice()),
                &mut plain,
            )
            .expect("in-memory gunzip");
            while plain.ends_with(&[0u8; 512]) {
                plain.truncate(plain.len() - 512);
            }
            plain.extend_from_slice(tail.as_bytes());
            plain.resize(plain.len().next_multiple_of(512) + 512, b'z');
            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            std::io::Write::write_all(&mut gz, &plain).expect("in-memory gzip");
            bytes = gz.finish().expect("in-memory gzip");
        }
        return bytes;
    }
    if let Some(e) = spec.get("entries").and_then(Value::as_array) {
        let members: Vec<(String, Vec<u8>, bool)> = e
            .iter()
            .map(|p| {
                let path = p[0].as_str().unwrap_or_default().to_owned();
                let text = p[1].as_str().unwrap_or_default();
                match p.get(2).and_then(Value::as_str) {
                    Some("dir") => (path, Vec::new(), true),
                    Some("hex") => (path, hex::decode(text).expect("hex bytes"), false),
                    _ => (path, text.as_bytes().to_vec(), false),
                }
            })
            .collect();
        return tar_gz_with_dirs(&members);
    }
    if let Some(e) = spec.get("zip").and_then(Value::as_array) {
        let members: Vec<(String, Vec<u8>)> = e
            .iter()
            .map(|p| {
                (
                    p[0].as_str().unwrap_or_default().to_owned(),
                    p[1].as_str().unwrap_or_default().as_bytes().to_vec(),
                )
            })
            .collect();
        let refs: Vec<(&str, &[u8])> = members
            .iter()
            .map(|(p, d)| (p.as_str(), d.as_slice()))
            .collect();
        return zip(&refs);
    }
    spec.get("raw")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .as_bytes()
        .to_vec()
}

/// A refusal compares by code. A fault of the machine rather than the
/// script (a wall clock passed, a full pool) also carries
/// `machine_fault`: it depends on where the kit ran, so `ext golden`
/// refuses to record it and `ext check` fails on it.
fn refusal(e: TypeError) -> Value {
    match e.fault {
        Some(RegistryCode::ExtLimitExceeded | RegistryCode::RequestBusy) => {
            json!({ "err": e.code, "machine_fault": e.message })
        }
        _ => json!({ "err": e.code }),
    }
}

/// A doc as a golden file holds it: its body as text, or, when the bytes
/// are not UTF-8, as `body_hex` (so every byte is compared).
fn doc_json(d: &Doc) -> Value {
    match std::str::from_utf8(&d.bytes) {
        Ok(text) => json!({
            "key": d.key,
            "variant": d.variant,
            "media_type": d.media_type,
            "body": text,
        }),
        Err(_) => json!({
            "key": d.key,
            "variant": d.variant,
            "media_type": d.media_type,
            "body_hex": hex::encode(&d.bytes),
        }),
    }
}

fn docs(r: Result<Vec<Doc>, TypeError>) -> Value {
    match r {
        Ok(docs) => json!({ "ok": docs.iter().map(doc_json).collect::<Vec<_>>() }),
        Err(e) => refusal(e),
    }
}

fn ctx(input: &Value) -> RenderCtx {
    RenderCtx {
        base_path: input["ctx"]["base_path"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        public_url: input["ctx"]["public_url"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        // Native types only; a kit case gives none.
        repo_id: String::new(),
        params: input["ctx"]["params"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
            .collect(),
        upstream_index: None,
    }
}

fn upload(input: &Value) -> UploadInput {
    let u = &input["upload"];
    UploadInput {
        package: u["package"].as_str().unwrap_or_default().to_owned(),
        version: u["version"].as_str().unwrap_or_default().to_owned(),
        filename: u["filename"].as_str().unwrap_or_default().to_owned(),
        size: u["size"].as_u64().unwrap_or(0),
        source: if u["source"] == "upstream" {
            UploadSource::Upstream
        } else {
            UploadSource::Client
        },
        upstream_meta: None,
    }
}

/// The manifest data the host acts on, as JSON.
fn manifest_json(t: &dyn RepoType) -> Value {
    let m = t.manifest();
    let forms: Vec<Value> = t
        .routes()
        .iter()
        .filter_map(|r| match &r.kind {
            RouteKind::FormUpload(f) => Some(json!({
                "pattern": r.pattern, "file": f.file, "package": f.package,
                "version": f.version, "sha256": f.sha256,
                "action": f.action.as_ref().map(|(k, v)| json!({ "field": k, "value": v })),
                "attestations": f.attestations,
            })),
            _ => None,
        })
        .collect();
    json!({
        "variants": m.variants.iter().map(|v| json!({
            "name": v.name, "media_types": v.media_types, "default": v.default,
        })).collect::<Vec<_>>(),
        "default_variant": m.default_variant(),
        "redirect_unnormalised": m.redirect_unnormalised,
        "sidecars": m.sidecars.iter().map(|s| json!({
            "suffix": s.suffix, "media_type": s.media_type,
        })).collect::<Vec<_>>(),
        "form_uploads": forms,
    })
}

fn artifact_json(a: &ValidatedArtifact) -> Value {
    json!({
        "package": a.package, "version": a.version, "filename": a.filename,
        "media_type": a.media_type, "purl": a.purl,
    })
}

/// Runs one case through `t`; the output a golden file holds.
pub fn run(t: &dyn RepoType, case: &Value) -> Value {
    let input = &case["input"];
    match case["function"].as_str().unwrap_or_default() {
        "normalise_name" => match t.normalise_name(input["raw"].as_str().unwrap_or_default()) {
            Ok(n) => json!({ "ok": n }),
            Err(e) => refusal(e),
        },
        "manifest" => json!({ "ok": manifest_json(t) }),
        "negotiate" => match t.manifest().negotiate(input["accept"].as_str()) {
            Ok(v) => json!({ "ok": v }),
            Err(na) => json!({ "err": "request.not_acceptable", "available": na.available }),
        },
        "sidecars" => {
            let a = ArchiveReader::from_bytes(archive(&input["archive"]));
            let got = t.validate(&upload(input), &a).and_then(|v| {
                let mut all = v.sidecars.clone();
                all.extend(t.sidecars(&v, &a)?);
                Ok(all)
            });
            match got {
                Ok(all) => json!({ "ok": all.iter().map(|s| json!({
                    "suffix": s.suffix, "media_type": s.media_type,
                    "body": String::from_utf8_lossy(&s.bytes),
                })).collect::<Vec<_>>() }),
                Err(e) => refusal(e),
            }
        }
        "validate" => {
            let a = ArchiveReader::from_bytes(archive(&input["archive"]));
            match t.validate(&upload(input), &a) {
                Ok(v) => json!({ "ok": artifact_json(&v) }),
                Err(e) => refusal(e),
            }
        }
        "facts" => {
            let a = ArchiveReader::from_bytes(archive(&input["archive"]));
            match t.validate(&upload(input), &a).and_then(|v| t.facts(&v, &a)) {
                Ok(f) => json!({ "ok": f }),
                Err(e) => refusal(e),
            }
        }
        "render_package" => {
            let files: Vec<MemberFileView> = input["files"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|f| MemberFileView {
                    version: f["version"].as_str().unwrap_or_default().to_owned(),
                    filename: f["filename"].as_str().unwrap_or_default().to_owned(),
                    digest: f["sha256"]
                        .as_str()
                        .and_then(registry_types::Digest::from_hex),
                    size: f["size"].as_i64().unwrap_or(0),
                    yanked: f["yanked"].as_bool().unwrap_or(false),
                    facts: f.get("facts").cloned().unwrap_or(json!({})),
                    uploaded_at: f["uploaded_at"].as_i64(),
                    yank_reason: f["yank_reason"].as_str().map(str::to_owned),
                    yanked_at: f["yanked_at"].as_i64(),
                    provenance: f["provenance"].as_bool().unwrap_or(false),
                    tags: Vec::new(),
                    deprecated: None,
                })
                .collect();
            docs(t.render_package(
                &ctx(input),
                input["package"].as_str().unwrap_or_default(),
                &files,
            ))
        }
        "render_root" => {
            let names: Vec<String> = input["names"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str().map(str::to_owned))
                .collect();
            docs(t.render_root(&ctx(input), &names))
        }
        other => json!({ "err": format!("kit: unknown function {other}") }),
    }
}

/// Runs each case of `cases` (a JSON list) through `t`: name → output.
pub fn run_all(t: &dyn RepoType, cases: &Value) -> Vec<(String, Value)> {
    cases
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| (c["name"].as_str().unwrap_or_default().to_owned(), run(t, c)))
        .collect()
}

/// Runs one `decide` case through a policy script.
pub fn run_policy(p: &PolicyScript, case: &Value) -> Value {
    match case["function"].as_str().unwrap_or_default() {
        "decide" => match p.decide(case["input"]["ctx"].clone()) {
            Ok(Answer::Allow) => json!({ "ok": "allow" }),
            Ok(Answer::Deny) => json!({ "ok": "deny" }),
            Ok(Answer::NeedsReview) => json!({ "ok": "needs_review" }),
            Err(f) if f.transient => json!({ "err": f.code.as_str(), "machine_fault": f.message }),
            Err(f) => json!({ "err": f.code.as_str() }),
        },
        other => json!({ "err": format!("kit: a policy script has no function {other}") }),
    }
}

/// What the kit checks: a repository type (Starlark, or native through
/// the [`RepoType`] adapter) or a `decide()` policy script.
pub enum Subject {
    Type(Box<dyn RepoType>),
    Policy(Box<PolicyScript>),
}

impl Subject {
    /// The script digest (`sha256:<hex>`), `None` for a native type.
    pub fn digest(&self) -> Option<String> {
        match self {
            Subject::Type(t) => t.script_digest().map(str::to_owned),
            Subject::Policy(p) => Some(p.digest().to_owned()),
        }
    }
}

/// A type directory as the SDK lays it out: one script (`*.star`),
/// `cases.json`, and `golden/<case>.json`.
pub struct KitDir {
    pub script: PathBuf,
    pub cases: Value,
    pub golden: PathBuf,
}

/// Reads the type directory `dir`. `script` names the script when the
/// directory holds more than one `.star` file.
pub fn load_dir(dir: &Path, script: Option<&Path>) -> Result<KitDir, String> {
    let script = match script {
        Some(s) if s.is_absolute() => s.to_owned(),
        Some(s) => dir.join(s),
        None => {
            let mut stars: Vec<PathBuf> = std::fs::read_dir(dir)
                .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "star") && p.is_file())
                .collect();
            stars.sort();
            match stars.as_slice() {
                [one] => one.clone(),
                [] => return Err(format!("{} holds no .star script", dir.display())),
                _ => {
                    return Err(format!(
                        "{} holds several .star scripts; name one with --script",
                        dir.display()
                    ));
                }
            }
        }
    };
    let path = dir.join("cases.json");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let cases: Value =
        serde_json::from_str(&text).map_err(|e| format!("{} is not JSON: {e}", path.display()))?;
    let list = cases
        .as_array()
        .ok_or_else(|| format!("{} must be a list of cases", path.display()))?;
    if list.is_empty() {
        return Err(format!("{} has no case", path.display()));
    }
    const TYPE_FUNCTIONS: &[&str] = &[
        "normalise_name",
        "validate",
        "facts",
        "sidecars",
        "render_package",
        "render_root",
        "manifest",
        "negotiate",
    ];
    let decide = list.iter().filter(|c| c["function"] == "decide").count();
    if decide != 0 && decide != list.len() {
        return Err(format!(
            "{}: `decide` cases check a policy script; they cannot share a project with a type's cases",
            path.display()
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for c in list {
        let function = c["function"].as_str().unwrap_or_default();
        if function != "decide" && !TYPE_FUNCTIONS.contains(&function) {
            return Err(format!(
                "case `{}`: `{function}` is not one of decide, {}",
                c["name"].as_str().unwrap_or_default(),
                TYPE_FUNCTIONS.join(", ")
            ));
        }
        let name = c["name"].as_str().unwrap_or_default();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
            || name.starts_with('.')
        {
            return Err(format!(
                "case `{name}`: a case name is letters, digits, `-`, `_` and `.`"
            ));
        }
        // Golden files are named after cases, and some filesystems
        // (macOS, Windows) fold case: `A` and `a` would share one file.
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(format!(
                "case `{name}` is named twice (case names differ by more than letter case)"
            ));
        }
        archive_input(&c["input"]["archive"]).map_err(|e| format!("case `{name}`: {e}"))?;
    }
    Ok(KitDir {
        script,
        cases,
        golden: dir.join("golden"),
    })
}

/// Checks a case's `archive` input before [`archive`] builds it: hex that
/// decodes, and sizes that stay within what the host's own bounds need
/// to be passed (so a case cannot make the kit allocate without bound).
fn archive_input(spec: &Value) -> Result<(), String> {
    const MAX_PADDING: u64 = 2 * crate::MAX_ENTRIES as u64;
    const MAX_BYTES: u64 = crate::MAX_UNPACKED + crate::MAX_READ;
    if let Some(s) = spec.get("stub") {
        for (key, max) in [
            ("padding", MAX_PADDING),
            ("padding_bytes", MAX_BYTES),
            ("manifest_bytes", MAX_BYTES),
        ] {
            if let Some(v) = s.get(key)
                && !v.as_u64().is_some_and(|n| n <= max)
            {
                return Err(format!(
                    "archive stub `{key}` must be a whole number up to {max}"
                ));
            }
        }
    }
    for e in spec
        .get("entries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if e.get(2).and_then(Value::as_str) == Some("hex")
            && hex::decode(e[1].as_str().unwrap_or_default()).is_err()
        {
            return Err(format!(
                "archive entry `{}` is not hex",
                e[0].as_str().unwrap_or_default()
            ));
        }
    }
    Ok(())
}

/// Loads `script` as the subject of `cases`: a policy script when every
/// case is a `decide` case, else a repository type. `apis` is the host's
/// range (the release host's in the SDK; the kit's tests run others).
pub fn load_subject(script: &Path, cases: &Value, apis: Apis) -> Result<Subject, String> {
    let text = std::fs::read_to_string(script)
        .map_err(|e| format!("cannot read {}: {e}", script.display()))?;
    let file_name = script.file_name().map_or_else(
        || "type.star".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let all_decide = cases
        .as_array()
        .is_some_and(|c| !c.is_empty() && c.iter().all(|c| c["function"] == "decide"));
    if all_decide {
        PolicyScript::load_at(&Pool::shared(), &text, PolicyLimits::default(), apis)
            .map(|p| Subject::Policy(Box::new(p)))
            .map_err(|e| format!("{file_name}: {e}"))
    } else {
        StarlarkType::try_load_at(
            &Pool::shared(),
            &file_name,
            &text,
            ExtLimits::default(),
            apis,
        )
        .map(|t| Subject::Type(Box::new(t)))
        .map_err(|e| format!("{file_name}: {}", e.message))
    }
}

/// Each case's output: name → output.
pub fn outputs(subject: &Subject, cases: &Value) -> Vec<(String, Value)> {
    match subject {
        Subject::Type(t) => run_all(t.as_ref(), cases),
        Subject::Policy(p) => cases
            .as_array()
            .into_iter()
            .flatten()
            .map(|c| {
                (
                    c["name"].as_str().unwrap_or_default().to_owned(),
                    run_policy(p, c),
                )
            })
            .collect(),
    }
}

fn golden_text(v: &Value) -> String {
    let mut text = serde_json::to_string_pretty(v).expect("JSON values serialise");
    text.push('\n');
    text
}

/// Whether `path` is a symbolic link (false when it does not exist).
fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// Writes each output as `golden/<case>.json` and removes golden files no
/// case names. Review the diff before committing it: the golden files are
/// the type's contract. A project may come from anyone, so nothing is
/// written or removed through a symbolic link (`golden/` itself or a file
/// in it), and an output that is a machine fault is not recorded.
pub fn write_golden(golden: &Path, outputs: &[(String, Value)]) -> Result<(), String> {
    for (name, out) in outputs {
        if let Some(m) = out.get("machine_fault") {
            return Err(format!(
                "case `{name}`: the machine failed, not the script ({}: {}); nothing written, run again",
                out["err"].as_str().unwrap_or_default(),
                m.as_str().unwrap_or_default()
            ));
        }
    }
    if is_symlink(golden) {
        return Err(format!(
            "{} is a symbolic link; golden files are written only into a real directory",
            golden.display()
        ));
    }
    std::fs::create_dir_all(golden)
        .map_err(|e| format!("cannot create {}: {e}", golden.display()))?;
    let targets: Vec<(PathBuf, String)> = outputs
        .iter()
        .map(|(name, out)| (golden.join(format!("{name}.json")), golden_text(out)))
        .collect();
    let orphans: Vec<PathBuf> = golden_files(golden)?
        .into_iter()
        .filter(|f| !outputs.iter().any(|(n, _)| format!("{n}.json") == *f))
        .map(|f| golden.join(f))
        .collect();
    for path in targets.iter().map(|(p, _)| p).chain(&orphans) {
        if is_symlink(path) {
            return Err(format!(
                "{} is a symbolic link; nothing written",
                path.display()
            ));
        }
    }
    for (path, text) in &targets {
        std::fs::write(path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    for path in orphans.iter().filter(|p| p.is_file()) {
        std::fs::remove_file(path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
    }
    Ok(())
}

fn golden_files(golden: &Path) -> Result<Vec<String>, String> {
    if !golden.exists() {
        return Ok(Vec::new());
    }
    let mut names: Vec<String> = std::fs::read_dir(golden)
        .map_err(|e| format!("cannot read {}: {e}", golden.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .collect();
    names.sort();
    Ok(names)
}

/// The result of a kit run.
#[derive(Debug, Default)]
pub struct Report {
    /// Cases whose output equals its golden file.
    pub passed: Vec<String>,
    /// One line per problem, naming the case (and the doc, for a render).
    pub failures: Vec<String>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.failures.is_empty()
    }

    pub fn to_json(&self) -> Value {
        json!({ "passed": self.passed, "failures": self.failures, "ok": self.ok() })
    }
}

/// Compares `outputs` with the golden files under `golden`: a case
/// without a file, a file without a case and every difference fail.
pub fn check(golden: &Path, outputs: &[(String, Value)]) -> Report {
    let mut report = Report::default();
    match golden_files(golden) {
        Ok(files) => {
            for f in &files {
                if !outputs.iter().any(|(n, _)| format!("{n}.json") == *f) {
                    report
                        .failures
                        .push(format!("golden/{f}: no case of cases.json has this name"));
                }
            }
        }
        Err(e) => report.failures.push(e),
    }
    for (name, got) in outputs {
        let path = golden.join(format!("{name}.json"));
        let expected: Value = match std::fs::read_to_string(&path) {
            Ok(t) => match serde_json::from_str(&t) {
                Ok(v) => v,
                Err(e) => {
                    report.failures.push(format!(
                        "case `{name}`: golden/{name}.json is not JSON: {e}"
                    ));
                    continue;
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                report.failures.push(format!(
                    "case `{name}`: golden/{name}.json is missing; run `openseat-registry ext golden`"
                ));
                continue;
            }
            Err(e) => {
                report.failures.push(format!(
                    "case `{name}`: cannot read golden/{name}.json: {e}"
                ));
                continue;
            }
        };
        let problems = diff(name, &expected, got);
        if problems.is_empty() {
            report.passed.push(name.clone());
        } else {
            report.failures.extend(problems);
        }
    }
    report
}

/// The first place `a` and `b` differ, with some context.
fn first_difference(a: &str, b: &str) -> String {
    let at = a
        .char_indices()
        .zip(b.chars())
        .find(|((_, x), y)| x != y)
        .map_or(a.len().min(b.len()), |((i, _), _)| i);
    let start = a[..at].char_indices().rev().nth(29).map_or(0, |(i, _)| i);
    let tail = |s: &str| -> String {
        let s = s.get(start..).unwrap_or_default();
        s.chars().take(80).collect()
    };
    let line = a[..at].matches('\n').count() + 1;
    let line_of = |s: &str| -> String {
        let from = s[..at.min(s.len())].rfind('\n').map_or(0, |i| i + 1);
        s.get(from..)
            .unwrap_or_default()
            .lines()
            .next()
            .unwrap_or_default()
            .chars()
            .take(120)
            .collect()
    };
    format!(
        "at line {line} (byte {at}): expected line {:?}, got {:?} (…{:?}… / …{:?}…)",
        line_of(a),
        line_of(b),
        tail(a),
        tail(b)
    )
}

fn doc_list(v: &Value) -> Option<Vec<(String, String, &Value)>> {
    v["ok"].as_array().map(|docs| {
        docs.iter()
            .map(|d| {
                (
                    d["key"].as_str().unwrap_or_default().to_owned(),
                    d["variant"].as_str().unwrap_or_default().to_owned(),
                    d,
                )
            })
            .collect()
    })
}

/// How `got` differs from `expected` for case `name`; renders are compared
/// doc by doc, so a failure names the doc.
pub fn diff(name: &str, expected: &Value, got: &Value) -> Vec<String> {
    if expected == got {
        return Vec::new();
    }
    let (Some(want), Some(have)) = (doc_list(expected), doc_list(got)) else {
        return vec![format!("case `{name}`: expected {expected}, got {got}")];
    };
    if !want.iter().chain(&have).all(|(_, _, d)| d.is_object()) {
        return vec![format!("case `{name}`: expected {expected}, got {got}")];
    }
    let mut out = Vec::new();
    for (key, variant, w) in &want {
        let Some((_, _, h)) = have.iter().find(|(k, v, _)| k == key && v == variant) else {
            out.push(format!(
                "case `{name}`: doc `{key}` (variant {variant}) is missing from the output"
            ));
            continue;
        };
        if w["media_type"] != h["media_type"] {
            out.push(format!(
                "case `{name}`: doc `{key}` (variant {variant}): media type expected {}, got {}",
                w["media_type"], h["media_type"]
            ));
        }
        if w["body_hex"] != h["body_hex"] {
            out.push(format!(
                "case `{name}`: doc `{key}` (variant {variant}): bytes differ (body_hex)"
            ));
        }
        let (wb, hb) = (
            w["body"].as_str().unwrap_or_default(),
            h["body"].as_str().unwrap_or_default(),
        );
        if wb != hb {
            out.push(format!(
                "case `{name}`: doc `{key}` (variant {variant}): body differs {}",
                first_difference(wb, hb)
            ));
        }
    }
    for (key, variant, _) in &have {
        if !want.iter().any(|(k, v, _)| k == key && v == variant) {
            out.push(format!(
                "case `{name}`: doc `{key}` (variant {variant}) is not in the golden file"
            ));
        }
    }
    if out.is_empty() {
        // Same docs, another order.
        out.push(format!(
            "case `{name}`: the docs are in another order: expected {expected}, got {got}"
        ));
    }
    out
}

/// The authoring guide the SDK ships.
pub const AUTHORING: &str = include_str!("../../../conformance/extension-kit/AUTHORING.md");
const TEMPLATE_SCRIPT: &str = include_str!("../../../conformance/extension-kit/template/type.star");
const TEMPLATE_CASES: &str = include_str!("../../../conformance/extension-kit/template/cases.json");
const TEMPLATE_PLACEHOLDER: &str = "__TYPE__";

/// Starts a type project in `dir` (created if missing, else empty): a
/// working script for type `type_name`, its cases and the authoring
/// guide. `golden/` is left to `ext golden`. Returns the files written.
pub fn new_project(dir: &Path, type_name: &str) -> Result<Vec<PathBuf>, String> {
    if type_name.is_empty()
        || type_name.len() > 32
        || !type_name.as_bytes()[0].is_ascii_lowercase()
        || !type_name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!(
            "`{type_name}` is not a type name: lowercase letters, digits and `-`, a letter first, at most 32"
        ));
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    // A fresh repository (`.git`, `.gitignore`) counts as empty: the
    // project's own files are none of these.
    if std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .any(|e| !e.file_name().to_string_lossy().starts_with('.'))
    {
        return Err(format!(
            "{} is not empty (files other than dot-files)",
            dir.display()
        ));
    }
    let files = [
        (
            format!("{type_name}.star"),
            TEMPLATE_SCRIPT.replace(TEMPLATE_PLACEHOLDER, type_name),
        ),
        (
            "cases.json".to_owned(),
            TEMPLATE_CASES.replace(TEMPLATE_PLACEHOLDER, type_name),
        ),
        ("AUTHORING.md".to_owned(), AUTHORING.to_owned()),
    ];
    let mut written = Vec::new();
    for (name, text) in files {
        let path = dir.join(name);
        std::fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        written.push(path);
    }
    Ok(written)
}

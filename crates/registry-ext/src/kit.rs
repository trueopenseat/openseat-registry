//! The golden-file kit prototype (ADR-003, epic R6): runs a case through
//! the [`RepoType`] trait, so the same case checks a Starlark type and,
//! through this adapter, a native one. A case's output is canonical JSON:
//! docs carry their body as text; refusals compare by code (messages are
//! free text and differ between implementations).
//!
//! Case file (`cases.json`): a list of
//! `{name, function, input}` where `function` is `normalise_name`,
//! `validate`, `facts`, `sidecars`, `render_package`, `render_root`,
//! `manifest` (the declared data the host acts on: variants, the redirect
//! flag, sidecars, form fields) or `negotiate` (`{accept}`, the variant
//! the host picks from the manifest). An `upload` may give `source`
//! (`client`, the default, or `upstream`); a `render_package` file may
//! give `uploaded_at` and `yank_reason`. An `archive`
//! input is `{stub: {name, version, verdict?, scan_delay_ms?, padding?}}`
//! (`padding` empty members before `STUB.toml`),
//! `{entries: [[path, text, kind?], …]}` (`kind` is `dir`, or `hex` for
//! bytes written as hex in `text`), `{zip: [[path, text], …]}` or
//! `{raw: text}`. A stub's `padding` adds that many empty members before
//! `STUB.toml`, `padding_bytes` one member of that many bytes, and
//! `manifest_bytes` pads `STUB.toml` itself with a TOML comment to that
//! size; `tail` appends garbage after the archive's members.

use flate2::Compression;
use flate2::write::GzEncoder;
use registry_repo::types::*;
use serde_json::{Value, json};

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

fn refusal(e: TypeError) -> Value {
    json!({ "err": e.code })
}

fn docs(r: Result<Vec<Doc>, TypeError>) -> Value {
    match r {
        Ok(docs) => json!({ "ok": docs.iter().map(|d| json!({
            "key": d.key,
            "variant": d.variant,
            "media_type": d.media_type,
            "body": String::from_utf8_lossy(&d.bytes),
        })).collect::<Vec<_>>() }),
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

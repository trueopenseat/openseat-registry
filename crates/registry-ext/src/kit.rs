//! The golden-file kit prototype (ADR-003, epic R6): runs a case through
//! the [`RepoType`] trait, so the same case checks a Starlark type and,
//! through this adapter, a native one. A case's output is canonical JSON:
//! docs carry their body as text; refusals compare by code (messages are
//! free text and differ between implementations).
//!
//! Case file (`cases.json`): a list of
//! `{name, function, input}` where `function` is `normalise_name`,
//! `validate`, `facts`, `render_package` or `render_root`. An `archive`
//! input is `{stub: {name, version, verdict?, scan_delay_ms?, padding?}}`
//! (`padding` empty members before `STUB.toml`),
//! `{entries: [[path, text, kind?], …]}` (`kind` is `dir`, or `hex` for
//! bytes written as hex in `text`) or `{raw: text}`.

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
        let text = toml::to_string(&t).expect("a table of strings and integers");
        let padding = s.get("padding").and_then(Value::as_u64).unwrap_or(0);
        let mut members: Vec<(String, Vec<u8>, bool)> = (0..padding)
            .map(|i| (format!("pad/{i}"), Vec::new(), false))
            .collect();
        members.push(("STUB.toml".to_owned(), text.into_bytes(), false));
        members.push(("README".to_owned(), b"a stub package\n".to_vec(), false));
        return tar_gz_with_dirs(&members);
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
    }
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
        "validate" => {
            let bytes = archive(&input["archive"]);
            match t.validate(&upload(input), &BytesArchive(&bytes)) {
                Ok(a) => json!({ "ok": artifact_json(&a) }),
                Err(e) => refusal(e),
            }
        }
        "facts" => {
            let bytes = archive(&input["archive"]);
            match t.validate(&upload(input), &BytesArchive(&bytes)) {
                Ok(a) => json!({ "ok": t.facts(&a, &BytesArchive(&bytes)) }),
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
                        .and_then(registry_types::Digest::from_hex)
                        .unwrap_or_else(|| registry_types::Digest::from_bytes([0; 32])),
                    size: f["size"].as_i64().unwrap_or(0),
                    yanked: f["yanked"].as_bool().unwrap_or(false),
                    facts: f.get("facts").cloned().unwrap_or(json!({})),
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

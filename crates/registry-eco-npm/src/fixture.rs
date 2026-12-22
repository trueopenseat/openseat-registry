//! Tarball builders for tests: small, valid npm packages that npm, pnpm
//! and yarn install. Never part of a release build's behaviour.

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};

/// A gzipped tar of `members` (path, bytes), in order, mode 0644.
pub fn tgz(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut b = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
    for (path, data) in members {
        let mut h = tar::Header::new_ustar();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(499_162_500);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_path(path).unwrap();
        h.set_cksum();
        b.append(&h, data.as_slice()).unwrap();
    }
    b.into_inner().unwrap().finish().unwrap()
}

/// A gzipped tar of one member of `n` zero bytes, written as it streams
/// (a gzip bomb for the inflate limit).
pub fn tgz_zeros(path: &str, n: u64) -> Vec<u8> {
    use std::io::Read;
    let mut b = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let mut h = tar::Header::new_ustar();
    h.set_size(n);
    h.set_mode(0o644);
    h.set_entry_type(tar::EntryType::Regular);
    h.set_path(path).unwrap();
    h.set_cksum();
    b.append(&h, std::io::repeat(0).take(n)).unwrap();
    b.into_inner().unwrap().finish().unwrap()
}

/// A package to build.
#[derive(Clone, Debug)]
pub struct Pkg {
    pub name: String,
    pub version: String,
    pub description: String,
    pub keywords: Vec<String>,
    /// `dependencies`: name → range.
    pub dependencies: Vec<(String, String)>,
    /// Extra text in `index.js`, to make other bytes of the same version.
    pub payload: String,
    /// Fields merged into `package.json` last.
    pub extra: Value,
}

impl Pkg {
    pub fn new(name: &str, version: &str) -> Self {
        Self {
            name: name.to_owned(),
            version: version.to_owned(),
            description: format!("{name} for tests"),
            keywords: Vec::new(),
            dependencies: Vec::new(),
            payload: String::new(),
            extra: json!({}),
        }
    }

    pub fn description(mut self, d: &str) -> Self {
        self.description = d.to_owned();
        self
    }

    pub fn keywords(mut self, k: &[&str]) -> Self {
        self.keywords = k.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    pub fn dep(mut self, name: &str, range: &str) -> Self {
        self.dependencies.push((name.to_owned(), range.to_owned()));
        self
    }

    pub fn payload(mut self, p: &str) -> Self {
        self.payload = p.to_owned();
        self
    }

    pub fn extra(mut self, v: Value) -> Self {
        self.extra = v;
        self
    }

    /// `package.json` as packed.
    pub fn manifest(&self) -> Value {
        let mut m = json!({
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "main": "index.js",
            "license": "MIT",
        });
        if !self.keywords.is_empty() {
            m["keywords"] = json!(self.keywords);
        }
        if !self.dependencies.is_empty() {
            m["dependencies"] = Value::Object(
                self.dependencies
                    .iter()
                    .map(|(n, r)| (n.clone(), json!(r)))
                    .collect(),
            );
        }
        if let (Some(m), Some(e)) = (m.as_object_mut(), self.extra.as_object()) {
            for (k, v) in e {
                m.insert(k.clone(), v.clone());
            }
        }
        m
    }

    /// The tarball's file name: `{basename}-{version}.tgz`.
    pub fn filename(&self) -> String {
        crate::name::tarball_name(&self.name, &self.version)
    }

    /// The tarball npm would pack.
    pub fn tarball(&self) -> Vec<u8> {
        let index = format!(
            "module.exports = {{ name: {:?}, version: {:?} }};\n// {}\n",
            self.name, self.version, self.payload
        );
        tgz(&[
            (
                "package/package.json",
                serde_json::to_vec_pretty(&self.manifest()).unwrap(),
            ),
            ("package/index.js", index.into_bytes()),
        ])
    }
}

/// The document `npm publish` sends (libnpmpublish): the version's
/// manifest, `dist-tags` naming it with `tags`, and the tarball (and a
/// provenance bundle, when given) as base64 `_attachments`.
pub fn publish_body(
    manifest: &Value,
    tarball: &[u8],
    tags: &[&str],
    provenance: Option<&Value>,
) -> Value {
    use base64::Engine as _;
    let name = manifest["name"].as_str().unwrap_or_default().to_owned();
    let version = manifest["version"].as_str().unwrap_or_default().to_owned();
    let mut m = manifest.clone();
    m["_id"] = json!(format!("{name}@{version}"));
    m["dist"] = json!({
        "integrity": format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(<sha2::Sha512 as sha2::Digest>::digest(tarball))
        ),
        "shasum": hex::encode(<sha1::Sha1 as sha1::Digest>::digest(tarball)),
        "tarball": format!("http://registry.invalid/{name}/-/{name}-{version}.tgz"),
    });
    let mut attachments = serde_json::Map::new();
    attachments.insert(
        format!("{name}-{version}.tgz"),
        json!({
            "content_type": "application/octet-stream",
            "data": base64::engine::general_purpose::STANDARD.encode(tarball),
            "length": tarball.len(),
        }),
    );
    if let Some(b) = provenance {
        attachments.insert(
            format!("{name}-{version}.sigstore"),
            json!({
                "content_type": b["mediaType"],
                "data": b,
                "length": serde_json::to_vec(b).map(|v| v.len()).unwrap_or(0),
            }),
        );
    }
    json!({
        "_id": name,
        "name": name,
        "description": manifest["description"],
        "dist-tags": tags.iter().map(|t| ((*t).to_owned(), json!(version))).collect::<serde_json::Map<_, _>>(),
        "versions": { version.clone(): m },
        "access": null,
        "_attachments": attachments,
    })
}

impl Pkg {
    /// The document `npm publish` sends for this package ([`publish_body`]).
    pub fn publish_body(&self, tags: &[&str], provenance: Option<&Value>) -> Value {
        publish_body(&self.manifest(), &self.tarball(), tags, provenance)
    }
}

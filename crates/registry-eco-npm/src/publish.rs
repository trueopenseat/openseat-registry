//! What the package documents npm clients `PUT` at `/{name}` ask (E08
//! story 8.2), following libnpmpublish and npm's `deprecate`:
//!
//! - `npm publish` sends one version's manifest, `dist-tags` naming it,
//!   and `_attachments`: the tarball (`{name}-{version}.tgz`, base64) and,
//!   with provenance, a Sigstore bundle (`{name}-{version}.sigstore`);
//! - `npm deprecate` sends back the full packument it read with
//!   `deprecated` set (or `""`) on versions, and no attachment;
//! - a document that drops a listed version is an unpublish, refused.
//!
//! The registry never trusts the manifest of the document for a version:
//! the version renders from its tarball's own `package.json`.

use crate::{name, render, version};
use base64::Engine as _;
use registry_repo::types::{MemberFileView, NewVersion, PackageWrite, TypeError};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// The longest deprecation message taken: it is rendered into every
/// packument of the package.
pub const MAX_DEPRECATION: usize = 4096;

fn invalid(m: impl Into<String>) -> TypeError {
    TypeError::new("npm.invalid_document", m)
}

/// Why `tag` may not be a dist-tag: empty, too long, other than
/// `[A-Za-z0-9._-]`, or one npm would read as a version range (`1`,
/// `v1.2`, `x`), as `npm dist-tag` refuses.
pub fn check_tag(tag: &str) -> Result<(), TypeError> {
    let bad = |m: &str| Err(TypeError::new("npm.invalid_tag", format!("`{tag}`: {m}")));
    if tag.is_empty() || tag.len() > 128 {
        return bad("a dist-tag has 1 to 128 characters");
    }
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return bad("a dist-tag holds letters, digits, `.`, `_` and `-` only");
    }
    let rest = tag.trim_start_matches(['v', 'V', '=']);
    if rest.starts_with(|c: char| c.is_ascii_digit()) || matches!(tag, "x" | "X") {
        return bad("a dist-tag may not be a SemVer range");
    }
    Ok(())
}

/// The tarball or bundle bytes of an attachment.
fn attachment_bytes(a: &Value, what: &str) -> Result<Vec<u8>, TypeError> {
    let data = a["data"]
        .as_str()
        .ok_or_else(|| invalid(format!("the attachment `{what}` has no data")))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|_| invalid(format!("the attachment `{what}` is not base64")))?;
    if let Some(n) = a.get("length").filter(|v| !v.is_null())
        && n.as_u64() != Some(bytes.len() as u64)
    {
        return Err(invalid(format!(
            "the attachment `{what}` is not of its declared length"
        )));
    }
    Ok(bytes)
}

/// A Sigstore bundle attachment: an object, or JSON text of one.
fn attachment_bundle(a: &Value, what: &str) -> Result<Value, TypeError> {
    match &a["data"] {
        Value::Object(_) => Ok(a["data"].clone()),
        Value::String(s) => serde_json::from_str::<Value>(s)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| invalid(format!("the attachment `{what}` is not a Sigstore bundle"))),
        _ => Err(invalid(format!(
            "the attachment `{what}` is not a Sigstore bundle"
        ))),
    }
}

/// What the document `body` a client sent for `package` asks, given the
/// files the repository lists (`current`).
pub fn package_write(
    package: &str,
    body: &[u8],
    current: &[MemberFileView],
) -> Result<PackageWrite, TypeError> {
    let doc: Value =
        serde_json::from_slice(body).map_err(|_| invalid("the document is not JSON"))?;
    let Some(doc) = doc.as_object() else {
        return Err(invalid("the document is not a JSON object"));
    };
    for k in ["name", "_id"] {
        if let Some(n) = doc.get(k)
            && n.as_str() != Some(package)
        {
            return Err(TypeError::new(
                "npm.metadata_mismatch",
                format!("the document's `{k}` is not `{package}`"),
            ));
        }
    }
    let empty = Map::new();
    let versions = match doc.get("versions") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(v)) => v,
        Some(_) => return Err(invalid("`versions` is not an object")),
    };
    let attachments = match doc.get("_attachments") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(a)) => a,
        Some(_) => return Err(invalid("`_attachments` is not an object")),
    };
    if attachments.is_empty() {
        update(package, versions, current)
    } else {
        publish(package, doc, versions, attachments).map(|v| PackageWrite::Publish(Box::new(v)))
    }
}

fn publish(
    package: &str,
    doc: &Map<String, Value>,
    versions: &Map<String, Value>,
    attachments: &Map<String, Value>,
) -> Result<NewVersion, TypeError> {
    let mut it = versions.iter();
    let (Some((v, manifest)), None) = (it.next(), it.next()) else {
        return Err(invalid("a publish names exactly one version"));
    };
    if version::parse(v).is_none() {
        return Err(TypeError::new(
            "npm.invalid_version",
            format!("`{v}` is not a SemVer 2.0 version"),
        ));
    }
    // F51: `1.0.0+a` is refused, never stripped.
    if v.contains('+') {
        return Err(TypeError::new(
            "npm.invalid_version",
            format!("`{v}`: the version may not carry build metadata"),
        ));
    }
    if manifest["name"].as_str() != Some(package) || manifest["version"].as_str() != Some(v) {
        return Err(TypeError::new(
            "npm.metadata_mismatch",
            format!("the manifest of `{v}` names another package or version"),
        ));
    }
    let tgz = format!("{package}-{v}.tgz");
    let sig = format!("{package}-{v}.sigstore");
    if let Some(other) = attachments.keys().find(|k| **k != tgz && **k != sig) {
        return Err(invalid(format!(
            "the attachment `{other}` is not `{tgz}` or its provenance"
        )));
    }
    let bytes = attachment_bytes(
        attachments
            .get(&tgz)
            .ok_or_else(|| invalid(format!("the document attaches no `{tgz}`")))?,
        &tgz,
    )?;
    check_dist(v, manifest, &bytes)?;
    let attestations = match attachments.get(&sig) {
        Some(a) => vec![attachment_bundle(a, &sig)?],
        None => Vec::new(),
    };
    let mut tags = Vec::new();
    match doc.get("dist-tags") {
        None | Some(Value::Null) => {}
        Some(Value::Object(t)) => {
            for (tag, target) in t {
                if target.as_str() != Some(v) {
                    return Err(invalid(format!(
                        "the dist-tag `{tag}` does not name the version published"
                    )));
                }
                check_tag(tag)?;
                tags.push(tag.clone());
            }
        }
        Some(_) => return Err(invalid("`dist-tags` is not an object")),
    }
    if tags.is_empty() {
        tags.push("latest".to_owned());
    }
    Ok(NewVersion {
        version: v.clone(),
        filename: name::tarball_name(package, v),
        bytes,
        tags,
        attestations,
        subject: name::purl(package, v),
    })
}

/// The document's `dist` must describe the tarball it attaches (the
/// `integrity` and `shasum` libnpmpublish computed from it), else the
/// client sent bytes other than it packed. What the version renders is
/// read from the tarball itself, never from this manifest.
fn check_dist(v: &str, manifest: &Value, bytes: &[u8]) -> Result<(), TypeError> {
    use sha2::Digest as _;
    let bad = |what: &str| {
        Err(TypeError::new(
            "npm.integrity_mismatch",
            format!("the document's `dist.{what}` of `{v}` is not its tarball's"),
        ))
    };
    let dist = &manifest["dist"];
    if let Some(i) = dist.get("integrity").filter(|i| !i.is_null()) {
        let want = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(bytes))
        );
        // An SRI may list several hashes; one sha512 of them must match.
        let text = i.as_str().unwrap_or_default();
        let sha512s: Vec<&str> = text
            .split_whitespace()
            .filter(|h| h.starts_with("sha512-"))
            .collect();
        if !sha512s.is_empty() && !sha512s.iter().any(|h| h.split('?').next() == Some(&want)) {
            return bad("integrity");
        }
    }
    if let Some(s) = dist.get("shasum").filter(|s| !s.is_null())
        && s.as_str().map(str::to_ascii_lowercase)
            != Some(hex::encode(<sha1::Sha1 as sha1::Digest>::digest(bytes)))
    {
        return bad("shasum");
    }
    Ok(())
}

/// A document without attachments: deprecation messages, or an
/// unpublish when it drops a listed version.
fn update(
    package: &str,
    versions: &Map<String, Value>,
    current: &[MemberFileView],
) -> Result<PackageWrite, TypeError> {
    let mut listed: BTreeMap<&str, &MemberFileView> = BTreeMap::new();
    for f in current {
        if version::parse(&f.version).is_some() {
            listed.entry(f.version.as_str()).or_insert(f);
        }
    }
    if listed.keys().any(|v| !versions.contains_key(*v)) {
        return Ok(PackageWrite::Unpublish);
    }
    let mut changes = Vec::new();
    for (v, m) in versions {
        let Some(f) = listed.get(v.as_str()) else {
            return Err(invalid(format!(
                "`{package}@{v}` is not a published version: a version is published with its tarball"
            )));
        };
        let want = match m.get("deprecated") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return Err(invalid(format!("`deprecated` of `{v}` is not text"))),
        };
        if want.len() > MAX_DEPRECATION {
            return Err(invalid(format!(
                "the deprecation message of `{v}` is longer than {MAX_DEPRECATION} bytes"
            )));
        }
        if want != render::deprecation(f).unwrap_or_default() {
            changes.push((v.clone(), want));
        }
    }
    Ok(PackageWrite::Deprecate(changes))
}

#[cfg(all(test, feature = "fixtures"))]
mod tests {
    use super::*;
    use crate::fixture::Pkg;
    use serde_json::json;

    fn listed(version: &str, deprecated: Option<&str>, yanked: bool) -> MemberFileView {
        MemberFileView {
            version: version.into(),
            filename: format!("utils-{version}.tgz"),
            digest: None,
            size: 1,
            yanked,
            facts: json!({"extra": {"manifest": {}}}),
            uploaded_at: None,
            yank_reason: None,
            provenance: false,
            tags: Vec::new(),
            deprecated: deprecated.map(str::to_owned),
        }
    }

    fn code(r: Result<PackageWrite, TypeError>) -> String {
        r.unwrap_err().code
    }

    #[test]
    fn a_publish_names_one_version_its_tarball_and_tags() {
        let p = Pkg::new("@acme/utils", "1.0.0");
        let body = p.publish_body(&["beta"], Some(&json!({"mediaType": "x"})));
        let PackageWrite::Publish(v) =
            package_write("@acme/utils", body.to_string().as_bytes(), &[]).unwrap()
        else {
            panic!("a publish")
        };
        assert_eq!(v.version, "1.0.0");
        assert_eq!(v.filename, "utils-1.0.0.tgz");
        assert_eq!(v.bytes, p.tarball());
        assert_eq!(v.tags, ["beta"]);
        assert_eq!(v.attestations, [json!({"mediaType": "x"})]);
        assert_eq!(v.subject, "pkg:npm/%40acme/utils@1.0.0");
        let mut no_tag = p.publish_body(&[], None);
        no_tag["dist-tags"] = json!({});
        let PackageWrite::Publish(v) =
            package_write("@acme/utils", no_tag.to_string().as_bytes(), &[]).unwrap()
        else {
            panic!("a publish")
        };
        assert_eq!(v.tags, ["latest"]);
        assert!(v.attestations.is_empty());
    }

    #[test]
    fn a_bad_publish_is_refused() {
        let write = |b: &Value| package_write("@acme/utils", b.to_string().as_bytes(), &[]);
        let p = Pkg::new("@acme/utils", "1.0.0");
        let ok = p.publish_body(&["latest"], None);
        let with = |f: &dyn Fn(&mut Value)| {
            let mut b = ok.clone();
            f(&mut b);
            code(write(&b))
        };
        assert_eq!(
            code(write(
                &Pkg::new("@acme/utils", "1.0.0+a").publish_body(&["latest"], None)
            )),
            "npm.invalid_version",
            "F51: build metadata is refused"
        );
        assert_eq!(
            with(&|b| b["name"] = json!("@acme/other")),
            "npm.metadata_mismatch"
        );
        assert_eq!(
            with(&|b| b["dist-tags"] = json!({"latest": "2.0.0"})),
            "npm.invalid_document"
        );
        assert_eq!(
            with(&|b| b["dist-tags"] = json!({"1.x": "1.0.0"})),
            "npm.invalid_tag"
        );
        assert_eq!(
            with(&|b| b["_attachments"]["x.tgz"] = json!({"data": ""})),
            "npm.invalid_document"
        );
        assert_eq!(
            with(&|b| b["_attachments"]["@acme/utils-1.0.0.tgz"]["length"] = json!(3)),
            "npm.invalid_document"
        );
        assert_eq!(
            with(&|b| b["_attachments"]["@acme/utils-1.0.0.tgz"]["data"] = json!("!!")),
            "npm.invalid_document"
        );
        assert_eq!(
            with(&|b| b["versions"]["1.0.1"] = json!({})),
            "npm.invalid_document"
        );
        assert_eq!(
            with(&|b| b["versions"]["1.0.0"]["dist"]["shasum"] = json!("00")),
            "npm.integrity_mismatch"
        );
        assert_eq!(
            with(&|b| b["versions"]["1.0.0"]["dist"]["integrity"] = json!("sha512-AAAA")),
            "npm.integrity_mismatch"
        );
        assert_eq!(
            code(package_write("@acme/utils", b"[1]", &[])),
            "npm.invalid_document"
        );
    }

    #[test]
    fn a_document_without_attachments_deprecates_or_unpublishes() {
        let current = [
            listed("1.0.0", None, false),
            listed("1.1.0", Some("old"), false),
            listed("1.2.0", None, true),
        ];
        let doc = |vs: Value| json!({"name": "@acme/utils", "versions": vs}).to_string();
        let w = |vs: Value| package_write("@acme/utils", doc(vs).as_bytes(), &current);
        // Back as read: nothing changes (a yank reads as deprecated).
        assert_eq!(
            w(json!({"1.0.0": {}, "1.1.0": {"deprecated": "old"},
                     "1.2.0": {"deprecated": "this version was yanked"}}))
            .unwrap(),
            PackageWrite::Deprecate(vec![])
        );
        assert_eq!(
            w(
                json!({"1.0.0": {"deprecated": "use 2.x"}, "1.1.0": {"deprecated": ""},
                     "1.2.0": {"deprecated": "this version was yanked"}})
            )
            .unwrap(),
            PackageWrite::Deprecate(vec![
                ("1.0.0".into(), "use 2.x".into()),
                ("1.1.0".into(), String::new()),
            ])
        );
        assert_eq!(
            w(json!({"1.0.0": {}, "1.1.0": {}})).unwrap(),
            PackageWrite::Unpublish
        );
        assert_eq!(
            code(w(
                json!({"1.0.0": {}, "1.1.0": {}, "1.2.0": {}, "9.0.0": {}})
            )),
            "npm.invalid_document"
        );
        let long = "x".repeat(MAX_DEPRECATION + 1);
        assert_eq!(
            code(w(
                json!({"1.0.0": {"deprecated": long}, "1.1.0": {}, "1.2.0": {}})
            )),
            "npm.invalid_document"
        );
    }

    #[test]
    fn tags_that_read_as_versions_are_refused() {
        for ok in ["latest", "beta", "next-2", "v-next", "legacy_1"] {
            assert!(check_tag(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "1", "1.x", "v1", "=1.2.3", "x", "a b", "a/b", "^1", ">=1",
        ] {
            assert!(check_tag(bad).is_err(), "{bad}");
        }
    }
}

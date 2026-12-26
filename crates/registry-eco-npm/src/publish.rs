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
use registry_repo::weight;
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use std::borrow::Cow;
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
    // `x`, `X.1`, `vx.x`: an X-range (code review 8.2 F110).
    let x_range =
        rest.starts_with(['x', 'X']) && matches!(rest.as_bytes().get(1), None | Some(b'.'));
    if rest.starts_with(|c: char| c.is_ascii_digit()) || x_range {
        return bad("a dist-tag may not be a SemVer range");
    }
    Ok(())
}

fn too_heavy() -> TypeError {
    invalid("the document holds too many values for its size (`[limits] max_parsed_doc`)")
}

/// The document but for its attachments, each member weighed with those
/// before it before it is parsed; and the attachments as they are written.
#[derive(Default)]
struct Document<'a> {
    fields: Map<String, Value>,
    attachments: Option<&'a RawValue>,
    too_heavy: bool,
    unread: bool,
}

impl<'de: 'a, 'a> serde::Deserialize<'de> for Document<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Members;
        impl<'de> serde::de::Visitor<'de> for Members {
            type Value = Document<'de>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Document<'de>, A::Error> {
                let mut out = Document::default();
                let mut sum = weight::Sum::default();
                while let Some(key) = map.next_key::<String>()? {
                    let raw: &'de RawValue = map.next_value()?;
                    let text = raw.get();
                    if key == "_attachments" {
                        // A tarball's text is no reason for more values.
                        let values = weight::json(text.as_bytes()) - text.len() as u64;
                        out.too_heavy |= !weight::fits(values, 0, 0);
                        out.attachments = Some(raw);
                        continue;
                    }
                    out.too_heavy |= !sum.member(&key, text.as_bytes());
                    if out.too_heavy {
                        continue;
                    }
                    match serde_json::from_str(text) {
                        Ok(v) => drop(out.fields.insert(key, v)),
                        // Nested too deep.
                        Err(_) => out.unread = true,
                    }
                }
                Ok(out)
            }
        }
        d.deserialize_map(Members)
    }
}

/// An attachment of the document, read without copying its base64 text
/// (code review 8.2 F94: a tarball near `limits.max_upload` is held
/// once as the body and once decoded, never also as a parsed string).
type Attachment<'a> = BTreeMap<String, &'a RawValue>;

/// The text of an attachment's `data`, borrowed from the body unless
/// the client escaped some of it.
fn data_text<'a>(a: &Attachment<'a>) -> Option<Cow<'a, str>> {
    let raw = a.get("data")?;
    serde_json::from_str::<&str>(raw.get())
        .map(Cow::Borrowed)
        .or_else(|_| serde_json::from_str::<String>(raw.get()).map(Cow::Owned))
        .ok()
}

/// The tarball or bundle bytes of an attachment.
fn attachment_bytes(a: &Attachment<'_>, what: &str) -> Result<Vec<u8>, TypeError> {
    let data =
        data_text(a).ok_or_else(|| invalid(format!("the attachment `{what}` has no data")))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data.as_bytes())
        .map_err(|_| invalid(format!("the attachment `{what}` is not base64")))?;
    drop(data);
    let length = a.get("length").map(|raw| raw.get());
    if let Some(length) = length.filter(|n| *n != "null")
        && serde_json::from_str::<u64>(length).ok() != Some(bytes.len() as u64)
    {
        return Err(invalid(format!(
            "the attachment `{what}` is not of its declared length"
        )));
    }
    Ok(bytes)
}

/// A Sigstore bundle attachment: an object, or JSON text of one.
fn attachment_bundle(a: &Attachment<'_>, what: &str) -> Result<Value, TypeError> {
    let not = || invalid(format!("the attachment `{what}` is not a Sigstore bundle"));
    let raw = a.get("data").ok_or_else(not)?;
    if !weight::json_fits(raw.get().as_bytes()) {
        return Err(too_heavy());
    }
    let data: Value = serde_json::from_str(raw.get()).map_err(|_| not())?;
    match data {
        Value::Object(_) => Ok(data),
        Value::String(s) if !weight::json_fits(s.as_bytes()) => Err(too_heavy()),
        Value::String(s) => serde_json::from_str::<Value>(&s)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(not),
        _ => Err(not()),
    }
}

/// What the document `body` a client sent for `package` asks, given the
/// files the repository lists (`current`).
pub fn package_write(
    package: &str,
    body: &[u8],
    current: &[MemberFileView],
) -> Result<PackageWrite, TypeError> {
    let document: Document<'_> = match serde_json::from_slice(body) {
        Ok(t) => t,
        Err(_) if serde_json::from_slice::<serde::de::IgnoredAny>(body).is_ok() => {
            return Err(invalid("the document is not a JSON object"));
        }
        Err(_) => return Err(invalid("the document is not JSON")),
    };
    if document.too_heavy {
        return Err(too_heavy());
    }
    if document.unread {
        return Err(invalid("the document is not JSON"));
    }
    let raw_attachments = document.attachments;
    let doc = &document.fields;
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
    let not_object = || invalid("`_attachments` is not an object");
    let attachments: BTreeMap<String, Attachment<'_>> = match raw_attachments {
        None => BTreeMap::new(),
        Some(raw) if raw.get() == "null" => BTreeMap::new(),
        Some(raw) => {
            let each: BTreeMap<String, &RawValue> =
                serde_json::from_str(raw.get()).map_err(|_| not_object())?;
            let mut out = BTreeMap::new();
            for (name, a) in each {
                let a: Attachment<'_> = serde_json::from_str(a.get())
                    .map_err(|_| invalid(format!("the attachment `{name}` is not an object")))?;
                out.insert(name, a);
            }
            out
        }
    };
    if attachments.is_empty() {
        update(package, doc, versions, current)
    } else {
        publish(package, doc, versions, &attachments).map(|v| PackageWrite::Publish(Box::new(v)))
    }
}

fn publish(
    package: &str,
    doc: &Map<String, Value>,
    versions: &Map<String, Value>,
    attachments: &BTreeMap<String, Attachment<'_>>,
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
        // Anything but text is no SRI (code review 8.2 F109).
        let Some(text) = i.as_str() else {
            return bad("integrity");
        };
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
/// unpublish when it drops a listed version. A listed version the
/// document names nowhere, neither in `versions` nor in `time` (npm sends
/// back the full packument it read, `time` included), was published
/// after the client read it: left as it is, never read as an unpublish
/// (code review 8.2 F95).
fn update(
    package: &str,
    doc: &Map<String, Value>,
    versions: &Map<String, Value>,
    current: &[MemberFileView],
) -> Result<PackageWrite, TypeError> {
    let mut listed: BTreeMap<&str, &MemberFileView> = BTreeMap::new();
    for f in current {
        if version::parse(&f.version).is_some() {
            listed.entry(f.version.as_str()).or_insert(f);
        }
    }
    let seen = |v: &str| match doc.get("time") {
        Some(Value::Object(t)) => t.contains_key(v),
        _ => true,
    };
    if listed.keys().any(|v| !versions.contains_key(*v) && seen(v)) {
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
            yanked_at: None,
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
        for ok in [
            "latest", "beta", "next-2", "v-next", "legacy_1", "xtra", "x-1",
        ] {
            assert!(check_tag(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "1", "1.x", "v1", "=1.2.3", "x", "a b", "a/b", "^1", ">=1",
            // Code review 8.2 F110: X-ranges.
            "X", "x.1", "X.x", "x.x.x", "vx.1", "Vx",
        ] {
            assert!(check_tag(bad).is_err(), "{bad}");
        }
    }

    /// Code review 8.2 F95: `npm deprecate` sends back the
    /// packument it read, `time` included; a version listed since is in
    /// neither, so it is left alone, never read as an unpublish. One the
    /// client read (its `time` names it) and dropped is still one.
    #[test]
    fn a_version_published_after_the_client_read_is_no_unpublish() {
        let current = [listed("1.0.0", None, false), listed("1.3.0", None, false)];
        let read = json!({"created": "x", "modified": "x", "1.0.0": "x"});
        let doc = json!({"name": "@acme/utils", "time": read,
                         "versions": {"1.0.0": {"deprecated": "old"}}});
        assert_eq!(
            package_write("@acme/utils", doc.to_string().as_bytes(), &current).unwrap(),
            PackageWrite::Deprecate(vec![("1.0.0".into(), "old".into())])
        );
        let mut dropped = doc.clone();
        dropped["time"]["1.3.0"] = json!("x");
        assert_eq!(
            package_write("@acme/utils", dropped.to_string().as_bytes(), &current).unwrap(),
            PackageWrite::Unpublish
        );
        let mut no_time = doc;
        no_time.as_object_mut().unwrap().remove("time");
        assert_eq!(
            package_write("@acme/utils", no_time.to_string().as_bytes(), &current).unwrap(),
            PackageWrite::Unpublish
        );
    }

    /// Code review 8.2 F109: an `integrity` that is not text is no
    /// SRI of the tarball.
    #[test]
    fn an_integrity_that_is_not_text_is_refused() {
        let p = Pkg::new("@acme/utils", "1.0.0");
        for bad in [json!(1), json!({"sha512": "x"}), json!(["sha512-x"])] {
            let mut b = p.publish_body(&["latest"], None);
            b["versions"]["1.0.0"]["dist"]["integrity"] = bad;
            assert_eq!(
                code(package_write("@acme/utils", b.to_string().as_bytes(), &[])),
                "npm.integrity_mismatch"
            );
        }
    }

    /// Code review 8.2 F94: the tarball's base64 is read from the body
    /// as it is, escaped or not.
    #[test]
    fn an_attachment_s_data_may_be_escaped() {
        let p = Pkg::new("@acme/utils", "1.0.0");
        let body = p.publish_body(&["latest"], None).to_string();
        let escaped = body.replace('/', "\\/");
        assert_ne!(body, escaped);
        for b in [body, escaped] {
            let PackageWrite::Publish(v) = package_write("@acme/utils", b.as_bytes(), &[]).unwrap()
            else {
                panic!("a publish")
            };
            assert_eq!(v.bytes, p.tarball());
        }
    }
}

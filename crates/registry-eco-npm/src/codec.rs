//! The npm registry upstream (registry.npmjs.org and registries like it):
//! one packument per package, read abbreviated (installers' form, a
//! fraction of the full one's size). Each version's manifest is kept as
//! the observation's `meta`, so a proxy lists a version before it fetches
//! it; its `dist.integrity` (sha512, else `shasum`) is checked against the
//! fetched bytes.

use crate::render::UPSTREAM_TAGS;
use crate::{name, version};
use base64::Engine as _;
use registry_repo::types::{FetchCheck, TypeError, UpstreamCodec, UpstreamEntry};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// The `Accept` of upstream reads: npm's own.
pub const UPSTREAM_ACCEPT: &str =
    "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*";

/// The largest upstream packument read: abbreviated packuments of busy
/// packages pass the host's 16 MiB default (`next`: 26 MB in 2026-12).
pub const MAX_PACKUMENT: u64 = 96 << 20;

/// The largest manifest of one version kept as an observation; a bigger
/// one (a packument stuffed with data) drops the version.
const MAX_VERSION_META: usize = 256 << 10;

pub struct NpmCodec;

/// What a packument holds that the proxy reads. Versions stay JSON
/// objects; nothing else of the document is held.
#[derive(Deserialize)]
struct Packument {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    versions: BTreeMap<String, Value>,
    #[serde(default, rename = "dist-tags")]
    dist_tags: BTreeMap<String, Value>,
    /// The full document's publish times (absent from the abbreviated).
    #[serde(default)]
    time: BTreeMap<String, Value>,
}

/// An ISO 8601 UTC time (`2026-12-01T10:00:00.000Z`), in ms.
fn parse_time(t: &str) -> Option<registry_types::Millis> {
    let t = t.strip_suffix('Z')?;
    let (date, time) = t.split_once('T')?;
    let day = registry_types::time::parse_utc_date(date)?;
    let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
    let mut it = hms.split(':').map(|p| {
        (p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<i64>().ok())
            .flatten()
    });
    let (h, m, s) = (it.next()??, it.next()??, it.next()??);
    if it.next().is_some()
        || h > 23
        || m > 59
        || s > 60
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let ms = format!("{frac:0<3}")[..3].parse::<i64>().ok()?;
    Some(day + ((h * 60 + m) * 60 + s) * 1000 + ms)
}

/// The fields of a version's `dist` the registry keeps.
const DIST_KEPT: &[&str] = &["shasum", "integrity", "fileCount", "unpackedSize"];

impl NpmCodec {
    /// The entry of one version, when it is SemVer, names this package
    /// and has a tarball.
    fn entry(
        package: &str,
        v: &str,
        mut m: Map<String, Value>,
        tags: &[String],
        time: Option<registry_types::Millis>,
    ) -> Option<UpstreamEntry> {
        version::parse(v)?;
        if m.get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n != package)
        {
            return None;
        }
        if m.get("version")
            .and_then(Value::as_str)
            .is_some_and(|x| x != v)
        {
            return None;
        }
        let mut dist = match m.remove("dist") {
            Some(Value::Object(d)) => d,
            _ => return None,
        };
        let url = dist.get("tarball").and_then(Value::as_str)?.to_owned();
        // A malformed integrity is never read as none (it would let the
        // fetch through unchecked): the version is dropped.
        if let Some(i) = dist.get("integrity")
            && !i.as_str().is_some_and(|t| Integrity::parse(t).is_ok())
        {
            return None;
        }
        if let Some(s) = dist.get("shasum")
            && !s
                .as_str()
                .is_some_and(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return None;
        }
        dist.retain(|k, _| DIST_KEPT.contains(&k.as_str()));
        m.insert("dist".to_owned(), Value::Object(dist));
        m.remove("readme");
        m.retain(|k, _| !k.starts_with('_') || k == "_hasShrinkwrap");
        if !tags.is_empty() {
            m.insert(UPSTREAM_TAGS.to_owned(), serde_json::json!(tags));
        }
        let meta = Value::Object(m);
        if serde_json::to_vec(&meta).map_or(true, |b| b.len() > MAX_VERSION_META) {
            return None;
        }
        Some(UpstreamEntry {
            version: v.to_owned(),
            filename: name::tarball_name(package, v),
            url,
            sha256: None,
            meta,
            size: None,
            yanked: None,
            upload_time: time,
            prerelease: version::is_prerelease(v),
            facts_extra: BTreeMap::new(),
        })
    }
}

impl UpstreamCodec for NpmCodec {
    /// `{base}/{name}`, a scoped name as npm writes it (`@scope%2fname`).
    fn package_url(&self, base: &str, package: &str) -> String {
        format!("{}/{}", base.trim_end_matches('/'), name::encoded(package))
    }

    fn parse_package(&self, package: &str, body: &[u8]) -> Result<Vec<UpstreamEntry>, TypeError> {
        let doc: Packument = serde_json::from_slice(body).map_err(|e| {
            TypeError::new(
                "npm.bad_packument",
                format!("the upstream packument is not JSON: {e}"),
            )
        })?;
        if doc.name.as_deref().is_some_and(|n| n != package) {
            return Err(TypeError::new(
                "npm.bad_packument",
                format!("the upstream packument names another package than `{package}`"),
            ));
        }
        let mut tags: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (tag, v) in &doc.dist_tags {
            if let Some(v) = v.as_str() {
                tags.entry(v.to_owned()).or_default().push(tag.clone());
            }
        }
        let mut out = Vec::with_capacity(doc.versions.len());
        for (v, m) in doc.versions {
            let Value::Object(m) = m else { continue };
            let time = doc
                .time
                .get(&v)
                .and_then(Value::as_str)
                .and_then(parse_time);
            let t = tags.get(&v).map(Vec::as_slice).unwrap_or(&[]);
            if let Some(e) = Self::entry(package, &v, m, t, time) {
                out.push(e);
            }
        }
        Ok(out)
    }

    /// npm publishes no download ranking: `seed --from top-N` has nothing
    /// to read.
    fn top_url(&self, _base: &str, _n: u32) -> Option<String> {
        None
    }

    fn parse_top(&self, _body: &[u8]) -> Result<Vec<String>, TypeError> {
        Ok(Vec::new())
    }

    fn accept(&self) -> Option<&str> {
        Some(UPSTREAM_ACCEPT)
    }

    fn version_order(&self, a: &str, b: &str) -> std::cmp::Ordering {
        version::compare(a, b)
    }

    fn max_doc(&self) -> Option<u64> {
        Some(MAX_PACKUMENT)
    }

    /// The fetched bytes against the version's `dist.integrity` (its
    /// strongest sha512, else sha1), or `shasum` when it gives none.
    fn fetch_check(&self, meta: &Value) -> Option<Box<dyn FetchCheck>> {
        let dist = &meta["dist"];
        if let Some(Ok(Some(i))) = dist["integrity"].as_str().map(Integrity::parse) {
            return Some(Box::new(i.check()));
        }
        dist["shasum"]
            .as_str()
            .and_then(|s| hex::decode(s).ok())
            .map(|want| {
                Box::new(Check::Sha1(sha1::Sha1::default(), want, "shasum")) as Box<dyn FetchCheck>
            })
    }
}

/// A Subresource Integrity value: the strongest of its hashes the
/// registry checks.
pub(crate) enum Integrity {
    Sha512(Vec<u8>),
    Sha1(Vec<u8>),
}

impl Integrity {
    /// `sha512-<base64>` (several, space separated, as SRI allows; sha512
    /// is preferred, sha1 taken when it is all there is). Other
    /// algorithms are ignored (`Ok(None)` when nothing else is given); a
    /// malformed sha512 or sha1, or text that is no SRI, is `Err`.
    pub(crate) fn parse(text: &str) -> Result<Option<Integrity>, ()> {
        let mut sha1 = None;
        let mut sha512 = None;
        for part in text.split_ascii_whitespace() {
            let (alg, rest) = part.split_once('-').ok_or(())?;
            let b64 = rest.split('?').next().unwrap_or(rest);
            let decoded = || {
                base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|_| ())
            };
            match alg {
                "sha512" => {
                    let b = decoded()?;
                    if b.len() != 64 {
                        return Err(());
                    }
                    sha512.get_or_insert(b);
                }
                "sha1" => {
                    let b = decoded()?;
                    if b.len() != 20 {
                        return Err(());
                    }
                    sha1.get_or_insert(b);
                }
                _ => {}
            }
        }
        Ok(sha512.map(Integrity::Sha512).or(sha1.map(Integrity::Sha1)))
    }

    fn check(self) -> Check {
        use sha2::Digest as _;
        match self {
            Integrity::Sha512(want) => Check::Sha512(sha2::Sha512::new(), want),
            Integrity::Sha1(want) => Check::Sha1(sha1::Sha1::default(), want, "integrity"),
        }
    }
}

enum Check {
    Sha512(sha2::Sha512, Vec<u8>),
    Sha1(sha1::Sha1, Vec<u8>, &'static str),
}

impl FetchCheck for Check {
    fn update(&mut self, chunk: &[u8]) {
        use sha2::Digest as _;
        match self {
            Check::Sha512(h, _) => h.update(chunk),
            Check::Sha1(h, _, _) => h.update(chunk),
        }
    }

    fn finish(self: Box<Self>) -> Result<(), String> {
        use sha2::Digest as _;
        let (got, want, what) = match *self {
            Check::Sha512(h, want) => (h.finalize().to_vec(), want, "integrity (sha512)"),
            Check::Sha1(h, want, what) => (h.finalize().to_vec(), want, what),
        };
        if got == want {
            Ok(())
        } else {
            Err(format!(
                "the file's bytes do not match the upstream's {what}"
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sri(bytes: &[u8]) -> String {
        use sha2::Digest as _;
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(bytes))
        )
    }

    #[test]
    fn packuments_list_versions_with_their_manifests() {
        let body = json!({
            "name": "@acme/utils",
            "dist-tags": {"latest": "1.0.0", "next": "2.0.0-rc.1"},
            "modified": "2026-12-01T00:00:00.000Z",
            "versions": {
                "1.0.0": {"name": "@acme/utils", "version": "1.0.0", "dependencies": {"a": "^1"},
                          "_npmUser": {"name": "x"},
                          "dist": {"tarball": "https://registry.npmjs.org/@acme/utils/-/utils-1.0.0.tgz",
                                   "integrity": sri(b"one"), "shasum": "0".repeat(40),
                                   "signatures": [{"sig": "s"}]}},
                "2.0.0-rc.1": {"dist": {"tarball": "https://registry.npmjs.org/@acme/utils/-/utils-2.0.0-rc.1.tgz"}},
                "v3": {"dist": {"tarball": "x"}},
                "4.0.0": {"name": "other", "dist": {"tarball": "x"}},
                "5.0.0": {"dist": {"tarball": "x", "integrity": "sha512-short"}},
                "6.0.0": {"version": "6.0.0"},
            },
            "time": {"1.0.0": "2026-11-30T10:00:00.250Z"},
        });
        let e = NpmCodec
            .parse_package("@acme/utils", &serde_json::to_vec(&body).unwrap())
            .unwrap();
        let versions: Vec<&str> = e.iter().map(|e| e.version.as_str()).collect();
        assert_eq!(versions, ["1.0.0", "2.0.0-rc.1"]);
        let one = &e[0];
        assert_eq!(one.filename, "utils-1.0.0.tgz");
        assert_eq!(
            one.url,
            "https://registry.npmjs.org/@acme/utils/-/utils-1.0.0.tgz"
        );
        assert_eq!(one.meta[UPSTREAM_TAGS], json!(["latest"]));
        assert!(one.meta.get("_npmUser").is_none());
        assert!(one.meta["dist"].get("tarball").is_none());
        assert!(one.meta["dist"].get("signatures").is_none());
        assert_eq!(
            one.upload_time,
            Some(registry_types::time::parse_utc_date("2026-11-30").unwrap() + 36_000_250)
        );
        assert!(e[1].prerelease && !one.prerelease);
        assert_eq!(
            NpmCodec.package_url("https://registry.npmjs.org/", "@acme/utils"),
            "https://registry.npmjs.org/@acme%2futils"
        );
        assert!(NpmCodec.parse_package("@acme/utils", b"nope").is_err());
        assert!(
            NpmCodec
                .parse_package("lodash", &serde_json::to_vec(&body).unwrap())
                .is_err()
        );
    }

    #[test]
    fn fetches_are_checked_against_integrity_then_shasum() {
        let run = |meta: Value, bytes: &[u8]| {
            let mut c = NpmCodec.fetch_check(&meta).expect("a check");
            c.update(&bytes[..1]);
            c.update(&bytes[1..]);
            c.finish()
        };
        assert!(run(json!({"dist": {"integrity": sri(b"bytes")}}), b"bytes").is_ok());
        assert!(run(json!({"dist": {"integrity": sri(b"bytes")}}), b"other").is_err());
        use sha1::Digest as _;
        let s1 = hex::encode(sha1::Sha1::digest(b"bytes"));
        assert!(run(json!({"dist": {"shasum": s1}}), b"bytes").is_ok());
        assert!(run(json!({"dist": {"shasum": s1}}), b"bytez").is_err());
        let sri1 = format!(
            "sha1-{}",
            base64::engine::general_purpose::STANDARD.encode(sha1::Sha1::digest(b"bytes"))
        );
        assert!(run(json!({"dist": {"integrity": sri1}}), b"bytes").is_ok());
        assert!(NpmCodec.fetch_check(&json!({"dist": {}})).is_none());
        // An algorithm the registry does not check is no integrity at all;
        // a malformed one it does check is never read as none.
        assert!(matches!(Integrity::parse("sha256-AAAA"), Ok(None)));
        assert!(Integrity::parse("sha512-short").is_err());
        assert!(Integrity::parse("nonsense").is_err());
        let both = format!("{} {}", sri1, sri(b"bytes"));
        assert!(matches!(
            Integrity::parse(&both),
            Ok(Some(Integrity::Sha512(_)))
        ));
        assert_eq!(
            version::compare("1.0.0", "1.0.0-rc.1"),
            NpmCodec.version_order("1.0.0", "1.0.0-rc.1")
        );
    }
}

//! Packuments (the npm registry's package documents), pre-rendered in two
//! variants (AD-13): the full document `npm view` reads, and the
//! abbreviated one installers ask for with
//! `Accept: application/vnd.npm.install-v1+json`. Each version renders
//! from its own tarball's `package.json` once the registry holds the
//! file, so what installers read is what the bytes say; a proxy's file not
//! fetched yet renders from what its upstream said of it.

use crate::{name, version};
use registry_repo::types::{Doc, MemberFileView, PART_VARIANT, RenderCtx};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

pub const VARIANT_FULL: &str = "full";
pub const VARIANT_ABBREVIATED: &str = "abbreviated";
pub const FULL_TYPE: &str = "application/json";
pub const ABBREVIATED_TYPE: &str = "application/vnd.npm.install-v1+json";
/// The root document (`npm ping` reads `/-/ping`).
pub const PING_KEY: &str = "-/ping";
/// The search corpus: one JSON line per package (story 8.1 R3).
pub const SEARCH_CORPUS_KEY: &str = registry_repo::search::CORPUS_KEY;
pub const SEARCH_CORPUS_TYPE: &str = "application/x-ndjson";
/// What `meta` carries of the upstream's dist-tags: the tags naming the
/// version (the codec writes it; renders read it and never list it).
pub const UPSTREAM_TAGS: &str = "osr_dist_tags";
/// The keys document (`npm audit signatures` reads `/-/npm/v1/keys`): no
/// registry signing keys until OQ-8 (epic Notes).
pub const KEYS_KEY: &str = "-/npm/v1/keys";
/// What `dist.attestations.provenance` names: the one predicate type the
/// registry takes from npm clients (story 8.2).
pub const PROVENANCE_PREDICATE: &str = "https://slsa.dev/provenance/v1";
/// The yank's text of a version yanked without a note.
pub const YANKED: &str = "this version was yanked";

/// The fields of a version an installer reads (npm's abbreviated
/// metadata, registry/docs/responses/package-metadata.md).
const ABBREVIATED_FIELDS: &[&str] = &[
    "name",
    "version",
    "deprecated",
    "dependencies",
    "optionalDependencies",
    "devDependencies",
    "bundleDependencies",
    "bundledDependencies",
    "peerDependencies",
    "peerDependenciesMeta",
    "acceptDependencies",
    "bin",
    "directories",
    "dist",
    "engines",
    "cpu",
    "os",
    "libc",
    "funding",
    "license",
    "_hasShrinkwrap",
    "hasInstallScript",
];

/// The doc key of a package's packument: its name.
pub fn package_key(package: &str) -> String {
    package.to_owned()
}

/// The doc key of a package's dist-tags (`npm dist-tag ls` reads
/// `/-/package/{name}/dist-tags`; story 8.2).
pub fn dist_tags_key(package: &str) -> String {
    format!("-/package/{package}/dist-tags")
}

/// A version's attestations URL (`dist.attestations.url`):
/// `/{org}/{repo}/-/npm/v1/attestations/@scope%2fname@1.0.0`.
pub fn attestations_url(ctx: &RenderCtx, package: &str, version: &str) -> String {
    format!(
        "{}{}/-/npm/v1/attestations/{}@{version}",
        ctx.public_url.trim_end_matches('/'),
        ctx.base_path,
        name::encoded(package)
    )
}

/// The `deprecated` text a version renders with: the message a client
/// set, else the yank's note, else its own manifest's unless a client
/// cleared it (code review 8.2 F97).
pub fn deprecation(f: &MemberFileView) -> Option<String> {
    if let Some(m) = f.deprecated.as_ref().filter(|m| !m.is_empty()) {
        return Some(m.clone());
    }
    if f.yanked {
        return Some(f.yank_reason.clone().unwrap_or_else(|| YANKED.to_owned()));
    }
    if f.deprecated.is_some() {
        return None;
    }
    let own = |v: &Value| {
        v.get("deprecated")
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    own(&f.facts["extra"]["manifest"]).or_else(|| {
        f.facts["extra"]["manifest"]
            .is_null()
            .then(|| own(&f.facts["upstream"]))
            .flatten()
    })
}

/// A tarball's URL: the registry's own, conventional path
/// (`/{org}/{repo}/@scope/name/-/name-1.0.0.tgz`), so a lockfile written
/// against npmjs resolves here with `replace-registry-host`.
pub fn tarball_url(ctx: &RenderCtx, package: &str, filename: &str) -> String {
    format!(
        "{}{}/{package}/-/{filename}",
        ctx.public_url.trim_end_matches('/'),
        ctx.base_path
    )
}

/// `YYYY-MM-DDThh:mm:ss.sssZ` of ms since the epoch (the packument's
/// `time` values, as npmjs writes them).
pub fn iso(ms: i64) -> String {
    registry_types::time::rfc3339(ms)
}

/// One version as the packument lists it.
struct Row<'a> {
    f: &'a MemberFileView,
    /// Its manifest, `dist` included.
    manifest: Map<String, Value>,
    /// Dist-tags the upstream points at this version.
    upstream_tags: Vec<String>,
}

/// The version's manifest: its tarball's `package.json` when the registry
/// holds the file (facts), else the upstream's (`facts.upstream`); with
/// `dist` pointing at this registry. `None` when neither is known.
fn row<'a>(ctx: &RenderCtx, package: &str, f: &'a MemberFileView) -> Option<Row<'a>> {
    let extra = &f.facts["extra"];
    let upstream = &f.facts["upstream"];
    let upstream_tags: Vec<String> = upstream[UPSTREAM_TAGS]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t.as_str().map(str::to_owned))
        .collect();
    let (mut manifest, mut dist) = if let Some(m) = extra["manifest"].as_object() {
        let mut dist = Map::new();
        for (k, from) in [
            ("shasum", "shasum"),
            ("integrity", "integrity"),
            ("fileCount", "file_count"),
            ("unpackedSize", "unpacked_size"),
        ] {
            if !extra[from].is_null() {
                dist.insert(k.to_owned(), extra[from].clone());
            }
        }
        let mut m = m.clone();
        if extra["has_install_script"] == true {
            m.insert("hasInstallScript".to_owned(), json!(true));
        }
        (m, dist)
    } else {
        let mut m = upstream.as_object()?.clone();
        m.remove(UPSTREAM_TAGS);
        let dist = match m.remove("dist") {
            Some(Value::Object(d)) => d
                .into_iter()
                .filter(|(k, _)| {
                    matches!(
                        k.as_str(),
                        "shasum" | "integrity" | "fileCount" | "unpackedSize"
                    )
                })
                .collect(),
            _ => Map::new(),
        };
        (m, dist)
    };
    dist.insert(
        "tarball".to_owned(),
        json!(tarball_url(ctx, package, &f.filename)),
    );
    // Story 8.2: a verified provenance bundle is stored for the file.
    if f.provenance {
        dist.insert(
            "attestations".to_owned(),
            json!({
                "url": attestations_url(ctx, package, &f.version),
                "provenance": { "predicateType": PROVENANCE_PREDICATE },
            }),
        );
    }
    manifest.insert("name".to_owned(), json!(package));
    manifest.insert("version".to_owned(), json!(f.version));
    manifest.insert("_id".to_owned(), json!(format!("{package}@{}", f.version)));
    manifest.insert("dist".to_owned(), Value::Object(dist));
    // A yank keeps exact pins installable and steers ranges away, as an
    // npm deprecation does; a client's message (story 8.2) says why.
    if f.deprecated.is_some() || f.yanked {
        match deprecation(f) {
            Some(why) => manifest.insert("deprecated".to_owned(), json!(why)),
            None => manifest.remove("deprecated"),
        };
    }
    Some(Row {
        f,
        manifest,
        upstream_tags,
    })
}

/// The rows of a package, oldest first, one per version (the stored
/// tarball of a version, when a proxy also lists it otherwise).
fn rows<'a>(ctx: &RenderCtx, package: &str, files: &'a [MemberFileView]) -> Vec<Row<'a>> {
    let mut by_version: BTreeMap<&str, &MemberFileView> = BTreeMap::new();
    let want = |f: &MemberFileView| name::tarball_name(package, &f.version) == f.filename;
    for f in files {
        if version::parse(&f.version).is_none() {
            continue;
        }
        match by_version.get(f.version.as_str()) {
            Some(prev) if want(prev) && !want(f) => {}
            _ => {
                by_version.insert(&f.version, f);
            }
        }
    }
    let mut out: Vec<Row<'a>> = by_version
        .into_values()
        .filter_map(|f| row(ctx, package, f))
        .collect();
    out.sort_by(|a, b| version::compare(&a.f.version, &b.f.version));
    out
}

/// `dist-tags`: the upstream's tags whose version is listed and not
/// yanked, and
/// `latest` otherwise the newest listed version that is neither a
/// pre-release nor yanked (else the newest listed).
fn dist_tags(rows: &[Row<'_>]) -> Map<String, Value> {
    let mut tags: BTreeMap<String, &str> = BTreeMap::new();
    for r in rows {
        // A version yanked here keeps its pin, never a tag: `latest`
        // then falls back as below, as it does for a yank of a hosted one.
        if r.f.yanked {
            continue;
        }
        for t in &r.upstream_tags {
            // Rows are oldest first: a tag two versions claim (an
            // observation from before the upstream moved it) names the
            // newer.
            tags.insert(t.clone(), &r.f.version);
        }
    }
    // Story 8.2: the tags a client set name their versions, over the
    // upstream's; one naming a version not listed is not shown.
    for r in rows {
        if !r.f.yanked {
            for t in &r.f.tags {
                tags.insert(t.clone(), &r.f.version);
            }
        }
    }
    if !tags.contains_key("latest") {
        let pick = rows
            .iter()
            .rev()
            .find(|r| !r.f.yanked && !version::is_prerelease(&r.f.version))
            .or_else(|| rows.last());
        if let Some(r) = pick {
            tags.insert("latest".to_owned(), &r.f.version);
        }
    }
    tags.into_iter().map(|(k, v)| (k, json!(v))).collect()
}

fn abbreviated(m: &Map<String, Value>) -> Value {
    Value::Object(
        ABBREVIATED_FIELDS
            .iter()
            .filter_map(|k| m.get(*k).map(|v| ((*k).to_owned(), v.clone())))
            .collect(),
    )
}

/// A package's docs: its packument in both variants, and its line of the
/// search corpus when it has a version installers would pick.
pub fn package(ctx: &RenderCtx, package: &str, files: &[MemberFileView]) -> Vec<Doc> {
    let rows = rows(ctx, package, files);
    if rows.is_empty() {
        return Vec::new();
    }
    let tags = dist_tags(&rows);
    let latest = tags
        .get("latest")
        .and_then(Value::as_str)
        .and_then(|v| rows.iter().find(|r| r.f.version == v))
        .unwrap_or_else(|| &rows[rows.len() - 1]);
    let times: Vec<i64> = rows.iter().filter_map(|r| r.f.uploaded_at).collect();
    let modified = times.iter().max().map(|t| iso(*t));
    let mut abbreviated_doc = json!({
        "name": package,
        "dist-tags": tags,
        "versions": rows
            .iter()
            .map(|r| (r.f.version.clone(), abbreviated(&r.manifest)))
            .collect::<Map<String, Value>>(),
    });
    let mut time = Map::new();
    if let (Some(c), Some(m)) = (times.iter().min(), &modified) {
        time.insert("created".to_owned(), json!(iso(*c)));
        time.insert("modified".to_owned(), json!(m));
    }
    for r in &rows {
        if let Some(t) = r.f.uploaded_at {
            time.insert(r.f.version.clone(), json!(iso(t)));
        }
    }
    let mut full = json!({
        "_id": package,
        "name": package,
        "dist-tags": abbreviated_doc["dist-tags"].clone(),
        "versions": rows
            .iter()
            .map(|r| (r.f.version.clone(), Value::Object(r.manifest.clone())))
            .collect::<Map<String, Value>>(),
        "time": time,
    });
    if let Some(m) = &modified {
        abbreviated_doc["modified"] = json!(m);
    }
    for k in [
        "description",
        "keywords",
        "license",
        "homepage",
        "repository",
        "bugs",
        "author",
    ] {
        if let Some(v) = latest.manifest.get(k) {
            full[k] = v.clone();
        }
    }
    let key = package_key(package);
    let mut docs = vec![
        Doc {
            key: key.clone(),
            variant: VARIANT_FULL.to_owned(),
            media_type: FULL_TYPE.to_owned(),
            bytes: serde_json::to_vec(&full).unwrap_or_default(),
        },
        Doc {
            key,
            variant: VARIANT_ABBREVIATED.to_owned(),
            media_type: ABBREVIATED_TYPE.to_owned(),
            bytes: serde_json::to_vec(&abbreviated_doc).unwrap_or_default(),
        },
    ];
    // Story 8.2: `npm dist-tag ls` reads the tags on their own.
    let tags_doc = serde_json::to_vec(&abbreviated_doc["dist-tags"]).unwrap_or_default();
    for variant in [VARIANT_FULL, VARIANT_ABBREVIATED] {
        docs.push(Doc {
            key: dist_tags_key(package),
            variant: variant.to_owned(),
            media_type: FULL_TYPE.to_owned(),
            bytes: tags_doc.clone(),
        });
    }
    if let Some(line) = search_line(&rows, package, latest) {
        docs.push(Doc {
            key: SEARCH_CORPUS_KEY.to_owned(),
            variant: PART_VARIANT.to_owned(),
            media_type: SEARCH_CORPUS_TYPE.to_owned(),
            bytes: line,
        });
    }
    docs
}

/// The package's search line (npm's `/-/v1/search` `package` object):
/// the latest version when the registry holds its file, else the newest
/// held version that is not yanked. A package with no such file (a proxy
/// listing upstream versions only) is not searchable.
fn search_line(rows: &[Row<'_>], package: &str, latest: &Row<'_>) -> Option<Vec<u8>> {
    let held = |r: &Row<'_>| r.f.digest.is_some() && !r.f.yanked;
    let r = if held(latest) {
        latest
    } else {
        rows.iter().rev().find(|r| held(r))?
    };
    let m = &r.manifest;
    let mut line = json!({
        "name": package,
        "version": r.f.version,
        "description": m.get("description").filter(|v| v.is_string()).cloned().unwrap_or(json!("")),
        "keywords": m.get("keywords").filter(|v| v.is_array()).cloned().unwrap_or(json!([])),
        "links": {},
        "maintainers": [],
    });
    if let Some(t) = r.f.uploaded_at {
        line["date"] = json!(iso(t));
    }
    if let Some(s) = name::split(package).0 {
        line["scope"] = json!(s);
    } else {
        line["scope"] = json!("unscoped");
    }
    serde_json::to_vec(&line).ok()
}

/// The root document: `/-/ping`'s `{}`. npm has no package list.
pub fn root() -> Vec<Doc> {
    let mut docs = vec![Doc {
        key: PING_KEY.to_owned(),
        variant: VARIANT_FULL.to_owned(),
        media_type: FULL_TYPE.to_owned(),
        bytes: b"{}".to_vec(),
    }];
    // Story 8.2: no registry signing keys (OQ-8); both variants, as the
    // client's `Accept` may name either.
    for variant in [VARIANT_FULL, VARIANT_ABBREVIATED] {
        docs.push(Doc {
            key: KEYS_KEY.to_owned(),
            variant: variant.to_owned(),
            media_type: FULL_TYPE.to_owned(),
            bytes: br#"{"keys":[]}"#.to_vec(),
        });
    }
    docs
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn ctx() -> RenderCtx {
        RenderCtx {
            base_path: "/default/npm".into(),
            public_url: "http://reg.test".into(),
            repo_id: String::new(),
            params: Default::default(),
            upstream_index: None,
        }
    }

    fn file(version: &str, manifest: Value) -> MemberFileView {
        MemberFileView {
            version: version.into(),
            filename: format!("utils-{version}.tgz"),
            digest: Some(registry_types::Digest::from_bytes([7; 32])),
            size: 10,
            yanked: false,
            facts: json!({ "extra": {
                "manifest": manifest,
                "integrity": "sha512-AAAA",
                "shasum": "ab",
                "file_count": 2,
                "unpacked_size": 30,
            }}),
            uploaded_at: Some(1_765_000_000_000),
            yank_reason: None,
            yanked_at: None,
            provenance: false,
            tags: Vec::new(),
            deprecated: None,
        }
    }

    fn json_of(docs: &[Doc], variant: &str) -> Value {
        serde_json::from_slice(&docs.iter().find(|d| d.variant == variant).unwrap().bytes).unwrap()
    }

    #[test]
    fn packuments_have_both_variants_and_rewritten_tarballs() {
        let files = vec![
            file(
                "1.0.0",
                json!({"name":"@acme/utils","version":"1.0.0","description":"old",
                       "dependencies":{"a":"^1"},"scripts":{"test":"t"}}),
            ),
            file(
                "1.1.0-rc.1",
                json!({"name":"@acme/utils","version":"1.1.0-rc.1"}),
            ),
            file(
                "1.0.1",
                json!({"name":"@acme/utils","version":"1.0.1","description":"new","keywords":["acme"]}),
            ),
        ];
        let docs = package(&ctx(), "@acme/utils", &files);
        // Both packument variants, the dist-tags in both, the search part.
        assert_eq!(docs.len(), 5);
        let tags = docs
            .iter()
            .filter(|d| d.key == "-/package/@acme/utils/dist-tags")
            .collect::<Vec<_>>();
        assert_eq!(tags.len(), 2);
        assert_eq!(tags[0].bytes, br#"{"latest":"1.0.1"}"#);
        let a = json_of(&docs, VARIANT_ABBREVIATED);
        assert_eq!(a["name"], "@acme/utils");
        assert_eq!(a["dist-tags"], json!({"latest": "1.0.1"}));
        let v = &a["versions"]["1.0.0"];
        assert_eq!(
            v["dist"],
            json!({"tarball": "http://reg.test/default/npm/@acme/utils/-/utils-1.0.0.tgz",
                   "shasum": "ab", "integrity": "sha512-AAAA", "fileCount": 2, "unpackedSize": 30})
        );
        assert_eq!(v["dependencies"], json!({"a": "^1"}));
        assert!(v.get("description").is_none() && v.get("scripts").is_none());
        assert!(a.get("modified").is_some());
        let f = json_of(&docs, VARIANT_FULL);
        assert_eq!(f["description"], "new");
        assert_eq!(f["versions"]["1.0.0"]["scripts"], json!({"test": "t"}));
        assert_eq!(f["versions"]["1.0.0"]["_id"], "@acme/utils@1.0.0");
        assert!(f["time"]["1.0.0"].as_str().unwrap().ends_with('Z'));
        let line: Value = serde_json::from_slice(
            &docs
                .iter()
                .find(|d| d.variant == PART_VARIANT)
                .unwrap()
                .bytes,
        )
        .unwrap();
        assert_eq!(
            (
                line["name"].as_str(),
                line["version"].as_str(),
                line["scope"].as_str()
            ),
            (Some("@acme/utils"), Some("1.0.1"), Some("acme"))
        );
    }

    #[test]
    fn an_upstream_tag_never_names_a_version_yanked_here() {
        let mut y = file("2.0.0", json!({}));
        y.yanked = true;
        y.facts["upstream"] = json!({ UPSTREAM_TAGS: ["latest", "next"] });
        let docs = package(&ctx(), "@acme/utils", &[file("1.0.0", json!({})), y]);
        let a = json_of(&docs, VARIANT_ABBREVIATED);
        assert_eq!(a["dist-tags"], json!({"latest": "1.0.0"}));
    }

    #[test]
    fn yanks_deprecate_and_upstream_tags_win_when_listed() {
        let mut y = file("2.0.0", json!({}));
        y.yanked = true;
        y.yank_reason = Some("broken".into());
        let mut up = file("1.5.0", json!({}));
        up.facts = json!({ "upstream": {
            "name": "@acme/utils", "version": "1.5.0", "dependencies": {"b": "1"},
            "dist": {"tarball": "https://registry.npmjs.org/@acme/utils/-/utils-1.5.0.tgz",
                     "integrity": "sha512-UP", "shasum": "cd", "signatures": []},
            UPSTREAM_TAGS: ["next"],
        }});
        up.digest = None;
        let docs = package(&ctx(), "@acme/utils", &[file("1.0.0", json!({})), up, y]);
        let a = json_of(&docs, VARIANT_ABBREVIATED);
        assert_eq!(a["dist-tags"], json!({"latest": "1.5.0", "next": "1.5.0"}));
        assert_eq!(a["versions"]["2.0.0"]["deprecated"], "broken");
        let up = &a["versions"]["1.5.0"];
        assert_eq!(up["dependencies"], json!({"b": "1"}));
        assert_eq!(
            up["dist"],
            json!({"integrity": "sha512-UP", "shasum": "cd",
                   "tarball": "http://reg.test/default/npm/@acme/utils/-/utils-1.5.0.tgz"})
        );
        // Not held: no search line from it; 1.0.0 is.
        let part = docs.iter().find(|d| d.variant == PART_VARIANT).unwrap();
        assert!(String::from_utf8_lossy(&part.bytes).contains("\"1.0.0\""));
        // Nothing held at all: no search line.
        let mut only = file("3.0.0", json!({}));
        only.digest = None;
        assert!(
            package(&ctx(), "p", &[only])
                .iter()
                .all(|d| d.variant != PART_VARIANT)
        );
        assert!(package(&ctx(), "p", &[]).is_empty());
    }

    /// Story 8.2: tags a client set win over the computed `latest` and
    /// the upstream's, except on a version yanked or not listed; a
    /// deprecation message shows on the version; a stored provenance
    /// bundle is pointed at; a file with none of these renders as before.
    #[test]
    fn client_tags_messages_and_provenance_render() {
        let m = |v: &str| json!({"name": "@acme/utils", "version": v});
        let plain = vec![file("1.0.0", m("1.0.0")), file("2.0.0", m("2.0.0"))];
        let before = package(&ctx(), "@acme/utils", &plain);
        let mut files = plain.clone();
        files[0].tags = vec!["latest".into(), "legacy".into()];
        files[0].deprecated = Some("use 2.x".into());
        files[1].tags = vec!["next".into()];
        files[1].provenance = true;
        let docs = package(&ctx(), "@acme/utils", &files);
        let a = json_of(&docs, VARIANT_ABBREVIATED);
        assert_eq!(
            a["dist-tags"],
            json!({"latest": "1.0.0", "legacy": "1.0.0", "next": "2.0.0"})
        );
        assert_eq!(a["versions"]["1.0.0"]["deprecated"], "use 2.x");
        assert!(a["versions"]["2.0.0"].get("deprecated").is_none());
        assert_eq!(
            a["versions"]["2.0.0"]["dist"]["attestations"],
            json!({"url": "http://reg.test/default/npm/-/npm/v1/attestations/@acme%2futils@2.0.0",
                   "provenance": {"predicateType": PROVENANCE_PREDICATE}})
        );
        assert!(a["versions"]["1.0.0"]["dist"].get("attestations").is_none());
        // A yanked version keeps no tag: `latest` falls back.
        files[0].yanked = true;
        let a = json_of(&package(&ctx(), "@acme/utils", &files), VARIANT_ABBREVIATED);
        assert_eq!(a["dist-tags"], json!({"latest": "2.0.0", "next": "2.0.0"}));
        assert_eq!(a["versions"]["1.0.0"]["deprecated"], "use 2.x");
        // Nothing set: the same bytes as a render without the fields.
        assert_eq!(package(&ctx(), "@acme/utils", &plain), before);
    }

    /// Code review 8.2 F97: a client's `""` clears a message the
    /// version's own manifest carries (`npm deprecate pkg@v ""`), and a
    /// yank still says why.
    #[test]
    fn a_cleared_message_hides_the_manifest_s_own() {
        let own = json!({"name": "p", "version": "1.0.0", "deprecated": "old"});
        let mut f = file("1.0.0", own);
        let a = json_of(&package(&ctx(), "p", &[f.clone()]), VARIANT_ABBREVIATED);
        assert_eq!(a["versions"]["1.0.0"]["deprecated"], "old");
        assert_eq!(deprecation(&f).as_deref(), Some("old"));
        f.deprecated = Some(String::new());
        assert_eq!(deprecation(&f), None);
        for variant in [VARIANT_ABBREVIATED, VARIANT_FULL] {
            let d = json_of(&package(&ctx(), "p", &[f.clone()]), variant);
            assert!(d["versions"]["1.0.0"].get("deprecated").is_none(), "{d}");
        }
        f.yanked = true;
        assert_eq!(deprecation(&f).as_deref(), Some(YANKED));
    }
}

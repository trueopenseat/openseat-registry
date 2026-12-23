//! The native `npm` repository type (E08; spine AD-11 keeps npm native).
//!
//! Routes, relative to `/{org}/{repo}/` (AD-14):
//!
//! | Method | Path | Serves |
//! |---|---|---|
//! | GET | `-/ping` | `{}` (the root document) |
//! | GET | `-/v1/search` | search over the published packages (host `json_api` `search`) |
//! | GET | `{name}`, `@{scope}/{name}`, `@{scope}%2f{name}` | the packument, full or abbreviated by `Accept` |
//! | GET | `{name}/-/{name}-{version}.tgz`, `@{scope}/{name}/-/{name}-{version}.tgz` | a tarball |
//! | PUT | the tarball paths | an upload of the tarball, published as `npm publish` is (story 8.2, F48) |
//! | PUT | `{name}`, `@{scope}%2f{name}` | `npm publish` and `npm deprecate` (story 8.2) |
//! | GET | `-/package/{name}/dist-tags` | the package's dist-tags |
//! | PUT, DELETE | `-/package/{name}/dist-tags/{tag}` | `npm dist-tag add` and `rm` (grant `dist_tag`) |
//! | PUT, DELETE | `{name}/-rev/{rev}`, the packument and tarball paths | unpublish: refused (INV-3) |
//! | GET | `-/npm/v1/attestations/{name}@{version}` | the version's provenance bundle (preview) |
//! | GET | `-/npm/v1/keys` | `{"keys":[]}`: no registry signatures (OQ-8) |
//! | POST | `-/npm/v1/security/advisories/bulk` | `npm audit`: advisories from recorded OSV verdicts (host `json_api` `advisories`, story 8.3) |
//!
//! The type is pure (ADR-003): it reads tarballs, never extracts or runs
//! them, and renders documents from what the host hands it.

pub mod codec;
#[cfg(feature = "fixtures")]
pub mod fixture;
pub mod name;
pub mod publish;
pub mod render;
pub mod tarball;
pub mod version;

use registry_repo::types::*;
use registry_types::Error;
use serde_json::{Map, Value, json};
use std::io::Read;

/// The type's name.
pub const TYPE_NAME: &str = "npm";
pub const TARBALL_MEDIA_TYPE: &str = "application/vnd.openseat.npm.tarball";
/// The `json_api` name of the search route (host-api-v1: the host's
/// behaviour over [`render::SEARCH_CORPUS_KEY`]).
pub const SEARCH_API: &str = "search";
/// The `json_api` name of the bulk advisory route (host-api-v1: the
/// host's projection of recorded OSV verdicts; story 8.3).
pub const ADVISORIES_API: &str = "advisories";

/// The `npm` repository type.
pub struct NpmType {
    manifest: Manifest,
    routes: Vec<Route>,
}

impl Default for NpmType {
    fn default() -> Self {
        Self::new()
    }
}

impl NpmType {
    pub fn new() -> Self {
        let route = |method, pattern: &str, kind, package: Option<&str>| Route {
            method,
            pattern: pattern.to_owned(),
            kind,
            package: package.map(str::to_owned),
        };
        let doc = || RouteKind::IndexDoc {
            key: "{package}".to_owned(),
        };
        let scoped = Some("@{scope}/{name}");
        let mut routes = vec![
            // The first placeholder-free index route is the root a dated
            // view probes.
            route(
                Method::Get,
                render::PING_KEY,
                RouteKind::IndexDoc {
                    key: render::PING_KEY.to_owned(),
                },
                None,
            ),
            route(
                Method::Get,
                "-/v1/search",
                RouteKind::JsonApi {
                    name: SEARCH_API.to_owned(),
                },
                None,
            ),
            // Story 8.3: `npm audit` (host `json_api` `advisories`).
            route(
                Method::Post,
                "-/npm/v1/security/advisories/bulk",
                RouteKind::JsonApi {
                    name: ADVISORIES_API.to_owned(),
                },
                None,
            ),
            route(
                Method::Get,
                render::KEYS_KEY,
                RouteKind::IndexDoc {
                    key: render::KEYS_KEY.to_owned(),
                },
                None,
            ),
        ];
        // Story 8.2: dist-tags and attestations, by the name as npm
        // escapes it (`@scope%2fname`, either case), or unscoped.
        let tags_doc = || RouteKind::IndexDoc {
            key: render::dist_tags_key("{package}"),
        };
        for (name, package, file) in [
            ("@{scope}%2f{name}", scoped, "{name}-{version}.tgz"),
            ("@{scope}%2F{name}", scoped, "{name}-{version}.tgz"),
            ("{package}", None, "{package}-{version}.tgz"),
        ] {
            routes.push(route(
                Method::Get,
                &format!("-/package/{name}/dist-tags"),
                tags_doc(),
                package,
            ));
            for method in [Method::Put, Method::Delete] {
                routes.push(route(
                    method,
                    &format!("-/package/{name}/dist-tags/{{tag}}"),
                    RouteKind::DistTag,
                    package,
                ));
            }
            routes.push(route(
                Method::Get,
                &format!("-/npm/v1/attestations/{name}@{{version}}"),
                RouteKind::Attestations {
                    filename: file.to_owned(),
                },
                package,
            ));
        }
        // A scoped name as npm writes it (`@scope%2fname`, either case),
        // and as a path (`@scope/name`); then an unscoped one.
        for scope_path in ["@{scope}%2f{name}", "@{scope}%2F{name}", "@{scope}/{name}"] {
            routes.push(route(Method::Get, scope_path, doc(), scoped));
            routes.push(route(
                Method::Put,
                scope_path,
                RouteKind::PackageDoc,
                scoped,
            ));
            routes.push(route(
                Method::Delete,
                scope_path,
                RouteKind::Unpublish,
                scoped,
            ));
            let rev = format!("{scope_path}/-rev/{{rev}}");
            for method in [Method::Put, Method::Delete] {
                routes.push(route(method, &rev, RouteKind::Unpublish, scoped));
            }
            routes.push(route(
                Method::Delete,
                &format!("{scope_path}/-/{{file}}/-rev/{{rev}}"),
                RouteKind::Unpublish,
                scoped,
            ));
            let tgz = format!("{scope_path}/-/{{name}}-{{version}}.tgz");
            routes.push(route(Method::Delete, &tgz, RouteKind::Unpublish, scoped));
            for (method, kind) in [
                (
                    Method::Get,
                    RouteKind::BlobAt {
                        filename: "{name}-{version}.tgz".to_owned(),
                    },
                ),
                (
                    Method::Put,
                    RouteKind::UploadAt {
                        filename: "{name}-{version}.tgz".to_owned(),
                    },
                ),
            ] {
                routes.push(route(method, &tgz, kind, scoped));
            }
        }
        routes.push(route(Method::Get, "{package}", doc(), None));
        routes.push(route(Method::Put, "{package}", RouteKind::PackageDoc, None));
        routes.push(route(
            Method::Delete,
            "{package}",
            RouteKind::Unpublish,
            None,
        ));
        for method in [Method::Put, Method::Delete] {
            routes.push(route(
                method,
                "{package}/-rev/{rev}",
                RouteKind::Unpublish,
                None,
            ));
        }
        routes.push(route(
            Method::Delete,
            "{package}/-/{file}/-rev/{rev}",
            RouteKind::Unpublish,
            None,
        ));
        routes.push(route(
            Method::Delete,
            "{package}/-/{package}-{version}.tgz",
            RouteKind::Unpublish,
            None,
        ));
        for (method, kind) in [
            (
                Method::Get,
                RouteKind::BlobAt {
                    filename: "{package}-{version}.tgz".to_owned(),
                },
            ),
            (
                Method::Put,
                RouteKind::UploadAt {
                    filename: "{package}-{version}.tgz".to_owned(),
                },
            ),
        ] {
            routes.push(route(
                method,
                "{package}/-/{package}-{version}.tgz",
                kind,
                None,
            ));
        }
        Self {
            manifest: Manifest {
                name: TYPE_NAME.to_owned(),
                api: 1,
                media_types: vec![TARBALL_MEDIA_TYPE.to_owned()],
                default_hold: default_hold(TYPE_NAME),
                purl_type: "npm".to_owned(),
                aggregates: vec![Aggregate {
                    key: render::SEARCH_CORPUS_KEY.to_owned(),
                    gzip_key: None,
                    media_type: render::SEARCH_CORPUS_TYPE.to_owned(),
                    separator: "\n".to_owned(),
                    ..Aggregate::default()
                }],
                params: Vec::new(),
                // npm asks `application/vnd.npm.install-v1+json; q=1.0,
                // application/json; q=0.8, */*`: the abbreviated document;
                // a browser or `npm view` without one reads the full.
                variants: vec![
                    Variant {
                        name: render::VARIANT_ABBREVIATED.to_owned(),
                        media_types: vec![render::ABBREVIATED_TYPE.to_owned()],
                        default: false,
                    },
                    Variant {
                        name: render::VARIANT_FULL.to_owned(),
                        media_types: vec![render::FULL_TYPE.to_owned()],
                        default: true,
                    },
                ],
                redirect_unnormalised: false,
                sidecars: Vec::new(),
            },
            routes,
        }
    }
}

fn bad_manifest(what: impl Into<String>) -> TypeError {
    TypeError::new("npm.bad_manifest", what)
}

/// `v1.0.0` and `=1.0.0` as npm cleans them (an old upstream tarball's
/// `package.json` may spell its version so).
fn clean(v: &str) -> &str {
    v.trim().trim_start_matches(['v', '=']).trim()
}

/// The keys of `package.json` the registry keeps: not the README (the
/// packument does not carry it), not npm's own `_` fields.
fn kept_manifest(m: &Map<String, Value>) -> Map<String, Value> {
    m.iter()
        .filter(|(k, _)| {
            !matches!(k.as_str(), "readme" | "readmeFilename")
                && (!k.starts_with('_') || k.as_str() == "_hasShrinkwrap")
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Whether npm runs a script of the package at install: one of the
/// install lifecycle scripts, or `node-gyp rebuild` for a `binding.gyp`
/// with no `install`/`preinstall` of its own, unless `gypfile` is `false`.
fn has_install_script(m: &Map<String, Value>, binding_gyp: bool) -> bool {
    let scripts = m.get("scripts").and_then(Value::as_object);
    let has = |k: &str| scripts.is_some_and(|s| s.get(k).is_some_and(Value::is_string));
    has("preinstall")
        || has("install")
        || has("postinstall")
        || (binding_gyp && m.get("gypfile") != Some(&Value::Bool(false)))
}

impl RepoType for NpmType {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn routes(&self) -> &[Route] {
        &self.routes
    }

    fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
        name::normalise(raw).ok_or_else(|| {
            TypeError::new(
                "npm.invalid_name",
                format!("`{raw}` is not an npm package name"),
            )
        })
    }

    /// The upload's name and version, its file name and its
    /// `package.json` must agree.
    fn validate(
        &self,
        up: &UploadInput,
        archive: &ArchiveReader,
    ) -> Result<ValidatedArtifact, TypeError> {
        let package = self.normalise_name(&up.package)?;
        if up.source == UploadSource::Client {
            name::check_new(&package).map_err(|m| TypeError::new("npm.invalid_name", m))?;
        }
        if version::parse(&up.version).is_none() {
            return Err(TypeError::new(
                "npm.invalid_version",
                format!("`{}` is not a SemVer 2.0 version", up.version),
            ));
        }
        // npm treats `1.0.0+a` and `1.0.0+b` as one version (npm publish
        // strips build metadata): refused, never stripped (F51).
        if up.version.contains('+') {
            return Err(TypeError::new(
                "npm.invalid_version",
                format!("`{}`: the version may not carry build metadata", up.version),
            ));
        }
        let want = name::tarball_name(&package, &up.version);
        if up.filename != want {
            return Err(TypeError::new(
                "npm.invalid_filename",
                format!("the tarball is named `{want}`, not `{}`", up.filename),
            ));
        }
        let p = tarball::read(archive)?;
        let m_name = p
            .manifest
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| bad_manifest("package.json has no name"))?;
        if m_name != package {
            return Err(TypeError::new(
                "npm.metadata_mismatch",
                format!("package.json names `{m_name}`, the upload `{package}`"),
            ));
        }
        let m_version = p
            .manifest
            .get("version")
            .and_then(Value::as_str)
            .ok_or_else(|| bad_manifest("package.json has no version"))?;
        let same = match up.source {
            UploadSource::Client => m_version == up.version,
            UploadSource::Upstream => clean(m_version) == up.version,
        };
        if !same {
            return Err(TypeError::new(
                "npm.metadata_mismatch",
                format!(
                    "package.json says version {m_version}, the upload {}",
                    up.version
                ),
            ));
        }
        Ok(ValidatedArtifact {
            purl: name::purl(&package, &up.version),
            package,
            version: up.version.clone(),
            filename: up.filename.clone(),
            media_type: TARBALL_MEDIA_TYPE.to_owned(),
            sidecars: Vec::new(),
        })
    }

    fn facts(&self, a: &ValidatedArtifact, archive: &ArchiveReader) -> Result<Value, TypeError> {
        use sha2::Digest as _;
        let p = tarball::read(archive)?;
        let (mut s512, mut s1) = (sha2::Sha512::new(), sha1::Sha1::default());
        let mut buf = vec![0u8; 256 << 10];
        let mut s = archive.stream();
        loop {
            let n = s
                .read(&mut buf)
                .map_err(|e| TypeError::new("npm.not_a_tarball", e.to_string()))?;
            if n == 0 {
                break;
            }
            s512.update(&buf[..n]);
            s1.update(&buf[..n]);
        }
        use base64::Engine as _;
        let integrity = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(s512.finalize())
        );
        let m = &p.manifest;
        let mut deps = Vec::new();
        for kind in ["dependencies", "optionalDependencies", "peerDependencies"] {
            for (n, r) in m.get(kind).and_then(Value::as_object).into_iter().flatten() {
                if let Some(r) = r.as_str() {
                    deps.push(json!({ "name": n, "requirement": r, "kind": kind }));
                }
            }
        }
        let mut extra = json!({
            "manifest": kept_manifest(m),
            "integrity": integrity,
            "shasum": hex::encode(s1.finalize()),
            "file_count": p.file_count,
            "unpacked_size": p.unpacked_size,
            "has_install_script": has_install_script(m, p.binding_gyp),
        });
        if let Some(d) = m.get("description").and_then(Value::as_str) {
            extra["description"] = json!(d);
        }
        let mut facts = json!({
            "purl": a.purl,
            "name": a.package,
            "version": a.version,
            "dependencies": deps,
            "extra": extra,
        });
        let licence = match m.get("license") {
            Some(Value::String(l)) => Some(l.clone()),
            Some(Value::Object(o)) => o.get("type").and_then(Value::as_str).map(str::to_owned),
            _ => None,
        };
        if let Some(l) = licence.filter(|l| !l.is_empty() && !l.contains('\n')) {
            facts["licence"] = json!(l);
        }
        let author = match m.get("author") {
            Some(Value::String(a)) => Some(a.clone()),
            Some(Value::Object(o)) => o.get("name").and_then(Value::as_str).map(str::to_owned),
            _ => None,
        };
        if let Some(a) = author.filter(|a| !a.is_empty() && !a.contains('\n')) {
            facts["publisher"] = json!(a);
        }
        Ok(facts)
    }

    fn render_package(
        &self,
        ctx: &RenderCtx,
        package: &str,
        files: &[MemberFileView],
    ) -> Result<Vec<Doc>, TypeError> {
        Ok(render::package(ctx, package, files))
    }

    fn render_root(&self, _ctx: &RenderCtx, _packages: &[String]) -> Result<Vec<Doc>, TypeError> {
        Ok(render::root())
    }

    fn package_doc_keys(&self, package: &str) -> Vec<(String, String)> {
        let key = render::package_key(package);
        let tags = render::dist_tags_key(package);
        vec![
            (key.clone(), render::VARIANT_FULL.to_owned()),
            (key, render::VARIANT_ABBREVIATED.to_owned()),
            (tags.clone(), render::VARIANT_FULL.to_owned()),
            (tags, render::VARIANT_ABBREVIATED.to_owned()),
        ]
    }

    fn package_write(
        &self,
        package: &str,
        body: &[u8],
        current: &[MemberFileView],
    ) -> Result<PackageWrite, TypeError> {
        publish::package_write(package, body, current)
    }

    fn check_tag(&self, tag: &str) -> Result<(), TypeError> {
        publish::check_tag(tag)
    }

    /// `{"error": …, "code": …}`, as the npm registry answers (npm prints
    /// `error`); a type refusal adds its own code and message.
    fn shape_error(&self, e: &Error) -> ShapedError {
        let detail = e.detail.as_ref();
        let mut error = e.message.clone();
        if let Some(m) = detail.and_then(|d| d["type_message"].as_str()) {
            error = format!("{error}: {m}");
        }
        let mut body = json!({ "error": error, "code": e.code.as_str() });
        if let Some(d) = detail {
            body["openseat"] = d.clone();
        }
        ShapedError {
            content_type: "application/json".to_owned(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
        }
    }

    fn upstream(&self) -> Option<&dyn UpstreamCodec> {
        Some(&codec::NpmCodec)
    }
}

#[cfg(all(test, feature = "fixtures"))]
mod tests {
    use super::*;
    use fixture::Pkg;

    fn up(
        package: &str,
        version: &str,
        filename: &str,
        bytes: Vec<u8>,
    ) -> (UploadInput, ArchiveReader) {
        (
            UploadInput {
                package: package.into(),
                version: version.into(),
                filename: filename.into(),
                size: bytes.len() as u64,
                source: UploadSource::Client,
                upstream_meta: None,
            },
            ArchiveReader::from_bytes(bytes),
        )
    }

    #[test]
    fn binding_gyp_runs_at_install_unless_gypfile_is_false() {
        let m = |v: Value| v.as_object().unwrap().clone();
        assert!(has_install_script(&m(json!({})), true));
        assert!(!has_install_script(&m(json!({"gypfile": false})), true));
        assert!(has_install_script(
            &m(json!({"gypfile": false, "scripts": {"install": "x"}})),
            true
        ));
        assert!(!has_install_script(&m(json!({})), false));
    }

    #[test]
    fn routes_name_scoped_and_unscoped_packages() {
        let t = NpmType::new();
        let get = |p: &str| match_route(t.routes(), Method::Get, p);
        for p in ["@acme%2futils", "@acme%2Futils", "@acme/utils"] {
            let m = get(p).unwrap();
            assert_eq!(m.param("package"), "@acme/utils", "{p}");
            assert_eq!(m.doc_key().as_deref(), Some("@acme/utils"));
        }
        // One spelling family per name: the unscoped route never decodes
        // to a scoped one (`@acme/utils` under file name `@acme/utils-…`).
        for p in [
            "%40acme%2futils",
            "%40acme%2Futils/-/%40acme%2Futils-1.0.0.tgz",
        ] {
            assert!(get(p).is_err(), "{p}");
        }
        let m = get("@acme/utils/-/utils-1.0.0-rc.1.tgz").unwrap();
        assert!(m.is_blob());
        assert_eq!(
            (
                m.param("package"),
                m.param("version"),
                m.filename().as_str()
            ),
            ("@acme/utils", "1.0.0-rc.1", "utils-1.0.0-rc.1.tgz")
        );
        let m = get("lodash-es/-/lodash-es-4.17.21.tgz").unwrap();
        assert_eq!(
            (m.param("package"), m.param("version")),
            ("lodash-es", "4.17.21")
        );
        let m = get("lodash").unwrap();
        assert_eq!(m.doc_key().as_deref(), Some("lodash"));
        assert_eq!(get("-/ping").unwrap().doc_key().as_deref(), Some("-/ping"));
        assert!(matches!(
            get("-/v1/search").unwrap().kind,
            RouteKind::JsonApi { .. }
        ));
        // A tarball named for another package matches nothing.
        assert!(get("lodash/-/underscore-1.0.0.tgz").is_err());
        assert!(get("@acme/utils/-/other-1.0.0.tgz").is_err());
        let m = match_route(t.routes(), Method::Put, "@acme/utils/-/utils-1.0.0.tgz").unwrap();
        assert!(m.is_upload());
        assert_eq!(m.param("package"), "@acme/utils");
    }

    /// Story 8.2's routes: publish documents, dist-tags, attestations,
    /// keys, and every unpublish request npm sends.
    #[test]
    fn publish_tag_and_attestation_routes() {
        let t = NpmType::new();
        let at = |m: Method, p: &str| match_route(t.routes(), m, p);
        for p in ["@acme%2futils", "@acme%2Futils", "@acme/utils", "lodash"] {
            let m = at(Method::Put, p).unwrap();
            assert_eq!(m.kind, RouteKind::PackageDoc, "{p}");
            assert!(m.is_write());
            assert_eq!(at(Method::Delete, p).unwrap().kind, RouteKind::Unpublish);
        }
        assert_eq!(
            at(Method::Put, "@acme%2futils").unwrap().param("package"),
            "@acme/utils"
        );
        for (m, p) in [
            (Method::Put, "@acme%2futils/-rev/1-abc"),
            (Method::Delete, "@acme%2futils/-rev/undefined"),
            (Method::Put, "lodash/-rev/undefined"),
            (Method::Delete, "@acme/utils/-/utils-1.0.0.tgz/-rev/1-abc"),
            (Method::Delete, "lodash/-/lodash-1.0.0.tgz/-rev/1-abc"),
            (Method::Delete, "lodash/-/lodash-1.0.0.tgz"),
            (Method::Delete, "@acme/utils/-/utils-1.0.0.tgz"),
        ] {
            assert_eq!(at(m, p).unwrap().kind, RouteKind::Unpublish, "{p}");
        }
        for p in [
            "-/package/@acme%2futils/dist-tags",
            "-/package/lodash/dist-tags",
        ] {
            let m = at(Method::Get, p).unwrap();
            let pkg = m.param("package").to_owned();
            assert_eq!(m.doc_key().unwrap(), format!("-/package/{pkg}/dist-tags"));
        }
        let m = at(Method::Put, "-/package/@acme%2futils/dist-tags/beta").unwrap();
        assert_eq!(
            (m.kind.clone(), m.param("package"), m.param("tag")),
            (RouteKind::DistTag, "@acme/utils", "beta")
        );
        assert!(at(Method::Delete, "-/package/lodash/dist-tags/beta").is_ok());
        let m = at(
            Method::Get,
            "-/npm/v1/attestations/@acme%2futils@1.0.0-rc.1",
        )
        .unwrap();
        assert_eq!(
            (
                m.param("package"),
                m.param("version"),
                m.filename().as_str()
            ),
            ("@acme/utils", "1.0.0-rc.1", "utils-1.0.0-rc.1.tgz")
        );
        let m = at(Method::Get, "-/npm/v1/attestations/lodash@4.17.21").unwrap();
        assert_eq!(m.filename(), "lodash-4.17.21.tgz");
        assert_eq!(
            at(Method::Get, "-/npm/v1/keys")
                .unwrap()
                .doc_key()
                .as_deref(),
            Some("-/npm/v1/keys")
        );
        // The root a dated view probes is still the ping.
        let first = t
            .routes()
            .iter()
            .find(|r| matches!(&r.kind, RouteKind::IndexDoc { key } if !key.contains('{')))
            .unwrap();
        assert_eq!(first.pattern, "-/ping");
    }

    #[test]
    fn uploads_agree_with_their_package_json() {
        let t = NpmType::new();
        let p = Pkg::new("@acme/utils", "1.0.0")
            .keywords(&["acme"])
            .dep("left-pad", "^1.3.0")
            .extra(
                json!({"scripts": {"postinstall": "node x"}, "readme": "r", "_from": "x",
                          "author": {"name": "Ada"}}),
            );
        let (u, a) = up("@acme/utils", "1.0.0", &p.filename(), p.tarball());
        let v = t.validate(&u, &a).unwrap();
        assert_eq!(v.purl, "pkg:npm/%40acme/utils@1.0.0");
        assert_eq!(v.media_type, TARBALL_MEDIA_TYPE);
        let f = t.facts(&v, &a).unwrap();
        assert_eq!(f["licence"], "MIT");
        assert_eq!(f["publisher"], "Ada");
        assert_eq!(
            f["dependencies"],
            json!([{"name": "left-pad", "requirement": "^1.3.0", "kind": "dependencies"}])
        );
        let x = &f["extra"];
        assert!(x["integrity"].as_str().unwrap().starts_with("sha512-"));
        assert_eq!(x["shasum"].as_str().unwrap().len(), 40);
        assert_eq!(x["has_install_script"], true);
        assert!(x["manifest"].get("readme").is_none() && x["manifest"].get("_from").is_none());
        assert_eq!(x["manifest"]["keywords"], json!(["acme"]));
        let refuse = |p: &str, v: &str, f: &str, b: Vec<u8>| {
            let (u, a) = up(p, v, f, b);
            t.validate(&u, &a).unwrap_err().code
        };
        let tb = p.tarball();
        assert_eq!(
            refuse("@acme/utils", "1.0.1", "utils-1.0.1.tgz", tb.clone()),
            "npm.metadata_mismatch"
        );
        let plus = Pkg::new("@acme/utils", "1.0.0+a");
        assert_eq!(
            refuse("@acme/utils", "1.0.0+a", &plus.filename(), plus.tarball()),
            "npm.invalid_version",
            "build metadata is refused, not stripped"
        );
        assert_eq!(
            refuse("@acme/other", "1.0.0", "other-1.0.0.tgz", tb.clone()),
            "npm.metadata_mismatch"
        );
        assert_eq!(
            refuse("@acme/utils", "1.0.0", "utils-1.0.0.tar.gz", tb.clone()),
            "npm.invalid_filename"
        );
        assert_eq!(
            refuse("@acme/utils", "1.0", "utils-1.0.tgz", tb.clone()),
            "npm.invalid_version"
        );
        assert_eq!(
            refuse("Acme", "1.0.0", "Acme-1.0.0.tgz", tb.clone()),
            "npm.invalid_name"
        );
        assert_eq!(
            refuse("a b", "1.0.0", "a b-1.0.0.tgz", tb),
            "npm.invalid_name"
        );
        // An upstream's old capitalised name and `v`-version pass.
        let old = Pkg::new("JSONStream", "v1.0.0");
        let (mut u, a) = up("JSONStream", "1.0.0", "JSONStream-1.0.0.tgz", old.tarball());
        u.source = UploadSource::Upstream;
        assert!(t.validate(&u, &a).is_ok());
    }

    #[test]
    fn errors_are_npm_shaped() {
        let t = NpmType::new();
        let e = Error::new(
            registry_types::RegistryCode::ArtifactQuarantined,
            "quarantined",
        );
        let s = t.shape_error(&e);
        assert_eq!(s.content_type, "application/json");
        let b: Value = serde_json::from_slice(&s.body).unwrap();
        assert_eq!(b["error"], "quarantined");
        assert_eq!(b["code"], "artifact.quarantined");
        let r = TypeError::new("npm.bad_manifest", "no name").into_error();
        let b: Value = serde_json::from_slice(&t.shape_error(&r).body).unwrap();
        assert!(b["error"].as_str().unwrap().ends_with(": no name"));
    }
}

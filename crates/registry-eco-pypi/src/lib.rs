//! The native `pypi` repository type (E07; spine AD-11 keeps PyPI native,
//! and the "PyPI moved to Starlark" trigger of the spine's deferred
//! decisions is unmet).
//!
//! Routes, relative to `/{org}/{repo}/` (AD-14):
//!
//! | Method | Path | Serves |
//! |---|---|---|
//! | GET | `simple/` | the project list, JSON or HTML by `Accept` |
//! | GET | `simple/{package}/` | a project page, JSON or HTML by `Accept` |
//! | GET | `files/{package}/{version}/{filename}` | a file; `….metadata` its core metadata (PEP 658) |
//! | POST | `legacy/` | the legacy upload API (twine, `uv publish`) |
//!
//! The type is pure (ADR-003): it parses archives, never extracts or runs
//! them, and renders documents from what the host hands it.

pub mod codec;
pub mod dist;
#[cfg(feature = "fixtures")]
pub mod fixture;
pub mod name;
pub mod render;
pub mod version;

use dist::{Kind, Metadata};
use registry_repo::types::*;
use registry_types::Error;
use serde_json::json;

/// The type's name.
pub const TYPE_NAME: &str = "pypi";
pub const WHEEL_MEDIA_TYPE: &str = "application/vnd.openseat.pypi.wheel";
pub const SDIST_MEDIA_TYPE: &str = "application/vnd.openseat.pypi.sdist";
/// The suffix of a file's core metadata (PEP 658).
pub const METADATA_SUFFIX: &str = ".metadata";
/// The suffix's media type: core metadata is email-header text.
pub const METADATA_MEDIA_TYPE: &str = "text/plain; charset=utf-8";

/// The `pypi` repository type.
pub struct PypiType {
    manifest: Manifest,
    routes: Vec<Route>,
}

impl Default for PypiType {
    fn default() -> Self {
        Self::new()
    }
}

impl PypiType {
    pub fn new() -> Self {
        let route = |method, pattern: &str, kind| Route {
            method,
            pattern: pattern.to_owned(),
            kind,
            package: None,
        };
        Self {
            manifest: Manifest {
                name: TYPE_NAME.to_owned(),
                api: 1,
                media_types: vec![WHEEL_MEDIA_TYPE.to_owned(), SDIST_MEDIA_TYPE.to_owned()],
                default_hold: default_hold(TYPE_NAME),
                purl_type: "pypi".to_owned(),
                aggregates: Vec::new(),
                params: Vec::new(),
                // PEP 691: JSON is preferred on a tie; no `Accept` (a
                // browser, a legacy client) reads HTML.
                variants: vec![
                    Variant {
                        name: render::VARIANT_JSON.to_owned(),
                        media_types: vec![
                            render::JSON_TYPE.to_owned(),
                            "application/vnd.pypi.simple.latest+json".to_owned(),
                        ],
                        default: false,
                    },
                    Variant {
                        name: render::VARIANT_HTML.to_owned(),
                        media_types: vec![
                            render::HTML_TYPE.to_owned(),
                            "application/vnd.pypi.simple.latest+html".to_owned(),
                            "text/html".to_owned(),
                        ],
                        default: true,
                    },
                ],
                redirect_unnormalised: true,
                sidecars: vec![SidecarDecl {
                    suffix: METADATA_SUFFIX.to_owned(),
                    media_type: METADATA_MEDIA_TYPE.to_owned(),
                }],
            },
            routes: vec![
                route(
                    Method::Get,
                    "simple/",
                    RouteKind::IndexDoc {
                        key: render::root_key(),
                    },
                ),
                route(
                    Method::Get,
                    "simple/{package}/",
                    RouteKind::IndexDoc {
                        key: "simple/{package}/".to_owned(),
                    },
                ),
                route(
                    Method::Get,
                    "files/{package}/{version}/{filename}",
                    RouteKind::Blob,
                ),
                route(
                    Method::Post,
                    "legacy/",
                    RouteKind::FormUpload(FormFields {
                        file: "content".to_owned(),
                        package: "name".to_owned(),
                        version: "version".to_owned(),
                        sha256: Some("sha256_digest".to_owned()),
                        action: Some((":action".to_owned(), "file_upload".to_owned())),
                        // twine `--attestations`, uv: PEP 740 objects.
                        attestations: Some("attestations".to_owned()),
                    }),
                ),
                // PEP 740 Integrity API (story 7.2).
                route(
                    Method::Get,
                    "integrity/{package}/{version}/{filename}/provenance",
                    RouteKind::Provenance,
                ),
            ],
        }
    }
}

/// A distribution's core metadata, read and checked against its upload.
struct Read {
    kind: Kind,
    raw: Vec<u8>,
    meta: Metadata,
}

fn mismatch(what: impl Into<String>) -> TypeError {
    TypeError::new("pypi.metadata_mismatch", what)
}

fn read(up_filename: &str, archive: &ArchiveReader) -> Result<Read, TypeError> {
    let d = dist::parse_filename(up_filename)?;
    let raw = dist::read_metadata(d.kind, archive)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| TypeError::new("pypi.bad_metadata", "the core metadata is not UTF-8"))?;
    Ok(Read {
        kind: d.kind,
        meta: Metadata::parse(text),
        raw,
    })
}

impl RepoType for PypiType {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn routes(&self) -> &[Route] {
        &self.routes
    }

    fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
        name::normalise(raw).ok_or_else(|| {
            TypeError::new(
                "pypi.invalid_name",
                format!("`{raw}` is not a project name (PEP 508)"),
            )
        })
    }

    /// The upload's name, version and filename, the filename's and the core
    /// metadata's must agree (after PEP 503 and PEP 440 normalisation).
    fn validate(
        &self,
        up: &UploadInput,
        archive: &ArchiveReader,
    ) -> Result<ValidatedArtifact, TypeError> {
        let d = dist::parse_filename(&up.filename)?;
        let package = self.normalise_name(&up.package)?;
        let file_name = self.normalise_name(&d.name)?;
        if file_name != package {
            return Err(mismatch(format!(
                "the file is named for `{}`, the upload for `{package}`",
                d.name
            )));
        }
        let up_version = version::canonical(&up.version).ok_or_else(|| {
            TypeError::new(
                "pypi.invalid_version",
                format!("`{}` is not a PEP 440 version", up.version),
            )
        })?;
        let file_version = version::canonical(&d.version).ok_or_else(|| {
            TypeError::new(
                "pypi.invalid_version",
                format!("the filename's version `{}` is not PEP 440", d.version),
            )
        })?;
        // PEP 625: an sdist uploaded now is `{name}-{version}.tar.gz`, the
        // name normalised with `_` for `-` and the version normalised, so
        // one release has one sdist name. Upstream files keep the names
        // they were published under (F29).
        if up.source == UploadSource::Client && matches!(d.kind, Kind::Sdist | Kind::SdistZip) {
            let want = format!("{}-{file_version}.tar.gz", package.replace('-', "_"));
            if up.filename != want {
                return Err(TypeError::new(
                    "pypi.invalid_filename",
                    format!(
                        "an sdist is named `{want}` (PEP 625), not `{}`",
                        up.filename
                    ),
                ));
            }
        }
        let r = read(&up.filename, archive)?;
        if r.meta.get("Metadata-Version").is_none() {
            return Err(TypeError::new(
                "pypi.bad_metadata",
                "the core metadata has no Metadata-Version",
            ));
        }
        let meta_name = r
            .meta
            .get("Name")
            .ok_or_else(|| TypeError::new("pypi.bad_metadata", "the core metadata has no Name"))?;
        if self.normalise_name(meta_name)? != package {
            return Err(mismatch(format!(
                "the core metadata names `{meta_name}`, the upload `{package}`"
            )));
        }
        let meta_version = r
            .meta
            .get("Version")
            .and_then(version::canonical)
            .ok_or_else(|| {
                TypeError::new(
                    "pypi.invalid_version",
                    "the core metadata has no PEP 440 Version",
                )
            })?;
        // Equal as PEP 440 versions (`1.0` is `1.0.0`), whatever the text.
        let same = |a: &str, b: &str| {
            version::Version::parse(a)
                .zip(version::Version::parse(b))
                .is_some_and(|(x, y)| x == y || x.cmp(&y).is_eq())
        };
        if !same(&meta_version, &file_version) || !same(&meta_version, &up_version) {
            return Err(mismatch(format!(
                "versions disagree: metadata {meta_version}, filename {file_version}, upload {up_version}"
            )));
        }
        // The version is keyed by the filename's spelling: one filename is
        // then one claim, whatever text the metadata or the form used for
        // an equal version (`1.0` and `1.0.0` would otherwise be two).
        Ok(ValidatedArtifact {
            package: package.clone(),
            version: file_version.clone(),
            filename: up.filename.clone(),
            media_type: match r.kind {
                Kind::Wheel => WHEEL_MEDIA_TYPE,
                Kind::Sdist | Kind::SdistZip => SDIST_MEDIA_TYPE,
            }
            .to_owned(),
            purl: format!("pkg:pypi/{package}@{file_version}"),
            sidecars: Vec::new(),
        })
    }

    fn facts(
        &self,
        a: &ValidatedArtifact,
        archive: &ArchiveReader,
    ) -> Result<serde_json::Value, TypeError> {
        let r = read(&a.filename, archive)?;
        let m = &r.meta;
        let mut extra = json!({
            "display_name": m.get("Name"),
            "metadata_version": m.get("Metadata-Version"),
            "filetype": r.kind.filetype(),
            "requires_python": m.get("Requires-Python"),
            "summary": m.get("Summary"),
        });
        if let Some(o) = extra.as_object_mut() {
            o.retain(|_, v| !v.is_null());
        }
        let mut facts = json!({
            "purl": a.purl,
            "name": a.package,
            "version": a.version,
            "dependencies": m.all("Requires-Dist"),
            "extra": extra,
        });
        if let Some(l) = m.get("License-Expression").or_else(|| m.get("License"))
            && !l.is_empty()
            && !l.contains('\n')
        {
            facts["licence"] = json!(l);
        }
        Ok(facts)
    }

    /// The core metadata of a wheel, and of an sdist whose metadata is
    /// version 2.2 or later and marks no field `Dynamic` (PEP 643: only
    /// then is it what the build will produce).
    fn sidecars(
        &self,
        a: &ValidatedArtifact,
        archive: &ArchiveReader,
    ) -> Result<Vec<Sidecar>, TypeError> {
        let r = read(&a.filename, archive)?;
        let reliable = match r.kind {
            Kind::Wheel => true,
            Kind::Sdist | Kind::SdistZip => {
                r.meta
                    .get("Metadata-Version")
                    .and_then(version::Version::parse)
                    .zip(version::Version::parse("2.2"))
                    .is_some_and(|(v, min)| v >= min)
                    && r.meta.get("Dynamic").is_none()
            }
        };
        if !reliable {
            return Ok(Vec::new());
        }
        Ok(vec![Sidecar {
            suffix: METADATA_SUFFIX.to_owned(),
            media_type: METADATA_MEDIA_TYPE.to_owned(),
            bytes: r.raw,
        }])
    }

    fn render_package(
        &self,
        ctx: &RenderCtx,
        package: &str,
        files: &[MemberFileView],
    ) -> Result<Vec<Doc>, TypeError> {
        Ok(render::package(ctx, package, files))
    }

    fn render_root(&self, ctx: &RenderCtx, packages: &[String]) -> Result<Vec<Doc>, TypeError> {
        Ok(render::root(ctx, packages))
    }

    fn package_doc_keys(&self, package: &str) -> Vec<(String, String)> {
        let key = render::package_key(package);
        vec![
            (key.clone(), render::VARIANT_JSON.to_owned()),
            (key, render::VARIANT_HTML.to_owned()),
        ]
    }

    /// RFC 9457 problem details (PEP 847), the registry code in `code`.
    fn shape_error(&self, e: &Error) -> ShapedError {
        let mut body = json!({
            "type": "about:blank",
            "status": e.status(),
            "title": e.code.as_str(),
            "detail": e.message,
            "code": e.code.as_str(),
        });
        if let Some(d) = &e.detail {
            body["openseat"] = d.clone();
        }
        ShapedError {
            content_type: "application/problem+json".to_owned(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
        }
    }

    fn upstream(&self) -> Option<&dyn UpstreamCodec> {
        Some(&codec::PypiCodec)
    }
}

#[cfg(all(test, feature = "fixtures"))]
mod tests {
    use super::*;
    use fixture::Dist;

    fn up(
        package: &str,
        version: &str,
        filename: &str,
        bytes: &[u8],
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
            ArchiveReader::from_bytes(bytes.to_vec()),
        )
    }

    #[test]
    fn wheels_and_sdists_validate() {
        let t = PypiType::new();
        let d = Dist::new("Acme_Utils", "1.0").requires_python(">=3.8");
        let (u, a) = up("acme-utils", "1.0", &d.wheel_name(), &d.wheel());
        let v = t.validate(&u, &a).unwrap();
        assert_eq!(v.package, "acme-utils");
        assert_eq!(v.version, "1.0");
        assert_eq!(v.purl, "pkg:pypi/acme-utils@1.0");
        assert_eq!(v.media_type, WHEEL_MEDIA_TYPE);
        let f = t.facts(&v, &a).unwrap();
        assert_eq!(f["extra"]["requires_python"], ">=3.8");
        assert_eq!(f["extra"]["filetype"], "bdist_wheel");
        let sc = t.sidecars(&v, &a).unwrap();
        assert_eq!(sc.len(), 1);
        assert!(
            String::from_utf8(sc[0].bytes.clone())
                .unwrap()
                .contains("Name: Acme_Utils")
        );

        let (u, a) = up("Acme.Utils", "1.0.0", &d.sdist_name(), &d.sdist());
        let v = t.validate(&u, &a).unwrap();
        assert_eq!(v.media_type, SDIST_MEDIA_TYPE);
        assert_eq!(t.sidecars(&v, &a).unwrap().len(), 1, "metadata 2.2+");
    }

    #[test]
    fn one_filename_is_one_version_key() {
        let t = PypiType::new();
        // The metadata says `1.0`, the filename `1.0.0`: keyed by the
        // filename, as an upload whose metadata says `1.0.0` is.
        let mut d = Dist::new("acme", "1.0");
        let bytes = d.wheel();
        d.version = "1.0.0".into();
        let name = d.wheel_name();
        let (u, a) = up("acme", "1.0", &name, &bytes);
        let v = t.validate(&u, &a).unwrap();
        let (u2, a2) = up("acme", "1.0.0", &name, &d.wheel());
        let v2 = t.validate(&u2, &a2).unwrap();
        assert_eq!(
            (v.version.as_str(), v2.version.as_str()),
            ("1.0.0", "1.0.0")
        );
        assert_eq!(v.purl, "pkg:pypi/acme@1.0.0");
    }

    #[test]
    fn sdist_metadata_is_served_only_when_reliable() {
        let t = PypiType::new();
        let mut cases = Vec::new();
        let mut old = Dist::new("acme", "1.0");
        old.metadata_version = "2.1".into();
        cases.push((old.sdist_name(), old.sdist(), 0));
        // `Dynamic` is not in the fixture: write a PKG-INFO with it.
        let dynamic = Dist::new("acme", "1.0");
        let text = format!("{}Dynamic: Requires-Dist\n", dynamic.metadata_text());
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        let mut h = tar::Header::new_gnu();
        h.set_size(text.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, "acme-1.0/PKG-INFO", text.as_bytes())
            .unwrap();
        let gz = b.into_inner().unwrap().finish().unwrap();
        cases.push((dynamic.sdist_name(), gz, 0));
        cases.push((dynamic.sdist_name(), dynamic.sdist(), 1));
        for (name, bytes, want) in cases {
            let (u, a) = up("acme", "1.0", &name, &bytes);
            let v = t.validate(&u, &a).unwrap();
            assert_eq!(t.sidecars(&v, &a).unwrap().len(), want, "{name}");
        }
    }

    #[test]
    fn disagreements_are_refused() {
        let t = PypiType::new();
        let d = Dist::new("acme", "1.0");
        let other = Dist::new("other", "1.0");
        let newer = Dist::new("acme", "2.0");
        for (pkg, ver, file, bytes, code) in [
            (
                "acme",
                "2.0",
                d.wheel_name(),
                d.wheel(),
                "pypi.metadata_mismatch",
            ),
            (
                "other",
                "1.0",
                d.wheel_name(),
                d.wheel(),
                "pypi.metadata_mismatch",
            ),
            (
                "acme",
                "1.0",
                d.wheel_name(),
                other.wheel(),
                "pypi.metadata_mismatch",
            ),
            (
                "acme",
                "2.0",
                newer.wheel_name(),
                d.wheel(),
                "pypi.metadata_mismatch",
            ),
            (
                "acme",
                "1.0",
                d.wheel_name(),
                b"not a zip".to_vec(),
                "pypi.unreadable_archive",
            ),
            (
                "acme",
                "1.0",
                d.sdist_name(),
                d.wheel(),
                "pypi.unreadable_archive",
            ),
            (
                "acme",
                "1.0",
                "acme-1.0.exe".to_owned(),
                d.wheel(),
                "pypi.invalid_filename",
            ),
            (
                "acme",
                "one",
                d.wheel_name(),
                d.wheel(),
                "pypi.invalid_version",
            ),
            (
                "ac me",
                "1.0",
                d.wheel_name(),
                d.wheel(),
                "pypi.invalid_name",
            ),
            (
                "acme",
                "1.0",
                d.wheel_name(),
                Dist::new("acme", "1.0").no_metadata().wheel(),
                "pypi.missing_metadata",
            ),
        ] {
            let (u, a) = up(pkg, ver, &file, &bytes);
            let e = t.validate(&u, &a).unwrap_err();
            assert_eq!(e.code, code, "{pkg} {ver} {file}: {}", e.message);
            assert!(e.is_refusal());
        }
    }

    /// F29: a client's sdist is named as PEP 625 says; an upstream's keeps
    /// the name it was published under.
    #[test]
    fn uploaded_sdists_are_named_by_pep_625() {
        let t = PypiType::new();
        let d = Dist::new("Acme.Utils", "1.0");
        let bytes = d.sdist();
        assert_eq!(d.sdist_name(), "acme_utils-1.0.tar.gz");
        let (u, a) = up("acme-utils", "1.0", &d.sdist_name(), &bytes);
        t.validate(&u, &a).unwrap();
        for name in [
            "Acme.Utils-1.0.tar.gz",
            "acme-utils-1.0.tar.gz",
            "Acme_Utils-1.0.tar.gz",
            "acme_utils-1.0RC1.tar.gz",
            "acme_utils-1.0.zip",
        ] {
            let version = if name.contains("RC") { "1.0rc1" } else { "1.0" };
            let (mut u, a) = up("acme-utils", version, name, &bytes);
            let e = t.validate(&u, &a).unwrap_err();
            assert_eq!(e.code, "pypi.invalid_filename", "{name}: {}", e.message);
            if name.ends_with(".tar.gz") && version == "1.0" {
                u.source = UploadSource::Upstream;
                t.validate(&u, &a)
                    .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            }
        }
    }

    #[test]
    fn errors_are_problem_details() {
        let t = PypiType::new();
        let e = Error::new(registry_types::RegistryCode::ArtifactVersionExists, "taken");
        let s = t.shape_error(&e);
        assert_eq!(s.content_type, "application/problem+json");
        let v: serde_json::Value = serde_json::from_slice(&s.body).unwrap();
        assert_eq!(v["status"], 409);
        assert_eq!(v["code"], "artifact.version_exists");
        assert_eq!(v["detail"], "taken");
    }

    #[test]
    fn metadata_sidecars_are_named_by_suffix() {
        let t = PypiType::new();
        assert_eq!(
            t.manifest()
                .sidecar_of("acme-1.0-py3-none-any.whl.metadata"),
            Some(("acme-1.0-py3-none-any.whl".into(), ".metadata".into()))
        );
        assert_eq!(t.manifest().sidecar_of("acme-1.0-py3-none-any.whl"), None);
        assert_eq!(t.manifest().sidecar_of(".metadata"), None);
    }
}

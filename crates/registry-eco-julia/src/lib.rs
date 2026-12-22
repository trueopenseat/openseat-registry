//! The native `julia` repository type (E09; spine AD-11 keeps Julia
//! native): a hosted repository is a private Julia registry served over
//! the Pkg server protocol. No git is hosted: the registry exists only as
//! the tarballs rendered from membership.
//!
//! Routes, relative to `/{org}/{repo}/` (the Pkg server URL is
//! `{public_url}/{org}/{repo}`):
//!
//! | Method | Path | Serves |
//! |---|---|---|
//! | GET, HEAD | `registries` | `/registry/{uuid}/{tree-hash}`, the current registry |
//! | GET, HEAD | `registry/{uuid}/{tree-hash}` | the registry tarball (`Registry.toml`, `A/AcmeUtils/{Package,Versions,Deps,Compat}.toml`) |
//! | GET, HEAD | `package/{uuid}/{tree-hash}` | a package tarball, through its alias, membership and the live gate |
//! | PUT | `upload/{package}/{version}` | an upload of a package tarball (`Project.toml` at its root) |
//!
//! The type is pure (ADR-003): it reads tarballs, never extracts or runs
//! them, and renders documents from what the host hands it.

pub mod compat;
#[cfg(feature = "fixtures")]
pub mod fixture;
pub mod name;
pub mod project;
pub mod render;
pub mod stdlib;
pub mod tree;

use registry_repo::types::*;
use registry_types::{Error, RegistryCode};
use serde_json::{Map, Value, json};

/// The type's name.
pub const TYPE_NAME: &str = "julia";
pub const TARBALL_MEDIA_TYPE: &str = "application/vnd.openseat.julia.package+gzip";

/// The `julia` repository type.
pub struct JuliaType {
    manifest: Manifest,
    routes: Vec<Route>,
}

impl Default for JuliaType {
    fn default() -> Self {
        Self::new()
    }
}

/// The stored file name of a version.
pub fn tarball_name(package: &str, version: &str) -> String {
    format!("{package}-{version}.tar.gz")
}

fn refuse(code: &str, msg: impl Into<String>) -> TypeError {
    TypeError::new(code, msg)
}

impl JuliaType {
    pub fn new() -> Self {
        let route = |method, pattern: &str, kind| Route {
            method,
            pattern: pattern.to_owned(),
            kind,
            package: None,
        };
        let routes = vec![
            // The first placeholder-free index route is the root a dated
            // view probes.
            route(
                Method::Get,
                render::REGISTRIES_KEY,
                RouteKind::IndexDoc {
                    key: render::REGISTRIES_KEY.to_owned(),
                },
            ),
            route(
                Method::Get,
                render::REGISTRY_KEY,
                RouteKind::IndexDoc {
                    key: render::REGISTRY_KEY.to_owned(),
                },
            ),
            route(
                Method::Get,
                render::PACKAGE_KEY,
                RouteKind::Alias {
                    key: render::PACKAGE_KEY.to_owned(),
                },
            ),
            route(
                Method::Put,
                "upload/{package}/{version}",
                RouteKind::UploadAt {
                    filename: "{package}-{version}.tar.gz".to_owned(),
                },
            ),
        ];
        Self {
            manifest: Manifest {
                name: TYPE_NAME.to_owned(),
                api: 1,
                media_types: vec![TARBALL_MEDIA_TYPE.to_owned()],
                default_hold: default_hold(TYPE_NAME),
                purl_type: "julia".to_owned(),
                variants: Vec::new(),
                redirect_unnormalised: false,
                sidecars: Vec::new(),
                aggregates: vec![Aggregate {
                    key: render::PARTS_KEY.to_owned(),
                    gzip_key: None,
                    media_type: render::PARTS_TYPE.to_owned(),
                    separator: "\n".to_owned(),
                    ..Aggregate::default()
                }],
                params: Vec::new(),
            },
            routes,
        }
    }
}

/// Walks the upload's tarball and reads its project file.
fn read(archive: &ArchiveReader) -> Result<(tree::Walked, project::Project), TypeError> {
    let w = tree::walk(archive.stream()).map_err(|m| refuse("julia.bad_tarball", m))?;
    let (file, text) = w.project.clone().ok_or_else(|| {
        refuse(
            "julia.no_project",
            "the tarball has no Project.toml (or JuliaProject.toml) at its root",
        )
    })?;
    let p = project::parse(&file, &text).map_err(|m| refuse("julia.bad_project", m))?;
    Ok((w, p))
}

impl RepoType for JuliaType {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn routes(&self) -> &[Route] {
        &self.routes
    }

    fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
        if name::valid_name(raw) {
            Ok(raw.to_owned())
        } else {
            Err(refuse(
                "julia.invalid_name",
                format!("`{raw}` is not a Julia package name"),
            ))
        }
    }

    /// The upload's name and version and its project file must agree.
    fn validate(
        &self,
        up: &UploadInput,
        archive: &ArchiveReader,
    ) -> Result<ValidatedArtifact, TypeError> {
        let package = self.normalise_name(&up.package)?;
        if name::version(&up.version).is_none() {
            return Err(refuse(
                "julia.invalid_version",
                format!(
                    "`{}` is not major.minor.patch (Pkg registries hold no pre-release or build versions)",
                    up.version
                ),
            ));
        }
        let want = tarball_name(&package, &up.version);
        if up.filename != want {
            return Err(refuse(
                "julia.invalid_filename",
                format!("the tarball is stored as `{want}`, not `{}`", up.filename),
            ));
        }
        let (_, p) = read(archive)?;
        if p.name != package {
            return Err(refuse(
                "julia.metadata_mismatch",
                format!("Project.toml names `{}`, the upload `{package}`", p.name),
            ));
        }
        if let Some((n, u)) = stdlib::stdlib(&p.name, &p.uuid) {
            return Err(refuse(
                "julia.reserved_stdlib",
                format!(
                    "`{}` ({}) is the Julia standard library `{n}` ({u}): a registry may not offer it",
                    p.name, p.uuid
                ),
            ));
        }
        if p.version != up.version {
            return Err(refuse(
                "julia.metadata_mismatch",
                format!(
                    "Project.toml says version {}, the upload {}",
                    p.version, up.version
                ),
            ));
        }
        Ok(ValidatedArtifact {
            purl: name::purl(&package, &up.version, &p.uuid),
            package,
            version: up.version.clone(),
            filename: up.filename.clone(),
            media_type: TARBALL_MEDIA_TYPE.to_owned(),
            sidecars: Vec::new(),
        })
    }

    fn facts(&self, a: &ValidatedArtifact, archive: &ArchiveReader) -> Result<Value, TypeError> {
        let (w, p) = read(archive)?;
        let compat = |names: &dyn Fn(&str) -> bool| -> Map<String, Value> {
            p.compat
                .iter()
                .filter(|(n, _)| names(n))
                .map(|(n, r)| (n.clone(), compat::registry_value(r)))
                .collect()
        };
        let strong = compat(&|n| n == "julia" || p.deps.contains_key(n));
        let weak = compat(&|n| p.weakdeps.contains_key(n));
        let mut deps = Vec::new();
        for (kind, table) in [("deps", &p.deps), ("weakdeps", &p.weakdeps)] {
            for n in table.keys() {
                let mut d = json!({ "name": n, "kind": kind });
                if let Some(r) = p.compat_text.get(n) {
                    d["requirement"] = json!(r);
                }
                deps.push(d);
            }
        }
        Ok(json!({
            "purl": a.purl,
            "name": a.package,
            "version": a.version,
            "dependencies": deps,
            "extra": {
                "uuid": p.uuid,
                "git_tree_sha1": w.tree_hash,
                "deps": p.deps,
                "weakdeps": p.weakdeps,
                "compat": strong,
                "weakcompat": weak,
                "file_count": w.files,
                "unpacked_size": w.unpacked,
            },
        }))
    }

    fn render_package(
        &self,
        _ctx: &RenderCtx,
        package: &str,
        files: &[MemberFileView],
    ) -> Result<Vec<Doc>, TypeError> {
        Ok(render::package(package, files))
    }

    fn render_root(&self, _ctx: &RenderCtx, _packages: &[String]) -> Result<Vec<Doc>, TypeError> {
        Ok(Vec::new())
    }

    fn package_doc_keys(&self, _package: &str) -> Vec<(String, String)> {
        // A package's documents are its part and aliases, which the host
        // removes with it.
        Vec::new()
    }

    /// Plain text, as Pkg prints a body. Every "not found" is the same
    /// bytes, so a tree hash this repository does not hold answers as an
    /// unknown path does.
    fn shape_error(&self, e: &Error) -> ShapedError {
        let body = if e.code == RegistryCode::RequestNotFound {
            "not found\n".to_owned()
        } else {
            let mut m = e.message.clone();
            if let Some(t) = e.detail.as_ref().and_then(|d| d["type_message"].as_str()) {
                m = format!("{m}: {t}");
            }
            format!("{}: {m}\n", e.code.as_str())
        };
        ShapedError {
            content_type: "text/plain; charset=utf-8".to_owned(),
            body: body.into_bytes(),
        }
    }

    /// Julia packages are found by name in a registry directory: names
    /// that differ only by case would share one on a case-insensitive
    /// file system.
    fn case_twin_code(&self) -> Option<&str> {
        Some("julia.case_twin")
    }

    fn renders_aliases(&self) -> bool {
        true
    }

    fn checks_identity(&self) -> bool {
        true
    }

    /// Code review 9.1 F150: a package's UUID is the one its claimed
    /// files carry and never changes (quarantined and held files count,
    /// so the gate cannot move it); a UUID another name holds is that
    /// package's. Read from the purls (`?uuid=`), which every Julia file's
    /// carries.
    fn identity_conflict(
        &self,
        package: &str,
        purl: &str,
        claimed: &[(String, String)],
    ) -> Option<TypeError> {
        let mine = name::purl_uuid(purl)?;
        for (p, other) in claimed {
            let Some(theirs) = name::purl_uuid(other) else {
                continue;
            };
            if p == package && theirs != mine {
                return Some(refuse(
                    "julia.uuid_conflict",
                    format!(
                        "`{package}` is the package with UUID {theirs} in this repository, not {mine}"
                    ),
                ));
            }
            if p != package && theirs == mine {
                return Some(refuse(
                    "julia.uuid_conflict",
                    format!("UUID {mine} is the package `{p}`'s in this repository"),
                ));
            }
        }
        None
    }

    fn derive_root(&self, ctx: &RenderCtx, assembled: &[Doc]) -> Result<Vec<Doc>, TypeError> {
        render::derive(ctx, assembled).map_err(|m| refuse("julia.render", m))
    }

    fn derived_doc_keys(&self) -> Vec<DerivedKeys> {
        vec![DerivedKeys {
            pattern: render::REGISTRY_KEY.to_owned(),
            grace_ms: render::SUPERSEDED_GRACE_MS,
        }]
    }
}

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
//! | GET, HEAD | `artifact/{tree-hash}` | an artifact tarball (a proxy's, story 9.2; a hosted repository has none) |
//! | PUT | `upload/{package}/{version}` | an upload of a package tarball (`Project.toml` at its root) |
//!
//! A proxy's upstream is a Pkg server ([`upstream`]; story 9.2): its
//! registry is a gated mirror of the upstream's, under the upstream's UUID
//! and name.
//!
//! The type is pure (ADR-003): it reads tarballs, never extracts or runs
//! them, and renders documents from what the host hands it.

pub mod artifacts;
mod bounds;
pub mod compat;
#[cfg(feature = "fixtures")]
pub mod fixture;
pub mod name;
pub mod project;
pub mod render;
pub mod stdlib;
pub mod tree;
pub mod upstream;

use registry_repo::types::*;
use registry_types::{Error, RegistryCode};
use serde::Deserialize as _;
use serde_json::{Map, Value, json};

/// The type's name.
pub const TYPE_NAME: &str = "julia";
pub const TARBALL_MEDIA_TYPE: &str = "application/vnd.openseat.julia.package+gzip";
/// The kind of a link from a package file to an artifact it names (E09
/// story 4); the target is the artifact's tree hash.
pub const ARTIFACT_LINK: &str = "julia_artifact";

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
            // Story 9.2: an artifact, by its tree hash: the one file of
            // the pseudo-package `artifact-<hash>` a proxy observes when
            // asked (a hosted repository holds none: unknown path).
            Route {
                method: Method::Get,
                pattern: "artifact/{version}".to_owned(),
                kind: RouteKind::BlobAt {
                    filename: "{version}.tar.gz".to_owned(),
                },
                package: Some(format!("{}{{version}}", name::ARTIFACT_PREFIX)),
            },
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
    let w = walk(archive)?;
    let p = project_of(&w)?;
    Ok((w, p))
}

fn walk(archive: &ArchiveReader) -> Result<tree::Walked, TypeError> {
    tree::walk(archive.stream()).map_err(|m| refuse("julia.bad_tarball", m))
}

fn project_of(w: &tree::Walked) -> Result<project::Project, TypeError> {
    let (file, text) = w.project.clone().ok_or_else(|| {
        refuse(
            "julia.no_project",
            "the tarball has no Project.toml (or JuliaProject.toml) at its root",
        )
    })?;
    project::parse(&file, &text).map_err(|m| refuse("julia.bad_project", m))
}

/// A proxied file (story 9.2), checked only as the upstream's registry
/// names it: its tree hash is the one it was observed under (the fetch
/// checked it; an artifact's is its version), and its project file, when
/// it has one Pkg reads, gives its UUID. The upstream's own rules hold:
/// build versions (`1.2.3+0`), old packages without a `Project.toml`, an
/// upgradable standard library registered upstream.
fn validate_upstream(
    up: &UploadInput,
    archive: &ArchiveReader,
) -> Result<ValidatedArtifact, TypeError> {
    if let Some(hash) = name::artifact_hash(&up.package) {
        if up.version != hash || up.filename != format!("{hash}.tar.gz") {
            return Err(refuse(
                "julia.invalid_filename",
                format!("the artifact {hash} is stored as `{hash}.tar.gz` of version {hash}"),
            ));
        }
        let w = walk(archive)?;
        if w.tree_hash != hash {
            return Err(refuse(
                "julia.tree_mismatch",
                format!("the artifact's tree hash is {}, not {hash}", w.tree_hash),
            ));
        }
        return Ok(ValidatedArtifact {
            purl: format!("pkg:julia/{}@{hash}", up.package),
            package: up.package.clone(),
            version: hash.to_owned(),
            filename: up.filename.clone(),
            media_type: TARBALL_MEDIA_TYPE.to_owned(),
            sidecars: Vec::new(),
        });
    }
    if !name::valid_name(&up.package) || name::upstream_version(&up.version).is_none() {
        return Err(refuse(
            "julia.invalid_version",
            format!(
                "`{}` {} is not a Julia package version",
                up.package, up.version
            ),
        ));
    }
    let want = tarball_name(&up.package, &up.version);
    if up.filename != want {
        return Err(refuse(
            "julia.invalid_filename",
            format!("the tarball is stored as `{want}`, not `{}`", up.filename),
        ));
    }
    let w = walk(archive)?;
    // The UUID its project file gives, read as plain TOML: an upstream
    // project may carry what a hosted upload may not (a build version).
    // An old package whose project names none (or that has no project
    // file) is the package its registry entry names (code review 9.2
    // F352): every Julia purl carries its package's UUID.
    let uuid = w
        .project
        .as_ref()
        .and_then(|(_, text)| project::table(text).ok())
        .and_then(|t| {
            t.get("uuid")
                .and_then(toml::Value::as_str)
                .and_then(name::uuid)
        })
        .or_else(|| {
            up.upstream_meta
                .as_ref()
                .and_then(|m| m["uuid"].as_str())
                .and_then(name::uuid)
        });
    let purl = match uuid {
        Some(u) => name::purl(&up.package, &up.version, &u),
        None => format!("pkg:julia/{}@{}", up.package, up.version),
    };
    Ok(ValidatedArtifact {
        purl,
        package: up.package.clone(),
        version: up.version.clone(),
        filename: up.filename.clone(),
        media_type: TARBALL_MEDIA_TYPE.to_owned(),
        sidecars: Vec::new(),
    })
}

impl RepoType for JuliaType {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn routes(&self) -> &[Route] {
        &self.routes
    }

    fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
        // An artifact's name, or the start of one (an allowlist's
        // `artifact-*`, code review 9.2 F349), is normal as written.
        if name::valid_name(raw) || name::artifact_name_prefix(raw) {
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
        if up.source == UploadSource::Upstream {
            return validate_upstream(up, archive);
        }
        let package = self.normalise_name(&up.package)?;
        if package.starts_with(name::ARTIFACT_PREFIX) {
            return Err(refuse(
                "julia.invalid_name",
                format!("`{package}` names an artifact: a hosted repository takes packages only"),
            ));
        }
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
        let (w, p) = read(archive)?;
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
        // E09 story 4: who uploads can correct it; what the registry
        // could not read would leave its artifacts unknown for good.
        if let Some(m) = artifacts::read(&w.artifacts).and_then(|a| a.refused) {
            return Err(refuse("julia.bad_artifacts", m));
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
        let w = walk(archive)?;
        // E09 story 4: absent when the package has no artifact file. An
        // artifact's own files name nothing.
        let named = name::artifact_hash(&a.package)
            .is_none()
            .then(|| artifacts::read(&w.artifacts))
            .flatten();
        let with_artifacts = |mut extra: Value| {
            if let Some(n) = &named {
                extra["artifacts"] = json!(n);
            }
            extra
        };
        // A proxied artifact, or an old upstream package without a
        // project Pkg reads (story 9.2): its tree, and nothing else; a
        // render reads the rest from what the upstream said.
        // A client's upload was validated with its project file; a proxied
        // file's need not have one Pkg reads (its registry speaks for it).
        let p = if name::artifact_hash(&a.package).is_some() {
            None
        } else {
            project_of(&w).ok()
        };
        let p = match p {
            Some(p) => p,
            None => {
                let mut extra = json!({
                    "git_tree_sha1": w.tree_hash,
                    "file_count": w.files,
                    "unpacked_size": w.unpacked,
                });
                if name::artifact_hash(&a.package).is_some() {
                    extra["artifact"] = json!(true);
                }
                return Ok(json!({
                    "purl": a.purl,
                    "name": a.package,
                    "version": a.version,
                    "dependencies": [],
                    "extra": with_artifacts(extra),
                }));
            }
        };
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
            "extra": with_artifacts(json!({
                "uuid": p.uuid,
                "git_tree_sha1": w.tree_hash,
                "deps": p.deps,
                "weakdeps": p.weakdeps,
                "compat": strong,
                "weakcompat": weak,
                "file_count": w.files,
                "unpacked_size": w.unpacked,
            })),
        }))
    }

    fn links_reader(&self) -> Option<i64> {
        Some(artifacts::READER)
    }

    fn link_names(&self) -> Option<LinkNames> {
        Some(LinkNames {
            kind: ARTIFACT_LINK,
            prefix: name::ARTIFACT_PREFIX,
        })
    }

    fn names_links(&self, package: &str) -> bool {
        name::artifact_hash(package).is_none()
    }

    /// The artifacts a package names (E09 story 4).
    fn links(&self, facts: &Value) -> FileLinks {
        let read = &facts["extra"]["artifacts"];
        if read.is_null() {
            return FileLinks::default();
        }
        let a = match artifacts::Artifacts::deserialize(read) {
            Ok(a) => a,
            Err(e) => {
                return FileLinks {
                    links: Vec::new(),
                    gap: Some(LinkGap {
                        kind: GapKind::Unreadable,
                        reason: format!("the facts were not read: {e}"),
                    }),
                };
            }
        };
        let link = |l: artifacts::Named| FileLink {
            kind: ARTIFACT_LINK.to_owned(),
            target: l.hash,
            meta: json!(l.entries),
        };
        FileLinks {
            links: a.links.into_iter().map(link).collect(),
            gap: a.gap.map(|g| LinkGap {
                kind: g.kind,
                reason: g.reason,
            }),
        }
    }

    fn render_package(
        &self,
        _ctx: &RenderCtx,
        package: &str,
        files: &[MemberFileView],
    ) -> Result<Vec<Doc>, TypeError> {
        Ok(render::package(package, files))
    }

    fn upstream(&self) -> Option<&dyn UpstreamCodec> {
        Some(&upstream::PkgServer)
    }

    fn keeps_upstream_meta(&self) -> bool {
        true
    }

    /// A fetched version's UUID, tree hash and registry are its bytes'
    /// (code review 9.2 F344, amended): a live view keeps them as fetched
    /// and follows the upstream's current deps, compat and yank.
    fn pinned_upstream_meta(&self) -> &[&str] {
        &["uuid", "git_tree_sha1", "registry"]
    }

    /// Pkg prints a failed download's status line and never its body: the
    /// code goes there too (`HTTP/1.1 403 artifact.quarantined`).
    fn status_reason(&self, e: &Error) -> Option<String> {
        (!matches!(
            e.code,
            RegistryCode::RequestNotFound | RegistryCode::ArtifactNotFound
        ))
        .then(|| e.code.as_str().to_owned())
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
        // Story 9.2: a file this repository does not have (an artifact a
        // hosted repository never holds) is the same bytes too.
        let body = if matches!(
            e.code,
            RegistryCode::RequestNotFound | RegistryCode::ArtifactNotFound
        ) {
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

    fn files_under_alias(&self, key: &str, files: &[MemberFileView]) -> Vec<(String, String)> {
        render::under_alias(key, files)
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

    fn derive_virtual_root(
        &self,
        ctx: &RenderCtx,
        members: &[MemberRoot],
    ) -> Result<Vec<Doc>, TypeError> {
        render::derive_virtual(ctx, members).map_err(|m| refuse("julia.render", m))
    }

    fn derived_doc_keys(&self) -> Vec<DerivedKeys> {
        vec![DerivedKeys {
            pattern: render::REGISTRY_KEY.to_owned(),
            grace_ms: render::SUPERSEDED_GRACE_MS,
        }]
    }
}

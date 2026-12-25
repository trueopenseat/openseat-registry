//! The native `bioconductor` repository type (E05 story 5.2; AD-18: one
//! repository per Bioconductor release). It is the `cran` type with a
//! release layout: one repository holds one release's CRAN-like trees, at
//! the paths `BiocManager::repositories()` builds under `BioC_mirror`:
//!
//! - `packages/<release>/<tree>/src/contrib/PACKAGES[.gz]`, the tree's
//!   newest unyanked versions, for each of [`TREES`];
//! - `packages/<release>/<tree>/src/contrib/<package>_<version>.tar.gz`
//!   (GET, and PUT for a hosted upload) and its `Archive/<package>/`;
//! - `config.yaml`: the version map BiocManager validates a release with
//!   (`BIOCONDUCTOR_CONFIG_FILE`), naming this release and its R minor.
//!
//! The release and its R minor are repository parameters (`config.params`
//! `release`, `r_minor`): a path naming another release is no route of the
//! repository, and a virtual's members hold the same release. A stored
//! file's name carries its tree (`data/annotation/<package>_<version>.tar.gz`).
//!
//! E06's derived Linux binaries of the software tree (story 6.5) are at
//! `packages/<release>/bioc/bin/linux/<target>/<r-minor>/src/contrib/…`,
//! listed and served as the `cran` type's are; a stored binary's name
//! carries its tree too (`bioc/<target>+<r-minor>+<package>_<version>.tar.gz`).
//! Only the derived path creates one: no route takes an upload of one, and
//! an uploaded one is refused.

use crate::codec::CranCodec;
use crate::{
    BINARY_MEDIA_TYPE, BINARY_STANZA_FIELDS, CranType, FileKind, PACKAGES_MEDIA_TYPE,
    SOURCE_MEDIA_TYPE, STANZA_FIELDS, built_for, compare_r_versions, current, dcf, description,
    file_kind, html_escape, is_version, refuse, source_filename, stanza,
};
use registry_repo::types::*;
use registry_types::Error;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// A release's trees, as `BiocManager::repositories()` names them
/// (`BioCsoft`, `BioCann`, `BioCexp`, `BioCworkflows`, `BioCbooks`).
pub const TREES: &[&str] = &[
    "bioc",
    "data/annotation",
    "data/experiment",
    "workflows",
    "books",
];

/// The software tree: the only one binaries are built of (story 6.5).
pub const SOFTWARE: &str = TREES[0];

/// The repository parameter naming the release (`3.22`).
pub const RELEASE: &str = "release";
/// The repository parameter naming the release's R minor (`4.5`).
pub const R_MINOR: &str = "r_minor";

/// The tree a stored file name puts `package` `version` in, if it is one
/// of a source package (`bioc/<package>_<version>.tar.gz`).
pub fn tree_of(package: &str, version: &str, filename: &str) -> Option<&'static str> {
    let file = source_filename(package, version);
    let tree = filename.strip_suffix(&file)?.strip_suffix('/')?;
    TREES.iter().copied().find(|t| *t == tree)
}

/// The stored name of the built binary of `package` `version`, of the
/// software tree, for `target` and `r_minor`: one part after the tree. A
/// node of a version before 6.5 takes all but the last part of a name for
/// its tree, and would refuse the package's next source beside
/// `bioc/<target>/<r-minor>/…` as in another tree.
pub fn binary_filename(package: &str, version: &str, target: &str, r_minor: &str) -> String {
    format!(
        "{}{}",
        binary_prefix(target, r_minor),
        source_filename(package, version)
    )
}

/// What the name of every binary for `target` and `r_minor` begins with,
/// before `<package>_<version>.tar.gz`.
pub fn binary_prefix(target: &str, r_minor: &str) -> String {
    format!("{SOFTWARE}/{target}+{r_minor}+")
}

/// The target and R minor of a stored binary of the software tree.
pub fn binary_of(package: &str, version: &str, filename: &str) -> Option<(String, String)> {
    let rest = filename.strip_prefix(SOFTWARE)?.strip_prefix('/')?;
    let [target, r_minor, file] = rest.split('+').collect::<Vec<_>>()[..] else {
        return None;
    };
    match file_kind(package, version, &format!("{target}/{r_minor}/{file}"))? {
        FileKind::Binary {
            target,
            r_minor,
            imported: false,
        } => Some((target, r_minor)),
        _ => None,
    }
}

/// The key of the software tree's binary `PACKAGES` of a target and R
/// minor (placeholders in the manifest).
fn binary_packages_key(target: &str, r_minor: &str) -> String {
    format!("{SOFTWARE}/bin/linux/{target}/{r_minor}/src/contrib/PACKAGES")
}

/// The `bioconductor` type.
pub struct BioconductorType {
    cran: CranType,
    manifest: Manifest,
    routes: Vec<Route>,
}

impl Default for BioconductorType {
    fn default() -> Self {
        Self::new()
    }
}

/// The key of a tree's `PACKAGES`.
fn packages_key(tree: &str) -> String {
    format!("{tree}/src/contrib/PACKAGES")
}

impl BioconductorType {
    pub fn new() -> Self {
        let route = |method, pattern: String, kind| Route {
            method,
            pattern,
            kind,
            package: None,
        };
        let doc = |key: String| RouteKind::IndexDoc { key };
        let src = "{package}_{version}.tar.gz";
        let mut routes = Vec::new();
        let mut aggregates = Vec::new();
        for tree in TREES {
            let at = format!("packages/{{{RELEASE}}}/{tree}/src/contrib");
            let key = packages_key(tree);
            let stored = format!("{tree}/{src}");
            aggregates.push(Aggregate {
                key: key.clone(),
                gzip_key: Some(format!("{key}.gz")),
                media_type: PACKAGES_MEDIA_TYPE.to_owned(),
                separator: "\n".to_owned(),
                ..Aggregate::default()
            });
            routes.extend([
                // The software tree's `PACKAGES` comes first: the root a
                // dated view probes.
                route(Method::Get, format!("{at}/PACKAGES"), doc(key.clone())),
                route(
                    Method::Get,
                    format!("{at}/PACKAGES.gz"),
                    doc(format!("{key}.gz")),
                ),
                route(
                    Method::Get,
                    format!("{at}/Archive/{{package}}/"),
                    doc(format!("{tree}/src/contrib/Archive/{{package}}/")),
                ),
                route(
                    Method::Get,
                    format!("{at}/{src}"),
                    RouteKind::BlobAt {
                        filename: stored.clone(),
                    },
                ),
                route(
                    Method::Put,
                    format!("{at}/{src}"),
                    RouteKind::UploadAt {
                        filename: stored.clone(),
                    },
                ),
                route(
                    Method::Get,
                    format!("{at}/Archive/{{package}}/{src}"),
                    RouteKind::BlobAt { filename: stored },
                ),
            ]);
        }
        // Story 6.5: the software tree's binaries, per target and R minor.
        let bin_key = binary_packages_key("{target}", "{rminor}");
        aggregates.push(Aggregate {
            key: bin_key.clone(),
            gzip_key: Some(format!("{bin_key}.gz")),
            media_type: PACKAGES_MEDIA_TYPE.to_owned(),
            separator: "\n".to_owned(),
            ..Aggregate::default()
        });
        let bin_at = format!("packages/{{{RELEASE}}}/{bin_key}");
        routes.extend([
            route(Method::Get, bin_at.clone(), doc(bin_key.clone())),
            route(
                Method::Get,
                format!("{bin_at}.gz"),
                doc(format!("{bin_key}.gz")),
            ),
            route(
                Method::Get,
                format!(
                    "{}/{src}",
                    bin_at.strip_suffix("/PACKAGES").unwrap_or(&bin_at)
                ),
                RouteKind::BlobAt {
                    filename: format!("{SOFTWARE}/{{target}}+{{rminor}}+{src}"),
                },
            ),
        ]);
        routes.push(route(
            Method::Get,
            "config.yaml".to_owned(),
            doc("config.yaml".to_owned()),
        ));
        let form = ParamForm::MinorVersion;
        Self {
            cran: CranType::new(),
            manifest: Manifest {
                name: "bioconductor".to_owned(),
                api: 1,
                // The `cran` media type: the same artifact, under the same
                // scanner and policy coverage.
                media_types: vec![SOURCE_MEDIA_TYPE.to_owned(), BINARY_MEDIA_TYPE.to_owned()],
                default_hold: default_hold("bioconductor"),
                purl_type: "bioconductor".to_owned(),
                aggregates,
                params: vec![
                    ParamDecl {
                        name: RELEASE.to_owned(),
                        form,
                    },
                    ParamDecl {
                        name: R_MINOR.to_owned(),
                        form,
                    },
                ],
                variants: Vec::new(),
                redirect_unnormalised: false,
                sidecars: Vec::new(),
            },
            routes,
        }
    }
}

/// The minor after `v` (`3.22` → `3.23`), and before it (`3.21`; `None`
/// at `x.0`).
fn neighbours(v: &str) -> (Option<String>, String) {
    let (major, minor) = v.split_once('.').unwrap_or((v, "0"));
    let n: u32 = minor.parse().unwrap_or(0);
    (
        n.checked_sub(1).map(|p| format!("{major}.{p}")),
        format!("{major}.{}", n + 1),
    )
}

/// The `config.yaml` BiocManager reads (`BIOCONDUCTOR_CONFIG_FILE`): the
/// version map of this repository. BiocManager requires every status
/// (out-of-date, release, devel) in the map, so the minors on either side
/// of the release are listed, with the same R; only the release has trees
/// here. With the release at `x.0`, the out-of-date entry is `x-1.99`.
///
/// The map is synthetic (review F26): the out-of-date and devel entries
/// are placeholders BiocManager's status checks need, not releases this
/// repository serves (their paths are no route), and every entry names
/// the repository's R minor, not bioconductor.org's mapping. The file
/// says so in its header.
pub fn config_yaml(release: &str, r_minor: &str) -> String {
    let (before, after) = neighbours(release);
    let before = before.unwrap_or_else(|| {
        let major: u32 = release
            .split('.')
            .next()
            .and_then(|m| m.parse().ok())
            .unwrap_or(1);
        format!("{}.99", major.saturating_sub(1))
    });
    format!(
        "## The Bioconductor version map of one OpenSeat release repository\n\
         ## (BiocManager: options(BIOCONDUCTOR_CONFIG_FILE = <this URL>)).\n\
         ## Only release_version is served here; the out-of-date and devel\n\
         ## entries are placeholders BiocManager requires, at this R minor.\n\
         release_version: \"{release}\"\n\
         devel_version: \"{after}\"\n\
         r_version_associated_with_release: \"{r_minor}.0\"\n\
         r_ver_for_bioc_ver:\n  \"{before}\": \"{r_minor}\"\n  \"{release}\": \"{r_minor}\"\n  \"{after}\": \"{r_minor}\"\n"
    )
}

impl RepoType for BioconductorType {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn routes(&self) -> &[Route] {
        &self.routes
    }

    fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
        self.cran.normalise_name(raw)
    }

    fn validate(
        &self,
        up: &UploadInput,
        archive: &ArchiveReader,
    ) -> Result<ValidatedArtifact, TypeError> {
        if !is_version(&up.version) {
            return Err(refuse(
                "cran.field_invalid",
                format!(
                    "field `Version`: the file name's `{}` is not an R package version",
                    up.version
                ),
            ));
        }
        if let Some((target, r_minor)) = binary_of(&up.package, &up.version, &up.filename) {
            // Story 6.5: the derived path only (never a client's upload; no
            // route names one, and no upstream index does).
            if up.source == UploadSource::Client {
                return Err(refuse(
                    "cran.binary_as_source",
                    "a Bioconductor binary is built by this registry, never uploaded",
                ));
            }
            let d = description(&up.package, &up.version, archive, true)?;
            built_for(
                d.get("Built").map(|b| dcf::one_line(b)).as_deref(),
                &r_minor,
            )?;
            return Ok(ValidatedArtifact {
                package: up.package.clone(),
                version: up.version.clone(),
                filename: up.filename.clone(),
                media_type: BINARY_MEDIA_TYPE.to_owned(),
                purl: format!(
                    "pkg:bioconductor/{}@{}?distro={target}&r={r_minor}",
                    up.package, up.version
                ),
                sidecars: Vec::new(),
            });
        }
        if tree_of(&up.package, &up.version, &up.filename).is_none() {
            return Err(refuse(
                "cran.invalid_filename",
                format!(
                    "the file must be named <tree>/{} with a tree of {}",
                    source_filename(&up.package, &up.version),
                    TREES.join(", ")
                ),
            ));
        }
        let d = description(&up.package, &up.version, archive, true)?;
        if d.contains_key("Built") {
            return Err(refuse(
                "cran.binary_as_source",
                "field `Built`: this is an installed (binary) package, not a source package",
            ));
        }
        Ok(ValidatedArtifact {
            package: up.package.clone(),
            version: up.version.clone(),
            filename: up.filename.clone(),
            media_type: SOURCE_MEDIA_TYPE.to_owned(),
            purl: format!("pkg:bioconductor/{}@{}", up.package, up.version),
            sidecars: Vec::new(),
        })
    }

    /// The `cran` facts (DESCRIPTION fields, MD5, dependencies), with the
    /// file's tree in `extra.tree`.
    fn facts(&self, a: &ValidatedArtifact, archive: &ArchiveReader) -> Result<Value, TypeError> {
        let mut facts = self.cran.facts(a, archive)?;
        if let Some(tree) = tree_of(&a.package, &a.version, &a.filename) {
            facts["extra"]["tree"] = json!(tree);
        }
        if let Some((target, r_minor)) = binary_of(&a.package, &a.version, &a.filename) {
            facts["extra"]["tree"] = json!(SOFTWARE);
            facts["extra"]["binary"] = json!({ "target": target, "r_minor": r_minor });
        }
        Ok(facts)
    }

    fn render_package(
        &self,
        ctx: &RenderCtx,
        package: &str,
        files: &[MemberFileView],
    ) -> Result<Vec<Doc>, TypeError> {
        // Every tree's `Archive/` listing is written, empty where the
        // package has no file (as `cran` writes one for every package), so
        // each of [`RepoType::package_doc_keys`] is stored.
        let mut by_tree: BTreeMap<&str, Vec<&MemberFileView>> =
            TREES.iter().map(|t| (*t, Vec::new())).collect();
        let mut binaries: BTreeMap<(String, String), Vec<&MemberFileView>> = BTreeMap::new();
        for f in files {
            if let Some(tree) = tree_of(package, &f.version, &f.filename) {
                by_tree.entry(tree).or_default().push(f);
            } else if let Some(key) = binary_of(package, &f.version, &f.filename) {
                binaries.entry(key).or_default().push(f);
            }
        }
        let mut docs = Vec::new();
        for ((target, r_minor), fs) in &binaries {
            if let Some(f) = current(fs) {
                docs.push(Doc {
                    key: binary_packages_key(target, r_minor),
                    variant: PART_VARIANT.to_owned(),
                    media_type: PACKAGES_MEDIA_TYPE.to_owned(),
                    bytes: dcf::write(&stanza(package, f), BINARY_STANZA_FIELDS).into_bytes(),
                });
            }
        }
        for (tree, fs) in by_tree {
            let listed = current(&fs);
            if let Some(f) = listed {
                docs.push(Doc {
                    key: packages_key(tree),
                    variant: PART_VARIANT.to_owned(),
                    media_type: PACKAGES_MEDIA_TYPE.to_owned(),
                    bytes: dcf::write(&stanza(package, f), STANZA_FIELDS).into_bytes(),
                });
            }
            let mut archived: Vec<&&MemberFileView> = fs
                .iter()
                .filter(|f| listed.is_none_or(|l| l.version != f.version))
                .collect();
            archived.sort_by(|a, b| compare_r_versions(&a.version, &b.version));
            let release = ctx.params.get(RELEASE).map_or("", String::as_str);
            let title = html_escape(&format!(
                "{}/packages/{release}/{tree}/src/contrib/Archive/{package}/",
                ctx.base_path
            ));
            let mut html = format!(
                "<!DOCTYPE html>\n<html><head><title>Index of {title}</title></head>\n<body><h1>Index of {title}</h1>\n<pre>\n"
            );
            for f in archived {
                let name = html_escape(&source_filename(package, &f.version));
                html.push_str(&format!("<a href=\"{name}\">{name}</a>\n"));
            }
            html.push_str("</pre></body></html>\n");
            docs.push(Doc {
                key: format!("{tree}/src/contrib/Archive/{package}/"),
                variant: "default".to_owned(),
                media_type: "text/html; charset=utf-8".to_owned(),
                bytes: html.into_bytes(),
            });
        }
        Ok(docs)
    }

    /// `config.yaml`; the trees' `PACKAGES` are aggregates the host joins.
    fn render_root(&self, ctx: &RenderCtx, _packages: &[String]) -> Result<Vec<Doc>, TypeError> {
        let (Some(release), Some(r_minor)) = (ctx.params.get(RELEASE), ctx.params.get(R_MINOR))
        else {
            return Err(refuse(
                "bioconductor.params_missing",
                "the repository sets no release and R minor",
            ));
        };
        Ok(vec![Doc {
            key: "config.yaml".to_owned(),
            variant: "default".to_owned(),
            media_type: "text/yaml; charset=utf-8".to_owned(),
            bytes: config_yaml(release, r_minor).into_bytes(),
        }])
    }

    fn package_doc_keys(&self, package: &str) -> Vec<(String, String)> {
        TREES
            .iter()
            .map(|t| {
                (
                    format!("{t}/src/contrib/Archive/{package}/"),
                    "default".to_owned(),
                )
            })
            .collect()
    }

    fn shape_error(&self, e: &Error) -> ShapedError {
        self.cran.shape_error(e)
    }

    fn upstream(&self) -> Option<&dyn UpstreamCodec> {
        Some(&BiocCodec)
    }

    fn case_twin_code(&self) -> Option<&str> {
        self.cran.case_twin_code()
    }

    /// A package lives in one tree of a release (review F25), as
    /// Bioconductor's names are unique across a release's trees: one purl,
    /// one artifact.
    fn placement_conflict(
        &self,
        package: &str,
        filename: &str,
        claimed: &[String],
    ) -> Option<TypeError> {
        let tree = |f: &str| f.rsplit_once('/').map(|(t, _)| t.to_owned());
        let here = tree(filename);
        let other = claimed
            .iter()
            .filter_map(|f| tree(f))
            .find(|t| Some(t) != here.as_ref())?;
        Some(refuse(
            "bioconductor.tree_conflict",
            format!(
                "`{package}` is in the `{other}` tree of this release; a package lives in one tree"
            ),
        ))
    }
}

/// The Bioconductor upstream codec: a release base
/// (`https://bioconductor.org/packages/3.22`) holding [`TREES`], each a
/// CRAN repository read with [`CranCodec`].
pub struct BiocCodec;

/// The index of `tree` under `base`.
fn tree_index(base: &str, tree: &str) -> String {
    format!(
        "{}/{tree}/src/contrib/PACKAGES.gz",
        base.trim_end_matches('/')
    )
}

impl UpstreamCodec for BiocCodec {
    fn package_url(&self, base: &str, _package: &str) -> String {
        tree_index(base, TREES[0])
    }

    /// The trees' indexes only: the sync reads them, and an upstream
    /// `Archive/` listing is not read (versions the proxy saw superseded
    /// are carried over by [`Self::sync_merge`]).
    fn package_urls(&self, base: &str, _package: &str) -> Vec<String> {
        self.index_urls(base)
    }

    fn parse_package(&self, package: &str, body: &[u8]) -> Result<Vec<UpstreamEntry>, TypeError> {
        CranCodec.parse_package(package, body)
    }

    fn top_url(&self, _base: &str, _n: u32) -> Option<String> {
        None
    }

    fn parse_top(&self, _body: &[u8]) -> Result<Vec<String>, TypeError> {
        Err(TypeError::new(
            "cran.bad_upstream",
            "a Bioconductor upstream has no top list",
        ))
    }

    fn version_order(&self, a: &str, b: &str) -> std::cmp::Ordering {
        compare_r_versions(a, b)
    }

    fn fetch_check(&self, meta: &Value) -> Option<Box<dyn FetchCheck>> {
        CranCodec.fetch_check(meta)
    }

    fn index_url(&self, base: &str) -> Option<String> {
        Some(tree_index(base, TREES[0]))
    }

    fn index_urls(&self, base: &str) -> Vec<String> {
        TREES.iter().map(|t| tree_index(base, t)).collect()
    }

    /// A release repository proxies that release only: its base ends in
    /// `/packages/<release>` (the layout `BioC_mirror` mirrors share).
    fn check_base(&self, base: &str, params: &BTreeMap<String, String>) -> Result<(), String> {
        let release = params.get(RELEASE).map_or("", String::as_str);
        let path = base.split(['?', '#']).next().unwrap_or(base);
        if path
            .trim_end_matches('/')
            .ends_with(&format!("/packages/{release}"))
        {
            Ok(())
        } else {
            Err(format!(
                "must be the base of release {release} (…/packages/{release})"
            ))
        }
    }

    /// A tree's `PACKAGES`: each file named after its tree.
    fn parse_index_at(&self, url: &str, body: &[u8]) -> Result<UpstreamIndex, TypeError> {
        let tree = TREES
            .iter()
            .find(|t| url.ends_with(&format!("/{t}/src/contrib/PACKAGES.gz")))
            .ok_or_else(|| {
                TypeError::new(
                    "cran.bad_upstream",
                    format!("`{url}` is no Bioconductor tree's index"),
                )
            })?;
        // The trees share one index's bound (review F2): five indexes at
        // the single-index limit each would hold five times its text.
        let share = crate::codec::INDEX_BUDGET / TREES.len() as u64;
        let mut index = CranCodec.parse_index_within(body, share)?;
        for entries in index.values_mut() {
            for e in entries {
                e.filename = format!("{tree}/{}", e.filename);
            }
        }
        Ok(index)
    }

    /// As CRAN's: a version the tree's index no longer lists moves to the
    /// tree's `Archive/`, marked archived.
    fn sync_merge(
        &self,
        base: &str,
        package: &str,
        current: Vec<UpstreamEntry>,
        known: Vec<UpstreamEntry>,
    ) -> Vec<UpstreamEntry> {
        let base = base.trim_end_matches('/');
        let mut out = current;
        for mut k in known {
            // By version alone (review F7): a version the upstream moved to
            // another tree is listed there, not also archived in the old.
            if out.iter().any(|c| c.version == k.version) {
                continue;
            }
            let (tree, file) = k.filename.rsplit_once('/').unwrap_or(("bioc", &k.filename));
            let archive = format!("{base}/{tree}/src/contrib/Archive/{package}/");
            if !k.url.starts_with(&archive) {
                k.url = format!("{archive}{file}");
            }
            k.meta = crate::codec::archived_meta(k.meta);
            out.push(k);
        }
        out.sort_by(|a, b| compare_r_versions(&a.version, &b.version));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gz(text: &str) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(text.as_bytes()).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn routes_serve_the_biocmanager_layout() {
        let t = BioconductorType::new();
        let m = |method, p: &str| match_route(t.routes(), method, p);
        let got = m(
            Method::Get,
            "packages/3.22/data/annotation/src/contrib/PACKAGES",
        )
        .unwrap();
        assert_eq!(
            got.doc_key().as_deref(),
            Some("data/annotation/src/contrib/PACKAGES")
        );
        assert_eq!(got.param(RELEASE), "3.22");
        let got = m(
            Method::Get,
            "packages/3.22/bioc/src/contrib/Archive/acmeBio/acmeBio_1.0.0.tar.gz",
        )
        .unwrap();
        assert_eq!(got.filename(), "bioc/acmeBio_1.0.0.tar.gz");
        let up = m(
            Method::Put,
            "packages/3.22/workflows/src/contrib/flow_1.0.tar.gz",
        )
        .unwrap();
        assert!(up.is_upload());
        assert_eq!(up.filename(), "workflows/flow_1.0.tar.gz");
        assert!(m(Method::Get, "config.yaml").is_ok());
        for tree in TREES {
            assert!(
                m(
                    Method::Get,
                    &format!("packages/3.22/{tree}/src/contrib/PACKAGES.gz")
                )
                .is_ok(),
                "{tree}"
            );
        }
        // No CRAN root, and none of its binary paths.
        assert!(m(Method::Get, "src/contrib/PACKAGES").is_err());
        assert!(m(Method::Get, "bin/linux/x/4.5/src/contrib/PACKAGES").is_err());
        // The root a dated view probes is the software tree's PACKAGES.
        let root = t.routes().iter().find_map(|r| match &r.kind {
            RouteKind::IndexDoc { key } if !key.contains('{') => Some(key.clone()),
            _ => None,
        });
        assert_eq!(root.as_deref(), Some("bioc/src/contrib/PACKAGES"));
        // A path naming another release is not this repository's.
        let values: BTreeMap<String, String> = [(RELEASE.to_owned(), "3.22".to_owned())].into();
        let other = m(Method::Get, "packages/3.21/bioc/src/contrib/PACKAGES").unwrap();
        assert!(!params_bound(&t.manifest().params, &values, &other.params));
        let own = m(Method::Get, "packages/3.22/bioc/src/contrib/PACKAGES").unwrap();
        assert!(params_bound(&t.manifest().params, &values, &own.params));
    }

    /// Story 6.5 crit 2: the software tree's binaries, read only, at the
    /// release's path and per target and R minor.
    #[test]
    fn binaries_have_routes_of_the_software_tree() {
        let t = BioconductorType::new();
        let dir =
            |tree: &str| format!("packages/3.22/{tree}/bin/linux/rhel-9-arm64/4.5/src/contrib");
        let m = |method, p: &str| match_route(t.routes(), method, p);
        let list = binary_packages_key("rhel-9-arm64", "4.5");
        for gz in ["", ".gz"] {
            let got = m(Method::Get, &format!("{}/PACKAGES{gz}", dir("bioc"))).unwrap();
            assert_eq!(got.doc_key(), Some(format!("{list}{gz}")));
            assert_eq!(got.param(RELEASE), "3.22");
        }
        let file = format!("{}/acmeBio_1.0.0.tar.gz", dir("bioc"));
        let name = binary_filename("acmeBio", "1.0.0", "rhel-9-arm64", "4.5");
        assert_eq!(m(Method::Get, &file).unwrap().filename(), name);
        assert!(m(Method::Put, &file).is_err(), "no upload");
        for tree in &TREES[1..] {
            assert!(m(Method::Get, &format!("{}/PACKAGES", dir(tree))).is_err());
        }

        let of = |f: &str| binary_of("acmeBio", "1.0.0", f);
        assert_eq!(of(&name), Some(("rhel-9-arm64".into(), "4.5".into())));
        assert_eq!(tree_of("acmeBio", "1.0.0", &name), None, "not a source");
        for bad in [
            "bioc/acmeBio_1.0.0.tar.gz",
            "rhel-9-arm64/4.5/acmeBio_1.0.0.tar.gz",
            "bioc/rhel-9-arm64/4.5/acmeBio_1.0.0.tar.gz",
            "workflows/rhel-9-arm64+4.5+acmeBio_1.0.0.tar.gz",
            "bioc/rhel-9-arm64+4.5+acmeBio_1.0.1.tar.gz",
            "bioc/rhel-9-arm64+acmeBio_1.0.0.tar.gz",
        ] {
            assert_eq!(of(bad), None, "{bad}");
        }
    }

    #[test]
    fn file_names_carry_their_tree() {
        assert_eq!(
            tree_of("a1", "1.0", "data/annotation/a1_1.0.tar.gz"),
            Some("data/annotation")
        );
        assert_eq!(tree_of("a1", "1.0", "bioc/a1_1.0.tar.gz"), Some("bioc"));
        for bad in [
            "a1_1.0.tar.gz",
            "data/a1_1.0.tar.gz",
            "other/a1_1.0.tar.gz",
            "bioc/a1_1.1.tar.gz",
            "bioc/x/a1_1.0.tar.gz",
        ] {
            assert_eq!(tree_of("a1", "1.0", bad), None, "{bad}");
        }
    }

    #[test]
    fn config_yaml_is_a_version_map_biocmanager_accepts() {
        let y = config_yaml("3.22", "4.5");
        assert!(y.contains("release_version: \"3.22\"\n"));
        assert!(y.contains("devel_version: \"3.23\"\n"));
        assert!(y.contains("  \"3.21\": \"4.5\"\n  \"3.22\": \"4.5\"\n  \"3.23\": \"4.5\"\n"));
        assert!(config_yaml("4.0", "4.9").contains("  \"3.99\": \"4.9\"\n"));
        // Review F26: the file says which entries are placeholders.
        assert!(y.contains("## Only release_version is served here"), "{y}");
    }

    /// Review F25: a package lives in one tree of a release.
    #[test]
    fn a_package_lives_in_one_tree() {
        let t = BioconductorType::new();
        let claimed = ["bioc/acmeBio_1.0.0.tar.gz".to_owned()];
        assert!(
            t.placement_conflict("acmeBio", "bioc/acmeBio_1.1.0.tar.gz", &claimed)
                .is_none()
        );
        assert!(
            t.placement_conflict("acmeBio", "bioc/acmeBio_1.0.0.tar.gz", &[])
                .is_none()
        );
        let e = t
            .placement_conflict("acmeBio", "data/annotation/acmeBio_1.0.0.tar.gz", &claimed)
            .unwrap();
        assert_eq!(e.code, "bioconductor.tree_conflict");
        assert!(e.message.contains("`bioc` tree"), "{}", e.message);

        // A binary is in the tree of its source (story 6.5), either way
        // round.
        let binary = binary_filename("acmeBio", "1.0.0", "ubuntu-24.04-x86_64", "4.5");
        // As a version before 6.5 reads the tree of a name.
        assert_eq!(binary.rsplit_once('/').unwrap().0, "bioc");
        let both = [claimed[0].clone(), binary.clone()];
        for (new, of) in [
            (binary.as_str(), &claimed[..]),
            ("bioc/acmeBio_1.1.0.tar.gz", &both),
        ] {
            assert!(t.placement_conflict("acmeBio", new, of).is_none(), "{new}");
        }
        let e = t.placement_conflict("acmeBio", "workflows/acmeBio_1.0.0.tar.gz", &[binary]);
        assert_eq!(e.unwrap().code, "bioconductor.tree_conflict");
    }

    #[test]
    fn the_codec_reads_every_tree_and_names_files_after_it() {
        let base = "https://bioconductor.example/packages/3.22";
        let urls = BiocCodec.index_urls(base);
        assert_eq!(urls.len(), TREES.len());
        assert_eq!(
            urls[1],
            "https://bioconductor.example/packages/3.22/data/annotation/src/contrib/PACKAGES.gz"
        );
        let body =
            gz("Package: acmeAnno\nVersion: 1.0.0\nMD5sum: 00000000000000000000000000000000\n");
        let index = BiocCodec.parse_index_at(&urls[1], &body).unwrap();
        let e = &index["acmeAnno"][0];
        assert_eq!(e.filename, "data/annotation/acmeAnno_1.0.0.tar.gz");
        assert_eq!(e.url, "acmeAnno_1.0.0.tar.gz");
        assert!(
            BiocCodec
                .parse_index_at("https://x/PACKAGES.gz", &body)
                .is_err()
        );
        // A superseded version moves to its tree's Archive.
        let known = vec![UpstreamEntry {
            version: "0.9.0".into(),
            filename: "data/annotation/acmeAnno_0.9.0.tar.gz".into(),
            url: format!("{base}/data/annotation/src/contrib/acmeAnno_0.9.0.tar.gz"),
            ..UpstreamEntry::default()
        }];
        let merged = BiocCodec.sync_merge(base, "acmeAnno", index["acmeAnno"].clone(), known);
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged[0].url,
            format!("{base}/data/annotation/src/contrib/Archive/acmeAnno/acmeAnno_0.9.0.tar.gz")
        );
        assert_eq!(merged[0].meta[crate::codec::ARCHIVED], true);
    }

    /// Review F1: a release repository's upstream is that release's base.
    #[test]
    fn the_upstream_base_names_the_release() {
        let p: BTreeMap<String, String> = [(RELEASE.to_owned(), "3.22".to_owned())].into();
        for ok in [
            "https://bioconductor.org/packages/3.22",
            "https://mirror.example/bioc/packages/3.22/",
        ] {
            assert!(BiocCodec.check_base(ok, &p).is_ok(), "{ok}");
        }
        for bad in [
            "https://bioconductor.org/packages/3.21",
            "https://bioconductor.org/packages/3.222",
            "https://bioconductor.org/packages/13.22",
            "https://bioconductor.org",
        ] {
            assert!(BiocCodec.check_base(bad, &p).is_err(), "{bad}");
        }
        // CRAN's codec takes any base.
        assert!(CranCodec.check_base("https://cran.example", &p).is_ok());
    }

    /// Review F2: the five trees share one index's bound, so a tree index
    /// CRAN would take whole is refused past its share.
    #[test]
    fn the_trees_share_one_index_bound() {
        let share = crate::codec::INDEX_BUDGET / TREES.len() as u64;
        let stanza =
            "Package: acmeAnno\nVersion: 1.0.0\nMD5sum: 00000000000000000000000000000000\n\n";
        let text = stanza.repeat(usize::try_from(share).unwrap() / stanza.len() + 1);
        assert!(text.len() as u64 > share);
        let body = gz(&text);
        assert!(
            CranCodec.parse_index(&body).is_ok(),
            "within one index's bound"
        );
        let url = tree_index("https://b.example/packages/3.22", "data/annotation");
        let err = BiocCodec.parse_index_at(&url, &body).unwrap_err();
        assert!(err.message.contains("too large"), "{}", err.message);
    }

    /// Review F6: a minor version is written canonically.
    #[test]
    fn minor_versions_have_no_leading_zeros() {
        let f = ParamForm::MinorVersion;
        for ok in ["3.22", "0.0", "4.10", "10.0"] {
            assert!(f.accepts(ok), "{ok}");
        }
        for bad in ["03.22", "3.022", "00.0", "0000.0000", "3.", ".22", "3.22.1"] {
            assert!(!f.accepts(bad), "{bad}");
        }
    }

    /// Review F7: a version the upstream moved to another tree is listed
    /// there only, not also archived in the tree it left.
    #[test]
    fn a_version_moved_between_trees_lives_in_one() {
        let base = "https://bioconductor.example/packages/3.22";
        let current = vec![UpstreamEntry {
            version: "1.0.0".into(),
            filename: "workflows/acmeFlow_1.0.0.tar.gz".into(),
            url: format!("{base}/workflows/src/contrib/acmeFlow_1.0.0.tar.gz"),
            ..UpstreamEntry::default()
        }];
        let known = vec![UpstreamEntry {
            version: "1.0.0".into(),
            filename: "bioc/acmeFlow_1.0.0.tar.gz".into(),
            url: format!("{base}/bioc/src/contrib/acmeFlow_1.0.0.tar.gz"),
            ..UpstreamEntry::default()
        }];
        let merged = BiocCodec.sync_merge(base, "acmeFlow", current, known);
        assert_eq!(merged.len(), 1, "{merged:?}");
        assert_eq!(merged[0].filename, "workflows/acmeFlow_1.0.0.tar.gz");
    }

    #[test]
    fn renders_list_each_tree_apart_and_write_every_archive() {
        let t = BioconductorType::new();
        let ctx = RenderCtx {
            base_path: "/o/bioc-3-22".into(),
            public_url: "https://r.example".into(),
            repo_id: String::new(),
            params: [(RELEASE.to_owned(), "3.22".to_owned())].into(),
            upstream_index: None,
        };
        let file = |version: &str, filename: &str| MemberFileView {
            version: version.into(),
            filename: filename.into(),
            digest: None,
            size: 1,
            yanked: false,
            facts: json!({}),
            uploaded_at: None,
            yank_reason: None,
            yanked_at: None,
            provenance: false,
            tags: Vec::new(),
            deprecated: None,
        };
        let docs = t
            .render_package(
                &ctx,
                "acmeBio",
                &[
                    file("1.0.0", "bioc/acmeBio_1.0.0.tar.gz"),
                    file("1.1.0", "bioc/acmeBio_1.1.0.tar.gz"),
                ],
            )
            .unwrap();
        let parts: Vec<&Doc> = docs.iter().filter(|d| d.variant == PART_VARIANT).collect();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].key, "bioc/src/contrib/PACKAGES");
        assert!(String::from_utf8_lossy(&parts[0].bytes).contains("Version: 1.1.0\n"));
        let keys: Vec<(String, String)> = docs
            .iter()
            .filter(|d| d.variant == "default")
            .map(|d| (d.key.clone(), d.variant.clone()))
            .collect();
        let mut expected = t.package_doc_keys("acmeBio");
        expected.sort();
        assert_eq!(keys, expected);
        let archive = docs
            .iter()
            .find(|d| d.key == "bioc/src/contrib/Archive/acmeBio/")
            .unwrap();
        let html = String::from_utf8_lossy(&archive.bytes);
        assert!(html.contains("href=\"acmeBio_1.0.0.tar.gz\""), "{html}");
        assert!(html.contains("/o/bioc-3-22/packages/3.22/bioc/src/contrib/Archive/acmeBio/"));
        assert!(!html.contains("1.1.0"));

        // Binaries: a part per target and R minor, the newest of each; the
        // source listing and the archives are as without them.
        let binary = |version: &str, target: &str| {
            let mut f = file(version, &binary_filename("acmeBio", version, target, "4.5"));
            f.facts = json!({ "extra": { "description": { "Built": "R 4.5.1; ; ; unix" } } });
            f
        };
        let (noble, rhel) = ("ubuntu-24.04-x86_64", "rhel-8-x86_64");
        let mut files = vec![
            file("1.0.0", "bioc/acmeBio_1.0.0.tar.gz"),
            file("1.1.0", "bioc/acmeBio_1.1.0.tar.gz"),
        ];
        files.extend([
            binary("1.0.0", noble),
            binary("1.0.0", rhel),
            binary("1.1.0", noble),
        ]);
        let with = t.render_package(&ctx, "acmeBio", &files).unwrap();
        let (bin, rest): (Vec<Doc>, Vec<Doc>) = with
            .into_iter()
            .partition(|d| d.key.contains("/bin/linux/"));
        assert_eq!(rest, docs);
        let bin: BTreeMap<String, String> = bin
            .into_iter()
            .map(|d| (d.key, String::from_utf8(d.bytes).unwrap()))
            .collect();
        assert_eq!(bin.len(), 2);
        for (target, version) in [(noble, "1.1.0"), (rhel, "1.0.0")] {
            let text = &bin[&binary_packages_key(target, "4.5")];
            assert!(text.contains(&format!("Version: {version}\n")), "{text}");
        }
        let config = t.render_root(&ctx, &[]);
        assert!(config.is_err(), "no r_minor: no version map");
    }

    #[test]
    fn uploads_need_a_tree_and_a_source_package() {
        use crate::fixture::{binary_package, source_package};
        let t = BioconductorType::new();
        let up = |filename: &str| UploadInput {
            package: "acmeBio".into(),
            version: "1.0.0".into(),
            filename: filename.into(),
            size: 0,
            source: UploadSource::Client,
            upstream_meta: None,
        };
        let src = ArchiveReader::from_bytes(source_package("acmeBio", "1.0.0", ""));
        let v = t.validate(&up("bioc/acmeBio_1.0.0.tar.gz"), &src).unwrap();
        assert_eq!(v.purl, "pkg:bioconductor/acmeBio@1.0.0");
        let facts = t.facts(&v, &src).unwrap();
        assert_eq!(facts["extra"]["tree"], "bioc");
        assert_eq!(facts["purl"], "pkg:bioconductor/acmeBio@1.0.0");
        let e = t.validate(&up("acmeBio_1.0.0.tar.gz"), &src).unwrap_err();
        assert_eq!(e.code, "cran.invalid_filename");
        let bin = ArchiveReader::from_bytes(binary_package("acmeBio", "1.0.0", "4.5.0"));
        let e = t
            .validate(&up("bioc/acmeBio_1.0.0.tar.gz"), &bin)
            .unwrap_err();
        assert_eq!(e.code, "cran.binary_as_source");

        // Under a binary's name (story 6.5): refused from a client, taken
        // from the derived path when it was built for the name's R minor.
        let mut input = up(&binary_filename("acmeBio", "1.0.0", "rhel-9-x86_64", "4.5"));
        let e = t.validate(&input, &bin).unwrap_err();
        assert_eq!(e.code, "cran.binary_as_source");
        input.source = UploadSource::Upstream;
        let v = t.validate(&input, &bin).unwrap();
        assert_eq!(v.media_type, BINARY_MEDIA_TYPE);
        assert_eq!(
            v.purl,
            "pkg:bioconductor/acmeBio@1.0.0?distro=rhel-9-x86_64&r=4.5"
        );
        let facts = t.facts(&v, &bin).unwrap();
        assert_eq!(facts["extra"]["tree"], SOFTWARE);
        assert_eq!(facts["extra"]["binary"]["target"], "rhel-9-x86_64");
        assert!(t.validate(&input, &src).is_err(), "a source is no binary");
        input.filename = binary_filename("acmeBio", "1.0.0", "rhel-9-x86_64", "4.4");
        assert!(
            t.validate(&input, &bin).is_err(),
            "built for another R minor"
        );
    }
}

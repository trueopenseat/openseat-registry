//! The native `cran` repository type (E05 story 5.1; ADR-003: R is a
//! native type). It serves the CRAN layout pak and `install.packages`
//! read, for hosted, proxy and virtual repositories and their dated views:
//!
//! - `src/contrib/PACKAGES` and `PACKAGES.gz`: one stanza per package, its
//!   newest version that is not yanked (aggregate root documents the host
//!   joins from each package's part);
//! - `src/contrib/<package>_<version>.tar.gz`: a source package (GET, and
//!   PUT for a hosted upload);
//! - `src/contrib/Archive/<package>/`: the versions `PACKAGES` does not
//!   list (older and yanked ones), each served beneath it;
//! - `bin/linux/<target>/<r-minor>/src/contrib/…`: E06's derived Linux
//!   binaries, listed and served per target only. Nothing here uploads one.
//!
//! - `__linux__/<distro>/<latest|YYYY-MM-DD>/src/contrib/…`: the same
//!   membership on Posit Package Manager's paths, a binary or the source
//!   by `User-Agent` ([`ppm`], story 5.3), and PPM's system-requirements
//!   API at `__api__/repos/<id>/sysreqs`.
//!
//! `PACKAGES.rds` is not rendered (R serialisation); R falls back to
//! `PACKAGES.gz`. Errors are plain text, the code in `X-OpenSeat-Error`.

pub mod bioc;
pub mod codec;
pub mod dcf;
#[cfg(any(test, feature = "test-fixtures"))]
pub mod fixture;
pub mod ppm;

use md5::Digest as _;
use registry_repo::types::*;
use registry_types::Error;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::io::Read;

pub use bioc::BioconductorType;
pub use codec::CranCodec;

/// The media type of a source package.
pub const SOURCE_MEDIA_TYPE: &str = "application/vnd.openseat.cran.source";
/// The media type of a derived Linux binary (E06).
pub const BINARY_MEDIA_TYPE: &str = "application/vnd.openseat.cran.binary";
/// The media type of `PACKAGES`.
pub const PACKAGES_MEDIA_TYPE: &str = "text/plain; charset=utf-8";

/// Most bytes inflated while looking for `DESCRIPTION`, and most entries.
/// (Tests use a small cap so a bomb past it stays cheap to build.)
const MAX_UNPACKED: u64 = if cfg!(test) { 4 << 20 } else { 512 << 20 };
const MAX_ENTRIES: usize = 100_000;
const MAX_DESCRIPTION: u64 = 1 << 20;

/// The fields a `PACKAGES` stanza carries, in order (`tools::write_PACKAGES`).
pub const STANZA_FIELDS: &[&str] = &[
    "Package",
    "Version",
    "Priority",
    "Depends",
    "Imports",
    "LinkingTo",
    "Suggests",
    "Enhances",
    "License",
    "License_is_FOSS",
    "License_restricts_use",
    "OS_type",
    "Archs",
    "MD5sum",
    "NeedsCompilation",
    "Built",
];

/// The `PACKAGES` field that marks a binary this registry imported (E06
/// story 6.4, ruling F453): `OpenSeat-Origin: import`. It says only "not
/// built here" (no kind, no source); built binaries and sources carry
/// none. Another OpenSeat registry importing from this one skips marked
/// entries. R ignores the field.
pub const ORIGIN_FIELD: &str = "OpenSeat-Origin";

/// [`ORIGIN_FIELD`]'s value on an imported binary's stanza.
pub const ORIGIN_IMPORT: &str = "import";

/// The fields of a binary `PACKAGES` stanza: [`STANZA_FIELDS`], then
/// [`ORIGIN_FIELD`] (imported binaries only).
pub const BINARY_STANZA_FIELDS: &[&str] = &[
    "Package",
    "Version",
    "Priority",
    "Depends",
    "Imports",
    "LinkingTo",
    "Suggests",
    "Enhances",
    "License",
    "License_is_FOSS",
    "License_restricts_use",
    "OS_type",
    "Archs",
    "MD5sum",
    "NeedsCompilation",
    "Built",
    ORIGIN_FIELD,
];

/// Whether `s` is an R package name: ASCII letters, digits and `.`,
/// starting with a letter, not ending with `.`, at least two characters.
pub fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2
        && b.len() <= 128
        && b[0].is_ascii_alphabetic()
        && b[b.len() - 1] != b'.'
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'.')
}

/// The most digits a version component may have: every one then orders
/// as a number (R itself reads components as integers).
const MAX_COMPONENT_DIGITS: usize = 18;

/// Whether `s` is an R package version: at least two non-negative
/// integers separated by `.` or `-`, none longer than 18 digits.
pub fn is_version(s: &str) -> bool {
    s.len() <= 64
        && s.split(['.', '-']).count() >= 2
        && s.split(['.', '-']).all(|p| {
            !p.is_empty()
                && p.len() <= MAX_COMPONENT_DIGITS
                && p.bytes().all(|b| b.is_ascii_digit())
        })
}

/// Orders two R package versions by their numeric components.
pub fn compare_r_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let parts = |v: &str| -> Vec<u64> {
        v.split(['.', '-'])
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    };
    parts(a).cmp(&parts(b)).then_with(|| a.cmp(b))
}

/// A source package's file name.
pub fn source_filename(package: &str, version: &str) -> String {
    format!("{package}_{version}.tar.gz")
}

/// Whether `s` names a binary target (`ubuntu-24.04-x86_64`).
fn is_target(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

/// The arch a binary's `Built` platform names for `target`
/// (`ubuntu-24.04-x86_64`: `x86_64`; `…-arm64`: `aarch64`), from the
/// target name's last `-`-separated part; `None` for another.
fn target_arch(target: &str) -> Option<&'static str> {
    match target.rsplit('-').next() {
        Some("x86_64") => Some("x86_64"),
        Some("arm64" | "aarch64") => Some("aarch64"),
        _ => None,
    }
}

/// Whether a binary whose `Built` names `platform`
/// (`x86_64-pc-linux-gnu`) fits `target`: its arch, on Linux (ruling F455,
/// follow-up review R12). An empty platform (no compiled code) fits every
/// target.
pub fn platform_fits(target: &str, platform: &str) -> bool {
    let Some(arch) = target_arch(target) else {
        return true;
    };
    platform.is_empty()
        || (platform.split('-').next() == Some(arch) && platform.split('-').any(|p| p == "linux"))
}

/// The platform of a `Built` line (`R 4.5.1; x86_64-pc-linux-gnu; …`).
fn built_platform(built: &str) -> &str {
    built.split(';').nth(1).map(str::trim).unwrap_or("")
}

/// The platform the `Built` field of the binary package in `archive`
/// names (empty: no compiled code); `None` when it holds no DESCRIPTION of
/// `package` `version` with one, which `validate` refuses in its own words.
pub fn binary_platform(package: &str, version: &str, archive: &ArchiveReader) -> Option<String> {
    let d = description(package, version, archive, false).ok()?;
    let built = dcf::one_line(d.get("Built")?);
    Some(built_platform(&built).to_owned())
}

/// A binary package's `Built` line, checked against the R minor its path
/// names (`Built: R 4.5.1; x86_64-pc-linux-gnu; …`).
fn built_for<'a>(built: Option<&'a str>, r_minor: &str) -> Result<&'a str, TypeError> {
    let Some(built) = built.filter(|b| b.starts_with("R ")) else {
        return Err(refuse(
            "cran.field_missing",
            "field `Built`: a binary package's DESCRIPTION must give it (`R <version>; …`)",
        ));
    };
    let r = Some(built)
        .and_then(|b| b.strip_prefix("R "))
        .and_then(|b| b.split(';').next())
        .map(str::trim)
        .unwrap_or("");
    let minor: String = r.split('.').take(2).collect::<Vec<_>>().join(".");
    if minor != r_minor {
        return Err(refuse(
            "cran.binary_mismatch",
            format!("field `Built`: built with R `{r}`, the path names R {r_minor}"),
        ));
    }
    Ok(built)
}

/// Whether `s` is an R minor version (`4.5`).
fn is_r_minor(s: &str) -> bool {
    matches!(s.split_once('.'), Some((a, b)) if !a.is_empty() && !b.is_empty()
        && a.bytes().all(|c| c.is_ascii_digit()) && b.bytes().all(|c| c.is_ascii_digit()))
}

/// The directory segment of an imported binary's stored name (E06 story
/// 6.4): `<target>/<r-minor>/imported/<package>_<version>.tar.gz`.
pub const IMPORTED_DIR: &str = "imported";

/// What a stored file name says: a source package, or a binary for a
/// target and R minor: built here (`<target>/<r-minor>/<package>_<version>.tar.gz`)
/// or imported from an upstream source (story 6.4: the same under
/// `imported/`). Both are served at the binary's one path: of the two,
/// the one that became a member first (ruling F451; the host keeps only
/// that one for a render and a download).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileKind {
    Source,
    Binary {
        target: String,
        r_minor: String,
        imported: bool,
    },
}

/// The kind of a stored file name for `package` `version`, if it is one.
pub fn file_kind(package: &str, version: &str, filename: &str) -> Option<FileKind> {
    let expected = source_filename(package, version);
    let binary = |t: &str, r: &str, imported| {
        (is_target(t) && is_r_minor(r)).then(|| FileKind::Binary {
            target: t.to_owned(),
            r_minor: r.to_owned(),
            imported,
        })
    };
    match filename.split('/').collect::<Vec<_>>()[..] {
        [f] if f == expected => Some(FileKind::Source),
        [t, r, f] if f == expected => binary(t, r, false),
        [t, r, d, f] if f == expected && d == IMPORTED_DIR => binary(t, r, true),
        _ => None,
    }
}

/// The stored name of the binary of `package` `version` for `target` and
/// `r_minor` imported from an upstream source (story 6.4).
pub fn imported_filename(package: &str, version: &str, target: &str, r_minor: &str) -> String {
    format!(
        "{target}/{r_minor}/{IMPORTED_DIR}/{}",
        source_filename(package, version)
    )
}

fn refuse(code: &str, message: impl Into<String>) -> TypeError {
    TypeError::new(code, message)
}

/// The inflated bytes of an archive, cut at [`MAX_UNPACKED`]: past it a
/// read fails, and `hit` says why.
struct Capped<R> {
    inner: R,
    left: u64,
    hit: std::rc::Rc<std::cell::Cell<bool>>,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? == 0 {
                return Ok(0);
            }
            self.hit.set(true);
            return Err(std::io::Error::other("the archive inflates past the limit"));
        }
        let max = usize::try_from(self.left)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = self.inner.read(&mut buf[..max])?;
        self.left -= n as u64;
        Ok(n)
    }
}

/// Reads `<package>/DESCRIPTION` out of a `.tar.gz` without extracting
/// anything. With `every_entry` (validation) the whole archive is walked:
/// every entry must sit under the package's single top-level directory,
/// relative and without `..`; otherwise the walk stops at DESCRIPTION.
fn read_description(
    archive: &ArchiveReader,
    package: &str,
    every_entry: bool,
) -> Result<String, TypeError> {
    let hit = std::rc::Rc::new(std::cell::Cell::new(false));
    let too_large = || {
        refuse(
            "cran.too_large",
            format!("the archive inflates past {} MiB", MAX_UNPACKED >> 20),
        )
    };
    let not_archive = |e: std::io::Error| {
        if hit.get() {
            too_large()
        } else {
            refuse("cran.not_an_archive", format!("not a .tar.gz: {e}"))
        }
    };
    let gz = Capped {
        inner: flate2::read::MultiGzDecoder::new(archive.stream()),
        left: MAX_UNPACKED,
        hit: hit.clone(),
    };
    let mut tar = tar::Archive::new(gz);
    let entries = tar.entries().map_err(not_archive)?;
    let wanted = format!("{package}/DESCRIPTION");
    let mut found: Option<String> = None;
    for (i, entry) in entries.enumerate() {
        if i >= MAX_ENTRIES {
            return Err(refuse(
                "cran.too_many_entries",
                "the archive has too many entries",
            ));
        }
        let entry = entry.map_err(not_archive)?;
        let raw = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        if raw.starts_with('/') || raw.split('/').any(|c| c == "..") {
            return Err(refuse(
                "cran.unsafe_path",
                format!("the archive holds `{raw}`, outside its package directory"),
            ));
        }
        let path = raw.trim_start_matches("./").to_owned();
        let top = path.split('/').next().unwrap_or("");
        let global = path.starts_with("pax_global_header");
        if !global && !path.is_empty() && top != package {
            return Err(refuse(
                "cran.package_mismatch",
                format!(
                    "field `Package`: the archive holds `{top}/`, not `{package}/` as the file name says"
                ),
            ));
        }
        if path != wanted || found.is_some() {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(refuse(
                "cran.description_invalid",
                "DESCRIPTION is not a regular file",
            ));
        }
        let mut bytes = Vec::new();
        entry
            .take(MAX_DESCRIPTION + 1)
            .read_to_end(&mut bytes)
            .map_err(not_archive)?;
        if bytes.len() as u64 > MAX_DESCRIPTION {
            return Err(refuse(
                "cran.description_invalid",
                format!("DESCRIPTION is larger than {} KiB", MAX_DESCRIPTION >> 10),
            ));
        }
        found = Some(String::from_utf8_lossy(&bytes).into_owned());
        if !every_entry {
            break;
        }
    }
    if hit.get() {
        return Err(too_large());
    }
    found.ok_or_else(|| {
        refuse(
            "cran.description_missing",
            format!("the archive has no {wanted}"),
        )
    })
}

/// The DESCRIPTION's one paragraph, checked against the upload path:
/// `Package` and `Version` present, valid and equal to the file name's.
fn description(
    up_package: &str,
    up_version: &str,
    archive: &ArchiveReader,
    every_entry: bool,
) -> Result<dcf::Paragraph, TypeError> {
    let text = read_description(archive, up_package, every_entry)?;
    let mut ps = dcf::parse(&text).map_err(|e| {
        refuse(
            "cran.description_invalid",
            format!("DESCRIPTION line {}: {}", e.line, e.problem),
        )
    })?;
    if ps.len() != 1 {
        return Err(refuse(
            "cran.description_invalid",
            "DESCRIPTION must hold exactly one paragraph",
        ));
    }
    let d = ps.remove(0);
    for field in ["Package", "Version"] {
        if d.get(field).is_none_or(|v| v.trim().is_empty()) {
            return Err(refuse(
                "cran.field_missing",
                format!("field `{field}`: DESCRIPTION does not give it"),
            ));
        }
    }
    let (name, version) = (d["Package"].trim(), d["Version"].trim());
    if !is_name(name) {
        return Err(refuse(
            "cran.field_invalid",
            format!("field `Package`: `{name}` is not an R package name"),
        ));
    }
    if !is_version(version) {
        return Err(refuse(
            "cran.field_invalid",
            format!("field `Version`: `{version}` is not an R package version"),
        ));
    }
    if name != up_package {
        return Err(refuse(
            "cran.package_mismatch",
            format!("field `Package`: DESCRIPTION names `{name}`, the file name `{up_package}`"),
        ));
    }
    if version != up_version {
        return Err(refuse(
            "cran.version_mismatch",
            format!("field `Version`: DESCRIPTION gives `{version}`, the file name `{up_version}`"),
        ));
    }
    Ok(d)
}

/// The packages a dependency field names, with their requirements.
fn dependencies(d: &dcf::Paragraph) -> Vec<Value> {
    let mut out = Vec::new();
    for field in ["Depends", "Imports", "LinkingTo"] {
        let Some(v) = d.get(field) else { continue };
        for item in dcf::one_line(v).split(',') {
            let item = item.trim();
            let (name, req) = match item.split_once('(') {
                Some((n, r)) => (n.trim(), r.trim_end_matches(')').trim()),
                None => (item, ""),
            };
            if name == "R" || !is_name(name) {
                continue;
            }
            out.push(json!({ "name": name, "requirement": req, "kind": field }));
        }
    }
    out
}

/// The `cran` type.
pub struct CranType {
    manifest: Manifest,
    routes: Vec<Route>,
}

impl Default for CranType {
    fn default() -> Self {
        Self::new()
    }
}

const PACKAGES: &str = "src/contrib/PACKAGES";
const BIN_PACKAGES: &str = "bin/linux/{target}/{rminor}/src/contrib/PACKAGES";

impl CranType {
    pub fn new() -> Self {
        let route = |method, pattern: &str, kind| Route {
            method,
            pattern: pattern.to_owned(),
            kind,
            package: None,
        };
        let doc = |key: &str| RouteKind::IndexDoc {
            key: key.to_owned(),
        };
        let src = "{package}_{version}.tar.gz";
        let bin_file = "{target}/{rminor}/{package}_{version}.tar.gz";
        Self {
            manifest: Manifest {
                name: "cran".to_owned(),
                api: 1,
                media_types: vec![SOURCE_MEDIA_TYPE.to_owned(), BINARY_MEDIA_TYPE.to_owned()],
                default_hold: default_hold("cran"),
                purl_type: "cran".to_owned(),
                aggregates: vec![
                    Aggregate {
                        key: PACKAGES.to_owned(),
                        gzip_key: Some(format!("{PACKAGES}.gz")),
                        media_type: PACKAGES_MEDIA_TYPE.to_owned(),
                        separator: "\n".to_owned(),
                        ..Aggregate::default()
                    },
                    Aggregate {
                        key: BIN_PACKAGES.to_owned(),
                        gzip_key: Some(format!("{BIN_PACKAGES}.gz")),
                        media_type: PACKAGES_MEDIA_TYPE.to_owned(),
                        separator: "\n".to_owned(),
                        ..Aggregate::default()
                    },
                    Aggregate {
                        key: ppm::PPM_PACKAGES.to_owned(),
                        gzip_key: Some(format!("{}.gz", ppm::PPM_PACKAGES)),
                        media_type: PACKAGES_MEDIA_TYPE.to_owned(),
                        separator: "\n".to_owned(),
                        ..Aggregate::default()
                    },
                ],
                params: Vec::new(),
                variants: Vec::new(),
                redirect_unnormalised: false,
                sidecars: Vec::new(),
            },
            routes: vec![
                // The first placeholder-free index route is the root a
                // dated view probes.
                route(Method::Get, PACKAGES, doc(PACKAGES)),
                route(
                    Method::Get,
                    "src/contrib/PACKAGES.gz",
                    doc("src/contrib/PACKAGES.gz"),
                ),
                route(
                    Method::Get,
                    "src/contrib/Archive/{package}/",
                    doc("src/contrib/Archive/{package}/"),
                ),
                route(
                    Method::Get,
                    &format!("src/contrib/{src}"),
                    RouteKind::BlobAt {
                        filename: src.to_owned(),
                    },
                ),
                route(
                    Method::Put,
                    &format!("src/contrib/{src}"),
                    RouteKind::UploadAt {
                        filename: src.to_owned(),
                    },
                ),
                route(
                    Method::Get,
                    &format!("src/contrib/Archive/{{package}}/{src}"),
                    RouteKind::BlobAt {
                        filename: src.to_owned(),
                    },
                ),
                route(Method::Get, BIN_PACKAGES, doc(BIN_PACKAGES)),
                route(
                    Method::Get,
                    &format!("{BIN_PACKAGES}.gz"),
                    doc(&format!("{BIN_PACKAGES}.gz")),
                ),
                route(
                    Method::Get,
                    &format!("bin/linux/{{target}}/{{rminor}}/src/contrib/{src}"),
                    RouteKind::BlobAt {
                        filename: bin_file.to_owned(),
                    },
                ),
            ]
            .into_iter()
            .chain(ppm::routes())
            .collect(),
        }
    }
}

/// The stanza fields of a file as a render sees it: a fetched or uploaded
/// file's DESCRIPTION fields and MD5, else what its upstream index said.
fn stanza(package: &str, f: &MemberFileView) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let text = |v: &Value| v.as_str().map(str::to_owned);
    let from = f.facts["extra"]["description"]
        .as_object()
        .or_else(|| f.facts["upstream"].as_object());
    for (k, v) in from.into_iter().flatten() {
        if let Some(t) = text(v) {
            out.insert(k.clone(), t);
        }
    }
    if let Some(md5) = text(&f.facts["extra"]["md5"]) {
        out.insert("MD5sum".to_owned(), md5);
    }
    // Ruling F453: an imported binary is marked; nothing else is, whatever
    // its DESCRIPTION says.
    out.remove(ORIGIN_FIELD);
    if f.facts["extra"]["binary"]["imported"] == true {
        out.insert(ORIGIN_FIELD.to_owned(), ORIGIN_IMPORT.to_owned());
    }
    out.insert("Package".to_owned(), package.to_owned());
    out.insert("Version".to_owned(), f.version.clone());
    out
}

/// Whether the upstream's index no longer lists the file (a proxy's
/// observation, review F16): `Archive/` only.
fn archived_upstream(f: &MemberFileView) -> bool {
    f.facts["upstream"][codec::ARCHIVED] == true
}

/// The newest file that is not yanked and that the upstream (if any)
/// still lists.
fn current<'a>(files: &[&'a MemberFileView]) -> Option<&'a MemberFileView> {
    files
        .iter()
        .filter(|f| !f.yanked && !archived_upstream(f))
        .max_by(|a, b| compare_r_versions(&a.version, &b.version))
        .copied()
}

/// `&`, `<`, `>`, `"` escaped for HTML.
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

impl RepoType for CranType {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// R package names are case-sensitive: a name is checked, never folded.
    fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
        if is_name(raw) {
            Ok(raw.to_owned())
        } else {
            Err(refuse(
                "cran.invalid_name",
                format!("`{raw}` is not an R package name"),
            ))
        }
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
        let kind = file_kind(&up.package, &up.version, &up.filename).ok_or_else(|| {
            refuse(
                "cran.invalid_filename",
                format!(
                    "the file must be named {}",
                    source_filename(&up.package, &up.version)
                ),
            )
        })?;
        let d = description(&up.package, &up.version, archive, true)?;
        let built = d.get("Built").map(|b| dcf::one_line(b));
        let (media_type, purl) = match &kind {
            FileKind::Source => {
                if built.is_some() {
                    return Err(refuse(
                        "cran.binary_as_source",
                        "field `Built`: this is an installed (binary) package, not a source package",
                    ));
                }
                (
                    SOURCE_MEDIA_TYPE,
                    format!("pkg:cran/{}@{}", up.package, up.version),
                )
            }
            FileKind::Binary {
                target, r_minor, ..
            } => {
                let built = built_for(built.as_deref(), r_minor)?;
                // Ruling F455: an imported binary's platform (the second
                // field) must name the target's arch, and Linux (follow-up
                // review R12: every target is Linux). An empty one (no
                // compiled code) is accepted; the distribution cannot be
                // read from the file.
                if matches!(kind, FileKind::Binary { imported: true, .. }) {
                    let platform = built_platform(built);
                    if let Some(arch) = target_arch(target)
                        && !platform_fits(target, platform)
                    {
                        return Err(refuse(
                            "cran.binary_mismatch",
                            format!(
                                "field `Built`: built for `{platform}`, the path names Linux on `{arch}`"
                            ),
                        ));
                    }
                }
                (
                    BINARY_MEDIA_TYPE,
                    format!(
                        "pkg:cran/{}@{}?distro={target}&r={r_minor}",
                        up.package, up.version
                    ),
                )
            }
        };
        Ok(ValidatedArtifact {
            package: up.package.clone(),
            version: up.version.clone(),
            filename: up.filename.clone(),
            media_type: media_type.to_owned(),
            purl,
            sidecars: Vec::new(),
        })
    }

    fn facts(&self, a: &ValidatedArtifact, archive: &ArchiveReader) -> Result<Value, TypeError> {
        // `validate` walked every entry already.
        let d = description(&a.package, &a.version, archive, false)?;
        let mut md5 = md5::Md5::new();
        let mut buf = vec![0u8; 256 << 10];
        let mut s = archive.stream();
        loop {
            let n = s
                .read(&mut buf)
                .map_err(|e| refuse("cran.not_an_archive", e.to_string()))?;
            if n == 0 {
                break;
            }
            md5.update(&buf[..n]);
        }
        let desc: Map<String, Value> = STANZA_FIELDS
            .iter()
            .chain(&["SystemRequirements"])
            .filter_map(|f| {
                d.get(*f)
                    .map(|v| ((*f).to_owned(), Value::String(dcf::one_line(v))))
            })
            .collect();
        let mut extra = json!({
            "description": desc,
            "md5": hex::encode(md5.finalize()),
        });
        // Story 5.3: the host's system-requirements API reads it.
        if let Some(r) = d.get("SystemRequirements") {
            extra[registry_repo::sysreqs::FACTS_KEY] = json!(dcf::one_line(r));
        }
        // Review F35: when CRAN published it (`Date/Publication`, UTC), which
        // archive-date imports read where the index gives no time.
        if let Some(at) = d
            .get("Date/Publication")
            .and_then(|t| codec::listing_time(dcf::one_line(t).trim()))
        {
            extra[registry_repo::proxy::PUBLISHED_FACT] = json!(at);
        }
        if let Some(FileKind::Binary {
            target,
            r_minor,
            imported,
        }) = file_kind(&a.package, &a.version, &a.filename)
        {
            extra["binary"] = json!({ "target": target, "r_minor": r_minor });
            if imported {
                extra["binary"]["imported"] = json!(true);
            }
        }
        let mut facts = json!({
            "purl": a.purl,
            "name": a.package,
            "version": a.version,
            "dependencies": dependencies(&d),
            "extra": extra,
        });
        if let Some(l) = d.get("License") {
            facts["licence"] = json!(dcf::one_line(l));
        }
        if let Some(m) = d.get("Maintainer") {
            facts["publisher"] = json!(dcf::one_line(m));
        }
        Ok(facts)
    }

    fn render_package(
        &self,
        ctx: &RenderCtx,
        package: &str,
        files: &[MemberFileView],
    ) -> Result<Vec<Doc>, TypeError> {
        let mut sources: Vec<&MemberFileView> = Vec::new();
        // Story 6.4 (ruling F451): the host gives at most one binary per
        // (target, R minor, version), the key's (built or imported, the
        // first member). Both arriving is a host bug: kept deterministic
        // (the built one first), and asserted in debug builds.
        let mut binaries: BTreeMap<(String, String), Vec<&MemberFileView>> = BTreeMap::new();
        for f in files {
            match file_kind(package, &f.version, &f.filename) {
                Some(FileKind::Source) => sources.push(f),
                Some(FileKind::Binary {
                    target, r_minor, ..
                }) => {
                    let key = binaries.entry((target, r_minor)).or_default();
                    match key.iter().position(|b| b.version == f.version) {
                        None => key.push(f),
                        Some(i) => {
                            debug_assert!(
                                false,
                                "two binaries of one key: {} and {}",
                                key[i].filename, f.filename
                            );
                            if !f.filename.contains(&format!("/{IMPORTED_DIR}/")) {
                                key[i] = f;
                            }
                        }
                    }
                }
                None => {}
            }
        }
        let mut docs = Vec::new();
        let part = |key: String, f: &MemberFileView| Doc {
            key,
            variant: PART_VARIANT.to_owned(),
            media_type: PACKAGES_MEDIA_TYPE.to_owned(),
            bytes: dcf::write(&stanza(package, f), STANZA_FIELDS).into_bytes(),
        };
        let listed = current(&sources);
        if let Some(f) = listed {
            docs.push(part(PACKAGES.to_owned(), f));
            docs.push(Doc {
                key: ppm::PPM_PACKAGES.to_owned(),
                variant: PART_VARIANT.to_owned(),
                media_type: PACKAGES_MEDIA_TYPE.to_owned(),
                bytes: dcf::write(&stanza(package, f), ppm::PPM_FIELDS).into_bytes(),
            });
        }
        for ((target, r_minor), fs) in &binaries {
            if let Some(f) = current(fs) {
                docs.push(Doc {
                    key: format!("bin/linux/{target}/{r_minor}/src/contrib/PACKAGES"),
                    variant: PART_VARIANT.to_owned(),
                    media_type: PACKAGES_MEDIA_TYPE.to_owned(),
                    bytes: dcf::write(&stanza(package, f), BINARY_STANZA_FIELDS).into_bytes(),
                });
            }
        }
        // Archive/: every source version PACKAGES does not list.
        let mut archived: Vec<&&MemberFileView> = sources
            .iter()
            .filter(|f| listed.is_none_or(|l| l.version != f.version))
            .collect();
        archived.sort_by(|a, b| compare_r_versions(&a.version, &b.version));
        let title = html_escape(&format!("{}/src/contrib/Archive/{package}/", ctx.base_path));
        let mut html = format!(
            "<!DOCTYPE html>\n<html><head><title>Index of {title}</title></head>\n<body><h1>Index of {title}</h1>\n<pre>\n"
        );
        for f in archived {
            let name = html_escape(&f.filename);
            html.push_str(&format!("<a href=\"{name}\">{name}</a>\n"));
        }
        html.push_str("</pre></body></html>\n");
        docs.push(Doc {
            key: format!("src/contrib/Archive/{package}/"),
            variant: "default".to_owned(),
            media_type: "text/html; charset=utf-8".to_owned(),
            bytes: html.into_bytes(),
        });
        Ok(docs)
    }

    /// The root documents are aggregates the host joins from the parts.
    fn render_root(&self, _ctx: &RenderCtx, _packages: &[String]) -> Result<Vec<Doc>, TypeError> {
        Ok(Vec::new())
    }

    fn package_doc_keys(&self, package: &str) -> Vec<(String, String)> {
        vec![(
            format!("src/contrib/Archive/{package}/"),
            "default".to_owned(),
        )]
    }

    /// R clients show a body as text: the code and the message, then the
    /// type's own refusal (code and message, which names the field) when
    /// there is one.
    fn shape_error(&self, e: &Error) -> ShapedError {
        let mut body = format!("{}: {}\n", e.code.as_str(), e.message);
        let detail = e.detail.as_ref();
        if let (Some(code), Some(message)) = (
            detail.and_then(|d| d["type_code"].as_str()),
            detail.and_then(|d| d["type_message"].as_str()),
        ) {
            body.push_str(&format!("{code}: {message}\n"));
        }
        ShapedError {
            content_type: "text/plain; charset=utf-8".to_owned(),
            body: body.into_bytes(),
        }
    }

    fn upstream(&self) -> Option<&dyn UpstreamCodec> {
        Some(&CranCodec)
    }

    /// Story 6.4: a built binary's name and the imported binary of the
    /// same package, version, target and R minor are one key; the host
    /// serves and lists the one that became a member first (ruling F451).
    fn alternates(&self, filename: &str) -> Vec<String> {
        let Some((dir, file)) = filename.rsplit_once('/') else {
            return Vec::new();
        };
        match dir.split('/').collect::<Vec<_>>()[..] {
            [t, r] if is_target(t) && is_r_minor(r) && file.ends_with(".tar.gz") => {
                vec![format!("{t}/{r}/{IMPORTED_DIR}/{file}")]
            }
            _ => Vec::new(),
        }
    }

    /// `Rcpp` and `rcpp` are distinct names to R, but CRAN refuses a new
    /// name that differs from an existing one only by case (review F24).
    fn case_twin_code(&self) -> Option<&str> {
        Some("cran.name_collision")
    }
}

#[cfg(test)]
mod tests;

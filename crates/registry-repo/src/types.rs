//! The `RepoType` contract (ADR-003; arch-epic E01 AD-36).
//!
//! Methods are synchronous and pure: no store, blob, clock, network or
//! principal reaches a repository type, so a render never varies by caller
//! (INV-7) and no type can run package code in the server (INV-2). E04
//! puts a Starlark type behind the same trait.

use registry_types::{Error, RegistryCode};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::Duration;

/// The first-fetch hold a repository type's proxies get when the
/// repository sets none (AD-7, ADR-001): `pypi` 12 s, every other type
/// 30 s. Types declare it through [`Manifest::default_hold`] with this.
pub fn default_hold(type_name: &str) -> Duration {
    if type_name == "pypi" {
        Duration::from_secs(12)
    } else {
        Duration::from_secs(30)
    }
}

/// Orders two version strings: dot-, dash- and plus-separated parts,
/// numeric parts by value, others by text, a numeric part above a textual
/// one (`1.10 > 1.9`, `1.0 > 1.0rc1` is not attempted). Types with real
/// version rules override [`UpstreamCodec::version_order`].
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let parts = |v: &str| -> Vec<String> {
        v.split(['.', '-', '+'])
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let (pa, pb) = (parts(a), parts(b));
    for i in 0..pa.len().max(pb.len()) {
        let (x, y) = (pa.get(i), pb.get(i));
        let o = match (x, y) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (Some(x), Some(y)) => match (x.parse::<u64>(), y.parse::<u64>()) {
                (Ok(n), Ok(m)) => n.cmp(&m),
                (Ok(_), Err(_)) => Ordering::Greater,
                (Err(_), Ok(_)) => Ordering::Less,
                (Err(_), Err(_)) => x.cmp(y),
            },
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    a.cmp(b)
}

/// One file of an upstream package document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamEntry {
    pub version: String,
    pub filename: String,
    /// As the document gives it: absolute, or relative to the document.
    pub url: String,
    /// Lowercase hex sha256, when the upstream announces one.
    pub sha256: Option<String>,
}

/// How a type reads its ecosystem's upstream metadata (arch-epic E01
/// `UpstreamCodec`; a native-only hook pending E04, OQ-24). Pure: the host
/// does the HTTP.
pub trait UpstreamCodec: Send + Sync {
    /// The URL of one package's document under the upstream `base`.
    fn package_url(&self, base: &str, package: &str) -> String;
    fn parse_package(&self, package: &str, body: &[u8]) -> Result<Vec<UpstreamEntry>, TypeError>;
    /// The URL listing the upstream's most popular packages, if it has one.
    fn top_url(&self, base: &str, n: u32) -> Option<String>;
    fn parse_top(&self, body: &[u8]) -> Result<Vec<String>, TypeError>;
    /// Version order, oldest first.
    fn version_order(&self, a: &str, b: &str) -> std::cmp::Ordering {
        compare_versions(a, b)
    }
}

/// What a type declares about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub name: String,
    /// Host API version (ADR-003): 1.
    pub api: u32,
    /// Media types of its artifacts; the first is the default.
    pub media_types: Vec<String>,
    /// First-fetch hold of its proxies (PyPI 12 s, others 30 s).
    pub default_hold: Duration,
    /// purl type of its packages.
    pub purl_type: String,
}

/// HTTP methods a route can take.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    Get,
    Put,
    Post,
}

/// What a matched route serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteKind {
    /// A pre-rendered index document; `key` is the doc key template, its
    /// `{param}`s filled from the path.
    IndexDoc { key: String },
    /// A file of the repository, by `{package}/{version}/{filename}`.
    Blob,
    /// An upload of a file, by `{package}/{version}/{filename}`.
    Upload,
    /// A type-specific JSON endpoint.
    JsonApi { name: String },
}

/// One route, relative to `/{org}/{repo}/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub method: Method,
    /// Segments separated by `/`; `{name}` captures one segment. A trailing
    /// `/` is significant.
    pub pattern: String,
    pub kind: RouteKind,
}

/// A route that matched a request path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matched {
    pub kind: RouteKind,
    pub params: BTreeMap<String, String>,
}

impl Matched {
    pub fn param(&self, name: &str) -> &str {
        self.params.get(name).map_or("", String::as_str)
    }

    /// The doc key of an index route, its template filled.
    pub fn doc_key(&self) -> Option<String> {
        match &self.kind {
            RouteKind::IndexDoc { key } => Some(fill(key, &self.params)),
            _ => None,
        }
    }
}

fn fill(template: &str, params: &BTreeMap<String, String>) -> String {
    let mut out = template.to_owned();
    for (k, v) in params {
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}

/// Matches `path` (relative, no leading `/`) against `routes`. Returns the
/// match, or `Err(true)` when a route has the path but not the method.
pub fn match_route(routes: &[Route], method: Method, path: &str) -> Result<Matched, bool> {
    let mut path_matched = false;
    for r in routes {
        let Some(params) = match_pattern(&r.pattern, path) else {
            continue;
        };
        if r.method != method {
            path_matched = true;
            continue;
        }
        return Ok(Matched {
            kind: r.kind.clone(),
            params,
        });
    }
    Err(path_matched)
}

fn match_pattern(pattern: &str, path: &str) -> Option<BTreeMap<String, String>> {
    let p: Vec<&str> = pattern.split('/').collect();
    let s: Vec<&str> = path.split('/').collect();
    if p.len() != s.len() {
        return None;
    }
    let mut params = BTreeMap::new();
    for (pp, ss) in p.iter().zip(&s) {
        if let Some(name) = pp.strip_prefix('{').and_then(|n| n.strip_suffix('}')) {
            if ss.is_empty() || *ss == "." || *ss == ".." {
                return None;
            }
            params.insert(name.to_owned(), (*ss).to_owned());
        } else if pp != ss {
            return None;
        }
    }
    Some(params)
}

/// What the upload route says about the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadInput {
    pub package: String,
    pub version: String,
    pub filename: String,
    pub size: u64,
}

/// Host-provided read access to an archive's bytes.
pub trait ArchiveReader {
    fn bytes(&self) -> &[u8];
}

/// An archive in memory.
pub struct BytesArchive<'a>(pub &'a [u8]);

impl ArchiveReader for BytesArchive<'_> {
    fn bytes(&self) -> &[u8] {
        self.0
    }
}

/// An upload the type accepted.
#[derive(Clone, Debug, PartialEq)]
pub struct ValidatedArtifact {
    pub package: String,
    pub version: String,
    pub filename: String,
    pub media_type: String,
    pub purl: String,
}

/// A type's refusal: its own code and message, carried in
/// `artifact.invalid` (`detail.type_code`, `detail.type_message`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeError {
    pub code: String,
    pub message: String,
}

impl TypeError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
        }
    }

    pub fn into_error(self) -> Error {
        Error::new(
            RegistryCode::ArtifactInvalid,
            "the repository type refused the upload",
        )
        .with_detail(serde_json::json!({
            "type_code": self.code,
            "type_message": self.message,
        }))
    }
}

/// Where docs are rendered for: the base path embeds the view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderCtx {
    /// `/{org}/{repo}` (or `…@date` in story 1.3).
    pub base_path: String,
    pub public_url: String,
}

/// A file as a render sees it.
#[derive(Clone, Debug, PartialEq)]
pub struct MemberFileView {
    pub version: String,
    pub filename: String,
    pub digest: registry_types::Digest,
    pub size: i64,
    pub yanked: bool,
    pub facts: Value,
}

/// A rendered document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Doc {
    pub key: String,
    pub variant: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

/// An error in the ecosystem's native shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShapedError {
    pub content_type: String,
    pub body: Vec<u8>,
}

/// A repository type.
pub trait RepoType: Send + Sync + 'static {
    fn manifest(&self) -> &Manifest;
    fn routes(&self) -> &[Route];
    fn normalise_name(&self, raw: &str) -> Result<String, TypeError>;
    fn validate(
        &self,
        up: &UploadInput,
        archive: &dyn ArchiveReader,
    ) -> Result<ValidatedArtifact, TypeError>;
    /// ADR-003 facts of a validated artifact (fixed schema plus `extra`).
    fn facts(&self, a: &ValidatedArtifact, archive: &dyn ArchiveReader) -> Value;
    fn render_package(
        &self,
        ctx: &RenderCtx,
        package: &str,
        files: &[MemberFileView],
    ) -> Result<Vec<Doc>, TypeError>;
    fn render_root(&self, ctx: &RenderCtx, packages: &[String]) -> Result<Vec<Doc>, TypeError>;
    /// The doc key of a package's docs (to delete them when it empties).
    fn package_doc_keys(&self, package: &str) -> Vec<(String, String)>;
    fn shape_error(&self, e: &Error) -> ShapedError;
    /// Proxy metadata; `None` for a type that cannot be proxied.
    fn upstream(&self) -> Option<&dyn UpstreamCodec> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn routes() -> Vec<Route> {
        vec![
            Route {
                method: Method::Get,
                pattern: "simple/".into(),
                kind: RouteKind::IndexDoc {
                    key: "simple/".into(),
                },
            },
            Route {
                method: Method::Get,
                pattern: "simple/{package}/".into(),
                kind: RouteKind::IndexDoc {
                    key: "simple/{package}/".into(),
                },
            },
            Route {
                method: Method::Get,
                pattern: "files/{package}/{version}/{filename}".into(),
                kind: RouteKind::Blob,
            },
        ]
    }

    #[test]
    fn hold_defaults_and_version_order() {
        assert_eq!(default_hold("pypi"), Duration::from_secs(12));
        assert_eq!(default_hold("stub"), Duration::from_secs(30));
        assert_eq!(default_hold("cran"), Duration::from_secs(30));
        use std::cmp::Ordering::*;
        assert_eq!(compare_versions("1.10", "1.9"), Greater);
        assert_eq!(compare_versions("1.0", "1.0.1"), Less);
        assert_eq!(compare_versions("2.0", "2.0"), Equal);
        assert_eq!(compare_versions("1.0", "1.a"), Greater);
        let mut v = vec!["1.10", "1.2", "0.9", "1.9"];
        v.sort_by(|a, b| compare_versions(a, b));
        assert_eq!(v, ["0.9", "1.2", "1.9", "1.10"]);
    }

    #[test]
    fn routes_match_segments_and_fill_doc_keys() {
        let m = match_route(&routes(), Method::Get, "simple/pkg/").unwrap();
        assert_eq!(m.doc_key().as_deref(), Some("simple/pkg/"));
        let m = match_route(&routes(), Method::Get, "files/p/1.0/p-1.0.tar.gz").unwrap();
        assert_eq!(m.param("filename"), "p-1.0.tar.gz");
        assert_eq!(
            match_route(&routes(), Method::Get, "simple/pkg"),
            Err(false)
        );
        assert_eq!(
            match_route(&routes(), Method::Get, "files/p/../x"),
            Err(false)
        );
        assert_eq!(match_route(&routes(), Method::Put, "simple/"), Err(true));
        assert_eq!(
            match_route(&routes(), Method::Get, "sha256/abc"),
            Err(false)
        );
    }
}

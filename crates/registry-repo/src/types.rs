//! The `RepoType` contract (ADR-003; arch-epic E01 AD-36).
//!
//! Methods are synchronous and pure: no store, blob, clock, network or
//! principal reaches a repository type, so a render never varies by caller
//! (INV-7) and no type can run package code in the server (INV-2). E04
//! puts a Starlark type behind the same trait.

pub use crate::texts::PartTexts;
pub use registry_store::{FileLink, FileLinks, GapKind, LinkGap};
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpstreamEntry {
    pub version: String,
    pub filename: String,
    /// As the document gives it: absolute, or relative to the document.
    pub url: String,
    /// Lowercase hex sha256, when the upstream announces one.
    pub sha256: Option<String>,
    /// What the upstream says about the file beyond its location (an
    /// index stanza's fields), recorded with the observation and handed
    /// to renders as the file's facts until the file is fetched; `Null`
    /// when the type keeps nothing (story 5.1).
    pub meta: Value,
    /// Its size in bytes, when announced.
    pub size: Option<u64>,
    /// Yanked upstream: `Some` with the reason, empty when none is given.
    /// A proxy lists the file yanked too, and pre-scan skips it.
    pub yanked: Option<String>,
    /// When it was uploaded upstream, ms since the epoch.
    pub upload_time: Option<registry_types::Millis>,
    /// Its version is a pre-release by the ecosystem's rules: pre-scan,
    /// which warms what installers pick by default, skips it unless the
    /// package has nothing else.
    pub prerelease: bool,
    /// Facts the type reads before the file is fetched, listed as the
    /// file's `facts.extra` until it is (pypi: `requires_python`).
    pub facts_extra: std::collections::BTreeMap<String, String>,
}

/// A check of a fetched file's bytes against what the upstream's index
/// said about them (story 5.1 review F10: CRAN `MD5sum`). An integrity
/// check (a mirror serving bytes its own index does not describe), not a
/// security pin: the same upstream writes both.
pub trait FetchCheck: Send {
    fn update(&mut self, chunk: &[u8]);
    /// `Err` says why the bytes are refused, and of which kind.
    fn finish(self: Box<Self>) -> Result<(), FetchRefusal>;
}

/// Why a [`FetchCheck`] refused a fetched file's bytes (code review 9.2
/// F348). The fetch job treats the two kinds apart: bytes that differ from
/// the index are fetched again, and bytes the type does not take are
/// recorded as the type's refusal, never fetched again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchRefusal {
    /// The bytes differ from what the upstream's index says of them (a
    /// digest, a tree hash): named, as `proxy.upstream_digest_mismatch`.
    Mismatch(String),
    /// The bytes could not be checked because the type does not take what
    /// they hold (Julia: a tree its walker refuses). The type's
    /// `validate` refuses the same bytes under its own code.
    Unaccepted(String),
}

impl FetchRefusal {
    /// What is wrong, in words.
    pub fn message(&self) -> &str {
        match self {
            FetchRefusal::Mismatch(m) | FetchRefusal::Unaccepted(m) => m,
        }
    }
}

impl std::fmt::Display for FetchRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

/// What an index document that names the indexes to read says
/// ([`UpstreamCodec::index_redirects`]; story 9.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexRedirects {
    /// The indexes to read, each resolved against the document's URL.
    pub hrefs: Vec<String>,
    /// How many indexes the document names, the ones not read included (a
    /// Pkg server listing several registries, of which a proxy mirrors the
    /// first; code review 9.2 F364).
    pub listed: usize,
}

/// One package's entries in an upstream's whole index.
pub type UpstreamIndex = BTreeMap<String, Vec<UpstreamEntry>>;

/// One package of an index as a sync holds it. A type whose index writes
/// much in little (a Julia registry names a dependency once for a range of
/// versions) makes the entries when the package's turn comes.
pub trait IndexPackage: Send + Sync + std::fmt::Debug {
    fn entries(&self) -> Vec<UpstreamEntry>;
    /// About what they take, in bytes: a sync has the entries of several
    /// packages at once, and makes the groups by this.
    fn weight(&self) -> u64;
}

impl IndexPackage for Vec<UpstreamEntry> {
    fn entries(&self) -> Vec<UpstreamEntry> {
        self.clone()
    }

    fn weight(&self) -> u64 {
        self.len() as u64 * 2048
    }
}

/// An [`UpstreamIndex`] as a sync holds it.
pub type HeldIndex = BTreeMap<String, Box<dyn IndexPackage>>;

/// How a type reads its ecosystem's upstream metadata (arch-epic E01
/// `UpstreamCodec`; a native-only hook pending E04, OQ-24). Pure: the host
/// does the HTTP.
pub trait UpstreamCodec: Send + Sync {
    /// The URL of one package's document under the upstream `base`.
    fn package_url(&self, base: &str, package: &str) -> String;
    fn parse_package(&self, package: &str, body: &[u8]) -> Result<Vec<UpstreamEntry>, TypeError>;
    /// How many files [`Self::parse_package`]'s document lists, about, by
    /// a look at its text: one of too many (`[limits] max_upstream_files`)
    /// is refused before it is parsed. The default does not look; the files
    /// are counted once parsed.
    fn count_files(&self, _body: &[u8]) -> usize {
        0
    }
    /// The URL listing the upstream's most popular packages, if it has one.
    fn top_url(&self, base: &str, n: u32) -> Option<String>;
    fn parse_top(&self, body: &[u8]) -> Result<Vec<String>, TypeError>;
    /// The `Accept` header sent with upstream metadata reads, if any.
    fn accept(&self) -> Option<&str> {
        None
    }
    /// Version order, oldest first.
    fn version_order(&self, a: &str, b: &str) -> std::cmp::Ordering {
        compare_versions(a, b)
    }
    /// Every document that lists one package's files, read in order and
    /// merged (a CRAN package: the current index, then its `Archive/`
    /// listing). A document the upstream does not have adds nothing.
    fn package_urls(&self, base: &str, package: &str) -> Vec<String> {
        vec![self.package_url(base, package)]
    }
    /// The document listing every package at once, for an upstream whose
    /// clients read one index (CRAN `PACKAGES`): the proxy observes it on
    /// its root reads and its sync cadence (story 5.1). `None`: packages
    /// are observed one at a time only.
    fn index_url(&self, _base: &str) -> Option<String> {
        None
    }
    /// Parses [`Self::index_url`]'s document.
    fn parse_index(&self, _body: &[u8]) -> Result<UpstreamIndex, TypeError> {
        Ok(UpstreamIndex::new())
    }
    /// Every whole index of the upstream, read in order and merged (story
    /// 5.2: a Bioconductor release has one `PACKAGES` per tree). The
    /// default is [`Self::index_url`] alone.
    fn index_urls(&self, base: &str) -> Vec<String> {
        self.index_url(base).into_iter().collect()
    }
    /// Parses one of [`Self::index_urls`]' documents, read from `url`
    /// (the type may name its files after the index that lists them).
    fn parse_index_at(&self, _url: &str, body: &[u8]) -> Result<UpstreamIndex, TypeError> {
        self.parse_index(body)
    }
    /// Whether `base` (the proxy's upstream URL, without a trailing `/`)
    /// suits a repository with parameters `params`, checked when the
    /// repository is saved (story 5.2 review F1: a release repository's
    /// upstream is that release's). `Err` names the problem.
    fn check_base(&self, _base: &str, _params: &BTreeMap<String, String>) -> Result<(), String> {
        Ok(())
    }
    /// The largest metadata document read from this type's upstreams,
    /// when it needs more than the host's default (`[proxy]` 16 MiB): an
    /// npm packument of a busy package is tens of MiB (story 8.1).
    fn max_doc(&self) -> Option<u64> {
        None
    }
    /// The check a fetch of a file observed with `meta` runs over its
    /// bytes before they are kept; `None`: none.
    fn fetch_check(&self, _meta: &Value) -> Option<Box<dyn FetchCheck>> {
        None
    }
    /// Native only (story 9.2): an index document that only names the
    /// indexes to read (a Pkg server's `registries`: one registry tarball
    /// path per line). `Some`: its hrefs, each resolved against `url` and
    /// read in its place on the upstream's origin, and how many indexes it
    /// names; `None`: `body` is the index.
    fn index_redirects(&self, _url: &str, _body: &[u8]) -> Option<IndexRedirects> {
        None
    }
    /// Native only (code review 9.2 F370): [`Self::parse_index_at`], and
    /// what the index says of itself, which the host keeps with the
    /// proxy's sync record and hands its renders
    /// ([`RenderCtx::upstream_index`]; Julia: the registry's UUID and
    /// name). `pinned` is what the proxy's sync record keeps already: a
    /// type refuses an index that is another's (Julia: a registry of
    /// another UUID, `julia.bad_registry`), and one that is larger than
    /// `most` allows (`[proxy] max_index`). The default reports nothing
    /// and bounds nothing.
    fn parse_index_meta(
        &self,
        url: &str,
        body: &[u8],
        _pinned: Option<&Value>,
        _most: u64,
    ) -> Result<(HeldIndex, Option<Value>), TypeError> {
        let index = self.parse_index_at(url, body)?;
        let held = index
            .into_iter()
            .map(|(name, e)| (name, Box::new(e) as Box<dyn IndexPackage>));
        Ok((held.collect(), None))
    }
    /// Whether a process holds one index of this type at a time, from its
    /// parse until its sync ends: one can take twice the memory
    /// of what the operator lets it say (`[proxy] max_index`; Julia).
    fn one_index_at_a_time(&self) -> bool {
        false
    }
    /// Native only (story 9.2): the files of `package` named by the name
    /// alone, without reading an upstream document (a Julia artifact,
    /// `artifact-<tree hash>`, is `{base}/artifact/<tree hash>`). `Some`:
    /// observed as listed, with no upstream read, and left alone by index
    /// syncs; `None`: an ordinary package.
    fn synthesize(&self, _base: &str, _package: &str) -> Option<Vec<UpstreamEntry>> {
        None
    }
    /// The upstream URL of the file an alias path names (E09 story 3; a
    /// type whose renders return [`ALIAS_VARIANT`] documents), relative to
    /// its index: a proxy then has alias documents only for files it
    /// fetched, and finds the others by it. `None`: no such path, or a type
    /// without them.
    fn alias_url(&self, _key: &str) -> Option<String> {
        None
    }
    /// What one package's observations become after an index sync:
    /// `current` from the index, `known` as recorded before. The default
    /// keeps what the index lists; a type whose index omits older files
    /// that stay downloadable (CRAN's `Archive/`) carries them over.
    fn sync_merge(
        &self,
        _base: &str,
        _package: &str,
        current: Vec<UpstreamEntry>,
        _known: Vec<UpstreamEntry>,
    ) -> Vec<UpstreamEntry> {
        current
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
    /// Content-negotiation variants of its index documents (AD-13), in the
    /// type's order of preference. Empty: one variant, `default`, served
    /// whatever the request accepts. Data the host negotiates over (Host
    /// API 1): no type runs code to pick a variant.
    pub variants: Vec<Variant>,
    /// An index request naming a package otherwise than normalised is
    /// redirected to the normalised path (PEP 503), not served the same
    /// document.
    pub redirect_unnormalised: bool,
    /// The extra files the type may store with an artifact, served at the
    /// file's URL plus the suffix (PEP 658 `.metadata`).
    pub sidecars: Vec<SidecarDecl>,
    /// Root documents the host assembles from per-package parts (story
    /// 5.1): an index that lists every package with its fields in one
    /// file, which `render_root` (names only) cannot write.
    pub aggregates: Vec<Aggregate>,
    /// The repository parameters of the type (story 5.2; host-api-v1
    /// `params`): values every repository of the type sets in
    /// `config.params`, fixed at creation, handed to renders in
    /// [`RenderCtx::params`], equal across a virtual and its members. A
    /// route placeholder with a parameter's name matches only the
    /// repository's own value.
    pub params: Vec<ParamDecl>,
}

/// A repository parameter a type declares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamDecl {
    pub name: String,
    pub form: ParamForm,
}

/// The values a repository parameter takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamForm {
    /// Two non-negative integers joined by `.` (`3.22`, `4.5`), each at
    /// most four digits, written without leading zeros (review F6: the
    /// value is matched against paths as text).
    MinorVersion,
}

impl ParamForm {
    /// The form's name in a Starlark manifest and in refusals.
    pub fn as_str(self) -> &'static str {
        match self {
            ParamForm::MinorVersion => "minor_version",
        }
    }

    /// The form named `name`.
    pub fn parse(name: &str) -> Option<Self> {
        (name == "minor_version").then_some(ParamForm::MinorVersion)
    }

    /// Whether `value` has this form.
    pub fn accepts(self, value: &str) -> bool {
        match self {
            ParamForm::MinorVersion => value.split_once('.').is_some_and(|(a, b)| {
                [a, b].iter().all(|p| {
                    !p.is_empty()
                        && p.len() <= 4
                        && p.bytes().all(|c| c.is_ascii_digit())
                        && (p.len() == 1 || !p.starts_with('0'))
                })
            }),
        }
    }
}

/// Whether every route placeholder `matched` holds that names one of
/// `decls` equals the repository's value in `values` (story 5.2): a path
/// naming another release is no route of this repository.
pub fn params_bound(
    decls: &[ParamDecl],
    values: &BTreeMap<String, String>,
    matched: &BTreeMap<String, String>,
) -> bool {
    decls.iter().all(|d| {
        matched
            .get(&d.name)
            .is_none_or(|v| values.get(&d.name) == Some(v))
    })
}

/// A variant of every index document of a type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Variant {
    /// The doc variant name its renders write (`json`, `html`).
    pub name: String,
    /// The media types that name it in an `Accept` header; the first is
    /// the one listed in a `406`.
    pub media_types: Vec<String>,
    /// Served to a request without `Accept`, or one that only a `*/*`
    /// range matches. Exactly one variant is the default.
    pub default: bool,
}

/// A sidecar a type declares: its suffix (`.metadata`) and media type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidecarDecl {
    pub suffix: String,
    pub media_type: String,
}

impl Manifest {
    /// The variant served without negotiation.
    pub fn default_variant(&self) -> String {
        self.variants
            .iter()
            .find(|v| v.default)
            .map_or_else(|| crate::DEFAULT_VARIANT.to_owned(), |v| v.name.clone())
    }

    /// The variant a request's `Accept` header (its text; `None` without
    /// one) selects among [`Manifest::variants`] (RFC 9110 §12.5.1). The
    /// most specific range matching a variant gives its quality, the
    /// highest among equally specific ones; the highest quality wins. On a
    /// tie the first variant, in the type's order, that a range other than
    /// `*/*` named wins, else the default. Invalid qualities read as 0.
    pub fn negotiate(&self, accept: Option<&str>) -> Result<String, NotAcceptable> {
        let Some(accept) = accept.map(str::trim).filter(|a| !a.is_empty()) else {
            return Ok(self.default_variant());
        };
        if self.variants.is_empty() {
            return Ok(crate::DEFAULT_VARIANT.to_owned());
        }
        // (specificity, quality) per variant; specificity 2 exact, 1
        // `type/*`, 0 `*/*`.
        let mut best: Vec<Option<(u8, f32)>> = vec![None; self.variants.len()];
        for range in accept.split(',') {
            let mut parts = range.split(';');
            let mt = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let mut q = 1.0f32;
            for p in parts {
                if let Some((k, v)) = p.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                {
                    q = v
                        .trim()
                        .parse::<f32>()
                        .ok()
                        .filter(|q| (0.0..=1.0).contains(q))
                        .unwrap_or(0.0);
                }
            }
            for (slot, v) in best.iter_mut().zip(&self.variants) {
                let spec = if mt == "*/*" {
                    Some(0)
                } else if let Some(ty) = mt.strip_suffix("/*") {
                    v.media_types
                        .iter()
                        .any(|m| m.split('/').next() == Some(ty))
                        .then_some(1)
                } else {
                    v.media_types
                        .iter()
                        .any(|m| m.eq_ignore_ascii_case(&mt))
                        .then_some(2)
                };
                if let Some(spec) = spec
                    && slot.is_none_or(|(s, sq)| spec > s || (spec == s && q > sq))
                {
                    *slot = Some((spec, q));
                }
            }
        }
        let top = best
            .iter()
            .map(|b| b.map_or(0.0, |(_, q)| q))
            .fold(0.0f32, f32::max);
        if top <= 0.0 {
            return Err(NotAcceptable {
                available: self
                    .variants
                    .iter()
                    .filter_map(|v| v.media_types.first().cloned())
                    .collect(),
            });
        }
        let tied: Vec<usize> = (0..best.len())
            .filter(|&i| best[i].is_some_and(|(_, q)| q == top))
            .collect();
        if let Some(&i) = tied.iter().find(|&&i| best[i].is_some_and(|(s, _)| s > 0)) {
            return Ok(self.variants[i].name.clone());
        }
        let default = self.default_variant();
        if tied.iter().any(|&i| self.variants[i].name == default) {
            return Ok(default);
        }
        Ok(self.variants[tied[0]].name.clone())
    }

    /// For a filename that names a declared sidecar (`x.whl.metadata`):
    /// the file it belongs to and the sidecar's suffix.
    pub fn sidecar_of(&self, filename: &str) -> Option<(String, String)> {
        self.sidecars.iter().find_map(|s| {
            filename
                .strip_suffix(s.suffix.as_str())
                .filter(|base| !base.is_empty())
                .map(|base| (base.to_owned(), s.suffix.clone()))
        })
    }
}

/// A root document assembled by the host (story 5.1; host-api-v1
/// `aggregates`). `render_package` returns a package's part of it as a
/// doc whose `key` is the aggregate's key, its placeholders filled, and
/// whose variant is [`PART_VARIANT`]. On a root render the host joins the
/// parts of the listed packages in name order, `separator` between them,
/// and stores the result under `key` (and, gzipped with no timestamp,
/// under `gzip_key`). A key without placeholders is always rendered, if
/// empty; a key with them is rendered for each value some part names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Aggregate {
    /// The document's key; `{name}` placeholders other than `{package}`.
    pub key: String,
    /// The key of its gzip, the same placeholders.
    pub gzip_key: Option<String>,
    pub media_type: String,
    pub separator: String,
    /// Text written before the first part (story 10.1: a JSON catalog
    /// such as Claude Code's `marketplace.json`), with `{org}` and
    /// `{repo}` replaced ([`Aggregate::framed`]); empty for none.
    pub prefix: String,
    /// Text written after the last part, as `prefix`.
    pub suffix: String,
    /// Story 10.3 (code review 10.1 F283): the largest the assembled
    /// document may be, a client's limit (Claude Code's 5 MiB catalog).
    /// An upload adding a package is refused while the live document plus
    /// [`AGGREGATE_RESERVE`] would pass it; a live assembly past it lists
    /// only the current parts that fit (code review 10.3 F1, see
    /// `within_bound`), and a dated one is not written. `None`: unbounded.
    pub max_bytes: Option<u64>,
}

/// What an upload adding a package reserves in a bounded aggregate
/// (story 10.3): the most one entry of the bundled types takes.
pub const AGGREGATE_RESERVE: u64 = 4096;

/// The variant a package's part of an [`Aggregate`] is returned under.
pub const PART_VARIANT: &str = "part";

/// Whether a stored document's variant is a package's part.
pub(crate) fn is_part(variant: &str) -> bool {
    variant.starts_with("part:")
}

impl Aggregate {
    /// The placeholders of a concrete aggregate key, when it is one of
    /// this aggregate's.
    pub fn matches(&self, key: &str) -> Option<BTreeMap<String, String>> {
        match_pattern(&self.key, key)
    }

    /// Whether `key` (a doc key template, its own placeholders written as
    /// text) is this aggregate's key or its gzip's, some of its
    /// placeholders filled in (story 5.3: PPM's binary repositories read
    /// `bin/linux/ubuntu-24.04-x86_64/{rminor}/src/contrib/PACKAGES`).
    pub fn covers(&self, key: &str) -> bool {
        self.matches(key).is_some()
            || self
                .gzip_key
                .as_deref()
                .is_some_and(|g| match_pattern(g, key).is_some())
    }

    /// Its gzip's key for the concrete `key`.
    pub fn gzip_for(&self, key: &str) -> Option<String> {
        let params = self.matches(key)?;
        self.gzip_key.as_ref().map(|g| fill(g, &params))
    }

    /// This aggregate with `{org}`, `{repo}` and `{repo_id}` replaced in
    /// its prefix and suffix (story 10.1), for the view whose render
    /// context has `base_path` (`/<org>/<repo>`, or `/<org>/<repo>@<date>`
    /// for a dated view, whose `{repo}` is `<repo>-<date>`) of the
    /// repository `repo_id` (its last 8 hex digits: random in a v7 UUID,
    /// so a name built from all three is unique per repository even where
    /// `-` joins names that hold `-`; code review 10.1 F262). Nothing else
    /// in the text is a placeholder. Organisation and repository names are
    /// `[a-z0-9._-]`, so the text needs no escaping.
    pub fn framed(&self, base_path: &str, repo_id: &str) -> Aggregate {
        let mut parts = base_path.trim_start_matches('/').splitn(2, '/');
        let org = parts.next().unwrap_or_default();
        let repo = parts.next().unwrap_or_default().replace('@', "-");
        let id = &repo_id[repo_id.len().saturating_sub(8)..];
        let fill = |t: &str| {
            t.replace("{org}", org)
                .replace("{repo_id}", id)
                .replace("{repo}", &repo)
        };
        Aggregate {
            prefix: fill(&self.prefix),
            suffix: fill(&self.suffix),
            ..self.clone()
        }
    }
}

/// HTTP methods a route can take.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    Get,
    Put,
    Post,
    /// Native types only (E08 story 8.2: `npm dist-tag rm`, and the
    /// unpublish requests a type refuses).
    Delete,
}

/// What a matched route serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteKind {
    /// A pre-rendered index document; `key` is the doc key template, its
    /// `{param}`s filled from the path.
    IndexDoc { key: String },
    /// A file of the repository, by `{package}/{version}/{filename}`.
    Blob,
    /// A file of the repository, by `{package}` and `{version}`, its
    /// stored file name the template `filename` filled from the path
    /// (story 5.1: `src/contrib/{package}_{version}.tar.gz`).
    BlobAt { filename: String },
    /// An upload of a file, by `{package}/{version}/{filename}`.
    Upload,
    /// An upload by `{package}` and `{version}`, its file name the
    /// template `filename` filled from the path.
    UploadAt { filename: String },
    /// A type-specific JSON endpoint.
    JsonApi { name: String },
    /// A multipart form upload whose fields name the package, version and
    /// file (PyPI's legacy upload API, used by twine and uv). The host
    /// parses the form by the field names the route declares (Host API 1
    /// `form_upload`).
    FormUpload(FormFields),
    /// A file of the repository chosen by the request's `User-Agent`
    /// (story 5.3: a binary on PPM-compatible paths, else the source),
    /// declared as data the host evaluates (Host API 1 `prefer`).
    BlobChoice(Box<BlobChoice>),
    /// The PEP 740 provenance object of a file, by
    /// `{package}/{version}/{filename}` (story 7.2: the Integrity API),
    /// rendered by the host from the attestations stored for the file's
    /// digest, served through the file's own live gate.
    Provenance,
    /// A file named by an alias the type rendered (story 9.1: Julia's
    /// `package/{uuid}/{tree-hash}`): the package that stored an
    /// [`ALIAS_VARIANT`] document under `key`, its placeholders filled
    /// from the path, names the version and file, served through
    /// membership and the live gate as `Blob` is (AD-5: an alias, never a
    /// key). No such document, or more than one package's, answers as an
    /// unknown path. Native types only (not in a Starlark manifest).
    Alias { key: String },
    /// Native only (E08 story 8.2): the Sigstore bundles stored for a
    /// file, by `{package}` and `{version}`, its file name the template
    /// `filename` filled from the path; served as
    /// `{"attestations": [{"predicateType", "bundle"}]}` (npm's
    /// `/-/npm/v1/attestations/{name}@{version}`) through the file's gate.
    Attestations { filename: String },
    /// Native only (E08 story 8.2): a client's package document (`PUT
    /// {package}`, as `npm publish` and `npm deprecate` send it), read by
    /// [`RepoType::package_write`]: a new version with its file, tags and
    /// attestations; deprecation messages; or a refused removal.
    PackageDoc,
    /// Native only (E08 story 8.2): one tag of a package, `{tag}`; `PUT`
    /// names the version (a JSON string) under the `dist_tag` grant,
    /// `DELETE` removes it. Its listing is an index doc of the package.
    DistTag,
    /// Native only (E08 story 8.2): a request to remove a published
    /// version or package; refused `artifact.unpublish_unsupported`
    /// (INV-3).
    Unpublish,
    /// Story 10.3 (Host API 1 `git`): one endpoint of a read-only git
    /// repository the host generates over git's smart HTTP protocol,
    /// holding the root document `key` at its own path in one commit
    /// (`info/refs`, `git-upload-pack`; `git-receive-pack` is refused).
    /// Served only while the repository's `config.git_marketplace` is on.
    Git { key: String },
}

/// The path placeholder that selects a view (story 5.3; Host API 1):
/// `latest` is the live view, a `YYYY-MM-DD` the dated one, as
/// `/{org}/{repo}@{date}/…` is. A route holding it is not matched on a
/// dated `@` path.
pub const SNAPSHOT_PLACEHOLDER: &str = "snapshot";

/// A `User-Agent` rule: a regular expression whose named captures fill a
/// preference's templates (story 5.3).
#[derive(Clone, Debug)]
pub struct UaRule(regex::Regex);

impl UaRule {
    /// The rule `source`, compiled with a size bound; `Err` says why not.
    pub fn new(source: &str) -> Result<Self, String> {
        if source.len() > 1024 {
            return Err("a user_agent rule is longer than 1024 bytes".to_owned());
        }
        regex::RegexBuilder::new(source)
            .size_limit(1 << 20)
            .build()
            .map(Self)
            .map_err(|e| format!("user_agent `{source}`: {e}"))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The names of its captures.
    pub fn names(&self) -> Vec<String> {
        self.0
            .capture_names()
            .flatten()
            .map(str::to_owned)
            .collect()
    }

    /// Its captures in `ua`, when it matches.
    pub fn captures(&self, ua: &str) -> Option<BTreeMap<String, String>> {
        let c = self.0.captures(ua)?;
        Some(
            self.0
                .capture_names()
                .flatten()
                .filter_map(|n| c.name(n).map(|m| (n.to_owned(), m.as_str().to_owned())))
                .collect(),
        )
    }
}

impl PartialEq for UaRule {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for UaRule {}

/// A file a [`BlobChoice`] prefers when the `User-Agent` matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preference {
    pub user_agent: UaRule,
    /// The stored file name: a template over the route's placeholders and
    /// the rule's captures.
    pub filename: String,
    /// Response headers when this file is served (templates).
    pub headers: Vec<(String, String)>,
    /// When the file is missing and the route's own file is served
    /// instead, the host records this as demand (`binary.requested`),
    /// once per key a UTC day; empty: no record (templates).
    pub demand: Vec<(String, String)>,
}

/// A blob route whose file depends on the `User-Agent` (story 5.3): the
/// first preference whose rule matches names the file tried first; when
/// the repository has no such file (`artifact.not_found`), `filename` is
/// served. Any other answer (a quarantine) is final.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobChoice {
    /// The file served when no preference applies or its file is missing.
    pub filename: String,
    /// Response headers with that file (templates).
    pub headers: Vec<(String, String)>,
    pub prefer: Vec<Preference>,
}

/// One file a [`BlobChoice`] may serve, its templates filled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub filename: String,
    pub headers: Vec<(String, String)>,
    pub demand: BTreeMap<String, String>,
}

/// The longest capture value a preference takes (review F1).
pub const MAX_CAPTURE: usize = 64;

/// Whether a `User-Agent` capture may fill a template: 1 to
/// [`MAX_CAPTURE`] bytes of ASCII letters, digits, `.`, `_`, `+` and `-`,
/// and not `.` or `..` (review F1: never a path separator, a control or
/// a header-breaking byte).
pub fn capture_is_plain(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_CAPTURE
        && v != "."
        && v != ".."
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

/// Response headers a preference may not set: the host's own.
const HOST_HEADERS: &[&str] = &[
    "x-openseat-error",
    "x-content-type-options",
    "x-frame-options",
    "x-forwarded-for",
];

/// The placeholders a template names, in order.
pub fn placeholders(template: &str) -> Vec<String> {
    let mut out = Vec::new();
    for seg in template.split('/') {
        for p in pieces(seg).unwrap_or_default() {
            if let Piece::Hole(h) = p {
                out.push(h.to_owned());
            }
        }
    }
    out
}

impl BlobChoice {
    /// What the request may get: the preferred file of the first matching
    /// rule (if any) and the route's own file.
    pub fn candidates(
        &self,
        params: &BTreeMap<String, String>,
        user_agent: Option<&str>,
    ) -> (Option<Candidate>, Candidate) {
        let fill_all = |t: &[(String, String)], p: &BTreeMap<String, String>| {
            t.iter()
                .map(|(k, v)| (k.clone(), fill(v, p)))
                .collect::<Vec<_>>()
        };
        let preferred = user_agent.and_then(|ua| {
            self.prefer.iter().find_map(|pref| {
                // A capture fills file names, headers and the demand key
                // (review F1): one that is not a short plain token makes
                // the preference not apply.
                let caps = pref
                    .user_agent
                    .captures(ua)
                    .filter(|c| c.values().all(|v| capture_is_plain(v)))?;
                let mut p = params.clone();
                p.extend(caps);
                Some(Candidate {
                    filename: fill(&pref.filename, &p),
                    headers: fill_all(&pref.headers, &p),
                    demand: fill_all(&pref.demand, &p).into_iter().collect(),
                })
            })
        });
        let fallback = Candidate {
            filename: fill(&self.filename, params),
            headers: fill_all(&self.headers, params),
            demand: BTreeMap::new(),
        };
        (preferred, fallback)
    }

    /// Checks the declaration against its route `pattern`: every template
    /// names only the pattern's placeholders and its rule's captures (no
    /// capture shadows a placeholder), file names are relative, header
    /// names are `x-` tokens the host does not own, and demand keys are
    /// lowercase names.
    pub fn check(&self, pattern: &str) -> Result<(), String> {
        let holes = placeholders(pattern);
        let file_ok = |f: &str| {
            !f.is_empty()
                && !f.starts_with('/')
                && f.split('/').all(|s| !s.is_empty() && s != "." && s != "..")
                && f.split('/').all(segment_is_valid)
        };
        let header_ok = |h: &str| {
            let l = h.to_ascii_lowercase();
            l.starts_with("x-")
                && l.len() <= 64
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !HOST_HEADERS.contains(&l.as_str())
        };
        let check_templates = |names: &[String],
                               what: &str,
                               ts: &[(String, String)]|
         -> Result<(), String> {
            for (_, v) in ts {
                if let Some(h) = placeholders(v).into_iter().find(|h| !names.contains(h)) {
                    return Err(format!(
                        "route `{pattern}`: {what} names `{{{h}}}`, which neither the pattern nor the rule gives"
                    ));
                }
            }
            Ok(())
        };
        if !file_ok(&self.filename) {
            return Err(format!(
                "route `{pattern}`: `filename` `{}` is not a relative file name",
                self.filename
            ));
        }
        if let Some(h) = placeholders(&self.filename)
            .into_iter()
            .find(|h| !holes.contains(h))
        {
            return Err(format!(
                "route `{pattern}`: `filename` names `{{{h}}}`, which the pattern does not hold"
            ));
        }
        for (h, _) in &self.headers {
            if !header_ok(h) {
                return Err(format!(
                    "route `{pattern}`: header `{h}` must be an `x-` name the host does not own"
                ));
            }
        }
        check_templates(&holes, "a header", &self.headers)?;
        if self.prefer.is_empty() {
            return Err(format!("route `{pattern}`: `prefer` is empty"));
        }
        for pref in &self.prefer {
            let caps = pref.user_agent.names();
            if let Some(c) = caps.iter().find(|c| holes.contains(c)) {
                return Err(format!(
                    "route `{pattern}`: the capture `{c}` shadows a placeholder"
                ));
            }
            let mut names = holes.clone();
            names.extend(caps);
            if !file_ok(&pref.filename) {
                return Err(format!(
                    "route `{pattern}`: a preferred `filename` `{}` is not a relative file name",
                    pref.filename
                ));
            }
            if let Some(h) = placeholders(&pref.filename)
                .into_iter()
                .find(|h| !names.contains(h))
            {
                return Err(format!(
                    "route `{pattern}`: a preferred `filename` names `{{{h}}}`, which neither the pattern nor the rule gives"
                ));
            }
            for (h, _) in &pref.headers {
                if !header_ok(h) {
                    return Err(format!(
                        "route `{pattern}`: header `{h}` must be an `x-` name the host does not own"
                    ));
                }
            }
            check_templates(&names, "a header", &pref.headers)?;
            for (k, _) in &pref.demand {
                if k.is_empty()
                    || k.len() > 32
                    || !k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    || ["package", "version", "filename"].contains(&k.as_str())
                {
                    return Err(format!(
                        "route `{pattern}`: demand key `{k}` must be a lowercase name other than package, version and filename"
                    ));
                }
            }
            check_templates(&names, "demand", &pref.demand)?;
        }
        Ok(())
    }
}

/// The fields of a form upload: which part is the file and which name the
/// upload. Each of these may appear once (a repeat must say the same).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormFields {
    /// The file part; every field the upload needs comes before it.
    pub file: String,
    pub package: String,
    pub version: String,
    /// A field holding the file's sha256 in hex, checked when present.
    pub sha256: Option<String>,
    /// A field that must hold this value (`:action` = `file_upload`).
    pub action: Option<(String, String)>,
    /// A field holding a JSON array of PEP 740 attestation objects of the
    /// file (story 7.2). The host verifies them before any byte is
    /// staged, binds their signer to the trusted publisher of the upload
    /// and stores them; one that fails refuses the upload.
    pub attestations: Option<String>,
}

impl FormFields {
    /// The fields that name the upload.
    pub fn single(&self) -> Vec<&str> {
        let mut v = vec![self.package.as_str(), self.version.as_str()];
        v.extend(self.sha256.as_deref());
        v.extend(self.action.as_ref().map(|(f, _)| f.as_str()));
        v.extend(self.attestations.as_deref());
        v
    }
}

/// One route, relative to `/{org}/{repo}/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub method: Method,
    /// Segments separated by `/`; `{name}` captures one segment. A trailing
    /// `/` is significant.
    pub pattern: String,
    pub kind: RouteKind,
    /// The package the route names, a template over its placeholders, for
    /// a path that spells the name in parts (npm's `@{scope}/{name}`):
    /// filled after matching into the `package` parameter. `None`: the
    /// `{package}` placeholder, if any (Host API 1 route key `package`).
    pub package: Option<String>,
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

    /// The stored file name a blob or upload route names.
    pub fn filename(&self) -> String {
        match &self.kind {
            RouteKind::BlobAt { filename }
            | RouteKind::UploadAt { filename }
            | RouteKind::Attestations { filename } => fill(filename, &self.params),
            RouteKind::BlobChoice(c) => fill(&c.filename, &self.params),
            _ => self.param("filename").to_owned(),
        }
    }

    /// Whether the route serves a file.
    pub fn is_blob(&self) -> bool {
        matches!(
            self.kind,
            RouteKind::Blob | RouteKind::BlobAt { .. } | RouteKind::BlobChoice(_)
        )
    }

    /// Whether the route takes an upload.
    pub fn is_upload(&self) -> bool {
        matches!(
            self.kind,
            RouteKind::Upload | RouteKind::UploadAt { .. } | RouteKind::FormUpload(_)
        )
    }

    /// Whether the route writes (an upload, a package document, a tag or
    /// a refused removal): it takes a write-only caller and no dated view.
    pub fn is_write(&self) -> bool {
        self.is_upload()
            || matches!(
                self.kind,
                RouteKind::PackageDoc | RouteKind::DistTag | RouteKind::Unpublish
            )
    }

    /// The doc key of an index route, its template filled.
    pub fn doc_key(&self) -> Option<String> {
        match &self.kind {
            RouteKind::IndexDoc { key } => Some(fill(key, &self.params)),
            _ => None,
        }
    }
}

/// `template` with each `{name}` replaced by its param, in one pass: a
/// value is never read as a template itself (a path segment holding
/// `{version}` stays that text). An unknown or unclosed placeholder stays
/// as written.
pub(crate) fn fill(template: &str, params: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        match after
            .find('}')
            .and_then(|close| params.get(&after[..close]).map(|v| (close, v)))
        {
            Some((close, v)) => {
                out.push_str(v);
                rest = &after[close + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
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
        // A client may percent-encode a segment (pip writes `+` as `%2B`,
        // `!` as `%21`): the route sees what it names.
        let Some(mut params) = decode_params(params) else {
            continue;
        };
        if let Some(t) = &r.package {
            let package = fill(t, &params);
            params.insert("package".to_owned(), package);
        }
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

/// Percent-decodes each parameter; `None` for a malformed escape, a
/// value that is not UTF-8, one that decodes to an empty, `.` or `..`
/// segment, or one holding a `/`, `\` or NUL (story 5.3 review F1: a
/// placeholder fills file names and document keys, one segment each;
/// code review 8.1 added NUL and the scoped-name spelling).
fn decode_params(params: BTreeMap<String, String>) -> Option<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for (k, v) in params {
        let b = v.as_bytes();
        let mut bytes = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' {
                let hex = b.get(i + 1..i + 3)?;
                if !hex.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                bytes.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
                i += 3;
            } else {
                bytes.push(b[i]);
                i += 1;
            }
        }
        let d = String::from_utf8(bytes).ok()?;
        if d.is_empty() || d == "." || d == ".." || d.contains(['/', '\\', '\0']) {
            return None;
        }
        out.insert(k, d);
    }
    Some(out)
}

pub(crate) fn match_pattern(pattern: &str, path: &str) -> Option<BTreeMap<String, String>> {
    let p: Vec<&str> = pattern.split('/').collect();
    let s: Vec<&str> = path.split('/').collect();
    if p.len() != s.len() {
        return None;
    }
    let mut params = BTreeMap::new();
    for (pp, ss) in p.iter().zip(&s) {
        if !match_segment(pp, ss, &mut params) {
            return None;
        }
    }
    Some(params)
}

/// One piece of a pattern segment.
#[derive(Debug, PartialEq, Eq)]
enum Piece<'a> {
    Text(&'a str),
    Hole(&'a str),
}

/// A segment's pieces: text and `{name}` placeholders (story 5.1: a
/// segment may hold several, with text between them, as in
/// `{package}_{version}.tar.gz`). `None` for a malformed segment: an
/// unclosed brace, an empty name, or two placeholders with no text
/// between them (which would be ambiguous).
fn pieces(segment: &str) -> Option<Vec<Piece<'_>>> {
    let mut out = Vec::new();
    let mut rest = segment;
    while !rest.is_empty() {
        match rest.find('{') {
            Some(0) => {
                let end = rest.find('}')?;
                let name = &rest[1..end];
                if name.is_empty() || name.contains('{') {
                    return None;
                }
                if matches!(out.last(), Some(Piece::Hole(_))) {
                    return None;
                }
                out.push(Piece::Hole(name));
                rest = &rest[end + 1..];
            }
            Some(i) => {
                out.push(Piece::Text(&rest[..i]));
                rest = &rest[i..];
            }
            None => {
                if rest.contains('}') {
                    return None;
                }
                out.push(Piece::Text(rest));
                rest = "";
            }
        }
    }
    Some(out)
}

/// Whether `pattern` is a segment [`match_pattern`] can use: its
/// placeholders are well formed and separated by text.
pub fn segment_is_valid(pattern: &str) -> bool {
    pieces(pattern).is_some()
}

/// Matches one segment. Each placeholder takes the shortest non-empty
/// text up to the next piece of text (the last one, up to the segment's
/// fixed end); a placeholder named again must take the same text.
fn match_segment(pattern: &str, seg: &str, params: &mut BTreeMap<String, String>) -> bool {
    let Some(ps) = pieces(pattern) else {
        return false;
    };
    let mut at = 0;
    for (i, piece) in ps.iter().enumerate() {
        match piece {
            Piece::Text(t) => {
                if !seg[at..].starts_with(t) {
                    return false;
                }
                at += t.len();
            }
            Piece::Hole(name) => {
                // A placeholder taken in an earlier segment (or piece)
                // matches exactly that text here: `{package}-{version}.tgz`
                // under `lodash-es` takes `lodash-es`, not `lodash`.
                if let Some(prev) = params.get(*name) {
                    if prev.is_empty() || !seg[at..].starts_with(prev.as_str()) {
                        return false;
                    }
                    at += prev.len();
                    continue;
                }
                let end = match ps.get(i + 1) {
                    None => seg.len(),
                    // The last text piece ends the segment.
                    Some(Piece::Text(t)) if i + 2 == ps.len() => {
                        if seg.len() < at + t.len() || !seg.ends_with(t) {
                            return false;
                        }
                        seg.len() - t.len()
                    }
                    Some(Piece::Text(t)) => match seg[at..].find(t) {
                        Some(j) => at + j,
                        None => return false,
                    },
                    Some(Piece::Hole(_)) => return false,
                };
                if end <= at {
                    return false;
                }
                let v = &seg[at..end];
                if v == "." || v == ".." {
                    return false;
                }
                params.insert((*name).to_owned(), v.to_owned());
                at = end;
            }
        }
    }
    at == seg.len()
}

/// What the upload route says about the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadInput {
    pub package: String,
    pub version: String,
    pub filename: String,
    pub size: u64,
    /// Who sent the bytes: a client's upload, or a proxy's fetch from its
    /// upstream (which keeps the upstream's names, older rules included).
    pub source: UploadSource,
    /// Native only (code review 9.2 F352): what the upstream observation
    /// said of a proxied file (its entry's `meta`), for a type that keeps
    /// it ([`RepoType::keeps_upstream_meta`]; Julia: the registry's UUID
    /// of a package whose project file names none). `None` for a client's
    /// upload; a Starlark `upload` does not carry it.
    pub upstream_meta: Option<Value>,
}

/// Where an upload came from (Host API 1 `upload.source`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UploadSource {
    #[default]
    Client,
    Upstream,
}

impl UploadSource {
    pub fn as_str(self) -> &'static str {
        match self {
            UploadSource::Client => "client",
            UploadSource::Upstream => "upstream",
        }
    }
}

/// Where an archive's bytes come from: ranged reads (E04 R2; deferred
/// from story 1.1), so validating an archive never needs all of it in
/// memory. Implementations block; the host calls types that read through
/// one off the async runtime.
pub trait RangeSource: Send + Sync + 'static {
    /// The archive's size in bytes.
    fn size(&self) -> u64;
    /// Reads up to `buf.len()` bytes at `offset`; 0 at the end.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize>;
}

impl RangeSource for Vec<u8> {
    fn size(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.len());
        let n = buf.len().min(self.len() - start);
        buf[..n].copy_from_slice(&self[start..start + n]);
        Ok(n)
    }
}

impl RangeSource for bytes::Bytes {
    fn size(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.len());
        let n = buf.len().min(self.len() - start);
        buf[..n].copy_from_slice(&self[start..start + n]);
        Ok(n)
    }
}

/// Host-provided read access to an archive (AD-36): ranged reads over a
/// [`RangeSource`], shareable with a thread that outlives the call. A read
/// the source fails (a blob store that is down) is remembered: the type
/// sees an unreadable archive, and the host can tell that it was the
/// store, not the upload ([`ArchiveReader::source_error`]).
#[derive(Clone)]
pub struct ArchiveReader {
    source: std::sync::Arc<dyn RangeSource>,
    failed: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

fn remember(failed: &std::sync::Mutex<Option<String>>, e: &std::io::Error) {
    let mut f = failed.lock().unwrap_or_else(|p| p.into_inner());
    if f.is_none() {
        *f = Some(e.to_string());
    }
}

impl ArchiveReader {
    pub fn new(source: std::sync::Arc<dyn RangeSource>) -> Self {
        Self {
            source,
            failed: Default::default(),
        }
    }

    /// The first error the source gave a read through this reader (or a
    /// clone of it), if any.
    pub fn source_error(&self) -> Option<String> {
        self.failed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// An archive held in memory (tests, small documents).
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self::new(std::sync::Arc::new(bytes.into()))
    }

    pub fn size(&self) -> u64 {
        self.source.size()
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.source.read_at(offset, buf).inspect_err(|e| {
            remember(&self.failed, e);
        })
    }

    /// The source, for a reader that outlives this borrow.
    pub fn source(&self) -> std::sync::Arc<dyn RangeSource> {
        std::sync::Arc::clone(&self.source)
    }

    /// The bytes from `offset` on, read sequentially in chunks.
    pub fn stream_from(&self, offset: u64) -> ArchiveStream {
        self.stream_range(offset, u64::MAX)
    }

    /// At most `len` bytes from `offset` on: no ranged read asks past
    /// them (a zip member's data, story 10.1: reading every member of a
    /// 10 000-member zip asks for its bytes, not a chunk per member).
    pub fn stream_range(&self, offset: u64, len: u64) -> ArchiveStream {
        ArchiveStream {
            source: self.source(),
            failed: std::sync::Arc::clone(&self.failed),
            pos: offset,
            end: offset.saturating_add(len),
            buf: Vec::new(),
            at: 0,
        }
    }

    /// The whole archive, read sequentially in chunks.
    pub fn stream(&self) -> ArchiveStream {
        self.stream_from(0)
    }
}

impl std::fmt::Debug for ArchiveReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveReader")
            .field("size", &self.size())
            .finish()
    }
}

/// How many bytes one ranged read asks for.
pub const RANGE_CHUNK: usize = 256 << 10;

/// A sequential view of an [`ArchiveReader`]: one ranged read per
/// [`RANGE_CHUNK`], never more held.
pub struct ArchiveStream {
    source: std::sync::Arc<dyn RangeSource>,
    failed: std::sync::Arc<std::sync::Mutex<Option<String>>>,
    pos: u64,
    /// Where the stream ends (exclusive).
    end: u64,
    buf: Vec<u8>,
    at: usize,
}

impl std::io::Read for ArchiveStream {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.at >= self.buf.len() {
            let left = self.end.saturating_sub(self.pos);
            if left == 0 {
                return Ok(0);
            }
            self.buf.resize(
                RANGE_CHUNK.min(usize::try_from(left).unwrap_or(usize::MAX)),
                0,
            );
            let n = self
                .source
                .read_at(self.pos, &mut self.buf)
                .inspect_err(|e| remember(&self.failed, e))?;
            self.buf.truncate(n);
            self.pos += n as u64;
            self.at = 0;
            if n == 0 {
                return Ok(0);
            }
        }
        let n = out.len().min(self.buf.len() - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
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
    /// Sidecars a scripted type returned with the artifact (`artifact(...,
    /// sidecars = {suffix: text})`); a native type returns its own from
    /// [`RepoType::sidecars`]. Each suffix is one the manifest declares.
    pub sidecars: Vec<Sidecar>,
}

/// A type's refusal: its own code and message, carried in
/// `artifact.invalid` (`detail.type_code`, `detail.type_message`). Or,
/// when `fault` is set, no refusal at all: the type could not answer (an
/// operator's script failed, a wall clock ran out, no evaluation place was
/// free), so the upload is not judged and nothing is staged (ADR-003
/// ruling 9; AD-36 amended).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeError {
    pub code: String,
    pub message: String,
    pub fault: Option<RegistryCode>,
}

impl TypeError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            fault: None,
        }
    }

    /// A failure that is not the upload's: surfaced as `code` itself.
    pub fn fault(code: RegistryCode, message: impl Into<String>) -> Self {
        Self {
            code: code.as_str().to_owned(),
            message: message.into(),
            fault: Some(code),
        }
    }

    /// Whether this judges the upload (a refusal), rather than reporting
    /// that it could not be judged.
    pub fn is_refusal(&self) -> bool {
        self.fault.is_none()
    }

    /// A failed render as an error: renders judge no upload, so even a
    /// deterministic breach or a type's own code is reported as the
    /// render's failure (`ext.limit_exceeded`, else `ext.script_error`),
    /// with the type's code in `detail.type_code`; the job retries, then
    /// ends dead, and the earlier docs stay live (host-api-v1 Error codes).
    pub fn into_render_error(self) -> Error {
        if self.fault.is_some() {
            return self.into_error();
        }
        let code = if self.code == RegistryCode::ExtLimitExceeded.as_str() {
            RegistryCode::ExtLimitExceeded
        } else {
            RegistryCode::ExtScriptError
        };
        Error::new(code, self.message.clone()).with_detail(serde_json::json!({
            "type_code": self.code,
            "type_message": self.message,
        }))
    }

    pub fn into_error(self) -> Error {
        match self.fault {
            Some(code) => Error::new(code, self.message.clone())
                .with_detail(serde_json::json!({ "type_message": self.message })),
            None => Error::new(
                RegistryCode::ArtifactInvalid,
                "the repository type refused the upload",
            )
            .with_detail(serde_json::json!({
                "type_code": self.code,
                "type_message": self.message,
            })),
        }
    }
}

/// Where docs are rendered for: the base path embeds the view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderCtx {
    /// `/{org}/{repo}` (or `…@date` in story 1.3).
    pub base_path: String,
    pub public_url: String,
    /// The repository's id, which a rename does not change (story 9.1: a
    /// Julia registry's UUID derives from it). Native types only: a
    /// Starlark render's `ctx` does not carry it.
    pub repo_id: String,
    /// The repository's parameters (story 5.2; [`Manifest::params`]);
    /// empty for a type that declares none.
    pub params: BTreeMap<String, String>,
    /// Native only (code review 9.2 F370): `Some` for a proxy, with what
    /// its codec reported of the upstream's index at the last index sync
    /// ([`UpstreamCodec::parse_index_meta`]; `Value::Null` before the
    /// first sync, or when the codec reports nothing); `None` for a hosted
    /// or virtual repository. A Starlark render's `ctx` does not carry it.
    pub upstream_index: Option<Value>,
}

/// A file as a render sees it.
#[derive(Clone, Debug, PartialEq)]
pub struct MemberFileView {
    pub version: String,
    pub filename: String,
    /// `None` for a proxy file whose upstream announced no digest and that
    /// is not fetched yet (`index_mode = upstream`): listed, still gated.
    pub digest: Option<registry_types::Digest>,
    pub size: i64,
    pub yanked: bool,
    pub facts: Value,
    /// When the file was first stored (ms since the epoch), if known.
    pub uploaded_at: Option<registry_types::Millis>,
    /// The note given with the yank that is in force, if any.
    pub yank_reason: Option<String>,
    /// When the yank in force was made (ms since the epoch): the time of
    /// the same `decision.yanked` event `yank_reason` reads (code review
    /// 10.2 F296). `None` when the file is not yanked, or only its
    /// upstream announces a yank (no time is known for that).
    pub yanked_at: Option<registry_types::Millis>,
    /// A verified attestation about the file is stored (story 7.2): the
    /// type's `provenance` route serves it.
    pub provenance: bool,
    /// The tags a client set on the package naming this version (E08
    /// story 8.2; native only), as of the view.
    pub tags: Vec<String>,
    /// The deprecation message a client set on this version (E08 story
    /// 8.2; native only), as of the view; `""` when a client cleared it
    /// (code review 8.2 F97: no message renders, not even the
    /// version's own manifest's).
    pub deprecated: Option<String>,
}

impl MemberFileView {
    /// A version a proxy observed upstream and did not fetch, as its live
    /// view shows it (tests of a type's render).
    pub fn of_upstream(e: &UpstreamEntry) -> Self {
        Self {
            version: e.version.clone(),
            filename: e.filename.clone(),
            digest: None,
            size: 0,
            yanked: e.yanked.is_some(),
            facts: serde_json::json!({ "upstream": e.meta }),
            uploaded_at: e.upload_time,
            yank_reason: e.yanked.clone().filter(|r| !r.is_empty()),
            yanked_at: None,
            provenance: false,
            tags: Vec::new(),
            deprecated: None,
        }
    }
}

/// What a client's package document asks (E08 story 8.2;
/// [`RepoType::package_write`]).
#[derive(Clone, Debug, PartialEq)]
pub enum PackageWrite {
    /// A new version: its file, the tags to point at it and the
    /// attestation bundles sent with it.
    Publish(Box<NewVersion>),
    /// Deprecation messages of listed versions, `""` clearing one; only
    /// the versions whose message changes.
    Deprecate(Vec<(String, String)>),
    /// The document drops a listed version: refused (INV-3).
    Unpublish,
}

/// A version a package document publishes.
#[derive(Clone, Debug, PartialEq)]
pub struct NewVersion {
    pub version: String,
    /// The stored file name.
    pub filename: String,
    pub bytes: Vec<u8>,
    pub tags: Vec<String>,
    /// Sigstore bundles about the file, as sent.
    pub attestations: Vec<Value>,
    /// The name the attestations' subject must carry (npm: the purl).
    pub subject: String,
}

/// One extra file a type derives from an upload and the host serves at
/// the file's URL plus `suffix` (PEP 658 `.metadata`), through the file's
/// own live gate. Native types only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sidecar {
    pub suffix: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

/// Why a type picked no variant of a document for a request's `Accept`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotAcceptable {
    /// The media types the document has.
    pub available: Vec<String>,
}

/// The variant of a package render's alias documents (story 9.1; native
/// types only): the host stores one as `@alias:<package>`, removes it when
/// the package's next render no longer returns it, and serves the file it
/// names on an [`RouteKind::Alias`] route. Its body is JSON
/// `{"version": …, "filename": …}`.
/// `@` keeps it out of every manifest's reach: a declared variant name
/// matches `[a-z][a-z0-9-]{0,31}`, so a Starlark type declaring `alias`
/// renders as it did before story 9.1 (code review 9.1 F158).
pub const ALIAS_VARIANT: &str = "@alias";

/// A document key pattern of a type's derived root documents
/// ([`RepoType::derive_root`]) and how long one a later root render no
/// longer derives is kept before it is deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedKeys {
    /// `{name}` placeholders match one segment each.
    pub pattern: String,
    pub grace_ms: i64,
}

/// A member of a virtual as its derived root documents see it
/// ([`RepoType::derive_virtual_root`]; story 9.2).
#[derive(Clone, Debug)]
pub struct MemberRoot {
    /// The member's own live render context (its base path, id and
    /// parameters), whichever view of the virtual renders.
    pub ctx: RenderCtx,
    /// The parts of the member's packages for the view rendered (live: as
    /// its last root render stored them; dated: as of the day), only those
    /// the virtual's and the member's allowlists let through.
    pub parts: PartTexts,
    /// The `(package, purl)` of every file the member claims (a current
    /// decision that is not `rejected`; dated: of the names claimed by
    /// the day), allowlists applied: a quarantined package still holds its
    /// name and identity.
    pub claimed: Vec<(String, String)>,
    /// Whether the member is a proxy (code review 9.2 F342): its
    /// registry's identity is its upstream's, which its sync record keeps
    /// (`ctx.upstream_index`, F370), so a proxy member that never synced
    /// lists no registry.
    pub proxy: bool,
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
        archive: &ArchiveReader,
    ) -> Result<ValidatedArtifact, TypeError>;
    /// ADR-003 facts of a validated artifact (fixed schema plus `extra`).
    /// A failure is fatal for the upload, like a failed `validate` (AD-36
    /// amended).
    fn facts(&self, a: &ValidatedArtifact, archive: &ArchiveReader) -> Result<Value, TypeError>;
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
    /// The refusal code of a hosted upload whose name equals an existing
    /// package's ignoring ASCII case (story 5.1 review F24: CRAN refuses
    /// such names); `None`: names that differ by case are distinct.
    fn case_twin_code(&self) -> Option<&str> {
        None
    }
    /// Why a hosted upload of `package` named `filename` may not join the
    /// files of the package the repository claims (`claimed`), if it may
    /// not (story 5.2 review F25: a Bioconductor package lives in one
    /// tree of a release). `None`: it may.
    fn placement_conflict(
        &self,
        _package: &str,
        _filename: &str,
        _claimed: &[String],
    ) -> Option<TypeError> {
        None
    }
    /// `sha256:<hex>` of the script behind a scripted type; `None` for a
    /// native one (AD-36 amended). The host records it with every artifact
    /// and index doc the type produces, and calls a type that has one off
    /// the async runtime, on the extension pool.
    fn script_digest(&self) -> Option<&str> {
        None
    }
    /// Story 10.3: the family this type is a format of (a Starlark
    /// type's `family`): it serves the repositories of that family whose
    /// `config.format` names it. `None` for every other type.
    fn family(&self) -> Option<&str> {
        None
    }
    /// The sidecars of a validated artifact, stored with it, besides those
    /// in [`ValidatedArtifact::sidecars`]: a native type's way of writing
    /// `artifact(..., sidecars = …)`. Each suffix must be declared in the
    /// manifest. A failure is fatal for the upload, as a failed `facts` is.
    fn sidecars(
        &self,
        _a: &ValidatedArtifact,
        _archive: &ArchiveReader,
    ) -> Result<Vec<Sidecar>, TypeError> {
        Ok(Vec::new())
    }
    /// Native only (E09 story 4): the version of the type's reader of what
    /// its files name ([`RepoType::links`]), which the host records; `None`:
    /// they name nothing it records. The scheduler also reads the files
    /// taken in before that, and again those an earlier version read.
    fn links_reader(&self) -> Option<i64> {
        None
    }
    /// Whether a file of `package` can name any: one that cannot is
    /// recorded as naming nothing without its archive being read.
    fn names_links(&self, _package: &str) -> bool {
        true
    }
    /// What a file names, from the facts this build's [`RepoType::facts`]
    /// gave of it (never stored ones, which an older build may have
    /// written).
    fn links(&self, _facts: &Value) -> FileLinks {
        FileLinks::default()
    }
    /// Whether uploads are checked against the identities the repository's
    /// claimed files carry ([`RepoType::identity_conflict`]; story 9.1
    /// code review F150; native types only). Only then does an upload
    /// read the repository's claimed purls.
    fn checks_identity(&self) -> bool {
        false
    }
    /// Why an upload of `package` whose purl is `purl` may not be
    /// claimed, given the `(package, purl)` of every file the repository
    /// claims (a current decision that is not `rejected`), if it may not.
    /// The refusal is `400 artifact.invalid` with the type's code; nothing
    /// is staged. Julia: a package's UUID never changes once a file is
    /// claimed, and one UUID names one package.
    fn identity_conflict(
        &self,
        _package: &str,
        _purl: &str,
        _claimed: &[(String, String)],
    ) -> Option<TypeError> {
        None
    }
    /// Whether the type's package renders return [`ALIAS_VARIANT`]
    /// documents (story 9.1; native types only): only then does a package
    /// render look its stored aliases up, and an alias document from any
    /// other type is `ext.bad_result`.
    fn renders_aliases(&self) -> bool {
        false
    }
    /// The version and filename of each of a package's `files` that the
    /// alias path `key` names, highest version first: those the package's
    /// render lists, and no others (E09 story 3). Needed with
    /// [`UpstreamCodec::alias_url`].
    fn files_under_alias(&self, _key: &str, _files: &[MemberFileView]) -> Vec<(String, String)> {
        Vec::new()
    }
    /// Root documents derived from the parts of the type's aggregate (story
    /// 9.1: Julia's registry tarball, named by its own tree hash, and
    /// `registries`, which names it). Native types only, with one
    /// aggregate of plain joined parts; none by default. The parts are
    /// never all in memory: read them one after another.
    fn derive_root(&self, _ctx: &RenderCtx, _parts: &PartTexts) -> Result<Vec<Doc>, TypeError> {
        Ok(Vec::new())
    }
    /// The keys [`RepoType::derive_root`] writes: a stored document whose
    /// key matches one and that a root render no longer derives is
    /// deleted once older than the pattern's grace.
    fn derived_doc_keys(&self) -> Vec<DerivedKeys> {
        Vec::new()
    }
    /// Native only (story 9.2): the root documents of a virtual derived
    /// from its members' (Julia: each member's registry, listed side by
    /// side and never merged, a later member's leaving out what an earlier
    /// member holds: code review 9.1 F151), `members` in the virtual's
    /// order. Asked of live and dated virtual root renders, in place of
    /// [`RepoType::derive_root`], whose keys ([`RepoType::derived_doc_keys`])
    /// it writes. None by default.
    fn derive_virtual_root(
        &self,
        _ctx: &RenderCtx,
        _members: &[MemberRoot],
    ) -> Result<Vec<Doc>, TypeError> {
        Ok(Vec::new())
    }
    /// Native only (story 9.2): whether a proxied file keeps what its
    /// upstream observation said of it (the entry's `meta`) in its stored
    /// facts, under `upstream`, so renders of every view read the
    /// upstream's own metadata of a fetched file (Julia: the registry's
    /// deps, compat and identity). `false` by default: a fetched file's
    /// facts are the type's alone (the live upstream-mode view adds
    /// `upstream` on its own).
    fn keeps_upstream_meta(&self) -> bool {
        false
    }
    /// Native only (E06 story 6.4): the stored file names a download of
    /// `filename` may serve instead. A name with alternates is resolved
    /// locally only (never fetched from an upstream). Ruling F451: the
    /// member with the lowest `key_seq` among the name and its
    /// alternates (of the view) is the only one listed and served; a
    /// refusal of that member is the answer. When none is a member, the
    /// name's own answer. The host drops the others before a render, so
    /// a render sees at most one file of a key. The `cran` type serves an
    /// imported binary behind the canonical name of a built one. None by
    /// default.
    fn alternates(&self, _filename: &str) -> Vec<String> {
        Vec::new()
    }
    /// Native only (code review 9.2 F344, amended): the keys of a fetched
    /// file's kept upstream metadata that name its bytes (Julia: `uuid`,
    /// `git_tree_sha1`, `registry`). A live view reads the upstream's
    /// current metadata of a fetched file, except these, which stay as
    /// they were when it was fetched (the host warns when the upstream
    /// changed one). None by default.
    fn pinned_upstream_meta(&self) -> &[&str] {
        &[]
    }
    /// Native only (story 9.2): the HTTP/1 reason phrase of an error
    /// response, for clients that print the status line and not the body
    /// (Pkg 1.13: `RequestError: HTTP/1.1 403 artifact.quarantined`).
    /// `None` (the default): the canonical phrase. Visible ASCII and
    /// spaces only; anything else is dropped by the host.
    fn status_reason(&self, _e: &Error) -> Option<String> {
        None
    }
    /// Native only (E08 story 8.2): what the package document `body` a
    /// client sent for `package` asks, given the versions the repository
    /// lists (`current`). Only a type declaring a `PackageDoc` route is
    /// asked.
    fn package_write(
        &self,
        _package: &str,
        _body: &[u8],
        _current: &[MemberFileView],
    ) -> Result<PackageWrite, TypeError> {
        Err(TypeError::new(
            "type.no_package_documents",
            "this repository type takes no package documents",
        ))
    }
    /// Native only (E08 story 8.2): why `tag` may not name a version of a
    /// package, if it may not.
    fn check_tag(&self, _tag: &str) -> Result<(), TypeError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_reads_in_ranged_chunks() {
        use std::io::Read;
        let bytes: Vec<u8> = (0..(RANGE_CHUNK * 2 + 7)).map(|i| i as u8).collect();
        let a = ArchiveReader::from_bytes(bytes.clone());
        let mut out = Vec::new();
        a.stream().read_to_end(&mut out).unwrap();
        assert_eq!(out, bytes);
        let mut tail = Vec::new();
        a.stream_from(RANGE_CHUNK as u64 * 2)
            .read_to_end(&mut tail)
            .unwrap();
        assert_eq!(tail, bytes[RANGE_CHUNK * 2..]);
        assert_eq!(a.size(), bytes.len() as u64);
    }

    #[test]
    fn a_fault_is_not_a_refusal() {
        let f = TypeError::fault(RegistryCode::ExtScriptError, "the script broke");
        assert!(!f.is_refusal());
        let e = f.into_error();
        assert_eq!(e.code, RegistryCode::ExtScriptError);
        let r = TypeError::new("t.bad", "no").into_error();
        assert_eq!(r.code, RegistryCode::ArtifactInvalid);
        assert_eq!(r.detail.unwrap()["type_code"], "t.bad");
    }

    fn routes() -> Vec<Route> {
        vec![
            Route {
                package: None,
                method: Method::Get,
                pattern: "simple/".into(),
                kind: RouteKind::IndexDoc {
                    key: "simple/".into(),
                },
            },
            Route {
                package: None,
                method: Method::Get,
                pattern: "simple/{package}/".into(),
                kind: RouteKind::IndexDoc {
                    key: "simple/{package}/".into(),
                },
            },
            Route {
                package: None,
                method: Method::Get,
                pattern: "files/{package}/{version}/{filename}".into(),
                kind: RouteKind::Blob,
            },
        ]
    }

    #[test]
    fn segment_templates_match_cran_file_names() {
        let routes = vec![
            Route {
                package: None,
                method: Method::Get,
                pattern: "src/contrib/{package}_{version}.tar.gz".into(),
                kind: RouteKind::BlobAt {
                    filename: "{package}_{version}.tar.gz".into(),
                },
            },
            Route {
                package: None,
                method: Method::Get,
                pattern: "src/contrib/Archive/{package}/{package}_{version}.tar.gz".into(),
                kind: RouteKind::BlobAt {
                    filename: "{package}_{version}.tar.gz".into(),
                },
            },
            Route {
                package: None,
                method: Method::Get,
                pattern: "bin/{target}/{rminor}/{package}_{version}.tar.gz".into(),
                kind: RouteKind::BlobAt {
                    filename: "{target}/{rminor}/{package}_{version}.tar.gz".into(),
                },
            },
        ];
        // A captured value is text, never a template: a segment holding
        // `{version}` names exactly that, not the version.
        let m = match_route(&routes, Method::Get, "bin/{version}/4.5/x1_1.0.tar.gz").unwrap();
        assert_eq!(m.param("target"), "{version}");
        assert_eq!(m.filename(), "{version}/4.5/x1_1.0.tar.gz");
        let m = match_route(&routes, Method::Get, "src/contrib/data.table_1.15.4.tar.gz").unwrap();
        assert_eq!(m.param("package"), "data.table");
        assert_eq!(m.param("version"), "1.15.4");
        assert_eq!(m.filename(), "data.table_1.15.4.tar.gz");
        assert!(m.is_blob() && !m.is_upload());
        let m = match_route(
            &routes,
            Method::Get,
            "src/contrib/Archive/a1/a1_0.1-2.tar.gz",
        )
        .unwrap();
        assert_eq!((m.param("package"), m.param("version")), ("a1", "0.1-2"));
        // A repeated placeholder must take the same text.
        assert_eq!(
            match_route(&routes, Method::Get, "src/contrib/Archive/a1/b2_0.1.tar.gz"),
            Err(false)
        );
        let m = match_route(
            &routes,
            Method::Get,
            "bin/ubuntu-24.04-x86_64/4.5/x_1.0.tar.gz",
        )
        .unwrap();
        assert_eq!(m.filename(), "ubuntu-24.04-x86_64/4.5/x_1.0.tar.gz");
        for bad in [
            "src/contrib/_1.0.tar.gz",
            "src/contrib/x_.tar.gz",
            "src/contrib/x1.0.tar.gz",
            "src/contrib/x_1.0.zip",
            "src/contrib/PACKAGES",
            "src/contrib/.._1.tar.gz",
        ] {
            assert_eq!(match_route(&routes, Method::Get, bad), Err(false), "{bad}");
        }
        assert!(segment_is_valid("{package}_{version}.tar.gz"));
        assert!(segment_is_valid("plain"));
        for bad in ["{a}{b}", "{a", "a}", "{}", "x{a{b}}"] {
            assert!(!segment_is_valid(bad), "{bad}");
        }
    }

    #[test]
    fn package_templates_and_bound_placeholders() {
        let routes = vec![
            Route {
                package: Some("@{scope}/{name}".into()),
                method: Method::Get,
                pattern: "@{scope}/{name}/-/{name}-{version}.tgz".into(),
                kind: RouteKind::BlobAt {
                    filename: "{name}-{version}.tgz".into(),
                },
            },
            Route {
                package: None,
                method: Method::Get,
                pattern: "{package}/-/{package}-{version}.tgz".into(),
                kind: RouteKind::BlobAt {
                    filename: "{package}-{version}.tgz".into(),
                },
            },
        ];
        // A placeholder taken before matches its own text: names holding
        // the separator split where the name ends, not at its first `-`.
        let m = match_route(&routes, Method::Get, "lodash-es/-/lodash-es-4.17.21.tgz").unwrap();
        assert_eq!(
            (m.param("package"), m.param("version")),
            ("lodash-es", "4.17.21")
        );
        let m = match_route(&routes, Method::Get, "@a/b-c/-/b-c-1.0.0-rc.1.tgz").unwrap();
        assert_eq!(
            (
                m.param("package"),
                m.param("version"),
                m.filename().as_str()
            ),
            ("@a/b-c", "1.0.0-rc.1", "b-c-1.0.0-rc.1.tgz")
        );
        // A placeholder never decodes to a path: no `..` climbs out of a
        // file name, and no unscoped route spells a scoped name.
        for bad in [
            "utils/-/utils-1.0.0%2f..%2f..%2fx.tgz",
            "utils/-/utils-1.0.0%5c..%5cx.tgz",
            "utils/-/utils-1.0.0%00.tgz",
            "%40acme%2futils/-/%40acme%2futils-1.0.0.tgz",
        ] {
            assert_eq!(match_route(&routes, Method::Get, bad), Err(false), "{bad}");
        }
        for bad in [
            "lodash/-/lodash-.tgz",
            "lodash/-/lodas-1.0.0.tgz",
            "lodash/-/lodash1.0.0.tgz",
            "@a/b/-/c-1.0.0.tgz",
        ] {
            assert_eq!(match_route(&routes, Method::Get, bad), Err(false), "{bad}");
        }
    }

    #[test]
    fn aggregates_name_their_concrete_keys() {
        let a = Aggregate {
            key: "bin/linux/{target}/{rminor}/src/contrib/PACKAGES".into(),
            gzip_key: Some("bin/linux/{target}/{rminor}/src/contrib/PACKAGES.gz".into()),
            media_type: "text/plain".into(),
            separator: "\n".into(),
            ..Aggregate::default()
        };
        let k = "bin/linux/ubuntu-24.04-x86_64/4.5/src/contrib/PACKAGES";
        assert_eq!(a.matches(k).unwrap()["target"], "ubuntu-24.04-x86_64");
        assert_eq!(
            a.gzip_for(k).as_deref(),
            Some("bin/linux/ubuntu-24.04-x86_64/4.5/src/contrib/PACKAGES.gz")
        );
        assert!(a.matches("src/contrib/PACKAGES").is_none());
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
        // Percent-encoded segments are decoded (pip quotes `+` and `!`).
        let m = match_route(
            &routes(),
            Method::Get,
            "files/p/1%211.0%2Blocal/p-1%211.0%2Blocal-py3-none-any.whl",
        )
        .unwrap();
        assert_eq!(m.param("version"), "1!1.0+local");
        assert_eq!(m.param("filename"), "p-1!1.0+local-py3-none-any.whl");
        for bad in [
            "files/p/%2e%2e/x",
            "files/p/1.0/%zz",
            "files/p/1.0/%+1",
            "files/p/1.0/%ff",
            "files/p/1.0/%2",
            // Review F1: a decoded separator never reaches a file name.
            "files/p/1.0/a%2F..%2F..%2Fx.whl",
            "files/p/1.0%2f..%2fx/p.whl",
            "files/p/1.0/a%5C..%5Cx.whl",
        ] {
            assert_eq!(
                match_route(&routes(), Method::Get, bad),
                Err(false),
                "{bad}"
            );
        }
        assert_eq!(
            match_route(&routes(), Method::Get, "sha256/abc"),
            Err(false)
        );
    }

    fn choice(rule: &str) -> BlobChoice {
        BlobChoice {
            filename: "{package}.tar.gz".into(),
            headers: Vec::new(),
            prefer: vec![Preference {
                user_agent: UaRule::new(rule).unwrap(),
                filename: "bin/{x}/{package}.tar.gz".into(),
                headers: vec![("X-Tag".into(), "{x}".into())],
                demand: vec![("tag".into(), "{x}".into())],
            }],
        }
    }

    #[test]
    fn a_capture_that_is_not_a_plain_token_does_not_apply() {
        // Review F1: whatever the rule captures, no path separator, dot
        // segment, control byte or long value fills a template.
        let c = choice(r"agent/(?P<x>.*)");
        c.check("{package}.tar.gz").unwrap();
        let p: BTreeMap<String, String> = [("package".to_owned(), "p".to_owned())].into();
        let (pref, _) = c.candidates(&p, Some("agent/4.5-noble"));
        let pref = pref.unwrap();
        assert_eq!(pref.filename, "bin/4.5-noble/p.tar.gz");
        assert_eq!(pref.headers, [("X-Tag".to_owned(), "4.5-noble".to_owned())]);
        let long = format!("agent/{}", "a".repeat(MAX_CAPTURE + 1));
        for ua in [
            "agent/../../etc",
            "agent/a/b",
            "agent/..",
            "agent/a\\b",
            "agent/a b",
            "agent/a\rX-Evil: 1",
            "agent/",
            long.as_str(),
        ] {
            assert!(c.candidates(&p, Some(ua)).0.is_none(), "{ua:?}");
        }
        assert!(capture_is_plain(&"a".repeat(MAX_CAPTURE)));
    }

    #[test]
    fn a_demand_key_never_names_a_payload_field() {
        // Review F8: `filename` is the file the client got instead.
        for key in ["package", "version", "filename"] {
            let mut c = choice(r"agent/(?P<x>[a-z]+)");
            c.prefer[0].demand = vec![(key.into(), "{x}".into())];
            assert!(c.check("{package}.tar.gz").is_err(), "{key}");
        }
    }
}

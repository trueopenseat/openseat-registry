//! The host's `json_api` `advisories` behaviour (E08 story 8.3 R6;
//! host-api-v1 `json_api`; E03 AD-61, AD-68): npm's bulk advisory API
//! (`POST /-/npm/v1/security/advisories/bulk`, what `npm audit` sends),
//! answered from the verdicts the registry has recorded. Nothing here
//! scans, decides or writes: an answer is a projection of stored OSV
//! verdicts of the files the view lists.
//!
//! - The request is npm's: a JSON object of package name → versions,
//!   gzip-compressed as npm sends it, or plain, read within
//!   [`AuditLimits`] (`[limits]` `max_audit_*`; names and versions both
//!   count, so no request makes more lookups than the limit allows).
//! - An *OSV verdict* is a completed verdict whose stored envelope keeps a
//!   report of media type [`OSV_REPORT`] (the OSV adapter's, whatever name
//!   it is registered under). Per adapter its latest completed one counts,
//!   after the epoch rule policy uses (AD-62, `current_epoch_first`), ties
//!   broken by id as policy's: when that one keeps no OSV report the
//!   adapter gives no OSV answer.
//! - Each finding of those verdicts is an advisory: its id, title (the
//!   finding's message), URL, severity, and `vulnerable_versions` read from
//!   the OSV record in the verdict's own report (`affected` ranges and
//!   versions of the package), always including the requested versions
//!   the verdict found affected, so a range read wrongly never makes a
//!   client drop a finding. Every part is a version node-semver 7 parses
//!   ([`SemVer`]); an event it cannot read widens the range (never
//!   narrows it). Flagged and exempted findings are reported (a flag is
//!   an annotation, an exemption a repository's acceptance: the
//!   vulnerability is still there).
//! - A requested version with no OSV verdict here (not scanned, only a
//!   failed or unsupported scan, which records no verdict, not listed by
//!   the view, an unfetched proxy file) is never reported clean: it gets
//!   a `low` advisory [`UNSCANNED_PREFIX`]`<name>@<version>` whose
//!   `vulnerable_versions` is `*`, and the answer names those versions in
//!   an `npm-notice` header, which npm prints as a notice. `low` fails
//!   `npm audit` at its default level; `--audit-level moderate` keeps it
//!   a warning. (`info` would be npm's warning level, but npm 12's report
//!   crashes when every advisory is `info`.) The range `*` means npm
//!   offers no fix (`fixAvailable: false`), so `npm audit fix` never moves
//!   a lockfile to another, equally unscanned version; the cost is that
//!   every installed version of the name is listed under the marker, and
//!   no fix is offered for a real advisory on that name meanwhile
//!   (code review 8.3 F188).
//! - A version the view does not list because its file's current
//!   decision holds it back (scanning, awaiting review, quarantined,
//!   rejected) is answered from that file's verdicts, so a version
//!   already installed is reported as what the registry knows it is. The
//!   file is looked up only where the view would list the name: the
//!   repository, or the virtual member the view routes it to.

use crate::Repos;
use crate::views::View;
use registry_lifecycle::Epochs;
use registry_store::{Repository, Store, Verdict};
use registry_types::{DecisionState, Digest, Error, RegistryCode, Result};
use serde::Deserializer as _;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::cell::Cell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read as _;

/// The `json_api` name the host answers this way.
pub const API_NAME: &str = "advisories";
/// The media type of the OSV adapter's raw report (registry-adapter-osv
/// `REPORT_MEDIA_TYPE`): the matched OSV records.
pub const OSV_REPORT: &str = "application/vnd.osv+json";
/// The id prefix of a not-scanned advisory.
pub const UNSCANNED_PREFIX: &str = "OPENSEAT-UNSCANNED-";
/// The npm severity of a not-scanned advisory.
pub const UNSCANNED_SEVERITY: &str = "low";

/// A bulk request: package name → versions.
pub type AuditRequest = BTreeMap<String, BTreeSet<String>>;

/// A bulk answer: npm's body, and the `name@version`s it reports as not
/// scanned (in request order).
#[derive(Clone, Debug, PartialEq)]
pub struct Answer {
    pub body: Value,
    pub unscanned: Vec<String>,
}

impl Answer {
    /// The `npm-notice` text naming the versions reported as not
    /// scanned (at most five, then a count), if any: printable ASCII only.
    pub fn notice(&self) -> Option<String> {
        let n = self.unscanned.len();
        if n == 0 {
            return None;
        }
        let mut named: Vec<&str> = self.unscanned.iter().take(5).map(String::as_str).collect();
        let more = format!("and {} more", n - named.len());
        if n > named.len() {
            named.push(&more);
        }
        let text = format!(
            "OpenSeat: {n} package version{} without an OSV verdict here, reported as not scanned: {}",
            if n == 1 { "" } else { "s" },
            named.join(", ")
        );
        Some(
            text.chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .collect(),
        )
    }
}

/// `limits.max_audit_body`'s default: the largest request body read (as
/// sent, compressed or not).
pub const DEFAULT_MAX_BODY: usize = 4 << 20;
/// `limits.max_audit_decoded`'s default: the largest decoded request.
pub const DEFAULT_MAX_DECODED: usize = 16 << 20;
/// `limits.max_audit_versions`'s default: the most package names, and the
/// most package versions, one request may ask about.
pub const DEFAULT_MAX_VERSIONS: usize = 10_000;

/// The request limits of the bulk API (code review 8.3 F183: operator
/// `[limits]`, raisable): `max_body` bytes sent, `max_decoded` bytes
/// decoded, and at most `max_versions` names and `max_versions` versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditLimits {
    pub max_body: usize,
    pub max_decoded: usize,
    pub max_versions: usize,
}

impl Default for AuditLimits {
    fn default() -> Self {
        Self {
            max_body: DEFAULT_MAX_BODY,
            max_decoded: DEFAULT_MAX_DECODED,
            max_versions: DEFAULT_MAX_VERSIONS,
        }
    }
}

/// The longest package name read (npm's limit).
const MAX_NAME: usize = 214;
/// The longest version read (node-semver `MAX_LENGTH`).
const MAX_VERSION: usize = 256;
/// The longest range text an OSV record may make; a longer one keeps its
/// ranges only, or is `*` (wider, never narrower).
const MAX_RANGE: usize = 4096;
/// The largest stored OSV report read for an audit; a larger one leaves
/// the advisory its requested versions.
const MAX_REPORT: usize = 8 << 20;
/// JavaScript's `Number.MAX_SAFE_INTEGER`: node-semver refuses a larger
/// version number.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

fn invalid(problem: &str) -> Error {
    Error::new(
        RegistryCode::RequestInvalid,
        format!("the audit request is not valid: {problem}"),
    )
    .with_detail(json!({ "field": "body", "problem": problem }))
}

fn too_large(limit: usize) -> Error {
    Error::new(
        RegistryCode::RequestTooLarge,
        "the audit request is too large",
    )
    .with_detail(json!({ "limit": limit }))
}

/// Reads npm's bulk request: `{name: [version, …]}`, as sent with
/// `encoding` (`Content-Encoding`: `gzip`, `identity` or none), within
/// `limits`. Names and versions are counted as they are read, and a name
/// with no versions is dropped (it asks nothing). CPU-bound: callers run
/// it off the async runtime.
pub fn parse_request(
    body: &[u8],
    encoding: Option<&str>,
    limits: AuditLimits,
) -> Result<AuditRequest> {
    if body.len() > limits.max_body {
        return Err(too_large(limits.max_body));
    }
    let decoded: Cow<'_, [u8]> = match encoding.map(|e| e.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("identity") => Cow::Borrowed(body),
        Some("gzip") | Some("x-gzip") => {
            let mut out = Vec::new();
            // Every member of the stream (RFC 1952 allows several).
            flate2::read::MultiGzDecoder::new(body)
                .take(limits.max_decoded as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|_| invalid("not a gzip stream"))?;
            Cow::Owned(out)
        }
        Some(_) => return Err(invalid("Content-Encoding is neither gzip nor identity")),
    };
    if decoded.len() > limits.max_decoded {
        return Err(too_large(limits.max_decoded));
    }
    let refused = Cell::new(None);
    let mut de = serde_json::Deserializer::from_slice(&decoded);
    let read = (&mut de)
        .deserialize_map(RequestVisitor {
            limits,
            refused: &refused,
        })
        .and_then(|r| de.end().map(|()| r));
    read.map_err(|_| {
        refused.take().unwrap_or_else(|| {
            invalid("not a JSON object of package names, each with a list of versions")
        })
    })
}

/// Records why a request is refused and stops the parse.
fn refuse<E: de::Error>(refused: &Cell<Option<Error>>, e: Error) -> E {
    refused.set(Some(e));
    E::custom("refused")
}

struct RequestVisitor<'a> {
    limits: AuditLimits,
    refused: &'a Cell<Option<Error>>,
}

impl<'de> Visitor<'de> for RequestVisitor<'_> {
    type Value = AuditRequest;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an object of package names")
    }

    fn visit_map<A: MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<AuditRequest, A::Error> {
        let mut out = AuditRequest::new();
        let (mut names, mut versions) = (0usize, 0usize);
        while let Some(name) = map.next_key::<String>()? {
            if name.is_empty() || name.len() > MAX_NAME {
                return Err(refuse(
                    self.refused,
                    invalid("a package name is empty or too long"),
                ));
            }
            names += 1;
            if names > self.limits.max_versions {
                return Err(refuse(self.refused, too_large(self.limits.max_versions)));
            }
            let set = map.next_value_seed(VersionsSeed {
                limits: self.limits,
                refused: self.refused,
                count: &mut versions,
            })?;
            if !set.is_empty() {
                out.entry(name).or_default().extend(set);
            }
        }
        Ok(out)
    }
}

/// One name's versions, counted into `count` as they are read.
struct VersionsSeed<'a, 'b> {
    limits: AuditLimits,
    refused: &'a Cell<Option<Error>>,
    count: &'b mut usize,
}

impl<'de> DeserializeSeed<'de> for VersionsSeed<'_, '_> {
    type Value = BTreeSet<String>;

    fn deserialize<D: de::Deserializer<'de>>(
        self,
        d: D,
    ) -> std::result::Result<BTreeSet<String>, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for VersionsSeed<'_, '_> {
    type Value = BTreeSet<String>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of versions")
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<BTreeSet<String>, A::Error> {
        let mut set = BTreeSet::new();
        while let Some(v) = seq.next_element::<String>()? {
            if v.is_empty() || v.len() > MAX_VERSION {
                return Err(refuse(
                    self.refused,
                    invalid("a version is empty or too long"),
                ));
            }
            if set.insert(v) {
                *self.count += 1;
                if *self.count > self.limits.max_versions {
                    return Err(refuse(self.refused, too_large(self.limits.max_versions)));
                }
            }
        }
        Ok(set)
    }
}

/// npm's severity for a finding: `medium` is `moderate`; `none` is `low`
/// (still a finding); `unknown` is `high`, npm's own default for an
/// advisory without one; a malware finding is `critical`.
pub fn npm_severity(kind: &str, severity: &str) -> &'static str {
    if kind == "malware" {
        return "critical";
    }
    match severity {
        "critical" => "critical",
        "high" => "high",
        "medium" => "moderate",
        "low" | "none" => "low",
        _ => "high",
    }
}

/// A version as node-semver 7 reads it in a range, in its strict form
/// (code review 8.3 F162): `MAJOR.MINOR.PATCH`, numbers without leading
/// zeros up to `Number.MAX_SAFE_INTEGER`, then optionally `-` and
/// pre-release identifiers and `+` and build identifiers, none of them
/// empty; at most 256 characters. Ordered by SemVer precedence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer {
    core: [u64; 3],
    pre: Vec<Ident>,
}

/// A pre-release identifier: numbers sort before words.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Ident {
    Num(u64),
    Text(String),
}

fn number(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse::<u64>().ok().filter(|n| *n <= MAX_SAFE_INTEGER)
}

fn identifier(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl SemVer {
    pub fn parse(v: &str) -> Option<SemVer> {
        if v.len() > MAX_VERSION {
            return None;
        }
        let (v, build) = match v.split_once('+') {
            Some((v, b)) => (v, Some(b)),
            None => (v, None),
        };
        if build.is_some_and(|b| !b.split('.').all(identifier)) {
            return None;
        }
        let (core, pre) = match v.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (v, None),
        };
        let mut nums = core.split('.').map(number);
        let core = [nums.next()??, nums.next()??, nums.next()??];
        if nums.next().is_some() {
            return None;
        }
        let mut ids = Vec::new();
        for id in pre.into_iter().flat_map(|p| p.split('.')) {
            if !identifier(id) {
                return None;
            }
            ids.push(if id.bytes().all(|b| b.is_ascii_digit()) {
                Ident::Num(number(id)?)
            } else {
                Ident::Text(id.to_owned())
            });
        }
        Some(SemVer { core, pre: ids })
    }
}

impl Ord for SemVer {
    fn cmp(&self, o: &Self) -> Ordering {
        self.core
            .cmp(&o.core)
            .then_with(|| match (self.pre.is_empty(), o.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&o.pre),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

/// One event of an OSV range, read: `None` is `introduced: "0"`.
enum Event {
    Introduced(Option<(SemVer, String)>),
    LastAffected(SemVer, String),
    Fixed(SemVer, String),
}

impl Event {
    /// OSV's evaluation order: `introduced: "0"` first, then by version,
    /// an `introduced` before a `last_affected` before a `fixed` at equal
    /// versions (as registry-adapter-osv's matcher).
    fn key(&self) -> (Option<&SemVer>, u8) {
        match self {
            Event::Introduced(v) => (v.as_ref().map(|(s, _)| s), 0),
            Event::LastAffected(s, _) => (Some(s), 1),
            Event::Fixed(s, _) => (Some(s), 2),
        }
    }
}

/// The npm ranges of one OSV range's events, sorted as OSV evaluates
/// them (code review 8.3 F169); `*` when an event is not a version
/// [`SemVer`] reads (code review 8.3 F168: where it falls is unknown, so
/// the range is widened, never narrowed).
fn range_parts(events: &[Value]) -> Vec<String> {
    let mut read = Vec::new();
    for e in events {
        // `limit` and anything else bound nothing here.
        let Some((kind, text)) = ["introduced", "last_affected", "fixed"]
            .into_iter()
            .enumerate()
            .find_map(|(k, key)| e[key].as_str().map(|t| (k, t)))
        else {
            continue;
        };
        if kind == 0 && text == "0" {
            read.push(Event::Introduced(None));
            continue;
        }
        let Some(s) = SemVer::parse(text) else {
            return vec!["*".to_owned()];
        };
        let t = text.to_owned();
        read.push(match kind {
            0 => Event::Introduced(Some((s, t))),
            1 => Event::LastAffected(s, t),
            _ => Event::Fixed(s, t),
        });
    }
    read.sort_by(|a, b| {
        let (va, ra) = a.key();
        let (vb, rb) = b.key();
        va.cmp(&vb).then(ra.cmp(&rb))
    });
    let lower = |s: &Option<String>| match s {
        None => String::new(),
        Some(t) => format!(">={t} "),
    };
    let mut parts = Vec::new();
    // `Some(None)`: affected from the start.
    let mut start: Option<Option<String>> = None;
    for e in read {
        match e {
            Event::Introduced(v) => {
                // An `introduced` inside an open interval keeps it open.
                if start.is_none() {
                    start = Some(v.map(|(_, t)| t));
                }
            }
            Event::Fixed(_, t) => {
                if let Some(s) = start.take() {
                    parts.push(format!("{}<{t}", lower(&s)));
                }
            }
            Event::LastAffected(_, t) => {
                if let Some(s) = start.take() {
                    parts.push(format!("{}<={t}", lower(&s)));
                }
            }
        }
    }
    if let Some(s) = start {
        parts.push(match s {
            None => "*".to_owned(),
            Some(t) => format!(">={t}"),
        });
    }
    parts
}

/// The npm range of one OSV record for `name` in `ecosystem`: its
/// `ECOSYSTEM`/`SEMVER` ranges' events (`introduced`, `fixed`,
/// `last_affected`) and its `affected[].versions`, as alternatives joined
/// by `||`. `None` when the record names nothing usable for the package
/// (another ecosystem, `GIT` ranges only, versions that are not SemVer).
pub fn npm_range(record: &Value, ecosystem: &str, name: &str) -> Option<String> {
    let mut ranges: Vec<String> = Vec::new();
    let mut versions: Vec<String> = Vec::new();
    for a in record["affected"].as_array().into_iter().flatten() {
        let p = &a["package"];
        if p["ecosystem"].as_str() != Some(ecosystem) || p["name"].as_str() != Some(name) {
            continue;
        }
        // A listed version npm cannot read cannot be named; the requested
        // versions the verdict found affected are added in any case.
        for v in a["versions"].as_array().into_iter().flatten() {
            if let Some(v) = v.as_str().filter(|v| SemVer::parse(v).is_some()) {
                versions.push(v.to_owned());
            }
        }
        for r in a["ranges"].as_array().into_iter().flatten() {
            if matches!(r["type"].as_str(), Some("ECOSYSTEM") | Some("SEMVER")) {
                ranges.extend(range_parts(
                    r["events"].as_array().map_or(&[][..], Vec::as_slice),
                ));
            }
        }
    }
    let unique = |parts: Vec<String>| {
        let mut seen = BTreeSet::new();
        parts
            .into_iter()
            .filter(|p| seen.insert(p.clone()))
            .collect::<Vec<_>>()
    };
    let ranges = unique(ranges);
    let all = unique(ranges.iter().chain(&versions).cloned().collect());
    if all.is_empty() {
        return None;
    }
    let text = all.join(" || ");
    if text.len() <= MAX_RANGE {
        return Some(text);
    }
    // Too long (code review 8.3 F170): the ranges alone, else every
    // version; never only the requested ones.
    let text = ranges.join(" || ");
    Some(if ranges.is_empty() || text.len() > MAX_RANGE {
        "*".to_owned()
    } else {
        text
    })
}

/// One advisory being assembled.
struct Advisory {
    body: Map<String, Value>,
    range: Option<String>,
    versions: BTreeSet<String>,
}

impl Advisory {
    fn finish(self) -> Value {
        let mut parts: Vec<String> = self.range.into_iter().collect();
        // A requested version npm cannot read would make the whole range
        // unreadable to npm (code review 8.3 F162).
        parts.extend(
            self.versions
                .into_iter()
                .filter(|v| SemVer::parse(v).is_some()),
        );
        let mut seen = BTreeSet::new();
        parts.retain(|p| seen.insert(p.clone()));
        // `*` covers every version: alone it is the same range, and npm
        // then offers no fix for it (code review 8.3 F188).
        let text = if parts.is_empty() || parts.iter().any(|p| p == "*") {
            "*".to_owned()
        } else {
            parts.join(" || ")
        };
        let mut body = self.body;
        body.insert("vulnerable_versions".to_owned(), text.into());
        Value::Object(body)
    }
}

/// The npm range of each OSV record of a stored report, by record id: all
/// an audit keeps of a report.
type ReportRanges = HashMap<String, Option<String>>;

/// The decision states whose file no view lists: an unlisted version's
/// file in one of them is answered from its verdicts (code review 8.3
/// F166).
const HELD_BACK: [DecisionState; 4] = [
    DecisionState::Scanning,
    DecisionState::AwaitingReview,
    DecisionState::Quarantined,
    DecisionState::Rejected,
];

impl<S: Store + Send + Sync> Repos<S> {
    /// The bulk advisory answer for `request` on `repo` as `view` lists
    /// it (module docs). `package_url` gives the URL a not-scanned
    /// advisory points at for a package.
    pub async fn advisories_view(
        &self,
        repo: &Repository,
        view: &View,
        request: &AuditRequest,
        package_url: &(dyn Fn(&str) -> String + Send + Sync),
    ) -> Result<Answer> {
        let t = self.repo_type(repo)?;
        let mut out = Map::new();
        let mut unscanned = Vec::new();
        let mut reports: HashMap<Digest, Option<ReportRanges>> = HashMap::new();
        // Read once: the epoch rule of every verdict below.
        let epochs = self.lifecycle.epochs().await?;
        for (name, versions) in request {
            let files = self.view_files(repo, view, name).await?;
            let package = t.normalise_name(name).ok();
            // Read at most once per package, for its first unlisted version.
            let mut held: Option<BTreeMap<String, Vec<Digest>>> = None;
            let mut advisories: BTreeMap<String, Advisory> = BTreeMap::new();
            for version in versions {
                let mut digests: Vec<Digest> = files
                    .iter()
                    .filter(|f| &f.version == version)
                    .filter_map(|f| f.digest)
                    .collect();
                if digests.is_empty()
                    && let Some(package) = &package
                {
                    if held.is_none() {
                        held = Some(self.held_back_digests(repo, view, package).await?);
                    }
                    digests = held
                        .as_ref()
                        .and_then(|h| h.get(version))
                        .cloned()
                        .unwrap_or_default();
                }
                let mut scanned = false;
                for d in digests {
                    scanned |= self
                        .osv_findings(d, &epochs, (name, version), &mut reports, &mut advisories)
                        .await?;
                }
                if !scanned {
                    unscanned.push(format!("{name}@{version}"));
                    let id = format!("{UNSCANNED_PREFIX}{name}@{version}");
                    let mut body = Map::new();
                    body.insert("id".to_owned(), id.clone().into());
                    body.insert(
                        "title".to_owned(),
                        format!(
                            "Not scanned: no OSV verdict for {name}@{version} in this repository"
                        )
                        .into(),
                    );
                    body.insert("url".to_owned(), package_url(name).into());
                    body.insert("severity".to_owned(), UNSCANNED_SEVERITY.into());
                    body.insert("cwe".to_owned(), json!([]));
                    body.insert(
                        "cvss".to_owned(),
                        json!({ "score": 0, "vectorString": null }),
                    );
                    body.insert("openseat_status".to_owned(), "unscanned".into());
                    advisories.insert(
                        id,
                        Advisory {
                            body,
                            // Every version (code review 8.3 F188):
                            // npm then offers no fix, so `npm audit fix`
                            // never moves a lockfile for a marker.
                            range: Some("*".to_owned()),
                            versions: BTreeSet::from([version.clone()]),
                        },
                    );
                }
            }
            if !advisories.is_empty() {
                out.insert(
                    name.clone(),
                    Value::Array(advisories.into_values().map(Advisory::finish).collect()),
                );
            }
        }
        Ok(Answer {
            body: Value::Object(out),
            unscanned,
        })
    }

    /// Adds the findings of `digest`'s OSV verdicts to `advisories`;
    /// whether it has any OSV verdict that answered (clean or not).
    async fn osv_findings(
        &self,
        digest: Digest,
        epochs: &Epochs,
        (name, version): (&str, &str),
        reports: &mut HashMap<Digest, Option<ReportRanges>>,
        advisories: &mut BTreeMap<String, Advisory>,
    ) -> Result<bool> {
        let verdicts = osv_verdicts(self.store.verdicts_for_digest(digest).await?, epochs);
        let scanned = !verdicts.is_empty();
        for (v, report) in verdicts {
            let findings = v.envelope["findings"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if findings.is_empty() {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(e) = reports.entry(report) {
                e.insert(self.report_ranges(report).await);
            }
            let ranges = reports.get(&report).and_then(Option::as_ref);
            for f in findings {
                // Every stored finding has an id (the result envelope's
                // check refuses one without).
                let Some(id) = f["id"].as_str().filter(|i| !i.is_empty()) else {
                    continue;
                };
                let range = ranges.and_then(|r| r.get(id).cloned().flatten());
                let a = advisories.entry(id.to_owned()).or_insert_with(|| {
                    let kind = f["kind"].as_str().unwrap_or("vuln");
                    let mut body = Map::new();
                    body.insert("id".to_owned(), id.into());
                    let title = f["message"].as_str().filter(|m| !m.is_empty());
                    body.insert(
                        "title".to_owned(),
                        title
                            .map_or_else(|| format!("{id} affects {name}"), str::to_owned)
                            .into(),
                    );
                    body.insert(
                        "url".to_owned(),
                        f["url"].as_str().map_or(Value::Null, |u| u.into()),
                    );
                    body.insert(
                        "severity".to_owned(),
                        npm_severity(kind, f["severity"].as_str().unwrap_or("unknown")).into(),
                    );
                    body.insert("cwe".to_owned(), json!([]));
                    // The envelope's `cvss` is a vector; no score is
                    // computed here.
                    let vector = f["cvss"].as_str().map_or(Value::Null, |s| s.into());
                    body.insert(
                        "cvss".to_owned(),
                        json!({ "score": 0, "vectorString": vector }),
                    );
                    if let Some(aliases) = f["aliases"].as_array().filter(|a| !a.is_empty()) {
                        body.insert("aliases".to_owned(), Value::Array(aliases.clone()));
                    }
                    body.insert("openseat_kind".to_owned(), kind.into());
                    body.insert("openseat_adapter".to_owned(), v.adapter.clone().into());
                    Advisory {
                        body,
                        range: None,
                        versions: BTreeSet::new(),
                    }
                });
                if a.range.is_none() {
                    a.range = range;
                }
                a.versions.insert(version.to_owned());
            }
        }
        Ok(scanned)
    }

    /// The npm ranges of the stored OSV report at `digest`, by record id;
    /// `None` when it cannot be read, is larger than [`MAX_REPORT`] or is
    /// not an OSV report (the advisory's range is then its requested
    /// versions). The report is parsed off the async runtime and dropped
    /// (code review 8.3 F165).
    async fn report_ranges(&self, digest: Digest) -> Option<ReportRanges> {
        let bytes = self.doc_bytes_within(digest, MAX_REPORT).await.ok()??;
        tokio::task::spawn_blocking(move || ranges_of_report(&bytes))
            .await
            .ok()?
    }

    /// The digests of `package`'s files, by version, whose current
    /// decision holds them back ([`HELD_BACK`]) in the repository that
    /// answers for the name in `view` (`answering_repo`: never a member
    /// the view does not route the name to; code review 8.3 F161).
    async fn held_back_digests(
        &self,
        repo: &Repository,
        view: &View,
        package: &str,
    ) -> Result<BTreeMap<String, Vec<Digest>>> {
        let mut out: BTreeMap<String, Vec<Digest>> = BTreeMap::new();
        let Some(r) = self.answering_repo(repo, view, package).await? else {
            return Ok(out);
        };
        for state in HELD_BACK {
            let mut after = None;
            loop {
                let page = self
                    .store
                    .list_decisions(r.id, Some(package), Some(state), after, 200)
                    .await?;
                let Some(last) = page.last() else { break };
                after = Some(last.id);
                for d in page.iter().filter(|d| d.current) {
                    if let Some(a) = self.store.artifact(d.artifact_id).await? {
                        out.entry(d.version.clone()).or_default().push(a.digest);
                    }
                }
            }
        }
        Ok(out)
    }
}

/// The npm range of each record of an OSV report's bytes, by id.
fn ranges_of_report(bytes: &[u8]) -> Option<ReportRanges> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    let ecosystem = v["ecosystem"].as_str()?;
    let name = v["name"].as_str()?;
    let mut out = ReportRanges::new();
    for m in v["matches"].as_array().into_iter().flatten() {
        if let Some(id) = m["id"].as_str() {
            out.insert(id.to_owned(), npm_range(m, ecosystem, name));
        }
    }
    Some(out)
}

/// The verdicts that answer for a file as OSV verdicts, with their
/// reports: per adapter its latest completed verdict after the epoch rule
/// policy uses (`current_epoch_first`), ties on `created_at` broken by the
/// higher id as policy's `findings_of` does (code review 8.3 F178), kept
/// when it keeps an OSV report; an older verdict never answers for an
/// adapter whose latest keeps none (F179). A completed verdict is
/// `clean`, `findings` or `malicious` (the result envelope's check
/// refuses `completed` with `error`).
fn osv_verdicts(mut verdicts: Vec<Verdict>, epochs: &Epochs) -> Vec<(Verdict, Digest)> {
    registry_lifecycle::current_epoch_first(&mut verdicts, epochs);
    verdicts.retain(|v| v.status == "completed");
    verdicts.sort_by_key(|v| std::cmp::Reverse((v.created_at, v.id)));
    let mut seen = BTreeSet::new();
    verdicts
        .into_iter()
        .filter(|v| seen.insert(v.adapter.clone()))
        .filter_map(|v| osv_report_of(&v.envelope).map(|r| (v, r)))
        .collect()
}

/// The digest of a stored envelope's OSV report (`report_blobs`, written
/// by the lease API), if it keeps one.
fn osv_report_of(envelope: &Value) -> Option<Digest> {
    envelope["report_blobs"]
        .as_array()?
        .iter()
        .find(|r| r["media_type"].as_str() == Some(OSV_REPORT))
        .and_then(|r| r["digest"].as_str())
        .and_then(|d| d.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn gz(b: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    fn parse(body: &[u8], encoding: Option<&str>) -> Result<AuditRequest> {
        parse_request(body, encoding, AuditLimits::default())
    }

    #[test]
    fn requests_are_read_gzip_or_plain_and_bounded() {
        let body = br#"{"lodash":["4.17.20","4.17.21","4.17.20"],"@acme/utils":["1.0.0"]}"#;
        let plain = parse(body, None).unwrap();
        assert_eq!(plain["lodash"].len(), 2);
        assert_eq!(parse(&gz(body), Some("gzip")).unwrap(), plain);
        assert_eq!(parse(body, Some("identity")).unwrap(), plain);
        let code = |r: Result<_>| r.unwrap_err().code;
        assert_eq!(code(parse(body, Some("br"))), RegistryCode::RequestInvalid);
        assert_eq!(
            code(parse(body, Some("gzip"))),
            RegistryCode::RequestInvalid
        );
        for bad in [
            &b"[]"[..],
            br#"{"a":"1"}"#,
            br#"{"a":[1]}"#,
            br#"{"":["1"]}"#,
            br#"{"a":[""]}"#,
            br#"{"a":["1.0.0"]} trailing"#,
            b"not json",
        ] {
            assert_eq!(
                code(parse(bad, None)),
                RegistryCode::RequestInvalid,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        assert_eq!(
            code(parse(&vec![b' '; DEFAULT_MAX_BODY + 1], None)),
            RegistryCode::RequestTooLarge
        );
        let many: Map<String, Value> = (0..=DEFAULT_MAX_VERSIONS)
            .map(|i| (format!("p{i}"), json!(["1.0.0"])))
            .collect();
        let many = serde_json::to_vec(&Value::Object(many)).unwrap();
        assert_eq!(code(parse(&many, None)), RegistryCode::RequestTooLarge);
        // A gzip bomb stops at the decoded limit.
        let bomb = gz(&vec![b' '; DEFAULT_MAX_DECODED + 10]);
        assert!(bomb.len() < DEFAULT_MAX_BODY);
        assert_eq!(
            code(parse(&bomb, Some("gzip"))),
            RegistryCode::RequestTooLarge
        );
    }

    /// Code review 8.3 F160: names count toward the limit, so a request
    /// of names without versions cannot make a lookup per name; a name
    /// without versions asks nothing and is dropped.
    #[test]
    fn names_count_toward_the_limit() {
        let code = |r: Result<_>| r.unwrap_err().code;
        let empty: Map<String, Value> = (0..=DEFAULT_MAX_VERSIONS)
            .map(|i| (format!("n{i}"), json!([])))
            .collect();
        let empty = serde_json::to_vec(&Value::Object(empty)).unwrap();
        assert_eq!(code(parse(&empty, None)), RegistryCode::RequestTooLarge);
        let r = parse(br#"{"a":[],"b":["1.0.0"]}"#, None).unwrap();
        assert_eq!(r.keys().collect::<Vec<_>>(), ["b"]);
        // The operator's limits apply (code review 8.3 F183).
        let small = AuditLimits {
            max_body: 1 << 20,
            max_decoded: 1 << 20,
            max_versions: 2,
        };
        let r = |b: &[u8]| parse_request(b, None, small);
        assert!(r(br#"{"a":["1.0.0"],"b":["1.0.0"]}"#).is_ok());
        assert_eq!(
            code(r(br#"{"a":["1.0.0","1.0.1","1.0.2"]}"#)),
            RegistryCode::RequestTooLarge
        );
        assert_eq!(
            code(r(br#"{"a":[],"b":[],"c":[]}"#)),
            RegistryCode::RequestTooLarge
        );
        let tight = AuditLimits {
            max_body: 8,
            ..AuditLimits::default()
        };
        assert_eq!(
            code(parse_request(br#"{"a":["1.0.0"]}"#, None, tight)),
            RegistryCode::RequestTooLarge
        );
    }

    /// Code review 8.3 F181 and F171: every gzip member is read; versions
    /// up to node-semver's 256 characters are taken, names up to 214.
    #[test]
    fn gzip_members_and_text_lengths() {
        let mut two = gz(br#"{"a":["1.0.0"],"#);
        two.extend(gz(br#""b":["2.0.0"]}"#));
        let r = parse(&two, Some("gzip")).unwrap();
        assert_eq!(r.keys().collect::<Vec<_>>(), ["a", "b"]);
        let v256 = format!("1.0.0-{}", "a".repeat(250));
        assert_eq!(v256.len(), 256);
        let ok = parse(json!({ "a": [v256] }).to_string().as_bytes(), None).unwrap();
        assert!(ok["a"].contains(&v256));
        let v257 = format!("{v256}b");
        let code = |r: Result<_>| r.unwrap_err().code;
        assert_eq!(
            code(parse(json!({ "a": [v257] }).to_string().as_bytes(), None)),
            RegistryCode::RequestInvalid
        );
        let n215 = "a".repeat(215);
        assert_eq!(
            code(parse(
                json!({ n215: ["1.0.0"] }).to_string().as_bytes(),
                None
            )),
            RegistryCode::RequestInvalid
        );
    }

    #[test]
    fn severities_map_to_npms() {
        assert_eq!(npm_severity("vuln", "critical"), "critical");
        assert_eq!(npm_severity("vuln", "high"), "high");
        assert_eq!(npm_severity("vuln", "medium"), "moderate");
        assert_eq!(npm_severity("vuln", "low"), "low");
        assert_eq!(npm_severity("vuln", "none"), "low");
        assert_eq!(npm_severity("vuln", "unknown"), "high");
        assert_eq!(npm_severity("malware", "unknown"), "critical");
    }

    /// Code review 8.3 F162: what node-semver 7 (`semver.valid`) takes,
    /// and nothing it refuses.
    #[test]
    fn versions_are_read_as_node_semver_does() {
        for good in [
            "0.0.0",
            "1.2.3",
            "1.0.0-rc.1",
            "1.0.0-0.3.7",
            "1.0.0-x-y-z.--",
            "1.0.0+build.1",
            "1.0.0-alpha+001",
            "9007199254740991.0.0",
        ] {
            assert!(SemVer::parse(good).is_some(), "{good}");
        }
        for bad in [
            "1.0.0-",
            "1.0.0+",
            "1.0.0-a..b",
            "1.0.0+a..b",
            "1.0.0-a_b",
            "9007199254740992.0.0",
            "1.0.0-9007199254740992",
            "01.0.0",
            "1.0.0-01",
            "1.0",
            "1.0.0.0",
            "v1.0.0",
            "",
            "4.17 beta",
        ] {
            assert!(SemVer::parse(bad).is_none(), "{bad}");
        }
        let v = |s: &str| SemVer::parse(s).unwrap();
        let mut order = [
            "1.0.0",
            "1.0.0-rc.1",
            "1.0.0-alpha.beta",
            "2.0.0",
            "1.0.0-alpha",
            "1.0.0-beta.11",
            "1.0.0-alpha.1",
            "1.0.0-beta.2",
            "1.0.0-beta",
            "10.0.0",
        ];
        order.sort_by_key(|s| v(s));
        // SemVer 2.0.0 §11's own example, with 2.0.0 and 10.0.0.
        assert_eq!(
            order,
            [
                "1.0.0-alpha",
                "1.0.0-alpha.1",
                "1.0.0-alpha.beta",
                "1.0.0-beta",
                "1.0.0-beta.2",
                "1.0.0-beta.11",
                "1.0.0-rc.1",
                "1.0.0",
                "2.0.0",
                "10.0.0",
            ]
        );
        assert!(v("1.0.0-alpha") < v("1.0.0-alpha.1"));
        assert!(v("1.0.0-alpha.1") < v("1.0.0-alpha.beta"));
        assert!(v("1.0.0-beta.2") < v("1.0.0-beta.11"));
        assert!(v("1.0.0-rc.1") < v("1.0.0"));
        assert_eq!(v("1.0.0+a").cmp(&v("1.0.0+b")), Ordering::Equal);
    }

    fn record(affected: Value) -> Value {
        json!({ "id": "GHSA-1", "affected": affected })
    }

    fn r(events: Value) -> Option<String> {
        let pkg = json!({ "ecosystem": "npm", "name": "lodash" });
        npm_range(
            &record(
                json!([{ "package": pkg, "ranges": [{ "type": "SEMVER", "events": events }] }]),
            ),
            "npm",
            "lodash",
        )
    }

    #[test]
    fn osv_ranges_become_npm_ranges() {
        let pkg = json!({ "ecosystem": "npm", "name": "lodash" });
        assert_eq!(
            r(json!([{"introduced":"0"},{"fixed":"4.17.21"}])).as_deref(),
            Some("<4.17.21")
        );
        assert_eq!(
            r(json!([{"introduced":"1.0.0"},{"fixed":"1.2.3"},{"introduced":"2.0.0-rc.1"},{"last_affected":"2.0.1"}]))
                .as_deref(),
            Some(">=1.0.0 <1.2.3 || >=2.0.0-rc.1 <=2.0.1")
        );
        assert_eq!(r(json!([{"introduced":"0"}])).as_deref(), Some("*"));
        assert_eq!(
            r(json!([{"introduced":"3.1.0"}])).as_deref(),
            Some(">=3.1.0")
        );
        // Explicit versions; other packages, ecosystems and GIT ranges ignored.
        let rec = record(json!([
            { "package": pkg, "versions": ["1.0.0", "1.0.1", "not a version", "1.0.0-"] },
            { "package": { "ecosystem": "npm", "name": "other" }, "versions": ["9.9.9"] },
            { "package": { "ecosystem": "PyPI", "name": "lodash" }, "versions": ["8.8.8"] },
            { "package": pkg, "ranges": [{ "type": "GIT", "events": [{"introduced":"abc"}] }] },
        ]));
        assert_eq!(
            npm_range(&rec, "npm", "lodash").as_deref(),
            Some("1.0.0 || 1.0.1")
        );
        assert_eq!(npm_range(&record(json!([])), "npm", "lodash"), None);
    }

    /// Code review 8.3 F168: an event npm cannot read widens its range to
    /// every version, never drops or narrows it.
    #[test]
    fn unreadable_events_widen_the_range() {
        for events in [
            json!([{"introduced":"0"},{"fixed":"4.17 beta"}]),
            json!([{"introduced":"1.0.0"},{"fixed":"v1.4.0"}]),
            json!([{"introduced":"1.0.0"},{"fixed":"1.4.0-"}]),
            json!([{"introduced":"1.0.0"},{"last_affected":"1.4.0+"}]),
            json!([{"introduced":"1.0.0-a..b"},{"fixed":"1.4.0"}]),
            json!([{"introduced":"9007199254740992.0.0"}]),
        ] {
            assert_eq!(r(events.clone()).as_deref(), Some("*"), "{events}");
        }
    }

    /// Code review 8.3 F169: OSV does not order events; they are read in
    /// version order, as the adapter's matcher reads them.
    #[test]
    fn events_are_sorted_before_reading() {
        assert_eq!(
            r(json!([{"fixed":"1.5.0"},{"introduced":"1.0.0"}])).as_deref(),
            Some(">=1.0.0 <1.5.0")
        );
        assert_eq!(
            r(json!([{"fixed":"2.1.0"},{"introduced":"2.0.0"},{"fixed":"1.2.0"},{"introduced":"0"}]))
                .as_deref(),
            Some("<1.2.0 || >=2.0.0 <2.1.0")
        );
        assert_eq!(
            r(json!([{"fixed":"1.0.0"},{"introduced":"1.0.0-rc.1"}])).as_deref(),
            Some(">=1.0.0-rc.1 <1.0.0")
        );
    }

    /// Code review 8.3 F170: a record too long to name in full keeps its
    /// ranges, or covers every version; never only the requested ones.
    #[test]
    fn long_records_widen() {
        let pkg = json!({ "ecosystem": "npm", "name": "lodash" });
        let versions: Vec<String> = (0..600).map(|i| format!("1.0.{i}")).collect();
        let rec = record(json!([{ "package": pkg, "versions": versions,
            "ranges": [{ "type": "SEMVER", "events": [{"introduced":"1.0.0"},{"fixed":"1.1.0"}] }] }]));
        assert_eq!(
            npm_range(&rec, "npm", "lodash").as_deref(),
            Some(">=1.0.0 <1.1.0")
        );
        let rec = record(json!([{ "package": pkg, "versions": versions }]));
        assert_eq!(npm_range(&rec, "npm", "lodash").as_deref(), Some("*"));
    }

    #[test]
    fn advisories_always_include_the_requested_versions() {
        let a = Advisory {
            body: Map::new(),
            range: Some("<4.17.21".to_owned()),
            versions: BTreeSet::from(["4.17.20".to_owned()]),
        };
        assert_eq!(a.finish()["vulnerable_versions"], "<4.17.21 || 4.17.20");
        let a = Advisory {
            body: Map::new(),
            range: None,
            versions: BTreeSet::from(["1.0.0".to_owned(), "1.0.1".to_owned()]),
        };
        assert_eq!(a.finish()["vulnerable_versions"], "1.0.0 || 1.0.1");
        // A requested version npm cannot read is left out (it would make
        // npm refuse the whole range); with nothing left, every version.
        let a = Advisory {
            body: Map::new(),
            range: None,
            versions: BTreeSet::from(["1.0.0".to_owned(), "1.0.0-".to_owned()]),
        };
        assert_eq!(a.finish()["vulnerable_versions"], "1.0.0");
        let a = Advisory {
            body: Map::new(),
            range: None,
            versions: BTreeSet::from(["latest".to_owned()]),
        };
        assert_eq!(a.finish()["vulnerable_versions"], "*");
    }

    /// Code review 8.3 F188: a not-scanned marker's range is exactly `*`,
    /// whatever the requested version; `*` absorbs any other part.
    #[test]
    fn unscanned_markers_cover_every_version() {
        for v in ["1.0.0", "1.0.0-", "latest"] {
            let a = Advisory {
                body: Map::new(),
                range: Some("*".to_owned()),
                versions: BTreeSet::from([v.to_owned()]),
            };
            assert_eq!(a.finish()["vulnerable_versions"], "*", "{v}");
        }
        let a = Advisory {
            body: Map::new(),
            range: Some("*".to_owned()),
            versions: BTreeSet::from(["1.0.0".to_owned(), "2.0.0".to_owned()]),
        };
        assert_eq!(a.finish()["vulnerable_versions"], "*");
    }

    #[test]
    fn notices_name_the_unscanned_versions() {
        let a = |n: usize| Answer {
            body: json!({}),
            unscanned: (0..n).map(|i| format!("p{i}@1.0.0")).collect(),
        };
        assert_eq!(a(0).notice(), None);
        assert_eq!(
            a(1).notice().as_deref(),
            Some(
                "OpenSeat: 1 package version without an OSV verdict here, reported as not scanned: p0@1.0.0"
            )
        );
        assert!(a(7).notice().unwrap().ends_with("p4@1.0.0, and 2 more"));
        let odd = Answer {
            body: json!({}),
            unscanned: vec!["caf\u{e9}\n@1".to_owned()],
        };
        assert!(odd.notice().unwrap().ends_with("caf@1"));
    }

    #[test]
    fn only_osv_reports_mark_an_osv_verdict() {
        let d = format!("sha256:{}", "a".repeat(64));
        let env = json!({ "report_blobs": [
            { "media_type": "application/json", "digest": format!("sha256:{}", "b".repeat(64)) },
            { "media_type": OSV_REPORT, "digest": d },
        ]});
        assert_eq!(osv_report_of(&env).map(|x| x.to_string()), Some(d));
        assert_eq!(osv_report_of(&json!({})), None);
        assert_eq!(
            osv_report_of(&json!({ "report_blobs": [{ "media_type": "x", "digest": "y" }] })),
            None
        );
    }

    fn verdict(adapter: &str, at: i64, epoch: &str, verdict: &str, osv: bool) -> Verdict {
        let report = format!("sha256:{}", "c".repeat(64));
        Verdict {
            id: registry_types::id::VerdictId::new(),
            created_at: at,
            digest: format!("sha256:{}", "d".repeat(64)).parse().unwrap(),
            adapter: adapter.to_owned(),
            adapter_version: "1".to_owned(),
            db_epoch: epoch.to_owned(),
            status: "completed".to_owned(),
            verdict: verdict.to_owned(),
            job_id: None,
            envelope: if osv {
                json!({ "report_blobs": [{ "media_type": OSV_REPORT, "digest": report }] })
            } else {
                json!({})
            },
        }
    }

    fn picked(vs: Vec<Verdict>, epochs: &Epochs) -> Vec<(String, String)> {
        osv_verdicts(vs, epochs)
            .into_iter()
            .map(|(v, _)| (v.adapter, v.verdict))
            .collect()
    }

    /// Code review 8.3 F174 (the epoch rule), F178 (ties as policy) and
    /// F179 (the latest verdict speaks for its adapter, report or not).
    #[test]
    fn the_verdict_selection_is_policys() {
        let epochs: Epochs = [("osv".to_owned(), ("1".to_owned(), "B".to_owned()))].into();
        // A late answer from old data does not replace the current one.
        let current = verdict("osv", 1_000, "B", "findings", true);
        let late = verdict("osv", 2_000, "A", "clean", true);
        assert_eq!(
            picked(vec![current, late], &epochs),
            [("osv".to_owned(), "findings".to_owned())]
        );
        // Equal times: the higher id, as policy's `max_by_key((created_at, id))`.
        let mut a = verdict("osv", 1_000, "B", "clean", true);
        let mut b = verdict("osv", 1_000, "B", "findings", true);
        if a.id > b.id {
            std::mem::swap(&mut a.id, &mut b.id);
        }
        assert!(a.id < b.id);
        assert_eq!(
            picked(vec![b.clone(), a.clone()], &epochs),
            [("osv".to_owned(), "findings".to_owned())]
        );
        assert_eq!(
            picked(vec![a, b], &epochs),
            [("osv".to_owned(), "findings".to_owned())]
        );
        // The adapter's latest keeps no OSV report: no OSV answer from it.
        let old = verdict("osv", 1_000, "B", "findings", true);
        let new = verdict("osv", 2_000, "B", "clean", false);
        assert!(picked(vec![old, new], &epochs).is_empty());
        // Another adapter's verdict is no OSV answer.
        assert!(picked(vec![verdict("stub", 1_000, "x", "clean", false)], &epochs).is_empty());
    }
}

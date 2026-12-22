//! The host's `json_api` `advisories` behaviour (E08 story 8.3 R6;
//! host-api-v1 `json_api`; E03 AD-61, AD-68): npm's bulk advisory API
//! (`POST /-/npm/v1/security/advisories/bulk`, what `npm audit` sends),
//! answered from the verdicts the registry has recorded. Nothing here
//! scans, decides or writes: an answer is a projection of stored OSV
//! verdicts of the files the view lists.
//!
//! - The request is npm's: a JSON object of package name → versions,
//!   gzip-compressed as npm sends it, or plain.
//! - An *OSV verdict* is a completed verdict whose stored envelope keeps a
//!   report of media type [`OSV_REPORT`] (the OSV adapter's, whatever name
//!   it is registered under). Per adapter its latest one counts, after the
//!   epoch rule policy uses (AD-62, `current_epoch_first`).
//! - Each finding of those verdicts is an advisory: its id, title (the
//!   finding's message), URL, severity, and `vulnerable_versions` read from
//!   the OSV record in the verdict's own report (`affected` ranges and
//!   versions of the package), always including the requested versions
//!   the verdict found affected, so a range read wrongly never makes a
//!   client drop a finding. Flagged and exempted findings are reported
//!   (a flag is an annotation, an exemption a repository's acceptance:
//!   the vulnerability is still there).
//! - A requested version with no OSV verdict here (not scanned, only a
//!   failed or erroring scan, not listed by the view, an unfetched proxy
//!   file) is never reported clean: it gets a `low` advisory
//!   [`UNSCANNED_PREFIX`]`<name>@<version>`, and the answer names those
//!   versions in an `npm-notice` header, which npm prints as a notice.
//!   `low` fails `npm audit` at its default level; `--audit-level
//!   moderate` keeps it a warning. (`info` would be npm's warning level,
//!   but npm 12's report crashes when every advisory is `info`.)
//! - A version the live view no longer lists because its current
//!   decision is quarantined is answered from that file's verdicts, so a
//!   malicious version already installed is reported as such.

use crate::Repos;
use crate::views::View;
use registry_lifecycle::Epochs;
use registry_store::{Repository, Store};
use registry_types::{DecisionState, Digest, Error, RegistryCode, RepoKind, Result};
use serde_json::{Map, Value, json};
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
/// The largest request body read (as sent, compressed or not).
pub const MAX_BODY: usize = 4 << 20;
/// The largest decoded request.
pub const MAX_DECODED: usize = 16 << 20;
/// The most package versions one request may ask about.
pub const MAX_VERSIONS: usize = 10_000;
/// The longest name or version read.
const MAX_TEXT: usize = 214;
/// The longest range text an OSV record may make (a longer one falls back
/// to the requested versions).
const MAX_RANGE: usize = 4096;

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
/// `encoding` (`Content-Encoding`: `gzip`, `identity` or none).
pub fn parse_request(
    body: &[u8],
    encoding: Option<&str>,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    if body.len() > MAX_BODY {
        return Err(too_large(MAX_BODY));
    }
    let decoded: Vec<u8> = match encoding.map(|e| e.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("identity") => body.to_vec(),
        Some("gzip") | Some("x-gzip") => {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(body)
                .take(MAX_DECODED as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|_| invalid("not a gzip stream"))?;
            if out.len() > MAX_DECODED {
                return Err(too_large(MAX_DECODED));
            }
            out
        }
        Some(_) => return Err(invalid("Content-Encoding is neither gzip nor identity")),
    };
    let v: Value = serde_json::from_slice(&decoded).map_err(|_| invalid("not JSON"))?;
    let Value::Object(obj) = v else {
        return Err(invalid("not an object of package names"));
    };
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut count = 0usize;
    for (name, versions) in obj {
        if name.is_empty() || name.len() > MAX_TEXT {
            return Err(invalid("a package name is empty or too long"));
        }
        let Value::Array(versions) = versions else {
            return Err(invalid("versions are not a list"));
        };
        let set = out.entry(name).or_default();
        for v in versions {
            let Value::String(v) = v else {
                return Err(invalid("a version is not text"));
            };
            if v.is_empty() || v.len() > MAX_TEXT {
                return Err(invalid("a version is empty or too long"));
            }
            if set.insert(v) {
                count += 1;
                if count > MAX_VERSIONS {
                    return Err(too_large(MAX_VERSIONS));
                }
            }
        }
    }
    Ok(out)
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

/// Whether `v` is a SemVer version npm's range grammar takes as is.
fn is_semver(v: &str) -> bool {
    let (core, rest) = match v.find(['-', '+']) {
        Some(i) => (&v[..i], &v[i..]),
        None => (v, ""),
    };
    let nums: Vec<&str> = core.split('.').collect();
    nums.len() == 3
        && nums
            .iter()
            .all(|n| !n.is_empty() && n.len() <= 16 && n.bytes().all(|b| b.is_ascii_digit()))
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'+')
}

/// The npm range of one OSV record for `name` in `ecosystem`: its
/// `affected[].versions` and its `ECOSYSTEM`/`SEMVER` ranges' events
/// (`introduced`, `fixed`, `last_affected`), as alternatives joined by
/// `||`. `None` when the record names nothing usable for the package
/// (another ecosystem, `GIT` ranges only, versions that are not SemVer).
pub fn npm_range(record: &Value, ecosystem: &str, name: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for a in record["affected"].as_array().into_iter().flatten() {
        let p = &a["package"];
        if p["ecosystem"].as_str() != Some(ecosystem) || p["name"].as_str() != Some(name) {
            continue;
        }
        for v in a["versions"].as_array().into_iter().flatten() {
            if let Some(v) = v.as_str().filter(|v| is_semver(v)) {
                parts.push(v.to_owned());
            }
        }
        for r in a["ranges"].as_array().into_iter().flatten() {
            if !matches!(r["type"].as_str(), Some("ECOSYSTEM") | Some("SEMVER")) {
                continue;
            }
            let mut start: Option<String> = None;
            let ok = |v: &str| v == "0" || is_semver(v);
            let lower = |s: &str| {
                if s == "0" {
                    String::new()
                } else {
                    format!(">={s} ")
                }
            };
            for e in r["events"].as_array().into_iter().flatten() {
                if let Some(i) = e["introduced"].as_str() {
                    // An open interval before another `introduced` stays
                    // open (OSV: affected from there on).
                    if let Some(s) = start.take() {
                        parts.push(if s == "0" {
                            "*".to_owned()
                        } else {
                            format!(">={s}")
                        });
                    }
                    if ok(i) {
                        start = Some(i.to_owned());
                    }
                } else if let Some(f) = e["fixed"].as_str() {
                    if let Some(s) = start.take()
                        && is_semver(f)
                    {
                        parts.push(format!("{}<{f}", lower(&s)));
                    }
                } else if let Some(l) = e["last_affected"].as_str()
                    && let Some(s) = start.take()
                    && is_semver(l)
                {
                    parts.push(format!("{}<={l}", lower(&s)));
                }
            }
            if let Some(s) = start {
                parts.push(if s == "0" {
                    "*".to_owned()
                } else {
                    format!(">={s}")
                });
            }
        }
    }
    let mut seen = BTreeSet::new();
    parts.retain(|p| seen.insert(p.clone()));
    let text = parts.join(" || ");
    (!text.is_empty() && text.len() <= MAX_RANGE).then_some(text)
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
        parts.extend(self.versions);
        let mut seen = BTreeSet::new();
        parts.retain(|p| seen.insert(p.clone()));
        let mut body = self.body;
        body.insert("vulnerable_versions".to_owned(), parts.join(" || ").into());
        Value::Object(body)
    }
}

/// A stored OSV report, parsed: its ecosystem, package name and matched
/// records by id.
struct OsvReport {
    ecosystem: String,
    name: String,
    records: HashMap<String, Value>,
}

impl<S: Store + Send + Sync> Repos<S> {
    /// The bulk advisory answer for `request` on `repo` as `view` lists
    /// it (module docs). `package_url` gives the URL a not-scanned
    /// advisory points at for a package.
    pub async fn advisories_view(
        &self,
        repo: &Repository,
        view: &View,
        request: &BTreeMap<String, BTreeSet<String>>,
        package_url: &(dyn Fn(&str) -> String + Send + Sync),
    ) -> Result<Answer> {
        let mut out = Map::new();
        let mut unscanned = Vec::new();
        let mut reports: HashMap<Digest, Option<OsvReport>> = HashMap::new();
        // Read once: the epoch rule of every verdict below.
        let epochs = self.lifecycle.epochs().await?;
        for (name, versions) in request {
            let files = self.view_files(repo, view, name).await?;
            // Read at most once per package, for its first unlisted version.
            let mut quarantined: Option<Vec<BTreeMap<String, Vec<Digest>>>> = None;
            let mut advisories: BTreeMap<String, Advisory> = BTreeMap::new();
            for version in versions {
                let mut digests: Vec<Digest> = files
                    .iter()
                    .filter(|f| &f.version == version)
                    .filter_map(|f| f.digest)
                    .collect();
                if digests.is_empty() && *view == View::Live {
                    if quarantined.is_none() {
                        quarantined = Some(self.quarantined_digests(repo, name).await?);
                    }
                    // The first member holding a quarantined file of it.
                    digests = quarantined
                        .iter()
                        .flatten()
                        .find_map(|m| m.get(version))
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
                            range: None,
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
        reports: &mut HashMap<Digest, Option<OsvReport>>,
        advisories: &mut BTreeMap<String, Advisory>,
    ) -> Result<bool> {
        let mut verdicts = self.store.verdicts_for_digest(digest).await?;
        registry_lifecycle::current_epoch_first(&mut verdicts, epochs);
        verdicts.retain(|v| v.status == "completed");
        verdicts.sort_by_key(|v| std::cmp::Reverse(v.created_at));
        let mut seen_adapter = BTreeSet::new();
        let mut scanned = false;
        for v in verdicts {
            let Some(report) = osv_report_of(&v.envelope) else {
                continue;
            };
            if !seen_adapter.insert(v.adapter.clone()) {
                continue;
            }
            if v.verdict == "error" {
                continue;
            }
            scanned = true;
            let findings = v.envelope["findings"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if findings.is_empty() {
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(e) = reports.entry(report) {
                e.insert(self.read_osv_report(report).await);
            }
            let parsed = reports.get(&report).and_then(Option::as_ref);
            for f in findings {
                let Some(id) = f["id"].as_str().filter(|i| !i.is_empty()) else {
                    continue;
                };
                let range = parsed.and_then(|r| {
                    r.records
                        .get(id)
                        .and_then(|rec| npm_range(rec, &r.ecosystem, &r.name))
                });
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

    /// The stored OSV report at `digest`, parsed; `None` when it cannot be
    /// read (the advisory's range is then its requested versions).
    async fn read_osv_report(&self, digest: Digest) -> Option<OsvReport> {
        let bytes = self.doc_bytes(digest).await.ok()?;
        let v: Value = serde_json::from_slice(&bytes).ok()?;
        let mut records = HashMap::new();
        for m in v["matches"].as_array().into_iter().flatten() {
            if let Some(id) = m["id"].as_str() {
                records.insert(id.to_owned(), m.clone());
            }
        }
        Some(OsvReport {
            ecosystem: v["ecosystem"].as_str()?.to_owned(),
            name: v["name"].as_str()?.to_owned(),
            records,
        })
    }

    /// The digests of `name`'s files, by version, whose current decision
    /// is quarantined, in the repository (for a virtual, in each member,
    /// in order): the live view lists them no more, yet a client that
    /// installed one is told what it holds.
    async fn quarantined_digests(
        &self,
        repo: &Repository,
        name: &str,
    ) -> Result<Vec<BTreeMap<String, Vec<Digest>>>> {
        let repos: Vec<Repository> = if repo.kind == RepoKind::Virtual {
            self.members(repo)
                .await?
                .into_iter()
                .map(|m| m.repo)
                .collect()
        } else {
            vec![repo.clone()]
        };
        let mut all = Vec::new();
        for r in repos {
            let mut out: BTreeMap<String, Vec<Digest>> = BTreeMap::new();
            let mut after = None;
            loop {
                let page = self
                    .store
                    .list_decisions(
                        r.id,
                        Some(name),
                        Some(DecisionState::Quarantined),
                        after,
                        200,
                    )
                    .await?;
                let Some(last) = page.last() else { break };
                after = Some(last.id);
                for d in page.iter().filter(|d| d.current) {
                    if let Some(a) = self.store.artifact(d.artifact_id).await? {
                        out.entry(d.version.clone()).or_default().push(a.digest);
                    }
                }
            }
            all.push(out);
        }
        Ok(all)
    }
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

    #[test]
    fn requests_are_read_gzip_or_plain_and_bounded() {
        let body = br#"{"lodash":["4.17.20","4.17.21","4.17.20"],"@acme/utils":["1.0.0"]}"#;
        let plain = parse_request(body, None).unwrap();
        assert_eq!(plain["lodash"].len(), 2);
        assert_eq!(parse_request(&gz(body), Some("gzip")).unwrap(), plain);
        assert_eq!(parse_request(body, Some("identity")).unwrap(), plain);
        let code = |r: Result<_>| r.unwrap_err().code;
        assert_eq!(
            code(parse_request(body, Some("br"))),
            RegistryCode::RequestInvalid
        );
        assert_eq!(
            code(parse_request(body, Some("gzip"))),
            RegistryCode::RequestInvalid
        );
        assert_eq!(
            code(parse_request(b"[]", None)),
            RegistryCode::RequestInvalid
        );
        assert_eq!(
            code(parse_request(br#"{"a":"1"}"#, None)),
            RegistryCode::RequestInvalid
        );
        assert_eq!(
            code(parse_request(br#"{"a":[1]}"#, None)),
            RegistryCode::RequestInvalid
        );
        assert_eq!(
            code(parse_request(br#"{"":["1"]}"#, None)),
            RegistryCode::RequestInvalid
        );
        assert_eq!(
            code(parse_request(&vec![b' '; MAX_BODY + 1], None)),
            RegistryCode::RequestTooLarge
        );
        let many: Map<String, Value> = (0..=MAX_VERSIONS)
            .map(|i| (format!("p{i}"), json!(["1.0.0"])))
            .collect();
        let many = serde_json::to_vec(&Value::Object(many)).unwrap();
        assert_eq!(
            code(parse_request(&many, None)),
            RegistryCode::RequestTooLarge
        );
        // A gzip bomb stops at the decoded limit.
        let bomb = gz(&vec![b' '; MAX_DECODED + 10]);
        assert!(bomb.len() < MAX_BODY);
        assert_eq!(
            code(parse_request(&bomb, Some("gzip"))),
            RegistryCode::RequestTooLarge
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

    fn record(affected: Value) -> Value {
        json!({ "id": "GHSA-1", "affected": affected })
    }

    #[test]
    fn osv_ranges_become_npm_ranges() {
        let pkg = json!({ "ecosystem": "npm", "name": "lodash" });
        let r = |events: Value| {
            npm_range(
                &record(
                    json!([{ "package": pkg, "ranges": [{ "type": "SEMVER", "events": events }] }]),
                ),
                "npm",
                "lodash",
            )
        };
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
        // Not SemVer: no range (the requested versions stand).
        assert_eq!(r(json!([{"introduced":"0"},{"fixed":"4.17 beta"}])), None);
        // Explicit versions; other packages, ecosystems and GIT ranges ignored.
        let rec = record(json!([
            { "package": pkg, "versions": ["1.0.0", "1.0.1", "not a version"] },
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
}

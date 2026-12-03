//! A local copy of OSV data (osv.dev ecosystem dumps and the
//! ossf/malicious-packages `osv/` tree share the OSV schema): every
//! `*.json` file under a directory, indexed by (ecosystem, package name).
//! Lookups never leave the host; only feed refreshes do (egress
//! `metadata`).

use registry_worker_kit::envelope::{Finding, FindingKind, Severity};
use serde_json::{Map, Value};
use sha2::Digest as _;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Files larger than this are not read (a feed is many small entries).
const MAX_ENTRY_BYTES: u64 = 16 << 20;

/// One affected range (OSV `affected[].ranges[]`, types `ECOSYSTEM` and
/// `SEMVER`; `GIT` ranges name commits and are ignored).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
}

/// One advisory's entry for one package.
#[derive(Clone, Debug)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    /// From the malicious-packages feed (a `MAL-` id or its origins).
    pub malicious: bool,
    pub severity: Severity,
    versions: Vec<String>,
    /// Each range's events in version order (OSV evaluates them sorted).
    ranges: Vec<Vec<Event>>,
    pub fixed: Vec<String>,
    /// The entry as read, for the raw report (one copy shared by every
    /// package the entry affects).
    pub raw: Arc<Value>,
}

impl Event {
    fn version(&self) -> &str {
        match self {
            Event::Introduced(v) | Event::Fixed(v) | Event::LastAffected(v) => v,
        }
    }
}

/// Sorts a range's events by version, as the OSV schema evaluates them
/// (`introduced: "0"` is the lowest version; at equal versions an
/// `introduced` comes first).
fn sorted(mut events: Vec<Event>) -> Vec<Event> {
    events.sort_by(|a, b| {
        let zero = |e: &Event| matches!(e, Event::Introduced(v) if v == "0");
        match (zero(a), zero(b)) {
            (true, true) => std::cmp::Ordering::Equal,
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => compare(a.version(), b.version()).then_with(|| {
                let rank = |e: &Event| match e {
                    Event::Introduced(_) => 0,
                    Event::LastAffected(_) => 1,
                    Event::Fixed(_) => 2,
                };
                rank(a).cmp(&rank(b))
            }),
        }
    });
    events
}

impl Advisory {
    /// Whether `version` is affected.
    pub fn affects(&self, version: &str) -> bool {
        if self.versions.iter().any(|v| v == version) {
            return true;
        }
        self.ranges.iter().any(|events| {
            let mut affected = false;
            for e in events {
                match e {
                    Event::Introduced(i) => {
                        if i == "0" || compare(version, i).is_ge() {
                            affected = true;
                        }
                    }
                    Event::Fixed(f) => {
                        if compare(version, f).is_ge() {
                            affected = false;
                        }
                    }
                    Event::LastAffected(l) => {
                        if compare(version, l).is_gt() {
                            affected = false;
                        }
                    }
                }
            }
            affected
        })
    }

    /// The envelope finding for this advisory on `package@version`.
    pub fn finding(&self, package: &str, version: &str) -> Finding {
        let message = if self.summary.is_empty() {
            if self.malicious {
                "listed as a malicious package".to_owned()
            } else {
                "listed as vulnerable".to_owned()
            }
        } else {
            self.summary.chars().take(2000).collect()
        };
        Finding {
            id: self.id.chars().take(200).collect(),
            aliases: self.aliases.clone(),
            kind: if self.malicious {
                FindingKind::Malware
            } else {
                FindingKind::Vuln
            },
            severity: self.severity,
            cvss: None,
            location: Some(format!("{package}@{version}")),
            message,
            fixed_in: self.fixed.clone(),
            url: Some(format!("https://osv.dev/vulnerability/{}", self.id)),
            stage: None,
            extra: Map::new(),
        }
    }
}

/// Compares two versions token by token: digit runs numerically, other
/// runs as text (case-insensitive); build metadata after `+` is ignored.
/// Where one version ends, missing numbers count as zero (`1.0 = 1.0.0`,
/// `1.0 < 1.0.1`), a pre-release word sorts before the release
/// (`1.0.0-rc1 < 1.0.0`, `1.0rc1 < 1.0`) and a post-release word after it
/// (`1.0.post1 > 1.0`). A generic order, right for SemVer, PEP 440's
/// common forms and dotted versions; explicit `versions` lists are matched
/// exactly.
pub fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn tokens(s: &str) -> Vec<(bool, String)> {
        let s = s.split('+').next().unwrap_or(s);
        let mut out: Vec<(bool, String)> = Vec::new();
        for c in s.chars() {
            if !c.is_ascii_alphanumeric() {
                out.push((false, String::new()));
                continue;
            }
            let digit = c.is_ascii_digit();
            let c = c.to_ascii_lowercase();
            match out.last_mut() {
                Some((d, t)) if !t.is_empty() && *d == digit => t.push(c),
                Some((d, t)) if t.is_empty() => {
                    *d = digit;
                    t.push(c);
                }
                _ => out.push((digit, c.to_string())),
            }
        }
        out.retain(|(_, t)| !t.is_empty());
        out
    }
    /// How a version that ended compares with the rest of the other one.
    fn ended(rest: &[(bool, String)]) -> Ordering {
        for (digit, t) in rest {
            if *digit {
                if t.trim_start_matches('0').is_empty() {
                    continue;
                }
                return Ordering::Less;
            }
            return if matches!(
                t.as_str(),
                "post" | "p" | "pl" | "patch" | "r" | "rev" | "sp"
            ) {
                Ordering::Less
            } else {
                // A pre-release (alpha, beta, rc, dev, …) of the release
                // that ended here.
                Ordering::Greater
            };
        }
        Ordering::Equal
    }
    let (ta, tb) = (tokens(a), tokens(b));
    for i in 0..ta.len().max(tb.len()) {
        let ord = match (ta.get(i), tb.get(i)) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => return ended(&tb[i..]),
            (Some(_), None) => return ended(&ta[i..]).reverse(),
            (Some((true, x)), Some((true, y))) => {
                let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                x.len().cmp(&y.len()).then_with(|| x.cmp(y))
            }
            // A number sorts after text (1.0rc1 < 1.0.1).
            (Some((true, _)), Some((false, _))) => Ordering::Greater,
            (Some((false, _)), Some((true, _))) => Ordering::Less,
            (Some((false, x)), Some((false, y))) => x.cmp(y),
        };
        if ord.is_ne() {
            return ord;
        }
    }
    Ordering::Equal
}

/// A package name as its ecosystem compares names: PyPI's normal form
/// (PEP 503), NuGet and Packagist case-insensitively, others as written.
pub fn normalise(ecosystem: &str, name: &str) -> String {
    if ecosystem == "PyPI" {
        let mut out = String::new();
        let mut sep = false;
        for c in name.chars() {
            if matches!(c, '-' | '_' | '.') {
                sep = true;
                continue;
            }
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.extend(c.to_lowercase());
        }
        out
    } else if matches!(ecosystem, "NuGet" | "Packagist") {
        name.to_lowercase()
    } else {
        name.to_owned()
    }
}

fn severity_of(entry: &Value, malicious: bool) -> Severity {
    if malicious {
        return Severity::Critical;
    }
    let word = entry["database_specific"]["severity"]
        .as_str()
        .or_else(|| {
            entry["affected"]
                .as_array()
                .into_iter()
                .flatten()
                .find_map(|a| a["ecosystem_specific"]["severity"].as_str())
        })
        .unwrap_or("")
        .to_ascii_lowercase();
    match word.as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "moderate" | "medium" => Severity::Medium,
        "low" => Severity::Low,
        // No severity word: the CVSS vectors the entry carries (OSV
        // `severity[]`, also per affected package), the highest wins
        // (story 3.2 review F8). Still `unknown` without one.
        _ => cvss_vectors(entry)
            .filter_map(|v| cvss_score(&v))
            .fold(None, |best: Option<f64>, s| {
                Some(best.map_or(s, |b| b.max(s)))
            })
            .map_or(Severity::Unknown, severity_of_score),
    }
}

/// The CVSS vectors of an OSV entry: `severity[]` and each affected
/// package's `severity[]`.
fn cvss_vectors(entry: &Value) -> impl Iterator<Item = String> + '_ {
    let top = entry["severity"].as_array().into_iter().flatten();
    let per = entry["affected"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|a| a["severity"].as_array().into_iter().flatten());
    top.chain(per)
        .filter_map(|s| s["score"].as_str())
        .map(str::to_owned)
}

/// The qualitative rating of a CVSS base score (CVSS v3.1 §5).
fn severity_of_score(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else if score > 0.0 {
        Severity::Low
    } else {
        Severity::None
    }
}

/// The base score of a CVSS v3.0/v3.1 or v2 vector; `None` for any other
/// (CVSS v4 included) or a malformed one.
pub fn cvss_score(vector: &str) -> Option<f64> {
    let v = vector.trim();
    if let Some(rest) = v
        .strip_prefix("CVSS:3.1/")
        .or_else(|| v.strip_prefix("CVSS:3.0/"))
    {
        return cvss3(rest);
    }
    if v.starts_with("CVSS:") {
        return None;
    }
    cvss2(v.trim_start_matches('(').trim_end_matches(')'))
}

fn metrics(text: &str) -> Option<std::collections::HashMap<&str, &str>> {
    let mut m = std::collections::HashMap::new();
    for part in text.split('/') {
        let (k, v) = part.split_once(':')?;
        m.insert(k, v);
    }
    Some(m)
}

fn cvss3(text: &str) -> Option<f64> {
    let m = metrics(text)?;
    let changed = match *m.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*m.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> {
        match *m.get(k)? {
            "H" => Some(0.56),
            "L" => Some(0.22),
            "N" => Some(0.0),
            _ => None,
        }
    };
    let iss = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let base = if changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    Some(roundup(base))
}

/// CVSS v3.1 Appendix A `Roundup`.
fn roundup(x: f64) -> f64 {
    let int = (x * 100_000.0).round() as i64;
    if int % 10_000 == 0 {
        int as f64 / 100_000.0
    } else {
        ((int / 10_000) + 1) as f64 / 10.0
    }
}

fn cvss2(text: &str) -> Option<f64> {
    let m = metrics(text)?;
    let av = match *m.get("AV")? {
        "L" => 0.395,
        "A" => 0.646,
        "N" => 1.0,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "H" => 0.35,
        "M" => 0.61,
        "L" => 0.71,
        _ => return None,
    };
    let au = match *m.get("Au")? {
        "M" => 0.45,
        "S" => 0.56,
        "N" => 0.704,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> {
        match *m.get(k)? {
            "N" => Some(0.0),
            "P" => Some(0.275),
            "C" => Some(0.660),
            _ => None,
        }
    };
    let impact = 10.41 * (1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?));
    let exploitability = 20.0 * av * ac * au;
    let f = if impact == 0.0 { 0.0 } else { 1.176 };
    let base = ((0.6 * impact) + (0.4 * exploitability) - 1.5) * f;
    Some((base * 10.0).round() / 10.0)
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// The data: advisories by (ecosystem, normalised name), its epoch, and
/// how recent it is.
#[derive(Clone, Debug, Default)]
pub struct OsvDb {
    by_package: HashMap<(String, String), Vec<Advisory>>,
    epoch: String,
    entries: usize,
    as_of: Option<SystemTime>,
}

impl OsvDb {
    /// No data: every lookup is clean. Its epoch says so.
    pub fn empty() -> Self {
        Self {
            by_package: HashMap::new(),
            epoch: "osv:empty".to_owned(),
            entries: 0,
            as_of: None,
        }
    }

    /// When the data was last written: the newest modification time of
    /// the files that held an entry (a feed refresh writes its files
    /// anew, so after one this is the refresh's time). `None` with no
    /// entries.
    pub fn as_of(&self) -> Option<SystemTime> {
        self.as_of
    }

    /// How old the data is at `now` ([`Self::as_of`]; zero for a time in
    /// the future). `None` with no entries.
    pub fn age_at(&self, now: SystemTime) -> Option<Duration> {
        self.as_of
            .map(|t| now.duration_since(t).unwrap_or(Duration::ZERO))
    }

    /// The data epoch (scanner-adapter.yaml `epochs`): equal strings mean
    /// the same data. A digest of every entry file's path and bytes.
    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    /// How many OSV entries were read.
    pub fn entries(&self) -> usize {
        self.entries
    }

    /// Reads every `*.json` under `dir` (directories whose name starts
    /// with `.` are skipped: they hold a refresh in progress). A file that
    /// is not an OSV entry, or a withdrawn one, is skipped. A missing
    /// directory is an empty database.
    pub fn load(dir: &Path) -> Result<OsvDb, String> {
        let mut files = Vec::new();
        collect(dir, &mut files)?;
        files.sort();
        let mut hasher = sha2::Sha256::new();
        let mut db = OsvDb::default();
        for path in &files {
            let rel = path.strip_prefix(dir).unwrap_or(path);
            let bytes =
                std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
            hasher.update(rel.to_string_lossy().as_bytes());
            hasher.update([0]);
            hasher.update(sha2::Sha256::digest(&bytes));
            let Ok(entry) = serde_json::from_slice::<Value>(&bytes) else {
                tracing::debug!(file = %path.display(), "not JSON; skipped");
                continue;
            };
            // A dump file may hold one entry or an array of them.
            let list = match entry {
                Value::Array(a) => a,
                one => vec![one],
            };
            let before = db.entries;
            for e in list {
                if db.add(e) {
                    db.entries += 1;
                }
            }
            if db.entries > before
                && let Ok(t) = std::fs::metadata(path).and_then(|m| m.modified())
            {
                db.as_of = Some(db.as_of.map_or(t, |a| a.max(t)));
            }
        }
        db.epoch = if db.entries == 0 {
            "osv:empty".to_owned()
        } else {
            format!(
                "osv:{}:{}",
                &hex::encode(hasher.finalize())[..16],
                db.entries
            )
        };
        Ok(db)
    }

    /// Indexes one OSV entry; `false` when it is not one (or withdrawn).
    fn add(&mut self, entry: Value) -> bool {
        let Some(id) = entry["id"].as_str().map(str::to_owned) else {
            return false;
        };
        if entry.get("withdrawn").is_some_and(|w| !w.is_null()) {
            return false;
        }
        let Some(affected) = entry["affected"].as_array().cloned() else {
            return false;
        };
        let origins = |v: &Value| v["database_specific"]["malicious-packages-origins"].is_array();
        let malicious = id.starts_with("MAL-") || origins(&entry) || affected.iter().any(origins);
        let severity = severity_of(&entry, malicious);
        let summary = entry["summary"]
            .as_str()
            .or_else(|| entry["details"].as_str())
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("")
            .to_owned();
        let raw = Arc::new(entry.clone());
        let mut any = false;
        for a in &affected {
            let (Some(eco), Some(name)) = (
                a["package"]["ecosystem"].as_str(),
                a["package"]["name"].as_str(),
            ) else {
                continue;
            };
            // `PyPI:3.11`-style suffixes name a release line; the base
            // ecosystem is what packages are filed under.
            let eco = eco.split(':').next().unwrap_or(eco).to_owned();
            let mut ranges = Vec::new();
            let mut fixed = Vec::new();
            for r in a["ranges"].as_array().into_iter().flatten() {
                if !matches!(r["type"].as_str(), Some("ECOSYSTEM" | "SEMVER")) {
                    continue;
                }
                let mut events = Vec::new();
                for ev in r["events"].as_array().into_iter().flatten() {
                    if let Some(v) = ev["introduced"].as_str() {
                        events.push(Event::Introduced(v.to_owned()));
                    } else if let Some(v) = ev["fixed"].as_str() {
                        fixed.push(v.to_owned());
                        events.push(Event::Fixed(v.to_owned()));
                    } else if let Some(v) = ev["last_affected"].as_str() {
                        events.push(Event::LastAffected(v.to_owned()));
                    }
                }
                ranges.push(sorted(events));
            }
            let adv = Advisory {
                id: id.clone(),
                aliases: texts(&entry["aliases"]),
                summary: summary.clone(),
                malicious,
                severity,
                versions: texts(&a["versions"]),
                ranges,
                fixed,
                raw: raw.clone(),
            };
            let key = (eco.clone(), normalise(&eco, name));
            self.by_package.entry(key).or_default().push(adv);
            any = true;
        }
        any
    }

    /// The advisories affecting `name@version` in `ecosystem`, one per id,
    /// in id order.
    pub fn matches(&self, ecosystem: &str, name: &str, version: &str) -> Vec<&Advisory> {
        let key = (ecosystem.to_owned(), normalise(ecosystem, name));
        let mut by_id: BTreeMap<&str, &Advisory> = BTreeMap::new();
        for a in self.by_package.get(&key).into_iter().flatten() {
            if a.affects(version) {
                by_id.entry(a.id.as_str()).or_insert(a);
            }
        }
        by_id.into_values().collect()
    }
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let read = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("reading {}: {e}", dir.display())),
    };
    for e in read {
        let e = e.map_err(|e| format!("reading {}: {e}", dir.display()))?;
        let name = e.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let path = e.path();
        let meta = e
            .metadata()
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        if meta.is_dir() {
            collect(&path, out)?;
        } else if path.extension().is_some_and(|x| x == "json") && meta.len() <= MAX_ENTRY_BYTES {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Story 3.2 review F8: CVSS vectors map to a severity.
    #[test]
    fn cvss_vectors_map_to_severities() {
        let score = |v: &str| cvss_score(v).unwrap();
        assert_eq!(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
        assert_eq!(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"), 5.4);
        assert_eq!(score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"), 3.3);
        assert_eq!(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1);
        assert_eq!(score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0);
        assert_eq!(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0);
        assert_eq!(score("AV:N/AC:L/Au:N/C:P/I:P/A:P"), 7.5);
        assert_eq!(
            cvss_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"),
            None
        );
        assert_eq!(cvss_score("CVSS:3.1/AV:X"), None);
        let entry = |sev: Value| json!({ "id": "GHSA-1", "severity": sev });
        assert_eq!(
            severity_of(
                &entry(
                    json!([{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }])
                ),
                false
            ),
            Severity::Critical
        );
        assert_eq!(
            severity_of(
                &json!({ "affected": [{ "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N" }] }] }),
                false
            ),
            Severity::Medium
        );
        // A severity word wins; without either, unknown.
        assert_eq!(
            severity_of(
                &json!({ "database_specific": { "severity": "LOW" }, "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] }),
                false
            ),
            Severity::Low
        );
        assert_eq!(severity_of(&json!({}), false), Severity::Unknown);
    }
    use serde_json::json;

    fn write(dir: &Path, name: &str, v: &Value) {
        std::fs::write(dir.join(name), serde_json::to_vec(v).unwrap()).unwrap();
    }

    #[test]
    fn versions_compare_token_by_token() {
        use std::cmp::Ordering::*;
        assert_eq!(compare("1.10", "1.9"), Greater);
        assert_eq!(compare("1.0", "1.0.1"), Less);
        assert_eq!(compare("2.0", "2.0"), Equal);
        assert_eq!(compare("1.0rc1", "1.0.1"), Less);
        assert_eq!(compare("01.2", "1.2"), Equal);
        // Review F3: missing numbers are zeros; pre-releases come before
        // their release, post-releases after; build metadata is ignored.
        assert_eq!(compare("1.0", "1.0.0"), Equal);
        assert_eq!(compare("1.0.0", "1.0"), Equal);
        assert_eq!(compare("1.0.0-rc1", "1.0.0"), Less);
        assert_eq!(compare("1.0.0", "1.0.0-beta.1"), Greater);
        assert_eq!(compare("1.0rc1", "1.0"), Less);
        assert_eq!(compare("1.0.0-alpha", "1.0.0-beta"), Less);
        assert_eq!(compare("1.0.post1", "1.0"), Greater);
        assert_eq!(compare("1.0.0+build.5", "1.0.0"), Equal);
        assert_eq!(compare("1.0.0-RC1", "1.0.0-rc1"), Equal);
    }

    /// Review F3, F4, F24: `last_affected`, several introduced/fixed pairs,
    /// events listed out of order, pre-releases and equal versions written
    /// differently all decide as the OSV schema evaluates them.
    #[test]
    fn ranges_evaluate_in_version_order() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "LA.json",
            &json!({ "id": "GHSA-la", "affected": [{ "package": { "ecosystem": "npm", "name": "la" },
                "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "1.0" }, { "last_affected": "1.4" }] }] }] }),
        );
        write(
            dir.path(),
            "PAIRS.json",
            &json!({ "id": "GHSA-pairs", "affected": [{ "package": { "ecosystem": "npm", "name": "pairs" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [
                    // Out of order on purpose: OSV sorts before evaluating.
                    { "fixed": "2.5" }, { "introduced": "2.0" }, { "fixed": "1.0" }, { "introduced": "0" }
                ] }] }] }),
        );
        write(
            dir.path(),
            "PRE.json",
            &json!({ "id": "GHSA-pre", "affected": [{ "package": { "ecosystem": "npm", "name": "pre" },
                "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0.9.0" }, { "fixed": "1.0.0" }] }] }] }),
        );
        let db = OsvDb::load(dir.path()).unwrap();
        let hit = |p: &str, v: &str| !db.matches("npm", p, v).is_empty();
        assert!(hit("la", "1.4"), "last_affected is affected");
        assert!(hit("la", "1.4.0"), "equal versions written differently");
        assert!(!hit("la", "1.4.1"));
        assert!(!hit("la", "0.9"));
        assert!(hit("pairs", "0.5"));
        assert!(!hit("pairs", "1.5"), "between the pairs");
        assert!(hit("pairs", "2.1"), "re-introduced");
        assert!(!hit("pairs", "2.5"));
        assert!(hit("pre", "1.0.0-rc1"), "a pre-release precedes the fix");
        assert!(!hit("pre", "1.0.0"));
        assert!(!hit("pre", "1.0"), "1.0 is 1.0.0, the fixed version");
    }

    #[test]
    fn entries_match_by_versions_and_ranges() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "MAL-1.json",
            &json!({
                "id": "MAL-2026-1", "summary": "Malicious code in evil (PyPI)",
                "affected": [{ "package": { "ecosystem": "PyPI", "name": "Evil_Pkg" },
                    "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }]
            }),
        );
        write(
            dir.path(),
            "GHSA.json",
            &json!({
                "id": "GHSA-xxxx", "aliases": ["CVE-2026-1"], "summary": "bad parse",
                "database_specific": { "severity": "MODERATE" },
                "affected": [{ "package": { "ecosystem": "npm", "name": "lib" },
                    "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "1.0.0" }, { "fixed": "1.2.0" }] }],
                    "versions": ["0.9.0"] }]
            }),
        );
        write(
            dir.path(),
            "withdrawn.json",
            &json!({ "id": "W-1", "withdrawn": "2026-01-01T00:00:00Z",
                "affected": [{ "package": { "ecosystem": "npm", "name": "lib" }, "versions": ["5.0.0"] }] }),
        );
        std::fs::write(dir.path().join("notes.json"), b"not json").unwrap();
        let db = OsvDb::load(dir.path()).unwrap();
        assert_eq!(db.entries(), 2);
        assert!(db.epoch().starts_with("osv:") && db.epoch().ends_with(":2"));
        let m = db.matches("PyPI", "evil-pkg", "3.1");
        assert_eq!(m.len(), 1);
        assert!(m[0].malicious);
        assert_eq!(m[0].finding("evil-pkg", "3.1").kind, FindingKind::Malware);
        assert_eq!(db.matches("npm", "lib", "1.1.5").len(), 1);
        assert!(db.matches("npm", "lib", "1.2.0").is_empty(), "fixed");
        assert_eq!(db.matches("npm", "lib", "0.9.0").len(), 1, "listed");
        assert!(db.matches("npm", "lib", "5.0.0").is_empty(), "withdrawn");
        // Review F9: NuGet and Packagist names match case-insensitively.
        write(
            dir.path(),
            "NUGET.json",
            &json!({ "id": "GHSA-nu", "affected": [{ "package": { "ecosystem": "NuGet", "name": "Evil.Package" }, "versions": ["1.0.0"] }] }),
        );
        let nu = OsvDb::load(dir.path()).unwrap();
        assert_eq!(nu.matches("NuGet", "evil.package", "1.0.0").len(), 1);
        std::fs::remove_file(dir.path().join("NUGET.json")).unwrap();
        let f = db.matches("npm", "lib", "1.0.0")[0].finding("lib", "1.0.0");
        assert_eq!((f.kind, f.severity), (FindingKind::Vuln, Severity::Medium));
        assert_eq!(f.fixed_in, ["1.2.0"]);
        // The epoch follows the data.
        let again = OsvDb::load(dir.path()).unwrap();
        assert_eq!(again.epoch(), db.epoch());
        write(
            dir.path(),
            "more.json",
            &json!({ "id": "MAL-2", "affected": [{ "package": { "ecosystem": "npm", "name": "x" }, "versions": ["1"] }] }),
        );
        assert_ne!(OsvDb::load(dir.path()).unwrap().epoch(), db.epoch());
        assert_eq!(
            OsvDb::load(&dir.path().join("missing")).unwrap().epoch(),
            "osv:empty"
        );
    }

    /// Review F14: the data's age is that of its newest entry file; files
    /// holding no entry do not count, and no entries means no age.
    #[test]
    fn the_data_knows_its_age() {
        let dir = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        assert_eq!(OsvDb::load(dir.path()).unwrap().age_at(now), None);
        let entry = |id: &str| json!({ "id": id, "affected": [{ "package": { "ecosystem": "npm", "name": "x" }, "versions": ["1"] }] });
        write(dir.path(), "old.json", &entry("MAL-old"));
        write(dir.path(), "newer.json", &entry("MAL-newer"));
        write(dir.path(), "junk.json", &json!({ "not": "osv" }));
        let set = |name: &str, ago: u64| {
            std::fs::File::options()
                .write(true)
                .open(dir.path().join(name))
                .unwrap()
                .set_modified(now - Duration::from_secs(ago))
                .unwrap();
        };
        set("old.json", 7200);
        set("newer.json", 3600);
        set("junk.json", 10);
        let db = OsvDb::load(dir.path()).unwrap();
        assert_eq!(db.age_at(now), Some(Duration::from_secs(3600)));
        assert_eq!(
            db.age_at(now - Duration::from_secs(7200)),
            Some(Duration::ZERO)
        );
    }
}

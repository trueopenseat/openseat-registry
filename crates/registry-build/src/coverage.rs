//! The coverage report (E06 story 6.3, R7; OKR-2): per enabled target and
//! R minor, the share of the top-N CRAN packages plus their dependency
//! closure that have a binary, and why each of the others has none.
//!
//! The denominator comes from an imported, dated snapshot, never from the
//! network: a ranking (story 6.2's top-list shape, a cranlogs export, with
//! `# source:` and `# date:` header lines) and a CRAN `PACKAGES` file
//! recorded with it, from which the closure (`Depends`, `Imports`,
//! `LinkingTo`; base and recommended packages excluded) is computed. Names
//! the index does not hold (archived, or another repository's) are listed
//! and not counted.

use crate::deps;
use crate::failure::{self, Class};
use registry_eco_r::{compare_r_versions, dcf, is_name};
use registry_store::{BuildState, BuildSubject, BuildTriage};
use registry_types::{JobState, Millis};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// OKR-2 Passable: at least this share on the reference target.
pub const PASSABLE: f64 = 0.85;
/// The PRD counter-metric: untriaged failures below this share of
/// attempted builds.
pub const UNTRIAGED_MAX: f64 = 0.03;
/// How many covered binaries the install sample names (story high-risk
/// check: install each on a clean container).
pub const SAMPLE: usize = 50;

/// An imported ranking snapshot and the package index recorded with it.
#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    /// Where the ranking comes from (`# source:`).
    pub source: String,
    /// The snapshot's date, `YYYY-MM-DD` (`# date:`).
    pub date: String,
    /// The ranked names, most downloaded first.
    pub ranking: Vec<String>,
    /// Each indexed package's version and the packages it needs.
    pub index: BTreeMap<String, (String, Vec<String>)>,
}

impl Snapshot {
    /// Parses a ranking and a `PACKAGES` index.
    pub fn parse(ranking: &str, packages: &str) -> Result<Self, String> {
        let header = |field: &str| {
            ranking.lines().find_map(|l| {
                let l = l.trim().strip_prefix('#')?.trim();
                let (k, v) = l.split_once(':')?;
                (k.trim() == field)
                    .then(|| v.trim().to_owned())
                    .filter(|v| !v.is_empty())
            })
        };
        let source = header("source").ok_or("the ranking names no `# source:`")?;
        let date = header("date").ok_or("the ranking names no `# date:`")?;
        if registry_types::time::parse_utc_date(&date).is_none() {
            return Err(format!("the ranking's date {date:?} is not YYYY-MM-DD"));
        }
        let ranking = registry_repo::proxy::parse_top_list(ranking, |n| {
            is_name(n).then(|| n.to_owned())
        });
        if ranking.is_empty() {
            return Err("the ranking names no package".into());
        }
        let paragraphs = dcf::parse(packages)
            .map_err(|e| format!("PACKAGES line {}: {}", e.line, e.problem))?;
        let mut index = BTreeMap::new();
        for p in paragraphs {
            let (Some(name), Some(version)) = (p.get("Package"), p.get("Version")) else {
                continue;
            };
            let fields: serde_json::Map<String, Value> = deps::FIELDS
                .iter()
                .filter_map(|f| p.get(*f).map(|v| ((*f).to_owned(), Value::from(v.clone()))))
                .collect();
            let needs = deps::needed(&Value::Object(fields));
            index.insert(name.clone(), (version.clone(), needs));
        }
        if index.is_empty() {
            return Err("PACKAGES holds no package".into());
        }
        Ok(Self {
            source,
            date,
            ranking,
            index,
        })
    }

    /// Reads and parses the two files.
    pub fn load(ranking: &std::path::Path, packages: &std::path::Path) -> Result<Self, String> {
        let read = |p: &std::path::Path| {
            std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
        };
        Self::parse(&read(ranking)?, &read(packages)?)
    }

    /// The top `top` ranked names and their closure.
    pub fn closure(&self, top: usize) -> Closure {
        let ranked: Vec<String> = self.ranking.iter().take(top).cloned().collect();
        let mut packages = BTreeSet::new();
        let mut outside = BTreeSet::new();
        let mut queue: VecDeque<String> = ranked.iter().cloned().collect();
        while let Some(n) = queue.pop_front() {
            if deps::built_in(&n) || packages.contains(&n) || outside.contains(&n) {
                continue;
            }
            match self.index.get(&n) {
                Some((_, needs)) => {
                    packages.insert(n);
                    queue.extend(needs.iter().cloned());
                }
                None => {
                    outside.insert(n);
                }
            }
        }
        Closure {
            ranked,
            packages,
            outside,
        }
    }
}

/// The packages a report counts.
#[derive(Clone, Debug, PartialEq)]
pub struct Closure {
    /// The top N, as ranked.
    pub ranked: Vec<String>,
    /// The top N and everything they need, among the indexed packages.
    pub packages: BTreeSet<String>,
    /// Names reached that the index does not hold (not counted).
    pub outside: BTreeSet<String>,
}

/// `[build.coverage]` as the server loaded it.
#[derive(Clone, Debug, PartialEq)]
pub struct Coverage {
    pub snapshot: Snapshot,
    /// N of the top N (default 5,000).
    pub top: usize,
    /// The files it was read from (shown in the report).
    pub ranking_file: String,
    pub packages_file: String,
}

/// Why a package of the closure has no binary on a target and R minor.
#[derive(Clone, Debug, PartialEq)]
pub struct Missing {
    pub package: String,
    /// `failed`, `blocked_by`, `built_with_other_dependencies`,
    /// `not_yet_built`.
    pub reason: &'static str,
    pub detail: Value,
}

/// One target and R minor of a report.
#[derive(Clone, Debug, PartialEq)]
pub struct MinorReport {
    pub r_minor: String,
    /// The newest R minor released as of the report that the target
    /// builds (OKR-2 is judged on it).
    pub current: bool,
    pub packages: usize,
    pub covered: usize,
    pub missing: Vec<Missing>,
    /// Up to [`SAMPLE`] covered packages `(package, version)`, a stable
    /// pseudo-random pick for the snapshot's date: the install sample.
    pub sample: Vec<(String, String)>,
}

impl MinorReport {
    pub fn share(&self) -> f64 {
        if self.packages == 0 {
            0.0
        } else {
            self.covered as f64 / self.packages as f64
        }
    }

    fn by_reason(&self) -> BTreeMap<&'static str, usize> {
        let mut m = BTreeMap::new();
        for r in [
            "failed",
            "blocked_by",
            "built_with_other_dependencies",
            "not_yet_built",
        ] {
            m.insert(r, 0);
        }
        for x in &self.missing {
            *m.entry(x.reason).or_default() += 1;
        }
        m
    }
}

/// One target of a report.
#[derive(Clone, Debug, PartialEq)]
pub struct TargetReport {
    pub target: String,
    pub minors: Vec<MinorReport>,
    pub failures: failure::Stats,
}

/// A coverage report.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub generated_at: Millis,
    pub source: String,
    pub date: String,
    pub top: usize,
    pub ranking_file: String,
    pub packages_file: String,
    pub closure: Closure,
    pub targets: Vec<TargetReport>,
}

/// What the report reads of one target: its build subjects and triages,
/// and the published binaries `(package, version, r_minor)`.
pub struct TargetState<'a> {
    pub target: &'a str,
    pub minors: Vec<String>,
    pub current: Option<String>,
    pub subjects: &'a [BuildSubject],
    pub triages: &'a [BuildTriage],
    pub binaries: &'a [(String, String, String)],
}

/// The pick of the install sample: stable for a date, spread over names.
fn sample_rank(date: &str, package: &str) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(date.as_bytes());
    h.update(b":");
    h.update(package.as_bytes());
    h.finalize().to_vec()
}

/// Why `package` has no binary, from its newest version's build subject.
fn missing(package: &str, subjects: &[&BuildSubject]) -> Missing {
    let Some(s) = subjects.iter().copied().max_by(|a, b| {
        compare_r_versions(&a.version, &b.version).then(
            a.key_updated_at
                .or(a.finished_at)
                .cmp(&b.key_updated_at.or(b.finished_at)),
        )
    }) else {
        return Missing {
            package: package.to_owned(),
            reason: "not_yet_built",
            detail: json!({ "job": "none" }),
        };
    };
    let base = |extra: Value| {
        let mut d = json!({ "version": s.version, "cache_key": s.cache_key });
        if let (Some(o), Value::Object(e)) = (d.as_object_mut(), extra) {
            o.extend(e);
        }
        d
    };
    if s.key_state == Some(BuildState::Built) {
        // Story 6.2 review F246: built, but published nowhere (its
        // dependencies differ where the source is, or a file name holds
        // another binary).
        return Missing {
            package: package.to_owned(),
            reason: "built_with_other_dependencies",
            detail: base(json!({})),
        };
    }
    if let Some(f) = failure::failure_of(s) {
        if f.class == Class::DependencyBlocked && !f.attempted {
            return Missing {
                package: package.to_owned(),
                reason: "blocked_by",
                detail: base(json!({ "failure_id": f.id.to_string(), "blocked_by": f.blocked_by })),
            };
        }
        return Missing {
            package: package.to_owned(),
            reason: "failed",
            detail: base(json!({
                "failure_id": f.id.to_string(),
                "class": f.class.as_str(),
                "rule": f.rule,
                "retries": f.retries,
            })),
        };
    }
    let job = match (s.job_state, s.parked) {
        (Some(JobState::Queued), true) => "parked",
        (Some(JobState::Queued), false) => "queued",
        (Some(JobState::Leased), _) => "building",
        (Some(JobState::Failed), _) => "retrying",
        (Some(JobState::Dead), _) => "planned_again",
        (Some(JobState::Done), _) => "done",
        (None, _) => "none",
    };
    Missing {
        package: package.to_owned(),
        reason: "not_yet_built",
        detail: base(json!({ "job": job })),
    }
}

/// A target's part of the report.
pub fn target_report(c: &Coverage, closure: &Closure, t: &TargetState<'_>) -> TargetReport {
    let failures = failure::failures(t.subjects, t.triages);
    let stats = failure::Stats::of(t.subjects, &failures);
    let mut minors = Vec::new();
    for minor in &t.minors {
        let covered: BTreeMap<&str, &str> = t
            .binaries
            .iter()
            .filter(|(_, _, m)| m == minor)
            .map(|(p, v, _)| (p.as_str(), v.as_str()))
            .collect();
        let mut by_package: BTreeMap<&str, Vec<&BuildSubject>> = BTreeMap::new();
        for s in t.subjects.iter().filter(|s| &s.r_minor == minor) {
            by_package.entry(s.package.as_str()).or_default().push(s);
        }
        let mut report = MinorReport {
            r_minor: minor.clone(),
            current: t.current.as_deref() == Some(minor.as_str()),
            packages: closure.packages.len(),
            covered: 0,
            missing: Vec::new(),
            sample: Vec::new(),
        };
        let mut sample: Vec<(Vec<u8>, String, String)> = Vec::new();
        for p in &closure.packages {
            match covered.get(p.as_str()) {
                Some(v) => {
                    report.covered += 1;
                    sample.push((
                        sample_rank(&c.snapshot.date, p),
                        p.clone(),
                        (*v).to_owned(),
                    ));
                }
                None => report.missing.push(missing(
                    p,
                    by_package.get(p.as_str()).map_or(&[][..], Vec::as_slice),
                )),
            }
        }
        sample.sort();
        report.sample = sample
            .into_iter()
            .take(SAMPLE)
            .map(|(_, p, v)| (p, v))
            .collect();
        minors.push(report);
    }
    TargetReport {
        target: t.target.to_owned(),
        minors,
        failures: stats,
    }
}

impl Report {
    pub fn to_json(&self) -> Value {
        json!({
            "generated_at": registry_types::time::rfc3339(self.generated_at),
            "ranking": {
                "source": self.source,
                "date": self.date,
                "top": self.top,
                "ranked": self.closure.ranked.len(),
                "file": self.ranking_file,
                "index_file": self.packages_file,
            },
            "closure": {
                "packages": self.closure.packages.len(),
                "outside_index": self.closure.outside,
            },
            "passable": PASSABLE,
            "untriaged_max": UNTRIAGED_MAX,
            "targets": self.targets.iter().map(|t| json!({
                "target": t.target,
                "failures": t.failures.to_json(),
                "r_minors": t.minors.iter().map(|m| json!({
                    "r_minor": m.r_minor,
                    "current": m.current,
                    "packages": m.packages,
                    "covered": m.covered,
                    "share": m.share(),
                    "passable": m.share() >= PASSABLE,
                    "by_reason": m.by_reason(),
                    "missing": m.missing.iter().map(|x| {
                        let mut v = json!({ "package": x.package, "reason": x.reason });
                        if let (Some(o), Value::Object(d)) = (v.as_object_mut(), x.detail.clone()) {
                            o.extend(d);
                        }
                        v
                    }).collect::<Vec<_>>(),
                    "install_sample": m.sample.iter().map(|(p, v)| json!({ "package": p, "version": v })).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })
    }

    /// The RC-evidence export (story crit 4): a dated Markdown record of
    /// the report, naming its ranking source and date.
    pub fn evidence_markdown(&self) -> String {
        use std::fmt::Write as _;
        let pct = |x: f64| format!("{:.2} %", x * 100.0);
        let mut o = String::new();
        let _ = writeln!(o, "# Build coverage report: RC evidence\n");
        let _ = writeln!(
            o,
            "- Generated: {}",
            registry_types::time::rfc3339(self.generated_at)
        );
        let _ = writeln!(o, "- Ranking source: {}", self.source);
        let _ = writeln!(o, "- Ranking date: {}", self.date);
        let _ = writeln!(
            o,
            "- Ranking file: `{}`; package index: `{}`",
            self.ranking_file, self.packages_file
        );
        let _ = writeln!(
            o,
            "- Denominator: top {} ranked ({} named) plus closure = {} packages; {} names outside the index, not counted",
            self.top,
            self.closure.ranked.len(),
            self.closure.packages.len(),
            self.closure.outside.len()
        );
        let _ = writeln!(
            o,
            "- Thresholds: OKR-2 Passable >= {} on the current R minor; untriaged failures < {} of attempted builds\n",
            pct(PASSABLE),
            pct(UNTRIAGED_MAX)
        );
        for t in &self.targets {
            let _ = writeln!(o, "## {}\n", t.target);
            let _ = writeln!(
                o,
                "| R minor | current | covered | packages | share | OKR-2 Passable |"
            );
            let _ = writeln!(o, "|---|---|---|---|---|---|");
            for m in &t.minors {
                let _ = writeln!(
                    o,
                    "| {} | {} | {} | {} | {} | {} |",
                    m.r_minor,
                    if m.current { "yes" } else { "no" },
                    m.covered,
                    m.packages,
                    pct(m.share()),
                    if m.share() >= PASSABLE { "met" } else { "not met" }
                );
            }
            let f = &t.failures;
            let _ = writeln!(
                o,
                "\nFailures: {} attempted builds, {} failed, {} untriaged ({}; counter-metric {}).\n",
                f.attempted,
                f.failed,
                f.untriaged,
                pct(f.untriaged_share()),
                if f.untriaged_share() < UNTRIAGED_MAX {
                    "met"
                } else {
                    "not met"
                }
            );
            let _ = writeln!(o, "| class | untriaged | triaged |");
            let _ = writeln!(o, "|---|---|---|");
            for c in Class::ALL {
                let n = |tr| f.by_class.get(&(c, tr)).copied().unwrap_or(0);
                let _ = writeln!(o, "| {} | {} | {} |", c.as_str(), n(false), n(true));
            }
            for m in &t.minors {
                let _ = writeln!(o, "\n### R {}: without a binary\n", m.r_minor);
                for (reason, n) in m.by_reason() {
                    let _ = writeln!(o, "- {reason}: {n}");
                }
                if !m.missing.is_empty() {
                    let _ = writeln!(o);
                    for x in &m.missing {
                        let _ = writeln!(o, "- `{}`: {} {}", x.package, x.reason, x.detail);
                    }
                }
                let _ = writeln!(
                    o,
                    "\n### R {}: install sample ({} covered binaries)\n",
                    m.r_minor,
                    m.sample.len()
                );
                for (p, v) in &m.sample {
                    let _ = writeln!(o, "- {p} {v}");
                }
            }
            let _ = writeln!(o);
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOP: &str = include_str!("../tests/fixtures/coverage/top.csv");
    const PACKAGES: &str = include_str!("../tests/fixtures/coverage/PACKAGES");

    /// The recorded CRAN sample (cranlogs' top 100 of the month to
    /// 2026-12-21 and CRAN's PACKAGES of 2026-12-23, reduced to their
    /// closure): a real dependency graph, not a synthetic one (story 6.2's
    /// outstanding high-risk check). The closure computed from the
    /// snapshot is exactly the recorded one, every name in it is indexed,
    /// and each package's closure installs in an order where every
    /// dependency comes first.
    #[test]
    fn the_recorded_cran_sample_closes_and_orders() {
        let s = Snapshot::parse(TOP, PACKAGES).unwrap();
        assert!(s.source.starts_with("cranlogs.r-pkg.org"), "{}", s.source);
        assert_eq!(s.date, "2026-12-23");
        assert_eq!(s.ranking.len(), 100);
        assert_eq!(&s.ranking[..3], ["rlang", "ggplot2", "cli"]);
        let c = s.closure(100);
        assert_eq!(c.packages.len(), 141);
        assert!(c.outside.is_empty(), "{:?}", c.outside);
        assert_eq!(c.packages.len(), s.index.len(), "the fixture is the closure");
        // A real edge of the sample.
        assert!(s.index["ggplot2"].1.contains(&"scales".to_owned()));
        let needs: BTreeMap<String, Vec<String>> = s
            .index
            .iter()
            .map(|(n, (_, d))| (n.clone(), d.clone()))
            .collect();
        for root in &c.ranked {
            let (order, unresolved) = deps::install_order(root, &needs[root], &needs);
            assert!(unresolved.is_empty(), "{root}: {unresolved:?}");
            let at: BTreeMap<&str, usize> = order
                .iter()
                .enumerate()
                .map(|(i, n)| (n.as_str(), i))
                .collect();
            for (i, n) in order.iter().enumerate() {
                for d in &needs[n] {
                    if d == root {
                        continue;
                    }
                    let reach = deps::reach(d, &needs);
                    // A cycle is cut where it closes; otherwise every
                    // dependency installs first.
                    assert!(
                        reach.contains(n) || at[d.as_str()] < i,
                        "{root}: {d} after {n}"
                    );
                }
            }
        }
        // A smaller top N closes over fewer packages, all among them.
        let c10 = s.closure(10);
        assert_eq!(c10.ranked.len(), 10);
        assert!(c10.packages.is_subset(&c.packages));
        assert!(c10.packages.len() < c.packages.len());
    }

    /// The snapshot names its source and date, or is refused; names the
    /// index does not hold are listed outside it, never counted.
    #[test]
    fn a_snapshot_is_dated_and_unknown_names_stay_outside() {
        assert!(Snapshot::parse("package,count\nrlang,1\n", PACKAGES).is_err());
        assert!(Snapshot::parse("# source: x\npackage,count\nrlang,1\n", PACKAGES).is_err());
        assert!(
            Snapshot::parse("# source: x\n# date: 23 Dec\nrlang,1\n", PACKAGES).is_err(),
            "not a date"
        );
        let s = Snapshot::parse(
            "# source: test\n# date: 2026-12-01\nappa\nappb\n",
            "Package: appa\nVersion: 1.0\nImports: depx, BiocGenerics, utils\n\n\
             Package: depx\nVersion: 2.0\nLinkingTo: Rcpp\n",
        )
        .unwrap();
        let c = s.closure(5000);
        assert_eq!(
            c.packages.into_iter().collect::<Vec<_>>(),
            ["appa", "depx"]
        );
        assert_eq!(
            c.outside.into_iter().collect::<Vec<_>>(),
            ["BiocGenerics", "Rcpp", "appb"]
        );
    }
}

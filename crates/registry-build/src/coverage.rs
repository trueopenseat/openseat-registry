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
use crate::rebuilds::{Kept, Rebuilds};
use registry_eco_r::{compare_r_versions, dcf, is_name};
use registry_store::{BuildState, BuildSubject, BuildTriage, PublishedBinary};
use registry_types::{JobState, Millis};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// OKR-2 Passable: at least this share on the reference target.
pub const PASSABLE: f64 = 0.85;
/// The PRD counter-metric: untriaged failures below this share of
/// attempted builds.
pub const UNTRIAGED_MAX: f64 = 0.03;
/// The ranking size OKR-2 is judged on (the top 5,000 CRAN packages): a
/// report over fewer ranked names is fixture scale, and its verdicts are
/// not assessable (story 6.3 review).
pub const REFERENCE_TOP: usize = 5_000;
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
        let ranking =
            registry_repo::proxy::parse_top_list(ranking, |n| is_name(n).then(|| n.to_owned()));
        if ranking.is_empty() {
            return Err("the ranking names no package".into());
        }
        let paragraphs =
            dcf::parse(packages).map_err(|e| format!("PACKAGES line {}: {}", e.line, e.problem))?;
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
    /// `failed`, `blocked_by`, `rebuild_refused`, `held`,
    /// `built_with_other_dependencies`, `not_yet_built`.
    pub reason: &'static str,
    pub detail: Value,
}

/// One target and R minor of a report.
#[derive(Clone, Debug, PartialEq)]
pub struct MinorReport {
    pub r_minor: String,
    /// R's newest minor released as of the report, per the release table,
    /// whether or not the target has an image for it (OKR-2 is judged on
    /// it; story 6.3 review F422).
    pub current: bool,
    /// Whether the target has an image for it. The current minor without
    /// one is listed unconfigured, nothing covered: OKR-2 is not met until
    /// its image is added and built.
    pub configured: bool,
    pub packages: usize,
    pub covered: usize,
    pub missing: Vec<Missing>,
    /// Up to [`SAMPLE`] covered packages `(package, version, repository)`
    /// (the newest version with a binary, and the first repository holding
    /// it), a stable pseudo-random pick for the snapshot's date: the install
    /// sample.
    pub sample: Vec<(String, String, String)>,
    /// Story 6.4 crit 4: the covered packages by where their served binary
    /// came from: `built`, or `import:<source>` (ruling F451: the store
    /// gives each key's served binary only, the first member).
    pub by_origin: BTreeMap<String, usize>,
}

/// The origin key of a binary in [`MinorReport::by_origin`].
pub fn origin(b: &PublishedBinary) -> String {
    match &b.imported_from {
        None => "built".to_owned(),
        Some(s) => format!("import:{s}"),
    }
}

impl MinorReport {
    pub fn share(&self) -> f64 {
        if self.packages == 0 {
            0.0
        } else {
            self.covered as f64 / self.packages as f64
        }
    }

    /// `by_origin` with each origin's share of the packages (`built`
    /// always present).
    fn origins_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        m.insert("built".to_owned(), json!({ "covered": 0, "share": 0.0 }));
        for (o, n) in &self.by_origin {
            let share = if self.packages == 0 {
                0.0
            } else {
                *n as f64 / self.packages as f64
            };
            m.insert(o.clone(), json!({ "covered": n, "share": share }));
        }
        Value::Object(m)
    }

    fn by_reason(&self) -> BTreeMap<&'static str, usize> {
        let mut m = BTreeMap::new();
        for r in [
            "failed",
            "blocked_by",
            "rebuild_refused",
            "held",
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
    /// R's current minor (story 6.3 review F422), configured here or not.
    pub current_r_minor: Option<String>,
    pub minors: Vec<MinorReport>,
    pub failures: failure::Stats,
    /// Story 6.7: the rebuilds that did not take their place, of every
    /// package, not only those counted. `None` for the metrics.
    pub rebuilds: Option<Rebuilds>,
}

impl TargetReport {
    /// The current minor's row (configured or not).
    pub fn current(&self) -> Option<&MinorReport> {
        self.minors.iter().find(|m| m.current)
    }

    /// `registry.build.coverage{target}`: the current minor's share, 0
    /// when the target has no image for it or no minor is current (story
    /// 6.3 review F424).
    pub fn current_share(&self) -> f64 {
        self.current().map_or(0.0, MinorReport::share)
    }
}

/// R's current minor as the report reads it (story 6.3 review F422).
#[derive(Clone, Debug, PartialEq)]
pub struct CurrentMinor {
    pub r_minor: String,
    /// Its `x.y.0` release day, `YYYY-MM-DD`.
    pub released: String,
    /// The release table it comes from: `shipped` or `[build] r_releases`.
    pub table: &'static str,
}

/// The last `build.rank` of a CRAN proxy (story 6.3 review F421): what the
/// ranked tier built from.
#[derive(Clone, Debug, PartialEq)]
pub struct RankRun {
    /// `<org>/<repo>`.
    pub repository: String,
    /// The UTC day ranked, `None` when the proxy was never ranked.
    pub day: Option<String>,
    /// The job's state: `done`, `failed` (retrying), `dead`, or `none`.
    pub state: String,
    /// The job's result (`source`, `ranked`, `missing`, `fetched`) when
    /// done.
    pub result: Option<Value>,
    /// The job's last error when it failed.
    pub error: Option<String>,
}

impl RankRun {
    fn source(&self) -> Option<&str> {
        self.result.as_ref().and_then(|r| r["source"].as_str())
    }

    fn to_json(&self) -> Value {
        let n = |k: &str| self.result.as_ref().map_or(Value::Null, |r| r[k].clone());
        json!({
            "repository": self.repository,
            "day": self.day,
            "state": self.state,
            "source": self.source(),
            "ranked": n("ranked"),
            "missing": n("missing"),
            "fetched": n("fetched"),
            "error": self.error,
        })
    }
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
    /// R's current minor, when the release table has one by now.
    pub current_r_minor: Option<CurrentMinor>,
    /// The last `build.rank` of each CRAN proxy building binaries.
    pub ranked_tier: Vec<RankRun>,
    /// The Bioconductor release repositories, `None` while they are not
    /// built (story 6.5). They are in no share.
    pub releases: Option<Vec<Release>>,
    pub targets: Vec<TargetReport>,
}

/// Why a release's package that waits for a source is not built.
pub const NOT_IN_REPOSITORY: &str = "dependency_not_in_repository";

/// The packages named in the report as missing from a release, at most.
const MISSING_LISTED: usize = 50;

/// What a Bioconductor release repository does not build because it needs a
/// package the repository does not hold (story 6.5).
#[derive(Clone, Debug, PartialEq)]
pub struct Release {
    /// `<org>/<repo>`.
    pub repository: String,
    pub release: String,
    /// The packages that wait.
    pub waiting: usize,
    /// The packages missing, with how many wait for each: the most wanted
    /// first.
    pub missing: Vec<(String, usize)>,
}

impl Release {
    pub fn of(repository: String, release: String, rows: &[registry_store::MissingSource]) -> Self {
        let mut waiting: BTreeSet<&str> = BTreeSet::new();
        let mut by: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for r in rows {
            waiting.insert(&r.package);
            by.entry(&r.missing).or_default().insert(&r.package);
        }
        let mut missing: Vec<(String, usize)> = by
            .into_iter()
            .map(|(m, p)| (m.to_owned(), p.len()))
            .collect();
        missing.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        Release {
            repository,
            release,
            waiting: waiting.len(),
            missing,
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "repository": self.repository,
            "release": self.release,
            "not_built": { "reason": NOT_IN_REPOSITORY, "packages": self.waiting },
            "missing_packages": self.missing.len(),
            "missing": self.missing.iter().take(MISSING_LISTED)
                .map(|(p, n)| json!({ "package": p, "needed_by": n }))
                .collect::<Vec<_>>(),
        })
    }
}

/// What the report reads of one target: its build subjects and triages,
/// and its published binaries.
pub struct TargetState<'a> {
    pub target: &'a str,
    /// The minors the target has an image for, in R order.
    pub minors: Vec<String>,
    /// R's current minor (an image for it or not).
    pub current: Option<String>,
    pub subjects: &'a [BuildSubject],
    pub triages: &'a [BuildTriage],
    pub binaries: &'a [PublishedBinary],
    pub rebuilds: Option<Rebuilds>,
    pub on_current_image: failure::OnCurrentImage<'a>,
}

/// The pick of the install sample: stable for a date, spread over names.
fn sample_rank(date: &str, package: &str) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(date.as_bytes());
    h.update(b":");
    h.update(package.as_bytes());
    h.finalize().to_vec()
}

/// What the job of `s` does now.
fn job_of(s: &BuildSubject) -> &'static str {
    match (s.job_state, s.parked) {
        (Some(JobState::Queued), true) => "parked",
        (Some(JobState::Queued), false) => "queued",
        (Some(JobState::Leased), _) => "building",
        (Some(JobState::Failed), _) => "retrying",
        (Some(JobState::Dead), _) => "planned_again",
        (Some(JobState::Done), _) => "done",
        (None, _) => "none",
    }
}

/// Why `package` has no binary, from its newest version's build subject.
/// `held`: the versions of it whose binary a quarantined dependency holds on
/// this R minor, with the refusal of its rebuild, if any.
fn missing(
    package: &str,
    subjects: &[&BuildSubject],
    held: impl Fn(&str) -> Option<Option<Kept>>,
) -> Missing {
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
        // Story 6.7: it has its name, and is refused there.
        match held(&s.version) {
            Some(Some(k)) => {
                return Missing {
                    package: package.to_owned(),
                    reason: "rebuild_refused",
                    detail: base(json!({ "code": k.code, "repository": k.repository })),
                };
            }
            Some(None) => {
                // The rebuild that ends the hold is under way.
                let next = subjects
                    .iter()
                    .filter(|n| n.version == s.version && n.created_at > s.created_at)
                    .filter(|n| matches!(job_of(n), "parked" | "queued" | "building" | "retrying"))
                    .max_by_key(|n| n.created_at);
                if let Some(n) = next {
                    return Missing {
                        package: package.to_owned(),
                        reason: "not_yet_built",
                        detail: json!({ "version": n.version, "cache_key": n.cache_key, "job": job_of(n) }),
                    };
                }
                return Missing {
                    package: package.to_owned(),
                    reason: "held",
                    detail: base(json!({})),
                };
            }
            None => {}
        }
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
    Missing {
        package: package.to_owned(),
        reason: "not_yet_built",
        detail: base(json!({ "job": job_of(s) })),
    }
}

/// A target's part of the report.
pub fn target_report(c: &Coverage, closure: &Closure, t: TargetState<'_>) -> TargetReport {
    let failures = failure::failures(t.subjects, t.triages, t.on_current_image);
    let stats = failure::Stats::of(t.subjects, &failures, t.on_current_image);
    let held = |package: &str, version: &str, minor: &str| {
        let of = (package.to_owned(), version.to_owned(), minor.to_owned());
        t.rebuilds.as_ref()?.held.get(&of).cloned()
    };
    // A failure that another build superseded is no reason: that build is.
    let replaced: std::collections::HashSet<&str> = failures
        .iter()
        .filter(|f| f.superseded)
        .map(|f| f.cache_key.as_str())
        .collect();
    let mut minors = Vec::new();
    for minor in &t.minors {
        // Per package, its newest version with a binary (by R's version
        // order, not the text's: 1.10.0 is newer than 1.9.0), in the first
        // repository holding it: what the install sample installs.
        let mut covered: BTreeMap<&str, &PublishedBinary> = BTreeMap::new();
        for b in t.binaries.iter().filter(|b| &b.r_minor == minor) {
            // Story 6.4 (ruling F451): the binary counted is the one served;
            // the store gives one per repository and key, so a version
            // held by two repositories counts the first one's.
            let newer = covered
                .get(b.package.as_str())
                .is_none_or(|c| compare_r_versions(&b.version, &c.version).is_gt());
            if newer {
                covered.insert(b.package.as_str(), b);
            }
        }
        let mut by_package: BTreeMap<&str, Vec<&BuildSubject>> = BTreeMap::new();
        // Story 6.5: a Bioconductor release's build of a package that shares
        // a CRAN name says nothing of the CRAN package.
        let cran = |s: &&BuildSubject| crate::home::release_of(&s.cache_key).is_none();
        for s in t
            .subjects
            .iter()
            .filter(cran)
            .filter(|s| &s.r_minor == minor && !replaced.contains(s.cache_key.as_str()))
        {
            by_package.entry(s.package.as_str()).or_default().push(s);
        }
        let mut report = MinorReport {
            r_minor: minor.clone(),
            current: t.current.as_deref() == Some(minor.as_str()),
            configured: true,
            packages: closure.packages.len(),
            covered: 0,
            missing: Vec::new(),
            sample: Vec::new(),
            by_origin: BTreeMap::new(),
        };
        let mut sample: Vec<(Vec<u8>, String, String, String)> = Vec::new();
        for p in &closure.packages {
            match covered.get(p.as_str()) {
                Some(b) => {
                    report.covered += 1;
                    *report.by_origin.entry(origin(b)).or_default() += 1;
                    sample.push((
                        sample_rank(&c.snapshot.date, p),
                        p.clone(),
                        b.version.clone(),
                        b.repository.clone(),
                    ));
                }
                None => report.missing.push(missing(
                    p,
                    by_package.get(p.as_str()).map_or(&[][..], Vec::as_slice),
                    |version| held(p, version, minor),
                )),
            }
        }
        sample.sort();
        report.sample = sample
            .into_iter()
            .take(SAMPLE)
            .map(|(_, p, v, r)| (p, v, r))
            .collect();
        minors.push(report);
    }
    // Story 6.3 review F422: R's current minor without an image here is
    // listed, nothing covered, so the verdict reads "not met".
    if let Some(current) = t.current.as_ref().filter(|c| !t.minors.contains(c)) {
        minors.push(MinorReport {
            r_minor: current.clone(),
            current: true,
            configured: false,
            packages: closure.packages.len(),
            covered: 0,
            missing: Vec::new(),
            sample: Vec::new(),
            by_origin: BTreeMap::new(),
        });
    }
    TargetReport {
        target: t.target.to_owned(),
        current_r_minor: t.current.clone(),
        minors,
        failures: stats,
        rebuilds: t.rebuilds,
    }
}

impl Report {
    /// Whether the report is at the reference scale (the top
    /// [`REFERENCE_TOP`] ranked names, all named by the snapshot): only then
    /// are its OKR-2 and counter-metric verdicts assessable; below it the
    /// report is fixture scale (story 6.3 review).
    pub fn assessable(&self) -> bool {
        self.top >= REFERENCE_TOP && self.closure.ranked.len() >= REFERENCE_TOP
    }

    pub fn to_json(&self) -> Value {
        let assessable = self.assessable();
        json!({
            "generated_at": registry_types::time::rfc3339(self.generated_at),
            "ranking": {
                "source": self.source,
                "date": self.date,
                "top": self.top,
                "ranked": self.closure.ranked.len(),
                "file": self.ranking_file,
                "index_file": self.packages_file,
                "assessable": assessable,
                "scale": if assessable { "reference" } else { "fixture" },
            },
            "closure": {
                "packages": self.closure.packages.len(),
                "outside_index": self.closure.outside,
            },
            "passable": PASSABLE,
            "untriaged_max": UNTRIAGED_MAX,
            "current_r_minor": self.current_r_minor.as_ref().map(|c| json!({
                "r_minor": c.r_minor,
                "released": c.released,
                "release_table": c.table,
            })),
            "ranked_tier": self.ranked_tier.iter().map(RankRun::to_json).collect::<Vec<_>>(),
            "bioconductor": {
                "built": self.releases.is_some(),
                "releases": self.releases.iter().flatten().map(Release::to_json)
                    .collect::<Vec<_>>(),
            },
            "targets": self.targets.iter().map(|t| json!({
                "target": t.target,
                "current_r_minor": t.current_r_minor,
                "failures": t.failures.to_json(),
                "rebuilds": t.rebuilds.as_ref().map(Rebuilds::to_json),
                "r_minors": t.minors.iter().map(|m| json!({
                    "r_minor": m.r_minor,
                    "current": m.current,
                    "configured": m.configured,
                    "packages": m.packages,
                    "covered": m.covered,
                    "share": m.share(),
                    "passable": assessable.then_some(m.share() >= PASSABLE),
                    "by_reason": m.by_reason(),
                    "by_origin": m.origins_json(),
                    "missing": m.missing.iter().map(|x| {
                        let mut v = json!({ "package": x.package, "reason": x.reason });
                        if let (Some(o), Value::Object(d)) = (v.as_object_mut(), x.detail.clone()) {
                            o.extend(d);
                        }
                        v
                    }).collect::<Vec<_>>(),
                    "install_sample": m.sample.iter().map(|(p, v, r)| json!({ "package": p, "version": v, "repository": r })).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })
    }

    /// The RC-evidence export (story crit 4): a dated Markdown record of
    /// the report, naming its ranking source and date.
    pub fn evidence_markdown(&self) -> String {
        use std::fmt::Write as _;
        let pct = |x: f64| format!("{:.2} %", x * 100.0);
        let assessable = self.assessable();
        let verdict = |met: bool| {
            if !assessable {
                "not assessable (fixture scale)"
            } else if met {
                "met"
            } else {
                "not met"
            }
        };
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
            "- Thresholds: OKR-2 Passable >= {} on the current R minor; untriaged failures < {} of attempted builds",
            pct(PASSABLE),
            pct(UNTRIAGED_MAX)
        );
        match &self.current_r_minor {
            Some(c) => {
                let table = if c.table == "shipped" {
                    "shipped".to_owned()
                } else {
                    format!("`{}`", c.table)
                };
                let _ = writeln!(
                    o,
                    "- Current R minor: {} (released {}; release table: {table})",
                    c.r_minor, c.released
                );
            }
            None => {
                let _ = writeln!(o, "- Current R minor: none released per the release table");
            }
        }
        if self.releases.is_none() {
            let _ = writeln!(
                o,
                "- Bioconductor releases: not built (`[build] bioconductor` is off); their failures are not counted"
            );
        }
        for r in self.releases.iter().flatten() {
            let _ = writeln!(
                o,
                "- Bioconductor release `{}` ({}), in no share: {} packages not built, because the repository does not hold {} packages they need",
                r.repository,
                r.release,
                r.waiting,
                r.missing.len()
            );
        }
        if self.ranked_tier.is_empty() {
            let _ = writeln!(o, "- Ranked tier: no CRAN proxy builds binaries");
        }
        for r in &self.ranked_tier {
            let _ = match (&r.day, &r.result) {
                (Some(day), Some(x)) => writeln!(
                    o,
                    "- Ranked tier of `{}`: last `build.rank` {day} ({}): source {}, {} ranked, {} not held, {} fetched",
                    r.repository,
                    r.state,
                    r.source().unwrap_or("unknown"),
                    x["ranked"],
                    x["missing"],
                    x["fetched"]
                ),
                (Some(day), None) => writeln!(
                    o,
                    "- Ranked tier of `{}`: last `build.rank` {day} {}: {}",
                    r.repository,
                    r.state,
                    r.error.as_deref().unwrap_or("no result")
                ),
                (None, _) => writeln!(o, "- Ranked tier of `{}`: never ranked", r.repository),
            };
            if r.result.is_some() && r.source() != Some("top_list") {
                let _ = writeln!(
                    o,
                    "  - the ranked tier followed local downloads, not the snapshot"
                );
            }
        }
        if assessable {
            let _ = writeln!(
                o,
                "- Scale: reference (the top {REFERENCE_TOP} ranked names)\n"
            );
        } else {
            let _ = writeln!(
                o,
                "- Scale: fixture scale (top {} of {} ranked names, below the reference top {REFERENCE_TOP}): this report is not OKR-2 evidence and its verdicts are not assessable\n",
                self.top,
                self.closure.ranked.len()
            );
        }
        for t in &self.targets {
            let _ = writeln!(o, "## {}\n", t.target);
            if let Some(c) = &t.current_r_minor {
                let _ = writeln!(o, "Current R minor: {c}.\n");
            }
            if t.current().is_some_and(|m| !m.configured) {
                let _ = writeln!(
                    o,
                    "No image for the current R minor on this target: OKR-2 Passable not met.\n"
                );
            }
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
                    match (m.current, m.configured) {
                        (true, true) => "yes",
                        (true, false) => "yes (no image)",
                        _ => "no",
                    },
                    m.covered,
                    m.packages,
                    pct(m.share()),
                    verdict(m.share() >= PASSABLE)
                );
            }
            let f = &t.failures;
            let _ = writeln!(
                o,
                "\nFailures: {} attempted builds, {} failed, {} untriaged ({}; counter-metric {}); {} failures of superseded builds not counted.\n",
                f.attempted,
                f.failed,
                f.untriaged,
                pct(f.untriaged_share()),
                verdict(f.untriaged_share() < UNTRIAGED_MAX),
                f.superseded
            );
            let _ = writeln!(o, "| class | untriaged | triaged |");
            let _ = writeln!(o, "|---|---|---|");
            for c in Class::ALL {
                let n = |tr| f.by_class.get(&(c, tr)).copied().unwrap_or(0);
                let _ = writeln!(o, "| {} | {} | {} |", c.as_str(), n(false), n(true));
            }
            if let Some(r) = &t.rebuilds {
                let _ = writeln!(
                    o,
                    "\nRebuilds that did not take their place, of any package:\n"
                );
                let _ = write!(o, "{}", r.markdown());
            }
            for m in t.minors.iter().filter(|m| m.configured) {
                // Story 6.4 crit 4: where the covered binaries came from.
                let origins: Vec<String> = std::iter::once((
                    "built".to_owned(),
                    m.by_origin.get("built").copied().unwrap_or(0),
                ))
                .chain(
                    m.by_origin
                        .iter()
                        .filter(|(o, _)| o.as_str() != "built")
                        .map(|(o, n)| (o.clone(), *n)),
                )
                .map(|(o, n)| {
                    let share = if m.packages == 0 {
                        0.0
                    } else {
                        n as f64 / m.packages as f64
                    };
                    format!("{o} {n} ({})", pct(share))
                })
                .collect();
                let _ = writeln!(
                    o,
                    "\nR {} covered by origin: {}",
                    m.r_minor,
                    origins.join(", ")
                );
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
                for (p, v, r) in &m.sample {
                    let _ = writeln!(o, "- {p} {v} ({r})");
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
        assert_eq!(
            c.packages.len(),
            s.index.len(),
            "the fixture is the closure"
        );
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

    fn subject(package: &str, version: &str, minor: &str) -> BuildSubject {
        BuildSubject {
            cache_key: format!("k:{package}:{version}:{minor}"),
            package: package.into(),
            version: version.into(),
            target: "t".into(),
            r_minor: minor.into(),
            created_at: 1,
            key_state: None,
            key_failure: None,
            key_updated_at: None,
            job_id: Some(registry_types::id::JobId::new()),
            job_state: None,
            parked: false,
            last_error: None,
            finished_at: None,
            dead_result: None,
            subject_digest: None,
            retries: 0,
            attempts: 0,
        }
    }

    fn failed(mut s: BuildSubject, at: Millis) -> BuildSubject {
        s.key_state = Some(BuildState::Failed);
        s.key_failure = Some(json!({ "class": "compile", "message": "m", "rule": "1:default" }));
        s.key_updated_at = Some(at);
        s.job_state = Some(JobState::Done);
        s.attempts = 1;
        s
    }

    fn job(mut s: BuildSubject, state: JobState, parked: bool) -> BuildSubject {
        s.job_state = Some(state);
        s.parked = parked;
        if state == JobState::Dead {
            s.last_error = Some("build.inputs_unpublished {}".into());
            s.finished_at = Some(5);
        }
        s
    }

    fn binary(package: &str, version: &str, minor: &str, repo: &str) -> PublishedBinary {
        PublishedBinary {
            imported_from: None,
            package: package.into(),
            version: version.into(),
            r_minor: minor.into(),
            repository: repo.into(),
        }
    }

    fn coverage_of(ranking: &str, packages: &str, top: usize) -> Coverage {
        Coverage {
            snapshot: Snapshot::parse(ranking, packages).unwrap(),
            top,
            ranking_file: "ranking.csv".into(),
            packages_file: "PACKAGES".into(),
        }
    }

    fn report(
        c: &Coverage,
        minors: &[&str],
        subjects: &[BuildSubject],
        binaries: &[PublishedBinary],
    ) -> Report {
        report_at(c, minors, minors.last().copied(), subjects, binaries)
    }

    /// A report whose current R minor is `current` (configured or not).
    fn report_at(
        c: &Coverage,
        minors: &[&str],
        current: Option<&str>,
        subjects: &[BuildSubject],
        binaries: &[PublishedBinary],
    ) -> Report {
        let closure = c.snapshot.closure(c.top);
        let t = target_report(
            c,
            &closure,
            TargetState {
                target: "t",
                minors: minors.iter().map(|m| (*m).to_owned()).collect(),
                current: current.map(str::to_owned),
                subjects,
                triages: &[],
                binaries,
                rebuilds: None,
                on_current_image: &|_| true,
            },
        );
        Report {
            generated_at: 0,
            source: c.snapshot.source.clone(),
            date: c.snapshot.date.clone(),
            top: c.top,
            ranking_file: c.ranking_file.clone(),
            packages_file: c.packages_file.clone(),
            closure,
            current_r_minor: current.map(|m| CurrentMinor {
                r_minor: m.to_owned(),
                released: "2026-04-24".into(),
                table: "shipped",
            }),
            ranked_tier: Vec::new(),
            releases: None,
            targets: vec![t],
        }
    }

    /// Story 6.5: a release's packages that wait, each once whatever its
    /// versions, and what they lack, the most wanted first.
    #[test]
    fn a_release_counts_what_waits_and_what_is_missing() {
        let row = |package: &str, version: &str, missing: &str| registry_store::MissingSource {
            package: package.into(),
            version: version.into(),
            missing: missing.into(),
        };
        let rows = [
            row("a", "1.0", "cli"),
            row("a", "1.0", "rlang"),
            row("a", "1.1", "rlang"),
            row("b", "1.0", "rlang"),
        ];
        let r = Release::of("default/bioc".into(), "3.22".into(), &rows);
        assert_eq!(r.waiting, 2);
        assert_eq!(r.missing, [("rlang".to_owned(), 2), ("cli".to_owned(), 1)]);
        let c = coverage_of(
            "# source: s\n# date: 2026-12-01\nappa\n",
            "Package: appa\nVersion: 1.0\n",
            5_000,
        );
        let mut report = report(&c, &["4.5"], &[], &[]);
        assert!(
            report
                .evidence_markdown()
                .contains("Bioconductor releases: not built")
        );
        report.releases = Some(vec![r]);
        let text = report.evidence_markdown();
        let want = "`default/bioc` (3.22), in no share: 2 packages not built, because the repository does not hold 2 packages they need";
        assert!(text.contains(want), "{text}");
    }

    /// A ranking naming `appa` then enough names for the reference scale.
    fn reference_ranking() -> String {
        let mut ranking = String::from("# source: s\n# date: 2026-12-01\nappa\n");
        for i in 1..REFERENCE_TOP {
            ranking.push_str(&format!("rank{i}\n"));
        }
        ranking
    }

    /// Story 6.3 review F422: "current" is R's newest released minor; a
    /// target with no image for it lists it unconfigured, nothing covered,
    /// and its verdict is "not met" (`passable: false` at the reference
    /// scale, null at fixture scale); the configured older minor is not
    /// current, and `registry.build.coverage{target}` reads 0.
    #[test]
    fn the_current_minor_without_an_image_is_listed_and_not_met() {
        let packages = "Package: appa\nVersion: 1.0\n";
        let full = coverage_of(&reference_ranking(), packages, REFERENCE_TOP);
        let binaries = [binary("appa", "1.0", "4.5", "default/r")];
        let r = report_at(&full, &["4.5"], Some("4.6"), &[], &binaries);
        let t = &r.targets[0];
        assert_eq!(t.current_r_minor.as_deref(), Some("4.6"));
        let rows: Vec<(&str, bool, bool, usize, usize)> = t
            .minors
            .iter()
            .map(|m| {
                (
                    m.r_minor.as_str(),
                    m.current,
                    m.configured,
                    m.covered,
                    m.packages,
                )
            })
            .collect();
        assert_eq!(
            rows,
            [("4.5", false, true, 1, 1), ("4.6", true, false, 0, 1)]
        );
        assert_eq!(t.current_share(), 0.0);
        let j = r.to_json();
        let row = &j["targets"][0]["r_minors"][1];
        assert_eq!(row["configured"], false);
        assert_eq!(row["current"], true);
        assert_eq!(row["share"], 0.0);
        assert_eq!(row["passable"], false);
        assert_eq!(row["missing"], json!([]));
        assert_eq!(row["install_sample"], json!([]));
        assert_eq!(j["targets"][0]["r_minors"][0]["configured"], true);
        assert_eq!(j["targets"][0]["current_r_minor"], "4.6");
        assert_eq!(j["current_r_minor"]["release_table"], "shipped");
        let md = r.evidence_markdown();
        assert!(
            md.contains("- Current R minor: 4.6 (released 2026-04-24; release table: shipped)"),
            "{md}"
        );
        assert!(
            md.contains("No image for the current R minor on this target: OKR-2 Passable not met"),
            "{md}"
        );
        assert!(
            md.contains("| 4.6 | yes (no image) | 0 | 1 | 0.00 % | not met |"),
            "{md}"
        );
        assert!(md.contains("| 4.5 | no | 1 | 1 | 100.00 % | met |"), "{md}");
        // Configured: current, no such line, and the share is its own.
        let r = report_at(&full, &["4.5", "4.6"], Some("4.6"), &[], &binaries);
        assert_eq!(r.targets[0].minors.len(), 2);
        assert!(r.targets[0].minors.iter().all(|m| m.configured));
        assert!(!r.evidence_markdown().contains("No image for the current"));
        // Fixture scale: listed the same, no verdict in the JSON.
        let small = coverage_of("# source: s\n# date: 2026-12-01\nappa\n", packages, 5_000);
        let r = report_at(&small, &["4.5"], Some("4.6"), &[], &binaries);
        assert_eq!(
            r.to_json()["targets"][0]["r_minors"][1]["passable"],
            Value::Null
        );
    }

    /// Story 6.3 review F421: the report and the evidence carry each
    /// proxy's last ranking, and the evidence says when the ranked tier
    /// followed local downloads rather than the snapshot.
    #[test]
    fn the_report_carries_the_ranked_tiers_last_ranking() {
        let c = coverage_of(
            "# source: s\n# date: 2026-12-01\nappa\n",
            "Package: appa\nVersion: 1.0\n",
            5_000,
        );
        let mut r = report(&c, &["4.5"], &[], &[]);
        let run = |repo: &str, source: &str| RankRun {
            repository: repo.into(),
            day: Some("2026-12-22".into()),
            state: "done".into(),
            result: Some(json!({ "source": source, "ranked": 5000, "missing": 10, "fetched": 10 })),
            error: None,
        };
        r.ranked_tier = vec![
            run("default/pinned", "top_list"),
            run("default/local", "downloads"),
            RankRun {
                repository: "default/broken".into(),
                day: Some("2026-12-23".into()),
                state: "dead".into(),
                result: None,
                error: Some("config.invalid: the top list cannot be read".into()),
            },
        ];
        let j = r.to_json();
        assert_eq!(
            j["ranked_tier"][0],
            json!({ "repository": "default/pinned", "day": "2026-12-22", "state": "done",
                    "source": "top_list", "ranked": 5000, "missing": 10, "fetched": 10, "error": null })
        );
        assert_eq!(j["ranked_tier"][2]["state"], "dead");
        let md = r.evidence_markdown();
        assert!(
            md.contains("- Ranked tier of `default/pinned`: last `build.rank` 2026-12-22 (done): source top_list, 5000 ranked, 10 not held, 10 fetched\n- Ranked tier of `default/local`"),
            "{md}"
        );
        assert!(
            md.contains("source downloads, 5000 ranked, 10 not held, 10 fetched\n  - the ranked tier followed local downloads, not the snapshot\n"),
            "{md}"
        );
        assert!(
            md.contains("- Ranked tier of `default/broken`: last `build.rank` 2026-12-23 dead: config.invalid: the top list cannot be read\n- "),
            "{md}"
        );
        assert_eq!(md.matches("followed local downloads").count(), 1, "{md}");
    }

    /// Story 6.3 review F428: the evidence states how many failures of
    /// superseded versions the counts leave out.
    #[test]
    fn the_evidence_counts_superseded_failures_apart() {
        let c = coverage_of(
            "# source: s\n# date: 2026-12-01\npkg\n",
            "Package: pkg\nVersion: 2.0\n",
            5_000,
        );
        let subjects = [
            failed(subject("pkg", "1.9", "4.5"), 1),
            failed(subject("pkg", "1.10", "4.5"), 2),
        ];
        let r = report(&c, &["4.5"], &subjects, &[]);
        let f = &r.targets[0].failures;
        assert_eq!((f.failed, f.untriaged, f.superseded), (1, 1, 1));
        assert_eq!(r.to_json()["targets"][0]["failures"]["superseded"], 1);
        assert!(
            r.evidence_markdown()
                .contains("; 1 failures of superseded builds not counted."),
            "{}",
            r.evidence_markdown()
        );
    }

    /// Story 6.4 crit 4: built and imported binaries both cover; the
    /// binary counted for a version is the served one the store gives
    /// (ruling F451: the first member; the first repository's when two
    /// hold it); the report and the evidence give the covered share by
    /// built and by each import source.
    #[test]
    fn built_and_imported_binaries_cover_and_are_broken_down_by_origin() {
        let c = coverage_of(
            "# source: s\n# date: 2026-12-01\nappa\nappb\nappc\nappd\n",
            "Package: appa\nVersion: 1.0\n\nPackage: appb\nVersion: 1.0\n\nPackage: appc\nVersion: 1.0\n\nPackage: appd\nVersion: 1.0\n",
            5_000,
        );
        let imported = |p: &str, src: &str| PublishedBinary {
            imported_from: Some(src.to_owned()),
            ..binary(p, "1.0", "4.5", "default/cran")
        };
        let binaries = [
            binary("appa", "1.0", "4.5", "default/cran"),
            imported("appb", "ru"),
            imported("appc", "ppm"),
            // A second repository's import of a version: the first
            // repository's binary counts.
            PublishedBinary {
                repository: "default/cran-b".to_owned(),
                ..imported("appa", "ru")
            },
        ];
        let r = report(&c, &["4.5"], &[], &binaries);
        let m = &r.targets[0].minors[0];
        assert_eq!((m.covered, m.packages), (3, 4));
        assert_eq!(
            m.by_origin,
            BTreeMap::from([
                ("built".to_owned(), 1),
                ("import:ppm".to_owned(), 1),
                ("import:ru".to_owned(), 1),
            ])
        );
        let j = &r.to_json()["targets"][0]["r_minors"][0]["by_origin"];
        assert_eq!(j["built"], json!({ "covered": 1, "share": 0.25 }));
        assert_eq!(j["import:ru"], json!({ "covered": 1, "share": 0.25 }));
        let md = r.evidence_markdown();
        assert!(
            md.contains("R 4.5 covered by origin: built 1 (25.00 %), import:ppm 1 (25.00 %), import:ru 1 (25.00 %)"),
            "{md}"
        );
        // Nothing built: `built` is still listed, at 0.
        let r = report(&c, &["4.5"], &[], &[imported("appb", "ru")]);
        let j = &r.to_json()["targets"][0]["r_minors"][0]["by_origin"];
        assert_eq!(j["built"], json!({ "covered": 0, "share": 0.0 }));
    }

    fn reason(m: &MinorReport, package: &str) -> (&'static str, Value) {
        let x = m.missing.iter().find(|x| x.package == package).unwrap();
        (x.reason, x.detail.clone())
    }

    /// Story 6.3 review: each R minor counts its own binaries and builds
    /// only; a package's sampled binary is its newest version by R's order
    /// (1.10.0, not 1.9.0, which sorts last as text), named with the
    /// repository holding it.
    #[test]
    fn each_minor_counts_apart_and_the_sample_takes_the_newest_version() {
        let c = coverage_of(
            "# source: s\n# date: 2026-12-01\nappa\nappb\nappc\n",
            "Package: appa\nVersion: 1.10.0\n\nPackage: appb\nVersion: 1.0\n\nPackage: appc\nVersion: 1.0\n",
            5_000,
        );
        // As the store lists them: ordered by version text.
        let binaries = [
            binary("appa", "1.10.0", "4.5", "default/second"),
            binary("appa", "1.9.0", "4.5", "default/first"),
            binary("appb", "1.0", "4.4", "default/first"),
        ];
        let subjects = [
            failed(subject("appb", "1.0", "4.5"), 7),
            job(subject("appc", "1.0", "4.4"), JobState::Queued, true),
        ];
        let r = report(&c, &["4.4", "4.5"], &subjects, &binaries);
        let t = &r.targets[0];
        let (m44, m45) = (&t.minors[0], &t.minors[1]);
        assert_eq!((m44.r_minor.as_str(), m44.current), ("4.4", false));
        assert_eq!((m45.r_minor.as_str(), m45.current), ("4.5", true));
        assert_eq!((m45.covered, m45.packages), (1, 3));
        assert_eq!(
            m45.sample,
            [(
                "appa".to_owned(),
                "1.10.0".to_owned(),
                "default/second".to_owned()
            )]
        );
        assert_eq!(reason(m45, "appb").0, "failed");
        assert_eq!(
            reason(m45, "appc"),
            ("not_yet_built", json!({ "job": "none" }))
        );
        assert_eq!((m44.covered, m44.packages), (1, 3));
        assert_eq!(m44.sample[0].0, "appb");
        assert_eq!(
            reason(m44, "appa"),
            ("not_yet_built", json!({ "job": "none" }))
        );
        assert_eq!(reason(m44, "appc").1["job"], "parked");
        let j = r.to_json();
        assert_eq!(
            j["targets"][0]["r_minors"][1]["install_sample"][0]["repository"],
            "default/second"
        );
    }

    /// Story 6.3 review: the reason comes from the newest version's build
    /// (by R's order), in each of its states.
    #[test]
    fn the_reason_reads_the_newest_version_in_each_state() {
        let one = |subjects: &[BuildSubject]| {
            let refs: Vec<&BuildSubject> = subjects.iter().collect();
            let m = missing("p", &refs, |_| None);
            (m.reason, m.detail)
        };
        let mut built = subject("p", "1.1", "4.5");
        built.key_state = Some(BuildState::Built);
        let (r, d) = one(&[failed(subject("p", "1.0", "4.5"), 1), built]);
        assert_eq!(
            (r, d["version"].as_str()),
            ("built_with_other_dependencies", Some("1.1"))
        );
        let (r, d) = one(&[
            failed(subject("p", "1.9", "4.5"), 9),
            job(subject("p", "1.10", "4.5"), JobState::Queued, true),
        ]);
        assert_eq!(
            (r, d["job"].as_str(), d["version"].as_str()),
            ("not_yet_built", Some("parked"), Some("1.10"))
        );
        for (state, parked, want) in [
            (JobState::Queued, false, "queued"),
            (JobState::Leased, false, "building"),
            (JobState::Failed, false, "retrying"),
            (JobState::Dead, false, "planned_again"),
            (JobState::Done, false, "done"),
        ] {
            let (r, d) = one(&[
                failed(subject("p", "1.0", "4.5"), 1),
                job(subject("p", "2.0", "4.5"), state, parked),
            ]);
            assert_eq!(
                (r, d["job"].as_str()),
                ("not_yet_built", Some(want)),
                "{state:?}"
            );
        }
        // Only the older version failed: the newest is what counts.
        let (r, _) = one(&[
            job(subject("p", "2.0", "4.5"), JobState::Leased, false),
            failed(subject("p", "1.0", "4.5"), 1),
        ]);
        assert_eq!(r, "not_yet_built");
        let (r, d) = one(&[
            failed(subject("p", "2.0", "4.5"), 3),
            job(subject("p", "1.0", "4.5"), JobState::Leased, false),
        ]);
        assert_eq!((r, d["class"].as_str()), ("failed", Some("compile")));
    }

    /// Story 6.3 review: below the reference top 5,000 the report is
    /// fixture scale: the evidence says so and gives no verdict, and the
    /// JSON's `passable` is null; at the reference scale it judges.
    #[test]
    fn a_fixture_scale_report_gives_no_verdict() {
        let packages = "Package: appa\nVersion: 1.0\n";
        let small = coverage_of("# source: s\n# date: 2026-12-01\nappa\n", packages, 5_000);
        let binaries = [binary("appa", "1.0", "4.5", "default/r")];
        let r = report(&small, &["4.5"], &[], &binaries);
        assert!(!r.assessable());
        let md = r.evidence_markdown();
        assert!(
            md.contains("- Scale: fixture scale (top 5000 of 1 ranked names"),
            "{md}"
        );
        assert!(
            md.contains("| 4.5 | yes | 1 | 1 | 100.00 % | not assessable (fixture scale) |"),
            "{md}"
        );
        assert!(!md.contains("| met |"), "{md}");
        let j = r.to_json();
        assert_eq!(j["ranking"]["scale"], "fixture");
        assert_eq!(j["targets"][0]["r_minors"][0]["passable"], Value::Null);
        let full = coverage_of(&reference_ranking(), packages, REFERENCE_TOP);
        let r = report(&full, &["4.5"], &[], &binaries);
        assert!(r.assessable());
        let md = r.evidence_markdown();
        assert!(md.contains("- Scale: reference"), "{md}");
        assert!(
            md.contains("| 4.5 | yes | 1 | 1 | 100.00 % | met |"),
            "{md}"
        );
        assert_eq!(r.to_json()["targets"][0]["r_minors"][0]["passable"], true);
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
        assert_eq!(c.packages.into_iter().collect::<Vec<_>>(), ["appa", "depx"]);
        assert_eq!(
            c.outside.into_iter().collect::<Vec<_>>(),
            ["BiocGenerics", "Rcpp", "appb"]
        );
    }
}

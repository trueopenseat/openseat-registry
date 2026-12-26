//! Failed builds, their classes and their triage (E06 story 6.3, R8).
//!
//! A failure is read from what the scheduler already keeps, never written
//! beside it: a build key recorded `failed` (the negative cache, classed by
//! the runner's versioned rules), or a build job that went `dead` with no
//! key (blocked by a dependency: `dependency_blocked`, never attempted; any
//! other end: `infrastructure`). A job dead because its inputs left
//! `published` is not a failure: it is planned again; nor is one cancelled
//! because its target, R minor or image left the configuration (story
//! 6.5). Its id is the build
//! job's id; its instance is when it failed (the key's `updated_at`, the
//! job's `finished_at`), so a build that fails again after a retry is
//! untriaged again. A triage (an admin's note) is stored per instance.

use registry_eco_r::compare_r_versions;
use registry_store::{BUILD_BLOCKED_BY, BUILD_OUT_OF_SCOPE, BuildState, BuildSubject, BuildTriage};
use registry_types::id::JobId;
use registry_types::{JobState, Millis, RegistryCode};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

/// The `last_error` prefix of a build job whose inputs left `published`
/// (story 6.1 review F69): planned again, not a failure.
const INPUTS_UNPUBLISHED: &str = registry_store::BUILD_INPUTS_UNPUBLISHED;

/// A failed build's class (E06 R8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// The distribution lacks a system library or tool the build needs.
    SystemRequirement,
    /// The package's own code or build failed.
    Compile,
    /// A dependency could not be installed: blocked by a failed or dead
    /// dependency (never attempted), or missing in the build.
    DependencyBlocked,
    /// The build passed its limit.
    Timeout,
    /// The runner's or the registry's side failed (engine, archive, lease
    /// lost) on every attempt: retried by the scheduler, never cached.
    Infrastructure,
}

impl Class {
    pub const ALL: [Class; 5] = [
        Class::SystemRequirement,
        Class::Compile,
        Class::DependencyBlocked,
        Class::Timeout,
        Class::Infrastructure,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Class::SystemRequirement => "system_requirement",
            Class::Compile => "compile",
            Class::DependencyBlocked => "dependency_blocked",
            Class::Timeout => "timeout",
            Class::Infrastructure => "infrastructure",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Class::ALL.into_iter().find(|c| c.as_str() == text)
    }

    /// The class of a failed key's recorded failure class (the runner's
    /// `dependency` is reported `dependency_blocked`; a class this release
    /// does not know is `compile`).
    fn of_key(class: &str) -> Self {
        match class {
            "system_requirement" => Class::SystemRequirement,
            "timeout" => Class::Timeout,
            "dependency" | "dependency_blocked" => Class::DependencyBlocked,
            _ => Class::Compile,
        }
    }
}

/// One failed build.
#[derive(Clone, Debug, PartialEq)]
pub struct Failure {
    /// The build job's id.
    pub id: JobId,
    pub cache_key: String,
    pub package: String,
    pub version: String,
    pub target: String,
    pub r_minor: String,
    pub class: Class,
    /// Whether a runner attempted the build (a blocked one never was).
    pub attempted: bool,
    pub message: String,
    /// The runner's classification rule (`<version>:<rule>`), when it gave
    /// one.
    pub rule: Option<String>,
    pub failed_at: Millis,
    /// The build log (`{digest, size}`) of a failed key.
    pub log: Option<Value>,
    /// What blocked a blocked build (`{cache_key, package, version,
    /// reason}`).
    pub blocked_by: Option<Value>,
    /// Scheduled retries so far (infrastructure).
    pub retries: i64,
    /// A newer version of the package has a build on the same target and R
    /// minor (story 6.3 review), or another key of this version replaces the
    /// failed one ([`superseded`]): listed, not counted in the shares.
    pub superseded: bool,
    pub triage: Option<BuildTriage>,
}

impl Failure {
    pub fn triaged(&self) -> bool {
        self.triage.is_some()
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id.to_string(),
            "cache_key": self.cache_key,
            "package": self.package,
            "version": self.version,
            "target": self.target,
            "r_minor": self.r_minor,
            "class": self.class.as_str(),
            "attempted": self.attempted,
            "message": self.message,
            "rule": self.rule,
            "failed_at": registry_types::time::rfc3339(self.failed_at),
            "log": self.log,
            "blocked_by": self.blocked_by,
            "retries": self.retries,
            "superseded": self.superseded,
            "state": if self.triaged() { "triaged" } else { "untriaged" },
            "triage": self.triage.as_ref().map(|t| json!({
                "note": t.note,
                "by": { "kind": t.principal.kind.as_str(), "id": t.principal.id },
                "at": registry_types::time::rfc3339(t.triaged_at),
            })),
        })
    }
}

/// Whether `s` is blocked: dead, no key, blocked by a dependency.
pub fn blocked(s: &BuildSubject) -> bool {
    s.key_state.is_none()
        && s.job_state == Some(JobState::Dead)
        && s.last_error
            .as_deref()
            .is_some_and(|e| e.starts_with(BUILD_BLOCKED_BY))
}

/// Whether the build job `j` is dead for a reason that only a new plan ends:
/// blocked by another build, cancelled because it left the configuration, or
/// its inputs were not published. (Any other is infrastructure's, which the
/// retry sweep queues again.)
pub(crate) fn only_planned(j: &registry_store::Job) -> bool {
    let starts = |e: &str| {
        [BUILD_BLOCKED_BY, BUILD_OUT_OF_SCOPE, INPUTS_UNPUBLISHED]
            .iter()
            .any(|p| e.starts_with(p))
    };
    j.state == JobState::Dead && j.last_error.as_deref().is_some_and(starts)
}

/// Whether `s` counts as an attempted build: a key was recorded for it, or
/// a runner leased it, and it is not blocked now (blocked dependants are
/// never attempted builds).
pub fn attempted(s: &BuildSubject) -> bool {
    s.key_state.is_some() || (s.attempts > 0 && !blocked(s))
}

/// The failure `s` is now, without its triage.
pub fn failure_of(s: &BuildSubject) -> Option<Failure> {
    let id = s.job_id?;
    let (class, message, rule, failed_at, log) = match (s.key_state, s.job_state) {
        (Some(BuildState::Failed), _) => {
            let f = s.key_failure.clone().unwrap_or(Value::Null);
            (
                Class::of_key(f["class"].as_str().unwrap_or("")),
                f["message"].as_str().unwrap_or("").to_owned(),
                f["rule"].as_str().map(str::to_owned),
                s.key_updated_at?,
                f.get("log").cloned().filter(|l| !l.is_null()),
            )
        }
        (None, Some(JobState::Dead)) => {
            let e = s.last_error.clone().unwrap_or_default();
            if e.starts_with(INPUTS_UNPUBLISHED) || e.starts_with(BUILD_OUT_OF_SCOPE) {
                return None;
            }
            let class = if e.starts_with(BUILD_BLOCKED_BY) {
                Class::DependencyBlocked
            } else {
                Class::Infrastructure
            };
            (class, e, None, s.finished_at?, None)
        }
        _ => return None,
    };
    let blocked_by = blocked(s)
        .then(|| s.dead_result.as_ref().map(|r| r["blocked_by"].clone()))
        .flatten();
    Some(Failure {
        id,
        cache_key: s.cache_key.clone(),
        package: s.package.clone(),
        version: s.version.clone(),
        target: s.target.clone(),
        r_minor: s.r_minor.clone(),
        class,
        attempted: attempted(s),
        message,
        rule,
        failed_at,
        log,
        blocked_by,
        retries: s.retries,
        superseded: false,
        triage: None,
    })
}

/// What one version of a package replaces another for: its target, R
/// minor and home. Two Bioconductor releases hold their own versions of a
/// package, and neither supersedes the other's (story 6.5).
type BuiltFor<'a> = (&'a str, &'a str, &'a str, Option<&'a str>);

fn built_for(s: &BuildSubject) -> BuiltFor<'_> {
    (
        &s.package,
        &s.target,
        &s.r_minor,
        crate::home::release_of(&s.cache_key),
    )
}

/// Whether a build's image is the one configured now for its target and R
/// minor ([`crate::BuildConfig::on_current_image`]).
pub type OnCurrentImage<'a> = &'a dyn Fn(&BuildSubject) -> bool;

/// Whether `s` is a key that some plan wants, or that is recorded: not a
/// build cancelled, or given up to be planned again.
fn wanted(s: &BuildSubject) -> bool {
    let ended = s
        .last_error
        .as_deref()
        .is_some_and(|e| e.starts_with(INPUTS_UNPUBLISHED) || e.starts_with(BUILD_OUT_OF_SCOPE));
    s.key_state.is_some() || !(s.job_state == Some(JobState::Dead) && ended)
}

/// The cache keys of the subjects that another build supersedes on their
/// target and R minor:
///
/// - of a version, once a newer one (by R's order) has a build there: the
///   failure shares count each package's newest version only, as the
///   coverage report does (story 6.3 review);
/// - a failed build, once another key of the same source is built or wanted
///   in its place (story 6.7, requirement 9; another repository's package of
///   that name and version is no replacement): one planned after it (another
///   image, another version of a `LinkingTo` dependency, a rebuild), or any
///   when the failed one's image is not configured any more. The binary an
///   earlier key built does not make a later failure good.
pub fn superseded<'a>(
    subjects: &'a [BuildSubject],
    current: OnCurrentImage<'_>,
) -> HashSet<&'a str> {
    let mut newest: BTreeMap<BuiltFor<'_>, &str> = BTreeMap::new();
    for s in subjects {
        let at = built_for(s);
        let newer = newest
            .get(&at)
            .is_none_or(|v| compare_r_versions(&s.version, v).is_gt());
        if newer {
            newest.insert(at, s.version.as_str());
        }
    }
    // Of the newest version, by source: the keys wanted there, and when each
    // was first planned.
    let of_source = |s: &'a BuildSubject| (built_for(s), crate::rebuilds::place_of(&s.cache_key));
    let mut keys: BTreeMap<_, Vec<&BuildSubject>> = BTreeMap::new();
    let failed = |s: &BuildSubject| failure_of(s).is_some();
    let old = |s: &BuildSubject| {
        newest
            .get(&built_for(s))
            .is_some_and(|v| compare_r_versions(&s.version, v).is_lt())
    };
    let places: HashSet<_> = subjects
        .iter()
        .filter(|s| failed(s))
        .map(of_source)
        .collect();
    for s in subjects.iter().filter(|s| wanted(s) && !old(s)) {
        let at = of_source(s);
        if places.contains(&at) {
            keys.entry(at).or_default().push(s);
        }
    }
    subjects
        .iter()
        .filter(|s| {
            old(s)
                || (failed(s)
                    && keys.get(&of_source(s)).is_some_and(|all| {
                        let gone = !current(s);
                        all.iter().any(|k| {
                            k.cache_key != s.cache_key
                                && (k.created_at > s.created_at || (gone && current(k)))
                        })
                    }))
        })
        .map(|s| s.cache_key.as_str())
        .collect()
}

/// The failures among `subjects`, each with its triage among `triages`
/// (the one of its instance), by cache key.
pub fn failures(
    subjects: &[BuildSubject],
    triages: &[BuildTriage],
    current: OnCurrentImage<'_>,
) -> Vec<Failure> {
    let old = superseded(subjects, current);
    subjects
        .iter()
        .filter_map(failure_of)
        .map(|mut f| {
            f.superseded = old.contains(f.cache_key.as_str());
            f.triage = triages
                .iter()
                .find(|t| t.job_id == f.id && t.failed_at == f.failed_at)
                .cloned();
            f
        })
        .collect()
}

/// A target's failure counts (R8; PRD counter-metric: untriaged builds
/// below 3 % of attempted builds), over each package's newest version; the
/// superseded builds ([`superseded`]) are left out.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stats {
    /// Attempted builds (blocked ones never are).
    pub attempted: usize,
    /// Failures of attempted builds, and how many of them are untriaged.
    pub failed: usize,
    pub untriaged: usize,
    /// Every current failure (blocked ones included) by class and triage
    /// state.
    pub by_class: BTreeMap<(Class, bool), usize>,
    /// Failures that are superseded, left out of every count above
    /// (story 6.3 review F428: shown so the narrowing is visible).
    pub superseded: usize,
}

impl Stats {
    pub fn of(
        subjects: &[BuildSubject],
        failures: &[Failure],
        current: OnCurrentImage<'_>,
    ) -> Self {
        let old = superseded(subjects, current);
        let mut s = Stats {
            attempted: subjects
                .iter()
                .filter(|s| attempted(s) && !old.contains(s.cache_key.as_str()))
                .count(),
            ..Stats::default()
        };
        s.superseded = failures.iter().filter(|f| f.superseded).count();
        for f in failures.iter().filter(|f| !f.superseded) {
            *s.by_class.entry((f.class, f.triaged())).or_default() += 1;
            if f.attempted {
                s.failed += 1;
                if !f.triaged() {
                    s.untriaged += 1;
                }
            }
        }
        s
    }

    /// Untriaged failures over attempted builds (0 with none attempted):
    /// `registry.build.untriaged_failures`.
    pub fn untriaged_share(&self) -> f64 {
        if self.attempted == 0 {
            0.0
        } else {
            self.untriaged as f64 / self.attempted as f64
        }
    }

    pub fn to_json(&self) -> Value {
        let mut classes = serde_json::Map::new();
        for c in Class::ALL {
            let n = |t| self.by_class.get(&(c, t)).copied().unwrap_or(0);
            classes.insert(
                c.as_str().to_owned(),
                json!({ "untriaged": n(false), "triaged": n(true) }),
            );
        }
        json!({
            "attempted": self.attempted,
            "failed": self.failed,
            "untriaged": self.untriaged,
            "untriaged_share": self.untriaged_share(),
            "superseded": self.superseded,
            "by_class": classes,
        })
    }
}

/// The most characters a triage note holds.
pub const MAX_NOTE: usize = 1000;

/// Why a triage was refused.
#[derive(Clone, Debug, PartialEq)]
pub enum TriageRefused {
    /// No such failure now (unknown id, built, or queued again).
    NotFound,
    /// The note is empty or longer than [`MAX_NOTE`].
    Note(&'static str),
    /// The store failed.
    Error(registry_types::Error),
}

impl TriageRefused {
    pub fn code(&self) -> RegistryCode {
        match self {
            TriageRefused::NotFound => RegistryCode::RequestNotFound,
            TriageRefused::Note(_) => RegistryCode::RequestInvalid,
            TriageRefused::Error(e) => e.code,
        }
    }
}

/// A note's check.
pub fn check_note(note: &str) -> Result<(), TriageRefused> {
    if note.trim().is_empty() {
        return Err(TriageRefused::Note("required"));
    }
    if note.chars().count() > MAX_NOTE {
        return Err(TriageRefused::Note("at most 1000 characters"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_types::Principal;

    fn subject(key: &str) -> BuildSubject {
        BuildSubject {
            cache_key: key.into(),
            package: format!("p-{key}"),
            version: "1.0".into(),
            target: "ubuntu-24.04-x86_64".into(),
            r_minor: "4.5".into(),
            created_at: 1,
            key_state: None,
            key_failure: None,
            key_updated_at: None,
            job_id: Some(JobId::new()),
            job_state: Some(JobState::Queued),
            parked: false,
            last_error: None,
            finished_at: None,
            dead_result: None,
            subject_digest: None,
            retries: 0,
            attempts: 0,
        }
    }

    fn failed_key(key: &str, class: &str) -> BuildSubject {
        let mut s = subject(key);
        s.key_state = Some(BuildState::Failed);
        s.key_failure = Some(json!({ "class": class, "message": "m", "rule": "1:x" }));
        s.key_updated_at = Some(10);
        s.job_state = Some(JobState::Done);
        s.attempts = 1;
        s
    }

    fn dead(key: &str, error: &str, attempts: i64) -> BuildSubject {
        let mut s = subject(key);
        s.job_state = Some(JobState::Dead);
        s.last_error = Some(error.into());
        s.finished_at = Some(20);
        s.attempts = attempts;
        s
    }

    /// Every class from what the scheduler keeps; blocked builds are
    /// failures (dependency blocked) but never attempted builds, and a job
    /// whose inputs left `published` is no failure.
    #[test]
    fn failures_are_classed_and_blocked_ones_are_not_attempted() {
        let mut blocked = dead("b", "build.blocked_by: dep 1.0 (k): its build ended", 0);
        blocked.dead_result = Some(json!({ "blocked_by": { "cache_key": "k" } }));
        let subjects = [
            failed_key("sr", "system_requirement"),
            failed_key("c", "compile"),
            failed_key("d", "dependency"),
            failed_key("t", "timeout"),
            dead("i", "runner.infrastructure", 3),
            dead("l", "lease expired", 3),
            blocked,
            dead("u", "build.inputs_unpublished {}", 1),
            subject("q"),
        ];
        let f = failures(&subjects, &[], &|_| true);
        let classes: Vec<(&str, &str, bool)> = f
            .iter()
            .map(|f| (f.cache_key.as_str(), f.class.as_str(), f.attempted))
            .collect();
        assert_eq!(
            classes,
            [
                ("sr", "system_requirement", true),
                ("c", "compile", true),
                ("d", "dependency_blocked", true),
                ("t", "timeout", true),
                ("i", "infrastructure", true),
                ("l", "infrastructure", true),
                ("b", "dependency_blocked", false),
            ]
        );
        assert_eq!(f[6].blocked_by, Some(json!({ "cache_key": "k" })));
        assert_eq!(f[0].rule.as_deref(), Some("1:x"));
        let st = Stats::of(&subjects, &f, &|_| true);
        // sr, c, d, t, i, l and u were attempted; b (blocked) and q not.
        assert_eq!((st.attempted, st.failed, st.untriaged), (7, 6, 6));
        assert!((st.untriaged_share() - 6.0 / 7.0).abs() < 1e-9);
    }

    /// Story 6.3 review: a failure of a version a newer one supersedes on
    /// the same target and R minor (1.9.0 < 1.10.0 in R's order) is listed,
    /// marked superseded, and counted in neither share.
    #[test]
    fn a_superseded_version_counts_in_no_share() {
        let mut old = failed_key("old", "compile");
        old.package = "pkg".into();
        old.version = "1.9.0".into();
        let mut new = subject("new");
        new.package = "pkg".into();
        new.version = "1.10.0".into();
        new.key_state = Some(BuildState::Built);
        new.attempts = 1;
        let mut other = failed_key("other", "compile");
        other.package = "pkg".into();
        other.version = "1.9.0".into();
        other.r_minor = "4.4".into();
        let subjects = [old, new, other];
        let f = failures(&subjects, &[], &|_| true);
        let marks: Vec<(&str, bool)> = f
            .iter()
            .map(|f| (f.cache_key.as_str(), f.superseded))
            .collect();
        assert_eq!(marks, [("old", true), ("other", false)]);
        assert_eq!(f[0].to_json()["superseded"], true);
        let st = Stats::of(&subjects, &f, &|_| true);
        // new and other attempted; other's failure (4.4: nothing newer
        // there) untriaged.
        assert_eq!((st.attempted, st.failed, st.untriaged), (2, 1, 1));
        assert_eq!(st.by_class.values().sum::<usize>(), 1);
        // Story 6.3 review F428: the failure left out is counted apart.
        assert_eq!(st.superseded, 1);
        assert_eq!(st.to_json()["superseded"], 1);

        // Story 6.5: each Bioconductor release holds its own version.
        let key = |release: &str| format!("build:aa:4.5:u:x:i:-{release}");
        for (newer, superseded) in [("", false), (":bioc-3.22", false), (":bioc-3.21", true)] {
            let mut old = failed_key(&key(":bioc-3.21"), "compile");
            let mut new = subject(&key(newer));
            (old.version, new.version) = ("1.0".into(), "1.1".into());
            new.package.clone_from(&old.package);
            let f = failures(&[old, new], &[], &|_| true);
            assert_eq!(f[0].superseded, superseded, "{newer}");
        }
    }

    /// Story 6.7, requirement 9: a failed key is superseded by the key of the
    /// same version that takes its place, on the same target, R minor and
    /// home: one planned later, whatever became of it, or an earlier one once
    /// the failed one's image is gone. An earlier binary does not hide a
    /// later failure, nor does a build that was cancelled.
    #[test]
    fn a_failed_key_is_superseded_by_the_one_that_replaces_it() {
        let key = |image: &str, end: &str| format!("build:aa:4.5:u:x:{image}:-{end}");
        let of = |mut s: BuildSubject, at: Millis| {
            s.package = "pkg".into();
            s.created_at = at;
            s
        };
        let built = |k: &str| {
            let mut s = subject(k);
            s.key_state = Some(BuildState::Built);
            s.job_state = Some(JobState::Done);
            s.attempts = 1;
            s
        };
        let bad = |k: &str| failed_key(k, "compile");
        let (a, b, again) = (key("a", ""), key("b", ""), key("a", ":r00"));
        let on_b = |s: &BuildSubject| s.cache_key.contains(":b:");
        let any = |_: &BuildSubject| true;
        let gone = format!("{BUILD_OUT_OF_SCOPE}: x");
        type Case<'a> = (
            &'a str,
            BuildSubject,
            BuildSubject,
            OnCurrentImage<'a>,
            bool,
        );
        let cases: Vec<Case<'_>> = vec![
            (
                "a later build",
                of(bad(&a), 1),
                of(built(&b), 2),
                &any,
                true,
            ),
            (
                "a later one queued",
                of(bad(&a), 1),
                of(subject(&b), 2),
                &any,
                true,
            ),
            (
                "a later rebuild failed",
                of(bad(&a), 1),
                of(bad(&again), 2),
                &any,
                true,
            ),
            (
                "an earlier binary",
                of(bad(&b), 2),
                of(built(&a), 1),
                &any,
                false,
            ),
            (
                "the image put back",
                of(bad(&a), 2),
                of(built(&b), 1),
                &on_b,
                true,
            ),
            (
                "neither image is there",
                of(bad(&a), 2),
                of(built(&again), 1),
                &on_b,
                false,
            ),
            (
                "a cancelled one",
                of(bad(&a), 1),
                of(dead(&b, &gone, 0), 2),
                &any,
                false,
            ),
            (
                "a release's",
                of(bad(&a), 1),
                of(built(&key("b", ":bioc-3.22")), 2),
                &any,
                false,
            ),
            (
                "another source of that name and version",
                of(bad(&a), 1),
                of(built(&a.replace(":aa:", ":cc:")), 2),
                &any,
                false,
            ),
        ];
        for (name, failed, other, current, superseded) in cases {
            let of_failed = failed.cache_key.clone();
            let attempted = usize::from(attempted(&other));
            let subjects = [failed, other];
            let f = failures(&subjects, &[], current);
            let own = f.iter().find(|f| f.cache_key == of_failed).unwrap();
            assert_eq!(own.superseded, superseded, "{name}");
            let st = Stats::of(&subjects, &f, current);
            assert_eq!(st.superseded, usize::from(superseded), "{name}");
            assert_eq!(st.attempted, attempted + usize::from(!superseded), "{name}");
        }
        // Another R minor is another place.
        let mut other = of(built(&b), 2);
        other.r_minor = "4.4".into();
        let f = failures(&[of(bad(&a), 1), other], &[], &any);
        assert!(!f[0].superseded);
    }

    /// A triage counts for the failure it was made on only: the same job
    /// failing again later is untriaged again.
    #[test]
    fn a_triage_holds_for_its_failure_only() {
        let s = dead("i", "runner.infrastructure", 3);
        let id = s.job_id.unwrap();
        let t = |at| BuildTriage {
            job_id: id,
            failed_at: at,
            note: "flaky archive".into(),
            principal: Principal::bootstrap_admin(),
            triaged_at: 30,
        };
        let f = failures(std::slice::from_ref(&s), &[t(20)], &|_| true);
        assert!(f[0].triaged());
        assert_eq!(f[0].to_json()["state"], "triaged");
        let f = failures(std::slice::from_ref(&s), &[t(19)], &|_| true);
        assert!(!f[0].triaged());
        let st = Stats::of(std::slice::from_ref(&s), &f, &|_| true);
        assert_eq!(st.to_json()["by_class"]["infrastructure"]["untriaged"], 1);
        assert_eq!(Stats::default().untriaged_share(), 0.0, "none attempted");
        assert_eq!(check_note(" "), Err(TriageRefused::Note("required")));
        assert!(check_note(&"x".repeat(1001)).is_err());
        assert!(check_note("known upstream bug").is_ok());
    }
}

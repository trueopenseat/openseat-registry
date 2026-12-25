//! The system requirements a build is sent, and which failed builds they
//! are new for (rulings F511 to F520).
//!
//! A runner installs every dependency from source in the build container,
//! so a build needs the distribution packages of the package itself and of
//! everything in its `payload.deps`: [`Union`] resolves them together. A
//! failed key is kept (the negative cache) until an input changes, and the
//! list is one: a key whose list now is none it failed with is built again
//! ([`fingerprint`]). A key is compared for that once per failure and rule
//! set ([`examined_stamp`], [`unexamined`]); the comparison is a job of its
//! own, asked for by the retry sweep ([`to_examine`]).

use registry_repo::sysreqs::{self, Platform, Rules};
use registry_store::{BuildExamination, BuildState, BuildSubject, SYSREQS_EXAMINED};
use registry_types::{JobState, Millis};
use registry_worker_kit::build::Sysreqs;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap};

/// How a build's list is made from the rules. Raise it whenever that
/// changes: every failed key is then examined once more. (`1`, never
/// written: the package's own requirements only.)
const SYSREQS_SCHEME: u32 = 2;

/// What a failed key examined now is stamped with.
pub(crate) fn examined_stamp() -> String {
    format!("{SYSREQS_SCHEME}:{}", sysreqs::rules().version())
}

/// Whether `s` is a failed key not examined under `stamp` yet. One whose
/// job is leased still is left for a later sweep: its row cannot be
/// reopened until the job ends.
pub(crate) fn unexamined(s: &BuildSubject, stamp: &str) -> bool {
    s.key_state == Some(BuildState::Failed)
        && s.job_state != Some(JobState::Leased)
        && s.key_failure
            .as_ref()
            .and_then(|f| f[SYSREQS_EXAMINED].as_str())
            != Some(stamp)
}

/// Which of the `stale` keys the sweep asks to have compared now, at most
/// `max` waiting at once (those queued or running count). `asked` holds the
/// last `build.examine` job of each key. First the failures never asked for
/// under `stamp`, then those whose job ended without a
/// comparison (it went dead, or its node does not build the target) at
/// least `retry` ago, the longest ago first: none holds the page, and none
/// is given up.
pub(crate) fn to_examine<'a>(
    stale: &[&'a BuildSubject],
    asked: &[BuildExamination],
    stamp: &str,
    retry: Millis,
    now: Millis,
    max: usize,
) -> Vec<&'a BuildSubject> {
    let asked: HashMap<&str, &BuildExamination> =
        asked.iter().map(|a| (a.cache_key.as_str(), a)).collect();
    let mut waiting = 0;
    let mut due: Vec<(Millis, &BuildSubject)> = Vec::new();
    for s in stale {
        let Some(a) = asked.get(s.cache_key.as_str()) else {
            due.push((0, s));
            continue;
        };
        match a.state {
            JobState::Queued | JobState::Leased => waiting += 1,
            JobState::Failed => {}
            _ => {
                let ended = a.finished_at.unwrap_or(0);
                if a.stamp != stamp || s.key_updated_at.is_some_and(|at| at > ended) {
                    // It was for other rules, or for another failure.
                    due.push((0, s));
                } else if ended.saturating_add(retry) <= now {
                    due.push((ended, s));
                }
            }
        }
    }
    due.sort_by_key(|(at, _)| *at);
    due.truncate(max.saturating_sub(waiting));
    due.into_iter().map(|(_, s)| s).collect()
}

/// The most re-plans the sweep queues of one blocked build
/// ([`replan_due`]).
const MAX_REPLANS: i64 = 8;

/// The wait after the first of them; it doubles with each.
const REPLAN_AFTER_MS: i64 = 300_000;

/// Whether a build dead with `result`, blocked by one that goes on, is
/// planned again now, and how many re-plans it had. The first is at once;
/// a plan that wants the build re-arms it, so one still dead was lost or is
/// wanted by nothing (its request was pruned, its key changed): it is tried
/// again after 5 minutes, doubling, eight times in all (over ten hours). A
/// later want plans it itself.
pub(crate) fn replan_due(result: Option<&Value>, now: Millis) -> (bool, i64) {
    let member = |m: &str| result.and_then(|r| r[m].as_i64()).unwrap_or(0);
    let n = member("replans");
    let next = member("replanned_at").saturating_add(REPLAN_AFTER_MS << (n - 1).clamp(0, 30));
    (n == 0 || (n < MAX_REPLANS && next <= now), n)
}

/// A list of distribution packages as a set: the sha256 hex of the sorted
/// names joined by newlines.
pub(crate) fn fingerprint<'a>(packages: impl IntoIterator<Item = &'a str>) -> String {
    let names: BTreeSet<&str> = packages.into_iter().collect();
    let text = names.into_iter().collect::<Vec<_>>().join("\n");
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// The list in `sysreqs` (a payload's or a failure's member); `None` when
/// there is none.
pub(crate) fn list_of(sysreqs: &Value) -> Option<Vec<String>> {
    let packages = sysreqs["packages"].as_array()?;
    let names = packages.iter().filter_map(Value::as_str);
    Some(names.map(str::to_owned).collect())
}

/// The `SystemRequirements` text of a source's facts, unless it is empty.
pub(crate) fn text_of(facts: &Value) -> Option<&str> {
    let text = facts["extra"][sysreqs::FACTS_KEY].as_str()?;
    (!text.trim().is_empty()).then_some(text)
}

/// Resolves requirement texts together on one platform, each set of texts
/// once: a closure is planned for every R minor, and most of its packages
/// have the same few texts below them.
pub(crate) struct Union {
    rules: &'static Rules,
    platform: Option<Platform>,
    seen: HashMap<Vec<String>, Sysreqs>,
}

impl Union {
    /// On the r-hub rules' `(distribution, release)`; a platform they do
    /// not know needs nothing they could name.
    pub(crate) fn on((distribution, release): &(String, String)) -> Self {
        let rules = sysreqs::rules();
        Self {
            rules,
            platform: rules.platform(distribution, release),
            seen: HashMap::new(),
        }
    }

    /// What packages with these requirement texts need together.
    pub(crate) fn of<'a>(&mut self, texts: impl IntoIterator<Item = &'a str>) -> Sysreqs {
        let texts: BTreeSet<&str> = texts.into_iter().collect();
        let texts: Vec<&str> = texts.into_iter().collect();
        let key: Vec<String> = texts.iter().map(|t| (*t).to_owned()).collect();
        self.seen
            .entry(key)
            .or_insert_with(|| {
                let r = self
                    .platform
                    .as_ref()
                    .map(|p| self.rules.resolve_all(&texts, p))
                    .unwrap_or_default();
                Sysreqs {
                    rules_version: self.rules.version().to_owned(),
                    rules: r.rules,
                    packages: r.packages,
                    ..Sysreqs::default()
                }
            })
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn subject(state: Option<BuildState>, job: JobState, failure: Value) -> BuildSubject {
        BuildSubject {
            cache_key: "k".into(),
            package: "p".into(),
            version: "1.0".into(),
            target: "t".into(),
            r_minor: "4.5".into(),
            key_state: state,
            key_failure: Some(failure),
            key_updated_at: Some(5),
            job_id: Some(registry_types::id::JobId::new()),
            job_state: Some(job),
            parked: false,
            last_error: None,
            finished_at: Some(5),
            dead_result: None,
            subject_digest: None,
            retries: 0,
            attempts: 1,
        }
    }

    /// F515, F517: no stamp, another scheme's and another rule set's are
    /// stale; the current one is not. Nor is a key that is not failed, or
    /// whose job is still leased, examined.
    #[test]
    fn a_failed_key_is_examined_once_per_rule_set() {
        let now = examined_stamp();
        let version = sysreqs::rules().version();
        assert_eq!(now, format!("2:{version}"));
        let failed = Some(BuildState::Failed);
        let done = JobState::Done;
        let stamped = |v: &str| json!({ "class": "compile", (SYSREQS_EXAMINED): v });
        for stale in [
            json!({ "class": "compile" }),
            Value::Null,
            stamped(&format!("1:{version}")),
            stamped("2:r-hub/r-system-requirements@0000 (2020-01-01)"),
        ] {
            assert!(
                unexamined(&subject(failed, done, stale.clone()), &now),
                "{stale}"
            );
        }
        assert!(!unexamined(&subject(failed, done, stamped(&now)), &now));
        let fresh = json!({ "class": "compile" });
        for (state, job) in [
            (None, JobState::Dead),
            (Some(BuildState::Built), done),
            (failed, JobState::Leased),
        ] {
            assert!(!unexamined(&subject(state, job, fresh.clone()), &now));
        }
    }

    /// F519: what waits counts against the bound; one that ended without a
    /// comparison comes back after the interval, behind the new ones.
    #[test]
    fn examinations_are_bounded_and_none_holds_the_page() {
        let failed = Some(BuildState::Failed);
        let mut all = Vec::new();
        for i in 0..7 {
            let mut s = subject(failed, JobState::Done, Value::Null);
            s.cache_key = format!("k{i}");
            s.key_updated_at = Some(100);
            all.push(s);
        }
        let stale: Vec<&BuildSubject> = all.iter().collect();
        let asked = [
            ("k0", JobState::Dead, Some(300), "2:now"),
            ("k1", JobState::Queued, None, "2:now"),
            ("k2", JobState::Done, Some(200), "2:now"),
            ("k3", JobState::Failed, None, "2:now"),
            ("k4", JobState::Dead, Some(50), "2:now"),
            ("k6", JobState::Done, Some(390), "2:earlier"),
        ]
        .map(|(key, state, finished_at, stamp)| BuildExamination {
            cache_key: key.into(),
            state,
            finished_at,
            stamp: stamp.into(),
        });
        let pick = |now, max| -> Vec<&str> {
            let due = to_examine(&stale, &asked, "2:now", 1_000, now, max);
            due.iter().map(|s| s.cache_key.as_str()).collect()
        };
        // k4 failed anew since; k5 was never asked for, k6 under other rules.
        assert_eq!(pick(400, 100), ["k4", "k5", "k6"]);
        assert_eq!(pick(1_200, 100), ["k4", "k5", "k6", "k2"]);
        assert_eq!(pick(5_000, 100), ["k4", "k5", "k6", "k2", "k0"]);
        assert_eq!(pick(5_000, 3), ["k4", "k5"], "one is waiting");
        assert!(pick(5_000, 1).is_empty());
    }

    /// F519: the re-plans of a blocked build back off and end.
    #[test]
    fn a_blocked_build_is_planned_again_a_bounded_number_of_times() {
        let mut result = json!({ "blocked_by": {} });
        let mut at = Vec::new();
        for minute in 0..3 * 24 * 60 {
            let now = 1_000_000 + minute * 60_000;
            let (due, n) = replan_due(Some(&result), now);
            if due {
                at.push(minute);
                result["replans"] = json!(n + 1);
                result["replanned_at"] = json!(now);
            }
        }
        assert_eq!(at, [0, 5, 15, 35, 75, 155, 315, 635]);
        assert!(replan_due(None, 0).0);
    }

    #[test]
    fn lists_are_compared_as_sets() {
        let a = fingerprint(["libxml2-dev", "libuv1-dev"]);
        assert_eq!(a, fingerprint(["libuv1-dev", "libxml2-dev", "libuv1-dev"]));
        assert_ne!(a, fingerprint(["libxml2-dev"]));
        assert_eq!(a, hex::encode(Sha256::digest(b"libuv1-dev\nlibxml2-dev")));
        assert_eq!(
            list_of(&json!({ "packages": ["libxml2-dev", "libuv1-dev"] })),
            Some(vec!["libxml2-dev".to_owned(), "libuv1-dev".to_owned()])
        );
        assert_eq!(list_of(&json!({ "packages": [] })), Some(Vec::new()));
        assert_eq!(list_of(&Value::Null), None);
    }

    /// F511: a platform the rules do not know gives the empty list.
    #[test]
    fn requirements_are_resolved_together() {
        let facts = |t: &str| json!({ "extra": { (sysreqs::FACTS_KEY): t } });
        assert_eq!(text_of(&facts("libxml2")), Some("libxml2"));
        assert_eq!(text_of(&facts(" ")), None);
        assert_eq!(text_of(&json!({ "extra": {} })), None);
        let (xml, uv) = ("libxml2", "libuv");
        let mut noble = Union::on(&("ubuntu".into(), "24.04".into()));
        let both = noble.of([xml, uv]);
        assert_eq!(both, noble.of([uv, xml, uv]));
        assert_eq!(both.packages.len(), 2, "{both:?}");
        assert_eq!(both.rules_version, sysreqs::rules().version());
        assert_eq!(noble.of([xml]).packages, ["libxml2-dev"]);
        assert!(noble.of([]).packages.is_empty());
        let unknown = Union::on(&("plan9".into(), "4".into())).of([xml]);
        assert!(unknown.packages.is_empty() && !unknown.rules_version.is_empty());
    }
}

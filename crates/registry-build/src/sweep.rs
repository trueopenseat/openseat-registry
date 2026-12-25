//! The opt-in full sweep (E06 story 6.5, R5; scope 6.6): with `sweep` in
//! `[build] policy`, every package a CRAN proxy's upstream lists now gets a
//! build on each enabled target for the R minors of today's window, once a
//! UTC day looked for, after everything else.
//!
//! - One `build.full_sweep` job per proxy walks the names the last
//!   `proxy.sync` listed, in order, in short runs. Its result is the
//!   [`SweepState`]: a run commits its cursor with what it queued, so a
//!   walk cut short goes on where it was.
//! - It is a poll, not a subscription: it writes no build request and no
//!   watch. What it finds with a binary, or with a build on its way, it
//!   leaves; the rest it plans, and planning leaves a failed key alone.
//! - It keeps at most [`SWEEP_QUEUE`] builds of its own waiting. The
//!   scheduler ([`Builds::sweeps_due`]) sets a walk going again once there
//!   is room, so the queue is no measure of the catalogue.
//! - It asks the upstream for nothing the proxy does not: the names and
//!   files are those the proxy's own sync recorded, each file is fetched by
//!   an ordinary `proxy.fetch` at pre-scan priority, at most
//!   `[build] sweep_prefetch` a UTC day and proxy, and each once (one whose
//!   fetch went dead again after [`ASK_AGAIN_MS`]).
//! - Its builds run last ([`priority::BUILD_SWEEP`]) and leave room: the
//!   lease keeps one build slot and a quarter of the day's CPU budget free
//!   of them.

use crate::{Builds, CRAN, Tier, failure, hosts_builds};
use registry_repo::SweptFile;
use registry_store::kinds::{build_full_sweep_job, build_full_sweep_key};
use registry_store::{Artifact, Fence, Job, Outbox, Repository, Store};
use registry_types::event::{kind, priority};
use registry_types::id::RepoId;
use registry_types::{DecisionState, JobState, RepoKind, Result};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// The default of `[build] sweep_prefetch`.
pub const SWEEP_PREFETCH: u32 = 1_000;

/// The most builds only the sweep wants that wait at once, over every
/// proxy. The last package planned may take it past this, by its closure.
pub const SWEEP_QUEUE: usize = 1_000;

/// What one run does at most, whichever comes first: names looked at,
/// packages planned (each reads its closure), files asked for.
pub const RUN_NAMES: i64 = 100;
const RUN_PLANS: usize = 20;
const RUN_FETCHES: usize = 100;

/// How long after a file's fetch went dead the sweep asks for it again.
pub const ASK_AGAIN_MS: i64 = 7 * 86_400_000;

/// Where the sweep of one proxy is: the result of its `build.full_sweep`
/// job.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepState {
    /// The UTC day this walk began, or went on, last.
    pub day: String,
    /// The last name handled; `None` at the start.
    pub after: Option<String>,
    /// The walk is over: the next begins on another day.
    pub complete: bool,
    /// Files asked for on `day`.
    pub fetched: u32,
    /// Names looked at and builds asked for by this walk.
    pub looked: u64,
    pub queued: u64,
}

impl SweepState {
    pub fn of(result: Option<&Value>) -> Option<Self> {
        let r = result?;
        Some(Self {
            day: r["day"].as_str()?.to_owned(),
            after: r["after"].as_str().map(str::to_owned),
            complete: r["complete"].as_bool()?,
            fetched: u32::try_from(r["fetched"].as_u64()?).ok()?,
            looked: r["looked"].as_u64()?,
            queued: r["queued"].as_u64()?,
        })
    }

    pub fn to_json(&self) -> Value {
        json!({
            "day": self.day,
            "after": self.after,
            "complete": self.complete,
            "fetched": self.fetched,
            "looked": self.looked,
            "queued": self.queued,
        })
    }

    /// The state a run on `day` goes on from: a new walk when the last is
    /// over, and each day its own count of files.
    fn on(self, day: &str) -> Self {
        if self.day == day {
            return self;
        }
        let day = day.to_owned();
        if self.complete {
            return Self {
                day,
                ..Self::default()
            };
        }
        Self {
            day,
            fetched: 0,
            ..self
        }
    }

    /// Whether nothing is left to do on `day`.
    fn over(&self, day: &str) -> bool {
        self.complete && self.day == day
    }
}

impl<S: Store + Send + Sync> Builds<S> {
    fn sweeps(&self) -> bool {
        self.cfg.policy.contains(&Tier::Sweep) && self.cfg.builds()
    }

    fn today(&self) -> String {
        registry_types::time::utc_date(self.clock.now())
    }

    /// How many more builds the sweep may have waiting.
    async fn sweep_room(&self) -> Result<usize> {
        let waiting = self.store.waiting_builds(priority::BUILD_SWEEP).await?;
        Ok(SWEEP_QUEUE.saturating_sub(usize::try_from(waiting).unwrap_or(usize::MAX)))
    }

    /// The sweep jobs to queue now, for the scheduler: of each active CRAN
    /// proxy whose index was read once and whose walk of today is neither
    /// over nor going on, while there is room for its builds. One count,
    /// and two short reads a proxy.
    pub async fn sweeps_due(&self) -> Result<Outbox> {
        let mut ob = Outbox::new();
        if !self.sweeps() || self.sweep_room().await? == 0 {
            return Ok(ob);
        }
        let day = self.today();
        for r in self.repos.repositories_of_type(CRAN).await? {
            if !hosts_builds(&r) || r.kind != RepoKind::Proxy {
                continue;
            }
            let job = self
                .store
                .job_by_key(kind::BUILD_FULL_SWEEP, &build_full_sweep_key(r.id))
                .await?;
            let due = job.is_none_or(|j| {
                matches!(j.state, JobState::Done | JobState::Dead)
                    && SweepState::of(j.result.as_ref()).is_none_or(|s| !s.over(&day))
            });
            // A proxy that never read its upstream's index lists nothing yet.
            if due && self.repos.index_synced(&r).await? {
                ob.job(build_full_sweep_job(r.id));
            }
        }
        Ok(ob)
    }

    /// With `sweep` out of the policy, what only it wanted and no runner
    /// has yet is cancelled (as [`Self::enter_scope`] cancels: no key, no
    /// failure), under the scheduler's `fence`. A build another tier wants
    /// too has that tier's better band and stays. How many were cancelled.
    /// The walks begin again when the sweep is switched on again.
    pub async fn cancel_sweep(&self, fence: Option<Fence<'_>>) -> Result<u64> {
        if self.cfg.policy.contains(&Tier::Sweep)
            || self.store.waiting_builds(priority::BUILD_SWEEP).await? == 0
        {
            return Ok(0);
        }
        Ok(self
            .store
            .cancel_sweep_builds(fence, self.clock.now())
            .await?)
    }

    /// `build.full_sweep`: the next run of a proxy's walk.
    pub async fn full_sweep(&self, job: &Job) -> Result<Outbox> {
        let mut ob = Outbox::new();
        ob.result = job.result.clone();
        if !self.sweeps() {
            return Ok(ob);
        }
        let repo = job.payload["repo_id"]
            .as_str()
            .and_then(|s| s.parse::<RepoId>().ok());
        let Some(repo) = (match repo {
            Some(id) => self
                .store
                .repository(id)
                .await?
                .filter(|r| hosts_builds(r) && r.kind == RepoKind::Proxy),
            None => None,
        }) else {
            return Ok(ob);
        };
        let day = self.today();
        let state = SweepState::of(job.result.as_ref()).unwrap_or_default();
        if state.over(&day) {
            return Ok(ob);
        }
        let mut state = state.on(&day);
        if state.after.is_none() {
            tracing::info!(repo = %repo.id, event = "build.sweep_started", "the full sweep looks through the upstream's packages");
        }
        let room = self.sweep_room().await?.min(crate::SCOPE_RUN_BUILDS);
        let names = self
            .store
            .upstream_packages(repo.id, state.after.as_deref(), RUN_NAMES)
            .await?;
        let mut last = i64::try_from(names.len()).unwrap_or(i64::MAX) < RUN_NAMES;
        let minors = self.cfg.releases.window(self.clock.now());
        let (mut asked, mut plans, mut fetches) = (0, 0, 0);
        for name in &names {
            if asked >= room || plans >= RUN_PLANS || fetches >= RUN_FETCHES {
                last = false;
                break;
            }
            match self.repos.swept_file(&repo, name).await? {
                SweptFile::NotListed => {}
                SweptFile::Missing(fetch) => {
                    if state.fetched < self.cfg.sweep_prefetch
                        && self.may_ask(&fetch.idempotency_key).await?
                    {
                        ob.job(*fetch);
                        state.fetched += 1;
                        fetches += 1;
                    }
                }
                SweptFile::Held(decision) => {
                    if let Some((d, repo, a)) = self.published_source(decision).await? {
                        let wants = self.unsettled(&repo, &a, &minors).await?;
                        if !wants.is_empty() {
                            plans += 1;
                            match self.plan_wants(&repo, &d, &a, &wants, None).await {
                                Ok(mut o) => {
                                    // Tomorrow's walk looks again: nothing
                                    // to be told of meanwhile.
                                    o.builds.retain(|w| {
                                        !matches!(w, registry_store::BuildWrite::Watch { .. })
                                    });
                                    ob.extend(o);
                                    // A closure and a package of it, both
                                    // planned here, ask for one build once.
                                    ob.drop_repeats();
                                    asked =
                                        ob.jobs.iter().filter(|j| j.kind == kind::BUILD).count();
                                }
                                Err(e) => {
                                    tracing::warn!(decision = %d.id, code = %e.code, error = %e.message, "the full sweep could not plan a package; the next walk tries again");
                                }
                            }
                        }
                    }
                }
            }
            state.after = Some(name.clone());
            state.looked += 1;
        }
        state.queued += u64::try_from(asked).unwrap_or(u64::MAX);
        if last {
            state.complete = true;
            tracing::info!(repo = %repo.id, looked = state.looked, queued = state.queued, fetched = state.fetched, event = "build.sweep_done", "the full sweep looked at every package the upstream lists");
        } else if asked < room {
            // With no room left the scheduler sets it going again.
            ob.job(build_full_sweep_job(repo.id));
        }
        ob.result = Some(state.to_json());
        Ok(ob)
    }

    /// Whether the sweep may ask for a file nobody decided on: it was never
    /// fetched, or its fetch went dead long enough ago.
    async fn may_ask(&self, fetch_key: &str) -> Result<bool> {
        let job = self.store.job_by_key(kind::PROXY_FETCH, fetch_key).await?;
        Ok(job.is_none_or(|j| {
            j.state == JobState::Dead
                && j.finished_at
                    .is_some_and(|at| self.clock.now().saturating_sub(at) >= ASK_AGAIN_MS)
        }))
    }

    /// Where `a` has neither a binary in `repo` nor a build on its way,
    /// among the enabled targets and `minors`. A failed build is not left
    /// out: its plan finds the failed key and leaves it.
    async fn unsettled(
        &self,
        repo: &Repository,
        a: &Artifact,
        minors: &[String],
    ) -> Result<BTreeMap<(String, String), Tier>> {
        let mut open: BTreeMap<(String, String), Tier> = self
            .cfg
            .scope()
            .filter(|s| minors.iter().any(|m| m == s.r_minor))
            .map(|s| ((s.target.name.clone(), s.r_minor.to_owned()), Tier::Sweep))
            .collect();
        // `<target>/<minor>/<file>`: a name built here keeps its first
        // binary in any state (INV-3, F243); an import counts while it is
        // published.
        for (file, state) in self
            .store
            .files_of_version(repo.id, &a.package, &a.version)
            .await?
        {
            let parts: Vec<&str> = file.split('/').collect();
            let imported = match parts[..] {
                [_, _, _] => false,
                [_, _, dir, _] if dir == registry_eco_r::IMPORTED_DIR => true,
                _ => continue,
            };
            if !imported || state == DecisionState::Published {
                open.remove(&(parts[0].to_owned(), parts[1].to_owned()));
            }
        }
        if open.is_empty() {
            return Ok(open);
        }
        let at: Vec<(String, String)> = open.keys().cloned().collect();
        for s in self
            .store
            .build_subjects_of(&a.package, &a.version, &at)
            .await?
            .iter()
            .filter(|s| s.key_state.is_none() && s.subject_digest == Some(a.digest))
        {
            let coming = matches!(
                s.job_state,
                Some(JobState::Queued | JobState::Leased | JobState::Failed)
            ) || failure::failure_of(s)
                .is_some_and(|f| f.class == failure::Class::Infrastructure);
            if coming {
                open.remove(&(s.target.clone(), s.r_minor.clone()));
            }
        }
        Ok(open)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_walk_goes_on_over_midnight_and_a_new_one_begins_a_day_later() {
        let s = SweepState {
            day: "2026-12-25".into(),
            after: Some("m".into()),
            complete: false,
            fetched: 7,
            looked: 40,
            queued: 3,
        };
        assert_eq!(SweepState::of(Some(&s.to_json())), Some(s.clone()));
        assert_eq!(s.clone().on("2026-12-25"), s);
        let next = s.clone().on("2026-12-26");
        assert_eq!((next.after.as_deref(), next.fetched), (Some("m"), 0));
        assert_eq!(next.looked, 40);
        let done = SweepState {
            complete: true,
            ..s
        };
        assert!(done.over("2026-12-25") && !done.over("2026-12-26"));
        let next = done.on("2026-12-26");
        assert_eq!(next.after, None);
        assert!(!next.complete && next.looked == 0 && next.fetched == 0);
        assert_eq!(SweepState::of(None), None);
        assert_eq!(SweepState::of(Some(&json!({}))), None);
    }
}

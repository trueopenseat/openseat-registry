//! The job kind registry (job-lease.yaml `x-kind-registry`) and builders
//! for the jobs E01 enqueues. Kept beside the job table so every crate that
//! enqueues (lifecycle, repository types) and the job service agree.

use crate::model::{Dedupe, NewJob};
use registry_types::Digest;
use registry_types::Millis;
use registry_types::event::{kind, priority};
use registry_types::id::{ArtifactId, RepoId, RowId};
use serde_json::Value;

/// The pool scan jobs are leased from until E03's adapter registration
/// names one (job-lease.yaml E02 `x-kind-registry`; AD-56).
pub const SCAN_POOL: &str = "scanners";

/// Who runs a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Executor {
    /// Leased over `/api/v1/jobs/lease` (or in process by an embedded
    /// adapter through the same service).
    External,
    /// Claimed in process by the active scheduler.
    Internal,
}

/// A registered kind (job-lease.yaml `x-kind-registry`).
#[derive(Clone, Copy, Debug)]
pub struct KindSpec {
    pub name: &'static str,
    pub executor: Executor,
    pub dedupe: Dedupe,
    pub max_attempts: i64,
}

/// The kind registry. Adding a kind is additive.
pub const KINDS: &[KindSpec] = &[
    KindSpec {
        name: kind::SCAN,
        executor: Executor::External,
        dedupe: Dedupe::Forever,
        max_attempts: 5,
    },
    KindSpec {
        name: kind::PROXY_FETCH,
        executor: Executor::Internal,
        dedupe: Dedupe::RearmOnDead,
        max_attempts: 3,
    },
    KindSpec {
        name: kind::INDEX_RENDER,
        executor: Executor::Internal,
        dedupe: Dedupe::Rearm,
        max_attempts: 5,
    },
    KindSpec {
        name: kind::PROXY_SEED,
        executor: Executor::Internal,
        dedupe: Dedupe::Forever,
        max_attempts: 3,
    },
    KindSpec {
        name: kind::PROXY_SEED_PACKAGE,
        executor: Executor::Internal,
        dedupe: Dedupe::Forever,
        max_attempts: 3,
    },
    KindSpec {
        name: kind::PROXY_SYNC,
        executor: Executor::Internal,
        dedupe: Dedupe::Rearm,
        max_attempts: 3,
    },
    KindSpec {
        name: kind::POLICY_REEVALUATE,
        executor: Executor::Internal,
        dedupe: Dedupe::Rearm,
        max_attempts: 5,
    },
    KindSpec {
        name: kind::RESCAN_FANOUT,
        executor: Executor::Internal,
        dedupe: Dedupe::Rearm,
        max_attempts: 5,
    },
    // E06 (build-job.yaml): a build of one cache key, leased by
    // `openseat-registry-runner`; a dead build (its infrastructure failed
    // every attempt) is queued again when the key is planned again.
    KindSpec {
        name: kind::BUILD,
        executor: Executor::External,
        dedupe: Dedupe::RearmOnDead,
        max_attempts: 3,
    },
    // Re-armed: a decision published again (a cleared quarantine) is
    // planned again; planning is idempotent (story 6.1 review F64).
    KindSpec {
        name: kind::BUILD_PLAN,
        executor: Executor::Internal,
        dedupe: Dedupe::Rearm,
        max_attempts: 5,
    },
    // E06 story 6.2: one per demand record (repository, package, version,
    // target, R minor, day); re-armed, planning is idempotent.
    KindSpec {
        name: kind::BUILD_DEMAND,
        executor: Executor::Internal,
        dedupe: Dedupe::Rearm,
        max_attempts: 5,
    },
    // E06 story 6.2: a repository's ranking, once per UTC day (the day is
    // in the key).
    KindSpec {
        name: kind::BUILD_RANK,
        executor: Executor::Internal,
        dedupe: Dedupe::Forever,
        max_attempts: 3,
    },
    // Ruling F519: one per failed build key, queued by the retry sweep.
    KindSpec {
        name: kind::BUILD_EXAMINE,
        executor: Executor::Internal,
        dedupe: Dedupe::Rearm,
        max_attempts: 5,
    },
    // E06 story 6.4: a proxy's binary import, once per UTC hour or per
    // admin run (the slot is in the key).
    KindSpec {
        name: kind::BUILD_IMPORT,
        executor: Executor::Internal,
        dedupe: Dedupe::Forever,
        max_attempts: 3,
    },
    // E09 story 4: one per file; asked for again while the file is unread.
    KindSpec {
        name: kind::LINKS_SCAN,
        executor: Executor::Internal,
        dedupe: Dedupe::Rearm,
        max_attempts: 3,
    },
    // E06 story 6.5: one, installation-wide; it re-arms itself for its next
    // page, its result holding the scope planned and the cursor.
    KindSpec {
        name: kind::BUILD_SCOPE,
        executor: Executor::Internal,
        dedupe: Dedupe::Rearm,
        max_attempts: 5,
    },
    // E06 story 6.5: one per proxy; it re-arms itself for its next run, its
    // result holding the cursor of the day's walk.
    KindSpec {
        name: kind::BUILD_FULL_SWEEP,
        executor: Executor::Internal,
        dedupe: Dedupe::Rearm,
        max_attempts: 5,
    },
];

pub fn spec(name: &str) -> Option<&'static KindSpec> {
    KINDS.iter().find(|k| k.name == name)
}

/// The key of a scan of `digest` by `adapter` at (`adapter_version`, `db_epoch`).
pub fn scan_key(digest: Digest, adapter: &str, adapter_version: &str, db_epoch: &str) -> String {
    format!("scan:{digest}:{adapter}:{adapter_version}:{db_epoch}")
}

/// A scan of `digest` by `adapter` (key `scan:<digest>:<adapter>:<version>:<db_epoch>`).
pub fn scan_job(
    digest: Digest,
    adapter: &str,
    adapter_version: &str,
    db_epoch: &str,
    prio: i64,
    payload: Value,
    timeout_ms: i64,
) -> NewJob {
    NewJob {
        kind: kind::SCAN.to_owned(),
        idempotency_key: scan_key(digest, adapter, adapter_version, db_epoch),
        priority: prio,
        max_attempts: spec(kind::SCAN).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Forever,
        capabilities_required: vec![format!("adapter:{adapter}")],
        payload,
        repo_id: None,
        subject_digest: Some(digest),
        timeout_ms,
        pool: Some(SCAN_POOL.to_owned()),
        not_before: None,
    }
}

/// A render of one package's docs, or of the root (`package = None`).
pub fn render_job(repo: RepoId, package: Option<&str>) -> NewJob {
    let target = package.unwrap_or("/");
    NewJob {
        kind: kind::INDEX_RENDER.to_owned(),
        idempotency_key: format!("render:{repo}:{target}"),
        priority: priority::RENDER,
        max_attempts: spec(kind::INDEX_RENDER).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({ "repo_id": repo.to_string(), "package": package }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 60_000,
        pool: None,
        not_before: None,
    }
}

/// Re-evaluates every current decision of a repository under its
/// effective policy (key `reeval:repo:<repo_id>`; AD-65), without scans.
/// Rearmed: a policy change during a run runs it once more.
pub fn reevaluate_repo_job(repo: RepoId) -> NewJob {
    NewJob {
        kind: kind::POLICY_REEVALUATE.to_owned(),
        idempotency_key: format!("reeval:repo:{repo}"),
        priority: priority::RENDER,
        max_attempts: spec(kind::POLICY_REEVALUATE).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({ "repo_id": repo.to_string() }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: None,
    }
}

/// A timer re-evaluating one decision at `at` (a min_age release, AD-64,
/// OQ-39): key `reeval:decision:<repo_id>:<artifact_id>:<at>`, one per
/// release time, so a later timer never folds into a finished one.
pub fn reevaluate_decision_job(repo: RepoId, artifact: ArtifactId, at: Millis) -> NewJob {
    NewJob {
        kind: kind::POLICY_REEVALUATE.to_owned(),
        idempotency_key: format!("reeval:decision:{repo}:{artifact}:{at}"),
        priority: priority::RENDER,
        max_attempts: spec(kind::POLICY_REEVALUATE).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Forever,
        capabilities_required: vec![],
        payload: serde_json::json!({
            "repo_id": repo.to_string(),
            "artifact_id": artifact.to_string(),
        }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: Some(at),
    }
}

/// One page of rescan run `run` (key `rescan:<adapter>:<version>:<db_epoch>`,
/// AD-62): rearmed until the run is done or superseded.
pub fn rescan_fanout_job(adapter: &str, version: &str, epoch: &str, run: RowId) -> NewJob {
    NewJob {
        kind: kind::RESCAN_FANOUT.to_owned(),
        // One job per run: an epoch announced again is a new run, never
        // the earlier run's job re-armed (story 3.3 review F12).
        idempotency_key: format!(
            "rescan:{}:{}:{}:{run}",
            key_part(adapter),
            key_part(version),
            key_part(epoch)
        ),
        priority: priority::RESCAN,
        max_attempts: spec(kind::RESCAN_FANOUT).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({ "run_id": run.to_string(), "adapter": adapter }),
        repo_id: None,
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: None,
    }
}

/// Re-renders every package doc and the root of `repo`: after the script
/// of its repository type changed (E04 R4). Coalesces with itself only.
pub fn render_all_job(repo: RepoId) -> NewJob {
    NewJob {
        idempotency_key: format!("render:{repo}:*"),
        payload: serde_json::json!({ "repo_id": repo.to_string(), "package": null, "all": true }),
        ..render_job(repo, None)
    }
}

/// Renders a closed day's view of `repo`: one package's documents, or the
/// root's (`package = None`). The view never changes, so its documents are
/// rendered once (story 4.2 review decision 4); a render finding them
/// stored does nothing.
pub fn dated_render_job(repo: RepoId, date: &str, package: Option<&str>) -> NewJob {
    let target = package.unwrap_or("/");
    NewJob {
        idempotency_key: format!("render:{repo}@{date}:{target}"),
        payload: serde_json::json!({ "repo_id": repo.to_string(), "date": date, "package": package }),
        ..render_job(repo, package)
    }
}

/// Renders the view of a historical import of `repo` (story 5.3): every
/// package it picked and the root, under a new view key.
pub fn import_render_job(repo: RepoId, import: RowId) -> NewJob {
    NewJob {
        idempotency_key: format!("render:{repo}~{import}"),
        payload: serde_json::json!({
            "repo_id": repo.to_string(),
            "import_id": import.to_string(),
            "package": null,
        }),
        timeout_ms: 300_000,
        ..render_job(repo, None)
    }
}

/// Plans the renders of `repo`'s view of a closed day: one
/// [`dated_render_job`] per package it lists then, and its root.
pub fn dated_render_all_job(repo: RepoId, date: &str) -> NewJob {
    NewJob {
        idempotency_key: format!("render:{repo}@{date}:*"),
        payload: serde_json::json!({ "repo_id": repo.to_string(), "date": date, "package": null, "all": true }),
        ..render_job(repo, None)
    }
}

/// Plans the renders of every repository's view of a day just closed:
/// one [`dated_render_all_job`] each.
pub fn snapshot_render_job(date: &str) -> NewJob {
    NewJob {
        kind: kind::INDEX_RENDER.to_owned(),
        idempotency_key: format!("render:@{date}"),
        priority: priority::RENDER,
        max_attempts: spec(kind::INDEX_RENDER).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({ "date": date, "package": null }),
        repo_id: None,
        subject_digest: None,
        timeout_ms: 60_000,
        pool: None,
        not_before: None,
    }
}

/// One part of an idempotency key: `%` and `:` percent-encoded, so a `:`
/// inside a part can never make two keys of different parts equal.
pub fn key_part(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '%' => out.push_str("%25"),
            ':' => out.push_str("%3A"),
            c => out.push(c),
        }
    }
    out
}

/// A fetch of one upstream file into a proxy repository (key
/// `fetch:<repo_id>:<package>:<version>:<filename>`, each part through
/// [`key_part`]): one fetch per file across replicas (AD-38). `source` is
/// `proxy_fetch`, `prescan` or `seed`.
pub fn fetch_job(
    repo: RepoId,
    package: &str,
    version: &str,
    filename: &str,
    prio: i64,
    source: &str,
) -> NewJob {
    NewJob {
        kind: kind::PROXY_FETCH.to_owned(),
        idempotency_key: format!(
            "fetch:{repo}:{}:{}:{}",
            key_part(package),
            key_part(version),
            key_part(filename)
        ),
        priority: prio,
        max_attempts: spec(kind::PROXY_FETCH).map_or(3, |s| s.max_attempts),
        dedupe: Dedupe::RearmOnDead,
        capabilities_required: vec![],
        payload: serde_json::json!({
            "repo_id": repo.to_string(),
            "package": package,
            "version": version,
            "filename": filename,
            "source": source,
        }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: None,
    }
}

/// Plans a background seed (key `seed:<seed_id>`): reads the top list if
/// it asks for one, then lists its packages, each with a
/// [`seed_package_job`].
pub fn seed_job(repo: RepoId, seed: RowId) -> NewJob {
    NewJob {
        kind: kind::PROXY_SEED.to_owned(),
        idempotency_key: format!("seed:{seed}"),
        priority: priority::PRESCAN,
        max_attempts: spec(kind::PROXY_SEED).map_or(3, |s| s.max_attempts),
        dedupe: Dedupe::Forever,
        capabilities_required: vec![],
        payload: serde_json::json!({ "repo_id": repo.to_string(), "seed_id": seed.to_string() }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: None,
    }
}

/// Handles package `idx` of a seed (key `seed:<seed_id>:<idx>`).
pub fn seed_package_job(repo: RepoId, seed: RowId, idx: i64) -> NewJob {
    NewJob {
        kind: kind::PROXY_SEED_PACKAGE.to_owned(),
        idempotency_key: format!("seed:{seed}:{idx}"),
        priority: priority::PRESCAN,
        max_attempts: spec(kind::PROXY_SEED_PACKAGE).map_or(3, |s| s.max_attempts),
        dedupe: Dedupe::Forever,
        capabilities_required: vec![],
        payload: serde_json::json!({
            "repo_id": repo.to_string(),
            "seed_id": seed.to_string(),
            "idx": idx,
        }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: None,
    }
}

/// A proxy's scheduled upstream read (key `sync:<repo>`): its whole
/// upstream index (story 5.1), or, without one, its observed packages
/// whose metadata is older than its sync cadence (E07 R4).
pub fn proxy_sync_job(repo: RepoId) -> NewJob {
    NewJob {
        kind: kind::PROXY_SYNC.to_owned(),
        idempotency_key: format!("sync:{repo}"),
        priority: priority::PRESCAN,
        max_attempts: spec(kind::PROXY_SYNC).map_or(3, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({ "repo_id": repo.to_string() }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 3_600_000,
        pool: None,
        not_before: None,
    }
}

/// Plans the builds of a hosted R source decision just published (key
/// `build.plan:<decision_id>`, re-armed by each publication of the
/// decision; E06 build-job.yaml).
pub fn build_plan_job(repo: RepoId, decision: registry_types::id::DecisionId) -> NewJob {
    NewJob {
        kind: kind::BUILD_PLAN.to_owned(),
        idempotency_key: format!("build.plan:{decision}"),
        priority: priority::BUILD,
        max_attempts: spec(kind::BUILD_PLAN).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({
            "repo_id": repo.to_string(),
            "decision_id": decision.to_string(),
        }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: None,
    }
}

/// Plans the builds of a source decision again (key
/// `build.plan:<decision_id>:replan`; E06 story 6.2 review F203, F205): a watch that
/// fired, the daily ranking, or inputs no longer published (F69). Unlike
/// [`build_plan_job`] (a publication or quarantine), it neither re-plans the
/// decisions watching the package nor re-renders the listings of the
/// binaries built with the file: neither changed.
pub fn build_replan_job(repo: RepoId, decision: registry_types::id::DecisionId) -> NewJob {
    let mut j = build_plan_job(repo, decision);
    j.idempotency_key = format!("build.plan:{decision}:replan");
    j.payload["replan"] = serde_json::Value::Bool(true);
    j
}

/// Plans the builds of a source decision again once a binary of it was built
/// for `target` and `r_minor` (key `build.plan:<decision_id>:built:<target>:
/// <r_minor>`; E06 story 6.7): only these, so nothing else the source waits
/// for is raised to its tier's band.
pub fn build_built_job(
    repo: RepoId,
    decision: registry_types::id::DecisionId,
    target: &str,
    r_minor: &str,
) -> NewJob {
    let mut j = build_replan_job(repo, decision);
    j.idempotency_key = format!(
        "build.plan:{decision}:built:{}:{}",
        key_part(target),
        key_part(r_minor)
    );
    j.payload["built"] = serde_json::json!({ "target": target, "r_minor": r_minor });
    j
}

/// The first wait of [`build_later_job`]; each next one is twice as long.
const LATER_MS: Millis = 300_000;

/// The most times in a row a source is planned again by it (ruling F787).
pub const MAX_LATER: i64 = 5;

/// Plans the builds of a source decision again later (E06 story 6.7): the
/// binary that a rebuild would replace kept changing, or the policy could not
/// be asked. The `n`th in a row, from 1; `None` past [`MAX_LATER`]. It asks
/// for no more than the plan it repeats did: no better band than `floor`, and
/// `only` that target and R minor, if either was given. These and the time are
/// in the key, so a plan that queues it is never the job it queues, and two
/// that ask for different things do not become one.
pub fn build_later_job(
    repo: RepoId,
    decision: registry_types::id::DecisionId,
    floor: Option<i64>,
    only: Option<(&str, &str)>,
    n: i64,
    now: Millis,
) -> Option<NewJob> {
    if !(1..=MAX_LATER).contains(&n) {
        return None;
    }
    let at = (now.div_euclid(LATER_MS) + 1 + (1 << (n - 1))) * LATER_MS;
    let mut j = match only {
        Some((target, r_minor)) => build_built_job(repo, decision, target, r_minor),
        None => build_replan_job(repo, decision),
    };
    if let Some(floor) = floor {
        j.idempotency_key.push_str(&format!(":floor-{floor}"));
        j.payload["floor"] = floor.into();
    }
    j.idempotency_key.push_str(&format!(":later:{at}"));
    j.payload["later"] = n.into();
    j.not_before = Some(at);
    Some(j)
}

/// Plans the builds of a source decision whose binary a quarantined
/// dependency holds (key `build.plan:<decision_id>:held`; E06 story 6.7,
/// ruling F785), none at a better band than the backlog's: one quarantine can
/// hold thousands, and the daily budget is to bound what that costs. A key of
/// its own, so that it neither lowers another re-plan nor is raised by one.
pub fn build_held_job(repo: RepoId, decision: registry_types::id::DecisionId) -> NewJob {
    let mut j = build_replan_job(repo, decision);
    j.idempotency_key = format!("build.plan:{decision}:held");
    j.payload["floor"] = priority::BUILD_BACKLOG.into();
    j
}

/// The next page of what the quarantine of the source `dependency` holds
/// ([`build_held_job`]), after the build key `after`.
pub fn build_holds_job(
    repo: RepoId,
    dependency: registry_types::id::DecisionId,
    after: &str,
) -> NewJob {
    let mut j = build_plan_job(repo, dependency);
    j.idempotency_key = format!("build.plan:{dependency}:holds:{}", key_part(after));
    j.payload["holds_after"] = after.into();
    j
}

/// Plans what a repository's recorded requests want and its published
/// sources already offer (key `build.plan:<repo_id>:requested`, with
/// `:<package>` for one package's; else the ranking's requests of any
/// version). `build.demand` and `build.rank` queue it with a request of a
/// source they read as not published: one published before the request was
/// committed was planned without it, and nothing else would plan it again.
/// Leased only once the request is committed, so of the two, whichever
/// commits second is followed by a plan that sees both.
pub fn build_requested_job(repo: RepoId, package: Option<&str>) -> NewJob {
    let of = package.map_or_else(String::new, |p| format!(":{}", key_part(p)));
    NewJob {
        kind: kind::BUILD_PLAN.to_owned(),
        idempotency_key: format!("build.plan:{repo}:requested{of}"),
        priority: priority::BUILD,
        max_attempts: spec(kind::BUILD_PLAN).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({
            "repo_id": repo.to_string(),
            "requested": true,
            "package": package,
        }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: None,
    }
}

/// A build of one cache key (E06 build-job.yaml): keyed by the cache key
/// itself, so a key is built once installation-wide; leased from `pool`
/// by a runner offering `capability` (its target, R minor and image), at
/// `priority` (its tier's band; an existing job is only ever raised).
/// `parked`: not leasable until the keys it waits on are built (story 6.2:
/// [`crate::PARKED`]).
#[allow(clippy::too_many_arguments)]
pub fn build_job(
    cache_key: &str,
    source: Digest,
    pool: &str,
    capability: &str,
    payload: Value,
    timeout_ms: i64,
    priority: i64,
    parked: bool,
) -> NewJob {
    NewJob {
        kind: kind::BUILD.to_owned(),
        idempotency_key: cache_key.to_owned(),
        priority,
        max_attempts: spec(kind::BUILD).map_or(3, |s| s.max_attempts),
        dedupe: Dedupe::RearmOnDead,
        capabilities_required: vec![capability.to_owned()],
        payload,
        repo_id: None,
        subject_digest: Some(source),
        timeout_ms,
        pool: Some(pool.to_owned()),
        not_before: parked.then_some(crate::PARKED),
    }
}

/// The on-demand request of one demand record (E05's `binary.requested`;
/// E06 story 6.2): once per (repository, package, version, target, R
/// minor) and UTC day.
pub fn build_demand_job(
    repo: RepoId,
    package: &str,
    version: &str,
    target: &str,
    r_minor: &str,
    day: &str,
) -> NewJob {
    NewJob {
        kind: kind::BUILD_DEMAND.to_owned(),
        idempotency_key: format!(
            "build.demand:{repo}:{}:{}:{}:{}:{}",
            key_part(package),
            key_part(version),
            key_part(target),
            key_part(r_minor),
            key_part(day)
        ),
        priority: priority::BUILD_ON_DEMAND,
        max_attempts: spec(kind::BUILD_DEMAND).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({
            "repo_id": repo.to_string(),
            "package": package,
            "version": version,
            "target": target,
            "r_minor": r_minor,
        }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: None,
    }
}

/// A repository's demand ranking of UTC day `day` (E06 story 6.2).
pub fn build_rank_job(repo: RepoId, day: &str) -> NewJob {
    NewJob {
        kind: kind::BUILD_RANK.to_owned(),
        idempotency_key: format!("build.rank:{repo}:{}", key_part(day)),
        priority: priority::BUILD_RANKED,
        max_attempts: spec(kind::BUILD_RANK).map_or(3, |s| s.max_attempts),
        dedupe: Dedupe::Forever,
        capabilities_required: vec![],
        payload: serde_json::json!({ "repo_id": repo.to_string(), "day": day }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 600_000,
        pool: None,
        not_before: None,
    }
}

/// The comparison of the failed build key `cache_key` with the system
/// requirements it would be sent now (ruling F519); `stamp` names the rules
/// of the node that asks.
pub fn build_examine_job(cache_key: &str, stamp: &str) -> NewJob {
    NewJob {
        kind: kind::BUILD_EXAMINE.to_owned(),
        idempotency_key: format!("{BUILD_EXAMINE_PREFIX}{cache_key}"),
        priority: priority::BUILD,
        max_attempts: spec(kind::BUILD_EXAMINE).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({ "cache_key": cache_key, "stamp": stamp }),
        repo_id: None,
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: None,
    }
}

/// The idempotency key of a `build.examine` job: this, then the cache key.
pub const BUILD_EXAMINE_PREFIX: &str = "build.examine:";

/// The pass that plans the published sources again once the configured
/// builds grew (E06 story 6.5; build-job.yaml `build.scope`).
pub fn build_scope_job() -> NewJob {
    NewJob {
        kind: kind::BUILD_SCOPE.to_owned(),
        idempotency_key: BUILD_SCOPE_KEY.to_owned(),
        priority: priority::BUILD,
        max_attempts: spec(kind::BUILD_SCOPE).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({}),
        repo_id: None,
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: None,
    }
}

/// The key of the installation's one `build.scope` job.
pub const BUILD_SCOPE_KEY: &str = "build.scope";

/// The key of a proxy's `build.full_sweep` job.
pub fn build_full_sweep_key(repo: RepoId) -> String {
    format!("build.full_sweep:{repo}")
}

/// E06 story 6.5: the next run of a proxy's full sweep.
pub fn build_full_sweep_job(repo: RepoId) -> NewJob {
    NewJob {
        kind: kind::BUILD_FULL_SWEEP.to_owned(),
        idempotency_key: build_full_sweep_key(repo),
        priority: priority::BUILD_SWEEP,
        max_attempts: spec(kind::BUILD_FULL_SWEEP).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({ "repo_id": repo.to_string() }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 300_000,
        pool: None,
        not_before: None,
    }
}

/// A repository's binary import (E06 story 6.4) of `slot`: a UTC hour
/// (`YYYY-MM-DDTHH`, housekeeping) or `run:<ms>` (an admin's run now).
pub fn build_import_job(repo: RepoId, slot: &str) -> NewJob {
    NewJob {
        kind: kind::BUILD_IMPORT.to_owned(),
        idempotency_key: format!("build.import:{repo}:{}", key_part(slot)),
        priority: priority::IMPORT,
        max_attempts: spec(kind::BUILD_IMPORT).map_or(3, |s| s.max_attempts),
        dedupe: Dedupe::Forever,
        capabilities_required: vec![],
        payload: serde_json::json!({ "repo_id": repo.to_string(), "slot": slot }),
        repo_id: Some(repo),
        subject_digest: None,
        timeout_ms: 1_800_000,
        pool: None,
        not_before: None,
    }
}

/// What a [`links_scan_job`]'s key begins with; the artifact's id follows.
pub const LINKS_SCAN_KEY: &str = "links.scan:";

/// Reads what the stored file `artifact` names (E09 story 4).
pub fn links_scan_job(artifact: ArtifactId) -> NewJob {
    NewJob {
        kind: kind::LINKS_SCAN.to_owned(),
        idempotency_key: format!("{LINKS_SCAN_KEY}{artifact}"),
        priority: priority::HOUSEKEEPING,
        max_attempts: spec(kind::LINKS_SCAN).map_or(3, |s| s.max_attempts),
        dedupe: Dedupe::Rearm,
        capabilities_required: vec![],
        payload: serde_json::json!({ "artifact_id": artifact.to_string() }),
        repo_id: None,
        subject_digest: None,
        timeout_ms: 600_000,
        pool: None,
        not_before: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_keys_are_injective_over_their_parts() {
        let repo = RepoId::new();
        let a = fetch_job(repo, "a:b", "1", "f", 0, "seed").idempotency_key;
        let b = fetch_job(repo, "a", "b:1", "f", 0, "seed").idempotency_key;
        assert_ne!(a, b, "a ':' inside a part never collides");
        let c = fetch_job(repo, "a%3Ab", "1", "f", 0, "seed").idempotency_key;
        assert_ne!(a, c, "nor does a literal escape");
        assert_eq!(
            fetch_job(repo, "demo", "1.0", "demo-1.0.tar.gz", 0, "seed").idempotency_key,
            format!("fetch:{repo}:demo:1.0:demo-1.0.tar.gz"),
            "plain parts are unchanged"
        );
        assert_eq!(key_part("1:2.0%"), "1%3A2.0%25");
    }
}

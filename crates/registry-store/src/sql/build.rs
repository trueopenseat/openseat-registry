//! `build_keys` and `job_outputs` (E06 AD-18, migration 0019): the outcome
//! of each R binary cache key, and the blobs runners uploaded for their
//! build jobs.

use super::{SqlStore, get, json_opt, map_error, parsed, parsed_opt, word, write_outbox};
use crate::model::{
    BIOCONDUCTOR_KEY, BIOCONDUCTOR_SCOPE, BUILD_BLOCKED_BY, BUILD_OUT_OF_SCOPE, BinaryName, Blob,
    BuildAttemptCount, BuildDep, BuildExamination, BuildKey, BuildReopen, BuildRequest, BuildScope,
    BuildState, BuildSubject, BuildTriage, BuildWrite, Fence, MissingSource, NewJob, Outbox,
    PARKED, PlannedSources, PublishedBinary, RefusedRebuild, SOURCE_DIRS, SYSREQS_EXAMINED,
    ScopeEntered,
};
use crate::repo::{BuildRepo, StoreError, StoreResult};
use registry_types::event::{kind, priority};
use registry_types::id::{DecisionId, JobId, RepoId};
use registry_types::{DecisionState, Digest, JobState, Millis, Principal, PrincipalKind};
use serde_json::{Value, json};
use sqlx::any::AnyRow;
use sqlx::{Any, Transaction};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Applies an outbox's build scheduler writes inside `tx`, after its jobs
/// (E06 story 6.2). Every writer of build keys and of these rows runs in a
/// `begin_write` transaction, so on Postgres they are serialised by the
/// event counter's lock (and SQLite has one writer): a wait is never
/// written beside a dependency recorded concurrently.
pub(crate) async fn apply(
    tx: &mut Transaction<'static, Any>,
    writes: &[BuildWrite],
    new: &HashSet<String>,
    now: Millis,
) -> StoreResult<()> {
    let done = plain_waits(tx, writes, new, now).await?;
    for w in writes {
        match w {
            BuildWrite::Wait { cache_key, .. } if done.contains(cache_key.as_str()) => {}
            BuildWrite::Wait {
                cache_key,
                deps,
                payload,
            } => {
                subject(tx, cache_key, payload, now).await?;
                wait(tx, cache_key, deps, payload, now).await?;
            }
            BuildWrite::Watch {
                repo,
                package,
                decision,
                missing,
            } => {
                // The plan read the repository outside this transaction:
                // a source published since then would find no watch to
                // fire (its plan read the watches already), so the plan is
                // queued now instead (story 6.2 review F202).
                if *missing && holds_source(tx, *repo, package).await? {
                    super::jobs::enqueue(
                        tx,
                        &crate::kinds::build_replan_job(*repo, *decision),
                        now,
                    )
                    .await?;
                    continue;
                }
                watch(tx, *repo, package, *decision, now).await?;
            }
            BuildWrite::Unwatch {
                repo,
                package,
                decisions,
            } => {
                // Only the watches the plan read (and queued): one written
                // since stays for the next publication.
                for d in decisions {
                    sqlx::query(
                        "DELETE FROM build_watches
                         WHERE repo_id = $1 AND package = $2 AND decision_id = $3",
                    )
                    .bind(repo.to_string())
                    .bind(package.clone())
                    .bind(d.to_string())
                    .execute(&mut **tx)
                    .await
                    .map_err(map_error)?;
                }
            }
            BuildWrite::PruneRequests {
                repo,
                tier,
                before,
                scope,
            } => {
                for (target, minor) in scope {
                    sqlx::query(
                        "DELETE FROM build_requests WHERE repo_id = $1 AND tier = $2
                            AND updated_at < $3 AND target = $4 AND r_minor = $5",
                    )
                    .bind(repo.to_string())
                    .bind(tier.clone())
                    .bind(*before)
                    .bind(target.clone())
                    .bind(minor.clone())
                    .execute(&mut **tx)
                    .await
                    .map_err(map_error)?;
                }
            }
            BuildWrite::Request(r) => {
                // `on_demand` sorts before `ranked`: the better band stays.
                sqlx::query(
                    "INSERT INTO build_requests (repo_id, package, version, target, r_minor, tier,
                        created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
                     ON CONFLICT (repo_id, package, version, target, r_minor) DO UPDATE SET
                        tier = CASE WHEN excluded.tier < build_requests.tier
                            THEN excluded.tier ELSE build_requests.tier END,
                        updated_at = excluded.updated_at",
                )
                .bind(r.repo.to_string())
                .bind(r.package.clone())
                .bind(r.version.clone())
                .bind(r.target.clone())
                .bind(r.r_minor.clone())
                .bind(r.tier.clone())
                .bind(now)
                .execute(&mut **tx)
                .await
                .map_err(map_error)?;
            }
            BuildWrite::WatchSince {
                repo,
                package,
                decision,
                seen,
            } => {
                let newer = source_since(tx, *repo, package, *seen).await?;
                if newer {
                    let job = crate::kinds::build_replan_job(*repo, *decision);
                    super::jobs::enqueue(tx, &job, now).await?;
                } else {
                    watch(tx, *repo, package, *decision, now).await?;
                }
            }
            BuildWrite::Reopen {
                cache_key,
                failed_at,
                fingerprint,
                job,
            } => reopen(tx, cache_key, *failed_at, fingerprint, job, now).await?,
            BuildWrite::Examined {
                cache_key,
                failed_at,
                stamp: examined,
            } => stamp(tx, cache_key, *failed_at, Some(examined)).await?,
            // Events: written by `write_outbox`, with their seqs.
            BuildWrite::Refused(_) => {}
            BuildWrite::Replanned {
                cache_key,
                finished_at,
            } => replanned(tx, cache_key, *finished_at, now).await?,
            BuildWrite::PlanIfScoped {
                repo,
                decision,
                needs,
            } => {
                // Scopes are recorded in a `begin_write` transaction too:
                // one recorded after this one commits starts a pass that
                // finds the source published (ruling F484).
                let (_, scope) = recorded_scope(tx).await?;
                if scope.is_some_and(|s| wants(&s, needs.as_deref())) {
                    let job = crate::kinds::build_plan_job(*repo, *decision);
                    super::jobs::enqueue(tx, &job, now).await?;
                }
            }
            BuildWrite::RestartScope { needs } => {
                let (_, scope) = recorded_scope(tx).await?;
                if let Some(s) = scope.filter(|s| wants(s, needs.as_deref())) {
                    super::jobs::enqueue(tx, &crate::kinds::build_scope_job(), now).await?;
                    write_scope(tx, s.generation + 1, s.scope, false).await?;
                }
            }
        }
    }
    Ok(())
}

/// The most rows one insert of [`plain_waits`] writes.
const ROWS: usize = 500;

/// Writes in sets the waits that need no more than their edges, and returns
/// their keys (story 6.5, F483): those of a job that is not parked, and
/// those of a parked one whose dependencies are all built or on their way,
/// with one of them not built, when this transaction inserted the job
/// (`new`) or it holds the same payload and edges already. The others, to
/// be blocked, released or rewritten, are left to [`wait`], after these: a
/// build it blocks ends its waiters by the edges written here.
async fn plain_waits<'a>(
    tx: &mut Transaction<'static, Any>,
    writes: &'a [BuildWrite],
    new: &HashSet<String>,
    now: Millis,
) -> StoreResult<HashSet<&'a str>> {
    let mut waits: Vec<(&'a str, &'a [BuildDep], &'a Value)> = Vec::new();
    let mut seen: HashSet<&'a str> = HashSet::new();
    for w in writes {
        if let BuildWrite::Wait {
            cache_key,
            deps,
            payload,
        } = w
        {
            if !seen.insert(cache_key) {
                // One key waited for twice: in order, one by one.
                return Ok(HashSet::new());
            }
            waits.push((cache_key, deps, payload));
        }
    }
    if waits.is_empty() {
        return Ok(HashSet::new());
    }
    let reopened: HashSet<&str> = writes
        .iter()
        .filter_map(|w| match w {
            BuildWrite::Reopen { cache_key, .. } => Some(cache_key.as_str()),
            _ => None,
        })
        .collect();
    subjects(tx, &waits, now).await?;
    let own: Vec<&str> = waits.iter().map(|w| w.0).collect();
    let deps: BTreeSet<&str> = waits
        .iter()
        .flat_map(|w| w.1.iter().map(|d| d.cache_key.as_str()))
        .collect();
    let all: Vec<&str> = deps.iter().copied().chain(own.iter().copied()).collect();
    let all: Vec<&str> = all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let deps: Vec<&str> = deps.into_iter().collect();
    let parked = states_of(
        tx,
        &format!(
            "SELECT idempotency_key AS name, state FROM jobs WHERE kind = 'build'
                AND state = 'queued' AND not_before >= {PARKED} AND idempotency_key IN"
        ),
        &own,
    )
    .await?;
    let recorded = states_of(
        tx,
        "SELECT cache_key AS name, state FROM build_keys WHERE cache_key IN",
        &deps,
    )
    .await?;
    let jobs = states_of(
        tx,
        "SELECT idempotency_key AS name, state FROM jobs WHERE kind = 'build' AND idempotency_key IN",
        &all,
    )
    .await?;
    let mut done: HashSet<&'a str> = HashSet::new();
    let mut edges: Vec<(&str, &str)> = Vec::new();
    // Parked by an earlier plan: (key, what it would wait on, payload).
    let mut before: Vec<(&'a str, BTreeSet<&str>, &Value)> = Vec::new();
    for (key, deps, payload) in &waits {
        if reopened.contains(key) {
            // Its job is queued by the write before.
            continue;
        }
        if !parked.contains_key(*key) {
            done.insert(key);
            continue;
        }
        let mut waiting: BTreeSet<&str> = BTreeSet::new();
        let plain = deps.iter().all(|d| {
            let k = d.cache_key.as_str();
            match recorded.get(k).map(String::as_str) {
                Some(state) => state == "built",
                None => {
                    waiting.insert(k);
                    !matches!(
                        jobs.get(k).map(String::as_str),
                        None | Some("dead" | "done")
                    )
                }
            }
        });
        if !plain || waiting.is_empty() {
            continue;
        }
        if new.contains(*key) {
            edges.extend(waiting.into_iter().map(|d| (*key, d)));
            done.insert(key);
        } else {
            before.push((key, waiting, payload));
        }
    }
    let keys: Vec<&str> = before.iter().map(|b| b.0).collect();
    let (payloads, held) = (payloads_of(tx, &keys).await?, edges_of(tx, &keys).await?);
    for (key, waiting, payload) in before {
        let same = payloads.get(key).is_some_and(|p| p == payload)
            && held.get(key).is_some_and(|h| {
                h.len() == waiting.len() && h.iter().all(|d| waiting.contains(d.as_str()))
            });
        if same {
            done.insert(key);
        }
    }
    for part in edges.chunks(ROWS) {
        let rows: Vec<String> = (0..part.len())
            .map(|i| format!("(${}, ${}, $1)", 2 * i + 2, 2 * i + 3))
            .collect();
        let sql = format!(
            "INSERT INTO build_waits (cache_key, dep_key, created_at) VALUES {}
             ON CONFLICT DO NOTHING",
            rows.join(", ")
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(now);
        for (key, dep) in part {
            q = q.bind((*key).to_owned()).bind((*dep).to_owned());
        }
        q.execute(&mut **tx).await.map_err(map_error)?;
    }
    Ok(done)
}

/// [`subject`] for many.
async fn subjects(
    tx: &mut Transaction<'static, Any>,
    waits: &[(&str, &[BuildDep], &Value)],
    now: Millis,
) -> StoreResult<()> {
    let rows: Vec<[&str; 5]> = waits
        .iter()
        .filter_map(|(key, _, p)| {
            Some([
                *key,
                p["source"]["package"].as_str()?,
                p["source"]["version"].as_str()?,
                p["target"].as_str()?,
                p["r_minor"].as_str()?,
            ])
        })
        .collect();
    for part in rows.chunks(ROWS) {
        let values: Vec<String> = (0..part.len())
            .map(|i| {
                let c = |n: usize| 1 + i * 5 + n;
                format!(
                    "(${}, ${}, ${}, ${}, ${}, $1)",
                    c(1),
                    c(2),
                    c(3),
                    c(4),
                    c(5)
                )
            })
            .collect();
        let sql = format!(
            "INSERT INTO build_subjects (cache_key, package, version, target, r_minor, created_at)
             VALUES {} ON CONFLICT DO NOTHING",
            values.join(", ")
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(now);
        for v in part.iter().flatten() {
            q = q.bind((*v).to_owned());
        }
        q.execute(&mut **tx).await.map_err(map_error)?;
    }
    Ok(())
}

/// The payloads of the build jobs `keys`.
async fn payloads_of(
    tx: &mut Transaction<'static, Any>,
    keys: &[&str],
) -> StoreResult<HashMap<String, Value>> {
    let texts = states_of(
        tx,
        "SELECT idempotency_key AS name, payload AS state FROM jobs WHERE kind = 'build' AND idempotency_key IN",
        keys,
    )
    .await?;
    // One that is no JSON is no plan's: rewritten.
    Ok(texts
        .into_iter()
        .filter_map(|(k, t)| Some((k, serde_json::from_str(&t).ok()?)))
        .collect())
}

/// What each of `keys` waits on.
async fn edges_of(
    tx: &mut Transaction<'static, Any>,
    keys: &[&str],
) -> StoreResult<HashMap<String, Vec<String>>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for part in keys.chunks(LIST) {
        let at: Vec<String> = (1..=part.len()).map(|i| format!("${i}")).collect();
        let sql = format!(
            "SELECT cache_key, dep_key FROM build_waits WHERE cache_key IN ({})",
            at.join(", ")
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
        for k in part {
            q = q.bind((*k).to_owned());
        }
        for r in &q.fetch_all(&mut **tx).await.map_err(map_error)? {
            out.entry(get(r, "cache_key")?)
                .or_default()
                .push(get(r, "dep_key")?);
        }
    }
    Ok(out)
}

/// How many decisions [`plannable_sql`] looks at.
const WINDOW: i64 = 500;

/// The sources to plan among the [`WINDOW`] decisions after `$1`, in the
/// order of their ids, and that window's size and last id in each row (one
/// row with no source when there is none). The window is read by the
/// primary key: asked for the next sources at once, both backends read
/// every decision of the installation, or sorted all that are published,
/// for each page (story 6.5).
pub(crate) fn plannable_sql(of: &[PlannedSources]) -> String {
    let kinds: Vec<String> = of
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let (ty, dir) = (2 + 2 * i, 3 + 2 * i);
            let proxies = if p.all_of_proxies {
                "r.kind = 'proxy'"
            } else {
                "(r.kind = 'proxy' AND EXISTS (
                    SELECT 1 FROM build_requests q WHERE q.repo_id = d.repo_id
                        AND q.package = d.package AND q.version IN (d.version, '*')))"
            };
            format!(
                "(r.repo_type = ${ty}
                    AND d.filename = ${dir} || d.package || '_' || d.version || '.tar.gz'
                    AND (r.kind = 'hosted' OR {proxies}))"
            )
        })
        .collect();
    format!(
        "WITH w AS (SELECT * FROM decisions WHERE id > $1 ORDER BY id LIMIT {WINDOW})
         SELECT e.n AS n, e.last AS last, f.id AS id
         FROM (SELECT COUNT(*) AS n, MAX(id) AS last FROM w) AS e
         LEFT JOIN (
            SELECT d.id AS id FROM w d JOIN repositories r ON r.id = d.repo_id
            WHERE d.current = 1 AND d.state = 'published'
                AND d.derived_from_decision_id IS NULL AND r.state = 'active'
                AND ({})) AS f ON 1 = 1
         ORDER BY f.id",
        kinds.join(" OR ")
    )
}

/// The events of type `$1` whose subject, the binary that was to be replaced,
/// has its name still. A decision made since for the same bytes (another
/// policy revision) counts as it.
pub(super) const REFUSED: &str = "SELECT e.repo_id AS repo_id, d.id AS decision_id,
        e.reason AS reason, e.payload AS payload, e.at AS at
     FROM events e JOIN decisions o ON o.id = e.subject_id
     JOIN decisions d ON d.repo_id = o.repo_id AND d.artifact_id = o.artifact_id
        AND d.current = 1 AND d.state IN ('published', 'yanked')
     WHERE e.type = $1 ORDER BY e.seq";

/// Of the `n` build keys from `$2` on, those built with what the repository
/// `$1` does not publish (for `CROSS JOIN` see [`MISSING`]).
pub(super) fn unpublishable_sql(n: usize) -> String {
    let at: Vec<String> = (0..n).map(|i| format!("${}", i + 2)).collect();
    format!(
        "SELECT DISTINCT bd.cache_key FROM build_deps bd
         WHERE bd.cache_key IN ({}) AND NOT EXISTS (
            SELECT 1 FROM artifacts a CROSS JOIN decisions d
             WHERE a.digest = bd.digest AND d.artifact_id = a.id
                AND d.repo_id = $1 AND d.current = 1 AND d.state = 'published')",
        at.join(", ")
    )
}

/// The dependencies of the build key `$2` that are quarantined in `$1`.
/// `CROSS JOIN` has SQLite go by the few dependencies: without statistics (the
/// server never gathers them) it read every quarantined decision of the
/// repository.
pub(super) const HOLDERS: &str = "SELECT DISTINCT bd.digest FROM build_deps bd
             CROSS JOIN artifacts da CROSS JOIN decisions dd
             WHERE bd.cache_key = $2 AND da.digest = bd.digest
                AND dd.artifact_id = da.id AND dd.repo_id = $1
                AND dd.current = 1 AND dd.state = 'quarantined'
             ORDER BY bd.digest";

/// The first quarantined dependency of the derived binary of the decision `$1`
/// in its repository; asked for each download of one (for `CROSS JOIN` see
/// [`HOLDERS`]).
pub(super) const HELD_BY: &str = "SELECT bd.digest FROM decisions d
             JOIN artifacts a ON a.id = d.artifact_id
             JOIN build_keys k ON k.binary_digest = a.digest
             JOIN build_deps bd ON bd.cache_key = k.cache_key
             CROSS JOIN artifacts da CROSS JOIN decisions dd
             WHERE d.id = $1 AND d.derived_from_decision_id IS NOT NULL
                AND da.digest = bd.digest
                AND dd.artifact_id = da.id AND dd.repo_id = d.repo_id
                AND dd.current = 1 AND dd.state = 'quarantined'
             ORDER BY bd.digest LIMIT 1";

/// The dependencies of the build key `$1` that `$2` does not publish.
/// Without `CROSS JOIN` SQLite read every published decision of the repository
/// for each dependency.
pub(super) const MISSING: &str = "SELECT bd.digest FROM build_deps bd
     WHERE bd.cache_key = $1 AND NOT EXISTS (
        SELECT 1 FROM artifacts a CROSS JOIN decisions d
         WHERE a.digest = bd.digest AND d.artifact_id = a.id
            AND d.repo_id = $2 AND d.current = 1 AND d.state = 'published')
     ORDER BY bd.digest";

/// How many build keys [`built_with_sql`] looks at.
const BUILT_WITH: i64 = 500;

/// From how many build keys on a dependency is read as one of many builds.
const MANY: i64 = 20_000;

/// The [`BUILT_WITH`] build keys after `$2` whose builds installed `$1`, each
/// with the source decision of its binary in the repository `$3`, if it holds
/// the binary now. In a window: asked for the next sources at once, Postgres
/// read every decision of the installation for each page.
///
/// The keys of a dependency of `many` builds are read in the order of the
/// primary key from `$2` on, and `|| ''` keeps the index of the digests out:
/// by it each window would sort all of them, which a database may choose.
pub(super) fn built_with_sql(many: bool) -> String {
    let of = if many { "digest || ''" } else { "digest" };
    format!(
        "WITH w AS (SELECT cache_key FROM build_deps WHERE {of} = $1 AND cache_key > $2
                ORDER BY cache_key LIMIT {BUILT_WITH})
         SELECT w.cache_key AS cache_key, d.derived_from_decision_id AS source
         FROM w LEFT JOIN build_keys k ON k.cache_key = w.cache_key
            LEFT JOIN artifacts a ON a.digest = k.binary_digest
            LEFT JOIN decisions d ON d.artifact_id = a.id AND d.repo_id = $3 AND d.current = 1
         ORDER BY w.cache_key"
    )
}

/// Whether anything is built in `scope`, of what `needs` says (`None`: the
/// `cran` repositories').
fn wants(scope: &BuildScope, needs: Option<&str>) -> bool {
    !scope.scope.is_empty() && needs.is_none_or(|n| scope.scope.iter().any(|s| s == n))
}

/// Records what the build of `key` builds (E06 story 6.3, migration 0025):
/// the package, version, target and R minor of its payload. Every planned
/// build job gets a wait write, so every build key has its subject.
async fn subject(
    tx: &mut Transaction<'static, Any>,
    key: &str,
    payload: &Value,
    now: Millis,
) -> StoreResult<()> {
    let text = |v: &Value| v.as_str().map(str::to_owned);
    let (Some(package), Some(version), Some(target), Some(minor)) = (
        text(&payload["source"]["package"]),
        text(&payload["source"]["version"]),
        text(&payload["target"]),
        text(&payload["r_minor"]),
    ) else {
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO build_subjects (cache_key, package, version, target, r_minor, created_at)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(key.to_owned())
    .bind(package)
    .bind(version)
    .bind(target)
    .bind(minor)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

/// The refusals among `builds` not told yet ([`BuildWrite::Refused`]). In a
/// transaction that holds the event counter, so of two plans that refuse one
/// rebuild the second sees the first's.
pub(super) async fn untold_refusals(
    tx: &mut Transaction<'static, Any>,
    builds: &[BuildWrite],
) -> StoreResult<Vec<crate::model::NewEvent>> {
    use registry_types::event::{BINARY_SUPERSEDE_REFUSED, BINARY_SUPERSEDED};
    let mut out: Vec<crate::model::NewEvent> = Vec::new();
    for b in builds {
        let BuildWrite::Refused(e) = b else { continue };
        let last = sqlx::query(
            "SELECT type, reason, payload FROM events
             WHERE digest = $1 AND repo_id = $2 AND type IN ($3, $4)
             ORDER BY seq DESC LIMIT 1",
        )
        .bind(e.digest.map(|d| d.to_string()))
        .bind(e.repo_id.map(|r| r.to_string()))
        .bind(BINARY_SUPERSEDED)
        .bind(BINARY_SUPERSEDE_REFUSED)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_error)?;
        let told = match last {
            None => false,
            Some(r) => {
                let (ty, reason): (String, Option<String>) = (get(&r, "type")?, get(&r, "reason")?);
                ty == BINARY_SUPERSEDE_REFUSED
                    && reason == e.reason
                    && super::json(&r, "payload")?["served_digest"] == e.payload["served_digest"]
            }
        };
        if !told && !out.contains(e) {
            out.push((**e).clone());
        }
    }
    Ok(out)
}

async fn watch(
    tx: &mut Transaction<'static, Any>,
    repo: RepoId,
    package: &str,
    decision: DecisionId,
    now: Millis,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO build_watches (repo_id, package, decision_id, created_at)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(repo.to_string())
    .bind(package.to_owned())
    .bind(decision.to_string())
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

/// Whether a source file of `package` (in a Bioconductor release, in any
/// tree) became an open, non-yanked member of `repo` after the event `seen`.
async fn source_since(
    tx: &mut Transaction<'static, Any>,
    repo: RepoId,
    package: &str,
    seen: i64,
) -> StoreResult<bool> {
    let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM membership
         WHERE repo_id = $1 AND package = $2 AND added_seq > $3 AND removed_seq IS NULL
            AND yanked = 0 AND filename IN ({})",
        source_names()
    )))
    .bind(repo.to_string())
    .bind(package.to_owned())
    .bind(seen)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(n > 0)
}

/// The failed key of a [`BuildWrite::Reopen`] or [`BuildWrite::Examined`]:
/// the failure its writer read.
const FAILED_THEN: &str = "cache_key = $1 AND state = 'failed' AND updated_at = $2";

/// [`BuildWrite::Reopen`]. A key with a binary is left alone: it built, and
/// was refused where it was published, so no other list helps it, and its
/// row holds the binary's dependencies for the gate (`build_deps`). So is
/// one whose job is leased still: its result is recorded and its completion
/// is on its way, or lost (then the job runs again), and with the row gone
/// the job would end `done` with no key, which nothing queues again. Its
/// stamp goes instead, so the sweep examines it once more.
async fn reopen(
    tx: &mut Transaction<'static, Any>,
    key: &str,
    failed_at: Millis,
    fingerprint: &str,
    job: &NewJob,
    now: Millis,
) -> StoreResult<()> {
    let failure: Option<Option<String>> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT failure FROM build_keys WHERE {FAILED_THEN} AND binary_digest IS NULL"
    )))
    .bind(key.to_owned())
    .bind(failed_at)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_error)?;
    let Some(failure) = failure else {
        // Another plan reopened it, or it is another failure by now.
        return Ok(());
    };
    let queued = sqlx::query(
        "UPDATE jobs SET state = 'queued', attempts = 0, priority = $1, payload = $2, pool = $3,
            capabilities_required = $4, timeout_ms = $5, not_before = $6, lease_holder = NULL,
            lease_expires_at = NULL, finished_at = NULL, last_error = NULL, result = NULL,
            rearm = 0, updated_at = $7, revision = revision + 1
         WHERE kind = 'build' AND idempotency_key = $8 AND state <> 'leased'",
    )
    .bind(job.priority)
    .bind(job.payload.to_string())
    .bind(job.pool.clone())
    .bind(Value::from(job.capabilities_required.clone()).to_string())
    .bind(job.timeout_ms)
    .bind(job.not_before.map_or(now, |t| t.max(now)))
    .bind(now)
    .bind(key.to_owned())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?
    .rows_affected();
    if queued == 0 {
        if job_state(tx, key).await?.is_some() {
            return stamp(tx, key, failed_at, None).await;
        }
        super::jobs::enqueue(tx, job, now).await?;
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM build_keys WHERE {FAILED_THEN}"
    )))
    .bind(key.to_owned())
    .bind(failed_at)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    sqlx::query(
        "INSERT INTO build_reopens (cache_key, fingerprint, failure, failed_at, reopened_at)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(key.to_owned())
    .bind(fingerprint.to_owned())
    .bind(failure.unwrap_or_else(|| "null".to_owned()))
    .bind(failed_at)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    count_retry(tx, key, now).await
}

/// Writes (or, `None`, clears) what a failed key was last examined with.
/// `updated_at` stays, so it is the same failure, and its triage note stays.
async fn stamp(
    tx: &mut Transaction<'static, Any>,
    key: &str,
    failed_at: Millis,
    examined: Option<&str>,
) -> StoreResult<()> {
    let row: Option<Option<String>> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT failure FROM build_keys WHERE {FAILED_THEN}"
    )))
    .bind(key.to_owned())
    .bind(failed_at)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_error)?;
    let Some(text) = row else {
        return Ok(());
    };
    let mut failure = match text.and_then(|t| serde_json::from_str(&t).ok()) {
        Some(Value::Object(o)) => o,
        _ => serde_json::Map::new(),
    };
    match examined {
        Some(e) => failure.insert(SYSREQS_EXAMINED.to_owned(), json!(e)),
        None => failure.remove(SYSREQS_EXAMINED),
    };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE build_keys SET failure = $3 WHERE {FAILED_THEN}"
    )))
    .bind(key.to_owned())
    .bind(failed_at)
    .bind(Value::Object(failure).to_string())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

/// [`BuildWrite::Replanned`]: only the dead instance read. Its revision and
/// `finished_at` stay: it is the same failure.
async fn replanned(
    tx: &mut Transaction<'static, Any>,
    key: &str,
    finished_at: Millis,
    now: Millis,
) -> StoreResult<()> {
    const DEAD_THEN: &str =
        "kind = 'build' AND idempotency_key = $1 AND state = 'dead' AND finished_at = $2";
    let row: Option<Option<String>> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT result FROM jobs WHERE {DEAD_THEN}"
    )))
    .bind(key.to_owned())
    .bind(finished_at)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_error)?;
    let Some(Some(Value::Object(mut result))) =
        row.map(|t| t.and_then(|t| serde_json::from_str(&t).ok()))
    else {
        return Ok(());
    };
    let n = result.get("replans").and_then(Value::as_i64).unwrap_or(0);
    result.insert("replans".to_owned(), json!(n + 1));
    result.insert("replanned_at".to_owned(), json!(now));
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE jobs SET result = $3 WHERE {DEAD_THEN}"
    )))
    .bind(key.to_owned())
    .bind(finished_at)
    .bind(Value::Object(result).to_string())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

/// One more round of the build of `key` queued again by the scheduler.
async fn count_retry(
    tx: &mut Transaction<'static, Any>,
    key: &str,
    now: Millis,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO build_retries (cache_key, rounds, last_at) VALUES ($1, 1, $2)
         ON CONFLICT (cache_key) DO UPDATE SET rounds = build_retries.rounds + 1,
            last_at = excluded.last_at",
    )
    .bind(key.to_owned())
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

/// The `build.scope` job's state (`None`: no such job) and the scope it
/// records.
async fn recorded_scope(
    tx: &mut Transaction<'static, Any>,
) -> StoreResult<(Option<String>, Option<BuildScope>)> {
    let row =
        sqlx::query("SELECT state, result FROM jobs WHERE kind = $1 AND idempotency_key = $2")
            .bind(kind::BUILD_SCOPE)
            .bind(crate::kinds::BUILD_SCOPE_KEY)
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_error)?;
    let Some(row) = row else {
        return Ok((None, None));
    };
    let result = json_opt(&row, "result")?;
    Ok((Some(get(&row, "state")?), BuildScope::of(result.as_ref())))
}

/// Writes the state a pass starts from (or, `complete`, needs none for)
/// into the `build.scope` job.
async fn write_scope(
    tx: &mut Transaction<'static, Any>,
    generation: i64,
    scope: Vec<String>,
    complete: bool,
) -> StoreResult<()> {
    let state = BuildScope {
        generation,
        scope,
        after: None,
        at: None,
        complete,
    };
    sqlx::query("UPDATE jobs SET result = $1 WHERE kind = $2 AND idempotency_key = $3")
        .bind(state.to_json().to_string())
        .bind(kind::BUILD_SCOPE)
        .bind(crate::kinds::BUILD_SCOPE_KEY)
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    Ok(())
}

/// Records `scope` as the `build.scope` job's state and queues the job when
/// sources are to be planned for it (whether it was).
async fn record_scope(
    tx: &mut Transaction<'static, Any>,
    scope: &[String],
    now: Millis,
) -> StoreResult<bool> {
    let (state, last) = recorded_scope(tx).await?;
    if state.is_none() && scope.is_empty() {
        // Nothing was ever built here.
        return Ok(false);
    }
    // Always a new one, also for a scope recorded before: a run still going
    // read an older generation, and its page is dropped when it completes
    // (`complete_job`; code review 6.5 E1).
    let generation = last.as_ref().map_or(0, |l| l.generation) + 1;
    if let Some(l) = last.as_ref().filter(|l| l.scope == scope) {
        // Planned, or being planned; a job that went dead goes on.
        let stopped = matches!(state.as_deref(), Some("done" | "dead"));
        if l.complete || !stopped {
            return Ok(false);
        }
        super::jobs::enqueue(tx, &crate::kinds::build_scope_job(), now).await?;
        return Ok(true);
    }
    let shrank = last.is_some_and(|l| l.complete && scope.iter().all(|s| l.scope.contains(s)));
    if !shrank {
        super::jobs::enqueue(tx, &crate::kinds::build_scope_job(), now).await?;
    }
    write_scope(tx, generation, scope.to_vec(), shrank).await?;
    Ok(!shrank)
}

/// SQL: the names a source of a `membership` row's package and version may
/// have, in any tree.
fn source_names() -> String {
    let names: Vec<String> = SOURCE_DIRS
        .iter()
        .map(|d| format!("'{d}' || package || '_' || version || '.tar.gz'"))
        .collect();
    names.join(", ")
}

/// Whether `repo` holds an open, non-yanked source file of `package` (in
/// a Bioconductor release, in any tree).
async fn holds_source(
    tx: &mut Transaction<'static, Any>,
    repo: RepoId,
    package: &str,
) -> StoreResult<bool> {
    let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM membership
         WHERE repo_id = $1 AND package = $2 AND removed_seq IS NULL AND yanked = 0
            AND filename IN ({})",
        source_names()
    )))
    .bind(repo.to_string())
    .bind(package.to_owned())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(n > 0)
}

/// The state of the build job of `key`, `None` when there is none.
async fn job_state(tx: &mut Transaction<'static, Any>, key: &str) -> StoreResult<Option<String>> {
    sqlx::query_scalar("SELECT state FROM jobs WHERE kind = 'build' AND idempotency_key = $1")
        .bind(key.to_owned())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_error)
}

/// Whether the build job of `key` is queued and parked.
async fn parked(tx: &mut Transaction<'static, Any>, key: &str) -> StoreResult<bool> {
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM jobs
         WHERE kind = 'build' AND idempotency_key = $1 AND state = 'queued' AND not_before >= $2",
    )
    .bind(key.to_owned())
    .bind(PARKED)
    .fetch_one(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(n > 0)
}

async fn wait(
    tx: &mut Transaction<'static, Any>,
    key: &str,
    deps: &[BuildDep],
    payload: &Value,
    now: Millis,
) -> StoreResult<()> {
    // A job already released, running or finished is left as it is.
    if !parked(tx, key).await? {
        return Ok(());
    }
    // A parked job builds with what the latest plan resolved.
    sqlx::query(
        "UPDATE jobs SET payload = $1, updated_at = $2, revision = revision + 1
         WHERE kind = 'build' AND idempotency_key = $3 AND state = 'queued'",
    )
    .bind(payload.to_string())
    .bind(now)
    .bind(key.to_owned())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    sqlx::query("DELETE FROM build_waits WHERE cache_key = $1")
        .bind(key.to_owned())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    // Read and written in lists, not one by one: a plan of a closure of n
    // packages waits on up to n^2 / 2 keys a target, and every other write
    // of the installation waits for this transaction (story 6.5).
    let keys: Vec<&str> = deps.iter().map(|d| d.cache_key.as_str()).collect();
    let recorded = states_of(
        tx,
        "SELECT cache_key AS name, state FROM build_keys WHERE cache_key IN",
        &keys,
    )
    .await?;
    let jobs = states_of(
        tx,
        "SELECT idempotency_key AS name, state FROM jobs WHERE kind = 'build' AND idempotency_key IN",
        &keys,
    )
    .await?;
    let mut waiting: Vec<&str> = Vec::new();
    for d in deps {
        match recorded.get(&d.cache_key).map(String::as_str) {
            Some("built") => {}
            Some(_) => {
                if block(tx, key, d, Blocked::KeyFailed, now).await? {
                    end_waiters(tx, vec![key.to_owned()], now).await?;
                }
                return Ok(());
            }
            // No key and no live job to record one (story 6.2 review F201):
            // its job went dead or finished without a result, and nothing
            // would ever release this one.
            None if matches!(
                jobs.get(&d.cache_key).map(String::as_str),
                None | Some("dead" | "done")
            ) =>
            {
                if block(tx, key, d, Blocked::JobEnded, now).await? {
                    end_waiters(tx, vec![key.to_owned()], now).await?;
                }
                return Ok(());
            }
            None => waiting.push(&d.cache_key),
        }
    }
    if waiting.is_empty() {
        return release(tx, key, now).await;
    }
    for part in waiting.chunks(LIST) {
        let rows: Vec<String> = (0..part.len())
            .map(|i| format!("($1, ${}, $2)", i + 3))
            .collect();
        let sql = format!(
            "INSERT INTO build_waits (cache_key, dep_key, created_at) VALUES {}
             ON CONFLICT DO NOTHING",
            rows.join(", ")
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(key.to_owned())
            .bind(now);
        for dep in part {
            q = q.bind((*dep).to_owned());
        }
        q.execute(&mut **tx).await.map_err(map_error)?;
    }
    Ok(())
}

/// The most values one statement lists.
const LIST: usize = 200;

/// The rows of `select` (`SELECT … AS name, state … IN`) for `names`: each
/// one's state. A name without a row is left out.
async fn states_of(
    tx: &mut Transaction<'static, Any>,
    select: &str,
    names: &[&str],
) -> StoreResult<std::collections::HashMap<String, String>> {
    let mut out = std::collections::HashMap::new();
    for part in names.chunks(LIST) {
        let at: Vec<String> = (0..part.len()).map(|i| format!("${}", i + 1)).collect();
        let sql = format!("{select} ({})", at.join(", "));
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
        for n in part {
            q = q.bind((*n).to_owned());
        }
        for r in &q.fetch_all(&mut **tx).await.map_err(map_error)? {
            out.insert(get(r, "name")?, get(r, "state")?);
        }
    }
    Ok(out)
}

/// A parked build job becomes leasable now.
async fn release(tx: &mut Transaction<'static, Any>, key: &str, now: Millis) -> StoreResult<()> {
    sqlx::query(
        "UPDATE jobs SET not_before = $1, updated_at = $1, revision = revision + 1
         WHERE kind = 'build' AND idempotency_key = $2 AND state = 'queued' AND not_before >= $3",
    )
    .bind(now)
    .bind(key.to_owned())
    .bind(PARKED)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    Ok(())
}

/// Why a parked build job is blocked.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Blocked {
    /// The dependency's key failed (the negative cache).
    KeyFailed,
    /// The dependency's build job ended (dead, or done) without a key:
    /// its attempts ran out, its inputs left `published`, it was itself
    /// blocked, or it was cancelled (story 6.2 review F201).
    JobEnded,
}

impl Blocked {
    fn as_str(self) -> &'static str {
        match self {
            Blocked::KeyFailed => "key_failed",
            Blocked::JobEnded => "job_ended",
        }
    }
}

/// A parked build job is blocked by `dep`: dead, never attempted, its
/// result naming the key (E06 R5 `blocked_by`). Whether it was.
async fn block(
    tx: &mut Transaction<'static, Any>,
    key: &str,
    dep: &BuildDep,
    why: Blocked,
    now: Millis,
) -> StoreResult<bool> {
    let result = json!({
        "blocked_by": {
            "cache_key": dep.cache_key,
            "package": dep.package,
            "version": dep.version,
            "reason": why.as_str(),
        }
    });
    let suffix = match why {
        Blocked::KeyFailed => "",
        Blocked::JobEnded => ": its build ended without a result",
    };
    let n = sqlx::query(
        "UPDATE jobs SET state = 'dead', last_error = $1, result = $2, finished_at = $3,
            not_before = $3, updated_at = $3, revision = revision + 1
         WHERE kind = 'build' AND idempotency_key = $4 AND state = 'queued' AND not_before >= $5",
    )
    .bind(format!(
        "{BUILD_BLOCKED_BY}: {} {} ({}){suffix}",
        dep.package, dep.version, dep.cache_key
    ))
    .bind(result.to_string())
    .bind(now)
    .bind(key.to_owned())
    .bind(PARKED)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?
    .rows_affected();
    Ok(n > 0)
}

/// The package and version the build job of `key` builds.
async fn dep_of_job(tx: &mut Transaction<'static, Any>, key: &str) -> StoreResult<BuildDep> {
    let payload: Option<String> = sqlx::query_scalar(
        "SELECT payload FROM jobs WHERE kind = 'build' AND idempotency_key = $1",
    )
    .bind(key.to_owned())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_error)?;
    let p: Value = payload
        .and_then(|p| serde_json::from_str(&p).ok())
        .unwrap_or(Value::Null);
    let text = |f: &str| p["source"][f].as_str().unwrap_or("?").to_owned();
    Ok(BuildDep {
        cache_key: key.to_owned(),
        package: text("package"),
        version: text("version"),
    })
}

/// Blocks the jobs still waiting on any of `ended` (keys whose job ended
/// with no key recorded, or was blocked), and in turn those waiting on
/// them. Edges are transitive, so this is mostly one level; the work list
/// covers waits written by another repository's view of a closure.
async fn end_waiters(
    tx: &mut Transaction<'static, Any>,
    mut ended: Vec<String>,
    now: Millis,
) -> StoreResult<()> {
    let mut seen: std::collections::HashSet<String> = ended.iter().cloned().collect();
    while let Some(k) = ended.pop() {
        let waiters: Vec<String> = sqlx::query_scalar(
            "SELECT cache_key FROM build_waits WHERE dep_key = $1 ORDER BY cache_key",
        )
        .bind(k.clone())
        .fetch_all(&mut **tx)
        .await
        .map_err(map_error)?;
        if waiters.is_empty() {
            continue;
        }
        let dep = dep_of_job(tx, &k).await?;
        for w in waiters {
            sqlx::query("DELETE FROM build_waits WHERE cache_key = $1")
                .bind(w.clone())
                .execute(&mut **tx)
                .await
                .map_err(map_error)?;
            if block(tx, &w, &dep, Blocked::JobEnded, now).await? && seen.insert(w.clone()) {
                ended.push(w);
            }
        }
    }
    Ok(())
}

/// The build job of `key` just ended (dead, or done) in `tx` (story 6.2
/// review F201): with no key recorded, the jobs waiting on it are blocked, as
/// they would be by a failed key, instead of staying parked for good.
pub(crate) async fn build_job_ended(
    tx: &mut Transaction<'static, Any>,
    key: &str,
    now: Millis,
) -> StoreResult<()> {
    let recorded: Option<String> =
        sqlx::query_scalar("SELECT state FROM build_keys WHERE cache_key = $1")
            .bind(key.to_owned())
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_error)?;
    if recorded.is_none() {
        end_waiters(tx, vec![key.to_owned()], now).await?;
    }
    Ok(())
}

/// A key just recorded (or turned failed): its waiters are released when
/// it was the last they waited on, or blocked by it.
async fn resolve(
    tx: &mut Transaction<'static, Any>,
    key: &BuildKey,
    now: Millis,
) -> StoreResult<()> {
    let waiters: Vec<String> = sqlx::query_scalar(
        "SELECT cache_key FROM build_waits WHERE dep_key = $1 ORDER BY cache_key",
    )
    .bind(key.cache_key.clone())
    .fetch_all(&mut **tx)
    .await
    .map_err(map_error)?;
    sqlx::query("DELETE FROM build_waits WHERE dep_key = $1")
        .bind(key.cache_key.clone())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    let dep = BuildDep {
        cache_key: key.cache_key.clone(),
        package: key.package.clone(),
        version: key.version.clone(),
    };
    let mut blocked = Vec::new();
    for w in waiters {
        if key.state == BuildState::Failed {
            sqlx::query("DELETE FROM build_waits WHERE cache_key = $1")
                .bind(w.clone())
                .execute(&mut **tx)
                .await
                .map_err(map_error)?;
            if block(tx, &w, &dep, Blocked::KeyFailed, now).await? {
                blocked.push(w);
            }
            continue;
        }
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM build_waits WHERE cache_key = $1")
            .bind(w.clone())
            .fetch_one(&mut **tx)
            .await
            .map_err(map_error)?;
        if left == 0 {
            release(tx, &w, now).await?;
        }
    }
    // Their own waiters that did not wait on `key` too (another
    // repository's view of a shared key) are blocked by them.
    end_waiters(tx, blocked, now).await
}

/// The dependency digests of a built key's provenance, for the gate.
async fn record_deps(tx: &mut Transaction<'static, Any>, key: &BuildKey) -> StoreResult<()> {
    let digests: Vec<String> = key
        .provenance
        .as_ref()
        .and_then(|p| p["deps"].as_array())
        .into_iter()
        .flatten()
        .filter_map(|d| d["digest"].as_str().map(str::to_owned))
        .collect();
    for d in digests {
        sqlx::query(
            "INSERT INTO build_deps (cache_key, digest) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(key.cache_key.clone())
        .bind(d)
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
    }
    Ok(())
}

const KEY_COLS: &str = "cache_key, source_digest, package, version, target, r_minor, \
    image_digest, state, binary_digest, binary_size, provenance, failure, job_id, \
    created_at, updated_at";

fn key_from(r: &AnyRow) -> StoreResult<BuildKey> {
    let digest: Option<Digest> = parsed_opt(r, "binary_digest")?;
    let size: Option<i64> = get(r, "binary_size")?;
    Ok(BuildKey {
        cache_key: get(r, "cache_key")?,
        source_digest: parsed(r, "source_digest")?,
        package: get(r, "package")?,
        version: get(r, "version")?,
        target: get(r, "target")?,
        r_minor: get(r, "r_minor")?,
        image_digest: get(r, "image_digest")?,
        state: word(r, "state", BuildState::parse)?,
        binary: digest.zip(size),
        provenance: json_opt(r, "provenance")?,
        failure: json_opt(r, "failure")?,
        job_id: parsed_opt(r, "job_id")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
    })
}

fn text(v: &Option<Value>) -> Option<String> {
    v.as_ref().map(Value::to_string)
}

const SUBJECT_SQL: &str = "SELECT s.cache_key AS cache_key, s.package AS package,
        s.version AS version, s.target AS target, s.r_minor AS r_minor,
        s.created_at AS created_at,
        k.state AS key_state, k.failure AS key_failure, k.updated_at AS key_updated_at,
        j.id AS job_id, j.state AS job_state, j.not_before AS not_before,
        j.last_error AS last_error, j.finished_at AS finished_at,
        j.subject_digest AS subject_digest,
        CASE WHEN j.state = 'dead' THEN j.result ELSE NULL END AS dead_result,
        COALESCE(r.rounds, 0) AS rounds,
        (SELECT COUNT(*) FROM build_attempts a WHERE a.job_id = j.id) AS attempt_rows
    FROM build_subjects s
    LEFT JOIN build_keys k ON k.cache_key = s.cache_key
    LEFT JOIN jobs j ON j.kind = 'build' AND j.idempotency_key = s.cache_key
    LEFT JOIN build_retries r ON r.cache_key = s.cache_key";

fn subject_from(r: &AnyRow) -> StoreResult<BuildSubject> {
    let key_state: Option<String> = get(r, "key_state")?;
    let job_state: Option<String> = get(r, "job_state")?;
    let not_before: Option<i64> = get(r, "not_before")?;
    let job_state = job_state
        .map(|s| JobState::parse(&s).ok_or_else(|| super::corrupt("state", &s)))
        .transpose()?;
    Ok(BuildSubject {
        cache_key: get(r, "cache_key")?,
        package: get(r, "package")?,
        version: get(r, "version")?,
        target: get(r, "target")?,
        r_minor: get(r, "r_minor")?,
        created_at: get(r, "created_at")?,
        key_state: key_state
            .map(|s| BuildState::parse(&s).ok_or_else(|| super::corrupt("state", &s)))
            .transpose()?,
        key_failure: json_opt(r, "key_failure")?,
        key_updated_at: get(r, "key_updated_at")?,
        job_id: parsed_opt(r, "job_id")?,
        parked: job_state == Some(JobState::Queued) && not_before.is_some_and(|t| t >= PARKED),
        job_state,
        last_error: get(r, "last_error")?,
        finished_at: get(r, "finished_at")?,
        dead_result: json_opt(r, "dead_result")?,
        subject_digest: parsed_opt(r, "subject_digest")?,
        retries: get(r, "rounds")?,
        attempts: get(r, "attempt_rows")?,
    })
}

/// When the current failure of a build subject happened, if it is one: a
/// failed key at its `updated_at`, or a dead job with no key at its
/// `finished_at` (E06 story 6.3).
async fn failed_at(tx: &mut Transaction<'static, Any>, job: JobId) -> StoreResult<Option<Millis>> {
    let sql = format!("{SUBJECT_SQL} WHERE j.id = $1");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(job.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_error)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let s = subject_from(&row)?;
    Ok(match (s.key_state, s.job_state) {
        (Some(BuildState::Failed), _) => s.key_updated_at,
        (None, Some(JobState::Dead)) => s.finished_at,
        _ => None,
    })
}

impl SqlStore {
    async fn subjects_where(&self, cond: &str, bind: String) -> StoreResult<Vec<BuildSubject>> {
        let sql = format!("{SUBJECT_SQL} WHERE {cond} ORDER BY s.cache_key");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(bind)
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter().map(subject_from).collect()
    }

    async fn keys_where(&self, cond: &str, bind: String) -> StoreResult<Vec<BuildKey>> {
        let sql = format!("SELECT {KEY_COLS} FROM build_keys WHERE {cond} ORDER BY cache_key");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(bind)
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter().map(key_from).collect()
    }

    /// The binary of each key of `target` in the active repositories; with
    /// `built` also those of Bioconductor releases, and the key each was
    /// built under.
    async fn names_of(&self, target: &str, built: bool) -> StoreResult<Vec<BinaryName>> {
        // Every member binary (derived or imported) of an active
        // repository, published or yanked, with its place in its key and,
        // for a derived one, the state of its source's current decision.
        // Three statements whatever the number of binaries (follow-up
        // review R6): the dependency holds and the imports' sources are
        // each read as one set.
        // Those of this target's names alone (story 6.5).
        let prefix = format!("{target}/");
        let release = format!("bioc/{target}+");
        let of_target = "substr(d.filename, 1, length($1)) = $1";
        let of_release = "OR substr(d.filename, 1, length($2)) = $2";
        let of_release = if built { of_release } else { "" };
        let (key, keys) = if built {
            (
                "k.cache_key, k.target, k.r_minor",
                "LEFT JOIN artifacts a ON a.id = d.artifact_id
             LEFT JOIN build_keys k ON k.binary_digest = a.digest
                AND d.derived_from_decision_id IS NOT NULL",
            )
        } else {
            ("NULL AS cache_key, NULL AS target, NULL AS r_minor", "")
        };
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {key}, d.id AS decision_id, d.repo_id AS repo_id, d.package AS package,
                d.version AS version, d.filename AS filename, d.state AS state,
                d.derived_from_decision_id AS derived_from, COALESCE(m.key_seq, m.added_seq) AS key_seq,
                o.name AS org, r.name AS repo,
                (SELECT MIN(bi.source) FROM binary_imports bi
                  WHERE bi.repo_id = d.repo_id AND bi.filename = d.filename
                    AND bi.outcome = 'imported') AS imported_from,
                (SELECT c.state FROM decisions s JOIN decisions c ON c.repo_id = s.repo_id
                    AND c.artifact_id = s.artifact_id AND c.current = 1
                  WHERE s.id = d.derived_from_decision_id LIMIT 1) AS source_state
             FROM decisions d JOIN repositories r ON r.id = d.repo_id
             JOIN organisations o ON o.id = r.org_id
             JOIN membership m ON m.decision_id = d.id AND m.removed_seq IS NULL
             {keys}
             WHERE d.current = 1 AND d.state IN ('published', 'yanked') AND r.state = 'active'
                AND ({of_target} {of_release})
                AND (d.derived_from_decision_id IS NOT NULL
                    OR d.filename LIKE '%/imported/%')
             ORDER BY d.package, d.version, d.filename, o.name, r.name"
        )))
        .bind(prefix.clone());
        let rows = if built {
            rows.bind(release.clone())
        } else {
            rows
        };
        let rows = rows.fetch_all(&self.readers).await.map_err(map_error)?;
        let held: std::collections::HashSet<String> = sqlx::query_scalar(
            "SELECT DISTINCT d.id FROM decisions dd
             JOIN artifacts da ON da.id = dd.artifact_id
             JOIN build_deps bd ON bd.digest = da.digest
             JOIN build_keys k ON k.cache_key = bd.cache_key
             JOIN artifacts a ON a.digest = k.binary_digest
             JOIN decisions d ON d.artifact_id = a.id AND d.repo_id = dd.repo_id
                AND d.current = 1 AND d.derived_from_decision_id IS NOT NULL
             WHERE dd.current = 1 AND dd.state = 'quarantined'",
        )
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?
        .into_iter()
        .collect();
        let imports = self.import_states(None).await?;
        // Ruling F451: per repository and key (package, version, R minor),
        // the member that became one first is the key's only binary. It
        // counts only while it is published and the gate serves it (its
        // source published or yanked, no dependency held; ruling F452 for
        // an import): a hold leaves the key uncovered, the other binary
        // does not step in.
        struct Row {
            key_seq: i64,
            name: BinaryName,
        }
        let mut first: std::collections::BTreeMap<(String, String, String, String), Row> =
            std::collections::BTreeMap::new();
        for r in &rows {
            let filename: String = get(r, "filename")?;
            let of_release = filename.strip_prefix(&release).filter(|_| built);
            let minor = match of_release {
                Some(rest) => rest.split_once('+'),
                None => filename
                    .strip_prefix(&prefix)
                    .and_then(|r| r.split_once('/')),
            };
            let Some((minor, _)) = minor else {
                continue;
            };
            let (org, repo): (String, String) = (get(r, "org")?, get(r, "repo")?);
            let serving = |s: Option<DecisionState>| {
                matches!(s, Some(DecisionState::Published | DecisionState::Yanked))
            };
            let decision: String = get(r, "decision_id")?;
            let state: String = get(r, "state")?;
            let derived: Option<String> = get(r, "derived_from")?;
            let (gate, held, source) = if let Some(source) = derived {
                let state: Option<String> = get(r, "source_state")?;
                let state = state.as_deref().and_then(DecisionState::parse);
                let held = held.contains(&decision);
                (
                    serving(state) && !held,
                    held,
                    (state == Some(DecisionState::Published)).then_some(source),
                )
            } else {
                // No record: an import missing it, not served (R2).
                let key = (get(r, "repo_id")?, filename.clone());
                (serving(imports.get(&key).copied()), false, None)
            };
            // The same bytes may be another target's build, or a release's.
            let cache_key: Option<String> = get(r, "cache_key")?;
            let cache_key = cache_key.filter(|k| {
                k.contains(BIOCONDUCTOR_KEY) == of_release.is_some()
                    && get::<Option<String>>(r, "target").ok().flatten().as_deref() == Some(target)
                    && get::<Option<String>>(r, "r_minor")
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some(minor)
            });
            let row = Row {
                key_seq: get(r, "key_seq")?,
                name: BinaryName {
                    repo: super::parsed(r, "repo_id")?,
                    decision: super::parsed(r, "decision_id")?,
                    binary: PublishedBinary {
                        package: get(r, "package")?,
                        version: get(r, "version")?,
                        r_minor: minor.to_owned(),
                        repository: format!("{org}/{repo}"),
                        imported_from: get(r, "imported_from")?,
                    },
                    serves: gate && state == "published",
                    held,
                    release: of_release.is_some(),
                    source: source
                        .map(|s| s.parse().map_err(|_| super::corrupt("decision", &s)))
                        .transpose()?,
                    cache_key,
                },
            };
            let key = (
                row.name.binary.repository.clone(),
                row.name.binary.package.clone(),
                row.name.binary.version.clone(),
                row.name.binary.r_minor.clone(),
            );
            match first.get(&key) {
                Some(f)
                    if f.key_seq < row.key_seq
                        || (f.key_seq == row.key_seq
                            && (f.name.cache_key.is_some() || row.name.cache_key.is_none())) => {}
                _ => {
                    first.insert(key, row);
                }
            }
        }
        let mut out: Vec<BinaryName> = first.into_values().map(|row| row.name).collect();
        out.sort_by(|a, b| {
            let (a, b) = (&a.binary, &b.binary);
            (&a.package, &a.version, &a.r_minor, &a.repository).cmp(&(
                &b.package,
                &b.version,
                &b.r_minor,
                &b.repository,
            ))
        });
        Ok(out)
    }
}

impl BuildRepo for SqlStore {
    async fn record_build_key(
        &self,
        key: &BuildKey,
        fencing: i64,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<BuildKey> {
        let job = key.job_id.ok_or(StoreError::NotFound)?;
        let mut tx = self.begin_write().await?;
        // Fenced in the writing transaction (story 6.1 review F59).
        Self::leased_job(&mut tx, job, fencing, now).await?;
        sqlx::query(
            "INSERT INTO build_keys (cache_key, source_digest, package, version, target, r_minor,
                image_digest, state, binary_digest, binary_size, provenance, failure, job_id,
                created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
             ON CONFLICT (cache_key) DO NOTHING",
        )
        .bind(key.cache_key.clone())
        .bind(key.source_digest.to_string())
        .bind(key.package.clone())
        .bind(key.version.clone())
        .bind(key.target.clone())
        .bind(key.r_minor.clone())
        .bind(key.image_digest.clone())
        .bind(key.state.as_str())
        .bind(key.binary.map(|(d, _)| d.to_string()))
        .bind(key.binary.map(|(_, s)| s))
        .bind(text(&key.provenance))
        .bind(text(&key.failure))
        .bind(key.job_id.map(|j| j.to_string()))
        .bind(key.created_at)
        .bind(key.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        let sql = format!("SELECT {KEY_COLS} FROM build_keys WHERE cache_key = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(key.cache_key.clone())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_error)?;
        let stored = key_from(&row)?;
        if stored.state == BuildState::Built {
            record_deps(&mut tx, &stored).await?;
        }
        resolve(&mut tx, &stored, now).await?;
        super::write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(stored)
    }

    async fn build_key(&self, cache_key: &str) -> StoreResult<Option<BuildKey>> {
        Ok(self
            .keys_where("cache_key = $1", cache_key.to_owned())
            .await?
            .into_iter()
            .next())
    }

    async fn fail_build_key(
        &self,
        cache_key: &str,
        failure: &Value,
        now: Millis,
    ) -> StoreResult<bool> {
        let mut tx = self.begin_write().await?;
        let n = sqlx::query(
            "UPDATE build_keys SET state = 'failed', failure = $1, updated_at = $2
             WHERE cache_key = $3 AND state = 'built'",
        )
        .bind(failure.to_string())
        .bind(now)
        .bind(cache_key.to_owned())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if n == 1 {
            let sql = format!("SELECT {KEY_COLS} FROM build_keys WHERE cache_key = $1");
            let row = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(cache_key.to_owned())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_error)?;
            resolve(&mut tx, &key_from(&row)?, now).await?;
        }
        tx.commit().await.map_err(map_error)?;
        Ok(n == 1)
    }

    async fn build_reopens(&self, cache_key: &str) -> StoreResult<Vec<BuildReopen>> {
        let rows = sqlx::query(
            "SELECT cache_key, fingerprint, failure, failed_at, reopened_at FROM build_reopens
             WHERE cache_key = $1 ORDER BY reopened_at, fingerprint",
        )
        .bind(cache_key.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| {
                Ok(BuildReopen {
                    cache_key: get(r, "cache_key")?,
                    fingerprint: get(r, "fingerprint")?,
                    failure: super::json(r, "failure")?,
                    failed_at: get(r, "failed_at")?,
                    reopened_at: get(r, "reopened_at")?,
                })
            })
            .collect()
    }

    async fn build_examinations(&self) -> StoreResult<Vec<BuildExamination>> {
        let rows = sqlx::query(
            "SELECT k.cache_key AS cache_key, j.state AS state, j.finished_at AS finished_at,
                j.payload AS payload
             FROM build_keys k JOIN jobs j ON j.kind = $1 AND j.idempotency_key = $2 || k.cache_key
             WHERE k.state = 'failed'",
        )
        .bind(registry_types::event::kind::BUILD_EXAMINE)
        .bind(crate::kinds::BUILD_EXAMINE_PREFIX)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| {
                let payload = super::json(r, "payload")?;
                Ok(BuildExamination {
                    cache_key: get(r, "cache_key")?,
                    state: word(r, "state", JobState::parse)?,
                    finished_at: get(r, "finished_at")?,
                    stamp: payload["stamp"].as_str().unwrap_or("").to_owned(),
                })
            })
            .collect()
    }

    async fn builds_by_binary(&self, digest: Digest) -> StoreResult<Vec<BuildKey>> {
        self.keys_where("binary_digest = $1 AND state = 'built'", digest.to_string())
            .await
    }

    async fn build_holders(&self, repo: RepoId, cache_key: &str) -> StoreResult<Vec<Digest>> {
        let rows: Vec<String> = sqlx::query_scalar(HOLDERS)
            .bind(repo.to_string())
            .bind(cache_key.to_owned())
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter()
            .map(|d| d.parse().map_err(|_| super::corrupt("digest", d)))
            .collect()
    }

    async fn builds_of_source(&self, source: Digest) -> StoreResult<Vec<BuildKey>> {
        self.keys_where("source_digest = $1", source.to_string())
            .await
    }

    async fn put_job_output(
        &self,
        job: JobId,
        fencing: i64,
        blob: &Blob,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin_write().await?;
        Self::leased_job(&mut tx, job, fencing, now).await?;
        sqlx::query(
            "INSERT INTO blobs (digest, size, created_at) VALUES ($1, $2, $3)
             ON CONFLICT (digest) DO NOTHING",
        )
        .bind(blob.digest.to_string())
        .bind(blob.size)
        .bind(blob.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        sqlx::query(
            "INSERT INTO job_outputs (job_id, digest, size, created_at) VALUES ($1, $2, $3, $4)
             ON CONFLICT (job_id, digest) DO NOTHING",
        )
        .bind(job.to_string())
        .bind(blob.digest.to_string())
        .bind(blob.size)
        .bind(blob.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn job_output(&self, job: JobId, digest: Digest) -> StoreResult<Option<i64>> {
        let row = sqlx::query("SELECT size FROM job_outputs WHERE job_id = $1 AND digest = $2")
            .bind(job.to_string())
            .bind(digest.to_string())
            .fetch_optional(&self.readers)
            .await
            .map_err(map_error)?;
        row.as_ref().map(|r| get(r, "size")).transpose()
    }

    async fn build_requests(&self, repo: RepoId, package: &str) -> StoreResult<Vec<BuildRequest>> {
        let rows = sqlx::query(
            "SELECT version, target, r_minor, tier FROM build_requests
             WHERE repo_id = $1 AND package = $2 ORDER BY version, target, r_minor",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| {
                Ok(BuildRequest {
                    repo,
                    package: package.to_owned(),
                    version: get(r, "version")?,
                    target: get(r, "target")?,
                    r_minor: get(r, "r_minor")?,
                    tier: get(r, "tier")?,
                })
            })
            .collect()
    }

    async fn build_requests_since(&self, repo: RepoId, since: Millis) -> StoreResult<i64> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM build_requests
             WHERE repo_id = $1 AND tier = 'on_demand' AND created_at >= $2",
        )
        .bind(repo.to_string())
        .bind(since)
        .fetch_one(&self.readers)
        .await
        .map_err(map_error)
    }

    async fn requested_sources(
        &self,
        repo: RepoId,
        package: Option<&str>,
    ) -> StoreResult<Vec<(String, String, String, DecisionId)>> {
        let which = match package {
            Some(_) => "q.package = $2",
            None => "q.version = '*'",
        };
        let mut q = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT q.version AS requested, d.package AS package,
                d.version AS version, d.id AS decision_id
             FROM build_requests q
             JOIN membership m ON m.repo_id = q.repo_id AND m.package = q.package
                AND m.removed_seq IS NULL AND m.yanked = 0
                AND m.filename = m.package || '_' || m.version || '.tar.gz'
             JOIN decisions d ON d.repo_id = m.repo_id AND d.package = m.package
                AND d.version = m.version AND d.filename = m.filename
                AND d.current = 1 AND d.state = 'published'
                AND d.derived_from_decision_id IS NULL
             WHERE q.repo_id = $1 AND {which}
                AND (q.version = '*' OR q.version = m.version)
             ORDER BY q.version, d.package, d.version"
        )))
        .bind(repo.to_string());
        if let Some(p) = package {
            q = q.bind(p.to_owned());
        }
        let rows = q.fetch_all(&self.readers).await.map_err(map_error)?;
        rows.iter()
            .map(|r| {
                Ok((
                    get(r, "requested")?,
                    get(r, "package")?,
                    get(r, "version")?,
                    parsed(r, "decision_id")?,
                ))
            })
            .collect()
    }

    async fn build_watches(&self, repo: RepoId, package: &str) -> StoreResult<Vec<DecisionId>> {
        let rows = sqlx::query(
            "SELECT decision_id FROM build_watches WHERE repo_id = $1 AND package = $2
             ORDER BY decision_id",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(|r| parsed(r, "decision_id")).collect()
    }

    async fn missing_sources(
        &self,
        repo: RepoId,
        decision: Option<DecisionId>,
        binaries: &[String],
    ) -> StoreResult<Vec<MissingSource>> {
        if binaries.is_empty() {
            return Ok(Vec::new());
        }
        let names: Vec<String> = (0..binaries.len())
            .map(|i| format!("${} || d.package || '_' || d.version || '.tar.gz'", i + 3))
            .collect();
        let sql = format!(
            "SELECT d.package, d.version, w.package AS missing
             FROM build_watches w JOIN decisions d ON d.id = w.decision_id
             WHERE w.repo_id = $1 AND ($2 = '' OR w.decision_id = $2)
                AND d.current = 1 AND d.state = 'published'
                AND w.package NOT IN (
                    SELECT package FROM membership
                    WHERE repo_id = $1 AND removed_seq IS NULL AND yanked = 0
                        AND filename IN ({}))
                AND (SELECT COUNT(*) FROM decisions b
                     WHERE b.repo_id = d.repo_id AND b.package = d.package
                        AND b.version = d.version AND b.current = 1
                        AND b.filename IN ({})) < {}
             ORDER BY d.package, d.version, w.package",
            source_names(),
            names.join(", "),
            binaries.len()
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(repo.to_string())
            .bind(decision.map(|d| d.to_string()).unwrap_or_default());
        for b in binaries {
            q = q.bind(b.clone());
        }
        let rows = q.fetch_all(&self.readers).await.map_err(map_error)?;
        rows.iter()
            .map(|r| {
                Ok(MissingSource {
                    package: get(r, "package")?,
                    version: get(r, "version")?,
                    missing: get(r, "missing")?,
                })
            })
            .collect()
    }

    async fn start_build_attempt(
        &self,
        job: JobId,
        fencing: i64,
        cpus: i64,
        timeout_ms: i64,
        now: Millis,
    ) -> StoreResult<()> {
        let mut tx = self.begin().await?;
        // An attempt still open when the job is granted again never posted
        // a result: its lease ran out (E06 story 6.3: a lease loss shows).
        sqlx::query(
            "UPDATE build_attempts SET finished_at = $1, outcome = 'lease_lost'
             WHERE job_id = $2 AND finished_at IS NULL",
        )
        .bind(now)
        .bind(job.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        sqlx::query(
            "INSERT INTO build_attempts (job_id, fencing, started_at, finished_at, cpus, timeout_ms)
             VALUES ($1, $2, $3, NULL, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(job.to_string())
        .bind(fencing)
        .bind(now)
        .bind(cpus)
        .bind(timeout_ms)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn end_build_attempt(
        &self,
        job: JobId,
        fencing: i64,
        outcome: &str,
        error: Option<&str>,
        now: Millis,
    ) -> StoreResult<()> {
        // Only the attempt of `fencing` (story 6.3 review): the job may
        // already be leased again, and its new attempt is not this one.
        sqlx::query(
            "UPDATE build_attempts SET finished_at = $1, outcome = $2, error = $3
             WHERE job_id = $4 AND fencing = $5 AND finished_at IS NULL",
        )
        .bind(now)
        .bind(outcome.to_owned())
        .bind(error.map(str::to_owned))
        .bind(job.to_string())
        .bind(fencing)
        .execute(&self.writer)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn build_attempt_outcomes(&self, since: Millis) -> StoreResult<Vec<BuildAttemptCount>> {
        let rows = sqlx::query(
            "SELECT s.target AS target, a.outcome AS outcome, COUNT(*) AS n
             FROM build_attempts a
             JOIN jobs j ON j.id = a.job_id
             JOIN build_subjects s ON s.cache_key = j.idempotency_key
             WHERE a.started_at >= $1 AND a.outcome IS NOT NULL
             GROUP BY s.target, a.outcome ORDER BY s.target, a.outcome",
        )
        .bind(since)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| Ok((get(r, "target")?, get(r, "outcome")?, get(r, "n")?)))
            .collect()
    }

    async fn build_subjects(&self, target: Option<&str>) -> StoreResult<Vec<BuildSubject>> {
        self.subjects_where(
            "($1 = '' OR s.target = $1)",
            target.unwrap_or_default().to_owned(),
        )
        .await
    }

    async fn build_subjects_counted(&self, target: &str) -> StoreResult<Vec<BuildSubject>> {
        // Five narrow columns and one lookup for a build with its key, of
        // which there are hundreds of thousands (story 6.5).
        let rows = sqlx::query(
            "SELECT s.cache_key AS cache_key, s.package AS package, s.version AS version,
                s.r_minor AS r_minor, s.created_at AS created_at,
                CASE WHEN k.cache_key IS NOT NULL THEN -1
                    ELSE (SELECT COUNT(*) FROM jobs j JOIN build_attempts a ON a.job_id = j.id
                        WHERE j.kind = 'build' AND j.idempotency_key = s.cache_key) END AS tries
             FROM build_subjects s LEFT JOIN build_keys k ON k.cache_key = s.cache_key
             WHERE s.target = $1",
        )
        .bind(target.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let brief = |r: &AnyRow| -> StoreResult<BuildSubject> {
            let tries: i64 = get(r, "tries")?;
            Ok(BuildSubject {
                cache_key: get(r, "cache_key")?,
                package: get(r, "package")?,
                version: get(r, "version")?,
                target: target.to_owned(),
                r_minor: get(r, "r_minor")?,
                created_at: get(r, "created_at")?,
                key_state: (tries < 0).then_some(BuildState::Built),
                key_failure: None,
                key_updated_at: None,
                job_id: None,
                job_state: None,
                parked: false,
                last_error: None,
                finished_at: None,
                dead_result: None,
                subject_digest: None,
                retries: 0,
                attempts: tries.max(0),
            })
        };
        rows.iter().map(brief).collect()
    }

    async fn unsettled_builds(&self) -> StoreResult<Vec<BuildSubject>> {
        let sql = format!(
            "{SUBJECT_SQL} WHERE s.cache_key IN (
                SELECT cache_key FROM build_keys WHERE state = 'failed'
                UNION SELECT idempotency_key FROM jobs WHERE kind = 'build' AND state = 'dead'
                UNION SELECT cache_key FROM build_retries)
             ORDER BY s.cache_key"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter().map(subject_from).collect()
    }

    async fn fill_build_subjects(&self) -> StoreResult<u64> {
        // Asked every minute and hardly ever needed: whether one is missing
        // is read first, by the keys alone, and no write of the
        // installation waits for it (story 6.5, F483).
        let missing: Option<i32> = sqlx::query_scalar(
            "SELECT 1 WHERE EXISTS (SELECT 1 FROM build_keys k WHERE NOT EXISTS (
                    SELECT 1 FROM build_subjects s WHERE s.cache_key = k.cache_key))
                OR EXISTS (SELECT 1 FROM jobs j WHERE j.kind = 'build' AND NOT EXISTS (
                    SELECT 1 FROM build_subjects s WHERE s.cache_key = j.idempotency_key))",
        )
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        if missing.is_none() {
            return Ok(0);
        }
        let keys = "INSERT INTO build_subjects
                (cache_key, package, version, target, r_minor, created_at)
            SELECT k.cache_key, k.package, k.version, k.target, k.r_minor, k.created_at
            FROM build_keys k
            WHERE NOT EXISTS (SELECT 1 FROM build_subjects s WHERE s.cache_key = k.cache_key)
            ON CONFLICT DO NOTHING";
        // Only build jobs' payloads are read as JSON (Postgres: in a
        // materialized CTE, so no other kind's payload is ever cast, and a
        // `\u0000` escape, which Postgres' JSON refuses, read as U+FFFD),
        // as in 0025.
        let jobs = match self.backend {
            super::Backend::Postgres => {
                "WITH b AS MATERIALIZED (
                    SELECT j.idempotency_key AS cache_key,
                        replace(j.payload, chr(92) || 'u0000', chr(92) || 'ufffd')::json AS p,
                        j.created_at AS created_at
                    FROM jobs j
                    WHERE j.kind = 'build' AND NOT EXISTS (SELECT 1 FROM build_subjects s
                        WHERE s.cache_key = j.idempotency_key))
                INSERT INTO build_subjects
                    (cache_key, package, version, target, r_minor, created_at)
                SELECT cache_key, p->'source'->>'package', p->'source'->>'version',
                    p->>'target', p->>'r_minor', created_at
                FROM b
                WHERE p->'source'->>'package' IS NOT NULL
                    AND p->'source'->>'version' IS NOT NULL
                    AND p->>'target' IS NOT NULL AND p->>'r_minor' IS NOT NULL
                ON CONFLICT DO NOTHING"
            }
            super::Backend::Sqlite => {
                "INSERT INTO build_subjects
                    (cache_key, package, version, target, r_minor, created_at)
                SELECT j.idempotency_key, json_extract(j.payload, '$.source.package'),
                    json_extract(j.payload, '$.source.version'),
                    json_extract(j.payload, '$.target'), json_extract(j.payload, '$.r_minor'),
                    j.created_at
                FROM jobs j
                WHERE j.kind = 'build' AND json_valid(j.payload)
                    AND NOT EXISTS (SELECT 1 FROM build_subjects s
                        WHERE s.cache_key = j.idempotency_key)
                    AND json_extract(j.payload, '$.source.package') IS NOT NULL
                    AND json_extract(j.payload, '$.source.version') IS NOT NULL
                    AND json_extract(j.payload, '$.target') IS NOT NULL
                    AND json_extract(j.payload, '$.r_minor') IS NOT NULL
                ON CONFLICT DO NOTHING"
            }
        };
        let mut tx = self.begin().await?;
        let mut n = 0;
        for sql in [keys, jobs] {
            n += sqlx::query(sql)
                .execute(&mut *tx)
                .await
                .map_err(map_error)?
                .rows_affected();
        }
        tx.commit().await.map_err(map_error)?;
        Ok(n)
    }

    async fn build_subject_of_job(&self, job: JobId) -> StoreResult<Option<BuildSubject>> {
        Ok(self
            .subjects_where("j.id = $1", job.to_string())
            .await?
            .into_iter()
            .next())
    }

    async fn build_triages(&self, target: Option<&str>) -> StoreResult<Vec<BuildTriage>> {
        let rows = sqlx::query(
            "SELECT t.job_id AS job_id, t.failed_at AS failed_at, t.note AS note,
                t.principal_kind AS principal_kind, t.principal_id AS principal_id,
                t.triaged_at AS triaged_at
             FROM build_triage t
             JOIN jobs j ON j.id = t.job_id
             JOIN build_subjects s ON s.cache_key = j.idempotency_key
             WHERE ($1 = '' OR s.target = $1)
             ORDER BY t.job_id, t.failed_at",
        )
        .bind(target.unwrap_or_default().to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| {
                let kind: String = get(r, "principal_kind")?;
                Ok(BuildTriage {
                    job_id: parsed(r, "job_id")?,
                    failed_at: get(r, "failed_at")?,
                    note: get(r, "note")?,
                    principal: Principal {
                        kind: PrincipalKind::parse(&kind)
                            .ok_or_else(|| super::corrupt("principal_kind", &kind))?,
                        id: get(r, "principal_id")?,
                        token_id: None,
                    },
                    triaged_at: get(r, "triaged_at")?,
                })
            })
            .collect()
    }

    async fn triage_build_failure(
        &self,
        t: &BuildTriage,
        previous: Option<&str>,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<bool> {
        let mut tx = self.begin_write().await?;
        if failed_at(&mut tx, t.job_id).await? != Some(t.failed_at) {
            tx.rollback().await.map_err(map_error)?;
            return Ok(false);
        }
        // The audit event names the note it replaces (story 6.3 review): a
        // note written since the caller read it is not overwritten blind.
        let note: Option<String> = sqlx::query_scalar(
            "SELECT note FROM build_triage WHERE job_id = $1 AND failed_at = $2",
        )
        .bind(t.job_id.to_string())
        .bind(t.failed_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_error)?;
        if note.as_deref() != previous {
            tx.rollback().await.map_err(map_error)?;
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO build_triage (job_id, failed_at, note, principal_kind, principal_id,
                triaged_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (job_id, failed_at) DO UPDATE SET note = excluded.note,
                principal_kind = excluded.principal_kind, principal_id = excluded.principal_id,
                triaged_at = excluded.triaged_at",
        )
        .bind(t.job_id.to_string())
        .bind(t.failed_at)
        .bind(t.note.clone())
        .bind(t.principal.kind.as_str())
        .bind(t.principal.id.clone())
        .bind(t.triaged_at)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(true)
    }

    async fn retry_dead_build(
        &self,
        job: JobId,
        finished_at: Millis,
        now: Millis,
    ) -> StoreResult<bool> {
        let mut tx = self.begin_write().await?;
        let key: Option<String> = sqlx::query_scalar(
            "SELECT idempotency_key FROM jobs
             WHERE id = $1 AND kind = 'build' AND state = 'dead' AND finished_at = $2
                AND NOT EXISTS (SELECT 1 FROM build_keys k
                    WHERE k.cache_key = jobs.idempotency_key)",
        )
        .bind(job.to_string())
        .bind(finished_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_error)?;
        let Some(key) = key else {
            tx.rollback().await.map_err(map_error)?;
            return Ok(false);
        };
        sqlx::query(
            "UPDATE jobs SET state = 'queued', attempts = 0, not_before = $1, lease_holder = NULL,
                lease_expires_at = NULL, finished_at = NULL, last_error = NULL, result = NULL,
                rearm = 0, updated_at = $1, revision = revision + 1
             WHERE id = $2",
        )
        .bind(now)
        .bind(job.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?;
        count_retry(&mut tx, &key, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(true)
    }

    async fn enter_build_scope(
        &self,
        in_scope: &[String],
        fence: Option<Fence<'_>>,
        now: Millis,
    ) -> StoreResult<ScopeEntered> {
        // A lease of one of these running now commits first (its row is
        // locked, and the state is read again: not cancelled) or finds it
        // dead. A build's one capability names its target, R minor and
        // image; it is compared as `enqueue` writes it.
        let kept: Vec<String> = in_scope
            .iter()
            .map(|c| Value::from(vec![c.clone()]).to_string())
            .collect();
        let filter = |from: usize| {
            if kept.is_empty() {
                return String::new();
            }
            let at: Vec<String> = (from..from + kept.len()).map(|i| format!("${i}")).collect();
            let mut out = format!("capabilities_required NOT IN ({})", at.join(", "));
            // Story 6.5 crit 2: with `[build] bioconductor` off, the builds
            // of every release (their keys name it).
            if !in_scope.iter().any(|s| s == BIOCONDUCTOR_SCOPE) {
                out.push_str(&format!(
                    " OR idempotency_key LIKE 'build:%{BIOCONDUCTOR_KEY}%'"
                ));
            }
            format!(" AND ({out})")
        };
        // Its band goes too: an enqueue only raises, so the plan that
        // queues it again would otherwise leave it at the old one (ruling
        // F482).
        let sql = format!(
            "UPDATE jobs SET state = 'dead', last_error = $1, result = $2, finished_at = $3,
                not_before = $3, updated_at = $3, priority = $4, revision = revision + 1
             WHERE kind = 'build' AND state IN ('queued', 'failed'){}
             RETURNING capabilities_required",
            filter(5)
        );
        // The sweep asks every minute, and this reads every waiting build:
        // while the scope is the one recorded, it is first asked whether
        // there is one to cancel, and no write of the installation waits
        // for that (F483). One planned meanwhile is found the next minute.
        let mut any = sqlx::query_scalar::<_, i32>(sqlx::AssertSqlSafe(format!(
            "SELECT 1 FROM jobs WHERE kind = 'build' AND state IN ('queued', 'failed'){} LIMIT 1",
            filter(1)
        )));
        for k in &kept {
            any = any.bind(k.clone());
        }
        let any = any.fetch_optional(&self.readers).await.map_err(map_error)?;
        let mut tx = self.begin_write().await?;
        if let Some(f) = fence {
            self.check_fence(&mut tx, f, now).await?;
        }
        if any.is_none() {
            let (_, last) = recorded_scope(&mut tx).await?;
            if last.is_some_and(|l| l.scope == in_scope) {
                let queued = record_scope(&mut tx, in_scope, now).await?;
                tx.commit().await.map_err(map_error)?;
                return Ok(ScopeEntered {
                    queued,
                    ..ScopeEntered::default()
                });
            }
        }
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(format!(
                "{BUILD_OUT_OF_SCOPE}: its target, R minor, image or repository type is not configured now"
            ))
            .bind(json!({ "cancelled": { "reason": "out_of_scope" } }).to_string())
            .bind(now)
            .bind(priority::BUILD_CANCELLED);
        for k in kept {
            q = q.bind(k);
        }
        let mut cancelled = std::collections::BTreeMap::new();
        for r in &q.fetch_all(&mut *tx).await.map_err(map_error)? {
            let caps = super::json(r, "capabilities_required")?;
            let cap = caps.get(0).and_then(Value::as_str).unwrap_or_default();
            *cancelled.entry(cap.to_owned()).or_insert(0) += 1;
        }
        if !cancelled.is_empty() {
            // What waited on them has the same target, minor, image and
            // home, so it was cancelled with them.
            sqlx::query(
                "DELETE FROM build_waits WHERE cache_key IN (SELECT idempotency_key FROM jobs
                    WHERE kind = 'build' AND state = 'dead' AND last_error LIKE $1)",
            )
            .bind(format!("{BUILD_OUT_OF_SCOPE}:%"))
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        let queued = record_scope(&mut tx, in_scope, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(ScopeEntered { cancelled, queued })
    }

    async fn waiting_builds(&self, priority: i64) -> StoreResult<BTreeMap<String, i64>> {
        let rows = sqlx::query(
            "SELECT capabilities_required, COUNT(*) AS n FROM jobs
             WHERE kind = 'build' AND state IN ('queued', 'failed') AND priority = $1
             GROUP BY capabilities_required",
        )
        .bind(priority)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let mut out = BTreeMap::new();
        for r in &rows {
            let caps = super::json(r, "capabilities_required")?;
            let first = caps.get(0).and_then(Value::as_str).unwrap_or("").to_owned();
            *out.entry(first).or_insert(0) += get::<i64>(r, "n")?;
        }
        Ok(out)
    }

    async fn targets_leased(&self, since: Millis) -> StoreResult<Vec<String>> {
        sqlx::query_scalar(
            "SELECT DISTINCT s.target FROM build_attempts a
             JOIN jobs j ON j.id = a.job_id
             JOIN build_subjects s ON s.cache_key = j.idempotency_key
             WHERE a.started_at >= $1 ORDER BY s.target",
        )
        .bind(since)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)
    }

    async fn cancel_sweep_builds(&self, fence: Option<Fence<'_>>, now: Millis) -> StoreResult<u64> {
        let mut tx = self.begin_write().await?;
        if let Some(f) = fence {
            self.check_fence(&mut tx, f, now).await?;
        }
        let cancelled = sqlx::query(
            "UPDATE jobs SET state = 'dead', last_error = $1, result = $2, finished_at = $3,
                not_before = $3, updated_at = $3, priority = $4, revision = revision + 1
             WHERE kind = 'build' AND state IN ('queued', 'failed') AND priority = $5",
        )
        .bind(format!(
            "{BUILD_OUT_OF_SCOPE}: the full sweep is not in build.policy now"
        ))
        .bind(json!({ "cancelled": { "reason": "sweep_off" } }).to_string())
        .bind(now)
        .bind(priority::BUILD_CANCELLED)
        .bind(priority::BUILD_SWEEP)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if cancelled > 0 {
            // What waited on one of them was in the same band: planning a
            // build raises what it waits on to its own.
            sqlx::query(
                "DELETE FROM build_waits WHERE cache_key IN (SELECT idempotency_key FROM jobs
                    WHERE kind = 'build' AND state = 'dead' AND last_error LIKE $1)",
            )
            .bind(format!("{BUILD_OUT_OF_SCOPE}:%"))
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
            // A walk that is over for the day would leave them unplanned
            // until the next. The day's count of files stays.
            let walks =
                sqlx::query("SELECT id, result FROM jobs WHERE kind = $1 AND result IS NOT NULL")
                    .bind(kind::BUILD_FULL_SWEEP)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_error)?;
            for w in &walks {
                let mut state = super::json(w, "result")?;
                let Some(s) = state.as_object_mut() else {
                    continue;
                };
                s.insert("after".to_owned(), Value::Null);
                s.insert("complete".to_owned(), Value::Bool(false));
                sqlx::query("UPDATE jobs SET result = $1, revision = revision + 1 WHERE id = $2")
                    .bind(state.to_string())
                    .bind(get::<String>(w, "id")?)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_error)?;
            }
        }
        tx.commit().await.map_err(map_error)?;
        Ok(cancelled)
    }

    async fn build_subjects_of(
        &self,
        package: &str,
        version: &str,
        at: &[(String, String)],
    ) -> StoreResult<Vec<BuildSubject>> {
        if at.is_empty() {
            return Ok(Vec::new());
        }
        // Each pair whole, so the index (target, r_minor, package) serves it.
        let pairs: Vec<String> = (0..at.len())
            .map(|i| {
                format!(
                    "(s.target = ${} AND s.r_minor = ${} AND s.package = $1 AND s.version = $2)",
                    2 * i + 3,
                    2 * i + 4
                )
            })
            .collect();
        let sql = format!(
            "{SUBJECT_SQL} WHERE {} ORDER BY s.cache_key",
            pairs.join(" OR ")
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(package.to_owned())
            .bind(version.to_owned());
        for (target, minor) in at {
            q = q.bind(target.clone()).bind(minor.clone());
        }
        let rows = q.fetch_all(&self.readers).await.map_err(map_error)?;
        rows.iter().map(subject_from).collect()
    }

    async fn files_of_versions(
        &self,
        repo: RepoId,
        of: &[(&str, &str)],
    ) -> StoreResult<Vec<(String, registry_types::DecisionState)>> {
        let mut out = Vec::new();
        for part in of.chunks(LIST) {
            let wanted: HashSet<(&str, &str)> = part.iter().copied().collect();
            let at: Vec<String> = (0..part.len()).map(|i| format!("${}", i + 2)).collect();
            // Two parts, each with an index: `decisions_file_claim`, and the
            // few rejected ones by `decisions_repo_state`. One statement,
            // as a decision may move from one to the other.
            let of = |state: &str| {
                format!(
                    "SELECT package, version, filename, state FROM decisions
                     WHERE repo_id = $1 AND current = 1 AND state {state} 'rejected'
                        AND package IN ({})",
                    at.join(", ")
                )
            };
            let sql = format!("{} UNION ALL {}", of("<>"), of("="));
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(repo.to_string());
            for (package, _) in part {
                q = q.bind((*package).to_owned());
            }
            for r in &q.fetch_all(&self.readers).await.map_err(map_error)? {
                let (package, version): (String, String) = (get(r, "package")?, get(r, "version")?);
                if !wanted.contains(&(package.as_str(), version.as_str())) {
                    continue;
                }
                let state: String = get(r, "state")?;
                let state = registry_types::DecisionState::parse(&state)
                    .ok_or_else(|| super::corrupt("state", &state))?;
                out.push((get(r, "filename")?, state));
            }
        }
        Ok(out)
    }

    async fn build_keys(&self, keys: &[&str]) -> StoreResult<Vec<BuildKey>> {
        let mut out = Vec::new();
        for part in keys.chunks(LIST) {
            let at: Vec<String> = (1..=part.len()).map(|i| format!("${i}")).collect();
            let sql = format!(
                "SELECT {KEY_COLS} FROM build_keys WHERE cache_key IN ({})",
                at.join(", ")
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
            for k in part {
                q = q.bind((*k).to_owned());
            }
            for r in &q.fetch_all(&self.readers).await.map_err(map_error)? {
                out.push(key_from(r)?);
            }
        }
        Ok(out)
    }

    async fn plannable_sources(
        &self,
        of: &[PlannedSources],
        after: Option<DecisionId>,
        limit: i64,
    ) -> StoreResult<Vec<DecisionId>> {
        if of.is_empty() {
            return Ok(Vec::new());
        }
        let sql = plannable_sql(of);
        let limit = usize::try_from(limit).unwrap_or(0);
        let mut after = after.map(|a| a.to_string()).unwrap_or_default();
        let mut out = Vec::new();
        loop {
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.clone())).bind(after);
            for p in of {
                q = q.bind(p.repo_type.clone()).bind(p.dir.clone());
            }
            let rows = q.fetch_all(&self.readers).await.map_err(map_error)?;
            for r in &rows {
                if get::<Option<String>>(r, "id")?.is_some() && out.len() < limit {
                    out.push(parsed(r, "id")?);
                }
            }
            // Always one row, for the window itself.
            let Some(r) = rows.first() else {
                return Ok(out);
            };
            let (n, last): (i64, Option<String>) = (get(r, "n")?, get(r, "last")?);
            match last {
                Some(last) if n == WINDOW && out.len() < limit => after = last,
                _ => return Ok(out),
            }
        }
    }

    async fn published_binaries(&self, target: &str) -> StoreResult<Vec<PublishedBinary>> {
        let names = self.names_of(target, false).await?;
        Ok(names
            .into_iter()
            .filter(|n| n.serves)
            .map(|n| n.binary)
            .collect())
    }

    async fn binary_names(&self, target: &str) -> StoreResult<Vec<BinaryName>> {
        self.names_of(target, true).await
    }

    async fn refused_rebuilds(&self) -> StoreResult<Vec<RefusedRebuild>> {
        let rows = sqlx::query(REFUSED)
            .bind(registry_types::event::BINARY_SUPERSEDE_REFUSED)
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter()
            .map(|r| {
                Ok(RefusedRebuild {
                    repo: super::parsed(r, "repo_id")?,
                    decision: super::parsed(r, "decision_id")?,
                    reason: get::<Option<String>>(r, "reason")?.unwrap_or_default(),
                    payload: super::json(r, "payload")?,
                    at: get(r, "at")?,
                })
            })
            .collect()
    }

    async fn unpublishable(&self, repo: RepoId, keys: &[String]) -> StoreResult<Vec<String>> {
        let mut out = Vec::new();
        for part in keys.chunks(LIST) {
            let mut q =
                sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(unpublishable_sql(part.len())))
                    .bind(repo.to_string());
            for k in part {
                q = q.bind(k.clone());
            }
            out.extend(q.fetch_all(&self.readers).await.map_err(map_error)?);
        }
        Ok(out)
    }

    async fn build_cpu_ms(&self, since: Millis, now: Millis, lookback: Millis) -> StoreResult<i64> {
        // An attempt counts from its grant, or from `since` when it began
        // the day before (story 6.2 review F229), to its end, never past its
        // timeout (an attempt whose runner died is ended only by its next
        // grant, hours later) nor `now`.
        let rows = sqlx::query(
            "SELECT started_at, finished_at, cpus, timeout_ms FROM build_attempts
             WHERE started_at >= $1",
        )
        .bind(since.saturating_sub(lookback.max(0)))
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let mut total: i64 = 0;
        for r in &rows {
            let start: i64 = get(r, "started_at")?;
            let end: Option<i64> = get(r, "finished_at")?;
            let cpus: i64 = get(r, "cpus")?;
            let timeout: i64 = get(r, "timeout_ms")?;
            let end = end
                .unwrap_or(now)
                .min(start.saturating_add(timeout))
                .min(now);
            let start = start.max(since);
            total = total.saturating_add(end.saturating_sub(start).max(0).saturating_mul(cpus));
        }
        Ok(total)
    }

    async fn download_ranking(
        &self,
        repo: RepoId,
        repo_type: &str,
        since_day: &str,
        since: Millis,
        limit: i64,
    ) -> StoreResult<Vec<(String, i64)>> {
        let rows = sqlx::query(
            "SELECT a.package AS package, CAST(SUM(x.n) AS BIGINT) AS n FROM (
                SELECT digest, count AS n FROM download_agg WHERE repo_id = $1 AND day >= $2
                UNION ALL
                SELECT digest, 1 AS n FROM download_log
                    WHERE repo_id = $1 AND at >= $3 AND digest IS NOT NULL
             ) x
             JOIN (SELECT DISTINCT digest, package FROM artifacts WHERE repo_type = $4) a
                ON a.digest = x.digest
             GROUP BY a.package ORDER BY n DESC, a.package LIMIT $5",
        )
        .bind(repo.to_string())
        .bind(since_day.to_owned())
        .bind(since)
        .bind(repo_type.to_owned())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| Ok((get(r, "package")?, get(r, "n")?)))
            .collect()
    }

    async fn first_download(&self, repo: RepoId) -> StoreResult<Option<Millis>> {
        let day: Option<String> =
            sqlx::query_scalar("SELECT MIN(day) FROM download_agg WHERE repo_id = $1")
                .bind(repo.to_string())
                .fetch_one(&self.readers)
                .await
                .map_err(map_error)?;
        let at: Option<i64> =
            sqlx::query_scalar("SELECT MIN(at) FROM download_log WHERE repo_id = $1")
                .bind(repo.to_string())
                .fetch_one(&self.readers)
                .await
                .map_err(map_error)?;
        let day = day.and_then(|d| registry_types::time::parse_utc_date(&d));
        Ok(match (day, at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        })
    }

    async fn derived_dependency_quarantined(
        &self,
        decision: DecisionId,
    ) -> StoreResult<Option<Digest>> {
        let digest: Option<String> = sqlx::query_scalar(HELD_BY)
            .bind(decision.to_string())
            .fetch_optional(&self.readers)
            .await
            .map_err(map_error)?;
        digest
            .map(|d| d.parse().map_err(|_| super::corrupt("digest", &d)))
            .transpose()
    }

    async fn build_missing(&self, repo: RepoId, cache_key: &str) -> StoreResult<Vec<Digest>> {
        let rows: Vec<String> = sqlx::query_scalar(MISSING)
            .bind(cache_key.to_owned())
            .bind(repo.to_string())
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter()
            .map(|d| d.parse().map_err(|_| super::corrupt("digest", d)))
            .collect()
    }

    async fn sources_built_with(
        &self,
        repo: RepoId,
        digest: Digest,
        after: &str,
        limit: usize,
    ) -> StoreResult<(Vec<DecisionId>, Option<String>)> {
        let mut out: Vec<DecisionId> = Vec::new();
        let mut after = after.to_owned();
        let some: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM (SELECT 1 FROM build_deps WHERE digest = $1 LIMIT {MANY}) AS n"
        )))
        .bind(digest.to_string())
        .fetch_one(&self.readers)
        .await
        .map_err(map_error)?;
        let sql = built_with_sql(some >= MANY);
        loop {
            let rows = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                .bind(digest.to_string())
                .bind(after.clone())
                .bind(repo.to_string())
                .fetch_all(&self.readers)
                .await
                .map_err(map_error)?;
            let Some(last) = rows.last() else {
                return Ok((out, None));
            };
            let last: String = get(last, "cache_key")?;
            for r in &rows {
                let source: Option<String> = get(r, "source")?;
                if let Some(id) = source {
                    let id = id.parse().map_err(|_| super::corrupt("decision", &id))?;
                    if !out.contains(&id) {
                        if out.len() >= limit {
                            // The first key of a source left for the next
                            // page.
                            return Ok((out, Some(after)));
                        }
                        out.push(id);
                    }
                }
                after = get(r, "cache_key")?;
            }
            after = last;
        }
    }

    async fn derived_packages_built_with(
        &self,
        repo: RepoId,
        digest: Digest,
    ) -> StoreResult<Vec<String>> {
        sqlx::query_scalar(
            "SELECT DISTINCT d.package FROM build_deps bd
             JOIN build_keys k ON k.cache_key = bd.cache_key
             JOIN artifacts a ON a.digest = k.binary_digest
             JOIN decisions d ON d.artifact_id = a.id AND d.repo_id = $1 AND d.current = 1
                AND d.derived_from_decision_id IS NOT NULL
             WHERE bd.digest = $2 ORDER BY d.package",
        )
        .bind(repo.to_string())
        .bind(digest.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)
    }
}

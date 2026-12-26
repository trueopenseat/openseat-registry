//! Blobs, artifacts, decisions, verdicts and membership.

use super::{
    ARTIFACT_COLS, Backend, DECISION_COLS, MEMBER_FILE_COLS, MEMBERSHIP_COLS, SqlStore,
    VERDICT_COLS, artifact_from, artifact_prefixed, blob_from, decision_from, get, map_error,
    member_file_from, membership_from, verdict_from, write_outbox,
};
use crate::model::*;
use crate::repo::{LifecycleRepo, StoreError, StoreResult};
use registry_types::id::{ArtifactId, DecisionId, RepoId, VerdictId};
use registry_types::{DecisionState, Digest, Millis};
use sqlx::{Any, Transaction};
use std::collections::BTreeSet;

impl SqlStore {
    async fn decision_in(
        tx: &mut Transaction<'static, Any>,
        id: DecisionId,
    ) -> StoreResult<Option<Decision>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {DECISION_COLS} FROM decisions WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_error)?;
        row.as_ref().map(decision_from).transpose()
    }

    /// Applies transitions and their membership changes inside `tx`, then
    /// the outbox. Any lost compare-and-set fails the whole transaction.
    async fn apply_transitions(
        &self,
        tx: &mut Transaction<'static, Any>,
        writes: &[TransitionWrite],
        outbox: &Outbox,
        now: Millis,
    ) -> StoreResult<Vec<Decision>> {
        for w in writes {
            let x = &w.extra;
            if let Some(judged) = &x.judged {
                let d = Self::decision_in(tx, w.decision_id)
                    .await?
                    .ok_or(StoreError::NotFound)?;
                if !still_judged(tx, d.repo_id, d.artifact_id, judged).await? {
                    return Err(StoreError::Conflict);
                }
            }
            // A state-keeping write leaves `reason` as it is unless it
            // names one (story 3.2: revision moves, flags, timers,
            // approvals).
            let keep_reason = w.from == w.to && w.reason.is_none();
            let changed = sqlx::query(
                "UPDATE decisions SET state = $1,
                    reason = CASE WHEN $7 = 1 THEN reason ELSE $2 END,
                    updated_at = $3, revision = revision + 1,
                    policy_revision = COALESCE($8, policy_revision),
                    not_before = CASE WHEN $9 = 1 THEN $10 ELSE not_before END,
                    flagged = CASE WHEN $11 = 1 THEN $12 ELSE flagged END,
                    publish_basis = CASE WHEN $13 = 1 THEN $14 ELSE publish_basis END,
                    published_required = CASE WHEN $13 = 1 THEN $15 ELSE published_required END
                 WHERE id = $4 AND state = $5 AND current IN (1, 2)
                   AND ($6 < 0 OR revision = $6)",
            )
            .bind(w.to.as_str())
            .bind(w.reason.clone())
            .bind(now)
            .bind(w.decision_id.to_string())
            .bind(w.from.as_str())
            .bind(w.expected_revision.unwrap_or(-1))
            .bind(i64::from(keep_reason))
            .bind(x.policy_revision.clone())
            .bind(i64::from(x.not_before.is_some()))
            .bind(x.not_before.flatten())
            .bind(i64::from(x.flags.is_some()))
            .bind(i64::from(x.flags.as_ref().is_some_and(|f| !f.is_empty())))
            // AD-69: entering `published` (an unyank keeps its basis)
            // records why it may be served; a published decision whose
            // basis changed names its new one (story 3.3 review F17).
            .bind(i64::from(
                w.to == DecisionState::Published
                    && (x.publish_basis.is_some()
                        || !matches!(w.from, DecisionState::Published | DecisionState::Yanked)),
            ))
            .bind(
                x.publish_basis
                    .clone()
                    .unwrap_or_else(|| "verdicts".to_owned()),
            )
            .bind(
                x.published_required
                    .as_ref()
                    .and_then(|r| serde_json::to_string(r).ok()),
            )
            .execute(&mut **tx)
            .await
            .map_err(map_error)?
            .rows_affected();
            if changed == 0 {
                return Err(match Self::decision_in(tx, w.decision_id).await? {
                    Some(_) => StoreError::Conflict,
                    None => StoreError::NotFound,
                });
            }
            if let Some(flags) = &x.flags {
                let d = Self::decision_in(tx, w.decision_id)
                    .await?
                    .ok_or(StoreError::NotFound)?;
                super::policies::replace_flags(tx, d.repo_id, d.artifact_id, flags, now).await?;
            }
            if let Some(a) = &x.approval {
                super::policies::insert_approval(tx, a).await?;
            }
        }
        let seqs = write_outbox(self, tx, outbox, now).await?;
        let seq_of = |i: usize| {
            seqs.get(i)
                .copied()
                .ok_or_else(|| StoreError::Unavailable(format!("no outbox event {i}")))
        };
        let mut out = Vec::with_capacity(writes.len());
        for w in writes {
            let d = Self::decision_in(tx, w.decision_id)
                .await?
                .ok_or(StoreError::NotFound)?;
            // A superseded decision (E06 story 6.7) still moves (its bytes
            // may be quarantined), but the file name is another binary's: a
            // write planned while it held the name changed nothing.
            if d.superseded_by.is_some() && w.membership != MembershipOp::None {
                return Err(StoreError::Conflict);
            }
            let mut head = None;
            match &w.membership {
                MembershipOp::None => {}
                MembershipOp::Open { id, event, yanked } => {
                    let seq = seq_of(*event)?;
                    open_membership(tx, &d, *id, *yanked, seq, None).await?;
                    head = Some(seq);
                }
                MembershipOp::Close { event } => {
                    let seq = seq_of(*event)?;
                    close_membership(tx, d.id, seq).await?;
                    head = Some(seq);
                }
                MembershipOp::Reopen {
                    close_event,
                    id,
                    open_event,
                    yanked,
                } => {
                    let closed = seq_of(*close_event)?;
                    let opened = seq_of(*open_event)?;
                    // The file never left: it keeps its place among the
                    // files of its key (story 6.4 follow-up review, R1).
                    let key_seq = open_key_seq(tx, d.id).await?;
                    close_membership(tx, d.id, closed).await?;
                    open_membership(tx, &d, *id, *yanked, opened, key_seq).await?;
                    head = Some(closed.max(opened));
                }
            }
            if let Some(seq) = head {
                self.move_head(tx, d.repo_id, seq).await?;
            }
            out.push(d);
        }
        Ok(out)
    }
}

impl SqlStore {
    /// The repository's `head_seq` is at least `seq`.
    async fn move_head(
        &self,
        tx: &mut Transaction<'static, Any>,
        repo: RepoId,
        seq: i64,
    ) -> StoreResult<()> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE repositories SET head_seq = {}(head_seq, $1) WHERE id = $2",
            self.greatest()
        )))
        .bind(seq)
        .bind(repo.to_string())
        .execute(&mut **tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }
}

/// Whether the stored verdicts of `artifact`'s bytes, their active
/// exemptions in `repo`, its policy sets and the scanners' announced data
/// are the ones the caller judged the bytes by. In a transaction of [`SqlStore::begin_write`] this holds
/// until the commit; what is written after it finds the decision the commit
/// wrote. For every write that publishes bytes without an evaluation of
/// their digest following.
pub(crate) async fn still_judged(
    tx: &mut Transaction<'static, Any>,
    repo: RepoId,
    artifact: ArtifactId,
    judged: &Judged,
) -> StoreResult<bool> {
    let verdicts: Vec<String> = sqlx::query_scalar(
        "SELECT v.id FROM verdicts v JOIN artifacts a ON a.digest = v.digest WHERE a.id = $1",
    )
    .bind(artifact.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(map_error)?;
    let exemptions: Vec<String> = sqlx::query_scalar(
        "SELECT x.id FROM exemptions x JOIN artifacts a ON a.digest = x.digest
         WHERE a.id = $1 AND x.repo_id = $2 AND x.state = 'active'",
    )
    .bind(artifact.to_string())
    .bind(repo.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(map_error)?;
    let policy: Vec<(String, i64)> = sqlx::query_as(
        "SELECT p.id, p.revision FROM policy_sets p JOIN repositories r ON r.org_id = p.org_id
         WHERE r.id = $1 AND (p.repo_id IS NULL OR p.repo_id = r.id)",
    )
    .bind(repo.to_string())
    .fetch_all(&mut **tx)
    .await
    .map_err(map_error)?;
    let epochs: Vec<(String, String, String)> =
        sqlx::query_as("SELECT name, version, db_epoch FROM scanner_state")
            .fetch_all(&mut **tx)
            .await
            .map_err(map_error)?;
    let now: (BTreeSet<_>, BTreeSet<_>, BTreeSet<_>, _) = (
        verdicts.into_iter().collect(),
        exemptions.into_iter().collect(),
        policy.into_iter().collect(),
        epochs.into_iter().collect::<BTreeSet<_>>(),
    );
    let then = (
        judged.verdicts.iter().map(ToString::to_string).collect(),
        judged.exemptions.iter().map(ToString::to_string).collect(),
        judged
            .policy
            .iter()
            .map(|(id, revision)| (id.to_string(), *revision))
            .collect(),
        judged.epochs.clone(),
    );
    Ok(now == then)
}

/// The place in its key of the decision's open membership, if it has one.
async fn open_key_seq(
    tx: &mut Transaction<'static, Any>,
    decision: DecisionId,
) -> StoreResult<Option<i64>> {
    sqlx::query_scalar(
        "SELECT COALESCE(key_seq, added_seq) FROM membership
         WHERE decision_id = $1 AND removed_seq IS NULL",
    )
    .bind(decision.to_string())
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_error)
}

async fn open_membership(
    tx: &mut Transaction<'static, Any>,
    d: &Decision,
    id: registry_types::id::MembershipId,
    yanked: bool,
    seq: i64,
    key_seq: Option<i64>,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO membership (id, repo_id, artifact_id, decision_id, package, version,
            filename, yanked, added_seq, removed_seq, key_seq)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, $10)",
    )
    .bind(id.to_string())
    .bind(d.repo_id.to_string())
    .bind(d.artifact_id.to_string())
    .bind(d.id.to_string())
    .bind(d.package.clone())
    .bind(d.version.clone())
    .bind(d.filename.clone())
    .bind(i64::from(yanked))
    .bind(seq)
    .bind(key_seq)
    .execute(&mut **tx)
    .await
    .map_err(|e| match map_error(e) {
        StoreError::NameTaken => StoreError::Conflict,
        other => other,
    })?;
    Ok(())
}

async fn close_membership(
    tx: &mut Transaction<'static, Any>,
    decision: DecisionId,
    seq: i64,
) -> StoreResult<()> {
    let changed = sqlx::query(
        "UPDATE membership SET removed_seq = $1 WHERE decision_id = $2 AND removed_seq IS NULL",
    )
    .bind(seq)
    .bind(decision.to_string())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?
    .rows_affected();
    if changed == 0 {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

/// Writes `b` and `a` unless they are stored. An artifact with the same key
/// under another id is a `Conflict`.
async fn insert_artifact(
    tx: &mut Transaction<'static, Any>,
    b: &Blob,
    a: &Artifact,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO blobs (digest, size, created_at) VALUES ($1, $2, $3)
         ON CONFLICT (digest) DO NOTHING",
    )
    .bind(b.digest.to_string())
    .bind(b.size)
    .bind(b.created_at)
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    sqlx::query(
        "INSERT INTO artifacts (id, created_at, digest, repo_type, package, version, filename,
            media_type, size, purl, facts, script_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         ON CONFLICT (repo_type, package, version, filename, digest) DO NOTHING",
    )
    .bind(a.id.to_string())
    .bind(a.created_at)
    .bind(a.digest.to_string())
    .bind(a.repo_type.clone())
    .bind(a.package.clone())
    .bind(a.version.clone())
    .bind(a.filename.clone())
    .bind(a.media_type.clone())
    .bind(a.size)
    .bind(a.purl.clone())
    .bind(a.facts.to_string())
    .bind(a.script_digest.clone())
    .execute(&mut **tx)
    .await
    .map_err(map_error)?;
    let stored: String = sqlx::query_scalar(
        "SELECT id FROM artifacts WHERE repo_type = $1 AND package = $2 AND version = $3
            AND filename = $4 AND digest = $5",
    )
    .bind(a.repo_type.clone())
    .bind(a.package.clone())
    .bind(a.version.clone())
    .bind(a.filename.clone())
    .bind(a.digest.to_string())
    .fetch_one(&mut **tx)
    .await
    .map_err(map_error)?;
    if stored != a.id.to_string() {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

async fn insert_decision(
    tx: &mut Transaction<'static, Any>,
    d: &Decision,
    artifact: ArtifactId,
) -> StoreResult<()> {
    sqlx::query(
        "INSERT INTO decisions (id, created_at, updated_at, revision, repo_id, artifact_id,
            policy_revision, current, state, reason, flagged, package, version, filename,
            derived_from_decision_id, publish_basis, published_required)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
    )
    .bind(d.id.to_string())
    .bind(d.created_at)
    .bind(d.updated_at)
    .bind(d.revision)
    .bind(d.repo_id.to_string())
    .bind(artifact.to_string())
    .bind(d.policy_revision.clone())
    .bind(i64::from(d.current))
    .bind(d.state.as_str())
    .bind(d.reason.clone())
    .bind(i64::from(d.flagged))
    .bind(d.package.clone())
    .bind(d.version.clone())
    .bind(d.filename.clone())
    // E06: a derived binary's source decision, written with it.
    .bind(d.derived_from.map(|s| s.to_string()))
    // Only a rebuild that takes a name over is written published.
    .bind(d.publish_basis.clone())
    .bind(
        d.published_required
            .as_ref()
            .and_then(|r| serde_json::to_string(r).ok()),
    )
    .execute(&mut **tx)
    .await
    .map_err(|e| match map_error(e) {
        // Another writer claimed the file between the check and here.
        StoreError::NameTaken => StoreError::Conflict,
        other => other,
    })?;
    Ok(())
}

/// A page of the current decisions of a repository, or of one package of
/// it: each package render asks for those, so they are read by an index, in
/// the two parts of [`current_file_sql`], and not among all of the
/// repository's.
pub(crate) fn decisions_sql(of_package: bool) -> String {
    let of = "SELECT * FROM decisions
         WHERE repo_id = $1 AND current = 1 AND id > $2
           AND ($4 = '' OR state = $4)";
    let from = if of_package {
        format!(
            "({of} AND package = $3 AND state <> 'rejected'
              UNION ALL {of} AND package = $3 AND state = 'rejected') AS found"
        )
    } else {
        format!("({of} AND $3 = '') AS found")
    };
    format!("SELECT {DECISION_COLS} FROM {from} ORDER BY id LIMIT $5")
}

/// The current decision for a file: the claim holder (at most one,
/// `decisions_file_claim`), else the latest rejected one. A part for each,
/// served by its own index: asked in one, both backends read every current
/// decision of the repository, on each file a build plan looks up (story
/// 6.5). One statement still, as a decision may move from one to the other.
pub(crate) fn current_file_sql() -> String {
    let of = "SELECT * FROM decisions
         WHERE repo_id = $1 AND package = $2 AND version = $3 AND filename = $4
           AND current = 1";
    format!(
        "SELECT {DECISION_COLS} FROM (
            SELECT * FROM ({of} AND state <> 'rejected') AS claimed
            UNION ALL
            SELECT * FROM ({of} AND state = 'rejected'
                ORDER BY updated_at DESC, id DESC LIMIT 1) AS refused) AS found
         ORDER BY CASE WHEN state = 'rejected' THEN 1 ELSE 0 END
         LIMIT 1"
    )
}

/// Of a digest's decisions that count, all: current, or superseded and still
/// served by dated views.
const SERVED: &str = "";

/// Those that wait for a verdict.
const SCANNING: &str = "AND d.current = 1 AND d.state = 'scanning'";

/// The decisions of the digest `$1` that count, in every repository, each
/// with its artifact, and of those the ones `which` adds a condition for:
/// from the digest's artifacts by `decisions_artifact`. That index's own
/// condition is spelled out: SQLite does not see that a narrower one on
/// `current` implies it.
///
/// The order is not the planner's to choose. SQLite would begin with every
/// decision that waits, and keeps the order of a `CROSS JOIN`. Postgres,
/// without statistics, takes thousands of artifacts to have the digest and
/// would read all decisions once instead; it joins nothing into a subquery
/// with an `OFFSET`.
fn of_digest_sql(backend: Backend, which: &str) -> String {
    let of = "d.artifact_id = a.id AND d.current IN (1, 2)";
    let decisions = match backend {
        Backend::Sqlite => format!("decisions d WHERE {of} AND"),
        Backend::Postgres => {
            format!("LATERAL (SELECT * FROM decisions d WHERE {of} OFFSET 0) d WHERE")
        }
    };
    format!(
        "SELECT d.id, d.created_at, d.updated_at, d.revision, d.repo_id, d.artifact_id,
            d.policy_revision, d.current, d.state, d.reason, d.flagged, d.package, d.version,
            d.filename, d.not_before, d.publish_basis, d.published_required,
            d.derived_from_decision_id, d.superseded_by_decision_id,
            a.id AS a_id, a.created_at AS a_created_at, a.digest AS a_digest,
            a.repo_type AS a_repo_type, a.package AS a_package, a.version AS a_version,
            a.filename AS a_filename, a.media_type AS a_media_type, a.size AS a_size,
            a.purl AS a_purl, a.facts AS a_facts, a.script_digest AS a_script_digest
         FROM artifacts a CROSS JOIN {decisions} a.digest = $1 {which}
         ORDER BY d.id"
    )
}

/// The statements on the decisions of a digest, for a test of their plans
/// and rows: those served, and those that wait for a scan.
#[doc(hidden)]
pub fn digest_statements(backend: Backend) -> [String; 2] {
    [SERVED, SCANNING].map(|which| of_digest_sql(backend, which))
}

impl LifecycleRepo for SqlStore {
    async fn stage(
        &self,
        write: &StageWrite,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<StageOutcome> {
        let mut tx = self.begin_write().await?;
        let a = &write.artifact;
        insert_artifact(&mut tx, &write.blob, a).await?;
        if let Some((reader, links)) = &outbox.links {
            super::links::write_links(&mut tx, a.id, *reader, links, now).await?;
        }
        let d = &write.decision;
        let existing = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {DECISION_COLS} FROM decisions
             WHERE repo_id = $1 AND artifact_id = $2 AND current = 1"
        )))
        .bind(d.repo_id.to_string())
        .bind(a.id.to_string())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_error)?;
        if let Some(row) = existing {
            let decision = decision_from(&row)?;
            tx.commit().await.map_err(map_error)?;
            return Ok(StageOutcome::Existing(decision));
        }
        let holder = sqlx::query(
            "SELECT d.id AS id, a.digest AS digest FROM decisions d
             JOIN artifacts a ON a.id = d.artifact_id
             WHERE d.repo_id = $1 AND d.package = $2 AND d.version = $3 AND d.filename = $4
               AND d.current = 1 AND d.state <> 'rejected'",
        )
        .bind(d.repo_id.to_string())
        .bind(d.package.clone())
        .bind(d.version.clone())
        .bind(d.filename.clone())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_error)?;
        if let Some(row) = holder {
            let id: DecisionId = super::parsed(&row, "id")?;
            let digest: Digest = super::parsed(&row, "digest")?;
            let decision = Self::decision_in(&mut tx, id)
                .await?
                .ok_or(StoreError::NotFound)?;
            tx.rollback().await.map_err(map_error)?;
            return Ok(StageOutcome::Claimed {
                holder: decision,
                digest,
            });
        }
        insert_decision(&mut tx, d, a.id).await?;
        if let Some(h) = &write.hold {
            sqlx::query(
                "INSERT INTO publish_holds (decision_id, repo_id, artifact_id, created_at,
                    staged_by_kind, staged_by_id, released_at, released_by_kind, released_by_id)
                 VALUES ($1, $2, $3, $4, $5, $6, NULL, NULL, NULL)",
            )
            .bind(d.id.to_string())
            .bind(d.repo_id.to_string())
            .bind(a.id.to_string())
            .bind(h.created_at)
            .bind(h.staged_by_kind.clone())
            .bind(h.staged_by_id.clone())
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        write_outbox(self, &mut tx, &outbox, now).await?;
        let decision = Self::decision_in(&mut tx, d.id)
            .await?
            .ok_or(StoreError::NotFound)?;
        tx.commit().await.map_err(map_error)?;
        Ok(StageOutcome::Created(decision))
    }

    async fn transition(
        &self,
        writes: &[TransitionWrite],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<Vec<Decision>> {
        let mut tx = self.begin_write().await?;
        let out = self
            .apply_transitions(&mut tx, writes, &outbox, now)
            .await?;
        tx.commit().await.map_err(map_error)?;
        Ok(out)
    }

    async fn record_verdict(
        &self,
        v: &Verdict,
        writes: &[TransitionWrite],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<Vec<Decision>> {
        let mut tx = self.begin_write().await?;
        sqlx::query(
            "INSERT INTO verdicts (id, created_at, digest, adapter, adapter_version, db_epoch,
                status, verdict, job_id, envelope)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(v.id.to_string())
        .bind(v.created_at)
        .bind(v.digest.to_string())
        .bind(v.adapter.clone())
        .bind(v.adapter_version.clone())
        .bind(v.db_epoch.clone())
        .bind(v.status.clone())
        .bind(v.verdict.clone())
        .bind(v.job_id.map(|j| j.to_string()))
        .bind(v.envelope.to_string())
        .execute(&mut *tx)
        .await
        .map_err(|e| match map_error(e) {
            StoreError::NameTaken => StoreError::Conflict,
            other => other,
        })?;
        let out = self
            .apply_transitions(&mut tx, writes, &outbox, now)
            .await?;
        tx.commit().await.map_err(map_error)?;
        Ok(out)
    }

    async fn publish_hold(&self, decision: DecisionId) -> StoreResult<Option<PublishHold>> {
        let row = sqlx::query(
            "SELECT decision_id, repo_id, artifact_id, created_at, staged_by_kind, staged_by_id,
                released_at, released_by_kind, released_by_id
             FROM publish_holds WHERE decision_id = $1",
        )
        .bind(decision.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(PublishHold {
                decision_id: super::parsed(&r, "decision_id")?,
                repo_id: super::parsed(&r, "repo_id")?,
                artifact_id: super::parsed(&r, "artifact_id")?,
                created_at: get(&r, "created_at")?,
                staged_by_kind: get(&r, "staged_by_kind")?,
                staged_by_id: get(&r, "staged_by_id")?,
                released_at: get(&r, "released_at")?,
                released_by_kind: get(&r, "released_by_kind")?,
                released_by_id: get(&r, "released_by_id")?,
            })
        })
        .transpose()
    }

    async fn release_publish_hold(
        &self,
        decision: DecisionId,
        by: &registry_types::Principal,
        writes: &[TransitionWrite],
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<Vec<Decision>> {
        let mut tx = self.begin_write().await?;
        let released = sqlx::query(
            "UPDATE publish_holds SET released_at = $1, released_by_kind = $2, released_by_id = $3
             WHERE decision_id = $4 AND released_at IS NULL",
        )
        .bind(now)
        .bind(by.kind.as_str())
        .bind(by.id.clone())
        .bind(decision.to_string())
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if released == 0 {
            tx.rollback().await.map_err(map_error)?;
            return Err(StoreError::Conflict);
        }
        let out = self
            .apply_transitions(&mut tx, writes, &outbox, now)
            .await?;
        tx.commit().await.map_err(map_error)?;
        Ok(out)
    }

    async fn write_outbox(&self, outbox: Outbox, now: Millis) -> StoreResult<Vec<i64>> {
        let mut tx = self.begin_write().await?;
        let seqs = write_outbox(self, &mut tx, &outbox, now).await?;
        tx.commit().await.map_err(map_error)?;
        Ok(seqs)
    }

    async fn blob(&self, digest: Digest) -> StoreResult<Option<Blob>> {
        let row = sqlx::query("SELECT digest, size, created_at FROM blobs WHERE digest = $1")
            .bind(digest.to_string())
            .fetch_optional(&self.readers)
            .await
            .map_err(map_error)?;
        row.as_ref().map(blob_from).transpose()
    }

    async fn artifact(&self, id: ArtifactId) -> StoreResult<Option<Artifact>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ARTIFACT_COLS} FROM artifacts WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(artifact_from).transpose()
    }

    async fn artifact_by_key(
        &self,
        repo_type: &str,
        package: &str,
        version: &str,
        filename: &str,
        digest: Digest,
    ) -> StoreResult<Option<Artifact>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {ARTIFACT_COLS} FROM artifacts WHERE repo_type = $1 AND package = $2
                AND version = $3 AND filename = $4 AND digest = $5"
        )))
        .bind(repo_type.to_owned())
        .bind(package.to_owned())
        .bind(version.to_owned())
        .bind(filename.to_owned())
        .bind(digest.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(artifact_from).transpose()
    }

    async fn decision(&self, id: DecisionId) -> StoreResult<Option<Decision>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {DECISION_COLS} FROM decisions WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(decision_from).transpose()
    }

    async fn list_decisions(
        &self,
        repo: RepoId,
        package: Option<&str>,
        state: Option<DecisionState>,
        after: Option<DecisionId>,
        limit: i64,
    ) -> StoreResult<Vec<Decision>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(decisions_sql(package.is_some())))
            .bind(repo.to_string())
            .bind(after.map(|a| a.to_string()).unwrap_or_default())
            .bind(package.unwrap_or("").to_owned())
            .bind(state.map(|s| s.as_str()).unwrap_or(""))
            .bind(limit)
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter().map(decision_from).collect()
    }

    async fn due_holds(&self, now: Millis, limit: i64) -> StoreResult<Vec<Digest>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT a.digest FROM decisions d JOIN artifacts a ON a.id = d.artifact_id
             WHERE d.current = 1 AND d.state = 'scanning'
               AND d.not_before IS NOT NULL AND d.not_before <= $1
             ORDER BY a.digest LIMIT $2",
        )
        .bind(now)
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|t| t.parse().map_err(|_| super::corrupt("digest", t)))
            .collect()
    }

    async fn unjudged_derived(
        &self,
        after: Option<Digest>,
        limit: i64,
    ) -> StoreResult<Vec<Digest>> {
        // A superseded binary too (story 6.7): a dated view still serves it.
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT a.digest FROM decisions d JOIN artifacts a ON a.id = d.artifact_id
             WHERE d.current IN (1, 2) AND d.state IN ('published', 'yanked')
               AND d.derived_from_decision_id IS NOT NULL
               AND a.digest > $1
               AND EXISTS (SELECT 1 FROM verdicts v
                    WHERE v.digest = a.digest AND v.status = 'completed'
                      AND (d.published_required IS NULL OR d.published_required = '[]'
                        OR (v.verdict = 'malicious' AND REPLACE(d.published_required,
                            '\"' || v.adapter || '\"', '') = d.published_required)))
             ORDER BY a.digest LIMIT $2",
        )
        .bind(after.map(|d| d.to_string()).unwrap_or_default())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|t| t.parse().map_err(|_| super::corrupt("digest", t)))
            .collect()
    }

    async fn staged_derived(
        &self,
        before: Millis,
        after: Option<DecisionId>,
        limit: i64,
    ) -> StoreResult<Vec<(Decision, Digest)>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {DECISION_COLS}, (SELECT a.digest FROM artifacts a
                WHERE a.id = decisions.artifact_id) AS digest
             FROM decisions WHERE current = 1 AND state = 'staged'
               AND derived_from_decision_id IS NOT NULL AND updated_at < $1 AND id > $2
             ORDER BY id LIMIT $3"
        )))
        .bind(before)
        .bind(after.map(|d| d.to_string()).unwrap_or_default())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| {
                let digest: String = get(r, "digest")?;
                let digest = digest
                    .parse()
                    .map_err(|_| super::corrupt("digest", &digest))?;
                Ok((decision_from(r)?, digest))
            })
            .collect()
    }

    async fn decisions_in_state(
        &self,
        state: DecisionState,
        after: Option<DecisionId>,
        limit: i64,
    ) -> StoreResult<Vec<Decision>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {DECISION_COLS} FROM decisions
             WHERE state = $1 AND current = 1 AND id > $2
             ORDER BY id LIMIT $3"
        )))
        .bind(state.as_str())
        .bind(after.map(|a| a.to_string()).unwrap_or_default())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(decision_from).collect()
    }

    async fn scanning_for_digest(&self, digest: Digest) -> StoreResult<Vec<(Decision, Artifact)>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(of_digest_sql(self.backend, SCANNING)))
            .bind(digest.to_string())
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter()
            .map(|r| Ok((decision_from(r)?, artifact_prefixed(r, "a_")?)))
            .collect()
    }

    async fn current_for_digest(&self, digest: Digest) -> StoreResult<Vec<(Decision, Artifact)>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(of_digest_sql(self.backend, SERVED)))
            .bind(digest.to_string())
            .fetch_all(&self.readers)
            .await
            .map_err(map_error)?;
        rows.iter()
            .map(|r| Ok((decision_from(r)?, artifact_prefixed(r, "a_")?)))
            .collect()
    }

    async fn judged_decisions(
        &self,
        repo: RepoId,
        after: Option<DecisionId>,
        limit: i64,
    ) -> StoreResult<Vec<Decision>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {DECISION_COLS} FROM decisions
             WHERE repo_id = $1 AND current IN (1, 2) AND id > $2
             ORDER BY id LIMIT $3"
        )))
        .bind(repo.to_string())
        .bind(after.map(|a| a.to_string()).unwrap_or_default())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(decision_from).collect()
    }

    async fn judged_state(&self, repo: RepoId, digest: Digest) -> StoreResult<Judged> {
        let rows = sqlx::query(
            "SELECT 'verdict' AS what, id, '' AS a, '' AS b, 0 AS n FROM verdicts
                WHERE digest = $1
             UNION ALL
             SELECT 'exemption', id, '', '', 0 FROM exemptions
                WHERE digest = $1 AND repo_id = $2 AND state = 'active'
             UNION ALL
             SELECT 'policy', p.id, '', '', p.revision FROM policy_sets p
                JOIN repositories r ON r.org_id = p.org_id
                WHERE r.id = $2 AND (p.repo_id IS NULL OR p.repo_id = r.id)
             UNION ALL
             SELECT 'epoch', name, version, db_epoch, 0 FROM scanner_state",
        )
        .bind(digest.to_string())
        .bind(repo.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        let mut out = Judged::default();
        for r in &rows {
            let what: String = get(r, "what")?;
            match what.as_str() {
                "verdict" => {
                    out.verdicts.insert(super::parsed(r, "id")?);
                }
                "exemption" => {
                    out.exemptions.insert(super::parsed(r, "id")?);
                }
                "policy" => {
                    out.policy.insert((super::parsed(r, "id")?, get(r, "n")?));
                }
                _ => {
                    out.epochs
                        .insert((get(r, "id")?, get(r, "a")?, get(r, "b")?));
                }
            }
        }
        Ok(out)
    }

    async fn supersede_derived(
        &self,
        w: &SupersedeWrite,
        outbox: Outbox,
        now: Millis,
    ) -> StoreResult<SupersedeOutcome> {
        // Every return but the last drops the transaction: nothing written.
        // `begin_write` lets one event-writing transaction run at a time, so
        // what is read here is what every earlier one left.
        let mut tx = self.begin_write().await?;
        let old = Self::decision_in(&mut tx, w.old)
            .await?
            .ok_or(StoreError::NotFound)?;
        let mut came_yanked = false;
        let new = match &w.by {
            Superseding::New {
                blob,
                artifact,
                decision,
            } => {
                insert_artifact(&mut tx, blob, artifact).await?;
                // One decision per artifact here: one that has a decision
                // already comes back with it, never beside it.
                let known: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM decisions WHERE repo_id = $1 AND artifact_id = $2 LIMIT 1",
                )
                .bind(decision.repo_id.to_string())
                .bind(artifact.id.to_string())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_error)?;
                if known.is_some() || decision.artifact_id != artifact.id {
                    return Err(StoreError::Conflict);
                }
                decision.as_ref().clone()
            }
            Superseding::Returning { id, state, .. } => {
                let mut d = Self::decision_in(&mut tx, *id)
                    .await?
                    .ok_or(StoreError::NotFound)?;
                if d.superseded_by.is_none()
                    || !matches!(d.state, DecisionState::Published | DecisionState::Yanked)
                {
                    return Err(StoreError::Conflict);
                }
                came_yanked = d.state == DecisionState::Yanked;
                d.state = *state;
                d
            }
        };
        // INV-3 as amended: a built binary by another build of its source,
        // under one name; nothing else ever gives a file name up.
        let name = |d: &Decision| {
            (
                d.repo_id,
                d.package.clone(),
                d.version.clone(),
                d.filename.clone(),
            )
        };
        if old.derived_from.is_none()
            || old.derived_from != new.derived_from
            || name(&old) != name(&new)
        {
            return Ok(SupersedeOutcome::NotDerived);
        }
        // What a person withdrew stays withdrawn, on either side.
        let state = if came_yanked || old.state == DecisionState::Yanked {
            DecisionState::Yanked
        } else {
            DecisionState::Published
        };
        if !old.current
            || new.state != state
            || !matches!(old.state, DecisionState::Published | DecisionState::Yanked)
        {
            return Err(StoreError::Conflict);
        }
        if !still_judged(&mut tx, new.repo_id, new.artifact_id, &w.judged).await? {
            return Ok(SupersedeOutcome::JudgedAgain);
        }
        let source: Option<String> = sqlx::query_scalar(
            "SELECT c.state FROM decisions s
             JOIN decisions c ON c.repo_id = s.repo_id AND c.artifact_id = s.artifact_id
                AND c.current = 1
             WHERE s.id = $1",
        )
        .bind(old.derived_from.map(|s| s.to_string()))
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_error)?;
        if source.as_deref() != Some(DecisionState::Published.as_str()) {
            return Ok(SupersedeOutcome::SourceNotPublished);
        }
        let key_seq = open_key_seq(&mut tx, old.id)
            .await?
            .ok_or(StoreError::Conflict)?;
        // The old one first: the unique indexes hold one current decision
        // and one open membership per name.
        let moved = sqlx::query(
            "UPDATE decisions SET current = 2, superseded_by_decision_id = $1, updated_at = $2,
                revision = revision + 1
             WHERE id = $3 AND current = 1 AND revision = $4",
        )
        .bind(new.id.to_string())
        .bind(now)
        .bind(old.id.to_string())
        .bind(w.old_revision)
        .execute(&mut *tx)
        .await
        .map_err(map_error)?
        .rows_affected();
        if moved == 0 {
            return Err(StoreError::Conflict);
        }
        match &w.by {
            Superseding::New { .. } => insert_decision(&mut tx, &new, new.artifact_id).await?,
            Superseding::Returning { revision, .. } => {
                let back = sqlx::query(
                    "UPDATE decisions SET current = 1, superseded_by_decision_id = NULL,
                        state = $1, updated_at = $2, revision = revision + 1
                     WHERE id = $3 AND current = 2 AND revision = $4",
                )
                .bind(new.state.as_str())
                .bind(now)
                .bind(new.id.to_string())
                .bind(*revision)
                .execute(&mut *tx)
                .await
                .map_err(map_error)?
                .rows_affected();
                if back == 0 {
                    return Err(StoreError::Conflict);
                }
            }
        }
        let seqs = write_outbox(self, &mut tx, &outbox, now).await?;
        let seq_of = |i: usize| {
            seqs.get(i)
                .copied()
                .ok_or_else(|| StoreError::Unavailable(format!("no outbox event {i}")))
        };
        let (closed, opened) = (seq_of(w.close_event)?, seq_of(w.open_event)?);
        close_membership(&mut tx, old.id, closed).await?;
        open_membership(
            &mut tx,
            &new,
            w.membership,
            new.state == DecisionState::Yanked,
            opened,
            Some(key_seq),
        )
        .await?;
        self.move_head(&mut tx, new.repo_id, closed.max(opened))
            .await?;
        let out = Self::decision_in(&mut tx, new.id)
            .await?
            .ok_or(StoreError::NotFound)?;
        // Last: every process's look at the floor waits from here.
        self.require_level_tx(&mut tx, crate::level::SUPERSESSION.level, None, now)
            .await?;
        tx.commit().await.map_err(map_error)?;
        Ok(SupersedeOutcome::Superseded(Box::new(out)))
    }

    async fn put_blobs(&self, blobs: &[Blob]) -> StoreResult<()> {
        if blobs.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin().await?;
        for b in blobs {
            sqlx::query(
                "INSERT INTO blobs (digest, size, created_at) VALUES ($1, $2, $3)
                 ON CONFLICT (digest) DO NOTHING",
            )
            .bind(b.digest.to_string())
            .bind(b.size)
            .bind(b.created_at)
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        }
        tx.commit().await.map_err(map_error)?;
        Ok(())
    }

    async fn verdicts_for_digest(&self, digest: Digest) -> StoreResult<Vec<Verdict>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {VERDICT_COLS} FROM verdicts WHERE digest = $1 ORDER BY id"
        )))
        .bind(digest.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(verdict_from).collect()
    }

    async fn verdict(&self, id: VerdictId) -> StoreResult<Option<Verdict>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {VERDICT_COLS} FROM verdicts WHERE id = $1"
        )))
        .bind(id.to_string())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(verdict_from).transpose()
    }

    async fn open_member_file(
        &self,
        repo: RepoId,
        package: &str,
        version: &str,
        filename: &str,
    ) -> StoreResult<Option<MemberFile>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {MEMBER_FILE_COLS} FROM membership m JOIN artifacts a ON a.id = m.artifact_id
             WHERE m.repo_id = $1 AND m.package = $2 AND m.version = $3 AND m.filename = $4
               AND m.removed_seq IS NULL"
        )))
        .bind(repo.to_string())
        .bind(package.to_owned())
        .bind(version.to_owned())
        .bind(filename.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(member_file_from).transpose()
    }

    async fn open_member_files(&self, repo: RepoId, package: &str) -> StoreResult<Vec<MemberFile>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {MEMBER_FILE_COLS} FROM membership m JOIN artifacts a ON a.id = m.artifact_id
             WHERE m.repo_id = $1 AND m.package = $2 AND m.removed_seq IS NULL
             ORDER BY m.version, m.filename"
        )))
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(member_file_from).collect()
    }

    async fn member_file_at(
        &self,
        repo: RepoId,
        package: &str,
        version: &str,
        filename: &str,
        seq: i64,
    ) -> StoreResult<Option<MemberFile>> {
        self.member_file_at_impl(repo, package, version, filename, seq)
            .await
    }

    async fn member_files_at(
        &self,
        repo: RepoId,
        package: &str,
        seq: i64,
    ) -> StoreResult<Vec<MemberFile>> {
        self.member_files_at_impl(repo, package, seq).await
    }

    async fn packages_at(
        &self,
        repo: RepoId,
        seq: i64,
        after: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<(String, i64)>> {
        self.packages_at_impl(repo, seq, after, limit).await
    }

    async fn claims_package(
        &self,
        repo: RepoId,
        package: &str,
        at: Option<i64>,
    ) -> StoreResult<bool> {
        Ok(!self
            .claimed_packages_impl(repo, Some(package), at, None, 1)
            .await?
            .is_empty())
    }

    async fn claimed_packages(
        &self,
        repo: RepoId,
        at: Option<i64>,
        after: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<String>> {
        self.claimed_packages_impl(repo, None, at, after, limit)
            .await
    }

    async fn open_packages(
        &self,
        repo: RepoId,
        after: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<(String, i64)>> {
        let rows = sqlx::query(
            "SELECT package, COUNT(*) AS files FROM membership
             WHERE repo_id = $1 AND removed_seq IS NULL AND package > $2
             GROUP BY package ORDER BY package LIMIT $3",
        )
        .bind(repo.to_string())
        .bind(after.unwrap_or("").to_owned())
        .bind(limit)
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| Ok((get(r, "package")?, get(r, "files")?)))
            .collect()
    }

    async fn package_case_twin(&self, repo: RepoId, package: &str) -> StoreResult<Option<String>> {
        let row = sqlx::query(
            "SELECT package FROM membership
             WHERE repo_id = $1 AND LOWER(package) = LOWER($2) AND package <> $2
             ORDER BY package LIMIT 1",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        row.as_ref().map(|r| get(r, "package")).transpose()
    }

    async fn claimed_filenames(&self, repo: RepoId, package: &str) -> StoreResult<Vec<String>> {
        let rows = sqlx::query(
            "SELECT DISTINCT filename FROM decisions
             WHERE repo_id = $1 AND package = $2 AND current = 1 AND state <> 'rejected'
             ORDER BY filename",
        )
        .bind(repo.to_string())
        .bind(package.to_owned())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(|r| get(r, "filename")).collect()
    }

    async fn decided_packages(&self, repo: RepoId) -> StoreResult<Vec<String>> {
        let rows = sqlx::query(
            "SELECT DISTINCT package FROM decisions WHERE repo_id = $1 AND current = 1
             ORDER BY package",
        )
        .bind(repo.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(|r| get(r, "package")).collect()
    }

    async fn claimed_purls(&self, repo: RepoId) -> StoreResult<Vec<(String, String)>> {
        let rows = sqlx::query(
            "SELECT DISTINCT d.package AS package, a.purl AS purl
             FROM decisions d JOIN artifacts a ON a.id = d.artifact_id
             WHERE d.repo_id = $1 AND d.current = 1 AND d.state <> 'rejected'
             ORDER BY d.package, a.purl",
        )
        .bind(repo.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter()
            .map(|r| Ok((get(r, "package")?, get(r, "purl")?)))
            .collect()
    }

    async fn derived_source_state(
        &self,
        decision: DecisionId,
    ) -> StoreResult<Option<DecisionState>> {
        let row = sqlx::query("SELECT derived_from_decision_id FROM decisions WHERE id = $1")
            .bind(decision.to_string())
            .fetch_optional(&self.readers)
            .await
            .map_err(map_error)?;
        let Some(source) = row
            .as_ref()
            .map(|r| get::<Option<String>>(r, "derived_from_decision_id"))
            .transpose()?
            .flatten()
        else {
            return Ok(None);
        };
        // The source's current decision in its repository: a later policy
        // revision's decision of the same artifact is the one that counts.
        let row = sqlx::query(
            "SELECT c.state FROM decisions s
             JOIN decisions c ON c.repo_id = s.repo_id AND c.artifact_id = s.artifact_id
                AND c.current = 1
             WHERE s.id = $1",
        )
        .bind(source)
        .fetch_optional(&self.readers)
        .await
        .map_err(map_error)?;
        Ok(Some(match row {
            Some(r) => super::word(&r, "state", DecisionState::parse)?,
            None => DecisionState::Rejected,
        }))
    }

    async fn current_decision_for_file(
        &self,
        repo: RepoId,
        package: &str,
        version: &str,
        filename: &str,
    ) -> StoreResult<Option<Decision>> {
        let row = sqlx::query(sqlx::AssertSqlSafe(current_file_sql()))
            .bind(repo.to_string())
            .bind(package.to_owned())
            .bind(version.to_owned())
            .bind(filename.to_owned())
            .fetch_optional(&self.readers)
            .await
            .map_err(map_error)?;
        row.as_ref().map(decision_from).transpose()
    }

    async fn memberships_of_decision(&self, decision: DecisionId) -> StoreResult<Vec<Membership>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {MEMBERSHIP_COLS} FROM membership m WHERE m.decision_id = $1
             ORDER BY m.added_seq"
        )))
        .bind(decision.to_string())
        .fetch_all(&self.readers)
        .await
        .map_err(map_error)?;
        rows.iter().map(membership_from).collect()
    }
}

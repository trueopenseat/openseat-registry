//! Row decoders and the column lists that go with them.

use super::{flag, get, json, parsed, parsed_opt, word};
use crate::model::*;
use crate::repo::StoreResult;
use registry_types::{
    DecisionState, OrgState, Principal, PrincipalKind, RepoKind, RepoState, Visibility,
};
use sqlx::any::AnyRow;

pub(crate) const ORG_COLS: &str = "id, created_at, updated_at, revision, name, display_name, state";

pub(crate) fn org_from(r: &AnyRow) -> StoreResult<Organisation> {
    Ok(Organisation {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
        revision: get(r, "revision")?,
        name: get(r, "name")?,
        display_name: get(r, "display_name")?,
        state: word(r, "state", OrgState::parse)?,
    })
}

pub(crate) const REPO_COLS: &str = "id, created_at, updated_at, revision, org_id, name, kind, \
    repo_type, visibility, state, config, head_seq, observed_from";

pub(crate) fn repo_from(r: &AnyRow) -> StoreResult<Repository> {
    Ok(Repository {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
        revision: get(r, "revision")?,
        org_id: parsed(r, "org_id")?,
        name: get(r, "name")?,
        kind: word(r, "kind", RepoKind::parse)?,
        repo_type: get(r, "repo_type")?,
        visibility: word(r, "visibility", Visibility::parse)?,
        state: word(r, "state", RepoState::parse)?,
        config: json(r, "config")?,
        head_seq: get(r, "head_seq")?,
        observed_from: get(r, "observed_from")?,
    })
}

pub(crate) fn blob_from(r: &AnyRow) -> StoreResult<Blob> {
    Ok(Blob {
        digest: parsed(r, "digest")?,
        size: get(r, "size")?,
        created_at: get(r, "created_at")?,
    })
}

pub(crate) const ARTIFACT_COLS: &str = "id, created_at, digest, repo_type, package, version, \
    filename, media_type, size, purl, facts, script_digest";

pub(crate) fn artifact_from(r: &AnyRow) -> StoreResult<Artifact> {
    artifact_prefixed(r, "")
}

/// Reads artifact columns selected as `a_<column>`.
pub(crate) fn artifact_prefixed(r: &AnyRow, p: &str) -> StoreResult<Artifact> {
    let c = |name: &str| format!("{p}{name}");
    Ok(Artifact {
        id: parsed(r, &c("id"))?,
        created_at: get(r, &c("created_at"))?,
        digest: parsed(r, &c("digest"))?,
        repo_type: get(r, &c("repo_type"))?,
        package: get(r, &c("package"))?,
        version: get(r, &c("version"))?,
        filename: get(r, &c("filename"))?,
        media_type: get(r, &c("media_type"))?,
        size: get(r, &c("size"))?,
        purl: get(r, &c("purl"))?,
        facts: json(r, &c("facts"))?,
        script_digest: get(r, &c("script_digest"))?,
    })
}

pub(crate) const DECISION_COLS: &str = "id, created_at, updated_at, revision, repo_id, \
    artifact_id, policy_revision, current, state, reason, flagged, package, version, filename, \
    not_before, publish_basis, published_required, derived_from_decision_id, \
    superseded_by_decision_id";

pub(crate) fn decision_from(r: &AnyRow) -> StoreResult<Decision> {
    Ok(Decision {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        updated_at: get(r, "updated_at")?,
        revision: get(r, "revision")?,
        repo_id: parsed(r, "repo_id")?,
        artifact_id: parsed(r, "artifact_id")?,
        policy_revision: get(r, "policy_revision")?,
        // 2 is a superseded decision's (migration 0029).
        current: get::<i64>(r, "current")? == 1,
        state: word(r, "state", DecisionState::parse)?,
        reason: get(r, "reason")?,
        flagged: flag(r, "flagged")?,
        package: get(r, "package")?,
        version: get(r, "version")?,
        filename: get(r, "filename")?,
        not_before: get(r, "not_before")?,
        publish_basis: get(r, "publish_basis")?,
        published_required: get::<Option<String>>(r, "published_required")?
            .and_then(|t| serde_json::from_str(&t).ok()),
        derived_from: get::<Option<String>>(r, "derived_from_decision_id")?
            .and_then(|t| t.parse().ok()),
        superseded_by: parsed_opt(r, "superseded_by_decision_id")?,
    })
}

pub(crate) const VERDICT_COLS: &str = "id, created_at, digest, adapter, adapter_version, \
    db_epoch, status, verdict, job_id, envelope";

pub(crate) fn verdict_from(r: &AnyRow) -> StoreResult<Verdict> {
    Ok(Verdict {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        digest: parsed(r, "digest")?,
        adapter: get(r, "adapter")?,
        adapter_version: get(r, "adapter_version")?,
        db_epoch: get(r, "db_epoch")?,
        status: get(r, "status")?,
        verdict: get(r, "verdict")?,
        job_id: parsed_opt(r, "job_id")?,
        envelope: json(r, "envelope")?,
    })
}

pub(crate) const MEMBERSHIP_COLS: &str = "m.id, m.repo_id, m.artifact_id, m.decision_id, \
    m.package, m.version, m.filename, m.yanked, m.added_seq, m.removed_seq, \
    COALESCE(m.key_seq, m.added_seq) AS key_seq";

pub(crate) fn membership_from(r: &AnyRow) -> StoreResult<Membership> {
    Ok(Membership {
        id: parsed(r, "id")?,
        repo_id: parsed(r, "repo_id")?,
        artifact_id: parsed(r, "artifact_id")?,
        decision_id: parsed(r, "decision_id")?,
        package: get(r, "package")?,
        version: get(r, "version")?,
        filename: get(r, "filename")?,
        yanked: flag(r, "yanked")?,
        added_seq: get(r, "added_seq")?,
        removed_seq: get(r, "removed_seq")?,
        key_seq: get(r, "key_seq")?,
    })
}

/// Membership columns plus `a.digest, a.size, a.media_type, a.facts` as
/// `a_*`.
pub(crate) const MEMBER_FILE_COLS: &str = "m.id, m.repo_id, m.artifact_id, m.decision_id, \
    m.package, m.version, m.filename, m.yanked, m.added_seq, m.removed_seq, \
    COALESCE(m.key_seq, m.added_seq) AS key_seq, \
    a.digest AS a_digest, a.size AS a_size, a.media_type AS a_media_type, a.facts AS a_facts";

pub(crate) fn member_file_from(r: &AnyRow) -> StoreResult<MemberFile> {
    Ok(MemberFile {
        membership: membership_from(r)?,
        digest: parsed(r, "a_digest")?,
        size: get(r, "a_size")?,
        media_type: get(r, "a_media_type")?,
        facts: json(r, "a_facts")?,
    })
}

pub(crate) const INDEX_DOC_COLS: &str = "id, repo_id, doc_key, variant, digest, media_type, \
    rendered_seq, script_digest, updated_at";

pub(crate) fn index_doc_from(r: &AnyRow) -> StoreResult<IndexDoc> {
    Ok(IndexDoc {
        id: parsed(r, "id")?,
        repo_id: parsed(r, "repo_id")?,
        doc_key: get(r, "doc_key")?,
        variant: get(r, "variant")?,
        digest: parsed(r, "digest")?,
        media_type: get(r, "media_type")?,
        rendered_seq: get(r, "rendered_seq")?,
        script_digest: get(r, "script_digest")?,
        updated_at: get(r, "updated_at")?,
    })
}

pub(crate) const EVENT_COLS: &str = "seq, id, type, at, principal_kind, principal_id, org_id, \
    repo_id, subject_kind, subject_id, digest, package, reason, payload, principal_token_id";

pub(crate) fn event_from(r: &AnyRow) -> StoreResult<Event> {
    Ok(Event {
        seq: get(r, "seq")?,
        id: parsed(r, "id")?,
        event_type: get(r, "type")?,
        at: get(r, "at")?,
        principal: Principal {
            kind: word(r, "principal_kind", PrincipalKind::parse)?,
            id: get(r, "principal_id")?,
            token_id: get(r, "principal_token_id")?,
        },
        org_id: parsed_opt(r, "org_id")?,
        repo_id: parsed_opt(r, "repo_id")?,
        subject_kind: get(r, "subject_kind")?,
        subject_id: get(r, "subject_id")?,
        digest: parsed_opt(r, "digest")?,
        package: get(r, "package")?,
        reason: get(r, "reason")?,
        payload: json(r, "payload")?,
    })
}

pub(crate) fn bootstrap_from(r: &AnyRow) -> StoreResult<BootstrapAdmin> {
    Ok(BootstrapAdmin {
        id: parsed(r, "id")?,
        created_at: get(r, "created_at")?,
        token_hash: get(r, "token_hash")?,
        hint: get(r, "hint")?,
    })
}

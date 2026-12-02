//! The job kind registry (job-lease.yaml `x-kind-registry`) and builders
//! for the jobs E01 enqueues. Kept beside the job table so every crate that
//! enqueues (lifecycle, repository types) and the job service agree.

use crate::model::{Dedupe, NewJob};
use registry_types::Digest;
use registry_types::event::{kind, priority};
use registry_types::id::RepoId;
use serde_json::Value;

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
];

pub fn spec(name: &str) -> Option<&'static KindSpec> {
    KINDS.iter().find(|k| k.name == name)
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
        idempotency_key: format!("scan:{digest}:{adapter}:{adapter_version}:{db_epoch}"),
        priority: prio,
        max_attempts: spec(kind::SCAN).map_or(5, |s| s.max_attempts),
        dedupe: Dedupe::Forever,
        capabilities_required: vec![format!("adapter:{adapter}")],
        payload,
        repo_id: None,
        subject_digest: Some(digest),
        timeout_ms,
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
    }
}

/// A fetch of one upstream file into a proxy repository (key
/// `fetch:<repo_id>:<package>:<version>:<filename>`): one fetch per file
/// across replicas (AD-38). `source` is `proxy_fetch`, `prescan` or `seed`.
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
        idempotency_key: format!("fetch:{repo}:{package}:{version}:{filename}"),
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
    }
}

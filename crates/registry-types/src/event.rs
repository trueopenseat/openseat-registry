//! Event type names (`events.yaml`). A type is never renamed or given a
//! different meaning; new types are additive.

pub const ORGANISATION_CREATED: &str = "organisation.created";
pub const ORGANISATION_UPDATED: &str = "organisation.updated";
pub const REPOSITORY_CREATED: &str = "repository.created";
pub const REPOSITORY_UPDATED: &str = "repository.updated";
pub const ARTIFACT_STAGED: &str = "artifact.staged";
pub const ARTIFACT_VALIDATED: &str = "artifact.validated";
pub const VERDICT_RECORDED: &str = "verdict.recorded";
pub const DECISION_PUBLISHED: &str = "decision.published";
pub const DECISION_REVIEW_REQUESTED: &str = "decision.review_requested";
pub const DECISION_REJECTED: &str = "decision.rejected";
pub const DECISION_QUARANTINED: &str = "decision.quarantined";
pub const DECISION_YANKED: &str = "decision.yanked";
pub const DECISION_UNYANKED: &str = "decision.unyanked";
pub const MEMBERSHIP_ADDED: &str = "membership.added";
pub const MEMBERSHIP_REMOVED: &str = "membership.removed";
pub const ARTIFACT_PURGED: &str = "artifact.purged";
pub const JOB_DEAD: &str = "job.dead";
pub const SNAPSHOT_CLOSED: &str = "snapshot.closed";
/// An admin started a background seed of a proxy repository.
pub const SEED_STARTED: &str = "seed.started";

/// Subject kinds (events.yaml `subject.kind`).
pub mod subject {
    pub const ORGANISATION: &str = "organisation";
    pub const REPOSITORY: &str = "repository";
    pub const ARTIFACT: &str = "artifact";
    pub const DECISION: &str = "decision";
    pub const MEMBERSHIP: &str = "membership";
    pub const VERDICT: &str = "verdict";
    pub const JOB: &str = "job";
    pub const SEED: &str = "seed";
    pub const SNAPSHOT_DAY: &str = "snapshot_day";
}

/// Job kinds of the kind registry (job-lease.yaml `x-kind-registry`).
pub mod kind {
    pub const SCAN: &str = "scan";
    pub const PROXY_FETCH: &str = "proxy.fetch";
    pub const INDEX_RENDER: &str = "index.render";
    /// Plans a background seed: lists its packages, one job each.
    pub const PROXY_SEED: &str = "proxy.seed";
    /// Handles one package of a seed: metadata read, then fetches.
    pub const PROXY_SEED_PACKAGE: &str = "proxy.seed_package";
}

/// Job priority bands: lower runs first (AD-32).
pub mod priority {
    pub const FIRST_FETCH: i64 = 0;
    pub const HOSTED_UPLOAD: i64 = 10;
    pub const RENDER: i64 = 20;
    pub const PRESCAN: i64 = 50;
    pub const RESCAN: i64 = 80;
    pub const HOUSEKEEPING: i64 = 90;
}

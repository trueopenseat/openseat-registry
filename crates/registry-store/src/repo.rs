//! The storage contract (Hub `repo.rs` style, ratified by arch-epic E01).
//!
//! Rules every implementation keeps:
//!
//! * An insert carries its id. Every mutating method takes an [`Outbox`]
//!   whose events get consecutive global `seq`s and whose jobs are enqueued
//!   in the same transaction as the change (AD-25, AD-26).
//! * An update is a compare-and-set on `revision` (or, for decisions, on
//!   the state); a lost race is [`StoreError::Conflict`] and nothing is
//!   written, events included.
//! * The caller supplies every timestamp. Event `at` never moves backwards
//!   in `seq` order, whatever the callers' clocks say.
//! * A method that changes several rows changes all of them or none.

use crate::model::*;
use registry_types::id::{ArtifactId, DecisionId, JobId, OrgId, RepoId, RowId, VerdictId};
use registry_types::{DecisionState, Digest, Error, JobState, Millis, RegistryCode};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;

/// Why a storage operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The row changed since it was read, or an insert repeated an id with
    /// different content.
    Conflict,
    /// A unique name is already taken.
    NameTaken,
    /// The row does not exist.
    NotFound,
    /// Other rows still refer to the row, or it refers to a missing one.
    InUse,
    /// A job result or heartbeat carried a stale fencing number, or the
    /// lease expired (AD-33).
    LeaseLost { current_fencing: i64 },
    /// A scheduler write carried a stale fencing number (AD-40).
    FencedOut,
    /// The disk is full.
    NoSpace,
    /// The database holds a migration this binary cannot run on (AD-27).
    /// `missing`: the database has this migration and newer ones that this
    /// binary knows, but not this one: a build of another branch ran it.
    SchemaTooNew {
        db: i64,
        binary: i64,
        missing: Option<i64>,
    },
    /// The write needs a fleet floor that cannot rise now (E06 story 6.7).
    FleetNotFinalized(NotFinalized),
    /// This process cannot tell whether the floor was raised past it (E06
    /// story 6.7), so it writes nothing.
    NodeStale,
    /// The database cannot be used: unreachable, damaged or locked by
    /// another process.
    Unavailable(String),
    /// A public virtual repository would list a private member (spine
    /// AD-12), checked inside the write transaction: `member` is the
    /// private repository, `virtual_repo` the public virtual when the
    /// member's own save was refused.
    PrivateMemberInPublicVirtual {
        member: String,
        virtual_repo: Option<String>,
    },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Conflict => f.write_str("the record changed since it was read"),
            StoreError::NameTaken => f.write_str("the name is already taken"),
            StoreError::NotFound => f.write_str("the record does not exist"),
            StoreError::InUse => f.write_str("other records still refer to the record"),
            StoreError::LeaseLost { .. } => f.write_str(
                "the job's lease was lost: the fencing number is stale or the lease expired",
            ),
            StoreError::FencedOut => f.write_str("the scheduler lease is held by another process"),
            StoreError::NoSpace => f.write_str("the database disk is full"),
            StoreError::SchemaTooNew {
                missing: Some(missing),
                ..
            } => write!(
                f,
                "the database has migration {missing}, which this binary does not know although it knows later ones: a build of another branch wrote it (see README.md, \"The fleet floor\")"
            ),
            StoreError::SchemaTooNew { db, binary, .. } => write!(
                f,
                "the database needs schema {db}, and this binary knows schema {binary}: it was written by a newer release"
            ),
            StoreError::FleetNotFinalized(w) => match w.why {
                FleetWait::Manual => write!(
                    f,
                    "this needs every node at level {}, and fleet.finalize is manual: run `openseat-registry fleet finalize` once they are",
                    w.needs
                ),
                FleetWait::Untracked => write!(
                    f,
                    "this needs every node at level {}, and nodes of older builds are not recorded: stop them, then run `openseat-registry fleet finalize --all-nodes-upgraded`",
                    w.needs
                ),
                FleetWait::OlderNodes => write!(
                    f,
                    "this needs every node at level {}, and older ones still run: {}",
                    w.needs,
                    w.blocked_by.join(", ")
                ),
                FleetWait::Settling => write!(
                    f,
                    "this needs every node at level {}, and this node has not watched the fleet for 90 seconds without a gap: retry then",
                    w.needs
                ),
            },
            StoreError::NodeStale => f.write_str(
                "this node cannot tell whether a newer release has replaced it; retry shortly",
            ),
            StoreError::Unavailable(why) => write!(f, "the database is unavailable: {why}"),
            StoreError::PrivateMemberInPublicVirtual { .. } => {
                f.write_str("a public virtual repository cannot list a private member")
            }
        }
    }
}

impl std::error::Error for StoreError {}

impl From<StoreError> for Error {
    fn from(e: StoreError) -> Error {
        let message = e.to_string();
        match e {
            StoreError::Conflict | StoreError::InUse => {
                Error::new(RegistryCode::ConflictRevision, message)
            }
            StoreError::NameTaken => Error::new(RegistryCode::ConflictNameTaken, message),
            StoreError::NotFound => Error::new(RegistryCode::RequestNotFound, message),
            StoreError::LeaseLost { current_fencing } => {
                Error::new(RegistryCode::JobsLeaseLost, message)
                    .with_detail(serde_json::json!({ "current_fencing": current_fencing }))
            }
            StoreError::FencedOut => Error::new(RegistryCode::StoreFencedOut, message)
                .with_detail(serde_json::json!({ "lease": "scheduler" })),
            StoreError::NoSpace => Error::new(RegistryCode::StoreNoSpace, message),
            StoreError::SchemaTooNew {
                db,
                binary,
                missing,
            } => {
                let mut detail = serde_json::json!({ "db": db, "binary": binary });
                if let Some(missing) = missing {
                    detail["missing"] = missing.into();
                }
                Error::new(RegistryCode::StoreSchemaTooNew, message).with_detail(detail)
            }
            StoreError::FleetNotFinalized(w) => {
                Error::new(RegistryCode::FleetNotFinalized, message).with_detail(
                    serde_json::json!({
                        "needs": w.needs,
                        "floor": w.floor,
                        "why": w.why.as_str(),
                        "blocked_by": w.blocked_by,
                    }),
                )
            }
            StoreError::NodeStale => Error::new(RegistryCode::FleetNodeStale, message),
            StoreError::Unavailable(_) => Error::new(RegistryCode::StoreUnavailable, message),
            StoreError::PrivateMemberInPublicVirtual {
                member,
                virtual_repo,
            } => {
                let mut detail = serde_json::json!({ "member": member });
                if let Some(v) = virtual_repo {
                    detail["virtual"] = serde_json::json!(v);
                }
                Error::new(RegistryCode::RepoPrivateMemberInPublicVirtual, message)
                    .with_detail(detail)
            }
        }
    }
}

pub type StoreResult<T> = Result<T, StoreError>;

/// Organisations.
pub trait OrgRepo: Send + Sync {
    fn insert_org(
        &self,
        org: &Organisation,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Vec<i64>>> + Send;
    fn org(&self, id: OrgId) -> impl Future<Output = StoreResult<Option<Organisation>>> + Send;
    fn org_by_name(
        &self,
        name: &str,
    ) -> impl Future<Output = StoreResult<Option<Organisation>>> + Send;
    /// Ordered by name, names after `after`.
    fn list_orgs(
        &self,
        after: Option<&str>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<Organisation>>> + Send;
    /// Stores `org` if its `revision` is the stored one; returns it with the
    /// next revision.
    fn update_org(
        &self,
        org: &Organisation,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Organisation>> + Send;
}

/// Repositories.
pub trait RepositoryRepo: Send + Sync {
    fn insert_repository(
        &self,
        repo: &Repository,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Vec<i64>>> + Send;
    fn repository(
        &self,
        id: RepoId,
    ) -> impl Future<Output = StoreResult<Option<Repository>>> + Send;
    fn repository_by_name(
        &self,
        org: OrgId,
        name: &str,
    ) -> impl Future<Output = StoreResult<Option<Repository>>> + Send;
    /// Ordered by name, names after `after`.
    fn list_repositories(
        &self,
        org: OrgId,
        after: Option<&str>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<Repository>>> + Send;
    /// Compare-and-set on `revision`; `head_seq` is left as stored.
    fn update_repository(
        &self,
        repo: &Repository,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Repository>> + Send;
}

/// Blobs, artifacts, decisions, verdicts and membership (AD-6, AD-28, AD-29).
pub trait LifecycleRepo: Send + Sync {
    /// Records the blob (idempotent), the artifact (idempotent by its
    /// unique key) and, unless the repository already holds a current
    /// decision for the artifact or another digest claims the file, the new
    /// decision with the outbox.
    fn stage(
        &self,
        write: &StageWrite,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<StageOutcome>> + Send;
    /// Applies decision transitions with their membership changes.
    fn transition(
        &self,
        writes: &[TransitionWrite],
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Vec<Decision>>> + Send;
    /// Appends a verdict (unique per digest, adapter, version, db epoch:
    /// a repeat is [`StoreError::Conflict`]) and applies the transitions it
    /// leads to.
    fn record_verdict(
        &self,
        verdict: &Verdict,
        writes: &[TransitionWrite],
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Vec<Decision>>> + Send;
    /// The publish hold of a decision (AD-57), released or not.
    fn publish_hold(
        &self,
        decision: DecisionId,
    ) -> impl Future<Output = StoreResult<Option<PublishHold>>> + Send;
    /// Releases the decision's unreleased hold by `by` and applies
    /// `writes` with `outbox`, in one transaction; [`StoreError::Conflict`]
    /// (nothing written) when there is no unreleased hold.
    fn release_publish_hold(
        &self,
        decision: DecisionId,
        by: &registry_types::Principal,
        writes: &[TransitionWrite],
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Vec<Decision>>> + Send;
    /// Writes only the outbox (e.g. a job enqueue with an event).
    fn write_outbox(
        &self,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Vec<i64>>> + Send;

    fn blob(&self, digest: Digest) -> impl Future<Output = StoreResult<Option<Blob>>> + Send;
    fn artifact(
        &self,
        id: ArtifactId,
    ) -> impl Future<Output = StoreResult<Option<Artifact>>> + Send;
    fn artifact_by_key(
        &self,
        repo_type: &str,
        package: &str,
        version: &str,
        filename: &str,
        digest: Digest,
    ) -> impl Future<Output = StoreResult<Option<Artifact>>> + Send;
    fn decision(
        &self,
        id: DecisionId,
    ) -> impl Future<Output = StoreResult<Option<Decision>>> + Send;
    /// Current decisions of a repository, optionally of one package or
    /// state, ordered by id, ids after `after`.
    fn list_decisions(
        &self,
        repo: RepoId,
        package: Option<&str>,
        state: Option<DecisionState>,
        after: Option<DecisionId>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<Decision>>> + Send;
    /// Digests with a current `scanning` decision whose `min_age` hold
    /// (`not_before`) is due at `now` (the release sweep, OQ-39).
    fn due_holds(
        &self,
        now: Millis,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<Digest>>> + Send;
    /// The digests after `after`, in order, of the published or yanked
    /// derived files that have a completed verdict and were published with
    /// none taken into account (`published_required` names no adapter), or a
    /// malicious one of an adapter it does not name: a binary published
    /// before its known verdicts were judged, or whose later one an earlier
    /// release recorded.
    fn unjudged_derived(
        &self,
        after: Option<Digest>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<Digest>>> + Send;
    /// The derived files (current decision and digest) still `staged` and
    /// last written before `before`, by id, after `after`: a publication
    /// that was cut off, or whose verdicts kept changing.
    fn staged_derived(
        &self,
        before: Millis,
        after: Option<DecisionId>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<(Decision, Digest)>>> + Send;
    /// Current decisions in `state` in every repository, ordered by id,
    /// ids after `after` (the review queue, AD-66).
    fn decisions_in_state(
        &self,
        state: DecisionState,
        after: Option<DecisionId>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<Decision>>> + Send;
    /// Current decisions in state `scanning` whose artifact has `digest`,
    /// in any repository.
    fn scanning_for_digest(
        &self,
        digest: Digest,
    ) -> impl Future<Output = StoreResult<Vec<(Decision, Artifact)>>> + Send;
    /// Current decisions, in any state, whose artifact has `digest`, in
    /// any repository (E03 AD-60: egress eligibility at lease time), and
    /// superseded ones (E06 story 6.7): a dated view still serves their
    /// bytes, so whatever judges the digest judges them too.
    fn current_for_digest(
        &self,
        digest: Digest,
    ) -> impl Future<Output = StoreResult<Vec<(Decision, Artifact)>>> + Send;
    /// The decisions of a repository whose bytes it may still serve: current
    /// ones, in any state, and superseded ones (E06 story 6.7), ordered by
    /// id, ids after `after`. One listing, so a decision that is superseded
    /// or comes back between two pages keeps its place in it.
    fn judged_decisions(
        &self,
        repo: RepoId,
        after: Option<DecisionId>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<Decision>>> + Send;
    /// What `digest` would be judged by in `repo` now, for comparing with
    /// what it was judged by ([`crate::Judged`]). One statement.
    fn judged_state(
        &self,
        repo: RepoId,
        digest: Digest,
    ) -> impl Future<Output = StoreResult<crate::model::Judged>> + Send;
    /// A rebuild takes a built binary's file name over (E06 story 6.7,
    /// owner decision F244; INV-3 as amended for derived binaries only), in
    /// one transaction with `outbox`: the old decision, `published` or
    /// `yanked` at the revision read, stops being current and names its
    /// successor, its state kept; its open membership closes and the new
    /// binary's opens, at one event time and in the old one's place in its
    /// key (`key_seq`, ruling F451). [`StoreError::Conflict`], and nothing
    /// written, when the old decision moved, is not the name's member any
    /// more, or the returning one changed. The fleet floor is at the level
    /// of supersession, or rises to it in the same transaction, else
    /// [`StoreError::FleetNotFinalized`] ([`crate::level`]).
    fn supersede_derived(
        &self,
        write: &SupersedeWrite,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<SupersedeOutcome>> + Send;
    /// Records blob rows (idempotent by digest) for bytes already written
    /// to the blob store that no membership holds: scan reports (E03
    /// AD-61).
    fn put_blobs(&self, blobs: &[Blob]) -> impl Future<Output = StoreResult<()>> + Send;
    fn verdicts_for_digest(
        &self,
        digest: Digest,
    ) -> impl Future<Output = StoreResult<Vec<Verdict>>> + Send;
    fn verdict(&self, id: VerdictId) -> impl Future<Output = StoreResult<Option<Verdict>>> + Send;
    /// The open membership of a file, with its artifact facts.
    fn open_member_file(
        &self,
        repo: RepoId,
        package: &str,
        version: &str,
        filename: &str,
    ) -> impl Future<Output = StoreResult<Option<MemberFile>>> + Send;
    /// Open memberships of one package, ordered by version then filename.
    fn open_member_files(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<Vec<MemberFile>>> + Send;
    /// Packages with at least one open membership and their file counts,
    /// ordered by name, names after `after`.
    fn open_packages(
        &self,
        repo: RepoId,
        after: Option<&str>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<(String, i64)>>> + Send;
    /// A package of the repository, open or not, whose name equals
    /// `package` ignoring ASCII case but differs from it (story 5.1
    /// review F24).
    fn package_case_twin(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<Option<String>>> + Send;
    /// The file names of `package` the repository claims now (as
    /// [`Self::claims_package`]: a current decision that is not
    /// `rejected`), sorted (story 5.2 review F25).
    fn claimed_filenames(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<Vec<String>>> + Send;
    /// The packages with a current decision in any state, sorted (E09 story
    /// 3): a render of one reads its decisions.
    fn decided_packages(
        &self,
        repo: RepoId,
    ) -> impl Future<Output = StoreResult<Vec<String>>> + Send;
    /// Story 9.1 (code review F150): the distinct `(package, purl)` of
    /// every file the repository claims (a current decision that is not
    /// `rejected`: quarantined and held files count), sorted. A type that
    /// names an identity in its purls (Julia's UUID) checks an upload
    /// against it.
    fn claimed_purls(
        &self,
        repo: RepoId,
    ) -> impl Future<Output = StoreResult<Vec<(String, String)>>> + Send;
    /// Every membership row of a decision, open or closed, by `added_seq`.
    fn memberships_of_decision(
        &self,
        decision: DecisionId,
    ) -> impl Future<Output = StoreResult<Vec<Membership>>> + Send;
    /// The membership of a file open at `seq` (added at or before it, not
    /// removed by it), with its artifact facts.
    fn member_file_at(
        &self,
        repo: RepoId,
        package: &str,
        version: &str,
        filename: &str,
        seq: i64,
    ) -> impl Future<Output = StoreResult<Option<MemberFile>>> + Send;
    /// Memberships of one package open at `seq`, ordered by version then
    /// filename.
    fn member_files_at(
        &self,
        repo: RepoId,
        package: &str,
        seq: i64,
    ) -> impl Future<Output = StoreResult<Vec<MemberFile>>> + Send;
    /// Packages with at least one membership open at `seq` and their file
    /// counts, ordered by name, names after `after`.
    fn packages_at(
        &self,
        repo: RepoId,
        seq: i64,
        after: Option<&str>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<(String, i64)>>> + Send;
    /// Whether the repository claims `package` (AD-45 as resolved by the
    /// story 1.3 review, F2): now (`at` = `None`), it has a current
    /// decision of a file of that name that is not `rejected`, whatever its
    /// state (quarantined and in-flight included); at a past `seq`, a file
    /// of that name had a membership added at or before `seq` and its
    /// current decision is not `rejected`.
    fn claims_package(
        &self,
        repo: RepoId,
        package: &str,
        at: Option<i64>,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// The packages the repository claims (as [`Self::claims_package`]),
    /// ordered by name, names after `after`.
    fn claimed_packages(
        &self,
        repo: RepoId,
        at: Option<i64>,
        after: Option<&str>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<String>>> + Send;
    /// For a derived file's decision (E06 writes the link; OQ-21: binaries
    /// inherit the decision), the state of its source's current decision
    /// in the source's repository; `None` when the decision is not
    /// derived. A source whose decision is gone reads as `rejected`.
    fn derived_source_state(
        &self,
        decision: DecisionId,
    ) -> impl Future<Output = StoreResult<Option<DecisionState>>> + Send;
    /// The current decision of a file: the one holding its claim, or else
    /// the most recently changed `rejected` one; `None` when the
    /// repository never staged the file.
    fn current_decision_for_file(
        &self,
        repo: RepoId,
        package: &str,
        version: &str,
        filename: &str,
    ) -> impl Future<Output = StoreResult<Option<Decision>>> + Send;
}

/// What proxy repositories observed upstream (AD-38).
pub trait UpstreamRepo: Send + Sync {
    /// Records the files of one package as the upstream lists them now
    /// (empty when it has no such package): new files are inserted, known
    /// ones get the announced url and digest and `refreshed_at = now`, and
    /// files no longer listed are removed. The package's last check
    /// becomes `now`, found or not. The repository's `observed_from` is set
    /// to today's UTC date if it has none and files were listed. The
    /// outbox commits with it.
    fn observe_upstream(
        &self,
        repo: RepoId,
        package: &str,
        files: &[ObservedFile],
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// As [`Self::observe_upstream`], from a whole upstream index (story
    /// 5.1): the package's own last check is left as it was, since its
    /// own documents (a CRAN package's `Archive/` listing) were not read.
    fn observe_upstream_listed(
        &self,
        repo: RepoId,
        package: &str,
        files: &[ObservedFile],
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// As [`Self::observe_upstream`], but `files` are not all the package
    /// has: the files known besides them stay as they are, whoever wrote
    /// them and when (E09 story 3: an index sync may be writing the package
    /// at the same time). Whether any file is known then.
    fn observe_upstream_added(
        &self,
        repo: RepoId,
        package: &str,
        files: &[ObservedFile],
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// As [`Self::observe_upstream_listed`] for each of `packages`, in one
    /// transaction and a few statements however many they are (E09 story
    /// 3). Only for packages the repository has observed no file of: one
    /// that has some by now (another replica's sync, a refresh of the
    /// package) is left as it is, its jobs not queued, and is returned with
    /// the files it has, for its caller to merge with. A package is written
    /// whole, its jobs with it, or not at all.
    ///
    /// The transaction keeps every other writer waiting: the caller gives
    /// a part of a large index at a time.
    fn observe_new_upstream(
        &self,
        repo: RepoId,
        packages: &[NewUpstream],
        now: Millis,
    ) -> impl Future<Output = StoreResult<Vec<(String, Vec<UpstreamFile>)>>> + Send;
    /// Whether any upstream file of the package is recorded.
    fn has_upstream_files(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// The observed files whose URL is `path` in the directory of the
    /// index the last sync read (E09 story 3), ordered by package, version
    /// and filename; none before a first sync. Of more than `most` files
    /// any `most` are given. Two files can have one URL: General names one
    /// tree in two versions of a package. The index's URL is the sync record's, which rows and
    /// lookups so share whatever the repository's upstream is set to now.
    /// One statement: a path nobody knows costs one read.
    fn upstream_files_by_url(
        &self,
        repo: RepoId,
        path: &str,
        most: usize,
    ) -> impl Future<Output = StoreResult<Vec<UpstreamFile>>> + Send;
    fn upstream_file(
        &self,
        repo: RepoId,
        package: &str,
        version: &str,
        filename: &str,
    ) -> impl Future<Output = StoreResult<Option<UpstreamFile>>> + Send;
    /// The observed files of one package, by version then filename.
    fn upstream_files(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<Vec<UpstreamFile>>> + Send;
    /// When the upstream was last asked for the package, whether it had
    /// it or not; `None` if never.
    fn upstream_checked_at(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<Option<Millis>>> + Send;
    /// Forgets everything observed upstream for the repository (its
    /// upstream changed), with the outbox in the same commit.
    fn forget_upstream(
        &self,
        repo: RepoId,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Every observed file of the repository, by package, version and
    /// filename (an index sync compares a whole upstream index with it;
    /// story 5.1).
    fn all_upstream_files(
        &self,
        repo: RepoId,
    ) -> impl Future<Output = StoreResult<Vec<UpstreamFile>>> + Send;
    /// The observed files of `packages`, by package, version and filename
    /// (an index sync reads what it knows a group of packages at a time).
    fn upstream_files_among(
        &self,
        repo: RepoId,
        packages: &[String],
    ) -> impl Future<Output = StoreResult<Vec<UpstreamFile>>> + Send;
    /// About how many bytes the package's observed files take
    /// ([`Self::upstream_weights`]); 0 without any.
    fn upstream_weight(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    /// Every package with an observed file, by name, and about how many
    /// bytes its files take: a sync makes its groups by it.
    fn upstream_weights(
        &self,
        repo: RepoId,
    ) -> impl Future<Output = StoreResult<Vec<(String, u64)>>> + Send;
    /// Packages with at least one observed file, by name, names after
    /// `after`.
    fn upstream_packages(
        &self,
        repo: RepoId,
        after: Option<&str>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<String>>> + Send;
}

/// R binary builds (E06 AD-18; migration 0019): the outcome of each cache
/// key, and the outputs runners uploaded for their jobs.
pub trait BuildRepo: Send + Sync {
    /// Records `key` unless its cache key is recorded already (the first
    /// result wins), and returns the row as it now is; only while its job
    /// (`key.job_id`) is leased under `fencing` with its lease running at
    /// `now`, checked in the writing transaction, else
    /// [`StoreError::LeaseLost`] and nothing is written. `outbox` is
    /// written with it: the plans that a built key brings (E06 story 6.7).
    fn record_build_key(
        &self,
        key: &BuildKey,
        fencing: i64,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<BuildKey>> + Send;
    fn build_key(
        &self,
        cache_key: &str,
    ) -> impl Future<Output = StoreResult<Option<BuildKey>>> + Send;
    /// Moves a `built` key to `failed` with `failure` (its binary was
    /// refused when published); `false` when it was not `built`.
    fn fail_build_key(
        &self,
        cache_key: &str,
        failure: &Value,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// The system requirement lists `cache_key` failed with before it was
    /// reopened ([`crate::BuildWrite::Reopen`]), oldest first.
    fn build_reopens(
        &self,
        cache_key: &str,
    ) -> impl Future<Output = StoreResult<Vec<crate::model::BuildReopen>>> + Send;
    /// The last `build.examine` job of each failed key that had one.
    fn build_examinations(
        &self,
    ) -> impl Future<Output = StoreResult<Vec<crate::model::BuildExamination>>> + Send;
    /// The built keys whose binary is `digest`, by cache key.
    fn builds_by_binary(
        &self,
        digest: Digest,
    ) -> impl Future<Output = StoreResult<Vec<BuildKey>>> + Send;
    /// The dependencies recorded for the built key `cache_key` whose current
    /// decision in `repo` is quarantined, sorted: they hold its binary
    /// there, or would (E06 story 6.7).
    fn build_holders(
        &self,
        repo: RepoId,
        cache_key: &str,
    ) -> impl Future<Output = StoreResult<Vec<Digest>>> + Send;
    /// Every key of a source, by cache key.
    fn builds_of_source(
        &self,
        source: Digest,
    ) -> impl Future<Output = StoreResult<Vec<BuildKey>>> + Send;
    /// Records that the worker holding `job` under `fencing` uploaded
    /// `blob` for it (the blob row is written too, as for scan reports);
    /// fenced as [`Self::record_build_key`] is.
    fn put_job_output(
        &self,
        job: JobId,
        fencing: i64,
        blob: &Blob,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// The size of `digest` when it was uploaded for `job`.
    fn job_output(
        &self,
        job: JobId,
        digest: Digest,
    ) -> impl Future<Output = StoreResult<Option<i64>>> + Send;
    /// E06 story 6.2: the on-demand and ranked wants of `package` in
    /// `repo` (any version, `*` included).
    fn build_requests(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<Vec<BuildRequest>>> + Send;
    /// How many on-demand build requests of `repo` were first recorded at
    /// `since` or later (story 6.5: a Bioconductor proxy's daily bound).
    fn build_requests_since(
        &self,
        repo: RepoId,
        since: Millis,
    ) -> impl Future<Output = StoreResult<i64>> + Send;
    /// The published sources of `repo` a request names, as (version
    /// requested, package, version, decision): of `package`'s requests, or
    /// of every request of any version (`*`) when `None`. One statement.
    fn requested_sources(
        &self,
        repo: RepoId,
        package: Option<&str>,
    ) -> impl Future<Output = StoreResult<Vec<(String, String, String, DecisionId)>>> + Send;
    /// The decisions to plan again when a source of `package` is published
    /// in `repo`.
    fn build_watches(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<Vec<DecisionId>>> + Send;
    /// The current published sources of `repo` (only `decision` when given)
    /// that wait for a package `repo` holds no source of, one row per
    /// missing package, by name (story 6.5). `binaries` has what the name
    /// of each wanted binary begins with, before
    /// `<package>_<version>.tar.gz`: a source with all of them waits for
    /// nothing, although a dependency it was built with may be gone since.
    fn missing_sources(
        &self,
        repo: RepoId,
        decision: Option<DecisionId>,
        binaries: &[String],
    ) -> impl Future<Output = StoreResult<Vec<MissingSource>>> + Send;
    /// A lease of build job `job` under `fencing` began at `now` (the
    /// job's earlier attempts end now): the daily CPU-hour budget.
    fn start_build_attempt(
        &self,
        job: JobId,
        fencing: i64,
        cpus: i64,
        timeout_ms: i64,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// The unfinished attempt of `job` under lease `fencing` ends at `now`,
    /// as `outcome` (`built`, `failed`, `infrastructure`, `lease_lost`,
    /// `cancelled`, `inputs_unpublished`; E06 story 6.3) with the runner's
    /// `error`, if any. An attempt of another fencing number (the job was
    /// leased again) is left alone.
    fn end_build_attempt(
        &self,
        job: JobId,
        fencing: i64,
        outcome: &str,
        error: Option<&str>,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// E06 story 6.3: how the build attempts that began at or after `since`
    /// ended, counted per target and outcome (open attempts left out).
    fn build_attempt_outcomes(
        &self,
        since: Millis,
    ) -> impl Future<Output = StoreResult<Vec<crate::model::BuildAttemptCount>>> + Send;
    /// E06 story 6.3: every build subject of `target` (all targets when
    /// `None`) with its key, job, retries and attempts, by cache key.
    fn build_subjects(
        &self,
        target: Option<&str>,
    ) -> impl Future<Output = StoreResult<Vec<crate::model::BuildSubject>>> + Send;
    /// E06 story 6.5: [`Self::build_subjects`] of `target` for counting, in
    /// no order and only in part: what each builds, whether it has a key
    /// (then shown as built), and how often it was tried while it has none.
    /// Those of [`Self::unsettled_builds`] are to be taken from there.
    fn build_subjects_counted(
        &self,
        target: &str,
    ) -> impl Future<Output = StoreResult<Vec<crate::model::BuildSubject>>> + Send;
    /// E06 story 6.5: those of [`Self::build_subjects`] that a sweep may
    /// have to do something about: the key failed, the job is dead, or a
    /// sweep queued it again before. The rest, most of an installation's
    /// builds, are built or on their way.
    fn unsettled_builds(
        &self,
    ) -> impl Future<Output = StoreResult<Vec<crate::model::BuildSubject>>> + Send;
    /// E06 story 6.3 review: writes the build subject of every build key and
    /// build job that has none, as migration 0025's backfill does (a node of
    /// an older release, which never writes subjects, may plan builds on the
    /// migrated schema). How many were written.
    fn fill_build_subjects(&self) -> impl Future<Output = StoreResult<u64>> + Send;
    /// The build subject whose build job is `job`.
    fn build_subject_of_job(
        &self,
        job: JobId,
    ) -> impl Future<Output = StoreResult<Option<crate::model::BuildSubject>>> + Send;
    /// The triages of the build jobs of `target` (all when `None`).
    fn build_triages(
        &self,
        target: Option<&str>,
    ) -> impl Future<Output = StoreResult<Vec<crate::model::BuildTriage>>> + Send;
    /// Records `t` (replacing an earlier note of the same failure) with the
    /// outbox (its audit event) in one commit, only while the build of
    /// `t.job_id` is still that failure: its key failed at `t.failed_at`, or
    /// its job, with no key, went dead then, and while its stored note is
    /// still `previous` (the note the caller's audit event names as
    /// replaced; `None`: not triaged yet). `false`, writing nothing, when it
    /// is not.
    fn triage_build_failure(
        &self,
        t: &crate::model::BuildTriage,
        previous: Option<&str>,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// E06 story 6.3 crit 3: the dead build job `job` (no key recorded, dead
    /// since `finished_at`) is queued again now with its attempts reset and
    /// one more scheduled retry counted for its key; `false`, changing
    /// nothing, when it is no longer that dead job.
    fn retry_dead_build(
        &self,
        job: JobId,
        finished_at: Millis,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// E06 story 6.5: the acting scheduler's configuration wants the builds
    /// of these capabilities (sorted) and no others. In one transaction,
    /// under the scheduler's `fence` when given:
    ///
    /// - every `build` job waiting for a lease (queued, parked or waiting
    ///   for a retry) with another capability goes dead with
    ///   `build.out_of_scope`, no key recorded, its waits dropped and its
    ///   priority set to `BUILD_CANCELLED`, so the plan that queues it again
    ///   sets its band; leased ones are left to finish;
    /// - the scope is recorded as the `build.scope` job's state
    ///   ([`crate::BuildScope`]). One that only shrank stays complete; one
    ///   that grew starts at the first source, and the job is queued.
    ///
    /// Both at once, so whatever is cancelled is planned again when its
    /// target comes back, however short the time between, also when a run
    /// of the pass was in flight (its page is dropped:
    /// [`JobRepo::complete_job`]).
    fn enter_build_scope(
        &self,
        in_scope: &[String],
        fence: Option<crate::model::Fence<'_>>,
        now: Millis,
    ) -> impl Future<Output = StoreResult<crate::model::ScopeEntered>> + Send;
    /// E06 story 6.5: how many builds wait for a lease at `priority`, by
    /// the first capability they require (their target, R minor and image).
    fn waiting_builds(
        &self,
        priority: i64,
    ) -> impl Future<Output = StoreResult<BTreeMap<String, i64>>> + Send;
    /// E06 story 6.5: the targets on which a build was leased since `since`.
    fn targets_leased(
        &self,
        since: Millis,
    ) -> impl Future<Output = StoreResult<Vec<String>>> + Send;
    /// E06 story 6.5: with the full sweep switched off, under `fence`: each
    /// build waiting for a lease in its band goes dead as one that left the
    /// scope does ([`Self::enter_build_scope`]), and the walks that queued
    /// them begin again when it is switched on. How many were cancelled.
    fn cancel_sweep_builds(
        &self,
        fence: Option<crate::model::Fence<'_>>,
        now: Millis,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    /// E06 story 6.5: the build subjects of one package version at these
    /// (target, R minor) pairs.
    fn build_subjects_of(
        &self,
        package: &str,
        version: &str,
        at: &[(String, String)],
    ) -> impl Future<Output = StoreResult<Vec<crate::model::BuildSubject>>> + Send;
    /// E06 story 6.5: the files `repo` has a current decision on, of these
    /// package versions, with its state (a rejected one too).
    fn files_of_versions(
        &self,
        repo: RepoId,
        of: &[(&str, &str)],
    ) -> impl Future<Output = StoreResult<Vec<(String, registry_types::DecisionState)>>> + Send;
    /// E06 story 6.5: the build keys recorded among `keys`.
    fn build_keys(
        &self,
        keys: &[&str],
    ) -> impl Future<Output = StoreResult<Vec<crate::model::BuildKey>>> + Send;
    /// E06 story 6.5: the current published source decisions that builds may
    /// be planned for, in id order after `after`, at most `limit`: of the
    /// repositories and files `of` names, every one of an active hosted
    /// repository, and in an active proxy those a build request names (or
    /// every one, where `of` says so).
    fn plannable_sources(
        &self,
        of: &[crate::model::PlannedSources],
        after: Option<DecisionId>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<DecisionId>>> + Send;
    /// The binaries of `target` that active repositories serve, once per
    /// repository and key (package, version, R minor): derived ones and
    /// (story 6.4) imported ones, each with its source. Ruling F451: of a
    /// key's member binaries, only the one with the lowest membership
    /// `added_seq`, and only while it is published and the gate serves it
    /// (a derived one: its source published or yanked and no dependency
    /// held; an import: its source published or yanked, ruling F452).
    fn published_binaries(
        &self,
        target: &str,
    ) -> impl Future<Output = StoreResult<Vec<crate::model::PublishedBinary>>> + Send;
    /// E06 story 6.7, for the coverage report: the binary of each key of
    /// `target` as [`Self::published_binaries`] finds it, also where it is
    /// not served, and those of Bioconductor releases; with the key each was
    /// built under. As many statements as that one.
    fn binary_names(
        &self,
        target: &str,
    ) -> impl Future<Output = StoreResult<Vec<crate::model::BinaryName>>> + Send;
    /// E06 story 6.7: the rebuilds refused the name of a binary that has it
    /// still, oldest first. Read by the type of the events, one written once
    /// for each refusal.
    fn refused_rebuilds(
        &self,
    ) -> impl Future<Output = StoreResult<Vec<crate::model::RefusedRebuild>>> + Send;
    /// E06 story 6.7: those of the build keys `keys` whose binary `repo` may
    /// not publish, because it does not publish a dependency they were built
    /// with ([`Self::build_missing`] of each is not empty).
    fn unpublishable(
        &self,
        repo: RepoId,
        keys: &[String],
    ) -> impl Future<Output = StoreResult<Vec<String>>> + Send;
    /// CPU-milliseconds spent since `since` by build attempts (story 6.2;
    /// review F228, F229): each attempt from its start, or `since` when it
    /// began earlier, to its end, never past `start + timeout` nor `now`,
    /// times its CPUs. Attempts that started more than `lookback` (the
    /// longest build timeout) before `since` are not read.
    fn build_cpu_ms(
        &self,
        since: Millis,
        now: Millis,
        lookback: Millis,
    ) -> impl Future<Output = StoreResult<i64>> + Send;
    /// Downloads per package of a `repo_type` repository: the aggregates
    /// of days `>= since_day` plus the logged downloads at or after
    /// `since`, most first (then by name), at most `limit`.
    fn download_ranking(
        &self,
        repo: RepoId,
        repo_type: &str,
        since_day: &str,
        since: Millis,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<(String, i64)>>> + Send;
    /// The time of `repo`'s oldest download record (aggregate day start or
    /// logged download), if any.
    fn first_download(
        &self,
        repo: RepoId,
    ) -> impl Future<Output = StoreResult<Option<Millis>>> + Send;
    /// A dependency digest the derived binary of `decision` was built with
    /// that has a current `quarantined` decision in the binary's repository
    /// (owner decision F92), if any. The bytes are the decision's own, also
    /// when it is superseded (story 6.7). Of two build keys with one binary
    /// digest, a dependency of either counts.
    fn derived_dependency_quarantined(
        &self,
        decision: DecisionId,
    ) -> impl Future<Output = StoreResult<Option<Digest>>> + Send;
    /// The dependencies recorded for the built key `cache_key` that have no
    /// current `published` decision in `repo`, sorted: its binary may not be
    /// published there (E06 story 6.7, 7B-F792).
    fn build_missing(
        &self,
        repo: RepoId,
        cache_key: &str,
    ) -> impl Future<Output = StoreResult<Vec<Digest>>> + Send;
    /// The source decisions whose current binaries in `repo` were built with
    /// `digest` (E06 story 6.7, ruling F785): what its quarantine holds
    /// there. In the order of the build keys, which begin with the source,
    /// after the key `after` (empty: from the first): at most `limit`
    /// sources, and the key to go on after when there may be more.
    fn sources_built_with(
        &self,
        repo: RepoId,
        digest: Digest,
        after: &str,
        limit: usize,
    ) -> impl Future<Output = StoreResult<(Vec<DecisionId>, Option<String>)>> + Send;
    /// The packages of `repo` holding a current derived binary built with
    /// the dependency `digest` (their listings follow its quarantine).
    fn derived_packages_built_with(
        &self,
        repo: RepoId,
        digest: Digest,
    ) -> impl Future<Output = StoreResult<Vec<String>>> + Send;
}

/// Upstream binary import (E06 story 6.4, R9; OQ-6; migration 0026): the
/// installation's import sources and the files imported from them.
pub trait ImportRepo: Send + Sync {
    /// Every saved import source, by name.
    fn import_sources(&self) -> impl Future<Output = StoreResult<Vec<ImportSource>>> + Send;
    fn import_source(
        &self,
        name: &str,
    ) -> impl Future<Output = StoreResult<Option<ImportSource>>> + Send;
    /// Writes `source` with the outbox (its audit event) in one commit:
    /// a new source when `expected` is `None` (one of that name existing:
    /// [`StoreError::Conflict`]), else over the stored row only while its
    /// revision is still `expected` ([`StoreError::Conflict`] when not).
    fn save_import_source(
        &self,
        source: &ImportSource,
        expected: Option<i64>,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Records what one source answered for one file of a repository
    /// (replacing that source's earlier record of the file), with the
    /// outbox in one commit. An `imported` record is never replaced by a
    /// refusal (code review 6.4: two runs racing): then nothing is written
    /// and `false` is returned.
    fn record_binary_import(
        &self,
        row: &BinaryImport,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// Deletes the `refused` records of `repo` (code review 6.4: an
    /// admin's reset), of the stored file `filename` and the source
    /// `source` when given, with the outbox in one commit; `imported`
    /// records are kept. How many were deleted.
    fn reset_binary_imports(
        &self,
        repo: RepoId,
        filename: Option<&str>,
        source: Option<&str>,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    /// The import records of `repo` (all repositories when `None`), by
    /// repository, file name and source.
    fn binary_imports(
        &self,
        repo: Option<RepoId>,
    ) -> impl Future<Output = StoreResult<Vec<BinaryImport>>> + Send;
    /// The import records of one stored file of `repo`, by source.
    fn binary_imports_of_file(
        &self,
        repo: RepoId,
        filename: &str,
    ) -> impl Future<Output = StoreResult<Vec<BinaryImport>>> + Send;
    /// Ruling F452: for the stored file `filename` of `package` `version`
    /// in `repo` that was imported (an `imported` record), the state of
    /// the current decision of its source file (`source_filename`) in
    /// `repo`; a source with no decision reads as `rejected`. `None` when
    /// the file is no import. An import is listed and served only while
    /// this is published or yanked. Not `derived_from_decision_id`: an
    /// import's basis is never `derived`.
    fn import_source_state(
        &self,
        repo: RepoId,
        package: &str,
        version: &str,
        filename: &str,
    ) -> impl Future<Output = StoreResult<Option<DecisionState>>> + Send;
    /// [`ImportRepo::import_source_state`] of every imported file of
    /// `package` in `repo`, by stored file name, in one query. A file not
    /// in the map has no `imported` record.
    fn import_source_states(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<BTreeMap<String, DecisionState>>> + Send;
}

/// Background seeds of proxy repositories (api-v1 `seedRepo`, `getSeed`).
pub trait SeedRepo: Send + Sync {
    /// Records a new, unplanned seed with its outbox (its planning job).
    fn insert_seed(
        &self,
        seed: &Seed,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn seed(&self, id: RowId) -> impl Future<Output = StoreResult<Option<Seed>>> + Send;
    /// Lists the seed's packages and marks it planned, with the outbox
    /// (one job per package) in the same commit. `false`, changing
    /// nothing, when it was planned already.
    fn plan_seed(
        &self,
        id: RowId,
        items: &[SeedItem],
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// Records what handling one package did, with the outbox (its
    /// fetches) in the same commit. Idempotent: a second call overwrites.
    fn finish_seed_item(
        &self,
        id: RowId,
        idx: i64,
        outcome: SeedOutcome,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn seed_item(
        &self,
        id: RowId,
        idx: i64,
    ) -> impl Future<Output = StoreResult<Option<SeedItem>>> + Send;
    /// The seed's progress; a package whose job is dead counts as
    /// processed and failed.
    fn seed_progress(&self, id: RowId) -> impl Future<Output = StoreResult<SeedProgress>> + Send;
    /// Records a new seed that imports a historical package set (story
    /// 5.3) with its import row and outbox, in one commit.
    fn insert_import_seed(
        &self,
        seed: &Seed,
        import: &SnapshotImport,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn snapshot_import(
        &self,
        id: RowId,
    ) -> impl Future<Output = StoreResult<Option<SnapshotImport>>> + Send;
    fn snapshot_import_of_seed(
        &self,
        seed: RowId,
    ) -> impl Future<Output = StoreResult<Option<SnapshotImport>>> + Send;
    /// The repository's latest import dated `date` or earlier.
    fn snapshot_import_at(
        &self,
        repo: RepoId,
        date: &str,
    ) -> impl Future<Output = StoreResult<Option<SnapshotImport>>> + Send;
    /// Adds the (package, version) pairs an import picked; a pair already
    /// held is kept.
    fn add_import_versions(
        &self,
        import: RowId,
        versions: &[(String, String)],
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// An import's pairs, by package then version.
    fn import_versions(
        &self,
        import: RowId,
    ) -> impl Future<Output = StoreResult<Vec<(String, String)>>> + Send;
    /// The imports of `repo` that picked a version of `package`, the
    /// newest of each date only.
    fn imports_with_package(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<Vec<RowId>>> + Send;
    /// Points `import` at the docs `render` stored under `view_key`
    /// (`i:<import>:<seq>.<order>:<tag>`), unless a render that began
    /// later already set it; the
    /// view docs of the key that lost are deleted in the same commit.
    /// Returns whether `view_key` was adopted.
    fn set_import_view_key(
        &self,
        import: RowId,
        view_key: &str,
        render: Render,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// Records `demand` with `outbox` (its `binary.requested` event and,
    /// E06 story 6.2, its `build.demand` job) in one commit when it is the
    /// day's first of its key and its repository holds fewer than `cap`
    /// keys that day; `false`, writing nothing, otherwise. Rows of days
    /// before `demand.day` are deleted.
    fn record_binary_demand(
        &self,
        demand: &BinaryDemand,
        outbox: Outbox,
        cap: u32,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
}

/// Pre-rendered index documents (AD-13, AD-37).
pub trait IndexDocRepo: Send + Sync {
    /// A render begins: its place among all renders ([`Render`]). Asked
    /// for before the render reads anything it renders from.
    fn begin_render(&self, now: Millis) -> impl Future<Output = StoreResult<Render>> + Send;
    /// Records the doc's blob and points `(repo, doc_key, variant)` at it,
    /// unless a doc of a render that began later is stored
    /// ([`IndexDoc::place`]).
    fn put_index_doc(
        &self,
        doc: &IndexDoc,
        blob: &Blob,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// As [`Self::put_index_doc`] for each of `docs`, in one transaction: a
    /// reader never finds some of them without the others.
    fn put_index_docs(
        &self,
        docs: &[(IndexDoc, Blob)],
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// What decides a package's files now, of each of `packages` in `repos`
    /// together. Read before the files that a render is made from.
    fn package_states(
        &self,
        repos: &[RepoId],
        packages: &[String],
    ) -> impl Future<Output = StoreResult<PackageStates>> + Send;
    /// As [`Self::put_index_docs`], of renders made while no other knew of
    /// them: only the documents of packages whose state in `repos` is still
    /// `seen`. Returns the others.
    ///
    /// Every change to what a package lists queues its render, and that one
    /// removes what is stored; but it leaves no trace where there is
    /// nothing. So what a render from before the change stores after it
    /// would stay. Here the two cannot pass each other: from the look at the
    /// state to the commit no render begins ([`Self::begin_render`] waits).
    /// One that began before began after its change was committed, which
    /// this then sees; one that begins later finds these documents.
    fn put_package_docs(
        &self,
        repos: &[RepoId],
        seen: PackageStates,
        docs: Vec<(String, Vec<(IndexDoc, Blob)>)>,
    ) -> impl Future<Output = StoreResult<BTreeSet<String>>> + Send;
    /// Removes the doc, unless it is of a render that began later than
    /// `render` (a newer render wins over an older delete).
    fn delete_index_doc(
        &self,
        repo: RepoId,
        doc_key: &str,
        variant: &str,
        render: Render,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn index_doc(
        &self,
        repo: RepoId,
        doc_key: &str,
        variant: &str,
    ) -> impl Future<Output = StoreResult<Option<IndexDoc>>> + Send;
    fn list_index_docs(
        &self,
        repo: RepoId,
    ) -> impl Future<Output = StoreResult<Vec<IndexDoc>>> + Send;
    /// Every doc whose variant starts `part:`: the packages' parts of the
    /// repository's aggregate root docs (story 5.1).
    fn index_doc_parts(
        &self,
        repo: RepoId,
    ) -> impl Future<Output = StoreResult<Vec<IndexDoc>>> + Send;
    /// One package's parts (variant `part:<package>`), by key.
    fn package_parts(
        &self,
        repo: RepoId,
        package: &str,
    ) -> impl Future<Output = StoreResult<Vec<IndexDoc>>> + Send;
    /// The doc under `doc_key` and `variant` of each repository that has
    /// one: two reads a repository, whatever its other docs.
    fn index_doc_everywhere(
        &self,
        doc_key: &str,
        variant: &str,
    ) -> impl Future<Output = StoreResult<Vec<IndexDoc>>> + Send;
    /// Every doc of one variant (story 9.1: a package's alias docs,
    /// `alias:<package>`), by key.
    fn index_docs_of_variant(
        &self,
        repo: RepoId,
        variant: &str,
    ) -> impl Future<Output = StoreResult<Vec<IndexDoc>>> + Send;
    /// The variants stored under one doc key, by name.
    fn index_doc_variants(
        &self,
        repo: RepoId,
        doc_key: &str,
    ) -> impl Future<Output = StoreResult<Vec<String>>> + Send;
    /// Records a virtual or dated doc and its blob. A doc already stored
    /// under the same `(repo, view_key, doc_key, variant)` is kept: a view
    /// key names fixed content.
    fn put_view_doc(
        &self,
        doc: &ViewDoc,
        blob: &Blob,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn view_doc(
        &self,
        repo: RepoId,
        view_key: &str,
        doc_key: &str,
        variant: &str,
    ) -> impl Future<Output = StoreResult<Option<ViewDoc>>> + Send;
    /// A repository's view docs, by view key, doc key and variant.
    fn list_view_docs(
        &self,
        repo: RepoId,
    ) -> impl Future<Output = StoreResult<Vec<ViewDoc>>> + Send;
    /// Records a hit on a view doc: `last_used_at` moves forward to `now`
    /// (never back).
    fn touch_view_doc(
        &self,
        id: RowId,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Removes at most `limit` view docs last used before `unused_before`,
    /// oldest first, and returns how many: live virtual ones (`v:` keys),
    /// and those of an import's render (`i:` keys) that no import points
    /// at, left by a render that failed. `unused_before` must be further
    /// back than a render takes. Dated docs, and those an import points
    /// at, stay (they never change). Their blobs are
    /// left to blob garbage collection.
    fn evict_view_docs(
        &self,
        unused_before: Millis,
        limit: i64,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
}

/// The ordered members of virtual repositories (AD-45).
pub trait VirtualRepo: Send + Sync {
    /// Inserts a virtual repository and its members, in order, with the
    /// outbox, in one transaction. A public virtual listing a private
    /// member is [`StoreError::PrivateMemberInPublicVirtual`], read under
    /// the write lock, and nothing is written.
    fn insert_virtual(
        &self,
        repo: &Repository,
        members: &[RepoId],
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Vec<i64>>> + Send;
    /// As [`RepositoryRepo::update_repository`], replacing the members with
    /// `members`, in order, in the same transaction; refused as
    /// [`Self::insert_virtual`] is.
    fn update_virtual(
        &self,
        repo: &Repository,
        members: &[RepoId],
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Repository>> + Send;
    /// The members of a virtual repository, by position.
    fn virtual_members(
        &self,
        virtual_id: RepoId,
    ) -> impl Future<Output = StoreResult<Vec<RepoId>>> + Send;
    /// The virtual repositories listing `member`, by id.
    fn virtuals_with_member(
        &self,
        member: RepoId,
    ) -> impl Future<Output = StoreResult<Vec<RepoId>>> + Send;
    /// The configuration of a virtual in force at `seq`: the one recorded
    /// last at or before it. Every virtual save, and every save of a
    /// member, records one in its transaction, at the change's `seq`.
    /// `None` when none was recorded by then.
    fn virtual_config_at(
        &self,
        virtual_id: RepoId,
        seq: i64,
    ) -> impl Future<Output = StoreResult<Option<VirtualConfig>>> + Send;
}

/// Closed UTC days (AD-17, AD-39).
pub trait SnapshotRepo: Send + Sync {
    fn snapshot_day(
        &self,
        date: &str,
    ) -> impl Future<Output = StoreResult<Option<SnapshotDay>>> + Send;
    /// The latest closed day.
    fn last_snapshot_day(&self) -> impl Future<Output = StoreResult<Option<SnapshotDay>>> + Send;
    /// Closed days from `from` to `to` (inclusive, either open), by date,
    /// at most `limit`.
    fn list_snapshot_days(
        &self,
        from: Option<&str>,
        to: Option<&str>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<SnapshotDay>>> + Send;
    /// The time of the first event; `None` when there is none.
    fn first_event_at(&self) -> impl Future<Output = StoreResult<Option<Millis>>> + Send;
    /// Closes `date` with `last_seq` = the highest `seq` whose event time
    /// is before `before` (its next midnight), appends `snapshot.closed` and
    /// queues the renders of the day's views, in one transaction that holds the event counter, so no event before
    /// `before` can commit after it. Only while the lease `lease` is held
    /// with `fencing` and unexpired, else [`StoreError::FencedOut`] (AD-40).
    /// `None`, writing nothing, when the day is closed already.
    fn close_snapshot_day(
        &self,
        date: &str,
        before: Millis,
        lease: &str,
        fencing: i64,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Option<SnapshotDay>>> + Send;
}

/// The event log, read by `seq` cursor (AD-4).
pub trait EventRepo: Send + Sync {
    /// Events with `seq > after`, ascending.
    fn events_after(
        &self,
        after: i64,
        limit: i64,
        repo: Option<RepoId>,
        event_type: Option<&str>,
    ) -> impl Future<Output = StoreResult<Vec<Event>>> + Send;
    /// The audit view of the event log (AD-52): events with `seq > after`
    /// matching every present filter, ascending.
    fn search_events(
        &self,
        filter: &AuditFilter,
        after: i64,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<Event>>> + Send;
    /// The highest `seq` written, 0 when none.
    fn last_seq(&self) -> impl Future<Output = StoreResult<i64>> + Send;
}

/// The job table (AD-8, AD-32, AD-33).
pub trait JobRepo: Send + Sync {
    /// Leases up to `query.max` jobs of the kinds whose required
    /// capabilities the caller has, by (priority, not_before, id); each
    /// grant increments the job's fencing number.
    fn lease_jobs(
        &self,
        query: &LeaseQuery,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Vec<Job>>> + Send;
    /// Extends the lease by `ttl`.
    fn heartbeat_job(
        &self,
        id: JobId,
        fencing: i64,
        ttl: Millis,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Job>> + Send;
    /// Marks a leased job done (or queued again when re-armed). A result for
    /// a done job with its own idempotency key is [`Completion::AlreadyDone`].
    /// A `build.scope` run whose scope was recorded anew since its lease
    /// ([`crate::BuildScope::generation`]) ends with neither its result nor
    /// its outbox written: they belong to the scope it read.
    fn complete_job(
        &self,
        id: JobId,
        fencing: i64,
        idempotency_key: &str,
        result: Option<Value>,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Completion>> + Send;
    /// Fails a leased job: `failed` with `not_before = now + backoff`, or
    /// `dead` (with a `job.dead` event) at `max_attempts`.
    fn fail_job(
        &self,
        id: JobId,
        fencing: i64,
        error: &str,
        backoff: Millis,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Job>> + Send;
    /// Moves a leased job straight to `dead` (with a `job.dead` event),
    /// whatever its attempts: work that may never run, such as a content
    /// scan the digest's repositories may no longer send (E03 AD-60,
    /// `jobs.egress_refused`).
    fn kill_job(
        &self,
        id: JobId,
        fencing: i64,
        error: &str,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Job>> + Send;
    /// Turns expired leases into `failed` or `dead`; `backoff(attempts,
    /// id)` gives each retry's delay. Returns the jobs changed. With a
    /// `fence` (the scheduler's, AD-40) it changes nothing and returns
    /// [`StoreError::FencedOut`] unless that lease is held with that
    /// fencing number and unexpired.
    fn reap_expired(
        &self,
        now: Millis,
        backoff: &(dyn Fn(i64, JobId) -> Millis + Send + Sync),
        fence: Option<crate::model::Fence<'_>>,
    ) -> impl Future<Output = StoreResult<Vec<Job>>> + Send;
    fn job(&self, id: JobId) -> impl Future<Output = StoreResult<Option<Job>>> + Send;
    fn job_by_key(
        &self,
        kind: &str,
        idempotency_key: &str,
    ) -> impl Future<Output = StoreResult<Option<Job>>> + Send;
    /// Ordered by id, ids after `after`.
    fn list_jobs(
        &self,
        state: Option<JobState>,
        kind: Option<&str>,
        after: Option<JobId>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<Job>>> + Send;
    /// Jobs of `kind` in `queued` or `failed`.
    fn queue_depth(&self, kind: &str) -> impl Future<Output = StoreResult<i64>> + Send;
    /// Digests with a `dead` scan job, no scan of them still to run
    /// (queued, leased or failed), and a current decision still
    /// `scanning`: what a crash between `job.dead` and the quarantine that
    /// follows it left waiting (story 1.2 note; INV-6). At most `limit`.
    fn dead_scans_waiting(
        &self,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<registry_types::Digest>>> + Send;
}

/// Scanner registrations as last seen at start (E03 AD-59).
pub trait ScannerRepo: Send + Sync {
    /// Every stored registration: name → registration JSON text.
    fn scanner_registrations(
        &self,
    ) -> impl Future<Output = StoreResult<std::collections::BTreeMap<String, String>>> + Send;
    /// Replaces the stored registrations with `next`, with the outbox,
    /// if they still equal `expected`; else [`StoreError::Conflict`]
    /// (another replica wrote them first: read again).
    fn replace_scanner_registrations(
        &self,
        expected: &std::collections::BTreeMap<String, String>,
        next: &std::collections::BTreeMap<String, String>,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
}

/// Policy sets, revisions, approvals and flags (E03 AD-63, AD-66, AD-68).
pub trait PolicyRepo: Send + Sync {
    /// The organisation's default set (`repo = None`) or a repository's.
    fn policy_set(
        &self,
        org: OrgId,
        repo: Option<RepoId>,
    ) -> impl Future<Output = StoreResult<Option<PolicySetRow>>> + Send;
    /// Every set of the organisation, its default included.
    fn policy_sets_of_org(
        &self,
        org: OrgId,
    ) -> impl Future<Output = StoreResult<Vec<PolicySetRow>>> + Send;
    /// Saves the set of `set.org_id`/`set.repo_id` (insert, or update
    /// source and normalised, `revision + 1`), compare-and-set on
    /// `expected` (the revision read last; `Some(0)`: must not exist) when
    /// given; records `revisions` (immutable, idempotent by hash) and the
    /// outbox in the same transaction. Returns the stored row.
    fn put_policy_set(
        &self,
        set: &PolicySetRow,
        expected: Option<i64>,
        revisions: &[PolicyRevisionRow],
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<PolicySetRow>> + Send;
    /// Removes a repository's set; [`StoreError::NotFound`] when it has
    /// none, [`StoreError::Conflict`] when `expected` is given and is not
    /// its revision (compare-and-set, `If-Match`).
    fn delete_policy_set(
        &self,
        org: OrgId,
        repo: RepoId,
        expected: Option<i64>,
        revisions: &[PolicyRevisionRow],
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn policy_revision(
        &self,
        hash: &str,
    ) -> impl Future<Output = StoreResult<Option<PolicyRevisionRow>>> + Send;
    /// The approvals recorded on a decision, oldest first.
    fn approvals(
        &self,
        decision: DecisionId,
    ) -> impl Future<Output = StoreResult<Vec<Approval>>> + Send;
    /// Repositories holding a current, still movable decision made under
    /// a built-in revision (`builtin:…`, E01/E02 binaries): the first
    /// start of story 3.2 re-evaluates them (AD-65 rollout).
    fn repos_with_builtin_decisions(&self)
    -> impl Future<Output = StoreResult<Vec<RepoId>>> + Send;
    /// The findings behind a file's `flagged` annotation.
    fn decision_flags(
        &self,
        repo: RepoId,
        artifact: ArtifactId,
    ) -> impl Future<Output = StoreResult<Vec<Flag>>> + Send;
}

/// E03 story 3.3: announced scanner state, rescan runs and exemptions
/// (AD-62, AD-67). Writes go through [`crate::Outbox::trust`].
pub trait TrustRepo: Send + Sync {
    fn scanner_state(
        &self,
        name: &str,
    ) -> impl Future<Output = StoreResult<Option<ScannerState>>> + Send;
    /// Every adapter's announced state, by name.
    fn scanner_states(&self) -> impl Future<Output = StoreResult<Vec<ScannerState>>> + Send;
    fn rescan_run(&self, id: RowId) -> impl Future<Output = StoreResult<Option<RescanRun>>> + Send;
    /// The newest runs first, at most `limit`.
    fn rescan_runs(&self, limit: i64) -> impl Future<Output = StoreResult<Vec<RescanRun>>> + Send;
    /// The runs still `running`, oldest first (the sweep that re-arms a
    /// dead fan-out; story 3.3 review F5).
    fn running_rescan_runs(&self) -> impl Future<Output = StoreResult<Vec<RescanRun>>> + Send;
    /// The latest `not_before` of a rescan (priority `RESCAN`) scan job
    /// still waiting to run: where the installation-wide rescan schedule
    /// continues (story 3.3 review F13).
    fn last_rescan_slot(&self) -> impl Future<Output = StoreResult<Option<Millis>>> + Send;
    /// E07 story 7.2: the attestations about `files` (each one file of one
    /// repository and its digest; never the bytes alone: code review 7.2
    /// F1), oldest first. One query per 500 digests.
    fn attestations(
        &self,
        files: &[FileKey],
    ) -> impl Future<Output = StoreResult<Vec<Attestation>>> + Send;
    /// The SBOMs attached to `files`, oldest first (review F2).
    fn sboms(&self, files: &[FileKey]) -> impl Future<Output = StoreResult<Vec<Sbom>>> + Send;
    /// One page of a run (AD-62): digests after `after`, in digest order,
    /// with a current decision in `scanning` (a held or still-scanned file
    /// would otherwise publish on older data; story 3.3 review F2),
    /// `published`, `yanked`, `awaiting_review` or `quarantined` for any
    /// reason but `lifecycle.admin_quarantine`,
    /// of one of `media_types`, and no verdict by `adapter` at
    /// (`version`, `epoch`) recorded since `since` (the run's start): a
    /// verdict an adapter gave at that epoch before announcing it is
    /// judged again now that the epoch is current (story 3.3 review F1).
    #[allow(clippy::too_many_arguments)]
    fn rescan_page(
        &self,
        adapter: &str,
        version: &str,
        epoch: &str,
        since: Millis,
        media_types: &[String],
        after: Option<&str>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<Digest>>> + Send;
    fn exemption(&self, id: RowId) -> impl Future<Output = StoreResult<Option<Exemption>>> + Send;
    /// Exemptions of a repository (`None`: every repository) and digest,
    /// oldest first, in `state` when given.
    fn exemptions(
        &self,
        repo: Option<RepoId>,
        digest: Option<Digest>,
        state: Option<&str>,
    ) -> impl Future<Output = StoreResult<Vec<Exemption>>> + Send;
    /// Active exemptions whose expiry is at or before `now`, oldest first.
    fn due_exemptions(
        &self,
        now: Millis,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<Exemption>>> + Send;
}

/// Named fenced leases (Hub `LeaseRepo`, verbatim semantics).
pub trait LeaseRepo: Send + Sync {
    /// Takes or renews the lease; `None` while another holder's is valid.
    /// The fencing number rises only when the lease changes hands.
    fn acquire_lease(
        &self,
        name: &str,
        holder: &str,
        ttl: Millis,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Option<Lease>>> + Send;
    fn release_lease(
        &self,
        name: &str,
        holder: &str,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Who holds the lease `name` now, unexpired.
    fn lease_holder(
        &self,
        name: &str,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Option<String>>> + Send;
    /// Whether `fence` holds now: its lease is held with its fencing
    /// number and unexpired. A read that changes nothing; the scheduler
    /// checks it once before its unfenced, idempotent housekeeping
    /// (AD-40 amendment, story 1.4 review F5).
    fn fence_holds(
        &self,
        fence: crate::model::Fence<'_>,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
}

/// The bootstrap admin credential (AD-43).
pub trait BootstrapRepo: Send + Sync {
    /// Makes `admin` the only stored credential: rows of any other token
    /// are deleted (a replaced token stops working), and a row already
    /// holding this token's hash is kept as it is.
    fn replace_bootstrap_admin(
        &self,
        admin: &BootstrapAdmin,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn bootstrap_admin_by_hash(
        &self,
        token_hash: &str,
    ) -> impl Future<Output = StoreResult<Option<BootstrapAdmin>>> + Send;
    fn bootstrap_admin_count(&self) -> impl Future<Output = StoreResult<i64>> + Send;
}

/// Users, role bindings and tokens (E02 AD-47..AD-50). Rights are read
/// from here on every request: nothing is cached.
pub trait IdentityRepo: Send + Sync {
    /// [`StoreError::NameTaken`] when the login is taken.
    fn insert_user(
        &self,
        user: &User,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn user(&self, id: RowId) -> impl Future<Output = StoreResult<Option<User>>> + Send;
    /// Ordered by login, logins after `after` that start with `prefix`.
    fn list_users(
        &self,
        prefix: Option<&str>,
        after: Option<&str>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<User>>> + Send;
    /// [`StoreError::NameTaken`] when the same (user, role, resource,
    /// source) is bound already; [`StoreError::InUse`] when the user does
    /// not exist.
    fn insert_role_binding(
        &self,
        binding: &RoleBinding,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// [`StoreError::NotFound`] when the binding is gone; nothing (events
    /// included) is written then.
    fn delete_role_binding(
        &self,
        id: RowId,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn role_binding(
        &self,
        id: RowId,
    ) -> impl Future<Output = StoreResult<Option<RoleBinding>>> + Send;
    /// A user's bindings, oldest first.
    fn role_bindings(
        &self,
        user: RowId,
    ) -> impl Future<Output = StoreResult<Vec<RoleBinding>>> + Send;
    fn insert_token(
        &self,
        token: &TokenRow,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn token(&self, id: RowId) -> impl Future<Output = StoreResult<Option<TokenRow>>> + Send;
    /// The token whose hash is `hash` (unique index), revoked or not.
    fn token_by_hash(
        &self,
        hash: &str,
    ) -> impl Future<Output = StoreResult<Option<TokenRow>>> + Send;
    /// Ordered by id, ids after `after`.
    fn list_tokens(
        &self,
        filter: &TokenFilter,
        after: Option<RowId>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<TokenRow>>> + Send;
    /// Marks the token revoked at `now` by `by`, writing `outbox` with it,
    /// and every live token it owns (`owner_kind = "token"`: story 9.1's
    /// `julia_access`). `false` (and nothing written) when it was revoked
    /// already;
    /// [`StoreError::NotFound`] when there is no such token.
    fn revoke_token(
        &self,
        id: RowId,
        by: &registry_types::Principal,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;

    /// Story 9.2 (code review 9.1 F152): deletes the tokens of `kinds`
    /// whose expiry is before `before` (`auth.tokens.expired_retention`
    /// ago), revoked or not; their events stay. How many went.
    fn sweep_expired_tokens(
        &self,
        kinds: &[&str],
        before: Millis,
    ) -> impl Future<Output = StoreResult<u64>> + Send;

    // ---- story 2.2: console sign-in (AD-49, AD-51) ----

    /// The user linked to this IdP subject.
    fn user_by_idp(
        &self,
        issuer: &str,
        subject: &str,
    ) -> impl Future<Output = StoreResult<Option<User>>> + Send;
    fn user_by_login(&self, login: &str) -> impl Future<Output = StoreResult<Option<User>>> + Send;
    /// Users whose email is `email` ignoring ASCII case (story 2.2 review
    /// F11), oldest first.
    fn users_by_email(&self, email: &str) -> impl Future<Output = StoreResult<Vec<User>>> + Send;
    fn insert_oidc_login(&self, login: &OidcLogin) -> impl Future<Output = StoreResult<()>> + Send;
    /// Deletes and returns the sign-in started with this state, if it has
    /// not expired (single use: a second take finds nothing).
    fn take_oidc_login(
        &self,
        state_hash: &str,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Option<OidcLogin>>> + Send;
    /// How many sign-ins are pending (unexpired at `now`), swept or not.
    fn pending_oidc_logins(&self, now: Millis) -> impl Future<Output = StoreResult<i64>> + Send;
    /// Deletes expired sign-ins and sessions that ended or expired before
    /// `sessions_before`.
    fn sweep_sign_ins(
        &self,
        now: Millis,
        sessions_before: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Writes a sign-in in one transaction: the user (created, linked or
    /// stamped `last_login_at`), the `idp` binding changes, the session and
    /// `outbox`. [`StoreError::Conflict`] when another sign-in changed the
    /// same rows first (nothing written).
    fn sign_in(
        &self,
        write: &SignInWrite,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn session_by_hash(
        &self,
        hash: &str,
    ) -> impl Future<Output = StoreResult<Option<SessionRow>>> + Send;
    /// Ends the session at `now` with `outbox`; `false` (nothing written)
    /// when it had ended already.
    fn end_session(
        &self,
        id: RowId,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
}

/// Federation rules, issuer keys, exchanged `jti`s and federated tokens
/// (E02 story 2.3; AD-54, AD-55).
pub trait FederationRepo: Send + Sync {
    /// Inserts the rule and caches the issuer's documents, with `outbox`.
    /// [`StoreError::NameTaken`] when the scope already has the name.
    fn insert_federation_rule(
        &self,
        rule: &FederationRule,
        keys: &IssuerJwks,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Compare-and-set on `revision` (`rule.revision` is the stored one
    /// plus one); [`StoreError::Conflict`] when it moved,
    /// [`StoreError::NotFound`] when the rule is gone. `keys` (when the
    /// issuer was fetched) are cached; with `revoke_by` every unrevoked
    /// token the rule minted is marked revoked by it in the same
    /// transaction (a disabled rule; review F8).
    fn update_federation_rule(
        &self,
        rule: &FederationRule,
        keys: Option<&IssuerJwks>,
        revoke_by: Option<&registry_types::Principal>,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<FederationRule>> + Send;
    /// Deletes the rule and marks every unrevoked token it minted revoked
    /// by `by`, with `outbox`, in one transaction.
    /// [`StoreError::NotFound`] when there is no such rule.
    fn delete_federation_rule(
        &self,
        id: RowId,
        by: &registry_types::Principal,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn federation_rule(
        &self,
        id: RowId,
    ) -> impl Future<Output = StoreResult<Option<FederationRule>>> + Send;
    /// Every rule, ordered by priority, then id.
    fn list_federation_rules(
        &self,
    ) -> impl Future<Output = StoreResult<Vec<FederationRule>>> + Send;
    /// The enabled rules naming `issuer`, ordered by priority, then id.
    fn federation_rules_for_issuer(
        &self,
        issuer: &str,
    ) -> impl Future<Output = StoreResult<Vec<FederationRule>>> + Send;
    fn issuer_jwks(
        &self,
        issuer: &str,
    ) -> impl Future<Output = StoreResult<Option<IssuerJwks>>> + Send;
    /// Replaces the cached documents of an issuer.
    fn put_issuer_jwks(&self, keys: &IssuerJwks) -> impl Future<Output = StoreResult<()>> + Send;
    /// Records the `jti` and inserts the token with `outbox`, in one
    /// transaction; [`StoreError::NameTaken`] (nothing written) when the
    /// `(issuer, jti)` was exchanged before.
    fn mint_federated_token(
        &self,
        jti: &FederationJti,
        token: &TokenRow,
        outbox: Outbox,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Deletes recorded `jti`s whose subject token expired before `before`.
    fn sweep_federation_jti(&self, before: Millis)
    -> impl Future<Output = StoreResult<u64>> + Send;
}

/// The download log (AD-53). Rows are never deleted (INV-9).
pub trait DownloadRepo: Send + Sync {
    /// Inserts `rows` in one transaction.
    fn insert_downloads(
        &self,
        rows: &[DownloadRow],
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Adds each aggregate's count to its (day, repo, digest, decision)
    /// row, in one transaction; safe across replicas.
    fn add_download_counts(
        &self,
        counts: &[DownloadAgg],
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Rows after the `(at, id)` cursor, in `(at, id)` order.
    fn search_downloads(
        &self,
        filter: &DownloadFilter,
        after: Option<(Millis, RowId)>,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<DownloadRow>>> + Send;
    /// Aggregates matching the digest, repository and day range of
    /// `filter` (principal and token filters match none).
    fn search_download_counts(
        &self,
        filter: &DownloadFilter,
    ) -> impl Future<Output = StoreResult<Vec<DownloadAgg>>> + Send;
}

/// What stored files name (E09 story 4; migration 0031). The links of a new
/// file are written with its staging ([`Outbox::links`]).
pub trait LinkRepo: Send + Sync {
    /// Records what a stored file names, as version `reader` of its type's
    /// reader found it. A record of a newer reader is never replaced, nor
    /// one of the same without a gap (the file's bytes are what they were).
    /// Returns whether it wrote.
    fn record_links(
        &self,
        artifact: ArtifactId,
        reader: i64,
        links: &FileLinks,
        now: Millis,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
    /// What a file names, by kind and target. A record of a reader before
    /// `reader` says what is known, not that it is all.
    fn file_links(
        &self,
        artifact: ArtifactId,
        reader: i64,
    ) -> impl Future<Output = StoreResult<LinkAnswer>> + Send;
    /// Files of `repo_type` not read by `reader` or a newer one that a
    /// repository holds (a current decision that is not `rejected`), oldest
    /// first, at most `limit`: without those a `links.scan` job is open
    /// for, or went dead for after `retry_dead`.
    fn unread_files(
        &self,
        repo_type: &str,
        reader: i64,
        retry_dead: Millis,
        limit: i64,
    ) -> impl Future<Output = StoreResult<Vec<ArtifactId>>> + Send;
    /// The coverage of the files `repo` holds; of every repository's of
    /// `repo_type` without one. It reads a row per file: not for every
    /// request of a large repository.
    fn link_coverage(
        &self,
        repo_type: &str,
        reader: i64,
        repo: Option<RepoId>,
    ) -> impl Future<Output = StoreResult<LinkCoverage>> + Send;
}

/// Facts about the store itself.
pub trait StoreMeta: Send + Sync {
    /// Whether the database answers now.
    fn ping(&self) -> impl Future<Output = bool> + Send;
    /// `sqlite` or `postgres`.
    fn backend_name(&self) -> &'static str;
    /// The newest migration this binary knows.
    fn schema_version(&self) -> i64;
    fn applied_migrations(&self)
    -> impl Future<Output = StoreResult<Vec<AppliedMigration>>> + Send;
    /// The live schema, for the parity check against `schema.toml`.
    fn describe_schema(&self) -> impl Future<Output = StoreResult<Vec<ColumnInfo>>> + Send;
}

/// The fleet floor (E06 story 6.7, rulings F535 to F539; [`crate::level`]).
pub trait FleetRepo: Send + Sync {
    fn fleet(&self) -> impl Future<Output = StoreResult<Fleet>> + Send;
    /// Says that this process lives and reads the floor, in one commit no
    /// raise can overlap: a process this has not recorded is not counted on,
    /// and one it has is waited for. Returns the floor.
    fn heartbeat(&self, now: Millis) -> impl Future<Output = StoreResult<i64>> + Send;
    /// The floor for a process that cannot record itself now: a full or
    /// read-only database, or one that lets only this process write nothing.
    /// Reads only.
    fn read_floor(&self) -> impl Future<Output = StoreResult<FloorRead>> + Send;
    /// Forgets this process: it has stopped serving.
    fn leave(&self) -> impl Future<Output = StoreResult<()>> + Send;
    /// What a feature of `level` waits for; `None` when it is at or below the
    /// floor, or the floor would rise to it. Reads only: the write asks again.
    fn level_waits(
        &self,
        level: i64,
        now: Millis,
    ) -> impl Future<Output = StoreResult<Option<NotFinalized>>> + Send;
    /// The floor is at least `level`, or rises to it, in a commit of its own;
    /// else [`StoreError::FleetNotFinalized`]. A write that needs the level
    /// asks inside its own transaction, as the last thing before its commit.
    fn require_level(
        &self,
        level: i64,
        now: Millis,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// An operator raises the floor to `to` (this process's level at most,
    /// else [`StoreError::NotFound`]). Refused while a recorded process below
    /// it is live, and on a store that is not tracked unless the operator
    /// vouches for the ones that are not recorded. Returns the floor.
    fn finalize_fleet(
        &self,
        to: i64,
        all_nodes_upgraded: bool,
        by: &registry_types::Principal,
        now: Millis,
    ) -> impl Future<Output = StoreResult<i64>> + Send;
}

/// Everything a registry store provides.
pub trait Store:
    ScannerRepo
    + TrustRepo
    + PolicyRepo
    + OrgRepo
    + RepositoryRepo
    + LifecycleRepo
    + IndexDocRepo
    + VirtualRepo
    + SnapshotRepo
    + UpstreamRepo
    + SeedRepo
    + EventRepo
    + JobRepo
    + LeaseRepo
    + BootstrapRepo
    + IdentityRepo
    + FederationRepo
    + DownloadRepo
    + BuildRepo
    + ImportRepo
    + FleetRepo
    + LinkRepo
    + StoreMeta
    + Clone
    + 'static
{
}

impl<T> Store for T where
    T: ScannerRepo
        + TrustRepo
        + PolicyRepo
        + OrgRepo
        + RepositoryRepo
        + LifecycleRepo
        + IndexDocRepo
        + VirtualRepo
        + SnapshotRepo
        + UpstreamRepo
        + SeedRepo
        + EventRepo
        + JobRepo
        + LeaseRepo
        + BootstrapRepo
        + IdentityRepo
        + FederationRepo
        + DownloadRepo
        + BuildRepo
        + ImportRepo
        + FleetRepo
        + LinkRepo
        + StoreMeta
        + Clone
        + 'static
{
}

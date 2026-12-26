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
/// E05 story 5.3: an admin started importing a historical package set into
/// a proxy (a seed run `as_of` a date before its first observation; OQ-5).
pub const SNAPSHOT_IMPORT_STARTED: &str = "snapshot.import_started";
/// E05 story 5.3: a binary-capable download fell back to another file (a
/// source package), recorded once per package, version, wanted target and
/// UTC day; E06's on-demand tier reads it by cursor.
pub const BINARY_REQUESTED: &str = "binary.requested";
/// E02: a local user record was created (story 2.1) or signed in (2.2).
pub const USER_CREATED: &str = "user.created";
/// E02: a first sign-in attached an IdP subject to a local user (AD-51).
pub const USER_LINKED: &str = "user.linked";
/// E02: a console session was created by a sign-in (AD-51).
pub const SESSION_CREATED: &str = "session.created";
/// E02: a console session ended (sign-out).
pub const SESSION_ENDED: &str = "session.ended";
/// E02: a role was bound to a user on a resource.
pub const ROLE_GRANTED: &str = "role.granted";
/// E02: a role binding was removed.
pub const ROLE_REVOKED: &str = "role.revoked";
/// E02: an `osr_` token was issued (never its value: the hint only).
pub const TOKEN_ISSUED: &str = "token.issued";
/// E02: a token was revoked.
pub const TOKEN_REVOKED: &str = "token.revoked";
/// E04: a Starlark repository type's script was loaded or replaced (from
/// config at start, or through the admin API).
pub const REPO_TYPE_LOADED: &str = "repo_type.loaded";
/// E02: a federation rule (trusted publishing or Hub) was saved.
pub const FEDERATION_RULE_CREATED: &str = "federation_rule.created";
/// E02: a federation rule changed.
pub const FEDERATION_RULE_UPDATED: &str = "federation_rule.updated";
/// E02: a federation rule was deleted (its tokens stop working).
pub const FEDERATION_RULE_DELETED: &str = "federation_rule.deleted";

/// E03: start-up saw a scanner registration `scanner_registrations` did
/// not hold (scanner-adapter.yaml; story 3.1 crit 1).
pub const SCANNER_REGISTERED: &str = "scanner.registered";
/// E03: a registration changed since the last start.
pub const SCANNER_UPDATED: &str = "scanner.updated";
/// E03: a registration is gone from the config.
pub const SCANNER_REMOVED: &str = "scanner.removed";
/// E03 (AD-68): the flag set of a published decision grew (an annotation,
/// not a state; membership unchanged).
pub const DECISION_FLAGGED: &str = "decision.flagged";
/// E03: every flagging finding of a decision is gone.
pub const DECISION_UNFLAGGED: &str = "decision.unflagged";
/// E03 (AD-65): a policy change moved a current decision to a new policy
/// revision (story 3.2: in place, `previous_revision` in the payload).
pub const DECISION_REEVALUATED: &str = "decision.reevaluated";
/// E03 (AD-66): one approval or rejection by a reviewer.
pub const DECISION_APPROVAL_RECORDED: &str = "decision.approval_recorded";
/// E03 (AD-63): an organisation or repository policy set was saved or
/// removed.
pub const POLICY_UPDATED: &str = "policy.updated";
/// E03 (AD-67): a repository admin exempted a digest's finding.
pub const EXEMPTION_GRANTED: &str = "exemption.granted";
/// E03 (AD-67): an exemption was revoked before its expiry.
pub const EXEMPTION_REVOKED: &str = "exemption.revoked";
/// E03 (AD-67): an exemption reached its expiry.
pub const EXEMPTION_EXPIRED: &str = "exemption.expired";
/// E03 (AD-62): an adapter announced a new version or data epoch.
pub const SCANNER_EPOCH_CHANGED: &str = "scanner.epoch_changed";
/// E03 (AD-62): a rescan run began fanning out.
pub const RESCAN_STARTED: &str = "rescan.started";
/// E03 (AD-62): a rescan run enqueued its last page, or was superseded.
pub const RESCAN_FINISHED: &str = "rescan.finished";
/// E04 (story 4.4, AD-65 `Failed`): a policy's `decide()` script could not
/// judge a current decision that stays where it is: a `scanning` one
/// retried after a machine fault (`retry`, `retry_at`), or a published
/// or yanked one that stays served (no policy judges it until the script
/// answers again).
pub const POLICY_EVALUATION_FAILED: &str = "policy.evaluation_failed";

/// E07 story 7.2 (AD-22): attestations verified at upload and stored for
/// a file's digest (`subject` = the artifact digest).
pub const ATTESTATION_RECORDED: &str = "attestation.recorded";
/// E07 story 7.2: an upload refused because an attestation did not
/// verify; nothing was staged (INV-9: the refusal is audited).
pub const ATTESTATION_REJECTED: &str = "attestation.rejected";
/// E07 story 7.2 (R7): an SBOM attached to a published file.
pub const SBOM_ATTACHED: &str = "sbom.attached";
/// E08 story 8.2: a dist-tag of a hosted package set to a version
/// (`subject` = the package; payload `tag`, `version`, `previous`). The
/// package's tags are these events, read back at render.
pub const PACKAGE_DIST_TAG_SET: &str = "package.dist_tag_set";
/// E08 story 8.2: a dist-tag removed (payload `tag`, `previous`).
pub const PACKAGE_DIST_TAG_REMOVED: &str = "package.dist_tag_removed";
/// E08 story 8.2: a version's deprecation message set, or cleared when
/// empty (payload `version`, `message`, `previous`); it never removes it.
pub const PACKAGE_DEPRECATED: &str = "package.deprecated";

/// E10 story 10.3 (code review 10.3 F392): the set of packages a bounded
/// aggregate document (`max_bytes`) leaves out changed, to none included
/// (`subject` = the repository; payload `document`, `limit`, `bytes`,
/// `not_listed` (at most 100 names), `not_listed_count`): published
/// versions its catalog does not list.
pub const INDEX_AGGREGATE_OVERSIZE: &str = "index.aggregate_oversize";

/// E06 story 6.3 (R8): an admin triaged a failed build with a note
/// (`subject` = the build failure, by its build job's id; payload
/// `cache_key`, `package`, `version`, `target`, `r_minor`, `class`, `rule`,
/// `failed_at`, `note`, `previous_note`; `reason` = the class).
pub const BUILD_FAILURE_TRIAGED: &str = "build.failure_triaged";

/// E06 story 6.4 (R9; OQ-6): an admin saved an upstream binary import
/// source (`subject` = the source, by name; payload `name`, `kind`, `url`,
/// `enabled`, `priority`, `previous` (the source as it was, or null)).
pub const IMPORT_SOURCE_SAVED: &str = "import_source.saved";

/// E06 story 6.4 (OQ-6): a person recorded a source's terms check
/// (`subject` = the source; payload `name`, `kind`, `outcome`
/// (`passed`/`failed`), `reference`, `disabled` (a failed check turned an
/// enabled source off); the principal and `at` are the event's).
pub const IMPORT_SOURCE_TERMS_CHECKED: &str = "import_source.terms_checked";

/// E06 story 6.4 (R9): a `build.import` job fetched a binary from a source
/// and staged it through the gate (`subject` = the decision; payload
/// `source`, `kind`, `url`, `filename`, `target`, `r_minor`, `digest`), or
/// refused it (`subject` = the repository; payload as above with `error`,
/// `asked_md5` (the index's MD5sum) and no `digest`; `reason` the code:
/// `proxy.upstream_digest_mismatch`, or the type's `artifact.invalid` /
/// `artifact.version_exists`).
pub const BINARY_IMPORTED: &str = "binary.imported";
pub const BINARY_IMPORT_REFUSED: &str = "binary.import_refused";

/// E06 story 6.4 (code review 6.4): an admin cleared a repository's import
/// refusals, so the next run asks the sources again (`subject` = the
/// repository; payload `filename`, `source`: null when all).
pub const BINARY_IMPORT_RESET: &str = "binary.import_reset";

/// E06 story 6.7 (owner decision F244; INV-3 as amended): a rebuild took a
/// built binary's file name over (`subject` = the new decision, `digest` its
/// bytes; payload `package`, `version`, `filename`, `old_decision_id`,
/// `new_decision_id`, `old_digest`, `new_digest`, `old_key`, `new_key`,
/// `cause`: `image`, `linking_to`, `dependency_hold` or `returned`). Written
/// with the two membership events, at their time.
pub const BINARY_SUPERSEDED: &str = "binary.superseded";
/// E06 story 6.7 (ruling F786): a rebuild was built and may not replace the
/// binary there (`subject` = the decision served, `digest` the new bytes,
/// `reason` the code; payload `package`, `version`, `filename`,
/// `served_digest`, `served_key`, `new_digest`, `new_key`, `cause`, `code`,
/// `findings`, `remedy`). Once for each repository, new bytes, binary served
/// and code.
pub const BINARY_SUPERSEDE_REFUSED: &str = "binary.supersede_refused";

/// E06 story 6.7 (F536): the fleet floor rose, so no node below it can open
/// the store any more (`subject` = `installation`; payload `from`, `to`,
/// `cause`: `single_node`, `all_nodes` or `operator`, `instance`: the node
/// that raised it). Written with the first write that needs the level, or by
/// `fleet finalize`; it never goes down.
pub const FLEET_LEVEL_RAISED: &str = "fleet.level_raised";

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
    /// E05 story 5.3: a historical snapshot import (id = its row id).
    pub const SNAPSHOT_IMPORT: &str = "snapshot_import";
    /// E05 story 5.3: a package of a repository (id = its name).
    pub const PACKAGE: &str = "package";
    pub const USER: &str = "user";
    pub const ROLE_BINDING: &str = "role_binding";
    pub const TOKEN: &str = "token";
    /// E04: a repository type, by name.
    pub const REPO_TYPE: &str = "repo_type";
    pub const SESSION: &str = "session";
    pub const FEDERATION_RULE: &str = "federation_rule";
    /// E03: an adapter registration (id = its name).
    pub const SCANNER: &str = "scanner";
    /// E03: an organisation or repository policy set (id = its row id).
    pub const POLICY_SET: &str = "policy_set";
    /// E03: an exemption (id = its row id).
    pub const EXEMPTION: &str = "exemption";
    /// E03: a rescan run (id = its row id).
    pub const RESCAN_RUN: &str = "rescan_run";
    /// E06 story 6.3: a failed build (id = its build job's id).
    pub const BUILD_FAILURE: &str = "build_failure";
    /// E06 story 6.4: an upstream binary import source (id = its name).
    pub const IMPORT_SOURCE: &str = "import_source";
    /// E06 story 6.7: the nodes of the installation (id = `installation`).
    pub const FLEET: &str = "fleet";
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
    /// A proxy's scheduled upstream read: story 5.1, its whole upstream
    /// index (CRAN `PACKAGES`), recording what changed; E07 R4, for an
    /// upstream without one, its observed packages, read again.
    pub const PROXY_SYNC: &str = "proxy.sync";
    /// E03 (AD-65): re-evaluates a repository's current decisions after a
    /// policy change, or one decision at a timer (min_age), without scans.
    pub const POLICY_REEVALUATE: &str = "policy.reevaluate";
    /// E03 (AD-62): one page of a rescan run's scans, at rescan priority.
    pub const RESCAN_FANOUT: &str = "rescan.fanout";
    /// E06 (AD-18): one R binary build of a cache key, leased by
    /// `openseat-registry-runner` from its target's pool.
    pub const BUILD: &str = "build";
    /// E06: plans the builds of a hosted R source just published (its
    /// R-minor window, cache keys, dependencies and system requirements),
    /// in process; it never builds.
    pub const BUILD_PLAN: &str = "build.plan";
    /// E06 story 6.2: a client fell back to a source where it wanted a
    /// binary (E05's demand record): the on-demand tier's request.
    pub const BUILD_DEMAND: &str = "build.demand";
    /// E06 story 6.2: a repository's daily demand ranking (top N plus
    /// closure), the ranked tier.
    pub const BUILD_RANK: &str = "build.rank";
    /// Ruling F519: a failed build compared with the system requirements it
    /// would be sent now. A kind of its own, so that a node of a release
    /// that compares nothing never leases it.
    pub const BUILD_EXAMINE: &str = "build.examine";
    /// E06 story 6.4: a proxy's binary import from the enabled upstream
    /// sources (the binaries of its published sources that have none).
    pub const BUILD_IMPORT: &str = "build.import";
    /// E09 story 4: reads what one stored file names, for a file taken in
    /// by a build that did not record it.
    pub const LINKS_SCAN: &str = "links.scan";
    /// E06 story 6.5: plans the published sources again after the
    /// configuration came to build more (a target, R minor or image added
    /// or switched on again), page by page.
    pub const BUILD_SCOPE: &str = "build.scope";
    /// E06 story 6.5: a proxy's opt-in full sweep, a walk of what its
    /// upstream lists in short runs, once a UTC day.
    pub const BUILD_FULL_SWEEP: &str = "build.full_sweep";
}

/// Job priority bands: lower runs first (AD-32).
pub mod priority {
    pub const FIRST_FETCH: i64 = 0;
    pub const HOSTED_UPLOAD: i64 = 10;
    pub const RENDER: i64 = 20;
    pub const PRESCAN: i64 = 50;
    /// E06 tier 1 (hosted packages): below first fetches, hosted uploads
    /// and pre-scans, so builds never delay serving (AD-32).
    pub const BUILD: i64 = 60;
    /// E06 tier 2 (on demand: a client fell back to source); story 6.2.
    pub const BUILD_ON_DEMAND: i64 = 62;
    /// E06 story 6.5 (ruling F482): what only the `build.scope` pass asks
    /// for, whatever tier wants it: after new publications and requests,
    /// before ranked builds. It can wait for good while hosted and
    /// on-demand builds use the whole budget or hold every slot.
    pub const BUILD_BACKLOG: i64 = 63;
    /// E06 tier 3 (demand-ranked top N plus closure), below hosted and on
    /// demand. Past `build.daily_cpu_hours` no band above
    /// [`BUILD_ON_DEMAND`] is leased: neither this one nor the backlog's.
    pub const BUILD_RANKED: i64 = 66;
    /// E06 story 6.7: a rebuild whose file name serves a binary now, whatever
    /// tier wants it: after every build that gives a package its first
    /// binary, and stopped by `build.daily_cpu_hours`.
    pub const BUILD_REBUILD: i64 = 67;
    /// E06 tier 4 (the opt-in full sweep), below every other build. It
    /// leaves room for them: past three quarters of
    /// `build.daily_cpu_hours`, or with one build slot left, none of this
    /// band is leased.
    pub const BUILD_SWEEP: i64 = 68;
    /// A build cancelled because it left the scope (E06 story 6.5, ruling
    /// F482): above every build band, so the plan that queues it again
    /// sets its band (an enqueue only ever raises a job). Never leased at
    /// this band: the job is dead.
    pub const BUILD_CANCELLED: i64 = 99;
    /// E06 story 6.4: binary imports and the scans of what they stage,
    /// between on-demand and ranked builds.
    pub const IMPORT: i64 = 64;
    pub const RESCAN: i64 = 80;
    pub const HOUSEKEEPING: i64 = 90;

    /// Ruling F482: the backlog runs after what is asked for now and before
    /// ranked builds, and a cancelled build is below every band.
    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn build_bands_are_in_order() {
            let bands = [
                BUILD,
                BUILD_ON_DEMAND,
                BUILD_BACKLOG,
                BUILD_RANKED,
                BUILD_REBUILD,
                BUILD_SWEEP,
            ];
            assert_eq!(bands, [60, 62, 63, 66, 67, 68]);
            assert!(bands.is_sorted());
            assert!(bands.iter().all(|b| *b < BUILD_CANCELLED));
        }
    }
}

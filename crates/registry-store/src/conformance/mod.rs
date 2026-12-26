//! The store conformance suite (spine AD-3; arch-epic E01 Verification
//! plan, story 1): the contract every backend keeps. A backend's test calls
//! [`run`] with a way to open a fresh, empty store; CI runs it on SQLite
//! and Postgres on every merge.
//!
//! Failures are panics, as in any test.

pub mod build;
pub mod concurrency;
pub mod crud;
pub mod federation;
pub mod identity;
pub mod imports;
pub mod jobs;
pub mod links;
pub mod rebuild;
pub mod reopen;
pub mod signin_logs;
pub mod supersede;
pub mod trust;
pub mod upstream;
pub mod upstream_bulk;
pub mod views;

use crate::model::*;
use crate::repo::Store;
use registry_types::id::{ArtifactId, DecisionId, OrgId, RepoId};
use registry_types::{DecisionState, Digest, OrgState, Principal, RepoKind, RepoState, Visibility};
use std::future::Future;

/// Runs every case, each on a store of its own.
///
/// In parts, each in a box: a debug build keeps room on the stack for every
/// case that one function awaits, and all of them do not fit in a test's
/// thread.
pub async fn run<S, F, Fut>(open: F)
where
    S: Store + Send + Sync,
    F: Fn() -> Fut,
    Fut: Future<Output = S>,
{
    Box::pin(records(&open)).await;
    Box::pin(sources(&open)).await;
    Box::pin(builds(&open)).await;
    Box::pin(races(&open)).await;
}

async fn records<S, F, Fut>(open: &F)
where
    S: Store + Send + Sync,
    F: Fn() -> Fut,
    Fut: Future<Output = S>,
{
    crud::schema_matches_schema_toml(&open().await).await;
    crud::migrations_are_recorded(&open().await).await;
    crud::organisations(&open().await).await;
    crud::repositories(&open().await).await;
    crud::staging_and_file_claims(&open().await).await;
    crud::transitions_and_membership(&open().await).await;
    crud::verdicts(&open().await).await;
    crud::events_are_ordered_and_filtered(&open().await).await;
    crud::a_failed_change_writes_no_event_or_job(&open().await).await;
    crud::index_docs(&open().await).await;
    crud::index_docs_follow_render_order(&open().await).await;
    crud::render_orders_are_distinct_and_take_no_seq(&open().await).await;
    crud::bootstrap_admin(&open().await).await;
    crud::leases(&open().await).await;
    jobs::enqueue_dedupes_and_raises_priority(&open().await).await;
    jobs::rearm_kinds_run_again(&open().await).await;
    jobs::a_change_never_waits_out_a_failed_renders_backoff(&open().await).await;
    jobs::leases_follow_priority_capabilities_and_fencing(&open().await).await;
    jobs::unleasable_jobs_never_starve_leasable_ones(&open().await).await;
    jobs::results_are_fenced_and_idempotent(&open().await).await;
    jobs::failures_back_off_then_die(&open().await).await;
    jobs::the_reaper_fails_expired_leases(&open().await).await;
    jobs::a_stale_scheduler_cannot_reap(&open().await).await;
    jobs::dead_scans_with_waiting_decisions_are_found(&open().await).await;
    jobs::first_fetch_work_outranks_everything(&open().await).await;
    trust::scanner_registrations_are_compare_and_set(&open().await).await;
    trust::report_blobs_and_decisions_of_a_digest(&open().await).await;
    trust::a_leased_job_can_be_killed(&open().await).await;
    trust::policy_sets_flags_and_approvals(&open().await).await;
    trust::announcements_runs_and_exemptions(&open().await).await;
    trust::announced_runs_keep_their_history(&open().await).await;
    trust::attestations_and_sboms_are_keyed_by_file(&open().await).await;
    trust::a_write_holds_only_while_it_is_judged_the_same(&open().await).await;
    identity::users_bindings_and_tokens(&open().await).await;
    identity::leases_filter_by_pool(&open().await).await;
    identity::expired_tokens_are_swept_by_kind(&open().await).await;
    federation::rules_tokens_and_replays(&open().await).await;
    federation::publish_holds_are_written_with_the_decision(&open().await).await;
    signin_logs::sign_in_writes_user_bindings_and_session_together(&open().await).await;
    signin_logs::pending_sign_ins_are_single_use_and_expire(&open().await).await;
    signin_logs::download_rows_and_aggregates(&open().await).await;
    signin_logs::audit_search_filters_the_event_log(&open().await).await;
}

async fn sources<S, F, Fut>(open: &F)
where
    S: Store + Send + Sync,
    F: Fn() -> Fut,
    Fut: Future<Output = S>,
{
    upstream::upstream_observations(&open().await).await;
    upstream::current_decision_of_a_file(&open().await).await;
    crud::documents_of_a_changed_package_are_not_taken(&open().await).await;
    upstream::seeds(&open().await).await;
    upstream::upstream_meta_parts_and_sources(&open().await).await;
    upstream::imports_and_binary_demand(&open().await).await;
    upstream_bulk::an_added_observation_removes_nothing(&open().await).await;
    upstream_bulk::files_no_longer_listed_are_gone(&open().await).await;
    upstream_bulk::bulk_observations_equal_single_ones(&open().await).await;
    upstream_bulk::bulk_observations_leave_known_packages_alone(&open().await).await;
    upstream_bulk::bulk_observations_queue_jobs_as_any_change(&open().await).await;
    upstream_bulk::concurrent_bulk_observations_write_each_package_once(&open().await).await;
    upstream_bulk::an_observed_file_is_found_by_its_url(&open().await).await;
    views::virtual_members(&open().await).await;
    views::a_public_virtual_lists_no_private_member(&open().await).await;
    views::virtual_config_history(&open().await).await;
    views::memberships_at_a_seq(&open().await).await;
    views::view_cache(&open().await).await;
    views::days_close_once_and_exactly(&open().await).await;
    imports::import_sources_and_binary_imports(&open().await).await;
    links::links_are_written_with_the_staging(&open().await).await;
    links::unread_files_are_found_until_read(&open().await).await;
    links::a_better_reader_reads_again(&open().await).await;
}

async fn builds<S, F, Fut>(open: &F)
where
    S: Store + Send + Sync,
    F: Fn() -> Fut,
    Fut: Future<Output = S>,
{
    build::build_keys_are_written_once(&open().await).await;
    build::build_writes_are_fenced(&open().await).await;
    build::build_waits_release_and_block(&open().await).await;
    build::builds_written_in_sets_end_alike(&open().await).await;
    build::what_a_plan_reads_is_read_in_sets(&open().await).await;
    build::build_lease_caps_hold(&open().await).await;
    build::build_requests_watches_and_attempts(&open().await).await;
    build::build_waits_end_with_a_dead_dependency(&open().await).await;
    build::build_watches_are_not_lost(&open().await).await;
    build::build_attempts_are_clamped(&open().await).await;
    build::build_ranked_requests_are_pruned(&open().await).await;
    build::build_lease_caps_hold_concurrently(&open().await).await;
    build::build_subjects_triage_and_retry(&open().await).await;
    reopen::failed_keys_are_reopened_once(&open().await).await;
    reopen::running_and_built_keys_are_not_reopened(&open().await).await;
    reopen::an_examined_failure_stays_the_same(&open().await).await;
    reopen::a_source_published_meanwhile_is_not_missed(&open().await).await;
    reopen::replans_and_examinations_are_kept(&open().await).await;
    build::builds_never_cross_architectures(&open().await).await;
    build::build_target_caps_hold(&open().await).await;
    build::builds_out_of_scope_are_cancelled(&open().await).await;
    build::plannable_sources_are_paged(&open().await).await;
    build::cancelling_and_leasing_race_apart(&open().await).await;
    build::the_build_scope_follows_the_configuration(&open().await).await;
    build::builds_of_a_replaced_image_are_cancelled(&open().await).await;
    build::a_rearmed_build_takes_its_new_pool(&open().await).await;
    build::a_dead_scope_pass_goes_on_from_its_cursor(&open().await).await;
    build::a_scope_recorded_during_a_run_is_not_written_over(&open().await).await;
    build::a_scope_pass_restarts(&open().await).await;
    build::plans_follow_the_recorded_scope(&open().await).await;
    build::a_cancelled_build_loses_its_band(&open().await).await;
    build::a_scope_and_a_publication_never_miss_each_other(&open().await).await;
    build::the_sweeps_band_spares_a_place_and_is_cancelled(&open().await).await;
    build::a_dependency_dead_for_infrastructure_keeps_its_backoff(&open().await).await;
    build::the_bioconductor_switch_is_part_of_the_scope(&open().await).await;
    build::release_sources_are_planned_and_found(&open().await).await;
    supersede::a_rebuild_takes_the_name_over(&open().await).await;
    supersede::a_superseded_file_is_read_for_what_it_names(&open().await).await;
    supersede::a_lost_race_writes_nothing(&open().await).await;
    supersede::an_unpublished_source_gets_no_rebuild(&open().await).await;
    supersede::only_built_binaries_are_superseded(&open().await).await;
    supersede::a_superseded_binary_comes_back(&open().await).await;
    supersede::a_hold_follows_the_bytes(&open().await).await;
    supersede::a_verdict_in_between_is_seen(&open().await).await;
    supersede::a_move_between_two_pages_is_not_missed(&open().await).await;
    supersede::one_name_two_rebuilds(&open().await).await;
    rebuild::a_built_key_commits_its_plans(&open().await).await;
    rebuild::what_holds_a_binary(&open().await).await;
    rebuild::a_refusal_is_told_once(&open().await).await;
    rebuild::refusals_are_read_while_they_stand(&open().await).await;
}

async fn races<S, F, Fut>(open: &F)
where
    S: Store + Send + Sync,
    F: Fn() -> Fut,
    Fut: Future<Output = S>,
{
    concurrency::one_row_two_writers(&open().await).await;
    concurrency::concurrent_events_get_distinct_consecutive_seqs(&open().await).await;
    concurrency::concurrent_leases_grant_each_job_once(&open().await).await;
    concurrency::concurrent_leasers_each_get_a_job(&open().await).await;
    concurrency::one_file_two_digests_one_claim(&open().await).await;
    concurrency::one_lease_two_holders(&open().await).await;
    concurrency::writers_of_one_repository_do_not_deadlock(&open().await).await;
}

pub(crate) const T0: i64 = 1_800_000_000_000;

/// The order of renders alone, on a store its caller prepared.
pub async fn render_order<S: Store>(s: &S) {
    crud::index_docs_follow_render_order(s).await;
}

pub(crate) fn digest(n: u8) -> Digest {
    Digest::from_bytes([n; 32])
}

pub(crate) fn org(name: &str) -> Organisation {
    Organisation {
        id: OrgId::new(),
        created_at: T0,
        updated_at: T0,
        revision: 1,
        name: name.to_owned(),
        display_name: None,
        state: OrgState::Active,
    }
}

pub(crate) fn repo(org: &Organisation, name: &str) -> Repository {
    Repository {
        id: RepoId::new(),
        created_at: T0,
        updated_at: T0,
        revision: 1,
        org_id: org.id,
        name: name.to_owned(),
        kind: RepoKind::Hosted,
        repo_type: "stub".to_owned(),
        visibility: Visibility::Public,
        state: RepoState::Active,
        config: serde_json::json!({}),
        head_seq: 0,
        observed_from: Some("2027-01-15".to_owned()),
    }
}

pub(crate) fn event(t: &str, subject: impl ToString) -> NewEvent {
    NewEvent::new(
        t,
        &Principal::system(),
        "repository",
        subject,
        serde_json::json!({}),
    )
}

pub(crate) fn outbox(events: Vec<NewEvent>) -> Outbox {
    Outbox {
        events,
        ..Outbox::default()
    }
}

/// An org and a hosted repository, stored.
pub(crate) async fn org_and_repo<S: Store>(s: &S, name: &str) -> (Organisation, Repository) {
    let o = match s.org_by_name("acme").await.unwrap() {
        Some(o) => o,
        None => {
            let o = org("acme");
            s.insert_org(&o, Outbox::new(), T0).await.unwrap();
            o
        }
    };
    let r = repo(&o, name);
    s.insert_repository(&r, Outbox::new(), T0).await.unwrap();
    (o, r)
}

/// What to stage for (package, version) of `d` into `repo`.
pub(crate) fn stage_write(
    repo: &Repository,
    package: &str,
    version: &str,
    d: Digest,
) -> StageWrite {
    let filename = format!("{package}-{version}.tar.gz");
    let artifact = Artifact {
        id: ArtifactId::new(),
        created_at: T0,
        digest: d,
        repo_type: repo.repo_type.clone(),
        package: package.to_owned(),
        version: version.to_owned(),
        filename: filename.clone(),
        media_type: "application/vnd.openseat.stub.archive".to_owned(),
        size: 10,
        purl: format!("pkg:generic/{package}@{version}"),
        facts: serde_json::json!({"verdict": "clean"}),
        script_digest: None,
    };
    StageWrite {
        blob: Blob {
            digest: d,
            size: 10,
            created_at: T0,
        },
        decision: Decision {
            id: DecisionId::new(),
            created_at: T0,
            updated_at: T0,
            revision: 1,
            repo_id: repo.id,
            artifact_id: artifact.id,
            policy_revision: "builtin:required-clean@1".to_owned(),
            current: true,
            state: DecisionState::Staged,
            reason: None,
            flagged: false,
            package: package.to_owned(),
            version: version.to_owned(),
            filename,
            not_before: None,
            publish_basis: None,
            published_required: None,
            derived_from: None,
            superseded_by: None,
        },
        artifact,
        hold: None,
    }
}

pub(crate) fn step(
    d: &Decision,
    from: DecisionState,
    to: DecisionState,
    m: MembershipOp,
) -> TransitionWrite {
    TransitionWrite {
        decision_id: d.id,
        from,
        to,
        reason: None,
        expected_revision: None,
        membership: m,
        extra: Default::default(),
    }
}

/// Stages and publishes (package, version) of `d`; returns the decision.
pub(crate) async fn publish<S: Store>(
    s: &S,
    repo: &Repository,
    package: &str,
    version: &str,
    d: Digest,
) -> Decision {
    publish_file(s, repo, package, version, None, d).await
}

/// As [`publish`], as file `filename` when given.
pub(crate) async fn publish_file<S: Store>(
    s: &S,
    repo: &Repository,
    package: &str,
    version: &str,
    filename: Option<&str>,
    d: Digest,
) -> Decision {
    let mut w = stage_write(repo, package, version, d);
    if let Some(f) = filename {
        w.artifact.filename = f.to_owned();
        w.decision.filename = f.to_owned();
    }
    let StageOutcome::Created(dec) = s.stage(&w, Outbox::new(), T0).await.unwrap() else {
        panic!("expected a new decision");
    };
    s.transition(
        &[step(
            &dec,
            DecisionState::Staged,
            DecisionState::Scanning,
            MembershipOp::None,
        )],
        Outbox::new(),
        T0,
    )
    .await
    .unwrap();
    let mut ob = Outbox::new();
    ob.event(event("decision.published", dec.id));
    let e = ob.event(event("membership.added", dec.id));
    let out = s
        .transition(
            &[step(
                &dec,
                DecisionState::Scanning,
                DecisionState::Published,
                MembershipOp::Open {
                    id: registry_types::id::MembershipId::new(),
                    event: e,
                    yanked: false,
                },
            )],
            ob,
            T0,
        )
        .await
        .unwrap();
    out.into_iter().next().unwrap()
}

pub(crate) fn new_job(kind: &str, key: &str, priority: i64, dedupe: Dedupe) -> NewJob {
    NewJob {
        kind: kind.to_owned(),
        idempotency_key: key.to_owned(),
        priority,
        max_attempts: 3,
        dedupe,
        capabilities_required: vec![],
        payload: serde_json::json!({"key": key}),
        repo_id: None,
        subject_digest: None,
        timeout_ms: 60_000,
        pool: None,
        not_before: None,
    }
}

pub(crate) fn lease_query(kinds: &[&str], caps: &[&str], max: usize) -> LeaseQuery {
    LeaseQuery {
        kinds: kinds.iter().map(|s| (*s).to_owned()).collect(),
        capabilities: caps.iter().map(|s| (*s).to_owned()).collect(),
        max,
        holder: "worker-1".to_owned(),
        ttl: 60_000,
        pools: None,
        cap: None,
    }
}

pub(crate) async fn enqueue<S: Store>(s: &S, jobs: Vec<NewJob>, now: i64) {
    s.write_outbox(
        Outbox {
            events: vec![],
            jobs,
            trust: vec![],
            builds: vec![],
            result: None,
            links: None,
        },
        now,
    )
    .await
    .unwrap();
}

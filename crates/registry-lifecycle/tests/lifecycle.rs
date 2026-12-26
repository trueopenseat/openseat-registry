//! The lifecycle service on a real store: the happy path's events, the
//! gate, and refusal of off-diagram edges with no event (story 1.1 crit 4, 5).

use bytes::Bytes;
use registry_blob::{BlobStore, bytes_stream};
use registry_lifecycle::{Egress, Lifecycle, NewArtifact, NewVerdict, ScannerReg, Source, Staged};
use registry_store::kinds::render_job;
use registry_store::{
    EventRepo, JobRepo, LifecycleRepo, OrgRepo, Organisation, Outbox, PolicyRepo, PolicySetRow,
    Repository, RepositoryRepo, SqlStore, StoreTarget,
};
use registry_types::id::{OrgId, RepoId, RowId};
use registry_types::time::SystemClock;
use registry_types::{
    DecisionState, OrgState, Principal, RegistryCode, RepoKind, RepoState, Transition, Visibility,
};
use std::sync::Arc;

const MEDIA: &str = "application/vnd.openseat.stub.archive";

async fn setup() -> (
    tempfile::TempDir,
    Lifecycle<SqlStore>,
    BlobStore,
    Repository,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = SqlStore::open(
        &StoreTarget::Sqlite {
            path: dir.path().join("registry.db"),
            readers: 2,
        },
        1,
    )
    .await
    .unwrap();
    let blobs = BlobStore::local(&dir.path().join("blobs")).unwrap();
    let org = Organisation {
        id: OrgId::new(),
        created_at: 1,
        updated_at: 1,
        revision: 1,
        name: "default".into(),
        display_name: None,
        state: OrgState::Active,
    };
    store.insert_org(&org, Outbox::new(), 1).await.unwrap();
    let repo = Repository {
        id: RepoId::new(),
        created_at: 1,
        updated_at: 1,
        revision: 1,
        org_id: org.id,
        name: "stubs".into(),
        kind: RepoKind::Hosted,
        repo_type: "stub".into(),
        visibility: Visibility::Public,
        state: RepoState::Active,
        config: serde_json::json!({}),
        head_seq: 0,
        observed_from: None,
    };
    store
        .insert_repository(&repo, Outbox::new(), 1)
        .await
        .unwrap();
    let lc = Lifecycle::new(
        store,
        blobs.clone(),
        vec![ScannerReg {
            name: "stub".into(),
            required: true,
            media_types: vec![MEDIA.into()],
            version: "1".into(),
            timeout_ms: 60_000,
            ..ScannerReg::default()
        }],
        Arc::new(SystemClock),
    );
    (dir, lc, blobs, repo)
}

async fn staged(
    lc: &Lifecycle<SqlStore>,
    blobs: &BlobStore,
    repo: &Repository,
    version: &str,
    body: &'static [u8],
) -> (registry_store::Decision, registry_store::Artifact) {
    staged_held(lc, blobs, repo, version, body, false).await
}

/// As [`staged`]; with `hold` the uploader may stage but not publish
/// (AD-57).
async fn staged_held(
    lc: &Lifecycle<SqlStore>,
    blobs: &BlobStore,
    repo: &Repository,
    version: &str,
    body: &'static [u8],
    hold: bool,
) -> (registry_store::Decision, registry_store::Artifact) {
    let st = blobs
        .stage(bytes_stream(Bytes::from_static(body)), 1 << 20)
        .await
        .unwrap();
    let blob = blobs.promote(st, None).await.unwrap();
    let a = NewArtifact {
        repo_type: "stub".into(),
        package: "pkg".into(),
        version: version.into(),
        filename: format!("pkg-{version}.tar.gz"),
        media_type: MEDIA.into(),
        purl: format!("pkg:generic/pkg@{version}"),
        script_digest: None,
    };
    match lc
        .stage(
            &Principal::bootstrap_admin(),
            repo,
            a,
            &blob,
            serde_json::json!({}),
            Source::Upload,
            hold,
        )
        .await
        .unwrap()
    {
        Staged::New(d, a) => (d, *a),
        Staged::Existing(_) => panic!("new"),
    }
}

fn clean(digest: registry_types::Digest) -> NewVerdict {
    NewVerdict {
        digest,
        adapter: "stub".into(),
        adapter_version: "1".into(),
        db_epoch: "0".into(),
        status: "completed".into(),
        verdict: "clean".into(),
        envelope: serde_json::json!({}),
    }
}

#[tokio::test]
async fn the_happy_path_writes_five_events_in_order() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"one").await;
    let d = lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    assert_eq!(d.state, DecisionState::Scanning);
    let scan = lc
        .store()
        .job_by_key("scan", &format!("scan:{}:stub:1:0", a.digest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(scan.priority, 10);
    let out = lc
        .record_verdict(Some(scan.id), clean(a.digest))
        .await
        .unwrap();
    assert_eq!(out[0].state, DecisionState::Published);
    let events = lc
        .store()
        .events_after(0, 100, Some(repo.id), None)
        .await
        .unwrap();
    let mut types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    // verdict.recorded is not repository-scoped.
    let all = lc.store().events_after(0, 100, None, None).await.unwrap();
    let verdict = all
        .iter()
        .find(|e| e.event_type == "verdict.recorded")
        .unwrap();
    types.insert(2, "verdict.recorded");
    assert_eq!(
        types,
        [
            "artifact.staged",
            "artifact.validated",
            "verdict.recorded",
            "decision.published",
            "membership.added"
        ]
    );
    let seqs: Vec<i64> = all.iter().map(|e| e.seq).collect();
    assert!(seqs.windows(2).all(|w| w[1] > w[0]));
    assert!(verdict.seq > events[1].seq && verdict.seq < events[2].seq);
    // Membership enqueued the package and root renders in the same change.
    assert!(
        lc.store()
            .job_by_key(
                "index.render",
                &render_job(repo.id, Some("pkg")).idempotency_key
            )
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        lc.store()
            .job_by_key("index.render", &render_job(repo.id, None).idempotency_key)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn off_diagram_transitions_are_refused_with_no_event() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"two").await;
    let before = lc.store().last_seq().await.unwrap();
    // staged -> published
    let e = lc
        .transition(&p, d.id, Transition::Allow, d.revision, None)
        .await
        .unwrap_err();
    assert_eq!(e.code, RegistryCode::LifecycleInvalidTransition);
    assert_eq!(e.detail.as_ref().unwrap()["from"], "staged");
    assert_eq!(lc.store().last_seq().await.unwrap(), before);
    let d = lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    lc.record_verdict(None, clean(a.digest)).await.unwrap();
    let d = lc.store().decision(d.id).await.unwrap().unwrap();
    assert_eq!(d.state, DecisionState::Published);
    let before = lc.store().last_seq().await.unwrap();
    // published -> rejected
    let e = lc
        .transition(&p, d.id, Transition::Deny, d.revision, None)
        .await
        .unwrap_err();
    assert_eq!(e.code, RegistryCode::LifecycleInvalidTransition);
    // An on-diagram edge that only the gate may take is refused too.
    let e = lc
        .transition(&p, d.id, Transition::Validate, d.revision, None)
        .await
        .unwrap_err();
    assert_eq!(e.code, RegistryCode::LifecycleInvalidTransition);
    assert_eq!(lc.store().last_seq().await.unwrap(), before);
    assert_eq!(
        lc.store().decision(d.id).await.unwrap().unwrap().state,
        DecisionState::Published
    );
}

#[tokio::test]
async fn admin_edges_move_membership_and_the_gate_follows() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"three").await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    lc.record_verdict(None, clean(a.digest)).await.unwrap();
    let d = lc.store().decision(d.id).await.unwrap().unwrap();
    assert!(
        lc.resolve_download(&repo, "pkg", "1.0", "pkg-1.0.tar.gz", None, None)
            .await
            .is_ok()
    );
    let e = lc
        .transition(&p, d.id, Transition::Yank, d.revision - 1, None)
        .await
        .unwrap_err();
    assert_eq!(e.code, RegistryCode::ConflictRevision);
    let y = lc
        .transition(&p, d.id, Transition::Yank, d.revision, None)
        .await
        .unwrap();
    assert_eq!(y.state, DecisionState::Yanked);
    let dl = lc
        .resolve_download(&repo, "pkg", "1.0", "pkg-1.0.tar.gz", None, None)
        .await
        .unwrap();
    assert!(
        dl.file.membership.yanked,
        "a yanked file still downloads, flagged"
    );
    let u = lc
        .transition(&p, d.id, Transition::Unyank, y.revision, None)
        .await
        .unwrap();
    let q = lc
        .transition(
            &p,
            d.id,
            Transition::Quarantine,
            u.revision,
            Some("reported by a user"),
        )
        .await
        .unwrap();
    assert_eq!(q.state, DecisionState::Quarantined);
    assert_eq!(q.reason.as_deref(), Some("lifecycle.admin_quarantine"));
    // Membership is closed, yet the live gate names the quarantine (INV-5).
    let e = lc
        .resolve_download(&repo, "pkg", "1.0", "pkg-1.0.tar.gz", None, None)
        .await
        .err()
        .unwrap();
    assert_eq!(e.code, RegistryCode::ArtifactQuarantined);
    assert_eq!(e.status(), 403);
    let detail = e.detail.unwrap();
    assert_eq!(detail["digest"], a.digest.to_string());
    assert_eq!(detail["reason"], "lifecycle.admin_quarantine");
    // Another path of the package is still simply not found.
    let e = lc
        .resolve_download(&repo, "pkg", "9.9", "pkg-9.9.tar.gz", None, None)
        .await
        .err()
        .unwrap();
    assert_eq!(e.code, RegistryCode::ArtifactNotFound);
    // The operator's note and the reason code are in the audit trail.
    let quarantined = lc
        .store()
        .events_after(0, 100, None, Some("decision.quarantined"))
        .await
        .unwrap();
    let last = quarantined.last().unwrap();
    assert_eq!(last.reason.as_deref(), Some("lifecycle.admin_quarantine"));
    assert_eq!(last.payload["note"], "reported by a user");
    let rows = lc.store().memberships_of_decision(d.id).await.unwrap();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|m| m.removed_seq.is_some()));
    let removed = lc
        .store()
        .events_after(0, 100, None, Some("membership.removed"))
        .await
        .unwrap();
    assert_eq!(
        removed.last().unwrap().payload["membership_id"],
        rows[2].id.to_string()
    );
}

#[tokio::test]
async fn a_second_repository_reuses_the_verdict() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"shared").await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    lc.record_verdict(None, clean(a.digest)).await.unwrap();
    let mut other = repo.clone();
    other.id = RepoId::new();
    other.name = "other".into();
    lc.store()
        .insert_repository(&other, Outbox::new(), 2)
        .await
        .unwrap();
    let (d2, a2) = staged(&lc, &blobs, &other, "1.0", b"shared").await;
    assert_eq!(a2.id, a.id, "one artifact row for the same file and bytes");
    let d2 = lc.validated(&p, &other, &d2, &a2, 10).await.unwrap();
    assert_eq!(
        d2.state,
        DecisionState::Published,
        "evaluated at once from the stored verdict"
    );
}

fn verdict(digest: registry_types::Digest, word: &str) -> NewVerdict {
    NewVerdict {
        verdict: word.into(),
        ..clean(digest)
    }
}

/// A `findings` verdict that describes no finding is a `policy` finding:
/// held for a reviewer by default (story 3.4 review F33, owner decision
/// 2026-12-04), never published or served.
#[tokio::test]
async fn an_undescribed_findings_verdict_is_held_for_review() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"bad-1").await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    let out = lc
        .record_verdict(None, verdict(a.digest, "findings"))
        .await
        .unwrap();
    assert_eq!(out[0].state, DecisionState::AwaitingReview);
    let e = lc
        .resolve_download(&repo, "pkg", "1.0", "pkg-1.0.tar.gz", None, None)
        .await
        .err()
        .unwrap();
    assert_eq!(
        e.code,
        RegistryCode::ArtifactAwaitingReview,
        "held, never served"
    );
}

/// Owner ruling OQ-31 (story 3.1): a malicious first scan ends
/// `quarantined` with `policy.malicious`, never published, never rejected.
#[tokio::test]
async fn a_malicious_first_scan_is_quarantined_with_policy_malicious() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"bad-2").await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    let mut v = verdict(a.digest, "malicious");
    v.envelope = serde_json::json!({
        "findings": [{ "id": "MAL-1", "kind": "malware", "severity": "critical", "message": "m" }]
    });
    let out = lc.record_verdict(None, v).await.unwrap();
    assert_eq!(out[0].state, DecisionState::Quarantined);
    assert_eq!(out[0].reason.as_deref(), Some("policy.malicious"));
    let e = lc
        .resolve_download(&repo, "pkg", "1.0", "pkg-1.0.tar.gz", None, None)
        .await
        .err()
        .unwrap();
    assert_eq!(e.code, RegistryCode::ArtifactQuarantined, "never served");
    let q = lc
        .store()
        .events_after(0, 100, None, Some("decision.quarantined"))
        .await
        .unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].payload["from"], "scanning");
    assert_eq!(q[0].payload["detail"]["findings"][0]["id"], "MAL-1");
    assert!(
        lc.store()
            .events_after(0, 100, None, Some("membership.added"))
            .await
            .unwrap()
            .is_empty(),
        "no membership was ever opened"
    );
}

fn lifecycle_without_scanners(lc: &Lifecycle<SqlStore>, blobs: &BlobStore) -> Lifecycle<SqlStore> {
    Lifecycle::new(
        lc.store().clone(),
        blobs.clone(),
        vec![],
        Arc::new(SystemClock),
    )
}

/// OQ-28 after a config change: a decision waiting for a scanner that is
/// no longer required fails closed instead of waiting forever.
#[tokio::test]
async fn a_scan_no_required_adapter_covers_any_more_fails_closed() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"orphan-1").await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    let (d2, a2) = staged(&lc, &blobs, &repo, "2.0", b"orphan-2").await;
    lc.validated(&p, &repo, &d2, &a2, 10).await.unwrap();

    // Restarted without the scanner: a verdict that still arrives for the
    // first digest quarantines it rather than skipping it.
    let after = lifecycle_without_scanners(&lc, &blobs);
    let out = after.record_verdict(None, clean(a.digest)).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].state, DecisionState::Quarantined);
    assert_eq!(
        out[0].reason.as_deref(),
        Some("lifecycle.scanner_unavailable")
    );
    // The start-up sweep moves the one no verdict will ever reach.
    assert_eq!(after.fail_closed_uncovered(&repo).await.unwrap(), 1);
    let d2 = lc.store().decision(d2.id).await.unwrap().unwrap();
    assert_eq!(d2.state, DecisionState::Quarantined);
    assert_eq!(d2.reason.as_deref(), Some("lifecycle.scanner_unavailable"));
    assert_eq!(after.fail_closed_uncovered(&repo).await.unwrap(), 0);
    let events = lc
        .store()
        .events_after(0, 100, None, Some("decision.quarantined"))
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|e| e.payload["note"].is_string()));
    // A covered scanning decision is left alone by the sweep.
    let (d3, a3) = staged(&lc, &blobs, &repo, "3.0", b"covered").await;
    lc.validated(&p, &repo, &d3, &a3, 10).await.unwrap();
    assert_eq!(lc.fail_closed_uncovered(&repo).await.unwrap(), 0);
}

/// OQ-28: a repository that declared `allow_unscanned = true` publishes a
/// file no required adapter covers (fail-open, audited in the decision's
/// event note); without the flag the same file is quarantined.
#[tokio::test]
async fn allow_unscanned_publishes_without_a_scan() {
    let (_dir, lc, blobs, mut repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let bare = lifecycle_without_scanners(&lc, &blobs);
    repo.config = serde_json::json!({ "allow_unscanned": true });
    repo = lc
        .store()
        .update_repository(&repo, Outbox::new(), 2)
        .await
        .unwrap();
    assert!(registry_lifecycle::allows_unscanned(&repo));
    let (d, a) = staged(&bare, &blobs, &repo, "1.0", b"unscanned").await;
    let d = bare.validated(&p, &repo, &d, &a, 10).await.unwrap();
    assert_eq!(d.state, DecisionState::Published);
    let published = lc
        .store()
        .events_after(0, 100, None, Some("decision.published"))
        .await
        .unwrap();
    assert!(
        published[0].payload["note"]
            .as_str()
            .unwrap()
            .contains("fail-open")
    );
    repo.config = serde_json::json!({});
    let repo = lc
        .store()
        .update_repository(&repo, Outbox::new(), 3)
        .await
        .unwrap();
    assert!(!registry_lifecycle::allows_unscanned(&repo));
    let (d2, a2) = staged(&bare, &blobs, &repo, "2.0", b"refused").await;
    let d2 = bare.validated(&p, &repo, &d2, &a2, 10).await.unwrap();
    assert_eq!(d2.state, DecisionState::Quarantined);
}

/// OQ-28, G5: in a repository that declared `allow_unscanned = true`, a
/// decision left scanning when its scanner went away is published, not
/// quarantined, both when a late verdict arrives (`record_verdict`) and by
/// the start-up sweep (`fail_closed_uncovered`).
#[tokio::test]
async fn allow_unscanned_publishes_what_a_removed_scanner_left_behind() {
    let (_dir, lc, blobs, mut repo) = setup().await;
    let p = Principal::bootstrap_admin();
    repo.config = serde_json::json!({ "allow_unscanned": true });
    repo = lc
        .store()
        .update_repository(&repo, Outbox::new(), 2)
        .await
        .unwrap();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"late-verdict").await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    let (d2, a2) = staged(&lc, &blobs, &repo, "2.0", b"swept").await;
    lc.validated(&p, &repo, &d2, &a2, 10).await.unwrap();

    // Restarted without the scanner.
    let after = lifecycle_without_scanners(&lc, &blobs);
    let out = after.record_verdict(None, clean(a.digest)).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].state, DecisionState::Published, "the verdict path");
    assert_eq!(after.fail_closed_uncovered(&repo).await.unwrap(), 1);
    let d2 = lc.store().decision(d2.id).await.unwrap().unwrap();
    assert_eq!(d2.state, DecisionState::Published, "the start-up sweep");
    assert_eq!(d2.reason, None);
    let published = lc
        .store()
        .events_after(0, 100, None, Some("decision.published"))
        .await
        .unwrap();
    assert_eq!(published.len(), 2);
    assert!(
        published.iter().all(|e| e.payload["note"]
            .as_str()
            .is_some_and(|n| n.contains("fail-open"))),
        "both audited as fail-open"
    );
    for digest in [a.digest, a2.digest] {
        assert!(
            lc.store()
                .open_member_files(repo.id, "pkg")
                .await
                .unwrap()
                .iter()
                .any(|m| m.digest == digest),
            "served"
        );
    }
}

/// R7: a dead required scan quarantines every decision waiting on that
/// digest with `lifecycle.scanner_unavailable`; a published one is left.
#[tokio::test]
async fn a_dead_scan_quarantines_what_waits_on_it() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let changes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = changes.clone();
    let lc = lc.on_change(Arc::new(move || {
        seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }));
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"dead-scan").await;
    lc.validated(&p, &repo, &d, &a, 0).await.unwrap();
    let before = changes.load(std::sync::atomic::Ordering::SeqCst);
    assert!(before >= 1, "the change hook ran");
    let job = lc
        .store()
        .job_by_key("scan", &format!("scan:{}:stub:1:0", a.digest))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.priority, 0, "the scan runs at the fetch's priority");
    assert!(job.payload["blob_url"].is_null(), "no URL or bytes stored");
    let out = lc.scan_dead_digest(a.digest).await.unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].state, DecisionState::Quarantined);
    assert_eq!(
        out[0].reason.as_deref(),
        Some("lifecycle.scanner_unavailable")
    );
    assert!(changes.load(std::sync::atomic::Ordering::SeqCst) > before);
    assert!(lc.scan_dead_digest(a.digest).await.unwrap().is_empty());
}

/// A first request lifts a pre-scan's scan to priority 0; it never
/// lowers one.
#[tokio::test]
async fn lift_scans_only_raises_priority() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"prescanned").await;
    lc.validated(&p, &repo, &d, &a, 50).await.unwrap();
    let key = format!("scan:{}:stub:1:0", a.digest);
    let prio = || async {
        lc.store()
            .job_by_key("scan", &key)
            .await
            .unwrap()
            .unwrap()
            .priority
    };
    assert_eq!(prio().await, 50);
    lc.lift_scans(&repo, &a, 80).await.unwrap();
    assert_eq!(prio().await, 50);
    lc.lift_scans(&repo, &a, 0).await.unwrap();
    assert_eq!(prio().await, 0);
}

fn lifecycle_with(
    lc: &Lifecycle<SqlStore>,
    blobs: &BlobStore,
    scanners: Vec<ScannerReg>,
) -> Lifecycle<SqlStore> {
    Lifecycle::new(
        lc.store().clone(),
        blobs.clone(),
        scanners,
        Arc::new(SystemClock),
    )
}

fn reg(name: &str, egress: Egress) -> ScannerReg {
    ScannerReg {
        name: name.into(),
        required: true,
        media_types: vec![MEDIA.into()],
        egress,
        egress_hosts: if egress == Egress::Content {
            vec!["scanner.example".into()]
        } else {
            Vec::new()
        },
        ..ScannerReg::default()
    }
}

/// Review F25 (gap): a private repository that withdrew its opt-in while
/// a file waits on a required `content` adapter that has not answered
/// fails closed when the other required verdict arrives, naming the
/// adapter and `egress_not_permitted`; it is never published. An adapter
/// no longer registered is never content-eligible (F7).
#[tokio::test]
async fn an_opt_in_withdrawn_while_scanning_fails_closed() {
    let (_dir, base, blobs, repo) = setup().await;
    let lc = lifecycle_with(
        &base,
        &blobs,
        vec![reg("meta", Egress::Metadata), reg("ct", Egress::Content)],
    );
    let mut private = repo.clone();
    private.visibility = Visibility::Private;
    private.config = serde_json::json!({ "scanning": { "content_opt_in": ["ct"] } });
    let private = lc
        .store()
        .update_repository(&private, Outbox::new(), 2)
        .await
        .unwrap();
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &private, "1.0", b"withdrawn").await;
    let d = lc.validated(&p, &private, &d, &a, 10).await.unwrap();
    assert_eq!(d.state, DecisionState::Scanning);
    assert!(lc.content_eligible(a.digest, "ct").await.unwrap());
    let mut withdrawn = private.clone();
    withdrawn.config = serde_json::json!({});
    lc.store()
        .update_repository(&withdrawn, Outbox::new(), 3)
        .await
        .unwrap();
    assert!(!lc.content_eligible(a.digest, "ct").await.unwrap());
    assert!(!lc.content_eligible(a.digest, "gone").await.unwrap());
    let out = lc
        .record_verdict(
            None,
            NewVerdict {
                adapter: "meta".into(),
                ..clean(a.digest)
            },
        )
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].state, DecisionState::Quarantined);
    assert_eq!(
        out[0].reason.as_deref(),
        Some("lifecycle.scanner_unavailable")
    );
    let q = lc
        .store()
        .events_after(0, 100, None, Some("decision.quarantined"))
        .await
        .unwrap();
    assert_eq!(
        q[0].payload["detail"],
        serde_json::json!({ "adapter": "ct", "cause": "egress_not_permitted" })
    );
}

/// Review F20 (decided): removing an opt-in fails closed only while the
/// required content verdict is missing. A file whose `ct` verdict is
/// already in is published when the other required verdict arrives.
#[tokio::test]
async fn an_opt_in_withdrawn_after_the_content_verdict_does_not_quarantine() {
    let (_dir, base, blobs, repo) = setup().await;
    let lc = lifecycle_with(
        &base,
        &blobs,
        vec![reg("meta", Egress::Metadata), reg("ct", Egress::Content)],
    );
    let mut private = repo.clone();
    private.visibility = Visibility::Private;
    private.config = serde_json::json!({ "scanning": { "content_opt_in": ["ct"] } });
    let private = lc
        .store()
        .update_repository(&private, Outbox::new(), 2)
        .await
        .unwrap();
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &private, "1.0", b"answered").await;
    let d = lc.validated(&p, &private, &d, &a, 10).await.unwrap();
    assert_eq!(d.state, DecisionState::Scanning);
    let out = lc
        .record_verdict(
            None,
            NewVerdict {
                adapter: "ct".into(),
                ..clean(a.digest)
            },
        )
        .await
        .unwrap();
    assert!(out.is_empty(), "still waiting on meta: {out:?}");
    let mut withdrawn = private.clone();
    withdrawn.config = serde_json::json!({});
    lc.store()
        .update_repository(&withdrawn, Outbox::new(), 3)
        .await
        .unwrap();
    let out = lc
        .record_verdict(
            None,
            NewVerdict {
                adapter: "meta".into(),
                ..clean(a.digest)
            },
        )
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].state,
        DecisionState::Published,
        "{:?}",
        out[0].reason
    );
    let q = lc
        .store()
        .events_after(0, 100, None, Some("decision.quarantined"))
        .await
        .unwrap();
    assert!(q.is_empty(), "never quarantined: {q:?}");
}

/// Review F20 (decided), staging: bytes a public repository already had
/// scanned by a required content adapter, uploaded to a private
/// repository without opt-in, are decided from the verdicts in; no job is
/// offered to the content adapter. Bytes with no content verdict still
/// fail closed.
#[tokio::test]
async fn staging_answered_bytes_in_a_private_repository_needs_no_opt_in() {
    let (_dir, base, blobs, repo) = setup().await;
    let lc = lifecycle_with(
        &base,
        &blobs,
        vec![reg("meta", Egress::Metadata), reg("ct", Egress::Content)],
    );
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"scanned in public").await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    for adapter in ["ct", "meta"] {
        lc.record_verdict(
            None,
            NewVerdict {
                adapter: adapter.into(),
                ..clean(a.digest)
            },
        )
        .await
        .unwrap();
    }
    let mut private = repo.clone();
    private.id = RepoId::new();
    private.name = "private".into();
    private.visibility = Visibility::Private;
    lc.store()
        .insert_repository(&private, Outbox::new(), 2)
        .await
        .unwrap();
    let (d2, a2) = staged(&lc, &blobs, &private, "1.0", b"scanned in public").await;
    assert_eq!(a2.digest, a.digest);
    let jobs_before = lc.store().queue_depth("scan").await.unwrap();
    let d2 = lc.validated(&p, &private, &d2, &a2, 10).await.unwrap();
    assert_eq!(d2.state, DecisionState::Published, "{:?}", d2.reason);
    assert_eq!(lc.store().queue_depth("scan").await.unwrap(), jobs_before);

    let (d3, a3) = staged(&lc, &blobs, &private, "2.0", b"never scanned").await;
    let d3 = lc.validated(&p, &private, &d3, &a3, 10).await.unwrap();
    assert_eq!(d3.state, DecisionState::Quarantined);
    assert_eq!(d3.reason.as_deref(), Some("lifecycle.scanner_unavailable"));
}

/// Review F16: a first request lifts a content adapter's scan for a
/// repository that may send it the file, and never creates one for a
/// private repository without opt-in.
#[tokio::test]
async fn lift_scans_follows_content_eligibility() {
    let (_dir, base, blobs, repo) = setup().await;
    let mut advisory = reg("ct", Egress::Content);
    advisory.required = false;
    let lc = lifecycle_with(&base, &blobs, vec![reg("meta", Egress::Metadata), advisory]);
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"lifted").await;
    lc.validated(&p, &repo, &d, &a, 50).await.unwrap();
    let key = format!("scan:{}:ct:1:0", a.digest);
    let job = || async { lc.store().job_by_key("scan", &key).await.unwrap() };
    assert_eq!(job().await.unwrap().priority, 50);
    lc.lift_scans(&repo, &a, 0).await.unwrap();
    assert_eq!(job().await.unwrap().priority, 0, "public: lifted");

    let mut private = repo.clone();
    private.visibility = Visibility::Private;
    let private = lc
        .store()
        .update_repository(&private, Outbox::new(), 2)
        .await
        .unwrap();
    let (d2, a2) = staged(&lc, &blobs, &private, "2.0", b"not lifted").await;
    lc.validated(&p, &private, &d2, &a2, 50).await.unwrap();
    lc.lift_scans(&private, &a2, 0).await.unwrap();
    let key2 = format!("scan:{}:ct:1:0", a2.digest);
    assert!(
        lc.store()
            .job_by_key("scan", &key2)
            .await
            .unwrap()
            .is_none(),
        "no content job for a private repository without opt-in"
    );
}

/// The index is history, the download gate is live (AD-17, AD-30): a file
/// open at a past seq is found there, and refused once quarantined since;
/// a file added later is not in the past view.
#[tokio::test]
async fn dated_downloads_read_history_through_the_live_gate() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"dated").await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    lc.record_verdict(None, clean(a.digest)).await.unwrap();
    let then = lc.store().last_seq().await.unwrap();
    let (d2, a2) = staged(&lc, &blobs, &repo, "2.0", b"later").await;
    lc.validated(&p, &repo, &d2, &a2, 10).await.unwrap();
    lc.record_verdict(None, clean(a2.digest)).await.unwrap();
    let file = ("pkg", "1.0", "pkg-1.0.tar.gz");
    let dl = lc
        .resolve_download_at(&repo, file, then, None, None)
        .await
        .unwrap();
    assert_eq!(dl.file.digest, a.digest);
    let e = lc
        .resolve_download_at(&repo, ("pkg", "2.0", "pkg-2.0.tar.gz"), then, None, None)
        .await
        .err()
        .unwrap();
    assert_eq!(e.code, RegistryCode::ArtifactNotFound);
    let d = lc.store().decision(d.id).await.unwrap().unwrap();
    lc.transition(&p, d.id, Transition::Quarantine, d.revision, None)
        .await
        .unwrap();
    let e = lc
        .resolve_download_at(&repo, file, then, None, None)
        .await
        .err()
        .unwrap();
    assert_eq!(
        (e.code, e.status()),
        (RegistryCode::ArtifactQuarantined, 403)
    );
}

/// Every missed day closes once on the next tick, each with the highest
/// seq before its own midnight; another tick closes nothing (AD-39).
#[tokio::test]
async fn missed_days_close_once_each() {
    use registry_lifecycle::snapshot::close_next_day;
    use registry_store::{LeaseRepo, SnapshotRepo};
    use registry_types::time::{DAY_MS, utc_date};
    let (_dir, lc, _blobs, _repo) = setup().await;
    let s = lc.store();
    let d0 = 1_800_000_000_000 / DAY_MS * DAY_MS; // a midnight
    for at in [d0 + 10, d0 + DAY_MS - 1, d0 + 2 * DAY_MS + 5] {
        let mut ob = Outbox::new();
        ob.event(registry_store::NewEvent::new(
            "repository.updated",
            &Principal::system(),
            "repository",
            "x",
            serde_json::json!({}),
        ));
        s.write_outbox(ob, at).await.unwrap();
    }
    // The first event (store setup) is at 1 ms: start the history at d0.
    let now = d0 + 3 * DAY_MS + 60_000;
    let lease = s
        .acquire_lease("scheduler", "me", 30_000, now)
        .await
        .unwrap()
        .unwrap();
    // Days from the first event's day (1970) are many; close from d0 on by
    // closing one day before it first.
    let base = s
        .close_snapshot_day(&utc_date(d0 - DAY_MS), d0, "scheduler", lease.fencing, now)
        .await
        .unwrap()
        .unwrap();
    let mut closed = Vec::new();
    while let Some(d) = close_next_day(s, now, "scheduler", lease.fencing)
        .await
        .unwrap()
    {
        closed.push(d);
    }
    let got: Vec<(String, i64)> = closed
        .iter()
        .map(|d| (d.date.clone(), d.last_seq))
        .collect();
    assert_eq!(
        got,
        vec![
            (utc_date(d0), base.last_seq + 2),
            (utc_date(d0 + DAY_MS), base.last_seq + 2),
            (utc_date(d0 + 2 * DAY_MS), base.last_seq + 3),
        ]
    );
    assert_eq!(
        close_next_day(s, now + 1, "scheduler", lease.fencing)
            .await
            .unwrap(),
        None
    );
    let e = close_next_day(s, now + DAY_MS, "scheduler", lease.fencing)
        .await
        .unwrap_err();
    assert_eq!(e.code, RegistryCode::StoreFencedOut, "lease expired");
}

/// Dated requests: bad date, not closed, before observation (no upstream
/// needed to say so), then the closed day.
#[tokio::test]
async fn dated_requests_check_the_date_in_order() {
    use registry_lifecycle::snapshot::dated_day;
    use registry_store::{LeaseRepo, SnapshotRepo};
    use registry_types::time::{DAY_MS, utc_date};
    let (_dir, lc, _blobs, mut repo) = setup().await;
    let s = lc.store();
    let d0 = 1_800_000_000_000 / DAY_MS * DAY_MS;
    let now = d0 + 2 * DAY_MS + 1000;
    let lease = s
        .acquire_lease("scheduler", "me", 30_000, now)
        .await
        .unwrap()
        .unwrap();
    s.close_snapshot_day(&utc_date(d0), d0 + DAY_MS, "scheduler", lease.fencing, now)
        .await
        .unwrap();
    let code = |r: registry_types::Result<registry_store::SnapshotDay>| r.unwrap_err().code;
    assert_eq!(
        code(dated_day(s, &repo, "2027-1-1", now).await),
        RegistryCode::SnapshotInvalidDate
    );
    assert_eq!(
        code(dated_day(s, &repo, &utc_date(now), now).await),
        RegistryCode::SnapshotNotClosed
    );
    // Never observed (a proxy that saw nothing yet).
    assert_eq!(
        code(dated_day(s, &repo, &utc_date(d0), now).await),
        RegistryCode::SnapshotBeforeObservation
    );
    repo.observed_from = Some(utc_date(d0));
    let e = dated_day(s, &repo, &utc_date(d0 - DAY_MS), now)
        .await
        .unwrap_err();
    assert_eq!(e.code, RegistryCode::SnapshotBeforeObservation);
    assert_eq!(e.detail.unwrap()["observed_from"], utc_date(d0));
    assert_eq!(
        dated_day(s, &repo, &utc_date(d0), now).await.unwrap().date,
        utc_date(d0)
    );
    let e = dated_day(s, &repo, &utc_date(d0 + DAY_MS), now)
        .await
        .unwrap_err();
    assert_eq!(
        e.code,
        RegistryCode::SnapshotNotClosed,
        "yesterday, not closed yet"
    );
    assert_eq!(e.detail.unwrap()["last_closed"], utc_date(d0));
}

/// Gap G8 (AD-57): a stage-only upload is held on the fail-open paths too:
/// published unscanned at validation, and by a late verdict once its
/// scanner is gone.
#[tokio::test]
async fn a_held_upload_waits_on_the_fail_open_paths() {
    let (_dir, lc, blobs, mut repo) = setup().await;
    let p = Principal::bootstrap_admin();
    repo.config = serde_json::json!({ "allow_unscanned": true });
    repo = lc
        .store()
        .update_repository(&repo, Outbox::new(), 2)
        .await
        .unwrap();
    let held = |d: &registry_store::Decision| {
        assert_eq!(d.state, DecisionState::AwaitingReview, "{d:?}");
        assert_eq!(
            d.reason.as_deref(),
            Some(RegistryCode::AuthPublishRequired.as_str())
        );
    };
    // `publish_unscanned`: nothing covers the type at validation.
    let bare = lifecycle_without_scanners(&lc, &blobs);
    let (d, a) = staged_held(&bare, &blobs, &repo, "1.0", b"held-unscanned", true).await;
    held(&bare.validated(&p, &repo, &d, &a, 10).await.unwrap());
    // `evaluate_digest`: the scanner was removed while it scanned.
    let (d2, a2) = staged_held(&lc, &blobs, &repo, "2.0", b"held-late", true).await;
    lc.validated(&p, &repo, &d2, &a2, 10).await.unwrap();
    let out = bare.record_verdict(None, clean(a2.digest)).await.unwrap();
    assert_eq!(out.len(), 1);
    held(&out[0]);
    assert!(
        lc.store()
            .events_after(0, 100, None, Some("decision.published"))
            .await
            .unwrap()
            .is_empty(),
        "nothing was published"
    );
}

/// Gaps G9, G10 (AD-57): `release_hold` moves only a decision held for
/// `publish`; the released file is served and `decision.published` names
/// the releaser.
#[tokio::test]
async fn release_hold_publishes_only_a_held_decision() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = staged_held(&lc, &blobs, &repo, "1.0", b"held", true).await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    let out = lc.record_verdict(None, clean(a.digest)).await.unwrap();
    assert_eq!(out[0].state, DecisionState::AwaitingReview);
    // Another decision awaits review for a policy reason, not a hold.
    let (d2, a2) = staged(&lc, &blobs, &repo, "2.0", b"policy").await;
    let d2 = lc.validated(&p, &repo, &d2, &a2, 10).await.unwrap();
    let d2 = lc
        .store()
        .transition(
            &[registry_store::TransitionWrite {
                decision_id: d2.id,
                from: DecisionState::Scanning,
                to: DecisionState::AwaitingReview,
                reason: Some("policy.review".to_owned()),
                expected_revision: None,
                membership: registry_store::MembershipOp::None,
                extra: registry_store::DecisionExtra::default(),
            }],
            Outbox::new(),
            20,
        )
        .await
        .unwrap()
        .remove(0);
    let releaser = Principal::user("u-releaser", Some("t-releaser"));
    let e = lc
        .release_hold(&releaser, d2.id, d2.revision, None)
        .await
        .unwrap_err();
    assert_eq!(e.code, RegistryCode::LifecycleInvalidTransition);
    let still = lc.store().decision(d2.id).await.unwrap().unwrap();
    assert_eq!(still.state, DecisionState::AwaitingReview, "untouched");
    // The held one is released and served.
    let held = lc.store().decision(d.id).await.unwrap().unwrap();
    let done = lc
        .release_hold(&releaser, d.id, held.revision, Some("ok"))
        .await
        .unwrap();
    assert_eq!(done.state, DecisionState::Published);
    assert!(
        lc.store()
            .open_member_files(repo.id, "pkg")
            .await
            .unwrap()
            .iter()
            .any(|m| m.digest == a.digest),
        "served"
    );
    let published = lc
        .store()
        .events_after(0, 100, None, Some("decision.published"))
        .await
        .unwrap();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].principal, releaser);
    let hold = lc.store().publish_hold(d.id).await.unwrap().unwrap();
    assert!(hold.released_at.is_some());
    // Released once.
    let again = lc.store().decision(d.id).await.unwrap().unwrap();
    assert_eq!(
        lc.release_hold(&releaser, d.id, again.revision, None)
            .await
            .unwrap_err()
            .code,
        RegistryCode::LifecycleInvalidTransition
    );
}

/// Story 2.3 x 3.2: a stage-only upload the policy sends to review is
/// reviewed first. The approval that completes the review does not publish
/// it: it stays `awaiting_review`, now for `auth.publish_required`, and
/// `publish` releases it (AD-57, AD-66).
#[tokio::test]
async fn a_held_upload_under_review_is_approved_then_released() {
    let (_dir, lc, blobs, repo) = setup().await;
    let text = "api = 1\n[review]\npackages = [\"pkg\"]\n";
    let row = PolicySetRow {
        id: RowId::new(),
        created_at: 0,
        updated_at: 0,
        revision: 0,
        org_id: repo.org_id,
        repo_id: Some(repo.id),
        source: text.to_owned(),
        normalised: "{}".to_owned(),
    };
    lc.store()
        .put_policy_set(&row, Some(0), &[], Outbox::new(), 5)
        .await
        .unwrap();
    let p = Principal::bootstrap_admin();
    let (d, a) = staged_held(&lc, &blobs, &repo, "1.0", b"held review", true).await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    let out = lc.record_verdict(None, clean(a.digest)).await.unwrap();
    assert_eq!(out[0].state, DecisionState::AwaitingReview);
    assert_eq!(out[0].reason, None, "awaiting the policy's review");
    let releaser = Principal::user("u-releaser", Some("t-releaser"));
    // Not yet reviewed: `publish` is refused and writes nothing.
    let e = lc
        .release_hold(&releaser, d.id, out[0].revision, None)
        .await
        .unwrap_err();
    assert_eq!(e.code, RegistryCode::LifecycleInvalidTransition);
    let reviewer = Principal::user("u-reviewer", None);
    let reviewed = lc
        .review(&reviewer, d.id, true, out[0].revision, None, &[])
        .await
        .unwrap();
    assert_eq!(reviewed.state, DecisionState::AwaitingReview, "still held");
    assert_eq!(
        reviewed.reason.as_deref(),
        Some(RegistryCode::AuthPublishRequired.as_str())
    );
    assert!(
        lc.store()
            .publish_hold(d.id)
            .await
            .unwrap()
            .unwrap()
            .released_at
            .is_none()
    );
    let done = lc
        .release_hold(&releaser, d.id, reviewed.revision, None)
        .await
        .unwrap();
    assert_eq!(done.state, DecisionState::Published);
    let hold = lc.store().publish_hold(d.id).await.unwrap().unwrap();
    assert!(hold.released_at.is_some());
}

// ---- Story 3.3 code review: announced epochs, rescans, exemptions ----

/// A verdict of `adapter` at `epoch` with `findings`.
fn at_epoch(
    digest: registry_types::Digest,
    adapter: &str,
    epoch: &str,
    word: &str,
    findings: serde_json::Value,
) -> NewVerdict {
    NewVerdict {
        adapter: adapter.into(),
        db_epoch: epoch.into(),
        verdict: word.into(),
        envelope: serde_json::json!({ "findings": findings }),
        ..clean(digest)
    }
}

fn mal(ids: &[&str]) -> serde_json::Value {
    serde_json::Value::Array(
        ids.iter()
            .map(|i| serde_json::json!({ "id": i, "kind": "malware", "severity": "critical" }))
            .collect(),
    )
}

/// Stages, validates and publishes `version` on a clean stub verdict.
async fn published(
    lc: &Lifecycle<SqlStore>,
    blobs: &BlobStore,
    repo: &Repository,
    version: &str,
    body: &'static [u8],
) -> (registry_store::Decision, registry_store::Artifact) {
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(lc, blobs, repo, version, body).await;
    lc.validated(&p, repo, &d, &a, 10).await.unwrap();
    let out = lc.record_verdict(None, clean(a.digest)).await.unwrap();
    assert_eq!(out[0].state, DecisionState::Published);
    (out[0].clone(), a)
}

async fn state_of(
    lc: &Lifecycle<SqlStore>,
    d: &registry_store::Decision,
) -> registry_store::Decision {
    lc.store().decision(d.id).await.unwrap().unwrap()
}

fn exemption(a: &registry_store::Artifact, finding: &str) -> registry_lifecycle::NewExemption {
    registry_lifecycle::NewExemption {
        digest: a.digest,
        finding: finding.into(),
        adapter: None,
        reason: "a false positive".into(),
        expires_in: 86_400_000,
    }
}

/// Review F1: once the adapter answered at its announced epoch, a late
/// answer from older data (a slow scan, a lagging replica) never becomes
/// its latest verdict: the feed hit stays quarantined.
#[tokio::test]
async fn a_late_verdict_from_older_data_never_outranks_the_announced_epoch() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = published(&lc, &blobs, &repo, "1.0", b"late").await;
    lc.announce(&p, "stub", "1", "e2").await.unwrap();
    lc.record_verdict(
        None,
        at_epoch(a.digest, "stub", "e2", "malicious", mal(&["MAL-1"])),
    )
    .await
    .unwrap();
    assert_eq!(state_of(&lc, &d).await.state, DecisionState::Quarantined);
    lc.record_verdict(
        None,
        at_epoch(a.digest, "stub", "e1", "clean", serde_json::json!([])),
    )
    .await
    .unwrap();
    let now = state_of(&lc, &d).await;
    assert_eq!(now.state, DecisionState::Quarantined, "{now:?}");
    assert_eq!(now.reason.as_deref(), Some("policy.malicious"));
}

/// Review F3: a malicious quarantine is released clean only by a rescan
/// of the adapter that found the malware; a verdict of another adapter
/// after its requirement was dropped never releases it.
#[tokio::test]
async fn only_the_adapter_that_found_malware_withdraws_it() {
    let (_dir, lc, blobs, repo) = setup().await;
    let (d, a) = published(&lc, &blobs, &repo, "1.0", b"dropped").await;
    lc.record_verdict(
        None,
        at_epoch(a.digest, "stub", "e2", "malicious", mal(&["MAL-1"])),
    )
    .await
    .unwrap();
    assert_eq!(state_of(&lc, &d).await.state, DecisionState::Quarantined);
    let dropped = lifecycle_with(
        &lc,
        &blobs,
        vec![
            ScannerReg {
                required: false,
                ..reg("stub", Egress::Metadata)
            },
            ScannerReg {
                required: false,
                ..reg("adv", Egress::Metadata)
            },
        ],
    );
    dropped
        .record_verdict(
            None,
            at_epoch(a.digest, "adv", "a1", "clean", serde_json::json!([])),
        )
        .await
        .unwrap();
    assert_eq!(
        state_of(&lc, &d).await.state,
        DecisionState::Quarantined,
        "another adapter's verdict is no rescan"
    );
    // The adapter itself withdrawing it releases it, counted clean.
    lc.record_verdict(
        None,
        at_epoch(a.digest, "stub", "e3", "clean", serde_json::json!([])),
    )
    .await
    .unwrap();
    assert_eq!(state_of(&lc, &d).await.state, DecisionState::Published);
    assert_eq!(
        lc.quarantine_stats(86_400_000)
            .await
            .unwrap()
            .released_clean,
        1
    );
}

/// Review F2 and F5: a decision still `scanning` is rescanned when the
/// epoch changes (its waiting scan, keyed at the epoch announced before,
/// may still be answered from that older data), and a run whose fan-out
/// job went dead is re-armed.
#[tokio::test]
async fn rescans_cover_scanning_files_and_a_dead_fanout_is_rearmed() {
    use registry_store::{LeaseQuery, TrustRepo};
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (_, first_run) = lc.announce(&p, "stub", "1", "e1").await.unwrap();
    lc.fanout(first_run.unwrap()).await.unwrap();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"waiting").await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    assert!(
        lc.store()
            .job_by_key("scan", &format!("scan:{}:stub:1:e1", a.digest))
            .await
            .unwrap()
            .is_some(),
        "the waiting scan is keyed at e1"
    );
    let (_, run) = lc.announce(&p, "stub", "1", "e2").await.unwrap();
    let run = run.unwrap();
    let fanout = registry_store::kinds::rescan_fanout_job("stub", "1", "e2", run);
    // The fan-out job dies (five failures, or a crash loop).
    let j = lc
        .store()
        .lease_jobs(
            &LeaseQuery {
                kinds: vec!["rescan.fanout".into()],
                capabilities: vec![],
                max: 10,
                holder: "t".into(),
                ttl: 60_000,
                pools: None,
                cap: None,
            },
            registry_types::time::now_ms(),
        )
        .await
        .unwrap()
        .into_iter()
        .find(|j| j.idempotency_key == fanout.idempotency_key)
        .expect("e2's fan-out job");
    lc.store()
        .kill_job(j.id, j.fencing, "boom", registry_types::time::now_ms())
        .await
        .unwrap();
    assert_eq!(lc.rearm_rescan_runs().await.unwrap(), 1);
    let again = lc
        .store()
        .job_by_key(&fanout.kind, &fanout.idempotency_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.state, registry_types::JobState::Queued, "re-armed");
    assert_eq!(lc.rearm_rescan_runs().await.unwrap(), 0, "once");
    lc.fanout(run).await.unwrap();
    let rescan = lc
        .store()
        .job_by_key("scan", &format!("scan:{}:stub:1:e2", a.digest))
        .await
        .unwrap()
        .expect("the scanning file is rescanned");
    assert_eq!(rescan.payload["cause"], "rescan");
    assert_eq!(
        lc.store().rescan_run(run).await.unwrap().unwrap().state,
        "done"
    );
}

/// Review F13: `rescan.max_rate` is installation-wide: two adapters'
/// runs share one schedule, each rescan at least 1/rate after the one
/// before.
#[tokio::test]
async fn rescans_of_two_adapters_share_the_rate() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let two = lifecycle_with(
        &lc,
        &blobs,
        vec![
            reg("stub", Egress::Metadata),
            reg("other", Egress::Metadata),
        ],
    )
    .rescan_cfg(registry_lifecycle::RescanCfg {
        max_rate: 60,
        page_size: 100,
    });
    for (v, body) in [
        ("1.0", b"r1" as &'static [u8]),
        ("2.0", b"r2"),
        ("3.0", b"r3"),
    ] {
        let (d, a) = staged(&two, &blobs, &repo, v, body).await;
        two.validated(&p, &repo, &d, &a, 10).await.unwrap();
        for s in ["stub", "other"] {
            two.record_verdict(
                None,
                at_epoch(a.digest, s, "0", "clean", serde_json::json!([])),
            )
            .await
            .unwrap();
        }
    }
    let (_, r1) = two.announce(&p, "stub", "1", "e2").await.unwrap();
    let (_, r2) = two.announce(&p, "other", "1", "e2").await.unwrap();
    two.fanout(r1.unwrap()).await.unwrap();
    two.fanout(r2.unwrap()).await.unwrap();
    let mut at: Vec<i64> = two
        .store()
        .list_jobs(None, Some("scan"), None, 100)
        .await
        .unwrap()
        .into_iter()
        .filter(|j| j.kind == "scan" && j.payload["cause"] == "rescan")
        .map(|j| j.not_before)
        .collect();
    assert_eq!(at.len(), 6);
    at.sort_unstable();
    assert!(
        at.windows(2).all(|w| w[1] - w[0] >= 1000),
        "one schedule at 60/min: {at:?}"
    );
    // Story 3.4 review G6: each rescan keeps its slot in the payload
    // (`rescan_slot`, what the kit's epoch scenario reads once
    // `not_before` is rewritten): the job's first `not_before`.
    let jobs: Vec<_> = two
        .store()
        .list_jobs(None, Some("scan"), None, 100)
        .await
        .unwrap()
        .into_iter()
        .filter(|j| j.payload["cause"] == "rescan")
        .collect();
    for j in &jobs {
        assert_eq!(
            j.payload["rescan_slot"].as_str(),
            Some(registry_types::time::rfc3339(j.not_before).as_str()),
            "{:?}",
            j.payload
        );
    }
}

/// Review F6: ending an exemption bumps the decision's revision even
/// when it stays quarantined, so an evaluation that read the exemption
/// as active loses its compare-and-set.
#[tokio::test]
async fn ending_an_exemption_bumps_the_decision_it_covered() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = published(&lc, &blobs, &repo, "1.0", b"two-mal").await;
    lc.record_verdict(
        None,
        at_epoch(
            a.digest,
            "stub",
            "e2",
            "malicious",
            mal(&["MAL-1", "MAL-2"]),
        ),
    )
    .await
    .unwrap();
    let e = lc
        .grant_exemption(&p, &repo, exemption(&a, "MAL-1"))
        .await
        .unwrap();
    let before = state_of(&lc, &d).await;
    assert_eq!(
        before.state,
        DecisionState::Quarantined,
        "MAL-2 still holds it"
    );
    lc.revoke_exemption(&p, &repo, e.id).await.unwrap();
    let after = state_of(&lc, &d).await;
    assert_eq!(after.state, DecisionState::Quarantined);
    assert!(
        after.revision > before.revision,
        "{} -> {}",
        before.revision,
        after.revision
    );
}

/// Review F17: the basis is `exemption` only when an exemption removed a
/// finding the policy acts on; a clean rescan moves a published decision
/// back to `verdicts`.
#[tokio::test]
async fn the_publish_basis_follows_what_the_decision_rests_on() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let low = serde_json::json!({ "id": "CVE-1", "kind": "vuln", "severity": "low" });
    // Exempting a flag-only finding leaves the basis on the verdicts.
    let (d, a) = published(&lc, &blobs, &repo, "1.0", b"flag").await;
    lc.record_verdict(
        None,
        at_epoch(
            a.digest,
            "stub",
            "e2",
            "malicious",
            serde_json::json!([mal(&["MAL-1"])[0], low]),
        ),
    )
    .await
    .unwrap();
    lc.grant_exemption(&p, &repo, exemption(&a, "CVE-1"))
        .await
        .unwrap();
    assert_eq!(state_of(&lc, &d).await.state, DecisionState::Quarantined);
    lc.record_verdict(
        None,
        at_epoch(a.digest, "stub", "e3", "findings", serde_json::json!([low])),
    )
    .await
    .unwrap();
    let now = state_of(&lc, &d).await;
    assert_eq!(now.state, DecisionState::Published);
    assert_eq!(
        now.publish_basis.as_deref(),
        Some("verdicts"),
        "released clean, not by the exemption"
    );
    // Published on an exemption, then a clean rescan: back to verdicts.
    let (d, a) = published(&lc, &blobs, &repo, "2.0", b"exempt").await;
    lc.record_verdict(
        None,
        at_epoch(a.digest, "stub", "e2", "malicious", mal(&["MAL-7"])),
    )
    .await
    .unwrap();
    lc.grant_exemption(&p, &repo, exemption(&a, "MAL-7"))
        .await
        .unwrap();
    assert_eq!(
        state_of(&lc, &d).await.publish_basis.as_deref(),
        Some("exemption")
    );
    lc.record_verdict(
        None,
        at_epoch(a.digest, "stub", "e3", "clean", serde_json::json!([])),
    )
    .await
    .unwrap();
    assert_eq!(
        state_of(&lc, &d).await.publish_basis.as_deref(),
        Some("verdicts")
    );
}

/// Review F19: a release counts only against a policy quarantine of the
/// same decision in the window (the rate never exceeds 1).
#[tokio::test]
async fn a_release_counts_only_against_a_quarantine_in_the_window() {
    let (_dir, lc, blobs, repo) = setup().await;
    let (_, a) = published(&lc, &blobs, &repo, "1.0", b"window").await;
    lc.record_verdict(
        None,
        at_epoch(a.digest, "stub", "e2", "malicious", mal(&["MAL-1"])),
    )
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    lc.record_verdict(
        None,
        at_epoch(a.digest, "stub", "e3", "clean", serde_json::json!([])),
    )
    .await
    .unwrap();
    let all = lc.quarantine_stats(86_400_000).await.unwrap();
    assert_eq!((all.quarantined, all.released_clean), (1, 1));
    let recent = lc.quarantine_stats(150).await.unwrap();
    assert_eq!(
        (recent.quarantined, recent.released_clean),
        (0, 0),
        "the quarantine is before the window: {recent:?}"
    );
    assert!(recent.rate() <= 1.0);
}

/// Review F20: an exemption may name only a finding policy can drop: a
/// listed id or alias, or the id policy gives a verdict that lists none.
#[tokio::test]
async fn an_exemption_names_a_finding_policy_can_drop() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (_, a) = published(&lc, &blobs, &repo, "1.0", b"names").await;
    lc.record_verdict(
        None,
        at_epoch(a.digest, "stub", "e2", "malicious", mal(&["MAL-1"])),
    )
    .await
    .unwrap();
    for bad in ["stub:clean", "stub:malicious", "stub:findings"] {
        let e = lc
            .grant_exemption(&p, &repo, exemption(&a, bad))
            .await
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::PolicyFindingUnknown, "{bad}");
    }
    let (_, b) = published(&lc, &blobs, &repo, "2.0", b"bare").await;
    lc.record_verdict(
        None,
        at_epoch(b.digest, "stub", "e2", "malicious", serde_json::json!([])),
    )
    .await
    .unwrap();
    lc.grant_exemption(&p, &repo, exemption(&b, "stub:malicious"))
        .await
        .unwrap();
}

/// Review F1 (the other side): a verdict an adapter gave at an epoch it
/// had not yet announced does not count over the announced one; once that
/// epoch is announced, its run rescans the digest, and the evaluation the
/// rescan causes counts it.
#[tokio::test]
async fn a_verdict_ahead_of_the_announcement_counts_once_announced() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = published(&lc, &blobs, &repo, "1.0", b"ahead").await;
    lc.announce(&p, "stub", "1", "e2").await.unwrap();
    lc.record_verdict(
        None,
        at_epoch(a.digest, "stub", "e2", "clean", serde_json::json!([])),
    )
    .await
    .unwrap();
    let hit = at_epoch(a.digest, "stub", "e3", "malicious", mal(&["MAL-3"]));
    lc.record_verdict(None, hit.clone()).await.unwrap();
    assert_eq!(state_of(&lc, &d).await.state, DecisionState::Published);
    let (_, run) = lc.announce(&p, "stub", "1", "e3").await.unwrap();
    lc.fanout(run.unwrap()).await.unwrap();
    assert!(
        lc.store()
            .job_by_key("scan", &format!("scan:{}:stub:1:e3", a.digest))
            .await
            .unwrap()
            .is_some(),
        "the digest with an e3 verdict from before the announcement is rescanned"
    );
    // The rescan answers the same: the evaluation now counts it.
    lc.record_verdict(None, hit).await.unwrap();
    assert_eq!(state_of(&lc, &d).await.state, DecisionState::Quarantined);
}

/// A file uploaded before its adapter ever announced (it was still
/// loading its data) has its scan keyed at epoch "0". When the adapter
/// then announces, that scan, still to run, is answered only at the
/// announced epoch: neither the announcement's rescan run nor another
/// evaluation of the waiting decision enqueues a second scan of it (the
/// race the adapter kit and trust crit 4 met on a slow CI runner). Once
/// that scan answered, the next epoch's run rescans as before.
#[tokio::test]
async fn a_scan_enqueued_before_the_first_announcement_is_not_doubled() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"early").await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    let scans = || async {
        lc.store()
            .list_jobs(None, Some("scan"), None, 100)
            .await
            .unwrap()
            .into_iter()
            .filter(|j| j.subject_digest == Some(a.digest))
            .map(|j| j.idempotency_key)
            .collect::<Vec<_>>()
    };
    let first = scans().await;
    assert_eq!(first.len(), 1, "{first:?}");
    assert!(
        first[0].ends_with(":0"),
        "keyed before any epoch: {first:?}"
    );

    let (_, run) = lc.announce(&p, "stub", "1", "e1").await.unwrap();
    lc.fanout(run.unwrap()).await.unwrap();
    lc.reevaluate_artifact(a.id).await.unwrap();
    assert_eq!(scans().await, first, "one scan, not a rescan as well");

    // Answered at the announced epoch: it publishes, and the run is covered.
    let now = registry_types::time::now_ms();
    let j = lc
        .store()
        .lease_jobs(
            &registry_store::LeaseQuery {
                kinds: vec!["scan".into()],
                capabilities: vec!["adapter:stub".into()],
                max: 1,
                holder: "t".into(),
                ttl: 60_000,
                pools: None,
                cap: None,
            },
            now,
        )
        .await
        .unwrap()
        .remove(0);
    assert_eq!(j.idempotency_key, first[0]);
    let out = lc
        .record_verdict(
            Some(j.id),
            at_epoch(a.digest, "stub", "e1", "clean", serde_json::json!([])),
        )
        .await
        .unwrap();
    assert_eq!(out[0].state, DecisionState::Published);
    lc.store()
        .complete_job(
            j.id,
            j.fencing,
            &j.idempotency_key,
            None,
            Outbox::new(),
            now,
        )
        .await
        .unwrap();

    // The next epoch rescans it.
    let (_, run) = lc.announce(&p, "stub", "1", "e2").await.unwrap();
    lc.fanout(run.unwrap()).await.unwrap();
    assert!(
        lc.store()
            .job_by_key("scan", &format!("scan:{}:stub:1:e2", a.digest))
            .await
            .unwrap()
            .is_some(),
        "a later epoch rescans as before"
    );
}

/// Trust crit 4 on a slow runner: a file uploaded before its adapter's
/// first announcement is scanned once, keyed at epoch "0", and answered
/// at the announced epoch. The same bytes reaching another repository
/// (a proxy first fetch: `validated`, then `lift_scans`) publish from
/// that verdict and enqueue no scan keyed at the announced epoch; while
/// the first scan is still to run, the fetch lifts that one.
#[tokio::test]
async fn a_verdict_answered_for_an_unannounced_scan_is_shared_without_a_scan() {
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let mut other = repo.clone();
    other.id = RepoId::new();
    other.name = "proxied".into();
    lc.store()
        .insert_repository(&other, Outbox::new(), 1)
        .await
        .unwrap();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"shared early").await;
    lc.validated(&p, &repo, &d, &a, 50).await.unwrap();
    let (_, run) = lc.announce(&p, "stub", "1", "e1").await.unwrap();
    lc.fanout(run.unwrap()).await.unwrap();
    let scans = || async {
        lc.store()
            .list_jobs(None, Some("scan"), None, 100)
            .await
            .unwrap()
            .into_iter()
            .filter(|j| j.subject_digest == Some(a.digest))
            .map(|j| (j.idempotency_key, j.priority))
            .collect::<Vec<_>>()
    };
    let key0 = format!("scan:{}:stub:1:0", a.digest);
    assert_eq!(scans().await, vec![(key0.clone(), 50)]);

    // Still to run: the other repository's fetch lifts that scan.
    let (d2, a2) = staged(&lc, &blobs, &other, "1.0", b"shared early").await;
    assert_eq!(a2.digest, a.digest);
    lc.validated(&p, &other, &d2, &a2, 0).await.unwrap();
    lc.lift_scans(&other, &a2, 0).await.unwrap();
    assert_eq!(
        scans().await,
        vec![(key0.clone(), 0)],
        "lifted, not doubled"
    );

    // Answered at e1: both publish, and a third repository's fetch
    // enqueues nothing.
    let now = registry_types::time::now_ms();
    let j = lc
        .store()
        .lease_jobs(
            &registry_store::LeaseQuery {
                kinds: vec!["scan".into()],
                capabilities: vec!["adapter:stub".into()],
                max: 1,
                holder: "t".into(),
                ttl: 60_000,
                pools: None,
                cap: None,
            },
            now,
        )
        .await
        .unwrap()
        .remove(0);
    assert_eq!(j.idempotency_key, key0);
    let out = lc
        .record_verdict(
            Some(j.id),
            at_epoch(a.digest, "stub", "e1", "clean", serde_json::json!([])),
        )
        .await
        .unwrap();
    assert!(
        out.iter().all(|d| d.state == DecisionState::Published),
        "{out:?}"
    );
    assert_eq!(out.len(), 2);
    lc.store()
        .complete_job(
            j.id,
            j.fencing,
            &j.idempotency_key,
            None,
            Outbox::new(),
            now,
        )
        .await
        .unwrap();
    let mut third = repo.clone();
    third.id = RepoId::new();
    third.name = "proxied-later".into();
    lc.store()
        .insert_repository(&third, Outbox::new(), 1)
        .await
        .unwrap();
    let (d3, a3) = staged(&lc, &blobs, &third, "1.0", b"shared early").await;
    let d3 = lc.validated(&p, &third, &d3, &a3, 0).await.unwrap();
    lc.lift_scans(&third, &a3, 0).await.unwrap();
    assert_eq!(
        d3.state,
        DecisionState::Published,
        "from the shared verdict"
    );
    assert_eq!(
        scans().await.len(),
        1,
        "no new scan job: {:?}",
        scans().await
    );
}

/// [`Lifecycle::known_bytes`], for a writer that publishes a binary by
/// another way, answers as [`Lifecycle::publish_derived`] judges, and names
/// what it read for the commit to compare.
#[tokio::test]
async fn known_bytes_answers_as_publish_derived_judges() {
    use registry_lifecycle::policy::Outcome;
    let (_dir, lc, blobs, repo) = setup().await;
    let p = Principal::bootstrap_admin();
    let (source, a) = staged(&lc, &blobs, &repo, "1.0", b"source").await;
    lc.validated(&p, &repo, &source, &a, 10).await.unwrap();
    lc.record_verdict(None, clean(a.digest)).await.unwrap();
    for (version, body, word) in [
        ("2.0", &b"unknown"[..], None),
        ("3.0", b"clean", Some("clean")),
        ("4.0", b"undescribed", Some("findings")),
        ("5.0", b"evil", Some("malicious")),
    ] {
        let st = blobs
            .stage(bytes_stream(Bytes::from_static(body)), 1 << 20)
            .await
            .unwrap();
        let blob = blobs.promote(st, None).await.unwrap();
        let new = NewArtifact {
            repo_type: "stub".into(),
            package: "pkg".into(),
            version: version.into(),
            filename: format!("bin/pkg-{version}.tar.gz"),
            media_type: MEDIA.into(),
            purl: format!("pkg:generic/pkg@{version}"),
            script_digest: None,
        };
        let system = Principal::system();
        let Staged::New(d, a) = lc
            .stage_derived(&system, &repo, new, &blob, serde_json::json!({}), source.id)
            .await
            .unwrap()
        else {
            panic!("new")
        };
        if let Some(word) = word {
            lc.record_verdict(None, verdict(a.digest, word))
                .await
                .unwrap();
        }
        let k = lc.known_bytes(&repo, "pkg", &a).await.unwrap();
        let known = word.is_some();
        assert_eq!(k.judged.verdicts.len(), usize::from(known), "{word:?}");
        assert_eq!(k.judged_by, vec!["stub".to_owned(); usize::from(known)]);
        let d = lc.publish_derived(&repo, &d).await.unwrap();
        match word {
            None | Some("clean") => {
                assert!(matches!(k.outcome, Outcome::Allow { .. }), "{word:?}");
                assert_eq!(d.state, DecisionState::Published);
                assert_eq!(d.published_required, Some(k.judged_by));
            }
            Some("findings") => {
                assert!(
                    matches!(k.outcome, Outcome::NeedsReview { .. }),
                    "{:?}",
                    k.outcome
                );
                assert_eq!(d.state, DecisionState::AwaitingReview);
            }
            _ => {
                assert!(
                    matches!(k.outcome, Outcome::Quarantine { .. }),
                    "{:?}",
                    k.outcome
                );
                assert_eq!(d.state, DecisionState::Quarantined);
            }
        }
    }
}

/// E06 story 6.5 (ruling F481): an unyank writes what the `publish_jobs`
/// hook gives for the decision as published, in its own commit; a yank and
/// a derived file's unyank write nothing; a yanked file quarantined by
/// policy is unyanked and quarantined in one commit that queues one job.
#[tokio::test]
async fn an_unyank_writes_what_a_publication_does() {
    use registry_store::kinds::build_plan_job;
    use registry_types::id::DecisionId;
    type Calls = Arc<std::sync::Mutex<Vec<(DecisionId, DecisionState)>>>;
    let (_dir, lc, blobs, repo) = setup().await;
    let calls = Calls::default();
    let seen = calls.clone();
    let lc = lc.publish_jobs(Arc::new(move |repo, d| {
        let mut calls = seen.lock().unwrap();
        calls.push((d.id, d.state));
        let mut ob = Outbox::new();
        let mut job = build_plan_job(repo.id, d.id);
        // Which calls the stored row went through.
        job.payload["call"] = calls.len().into();
        ob.job(job);
        ob
    }));
    let take = || std::mem::take(&mut *calls.lock().unwrap());
    let p = Principal::bootstrap_admin();
    let (d, a) = staged(&lc, &blobs, &repo, "1.0", b"yanked").await;
    lc.validated(&p, &repo, &d, &a, 10).await.unwrap();
    lc.record_verdict(None, clean(a.digest)).await.unwrap();
    assert_eq!(take(), [(d.id, DecisionState::Published)]);

    let plan = async || {
        let key = format!("build.plan:{}", d.id);
        lc.store().job_by_key("build.plan", &key).await.unwrap()
    };
    // Its first plan ran: only a new enqueue queues it again.
    let run = async || {
        let q = registry_store::LeaseQuery {
            kinds: vec!["build.plan".into()],
            capabilities: vec![],
            max: 10,
            holder: "test".into(),
            ttl: 60_000,
            pools: None,
            cap: None,
        };
        let now = registry_types::time::now_ms();
        let got = lc.store().lease_jobs(&q, now).await.unwrap();
        assert_eq!(got.len(), 1, "{got:?}");
        let j = &got[0];
        let key = &j.idempotency_key;
        lc.store()
            .complete_job(j.id, j.fencing, key, None, Outbox::new(), now)
            .await
            .unwrap();
    };
    run().await;
    let admin = async |t: Transition| {
        let d = lc.store().decision(d.id).await.unwrap().unwrap();
        lc.transition(&p, d.id, t, d.revision, None).await.unwrap()
    };
    admin(Transition::Yank).await;
    assert_eq!(take(), [], "a yank plans nothing");
    assert_eq!(plan().await.unwrap().state, registry_types::JobState::Done);
    admin(Transition::Unyank).await;
    assert_eq!(take(), [(d.id, DecisionState::Published)]);
    assert_eq!(
        plan().await.unwrap().state,
        registry_types::JobState::Queued,
        "queued by the unyank's commit"
    );

    // A file derived from it: no hook, whatever its moves.
    let st = blobs
        .stage(bytes_stream(Bytes::from_static(b"derived")), 1 << 20)
        .await
        .unwrap();
    let blob = blobs.promote(st, None).await.unwrap();
    let binary = NewArtifact {
        repo_type: "stub".into(),
        package: "pkg".into(),
        version: "1.0".into(),
        filename: "linux/pkg-1.0.tar.gz".into(),
        media_type: MEDIA.into(),
        purl: "pkg:generic/pkg@1.0".into(),
        script_digest: None,
    };
    let Staged::New(derived, _) = lc
        .stage_derived(&p, &repo, binary, &blob, serde_json::json!({}), d.id)
        .await
        .unwrap()
    else {
        panic!("new");
    };
    let derived = lc.publish_derived(&repo, &derived).await.unwrap();
    let y = lc
        .transition(&p, derived.id, Transition::Yank, derived.revision, None)
        .await
        .unwrap();
    lc.transition(&p, derived.id, Transition::Unyank, y.revision, None)
        .await
        .unwrap();
    assert_eq!(take(), []);

    // Yanked, then found malicious: unyanked and quarantined at once.
    run().await;
    admin(Transition::Yank).await;
    let mut malicious = clean(a.digest);
    malicious.verdict = "malicious".into();
    malicious.adapter_version = "2".into();
    lc.record_verdict(None, malicious).await.unwrap();
    let now = lc.store().decision(d.id).await.unwrap().unwrap();
    assert_eq!(now.state, DecisionState::Quarantined);
    assert_eq!(
        take(),
        [
            (d.id, DecisionState::Published),
            (d.id, DecisionState::Quarantined)
        ]
    );
    let queued = lc
        .store()
        .list_jobs(None, Some("build.plan"), None, 100)
        .await
        .unwrap();
    assert_eq!(queued.len(), 1, "one key, one job: {queued:?}");
    assert_eq!(queued[0].state, registry_types::JobState::Queued);
}

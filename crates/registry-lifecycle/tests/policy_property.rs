//! Story 3.2 high-risk check: random verdict, policy and review sequences
//! driven through the lifecycle on a real store. Every move a decision
//! makes is an edge of the PRD diagram (`edges::EDGES`), `published →
//! rejected` never happens, and no decision is published without a
//! completed verdict of every adapter its effective policy requires.
//!
//! A small deterministic generator (xorshift) stands in for a property
//! testing crate; a failing run prints its seed and step log.

use bytes::Bytes;
use registry_blob::{BlobStore, bytes_stream};
use registry_lifecycle::policy::Stated;
use registry_lifecycle::{Lifecycle, NewArtifact, NewVerdict, ScannerReg, Source, Staged, edges};
use registry_store::{
    EventRepo, LifecycleRepo, OrgRepo, Organisation, Outbox, PolicyRepo, PolicySetRow, Repository,
    RepositoryRepo, SqlStore, StoreTarget,
};
use registry_types::id::{DecisionId, OrgId, RepoId, RowId};
use registry_types::time::{Clock, OffsetClock};
use registry_types::{
    DecisionState, OrgState, Principal, RegistryCode, RepoKind, RepoState, Visibility,
};
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::Arc;

const MEDIA: &str = "application/vnd.openseat.stub.archive";
const HOUR: i64 = 3_600_000;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[usize::try_from(self.below(items.len() as u64)).unwrap()]
    }
}

struct World {
    _dir: tempfile::TempDir,
    lc: Lifecycle<SqlStore>,
    blobs: BlobStore,
    repo: Repository,
    clock: Arc<OffsetClock>,
}

async fn world() -> World {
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
        config: json!({}),
        head_seq: 0,
        observed_from: None,
    };
    store
        .insert_repository(&repo, Outbox::new(), 1)
        .await
        .unwrap();
    let clock = Arc::new(OffsetClock::at(1_000 * HOUR));
    let regs = vec![
        ScannerReg {
            name: "a".into(),
            required: true,
            media_types: vec![MEDIA.into()],
            ..ScannerReg::default()
        },
        // Advisory unless a policy names it.
        ScannerReg {
            name: "b".into(),
            required: false,
            media_types: vec![MEDIA.into()],
            ..ScannerReg::default()
        },
    ];
    let lc = Lifecycle::new(store, blobs.clone(), regs, clock.clone());
    World {
        _dir: dir,
        lc,
        blobs,
        repo,
        clock,
    }
}

fn random_policy(r: &mut Rng) -> String {
    let mut t = String::from("api = 1\n");
    if r.below(2) == 0 {
        t.push_str("required_adapters = [\"b\"]\n");
    }
    t.push_str(&format!(
        "min_age = \"{}\"\n",
        r.pick(&["0h", "0h", "1h", "3h"])
    ));
    t.push_str(&format!(
        "[vulnerabilities]\ndeny_at = \"{}\"\non_published = \"{}\"\n",
        r.pick(&["never", "high", "critical"]),
        r.pick(&["flag", "quarantine"])
    ));
    if r.below(3) == 0 {
        t.push_str("[deny]\nfindings = [\"V-2\"]\n");
    }
    t.push_str(&format!(
        "[review]\npackages = {}\ntwo_person = {}\n",
        r.pick(&["[]", "[\"pkg*\"]"]),
        r.pick(&["false", "true"])
    ));
    t
}

fn random_verdict(r: &mut Rng, digest: registry_types::Digest, epoch: u64) -> NewVerdict {
    let adapter = (*r.pick(&["a", "a", "b"])).to_owned();
    // A failed or unsupported scan is no answer (review R69, G10).
    if r.below(8) == 0 {
        return NewVerdict {
            digest,
            adapter,
            adapter_version: "1".into(),
            db_epoch: epoch.to_string(),
            status: (*r.pick(&["failed", "unsupported"])).to_owned(),
            verdict: "error".into(),
            envelope: json!({ "findings": [] }),
        };
    }
    let (word, findings) = match r.below(6) {
        0 | 1 => ("clean", json!([])),
        2 => (
            "malicious",
            json!([{ "id": "MAL-1", "kind": "malware", "severity": "critical" }]),
        ),
        3 => (
            "findings",
            json!([{ "id": "P-1", "kind": "policy", "severity": "high" }]),
        ),
        _ => (
            "findings",
            json!([{
                "id": *r.pick(&["V-1", "V-2"]),
                "kind": "vuln",
                "severity": *r.pick(&["low", "high", "critical"]),
            }]),
        ),
    };
    NewVerdict {
        digest,
        adapter,
        adapter_version: "1".into(),
        db_epoch: epoch.to_string(),
        status: "completed".into(),
        verdict: word.into(),
        envelope: json!({ "findings": findings }),
    }
}

/// The state a decision event moves to.
fn target(event: &str) -> Option<DecisionState> {
    Some(match event {
        "decision.published" => DecisionState::Published,
        "decision.rejected" => DecisionState::Rejected,
        "decision.quarantined" => DecisionState::Quarantined,
        "decision.review_requested" => DecisionState::AwaitingReview,
        "decision.yanked" => DecisionState::Yanked,
        "decision.unyanked" => DecisionState::Published,
        _ => return None,
    })
}

async fn save_policy(w: &World, text: &str, revision: &mut i64) {
    Stated::parse(text).unwrap();
    let row = PolicySetRow {
        id: RowId::new(),
        created_at: 0,
        updated_at: 0,
        revision: 0,
        org_id: w.repo.org_id,
        repo_id: Some(w.repo.id),
        source: text.to_owned(),
        normalised: "{}".to_owned(),
    };
    let stored =
        w.lc.store()
            .put_policy_set(&row, Some(*revision), &[], Outbox::new(), w.clock.now())
            .await
            .unwrap();
    *revision = stored.revision;
    w.lc.reevaluate_repo(w.repo.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn random_sequences_stay_on_the_diagram_and_never_publish_unscanned() {
    let w = world().await;
    let edges: BTreeSet<(DecisionState, DecisionState)> =
        edges::EDGES.iter().map(|(f, _, t)| (*f, *t)).collect();
    let people = [
        Principal::user("u1", None),
        Principal::user("u2", None),
        Principal::bootstrap_admin(),
    ];
    let mut set_revision = 0;
    // The oracle of what the policy requires, independent of
    // `required_in` (review R69, G10): `a` always, `b` when the last
    // saved set names it.
    let mut requires_b = false;
    let mut epoch = 0;
    let mut published_seen = 0;
    let mut moves_seen = BTreeSet::new();
    for seed in 1..=40u64 {
        let mut r = Rng(0x9E37_79B9_7F4A_7C15 ^ seed.wrapping_mul(0x2545_F491_4F6C_DD1D));
        let mut log = Vec::new();
        let body: &'static [u8] = Box::leak(format!("file-{seed}").into_bytes().into_boxed_slice());
        let version = format!("{seed}.0");
        let st = w
            .blobs
            .stage(bytes_stream(Bytes::from_static(body)), 1 << 20)
            .await
            .unwrap();
        let blob = w.blobs.promote(st, None).await.unwrap();
        let Staged::New(d, a) =
            w.lc.stage(
                &Principal::bootstrap_admin(),
                &w.repo,
                NewArtifact {
                    repo_type: "stub".into(),
                    package: "pkg".into(),
                    version: version.clone(),
                    filename: format!("pkg-{version}.tar.gz"),
                    media_type: MEDIA.into(),
                    purl: format!("pkg:generic/pkg@{version}"),
                    script_digest: None,
                },
                &blob,
                json!({}),
                Source::Upload,
                false,
            )
            .await
            .unwrap()
        else {
            panic!("a new file");
        };
        let id: DecisionId = d.id;
        let mut seq = w.lc.store().last_seq().await.unwrap();
        let mut state = DecisionState::Staged;
        w.lc.validated(&Principal::bootstrap_admin(), &w.repo, &d, &a, 10)
            .await
            .unwrap();
        for step in 0..14 {
            match r.below(10) {
                0..=4 => {
                    epoch += 1;
                    let v = random_verdict(&mut r, a.digest, epoch);
                    log.push(format!(
                        "verdict {} {} {}",
                        v.adapter, v.verdict, v.envelope
                    ));
                    w.lc.record_verdict(None, v).await.unwrap();
                }
                5 => {
                    let text = random_policy(&mut r);
                    log.push(format!("policy {text:?}"));
                    requires_b = text.contains("required_adapters = [\"b\"]");
                    save_policy(&w, &text, &mut set_revision).await;
                }
                6 | 7 => {
                    let cur = w.lc.store().decision(id).await.unwrap().unwrap();
                    let who = r.pick(&people).clone();
                    let approve = r.below(4) != 0;
                    log.push(format!("review {approve} by {:?} in {}", who.id, cur.state));
                    match w
                        .lc
                        .review(&who, id, approve, cur.revision, None, &[])
                        .await
                    {
                        Ok(_) => assert_eq!(cur.state, DecisionState::AwaitingReview),
                        Err(e) => assert!(
                            [
                                RegistryCode::LifecycleInvalidTransition,
                                RegistryCode::PolicyApprovalBlocked,
                                // The bootstrap admin uploaded every file:
                                // it never approves its own (review R6).
                                RegistryCode::AuthForbidden,
                            ]
                            .contains(&e.code),
                            "seed {seed} step {step}: {e:?}\n{log:#?}"
                        ),
                    }
                }
                _ => {
                    // Time passes; due min_age timers run.
                    w.clock.set(w.clock.now() + 2 * HOUR);
                    log.push("2h later".to_owned());
                    w.lc.reevaluate_artifact(a.id).await.unwrap();
                }
            }
            // Every move of this decision since the last step.
            let events =
                w.lc.store()
                    .events_after(seq, 1000, Some(w.repo.id), None)
                    .await
                    .unwrap();
            for e in &events {
                seq = e.seq;
                if e.subject_id != id.to_string() {
                    continue;
                }
                let Some(to) = target(&e.event_type) else {
                    continue;
                };
                let from = if state == DecisionState::Staged {
                    DecisionState::Scanning
                } else {
                    state
                };
                assert!(
                    edges.contains(&(from, to)),
                    "seed {seed} step {step}: {from} -> {to} is off the diagram\n{log:#?}"
                );
                moves_seen.insert((from, to));
                if to == DecisionState::Published {
                    published_seen += 1;
                    // Every adapter the policy requires had answered with
                    // a completed verdict.
                    let verdicts = w.lc.store().verdicts_for_digest(a.digest).await.unwrap();
                    let required: &[&str] = if requires_b { &["a", "b"] } else { &["a"] };
                    for req in required {
                        assert!(
                            verdicts
                                .iter()
                                .any(|v| v.adapter == *req && v.status == "completed"),
                            "seed {seed} step {step}: published without {req}\n{log:#?}",
                        );
                    }
                }
                state = to;
            }
            let now = w.lc.store().decision(id).await.unwrap().unwrap();
            if state != DecisionState::Staged {
                assert_eq!(now.state, state, "seed {seed} step {step}\n{log:#?}");
            }
        }
    }
    eprintln!("published {published_seen}, moves {moves_seen:?}");
    assert!(published_seen > 0, "the generator reaches publication");
    assert!(
        !moves_seen.contains(&(DecisionState::Published, DecisionState::Rejected)),
        "never published -> rejected"
    );
    assert!(
        moves_seen.len() >= 7,
        "the generator walks most of the diagram: {moves_seen:?}"
    );
}

// Deterministic checks of review findings (story 3.2 code review), on the
// same world as the property above.

/// Stages `name` (bytes of its own) by `who` into `repo` and validates it.
async fn stage_as(
    w: &World,
    repo: &Repository,
    who: &Principal,
    name: &str,
) -> (registry_store::Decision, registry_store::Artifact) {
    let body: &'static [u8] = Box::leak(format!("bytes-{name}").into_bytes().into_boxed_slice());
    let st = w
        .blobs
        .stage(bytes_stream(Bytes::from_static(body)), 1 << 20)
        .await
        .unwrap();
    let blob = w.blobs.promote(st, None).await.unwrap();
    stage_blob(w, repo, who, name, &blob).await
}

async fn stage_blob(
    w: &World,
    repo: &Repository,
    who: &Principal,
    name: &str,
    blob: &registry_blob::PromotedBlob,
) -> (registry_store::Decision, registry_store::Artifact) {
    let staged =
        w.lc.stage(
            who,
            repo,
            NewArtifact {
                repo_type: "stub".into(),
                package: name.into(),
                version: "1.0".into(),
                filename: format!("{name}-1.0.tar.gz"),
                media_type: MEDIA.into(),
                purl: format!("pkg:generic/{name}@1.0"),
                script_digest: None,
            },
            blob,
            json!({}),
            Source::Upload,
            false,
        )
        .await
        .unwrap();
    let Staged::New(d, a) = staged else {
        panic!("a new file");
    };
    w.lc.validated(who, repo, &d, &a, 10).await.unwrap();
    (d, *a)
}

fn verdict_of(
    digest: registry_types::Digest,
    word: &str,
    findings: serde_json::Value,
    epoch: &str,
) -> NewVerdict {
    NewVerdict {
        digest,
        adapter: "a".into(),
        adapter_version: "1".into(),
        db_epoch: epoch.into(),
        status: "completed".into(),
        verdict: word.into(),
        envelope: json!({ "findings": findings }),
    }
}

/// Saves `text` as `repo`'s set without re-evaluating anything.
async fn put_set(w: &World, repo: &Repository, text: &str) {
    let current =
        w.lc.store()
            .policy_set(repo.org_id, Some(repo.id))
            .await
            .unwrap()
            .map_or(0, |s| s.revision);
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
    w.lc.store()
        .put_policy_set(&row, Some(current), &[], Outbox::new(), w.clock.now())
        .await
        .unwrap();
}

async fn state_of(w: &World, id: DecisionId) -> registry_store::Decision {
    w.lc.store().decision(id).await.unwrap().unwrap()
}

async fn second_repo(w: &World, name: &str) -> Repository {
    let repo = Repository {
        id: RepoId::new(),
        name: name.into(),
        ..w.repo.clone()
    };
    w.lc.store()
        .insert_repository(&repo, Outbox::new(), 1)
        .await
        .unwrap();
    repo
}

fn malware() -> serde_json::Value {
    json!([{ "id": "MAL-1", "kind": "malware", "severity": "critical" }])
}

/// Review R1: a policy quarantine of a file that was never published
/// (a malicious first scan) is cleared only by what a new decision would
/// pass: review, `deny_at` and `min_age` still hold it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_never_published_quarantine_clears_only_past_the_new_decision_rules() {
    let w = world().await;
    let repo = second_repo(&w, "never").await;
    put_set(
        &w,
        &repo,
        "api = 1\n[vulnerabilities]\ndeny_at = \"high\"\n[review]\npackages = [\"held*\"]\n",
    )
    .await;
    let admin = Principal::bootstrap_admin();
    let (held, ha) = stage_as(&w, &repo, &admin, "heldpkg").await;
    let (vuln, va) = stage_as(&w, &repo, &admin, "vulnpkg").await;
    for (d, a, later) in [
        (&held, &ha, json!([])),
        (
            &vuln,
            &va,
            json!([{ "id": "V-9", "kind": "vuln", "severity": "high" }]),
        ),
    ] {
        w.lc.record_verdict(None, verdict_of(a.digest, "malicious", malware(), "1"))
            .await
            .unwrap();
        let q = state_of(&w, d.id).await;
        assert_eq!(q.state, DecisionState::Quarantined);
        assert_eq!(q.reason.as_deref(), Some("policy.malicious"));
        // The adapter's next verdict withdraws the malware.
        w.clock.set(w.clock.now() + 1_000);
        let word = if later.as_array().unwrap().is_empty() {
            "clean"
        } else {
            "findings"
        };
        w.lc.record_verdict(None, verdict_of(a.digest, word, later, "2"))
            .await
            .unwrap();
        let now = state_of(&w, d.id).await;
        assert_eq!(
            now.state,
            DecisionState::Quarantined,
            "{}: never published past review or deny_at",
            d.package
        );
        assert!(
            w.lc.store()
                .memberships_of_decision(d.id)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

/// Review R5: a new verdict on a decision awaiting review bumps its
/// revision, so an approval read before it cannot publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verdict_during_review_invalidates_an_approval_read_before_it() {
    let w = world().await;
    let repo = second_repo(&w, "race").await;
    put_set(&w, &repo, "api = 1\n[review]\npackages = [\"rev*\"]\n").await;
    let (d, a) = stage_as(&w, &repo, &Principal::bootstrap_admin(), "revpkg").await;
    w.lc.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "1"))
        .await
        .unwrap();
    let read = state_of(&w, d.id).await;
    assert_eq!(read.state, DecisionState::AwaitingReview);
    // A malicious verdict arrives after the reviewer read the decision.
    w.clock.set(w.clock.now() + 1_000);
    w.lc.record_verdict(None, verdict_of(a.digest, "malicious", malware(), "2"))
        .await
        .unwrap();
    let after = state_of(&w, d.id).await;
    assert_eq!(after.state, DecisionState::AwaitingReview);
    assert!(
        after.revision > read.revision,
        "the verdict moved the revision"
    );
    let u1 = Principal::user("u1", None);
    let e =
        w.lc.review(&u1, d.id, true, read.revision, None, &[])
            .await
            .unwrap_err();
    assert_eq!(e.code, RegistryCode::ConflictRevision);
    let e =
        w.lc.review(&u1, d.id, true, after.revision, None, &[])
            .await
            .unwrap_err();
    assert_eq!(e.code, RegistryCode::PolicyApprovalBlocked);
    assert_eq!(
        state_of(&w, d.id).await.state,
        DecisionState::AwaitingReview
    );
}

/// Review R6, R7, R21, R24, R51 and G8: who may approve, and what an
/// approval writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approvals_are_by_other_people_once_each() {
    let w = world().await;
    let repo = second_repo(&w, "people").await;
    put_set(
        &w,
        &repo,
        "api = 1\n[review]\npackages = [\"p*\"]\ntwo_person = true\n",
    )
    .await;
    let (u1, u2, u3) = (
        Principal::user("u1", None),
        Principal::user("u2", None),
        Principal::user("u3", None),
    );
    let (d, a) = stage_as(&w, &repo, &u1, "pkg-one").await;
    w.lc.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "1"))
        .await
        .unwrap();
    let cur = state_of(&w, d.id).await;
    assert_eq!(cur.state, DecisionState::AwaitingReview);
    // R6: the uploader cannot approve its own upload.
    let e =
        w.lc.review(&u1, d.id, true, cur.revision, None, &[])
            .await
            .unwrap_err();
    assert_eq!(e.code, RegistryCode::AuthForbidden);
    // G8: a worker (no person) cannot approve.
    let e =
        w.lc.review(&Principal::worker("a"), d.id, true, cur.revision, None, &[])
            .await
            .unwrap_err();
    assert_eq!(e.code, RegistryCode::AuthForbidden);
    assert!(w.lc.store().approvals(d.id).await.unwrap().is_empty());
    assert_eq!(state_of(&w, d.id).await.revision, cur.revision);
    // R7: the shared bootstrap credential is not one of the two people.
    let seq = w.lc.store().last_seq().await.unwrap();
    let after_admin =
        w.lc.review(
            &Principal::bootstrap_admin(),
            d.id,
            true,
            cur.revision,
            None,
            &[],
        )
        .await
        .unwrap();
    assert_eq!(after_admin.state, DecisionState::AwaitingReview);
    let after_u2 =
        w.lc.review(&u2, d.id, true, after_admin.revision, None, &[])
            .await
            .unwrap();
    assert_eq!(
        after_u2.state,
        DecisionState::AwaitingReview,
        "the bootstrap admin and one user are not two people"
    );
    // R24: a repeat approval writes nothing.
    let again =
        w.lc.review(&u2, d.id, true, after_u2.revision, None, &[])
            .await
            .unwrap();
    assert_eq!(again.revision, after_u2.revision);
    let recorded =
        w.lc.store()
            .events_after(seq, 100, Some(repo.id), Some("decision.approval_recorded"))
            .await
            .unwrap();
    assert_eq!(recorded.len(), 2, "one per approval, none for the repeat");
    // R51 and R21: the policy changes during review (min_age raised, no
    // re-evaluation yet): the approval is refused, naming the age.
    put_set(
        &w,
        &repo,
        "api = 1\nmin_age = \"3h\"\n[review]\npackages = [\"p*\"]\ntwo_person = true\n",
    )
    .await;
    let e =
        w.lc.review(&u3, d.id, true, again.revision, None, &[])
            .await
            .unwrap_err();
    assert_eq!(e.code, RegistryCode::LifecycleInvalidTransition);
    assert!(e.message.contains("minimum age"), "{}", e.message);
    // Old enough. The policy changed, so the earlier approvals were cast
    // on another basis and no longer count (review F19): two users
    // approve again, and the revision move is an event before the
    // publication.
    w.clock.set(w.clock.now() + 4 * HOUR);
    let seq = w.lc.store().last_seq().await.unwrap();
    let mid =
        w.lc.review(&u2, d.id, true, again.revision, None, &[])
            .await
            .unwrap();
    assert_eq!(
        mid.state,
        DecisionState::AwaitingReview,
        "u2's earlier approval is stale"
    );
    let done =
        w.lc.review(&u3, d.id, true, mid.revision, None, &[])
            .await
            .unwrap();
    assert_eq!(done.state, DecisionState::Published);
    let events =
        w.lc.store()
            .events_after(seq, 100, Some(repo.id), None)
            .await
            .unwrap();
    let types: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    let moved = types
        .iter()
        .position(|t| *t == "decision.reevaluated")
        .expect("decision.reevaluated");
    let published = types
        .iter()
        .position(|t| *t == "decision.published")
        .unwrap();
    assert!(moved < published, "{types:?}");
    assert_eq!(
        events[moved].payload["policy_revision"].as_str(),
        Some(done.policy_revision.as_str())
    );
}

/// Review R18 and F12: a repository whose stored set cannot be read does
/// not stop the evaluation of the files it shares with others: its own
/// decision goes by fail_mode `review`, the others move on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_unreadable_policy_does_not_stop_a_repository_reevaluation() {
    let w = world().await;
    let repo = second_repo(&w, "mixed").await;
    let other = second_repo(&w, "broken").await;
    let admin = Principal::bootstrap_admin();
    // `shared` is in both repositories and comes first.
    let st = w
        .blobs
        .stage(bytes_stream(Bytes::from_static(b"shared")), 1 << 20)
        .await
        .unwrap();
    let blob = w.blobs.promote(st, None).await.unwrap();
    let (shared, _) = stage_blob(&w, &repo, &admin, "shared", &blob).await;
    let (theirs, _) = stage_blob(&w, &other, &admin, "shared", &blob).await;
    let (alone, _) = stage_as(&w, &repo, &admin, "alone").await;
    // The other repository's stored set no longer parses (as after a
    // parser change), so the shared digest cannot be evaluated.
    put_set(&w, &other, "this is not a policy").await;
    put_set(&w, &repo, "api = 1\nmin_age = \"1h\"\n").await;
    let want =
        w.lc.effective(&repo)
            .await
            .unwrap()
            .set
            .revision()
            .to_owned();
    w.lc.reevaluate_repo(repo.id).await.unwrap();
    assert_eq!(state_of(&w, alone.id).await.policy_revision, want);
    assert_eq!(state_of(&w, shared.id).await.policy_revision, want);
    let failed = state_of(&w, theirs.id).await;
    assert_eq!(failed.state, DecisionState::AwaitingReview);
    assert_eq!(failed.reason.as_deref(), Some("policy.evaluation_failed"));
}

/// Review F12: an upload into a repository whose policy cannot be read is
/// staged, scanned and held for review (fail_mode `review`, never
/// `rejected`), and its verdict is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_policy_holds_for_review_and_keeps_the_verdict() {
    let w = world().await;
    let repo = second_repo(&w, "unreadable").await;
    put_set(&w, &repo, "api = 2\n").await;
    let (d, a) = stage_as(&w, &repo, &Principal::bootstrap_admin(), "pkg").await;
    w.lc.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "1"))
        .await
        .unwrap();
    let now = state_of(&w, d.id).await;
    assert_eq!(now.state, DecisionState::AwaitingReview);
    assert_eq!(now.reason.as_deref(), Some("policy.evaluation_failed"));
    assert_eq!(
        w.lc.store()
            .verdicts_for_digest(a.digest)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// Review F5: a malicious quarantine is not released by a later clean
/// verdict nor by dropping the requirement; an admin clear releases it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malicious_quarantine_waits_for_an_admin_or_an_exemption() {
    let w = world().await;
    let repo = second_repo(&w, "mal").await;
    let admin = Principal::bootstrap_admin();
    let (d, a) = stage_as(&w, &repo, &admin, "pkg").await;
    w.lc.record_verdict(None, verdict_of(a.digest, "malicious", malware(), "1"))
        .await
        .unwrap();
    assert_eq!(
        state_of(&w, d.id).await.reason.as_deref(),
        Some("policy.malicious")
    );
    w.clock.set(w.clock.now() + 1_000);
    w.lc.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "2"))
        .await
        .unwrap();
    assert_eq!(
        state_of(&w, d.id).await.state,
        DecisionState::Quarantined,
        "a later clean verdict does not release it"
    );
    // `b`'s malicious verdict counts while a policy requires `b`; then
    // the requirement is dropped.
    put_set(&w, &repo, "api = 1\nrequired_adapters = [\"b\"]\n").await;
    let mut vb = verdict_of(a.digest, "malicious", malware(), "1");
    vb.adapter = "b".into();
    w.lc.record_verdict(None, vb).await.unwrap();
    put_set(&w, &repo, "api = 1\n").await;
    w.lc.reevaluate_repo(repo.id).await.unwrap();
    let q = state_of(&w, d.id).await;
    assert_eq!(
        q.state,
        DecisionState::Quarantined,
        "never released automatically"
    );
    // An admin may: the policy no longer finds it malicious.
    let cleared =
        w.lc.transition(
            &admin,
            d.id,
            registry_types::Transition::Clear,
            q.revision,
            None,
        )
        .await
        .unwrap();
    assert_eq!(cleared.state, DecisionState::Published);
}

fn vuln_v1() -> serde_json::Value {
    json!([{ "id": "V-1", "kind": "vuln", "severity": "high" }])
}

/// Review F24: an admin clear is refused while the policy still denies
/// the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admin_clear_is_refused_while_the_policy_denies() {
    let w = world().await;
    let repo = second_repo(&w, "refuse").await;
    let admin = Principal::bootstrap_admin();
    let (d, a) = stage_as(&w, &repo, &admin, "pkg").await;
    w.lc.record_verdict(None, verdict_of(a.digest, "findings", vuln_v1(), "1"))
        .await
        .unwrap();
    assert_eq!(state_of(&w, d.id).await.state, DecisionState::Published);
    put_set(&w, &repo, "api = 1\n[deny]\nfindings = [\"V-1\"]\n").await;
    w.lc.reevaluate_repo(repo.id).await.unwrap();
    let q = state_of(&w, d.id).await;
    assert_eq!(q.reason.as_deref(), Some("policy.denied_finding"));
    let e =
        w.lc.transition(
            &admin,
            d.id,
            registry_types::Transition::Clear,
            q.revision,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(e.code, RegistryCode::PolicyExemptionRequired);
    assert_eq!(e.detail.unwrap()["findings"], json!(["V-1"]));
    assert_eq!(
        state_of(&w, d.id).await.revision,
        q.revision,
        "nothing changes"
    );
}

async fn open_memberships(w: &World, d: DecisionId) -> Vec<registry_store::Membership> {
    w.lc.store()
        .memberships_of_decision(d)
        .await
        .unwrap()
        .into_iter()
        .filter(|m| m.removed_seq.is_none())
        .collect()
}

/// Review F6: a yanked file the policy now denies is unyanked and
/// quarantined in one block (no pin serves it); a later clear yanks it
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_yanked_file_the_policy_denies_is_quarantined_then_yanked_again() {
    let w = world().await;
    let repo = second_repo(&w, "yanked").await;
    let admin = Principal::bootstrap_admin();
    let (d, a) = stage_as(&w, &repo, &admin, "pkg").await;
    w.lc.record_verdict(None, verdict_of(a.digest, "findings", vuln_v1(), "1"))
        .await
        .unwrap();
    let p = state_of(&w, d.id).await;
    let y =
        w.lc.transition(
            &admin,
            d.id,
            registry_types::Transition::Yank,
            p.revision,
            None,
        )
        .await
        .unwrap();
    assert_eq!(y.state, DecisionState::Yanked);
    put_set(&w, &repo, "api = 1\n[deny]\nfindings = [\"V-1\"]\n").await;
    w.lc.reevaluate_repo(repo.id).await.unwrap();
    let q = state_of(&w, d.id).await;
    assert_eq!(q.state, DecisionState::Quarantined);
    assert_eq!(q.reason.as_deref(), Some("policy.denied_finding"));
    assert!(
        open_memberships(&w, d.id).await.is_empty(),
        "no membership serves it by pin"
    );
    // The denial goes: the clear yanks it again.
    put_set(&w, &repo, "api = 1\n").await;
    w.lc.reevaluate_repo(repo.id).await.unwrap();
    assert_eq!(state_of(&w, d.id).await.state, DecisionState::Yanked);
    let open = open_memberships(&w, d.id).await;
    assert_eq!(open.len(), 1);
    assert!(open[0].yanked);
}

/// Review F19: approvals count only on the basis they were cast on (the
/// policy revision and the verdicts): a new verdict makes them stale.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approvals_count_only_on_their_basis() {
    let w = world().await;
    let repo = second_repo(&w, "basis").await;
    put_set(
        &w,
        &repo,
        "api = 1\n[review]\npackages = [\"p*\"]\ntwo_person = true\n",
    )
    .await;
    let (u1, u2) = (Principal::user("u1", None), Principal::user("u2", None));
    let (d, a) = stage_as(&w, &repo, &Principal::user("u3", None), "pkg").await;
    w.lc.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "1"))
        .await
        .unwrap();
    let r = state_of(&w, d.id).await;
    let r =
        w.lc.review(&u1, d.id, true, r.revision, None, &[])
            .await
            .unwrap();
    assert_eq!(r.state, DecisionState::AwaitingReview);
    w.clock.set(w.clock.now() + 1_000);
    w.lc.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "2"))
        .await
        .unwrap();
    let r = state_of(&w, d.id).await;
    let r =
        w.lc.review(&u2, d.id, true, r.revision, None, &[])
            .await
            .unwrap();
    assert_eq!(
        r.state,
        DecisionState::AwaitingReview,
        "u1 approved other verdicts"
    );
    let r =
        w.lc.review(&u1, d.id, true, r.revision, None, &[])
            .await
            .unwrap();
    assert_eq!(r.state, DecisionState::Published);
}

/// Review F11: the release sweep publishes a decision whose min_age hold
/// is due even without its timer job.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn due_min_age_holds_are_released_by_the_sweep() {
    let w = world().await;
    let repo = second_repo(&w, "aged").await;
    put_set(&w, &repo, "api = 1\nmin_age = \"1h\"\n").await;
    let (d, a) = stage_as(&w, &repo, &Principal::bootstrap_admin(), "pkg").await;
    w.lc.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "1"))
        .await
        .unwrap();
    let held = state_of(&w, d.id).await;
    assert_eq!(held.state, DecisionState::Scanning);
    assert!(held.not_before.is_some());
    assert_eq!(w.lc.release_due_holds(100).await.unwrap(), 0, "not yet due");
    w.clock.set(w.clock.now() + 2 * HOUR);
    assert_eq!(w.lc.release_due_holds(100).await.unwrap(), 1);
    assert_eq!(state_of(&w, d.id).await.state, DecisionState::Published);
}

/// Review F13: a newly required adapter's missing scan is enqueued, and
/// one that answered `unsupported` fails the decision closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_scans_are_enqueued_and_unsupported_fails_closed() {
    use registry_store::{JobRepo, LeaseQuery};
    let w = world().await;
    let repo = second_repo(&w, "scans").await;
    let admin = Principal::bootstrap_admin();
    put_set(&w, &repo, "api = 1\nmin_age = \"3h\"\n").await;
    let (held, ha) = stage_as(&w, &repo, &admin, "heldpkg").await;
    let (unsup, ua) = stage_as(&w, &repo, &admin, "unsuppkg").await;
    for a in [&ha, &ua] {
        w.lc.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "1"))
            .await
            .unwrap();
    }
    // `b` (advisory) answered `unsupported` for the second file.
    let store = w.lc.store();
    let leased = store
        .lease_jobs(
            &LeaseQuery {
                kinds: vec!["scan".into()],
                capabilities: vec!["adapter:b".into()],
                max: 10,
                holder: "t".into(),
                ttl: HOUR,
                pools: None,
                cap: None,
            },
            w.clock.now(),
        )
        .await
        .unwrap();
    let job = leased
        .iter()
        .find(|j| j.subject_digest == Some(ua.digest))
        .expect("b's scan of the second file");
    store
        .complete_job(
            job.id,
            job.fencing,
            "r1",
            Some(json!({ "status": "unsupported" })),
            Outbox::new(),
            w.clock.now(),
        )
        .await
        .unwrap();
    // A registration added later (`c`) and `b`, both now required.
    let mut regs: Vec<ScannerReg> = w.lc.scanners().to_vec();
    regs.push(ScannerReg {
        name: "c".into(),
        required: false,
        media_types: vec![MEDIA.into()],
        ..ScannerReg::default()
    });
    let lc2 = Lifecycle::new(store.clone(), w.blobs.clone(), regs, w.clock.clone());
    put_set(
        &w,
        &repo,
        "api = 1\nmin_age = \"3h\"\nrequired_adapters = [\"b\", \"c\"]\n",
    )
    .await;
    lc2.reevaluate_repo(repo.id).await.unwrap();
    let c_scan = format!("scan:{}:c:1:0", ha.digest);
    assert!(
        store.job_by_key("scan", &c_scan).await.unwrap().is_some(),
        "c's scan enqueued"
    );
    assert_eq!(state_of(&w, held.id).await.state, DecisionState::Scanning);
    let q = state_of(&w, unsup.id).await;
    assert_eq!(q.state, DecisionState::Quarantined);
    assert_eq!(q.reason.as_deref(), Some("lifecycle.scanner_unavailable"));
    let events = store
        .events_after(0, 1000, Some(repo.id), Some("decision.quarantined"))
        .await
        .unwrap();
    let e = events
        .iter()
        .find(|e| e.subject_id == unsup.id.to_string())
        .unwrap();
    assert_eq!(e.payload["detail"]["cause"], "unsupported");
    assert_eq!(e.payload["detail"]["adapter"], "b");
}

/// A `decide()` runner that answers `fault` for every call (story 4.4).
struct Faulty(registry_lifecycle::policy::ScriptFault);

impl registry_lifecycle::policy::DecideRunner for Faulty {
    fn check<'a>(
        &'a self,
        _: &'a str,
    ) -> registry_lifecycle::policy::BoxFuture<
        'a,
        Result<i64, registry_lifecycle::policy::CheckError>,
    > {
        Box::pin(async { Ok(1) })
    }

    fn decide<'a>(
        &'a self,
        _: &'a registry_lifecycle::policy::DecideScript,
        _: serde_json::Value,
    ) -> registry_lifecycle::policy::BoxFuture<
        'a,
        Result<registry_lifecycle::policy::ScriptAnswer, registry_lifecycle::policy::ScriptFault>,
    > {
        let f = self.0.clone();
        Box::pin(async move { Err(f) })
    }
}

/// Story 4.4 crit 3: a deterministic limit breach of the script (ticks,
/// heap, result) goes by `fail_mode` (here `reject`); the operator's fault
/// (a script error, a bad result, a script that no longer loads) and the
/// machine's (wall clock, a full pool) hold for review whatever
/// `fail_mode` says, never `rejected` (ADR-003 ruling 9; review B2, I3).
/// Either way the verdict is recorded, nothing is published, and the
/// detail names the fault and the mode that applied (review G12).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_decide_script_follows_fail_mode_unless_the_machine_failed() {
    let w = world().await;
    for (name, code, transient, state) in [
        (
            "limit",
            "ext.limit_exceeded",
            false,
            DecisionState::Rejected,
        ),
        (
            "error",
            "ext.script_error",
            false,
            DecisionState::AwaitingReview,
        ),
        (
            "result",
            "ext.bad_result",
            false,
            DecisionState::AwaitingReview,
        ),
        (
            "clock",
            "ext.limit_exceeded",
            true,
            DecisionState::AwaitingReview,
        ),
        ("busy", "request.busy", true, DecisionState::AwaitingReview),
    ] {
        let repo = second_repo(&w, name).await;
        put_set(
            &w,
            &repo,
            "api = 1\nfail_mode = \"reject\"\n[decide]\nscript = \"policy(api = 1)\"\n",
        )
        .await;
        let lc =
            w.lc.clone()
                .decide_runner(Arc::new(Faulty(registry_lifecycle::policy::ScriptFault {
                    code: code.into(),
                    message: "decide: it failed".into(),
                    transient,
                })));
        let (d, a) = stage_as(&w, &repo, &Principal::bootstrap_admin(), name).await;
        lc.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "1"))
            .await
            .unwrap();
        if transient {
            // The machine's fault is retried first (review F6).
            exhaust_machine_retries(&w, &lc, &d, &a).await;
        }
        let now = state_of(&w, d.id).await;
        assert_eq!(now.state, state, "{name}");
        assert_eq!(now.reason.as_deref(), Some("policy.evaluation_failed"));
        assert_eq!(
            lc.store()
                .verdicts_for_digest(a.digest)
                .await
                .unwrap()
                .len(),
            1
        );
        let ty = if state == DecisionState::Rejected {
            "decision.rejected"
        } else {
            "decision.review_requested"
        };
        let events = lc
            .store()
            .events_after(0, 1000, Some(repo.id), Some(ty))
            .await
            .unwrap();
        let e = events
            .iter()
            .rfind(|e| e.subject_id == d.id.to_string())
            .unwrap_or_else(|| panic!("{name}: no {ty}"));
        let detail = &e.payload["detail"];
        assert_eq!(detail["rule"], "decide", "{name}: {detail}");
        assert_eq!(detail["code"], code, "{name}: {detail}");
        assert_eq!(detail["problem"], "decide: it failed", "{name}: {detail}");
        let mode = if state == DecisionState::Rejected {
            "reject"
        } else {
            "review"
        };
        assert_eq!(detail["fail_mode"], mode, "{name}: {detail}");
        let retries = if transient {
            json!(registry_lifecycle::policy::MACHINE_RETRIES)
        } else {
            serde_json::Value::Null
        };
        assert_eq!(detail["retries"], retries, "{name}: {detail}");
    }
}

/// Evaluates `d` at each machine-fault retry until none is left: every
/// retry leaves it `scanning`, records `policy.evaluation_failed` and
/// sets `not_before` at the next backoff step.
async fn exhaust_machine_retries(
    w: &World,
    lc: &Lifecycle<SqlStore>,
    d: &registry_store::Decision,
    a: &registry_store::Artifact,
) {
    for n in 1..=registry_lifecycle::policy::MACHINE_RETRIES {
        let held = state_of(w, d.id).await;
        assert_eq!(held.state, DecisionState::Scanning, "retry {n}");
        let at = held.not_before.expect("a retry timer");
        assert_backoff(w, at, n);
        assert_eq!(retry_events(lc, d.id).await.len(), n as usize);
        w.clock.set(at);
        lc.reevaluate_artifact(a.id).await.unwrap();
    }
}

/// `at` is retry `n`'s backoff after an evaluation just now (the test
/// clock runs with real time).
fn assert_backoff(w: &World, at: i64, n: u32) {
    let from = at - registry_lifecycle::policy::machine_retry_delay(n);
    let now = w.clock.now();
    assert!(
        from <= now && now - from < 10_000,
        "retry {n}: {at} at {now}"
    );
}

/// The `policy.evaluation_failed` events of decision `id`.
async fn retry_events(lc: &Lifecycle<SqlStore>, id: DecisionId) -> Vec<registry_store::Event> {
    lc.store()
        .events_after(0, 1000, None, Some("policy.evaluation_failed"))
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.subject_id == id.to_string())
        .collect()
}

/// A `decide()` runner that allows every file.
struct Allows;

impl registry_lifecycle::policy::DecideRunner for Allows {
    fn check<'a>(
        &'a self,
        _: &'a str,
    ) -> registry_lifecycle::policy::BoxFuture<
        'a,
        Result<i64, registry_lifecycle::policy::CheckError>,
    > {
        Box::pin(async { Ok(1) })
    }

    fn decide<'a>(
        &'a self,
        _: &'a registry_lifecycle::policy::DecideScript,
        _: serde_json::Value,
    ) -> registry_lifecycle::policy::BoxFuture<
        'a,
        Result<registry_lifecycle::policy::ScriptAnswer, registry_lifecycle::policy::ScriptFault>,
    > {
        Box::pin(async { Ok(registry_lifecycle::policy::ScriptAnswer::Allow) })
    }
}

fn faulty(w: &World, code: &str, transient: bool) -> Lifecycle<SqlStore> {
    w.lc.clone()
        .decide_runner(Arc::new(Faulty(registry_lifecycle::policy::ScriptFault {
            code: code.into(),
            message: "decide: it failed".into(),
            transient,
        })))
}

/// Review F6: a machine fault (a full pool, a wall clock) leaves a new
/// upload `scanning` and evaluates it again by the decision timer, 30 s,
/// then 1 min later; an evaluation before the timer is due is not
/// another try; once the machine answers, the upload is published,
/// never held for a person.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_machine_fault_is_retried_with_backoff_until_the_script_answers() {
    let w = world().await;
    let repo = second_repo(&w, "retry").await;
    put_set(
        &w,
        &repo,
        "api = 1\nfail_mode = \"reject\"\n[decide]\nscript = \"policy(api = 1)\"\n",
    )
    .await;
    let busy = faulty(&w, "request.busy", true);
    let (d, a) = stage_as(&w, &repo, &Principal::bootstrap_admin(), "retrypkg").await;
    busy.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "1"))
        .await
        .unwrap();
    let held = state_of(&w, d.id).await;
    assert_eq!(held.state, DecisionState::Scanning);
    assert_backoff(&w, held.not_before.unwrap(), 1);
    let events = retry_events(&busy, d.id).await;
    assert_eq!(events.len(), 1);
    let p = &events[0].payload;
    assert_eq!(p["retry"], 1, "{p}");
    assert_eq!(p["code"], "request.busy", "{p}");
    assert_eq!(p["state"], "scanning", "{p}");
    assert_eq!(p["transient"], true, "{p}");
    // Not yet due: the timer stands, no try is counted.
    busy.reevaluate_artifact(a.id).await.unwrap();
    assert_eq!(retry_events(&busy, d.id).await.len(), 1);
    assert_eq!(state_of(&w, d.id).await.not_before, held.not_before);
    // Due: the second try fails too and backs off to 1 min.
    w.clock.set(held.not_before.unwrap());
    assert_eq!(busy.release_due_holds(100).await.unwrap(), 1);
    let again = state_of(&w, d.id).await;
    assert_eq!(again.state, DecisionState::Scanning);
    assert_backoff(&w, again.not_before.unwrap(), 2);
    assert_eq!(retry_events(&busy, d.id).await.len(), 2);
    // The machine recovers: the next try publishes.
    w.clock.set(again.not_before.unwrap());
    let ok = w.lc.clone().decide_runner(Arc::new(Allows));
    ok.reevaluate_artifact(a.id).await.unwrap();
    let done = state_of(&w, d.id).await;
    assert_eq!(done.state, DecisionState::Published);
    assert_eq!(done.not_before, None);
}

/// Review F7: a published file whose script now fails stays served
/// (AD-65), and the failing judgement is recorded once per new policy
/// revision or verdict as `policy.evaluation_failed`, naming its code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_served_file_whose_script_fails_stays_and_is_recorded() {
    let w = world().await;
    let repo = second_repo(&w, "served").await;
    put_set(
        &w,
        &repo,
        "api = 1\n[decide]\nscript = \"policy(api = 1)\"\n",
    )
    .await;
    let ok = w.lc.clone().decide_runner(Arc::new(Allows));
    let (d, a) = stage_as(&w, &repo, &Principal::bootstrap_admin(), "servedpkg").await;
    ok.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "1"))
        .await
        .unwrap();
    assert_eq!(state_of(&w, d.id).await.state, DecisionState::Published);
    for (n, (code, transient)) in [("ext.script_error", false), ("request.busy", true)]
        .into_iter()
        .enumerate()
    {
        let lc = faulty(&w, code, transient);
        // A new revision (another script) re-evaluates the file.
        put_set(
            &w,
            &repo,
            &format!("api = 1\n[decide]\nscript = \"policy(api = 1)\\n# {n}\"\n"),
        )
        .await;
        lc.reevaluate_repo(repo.id).await.unwrap();
        // A sweep with nothing new records nothing more.
        lc.reevaluate_repo(repo.id).await.unwrap();
        let now = state_of(&w, d.id).await;
        assert_eq!(now.state, DecisionState::Published, "{code}");
        let events = retry_events(&lc, d.id).await;
        assert_eq!(events.len(), n + 1, "{code}: {events:?}");
        let p = &events[n].payload;
        assert_eq!(p["state"], "published", "{p}");
        assert_eq!(p["code"], code, "{p}");
        assert_eq!(p["transient"], transient, "{p}");
        assert_eq!(p["policy_revision"], now.policy_revision.as_str(), "{p}");
        assert_eq!(p["problem"], "decide: it failed", "{p}");
    }
    assert!(
        w.lc.store()
            .events_after(0, 1000, Some(repo.id), None)
            .await
            .unwrap()
            .iter()
            .all(|e| e.event_type != "decision.quarantined"),
        "the file stays served"
    );
}

/// Review B6, I5: while the script cannot run for the machine's reason
/// (a full pool, a wall clock), an approval is answered `request.busy`
/// (503, retry), not the 409 a failing script gets; neither publishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approval_during_a_machine_fault_is_busy_not_blocked() {
    let w = world().await;
    let repo = second_repo(&w, "busy").await;
    put_set(
        &w,
        &repo,
        "api = 1\n[decide]\nscript = \"policy(api = 1)\"\n",
    )
    .await;
    let fault = |code: &str, transient| {
        w.lc.clone()
            .decide_runner(Arc::new(Faulty(registry_lifecycle::policy::ScriptFault {
                code: code.into(),
                message: "decide: it failed".into(),
                transient,
            })))
    };
    // Held for review by the operator's fault (a machine fault would
    // retry first, review F6).
    let lc = fault("ext.script_error", false);
    let (d, a) = stage_as(&w, &repo, &Principal::bootstrap_admin(), "busypkg").await;
    lc.record_verdict(None, verdict_of(a.digest, "clean", json!([]), "1"))
        .await
        .unwrap();
    let held = state_of(&w, d.id).await;
    assert_eq!(held.state, DecisionState::AwaitingReview);
    let u1 = Principal::user("u1", None);
    for (lc, want) in [
        (fault("request.busy", true), RegistryCode::RequestBusy),
        (fault("ext.limit_exceeded", true), RegistryCode::RequestBusy),
        (
            fault("ext.script_error", false),
            RegistryCode::PolicyApprovalBlocked,
        ),
    ] {
        let e = lc
            .review(&u1, d.id, true, held.revision, None, &[])
            .await
            .unwrap_err();
        assert_eq!(e.code, want, "{e:?}");
        let detail = e.detail.as_ref().unwrap();
        assert_eq!(detail["outcome"], "failed");
        // Review F8 (owner decision): the caller gets the code, never the
        // script's raw error.
        assert!(detail.get("code").is_some(), "{detail}");
        assert!(detail.get("problem").is_none(), "{detail}");
        assert!(!e.message.contains("it failed"), "{e:?}");
        assert_eq!(
            state_of(&w, d.id).await.state,
            DecisionState::AwaitingReview
        );
    }
}

/// A `decide()` runner that allows every file and keeps each `ctx` it
/// was given.
#[derive(Default)]
struct Records(std::sync::Mutex<Vec<serde_json::Value>>);

impl registry_lifecycle::policy::DecideRunner for Records {
    fn check<'a>(
        &'a self,
        _: &'a str,
    ) -> registry_lifecycle::policy::BoxFuture<
        'a,
        Result<i64, registry_lifecycle::policy::CheckError>,
    > {
        Box::pin(async { Ok(1) })
    }

    fn decide<'a>(
        &'a self,
        _: &'a registry_lifecycle::policy::DecideScript,
        ctx: serde_json::Value,
    ) -> registry_lifecycle::policy::BoxFuture<
        'a,
        Result<registry_lifecycle::policy::ScriptAnswer, registry_lifecycle::policy::ScriptFault>,
    > {
        self.0.lock().unwrap().push(ctx);
        Box::pin(async { Ok(registry_lifecycle::policy::ScriptAnswer::Allow) })
    }
}

/// Stories 3.3 and 4.4 together: once an exemption takes a denied
/// finding out of the declarative steps, the `decide()` script runs and
/// its `ctx.exemptions` shows that exemption (policy-api-v1 `ctx`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decide_script_sees_the_active_exemptions() {
    let w = world().await;
    let repo = second_repo(&w, "exempt-ctx").await;
    let admin = Principal::bootstrap_admin();
    let seen = Arc::new(Records::default());
    let lc = w.lc.clone().decide_runner(seen.clone());
    let (d, a) = stage_as(&w, &repo, &admin, "pkg").await;
    lc.record_verdict(None, verdict_of(a.digest, "findings", vuln_v1(), "1"))
        .await
        .unwrap();
    assert_eq!(state_of(&w, d.id).await.state, DecisionState::Published);
    put_set(
        &w,
        &repo,
        "api = 1\n[deny]\nfindings = [\"V-1\"]\n[decide]\nscript = \"policy(api = 1)\"\n",
    )
    .await;
    lc.reevaluate_repo(repo.id).await.unwrap();
    assert_eq!(
        state_of(&w, d.id).await.reason.as_deref(),
        Some("policy.denied_finding")
    );
    assert!(
        seen.0.lock().unwrap().is_empty(),
        "a denial stands without the script"
    );
    lc.grant_exemption(
        &admin,
        &repo,
        registry_lifecycle::NewExemption {
            digest: a.digest,
            finding: "V-1".into(),
            adapter: None,
            reason: "not reachable".into(),
            expires_in: 86_400_000,
        },
    )
    .await
    .unwrap();
    let ctx = seen.0.lock().unwrap().last().cloned().expect("decide ran");
    assert_eq!(
        ctx["exemptions"],
        json!([{ "id": "V-1", "adapter": "a", "kind": "vuln" }]),
        "{ctx}"
    );
}

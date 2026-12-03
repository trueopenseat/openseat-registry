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
                },
                &blob,
                json!({}),
                Source::Upload,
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
                    save_policy(&w, &text, &mut set_revision).await;
                }
                6 | 7 => {
                    let cur = w.lc.store().decision(id).await.unwrap().unwrap();
                    let who = r.pick(&people).clone();
                    let approve = r.below(4) != 0;
                    log.push(format!("review {approve} by {:?} in {}", who.id, cur.state));
                    match w.lc.review(&who, id, approve, cur.revision, None).await {
                        Ok(_) => assert_eq!(cur.state, DecisionState::AwaitingReview),
                        Err(e) => assert!(
                            [
                                RegistryCode::LifecycleInvalidTransition,
                                RegistryCode::PolicyApprovalBlocked,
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
                    // Every adapter the policy requires had answered.
                    let set = w.lc.effective(&w.repo).await.unwrap().set;
                    let verdicts = w.lc.store().verdicts_for_digest(a.digest).await.unwrap();
                    for req in w.lc.required_in(&set, MEDIA) {
                        assert!(
                            verdicts
                                .iter()
                                .any(|v| v.adapter == req.name && v.status == "completed"),
                            "seed {seed} step {step}: published without {}\n{log:#?}",
                            req.name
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

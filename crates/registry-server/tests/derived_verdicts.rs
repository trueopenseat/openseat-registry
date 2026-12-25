//! A built binary is published on its source's decision, with no scan of
//! its own (OQ-21), but never against what the installation already knows of
//! its bytes: the stored verdicts are judged under the target repository's
//! own policy before it is published and compared again in the commit. On
//! SQLite and Postgres (`REGISTRY_TEST_POSTGRES_URL`), what is served read
//! over HTTP. The last test holds the other ways into a repository to the
//! same: an upload, a resumed upload and a proxied file of known bytes.

#![cfg(feature = "test-fixtures")]

mod common;

use bytes::Bytes;
use common::build::TARGET;
use common::cran_upstream::CranUpstream;
use common::sched::{self, BIN_MT, SRC, binary_path};
use common::{Backend, Reg, backends};
use registry_blob::{BlobStore, bytes_stream};
use registry_eco_r::fixture::{binary_package, source_package};
use registry_lifecycle::policy::{
    BoxFuture, CheckError, DecideRunner, DecideScript, ScriptAnswer, ScriptFault,
};
use registry_lifecycle::{Lifecycle, NewArtifact, NewVerdict, ScannerReg, Source, Staged};
use registry_runner::fake::FakeEngine;
use registry_store::{Decision, LifecycleRepo, OrgRepo, Outbox, RepositoryRepo, SqlStore};
use registry_types::time::{Clock, OffsetClock};
use registry_types::{DecisionState, Digest, Millis, Principal, Transition};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

const DENY_CRITICAL: &str =
    "api = 1\nrequired_adapters = [\"osv\"]\n[vulnerabilities]\ndeny_at = \"critical\"\n";
/// Longer than the pause between two passes of the scheduler's sweep.
const PASS_MS: i64 = 2 * 3_600_000;

/// Runs between what a writer read and its commit; `None`: no more.
type Hook = Box<dyn FnMut() -> Option<BoxFuture<'static, ()>> + Send>;

/// A clock that runs `hook` inside each reading: a writer reads it between
/// what it judges by and its commit.
struct HookClock {
    inner: Arc<OffsetClock>,
    hook: Mutex<Hook>,
}

impl Clock for HookClock {
    fn now(&self) -> Millis {
        let hook = (self.hook.lock().unwrap())();
        if let Some(f) = hook {
            tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f));
        }
        self.inner.now()
    }
}

/// One hosted repository `one` with the published source `appr` 1.0, and a
/// binary of it that is not staged yet.
struct World {
    reg: Reg,
    clock: Arc<OffsetClock>,
    source: Decision,
    bytes: Vec<u8>,
}

impl World {
    async fn new(b: Backend) -> World {
        let (reg, clock) = sched::start(b, &["4.5"], r#"policy = ["hosted"]"#, "", None).await;
        sched::hosted(&reg, "one").await;
        let source = source_in(&reg, "one").await;
        World {
            reg,
            clock,
            source,
            bytes: binary_package("appr", "1.0", "4.5.1"),
        }
    }

    fn digest(&self) -> Digest {
        digest_of(&self.bytes)
    }

    fn store(&self) -> SqlStore {
        self.reg.state().store.clone()
    }

    async fn staged(&self, source: &Decision) -> Decision {
        self.staged_bytes(source, &self.bytes).await
    }

    /// `bytes` staged as a binary of `source`, in its repository, not
    /// published.
    async fn staged_bytes(&self, source: &Decision, bytes: &[u8]) -> Decision {
        let state = self.reg.state();
        let repo = state
            .store
            .repository(source.repo_id)
            .await
            .unwrap()
            .unwrap();
        let a = artifact("1.0", &binary_file(), BIN_MT);
        let blob = promoted(&self.reg, bytes).await;
        let staged = state
            .lifecycle()
            .stage_derived(&Principal::system(), &repo, a, &blob, json!({}), source.id)
            .await
            .unwrap();
        match staged {
            Staged::New(d, _) => d,
            Staged::Existing(d) => panic!("already there: {d:?}"),
        }
    }

    /// Publishes `d` as the builds do; the decision it ends as.
    async fn publish(&self, d: &Decision) -> Decision {
        self.publish_with(self.reg.state().lifecycle(), d).await
    }

    async fn publish_with(&self, lc: &Lifecycle<SqlStore>, d: &Decision) -> Decision {
        let repo = lc.store().repository(d.repo_id).await.unwrap().unwrap();
        lc.publish_derived(&repo, d).await.unwrap();
        self.now(d).await
    }

    /// The build's reuse of a key: ingests the binary for `d`'s repository.
    async fn reused(&self, source: &Decision) -> Decision {
        let state = self.reg.state();
        let repo = state
            .store
            .repository(source.repo_id)
            .await
            .unwrap()
            .unwrap();
        state
            .repos
            .ingest_derived(
                &repo,
                source,
                self.digest(),
                ("appr", "1.0", &binary_file()),
            )
            .await
            .unwrap()
    }

    async fn now(&self, d: &Decision) -> Decision {
        self.store().decision(d.id).await.unwrap().unwrap()
    }

    async fn status(&self, repo: &str) -> StatusCode {
        self.reg
            .get(&binary_path(repo, "4.5", "appr", "1.0"))
            .await
            .status
    }

    /// `d` never entered membership, and its path serves no bytes.
    async fn never_served(&self, repo: &str, d: &Decision) {
        let entered = self.store().memberships_of_decision(d.id).await.unwrap();
        assert!(entered.is_empty(), "never a member: {d:?}");
        assert_ne!(self.status(repo).await, StatusCode::OK, "{d:?}");
    }

    async fn verdict(&self, v: NewVerdict) {
        self.reg
            .state()
            .lifecycle()
            .record_verdict(None, v)
            .await
            .unwrap();
    }

    async fn exempt(&self, repo: &str) -> String {
        let r = self
            .reg
            .post(
                &format!("/api/v1/orgs/default/repos/{repo}/exemptions"),
                json!({ "digest": self.digest().to_string(), "finding": "MAL-1",
                        "reason": "a false positive", "expires_in": "7d" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        r.json()["id"].as_str().unwrap().to_owned()
    }

    /// The server's own lifecycle, but `hook` runs once, between its reads
    /// and its commit.
    fn interrupted(&self, hook: BoxFuture<'static, ()>) -> Lifecycle<SqlStore> {
        let mut hook = Some(hook);
        self.hooked(Box::new(move || hook.take()))
    }

    fn hooked(&self, hook: Hook) -> Lifecycle<SqlStore> {
        let scanners = self.reg.state().lifecycle().scanners().to_vec();
        let clock = HookClock {
            inner: self.clock.clone(),
            hook: Mutex::new(hook),
        };
        Lifecycle::new(self.store(), blobs(&self.reg), scanners, Arc::new(clock))
    }

    async fn stop(self) {
        self.reg.stop().await;
    }
}

fn blobs(reg: &Reg) -> BlobStore {
    BlobStore::local(&reg.blob_dir()).unwrap()
}

async fn promoted(reg: &Reg, bytes: &[u8]) -> registry_blob::PromotedBlob {
    let blobs = blobs(reg);
    let st = blobs
        .stage(bytes_stream(Bytes::copy_from_slice(bytes)), 1 << 24)
        .await
        .unwrap();
    blobs.promote(st, None).await.unwrap()
}

fn binary_file() -> String {
    format!("{TARGET}/4.5/appr_1.0.tar.gz")
}

fn artifact(version: &str, filename: &str, media_type: &str) -> NewArtifact {
    NewArtifact {
        repo_type: "cran".into(),
        package: "appr".into(),
        version: version.into(),
        filename: filename.into(),
        media_type: media_type.into(),
        purl: format!("pkg:cran/appr@{version}"),
        script_digest: None,
    }
}

/// The source `appr` 1.0 published in `repo`.
async fn source_in(reg: &Reg, repo: &str) -> Decision {
    let bytes = source_package("appr", "1.0", "");
    let id = sched::publish_bytes(reg, repo, "appr", "1.0", bytes).await;
    let store = &reg.state().store;
    store.decision(id.parse().unwrap()).await.unwrap().unwrap()
}

fn verdict(digest: Digest, adapter: &str, word: &str, finding: Option<Value>) -> NewVerdict {
    NewVerdict {
        digest,
        adapter: adapter.into(),
        adapter_version: "t".into(),
        db_epoch: "e1".into(),
        status: "completed".into(),
        verdict: word.into(),
        envelope: json!({ "findings": finding.into_iter().collect::<Vec<_>>() }),
    }
}

fn malicious(digest: Digest, adapter: &str) -> NewVerdict {
    let f = json!({ "id": "MAL-1", "kind": "malware", "severity": "critical" });
    verdict(digest, adapter, "malicious", Some(f))
}

fn critical(digest: Digest) -> NewVerdict {
    let f = json!({ "id": "CVE-1", "kind": "vuln", "severity": "critical" });
    verdict(digest, "osv", "findings", Some(f))
}

fn digest_of(bytes: &[u8]) -> Digest {
    Digest::from_hex(&common::sha256_hex(bytes)).unwrap()
}

async fn policy(reg: &Reg, repo: &str, toml: &str) {
    let r = reg
        .send(
            reg.http
                .put(format!(
                    "{}/api/v1/orgs/default/repos/{repo}/policy",
                    reg.base
                ))
                .bearer_auth(&reg.token)
                .header("content-type", "application/toml")
                .body(toml.to_owned()),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.json());
}

/// The stored policy of every repository no longer parses.
async fn break_policies(reg: &Reg) {
    let mut db = common::writable_db(reg).await;
    let n = sqlx::query("UPDATE policy_sets SET source = 'api = 99'")
        .execute(&mut db)
        .await
        .unwrap();
    assert!(n.rows_affected() > 0);
}

/// Two hosted repositories hold one source. The binary built for the first
/// is found malicious; when the second publishes the source, the planner
/// reuses the built key, and the binary is quarantined there, not served.
#[tokio::test(flavor = "multi_thread")]
async fn a_reused_build_known_as_malicious_is_never_served() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], r#"policy = ["hosted"]"#, "", None).await;
        sched::hosted(&reg, "one").await;
        sched::hosted(&reg, "two").await;
        source_in(&reg, "one").await;
        sched::quiet(&reg).await;
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        sched::run_one(&reg, &runner).await;
        reg.settle().await;
        let served = reg.get(&binary_path("one", "4.5", "appr", "1.0")).await;
        assert_eq!(served.status, StatusCode::OK);
        let digest = digest_of(&served.body);
        reg.state()
            .lifecycle()
            .record_verdict(None, malicious(digest, "osv"))
            .await
            .unwrap();
        let r = reg.get(&binary_path("one", "4.5", "appr", "1.0")).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);

        source_in(&reg, "two").await;
        sched::quiet(&reg).await;
        reg.settle().await;
        let r = reg.get(&binary_path("two", "4.5", "appr", "1.0")).await;
        assert_ne!(r.status, StatusCode::OK, "{b:?}");
        let held = reg.state().store.current_for_digest(digest).await.unwrap();
        let states: Vec<_> = held
            .iter()
            .map(|(d, _)| (d.state, d.reason.as_deref()))
            .collect();
        assert_eq!(
            states,
            [(DecisionState::Quarantined, Some("policy.malicious")); 2],
            "{b:?}: the second repository says why it does not serve it"
        );
        reg.stop().await;
    }
}

/// A binary with no stored verdict rests on its source's decision (OQ-21):
/// published at once with no scan, although a required scanner covers its
/// media type, and with no policy asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_binary_nothing_is_known_of_rests_on_its_source() {
    for b in backends() {
        let w = World::new(b).await;
        policy(&w.reg, "one", DENY_CRITICAL).await;
        break_policies(&w.reg).await;
        let d = w.publish(&w.staged(&w.source).await).await;
        assert_eq!(d.state, DecisionState::Published, "{b:?}");
        assert_eq!(d.publish_basis.as_deref(), Some("derived"));
        assert_eq!(w.status("one").await, StatusCode::OK);
        let digest = w.digest().to_string();
        let scans = w.reg.jobs("scan").await;
        assert!(
            !scans.iter().any(|j| j.to_string().contains(&digest)),
            "no scan is asked for: {scans:#?}"
        );
        w.stop().await;
    }
}

/// The stored findings are judged by the policy of the repository the
/// binary is published in: denied where critical ones are denied, served
/// and flagged where they are not. It waits out no `min_age`, nor for the
/// review its source had.
#[tokio::test(flavor = "multi_thread")]
async fn known_findings_are_judged_by_the_target_repositorys_policy() {
    for b in backends() {
        let w = World::new(b).await;
        sched::hosted(&w.reg, "two").await;
        let other = source_in(&w.reg, "two").await;
        w.verdict(critical(w.digest())).await;
        policy(&w.reg, "one", DENY_CRITICAL).await;
        policy(
            &w.reg,
            "two",
            "api = 1\nrequired_adapters = [\"osv\"]\nmin_age = \"7d\"\n[vulnerabilities]\ndeny_at = \"never\"\n[review]\npackages = [\"appr\"]\n",
        )
        .await;

        let d = w.publish(&w.staged(&w.source).await).await;
        assert_eq!(d.state, DecisionState::Quarantined, "{b:?}");
        w.never_served("one", &d).await;
        // Its key used again, it is the same decision.
        let again = w.reused(&w.source).await;
        assert_eq!((again.id, again.state), (d.id, DecisionState::Quarantined));
        assert_eq!(d.reason.as_deref(), Some("policy.denied_finding"));

        let d = w.publish(&w.staged(&other).await).await;
        assert_eq!(d.state, DecisionState::Published, "{b:?}: {d:?}");
        assert_eq!(d.publish_basis.as_deref(), Some("derived"));
        assert_eq!(d.published_required, Some(vec!["osv".to_owned()]));
        assert!(d.flagged, "what is known of it is shown");
        assert_eq!(w.status("two").await, StatusCode::OK);
        // The policy that denied it allows it now: released, as any file.
        policy(
            &w.reg,
            "one",
            "api = 1\nrequired_adapters = [\"osv\"]\n[vulnerabilities]\ndeny_at = \"never\"\n",
        )
        .await;
        w.reg.wait_state(&again.id.to_string(), "published").await;
        assert_eq!(
            w.now(&again).await.publish_basis.as_deref(),
            Some("derived")
        );
        assert_eq!(w.status("one").await, StatusCode::OK);
        w.stop().await;
    }
}

/// `osv` and `second`, both required for binaries and sources.
fn two_scanners() -> Vec<ScannerReg> {
    ["osv", "second"]
        .map(|name| ScannerReg {
            name: name.into(),
            required: true,
            media_types: vec![BIN_MT.into(), SRC.into()],
            version: "t".into(),
            timeout_ms: 60_000,
            ..ScannerReg::default()
        })
        .into()
}

/// Failed closed for want of a verdict (a rescan of `second` ended with
/// stale answers), a binary waits for every required adapter: a clean
/// verdict of the other releases it neither by itself nor by a clear.
#[tokio::test(flavor = "multi_thread")]
async fn a_binary_that_failed_closed_waits_for_every_adapter() {
    for b in backends() {
        let w = World::new(b).await;
        let lc = Lifecycle::new(w.store(), blobs(&w.reg), two_scanners(), w.clock.clone());
        let d = w.publish_with(&lc, &w.staged(&w.source).await).await;
        let clean = |adapter: &str, epoch: &str| NewVerdict {
            db_epoch: epoch.into(),
            ..verdict(w.digest(), adapter, "clean", None)
        };
        lc.record_verdict(None, clean("osv", "e1")).await.unwrap();
        let mut ob = Outbox::new();
        ob.trust(registry_store::TrustWrite::Scanner {
            state: registry_store::ScannerState {
                name: "second".into(),
                version: "t".into(),
                db_epoch: "e9".into(),
                announced_at: 1,
                announced_by_kind: "system".into(),
                announced_by_id: None,
            },
            expected: None,
        });
        w.store().write_outbox(ob, w.clock.now()).await.unwrap();
        lc.scan_stale_for(w.digest(), "second").await.unwrap();
        let d = w.now(&d).await;
        assert_eq!(d.state, DecisionState::Quarantined);
        assert_eq!(d.reason.as_deref(), Some("lifecycle.scanner_unavailable"));

        // Of osv's announced data, which outranks its first verdict.
        let epochs = lc.epochs().await.unwrap();
        let mut again = clean("osv", "e2");
        if let Some((version, epoch)) = epochs.get("osv") {
            (again.adapter_version, again.db_epoch) = (version.clone(), epoch.clone());
        }
        lc.record_verdict(None, again).await.unwrap();
        let d = w.now(&d).await;
        assert_eq!(
            d.state,
            DecisionState::Quarantined,
            "{b:?}: `second` never answered"
        );
        let p = Principal::bootstrap_admin();
        let e = lc
            .transition(&p, d.id, Transition::Clear, d.revision, None)
            .await
            .unwrap_err();
        assert_eq!(e.detail.unwrap()["reason"], "scanner_unavailable", "{b:?}");
        assert_ne!(w.status("one").await, StatusCode::OK);

        lc.record_verdict(None, clean("second", "e9"))
            .await
            .unwrap();
        let d = w.now(&d).await;
        assert_eq!(d.state, DecisionState::Published, "{b:?}: {d:?}");
        assert_eq!(d.publish_basis.as_deref(), Some("derived"));
        assert_eq!(w.status("one").await, StatusCode::OK);
        drop(lc);
        w.stop().await;
    }
}

/// Of two required adapters only one ever saw the bytes: its verdict
/// decides, before and after the binary is published. The other is not
/// waited for, as no scan of a derived file is asked for.
#[tokio::test(flavor = "multi_thread")]
async fn one_required_adapter_that_answered_is_enough_to_deny() {
    for b in backends() {
        let w = World::new(b).await;
        sched::hosted(&w.reg, "two").await;
        let other = source_in(&w.reg, "two").await;
        let lc = Lifecycle::new(w.store(), blobs(&w.reg), two_scanners(), w.clock.clone());
        // Published first: the verdict of one quarantines it.
        let d = w.publish_with(&lc, &w.staged(&w.source).await).await;
        assert_eq!(d.state, DecisionState::Published);
        lc.record_verdict(None, malicious(w.digest(), "second"))
            .await
            .unwrap();
        assert_eq!(
            w.now(&d).await.state,
            DecisionState::Quarantined,
            "{b:?}: afterwards"
        );
        // Known first: never published.
        let d = w.publish_with(&lc, &w.staged(&other).await).await;
        assert_eq!(d.state, DecisionState::Quarantined, "{b:?}: before");
        assert_eq!(d.reason.as_deref(), Some("policy.malicious"));
        w.never_served("two", &d).await;
        drop(lc);
        w.stop().await;
    }
}

/// A verdict recorded after the bytes were judged and before the commit:
/// the commit is refused and they are judged again. Nothing else would, for
/// an evaluation of the digest does not look at a `staged` decision.
#[tokio::test(flavor = "multi_thread")]
async fn a_verdict_between_the_judgement_and_the_commit_is_judged() {
    for b in backends() {
        let w = World::new(b).await;
        let d = w.staged(&w.source).await;
        let (state, digest) = (w.reg.state(), w.digest());
        let lc = w.interrupted(Box::pin(async move {
            let out = state
                .lifecycle()
                .record_verdict(None, malicious(digest, "osv"))
                .await
                .unwrap();
            assert!(out.is_empty(), "no decision to move yet: {out:?}");
        }));
        let d = w.publish_with(&lc, &d).await;
        assert_eq!(d.state, DecisionState::Quarantined, "{b:?}");
        w.never_served("one", &d).await;
        drop(lc);
        w.stop().await;
    }
}

/// Verdicts that never stop arriving: the attempts are bounded, and it ends
/// `staged`, not served, for the next try to publish.
#[tokio::test(flavor = "multi_thread")]
async fn a_judgement_that_never_holds_ends_unpublished() {
    for b in backends() {
        let w = World::new(b).await;
        let d = w.staged(&w.source).await;
        let (state, digest) = (w.reg.state(), w.digest());
        let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n = tries.clone();
        let lc = w.hooked(Box::new(move || {
            let n = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let state = state.clone();
            Some(Box::pin(async move {
                let mut v = verdict(digest, "osv", "clean", None);
                v.db_epoch = format!("e{n}");
                state.lifecycle().record_verdict(None, v).await.unwrap();
            }))
        }));
        let repo = w.store().repository(d.repo_id).await.unwrap().unwrap();
        let e = lc.publish_derived(&repo, &d).await.unwrap_err();
        assert_eq!(e.code, registry_types::RegistryCode::ConflictRevision);
        assert!(
            tries.load(std::sync::atomic::Ordering::SeqCst) > 1,
            "tried again"
        );
        let d = w.now(&d).await;
        assert_eq!(d.state, DecisionState::Staged, "{b:?}");
        w.never_served("one", &d).await;
        drop(lc);
        assert_eq!(w.reused(&w.source).await.state, DecisionState::Published);
        w.stop().await;
    }
}

/// The same for a policy saved in between that denies what the one before
/// it allowed.
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_between_the_judgement_and_the_commit_is_applied() {
    for b in backends() {
        let w = World::new(b).await;
        w.verdict(critical(w.digest())).await;
        let d = w.staged(&w.source).await;
        let (http, base, token) = (w.reg.http.clone(), w.reg.base.clone(), w.reg.token.clone());
        let lc = w.interrupted(Box::pin(async move {
            let r = http
                .put(format!("{base}/api/v1/orgs/default/repos/one/policy"))
                .bearer_auth(token)
                .header("content-type", "application/toml")
                .body(DENY_CRITICAL)
                .send()
                .await
                .unwrap();
            assert!(r.status().is_success());
        }));
        let d = w.publish_with(&lc, &d).await;
        assert_eq!(d.state, DecisionState::Quarantined, "{b:?}");
        w.never_served("one", &d).await;
        drop(lc);
        w.stop().await;
    }
}

/// The same for an exemption that ends in between.
#[tokio::test(flavor = "multi_thread")]
async fn an_exemption_ended_between_the_judgement_and_the_commit_is_gone() {
    for b in backends() {
        let w = World::new(b).await;
        w.verdict(malicious(w.digest(), "osv")).await;
        let d = w.staged(&w.source).await;
        let id = w.exempt("one").await;
        let (http, base, token) = (w.reg.http.clone(), w.reg.base.clone(), w.reg.token.clone());
        let lc = w.interrupted(Box::pin(async move {
            let url = format!("{base}/api/v1/orgs/default/repos/one/exemptions/{id}");
            let r = http.delete(url).bearer_auth(token).send().await.unwrap();
            assert!(r.status().is_success(), "{}", r.status());
        }));
        let d = w.publish_with(&lc, &d).await;
        assert_eq!(d.state, DecisionState::Quarantined, "{b:?}");
        w.never_served("one", &d).await;
        drop(lc);
        w.stop().await;
    }
}

/// An exemption of the finding publishes the binary, still `derived`: when
/// it was granted before, and when it releases the quarantine.
#[tokio::test(flavor = "multi_thread")]
async fn an_exemption_publishes_a_known_binary() {
    for b in backends() {
        let w = World::new(b).await;
        sched::hosted(&w.reg, "two").await;
        let other = source_in(&w.reg, "two").await;
        w.verdict(malicious(w.digest(), "osv")).await;
        let d = w.publish(&w.staged(&w.source).await).await;
        assert_eq!(d.state, DecisionState::Quarantined);
        w.exempt("one").await;
        w.reg.wait_state(&d.id.to_string(), "published").await;
        assert_eq!(w.now(&d).await.publish_basis.as_deref(), Some("derived"));
        assert_eq!(w.status("one").await, StatusCode::OK, "{b:?}");
        let d = w.staged(&other).await;
        w.exempt("two").await;
        let d = w.publish(&d).await;
        assert_eq!(d.state, DecisionState::Published, "{b:?}");
        assert_eq!(d.publish_basis.as_deref(), Some("derived"));
        // It expires: judged again as any published file is.
        w.clock.set(w.clock.now() + 8 * sched::DAY_MS);
        w.reg.wait_state(&d.id.to_string(), "quarantined").await;
        w.stop().await;
    }
}

/// A policy that cannot be read judges nothing: known bytes are held for a
/// person, as an upload is, whatever the verdict says.
#[tokio::test(flavor = "multi_thread")]
async fn known_bytes_under_an_unreadable_policy_are_held() {
    for b in backends() {
        let w = World::new(b).await;
        w.verdict(verdict(w.digest(), "osv", "clean", None)).await;
        policy(&w.reg, "one", DENY_CRITICAL).await;
        break_policies(&w.reg).await;
        let d = w.publish(&w.staged(&w.source).await).await;
        assert_eq!(d.state, DecisionState::AwaitingReview, "{b:?}");
        assert_eq!(d.reason.as_deref(), Some("policy.evaluation_failed"));
        w.never_served("one", &d).await;
        w.stop().await;
    }
}

/// A `[decide]` runner that answers what it was last told.
struct Told(Mutex<Result<ScriptAnswer, ScriptFault>>);

impl DecideRunner for Told {
    fn check<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<i64, CheckError>> {
        Box::pin(async { Ok(1) })
    }
    fn decide<'a>(
        &'a self,
        _: &'a DecideScript,
        _: Value,
    ) -> BoxFuture<'a, Result<ScriptAnswer, ScriptFault>> {
        Box::pin(async { self.0.lock().unwrap().clone() })
    }
}

/// A `decide()` that fails, or asks for a review, holds known bytes for one;
/// one that denies them quarantines them; one that found the machine busy leaves them `scanning`, not served, to be judged again
/// later, which publishes them once it answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_decide_that_fails_or_is_busy_never_publishes_known_bytes() {
    for b in backends() {
        let fault = |code: &str, transient| {
            Err(ScriptFault {
                code: code.into(),
                message: "told to".into(),
                transient,
            })
        };
        for (answer, state) in [
            (Ok(ScriptAnswer::NeedsReview), DecisionState::AwaitingReview),
            (Ok(ScriptAnswer::Deny), DecisionState::Quarantined),
            (
                fault("ext.script_error", false),
                DecisionState::AwaitingReview,
            ),
            (fault("request.busy", true), DecisionState::Scanning),
        ] {
            let w = World::new(b).await;
            w.verdict(verdict(w.digest(), "osv", "clean", None)).await;
            policy(
                &w.reg,
                "one",
                "api = 1\n[decide]\nscript = '''\npolicy(api = 1)\n\ndef decide(ctx):\n    return allow\n'''\n",
            )
            .await;
            let told = Arc::new(Told(Mutex::new(answer.clone())));
            let scanners = w.reg.state().lifecycle().scanners().to_vec();
            let lc = Lifecycle::new(w.store(), blobs(&w.reg), scanners, w.clock.clone())
                .decide_runner(told.clone());
            let d = w.publish_with(&lc, &w.staged(&w.source).await).await;
            assert_eq!(d.state, state, "{b:?} {answer:?}");
            w.never_served("one", &d).await;
            if state == DecisionState::Scanning {
                assert!(d.not_before.is_some(), "a retry is timed: {d:?}");
                *told.0.lock().unwrap() = Ok(ScriptAnswer::Allow);
                lc.reevaluate_artifact(d.artifact_id).await.unwrap();
                let d = w.now(&d).await;
                assert_eq!(d.state, DecisionState::Published, "{b:?}");
                assert_eq!(d.publish_basis.as_deref(), Some("derived"));
                assert_eq!(w.status("one").await, StatusCode::OK);
            }
            drop(lc);
            w.stop().await;
        }
    }
}

/// Known bytes with a finding that asks for a review wait for it; approved,
/// they are published, still `derived`.
#[tokio::test(flavor = "multi_thread")]
async fn a_finding_to_review_holds_known_bytes_until_approved() {
    for b in backends() {
        let w = World::new(b).await;
        // Findings that name none: a `policy` finding (review F33).
        w.verdict(verdict(w.digest(), "osv", "findings", None))
            .await;
        let d = w.publish(&w.staged(&w.source).await).await;
        assert_eq!(d.state, DecisionState::AwaitingReview, "{b:?}");
        w.never_served("one", &d).await;
        let r = w.reg.transition(&d.id.to_string(), "approve").await;
        let d = w.now(&d).await;
        assert_eq!(d.state, DecisionState::Published, "{b:?}: {}", r.json());
        assert_eq!(d.publish_basis.as_deref(), Some("derived"));
        assert_eq!(d.published_required, Some(vec!["osv".to_owned()]));
        assert_eq!(w.status("one").await, StatusCode::OK);
        w.stop().await;
    }
}

/// A person approves, quarantines and clears a binary only one of two
/// required adapters ever saw, by the verdict there is. It stays `derived`.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_decides_on_a_binary_one_adapter_knows() {
    for b in backends() {
        let w = World::new(b).await;
        let lc = Lifecycle::new(w.store(), blobs(&w.reg), two_scanners(), w.clock.clone());
        w.verdict(verdict(w.digest(), "second", "findings", None))
            .await;
        let d = w.publish_with(&lc, &w.staged(&w.source).await).await;
        assert_eq!(d.state, DecisionState::AwaitingReview, "{b:?}");
        let p = Principal::bootstrap_admin();
        let d = lc
            .review(&p, d.id, true, d.revision, None, &[])
            .await
            .unwrap();
        let derived = (Some("derived"), Some(vec!["second".to_owned()]));
        let basis = |d: &Decision| {
            assert_eq!(d.state, DecisionState::Published, "{b:?}");
            assert_eq!(
                (d.publish_basis.as_deref(), d.published_required.clone()),
                derived,
                "{b:?}"
            );
        };
        basis(&w.now(&d).await);
        let d = lc
            .transition(&p, d.id, Transition::Quarantine, d.revision, None)
            .await
            .unwrap();
        lc.transition(&p, d.id, Transition::Clear, d.revision, None)
            .await
            .unwrap();
        let d = w.now(&d).await;
        assert_eq!(d.state, DecisionState::Published, "{b:?}");
        assert_eq!(d.publish_basis.as_deref(), Some("derived"));
        assert_eq!(w.status("one").await, StatusCode::OK);
        drop(lc);
        w.stop().await;
    }
}

/// A script that would take a published file back says so before it is
/// published. (The binary here has no facts; its source does, and stays.)
#[tokio::test(flavor = "multi_thread")]
async fn a_decide_that_denies_published_files_is_asked_first() {
    for b in backends() {
        let w = World::new(b).await;
        w.verdict(verdict(w.digest(), "osv", "clean", None)).await;
        policy(
            &w.reg,
            "one",
            "api = 1\n[decide]\nscript = '''\npolicy(api = 1)\n\ndef decide(ctx):\n    return deny if ctx[\"published\"] and not ctx[\"facts\"] else allow\n'''\n",
        )
        .await;
        let d = w.publish(&w.staged(&w.source).await).await;
        assert_eq!(d.state, DecisionState::Quarantined, "{b:?}");
        w.never_served("one", &d).await;
        // Judged again, it stays: it would be taken back at once.
        let state = w.reg.state();
        state
            .lifecycle()
            .reevaluate_artifact(d.artifact_id)
            .await
            .unwrap();
        drop(state);
        let d = w.now(&d).await;
        assert_eq!(d.state, DecisionState::Quarantined, "{b:?}");
        w.never_served("one", &d).await;
        w.stop().await;
    }
}

/// A publication cut off after the binary was staged is taken up by the
/// next reuse of its key, which judges what became known in between.
#[tokio::test(flavor = "multi_thread")]
async fn a_resumed_binary_is_judged() {
    for b in backends() {
        let w = World::new(b).await;
        let d = w.staged(&w.source).await;
        w.verdict(malicious(w.digest(), "osv")).await;
        assert_eq!(w.now(&d).await.state, DecisionState::Staged);
        let again = w.reused(&w.source).await;
        assert_eq!(again.id, d.id);
        assert_eq!(again.state, DecisionState::Quarantined, "{b:?}");
        w.never_served("one", &again).await;
        w.stop().await;
    }
}

/// A binary left `staged`, which the planner takes as there, is published by
/// the scheduler's sweep.
#[tokio::test(flavor = "multi_thread")]
async fn a_binary_left_staged_is_taken_up_by_the_sweep() {
    for b in backends() {
        let (reg, clock) = sched::start(b, &["4.5"], r#"policy = ["hosted"]"#, "", None).await;
        sched::hosted(&reg, "one").await;
        source_in(&reg, "one").await;
        sched::quiet(&reg).await;
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        sched::run_one(&reg, &runner).await;
        reg.settle().await;
        let path = binary_path("one", "4.5", "appr", "1.0");
        let served = reg.get(&path).await;
        assert_eq!(served.status, StatusCode::OK);
        let store = reg.state().store.clone();
        let digest = digest_of(&served.body);
        let d = store.current_for_digest(digest).await.unwrap()[0].0.clone();
        // As a crash between the two commits leaves it.
        {
            use sqlx::Connection;
            let mut db = common::writable_db(&reg).await;
            for sql in [
                "DELETE FROM membership WHERE decision_id = $1",
                "UPDATE decisions SET state = 'staged', publish_basis = NULL,
                    published_required = NULL WHERE id = $1",
            ] {
                sqlx::query(sql)
                    .bind(d.id.to_string())
                    .execute(&mut db)
                    .await
                    .unwrap();
            }
            db.close().await.unwrap();
        }
        assert_ne!(reg.get(&path).await.status, StatusCode::OK);
        clock.set(clock.now() + 3_600_000);
        reg.wait_state(&d.id.to_string(), "published").await;
        assert_eq!(reg.get(&path).await.body, served.body, "{b:?}");
        drop(store);
        reg.stop().await;
    }
}

/// An installation that serves such a binary already: the scheduler's sweep
/// judges it without anything else happening to its digest. One the policy
/// allows is judged once and stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_binary_published_before_its_verdict_was_judged_is_found() {
    for b in backends() {
        let w = World::new(b).await;
        sched::hosted(&w.reg, "two").await;
        let other = source_in(&w.reg, "two").await;
        let allowed = binary_package("appr", "1.0", "4.5.2");
        let bad = w.publish(&w.staged(&w.source).await).await;
        let good = w.publish(&w.staged_bytes(&other, &allowed).await).await;
        // What a release that did not ask left: the verdict is stored, and
        // no decision was judged by it.
        let now = w.clock.now();
        for v in [malicious(w.digest(), "osv"), critical(digest_of(&allowed))] {
            let v = registry_store::Verdict {
                id: registry_types::id::VerdictId::new(),
                created_at: now,
                digest: v.digest,
                adapter: v.adapter,
                adapter_version: v.adapter_version,
                db_epoch: v.db_epoch,
                status: v.status,
                verdict: v.verdict,
                job_id: None,
                envelope: v.envelope,
            };
            w.store()
                .record_verdict(&v, &[], Outbox::new(), now)
                .await
                .unwrap();
        }
        for repo in ["one", "two"] {
            assert_eq!(
                w.status(repo).await,
                StatusCode::OK,
                "{b:?}: as it was left"
            );
        }

        // The server's scheduler ran a pass at its start; the next is due.
        w.clock.set(w.clock.now() + PASS_MS);
        w.reg.wait_state(&bad.id.to_string(), "quarantined").await;
        assert_eq!(
            w.now(&bad).await.reason.as_deref(),
            Some("policy.malicious")
        );
        assert_eq!(w.status("one").await, StatusCode::FORBIDDEN, "{b:?}");
        let mut g = w.now(&good).await;
        for _ in 0..200 {
            if g.published_required.as_ref().is_some_and(|r| !r.is_empty()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            g = w.now(&good).await;
        }
        assert_eq!(g.published_required, Some(vec!["osv".to_owned()]));
        assert_eq!(g.state, DecisionState::Published);
        assert_eq!(g.publish_basis.as_deref(), Some("derived"));
        assert_eq!(w.status("two").await, StatusCode::OK, "{b:?}");
        w.stop().await;
    }
}

/// The other ways in evaluate the digest: an upload of known bytes, one cut
/// off after it was staged (sent again), and a proxied file.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_and_a_proxied_file_of_known_bytes_are_judged() {
    for b in backends() {
        let up = CranUpstream::start().await;
        let proxied = up.add_package("prox", "1.0", "");
        let w = World::new(b).await;
        let bytes = source_package("appr", "2.0", "");
        // Of the announced data: no scan is needed, and none outranks it.
        let epochs = w.reg.state().lifecycle().epochs().await.unwrap();
        let (adapter_version, db_epoch) = epochs["osv"].clone();
        for known in [&bytes, &proxied] {
            w.verdict(NewVerdict {
                adapter_version: adapter_version.clone(),
                db_epoch: db_epoch.clone(),
                ..malicious(digest_of(known), "osv")
            })
            .await;
        }
        let put = async |repo: &str| {
            let path = format!("/default/{repo}/src/contrib/appr_2.0.tar.gz");
            let r = w.reg.put(&path, bytes.clone(), &[]).await;
            let id = r.json()["decision_id"].as_str().unwrap().to_owned();
            w.reg.wait_state(&id, "quarantined").await;
            assert_ne!(
                w.reg.get(&path).await.status,
                StatusCode::OK,
                "{b:?} {repo}"
            );
            id
        };
        put("one").await;

        // Staged, then cut off: sent again, it goes on, and is judged.
        sched::hosted(&w.reg, "two").await;
        let store = w.store();
        let org = store.org_by_name("default").await.unwrap().unwrap();
        let two = store.repository_by_name(org.id, "two").await.unwrap();
        let blob = promoted(&w.reg, &bytes).await;
        let staged = w
            .reg
            .state()
            .lifecycle()
            .stage(
                &Principal::bootstrap_admin(),
                &two.unwrap(),
                artifact("2.0", "appr_2.0.tar.gz", SRC),
                &blob,
                json!({}),
                Source::Upload,
                false,
            )
            .await
            .unwrap();
        let Staged::New(staged, _) = staged else {
            panic!("new")
        };
        assert_eq!(put("two").await, staged.id.to_string(), "taken up");

        sched::proxy(&w.reg, "px", &up.url).await;
        let path = "/default/px/src/contrib/prox_1.0.tar.gz";
        let _ = w.reg.get(path).await;
        w.reg.settle().await;
        let held = store.current_for_digest(digest_of(&proxied)).await.unwrap();
        assert_eq!(held.len(), 1, "{b:?}: the proxy fetched it");
        assert_eq!(held[0].0.state, DecisionState::Quarantined, "{b:?}");
        assert_ne!(w.reg.get(path).await.status, StatusCode::OK);
        drop(store);
        w.stop().await;
    }
}

//! E06 story 6.7, first pull request (owner decision F244; INV-3 as amended
//! for derived binaries only): a rebuild takes a built binary's file name
//! over, on SQLite and Postgres (`REGISTRY_TEST_POSTGRES_URL`), through HTTP.
//!
//! The planner does it (`build_rebuild.rs`); the tests here hand the rebuild
//! over themselves, at the time they choose.
//!
//! - The high-risk check: a dated view serves the old bytes by the old
//!   binary's own decision and hold, never by those of the binary that
//!   replaced it; a node of the previous build in a rolling upgrade too.
//! - Superseded bytes are still judged: an admin, a verdict and a policy
//!   change reach their decision.
//! - Uploads, proxied files and a late build keep the one digest per name.

#![cfg(feature = "test-fixtures")]

mod common;

use common::Reg;
use common::backends;
use common::build::TARGET;
use common::cran_upstream::{CranUpstream, md5_hex};
use common::sched::{self, BIN_MT, binary_path, ppm_path, ua_get};
use common::supersede::{digest, digest_of, holder, rebuilt, repository, supersede};
use registry_blob::BlobStore;
use registry_lifecycle::{Lifecycle, NewArtifact, NewVerdict, ScannerReg, SupersedeCause};
use registry_runner::fake::FakeEngine;
use registry_store::{Decision, EventRepo, LifecycleRepo, SqlStore};
use registry_types::id::DecisionId;
use registry_types::time::OffsetClock;
use registry_types::{Digest, RegistryCode};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::Connection;
use std::time::{Duration, Instant};

const POLICY: &str = r#"policy = ["hosted", "on_demand"]"#;
const HOUR: i64 = 3_600_000;
const DAY1: &str = "2030-04-14";
const DAY2: &str = "2030-04-15";
const DAY3: &str = "2030-04-16";

fn midnight() -> i64 {
    registry_types::time::parse_utc_date(DAY1).unwrap()
}

fn file(package: &str) -> String {
    format!("{TARGET}/4.5/{package}_1.0.tar.gz")
}

fn at(path: &str, day: &str) -> String {
    path.replacen("/default/cran/", &format!("/default/cran@{day}/"), 1)
}

fn index() -> String {
    format!("/default/cran/bin/linux/{TARGET}/4.5/src/contrib/PACKAGES")
}

/// Whether the gate of the previous build (`Lifecycle::gate` and its queries
/// as of d8e4b3d, which knows `current` as zero or not) serves the bytes of
/// decision `d` in a dated view: the node that has not been upgraded yet.
async fn previous_build_serves(reg: &Reg, d: DecisionId) -> bool {
    let mut db = common::writable_db(reg).await;
    let current: i64 = sqlx::query_scalar("SELECT current FROM decisions WHERE id = $1")
        .bind(d.to_string())
        .fetch_one(&mut db)
        .await
        .unwrap();
    let id: String = if current != 0 {
        d.to_string()
    } else {
        sqlx::query_scalar(
            "SELECT n.id FROM decisions o JOIN decisions n ON n.repo_id = o.repo_id
                AND n.package = o.package AND n.version = o.version AND n.filename = o.filename
                AND n.current = 1
             WHERE o.id = $1",
        )
        .bind(d.to_string())
        .fetch_one(&mut db)
        .await
        .unwrap()
    };
    let state: String = sqlx::query_scalar("SELECT state FROM decisions WHERE id = $1")
        .bind(id.clone())
        .fetch_one(&mut db)
        .await
        .unwrap();
    let held: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM decisions d
         JOIN artifacts a ON a.id = d.artifact_id
         JOIN build_keys k ON k.binary_digest = a.digest
         JOIN build_deps bd ON bd.cache_key = k.cache_key
         JOIN artifacts da ON da.digest = bd.digest
         JOIN decisions dd ON dd.artifact_id = da.id AND dd.repo_id = d.repo_id
            AND dd.current = 1 AND dd.state = 'quarantined'
         WHERE d.id = $1 AND d.derived_from_decision_id IS NOT NULL",
    )
    .bind(id)
    .fetch_one(&mut db)
    .await
    .unwrap();
    db.close().await.unwrap();
    matches!(state.as_str(), "published" | "yanked") && held == 0
}

/// Builds every queued build of `reg`.
async fn build_all(reg: &Reg) {
    let fake = FakeEngine::new();
    let (runner, _work) = sched::runner(reg, &fake, &["4.5"]).await;
    while sched::run_one(reg, &runner).await.is_some() {}
    reg.settle().await;
}

/// `path` is refused as quarantined, and the gate says it is for the
/// dependency `dep` (the live file's gate, or as of `seq`).
async fn held_for(reg: &Reg, path: &str, seq: Option<i64>, dep: Digest) {
    let r = reg.get(path).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    assert_eq!(r.header("x-openseat-error"), Some("artifact.quarantined"));
    let repo = repository(reg, "cran").await;
    let st = reg.state();
    let name = file("appr");
    let got = match seq {
        None => {
            st.lifecycle()
                .resolve_download(&repo, "appr", "1.0", &name, None)
                .await
        }
        Some(seq) => {
            st.lifecycle()
                .resolve_download_at(&repo, ("appr", "1.0", &name), seq, None)
                .await
        }
    };
    let detail = got.err().expect("refused").detail.unwrap();
    assert_eq!(detail["reason"], "dependency_quarantined", "{detail}");
    assert_eq!(detail["dependency"], dep.to_string(), "{detail}");
}

async fn serves(reg: &Reg, path: &str, bytes: &[u8]) {
    let r = reg.get(path).await;
    assert_eq!(r.status, StatusCode::OK, "{path}");
    assert!(r.body == bytes, "{path}: other bytes");
}

async fn moved(reg: &Reg, id: &str, transition: &str, state: &str) {
    let r = reg.transition(id, transition).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    reg.wait_state(id, state).await;
    reg.settle().await;
}

/// A verdict of the required adapter on `bytes`, at an epoch of its own.
async fn verdict(reg: &Reg, bytes: &[u8], verdict: &str, findings: Value) {
    static EPOCH: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let epoch = EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let v = NewVerdict {
        digest: digest(bytes),
        adapter: "osv".into(),
        adapter_version: "test".into(),
        db_epoch: format!("e{epoch:06}"),
        status: "completed".into(),
        verdict: verdict.into(),
        envelope: json!({ "findings": findings }),
    };
    let st = reg.state();
    st.lifecycle().record_verdict(None, v).await.unwrap();
}

async fn clean(reg: &Reg, bytes: &[u8]) {
    verdict(reg, bytes, "clean", json!([])).await;
}

async fn malicious(reg: &Reg, bytes: &[u8]) {
    let found = json!([{ "id": "MAL-1", "kind": "malware", "severity": "critical" }]);
    verdict(reg, bytes, "malicious", found).await;
}

/// The scheduler's sweep over known verdicts (`judge_derived`) does not run
/// before the clock is an hour on: what is refused below is by the reads.
fn unswept(reg: &Reg) {
    *reg.state().judged_derived.lock().unwrap() = (None, i64::MAX);
}

/// The previous build's `record_verdict` of `osv`: the row, and no decision.
async fn unnoticed(reg: &Reg, bytes: &[u8], word: &str, findings: Value) {
    static AT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
    let at = AT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let v = registry_store::Verdict {
        id: registry_types::id::VerdictId::new(),
        created_at: at,
        digest: digest(bytes),
        adapter: "osv".into(),
        adapter_version: "old node".into(),
        db_epoch: format!("x{at:06}"),
        status: "completed".into(),
        verdict: word.into(),
        job_id: None,
        envelope: json!({ "findings": findings }),
    };
    let st = reg.state();
    st.store
        .record_verdict(&v, &[], registry_store::Outbox::new(), 1)
        .await
        .unwrap();
}

/// The index lists `appr` once, with the MD5sum of `bytes`.
async fn lists(reg: &Reg, path: &str, bytes: &[u8]) {
    let md5 = md5_hex(bytes);
    let index = reg.wait_text(path, |t| t.contains(&md5)).await;
    assert_eq!(index.matches("Package: appr\n").count(), 1, "{index}");
}

/// Story 6.7 crit 3 to 5 as far as the store and the gate go, and its
/// high-risk check: `appr` is built with `depa`, which is quarantined; a
/// rebuild without it takes the name over and is served. The view dated
/// before keeps listing the old bytes and keeps refusing them for `depa`,
/// also on a node of the previous build; a hold on the new binary says
/// nothing of the old one; the old one comes back with its own decision.
#[tokio::test(flavor = "multi_thread")]
async fn a_dated_view_gates_the_old_bytes_by_their_own_hold() {
    for b in backends() {
        let (reg, clock) =
            sched::start(b, &["4.5"], POLICY, "", Some(midnight() + 20 * HOUR)).await;
        sched::hosted(&reg, "cran").await;
        let depa = sched::publish(&reg, "cran", "depa", "1.0", "").await;
        let depb = sched::publish(&reg, "cran", "depb", "1.0", "").await;
        let source = sched::publish(&reg, "cran", "appr", "1.0", "Imports: depa\n").await;
        sched::quiet(&reg).await;
        build_all(&reg).await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "all", "kind": "virtual", "repo_type": "cran",
                        "visibility": "public", "config": { "members": ["cran"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let live = binary_path("cran", "4.5", "appr", "1.0");
        let through = binary_path("all", "4.5", "appr", "1.0");
        let first = reg.get(&live).await;
        assert_eq!(first.status, StatusCode::OK);
        let first = first.body;
        lists(&reg, &index(), &first).await;
        let old = holder(&reg, "cran", "appr", &file("appr")).await;
        let then = reg.last_seq().await;
        let dig = async |id: &str| {
            let id = id.parse().unwrap();
            let d = reg.state().store.decision(id).await.unwrap().unwrap();
            digest_of(&reg, &d).await
        };
        let (dep_a, dep_b, src) = (dig(&depa).await, dig(&depb).await, dig(&source).await);
        clock.set(midnight() + 24 * HOUR + HOUR / 2);
        reg.wait_closed(DAY1).await;
        let (day1, day1_index) = (at(&live, DAY1), at(&index(), DAY1));
        let through1 = through.replacen("/default/all/", &format!("/default/all@{DAY1}/"), 1);
        serves(&reg, &day1, &first).await;
        lists(&reg, &day1_index, &first).await;

        // `depa` is quarantined: the binary is held, live and dated.
        moved(&reg, &depa, "quarantine", "quarantined").await;
        held_for(&reg, &live, None, dep_a).await;
        held_for(&reg, &day1, Some(then), dep_a).await;
        let after = reg.last_seq().await;

        // Rebuilt without it: served at once under the same name.
        let second = rebuilt(&reg, "appr", "4.5.2", src, &[dep_b]).await;
        assert_ne!(first, second);
        let new = supersede(&reg, "cran", &old, &second, SupersedeCause::DependencyHold)
            .await
            .unwrap();
        reg.settle().await;
        serves(&reg, &live, &second).await;
        serves(&reg, &through, &second).await;
        let ppm = ua_get(&reg, &ppm_path("cran", "appr", "1.0")).await;
        assert_eq!(ppm.header("x-package-type"), Some("binary"));
        assert_eq!(ppm.body, second);
        lists(&reg, &index(), &second).await;

        // The day before: the old bytes, listed, and refused for `depa`
        // whatever the state of the binary that replaced them.
        lists(&reg, &day1_index, &first).await;
        for path in [&day1, &through1] {
            held_for(&reg, path, Some(then), dep_a).await;
        }
        // A node not upgraded yet answers the same: a mixed fleet never
        // serves held bytes. (`current = 0`, the value it knows for a
        // replaced decision, would.)
        assert!(!previous_build_serves(&reg, old.id).await);
        assert!(previous_build_serves(&reg, new.id).await);
        let set = async |v: i64| {
            let mut db = common::writable_db(&reg).await;
            sqlx::query("UPDATE decisions SET current = $1 WHERE id = $2")
                .bind(v)
                .bind(old.id.to_string())
                .execute(&mut db)
                .await
                .unwrap();
            db.close().await.unwrap();
        };
        set(0).await;
        assert!(previous_build_serves(&reg, old.id).await, "why it is 2");
        held_for(&reg, &day1, Some(then), dep_a).await;
        set(2).await;

        // Audited: one event with both sides, at the time of both
        // membership events.
        let events = reg.state().store.events_after(after, 100, None, None).await;
        let events = events.unwrap();
        let of = |ty: &str| {
            let found: Vec<_> = events
                .iter()
                .filter(|e| e.event_type == ty && e.package.as_deref() == Some("appr"))
                .collect();
            assert_eq!(found.len(), 1, "{ty}: {events:#?}");
            found[0]
        };
        let e = of("binary.superseded");
        assert_eq!(
            e.payload,
            json!({
                "package": "appr", "version": "1.0", "filename": file("appr"),
                "old_decision_id": old.id.to_string(), "new_decision_id": new.id.to_string(),
                "old_digest": digest(&first).to_string(),
                "new_digest": digest(&second).to_string(),
                "old_key": "build:old", "new_key": "build:new", "cause": "dependency_hold",
            })
        );
        assert_eq!(e.subject_id, new.id.to_string());
        assert_eq!(e.digest, Some(digest(&second)));
        assert_eq!(of("membership.removed").payload["cause"], "superseded");
        assert_eq!(of("membership.removed").digest, Some(digest(&first)));
        assert_eq!(of("membership.removed").at, of("membership.added").at);
        for ty in [
            "artifact.staged",
            "artifact.validated",
            "decision.published",
        ] {
            assert_eq!(of(ty).payload["decision_id"], new.id.to_string());
        }
        // The old one names its successor to an admin.
        let shown = reg.decision(&old.id.to_string()).await;
        assert_eq!(shown["superseded_by"], new.id.to_string(), "{shown}");
        assert_eq!(shown["state"], "published");

        // Cleared, the old bytes are served again, on their day only; held
        // for its own dependency, the new binary is refused, and the old
        // one is not.
        moved(&reg, &depa, "clear", "published").await;
        serves(&reg, &day1, &first).await;
        serves(&reg, &live, &second).await;
        // Nobody plans meanwhile: the planner would bring the old one back,
        // which nothing holds now.
        sched::stand_down(&reg).await;
        let r = reg.transition(&depb, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        held_for(&reg, &live, None, dep_b).await;
        serves(&reg, &day1, &first).await;
        serves(&reg, &through1, &first).await;
        assert!(previous_build_serves(&reg, old.id).await);
        let r = reg.transition(&depb, "clear").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        sched::resume(&reg).await;
        sched::quiet(&reg).await;
        reg.settle().await;
        serves(&reg, &live, &second).await;
        // Both follow their source.
        moved(&reg, &source, "quarantine", "quarantined").await;
        for path in [&live, &day1] {
            let r = reg.get(path).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
        }
        // No rebuild is published from a source that left.
        let third = rebuilt(&reg, "appr", "4.5.3", src, &[]).await;
        let e = supersede(&reg, "cran", &new, &third, SupersedeCause::Image)
            .await
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::LifecycleInvalidTransition);
        moved(&reg, &source, "clear", "published").await;

        // The next day lists the second; then the first comes back (an
        // operator reverted the image digest).
        clock.set(midnight() + 48 * HOUR + HOUR / 2);
        reg.wait_closed(DAY2).await;
        let e = supersede(&reg, "cran", &new, &second, SupersedeCause::Image).await;
        assert_eq!(e.unwrap(), new, "its own bytes change nothing");
        let e = supersede(&reg, "cran", &old, &first, SupersedeCause::Image).await;
        assert_eq!(e.unwrap_err().code, RegistryCode::ConflictRevision);
        let after = reg.last_seq().await;
        let back = supersede(&reg, "cran", &new, &first, SupersedeCause::Image)
            .await
            .unwrap();
        assert_eq!(back.id, old.id, "its own decision");
        reg.settle().await;
        serves(&reg, &live, &first).await;
        lists(&reg, &index(), &first).await;
        clock.set(midnight() + 72 * HOUR + HOUR / 2);
        reg.wait_closed(DAY3).await;
        for (day, bytes) in [(DAY1, &first), (DAY2, &second), (DAY3, &first)] {
            serves(&reg, &at(&live, day), bytes).await;
            lists(&reg, &at(&index(), day), bytes).await;
        }
        let events = reg.events(after).await;
        let e: Vec<&Value> = events
            .iter()
            .filter(|e| e["type"] == "binary.superseded")
            .collect();
        assert_eq!(e.len(), 1, "{events:#?}");
        assert_eq!(e[0]["payload"]["cause"], "returned");
        reg.stop().await;
    }
}

/// Bytes a dated view still serves are still judged (INV-5, INV-10): an
/// admin's quarantine, a verdict and a policy change reach the superseded
/// decision, and only that one; a yank is of the binary that has the name.
#[tokio::test(flavor = "multi_thread")]
async fn superseded_bytes_are_still_judged() {
    for b in backends() {
        let (reg, clock) =
            sched::start(b, &["4.5"], POLICY, "", Some(midnight() + 20 * HOUR)).await;
        sched::hosted(&reg, "cran").await;
        let source = sched::publish(&reg, "cran", "appr", "1.0", "").await;
        sched::quiet(&reg).await;
        build_all(&reg).await;
        let live = binary_path("cran", "4.5", "appr", "1.0");
        let first = reg.get(&live).await.body;
        clock.set(midnight() + 24 * HOUR + HOUR / 2);
        reg.wait_closed(DAY1).await;
        let old = holder(&reg, "cran", "appr", &file("appr")).await;
        let src: DecisionId = source.parse().unwrap();
        let src = reg.state().store.decision(src).await.unwrap().unwrap();
        let src = digest_of(&reg, &src).await;
        let second = rebuilt(&reg, "appr", "4.5.2", src, &[]).await;
        let new = supersede(&reg, "cran", &old, &second, SupersedeCause::Image)
            .await
            .unwrap();
        reg.settle().await;
        let day1 = at(&live, DAY1);
        let id = old.id.to_string();
        serves(&reg, &day1, &first).await;

        // An admin: the old bytes only, and without a trace in the listings.
        let r = reg.transition(&id, "yank").await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(
            r.json()["detail"]["current_decision_id"],
            new.id.to_string()
        );
        let after = reg.last_seq().await;
        moved(&reg, &id, "quarantine", "quarantined").await;
        let events = reg.events(after).await;
        assert!(events.iter().any(|e| e["type"] == "decision.quarantined"));
        assert!(!events.iter().any(|e| e["type"] == "membership.removed"));
        let r = reg.get(&day1).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(r.header("x-openseat-error"), Some("artifact.quarantined"));
        assert!(!previous_build_serves(&reg, old.id).await);
        serves(&reg, &live, &second).await;
        lists(&reg, &index(), &second).await;
        // Quarantined bytes never come back as a rebuild.
        let e = supersede(&reg, "cran", &new, &first, SupersedeCause::Image)
            .await
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::LifecycleInvalidTransition);
        serves(&reg, &live, &second).await;
        // Cleared once the required adapter answered for these bytes.
        clean(&reg, &first).await;
        moved(&reg, &id, "clear", "published").await;
        serves(&reg, &day1, &first).await;

        // A policy change moves it to the new revision with the others.
        let toml = "api = 1\n[vulnerabilities]\ndeny_at = \"high\"\n";
        let r = reg
            .put(
                "/api/v1/orgs/default/repos/cran/policy",
                toml.as_bytes().to_vec(),
                &[("content-type", "application/toml")],
            )
            .await;
        assert!(r.status.is_success(), "{}", r.json());
        reg.settle().await;
        let revision = async |d: &Decision| {
            let d = reg.state().store.decision(d.id).await.unwrap().unwrap();
            d.policy_revision
        };
        let end = Instant::now() + Duration::from_secs(30);
        while revision(&new).await == new.policy_revision
            || revision(&old).await == new.policy_revision
        {
            assert!(Instant::now() < end, "never judged by the new policy");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(revision(&old).await, revision(&new).await);

        // A verdict that finds the old bytes malicious holds them, and not
        // the binary that replaced them.
        malicious(&reg, &first).await;
        let d = reg.decision(&id).await;
        assert_eq!(d["state"], "quarantined", "{d}");
        assert_eq!(d["reason"], "policy.malicious", "{d}");
        assert_eq!(reg.get(&day1).await.status, StatusCode::FORBIDDEN);
        serves(&reg, &live, &second).await;
        reg.stop().await;
    }
}

/// A person's yank outlives the rebuild: the binary that takes the name of a
/// yanked one is yanked, listed nowhere and served to pins; the superseded
/// one, quarantined by a verdict or by an admin and cleared, is as it was;
/// and it comes back yanked, also when its successor was unyanked since.
#[tokio::test(flavor = "multi_thread")]
async fn a_yank_passes_to_the_rebuild() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        sched::hosted(&reg, "cran").await;
        sched::publish(&reg, "cran", "appr", "1.0", "").await;
        sched::quiet(&reg).await;
        build_all(&reg).await;
        let live = binary_path("cran", "4.5", "appr", "1.0");
        let first = reg.get(&live).await.body;
        lists(&reg, &index(), &first).await;
        let read = holder(&reg, "cran", "appr", &file("appr")).await;
        let src = holder(&reg, "cran", "appr", "appr_1.0.tar.gz").await;
        let src = digest_of(&reg, &src).await;
        let id = read.id.to_string();
        let then = reg.last_seq().await;
        moved(&reg, &id, "yank", "yanked").await;
        let second = rebuilt(&reg, "appr", "4.5.2", src, &[]).await;
        // Read before the yank, the rebuild is decided again.
        let e = supersede(&reg, "cran", &read, &second, SupersedeCause::Image)
            .await
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::ConflictRevision);
        serves(&reg, &live, &first).await;
        let old = holder(&reg, "cran", "appr", &file("appr")).await;
        let new = supersede(&reg, "cran", &old, &second, SupersedeCause::Image)
            .await
            .unwrap();
        assert_eq!(new.state, registry_types::DecisionState::Yanked);
        reg.settle().await;
        serves(&reg, &live, &second).await;
        let r = reg.get(&index()).await;
        let text = String::from_utf8_lossy(&r.body).into_owned();
        assert!(!text.contains("Package: appr\n"), "yanked: {text}");

        // The superseded bytes, found malicious and cleared by an admin.
        malicious(&reg, &first).await;
        assert_eq!(reg.decision(&id).await["state"], "quarantined");
        assert_eq!(reg.decision(&new.id.to_string()).await["state"], "yanked");
        clean(&reg, &first).await;
        assert_eq!(reg.decision(&id).await["state"], "yanked", "as it was");

        // An admin's quarantine reaches withdrawn bytes, superseded or not:
        // a dated path or a pin still serves them. Both moves are one commit.
        let repo = repository(&reg, "cran").await;
        let name = file("appr");
        let dated = async || {
            let st = reg.state();
            st.lifecycle()
                .resolve_download_at(&repo, ("appr", "1.0", &name), then, None)
                .await
                .map(|d| d.file.digest)
        };
        assert_eq!(dated().await.unwrap(), digest(&first));
        for (path, of) in [(None, &id), (Some(&live), &new.id.to_string())] {
            let after = reg.last_seq().await;
            moved(&reg, of, "quarantine", "quarantined").await;
            match path {
                None => assert_eq!(
                    dated().await.unwrap_err().code,
                    RegistryCode::ArtifactQuarantined
                ),
                Some(p) => assert_eq!(reg.get(p).await.status, StatusCode::FORBIDDEN),
            }
            let events = reg.events(after).await;
            let e = |ty: &str| events.iter().find(|e| e["type"] == ty).unwrap();
            assert_eq!(
                e("decision.quarantined")["reason"],
                "lifecycle.admin_quarantine"
            );
            assert_eq!(
                e("decision.unyanked")["at"],
                e("decision.quarantined")["at"]
            );
            clean(&reg, if path.is_none() { &first } else { &second }).await;
            moved(&reg, of, "clear", "yanked").await;
        }
        assert_eq!(dated().await.unwrap(), digest(&first));

        // The new one is unyanked; the first comes back as it was, yanked.
        moved(&reg, &new.id.to_string(), "unyank", "published").await;
        lists(&reg, &index(), &second).await;
        let now = holder(&reg, "cran", "appr", &file("appr")).await;
        let after = reg.last_seq().await;
        let back = supersede(&reg, "cran", &now, &first, SupersedeCause::Image)
            .await
            .unwrap();
        assert_eq!(back.state, registry_types::DecisionState::Yanked);
        reg.settle().await;
        serves(&reg, &live, &first).await;
        let text = String::from_utf8_lossy(&reg.get(&index()).await.body).into_owned();
        assert!(!text.contains("Package: appr\n"), "withdrawn: {text}");
        let events = reg.events(after).await;
        assert!(!events.iter().any(|e| e["type"] == "decision.unyanked"));
        reg.stop().await;
    }
}

/// Bytes known to be malicious are never published as a rebuild, not even
/// until the next evaluation; and a verdict that a node of the previous
/// build recorded without looking at a superseded decision holds its bytes
/// at each read, and keeps them from coming back.
#[tokio::test(flavor = "multi_thread")]
async fn a_known_verdict_keeps_bytes_from_the_name() {
    for b in backends() {
        let (reg, clock) =
            sched::start(b, &["4.5"], POLICY, "", Some(midnight() + 20 * HOUR)).await;
        sched::hosted(&reg, "cran").await;
        sched::publish(&reg, "cran", "appr", "1.0", "").await;
        sched::quiet(&reg).await;
        build_all(&reg).await;
        let live = binary_path("cran", "4.5", "appr", "1.0");
        let first = reg.get(&live).await.body;
        clock.set(midnight() + 24 * HOUR + HOUR / 2);
        reg.wait_closed(DAY1).await;
        let old = holder(&reg, "cran", "appr", &file("appr")).await;
        let src = holder(&reg, "cran", "appr", "appr_1.0.tar.gz").await;
        let src = digest_of(&reg, &src).await;

        let bad = rebuilt(&reg, "appr", "4.5.9", src, &[]).await;
        malicious(&reg, &bad).await;
        let before = reg.last_seq().await;
        let e = supersede(&reg, "cran", &old, &bad, SupersedeCause::Image)
            .await
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::PolicyMalicious);
        assert_eq!(reg.last_seq().await, before, "nothing is written");
        serves(&reg, &live, &first).await;
        assert_eq!(holder(&reg, "cran", "appr", &file("appr")).await, old);

        let second = rebuilt(&reg, "appr", "4.5.2", src, &[]).await;
        clean(&reg, &second).await;
        let new = supersede(&reg, "cran", &old, &second, SupersedeCause::Image)
            .await
            .unwrap();
        reg.settle().await;
        let day1 = at(&live, DAY1);
        serves(&reg, &day1, &first).await;
        unswept(&reg);
        let found = json!([{ "id": "MAL-2", "kind": "malware", "severity": "critical" }]);
        unnoticed(&reg, &first, "malicious", found).await;
        let id = old.id.to_string();
        assert_eq!(reg.decision(&id).await["state"], "published", "missed");
        let r = reg.get(&day1).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(r.header("x-openseat-error"), Some("artifact.quarantined"));
        let e = supersede(&reg, "cran", &new, &first, SupersedeCause::Image)
            .await
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::PolicyMalicious);
        serves(&reg, &live, &second).await;
        let d = reg.decision(&id).await;
        assert_eq!(d["reason"], "policy.malicious", "recorded now: {d}");
        reg.stop().await;
    }
}

/// A feed entry quarantines every copy of a package that still downloads:
/// the yanked binary a yanked rebuild superseded, and the rebuild.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_entry_reaches_withdrawn_and_superseded_binaries() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        sched::hosted(&reg, "cran").await;
        sched::publish(&reg, "cran", "appr", "1.0", "").await;
        sched::quiet(&reg).await;
        build_all(&reg).await;
        let read = holder(&reg, "cran", "appr", &file("appr")).await;
        let id = read.id.to_string();
        moved(&reg, &id, "yank", "yanked").await;
        let src = holder(&reg, "cran", "appr", "appr_1.0.tar.gz").await;
        let src = digest_of(&reg, &src).await;
        let second = rebuilt(&reg, "appr", "4.5.2", src, &[]).await;
        let old = holder(&reg, "cran", "appr", &file("appr")).await;
        let new = supersede(&reg, "cran", &old, &second, SupersedeCause::Image)
            .await
            .unwrap();
        let entry = json!({ "id": "MAL-2030-0002", "affected": [{
            "package": { "ecosystem": "CRAN", "name": "appr" },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }] });
        std::fs::write(
            reg.dir.path().join("osv-db").join("MAL-2030-0002.json"),
            serde_json::to_vec(&entry).unwrap(),
        )
        .unwrap();
        let adapters = reg.state().embedded_osv.lock().unwrap().clone();
        assert!(!adapters.is_empty());
        for a in adapters {
            let done = tokio::task::spawn_blocking(move || a.refresh()).await;
            done.unwrap().unwrap();
        }
        for id in [&id, &new.id.to_string()] {
            let d = reg.wait_state(id, "quarantined").await;
            assert_eq!(d["reason"], "policy.malicious", "{d}");
        }
        reg.stop().await;
    }
}

/// INV-3 as amended: an uploaded source and a proxied one never give their
/// file name up, nor does a built binary to anything but a rebuild handed
/// over as one: a late result of another build is refused as before.
#[tokio::test(flavor = "multi_thread")]
async fn sources_and_late_builds_keep_the_first_digest() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("appr", "1.0", "");
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        sched::hosted(&reg, "cran").await;
        sched::proxy(&reg, "proxied", &up.url).await;
        sched::publish(&reg, "cran", "appr", "1.0", "").await;
        reg.wait_text("/default/proxied/src/contrib/appr_1.0.tar.gz", |_| true)
            .await;
        sched::quiet(&reg).await;
        build_all(&reg).await;
        let src = holder(&reg, "cran", "appr", "appr_1.0.tar.gz").await;
        let src_digest = digest_of(&reg, &src).await;
        let other = rebuilt(&reg, "appr", "4.5.2", src_digest, &[]).await;
        // Bytes the type takes under a source's name.
        let body = registry_eco_r::fixture::source_package("appr", "1.0", "Note: other\n");
        let stream = registry_blob::bytes_stream(bytes::Bytes::from(body.clone()));
        reg.state().repos.put_output(stream, 1 << 24).await.unwrap();
        for repo in ["cran", "proxied"] {
            let path = format!("/default/{repo}/src/contrib/appr_1.0.tar.gz");
            let was = reg.get(&path).await.body;
            let old = holder(&reg, repo, "appr", "appr_1.0.tar.gz").await;
            let e = supersede(&reg, repo, &old, &body, SupersedeCause::Image)
                .await
                .unwrap_err();
            assert_eq!(e.code, RegistryCode::ArtifactVersionExists, "{repo}");
            serves(&reg, &path, &was).await;
            let now = holder(&reg, repo, "appr", "appr_1.0.tar.gz").await;
            assert_eq!(now, old, "{repo}");
        }
        let r = reg
            .put("/default/cran/src/contrib/appr_1.0.tar.gz", body, &[])
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "a re-upload is refused");
        assert_eq!(
            r.header("x-openseat-error"),
            Some("artifact.version_exists")
        );

        // A build published the ordinary way finds the name taken.
        let live = binary_path("cran", "4.5", "appr", "1.0");
        let first = reg.get(&live).await.body;
        let r = repository(&reg, "cran").await;
        let e = reg
            .state()
            .repos
            .ingest_derived(&r, &src, digest(&other), ("appr", "1.0", &file("appr")))
            .await
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::ArtifactVersionExists);
        serves(&reg, &live, &first).await;
        reg.stop().await;
    }
}

/// `osv` and `second`, both required for binaries: `second` never answers,
/// as nobody asks it about a built binary (OQ-21).
fn two_scanners(reg: &Reg, clock: std::sync::Arc<OffsetClock>) -> Lifecycle<SqlStore> {
    let regs = ["osv", "second"].map(|name| ScannerReg {
        name: name.into(),
        required: true,
        media_types: vec![BIN_MT.into()],
        version: "t".into(),
        timeout_ms: 60_000,
        ..ScannerReg::default()
    });
    let blobs = BlobStore::local(&reg.blob_dir()).unwrap();
    Lifecycle::new(reg.state().store.clone(), blobs, regs.into(), clock)
}

/// [`supersede`] by the lifecycle `lc`.
async fn supersede_by(
    lc: &Lifecycle<SqlStore>,
    reg: &Reg,
    old: &Decision,
    bytes: &[u8],
) -> registry_types::Result<Decision> {
    let repo = repository(reg, "cran").await;
    let a = NewArtifact {
        repo_type: "cran".into(),
        package: "appr".into(),
        version: "1.0".into(),
        filename: file("appr"),
        media_type: BIN_MT.into(),
        purl: "pkg:cran/appr@1.0".into(),
        script_digest: None,
    };
    let blobs = BlobStore::local(&reg.blob_dir()).unwrap();
    let blob = blobs.promoted(digest(bytes)).await.unwrap().unwrap();
    let why = common::supersede::why(SupersedeCause::Image);
    lc.supersede_derived(&repo, old, a, &blob, json!({}), &why)
        .await
}

/// What is known of bytes is judged by the adapters that answered, also when
/// another required one is silent (it is never asked): for a rebuild, for a
/// binary that comes back, and at each dated read of a superseded one. A
/// finding to review keeps bytes from the name, as it keeps a first binary
/// from being published; a dated view goes on serving them, as the policy
/// does any file it let in.
#[tokio::test(flavor = "multi_thread")]
async fn one_adapter_that_answered_is_enough() {
    for b in backends() {
        let (reg, clock) =
            sched::start(b, &["4.5"], POLICY, "", Some(midnight() + 20 * HOUR)).await;
        sched::hosted(&reg, "cran").await;
        sched::publish(&reg, "cran", "appr", "1.0", "").await;
        sched::quiet(&reg).await;
        build_all(&reg).await;
        let live = binary_path("cran", "4.5", "appr", "1.0");
        let first = reg.get(&live).await.body;
        let then = reg.last_seq().await;
        unswept(&reg);
        let old = holder(&reg, "cran", "appr", &file("appr")).await;
        let src = holder(&reg, "cran", "appr", "appr_1.0.tar.gz").await;
        let src = digest_of(&reg, &src).await;
        let lc = two_scanners(&reg, clock.clone());
        let mal = || json!([{ "id": "MAL-1", "kind": "malware", "severity": "critical" }]);
        let refused = async |old: &Decision, bytes: &[u8], code| {
            let e = supersede_by(&lc, &reg, old, bytes).await.unwrap_err();
            assert_eq!(e.code, code, "{b:?}: {e:?}");
            let now = holder(&reg, "cran", "appr", &file("appr")).await;
            assert_eq!(now.id, old.id, "it keeps the name");
        };

        // A rebuild: malicious, then to be reviewed (findings that name
        // none are a `policy` finding), then clean.
        let bad = rebuilt(&reg, "appr", "4.5.9", src, &[]).await;
        unnoticed(&reg, &bad, "malicious", mal()).await;
        refused(&old, &bad, RegistryCode::PolicyMalicious).await;
        let doubt = rebuilt(&reg, "appr", "4.5.8", src, &[]).await;
        unnoticed(&reg, &doubt, "findings", json!([])).await;
        refused(&old, &doubt, RegistryCode::ArtifactAwaitingReview).await;
        let second = rebuilt(&reg, "appr", "4.5.2", src, &[]).await;
        unnoticed(&reg, &second, "clean", json!([])).await;
        let new = supersede_by(&lc, &reg, &old, &second).await.unwrap();
        assert_eq!(new.published_required, Some(vec!["osv".to_owned()]));
        assert_eq!(new.revision, 1, "named in the commit, not judged again");
        serves(&reg, &live, &second).await;

        // The one it replaced, as its day shows it, and coming back.
        let repo = repository(&reg, "cran").await;
        let name = file("appr");
        let dated = async || {
            lc.resolve_download_at(&repo, ("appr", "1.0", &name), then, None)
                .await
                .map(drop)
        };
        dated().await.unwrap();
        unnoticed(&reg, &first, "findings", json!([])).await;
        dated().await.unwrap();
        refused(&new, &first, RegistryCode::ArtifactAwaitingReview).await;
        dated().await.unwrap();
        unnoticed(&reg, &first, "malicious", mal()).await;
        let id = old.id.to_string();
        assert_eq!(reg.decision(&id).await["state"], "published", "missed");
        let e = dated().await.unwrap_err();
        assert_eq!(e.code, RegistryCode::ArtifactQuarantined);
        assert_eq!(e.detail.unwrap()["reason"], "policy.malicious");
        refused(&new, &first, RegistryCode::PolicyMalicious).await;
        let d = reg.decision(&id).await;
        assert_eq!(d["reason"], "policy.malicious", "recorded now: {d}");
        drop(lc);
        reg.stop().await;
    }
}

/// The scheduler's sweep over binaries published before their verdicts were
/// judged finds a superseded one too: a dated view still serves it.
#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_finds_a_superseded_binary() {
    for b in backends() {
        let (reg, _clock) =
            sched::start(b, &["4.5"], POLICY, "", Some(midnight() + 20 * HOUR)).await;
        sched::hosted(&reg, "cran").await;
        sched::publish(&reg, "cran", "appr", "1.0", "").await;
        sched::quiet(&reg).await;
        build_all(&reg).await;
        unswept(&reg);
        let live = binary_path("cran", "4.5", "appr", "1.0");
        let first = reg.get(&live).await.body;
        let old = holder(&reg, "cran", "appr", &file("appr")).await;
        let src = holder(&reg, "cran", "appr", "appr_1.0.tar.gz").await;
        let src = digest_of(&reg, &src).await;
        let second = rebuilt(&reg, "appr", "4.5.2", src, &[]).await;
        supersede(&reg, "cran", &old, &second, SupersedeCause::Image)
            .await
            .unwrap();
        let found = json!([{ "id": "MAL-1", "kind": "malware", "severity": "critical" }]);
        unnoticed(&reg, &first, "malicious", found).await;
        let id = old.id.to_string();
        assert_eq!(reg.decision(&id).await["state"], "published", "missed");
        *reg.state().judged_derived.lock().unwrap() = (None, 0);
        reg.wait_state(&id, "quarantined").await;
        serves(&reg, &live, &second).await;
        reg.stop().await;
    }
}

/// Ruling F788: a dated read of superseded bytes asks the policy's script
/// once for what is known of them, not at every read, and again once a verdict
/// comes. One that allows is asked again after five minutes at the latest, as
/// a script may read the clock; one that refuses goes on refusing.
#[tokio::test(flavor = "multi_thread")]
async fn a_dated_read_keeps_its_answer_for_a_while() {
    use common::supersede::{Told, asks_a_script};
    use registry_lifecycle::policy::ScriptAnswer;
    use registry_types::time::Clock;
    use std::sync::atomic::Ordering;
    for b in backends() {
        let (reg, clock) =
            sched::start(b, &["4.5"], POLICY, "", Some(midnight() + 20 * HOUR)).await;
        sched::hosted(&reg, "cran").await;
        sched::publish(&reg, "cran", "appr", "1.0", "").await;
        sched::quiet(&reg).await;
        build_all(&reg).await;
        let first = reg.get(&binary_path("cran", "4.5", "appr", "1.0")).await;
        let first = first.body;
        let then = reg.last_seq().await;
        unswept(&reg);
        let old = holder(&reg, "cran", "appr", &file("appr")).await;
        let src = holder(&reg, "cran", "appr", "appr_1.0.tar.gz").await;
        let src = digest_of(&reg, &src).await;
        let second = rebuilt(&reg, "appr", "4.5.2", src, &[]).await;
        supersede(&reg, "cran", &old, &second, SupersedeCause::Image)
            .await
            .unwrap();
        unnoticed(&reg, &first, "clean", json!([])).await;
        asks_a_script(&reg, "cran").await;
        let told = Told::that(Ok(ScriptAnswer::Allow));
        let blobs = BlobStore::local(&reg.blob_dir()).unwrap();
        let scanners = reg.state().lifecycle().scanners().to_vec();
        let lc = Lifecycle::new(reg.state().store.clone(), blobs, scanners, clock.clone())
            .decide_runner(told.clone());
        let repo = repository(&reg, "cran").await;
        let name = file("appr");
        // Whether it is served, and how often the script was asked for it.
        let read = async || {
            let got = lc.resolve_download_at(&repo, ("appr", "1.0", &name), then, None);
            (got.await.is_ok(), told.asked.swap(0, Ordering::SeqCst))
        };
        assert_eq!(read().await, (true, 1), "{b:?}");
        for _ in 0..3 {
            assert_eq!(read().await, (true, 0), "{b:?}");
        }
        unnoticed(&reg, &first, "clean", json!([])).await;
        assert_eq!(read().await, (true, 1), "{b:?}: another verdict");
        assert_eq!(read().await, (true, 0), "{b:?}");

        // The script would refuse it from now on.
        *told.answer.lock().unwrap() = Ok(ScriptAnswer::Deny);
        clock.set(clock.now() + 300_000);
        assert_eq!(read().await, (false, 1), "{b:?}: five minutes at most");
        *told.answer.lock().unwrap() = Ok(ScriptAnswer::Allow);
        clock.set(clock.now() + HOUR);
        assert_eq!(read().await, (false, 0), "{b:?}: decided");
        unnoticed(&reg, &first, "clean", json!([])).await;
        assert_eq!(read().await, (true, 1), "{b:?}");
        drop(lc);
        reg.stop().await;
    }
}

//! E06 story 6.7, first pull request (owner decision F244; INV-3 as amended
//! for derived binaries only): a rebuild takes a built binary's file name
//! over, on SQLite and Postgres (`REGISTRY_TEST_POSTGRES_URL`), through HTTP.
//!
//! Nothing in production does it yet (the planner is the story's second
//! pull request), so the tests hand the rebuild over themselves.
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
use common::sched::{self, binary_path, ppm_path, ua_get};
use registry_lifecycle::{NewVerdict, SupersedeCause, Supersession};
use registry_runner::fake::FakeEngine;
use registry_store::{Decision, EventRepo, LifecycleRepo};
use registry_types::id::DecisionId;
use registry_types::{Digest, RegistryCode, Result};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::Connection;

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

fn why(cause: SupersedeCause) -> Supersession {
    Supersession {
        cause,
        old_key: "build:old".into(),
        new_key: "build:new".into(),
    }
}

async fn holder(reg: &Reg, repo: &str, package: &str, filename: &str) -> Decision {
    let st = reg.state();
    let r = repository(reg, repo).await;
    st.store
        .current_decision_for_file(r.id, package, "1.0", filename)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("{repo} holds no {filename}"))
}

async fn repository(reg: &Reg, repo: &str) -> registry_store::Repository {
    use registry_store::{OrgRepo, RepositoryRepo};
    let store = &reg.state().store;
    let org = store.org_by_name("default").await.unwrap().unwrap();
    store
        .repository_by_name(org.id, repo)
        .await
        .unwrap()
        .unwrap()
}

async fn digest_of(reg: &Reg, d: &Decision) -> Digest {
    let a = reg.state().store.artifact(d.artifact_id).await.unwrap();
    a.unwrap().digest
}

/// Another build of `package` 1.0 (told apart by `r_version`), stored as a
/// runner's output and recorded as built with `deps`; its bytes.
async fn rebuilt(
    reg: &Reg,
    package: &str,
    r_version: &str,
    source: Digest,
    deps: &[Digest],
) -> Vec<u8> {
    let bytes = registry_eco_r::fixture::binary_package(package, "1.0", r_version);
    let body = registry_blob::bytes_stream(bytes::Bytes::from(bytes.clone()));
    let blob = reg.state().repos.put_output(body, 1 << 24).await.unwrap();
    let mut db = common::writable_db(reg).await;
    let key = format!("build:{package}:{r_version}");
    let size = i64::try_from(bytes.len()).unwrap();
    sqlx::query(
        "INSERT INTO build_keys (cache_key, source_digest, package, version, target, r_minor,
            image_digest, state, binary_digest, binary_size, created_at, updated_at)
         VALUES ($1, $2, $3, '1.0', $4, '4.5', 'sha256:bb', 'built', $5, $6, 1, 1)",
    )
    .bind(key.clone())
    .bind(source.to_string())
    .bind(package.to_owned())
    .bind(TARGET.to_owned())
    .bind(blob.digest().to_string())
    .bind(size)
    .execute(&mut db)
    .await
    .unwrap();
    for d in deps {
        sqlx::query("INSERT INTO build_deps (cache_key, digest) VALUES ($1, $2)")
            .bind(key.clone())
            .bind(d.to_string())
            .execute(&mut db)
            .await
            .unwrap();
    }
    db.close().await.unwrap();
    bytes
}

fn digest(bytes: &[u8]) -> Digest {
    registry_blob::digest_of(bytes)
}

/// The rebuild `bytes` over the binary `old` of `repo`.
async fn supersede(
    reg: &Reg,
    repo: &str,
    old: &Decision,
    bytes: &[u8],
    cause: SupersedeCause,
) -> Result<Decision> {
    let r = repository(reg, repo).await;
    let st = reg.state();
    st.repos
        .supersede_derived(&r, old, digest(bytes), &why(cause))
        .await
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

async fn text(reg: &Reg, path: &str) -> String {
    let r = reg.get(path).await;
    assert_eq!(r.status, StatusCode::OK, "{path}");
    String::from_utf8_lossy(&r.body).into_owned()
}

/// `path` is refused for the quarantined dependency `dep`.
async fn held_for(reg: &Reg, path: &str, dep: Digest) {
    let r = reg.get(path).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    assert_eq!(r.header("x-openseat-error"), Some("artifact.quarantined"));
    let detail = &r.json()["detail"];
    assert_eq!(detail["reason"], "dependency_quarantined", "{path}");
    assert_eq!(detail["dependency"], dep.to_string(), "{path}");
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
        held_for(&reg, &live, dep_a).await;
        held_for(&reg, &day1, dep_a).await;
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
            held_for(&reg, path, dep_a).await;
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
        held_for(&reg, &day1, dep_a).await;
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
        moved(&reg, &depb, "quarantine", "quarantined").await;
        held_for(&reg, &live, dep_b).await;
        serves(&reg, &day1, &first).await;
        serves(&reg, &through1, &first).await;
        assert!(previous_build_serves(&reg, old.id).await);
        moved(&reg, &depb, "clear", "published").await;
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
        let e = supersede(&reg, "cran", &old, &first, SupersedeCause::Image).await;
        assert!(e.is_ok(), "the caller's own bytes change nothing: {e:?}");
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
        assert_eq!(r.json()["detail"]["superseded_by"], new.id.to_string());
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
        moved(&reg, &id, "clear", "published").await;
        serves(&reg, &day1, &first).await;

        // A policy change moves it to the new revision with the others.
        let toml = "min_age = \"0s\"\nneeds_review_at = \"critical\"\n";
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
        assert_ne!(revision(&new).await, new.policy_revision);
        assert_eq!(revision(&old).await, revision(&new).await);

        // A verdict that finds the old bytes malicious holds them, and not
        // the binary that replaced them.
        reg.state()
            .lifecycle()
            .record_verdict(
                None,
                NewVerdict {
                    digest: digest(&first),
                    adapter: "osv".into(),
                    adapter_version: "test".into(),
                    db_epoch: "later".into(),
                    status: "completed".into(),
                    verdict: "malicious".into(),
                    envelope: json!({ "findings": [{ "id": "MAL-1", "kind": "malware",
                        "severity": "critical" }] }),
                },
            )
            .await
            .unwrap();
        let d = reg.decision(&id).await;
        assert_eq!(d["state"], "quarantined", "{d}");
        assert_eq!(d["reason"], "policy.malicious", "{d}");
        assert_eq!(reg.get(&day1).await.status, StatusCode::FORBIDDEN);
        serves(&reg, &live, &second).await;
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
        let body = registry_eco_r::fixture::source_package("appr", "1.0", "Title: Other\n");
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

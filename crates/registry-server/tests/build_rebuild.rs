//! E06 story 6.7, second pull request (R2, R3; owner decision F244, rulings
//! F779 to F788): the planner replaces a built binary whose inputs changed,
//! on SQLite and Postgres (`REGISTRY_TEST_POSTGRES_URL`), through HTTP, with
//! the fake engine building.
//!
//! - A `LinkingTo` dependency's new version, another image digest and a
//!   quarantined dependency each bring another binary under the same name.
//! - Rebuilds of what is served stay inside the daily budget and hold nobody
//!   up; what a quarantine holds is planned at once, inside it too.
//! - A result that comes late replaces nothing newer, whatever the order.
//! - A rebuild the policy refuses is reported once and leaves what is there.

#![cfg(feature = "test-fixtures")]

mod common;

use common::Reg;
use common::backends;
use common::build::{TARGET, image, wait_builds, wait_text};
use common::cran_upstream::{CranUpstream, md5_hex};
use common::sched::{self, binary_path, of, one, ppm_path, publish, quiet, run_one, ua_get};
use common::supersede::{HookClock, Told, asks_a_script, digest, digest_of, holder};
use registry_blob::BlobStore;
use registry_build::Builds;
use registry_lifecycle::Lifecycle;
use registry_lifecycle::policy::{BoxFuture, ScriptAnswer};
use registry_repo::Repos;
use registry_runner::Runner;
use registry_runner::config::RunnerConfig;
use registry_runner::fake::FakeEngine;
use registry_store::kinds::{MAX_LATER, build_plan_job, build_replan_job};
use registry_store::{BuildRepo, BuildWrite, Job, JobRepo, LifecycleRepo, Outbox, SqlStore};
use registry_types::event::priority;
use registry_types::time::{Clock, OffsetClock, SharedClock};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::{Column, Connection, Row};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const POLICY: &str = r#"policy = ["hosted", "on_demand"]"#;
const HOUR: i64 = 3_600_000;
const DAY1: &str = "2030-04-14";

fn midnight() -> i64 {
    registry_types::time::parse_utc_date(DAY1).unwrap()
}

/// Another image of R 4.5.
fn new_image() -> String {
    format!("registry.invalid/fake-r@sha256:{:064}", 99)
}

fn file(package: &str) -> String {
    format!("{TARGET}/4.5/{package}_1.0.tar.gz")
}

fn live(package: &str) -> String {
    binary_path("cran", "4.5", package, "1.0")
}

fn index() -> String {
    format!("/default/cran/bin/linux/{TARGET}/4.5/src/contrib/PACKAGES")
}

/// A runner of R 4.5 on `image`, whose builds say R `r`: another `r` gives
/// other bytes for the same source.
async fn runner(reg: &Reg, image: &str, r: &str) -> (Runner, FakeEngine, tempfile::TempDir) {
    let fake = FakeEngine::new().r_version("4.5", r);
    let (runner, work) = runner_of(reg, image, &fake).await;
    (runner, fake, work)
}

async fn runner_of(reg: &Reg, image: &str, fake: &FakeEngine) -> (Runner, tempfile::TempDir) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let name = format!("rebuild-{}", N.fetch_add(1, Ordering::Relaxed));
    let token = common::build::worker_token(reg, &name).await;
    let work = tempfile::tempdir().unwrap();
    let cfg = RunnerConfig::parse(&format!(
        "registry = \"{}\"\nworker = \"{name}\"\nwork_dir = \"{}\"\npoll_seconds = 1\n[[targets]]\nname = \"{TARGET}\"\nimages = {{ \"4.5\" = \"{image}\" }}\n",
        reg.base,
        work.path().display()
    ))
    .unwrap();
    let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(&reg.base, &token));
    let r = Runner::new(client, Arc::new(fake.clone()), cfg).expect("a runner");
    (r, work)
}

/// Builds all there is on `image`, as R `r`; the packages in their order.
async fn build_on(reg: &Reg, image: &str, r: &str) -> Vec<String> {
    let (runner, _fake, _work) = runner(reg, image, r).await;
    let mut out = Vec::new();
    while let Some(p) = run_one(reg, &runner).await {
        out.push(p);
    }
    quiet(reg).await;
    reg.settle().await;
    out
}

async fn body(reg: &Reg, path: &str) -> Vec<u8> {
    let r = reg.get(path).await;
    assert_eq!(r.status, StatusCode::OK, "{path}");
    r.body
}

/// Clients get `bytes` as `package`: by the canonical path, by the one of
/// PPM's layout, and listed with their checksum and no other.
async fn served(reg: &Reg, package: &str, bytes: &[u8]) {
    assert!(body(reg, &live(package)).await == bytes, "{package}: other");
    let ppm = ua_get(reg, &ppm_path("cran", package, "1.0")).await;
    assert_eq!(ppm.header("x-package-type"), Some("binary"));
    assert!(ppm.body == bytes, "{package}: other bytes on PPM's path");
    let md5 = md5_hex(bytes);
    let text = wait_text(reg, &index(), 30, |t| t.contains(&md5)).await;
    let name = format!("Package: {package}\n");
    assert_eq!(text.matches(&name).count(), 1, "{text}");
}

/// The audited supersessions of `package` after `seq`: (cause, old digest,
/// new digest, old key, new key).
async fn superseded(reg: &Reg, seq: i64, package: &str) -> Vec<Value> {
    let events = reg.events(seq).await;
    events
        .into_iter()
        .filter(|e| e["type"] == "binary.superseded" && e["payload"]["package"] == package)
        .map(|e| e["payload"].clone())
        .collect()
}

async fn refused(reg: &Reg, package: &str) -> Vec<Value> {
    let events = reg.events(0).await;
    events
        .into_iter()
        .filter(|e| e["type"] == "binary.supersede_refused" && e["payload"]["package"] == package)
        .map(|e| e["payload"].clone())
        .collect()
}

async fn moved(reg: &Reg, id: &str, transition: &str, state: &str) {
    let r = reg.transition(id, transition).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    reg.wait_state(id, state).await;
    quiet(reg).await;
    reg.settle().await;
}

async fn sql(reg: &Reg, q: &str) {
    let mut db = common::writable_db(reg).await;
    sqlx::query(sqlx::AssertSqlSafe(q))
        .execute(&mut db)
        .await
        .unwrap();
    db.close().await.unwrap();
}

/// The re-plan of the source decision `id`, as if it were leased.
async fn replan(reg: &Reg, id: &str) -> Job {
    let store = &reg.state().store;
    let key = format!("build.plan:{id}");
    let mut job = store.job_by_key("build.plan", &key).await.unwrap().unwrap();
    job.payload["replan"] = json!(true);
    job
}

/// Plans `id` again through its job, and waits for it.
async fn planned_again(reg: &Reg, id: &str) {
    let store = &reg.state().store;
    let d = store.decision(id.parse().unwrap()).await.unwrap().unwrap();
    let mut ob = Outbox::new();
    ob.job(build_replan_job(d.repo_id, d.id));
    store
        .write_outbox(ob, reg.state().clock.now())
        .await
        .unwrap();
    reg.state().jobs.notify_enqueued();
    quiet(reg).await;
}

fn job_of<'a>(jobs: &'a [Value], package: &str, state: &str) -> &'a Value {
    let found: Vec<_> = of(jobs, package)
        .into_iter()
        .filter(|j| j["state"] == state)
        .collect();
    assert_eq!(found.len(), 1, "{package} {state}: {jobs:#?}");
    found[0]
}

/// Leases up to `max` builds for either image, as an admin.
async fn lease(reg: &Reg, max: u32) -> Vec<Value> {
    let caps: Vec<String> = [image("4.5").to_owned(), new_image()]
        .iter()
        .map(|i| {
            let digest = i.rsplit_once('@').unwrap().1;
            registry_worker_kit::build::capability(TARGET, "4.5", digest)
        })
        .collect();
    let mut out = Vec::new();
    for cap in caps {
        let r = reg
            .post(
                "/api/v1/jobs/lease",
                json!({ "kinds": ["build"], "capabilities": [cap], "max": max,
                        "wait": "1s", "worker": "rebuild-test" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        out.extend(r.json()["jobs"].as_array().unwrap().clone());
    }
    out
}

/// Ends a leased job; nothing is recorded of it.
async fn cancel(reg: &Reg, j: &Value) {
    let r = reg
        .post(
            &format!("/api/v1/jobs/{}/result", j["id"].as_str().unwrap()),
            json!({ "fencing": j["fencing"], "idempotency_key": j["idempotency_key"],
                    "outcome": "cancelled" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
}

/// The packages leased, each ended at once, until nothing more is.
async fn all_leased(reg: &Reg) -> Vec<String> {
    let mut seen = Vec::new();
    loop {
        let got = lease(reg, 10).await;
        if got.is_empty() {
            return seen;
        }
        for j in &got {
            seen.push(j["payload"]["source"]["package"].as_str().unwrap().into());
            cancel(reg, j).await;
        }
    }
}

/// The build that `spender` began ran into its time limit: more than the
/// day's budget of the tests that use it (half a CPU-hour, two CPUs).
const BUDGET: &str = "daily_cpu_hours = 0.5\ncpus = 2\n";
async fn spend_the_day(reg: &Reg, clock: &OffsetClock) {
    publish(reg, "cran", "spender", "1.0", "").await;
    wait_builds(reg, 30, |j| of(j, "spender").len() == 1).await;
    quiet(reg).await;
    let got = lease(reg, 1).await;
    assert_eq!(got[0]["payload"]["source"]["package"], "spender");
    clock.set(clock.now() + HOUR);
}

/// Crit 1 (F244), criterion 7 of the scope: a new version of a `LinkingTo`
/// dependency builds its dependant again, in the last band; clients keep the
/// binary there until the new one takes its name over, everywhere at once. An
/// `Imports` dependant stays as it is. The view of the day before lists and
/// serves the old bytes.
#[tokio::test(flavor = "multi_thread")]
async fn a_linking_to_dependency_brings_another_binary() {
    for b in backends() {
        let at = Some(midnight() + 20 * HOUR);
        let (reg, clock) = sched::start(b, &["4.5"], POLICY, "", at).await;
        sched::hosted(&reg, "cran").await;
        publish(&reg, "cran", "rcpplike", "1.0", "").await;
        publish(&reg, "cran", "linker", "1.0", "LinkingTo: rcpplike\n").await;
        publish(&reg, "cran", "importer", "1.0", "Imports: rcpplike\n").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let first = body(&reg, &live("linker")).await;
        let importer = body(&reg, &live("importer")).await;
        served(&reg, "linker", &first).await;
        clock.set(midnight() + 24 * HOUR + HOUR / 2);
        reg.wait_closed(DAY1).await;
        let seq = reg.last_seq().await;

        publish(&reg, "cran", "rcpplike", "1.1", "").await;
        let jobs = wait_builds(&reg, 30, |j| of(j, "linker").len() == 2).await;
        quiet(&reg).await;
        let new = job_of(&jobs, "linker", "queued");
        assert_eq!(new["priority"], priority::BUILD_REBUILD, "{new}");
        assert_eq!(new["payload"]["linking_to"]["rcpplike"], "1.1");
        served(&reg, "linker", &first).await;
        let built = build_on(&reg, image("4.5"), "4.5.2").await;
        assert_eq!(built, ["rcpplike", "linker"], "{b:?}");

        let second = body(&reg, &live("linker")).await;
        assert!(second != first, "{b:?}: the first is served still");
        served(&reg, "linker", &second).await;
        served(&reg, "importer", &importer).await;
        assert_eq!(of(&reg.jobs("build").await, "importer").len(), 1);
        let day = |p: &str| p.replacen("/cran/", &format!("/cran@{DAY1}/"), 1);
        assert!(body(&reg, &day(&live("linker"))).await == first);
        let old_index = body(&reg, &day(&index())).await;
        let old_index = String::from_utf8(old_index).unwrap();
        assert!(old_index.contains(&md5_hex(&first)), "{old_index}");

        let events = superseded(&reg, seq, "linker").await;
        assert_eq!(events.len(), 1, "{events:#?}");
        let e = &events[0];
        assert_eq!(e["cause"], "linking_to");
        assert_eq!(e["old_digest"], digest(&first).to_string());
        assert_eq!(e["new_digest"], digest(&second).to_string());
        assert_eq!(e["new_key"], new["idempotency_key"]);
        assert_ne!(e["old_key"], e["new_key"]);
        reg.stop().await;
    }
}

/// Criterion 8 and ruling F779: another image digest builds every binary
/// again, below everything else and only within the day's budget. A hosted
/// build is leased past it, also one that needs a package whose rebuild
/// waits. The digest put back brings the earlier binary back, with no build.
#[tokio::test(flavor = "multi_thread")]
async fn an_image_refresh_keeps_to_the_budget_and_can_be_undone() {
    for b in backends() {
        let t0 = midnight() + 10 * HOUR;
        let build = format!("{BUDGET}{POLICY}");
        let (reg, clock, text) = sched::start_text(b, &["4.5"], &build, "", Some(t0)).await;
        sched::hosted(&reg, "cran").await;
        publish(&reg, "cran", "appr", "1.0", "").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let first = body(&reg, &live("appr")).await;

        let refreshed = text.replace(image("4.5"), &new_image());
        assert_ne!(text, refreshed);
        let reg = reg.restart_clocked(&refreshed, clock.clone()).await;
        let jobs = wait_builds(&reg, 60, |j| of(j, "appr").len() == 2).await;
        quiet(&reg).await;
        let new = job_of(&jobs, "appr", "queued");
        assert_eq!(new["priority"], priority::BUILD_REBUILD, "{new}");
        assert_eq!(new["payload"]["image"], new_image());
        served(&reg, "appr", &first).await;

        spend_the_day(&reg, &clock).await;
        publish(&reg, "cran", "user", "1.0", "Imports: appr\n").await;
        let jobs = wait_builds(&reg, 30, |j| of(j, "user").len() == 1).await;
        quiet(&reg).await;
        assert!(!sched::parked(one(&jobs, "user")), "it waits for nothing");
        // The spender's lease runs out and it is asked for again.
        let mut seen = Vec::new();
        for _ in 0..3 {
            seen.extend(all_leased(&reg).await);
            clock.set(clock.now() + 60_000);
        }
        assert!(seen.contains(&"user".to_owned()), "{b:?}: {seen:?}");
        assert!(!seen.contains(&"appr".to_owned()), "{b:?}: {seen:?}");
        served(&reg, "appr", &first).await;

        // The next day has a budget of its own.
        clock.set(midnight() + 24 * HOUR + HOUR);
        let seq = reg.last_seq().await;
        let built = build_on(&reg, &new_image(), "4.5.2").await;
        assert!(built.contains(&"appr".to_owned()), "{b:?}: {built:?}");
        let second = body(&reg, &live("appr")).await;
        assert!(first != second);
        served(&reg, "appr", &second).await;
        let events = superseded(&reg, seq, "appr").await;
        assert_eq!(events.len(), 1, "{events:#?}");
        assert_eq!(events[0]["cause"], "image");

        // Put back: the bytes built on it come back, audited.
        let builds = of(&reg.jobs("build").await, "appr").len();
        let reg = reg.restart_clocked(&text, clock.clone()).await;
        let md5 = md5_hex(&first);
        wait_text(&reg, &index(), 60, |t| t.contains(&md5)).await;
        served(&reg, "appr", &first).await;
        quiet(&reg).await;
        assert_eq!(of(&reg.jobs("build").await, "appr").len(), builds);
        let events = superseded(&reg, seq, "appr").await;
        assert_eq!(events.len(), 2, "{events:#?}");
        assert_eq!(events[1]["cause"], "returned");
        assert_eq!(events[1]["new_digest"], digest(&first).to_string());
        assert_eq!(events[1]["new_key"], events[0]["old_key"]);
        reg.stop().await;
    }
}

/// Crit 3 (K3), criteria 9, 10 and 15, and ruling F785: a quarantined
/// dependency holds a binary; it is built again with another version, at
/// once and in the backlog's band, and served under its name while the
/// dependency stays quarantined. Held a second time it is built a third
/// time. Cleared, nothing moves back. The day before shows the first binary,
/// refused for its own dependency for as long as that is quarantined.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_binary_is_built_again_without_what_holds_it() {
    for b in backends() {
        let at = Some(midnight() + 20 * HOUR);
        let (reg, clock) = sched::start(b, &["4.5"], POLICY, "", at).await;
        sched::hosted(&reg, "cran").await;
        let dep1 = publish(&reg, "cran", "depq", "1.0", "").await;
        let appr = publish(&reg, "cran", "appr", "1.0", "Imports: depq\n").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let first = body(&reg, &live("appr")).await;
        clock.set(midnight() + 24 * HOUR + HOUR / 2);
        reg.wait_closed(DAY1).await;
        let day1 = live("appr").replacen("/cran/", &format!("/cran@{DAY1}/"), 1);
        assert!(body(&reg, &day1).await == first);
        let seq = reg.last_seq().await;
        let held = async |path: &str| {
            let r = reg.get(path).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(r.header("x-openseat-error"), Some("artifact.quarantined"));
        };

        // No other version: nothing can be built, and nothing is.
        moved(&reg, &dep1, "quarantine", "quarantined").await;
        held(&live("appr")).await;
        assert_eq!(of(&reg.jobs("build").await, "appr").len(), 1);
        // One comes: built with it.
        let dep2 = publish(&reg, "cran", "depq", "1.1", "").await;
        wait_builds(&reg, 30, |j| of(j, "appr").len() == 2).await;
        quiet(&reg).await;
        held(&live("appr")).await;
        planned_again(&reg, &appr).await;
        assert_eq!(of(&reg.jobs("build").await, "appr").len(), 2, "one name");
        build_on(&reg, image("4.5"), "4.5.2").await;
        let second = body(&reg, &live("appr")).await;
        assert!(second != first);
        served(&reg, "appr", &second).await;
        held(&day1).await;

        // Held again, another version being there: at once.
        let dep3 = publish(&reg, "cran", "depq", "1.2", "").await;
        quiet(&reg).await;
        assert_eq!(of(&reg.jobs("build").await, "appr").len(), 2, "Imports");
        moved(&reg, &dep2, "quarantine", "quarantined").await;
        held(&live("appr")).await;
        let jobs = reg.jobs("build").await;
        let third = job_of(&jobs, "appr", "queued");
        assert_eq!(third["priority"], priority::BUILD_BACKLOG, "{third}");
        assert_eq!(third["payload"]["deps"][0]["version"], "1.2");
        build_on(&reg, image("4.5"), "4.5.3").await;
        let third = body(&reg, &live("appr")).await;
        assert!(third != second && third != first);
        served(&reg, "appr", &third).await;
        held(&day1).await;

        let events = superseded(&reg, seq, "appr").await;
        assert_eq!(events.len(), 2, "{events:#?}");
        let keys: Vec<&str> = events
            .iter()
            .flat_map(|e| [&e["old_key"], &e["new_key"]])
            .map(|k| k.as_str().unwrap())
            .collect();
        assert_eq!(keys[1], keys[2]);
        let base = keys[0];
        for k in [keys[1], keys[3]] {
            assert!(k.starts_with(&format!("{base}:r")), "{k} of {base}");
        }
        assert_ne!(keys[1], keys[3], "no way back to one that was held");
        assert!(events.iter().all(|e| e["cause"] == "dependency_hold"));

        // Cleared, oldest first: the name keeps what it has, by itself and
        // when planned again.
        let builds = reg.jobs("build").await.len();
        moved(&reg, &dep1, "clear", "published").await;
        assert!(body(&reg, &day1).await == first, "its own hold is over");
        moved(&reg, &dep2, "clear", "published").await;
        planned_again(&reg, &appr).await;
        served(&reg, "appr", &third).await;
        assert_eq!(superseded(&reg, seq, "appr").await.len(), 2);
        assert_eq!(reg.jobs("build").await.len(), builds);
        drop(dep3);
        reg.stop().await;
    }
}

/// Criterion 11: cleared before its rebuild is built, a binary keeps its
/// name; the rebuild is a spare that nothing publishes over it.
#[tokio::test(flavor = "multi_thread")]
async fn a_hold_cleared_in_time_changes_nothing() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        sched::hosted(&reg, "cran").await;
        let dep = publish(&reg, "cran", "depq", "1.0", "").await;
        publish(&reg, "cran", "appr", "1.0", "Imports: depq\n").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let first = body(&reg, &live("appr")).await;
        publish(&reg, "cran", "depq", "1.1", "").await;
        moved(&reg, &dep, "quarantine", "quarantined").await;
        wait_builds(&reg, 30, |j| of(j, "appr").len() == 2).await;
        moved(&reg, &dep, "clear", "published").await;
        let seq = reg.last_seq().await;
        let built = build_on(&reg, image("4.5"), "4.5.2").await;
        assert!(built.contains(&"appr".to_owned()), "{built:?}");
        served(&reg, "appr", &first).await;
        assert!(superseded(&reg, seq, "appr").await.is_empty(), "{b:?}");
        reg.stop().await;
    }
}

/// The demands recorded for a binary that is held.
async fn held_demands(reg: &Reg) -> Vec<Value> {
    let mut events = reg.events(0).await;
    events.retain(|e| e["type"] == "binary.requested" && e["payload"]["held_by"].is_string());
    events
}

async fn refused_for_a_dependency(reg: &Reg, path: &str) {
    let r = ua_get(reg, path).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    assert_eq!(r.header("x-openseat-error"), Some("artifact.quarantined"));
    assert_eq!(r.header("x-package-type"), None);
    // It learns no more than before.
    let body = r.json();
    assert!(body["detail"].is_null(), "{body}");
}

/// Ruling F785: what one quarantine holds is built inside the budget. A
/// client that asks for a held binary raises its rebuild past it, as does the
/// next ordinary plan, and neither a further quarantine nor a plan run twice
/// lowers it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_quarantine_spends_no_more_than_the_budget() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("depq", "1.0", "");
        up.add_package("appr", "1.0", "Imports: depq\n");
        let t0 = midnight() + 10 * HOUR;
        let build = format!("{BUDGET}{POLICY}");
        let (reg, clock) = sched::start(b, &["4.5"], &build, "", Some(t0)).await;
        sched::proxy(&reg, "prox", &up.url).await;
        sched::hosted(&reg, "cran").await;
        let ppm = ppm_path("prox", "appr", "1.0");
        reg.wait_text(&ppm, |_| true).await;
        ua_get(&reg, &ppm).await;
        wait_builds(&reg, 60, |j| of(j, "appr").len() == 1).await;
        publish(&reg, "cran", "hdep", "1.0", "").await;
        let hosted = publish(&reg, "cran", "happ", "1.0", "Imports: hdep\n").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;

        // Another version of each, then the one in use quarantined.
        up.add_package("depq", "1.1", "");
        clock.set(clock.now() + HOUR);
        let newer = ppm_path("prox", "depq", "1.1");
        reg.wait_text(&newer, |_| true).await;
        ua_get(&reg, &newer).await;
        wait_builds(&reg, 60, |j| of(j, "depq").len() == 2).await;
        publish(&reg, "cran", "hdep", "1.1", "").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let dep = holder(&reg, "prox", "depq", "depq_1.0.tar.gz").await.id;
        let hdep = holder(&reg, "cran", "hdep", "hdep_1.0.tar.gz").await.id;
        for d in [dep, hdep] {
            moved(&reg, &d.to_string(), "quarantine", "quarantined").await;
        }
        let jobs = wait_builds(&reg, 30, |j| {
            of(j, "appr").len() == 2 && of(j, "happ").len() == 2
        })
        .await;
        let band = |jobs: &[Value], p: &str| job_of(jobs, p, "queued")["priority"].clone();
        for p in ["appr", "happ"] {
            assert_eq!(band(&jobs, p), priority::BUILD_BACKLOG, "{b:?} {p}");
        }
        spend_the_day(&reg, &clock).await;
        let seen = all_leased(&reg).await;
        for p in ["appr", "happ"] {
            assert!(!seen.contains(&p.to_owned()), "{b:?}: {seen:?}");
        }

        // Asked for, though its source was served the same day already: the
        // answer is the same, and it is wanted once.
        for _ in 0..3 {
            refused_for_a_dependency(&reg, &ppm).await;
        }
        wait_builds(&reg, 30, |j| band(j, "appr") == priority::BUILD_ON_DEMAND).await;
        refused_for_a_dependency(&reg, &ppm).await;
        quiet(&reg).await;
        assert_eq!(held_demands(&reg).await.len(), 1, "{b:?}");
        // An ordinary plan wants the other in its tier's band.
        planned_again(&reg, &hosted).await;
        let jobs = reg.jobs("build").await;
        assert_eq!(band(&jobs, "appr"), priority::BUILD_ON_DEMAND, "{b:?}");
        assert_eq!(band(&jobs, "happ"), priority::BUILD, "{b:?}");
        let st = reg.state();
        for (repo, d) in [("prox", dep), ("cran", hdep)] {
            let repo = common::supersede::repository(&reg, repo).await;
            let mut ob = Outbox::new();
            ob.job(build_plan_job(repo.id, d));
            st.store.write_outbox(ob, clock.now()).await.unwrap();
        }
        st.jobs.notify_enqueued();
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        assert_eq!(band(&jobs, "appr"), priority::BUILD_ON_DEMAND, "{b:?}");
        assert_eq!(band(&jobs, "happ"), priority::BUILD, "{b:?}");
        assert_eq!(of(&jobs, "appr").len(), 2, "queued once");
        let seen = all_leased(&reg).await;
        for p in ["appr", "happ"] {
            assert!(seen.contains(&p.to_owned()), "{b:?}: {seen:?}");
        }
        drop(st);
        reg.stop().await;
        up.stop();
    }
}

/// A refused download is demand for another build only where one would end the
/// refusal: not for a binary or a source quarantined itself, not where the
/// repository or the target gets no builds or the on-demand tier is off, not
/// for a `HEAD`. Through a virtual it is its member's.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_hold_for_a_dependency_is_demand() {
    for b in backends() {
        let (mut reg, clock, text) = sched::start_text(b, &["4.5"], POLICY, "", None).await;
        sched::hosted(&reg, "cran").await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "all", "kind": "virtual", "repo_type": "cran",
                        "visibility": "public", "config": { "members": ["cran"] } }),
            )
            .await;
        assert!(r.status.is_success(), "{}", r.json());
        let dep = publish(&reg, "cran", "depq", "1.0", "").await;
        let source = publish(&reg, "cran", "appr", "1.0", "Imports: depq\n").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let binary = holder(&reg, "cran", "appr", &file("appr")).await.id;
        let binary = binary.to_string();
        // Known clean, so that it can be cleared.
        word(&reg, &body(&reg, &live("appr")).await, "clean", json!([])).await;
        moved(&reg, &dep, "quarantine", "quarantined").await;
        let ppm = ppm_path("cran", "appr", "1.0");
        let asked = async |reg: &Reg, why: &str| {
            assert_eq!(ua_get(reg, &ppm).await.status, StatusCode::FORBIDDEN);
            // Recorded in the background.
            tokio::time::sleep(Duration::from_millis(700)).await;
            assert!(held_demands(reg).await.is_empty(), "{b:?}: {why}");
        };

        for (id, why) in [(&source, "its source"), (&binary, "the binary itself")] {
            moved(&reg, id, "quarantine", "quarantined").await;
            asked(&reg, why).await;
            moved(&reg, id, "clear", "published").await;
        }
        sql(&reg, "UPDATE repositories SET state = 'read_only'").await;
        asked(&reg, "a read-only repository").await;
        sql(&reg, "UPDATE repositories SET state = 'active'").await;
        let head = reg.http.head(format!("{}{ppm}", reg.base));
        let head = reg.send(head.header("user-agent", sched::R45)).await;
        assert_eq!(head.status, StatusCode::FORBIDDEN);
        assert!(held_demands(&reg).await.is_empty(), "{b:?}: HEAD");
        let name = format!("name = \"{TARGET}\"");
        for (from, to, why) in [
            (POLICY, r#"policy = ["hosted"]"#.to_owned(), "no such tier"),
            (
                &name,
                format!("{name}\nenabled = false"),
                "the target is off",
            ),
        ] {
            let other = text.replace(from, &to);
            assert_ne!(other, text);
            reg = reg.restart_clocked(&other, clock.clone()).await;
            asked(&reg, why).await;
        }
        let reg = reg.restart_clocked(&text, clock.clone()).await;
        for path in [&ppm_path("all", "appr", "1.0"), &ppm, &ppm] {
            refused_for_a_dependency(&reg, path).await;
            let until = Instant::now() + Duration::from_secs(30);
            while held_demands(&reg).await.is_empty() {
                assert!(Instant::now() < until, "{b:?}: never recorded");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        quiet(&reg).await;
        let e = held_demands(&reg).await;
        assert_eq!(e.len(), 1, "{e:#?}");
        let repo = common::supersede::repository(&reg, "cran").await;
        assert_eq!(e[0]["repo_id"], repo.id.to_string());
        assert_eq!(e[0]["payload"]["requested_repo"], "all");

        // Found malicious: a build would not end it.
        let bytes = holder(&reg, "cran", "appr", &file("appr")).await;
        let bytes = digest_of(&reg, &bytes).await;
        let mal = json!([{ "id": "MAL-1", "kind": "malware", "severity": "critical" }]);
        let v = registry_lifecycle::NewVerdict {
            digest: bytes,
            adapter: "osv".into(),
            adapter_version: "test".into(),
            db_epoch: "later".into(),
            status: "completed".into(),
            verdict: "malicious".into(),
            envelope: json!({ "findings": mal }),
        };
        reg.state()
            .lifecycle()
            .record_verdict(None, v)
            .await
            .unwrap();
        clock.set(clock.now() + 2 * sched::DAY_MS);
        assert_eq!(ua_get(&reg, &ppm).await.status, StatusCode::FORBIDDEN);
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(held_demands(&reg).await.len(), 1, "{b:?}: malicious");
        reg.stop().await;
    }
}

/// Copies the row of `table` whose `by` is `key`, with the columns `set`
/// changed.
async fn copy(db: &mut sqlx::AnyConnection, table: &str, by: (&str, &str), set: &[(&str, String)]) {
    let q = format!("SELECT * FROM {table} WHERE {} = '{}' LIMIT 1", by.0, by.1);
    let row = sqlx::query(sqlx::AssertSqlSafe(q))
        .fetch_one(&mut *db)
        .await
        .unwrap();
    let names: Vec<&str> = row.columns().iter().map(|c| c.name()).collect();
    let values: Vec<String> = names
        .iter()
        .map(|n| {
            let new = set.iter().find(|(c, _)| c == n);
            new.map_or_else(|| (*n).to_owned(), |(_, v)| format!("'{v}'"))
        })
        .collect();
    let q = format!(
        "INSERT INTO {table} ({}) SELECT {} FROM {table} WHERE {} = '{}'",
        names.join(", "),
        values.join(", "),
        by.0,
        by.1
    );
    sqlx::query(sqlx::AssertSqlSafe(q))
        .execute(&mut *db)
        .await
        .unwrap();
}

/// Ruling F785: what one quarantine holds is planned at most two hundred
/// sources to a commit, each once, also across a restart between two.
#[tokio::test(flavor = "multi_thread")]
async fn a_quarantine_plans_what_it_holds_in_pages() {
    const MORE: usize = 449;
    for b in backends() {
        let (reg, _clock, text) = sched::start_text(b, &["4.5"], POLICY, "", None).await;
        sched::hosted(&reg, "cran").await;
        let dep = publish(&reg, "cran", "depq", "1.0", "").await;
        let source = publish(&reg, "cran", "appr", "1.0", "Imports: depq\n").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let binary = holder(&reg, "cran", "appr", &file("appr")).await;
        let bytes = digest_of(&reg, &binary).await;
        let st = reg.state();
        let key = st.store.builds_by_binary(bytes).await.unwrap().remove(0);
        let src = holder(&reg, "cran", "appr", "appr_1.0.tar.gz").await;
        assert_eq!(src.id.to_string(), source);
        // As many more, whose own plans do nothing: their sources were taken
        // back.
        let mut db = common::writable_db(&reg).await;
        let id = |i: usize| format!("019a0000-0000-7000-8000-{i:012}");
        let (blob, was) = (bytes.to_string(), binary.id.to_string());
        for i in 0..MORE {
            let digest = |n: usize| format!("sha256:{:064x}", n + 1);
            let (a, d) = (id(4 * i), id(4 * i + 1));
            for (table, by, set) in [
                ("blobs", ("digest", &blob), vec![("digest", digest(i))]),
                (
                    "artifacts",
                    ("digest", &blob),
                    vec![("id", a.clone()), ("digest", digest(i))],
                ),
                (
                    "decisions",
                    ("id", &source),
                    vec![
                        ("id", d.clone()),
                        ("artifact_id", a.clone()),
                        ("package", format!("held{i}")),
                        ("policy_revision", "source".into()),
                        ("current", "0".into()),
                        ("state", "rejected".into()),
                    ],
                ),
                (
                    "decisions",
                    ("id", &was),
                    vec![
                        ("id", id(4 * i + 2)),
                        ("artifact_id", a.clone()),
                        ("package", format!("held{i}")),
                        ("derived_from_decision_id", d.clone()),
                    ],
                ),
                (
                    "build_keys",
                    ("cache_key", &key.cache_key),
                    vec![
                        ("cache_key", format!("build:held{i}")),
                        ("binary_digest", digest(i)),
                    ],
                ),
                (
                    "build_deps",
                    ("cache_key", &key.cache_key),
                    vec![("cache_key", format!("build:held{i}"))],
                ),
            ] {
                copy(&mut db, table, (by.0, by.1), &set).await;
            }
        }
        db.close().await.unwrap();

        sched::stand_down(&reg).await;
        let r = reg.transition(&dep, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        // The first page, and a crash before the job is done.
        let repo = common::supersede::repository(&reg, "cran").await;
        let mut ob = Outbox::new();
        ob.job(build_plan_job(repo.id, dep.parse().unwrap()));
        st.store.write_outbox(ob, st.clock.now()).await.unwrap();
        let first = format!("build.plan:{dep}");
        let job = st.store.job_by_key("build.plan", &first).await;
        let mut job = job.unwrap().unwrap();
        let mut pages = Vec::new();
        loop {
            let ob = st.builds.plan(&job).await.unwrap();
            let plans = |mark: &str| {
                let of = ob.jobs.iter().filter(|j| j.kind == "build.plan");
                of.filter(|j| j.idempotency_key.contains(mark)).count()
            };
            pages.push(plans(":held"));
            let next = ob
                .jobs
                .iter()
                .find(|j| j.payload["holds_after"].is_string());
            let next = next.map(|j| j.payload.clone());
            if pages.len() == 1 {
                st.store.write_outbox(ob, st.clock.now()).await.unwrap();
            }
            match next {
                Some(p) => job.payload = p,
                None => break,
            }
        }
        assert_eq!(pages, [200, 200, 50], "{b:?}");
        drop(st);
        let reg = restart_later(reg, &text).await;
        let until = Instant::now() + Duration::from_secs(120);
        loop {
            let jobs = reg.jobs("build.plan").await;
            let held: Vec<_> = jobs
                .iter()
                .filter(|j| j["idempotency_key"].as_str().unwrap().ends_with(":held"))
                .collect();
            if held.len() == MORE + 1 && held.iter().all(|j| j["state"] == "done") {
                break;
            }
            assert!(Instant::now() < until, "{b:?}: {} held", held.len());
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        reg.stop().await;
    }
}

/// Criteria 12 and 13 (F485): a dependency published while a build that uses
/// the one before it runs. Whether that build ends before or after the one
/// with the new version, the name ends with the new version's.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_result_never_wins() {
    for b in backends() {
        for late_last in [true, false] {
            let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
            sched::hosted(&reg, "cran").await;
            publish(&reg, "cran", "rcpplike", "1.0", "").await;
            publish(&reg, "cran", "linker", "1.0", "LinkingTo: rcpplike\n").await;
            quiet(&reg).await;
            let (slow, fake, _w1) = runner(&reg, image("4.5"), "4.5.1").await;
            assert_eq!(run_one(&reg, &slow).await.as_deref(), Some("rcpplike"));
            quiet(&reg).await;
            fake.hold();
            let slow = tokio::spawn(async move { slow.run_once("5s").await.unwrap() });
            let until = Instant::now() + Duration::from_secs(60);
            while fake.waiting() == 0 {
                assert!(Instant::now() < until, "never began");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            publish(&reg, "cran", "rcpplike", "1.1", "").await;
            wait_builds(&reg, 30, |j| of(j, "linker").len() == 2).await;
            quiet(&reg).await;
            if late_last {
                let built = build_on(&reg, image("4.5"), "4.5.2").await;
                assert_eq!(built, ["rcpplike", "linker"]);
                let new = body(&reg, &live("linker")).await;
                fake.release();
                assert!(slow.await.unwrap().is_some());
                quiet(&reg).await;
                reg.settle().await;
                served(&reg, "linker", &new).await;
                let n = superseded(&reg, 0, "linker").await.len();
                assert_eq!(n, 0, "{b:?}: never replaced");
            } else {
                fake.release();
                assert!(slow.await.unwrap().is_some());
                quiet(&reg).await;
                reg.settle().await;
                let old = body(&reg, &live("linker")).await;
                build_on(&reg, image("4.5"), "4.5.2").await;
                let new = body(&reg, &live("linker")).await;
                assert!(new != old, "{b:?}: built with the version before");
                served(&reg, "linker", &new).await;
                let e = superseded(&reg, 0, "linker").await;
                assert_eq!(e.len(), 1, "{e:#?}");
                assert_eq!(e[0]["cause"], "linking_to");
            }
            reg.stop().await;
        }
    }
}

/// Criterion 18: a rebuild that fails leaves what is served served and what
/// is held held, and is not built again for the same inputs.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_rebuild_changes_nothing() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        sched::hosted(&reg, "cran").await;
        publish(&reg, "cran", "rcpplike", "1.0", "").await;
        let dep = publish(&reg, "cran", "depq", "1.0", "").await;
        let linker = publish(&reg, "cran", "linker", "1.0", "LinkingTo: rcpplike\n").await;
        let app = publish(&reg, "cran", "appr", "1.0", "Imports: depq\n").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let first = body(&reg, &live("linker")).await;
        publish(&reg, "cran", "rcpplike", "1.1", "").await;
        publish(&reg, "cran", "depq", "1.1", "").await;
        moved(&reg, &dep, "quarantine", "quarantined").await;
        wait_builds(&reg, 30, |j| {
            of(j, "linker").len() == 2 && of(j, "appr").len() == 2
        })
        .await;
        let fake = FakeEngine::new()
            .r_version("4.5", "4.5.2")
            .failing(&["linker", "appr"]);
        let (runner, _work) = runner_of(&reg, image("4.5"), &fake).await;
        while run_one(&reg, &runner).await.is_some() {}
        quiet(&reg).await;
        for id in [&linker, &app] {
            planned_again(&reg, id).await;
        }
        served(&reg, "linker", &first).await;
        assert_eq!(reg.get(&live("appr")).await.status, StatusCode::FORBIDDEN);
        let jobs = reg.jobs("build").await;
        assert_eq!((of(&jobs, "linker").len(), of(&jobs, "appr").len()), (2, 2));
        let open = jobs.iter().filter(|j| j["state"] == "queued").count();
        assert_eq!(open, 0, "{b:?}: {jobs:#?}");
        reg.stop().await;
    }
}

/// Another process, two days on: the lease of [`sched::stand_down`] ended.
async fn restart_later(reg: Reg, text: &str) -> Reg {
    let now = reg.state().clock.now();
    let clock = Arc::new(OffsetClock::at(now + 2 * sched::DAY_MS));
    reg.restart_clocked(text, clock).await
}

/// Criterion 19 (P2): the process ends after it recorded a rebuild and
/// before anything planned it: the plan was recorded with it, and the binary
/// takes the name after the restart. The plan is of that build alone (ruling
/// F780): another build of the source keeps its band.
#[tokio::test(flavor = "multi_thread")]
async fn a_crash_after_a_rebuild_loses_nothing() {
    for b in backends() {
        let minors = ["4.4", "4.5"];
        let (reg, _clock, text) = sched::start_text(b, &minors, POLICY, "", None).await;
        sched::hosted(&reg, "cran").await;
        publish(&reg, "cran", "rcpplike", "1.0", "").await;
        publish(&reg, "cran", "linker", "1.0", "LinkingTo: rcpplike\n").await;
        quiet(&reg).await;
        sql(
            &reg,
            "UPDATE jobs SET priority = 63 WHERE kind = 'build' AND payload LIKE '%\"r_minor\":\"4.4\"%'",
        )
        .await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let of_44 = |jobs: &[Value]| {
            let bands: Vec<_> = jobs
                .iter()
                .filter(|j| j["payload"]["r_minor"] == "4.4")
                .map(|j| j["priority"].as_i64().unwrap())
                .collect();
            assert!(!bands.is_empty());
            bands
        };
        let bands = of_44(&reg.jobs("build").await);
        assert!(bands.iter().all(|p| *p == 63), "{b:?}: {bands:?}");
        let first = body(&reg, &live("linker")).await;

        publish(&reg, "cran", "rcpplike", "1.1", "").await;
        wait_builds(&reg, 30, |j| of(j, "linker").len() == 4).await;
        quiet(&reg).await;
        sched::stand_down(&reg).await;
        let (runner, _fake, _work) = runner(&reg, image("4.5"), "4.5.2").await;
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("rcpplike"));
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("linker"));
        drop(runner);
        assert!(body(&reg, &live("linker")).await == first, "nobody planned");
        let reg = restart_later(reg, &text).await;
        let until = Instant::now() + Duration::from_secs(60);
        while body(&reg, &live("linker")).await == first {
            assert!(Instant::now() < until, "{b:?}: never replaced");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        quiet(&reg).await;
        assert_eq!(superseded(&reg, 0, "linker").await.len(), 1);
        reg.stop().await;
    }
}

/// Ruling F782: in a cycle, the plan of an older version does not replace the
/// binary built with the newest, and that of the newest does replace the one
/// built with the older.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_version_replaces_nothing_in_a_cycle() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        sched::hosted(&reg, "cran").await;
        publish(&reg, "cran", "loopd", "1.0", "LinkingTo: loopa\n").await;
        let old = publish(&reg, "cran", "loopa", "1.0", "Imports: loopd\n").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let first = body(&reg, &live("loopd")).await;
        publish(&reg, "cran", "loopa", "1.1", "Imports: loopd\n").await;
        wait_builds(&reg, 30, |j| of(j, "loopd").len() == 2).await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.2").await;
        let second = body(&reg, &live("loopd")).await;
        assert!(second != first, "{b:?}: the dependency is not starved");
        for _ in 0..2 {
            planned_again(&reg, &old).await;
        }
        served(&reg, "loopd", &second).await;
        assert_eq!(superseded(&reg, 0, "loopd").await.len(), 1, "{b:?}");
        reg.stop().await;
    }
}

/// Test 10 of ruling F539 and ruling F784: on a store that may hold nodes of
/// a release that serves held bytes, nothing is replaced. On Postgres the
/// operator says when, and what was skipped is planned then, by itself. On
/// SQLite there is no other node: the first rebuild raises the floor.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_replaced_before_the_fleet_is_ready() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        sched::hosted(&reg, "cran").await;
        publish(&reg, "cran", "rcpplike", "1.0", "").await;
        publish(&reg, "cran", "linker", "1.0", "LinkingTo: rcpplike\n").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let first = body(&reg, &live("linker")).await;
        let passes = async || {
            let j = reg.jobs("build.scope").await;
            j[0]["result"]["generation"].as_i64().unwrap()
        };
        let before = passes().await;
        sql(&reg, "UPDATE schema_migrations SET min_compatible = 1").await;
        sql(
            &reg,
            "UPDATE nodes SET steady_since = steady_since - 3600000",
        )
        .await;
        publish(&reg, "cran", "rcpplike", "1.1", "").await;
        wait_builds(&reg, 30, |j| of(j, "rcpplike").len() == 2).await;
        quiet(&reg).await;
        if b == common::Backend::Postgres {
            build_on(&reg, image("4.5"), "4.5.2").await;
            assert_eq!(of(&reg.jobs("build").await, "linker").len(), 1);
            served(&reg, "linker", &first).await;
            assert_eq!(passes().await, before);
            let r = reg
                .post(
                    "/api/v1/fleet/finalize",
                    json!({ "all_nodes_upgraded": true }),
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
            assert_eq!(passes().await, before + 1);
        }
        let jobs = wait_builds(&reg, 60, |j| of(j, "linker").len() == 2).await;
        let new = job_of(&jobs, "linker", "queued");
        assert_eq!(new["priority"], priority::BUILD_REBUILD);
        build_on(&reg, image("4.5"), "4.5.2").await;
        let second = body(&reg, &live("linker")).await;
        assert!(second != first, "{b:?}");
        served(&reg, "linker", &second).await;
        assert_eq!(passes().await, before + 1, "{b:?}: one raise, one pass");
        assert!(refused(&reg, "linker").await.is_empty());
        reg.stop().await;
    }
}

/// `appd` and `appr` (which imports it), both built on the first image and
/// then again on [`new_image`], the second time while nobody plans: neither
/// has been replaced. The registry, its clock, the two source decisions and
/// the two rebuilds.
async fn two_waiting(b: common::Backend) -> (Reg, Arc<OffsetClock>, [String; 2], [Vec<u8>; 2]) {
    let (reg, clock, text) = sched::start_text(b, &["4.5"], POLICY, "", None).await;
    sched::hosted(&reg, "cran").await;
    let appd = publish(&reg, "cran", "appd", "1.0", "").await;
    let appr = publish(&reg, "cran", "appr", "1.0", "Imports: appd\n").await;
    quiet(&reg).await;
    build_on(&reg, image("4.5"), "4.5.1").await;
    let text = text.replace(image("4.5"), &new_image());
    let reg = reg.restart_clocked(&text, clock.clone()).await;
    wait_builds(&reg, 60, |j| j.len() == 4).await;
    quiet(&reg).await;
    sched::stand_down(&reg).await;
    let (runner, _fake, _work) = runner(&reg, &new_image(), "4.5.2").await;
    for _ in 0..2 {
        run_one(&reg, &runner).await.unwrap();
    }
    let jobs = reg.jobs("build").await;
    let rebuilt = async |p: &str| {
        let j = of(&jobs, p)
            .into_iter()
            .find(|j| j["payload"]["image"] == new_image())
            .unwrap();
        let key = j["idempotency_key"].as_str().unwrap();
        let k = reg.state().store.build_key(key).await.unwrap().unwrap();
        let blobs = BlobStore::local(&reg.blob_dir()).unwrap();
        let (digest, _) = k.binary.expect("built");
        let blob = blobs.promoted(digest).await.unwrap().expect("stored");
        blobs.read_promoted(&blob, 1 << 24).await.unwrap().to_vec()
    };
    let bytes = [rebuilt("appd").await, rebuilt("appr").await];
    (reg, clock, [appd, appr], bytes)
}

/// The required adapter's word on `bytes`, recorded by a node that judges
/// nothing.
async fn word(reg: &Reg, bytes: &[u8], word: &str, findings: Value) {
    static AT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
    let at = AT.fetch_add(1, Ordering::Relaxed);
    let v = registry_store::Verdict {
        id: registry_types::id::VerdictId::new(),
        created_at: at,
        digest: digest(bytes),
        adapter: "osv".into(),
        adapter_version: "elsewhere".into(),
        db_epoch: format!("x{at:06}"),
        status: "completed".into(),
        verdict: word.into(),
        job_id: None,
        envelope: json!({ "findings": findings }),
    };
    let store = &reg.state().store;
    store
        .record_verdict(&v, &[], Outbox::new(), 1)
        .await
        .unwrap();
}

/// Ruling F786: a rebuild that the policy keeps for review replaces nothing,
/// and is told once however often it is planned; found malicious it is told
/// again. Another package's rebuild goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_rebuild_is_reported_once() {
    for b in backends() {
        let (reg, _clock, [_, appr], [appd_new, appr_new]) = two_waiting(b).await;
        let first = body(&reg, &live("appr")).await;
        // Findings that name none are to be reviewed.
        word(&reg, &appr_new, "findings", json!([])).await;
        sched::resume(&reg).await;
        reg.state().jobs.notify_enqueued();
        quiet(&reg).await;
        reg.settle().await;
        served(&reg, "appd", &appd_new).await;
        served(&reg, "appr", &first).await;
        for _ in 0..2 {
            planned_again(&reg, &appr).await;
        }
        let told = refused(&reg, "appr").await;
        assert_eq!(told.len(), 1, "{b:?}: {told:#?}");
        let e = &told[0];
        assert_eq!(e["code"], "artifact.awaiting_review");
        assert_eq!(e["cause"], "image");
        assert_eq!(e["filename"], file("appr"));
        assert_eq!(e["served_digest"], digest(&first).to_string());
        assert_eq!(e["new_digest"], digest(&appr_new).to_string());
        assert!(e["remedy"].as_str().unwrap().contains("exemption"), "{e}");
        assert!(e["served_key"] != e["new_key"], "{e}");

        let mal = json!([{ "id": "MAL-1", "kind": "malware", "severity": "critical" }]);
        word(&reg, &appr_new, "malicious", mal).await;
        for _ in 0..2 {
            planned_again(&reg, &appr).await;
        }
        let told = refused(&reg, "appr").await;
        assert_eq!(told.len(), 2, "{b:?}: {told:#?}");
        assert_eq!(told[1]["code"], "policy.malicious");
        served(&reg, "appr", &first).await;
        assert!(refused(&reg, "appd").await.is_empty());
        reg.stop().await;
    }
}

fn lifecycle(reg: &Reg, clock: SharedClock) -> Lifecycle<SqlStore> {
    let st = reg.state();
    let blobs = BlobStore::local(&reg.blob_dir()).unwrap();
    let scanners = st.lifecycle().scanners().to_vec();
    Lifecycle::new(st.store.clone(), blobs, scanners, clock)
}

/// The registry's planner, over another lifecycle.
fn builds_by(reg: &Reg, lc: Lifecycle<SqlStore>, clock: SharedClock) -> Builds<SqlStore> {
    let st = reg.state();
    let repos = Repos::new(
        st.store.clone(),
        BlobStore::local(&reg.blob_dir()).unwrap(),
        lc,
        registry_server::app::type_registry(),
        clock.clone(),
        openseat_telemetry::Metrics::global(),
        1 << 24,
        4,
        reg.base.clone(),
        &reg.blob_dir().with_file_name("tmp"),
    );
    let cfg = st.builds.config().clone();
    Builds::new(st.store.clone(), repos, cfg, clock)
}

/// The plan of `appr` finds its dependency's rebuild put in place by
/// `appd`'s own plan between its look and its commit (each built key brings
/// a plan, so this is common): it is done, and nothing is tried again later.
/// Moved in between by something else, the same binary is replaced at the
/// next try.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_race_is_no_reason_to_come_back() {
    for b in backends() {
        for other_plan in [true, false] {
            let (reg, clock, [appd, appr], news) = two_waiting(b).await;
            let st = reg.state();
            let own = st.builds.clone();
            let job = replan(&reg, &appd).await;
            let mut hook: Option<BoxFuture<'static, ()>> = Some(if other_plan {
                Box::pin(async move { drop(own.plan(&job).await.unwrap()) })
            } else {
                let was = holder(&reg, "cran", "appd", &file("appd")).await;
                let st = reg.state();
                Box::pin(async move {
                    let p = registry_types::Principal::bootstrap_admin();
                    let yank = registry_types::Transition::Yank;
                    let lc = st.lifecycle();
                    lc.transition(&p, was.id, yank, was.revision, None)
                        .await
                        .unwrap();
                })
            });
            let hooked = Arc::new(HookClock {
                inner: clock.clone(),
                hook: std::sync::Mutex::new(Box::new(move || hook.take())),
            });
            let builds = builds_by(&reg, lifecycle(&reg, hooked), clock.clone());
            let ob = builds.plan(&replan(&reg, &appr).await).await.unwrap();
            let again = |j: &registry_store::NewJob| j.payload["later"].is_number();
            assert!(!ob.jobs.iter().any(again), "{b:?} {other_plan}: {ob:?}");
            for (p, bytes) in ["appd", "appr"].into_iter().zip(&news) {
                let now = holder(&reg, "cran", p, &file(p)).await;
                assert_eq!(digest_of(&reg, &now).await, digest(bytes), "{p}");
            }
            let n = superseded(&reg, 0, "appd").await.len();
            assert_eq!(n, 1, "{b:?} {other_plan}: replaced once");
            drop(st);
            reg.stop().await;
        }
    }
}

/// Ruling F787: a policy that cannot be asked now is asked three times for
/// one package and then for no other in that plan, which ends in time and
/// comes back later, by itself, five times at most. Then it is reported. One
/// that answers again lets both in.
#[tokio::test(flavor = "multi_thread")]
async fn a_policy_that_is_busy_ends_no_plan_and_no_loop() {
    for b in backends() {
        let (reg, clock, [_, appr], news) = two_waiting(b).await;
        for bytes in &news {
            word(&reg, bytes, "clean", json!([])).await;
        }
        asks_a_script(&reg, "cran").await;
        let told = Told::that(Err(Told::fault()));
        let st = reg.state();
        let lc = lifecycle(&reg, clock.clone()).decide_runner(told.clone());
        let builds = builds_by(&reg, lc, clock.clone());
        let refusals = |ob: &Outbox| {
            let of = ob.builds.iter();
            of.filter(|w| matches!(w, BuildWrite::Refused(_))).count()
        };
        let next = |ob: &Outbox| {
            let j = ob.jobs.iter().find(|j| j.payload["later"].is_number());
            j.map(|j| (j.payload.clone(), j.not_before.unwrap()))
        };
        let mut job = replan(&reg, &appr).await;
        let mut waits = Vec::new();
        for n in 1..=MAX_LATER {
            let ob = builds.plan(&job).await.unwrap();
            let asked = told.asked.swap(0, Ordering::SeqCst);
            assert_eq!(asked, 3, "{b:?}: of two packages, one is asked for");
            assert_eq!(refusals(&ob), 0, "{b:?}: it may do later");
            let (payload, at) = next(&ob).expect("it comes back");
            assert_eq!(payload["later"], n);
            waits.push(at - clock.now());
            job.payload = payload;
        }
        assert!(waits.windows(2).all(|w| w[0] < w[1]), "{waits:?}");
        // The last: nobody comes back for either, so each is tried, the
        // second once, and both are told of.
        let ob = builds.plan(&job).await.unwrap();
        assert_eq!(told.asked.swap(0, Ordering::SeqCst), 4, "{b:?}");
        assert!(next(&ob).is_none(), "{b:?}: not again by itself");
        assert_eq!(refusals(&ob), 2, "{b:?}");
        st.store.write_outbox(ob, clock.now()).await.unwrap();
        for p in ["appd", "appr"] {
            let e = refused(&reg, p).await;
            assert_eq!(e.len(), 1, "{e:#?}");
            assert_eq!(e[0]["code"], "policy.evaluation_failed");
            assert!(superseded(&reg, 0, p).await.is_empty());
        }

        *told.answer.lock().unwrap() = Ok(ScriptAnswer::Allow);
        let ob = builds.plan(&replan(&reg, &appr).await).await.unwrap();
        assert!(next(&ob).is_none() && refusals(&ob) == 0);
        for (p, bytes) in ["appd", "appr"].into_iter().zip(&news) {
            assert!(body(&reg, &live(p)).await == *bytes, "{b:?}: {p}");
        }
        drop((builds, st));
        reg.stop().await;
    }
}

/// Review of the planner, S3: the last delayed plan of a package takes in its
/// ready rebuild although the policy still cannot be asked about a dependency
/// of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_dependency_that_is_never_judged_holds_no_dependant_up() {
    for b in backends() {
        let (reg, clock, [_, appr], news) = two_waiting(b).await;
        for bytes in &news {
            word(&reg, bytes, "clean", json!([])).await;
        }
        asks_a_script(&reg, "cran").await;
        let told = Told::that(Ok(ScriptAnswer::Allow));
        let lc = lifecycle(&reg, clock.clone()).decide_runner(told.clone());
        let builds = builds_by(&reg, lc, clock.clone());
        let mut job = replan(&reg, &appr).await;
        let first = body(&reg, &live("appd")).await;
        for later in [0, MAX_LATER] {
            told.asked.store(0, Ordering::SeqCst);
            told.busy.store(3, Ordering::SeqCst);
            job.payload["later"] = json!(later);
            let ob = builds.plan(&job).await.unwrap();
            let replaced = body(&reg, &live("appr")).await == news[1];
            assert_eq!(replaced, later == MAX_LATER, "{b:?} {later}");
            assert!(body(&reg, &live("appd")).await == first, "{b:?}");
            let refused: Vec<_> = ob
                .builds
                .iter()
                .filter_map(|w| match w {
                    BuildWrite::Refused(e) => e.package.as_deref(),
                    _ => None,
                })
                .collect();
            let expected: &[&str] = if replaced { &["appd"] } else { &[] };
            assert_eq!(refused, expected, "{b:?} {later}");
        }
        drop(builds);
        reg.stop().await;
    }
}

/// Review of the planner, S2: a plan that comes back asks for no more than the
/// one it repeats. One of a quarantine or of the scope pass stays in the
/// backlog's band, inside the budget; one of a built binary keeps to its
/// target and R minor.
#[tokio::test(flavor = "multi_thread")]
async fn a_plan_that_comes_back_asks_for_no_more() {
    for b in backends() {
        let (reg, clock, _, news) = two_waiting(b).await;
        for bytes in &news {
            word(&reg, bytes, "clean", json!([])).await;
        }
        asks_a_script(&reg, "cran").await;
        sched::resume(&reg).await;
        // Its closure has `appd`, whose rebuild cannot be judged; it was
        // built already for the server, which has a policy that answers.
        let st = reg.state();
        quiet(&reg).await;
        let appx = publish(&reg, "cran", "appx", "1.0", "Imports: appd\n").await;
        quiet(&reg).await;
        sql(
            &reg,
            "DELETE FROM jobs WHERE kind = 'build' AND state = 'queued'",
        )
        .await;
        sched::stand_down(&reg).await;
        // The earlier image's binary holds the name again.
        let new = holder(&reg, "cran", "appd", &file("appd")).await;
        assert_eq!(digest_of(&reg, &new).await, digest(&news[0]));
        let src = holder(&reg, "cran", "appd", "appd_1.0.tar.gz").await;
        let src = digest_of(&reg, &src).await;
        let keys = st.store.builds_of_source(src).await.unwrap();
        let old = keys
            .iter()
            .filter_map(|k| k.binary)
            .find(|(d, _)| *d != digest(&news[0]))
            .unwrap()
            .0;
        let repo = common::supersede::repository(&reg, "cran").await;
        let why = common::supersede::why(registry_repo::SupersedeCause::Image);
        st.repos
            .supersede_derived(&repo, &new, old, &why)
            .await
            .unwrap();

        let told = Told::that(Err(Told::fault()));
        let lc = lifecycle(&reg, clock.clone()).decide_runner(told);
        let builds = builds_by(&reg, lc, clock.clone());
        let band = |ob: &Outbox| {
            let mut of = ob.jobs.iter().filter(|j| j.kind == "build");
            let found = of.find(|j| j.payload["source"]["package"] == "appx");
            found.map(|j| j.priority)
        };
        let built = json!({ "target": TARGET, "r_minor": "4.5" });
        let mut keys = Vec::new();
        for (floor, built, expected) in [
            (Value::Null, Value::Null, priority::BUILD),
            (json!(63), Value::Null, priority::BUILD_BACKLOG),
            (Value::Null, built.clone(), priority::BUILD),
            (json!(63), built, priority::BUILD_BACKLOG),
        ] {
            let mut job = replan(&reg, &appx).await;
            job.payload["floor"] = floor.clone();
            job.payload["built"] = built.clone();
            for n in 1..=2 {
                let ob = builds.plan(&job).await.unwrap();
                assert_eq!(band(&ob), Some(expected), "{b:?} {floor} {built} {n}");
                let mut later = ob.jobs.iter().filter(|j| j.payload["later"] == n);
                let later = later.next().expect("it comes back");
                assert_eq!(later.payload["built"], built, "{b:?}");
                keys.push(later.idempotency_key.clone());
                job.payload = later.payload.clone();
            }
        }
        let n = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), n, "{b:?}: different plans, different jobs");
        drop((builds, st));
        reg.stop().await;
    }
}

/// Re-check of the planner, R2: what comes back of a client's demand is for the
/// target and R minor it asked for, in the on-demand band, however often.
#[tokio::test(flavor = "multi_thread")]
async fn a_demand_that_comes_back_asks_for_no_more() {
    for b in backends() {
        let (reg, clock, [_, appr], news) = two_waiting(b).await;
        for bytes in &news {
            word(&reg, bytes, "clean", json!([])).await;
        }
        asks_a_script(&reg, "cran").await;
        let told = Told::that(Err(Told::fault()));
        let lc = lifecycle(&reg, clock.clone()).decide_runner(told);
        let builds = builds_by(&reg, lc, clock.clone());
        let mut job = replan(&reg, &appr).await;
        let repo = common::supersede::repository(&reg, "cran").await;
        job.payload = json!({ "repo_id": repo.id.to_string(), "package": "appr",
            "version": "1.0", "target": TARGET, "r_minor": "4.5" });
        let mut ob = builds.demand(&job).await.unwrap();
        for n in 1..=2 {
            let mut later = ob.jobs.iter().filter(|j| j.payload["later"] == n);
            let later = later.next().expect("it comes back").payload.clone();
            let only = json!({ "target": TARGET, "r_minor": "4.5" });
            assert_eq!(later["built"], only, "{b:?} {n}: {later}");
            assert_eq!(later["floor"], priority::BUILD_ON_DEMAND, "{b:?} {n}");
            job.payload = later;
            ob = builds.plan(&job).await.unwrap();
        }
        drop(builds);
        reg.stop().await;
    }
}

/// Review of the planner, M3: a plan read its dependencies' versions, then one
/// was published and another plan put the binary built with it in place (its
/// build was there already, for another repository). The first plan does not
/// put the older binary back.
#[tokio::test(flavor = "multi_thread")]
async fn a_plan_overtaken_by_a_publication_puts_nothing_back() {
    for b in backends() {
        let (reg, clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        let mut linker = String::new();
        for r in ["other", "cran"] {
            sched::hosted(&reg, r).await;
            publish(&reg, r, "zzz", "1.0", "").await;
            publish(&reg, r, "aaa", "1.0", "LinkingTo: zzz\n").await;
            publish(&reg, r, "rcpplike", "1.0", "").await;
            let extra = "Imports: aaa\nLinkingTo: rcpplike\n";
            linker = publish(&reg, r, "linker", "1.0", extra).await;
        }
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let first = body(&reg, &live("linker")).await;
        publish(&reg, "other", "rcpplike", "1.1", "").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.2").await;
        let other = binary_path("other", "4.5", "linker", "1.0");
        let second = body(&reg, &other).await;
        assert!(second != first);
        assert!(body(&reg, &live("linker")).await == first);
        // `aaa` waits for a rebuild: the plan looks at the clock for it,
        // after it read the closure and before it comes to `linker`.
        publish(&reg, "cran", "zzz", "1.1", "").await;
        wait_builds(&reg, 30, |j| of(j, "aaa").len() == 2).await;
        quiet(&reg).await;

        let job = replan(&reg, &linker).await;
        let looked = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let (seen, at) = (looked.clone(), live("linker"));
        let (base, token, http) = (reg.base.clone(), reg.token.clone(), reg.http.clone());
        let expected = second.clone();
        let mut hook: Option<BoxFuture<'static, ()>> = Some(Box::pin(async move {
            seen.fetch_add(1, Ordering::SeqCst);
            let bytes = registry_eco_r::fixture::source_package("rcpplike", "1.1", "");
            let path = "/default/cran/src/contrib/rcpplike_1.1.tar.gz";
            let put = http.put(format!("{base}{path}")).bearer_auth(token);
            let r = put.body(bytes).send().await.unwrap();
            assert!(r.status().is_success());
            let until = Instant::now() + Duration::from_secs(60);
            loop {
                let r = http.get(format!("{base}{at}")).send().await.unwrap();
                if r.bytes().await.unwrap() == expected {
                    break;
                }
                assert!(Instant::now() < until, "never replaced");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            tx.send(()).unwrap();
        }));
        let hooked = Arc::new(HookClock {
            inner: clock.clone(),
            hook: std::sync::Mutex::new(Box::new(move || hook.take())),
        });
        let builds = builds_by(&reg, lifecycle(&reg, clock.clone()), hooked);
        let ob = builds.plan(&job).await.unwrap();
        assert_eq!(looked.load(Ordering::SeqCst), 1);
        rx.try_recv().expect("overtaken while it ran");
        assert!(
            body(&reg, &live("linker")).await == second,
            "{b:?}: put back"
        );
        let again = ob.jobs.iter().any(|j| j.payload["later"].is_number());
        assert!(again, "{b:?}: it looks again");
        assert_eq!(superseded(&reg, 0, "linker").await.len(), 2, "one each");
        drop(builds);
        reg.stop().await;
    }
}

fn at(repo: &str) -> String {
    binary_path(repo, "4.5", "appr", "1.0")
}

/// `appr` (imports `depq`) and `depq` 1.0 in `repo`; their decisions,
/// `depq`'s first.
async fn app_in(reg: &Reg, repo: &str) -> [String; 2] {
    sched::hosted(reg, repo).await;
    let dep = publish(reg, repo, "depq", "1.0", "").await;
    let app = publish(reg, repo, "appr", "1.0", "Imports: depq\n").await;
    [dep, app]
}

/// The supersessions of `appr` in the repository `repo`: (cause, new key).
async fn causes(reg: &Reg, repo: &str) -> Vec<(String, String)> {
    let id = common::supersede::repository(reg, repo).await.id;
    let mut events = reg.events(0).await;
    events.retain(|e| {
        e["type"] == "binary.superseded"
            && e["repo_id"] == id.to_string()
            && e["payload"]["package"] == "appr"
    });
    let text = |e: &Value, k: &str| e["payload"][k].as_str().unwrap().to_owned();
    events
        .iter()
        .map(|e| (text(e, "cause"), text(e, "new_key")))
        .collect()
}

/// The versions of `depq` that the builds of `appr` were queued with.
fn with_deps(jobs: &[Value]) -> Vec<&str> {
    of(jobs, "appr")
        .iter()
        .map(|j| j["payload"]["deps"][0]["version"].as_str().unwrap())
        .collect()
}

/// `cran` and `other` hold the same `appr` 1.0, built with `depq` 1.0; `cran`
/// has `depq` 1.1 beside it and `other` 1.2, all built. Their decisions, as
/// [`app_in`] gives them.
async fn two_views(reg: &Reg) -> [[String; 2]; 2] {
    let cran = app_in(reg, "cran").await;
    let other = app_in(reg, "other").await;
    quiet(reg).await;
    build_on(reg, image("4.5"), "4.5.1").await;
    publish(reg, "cran", "depq", "1.1", "").await;
    publish(reg, "other", "depq", "1.2", "").await;
    quiet(reg).await;
    build_on(reg, image("4.5"), "4.5.1").await;
    [cran, other]
}

/// Rulings 7B-F791, F792 and F796: two repositories hold a binary for one
/// quarantined dependency and have another version of it each. Each gets a
/// binary built with its own; a repository of the same organisation that lacks
/// the same shares the second, and one of another organisation builds a third.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_with_a_version_not_here_is_passed_over() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        let [cran, other] = two_views(&reg).await;
        let third = app_in(&reg, "third").await;
        publish(&reg, "third", "depq", "1.1", "").await;
        let far = far_away(&reg).await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let first = body(&reg, &at("cran")).await;
        moved(&reg, &other[0], "quarantine", "quarantined").await;
        build_on(&reg, image("4.5"), "4.5.2").await;
        let theirs = body(&reg, &at("other")).await;
        assert!(theirs != first);

        moved(&reg, &cran[0], "quarantine", "quarantined").await;
        let jobs = reg.jobs("build").await;
        assert_eq!(with_deps(&jobs), ["1.0", "1.2", "1.1"], "{b:?}");
        let mine = job_of(&jobs, "appr", "queued");
        assert_eq!(mine["priority"], priority::BUILD_BACKLOG);
        build_on(&reg, image("4.5"), "4.5.3").await;
        let ours = body(&reg, &at("cran")).await;
        assert!(ours != theirs && ours != first, "{b:?}: with 1.1");
        assert!(body(&reg, &at("other")).await == theirs, "{b:?}");
        let (a, o) = (causes(&reg, "cran").await, causes(&reg, "other").await);
        for c in [&a, &o] {
            assert_eq!(c.len(), 1, "{b:?}: {c:?}");
            assert_eq!(c[0].0, "dependency_hold");
        }
        assert_ne!(a[0].1, o[0].1);
        assert_eq!(a[0].1.split(':').count(), 8, "{}", a[0].1);

        // Planned again nothing more is made, by either.
        for id in [&cran[1], &other[1]] {
            planned_again(&reg, id).await;
        }
        // The same view: the same rebuild, and no build.
        moved(&reg, &third[0], "quarantine", "quarantined").await;
        assert_eq!(of(&reg.jobs("build").await, "appr").len(), 3, "{b:?}");
        assert!(body(&reg, &at("third")).await == ours, "{b:?}: shared");
        // The same view in another organisation: a rebuild of its own.
        moved(&reg, &far, "quarantine", "quarantined").await;
        let jobs = reg.jobs("build").await;
        assert_eq!(with_deps(&jobs), ["1.0", "1.2", "1.1", "1.1"], "{b:?}");
        assert_ne!(
            job_of(&jobs, "appr", "queued")["idempotency_key"],
            a[0].1.as_str()
        );
        build_on(&reg, image("4.5"), "4.5.4").await;
        let path = at("far").replacen("/default/", "/second/", 1);
        let far = body(&reg, &path).await;
        assert!(far != ours && far != theirs, "{b:?}");
        // Whatever was told, it names no version of another repository.
        let told = refused(&reg, "appr").await;
        assert!(told.is_empty(), "{told:#?}");
        reg.stop().await;
    }
}

/// `second/far`: `appr` 1.0 with `depq` 1.0 and 1.1; `depq` 1.0's decision.
async fn far_away(reg: &Reg) -> String {
    let r = reg.post("/api/v1/orgs", json!({ "name": "second" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let repo = json!({ "name": "far", "kind": "hosted", "repo_type": "cran",
        "visibility": "public", "config": {} });
    let r = reg.post("/api/v1/orgs/second/repos", repo).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let mut first = None;
    for (p, v, extra) in [
        ("depq", "1.0", ""),
        ("appr", "1.0", "Imports: depq\n"),
        ("depq", "1.1", ""),
    ] {
        let bytes = registry_eco_r::fixture::source_package(p, v, extra);
        let path = format!("/second/far/src/contrib/{p}_{v}.tar.gz");
        let r = reg.put(&path, bytes, &[]).await;
        assert!(r.status.is_success(), "{}", common::build::text(&r));
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&id, "published").await;
        first.get_or_insert(id);
    }
    first.unwrap()
}

/// 7B-F793: the version the shared rebuild was built with comes while the
/// repository's own waits to be built. It is served one of the two, and
/// nothing is refused; two plans at once ask for one build.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_of_another_repository_becomes_usable() {
    for b in backends() {
        let (reg, clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        let [cran, other] = two_views(&reg).await;
        moved(&reg, &other[0], "quarantine", "quarantined").await;
        build_on(&reg, image("4.5"), "4.5.2").await;
        let theirs = body(&reg, &at("other")).await;
        moved(&reg, &cran[0], "quarantine", "quarantined").await;
        sql(
            &reg,
            "DELETE FROM jobs WHERE kind = 'build' AND state = 'queued'",
        )
        .await;
        let st = reg.state();
        let job = replan(&reg, &cran[1]).await;
        let (one, two) = tokio::join!(st.builds.plan(&job), st.builds.plan(&job));
        for ob in [one.unwrap(), two.unwrap()] {
            st.store.write_outbox(ob, clock.now()).await.unwrap();
        }
        assert_eq!(of(&reg.jobs("build").await, "appr").len(), 3, "{b:?}");
        publish(&reg, "cran", "depq", "1.2", "").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.3").await;
        let ours = body(&reg, &at("cran")).await;
        assert!(ours == theirs, "{b:?}: usable by then, and the earlier one");
        assert_eq!(causes(&reg, "cran").await.len(), 1);
        assert!(refused(&reg, "appr").await.is_empty());
        drop(st);
        reg.stop().await;
    }
}

/// 7B-F792, condition 4: the plan that another repository's rebuild brings
/// asks for this one's own in the backlog's band, inside the budget; a client
/// that asks for it raises it.
#[tokio::test(flavor = "multi_thread")]
async fn a_passed_over_rebuild_stays_inside_the_budget() {
    for b in backends() {
        let t0 = midnight() + 10 * HOUR;
        let build = format!("{BUDGET}{POLICY}");
        let (reg, clock) = sched::start(b, &["4.5"], &build, "", Some(t0)).await;
        let [cran, other] = two_views(&reg).await;
        // Both held before one is built: the second waits for the first's.
        for d in [&other[0], &cran[0]] {
            moved(&reg, d, "quarantine", "quarantined").await;
        }
        assert_eq!(with_deps(&reg.jobs("build").await), ["1.0", "1.2"]);
        let (runner, _fake, _work) = runner(&reg, image("4.5"), "4.5.2").await;
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("appr"));
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        assert_eq!(with_deps(&jobs), ["1.0", "1.2", "1.1"], "{b:?}");
        let band = |jobs: &[Value]| job_of(jobs, "appr", "queued")["priority"].clone();
        assert_eq!(band(&jobs), priority::BUILD_BACKLOG, "{b:?}");
        spend_the_day(&reg, &clock).await;
        let seen = all_leased(&reg).await;
        assert!(seen.contains(&"spender".to_owned()), "{b:?}: {seen:?}");
        assert!(!seen.contains(&"appr".to_owned()), "{b:?}: {seen:?}");
        refused_for_a_dependency(&reg, &ppm_path("cran", "appr", "1.0")).await;
        wait_builds(&reg, 30, |j| band(j) == priority::BUILD_ON_DEMAND).await;
        let seen = all_leased(&reg).await;
        assert!(seen.contains(&"appr".to_owned()), "{b:?}: {seen:?}");
        reg.stop().await;
    }
}

/// 7B-F795: every rebuild a repository could use is held or built with what it
/// does not publish. That is told once, without a word of what is missing, and
/// nothing more is built. A version that one of them was built with, published
/// here, brings that one.
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_used_up_is_told_and_tried_again() {
    use registry_build::key::{MAX_REBUILDS, detour_key, rebuild_key};
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        let [cran, other] = two_views(&reg).await;
        moved(&reg, &other[0], "quarantine", "quarantined").await;
        build_on(&reg, image("4.5"), "4.5.2").await;
        let theirs = body(&reg, &at("other")).await;
        let source = |v: &str| {
            let bytes = registry_eco_r::fixture::source_package("depq", v, "");
            digest(&bytes)
        };
        let jobs = reg.jobs("build").await;
        let base = of(&jobs, "appr")[0]["idempotency_key"].as_str().unwrap();
        let base = base.to_owned();
        let org = common::supersede::repository(&reg, "cran").await.org_id;
        // Seven more links, each built with a version nobody publishes here.
        let first = rebuild_key(&base, &[source("1.0")]);
        let mut passed = first.clone();
        let mut missing = source("1.2");
        let mut db = common::writable_db(&reg).await;
        for i in 1..MAX_REBUILDS {
            let key = detour_key(&passed, &[missing], org);
            let binary = format!("sha256:{:064x}", 0xabc0 + i);
            missing = source(&format!("9.{i}"));
            let set = [("cache_key", key.clone()), ("binary_digest", binary)];
            copy(&mut db, "build_keys", ("cache_key", &first), &set).await;
            let set = [("cache_key", key.clone()), ("digest", missing.to_string())];
            copy(&mut db, "build_deps", ("cache_key", &first), &set).await;
            passed = key;
        }
        db.close().await.unwrap();
        let builds = of(&jobs, "appr").len();

        moved(&reg, &cran[0], "quarantine", "quarantined").await;
        for _ in 0..2 {
            planned_again(&reg, &cran[1]).await;
        }
        assert_eq!(of(&reg.jobs("build").await, "appr").len(), builds, "{b:?}");
        assert_eq!(reg.get(&at("cran")).await.status, StatusCode::FORBIDDEN);
        let told = refused(&reg, "appr").await;
        assert_eq!(told.len(), 1, "{b:?}: {told:#?}");
        let e = &told[0];
        assert_eq!(e["code"], "build.rebuilds_exhausted");
        assert_eq!(e["cause"], "dependency_hold");
        assert_eq!(e["filename"], file("appr"));
        assert_eq!(e["served_key"], base.as_str());
        let text = e.to_string();
        for v in ["1.2", "9.1", "9.7"] {
            assert!(!text.contains(&source(v).to_string()), "{text}");
        }

        publish(&reg, "cran", "depq", "1.2", "").await;
        quiet(&reg).await;
        reg.settle().await;
        assert!(body(&reg, &at("cran")).await == theirs, "{b:?}");
        assert_eq!(of(&reg.jobs("build").await, "appr").len(), builds);
        reg.stop().await;
    }
}

/// 7B-F794: only a held binary's rebuild is passed over. What another
/// repository built with a version not here, for a `LinkingTo` change or
/// another image, leaves the binary here as it is; what it built first leaves
/// the source.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_else_is_passed_over() {
    for b in backends() {
        let (reg, clock, text) = sched::start_text(b, &["4.5"], POLICY, "", None).await;
        for r in ["other", "cran"] {
            sched::hosted(&reg, r).await;
            for p in ["depq", "rcpplike"] {
                publish(&reg, r, p, "1.0", "").await;
            }
        }
        let extra = "Imports: depq\nLinkingTo: rcpplike\n";
        for r in ["other", "cran"] {
            publish(&reg, r, "appr", "1.0", extra).await;
        }
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let first = body(&reg, &at("cran")).await;
        // `other` goes on to a `depq` that `cran` never has, and is first
        // each time.
        publish(&reg, "other", "depq", "1.2", "").await;
        publish(&reg, "other", "fresh", "1.0", "Imports: depq\n").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.2").await;
        publish(&reg, "cran", "fresh", "1.0", "Imports: depq\n").await;
        for r in ["other", "cran"] {
            publish(&reg, r, "rcpplike", "1.1", "").await;
            quiet(&reg).await;
            // Built before `cran` plans it: a build that still waits for a
            // dependency's takes the inputs of the last that planned it.
            build_on(&reg, image("4.5"), "4.5.2").await;
        }
        let no_detour = async |reg: &Reg| {
            let jobs = reg.jobs("build").await;
            let open = jobs.iter().filter(|j| j["state"] == "queued").count();
            assert_eq!(open, 0, "{b:?}: {jobs:#?}");
            for j in &jobs {
                let key = j["idempotency_key"].as_str().unwrap();
                assert_eq!(key, registry_build::key::base_of(key), "{b:?}");
            }
        };
        assert!(body(&reg, &at("other")).await != first);
        assert!(body(&reg, &at("cran")).await == first, "{b:?}: as it was");
        let fresh = binary_path("cran", "4.5", "fresh", "1.0");
        assert_eq!(reg.get(&fresh).await.status, StatusCode::NOT_FOUND);
        let fresh = binary_path("other", "4.5", "fresh", "1.0");
        assert_eq!(reg.get(&fresh).await.status, StatusCode::OK);
        no_detour(&reg).await;

        let refreshed = text.replace(image("4.5"), &new_image());
        let reg = reg.restart_clocked(&refreshed, clock.clone()).await;
        let last = |j: &[Value]| {
            let of = of(j, "appr").into_iter();
            of.filter(|j| j["payload"]["image"] == new_image())
                .map(|j| {
                    let deps = j["payload"]["deps"].as_array().unwrap();
                    let d = deps.iter().find(|d| d["package"] == "depq").unwrap();
                    d["version"].clone()
                })
                .collect::<Vec<_>>()
        };
        let jobs = wait_builds(&reg, 60, |j| last(j).len() == 1).await;
        assert_eq!(last(&jobs), ["1.2"], "{b:?}: `other`'s");
        quiet(&reg).await;
        build_on(&reg, &new_image(), "4.5.3").await;
        assert!(body(&reg, &at("cran")).await == first, "{b:?}: as it was");
        no_detour(&reg).await;
        assert!(causes(&reg, "cran").await.is_empty());
        assert_eq!(causes(&reg, "other").await.len(), 2, "{b:?}");
        reg.stop().await;
    }
}

/// 7B-F792 and F793, with the correction to condition 3: an image digest put
/// back wants what the walk of its own key gives, held as its first binary is
/// here, whatever binary has the name now. A rebuild of it made before comes
/// back without a build. One never made is queued once, in the last band,
/// while the name is served.
#[tokio::test(flavor = "multi_thread")]
async fn an_image_put_back_walks_its_own_chain() {
    for b in backends() {
        for made_before in [true, false] {
            let (reg, clock, text) = sched::start_text(b, &["4.5"], POLICY, "", None).await;
            let [cran, other] = two_views(&reg).await;
            moved(&reg, &other[0], "quarantine", "quarantined").await;
            build_on(&reg, image("4.5"), "4.5.2").await;
            let mut detour = Vec::new();
            if made_before {
                moved(&reg, &cran[0], "quarantine", "quarantined").await;
                build_on(&reg, image("4.5"), "4.5.3").await;
                detour = body(&reg, &at("cran")).await;
            }
            let builds = of(&reg.jobs("build").await, "appr").len();
            let refreshed = text.replace(image("4.5"), &new_image());
            let reg = reg.restart_clocked(&refreshed, clock.clone()).await;
            let newest = |j: &[Value]| with_deps(j).last().map(|v| (*v).to_owned());
            let jobs = wait_builds(&reg, 60, |j| of(j, "appr").len() == builds + 1).await;
            assert_eq!(newest(&jobs).as_deref(), Some("1.1"), "`cran`'s, first");
            quiet(&reg).await;
            build_on(&reg, &new_image(), "4.5.4").await;
            let on_new = body(&reg, &at("cran")).await;
            assert!(!made_before || on_new != detour, "{b:?}");
            if !made_before {
                moved(&reg, &cran[0], "quarantine", "quarantined").await;
                assert!(body(&reg, &at("cran")).await == on_new, "not held");
            }

            let reg = reg.restart_clocked(&text, clock.clone()).await;
            if made_before {
                let until = Instant::now() + Duration::from_secs(60);
                while body(&reg, &at("cran")).await != detour {
                    assert!(Instant::now() < until, "{b:?}: never back");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                quiet(&reg).await;
                assert_eq!(of(&reg.jobs("build").await, "appr").len(), builds + 1);
                let c = causes(&reg, "cran").await;
                assert_eq!(c.last().unwrap().0, "returned", "{b:?}");
            } else {
                let jobs = wait_builds(&reg, 60, |j| of(j, "appr").len() == builds + 2).await;
                quiet(&reg).await;
                for _ in 0..2 {
                    planned_again(&reg, &cran[1]).await;
                }
                let now = reg.jobs("build").await;
                assert_eq!(of(&now, "appr").len(), builds + 2, "{b:?}: once");
                assert_eq!(newest(&jobs).as_deref(), Some("1.1"));
                let new = job_of(&now, "appr", "queued");
                assert_eq!(new["priority"], priority::BUILD_REBUILD, "{b:?}");
                assert!(body(&reg, &at("cran")).await == on_new, "{b:?}");
                build_on(&reg, image("4.5"), "4.5.5").await;
                let c = causes(&reg, "cran").await;
                assert_eq!(c.last().unwrap().0, "image", "{b:?}");
                assert_eq!(c.last().unwrap().1, new["idempotency_key"]);
            }
            reg.stop().await;
        }
    }
}

/// The coverage report over a snapshot that ranks `packages`, its one target.
async fn report(reg: &Reg, packages: &[&str]) -> Value {
    use registry_build::coverage::{Coverage, Snapshot};
    let ranking = format!("# source: s\n# date: 2026-12-01\n{}\n", packages.join("\n"));
    let index: Vec<String> = packages
        .iter()
        .map(|p| format!("Package: {p}\nVersion: 1.0\n"))
        .collect();
    let st = reg.state();
    let mut cfg = st.builds.config().clone();
    cfg.coverage = Some(Arc::new(Coverage {
        snapshot: Snapshot::parse(&ranking, &index.join("\n")).unwrap(),
        top: packages.len(),
        ranking_file: "r".into(),
        packages_file: "p".into(),
    }));
    let b: Builds<SqlStore> =
        Builds::new(st.store.clone(), st.repos.clone(), cfg, st.clock.clone());
    let whole = b.coverage().await.unwrap().unwrap();
    // The export says the same.
    let md = whole.evidence_markdown();
    let t = whole.to_json()["targets"][0].clone();
    for (what, line) in [
        ("refused", "refused, the binary there stays"),
        (
            "not_publishable",
            "does not publish, the older binary stays",
        ),
        (
            "failed",
            "failed while a quarantined dependency holds the binary",
        ),
    ] {
        let line = format!("{line}: {}", t["rebuilds"][what]["names"]);
        assert!(md.contains(&line), "{line}: {md}");
    }
    assert_eq!(t["rebuilds"]["complete"], true);
    // The metrics count the same, and do without.
    let m = b.metrics().await.unwrap().remove(0);
    let share = t["r_minors"][0]["share"].as_f64().unwrap();
    assert_eq!(m.minor_coverage, [("4.5".to_owned(), share)]);
    t
}

/// The counts of the rebuilds: (refused, not publishable, failed).
fn counts(t: &Value) -> (u64, u64, u64) {
    let n = |k: &str| t["rebuilds"][k]["names"].as_u64().unwrap();
    (n("refused"), n("not_publishable"), n("failed"))
}

/// Why `package` has no binary; `null`: it has one.
fn reason_of(t: &Value, package: &str) -> Value {
    let all = t["r_minors"][0]["missing"].as_array().unwrap();
    let m = all.iter().find(|m| m["package"] == package);
    m.map_or(Value::Null, |m| m["reason"].clone())
}

/// Ruling F786, point 5: the report shows a refused rebuild while the binary it
/// was to replace is there and the rebuild is wanted. A held package reads
/// `held`, and `rebuild_refused` once its rebuild was refused, not that it was
/// built with other dependencies.
#[tokio::test(flavor = "multi_thread")]
async fn the_report_shows_refused_rebuilds() {
    for b in backends() {
        let (reg, _clock, text) = sched::start_text(b, &["4.5"], POLICY, "", None).await;
        let [dep, app] = app_in(&reg, "cran").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        let t = report(&reg, &["appr"]).await;
        assert_eq!(
            (counts(&t), reason_of(&t, "appr")),
            ((0, 0, 0), Value::Null)
        );
        moved(&reg, &dep, "quarantine", "quarantined").await;
        let t = report(&reg, &["appr"]).await;
        assert_eq!(counts(&t), (0, 0, 0), "{b:?}: nothing to build it with");
        assert_eq!(reason_of(&t, "appr"), "held", "{b:?}: {t}");
        assert_eq!(t["r_minors"][0]["covered"], 0, "{b:?}");

        publish(&reg, "cran", "depq", "1.1", "").await;
        wait_builds(&reg, 30, |j| of(j, "appr").len() == 2).await;
        quiet(&reg).await;
        let (runner, _fake, _work) = runner(&reg, image("4.5"), "4.5.2").await;
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("depq"));
        quiet(&reg).await;
        assert_eq!(
            reason_of(&report(&reg, &["appr"]).await, "appr"),
            "not_yet_built"
        );
        sched::stand_down(&reg).await;
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("appr"));
        let jobs = reg.jobs("build").await;
        let key = of(&jobs, "appr")[1]["idempotency_key"].as_str().unwrap();
        let k = reg.state().store.build_key(key).await.unwrap().unwrap();
        let blobs = BlobStore::local(&reg.blob_dir()).unwrap();
        let blob = blobs.promoted(k.binary.unwrap().0).await.unwrap().unwrap();
        let bytes = blobs.read_promoted(&blob, 1 << 24).await.unwrap();
        word(&reg, &bytes, "findings", json!([])).await;
        sched::resume(&reg).await;
        reg.state().jobs.notify_enqueued();
        quiet(&reg).await;
        assert_eq!(refused(&reg, "appr").await.len(), 1, "{b:?}");

        let t = report(&reg, &["appr"]).await;
        assert_eq!(counts(&t), (1, 0, 0), "{b:?}: {t}");
        assert_eq!(reason_of(&t, "appr"), "rebuild_refused", "{b:?}");
        assert_eq!(t["r_minors"][0]["by_reason"]["rebuild_refused"], 1);
        let r = &t["rebuilds"]["refused"];
        assert_eq!(r["by_code"], json!({ "artifact.awaiting_review": 1 }));
        let one = &r["listed"][0];
        assert_eq!(one["repository"], "default/cran");
        assert_eq!(
            (&one["package"], &one["held"]),
            (&json!("appr"), &json!(true))
        );
        assert_eq!(one["cache_key"], key);

        // Another image is configured: that rebuild is wanted no more.
        let refreshed = text.replace(image("4.5"), &new_image());
        let reg = reg.restart(&refreshed).await;
        wait_builds(&reg, 60, |j| of(j, "appr").len() == 3).await;
        quiet(&reg).await;
        assert_eq!(counts(&report(&reg, &["appr"]).await), (0, 0, 0), "{b:?}");
        let reg = reg.restart(&text).await;
        quiet(&reg).await;
        assert_eq!(counts(&report(&reg, &["appr"]).await), (1, 0, 0), "{b:?}");
        // The hold is over: it is served, and nobody wants a rebuild.
        moved(&reg, &dep, "clear", "published").await;
        planned_again(&reg, &app).await;
        let t = report(&reg, &["appr"]).await;
        assert_eq!(
            (counts(&t), reason_of(&t, "appr")),
            ((0, 0, 0), Value::Null)
        );
        reg.stop().await;
    }
}

/// Ruling 7B-F794: the report counts the names whose wanted rebuild was built
/// with a version that the repository does not publish, apart from those not
/// covered: they serve the older binary. A rebuild that only another
/// repository wants is none. A failed key that another one replaced is in no
/// failure share (requirement 9).
#[tokio::test(flavor = "multi_thread")]
async fn the_report_counts_rebuilds_not_publishable_here() {
    for b in backends() {
        let (reg, clock, text) = sched::start_text(b, &["4.5"], POLICY, "", None).await;
        for r in ["other", "cran"] {
            sched::hosted(&reg, r).await;
            for p in ["depq", "rcpplike"] {
                publish(&reg, r, p, "1.0", "").await;
            }
        }
        let extra = "Imports: depq\nLinkingTo: rcpplike\n";
        let mut app = String::new();
        for r in ["other", "cran"] {
            app = publish(&reg, r, "appr", "1.0", extra).await;
        }
        let bad = publish(&reg, "cran", "badpkg", "1.0", "").await;
        quiet(&reg).await;
        let fake = FakeEngine::new().r_version("4.5", "4.5.1");
        let (first, _w) = runner_of(&reg, image("4.5"), &fake.failing(&["badpkg"])).await;
        while run_one(&reg, &first).await.is_some() {}
        quiet(&reg).await;
        let names = ["appr", "badpkg"];
        let t = report(&reg, &names).await;
        assert_eq!(
            (&t["failures"]["failed"], counts(&t)),
            (&json!(1), (0, 0, 0))
        );

        // `other` alone wants the build with its `rcpplike`.
        publish(&reg, "other", "depq", "1.2", "").await;
        publish(&reg, "other", "rcpplike", "1.1", "").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.2").await;
        assert_eq!(causes(&reg, "other").await.len(), 1);
        assert_eq!(counts(&report(&reg, &names).await), (0, 0, 0), "{b:?}");
        // `cran` wants it too, and may not publish it.
        publish(&reg, "cran", "rcpplike", "1.1", "").await;
        quiet(&reg).await;
        let t = report(&reg, &names).await;
        assert_eq!(counts(&t), (0, 1, 0), "{b:?}: {t}");
        let one = &t["rebuilds"]["not_publishable"]["listed"][0];
        assert_eq!(one["repository"], "default/cran", "{b:?}");
        assert_eq!(
            (&one["package"], &one["held"]),
            (&json!("appr"), &json!(false))
        );
        assert_eq!(reason_of(&t, "appr"), Value::Null, "covered all the same");
        assert_eq!(
            t["r_minors"][0]["by_reason"]["built_with_other_dependencies"],
            0
        );

        // Another image, on which the failed one builds.
        let refreshed = text.replace(image("4.5"), &new_image());
        let reg = reg.restart_clocked(&refreshed, clock.clone()).await;
        wait_builds(&reg, 60, |j| of(j, "badpkg").len() == 2).await;
        quiet(&reg).await;
        let t = report(&reg, &names).await;
        assert_eq!(t["failures"]["superseded"], 1, "{b:?}: wanted now");
        assert_eq!(t["failures"]["untriaged"], 0, "{b:?}");
        assert_eq!(counts(&t), (0, 0, 0), "{b:?}: not built yet");
        build_on(&reg, &new_image(), "4.5.3").await;
        let t = report(&reg, &names).await;
        assert_eq!(counts(&t), (0, 1, 0), "{b:?}: {t}");
        let f = reg
            .admin_get("/api/v1/builds/failures?superseded=true")
            .await;
        assert_eq!(f.json()["items"].as_array().unwrap().len(), 1);
        assert_eq!(reason_of(&t, "badpkg"), Value::Null, "{b:?}: {bad}");

        // The version comes: it may be published now, so it is no longer told
        // of, also while no plan has put it there.
        sched::stand_down(&reg).await;
        publish(&reg, "cran", "depq", "1.2", "").await;
        assert_eq!(counts(&report(&reg, &names).await), (0, 0, 0), "{b:?}");
        assert_eq!(causes(&reg, "cran").await.len(), 0, "{b:?}");
        sched::resume(&reg).await;
        planned_again(&reg, &app).await;
        reg.settle().await;
        assert_eq!(causes(&reg, "cran").await.len(), 1, "{b:?}");
        assert_eq!(counts(&report(&reg, &names).await), (0, 0, 0), "{b:?}");
        reg.stop().await;
    }
}

/// Deferred work `failed-shared-rebuild`: a held binary whose rebuild failed,
/// whoever started it, is in the report with the failure, for each repository
/// that it holds up.
#[tokio::test(flavor = "multi_thread")]
async fn the_report_shows_a_failed_rebuild_of_a_held_binary() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        let [cran, other] = two_views(&reg).await;
        moved(&reg, &other[0], "quarantine", "quarantined").await;
        let fake = FakeEngine::new().r_version("4.5", "4.5.2");
        let (runner, _w) = runner_of(&reg, image("4.5"), &fake.failing(&["appr"])).await;
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("appr"));
        quiet(&reg).await;
        let t = report(&reg, &["appr"]).await;
        assert_eq!(counts(&t), (0, 0, 1), "{b:?}: {t}");
        assert_eq!(reason_of(&t, "appr"), Value::Null, "`cran` serves it");
        moved(&reg, &cran[0], "quarantine", "quarantined").await;
        let t = report(&reg, &["appr"]).await;
        assert_eq!(counts(&t), (0, 0, 2), "{b:?}: {t}");
        assert_eq!(reason_of(&t, "appr"), "failed", "{b:?}");
        let listed = &t["rebuilds"]["failed"]["listed"];
        assert_eq!(listed[0]["repository"], "default/cran");
        assert_eq!(listed[1]["repository"], "default/other");
        let id = listed[0]["failure_id"].as_str().unwrap();
        let f = reg
            .admin_get(&format!("/api/v1/builds/failures/{id}"))
            .await;
        assert_eq!(f.json()["cache_key"], listed[0]["cache_key"], "{b:?}");
        assert_eq!(f.json()["superseded"], false, "an older binary hides none");
        // Over for one.
        moved(&reg, &cran[0], "clear", "published").await;
        assert_eq!(counts(&report(&reg, &["appr"]).await), (0, 0, 1), "{b:?}");
        reg.stop().await;
    }
}

/// A failed build of the same source is told of a held binary only while it is
/// the one wanted in its place.
#[tokio::test(flavor = "multi_thread")]
async fn the_report_tells_of_the_failure_that_is_wanted_now() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        sched::hosted(&reg, "cran").await;
        let dep = publish(&reg, "cran", "depq", "1.0", "").await;
        publish(&reg, "cran", "rcpplike", "1.0", "").await;
        let extra = "Imports: depq\nLinkingTo: rcpplike\n";
        let app = publish(&reg, "cran", "appr", "1.0", extra).await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        // The rebuild for new headers fails; then the binary is held.
        let headers = publish(&reg, "cran", "rcpplike", "1.1", "").await;
        quiet(&reg).await;
        let fake = FakeEngine::new().r_version("4.5", "4.5.2");
        let (runner, _w) = runner_of(&reg, image("4.5"), &fake.failing(&["appr"])).await;
        while run_one(&reg, &runner).await.is_some() {}
        quiet(&reg).await;
        assert_eq!(counts(&report(&reg, &["appr"]).await), (0, 0, 0), "{b:?}");
        publish(&reg, "cran", "depq", "1.1", "").await;
        moved(&reg, &dep, "quarantine", "quarantined").await;
        let t = report(&reg, &["appr"]).await;
        assert_eq!(counts(&t), (0, 0, 1), "{b:?}: {t}");
        // With the old headers again, a rebuild without the quarantined
        // dependency is wanted, and that one did not fail.
        moved(&reg, &headers, "yank", "yanked").await;
        planned_again(&reg, &app).await;
        quiet(&reg).await;
        let t = report(&reg, &["appr"]).await;
        assert_eq!(counts(&t), (0, 0, 0), "{b:?}: {t}");
        assert_eq!(reason_of(&t, "appr"), "not_yet_built", "{b:?}");
        reg.stop().await;
    }
}

/// An image is put back: the build wanted then is older than the one served,
/// and is counted all the same when it is not publishable here.
#[tokio::test(flavor = "multi_thread")]
async fn the_report_counts_an_older_build_not_publishable_here() {
    for b in backends() {
        let (reg, clock, text) = sched::start_text(b, &["4.5"], POLICY, "", None).await;
        for (r, v) in [("other", "1.2"), ("cran", "1.0")] {
            sched::hosted(&reg, r).await;
            publish(&reg, r, "depq", v, "").await;
        }
        publish(&reg, "other", "appr", "1.0", "Imports: depq\n").await;
        quiet(&reg).await;
        build_on(&reg, image("4.5"), "4.5.1").await;
        // `cran` alone wants the build on the other image, with its `depq`.
        let path = "/api/v1/orgs/default/repos/other";
        let revision = reg.admin_get(path).await.json()["revision"].clone();
        let archived = json!({ "state": "archived", "revision": revision });
        assert_eq!(reg.send_patch(path, archived).await.status, StatusCode::OK);
        publish(&reg, "cran", "appr", "1.0", "Imports: depq\n").await;
        quiet(&reg).await;
        assert_eq!(counts(&report(&reg, &["appr"]).await), (0, 0, 0), "{b:?}");
        let refreshed = text.replace(image("4.5"), &new_image());
        let reg = reg.restart_clocked(&refreshed, clock.clone()).await;
        wait_builds(&reg, 60, |j| of(j, "appr").len() == 2).await;
        quiet(&reg).await;
        build_on(&reg, &new_image(), "4.5.2").await;
        let t = report(&reg, &["appr"]).await;
        assert_eq!(
            (counts(&t), reason_of(&t, "appr")),
            ((0, 0, 0), Value::Null),
            "{b:?}: served"
        );
        let reg = reg.restart_clocked(&text, clock.clone()).await;
        quiet(&reg).await;
        let t = report(&reg, &["appr"]).await;
        assert_eq!(counts(&t), (0, 1, 0), "{b:?}: {t}");
        assert_eq!(reason_of(&t, "appr"), Value::Null, "{b:?}: served still");
        reg.stop().await;
    }
}

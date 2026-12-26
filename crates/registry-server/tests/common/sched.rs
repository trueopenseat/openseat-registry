//! E06 story 6.2: the build scheduler in tests. A registry with `[build]`
//! (the fake engine's runner leasing over HTTP, one job at a time, so a
//! test sees the order builds are leased in), hosted and proxy `cran`
//! repositories, and readers of the build jobs.

use super::build::{self, TARGET, build_section, worker_token};
use super::{Backend, Reg, Resp, config_text_timed, start_text_clocked};
use registry_eco_r::fixture::source_package;
use registry_runner::Runner;
use registry_runner::fake::FakeEngine;
use registry_store::LeaseRepo;
use registry_types::time::OffsetClock;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub const SRC: &str = "application/vnd.openseat.cran.source";
pub const BIN_MT: &str = "application/vnd.openseat.cran.binary";
pub const DAY_MS: i64 = 86_400_000;
/// R 4.5's `User-Agent` on Linux (PPM picks the binary by it).
pub const R45: &str = "R (4.5.1 x86_64-pc-linux-gnu x86_64 linux-gnu)";

/// The timings of the tests, much shorter than the defaults.
pub const FAST: &str = r#"
[proxy]
min_metadata_refresh = "1s"
min_sync = "1s"
[jobs]
poll_interval = "50ms"
backoff_base = "50ms"
backoff_max = "200ms"
lease_ttl = "15s"
[scheduler]
renew_every = "200ms"
tick = "300ms"
[first_fetch]
retry_after = "1s"
"#;

pub fn osv(dir: &Path) -> String {
    let db = dir.join("osv-db");
    std::fs::create_dir_all(&db).unwrap();
    std::fs::write(
        db.join("MAL-2030-0001.json"),
        serde_json::to_vec(&json!({
            "id": "MAL-2030-0001",
            "affected": [{ "package": { "ecosystem": "CRAN", "name": "evilr" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }]
        }))
        .unwrap(),
    )
    .unwrap();
    format!(
        "[scanners.osv]\nrequired = true\nmedia_types = [\"{SRC}\", \"{BIN_MT}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\n",
        db.display()
    )
}

/// A registry building R `minors` on the target, `build` lines added to
/// `[build]` and `extra` sections after it, its clock at `at` (`None`: now).
pub async fn start(
    b: Backend,
    minors: &[&str],
    build: &str,
    extra: &str,
    at: Option<i64>,
) -> (Reg, Arc<OffsetClock>) {
    let (reg, clock, _) = start_text(b, minors, build, extra, at).await;
    (reg, clock)
}

/// As [`start`], with the config text (for [`Reg::restart`]).
pub async fn start_text(
    b: Backend,
    minors: &[&str],
    build: &str,
    extra: &str,
    at: Option<i64>,
) -> (Reg, Arc<OffsetClock>, String) {
    start_config(b, &format!("{extra}{}", build_section(minors, build)), at).await
}

/// As [`start_text`], with `sections` (its `[build]` included) as the
/// config beyond the test's own.
pub async fn start_config(
    b: Backend,
    sections: &str,
    at: Option<i64>,
) -> (Reg, Arc<OffsetClock>, String) {
    start_leases(b, sections, at, "15s").await
}

/// As [`start_config`], a job's lease lasting `ttl`: for a test that holds
/// leases itself, however slow the machine.
pub async fn start_leases(
    b: Backend,
    sections: &str,
    at: Option<i64>,
    ttl: &str,
) -> (Reg, Arc<OffsetClock>, String) {
    let dir = tempfile::tempdir().unwrap();
    let timings = FAST.replace("lease_ttl = \"15s\"", &format!("lease_ttl = \"{ttl}\""));
    let mut text = config_text_timed(b, dir.path(), &osv(dir.path()), &timings).await;
    text.push_str(sections);
    let clock = Arc::new(OffsetClock::at(
        at.unwrap_or_else(registry_types::time::now_ms),
    ));
    let reg = start_text_clocked(
        b,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    (reg, clock, text)
}

async fn create(reg: &Reg, name: &str, kind: &str, config: Value) {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": kind, "repo_type": "cran",
                    "visibility": "public", "config": config }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

pub async fn hosted(reg: &Reg, name: &str) {
    create(reg, name, "hosted", json!({})).await;
}

pub async fn proxy(reg: &Reg, name: &str, upstream: &str) {
    create(
        reg,
        name,
        "proxy",
        json!({ "upstream": { "url": upstream } }),
    )
    .await;
}

/// Uploads `bytes` as `name` `version` to `repo`; waits until published
/// and returns the decision id.
pub async fn publish_bytes(
    reg: &Reg,
    repo: &str,
    name: &str,
    version: &str,
    bytes: Vec<u8>,
) -> String {
    let r = reg
        .put(
            &format!("/default/{repo}/src/contrib/{name}_{version}.tar.gz"),
            bytes,
            &[],
        )
        .await;
    assert!(
        r.status == StatusCode::CREATED || r.status == StatusCode::OK,
        "{}",
        build::text(&r)
    );
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    reg.wait_state(&id, "published").await;
    id
}

pub async fn publish(reg: &Reg, repo: &str, name: &str, version: &str, extra: &str) -> String {
    publish_bytes(
        reg,
        repo,
        name,
        version,
        source_package(name, version, extra),
    )
    .await
}

/// The build jobs of `package` (any version).
pub fn of<'a>(jobs: &'a [Value], package: &str) -> Vec<&'a Value> {
    jobs.iter()
        .filter(|j| j["payload"]["source"]["package"] == package)
        .collect()
}

/// The one build job of `package` (any version).
pub fn one<'a>(jobs: &'a [Value], package: &str) -> &'a Value {
    let j = of(jobs, package);
    assert_eq!(j.len(), 1, "{package}: {jobs:#?}");
    j[0]
}

/// Whether a job is parked (waiting on the keys it reaches): its
/// `not_before` is centuries away.
pub fn parked(job: &Value) -> bool {
    job["not_before"]
        .as_str()
        .is_some_and(|t| t.get(..4).and_then(|y| y.parse::<u32>().ok()).unwrap_or(0) > 2200)
}

/// The build jobs, once `check` holds (up to `secs`).
pub async fn wait_builds(reg: &Reg, secs: u64, check: impl Fn(&[Value]) -> bool) -> Vec<Value> {
    build::wait_builds(reg, secs, check).await
}

/// Waits until no internal build job (plan, demand, rank) is queued,
/// leased or failed (twice in a row, for the jobs a plan queues).
pub async fn quiet(reg: &Reg) {
    let mut calm = 0;
    let until = std::time::Instant::now() + Duration::from_secs(60);
    while calm < 2 {
        let mut busy = false;
        for k in [
            "build.plan",
            "build.demand",
            "build.rank",
            "build.scope",
            "build.full_sweep",
            "proxy.fetch",
            "scan",
        ] {
            busy |= reg
                .jobs(k)
                .await
                .iter()
                .any(|j| matches!(j["state"].as_str(), Some("queued" | "leased" | "failed")));
        }
        calm = if busy { 0 } else { calm + 1 };
        assert!(
            std::time::Instant::now() < until,
            "build planning never settled: {:#?}",
            reg.jobs("build.plan").await
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A fake-engine runner leasing from `reg`, and its work directory.
pub async fn runner(
    reg: &Reg,
    fake: &FakeEngine,
    minors: &[&str],
) -> (Arc<Runner>, tempfile::TempDir) {
    let token = worker_token(reg, "sched-runner").await;
    let work = tempfile::tempdir().unwrap();
    let r = build::runner(
        reg,
        &token,
        Arc::new(fake.clone()),
        minors,
        "sched",
        work.path(),
    );
    (Arc::new(r), work)
}

/// Runs one build job (waiting up to 5 s for one) and returns the
/// package it built, or `None` when none was leasable.
pub async fn run_one(reg: &Reg, runner: &Runner) -> Option<String> {
    let before: Vec<String> = reg
        .jobs("build")
        .await
        .iter()
        .filter(|j| j["state"] == "done" || j["state"] == "dead" || j["state"] == "failed")
        .map(|j| j["id"].as_str().unwrap_or("").to_owned())
        .collect();
    runner.run_once("5s").await.expect("a run")?;
    let jobs = reg.jobs("build").await;
    jobs.iter()
        .find(|j| {
            !before.contains(&j["id"].as_str().unwrap_or("").to_owned())
                && j["attempts"].as_i64().unwrap_or(0) > 0
                && matches!(j["state"].as_str(), Some("done" | "dead" | "failed"))
        })
        .map(|j| {
            j["payload"]["source"]["package"]
                .as_str()
                .unwrap()
                .to_owned()
        })
}

/// `GET` with R 4.5's `User-Agent`.
pub async fn ua_get(reg: &Reg, path: &str) -> Resp {
    reg.get_with(path, &[("user-agent", R45)]).await
}

/// The canonical binary path of `package` `version` in `repo`.
pub fn binary_path(repo: &str, minor: &str, package: &str, version: &str) -> String {
    format!("/default/{repo}/bin/linux/{TARGET}/{minor}/src/contrib/{package}_{version}.tar.gz")
}

/// The PPM-compatible source path (a binary for R's `User-Agent`).
pub fn ppm_path(repo: &str, package: &str, version: &str) -> String {
    format!("/default/{repo}/__linux__/noble/latest/src/contrib/{package}_{version}.tar.gz")
}

fn clock_now(reg: &Reg) -> i64 {
    reg.state().clock.now()
}

/// Takes the scheduler's lease for another process, which holds it until
/// [`resume`], and waits until this one's internal workers are stopped.
pub async fn stand_down(reg: &Reg) -> registry_store::Lease {
    let state = reg.state();
    // Taken over in one statement, as if the lease had run out a day from
    // now: released first, this scheduler's next renewal could get it back
    // each time.
    let store = &state.store;
    let newer = store
        .acquire_lease("scheduler", "newer", 3_600_000, clock_now(reg) + DAY_MS)
        .await
        .unwrap()
        .expect("the lease");
    let until = std::time::Instant::now() + Duration::from_secs(60);
    while state
        .scheduler_active
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        assert!(std::time::Instant::now() < until, "never stood down");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    newer
}

/// Gives the lease of [`stand_down`] back: this process's workers go on.
pub async fn resume(reg: &Reg) {
    use std::sync::atomic::Ordering;
    let state = reg.state();
    let now = clock_now(reg);
    let store = &state.store;
    store
        .release_lease("scheduler", "newer", now)
        .await
        .unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(60);
    while !state.scheduler_active.load(Ordering::SeqCst) {
        assert!(std::time::Instant::now() < until, "never took it back");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

//! E06 story 6.5 crit 2 (R10, R11): binaries for Bioconductor releases,
//! through HTTP, on SQLite and Postgres:
//!
//! - a package published in a release repository is built on every enabled
//!   target, for the release's R minor only, and listed in that repository
//!   only: another release, or a `cran` repository, holding the same bytes
//!   builds its own, with its own dependencies;
//! - the software tree alone is built, from a closure inside the release;
//! - a proxied release's sources are built on demand, bounded per day;
//! - `[build] bioconductor` switches them off and on, leaves `cran` builds
//!   and the coverage report alone, and what is built stays served.
//!
//! The fake engine builds, except in `a_release_package_is_built_and_served`
//! where `REGISTRY_TEST_CONTAINER_ENGINE` names a real one.

#![cfg(feature = "test-fixtures")]

mod common;

use common::bioc_upstream::BiocUpstream;
use common::sched::{self, of, one, parked, publish_bytes, quiet, wait_builds};
use common::{Reg, Resp, backends, build};
use registry_build::{Builds, Family};
use registry_eco_r::fixture::{binary_package, source_package};
use registry_runner::Runner;
use registry_runner::config::RunnerConfig;
use registry_runner::fake::FakeEngine;
use registry_store::{BuildRepo, BuildState, BuildWrite, JobRepo, LifecycleRepo, Outbox};
use registry_types::JobState;
use registry_types::event::priority;
use registry_worker_kit::build::BuildPayload;
use registry_worker_kit::{
    HttpLeaseClient, JobOutcome, JobResult, LeaseClient, LeaseRequest, LeasedJob,
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const NOBLE: &str = build::TARGET;
const JAMMY: &str = "ubuntu-22.04-x86_64";
const POOL: &str = build::POOL;
/// Off by default.
const ON: &str = "bioconductor = true";

/// A made-up image of `target` for R `minor`.
fn image(target: &str, minor: &str) -> String {
    let n = usize::from(target == JAMMY) * 10 + usize::from(minor == "4.4") + 1;
    format!("registry.invalid/fake-r@sha256:{n:064}")
}

/// `[build]` with `lines` and two targets, each with an image for R 4.5.
fn targets(lines: &str) -> String {
    let mut out = format!("\n[build]\ntimeout = \"20m\"\n{lines}\n");
    for t in [NOBLE, JAMMY] {
        out.push_str(&format!(
            "[[build.targets]]\nname = \"{t}\"\npool = \"{POOL}\"\nimages = {{ \"4.5\" = \"{}\" }}\n",
            image(t, "4.5")
        ));
    }
    out
}

/// A runner of both targets with the fake engine.
async fn runner(reg: &Reg, fake: &FakeEngine) -> (Runner, tempfile::TempDir) {
    runner_as(reg, fake, "both").await
}

/// As [`runner`], with a token named `name` (one test has several).
async fn runner_as(reg: &Reg, fake: &FakeEngine, name: &str) -> (Runner, tempfile::TempDir) {
    let token = build::worker_token(reg, name).await;
    let work = tempfile::tempdir().unwrap();
    let mut text = format!(
        "registry = \"{}\"\nworker = \"both\"\nwork_dir = \"{}\"\npoll_seconds = 1\n",
        reg.base,
        work.path().display()
    );
    for t in [NOBLE, JAMMY] {
        text.push_str(&format!(
            "[[targets]]\nname = \"{t}\"\nimages = {{ \"4.5\" = \"{}\" }}\n",
            image(t, "4.5")
        ));
    }
    let r = Runner::new(
        Arc::new(HttpLeaseClient::new(&reg.base, &token)),
        Arc::new(fake.clone()),
        RunnerConfig::parse(&text).unwrap(),
    )
    .expect("a runner");
    (r, work)
}

/// Leases one build of `target` as a hand-written runner, and renews it.
async fn lease(reg: &Reg, token: &str, target: &str) -> LeasedJob {
    let digest = image(target, "4.5").rsplit_once('@').unwrap().1.to_owned();
    let job = HttpLeaseClient::new(&reg.base, token)
        .lease(LeaseRequest {
            kinds: vec!["build".into()],
            capabilities: vec![registry_worker_kit::build::capability(
                target, "4.5", &digest,
            )],
            max: 1,
            wait: "5s".into(),
            worker: "by-hand".into(),
        })
        .await
        .unwrap()
        .pop()
        .expect("a build to lease");
    renew(reg, token, &job);
    job
}

/// Renews the lease of `job` until it is refused.
fn renew(reg: &Reg, token: &str, job: &LeasedJob) {
    let client = HttpLeaseClient::new(&reg.base, token);
    let (id, fencing) = (job.id.clone(), job.fencing);
    tokio::spawn(async move {
        while client.heartbeat(&id, fencing).await.is_ok() {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });
}

/// The `built` result of `job`.
async fn built(reg: &Reg, token: &str, job: &LeasedJob) -> JobResult {
    let p = &job.payload;
    let binary = binary_package("running", "1.0", "4.5.1");
    let mut out = Vec::new();
    for bytes in [b"a log".to_vec(), binary] {
        let r = reqwest::Client::new()
            .put(format!(
                "{}/api/v1/jobs/{}/outputs?fencing={}",
                reg.base, job.id, job.fencing
            ))
            .bearer_auth(token)
            .body(bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
        out.push(r.json::<Value>().await.unwrap());
    }
    JobResult {
        fencing: job.fencing,
        idempotency_key: job.idempotency_key.clone(),
        outcome: JobOutcome::Done,
        result: Some(json!({
            "cache_key": job.idempotency_key, "status": "built", "log": out[0], "binary": out[1],
            "provenance": {
                "cache_key": job.idempotency_key, "target": p["target"], "r_minor": p["r_minor"],
                "image": p["image"], "image_digest": p["image_digest"], "r_version": "4.5.1",
                "source_digest": p["source"]["digest"], "deps": [], "linking_to": p["linking_to"],
                "sysreqs": p["sysreqs"], "log": out[0], "runner": "by-hand",
                "engine": "podman 5.0.3, rootless, linux/amd64",
            },
        })),
        error: None,
    }
}

/// Runs `n` builds.
async fn run(runner: &Runner, n: usize) {
    for i in 0..n {
        let end = runner.run_once("10s").await.unwrap();
        assert!(end.is_some(), "build {i} of {n}");
    }
}

async fn create(reg: &Reg, name: &str, kind: &str, repo_type: &str, config: Value) {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": kind, "repo_type": repo_type,
                    "visibility": "public", "config": config }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

fn params(release: &str, r_minor: &str) -> Value {
    json!({ "release": release, "r_minor": r_minor })
}

async fn hosted(reg: &Reg, name: &str, release: &str, r_minor: &str) {
    let config = json!({ "params": params(release, r_minor) });
    create(reg, name, "hosted", "bioconductor", config).await;
}

/// Uploads `bytes` into `tree` of `release`; waits until published.
async fn put(
    reg: &Reg,
    repo: &str,
    (release, tree): (&str, &str),
    name: &str,
    version: &str,
    bytes: Vec<u8>,
) -> String {
    let path =
        format!("/default/{repo}/packages/{release}/{tree}/src/contrib/{name}_{version}.tar.gz");
    let r = reg.put(&path, bytes, &[]).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", build::text(&r));
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    reg.wait_state(&id, "published").await;
    id
}

/// A source of the software tree.
async fn soft(
    reg: &Reg,
    repo: &str,
    release: &str,
    name: &str,
    version: &str,
    extra: &str,
) -> String {
    let bytes = source_package(name, version, extra);
    put(reg, repo, (release, "bioc"), name, version, bytes).await
}

/// The binaries' directory of a release repository.
fn bin(repo: &str, release: &str, target: &str) -> String {
    format!("/default/{repo}/packages/{release}/bioc/bin/linux/{target}/4.5/src/contrib")
}

fn cran_bin(repo: &str, target: &str) -> String {
    format!("/default/{repo}/bin/linux/{target}/4.5/src/contrib")
}

/// Waits until `dir` lists `package` at `version`.
async fn listed(reg: &Reg, dir: &str, package: &str, version: &str) -> String {
    let stanza = format!("Package: {package}\nVersion: {version}\n");
    build::wait_text(reg, &format!("{dir}/PACKAGES"), 60, |t| t.contains(&stanza)).await
}

/// Whether `dir` serves or lists a binary of `package` 1.0.
async fn has(reg: &Reg, dir: &str, package: &str) -> bool {
    let file: Resp = reg.get(&format!("{dir}/{package}_1.0.tar.gz")).await;
    let list = reg.get(&format!("{dir}/PACKAGES")).await;
    let named = build::text(&list).contains(&format!("Package: {package}\n"));
    let served = file.status == StatusCode::OK;
    assert_eq!(served, list.status == StatusCode::OK && named, "{dir}");
    served
}

fn key(j: &Value) -> &str {
    j["idempotency_key"].as_str().unwrap()
}

/// The build jobs of `package` whose key ends in `end`.
fn keyed<'a>(jobs: &'a [Value], package: &str, end: &str) -> Vec<&'a Value> {
    of(jobs, package)
        .into_iter()
        .filter(|j| key(j).ends_with(end))
        .collect()
}

/// Crit 2 (scope tests 13, 14): each release, and a `cran` repository,
/// builds the same bytes for itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_releases_binaries_are_its_own() {
    for b in backends() {
        let (reg, clock, _) = sched::start_config(b, &targets(ON), None).await;
        hosted(&reg, "bioc-old", "3.21", "4.5").await;
        hosted(&reg, "bioc-new", "3.22", "4.5").await;
        sched::hosted(&reg, "internal-r").await;
        create(
            &reg,
            "bioc-all",
            "virtual",
            "bioconductor",
            json!({ "params": params("3.22", "4.5"), "members": ["bioc-new"] }),
        )
        .await;
        let app = source_package("appBio", "1.0", "Imports: depBio\n");
        let (new, old) = (("3.22", "bioc"), ("3.21", "bioc"));
        // One package with no dependencies, in all three before a build.
        let plain = source_package("plainBio", "1.0", "");
        put(&reg, "bioc-new", new, "plainBio", "1.0", plain.clone()).await;
        put(&reg, "bioc-old", old, "plainBio", "1.0", plain.clone()).await;
        publish_bytes(&reg, "internal-r", "plainBio", "1.0", plain).await;
        wait_builds(&reg, 60, |j| j.len() == 6).await;
        let fake = FakeEngine::new();
        let (r, _work) = runner(&reg, &fake).await;
        run(&r, 6).await;
        for (repo, dir, end) in [
            ("bioc-new", bin("bioc-new", "3.22", NOBLE), ":bioc-3.22"),
            ("bioc-old", bin("bioc-old", "3.21", NOBLE), ":bioc-3.21"),
            ("internal-r", cran_bin("internal-r", NOBLE), ":-"),
        ] {
            listed(&reg, &dir, "plainBio", "1.0").await;
            let files = reg.files(repo, "plainBio").await;
            let mut binaries = 0;
            for f in &files {
                let name = f["artifact"]["filename"].as_str().unwrap();
                if name.contains(NOBLE) || name.contains(JAMMY) {
                    let d = reg.decision(f["id"].as_str().unwrap()).await;
                    let key = d["provenance"]["cache_key"].as_str().unwrap();
                    assert!(key.ends_with(end), "{repo}: {key}");
                    let of = &d["provenance"]["target"];
                    assert!(name.contains(of.as_str().unwrap()), "{name}: {of}");
                    binaries += 1;
                }
            }
            assert_eq!(binaries, 2, "{repo}: its own on each target");
        }

        // The releases hold other versions of its dependency.
        let dep = soft(&reg, "bioc-new", "3.22", "depBio", "2.0", "").await;
        put(&reg, "bioc-new", new, "appBio", "1.0", app.clone()).await;
        let jobs = wait_builds(&reg, 60, |j| of(j, "appBio").len() == 2).await;
        for j in of(&jobs, "appBio") {
            assert!(key(j).ends_with(":bioc-3.22"), "{j}");
            assert_eq!(j["priority"], priority::BUILD);
            assert_eq!(j["payload"]["deps"][0]["version"], "2.0");
            assert_eq!(j["payload"]["source"]["filename"], "appBio_1.0.tar.gz");
            assert!(parked(j), "on its dependency's build");
        }
        run(&r, 4).await;
        for t in [NOBLE, JAMMY] {
            let text = listed(&reg, &bin("bioc-new", "3.22", t), "appBio", "1.0").await;
            assert!(text.contains("Package: depBio\nVersion: 2.0\n"), "{text}");
            assert!(text.contains("Built: R 4.5"), "{text}");
            listed(&reg, &bin("bioc-all", "3.22", t), "appBio", "1.0").await;
        }
        let gz = format!("{}/PACKAGES.gz", bin("bioc-new", "3.22", NOBLE));
        assert_eq!(reg.get(&gz).await.status, StatusCode::OK);

        // The same bytes elsewhere: planned anew, nothing taken over.
        soft(&reg, "bioc-old", "3.21", "depBio", "1.0", "").await;
        put(&reg, "bioc-old", old, "appBio", "1.0", app.clone()).await;
        sched::publish(&reg, "internal-r", "depBio", "1.5", "").await;
        publish_bytes(&reg, "internal-r", "appBio", "1.0", app).await;
        wait_builds(&reg, 60, |j| of(j, "appBio").len() == 6).await;
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        for (end, version) in [(":bioc-3.21", "1.0"), (":-", "1.5")] {
            let j = keyed(&jobs, "appBio", end);
            assert_eq!(j.len(), 2, "{end}");
            for j in j {
                assert_eq!(j["state"], "queued");
                assert_eq!(j["payload"]["deps"][0]["version"], version, "{end}");
            }
        }
        for t in [NOBLE, JAMMY] {
            assert!(!has(&reg, &bin("bioc-old", "3.21", t), "appBio").await);
            assert!(!has(&reg, &cran_bin("internal-r", t), "appBio").await);
        }
        run(&r, 8).await;
        listed(&reg, &bin("bioc-old", "3.21", NOBLE), "appBio", "1.0").await;
        listed(&reg, &cran_bin("internal-r", NOBLE), "appBio", "1.0").await;
        // Nothing of one release is at another's path, nor at a `cran` one.
        for dir in [
            bin("bioc-new", "3.21", NOBLE),
            cran_bin("bioc-new", NOBLE),
            bin("internal-r", "3.22", NOBLE),
        ] {
            let r = reg.get(&format!("{dir}/appBio_1.0.tar.gz")).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{dir}");
        }

        // The day's dated view keeps what was listed, also through a virtual.
        let day = registry_types::time::utc_date(registry_types::time::Clock::now(&*clock));
        clock.set(registry_types::time::parse_utc_date(&day).unwrap() + 25 * 3_600_000);
        reg.wait_closed(&day).await;
        for repo in ["bioc-new", "bioc-all"] {
            let dir = bin(&format!("{repo}@{day}"), "3.22", NOBLE);
            listed(&reg, &dir, "appBio", "1.0").await;
            assert!(has(&reg, &dir, "appBio").await, "{repo}");
        }

        // Publications cut off (taken up by the scheduler's sweep): the three
        // builds of one source gave the same bytes, and each repository's
        // file is published again as its own build's.
        let plain = [
            bin("bioc-new", "3.22", NOBLE),
            bin("bioc-old", "3.21", NOBLE),
            cran_bin("internal-r", NOBLE),
        ]
        .map(|dir| format!("{dir}/plainBio_1.0.tar.gz"));
        let body = reg.get(&plain[0]).await.body;
        for path in &plain[1..] {
            assert!(reg.get(path).await.body == body, "{path}");
        }
        let mut conn = common::writable_db(&reg).await;
        for repo in ["bioc-new", "bioc-old", "internal-r"] {
            for f in reg.files(repo, "plainBio").await {
                let name = f["artifact"]["filename"].as_str().unwrap();
                if !name.contains(NOBLE) {
                    continue;
                }
                for sql in [
                    "DELETE FROM membership WHERE decision_id = $1",
                    "UPDATE decisions SET state = 'staged', publish_basis = NULL,
                        published_required = NULL WHERE id = $1",
                ] {
                    let id = f["id"].as_str().unwrap().to_owned();
                    let done = sqlx::query(sql).bind(id).execute(&mut conn).await;
                    assert_eq!(done.unwrap().rows_affected(), 1);
                }
            }
        }
        sqlx::Connection::close(conn).await.unwrap();
        for path in &plain {
            assert_ne!(reg.get(path).await.status, StatusCode::OK, "{path}");
        }
        clock.set(registry_types::time::Clock::now(&*clock) + 3_600_000);
        let end = std::time::Instant::now() + Duration::from_secs(60);
        for path in &plain {
            while reg.get(path).await.status != StatusCode::OK {
                assert!(std::time::Instant::now() < end, "{path}: never published");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }

        // A dependency held in one release holds that release's binary.
        assert_eq!(reg.transition(&dep, "quarantine").await.status, 200);
        let file =
            |repo: &str, release: &str| format!("{}/appBio_1.0.tar.gz", bin(repo, release, NOBLE));
        let r = reg.get(&file("bioc-new", "3.22")).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", build::text(&r));
        let r = reg.get(&file("bioc-old", "3.21")).await;
        assert_eq!(r.status, StatusCode::OK);
        reg.stop().await;
    }
}

/// Crit 2 (scope tests 15 to 17): the software tree alone gets binaries,
/// data packages are installed from source; a closure that leaves the
/// release plans nothing until it is complete; a release of an R minor no
/// target has an image for builds nothing; nobody uploads a binary.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_software_tree_of_a_complete_closure_is_built() {
    for b in backends() {
        let (reg, _, _) = sched::start_config(b, &targets(ON), None).await;
        hosted(&reg, "bioc", "3.22", "4.5").await;
        hosted(&reg, "bioc-r44", "3.20", "4.4").await;
        for tree in ["data/annotation", "data/experiment", "workflows", "books"] {
            let name = format!("pkg{}", tree.replace('/', ""));
            let bytes = source_package(&name, "1.0", "");
            put(&reg, "bioc", ("3.22", tree), &name, "1.0", bytes).await;
        }
        soft(&reg, "bioc-r44", "3.20", "older", "1.0", "").await;
        let leaves = soft(
            &reg,
            "bioc",
            "3.22",
            "leaves",
            "1.0",
            "Imports: R6, pkgdataannotation\n",
        )
        .await;
        quiet(&reg).await;
        assert!(reg.jobs("build").await.is_empty(), "nothing to build");
        // An admin sees why (review I2).
        assert_eq!(
            reg.decision(&leaves).await["not_built"],
            json!({ "reason": "dependency_not_in_repository", "missing": ["R6"] })
        );

        soft(
            &reg,
            "bioc",
            "3.22",
            "inside",
            "1.0",
            "Imports: pkgdataannotation\n",
        )
        .await;
        let jobs = wait_builds(&reg, 60, |j| j.len() == 2).await;
        for j in &jobs {
            assert_eq!(j["payload"]["source"]["package"], "inside");
            assert_eq!(j["payload"]["deps"][0]["package"], "pkgdataannotation");
            assert!(!parked(j), "no build of the data package is waited on");
        }
        // The missing one arrives, in another tree than the software's.
        let r6 = source_package("R6", "1.0", "");
        put(&reg, "bioc", ("3.22", "workflows"), "R6", "1.0", r6).await;
        let jobs = wait_builds(&reg, 60, |j| of(j, "leaves").len() == 2).await;
        assert_eq!(jobs.len(), 4);
        assert!(reg.decision(&leaves).await["not_built"].is_null());
        let fake = FakeEngine::new();
        let (r, _work) = runner(&reg, &fake).await;
        run(&r, 4).await;
        let text = listed(&reg, &bin("bioc", "3.22", JAMMY), "leaves", "1.0").await;
        assert!(!text.contains("pkgdataannotation\nVersion"), "{text}");

        let upload = format!("{}/leaves_1.1.tar.gz", bin("bioc", "3.22", NOBLE));
        let bytes = binary_package("leaves", "1.1", "4.5.1");
        let r = reg.put(&upload, bytes.clone(), &[]).await;
        assert!(r.status.is_client_error(), "{}", r.status);
        let source = "/default/bioc/packages/3.22/bioc/src/contrib/leaves_1.1.tar.gz";
        let r = reg.put(source, bytes, &[]).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(build::text(&r).contains("cran.binary_as_source"));
        // A newer source beside the binaries: they are of its tree.
        soft(&reg, "bioc", "3.22", "leaves", "1.1", "").await;
        reg.stop().await;
    }
}

/// Scope section 6.5 rule 3 and decision F643: what a proxied release holds
/// is built on demand, its dependencies fetched from the release, in the
/// backlog's band (inside the daily CPU budget). Once the repository has its
/// 10,000 requests of the day the rest is planned after midnight, by
/// target. A package that needs one the release does not hold spends none.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxied_release_is_built_on_demand_and_bounded() {
    for b in backends() {
        let up = BiocUpstream::start().await;
        up.add_package("3.22", "bioc", "appBio", "1.0", "Imports: depBio\n");
        up.add_package("3.22", "bioc", "depBio", "1.0", "");
        up.add_package("3.22", "bioc", "needsCran", "1.0", "Imports: R6\n");
        up.add_package("3.22", "bioc", "another", "1.0", "");
        let day = registry_types::time::parse_utc_date("2030-03-01").unwrap();
        let at = day + 22 * 3_600_000;
        let (reg, clock, _) = sched::start_config(b, &targets(ON), Some(at)).await;
        let config = json!({ "params": params("3.22", "4.5"),
            "upstream": { "url": up.release_url("3.22") } });
        create(&reg, "mirror", "proxy", "bioconductor", config).await;
        let src =
            |p: &str| format!("/default/mirror/packages/3.22/bioc/src/contrib/{p}_1.0.tar.gz");
        let requests = async |reg: &Reg, package: &str| {
            let rows = common::text_rows(reg, "build_requests", &["package"]).await;
            rows.iter()
                .filter(|r| r["package"].as_deref() == Some(package))
                .count()
        };
        reg.wait_text(&src("appBio"), |_| true).await;
        wait_builds(&reg, 60, |j| j.len() == 4).await;
        reg.wait_text(&src("needsCran"), |_| true).await;
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        assert_eq!(jobs.len(), 4, "nothing for needsCran");
        for j in &jobs {
            assert_eq!(j["priority"], priority::BUILD_BACKLOG, "{j}");
        }
        for (package, n) in [("appBio", 2), ("depBio", 2), ("needsCran", 0)] {
            assert_eq!(requests(&reg, package).await, n, "{package}");
        }

        // One request of the day is left, for a package on two targets.
        let state = reg.state();
        let repo = {
            let r = reg.admin_get("/api/v1/orgs/default/repos/mirror").await;
            r.json()["id"].as_str().unwrap().to_owned()
        };
        let mut conn = common::writable_db(&reg).await;
        sqlx::query(
            "INSERT INTO build_requests
                 (repo_id, package, version, target, r_minor, tier, created_at, updated_at)
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9995)
             SELECT $1, 'x' || i, '1.0', 'rhel-9-arm64', '4.5', 'on_demand', $2, $2 FROM n",
        )
        .bind(repo)
        .bind(at)
        .execute(&mut conn)
        .await
        .unwrap();
        sqlx::Connection::close(conn).await.unwrap();
        reg.wait_text(&src("another"), |_| true).await;
        let jobs = wait_builds(&reg, 60, |j| of(j, "another").len() == 1).await;
        assert_eq!(jobs.len(), 5);
        // One plan is left, which waits (so `quiet` never holds here).
        let end = std::time::Instant::now() + Duration::from_secs(60);
        let later = loop {
            let mut plans = reg.jobs("build.plan").await;
            plans.retain(|j| j["state"] != "done");
            if plans.len() == 1 && plans[0]["state"] == "queued" {
                break plans;
            }
            assert!(std::time::Instant::now() < end, "{plans:#?}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(requests(&reg, "another").await, 1);
        assert_eq!(of(&reg.jobs("build").await, "another").len(), 1);
        let job = state
            .store
            .job_by_key("build.plan", key(&later[0]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job.not_before, day + 86_400_000, "midnight");

        clock.set(day + 86_400_000 + 60_000);
        wait_builds(&reg, 60, |j| of(j, "another").len() == 2).await;
        quiet(&reg).await;
        assert_eq!(requests(&reg, "another").await, 2);
        assert!(
            reg.jobs("build.plan")
                .await
                .iter()
                .all(|j| j["state"] != "queued")
        );
        drop(state);
        reg.stop().await;
        up.stop();
    }
}

/// Rulings F511 to F520 for releases: what an earlier planner sent without
/// the requirements of a dependency, and failed, is compared and built
/// again. By its own repositories alone, only while releases are built, and
/// for a proxied one in the backlog's band, with no request of the day.
#[tokio::test(flavor = "multi_thread")]
async fn a_releases_failed_builds_are_compared_in_their_release() {
    for b in backends() {
        let up = BiocUpstream::start().await;
        let lib = "SystemRequirements: libuv\n";
        let uses = "Imports: libBio\n";
        for release in ["3.21", "3.22"] {
            up.add_package(release, "bioc", "libBio", "1.0", lib);
            up.add_package(release, "bioc", "appBio", "1.0", uses);
        }
        let (reg, _, _) = sched::start_config(b, &targets(ON), None).await;
        // The registry's own planner sends a package's own requirements
        // only, as a version before those rulings, and compares nothing.
        reg.state().builds.set_own_requirements_only(true);
        hosted(&reg, "bioc", "3.22", "4.5").await;
        sched::hosted(&reg, "internal-r").await;
        let config = json!({ "params": params("3.21", "4.5"),
            "upstream": { "url": up.release_url("3.21") } });
        create(&reg, "mirror", "proxy", "bioconductor", config).await;
        // A proxy of the hosted release, which has the packages first: one
        // build for the two, in the hosted band.
        let config = json!({ "params": params("3.22", "4.5"),
            "upstream": { "url": up.release_url("3.22") } });
        create(&reg, "mirror-new", "proxy", "bioconductor", config).await;
        let app = "/default/mirror-new/packages/3.22/bioc/src/contrib/appBio_1.0.tar.gz";
        reg.wait_text(app, |_| true).await;
        wait_builds(&reg, 60, |j| j.len() == 4).await;
        // The same bytes in the hosted release and in the `cran` repository.
        soft(&reg, "bioc", "3.22", "libBio", "1.0", lib).await;
        soft(&reg, "bioc", "3.22", "appBio", "1.0", uses).await;
        sched::publish(&reg, "internal-r", "libBio", "1.0", lib).await;
        sched::publish(&reg, "internal-r", "appBio", "1.0", uses).await;
        let app = "/default/mirror/packages/3.21/bioc/src/contrib/appBio_1.0.tar.gz";
        reg.wait_text(app, |_| true).await;
        wait_builds(&reg, 60, |j| j.len() == 12).await;
        quiet(&reg).await;
        let fake = FakeEngine::new().needs("libBio", &["libuv1-dev"]);
        let (r, _work) = runner(&reg, &fake).await;
        run(&r, 12).await;
        let jobs = reg.jobs("build").await;
        let failed_key = |package: &str, end: &str| {
            let j = keyed(&jobs, package, end);
            let on = |j: &&&Value| j["payload"]["target"] == NOBLE;
            key(j.iter().find(on).unwrap()).to_owned()
        };
        let homes = [":bioc-3.22", ":bioc-3.21", ":-"];
        let store = reg.state().store.clone();
        for end in homes {
            let k = store.build_key(&failed_key("appBio", end)).await.unwrap();
            assert_eq!(k.unwrap().state, BuildState::Failed, "{end}");
        }

        // Two other nodes of this version, releases switched on and off.
        let node = |bioconductor: bool| {
            let st = reg.state();
            let mut cfg = st.builds.config().clone();
            cfg.bioconductor = bioconductor;
            Builds::new(st.store.clone(), st.repos.clone(), cfg, st.clock.clone())
        };
        let (on, off) = (node(true), node(false));
        let mut job = store
            .list_jobs(None, Some("build.plan"), None, 1)
            .await
            .unwrap()
            .remove(0);
        let mut examine = |key: &str| {
            job.payload = json!({ "cache_key": key });
            job.clone()
        };
        let reopens = |ob: &Outbox| {
            let is = |w: &&BuildWrite| matches!(w, BuildWrite::Reopen { .. });
            ob.builds.iter().filter(is).count()
        };

        // Switched off, a release's failed keys are neither asked for nor
        // compared nor stamped as compared; the `cran` ones are.
        for (n, keys) in [(&on, 6), (&off, 2)] {
            let (_, ob) = n.retry_dead().await.unwrap();
            let asked = ob.jobs.iter().filter(|j| j.kind == "build.examine");
            assert_eq!(asked.count(), keys);
        }
        for (end, n) in [(":bioc-3.22", 0), (":bioc-3.21", 0), (":-", 1)] {
            let job = examine(&failed_key("appBio", end));
            let ob = off.examine(&job).await.unwrap();
            assert_eq!(reopens(&ob), n, "{end}");
            assert_eq!(ob.builds.is_empty(), n == 0, "{end}: {ob:#?}");
        }

        // What another home's keys say does not matter: here they cannot
        // even be read.
        for (end, other) in [(":-", ":bioc-3.22"), (":bioc-3.22", ":-")] {
            let broken = failed_key("libBio", other);
            let good = provenance(&reg, &broken, Some("{")).await;
            assert!(store.build_key(&broken).await.is_err());
            let ob = on.examine(&examine(&failed_key("appBio", end))).await;
            provenance(&reg, &broken, good.as_deref()).await;
            assert_eq!(reopens(&ob.unwrap()), 1, "{end}");
        }

        // The proxied release has no request for it today: none is spent.
        let mut conn = common::writable_db(&reg).await;
        sqlx::query("DELETE FROM build_requests")
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::Connection::close(conn).await.unwrap();
        for (end, band) in [
            (":bioc-3.21", priority::BUILD_BACKLOG),
            (":bioc-3.22", priority::BUILD),
        ] {
            let k = failed_key("appBio", end);
            let ob = on.examine(&examine(&k)).await.unwrap();
            assert_eq!(reopens(&ob), 1, "{end}");
            let asks = |w: &BuildWrite| matches!(w, BuildWrite::Request(_));
            assert!(!ob.builds.iter().any(asks), "{ob:#?}");
            let now = reg.state().clock.now();
            store.write_outbox(ob, now).await.unwrap();
            assert!(store.build_key(&k).await.unwrap().is_none(), "reopened");
            let j = store.job_by_key("build", &k).await.unwrap().unwrap();
            assert_eq!((j.state, j.priority), (JobState::Queued, band), "{end}");
            // Nor does an older node read the job of a reopened build.
            assert!(j.payload["cache_key"].is_null(), "{}", j.payload);
            let system = &j.payload["sysreqs"]["packages"];
            assert_eq!(system, &json!(["libuv1-dev"]));
        }
        reg.state().jobs.notify_enqueued();
        run(&r, 2).await;
        listed(&reg, &bin("bioc", "3.22", NOBLE), "appBio", "1.0").await;
        listed(&reg, &bin("mirror", "3.21", NOBLE), "appBio", "1.0").await;
        listed(&reg, &bin("mirror-new", "3.22", NOBLE), "appBio", "1.0").await;
        assert!(!has(&reg, &cran_bin("internal-r", NOBLE), "appBio").await);
        drop((on, off, store));
        reg.stop().await;
        up.stop();
    }
}

/// What README "Upgrading" says of a node of an earlier version that leads
/// the scheduler: it publishes a release's binary whose publication was cut
/// off into a `cran` repository that holds the same source. Here by hand, as
/// its sweep did. An operator tells it by the key in its provenance, and
/// quarantines it.
#[tokio::test(flavor = "multi_thread")]
async fn a_releases_binary_in_a_cran_repository_is_told_and_removed() {
    for b in backends() {
        let (reg, _, _) = sched::start_config(b, &targets(ON), None).await;
        hosted(&reg, "bioc", "3.22", "4.5").await;
        soft(&reg, "bioc", "3.22", "plainBio", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 2).await;
        let fake = FakeEngine::new();
        let (r, _work) = runner(&reg, &fake).await;
        run(&r, 2).await;
        let dir = bin("bioc", "3.22", NOBLE);
        listed(&reg, &dir, "plainBio", "1.0").await;
        let state = reg.state();
        sched::hosted(&reg, "internal-r").await;
        let source = sched::publish(&reg, "internal-r", "plainBio", "1.0", "").await;
        let store = state.store.clone();
        let (d, digest) = {
            let d = store.decision(source.parse().unwrap()).await.unwrap();
            let files = reg.files("bioc", "plainBio").await;
            let name = |f: &&Value| f["artifact"]["filename"].as_str().unwrap().contains(NOBLE);
            let f = files.iter().find(name).unwrap();
            let digest: registry_types::Digest =
                f["artifact"]["digest"].as_str().unwrap().parse().unwrap();
            (d.unwrap(), digest)
        };
        let repo = registry_store::RepositoryRepo::repository(&store, d.repo_id)
            .await
            .unwrap()
            .unwrap();
        let file = format!("{NOBLE}/4.5/plainBio_1.0.tar.gz");
        let published = state
            .repos
            .ingest_derived(&repo, &d, digest, ("plainBio", "1.0", &file))
            .await
            .unwrap();
        let cran = cran_bin("internal-r", NOBLE);
        listed(&reg, &cran, "plainBio", "1.0").await;

        let id = published.id.to_string();
        let seen = reg.decision(&id).await;
        let of = seen["provenance"]["cache_key"].as_str().unwrap();
        assert!(of.ends_with(":bioc-3.22"), "{of}");
        assert_eq!(reg.transition(&id, "quarantine").await.status, 200);
        // It was the listing's only package.
        let list = format!("{cran}/PACKAGES");
        let end = std::time::Instant::now() + Duration::from_secs(60);
        while reg.get(&list).await.status != StatusCode::NOT_FOUND {
            assert!(std::time::Instant::now() < end, "still listed");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let r = reg.get(&format!("{cran}/plainBio_1.0.tar.gz")).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert!(
            has(&reg, &dir, "plainBio").await,
            "the release keeps its own"
        );
        drop((state, store));
        reg.stop().await;
    }
}

/// Sets the stored provenance of `key`; returns what it was.
async fn provenance(reg: &Reg, key: &str, to: Option<&str>) -> Option<String> {
    let mut conn = common::writable_db(reg).await;
    let was = sqlx::query_scalar("SELECT provenance FROM build_keys WHERE cache_key = $1")
        .bind(key.to_owned())
        .fetch_one(&mut conn)
        .await
        .unwrap();
    sqlx::query("UPDATE build_keys SET provenance = $1 WHERE cache_key = $2")
        .bind(to.map(str::to_owned))
        .bind(key.to_owned())
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::Connection::close(conn).await.unwrap();
    was
}

const RANKING: &str = "# source: fixture (story 6.5 test)\n# date: 2026-12-01\npackage,count\n\
shared,9\nmissing,8\nbadBio,7\n";
const PACKAGES: &str = "Package: shared\nVersion: 1.0\n\nPackage: missing\nVersion: 1.0\n\n\
Package: badBio\nVersion: 1.0\n";

/// Crit 4, rung 2, with scope sections 6.2 and 6.3: switched off, a
/// release's waiting builds are cancelled and nothing new is planned; what
/// is built stays listed and served; `cran` builds go on. The coverage
/// report never counts a release's binaries, and counts its failures only
/// while it is on. Switched on again, what is missing is built.
#[tokio::test(flavor = "multi_thread")]
async fn releases_switched_off_and_on_leave_cran_alone() {
    for b in backends() {
        let up = BiocUpstream::start().await;
        up.add_package("3.22", "bioc", "proxiedBio", "1.0", "");
        let files = tempfile::tempdir().unwrap();
        let (ranking, packages) = (files.path().join("r.csv"), files.path().join("PACKAGES"));
        std::fs::write(&ranking, RANKING).unwrap();
        std::fs::write(&packages, PACKAGES).unwrap();
        let coverage = format!(
            "coverage = {{ ranking = \"{}\", packages = \"{}\", top = 3 }}",
            ranking.display(),
            packages.display()
        );
        let on = targets(&format!("{ON}\n{coverage}"));
        let off = targets(&coverage);
        let (reg, _, text) = sched::start_config(b, &on, None).await;
        let text_off = text.replace(&on, &off);
        assert_ne!(text, text_off);
        hosted(&reg, "bioc", "3.22", "4.5").await;
        hosted(&reg, "frozen", "3.21", "4.5").await;
        let config = json!({ "params": params("3.22", "4.5"),
            "upstream": { "url": up.release_url("3.22") } });
        create(&reg, "mirror", "proxy", "bioconductor", config).await;
        sched::hosted(&reg, "internal-r").await;
        let fake = FakeEngine::new().failing(&["badBio"]);
        let (r, _work) = runner(&reg, &fake).await;
        sched::publish(&reg, "internal-r", "shared", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 2).await;
        run(&r, 2).await;
        let row = async |reg: &Reg| {
            let report = reg.state().builds.coverage().await.unwrap().unwrap();
            let t = report.to_json()["targets"].as_array().unwrap().clone();
            t.into_iter().find(|t| t["target"] == NOBLE).unwrap()
        };
        listed(&reg, &cran_bin("internal-r", NOBLE), "shared", "1.0").await;
        let releases = async |reg: &Reg| {
            let report = reg.state().builds.coverage().await.unwrap().unwrap();
            report.to_json()["bioconductor"].clone()
        };
        let before = row(&reg).await;
        assert!(before["r_minors"][0].is_object(), "{before}");

        // One linking to another that is yanked later: it has its binaries
        // and waits for nothing.
        let hdrs = soft(&reg, "bioc", "3.22", "hdrs", "1.0", "").await;
        let linker = soft(&reg, "bioc", "3.22", "linker", "1.0", "LinkingTo: hdrs\n").await;
        wait_builds(&reg, 60, |j| j.len() == 6).await;
        run(&r, 4).await;
        listed(&reg, &bin("bioc", "3.22", NOBLE), "linker", "1.0").await;
        assert_eq!(reg.transition(&hdrs, "yank").await.status, 200);

        // A release holds a package the report misses, one that is
        // covered at a newer version, and one that fails.
        soft(&reg, "bioc", "3.22", "missing", "1.0", "").await;
        soft(&reg, "bioc", "3.22", "shared", "2.0", "").await;
        soft(&reg, "bioc", "3.22", "badBio", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 12).await;
        run(&r, 6).await;
        listed(&reg, &bin("bioc", "3.22", NOBLE), "missing", "1.0").await;
        let after = row(&reg).await;
        assert_eq!(after["r_minors"], before["r_minors"], "cran's coverage");
        let failed = |row: &Value| row["failures"]["failed"].as_u64().unwrap();
        assert_eq!((failed(&before), failed(&after)), (0, 1));

        // A runner has one build of `running` when it is switched off.
        soft(&reg, "bioc", "3.22", "running", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 14).await;
        let by_hand = build::worker_token(&reg, "by-hand").await;
        let running = lease(&reg, &by_hand, NOBLE).await;
        assert_eq!(running.payload["source"]["package"], "running");
        // The stored payload of a release's build is not one to a node of
        // a version before 6.5, so it takes no result of it and publishes
        // none; a runner gets a whole one, as a `cran` build stores it.
        let whole = |p: &Value| serde_json::from_value::<BuildPayload>(p.clone()).is_ok();
        assert!(whole(&running.payload));
        assert_eq!(running.payload["cache_key"], running.idempotency_key);
        let jobs = reg.jobs("build").await;
        assert!(jobs.iter().any(|j| key(j).ends_with(":-")));
        for j in &jobs {
            assert_eq!(whole(&j["payload"]), key(j).ends_with(":-"), "{j}");
        }
        soft(&reg, "bioc", "3.22", "waiting", "1.0", "").await;
        for p in ["needsOne", "needsTwo"] {
            soft(&reg, "bioc", "3.22", p, "1.0", "Imports: R6\n").await;
        }
        sched::publish(&reg, "internal-r", "waits", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 18).await;
        quiet(&reg).await;
        assert!(has(&reg, &bin("bioc", "3.22", NOBLE), "linker").await);
        assert!(reg.decision(&linker).await["not_built"].is_null());
        // What waits for a package the release does not hold, counted.
        let report = releases(&reg).await;
        assert_eq!(report["built"], true);
        let named = |r: &str| {
            let all = report["releases"].as_array().unwrap();
            all.iter().find(|x| x["repository"] == r).unwrap().clone()
        };
        assert_eq!(report["releases"].as_array().unwrap().len(), 3);
        assert_eq!(
            named("default/bioc"),
            json!({ "repository": "default/bioc", "release": "3.22",
                "not_built": { "reason": "dependency_not_in_repository", "packages": 2 },
                "missing_packages": 1, "missing": [{ "package": "R6", "needed_by": 2 }] })
        );
        assert_eq!(named("default/mirror")["not_built"]["packages"], 0);

        let reg = reg.restart(&text_off).await;
        renew(&reg, &by_hand, &running);
        let jobs = wait_builds(&reg, 60, |j| {
            let dead = |p: &str| of(j, p).iter().filter(|j| j["state"] == "dead").count();
            (dead("waiting"), dead("running")) == (2, 1)
        })
        .await;
        for j in of(&jobs, "waiting") {
            let e = j["last_error"].as_str().unwrap();
            assert!(e.starts_with("build.out_of_scope"), "{j}");
        }
        assert!(of(&jobs, "waits").iter().all(|j| j["state"] == "queued"));
        // It finishes, and is published.
        let result = built(&reg, &by_hand, &running).await;
        HttpLeaseClient::new(&reg.base, &by_hand)
            .result(&running.id, result)
            .await
            .unwrap();
        listed(&reg, &bin("bioc", "3.22", NOBLE), "running", "1.0").await;
        let plans = reg.jobs("build.plan").await.len();
        soft(&reg, "bioc", "3.22", "later", "1.0", "").await;
        soft(&reg, "frozen", "3.21", "frozenBio", "1.0", "").await;
        let proxied = "/default/mirror/packages/3.22/bioc/src/contrib/proxiedBio_1.0.tar.gz";
        reg.wait_text(proxied, |_| true).await;
        let path = "/api/v1/orgs/default/repos/frozen";
        for state in ["read_only", "active"] {
            let revision = reg.admin_get(path).await.json()["revision"].clone();
            let r = reg
                .send_patch(path, json!({ "revision": revision, "state": state }))
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        }
        sched::publish(&reg, "internal-r", "cranlater", "1.0", "").await;
        wait_builds(&reg, 60, |j| of(j, "cranlater").len() == 2).await;
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        assert!(
            ["later", "frozenBio", "proxiedBio"]
                .iter()
                .all(|p| of(&jobs, p).is_empty())
        );
        assert_eq!(reg.jobs("build.plan").await.len(), plans + 1, "cran's only");
        assert!(
            has(&reg, &bin("bioc", "3.22", NOBLE), "missing").await,
            "served"
        );
        let gone = row(&reg).await;
        assert_eq!(gone["r_minors"], before["r_minors"]);
        assert_eq!(failed(&gone), 0, "not counted while off");
        assert_eq!(
            releases(&reg).await,
            json!({ "built": false, "releases": [] })
        );
        assert_eq!(reg.state().builds.failures(None).await.unwrap().len(), 2);

        // A node of a version before 6.5 rendered a package: without its
        // binaries. The pass lists them again.
        let mut conn = common::writable_db(&reg).await;
        let gone =
            sqlx::query("DELETE FROM index_docs WHERE doc_key LIKE 'bioc/bin/linux/%/PACKAGES%'")
                .execute(&mut conn)
                .await
                .unwrap();
        assert!(gone.rows_affected() > 0);
        sqlx::Connection::close(conn).await.unwrap();
        let dir = bin("bioc", "3.22", NOBLE);
        let r = reg.get(&format!("{dir}/PACKAGES")).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);

        let done = of(&jobs, "missing")
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        let reg = reg.restart(&text).await;
        let jobs = wait_builds(&reg, 60, |j| {
            of(j, "waiting").iter().all(|j| j["state"] == "queued")
                && of(j, "later").len() == 2
                && of(j, "frozenBio").len() == 2
                && of(j, "proxiedBio").len() == 2
        })
        .await;
        for p in ["waiting", "later", "frozenBio", "proxiedBio"] {
            for j in of(&jobs, p) {
                assert_eq!(j["priority"], priority::BUILD_BACKLOG, "{p}");
            }
        }
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        let now: Vec<Value> = of(&jobs, "missing").into_iter().cloned().collect();
        assert_eq!(now, done, "what is built is not built again");
        for p in ["missing", "running", "shared"] {
            let version = if p == "shared" { "2.0" } else { "1.0" };
            listed(&reg, &dir, p, version).await;
        }
        assert!(reg.state().builds.config().builds_for(Family::Bioconductor));
        assert_eq!(failed(&row(&reg).await), 1);
        reg.stop().await;
        up.stop();
    }
}

/// Crit 2 with the engine of `REGISTRY_TEST_CONTAINER_ENGINE` (the fake one
/// when unset): one package and its dependency, both of a release, are
/// built in containers and served.
#[tokio::test(flavor = "multi_thread")]
async fn a_release_package_is_built_and_served() {
    let engine = build::TestEngine::from_env();
    let m = build::single_minor();
    for b in backends() {
        let (reg, _, _) = sched::start_config(b, &build::build_section(&[m], ON), None).await;
        hosted(&reg, "bioc", "3.22", m).await;
        soft(&reg, "bioc", "3.22", "depBio", "1.0", "").await;
        soft(&reg, "bioc", "3.22", "appBio", "1.0", "Imports: depBio\n").await;
        wait_builds(&reg, 60, |j| j.len() == 2).await;
        quiet(&reg).await;
        let token = build::worker_token(&reg, "runner").await;
        let work = tempfile::tempdir().unwrap();
        let r = build::runner(&reg, &token, engine.engine(), &[m], "runner", work.path());
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(900), r.run_once("10s"))
                .await
                .expect("a build ends")
                .unwrap()
                .expect("a build");
        }
        let dir = bin("bioc", "3.22", NOBLE).replace("/4.5/", &format!("/{m}/"));
        let text = listed(&reg, &dir, "appBio", "1.0").await;
        assert!(text.contains(&format!("Built: R {m}.")), "{text}");
        let r = reg.get(&format!("{dir}/appBio_1.0.tar.gz")).await;
        assert_eq!(r.status, StatusCode::OK);
        let jobs = reg.jobs("build").await;
        assert_eq!(
            one(&jobs, "appBio")["result"]["status"],
            "built",
            "{jobs:#?}"
        );
        reg.stop().await;
    }
}

/// Story 6.7 in a release (ruling F790): the planner replaces its binaries as
/// it does those of `cran` repositories, under keys of the release alone. A
/// new version of a `LinkingTo` dependency, and the quarantine of one that a
/// binary was built with, build again there and nowhere else.
#[tokio::test(flavor = "multi_thread")]
async fn a_releases_binaries_are_replaced_in_that_release() {
    for b in backends() {
        let (reg, _, _) = sched::start_config(b, &targets(ON), None).await;
        hosted(&reg, "bioc-old", "3.21", "4.5").await;
        hosted(&reg, "bioc-new", "3.22", "4.5").await;
        let mut dep = String::new();
        for (repo, release) in [("bioc-old", "3.21"), ("bioc-new", "3.22")] {
            dep = soft(&reg, repo, release, "depBio", "1.0", "").await;
            for (p, field) in [("linkBio", "LinkingTo"), ("impBio", "Imports")] {
                soft(&reg, repo, release, p, "1.0", &format!("{field}: depBio\n")).await;
            }
        }
        wait_builds(&reg, 60, |j| j.len() == 12).await;
        let (r, _work) = runner(&reg, &FakeEngine::new().r_version("4.5", "4.5.1")).await;
        run(&r, 12).await;
        drop(r);
        quiet(&reg).await;
        reg.settle().await;
        let path = |repo: &str, release: &str, target: &str, p: &str| {
            format!("{}/{p}_1.0.tar.gz", bin(repo, release, target))
        };
        let bytes = async |repo: &str, release: &str, target: &str, p: &str| {
            let r = reg.get(&path(repo, release, target, p)).await;
            assert_eq!(r.status, StatusCode::OK, "{b:?} {repo} {target} {p}");
            r.body
        };
        let first = bytes("bioc-new", "3.22", NOBLE, "linkBio").await;
        let imports = bytes("bioc-new", "3.22", NOBLE, "impBio").await;

        soft(&reg, "bioc-new", "3.22", "depBio", "1.1", "").await;
        let jobs = wait_builds(&reg, 60, |j| of(j, "linkBio").len() == 6).await;
        quiet(&reg).await;
        let new: Vec<&Value> = of(&jobs, "linkBio")
            .into_iter()
            .filter(|j| j["state"] == "queued")
            .collect();
        assert_eq!(new.len(), 2, "one a target, of one release");
        for j in &new {
            assert!(key(j).ends_with(":bioc-3.22"), "{j}");
            assert_eq!(j["priority"], priority::BUILD_REBUILD, "{j}");
            assert_eq!(j["payload"]["linking_to"]["depBio"], "1.1");
        }
        let (r, _work) =
            runner_as(&reg, &FakeEngine::new().r_version("4.5", "4.5.2"), "again").await;
        run(&r, 4).await;
        quiet(&reg).await;
        reg.settle().await;
        for t in [NOBLE, JAMMY] {
            let now = bytes("bioc-new", "3.22", t, "linkBio").await;
            assert!(now != first, "{b:?} {t}: replaced");
            let list = format!("{}/PACKAGES", bin("bioc-new", "3.22", t));
            let list = reg.get(&list).await;
            let md5 = common::cran_upstream::md5_hex(&now);
            assert!(build::text(&list).contains(&md5), "{b:?} {t}");
            assert!(bytes("bioc-old", "3.21", t, "linkBio").await == first);
            assert!(bytes("bioc-new", "3.22", t, "impBio").await == imports);
        }

        // Held in the release, for its own dependency.
        let q = reg.transition(&dep, "quarantine").await;
        assert_eq!(q.status, StatusCode::OK, "{}", q.json());
        let jobs = wait_builds(&reg, 60, |j| of(j, "impBio").len() == 6).await;
        quiet(&reg).await;
        assert_eq!(of(&jobs, "linkBio").len(), 6, "held by nothing");
        let new: Vec<&Value> = of(&jobs, "impBio")
            .into_iter()
            .filter(|j| j["state"] == "queued")
            .collect();
        assert_eq!(new.len(), 2);
        for j in &new {
            assert!(key(j).contains(":bioc-3.22:r"), "{j}");
            assert_eq!(j["priority"], priority::BUILD_BACKLOG, "{j}");
            assert_eq!(j["payload"]["deps"][0]["version"], "1.1");
        }
        for t in [NOBLE, JAMMY] {
            // The report knows a release's names, and the shares do not.
            let store = &reg.state().store;
            let mut names = store.binary_names(t).await.unwrap();
            assert!(names.iter().all(|n| n.release && n.cache_key.is_some()));
            names.retain(|n| n.held);
            assert_eq!(names.len(), 1, "{names:#?}");
            assert_eq!(names[0].binary.package, "impBio");
            assert_eq!(names[0].binary.repository, "default/bioc-new");
            assert!(store.published_binaries(t).await.unwrap().is_empty());
            let r = reg.get(&path("bioc-new", "3.22", t, "impBio")).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{b:?} {t}");
        }
        run(&r, 2).await;
        quiet(&reg).await;
        reg.settle().await;
        for t in [NOBLE, JAMMY] {
            assert!(bytes("bioc-new", "3.22", t, "impBio").await != imports);
            assert!(bytes("bioc-old", "3.21", t, "impBio").await == imports);
        }
        reg.stop().await;
    }
}

/// Ruling F790: another image is planned for releases too, by the pass, which
/// asks for a rebuild in the last band and for one of a held binary in the
/// backlog's, also in a proxied release, whose requests of the day it does not
/// spend again. Switched off, no release is built again, and what waited is
/// planned when they are switched on.
#[tokio::test(flavor = "multi_thread")]
async fn a_releases_rebuilds_follow_the_switch() {
    for b in backends() {
        let up = BiocUpstream::start().await;
        up.add_package("3.22", "bioc", "depBio", "1.0", "");
        up.add_package("3.22", "bioc", "appBio", "1.0", "Imports: depBio\n");
        let (on, off) = (targets(ON), targets(""));
        let (reg, clock, text) = sched::start_config(b, &on, None).await;
        let config = json!({ "params": params("3.22", "4.5"),
            "upstream": { "url": up.release_url("3.22") } });
        create(&reg, "mirror", "proxy", "bioconductor", config).await;
        let src = |p: &str, v: &str| {
            format!("/default/mirror/packages/3.22/bioc/src/contrib/{p}_{v}.tar.gz")
        };
        reg.wait_text(&src("appBio", "1.0"), |_| true).await;
        wait_builds(&reg, 60, |j| j.len() == 4).await;
        quiet(&reg).await;
        let (r, _work) = runner(&reg, &FakeEngine::new()).await;
        run(&r, 4).await;
        quiet(&reg).await;
        let requests = async |reg: &Reg| {
            let rows = common::text_rows(reg, "build_requests", &["package"]).await;
            rows.len()
        };
        let asked = requests(&reg).await;

        // Another image, on one target.
        let new = format!("registry.invalid/fake-r@sha256:{:064}", 77);
        let refreshed = |t: &str| t.replace(&image(NOBLE, "4.5"), &new);
        let reg = reg.restart_clocked(&refreshed(&text), clock.clone()).await;
        let waiting = |jobs: &[Value], p: &str| {
            let of = of(jobs, p).into_iter().filter(|j| j["state"] == "queued");
            of.map(|j| j["priority"].as_i64().unwrap())
                .collect::<Vec<_>>()
        };
        let last = [priority::BUILD_REBUILD];
        let jobs = wait_builds(&reg, 60, |j| {
            waiting(j, "appBio") == last && waiting(j, "depBio") == last
        })
        .await;
        assert_eq!(jobs.len(), 6);
        quiet(&reg).await;
        assert_eq!(requests(&reg).await, asked, "{b:?}: wanted already");

        // Off: they are cancelled, and a hold plans nothing.
        let text_off = refreshed(&text.replace(&on, &off));
        let reg = reg.restart_clocked(&text_off, clock.clone()).await;
        wait_builds(&reg, 60, |j| j.iter().all(|j| j["state"] != "queued")).await;
        up.add_package("3.22", "bioc", "depBio", "1.1", "");
        clock.set(registry_types::time::Clock::now(&*clock) + 3_600_000);
        reg.wait_text(&src("depBio", "1.1"), |_| true).await;
        let files = reg.files("mirror", "depBio").await;
        let dep = files.iter().find(|f| {
            f["artifact"]["version"] == "1.0"
                && f["artifact"]["filename"]
                    .as_str()
                    .is_some_and(|n| n.ends_with("bioc/depBio_1.0.tar.gz"))
        });
        let dep = dep.unwrap_or_else(|| panic!("{files:#?}"));
        let q = reg.transition(dep["id"].as_str().unwrap(), "quarantine");
        let q = q.await;
        assert_eq!(q.status, StatusCode::OK, "{}", q.json());
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        assert_eq!(jobs.len(), 6, "{b:?}: {jobs:#?}");
        assert!(waiting(&jobs, "appBio").is_empty(), "{b:?}");

        // On: held on both targets, and nothing is served for them.
        let reg = reg.restart_clocked(&refreshed(&text), clock.clone()).await;
        let held = [priority::BUILD_BACKLOG; 2];
        wait_builds(&reg, 60, |j| waiting(j, "appBio") == held).await;
        quiet(&reg).await;
        for j in of(&reg.jobs("build").await, "appBio") {
            if j["state"] == "queued" {
                assert_eq!(j["payload"]["deps"][0]["version"], "1.1", "{j}");
            }
        }
        reg.stop().await;
        up.stop();
    }
}

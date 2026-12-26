//! E06 story 6.1 (R1, R2, R3, R4, R6): a hosted R package gets Ubuntu
//! 24.04 x86_64 binaries built by `openseat-registry-runner`, on SQLite and
//! Postgres (`REGISTRY_TEST_POSTGRES_URL`), through HTTP. The runner builds
//! with the fake engine unless `REGISTRY_TEST_CONTAINER_ENGINE` names a
//! real one (`common::build`); the offline and read-only checks of crit 2
//! and the `install.packages` check of crit 1 need a real engine.

#![cfg(feature = "test-fixtures")]

mod common;

use common::build::{
    self, POOL, TARGET, TestEngine, bin_base, binaries, build_section, wait_builds, wait_text,
    worker_token,
};
use common::{Backend, Reg, backends, config_text_timed, start_text_clocked};
use registry_eco_r::fixture::source_package;
use registry_runner::fake::FakeEngine;
use registry_store::{BuildRepo, JobRepo};
use registry_types::time::{OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const SRC: &str = "application/vnd.openseat.cran.source";
const HOUR: i64 = 3_600_000;

/// Held by a test whose packages need libxml2's image: a real engine keeps
/// one image store for the whole process, and two runners that find none
/// both make it, the second under the first one's tag. Then the builds of
/// one test did not all run in the same image.
static LIBXML2_IMAGE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A lease no run of a test outlives, whatever the host does: a job is lost
/// only where a test moves the registry's clock past it ([`run_out`]). A
/// runner that lost its lease posts nothing, and no other runner is there
/// to build again.
const FAST: &str = r#"
[jobs]
poll_interval = "50ms"
backoff_base = "50ms"
backoff_max = "200ms"
lease_ttl = "24h"
[scheduler]
renew_every = "200ms"
tick = "300ms"
"#;

fn osv(dir: &Path) -> String {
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
        "[scanners.osv]\nrequired = true\nmedia_types = [\"{SRC}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\n",
        db.display()
    )
}

/// Releases a held fake engine when dropped.
struct ReleaseOnDrop(registry_runner::fake::FakeEngine);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// Every lease held now runs out: the registry's clock passes them.
fn run_out(clock: &OffsetClock) {
    clock.set(registry_types::time::Clock::now(clock) + 25 * HOUR);
}

/// A registry building `minors`, its clock at `at` (`None`: the system's).
async fn start(
    b: Backend,
    minors: &[&str],
    at: Option<i64>,
    extra: &str,
) -> (Reg, Arc<OffsetClock>, String) {
    let dir = tempfile::tempdir().unwrap();
    let mut text = config_text_timed(b, dir.path(), &osv(dir.path()), FAST).await;
    text.push_str(&build_section(minors, extra));
    let now = registry_types::time::now_ms();
    let clock = Arc::new(OffsetClock::at(at.unwrap_or(now)));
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

async fn hosted(reg: &Reg, name: &str) {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "hosted", "repo_type": "cran", "visibility": "public", "config": {} }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

/// Uploads `bytes` as `name` `version` to `repo`; waits until published.
async fn publish_bytes(reg: &Reg, repo: &str, name: &str, version: &str, bytes: Vec<u8>) -> String {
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

async fn publish(reg: &Reg, repo: &str, name: &str, version: &str, extra: &str) -> String {
    publish_bytes(
        reg,
        repo,
        name,
        version,
        source_package(name, version, extra),
    )
    .await
}

fn minor_of(job: &Value) -> &str {
    job["payload"]["r_minor"].as_str().unwrap_or("")
}

/// The plans that publications queued; each built binary brings one more
/// (story 6.7).
fn of_publications(plans: &[Value]) -> usize {
    let own = plans.iter().filter(|j| j["payload"]["built"].is_null());
    own.count()
}

fn of_package<'a>(jobs: &'a [Value], package: &str, version: &str) -> Vec<&'a Value> {
    jobs.iter()
        .filter(|j| {
            j["payload"]["source"]["package"] == package
                && j["payload"]["source"]["version"] == version
        })
        .collect()
}

fn stanzas(
    packages: &str,
) -> std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>> {
    registry_eco_r::dcf::parse(packages)
        .unwrap()
        .into_iter()
        .map(|p| (p["Package"].clone(), p))
        .collect()
}

/// Crit 1 (R1, R4): publishing `acmeutils` 1.2.0 when R 4.5 is current
/// queues three `build` jobs in the target's pool (4.3, 4.4, 4.5), the
/// runner leases them, and each binary is listed under its R minor's
/// canonical path (with a real engine it installs with `install.packages`
/// on that R). Once R 4.6 is current, 1.2.0 keeps exactly those three
/// binaries: publishing it again enqueues no 4.6 build, while a version
/// first published then gets 4.4–4.6.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_publishing_a_hosted_package_builds_its_r_minor_window() {
    let engine = TestEngine::from_env();
    for b in backends() {
        let at = parse_utc_date("2025-06-01").unwrap() + 10 * HOUR;
        let (reg, clock, _) = start(b, &["4.3", "4.4", "4.5", "4.6"], Some(at), "").await;
        hosted(&reg, "internal-r").await;
        hosted(&reg, "team-r").await;
        let source = publish(&reg, "internal-r", "acmeutils", "1.2.0", "").await;
        let jobs = wait_builds(&reg, 30, |j| j.len() == 3).await;
        let mut minors: Vec<&str> = jobs.iter().map(minor_of).collect();
        minors.sort_unstable();
        assert_eq!(
            minors,
            ["4.3", "4.4", "4.5"],
            "the window when 4.5 is current"
        );
        for j in &jobs {
            assert_eq!(j["pool"], POOL);
            assert_eq!(
                j["state"], "queued",
                "nothing builds before a runner leases: {j}"
            );
            assert_eq!(j["payload"]["target"], TARGET);
            assert!(
                j["payload"]["source"].get("blob_url").is_none(),
                "URLs are issued at lease only"
            );
        }
        let work = tempfile::tempdir().unwrap();
        let token = worker_token(&reg, "runner-1").await;
        let r = build::runner(
            &reg,
            &token,
            engine.engine(),
            &["4.3", "4.4", "4.5", "4.6"],
            "runner-1",
            work.path(),
        );
        let (stop, h) = build::spawn(r);
        for m in ["4.3", "4.4", "4.5"] {
            let index = wait_text(
                &reg,
                &format!("{}/PACKAGES", bin_base("internal-r", m)),
                900,
                |t| t.contains("acmeutils"),
            )
            .await;
            let s = &stanzas(&index)["acmeutils"];
            assert!(s["Built"].starts_with(&format!("R {m}.")), "{s:?}");
        }
        wait_builds(&reg, 60, |j| {
            j.len() == 3 && j.iter().all(|j| j["state"] == "done")
        })
        .await;
        let bins = binaries(&reg, "internal-r", "acmeutils").await;
        assert_eq!(bins.len(), 3, "{bins:#?}");
        for d in &bins {
            assert_eq!(d["state"], "published");
            assert_eq!(d["derived_from"], source.as_str());
        }
        if let Some(program) = engine.program() {
            for m in ["4.3", "4.4", "4.5"] {
                let repos = format!("{}/default/internal-r/bin/linux/{TARGET}/{m}", reg.base);
                let (built, loaded) = build::install_in_image(program, m, &repos, "acmeutils");
                assert!(built.starts_with(&format!("R {m}.")), "R {m}: {built}");
                assert!(loaded, "R {m} loads the binary it installed");
            }
        }

        // R 4.6 becomes current.
        clock.set(parse_utc_date("2026-06-01").unwrap() + 10 * HOUR);
        publish(&reg, "team-r", "acmeutils", "1.2.0", "").await;
        publish(&reg, "internal-r", "acmeutils", "1.3.0", "").await;
        let jobs = wait_builds(&reg, 30, |j| of_package(j, "acmeutils", "1.3.0").len() == 3).await;
        let old = of_package(&jobs, "acmeutils", "1.2.0");
        assert_eq!(old.len(), 3, "no 4.6 build of 1.2.0: {old:#?}");
        assert!(old.iter().all(|j| minor_of(j) != "4.6"));
        let mut new: Vec<&str> = of_package(&jobs, "acmeutils", "1.3.0")
            .into_iter()
            .map(minor_of)
            .collect();
        new.sort_unstable();
        assert_eq!(new, ["4.4", "4.5", "4.6"]);
        // team-r gets 1.2.0's three binaries, reused.
        for m in ["4.3", "4.4", "4.5"] {
            wait_text(
                &reg,
                &format!("{}/PACKAGES", bin_base("team-r", m)),
                60,
                |t| t.contains("acmeutils"),
            )
            .await;
        }
        let r = reg
            .get(&format!("{}/PACKAGES", bin_base("team-r", "4.6")))
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "no 4.6 binary of 1.2.0");
        let _ = stop.send(true);
        let _ = h.await;
        reg.stop().await;
    }
}

/// Crit 2 (R1): builds run offline, unprivileged and only in the runner.
/// Every build container has no network, a read-only root and no
/// capabilities; a package that reaches the network or writes outside
/// `/build` fails (real engine); dependencies arrive only through signed
/// URLs issued for the job (the job's stored payload has none; a lease
/// carries them bound to the job's id; a dependency the repository lacks
/// fails the build as `dependency`). The server's crate graph has no build
/// executor: `cargo xtask check-deps` (xtask test
/// `the_server_never_links_the_runner`).
#[tokio::test(flavor = "multi_thread")]
async fn crit2_builds_run_offline_unprivileged_and_only_in_the_runner() {
    let engine = TestEngine::from_env();
    let m = build::single_minor();
    for b in backends() {
        let (reg, _, _) = start(
            b,
            &[m],
            Some(parse_utc_date("2025-06-01").unwrap() + 10 * HOUR),
            "",
        )
        .await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "acmeutils", "1.2.0", "").await;
        publish(
            &reg,
            "internal-r",
            "depuser",
            "0.1.0",
            "Imports: acmeutils (>= 1.0)\n",
        )
        .await;
        let jobs = wait_builds(&reg, 30, |j| j.len() == 2).await;
        let dep_job = of_package(&jobs, "depuser", "0.1.0")[0].clone();
        assert_eq!(dep_job["payload"]["deps"][0]["package"], "acmeutils");
        assert!(dep_job["payload"]["deps"][0].get("blob_url").is_none());
        // Lease as the runner would and look at what the lease carries.
        let token = worker_token(&reg, "runner-1").await;
        let work = tempfile::tempdir().unwrap();
        let runner = build::runner(&reg, &token, engine.engine(), &[m], "runner-1", work.path());
        let client = registry_worker_kit::HttpLeaseClient::new(&reg.base, &token);
        use registry_worker_kit::LeaseClient;
        // One at a time: a job's lease lives on its heartbeats.
        for _ in 0..2 {
            let j = loop {
                if let Some(j) = client
                    .lease(runner.lease_request("2s"))
                    .await
                    .unwrap()
                    .pop()
                {
                    break j;
                }
            };
            let urls: Vec<&str> = std::iter::once(&j.payload["source"])
                .chain(j.payload["deps"].as_array().unwrap())
                .map(|i| i["blob_url"].as_str().expect("a signed URL"))
                .collect();
            for u in urls {
                assert!(u.contains("/-/blobs/sha256/"), "{u}");
                assert!(
                    u.contains(&format!("job={}", j.id)),
                    "bound to this job: {u}"
                );
            }

            let end = runner.run_job(j).await;
            assert!(
                matches!(
                    end,
                    registry_runner::JobEnd::Posted(registry_runner::BuildStatusOrRetry::Built, _)
                ),
                "{end:?}"
            );
        }
        wait_text(
            &reg,
            &format!("{}/PACKAGES", bin_base("internal-r", m)),
            120,
            |t| t.contains("depuser"),
        )
        .await;
        let dep_bin = binaries(&reg, "internal-r", "depuser").await;
        let d = reg.decision(dep_bin[0]["id"].as_str().unwrap()).await;
        assert_eq!(d["provenance"]["deps"][0]["package"], "acmeutils");
        if let Some(f) = engine.fake() {
            let runs = f.runs();
            assert!(!runs.is_empty());
            for r in runs.iter().filter(|r| !r.network) {
                assert!(r.locked_down, "{r:?}");
            }
            assert!(
                runs.iter().all(|r| !r.network),
                "no network phase without system requirements"
            );
        }
        // A dependency the repository holds no source of: nothing is
        // built or recorded for the key (no negative cache; story 6.1
        // review F58), so a repository that holds the dependency builds it.
        let orphan = publish(
            &reg,
            "internal-r",
            "orphan",
            "1.0.0",
            "Imports: nosuchpkg\n",
        )
        .await;
        reg.wait_jobs("build.plan", |j| {
            j.iter()
                .any(|j| j["payload"]["decision_id"] == orphan.as_str() && j["state"] == "done")
        })
        .await;
        assert!(
            of_package(&reg.jobs("build").await, "orphan", "1.0.0").is_empty(),
            "no build while a dependency is missing"
        );
        hosted(&reg, "team-r").await;
        publish(&reg, "team-r", "nosuchpkg", "1.0.0", "").await;
        publish(&reg, "team-r", "orphan", "1.0.0", "Imports: nosuchpkg\n").await;
        let jobs = wait_builds(&reg, 30, |j| of_package(j, "orphan", "1.0.0").len() == 1).await;
        let job = of_package(&jobs, "orphan", "1.0.0")[0];
        assert_eq!(job["payload"]["unresolved"], json!([]));
        assert_eq!(job["payload"]["deps"][0]["package"], "nosuchpkg");
        for _ in 0..2 {
            runner.run_once("5s").await.unwrap().unwrap();
        }
        let index = wait_text(
            &reg,
            &format!("{}/PACKAGES", bin_base("team-r", m)),
            120,
            |t| t.contains("orphan"),
        )
        .await;
        assert!(index.contains("nosuchpkg"));
        // The first repository holds the same published bytes but not the
        // dependency the binary was built with: the binary is not
        // published there; it serves the source (story 6.1 review F91).
        reg.wait_jobs("build", |j| j.iter().all(|j| j["state"] == "done"))
            .await;
        assert!(
            binaries(&reg, "internal-r", "orphan").await.is_empty(),
            "no binary where its dependency is not published"
        );
        if engine.is_real() {
            // Package code at install time that reaches the network, or
            // writes outside /build, fails the build.
            let net = build::source_with_code(
                "netprobe",
                "1.0.0",
                "x <- readLines(url(\"http://example.org/\"))\n",
            );
            publish_bytes(&reg, "internal-r", "netprobe", "1.0.0", net).await;
            let write = build::source_with_code(
                "writeprobe",
                "1.0.0",
                "writeLines(\"x\", \"/tmp/osr-probe\")\nwriteLines(\"x\", file.path(R.home(), \"osr-probe\"))\n",
            );
            publish_bytes(&reg, "internal-r", "writeprobe", "1.0.0", write).await;
            for _ in 0..2 {
                let end = runner.run_once("10s").await.unwrap().unwrap();
                assert_eq!(
                    end,
                    registry_runner::JobEnd::Posted(
                        registry_runner::BuildStatusOrRetry::Failed(
                            registry_worker_kit::build::FailureClass::Compile
                        ),
                        registry_worker_kit::ResultStatus::Recorded
                    )
                );
            }
            // Failed for the isolation, not by accident: the build log's
            // tail, in the recorded failure, names why.
            let jobs = reg.jobs("build").await;
            for (p, why) in [
                ("netprobe", &["cannot open", "resolve", "unreachable"][..]),
                ("writeprobe", &["Read-only file system"][..]),
            ] {
                assert!(
                    binaries(&reg, "internal-r", p).await.is_empty(),
                    "{p} has no binary"
                );
                let job = of_package(&jobs, p, "1.0.0")[0];
                let message = job["result"]["failure"]["message"].as_str().unwrap_or("");
                assert!(
                    why.iter().any(|w| message.contains(w)),
                    "{p} failed for its probe: {message}"
                );
            }
        }
        reg.stop().await;
    }
}

/// Crit 3 (R2): the cache key prevents rebuilds. The same source in a
/// second repository enqueues nothing and reuses the binary; a failed key
/// is not retried there; a changed image digest builds anew.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_the_cache_key_prevents_rebuilds() {
    for b in backends() {
        let fake = registry_runner::fake::FakeEngine::new().failing(&["brokenpkg"]);
        // Nothing here is about a lease running out.
        let (reg, _, text) = start(b, &["4.5"], None, "").await;
        for r in ["one", "two", "three"] {
            hosted(&reg, r).await;
        }
        let token = worker_token(&reg, "runner-1").await;
        let work = tempfile::tempdir().unwrap();
        let runner = build::runner(
            &reg,
            &token,
            Arc::new(fake.clone()),
            &["4.5"],
            "runner-1",
            work.path(),
        );
        let src = source_package("acmeutils", "1.2.0", "");
        let broken = source_package("brokenpkg", "1.0.0", "");
        publish_bytes(&reg, "one", "acmeutils", "1.2.0", src.clone()).await;
        publish_bytes(&reg, "one", "brokenpkg", "1.0.0", broken.clone()).await;
        wait_builds(&reg, 30, |j| j.len() == 2).await;
        for _ in 0..2 {
            runner.run_once("5s").await.unwrap().unwrap();
        }
        let base = bin_base("one", "4.5");
        let index = wait_text(&reg, &format!("{base}/PACKAGES"), 60, |t| {
            t.contains("acmeutils")
        })
        .await;
        let md5 = stanzas(&index)["acmeutils"]["MD5sum"].clone();
        assert!(!index.contains("brokenpkg"));
        let builds_before = fake.runs().len();
        publish_bytes(&reg, "two", "acmeutils", "1.2.0", src.clone()).await;
        publish_bytes(&reg, "two", "brokenpkg", "1.0.0", broken.clone()).await;
        let index = wait_text(
            &reg,
            &format!("{}/PACKAGES", bin_base("two", "4.5")),
            60,
            |t| t.contains("acmeutils"),
        )
        .await;
        assert_eq!(
            stanzas(&index)["acmeutils"]["MD5sum"],
            md5,
            "the same binary, reused"
        );
        // Both plans ran: nothing new was enqueued or built.
        reg.wait_jobs("build.plan", |j| {
            of_publications(j) == 4 && j.iter().all(|j| j["state"] == "done")
        })
        .await;
        assert_eq!(reg.jobs("build").await.len(), 2, "no new build job");
        assert!(
            runner.run_once("1s").await.unwrap().is_none(),
            "nothing to lease"
        );
        assert_eq!(fake.runs().len(), builds_before);
        assert!(!index.contains("brokenpkg"), "a failed key is not retried");

        // The image of R 4.5 changes: the same sources build anew.
        let changed = text.replace(
            build::image("4.5"),
            "docker.io/rstudio/r-base@sha256:0000000000000000000000000000000000000000000000000000000000000045",
        );
        assert_ne!(changed, text);
        let reg = reg.restart(&changed).await;
        let token = worker_token(&reg, "runner-2").await;
        let cfg = registry_runner::config::RunnerConfig::parse(&format!(
            "registry = \"{}\"\nwork_dir = \"{}\"\n[[targets]]\nname = \"{TARGET}\"\n[targets.images]\n\"4.5\" = \"docker.io/rstudio/r-base@sha256:{}\"\n",
            reg.base,
            work.path().display(),
            "0".repeat(62) + "45"
        ))
        .unwrap();
        let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(&reg.base, &token));
        let runner = registry_runner::Runner::new(client, Arc::new(fake.clone()), cfg).unwrap();
        publish_bytes(&reg, "three", "acmeutils", "1.2.0", src).await;
        publish_bytes(&reg, "three", "brokenpkg", "1.0.0", broken).await;
        wait_builds(&reg, 30, |j| j.len() == 4).await;
        for _ in 0..2 {
            runner.run_once("5s").await.unwrap().unwrap();
        }
        let index = wait_text(
            &reg,
            &format!("{}/PACKAGES", bin_base("three", "4.5")),
            60,
            |t| t.contains("acmeutils"),
        )
        .await;
        assert!(!index.contains("brokenpkg"));
        assert_eq!(
            fake.runs().len(),
            builds_before + 2,
            "both keys built again"
        );
        reg.stop().await;
    }
}

/// Crit 4 (R3): a binary is a derived artifact with provenance; its
/// source's quarantine refuses it on every path; the gate audit counts its
/// downloads as backed through the source.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_a_binary_is_a_derived_artifact_with_provenance() {
    let engine = TestEngine::from_env();
    let m = build::single_minor();
    let at = parse_utc_date("2025-06-01").unwrap() + 10 * HOUR;
    for b in backends() {
        let (reg, _, _) = start(b, &[m], Some(at), "").await;
        hosted(&reg, "internal-r").await;
        let t0 = registry_types::time::rfc3339(at - HOUR);
        let source = publish(&reg, "internal-r", "acmeutils", "1.2.0", "").await;
        let token = worker_token(&reg, "runner-1").await;
        let work = tempfile::tempdir().unwrap();
        let runner = build::runner(&reg, &token, engine.engine(), &[m], "runner-1", work.path());
        wait_builds(&reg, 30, |j| j.len() == 1).await;
        runner.run_once("5s").await.unwrap().unwrap();
        let base = bin_base("internal-r", m);
        wait_text(&reg, &format!("{base}/PACKAGES"), 120, |t| {
            t.contains("acmeutils")
        })
        .await;
        let bin = &binaries(&reg, "internal-r", "acmeutils").await[0];
        let d = reg.decision(bin["id"].as_str().unwrap()).await;
        assert_eq!(d["state"], "published");
        assert_eq!(d["publish_basis"], "derived");
        assert_eq!(d["derived_from"], source.as_str());
        assert_eq!(d["approvals"], json!([]), "no review");
        assert_eq!(d["waiting_for"], json!([]));
        let p = &d["provenance"];
        assert_eq!(
            p["image_digest"],
            build::image(m).rsplit_once('@').unwrap().1
        );
        assert!(
            p["r_version"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{m}.")),
            "{p}"
        );
        assert!(
            p["log"]["digest"].as_str().unwrap().starts_with("sha256:"),
            "{p}"
        );
        assert_eq!(p["deps"], json!([]));
        assert_eq!(
            p["source_digest"],
            reg.decision(&source).await["artifact"]["digest"]
        );
        assert!(
            p["engine"].as_str().is_some() && p["runner"].as_str().is_some(),
            "{p}"
        );
        // Downloads count as backed through the source.
        let file = format!("{base}/acmeutils_1.2.0.tar.gz");
        assert_eq!(reg.get(&file).await.status, StatusCode::OK);
        let t1 = registry_types::time::rfc3339(at + 2 * HOUR);
        let audit = reg
            .wait_json_admin(&format!("/api/v1/gate-audit?from={t0}&to={t1}"), |v| {
                v["by_basis"]["derived_backed"].as_i64().unwrap_or(0) >= 1
            })
            .await;
        assert_eq!(audit["by_basis"]["unbacked"], 0, "{audit}");

        // The source's quarantine refuses the binary on every path.
        let r = reg.transition(&source, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let ua = format!("R ({m}.1 x86_64-pc-linux-gnu x86_64 linux-gnu)");
        let r45 = ua.as_str();
        for (path, ua) in [
            (file.clone(), None),
            (
                "/default/internal-r/__linux__/noble/latest/src/contrib/acmeutils_1.2.0.tar.gz"
                    .to_owned(),
                Some(r45),
            ),
            (
                format!(
                    "/default/internal-r/latest/bin/linux/{m}-noble/contrib/{m}/acmeutils_1.2.0.tar.gz"
                ),
                Some(r45),
            ),
        ] {
            let headers: Vec<(&str, &str)> =
                ua.map(|u| vec![("user-agent", u)]).unwrap_or_default();
            let r = reg.get_with(&path, &headers).await;
            assert_eq!(
                r.status,
                StatusCode::FORBIDDEN,
                "{path}: {}",
                build::text(&r)
            );
            assert_eq!(
                r.header("x-openseat-error"),
                Some("artifact.quarantined"),
                "{path}"
            );
        }
        reg.stop().await;
    }
}

/// Crit 5 (R6): `SystemRequirements: libxml2` resolves through the
/// vendored r-hub rules to Ubuntu 24.04's `libxml2-dev`; the runner
/// installs it before building (a networked package-manager phase, then
/// the offline build from the committed image), and the binary records the
/// rules version and the packages installed.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_system_requirements_are_resolved_and_recorded() {
    let _alone = LIBXML2_IMAGE.lock().await;
    let engine = TestEngine::from_env();
    let m = build::single_minor();
    // With a real engine the package's install-time code needs
    // libxml2-dev's headers, so it builds only if the phase installed them
    // (story 6.1 review F73).
    let code = "stopifnot(file.exists(\"/usr/include/libxml2/libxml/parser.h\"))\n";
    let at = parse_utc_date("2025-06-01").unwrap() + 10 * HOUR;
    for b in backends() {
        let fake = registry_runner::fake::FakeEngine::new();
        let (reg, _, _) = start(b, &[m], Some(at), "").await;
        hosted(&reg, "internal-r").await;
        for p in ["xmltool", "xmltool2"] {
            let src = build::source_with(p, "1.0.0", "SystemRequirements: libxml2\n", code);
            publish_bytes(&reg, "internal-r", p, "1.0.0", src).await;
        }
        let jobs = wait_builds(&reg, 30, |j| j.len() == 2).await;
        let rules = registry_repo::sysreqs::rules().version();
        for j in &jobs {
            assert_eq!(j["payload"]["sysreqs"]["packages"], json!(["libxml2-dev"]));
            assert_eq!(j["payload"]["sysreqs"]["rules_version"], rules);
        }
        let token = worker_token(&reg, "runner-1").await;
        let work = tempfile::tempdir().unwrap();
        let e: Arc<dyn registry_runner::engine::Engine> = if engine.is_real() {
            engine.engine()
        } else {
            Arc::new(fake.clone())
        };
        let runner = build::runner(&reg, &token, e, &[m], "runner-1", work.path());
        for _ in 0..2 {
            let end = runner.run_once("5s").await.unwrap().unwrap();
            assert_eq!(
                end,
                registry_runner::JobEnd::Posted(
                    registry_runner::BuildStatusOrRetry::Built,
                    registry_worker_kit::ResultStatus::Recorded
                )
            );
        }
        if engine.is_real() {
            // The phase's image was committed, and the second build reused it.
            let program = engine.program().unwrap();
            let out = std::process::Command::new(program)
                .args(["images", "--format", "{{.Repository}}:{{.Tag}}"])
                .output()
                .unwrap();
            let images = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(
                images.lines().any(|l| l.contains("openseat-sysreqs:")),
                "{images}"
            );
        } else {
            let runs = fake.runs();
            let installs: Vec<_> = runs.iter().filter(|r| r.network).collect();
            let builds: Vec<_> = runs.iter().filter(|r| !r.mounts.is_empty()).collect();
            assert_eq!(installs.len(), 1, "one install phase: {runs:#?}");
            assert_eq!(builds.len(), 2, "two builds: {runs:#?}");
            assert!(runs[0].network && !runs[0].locked_down);
            let script = runs[0].argv.join(" ");
            assert!(
                script.contains("apt-get install -y --no-install-recommends libxml2-dev"),
                "{script}"
            );
            assert_eq!(runs[0].image, build::image(m));
            for r in runs.iter().filter(|r| !r.network) {
                assert!(r.locked_down, "{r:?}");
                assert!(
                    r.image.starts_with("localhost/openseat-sysreqs:"),
                    "{}",
                    r.image
                );
            }
            assert_eq!(builds[0].image, builds[1].image, "the cached image");
        }
        // The image the build ran in, as the runner recorded it (story 6.1
        // review F71): its ID, when it was made, the installed versions and
        // the whole package list as a job output.
        let mut ids = Vec::new();
        for p in ["xmltool", "xmltool2"] {
            wait_text(
                &reg,
                &format!("{}/PACKAGES", bin_base("internal-r", m)),
                60,
                |t| t.contains(p),
            )
            .await;
            let bin = &binaries(&reg, "internal-r", p).await[0];
            let d = reg.decision(bin["id"].as_str().unwrap()).await;
            assert_eq!(d["provenance"]["sysreqs"]["rules_version"], rules);
            assert_eq!(
                d["provenance"]["sysreqs"]["packages"],
                json!(["libxml2-dev"])
            );
            let sys = &d["provenance"]["sysreqs"];
            assert!(
                sys["image_id"]
                    .as_str()
                    .is_some_and(|i| i.starts_with("sha256:")),
                "{sys}"
            );
            assert!(sys["image_created"].as_str().is_some(), "{sys}");
            assert_eq!(sys["installed"][0]["package"], "libxml2-dev", "{sys}");
            assert!(
                sys["installed"][0]["version"]
                    .as_str()
                    .is_some_and(|v| !v.is_empty())
            );
            assert!(sys["manifest"]["digest"].as_str().is_some(), "{sys}");
            ids.push(sys["image_id"].clone());
        }
        assert_eq!(ids[0], ids[1], "one cached image");
        reg.stop().await;
    }
}

/// A package whose `answer()` is the C function `body`, called when the
/// package is loaded.
fn compiled(name: &str, extra: &str, makevars: &str, include: &str, body: &str) -> Vec<u8> {
    let desc = format!(
        "{}NeedsCompilation: yes\nPackaged: 2026-12-01 00:00:00 UTC; test\n",
        registry_eco_r::fixture::description(name, "1.0.0", extra)
    );
    let namespace = format!("useDynLib({name}, answer_)\nexport(answer)\n");
    let r = "answer <- function() .Call(answer_)\n\
             .onLoad <- function(lib, pkg) stopifnot(nchar(answer()) > 0)\n";
    let c = format!(
        "{include}\n#include <R.h>\n#include <Rinternals.h>\n\
         SEXP answer_(void) {{ {body} }}\n"
    );
    registry_eco_r::fixture::raw_package(&[
        (&format!("{name}/DESCRIPTION"), desc.as_bytes()),
        (&format!("{name}/NAMESPACE"), namespace.as_bytes()),
        (
            &format!("{name}/LICENSE"),
            b"YEAR: 2026\nCOPYRIGHT HOLDER: Test\n",
        ),
        (&format!("{name}/R/answer.R"), r.as_bytes()),
        (&format!("{name}/src/code.c"), c.as_bytes()),
        (&format!("{name}/src/Makevars"), makevars.as_bytes()),
    ])
}

/// Rulings F511 to F520 (test T12): `xmlbase` compiles against libxml2 and
/// declares it; `xmlmid` calls it when it is loaded and `xmltop` imports
/// that, and neither names libxml2. A runner installs dependencies from
/// source, so all three build only when each is sent libxml2's package.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_a_dependant_of_a_system_library_package_builds() {
    let _alone = LIBXML2_IMAGE.lock().await;
    let engine = TestEngine::from_env();
    let m = build::single_minor();
    let at = parse_utc_date("2025-06-01").unwrap() + 10 * HOUR;
    for b in backends() {
        let (reg, _, _) = start(b, &[m], Some(at), "").await;
        hosted(&reg, "internal-r").await;
        let base = compiled(
            "xmlbase",
            "SystemRequirements: libxml2\n",
            "PKG_CPPFLAGS=`xml2-config --cflags`\nPKG_LIBS=`xml2-config --libs`\n",
            "#include <libxml/parser.h>",
            "xmlCheckVersion(LIBXML_VERSION); return mkString(LIBXML_DOTTED_VERSION);",
        );
        let mid = build::source_with(
            "xmlmid",
            "1.0.0",
            "Imports: xmlbase\n",
            ".onLoad <- function(lib, pkg) stopifnot(nchar(xmlbase::answer()) > 0)\n",
        );
        let top = compiled(
            "xmltop",
            "Imports: xmlmid\n",
            "",
            "",
            "return mkString(\"top\");",
        );
        for (p, src) in [("xmlbase", base), ("xmlmid", mid), ("xmltop", top)] {
            publish_bytes(&reg, "internal-r", p, "1.0.0", src).await;
        }
        wait_builds(&reg, 30, |j| j.len() == 3).await;
        let token = worker_token(&reg, "runner-1").await;
        let work = tempfile::tempdir().unwrap();
        let e: Arc<dyn registry_runner::engine::Engine> = if engine.is_real() {
            engine.engine()
        } else {
            Arc::new(FakeEngine::new().needs("xmlbase", &["libxml2-dev"]))
        };
        let runner = build::runner(&reg, &token, e, &[m], "runner-1", work.path());
        for want in ["xmlbase", "xmlmid", "xmltop"] {
            // Each waits for the one before it; a failure ends the test.
            let mut end = None;
            for _ in 0..12 {
                end = runner.run_once("5s").await.unwrap();
                if end.is_some() {
                    break;
                }
            }
            let jobs = reg.jobs("build").await;
            let j = jobs
                .iter()
                .find(|j| j["payload"]["source"]["package"] == want)
                .unwrap();
            let id = j["idempotency_key"].as_str().unwrap();
            let key = reg.state().store.build_key(id).await.unwrap();
            let Some(key) = key else {
                panic!("{want} was not attempted ({end:?}): {j:#}");
            };
            assert_eq!(
                key.state,
                registry_store::BuildState::Built,
                "{want}: {:#}",
                key.failure.unwrap_or_default()
            );
            let p = key.provenance.unwrap();
            let sys = &p["sysreqs"];
            assert_eq!(sys["packages"], json!(["libxml2-dev"]), "{want}: {sys}");
            assert_eq!(sys["installed"][0]["package"], "libxml2-dev", "{sys}");
            assert!(
                sys["installed"][0]["version"]
                    .as_str()
                    .is_some_and(|v| !v.is_empty()),
                "{sys}"
            );
            if want == "xmltop" {
                let hex = p["log"]["digest"].as_str().unwrap();
                let hex = hex.trim_start_matches("sha256:");
                let path = reg.blob_dir().join("sha256");
                let path = path.join(&hex[0..2]).join(&hex[2..4]).join(hex);
                let log = std::fs::read_to_string(path).unwrap();
                assert!(
                    log.lines()
                        .any(|l| l.contains("installing") && l.contains("xmlbase")),
                    "{log}"
                );
            }
        }
        reg.stop().await;
    }
}

/// Crit 6 (R1): runner A is killed mid-build; once its lease expires the
/// job is re-leased by runner B with a higher fencing number, A's late
/// output and result (its real ones: the job's idempotency key, A's
/// fencing) are refused `jobs.lease_lost` while B holds the lease and
/// answered `already_done` once the job is done (job-lease.yaml; story 6.1
/// review F72), and exactly one binary is published.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_runner_leases_stay_safe() {
    let engine = TestEngine::from_env();
    let m = build::single_minor();
    let at = parse_utc_date("2025-06-01").unwrap() + 10 * HOUR;
    for b in backends() {
        let (reg, clock, _) = start(b, &[m], Some(at), "").await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "acmeutils", "1.2.0", "").await;
        wait_builds(&reg, 30, |j| j.len() == 1).await;
        let token = worker_token(&reg, "runner").await;
        let held = registry_runner::fake::FakeEngine::new();
        held.hold();
        // A held build blocks a runtime thread: release it however the test
        // ends, or a failed assertion hangs the run (tokio waits for it).
        let _release_a = ReleaseOnDrop(held.clone());
        let work_a = tempfile::tempdir().unwrap();
        let a = build::runner(
            &reg,
            &token,
            Arc::new(held.clone()),
            &[m],
            "runner-a",
            work_a.path(),
        );
        let killed = tokio::spawn(async move { a.run_once("5s").await });
        for _ in 0..200 {
            if held.waiting() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(held.waiting(), 1, "runner A is building");
        let job = reg.jobs("build").await[0].clone();
        assert_eq!(job["state"], "leased");
        // Test runners' names carry a unique suffix (common::build::runner).
        let holder = |j: &Value, who: &str| {
            j["lease_holder"]
                .as_str()
                .is_some_and(|h| h.starts_with(&format!("{who}-")))
        };
        assert!(holder(&job, "runner-a"), "{job}");
        let fencing_a = job["fencing"].as_i64().unwrap();
        killed.abort();
        let _ = killed.await;
        // Runner B builds once A's lease has run out (the fake engine
        // holds its build until A's late result is answered).
        run_out(&clock);
        let held_b = registry_runner::fake::FakeEngine::new();
        let _release_b = ReleaseOnDrop(held_b.clone());
        let b_engine = if engine.is_real() {
            engine.engine()
        } else {
            held_b.hold();
            Arc::new(held_b.clone())
        };
        let work_b = tempfile::tempdir().unwrap();
        let b_runner = build::runner(&reg, &token, b_engine, &[m], "runner-b", work_b.path());
        let b_task = tokio::spawn(async move {
            loop {
                if let Some(end) = b_runner.run_once("2s").await.unwrap() {
                    break end;
                }
            }
        });
        let mut job = Value::Null;
        for _ in 0..1200 {
            job = reg.jobs("build").await[0].clone();
            if holder(&job, "runner-b") && job["state"] == "leased" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            holder(&job, "runner-b") && job["state"] == "leased",
            "runner B never held the job: {job}"
        );
        assert!(job["fencing"].as_i64().unwrap() > fencing_a, "{job}");
        // A's late output and result, as A would post them (the job's own
        // idempotency key, A's fencing), while B holds the lease.
        let id = job["id"].as_str().unwrap().to_owned();
        let key = job["idempotency_key"].as_str().unwrap().to_owned();
        let late = json!({
            "fencing": fencing_a,
            "idempotency_key": key,
            "outcome": "done",
            "result": { "cache_key": key, "status": "failed",
                        "log": { "digest": format!("sha256:{}", "0".repeat(64)), "size": 1 },
                        "failure": { "class": "compile", "message": "late" } },
        });
        let post_late = || {
            let (base, token, id, late) =
                (reg.base.clone(), token.clone(), id.clone(), late.clone());
            async move {
                let r = reqwest::Client::new()
                    .post(format!("{base}/api/v1/jobs/{id}/result"))
                    .bearer_auth(token)
                    .json(&late)
                    .send()
                    .await
                    .unwrap();
                (r.status(), r.json::<Value>().await.unwrap_or_default())
            }
        };
        let r = reg
            .send(
                reqwest::Client::new()
                    .put(format!(
                        "{}/api/v1/jobs/{id}/outputs?fencing={fencing_a}",
                        reg.base
                    ))
                    .bearer_auth(&token)
                    .body(b"late".to_vec()),
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", build::text(&r));
        assert_eq!(r.json()["code"], "jobs.lease_lost");
        let (status, body) = post_late().await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "jobs.lease_lost");
        held_b.release();
        let end = b_task.await.unwrap();
        assert!(
            matches!(
                end,
                registry_runner::JobEnd::Posted(registry_runner::BuildStatusOrRetry::Built, _)
            ),
            "{end:?}"
        );
        assert_eq!(reg.jobs("build").await[0]["state"], "done");
        // Once the job is done, the same late result is answered as a
        // repeat (job-lease.yaml: done with this idempotency key) and
        // changes nothing.
        let (status, body) = post_late().await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "already_done", "{body}");
        wait_text(
            &reg,
            &format!("{}/PACKAGES", bin_base("internal-r", m)),
            60,
            |t| t.contains("acmeutils"),
        )
        .await;
        assert_eq!(
            binaries(&reg, "internal-r", "acmeutils").await.len(),
            1,
            "exactly one binary"
        );
        held.release();
        reg.stop().await;
    }
}

/// The outputs route: only a build job's current lease holder uploads, a
/// result names only its own outputs, and the payload is the contract's.
#[tokio::test(flavor = "multi_thread")]
async fn outputs_belong_to_their_job() {
    for b in backends() {
        let (reg, _, _) = start(b, &["4.5"], None, "max_output = \"1KiB\"").await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "acmeutils", "1.2.0", "").await;
        wait_builds(&reg, 30, |j| j.len() == 1).await;
        let token = worker_token(&reg, "runner-1").await;
        let client = registry_worker_kit::HttpLeaseClient::new(&reg.base, &token);
        use registry_worker_kit::LeaseClient;
        let req = registry_worker_kit::LeaseRequest {
            kinds: vec!["build".into()],
            capabilities: vec![registry_worker_kit::build::capability(
                TARGET,
                "4.5",
                build::image("4.5").rsplit_once('@').unwrap().1,
            )],
            max: 1,
            wait: "2s".into(),
            worker: "w".into(),
        };
        let job = client.lease(req).await.unwrap().remove(0);
        let put = |body: Vec<u8>, fencing: i64| {
            let (base, token, id) = (reg.base.clone(), token.clone(), job.id.clone());
            async move {
                let r = reqwest::Client::new()
                    .put(format!("{base}/api/v1/jobs/{id}/outputs?fencing={fencing}"))
                    .bearer_auth(token)
                    .body(body)
                    .send()
                    .await
                    .unwrap();
                (r.status(), r.json::<Value>().await.unwrap_or_default())
            }
        };
        let (s, out) = put(b"a log".to_vec(), job.fencing).await;
        assert_eq!(s, StatusCode::CREATED, "{out}");
        assert_eq!(out["size"], 5);
        let (s, e) = put(vec![0; 2048], job.fencing).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{e}");
        let (s, e) = put(b"x".to_vec(), job.fencing + 1).await;
        assert_eq!(
            (s, e["code"].as_str()),
            (StatusCode::CONFLICT, Some("jobs.lease_lost"))
        );
        // Another worker token's pool does not see the job.
        let other = reg
            .post(
                "/api/v1/tokens",
                json!({ "kind": "worker", "name": "other",
                "grants": [{ "action": "jobs:lease", "resource": "pool/scanners" }] }),
            )
            .await
            .json()["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let r = reqwest::Client::new()
            .put(format!(
                "{}/api/v1/jobs/{}/outputs?fencing={}",
                reg.base, job.id, job.fencing
            ))
            .bearer_auth(other)
            .body(b"x".to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        // A result naming an output this job never uploaded.
        let result = |log: Value| registry_worker_kit::JobResult {
            fencing: job.fencing,
            idempotency_key: job.idempotency_key.clone(),
            outcome: registry_worker_kit::JobOutcome::Done,
            result: Some(json!({
                "cache_key": job.idempotency_key, "status": "failed", "log": log,
                "failure": { "class": "compile", "message": "x" },
            })),
            error: None,
        };
        let e = client
            .result(
                &job.id,
                result(json!({ "digest": format!("sha256:{}", "1".repeat(64)), "size": 5 })),
            )
            .await
            .unwrap_err();
        assert_eq!(e.code.as_str(), "jobs.result_invalid");
        // A provenance that does not name the job's image, system
        // requirements or LinkingTo versions (story 6.1 review F63).
        let (s, bin) = put(b"a binary".to_vec(), job.fencing).await;
        assert_eq!(s, StatusCode::CREATED, "{bin}");
        let p = &job.payload;
        let provenance = json!({
            "cache_key": job.idempotency_key, "target": p["target"], "r_minor": p["r_minor"],
            "image": p["image"], "image_digest": p["image_digest"], "r_version": "4.5.1",
            "source_digest": p["source"]["digest"], "deps": [], "linking_to": p["linking_to"],
            "sysreqs": p["sysreqs"], "log": out, "runner": "w", "engine": "fake 0, rootless",
        });
        for (field, value) in [
            ("image", json!("docker.io/other@sha256:00")),
            (
                "sysreqs",
                json!({ "rules_version": "x", "rules": [], "packages": ["libevil-dev"] }),
            ),
            ("linking_to", json!({ "Rcpp": "1.0" })),
        ] {
            let mut prov = provenance.clone();
            prov[field] = value;
            let built = registry_worker_kit::JobResult {
                fencing: job.fencing,
                idempotency_key: job.idempotency_key.clone(),
                outcome: registry_worker_kit::JobOutcome::Done,
                result: Some(json!({
                    "cache_key": job.idempotency_key, "status": "built", "log": out,
                    "binary": bin, "provenance": prov,
                })),
                error: None,
            };
            let e = client.result(&job.id, built).await.unwrap_err();
            assert_eq!(e.code.as_str(), "jobs.result_invalid", "{field}");
            assert_eq!(
                e.detail.as_ref().map(|d| d["field"].clone()),
                Some(json!(format!("provenance.{field}"))),
                "{e:?}"
            );
        }
        let s = client.result(&job.id, result(out.clone())).await.unwrap();
        assert_eq!(s, registry_worker_kit::ResultStatus::Recorded);
        let key = &reg.jobs("build").await[0];
        assert_eq!(key["state"], "done");
        reg.stop().await;
    }
}

/// Story 6.1 review F75, F77, F64: a repository that publishes the source
/// while its build is queued gets the binary with the first (one job);
/// one whose copy of the source is quarantined when the result arrives
/// lists no binary, and gets it once the quarantine is cleared (the
/// decision is planned again).
#[tokio::test(flavor = "multi_thread")]
async fn binaries_reach_each_repository_once_its_source_is_published() {
    for b in backends() {
        let fake = registry_runner::fake::FakeEngine::new();
        let (reg, _, _) = start(b, &["4.5"], None, "").await;
        for r in ["one", "two", "three"] {
            hosted(&reg, r).await;
        }
        let src = source_package("acmeutils", "1.2.0", "");
        publish_bytes(&reg, "one", "acmeutils", "1.2.0", src.clone()).await;
        wait_builds(&reg, 30, |j| j.len() == 1).await;
        publish_bytes(&reg, "two", "acmeutils", "1.2.0", src.clone()).await;
        let held = publish_bytes(&reg, "three", "acmeutils", "1.2.0", src).await;
        reg.wait_jobs("build.plan", |j| {
            j.len() == 3 && j.iter().all(|j| j["state"] == "done")
        })
        .await;
        let r = reg.transition(&held, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", build::text(&r));
        assert_eq!(reg.jobs("build").await.len(), 1, "one build job");
        let token = worker_token(&reg, "runner-1").await;
        let work = tempfile::tempdir().unwrap();
        let runner = build::runner(
            &reg,
            &token,
            Arc::new(fake.clone()),
            &["4.5"],
            "runner-1",
            work.path(),
        );
        runner.run_once("5s").await.unwrap().unwrap();
        for r in ["one", "two"] {
            wait_text(&reg, &format!("{}/PACKAGES", bin_base(r, "4.5")), 60, |t| {
                t.contains("acmeutils")
            })
            .await;
        }
        assert!(
            binaries(&reg, "three", "acmeutils").await.is_empty(),
            "no binary beside a source that is not published"
        );
        let r = reg.transition(&held, "clear").await;
        assert_eq!(r.status, StatusCode::OK, "{}", build::text(&r));
        wait_text(
            &reg,
            &format!("{}/PACKAGES", bin_base("three", "4.5")),
            60,
            |t| t.contains("acmeutils"),
        )
        .await;
        assert_eq!(fake.runs().len(), 1, "built once");
        assert_eq!(reg.jobs("build").await.len(), 1);
        reg.stop().await;
    }
}

/// Story 6.1 review F76, F83: a LinkingTo dependency's version is part of
/// the key (a new version of it plans a new key), and a dependency cycle
/// never makes a package its own dependency.
#[tokio::test(flavor = "multi_thread")]
async fn linking_to_versions_key_the_build_and_cycles_stop_at_the_package() {
    for b in backends() {
        let (reg, _, _) = start(b, &["4.5"], None, "").await;
        for r in ["one", "two", "three"] {
            hosted(&reg, r).await;
        }
        let user = source_package("linker", "1.0.0", "LinkingTo: rcpplike\n");
        publish(&reg, "one", "rcpplike", "1.0", "").await;
        publish_bytes(&reg, "one", "linker", "1.0.0", user.clone()).await;
        let jobs = wait_builds(&reg, 30, |j| of_package(j, "linker", "1.0.0").len() == 1).await;
        let first = of_package(&jobs, "linker", "1.0.0")[0].clone();
        assert_eq!(first["payload"]["linking_to"], json!({ "rcpplike": "1.0" }));
        let first_key = first["payload"]["cache_key"].as_str().unwrap().to_owned();
        assert!(!first_key.ends_with(":-"), "{first_key}");
        publish(&reg, "two", "rcpplike", "1.1", "").await;
        publish_bytes(&reg, "two", "linker", "1.0.0", user.clone()).await;
        let jobs = wait_builds(&reg, 30, |j| of_package(j, "linker", "1.0.0").len() == 2).await;
        // The same LinkingTo version from other bytes is another key too
        // (story 6.1 review F67).
        publish(&reg, "three", "rcpplike", "1.0", "Note: other bytes\n").await;
        publish_bytes(&reg, "three", "linker", "1.0.0", user).await;
        let jobs3 = wait_builds(&reg, 30, |j| of_package(j, "linker", "1.0.0").len() == 3).await;
        let keys: std::collections::BTreeSet<_> = of_package(&jobs3, "linker", "1.0.0")
            .iter()
            .map(|j| j["payload"]["cache_key"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            keys.len(),
            3,
            "a new LinkingTo version, or its other bytes, is a new key"
        );
        let _ = jobs;
        publish(&reg, "one", "cycb", "1.0.0", "Imports: cyc\n").await;
        publish(&reg, "one", "cyc", "1.0.0", "Imports: cycb\n").await;
        let jobs = wait_builds(&reg, 30, |j| of_package(j, "cyc", "1.0.0").len() == 1).await;
        let deps: Vec<&str> = of_package(&jobs, "cyc", "1.0.0")[0]["payload"]["deps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["package"].as_str().unwrap())
            .collect();
        assert_eq!(deps, ["cycb"]);
        reg.stop().await;
    }
}

/// Story 6.1 review F68: a binary larger than `limits.max_upload` can never
/// be published: its key turns failed, and planning the source again is
/// not stopped by it.
#[tokio::test(flavor = "multi_thread")]
async fn a_binary_no_repository_takes_fails_its_key() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let mut text = config_text_timed(b, dir.path(), &osv(dir.path()), FAST).await;
        text.push_str("\n[limits]\nmax_upload = \"16KiB\"\n");
        text.push_str(&build_section(&["4.5"], ""));
        let clock = Arc::new(OffsetClock::at(registry_types::time::now_ms()));
        let reg =
            start_text_clocked(b, dir, &text, registry_server::app::type_registry(), clock).await;
        for r in ["one", "two"] {
            hosted(&reg, r).await;
        }
        let src = source_package("bigpkg", "1.0.0", "");
        publish_bytes(&reg, "one", "bigpkg", "1.0.0", src.clone()).await;
        wait_builds(&reg, 30, |j| j.len() == 1).await;
        let fake = registry_runner::fake::FakeEngine::new().pad_binary(64 << 10);
        let token = worker_token(&reg, "runner-1").await;
        let work = tempfile::tempdir().unwrap();
        let runner = build::runner(
            &reg,
            &token,
            Arc::new(fake),
            &["4.5"],
            "runner-1",
            work.path(),
        );
        let end = runner.run_once("5s").await.unwrap().unwrap();
        assert_eq!(
            end,
            registry_runner::JobEnd::Posted(
                registry_runner::BuildStatusOrRetry::Built,
                registry_worker_kit::ResultStatus::Recorded
            )
        );
        assert_eq!(reg.jobs("build").await[0]["state"], "done");
        assert!(binaries(&reg, "one", "bigpkg").await.is_empty());
        publish_bytes(&reg, "two", "bigpkg", "1.0.0", src).await;
        reg.wait_jobs("build.plan", |j| {
            of_publications(j) == 2 && j.iter().all(|j| j["state"] == "done")
        })
        .await;
        assert_eq!(
            reg.jobs("build").await.len(),
            1,
            "the failed key is not rebuilt"
        );
        // Nor by the comparison of its system requirements: it built, so
        // another list would not help it (ruling F519).
        let key = reg.jobs("build").await[0]["idempotency_key"].clone();
        let store = reg.state().store.clone();
        let mut examined = None;
        for _ in 0..600 {
            let k = store.build_key(key.as_str().unwrap()).await.unwrap();
            examined = k.filter(|k| k.failure.as_ref().unwrap()["sysreqs_examined"].is_string());
            if examined.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let k = examined.expect("examined");
        assert!(k.binary.is_some());
        assert_eq!(reg.jobs("build").await[0]["state"], "done");
        // Nor when its list is another one than it was built with.
        {
            use sqlx::Connection;
            let mut job = store.job(k.job_id.unwrap()).await.unwrap().unwrap();
            job.payload["sysreqs"]["packages"] = json!(["libother-dev"]);
            let mut db = common::writable_db(&reg).await;
            sqlx::query("UPDATE jobs SET payload = $1 WHERE id = $2")
                .bind(job.payload.to_string())
                .bind(job.id.to_string())
                .execute(&mut db)
                .await
                .unwrap();
            db.close().await.unwrap();
        }
        let id = registry_store::kinds::build_examine_job(&k.cache_key, "").idempotency_key;
        let job = store.job_by_key("build.examine", &id).await.unwrap();
        let ob = reg.state().builds.examine(&job.unwrap()).await.unwrap();
        assert!(
            matches!(ob.builds[..], [registry_store::BuildWrite::Examined { .. }]),
            "{ob:?}"
        );
        assert!(binaries(&reg, "two", "bigpkg").await.is_empty());
        reg.stop().await;
    }
}

/// Story 6.1 review F91, F69: a built key's binary is published only into
/// a repository holding, published, every dependency it was built with
/// (elsewhere the source is served); a build whose dependency is
/// quarantined while it waits or runs records nothing: the job goes dead
/// with `build.inputs_unpublished`, at lease or at its result, and the
/// source's plan, run again, builds nothing while the dependency is out.
#[tokio::test(flavor = "multi_thread")]
async fn binaries_need_their_dependencies_published() {
    for b in backends() {
        let fake = registry_runner::fake::FakeEngine::new();
        let (reg, _, _) = start(b, &["4.5"], None, "").await;
        for r in ["one", "two"] {
            hosted(&reg, r).await;
        }
        let base = publish(&reg, "one", "basepkg", "1.0.0", "").await;
        let top = source_package("toppkg", "1.0.0", "Imports: basepkg\n");
        publish_bytes(&reg, "one", "toppkg", "1.0.0", top.clone()).await;
        wait_builds(&reg, 30, |j| j.len() == 2).await;
        let token = worker_token(&reg, "runner-1").await;
        let work = tempfile::tempdir().unwrap();
        let runner = Arc::new(build::runner(
            &reg,
            &token,
            Arc::new(fake.clone()),
            &["4.5"],
            "runner-1",
            work.path(),
        ));
        for _ in 0..2 {
            runner.run_once("5s").await.unwrap().unwrap();
        }
        wait_text(
            &reg,
            &format!("{}/PACKAGES", bin_base("one", "4.5")),
            60,
            |t| t.contains("toppkg"),
        )
        .await;
        // Repository two holds the source but not the dependency.
        let top_two = publish_bytes(&reg, "two", "toppkg", "1.0.0", top).await;
        reg.wait_jobs("build.plan", |j| {
            j.iter()
                .any(|j| j["payload"]["decision_id"] == top_two.as_str() && j["state"] == "done")
        })
        .await;
        assert!(
            binaries(&reg, "two", "toppkg").await.is_empty(),
            "reuse refused"
        );
        assert_eq!(reg.jobs("build").await.len(), 2, "no new build");

        // Two builds wait on basepkg; it is quarantined while the first
        // runs (its result is refused) and before the second is leased.
        publish(&reg, "one", "midpkg", "1.0.0", "Imports: basepkg\n").await;
        publish(&reg, "one", "lastpkg", "1.0.0", "Imports: basepkg\n").await;
        wait_builds(&reg, 30, |j| j.len() == 4).await;
        fake.hold();
        let r2 = runner.clone();
        let first = tokio::spawn(async move { r2.run_once("5s").await });
        for _ in 0..500 {
            if fake.waiting() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if fake.waiting() != 1 {
            fake.release();
            panic!(
                "the first build never started: {:?}",
                reg.jobs("build").await
            );
        }
        let r = reg.transition(&base, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", build::text(&r));
        fake.release();
        let end = first.await.unwrap().unwrap().unwrap();
        assert_eq!(
            end,
            registry_runner::JobEnd::Posted(
                registry_runner::BuildStatusOrRetry::Built,
                registry_worker_kit::ResultStatus::Recorded
            )
        );
        assert!(
            runner.run_once("1s").await.unwrap().is_none(),
            "not handed out"
        );
        reg.wait_jobs("build.plan", |j| j.iter().all(|j| j["state"] == "done"))
            .await;
        let jobs = reg.jobs("build").await;
        for p in ["midpkg", "lastpkg"] {
            let j = of_package(&jobs, p, "1.0.0");
            assert_eq!(j.len(), 1);
            assert_eq!(j[0]["state"], "dead", "{p}: {}", j[0]);
            assert!(
                j[0]["last_error"]
                    .as_str()
                    .is_some_and(|e| e.starts_with("build.inputs_unpublished")),
                "{p}: {}",
                j[0]
            );
            assert!(binaries(&reg, "one", p).await.is_empty(), "{p}");
        }
        reg.stop().await;
    }
}

/// When a wait for what must come is taken for a hang. A refused lease stays
/// refused: a renewal lost to a slow host is followed by the next.
const HUNG: Duration = Duration::from_secs(300);

/// The HTTP lease client of a runner whose connection a test cuts. Every
/// answer it passes on is the registry's own.
struct Cut {
    inner: registry_worker_kit::HttpLeaseClient,
    /// Heartbeats do not reach the registry.
    cut: std::sync::atomic::AtomicBool,
    /// A result's answer waits until a heartbeat was refused after it.
    late_answer: bool,
    /// The registry's last refusal of a heartbeat: its detail.
    refused: tokio::sync::watch::Sender<Option<Value>>,
    results: std::sync::atomic::AtomicUsize,
}

impl Cut {
    fn new(reg: &Reg, token: &str, late_answer: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: registry_worker_kit::HttpLeaseClient::new(&reg.base, token),
            cut: false.into(),
            late_answer,
            refused: tokio::sync::watch::channel(None).0,
            results: 0.into(),
        })
    }
}

type Answer<'a, T> = registry_worker_kit::BoxFuture<'a, Result<T, registry_types::Error>>;

impl registry_worker_kit::LeaseClient for Cut {
    fn lease(
        &self,
        req: registry_worker_kit::LeaseRequest,
    ) -> Answer<'_, Vec<registry_worker_kit::LeasedJob>> {
        // The runner renews at a third of what it is told, whatever the
        // registry's lease, and gives a renewal up after the whole.
        let leased = self.inner.lease(req);
        Box::pin(async move {
            let mut jobs = leased.await?;
            for j in &mut jobs {
                j.lease_ttl_ms = 6_000;
            }
            Ok(jobs)
        })
    }
    fn heartbeat(&self, id: &str, fencing: i64) -> Answer<'_, registry_worker_kit::Heartbeat> {
        if self.cut.load(std::sync::atomic::Ordering::SeqCst) {
            return Box::pin(async {
                Err(registry_types::Error::new(
                    registry_types::RegistryCode::StoreUnavailable,
                    "fixture: no connection",
                ))
            });
        }
        let beat = self.inner.heartbeat(id, fencing);
        Box::pin(async move {
            let r = beat.await;
            if let Err(e) = &r {
                self.refused.send_replace(e.detail.clone());
            }
            r
        })
    }
    fn result(
        &self,
        id: &str,
        r: registry_worker_kit::JobResult,
    ) -> Answer<'_, registry_worker_kit::ResultStatus> {
        self.results
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let post = self.inner.result(id, r);
        Box::pin(async move {
            let r = post.await;
            if self.late_answer {
                let mut refused = self.refused.subscribe();
                let wait = refused.wait_for(Option::is_some);
                let _ = tokio::time::timeout(HUNG, wait)
                    .await
                    .expect("a heartbeat was refused");
                // The runner reads that refusal before this answer.
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            r
        })
    }
    fn read_blob(
        &self,
        url: &str,
        limits: registry_worker_kit::BlobLimits,
    ) -> Answer<'_, std::fs::File> {
        self.inner.read_blob(url, limits)
    }
    fn announce(
        &self,
        name: &str,
        version: &str,
        epoch: &str,
    ) -> Answer<'_, registry_worker_kit::Announced> {
        self.inner.announce(name, version, epoch)
    }
    fn put_output(
        &self,
        id: &str,
        fencing: i64,
        file: std::fs::File,
    ) -> Answer<'_, registry_worker_kit::build::Output> {
        self.inner.put_output(id, fencing, file)
    }
}

/// What the registry answers of a job that is over, whatever ended it.
fn ended(cut: &Cut) -> bool {
    cut.refused
        .borrow()
        .as_ref()
        .is_some_and(|d| d["reason"] == "ended" && d["current_fencing"] == 1)
}

/// Follow-up review of story 6.5, U1: a runner cut off from the registry
/// for longer than its lease, whose build was meanwhile cancelled (its
/// target switched off), or cancelled and queued again. The registry then
/// refuses its heartbeats as `ended`, under the runner's own fencing
/// number, as it does once the runner's result is in. With no result on its
/// way the runner stops the build and posts nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_build_cancelled_or_queued_again_behind_a_cut_stops() {
    use registry_store::{BuildRepo, JobRepo, LifecycleRepo, Outbox};
    use registry_types::JobState;
    for b in backends() {
        for again in [false, true] {
            let (reg, clock, _) = start(b, &["4.5"], None, "").await;
            hosted(&reg, "internal-r").await;
            publish(&reg, "internal-r", "acmeutils", "1.0", "").await;
            wait_builds(&reg, 30, |j| j.len() == 1).await;
            let token = worker_token(&reg, "runner").await;
            let cut = Cut::new(&reg, &token, false);
            let engine = registry_runner::fake::FakeEngine::new();
            engine.hold();
            let _release = ReleaseOnDrop(engine.clone());
            let work = tempfile::tempdir().unwrap();
            let runner = build::runner_with(
                &reg,
                cut.clone(),
                Arc::new(engine.clone()),
                &["4.5"],
                "runner",
                work.path(),
            );
            let task = tokio::spawn(async move { runner.run_once("5s").await });
            let until = std::time::Instant::now() + Duration::from_secs(60);
            while engine.waiting() == 0 {
                assert!(std::time::Instant::now() < until, "never building");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // The connection goes, and the lease runs out.
            cut.cut.store(true, std::sync::atomic::Ordering::SeqCst);
            run_out(&clock);
            let jobs = wait_builds(&reg, 60, |j| {
                j[0]["state"] == "failed" && j[0]["last_error"] == "lease expired"
            })
            .await;
            let key = jobs[0]["idempotency_key"].as_str().unwrap().to_owned();
            let state = reg.state();
            let row = async || {
                let j = state.store.job_by_key("build", &key).await;
                j.unwrap().unwrap()
            };
            // What a sweep with the target switched off does.
            let now = registry_types::time::Clock::now(&*clock);
            state.store.enter_build_scope(&[], None, now).await.unwrap();
            if again {
                // And a plan of the source once it is on again.
                let j = row().await;
                let mut ob = Outbox::new();
                ob.job(registry_store::kinds::build_job(
                    &key,
                    j.subject_digest.unwrap(),
                    POOL,
                    j.capabilities_required[0].as_str(),
                    j.payload.clone(),
                    j.timeout_ms,
                    60,
                    false,
                ));
                state.store.write_outbox(ob, now).await.unwrap();
                assert_eq!(row().await.state, JobState::Queued);
            }
            let j = row().await;
            assert_ne!(j.last_error.as_deref(), Some("lease expired"));
            assert_eq!(j.fencing, 1, "nobody leased it since");
            assert_eq!(engine.waiting(), 1, "the runner still builds");
            // Connected again.
            cut.cut.store(false, std::sync::atomic::Ordering::SeqCst);
            let end = tokio::time::timeout(HUNG, task)
                .await
                .expect("the build was stopped")
                .unwrap()
                .unwrap();
            assert_eq!(end, Some(registry_runner::JobEnd::LeaseLost));
            assert!(
                ended(&cut),
                "queued again: {again}: {:?}",
                cut.refused.borrow()
            );
            assert_eq!(
                cut.results.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "nothing is posted"
            );
            assert_eq!(engine.waiting(), 0);
            drop(state);
            reg.stop().await;
        }
    }
}

/// Story 6.5: the registry recorded the runner's result, and a heartbeat
/// is refused (`ended`) before the result's answer arrives: the build is
/// posted, not a lost lease.
#[tokio::test(flavor = "multi_thread")]
async fn a_heartbeat_refused_behind_the_result_is_no_lost_lease() {
    for b in backends() {
        let (reg, _, _) = start(b, &["4.5"], None, "").await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "acmeutils", "1.0", "").await;
        wait_builds(&reg, 30, |j| j.len() == 1).await;
        let token = worker_token(&reg, "runner").await;
        let cut = Cut::new(&reg, &token, true);
        let work = tempfile::tempdir().unwrap();
        let runner = build::runner_with(
            &reg,
            cut.clone(),
            Arc::new(registry_runner::fake::FakeEngine::new()),
            &["4.5"],
            "runner",
            work.path(),
        );
        let end = runner.run_once("5s").await.unwrap().unwrap();
        assert!(ended(&cut), "{:?}", cut.refused.borrow());
        assert_eq!(
            end,
            registry_runner::JobEnd::Posted(
                registry_runner::BuildStatusOrRetry::Built,
                registry_worker_kit::ResultStatus::Recorded
            )
        );
        reg.stop().await;
    }
}

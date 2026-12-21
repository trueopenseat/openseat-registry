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
use registry_types::time::{OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

const SRC: &str = "application/vnd.openseat.cran.source";
const HOUR: i64 = 3_600_000;

const FAST: &str = r#"
[jobs]
poll_interval = "50ms"
backoff_base = "50ms"
backoff_max = "200ms"
lease_ttl = "2s"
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
        // A dependency the repository holds no source of.
        publish(
            &reg,
            "internal-r",
            "orphan",
            "1.0.0",
            "Imports: nosuchpkg\n",
        )
        .await;
        let jobs = wait_builds(&reg, 30, |j| of_package(j, "orphan", "1.0.0").len() == 1).await;
        assert_eq!(
            of_package(&jobs, "orphan", "1.0.0")[0]["payload"]["unresolved"],
            json!(["nosuchpkg"])
        );
        let end = runner.run_once("5s").await.unwrap().unwrap();
        assert_eq!(
            end,
            registry_runner::JobEnd::Posted(
                registry_runner::BuildStatusOrRetry::Failed(
                    registry_worker_kit::build::FailureClass::Dependency
                ),
                registry_worker_kit::ResultStatus::Recorded
            )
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
            j.len() == 4 && j.iter().all(|j| j["state"] == "done")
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
    for b in backends() {
        let fake = registry_runner::fake::FakeEngine::new();
        let (reg, _, _) = start(b, &["4.5"], None, "").await;
        hosted(&reg, "internal-r").await;
        publish(
            &reg,
            "internal-r",
            "xmltool",
            "1.0.0",
            "SystemRequirements: libxml2\n",
        )
        .await;
        let jobs = wait_builds(&reg, 30, |j| j.len() == 1).await;
        let rules = registry_repo::sysreqs::rules().version();
        assert_eq!(
            jobs[0]["payload"]["sysreqs"]["packages"],
            json!(["libxml2-dev"])
        );
        assert_eq!(jobs[0]["payload"]["sysreqs"]["rules_version"], rules);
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
        let runs = fake.runs();
        assert_eq!(runs.len(), 2, "{runs:#?}");
        assert!(runs[0].network && !runs[0].locked_down);
        assert!(
            runs[0]
                .argv
                .join(" ")
                .contains("apt-get install -y --no-install-recommends libxml2-dev")
        );
        assert_eq!(runs[0].image, build::image("4.5"));
        assert!(!runs[1].network && runs[1].locked_down);
        assert!(
            runs[1].image.starts_with("localhost/openseat-sysreqs:"),
            "{}",
            runs[1].image
        );
        wait_text(
            &reg,
            &format!("{}/PACKAGES", bin_base("internal-r", "4.5")),
            60,
            |t| t.contains("xmltool"),
        )
        .await;
        let bin = &binaries(&reg, "internal-r", "xmltool").await[0];
        let d = reg.decision(bin["id"].as_str().unwrap()).await;
        assert_eq!(d["provenance"]["sysreqs"]["rules_version"], rules);
        assert_eq!(
            d["provenance"]["sysreqs"]["packages"],
            json!(["libxml2-dev"])
        );
        reg.stop().await;
    }
}

/// Crit 6 (R1): runner A is killed mid-build; once its lease expires the
/// job is re-leased by runner B with a higher fencing number, A's late
/// output and result are refused `jobs.lease_lost`, and exactly one binary
/// is published.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_runner_leases_stay_safe() {
    let engine = TestEngine::from_env();
    let m = build::single_minor();
    let at = parse_utc_date("2025-06-01").unwrap() + 10 * HOUR;
    for b in backends() {
        let (reg, _, _) = start(b, &[m], Some(at), "").await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "acmeutils", "1.2.0", "").await;
        wait_builds(&reg, 30, |j| j.len() == 1).await;
        let token = worker_token(&reg, "runner").await;
        let held = registry_runner::fake::FakeEngine::new();
        held.hold();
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
        assert_eq!(job["lease_holder"], "runner-a");
        let fencing_a = job["fencing"].as_i64().unwrap();
        killed.abort();
        let _ = killed.await;
        // Runner B waits for the lease to run out and builds.
        let work_b = tempfile::tempdir().unwrap();
        let b_runner = build::runner(
            &reg,
            &token,
            engine.engine(),
            &[m],
            "runner-b",
            work_b.path(),
        );
        let end = loop {
            if let Some(end) = b_runner.run_once("2s").await.unwrap() {
                break end;
            }
        };
        assert!(
            matches!(
                end,
                registry_runner::JobEnd::Posted(registry_runner::BuildStatusOrRetry::Built, _)
            ),
            "{end:?}"
        );
        let job = reg.jobs("build").await[0].clone();
        assert_eq!(job["state"], "done");
        assert!(job["fencing"].as_i64().unwrap() > fencing_a, "{job}");
        // A's late output and result.
        let id = job["id"].as_str().unwrap();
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
        let late = json!({
            "fencing": fencing_a,
            "idempotency_key": "not-this-key",
            "outcome": "done",
            "result": { "cache_key": "x", "status": "failed", "log": { "digest": format!("sha256:{}", "0".repeat(64)), "size": 1 },
                        "failure": { "class": "compile", "message": "late" } },
        });
        let r = reg
            .send(
                reqwest::Client::new()
                    .post(format!("{}/api/v1/jobs/{id}/result", reg.base))
                    .bearer_auth(&token)
                    .json(&late),
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", build::text(&r));
        assert_eq!(r.json()["code"], "jobs.lease_lost");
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
        let s = client.result(&job.id, result(out.clone())).await.unwrap();
        assert_eq!(s, registry_worker_kit::ResultStatus::Recorded);
        let key = &reg.jobs("build").await[0];
        assert_eq!(key["state"], "done");
        reg.stop().await;
    }
}

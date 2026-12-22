//! E06 story 6.2 (R2, R5): demand drives R builds through a topological
//! scheduler, on SQLite and Postgres (`REGISTRY_TEST_POSTGRES_URL`),
//! through HTTP, with the fake engine's runner leasing one build at a
//! time: a source fallback builds on demand, dependencies first (crit 1);
//! the demand ranking builds the top N plus closure (crit 2); failures
//! block their dependants instead of retrying (crit 3); only a LinkingTo
//! change rebuilds reverse dependencies (crit 4); a missing dependency is
//! built when it is published (story 6.1 review F58); and a dependency
//! quarantined after its dependant's binary was published holds that
//! binary until it is cleared (owner decision F92). The cost caps (crit 5)
//! are in `build_caps.rs`, which installs a meter provider.

#![cfg(feature = "test-fixtures")]

mod common;

use common::backends;
use common::build::{bin_base, binaries, wait_text};
use common::cran_upstream::CranUpstream;
use common::sched::{
    self, DAY_MS, binary_path, hosted, of, one, parked, ppm_path, publish, quiet, run_one, ua_get,
    wait_builds,
};
use registry_runner::fake::FakeEngine;
use registry_types::event::priority;
use registry_types::time::parse_utc_date;
use reqwest::StatusCode;

/// Crit 1 (R5): a client falls back to the source of `appr` on a CRAN
/// proxy (it Imports `depa` and `depb`, which the proxy has not fetched).
/// The demand record queues an on-demand request: the dependencies are
/// fetched, their builds are leasable while `appr`'s waits (parked) until
/// both are built, and `appr`'s binary is then served at the canonical
/// path and, for R's `User-Agent`, at the PPM-compatible path.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_a_source_fallback_builds_on_demand_dependencies_first() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("depa", "1.0", "");
        up.add_package("depb", "1.0", "");
        up.add_package("appr", "1.0", "Imports: depa, depb\n");
        let (reg, _clock) = sched::start(b, &["4.5"], "", "", None).await;
        sched::proxy(&reg, "cran-proxy", &up.url).await;
        let ppm = ppm_path("cran-proxy", "appr", "1.0");
        reg.wait_text(&ppm, |_| true).await;
        quiet(&reg).await;
        assert!(
            reg.jobs("build").await.is_empty(),
            "a proxy builds on demand only"
        );

        // The fallback: R asks for the binary, gets the source.
        let got = ua_get(&reg, &ppm).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.header("x-package-type"), Some("source"));
        let jobs = wait_builds(&reg, 60, |j| {
            ["depa", "depb", "appr"].iter().all(|p| of(j, p).len() == 1)
        })
        .await;
        quiet(&reg).await;
        let jobs = if jobs.len() == 3 {
            jobs
        } else {
            reg.jobs("build").await
        };
        assert_eq!(jobs.len(), 3, "{jobs:#?}");
        for p in ["depa", "depb", "appr"] {
            let j = one(&jobs, p);
            assert_eq!(j["priority"], priority::BUILD_ON_DEMAND, "{p}");
            assert_eq!(j["payload"]["r_minor"], "4.5", "{p}");
            assert_eq!(parked(j), p == "appr", "{p}: {j}");
        }
        let app = one(&jobs, "appr");
        let deps: Vec<&str> = app["payload"]["deps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["package"].as_str().unwrap())
            .collect();
        assert_eq!(deps, ["depa", "depb"]);

        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        let first = run_one(&reg, &runner).await.unwrap();
        assert!(first == "depa" || first == "depb", "{first}");
        assert!(
            parked(one(&reg.jobs("build").await, "appr")),
            "one dependency is still unbuilt"
        );
        let second = run_one(&reg, &runner).await.unwrap();
        assert!(second != first && second != "appr", "{second}");
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("appr"));
        let canonical = binary_path("cran-proxy", "4.5", "appr", "1.0");
        let bin = wait_text(&reg, &canonical, 30, |_| true).await;
        assert!(!bin.is_empty());
        let got = ua_get(&reg, &ppm).await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(
            got.header("x-package-type"),
            Some("binary"),
            "{}",
            got.json()
        );
        // The dependencies' binaries are there too.
        for p in ["depa", "depb"] {
            let r = reg.get(&binary_path("cran-proxy", "4.5", p, "1.0")).await;
            assert_eq!(r.status, StatusCode::OK, "{p}");
        }
        reg.stop().await;
        up.stop();
    }
}

/// Crit 2 (R5): a proxy with 30 days of download aggregates and `ranked`
/// with N = 2: the day's ranking queues the two most downloaded packages
/// and the closure of the first (a dependency nobody downloaded, fetched
/// for it) at the ranked band, the dependency before its dependant; a
/// hosted build queued meanwhile is leased first. Before 30 days of
/// downloads exist the configured top list ranks (empty here: nothing).
#[tokio::test(flavor = "multi_thread")]
async fn crit2_demand_ranking_builds_the_top_n_plus_closure() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("rdep", "1.0", "");
        up.add_package("topone", "1.0", "Imports: rdep\n");
        up.add_package("toptwo", "1.0", "");
        up.add_package("lowone", "1.0", "");
        let top_list = tempfile::NamedTempFile::new().unwrap();
        let extra = format!(
            "\n[cran.proxy]\ntop_list = \"{}\"\n",
            top_list.path().display()
        );
        let t0 = parse_utc_date("2030-03-01").unwrap() + 10 * 3_600_000;
        let (reg, clock) = sched::start(b, &["4.5"], "ranked_top = 2", &extra, Some(t0)).await;
        sched::proxy(&reg, "cran-proxy", &up.url).await;
        hosted(&reg, "internal-r").await;
        for (p, n) in [("topone", 3), ("toptwo", 2), ("lowone", 1)] {
            let path = format!("/default/cran-proxy/src/contrib/{p}_1.0.tar.gz");
            reg.wait_text(&path, |_| true).await;
            for _ in 1..n {
                assert_eq!(reg.get(&path).await.status, StatusCode::OK);
            }
        }
        quiet(&reg).await;
        let repo = reg
            .admin_get("/api/v1/orgs/default/repos/cran-proxy")
            .await
            .json()["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let store = reg.state().store.clone();
        let mut counted = Vec::new();
        for _ in 0..100 {
            counted = registry_store::BuildRepo::download_ranking(
                &store,
                repo,
                "cran",
                "2030-03-01",
                0,
                10,
            )
            .await
            .unwrap();
            if counted
                .first()
                .is_some_and(|(p, n)| p == "topone" && *n >= 3)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(
            counted.first().map(|c| c.0.as_str()),
            Some("topone"),
            "{counted:?}"
        );
        assert!(
            reg.jobs("build").await.is_empty(),
            "the empty top list ranked nothing"
        );

        // 30 days on: the downloads rank.
        clock.set(t0 + 30 * DAY_MS);
        reg.wait_jobs("build.rank", |j| {
            j.iter()
                .any(|j| j["payload"]["day"] == "2030-03-31" && j["state"] == "done")
        })
        .await;
        publish(&reg, "internal-r", "hostpkg", "1.0", "").await;
        let jobs = wait_builds(&reg, 60, |j| {
            ["rdep", "topone", "toptwo", "hostpkg"]
                .iter()
                .all(|p| of(j, p).len() == 1)
        })
        .await;
        quiet(&reg).await;
        let jobs = if jobs.len() == 4 {
            jobs
        } else {
            reg.jobs("build").await
        };
        assert!(of(&jobs, "lowone").is_empty(), "not in the top 2");
        assert_eq!(jobs.len(), 4, "{jobs:#?}");
        for p in ["rdep", "topone", "toptwo"] {
            assert_eq!(one(&jobs, p)["priority"], priority::BUILD_RANKED, "{p}");
        }
        assert_eq!(one(&jobs, "hostpkg")["priority"], priority::BUILD);
        assert!(parked(one(&jobs, "topone")));
        assert!(!parked(one(&jobs, "rdep")) && !parked(one(&jobs, "toptwo")));

        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("hostpkg"));
        let mut rest = Vec::new();
        for _ in 0..3 {
            rest.push(run_one(&reg, &runner).await.unwrap());
        }
        assert_eq!(rest[2], "topone", "after its dependency: {rest:?}");
        assert!(rest.contains(&"rdep".to_owned()) && rest.contains(&"toptwo".to_owned()));
        wait_text(
            &reg,
            &binary_path("cran-proxy", "4.5", "topone", "1.0"),
            30,
            |_| true,
        )
        .await;
        reg.stop().await;
        up.stop();
    }
}

/// Crit 3 (R2): `brokendep` fails to build; `usera` and `userb` Import
/// it. Each dependant is marked `blocked_by` that key and never attempted,
/// a dependant published later is blocked at once, and nothing is retried
/// until `brokendep` changes: its 1.1 builds and the dependants follow.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_failures_propagate_instead_of_retrying() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], "", "", None).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "brokendep", "1.0", "").await;
        for p in ["usera", "userb"] {
            publish(&reg, "internal-r", p, "1.0", "Imports: brokendep\n").await;
        }
        wait_builds(&reg, 30, |j| j.len() == 3).await;
        quiet(&reg).await;
        let failing = FakeEngine::new().failing(&["brokendep"]);
        let (runner, _work) = sched::runner(&reg, &failing, &["4.5"]).await;
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("brokendep"));
        let broken_key = one(&reg.jobs("build").await, "brokendep")["idempotency_key"]
            .as_str()
            .unwrap()
            .to_owned();
        let jobs = wait_builds(&reg, 30, |j| {
            ["usera", "userb"]
                .iter()
                .all(|p| one(j, p)["state"] == "dead")
        })
        .await;
        for p in ["usera", "userb"] {
            let j = one(&jobs, p);
            assert_eq!(j["attempts"], 0, "{p}: never attempted");
            assert!(
                j["last_error"]
                    .as_str()
                    .is_some_and(|e| e.starts_with("build.blocked_by")),
                "{p}: {j}"
            );
            assert_eq!(j["result"]["blocked_by"]["cache_key"], broken_key.as_str());
            assert_eq!(j["result"]["blocked_by"]["package"], "brokendep");
        }
        assert!(
            run_one(&reg, &runner).await.is_none(),
            "nothing is attempted"
        );
        // A dependant published now is blocked at once.
        publish(&reg, "internal-r", "userc", "1.0", "Imports: brokendep\n").await;
        let jobs = wait_builds(&reg, 30, |j| {
            of(j, "userc").first().is_some_and(|j| j["state"] == "dead")
        })
        .await;
        assert_eq!(one(&jobs, "userc")["attempts"], 0);
        assert!(run_one(&reg, &runner).await.is_none());
        assert_eq!(
            of(&jobs, "brokendep").len(),
            1,
            "the failed key is not retried"
        );

        // brokendep 1.1: a new key; the dependants are planned again.
        publish(&reg, "internal-r", "brokendep", "1.1", "").await;
        let fixed = FakeEngine::new();
        let (runner, _work2) = sched::runner(&reg, &fixed, &["4.5"]).await;
        wait_builds(&reg, 30, |j| {
            of(j, "brokendep").len() == 2
                && ["usera", "userb", "userc"]
                    .iter()
                    .all(|p| one(j, p)["state"] == "queued")
        })
        .await;
        quiet(&reg).await;
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("brokendep"));
        let mut built = Vec::new();
        for _ in 0..3 {
            built.push(run_one(&reg, &runner).await.unwrap());
        }
        built.sort();
        assert_eq!(built, ["usera", "userb", "userc"]);
        for p in ["usera", "userb", "userc"] {
            let j = one(&reg.jobs("build").await, p).clone();
            assert_eq!(j["payload"]["deps"][0]["version"], "1.1", "{p}");
            wait_text(
                &reg,
                &binary_path("internal-r", "4.5", p, "1.0"),
                30,
                |_| true,
            )
            .await;
        }
        reg.stop().await;
    }
}

/// Crit 4 (R2): binaries of `linker` (LinkingTo `rcpplike`) and
/// `importer` (Imports it) exist; `rcpplike` 1.1 is published: `linker`
/// is built again under a new cache key, `importer` is not.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_only_linking_to_changes_rebuild_reverse_dependencies() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], "", "", None).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "rcpplike", "1.0", "").await;
        publish(&reg, "internal-r", "linker", "1.0", "LinkingTo: rcpplike\n").await;
        publish(&reg, "internal-r", "importer", "1.0", "Imports: rcpplike\n").await;
        wait_builds(&reg, 30, |j| j.len() == 3).await;
        quiet(&reg).await;
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        for _ in 0..3 {
            run_one(&reg, &runner).await.unwrap();
        }
        for p in ["linker", "importer"] {
            wait_text(
                &reg,
                &binary_path("internal-r", "4.5", p, "1.0"),
                30,
                |_| true,
            )
            .await;
        }
        let before = reg.jobs("build").await;
        let linker_key = one(&before, "linker")["idempotency_key"].clone();

        publish(&reg, "internal-r", "rcpplike", "1.1", "").await;
        wait_builds(&reg, 30, |j| of(j, "linker").len() == 2).await;
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        let linker = of(&jobs, "linker");
        assert_eq!(linker.len(), 2, "{jobs:#?}");
        let new = linker
            .iter()
            .find(|j| j["idempotency_key"] != linker_key)
            .unwrap();
        assert_eq!(new["payload"]["linking_to"]["rcpplike"], "1.1");
        assert_eq!(
            of(&jobs, "importer").len(),
            1,
            "an Imports dependant is not rebuilt"
        );
        assert_eq!(of(&jobs, "rcpplike").len(), 2);
        // The new key is built after rcpplike 1.1.
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("rcpplike"));
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("linker"));
        assert!(run_one(&reg, &runner).await.is_none());
        // INV-3: the file name keeps its first binary; the new key's binary
        // is recorded (provenance) but not published over it.
        assert_eq!(binaries(&reg, "internal-r", "linker").await.len(), 1);
        reg.stop().await;
    }
}

/// Story 6.1 review F58: a hosted package published before its
/// dependency builds nothing, and is built once the dependency is
/// published.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_dependency_is_built_when_it_is_published() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], "", "", None).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "toppkg", "1.0", "Imports: latedep\n").await;
        quiet(&reg).await;
        assert!(reg.jobs("build").await.is_empty());
        publish(&reg, "internal-r", "latedep", "1.0", "").await;
        let jobs = wait_builds(&reg, 30, |j| {
            of(j, "toppkg").len() == 1 && of(j, "latedep").len() == 1
        })
        .await;
        assert!(parked(one(&jobs, "toppkg")));
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("latedep"));
        assert_eq!(run_one(&reg, &runner).await.as_deref(), Some("toppkg"));
        wait_text(
            &reg,
            &binary_path("internal-r", "4.5", "toppkg", "1.0"),
            30,
            |_| true,
        )
        .await;
        reg.stop().await;
    }
}

/// Owner decision F92 (story 6.1 code review): `app`'s binary was built
/// with `depq`; `depq` is quarantined afterwards: the binary is refused
/// `403 artifact.quarantined` on the canonical and PPM paths and is no
/// longer listed; once `depq` is cleared it is served and listed again.
#[tokio::test(flavor = "multi_thread")]
async fn a_quarantined_dependency_holds_the_binaries_built_with_it() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], "", "", None).await;
        hosted(&reg, "internal-r").await;
        let depq = publish(&reg, "internal-r", "depq", "1.0", "").await;
        publish(&reg, "internal-r", "app", "1.0", "Imports: depq\n").await;
        wait_builds(&reg, 30, |j| j.len() == 2).await;
        quiet(&reg).await;
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        for _ in 0..2 {
            run_one(&reg, &runner).await.unwrap();
        }
        let canonical = binary_path("internal-r", "4.5", "app", "1.0");
        let ppm = ppm_path("internal-r", "app", "1.0");
        let packages = format!("{}/PACKAGES", bin_base("internal-r", "4.5"));
        wait_text(&reg, &canonical, 30, |_| true).await;
        wait_text(&reg, &packages, 30, |t| t.contains("Package: app")).await;
        assert_eq!(
            ua_get(&reg, &ppm).await.header("x-package-type"),
            Some("binary")
        );

        let r = reg.transition(&depq, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        for got in [reg.get(&canonical).await, ua_get(&reg, &ppm).await] {
            let body = common::build::text(&got);
            assert_eq!(got.status, StatusCode::FORBIDDEN, "{body}");
            assert_eq!(got.header("x-openseat-error"), Some("artifact.quarantined"));
        }
        // Unlisted (depq's binary too, its source quarantined: the
        // document goes with its last binary).
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let r = reg.admin_get(&packages).await;
            let body = common::build::text(&r);
            if r.status == StatusCode::NOT_FOUND
                || (r.status == StatusCode::OK && !body.contains("Package: app"))
            {
                break;
            }
            assert!(std::time::Instant::now() < until, "still listed: {body}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        // The source still serves.
        let src = reg
            .get("/default/internal-r/src/contrib/app_1.0.tar.gz")
            .await;
        assert_eq!(src.status, StatusCode::OK);

        let r = reg.transition(&depq, "clear").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(reg.get(&canonical).await.status, StatusCode::OK);
        assert_eq!(
            ua_get(&reg, &ppm).await.header("x-package-type"),
            Some("binary")
        );
        wait_text(&reg, &packages, 30, |t| t.contains("Package: app")).await;
        reg.stop().await;
    }
}

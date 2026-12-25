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
use registry_store::{BuildRepo, JobRepo};
use registry_types::event::priority;
use registry_types::time::parse_utc_date;
use reqwest::StatusCode;
use serde_json::json;

/// The `build.plan` job of a published `decision`, as its publication
/// queued it, and as a re-plan (a watch, the ranking) would.
async fn plan_jobs(
    reg: &common::Reg,
    decision: &str,
) -> (registry_store::Job, registry_store::Job) {
    let job = reg
        .state()
        .store
        .job_by_key("build.plan", &format!("build.plan:{decision}"))
        .await
        .unwrap()
        .unwrap();
    let mut replan = job.clone();
    replan.payload["replan"] = json!(true);
    (job, replan)
}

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
        // No ranked tier: a day's ranking running after the first
        // download below would rank appr (downloads so far) and build it.
        let policy = r#"policy = ["hosted", "on_demand"]"#;
        let (reg, _clock) = sched::start(b, &["4.5"], policy, "", None).await;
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
        // Story 6.2 review F236: a demand names one version; the ranking's
        // `*` (or none) records nothing.
        let demand = reg.jobs("build.demand").await;
        let id = demand[0]["id"].as_str().unwrap().parse().unwrap();
        let job = reg.state().store.job(id).await.unwrap().unwrap();
        for (field, value) in [("version", "*"), ("version", ""), ("package", "")] {
            let mut bad = job.clone();
            bad.payload[field] = json!(value);
            let ob = reg.state().builds.demand(&bad).await.unwrap();
            assert!(
                ob.builds.is_empty() && ob.jobs.is_empty(),
                "{field}={value:?}: {ob:#?}"
            );
        }
        // Story 6.2 review F227 (Boundary): what the build planned to
        // fetch is pre-scan work, below the client's own first fetch.
        let fetches = reg.jobs("proxy.fetch").await;
        for p in ["depa", "depb", "appr"] {
            let f: Vec<_> = fetches
                .iter()
                .filter(|j| j["payload"]["package"] == p)
                .collect();
            assert!(!f.is_empty(), "{p}: {fetches:#?}");
            for j in f {
                if p == "appr" {
                    assert!(j["priority"].as_i64().unwrap() < priority::PRESCAN, "{j}");
                } else {
                    assert_eq!(j["priority"], priority::PRESCAN, "{p}: {j}");
                }
            }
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
/// downloads exist the configured top list ranks (a cranlogs CSV here,
/// naming `toptwo` only: story 6.2 review F234); each ranking records its
/// source (F240); downloads older than 30 days no longer rank (F226), and
/// a package no longer ranked loses its ranked requests (F232).
#[tokio::test(flavor = "multi_thread")]
async fn crit2_demand_ranking_builds_the_top_n_plus_closure() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("rdep", "1.0", "");
        up.add_package("topone", "1.0", "Imports: rdep\n");
        up.add_package("toptwo", "1.0", "");
        up.add_package("lowone", "1.0", "");
        let top_list = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(top_list.path(), "package,count\n\"toptwo\",1234\n").unwrap();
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
        let rank = |day: &'static str| {
            let reg = &reg;
            async move {
                let jobs = reg
                    .wait_jobs("build.rank", |j| {
                        j.iter()
                            .any(|j| j["payload"]["day"] == day && j["state"] == "done")
                    })
                    .await;
                jobs.into_iter()
                    .find(|j| j["payload"]["day"] == day)
                    .unwrap()["result"]
                    .clone()
            }
        };
        let day0 = rank("2030-03-01").await;
        assert_eq!(day0["source"], "top_list", "{day0}");
        assert_eq!(day0["ranked"], 1, "{day0}");
        let jobs = wait_builds(&reg, 30, |j| of(j, "toptwo").len() == 1).await;
        quiet(&reg).await;
        let jobs = if jobs.len() == 1 {
            jobs
        } else {
            reg.jobs("build").await
        };
        assert_eq!(
            jobs.len(),
            1,
            "the top list ranked, not the downloads: {jobs:#?}"
        );

        // 30 days on: the downloads rank.
        clock.set(t0 + 30 * DAY_MS);
        let day30 = rank("2030-03-31").await;
        assert_eq!(day30["source"], "downloads", "{day30}");
        assert_eq!(day30["ranked"], 2, "{day30}");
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
        // Day 31: the day-0 downloads left the window; toptwo (downloaded
        // then only) is no longer ranked and its ranked requests go.
        assert!(
            !store
                .build_requests(repo, "toptwo")
                .await
                .unwrap()
                .is_empty()
        );
        clock.set(t0 + 31 * DAY_MS);
        let day31 = rank("2030-04-01").await;
        assert_eq!(day31["source"], "downloads", "{day31}");
        assert!(
            store
                .build_requests(repo, "toptwo")
                .await
                .unwrap()
                .is_empty(),
            "{day31}"
        );
        reg.stop().await;
        up.stop();
    }
}

/// The day's `build.rank` of `day`, once it has run (done, or dead when
/// `dead`), bounded at 60 s.
async fn ranked_on(reg: &common::Reg, day: &str, state: &str) -> serde_json::Value {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let jobs = reg.jobs("build.rank").await;
        if let Some(j) = jobs
            .iter()
            .find(|j| j["payload"]["day"] == day && j["state"] == state)
        {
            return j.clone();
        }
        assert!(
            std::time::Instant::now() < until,
            "no {state} build.rank of {day}: {jobs:#?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Story 6.3 review F421: with `ranked_source = "top_list"` the proxy's
/// top list ranks whatever the age of its downloads (here 31 days after
/// the first), `ranked_prefetch` bounds the fetch above story 6.2's 100,
/// the coverage report carries the last ranking, and a top list that can
/// no longer be read fails the day's ranking without pruning a ranked
/// request.
#[tokio::test(flavor = "multi_thread")]
async fn a_pinned_ranking_reads_the_top_list_and_its_prefetch_bound() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("pina", "1.0", "");
        let files = tempfile::tempdir().unwrap();
        let list = files.path().join("top.csv");
        let mut text = String::from(
            "# source: pinned ranking (story 6.3 F421 test)\n# date: 2030-03-01\npackage,count\npina,500\n",
        );
        for i in 1..=104 {
            text.push_str(&format!("absent{i:03},{}\n", 400 - i));
        }
        std::fs::write(&list, &text).unwrap();
        let index = files.path().join("PACKAGES");
        std::fs::write(&index, "Package: pina\nVersion: 1.0\n").unwrap();
        let extra = format!("\n[cran.proxy]\ntop_list = \"{}\"\n", list.display());
        let build = format!(
            "ranked_top = 200\nranked_prefetch = 150\nranked_source = \"top_list\"\n\
             coverage = {{ ranking = \"{}\", packages = \"{}\", top = 200 }}",
            list.display(),
            index.display()
        );
        let t0 = parse_utc_date("2030-03-01").unwrap() + 10 * 3_600_000;
        let (reg, clock) = sched::start(b, &["4.5"], &build, &extra, Some(t0)).await;
        sched::proxy(&reg, "cran-proxy", &up.url).await;
        let path = "/default/cran-proxy/src/contrib/pina_1.0.tar.gz";
        reg.wait_text(path, |_| true).await;
        let repo = reg
            .admin_get("/api/v1/orgs/default/repos/cran-proxy")
            .await
            .json()["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let store = reg.state().store.clone();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while store.first_download(repo).await.unwrap().is_none() {
            assert!(
                std::time::Instant::now() < until,
                "pina's download never recorded"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let day0 = ranked_on(&reg, "2030-03-01", "done").await["result"].clone();
        assert_eq!(day0["source"], "top_list", "{day0}");
        assert_eq!(day0["ranked"], 105, "{day0}");
        quiet(&reg).await;

        // 31 days on, story 6.2's rule would rank by downloads.
        clock.set(t0 + 31 * DAY_MS);
        let day31 = ranked_on(&reg, "2030-04-01", "done").await["result"].clone();
        assert_eq!(day31["source"], "top_list", "pinned: {day31}");
        assert_eq!(day31["ranked"], 105, "{day31}");
        assert_eq!(day31["missing"], 104, "pina is held: {day31}");
        assert_eq!(day31["fetched"], 104, "past story 6.2's 100: {day31}");
        let report = reg.admin_get("/api/v1/builds/coverage").await.json();
        assert_eq!(
            report["ranked_tier"],
            json!([{ "repository": "default/cran-proxy", "day": "2030-04-01", "state": "done",
                     "source": "top_list", "ranked": 105, "missing": 104, "fetched": 104,
                     "error": null }]),
            "{report:#}"
        );
        let md = common::build::text(
            &reg.admin_get("/api/v1/builds/coverage?format=markdown")
                .await,
        );
        assert!(
            md.contains("- Ranked tier of `default/cran-proxy`: last `build.rank` 2030-04-01 (done): source top_list, 105 ranked, 104 not held, 104 fetched"),
            "{md}"
        );
        assert!(!md.contains("followed local downloads"), "{md}");
        quiet(&reg).await;
        assert!(!store.build_requests(repo, "pina").await.unwrap().is_empty());

        // The list can no longer be read: the day's ranking fails, prunes
        // nothing, and the report says so.
        std::fs::remove_file(&list).unwrap();
        clock.set(t0 + 32 * DAY_MS);
        let dead = ranked_on(&reg, "2030-04-02", "dead").await;
        assert_eq!(dead["last_error"], "config.invalid", "{dead:#}");
        assert!(
            !store.build_requests(repo, "pina").await.unwrap().is_empty(),
            "a failed read pruned the ranked requests"
        );
        let report = reg.admin_get("/api/v1/builds/coverage").await.json();
        assert_eq!(report["ranked_tier"][0]["day"], "2030-04-02", "{report:#}");
        assert_eq!(report["ranked_tier"][0]["state"], "dead", "{report:#}");
        assert_eq!(report["ranked_tier"][0]["source"], serde_json::Value::Null);
        assert_eq!(report["ranked_tier"][0]["error"], "config.invalid");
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
        let mut users = Vec::new();
        for p in ["usera", "userb"] {
            users.push(publish(&reg, "internal-r", p, "1.0", "Imports: brokendep\n").await);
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
        // Story 6.2 review F241: planned again with the same failed
        // dependency (the daily ranking re-plans), it is left as it was,
        // not re-armed and blocked again.
        let usera_key = one(&jobs, "usera")["idempotency_key"]
            .as_str()
            .unwrap()
            .to_owned();
        let (_, replan) = plan_jobs(&reg, &users[0]).await;
        let ob = reg.state().builds.plan(&replan).await.unwrap();
        assert!(
            !ob.jobs
                .iter()
                .any(|j| j.kind == "build" && j.idempotency_key == usera_key),
            "{:#?}",
            ob.jobs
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
/// gets a new cache key and is built again, in the last band, where its file
/// name holds the binary of the old one (story 6.7, owner decision F244,
/// which ended F243); `importer` does not. A dependant does not wait for the
/// rebuild. The build is shared: a second repository, where the name is free,
/// publishes it.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_only_linking_to_changes_rebuild_reverse_dependencies() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], "", "", None).await;
        hosted(&reg, "internal-r").await;
        let rcpplike = publish(&reg, "internal-r", "rcpplike", "1.0", "").await;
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
        // Story 6.2 review F205: only a publication fires the watches (here
        // linker's, on its LinkingTo dependency); a re-plan of rcpplike
        // (the daily ranking, a watch of its own) plans nobody else, so
        // two packages watching each other never re-plan each other.
        let (published, replan) = plan_jobs(&reg, &rcpplike).await;
        let replans =
            |ob: &registry_store::Outbox| ob.jobs.iter().filter(|j| j.kind == "build.plan").count();
        let st = reg.state();
        // linker's and importer's (it waited on rcpplike 1.0, unbuilt then).
        assert_eq!(replans(&st.builds.plan(&published).await.unwrap()), 2);
        assert_eq!(replans(&st.builds.plan(&replan).await.unwrap()), 0);

        publish(&reg, "internal-r", "rcpplike", "1.1", "").await;
        wait_builds(&reg, 30, |j| of(j, "rcpplike").len() == 2).await;
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        // Story 6.7 (F244): it is to take the name of linker's binary over,
        // which is served meanwhile, so it comes after everything else.
        let linker = of(&jobs, "linker");
        assert_eq!(linker.len(), 2, "{jobs:#?}");
        let new = linker.iter().find(|j| j["idempotency_key"] != linker_key);
        assert_eq!(new.unwrap()["priority"], priority::BUILD_REBUILD);
        assert_eq!(
            of(&jobs, "importer").len(),
            1,
            "an Imports dependant is not rebuilt"
        );
        // A dependant published now: the served binary counts as built for
        // it (its dependencies install from source), so it does not wait for
        // the rebuild (F779); it is built below.
        publish(&reg, "internal-r", "linkuser", "1.0", "Imports: linker\n").await;
        let jobs = wait_builds(&reg, 30, |j| of(j, "linkuser").len() == 1).await;
        quiet(&reg).await;
        let jobs = if of(&jobs, "linkuser")[0]["state"] == "queued" {
            jobs
        } else {
            reg.jobs("build").await
        };
        let user = one(&jobs, "linkuser");
        assert_eq!(user["state"], "queued", "{user}");
        assert!(user["result"].is_null(), "{user}");

        // Where the file name is free (a second repository holding the
        // same sources), the same build is wanted, now for a client.
        hosted(&reg, "second-r").await;
        publish(&reg, "second-r", "rcpplike", "1.1", "").await;
        publish(&reg, "second-r", "linker", "1.0", "LinkingTo: rcpplike\n").await;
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
        assert_eq!(of(&jobs, "importer").len(), 1);
        assert_eq!(of(&jobs, "rcpplike").len(), 2);
        // The new key is built after rcpplike 1.1.
        let mut built = Vec::new();
        while let Some(p) = run_one(&reg, &runner).await {
            built.push(p);
        }
        let at = |p: &str| built.iter().position(|b| b == p).unwrap();
        assert!(at("rcpplike") < at("linker"), "{built:?}");
        assert!(built.contains(&"linkuser".to_owned()), "{built:?}");
        let canonical = binary_path("second-r", "4.5", "linker", "1.0");
        wait_text(&reg, &canonical, 30, |_| true).await;
        // One binary holds the name in internal-r too: the new one.
        assert_eq!(binaries(&reg, "internal-r", "linker").await.len(), 1);
        quiet(&reg).await;
        assert_eq!(
            reg.admin_get(&binary_path("internal-r", "4.5", "linker", "1.0"))
                .await
                .body,
            reg.admin_get(&canonical).await.body
        );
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

        // Story 6.2 review F203: a re-plan of depq (the ranking, a watch)
        // re-renders nobody's listing; its publication does.
        let (published, replan) = plan_jobs(&reg, &depq).await;
        let renders = |ob: &registry_store::Outbox| {
            ob.jobs.iter().filter(|j| j.kind == "index.render").count()
        };
        let st = reg.state();
        assert!(renders(&st.builds.plan(&published).await.unwrap()) > 0);
        assert_eq!(renders(&st.builds.plan(&replan).await.unwrap()), 0);
        // Story 6.2 review F200: app's key turns failed after its binary
        // was published (a repository refused it later): the binary
        // already published is held all the same.
        let app_key = one(&reg.jobs("build").await, "app")["idempotency_key"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            st.store
                .fail_build_key(&app_key, &json!({ "class": "compile" }), 0)
                .await
                .unwrap()
        );
        assert_eq!(reg.get(&canonical).await.status, StatusCode::OK);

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

/// Story 6.2 review F222 (owner decision F92): the hold reaches a binary
/// built with the quarantined digest through another package (app ->
/// mid -> depq), answers with the dependency it holds for, and only a
/// quarantine in the binary's own repository holds it: the same depq
/// quarantined in another repository changes nothing here.
#[tokio::test(flavor = "multi_thread")]
async fn a_dependency_hold_is_transitive_detailed_and_per_repository() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], "", "", None).await;
        hosted(&reg, "internal-r").await;
        hosted(&reg, "other-r").await;
        let depq = publish(&reg, "internal-r", "depq", "1.0", "").await;
        let elsewhere = publish(&reg, "other-r", "depq", "1.0", "").await;
        publish(&reg, "internal-r", "mid", "1.0", "Imports: depq\n").await;
        publish(&reg, "internal-r", "app", "1.0", "Imports: mid\n").await;
        wait_builds(&reg, 30, |j| {
            of(j, "app").len() == 1 && of(j, "mid").len() == 1
        })
        .await;
        quiet(&reg).await;
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        while run_one(&reg, &runner).await.is_some() {}
        let canonical = binary_path("internal-r", "4.5", "app", "1.0");
        wait_text(&reg, &canonical, 30, |_| true).await;

        let r = reg.transition(&elsewhere, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(
            reg.get(&canonical).await.status,
            StatusCode::OK,
            "another tenant's quarantine"
        );

        let r = reg.transition(&depq, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let got = reg.get(&canonical).await;
        assert_eq!(got.status, StatusCode::FORBIDDEN);
        assert_eq!(got.header("x-openseat-error"), Some("artifact.quarantined"));
        // The gate's detail (an ecosystem route answers in the type's
        // text shape): the reason, and the dependency held for.
        let st = reg.state();
        let id = reg
            .admin_get("/api/v1/orgs/default/repos/internal-r")
            .await
            .json()["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let repo = registry_store::RepositoryRepo::repository(&st.store, id)
            .await
            .unwrap()
            .unwrap();
        let gate = |p: &'static str, f: String| {
            let (st, repo) = (st.clone(), repo.clone());
            async move {
                st.lifecycle()
                    .resolve_download(&repo, p, "1.0", &f, None)
                    .await
                    .err()
                    .unwrap()
                    .detail
                    .unwrap()
            }
        };
        let held = gate(
            "app",
            format!("{}/4.5/app_1.0.tar.gz", common::build::TARGET),
        )
        .await;
        let src = gate("depq", "depq_1.0.tar.gz".to_owned()).await;
        assert_eq!(held["reason"], "dependency_quarantined", "{held}");
        assert_eq!(held["dependency"], src["digest"], "{held} {src}");
        assert!(held["dependency"].as_str().unwrap().starts_with("sha256:"));
        // mid's binary is held too (built with depq directly).
        let mid = reg
            .get(&binary_path("internal-r", "4.5", "mid", "1.0"))
            .await;
        assert_eq!(mid.status, StatusCode::FORBIDDEN);
        reg.stop().await;
    }
}

/// A client falls back to the source of `p` 1.0 on `cran-proxy` (E05's
/// demand record).
async fn fallback(reg: &common::Reg, p: &str) {
    let ppm = ppm_path("cran-proxy", p, "1.0");
    reg.wait_text(&ppm, |_| true).await;
    let got = ua_get(reg, &ppm).await;
    assert_eq!(got.header("x-package-type"), Some("source"), "{p}");
}

/// Story 6.2 review F210, F209: a proxy plans `appy` and `appx` on demand
/// with dependencies built earlier in a hosted repository. `depy`'s
/// binary cannot be published into the proxy (its blob is gone): the plan
/// goes on and `appy` is built without it. `depx`'s binary is refused by
/// the proxy (larger than `limits.max_upload`, lowered since), which turns
/// its key failed in the middle of `appx`'s plan: `appx` is blocked by
/// it, not built as if it were there.
#[tokio::test(flavor = "multi_thread")]
async fn a_dependency_binary_refused_while_planning() {
    use registry_eco_r::fixture::source_package;
    for b in backends() {
        let up = CranUpstream::start().await;
        for d in ["depx", "depy"] {
            up.add_package(d, "1.0", "");
        }
        up.add_package("appx", "1.0", "Imports: depx\n");
        up.add_package("appy", "1.0", "Imports: depy\n");
        let (reg, _clock, text) = sched::start_text(b, &["4.5"], "", "", None).await;
        hosted(&reg, "internal-r").await;
        for d in ["depx", "depy"] {
            sched::publish_bytes(&reg, "internal-r", d, "1.0", source_package(d, "1.0", "")).await;
        }
        wait_builds(&reg, 30, |j| j.len() == 2).await;
        quiet(&reg).await;
        let fake = FakeEngine::new().pad_binary(64 << 10);
        let (runner, work) = sched::runner(&reg, &fake, &["4.5"]).await;
        for _ in 0..2 {
            run_one(&reg, &runner).await.unwrap();
        }
        drop((runner, work));
        for d in ["depx", "depy"] {
            wait_text(
                &reg,
                &binary_path("internal-r", "4.5", d, "1.0"),
                30,
                |_| true,
            )
            .await;
        }
        let key_of = |jobs: &[serde_json::Value], p: &str| {
            one(jobs, p)["idempotency_key"].as_str().unwrap().to_owned()
        };
        let jobs = reg.jobs("build").await;
        let (depx, depy) = (key_of(&jobs, "depx"), key_of(&jobs, "depy"));
        let st = reg.state();
        let blob = st
            .store
            .build_key(&depy)
            .await
            .unwrap()
            .unwrap()
            .binary
            .unwrap()
            .0;
        let hex = blob.to_string().trim_start_matches("sha256:").to_owned();
        std::fs::remove_file(
            reg.blob_dir()
                .join("sha256")
                .join(&hex[0..2])
                .join(&hex[2..4])
                .join(&hex),
        )
        .unwrap();
        sched::proxy(&reg, "cran-proxy", &up.url).await;
        fallback(&reg, "appy").await;
        let jobs = wait_builds(&reg, 60, |j| of(j, "appy").len() == 1).await;
        let appy = one(&jobs, "appy");
        assert!(!parked(appy) && appy["state"] == "queued", "{appy}");
        drop(st);

        // A lower limit from now on.
        let reg = reg
            .restart(&format!("{text}\n[limits]\nmax_upload = \"16KiB\"\n"))
            .await;
        fallback(&reg, "appx").await;
        let jobs = wait_builds(&reg, 60, |j| {
            of(j, "appx").first().is_some_and(|j| j["state"] == "dead")
        })
        .await;
        let appx = one(&jobs, "appx");
        assert_eq!(
            appx["result"]["blocked_by"]["cache_key"],
            depx.as_str(),
            "{appx}"
        );
        assert_eq!(
            appx["result"]["blocked_by"]["reason"], "key_failed",
            "{appx}"
        );
        assert_eq!(appx["attempts"], 0);
        reg.stop().await;
        up.stop();
    }
}

/// Story 6.2 review F218 (the story's high-risk check, through the real
/// planner, the store's waits and a runner): a CRAN-shaped closure — a
/// LinkingTo hub with a dozen reverse dependencies, an Imports chain, a
/// dependency cycle and a meta-package over all of them — published in an
/// order that has dependants before their dependencies. Every key gets
/// one job, the runner leases each only after the keys of what it needs
/// are built (cycle members excepted: they are installed, never waited
/// on), and the queue drains with nothing left parked.
#[tokio::test(flavor = "multi_thread")]
async fn a_cran_shaped_closure_is_built_in_topological_order() {
    use std::collections::BTreeMap;
    let mut graph: Vec<(String, String)> = vec![
        ("meta".into(), String::new()),
        ("usescyc".into(), "Imports: cyca\n".into()),
        ("cyca".into(), "Imports: cycb\n".into()),
        ("cycb".into(), "Imports: cyca\n".into()),
        (
            "dplyrish".into(),
            "Imports: tibbleish, vctrsish, rlangish\nLinkingTo: rcppish\n".into(),
        ),
        ("tibbleish".into(), "Imports: vctrsish, rlangish\n".into()),
        ("vctrsish".into(), "Imports: rlangish\n".into()),
        ("rlangish".into(), String::new()),
        ("rcppish".into(), String::new()),
    ];
    let mut revs = Vec::new();
    for i in 0..12 {
        let name = format!("rev{i}");
        let extra = if i % 3 == 0 {
            "Imports: dplyrish\nLinkingTo: rcppish\n".to_owned()
        } else {
            "LinkingTo: rcppish\n".to_owned()
        };
        graph.insert(1, (name.clone(), extra));
        revs.push(name);
    }
    revs.push("usescyc".into());
    graph[0].1 = format!("Imports: {}\n", revs.join(", "));
    let needs: BTreeMap<String, Vec<String>> = graph
        .iter()
        .map(|(n, extra)| {
            let deps = extra
                .lines()
                .filter_map(|l| l.split_once(": "))
                .flat_map(|(_, v)| v.split(", ").map(str::to_owned))
                .collect::<Vec<_>>();
            (n.clone(), deps)
        })
        .collect();
    let cycle = |a: &str, b: &str| matches!((a, b), ("cyca", "cycb") | ("cycb", "cyca"));
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], "", "", None).await;
        hosted(&reg, "cran-like").await;
        // Dependants first: the meta-package and the reverse dependencies
        // wait (watches) for what they need.
        for (name, extra) in &graph {
            publish(&reg, "cran-like", name, "1.0", extra).await;
        }
        let n = graph.len();
        wait_builds(&reg, 120, |j| {
            graph.iter().all(|(p, _)| of(j, p).len() == 1)
        })
        .await;
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        assert_eq!(jobs.len(), n, "one job per key: {jobs:#?}");
        // Leasable exactly when everything it needs is built: at the
        // start, and after each build.
        // Everything a package reaches (its waits are on all of it).
        let reach = |p: &str| {
            let mut seen: Vec<String> = Vec::new();
            let mut todo: Vec<String> = needs[p].clone();
            while let Some(q) = todo.pop() {
                if q != p && !seen.contains(&q) {
                    todo.extend(needs[&q].iter().cloned());
                    seen.push(q);
                }
            }
            seen
        };
        let released_only_when_ready = |jobs: &[serde_json::Value], built: &[String]| {
            for p in needs.keys() {
                let j = one(jobs, p);
                if j["state"] != "queued" {
                    continue;
                }
                let ready = reach(p).iter().all(|d| built.contains(d) || cycle(p, d));
                assert_eq!(!parked(j), ready, "{p}: built {built:?}");
            }
        };
        released_only_when_ready(&jobs, &[]);
        let fake = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        let mut built: Vec<String> = Vec::new();
        for _ in 0..n {
            let Some(p) = run_one(&reg, &runner).await else {
                break;
            };
            for d in &needs[&p] {
                assert!(
                    built.contains(d) || cycle(&p, d),
                    "{p} leased before {d}: {built:?}"
                );
            }
            built.push(p);
            released_only_when_ready(&reg.jobs("build").await, &built);
        }
        assert_eq!(built.len(), n, "the queue stalled: {built:?}");
        assert!(run_one(&reg, &runner).await.is_none());
        let jobs = reg.jobs("build").await;
        assert!(
            jobs.iter().all(|j| j["state"] == "done"),
            "{:#?}",
            jobs.iter()
                .filter(|j| j["state"] != "done")
                .collect::<Vec<_>>()
        );
        wait_text(
            &reg,
            &binary_path("cran-like", "4.5", "meta", "1.0"),
            30,
            |_| true,
        )
        .await;
        reg.stop().await;
    }
}

/// Commits `ob` as completing its job does.
async fn commit(reg: &common::Reg, ob: registry_store::Outbox) {
    let st = reg.state();
    registry_store::LifecycleRepo::write_outbox(&st.store, ob, st.clock.now())
        .await
        .unwrap();
    st.jobs.notify_enqueued();
}

/// A ranking and a demand read whether the source is published, then
/// commit their request: a source published in between was planned by its
/// publication, which saw no request, and is planned all the same once the
/// request is committed (CI, `crit2_demand_ranking_builds_the_top_n_plus_closure`:
/// the first day's ranking ran while the package was first fetched). So is
/// a ranked source that is held but was being decided again when the
/// ranking read it. The interleaving is forced: the handler runs here, the
/// publication settles, then its outbox is committed.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_published_while_its_request_is_written_is_planned() {
    for b in backends() {
        let up = CranUpstream::start().await;
        for p in ["ranked", "asked", "again"] {
            up.add_package(p, "1.0", "");
        }
        let list = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(list.path(), "package,count\nabsent,1\n").unwrap();
        let extra = format!("\n[cran.proxy]\ntop_list = \"{}\"\n", list.path().display());
        let build = "ranked_source = \"top_list\"";
        let t0 = parse_utc_date("2030-03-01").unwrap() + 10 * 3_600_000;
        let (reg, _clock) = sched::start(b, &["4.5"], build, &extra, Some(t0)).await;
        sched::proxy(&reg, "cran-proxy", &up.url).await;
        // The day's own ranking (of `absent`) is over: only this test's.
        let own = ranked_on(&reg, "2030-03-01", "done").await;
        quiet(&reg).await;
        let st = reg.state();
        let mut job = st
            .store
            .job(own["id"].as_str().unwrap().parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let repo = job.repo_id.unwrap();
        let publish = async |p: &str| {
            let path = format!("/default/cran-proxy/src/contrib/{p}_1.0.tar.gz");
            reg.wait_text(&path, |_| true).await;
            quiet(&reg).await;
            assert!(
                of(&reg.jobs("build").await, p).is_empty(),
                "{p}: its publication saw no request"
            );
        };

        // The ranking.
        std::fs::write(list.path(), "package,count\nranked,1\n").unwrap();
        let ob = st.builds.rank(&job).await.unwrap();
        assert_eq!(ob.result.as_ref().unwrap()["missing"], 1, "not held yet");
        publish("ranked").await;
        commit(&reg, ob).await;
        wait_builds(&reg, 30, |j| of(j, "ranked").len() == 1).await;

        // The ranking, of a source held but being decided again.
        publish("again").await;
        let state = async |to: &str| {
            use sqlx::Connection;
            let mut db = common::writable_db(&reg).await;
            let n = sqlx::query(
                "UPDATE decisions SET state = $1
                 WHERE repo_id = $2 AND filename = 'again_1.0.tar.gz' AND current = 1",
            )
            .bind(to.to_owned())
            .bind(repo.to_string())
            .execute(&mut db)
            .await
            .unwrap()
            .rows_affected();
            assert_eq!(n, 1);
            db.close().await.unwrap();
        };
        state("scanning").await;
        std::fs::write(list.path(), "package,count\nranked,2\nagain,1\n").unwrap();
        let ob = st.builds.rank(&job).await.unwrap();
        assert_eq!(ob.result.as_ref().unwrap()["missing"], 0, "both held");
        state("published").await;
        commit(&reg, ob).await;
        wait_builds(&reg, 30, |j| of(j, "again").len() == 1).await;

        // A client's demand.
        job.payload = json!({ "repo_id": repo.to_string(), "package": "asked", "version": "1.0",
                              "target": common::build::TARGET, "r_minor": "4.5" });
        let ob = st.builds.demand(&job).await.unwrap();
        publish("asked").await;
        commit(&reg, ob).await;
        let jobs = wait_builds(&reg, 30, |j| of(j, "asked").len() == 1).await;
        assert_eq!(one(&jobs, "asked")["priority"], priority::BUILD_ON_DEMAND);

        // Idempotent: the same again plans no other build.
        quiet(&reg).await;
        let before = reg.jobs("build").await.len();
        assert_eq!(before, 3);
        commit(&reg, st.builds.demand(&job).await.unwrap()).await;
        let mut ob = registry_store::Outbox::new();
        ob.job(registry_store::kinds::build_requested_job(repo, None));
        ob.job(registry_store::kinds::build_requested_job(
            repo,
            Some("asked"),
        ));
        commit(&reg, ob).await;
        quiet(&reg).await;
        assert_eq!(reg.jobs("build").await.len(), before);
        reg.stop().await;
    }
}

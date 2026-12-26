//! Rulings F511 to F520: a runner installs a package's dependencies from
//! source, so a build is sent the system requirements of everything it
//! installs, and a build that failed with another list is built again, once
//! per list, without anyone asking. On SQLite and Postgres
//! (`REGISTRY_TEST_POSTGRES_URL`), through HTTP, with the fake engine: it
//! fails a build that compiles a package without the distribution packages
//! it needs. `build_farm.rs` holds the same on a real image.

#![cfg(feature = "test-fixtures")]

mod common;

use common::build::{TARGET, bin_base, build_section, wait_text};
use common::cran_upstream::CranUpstream;
use common::sched::{self, hosted, of, one, parked, ppm_path, publish, quiet, ua_get, wait_builds};
use common::{Reg, backends};
use registry_build::Builds;
use registry_runner::Runner;
use registry_runner::fake::FakeEngine;
use registry_store::{
    BuildKey, BuildRepo, BuildState, BuildWrite, JobRepo, Outbox, SYSREQS_EXAMINED, SqlStore,
};
use registry_types::event::priority;
use registry_types::time::Clock;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// Hosted and on-demand builds only: no day's ranking joins in.
const POLICY: &str = r#"policy = ["hosted", "on_demand"]"#;
const REPO: &str = "internal-r";

/// Runs builds until none is leasable three times in a row, none is
/// running and nothing is planned (bounded: 120 s).
async fn run_all(reg: &Reg, runner: &Runner) {
    let until = Instant::now() + Duration::from_secs(120);
    let mut idle = 0;
    while idle < 3 {
        let jobs = reg.jobs("build").await;
        assert!(Instant::now() < until, "builds never settled: {jobs:#?}");
        if runner.run_once("1s").await.expect("a lease").is_some() {
            idle = 0;
            continue;
        }
        quiet(reg).await;
        let busy = reg.jobs("build").await.iter().any(|j| {
            matches!(j["state"].as_str(), Some("leased" | "failed"))
                || (j["state"] == "queued" && !parked(j))
        });
        idle = if busy { 0 } else { idle + 1 };
    }
}

/// Runs builds until every one of `packages` is built (bounded: 120 s).
async fn run_until_built(reg: &Reg, runner: &Runner, packages: &[&str]) {
    let until = Instant::now() + Duration::from_secs(120);
    loop {
        let mut left = Vec::new();
        for p in packages {
            if !key(reg, p)
                .await
                .is_some_and(|k| k.state == BuildState::Built)
            {
                left.push(*p);
            }
        }
        if left.is_empty() {
            return;
        }
        assert!(
            Instant::now() < until,
            "never built: {left:?} {:#?}",
            reg.jobs("build").await
        );
        runner.run_once("1s").await.expect("a lease");
    }
}

/// The key recorded for the one build of `package` for R 4.5, if any.
async fn key(reg: &Reg, package: &str) -> Option<BuildKey> {
    let mut jobs = reg.jobs("build").await;
    jobs.retain(|j| j["payload"]["r_minor"] == "4.5");
    let k = one(&jobs, package)["idempotency_key"].as_str().unwrap();
    reg.state().store.build_key(k).await.unwrap()
}

async fn failures(reg: &Reg) -> Vec<Value> {
    let r = reg.admin_get("/api/v1/builds/failures").await;
    r.json()["items"].as_array().unwrap().clone()
}

/// Waits until the failed key of `package` was examined with the rules as
/// they are and the re-plans that queued are done.
async fn examined(reg: &Reg, package: &str) -> BuildKey {
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        let k = key(reg, package).await;
        if let Some(k) = k
            && let Some(s) = k
                .failure
                .as_ref()
                .and_then(|f| f[SYSREQS_EXAMINED].as_str())
        {
            let rules = registry_repo::sysreqs::rules().version();
            assert_eq!(s, format!("2:{rules}"));
            quiet(reg).await;
            return key(reg, package).await.expect("left failed");
        }
        assert!(Instant::now() < until, "{package} was never examined");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Every sweep of the scheduler, `n` times.
async fn sweeps(reg: &Reg, n: usize) {
    let state = reg.state();
    let until = Instant::now() + Duration::from_secs(60);
    let mut done = 0;
    while done < n {
        // Just started, the registry may not hold the scheduler lease yet.
        match registry_server::scheduler::housekeeping(&state, true).await {
            Ok(()) => done += 1,
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
        assert!(Instant::now() < until, "{done} of {n} sweeps ran");
    }
    quiet(reg).await;
}

/// What the rules give for a text on the target.
fn packages(text: &str) -> Vec<String> {
    let rules = registry_repo::sysreqs::rules();
    let p = rules.platform("ubuntu", "24.04").unwrap();
    rules.resolve(text, &p).packages
}

/// Another node of the same installation: its own `Builds` on the store.
fn node(reg: &Reg) -> Builds<SqlStore> {
    let st = reg.state();
    let cfg = st.builds.config().clone();
    Builds::new(st.store.clone(), st.repos.clone(), cfg, st.clock.clone())
}

/// The re-plan job of the source `decision`.
async fn replan_job(reg: &Reg, decision: &str) -> registry_store::Job {
    let job = reg
        .state()
        .store
        .job_by_key("build.plan", &format!("build.plan:{decision}"))
        .await
        .unwrap()
        .unwrap();
    let mut replan = job;
    replan.payload["replan"] = json!(true);
    replan
}

async fn commit(reg: &Reg, ob: Outbox) {
    let st = reg.state();
    registry_store::LifecycleRepo::write_outbox(&st.store, ob, st.clock.now())
        .await
        .unwrap();
    st.jobs.notify_enqueued();
}

/// The first three packages of a chain over a system library: `xml`
/// compiles against libxml2 and says so, `mid` imports it, `top` depends on
/// `mid`; neither says anything of libxml2.
async fn chain(reg: &Reg) {
    publish(reg, REPO, "xml", "1.0", "SystemRequirements: libxml2\n").await;
    publish(reg, REPO, "mid", "1.0", "Imports: xml\n").await;
    publish(reg, REPO, "top", "1.0", "Depends: R (>= 4.0), mid\n").await;
}

/// F511, F512 (tests T4, T5, T15): each build is sent the requirements of
/// the package and of everything whose source it is sent, and nothing
/// else; a package with no such dependency is sent what it was sent
/// before; and no member is new in what an older runner reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_build_is_sent_the_requirements_of_everything_it_installs() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        hosted(&reg, REPO).await;
        let declared = [
            ("xml", "libxml2"),
            ("hdr", "udunits-2"),
            ("sug", "libcurl"),
            ("top", "libuv"),
        ];
        for (p, needs, rest) in [
            ("xml", "libxml2", ""),
            ("hdr", "udunits-2", ""),
            ("sug", "libcurl", ""),
            ("plain", "", ""),
            ("mid", "", "Imports: xml, plain\n"),
            (
                "top",
                "libuv",
                "Depends: R (>= 4.0), mid\nLinkingTo: hdr\nSuggests: sug\n",
            ),
        ] {
            let field = match needs {
                "" => String::new(),
                n => format!("SystemRequirements: {n}\n"),
            };
            publish(&reg, REPO, p, "1.0", &format!("{field}{rest}")).await;
        }
        wait_builds(&reg, 60, |j| j.len() == 6).await;
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        let sent = |p: &str| one(&jobs, p)["payload"]["sysreqs"].clone();
        let rules = registry_repo::sysreqs::rules().version();
        assert_eq!(
            sent("xml"),
            json!({ "rules_version": rules, "rules": ["libxml2"], "packages": ["libxml2-dev"] }),
            "its own only: the same bytes as before, so the same cached image"
        );
        assert_eq!(
            sent("plain"),
            json!({ "rules_version": rules, "rules": [], "packages": [] })
        );
        assert_eq!(sent("mid"), sent("xml"));
        let union = packages("libuv, libxml2, udunits-2");
        assert_eq!(union.len(), 3, "{union:?}");
        assert_eq!(sent("top")["packages"], json!(union), "never sug's");
        let mut held = 0;
        for j in &jobs {
            let list = j["payload"]["sysreqs"]["packages"].as_array().unwrap();
            for d in j["payload"]["deps"].as_array().unwrap() {
                let Some((_, text)) = declared.iter().find(|(p, _)| d["package"] == *p) else {
                    continue;
                };
                for need in packages(text) {
                    assert!(list.contains(&json!(need)), "{need}: {j:#}");
                    held += 1;
                }
            }
        }
        assert_eq!(held, 3, "mid needs xml's, top needs xml's and hdr's");
        // What a runner reads (`deny_unknown_fields`).
        let members = |v: &Value| {
            let mut m: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            m.sort();
            m
        };
        for j in &jobs {
            assert_eq!(
                members(&j["payload"]),
                [
                    "cache_key",
                    "cpus",
                    "deps",
                    "image",
                    "image_digest",
                    "linking_to",
                    "r_minor",
                    "source",
                    "sysreqs",
                    "target",
                    "unresolved"
                ]
            );
            assert_eq!(
                members(&j["payload"]["sysreqs"]),
                ["packages", "rules", "rules_version"]
            );
        }
        let fake = FakeEngine::new()
            .needs("xml", &["libxml2-dev"])
            .needs("hdr", &["libudunits2-dev"])
            .needs("sug", &["libcurl4-openssl-dev"])
            .needs("top", &["libuv1-dev"]);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_all(&reg, &runner).await;
        assert_eq!(failures(&reg).await, Vec::<Value>::new());
        for p in ["xml", "hdr", "sug", "plain", "mid", "top"] {
            let k = key(&reg, p).await.unwrap();
            assert_eq!(k.state, BuildState::Built, "{p}");
            let got = &k.provenance.unwrap()["sysreqs"]["packages"];
            assert_eq!(got, &sent(p)["packages"], "{p}");
        }
        reg.stop().await;
    }
}

/// F514, F515 (test T6): what the previous release left (a dependant
/// failed for a library its dependency needs, and one blocked by it) is
/// repaired by the scheduler of this one: no admin call, no publication.
#[tokio::test(flavor = "multi_thread")]
async fn wrongly_failed_builds_repair_themselves() {
    for b in backends() {
        let (reg, _clock, text) = sched::start_text(b, &["4.5"], POLICY, "", None).await;
        reg.state().builds.set_own_requirements_only(true);
        hosted(&reg, REPO).await;
        chain(&reg).await;
        wait_builds(&reg, 60, |j| j.len() == 3).await;
        quiet(&reg).await;
        let fake = FakeEngine::new().needs("xml", &["libxml2-dev"]);
        let (runner, work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_all(&reg, &runner).await;
        let all = failures(&reg).await;
        assert_eq!(all.len(), 2, "{all:#?}");
        let mid = all.iter().find(|f| f["package"] == "mid").unwrap();
        assert_eq!(mid["class"], "system_requirement", "{mid:#}");
        assert_eq!(mid["rule"], "1:missing_header");
        let top = all.iter().find(|f| f["package"] == "top").unwrap();
        assert_eq!(top["blocked_by"]["package"], "mid", "{top:#}");
        let old = key(&reg, "mid").await.unwrap();
        let failure = old.failure.clone().unwrap();
        assert!(
            failure.get("sysreqs").is_none() && failure.get(SYSREQS_EXAMINED).is_none(),
            "as the previous release writes it: {failure}"
        );
        let xml = key(&reg, "xml").await.unwrap();
        drop((runner, work));

        let reg = reg.restart(&text).await;
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_until_built(&reg, &runner, &["mid", "top"]).await;
        run_all(&reg, &runner).await;
        for p in ["mid", "top"] {
            wait_text(
                &reg,
                &format!("{}/PACKAGES", bin_base(REPO, "4.5")),
                30,
                |t| t.contains(&format!("Package: {p}\n")),
            )
            .await;
        }
        assert_eq!(failures(&reg).await, Vec::<Value>::new());
        let store = reg.state().store.clone();
        let kept = store.build_reopens(&old.cache_key).await.unwrap();
        assert_eq!(kept.len(), 1, "{kept:#?}");
        assert_eq!(kept[0].failure["log"], failure["log"]);
        assert_eq!(kept[0].failure["class"], "system_requirement");
        assert_eq!(kept[0].failed_at, old.updated_at);
        let subjects = store.build_subjects(None).await.unwrap();
        let mid = subjects.iter().find(|s| s.package == "mid").unwrap();
        assert_eq!((mid.retries, mid.attempts), (1, 2));
        let jobs = reg.jobs("build").await;
        assert_eq!(jobs.len(), 3, "the same builds: {jobs:#?}");
        assert_eq!(one(&jobs, "mid")["priority"], priority::BUILD);
        assert_eq!(key(&reg, "xml").await.unwrap(), xml, "a built key is left");
        reg.stop().await;
    }
}

/// F515, beyond its text: in a proxy nobody asks for `mid` itself, only for
/// `top`, whose closure it is in: re-planning the failed key's own source
/// alone would plan nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_dependency_nobody_asked_for_is_repaired_for_its_dependant() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("xml", "1.0", "SystemRequirements: libxml2\n");
        up.add_package("mid", "1.0", "Imports: xml\n");
        up.add_package("top", "1.0", "Imports: mid\n");
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        reg.state().builds.set_own_requirements_only(true);
        sched::proxy(&reg, "cran-proxy", &up.url).await;
        let ppm = ppm_path("cran-proxy", "top", "1.0");
        reg.wait_text(&ppm, |_| true).await;
        ua_get(&reg, &ppm).await;
        wait_builds(&reg, 60, |j| {
            ["xml", "mid", "top"].iter().all(|p| of(j, p).len() == 1)
        })
        .await;
        quiet(&reg).await;
        let fake = FakeEngine::new().needs("xml", &["libxml2-dev"]);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_all(&reg, &runner).await;
        assert_eq!(failures(&reg).await.len(), 2);
        // The new release's node takes over.
        reg.state().builds.set_own_requirements_only(false);
        run_until_built(&reg, &runner, &["mid", "top"]).await;
        let jobs = reg.jobs("build").await;
        assert_eq!(one(&jobs, "mid")["priority"], priority::BUILD_ON_DEMAND);
        assert_eq!(failures(&reg).await, Vec::<Value>::new());
        reg.stop().await;
        up.stop();
    }
}

/// F514, F515 (test T7): a package that fails for a reason of its own stays
/// failed, with its triage note, through every sweep.
#[tokio::test(flavor = "multi_thread")]
async fn a_true_failure_is_examined_once_and_left_alone() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        hosted(&reg, REPO).await;
        publish(&reg, REPO, "xml", "1.0", "SystemRequirements: libxml2\n").await;
        publish(&reg, REPO, "broken", "1.0", "Imports: xml\n").await;
        publish(&reg, REPO, "above", "1.0", "Imports: broken\n").await;
        wait_builds(&reg, 60, |j| j.len() == 3).await;
        quiet(&reg).await;
        let fake = FakeEngine::new()
            .needs("xml", &["libxml2-dev"])
            .failing(&["broken"]);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_all(&reg, &runner).await;
        let k = examined(&reg, "broken").await;
        let failure = k.failure.as_ref().unwrap();
        assert_eq!(failure["class"], "compile", "{failure}");
        assert_eq!(failure["sysreqs"]["packages"], json!(["libxml2-dev"]));
        let id = failures(&reg)
            .await
            .iter()
            .find(|f| f["package"] == "broken")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let note = json!({ "note": "known: does not compile" });
        let path = format!("/api/v1/builds/failures/{id}");
        let r = reg.post(&format!("{path}/triage"), note).await;
        assert!(r.status.is_success(), "{}", r.json());
        let (plans, builds) = (reg.jobs("build.plan").await, reg.jobs("build").await);
        sweeps(&reg, 10).await;
        assert_eq!(key(&reg, "broken").await, Some(k), "the key as it was");
        assert_eq!(reg.jobs("build.plan").await, plans, "nothing planned");
        assert_eq!(reg.jobs("build").await, builds, "nothing built");
        let (n, ob) = reg.state().builds.retry_dead().await.unwrap();
        assert_eq!((n, ob), (0, Outbox::new()));
        // F519: a node that does not build the target compares nothing, so
        // it stamps nothing; one that does, does.
        let st = reg.state();
        let cache_key = key(&reg, "broken").await.unwrap().cache_key;
        let id = registry_store::kinds::build_examine_job(&cache_key, "").idempotency_key;
        let job = st.store.job_by_key("build.examine", &id).await.unwrap();
        let job = job.unwrap();
        let mut cfg = st.builds.config().clone();
        cfg.targets.clear();
        let other = Builds::new(st.store.clone(), st.repos.clone(), cfg, st.clock.clone());
        assert_eq!(other.examine(&job).await.unwrap(), Outbox::new());
        let ob = node(&reg).examine(&job).await.unwrap();
        let last = ob.builds.last().unwrap();
        assert!(matches!(last, BuildWrite::Examined { .. }), "{ob:?}");
        let f = reg.admin_get(&path).await.json();
        assert_eq!(f["state"], "triaged", "{f:#}");
        assert_eq!(f["retries"], 0);
        reg.stop().await;
    }
}

/// F514 (test T8): two repositories hold the same source over different
/// closures, so its list changes with whichever is planned; the build
/// always fails. Each list is tried once, whatever is planned after.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_is_built_once_per_list_however_often_it_is_planned() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        let mut decisions = Vec::new();
        for (repo, system) in [("repo-a", "libxml2"), ("repo-b", "libuv")] {
            hosted(&reg, repo).await;
            let field = format!("SystemRequirements: {system}\n");
            publish(&reg, repo, "dep", "1.0", &field).await;
            decisions.push(publish(&reg, repo, "broken", "1.0", "Imports: dep\n").await);
        }
        wait_builds(&reg, 60, |j| {
            of(j, "broken").len() == 1 && of(j, "dep").len() == 2
        })
        .await;
        quiet(&reg).await;
        let fake = FakeEngine::new().failing(&["broken"]);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        let attempts = async || {
            let all = reg.state().store.build_subjects(None).await.unwrap();
            let s = all.iter().find(|s| s.package == "broken").unwrap();
            (s.attempts, s.retries)
        };
        let until = Instant::now() + Duration::from_secs(120);
        while attempts().await.0 < 2 {
            assert!(Instant::now() < until, "the other list was never tried");
            runner.run_once("1s").await.unwrap();
        }
        for _ in 0..5 {
            for d in &decisions {
                let job = replan_job(&reg, d).await;
                let ob = reg.state().builds.plan(&job).await.unwrap();
                commit(&reg, ob).await;
            }
            sweeps(&reg, 1).await;
            run_all(&reg, &runner).await;
        }
        assert_eq!(attempts().await, (2, 1), "one build per list");
        let k = key(&reg, "broken").await.unwrap();
        assert_eq!(k.state, BuildState::Failed);
        let kept = reg.state().store.build_reopens(&k.cache_key).await.unwrap();
        assert_eq!(kept.len(), 1);
        let mut lists: Vec<Value> = vec![
            kept[0].failure["sysreqs"]["packages"].clone(),
            k.failure.unwrap()["sysreqs"]["packages"].clone(),
        ];
        lists.sort_by_key(Value::to_string);
        assert_eq!(lists, [json!(["libuv1-dev"]), json!(["libxml2-dev"])]);
        reg.stop().await;
    }
}

/// F516 (test T9): a new version of a dependency that needs a library more
/// reopens the dependant that failed without it, by its publication alone;
/// one that is built is not built again.
#[tokio::test(flavor = "multi_thread")]
async fn a_dependencys_new_requirement_reopens_its_failed_dependants() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        hosted(&reg, REPO).await;
        let fake = FakeEngine::new().needs("needy", &["libuv1-dev"]);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        // Built before anything needs it, so no plan watches it as unbuilt.
        publish(&reg, REPO, "dep", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 1).await;
        run_until_built(&reg, &runner, &["dep"]).await;
        publish(&reg, REPO, "needy", "1.0", "Imports: dep\n").await;
        publish(&reg, REPO, "fine", "1.0", "Imports: dep\n").await;
        wait_builds(&reg, 60, |j| j.len() == 3).await;
        run_all(&reg, &runner).await;
        let failed = examined(&reg, "needy").await;
        assert_eq!(failed.state, BuildState::Failed);
        let fine = key(&reg, "fine").await.unwrap();
        assert_eq!(fine.state, BuildState::Built);
        let job = one(&reg.jobs("build").await, "fine").clone();
        publish(&reg, REPO, "dep", "2.0", "SystemRequirements: libuv\n").await;
        run_until_built(&reg, &runner, &["needy"]).await;
        run_all(&reg, &runner).await;
        let jobs = reg.jobs("build").await;
        assert_eq!(jobs.len(), 4, "dep 2.0 is the only new build: {jobs:#?}");
        assert_eq!(one(&jobs, "fine"), &job, "never built again");
        assert_eq!(key(&reg, "fine").await, Some(fine));
        assert_eq!(failures(&reg).await, Vec::<Value>::new());
        reg.stop().await;
    }
}

/// F516, the race of a plan that read its sources before a dependency was
/// published and commits after: the publication found no watch, so the
/// plan is queued again, and the next one reads the new version.
#[tokio::test(flavor = "multi_thread")]
async fn a_dependency_published_while_a_failed_key_is_planned_is_not_missed() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        // The registry's own planner writes no watch and examines nothing.
        reg.state().builds.set_own_requirements_only(true);
        hosted(&reg, REPO).await;
        let fake = FakeEngine::new().needs("needy", &["libuv1-dev"]);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        // Built before anything needs it, so no plan watches it as unbuilt.
        publish(&reg, REPO, "dep", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 1).await;
        run_until_built(&reg, &runner, &["dep"]).await;
        let needy = publish(&reg, REPO, "needy", "1.0", "Imports: dep\n").await;
        wait_builds(&reg, 60, |j| j.len() == 2).await;
        run_all(&reg, &runner).await;
        let other = node(&reg);
        let job = replan_job(&reg, &needy).await;
        let store = reg.state().store.clone();
        let again = format!("build.plan:{needy}:replan");
        let ob = other.plan(&job).await.unwrap();
        assert!(ob.jobs.is_empty(), "the same list: left failed: {ob:#?}");
        publish(&reg, REPO, "dep", "2.0", "SystemRequirements: libuv\n").await;
        quiet(&reg).await;
        let queued = store.job_by_key("build.plan", &again).await.unwrap();
        assert!(queued.is_none(), "the publication found no watch");
        commit(&reg, ob).await;
        let queued = store.job_by_key("build.plan", &again).await.unwrap();
        assert!(queued.is_some(), "planned again at once");
        let ob = other.plan(&job).await.unwrap();
        assert!(
            ob.builds
                .iter()
                .any(|w| matches!(w, BuildWrite::Reopen { .. })),
            "{ob:#?}"
        );
        reg.stop().await;
    }
}

/// F517 (test T10): after an upgrade that ships other rules, a failure
/// stamped with the earlier ones is compared once more, and its list (a
/// package renamed since) is new; one stamped with these is not.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_of_the_rules_examines_every_failure_once_more() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        hosted(&reg, REPO).await;
        for p in ["renamed", "current"] {
            publish(&reg, REPO, p, "1.0", "SystemRequirements: libxml2\n").await;
        }
        wait_builds(&reg, 60, |j| j.len() == 2).await;
        quiet(&reg).await;
        let bad = FakeEngine::new().failing(&["renamed", "current"]);
        let (runner, work) = sched::runner(&reg, &bad, &["4.5"]).await;
        run_all(&reg, &runner).await;
        drop((runner, work));
        let stamp = {
            let f = examined(&reg, "current").await.failure.unwrap();
            f[SYSREQS_EXAMINED].as_str().unwrap().to_owned()
        };
        examined(&reg, "renamed").await;
        // Both failed with a name the rules no longer give; `renamed` was
        // examined under the rules that gave it.
        for (p, stamp) in [("current", stamp.as_str()), ("renamed", "2:earlier rules")] {
            use sqlx::Connection;
            let k = key(&reg, p).await.unwrap();
            let mut f = k.failure.unwrap();
            f["sysreqs"]["packages"] = json!(["libxml2-old-dev"]);
            f[SYSREQS_EXAMINED] = json!(stamp);
            let mut db = common::writable_db(&reg).await;
            let n = sqlx::query("UPDATE build_keys SET failure = $1 WHERE cache_key = $2")
                .bind(f.to_string())
                .bind(k.cache_key.clone())
                .execute(&mut db)
                .await
                .unwrap()
                .rows_affected();
            assert_eq!(n, 1);
            // The job that compared it, as that release asked for it.
            let job = registry_store::kinds::build_examine_job(&k.cache_key, stamp);
            let n = sqlx::query("UPDATE jobs SET payload = $1 WHERE idempotency_key = $2")
                .bind(job.payload.to_string())
                .bind(job.idempotency_key)
                .execute(&mut db)
                .await
                .unwrap()
                .rows_affected();
            assert_eq!(n, 1);
            db.close().await.unwrap();
        }
        let current = key(&reg, "current").await;
        let good = FakeEngine::new();
        let (runner, _work) = sched::runner(&reg, &good, &["4.5"]).await;
        run_until_built(&reg, &runner, &["renamed"]).await;
        let jobs = reg.jobs("build").await;
        assert_eq!(
            one(&jobs, "renamed")["payload"]["sysreqs"]["packages"],
            json!(["libxml2-dev"]),
            "the new name only"
        );
        sweeps(&reg, 3).await;
        assert_eq!(key(&reg, "current").await, current, "not examined again");
        reg.stop().await;
    }
}

/// F518 (test T11): nodes of both releases on one store. What an old node
/// planned fails and is repaired by a new one; an old node records the
/// result of a reopened key, built or failed; and a failure it records of
/// the full list (it does not say which) is not tried again.
#[tokio::test(flavor = "multi_thread")]
async fn nodes_of_both_releases_converge() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        let old = |on: bool| reg.state().builds.set_own_requirements_only(on);
        hosted(&reg, REPO).await;
        old(true);
        publish(&reg, REPO, "xml", "1.0", "SystemRequirements: libxml2\n").await;
        publish(&reg, REPO, "mid", "1.0", "Imports: xml\n").await;
        publish(&reg, REPO, "broken", "1.0", "Imports: xml\n").await;
        wait_builds(&reg, 60, |j| j.len() == 3).await;
        quiet(&reg).await;
        let fake = FakeEngine::new()
            .needs("xml", &["libxml2-dev"])
            .failing(&["broken"]);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_all(&reg, &runner).await;
        assert_eq!(failures(&reg).await.len(), 2);
        // A new node schedules: both are queued again with the full list.
        old(false);
        let jobs = wait_builds(&reg, 60, |j| {
            ["mid", "broken"]
                .iter()
                .all(|p| one(j, p)["state"] == "queued")
        })
        .await;
        for p in ["mid", "broken"] {
            assert_eq!(
                one(&jobs, p)["payload"]["sysreqs"]["packages"],
                json!(["libxml2-dev"]),
                "{p}"
            );
        }
        quiet(&reg).await;
        // An old node takes their results.
        old(true);
        run_all(&reg, &runner).await;
        assert_eq!(key(&reg, "mid").await.unwrap().state, BuildState::Built);
        let k = key(&reg, "broken").await.unwrap();
        let failure = k.failure.as_ref().unwrap();
        assert_eq!(failure["class"], "compile");
        assert!(failure.get("sysreqs").is_none(), "{failure}");
        // The new one reads the list from the job, and leaves it.
        old(false);
        examined(&reg, "broken").await;
        sweeps(&reg, 3).await;
        run_all(&reg, &runner).await;
        let all = reg.state().store.build_subjects(None).await.unwrap();
        let s = all.iter().find(|s| s.package == "broken").unwrap();
        assert_eq!((s.attempts, s.retries), (2, 1));
        assert_eq!(key(&reg, "broken").await.unwrap().updated_at, k.updated_at);
        reg.stop().await;
    }
}

/// F515: a failed build of an R minor (or target) no longer configured is
/// neither planned nor stamped: it is examined when it is built again.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_build_not_configured_now_waits_until_it_is() {
    for b in backends() {
        let (reg, _clock, text) = sched::start_text(b, &["4.5"], POLICY, "", None).await;
        let base = text
            .strip_suffix(&build_section(&["4.5"], POLICY))
            .unwrap()
            .to_owned();
        reg.state().builds.set_own_requirements_only(true);
        hosted(&reg, REPO).await;
        publish(&reg, REPO, "xml", "1.0", "SystemRequirements: libxml2\n").await;
        publish(&reg, REPO, "mid", "1.0", "Imports: xml\n").await;
        wait_builds(&reg, 60, |j| j.len() == 2).await;
        quiet(&reg).await;
        let fake = FakeEngine::new().needs("xml", &["libxml2-dev"]);
        let (runner, work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_all(&reg, &runner).await;
        drop((runner, work));
        let failed = key(&reg, "mid").await;
        // The builds of the R minor that is switched off and on.
        let of_minor = async |reg: &Reg| {
            let mut jobs = reg.jobs("build").await;
            jobs.retain(|j| j["payload"]["r_minor"] == "4.5");
            jobs
        };
        let builds = of_minor(&reg).await;
        let reg = reg
            .restart(&format!("{base}{}", build_section(&["4.4"], POLICY)))
            .await;
        sweeps(&reg, 3).await;
        assert_eq!(key(&reg, "mid").await, failed);
        assert_eq!(of_minor(&reg).await, builds, "nothing for {TARGET} 4.5");
        let reg = reg.restart(&text).await;
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_until_built(&reg, &runner, &["mid"]).await;
        reg.stop().await;
    }
}

/// F519 (reviews E1, I1, V1): a new node schedules while the workers are an
/// old one's, which really takes what it knows of. It compares nothing, so
/// nothing counts as compared; once it is gone the failure repairs itself.
#[tokio::test(flavor = "multi_thread")]
async fn what_an_old_nodes_worker_takes_is_not_lost() {
    for b in backends() {
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        reg.state().builds.set_own_requirements_only(true);
        hosted(&reg, REPO).await;
        chain(&reg).await;
        wait_builds(&reg, 60, |j| j.len() == 3).await;
        quiet(&reg).await;
        let fake = FakeEngine::new().needs("xml", &["libxml2-dev"]);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_all(&reg, &runner).await;
        assert_eq!(failures(&reg).await.len(), 2);
        // The registry is the old node: its sweeps and workers. The new one
        // sweeps beside it.
        let new = node(&reg);
        let mut asked = 0;
        for _ in 0..5 {
            let (_, ob) = new.retry_dead().await.unwrap();
            asked += ob.jobs.len();
            commit(&reg, ob).await;
            quiet(&reg).await;
        }
        assert_eq!(key(&reg, "mid").await.unwrap().state, BuildState::Failed);
        // The old node is gone.
        reg.state().builds.set_own_requirements_only(false);
        run_until_built(&reg, &runner, &["mid", "top"]).await;
        assert_eq!(asked, 1, "asked for once, however long the old node runs");
        assert_eq!(failures(&reg).await, Vec::<Value>::new());
        reg.stop().await;
    }
}

/// F519 (review E2): a dependant nothing wants any more, blocked by a build
/// that was reopened and built, is planned again ever more rarely, down to
/// once a day (follow-up review N3); wanted again, it builds.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_build_nothing_wants_is_not_planned_for_ever() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("xml", "1.0", "SystemRequirements: libxml2\n");
        up.add_package("mid", "1.0", "Imports: xml\n");
        up.add_package("top", "1.0", "Imports: mid\n");
        let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        reg.state().builds.set_own_requirements_only(true);
        sched::proxy(&reg, "cran-proxy", &up.url).await;
        let ask = async |p: &str| {
            let ppm = ppm_path("cran-proxy", p, "1.0");
            reg.wait_text(&ppm, |_| true).await;
            ua_get(&reg, &ppm).await;
        };
        ask("mid").await;
        ask("top").await;
        wait_builds(&reg, 60, |j| {
            ["xml", "mid", "top"].iter().all(|p| of(j, p).len() == 1)
        })
        .await;
        quiet(&reg).await;
        let fake = FakeEngine::new().needs("xml", &["libxml2-dev"]);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        run_all(&reg, &runner).await;
        assert_eq!(failures(&reg).await.len(), 2);
        let forget = async || {
            use sqlx::Connection;
            let mut db = common::writable_db(&reg).await;
            sqlx::query("DELETE FROM build_requests WHERE package = 'top'")
                .execute(&mut db)
                .await
                .unwrap();
            db.close().await.unwrap();
        };
        forget().await;
        reg.state().builds.set_own_requirements_only(false);
        run_until_built(&reg, &runner, &["mid"]).await;
        quiet(&reg).await;
        let top = async || one(&reg.jobs("build").await, "top").clone();
        let dead = top().await;
        assert_eq!(dead["state"], "dead", "{dead}");
        // Two days of sweeps, five minutes apart, beside the registry's own.
        let st = reg.state();
        let at = st.clock.now();
        let clock = std::sync::Arc::new(registry_types::time::OffsetClock::at(at));
        let cfg = st.builds.config().clone();
        let later = Builds::new(st.store.clone(), st.repos.clone(), cfg, clock.clone());
        let mut replans = Vec::new();
        for i in 1..=576 {
            clock.set(at + i * 300_000);
            let (_, mut ob) = later.retry_dead().await.unwrap();
            if !ob.jobs.is_empty() {
                replans.push(i);
                let now = clock.now();
                // Counted, not run: the registry's own clock is not there
                // yet, and its re-plan showed that nothing wants it.
                ob.jobs.clear();
                registry_store::LifecycleRepo::write_outbox(&st.store, ob, now)
                    .await
                    .unwrap();
            }
        }
        let (backing_off, daily): (Vec<i64>, Vec<i64>) = replans.iter().partition(|i| **i < 144);
        assert_eq!(daily.len(), 1, "one more in these two days: {replans:?}");
        assert!(backing_off.len() <= 8, "{replans:?}");
        quiet(&reg).await;
        let now = top().await;
        assert_eq!(now["result"]["replans"], 9, "{now}");
        assert_eq!(now["finished_at"], dead["finished_at"], "the same failure");
        // Wanted again (by its request; the day's demand was recorded).
        let mut ob = Outbox::new();
        let repo = replan_job(&reg, &top_decision(&reg).await).await.repo_id;
        ob.build(BuildWrite::Request(registry_store::BuildRequest {
            repo: repo.unwrap(),
            package: "top".into(),
            version: "1.0".into(),
            target: TARGET.into(),
            r_minor: "4.5".into(),
            tier: "on_demand".into(),
        }));
        ob.job(registry_store::kinds::build_requested_job(
            repo.unwrap(),
            Some("top"),
        ));
        commit(&reg, ob).await;
        run_until_built(&reg, &runner, &["top"]).await;
        reg.stop().await;
        up.stop();
    }
}

/// The decision of `top`'s source in the proxy.
async fn top_decision(reg: &Reg) -> String {
    let files = reg.files("cran-proxy", "top").await;
    let source = files
        .iter()
        .find(|f| f["artifact"]["filename"] == "top_1.0.tar.gz")
        .unwrap();
    source["id"].as_str().unwrap().to_owned()
}

/// F515, F519 (reviews V2, E3, E8): at most 100 failed keys wait to be
/// examined at once; those whose job went dead leave the page to the
/// others, and come back after `retry_after`.
#[tokio::test(flavor = "multi_thread")]
async fn examinations_are_bounded_and_dead_ones_come_back() {
    for b in backends() {
        let (reg, reg_clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        // Its own sweeps and workers leave them to the nodes of this test.
        reg.state().builds.set_own_requirements_only(true);
        let store = reg.state().store.clone();
        let image = common::build::image("4.5").rsplit_once('@').unwrap().1;
        let source = |i: usize| registry_types::Digest::from_bytes([u8::try_from(i).unwrap(); 32]);
        // What the configuration builds: the scope sweep cancels the rest.
        let capability = registry_worker_kit::build::capability(TARGET, "4.5", image);
        let mut ob = Outbox::new();
        for i in 0..150 {
            let k = format!("build:bounded:{i:03}");
            let payload = json!({ "source": { "package": format!("p{i}"), "version": "1.0" },
                "target": TARGET, "r_minor": "4.5", "sysreqs": { "packages": [] } });
            ob.job(registry_store::kinds::build_job(
                &k,
                source(i),
                "bounded",
                &capability,
                payload.clone(),
                60_000,
                priority::BUILD,
                false,
            ));
            ob.build(BuildWrite::Wait {
                cache_key: k,
                deps: vec![],
                payload,
            });
        }
        commit(&reg, ob).await;
        // The scheduler's own sweep may come here at any moment; it does.
        registry_server::scheduler::apply_build_scope(&reg.state()).await;
        let now = reg.state().clock.now();
        let q = registry_store::LeaseQuery {
            kinds: vec!["build".into()],
            capabilities: vec![capability.clone()],
            max: 150,
            holder: "test".into(),
            ttl: 600_000,
            pools: None,
            cap: None,
        };
        let jobs = store.lease_jobs(&q, now).await.unwrap();
        assert_eq!(jobs.len(), 150);
        for j in &jobs {
            let k = BuildKey {
                cache_key: j.idempotency_key.clone(),
                source_digest: j.subject_digest.unwrap(),
                package: j.payload["source"]["package"].as_str().unwrap().into(),
                version: "1.0".into(),
                target: TARGET.into(),
                r_minor: "4.5".into(),
                image_digest: image.into(),
                state: BuildState::Failed,
                binary: None,
                provenance: None,
                failure: Some(json!({ "class": "compile", "message": "x" })),
                job_id: Some(j.id),
                created_at: now,
                updated_at: now,
            };
            store
                .record_build_key(&k, j.fencing, Outbox::new(), now)
                .await
                .unwrap();
        }
        let other = node(&reg);
        let (_, ob) = other.retry_dead().await.unwrap();
        assert_eq!(ob, Outbox::new(), "none while its job is leased");
        for j in &jobs {
            let (key, ob) = (&j.idempotency_key, Outbox::new());
            store
                .complete_job(j.id, j.fencing, key, None, ob, now)
                .await
                .unwrap();
        }
        let asked = async |node: &Builds<SqlStore>| {
            let (retried, ob) = node.retry_dead().await.unwrap();
            assert_eq!((retried, &ob.builds), (0, &vec![]));
            let mut keys = std::collections::BTreeSet::new();
            for j in &ob.jobs {
                assert_eq!(j.kind, "build.examine", "no older node leases it");
                keys.insert(j.payload["cache_key"].as_str().unwrap().to_owned());
            }
            assert_eq!(keys.len(), ob.jobs.len(), "one job a key");
            (keys, ob)
        };
        let (first, ob) = asked(&other).await;
        assert_eq!(first.len(), 100);
        commit(&reg, ob).await;
        assert!(asked(&other).await.0.is_empty(), "100 wait already");
        // They all go dead.
        {
            use sqlx::Connection;
            let mut db = common::writable_db(&reg).await;
            let n = sqlx::query(
                "UPDATE jobs SET state = 'dead', finished_at = $1, lease_holder = NULL,
                    lease_expires_at = NULL WHERE kind = 'build.examine'",
            )
            .bind(reg_clock.now())
            .execute(&mut db)
            .await
            .unwrap()
            .rows_affected();
            assert_eq!(n, 100);
            db.close().await.unwrap();
        }
        let (rest, _) = asked(&other).await;
        assert_eq!(rest.len(), 50, "the others go on");
        assert!(first.is_disjoint(&rest));
        // After the default `retry_after` (1 h) they are asked for again,
        // and the registry, of the new release now, examines every one:
        // nothing published wants them, so they stay failed.
        reg.state().builds.set_own_requirements_only(false);
        reg_clock.set(reg_clock.now() + 2 * 3_600_000);
        let until = Instant::now() + Duration::from_secs(120);
        loop {
            sweeps(&reg, 1).await;
            let all = store.build_examinations().await.unwrap();
            let done = all
                .iter()
                .filter(|a| a.state == registry_types::JobState::Done)
                .count();
            if done == 150 {
                break;
            }
            assert!(Instant::now() < until, "{done} of 150 examined");
        }
        assert!(asked(&other).await.0.is_empty(), "each once");
        // Follow-up review N2: no plan met them, so none counts as
        // compared. Their jobs ended, not dead: they are asked for again a
        // day later, not after `retry_after` (re-check R1).
        let all = store.build_subjects(None).await.unwrap();
        let stamped = |s: &registry_store::BuildSubject| {
            s.key_failure.as_ref().unwrap()[SYSREQS_EXAMINED].is_string()
        };
        assert!(!all.iter().any(stamped));
        reg.state().builds.set_own_requirements_only(true);
        reg_clock.set(reg_clock.now() + 2 * 3_600_000);
        assert!(asked(&other).await.0.is_empty(), "within the day");
        reg_clock.set(reg_clock.now() + 23 * 3_600_000);
        assert_eq!(asked(&other).await.0.len(), 100);
        reg.stop().await;
    }
}

/// Follow-up review N2: a failed build that cannot be planned when it is
/// examined (a dependency yanked; its repository read-only) was not
/// compared. It does not count as compared: it is asked for again, and
/// repaired once it can be planned.
#[tokio::test(flavor = "multi_thread")]
async fn a_failure_no_plan_met_is_not_taken_as_compared() {
    for b in backends() {
        for yanked in [true, false] {
            let (reg, clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
            reg.state().builds.set_own_requirements_only(true);
            hosted(&reg, REPO).await;
            let xml = publish(&reg, REPO, "xml", "1.0", "SystemRequirements: libxml2\n").await;
            publish(&reg, REPO, "mid", "1.0", "Imports: xml\n").await;
            wait_builds(&reg, 60, |j| j.len() == 2).await;
            quiet(&reg).await;
            let fake = FakeEngine::new().needs("xml", &["libxml2-dev"]);
            let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
            run_all(&reg, &runner).await;
            assert_eq!(failures(&reg).await.len(), 1);
            let block = async |on: bool| {
                if yanked {
                    let t = if on { "yank" } else { "unyank" };
                    let r = reg.transition(&xml, t).await;
                    assert!(r.status.is_success(), "{}", r.json());
                } else {
                    let path = format!("/api/v1/orgs/default/repos/{REPO}");
                    let revision = reg.admin_get(&path).await.json()["revision"].clone();
                    let state = if on { "read_only" } else { "active" };
                    let body = json!({ "state": state, "revision": revision });
                    let r = reg.send_patch(&path, body).await;
                    assert!(r.status.is_success(), "{}", r.json());
                }
            };
            block(true).await;
            reg.state().builds.set_own_requirements_only(false);
            let store = reg.state().store.clone();
            let until = Instant::now() + Duration::from_secs(60);
            loop {
                sweeps(&reg, 1).await;
                let jobs = store.build_examinations().await.unwrap();
                if jobs
                    .iter()
                    .any(|j| j.state == registry_types::JobState::Done)
                {
                    break;
                }
                assert!(Instant::now() < until, "never examined");
            }
            let failed = key(&reg, "mid").await.unwrap();
            assert_eq!(failed.state, BuildState::Failed);
            assert_eq!(
                failed.failure.unwrap()[SYSREQS_EXAMINED],
                Value::Null,
                "{b:?} yanked: {yanked}: nothing was compared"
            );
            block(false).await;
            clock.set(clock.now() + 25 * 3_600_000);
            run_until_built(&reg, &runner, &["mid"]).await;
            drop(store);
            reg.stop().await;
        }
    }
}

/// Follow-up review N1: a compared failure watches its dependencies. After a
/// rollback a node of the earlier release handles a dependency's new
/// version: it takes the watch away and compares nothing. The build is
/// compared again within a day of the upgrade, and repaired.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_requirement_an_old_node_handled_is_found_within_a_day() {
    for b in backends() {
        let (reg, clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
        hosted(&reg, REPO).await;
        let fake = FakeEngine::new().needs("needy", &["libuv1-dev"]);
        let (runner, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        // Built before anything needs it, so no plan watches it as unbuilt.
        publish(&reg, REPO, "dep", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 1).await;
        run_until_built(&reg, &runner, &["dep"]).await;
        let needy = publish(&reg, REPO, "needy", "1.0", "Imports: dep\n").await;
        wait_builds(&reg, 60, |j| j.len() == 2).await;
        run_all(&reg, &runner).await;
        let compared = examined(&reg, "needy").await;
        let store = reg.state().store.clone();
        let repo = replan_job(&reg, &needy).await.repo_id.unwrap();
        assert_eq!(store.build_watches(repo, "dep").await.unwrap().len(), 1);

        reg.state().builds.set_own_requirements_only(true);
        publish(&reg, REPO, "dep", "2.0", "SystemRequirements: libuv\n").await;
        quiet(&reg).await;
        assert!(store.build_watches(repo, "dep").await.unwrap().is_empty());
        reg.state().builds.set_own_requirements_only(false);
        sweeps(&reg, 3).await;
        assert_eq!(key(&reg, "needy").await.unwrap(), compared, "not yet");
        clock.set(clock.now() + 25 * 3_600_000);
        run_until_built(&reg, &runner, &["needy"]).await;
        drop(store);
        reg.stop().await;
    }
}

/// The build job of `package` `version`.
async fn build_of(reg: &Reg, package: &str, version: &str) -> registry_store::Job {
    let st = reg.state();
    let mut jobs = st
        .store
        .list_jobs(None, Some("build"), None, 100)
        .await
        .unwrap();
    jobs.retain(|j| {
        let s = &j.payload["source"];
        s["package"] == package && s["version"] == version
    });
    assert_eq!(jobs.len(), 1, "{package} {version}: {jobs:#?}");
    jobs.remove(0)
}

async fn sql(reg: &Reg, sql: &'static str, key: &str) {
    use sqlx::Connection;
    let mut db = common::writable_db(reg).await;
    sqlx::query(sql)
        .bind(key.to_owned())
        .execute(&mut db)
        .await
        .unwrap();
    db.close().await.unwrap();
}

const TO_BACKLOG: &str =
    "UPDATE jobs SET priority = 63 WHERE kind = 'build' AND idempotency_key = $1";

/// The build of `package` 2.0 dies as one whose runner is killed does.
async fn dies(reg: &Reg, package: &str) {
    let st = reg.state();
    let id = build_of(reg, package, "2.0").await;
    let q = registry_store::LeaseQuery {
        kinds: vec!["build".into()],
        capabilities: id.capabilities_required.clone(),
        max: 1,
        holder: "test".into(),
        ttl: 600_000,
        pools: None,
        cap: None,
    };
    let j = st
        .store
        .lease_jobs(&q, st.clock.now())
        .await
        .unwrap()
        .remove(0);
    assert_eq!(j.id, id.id);
    let now = st.clock.now();
    st.store
        .kill_job(j.id, j.fencing, "oom", now)
        .await
        .unwrap();
}

/// `needy` 1.0, which imports `dep`, failed for want of libuv, and `dep` 2.0
/// (which names `needs`, and imports `low` 2.0) was published by a node of
/// the earlier release: planned, not built, and nothing compared.
async fn needy_and_a_new_dep(
    b: common::Backend,
    needs: &str,
) -> (Reg, std::sync::Arc<Runner>, tempfile::TempDir) {
    let (reg, _clock) = sched::start(b, &["4.5"], POLICY, "", None).await;
    reg.state().builds.set_own_requirements_only(true);
    hosted(&reg, REPO).await;
    let fake = FakeEngine::new().needs("needy", &["libuv1-dev"]);
    let (runner, work) = sched::runner(&reg, &fake, &["4.5"]).await;
    publish(&reg, REPO, "low", "1.0", "").await;
    publish(&reg, REPO, "dep", "1.0", "Imports: low\n").await;
    wait_builds(&reg, 60, |j| j.len() == 2).await;
    run_until_built(&reg, &runner, &["low", "dep"]).await;
    publish(&reg, REPO, "needy", "1.0", "Imports: dep\n").await;
    wait_builds(&reg, 60, |j| j.len() == 3).await;
    run_all(&reg, &runner).await;
    assert_eq!(key(&reg, "needy").await.unwrap().state, BuildState::Failed);
    publish(&reg, REPO, "low", "2.0", "").await;
    quiet(&reg).await;
    let extra = format!("Imports: low\n{needs}");
    publish(&reg, REPO, "dep", "2.0", &extra).await;
    wait_builds(&reg, 60, |j| j.len() == 5).await;
    quiet(&reg).await;
    (reg, runner, work)
}

/// The daily comparison of `needy`, by a node of this release.
async fn compare_needy(reg: &Reg) -> Outbox {
    let k = key(reg, "needy").await.unwrap();
    let files = reg.files(REPO, "needy").await;
    let mut job = replan_job(reg, files[0]["id"].as_str().unwrap()).await;
    job.payload = json!({ "cache_key": k.cache_key });
    let ob = node(reg).examine(&job).await.unwrap();
    commit(reg, ob.clone()).await;
    ob
}

/// Re-check B2: a comparison that leaves its key failed changes no other
/// build. One waiting in the scope pass's band stays in it (the daily
/// budget holds that back), and one dead for infrastructure keeps to its
/// own retries, however many failed packages install it. The dependencies
/// are still watched.
#[tokio::test(flavor = "multi_thread")]
async fn a_comparison_changes_no_other_build() {
    for b in backends() {
        let (reg, _runner, _work) = needy_and_a_new_dep(b, "").await;
        let failed = key(&reg, "needy").await.unwrap();
        let dep = build_of(&reg, "dep", "2.0").await;
        sql(&reg, TO_BACKLOG, &dep.idempotency_key).await;
        let low = build_of(&reg, "low", "2.0").await;
        let dep = build_of(&reg, "dep", "2.0").await;
        assert_eq!(
            (dep.priority, dep.state),
            (63, registry_types::JobState::Queued)
        );
        let ob = compare_needy(&reg).await;
        assert_eq!(build_of(&reg, "dep", "2.0").await, dep, "{b:?}: its band");
        assert_eq!(build_of(&reg, "low", "2.0").await, low, "{b:?}");
        assert!(ob.jobs.iter().all(|j| j.kind != "build"), "{ob:#?}");
        let watched = |p: &str| {
            let on = |w: &BuildWrite| matches!(w, BuildWrite::WatchSince { package, .. } if package == p);
            ob.builds.iter().any(on)
        };
        assert!(watched("dep") && watched("low"), "{ob:#?}");

        dies(&reg, "low").await;
        let low = build_of(&reg, "low", "2.0").await;
        assert_eq!(low.state, registry_types::JobState::Dead);
        compare_needy(&reg).await;
        assert_eq!(
            build_of(&reg, "low", "2.0").await,
            low,
            "{b:?}: its retries"
        );
        let now = key(&reg, "needy").await.unwrap();
        assert_eq!(
            (now.state, now.updated_at),
            (failed.state, failed.updated_at)
        );
        reg.stop().await;
    }
}

/// Re-check B2, the reopening: the build a comparison reopens waits for its
/// dependencies as they are. One that waits in the backlog's band is not
/// raised; one dead for infrastructure is left to its own retries; what is
/// blocked by a build that goes on, or was never planned, is planned. What
/// failed in the backlog's band is built again in it.
#[tokio::test(flavor = "multi_thread")]
async fn a_reopened_build_does_not_push_what_it_waits_for() {
    use registry_types::JobState::{Dead, Queued};
    for b in backends() {
        let needs = "SystemRequirements: libuv\n";
        // Queued in the backlog, and `needy` itself a build of it.
        let (reg, runner, _work) = needy_and_a_new_dep(b, needs).await;
        for (p, v) in [("low", "2.0"), ("dep", "2.0"), ("needy", "1.0")] {
            let k = build_of(&reg, p, v).await.idempotency_key;
            sql(&reg, TO_BACKLOG, &k).await;
        }
        let low = build_of(&reg, "low", "2.0").await;
        compare_needy(&reg).await;
        assert_eq!(build_of(&reg, "low", "2.0").await, low, "{b:?}");
        assert_eq!(build_of(&reg, "dep", "2.0").await.priority, 63, "{b:?}");
        let needy = build_of(&reg, "needy", "1.0").await;
        assert_eq!((needy.state, needy.priority), (Queued, 63), "{b:?}");
        run_until_built(&reg, &runner, &["needy"]).await;
        reg.stop().await;

        // Dead for infrastructure: not queued by this; `needy` is blocked by
        // it, and goes on after its retry.
        let (reg, _runner, _work) = needy_and_a_new_dep(b, needs).await;
        dies(&reg, "low").await;
        let low = build_of(&reg, "low", "2.0").await;
        assert_eq!(build_of(&reg, "dep", "2.0").await.state, Dead, "blocked");
        compare_needy(&reg).await;
        assert!(key(&reg, "needy").await.is_none(), "{b:?}: reopened");
        assert_eq!(
            build_of(&reg, "low", "2.0").await,
            low,
            "{b:?}: its retries"
        );
        let needy = build_of(&reg, "needy", "1.0").await;
        assert_eq!(needy.state, Dead, "{b:?}: {needy:?}");
        assert!(needy.last_error.unwrap().starts_with("build.blocked_by"));
        reg.stop().await;

        // Retried by its own sweep: `dep`, blocked by it, is planned again
        // with `needy`.
        let (reg, runner, _work) = needy_and_a_new_dep(b, needs).await;
        dies(&reg, "low").await;
        let low = build_of(&reg, "low", "2.0").await;
        let st = reg.state();
        let (at, now) = (low.finished_at.unwrap(), st.clock.now());
        assert!(st.store.retry_dead_build(low.id, at, now).await.unwrap());
        compare_needy(&reg).await;
        for (p, v) in [("dep", "2.0"), ("needy", "1.0")] {
            assert_eq!(build_of(&reg, p, v).await.state, Queued, "{b:?} {p}");
        }
        let needy = build_of(&reg, "needy", "1.0").await;
        assert_eq!(needy.priority, priority::BUILD, "the band of what wants it");
        drop(st);
        run_until_built(&reg, &runner, &["needy"]).await;
        reg.stop().await;

        // Never planned.
        let (reg, runner, _work) = needy_and_a_new_dep(b, needs).await;
        let k = build_of(&reg, "dep", "2.0").await.idempotency_key;
        sql(&reg, "DELETE FROM build_waits WHERE cache_key = $1", &k).await;
        sql(&reg, "DELETE FROM build_subjects WHERE cache_key = $1", &k).await;
        sql(
            &reg,
            "DELETE FROM jobs WHERE kind = 'build' AND idempotency_key = $1",
            &k,
        )
        .await;
        compare_needy(&reg).await;
        assert_eq!(build_of(&reg, "dep", "2.0").await.state, Queued, "{b:?}");
        run_until_built(&reg, &runner, &["needy"]).await;
        reg.stop().await;
    }
}

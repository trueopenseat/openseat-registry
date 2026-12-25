//! E06 story 6.5 crit 3 (R5): the opt-in full sweep, scope 6.6 (tests 18 to
//! 22 of the story's list). Without `sweep` in `[build] policy` nothing is
//! asked for or queued; with it every package a CRAN proxy's upstream lists
//! gets a build on each enabled target for each R minor in the window, once
//! a UTC day looked for, after everything else, inside the daily budget,
//! and never where a build, a failure or an import already answers.

#![cfg(feature = "test-fixtures")]

mod common;

use common::cran_upstream::CranUpstream;
use common::import_upstream::{ImportUpstream, r_universe_dir};
use common::sched::{self, hosted, of, one, ppm_path, publish, quiet, ua_get, wait_builds};
use common::{Backend, Reg, backends};
use registry_build::sweep::SweepState;
use registry_runner::fake::FakeEngine;
use registry_types::event::priority;
use registry_types::time::{Clock, OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// One target for R 4.5, and nothing ranked: a day's ranking fetches too.
const ON: &str = "policy = [\"hosted\", \"on_demand\", \"sweep\"]\ndaily_cpu_hours = 100";
const OFF: &str = "policy = [\"hosted\", \"on_demand\"]\ndaily_cpu_hours = 100";

/// How long something that must come may take on a busy machine.
const WAIT: Duration = Duration::from_secs(300);

const ARM: &str = "ubuntu-24.04-arm64";

fn t0() -> i64 {
    parse_utc_date("2030-03-01").unwrap() + 10 * 3_600_000
}

/// A registry with the proxy `cran` of `up`, on `day0` of the sweep.
async fn start(b: Backend, build: &str, up: &CranUpstream) -> (Reg, Arc<OffsetClock>, String) {
    // Leases that outlast a slow machine: some tests hold them by hand.
    let section = common::build::build_section(&["4.5"], build);
    let (reg, clock, text) = sched::start_leases(b, &section, Some(t0()), "30m").await;
    sched::proxy(&reg, "cran", &up.url).await;
    (reg, clock, text)
}

/// The proxy's sweep job, if it has one.
async fn sweep_job(reg: &Reg) -> Option<Value> {
    let jobs = reg.jobs("build.full_sweep").await;
    assert!(jobs.len() <= 1, "one job a proxy: {jobs:#?}");
    jobs.into_iter().next()
}

/// One of the scheduler's passes, now: its own come once a minute.
async fn tick(reg: &Reg) {
    let state = reg.state();
    // Fenced out while this process is not the scheduler yet.
    let _ = registry_server::scheduler::housekeeping(&state, true).await;
}

/// Waits until the walk of `day` is over; its state.
async fn walked(reg: &Reg, day: &str) -> SweepState {
    let end = Instant::now() + WAIT;
    loop {
        let job = sweep_job(reg).await;
        if let Some(s) = job
            .as_ref()
            .and_then(|j| SweepState::of(Some(&j["result"])))
            && s.day == day
            && s.complete
        {
            quiet(reg).await;
            return s;
        }
        assert!(Instant::now() < end, "no walk of {day}: {job:#?}");
        tick(reg).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Sets the clock to ten o'clock on `day` and waits for that day's walk.
async fn next_day(reg: &Reg, clock: &OffsetClock, day: &str) -> SweepState {
    clock.set(parse_utc_date(day).unwrap() + 10 * 3_600_000);
    walked(reg, day).await
}

/// Several housekeeping passes, and what they queue done.
async fn several_ticks(reg: &Reg) {
    for _ in 0..3 {
        tick(reg).await;
        quiet(reg).await;
    }
}

fn names(jobs: &[Value]) -> BTreeSet<String> {
    jobs.iter()
        .map(|j| {
            let p = j["payload"]["source"]["package"].as_str().unwrap();
            p.to_owned()
        })
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

fn cancelled(j: &Value) -> bool {
    j["state"] == "dead"
        && j["last_error"]
            .as_str()
            .is_some_and(|e| e.starts_with("build.out_of_scope"))
}

/// Test 18: without `sweep`, the proxy's index read and several passes on,
/// no sweep job exists, nothing was fetched and nothing is built.
#[tokio::test(flavor = "multi_thread")]
async fn without_sweep_nothing_is_swept() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("aone", "1.0", "");
        let (reg, clock, _) = start(b, OFF, &up).await;
        let path = "/default/cran/src/contrib/PACKAGES";
        reg.wait_text(path, |t| t.contains("Package: aone")).await;
        several_ticks(&reg).await;
        clock.set(t0() + sched::DAY_MS);
        several_ticks(&reg).await;
        assert!(sweep_job(&reg).await.is_none());
        assert!(reg.jobs("build").await.is_empty());
        reg.stop().await;
        up.stop();
    }
}

/// Test 19: with `sweep`, day by day. The first walk asks for every listed
/// package's current file, once each and nothing else of the upstream; the
/// next wants each one's build in the last band. A package that is built,
/// failed or served by an import is not queued again on any later day.
#[tokio::test(flavor = "multi_thread")]
async fn every_listed_package_without_a_binary_is_wanted_once() {
    for b in backends() {
        let up = CranUpstream::start().await;
        let ru = ImportUpstream::start().await;
        up.add_package("good", "0.9", "");
        up.add_package("good", "1.0", "");
        up.add_package("badpkg", "1.0", "");
        up.add_package("aonly", "1.0", "Imports: zdep\n");
        up.add_package("zdep", "1.0", "");
        up.add_package("served", "1.0", "");
        ru.add_binary(&r_universe_dir("4.5"), "served", "1.0", "4.5.1");
        let (reg, clock, _) = start(b, ON, &up).await;
        let first = walked(&reg, "2030-03-01").await;
        assert_eq!((first.looked, first.fetched, first.queued), (5, 5, 0));
        assert!(reg.jobs("build").await.is_empty(), "nothing held yet");
        // The upstream was asked for its index and each current file, once.
        for p in ["good", "badpkg", "aonly", "zdep", "served"] {
            assert_eq!(up.file_hits(p), 1, "{p}: {:?}", up.paths());
        }
        assert!(
            !up.paths().iter().any(|p| p.contains("good_0.9")),
            "only the listed version: {:?}",
            up.paths()
        );
        // An import serves one of them before the walk that would want it.
        enable_import(&reg, &ru.url).await;

        let second = next_day(&reg, &clock, "2030-03-02").await;
        assert_eq!((second.fetched, second.queued), (0, 4), "{second:?}");
        let jobs = reg.jobs("build").await;
        assert_eq!(names(&jobs), set(&["good", "badpkg", "aonly", "zdep"]));
        for j in &jobs {
            assert_eq!(j["priority"], priority::BUILD_SWEEP, "{j}");
        }
        assert_eq!(one(&jobs, "good")["payload"]["source"]["version"], "1.0");
        assert!(sched::parked(one(&jobs, "aonly")), "its dependency first");

        let fake = FakeEngine::new().failing(&["badpkg"]);
        let (r, _work) = sched::runner(&reg, &fake, &["4.5"]).await;
        let mut ran = BTreeSet::new();
        for _ in 0..4 {
            ran.extend(sched::run_one(&reg, &r).await);
        }
        assert_eq!(ran, set(&["good", "badpkg", "aonly", "zdep"]));
        quiet(&reg).await;
        let attempts =
            |jobs: &[Value]| -> i64 { jobs.iter().map(|j| j["attempts"].as_i64().unwrap()).sum() };
        assert_eq!(attempts(&reg.jobs("build").await), 4);

        // Two days on: a new version and a package gone from the upstream.
        up.add_package("good", "1.1", "");
        up.add_package("late", "1.0", "");
        // The walk of one of the next days is the first after the proxy's
        // own sync of the changed index; it asks for the files, and the day
        // after wants their builds. Two walks more change nothing.
        let mut since = 0;
        let mut day = 3;
        while since < 3 {
            next_day(&reg, &clock, &format!("2030-03-{day:02}")).await;
            assert!(day < 20, "the new files were never wanted");
            let jobs = reg.jobs("build").await;
            let late = of(&jobs, "late").len() + of(&jobs, "good").len() == 3;
            since += u32::from(late);
            day += 1;
        }
        let jobs = reg.jobs("build").await;
        let open: Vec<&Value> = jobs.iter().filter(|j| j["state"] == "queued").collect();
        let wanted: BTreeSet<(String, String)> = open
            .iter()
            .map(|j| {
                let s = &j["payload"]["source"];
                (
                    s["package"].as_str().unwrap().to_owned(),
                    s["version"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            wanted,
            BTreeSet::from([
                ("good".to_owned(), "1.1".to_owned()),
                ("late".to_owned(), "1.0".to_owned())
            ]),
            "built, failed and imported ones do not come round: {jobs:#?}"
        );
        assert_eq!(attempts(&jobs), 4, "no failed build ran again");
        for p in ["badpkg", "aonly", "zdep", "served", "late"] {
            assert_eq!(up.file_hits(p), 1, "{p}");
        }
        reg.stop().await;
        up.stop();
    }
}

/// Saves r-universe at `url` as an import source (its legal review and
/// terms check taken as passed), and imports now.
async fn enable_import(reg: &Reg, url: &str) {
    reg.state()
        .builds
        .test_set_legal_review("r-universe", Some("passed"));
    let path = "/api/v1/builds/import-sources/ru";
    let put = async |enabled: bool| {
        let body = json!({ "kind": "r-universe", "url": url, "enabled": enabled });
        let headers = [("content-type", "application/json")];
        let r = reg
            .put(path, serde_json::to_vec(&body).unwrap(), &headers)
            .await;
        assert!(r.status.is_success(), "{}", r.json());
    };
    put(false).await;
    let r = reg
        .post(
            &format!("{path}/terms-check"),
            json!({ "outcome": "passed", "reference": "LEGAL-ru",
                    "kind": "r-universe", "url": url }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    put(true).await;
    let r = reg.post("/api/v1/builds/imports", json!({})).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
    let end = Instant::now() + WAIT;
    loop {
        let files = reg.files("cran", "served").await;
        if files.iter().any(|f| {
            let name = f["artifact"]["filename"].as_str().unwrap_or("");
            name.contains("/imported/") && f["state"] == "published"
        }) {
            break;
        }
        assert!(Instant::now() < end, "never imported: {files:#?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    quiet(reg).await;
}

/// The packages of `reg`'s next leases, up to `max` at once, by the API a
/// runner uses.
async fn lease(reg: &Reg, max: u32) -> Vec<Value> {
    use common::build::{TARGET, image};
    let digest = image("4.5").rsplit_once('@').unwrap().1;
    let r = reg
        .post(
            "/api/v1/jobs/lease",
            json!({
                "kinds": ["build"],
                "capabilities": [registry_worker_kit::build::capability(TARGET, "4.5", digest)],
                "max": max,
                "wait": "1s",
                "worker": "sweep-test",
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    r.json()["jobs"].as_array().unwrap().clone()
}

async fn end(reg: &Reg, j: &Value) {
    let r = reg
        .post(
            &format!("/api/v1/jobs/{}/result", j["id"].as_str().unwrap()),
            json!({
                "fencing": j["fencing"],
                "idempotency_key": j["idempotency_key"],
                "outcome": "cancelled",
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
}

/// Test 20: new publications, on-demand builds and the sweep, in that
/// order. The sweep never takes the last build slot; past three quarters of
/// the day's budget it stops, past all of it ranked work does too, and
/// hosted and on-demand builds go on. What another tier wants of the
/// sweep's builds moves to that tier's band.
#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_runs_last_and_leaves_room() {
    for b in backends() {
        let up = CranUpstream::start().await;
        for p in ["s1", "s2", "s3", "s4", "wanted"] {
            up.add_package(p, "1.0", "");
        }
        // 1,000 CPU-seconds a day on one CPU a build, two at once.
        let build = "policy = [\"hosted\", \"on_demand\", \"sweep\"]\nmax_concurrent = 2\ncpus = 1\ndaily_cpu_hours = 0.2777778";
        let (reg, clock, _) = start(b, build, &up).await;
        hosted(&reg, "internal-r").await;
        walked(&reg, "2030-03-01").await;
        next_day(&reg, &clock, "2030-03-02").await;
        let jobs = reg.jobs("build").await;
        assert_eq!(jobs.len(), 5);
        // On demand lifts one above the sweep.
        let ppm = ppm_path("cran", "wanted", "1.0");
        reg.wait_text(&ppm, |_| true).await;
        assert_eq!(
            ua_get(&reg, &ppm).await.header("x-package-type"),
            Some("source")
        );
        wait_builds(&reg, 30, |j| {
            one(j, "wanted")["priority"] == priority::BUILD_ON_DEMAND
        })
        .await;
        publish(&reg, "internal-r", "mine", "1.0", "").await;
        wait_builds(&reg, 30, |j| of(j, "mine").len() == 1).await;
        quiet(&reg).await;

        let first = lease(&reg, 10).await;
        assert_eq!(names(&first), set(&["mine", "wanted"]));
        for j in &first {
            end(&reg, j).await;
        }
        // One slot is left free of the sweep, and a publication gets it.
        let swept = lease(&reg, 10).await;
        assert_eq!(swept.len(), 1, "{swept:#?}");
        assert!(lease(&reg, 10).await.is_empty(), "the last slot is spared");
        publish(&reg, "internal-r", "second", "1.0", "").await;
        wait_builds(&reg, 30, |j| of(j, "second").len() == 1).await;
        let second = lease(&reg, 10).await;
        assert_eq!(names(&second), set(&["second"]));
        end(&reg, &second[0]).await;

        // Eight hundred seconds of the thousand: the sweep stops, on demand
        // and hosted do not.
        clock.set(clock.now() + 800_000);
        end(&reg, &swept[0]).await;
        assert!(lease(&reg, 10).await.is_empty(), "the sweep stops at 3/4");
        publish(&reg, "internal-r", "third", "1.0", "").await;
        wait_builds(&reg, 30, |j| of(j, "third").len() == 1).await;
        let third = lease(&reg, 10).await;
        assert_eq!(names(&third), set(&["third"]));
        end(&reg, &third[0]).await;
        let left = reg.jobs("build").await;
        assert_eq!(left.iter().filter(|j| j["state"] == "queued").count(), 3);

        // The next day has its own budget.
        next_day(&reg, &clock, "2030-03-03").await;
        assert_eq!(lease(&reg, 10).await.len(), 1);
        reg.stop().await;
        up.stop();
    }
}

/// Test 22: `sweep_prefetch` bounds the files a day; the next day's walk
/// asks for the next ones.
#[tokio::test(flavor = "multi_thread")]
async fn sweep_prefetch_bounds_a_day_and_the_next_goes_on() {
    for b in backends() {
        let up = CranUpstream::start().await;
        let all = ["p1", "p2", "p3", "p4", "p5"];
        for p in all {
            up.add_package(p, "1.0", "");
        }
        let (reg, clock, _) = start(b, &format!("{ON}\nsweep_prefetch = 2"), &up).await;
        let asked = || all.iter().filter(|p| up.file_hits(p) > 0).count();
        assert_eq!(walked(&reg, "2030-03-01").await.fetched, 2);
        assert_eq!(asked(), 2);
        several_ticks(&reg).await;
        assert_eq!(asked(), 2, "no more that day");
        let s = next_day(&reg, &clock, "2030-03-02").await;
        assert_eq!((s.fetched, s.queued), (2, 2));
        assert_eq!(asked(), 4);
        let s = next_day(&reg, &clock, "2030-03-03").await;
        assert_eq!((s.fetched, s.queued), (1, 2));
        let s = next_day(&reg, &clock, "2030-03-04").await;
        assert_eq!((s.fetched, s.queued), (0, 1));
        assert_eq!(names(&reg.jobs("build").await), set(&all));
        reg.stop().await;
        up.stop();
    }
}

/// Switched off in the middle of its work: what only the sweep wanted is
/// cancelled, records no failure and is not retried; what a publication's
/// tier wants, what a runner has and what is built stay. Switched on again
/// the same day, the walk begins again and queues what is missing.
#[tokio::test(flavor = "multi_thread")]
async fn switched_off_it_stops_and_switched_on_it_goes_on() {
    for b in backends() {
        let up = CranUpstream::start().await;
        for p in ["done1", "held1", "left1", "lifted"] {
            up.add_package(p, "1.0", "");
        }
        let (reg, clock, on) = start(b, ON, &up).await;
        walked(&reg, "2030-03-01").await;
        next_day(&reg, &clock, "2030-03-02").await;
        wait_builds(&reg, 30, |j| j.len() == 4).await;
        let ppm = ppm_path("cran", "lifted", "1.0");
        reg.wait_text(&ppm, |_| true).await;
        ua_get(&reg, &ppm).await;
        wait_builds(&reg, 30, |j| {
            one(j, "lifted")["priority"] == priority::BUILD_ON_DEMAND
        })
        .await;
        // Leased in name order within the band, after the lifted one.
        let got = lease(&reg, 2).await;
        assert_eq!(got.len(), 2);
        let running = got
            .iter()
            .map(|j| {
                j["payload"]["source"]["package"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .find(|p| p != "lifted")
            .expect("one of the sweep's");

        let off = on.replace(ON, OFF);
        assert_ne!(off, on);
        let reg = reg.restart_clocked(&off, clock.clone()).await;
        let jobs = wait_builds(&reg, 30, |j| j.iter().filter(|j| cancelled(j)).count() == 2).await;
        for j in &jobs {
            let p = j["payload"]["source"]["package"].as_str().unwrap();
            assert_eq!(cancelled(j), p != "lifted" && p != running, "{j}");
            if cancelled(j) {
                assert_eq!(j["priority"], priority::BUILD_CANCELLED);
                let digest = j["payload"]["source"]["sha256"]
                    .as_str()
                    .or(j["payload"]["source"]["digest"].as_str());
                assert!(digest.is_some(), "{j}");
            }
        }
        several_ticks(&reg).await;
        let again = reg.jobs("build").await;
        assert_eq!(
            again.iter().filter(|j| cancelled(j)).count(),
            2,
            "nothing brings them back while it is off: {again:#?}"
        );
        let state = SweepState::of(Some(&sweep_job(&reg).await.unwrap()["result"])).unwrap();
        assert!(!state.complete && state.after.is_none());

        let reg = reg.restart_clocked(&on, clock.clone()).await;
        let jobs = wait_builds(&reg, 30, |j| !j.iter().any(cancelled)).await;
        assert_eq!(jobs.len(), 4);
        let swept = jobs
            .iter()
            .filter(|j| j["priority"] == priority::BUILD_SWEEP)
            .count();
        assert_eq!(swept, 3, "{jobs:#?}");
        assert!(walked(&reg, "2030-03-02").await.complete);
        reg.stop().await;
        up.stop();
    }
}

/// Which builds: every enabled target and each R minor of the window with
/// an image (in 2030: 4.4 to 4.6), and no other.
#[tokio::test(flavor = "multi_thread")]
async fn it_covers_the_enabled_targets_and_the_window() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("pkg", "1.0", "");
        let image = |n: u32| format!("registry.invalid/fake-r@sha256:{n:064}");
        let section = format!(
            "\n[build]\ntimeout = \"20m\"\n{ON}\n\
             [[build.targets]]\nname = \"{}\"\nimages = {{ \"4.5\" = \"{}\", \"4.4\" = \"{}\", \"4.3\" = \"{}\" }}\n\
             [[build.targets]]\nname = \"{ARM}\"\nimages = {{ \"4.5\" = \"{}\" }}\n\
             [[build.targets]]\nname = \"rhel-9-x86_64\"\nenabled = false\nimages = {{ \"4.5\" = \"{}\" }}\n",
            common::build::TARGET,
            image(1),
            image(2),
            image(5),
            image(3),
            image(4),
        );
        let (reg, clock, _) = sched::start_config(b, &section, Some(t0())).await;
        sched::proxy(&reg, "cran", &up.url).await;
        walked(&reg, "2030-03-01").await;
        let s = next_day(&reg, &clock, "2030-03-02").await;
        assert_eq!(s.queued, 3);
        let jobs = reg.jobs("build").await;
        let at: BTreeSet<(String, String)> = jobs
            .iter()
            .map(|j| {
                (
                    j["payload"]["target"].as_str().unwrap().to_owned(),
                    j["payload"]["r_minor"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        let want = [
            (common::build::TARGET, "4.4"),
            (common::build::TARGET, "4.5"),
            (ARM, "4.5"),
        ];
        assert_eq!(
            at,
            want.iter()
                .map(|(t, m)| ((*t).to_owned(), (*m).to_owned()))
                .collect()
        );
        reg.stop().await;
        up.stop();
    }
}

/// Resumable and bounded: a walk over more names than one run looks at goes
/// on from its cursor after a restart in its middle, and looks at each once.
#[tokio::test(flavor = "multi_thread")]
async fn a_walk_goes_on_where_it_was() {
    for b in backends() {
        let up = CranUpstream::start().await;
        for i in 0..120 {
            up.add_package(&format!("many{i:03}"), "1.0", "");
        }
        let (reg, clock, on) = start(b, &format!("{ON}\nsweep_prefetch = 1"), &up).await;
        // Its middle: the first run's cursor, whatever ran since.
        walked(&reg, "2030-03-01").await;
        let id = sweep_job(&reg).await.unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let reg = {
            let reg = reg
                .restart_clocked(&on.replace(ON, OFF), clock.clone())
                .await;
            let half = SweepState {
                day: "2030-03-01".into(),
                after: Some("many099".into()),
                complete: false,
                fetched: 1,
                looked: 100,
                queued: 0,
            };
            sqlx::query("UPDATE jobs SET result = $1 WHERE id = $2")
                .bind(half.to_json().to_string())
                .bind(&id)
                .execute(reg.state().store.writer_pool())
                .await
                .unwrap();
            reg.restart_clocked(&on, clock.clone()).await
        };
        let s = walked(&reg, "2030-03-01").await;
        assert_eq!((s.looked, s.fetched), (120, 1), "each name once: {s:?}");
        assert_eq!(s.after.as_deref(), Some("many119"));
        reg.stop().await;
        up.stop();
    }
}

/// Rule 9: a package the upstream no longer lists is not wanted, though the
/// proxy still knows its files.
#[tokio::test(flavor = "multi_thread")]
async fn a_package_the_upstream_delisted_is_not_wanted() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("gone", "1.0", "");
        up.add_package("kept", "1.0", "");
        let (reg, clock, off) = start(b, OFF, &up).await;
        let repo = reg
            .admin_get("/api/v1/orgs/default/repos/cran")
            .await
            .json()["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        // Known, then read again without it.
        let known = async |reg: &Reg| {
            let store = &reg.state().store;
            let files = registry_store::UpstreamRepo::upstream_files(store, repo, "gone")
                .await
                .unwrap();
            files
                .iter()
                .map(|f| f.announced.yanked.is_some() || f.meta["archived"] == true)
                .collect::<Vec<bool>>()
        };
        let until = async |reg: &Reg, want: &[bool]| {
            let end = Instant::now() + WAIT;
            while known(reg).await != want {
                assert!(Instant::now() < end, "{:?}", known(reg).await);
                tick(reg).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        };
        until(&reg, &[false]).await;
        // That sync ended: it is stamped with the clock's time at its end.
        let synced = async || {
            let store = &reg.state().store;
            registry_store::UpstreamRepo::upstream_checked_at(store, repo, "")
                .await
                .unwrap()
                .is_some()
        };
        let end = Instant::now() + WAIT;
        while !synced().await {
            assert!(Instant::now() < end, "the first sync never ended");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        up.delist("gone");
        clock.set(t0() + 2 * sched::DAY_MS);
        until(&reg, &[true]).await;
        let reg = reg
            .restart_clocked(&off.replace(OFF, ON), clock.clone())
            .await;
        let s = walked(&reg, "2030-03-03").await;
        assert_eq!((s.looked, s.fetched), (2, 1));
        assert_eq!((up.file_hits("kept"), up.file_hits("gone")), (1, 0));
        reg.stop().await;
        up.stop();
    }
}

/// A file whose fetch is given up is not asked for again the next day, but
/// a week later.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_given_up_is_asked_for_a_week_later() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("broken", "1.0", "");
        up.swap_file("broken", "1.0", b"not what the index says".to_vec());
        let (reg, clock, _) = start(b, ON, &up).await;
        assert_eq!(walked(&reg, "2030-03-01").await.fetched, 1);
        let fetch = reg.jobs("proxy.fetch").await;
        assert_eq!(fetch.len(), 1);
        assert_eq!(fetch[0]["state"], "dead", "{fetch:#?}");
        let hits = up.file_hits("broken");
        assert!(hits > 0);
        for day in ["2030-03-02", "2030-03-07"] {
            assert_eq!(next_day(&reg, &clock, day).await.fetched, 0);
        }
        assert_eq!(up.file_hits("broken"), hits);
        assert_eq!(next_day(&reg, &clock, "2030-03-09").await.fetched, 1);
        assert!(up.file_hits("broken") > hits);
        reg.stop().await;
        up.stop();
    }
}

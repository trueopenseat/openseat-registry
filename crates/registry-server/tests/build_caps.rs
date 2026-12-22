//! E06 story 6.2 crit 5 (R5): the build cost caps. With
//! `build.max_concurrent = 4` no more than four builds are leased at once;
//! once the day's `build.daily_cpu_hours` is spent, ranked builds are not
//! leased until the next UTC day while hosted and on-demand builds still
//! are; `registry.jobs.queue_depth{kind="build"}` shows the waiting work.
//! Its own test binary: it installs the process-wide meter provider.

#![cfg(feature = "test-fixtures")]

mod common;

use common::backends;
use common::build::{TARGET, image};
use common::cran_upstream::CranUpstream;
use common::sched::{self, hosted, of, one, ppm_path, publish, quiet, ua_get, wait_builds};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use registry_types::event::priority;
use registry_types::time::parse_utc_date;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::Duration;

/// The newest exported value of `registry.jobs.queue_depth{kind="build"}`.
fn build_queue_depth(exporter: &InMemoryMetricExporter) -> Option<i64> {
    let mut last = None;
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() != openseat_telemetry::names::JOBS_QUEUE_DEPTH {
                    continue;
                }
                if let AggregatedMetrics::I64(MetricData::Gauge(g)) = m.data() {
                    for p in g.data_points() {
                        if p.attributes()
                            .any(|kv| kv.key.as_str() == "kind" && kv.value.to_string() == "build")
                        {
                            last = Some(p.value());
                        }
                    }
                }
            }
        }
    }
    last
}

/// Leases up to `max` build jobs as an admin (every pool), waiting `wait`.
async fn lease(reg: &common::Reg, max: u32, wait: &str) -> Vec<Value> {
    let digest = image("4.5").rsplit_once('@').unwrap().1;
    let r = reg
        .post(
            "/api/v1/jobs/lease",
            json!({
                "kinds": ["build"],
                "capabilities": [registry_worker_kit::build::capability(TARGET, "4.5", digest)],
                "max": max,
                "wait": wait,
                "worker": "caps-test",
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    r.json()["jobs"].as_array().unwrap().clone()
}

/// Ends a leased job (`cancelled`: done, nothing recorded).
async fn cancel(reg: &common::Reg, j: &Value) {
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

fn package(j: &Value) -> String {
    j["payload"]["source"]["package"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn crit5_cost_caps_hold() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("rankone", "1.0", "");
        up.add_package("ranktwo", "1.0", "");
        let top_list = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(top_list.path(), "rankone\nranktwo\n").unwrap();
        let extra = format!(
            "\n[cran.proxy]\ntop_list = \"{}\"\n",
            top_list.path().display()
        );
        // A day starting at 10:00 UTC; one CPU-hour a day, one CPU a build.
        let t0 = parse_utc_date("2030-03-01").unwrap() + 10 * 3_600_000;
        let build = "max_concurrent = 4\ndaily_cpu_hours = 1.0\ncpus = 1\nranked_top = 2";
        let (reg, clock) = sched::start(b, &["4.5"], build, &extra, Some(t0)).await;
        sched::proxy(&reg, "cran-proxy", &up.url).await;
        hosted(&reg, "internal-r").await;
        // The day's ranking (the top list: no 30 days of downloads yet)
        // fetches and queues both at the ranked band.
        let jobs = wait_builds(&reg, 60, |j| {
            !of(j, "rankone").is_empty() && !of(j, "ranktwo").is_empty()
        })
        .await;
        for p in ["rankone", "ranktwo"] {
            assert_eq!(one(&jobs, p)["priority"], priority::BUILD_RANKED, "{p}");
        }
        for i in 1..=5 {
            publish(&reg, "internal-r", &format!("hosted{i}"), "1.0", "").await;
        }
        wait_builds(&reg, 30, |j| j.len() == 7).await;
        quiet(&reg).await;

        // max_concurrent: four, the hosted band first; then none.
        let got = lease(&reg, 10, "1s").await;
        assert_eq!(got.len(), 4, "{got:#?}");
        assert!(got.iter().all(|j| package(j).starts_with("hosted")));
        assert!(lease(&reg, 10, "1s").await.is_empty(), "four run at once");

        // An hour on, those four attempts (20 min each, their timeout:
        // their leases ran out) spent 80 CPU-minutes: past the budget.
        clock.set(t0 + 3_600_000);
        // On demand lifts rankone above the ranked band.
        let ppm = ppm_path("cran-proxy", "rankone", "1.0");
        reg.wait_text(&ppm, |_| true).await;
        assert_eq!(
            ua_get(&reg, &ppm).await.header("x-package-type"),
            Some("source")
        );
        wait_builds(&reg, 30, |j| {
            one(j, "rankone")["priority"] == priority::BUILD_ON_DEMAND
        })
        .await;
        // Every hosted and on-demand build is still leased (each is ended
        // at once), the ranked one is not.
        let mut seen: Vec<String> = Vec::new();
        let until = std::time::Instant::now() + Duration::from_secs(60);
        let mut empty = 0;
        while empty < 3 {
            assert!(
                std::time::Instant::now() < until,
                "the leases never settled: {seen:?}"
            );
            let got = lease(&reg, 10, "1s").await;
            assert!(got.len() <= 4, "{got:#?}");
            empty = if got.is_empty() { empty + 1 } else { 0 };
            for j in &got {
                seen.push(package(j));
                cancel(&reg, j).await;
            }
            // The four leased before the budget ran out end when their
            // leases do (15 s): let the clock pass them.
            clock.set(clock_now(&clock) + 20_000);
        }
        for p in ["hosted1", "hosted5", "rankone"] {
            assert!(seen.contains(&p.to_owned()), "{p}: {seen:?}");
        }
        assert!(
            !seen.contains(&"ranktwo".to_owned()),
            "ranked work stops for the day: {seen:?}"
        );
        let jobs = reg.jobs("build").await;
        assert_eq!(one(&jobs, "ranktwo")["state"], "queued");
        // The waiting work shows in the queue depth.
        let mut depth = None;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(400)).await;
            provider.force_flush().unwrap();
            depth = build_queue_depth(&exporter);
            if depth.is_some_and(|d| d >= 1) {
                break;
            }
        }
        assert!(depth.is_some_and(|d| d >= 1), "queue depth {depth:?}");

        // The next UTC day: ranked builds lease again.
        clock.set(parse_utc_date("2030-03-02").unwrap() + 60_000);
        let until = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let got = lease(&reg, 10, "1s").await;
            if got.iter().any(|j| package(j) == "ranktwo") {
                break;
            }
            assert!(std::time::Instant::now() < until, "ranktwo never leased");
            clock.set(clock_now(&clock) + 20_000);
        }
        reg.stop().await;
        up.stop();
    }
}

fn clock_now(clock: &registry_types::time::OffsetClock) -> i64 {
    registry_types::time::Clock::now(clock)
}

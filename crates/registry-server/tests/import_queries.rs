//! E06 story 6.4, follow-up review R5 and R6: what the import rules cost in
//! statements, counted from sqlx's own statement log on both backends. A
//! test binary of its own: the count is process-wide.
//!
//! - A package's listing (live, dated, through a virtual) reads its
//!   imports' records in one query whatever their number, and in none when
//!   it holds no import, as no other type's package ever does.
//! - `published_binaries` (the coverage metrics, every minute) runs the
//!   same few statements whatever the number of binaries, and the metrics
//!   read nothing of the rebuilds that the coverage report counts.

#![cfg(feature = "test-fixtures")]

mod common;

use common::cran_upstream::CranUpstream;
use common::import_upstream::{ImportUpstream, r_universe_dir};
use common::{Reg, backends, build::TARGET, sched};
use reqwest::StatusCode;
use serde_json::json;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tracing_subscriber::layer::SubscriberExt;

static ON: AtomicBool = AtomicBool::new(false);
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Keeps each statement sqlx logs while [`ON`].
struct Statements;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Statements {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        #[derive(Default)]
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                if matches!(f.name(), "summary" | "db.statement") {
                    self.0.push_str(&format!("{v:?} "));
                }
            }
        }
        if ON.load(Ordering::SeqCst) && event.metadata().target() == "sqlx::query" {
            let mut t = Text::default();
            event.record(&mut t);
            SEEN.lock().unwrap().push(t.0);
        }
    }
}

/// The statements run while `work` runs.
async fn counted<T>(work: impl Future<Output = T>) -> (T, Vec<String>) {
    SEEN.lock().unwrap().clear();
    ON.store(true, Ordering::SeqCst);
    let out = work.await;
    ON.store(false, Ordering::SeqCst);
    (out, std::mem::take(&mut *SEEN.lock().unwrap()))
}

fn of_imports(seen: &[String]) -> usize {
    seen.iter().filter(|s| s.contains("binary_imports")).count()
}

/// Waits until `n` imports are recorded and all renders are done.
async fn imported(reg: &Reg, n: usize) {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let r = reg
            .admin_get("/api/v1/builds/imports?outcome=imported")
            .await;
        let got = r.json()["items"].as_array().map_or(0, Vec::len);
        if got == n {
            break;
        }
        assert!(Instant::now() < end, "{got} of {n} imported");
        tokio::time::sleep(Duration::from_millis(200)).await;
        reg.post("/api/v1/builds/imports", json!({})).await;
    }
    reg.settle().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn imports_cost_one_query_a_package_and_a_few_a_sweep() {
    tracing::subscriber::set_global_default(tracing_subscriber::registry().with(Statements))
        .unwrap();
    for b in backends() {
        let up = CranUpstream::start().await;
        let src = ImportUpstream::start().await;
        for p in ["appa", "appb", "appc", "appd", "plain"] {
            up.add_package(p, "1.0", "");
        }
        // One package with an import on each of two R minors, first.
        for m in ["4.4", "4.5"] {
            src.add_binary(&r_universe_dir(m), "appa", "1.0", &format!("{m}.1"));
        }
        let policy = r#"policy = ["hosted", "on_demand"]"#;
        let (reg, _clock) = sched::start(b, &["4.4", "4.5"], policy, "", None).await;
        sched::proxy(&reg, "cran", &up.url).await;
        let packages: Vec<_> = ["appa", "appb", "appc", "appd", "plain"]
            .iter()
            .map(|p| json!({ "name": p }))
            .collect();
        let r = reg
            .post(
                "/api/v1/orgs/default/repos/cran/seeds",
                json!({ "packages": packages }),
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
        for p in ["appa", "appb", "appc", "appd", "plain"] {
            reg.wait_file_state("cran", p, "1.0", "published").await;
        }
        reg.state()
            .builds
            .test_set_legal_review("r-universe", Some("passed"));
        let path = "/api/v1/builds/import-sources/ru";
        let save = |enabled: bool| {
            serde_json::to_vec(&json!({ "kind": "r-universe", "url": src.url, "enabled": enabled }))
                .unwrap()
        };
        let as_json = [("content-type", "application/json")];
        let r = reg.put(path, save(false), &as_json).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let r = reg
            .post(
                &format!("{path}/terms-check"),
                json!({ "outcome": "passed", "reference": "LEGAL-1",
                        "kind": "r-universe", "url": src.url }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let r = reg.put(path, save(true), &as_json).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        imported(&reg, 2).await;

        let store = reg.state().store.clone();
        let sweep = async || {
            use registry_store::BuildRepo;
            // The registry's own work goes on beside: the least of a few,
            // of the statements the sweep's rules read.
            let rules = ["binary_imports", "build_deps", "derived_from_decision_id"];
            let mut least = usize::MAX;
            let mut binaries = 0;
            for _ in 0..5 {
                let (bins, seen) = counted(store.published_binaries(TARGET)).await;
                binaries = bins.unwrap().len();
                least = least.min(
                    seen.iter()
                        .filter(|s| rules.iter().any(|r| s.contains(r)))
                        .count(),
                );
            }
            (binaries, least)
        };
        let (few, statements) = sweep().await;
        assert_eq!(few, 2);
        assert_eq!(statements, 3);
        for p in ["appb", "appc", "appd"] {
            for m in ["4.4", "4.5"] {
                src.add_binary(&r_universe_dir(m), p, "1.0", &format!("{m}.1"));
            }
        }
        imported(&reg, 8).await;
        assert_eq!(
            sweep().await,
            (8, statements),
            "the same statements for 8 binaries as for 2"
        );

        // Story 6.7: what the report says of rebuilds is read for the report
        // alone, not every minute for the metrics.
        let builds = {
            use registry_build::coverage::{Coverage, Snapshot};
            let index = "Package: appa\nVersion: 1.0\n";
            let mut cfg = reg.state().builds.config().clone();
            cfg.coverage = Some(std::sync::Arc::new(Coverage {
                snapshot: Snapshot::parse("# source: s\n# date: 2026-12-01\nappa\n", index)
                    .unwrap(),
                top: 1,
                ranking_file: "r".into(),
                packages_file: "p".into(),
            }));
            let st = reg.state();
            registry_build::Builds::new(store.clone(), st.repos.clone(), cfg, st.clock.clone())
        };
        let of_rebuilds = |seen: &[String]| {
            let read = |s: &&String| s.contains("e.subject_id") || s.contains("k.r_minor");
            seen.iter().filter(read).count()
        };
        let (m, seen) = counted(builds.metrics()).await;
        assert_eq!((m.unwrap().len(), of_rebuilds(&seen)), (1, 0), "{seen:#?}");
        let (r, seen) = counted(builds.coverage()).await;
        assert!(r.unwrap().is_some());
        assert_eq!(of_rebuilds(&seen), 2, "{seen:#?}");

        // A render of a package: one read of its imports; none for one
        // with no import.
        let id = reg
            .admin_get("/api/v1/orgs/default/repos/cran")
            .await
            .json()["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        for (p, want) in [("appa", 1), ("plain", 0)] {
            let mut least = usize::MAX;
            for _ in 0..3 {
                let mut ob = registry_store::Outbox::new();
                ob.job(registry_store::kinds::render_job(id, Some(p)));
                let render = async {
                    registry_store::LifecycleRepo::write_outbox(
                        &store,
                        ob,
                        registry_types::time::now_ms(),
                    )
                    .await
                    .unwrap();
                    reg.settle().await;
                };
                let ((), seen) = counted(render).await;
                assert!(
                    seen.iter().any(|s| s.contains("membership")),
                    "the render ran: {seen:#?}"
                );
                least = least.min(of_imports(&seen));
            }
            assert_eq!(least, want, "{p}");
        }
        reg.stop().await;
    }
}

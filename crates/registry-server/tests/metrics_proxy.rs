//! Story 1.2 crit 1, 2 and 6 (R12): `registry.first_fetch.duration`
//! {repo_type, outcome}, `registry.jobs.queue_depth{kind}` and
//! `registry.jobs.lease_age` are exported over OpenTelemetry. Its own test
//! binary: it installs the process-wide meter provider.

#![cfg(feature = "test-fixtures")]

mod common;

use common::upstream::StubUpstream;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use reqwest::StatusCode;
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Duration;

/// Data points per metric name, keyed by their sorted attributes.
fn points(exporter: &InMemoryMetricExporter) -> BTreeMap<String, Vec<BTreeMap<String, String>>> {
    let mut out: BTreeMap<String, Vec<BTreeMap<String, String>>> = BTreeMap::new();
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                let attrs = |it: &mut dyn Iterator<Item = &opentelemetry::KeyValue>| {
                    it.map(|kv| (kv.key.to_string(), kv.value.to_string()))
                        .collect::<BTreeMap<_, _>>()
                };
                let entry = out.entry(m.name().to_owned()).or_default();
                match m.data() {
                    AggregatedMetrics::F64(MetricData::Histogram(h)) => {
                        for p in h.data_points() {
                            entry.push(attrs(&mut p.attributes()));
                        }
                    }
                    AggregatedMetrics::I64(MetricData::Gauge(g)) => {
                        for p in g.data_points() {
                            entry.push(attrs(&mut p.attributes()));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn first_fetch_and_job_metrics_are_exported() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());

    let up = StubUpstream::start().await;
    up.add_stub("quick", "1.0", None, 300);
    up.add_stub("slow", "1.0", None, 6000);
    let reg = common::start_external(common::Backend::Sqlite, "").await;
    let _adapter = reg.spawn_adapter();
    reg.proxy("px", &up.url, json!({ "first_fetch": { "hold": "3s" } }))
        .await;
    // The upstream document takes 800 ms: the first fetch's duration runs
    // from the request's arrival, so it holds the metadata read too.
    up.set_doc_delay(800);
    let r = reg
        .get("/default/px/files/quick/1.0/quick-1.0.tar.gz")
        .await;
    assert_eq!(r.status, StatusCode::OK);
    up.set_doc_delay(0);
    let r = reg.get("/default/px/files/slow/1.0/slow-1.0.tar.gz").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    // Let a scheduler tick record queue depths.
    tokio::time::sleep(Duration::from_millis(700)).await;
    provider.force_flush().unwrap();
    let got = points(&exporter);

    let ff = &got[openseat_telemetry::names::FIRST_FETCH_DURATION];
    for outcome in ["served", "pending_503"] {
        assert!(
            ff.iter()
                .any(|a| a.get("outcome").map(String::as_str) == Some(outcome)
                    && a.get("repo_type").map(String::as_str) == Some("stub")),
            "{outcome}: {ff:?}"
        );
    }
    let served_min = exporter
        .get_finished_metrics()
        .unwrap()
        .iter()
        .flat_map(|rm| rm.scope_metrics())
        .flat_map(|sm| sm.metrics())
        .filter(|m| m.name() == openseat_telemetry::names::FIRST_FETCH_DURATION)
        .filter_map(|m| match m.data() {
            AggregatedMetrics::F64(MetricData::Histogram(h)) => h
                .data_points()
                .filter(|p| p.attributes().any(|kv| kv.value.to_string() == "served"))
                .filter_map(|p| p.min())
                .reduce(f64::min),
            _ => None,
        })
        .reduce(f64::min)
        .unwrap();
    assert!(
        served_min >= 0.8,
        "from arrival, metadata read included ({served_min} s)"
    );
    let depth = &got[openseat_telemetry::names::JOBS_QUEUE_DEPTH];
    for k in ["scan", "proxy.fetch", "index.render"] {
        assert!(
            depth
                .iter()
                .any(|a| a.get("kind").map(String::as_str) == Some(k)),
            "{k}: {depth:?}"
        );
    }
    let age = &got[openseat_telemetry::names::JOBS_LEASE_AGE];
    assert!(
        age.iter()
            .any(|a| a.get("kind").map(String::as_str) == Some("scan")),
        "{age:?}"
    );
    reg.stop().await;
    up.stop();
}

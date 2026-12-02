//! Story 1.1 crit 6 (second half): `registry.index.serve.duration` is
//! exported over OpenTelemetry. Its own test binary: it installs the
//! process-wide meter provider.

#![cfg(feature = "test-fixtures")]

mod common;

use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

#[tokio::test(flavor = "multi_thread")]
async fn index_serve_duration_is_exported() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());

    let reg = common::start(common::Backend::Sqlite).await;
    reg.repo("stubs").await;
    reg.publish("stubs", "demo", "1.0").await;
    reg.wait_json("/default/stubs/simple/demo/", |v| v["files"].is_array())
        .await;
    let r = reg.get("/default/stubs/simple/demo/").await;
    let etag = r.header("etag").unwrap().to_owned();
    reg.get_with("/default/stubs/simple/demo/", &[("if-none-match", &etag)])
        .await;
    provider.force_flush().unwrap();

    let mut count = 0;
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() != openseat_telemetry::names::INDEX_SERVE_DURATION {
                    continue;
                }
                assert_eq!(m.unit(), "s");
                if let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data() {
                    count += h.data_points().map(|p| p.count()).sum::<u64>();
                }
            }
        }
    }
    assert!(count >= 2, "served index docs were measured ({count})");
    reg.stop().await;
}

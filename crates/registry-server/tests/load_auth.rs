//! The load suite's auth lookup run (story 2.1 crit 7; E02 R9, AD-58):
//! concurrent authenticated reads of a private repository, on SQLite and
//! on Postgres (`REGISTRY_TEST_POSTGRES_URL`); reports the p95 of
//! `registry.auth.lookup.duration` per backend, from the server's
//! histogram (`server_p95_ms`, the upper bound of the bucket holding the
//! 95th percentile) and the client's request p95, to
//! `<CARGO_TARGET_TMPDIR>/conformance/load-auth-report.json`. The spine's
//! token-cache trigger is a lookup p95 above 5 ms in HA. Its own test
//! binary: it installs the process-wide meter provider.

#![cfg(feature = "test-fixtures")]

mod common;

use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use reqwest::StatusCode;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const REQUESTS: usize = 400;
const CONCURRENCY: usize = 8;

/// The lookup histogram's `result = ok` point: (count, bounds in s,
/// bucket counts).
fn lookup_hist(exporter: &InMemoryMetricExporter) -> (u64, Vec<f64>, Vec<u64>) {
    let mut out = (0, Vec::new(), Vec::new());
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() != openseat_telemetry::names::AUTH_LOOKUP_DURATION {
                    continue;
                }
                assert_eq!(m.unit(), "s");
                if let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data() {
                    for p in h.data_points() {
                        let ok = p
                            .attributes()
                            .any(|kv| kv.key.as_str() == "result" && kv.value.as_str() == "ok");
                        if ok {
                            // Cumulative: the latest point wins.
                            out = (p.count(), p.bounds().collect(), p.bucket_counts().collect());
                        }
                    }
                }
            }
        }
    }
    out
}

/// `registry.auth.failures` by `reason`, and the lookup histogram's
/// point counts by `result` (cumulative, latest point wins).
fn refusal_points(
    exporter: &InMemoryMetricExporter,
) -> (BTreeMap<String, u64>, BTreeMap<String, u64>) {
    let mut failures = BTreeMap::new();
    let mut lookups = BTreeMap::new();
    let attr = |kvs: &mut dyn Iterator<Item = &opentelemetry::KeyValue>, key: &str| {
        kvs.filter(|kv| kv.key.as_str() == key)
            .map(|kv| kv.value.as_str().into_owned())
            .next()
            .unwrap_or_default()
    };
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() == openseat_telemetry::names::AUTH_FAILURES {
                    if let AggregatedMetrics::U64(MetricData::Sum(s)) = m.data() {
                        for p in s.data_points() {
                            failures.insert(attr(&mut p.attributes(), "reason"), p.value());
                        }
                    }
                } else if m.name() == openseat_telemetry::names::AUTH_LOOKUP_DURATION
                    && let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data()
                {
                    for p in h.data_points() {
                        lookups.insert(attr(&mut p.attributes(), "result"), p.count());
                    }
                }
            }
        }
    }
    (failures, lookups)
}

/// The p95 the buckets allow (nearest rank), in ms; `None` when it lies
/// in the open last bucket.
fn bucket_p95_ms(count: u64, bounds: &[f64], buckets: &[u64]) -> Option<f64> {
    if count == 0 {
        return None;
    }
    let rank = (count * 95).div_ceil(100).max(1);
    let mut seen = 0;
    for (i, n) in buckets.iter().enumerate() {
        seen += n;
        if seen >= rank {
            return bounds.get(i).map(|b| b * 1000.0);
        }
    }
    None
}

fn p95_ms(mut ms: Vec<f64>) -> f64 {
    ms.sort_by(f64::total_cmp);
    let rank = (ms.len() * 95).div_ceil(100).max(1);
    ms[rank - 1]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn load_suite_reports_auth_lookup_p95_per_backend() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());

    let mut runs = Vec::new();
    for b in common::backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text(b, dir.path()).await;
        let clock = Arc::new(registry_types::time::OffsetClock::at(
            registry_types::time::now_ms(),
        ));
        let reg = common::start_text_clocked(
            b,
            dir,
            &text,
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await;
        let r = reg.post("/api/v1/orgs", json!({ "name": "acme" })).await;
        assert_eq!(r.status, StatusCode::CREATED);
        let r = reg
            .post(
                "/api/v1/orgs/acme/repos",
                json!({ "name": "internal", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
        let user = reg
            .post("/api/v1/users", json!({ "login": "load" }))
            .await
            .json()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        for (role, on) in [
            ("reader", "acme/internal"),
            ("publisher", "acme/internal/x*"),
        ] {
            reg.post(
                &format!("/api/v1/users/{user}/roles"),
                json!({ "role": role, "resource": on }),
            )
            .await;
        }
        let token = reg
            .post(
                "/api/v1/tokens",
                json!({ "kind": "personal", "name": "load", "owner": user,
                        "grants": [{ "action": "read", "resource": "acme/internal" }] }),
            )
            .await
            .json()["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let url = format!("{}/acme/internal/simple/", reg.base);
        for _ in 0..400 {
            let r = reg.http.get(&url).bearer_auth(&token).send().await.unwrap();
            if r.status() == StatusCode::OK {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Only the measured requests count: setup and warm-up lookups
        // are left out.
        provider.force_flush().unwrap();
        let (c0, _, before) = lookup_hist(&exporter);
        let http = reg.http.clone();
        let token = Arc::new(token);
        let t0 = Instant::now();
        let mut tasks = Vec::new();
        for w in 0..CONCURRENCY {
            let (http, url, token) = (http.clone(), url.clone(), token.clone());
            tasks.push(tokio::spawn(async move {
                let mut ms = Vec::new();
                for _ in (w..REQUESTS).step_by(CONCURRENCY) {
                    let t = Instant::now();
                    let r = http
                        .get(&url)
                        .bearer_auth(token.as_str())
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(r.status(), StatusCode::OK);
                    r.bytes().await.unwrap();
                    ms.push(t.elapsed().as_secs_f64() * 1000.0);
                }
                ms
            }));
        }
        let mut client = Vec::new();
        for t in tasks {
            client.extend(t.await.unwrap());
        }
        let wall = t0.elapsed();
        provider.force_flush().unwrap();
        let (c1, bounds, after) = lookup_hist(&exporter);
        let count = c1 - c0;
        assert_eq!(
            count,
            u64::try_from(REQUESTS).unwrap(),
            "{b:?}: every load request was measured, and nothing else"
        );
        let delta: Vec<u64> = after
            .iter()
            .enumerate()
            .map(|(i, n)| n - before.get(i).copied().unwrap_or(0))
            .collect();
        let server = bucket_p95_ms(count, &bounds, &delta);
        let run = json!({
            "backend": format!("{b:?}").to_lowercase(),
            "requests": REQUESTS,
            "concurrency": CONCURRENCY,
            "lookups": count,
            "server_p95_ms": server,
            "client_p95_ms": p95_ms(client),
            "wall_ms": u64::try_from(wall.as_millis()).unwrap_or(u64::MAX),
            "cache_trigger_p95_ms": 5,
        });
        eprintln!("auth lookup: {run}");
        assert!(server.is_some(), "{run}");
        runs.push(run);

        // Every refusal is counted by reason, and timed under it.
        let issue = |name: &'static str, expires: Option<&'static str>| {
            let mut body = json!({ "kind": "personal", "name": name, "owner": user,
                    "grants": [{ "action": "read", "resource": "acme/internal" }] });
            if let Some(e) = expires {
                body["expires_in"] = json!(e);
            }
            let reg = &reg;
            async move { reg.post("/api/v1/tokens", body).await.json() }
        };
        let expiring = issue("expiring", Some("1m")).await["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let revoked = issue("revoked", None).await;
        let r = reg
            .http
            .delete(format!(
                "{}/api/v1/tokens/{}",
                reg.base,
                revoked["id"].as_str().unwrap()
            ))
            .bearer_auth(&reg.token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
        clock.set(registry_types::time::now_ms() + 120_000);
        provider.force_flush().unwrap();
        let (f0, l0) = refusal_points(&exporter);
        let unknown = format!("osr_{}", "A".repeat(43));
        for value in [
            "Bearer not-a-token".to_owned(),
            format!("Bearer {unknown}"),
            format!("Bearer {expiring}"),
            format!("Bearer {}", revoked["token"].as_str().unwrap()),
        ] {
            let r = reg
                .http
                .get(&url)
                .header("authorization", value)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        provider.force_flush().unwrap();
        let (f1, l1) = refusal_points(&exporter);
        for reason in ["malformed", "unknown", "expired", "revoked"] {
            let d = |m: &BTreeMap<String, u64>, m0: &BTreeMap<String, u64>| {
                m.get(reason).copied().unwrap_or(0) - m0.get(reason).copied().unwrap_or(0)
            };
            assert_eq!(
                d(&f1, &f0),
                1,
                "{b:?}: registry.auth.failures{{reason={reason}}}"
            );
            assert_eq!(d(&l1, &l0), 1, "{b:?}: lookup duration{{result={reason}}}");
        }
        reg.stop().await;
    }
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("load-auth-report.json"),
        serde_json::to_vec_pretty(&json!({ "auth_lookup_p95": runs })).unwrap(),
    )
    .unwrap();
}

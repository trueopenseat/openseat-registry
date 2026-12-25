//! Story 1.1 crit 6 (second half), over the wire: with an OTLP endpoint
//! configured, `registry.index.serve.duration` reaches an OTLP/HTTP
//! collector. Its own test binary: telemetry set-up is process-wide.

#![cfg(feature = "test-fixtures")]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

/// Requests a collector received: (request line, body).
type Received = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// A minimal OTLP/HTTP collector: answers 200 to every POST and keeps the
/// request bodies.
fn collector() -> (String, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let got = Arc::new(Mutex::new(Vec::new()));
    let keep = got.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; length];
            let _ = reader.read_exact(&mut body);
            keep.lock()
                .unwrap()
                .push((request_line.trim().to_owned(), body));
            let _ = conn
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        }
    });
    (format!("http://{addr}/v1/metrics"), got)
}

#[test]
fn index_serve_duration_is_exported_over_otlp() {
    let (endpoint, got) = collector();
    registry_blob::install_crypto_provider();
    let telemetry = openseat_telemetry::init(&openseat_telemetry::TelemetryConfig {
        otlp_endpoint: Some(endpoint),
        service_name: "openseat-registry-test".to_owned(),
        json_logs: false,
        count_store: false,
    })
    .unwrap();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let reg = common::start(common::Backend::Sqlite).await;
        reg.repo("stubs").await;
        reg.publish("stubs", "demo", "1.0").await;
        reg.wait_json("/default/stubs/simple/demo/", |v| v["files"].is_array())
            .await;
        reg.stop().await;
    });
    drop(rt);
    // Shutting down flushes the last export.
    telemetry.shutdown();

    let posts = got.lock().unwrap();
    assert!(!posts.is_empty(), "the collector received no export");
    assert!(
        posts
            .iter()
            .all(|(line, _)| line.starts_with("POST /v1/metrics"))
    );
    let name = openseat_telemetry::names::INDEX_SERVE_DURATION.as_bytes();
    assert!(
        posts
            .iter()
            .any(|(_, body)| body.windows(name.len()).any(|w| w == name)),
        "no export carried {}",
        openseat_telemetry::names::INDEX_SERVE_DURATION
    );
}

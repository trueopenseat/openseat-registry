//! Story 1.4 crit 2: the blob criteria against an S3-compatible service.
//! Runs when `REGISTRY_TEST_S3_ENDPOINT` names one (see
//! `registry_blob::conformance::s3_test_options`); never a real cloud.

use registry_blob::BlobStore;
use registry_blob::conformance::{run, s3_test_options, unique_prefix};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conformance_on_s3() {
    if s3_test_options("probe").is_none() {
        eprintln!("REGISTRY_TEST_S3_ENDPOINT is not set: S3 run skipped");
        return;
    }
    run(|| async {
        let o = s3_test_options(&unique_prefix("blob")).unwrap();
        BlobStore::s3(&o).expect("an S3 blob store")
    })
    .await;
}

/// An endpoint that does not answer makes the probe fail after the
/// bounded retries, not hang.
#[tokio::test]
async fn an_unreachable_endpoint_fails_the_probe() {
    let Some(mut o) = s3_test_options(&unique_prefix("gone")) else {
        eprintln!("REGISTRY_TEST_S3_ENDPOINT is not set: S3 run skipped");
        return;
    };
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    o.endpoint = Some(format!("http://{}", closed.local_addr().unwrap()));
    drop(closed);
    let s = BlobStore::s3(&o).unwrap();
    let started = std::time::Instant::now();
    let e = s.probe().await.unwrap_err();
    assert_eq!(e.code, registry_types::RegistryCode::BlobUnavailable);
    assert!(started.elapsed() < std::time::Duration::from_secs(30));
}

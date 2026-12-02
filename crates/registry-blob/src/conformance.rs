//! The blob criteria of story 1.1 as one suite over any [`BlobStore`]
//! (story 1.4 crit 2): staging, hashing, verified promotion,
//! deduplication, interrupted writes, reads by grant only, ranges, the
//! readiness probe and the staging sweep. The crate's unit tests run it on
//! a local directory and in memory; `tests/s3.rs` runs it against an
//! S3-compatible service (`REGISTRY_TEST_S3_ENDPOINT`). Each case gets a
//! fresh, empty store from `open`.

use crate::{BlobStore, ByteRange, ReadGrant, S3Credentials, S3Options, bytes_stream, digest_of};
use bytes::Bytes;
use futures_util::StreamExt;
use registry_types::RegistryCode;
use std::future::Future;
use std::time::{Duration, SystemTime};

/// Runs every case, each on a store `open` returns fresh and empty.
pub async fn run<F, Fut>(open: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = BlobStore>,
{
    stage_promote_and_read_back(&open().await).await;
    a_large_body_round_trips(&open().await).await;
    identical_bytes_are_stored_once(&open().await).await;
    an_interrupted_or_oversized_upload_leaves_nothing(&open().await).await;
    a_digest_mismatch_is_refused_and_discarded(&open().await).await;
    reads_need_a_grant_and_ranges_are_checked(&open().await).await;
    probe_answers_and_leaves_nothing(&open().await).await;
    the_sweep_removes_only_old_staging(&open().await).await;
}

/// The content address of some bytes, as stored.
fn address(bytes: &[u8]) -> String {
    let hex = digest_of(bytes).hex();
    format!("sha256/{}/{}/{hex}", &hex[0..2], &hex[2..4])
}

async fn keys(s: &BlobStore) -> Vec<String> {
    s.list_keys().await.expect("listing the store")
}

async fn read_all(s: &BlobStore, grant: &ReadGrant, range: Option<ByteRange>) -> Vec<u8> {
    let mut b = s.open(grant, range).await.expect("open");
    let mut got = Vec::new();
    while let Some(c) = b.stream.next().await {
        got.extend_from_slice(&c.expect("chunk"));
    }
    got
}

/// Bytes are hashed while staged, promoted to their content address only
/// after verification, and read back whole or by range.
pub async fn stage_promote_and_read_back(s: &BlobStore) {
    let body = Bytes::from_static(b"hello blob");
    let staged = s.stage(bytes_stream(body.clone()), 1024).await.unwrap();
    assert_eq!(staged.digest(), digest_of(&body));
    assert_eq!(staged.size(), 10);
    let staging = keys(s).await;
    assert_eq!(staging.len(), 1, "{staging:?}");
    assert!(staging[0].starts_with("staging/"), "{staging:?}");
    let p = s.promote(staged, Some(digest_of(&body))).await.unwrap();
    assert_eq!(keys(s).await, [address(&body)], "staging is gone");
    assert!(s.exists(&p.digest()).await.unwrap());
    let grant = ReadGrant::membership(p.digest());
    assert_eq!(read_all(s, &grant, None).await, body);
    let mut r = s
        .open(
            &grant,
            Some(ByteRange {
                start: 6,
                end: Some(8),
            }),
        )
        .await
        .unwrap();
    assert_eq!((r.total, r.range.clone()), (10, 6..9));
    let mut got = Vec::new();
    while let Some(c) = r.stream.next().await {
        got.extend_from_slice(&c.unwrap());
    }
    assert_eq!(got, b"blo");
    let tail = read_all(
        s,
        &grant,
        Some(ByteRange {
            start: 6,
            end: None,
        }),
    )
    .await;
    assert_eq!(tail, b"blob");
}

/// A body of several multipart parts (S3 parts are at least 5 MiB) is
/// staged, verified and read back intact.
pub async fn a_large_body_round_trips(s: &BlobStore) {
    let big: Vec<u8> = (0..12 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let chunks: Vec<std::io::Result<Bytes>> = big
        .chunks(1 << 20)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    let staged = s
        .stage(futures_util::stream::iter(chunks).boxed(), 64 << 20)
        .await
        .unwrap();
    let p = s.promote(staged, Some(digest_of(&big))).await.unwrap();
    assert_eq!(p.size(), big.len() as u64);
    let got = read_all(s, &ReadGrant::membership(p.digest()), None).await;
    assert!(got == big, "the large body read back differs");
    assert_eq!(keys(s).await, [address(&big)]);
}

/// The same bytes, staged three times and stored as a document once more,
/// occupy one object.
pub async fn identical_bytes_are_stored_once(s: &BlobStore) {
    for _ in 0..3 {
        let st = s
            .stage(bytes_stream(Bytes::from_static(b"same")), 100)
            .await
            .unwrap();
        s.promote(st, None).await.unwrap();
    }
    let doc = s.put_doc(Bytes::from_static(b"same")).await.unwrap();
    assert_eq!(doc.digest(), digest_of(b"same"));
    assert_eq!(keys(s).await, [address(b"same")]);
}

/// A body that breaks off, or one over the limit, leaves no object.
pub async fn an_interrupted_or_oversized_upload_leaves_nothing(s: &BlobStore) {
    let broken = futures_util::stream::iter(vec![
        Ok(Bytes::from_static(b"part one")),
        Err(std::io::Error::other("connection reset")),
    ])
    .boxed();
    let e = s.stage(broken, 1024).await.unwrap_err();
    assert_eq!(e.code, RegistryCode::RequestInvalid);
    let e = s
        .stage(bytes_stream(Bytes::from(vec![0u8; 100])), 10)
        .await
        .unwrap_err();
    assert_eq!(e.code, RegistryCode::RequestTooLarge);
    assert_eq!(keys(s).await, Vec::<String>::new());
}

/// A declared digest that differs from the bytes is refused and the
/// staged bytes are removed.
pub async fn a_digest_mismatch_is_refused_and_discarded(s: &BlobStore) {
    let st = s
        .stage(bytes_stream(Bytes::from_static(b"abc")), 10)
        .await
        .unwrap();
    let e = s.promote(st, Some(digest_of(b"xyz"))).await.unwrap_err();
    assert_eq!(e.code, RegistryCode::ArtifactDigestMismatch);
    assert_eq!(keys(s).await, Vec::<String>::new());
}

/// Reads go through a grant for one digest; a grant for an absent blob is
/// the store's error, and a range outside the blob is the caller's 416.
pub async fn reads_need_a_grant_and_ranges_are_checked(s: &BlobStore) {
    let st = s
        .stage(bytes_stream(Bytes::from_static(b"hello blob")), 100)
        .await
        .unwrap();
    let p = s.promote(st, None).await.unwrap();
    let grant = ReadGrant::membership(p.digest());
    for (start, end) in [(10, None), (50, Some(60)), (5, Some(2))] {
        let e = s
            .open(&grant, Some(ByteRange { start, end }))
            .await
            .unwrap_err();
        assert_eq!(
            e.code,
            RegistryCode::RequestRangeNotSatisfiable,
            "{start}-{end:?}"
        );
        assert_eq!(e.detail.unwrap()["size"], 10);
    }
    let missing = ReadGrant::index_doc(digest_of(b"absent"));
    let e = s.open(&missing, None).await.unwrap_err();
    assert_eq!(e.code, RegistryCode::BlobUnavailable);
    assert!(!s.exists(&digest_of(b"absent")).await.unwrap());
}

/// The readiness probe writes and removes its object.
pub async fn probe_answers_and_leaves_nothing(s: &BlobStore) {
    s.probe().await.unwrap();
    assert_eq!(keys(s).await, Vec::<String>::new());
}

/// Staging objects older than the cutoff are swept; younger ones and
/// promoted blobs stay.
pub async fn the_sweep_removes_only_old_staging(s: &BlobStore) {
    let kept = s
        .stage(bytes_stream(Bytes::from_static(b"kept")), 100)
        .await
        .unwrap();
    let kept = s.promote(kept, None).await.unwrap();
    // A write a crash interrupted: staged, never promoted or discarded.
    let abandoned = s
        .stage(bytes_stream(Bytes::from_static(b"abandoned")), 100)
        .await
        .unwrap();
    drop(abandoned);
    assert_eq!(keys(s).await.len(), 2);
    let hour_ago = SystemTime::now() - Duration::from_secs(3600);
    assert_eq!(s.sweep_staging(hour_ago).await.unwrap(), 0, "too young");
    assert_eq!(keys(s).await.len(), 2);
    // Object stores stamp whole seconds: a cutoff a minute ahead is past
    // every object written above.
    let later = SystemTime::now() + Duration::from_secs(60);
    assert_eq!(s.sweep_staging(later).await.unwrap(), 1);
    assert_eq!(keys(s).await, [address(b"kept")]);
    assert!(s.exists(&kept.digest()).await.unwrap());
}

/// The S3-compatible service tests run against, from the environment:
/// `REGISTRY_TEST_S3_ENDPOINT` (e.g. `http://127.0.0.1:8333`), the bucket
/// `REGISTRY_TEST_S3_BUCKET` (default `registry-test`, which must exist),
/// and `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`. Each caller passes its
/// own `prefix`, so runs never see each other's objects. `None` when no
/// endpoint is set: never a real cloud.
pub fn s3_test_options(prefix: &str) -> Option<S3Options> {
    let endpoint = std::env::var("REGISTRY_TEST_S3_ENDPOINT")
        .ok()
        .filter(|e| !e.is_empty())?;
    Some(S3Options {
        bucket: std::env::var("REGISTRY_TEST_S3_BUCKET")
            .ok()
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| "registry-test".to_owned()),
        prefix: prefix.to_owned(),
        endpoint: Some(endpoint),
        region: "us-east-1".to_owned(),
        path_style: true,
        credentials: S3Credentials::Env,
    })
}

/// Set (to anything but `0`) where the Postgres and S3 test services must
/// be there, as in CI's `test-ha` job: a test that would skip for lack of
/// them fails instead, so a lost variable cannot turn the HA criteria into
/// silent passes.
pub const REQUIRE_HA: &str = "REGISTRY_TEST_REQUIRE_HA";

fn required(value: Option<&str>) -> bool {
    value.is_some_and(|v| !v.is_empty() && v != "0")
}

/// Reports a test skipped for want of `what`, or fails it when
/// [`REQUIRE_HA`] says the services must be there.
pub fn skip(what: &str) {
    let why = format!("{what} is not set: run skipped");
    assert!(
        !required(std::env::var(REQUIRE_HA).ok().as_deref()),
        "{why}, but {REQUIRE_HA} requires it"
    );
    eprintln!("{why}");
}

/// A prefix no other test run uses.
pub fn unique_prefix(label: &str) -> String {
    format!(
        "{label}-{}-{}",
        std::process::id(),
        registry_types::id::RowId::new()
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_required_run_cannot_be_skipped() {
        assert!(!super::required(None));
        assert!(!super::required(Some("")));
        assert!(!super::required(Some("0")));
        assert!(super::required(Some("1")));
    }
}

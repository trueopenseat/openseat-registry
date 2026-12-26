//! Content-addressed blobs (spine AD-5; arch-epic E01 AD-35).
//!
//! Every byte is stored once under `sha256/<aa>/<bb>/<hex>`. A write
//! streams to `staging/<uuid>` while hashing, is verified, and only then is
//! copied to its content address; an interrupted write leaves nothing
//! outside `staging/`. Index documents are blobs too.
//!
//! Reads need a [`ReadGrant`]. Grants are made only where membership or an
//! index document was resolved (`registry-lifecycle`, `registry-repo`) and,
//! from story 1.2, where a signed URL was verified; `xtask check-deps`
//! refuses any other construction, and the server's HTTP modules never name
//! [`BlobStore`]. There is no read by bare digest.
//!
//! One implementation over `object_store`, so the filesystem and S3 share
//! code: [`BlobStore::local`] and [`BlobStore::s3`] differ only in the
//! object store they wrap, and [`conformance`] runs the same blob criteria
//! against each (story 1.4 crit 2).

pub mod conformance;
pub mod signed;

use bytes::Bytes;
use futures_util::{Stream, StreamExt, TryStreamExt};
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjPath;
use object_store::{GetOptions, GetRange, ObjectStore, ObjectStoreExt, WriteMultipart};
use registry_types::{Digest, Error, RegistryCode, Result};
use sha2::{Digest as _, Sha256};
use std::pin::Pin;
use std::sync::Arc;

/// A body of bytes arriving or leaving.
pub type ByteStream = Pin<Box<dyn Stream<Item = std::io::Result<Bytes>> + Send>>;

/// Bytes written to staging, hashed, not yet visible.
#[derive(Debug)]
pub struct Staged {
    key: ObjPath,
    digest: Digest,
    size: u64,
}

impl Staged {
    pub fn digest(&self) -> Digest {
        self.digest
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

/// A blob at its content address. Made only by this crate, after
/// verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotedBlob {
    digest: Digest,
    size: u64,
}

impl PromotedBlob {
    pub fn digest(&self) -> Digest {
        self.digest
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

/// Permission to read one blob. See the crate documentation for who may
/// make one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadGrant {
    digest: Digest,
}

impl ReadGrant {
    /// For a file resolved through `(org, repo, path) → membership → live
    /// decision gate` (AD-30). Only `registry-lifecycle` calls this.
    pub fn membership(digest: Digest) -> Self {
        Self { digest }
    }

    /// For an index document resolved through `index_docs`. Only
    /// `registry-repo` calls this.
    pub fn index_doc(digest: Digest) -> Self {
        Self { digest }
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }
}

/// A byte range of a read: `start..=end` (end absent = to the end).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end: Option<u64>,
}

/// An open blob.
pub struct BlobBody {
    pub digest: Digest,
    /// The size of the whole blob.
    pub total: u64,
    /// The bytes served: `start..end` (exclusive).
    pub range: std::ops::Range<u64>,
    pub stream: ByteStream,
}

impl std::fmt::Debug for BlobBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobBody")
            .field("digest", &self.digest)
            .field("total", &self.total)
            .field("range", &self.range)
            .finish_non_exhaustive()
    }
}

/// Installs rustls with ring as the process's TLS provider, once. The S3
/// client (reqwest without a built-in provider, so no aws-lc) and every
/// other reqwest client in the process need it before they are built;
/// installing again is a no-op.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Up to this size a streamed document is put whole.
const SMALL_DOC: u64 = 8 << 20;

/// The sha256 of some bytes.
pub fn digest_of(bytes: &[u8]) -> Digest {
    let out: [u8; 32] = Sha256::digest(bytes).into();
    Digest::from_bytes(out)
}

/// The content address of a digest.
fn content_key(d: &Digest) -> ObjPath {
    let hex = d.hex();
    ObjPath::from(format!("sha256/{}/{}/{hex}", &hex[0..2], &hex[2..4]))
}

fn unavailable(e: impl std::fmt::Display) -> Error {
    Error::new(
        RegistryCode::BlobUnavailable,
        "the blob store cannot be used now",
    )
    .with_detail(serde_json::json!({ "problem": e.to_string() }))
}

fn store_error(e: object_store::Error) -> Error {
    let text = e.to_string();
    if text.contains("No space left") || text.contains("ENOSPC") {
        return Error::new(RegistryCode::BlobNoSpace, "the blob store is full");
    }
    unavailable(text)
}

/// Where S3 credentials come from (config-schema.json `blobs.s3.credentials`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum S3Credentials {
    /// `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (and
    /// `AWS_SESSION_TOKEN` when set) from the environment.
    Env,
    /// The instance or task role (EC2/ECS metadata, web identity).
    Instance,
}

/// An S3 or S3-compatible bucket (config-schema.json `blobs.s3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3Options {
    pub bucket: String,
    /// Keys live under this prefix (empty: the bucket root).
    pub prefix: String,
    /// An S3-compatible endpoint (MinIO, SeaweedFS, …); `None` is AWS.
    pub endpoint: Option<String>,
    pub region: String,
    /// `https://host/bucket/key` instead of `https://bucket.host/key`.
    pub path_style: bool,
    pub credentials: S3Credentials,
}

/// The blob store.
#[derive(Clone, Debug)]
pub struct BlobStore {
    inner: Arc<dyn ObjectStore>,
    /// The directory of a local store: it must exist to be ready (a local
    /// store would otherwise quietly recreate a deleted root).
    root: Option<std::path::PathBuf>,
    /// Promoted blobs read whole, and ranges read (shared by clones).
    reads: Arc<ReadCounts>,
    /// Index documents stored (shared by clones).
    docs: Arc<DocCounts>,
}

/// What [`BlobStore::put_doc`] asked of the object store so far, over
/// every clone of a store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DocWrites {
    /// Requests asking whether a document's blob is there already.
    pub checks: u64,
    /// Blobs written.
    pub writes: u64,
    pub bytes: u64,
    /// The time spent in both, summed over concurrent callers.
    pub time: std::time::Duration,
}

#[derive(Debug, Default)]
struct DocCounts {
    checks: std::sync::atomic::AtomicU64,
    writes: std::sync::atomic::AtomicU64,
    bytes: std::sync::atomic::AtomicU64,
    micros: std::sync::atomic::AtomicU64,
}

/// How a store's promoted blobs were read, for checks that a path never
/// buffers a whole archive.
#[derive(Debug, Default)]
struct ReadCounts {
    whole: std::sync::atomic::AtomicU64,
    ranges: std::sync::atomic::AtomicU64,
}

impl BlobStore {
    /// Promoted blobs read whole ([`BlobStore::read_promoted`]) and ranges
    /// read ([`BlobStore::read_range`]) through this store so far.
    pub fn read_counts(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.reads.whole.load(Relaxed),
            self.reads.ranges.load(Relaxed),
        )
    }

    /// The index documents stored through this store so far.
    pub fn doc_writes(&self) -> DocWrites {
        use std::sync::atomic::Ordering::Relaxed;
        DocWrites {
            checks: self.docs.checks.load(Relaxed),
            writes: self.docs.writes.load(Relaxed),
            bytes: self.docs.bytes.load(Relaxed),
            time: std::time::Duration::from_micros(self.docs.micros.load(Relaxed)),
        }
    }

    /// Blobs in a local directory, created if absent.
    pub fn local(dir: &std::path::Path) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(unavailable)?;
        let fs = LocalFileSystem::new_with_prefix(dir).map_err(store_error)?;
        Ok(Self {
            inner: Arc::new(fs),
            root: Some(dir.to_path_buf()),
            reads: Arc::default(),
            docs: Arc::default(),
        })
    }

    /// Over any object store (memory in tests).
    pub fn with_store(inner: Arc<dyn ObjectStore>) -> Self {
        Self {
            inner,
            root: None,
            reads: Arc::default(),
            docs: Arc::default(),
        }
    }

    /// Blobs in an S3 or S3-compatible bucket. Nothing is contacted here;
    /// [`BlobStore::probe`] (`/readyz`) tells whether the bucket answers.
    pub fn s3(o: &S3Options) -> Result<Self> {
        use object_store::aws::AmazonS3Builder;
        if o.bucket.is_empty() {
            return Err(unavailable("blobs.s3.bucket is empty"));
        }
        install_crypto_provider();
        let mut b = AmazonS3Builder::new()
            .with_bucket_name(&o.bucket)
            .with_region(&o.region)
            .with_virtual_hosted_style_request(!o.path_style)
            // Bounded: a store that does not answer fails a request within
            // seconds (and `/readyz` reports it) instead of minutes.
            .with_retry(object_store::RetryConfig {
                max_retries: 3,
                retry_timeout: std::time::Duration::from_secs(10),
                ..object_store::RetryConfig::default()
            });
        if let Some(endpoint) = &o.endpoint {
            b = b
                .with_endpoint(endpoint)
                .with_allow_http(endpoint.starts_with("http://"));
        }
        if o.credentials == S3Credentials::Env {
            let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
            let (Some(id), Some(secret)) = (var("AWS_ACCESS_KEY_ID"), var("AWS_SECRET_ACCESS_KEY"))
            else {
                return Err(unavailable(
                    "blobs.s3.credentials = \"env\" needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY",
                ));
            };
            b = b.with_access_key_id(id).with_secret_access_key(secret);
            if let Some(token) = var("AWS_SESSION_TOKEN") {
                b = b.with_token(token);
            }
        }
        let s3 = b.build().map_err(store_error)?;
        let prefix = o.prefix.trim_matches('/');
        let inner: Arc<dyn ObjectStore> = if prefix.is_empty() {
            Arc::new(s3)
        } else {
            Arc::new(object_store::prefix::PrefixStore::new(s3, prefix))
        };
        Ok(Self {
            inner,
            root: None,
            reads: Arc::default(),
            docs: Arc::default(),
        })
    }

    /// Streams `body` into staging, hashing as it goes. Refuses more than
    /// `limit` bytes with `request.too_large`. On any failure nothing is
    /// left behind.
    pub async fn stage(&self, mut body: ByteStream, limit: u64) -> Result<Staged> {
        let key = ObjPath::from(format!("staging/{}", registry_types::id::RowId::new()));
        let upload = self.inner.put_multipart(&key).await.map_err(store_error)?;
        let mut writer = WriteMultipart::new(upload);
        let mut hasher = Sha256::new();
        let mut size: u64 = 0;
        while let Some(chunk) = body.next().await {
            let chunk = match chunk {
                Ok(c) => c,
                Err(e) => {
                    let _ = writer.abort().await;
                    return Err(Error::new(
                        RegistryCode::RequestInvalid,
                        "the upload ended before its body was complete",
                    )
                    .with_detail(
                        serde_json::json!({ "field": "body", "problem": e.to_string() }),
                    ));
                }
            };
            size = size.saturating_add(chunk.len() as u64);
            if size > limit {
                let _ = writer.abort().await;
                return Err(Error::new(
                    RegistryCode::RequestTooLarge,
                    "the upload is larger than limits.max_upload",
                )
                .with_detail(serde_json::json!({ "limit_bytes": limit })));
            }
            hasher.update(&chunk);
            if let Err(e) = writer.wait_for_capacity(4).await {
                let _ = writer.abort().await;
                self.remove_staging(&key).await;
                return Err(store_error(e));
            }
            writer.put(chunk);
        }
        if let Err(e) = writer.finish().await {
            // The store may have finished the object, or left a partial
            // one behind, before it failed: remove whatever is there.
            self.remove_staging(&key).await;
            return Err(store_error(e));
        }
        let out: [u8; 32] = hasher.finalize().into();
        Ok(Staged {
            key,
            digest: Digest::from_bytes(out),
            size,
        })
    }

    /// Verifies a staged blob against `expect` and moves it to its content
    /// address (skipped when the address already holds it: the key fixes
    /// the bytes). Staging is removed either way.
    pub async fn promote(&self, staged: Staged, expect: Option<Digest>) -> Result<PromotedBlob> {
        if let Some(expected) = expect
            && expected != staged.digest
        {
            let actual = staged.digest;
            self.discard(staged).await;
            return Err(Error::new(
                RegistryCode::ArtifactDigestMismatch,
                "the upload's declared sha256 differs from the bytes received",
            )
            .with_detail(serde_json::json!({
                "declared": expected.to_string(),
                "actual": actual.to_string(),
            })));
        }
        let target = content_key(&staged.digest);
        let exists = match self.inner.head(&target).await {
            Ok(_) => true,
            Err(object_store::Error::NotFound { .. }) => false,
            Err(e) => return Err(store_error(e)),
        };
        if !exists && let Err(e) = self.inner.copy(&staged.key, &target).await {
            self.discard(staged).await;
            return Err(store_error(e));
        }
        let promoted = PromotedBlob {
            digest: staged.digest,
            size: staged.size,
        };
        self.discard(staged).await;
        Ok(promoted)
    }

    /// Removes a staged blob.
    pub async fn discard(&self, staged: Staged) {
        self.remove_staging(&staged.key).await;
    }

    /// Removes a staging object and, in a local store, the part files an
    /// unfinished multipart upload of it left (`<key>#<n>`).
    async fn remove_staging(&self, key: &ObjPath) {
        let _ = self.inner.delete(key).await;
        let (Some(root), Some(name)) = (&self.root, key.filename()) else {
            return;
        };
        let dir = root.join("staging");
        let prefix = format!("{name}#");
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().starts_with(&prefix) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }

    /// Stores an index document (same layout as any blob).
    pub async fn put_doc(&self, bytes: Bytes) -> Result<PromotedBlob> {
        use std::sync::atomic::Ordering::Relaxed;
        let digest = digest_of(&bytes);
        let size = bytes.len() as u64;
        let target = content_key(&digest);
        let started = std::time::Instant::now();
        self.docs.checks.fetch_add(1, Relaxed);
        match self.inner.head(&target).await {
            Ok(_) => {}
            Err(object_store::Error::NotFound { .. }) => {
                self.docs.writes.fetch_add(1, Relaxed);
                self.docs.bytes.fetch_add(size, Relaxed);
                self.inner
                    .put(&target, bytes.into())
                    .await
                    .map_err(store_error)?;
            }
            Err(e) => return Err(store_error(e)),
        }
        let took = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.docs.micros.fetch_add(took, Relaxed);
        Ok(PromotedBlob { digest, size })
    }

    /// [`Self::put_doc`] of a document of `digest` and `size` that is not
    /// held whole: `body` streams it. A small one is put at once.
    pub async fn put_doc_stream(&self, digest: Digest, size: u64, body: ByteStream) -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        if size <= SMALL_DOC {
            let parts: Vec<Bytes> = body.try_collect().await.map_err(unavailable)?;
            self.put_doc(parts.concat().into()).await?;
            return Ok(());
        }
        let started = std::time::Instant::now();
        self.docs.checks.fetch_add(1, Relaxed);
        match self.inner.head(&content_key(&digest)).await {
            Ok(_) => {}
            Err(object_store::Error::NotFound { .. }) => {
                self.docs.writes.fetch_add(1, Relaxed);
                self.docs.bytes.fetch_add(size, Relaxed);
                let staged = self.stage(body, size).await.map_err(|e| {
                    // No caller's upload: whoever streams it failed.
                    if e.code == RegistryCode::RequestInvalid {
                        return unavailable(e.detail.unwrap_or_default()["problem"].clone());
                    }
                    e
                })?;
                self.promote(staged, Some(digest)).await?;
            }
            Err(e) => return Err(store_error(e)),
        }
        let took = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.docs.micros.fetch_add(took, Relaxed);
        Ok(())
    }

    /// Reads a just-promoted blob whole, for its repository type's
    /// `validate` (at most `max` bytes).
    pub async fn read_promoted(&self, blob: &PromotedBlob, max: u64) -> Result<Bytes> {
        self.reads
            .whole
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if blob.size > max {
            return Err(Error::new(
                RegistryCode::RequestTooLarge,
                "the archive is too large to validate",
            )
            .with_detail(serde_json::json!({ "limit_bytes": max })));
        }
        self.inner
            .get(&content_key(&blob.digest))
            .await
            .map_err(store_error)?
            .bytes()
            .await
            .map_err(store_error)
    }

    /// Reads `len` bytes of a promoted blob from `offset` (fewer at its
    /// end), for a repository type's ranged archive reads (E04 R2).
    pub async fn read_range(&self, blob: &PromotedBlob, offset: u64, len: u64) -> Result<Bytes> {
        self.reads
            .ranges
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let end = offset.saturating_add(len).min(blob.size);
        if offset >= end {
            return Ok(Bytes::new());
        }
        self.inner
            .get_range(&content_key(&blob.digest), offset..end)
            .await
            .map_err(store_error)
    }

    /// Opens a granted blob, whole or a range of it.
    pub async fn open(&self, grant: &ReadGrant, range: Option<ByteRange>) -> Result<BlobBody> {
        let key = content_key(&grant.digest);
        if let Some(r) = range
            && r.end.is_some_and(|end| end < r.start)
        {
            return Err(self.unsatisfiable(&key, None).await);
        }
        let options = GetOptions {
            range: range.map(|r| match r.end {
                Some(end) => GetRange::Bounded(r.start..end.saturating_add(1)),
                None => GetRange::Offset(r.start),
            }),
            ..GetOptions::default()
        };
        let got = match self.inner.get_opts(&key, options).await {
            Ok(g) => g,
            Err(object_store::Error::NotFound { .. }) => {
                return Err(unavailable(format!(
                    "the blob {} is missing from the store",
                    grant.digest
                )));
            }
            // A range the blob cannot satisfy is the caller's, not the
            // store's, fault.
            Err(e) if range.is_some() => return Err(self.unsatisfiable(&key, Some(e)).await),
            Err(e) => return Err(store_error(e)),
        };
        let total = got.meta.size;
        let served = got.range.clone();
        let stream = got
            .into_stream()
            .map(|r| r.map_err(std::io::Error::other))
            .boxed();
        Ok(BlobBody {
            digest: grant.digest,
            total,
            range: served,
            stream,
        })
    }

    /// `request.range_not_satisfiable` with the blob's size, when the blob
    /// is there; else the store's error.
    async fn unsatisfiable(&self, key: &ObjPath, cause: Option<object_store::Error>) -> Error {
        match self.inner.head(key).await {
            Ok(meta) => Error::new(
                RegistryCode::RequestRangeNotSatisfiable,
                "the range is outside the blob",
            )
            .with_detail(serde_json::json!({ "size": meta.size })),
            Err(e) => store_error(cause.unwrap_or(e)),
        }
    }

    /// Whether the store answers: writes and removes a probe object.
    pub async fn probe(&self) -> Result<()> {
        if let Some(root) = &self.root
            && !root.is_dir()
        {
            return Err(unavailable(format!(
                "{} is not a directory",
                root.display()
            )));
        }
        let key = ObjPath::from("probe/readyz");
        self.inner
            .put(&key, Bytes::from_static(b"ok").into())
            .await
            .map_err(store_error)?;
        let _ = self.inner.delete(&key).await;
        Ok(())
    }

    /// Deletes staging objects last modified before `cutoff`: what a
    /// write interrupted by a crash left behind (`blobs.staging_ttl`, run
    /// by the scheduler tick). A staging object being written now is
    /// younger than any sensible TTL. Returns how many were deleted.
    ///
    /// On S3 it sees completed staging objects only: an incomplete
    /// multipart upload a crash left is not listed, and a bucket lifecycle
    /// rule `AbortIncompleteMultipartUpload` removes it (packaging/README.md,
    /// "S3 bucket"; story 1.4 review F4).
    pub async fn sweep_staging(&self, cutoff: std::time::SystemTime) -> Result<u64> {
        let prefix = ObjPath::from("staging");
        let mut listing = self.inner.list(Some(&prefix));
        let mut old = Vec::new();
        while let Some(meta) = listing.next().await {
            let meta = meta.map_err(store_error)?;
            if std::time::SystemTime::from(meta.last_modified) < cutoff {
                old.push(meta.location);
            }
        }
        let mut n = 0;
        for key in old {
            match self.inner.delete(&key).await {
                Ok(()) => n += 1,
                // Gone meanwhile (promoted, discarded or swept elsewhere).
                Err(object_store::Error::NotFound { .. }) => {}
                Err(e) => return Err(store_error(e)),
            }
        }
        // A local store keeps the parts of an unfinished multipart write
        // as `staging/<uuid>#<n>`, which listings skip.
        if let Some(root) = &self.root
            && let Ok(entries) = std::fs::read_dir(root.join("staging"))
        {
            for e in entries.flatten() {
                let part = e.file_name().to_string_lossy().contains('#');
                let modified = e.metadata().and_then(|m| m.modified()).ok();
                if part
                    && modified.is_some_and(|m| m < cutoff)
                    && std::fs::remove_file(e.path()).is_ok()
                {
                    n += 1;
                }
            }
        }
        Ok(n)
    }

    /// Every key in the store, sorted (tests and conformance only).
    #[doc(hidden)]
    pub async fn list_keys(&self) -> Result<Vec<String>> {
        let mut keys: Vec<String> = Vec::new();
        let mut listing = self.inner.list(None);
        while let Some(meta) = listing.next().await {
            keys.push(meta.map_err(store_error)?.location.to_string());
        }
        keys.sort();
        Ok(keys)
    }

    /// The blob stored at `digest`'s content address, if it is (E06: a
    /// runner's uploaded binary, staged again as each repository's file).
    pub async fn promoted(&self, digest: Digest) -> Result<Option<PromotedBlob>> {
        match self.inner.head(&content_key(&digest)).await {
            Ok(meta) => Ok(Some(PromotedBlob {
                digest,
                size: meta.size,
            })),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(store_error(e)),
        }
    }

    /// Whether a blob is stored at its content address.
    pub async fn exists(&self, digest: &Digest) -> Result<bool> {
        match self.inner.head(&content_key(digest)).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(e) => Err(store_error(e)),
        }
    }
}

/// Passes `stream` through while hashing it, and fails it at its end when
/// the bytes are not `expect`. The last chunk is held back until the hash
/// is known, so a reader never receives the whole of a mismatching body.
pub fn verify_digest(stream: ByteStream, expect: Digest) -> ByteStream {
    struct State {
        inner: ByteStream,
        hasher: Option<Sha256>,
        held: Option<Bytes>,
    }
    let state = State {
        inner: stream,
        hasher: Some(Sha256::new()),
        held: None,
    };
    futures_util::stream::unfold(state, move |mut st| async move {
        loop {
            let hasher = st.hasher.as_mut()?;
            match st.inner.next().await {
                Some(Ok(chunk)) => {
                    hasher.update(&chunk);
                    if let Some(prev) = st.held.replace(chunk) {
                        return Some((Ok(prev), st));
                    }
                }
                Some(Err(e)) => {
                    st.hasher = None;
                    return Some((Err(e), st));
                }
                None => {
                    let out: [u8; 32] = st.hasher.take()?.finalize().into();
                    let actual = Digest::from_bytes(out);
                    if actual != expect {
                        return Some((
                            Err(std::io::Error::other(format!(
                                "the bytes are {actual}, not the announced {expect}"
                            ))),
                            st,
                        ));
                    }
                    let last = st.held.take()?;
                    return Some((Ok(last), st));
                }
            }
        }
    })
    .boxed()
}

/// A [`ByteStream`] over bytes in memory.
pub fn bytes_stream(bytes: Bytes) -> ByteStream {
    futures_util::stream::once(async move { Ok(bytes) }).boxed()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, BlobStore) {
        let dir = tempfile::tempdir().unwrap();
        let s = BlobStore::local(dir.path()).unwrap();
        (dir, s)
    }

    fn files_under(dir: &std::path::Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p.strip_prefix(dir).unwrap().to_string_lossy().into_owned());
                }
            }
        }
        out.sort();
        out
    }

    /// Every document asks whether its blob is there; only new bytes are
    /// written. Clones count together.
    #[tokio::test]
    async fn stored_documents_are_counted() {
        let store = BlobStore::with_store(Arc::new(object_store::memory::InMemory::new()));
        assert_eq!(store.doc_writes(), DocWrites::default());
        for text in ["one", "one", "three"] {
            store.clone().put_doc(Bytes::from(text)).await.unwrap();
        }
        let d = store.doc_writes();
        assert_eq!((d.checks, d.writes, d.bytes), (3, 2, 8));
    }

    /// Story 1.4 crit 2: the blob criteria on a local directory and on an
    /// in-memory object store (S3 runs in `tests/s3.rs`).
    #[tokio::test]
    async fn conformance_on_a_local_directory() {
        let dirs = std::sync::Mutex::new(Vec::new());
        crate::conformance::run(|| {
            let dir = tempfile::tempdir().unwrap();
            let s = BlobStore::local(dir.path()).unwrap();
            dirs.lock().unwrap().push(dir);
            async move { s }
        })
        .await;
    }

    #[tokio::test]
    async fn conformance_in_memory() {
        crate::conformance::run(|| async {
            BlobStore::with_store(Arc::new(object_store::memory::InMemory::new()))
        })
        .await;
    }

    #[test]
    fn s3_needs_a_bucket_and_env_credentials_need_the_variables() {
        let mut o = S3Options {
            bucket: String::new(),
            prefix: String::new(),
            endpoint: Some("http://127.0.0.1:1".to_owned()),
            region: "us-east-1".to_owned(),
            path_style: true,
            credentials: S3Credentials::Instance,
        };
        assert_eq!(
            BlobStore::s3(&o).unwrap_err().code,
            RegistryCode::BlobUnavailable
        );
        o.bucket = "b".to_owned();
        // Instance credentials are looked up on first use, not here.
        assert!(BlobStore::s3(&o).is_ok());
    }

    /// The child side of [`env_credentials_need_both_variables`]: runs only
    /// in a child process whose environment that test set.
    const ENV_CHILD: &str = "REGISTRY_BLOB_TEST_ENV_CHILD";

    /// `credentials = "env"` refuses to build without both variables (or
    /// with an empty one) and builds with both. Each case runs this test
    /// again in a child process with its own environment, so the shared
    /// environment of the test threads is never changed.
    #[test]
    fn env_credentials_need_both_variables() {
        let o = S3Options {
            bucket: "b".to_owned(),
            prefix: String::new(),
            endpoint: Some("http://127.0.0.1:1".to_owned()),
            region: "us-east-1".to_owned(),
            path_style: true,
            credentials: S3Credentials::Env,
        };
        if let Ok(case) = std::env::var(ENV_CHILD) {
            let built = BlobStore::s3(&o);
            if case == "present" {
                assert!(built.is_ok(), "{built:?}");
            } else {
                let e = built.unwrap_err();
                assert_eq!(e.code, RegistryCode::BlobUnavailable);
                let problem = e.detail.unwrap()["problem"].as_str().unwrap().to_owned();
                assert!(problem.contains("AWS_ACCESS_KEY_ID"), "{problem}");
                assert!(problem.contains("AWS_SECRET_ACCESS_KEY"), "{problem}");
            }
            return;
        }
        let me = std::env::current_exe().unwrap();
        for (case, id, secret) in [
            ("missing", None, None),
            ("no-secret", Some("id"), None),
            ("empty-secret", Some("id"), Some("")),
            ("present", Some("id"), Some("secret")),
        ] {
            let mut cmd = std::process::Command::new(&me);
            cmd.args([
                "--exact",
                "tests::env_credentials_need_both_variables",
                "--test-threads=1",
            ])
            .env(ENV_CHILD, case)
            .env_remove("AWS_ACCESS_KEY_ID")
            .env_remove("AWS_SECRET_ACCESS_KEY")
            .env_remove("AWS_SESSION_TOKEN");
            if let Some(v) = id {
                cmd.env("AWS_ACCESS_KEY_ID", v);
            }
            if let Some(v) = secret {
                cmd.env("AWS_SECRET_ACCESS_KEY", v);
            }
            let out = cmd.output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "case {case}: {stdout}{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    /// A local store keeps the parts of an unfinished multipart write as
    /// `staging/<id>#<n>`, which listings skip: the sweep removes those
    /// older than the cutoff by their mtime and keeps younger ones.
    #[tokio::test]
    async fn the_sweep_removes_old_local_part_files() {
        let (dir, s) = store();
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let old = staging.join("01a00000-0000-7000-8000-000000000001#1");
        let young = staging.join("01a00000-0000-7000-8000-000000000002#1");
        std::fs::write(&old, b"part").unwrap();
        std::fs::write(&young, b"part").unwrap();
        let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(two_hours_ago)
            .unwrap();
        assert!(
            s.list_keys().await.unwrap().is_empty(),
            "listings skip parts"
        );
        let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        assert_eq!(s.sweep_staging(hour_ago).await.unwrap(), 1);
        assert!(!old.exists(), "the old part is removed");
        assert!(young.exists(), "a part being written now stays");
    }

    /// A key that is gone by the time the sweep deletes it is not counted.
    #[tokio::test]
    async fn the_sweep_counts_only_what_it_removed() {
        let s = BlobStore::with_store(Arc::new(Failing {
            inner: object_store::memory::InMemory::new(),
            fail_copy: false,
            fail_complete: false,
            gone_on_delete: true,
        }));
        let abandoned = s
            .stage(bytes_stream(Bytes::from_static(b"abandoned")), 100)
            .await
            .unwrap();
        drop(abandoned);
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        assert_eq!(s.sweep_staging(later).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn stage_promote_and_read_back() {
        let (dir, s) = store();
        let body = Bytes::from_static(b"hello blob");
        let staged = s.stage(bytes_stream(body.clone()), 1024).await.unwrap();
        assert_eq!(staged.digest(), digest_of(&body));
        let p = s.promote(staged, Some(digest_of(&body))).await.unwrap();
        let hex = p.digest().hex();
        assert_eq!(
            files_under(dir.path()),
            [format!("sha256/{}/{}/{hex}", &hex[0..2], &hex[2..4])]
        );
        let mut b = s
            .open(&ReadGrant::membership(p.digest()), None)
            .await
            .unwrap();
        let mut got = Vec::new();
        while let Some(c) = b.stream.next().await {
            got.extend_from_slice(&c.unwrap());
        }
        assert_eq!(got, body);
        assert_eq!(digest_of(&got), p.digest());
        let mut r = s
            .open(
                &ReadGrant::membership(p.digest()),
                Some(ByteRange {
                    start: 6,
                    end: Some(8),
                }),
            )
            .await
            .unwrap();
        assert_eq!(r.range, 6..9);
        assert_eq!(
            r.stream.next().await.unwrap().unwrap(),
            Bytes::from_static(b"blo")
        );
    }

    /// A range the blob cannot satisfy is the caller's 416, with the size;
    /// a missing blob stays the store's error.
    #[tokio::test]
    async fn an_unsatisfiable_range_is_416_not_a_store_error() {
        let (_dir, s) = store();
        let body = Bytes::from_static(b"hello blob");
        let staged = s.stage(bytes_stream(body.clone()), 1024).await.unwrap();
        let p = s.promote(staged, None).await.unwrap();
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
        let missing = ReadGrant::membership(digest_of(b"absent"));
        let e = s
            .open(
                &missing,
                Some(ByteRange {
                    start: 1,
                    end: None,
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::BlobUnavailable);
    }

    async fn collect(mut s: ByteStream) -> (Vec<u8>, Option<std::io::Error>) {
        let mut got = Vec::new();
        while let Some(c) = s.next().await {
            match c {
                Ok(b) => got.extend_from_slice(&b),
                Err(e) => return (got, Some(e)),
            }
        }
        (got, None)
    }

    /// A verified stream passes matching bytes whole, and fails a
    /// mismatching one before its last chunk.
    #[tokio::test]
    async fn verify_digest_never_hands_out_a_whole_mismatching_body() {
        let chunks = || {
            futures_util::stream::iter(vec![
                Ok(Bytes::from_static(b"one ")),
                Ok(Bytes::from_static(b"two ")),
                Ok(Bytes::from_static(b"three")),
            ])
            .boxed()
        };
        let good = digest_of(b"one two three");
        let (got, err) = collect(verify_digest(chunks(), good)).await;
        assert_eq!(got, b"one two three");
        assert!(err.is_none());
        let (got, err) = collect(verify_digest(chunks(), digest_of(b"other"))).await;
        assert_eq!(got, b"one two ", "the last chunk is withheld");
        assert!(err.unwrap().to_string().contains("not the announced"));
        let (got, err) = collect(verify_digest(bytes_stream(Bytes::new()), good)).await;
        assert!(
            got.is_empty() && err.is_some(),
            "an empty body is checked too"
        );
    }

    #[tokio::test]
    async fn identical_bytes_are_stored_once() {
        let (dir, s) = store();
        for _ in 0..3 {
            let st = s
                .stage(bytes_stream(Bytes::from_static(b"same")), 100)
                .await
                .unwrap();
            s.promote(st, None).await.unwrap();
        }
        s.put_doc(Bytes::from_static(b"same")).await.unwrap();
        assert_eq!(files_under(dir.path()).len(), 1);
    }

    #[tokio::test]
    async fn an_interrupted_or_oversized_upload_leaves_nothing() {
        let (dir, s) = store();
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
        assert!(
            files_under(dir.path()).is_empty(),
            "{:?}",
            files_under(dir.path())
        );
    }

    #[tokio::test]
    async fn a_digest_mismatch_is_refused_and_discarded() {
        let (dir, s) = store();
        let st = s
            .stage(bytes_stream(Bytes::from_static(b"abc")), 10)
            .await
            .unwrap();
        let e = s.promote(st, Some(digest_of(b"xyz"))).await.unwrap_err();
        assert_eq!(e.code, RegistryCode::ArtifactDigestMismatch);
        assert!(files_under(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn probe_answers_and_leaves_nothing() {
        let (dir, s) = store();
        s.probe().await.unwrap();
        assert!(files_under(dir.path()).is_empty());
        let gone = BlobStore::local(&dir.path().join("x")).unwrap();
        std::fs::remove_dir_all(dir.path()).unwrap();
        assert!(gone.probe().await.is_err());
    }

    /// An object store that fails where told to, over memory.
    #[derive(Debug)]
    struct Failing {
        inner: object_store::memory::InMemory,
        fail_copy: bool,
        fail_complete: bool,
        /// Deletes, then answers NotFound (someone else deleted first).
        gone_on_delete: bool,
    }

    impl std::fmt::Display for Failing {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Failing")
        }
    }

    fn boom() -> object_store::Error {
        object_store::Error::Generic {
            store: "Failing",
            source: "injected failure".into(),
        }
    }

    /// Completes the upload, then reports a failure (a lost response).
    #[derive(Debug)]
    struct LostCompletion(Box<dyn object_store::MultipartUpload>);

    #[async_trait::async_trait]
    impl object_store::MultipartUpload for LostCompletion {
        fn put_part(&mut self, data: object_store::PutPayload) -> object_store::UploadPart {
            self.0.put_part(data)
        }
        async fn complete(&mut self) -> object_store::Result<object_store::PutResult> {
            self.0.complete().await?;
            Err(boom())
        }
        async fn abort(&mut self) -> object_store::Result<()> {
            self.0.abort().await
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for Failing {
        async fn put_opts(
            &self,
            location: &ObjPath,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> object_store::Result<object_store::PutResult> {
            self.inner.put_opts(location, payload, opts).await
        }
        async fn put_multipart_opts(
            &self,
            location: &ObjPath,
            opts: object_store::PutMultipartOptions,
        ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
            let up = self.inner.put_multipart_opts(location, opts).await?;
            Ok(if self.fail_complete {
                Box::new(LostCompletion(up))
            } else {
                up
            })
        }
        async fn get_opts(
            &self,
            location: &ObjPath,
            options: GetOptions,
        ) -> object_store::Result<object_store::GetResult> {
            self.inner.get_opts(location, options).await
        }
        async fn get_ranges(
            &self,
            location: &ObjPath,
            ranges: &[std::ops::Range<u64>],
        ) -> object_store::Result<Vec<Bytes>> {
            self.inner.get_ranges(location, ranges).await
        }
        fn delete_stream(
            &self,
            locations: futures_util::stream::BoxStream<'static, object_store::Result<ObjPath>>,
        ) -> futures_util::stream::BoxStream<'static, object_store::Result<ObjPath>> {
            let gone = self.gone_on_delete;
            self.inner
                .delete_stream(locations)
                .map(move |r| match r {
                    Ok(path) if gone => Err(object_store::Error::NotFound {
                        path: path.to_string(),
                        source: "deleted by another sweeper".into(),
                    }),
                    other => other,
                })
                .boxed()
        }
        fn list(
            &self,
            prefix: Option<&ObjPath>,
        ) -> futures_util::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.inner.list(prefix)
        }
        async fn list_with_delimiter(
            &self,
            prefix: Option<&ObjPath>,
        ) -> object_store::Result<object_store::ListResult> {
            self.inner.list_with_delimiter(prefix).await
        }
        async fn copy_opts(
            &self,
            from: &ObjPath,
            to: &ObjPath,
            options: object_store::CopyOptions,
        ) -> object_store::Result<()> {
            if self.fail_copy {
                return Err(boom());
            }
            self.inner.copy_opts(from, to, options).await
        }
    }

    async fn every_key(s: &Arc<Failing>) -> Vec<String> {
        let mut keys: Vec<String> = s
            .list(None)
            .map(|m| m.unwrap().location.to_string())
            .collect()
            .await;
        keys.sort();
        keys
    }

    #[tokio::test]
    async fn a_failed_promotion_leaves_no_staging_object() {
        let inner = Arc::new(Failing {
            inner: object_store::memory::InMemory::new(),
            fail_copy: true,
            fail_complete: false,
            gone_on_delete: false,
        });
        let s = BlobStore::with_store(inner.clone());
        let st = s
            .stage(bytes_stream(Bytes::from_static(b"abc")), 10)
            .await
            .unwrap();
        assert_eq!(every_key(&inner).await.len(), 1, "staged");
        let e = s.promote(st, None).await.unwrap_err();
        assert_eq!(e.code, RegistryCode::BlobUnavailable);
        assert_eq!(every_key(&inner).await, Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_failed_completion_leaves_no_staging_object() {
        let inner = Arc::new(Failing {
            inner: object_store::memory::InMemory::new(),
            fail_copy: false,
            fail_complete: true,
            gone_on_delete: false,
        });
        let s = BlobStore::with_store(inner.clone());
        let e = s
            .stage(bytes_stream(Bytes::from_static(b"abc")), 10)
            .await
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::BlobUnavailable);
        assert_eq!(every_key(&inner).await, Vec::<String>::new());
    }

    #[tokio::test]
    async fn discard_removes_left_over_parts_in_a_local_store() {
        let (dir, s) = store();
        let st = s
            .stage(bytes_stream(Bytes::from_static(b"abc")), 10)
            .await
            .unwrap();
        let name = st.key.filename().unwrap().to_owned();
        std::fs::write(dir.path().join("staging").join(format!("{name}#3")), b"ab").unwrap();
        s.discard(st).await;
        assert!(
            files_under(dir.path()).is_empty(),
            "{:?}",
            files_under(dir.path())
        );
    }

    /// A document that is not held whole is stored as one that is: small,
    /// large, once, and only as the digest says.
    #[tokio::test]
    async fn a_streamed_document_is_stored_as_a_whole_one() {
        let (dir, s) = store();
        let streamed = |body: &[u8]| -> ByteStream {
            let chunks: Vec<_> = body.chunks(1 << 20).map(Bytes::copy_from_slice).collect();
            futures_util::stream::iter(chunks.into_iter().map(Ok)).boxed()
        };
        let small = vec![1; 3 << 20];
        let large: Vec<u8> = (0u32..3 << 20).flat_map(u32::to_le_bytes).collect();
        assert!(large.len() as u64 > SMALL_DOC);
        for body in [&small, &large] {
            let (digest, size) = (digest_of(body), body.len() as u64);
            for _ in 0..2 {
                s.put_doc_stream(digest, size, streamed(body))
                    .await
                    .unwrap();
            }
            let at = dir.path().join(content_key(&digest).to_string());
            assert!(std::fs::read(at).unwrap() == *body);
        }
        assert_eq!((s.doc_writes().checks, s.doc_writes().writes), (4, 2));
        let other = digest_of(b"other");
        let done = s.put_doc_stream(other, large.len() as u64, streamed(&large));
        assert!(done.await.is_err());
        let cut = futures_util::stream::iter([Err(std::io::Error::other("gone"))]).boxed();
        let e = s
            .put_doc_stream(other, SMALL_DOC + 1, cut)
            .await
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::BlobUnavailable, "no bad request");
        assert_eq!(files_under(dir.path()).len(), 2);
    }
}

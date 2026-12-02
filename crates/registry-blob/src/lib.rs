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
//! code (story 1.4 adds the S3 constructor).

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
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

/// The blob store.
#[derive(Clone, Debug)]
pub struct BlobStore {
    inner: Arc<dyn ObjectStore>,
    /// The directory of a local store: it must exist to be ready (a local
    /// store would otherwise quietly recreate a deleted root).
    root: Option<std::path::PathBuf>,
}

impl BlobStore {
    /// Blobs in a local directory, created if absent.
    pub fn local(dir: &std::path::Path) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(unavailable)?;
        let fs = LocalFileSystem::new_with_prefix(dir).map_err(store_error)?;
        Ok(Self {
            inner: Arc::new(fs),
            root: Some(dir.to_path_buf()),
        })
    }

    /// Over any object store (S3 in story 1.4, memory in tests).
    pub fn with_store(inner: Arc<dyn ObjectStore>) -> Self {
        Self { inner, root: None }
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
                return Err(store_error(e));
            }
            writer.put(chunk);
        }
        writer.finish().await.map_err(store_error)?;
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
        if !exists {
            self.inner
                .copy(&staged.key, &target)
                .await
                .map_err(store_error)?;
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
        let _ = self.inner.delete(&staged.key).await;
    }

    /// Stores an index document (same layout as any blob).
    pub async fn put_doc(&self, bytes: Bytes) -> Result<PromotedBlob> {
        let digest = digest_of(&bytes);
        let size = bytes.len() as u64;
        let target = content_key(&digest);
        match self.inner.head(&target).await {
            Ok(_) => {}
            Err(object_store::Error::NotFound { .. }) => {
                self.inner
                    .put(&target, bytes.into())
                    .await
                    .map_err(store_error)?;
            }
            Err(e) => return Err(store_error(e)),
        }
        Ok(PromotedBlob { digest, size })
    }

    /// Reads a just-promoted blob whole, for its repository type's
    /// `validate` (at most `max` bytes).
    pub async fn read_promoted(&self, blob: &PromotedBlob, max: u64) -> Result<Bytes> {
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

    /// Opens a granted blob, whole or a range of it.
    pub async fn open(&self, grant: &ReadGrant, range: Option<ByteRange>) -> Result<BlobBody> {
        let key = content_key(&grant.digest);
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

    /// Whether a blob is stored at its content address.
    pub async fn exists(&self, digest: &Digest) -> Result<bool> {
        match self.inner.head(&content_key(digest)).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(e) => Err(store_error(e)),
        }
    }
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
}

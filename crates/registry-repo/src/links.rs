//! What stored files name (E09 story 4): recorded when a file is taken in,
//! and read here for the files an older build took in without recording it.

use crate::types::{ArchiveReader, FileLinks, RepoType, ValidatedArtifact};
use crate::{BlobRange, Repos, unless_unreadable};
use registry_store::{Job, LinkCoverage, Outbox, Store, StoreError};
use registry_types::id::ArtifactId;
use registry_types::{Error, Millis, RegistryCode, Result};
use std::sync::Arc;

/// Most files one pass of the sweep queues.
pub const SCAN_BATCH: i64 = 100;
/// A file whose reading went dead is tried again after this long: its blob
/// may be readable by then, and the others go first meanwhile.
const RETRY_DEAD: Millis = 3_600_000;

/// What one pass of the sweep found, over every type that records links.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkSweep {
    /// Files it queued for reading.
    pub queued: usize,
    /// Before it.
    pub coverage: LinkCoverage,
}

/// The links of a file, from the `facts` this build made of it.
pub(crate) fn of(
    t: &dyn RepoType,
    package: &str,
    filename: &str,
    facts: &serde_json::Value,
) -> FileLinks {
    if !t.names_links(package) {
        return FileLinks::default();
    }
    let links = t.links(facts);
    if let Some(problem) = &links.problem {
        tracing::warn!(
            repo_type = %t.manifest().name,
            package,
            filename,
            problem,
            event = "links.incomplete",
            "not everything this file names could be read"
        );
    }
    links
}

impl<S: Store> Repos<S> {
    /// One pass of the sweep: queues a job for each of the next files not
    /// read yet, at most [`SCAN_BATCH`]. Repeated, it changes nothing: a
    /// file's job is open once, and a file read is no longer found.
    pub async fn queue_link_scans(&self) -> Result<LinkSweep> {
        let now = self.clock.now();
        let mut ob = Outbox::new();
        let mut out = LinkSweep::default();
        for t in self.types.all().iter().filter(|t| t.has_links()) {
            let name = &t.manifest().name;
            let c = self.store.link_coverage(name, None).await?;
            out.coverage.unread += c.unread;
            out.coverage.incomplete += c.incomplete;
            let left = SCAN_BATCH - i64::try_from(ob.jobs.len()).unwrap_or(SCAN_BATCH);
            if c.unread == 0 || left == 0 {
                continue;
            }
            for f in self
                .store
                .unread_files(name, now.saturating_sub(RETRY_DEAD), left)
                .await?
            {
                ob.job(registry_store::kinds::links_scan_job(f));
            }
        }
        out.queued = ob.jobs.len();
        if out.queued > 0 {
            self.store.write_outbox(ob, now).await?;
        }
        Ok(out)
    }

    /// Runs a `links.scan` job: reads one stored file through its type and
    /// records what it names. A blob that cannot be read fails the job.
    pub async fn scan_links(&self, job: &Job) -> Result<Outbox> {
        let id: ArtifactId = job.payload["artifact_id"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                Error::new(RegistryCode::RequestInvalid, "a link scan without its file")
            })?;
        let a = self.store.artifact(id).await?.ok_or(StoreError::NotFound)?;
        let t = self
            .types
            .get(&a.repo_type)
            .filter(|t| t.has_links())
            .ok_or(StoreError::NotFound)?;
        let links = if t.names_links(&a.package) {
            let blob = self.blobs.promoted(a.digest).await?.ok_or_else(|| {
                Error::new(
                    RegistryCode::BlobUnavailable,
                    "the file's blob is not stored",
                )
                .with_detail(serde_json::json!({ "digest": a.digest.to_string() }))
            })?;
            // Read by ranges, off the runtime: a package can be large, and
            // nobody waits for this.
            let archive = ArchiveReader::new(Arc::new(BlobRange {
                blobs: self.blobs.clone(),
                blob,
                rt: tokio::runtime::Handle::current(),
            }));
            let probe = archive.clone();
            let v = ValidatedArtifact {
                purl: a.purl.clone(),
                package: a.package.clone(),
                version: a.version.clone(),
                filename: a.filename.clone(),
                media_type: a.media_type.clone(),
                sidecars: Vec::new(),
            };
            let reader = Arc::clone(&t);
            let facts = tokio::task::spawn_blocking(move || reader.facts(&v, &archive))
                .await
                .map_err(|e| {
                    Error::new(
                        RegistryCode::BlobUnavailable,
                        format!("reading the file ended without a result: {e}"),
                    )
                })?;
            match unless_unreadable(facts, &probe)? {
                Ok(facts) => of(t.as_ref(), &a.package, &a.filename, &facts),
                // Taken in once, and no longer read by its type.
                Err(e) => FileLinks {
                    problem: Some(
                        format!("{}: {}", e.code, e.message)
                            .chars()
                            .take(300)
                            .collect(),
                    ),
                    ..FileLinks::default()
                },
            }
        } else {
            FileLinks::default()
        };
        self.store
            .record_links(id, &links, self.clock.now())
            .await?;
        Ok(Outbox::new())
    }
}

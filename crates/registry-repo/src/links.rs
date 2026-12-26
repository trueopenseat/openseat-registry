//! What stored files name (E09 story 4): recorded when a file is taken in,
//! and read here for the files an older build took in without recording it.

use crate::types::{ArchiveReader, FileLinks, GapKind, LinkGap, RepoType, ValidatedArtifact};
use crate::{BlobRange, Repos, unless_unreadable};
use registry_store::{Job, LinkCoverage, LinkScope, Outbox, Store, StoreError};
use registry_types::event::kind;
use registry_types::id::{ArtifactId, RepoId};
use registry_types::{Error, Millis, RegistryCode, Result};
use std::sync::Arc;

/// Most files queued for reading at once.
pub const SCAN_BATCH: i64 = 100;
/// A file whose reading went dead is tried again after this long: its blob
/// may be readable by then, and the others go first meanwhile.
const RETRY_DEAD: Millis = 3_600_000;

/// What one pass of the sweep did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkSweep {
    /// Enough are queued already; nothing was looked for.
    Busy,
    /// It queued this many files for reading.
    Queued(usize),
    /// Nothing is left that can be read now. What is still unread waits for
    /// its next try.
    Idle(LinkCoverage),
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
    if let Some(gap) = &links.gap {
        tracing::info!(
            repo_type = %t.manifest().name,
            package,
            filename,
            gap = gap.kind.as_str(),
            reason = %gap.reason,
            event = "links.unknown",
            "this file may name others than those recorded"
        );
    }
    links
}

/// What the gate judges a file by besides its own state: the decisions of
/// `repos` on what it names, and on what names it. `None` for a type that
/// records no links, whose downloads then ask the store nothing more.
pub(crate) fn scope(t: &dyn RepoType, repos: &[RepoId]) -> Option<LinkScope> {
    t.links_reader()?;
    Some(LinkScope {
        names: t.link_names()?,
        repos: repos.to_vec(),
    })
}

impl<S: Store> Repos<S> {
    /// One pass of the sweep: queues a job for each of the next files not
    /// read yet, so that at most [`SCAN_BATCH`] are queued. Repeated, it
    /// changes nothing: a file's job is open once, and a file read is no
    /// longer found.
    pub async fn queue_link_scans(&self) -> Result<LinkSweep> {
        let open = self.store.queue_depth(kind::LINKS_SCAN).await?;
        if open * 2 > SCAN_BATCH {
            return Ok(LinkSweep::Busy);
        }
        let now = self.clock.now();
        let mut ob = Outbox::new();
        let types = self.types.all();
        let types: Vec<(&str, i64)> = types
            .iter()
            .filter_map(|t| Some((t.manifest().name.as_str(), t.links_reader()?)))
            .collect();
        for (name, reader) in &types {
            let queued = i64::try_from(ob.jobs.len()).unwrap_or(SCAN_BATCH);
            let left = SCAN_BATCH - open - queued;
            if left <= 0 {
                break;
            }
            let retry = now.saturating_sub(RETRY_DEAD);
            for f in self.store.unread_files(name, *reader, retry, left).await? {
                ob.job(registry_store::kinds::links_scan_job(f));
            }
        }
        if !ob.jobs.is_empty() {
            let queued = ob.jobs.len();
            self.store.write_outbox(ob, now).await?;
            return Ok(LinkSweep::Queued(queued));
        }
        if open > 0 {
            return Ok(LinkSweep::Busy);
        }
        let mut all = LinkCoverage::default();
        for (name, reader) in &types {
            let c = self.store.link_coverage(name, *reader, None).await?;
            all.unread += c.unread;
            all.unreadable += c.unreadable;
            all.dynamic += c.dynamic;
        }
        Ok(LinkSweep::Idle(all))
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
        let t = self.types.get(&a.repo_type).ok_or(StoreError::NotFound)?;
        let reader = t.links_reader().ok_or(StoreError::NotFound)?;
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
            let of_type = Arc::clone(&t);
            let facts = tokio::task::spawn_blocking(move || of_type.facts(&v, &archive))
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
                    links: Vec::new(),
                    gap: Some(LinkGap {
                        kind: GapKind::Unreadable,
                        reason: format!("{}: {}", e.code, e.message)
                            .chars()
                            .take(300)
                            .collect(),
                    }),
                },
            }
        } else {
            FileLinks::default()
        };
        self.store
            .record_links(id, reader, &links, self.clock.now())
            .await?;
        Ok(Outbox::new())
    }
}

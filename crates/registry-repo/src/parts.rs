//! Package renders in groups (E09 story 3): what a proxy's root needs of
//! its packages, for a type whose upstream has an index. A first sync makes
//! them from the entries it has just recorded; a root render makes those
//! that are missing, of a first sync that was cut off for one, from the
//! stored rows. Either way a package's files are seen through
//! [`listed_upstream`], as by any other render, so its documents are the
//! same.
//!
//! Only packages with nothing but their upstream's word are made here. One
//! that has a membership or a decision ([`Repos::touched`]) is rendered by
//! itself, which reads both. A change to a package, made while its group
//! is, queues a render that begins later. Where that one is done first, it
//! wins if it stored a document, and leaves no trace if it found none to
//! remove. So the store takes a group's documents only of packages that
//! nothing changed since ([`registry_store::IndexDocRepo::put_package_docs`]); the others
//! have none then, and are rendered with those that never were.

use crate::texts::{Kept, Place, Texts};
use crate::types::{Doc, MemberFileView, RenderCtx, RepoType, TypeError};
use crate::{
    Repos, listed_upstream, of_the_type, on_disk, permits, qualify_parts, settings, types,
};
use futures_util::{StreamExt as _, TryStreamExt as _};
use registry_blob::digest_of;
use registry_store::{
    PackageState, PackageStates, Render, Repository, Store, StoreError, UpstreamFile,
};
use registry_types::{Digest, Error, RegistryCode, RepoKind, Result};
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use tokio::task::JoinSet;

/// Groups of one [`Making`] at work at once: a caller with more waits.
const GROUPS: usize = 4;
/// Documents of a group put in the blob store at once.
const PUTS: usize = 16;

/// A package and the files its upstream lists.
pub(crate) type Listed = (String, Vec<UpstreamFile>);

/// What came of the groups.
pub(crate) struct Made {
    /// The parts made, on disk.
    pub(crate) kept: Kept,
    pub(crate) rendered: usize,
    pub(crate) failed: BTreeMap<String, Error>,
    /// Those that something changed meanwhile: nothing is stored of them.
    pub(crate) changed: Vec<String>,
}

impl Made {
    pub(crate) fn new(kept: Kept) -> Self {
        Self {
            kept,
            rendered: 0,
            failed: BTreeMap::new(),
            changed: Vec::new(),
        }
    }
}

/// What came of one group, whose parts are in the making's texts.
#[derive(Default)]
struct GroupMade {
    parts: Vec<(Digest, Place)>,
    rendered: usize,
    failed: BTreeMap<String, Error>,
    changed: Vec<String>,
}

/// Groups being made, all in one place among the renders. Dropped, it
/// stops what still runs.
pub(crate) struct Making<S: Store + Send + Sync> {
    repos: Repos<S>,
    of: Arc<(Repository, Arc<dyn RepoType>, RenderCtx)>,
    render: Render,
    running: JoinSet<Result<GroupMade>>,
    made: Made,
    /// The first group's failure: the others end before it is reported, so
    /// that what they made is there for who takes the work up.
    failed: Option<Error>,
}

/// One package's documents by its type, its parts under its name. A type
/// that panics on a package fails that package: not the root that renders
/// others beside it, nor the worker of its render job.
pub(crate) fn render_caught(
    t: &dyn RepoType,
    ctx: &RenderCtx,
    pkg: &str,
    files: &[MemberFileView],
) -> std::result::Result<Vec<Doc>, TypeError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        t.render_package(ctx, pkg, files)
    }))
    .unwrap_or_else(|_| {
        let code = RegistryCode::ExtScriptError;
        Err(TypeError::new(code.as_str(), "the type panicked"))
    })
}

impl<S: Store + Send + Sync> Repos<S> {
    /// Whether `repo`'s packages are what its upstream's index lists, and
    /// their renders so can be made in groups.
    pub(crate) fn in_groups(&self, repo: &Repository, t: &dyn RepoType) -> bool {
        repo.kind == RepoKind::Proxy
            && t.script_digest().is_none()
            && self.has_index(repo)
            && settings::RepoSettings::parse(repo.kind, &repo.config)
                .is_ok_and(|s| s.index_mode == settings::IndexMode::Upstream)
    }

    /// The packages of `repo` with a membership or a decision.
    pub(crate) async fn touched(&self, repo: &Repository) -> Result<HashSet<String>> {
        let mut out: HashSet<String> = self.open_names(repo).await?.into_iter().collect();
        out.extend(self.store.decided_packages(repo.id).await?);
        Ok(out)
    }

    /// Groups of `of`'s packages, rendered at the place `render`; their
    /// parts are kept beside the ones in `kept`.
    pub(crate) fn making(
        &self,
        of: Arc<(Repository, Arc<dyn RepoType>, RenderCtx)>,
        render: Render,
        kept: Kept,
    ) -> Making<S> {
        Making {
            repos: self.clone(),
            of,
            render,
            running: JoinSet::new(),
            made: Made::new(kept),
            failed: None,
        }
    }
}

impl<S: Store + Send + Sync> Making<S> {
    /// Renders and stores the documents of `packages`, which weigh about
    /// `weight` bytes, beside the groups before them; waits while enough of
    /// those are at work.
    pub(crate) async fn make(&mut self, packages: Vec<Listed>, weight: u64) -> Result<()> {
        if packages.is_empty() {
            return Ok(());
        }
        while self.running.len() >= GROUPS {
            self.next().await;
        }
        if self.failed.is_some() {
            return self.all_ended().await;
        }
        let permit = self
            .repos
            .fills
            .clone()
            .acquire_many_owned(permits(Some(weight), self.repos.max_fills))
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let (repos, of, render) = (self.repos.clone(), self.of.clone(), self.render);
        let texts = self.made.kept.texts.clone();
        self.running.spawn(async move {
            let _permit = permit;
            repos.make_group(of, packages, render, texts).await
        });
        Ok(())
    }

    async fn next(&mut self) {
        let made = match self.running.join_next().await {
            None => return,
            Some(Ok(made)) => made,
            Some(Err(e)) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Some(Err(e)) => Err(StoreError::Unavailable(e.to_string()).into()),
        };
        match made {
            Ok(made) => {
                self.made.kept.at.extend(made.parts);
                self.made.rendered += made.rendered;
                self.made.failed.extend(made.failed);
                self.made.changed.extend(made.changed);
            }
            Err(e) => {
                self.failed.get_or_insert(e);
            }
        }
    }

    async fn all_ended(&mut self) -> Result<()> {
        while !self.running.is_empty() {
            self.next().await;
        }
        self.failed.take().map_or(Ok(()), Err)
    }

    /// Once all are stored.
    pub(crate) async fn end(mut self) -> Result<Made> {
        self.all_ended().await?;
        Ok(self.made)
    }
}

impl<S: Store + Send + Sync> Repos<S> {
    async fn make_group(
        &self,
        of: Arc<(Repository, Arc<dyn RepoType>, RenderCtx)>,
        packages: Vec<Listed>,
        render: Render,
        texts: Arc<Texts>,
    ) -> Result<GroupMade> {
        // Declared first: it goes after the documents.
        let _turn = texts.turn.clone();
        let shared = of.clone();
        // Off the runtime's threads: rendering is work for the processor.
        let (docs, seen, mut made) = tokio::task::spawn_blocking(move || {
            // `texts`, and with it a sync's turn, until this is through.
            let texts = texts;
            let (repo, t, ctx) = &*shared;
            let mut made = GroupMade::default();
            let mut docs = Vec::new();
            // As the entries say: no decision, and these files.
            let mut seen = PackageStates {
                settings: repo.revision,
                ..Default::default()
            };
            for (pkg, rows) in packages {
                let state = PackageState {
                    files: i64::try_from(rows.len()).unwrap_or(i64::MAX),
                    refreshed_at: rows.iter().map(|r| r.refreshed_at).max(),
                    ..Default::default()
                };
                seen.packages.insert(pkg.clone(), state);
                let files = listed_upstream(
                    t.as_ref(),
                    repo,
                    &pkg,
                    Vec::new(),
                    &Default::default(),
                    rows,
                );
                let of_it = render_caught(t.as_ref(), ctx, &pkg, &files)
                    .map_err(TypeError::into_render_error)
                    .and_then(|docs| qualify_parts(t.as_ref(), &pkg, docs));
                match of_it {
                    Ok(of_it) => {
                        made.rendered += 1;
                        for d in of_it.iter().filter(|d| types::is_part(&d.variant)) {
                            let at = texts.add(&d.bytes).map_err(on_disk)?;
                            made.parts.push((digest_of(&d.bytes), at));
                        }
                        docs.extend(of_it.into_iter().map(|d| (pkg.clone(), d)));
                    }
                    Err(e) if of_the_type(&e) => {
                        made.failed.insert(pkg, e);
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok((docs, seen, made))
        })
        .await
        .map_err(|e| StoreError::Unavailable(e.to_string()))??;
        let (repo, t, _) = &*of;
        let rows: Vec<_> = futures_util::stream::iter(docs)
            .map(async |(pkg, d)| {
                Ok::<_, Error>((pkg, self.put_doc_blob(repo, t, d, render).await?))
            })
            .buffer_unordered(PUTS)
            .try_collect()
            .await?;
        let mut of: BTreeMap<String, Vec<_>> = BTreeMap::new();
        for (pkg, row) in rows {
            of.entry(pkg).or_default().push(row);
        }
        let docs = of.into_iter().collect();
        let changed = self.store.put_package_docs(&[repo.id], seen, docs).await?;
        made.rendered -= changed.len();
        made.changed = changed.into_iter().collect();
        Ok(made)
    }
}

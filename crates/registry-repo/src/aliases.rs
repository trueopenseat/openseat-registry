//! Which file an alias path names (story 9.1, AD-5; E09 story 3): Julia's
//! `package/<uuid>/<tree hash>`.
//!
//! A hosted repository's aliases are documents its renders store. A proxy
//! has them only for the files it fetched: General names 176 539 versions,
//! and a document for each was most of what a first sync wrote. The file of
//! any other version is found by its upstream URL, which gives a package's
//! name and no more: what is served is taken from the package's view, by
//! the function that lists its versions in the registry, so a path answers
//! if and only if the registry names it. An alias is only a name: the
//! download that follows passes the live gate.
//!
//! Nothing here asks an upstream, writes, or queues a job.

use crate::types::{ALIAS_VARIANT, MemberFileView, RepoType};
use crate::views::{Upstream, View};
use crate::{Repos, Result};
use registry_store::{Repository, Store, UpstreamFile};
use registry_types::{DecisionState, RepoKind};
use std::collections::BTreeSet;
use std::sync::Arc;

/// Files of one URL that are looked at. General has four at most; an
/// upstream that lists more is not served by it.
const MOST: usize = 100;

/// A file of a repository by its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliasTarget {
    pub package: String,
    pub version: String,
    pub filename: String,
}

/// What one repository, a virtual's member or itself, knows of a key.
struct Known {
    repo: Repository,
    /// The packages whose render stored an alias under the key.
    stored: BTreeSet<String>,
    /// The files observed under the key's upstream URL.
    observed: Vec<UpstreamFile>,
}

impl<S: Store + Send + Sync> Repos<S> {
    /// The file the alias path `key` names in `view` of `repo`; `None`
    /// when it names none (another repository's hash, a wrong UUID), or
    /// files of more than one package. When every file it names is refused
    /// by the gate, one of them, whose download answers the refusal.
    pub async fn alias_target(
        &self,
        repo: &Repository,
        view: &View,
        key: &str,
    ) -> Result<Option<AliasTarget>> {
        let t = self.repo_type(repo)?;
        let url = t.upstream().and_then(|c| c.alias_url(key));
        let (Some(url), RepoKind::Proxy | RepoKind::Virtual) = (url, repo.kind) else {
            return self.stored_alias(repo, key).await;
        };
        let known = if repo.kind == RepoKind::Virtual {
            let mut out = Vec::new();
            for m in self.members(repo).await? {
                out.push(self.known_of(m.repo, key, &url).await?);
            }
            out
        } else {
            vec![self.known_of(repo.clone(), key, &url).await?]
        };
        if known.iter().any(|k| k.observed.len() > MOST) {
            tracing::warn!(repo = %repo.id, key, "more than {MOST} upstream files have one URL; not served");
            return Ok(None);
        }
        let packages: BTreeSet<&String> = known
            .iter()
            .flat_map(|k| k.stored.iter().chain(k.observed.iter().map(|f| &f.package)))
            .collect();
        let mut named: Vec<Vec<AliasTarget>> = Vec::new();
        for package in packages {
            let listed = self.listed_under(repo, &t, key, package).await?;
            if !listed.is_empty() {
                named.push(listed);
            }
        }
        if named.len() > 1 {
            let packages: Vec<&str> = named.iter().map(|l| l[0].package.as_str()).collect();
            tracing::warn!(repo = %repo.id, key, ?packages, "an alias names files of more than one package; not served");
            return Ok(None);
        }
        let listed = named.pop().unwrap_or_default();
        if matches!(view, View::Live) && !listed.is_empty() {
            return Ok(listed.into_iter().next());
        }
        // In a dated view also what is refused now: the day may have it.
        let mut all = listed;
        for r in self.refused_under(repo, &t, key, &known).await? {
            if all.iter().all(|a| a.package == r.package) && !all.contains(&r) {
                all.push(r);
            }
        }
        // A dated view lists the files of its day, which need not be the
        // one that is served live.
        if !matches!(view, View::Live)
            && all.len() > 1
            && let Some(package) = all.first().map(|a| a.package.clone())
        {
            let then = self.view_files(repo, view, &package).await?;
            if let Some(i) = all.iter().position(|a| {
                then.iter()
                    .any(|f| f.version == a.version && f.filename == a.filename)
            }) {
                return Ok(Some(all.swap_remove(i)));
            }
        }
        Ok(all.into_iter().next())
    }

    async fn known_of(&self, repo: Repository, key: &str, url: &str) -> Result<Known> {
        let stored = self.alias_owners(&repo, key).await?;
        let observed = if repo.kind == RepoKind::Proxy {
            self.store
                .upstream_files_by_url(repo.id, url, MOST + 1)
                .await?
        } else {
            Vec::new()
        };
        Ok(Known {
            repo,
            stored,
            observed,
        })
    }

    /// The packages of `repo` whose render stored an alias under `key`.
    async fn alias_owners(&self, repo: &Repository, key: &str) -> Result<BTreeSet<String>> {
        let variants = self.store.index_doc_variants(repo.id, key).await?;
        Ok(variants
            .iter()
            .filter_map(|v| v.strip_prefix(ALIAS_VARIANT)?.strip_prefix(':'))
            .map(str::to_owned)
            .collect())
    }

    /// The versions of `package` that `repo` lists under `key`: those it
    /// fetched first, which need no fetch, then by version, highest first.
    async fn listed_under(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        key: &str,
        package: &str,
    ) -> Result<Vec<AliasTarget>> {
        let files = self.package_files(repo, package).await?;
        let fetched = |filename: &str| {
            files
                .iter()
                .any(|f| f.filename == filename && f.digest.is_some())
        };
        let mut named = t.files_under_alias(key, &files);
        named.sort_by_key(|(_, filename)| !fetched(filename));
        Ok(named
            .into_iter()
            .map(|(version, filename)| AliasTarget {
                package: package.to_owned(),
                version,
                filename,
            })
            .collect())
    }

    /// The files `key` names that the repository has, or holds back, and does
    /// not list: the gate refuses them, and their download says why. Of the
    /// repository that answers for the package; highest version first.
    ///
    /// Which path a file has is told by what it was when it was fetched, not
    /// by what its upstream lists under its name now: a version given
    /// another tree since has no path of that tree.
    async fn refused_under(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        key: &str,
        known: &[Known],
    ) -> Result<Vec<AliasTarget>> {
        let mut out: Vec<AliasTarget> = Vec::new();
        for k in known {
            let mut observed: Vec<&UpstreamFile> = k.observed.iter().collect();
            if let Some(codec) = t.upstream() {
                observed.sort_by(|a, b| codec.version_order(&b.version, &a.version));
            }
            let mut files: Vec<AliasTarget> = observed
                .into_iter()
                .map(|f| AliasTarget {
                    package: f.package.clone(),
                    version: f.version.clone(),
                    filename: f.filename.clone(),
                })
                .collect();
            // One its upstream no longer lists.
            for package in &k.stored {
                files.extend(self.stored_alias_of(&k.repo, key, package).await?);
            }
            for f in files {
                if out.contains(&f) || !self.is_refused(&k.repo, t, key, &f).await? {
                    continue;
                }
                let answers = repo.kind != RepoKind::Virtual
                    || self
                        .virtual_live_files(repo, &f.package, Upstream::Recorded, &mut false)
                        .await?
                        .1
                        .is_some_and(|m| m.id == k.repo.id);
                if answers {
                    out.push(f);
                }
            }
        }
        let packages: BTreeSet<&str> = out.iter().map(|f| f.package.as_str()).collect();
        if packages.len() > 1 {
            return Ok(Vec::new());
        }
        Ok(out)
    }

    /// Whether the gate refuses the file and the bytes it has are those
    /// that `key` names.
    async fn is_refused(
        &self,
        repo: &Repository,
        t: &Arc<dyn RepoType>,
        key: &str,
        f: &AliasTarget,
    ) -> Result<bool> {
        let Some(decision) = self
            .store
            .current_decision_for_file(repo.id, &f.package, &f.version, &f.filename)
            .await?
            .filter(|d| {
                // Published, it is not refused: the view leaves it out for
                // another reason. Rejected, it never was the repository's.
                !matches!(
                    d.state,
                    DecisionState::Published | DecisionState::Yanked | DecisionState::Rejected
                )
            })
        else {
            return Ok(false);
        };
        let Some(artifact) = self.store.artifact(decision.artifact_id).await? else {
            return Ok(false);
        };
        let file = MemberFileView {
            version: artifact.version,
            filename: artifact.filename,
            digest: Some(artifact.digest),
            size: artifact.size,
            yanked: false,
            facts: artifact.facts,
            uploaded_at: None,
            yank_reason: None,
            yanked_at: None,
            provenance: false,
            tags: Vec::new(),
            deprecated: None,
        };
        Ok(!t.files_under_alias(key, &[file]).is_empty())
    }

    /// The file a stored alias names, by the one package that has it.
    async fn stored_alias(&self, repo: &Repository, key: &str) -> Result<Option<AliasTarget>> {
        let owners = self.alias_owners(repo, key).await?;
        if owners.len() > 1 {
            tracing::warn!(repo = %repo.id, key, packages = ?owners, "an alias names files of more than one package; not served");
            return Ok(None);
        }
        match owners.first() {
            Some(package) => self.stored_alias_of(repo, key, package).await,
            None => Ok(None),
        }
    }

    async fn stored_alias_of(
        &self,
        repo: &Repository,
        key: &str,
        package: &str,
    ) -> Result<Option<AliasTarget>> {
        let variant = format!("{ALIAS_VARIANT}:{package}");
        let Some(doc) = self.store.index_doc(repo.id, key, &variant).await? else {
            return Ok(None);
        };
        let body: serde_json::Value =
            serde_json::from_slice(&self.doc_bytes(doc.digest).await?).unwrap_or_default();
        let text = |f: &str| body[f].as_str().map(str::to_owned);
        Ok(text("version")
            .zip(text("filename"))
            .map(|(version, filename)| AliasTarget {
                package: package.to_owned(),
                version,
                filename,
            }))
    }
}

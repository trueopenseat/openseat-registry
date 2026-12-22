//! E08 story 8.2: what clients write about a hosted package besides its
//! files: tags naming versions and deprecation messages, and the checks a
//! publish makes before any byte is staged (INV-3: a version is never
//! replaced; code review 8.1 F50: a new name may not differ from another
//! only by case).
//!
//! Tags and messages are the package's audit events (subject `package`,
//! the repository's): written with the principal who set them, and read
//! back at render, up to a view's sequence for a dated view, as yank notes
//! are. A tag change queues the package's render, which the package's
//! virtuals follow.

use crate::Repos;
use registry_store::{NewEvent, Outbox, Repository, Store};
use registry_types::event::{self, subject};
use registry_types::id::RepoId;
use registry_types::{DecisionState, Error, Principal, RegistryCode, RepoKind, RepoState, Result};
use serde_json::json;
use std::collections::BTreeMap;

/// A package's tags and deprecation messages, as of a view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageState {
    /// tag → version.
    pub tags: BTreeMap<String, String>,
    /// version → message (never empty).
    pub deprecated: BTreeMap<String, String>,
}

impl PackageState {
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty() && self.deprecated.is_empty()
    }

    /// The tags naming `version`, and its message.
    pub fn of(&self, version: &str) -> (Vec<String>, Option<String>) {
        (
            self.tags
                .iter()
                .filter(|(_, v)| v.as_str() == version)
                .map(|(t, _)| t.clone())
                .collect(),
            self.deprecated.get(version).cloned(),
        )
    }
}

/// The events of one package page by page.
const EVENT_PAGE: i64 = 200;

impl<S: Store + Send + Sync> Repos<S> {
    /// The tags and messages clients set on `pkg` in `repo`, from its
    /// events at or before `upto` (all, for a live view).
    pub async fn package_state(
        &self,
        repo: RepoId,
        pkg: &str,
        upto: Option<i64>,
    ) -> Result<PackageState> {
        let filter = registry_store::AuditFilter {
            subject_kind: Some(subject::PACKAGE.to_owned()),
            subject_id: Some(pkg.to_owned()),
            repo_id: Some(repo),
            type_prefix: Some("package.".to_owned()),
            ..registry_store::AuditFilter::default()
        };
        let mut st = PackageState::default();
        let mut after = 0;
        loop {
            let page = self.store.search_events(&filter, after, EVENT_PAGE).await?;
            let Some(last) = page.last() else { break };
            after = last.seq;
            for e in page {
                if upto.is_some_and(|u| e.seq > u) {
                    return Ok(st);
                }
                let text = |k: &str| e.payload.get(k).and_then(|v| v.as_str()).map(str::to_owned);
                match e.event_type.as_str() {
                    event::PACKAGE_DIST_TAG_SET => {
                        if let (Some(t), Some(v)) = (text("tag"), text("version")) {
                            st.tags.insert(t, v);
                        }
                    }
                    event::PACKAGE_DIST_TAG_REMOVED => {
                        if let Some(t) = text("tag") {
                            st.tags.remove(&t);
                        }
                    }
                    event::PACKAGE_DEPRECATED => {
                        if let Some(v) = text("version") {
                            match text("message").filter(|m| !m.is_empty()) {
                                Some(m) => st.deprecated.insert(v, m),
                                None => st.deprecated.remove(&v),
                            };
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(st)
    }

    /// The files the live view of a hosted `repo` lists for `pkg`, as its
    /// renders see them.
    pub async fn listed_files(
        &self,
        repo: &Repository,
        pkg: &str,
    ) -> Result<Vec<crate::types::MemberFileView>> {
        self.package_files(repo, pkg).await
    }

    /// Whether `version` of `pkg` already has a file in `repo` that is
    /// neither refused nor still being staged (INV-3: a version is
    /// published once, whatever its bytes).
    pub async fn version_taken(&self, repo: &Repository, pkg: &str, version: &str) -> Result<bool> {
        Ok(self.package_decisions(repo.id, pkg).await?.iter().any(|d| {
            d.version == version
                && !matches!(d.state, DecisionState::Rejected | DecisionState::Staged)
        }))
    }

    /// Code review 8.1 F50: for a name `repo` does not hold yet, a
    /// differently spelled name of the same lowercase form held by `repo`
    /// or by another member of a virtual that lists it (a proxy knows
    /// the names it holds a file of).
    pub async fn case_variant(&self, repo: &Repository, pkg: &str) -> Result<bool> {
        if !self.package_decisions(repo.id, pkg).await?.is_empty() {
            return Ok(false);
        }
        let mut repos = vec![repo.id];
        for v in self.store.virtuals_with_member(repo.id).await? {
            for m in self.store.virtual_members(v).await? {
                if !repos.contains(&m) {
                    repos.push(m);
                }
            }
        }
        for r in repos {
            if self.store.package_case_twin(r, pkg).await?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn writable(repo: &Repository) -> Result<()> {
        if repo.kind != RepoKind::Hosted {
            return Err(Error::new(
                RegistryCode::RepoKindMismatch,
                "only a hosted repository takes tags and messages",
            )
            .with_detail(json!({ "kind": repo.kind.as_str() })));
        }
        if repo.state != RepoState::Active {
            return Err(
                Error::new(RegistryCode::RepoReadOnly, "the repository takes no writes")
                    .with_detail(json!({ "state": repo.state.as_str() })),
            );
        }
        Ok(())
    }

    fn package_event(
        p: &Principal,
        repo: &Repository,
        pkg: &str,
        ty: &str,
        payload: serde_json::Value,
    ) -> NewEvent {
        NewEvent::new(ty, p, subject::PACKAGE, pkg, payload)
            .repo(repo.org_id, repo.id)
            .package(pkg)
    }

    /// Writes `events` with the package's render (its virtuals follow).
    async fn write_package_events(
        &self,
        repo: &Repository,
        pkg: &str,
        events: Vec<NewEvent>,
    ) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut ob = Outbox::new();
        for e in events {
            ob.event(e);
        }
        ob.job(registry_store::kinds::render_job(repo.id, Some(pkg)));
        self.store.write_outbox(ob, self.clock.now()).await?;
        (self.notify_jobs)();
        Ok(())
    }

    /// Points `tag` of `pkg` at `version`, audited; `false` when it named
    /// it already.
    pub async fn set_tag(
        &self,
        p: &Principal,
        repo: &Repository,
        pkg: &str,
        tag: &str,
        version: &str,
    ) -> Result<bool> {
        Self::writable(repo)?;
        let st = self.package_state(repo.id, pkg, None).await?;
        let previous = st.tags.get(tag);
        if previous.map(String::as_str) == Some(version) {
            return Ok(false);
        }
        let e = Self::package_event(
            p,
            repo,
            pkg,
            event::PACKAGE_DIST_TAG_SET,
            json!({ "tag": tag, "version": version, "previous": previous }),
        );
        self.write_package_events(repo, pkg, vec![e]).await?;
        Ok(true)
    }

    /// Removes `tag` of `pkg`, audited; the version it named, or `None`
    /// when it was not set.
    pub async fn remove_tag(
        &self,
        p: &Principal,
        repo: &Repository,
        pkg: &str,
        tag: &str,
    ) -> Result<Option<String>> {
        Self::writable(repo)?;
        let st = self.package_state(repo.id, pkg, None).await?;
        let Some(previous) = st.tags.get(tag).cloned() else {
            return Ok(None);
        };
        let e = Self::package_event(
            p,
            repo,
            pkg,
            event::PACKAGE_DIST_TAG_REMOVED,
            json!({ "tag": tag, "previous": previous }),
        );
        self.write_package_events(repo, pkg, vec![e]).await?;
        Ok(Some(previous))
    }

    /// Sets each version's deprecation message (`""` clears it), audited
    /// one event per version whose message changes.
    pub async fn deprecate(
        &self,
        p: &Principal,
        repo: &Repository,
        pkg: &str,
        changes: &[(String, String)],
    ) -> Result<usize> {
        Self::writable(repo)?;
        let st = self.package_state(repo.id, pkg, None).await?;
        let mut events = Vec::new();
        for (version, message) in changes {
            let previous = st.deprecated.get(version);
            if previous.map_or("", String::as_str) == message.as_str() {
                continue;
            }
            events.push(Self::package_event(
                p,
                repo,
                pkg,
                event::PACKAGE_DEPRECATED,
                json!({ "version": version, "message": message, "previous": previous }),
            ));
        }
        let n = events.len();
        self.write_package_events(repo, pkg, events).await?;
        Ok(n)
    }

    /// The live tags clients set on `pkg`.
    pub async fn package_tags(
        &self,
        repo: &Repository,
        pkg: &str,
    ) -> Result<BTreeMap<String, String>> {
        Ok(self.package_state(repo.id, pkg, None).await?.tags)
    }
}

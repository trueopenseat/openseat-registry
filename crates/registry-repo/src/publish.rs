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
    /// tag → its writes since it was last set with `npm dist-tag` (or
    /// removed).
    pub tags: BTreeMap<String, TagState>,
    /// version → message; `""` when a client cleared it (which also
    /// hides a message the version's own manifest carries; code review
    /// 8.2 F97).
    pub deprecated: BTreeMap<String, String>,
}

/// One tag's writes (code review 8.2 F93): what `npm dist-tag add` last
/// pointed it at, and the publishes that named it since. A publish's tag
/// applies only once its version is listed: while that version is held,
/// scanned, refused or quarantined the tag keeps naming what it named.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TagState {
    /// The version `npm dist-tag add` pointed it at last.
    pub set: Option<String>,
    /// The versions publishes named it for after that, oldest first.
    pub on_publish: Vec<String>,
}

impl TagState {
    /// The version the tag names in a view listing (and not yanking) the
    /// versions `live` holds: the newest publish's whose version is
    /// listed, else the one `npm dist-tag` set.
    pub fn resolve(&self, live: impl Fn(&str) -> bool) -> Option<&str> {
        self.on_publish
            .iter()
            .rev()
            .find(|v| live(v))
            .or(self.set.as_ref())
            .map(String::as_str)
    }

    /// The version its last write named (an audit record's `previous`).
    pub fn last(&self) -> Option<&str> {
        self.on_publish
            .last()
            .or(self.set.as_ref())
            .map(String::as_str)
    }
}

impl PackageState {
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty() && self.deprecated.is_empty()
    }

    /// version → the tags naming it, in a view whose listed, unyanked
    /// versions `live` holds.
    pub fn tags_by_version(&self, live: impl Fn(&str) -> bool) -> BTreeMap<String, Vec<String>> {
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (tag, st) in &self.tags {
            if let Some(v) = st.resolve(&live) {
                out.entry(v.to_owned()).or_default().push(tag.clone());
            }
        }
        out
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
                            if e.payload.get("on_publish") == Some(&json!(true)) {
                                st.tags.entry(t).or_default().on_publish.push(v);
                            } else {
                                st.tags.insert(
                                    t,
                                    TagState {
                                        set: Some(v),
                                        on_publish: Vec::new(),
                                    },
                                );
                            }
                        }
                    }
                    event::PACKAGE_DIST_TAG_REMOVED => {
                        if let Some(t) = text("tag") {
                            st.tags.remove(&t);
                        }
                    }
                    event::PACKAGE_DEPRECATED => {
                        if let Some(v) = text("version") {
                            st.deprecated.insert(v, text("message").unwrap_or_default());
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

    /// The bytes a JSON string of `s` takes.
    fn json_len(s: &str) -> u64 {
        serde_json::to_string(s).map_or(0, |j| j.len() as u64)
    }

    /// Code review 8.2 F108: what a tag or message adds to the
    /// package's documents counts against `limits.max_package_doc`, as an
    /// upload's manifest does.
    async fn check_budget(&self, repo: &Repository, pkg: &str, added: u64) -> Result<()> {
        if added == 0 {
            return Ok(());
        }
        let t = self.repo_type(repo)?;
        self.check_package_budget(repo, &t, pkg, added).await
    }

    /// Points `tag` of `pkg` at `version`, audited; `false` when it named
    /// it already. With `on_publish` (the tags of a publish's document)
    /// the tag names `version` only once that version is listed (code
    /// review 8.2 F93): until then, and for good if it never is, the
    /// tag keeps naming what it named.
    pub async fn set_tag(
        &self,
        p: &Principal,
        repo: &Repository,
        pkg: &str,
        (tag, version): (&str, &str),
        on_publish: bool,
    ) -> Result<bool> {
        Self::writable(repo)?;
        let st = self.package_state(repo.id, pkg, None).await?;
        let current = st.tags.get(tag);
        let previous = current.and_then(TagState::last);
        let payload = if on_publish {
            if previous == Some(version) {
                return Ok(false);
            }
            json!({ "tag": tag, "version": version, "previous": previous, "on_publish": true })
        } else {
            if current.is_some_and(|c| c.on_publish.is_empty() && c.set.as_deref() == Some(version))
            {
                return Ok(false);
            }
            let added = if current.is_none() {
                Self::json_len(tag) + Self::json_len(version) + 2
            } else {
                0
            };
            self.check_budget(repo, pkg, added).await?;
            json!({ "tag": tag, "version": version, "previous": previous })
        };
        let e = Self::package_event(p, repo, pkg, event::PACKAGE_DIST_TAG_SET, payload);
        self.write_package_events(repo, pkg, vec![e]).await?;
        Ok(true)
    }

    /// Removes `tag` of `pkg` (and the publishes' writes of it not yet
    /// applied), audited; the version its last write named, or `None`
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
        let Some(previous) = st.tags.get(tag).and_then(TagState::last).map(str::to_owned) else {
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

    /// Sets each version's deprecation message (`""` clears it, and hides
    /// one the version's own manifest carries), audited one event per
    /// version whose stored message changes. The type sends only the
    /// versions whose rendered message changes.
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
        let mut added = 0u64;
        for (version, message) in changes {
            let previous = st.deprecated.get(version);
            if previous.map(String::as_str) == Some(message.as_str()) {
                continue;
            }
            let was = previous.map_or(0, |m| Self::json_len(m));
            if !message.is_empty() {
                // `,"deprecated":` and the text, in each document variant.
                added += (Self::json_len(message) + 14).saturating_sub(was);
            }
            events.push(Self::package_event(
                p,
                repo,
                pkg,
                event::PACKAGE_DEPRECATED,
                json!({ "version": version, "message": message, "previous": previous }),
            ));
        }
        self.check_budget(repo, pkg, added).await?;
        let n = events.len();
        self.write_package_events(repo, pkg, events).await?;
        Ok(n)
    }
}

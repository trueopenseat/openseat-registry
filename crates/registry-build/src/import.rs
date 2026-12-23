//! E06 story 6.4 (R9; OQ-6; spine AD-18): R binaries imported from vetted
//! upstream sources through the full gate.
//!
//! - An **import source** is another OpenSeat registry (`openseat`),
//!   r-universe (`r-universe`) or Posit Public Package Manager
//!   (`posit-ppm`), saved by an installation admin. It is enabled only once
//!   a passed **terms check** is recorded for it (who, when, reference);
//!   saving it enabled without one is refused `config.terms_check_missing`;
//!   a failed check turns it off. Every change is an audit event.
//! - A `build.import` job of a public CRAN proxy asks the enabled sources,
//!   in priority order, for the binaries of the repository's published
//!   sources that have none on a configured target and R minor: each
//!   source's binary `PACKAGES` for that target and minor, then each file
//!   it lists at the wanted version, checked against its `MD5sum` and
//!   staged as a proxied artifact (required scans, policy; never basis
//!   `derived`: OQ-21) under its own stored name
//!   (`<target>/<minor>/imported/<pkg>_<ver>.tar.gz`). The canonical and
//!   PPM-compatible paths serve a built binary first, then the imported
//!   one (the `cran` type's alternates).
//! - INV-10: a private repository is never imported for, and a request to
//!   a source is a GET naming a public package version, never an artifact.
//! - [`LEGAL_REVIEWS`]: the product's legal status of each source kind
//!   (OQ-6), listed in the release documentation; r-universe and Posit are
//!   not recorded yet, so they ship with no source enabled.

use crate::{Builds, CRAN, Target};
use registry_eco_r::{dcf, imported_filename, source_filename};
use registry_store::{
    BinaryImport, ImportSource, Job, NewEvent, Outbox, Repository, Store, StoreError, TermsCheck,
};
use registry_types::event::{self, priority, subject};
use registry_types::id::RepoId;
use registry_types::{Error, Principal, RegistryCode, RepoKind, RepoState, Result, Visibility};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The most bytes of a source's binary `PACKAGES` read.
const MAX_INDEX: u64 = 64 << 20;

/// The default of `[build] import_max`: the most files one `build.import`
/// fetches (the next run takes the rest).
pub const IMPORT_MAX: u32 = 1000;

/// The kinds of import source OQ-6 allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    OpenSeat,
    RUniverse,
    PositPpm,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::OpenSeat, Kind::RUniverse, Kind::PositPpm];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::OpenSeat => "openseat",
            Kind::RUniverse => "r-universe",
            Kind::PositPpm => "posit-ppm",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Kind::ALL.into_iter().find(|k| k.as_str() == text)
    }

    /// The directory of the binaries of `target` and R minor `minor` at a
    /// source of this kind at `url` (no trailing `/`), ending in `/`;
    /// `None` when the kind has no binaries for the target.
    ///
    /// - `openseat`: the canonical path, `bin/linux/<target>/<minor>/src/contrib/`;
    /// - `r-universe`: `bin/linux/<codename>-<x86_64|aarch64>/<minor>/src/contrib/`;
    /// - `posit-ppm`: the binary repository pak reads,
    ///   `latest/bin/linux/<minor>-<codename>[-arm64]/contrib/<minor>/`
    ///   (`url` is the repository's, e.g. `https://p3m.dev/cran`).
    ///
    /// The codename is PPM's distribution name (`noble` for Ubuntu 24.04;
    /// `registry_eco_r::ppm::DISTROS`).
    pub fn binary_dir(self, url: &str, target: &Target, minor: &str) -> Option<String> {
        let url = url.trim_end_matches('/');
        let codename = registry_eco_r::ppm::DISTROS
            .iter()
            .find(|(_, d)| *d == target.distro)
            .map(|(c, _)| *c);
        match self {
            Kind::OpenSeat => Some(format!(
                "{url}/bin/linux/{}/{minor}/src/contrib/",
                target.name
            )),
            Kind::RUniverse => {
                let arch = match target.arch.as_str() {
                    "arm64" => "aarch64",
                    a => a,
                };
                Some(format!(
                    "{url}/bin/linux/{}-{arch}/{minor}/src/contrib/",
                    codename?
                ))
            }
            Kind::PositPpm => {
                let tag = if target.arch == "arm64" { "-arm64" } else { "" };
                Some(format!(
                    "{url}/latest/bin/linux/{minor}-{}{tag}/contrib/{minor}/",
                    codename?
                ))
            }
        }
    }
}

/// The product's legal review of each source kind (OQ-6), as this release
/// records it: `not_required` (another OpenSeat registry: its operator's
/// own terms, checked per installation), `not_recorded` (the review has no
/// recorded outcome: the release ships no such source enabled), `passed`,
/// `failed`. The release documentation lists the same table
/// (`packaging/RELEASE-NOTES.md`); the owner records outcomes there and
/// here.
pub const LEGAL_REVIEWS: &[(&str, &str)] = &[
    ("openseat", "not_required"),
    ("r-universe", "not_recorded"),
    ("posit-ppm", "not_recorded"),
];

/// The legal review status of `kind` (see [`LEGAL_REVIEWS`]).
pub fn legal_review(kind: &str) -> &'static str {
    LEGAL_REVIEWS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or("not_recorded", |(_, s)| *s)
}

fn invalid(field: &str, problem: &str) -> Error {
    Error::new(RegistryCode::RequestInvalid, "the request is not valid")
        .with_detail(json!({ "field": field, "problem": problem }))
}

/// Whether `name` names a source: 1 to 64 of `a-z`, `0-9`, `-`, not
/// starting with `-`.
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    ok.then_some(())
        .ok_or_else(|| invalid("name", "1 to 64 of a-z, 0-9 and -, not starting with -"))
}

/// Whether `url` is a source URL: `http://` or `https://`, a host, no
/// credentials, query or fragment, at most 1024 bytes.
pub fn check_url(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    let ok = url.len() <= 1024
        && rest.is_some_and(|r| {
            let host = r.split('/').next().unwrap_or("");
            !host.is_empty()
                && !host.contains('@')
                && !r.contains(['?', '#', ' ', '\\'])
                && r.bytes().all(|b| b.is_ascii_graphic())
        });
    ok.then_some(()).ok_or_else(|| {
        invalid(
            "url",
            "an http(s) URL with a host, no credentials, query or fragment",
        )
    })
}

/// Whether binaries are imported into `repo`: an active, public `cran`
/// proxy. A private repository never is (INV-10: no request about its
/// content leaves for a source).
pub fn hosts_imports(repo: &Repository) -> bool {
    repo.kind == RepoKind::Proxy
        && repo.repo_type == CRAN
        && repo.state == RepoState::Active
        && repo.visibility == Visibility::Public
}

/// Whether `s` may be asked for binaries: enabled, with a passed check.
pub fn usable(s: &ImportSource) -> bool {
    s.enabled && s.terms.as_ref().is_some_and(|t| t.outcome == "passed")
}

/// A source as the API shows it.
pub fn source_json(s: &ImportSource) -> Value {
    json!({
        "name": s.name,
        "kind": s.kind,
        "url": s.url,
        "enabled": s.enabled,
        "priority": s.priority,
        "terms_check": s.terms.as_ref().map(|t| json!({
            "outcome": t.outcome,
            "reference": t.reference,
            "by": { "kind": t.by.kind.as_str(), "id": t.by.id },
            "at": registry_types::time::rfc3339(t.at),
        })),
        "legal_review": legal_review(&s.kind),
        "revision": s.revision,
        "created_at": registry_types::time::rfc3339(s.created_at),
        "updated_at": registry_types::time::rfc3339(s.updated_at),
    })
}

/// An import record as the API shows it.
pub fn import_json(i: &BinaryImport, repository: &str) -> Value {
    json!({
        "repository": repository,
        "filename": i.filename,
        "source": i.source,
        "package": i.package,
        "version": i.version,
        "target": i.target,
        "r_minor": i.r_minor,
        "url": i.url,
        "digest": i.digest.map(|d| d.to_string()),
        "outcome": i.outcome,
        "error": i.error,
        "at": registry_types::time::rfc3339(i.created_at),
    })
}

/// What an admin saves of a source (`PUT /api/v1/builds/import-sources/{name}`).
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceInput {
    pub kind: String,
    pub url: String,
    #[serde(default)]
    pub enabled: bool,
    pub priority: Option<i64>,
}

/// The newest `Version` and `MD5sum` of each package a binary `PACKAGES`
/// lists (one stanza per package and version; the newest version kept per
/// name is irrelevant here: every listed version is kept).
pub fn parse_index(text: &str) -> BTreeMap<(String, String), Option<String>> {
    let mut out = BTreeMap::new();
    let Ok(paras) = dcf::parse(text) else {
        return out;
    };
    for p in paras {
        let (Some(name), Some(version)) = (p.get("Package"), p.get("Version")) else {
            continue;
        };
        let md5 = p.get("MD5sum").map(|m| dcf::one_line(m).trim().to_owned());
        out.insert(
            (
                dcf::one_line(name).trim().to_owned(),
                dcf::one_line(version).trim().to_owned(),
            ),
            md5,
        );
    }
    out
}

/// A repository's claim on the in-process import slot, released on drop.
struct Running {
    set: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<RepoId>>>,
    repo: RepoId,
}

impl Running {
    fn claim(
        set: &std::sync::Arc<std::sync::Mutex<std::collections::HashSet<RepoId>>>,
        repo: RepoId,
    ) -> Option<Self> {
        set.lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(repo)
            .then(|| Running {
                set: set.clone(),
                repo,
            })
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.set
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.repo);
    }
}

/// One binary the job looks for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Want {
    target: usize,
    minor: String,
    package: String,
    version: String,
}

impl<S: Store + Send + Sync> Builds<S> {
    /// Every saved import source.
    pub async fn import_sources(&self) -> Result<Vec<ImportSource>> {
        Ok(self.store.import_sources().await?)
    }

    pub async fn import_source(&self, name: &str) -> Result<Option<ImportSource>> {
        Ok(self.store.import_source(name).await?)
    }

    /// Saves the source `name` (creating it when new): `enabled` is
    /// refused `config.terms_check_missing` unless a passed terms check is
    /// recorded for it. Audited (`import_source.saved`). `true` when new.
    pub async fn save_import_source(
        &self,
        p: &Principal,
        name: &str,
        input: &SourceInput,
    ) -> Result<(ImportSource, bool)> {
        check_name(name)?;
        let kind = Kind::parse(&input.kind)
            .ok_or_else(|| invalid("kind", "openseat, r-universe or posit-ppm"))?;
        check_url(&input.url)?;
        if input
            .priority
            .is_some_and(|p| !(0..=1_000_000).contains(&p))
        {
            return Err(invalid("priority", "0 to 1000000"));
        }
        for _ in 0..3 {
            let old = self.store.import_source(name).await?;
            let now = self.clock.now();
            let terms = old.as_ref().and_then(|o| o.terms.clone());
            if input.enabled && terms.as_ref().is_none_or(|t| t.outcome != "passed") {
                return Err(Error::new(
                    RegistryCode::ConfigTermsCheckMissing,
                    "an import source is enabled only once a passed terms check is recorded for it",
                )
                .with_detail(json!({
                    "source": name,
                    "check": "terms",
                    "outcome": terms.map(|t| t.outcome),
                })));
            }
            let s = ImportSource {
                name: name.to_owned(),
                kind: kind.as_str().to_owned(),
                url: input.url.clone(),
                enabled: input.enabled,
                priority: input
                    .priority
                    .or(old.as_ref().map(|o| o.priority))
                    .unwrap_or(100),
                terms: old.as_ref().and_then(|o| o.terms.clone()),
                revision: old.as_ref().map_or(1, |o| o.revision + 1),
                created_at: old.as_ref().map_or(now, |o| o.created_at),
                updated_at: now,
            };
            let mut ob = Outbox::new();
            ob.event(NewEvent::new(
                event::IMPORT_SOURCE_SAVED,
                p,
                subject::IMPORT_SOURCE,
                name,
                json!({
                    "name": s.name,
                    "kind": s.kind,
                    "url": s.url,
                    "enabled": s.enabled,
                    "priority": s.priority,
                    "previous": old.as_ref().map(source_json),
                }),
            ));
            match self
                .store
                .save_import_source(&s, old.as_ref().map(|o| o.revision), ob, now)
                .await
            {
                Ok(()) => return Ok((s, old.is_none())),
                Err(StoreError::Conflict) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::new(
            RegistryCode::ConflictRevision,
            "the import source kept changing; try again",
        ))
    }

    /// Records the terms check of the source `name` (who: `p`, when: now,
    /// `reference`; `outcome` `passed` or `failed`). A failed check turns
    /// an enabled source off in the same write. Audited
    /// (`import_source.terms_checked`). `None`: no such source.
    pub async fn record_terms_check(
        &self,
        p: &Principal,
        name: &str,
        outcome: &str,
        reference: &str,
    ) -> Result<Option<ImportSource>> {
        if outcome != "passed" && outcome != "failed" {
            return Err(invalid("outcome", "passed or failed"));
        }
        let reference = reference.trim();
        if reference.is_empty() || reference.chars().count() > 1000 {
            return Err(invalid("reference", "1 to 1000 characters"));
        }
        for _ in 0..3 {
            let Some(old) = self.store.import_source(name).await? else {
                return Ok(None);
            };
            let now = self.clock.now();
            let disabled = outcome == "failed" && old.enabled;
            let mut s = old.clone();
            s.terms = Some(TermsCheck {
                outcome: outcome.to_owned(),
                reference: reference.to_owned(),
                by: p.clone(),
                at: now,
            });
            s.enabled = old.enabled && outcome == "passed";
            s.revision += 1;
            s.updated_at = now;
            let mut ob = Outbox::new();
            let mut e = NewEvent::new(
                event::IMPORT_SOURCE_TERMS_CHECKED,
                p,
                subject::IMPORT_SOURCE,
                name,
                json!({
                    "name": name,
                    "kind": s.kind,
                    "outcome": outcome,
                    "reference": reference,
                    "disabled": disabled,
                }),
            );
            e.reason = Some(outcome.to_owned());
            ob.event(e);
            match self
                .store
                .save_import_source(&s, Some(old.revision), ob, now)
                .await
            {
                Ok(()) => return Ok(Some(s)),
                Err(StoreError::Conflict) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::new(
            RegistryCode::ConflictRevision,
            "the import source kept changing; try again",
        ))
    }

    /// The `build.import` jobs of `slot` (a UTC hour, or `run:<ms>`) for
    /// every repository imported into, when a usable source and a target
    /// exist.
    pub async fn import_jobs(&self, slot: &str) -> Result<Outbox> {
        let mut ob = Outbox::new();
        if self.cfg.targets.is_empty() || !self.store.import_sources().await?.iter().any(usable) {
            return Ok(ob);
        }
        for r in self.repos.repositories_of_type(CRAN).await? {
            if hosts_imports(&r) {
                ob.job(registry_store::kinds::build_import_job(r.id, slot));
            }
        }
        Ok(ob)
    }

    /// `build.import`: the binaries of the proxy's published sources that
    /// have none on a configured target and R minor, from the usable
    /// sources (priority, then name, order; the first holding the version
    /// wins), at most `import_max` files; each staged through the full
    /// gate. Nothing for a repository that is not imported into.
    pub async fn import(&self, job: &Job) -> Result<Outbox> {
        let repo_id: RepoId = job
            .payload
            .get("repo_id")
            .and_then(Value::as_str)
            .and_then(|r| r.parse().ok())
            .ok_or_else(|| invalid("repo_id", "missing"))?;
        let Some(repo) = self.store.repository(repo_id).await? else {
            return Ok(Outbox::new());
        };
        if !hosts_imports(&repo) || self.cfg.targets.is_empty() {
            return Ok(Outbox::new());
        }
        let mut sources: Vec<ImportSource> = self
            .store
            .import_sources()
            .await?
            .into_iter()
            .filter(usable)
            .collect();
        if sources.is_empty() {
            return Ok(Outbox::new());
        }
        sources.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.name.cmp(&b.name)));
        // One import of a repository at a time here: a run queued while
        // another runs (the hour's and an admin's) leaves it to that one.
        let Some(_running) = Running::claim(&self.importing, repo.id) else {
            tracing::info!(repo = %repo.id, "an import of this repository is running; this one leaves it the work");
            return Ok(Outbox::new());
        };
        let wants = self.import_wants(&repo).await?;
        if wants.is_empty() {
            return Ok(Outbox::new());
        }
        // What was asked of each source already (refused: never again).
        let mut refused: BTreeSet<(String, String)> = BTreeSet::new();
        for i in self.store.binary_imports(Some(repo.id)).await? {
            if i.outcome == "refused" {
                refused.insert((i.filename, i.source));
            }
        }
        let mut left: BTreeSet<Want> = wants;
        let mut fetched = 0usize;
        let max = usize::try_from(self.cfg.import_max).unwrap_or(usize::MAX);
        for src in &sources {
            let Some(kind) = Kind::parse(&src.kind) else {
                continue;
            };
            // Each (target, minor) index once per source.
            let mut dirs: BTreeMap<(usize, String), Vec<Want>> = BTreeMap::new();
            for w in &left {
                dirs.entry((w.target, w.minor.clone()))
                    .or_default()
                    .push(w.clone());
            }
            for ((ti, minor), ws) in dirs {
                let target = &self.cfg.targets[ti];
                let Some(dir) = kind.binary_dir(&src.url, target, &minor) else {
                    continue;
                };
                let index = match self
                    .repos
                    .import_doc(&src.url, &format!("{dir}PACKAGES"), MAX_INDEX)
                    .await
                {
                    Ok(Some(b)) => parse_index(&String::from_utf8_lossy(&b)),
                    Ok(None) => continue,
                    Err(e) => {
                        tracing::warn!(source = %src.name, %dir, code = %e.code, error = %e.message, event = "build.import_index_failed", "an import source's binary index could not be read");
                        continue;
                    }
                };
                for w in ws {
                    if fetched >= max {
                        tracing::info!(repo = %repo.id, max, "import bound reached; the next run takes the rest");
                        return Ok(Outbox::new());
                    }
                    let filename = imported_filename(&w.package, &w.version, &target.name, &minor);
                    if refused.contains(&(filename.clone(), src.name.clone())) {
                        continue;
                    }
                    let Some(md5) = index.get(&(w.package.clone(), w.version.clone())) else {
                        continue;
                    };
                    fetched += 1;
                    let url = format!("{dir}{}", source_filename(&w.package, &w.version));
                    let got = match md5 {
                        Some(md5) => {
                            self.repos
                                .import_binary(
                                    &repo,
                                    &src.url,
                                    &url,
                                    md5,
                                    (&w.package, &w.version, &filename),
                                    priority::IMPORT,
                                )
                                .await
                        }
                        None => Err(Error::new(
                            RegistryCode::ProxyUpstreamDigestMismatch,
                            "the import source's index gives no MD5sum",
                        )),
                    };
                    let mut row = BinaryImport {
                        repo_id: repo.id,
                        filename: filename.clone(),
                        source: src.name.clone(),
                        package: w.package.clone(),
                        version: w.version.clone(),
                        target: target.name.clone(),
                        r_minor: minor.clone(),
                        url: url.clone(),
                        digest: None,
                        outcome: "imported".to_owned(),
                        error: None,
                        created_at: self.clock.now(),
                    };
                    let payload = json!({
                        "source": src.name,
                        "kind": src.kind,
                        "url": registry_repo::upstream::redact(&url),
                        "filename": filename,
                        "target": target.name,
                        "r_minor": minor,
                    });
                    let mut ob = Outbox::new();
                    match got {
                        Ok(up) => {
                            row.digest = Some(up.digest);
                            let mut payload = payload;
                            payload["digest"] = json!(up.digest.to_string());
                            let mut e = NewEvent::new(
                                event::BINARY_IMPORTED,
                                &Principal::scheduler(),
                                subject::DECISION,
                                up.decision.id,
                                payload,
                            )
                            .repo(repo.org_id, repo.id)
                            .digest(up.digest)
                            .package(&w.package);
                            e.reason = Some(src.name.clone());
                            ob.event(e);
                            tracing::info!(repo = %repo.id, source = %src.name, %filename, decision = %up.decision.id, state = up.decision.state.as_str(), event = "build.imported", "a binary was imported and staged through the gate");
                        }
                        // Bytes the type refused were staged and decided
                        // (rejected): the gate recorded why.
                        Err(e)
                            if matches!(
                                e.code,
                                RegistryCode::ArtifactInvalid | RegistryCode::ArtifactVersionExists
                            ) =>
                        {
                            row.outcome = "refused".to_owned();
                            row.error = Some(format!("{}: {}", e.code.as_str(), e.message));
                        }
                        Err(e) if e.code == RegistryCode::ProxyUpstreamDigestMismatch => {
                            tracing::warn!(repo = %repo.id, source = %src.name, %filename, detail = ?e.detail, event = "build.import_refused", "an imported binary differs from its source's MD5sum; refused");
                            row.outcome = "refused".to_owned();
                            row.error = Some(format!("{}: {}", e.code.as_str(), e.message));
                            let mut payload = payload;
                            payload["error"] = json!(e.message);
                            let mut ev = NewEvent::new(
                                event::BINARY_IMPORT_REFUSED,
                                &Principal::scheduler(),
                                subject::REPOSITORY,
                                repo.id,
                                payload,
                            )
                            .repo(repo.org_id, repo.id)
                            .package(&w.package);
                            ev.reason = Some(e.code.as_str().to_owned());
                            ob.event(ev);
                        }
                        // The source or the blob store failed this time:
                        // nothing recorded, the next run asks again.
                        Err(e) => {
                            tracing::warn!(repo = %repo.id, source = %src.name, %filename, code = %e.code, error = %e.message, event = "build.import_failed", "importing a binary failed; the next run tries again");
                            continue;
                        }
                    }
                    let imported = row.outcome == "imported";
                    self.store
                        .record_binary_import(&row, ob, self.clock.now())
                        .await?;
                    if imported {
                        left.remove(&w);
                    } else {
                        refused.insert((filename, src.name.clone()));
                    }
                }
            }
        }
        Ok(Outbox::new())
    }

    /// The binaries `repo` lacks: each current published, unyanked source
    /// version on each configured target and R minor, with neither a built
    /// nor an imported binary listed, nor an imported file already decided.
    async fn import_wants(&self, repo: &Repository) -> Result<BTreeSet<Want>> {
        let decided: HashMap<String, ()> = self
            .store
            .binary_imports(Some(repo.id))
            .await?
            .into_iter()
            .filter(|i| i.outcome == "imported")
            .map(|i| (i.filename, ()))
            .collect();
        let mut out = BTreeSet::new();
        let mut after: Option<String> = None;
        loop {
            let page = self
                .store
                .open_packages(repo.id, after.as_deref(), 500)
                .await?;
            let Some((last, _)) = page.last().cloned() else {
                break;
            };
            for (package, _) in &page {
                let files = self.store.open_member_files(repo.id, package).await?;
                let held: BTreeSet<&str> = files
                    .iter()
                    .map(|f| f.membership.filename.as_str())
                    .collect();
                for f in &files {
                    let m = &f.membership;
                    if m.yanked || m.filename != source_filename(package, &m.version) {
                        continue;
                    }
                    for (ti, t) in self.cfg.targets.iter().enumerate() {
                        for minor in t.images.keys() {
                            let built = format!("{}/{minor}/{}", t.name, m.filename);
                            let imported = imported_filename(package, &m.version, &t.name, minor);
                            if held.contains(built.as_str())
                                || held.contains(imported.as_str())
                                || decided.contains_key(&imported)
                            {
                                continue;
                            }
                            out.insert(Want {
                                target: ti,
                                minor: minor.clone(),
                                package: package.clone(),
                                version: m.version.clone(),
                            });
                        }
                    }
                }
            }
            if page.len() < 500 {
                break;
            }
            after = Some(last);
        }
        Ok(out)
    }

    /// Whether `repo` serves a published imported binary of `package`
    /// `version` for `target` and `minor` (the planner builds none there:
    /// story 6.4).
    pub(crate) async fn serves_imported(
        &self,
        repo: &Repository,
        (package, version, target, minor): (&str, &str, &str, &str),
    ) -> Result<bool> {
        let file = imported_filename(package, version, target, minor);
        Ok(self
            .store
            .open_member_file(repo.id, package, version, &file)
            .await?
            .is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::Image;

    fn target(name: &str) -> Target {
        let (distro, arch) = name.rsplit_once('-').unwrap();
        Target {
            name: name.to_owned(),
            distro: distro.to_owned(),
            arch: arch.to_owned(),
            platform: ("ubuntu".to_owned(), "24.04".to_owned()),
            pool: format!("build-{name}"),
            images: BTreeMap::<String, Image>::new(),
        }
    }

    #[test]
    fn each_kind_names_its_binary_directory() {
        let x = target("ubuntu-24.04-x86_64");
        let a = target("ubuntu-24.04-arm64");
        let cases = [
            (
                Kind::OpenSeat,
                "https://r.example/acme/cran/",
                &x,
                "https://r.example/acme/cran/bin/linux/ubuntu-24.04-x86_64/4.5/src/contrib/",
            ),
            (
                Kind::RUniverse,
                "https://cran.r-universe.dev",
                &x,
                "https://cran.r-universe.dev/bin/linux/noble-x86_64/4.5/src/contrib/",
            ),
            (
                Kind::RUniverse,
                "https://cran.r-universe.dev",
                &a,
                "https://cran.r-universe.dev/bin/linux/noble-aarch64/4.5/src/contrib/",
            ),
            (
                Kind::PositPpm,
                "https://p3m.dev/cran",
                &x,
                "https://p3m.dev/cran/latest/bin/linux/4.5-noble/contrib/4.5/",
            ),
            (
                Kind::PositPpm,
                "https://p3m.dev/cran",
                &a,
                "https://p3m.dev/cran/latest/bin/linux/4.5-noble-arm64/contrib/4.5/",
            ),
        ];
        for (k, url, t, want) in cases {
            assert_eq!(k.binary_dir(url, t, "4.5").as_deref(), Some(want), "{k:?}");
        }
        // A distribution PPM has no name for: no binaries from r-universe
        // or Posit; another OpenSeat registry uses the target's own name.
        let odd = target("debian-13-x86_64");
        assert_eq!(Kind::RUniverse.binary_dir("https://u", &odd, "4.5"), None);
        assert_eq!(Kind::PositPpm.binary_dir("https://u", &odd, "4.5"), None);
        assert!(
            Kind::OpenSeat
                .binary_dir("https://u", &odd, "4.5")
                .is_some()
        );
    }

    #[test]
    fn names_urls_and_kinds_are_checked() {
        for ok in ["ru", "posit-1", "a"] {
            check_name(ok).unwrap();
        }
        for bad in ["", "-a", "A", "a_b", "a.b", &"a".repeat(65)] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        for ok in ["https://cran.r-universe.dev", "http://127.0.0.1:8080/x/y"] {
            check_url(ok).unwrap();
        }
        for bad in [
            "ftp://x",
            "https://",
            "https://u:p@x",
            "https://x/?a=1",
            "https://x/#f",
            "x.example",
        ] {
            assert!(check_url(bad).is_err(), "{bad:?}");
        }
        for k in Kind::ALL {
            assert_eq!(Kind::parse(k.as_str()), Some(k));
        }
        assert_eq!(Kind::parse("cran"), None);
    }

    /// Crit 5: the release ships the legal status of every kind; r-universe
    /// and Posit have no recorded outcome (the owner records it, OQ-6).
    #[test]
    fn every_kind_has_a_legal_status_and_the_third_parties_are_not_recorded() {
        for k in Kind::ALL {
            assert!(LEGAL_REVIEWS.iter().any(|(n, _)| *n == k.as_str()), "{k:?}");
        }
        assert_eq!(legal_review("r-universe"), "not_recorded");
        assert_eq!(legal_review("posit-ppm"), "not_recorded");
        assert_eq!(legal_review("openseat"), "not_required");
    }

    #[test]
    fn a_source_is_usable_only_enabled_with_a_passed_check() {
        let mut s = ImportSource {
            name: "ru".into(),
            kind: "r-universe".into(),
            url: "https://u".into(),
            enabled: true,
            priority: 100,
            terms: None,
            revision: 1,
            created_at: 0,
            updated_at: 0,
        };
        assert!(!usable(&s), "enabled with no check (a tampered row)");
        let check = |outcome: &str| TermsCheck {
            outcome: outcome.into(),
            reference: "LEGAL-1".into(),
            by: Principal::system(),
            at: 0,
        };
        s.terms = Some(check("failed"));
        assert!(!usable(&s));
        s.terms = Some(check("passed"));
        assert!(usable(&s));
        s.enabled = false;
        assert!(!usable(&s));
    }

    #[test]
    fn the_index_gives_each_version_and_its_checksum() {
        let idx = parse_index(
            "Package: a\nVersion: 1.0\nMD5sum: AA\n\nPackage: a\nVersion: 2.0\nMD5sum: bb\n\nPackage: b\nVersion: 1.0\n\nVersion: 3\n",
        );
        assert_eq!(idx.len(), 3);
        assert_eq!(idx[&("a".into(), "1.0".into())].as_deref(), Some("AA"));
        assert_eq!(idx[&("a".into(), "2.0".into())].as_deref(), Some("bb"));
        assert_eq!(idx[&("b".into(), "1.0".into())], None);
        assert!(parse_index("not: a\n dcf\n\u{0}").len() <= 1);
    }
}

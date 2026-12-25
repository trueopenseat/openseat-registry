//! E06 story 6.4 (R9; OQ-6; spine AD-18): R binaries imported from vetted
//! upstream sources through the full gate.
//!
//! - An **import source** is another OpenSeat registry (`openseat`),
//!   r-universe (`r-universe`) or Posit Public Package Manager
//!   (`posit-ppm`), saved by an installation admin. It is enabled only once
//!   a passed **terms check** is recorded for it (who, when, reference);
//!   saving it enabled without one is refused `config.terms_check_missing`;
//!   a failed check turns it off. A check holds for the `kind` and `url`
//!   it was made for: a save that changes either clears it (and the
//!   source is saved disabled). A kind whose product legal review has no
//!   recorded passing outcome (`not_recorded`, `failed`) can be neither
//!   enabled nor asked, with no override (owner decision F456). Every
//!   change is an audit event. A source URL is `https://` (`http://` only
//!   to a loopback host: fixtures).
//! - A `build.import` job of a public CRAN proxy asks the enabled sources,
//!   in priority order, for the binaries of the repository's current
//!   published sources that have none on a configured target and R minor
//!   (one run per repository at a time, cluster-wide: a named lease, whose
//!   loss ends the run, as the scheduler's stop does: the job then runs
//!   again; the source and the repository are checked again before each
//!   read; a source that fails to answer three files in a row is left for
//!   the run): each
//!   source's binary `PACKAGES` for that target and minor (a conditional
//!   GET after the first read), then each file it lists at the wanted
//!   version, checked against its `MD5sum` (a file that stalls is given up
//!   for the run) and
//!   staged as a proxied artifact (required scans, policy; never basis
//!   `derived`: OQ-21) under its own stored name
//!   (`<target>/<minor>/imported/<pkg>_<ver>.tar.gz`). The canonical and
//!   PPM-compatible paths serve, of a built and an imported binary of one
//!   key (the `cran` type's alternates), the one that became a member
//!   first (a yank or an unyank changes no place); the other is kept, unlisted, until the first leaves
//!   membership, and a hold on the first leaves the key with no binary
//!   (ruling F451). An import is listed and served only while the source
//!   of its package and version is published or yanked (ruling F452), and
//!   only once its import record is written: one staged by a run that died
//!   before recording it is fetched again by the next and recorded. An
//!   `openseat` source's entries marked `OpenSeat-Origin: import` (that
//!   registry's own imports) are skipped (ruling F453).
//! - A refusal (bytes that differ from the index's `MD5sum`, or that the
//!   type refuses) is recorded with the `MD5sum` asked: that source is
//!   not asked for the file again while its index gives the same one; an
//!   admin can clear refusals. An index entry without an `MD5sum` (or two
//!   entries that disagree) is skipped, never recorded.
//! - INV-10: a private repository is never imported for, and a request to
//!   a source is a GET naming a public package version, never an artifact.
//! - [`LEGAL_REVIEWS`]: the product's legal status of each source kind
//!   (OQ-6), listed in the release documentation; r-universe and Posit are
//!   not recorded yet, so no source of either can be enabled.

use crate::{Builds, CRAN, Target};
use registry_eco_r::{compare_r_versions, dcf, imported_filename, source_filename};
use registry_repo::upstream::CondDoc;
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

/// The default of `[build] import_stall`: how long a source may send no
/// byte of a file before the file is given up for the run.
pub const IMPORT_STALL: std::time::Duration = std::time::Duration::from_secs(60);

/// The named lease that keeps one `build.import` of a repository running
/// at a time across replicas, renewed while the run goes on.
const LEASE_TTL: i64 = 60_000;

/// How many files in a row a source may fail to answer (unreachable, or
/// stalled for `[build] import_stall`) before the run leaves it (follow-up
/// review R11).
const GIVE_UP_AFTER: u32 = 3;

/// The index reads of this process, by index URL: what named the
/// document's version and what it listed.
pub type IndexCache = std::sync::Arc<
    std::sync::Mutex<HashMap<String, (registry_repo::upstream::Validators, std::sync::Arc<Index>)>>,
>;

/// A source's binary index: each (package, version) it lists.
pub type Index = BTreeMap<(String, String), Listed>;

/// What an index says of one (package, version).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listed {
    /// Its `MD5sum` (as the index gives it, trimmed).
    Md5(String),
    /// No `MD5sum`: not fetched (nothing to check the bytes against).
    NoChecksum,
    /// Listed more than once with different `MD5sum`s: not fetched.
    Ambiguous,
}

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
/// recorded outcome), `passed`, `failed`. `not_recorded` blocks enabling
/// and use as `failed` does, with no override (owner decision F456; see
/// [`legal_allows`]). The release documentation lists the same table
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

/// Whether a kind whose legal review is `legal` may be enabled and used:
/// only a recorded pass, or a kind that needs no review (owner decision
/// F456). Any other status blocks.
fn legal_allows(legal: &str) -> bool {
    matches!(legal, "passed" | "not_required")
}

/// The legal review statuses a test set, by source kind.
#[cfg(feature = "test-fixtures")]
pub(crate) type TestLegalReviews = std::sync::Arc<std::sync::Mutex<HashMap<String, &'static str>>>;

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

/// Whether `host` (an authority, port included) is a loopback host.
fn loopback(host: &str) -> bool {
    let name = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host.split(':').next().unwrap_or(""),
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Whether `url` is a source URL: `https://` (code review 6.4: the index
/// and the file come over one channel, so plain `http` would let anyone
/// on the path rewrite both; `http://` is taken only for a loopback host,
/// a local fixture), a host, no credentials, query or fragment, at most
/// 1024 bytes.
pub fn check_url(url: &str) -> Result<()> {
    let rest = url.strip_prefix("https://").or_else(|| {
        url.strip_prefix("http://")
            .filter(|r| loopback(r.split('/').next().unwrap_or("")))
    });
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
            "an https URL (http only to a loopback host) with a host, no credentials, query or fragment",
        )
    })
}

/// Whether binaries are imported into `repo`: an active, public `cran`
/// proxy. A private repository never is: a product choice of story 6.4
/// (ruling F454). INV-10 itself forbids sending a private repository's
/// artifacts, and an import sends none.
pub fn hosts_imports(repo: &Repository) -> bool {
    repo.kind == RepoKind::Proxy
        && repo.repo_type == CRAN
        && repo.state == RepoState::Active
        && repo.visibility == Visibility::Public
}

/// Whether `check` holds for `s`: it was made for the source's kind and
/// URL as they are (code review 6.4).
fn check_holds(s: &ImportSource, check: &TermsCheck) -> bool {
    check.kind == s.kind && check.url == s.url
}

/// Whether `s` may be asked for binaries: enabled, with a passed check
/// made for its kind and URL, of a kind whose legal review (`legal`)
/// allows it.
fn usable(s: &ImportSource, legal: &str) -> bool {
    s.enabled
        && legal_allows(legal)
        && s.terms
            .as_ref()
            .is_some_and(|t| t.outcome == "passed" && check_holds(s, t))
}

/// The refusal of enabling a source of `kind` whose legal review is
/// `legal` and whose terms check (as it holds for the source being saved)
/// is `terms`, if refused: a legal review with no recorded passing outcome
/// (`check: "legal_review"`; owner decision F456), whatever the
/// installation's own check, else no passed check (`check: "terms"`).
fn enable_refusal(
    name: &str,
    kind: &str,
    legal: &str,
    terms: Option<&TermsCheck>,
    cleared: bool,
) -> Option<Error> {
    let refusal = |message: String, detail: Value| {
        Error::new(RegistryCode::ConfigTermsCheckMissing, message).with_detail(detail)
    };
    if !legal_allows(legal) {
        return Some(refusal(
            format!(
                "this release cannot enable a `{kind}` import source: the product legal review of that kind is `{legal}`, and a terms check does not replace it"
            ),
            json!({
                "source": name,
                "check": "legal_review",
                "kind": kind,
                "outcome": legal,
            }),
        ));
    }
    if terms.is_none_or(|t| t.outcome != "passed") {
        let mut detail = json!({
            "source": name,
            "check": "terms",
            "outcome": terms.map(|t| t.outcome.clone()),
        });
        if cleared {
            detail["reason"] = json!("kind_or_url_changed");
        }
        return Some(refusal(
            "an import source is enabled only once a passed terms check is recorded for it"
                .to_owned(),
            detail,
        ));
    }
    None
}

/// A source as the API shows it, its kind's legal review being `legal`.
fn source_json(s: &ImportSource, legal: &str) -> Value {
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
            "kind": t.kind,
            "url": t.url,
        })),
        "legal_review": legal,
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
        "asked_md5": i.asked_md5,
        "at": registry_types::time::rfc3339(i.created_at),
    })
}

/// A terms check to record (api-v1 `recordTermsCheck`): what its reviewer
/// found, and the kind and URL reviewed.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermsInput {
    pub outcome: String,
    pub reference: String,
    pub kind: String,
    pub url: String,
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

/// Each (package, version) a binary `PACKAGES` lists, with its `MD5sum`
/// (every listed version is kept). A version listed twice (code review
/// 6.4: a source mid-publish) keeps the one `MD5sum` given, or is
/// [`Listed::Ambiguous`] when two differ. `None` when the text is not a
/// DCF document.
pub fn parse_index(text: &str) -> Option<Index> {
    parse_index_of(text, false).map(|(index, _)| index)
}

/// [`parse_index`]; with `built_only` (an `openseat` source, ruling F453)
/// an entry whose `OpenSeat-Origin` starts with `import` (that registry
/// imported it) is skipped. Also how many were skipped.
pub fn parse_index_of(text: &str, built_only: bool) -> Option<(Index, usize)> {
    let paras = dcf::parse(text).ok()?;
    let mut out = Index::new();
    let mut skipped = 0usize;
    for p in paras {
        let (Some(name), Some(version)) = (p.get("Package"), p.get("Version")) else {
            continue;
        };
        if built_only
            && p.get(registry_eco_r::ORIGIN_FIELD).is_some_and(|o| {
                dcf::one_line(o)
                    .trim()
                    .starts_with(registry_eco_r::ORIGIN_IMPORT)
            })
        {
            skipped += 1;
            continue;
        }
        let listed = match p.get("MD5sum").map(|m| dcf::one_line(m).trim().to_owned()) {
            Some(m) if !m.is_empty() => Listed::Md5(m),
            _ => Listed::NoChecksum,
        };
        let key = (
            dcf::one_line(name).trim().to_owned(),
            dcf::one_line(version).trim().to_owned(),
        );
        let merged = match (out.remove(&key), listed) {
            (None, l) => l,
            (Some(Listed::Ambiguous), _) => Listed::Ambiguous,
            (Some(Listed::NoChecksum), l) | (Some(l), Listed::NoChecksum) => l,
            (Some(Listed::Md5(a)), Listed::Md5(b)) if a.eq_ignore_ascii_case(&b) => Listed::Md5(a),
            (Some(Listed::Md5(_)), _) => Listed::Ambiguous,
        };
        out.insert(key, merged);
    }
    Some((out, skipped))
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

/// A run's hold on the cluster-wide import slot of a repository (code
/// review 6.4, B8): the named lease `build.import:<repo>`, renewed every
/// third of its TTL while the run goes on. It is lost once another holds
/// it, or once its TTL has passed since the last renewal that worked,
/// whatever the store answers meanwhile (follow-up review R8). Dropped
/// with its run (a job lease lost, a panic), it stops renewing and expires
/// by itself (R3).
struct ImportLease<S: Store> {
    store: S,
    clock: registry_types::time::SharedClock,
    name: String,
    holder: String,
    /// When the lease runs out unless renewed (`i64::MIN`: lost).
    until: std::sync::Arc<std::sync::atomic::AtomicI64>,
    renew: tokio::task::JoinHandle<()>,
}

impl<S: Store> Drop for ImportLease<S> {
    fn drop(&mut self) {
        self.renew.abort();
    }
}

impl<S: Store + Send + Sync> ImportLease<S> {
    /// The lease of `repo`'s import for `job`; `None` when another job's
    /// run holds it (that run does the work). Held by an earlier attempt of
    /// this same job (its process died), it is waited for: at most its TTL,
    /// so the retry does the work instead of leaving it to a run that is
    /// gone (follow-up review R9).
    async fn take(
        store: &S,
        clock: &registry_types::time::SharedClock,
        repo: RepoId,
        job: &Job,
    ) -> Result<Option<Self>> {
        let name = format!("{}:{repo}", registry_types::event::kind::BUILD_IMPORT);
        let of_job = format!("{}:", job.id);
        let holder = format!("{of_job}{}", registry_types::id::RowId::new());
        loop {
            if let Some(l) = Self::acquire(store, clock, &name, &holder, LEASE_TTL).await? {
                return Ok(Some(l));
            }
            if store
                .lease_holder(&name, clock.now())
                .await?
                .is_some_and(|h| !h.starts_with(&of_job))
            {
                return Ok(None);
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }

    async fn acquire(
        store: &S,
        clock: &registry_types::time::SharedClock,
        name: &str,
        holder: &str,
        ttl: i64,
    ) -> Result<Option<Self>> {
        use std::sync::atomic::Ordering::SeqCst;
        // From before the write: never later than the store's own expiry.
        let asked = clock.now();
        if store
            .acquire_lease(name, holder, ttl, asked)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        let until = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(asked + ttl));
        let renew = {
            let (store, clock, name, holder, until) = (
                store.clone(),
                clock.clone(),
                name.to_owned(),
                holder.to_owned(),
                until.clone(),
            );
            tokio::spawn(async move {
                let every =
                    std::time::Duration::from_millis(u64::try_from(ttl / 3).unwrap_or(20_000));
                loop {
                    tokio::time::sleep(every).await;
                    let asked = clock.now();
                    if asked >= until.load(SeqCst) {
                        // Run out: another run may have had it since.
                        until.store(i64::MIN, SeqCst);
                        return;
                    }
                    match store.acquire_lease(&name, &holder, ttl, asked).await {
                        Ok(Some(_)) => until.store(asked + ttl, SeqCst),
                        Ok(None) => {
                            until.store(i64::MIN, SeqCst);
                            return;
                        }
                        // Renewed at the next try, or run out by then.
                        Err(e) => {
                            tracing::warn!(lease = %name, error = %e, "renewing the import lease failed");
                        }
                    }
                }
            })
        };
        Ok(Some(ImportLease {
            store: store.clone(),
            clock: clock.clone(),
            name: name.to_owned(),
            holder: holder.to_owned(),
            until,
            renew,
        }))
    }

    fn lost(&self) -> bool {
        self.clock.now() >= self.until.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Ends once the lease is lost.
    async fn gone(&self) {
        while !self.lost() {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    }

    async fn release(self) {
        self.renew.abort();
        if let Err(e) = self
            .store
            .release_lease(&self.name, &self.holder, self.clock.now())
            .await
        {
            tracing::warn!(lease = %self.name, error = %e, "releasing the import lease failed; it expires");
        }
    }
}

/// Ends once `stop` turns true (or its sender is gone).
async fn stopped(stop: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

/// The run was cut short with work left: the job fails and runs again,
/// never completes (follow-up review R9, R11).
fn cut_short(why: &str) -> Error {
    Error::new(
        RegistryCode::JobsLeaseLost,
        format!("the import was cut short ({why}); it runs again"),
    )
}

/// What the run does next (see [`Builds::next`]).
enum Next {
    Ask,
    /// The source is no longer usable as it was.
    LeaveSource,
    /// The repository is no longer imported into.
    End,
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
    /// The legal review status of `kind`, as this release records it
    /// ([`LEGAL_REVIEWS`]). Only a test-fixtures build can answer another.
    pub fn legal_review(&self, kind: &str) -> &'static str {
        #[cfg(feature = "test-fixtures")]
        if let Some(s) = self
            .test_legal_reviews
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(kind)
        {
            return s;
        }
        legal_review(kind)
    }

    /// Test fixture: this service takes `status` as the legal review of
    /// `kind` (`None`: the release's own again). Records no outcome; not
    /// in a release build.
    #[cfg(feature = "test-fixtures")]
    pub fn test_set_legal_review(&self, kind: &str, status: Option<&'static str>) {
        let mut set = self
            .test_legal_reviews
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match status {
            Some(s) => set.insert(kind.to_owned(), s),
            None => set.remove(kind),
        };
    }

    /// Whether `s` may be asked for binaries now (see [`usable`]).
    fn source_usable(&self, s: &ImportSource) -> bool {
        usable(s, self.legal_review(&s.kind))
    }

    /// A source as the API shows it.
    pub fn source_json(&self, s: &ImportSource) -> Value {
        source_json(s, self.legal_review(&s.kind))
    }

    /// Every saved import source.
    pub async fn import_sources(&self) -> Result<Vec<ImportSource>> {
        Ok(self.store.import_sources().await?)
    }

    pub async fn import_source(&self, name: &str) -> Result<Option<ImportSource>> {
        Ok(self.store.import_source(name).await?)
    }

    /// Saves the source `name` (creating it when new): `enabled` is
    /// refused `config.terms_check_missing` unless a passed terms check is
    /// recorded for it and the legal review of its kind allows it (F456).
    /// Audited (`import_source.saved`). `true` when new.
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
            // Code review 6.4 (I1): a check holds for the kind and URL it
            // was made for; a save that changes either clears it.
            let recorded = old.as_ref().and_then(|o| o.terms.clone());
            let terms = recorded
                .clone()
                .filter(|t| t.kind == kind.as_str() && t.url == input.url);
            let cleared = recorded.is_some() && terms.is_none();
            if input.enabled
                && let Some(e) = enable_refusal(
                    name,
                    kind.as_str(),
                    self.legal_review(kind.as_str()),
                    terms.as_ref(),
                    cleared,
                )
            {
                return Err(e);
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
                terms,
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
                    "terms_cleared": cleared,
                    "previous": old.as_ref().map(|o| self.source_json(o)),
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
    /// `reference`; `outcome` `passed` or `failed`), made for the `kind`
    /// and `url` its reviewer states: a source saved with others since is
    /// refused `conflict.revision`, nothing recorded (follow-up review R7).
    /// A failed check turns an enabled source off in the same write.
    /// Audited (`import_source.terms_checked`). `None`: no such source.
    pub async fn record_terms_check(
        &self,
        p: &Principal,
        name: &str,
        input: &TermsInput,
    ) -> Result<Option<ImportSource>> {
        let outcome = input.outcome.as_str();
        if outcome != "passed" && outcome != "failed" {
            return Err(invalid("outcome", "passed or failed"));
        }
        let reference = input.reference.trim();
        if reference.is_empty() || reference.chars().count() > 1000 {
            return Err(invalid("reference", "1 to 1000 characters"));
        }
        for _ in 0..3 {
            let Some(old) = self.store.import_source(name).await? else {
                return Ok(None);
            };
            if old.kind != input.kind || old.url != input.url {
                return Err(Error::new(
                    RegistryCode::ConflictRevision,
                    "the import source is not the one reviewed: its kind or URL differs",
                )
                .with_detail(json!({
                    "current_revision": old.revision,
                    "source": name,
                    "reason": "kind_or_url_changed",
                    "kind": old.kind,
                    "url": old.url,
                })));
            }
            let now = self.clock.now();
            let disabled = outcome == "failed" && old.enabled;
            let mut s = old.clone();
            s.terms = Some(TermsCheck {
                outcome: outcome.to_owned(),
                reference: reference.to_owned(),
                by: p.clone(),
                at: now,
                kind: old.kind.clone(),
                url: old.url.clone(),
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
                    "url": s.url,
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
        if !self.cfg.builds()
            || !self
                .store
                .import_sources()
                .await?
                .iter()
                .any(|s| self.source_usable(s))
        {
            return Ok(ob);
        }
        for r in self.repos.repositories_of_type(CRAN).await? {
            if hosts_imports(&r) {
                ob.job(registry_store::kinds::build_import_job(r.id, slot));
            }
        }
        Ok(ob)
    }

    /// `build.import`: the binaries of the proxy's current published
    /// sources that have none on a configured target and R minor, from the
    /// usable sources (priority, then name, order; the first holding the
    /// version wins), at most `import_max` files; each staged through the
    /// full gate. Nothing for a repository that is not imported into, or
    /// whose import another run (on any replica) holds. An error (the job
    /// runs again) when the run is cut short: its lease lost, or `stop`
    /// turned true (the scheduler stops: a file under way is given up).
    pub async fn import(
        &self,
        job: &Job,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Outbox> {
        let repo_id: RepoId = job
            .payload
            .get("repo_id")
            .and_then(Value::as_str)
            .and_then(|r| r.parse().ok())
            .ok_or_else(|| invalid("repo_id", "missing"))?;
        let Some(repo) = self.store.repository(repo_id).await? else {
            return Ok(Outbox::new());
        };
        if !hosts_imports(&repo) || !self.cfg.builds() {
            return Ok(Outbox::new());
        }
        let mut sources: Vec<ImportSource> = self
            .store
            .import_sources()
            .await?
            .into_iter()
            .filter(|s| self.source_usable(s))
            .collect();
        if sources.is_empty() {
            return Ok(Outbox::new());
        }
        sources.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.name.cmp(&b.name)));
        // One import of a repository at a time here: a run queued while
        // another runs (the hour's and an admin's) leaves it to that one.
        let Some(_running) = Running::claim(&self.importing, repo.id) else {
            tracing::info!(repo = %repo.id, job = %job.id, "an import of this repository is running; this one leaves it the work");
            return Ok(Outbox::new());
        };
        // Code review 6.4 (B8): and across replicas, by a named lease held
        // (renewed) for the run.
        let lease = tokio::select! {
            l = ImportLease::take(&self.store, &self.clock, repo.id, job) => l?,
            () = stopped(&mut stop) => return Err(cut_short("the scheduler stops")),
        };
        let Some(lease) = lease else {
            tracing::info!(repo = %repo.id, job = %job.id, "an import of this repository runs on another replica; this one leaves it the work");
            return Ok(Outbox::new());
        };
        let out = tokio::select! {
            out = self.import_run(&repo, &sources, &lease) => out,
            () = lease.gone() => Err(cut_short("its lease was lost")),
            () = stopped(&mut stop) => Err(cut_short("the scheduler stops")),
        };
        lease.release().await;
        out
    }

    /// Whether the run may go on asking `src` for `repo` (code review 6.4,
    /// B3/B4): the lease is still held (an error when not: the job runs
    /// again), the repository is still imported into (a repository made
    /// private ends the run) and the source is still usable as it was when
    /// the run began.
    async fn next(
        &self,
        repo: &Repository,
        src: &ImportSource,
        lease: &ImportLease<S>,
    ) -> Result<Next> {
        if lease.lost() {
            return Err(cut_short("its lease was lost"));
        }
        match self.store.repository(repo.id).await? {
            Some(r) if hosts_imports(&r) => {}
            _ => {
                tracing::info!(repo = %repo.id, "the repository is no longer imported into; the run stops");
                return Ok(Next::End);
            }
        }
        let usable = self
            .store
            .import_source(&src.name)
            .await?
            .is_some_and(|now| {
                self.source_usable(&now) && now.kind == src.kind && now.url == src.url
            });
        Ok(if usable { Next::Ask } else { Next::LeaveSource })
    }

    /// The index of `dir` at `src`: a conditional GET of what this
    /// process read last (code review 6.4, E1). `None`: none to read.
    async fn index_of(&self, src: &ImportSource, dir: &str) -> Option<std::sync::Arc<Index>> {
        let url = format!("{dir}PACKAGES");
        let known = self
            .indexes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&url)
            .cloned();
        let got = self
            .repos
            .import_doc(&src.url, &url, MAX_INDEX, known.as_ref().map(|k| &k.0))
            .await;
        match got {
            // Validators are sent only for an index known here.
            Ok(CondDoc::NotModified) => known.map(|(_, index)| index),
            Ok(CondDoc::Missing) => {
                tracing::info!(source = %src.name, %dir, event = "build.import_index_missing", "an import source has no binary index there");
                None
            }
            Ok(CondDoc::Doc { body, validators }) => {
                let built_only = Kind::parse(&src.kind) == Some(Kind::OpenSeat);
                let Some((index, skipped)) =
                    parse_index_of(&String::from_utf8_lossy(&body), built_only)
                else {
                    tracing::warn!(source = %src.name, %dir, event = "build.import_index_failed", "an import source's binary index is not a PACKAGES document");
                    return None;
                };
                if skipped > 0 {
                    tracing::debug!(source = %src.name, %dir, skipped, event = "build.import_index_skipped", "an OpenSeat source's own imports are not imported");
                }
                let index = std::sync::Arc::new(index);
                if validators.etag.is_some() || validators.last_modified.is_some() {
                    self.indexes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(url, (validators, index.clone()));
                }
                Some(index)
            }
            Err(e) => {
                tracing::warn!(source = %src.name, %dir, code = %e.code, error = %e.message, event = "build.import_index_failed", "an import source's binary index could not be read");
                None
            }
        }
    }

    async fn import_run(
        &self,
        repo: &Repository,
        sources: &[ImportSource],
        lease: &ImportLease<S>,
    ) -> Result<Outbox> {
        let records = self.store.binary_imports(Some(repo.id)).await?;
        let wants = self.import_wants(repo, &records).await?;
        if wants.is_empty() {
            return Ok(Outbox::new());
        }
        // What each source refused, and for which MD5sum of its index: not
        // asked again while the index gives the same one.
        let mut refused: HashMap<(String, String), Option<String>> = HashMap::new();
        for i in records {
            if i.outcome == "refused" {
                refused.insert((i.filename, i.source), i.asked_md5);
            }
        }
        let mut left: BTreeSet<Want> = wants;
        let mut fetched = 0usize;
        let max = usize::try_from(self.cfg.import_max).unwrap_or(usize::MAX);
        'sources: for src in sources {
            let Some(kind) = Kind::parse(&src.kind) else {
                continue;
            };
            let mut silent = 0u32;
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
                match self.next(repo, src, lease).await? {
                    Next::End => return Ok(Outbox::new()),
                    Next::LeaveSource => continue 'sources,
                    Next::Ask => {}
                }
                let Some(index) = self.index_of(src, &dir).await else {
                    continue;
                };
                let mut unchecked = 0usize;
                for w in ws {
                    if fetched >= max {
                        tracing::info!(repo = %repo.id, max, "import bound reached; the next run takes the rest");
                        return Ok(Outbox::new());
                    }
                    let filename = imported_filename(&w.package, &w.version, &target.name, &minor);
                    let md5 = match index.get(&(w.package.clone(), w.version.clone())) {
                        None => continue,
                        Some(Listed::NoChecksum | Listed::Ambiguous) => {
                            unchecked += 1;
                            continue;
                        }
                        Some(Listed::Md5(m)) => m.clone(),
                    };
                    let key = (filename.clone(), src.name.clone());
                    if refused
                        .get(&key)
                        .is_some_and(|asked| asked.as_deref() == Some(md5.as_str()))
                    {
                        continue;
                    }
                    match self.next(repo, src, lease).await? {
                        Next::End => return Ok(Outbox::new()),
                        Next::LeaveSource => continue 'sources,
                        Next::Ask => {}
                    }
                    fetched += 1;
                    let url = format!("{dir}{}", source_filename(&w.package, &w.version));
                    let got = self
                        .repos
                        .import_binary(
                            repo,
                            &src.url,
                            &url,
                            &md5,
                            (&w.package, &w.version, &filename),
                            priority::IMPORT,
                            self.cfg.import_stall,
                        )
                        .await;
                    let mut row = BinaryImport {
                        repo_id: repo.id,
                        filename: filename.clone(),
                        source: src.name.clone(),
                        package: w.package.clone(),
                        version: w.version.clone(),
                        target: target.name.clone(),
                        r_minor: minor.clone(),
                        source_filename: source_filename(&w.package, &w.version),
                        url: url.clone(),
                        digest: None,
                        outcome: "imported".to_owned(),
                        error: None,
                        asked_md5: Some(md5.clone()),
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
                    let mut staged = None;
                    match got {
                        Ok(up) => {
                            staged = Some(up.decision.id);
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
                        // Bytes that differ from the index's MD5sum (staged
                        // nothing), or that the type refused (nothing
                        // stored), or a name other bytes hold: refused,
                        // under the code that says which (code review 6.4).
                        Err(e)
                            if matches!(
                                e.code,
                                RegistryCode::ProxyUpstreamDigestMismatch
                                    | RegistryCode::ArtifactInvalid
                                    | RegistryCode::ArtifactVersionExists
                            ) =>
                        {
                            tracing::warn!(repo = %repo.id, source = %src.name, %filename, code = %e.code, detail = ?e.detail, event = "build.import_refused", "an imported binary was refused");
                            row.outcome = "refused".to_owned();
                            row.error = Some(format!("{}: {}", e.code.as_str(), e.message));
                            let mut payload = payload;
                            payload["error"] = json!(e.message);
                            payload["asked_md5"] = json!(md5);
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
                        // The source or the blob store failed this time (a
                        // stall included): nothing recorded, the next run
                        // asks again.
                        Err(e) => {
                            tracing::warn!(repo = %repo.id, source = %src.name, %filename, code = %e.code, error = %e.message, event = "build.import_failed", "importing a binary failed; the next run tries again");
                            if e.code == RegistryCode::ProxyUpstreamUnreachable {
                                silent += 1;
                                if silent >= GIVE_UP_AFTER {
                                    tracing::warn!(repo = %repo.id, source = %src.name, files = silent, event = "build.import_source_left", "an import source failed to answer several files in a row; the run leaves it");
                                    continue 'sources;
                                }
                            }
                            continue;
                        }
                    }
                    silent = 0;
                    let imported = row.outcome == "imported";
                    let written = self
                        .store
                        .record_binary_import(&row, ob, self.clock.now())
                        .await?;
                    if imported && written {
                        self.list_recorded(repo, &w.package, staged).await?;
                    }
                    if imported || !written {
                        // Not written: another run imported the file.
                        left.remove(&w);
                    } else {
                        refused.insert(key, Some(md5));
                    }
                }
                if unchecked > 0 {
                    tracing::warn!(repo = %repo.id, source = %src.name, %dir, files = unchecked, event = "build.import_unchecked", "an import source's index gives no single MD5sum for wanted files; they are not fetched");
                }
            }
        }
        Ok(Outbox::new())
    }

    /// An import is listed only once its record is written (follow-up
    /// review R2). One published before (its scans ended first, or a run
    /// before this one died between the two) was left out of the listing
    /// written then: the package is rendered again. One published from now
    /// on is rendered by its own decision.
    async fn list_recorded(
        &self,
        repo: &Repository,
        package: &str,
        decision: Option<registry_types::id::DecisionId>,
    ) -> Result<()> {
        let Some(id) = decision else { return Ok(()) };
        if !self.store.decision(id).await?.is_some_and(|d| {
            matches!(
                d.state,
                registry_types::DecisionState::Published | registry_types::DecisionState::Yanked
            )
        }) {
            return Ok(());
        }
        let mut ob = Outbox::new();
        ob.job(registry_store::kinds::render_job(repo.id, Some(package)));
        ob.job(registry_store::kinds::render_job(repo.id, None));
        self.store.write_outbox(ob, self.clock.now()).await?;
        Ok(())
    }

    /// Code review 6.4 (B9): an admin clears the refusals of `repo` (of
    /// the stored file `filename` and the source `source` when given), so
    /// the next run asks again. Audited (`binary.import_reset`). How many.
    pub async fn reset_imports(
        &self,
        p: &Principal,
        repo: &Repository,
        filename: Option<&str>,
        source: Option<&str>,
    ) -> Result<u64> {
        let mut ob = Outbox::new();
        ob.event(
            NewEvent::new(
                event::BINARY_IMPORT_RESET,
                p,
                subject::REPOSITORY,
                repo.id,
                json!({ "filename": filename, "source": source }),
            )
            .repo(repo.org_id, repo.id),
        );
        Ok(self
            .store
            .reset_binary_imports(repo.id, filename, source, ob, self.clock.now())
            .await?)
    }

    /// The binaries `repo` lacks: for each package, its current source
    /// version (the newest one that is published, not yanked, and still
    /// listed upstream: code review 6.4, B7) on each configured target and
    /// R minor, with neither a built nor an imported binary held, nor an
    /// imported file already recorded (`records`). An imported file held
    /// with no record (a run died before writing it) is wanted: fetched
    /// again, it is recorded, and served from then on (follow-up review
    /// R2).
    async fn import_wants(
        &self,
        repo: &Repository,
        records: &[BinaryImport],
    ) -> Result<BTreeSet<Want>> {
        let decided: BTreeSet<&str> = records
            .iter()
            .filter(|i| i.outcome == "imported")
            .map(|i| i.filename.as_str())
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
                let mut candidates: Vec<&str> = files
                    .iter()
                    .map(|f| &f.membership)
                    .filter(|m| !m.yanked && m.filename == source_filename(package, &m.version))
                    .map(|m| m.version.as_str())
                    .collect();
                candidates.sort_by(|a, b| compare_r_versions(b, a));
                let mut current = None;
                for v in candidates {
                    // A version the upstream archived or yanked is not
                    // current (`src/contrib/PACKAGES` no longer lists it).
                    let up = self
                        .store
                        .upstream_file(repo.id, package, v, &source_filename(package, v))
                        .await?;
                    if up.as_ref().is_some_and(|u| {
                        u.meta[registry_eco_r::codec::ARCHIVED] == true
                            || u.announced.yanked.is_some()
                    }) {
                        continue;
                    }
                    current = Some(v);
                    break;
                }
                let Some(version) = current else {
                    continue;
                };
                let source = source_filename(package, version);
                for (ti, t) in self.cfg.targets.iter().enumerate() {
                    for minor in t.images.keys() {
                        if self
                            .cfg
                            .in_scope(crate::Family::Cran, &t.name, minor, None)
                            .is_none()
                        {
                            continue;
                        }
                        let built = format!("{}/{minor}/{source}", t.name);
                        let imported = imported_filename(package, version, &t.name, minor);
                        if decided.contains(imported.as_str())
                            || (held.contains(built.as_str()) && !held.contains(imported.as_str()))
                        {
                            continue;
                        }
                        out.insert(Want {
                            target: ti,
                            minor: minor.clone(),
                            package: package.clone(),
                            version: version.to_owned(),
                        });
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
    /// story 6.4): a member whose source of that package and version is
    /// published or yanked (ruling F452: while it is not, the planner
    /// builds again), and not behind a built binary, which alone is served
    /// then, also while it is held (ruling F451).
    pub(crate) async fn serves_imported(
        &self,
        repo: &Repository,
        (package, version, target, minor): (&str, &str, &str, &str),
    ) -> Result<bool> {
        let file = imported_filename(package, version, target, minor);
        let member = async |file: &str| {
            let open = self.store.open_member_file(repo.id, package, version, file);
            open.await.map(|m| m.map(|m| m.membership.key_seq))
        };
        let Some(place) = member(&file).await? else {
            return Ok(false);
        };
        let built = format!("{target}/{minor}/{}", source_filename(package, version));
        if member(&built).await?.is_some_and(|b| b < place) {
            return Ok(false);
        }
        Ok(matches!(
            self.store
                .import_source_state(repo.id, package, version, &file)
                .await?,
            Some(registry_types::DecisionState::Published | registry_types::DecisionState::Yanked)
        ))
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
            max_concurrent: None,
        }
    }

    /// The layouts as this release assumes them (code review 6.4, V12):
    /// the `openseat` one is this codebase's own route, the `posit-ppm` one
    /// the binary repository the PPM emulation serves (`ppm.rs`), the
    /// `r-universe` one its documented Linux scheme. Not checked against
    /// the live services (no network in tests): an assumption, not
    /// evidence; the fixtures are built from the same assumption.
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
        for ok in [
            "https://cran.r-universe.dev",
            "http://127.0.0.1:8080/x/y",
            "http://localhost/x",
            "http://[::1]:9/x",
        ] {
            check_url(ok).unwrap();
        }
        // Code review 6.4: https only, but for a loopback fixture.
        for bad in [
            "http://cran.r-universe.dev",
            "http://mirror.internal/cran",
            "http://127.0.0.1.example/x",
            "http://10.0.0.1/x",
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
        assert!(
            !usable(&s, "passed"),
            "enabled with no check (a tampered row)"
        );
        let check = |outcome: &str| TermsCheck {
            outcome: outcome.into(),
            reference: "LEGAL-1".into(),
            by: Principal::system(),
            at: 0,
            kind: "r-universe".into(),
            url: "https://u".into(),
        };
        s.terms = Some(check("failed"));
        assert!(!usable(&s, "passed"));
        s.terms = Some(check("passed"));
        assert!(usable(&s, "passed"));
        // F456: only a recorded pass, or a kind that needs none, allows it.
        assert!(usable(&s, "not_required"));
        for legal in ["not_recorded", "failed", ""] {
            assert!(!usable(&s, legal), "{legal:?}");
        }
        assert!(!usable(&s, legal_review(&s.kind)), "as released");
        // Code review 6.4 (I1): a check made for another kind or URL does
        // not hold (a row changed under it).
        s.url = "https://elsewhere".into();
        assert!(!usable(&s, "passed"), "the URL changed");
        s.url = "https://u".into();
        s.kind = "posit-ppm".into();
        assert!(!usable(&s, "passed"), "the kind changed");
        s.kind = "r-universe".into();
        s.enabled = false;
        assert!(!usable(&s, "passed"));
    }

    /// Code review 6.4 (I6), owner decision F456: a kind whose product
    /// legal review has no recorded passing outcome is never enabled,
    /// whatever the installation's own check, and the refusal names the
    /// legal review; without a passed check it names the terms check, and
    /// says when it was cleared by a change of kind or URL.
    #[test]
    fn enabling_needs_a_passed_check_and_a_legal_review_that_allows_it() {
        let passed = TermsCheck {
            outcome: "passed".into(),
            reference: "LEGAL-1".into(),
            by: Principal::system(),
            at: 0,
            kind: "openseat".into(),
            url: "https://u".into(),
        };
        assert!(enable_refusal("os", "openseat", "not_required", Some(&passed), false).is_none());
        let e = enable_refusal("os", "openseat", "not_required", None, true).unwrap();
        assert_eq!(e.code, RegistryCode::ConfigTermsCheckMissing);
        let d = e.detail.unwrap();
        assert_eq!(
            (&d["check"], &d["reason"]),
            (&json!("terms"), &json!("kind_or_url_changed"))
        );
        for legal in ["not_recorded", "failed"] {
            for terms in [Some(&passed), None] {
                let e = enable_refusal("ru", "r-universe", legal, terms, false).unwrap();
                assert_eq!(e.code, RegistryCode::ConfigTermsCheckMissing);
                assert!(e.message.contains(legal), "{}", e.message);
                assert_eq!(
                    e.detail.unwrap(),
                    json!({ "source": "ru", "check": "legal_review",
                            "kind": "r-universe", "outcome": legal })
                );
            }
        }
        assert!(enable_refusal("ru", "r-universe", "passed", Some(&passed), false).is_none());
    }

    #[test]
    fn the_index_gives_each_version_and_its_checksum() {
        let idx = parse_index(
            "Package: a\nVersion: 1.0\nMD5sum: AA\n\nPackage: a\nVersion: 2.0\nMD5sum: bb\n\nPackage: b\nVersion: 1.0\n\nPackage: e\nVersion: 1.0\nMD5sum: \n\nVersion: 3\n",
        )
        .unwrap();
        assert_eq!(idx.len(), 4);
        assert_eq!(idx[&("a".into(), "1.0".into())], Listed::Md5("AA".into()));
        assert_eq!(idx[&("a".into(), "2.0".into())], Listed::Md5("bb".into()));
        assert_eq!(idx[&("b".into(), "1.0".into())], Listed::NoChecksum);
        assert_eq!(idx[&("e".into(), "1.0".into())], Listed::NoChecksum);
        assert!(parse_index("not: a\n dcf\n\u{0}").is_none_or(|i| i.len() <= 1));
    }

    /// Code review 6.4 (E3): a version listed twice keeps the one MD5sum
    /// given; two that differ make it ambiguous (not fetched, not refused).
    #[test]
    fn a_version_listed_twice_is_fetched_only_when_its_checksums_agree() {
        let idx = parse_index(concat!(
            "Package: a\nVersion: 1.0\nMD5sum: aa\n\nPackage: a\nVersion: 1.0\n\n",
            "Package: b\nVersion: 1.0\n\nPackage: b\nVersion: 1.0\nMD5sum: bb\n\n",
            "Package: c\nVersion: 1.0\nMD5sum: c1\n\nPackage: c\nVersion: 1.0\nMD5sum: c2\n\n",
            "Package: c\nVersion: 1.0\nMD5sum: c1\n\n",
            "Package: d\nVersion: 1.0\nMD5sum: DD\n\nPackage: d\nVersion: 1.0\nMD5sum: dd\n",
        ))
        .unwrap();
        assert_eq!(idx[&("a".into(), "1.0".into())], Listed::Md5("aa".into()));
        assert_eq!(idx[&("b".into(), "1.0".into())], Listed::Md5("bb".into()));
        assert_eq!(idx[&("c".into(), "1.0".into())], Listed::Ambiguous);
        assert_eq!(idx[&("d".into(), "1.0".into())], Listed::Md5("DD".into()));
    }

    /// Ruling F453: an `openseat` source's entries marked as that
    /// registry's own imports are skipped; other kinds read every entry.
    #[test]
    fn an_openseat_index_gives_only_the_binaries_built_there() {
        let text = concat!(
            "Package: a\nVersion: 1.0\nMD5sum: aa\n\n",
            "Package: b\nVersion: 1.0\nMD5sum: bb\nOpenSeat-Origin: import\n\n",
            "Package: c\nVersion: 1.0\nMD5sum: cc\nOpenSeat-Origin: import:r-universe\n\n",
            "Package: d\nVersion: 1.0\nMD5sum: dd\nOpenSeat-Origin: built\n",
        );
        let (idx, skipped) = parse_index_of(text, true).unwrap();
        assert_eq!(skipped, 2);
        assert_eq!(
            idx.keys().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
            ["a", "d"]
        );
        let (all, skipped) = parse_index_of(text, false).unwrap();
        assert_eq!((all.len(), skipped), (4, 0));
    }

    async fn store() -> (tempfile::TempDir, registry_store::SqlStore) {
        let dir = tempfile::tempdir().unwrap();
        let s = registry_store::SqlStore::open(
            &registry_store::StoreTarget::Sqlite {
                path: dir.path().join("registry.db"),
                readers: 2,
            },
            0,
        )
        .await
        .unwrap();
        (dir, s)
    }

    /// Follow-up review R3, R8, R16: the lease is renewed while its run
    /// goes on; dropped with its run it is renewed no more and runs out;
    /// released it is free at once; it is lost when another holds it, and
    /// when its TTL passes with no renewal.
    #[tokio::test]
    async fn the_import_lease_lives_and_dies_with_its_run() {
        use registry_store::LeaseRepo;
        use registry_types::time::Clock;
        const TTL: i64 = 900;
        let long = std::time::Duration::from_millis(1500);
        let (_dir, s) = store().await;
        let offset = std::sync::Arc::new(registry_types::time::OffsetClock::default());
        let clock: registry_types::time::SharedClock = offset.clone();
        let take = async |holder: &str, ttl: i64| {
            ImportLease::acquire(&s, &clock, "build.import:x", holder, ttl)
                .await
                .unwrap()
        };
        let held = async || {
            s.lease_holder("build.import:x", offset.now())
                .await
                .unwrap()
        };

        let a = take("a", TTL).await.expect("free");
        tokio::time::sleep(long).await;
        assert!(!a.lost());
        assert!(take("b", TTL).await.is_none(), "renewed past its TTL");
        // Its run is dropped (its job's lease lost, a panic).
        drop(a);
        tokio::time::sleep(long).await;
        assert_eq!(held().await, None, "renewed after its run was dropped");

        let b = take("b", TTL).await.expect("run out");
        b.release().await;
        let c = take("c", TTL).await.expect("released");

        // Another holds it: lost at the next renewal.
        s.release_lease("build.import:x", "c", offset.now())
            .await
            .unwrap();
        let d = take("d", 60_000).await.expect("freed under c");
        tokio::time::timeout(long, c.gone())
            .await
            .expect("c lost it");
        drop(c);
        assert_eq!(held().await.as_deref(), Some("d"));

        // No renewal came through for the TTL: lost, though none said so.
        assert!(!d.lost());
        offset.set(offset.now() + 60_001);
        assert!(d.lost());
        tokio::time::timeout(long, d.gone())
            .await
            .expect("d ran out");
    }

    /// The store and the `cran` type agree on what an import's stored name
    /// is (follow-up review R2: the name alone makes a file an import).
    #[test]
    fn an_imports_stored_name_says_so() {
        use registry_store::is_import_name;
        let t = "ubuntu-24.04-x86_64";
        assert!(is_import_name(&imported_filename("a", "1.0", t, "4.5")));
        for other in [
            source_filename("a", "1.0"),
            format!("{t}/4.5/a_1.0.tar.gz"),
            "imported/a_1.0.tar.gz".to_owned(),
            "x/imported/a_1.0.tar.gz".to_owned(),
            "a/b/c/imported/a_1.0.tar.gz".to_owned(),
        ] {
            assert!(!is_import_name(&other), "{other}");
        }
    }
}

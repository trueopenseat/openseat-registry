//! Rebuilds that replace a published binary (E06 story 6.7, owner decision
//! F244; INV-3 as amended for built binaries only).
//!
//! Only the planner replaces one: it alone knows which key a repository
//! wants now. A result that arrives late (an older image's, an older
//! `LinkingTo` version's) is published into a free file name and nowhere
//! else ([`Builds::publish_key`]), and its re-plan puts the wanted one there
//! ([`Builds::accept`]).
//!
//! The key wanted is that of the inputs now. A binary that a quarantined
//! dependency holds is not wanted: the rebuild's key names what it avoids
//! ([`key::rebuild_key`]), and so on while that one is held too.

use crate::{Builds, Home, key};
use registry_repo::{SupersedeCause, Supersession};
use registry_store::kinds::{build_held_job, build_holds_job};
use registry_store::{
    BuildKey, BuildState, BuildWrite, Decision, NewEvent, NotFinalized, Outbox, Repository, Store,
};
use registry_types::id::DecisionId;
use registry_types::{DecisionState, Digest, Error, RegistryCode, Result};
use serde_json::{Value, json};

/// The most sources one commit plans again for a quarantine.
const HELD_PAGE: usize = 200;

/// How often a replacement is tried again at once.
const TRIES: u64 = 3;

/// A package's (name, version, target, R minor).
pub(crate) type At<'a> = (&'a str, &'a str, &'a str, &'a str);

/// The built binary that a repository's file name holds.
pub(crate) struct Holder {
    decision: Decision,
    digest: Digest,
    key: BuildKey,
    /// The quarantined dependencies that hold it here; none: it is served.
    held_by: Vec<Digest>,
}

impl Holder {
    /// Clients get this binary now.
    pub fn serves(&self) -> bool {
        self.held_by.is_empty()
    }

    /// It is what the inputs whose key is `base` give.
    pub fn is_wanted(&self, base: &str) -> bool {
        self.serves() && key::base_of(&self.key.cache_key) == base
    }
}

/// What a repository has under a binary's file name.
pub(crate) enum Place {
    Free,
    /// Something a rebuild does not replace: bytes quarantined or still on
    /// their way, or no build's.
    Taken,
    Held(Box<Holder>),
}

/// The key a repository wants ([`Builds::wanted`]).
pub(crate) struct Wanted {
    pub key: String,
    /// What is recorded of it.
    pub stored: Option<BuildKey>,
    /// It passes over another repository's rebuild.
    pub detour: bool,
}

/// What came of a replacement.
#[derive(Debug)]
pub(crate) enum Replaced {
    /// The file name has the binary.
    Done,
    /// The one there stays.
    Left,
    /// It may not take the name: what to write of it.
    Denied(BuildWrite),
    /// It may do at another time; what to write once that is given up.
    Later(Option<BuildWrite>),
    /// The repository type refuses the binary: its key is failed.
    Refused,
}

/// The dependencies the binary of `k` was built with.
pub(crate) fn built_with(k: &BuildKey) -> Vec<Digest> {
    k.provenance
        .as_ref()
        .and_then(|p| p["deps"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|d| d["digest"].as_str().and_then(|d| d.parse().ok()))
        .collect()
}

impl<S: Store + Send + Sync> Builds<S> {
    /// What `repo` has under the name of the binary `at`; `wanted` is what
    /// is recorded of the key its inputs give now.
    pub(crate) async fn place(
        &self,
        repo: &Repository,
        at: At<'_>,
        wanted: Option<&BuildKey>,
    ) -> Result<Place> {
        let (package, version, target, minor) = at;
        let Some(home) = Home::of(repo) else {
            return Ok(Place::Taken);
        };
        let file = home.binary_filename(package, version, target, minor);
        let Some(decision) = self
            .store
            .current_decision_for_file(repo.id, package, version, &file)
            .await?
        else {
            return Ok(Place::Free);
        };
        if decision.derived_from.is_none()
            || !matches!(
                decision.state,
                DecisionState::Published | DecisionState::Yanked
            )
        {
            return Ok(Place::Taken);
        }
        let Some(artifact) = self.store.artifact(decision.artifact_id).await? else {
            return Ok(Place::Taken);
        };
        // Mostly it is that key's, and no other that gave the same bytes is
        // looked at.
        let made = |k: &&BuildKey| k.binary.is_some_and(|(d, _)| d == artifact.digest);
        let key = match wanted.filter(made) {
            Some(k) => Some(k.clone()),
            None => {
                self.build_of_binary(repo.id, &file, artifact.digest)
                    .await?
            }
        };
        let Some(key) = key else {
            return Ok(Place::Taken);
        };
        let held_by = self.store.build_holders(repo.id, &key.cache_key).await?;
        Ok(Place::Held(Box::new(Holder {
            decision,
            digest: artifact.digest,
            key,
            held_by,
        })))
    }

    /// The key `repo` wants where the inputs give `base`, of which `recorded`
    /// is known, with what is recorded of it: `base`, or, while a built one would be held here, the
    /// rebuild that avoids what holds it. A built one that this repository may
    /// not publish, for want of a dependency another repository built it with,
    /// is passed over by a detour (7B-F792): only on the way to a rebuild of a
    /// binary that is held here, which is `held`, or `base`'s once the walk is
    /// past it. `None` after [`key::MAX_REBUILDS`] links.
    pub(crate) async fn wanted(
        &self,
        repo: &Repository,
        base: &str,
        recorded: Option<BuildKey>,
        held: bool,
    ) -> Result<Option<Wanted>> {
        let mut key = base.to_owned();
        let mut detour = false;
        let mut recorded = Some(recorded);
        for _ in 0..=key::MAX_REBUILDS {
            let stored = match recorded.take() {
                Some(of_base) => of_base,
                None => self.store.build_key(&key).await?,
            };
            let built = stored
                .as_ref()
                .is_some_and(|k| k.state == BuildState::Built);
            if built {
                let held_by = self.store.build_holders(repo.id, &key).await?;
                if !held_by.is_empty() {
                    key = key::rebuild_key(&key, &held_by);
                    detour = false;
                    continue;
                }
                if held || key != base {
                    let missing = self.store.build_missing(repo.id, &key).await?;
                    if !missing.is_empty() {
                        // Not told anywhere: they may be another
                        // organisation's (7B-F796).
                        key = key::detour_key(&key, &missing, repo.org_id);
                        detour = true;
                        continue;
                    }
                }
            }
            return Ok(Some(Wanted {
                key,
                stored,
                detour,
            }));
        }
        tracing::warn!(repo = %repo.id, key = %base, max = key::MAX_REBUILDS, event = "build.rebuilds_exhausted", "not rebuilt again: every rebuild so far is held by a quarantined dependency, or built with one that is not published here");
        Ok(None)
    }

    /// What keeps a binary from being replaced: a node of the fleet that
    /// would serve the old bytes against their own hold (rulings F535,
    /// F536). The write asks again.
    pub(crate) async fn replaces_after(&self) -> Result<Option<NotFinalized>> {
        let level = registry_store::level::SUPERSESSION.level;
        Ok(self.store.level_waits(level, self.clock.now()).await?)
    }

    /// The binary of the built key `k` takes the file name of `old` in
    /// `repo` over, if it may be published there: its dependencies are, and
    /// what is known of its bytes allows it. Whatever refuses it leaves the
    /// old one, and fails no key but for bytes the repository type refuses.
    /// A policy that cannot be asked now is asked again at once only if it
    /// `waits`.
    pub(crate) async fn replace(
        &self,
        repo: &Repository,
        old: &Holder,
        k: &BuildKey,
        base: &str,
        waits: bool,
    ) -> Result<Replaced> {
        let Some((binary, _)) = k.binary else {
            return Ok(Replaced::Left);
        };
        if binary == old.digest {
            // Two keys, the same bytes.
            return Ok(Replaced::Done);
        }
        let (publishable, _) = self
            .publishable(&k.cache_key, k.source_digest, &built_with(k))
            .await?;
        if !publishable.iter().any(|(_, r)| r.id == repo.id) {
            tracing::info!(key = %k.cache_key, repo = %repo.id, event = "build.reuse_refused", "a dependency the rebuild was built with is not published in this repository; it keeps the binary it has");
            // For a held one the walk asked for them all: one left
            // `published` since, and the next walk goes round it.
            return Ok(if old.serves() {
                Replaced::Left
            } else {
                Replaced::Later(None)
            });
        }
        let at = (
            k.package.as_str(),
            k.version.as_str(),
            k.target.as_str(),
            k.r_minor.as_str(),
        );
        let cause = if !old.serves() {
            SupersedeCause::DependencyHold
        } else if key::other_image(&old.key.cache_key, &k.cache_key) {
            SupersedeCause::Image
        } else {
            SupersedeCause::LinkingTo
        };
        let why = Supersession {
            cause,
            old_key: old.key.cache_key.clone(),
            new_key: k.cache_key.clone(),
        };
        let refusal = |code: RegistryCode, e: &Error| {
            BuildWrite::Refused(Box::new(refused_event(repo, old, k, binary, &why, code, e)))
        };
        let mut unjudged = None;
        let mut decision = old.decision.clone();
        for n in 1..=TRIES {
            let refused = match self
                .repos
                .supersede_derived(repo, &decision, binary, &why)
                .await
            {
                Ok(d) => {
                    tracing::info!(repo = %repo.id, key = %k.cache_key, old_key = %why.old_key, decision = %d.id, cause = why.cause.as_str(), event = "build.superseded", "a rebuild took the file name of a built binary over");
                    return Ok(Replaced::Done);
                }
                Err(e) => e,
            };
            match refused.code {
                // It moved since it was read: another plan put the wanted one
                // there, or it was evaluated under a new policy, yanked or
                // quarantined. What is there now decides.
                RegistryCode::ConflictRevision => match self
                    .place(repo, at, self.store.build_key(base).await?.as_ref())
                    .await?
                {
                    Place::Held(now) if now.is_wanted(base) => return Ok(Replaced::Done),
                    Place::Held(now) if now.digest == old.digest => decision = now.decision,
                    Place::Taken => return Ok(Replaced::Left),
                    Place::Held(_) | Place::Free => return Ok(Replaced::Later(None)),
                },
                RegistryCode::PolicyEvaluationFailed if is_transient(&refused) => {
                    unjudged = Some(refusal(refused.code, &refused));
                    if !waits {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100 * n)).await;
                }
                RegistryCode::ArtifactInvalid | RegistryCode::RequestTooLarge => {
                    self.refuse_binary(k, &refused).await?;
                    return Ok(Replaced::Refused);
                }
                RegistryCode::PolicyMalicious
                | RegistryCode::PolicyDeniedFinding
                | RegistryCode::PolicyEvaluationFailed
                | RegistryCode::ArtifactAwaitingReview
                | RegistryCode::LifecycleInvalidTransition => {
                    tracing::warn!(repo = %repo.id, key = %k.cache_key, package = %k.package, version = %k.version, target = %k.target, r_minor = %k.r_minor, code = %refused.code, detail = ?refused.detail, event = "build.rebuild_refused", "a rebuild does not replace the binary there: {}", refused.message);
                    // A source that left `published` is no refusal of these
                    // bytes.
                    let of_bytes = refused.code != RegistryCode::LifecycleInvalidTransition
                        || refused
                            .detail
                            .as_ref()
                            .is_some_and(|d| d["decision_id"].is_string());
                    return Ok(if of_bytes {
                        Replaced::Denied(refusal(refused.code, &refused))
                    } else {
                        Replaced::Left
                    });
                }
                RegistryCode::ArtifactVersionExists | RegistryCode::FleetNotFinalized => {
                    tracing::info!(repo = %repo.id, key = %k.cache_key, code = %refused.code, "a rebuild does not replace the binary there now");
                    return Ok(Replaced::Left);
                }
                _ => return Err(refused),
            }
        }
        Ok(Replaced::Later(unjudged))
    }

    /// The re-plans of the sources whose binaries in `repo` the quarantine
    /// of `dependency` (the decision of `digest`) holds, a page after
    /// the build key `after`, and the job of the next page (ruling F785).
    pub(crate) async fn plans_of_held(
        &self,
        repo: registry_types::id::RepoId,
        dependency: DecisionId,
        digest: Digest,
        after: &str,
    ) -> Result<Outbox> {
        let mut ob = Outbox::new();
        let (page, next) = self
            .store
            .sources_built_with(repo, digest, after, HELD_PAGE)
            .await?;
        for source in page {
            ob.job(build_held_job(repo, source));
        }
        if let Some(next) = next {
            ob.job(build_holds_job(repo, dependency, &next));
        }
        Ok(ob)
    }

    /// The binary of `k` never will be published: its key is failed.
    pub(crate) async fn refuse_binary(&self, k: &BuildKey, e: &Error) -> Result<()> {
        tracing::warn!(key = %k.cache_key, code = %e.code, detail = ?e.detail, "a built binary was refused; the key is failed");
        let failure = json!({
            "class": "compile",
            "message": format!("the binary was refused: {}", e.message),
            "detail": e.detail,
        });
        self.store
            .fail_build_key(&k.cache_key, &failure, self.clock.now())
            .await?;
        Ok(())
    }
}

/// The audit event of the held binary `old` that no rebuild may replace
/// ([`Builds::wanted`] found none). It names nothing of other repositories.
pub(crate) fn exhausted_event(repo: &Repository, old: &Holder) -> NewEvent {
    let d = &old.decision;
    let code = RegistryCode::BuildRebuildsExhausted.as_str();
    let mut ev = NewEvent::new(
        registry_types::event::BINARY_SUPERSEDE_REFUSED,
        &registry_types::Principal::system(),
        registry_types::event::subject::DECISION,
        d.id,
        json!({
            "package": d.package,
            "version": d.version,
            "filename": d.filename,
            "served_digest": old.digest.to_string(),
            "served_key": old.key.cache_key,
            "cause": SupersedeCause::DependencyHold.as_str(),
            "code": code,
            "remedy": "clear the quarantined dependency, publish another version of a dependency here, or publish a new version of the package",
        }),
    )
    .repo(repo.org_id, repo.id)
    .digest(old.digest)
    .package(&d.package);
    ev.reason = Some(code.to_owned());
    ev
}

/// The audit event of a rebuild `k` (bytes `new`) that may not replace `old`.
fn refused_event(
    repo: &Repository,
    old: &Holder,
    k: &BuildKey,
    new: Digest,
    why: &Supersession,
    code: RegistryCode,
    e: &Error,
) -> NewEvent {
    let remedy = if code == RegistryCode::LifecycleInvalidTransition {
        "these bytes were quarantined when they were replaced: clear them, or configure another image digest"
    } else {
        "nobody can approve a rebuild: an exemption for its finding or another policy lets it in at the next plan"
    };
    let d = &old.decision;
    let mut ev = NewEvent::new(
        registry_types::event::BINARY_SUPERSEDE_REFUSED,
        &registry_types::Principal::system(),
        registry_types::event::subject::DECISION,
        d.id,
        json!({
            "package": d.package,
            "version": d.version,
            "filename": d.filename,
            "served_digest": old.digest.to_string(),
            "served_key": why.old_key,
            "new_digest": new.to_string(),
            "new_key": k.cache_key,
            "cause": why.cause.as_str(),
            "code": code.as_str(),
            "findings": e.detail.as_ref().map(|d| d["findings"].clone()),
            "remedy": remedy,
        }),
    )
    .repo(repo.org_id, repo.id)
    .digest(new)
    .package(&d.package);
    ev.reason = Some(code.as_str().to_owned());
    ev
}

fn is_transient(e: &Error) -> bool {
    e.detail
        .as_ref()
        .is_some_and(|d| d["transient"] == Value::Bool(true))
}

//! What the coverage report says of rebuilds that did not take their place
//! (E06 story 6.7, rulings F786 and 7B-F794): of the binaries that a
//! repository has now, those whose rebuild
//!
//! - was refused ([`Rebuilds::refused`]): the audited event says why;
//! - was built with a version of a dependency that the repository does not
//!   publish ([`Rebuilds::not_publishable`]): it keeps the older binary;
//! - failed while the binary is held ([`Rebuilds::failed`]): whichever
//!   repository started it, none is built again for this one.
//!
//! Read by the report alone. Every candidate comes from what the report reads
//! already (the build subjects and the binaries of a target); the rebuild a
//! name wants is asked for the candidates only, at most [`CHECKED`] of each
//! kind for a target.

use crate::home::release_of;
use crate::{BuildState, Builds, Home, key};
use registry_store::{BinaryName, BuildSubject, RefusedRebuild, Repository, Store};
use registry_types::id::{DecisionId, RepoId};
use registry_types::{Millis, Result};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The most names of a kind that the report looks into on one target.
pub const CHECKED: usize = 5_000;

/// The most names of a kind that the report lists; all are counted.
const LISTED: usize = 50;

/// A binary whose rebuild did not take its place.
#[derive(Clone, Debug, PartialEq)]
pub struct Kept {
    /// `<org>/<repo>`.
    pub repository: String,
    pub package: String,
    pub version: String,
    pub r_minor: String,
    /// A quarantined dependency holds the binary: it is refused meanwhile.
    pub held: bool,
    /// The rebuild's key; `None` where all that were made are of no use.
    pub cache_key: Option<String>,
    /// Why it was refused, and when; the failure's id.
    pub code: Option<String>,
    pub at: Option<Millis>,
    pub failure_id: Option<String>,
}

impl Kept {
    fn of(n: &BinaryName, cache_key: Option<String>) -> Self {
        Kept {
            repository: n.binary.repository.clone(),
            package: n.binary.package.clone(),
            version: n.binary.version.clone(),
            r_minor: n.binary.r_minor.clone(),
            held: n.held,
            cache_key,
            code: None,
            at: None,
            failure_id: None,
        }
    }

    pub fn to_json(&self) -> Value {
        let mut v = json!({
            "repository": self.repository,
            "package": self.package,
            "version": self.version,
            "r_minor": self.r_minor,
            "held": self.held,
            "cache_key": self.cache_key,
        });
        if let Some(code) = &self.code {
            v["code"] = json!(code);
        }
        if let Some(at) = self.at {
            v["at"] = json!(registry_types::time::rfc3339(at));
        }
        if let Some(id) = &self.failure_id {
            v["failure_id"] = json!(id);
        }
        v
    }
}

/// The rebuilds of one target that did not take their place.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rebuilds {
    pub refused: Vec<Kept>,
    pub not_publishable: Vec<Kept>,
    pub failed: Vec<Kept>,
    /// More names than [`CHECKED`] were to be looked into: the last two are
    /// at least what is counted.
    pub incomplete: bool,
    /// The held binaries: (package, version, R minor), with the refusal of
    /// its rebuild, if there is one.
    pub held: BTreeMap<(String, String, String), Option<Kept>>,
}

impl Rebuilds {
    pub fn to_json(&self) -> Value {
        let list = |all: &[Kept]| -> Value {
            json!({
                "names": all.len(),
                "listed": all.iter().take(LISTED).map(Kept::to_json).collect::<Vec<_>>(),
            })
        };
        let mut refused = list(&self.refused);
        let mut by_code: BTreeMap<&str, usize> = BTreeMap::new();
        for k in &self.refused {
            *by_code.entry(k.code.as_deref().unwrap_or("")).or_default() += 1;
        }
        refused["by_code"] = json!(by_code);
        json!({
            "refused": refused,
            "not_publishable": list(&self.not_publishable),
            "failed": list(&self.failed),
            "complete": !self.incomplete,
        })
    }

    /// The lines of the evidence export.
    pub fn markdown(&self) -> String {
        use std::fmt::Write as _;
        let mut o = String::new();
        let at_least = if self.incomplete { "at least " } else { "" };
        for (what, all, at_least) in [
            ("refused, the binary there stays", &self.refused, ""),
            (
                "built with a dependency version the repository does not publish, the older binary stays",
                &self.not_publishable,
                at_least,
            ),
            (
                "failed while a quarantined dependency holds the binary",
                &self.failed,
                at_least,
            ),
        ] {
            let _ = writeln!(o, "- rebuilds {what}: {at_least}{}", all.len());
            for k in all.iter().take(LISTED) {
                let _ = writeln!(
                    o,
                    "  - `{}` {} (R {}) in `{}`{}{}",
                    k.package,
                    k.version,
                    k.r_minor,
                    k.repository,
                    k.code
                        .as_ref()
                        .map(|c| format!(": {c}"))
                        .unwrap_or_default(),
                    if k.held { ", held" } else { "" },
                );
            }
        }
        o
    }
}

/// What a key's builds share whatever their image, `LinkingTo` versions and
/// rebuild: source, R minor and platform; and its release.
pub(crate) fn place_of(cache_key: &str) -> Option<(&str, Option<&str>)> {
    let end = cache_key.match_indices(':').nth(4)?.0;
    Some((&cache_key[..end], release_of(cache_key)))
}

/// The image digest of a key, as the key writes it.
pub(crate) fn image_of(cache_key: &str) -> Option<&str> {
    cache_key.split(':').nth(5)
}

impl<S: Store + Send + Sync> Builds<S> {
    /// The rebuilds of `target` that did not take their place, from its
    /// binaries `names`, its `subjects` and the refusals of all targets.
    pub(crate) async fn rebuilds(
        &self,
        target: &str,
        names: &[BinaryName],
        subjects: &[BuildSubject],
        refusals: &[RefusedRebuild],
    ) -> Result<Rebuilds> {
        let mut out = Rebuilds::default();
        let by_name: HashMap<(RepoId, DecisionId), &BinaryName> = names
            .iter()
            .filter(|n| n.cache_key.is_some())
            .map(|n| ((n.repo, n.decision), n))
            .collect();
        // The last refusal of each binary: an earlier one was of another
        // rebuild, or for another reason.
        let mut last: BTreeMap<(RepoId, DecisionId), &RefusedRebuild> = BTreeMap::new();
        for r in refusals {
            last.insert((r.repo, r.decision), r);
        }
        let mut refused: HashMap<(RepoId, DecisionId), Kept> = HashMap::new();
        for (at, r) in last {
            let Some(n) = by_name.get(&at) else {
                continue;
            };
            let key = r.payload["new_key"].as_str();
            // Told of a hold that is over, or of an image that no build has
            // now: nobody wants that rebuild.
            let stands = if r.payload["cause"] == "dependency_hold" {
                n.held
            } else {
                n.serves
            };
            if !stands || !key.is_none_or(|k| self.has_image(target, &n.binary.r_minor, k)) {
                continue;
            }
            let mut kept = Kept::of(n, key.map(str::to_owned));
            kept.code = Some(r.reason.clone());
            kept.at = Some(r.at);
            refused.insert(at, kept);
        }
        for n in names.iter().filter(|n| n.held) {
            let b = &n.binary;
            let name = (b.package.clone(), b.version.clone(), b.r_minor.clone());
            let refusal = refused.get(&(n.repo, n.decision)).cloned();
            // A release's says nothing of the CRAN package.
            if !n.release {
                let e = out.held.entry(name).or_default();
                *e = e.take().or(refusal);
            }
        }

        // By source, R minor and platform: the built keys on an image
        // configured now, and where a build failed.
        let mut built: HashMap<(&str, Option<&str>), Vec<&BuildSubject>> = HashMap::new();
        let mut failed: HashSet<(&str, Option<&str>)> = HashSet::new();
        let mut planned: HashMap<&str, &BuildSubject> = HashMap::new();
        for s in subjects {
            planned.insert(&s.cache_key, s);
            let (Some(at), true) = (
                place_of(&s.cache_key),
                self.has_image(target, &s.r_minor, &s.cache_key),
            ) else {
                continue;
            };
            match s.key_state {
                Some(BuildState::Built) if key::base_of(&s.cache_key) == s.cache_key => {
                    built.entry(at).or_default().push(s);
                }
                Some(BuildState::Failed) => {
                    failed.insert(at);
                }
                _ => {}
            }
        }
        // Whether a key that `n`'s place has was built after `n`'s own, or `n`'s
        // own image is not configured now (one put back has the older builds).
        let later = |n: &BinaryName| {
            let k = n.cache_key.as_deref()?;
            let own = planned.get(k)?;
            let of = built.get(&place_of(k)?)?;
            let gone = !self.has_image(target, &n.binary.r_minor, k);
            of.iter()
                .any(|s| (gone || s.created_at > own.created_at) && s.cache_key != key::base_of(k))
                .then_some(())
        };
        let mut repos: HashMap<RepoId, Option<Repository>> = HashMap::new();
        let mut newest: HashMap<(RepoId, String), Option<(String, String)>> = HashMap::new();
        let mut wanted: BTreeMap<RepoId, Vec<(&BinaryName, String)>> = BTreeMap::new();
        let mut checked = 0;
        for n in names {
            if !n.serves || n.source.is_none() || later(n).is_none() {
                continue;
            }
            if checked == CHECKED {
                out.incomplete = true;
                break;
            }
            checked += 1;
            let Some(base) = self.base_of(target, n, &mut repos, &mut newest).await? else {
                continue;
            };
            let is_built = planned
                .get(base.as_str())
                .is_some_and(|s| s.key_state == Some(BuildState::Built));
            if is_built && n.cache_key.as_deref().map(key::base_of) != Some(&base) {
                wanted.entry(n.repo).or_default().push((n, base));
            }
        }
        for (repo, of) in wanted {
            let keys: Vec<String> = of.iter().map(|(_, k)| k.clone()).collect();
            let not: HashSet<String> = self
                .store
                .unpublishable(repo, &keys)
                .await?
                .into_iter()
                .collect();
            for (n, k) in of {
                if not.contains(&k) {
                    out.not_publishable.push(Kept::of(n, Some(k)));
                }
            }
        }

        let mut checked = 0;
        for n in names.iter().filter(|n| n.held && n.source.is_some()) {
            let at = n.cache_key.as_deref().and_then(place_of);
            if !at.is_some_and(|at| failed.contains(&at)) {
                continue;
            }
            if checked == CHECKED {
                out.incomplete = true;
                break;
            }
            checked += 1;
            let Some(base) = self.base_of(target, n, &mut repos, &mut newest).await? else {
                continue;
            };
            let Some(Some(repo)) = repos.get(&n.repo) else {
                continue;
            };
            // What the planner would ask for now.
            let recorded = self.store.build_key(&base).await?;
            let Some(w) = self.wanted(repo, &base, recorded, true).await? else {
                continue;
            };
            if w.stored.is_some_and(|k| k.state == BuildState::Failed) {
                let id = planned.get(w.key.as_str()).and_then(|s| s.job_id);
                let mut kept = Kept::of(n, Some(w.key));
                kept.failure_id = id.map(|i| i.to_string());
                out.failed.push(kept);
            }
        }
        let place = |k: &Kept| {
            (
                k.package.clone(),
                k.version.clone(),
                k.r_minor.clone(),
                k.repository.clone(),
            )
        };
        out.refused = refused.into_values().collect();
        for all in [&mut out.refused, &mut out.not_publishable, &mut out.failed] {
            all.sort_by_key(place);
        }
        Ok(out)
    }

    /// Whether `cache_key` was planned on the image configured now for
    /// `target` and `r_minor`.
    pub(crate) fn has_image(&self, target: &str, r_minor: &str, cache_key: &str) -> bool {
        let family = crate::Family::of_key(cache_key);
        self.cfg
            .in_scope(family, target, r_minor, None)
            .is_some_and(|s| {
                image_of(cache_key) == Some(&registry_store::kinds::key_part(&s.image.digest))
            })
    }

    /// The key the inputs of `n` give now: its source with the `LinkingTo`
    /// versions its repository offers, on the image configured now. `None`:
    /// it is not built now, or a dependency has no source there.
    async fn base_of(
        &self,
        target: &str,
        n: &BinaryName,
        repos: &mut HashMap<RepoId, Option<Repository>>,
        newest: &mut HashMap<(RepoId, String), Option<(String, String)>>,
    ) -> Result<Option<String>> {
        if let std::collections::hash_map::Entry::Vacant(e) = repos.entry(n.repo) {
            e.insert(self.store.repository(n.repo).await?);
        }
        let Some(Some(repo)) = repos.get(&n.repo) else {
            return Ok(None);
        };
        let Some(home) = Home::of(repo) else {
            return Ok(None);
        };
        let r_minor = n.binary.r_minor.as_str();
        let Some(scope) = self.cfg.in_scope(home.family(), target, r_minor, None) else {
            return Ok(None);
        };
        let source = match n.source {
            Some(d) => self.store.decision(d).await?,
            None => None,
        };
        let Some(source) = source else {
            return Ok(None);
        };
        let Some(a) = self.store.artifact(source.artifact_id).await? else {
            return Ok(None);
        };
        let mut linking = key::LinkingTo::new();
        for name in crate::deps::linking_to(&a.facts["extra"]["description"]) {
            let of = (n.repo, name.clone());
            if !newest.contains_key(&of) {
                let found = self.newest_source(repo, &name).await?;
                newest.insert(of.clone(), found.map(|(i, _)| (i.version, i.digest)));
            }
            let Some(Some((version, digest))) = newest.get(&of) else {
                return Ok(None);
            };
            linking.insert(name, (version.clone(), crate::hex_of(digest)));
        }
        let t = scope.target;
        Ok(Some(home.key(key::cache_key(
            a.digest,
            r_minor,
            &t.distro,
            &t.arch,
            &scope.image.digest,
            &linking,
        ))))
    }
}

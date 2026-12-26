//! Where a build belongs (E06 story 6.5 crit 2; scope section 6.5): the
//! `cran` repositories, or one Bioconductor release. Every place that
//! differs between the two asks here: which files are sources, which of
//! them are built, for which R minors, under which key, and which
//! repositories a built key is published in.
//!
//! A Bioconductor release is closed: a package's dependencies are resolved
//! among its repository's own sources (of every tree), only its software
//! tree is built, for the one R minor the repository names, and a binary
//! never leaves the release. So a key of a release names it (its last
//! part, `bioc-<release>`): the same source in two releases, or in a
//! `cran` repository, is built once for each, with that one's
//! dependencies, and none waits on, reuses or replaces another's.

use crate::CRAN;
use registry_eco_r::{bioc, source_filename};
use registry_repo::settings::RepoSettings;
use registry_store::kinds::key_part;
use registry_store::{BIOCONDUCTOR_KEY, BIOCONDUCTOR_SCOPE, Repository};
use registry_types::RepoKind;

/// The Bioconductor repository type.
pub const BIOCONDUCTOR: &str = "bioconductor";

/// The kind of repository a build is for: what `[build] bioconductor`
/// switches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Cran,
    Bioconductor,
}

impl Family {
    /// The family of the build of `cache_key`.
    pub fn of_key(cache_key: &str) -> Self {
        if release_of(cache_key).is_some() {
            Family::Bioconductor
        } else {
            Family::Cran
        }
    }

    /// What the recorded scope must hold, beside a target, for this
    /// family's builds to be wanted ([`registry_store::BuildScope`]).
    pub(crate) fn needs(self) -> Option<String> {
        (self == Family::Bioconductor).then(|| BIOCONDUCTOR_SCOPE.to_owned())
    }
}

/// Where a repository's builds belong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Home {
    Cran,
    Release { release: String, r_minor: String },
}

impl Home {
    /// The home of the builds of `repo`: a hosted or proxy repository of
    /// type `cran` or `bioconductor`, whatever its state. `None`: nothing
    /// is built into it.
    pub fn of(repo: &Repository) -> Option<Self> {
        if !matches!(repo.kind, RepoKind::Hosted | RepoKind::Proxy) {
            return None;
        }
        match repo.repo_type.as_str() {
            CRAN => Some(Home::Cran),
            BIOCONDUCTOR => {
                let mut params = RepoSettings::parse(repo.kind, &repo.config).ok()?.params;
                Some(Home::Release {
                    release: params.remove(bioc::RELEASE)?,
                    r_minor: params.remove(bioc::R_MINOR)?,
                })
            }
            _ => None,
        }
    }

    pub fn family(&self) -> Family {
        match self {
            Home::Cran => Family::Cran,
            Home::Release { .. } => Family::Bioconductor,
        }
    }

    /// Whether `filename` is a source of `package` `version` that a build
    /// may install: a release's data and workflow packages too.
    pub fn is_source(&self, package: &str, version: &str, filename: &str) -> bool {
        match self {
            Home::Cran => filename == source_filename(package, version),
            Home::Release { .. } => bioc::tree_of(package, version, filename).is_some(),
        }
    }

    /// Whether `filename` is a source that binaries are built of: of a
    /// release its software tree's only.
    pub fn is_built(&self, package: &str, version: &str, filename: &str) -> bool {
        match self {
            Home::Cran => self.is_source(package, version, filename),
            Home::Release { .. } => {
                bioc::tree_of(package, version, filename) == Some(bioc::SOFTWARE)
            }
        }
    }

    /// Whether the package of a closure whose stored `facts` these are is
    /// built, or only installed from its source (a release's data and
    /// workflow packages).
    pub fn builds(&self, facts: &serde_json::Value) -> bool {
        match self {
            Home::Cran => true,
            Home::Release { .. } => facts["extra"]["tree"] == bioc::SOFTWARE,
        }
    }

    /// The stored name of the binary built of `package` `version`.
    pub fn binary_filename(
        &self,
        package: &str,
        version: &str,
        target: &str,
        r_minor: &str,
    ) -> String {
        match self {
            Home::Cran => format!("{target}/{r_minor}/{}", source_filename(package, version)),
            Home::Release { .. } => bioc::binary_filename(package, version, target, r_minor),
        }
    }

    /// `base`, the key of a build's inputs ([`crate::key::cache_key`]), as
    /// the key of that build here. A later part (story 6.7's rebuild
    /// marker) comes after this one.
    pub fn key(&self, base: String) -> String {
        match self {
            Home::Cran => base,
            Home::Release { release, .. } => {
                format!("{base}{BIOCONDUCTOR_KEY}{}", key_part(release))
            }
        }
    }

    /// Makes the `payload` of a release's build unreadable to a node of a
    /// version before 6.5, which would read past the key's last part and
    /// could publish the binary into a `cran` repository that holds the
    /// same source and dependencies. Such a node needs `cache_key` in the
    /// payload to take a result, so the stored one leaves it out;
    /// [`payload`] puts it back from the job's key.
    pub(crate) fn seal(&self, payload: &mut serde_json::Value) {
        if let (Home::Release { .. }, Some(p)) = (self, payload.as_object_mut()) {
            p.remove(CACHE_KEY);
        }
    }

    /// Whether the binary of `cache_key` may be published here: of a
    /// release its own builds only, for the R minor it names.
    pub fn takes(&self, cache_key: &str) -> bool {
        match (self, release_of(cache_key)) {
            (Home::Cran, None) => true,
            (Home::Release { release, r_minor }, Some(r)) => {
                r == key_part(release) && cache_key.split(':').nth(2) == Some(&key_part(r_minor))
            }
            _ => false,
        }
    }
}

const CACHE_KEY: &str = "cache_key";

/// The payload of the `build` job `job` as a runner gets it: with the cache
/// key, which the stored payload of a release's build leaves out
/// ([`Home::seal`]).
pub fn payload(job: &registry_store::Job) -> serde_json::Value {
    let mut payload = job.payload.clone();
    if let Some(p) = payload.as_object_mut() {
        p.entry(CACHE_KEY)
            .or_insert_with(|| job.idempotency_key.clone().into());
    }
    payload
}

/// The release part of a key (as [`key_part`] writes it), if it has one:
/// after the six parts every key has.
pub fn release_of(cache_key: &str) -> Option<&str> {
    let mark = BIOCONDUCTOR_KEY.strip_prefix(':')?;
    cache_key
        .split(':')
        .skip(7)
        .find_map(|p| p.strip_prefix(mark))
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_types::id::{OrgId, RepoId};
    use registry_types::{RepoState, Visibility};
    use serde_json::json;

    fn repo(kind: RepoKind, repo_type: &str, config: serde_json::Value) -> Repository {
        Repository {
            id: RepoId::new(),
            created_at: 0,
            updated_at: 0,
            revision: 1,
            org_id: OrgId::new(),
            name: "r".into(),
            kind,
            repo_type: repo_type.into(),
            visibility: Visibility::Public,
            state: RepoState::Active,
            config,
            head_seq: 0,
            observed_from: None,
        }
    }

    fn release(release: &str) -> Home {
        let config = json!({ "params": { "release": release, "r_minor": "4.5" } });
        Home::of(&repo(RepoKind::Hosted, BIOCONDUCTOR, config)).unwrap()
    }

    #[test]
    fn a_repository_has_the_home_its_type_and_parameters_name() {
        assert_eq!(
            release("3.22"),
            Home::Release {
                release: "3.22".into(),
                r_minor: "4.5".into()
            }
        );
        let of = |kind, ty, c| Home::of(&repo(kind, ty, c));
        assert_eq!(of(RepoKind::Hosted, CRAN, json!({})), Some(Home::Cran));
        for (kind, ty) in [
            (RepoKind::Virtual, CRAN),
            (RepoKind::Virtual, BIOCONDUCTOR),
            (RepoKind::Hosted, "pypi"),
            // No parameters: it belongs to no release.
            (RepoKind::Hosted, BIOCONDUCTOR),
        ] {
            assert_eq!(of(kind, ty, json!({})), None, "{kind:?} {ty}");
        }
    }

    #[test]
    fn a_release_builds_its_software_tree_and_installs_from_all() {
        let home = release("3.22");
        for (tree, built) in bioc::TREES.iter().zip([true, false, false, false, false]) {
            let file = format!("{tree}/a.b_1.0.tar.gz");
            assert!(home.is_source("a.b", "1.0", &file), "{tree}");
            assert_eq!(home.is_built("a.b", "1.0", &file), built, "{tree}");
            assert!(!Home::Cran.is_source("a.b", "1.0", &file));
        }
        let binary = home.binary_filename("a.b", "1.0", "rhel-9-arm64", "4.5");
        assert_eq!(binary, "bioc/rhel-9-arm64+4.5+a.b_1.0.tar.gz");
        assert!(!home.is_source("a.b", "1.0", &binary));
        assert!(!home.is_source("a.b", "1.0", "a.b_1.0.tar.gz"));
        assert_eq!(
            Home::Cran.binary_filename("a.b", "1.0", "rhel-9-arm64", "4.5"),
            "rhel-9-arm64/4.5/a.b_1.0.tar.gz"
        );
    }

    /// The store looks for a missing dependency's source by these names.
    #[test]
    fn the_store_knows_the_trees() {
        let trees: Vec<String> = bioc::TREES.iter().map(|t| format!("{t}/")).collect();
        let mut dirs = vec![String::new()];
        dirs.extend(trees);
        assert_eq!(registry_store::SOURCE_DIRS.to_vec(), dirs);
    }

    #[test]
    fn a_releases_key_is_its_own() {
        let src = registry_types::Digest::from_bytes([1; 32]);
        let base = crate::key::cache_key(
            src,
            "4.5",
            "ubuntu-24.04",
            "x86_64",
            "sha256:aa",
            &crate::key::LinkingTo::new(),
        );
        let (a, b) = (release("3.21"), release("3.22"));
        let (ka, kb) = (a.key(base.clone()), b.key(base.clone()));
        assert_eq!(kb, format!("{base}:bioc-3.22"));
        assert_eq!(Home::Cran.key(base.clone()), base, "cran keys as before");
        // With a part added after it (story 6.7).
        for (key, takers) in [
            (&base, [true, false, false]),
            (&ka, [false, true, false]),
            (&kb, [false, false, true]),
            (&format!("{kb}:r0123"), [false, false, true]),
            (&format!("{base}:r0123"), [true, false, false]),
        ] {
            let got = [&Home::Cran, &a, &b].map(|h| h.takes(key));
            assert_eq!(got, takers, "{key}");
        }
        assert!(!release("3.2").takes(&kb), "not a prefix");
        let other = Home::Release {
            release: "3.22".into(),
            r_minor: "4.4".into(),
        };
        assert!(!other.takes(&kb), "another R minor");
        assert_eq!(Family::of_key(&base), Family::Cran);
        assert_eq!(Family::of_key(&kb), Family::Bioconductor);
    }
}

//! Which builds the configuration wants now (E06 story 6.5, R11): the one
//! predicate behind the descoping ladder. The planner, the demand job, the
//! ranking, the import wants, the retry sweep, the cancellation of queued
//! builds, the coverage report and the metrics all ask it, so a target, R
//! minor or image switched off is off for every one of them.
//!
//! It knows targets (enabled, with an image for the R minor) and the
//! tiers of `build.policy`. A tier is asked for only where a build is
//! wanted (the planner, the demand job, the ranking): a tier taken out of
//! the policy plans nothing more, but what it queued already is not
//! cancelled (a queued build does not say which tier wants it), and one
//! added plans nothing published before by itself. The full sweep is the
//! exception to both ([`crate::sweep`]): a build in its band is wanted by
//! nothing else. It also knows the
//! repository types: `[build] bioconductor` switches the builds of every
//! Bioconductor release, in the recorded scope as an entry of its own (a
//! release's builds use the targets' images as `cran` ones do). The
//! R-minor window as a switch is a later part of the story and belongs
//! here too.

use crate::target::{Image, Target};
use crate::{BuildConfig, Family, Tier};
use registry_store::BIOCONDUCTOR_SCOPE;
use registry_worker_kit::build::capability;
use std::collections::BTreeMap;

/// A (target, R minor) in scope, with the image it builds on.
#[derive(Clone, Copy, Debug)]
pub struct InScope<'a> {
    pub target: &'a Target,
    pub r_minor: &'a str,
    pub image: &'a Image,
}

impl InScope<'_> {
    /// What a build here requires of its runner: it names the target, the
    /// R minor and the image digest.
    pub fn capability(&self) -> String {
        capability(&self.target.name, self.r_minor, &self.image.digest)
    }
}

impl BuildConfig {
    /// Whether a build of `r_minor` on `target` for a repository of
    /// `family`, wanted by `tier` (`None` when no tier is in question), is
    /// in scope now, and where.
    pub fn in_scope(
        &self,
        family: Family,
        target: &str,
        r_minor: &str,
        tier: Option<Tier>,
    ) -> Option<InScope<'_>> {
        if family == Family::Bioconductor && !self.bioconductor {
            return None;
        }
        if tier.is_some_and(|t| !self.policy.contains(&t)) {
            return None;
        }
        let target = self.targets.iter().find(|t| t.name == target)?;
        let (r_minor, image) = target.images.get_key_value(r_minor)?;
        Some(InScope {
            target,
            r_minor,
            image,
        })
    }

    /// Every (target, R minor) in scope for `cran` repositories, in the
    /// order configured: a configured image is one.
    pub fn scope(&self) -> impl Iterator<Item = InScope<'_>> {
        self.targets.iter().flat_map(|t| {
            t.images
                .keys()
                .filter_map(|m| self.in_scope(Family::Cran, &t.name, m, None))
        })
    }

    /// Whether anything is built at all.
    pub fn builds(&self) -> bool {
        self.scope().next().is_some()
    }

    /// Whether anything is built for the repositories of `family`.
    pub fn builds_for(&self, family: Family) -> bool {
        self.builds() && (family == Family::Cran || self.bioconductor)
    }

    /// Whether a build planned with `image_digest` could still be leased.
    pub fn image_in_scope(
        &self,
        family: Family,
        target: &str,
        r_minor: &str,
        image_digest: &str,
    ) -> bool {
        self.in_scope(family, target, r_minor, None)
            .is_some_and(|s| s.image.digest == image_digest)
    }

    /// The scope as text, sorted: what a finished `build.scope` pass
    /// planned for.
    pub(crate) fn scope_text(&self) -> Vec<String> {
        let mut out: Vec<String> = self.scope().map(|s| s.capability()).collect();
        if self.builds_for(Family::Bioconductor) {
            out.push(BIOCONDUCTOR_SCOPE.to_owned());
        }
        out.sort();
        out
    }
}

/// Builds counted by the capability they require, as counts by target.
pub(crate) fn by_target(by_capability: &BTreeMap<String, u64>) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for (cap, n) in by_capability {
        let target = cap.split(':').nth(1).unwrap_or("unknown");
        *out.entry(target.to_owned()).or_insert(0) += n;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_builds_are_counted_by_target() {
        let count = [
            (capability("rhel-8-arm64", "4.4", "sha256:a"), 2),
            (capability("rhel-8-arm64", "4.5", "sha256:b"), 3),
            (capability("rhel-9-arm64", "4.5", "sha256:c"), 1),
        ]
        .into();
        assert_eq!(
            by_target(&count),
            [("rhel-8-arm64".into(), 5), ("rhel-9-arm64".into(), 1)].into()
        );
    }

    #[test]
    fn a_build_is_in_scope_by_target_minor_image_and_tier() {
        let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
        let images = [(
            "4.5".to_owned(),
            format!("registry.example/r@{}", digest('a')),
        )]
        .into();
        let cfg = BuildConfig {
            targets: vec![Target::parse("rhel-8-arm64", None, &images).unwrap()],
            policy: vec![Tier::Hosted],
            ..BuildConfig::default()
        };
        let s = cfg
            .in_scope(Family::Cran, "rhel-8-arm64", "4.5", Some(Tier::Hosted))
            .unwrap();
        assert_eq!((s.target.arch.as_str(), s.r_minor), ("arm64", "4.5"));
        assert_eq!(
            s.capability(),
            format!("build:rhel-8-arm64:4.5:{}", digest('a'))
        );
        assert!(
            cfg.in_scope(Family::Cran, "rhel-8-arm64", "4.5", None)
                .is_some()
        );
        assert!(
            cfg.in_scope(Family::Cran, "rhel-8-arm64", "4.4", None)
                .is_none()
        );
        assert!(
            cfg.in_scope(Family::Cran, "rhel-8-x86_64", "4.5", None)
                .is_none()
        );
        assert!(
            cfg.in_scope(Family::Cran, "rhel-8-arm64", "4.5", Some(Tier::Ranked))
                .is_none(),
            "a tier the policy leaves out"
        );
        assert!(cfg.image_in_scope(Family::Cran, "rhel-8-arm64", "4.5", &digest('a')));
        assert!(!cfg.image_in_scope(Family::Cran, "rhel-8-arm64", "4.5", &digest('b')));
        assert_eq!(cfg.scope().count(), 1);
        assert!(!BuildConfig::default().builds());

        // The Bioconductor switch: off for its releases alone.
        let bioc = |c: &BuildConfig| {
            c.in_scope(Family::Bioconductor, "rhel-8-arm64", "4.5", None)
                .is_some()
        };
        let off = cfg.clone();
        let mut on = cfg.clone();
        on.bioconductor = true;
        assert!(bioc(&on) && on.builds_for(Family::Bioconductor));
        assert!(!bioc(&off) && !off.builds_for(Family::Bioconductor));
        assert!(off.builds() && off.builds_for(Family::Cran));
        let cap = s.capability();
        assert_eq!(on.scope_text(), [BIOCONDUCTOR_SCOPE, &cap]);
        assert_eq!(off.scope_text(), [cap]);
        let none = BuildConfig::default();
        assert!(!none.bioconductor, "off by default");
        assert!(none.scope_text().is_empty(), "nothing is built");
    }
}

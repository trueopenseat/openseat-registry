//! Build targets (E06 R1, R10): `<distribution>-<release>-<arch>`, each
//! with one image pinned by digest per R minor, leased from one pool.

use crate::releases::is_minor;
use std::collections::BTreeMap;

/// The targets this release builds (story 6.1: the first one; story 6.5
/// adds the rest of the matrix).
pub const SUPPORTED: &[&str] = &["ubuntu-24.04-x86_64"];

/// An image reference pinned by digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// `<name>@sha256:<hex>`.
    pub reference: String,
    /// `sha256:<hex>`.
    pub digest: String,
}

impl Image {
    /// `reference` must be pinned: `<name>@sha256:<64 lowercase hex>`.
    pub fn parse(reference: &str) -> Result<Self, String> {
        let (name, digest) = reference.rsplit_once('@').ok_or_else(|| {
            format!("`{reference}` is not pinned by digest (`<name>@sha256:<hex>`)")
        })?;
        let hex = digest
            .strip_prefix("sha256:")
            .filter(|h| {
                h.len() == 64
                    && h.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            .ok_or_else(|| {
                format!("`{reference}`: the digest must be sha256:<64 lowercase hex>")
            })?;
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(format!("`{reference}`: no image name"));
        }
        Ok(Self {
            reference: reference.to_owned(),
            digest: format!("sha256:{hex}"),
        })
    }
}

/// One enabled target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// `ubuntu-24.04-x86_64`: the canonical binary path's name.
    pub name: String,
    /// `ubuntu-24.04`.
    pub distro: String,
    /// `x86_64` or `arm64` (PPM's tag suffix; story 5.3 review F41).
    pub arch: String,
    /// The r-hub rules' platform (`ubuntu`, `24.04`).
    pub platform: (String, String),
    /// The worker pool its jobs are leased from.
    pub pool: String,
    /// One image per R minor.
    pub images: BTreeMap<String, Image>,
}

/// The default pool of a target: `build-<name>`.
pub fn default_pool(name: &str) -> String {
    format!("build-{name}")
}

impl Target {
    pub fn parse(
        name: &str,
        pool: Option<&str>,
        images: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        if !SUPPORTED.contains(&name) {
            return Err(format!(
                "target `{name}` is not built by this release (supported: {})",
                SUPPORTED.join(", ")
            ));
        }
        let (distro, arch) = name
            .rsplit_once('-')
            .ok_or_else(|| format!("target `{name}` has no architecture"))?;
        let (dist, release) = distro
            .split_once('-')
            .ok_or_else(|| format!("target `{name}` has no release"))?;
        let mut parsed = BTreeMap::new();
        for (minor, reference) in images {
            if !is_minor(minor) {
                return Err(format!("`{minor}` is not an R minor (like 4.5)"));
            }
            parsed.insert(minor.clone(), Image::parse(reference)?);
        }
        if parsed.is_empty() {
            return Err(format!("target `{name}` names no image"));
        }
        Ok(Self {
            name: name.to_owned(),
            distro: distro.to_owned(),
            arch: arch.to_owned(),
            platform: (dist.to_owned(), release.to_owned()),
            pool: pool.map_or_else(|| default_pool(name), str::to_owned),
            images: parsed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "sha256:74c91c8f736b02afbb7ed19a7fbd330d0efa75680ae84ecbb6388d09583e65ae";

    #[test]
    fn targets_and_images_are_checked() {
        let images: BTreeMap<String, String> =
            [("4.5".to_owned(), format!("docker.io/rstudio/r-base@{D}"))].into();
        let t = Target::parse("ubuntu-24.04-x86_64", None, &images).unwrap();
        assert_eq!(
            (t.distro.as_str(), t.arch.as_str()),
            ("ubuntu-24.04", "x86_64")
        );
        assert_eq!(t.platform, ("ubuntu".to_owned(), "24.04".to_owned()));
        assert_eq!(t.pool, "build-ubuntu-24.04-x86_64");
        assert_eq!(t.images["4.5"].digest, D);
        assert!(Target::parse("debian-12-x86_64", None, &images).is_err());
        for bad in [
            "docker.io/rstudio/r-base:4.5-noble",
            "docker.io/rstudio/r-base@sha256:abc",
            "@sha256:74c91c8f736b02afbb7ed19a7fbd330d0efa75680ae84ecbb6388d09583e65ae",
        ] {
            let images = [("4.5".to_owned(), bad.to_owned())].into();
            assert!(
                Target::parse("ubuntu-24.04-x86_64", None, &images).is_err(),
                "{bad}"
            );
        }
        let images = [("4".to_owned(), format!("r@{D}"))].into();
        assert!(Target::parse("ubuntu-24.04-x86_64", None, &images).is_err());
        assert!(Target::parse("ubuntu-24.04-x86_64", None, &BTreeMap::new()).is_err());
    }
}

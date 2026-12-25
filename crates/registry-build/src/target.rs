//! Build targets (E06 R1, R10): `<distribution>-<release>-<arch>`, each
//! with one image pinned by digest per R minor, leased from one pool.

use crate::releases::is_minor;
use std::collections::BTreeMap;

/// The targets this release builds (R10; story 6.5): PPM's distributions
/// times its architectures (`registry_eco_r::ppm`; a test holds the two
/// equal, so the PPM paths and the build targets cannot drift).
pub const SUPPORTED: &[&str] = &[
    "ubuntu-24.04-x86_64",
    "ubuntu-24.04-arm64",
    "ubuntu-22.04-x86_64",
    "ubuntu-22.04-arm64",
    "rhel-9-x86_64",
    "rhel-9-arm64",
    "rhel-8-x86_64",
    "rhel-8-arm64",
];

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
    /// The r-hub rules' platform (`ubuntu`, `24.04`; `rockylinux`, `9`:
    /// the `rhel-*` targets are built on Rocky Linux, whose packages need
    /// no subscription).
    pub platform: (String, String),
    /// The worker pool its jobs are leased from.
    pub pool: String,
    /// One image per R minor.
    pub images: BTreeMap<String, Image>,
    /// At most this many of its builds leased at once, under the
    /// installation's `max_concurrent` (story 6.5); `None`: only that one.
    pub max_concurrent: Option<u32>,
}

/// The container platform (`linux/amd64`, `linux/arm64`) of a target's
/// `arch`, as podman and image manifests spell it.
pub fn container_platform(arch: &str) -> &'static str {
    match arch {
        "arm64" => "linux/arm64",
        _ => "linux/amd64",
    }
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
            platform: (
                if dist == "rhel" { "rockylinux" } else { dist }.to_owned(),
                release.to_owned(),
            ),
            pool: pool.map_or_else(|| default_pool(name), str::to_owned),
            images: parsed,
            max_concurrent: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Story 6.5 (tests 1 and 2): the eight names are PPM's table, each
    /// parses, resolves system requirements on a distribution the vendored
    /// rules know, and a ninth is refused.
    #[test]
    fn the_supported_targets_are_ppms_distributions_and_architectures() {
        let mut ppm: Vec<String> = registry_eco_r::ppm::targets().collect();
        ppm.sort();
        let mut ours: Vec<&str> = SUPPORTED.to_vec();
        ours.sort_unstable();
        assert_eq!(ours, ppm);
        let images: BTreeMap<String, String> =
            [("4.5".to_owned(), format!("registry.example/r@{D}"))].into();
        for name in SUPPORTED {
            let t = Target::parse(name, None, &images).unwrap();
            assert_eq!(format!("{}-{}", t.distro, t.arch), *name);
            assert_eq!(t.pool, format!("build-{name}"));
            assert_eq!(
                container_platform(&t.arch),
                if name.ends_with("-arm64") {
                    "linux/arm64"
                } else {
                    "linux/amd64"
                }
            );
            // Rocky's rules for RHEL, never `redhat`'s (a subscription).
            assert_eq!(
                t.platform.0,
                if name.starts_with("rhel-") {
                    "rockylinux"
                } else {
                    "ubuntu"
                }
            );
            let rules = registry_repo::sysreqs::rules();
            let platform = rules
                .platform(&t.platform.0, &t.platform.1)
                .unwrap_or_else(|| panic!("{name}: no rules for {:?}", t.platform));
            assert_eq!(rules.resolve("libxml2", &platform).packages.len(), 1);
        }
        for ninth in ["debian-12-x86_64", "ubuntu-24.04-riscv64", "rhel-9"] {
            assert!(
                Target::parse(ninth, None, &images).is_err(),
                "{ninth} is not built"
            );
        }
    }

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

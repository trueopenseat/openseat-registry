//! `runner.toml`: where the registry is, the worker token's file, the
//! targets this host builds and the image of each R minor.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// The whole file.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerConfig {
    /// The registry's URL, e.g. `https://registry.example.org`.
    pub registry: String,
    /// A file holding the `osr_` worker token granted `(jobs:lease,
    /// pool/<pool>)`; `OPENSEAT_RUNNER_TOKEN` in the environment instead.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// The worker name recorded as lease holder; default the host name.
    #[serde(default)]
    pub worker: Option<String>,
    /// Where each job's directory is made (removed after the job).
    pub work_dir: PathBuf,
    /// The podman program.
    #[serde(default = "podman")]
    pub podman: PathBuf,
    /// How long a lease request waits for a job.
    #[serde(default = "thirty")]
    pub poll_seconds: u64,
    pub targets: Vec<TargetConfig>,
}

fn podman() -> PathBuf {
    "podman".into()
}

fn thirty() -> u64 {
    30
}

/// One target this host builds.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    /// `ubuntu-24.04-x86_64`, as the registry's `[[build.targets]]` names it.
    pub name: String,
    /// R minor → image pinned by digest (`<name>@sha256:<hex>`): the same
    /// images as the registry's, or its jobs are never leased here.
    pub images: BTreeMap<String, String>,
}

impl RunnerConfig {
    pub fn parse(text: &str) -> Result<Self, String> {
        let c: RunnerConfig = toml::from_str(text).map_err(|e| e.to_string())?;
        if c.targets.is_empty() {
            return Err("targets: at least one".into());
        }
        for t in &c.targets {
            for (minor, image) in &t.images {
                if image_digest(image).is_none() {
                    return Err(format!(
                        "targets `{}` R {minor}: `{image}` is not pinned by digest",
                        t.name
                    ));
                }
            }
        }
        Ok(c)
    }

    /// The lease capabilities: one per target, R minor and image.
    pub fn capabilities(&self) -> Vec<String> {
        self.targets
            .iter()
            .flat_map(|t| {
                t.images.iter().filter_map(|(minor, image)| {
                    image_digest(image)
                        .map(|d| registry_worker_kit::build::capability(&t.name, minor, d))
                })
            })
            .collect()
    }

    /// Whether this host was configured with `image` for the target and
    /// R minor (a payload naming another is refused).
    pub fn has_image(&self, target: &str, minor: &str, image: &str) -> bool {
        self.targets
            .iter()
            .any(|t| t.name == target && t.images.get(minor).is_some_and(|i| i == image))
    }
}

/// The `sha256:<64 hex>` an image reference is pinned by.
pub fn image_digest(reference: &str) -> Option<&str> {
    let (_, d) = reference.rsplit_once('@')?;
    let hex = d.strip_prefix("sha256:")?;
    (hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then_some(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "sha256:74c91c8f736b02afbb7ed19a7fbd330d0efa75680ae84ecbb6388d09583e65ae";

    #[test]
    fn a_config_names_pinned_images() {
        let c = RunnerConfig::parse(&format!(
            "registry = \"http://127.0.0.1:8470\"\nwork_dir = \"/tmp/w\"\n\
             [[targets]]\nname = \"ubuntu-24.04-x86_64\"\n[targets.images]\n\"4.5\" = \"r@{D}\"\n"
        ))
        .unwrap();
        assert_eq!(
            c.capabilities(),
            [format!("build:ubuntu-24.04-x86_64:4.5:{D}")]
        );
        assert!(c.has_image("ubuntu-24.04-x86_64", "4.5", &format!("r@{D}")));
        assert!(!c.has_image("ubuntu-24.04-x86_64", "4.4", &format!("r@{D}")));
        assert!(
            RunnerConfig::parse(
                "registry = \"x\"\nwork_dir = \"/w\"\n[[targets]]\nname = \"t\"\n[targets.images]\n\"4.5\" = \"r:4.5\"\n"
            )
            .is_err()
        );
        assert!(
            RunnerConfig::parse("registry = \"x\"\nwork_dir = \"/w\"\ntargets = []\n").is_err()
        );
    }
}

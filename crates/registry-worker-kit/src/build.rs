//! The wire types of kind `build` (E06 build-job.yaml): the payload a
//! runner leases, the result it posts, the provenance a binary carries.
//! The server and `openseat-registry-runner` both speak these.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The job kind.
pub const KIND: &str = "build";

/// The capability a runner offers for one image of one target and R
/// minor, and a build job requires: `build:<target>:<r_minor>:<image digest>`.
pub fn capability(target: &str, r_minor: &str, image_digest: &str) -> String {
    format!("build:{target}:{r_minor}:{image_digest}")
}

/// A file the build reads: the source package, or one dependency's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildInput {
    pub package: String,
    pub version: String,
    pub filename: String,
    /// `sha256:<hex>`.
    pub digest: String,
    pub size: u64,
    /// The signed blob URL (signed-blob-url.md), issued for this job at
    /// lease time; absent in the stored payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_url: Option<String>,
}

/// System requirements resolved from the vendored r-hub rules for the
/// target (`registry_repo::sysreqs`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sysreqs {
    /// `rules().version()` at planning.
    pub rules_version: String,
    /// The rules that matched, by name.
    #[serde(default)]
    pub rules: Vec<String>,
    /// The distribution packages to install before the build.
    #[serde(default)]
    pub packages: Vec<String>,
    /// Provenance only, as the runner reports it (story 6.1 review F71):
    /// the ID (`sha256:<hex>`) of the committed image the build ran in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    /// When that image's packages were installed (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_created: Option<String>,
    /// The installed version of each package of `packages`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installed: Vec<InstalledPackage>,
    /// The image's whole `dpkg-query -W` list, uploaded as a job output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<Output>,
}

impl Sysreqs {
    /// What the server resolved (the part a payload carries): the rules
    /// version, the rules and the packages.
    pub fn resolved(&self) -> (&str, &[String], &[String]) {
        (&self.rules_version, &self.rules, &self.packages)
    }
}

/// A distribution package as installed in a system-requirements image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledPackage {
    pub package: String,
    pub version: String,
}

/// `payload` of a leased `build` job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildPayload {
    /// The cache key (also the job's idempotency key).
    pub cache_key: String,
    /// `<distro>-<release>-<arch>`, e.g. `ubuntu-24.04-x86_64`.
    pub target: String,
    pub r_minor: String,
    /// The image reference, pinned by digest (`<name>@sha256:<hex>`).
    pub image: String,
    /// `sha256:<hex>` of the image.
    pub image_digest: String,
    pub source: BuildInput,
    /// The dependency closure in the repository, in install order.
    #[serde(default)]
    pub deps: Vec<BuildInput>,
    /// Dependencies the repository holds no source of: the build fails
    /// with class `dependency` (story 6.2 schedules around them).
    #[serde(default)]
    pub unresolved: Vec<String>,
    /// `LinkingTo` packages and the versions built against (`?` when
    /// unresolved): part of the cache key.
    #[serde(default)]
    pub linking_to: BTreeMap<String, String>,
    #[serde(default)]
    pub sysreqs: Sysreqs,
    /// E06 story 6.2: the CPUs the build may use (`[build] cpus`); the
    /// daily CPU-hour budget counts each attempt's wall time times this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
}

/// A blob uploaded for the job (`PUT /api/v1/jobs/{id}/outputs`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    /// `sha256:<hex>`.
    pub digest: String,
    pub size: u64,
}

/// One dependency the build installed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledDep {
    pub package: String,
    pub version: String,
    pub digest: String,
}

/// What a binary was built from (spine AD-18): enough to replay its key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub cache_key: String,
    pub target: String,
    pub r_minor: String,
    pub image: String,
    pub image_digest: String,
    /// The R version that built it (`Built:` of its DESCRIPTION); empty
    /// with a failure, which left no binary to read it from.
    pub r_version: String,
    pub source_digest: String,
    pub deps: Vec<InstalledDep>,
    #[serde(default)]
    pub linking_to: BTreeMap<String, String>,
    pub sysreqs: Sysreqs,
    /// The build log blob.
    pub log: Output,
    /// The runner's worker name and version.
    pub runner: String,
    /// The engine that ran the container and, from story 6.5, the platform
    /// it runs (`podman 5.0.3, rootless, linux/arm64`).
    pub engine: String,
}

/// Why a build failed (E06 R8 classes; story 6.3 adds triage). A failure
/// of the runner's own infrastructure is never posted as a result: the
/// runner posts `outcome: failed`, and the job is retried (the registry
/// classes it `infrastructure`). `Dependency` is reported as
/// `dependency_blocked`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    SystemRequirement,
    Compile,
    Dependency,
    Timeout,
}

impl FailureClass {
    pub fn as_str(self) -> &'static str {
        match self {
            FailureClass::SystemRequirement => "system_requirement",
            FailureClass::Compile => "compile",
            FailureClass::Dependency => "dependency",
            FailureClass::Timeout => "timeout",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failure {
    pub class: FailureClass,
    pub message: String,
    /// E06 story 6.3 (R8): the classification rule that chose `class`, as
    /// `<rules version>:<rule>` (the runner's `classify` rules, versioned
    /// with it); triage corrects a misclassification. Absent from runners
    /// before 6.3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildStatus {
    Built,
    Failed,
}

/// `result` of a `build` job's `outcome: done`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildResult {
    pub cache_key: String,
    pub status: BuildStatus,
    /// The binary of a `built` result (`<package>_<version>_R_<platform>.tar.gz`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<Output>,
    /// The build log, always.
    pub log: Output,
    /// What the build ran in: required of a `built` result. A `failed` one
    /// carries it from story 6.5 (an older registry ignores it there), so
    /// that the registry can check its `engine`'s platform; without it, a
    /// failure is accepted for an x86_64 target only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    /// A `failed` result's reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<Failure>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payload_round_trips_and_refuses_unknown_fields() {
        let p = BuildPayload {
            cache_key: "build:ab:4.5:ubuntu-24.04:x86_64:sha256:cd:-".into(),
            target: "ubuntu-24.04-x86_64".into(),
            r_minor: "4.5".into(),
            image: "docker.io/rstudio/r-base@sha256:cd".into(),
            image_digest: "sha256:cd".into(),
            source: BuildInput {
                package: "acmeutils".into(),
                version: "1.2.0".into(),
                filename: "acmeutils_1.2.0.tar.gz".into(),
                digest: "sha256:ab".into(),
                size: 10,
                blob_url: None,
            },
            deps: vec![],
            unresolved: vec![],
            linking_to: BTreeMap::new(),
            sysreqs: Sysreqs::default(),
            cpus: Some(2),
        };
        let v = serde_json::to_value(&p).unwrap();
        assert!(v["source"].get("blob_url").is_none());
        assert_eq!(
            serde_json::from_value::<BuildPayload>(v.clone()).unwrap(),
            p
        );
        let mut bad = v;
        bad["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<BuildPayload>(bad).is_err());
        assert_eq!(
            capability("ubuntu-24.04-x86_64", "4.5", "sha256:cd"),
            "build:ubuntu-24.04-x86_64:4.5:sha256:cd"
        );
    }
}

//! `registry.toml` (config-schema.json; arch-epic E01 AD-42).
//!
//! Strict: every table refuses unknown keys (`config.unknown_key` names
//! the key with its table). With no file, every default applies: SQLite and
//! a blob directory under `--data`, listening on `127.0.0.1:8470`, both
//! roles. Secrets never live in the file: the Postgres URL comes from a
//! file or an environment variable.

use registry_types::{Error, RegistryCode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A duration written `<int>(ms|s|m|h)` (Hub `units::Duration`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dur(pub Duration);

impl Dur {
    pub fn parse(text: &str) -> Option<Self> {
        let split = text.find(|c: char| !c.is_ascii_digit())?;
        let (n, unit) = text.split_at(split);
        let n: u64 = n.parse().ok()?;
        let d = match unit {
            "ms" => Duration::from_millis(n),
            "s" => Duration::from_secs(n),
            "m" => Duration::from_secs(n.checked_mul(60)?),
            "h" => Duration::from_secs(n.checked_mul(3600)?),
            _ => return None,
        };
        Some(Dur(d))
    }

    fn secs(n: u64) -> Self {
        Dur(Duration::from_secs(n))
    }
}

impl Serialize for Dur {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let ms = self.0.as_millis();
        let text = if !ms.is_multiple_of(1000) {
            format!("{ms}ms")
        } else if ms.is_multiple_of(3_600_000) && ms > 0 {
            format!("{}h", ms / 3_600_000)
        } else if ms.is_multiple_of(60_000) && ms > 0 {
            format!("{}m", ms / 60_000)
        } else {
            format!("{}s", ms / 1000)
        };
        s.serialize_str(&text)
    }
}

impl<'de> Deserialize<'de> for Dur {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Dur::parse(&text).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "`{text}` is not a duration like 250ms, 30s, 5m or 24h"
            ))
        })
    }
}

/// A size written `<int>(B|KiB|MiB|GiB)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size(pub u64);

impl Size {
    pub fn parse(text: &str) -> Option<Self> {
        let split = text.find(|c: char| !c.is_ascii_digit())?;
        let (n, unit) = text.split_at(split);
        let n: u64 = n.parse().ok()?;
        let m: u64 = match unit {
            "B" => 1,
            "KiB" => 1 << 10,
            "MiB" => 1 << 20,
            "GiB" => 1 << 30,
            _ => return None,
        };
        n.checked_mul(m).map(Size)
    }
}

impl Serialize for Size {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let b = self.0;
        let text = if b > 0 && b.is_multiple_of(1 << 30) {
            format!("{}GiB", b >> 30)
        } else if b > 0 && b.is_multiple_of(1 << 20) {
            format!("{}MiB", b >> 20)
        } else if b > 0 && b.is_multiple_of(1 << 10) {
            format!("{}KiB", b >> 10)
        } else {
            format!("{b}B")
        };
        s.serialize_str(&text)
    }
}

impl<'de> Deserialize<'de> for Size {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Size::parse(&text).ok_or_else(|| {
            serde::de::Error::custom(format!("`{text}` is not a size like 512MiB or 1GiB"))
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Serve,
    Scheduler,
}

impl Role {
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Serve => "serve",
            Role::Scheduler => "scheduler",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerCfg {
    pub listen: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    pub roles: Vec<Role>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_name: Option<String>,
}

impl Default for ServerCfg {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8470".to_owned(),
            public_url: None,
            roles: vec![Role::Serve, Role::Scheduler],
            instance_name: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DataCfg {
    pub dir: PathBuf,
}

impl Default for DataCfg {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("/var/lib/openseat-registry"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreBackend {
    #[default]
    Sqlite,
    Postgres,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StoreCfg {
    pub backend: StoreBackend,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_env: Option<String>,
    pub max_connections: u32,
    pub sqlite_readers: u32,
}

impl Default for StoreCfg {
    fn default() -> Self {
        Self {
            backend: StoreBackend::Sqlite,
            url_file: None,
            url_env: None,
            max_connections: 16,
            sqlite_readers: 8,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobBackend {
    #[default]
    Fs,
    S3,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Cfg {
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default = "us_east_1")]
    pub region: String,
    #[serde(default)]
    pub path_style: bool,
    #[serde(default = "env_creds")]
    pub credentials: String,
}

fn us_east_1() -> String {
    "us-east-1".to_owned()
}

fn env_creds() -> String {
    "env".to_owned()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BlobsCfg {
    pub backend: BlobBackend,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3: Option<S3Cfg>,
    pub staging_ttl: Dur,
}

impl Default for BlobsCfg {
    fn default() -> Self {
        Self {
            backend: BlobBackend::Fs,
            path: None,
            s3: None,
            staging_ttl: Dur::secs(24 * 3600),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCfg {
    pub kid: String,
    pub file: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BlobUrlsCfg {
    pub margin: Dur,
    pub keys: Vec<KeyCfg>,
}

impl Default for BlobUrlsCfg {
    fn default() -> Self {
        Self {
            margin: Dur::secs(60),
            keys: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BootstrapCfg {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_token_file: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct JobsCfg {
    pub lease_ttl: Dur,
    pub long_poll_max: Dur,
    pub max_attempts: u32,
    pub backoff_base: Dur,
    pub backoff_max: Dur,
    pub poll_interval: Dur,
}

impl Default for JobsCfg {
    fn default() -> Self {
        Self {
            lease_ttl: Dur::secs(60),
            long_poll_max: Dur::secs(30),
            max_attempts: 5,
            backoff_base: Dur::secs(5),
            backoff_max: Dur::secs(300),
            poll_interval: Dur(Duration::from_millis(250)),
        }
    }
}

/// `[rescan]` (config-schema.json E03, AD-62): the installation-wide
/// rescan throttle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RescanCfg {
    /// Rescan jobs started per minute.
    pub max_rate: u32,
    /// Digests per `rescan.fanout` page.
    pub page_size: u32,
}

impl Default for RescanCfg {
    fn default() -> Self {
        Self {
            max_rate: 600,
            page_size: 1000,
        }
    }
}

/// Whether a node raises the fleet floor itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Finalize {
    /// At the first use of a feature that older nodes would misread, once no
    /// older node can have the store open.
    #[default]
    Auto,
    /// Only `openseat-registry fleet finalize` does.
    Manual,
}

/// `[fleet]` (E06 story 6.7, ruling F537). Every node needs the same value:
/// any node on `auto` may raise the floor.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FleetCfg {
    pub finalize: Finalize,
}

/// `[gate_audit]` (config-schema.json E03; story 3.3 review F14): what
/// one `GET /gate-audit` or evidence export may read. A request over a
/// longer window is refused; one with more rows than `max_rows` stops
/// there and says it is incomplete (streaming is E12 story 2's).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GateAuditCfg {
    /// The longest `[from, to)` window, in days.
    pub max_window_days: u32,
    /// Download rows and aggregates one audit classifies at most.
    pub max_rows: u32,
    /// Unbacked and fail-open rows listed by `detail=true` at most.
    pub max_detail: u32,
    /// Download rows and aggregates one evidence export holds at most.
    pub evidence_max_rows: u32,
}

impl Default for GateAuditCfg {
    fn default() -> Self {
        Self {
            max_window_days: 92,
            max_rows: 1_000_000,
            max_detail: 1000,
            evidence_max_rows: 100_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SchedulerCfg {
    pub lease_ttl: Dur,
    pub renew_every: Dur,
    pub tick: Dur,
    pub workers: u32,
    /// Live virtual view docs unused this long are evicted on the tick
    /// (story 1.3 review F5); hits refresh their use hourly.
    pub view_cache_idle: Dur,
}

impl Default for SchedulerCfg {
    fn default() -> Self {
        Self {
            lease_ttl: Dur::secs(15),
            renew_every: Dur::secs(5),
            tick: Dur::secs(10),
            workers: 4,
            view_cache_idle: Dur::secs(7 * 24 * 3600),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EventsCfg {
    pub follow_interval: Dur,
}

impl Default for EventsCfg {
    fn default() -> Self {
        Self {
            follow_interval: Dur(Duration::from_millis(250)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FirstFetchCfg {
    pub max_held: u32,
    pub retry_after: Dur,
    pub prescan_versions: u32,
}

impl Default for FirstFetchCfg {
    fn default() -> Self {
        Self {
            max_held: 256,
            retry_after: Dur::secs(5),
            prescan_versions: 1,
        }
    }
}

/// `[pypi]` (E07): the `pypi` repository type's installation settings.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PypiCfg {
    /// `[pypi.proxy]`: defaults of every `pypi` proxy, each overridable by
    /// the repository's `proxy.metadata_refresh` and `proxy.sync`.
    pub proxy: ProxyTimingCfg,
}

/// `[julia]` (E09 story 9.2): the `julia` repository type's installation
/// settings.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct JuliaCfg {
    /// `[julia.proxy]`: defaults of every `julia` proxy (its upstream
    /// registry read again when older than `metadata_refresh` and asked
    /// for, and every `sync` with nobody asking), each overridable by the
    /// repository's `proxy.metadata_refresh` and `proxy.sync`.
    pub proxy: ProxyTimingCfg,
}

/// `[proxy]`: the shortest metadata refresh and sync cadence a proxy
/// repository may set; a shorter one is refused (F22), and how large an
/// upstream's index may be.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProxyCfg {
    pub min_metadata_refresh: Dur,
    pub min_sync: Dur,
    /// How much a Julia registry a proxy reads may say, about: what the
    /// entries of all its versions come to in the store, and five times the
    /// text it is rendered to. It does not limit the process's memory: a
    /// sync of a registry made to be costly can take twice as much. The
    /// registry's other limits grow with it past the default. A larger
    /// registry fails the sync
    /// (`julia.bad_registry`) and the proxy keeps the one it has.
    pub max_index: Size,
    /// How long a Julia registry may take to arrive, `registries` and the
    /// registry it names together. One sync of the process downloads at a
    /// time, so a slow upstream holds the others up for no longer. A link
    /// slower than about 200 KiB/s needs more for General (12 MB).
    pub index_timeout: Dur,
}

impl Default for ProxyCfg {
    fn default() -> Self {
        Self {
            min_metadata_refresh: Dur::secs(60),
            min_sync: Dur::secs(3600),
            max_index: Size(registry_repo::proxy::DEFAULT_MAX_INDEX),
            index_timeout: Dur(registry_repo::proxy::DEFAULT_INDEX_TIMEOUT),
        }
    }
}

/// A type's proxy timings (E07 R4; epic assumption: 10 min and daily).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProxyTimingCfg {
    /// Upstream project metadata older than this is read again when a
    /// client asks for the project.
    pub metadata_refresh: Dur,
    /// Every observed project is read again this often without a request.
    pub sync: Dur,
}

impl Default for ProxyTimingCfg {
    fn default() -> Self {
        Self {
            metadata_refresh: Dur::secs(600),
            sync: Dur::secs(24 * 3600),
        }
    }
}

/// `[attestations]` (E07 story 7.2; config-schema.json `attestations`).
/// **Preview** in 1.0 (owner decision 2026-12-21, ADR-006): PEP 740
/// verification ships, labelled preview until an external security review.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AttestationsCfg {
    /// Whether uploads may carry PEP 740 attestations and the Integrity API
    /// and `provenance` keys serve them (preview). On by default: PEP 740
    /// is in the PRD's 1.0 scope (E07). Off, an upload with attestations is
    /// refused (`attestation.invalid`, reason `disabled`) and none are
    /// listed or served.
    #[serde(skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// A Sigstore `trusted_root.json` that replaces the public-good trust
    /// root pinned in this release (a private Sigstore, or a newer root
    /// after a key rotation). Verification never contacts Sigstore.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_root: Option<PathBuf>,
}

impl Default for AttestationsCfg {
    fn default() -> Self {
        AttestationsCfg {
            enabled: true,
            trusted_root: None,
        }
    }
}

fn is_true(b: &bool) -> bool {
    *b
}

impl AttestationsCfg {
    /// When the trust root in use was pinned, in seconds since the epoch:
    /// the embedded root's pin date, or the `trusted_root` file's
    /// modification time (decision D5: the `registry.attestations.root_age`
    /// gauge counts from it).
    pub fn pinned_at(&self) -> i64 {
        let mtime = self.trusted_root.as_ref().and_then(|p| {
            std::fs::metadata(p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_secs()).ok())
        });
        mtime.unwrap_or(openseat_sigstore::root::PUBLIC_GOOD_PINNED_AT)
    }

    /// The trust root uploads are verified against.
    pub fn load(&self) -> Result<openseat_sigstore::TrustRoot, Error> {
        match &self.trusted_root {
            // The pinned root fails the start, never loads empty (review
            // F13).
            None => openseat_sigstore::TrustRoot::public_good().map_err(|e| {
                invalid(
                    "attestations.trusted_root",
                    format!("the pinned public-good root does not load: {e}"),
                )
            }),
            Some(p) => {
                let bytes = std::fs::read(p).map_err(|e| {
                    invalid("attestations.trusted_root", format!("cannot be read: {e}"))
                })?;
                openseat_sigstore::TrustRoot::from_json(&bytes).map_err(|e| {
                    invalid(
                        "attestations.trusted_root",
                        format!("is not a Sigstore trust root: {e}"),
                    )
                })
            }
        }
    }
}

/// `[build]` (E06 story 6.1; build-job.yaml `x-config`): which targets
/// get binaries of hosted R packages, with one image pinned by digest per
/// R minor. With no target nothing is planned.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BuildCfg {
    /// `[[build.targets]]`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<BuildTargetCfg>,
    /// The R release table (minor → `YYYY-MM-DD` of its `x.y.0`), in place
    /// of the one this release ships: for an installation that pins older
    /// R minors as current, or a release table this binary predates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r_releases: Option<BTreeMap<String, String>>,
    /// A build attempt's limit, the container's included.
    pub timeout: Dur,
    /// The largest output (binary or log) a runner may upload.
    pub max_output: Size,
    /// Story 6.2: the build policy tiers (`hosted` always; `on_demand`:
    /// a client fell back to source; `ranked`: the top `ranked_top` by
    /// downloads, with their closure). Opt-in, story 6.5: `sweep`, every
    /// package a CRAN proxy's upstream lists; it needs `daily_cpu_hours`.
    pub policy: Vec<String>,
    /// N of the ranked tier.
    pub ranked_top: u32,
    /// Story 6.3 review F421: the most ranked packages one daily
    /// `build.rank` fetches into a proxy that does not hold them yet
    /// (1–10,000; default 100).
    pub ranked_prefetch: u32,
    /// Story 6.5: the most files the full sweep asks for a UTC day into one
    /// proxy (1–10,000; default 1000).
    pub sweep_prefetch: u32,
    /// Story 6.3 review F421: `auto` (story 6.2's rule: the proxy's
    /// downloads once 30 days of them exist, the type's top list before)
    /// or `top_list` (always the top list; a list that cannot be read
    /// fails the ranking and prunes nothing).
    pub ranked_source: String,
    /// E06 story 6.4: the most binary files one `build.import` fetches
    /// from the import sources (1–100,000; default 1000); the next run
    /// takes the rest.
    pub import_max: u32,
    /// E06 story 6.4 (code review 6.4): how long an import source may
    /// send no byte of a file before the file is given up for the run
    /// (1 s to 1 h; default 60 s).
    pub import_stall: Dur,
    /// E06 story 6.5 (R10, R11): whether the software trees of
    /// Bioconductor release repositories are built (default off). Off,
    /// nothing is planned for them; what is built stays listed and served.
    pub bioconductor: bool,
    /// At most this many builds run at once, installation-wide.
    pub max_concurrent: u32,
    /// CPU-hours a UTC day may spend on builds (each attempt's wall time
    /// times `cpus`); past it ranked work stops until the next day while
    /// hosted and on-demand builds continue. None: no budget.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily_cpu_hours: Option<f64>,
    /// The CPUs each build may use (the runner's `--cpus`) and is budgeted
    /// at.
    pub cpus: u32,
    /// Story 6.3 crit 3: a build that went dead for infrastructure is
    /// queued again this long after, the wait doubling per retry up to
    /// `retry_max`.
    pub retry_after: Dur,
    pub retry_max: Dur,
    /// Story 6.3 crit 1: `[build.coverage]`, the imported ranking snapshot
    /// of the coverage report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage: Option<BuildCoverageCfg>,
}

/// `[build.coverage]` (E06 story 6.3, R7): a dated ranking (story 6.2's
/// top-list shape with `# source:` and `# date:` header lines) and the
/// CRAN `PACKAGES` file recorded with it; read at start, never fetched.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildCoverageCfg {
    pub ranking: PathBuf,
    pub packages: PathBuf,
    /// N of the top N (OKR-2: 5,000).
    #[serde(default = "default_coverage_top")]
    pub top: u32,
}

fn default_coverage_top() -> u32 {
    5_000
}

impl Default for BuildCfg {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            r_releases: None,
            timeout: Dur::secs(2 * 3600),
            max_output: Size(2 << 30),
            policy: vec!["hosted".into(), "on_demand".into(), "ranked".into()],
            ranked_top: 5_000,
            ranked_prefetch: registry_build::RANKED_PREFETCH,
            sweep_prefetch: registry_build::sweep::SWEEP_PREFETCH,
            ranked_source: "auto".into(),
            import_max: registry_build::import::IMPORT_MAX,
            import_stall: Dur::secs(60),
            bioconductor: false,
            max_concurrent: 4,
            daily_cpu_hours: None,
            cpus: 2,
            retry_after: Dur::secs(3600),
            retry_max: Dur::secs(86_400),
            coverage: None,
        }
    }
}

/// One `[[build.targets]]` entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildTargetCfg {
    /// One of `registry_build::target::SUPPORTED`: `ubuntu-24.04-x86_64`,
    /// `rhel-8-arm64`, … (story 6.5: eight).
    pub name: String,
    /// Story 6.5 (R11): `false` builds nothing for it, as without the
    /// entry; what is built stays listed and served. The entry is still
    /// checked.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub enabled: bool,
    /// Story 6.5: at most this many of its builds run at once, under
    /// `build.max_concurrent`. Unset: that limit only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<u32>,
    /// The worker pool runners lease its jobs from; default `build-<name>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// R minor → image reference pinned by digest (`<name>@sha256:<hex>`).
    pub images: BTreeMap<String, String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
fn is_yes(b: &bool) -> bool {
    *b
}

impl BuildCfg {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The build settings, checked (`config.invalid` naming the key).
    pub fn parsed(&self) -> Result<registry_build::BuildConfig, Error> {
        let mut targets = Vec::new();
        let mut names: Vec<&str> = Vec::new();
        // Each image digest and the entry it belongs to.
        let mut digests: BTreeMap<String, String> = BTreeMap::new();
        for (i, t) in self.targets.iter().enumerate() {
            let mut target = registry_build::Target::parse(&t.name, t.pool.as_deref(), &t.images)
                .map_err(|e| invalid(&format!("build.targets[{i}]"), e))?;
            if names.contains(&t.name.as_str()) {
                return Err(invalid(&format!("build.targets[{i}].name"), "named twice"));
            }
            names.push(&t.name);
            // Story 6.5: an image is of one distribution, architecture and
            // R minor. A digest used twice is a mistake or a multi-arch
            // index, whose architecture the puller chooses. Disabled
            // entries count: enabling one must not turn a config invalid.
            for (minor, image) in &target.images {
                let here = format!("{} R {minor}", t.name);
                if let Some(other) = digests.insert(image.digest.clone(), here) {
                    return Err(invalid(
                        &format!("build.targets[{i}].images.{minor}"),
                        format!(
                            "{} is already the image of {other}: pin one image per target and R minor (never a multi-arch index)",
                            image.digest
                        ),
                    ));
                }
            }
            if t.max_concurrent == Some(0) {
                return Err(invalid(
                    &format!("build.targets[{i}].max_concurrent"),
                    "must be at least 1 (set enabled = false to build nothing for the target)",
                ));
            }
            target.max_concurrent = t.max_concurrent;
            if t.enabled {
                targets.push(target);
            }
        }
        let releases = match &self.r_releases {
            None => registry_build::Releases::default(),
            Some(t) => registry_build::Releases::parse(t.clone())
                .map_err(|e| invalid("build.r_releases", e))?,
        };
        if self.timeout.0.is_zero() {
            return Err(invalid("build.timeout", "must be longer than 0"));
        }
        if self.max_output.0 == 0 {
            return Err(invalid("build.max_output", "must be larger than 0B"));
        }
        let mut policy = Vec::new();
        for (i, p) in self.policy.iter().enumerate() {
            let key = format!("build.policy[{i}]");
            let tier = registry_build::Tier::parse(p)
                .ok_or_else(|| invalid(&key, "one of hosted, on_demand, ranked, sweep"))?;
            if policy.contains(&tier) {
                return Err(invalid(&key, "named twice"));
            }
            policy.push(tier);
        }
        if !policy.contains(&registry_build::Tier::Hosted) {
            return Err(invalid(
                "build.policy",
                "hosted packages are always built: the policy must name hosted",
            ));
        }
        // Story 6.5: an unbounded sweep of all of CRAN must not be one word
        // away.
        if policy.contains(&registry_build::Tier::Sweep) && self.daily_cpu_hours.is_none() {
            return Err(invalid(
                "build.daily_cpu_hours",
                "the full sweep (sweep in build.policy) needs a daily budget: set it, or leave sweep out",
            ));
        }
        if !(1..=10_000).contains(&self.sweep_prefetch) {
            return Err(invalid("build.sweep_prefetch", "must be 1 to 10000"));
        }
        if self.max_concurrent == 0 {
            return Err(invalid("build.max_concurrent", "must be at least 1"));
        }
        if self.cpus == 0 {
            return Err(invalid("build.cpus", "must be at least 1"));
        }
        // Story 6.2 review F237: a budget under a CPU-second would round to
        // none and stop the ranked tier for good.
        if self
            .daily_cpu_hours
            .is_some_and(|h| !h.is_finite() || h * 3_600.0 < 1.0)
        {
            return Err(invalid(
                "build.daily_cpu_hours",
                "must be at least one CPU-second (1/3600)",
            ));
        }
        // Story 6.2 review F238: the ranked tier is turned off in
        // `build.policy`, not with an empty ranking.
        if policy.contains(&registry_build::Tier::Ranked) && self.ranked_top == 0 {
            return Err(invalid(
                "build.ranked_top",
                "must be at least 1 (leave ranked out of build.policy to build none)",
            ));
        }
        if !(1..=10_000).contains(&self.ranked_prefetch) {
            return Err(invalid("build.ranked_prefetch", "must be 1 to 10000"));
        }
        if !(1..=100_000).contains(&self.import_max) {
            return Err(invalid("build.import_max", "must be 1 to 100000"));
        }
        if !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&self.import_stall.0) {
            return Err(invalid("build.import_stall", "must be 1s to 1h"));
        }
        let ranked_source = registry_build::RankedSource::parse(&self.ranked_source)
            .ok_or_else(|| invalid("build.ranked_source", "auto or top_list"))?;
        if self.retry_after.0.is_zero() {
            return Err(invalid("build.retry_after", "must be longer than 0"));
        }
        if self.retry_max.0 < self.retry_after.0 {
            return Err(invalid(
                "build.retry_max",
                "must be at least build.retry_after",
            ));
        }
        let coverage = match &self.coverage {
            None => None,
            Some(c) => {
                if c.top == 0 {
                    return Err(invalid("build.coverage.top", "must be at least 1"));
                }
                let snapshot = registry_build::coverage::Snapshot::load(&c.ranking, &c.packages)
                    .map_err(|e| invalid("build.coverage", &e))?;
                Some(std::sync::Arc::new(registry_build::coverage::Coverage {
                    snapshot,
                    top: usize::try_from(c.top).unwrap_or(usize::MAX),
                    ranking_file: c.ranking.display().to_string(),
                    packages_file: c.packages.display().to_string(),
                }))
            }
        };
        let ms = |d: &Dur| i64::try_from(d.0.as_millis()).unwrap_or(i64::MAX);
        Ok(registry_build::BuildConfig {
            retry_after_ms: ms(&self.retry_after),
            retry_max_ms: ms(&self.retry_max),
            coverage,
            targets,
            releases,
            timeout_ms: i64::try_from(self.timeout.0.as_millis()).unwrap_or(i64::MAX),
            max_output: self.max_output.0,
            policy,
            ranked_top: self.ranked_top,
            ranked_prefetch: self.ranked_prefetch,
            sweep_prefetch: self.sweep_prefetch,
            ranked_source,
            r_releases_configured: self.r_releases.is_some(),
            max_concurrent: Some(self.max_concurrent),
            daily_cpu_hours: self.daily_cpu_hours,
            cpus: self.cpus,
            import_max: self.import_max,
            import_stall: self.import_stall.0,
            bioconductor: self.bioconductor,
            proxy_requests_per_day: registry_repo::MAX_DEMAND_KEYS_PER_DAY,
        })
    }
}

/// `[cran]` (E05 story 5.1; config-schema.json `cran`).
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CranCfg {
    /// `[cran.proxy]`: defaults of every `cran` proxy, each overridable by
    /// the repository's `proxy.metadata_refresh` and `proxy.sync`.
    pub proxy: CranProxyCfg,
}

/// The `cran` proxies' timings (epic assumption: 1 h and daily).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CranProxyCfg {
    /// Upstream metadata (`PACKAGES`, a package's archive listing) older
    /// than this is read again when a request needs it.
    pub metadata_refresh: Dur,
    /// How often the scheduler reads the whole upstream index with nobody
    /// asking, so a proxy's `PACKAGES` follows its upstream between reads.
    /// (Dated views list membership only, AD-17: the sync records no
    /// upstream history.)
    pub sync: Dur,
    /// A file the operator keeps of the most installed CRAN packages, one
    /// name per line (`#` comments), most installed first: `seed top N`
    /// of a cran proxy seeds its first N names (review F27; CRAN's
    /// mirrors publish no such list). Unset: a cran proxy has no top list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_list: Option<std::path::PathBuf>,
}

impl Default for CranProxyCfg {
    fn default() -> Self {
        Self {
            metadata_refresh: Dur::secs(3600),
            sync: Dur::secs(86_400),
            top_list: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsCfg {
    pub max_upload: Size,
    /// Uploads validated at once; more get `503 request.busy` with
    /// `Retry-After`. Each may hold its whole archive in memory.
    pub max_concurrent_uploads: u32,
    /// Code review 8.1 F52: the largest a package's documents may grow
    /// by an upload (its largest stored variant, the new file's facts and
    /// 1 KiB); more is `413 request.too_large`, nothing staged.
    pub max_package_doc: Size,
    /// The memory a document from outside may take once it is parsed,
    /// about, besides 16 times its own size: npm packuments and publish
    /// documents, Python simple pages, SBOMs, and R indexes and HTML
    /// listings (24 times).
    /// One that would take more is refused before it is parsed.
    pub max_parsed_doc: Size,
    /// The most files a proxied package may have upstream, for every
    /// repository type: each takes about 10 KB while the package's page is
    /// read and rendered. One of more is refused; a proxy that knows the
    /// package from before goes on with what it knows.
    pub max_upstream_files: u32,
    /// Story 8.3 code review F183: npm's bulk advisory request (`npm
    /// audit`): the largest body read as sent; more is `413
    /// request.too_large`.
    pub max_audit_body: Size,
    /// The largest bulk request once decoded (gzip); more is `413`.
    pub max_audit_decoded: Size,
    /// The most package names, and the most versions, one bulk request
    /// may ask about; more is `413`.
    pub max_audit_versions: u32,
    /// Story 8.3 code review F163: bulk requests answered at once; one
    /// more waits for a permit within `audit_timeout`.
    pub max_concurrent_audits: u32,
    /// Story 8.3 code review F163: the longest a bulk request may take,
    /// its wait for a permit included; past it `503 request.busy` with
    /// `Retry-After`.
    pub audit_timeout: Dur,
}

impl Default for LimitsCfg {
    fn default() -> Self {
        Self {
            max_upload: Size(1 << 30),
            max_concurrent_uploads: 4,
            max_package_doc: Size(registry_repo::DEFAULT_MAX_PACKAGE_DOC),
            max_parsed_doc: Size(registry_repo::weight::DEFAULT_ALWAYS),
            max_upstream_files: registry_repo::proxy::DEFAULT_MAX_FILES as u32,
            max_audit_body: Size(registry_repo::advisories::DEFAULT_MAX_BODY as u64),
            max_audit_decoded: Size(registry_repo::advisories::DEFAULT_MAX_DECODED as u64),
            max_audit_versions: registry_repo::advisories::DEFAULT_MAX_VERSIONS as u32,
            max_concurrent_audits: 4,
            audit_timeout: Dur::secs(60),
        }
    }
}

impl LimitsCfg {
    /// The bulk advisory request's limits (`max_audit_*`).
    pub fn audit(&self) -> registry_repo::advisories::AuditLimits {
        let size = |s: Size| usize::try_from(s.0).unwrap_or(usize::MAX);
        registry_repo::advisories::AuditLimits {
            max_body: size(self.max_audit_body),
            max_decoded: size(self.max_audit_decoded),
            max_versions: usize::try_from(self.max_audit_versions).unwrap_or(usize::MAX),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Json,
    Text,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TelemetryCfg {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otlp_endpoint: Option<String>,
    pub service_name: String,
    pub log_format: LogFormat,
}

impl Default for TelemetryCfg {
    fn default() -> Self {
        Self {
            otlp_endpoint: None,
            service_name: "openseat-registry".to_owned(),
            log_format: LogFormat::Json,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Egress {
    None,
    #[default]
    Metadata,
    Content,
}

impl Egress {
    pub fn as_str(self) -> &'static str {
        match self {
            Egress::None => "none",
            Egress::Metadata => "metadata",
            Egress::Content => "content",
        }
    }
}

/// `[scanners.<name>]`: one adapter registration (scanner-adapter.yaml
/// `registration`; arch-epic E03 AD-59).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScannerCfg {
    pub required: bool,
    pub media_types: Vec<String>,
    #[serde(default = "sixty_seconds")]
    pub timeout: Dur,
    #[serde(default)]
    pub embedded: bool,
    #[serde(default)]
    pub egress: Egress,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// E03: where a `content` adapter sends content (required iff
    /// `egress = "content"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_hosts: Vec<String>,
    /// E03: the job pool of its scans (E02 AD-56).
    #[serde(default = "scanners_pool")]
    pub pool: String,
    /// E03: fan out rescans when its data epoch changes (story 3.3).
    #[serde(default = "yes")]
    pub rescan: bool,
    /// E03: reporting label for registrations served by one binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// E03: an embedded adapter's own settings (the OSV adapter's
    /// database directory, feed URLs, refresh interval, ecosystem map).
    /// Read by that adapter, strictly; only with `embedded = true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<toml::Table>,
}

fn sixty_seconds() -> Dur {
    Dur::secs(60)
}

fn scanners_pool() -> String {
    registry_store::kinds::SCAN_POOL.to_owned()
}

fn yes() -> bool {
    true
}

/// A scanner name or pool: `^[a-z0-9][a-z0-9-]{0,62}$` (names; pools also
/// allow `.` and `_`).
fn well_formed(text: &str, extra: &[u8]) -> bool {
    let b = text.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || extra.contains(c)
        })
}

/// The whole file.
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub server: ServerCfg,
    pub data: DataCfg,
    pub store: StoreCfg,
    pub blobs: BlobsCfg,
    pub blob_urls: BlobUrlsCfg,
    pub bootstrap: BootstrapCfg,
    pub jobs: JobsCfg,
    pub scheduler: SchedulerCfg,
    pub events: EventsCfg,
    pub first_fetch: FirstFetchCfg,
    /// `[pypi]` (E07).
    pub pypi: PypiCfg,
    /// `[julia]` (E09 story 9.2).
    pub julia: JuliaCfg,
    /// `[proxy]` (E07 story 7.1 review F22): limits on what a proxy
    /// repository may set.
    pub proxy: ProxyCfg,
    /// `[cran]` (E05 story 5.1): the `cran` type's installation settings.
    pub cran: CranCfg,
    /// `[attestations]` (E07 story 7.2; AD-22): what verifies uploaded
    /// attestations.
    pub attestations: AttestationsCfg,
    pub limits: LimitsCfg,
    pub telemetry: TelemetryCfg,
    pub scanners: BTreeMap<String, ScannerCfg>,
    /// `[auth]` (E02; config-schema.json E02 `auth`).
    pub auth: AuthCfg,
    /// Reserved for later epics (E03, E04, E06).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<toml::Table>,
    /// `[build]` (E06 story 6.1, build-job.yaml `x-config`): R binary
    /// build targets; none enabled by default.
    #[serde(skip_serializing_if = "BuildCfg::is_default")]
    pub build: BuildCfg,
    /// `[rescan]` (E03 AD-62; story 3.3).
    pub rescan: RescanCfg,
    /// `[gate_audit]` (E03 AD-69; story 3.3 review F14).
    pub gate_audit: GateAuditCfg,
    /// `[fleet]` (E06 story 6.7).
    pub fleet: FleetCfg,
    /// `[download_log]` (E02 AD-53).
    pub download_log: DownloadLogCfg,
    /// `[signin]` (owner ruling OQ-46; read only with `[auth.oidc]`).
    pub signin: SigninCfg,
    /// E04 (spike 4.1): Starlark repository types loaded at start.
    #[serde(skip_serializing_if = "ExtensionsCfg::is_empty")]
    pub extensions: ExtensionsCfg,
}

/// `[extensions]` (E04): Starlark extensions, loaded at start or through
/// the admin API, without a release (AD-11). Scripts are operator-installed
/// only (PRD OQ-45).
#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExtensionsCfg {
    /// `[extensions.pool]`: where scripts run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool: Option<ExtPoolCfg>,
    /// `[extensions.repo_types.<name>]`: the type the script at `script`
    /// declares; `<name>` must match its `repo_type(name = …)`.
    pub repo_types: BTreeMap<String, ExtRepoTypeCfg>,
}

impl ExtensionsCfg {
    fn is_empty(&self) -> bool {
        self.repo_types.is_empty() && self.pool.is_none()
    }

    /// Evaluation threads per process (`extensions.pool.threads`, default
    /// 4): worst-case Starlark memory is this times the largest heap limit.
    pub fn threads(&self) -> usize {
        self.pool
            .as_ref()
            .map_or(4, |p| usize::try_from(p.threads).unwrap_or(usize::MAX))
    }
}

/// `[extensions.pool]` (E04 story 4.2, ADR-003 ruling 14).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtPoolCfg {
    /// Scripted-type calls at once per process, abandoned ones included.
    pub threads: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtRepoTypeCfg {
    pub script: PathBuf,
    /// `[extensions.repo_types.<name>.limits.<function>]`: per-type limits
    /// below the host caps (host-api-v1 Limits, ruling 6); `<function>` is
    /// `load`, `validate`, `facts`, `render_package` or `render_root`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub limits: BTreeMap<String, ExtLimitCfg>,
}

/// One function's limits; each absent keeps the host default.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExtLimitCfg {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticks: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heap: Option<Size>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wall: Option<Dur>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_values: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_text: Option<Size>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read: Option<Size>,
}

impl ExtRepoTypeCfg {
    /// The type's limits: the defaults with these overrides, below the
    /// host caps.
    pub fn ext_limits(&self) -> Result<registry_ext::ExtLimits, String> {
        let overrides: Vec<(String, registry_ext::LimitOverrides)> = self
            .limits
            .iter()
            .map(|(f, l)| {
                (
                    f.clone(),
                    registry_ext::LimitOverrides {
                        ticks: l.ticks,
                        heap: l.heap.map(|s| s.0),
                        wall: l.wall.map(|d| d.0),
                        result_nodes: l
                            .result_values
                            .map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
                        result_text: l
                            .result_text
                            .map(|s| usize::try_from(s.0).unwrap_or(usize::MAX)),
                        read: l.read.map(|s| s.0),
                    },
                )
            })
            .collect();
        registry_ext::ExtLimits::with_overrides(&overrides)
    }
}

/// `[auth]`: tokens (story 2.1), console sign-in (story 2.2) and
/// federation (story 2.3); `metrics` is reserved.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthCfg {
    pub tokens: TokensCfg,
    /// Console sign-in (AD-51); absent = off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcCfg>,
    /// Trusted publishing and the token exchange (AD-54, AD-55).
    pub federation: FederationCfg,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics: Option<toml::Table>,
}

/// `[signin]`: how a first console sign-in finds a local user (owner
/// ruling OQ-46; AD-51 as amended 2026-12-02).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SigninCfg {
    /// Link an unlinked local user whose login equals the IdP's login
    /// claim (`auth.oidc.login_claim`). Off by default: where people can
    /// choose that claim, it would hand them the account of that name.
    /// Linking by verified email does not depend on it.
    pub link_by_username: bool,
}

/// `[auth.federation]` (config-schema.json E02; AD-54, AD-55).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FederationCfg {
    /// Cap and default lifetime of a `ci` rule's tokens (PRD: 15 min).
    pub ci_max_ttl: Dur,
    /// Cap for `hub` rules until E11 profiles them.
    pub hub_max_ttl: Dur,
    /// Issuer discovery and JWKS fetches.
    pub fetch_timeout: Dur,
    /// An unknown `kid` refetches an issuer's JWKS at most this often.
    pub jwks_min_refresh: Dur,
    /// Subject token algorithms accepted.
    pub algorithms: Vec<String>,
    /// `/oauth/token` requests per minute per source IP.
    pub exchange_rate: u32,
    /// The issuers federation rules may name, each with the claims a rule
    /// must pin (review F2, F6). Default: GitHub Actions only; a list
    /// given here replaces it.
    pub issuers: Vec<TrustedIssuerCfg>,
}

/// One `[[auth.federation.issuers]]` entry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedIssuerCfg {
    pub issuer: String,
    pub subject_claims: Vec<String>,
}

impl Default for FederationCfg {
    fn default() -> Self {
        Self {
            ci_max_ttl: Dur::secs(15 * 60),
            hub_max_ttl: Dur::secs(3600),
            fetch_timeout: Dur::secs(5),
            jwks_min_refresh: Dur::secs(60),
            algorithms: vec!["RS256".to_owned(), "ES256".to_owned()],
            exchange_rate: 60,
            issuers: vec![TrustedIssuerCfg {
                issuer: registry_auth::federation::GITHUB_ISSUER.to_owned(),
                subject_claims: registry_auth::federation::GITHUB_SUBJECT_CLAIMS
                    .iter()
                    .map(|c| (*c).to_owned())
                    .collect(),
            }],
        }
    }
}

/// The subject token algorithms `auth.federation.algorithms` may name.
pub const FEDERATION_ALGORITHMS: &[&str] = &["RS256", "RS384", "RS512", "ES256", "ES384", "PS256"];

/// `[auth.tokens]` (owner ruling OQ-38: personal tokens have no expiry
/// unless one is asked for; an installation maximum applies when set).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TokensCfg {
    /// The longest a personal token may live; absent = no maximum. When
    /// set, a personal token issued without `expires_in` gets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub personal_max_ttl: Option<Dur>,
    /// E09 story 9.1 (code review F152): the longest a `julia_refresh`
    /// token may live; absent = `personal_max_ttl` applies, as for a
    /// personal token. When set, a `julia_refresh` token issued without
    /// `expires_in` gets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub julia_refresh_max_ttl: Option<Dur>,
    /// E09 story 9.2 (code review 9.1 F152): how long a token of a kind
    /// whose expiry is mandatory (`julia_access`, `trusted_publishing`,
    /// `hub_job`) is kept once expired; the scheduler deletes it then (its
    /// events stay). Default 30 days.
    pub expired_retention: Dur,
}

impl Default for TokensCfg {
    fn default() -> Self {
        Self {
            personal_max_ttl: None,
            julia_refresh_max_ttl: None,
            expired_retention: Dur::secs(30 * 86_400),
        }
    }
}

fn default_scopes() -> Vec<String> {
    ["profile", "email", "groups"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn default_login_claim() -> String {
    "preferred_username".to_owned()
}

fn default_group_claim() -> String {
    "groups".to_owned()
}

fn default_true() -> bool {
    true
}

fn default_session_ttl() -> Dur {
    Dur::secs(12 * 3600)
}

/// The longest `auth.oidc.login_ttl` (story 2.2 review F10).
const MAX_LOGIN_TTL: Duration = Duration::from_secs(15 * 60);

fn default_login_ttl() -> Dur {
    Dur::secs(600)
}

/// `[auth.oidc]` (config-schema.json E02; AD-51). The client secret is
/// read from a file only (AD-42: no secrets in the file).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcCfg {
    pub issuer: String,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// Matched against `users.login` when linking a local user.
    #[serde(default = "default_login_claim")]
    pub login_claim: String,
    #[serde(default = "default_group_claim")]
    pub group_claim: String,
    #[serde(default = "default_true")]
    pub create_users: bool,
    #[serde(default = "default_session_ttl")]
    pub session_ttl: Dur,
    #[serde(default = "default_login_ttl")]
    pub login_ttl: Dur,
    /// Group → role bindings applied at each sign-in (source `idp`).
    #[serde(default)]
    pub roles: Vec<OidcRoleCfg>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcRoleCfg {
    pub group: String,
    pub role: String,
    pub resource: String,
}

/// `download_log.anonymous`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnonymousLog {
    /// Counts per (day, repository, digest, decision).
    #[default]
    Aggregate,
    /// One row each, before the body, like authenticated downloads.
    Full,
}

/// `[download_log]` (config-schema.json E02; AD-53).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DownloadLogCfg {
    pub anonymous: AnonymousLog,
    pub commit_window: Dur,
    pub max_batch: u64,
    /// User-Agent bytes kept.
    pub client_max: Size,
    /// Proxies whose `X-Forwarded-For` first hop is the source address.
    pub trust_forwarded: Vec<String>,
}

impl Default for DownloadLogCfg {
    fn default() -> Self {
        Self {
            anonymous: AnonymousLog::Aggregate,
            commit_window: Dur(Duration::from_millis(20)),
            max_batch: 512,
            client_max: Size(256),
            trust_forwarded: Vec::new(),
        }
    }
}

/// An address range written `<ip>/<bits>` (or one address).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub net: std::net::IpAddr,
    pub bits: u8,
}

impl Cidr {
    pub fn parse(text: &str) -> Option<Self> {
        let (ip, bits) = match text.split_once('/') {
            Some((ip, b)) => (
                ip.parse::<std::net::IpAddr>().ok()?,
                Some(b.parse::<u8>().ok()?),
            ),
            None => (text.parse().ok()?, None),
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(max);
        if bits > max {
            return None;
        }
        // An IPv4-mapped network (`::ffff:10.0.0.0/104`) is the IPv4 one:
        // peers are compared in canonical form.
        if let std::net::IpAddr::V6(v6) = ip
            && let Some(v4) = v6.to_ipv4_mapped()
            && bits >= 96
        {
            return Some(Self {
                net: std::net::IpAddr::V4(v4),
                bits: bits - 96,
            });
        }
        Some(Self { net: ip, bits })
    }

    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        fn prefix(a: &[u8], b: &[u8], bits: u8) -> bool {
            let full = usize::from(bits / 8);
            let rest = bits % 8;
            if a[..full] != b[..full] {
                return false;
            }
            rest == 0 || {
                let mask = 0xffu8 << (8 - rest);
                (a[full] & mask) == (b[full] & mask)
            }
        }
        match (self.net, ip.to_canonical()) {
            (std::net::IpAddr::V4(n), std::net::IpAddr::V4(i)) => {
                prefix(&n.octets(), &i.octets(), self.bits)
            }
            (std::net::IpAddr::V6(n), std::net::IpAddr::V6(i)) => {
                prefix(&n.octets(), &i.octets(), self.bits)
            }
            _ => false,
        }
    }
}

fn invalid(key: &str, problem: impl Into<String>) -> Error {
    let problem = problem.into();
    Error::new(RegistryCode::ConfigInvalid, format!("`{key}`: {problem}"))
        .with_detail(serde_json::json!({ "key": key, "problem": problem }))
}

/// Parses config text (strict).
pub fn parse(text: &str) -> Result<Config, Error> {
    let de = toml::Deserializer::parse(text).map_err(|e| invalid("", e.message().to_owned()))?;
    serde_path_to_error::deserialize::<_, Config>(de).map_err(|e| {
        let path = e.path().to_string();
        let message = e.inner().message().to_owned();
        if let Some(rest) = message.strip_prefix("unknown field `") {
            let field = rest.split('`').next().unwrap_or_default();
            let key = if path == "." || path.is_empty() || path.ends_with(field) {
                if path == "." || path.is_empty() {
                    field.to_owned()
                } else {
                    path
                }
            } else {
                format!("{path}.{field}")
            };
            return Error::new(
                RegistryCode::ConfigUnknownKey,
                format!("`{key}` is not a configuration key"),
            )
            .with_detail(serde_json::json!({ "key": key }));
        }
        invalid(if path == "." { "" } else { &path }, message)
    })
}

/// Reads and checks a config file.
pub fn load(path: &Path) -> Result<Config, Error> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| invalid("", format!("cannot read {}: {e}", path.display())))?;
    parse(&text)
}

impl Config {
    /// The blob directory.
    pub fn blob_dir(&self) -> PathBuf {
        self.blobs
            .path
            .clone()
            .unwrap_or_else(|| self.data.dir.join("blobs"))
    }

    /// The S3 options of `[blobs.s3]` (checked by [`Config::check`]).
    pub fn s3_options(&self) -> Option<registry_blob::S3Options> {
        let s3 = self.blobs.s3.as_ref()?;
        Some(registry_blob::S3Options {
            bucket: s3.bucket.clone(),
            prefix: s3.prefix.clone(),
            endpoint: s3.endpoint.clone(),
            region: s3.region.clone(),
            path_style: s3.path_style,
            credentials: if s3.credentials == "instance" {
                registry_blob::S3Credentials::Instance
            } else {
                registry_blob::S3Credentials::Env
            },
        })
    }

    /// Cross-key rules (AD-42). `embeddable` names the adapters this binary
    /// can run in process.
    pub fn check(&self, embeddable: &[&str]) -> Result<(), Error> {
        self.server
            .listen
            .parse::<std::net::SocketAddr>()
            .map_err(|_| invalid("server.listen", "not an address like 127.0.0.1:8470"))?;
        if self.server.roles.is_empty() {
            return Err(invalid("server.roles", "at least one role"));
        }
        for (key, d) in [
            ("jobs.lease_ttl", self.jobs.lease_ttl),
            ("jobs.poll_interval", self.jobs.poll_interval),
            ("jobs.backoff_base", self.jobs.backoff_base),
            ("jobs.backoff_max", self.jobs.backoff_max),
            ("scheduler.lease_ttl", self.scheduler.lease_ttl),
            ("scheduler.renew_every", self.scheduler.renew_every),
            ("scheduler.tick", self.scheduler.tick),
            ("events.follow_interval", self.events.follow_interval),
            ("first_fetch.retry_after", self.first_fetch.retry_after),
            (
                "pypi.proxy.metadata_refresh",
                self.pypi.proxy.metadata_refresh,
            ),
            ("pypi.proxy.sync", self.pypi.proxy.sync),
            (
                "julia.proxy.metadata_refresh",
                self.julia.proxy.metadata_refresh,
            ),
            ("julia.proxy.sync", self.julia.proxy.sync),
            (
                "cran.proxy.metadata_refresh",
                self.cran.proxy.metadata_refresh,
            ),
            ("cran.proxy.sync", self.cran.proxy.sync),
        ] {
            if d.0.is_zero() {
                return Err(invalid(key, "must be longer than 0"));
            }
        }
        // A trust root that does not load stops the start (story 7.2).
        self.attestations.load()?;
        self.build.parsed()?;
        if self.limits.max_upload.0 == 0 {
            return Err(invalid("limits.max_upload", "must be larger than 0B"));
        }
        let most = registry_repo::proxy::MAX_INDEX_TIMEOUT;
        if !(Duration::from_secs(1)..=most).contains(&self.proxy.index_timeout.0) {
            return Err(invalid(
                "proxy.index_timeout",
                "must be from 1 second to 30 minutes",
            ));
        }
        if self.proxy.max_index.0 == 0 {
            return Err(invalid("proxy.max_index", "must be larger than 0B"));
        }
        if self.limits.max_parsed_doc.0 == 0 {
            return Err(invalid("limits.max_parsed_doc", "must be larger than 0B"));
        }
        if self.limits.max_upstream_files == 0 {
            return Err(invalid("limits.max_upstream_files", "at least 1"));
        }
        if self.limits.max_package_doc.0 == 0 {
            return Err(invalid("limits.max_package_doc", "must be larger than 0B"));
        }
        if self.limits.max_concurrent_uploads == 0 {
            return Err(invalid("limits.max_concurrent_uploads", "at least 1"));
        }
        for (key, size) in [
            ("limits.max_audit_body", self.limits.max_audit_body),
            ("limits.max_audit_decoded", self.limits.max_audit_decoded),
        ] {
            if size.0 == 0 {
                return Err(invalid(key, "must be larger than 0B"));
            }
        }
        for (key, n) in [
            ("limits.max_audit_versions", self.limits.max_audit_versions),
            (
                "limits.max_concurrent_audits",
                self.limits.max_concurrent_audits,
            ),
        ] {
            if n == 0 {
                return Err(invalid(key, "at least 1"));
            }
        }
        if self.limits.audit_timeout.0.is_zero() {
            return Err(invalid("limits.audit_timeout", "must be longer than 0"));
        }
        if self.rescan.max_rate == 0 {
            return Err(invalid("rescan.max_rate", "at least 1"));
        }
        if self.rescan.page_size == 0 {
            return Err(invalid("rescan.page_size", "at least 1"));
        }
        for (key, n) in [
            (
                "gate_audit.max_window_days",
                self.gate_audit.max_window_days,
            ),
            ("gate_audit.max_rows", self.gate_audit.max_rows),
            ("gate_audit.max_detail", self.gate_audit.max_detail),
            (
                "gate_audit.evidence_max_rows",
                self.gate_audit.evidence_max_rows,
            ),
        ] {
            if n == 0 {
                return Err(invalid(key, "at least 1"));
            }
        }
        if self
            .extensions
            .pool
            .as_ref()
            .is_some_and(|p| p.threads == 0)
        {
            return Err(invalid("extensions.pool.threads", "at least 1"));
        }
        for (name, t) in &self.extensions.repo_types {
            t.ext_limits().map_err(|problem| {
                invalid(&format!("extensions.repo_types.{name}.limits"), &problem)
            })?;
        }
        if self.scheduler.view_cache_idle.0 < Duration::from_secs(2 * 3600) {
            return Err(invalid(
                "scheduler.view_cache_idle",
                "at least 2h (hits refresh a doc's use hourly)",
            ));
        }
        if self.scheduler.renew_every.0 >= self.scheduler.lease_ttl.0 {
            return Err(invalid(
                "scheduler.renew_every",
                "must be shorter than scheduler.lease_ttl",
            ));
        }
        if self.jobs.long_poll_max.0 > Duration::from_secs(30) {
            return Err(invalid("jobs.long_poll_max", "at most 30s"));
        }
        if self.store.backend == StoreBackend::Postgres {
            match (&self.store.url_file, &self.store.url_env) {
                (Some(_), None) | (None, Some(_)) => {}
                _ => {
                    return Err(invalid(
                        "store.url_file",
                        "exactly one of store.url_file and store.url_env with backend = \"postgres\"",
                    ));
                }
            }
            if self.bootstrap.admin_token_file.is_none() {
                return Err(invalid(
                    "bootstrap.admin_token_file",
                    "required with backend = \"postgres\"",
                ));
            }
            if self.blob_urls.keys.is_empty() {
                return Err(invalid(
                    "blob_urls.keys",
                    "required with backend = \"postgres\"",
                ));
            }
        }
        if self.blobs.backend == BlobBackend::S3 {
            let Some(s3) = &self.blobs.s3 else {
                return Err(invalid(
                    "blobs.s3.bucket",
                    "required with blobs.backend = \"s3\"",
                ));
            };
            if s3.bucket.trim().is_empty() {
                return Err(invalid("blobs.s3.bucket", "must not be empty"));
            }
            if s3.region.trim().is_empty() {
                return Err(invalid("blobs.s3.region", "must not be empty"));
            }
            if !matches!(s3.credentials.as_str(), "env" | "instance") {
                return Err(invalid(
                    "blobs.s3.credentials",
                    "one of \"env\" (AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY) or \"instance\"",
                ));
            }
            if let Some(e) = &s3.endpoint
                && !(e.starts_with("http://") || e.starts_with("https://"))
            {
                return Err(invalid("blobs.s3.endpoint", "an http:// or https:// URL"));
            }
        }
        for (key, max) in [
            (
                "auth.tokens.personal_max_ttl",
                self.auth.tokens.personal_max_ttl,
            ),
            (
                "auth.tokens.julia_refresh_max_ttl",
                self.auth.tokens.julia_refresh_max_ttl,
            ),
        ] {
            if max.is_some_and(|d| d.0 < Duration::from_secs(60)) {
                // expires_in counts in minutes at least; a shorter maximum
                // would issue every default token already expired.
                return Err(invalid(key, "at least 1m (or absent for no maximum)"));
            }
        }
        if self.auth.tokens.expired_retention.0 < Duration::from_secs(3600) {
            // An expired token is still shown (and audited by id) for a
            // while: never swept the moment it expires.
            return Err(invalid("auth.tokens.expired_retention", "at least 1h"));
        }
        let f = &self.auth.federation;
        if f.ci_max_ttl.0 < Duration::from_secs(60) || f.ci_max_ttl.0 > Duration::from_secs(15 * 60)
        {
            // The PRD bounds trusted-publishing tokens at 15 minutes.
            return Err(invalid("auth.federation.ci_max_ttl", "from 1m to 15m"));
        }
        if f.hub_max_ttl.0 < Duration::from_secs(60) {
            return Err(invalid("auth.federation.hub_max_ttl", "at least 1m"));
        }
        if f.fetch_timeout.0.is_zero() || f.fetch_timeout.0 > Duration::from_secs(60) {
            return Err(invalid(
                "auth.federation.fetch_timeout",
                "longer than 0, at most 60s",
            ));
        }
        if f.algorithms.is_empty() {
            return Err(invalid(
                "auth.federation.algorithms",
                "at least one algorithm",
            ));
        }
        if let Some(a) = f
            .algorithms
            .iter()
            .find(|a| !FEDERATION_ALGORITHMS.contains(&a.as_str()))
        {
            return Err(invalid(
                "auth.federation.algorithms",
                format!("`{a}` is not one of {}", FEDERATION_ALGORITHMS.join(", ")),
            ));
        }
        if f.exchange_rate == 0 {
            return Err(invalid("auth.federation.exchange_rate", "at least 1"));
        }
        for (i, t) in f.issuers.iter().enumerate() {
            let key = format!("auth.federation.issuers[{i}]");
            if !openseat_oidc::acceptable_url(&t.issuer) || t.issuer.len() > 512 {
                return Err(invalid(
                    &format!("{key}.issuer"),
                    "an https:// URL (http:// only on a loopback host)",
                ));
            }
            if f.issuers[..i].iter().any(|o| o.issuer == t.issuer) {
                return Err(invalid(&format!("{key}.issuer"), "listed twice"));
            }
            let claim_ok = |c: &String| {
                !c.is_empty()
                    && c.len() <= 64
                    && c.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
            };
            if t.subject_claims.is_empty() || !t.subject_claims.iter().all(claim_ok) {
                return Err(invalid(
                    &format!("{key}.subject_claims"),
                    "one or more claim names",
                ));
            }
        }
        if let Some(o) = &self.auth.oidc {
            if !openseat_oidc::acceptable_url(&o.issuer) {
                return Err(invalid(
                    "auth.oidc.issuer",
                    "an https:// URL (http:// only on a loopback host)",
                ));
            }
            if o.client_id.trim().is_empty() {
                return Err(invalid("auth.oidc.client_id", "must not be empty"));
            }
            if o.login_claim.is_empty() {
                return Err(invalid("auth.oidc.login_claim", "must not be empty"));
            }
            if o.group_claim.is_empty() {
                return Err(invalid("auth.oidc.group_claim", "must not be empty"));
            }
            if o.session_ttl.0 < Duration::from_secs(60) {
                return Err(invalid("auth.oidc.session_ttl", "at least 1m"));
            }
            if o.login_ttl.0.is_zero() || o.login_ttl.0 > MAX_LOGIN_TTL {
                // Short: pending sign-ins are capped (story 2.2 review F10).
                return Err(invalid("auth.oidc.login_ttl", "longer than 0, at most 15m"));
            }
            for r in &o.roles {
                let role = registry_auth::Role::parse(&r.role).ok_or_else(|| {
                    invalid(
                        "auth.oidc.roles.role",
                        format!("`{}` is not a role", r.role),
                    )
                })?;
                let on = registry_auth::Resource::parse(&r.resource).ok_or_else(|| {
                    invalid(
                        "auth.oidc.roles.resource",
                        format!("`{}` is not a resource", r.resource),
                    )
                })?;
                role.expand(&on).map_err(|e| {
                    invalid(
                        "auth.oidc.roles.resource",
                        format!("{} on {}: {}", r.role, r.resource, e.message),
                    )
                })?;
            }
        }
        let dl = &self.download_log;
        if dl.max_batch == 0 {
            return Err(invalid("download_log.max_batch", "at least 1"));
        }
        if dl.commit_window.0 > Duration::from_secs(1) {
            return Err(invalid(
                "download_log.commit_window",
                "at most 1s (the AD-19 budget is 50ms)",
            ));
        }
        if dl.client_max.0 == 0 {
            return Err(invalid("download_log.client_max", "at least 1B"));
        }
        if let Some(bad) = dl.trust_forwarded.iter().find(|c| Cidr::parse(c).is_none()) {
            return Err(invalid(
                "download_log.trust_forwarded",
                format!("`{bad}` is not an address or a CIDR like 10.0.0.0/8"),
            ));
        }
        if self.blobs.staging_ttl.0 < Duration::from_secs(3600) {
            return Err(invalid(
                "blobs.staging_ttl",
                "at least 1h (a slow upload must not lose its staging object)",
            ));
        }
        for k in &self.blob_urls.keys {
            let ok = k.kid.len() > 1
                && k.kid.starts_with('k')
                && k.kid[1..].bytes().all(|b| b.is_ascii_digit());
            if !ok {
                return Err(invalid("blob_urls.keys.kid", "must match ^k[0-9]+$"));
            }
        }
        for (i, k) in self.blob_urls.keys.iter().enumerate() {
            if self.blob_urls.keys[..i].iter().any(|o| o.kid == k.kid) {
                return Err(invalid(
                    "blob_urls.keys.kid",
                    format!("{} is listed twice; each key needs a kid of its own", k.kid),
                ));
            }
        }
        for (name, s) in &self.scanners {
            let key = format!("scanners.{name}");
            if !well_formed(name, &[]) {
                return Err(invalid(
                    &key,
                    "an adapter name matches ^[a-z0-9][a-z0-9-]{0,62}$",
                ));
            }
            if s.embedded {
                if s.egress == Egress::Content {
                    return Err(invalid(
                        &format!("{key}.embedded"),
                        "only egress none or metadata adapters may run embedded",
                    ));
                }
                if !embeddable.contains(&name.as_str()) {
                    return Err(invalid(
                        &format!("{key}.embedded"),
                        "this binary has no embedded adapter of that name",
                    ));
                }
            }
            if s.media_types.is_empty() {
                return Err(invalid(
                    &format!("{key}.media_types"),
                    "at least one media type",
                ));
            }
            if s.timeout.0.is_zero() {
                return Err(invalid(&format!("{key}.timeout"), "must be longer than 0"));
            }
            match (s.egress, s.egress_hosts.is_empty()) {
                (Egress::Content, true) => {
                    return Err(invalid(
                        &format!("{key}.egress_hosts"),
                        "at least one host with egress = \"content\"",
                    ));
                }
                (Egress::None | Egress::Metadata, false) => {
                    return Err(invalid(
                        &format!("{key}.egress_hosts"),
                        "only with egress = \"content\"",
                    ));
                }
                _ => {}
            }
            if s.egress_hosts
                .iter()
                .any(|h| h.is_empty() || h.contains(['/', ' ', ':', '@']))
            {
                return Err(invalid(
                    &format!("{key}.egress_hosts"),
                    "host names like scanner.example.com",
                ));
            }
            if !well_formed(&s.pool, b"._") {
                return Err(invalid(
                    &format!("{key}.pool"),
                    "a pool name matches ^[a-z0-9][a-z0-9._-]{0,62}$",
                ));
            }
            if s.settings.is_some() && !s.embedded {
                return Err(invalid(
                    &format!("{key}.settings"),
                    "only an embedded adapter reads settings; an external one takes its own flags",
                ));
            }
        }
        Ok(())
    }

    /// The effective config as TOML, for `check`. The file holds no
    /// secrets (AD-42), so nothing needs redacting beyond what it names.
    pub fn effective_toml(&self) -> String {
        toml::to_string(self).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Story 7.2 (owner decision D1, D5): attestations are a preview that is
    /// on unless turned off; the trust root's age counts from the embedded
    /// pin date, or from a replacement file's modification time.
    #[test]
    fn attestations_default_on_and_the_roots_pin_date() {
        let c = parse("").unwrap();
        assert!(c.attestations.enabled);
        assert_eq!(
            c.attestations.pinned_at(),
            openseat_sigstore::root::PUBLIC_GOOD_PINNED_AT
        );
        let off = parse("[attestations]\nenabled = false\n").unwrap();
        assert!(!off.attestations.enabled);
        let f = tempfile::NamedTempFile::new().unwrap();
        let file = AttestationsCfg {
            enabled: true,
            trusted_root: Some(f.path().to_path_buf()),
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!((now - file.pinned_at()).abs() < 60, "{}", file.pinned_at());
    }

    /// E07 story 7.1 crit 6: without proxy timing keys, `check` prints
    /// the PyPI proxy's metadata refresh interval and sync cadence at their
    /// defaults; both are settable, never zero.
    #[test]
    fn pypi_proxy_timings_default_and_print() {
        let c = parse("").unwrap();
        assert_eq!(c.pypi.proxy.metadata_refresh, Dur::secs(600));
        assert_eq!(c.pypi.proxy.sync, Dur::secs(24 * 3600));
        let printed = c.effective_toml();
        assert!(
            printed.contains("[pypi.proxy]\nmetadata_refresh = \"10m\"\nsync = \"24h\""),
            "{printed}"
        );
        let set = parse("[pypi.proxy]\nmetadata_refresh = \"5m\"\nsync = \"6h\"\n").unwrap();
        assert_eq!(set.pypi.proxy.metadata_refresh, Dur::secs(300));
        assert_eq!(set.pypi.proxy.sync, Dur::secs(6 * 3600));
        assert!(set.check(&[]).is_ok());
        let zero = parse("[pypi.proxy]\nsync = \"0s\"\n").unwrap();
        assert_eq!(
            zero.check(&[]).unwrap_err().detail.unwrap()["key"],
            "pypi.proxy.sync"
        );
        assert_eq!(
            parse("[pypi.proxy]\nrefresh = \"5m\"\n").unwrap_err().code,
            RegistryCode::ConfigUnknownKey
        );
    }

    #[test]
    fn an_empty_file_is_every_default() {
        let c = parse("").unwrap();
        assert_eq!(c, Config::default());
        assert_eq!(c.server.listen, "127.0.0.1:8470");
        assert_eq!(c.server.roles, [Role::Serve, Role::Scheduler]);
        assert_eq!(c.limits.max_upload, Size(1 << 30));
        assert_eq!(c.proxy.max_index, Size(2 << 30));
        assert_eq!(c.proxy.index_timeout, Dur::secs(60));
        assert_eq!(c.limits.max_package_doc, Size(64 << 20));
        assert_eq!(c.limits.max_parsed_doc, Size(64 << 20));
        assert_eq!(c.limits.max_upstream_files, 200_000);
        assert_eq!(c.limits.max_concurrent_uploads, 4);
        // Story 8.3 code review F183: the audit limits as 8.3 shipped them.
        assert_eq!(c.limits.max_audit_body, Size(4 << 20));
        assert_eq!(c.limits.max_audit_decoded, Size(16 << 20));
        assert_eq!(c.limits.max_audit_versions, 10_000);
        assert_eq!(c.limits.max_concurrent_audits, 4);
        assert_eq!(c.limits.audit_timeout, Dur::secs(60));
        assert_eq!(
            c.limits.audit(),
            registry_repo::advisories::AuditLimits::default()
        );
        assert!(c.check(&[]).is_ok());
        assert_eq!(
            parse(&c.effective_toml()).unwrap(),
            c,
            "check prints a file that reads back"
        );
    }

    #[test]
    fn oidc_and_download_log_are_read_and_checked() {
        let c = parse(
            "[auth.oidc]\nissuer = \"https://idp.example\"\nclient_id = \"registry\"\nclient_secret_file = \"/run/secret\"\n[[auth.oidc.roles]]\ngroup = \"admins\"\nrole = \"admin\"\nresource = \"acme/*\"\n[download_log]\nanonymous = \"full\"\ntrust_forwarded = [\"10.0.0.0/8\"]\n",
        )
        .unwrap();
        let o = c.auth.oidc.as_ref().unwrap();
        assert_eq!(o.scopes, ["profile", "email", "groups"]);
        assert_eq!(o.login_claim, "preferred_username");
        assert!(o.create_users);
        assert_eq!(o.session_ttl, Dur::secs(12 * 3600));
        assert!(!c.signin.link_by_username, "off by default (OQ-46)");
        assert!(
            parse("[signin]\nlink_by_username = true\n")
                .unwrap()
                .signin
                .link_by_username
        );
        assert_eq!(
            parse("[signin]\nlink_by_login = true\n").unwrap_err().code,
            RegistryCode::ConfigUnknownKey
        );
        assert_eq!(c.download_log.anonymous, AnonymousLog::Full);
        assert_eq!(c.download_log.commit_window, Dur(Duration::from_millis(20)));
        assert!(c.check(&[]).is_ok());
        assert_eq!(parse(&c.effective_toml()).unwrap(), c);
        for (text, key) in [
            (
                "[auth.oidc]\nissuer = \"http://idp.example\"\nclient_id = \"r\"\nclient_secret_file = \"/s\"\n",
                "auth.oidc.issuer",
            ),
            (
                "[auth.oidc]\nissuer = \"https://idp.example\"\nclient_id = \"r\"\nclient_secret_file = \"/s\"\n[[auth.oidc.roles]]\ngroup = \"g\"\nrole = \"reader\"\nresource = \"acme/internal/pkg*\"\n",
                "auth.oidc.roles.resource",
            ),
            (
                "[auth.oidc]\nissuer = \"https://idp.example\"\nclient_id = \"r\"\nclient_secret_file = \"/s\"\n[[auth.oidc.roles]]\ngroup = \"g\"\nrole = \"owner\"\nresource = \"*\"\n",
                "auth.oidc.roles.role",
            ),
            (
                "[download_log]\ntrust_forwarded = [\"10.0.0.0/33\"]\n",
                "download_log.trust_forwarded",
            ),
            ("[download_log]\nmax_batch = 0\n", "download_log.max_batch"),
            (
                "[auth.oidc]\nissuer = \"https://idp.example\"\nclient_id = \"r\"\nclient_secret_file = \"/s\"\nlogin_claim = \"\"\n",
                "auth.oidc.login_claim",
            ),
            (
                "[auth.oidc]\nissuer = \"https://idp.example\"\nclient_id = \"r\"\nclient_secret_file = \"/s\"\ngroup_claim = \"\"\n",
                "auth.oidc.group_claim",
            ),
            (
                "[auth.oidc]\nissuer = \"https://idp.example\"\nclient_id = \"r\"\nclient_secret_file = \"/s\"\nlogin_ttl = \"16m\"\n",
                "auth.oidc.login_ttl",
            ),
        ] {
            let e = parse(text).unwrap().check(&[]).unwrap_err();
            assert_eq!(e.detail.unwrap()["key"], key, "{text}");
        }
        assert_eq!(
            parse("[auth.oidc]\nissuer = \"https://i\"\nclient_id = \"r\"\n")
                .unwrap_err()
                .code,
            RegistryCode::ConfigInvalid,
            "client_secret_file is required"
        );
    }

    #[test]
    fn cidrs_match_addresses() {
        let c = Cidr::parse("10.1.0.0/16").unwrap();
        assert!(c.contains("10.1.200.3".parse().unwrap()));
        assert!(c.contains("::ffff:10.1.0.9".parse().unwrap()));
        assert!(!c.contains("10.2.0.1".parse().unwrap()));
        let one = Cidr::parse("127.0.0.1").unwrap();
        assert!(one.contains("127.0.0.1".parse().unwrap()));
        assert!(!one.contains("127.0.0.2".parse().unwrap()));
        assert!(
            Cidr::parse("fd00::/8")
                .unwrap()
                .contains("fd12::1".parse().unwrap())
        );
        assert!(Cidr::parse("10.0.0.0/33").is_none());
        assert!(Cidr::parse("nope").is_none());
        // Prefixes that end inside an octet.
        let twelve = Cidr::parse("10.16.0.0/12").unwrap();
        assert!(twelve.contains("10.16.0.0".parse().unwrap()));
        assert!(twelve.contains("10.31.255.255".parse().unwrap()));
        assert!(!twelve.contains("10.32.0.0".parse().unwrap()));
        assert!(!twelve.contains("10.15.255.255".parse().unwrap()));
        let twenty = Cidr::parse("192.168.16.0/20").unwrap();
        assert!(twenty.contains("192.168.31.1".parse().unwrap()));
        assert!(!twenty.contains("192.168.32.1".parse().unwrap()));
        let seven = Cidr::parse("fc00::/7").unwrap();
        assert!(seven.contains("fc00::1".parse().unwrap()));
        assert!(seven.contains("fdff::1".parse().unwrap()));
        assert!(!seven.contains("fe00::1".parse().unwrap()));
        assert!(
            Cidr::parse("10.0.0.0/0")
                .unwrap()
                .contains("8.8.8.8".parse().unwrap())
        );
        // An IPv4-mapped network is the IPv4 one.
        let mapped = Cidr::parse("::ffff:10.0.0.0/104").unwrap();
        assert_eq!(mapped, Cidr::parse("10.0.0.0/8").unwrap());
        assert!(mapped.contains("10.2.3.4".parse().unwrap()));
        assert!(mapped.contains("::ffff:10.2.3.4".parse().unwrap()));
    }

    #[test]
    fn unknown_keys_are_named() {
        let e = parse("[server]\ncolour = \"blue\"\n").unwrap_err();
        assert_eq!(e.code, RegistryCode::ConfigUnknownKey);
        assert_eq!(e.detail.unwrap()["key"], "server.colour");
        let e = parse("colour = 1\n").unwrap_err();
        assert_eq!(e.detail.unwrap()["key"], "colour");
        let e = parse("[scanners.stub]\nrequired = true\nmedia_types = [\"x\"]\nsurprise = 1\n")
            .unwrap_err();
        assert_eq!(e.code, RegistryCode::ConfigUnknownKey);
        assert_eq!(e.detail.unwrap()["key"], "scanners.stub.surprise");
    }

    #[test]
    fn values_are_checked() {
        let e = parse("[jobs]\nlease_ttl = \"forever\"\n").unwrap_err();
        assert_eq!(e.code, RegistryCode::ConfigInvalid);
        assert_eq!(e.detail.unwrap()["key"], "jobs.lease_ttl");
        let c = parse("[jobs]\nlease_ttl = \"90s\"\npoll_interval = \"100ms\"\n[limits]\nmax_upload = \"5MiB\"\n").unwrap();
        assert_eq!(c.jobs.lease_ttl, Dur(Duration::from_secs(90)));
        assert_eq!(c.limits.max_upload, Size(5 << 20));
        let pg = parse("[store]\nbackend = \"postgres\"\nurl_env = \"DB\"\n").unwrap();
        assert_eq!(
            pg.check(&[]).unwrap_err().detail.unwrap()["key"],
            "bootstrap.admin_token_file"
        );
        let emb = parse("[scanners.stub]\nrequired = true\nmedia_types = [\"x\"]\nembedded = true\negress = \"none\"\n").unwrap();
        assert!(emb.check(&["stub"]).is_ok());
        assert_eq!(
            emb.check(&[]).unwrap_err().code,
            RegistryCode::ConfigInvalid
        );
        let twice = parse(
            "[[blob_urls.keys]]\nkid = \"k1\"\nfile = \"/a\"\n[[blob_urls.keys]]\nkid = \"k1\"\nfile = \"/b\"\n",
        )
        .unwrap();
        assert_eq!(
            twice.check(&[]).unwrap_err().detail.unwrap()["key"],
            "blob_urls.keys.kid",
            "a kid listed twice"
        );
    }

    fn refused_key(text: &str) -> String {
        let c = parse(text).unwrap();
        let e = c.check(&["stub"]).unwrap_err();
        assert_eq!(e.code, RegistryCode::ConfigInvalid, "{text}");
        e.detail.unwrap()["key"].as_str().unwrap().to_owned()
    }

    /// Story 6.2 review F237, F238.
    #[test]
    fn a_budget_that_rounds_to_nothing_and_an_empty_ranking_are_refused() {
        assert_eq!(
            refused_key("[build]\ndaily_cpu_hours = 0.0000001\n"),
            "build.daily_cpu_hours"
        );
        assert_eq!(refused_key("[build]\nranked_top = 0\n"), "build.ranked_top");
        let c = parse("[build]\nranked_top = 0\npolicy = [\"hosted\"]\n").unwrap();
        assert!(c.check(&["stub"]).is_ok(), "no ranked tier: any N");
    }

    /// Story 6.5 (R5; tests 21 and 22): `sweep` needs a daily budget, so a
    /// sweep of all of CRAN is never one word away, and its files a day are
    /// bounded.
    #[test]
    fn the_full_sweep_needs_a_daily_budget_and_a_bound() {
        assert_eq!(
            refused_key("[build]\npolicy = [\"hosted\", \"sweep\"]\n"),
            "build.daily_cpu_hours"
        );
        for bad in ["0", "10001"] {
            assert_eq!(
                refused_key(&format!("[build]\nsweep_prefetch = {bad}\n")),
                "build.sweep_prefetch"
            );
        }
        let b = parse(
            "[build]\npolicy = [\"hosted\", \"sweep\"]\ndaily_cpu_hours = 8\nsweep_prefetch = 10000\n",
        )
        .unwrap()
        .build
        .parsed()
        .unwrap();
        assert!(b.policy.contains(&registry_build::Tier::Sweep));
        assert_eq!(b.sweep_prefetch, 10_000);
        let d = BuildCfg::default().parsed().unwrap();
        assert!(
            !d.policy.contains(&registry_build::Tier::Sweep),
            "never on by default"
        );
        assert_eq!(d.sweep_prefetch, 1_000);
        assert_eq!(
            refused_key("[build]\npolicy = [\"all\"]\n"),
            "build.policy[0]"
        );
    }

    /// Story 6.3 review F421: the ranked tier's prefetch bound and its
    /// ranking source are checked; the defaults keep story 6.2's rule.
    #[test]
    fn the_ranked_prefetch_and_source_are_checked() {
        for bad in ["0", "10001"] {
            assert_eq!(
                refused_key(&format!("[build]\nranked_prefetch = {bad}\n")),
                "build.ranked_prefetch"
            );
        }
        assert_eq!(
            refused_key("[build]\nranked_source = \"snapshot\"\n"),
            "build.ranked_source"
        );
        let b = parse("[build]\nranked_prefetch = 5000\nranked_source = \"top_list\"\n")
            .unwrap()
            .build
            .parsed()
            .unwrap();
        assert_eq!(b.ranked_prefetch, 5_000);
        assert_eq!(b.ranked_source, registry_build::RankedSource::TopList);
        let d = BuildCfg::default().parsed().unwrap();
        assert_eq!(d.ranked_prefetch, 100);
        // Story 6.4: the import bound.
        assert_eq!(d.import_max, 1000);
        for bad in ["0", "100001"] {
            assert_eq!(
                refused_key(&format!("[build]\nimport_max = {bad}\n")),
                "build.import_max"
            );
        }
        assert_eq!(d.import_stall, Duration::from_secs(60));
        for bad in ["\"0s\"", "\"2h\""] {
            assert_eq!(
                refused_key(&format!("[build]\nimport_stall = {bad}\n")),
                "build.import_stall"
            );
        }
        assert_eq!(d.ranked_source, registry_build::RankedSource::Auto);
        assert!(!d.r_releases_configured);
    }

    #[test]
    fn zero_timers_and_limits_are_refused() {
        for key in [
            "jobs.lease_ttl",
            "jobs.poll_interval",
            "jobs.backoff_base",
            "jobs.backoff_max",
            "scheduler.lease_ttl",
            "scheduler.tick",
            "events.follow_interval",
        ] {
            let (table, field) = key.split_once('.').unwrap();
            let mut text = format!("[{table}]\n{field} = \"0s\"\n");
            if key == "scheduler.lease_ttl" {
                // renew_every must stay shorter; make it fail on zero first.
                text = "[scheduler]\nlease_ttl = \"0s\"\nrenew_every = \"1s\"\n".to_owned();
            }
            assert_eq!(refused_key(&text), key);
        }
        assert_eq!(
            refused_key("[scheduler]\nrenew_every = \"0ms\"\n"),
            "scheduler.renew_every"
        );
        for field in ["metadata_refresh", "sync"] {
            assert_eq!(
                refused_key(&format!("[cran.proxy]\n{field} = \"0s\"\n")),
                format!("cran.proxy.{field}")
            );
        }
        assert_eq!(
            refused_key("[proxy]\nmax_index = \"0B\"\n"),
            "proxy.max_index"
        );
        for refused in ["0s", "31m"] {
            assert_eq!(
                refused_key(&format!("[proxy]\nindex_timeout = \"{refused}\"\n")),
                "proxy.index_timeout"
            );
        }
        assert_eq!(
            refused_key("[limits]\nmax_upstream_files = 0\n"),
            "limits.max_upstream_files"
        );
        assert_eq!(
            refused_key("[limits]\nmax_upload = \"0B\"\n"),
            "limits.max_upload",
        );
        assert_eq!(
            refused_key("[limits]\nmax_package_doc = \"0B\"\n"),
            "limits.max_package_doc"
        );
        assert_eq!(
            refused_key("[limits]\nmax_concurrent_uploads = 0\n"),
            "limits.max_concurrent_uploads"
        );
        for (line, key) in [
            ("max_audit_body = \"0B\"", "limits.max_audit_body"),
            ("max_audit_decoded = \"0B\"", "limits.max_audit_decoded"),
            ("max_audit_versions = 0", "limits.max_audit_versions"),
            ("max_concurrent_audits = 0", "limits.max_concurrent_audits"),
            ("audit_timeout = \"0s\"", "limits.audit_timeout"),
        ] {
            assert_eq!(refused_key(&format!("[limits]\n{line}\n")), key);
        }
        let raised = parse(
            "[limits]\nmax_audit_body = \"64MiB\"\nmax_audit_decoded = \"256MiB\"\nmax_audit_versions = 100000\n",
        )
        .unwrap();
        assert_eq!(
            raised.limits.audit(),
            registry_repo::advisories::AuditLimits {
                max_body: 64 << 20,
                max_decoded: 256 << 20,
                max_versions: 100_000,
            }
        );
        assert_eq!(
            refused_key(
                "[scanners.stub]\nrequired = true\nmedia_types = [\"x\"]\ntimeout = \"0s\"\n"
            ),
            "scanners.stub.timeout"
        );
        let ok = parse("[limits]\nmax_concurrent_uploads = 1\n").unwrap();
        assert!(ok.check(&[]).is_ok());
    }

    #[test]
    fn the_scheduler_renews_before_its_lease_runs_out() {
        for (renew, ttl) in [("15s", "15s"), ("20s", "15s")] {
            let text = format!("[scheduler]\nrenew_every = \"{renew}\"\nlease_ttl = \"{ttl}\"\n");
            assert_eq!(refused_key(&text), "scheduler.renew_every", "{text}");
        }
        let ok = parse("[scheduler]\nrenew_every = \"14s\"\nlease_ttl = \"15s\"\n").unwrap();
        assert!(ok.check(&[]).is_ok());
    }
    /// Story 2.1: a personal token maximum shorter than a minute is
    /// refused (every default token would be born expired).
    #[test]
    fn the_personal_token_maximum_is_at_least_a_minute() {
        for short in ["0s", "59s", "500ms"] {
            assert_eq!(
                refused_key(&format!("[auth.tokens]\npersonal_max_ttl = \"{short}\"\n")),
                "auth.tokens.personal_max_ttl",
                "{short}"
            );
        }
        let ok = parse("[auth.tokens]\npersonal_max_ttl = \"1m\"\n").unwrap();
        assert!(ok.check(&[]).is_ok());
        // Code review 9.1 F152: the julia_refresh maximum likewise.
        assert_eq!(
            refused_key("[auth.tokens]\njulia_refresh_max_ttl = \"30s\"\n"),
            "auth.tokens.julia_refresh_max_ttl"
        );
        let ok = parse("[auth.tokens]\njulia_refresh_max_ttl = \"720h\"\n").unwrap();
        assert!(ok.check(&[]).is_ok());
    }

    /// Gap G3 (story 2.3): `[auth.federation]` keeps CI tokens within 15
    /// minutes and subject tokens off `none` and HMAC algorithms.
    #[test]
    fn federation_settings_are_bounded() {
        let d = parse("").unwrap().auth.federation;
        assert_eq!(d, FederationCfg::default());
        assert_eq!(
            (
                d.ci_max_ttl.0,
                d.hub_max_ttl.0,
                d.fetch_timeout.0,
                d.jwks_min_refresh.0
            ),
            (
                Duration::from_secs(900),
                Duration::from_secs(3600),
                Duration::from_secs(5),
                Duration::from_secs(60)
            )
        );
        assert_eq!(
            (d.algorithms.as_slice(), d.exchange_rate),
            (&["RS256".to_owned(), "ES256".to_owned()][..], 60)
        );
        assert!(
            parse("[auth.federation]\n")
                .unwrap()
                .check(&["stub"])
                .is_ok()
        );
        for (line, key) in [
            ("ci_max_ttl = \"16m\"", "auth.federation.ci_max_ttl"),
            ("ci_max_ttl = \"59s\"", "auth.federation.ci_max_ttl"),
            ("hub_max_ttl = \"30s\"", "auth.federation.hub_max_ttl"),
            ("fetch_timeout = \"0s\"", "auth.federation.fetch_timeout"),
            ("fetch_timeout = \"61s\"", "auth.federation.fetch_timeout"),
            ("algorithms = []", "auth.federation.algorithms"),
            ("algorithms = [\"HS256\"]", "auth.federation.algorithms"),
            ("algorithms = [\"none\"]", "auth.federation.algorithms"),
            (
                "algorithms = [\"ES256\", \"HS512\"]",
                "auth.federation.algorithms",
            ),
            ("exchange_rate = 0", "auth.federation.exchange_rate"),
        ] {
            assert_eq!(
                refused_key(&format!("[auth.federation]\n{line}\n")),
                key,
                "{line}"
            );
        }
        // Review F6: GitHub Actions is trusted by default; a list replaces it.
        assert_eq!(d.issuers.len(), 1);
        assert_eq!(
            d.issuers[0].issuer,
            "https://token.actions.githubusercontent.com"
        );
        assert!(
            d.issuers[0]
                .subject_claims
                .contains(&"repository".to_owned())
        );
        for (entry, key) in [
            (
                "issuer = \"ftp://x\"\nsubject_claims = [\"sub\"]",
                "auth.federation.issuers[0].issuer",
            ),
            (
                "issuer = \"https://ci.example\"\nsubject_claims = []",
                "auth.federation.issuers[0].subject_claims",
            ),
            (
                "issuer = \"https://ci.example\"\nsubject_claims = [\"a b\"]",
                "auth.federation.issuers[0].subject_claims",
            ),
        ] {
            assert_eq!(
                refused_key(&format!("[[auth.federation.issuers]]\n{entry}\n")),
                key,
                "{entry}"
            );
        }
        let twice = "[[auth.federation.issuers]]\nissuer = \"https://ci.example\"\nsubject_claims = [\"sub\"]\n";
        assert_eq!(
            refused_key(&format!("{twice}{twice}")),
            "auth.federation.issuers[1].issuer"
        );
        let own = parse(twice).unwrap();
        assert!(own.check(&["stub"]).is_ok());
        assert_eq!(own.auth.federation.issuers.len(), 1, "replaces the default");
        let ok =
            parse("[auth.federation]\nci_max_ttl = \"15m\"\nalgorithms = [\"PS256\"]\n").unwrap();
        assert!(ok.check(&["stub"]).is_ok());
    }

    /// Story 1.4: S3 blobs are configured by `[blobs.s3]`; the bucket is
    /// required and credentials are never inline.
    #[test]
    fn s3_blobs_need_a_bucket() {
        assert_eq!(
            refused_key("[blobs]\nbackend = \"s3\"\n"),
            "blobs.s3.bucket"
        );
        assert_eq!(
            refused_key("[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \" \"\n"),
            "blobs.s3.bucket"
        );
        assert_eq!(
            refused_key(
                "[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\ncredentials = \"inline\"\n"
            ),
            "blobs.s3.credentials"
        );
        assert_eq!(
            refused_key(
                "[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\nendpoint = \"minio:9000\"\n"
            ),
            "blobs.s3.endpoint"
        );
        let e =
            parse("[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\nsecret_key = \"x\"\n")
                .unwrap_err();
        assert_eq!(e.code, RegistryCode::ConfigUnknownKey);
        let ok = parse(
            "[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\nprefix = \"reg\"\nendpoint = \"http://127.0.0.1:8333\"\npath_style = true\n",
        )
        .unwrap();
        assert!(ok.check(&[]).is_ok());
        let o = ok.s3_options().unwrap();
        assert_eq!(
            (
                o.bucket.as_str(),
                o.prefix.as_str(),
                o.region.as_str(),
                o.path_style
            ),
            ("b", "reg", "us-east-1", true)
        );
        assert_eq!(o.credentials, registry_blob::S3Credentials::Env);
        let instance = parse(
            "[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\ncredentials = \"instance\"\n",
        )
        .unwrap();
        assert!(instance.check(&[]).is_ok());
        assert_eq!(
            instance.s3_options().unwrap().credentials,
            registry_blob::S3Credentials::Instance
        );
        assert_eq!(
            refused_key("[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\nregion = \"\"\n"),
            "blobs.s3.region"
        );
        assert_eq!(
            refused_key("[blobs]\nstaging_ttl = \"10m\"\n"),
            "blobs.staging_ttl"
        );
    }

    /// Story 3.1 crit 1 (AD-59): registrations take egress hosts only
    /// with `content`, need them with it, never embed `content`, and keep
    /// names and pools well formed; settings belong to embedded adapters.
    #[test]
    fn scanner_registrations_are_checked() {
        let reg =
            |extra: &str| format!("[scanners.x]\nrequired = false\nmedia_types = [\"m\"]\n{extra}");
        assert_eq!(
            refused_key(&reg("egress = \"content\"\n")),
            "scanners.x.egress_hosts"
        );
        assert_eq!(
            refused_key(&reg("egress_hosts = [\"a.example\"]\n")),
            "scanners.x.egress_hosts"
        );
        assert_eq!(
            refused_key(&reg(
                "egress = \"content\"\negress_hosts = [\"https://a\"]\n"
            )),
            "scanners.x.egress_hosts"
        );
        assert_eq!(
            refused_key(&reg("pool = \"Bad Pool\"\n")),
            "scanners.x.pool"
        );
        assert_eq!(
            refused_key(&reg("[scanners.x.settings]\ndb_dir = \"/x\"\n")),
            "scanners.x.settings"
        );
        assert_eq!(
            refused_key("[scanners.Bad]\nrequired = true\nmedia_types = [\"m\"]\n"),
            "scanners.Bad"
        );
        // Embedded content is refused naming `embedded`, hosts or not.
        assert_eq!(
            refused_key(
                "[scanners.stub]\nrequired = true\nmedia_types = [\"m\"]\nembedded = true\negress = \"content\"\negress_hosts = [\"a.example\"]\n"
            ),
            "scanners.stub.embedded"
        );
        let ok = parse(&reg(
            "egress = \"content\"\negress_hosts = [\"scanner.example\"]\npool = \"saas.scanners\"\ngroup = \"g\"\nrescan = false\n",
        ))
        .unwrap();
        assert!(ok.check(&["stub"]).is_ok());
        let x = &ok.scanners["x"];
        assert_eq!((x.pool.as_str(), x.rescan), ("saas.scanners", false));
        let d = parse(&reg("")).unwrap();
        assert_eq!(d.scanners["x"].pool, "scanners");
        assert!(d.scanners["x"].rescan);
        assert_eq!(d.scanners["x"].egress, Egress::Metadata);
        assert_eq!(
            parse(&d.effective_toml()).unwrap(),
            d,
            "check prints a file that reads back"
        );
    }

    /// Story 1.3 review F5: unused live view docs are evicted after a week
    /// by default; an idle time at or below the hourly hit refresh is
    /// refused.
    #[test]
    fn view_cache_eviction_waits_a_week_by_default() {
        let c = parse("").unwrap();
        assert_eq!(c.scheduler.view_cache_idle, Dur::secs(7 * 24 * 3600));
        for short in ["0s", "1h", "119m"] {
            let text = format!("[scheduler]\nview_cache_idle = \"{short}\"\n");
            assert_eq!(refused_key(&text), "scheduler.view_cache_idle", "{text}");
        }
        let ok = parse("[scheduler]\nview_cache_idle = \"2h\"\n").unwrap();
        assert!(ok.check(&[]).is_ok());
    }

    /// E06 story 6.5 (tests 1 and 3; section 6.1 rules 2, 7): the eight
    /// target names, `enabled`, a target's own cap and one digest per
    /// target and R minor.
    #[test]
    fn build_targets_are_checked() {
        let digest = |n: usize| format!("registry.invalid/fake-r@sha256:{n:064}");
        let entry = |name: &str, extra: &str, images: &[(&str, usize)]| {
            let images: Vec<String> = images
                .iter()
                .map(|(m, n)| format!("\"{m}\" = \"{}\"", digest(*n)))
                .collect();
            format!(
                "[[build.targets]]\nname = \"{name}\"\n{extra}\nimages = {{ {} }}\n",
                images.join(", ")
            )
        };
        let read = |text: &str| {
            let c: Config = toml::from_str(text).unwrap();
            c.build.parsed().map_err(|e| {
                assert_eq!(e.code, RegistryCode::ConfigInvalid);
                e.detail.unwrap()["key"].as_str().unwrap().to_owned()
            })
        };
        let all: String = registry_build::target::SUPPORTED
            .iter()
            .enumerate()
            .map(|(i, t)| entry(t, "", &[("4.5", 2 * i + 1), ("4.4", 2 * i + 2)]))
            .collect();
        let cfg = read(&all).unwrap();
        assert_eq!((cfg.targets.len(), cfg.scope().count()), (8, 16));
        assert_eq!(cfg.targets[0].max_concurrent, None);
        assert_eq!(
            read(&entry("debian-12-x86_64", "", &[("4.5", 1)])).unwrap_err(),
            "build.targets[0]"
        );

        // Story 6.5 crit 2: Bioconductor releases are built when switched
        // on, which leaves the rest as it is.
        assert!(!cfg.bioconductor);
        let mut bioc = read(&format!("[build]\nbioconductor = true\n{all}")).unwrap();
        assert!(bioc.bioconductor);
        bioc.bioconductor = false;
        assert_eq!(bioc, cfg);

        // Switched off: as absent, but still checked.
        let (a, b) = ("ubuntu-24.04-x86_64", "rhel-8-arm64");
        let off = read(&format!(
            "{}{}",
            entry(a, "max_concurrent = 2", &[("4.5", 1)]),
            entry(b, "enabled = false", &[("4.5", 2)])
        ))
        .unwrap();
        let absent = read(&entry(a, "max_concurrent = 2", &[("4.5", 1)])).unwrap();
        assert_eq!(off, absent);
        assert_eq!(off.targets[0].max_concurrent, Some(2));
        assert!(
            !read(&entry(a, "enabled = false", &[("4.5", 1)]))
                .unwrap()
                .builds()
        );
        assert_eq!(
            read(&entry(a, "max_concurrent = 0", &[("4.5", 1)])).unwrap_err(),
            "build.targets[0].max_concurrent"
        );
        assert_eq!(
            read(&format!(
                "{}{}",
                entry(a, "enabled = false", &[("4.5", 1)]),
                entry(a, "", &[("4.5", 2)])
            ))
            .unwrap_err(),
            "build.targets[1].name"
        );

        // One digest under two targets, or two R minors.
        for extra in ["", "enabled = false"] {
            assert_eq!(
                read(&format!(
                    "{}{}",
                    entry(a, "", &[("4.5", 1)]),
                    entry(b, extra, &[("4.5", 1)])
                ))
                .unwrap_err(),
                "build.targets[1].images.4.5"
            );
        }
        assert_eq!(
            read(&entry(a, "", &[("4.4", 1), ("4.5", 1)])).unwrap_err(),
            "build.targets[0].images.4.5"
        );
    }
}

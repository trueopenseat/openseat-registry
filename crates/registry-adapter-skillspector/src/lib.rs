//! The NVIDIA SkillSpector adapter (PRD OQ-10; arch-epic E03 AD-59, AD-71;
//! R10): the reference AI skill inspector. One binary serves two
//! registrations, because their egress differs (AD-59, one registration
//! per stage):
//!
//! - **static** (`skillspector-static`, egress `none`): `skillspector scan
//!   <skill> --no-llm`, pattern, AST, data-flow and YARA analysis only,
//!   run with every proxy variable pointing at a closed port;
//! - **semantic** (`skillspector-semantic`, egress `content(<model
//!   host>)`, or `none` with a local model): the same scan with the LLM
//!   stage on, against the model the operator configures for SkillSpector
//!   (`SKILLSPECTOR_PROVIDER`, `SKILLSPECTOR_MODEL` and the provider's
//!   credentials, in this process's environment, never the registry's).
//!   A run whose model was unavailable is a failed attempt: the semantic
//!   stage never answers with a static-only scan. Its report repeats the
//!   static analyses' issues, so its verdict holds the static findings too
//!   (same ids, `stage: semantic`): an exemption naming no adapter must
//!   name both stages' findings (story 3.4 review F34, decided 2026-12-04;
//!   keeping only the model's issues waits for a real-model run, E10).
//!
//! The registry decides who may see which bytes: a private repository's
//! skill reaches the semantic stage only with `scanning.content_opt_in`
//! (AD-60); this adapter never chooses. Findings are `ai-risk` (policy
//! holds them for review by default; a model's verdict never publishes or
//! quarantines by itself) unless SkillSpector names malware.

use openseat_archive::Go;
use registry_worker_kit::envelope::{Envelope, Finding, FindingKind, Report, Severity};
use registry_worker_kit::isolation::Isolation;
use registry_worker_kit::scan_worker::{Failure, Scan, Stage, run_tool, short_hash, truncate};
use registry_worker_kit::{BoxFuture, LeasedJob};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// This adapter's version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The SkillSpector release the adapter is built and tested against
/// (PyPI `skillspector`, Apache-2.0).
pub const PINNED_SKILLSPECTOR: &str = "2.13.7";

/// The media type of the raw report attached to each verdict.
pub const REPORT_MEDIA_TYPE: &str = "application/vnd.skillspector.report+json";

/// The agent skill archive media type it covers unless configured.
pub const DEFAULT_MEDIA_TYPE: &str = "application/vnd.openseat.agent.skill";

/// The agent plugin archive media type (E10 story 10.1, the bundled
/// `agent-plugin` type), also covered unless configured: a plugin is a
/// zip SkillSpector reads whole, its skills, commands and hooks included.
pub const PLUGIN_MEDIA_TYPE: &str = "application/vnd.openseat.agent.plugin";

/// The MCP server metadata media type (E10 story 10.2, the bundled `mcp`
/// type), also covered unless configured: a `server.json` SkillSpector
/// reads as a one-file directory (its descriptions are what an agent is
/// shown, so prompt injection there is a finding).
pub const MCP_MEDIA_TYPE: &str = "application/vnd.openseat.mcp.server+json";

/// The largest `server.json` the adapter copies for a scan (the `mcp`
/// type accepts 32 KiB).
const MAX_SERVER_JSON: u64 = 1 << 20;

/// A closed local port: the static stage's proxies (egress none).
pub const NO_NETWORK: &str = "http://127.0.0.1:9";

const MAX_OUTPUT: usize = 16 << 20;
/// Unpacking bounds: entries and bytes of a skill archive.
const MAX_ENTRIES: usize = 10_000;
const MAX_UNPACKED: u64 = 256 << 20;

/// Which analysis a registration runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageKind {
    Static,
    Semantic,
}

impl StageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StageKind::Static => "static",
            StageKind::Semantic => "semantic",
        }
    }
}

/// The adapter.
#[derive(Clone, Debug)]
pub struct SkillSpector {
    /// The `skillspector` command.
    pub tool: PathBuf,
    /// Registry media types it scans.
    pub media_types: BTreeSet<String>,
    /// Registration name → stage.
    pub stages: BTreeMap<String, StageKind>,
    /// The semantic stage's model (`SKILLSPECTOR_MODEL` for its runs).
    pub model: Option<String>,
    /// How the static stage is shut off from the network (review F12): a
    /// network namespace, or nothing but the proxy variables when the
    /// operator allowed it. The semantic stage is never put in a namespace
    /// (it would cut off a loopback model): the proxy variables and
    /// `NO_PROXY` hold it to loopback and its registration's hosts.
    pub isolation: Isolation,
}

/// The hosts a job's registration lets the semantic stage reach besides
/// loopback (story 3.4 review F15: the registry puts them in the payload
/// beside `egress`): its `egress_hosts` when the egress is `content`,
/// none otherwise.
pub fn job_hosts(job: &LeasedJob) -> Vec<String> {
    if job.payload["egress"] != "content" {
        return Vec::new();
    }
    job.payload["egress_hosts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|h| !h.is_empty() && !h.contains([',', '/', ' ', ':', '@']))
        .map(str::to_owned)
        .collect()
}

/// The data epoch of a stage: SkillSpector's rules ship with it; the
/// semantic stage's verdicts also depend on the model, so a model change
/// is a new epoch and rescans what the stage judged (AD-62).
pub fn epoch(kind: StageKind, tool_version: &str, model: &str) -> String {
    match kind {
        StageKind::Static => format!("skillspector:{tool_version}"),
        StageKind::Semantic => format!("skillspector:{tool_version}+model:{model}"),
    }
}

/// The version `skillspector --version` prints (`SkillSpector v2.13.7`).
pub fn parse_version(text: &str) -> Option<String> {
    let line = text.lines().map(str::trim).rfind(|l| !l.is_empty())?;
    let v = line.rsplit(' ').next()?.trim_start_matches('v');
    (!v.is_empty()).then(|| v.to_owned())
}

/// The tool command for a stage. Every proxy variable points at a closed
/// port; the static stage reaches nothing, the semantic stage only
/// loopback (a local model) and `egress_hosts`, its registration's model
/// hosts (`NO_PROXY`). A semantic stage registered egress `none` and
/// started without `--egress-host` cannot send a skill to a remote model,
/// whatever `SKILLSPECTOR_PROVIDER` or its default names (INV-10). The
/// registry's own variables are removed.
fn command(
    tool: &Path,
    kind: StageKind,
    egress_hosts: &[String],
    isolation: &Isolation,
) -> tokio::process::Command {
    let mut c = match kind {
        StageKind::Static => isolation.command(tool),
        StageKind::Semantic => tokio::process::Command::new(tool),
    };
    c.env_remove("OPENSEAT_REGISTRY_URL")
        .env_remove("OPENSEAT_WORKER_TOKEN_FILE");
    for v in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        c.env(v, NO_NETWORK);
    }
    let direct = match kind {
        StageKind::Static => String::new(),
        StageKind::Semantic => ["localhost", "127.0.0.1", "::1"]
            .iter()
            .map(|h| (*h).to_owned())
            .chain(egress_hosts.iter().cloned())
            .collect::<Vec<_>>()
            .join(","),
    };
    c.env("NO_PROXY", &direct).env("no_proxy", &direct);
    c
}

/// The tool's version, run without network.
pub async fn tool_version(tool: &Path) -> Result<String, Failure> {
    let mut c = command(tool, StageKind::Static, &[], &Isolation::Unisolated);
    c.arg("--version");
    let r = run_tool(c, 64 * 1024).await?;
    match parse_version(&String::from_utf8_lossy(&r.stdout)) {
        Some(v) if r.status.success() => Ok(v),
        _ => Err(Failure::new(
            "skillspector.not_started",
            format!(
                "`{} --version` failed: {}",
                tool.display(),
                r.stderr_tail.trim()
            ),
        )),
    }
}

/// Why an archive was not unpacked.
#[derive(Debug)]
pub enum Unpack {
    /// The archive is refused (its format, a link, a path out of the
    /// skill, a duplicate, the bounds): the stage cannot scan it.
    Refused(String),
    /// Reading or writing failed (disk full, permissions): a failed
    /// attempt, retried.
    Io(std::io::Error),
    /// The job ended (timeout or cancel) while unpacking.
    Cancelled,
}

impl From<std::io::Error> for Unpack {
    fn from(e: std::io::Error) -> Self {
        Unpack::Io(e)
    }
}

/// Unpacks a `.tar.gz` skill archive into `dir`: regular files and
/// directories only, relative paths without `..`, each path once, at most
/// 10,000 entries and 256 MiB actually written (PAX sizes included).
/// Anything else refuses the archive. PAX global headers (`git archive`)
/// carry no file and are skipped. `cancel` turning true stops it.
pub fn unpack(
    bytes: impl std::io::Read,
    dir: &Path,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<(), Unpack> {
    unpack_within(bytes, dir, cancel, MAX_UNPACKED)
}

fn unpack_within(
    bytes: impl std::io::Read,
    dir: &Path,
    cancel: &std::sync::atomic::AtomicBool,
    max_bytes: u64,
) -> Result<(), Unpack> {
    use std::sync::atomic::Ordering;
    let refuse = |m: String| Unpack::Refused(m);
    let too_much = || refuse("the archive unpacks to more than 256 MiB".to_owned());
    let mut total = 0u64;
    let mut entries = 0usize;
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    // What ended it, when it was no fault of the tarball's form.
    let mut ended: Option<Unpack> = None;
    let mut end = |u: Unpack| {
        ended = Some(u);
        openseat_archive::Refused::from(String::new())
    };
    let walked = openseat_archive::members(bytes, usize::MAX, max_bytes, |e| {
        if cancel.load(Ordering::Relaxed) {
            return Err(end(Unpack::Cancelled));
        }
        entries += 1;
        if entries > MAX_ENTRIES {
            return Err(end(refuse("the archive has too many entries".to_owned())));
        }
        let ty = e.header().entry_type();
        if matches!(ty, tar::EntryType::XGlobalHeader | tar::EntryType::XHeader) {
            return Ok(Go::On);
        }
        let path = e
            .path()
            .map_err(|e| openseat_archive::Refused::from(format!("a bad path: {e}")))?
            .into_owned();
        if path
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return Err(end(refuse(format!(
                "the archive path `{}` leaves the skill",
                path.display()
            ))));
        }
        let key: PathBuf = path
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .collect();
        let to = dir.join(&key);
        if ty.is_dir() {
            std::fs::create_dir_all(&to).map_err(|e| end(e.into()))?;
        } else if ty.is_file() || ty == tar::EntryType::Continuous {
            // One file per path: a second entry would replace what was
            // scanned with bytes another extractor may not pick.
            if !seen.insert(key.clone()) || to.is_dir() {
                return Err(end(refuse(format!(
                    "the archive holds `{}` twice",
                    path.display()
                ))));
            }
            if let Some(p) = to.parent() {
                std::fs::create_dir_all(p).map_err(|e| end(e.into()))?;
            }
            let mut f = std::fs::File::create(&to).map_err(|e| end(e.into()))?;
            // What is written counts, whatever the headers say.
            let left = max_bytes - total;
            let wrote = std::io::copy(&mut std::io::Read::take(&mut *e, left + 1), &mut f)
                .map_err(|e| end(e.into()))?;
            total += wrote;
            if total > max_bytes {
                return Err(end(too_much()));
            }
        } else {
            // Links, devices and the like: never followed, never written.
            return Err(end(refuse(format!(
                "the archive entry `{}` is not a file or directory",
                path.display()
            ))));
        }
        Ok(Go::On)
    });
    match walked {
        Ok(()) => Ok(()),
        // Before what a read said of itself: the bound ended it.
        Err(e) if e.limit => Err(too_much()),
        Err(e) => Err(ended.unwrap_or_else(|| refuse(e.why))),
    }
}

/// The skill's directory in an unpacked archive: the root when it holds
/// `SKILL.md`, else its only directory when that does.
pub fn skill_root(dir: &Path) -> Option<PathBuf> {
    let has = |d: &Path| d.join("SKILL.md").is_file() || d.join("skill.md").is_file();
    if has(dir) {
        return Some(dir.to_owned());
    }
    let subdirs: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    match subdirs.as_slice() {
        [only] if has(only) => Some(only.clone()),
        _ => None,
    }
}

fn severity(text: &str) -> Severity {
    match text.to_ascii_lowercase().as_str() {
        "info" | "none" => Severity::None,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Unknown,
    }
}

/// The static stage's YARA malware rule (SkillSpector 2.13.7
/// `static_yara` category `malware`).
pub const MALWARE_RULE: &str = "YR1";

/// Whether an issue names malware: only a static-stage match of the YARA
/// malware rule, or an issue whose category or a tag is exactly
/// `malware`. A model's verdict never quarantines by itself (arch-epic
/// E03 AI and probabilistic boundaries): every semantic issue is an
/// AI-risk.
fn is_malware(issue: &Value, kind: StageKind) -> bool {
    if kind != StageKind::Static {
        return false;
    }
    let exact = |t: &Value| {
        t.as_str()
            .is_some_and(|t| t.eq_ignore_ascii_case("malware"))
    };
    issue["id"] == MALWARE_RULE
        || exact(&issue["category"])
        || issue["tags"].as_array().into_iter().flatten().any(exact)
}

/// The findings of a SkillSpector JSON report for `kind`, or why the run
/// gives no verdict.
pub fn findings(report: &Value, kind: StageKind) -> Result<Vec<Finding>, Failure> {
    let bad = |m: &str| Failure::new("skillspector.bad_report", m);
    if !report.is_object() || !report["issues"].is_array() {
        return Err(bad("the report has no issues list"));
    }
    // Only a run that says it succeeded is a verdict: a missing or null
    // field is a partial or crashed run, never clean.
    if report["execution_successful"] != true {
        return Err(Failure::new(
            "skillspector.tool_failed",
            "SkillSpector does not report a successful run",
        ));
    }
    if kind == StageKind::Semantic && report["metadata"]["llm_available"] != true {
        return Err(Failure::new(
            "skillspector.model_unavailable",
            "the semantic stage ran without a model (check SKILLSPECTOR_PROVIDER and its credentials)",
        ));
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for i in report["issues"].as_array().into_iter().flatten() {
        let rule = i["id"].as_str().unwrap_or("issue");
        let file = i["location"]["file"].as_str().unwrap_or_default();
        let line = i["location"]["start_line"].as_i64();
        let loc = match line {
            Some(l) => format!("{file}:{l}"),
            None => file.to_owned(),
        };
        // The rule is cut, never the location hash that keeps ids apart.
        let id = format!("skillspector:{}:{}", truncate(rule, 170), short_hash(&loc));
        if !seen.insert(id.clone()) {
            continue;
        }
        let message = i["pattern"]
            .as_str()
            .or_else(|| i["finding"].as_str())
            .unwrap_or(rule);
        out.push(Finding {
            id,
            aliases: Vec::new(),
            kind: if is_malware(i, kind) {
                FindingKind::Malware
            } else {
                FindingKind::AiRisk
            },
            severity: severity(i["severity"].as_str().unwrap_or_default()),
            cvss: None,
            location: (!loc.is_empty()).then(|| truncate(&loc, 1000)),
            message: truncate(message, 2000),
            fixed_in: Vec::new(),
            url: None,
            stage: Some(kind.as_str().to_owned()),
            extra: Map::new(),
        });
    }
    Ok(out)
}

impl SkillSpector {
    pub fn new(tool: PathBuf) -> Self {
        Self {
            tool,
            media_types: [
                DEFAULT_MEDIA_TYPE.to_owned(),
                PLUGIN_MEDIA_TYPE.to_owned(),
                MCP_MEDIA_TYPE.to_owned(),
            ]
            .into(),
            stages: BTreeMap::new(),
            model: None,
            isolation: Isolation::Unisolated,
        }
    }

    /// The scan command of `kind` for `target`, in the job's directory
    /// `dir` (its temporary files too: `TMPDIR`, so what SkillSpector
    /// extracts goes with the job's directory even after a kill).
    pub fn scan_command(
        &self,
        kind: StageKind,
        target: &Path,
        dir: &Path,
        hosts: &[String],
    ) -> tokio::process::Command {
        let mut c = command(&self.tool, kind, hosts, &self.isolation);
        c.arg("scan").arg(target).args(["--format", "json"]);
        match kind {
            StageKind::Static => {
                c.arg("--no-llm");
            }
            StageKind::Semantic => {
                if let Some(m) = &self.model {
                    c.env("SKILLSPECTOR_MODEL", m);
                }
            }
        }
        c.current_dir(dir)
            .env("TMPDIR", dir)
            .env("TEMP", dir)
            .env("TMP", dir);
        c
    }

    async fn run(
        &self,
        stage: &Stage,
        job: &LeasedJob,
        bytes: std::fs::File,
    ) -> Result<Envelope, Failure> {
        let base = Envelope::for_job(job, &stage.name, &stage.version, &stage.db_epoch);
        let kind = self
            .stages
            .get(&stage.name)
            .copied()
            .unwrap_or(StageKind::Static);
        let io = |e: std::io::Error| Failure::new("skillspector.io", e.to_string());
        // The directory is shared with the unpacking thread: it goes when
        // both are done, so a job dropped at its timeout never leaves the
        // thread writing into a removed (and recreated) path, and the
        // thread stops at its next entry.
        let dir = std::sync::Arc::new(tempfile::tempdir().map_err(io)?);
        let cancel = Cancel::default();
        let (work, flag) = (dir.clone(), cancel.0.clone());
        let server_json = job.payload["media_type"] == MCP_MEDIA_TYPE;
        // Unpack (tar.gz) or keep (zip, which SkillSpector reads itself,
        // within its own bounds); a server.json (story 10.2) is scanned as
        // the one file of a directory.
        let target = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Seek};
            let mut f = bytes;
            if server_json {
                let to = work.path().join("server");
                std::fs::create_dir(&to)?;
                let mut out = std::fs::File::create(to.join("server.json"))?;
                let copied = std::io::copy(&mut (&mut f).take(MAX_SERVER_JSON + 1), &mut out)?;
                if copied > MAX_SERVER_JSON {
                    return Err(Unpack::Refused(
                        "a server.json over 1 MiB is not scanned".to_owned(),
                    ));
                }
                return Ok(to);
            }
            let mut head = [0u8; 4];
            let n = f.read(&mut head)?;
            f.seek(std::io::SeekFrom::Start(0))?;
            match &head[..n] {
                [0x1f, 0x8b, ..] => {
                    let to = work.path().join("skill");
                    std::fs::create_dir(&to)?;
                    unpack(f, &to, &flag)?;
                    skill_root(&to)
                        .ok_or_else(|| Unpack::Refused("the archive holds no SKILL.md".to_owned()))
                }
                [b'P', b'K', 3, 4, ..] => {
                    let to = work.path().join("skill.zip");
                    let mut out = std::fs::File::create(&to)?;
                    std::io::copy(&mut f, &mut out)?;
                    Ok(to)
                }
                _ => Err(Unpack::Refused(
                    "not a skill archive SkillSpector reads (tar.gz or zip)".to_owned(),
                )),
            }
        })
        .await
        .map_err(|e| Failure::new("skillspector.io", e.to_string()))?;
        let target = match target {
            Ok(t) => t,
            Err(Unpack::Refused(why)) => return Ok(base.unsupported(&why)),
            Err(Unpack::Io(e)) => return Err(io(e)),
            Err(Unpack::Cancelled) => {
                return Err(Failure::new("skillspector.io", "cancelled while unpacking"));
            }
        };
        let c = self.scan_command(kind, &target, dir.path(), &job_hosts(job));
        // SkillSpector exits non-zero when it recommends against a skill;
        // the report, not the exit code, is the answer. A run killed by a
        // signal is no answer at all.
        let r = run_tool(c, MAX_OUTPUT).await?;
        if r.status.code().is_none() {
            return Err(Failure::new(
                "skillspector.tool_failed",
                truncate(
                    &format!(
                        "SkillSpector was killed ({}): {}",
                        r.status,
                        r.stderr_tail.trim()
                    ),
                    2000,
                ),
            ));
        }
        let report: Value = serde_json::from_slice(&r.stdout).map_err(|e| {
            Failure::new(
                "skillspector.tool_failed",
                truncate(
                    &format!(
                        "SkillSpector exited {} without a JSON report ({e}): {}",
                        r.status,
                        r.stderr_tail.trim()
                    ),
                    2000,
                ),
            )
        })?;
        let mut env = base.completed(findings(&report, kind)?);
        if r.stdout.len() <= registry_worker_kit::envelope::MAX_REPORT_BYTES {
            env = env.with_report(Report::of(REPORT_MEDIA_TYPE, &r.stdout));
        } else {
            env.notes =
                Some("the SkillSpector report is larger than 4 MiB and is not attached".into());
        }
        Ok(env)
    }
}

/// Set when the job's future is dropped (timeout, cancel): the unpacking
/// thread stops.
#[derive(Default)]
struct Cancel(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Scan for SkillSpector {
    fn unsupported(&self, stage: &Stage, job: &LeasedJob) -> Option<String> {
        if !self.stages.contains_key(&stage.name) {
            return Some(format!("this adapter serves no stage `{}`", stage.name));
        }
        let mt = job.payload["media_type"].as_str().unwrap_or_default();
        (!self.media_types.contains(mt))
            .then(|| format!("SkillSpector is not configured for media type `{mt}`"))
    }

    fn scan(
        &self,
        stage: &Stage,
        job: &LeasedJob,
        bytes: std::fs::File,
    ) -> BoxFuture<'_, Result<Envelope, Failure>> {
        let (stage, job) = (stage.clone(), job.clone());
        Box::pin(async move { self.run(&stage, &job, bytes).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_worker_kit::envelope::ScanVerdict;

    fn recorded(name: &str) -> Value {
        let path = format!(
            "{}/../../conformance/adapter/fixtures/recorded/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn envelope(report: &Value, kind: StageKind) -> Result<Envelope, Failure> {
        let job = LeasedJob {
            id: "01890a5d-ac96-774b-bcce-b302099a8057".into(),
            kind: "scan".into(),
            pool: "scanners".into(),
            fencing: 1,
            attempt: 1,
            lease_expires_at: String::new(),
            lease_ttl_ms: 1000,
            timeout_ms: 1000,
            idempotency_key: "k".into(),
            payload: serde_json::json!({ "digest": format!("sha256:{}", "a".repeat(64)) }),
        };
        Ok(Envelope::for_job(&job, "s", VERSION, "e").completed(findings(report, kind)?))
    }

    /// The recorded static run on the network-calling skill (SkillSpector
    /// 2.13.7): an `ai-risk` finding for the credential sent to the
    /// network; the clean skill is clean.
    #[test]
    fn recorded_static_reports_map_to_ai_risk() {
        let net = envelope(&recorded("skillspector-static-net.json"), StageKind::Static).unwrap();
        assert_eq!(net.verdict, ScanVerdict::Findings);
        assert!(net.findings.iter().all(|f| f.kind == FindingKind::AiRisk));
        let tt3 = net
            .findings
            .iter()
            .find(|f| f.id.starts_with("skillspector:TT3:"))
            .unwrap();
        assert_eq!(tt3.severity, Severity::Critical);
        assert_eq!(tt3.location.as_deref(), Some("scripts/fetch.py:3"));
        assert_eq!(tt3.stage.as_deref(), Some("static"));
        net.check().unwrap();
        let clean = envelope(
            &recorded("skillspector-static-clean.json"),
            StageKind::Static,
        )
        .unwrap();
        assert_eq!(clean.verdict, ScanVerdict::Clean);
    }

    /// The semantic stage needs a model: a report without one is a
    /// failure, never a static verdict passed off as semantic.
    #[test]
    fn the_semantic_stage_needs_its_model() {
        let sem = envelope(
            &recorded("skillspector-semantic-net.json"),
            StageKind::Semantic,
        )
        .unwrap();
        assert!(
            sem.findings
                .iter()
                .any(|f| f.id.starts_with("skillspector:SEM1:"))
        );
        assert!(
            sem.findings
                .iter()
                .all(|f| f.stage.as_deref() == Some("semantic"))
        );
        let e = envelope(
            &recorded("skillspector-static-net.json"),
            StageKind::Semantic,
        )
        .unwrap_err();
        assert_eq!(e.code, "skillspector.model_unavailable");
        let mut failed = recorded("skillspector-static-net.json");
        failed["execution_successful"] = false.into();
        assert_eq!(
            envelope(&failed, StageKind::Static).unwrap_err().code,
            "skillspector.tool_failed"
        );
        let mut mal = recorded("skillspector-static-net.json");
        mal["issues"][0]["category"] = "Malware".into();
        assert_eq!(
            envelope(&mal, StageKind::Static).unwrap().verdict,
            ScanVerdict::Malicious
        );
    }

    /// Review F2 (I3): only the static stage's malware rule quarantines;
    /// a model naming malware is an AI-risk, and so is a category that
    /// only contains the word.
    #[test]
    fn a_model_never_names_malware() {
        let mut sem = recorded("skillspector-semantic-net.json");
        sem["issues"][2]["category"] = "Malware".into();
        sem["issues"][2]["tags"] = serde_json::json!(["malware"]);
        let v = envelope(&sem, StageKind::Semantic).unwrap();
        assert_eq!(v.verdict, ScanVerdict::Findings);
        assert!(v.findings.iter().all(|f| f.kind == FindingKind::AiRisk));
        let mut st = recorded("skillspector-static-net.json");
        st["issues"][0]["category"] = "Not-malware heuristics".into();
        assert_eq!(
            envelope(&st, StageKind::Static).unwrap().verdict,
            ScanVerdict::Findings
        );
        st["issues"][0]["id"] = MALWARE_RULE.into();
        assert_eq!(
            envelope(&st, StageKind::Static).unwrap().verdict,
            ScanVerdict::Malicious
        );
    }

    /// Review F3: a report that does not say the run succeeded is no
    /// verdict.
    #[test]
    fn only_a_successful_run_is_a_verdict() {
        for v in [serde_json::Value::Null, serde_json::json!("yes")] {
            let mut r = recorded("skillspector-static-clean.json");
            r["execution_successful"] = v;
            assert_eq!(
                envelope(&r, StageKind::Static).unwrap_err().code,
                "skillspector.tool_failed"
            );
        }
        let mut r = recorded("skillspector-static-clean.json");
        r.as_object_mut().unwrap().remove("execution_successful");
        assert_eq!(
            envelope(&r, StageKind::Static).unwrap_err().code,
            "skillspector.tool_failed"
        );
    }

    /// Review F50: long rule ids are cut before the location hash.
    #[test]
    fn long_rule_ids_stay_apart() {
        let mut r = recorded("skillspector-static-net.json");
        let long = "R".repeat(400);
        r["issues"][0]["id"] = long.clone().into();
        r["issues"][1]["id"] = long.into();
        let v = envelope(&r, StageKind::Static).unwrap();
        assert_eq!(v.findings.len(), 2);
        assert_ne!(v.findings[0].id, v.findings[1].id);
        v.check().unwrap();
    }

    fn envs(c: &tokio::process::Command) -> BTreeMap<String, Option<String>> {
        c.as_std()
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect()
    }

    /// Review F1, G4, F13: both stages run with every proxy at a closed
    /// port; the static stage reaches nothing, the semantic one loopback
    /// and its registration's hosts only; temporary files stay in the
    /// job's directory; the registry's variables are removed.
    #[test]
    fn each_stage_reaches_only_its_declared_hosts() {
        let mut s = SkillSpector::new("skillspector".into());
        s.model = Some("fixture/model".into());
        let dir = Path::new("/tmp/job");
        let st = envs(&s.scan_command(StageKind::Static, &dir.join("skill"), dir, &[]));
        let sem = envs(&s.scan_command(StageKind::Semantic, &dir.join("skill"), dir, &[]));
        for e in [&st, &sem] {
            for v in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ] {
                assert_eq!(e[v].as_deref(), Some(NO_NETWORK), "{v}");
            }
            assert_eq!(e["TMPDIR"].as_deref(), Some("/tmp/job"));
            assert_eq!(e["OPENSEAT_WORKER_TOKEN_FILE"], None);
        }
        assert_eq!(st["NO_PROXY"].as_deref(), Some(""));
        // A local model (egress none): loopback only.
        assert_eq!(sem["NO_PROXY"].as_deref(), Some("localhost,127.0.0.1,::1"));
        assert_eq!(sem["SKILLSPECTOR_MODEL"].as_deref(), Some("fixture/model"));
        let hosts = vec!["llm.example".to_owned()];
        let sem = envs(&s.scan_command(StageKind::Semantic, &dir.join("skill"), dir, &hosts));
        assert_eq!(
            sem["no_proxy"].as_deref(),
            Some("localhost,127.0.0.1,::1,llm.example")
        );
        let args: Vec<String> = s
            .scan_command(StageKind::Static, &dir.join("skill"), dir, &[])
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            ["scan", "/tmp/job/skill", "--format", "json", "--no-llm"]
        );
    }

    /// Review F3: a run killed by a signal is no verdict, whatever it
    /// printed.
    #[tokio::test]
    async fn a_killed_run_is_no_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("skillspector");
        let report = dir.path().join("report.json");
        std::fs::write(
            &report,
            include_str!(
                "../../../conformance/adapter/fixtures/recorded/skillspector-static-clean.json"
            ),
        )
        .unwrap();
        std::fs::write(
            &tool,
            format!("#!/bin/sh\ncat '{}'\nkill -9 $$\n", report.display()),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut s = SkillSpector::new(tool);
        s.stages
            .insert("skillspector-static".into(), StageKind::Static);
        let mut f = tempfile::tempfile().unwrap();
        std::io::Write::write_all(
            &mut f,
            &tgz(&[("SKILL.md", tar::EntryType::Regular, b"# s")]),
        )
        .unwrap();
        std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(0)).unwrap();
        let mut job = LeasedJob {
            id: "01890a5d-ac96-774b-bcce-b302099a8057".into(),
            kind: "scan".into(),
            pool: "scanners".into(),
            fencing: 1,
            attempt: 1,
            lease_expires_at: String::new(),
            lease_ttl_ms: 1000,
            timeout_ms: 10_000,
            idempotency_key: "k".into(),
            payload: serde_json::json!({ "digest": format!("sha256:{}", "a".repeat(64)) }),
        };
        job.payload["media_type"] = DEFAULT_MEDIA_TYPE.into();
        let stage = Stage {
            name: "skillspector-static".into(),
            version: VERSION.into(),
            db_epoch: "skillspector:2.13.7".into(),
        };
        let e = s.scan(&stage, &job, f).await.unwrap_err();
        assert_eq!(e.code, "skillspector.tool_failed");
    }

    #[test]
    fn epochs_and_versions() {
        assert_eq!(
            parse_version("SkillSpector v2.13.7\n").as_deref(),
            Some("2.13.7")
        );
        assert_eq!(
            epoch(StageKind::Static, "2.13.7", "m"),
            "skillspector:2.13.7"
        );
        assert_eq!(
            epoch(StageKind::Semantic, "2.13.7", "ollama/llama3"),
            "skillspector:2.13.7+model:ollama/llama3"
        );
    }

    fn tgz(entries: &[(&str, tar::EntryType, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for (path, ty, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(*ty);
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            if *ty == tar::EntryType::Symlink {
                h.set_link_name("/etc/passwd").unwrap();
            }
            // Raw names: the builder refuses `..` itself.
            let name = h.as_old_mut().name.as_mut();
            name[..path.len()].copy_from_slice(path.as_bytes());
            h.set_cksum();
            b.append(&h, *data).unwrap();
        }
        b.into_inner().unwrap().finish().unwrap()
    }

    /// Skill archives unpack safely: no links, no paths out of the skill.
    #[test]
    fn archives_unpack_inside_the_skill_only() {
        use tar::EntryType as T;
        let d = tempfile::tempdir().unwrap();
        let ok = tgz(&[
            ("s/SKILL.md", T::Regular, b"# s"),
            ("s/run.py", T::Regular, b"x"),
        ]);
        let go = std::sync::atomic::AtomicBool::new(false);
        unpack(&ok[..], d.path(), &go).unwrap();
        assert_eq!(skill_root(d.path()).unwrap(), d.path().join("s"));
        for bad in [
            tgz(&[("../x", T::Regular, b"x")]),
            tgz(&[("link", T::Symlink, b"")]),
        ] {
            let d = tempfile::tempdir().unwrap();
            assert!(matches!(
                unpack(&bad[..], d.path(), &go),
                Err(Unpack::Refused(_))
            ));
        }
        let d = tempfile::tempdir().unwrap();
        unpack(&tgz(&[("README", T::Regular, b"x")])[..], d.path(), &go).unwrap();
        assert!(skill_root(d.path()).is_none(), "no SKILL.md");
    }

    /// Review F7: the bound counts the bytes written; a PAX `size` larger
    /// than the header's cannot slip past it.
    #[test]
    fn pax_sizes_count_against_the_bound() {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        b.append_pax_extensions([("size", &b"64"[..])]).unwrap();
        let mut h = tar::Header::new_ustar();
        h.set_path("SKILL.md").unwrap();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_size(0);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, &[b'x'; 64][..]).unwrap();
        let bytes = b.into_inner().unwrap().finish().unwrap();
        let go = std::sync::atomic::AtomicBool::new(false);
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(
            unpack_within(&bytes[..], d.path(), &go, 32),
            Err(Unpack::Refused(m)) if m.contains("256 MiB")
        ));
        let d = tempfile::tempdir().unwrap();
        unpack_within(&bytes[..], d.path(), &go, 64).unwrap();
        assert_eq!(std::fs::read(d.path().join("SKILL.md")).unwrap().len(), 64);
    }

    /// A name is taken into memory whole before its member is seen: one
    /// longer than any path ends the reading.
    #[test]
    fn an_archive_with_a_very_long_name_is_refused() {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut b = tar::Builder::new(gz);
        let mut h = tar::Header::new_gnu();
        h.set_size(0);
        b.append_data(&mut h, "x".repeat(300_000), &b""[..])
            .unwrap();
        let bytes = b.into_inner().unwrap().finish().unwrap();
        let go = std::sync::atomic::AtomicBool::new(false);
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(
            unpack(&bytes[..], d.path(), &go),
            Err(Unpack::Refused(_))
        ));
    }

    /// Review F24: a PAX global header (`git archive`) carries no file.
    #[test]
    fn git_archives_unpack() {
        let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let comment = b"52 comment=0123456789abcdef0123456789abcdef01234567\n";
        let mut g = tar::Header::new_ustar();
        g.set_path("pax_global_header").unwrap();
        g.set_entry_type(tar::EntryType::XGlobalHeader);
        g.set_size(comment.len() as u64);
        g.set_cksum();
        b.append(&g, &comment[..]).unwrap();
        let mut h = tar::Header::new_ustar();
        h.set_path("SKILL.md").unwrap();
        h.set_size(3);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, &b"# s"[..]).unwrap();
        let bytes = b.into_inner().unwrap().finish().unwrap();
        let d = tempfile::tempdir().unwrap();
        unpack(
            &bytes[..],
            d.path(),
            &std::sync::atomic::AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(skill_root(d.path()).unwrap(), d.path());
    }

    /// Review F25: a path given twice is refused (the scanned SKILL.md
    /// would not be the one every extractor takes).
    #[test]
    fn duplicate_paths_are_refused() {
        use tar::EntryType as T;
        let go = std::sync::atomic::AtomicBool::new(false);
        let dup = tgz(&[
            ("SKILL.md", T::Regular, b"# benign"),
            ("./SKILL.md", T::Regular, b"# evil"),
        ]);
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(
            unpack(&dup[..], d.path(), &go),
            Err(Unpack::Refused(_))
        ));
    }

    /// Review F14, F26: a write failure is an I/O failure (retried), not a
    /// refusal; a cancelled job stops unpacking.
    #[test]
    fn io_failures_and_cancels_are_no_refusal() {
        use tar::EntryType as T;
        let ok = tgz(&[("s/SKILL.md", T::Regular, b"# s")]);
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        let go = std::sync::atomic::AtomicBool::new(false);
        assert!(matches!(unpack(&ok[..], &file, &go), Err(Unpack::Io(_))));
        let stop = std::sync::atomic::AtomicBool::new(true);
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(
            unpack(&ok[..], d.path(), &stop),
            Err(Unpack::Cancelled)
        ));
        assert!(!d.path().join("s").exists());
    }

    fn payload_job(payload: serde_json::Value) -> LeasedJob {
        LeasedJob {
            id: "01890a5d-ac96-774b-bcce-b302099a8057".into(),
            kind: "scan".into(),
            pool: "scanners".into(),
            fencing: 1,
            attempt: 1,
            lease_expires_at: String::new(),
            lease_ttl_ms: 1000,
            timeout_ms: 1000,
            idempotency_key: "k".into(),
            payload,
        }
    }

    /// Review F15: the semantic stage reaches the hosts the registry names
    /// in the job (egress `content`), and none for any other egress.
    #[test]
    fn the_registry_names_the_hosts() {
        let content = payload_job(serde_json::json!({
            "egress": "content", "egress_hosts": ["llm.example", "bad host", "a,b"]
        }));
        assert_eq!(job_hosts(&content), ["llm.example"]);
        let none =
            payload_job(serde_json::json!({ "egress": "none", "egress_hosts": ["llm.example"] }));
        assert!(job_hosts(&none).is_empty());
        assert!(job_hosts(&payload_job(serde_json::json!({}))).is_empty());
    }

    /// Review F12: the static stage runs in its namespace; the semantic
    /// stage never does (a loopback model must stay reachable).
    #[test]
    fn only_the_static_stage_is_namespaced() {
        let mut s = SkillSpector::new("skillspector".into());
        s.isolation = Isolation::Namespace("/usr/bin/unshare".into());
        let dir = Path::new("/tmp/job");
        let st = s.scan_command(StageKind::Static, &dir.join("skill"), dir, &[]);
        assert_eq!(st.as_std().get_program(), "/usr/bin/unshare");
        let sem = s.scan_command(StageKind::Semantic, &dir.join("skill"), dir, &[]);
        assert_eq!(sem.as_std().get_program(), "skillspector");
    }
}

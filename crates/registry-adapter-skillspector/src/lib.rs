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
//!   stage never answers with a static-only scan.
//!
//! The registry decides who may see which bytes: a private repository's
//! skill reaches the semantic stage only with `scanning.content_opt_in`
//! (AD-60); this adapter never chooses. Findings are `ai-risk` (policy
//! holds them for review by default; a model's verdict never publishes or
//! quarantines by itself) unless SkillSpector names malware.

use registry_worker_kit::envelope::{Envelope, Finding, FindingKind, Report, Severity};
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

fn command(tool: &Path, kind: StageKind) -> tokio::process::Command {
    let mut c = tokio::process::Command::new(tool);
    if kind == StageKind::Static {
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
        c.env("NO_PROXY", "").env("no_proxy", "");
    }
    c
}

/// The tool's version, run without network.
pub async fn tool_version(tool: &Path) -> Result<String, Failure> {
    let mut c = command(tool, StageKind::Static);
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

/// Unpacks a `.tar.gz` skill archive into `dir`: regular files and
/// directories only, relative paths without `..`, at most 10,000 entries
/// and 256 MiB. Anything else refuses the archive (`Err(why)`).
pub fn unpack(bytes: impl std::io::Read, dir: &Path) -> Result<(), String> {
    let mut a = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    let mut total = 0u64;
    let entries = a
        .entries()
        .map_err(|e| format!("not a tar.gz archive: {e}"))?;
    for (n, e) in entries.enumerate() {
        if n >= MAX_ENTRIES {
            return Err("the archive has too many entries".to_owned());
        }
        let mut e = e.map_err(|e| format!("a broken archive entry: {e}"))?;
        let path = e
            .path()
            .map_err(|e| format!("a bad path: {e}"))?
            .into_owned();
        if path
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return Err(format!(
                "the archive path `{}` leaves the skill",
                path.display()
            ));
        }
        let to = dir.join(&path);
        match e.header().entry_type() {
            t if t.is_dir() => {
                std::fs::create_dir_all(&to).map_err(|e| e.to_string())?;
            }
            t if t.is_file() => {
                total = total.saturating_add(e.header().size().unwrap_or(u64::MAX));
                if total > MAX_UNPACKED {
                    return Err("the archive unpacks to more than 256 MiB".to_owned());
                }
                if let Some(p) = to.parent() {
                    std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
                let mut f = std::fs::File::create(&to).map_err(|e| e.to_string())?;
                std::io::copy(&mut std::io::Read::take(&mut e, MAX_UNPACKED), &mut f)
                    .map_err(|e| e.to_string())?;
            }
            // Links, devices and the like: never followed, never written.
            _ => {
                return Err(format!(
                    "the archive entry `{}` is not a file or directory",
                    path.display()
                ));
            }
        }
    }
    Ok(())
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

/// Whether an issue names malware (a YARA malware rule, a malware
/// category or tag); every other issue is an AI-risk.
fn is_malware(issue: &Value) -> bool {
    let mut texts = vec![issue["category"].as_str().unwrap_or_default()];
    for t in issue["tags"].as_array().into_iter().flatten() {
        texts.push(t.as_str().unwrap_or_default());
    }
    texts
        .iter()
        .any(|t| t.to_ascii_lowercase().contains("malware"))
}

/// The findings of a SkillSpector JSON report for `kind`, or why the run
/// gives no verdict.
pub fn findings(report: &Value, kind: StageKind) -> Result<Vec<Finding>, Failure> {
    let bad = |m: &str| Failure::new("skillspector.bad_report", m);
    if !report.is_object() || !report["issues"].is_array() {
        return Err(bad("the report has no issues list"));
    }
    if report["execution_successful"] == false {
        return Err(Failure::new(
            "skillspector.tool_failed",
            "SkillSpector reports an unsuccessful run",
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
        let id = format!("skillspector:{rule}:{}", short_hash(&loc));
        if !seen.insert(id.clone()) {
            continue;
        }
        let message = i["pattern"]
            .as_str()
            .or_else(|| i["finding"].as_str())
            .unwrap_or(rule);
        out.push(Finding {
            id: truncate(&id, 200),
            aliases: Vec::new(),
            kind: if is_malware(i) {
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
            media_types: [DEFAULT_MEDIA_TYPE.to_owned()].into(),
            stages: BTreeMap::new(),
            model: None,
        }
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
        let dir = tempfile::tempdir().map_err(io)?;
        let work = dir.path().to_owned();
        // Unpack (tar.gz) or keep (zip, which SkillSpector reads itself).
        let target = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Seek};
            let mut f = bytes;
            let mut head = [0u8; 4];
            let n = f.read(&mut head).map_err(|e| e.to_string())?;
            f.seek(std::io::SeekFrom::Start(0))
                .map_err(|e| e.to_string())?;
            match &head[..n] {
                [0x1f, 0x8b, ..] => {
                    let to = work.join("skill");
                    std::fs::create_dir_all(&to).map_err(|e| e.to_string())?;
                    unpack(f, &to)?;
                    skill_root(&to).ok_or_else(|| "the archive holds no SKILL.md".to_owned())
                }
                [b'P', b'K', 3, 4, ..] => {
                    let to = work.join("skill.zip");
                    let mut out = std::fs::File::create(&to).map_err(|e| e.to_string())?;
                    std::io::copy(&mut f, &mut out).map_err(|e| e.to_string())?;
                    Ok(to)
                }
                _ => Err("not a skill archive SkillSpector reads (tar.gz or zip)".to_owned()),
            }
        })
        .await
        .map_err(|e| Failure::new("skillspector.io", e.to_string()))?;
        let target = match target {
            Ok(t) => t,
            Err(why) => return Ok(base.unsupported(&why)),
        };
        let mut c = command(&self.tool, kind);
        c.arg("scan").arg(&target).args(["--format", "json"]);
        match (kind, &self.model) {
            (StageKind::Static, _) => {
                c.arg("--no-llm");
            }
            (StageKind::Semantic, Some(m)) => {
                c.env("SKILLSPECTOR_MODEL", m);
            }
            (StageKind::Semantic, None) => {}
        }
        c.current_dir(dir.path());
        // SkillSpector exits non-zero when it recommends against a skill;
        // the report, not the exit code, is the answer.
        let r = run_tool(c, MAX_OUTPUT).await?;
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
        unpack(&ok[..], d.path()).unwrap();
        assert_eq!(skill_root(d.path()).unwrap(), d.path().join("s"));
        for bad in [
            tgz(&[("../x", T::Regular, b"x")]),
            tgz(&[("link", T::Symlink, b"")]),
        ] {
            let d = tempfile::tempdir().unwrap();
            assert!(unpack(&bad[..], d.path()).is_err());
        }
        let d = tempfile::tempdir().unwrap();
        unpack(&tgz(&[("README", T::Regular, b"x")])[..], d.path()).unwrap();
        assert!(skill_root(d.path()).is_none(), "no SKILL.md");
    }
}

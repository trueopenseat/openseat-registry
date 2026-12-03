//! The GuardDog adapter (arch-epic E03 AD-71; R10): a lease worker that
//! runs Datadog GuardDog on each scan job's archive as a subprocess, in
//! local-archive mode with source-code rules only, and answers the result
//! envelope. Package code is only read, never run, and never inside the
//! registry: the adapter is its own process and links no server crate
//! (`xtask check-deps`; INV-2).
//!
//! Egress is `none`: GuardDog is started with every proxy variable
//! pointing at a closed local port, so the typosquatting cache it tries to
//! refresh at start never leaves the host, and no `--metadata` is given
//! (its metadata heuristics would need `metadata` egress).
//!
//! Verdicts: GuardDog's risk score labels a package `high_risk` when its
//! source rules form an attack chain; that is `malicious`, every risk a
//! `malware` finding. Lower-scored risks are `findings` of kind `policy`
//! (policy denies them by default; `other_findings.policy` can hold them
//! for review instead). Capability-only matches (a package that may use
//! the network) are no finding.

use registry_worker_kit::envelope::{Envelope, Finding, FindingKind, Report, Severity};
use registry_worker_kit::scan_worker::{Failure, Scan, Stage, run_tool, short_hash, truncate};
use registry_worker_kit::{BoxFuture, LeasedJob};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// This adapter's version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The GuardDog release the adapter is built and tested against (PyPI
/// `guarddog`, Apache-2.0; arch-epic E03 Stack).
pub const PINNED_GUARDDOG: &str = "3.2.0";

/// The media type of the raw report attached to each verdict.
pub const REPORT_MEDIA_TYPE: &str = "application/vnd.guarddog.report+json";

/// Registry media types → GuardDog ecosystem, unless configured otherwise.
pub const DEFAULT_MEDIA_TYPES: &[(&str, &str)] = &[
    ("application/vnd.openseat.pypi.dist", "pypi"),
    ("application/vnd.openseat.npm.tarball", "npm"),
];

/// The ecosystems GuardDog scans that this adapter maps to.
pub const ECOSYSTEMS: &[&str] = &["pypi", "npm"];

/// GuardDog's output is bounded; more is a failed attempt.
const MAX_OUTPUT: usize = 16 << 20;

/// A closed local port: every proxy variable points here (egress none).
pub const NO_NETWORK: &str = "http://127.0.0.1:9";

/// The GuardDog adapter.
#[derive(Clone, Debug)]
pub struct GuardDog {
    /// The `guarddog` command.
    pub tool: PathBuf,
    /// Registry media type → ecosystem.
    pub media_types: BTreeMap<String, String>,
    /// Pass `--no-sandbox` (hosts without GuardDog's kernel sandbox).
    pub no_sandbox: bool,
}

/// The tool command with the network shut off (egress none).
fn command(tool: &PathBuf) -> tokio::process::Command {
    let mut c = tokio::process::Command::new(tool);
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
    c
}

/// The archive's file name suffix, by its first bytes: GuardDog reads
/// archives by extension. `None`: not an archive it reads.
pub fn suffix(head: &[u8], ecosystem: &str) -> Option<&'static str> {
    match head {
        [0x1f, 0x8b, ..] if ecosystem == "npm" => Some("tgz"),
        [0x1f, 0x8b, ..] => Some("tar.gz"),
        [b'P', b'K', 3, 4, ..] if ecosystem == "pypi" => Some("whl"),
        [b'P', b'K', 3, 4, ..] => Some("zip"),
        _ => None,
    }
}

fn severity(text: &str) -> Severity {
    match text.to_ascii_lowercase().as_str() {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        "none" | "info" => Severity::None,
        _ => Severity::Unknown,
    }
}

fn finding(kind: FindingKind, sev: Severity, rule: &str, loc: &str, message: &str) -> Finding {
    Finding {
        id: truncate(&format!("guarddog:{rule}:{}", short_hash(loc)), 200),
        aliases: Vec::new(),
        kind,
        severity: sev,
        cvss: None,
        location: (!loc.is_empty()).then(|| truncate(loc, 1000)),
        message: truncate(if message.is_empty() { rule } else { message }, 2000),
        fixed_in: Vec::new(),
        url: None,
        stage: None,
        extra: Map::new(),
    }
}

/// The findings of a GuardDog JSON report (`guarddog <eco> scan
/// --output-format json`), or why it is no report. `errors` reported by
/// GuardDog fail the attempt: a partial scan is no verdict.
pub fn findings(report: &Value) -> Result<Vec<Finding>, Failure> {
    let bad = |m: &str| Failure::new("guarddog.bad_report", m);
    let obj = report
        .as_object()
        .ok_or_else(|| bad("the report is not an object"))?;
    if let Some(errors) = obj.get("errors")
        && errors.as_object().is_some_and(|e| !e.is_empty())
    {
        return Err(Failure::new(
            "guarddog.tool_failed",
            truncate(&format!("GuardDog reported errors: {errors}"), 2000),
        ));
    }
    if !obj.contains_key("results") {
        return Err(bad("the report has no results"));
    }
    let label = report["risk_score"]["label"].as_str().unwrap_or_default();
    let malicious = label == "high_risk";
    let kind = if malicious {
        FindingKind::Malware
    } else {
        FindingKind::Policy
    };
    let mut out: Vec<Finding> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for r in report["risks"].as_array().into_iter().flatten() {
        let rule = r["threat_rule"].as_str().unwrap_or("risk");
        let loc = r["threat_location"].as_str().unwrap_or_default();
        if !seen.insert((rule.to_owned(), loc.to_owned())) {
            continue;
        }
        out.push(finding(
            kind,
            severity(r["severity"].as_str().unwrap_or_default()),
            rule,
            loc,
            r["threat_description"].as_str().unwrap_or_default(),
        ));
    }
    if out.is_empty() {
        // A report without risk chains: its threat rules that matched.
        for (rule, matches) in report["results"].as_object().into_iter().flatten() {
            if !rule.starts_with("threat-") {
                continue;
            }
            for m in matches.as_array().into_iter().flatten() {
                let loc = m["location"].as_str().unwrap_or_default();
                if seen.insert((rule.clone(), loc.to_owned())) {
                    out.push(finding(
                        kind,
                        Severity::Medium,
                        rule,
                        loc,
                        m["message"].as_str().unwrap_or_default(),
                    ));
                }
            }
        }
    }
    if malicious && !out.iter().any(|f| f.kind == FindingKind::Malware) {
        let score = &report["risk_score"]["score"];
        out.push(finding(
            FindingKind::Malware,
            Severity::High,
            "risk-score",
            "",
            &format!("GuardDog risk score {score} ({label})"),
        ));
    }
    Ok(out)
}

/// The tool's version (`guarddog --version`, its last line), run without
/// network.
pub async fn tool_version(tool: &PathBuf) -> Result<String, Failure> {
    let mut c = command(tool);
    c.arg("--version");
    let r = run_tool(c, 64 * 1024).await?;
    let text = String::from_utf8_lossy(&r.stdout);
    let v = text.lines().rev().map(str::trim).find(|l| !l.is_empty());
    match v {
        Some(v) if r.status.success() => Ok(v.to_owned()),
        _ => Err(Failure::new(
            "guarddog.not_started",
            format!(
                "`{} --version` failed: {}",
                tool.display(),
                r.stderr_tail.trim()
            ),
        )),
    }
}

/// The data epoch for a GuardDog version: its rules ship with it.
pub fn epoch(tool_version: &str) -> String {
    format!("guarddog:{tool_version}")
}

impl GuardDog {
    pub fn new(tool: PathBuf) -> Self {
        Self {
            tool,
            media_types: DEFAULT_MEDIA_TYPES
                .iter()
                .map(|(m, e)| ((*m).to_owned(), (*e).to_owned()))
                .collect(),
            no_sandbox: false,
        }
    }

    /// Maps `media_type` to `ecosystem` (`pypi` or `npm`).
    pub fn set_media_type(&mut self, media_type: &str, ecosystem: &str) -> Result<(), String> {
        if !ECOSYSTEMS.contains(&ecosystem) {
            return Err(format!(
                "ecosystem `{ecosystem}`: one of {}",
                ECOSYSTEMS.join(", ")
            ));
        }
        if media_type.is_empty() {
            return Err("an empty media type".to_owned());
        }
        self.media_types
            .insert(media_type.to_owned(), ecosystem.to_owned());
        Ok(())
    }

    fn ecosystem(&self, job: &LeasedJob) -> Option<&str> {
        let mt = job.payload["media_type"].as_str()?;
        self.media_types.get(mt).map(String::as_str)
    }

    async fn run(
        &self,
        stage: &Stage,
        job: &LeasedJob,
        bytes: std::fs::File,
    ) -> Result<Envelope, Failure> {
        let base = Envelope::for_job(job, &stage.name, &stage.version, &stage.db_epoch);
        let eco = self.ecosystem(job).unwrap_or_default().to_owned();
        let io = |e: std::io::Error| Failure::new("guarddog.io", e.to_string());
        let dir = tempfile::tempdir().map_err(io)?;
        let dir_path = dir.path().to_owned();
        let eco2 = eco.clone();
        // The archive under the name GuardDog reads it by.
        let path = tokio::task::spawn_blocking(move || {
            use std::io::Read;
            let mut f = bytes;
            let mut head = [0u8; 4];
            let n = f.read(&mut head)?;
            let Some(sfx) = suffix(&head[..n], &eco2) else {
                return Ok(None);
            };
            use std::io::Seek;
            f.seek(std::io::SeekFrom::Start(0))?;
            let path = dir_path.join(format!("package.{sfx}"));
            let mut out = std::fs::File::create(&path)?;
            std::io::copy(&mut f, &mut out)?;
            Ok::<_, std::io::Error>(Some(path))
        })
        .await
        .map_err(|e| Failure::new("guarddog.io", e.to_string()))?
        .map_err(io)?;
        let Some(path) = path else {
            return Ok(base.unsupported("not an archive GuardDog reads (tar.gz, tgz, zip, whl)"));
        };
        let mut c = command(&self.tool);
        c.arg(&eco)
            .arg("scan")
            .arg(&path)
            .args(["--output-format", "json"])
            .current_dir(dir.path());
        if self.no_sandbox {
            c.arg("--no-sandbox");
        }
        let r = run_tool(c, MAX_OUTPUT).await?;
        let report: Value = serde_json::from_slice(&r.stdout).map_err(|e| {
            Failure::new(
                "guarddog.tool_failed",
                truncate(
                    &format!(
                        "GuardDog exited {} without a JSON report ({e}): {}",
                        r.status,
                        r.stderr_tail.trim()
                    ),
                    2000,
                ),
            )
        })?;
        let findings = findings(&report)?;
        let mut env = base.completed(findings);
        if r.stdout.len() <= registry_worker_kit::envelope::MAX_REPORT_BYTES {
            env = env.with_report(Report::of(REPORT_MEDIA_TYPE, &r.stdout));
        } else {
            env.notes = Some("the GuardDog report is larger than 4 MiB and is not attached".into());
        }
        drop(dir);
        Ok(env)
    }
}

impl Scan for GuardDog {
    fn unsupported(&self, _: &Stage, job: &LeasedJob) -> Option<String> {
        match self.ecosystem(job) {
            Some(_) => None,
            None => Some(format!(
                "GuardDog is not configured for media type `{}`",
                job.payload["media_type"].as_str().unwrap_or_default()
            )),
        }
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

    fn job() -> LeasedJob {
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
            payload: serde_json::json!({ "digest": format!("sha256:{}", "a".repeat(64)) }),
        }
    }

    fn verdict(report: &Value) -> Envelope {
        Envelope::for_job(&job(), "guarddog", VERSION, "guarddog:3.2.0")
            .completed(findings(report).unwrap())
    }

    /// The recorded GuardDog 3.2.0 runs on the kit's fixtures: the
    /// malicious PyPI and npm samples are `malicious` with malware
    /// findings, the clean ones clean; each envelope passes the contract.
    #[test]
    fn recorded_reports_map_to_verdicts() {
        for eco in ["pypi", "npm"] {
            let evil = verdict(&recorded(&format!("guarddog-{eco}-evil.json")));
            assert_eq!(evil.verdict, ScanVerdict::Malicious, "{eco}");
            assert!(evil.findings.iter().all(|f| f.kind == FindingKind::Malware));
            assert!(
                evil.findings
                    .iter()
                    .any(|f| f.id.starts_with("guarddog:threat-network-exfiltration:")),
                "{eco}: {:?}",
                evil.findings.iter().map(|f| &f.id).collect::<Vec<_>>()
            );
            evil.check().unwrap();
            let clean = verdict(&recorded(&format!("guarddog-{eco}-clean.json")));
            assert_eq!(clean.verdict, ScanVerdict::Clean, "{eco}");
            clean.check().unwrap();
        }
    }

    /// Ids are stable across runs (rule and location only), and a lower
    /// score is `findings` of kind policy; errors fail the attempt.
    #[test]
    fn findings_are_stable_and_scored() {
        let mut r = recorded("guarddog-pypi-evil.json");
        let a: Vec<String> = findings(&r).unwrap().into_iter().map(|f| f.id).collect();
        let b: Vec<String> = findings(&r).unwrap().into_iter().map(|f| f.id).collect();
        assert_eq!(a, b);
        r["risk_score"]["label"] = "medium_risk".into();
        let v = verdict(&r);
        assert_eq!(v.verdict, ScanVerdict::Findings);
        assert!(v.findings.iter().all(|f| f.kind == FindingKind::Policy));
        r["errors"] = serde_json::json!({ "setup.py": "could not parse" });
        assert_eq!(findings(&r).unwrap_err().code, "guarddog.tool_failed");
        assert_eq!(
            findings(&serde_json::json!([])).unwrap_err().code,
            "guarddog.bad_report"
        );
        // A high score with no risk entries still names a malware finding.
        let bare = serde_json::json!({ "results": {}, "errors": {}, "risks": [],
            "risk_score": { "label": "high_risk", "score": 9.1 } });
        assert_eq!(verdict(&bare).verdict, ScanVerdict::Malicious);
    }

    #[test]
    fn archives_are_named_for_guarddog() {
        assert_eq!(suffix(&[0x1f, 0x8b, 8, 0], "pypi"), Some("tar.gz"));
        assert_eq!(suffix(&[0x1f, 0x8b, 8, 0], "npm"), Some("tgz"));
        assert_eq!(suffix(b"PK\x03\x04", "pypi"), Some("whl"));
        assert_eq!(suffix(b"STUB", "pypi"), None);
        let mut g = GuardDog::new("guarddog".into());
        assert!(g.set_media_type("x/y", "cargo").is_err());
        g.set_media_type("x/y", "npm").unwrap();
        assert_eq!(g.media_types["x/y"], "npm");
    }
}

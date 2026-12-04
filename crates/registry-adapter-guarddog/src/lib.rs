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
//! (its metadata heuristics would need `metadata` egress). Beyond that the
//! scan runs isolated (review F12, defence in depth; INV-10 is enforced by
//! the registry's scheduling): in GuardDog's kernel sandbox when it works,
//! else in a network namespace when one can be had, else only with the
//! operator's `--allow-unisolated` ([`registry_worker_kit::isolation`]).
//!
//! Verdicts: GuardDog's risk score labels a package `high_risk` when its
//! source rules form an attack chain; that is `malicious`, every risk a
//! `malware` finding. Lower-scored risks (`low`, `suspicious`) are
//! `findings` of kind `policy`, which policy holds for review by default
//! (story 3.4 review F33, owner decision 2026-12-04: a heuristic signal
//! never rejects by itself; a repository can set `other_findings.policy =
//! "deny"`). Capability-only matches (a package that may use the network)
//! are no finding.

use registry_worker_kit::envelope::{Envelope, Finding, FindingKind, Report, Severity};
use registry_worker_kit::isolation::Isolation;
use registry_worker_kit::scan_worker::{Failure, Scan, Stage, run_tool, short_hash, truncate};
use registry_worker_kit::{BoxFuture, LeasedJob};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// This adapter's version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The GuardDog release the adapter is built and tested against (PyPI
/// `guarddog`, Apache-2.0; arch-epic E03 Stack).
pub const PINNED_GUARDDOG: &str = "3.2.0";

/// The media type of the raw report attached to each verdict.
pub const REPORT_MEDIA_TYPE: &str = "application/vnd.guarddog.report+json";

/// The PyPI wheel media type (api-v1.openapi.yaml: "wheels
/// application/vnd.openseat.pypi.wheel, sdists
/// application/vnd.openseat.pypi.sdist (scanner registrations name
/// these)").
pub const PYPI_WHEEL: &str = "application/vnd.openseat.pypi.wheel";
/// The PyPI sdist media type.
pub const PYPI_SDIST: &str = "application/vnd.openseat.pypi.sdist";

/// Registry media types → GuardDog ecosystem, unless configured otherwise.
pub const DEFAULT_MEDIA_TYPES: &[(&str, &str)] = &[
    (PYPI_WHEEL, "pypi"),
    (PYPI_SDIST, "pypi"),
    ("application/vnd.openseat.npm.tarball", "npm"),
];

/// GuardDog's risk score labels (3.2.0 `RiskLabel`); `high_risk` is
/// malicious. Any other label is no report this adapter can read.
pub const RISK_LABELS: &[&str] = &["no_risks_detected", "low", "suspicious", "high_risk"];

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
    /// How scans are shut off from the network: GuardDog's own sandbox,
    /// a namespace (GuardDog then runs `--no-sandbox` inside it), or
    /// nothing but the proxy variables.
    pub isolation: Isolation,
}

/// The tool command with the network shut off (egress none) and the
/// registry's own variables removed.
fn command(tool: &Path, isolation: &Isolation) -> tokio::process::Command {
    let mut c = isolation.command(tool);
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
    c.env("NO_PROXY", "").env("no_proxy", "");
    c
}

/// The archive's file name suffix, by its first bytes and media type:
/// GuardDog reads archives by extension. A zip is a wheel only under the
/// wheel media type (a zip sdist is a `.zip`). `None`: not an archive it
/// reads.
pub fn suffix(head: &[u8], ecosystem: &str, media_type: &str) -> Option<&'static str> {
    match head {
        [0x1f, 0x8b, ..] if ecosystem == "npm" => Some("tgz"),
        [0x1f, 0x8b, ..] => Some("tar.gz"),
        [b'P', b'K', 3, 4, ..] if ecosystem == "pypi" && media_type == PYPI_WHEEL => Some("whl"),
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
        // The rule is cut, never the location hash that keeps ids apart.
        id: format!("guarddog:{}:{}", truncate(rule, 170), short_hash(loc)),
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

/// Whether a report value says nothing: null, false, or an empty string,
/// array or object.
fn empty(v: &Value) -> bool {
    match v {
        Value::Null | Value::Bool(false) => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// The findings of a GuardDog JSON report (`guarddog <eco> scan
/// --output-format json`), or why it is no report. Anything but an empty
/// `errors` fails the attempt (a partial scan is no verdict), and so does
/// a risk label this adapter does not know (it could hide a malicious
/// one): an unreadable report is never clean.
pub fn findings(report: &Value) -> Result<Vec<Finding>, Failure> {
    let bad = |m: &str| Failure::new("guarddog.bad_report", m);
    let obj = report
        .as_object()
        .ok_or_else(|| bad("the report is not an object"))?;
    if let Some(errors) = obj.get("errors")
        && !empty(errors)
    {
        return Err(Failure::new(
            "guarddog.tool_failed",
            truncate(&format!("GuardDog reported errors: {errors}"), 2000),
        ));
    }
    if !obj.get("results").is_some_and(Value::is_object) {
        return Err(bad("the report has no results"));
    }
    let Some(label) = report["risk_score"]["label"].as_str() else {
        return Err(bad("the report has no risk_score.label"));
    };
    if !RISK_LABELS.contains(&label) {
        return Err(bad(&format!(
            "unknown risk label `{label}` (GuardDog {PINNED_GUARDDOG} labels: {})",
            RISK_LABELS.join(", ")
        )));
    }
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
        // A report without risk chains: every rule that matched, except
        // capability rules (what a package may do is no finding). A match
        // in a shape this adapter does not know is a finding still, never
        // dropped.
        for (rule, matches) in report["results"].as_object().into_iter().flatten() {
            if rule.starts_with("capability-") || empty(matches) {
                continue;
            }
            let listed: Vec<&Value> = match matches {
                Value::Array(a) => a.iter().collect(),
                other => vec![other],
            };
            for m in listed {
                let (loc, message) = match m {
                    Value::Object(_) => (
                        m["location"].as_str().unwrap_or_default().to_owned(),
                        m["message"].as_str().unwrap_or_default().to_owned(),
                    ),
                    Value::String(t) => (String::new(), t.clone()),
                    other => (String::new(), other.to_string()),
                };
                if seen.insert((rule.clone(), loc.clone())) {
                    out.push(finding(kind, Severity::Medium, rule, &loc, &message));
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
pub async fn tool_version(tool: &Path) -> Result<String, Failure> {
    let mut c = command(tool, &Isolation::Unisolated);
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
            isolation: Isolation::Unisolated,
        }
    }

    /// Whether GuardDog's kernel sandbox works here: a sandboxed scan of
    /// an empty directory succeeds (GuardDog exits 1 when the sandbox is
    /// unavailable and `--no-sandbox` is not given).
    pub async fn sandbox_works(&self) -> bool {
        let Ok(dir) = tempfile::tempdir() else {
            return false;
        };
        let empty = dir.path().join("empty");
        if std::fs::create_dir(&empty).is_err() {
            return false;
        }
        let probe = Self {
            isolation: Isolation::ToolSandbox,
            ..self.clone()
        };
        let c = probe.scan_command("pypi", &empty, dir.path());
        match tokio::time::timeout(std::time::Duration::from_secs(120), run_tool(c, MAX_OUTPUT))
            .await
        {
            Ok(Ok(r)) => r.status.success() && serde_json::from_slice::<Value>(&r.stdout).is_ok(),
            _ => false,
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

    /// The scan command for `path` (in the job's directory `dir`): the
    /// tool's temporary files go in `dir` too (`TMPDIR`), so the package
    /// it extracts goes when the job's directory does, even after a kill.
    pub fn scan_command(&self, eco: &str, path: &Path, dir: &Path) -> tokio::process::Command {
        let mut c = command(&self.tool, &self.isolation);
        c.arg(eco)
            .arg("scan")
            .arg(path)
            .args(["--output-format", "json"])
            .current_dir(dir)
            .env("TMPDIR", dir)
            .env("TEMP", dir)
            .env("TMP", dir);
        if self.isolation != Isolation::ToolSandbox {
            c.arg("--no-sandbox");
        }
        c
    }

    async fn run(
        &self,
        stage: &Stage,
        job: &LeasedJob,
        bytes: std::fs::File,
    ) -> Result<Envelope, Failure> {
        let base = Envelope::for_job(job, &stage.name, &stage.version, &stage.db_epoch);
        let eco = self.ecosystem(job).unwrap_or_default().to_owned();
        let media_type = job.payload["media_type"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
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
            let Some(sfx) = suffix(&head[..n], &eco2, &media_type) else {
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
        let c = self.scan_command(&eco, &path, dir.path());
        let r = run_tool(c, MAX_OUTPUT).await?;
        // No `--exit-non-zero-on-finding` is passed: any other exit than 0
        // is a failed run, whatever it printed (a partial report is no
        // verdict).
        if !r.status.success() {
            return Err(Failure::new(
                "guarddog.tool_failed",
                truncate(
                    &format!("GuardDog exited {}: {}", r.status, r.stderr_tail.trim()),
                    2000,
                ),
            ));
        }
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
        r["risk_score"]["label"] = "suspicious".into();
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

    /// Review F28: a zip is a wheel only under the wheel media type; the
    /// defaults are api-v1's PyPI media types.
    #[test]
    fn archives_are_named_for_guarddog() {
        assert_eq!(
            suffix(&[0x1f, 0x8b, 8, 0], "pypi", PYPI_SDIST),
            Some("tar.gz")
        );
        assert_eq!(suffix(&[0x1f, 0x8b, 8, 0], "npm", "x"), Some("tgz"));
        assert_eq!(suffix(b"PK\x03\x04", "pypi", PYPI_WHEEL), Some("whl"));
        assert_eq!(suffix(b"PK\x03\x04", "pypi", PYPI_SDIST), Some("zip"));
        assert_eq!(suffix(b"STUB", "pypi", PYPI_SDIST), None);
        let d = GuardDog::new("guarddog".into());
        assert_eq!(d.media_types[PYPI_WHEEL], "pypi");
        assert_eq!(d.media_types[PYPI_SDIST], "pypi");
        let mut g = GuardDog::new("guarddog".into());
        assert!(g.set_media_type("x/y", "cargo").is_err());
        g.set_media_type("x/y", "npm").unwrap();
        assert_eq!(g.media_types["x/y"], "npm");
    }

    /// Review F4, F6: `errors` of any non-empty shape, a missing risk
    /// label and one GuardDog 3.2.0 never prints are no verdict.
    #[test]
    fn unreadable_reports_are_never_clean() {
        let clean = recorded("guarddog-npm-clean.json");
        for errors in [
            serde_json::json!("semgrep was killed"),
            serde_json::json!(["semgrep was killed"]),
            serde_json::json!(1),
        ] {
            let mut r = clean.clone();
            r["errors"] = errors.clone();
            assert_eq!(
                findings(&r).unwrap_err().code,
                "guarddog.tool_failed",
                "{errors}"
            );
        }
        for errors in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!({}),
        ] {
            let mut r = clean.clone();
            r["errors"] = errors;
            assert!(findings(&r).unwrap().is_empty());
        }
        let mut r = recorded("guarddog-pypi-evil.json");
        r["risk_score"]["label"] = "critical_risk".into();
        assert_eq!(findings(&r).unwrap_err().code, "guarddog.bad_report");
        r.as_object_mut().unwrap().remove("risk_score");
        assert_eq!(findings(&r).unwrap_err().code, "guarddog.bad_report");
        let mut r = clean;
        r["results"] = serde_json::json!([]);
        assert_eq!(findings(&r).unwrap_err().code, "guarddog.bad_report");
    }

    /// Review F11: without risk chains, a match of any rule but a
    /// capability one is a finding, whatever its shape.
    #[test]
    fn no_match_is_dropped() {
        let mut r = recorded("guarddog-npm-clean.json");
        r["results"]["threat-renamed-family"] = serde_json::json!({ "x.js:1": "eval" });
        r["results"]["metadata-typosquat"] = serde_json::json!("looks like `react`");
        r["results"]["capability-network-outbound"] =
            serde_json::json!([{ "location": "x.js:2", "message": "may use the network" }]);
        let f = findings(&r).unwrap();
        let ids: Vec<&str> = f.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(f.len(), 2, "{ids:?}");
        assert!(
            ids.iter()
                .any(|i| i.starts_with("guarddog:threat-renamed-family:"))
        );
        assert!(
            ids.iter()
                .any(|i| i.starts_with("guarddog:metadata-typosquat:"))
        );
        assert!(f.iter().all(|f| f.kind == FindingKind::Policy));
    }

    /// Review F50: a long rule name is cut before the location hash, so
    /// two locations keep two ids.
    #[test]
    fn long_rule_ids_stay_apart() {
        let rule = "r".repeat(400);
        let a = finding(FindingKind::Policy, Severity::Low, &rule, "a.py:1", "");
        let b = finding(FindingKind::Policy, Severity::Low, &rule, "a.py:2", "");
        assert_ne!(a.id, b.id);
        assert!(a.id.chars().count() <= 200);
    }

    /// Review G4, F13: the scan runs with every proxy at a closed port,
    /// without the registry's variables, and its temporary files in the
    /// job's directory.
    #[test]
    fn the_scan_has_no_network_and_a_private_temp_dir() {
        let mut g = GuardDog::new("guarddog".into());
        g.isolation = Isolation::ToolSandbox;
        let dir = Path::new("/tmp/job-dir");
        let c = g.scan_command("pypi", &dir.join("package.tar.gz"), dir);
        let envs: BTreeMap<String, Option<String>> = c
            .as_std()
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|v| v.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for v in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            assert_eq!(envs[v].as_deref(), Some(NO_NETWORK), "{v}");
        }
        assert_eq!(envs["NO_PROXY"].as_deref(), Some(""));
        assert_eq!(envs["TMPDIR"].as_deref(), Some("/tmp/job-dir"));
        assert_eq!(envs["OPENSEAT_WORKER_TOKEN_FILE"], None, "removed");
        let args: Vec<String> = c
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "pypi",
                "scan",
                "/tmp/job-dir/package.tar.gz",
                "--output-format",
                "json"
            ]
        );
    }

    /// Review F5: a run that exits non-zero is failed even when it printed
    /// a parseable, clean-looking report.
    #[tokio::test]
    async fn a_failed_run_is_no_verdict() {
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("guarddog");
        std::fs::write(
            &tool,
            "#!/bin/sh\necho '{\"results\":{},\"errors\":{},\"risks\":[],\"risk_score\":{\"label\":\"no_risks_detected\"}}'\necho 'semgrep: out of memory' >&2\nexit 1\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let g = GuardDog::new(tool);
        let mut j = job();
        j.payload["media_type"] = PYPI_SDIST.into();
        let mut f = tempfile::tempfile().unwrap();
        std::io::Write::write_all(&mut f, &[0x1f, 0x8b, 8, 0, 0, 0]).unwrap();
        std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(0)).unwrap();
        let stage = Stage {
            name: "guarddog".into(),
            version: VERSION.into(),
            db_epoch: "guarddog:3.2.0".into(),
        };
        let e = g.scan(&stage, &j, f).await.unwrap_err();
        assert_eq!(e.code, "guarddog.tool_failed");
        assert!(e.message.contains("out of memory"), "{}", e.message);
    }

    /// Review F12: in a namespace GuardDog runs through `unshare` and
    /// without its own sandbox; unisolated it runs without its sandbox.
    #[test]
    fn the_scan_runs_under_its_isolation() {
        let mut g = GuardDog::new("guarddog".into());
        g.isolation = Isolation::Namespace("/usr/bin/unshare".into());
        let dir = Path::new("/tmp/job-dir");
        let c = g.scan_command("npm", &dir.join("package.tgz"), dir);
        assert_eq!(c.as_std().get_program(), "/usr/bin/unshare");
        let args: Vec<String> = c
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            &args[..5],
            ["--user", "--map-root-user", "--net", "--", "guarddog"]
        );
        assert_eq!(args.last().map(String::as_str), Some("--no-sandbox"));
        g.isolation = Isolation::Unisolated;
        let c = g.scan_command("npm", &dir.join("package.tgz"), dir);
        assert_eq!(c.as_std().get_program(), "guarddog");
        assert!(c.as_std().get_args().any(|a| a == "--no-sandbox"));
    }
}

//! The scan result envelope v1 (result-envelope.schema.json; spine AD-9;
//! arch-epic E03 AD-61): one typed definition that adapters build and the
//! registry validates, so both read the contract the same way.
//!
//! [`Envelope::parse`] checks a posted `JobResult.result` in full: the
//! shape (strict on the fields the schema names, unknown fields kept), the
//! status/verdict matrix, the limits, and base64 report content. The
//! registry then checks that `subject.digest` and `scanner.name` match the
//! job.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{JobOutcome, JobResult, LeasedJob};

/// The `schema` constant of v1.
pub const SCHEMA: &str = "openseat.scan-result/v1";

/// Total decoded report bytes a result may carry (config-schema.json
/// `scanning.max_report` default, 4 MiB).
pub const MAX_REPORT_BYTES: usize = 4 << 20;

/// A scan's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    Completed,
    Failed,
    Unsupported,
}

impl ScanStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanStatus::Completed => "completed",
            ScanStatus::Failed => "failed",
            ScanStatus::Unsupported => "unsupported",
        }
    }
}

/// A scan's verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanVerdict {
    Clean,
    Findings,
    Malicious,
    Error,
}

impl ScanVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanVerdict::Clean => "clean",
            ScanVerdict::Findings => "findings",
            ScanVerdict::Malicious => "malicious",
            ScanVerdict::Error => "error",
        }
    }
}

/// A finding's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingKind {
    Vuln,
    Malware,
    Secret,
    AiRisk,
    Policy,
}

/// A finding's severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    None,
    Low,
    Medium,
    High,
    Critical,
    Unknown,
}

/// What was scanned.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Subject {
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Who scanned, with which data.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Scanner {
    pub name: String,
    pub version: String,
    /// The data epoch the scan used; `"0"` for adapters without data.
    pub db_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub kind: FindingKind,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixed_in: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A raw report, base64 in transit; the registry stores it as a blob.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub media_type: String,
    pub content: String,
}

impl Report {
    /// A report of these bytes.
    pub fn of(media_type: &str, bytes: &[u8]) -> Self {
        Self {
            media_type: media_type.to_owned(),
            content: base64::engine::general_purpose::STANDARD.encode(bytes),
        }
    }

    /// The decoded bytes, when the content is valid base64.
    pub fn bytes(&self) -> Option<Vec<u8>> {
        base64::engine::general_purpose::STANDARD
            .decode(&self.content)
            .ok()
    }
}

/// The envelope (result-envelope.schema.json v1).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub schema: String,
    pub job_id: String,
    pub subject: Subject,
    pub scanner: Scanner,
    pub status: ScanStatus,
    pub verdict: ScanVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reports: Vec<Report>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// Unknown fields: kept, never read (additive within v1).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn is_uuid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

impl Envelope {
    /// Reads and checks a posted result; `Err` names the first field that
    /// breaks the contract (`jobs.result_invalid {field}`).
    pub fn parse(value: &Value) -> Result<Envelope, String> {
        let e: Envelope = serde_path_to_error::deserialize(value).map_err(|e| {
            let path = e.path().to_string();
            if path == "." || path.is_empty() {
                // A missing top-level field: serde names it in the message.
                let msg = e.inner().to_string();
                msg.split('`').nth(1).unwrap_or("result").to_owned()
            } else {
                path
            }
        })?;
        e.check()?;
        Ok(e)
    }

    /// The schema's rules beyond shape: constants, patterns, limits and
    /// the status/verdict matrix.
    pub fn check(&self) -> Result<(), String> {
        let bad = |f: &str| Err(f.to_owned());
        if self.schema != SCHEMA {
            return bad("schema");
        }
        if !is_uuid(&self.job_id) {
            return bad("job_id");
        }
        if !is_digest(&self.subject.digest) {
            return bad("subject.digest");
        }
        if self.scanner.name.is_empty() {
            return bad("scanner.name");
        }
        if self.scanner.version.is_empty() {
            return bad("scanner.version");
        }
        if self.scanner.db_version.is_empty() {
            return bad("scanner.db_version");
        }
        if self.findings.len() > 10_000 {
            return bad("findings");
        }
        for (i, f) in self.findings.iter().enumerate() {
            let n = f.id.chars().count();
            if n == 0 || n > 200 {
                return bad(&format!("findings[{i}].id"));
            }
            if f.message.chars().count() > 2000 {
                return bad(&format!("findings[{i}].message"));
            }
        }
        if self
            .notes
            .as_ref()
            .is_some_and(|n| n.chars().count() > 2000)
        {
            return bad("notes");
        }
        if self.reports.len() > 8 {
            return bad("reports");
        }
        let mut total = 0usize;
        for (i, r) in self.reports.iter().enumerate() {
            let Some(bytes) = r.bytes() else {
                return bad(&format!("reports[{i}].content"));
            };
            total = total.saturating_add(bytes.len());
        }
        if total > MAX_REPORT_BYTES {
            return bad("reports");
        }
        use ScanStatus as St;
        use ScanVerdict as V;
        let ok = match (self.status, self.verdict) {
            (St::Completed, V::Clean) => self.findings.is_empty(),
            (St::Completed, V::Findings) => !self.findings.is_empty(),
            (St::Completed, V::Malicious) => {
                self.findings.iter().any(|f| f.kind == FindingKind::Malware)
            }
            (St::Completed, V::Error) => false,
            (St::Failed | St::Unsupported, V::Error) => self.findings.is_empty(),
            (St::Failed | St::Unsupported, _) => false,
        };
        if !ok {
            let verdict_wrong = (self.status == St::Completed) == (self.verdict == V::Error);
            return bad(if verdict_wrong { "verdict" } else { "findings" });
        }
        Ok(())
    }

    /// A new envelope for `job`, by adapter `name` at `version` on data
    /// `db_version`: subject from the job's payload, status `completed`
    /// and verdict `clean` until set.
    pub fn for_job(job: &LeasedJob, name: &str, version: &str, db_version: &str) -> Self {
        let text = |k: &str| job.payload[k].as_str().map(str::to_owned);
        Envelope {
            schema: SCHEMA.to_owned(),
            job_id: job.id.clone(),
            subject: Subject {
                digest: text("digest").unwrap_or_default(),
                media_type: text("media_type"),
                purl: text("purl"),
                extra: Map::new(),
            },
            scanner: Scanner {
                name: name.to_owned(),
                version: version.to_owned(),
                db_version: db_version.to_owned(),
                vendor: Some("openseat".to_owned()),
                extra: Map::new(),
            },
            status: ScanStatus::Completed,
            verdict: ScanVerdict::Clean,
            started_at: Some(registry_types::time::rfc3339(registry_types::time::now_ms())),
            finished_at: None,
            findings: Vec::new(),
            reports: Vec::new(),
            notes: None,
            extra: Map::new(),
        }
    }

    /// Completed with these findings: `malicious` when one is malware,
    /// `findings` when any, else `clean`.
    #[must_use]
    pub fn completed(mut self, findings: Vec<Finding>) -> Self {
        self.status = ScanStatus::Completed;
        self.verdict = if findings.iter().any(|f| f.kind == FindingKind::Malware) {
            ScanVerdict::Malicious
        } else if findings.is_empty() {
            ScanVerdict::Clean
        } else {
            ScanVerdict::Findings
        };
        self.findings = findings;
        self
    }

    /// The adapter cannot scan this file (its media type or package
    /// ecosystem): `unsupported`, verdict `error`, not retried.
    #[must_use]
    pub fn unsupported(mut self, why: &str) -> Self {
        self.status = ScanStatus::Unsupported;
        self.verdict = ScanVerdict::Error;
        self.findings.clear();
        self.notes = Some(why.chars().take(2000).collect());
        self
    }

    #[must_use]
    pub fn with_report(mut self, report: Report) -> Self {
        self.reports.push(report);
        self
    }

    /// The `JobResult` posting this envelope for `job` (outcome `done`).
    pub fn into_result(mut self, job: &LeasedJob) -> JobResult {
        self.finished_at = Some(registry_types::time::rfc3339(registry_types::time::now_ms()));
        JobResult {
            fencing: job.fencing,
            idempotency_key: job.idempotency_key.clone(),
            outcome: JobOutcome::Done,
            result: Some(serde_json::to_value(&self).unwrap_or(Value::Null)),
            error: None,
        }
    }
}

/// A malware finding.
pub fn malware(id: &str, message: &str) -> Finding {
    Finding {
        id: id.to_owned(),
        aliases: Vec::new(),
        kind: FindingKind::Malware,
        severity: Severity::Critical,
        cvss: None,
        location: None,
        message: message.to_owned(),
        fixed_in: Vec::new(),
        url: None,
        stage: None,
        extra: Map::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn job() -> LeasedJob {
        LeasedJob {
            id: "01890a5d-ac96-774b-bcce-b302099a8057".into(),
            kind: "scan".into(),
            pool: "scanners".into(),
            fencing: 3,
            attempt: 1,
            lease_expires_at: String::new(),
            lease_ttl_ms: 60_000,
            timeout_ms: 60_000,
            idempotency_key: "scan:k".into(),
            payload: json!({
                "digest": format!("sha256:{}", "ab".repeat(32)),
                "media_type": "application/vnd.openseat.stub.archive",
                "purl": "pkg:generic/demo@1.0",
            }),
        }
    }

    #[test]
    fn built_envelopes_parse_and_round_trip() {
        let e = Envelope::for_job(&job(), "osv", "0.1.0", "osv:1")
            .completed(vec![malware("MAL-1", "known malicious")])
            .with_report(Report::of("application/json", b"{}"));
        assert_eq!(e.verdict, ScanVerdict::Malicious);
        let r = e.into_result(&job());
        let v = r.result.unwrap();
        assert_eq!(v["schema"], SCHEMA);
        assert_eq!(v["findings"][0]["kind"], "malware");
        let back = Envelope::parse(&v).unwrap();
        assert_eq!(back.findings.len(), 1);
        let clean = Envelope::for_job(&job(), "osv", "0.1.0", "osv:1").completed(vec![]);
        assert_eq!(clean.verdict, ScanVerdict::Clean);
        let un = Envelope::for_job(&job(), "osv", "0.1.0", "osv:1").unsupported("no ecosystem");
        assert!(Envelope::parse(&serde_json::to_value(&un).unwrap()).is_ok());
    }

    #[test]
    fn broken_envelopes_name_their_field() {
        let good =
            serde_json::to_value(Envelope::for_job(&job(), "osv", "1", "0").completed(vec![]))
                .unwrap();
        let field = |f: &dyn Fn(&mut Value)| {
            let mut v = good.clone();
            f(&mut v);
            Envelope::parse(&v).unwrap_err()
        };
        assert_eq!(field(&|v| v["schema"] = json!("x")), "schema");
        assert_eq!(field(&|v| v["job_id"] = json!("nope")), "job_id");
        assert_eq!(
            field(&|v| v["subject"]["digest"] = json!("sha256:AB")),
            "subject.digest"
        );
        assert_eq!(
            field(&|v| v["scanner"]["db_version"] = json!("")),
            "scanner.db_version"
        );
        assert_eq!(
            field(&|v| {
                v.as_object_mut().unwrap().remove("findings");
            }),
            "findings"
        );
        assert_eq!(field(&|v| v["verdict"] = json!("findings")), "findings");
        assert_eq!(field(&|v| v["verdict"] = json!("error")), "verdict");
        assert_eq!(field(&|v| v["status"] = json!("failed")), "verdict");
        assert_eq!(field(&|v| v["status"] = json!("maybe")), "status");
        assert_eq!(
            field(&|v| v["reports"] = json!([{ "media_type": "x", "content": "%%%" }])),
            "reports[0].content"
        );
        // Malicious needs a malware finding.
        assert_eq!(
            field(&|v| {
                v["verdict"] = json!("malicious");
                v["findings"] =
                    json!([{ "id": "CVE-1", "kind": "vuln", "severity": "high", "message": "m" }]);
            }),
            "findings"
        );
        // Review F29: at most 8 reports, at most MAX_REPORT_BYTES decoded.
        let one = json!({ "media_type": "x", "content": "eA==" });
        assert_eq!(
            field(&|v| v["reports"] = json!(vec![one.clone(); 9])),
            "reports"
        );
        assert!(
            Envelope::parse(&{
                let mut v = good.clone();
                v["reports"] = json!(vec![one.clone(); 8]);
                v
            })
            .is_ok()
        );
        let big = Report::of("x", &vec![0u8; MAX_REPORT_BYTES + 1]);
        assert_eq!(field(&|v| v["reports"] = json!([big])), "reports");
        let fits = Report::of("x", &vec![0u8; MAX_REPORT_BYTES]);
        assert!(
            Envelope::parse(&{
                let mut v = good.clone();
                v["reports"] = json!([fits]);
                v
            })
            .is_ok()
        );
        // Unknown fields are kept and ignored.
        let mut extra = good.clone();
        extra["x-vendor"] = json!({ "a": 1 });
        let e = Envelope::parse(&extra).unwrap();
        assert_eq!(e.extra["x-vendor"], json!({ "a": 1 }));
    }
}

//! The push bridge (spine AD-9; arch-epic E03 AD-70; push-bridge.yaml):
//! HTTP-only scanners take part through an ordinary lease worker. For
//! each bridged adapter the bridge leases that adapter's scan jobs with a
//! worker token holding `(jobs:lease, pool/<pool>)` and `(jobs:lease,
//! scanner/<adapter>)` (one token for all, or one per adapter), POSTs the
//! job's signed blob URL to the scanner's `/scan`, polls
//! `/scan/{id}/report` (Harbor's 302 + Retry-After), heartbeats meanwhile,
//! and posts the translated result envelope under the job's fencing
//! number. The registry never calls the scanner; the scanner only GETs the
//! signed URL. The adapter's registration declares the egress (normally
//! `content(<scanner host>)`), so the registry decides which bytes it may
//! see (AD-60).

use registry_worker_kit::envelope::{Envelope, Finding, FindingKind, Report, Severity};
use registry_worker_kit::scan_worker::{Failure, Scan, Stage, truncate};
use registry_worker_kit::{BoxFuture, LeasedJob};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// This bridge's version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The native report: a scan result envelope v1.
pub const NATIVE: &str = "application/vnd.openseat.scan-result.v1+json";
/// Harbor's vulnerability report 1.1, translated.
pub const HARBOR_1_1: &str = "application/vnd.security.vulnerability.report; version=1.1";
/// The Harbor metadata property naming the scanner's data epoch.
pub const HARBOR_DB_PROPERTY: &str = "harbor.scanner-adapter/vulnerability-database-updated-at";
/// The native metadata property naming it (preferred when present).
pub const NATIVE_DB_PROPERTY: &str = "openseat.scanner/db-version";

/// The bridge's TOML (push-bridge.yaml `x-bridge-config`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeConfig {
    /// The registry's base URL.
    pub registry_url: String,
    /// The worker token of every bridged adapter without its own.
    pub token_file: Option<PathBuf>,
    /// This worker's name in leases.
    pub worker: Option<String>,
    /// How often `/metadata` is read again for a new data epoch.
    #[serde(default = "ten_minutes")]
    pub metadata_refresh: String,
    pub bridged: Vec<Bridged>,
}

fn ten_minutes() -> String {
    "10m".to_owned()
}

/// One bridged adapter.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bridged {
    /// Its registration name in registry.toml.
    pub adapter: String,
    /// The scanner's API base (`https://…`; `http://` only to a loopback
    /// address).
    pub scanner_base: String,
    /// A file holding a bearer token for the scanner.
    pub scanner_auth_file: Option<PathBuf>,
    /// This adapter's own worker token (default: the top-level one).
    pub token_file: Option<PathBuf>,
    /// The report media type asked for: [`NATIVE`] or [`HARBOR_1_1`].
    #[serde(default = "native")]
    pub report_media_type: String,
    /// Wait between polls when the scanner names none.
    #[serde(default = "two_seconds")]
    pub poll_interval: String,
    #[serde(default = "four")]
    pub max_concurrent: u32,
}

fn native() -> String {
    NATIVE.to_owned()
}
fn two_seconds() -> String {
    "2s".to_owned()
}
fn four() -> u32 {
    4
}

/// Parses `<n>ms|s|m|h`.
pub fn parse_duration(text: &str) -> Option<Duration> {
    let t = text.trim();
    let (n, unit) = t
        .find(|c: char| !c.is_ascii_digit())
        .map(|i| t.split_at(i))?;
    let n: u64 = n.parse().ok()?;
    match unit {
        "ms" => Some(Duration::from_millis(n)),
        "s" => Some(Duration::from_secs(n)),
        "m" => Some(Duration::from_secs(n * 60)),
        "h" => Some(Duration::from_secs(n * 3600)),
        _ => None,
    }
}

/// Whether `host` is a loopback address: `localhost`, an IPv4 address in
/// 127.0.0.0/8 or `[::1]` (never a name that merely starts with `127.`).
fn loopback(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.is_loopback())
        || host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .and_then(|h| h.parse::<std::net::Ipv6Addr>().ok())
            .is_some_and(|a| a.is_loopback())
}

/// The scheme and host of an `http(s)://host[:port]/…` URL; `None` for
/// anything else, userinfo (`user@host`) included: the host the bridge
/// sends its token to is the one it checked.
fn url_host(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') || authority.is_empty() {
        return None;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) if !authority.ends_with(']') => return None,
        _ => authority,
    };
    (!host.is_empty()).then_some((scheme, host))
}

impl BridgeConfig {
    /// Reads and checks the TOML; `Err` names the key.
    pub fn parse(text: &str) -> Result<Self, String> {
        let c: BridgeConfig = toml::from_str(text).map_err(|e| e.to_string())?;
        if c.bridged.is_empty() {
            return Err("bridged: at least one [[bridged]] adapter".to_owned());
        }
        match parse_duration(&c.metadata_refresh) {
            Some(d) if d >= Duration::from_secs(1) => {}
            _ => return Err("metadata_refresh: a duration of at least 1s".to_owned()),
        }
        let mut names = std::collections::BTreeSet::new();
        for (i, b) in c.bridged.iter().enumerate() {
            let key = |k: &str| format!("bridged[{i}].{k}");
            let ok_name = !b.adapter.is_empty()
                && b.adapter.len() <= 63
                && b.adapter
                    .bytes()
                    .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == b'-')
                && !b.adapter.starts_with('-');
            if !ok_name {
                return Err(format!(
                    "{}: an adapter name matches ^[a-z0-9][a-z0-9-]{{0,62}}$",
                    key("adapter")
                ));
            }
            if !names.insert(b.adapter.clone()) {
                return Err(format!(
                    "{}: `{}` is bridged twice",
                    key("adapter"),
                    b.adapter
                ));
            }
            match url_host(&b.scanner_base) {
                Some(("https", h)) if !h.is_empty() => {}
                Some(("http", h)) if loopback(h) => {}
                _ => {
                    return Err(format!(
                        "{}: an https:// URL (http:// only to a loopback address)",
                        key("scanner_base")
                    ));
                }
            }
            if b.report_media_type != NATIVE && b.report_media_type != HARBOR_1_1 {
                return Err(format!(
                    "{}: `{NATIVE}` or `{HARBOR_1_1}`",
                    key("report_media_type")
                ));
            }
            match parse_duration(&b.poll_interval) {
                Some(d) if d >= Duration::from_millis(50) && d <= Duration::from_secs(30) => {}
                _ => {
                    return Err(format!(
                        "{}: a duration from 50ms to 30s",
                        key("poll_interval")
                    ));
                }
            }
            if b.max_concurrent == 0 || b.max_concurrent > 64 {
                return Err(format!("{}: from 1 to 64", key("max_concurrent")));
            }
            if b.token_file.is_none() && c.token_file.is_none() {
                return Err(format!(
                    "{}: no worker token (set it here or at the top)",
                    key("token_file")
                ));
            }
        }
        Ok(c)
    }
}

/// An HTTP answer, read whole.
#[derive(Clone, Debug)]
pub struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
    /// Seconds from `Retry-After` or `Refresh-After`.
    pub retry_after: Option<u64>,
}

/// The HTTP client the bridge talks to scanners with (blocking calls on
/// a thread of their own).
#[derive(Clone)]
pub struct ScannerClient {
    agent: ureq::Agent,
    base: String,
    auth: Option<String>,
}

fn scanner_error(m: impl Into<String>) -> Failure {
    Failure::new("jobs.scanner_error", truncate(&m.into(), 2000))
}

impl ScannerClient {
    pub fn new(base: &str, auth: Option<String>) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        Self {
            agent,
            base: base.trim_end_matches('/').to_owned(),
            auth,
        }
    }

    async fn call(
        &self,
        method: &'static str,
        path: String,
        accept: Option<String>,
        body: Option<Value>,
    ) -> Result<Answer, Failure> {
        let (agent, url, auth) = (
            self.agent.clone(),
            format!("{}{path}", self.base),
            self.auth.clone(),
        );
        tokio::task::spawn_blocking(move || {
            let resp = match (method, body) {
                ("POST", Some(b)) => {
                    let mut r = agent.post(&url);
                    if let Some(a) = &auth {
                        r = r.header("Authorization", &format!("Bearer {a}"));
                    }
                    r.send_json(&b)
                }
                _ => {
                    let mut r = agent.get(&url);
                    if let Some(a) = &auth {
                        r = r.header("Authorization", &format!("Bearer {a}"));
                    }
                    if let Some(a) = &accept {
                        r = r.header("Accept", a);
                    }
                    r.call()
                }
            };
            let mut resp =
                resp.map_err(|e| scanner_error(format!("the scanner is unreachable: {e}")))?;
            let header = |n: &str| {
                resp.headers()
                    .get(n)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok())
            };
            let retry_after = header("retry-after").or_else(|| header("refresh-after"));
            let status = resp.status().as_u16();
            let body = resp
                .body_mut()
                .with_config()
                .limit(16 << 20)
                .read_to_vec()
                .map_err(|e| scanner_error(format!("reading the scanner's answer: {e}")))?;
            Ok(Answer {
                status,
                body,
                retry_after,
            })
        })
        .await
        .map_err(|e| scanner_error(e.to_string()))?
    }

    /// Why this scanner may not be sent `payload`'s job: its host is not
    /// loopback and not among the registration's `egress_hosts` the
    /// registry put in the job (none for egress `none` or `metadata`).
    pub fn host_refused(&self, payload: &Value) -> Option<String> {
        let host = url_host(&self.base).map(|(_, h)| h).unwrap_or_default();
        let named: Vec<&str> = if payload["egress"] == "content" {
            payload["egress_hosts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect()
        } else {
            Vec::new()
        };
        if loopback(host) || named.iter().any(|n| n.eq_ignore_ascii_case(host)) {
            return None;
        }
        Some(truncate(
            &format!(
                "the scanner at `{host}` is not a host the registration may send content to ({}, egress {})",
                if named.is_empty() {
                    "none named".to_owned()
                } else {
                    named.join(", ")
                },
                payload["egress"].as_str().unwrap_or("unknown")
            ),
            2000,
        ))
    }

    /// `GET /metadata`.
    pub async fn metadata(&self) -> Result<Value, Failure> {
        let a = self
            .call(
                "GET",
                "/metadata".into(),
                Some("application/json".into()),
                None,
            )
            .await?;
        if a.status != 200 {
            return Err(scanner_error(format!(
                "GET /metadata answered {}",
                a.status
            )));
        }
        serde_json::from_slice(&a.body).map_err(|e| scanner_error(format!("GET /metadata: {e}")))
    }
}

/// What `/metadata` tells the bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub name: String,
    pub vendor: Option<String>,
    pub version: String,
    /// The scanner's data epoch (`"0"` when it names none).
    pub db_version: String,
    /// The media types it consumes.
    pub consumes: Vec<String>,
}

impl Metadata {
    pub fn parse(v: &Value) -> Result<Self, Failure> {
        let s = &v["scanner"];
        let (Some(name), Some(version)) = (s["name"].as_str(), s["version"].as_str()) else {
            return Err(scanner_error(
                "GET /metadata names no scanner name and version",
            ));
        };
        let props = &v["properties"];
        let db_version = props[NATIVE_DB_PROPERTY]
            .as_str()
            .or_else(|| props[HARBOR_DB_PROPERTY].as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("0")
            .to_owned();
        let consumes = v["capabilities"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|c| {
                c["consumes_mime_types"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .filter_map(|m| m.as_str().map(str::to_owned))
            .collect();
        Ok(Self {
            name: name.to_owned(),
            vendor: s["vendor"].as_str().map(str::to_owned),
            version: version.to_owned(),
            db_version,
            consumes,
        })
    }

    /// The stage the bridge announces for `adapter`.
    pub fn stage(&self, adapter: &str) -> Stage {
        Stage {
            name: adapter.to_owned(),
            version: self.version.clone(),
            db_epoch: self.db_version.clone(),
        }
    }
}

fn harbor_severity(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "negligible" => Severity::None,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Unknown,
    }
}

/// A scanner-given link, kept only when it is an `http(s)` URL (never
/// `javascript:` or `data:` reaching the registry's UI and API readers).
fn web_link(url: Option<&str>) -> Option<String> {
    let u = url?.trim();
    let lower = u.to_ascii_lowercase();
    ((lower.starts_with("https://") || lower.starts_with("http://"))
        && !u.chars().any(char::is_control))
    .then(|| truncate(u, 2000))
}

/// Whether a scan id may go into the report path: letters, digits, `.`,
/// `_`, `-`, at most 128, never `.` or `..` (the bridge sends its token
/// with that GET).
fn safe_scan_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Translates a Harbor 1.1 report into findings (push-bridge.yaml
/// `translation_harbor_1_1`): every entry a `vuln`.
pub fn harbor_findings(report: &Value) -> Result<Vec<Finding>, Failure> {
    let Some(vulns) = report["vulnerabilities"].as_array() else {
        return Err(Failure::new(
            "push_bridge.bad_report",
            "the Harbor report has no vulnerabilities list",
        ));
    };
    let mut out = Vec::with_capacity(vulns.len());
    for v in vulns {
        let Some(id) = v["id"].as_str().filter(|s| !s.is_empty()) else {
            return Err(Failure::new(
                "push_bridge.bad_report",
                "a Harbor vulnerability has no id",
            ));
        };
        let package = v["package"].as_str().unwrap_or_default();
        let version = v["version"].as_str().unwrap_or_default();
        let fix = v["fix_version"].as_str().unwrap_or_default();
        let description = v["description"].as_str().unwrap_or_default();
        out.push(Finding {
            id: truncate(id, 200),
            aliases: Vec::new(),
            kind: FindingKind::Vuln,
            severity: harbor_severity(v["severity"].as_str().unwrap_or_default()),
            cvss: None,
            location: (!package.is_empty())
                .then(|| truncate(&format!("{package}@{version}"), 1000)),
            message: truncate(
                if description.is_empty() {
                    id
                } else {
                    description
                },
                2000,
            ),
            fixed_in: if fix.is_empty() {
                Vec::new()
            } else {
                vec![fix.to_owned()]
            },
            url: web_link(v["links"][0].as_str()),
            stage: None,
            extra: Map::new(),
        });
    }
    Ok(out)
}

/// The envelope a report makes for `job`, as the bridge posts it:
/// `scanner.name` is the registration, `scanner.db_version` the epoch the
/// bridge announced (what the scanner's `/metadata` says), and the job id
/// and subject are the job's.
pub fn translate(
    media_type: &str,
    body: &[u8],
    job: &LeasedJob,
    stage: &Stage,
    meta: &Metadata,
) -> Result<Envelope, Failure> {
    let bad = |m: String| Failure::new("push_bridge.bad_report", truncate(&m, 2000));
    let report: Value =
        serde_json::from_slice(body).map_err(|e| bad(format!("the report is not JSON: {e}")))?;
    let base = Envelope::for_job(job, &stage.name, &stage.version, &stage.db_epoch);
    let want = job.payload["digest"].as_str().unwrap_or_default();
    let mut env = if media_type == NATIVE {
        let mut e: Envelope = serde_json::from_value(report)
            .map_err(|e| bad(format!("the native report is no envelope: {e}")))?;
        // The report is of these bytes, or it is no answer to this job (a
        // replayed or cached report of other bytes).
        if e.subject.digest != want {
            return Err(bad(format!(
                "the report is of {}, not of the job's {want}",
                e.subject.digest
            )));
        }
        for f in &mut e.findings {
            f.url = web_link(f.url.as_deref());
        }
        e.job_id = base.job_id.clone();
        e.subject = base.subject.clone();
        let version = std::mem::take(&mut e.scanner.version);
        e.scanner = base.scanner.clone();
        if !version.is_empty() {
            e.scanner.version = version;
        }
        e.scanner.vendor = meta.vendor.clone().or(e.scanner.vendor);
        e
    } else {
        // Harbor reports may name the artifact; when they do it must be
        // this job's (scan id and request id are the scanner's word only).
        if let Some(d) = report["artifact"]["digest"].as_str()
            && d != want
        {
            return Err(bad(format!(
                "the report is of {d}, not of the job's {want}"
            )));
        }
        if let Some(m) = report["artifact"]["mime_type"].as_str()
            && Some(m) != job.payload["media_type"].as_str()
        {
            return Err(bad(format!(
                "the report is of a {m}, not of the job's media type"
            )));
        }
        let mut e = base.completed(harbor_findings(&report)?);
        if let Some(v) = report["scanner"]["version"]
            .as_str()
            .filter(|v| !v.is_empty())
        {
            e.scanner.version = v.to_owned();
        }
        e.scanner.vendor = report["scanner"]["vendor"]
            .as_str()
            .map(str::to_owned)
            .or_else(|| meta.vendor.clone());
        if body.len() <= registry_worker_kit::envelope::MAX_REPORT_BYTES {
            e = e.with_report(Report::of(HARBOR_1_1, body));
        }
        e
    };
    match env.status {
        registry_worker_kit::envelope::ScanStatus::Completed => {}
        registry_worker_kit::envelope::ScanStatus::Unsupported => {
            let why = env
                .notes
                .take()
                .unwrap_or_else(|| "the scanner cannot scan this file".into());
            return Ok(
                Envelope::for_job(job, &stage.name, &stage.version, &stage.db_epoch)
                    .unsupported(&why),
            );
        }
        registry_worker_kit::envelope::ScanStatus::Failed => {
            return Err(scanner_error(format!(
                "the scanner failed: {}",
                env.notes.take().unwrap_or_default()
            )));
        }
    }
    env.check().map_err(|f| {
        bad(format!(
            "the translated envelope breaks the contract at {f}"
        ))
    })?;
    Ok(env)
}

/// One bridged scanner as a [`Scan`].
pub struct Bridge {
    pub adapter: String,
    pub client: ScannerClient,
    pub report_media_type: String,
    pub poll_interval: Duration,
    pub meta: Metadata,
}

/// How long a wait the scanner asked for may be (push-bridge.yaml: its
/// Retry-After wins, clamped to [1 s, 30 s]).
pub fn clamp_retry(secs: Option<u64>, default: Duration) -> Duration {
    match secs {
        Some(s) => Duration::from_secs(s.clamp(1, 30)),
        None => default,
    }
}

impl Bridge {
    /// Polling stops at `timeout − 5 s` (half the timeout when that is
    /// shorter), so the failure is posted while the lease still holds.
    pub fn poll_deadline(timeout: Duration) -> Duration {
        timeout
            .saturating_sub(Duration::from_secs(5))
            .max(timeout / 2)
    }

    async fn run(&self, stage: &Stage, job: &LeasedJob) -> Result<Envelope, Failure> {
        let start = tokio::time::Instant::now();
        let deadline =
            start + Self::poll_deadline(registry_worker_kit::scan_worker::job_timeout(job));
        let past = |what: &str| {
            Failure::new(
                "push_bridge.poll_timeout",
                format!("the scanner gave no report before the job's timeout ({what})"),
            )
        };
        let p = &job.payload;
        // The registry names the hosts this adapter's registration may
        // send content to (`egress_hosts`, story 3.4 review F15): a
        // scanner elsewhere never gets the signed URL. A scanner on
        // loopback stays on this host.
        if let Some(why) = self.client.host_refused(p) {
            return Err(Failure::new("push_bridge.egress_refused", why));
        }
        if !p["blob_url"].is_string() {
            return Err(Failure::new(
                "push_bridge.blob_unreadable",
                "the job carries no blob URL",
            ));
        }
        let mut artifact = json!({
            "url": p["blob_url"], "digest": p["digest"], "mime_type": p["media_type"],
        });
        if let Some(size) = p["size"].as_u64() {
            artifact["size"] = json!(size);
        }
        if let Some(purl) = p["purl"].as_str() {
            artifact["purl"] = json!(purl);
        }
        let request = json!({ "artifact": artifact, "request_id": job.id });
        // Submit; a busy scanner (503) is asked again after Retry-After.
        let scan_id = loop {
            let a = self
                .client
                .call("POST", "/scan".into(), None, Some(request.clone()))
                .await?;
            match a.status {
                200..=202 => {
                    let v: Value = serde_json::from_slice(&a.body).unwrap_or(Value::Null);
                    match v["id"].as_str().filter(|s| !s.is_empty()) {
                        Some(id) if safe_scan_id(id) => break id.to_owned(),
                        Some(id) => {
                            return Err(scanner_error(format!(
                                "POST /scan answered a scan id the bridge does not send back: {}",
                                truncate(id, 200)
                            )));
                        }
                        None => return Err(scanner_error("POST /scan answered no scan id")),
                    }
                }
                422 => {
                    return Ok(Envelope::for_job(
                        job,
                        &stage.name,
                        &stage.version,
                        &stage.db_epoch,
                    )
                    .unsupported("the scanner does not support this media type (422)"));
                }
                503 => {
                    let wait = clamp_retry(a.retry_after, self.poll_interval);
                    if tokio::time::Instant::now() + wait >= deadline {
                        return Err(past("busy"));
                    }
                    tokio::time::sleep(wait).await;
                }
                s => return Err(scanner_error(format!("POST /scan answered {s}"))),
            }
        };
        // Poll for the report (Harbor: 302 until ready).
        let path = format!("/scan/{scan_id}/report");
        loop {
            let a = self
                .client
                .call(
                    "GET",
                    path.clone(),
                    Some(self.report_media_type.clone()),
                    None,
                )
                .await?;
            match a.status {
                200 => return translate(&self.report_media_type, &a.body, job, stage, &self.meta),
                302 | 202 => {
                    let wait = clamp_retry(a.retry_after, self.poll_interval);
                    if tokio::time::Instant::now() + wait >= deadline {
                        return Err(past("still running"));
                    }
                    tokio::time::sleep(wait).await;
                }
                404 => {
                    return Err(scanner_error(format!(
                        "the scanner lost scan {scan_id} (404)"
                    )));
                }
                s => return Err(scanner_error(format!("GET {path} answered {s}"))),
            }
        }
    }
}

impl Scan for Bridge {
    fn unsupported(&self, _: &Stage, job: &LeasedJob) -> Option<String> {
        let mt = job.payload["media_type"].as_str().unwrap_or_default();
        (!self.meta.consumes.iter().any(|c| c == mt))
            .then(|| format!("the scanner {} does not consume `{mt}`", self.meta.name))
    }

    fn scan(
        &self,
        stage: &Stage,
        job: &LeasedJob,
        _bytes: std::fs::File,
    ) -> BoxFuture<'_, Result<Envelope, Failure>> {
        let (stage, job) = (stage.clone(), job.clone());
        Box::pin(async move { self.run(&stage, &job).await })
    }

    /// The scanner reads the bytes by the signed URL; the bridge never does.
    fn reads_bytes_itself(&self) -> bool {
        true
    }
}

/// A token read from `path`: trimmed, never empty.
fn read_token(path: &std::path::Path) -> Result<String, String> {
    let t = std::fs::read_to_string(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .trim()
        .to_owned();
    if t.is_empty() {
        return Err(format!("{}: the file is empty", path.display()));
    }
    Ok(t)
}

/// How a bridged adapter's worker ended: by itself (a panic or a return)
/// or because the bridge stopped it.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    /// The scanner names another (version, epoch): start again at once.
    NewEpoch,
    /// The worker ended by itself: start again after a pause.
    ByItself,
    /// The bridge is stopping.
    Stop,
}

/// Waits for `run` (a bridged adapter's worker) while reading the
/// scanner's metadata every `refresh`, and ends it: on a new epoch, when
/// `stop` turns true, or when it ended by itself (never awaited twice).
pub async fn supervise<F>(
    run: &mut tokio::task::JoinHandle<()>,
    inner: &tokio::sync::watch::Sender<bool>,
    refresh: Duration,
    stop: &mut tokio::sync::watch::Receiver<bool>,
    mut changed: impl FnMut() -> F,
) -> Ended
where
    F: std::future::Future<Output = bool>,
{
    let mut finished = false;
    let ended = loop {
        tokio::select! {
            r = &mut *run => {
                finished = true;
                if let Err(e) = r {
                    eprintln!("warn: a bridged worker ended: {e}");
                }
                break Ended::ByItself;
            }
            () = tokio::time::sleep(refresh) => {}
            _ = stop.changed() => break Ended::Stop,
        }
        if *stop.borrow() {
            break Ended::Stop;
        }
        if changed().await {
            break Ended::NewEpoch;
        }
    };
    let _ = inner.send(true);
    if !finished {
        let _ = (&mut *run).await;
    }
    ended
}

/// Runs the bridge until `stop` turns true: for every bridged adapter, a
/// lease worker with that adapter's worker token, announcing the epoch
/// the scanner's `/metadata` names, and started again when a later read
/// (every `metadata_refresh`) names another (scanner-adapter.yaml
/// `epochs`). Every token file is read before any adapter starts.
pub async fn serve(
    cfg: BridgeConfig,
    stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    let worker = cfg
        .worker
        .clone()
        .unwrap_or_else(|| "push-bridge".to_owned());
    let refresh = parse_duration(&cfg.metadata_refresh).unwrap_or(Duration::from_secs(600));
    let mut ready = Vec::new();
    let mut problems = Vec::new();
    for b in cfg.bridged {
        let token_file = b
            .token_file
            .clone()
            .or(cfg.token_file.clone())
            .unwrap_or_default();
        let token = read_token(&token_file);
        let auth = b.scanner_auth_file.as_deref().map(read_token).transpose();
        match (token, auth) {
            (Ok(t), Ok(a)) => ready.push((b, t, a)),
            (t, a) => problems.extend(t.err().into_iter().chain(a.err())),
        }
    }
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    let mut tasks = tokio::task::JoinSet::new();
    for (b, token, auth) in ready {
        let lease: Arc<dyn registry_worker_kit::LeaseClient> = Arc::new(
            registry_worker_kit::HttpLeaseClient::new(&cfg.registry_url, &token),
        );
        let scanner = ScannerClient::new(&b.scanner_base, auth);
        let poll = parse_duration(&b.poll_interval).unwrap_or(Duration::from_secs(2));
        let worker = format!("{worker}-{}", b.adapter);
        let mut stop = stop.clone();
        tasks.spawn(async move {
            let warn = |m: String| eprintln!("warn: {}: {m}", b.adapter);
            loop {
                // The scanner's identity and epoch, until it answers.
                let meta = loop {
                    match scanner.metadata().await.and_then(|v| Metadata::parse(&v)) {
                        Ok(m) => break m,
                        Err(e) => warn(format!("GET /metadata: {}", e.message)),
                    }
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_secs(2)) => {}
                        _ = stop.changed() => return,
                    }
                    if *stop.borrow() {
                        return;
                    }
                };
                let bridge = Bridge {
                    adapter: b.adapter.clone(),
                    client: scanner.clone(),
                    report_media_type: b.report_media_type.clone(),
                    poll_interval: poll,
                    meta: meta.clone(),
                };
                let w = registry_worker_kit::scan_worker::ScanWorker::new(
                    lease.clone(),
                    vec![meta.stage(&b.adapter)],
                    &worker,
                    "push_bridge",
                    b.max_concurrent,
                    Arc::new(bridge),
                );
                let (inner, rx) = tokio::sync::watch::channel(false);
                let mut run = tokio::spawn(w.run(rx));
                // Until stopped, or the scanner names another epoch.
                let (scanner, adapter, meta) = (&scanner, &b.adapter, &meta);
                let ended = supervise(&mut run, &inner, refresh, &mut stop, || async move {
                    match scanner.metadata().await.and_then(|v| Metadata::parse(&v)) {
                        Ok(m) => m.stage(adapter) != meta.stage(adapter),
                        Err(e) => {
                            eprintln!("warn: {adapter}: GET /metadata: {}", e.message);
                            false
                        }
                    }
                })
                .await;
                match ended {
                    Ended::Stop => return,
                    Ended::NewEpoch => {}
                    // Not a tight loop against the scanner and the registry.
                    Ended::ByItself => {
                        tokio::select! {
                            () = tokio::time::sleep(Duration::from_secs(2)) => {}
                            _ = stop.changed() => return,
                        }
                    }
                }
            }
        });
    }
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job() -> LeasedJob {
        LeasedJob {
            id: "01890a5d-ac96-774b-bcce-b302099a8057".into(),
            kind: "scan".into(),
            pool: "scanners".into(),
            fencing: 7,
            attempt: 1,
            lease_expires_at: String::new(),
            lease_ttl_ms: 1000,
            timeout_ms: 60_000,
            idempotency_key: "k".into(),
            payload: json!({ "digest": format!("sha256:{}", "a".repeat(64)), "media_type": "m" }),
        }
    }

    fn meta() -> Metadata {
        Metadata::parse(&json!({
            "scanner": { "name": "trivy-like", "vendor": "acme", "version": "0.9" },
            "capabilities": [{ "consumes_mime_types": ["m"] }],
            "properties": { HARBOR_DB_PROPERTY: "2026-12-01T00:00:00Z" }
        }))
        .unwrap()
    }

    #[test]
    fn harbor_reports_translate() {
        let m = meta();
        assert_eq!(m.db_version, "2026-12-01T00:00:00Z");
        let report = json!({
            "scanner": { "name": "trivy-like", "vendor": "acme", "version": "0.9.1" },
            "vulnerabilities": [{
                "id": "CVE-2026-1", "package": "left-pad", "version": "1.0", "fix_version": "1.1",
                "severity": "High", "description": "bad", "links": ["https://cve.example/1"]
            }, { "id": "CVE-2026-2", "package": "x", "version": "2", "severity": "Negligible" }]
        });
        let e = translate(
            HARBOR_1_1,
            report.to_string().as_bytes(),
            &job(),
            &m.stage("hb"),
            &m,
        )
        .unwrap();
        assert_eq!(e.scanner.name, "hb");
        assert_eq!(e.scanner.version, "0.9.1");
        assert_eq!(e.scanner.db_version, "2026-12-01T00:00:00Z");
        assert_eq!(e.verdict.as_str(), "findings");
        let f = &e.findings[0];
        assert_eq!((f.kind, f.severity), (FindingKind::Vuln, Severity::High));
        assert_eq!(f.location.as_deref(), Some("left-pad@1.0"));
        assert_eq!(f.fixed_in, ["1.1"]);
        assert_eq!(f.url.as_deref(), Some("https://cve.example/1"));
        assert_eq!(e.findings[1].severity, Severity::None);
        assert_eq!(e.findings[1].message, "CVE-2026-2");
        assert_eq!(e.reports[0].media_type, HARBOR_1_1);
        let clean = translate(
            HARBOR_1_1,
            br#"{"vulnerabilities": []}"#,
            &job(),
            &m.stage("hb"),
            &m,
        )
        .unwrap();
        assert_eq!(clean.verdict.as_str(), "clean");
        assert!(translate(HARBOR_1_1, b"{}", &job(), &m.stage("hb"), &m).is_err());
    }

    #[test]
    fn native_reports_keep_their_verdict_under_the_jobs_identity() {
        let m = meta();
        let report = json!({
            "schema": "openseat.scan-result/v1", "job_id": "00000000-0000-0000-0000-000000000000",
            "subject": { "digest": format!("sha256:{}", "a".repeat(64)) },
            "scanner": { "name": "whatever", "version": "3", "db_version": "x" },
            "status": "completed", "verdict": "malicious",
            "findings": [{ "id": "MAL-1", "kind": "malware", "severity": "critical", "message": "m" }]
        });
        let e = translate(
            NATIVE,
            report.to_string().as_bytes(),
            &job(),
            &m.stage("hb"),
            &m,
        )
        .unwrap();
        assert_eq!(e.job_id, job().id);
        assert_eq!(e.subject.digest, format!("sha256:{}", "a".repeat(64)));
        assert_eq!(
            (e.scanner.name.as_str(), e.scanner.version.as_str()),
            ("hb", "3")
        );
        assert_eq!(e.scanner.db_version, "2026-12-01T00:00:00Z");
        assert_eq!(e.verdict.as_str(), "malicious");
        // A malicious verdict without malware breaks the contract.
        let mut bad = report.clone();
        bad["findings"][0]["kind"] = json!("vuln");
        assert_eq!(
            translate(
                NATIVE,
                bad.to_string().as_bytes(),
                &job(),
                &m.stage("hb"),
                &m
            )
            .unwrap_err()
            .code,
            "push_bridge.bad_report"
        );
        // A scanner's own failure is a scanner error (retried).
        let mut failed = report;
        failed["status"] = json!("failed");
        failed["verdict"] = json!("error");
        failed["findings"] = json!([]);
        assert_eq!(
            translate(
                NATIVE,
                failed.to_string().as_bytes(),
                &job(),
                &m.stage("hb"),
                &m
            )
            .unwrap_err()
            .code,
            "jobs.scanner_error"
        );
    }

    #[test]
    fn config_is_strict() {
        let ok = "registry_url = \"https://r.example\"\ntoken_file = \"/t\"\n[[bridged]]\nadapter = \"hb\"\nscanner_base = \"https://s.example/api/v1\"\n";
        let c = BridgeConfig::parse(ok).unwrap();
        assert_eq!(c.bridged[0].report_media_type, NATIVE);
        assert_eq!(
            parse_duration(&c.bridged[0].poll_interval),
            Some(Duration::from_secs(2))
        );
        for (bad, key) in [
            (
                ok.replace("https://s.example", "http://s.example"),
                "scanner_base",
            ),
            (
                ok.replace("adapter = \"hb\"", "adapter = \"Hb\""),
                "adapter",
            ),
            (ok.replace("token_file = \"/t\"\n", ""), "token_file"),
            (
                format!("{ok}report_media_type = \"text/plain\"\n"),
                "report_media_type",
            ),
            (format!("{ok}poll_interval = \"1h\"\n"), "poll_interval"),
            (format!("{ok}extra = 1\n"), "extra"),
        ] {
            let e = BridgeConfig::parse(&bad).unwrap_err();
            assert!(e.contains(key), "{key}: {e}");
        }
        assert!(
            BridgeConfig::parse(&ok.replace("https://s.example", "http://127.0.0.1:9")).is_ok()
        );
    }

    /// An unreachable scanner is a scanner error (the attempt fails and
    /// is retried; at the end the file fails closed).
    #[tokio::test]
    async fn an_unreachable_scanner_is_a_scanner_error() {
        let c = ScannerClient::new("http://127.0.0.1:9/api/v1", None);
        let e = c.metadata().await.unwrap_err();
        assert_eq!(e.code, "jobs.scanner_error");
        assert!(e.message.contains("unreachable"), "{}", e.message);
    }

    #[test]
    fn waits_are_clamped_and_polling_ends_before_the_timeout() {
        let d = Duration::from_millis(100);
        assert_eq!(clamp_retry(None, d), d);
        assert_eq!(clamp_retry(Some(0), d), Duration::from_secs(1));
        assert_eq!(clamp_retry(Some(600), d), Duration::from_secs(30));
        assert_eq!(
            Bridge::poll_deadline(Duration::from_secs(60)),
            Duration::from_secs(55)
        );
        assert_eq!(
            Bridge::poll_deadline(Duration::from_secs(6)),
            Duration::from_secs(3)
        );
    }

    /// Review F9: a native report of other bytes (replayed, cached) is no
    /// answer to this job; nor is a Harbor report naming another artifact.
    #[test]
    fn a_report_of_other_bytes_is_refused() {
        let m = meta();
        let other = format!("sha256:{}", "b".repeat(64));
        let native = json!({
            "schema": "openseat.scan-result/v1", "job_id": "00000000-0000-0000-0000-000000000000",
            "subject": { "digest": other },
            "scanner": { "name": "x", "version": "3", "db_version": "x" },
            "status": "completed", "verdict": "clean", "findings": []
        });
        let e = translate(
            NATIVE,
            native.to_string().as_bytes(),
            &job(),
            &m.stage("hb"),
            &m,
        )
        .unwrap_err();
        assert_eq!(e.code, "push_bridge.bad_report");
        let harbor = json!({ "artifact": { "digest": other }, "vulnerabilities": [] });
        let e = translate(
            HARBOR_1_1,
            harbor.to_string().as_bytes(),
            &job(),
            &m.stage("hb"),
            &m,
        )
        .unwrap_err();
        assert_eq!(e.code, "push_bridge.bad_report");
        let harbor = json!({ "artifact": { "digest": format!("sha256:{}", "a".repeat(64)), "mime_type": "other" }, "vulnerabilities": [] });
        assert!(
            translate(
                HARBOR_1_1,
                harbor.to_string().as_bytes(),
                &job(),
                &m.stage("hb"),
                &m
            )
            .is_err()
        );
        let harbor = json!({ "artifact": { "digest": format!("sha256:{}", "a".repeat(64)), "mime_type": "m" }, "vulnerabilities": [] });
        assert!(
            translate(
                HARBOR_1_1,
                harbor.to_string().as_bytes(),
                &job(),
                &m.stage("hb"),
                &m
            )
            .is_ok()
        );
    }

    /// Review F17, F29, F53: links are kept only as http(s) URLs, long
    /// locations are cut to the contract's bound, severities match in any
    /// case.
    #[test]
    fn harbor_entries_are_sanitised() {
        let m = meta();
        let report = json!({ "vulnerabilities": [
            { "id": "CVE-1", "package": "p".repeat(2000), "version": "1", "severity": "HIGH",
              "links": ["javascript:alert(1)"] },
            { "id": "CVE-2", "package": "q", "version": "1", "severity": "critical",
              "links": ["data:text/html,x"] },
        ]});
        let e = translate(
            HARBOR_1_1,
            report.to_string().as_bytes(),
            &job(),
            &m.stage("hb"),
            &m,
        )
        .unwrap();
        assert_eq!(e.findings[0].severity, Severity::High);
        assert_eq!(e.findings[1].severity, Severity::Critical);
        assert!(e.findings.iter().all(|f| f.url.is_none()));
        assert_eq!(
            e.findings[0].location.as_ref().unwrap().chars().count(),
            1000
        );
        let native = json!({
            "schema": "openseat.scan-result/v1", "job_id": "00000000-0000-0000-0000-000000000000",
            "subject": { "digest": format!("sha256:{}", "a".repeat(64)) },
            "scanner": { "name": "x", "version": "3", "db_version": "x" },
            "status": "completed", "verdict": "findings",
            "findings": [{ "id": "V-1", "kind": "vuln", "severity": "high", "message": "m", "url": "javascript:x" }]
        });
        let e = translate(
            NATIVE,
            native.to_string().as_bytes(),
            &job(),
            &m.stage("hb"),
            &m,
        )
        .unwrap();
        assert!(e.findings[0].url.is_none());
    }

    /// Review F8: `http://` only to a real loopback address: never a host
    /// named `127.…`, never with userinfo.
    #[test]
    fn plain_http_only_to_loopback() {
        let ok = "registry_url = \"https://r.example\"\ntoken_file = \"/t\"\n[[bridged]]\nadapter = \"hb\"\nscanner_base = \"BASE\"\n";
        for good in [
            "http://127.0.0.1:9/api/v1",
            "http://127.1.2.3/api",
            "http://localhost:8080",
            "http://[::1]:8080/api",
            "https://scanner.example/api/v1",
        ] {
            assert!(
                BridgeConfig::parse(&ok.replace("BASE", good)).is_ok(),
                "{good}"
            );
        }
        for bad in [
            "http://127.evil.example/api",
            "http://127.0.0.1:80@evil.example/api",
            "http://127.0.0.1@evil.example/",
            "https://user@scanner.example/",
            "http://localhost.evil.example/",
            "http://10.0.0.1/",
        ] {
            assert!(
                BridgeConfig::parse(&ok.replace("BASE", bad)).is_err(),
                "{bad}"
            );
        }
    }

    /// Review F16: a scan id goes back into the report path only when it
    /// is a plain token.
    #[test]
    fn scan_ids_are_plain_tokens() {
        assert!(safe_scan_id("scan-1.a_B"));
        for bad in ["", ".", "..", "../../admin?x=", "a/b", "a%2Fb", "a b"] {
            assert!(!safe_scan_id(bad), "{bad}");
        }
    }

    /// Review F52: a job without a blob URL fails before calling anyone.
    #[tokio::test]
    async fn a_job_without_a_blob_url_is_unreadable() {
        let m = meta();
        let b = Bridge {
            adapter: "hb".into(),
            client: ScannerClient::new("http://127.0.0.1:9/api/v1", None),
            report_media_type: NATIVE.into(),
            poll_interval: Duration::from_millis(100),
            meta: m.clone(),
        };
        let e = b.run(&m.stage("hb"), &job()).await.unwrap_err();
        assert_eq!(e.code, "push_bridge.blob_unreadable");
    }

    /// Review F54, F55: every token file is read before anything starts;
    /// an empty one is refused; the error names each bad file.
    #[tokio::test]
    async fn token_files_are_read_before_anything_starts() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good");
        std::fs::write(&good, "osr_x\n").unwrap();
        let empty = dir.path().join("empty");
        std::fs::write(&empty, "\n").unwrap();
        let toml = format!(
            "registry_url = \"http://127.0.0.1:9\"\ntoken_file = \"{}\"\n[[bridged]]\nadapter = \"a\"\nscanner_base = \"http://127.0.0.1:9\"\nscanner_auth_file = \"{}\"\n[[bridged]]\nadapter = \"b\"\nscanner_base = \"http://127.0.0.1:9\"\ntoken_file = \"{}\"\n",
            good.display(),
            empty.display(),
            dir.path().join("missing").display()
        );
        let cfg = BridgeConfig::parse(&toml).unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let e = tokio::time::timeout(Duration::from_secs(5), serve(cfg, rx))
            .await
            .expect("refused at once")
            .unwrap_err();
        assert!(e.contains("empty") && e.contains("missing"), "{e}");
    }

    /// Review F22: a worker that ends by itself is not awaited twice (a
    /// tokio panic) and is reported as such, so the bridge pauses before
    /// starting it again.
    #[tokio::test]
    async fn a_worker_that_ends_by_itself_is_supervised() {
        let mut run = tokio::spawn(async { panic!("a worker bug") });
        let (inner, _rx) = tokio::sync::watch::channel(false);
        let (_tx, mut stop) = tokio::sync::watch::channel(false);
        let ended = tokio::time::timeout(
            Duration::from_secs(5),
            supervise(
                &mut run,
                &inner,
                Duration::from_secs(60),
                &mut stop,
                || async { false },
            ),
        )
        .await
        .expect("supervised");
        assert_eq!(ended, Ended::ByItself);
        // A new epoch ends a running worker and waits for it.
        let mut run = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let ended = supervise(
            &mut run,
            &inner,
            Duration::from_millis(10),
            &mut stop,
            || async { true },
        )
        .await;
        assert_eq!(ended, Ended::NewEpoch);
    }

    /// Review F15 (decided 2026-12-04): the job carries the hosts its
    /// registration may send content to; a scanner elsewhere fails the
    /// job before anything is sent, a loopback scanner is on this host.
    #[tokio::test]
    async fn a_scanner_outside_the_registrations_hosts_gets_nothing() {
        let m = meta();
        let bridge = |base: &str| Bridge {
            adapter: "hb".into(),
            client: ScannerClient::new(base, None),
            report_media_type: NATIVE.into(),
            poll_interval: Duration::from_millis(100),
            meta: m.clone(),
        };
        let mut j = job();
        j.payload["blob_url"] = json!("https://r.example/-/blobs/sha256/x?sig=y");
        j.payload["egress"] = json!("content");
        j.payload["egress_hosts"] = json!(["scanner.example"]);
        let e = bridge("https://elsewhere.example/api/v1")
            .run(&m.stage("hb"), &j)
            .await
            .unwrap_err();
        assert_eq!(e.code, "push_bridge.egress_refused");
        assert!(e.message.contains("elsewhere.example"), "{}", e.message);
        // Named: it is called (here unreachable: a scanner error).
        let e = bridge("https://scanner.example:9/api/v1")
            .run(&m.stage("hb"), &j)
            .await
            .unwrap_err();
        assert_eq!(e.code, "jobs.scanner_error");
        // A registration without content egress names no remote host.
        j.payload["egress"] = json!("metadata");
        let e = bridge("https://scanner.example/api/v1")
            .run(&m.stage("hb"), &j)
            .await
            .unwrap_err();
        assert_eq!(e.code, "push_bridge.egress_refused");
        assert!(
            bridge("http://127.0.0.1:9/api/v1")
                .client
                .host_refused(&j.payload)
                .is_none()
        );
    }
}

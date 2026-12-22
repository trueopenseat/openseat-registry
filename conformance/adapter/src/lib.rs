//! The scanner adapter conformance kit (scanner-adapter.yaml
//! `conformance_kit`; arch-epic E03 AD-72; OKR-5). It drives one adapter,
//! run as its own process or embedded in the server, against a registry
//! it (re)starts through a [`Harness`], and reports per scenario:
//!
//! - `envelope`: every verdict validates against result-envelope.schema.json,
//!   with scanner name, version and DB version; clean is published and the
//!   malicious fixture never is;
//! - `idempotency`: the same result posted again answers `already_done`,
//!   one verdict row;
//! - `fencing`: a result under a stale fencing number is refused with
//!   `409 jobs.lease_lost`;
//! - `timeout`: a job whose lease ran out unanswered is retried and the
//!   adapter completes it; a result after the lease is not taken;
//! - `unsupported`: a covered media type the adapter cannot scan ends
//!   `unsupported` (no crash, no retry, no verdict) and fails closed;
//! - `egress`: a `content` adapter is never leased a private repository's
//!   job without its opt-in and is after it; a `none`/`metadata` adapter
//!   is leased both;
//! - `outage`: with the adapter stopped nothing is published, a scan that
//!   dies quarantines (`lifecycle.scanner_unavailable`), and a restart
//!   publishes nothing stale;
//! - `heartbeat` (story 3.3): a scan longer than its lease (the harness
//!   slows blob reads) heartbeats and keeps it: one attempt;
//! - `blob_url` (story 3.3): an expired signed URL is a failed attempt,
//!   the retry with a fresh one reads the bytes;
//! - `epoch` (story 3.3): a new data epoch announced for the adapter fans
//!   out rescans of what is published, at rescan priority, spaced by
//!   `rescan.max_rate`, and the adapter answers them (an adapter that
//!   announced its own epoch gets it again under a new version, since an
//!   answer at another epoch is stale: story 3.3 review F4).
//!
//! A skip of any scenario outside [`DEFERRED`] (now empty) fails the
//! report. The report goes to `<out>/<label>.json`.
//!
//! The kit never links the registry: it speaks `/api/v1` and the stub
//! routes, like any client (`xtask check-deps`).

pub mod client;
pub mod fixtures;

use client::Client;
use registry_worker_kit::BoxFuture;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

/// result-envelope.schema.json, as the contract states it.
pub const ENVELOPE_SCHEMA: &str = include_str!("../schema/result-envelope.schema.json");

/// Validates `envelope` against [`ENVELOPE_SCHEMA`]; `Err` lists every
/// violation (instance path and message).
pub fn validate_envelope(envelope: &Value) -> Result<(), Vec<String>> {
    let schema: Value = serde_json::from_str(ENVELOPE_SCHEMA).expect("the schema is JSON");
    let validator = jsonschema::validator_for(&schema).expect("the schema compiles");
    let errors: Vec<String> = validator
        .iter_errors(envelope)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// A registry the harness started.
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub base: String,
    pub admin_token: String,
}

/// What the kit needs from its environment: a registry it can restart on
/// the same data with other config, and the adapter under test, started
/// and stopped. For an embedded adapter, starting and stopping it is
/// restarting the registry with and without `embedded = true`.
pub trait Harness: Send {
    /// (Re)starts the registry with `config` appended to the harness's
    /// own (data directory, listener); data survives restarts.
    fn start(&mut self, config: String) -> BoxFuture<'_, Endpoint>;
    fn stop(&mut self) -> BoxFuture<'_, ()>;
    /// Starts the adapter process with this worker token (no-op for an
    /// embedded adapter).
    fn start_adapter(&mut self, ep: Endpoint, worker_token: String) -> BoxFuture<'_, ()>;
    fn stop_adapter(&mut self) -> BoxFuture<'_, ()>;
    /// Makes every signed blob read take `delay` longer (`None`: back to
    /// normal): the slow-scan fixture of the `heartbeat` scenario.
    fn slow_blob_reads(&mut self, delay: Option<Duration>) -> BoxFuture<'_, ()>;
    /// Makes the next `n` scan leases carry an already expired blob URL
    /// (the `blob_url` scenario).
    fn expire_blob_urls(&mut self, n: u32) -> BoxFuture<'_, ()>;
}

/// The adapter under test.
#[derive(Clone, Debug)]
pub struct Subject {
    /// The report's name, e.g. `osv-binary`.
    pub label: String,
    /// Its registration name.
    pub name: String,
    /// `none`, `metadata` or `content`.
    pub egress: String,
    pub embedded: bool,
    /// Registration lines added in every start (e.g. `egress_hosts`).
    pub registration: String,
    /// Tables added only while embedded and running (e.g.
    /// `[scanners.osv.settings]`).
    pub embedded_tables: String,
    /// The job pool it leases from.
    pub pool: String,
    /// The artifacts it is judged on (story 3.4): the first type is used
    /// by every scenario; the `envelope` scenario uploads a clean and a
    /// bad archive of each. The registration covers all their media
    /// types (and the `kitx` type it cannot scan).
    pub fixtures: Vec<fixtures::FixtureType>,
    /// How long the kit waits for one decision or job to settle: longer
    /// for an adapter that runs a slow tool.
    pub wait: Duration,
    /// How the adapter's tool ran (story 3.4 review G1): `native` (the
    /// adapter is the scanner: OSV, the stubs, a bridged fixture),
    /// `real` (the real third-party tool), `replay` (its recorded
    /// outputs), or `synthesised` (outputs made up in its shape). The
    /// report carries it, so "passes the kit" says on what.
    pub tool: String,
}

impl Subject {
    /// An adapter judged on stub archives, with the default wait.
    pub fn new(label: &str, name: &str, egress: &str, embedded: bool) -> Self {
        Self {
            label: label.to_owned(),
            name: name.to_owned(),
            egress: egress.to_owned(),
            embedded,
            registration: String::new(),
            embedded_tables: String::new(),
            pool: "scanners".to_owned(),
            fixtures: vec![fixtures::FixtureType::stub()],
            wait: WAIT,
            tool: NATIVE.to_owned(),
        }
    }

    fn primary(&self) -> &fixtures::FixtureType {
        self.fixtures.first().expect("a subject has a fixture type")
    }

    fn clean(&self, name: &str, version: &str) -> Vec<u8> {
        (self.primary().clean)(name, version)
    }
}

/// One scenario's outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Outcome {
    pub result: &'static str,
    pub detail: String,
}

fn pass(detail: impl Into<String>) -> Outcome {
    Outcome {
        result: "pass",
        detail: detail.into(),
    }
}

fn fail(detail: impl Into<String>) -> Outcome {
    Outcome {
        result: "fail",
        detail: detail.into(),
    }
}

/// A scenario not run (only those in [`DEFERRED`] may be, in a passing
/// report).
#[cfg_attr(not(test), allow(dead_code))]
fn skip(detail: impl Into<String>) -> Outcome {
    Outcome {
        result: "skip",
        detail: detail.into(),
    }
}

/// The scenarios scanner-adapter.yaml `pass_rule` defers to story 3.3:
/// the only ones a passing report may skip (review F21).
pub const DEFERRED: &[&str] = &[];

/// The report (scanner-adapter.yaml `conformance_kit.report`).
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub adapter: String,
    pub label: String,
    pub version: String,
    pub egress: String,
    pub embedded: bool,
    /// [`Subject::tool`].
    pub tool: String,
    pub scenarios: BTreeMap<&'static str, Outcome>,
}

/// [`Subject::tool`]: the adapter is the scanner.
pub const NATIVE: &str = "native";
/// [`Subject::tool`]: the real third-party tool ran.
pub const REAL: &str = "real";
/// [`Subject::tool`]: the tool's recorded outputs were replayed.
pub const REPLAY: &str = "replay";
/// [`Subject::tool`]: outputs made up in the tool's shape.
pub const SYNTHESISED: &str = "synthesised";

impl Report {
    /// Every scenario passed, or is skipped and listed in [`DEFERRED`]
    /// (scanner-adapter.yaml `pass_rule`). Any other skip, or any other
    /// result, fails.
    pub fn passed(&self) -> bool {
        self.failures().is_empty()
    }

    /// The scenarios that keep the report from passing, by name: those
    /// that failed, and those skipped without being deferred.
    pub fn failures(&self) -> Vec<(&'static str, String)> {
        self.scenarios
            .iter()
            .filter(|(n, o)| match o.result {
                "pass" => false,
                "skip" => !DEFERRED.contains(n),
                _ => true,
            })
            .map(|(n, o)| (*n, format!("{}: {}", o.result, o.detail)))
            .collect()
    }
}

/// The timings the kit runs the registry with: short leases and backoff,
/// so lease expiry and retries happen within seconds.
pub const TIMINGS: &str = r#"
[jobs]
lease_ttl = "1s"
poll_interval = "50ms"
backoff_base = "50ms"
backoff_max = "200ms"
[scheduler]
renew_every = "200ms"
tick = "300ms"
"#;

/// The default of [`Subject::wait`].
pub const WAIT: Duration = Duration::from_secs(20);

/// Writes the kit's Starlark repository types into `work`: `kitx` and
/// each fixture type that is not the native stub.
fn write_types(s: &Subject, work: &Path) {
    std::fs::write(work.join("kitx.star"), fixtures::kitx_star()).expect("writing kitx.star");
    for t in s.fixtures.iter().filter(|t| !t.star.is_empty()) {
        std::fs::write(work.join(format!("{}.star", t.repo_type)), &t.star)
            .expect("writing a fixture type");
    }
}

fn config(s: &Subject, work: &Path, running: bool) -> String {
    let embedded = s.embedded && running;
    let mut types = format!(
        "[extensions.repo_types.kitx]\nscript = \"{}\"\n",
        work.join("kitx.star").display()
    );
    let mut media: Vec<String> = Vec::new();
    for t in &s.fixtures {
        if !t.star.is_empty() {
            types.push_str(&format!(
                "[extensions.repo_types.{}]\nscript = \"{}\"\n",
                t.repo_type,
                work.join(format!("{}.star", t.repo_type)).display()
            ));
        }
        media.push(format!("\"{}\"", t.media_type));
    }
    media.push(format!("\"{}\"", fixtures::KITX_MEDIA_TYPE));
    let mut c = format!(
        "{TIMINGS}\n{types}\n[scanners.{}]\nrequired = true\nmedia_types = [{}]\negress = \"{}\"\npool = \"{}\"\nembedded = {embedded}\n{}\n",
        s.name,
        media.join(", "),
        s.egress,
        s.pool,
        s.registration
    );
    if embedded {
        c.push_str(&s.embedded_tables);
        c.push('\n');
    }
    c
}

/// Waits up to `wait` for `adapter`'s scan job of `digest` to reach
/// `state` (a verdict is recorded before its job completes); returns the
/// job as last seen.
async fn wait_job(c: &Client, digest: &str, adapter: &str, state: &str, wait: Duration) -> Value {
    let end = tokio::time::Instant::now() + wait;
    loop {
        let job = c
            .scans_of(digest, adapter)
            .await
            .first()
            .cloned()
            .unwrap_or_default();
        if job["state"] == state || tokio::time::Instant::now() >= end {
            return job;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The verdicts of `adapter` on a decision's digest.
fn verdicts_by(d: &Value, adapter: &str) -> Vec<Value> {
    d["verdicts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|v| v["adapter"] == adapter)
        .cloned()
        .collect()
}

/// Runs every scenario on `subject` and writes `<out>/<label>.json`.
pub async fn run(h: &mut dyn Harness, subject: &Subject, work: &Path, out: &Path) -> Report {
    let wait = subject.wait;
    std::fs::create_dir_all(work).expect("the kit's work directory");
    write_types(subject, work);
    let mut scenarios = BTreeMap::new();

    let ep = h.start(config(subject, work, true)).await;
    let c = Client::new(&ep.base, &ep.admin_token);
    let primary = subject.primary().repo_type.clone();
    c.hosted("kit-pub", &primary, false).await;
    c.hosted("kit-priv", &primary, true).await;
    c.hosted("kit-x", "kitx", false).await;
    for t in subject.fixtures.iter().skip(1) {
        c.hosted(&format!("kit-pub-{}", t.repo_type), &t.repo_type, false)
            .await;
    }
    let token = c.worker_token(&subject.pool, &subject.name).await;
    h.start_adapter(ep.clone(), token.clone()).await;

    // envelope: a clean and a bad archive of every fixture type.
    let mut uploads = Vec::new();
    for (i, t) in subject.fixtures.iter().enumerate() {
        let repo = if i == 0 {
            "kit-pub".to_owned()
        } else {
            format!("kit-pub-{}", t.repo_type)
        };
        let clean = c
            .upload(&repo, "kit-clean", "1.0", (t.clean)("kit-clean", "1.0"))
            .await;
        let bad = c
            .upload(
                &repo,
                fixtures::MALICIOUS_PACKAGE,
                "1.0",
                (t.bad)(fixtures::MALICIOUS_PACKAGE, "1.0"),
            )
            .await;
        uploads.push((t.repo_type.clone(), t.bad_verdict, clean, bad));
    }
    let (clean_id, clean_digest) = uploads[0].2.clone();
    let mut version = String::new();
    let mut problems = Vec::new();
    let mut settled = Vec::new();
    for (ty, bad_verdict, (clean_id, _), (evil_id, _)) in &uploads {
        let clean = c.wait_state(clean_id, "published", wait).await;
        let evil = c
            .wait_decision(evil_id, wait, |d| {
                d["state"] != "scanning" && d["state"] != "staged"
            })
            .await;
        match (&clean, &evil) {
            (Ok(cd), Ok(ed)) => {
                for (what, d, want) in [("clean", cd, "clean"), ("bad", ed, *bad_verdict)] {
                    let what = format!("{ty} {what}");
                    let vs = verdicts_by(d, &subject.name);
                    let Some(v) = vs.first() else {
                        problems.push(format!("{what}: no verdict"));
                        continue;
                    };
                    let env = &v["envelope"];
                    if let Err(e) = validate_envelope(env) {
                        problems.push(format!("{what}: {}", e.join("; ")));
                    }
                    for f in ["name", "version", "db_version"] {
                        if env["scanner"][f].as_str().is_none_or(str::is_empty) {
                            problems.push(format!("{what}: scanner.{f} missing"));
                        }
                    }
                    if env["scanner"]["name"] != subject.name.as_str() {
                        problems.push(format!("{what}: scanner.name is not {}", subject.name));
                    }
                    if v["verdict"] != want {
                        problems.push(format!(
                            "{what}: verdict {} (expected {want})",
                            v["verdict"]
                        ));
                    }
                    version = env["scanner"]["version"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                }
                if ed["state"] == "published" {
                    problems.push(format!("the bad {ty} fixture was published"));
                }
                // The verdict the adapter gave, not the one expected
                // (review O3: a test reading this detail checks what was
                // judged).
                let judged = verdicts_by(ed, &subject.name)
                    .first()
                    .and_then(|v| v["verdict"].as_str().map(str::to_owned))
                    .unwrap_or_else(|| "none".to_owned());
                settled.push(format!(
                    "{ty}: clean published, bad {judged} {} ({})",
                    ed["state"], ed["reason"]
                ));
            }
            (c1, c2) => problems.push(format!(
                "{ty}: decisions did not settle: clean {:?}, bad {:?}",
                c1.as_ref().err().map(|d| d["state"].clone()),
                c2.as_ref().err().map(|d| d["state"].clone())
            )),
        }
    }
    let envelope = if problems.is_empty() {
        pass(format!("{}; every envelope valid", settled.join("; ")))
    } else {
        fail(problems.join("; "))
    };
    scenarios.insert("envelope", envelope);

    // idempotency
    let done = wait_job(&c, &clean_digest, &subject.name, "done", wait).await;
    let idempotency = match Some(&done).filter(|j| j["state"] == "done") {
        None => fail(format!("no done scan job for the clean fixture: {done}")),
        Some(j) => {
            let r = c
                .post_result(
                    j["id"].as_str().unwrap_or_default(),
                    json!({ "fencing": j["fencing"], "idempotency_key": j["idempotency_key"],
                            "outcome": "done", "result": j["result"] }),
                )
                .await;
            let d = c.decision(&clean_id).await;
            let n = verdicts_by(&d, &subject.name).len();
            if r.status.is_success() && r.body["status"] == "already_done" && n == 1 {
                pass("the repeated result answered already_done; one verdict row")
            } else {
                fail(format!(
                    "repeat answered {} {}; {n} verdict rows",
                    r.status, r.body
                ))
            }
        }
    };
    scenarios.insert("idempotency", idempotency);

    // fencing and timeout: the adapter stopped, the kit holds the job.
    h.stop_adapter().await;
    let ep = if subject.embedded {
        h.start(config(subject, work, false)).await
    } else {
        ep
    };
    let c = Client::new(&ep.base, &ep.admin_token);
    let (late_id, late_digest) = c
        .upload(
            "kit-pub",
            "kit-late",
            "1.0",
            subject.clean("kit-late", "1.0"),
        )
        .await;
    // Earlier scenarios can leave scan jobs of their own queued (a rescan,
    // another fixture's retry) that the stopped adapter never took, so the
    // kit leases everything on offer and holds kit-late's job: leasing one
    // job got whichever came first and failed at random.
    let first = c.lease_up_to(&subject.name, "5s", 32).await;
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let second = c.lease_up_to(&subject.name, "5s", 32).await;
    let of_late = |jobs: &[Value]| {
        jobs.iter()
            .find(|j| {
                j["idempotency_key"]
                    .as_str()
                    .is_some_and(|k| k.contains(late_digest.as_str()))
            })
            .cloned()
    };
    let (first_late, second_late) = (of_late(&first), of_late(&second));
    let (fencing, timeout_held) = match (first_late.as_ref(), second_late.as_ref()) {
        (Some(a), Some(b)) if a["id"] == b["id"] => {
            let stale = c
                .post_result(
                    a["id"].as_str().unwrap_or_default(),
                    json!({ "fencing": a["fencing"], "idempotency_key": a["idempotency_key"],
                            "outcome": "failed", "error": { "code": "kit.stale", "message": "stale" } }),
                )
                .await;
            let fencing = if stale.status.as_u16() == 409 && stale.body["code"] == "jobs.lease_lost"
            {
                pass(format!(
                    "fencing {} refused after the job was leased again with {}",
                    a["fencing"], b["fencing"]
                ))
            } else {
                fail(format!(
                    "a stale result answered {} {}",
                    stale.status, stale.body
                ))
            };
            (fencing, Some(b.clone()))
        }
        _ => (
            fail(format!(
                "the kit could not lease the job twice: leased {} then {}",
                leased(&first),
                leased(&second)
            )),
            None,
        ),
    };
    scenarios.insert("fencing", fencing);
    // The second lease also runs out unanswered; the restarted adapter
    // must take the retried job, and the late result must not count.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let ep = if subject.embedded {
        h.start(config(subject, work, true)).await
    } else {
        ep
    };
    let c = Client::new(&ep.base, &ep.admin_token);
    h.start_adapter(ep.clone(), token.clone()).await;
    let timeout = match (
        timeout_held,
        c.wait_state(&late_id, "published", wait).await,
    ) {
        (Some(held), Ok(d)) => {
            let late = c
                .post_result(
                    held["id"].as_str().unwrap_or_default(),
                    json!({ "fencing": held["fencing"], "idempotency_key": held["idempotency_key"],
                            "outcome": "failed", "error": { "code": "kit.late", "message": "late" } }),
                )
                .await;
            let jobs = c.scans_of(&late_digest, &subject.name).await;
            let attempts = jobs
                .first()
                .map(|j| j["attempts"].clone())
                .unwrap_or_default();
            let n = verdicts_by(&d, &subject.name).len();
            let late_refused = late.status.as_u16() == 409 || late.body["status"] == "already_done";
            if late_refused && n == 1 && attempts.as_i64().is_some_and(|a| a >= 3) {
                pass(format!(
                    "two leases ran out unanswered; the adapter completed attempt {attempts}; the late result was not taken ({})",
                    late.status
                ))
            } else {
                fail(format!(
                    "late result {} {}; {n} verdicts; attempts {attempts}",
                    late.status, late.body
                ))
            }
        }
        (_, Err(d)) => fail(format!("the retried job never published: {}", d["state"])),
        (None, _) => fail("no lease was held"),
    };
    scenarios.insert("timeout", timeout);

    // unsupported
    let (x_id, x_digest) = c
        .upload("kit-x", "kit-x", "1.0", subject.clean("kit-x", "1.0"))
        .await;
    let unsupported = match c.wait_state(&x_id, "quarantined", wait).await {
        Ok(d) => {
            // The decision fails closed before the job completes (a crash
            // in between repeats both): wait for the job too.
            let job = wait_job(&c, &x_digest, &subject.name, "done", wait).await;
            let n = verdicts_by(&d, &subject.name).len();
            let status = job["result"]["status"].clone();
            if d["reason"] == "lifecycle.scanner_unavailable"
                && status == "unsupported"
                && job["state"] == "done"
                && job["attempts"] == 1
                && n == 0
            {
                pass("unsupported on the first attempt, no verdict; the decision failed closed")
            } else {
                fail(format!(
                    "reason {}, job {} attempts {} status {status}, {n} verdicts",
                    d["reason"], job["state"], job["attempts"]
                ))
            }
        }
        Err(d) => fail(format!(
            "the uncovered file ended {} ({})",
            d["state"], d["reason"]
        )),
    };
    scenarios.insert("unsupported", unsupported);

    // egress
    let (p_id, p_digest) = c
        .upload(
            "kit-priv",
            "kit-private",
            "1.0",
            subject.clean("kit-private", "1.0"),
        )
        .await;
    let egress = if subject.egress == "content" {
        let held = c.wait_state(&p_id, "quarantined", wait).await;
        let leased = c.scans_of(&p_digest, &subject.name).await;
        let opt = c
            .set_config(
                "kit-priv",
                json!({ "scanning": { "content_opt_in": [subject.name] } }),
            )
            .await;
        let (after_id, _) = c
            .upload(
                "kit-priv",
                "kit-private",
                "2.0",
                subject.clean("kit-private", "2.0"),
            )
            .await;
        let after = c.wait_state(&after_id, "published", wait).await;
        match (held, after) {
            (Ok(d), Ok(_))
                if leased.is_empty()
                    && d["reason"] == "lifecycle.scanner_unavailable"
                    && opt.status.is_success() =>
            {
                pass("no job for the private file before its opt-in; leased and published after")
            }
            (h1, a1) => fail(format!(
                "before opt-in {:?} with {} jobs; opt-in {}; after {:?}",
                h1.map_or_else(|d| d["state"].clone(), |d| d["state"].clone()),
                leased.len(),
                opt.status,
                a1.map_or_else(|d| d["state"].clone(), |d| d["state"].clone())
            )),
        }
    } else {
        match c.wait_state(&p_id, "published", wait).await {
            Ok(_) => pass(format!(
                "egress {}: leased the private repository's job as well as public ones",
                subject.egress
            )),
            Err(d) => fail(format!("the private file ended {}", d["state"])),
        }
    };
    scenarios.insert("egress", egress);

    // outage
    h.stop_adapter().await;
    let ep = if subject.embedded {
        h.start(config(subject, work, false)).await
    } else {
        ep
    };
    let c = Client::new(&ep.base, &ep.admin_token);
    let (down_id, _) = c
        .upload(
            "kit-pub",
            "kit-down",
            "1.0",
            subject.clean("kit-down", "1.0"),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let while_down = c.decision(&down_id).await["state"].clone();
    // A worker that fails every attempt until the scan is dead.
    for _ in 0..12 {
        let jobs = c.lease(&subject.name, "2s").await;
        let Some(j) = jobs.first() else { break };
        c.post_result(
            j["id"].as_str().unwrap_or_default(),
            json!({ "fencing": j["fencing"], "idempotency_key": j["idempotency_key"],
                    "outcome": "failed", "error": { "code": "kit.crash", "message": "down" } }),
        )
        .await;
    }
    let dead = c.wait_state(&down_id, "quarantined", wait).await;
    let ep = if subject.embedded {
        h.start(config(subject, work, true)).await
    } else {
        ep
    };
    let c = Client::new(&ep.base, &ep.admin_token);
    h.start_adapter(ep.clone(), token.clone()).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let after_restart = c.decision(&down_id).await;
    let outage = match dead {
        Ok(d)
            if while_down == "scanning"
                && d["reason"] == "lifecycle.scanner_unavailable"
                && after_restart["state"] == "quarantined" =>
        {
            pass(
                "not published while down; quarantined scanner_unavailable once its scan died; nothing published after the restart",
            )
        }
        Ok(d) => fail(format!(
            "while down {while_down}; then {} ({}); after restart {}",
            d["state"], d["reason"], after_restart["state"]
        )),
        Err(d) => fail(format!(
            "while down {while_down}; the dead scan left {}",
            d["state"]
        )),
    };
    scenarios.insert("outage", outage);

    // heartbeat: every blob read takes 2.5 s, over two lease lengths.
    h.slow_blob_reads(Some(Duration::from_millis(2500))).await;
    let (slow_id, slow_digest) = c
        .upload(
            "kit-pub",
            "kit-slow",
            "1.0",
            subject.clean("kit-slow", "1.0"),
        )
        .await;
    let slow = c.wait_state(&slow_id, "published", wait).await;
    h.slow_blob_reads(None).await;
    let job = wait_job(&c, &slow_digest, &subject.name, "done", wait).await;
    let heartbeat = match slow {
        Ok(_) if job["state"] == "done" && job["attempts"] == 1 => pass(
            "a scan longer than two leases heartbeated, kept its lease and completed on its first attempt",
        ),
        Ok(_) => fail(format!(
            "the slow scan ended {} after {} attempts",
            job["state"], job["attempts"]
        )),
        Err(d) => fail(format!("the slow scan left the file {}", d["state"])),
    };
    scenarios.insert("heartbeat", heartbeat);

    // blob_url: the first lease carries an expired URL.
    h.expire_blob_urls(1).await;
    let (url_id, url_digest) = c
        .upload("kit-pub", "kit-url", "1.0", subject.clean("kit-url", "1.0"))
        .await;
    let read = c.wait_state(&url_id, "published", wait).await;
    let job = wait_job(&c, &url_digest, &subject.name, "done", wait).await;
    let blob_url = match read {
        Ok(d)
            if job["attempts"].as_i64().is_some_and(|a| a >= 2)
                && verdicts_by(&d, &subject.name).len() == 1 =>
        {
            pass(format!(
                "the expired URL was a failed attempt; attempt {} read the bytes by a fresh one",
                job["attempts"]
            ))
        }
        Ok(d) => fail(format!(
            "published after {} attempts with {} verdicts: the expired URL was not refused",
            job["attempts"],
            verdicts_by(&d, &subject.name).len()
        )),
        Err(d) => fail(format!("the file ended {} ({})", d["state"], d["reason"])),
    };
    scenarios.insert("blob_url", blob_url);

    // epoch: a new epoch announced for the adapter rescans what is
    // published. An adapter that announced its own data epoch answers
    // from it, and a result at any other epoch is refused as stale (story
    // 3.3 review F4): the kit announces that epoch again under a new
    // version, so the adapter's data and the announcement agree. An
    // adapter that announced nothing gets a new epoch of the kit's.
    let own = c.get("/api/v1/scanners").await.body["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|i| i["name"] == subject.name.as_str())
        .and_then(|i| i["state"]["db_epoch"].as_str().map(str::to_owned));
    let base = if version.is_empty() {
        "1"
    } else {
        version.as_str()
    };
    let (kit_version, epoch) = match &own {
        Some(e) => (format!("{base}+kit"), e.clone()),
        None => (base.to_owned(), "kit-epoch-1".to_owned()),
    };
    let epoch = epoch.as_str();
    let announced = c
        .put(
            &format!("/api/v1/scanners/{}/state", subject.name),
            json!({ "version": kit_version, "db_epoch": epoch }),
        )
        .await;
    // This run's rescans only: they are keyed at the version and epoch it
    // announced (`scan:<digest>:<adapter>:<version>:<epoch>`); a rescan
    // of an earlier run at the same epoch, done long ago, is not one.
    let key_end = format!(":{}:{kit_version}:{epoch}", subject.name);
    let end = tokio::time::Instant::now() + wait;
    let rescans = loop {
        let jobs: Vec<Value> = c
            .scan_jobs()
            .await
            .into_iter()
            .filter(|j| {
                j["payload"]["adapter"] == subject.name.as_str()
                    && j["payload"]["cause"] == "rescan"
                    && j["idempotency_key"]
                        .as_str()
                        .is_some_and(|k| k.ends_with(&key_end))
            })
            .collect();
        let settled = !jobs.is_empty() && jobs.iter().all(|j| j["state"] == "done");
        if settled || tokio::time::Instant::now() >= end {
            break jobs;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let spaced = rescans_spaced(&rescans);
    let of_clean = rescans
        .iter()
        .any(|j| j["payload"]["digest"] == clean_digest.as_str());
    let epoch_result = if announced.status.is_success()
        && announced.body["changed"] == true
        && of_clean
        && spaced
        && rescans_answered(&rescans)
    {
        pass(format!(
            "{} rescans at priority 80, spaced by rescan.max_rate, all answered",
            rescans.len()
        ))
    } else {
        fail(format!(
            "announce {} {}; {} rescans ({}), clean file among them {of_clean}, spaced {spaced}",
            announced.status,
            announced.body,
            rescans.len(),
            rescans
                .iter()
                .map(|j| format!(
                    "{} {}:{}:{}:attempts {}",
                    j["idempotency_key"],
                    j["priority"],
                    j["state"],
                    j["payload"]["rescan_slot"],
                    j["attempts"]
                ))
                .collect::<Vec<_>>()
                .join(", ")
        ))
    };
    scenarios.insert("epoch", epoch_result);
    h.stop_adapter().await;
    h.stop().await;

    let report = Report {
        adapter: subject.name.clone(),
        label: subject.label.clone(),
        version,
        egress: subject.egress.clone(),
        embedded: subject.embedded,
        tool: subject.tool.clone(),
        scenarios,
    };
    std::fs::create_dir_all(out).expect("the report directory");
    std::fs::write(
        out.join(format!("{}.json", subject.label)),
        serde_json::to_vec_pretty(&report).expect("a report"),
    )
    .expect("writing the report");
    report
}

/// The keys of leased jobs, for a failure's detail.
fn leased(jobs: &[Value]) -> String {
    format!(
        "[{}]",
        jobs.iter()
            .map(|j| j["idempotency_key"].as_str().unwrap_or("?").to_owned())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Whether every rescan ran at rescan priority and was answered: done,
/// and not completed `skipped` by the registry (a superseded run's job is
/// never answered by the adapter; story 3.3 review G5).
fn rescans_answered(rescans: &[Value]) -> bool {
    !rescans.is_empty()
        && rescans.iter().all(|j| {
            j["priority"] == 80 && j["state"] == "done" && j["result"]["skipped"].is_null()
        })
}

/// Whether the rescans start one after another (each `1 / rescan.max_rate`
/// after the one before): no two at the same moment.
fn rescans_spaced(rescans: &[Value]) -> bool {
    // The slot the fan-out gave each job (its payload's `rescan_slot`;
    // `not_before` is rewritten when a job ends, so two answered together
    // would share it).
    let mut starts: Vec<String> = rescans
        .iter()
        .filter_map(|j| {
            j["payload"]["rescan_slot"]
                .as_str()
                .or_else(|| j["not_before"].as_str())
                .map(str::to_owned)
        })
        .collect();
    starts.sort();
    starts.len() == rescans.len() && starts.windows(2).all(|w| w[0] < w[1])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review G5: a rescan the registry skipped as superseded is no
    /// answer, and two rescans starting together are not spaced.
    #[test]
    fn the_epoch_scenario_needs_answered_spaced_rescans() {
        let job = |at: &str, result: Value| json!({ "priority": 80, "state": "done", "not_before": at, "result": result });
        let answered = [
            job(
                "2026-12-03T00:00:00.000Z",
                json!({ "schema": "openseat.scan-result/v1" }),
            ),
            job(
                "2026-12-03T00:00:00.100Z",
                json!({ "schema": "openseat.scan-result/v1" }),
            ),
        ];
        assert!(rescans_answered(&answered) && rescans_spaced(&answered));
        let skipped = [job(
            "2026-12-03T00:00:00.000Z",
            json!({ "skipped": "superseded", "db_epoch": "e2" }),
        )];
        assert!(!rescans_answered(&skipped));
        assert!(!rescans_answered(&[]));
        let together = [
            job("2026-12-03T00:00:00.000Z", Value::Null),
            job("2026-12-03T00:00:00.000Z", Value::Null),
            job("2026-12-03T00:00:00.100Z", Value::Null),
        ];
        assert!(!rescans_spaced(&together));
        // Answered in the same ms (their `not_before` rewritten alike),
        // judged by the slots the fan-out gave them.
        let slotted = [
            json!({ "not_before": "2026-12-03T00:00:01.000Z", "payload": { "rescan_slot": "2026-12-03T00:00:00.000Z" } }),
            json!({ "not_before": "2026-12-03T00:00:01.000Z", "payload": { "rescan_slot": "2026-12-03T00:00:00.100Z" } }),
        ];
        assert!(rescans_spaced(&slotted));
    }

    #[test]
    fn the_schema_accepts_v1_and_refuses_breaks() {
        let good = json!({
            "schema": "openseat.scan-result/v1",
            "job_id": "01890a5d-ac96-774b-bcce-b302099a8057",
            "subject": { "digest": format!("sha256:{}", "ab".repeat(32)) },
            "scanner": { "name": "osv", "version": "1", "db_version": "0" },
            "status": "completed", "verdict": "clean", "findings": []
        });
        assert_eq!(validate_envelope(&good), Ok(()));
        let mut bad = good.clone();
        bad["verdict"] = json!("malicious");
        assert!(
            validate_envelope(&bad).is_err(),
            "malicious needs a malware finding"
        );
        let mut bad = good;
        bad.as_object_mut().unwrap().remove("scanner");
        assert!(validate_envelope(&bad).is_err());
    }

    fn report(scenarios: &[(&'static str, Outcome)]) -> Report {
        Report {
            adapter: "a".into(),
            label: "a".into(),
            version: "1".into(),
            egress: "metadata".into(),
            embedded: false,
            tool: NATIVE.into(),
            scenarios: scenarios.iter().cloned().collect(),
        }
    }

    /// Review F21 (decided): a report passes with skips only of the
    /// deferred scenarios; any other skip, or a failure, fails it.
    #[test]
    fn only_deferred_scenarios_may_be_skipped() {
        let mut all = vec![("envelope", pass("")), ("egress", pass(""))];
        assert!(report(&all).passed());
        // Story 3.3 added the last deferred scenarios' hooks.
        assert!(DEFERRED.is_empty());
        all.push(("heartbeat", skip("no hook")));
        assert!(!report(&all).passed(), "no scenario may be skipped now");
        all.pop();

        let mut skipped = all.clone();
        skipped[1] = ("egress", skip("by class"));
        let r = report(&skipped);
        assert!(!r.passed());
        assert_eq!(r.failures().len(), 1);
        assert_eq!(r.failures()[0].0, "egress");

        let mut failed = all;
        failed[0] = ("envelope", fail("bad"));
        assert!(!report(&failed).passed());
    }

    /// Review F15: the published schema and the registry's own check
    /// agree on the status/verdict matrix, so an adapter that validates
    /// against the schema posts what the registry takes.
    #[test]
    fn the_schema_and_the_registry_agree() {
        let base = json!({
            "schema": "openseat.scan-result/v1",
            "job_id": "01890a5d-ac96-774b-bcce-b302099a8057",
            "subject": { "digest": format!("sha256:{}", "ab".repeat(32)) },
            "scanner": { "name": "osv", "version": "1", "db_version": "0" },
            "status": "completed", "verdict": "clean", "findings": []
        });
        let vuln = json!([{ "id": "CVE-1", "kind": "vuln", "severity": "high", "message": "m" }]);
        let mal =
            json!([{ "id": "MAL-1", "kind": "malware", "severity": "critical", "message": "m" }]);
        let none = json!([]);
        for status in ["completed", "failed", "unsupported"] {
            for verdict in ["clean", "findings", "malicious", "error"] {
                for findings in [&none, &vuln, &mal] {
                    let mut v = base.clone();
                    v["status"] = json!(status);
                    v["verdict"] = json!(verdict);
                    v["findings"] = findings.clone();
                    let schema = validate_envelope(&v).is_ok();
                    let registry = registry_worker_kit::envelope::Envelope::parse(&v).is_ok();
                    assert_eq!(schema, registry, "{status}/{verdict}/{findings}");
                }
            }
        }
    }
}

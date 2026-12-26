//! The General-scale first sync, measured (E09 story 3; owner decision
//! F343): the first `/registries` of a never-synced `julia` proxy, and of
//! a virtual over one, on a generated upstream registry of General's size,
//! per store profile. The server is a process of its own
//! (`openseat-registry serve`, its job timings at their defaults), so its
//! peak memory is its own.
//!
//! The report goes to
//! `<CARGO_TARGET_TMPDIR>/conformance/load-julia-general-report.json` and
//! `.md`, written again after every run.
//!
//! - `general_scale_first_sync` is the run of
//!   `conformance/load/first-sync/julia-general.toml`. It is ignored by an
//!   ordinary `cargo test`: it takes minutes and its result means something
//!   only in a release build on the gate's runner. The workflow
//!   `load-julia-general.yml` starts it by name. It needs Postgres and an
//!   S3-compatible service.
//! - `the_harness_measures_a_small_first_sync` runs the same code on a
//!   registry of a few packages with every `cargo test`: it proves the
//!   harness, not the target.

#![cfg(feature = "test-fixtures")]

mod common;

use common::julia_upstream::FakePkgServer;
use common::replica::{BIN, HaCluster, Replica, hand_to_nobody};
use common::{Backend, Reg};
use registry_eco_julia::fixture::GENERAL_UUID;
use registry_eco_julia::fixture::general::{FIGURES, Generator, Scale};
use registry_eco_julia::upstream::parse_registry;
use registry_repo::types::UpstreamIndex;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunFile {
    repo_type: String,
    fixture: FixtureCfg,
    gate: GateCfg,
    limits: Limits,
    runs: Runs,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureCfg {
    packages: usize,
    seed: u64,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct GateCfg {
    hold: String,
    runner: String,
    enforced: bool,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    give_up_after: String,
    compared_give_up_after: String,
    second_render_within: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Runs {
    profiles: Vec<String>,
    reads: Vec<String>,
    /// The profiles whose `proxy` read is measured on another build too
    /// ([`BASE`]), and the order the two run in.
    compare: BTreeMap<String, Vec<Build>>,
}

/// A build of the comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum Build {
    Base,
    This,
}

/// Names the server binary of the commit to compare with: a test build, as
/// this one, so that it counts the same.
const BASE: &str = "REGISTRY_LOAD_BASE_BIN";

fn dur(text: &str) -> Duration {
    registry_types::time::parse_duration(text).unwrap()
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn run_file() -> RunFile {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/load/first-sync/julia-general.toml");
    toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The generated registry as an upstream serves it.
struct Upstream {
    hash: String,
    tarball: Vec<u8>,
    /// Its figures, laid out as General's own.
    figures: Value,
    /// What the proxy's own parser reads in it.
    index: UpstreamIndex,
}

impl Upstream {
    fn generate(f: &FixtureCfg) -> Self {
        let r = Generator::new(Scale {
            packages: f.packages,
            seed: f.seed,
        })
        .registry();
        let (hash, tarball) = r.tarball();
        let index = parse_registry(&tarball).unwrap();
        Self {
            hash,
            tarball,
            figures: r.figures,
            index,
        }
    }
}

/// The runner's label, as the workflow names it.
fn runner() -> Option<String> {
    std::env::var("REGISTRY_LOAD_RUNNER")
        .ok()
        .filter(|r| !r.is_empty())
}

fn load_average() -> String {
    let text = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    text.split_whitespace()
        .take(3)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The machine a report's numbers belong to.
fn machine() -> Value {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let cpu = read("/proc/cpuinfo");
    let field = |text: &str, key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key))
            .map(|v| v.trim_start_matches([' ', '\t', ':']).trim().to_owned())
    };
    json!({
        "runner": runner(),
        "cpu": field(&cpu, "model name"),
        "cores": std::thread::available_parallelism().map(usize::from).ok(),
        "memory": field(&read("/proc/meminfo"), "MemTotal"),
        "kernel": read("/proc/sys/kernel/osrelease").trim(),
        "load_average_at_start": load_average(),
    })
}

fn profile_of_this_build() -> &'static str {
    if cfg!(debug_assertions) {
        "dev"
    } else {
        "release"
    }
}

/// The commit measured (`git rev-parse HEAD`; on a pull request, CI checks
/// out its merge with the base).
fn commit() -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// What the gate says of one read.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Verdict {
    Met,
    /// The server was slow, and nothing else was wrong.
    Missed,
    /// The numbers are no evidence for or against it.
    NotJudged(&'static str),
    /// Something other than a slow read: no number of the row can be
    /// taken for the first sync's.
    Broken(String),
}

impl Verdict {
    fn text(&self) -> String {
        match self {
            Verdict::Met => "met".to_owned(),
            Verdict::Missed => "missed".to_owned(),
            Verdict::NotJudged(why) => format!("not judged: {why}"),
            Verdict::Broken(why) => format!("broken: {why}"),
        }
    }
}

/// Where and on what a row was measured.
struct Setting<'a> {
    full_scale: bool,
    build: &'a str,
    runner: Option<&'a str>,
}

/// One answer to the read: its times since just before the proxy's
/// creation was asked for, which queues the first sync.
#[derive(Clone, Debug)]
struct Answer {
    asked_ms: u64,
    answered_ms: u64,
    /// 0 when there was none.
    status: u16,
    /// Of an answer other than 200, its first characters.
    text: String,
}

/// The one answer but 200 that a slow first sync gives.
const PENDING: &str = "proxy.first_fetch_pending";

/// Judges one read. Its time counts from before the proxy's creation, so
/// whatever the sync does before the read reaches the server is in it. A
/// read answered `503` first and served on a retry is a miss whatever its
/// time. `wrong` is what else the run found wrong.
fn judge(gate: &GateCfg, at: &Setting, answers: &[Answer], wrong: Option<String>) -> Verdict {
    if let Some(why) = wrong {
        return Verdict::Broken(why);
    }
    if let Some(a) = answers
        .iter()
        .find(|a| a.status != 200 && !(a.status == 503 && a.text.contains(PENDING)))
    {
        return Verdict::Broken(format!(
            "answered {} at {} ms: {}",
            a.status, a.answered_ms, a.text
        ));
    }
    if !at.full_scale {
        Verdict::NotJudged("the registry is not of General's size")
    } else if at.build != "release" {
        Verdict::NotJudged("not a release build")
    } else if at.runner != Some(gate.runner.as_str()) {
        Verdict::NotJudged("not the gate's runner")
    } else if answers
        .first()
        .is_some_and(|a| a.status == 200 && a.answered_ms <= ms(dur(&gate.hold)))
    {
        Verdict::Met
    } else {
        Verdict::Missed
    }
}

/// What fails the General-scale run: anything but a read that met the
/// gate, or, until the gate is enforced, was only slow.
fn failures(enforced: bool, verdicts: &[(String, Verdict)]) -> Vec<String> {
    verdicts
        .iter()
        .filter(|(_, v)| match v {
            Verdict::Met => false,
            Verdict::Missed => enforced,
            Verdict::NotJudged(_) | Verdict::Broken(_) => true,
        })
        .map(|(run, v)| format!("{run}: {}", v.text()))
        .collect()
}

/// A phase event of the server's log, and the server's memory as it ended.
#[derive(Clone, Debug)]
struct PhaseSeen {
    fields: Value,
    /// When it ended, and when its run began, by the server's log (ms).
    ended: i64,
    begun: i64,
    /// Its peak so far (`VmHWM`) and its resident memory then, in kB.
    peak_kb: Option<u64>,
    resident_kb: Option<u64>,
}

fn status_kb(pid: u32, key: &str) -> Option<u64> {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
}

/// The time of a log line (`2026-12-24T21:06:06.123456Z`), in ms.
fn log_time(text: &str) -> Option<i64> {
    let (day, time) = text.strip_suffix('Z')?.split_once('T')?;
    let mut hms = time.split(':');
    let (h, m) = (
        hms.next()?.parse::<i64>().ok()?,
        hms.next()?.parse::<i64>().ok()?,
    );
    let (s, fraction) = hms.next()?.split_once('.')?;
    let s = ((h * 60 + m) * 60 + s.parse::<i64>().ok()?) * 1000;
    Some(registry_types::time::parse_utc_date(day)? + s + fraction.get(..3)?.parse::<i64>().ok()?)
}

/// Follows a server's log, keeping its phase events.
struct Follow {
    seen: Arc<Mutex<Vec<PhaseSeen>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Follow {
    fn start(log: &Path, pid: u32) -> Self {
        let seen: Arc<Mutex<Vec<PhaseSeen>>> = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (s, end) = (seen.clone(), stop.clone());
        let mut file = std::fs::File::open(log).unwrap();
        let thread = std::thread::spawn(move || {
            let mut at = 0;
            let mut rest = Vec::new();
            loop {
                let last = end.load(Ordering::SeqCst);
                file.seek(SeekFrom::Start(at)).unwrap();
                at += file.read_to_end(&mut rest).unwrap() as u64;
                while let Some(n) = rest.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = rest.drain(..=n).collect();
                    let Ok(v) = serde_json::from_slice::<Value>(&line) else {
                        continue;
                    };
                    if v["target"] == "registry_repo::phases" {
                        let ended = log_time(v["timestamp"].as_str().unwrap()).unwrap();
                        let since = v["fields"]["since_start_ms"].as_i64().unwrap();
                        s.lock().unwrap().push(PhaseSeen {
                            fields: v["fields"].clone(),
                            ended,
                            begun: ended - since,
                            peak_kb: status_kb(pid, "VmHWM"),
                            resident_kb: status_kb(pid, "VmRSS"),
                        });
                    }
                }
                if last {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        Self {
            seen,
            stop,
            thread: Some(thread),
        }
    }

    /// The highest peak seen up to now, in kB. The kernel's own figure
    /// is approximate and can read lower later than earlier.
    fn peak_kb(&self, pid: u32) -> Option<u64> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .map(|p| p.peak_kb)
            .chain([status_kb(pid, "VmHWM")])
            .flatten()
            .max()
    }

    /// The phases of each run of `what` on repository `repo`, the runs in
    /// the order their first phases ended.
    fn runs(&self, what: &str, repo: &str) -> Vec<Vec<PhaseSeen>> {
        let mut out: Vec<(u64, Vec<PhaseSeen>)> = Vec::new();
        for p in self.seen.lock().unwrap().iter() {
            if p.fields["what"] != what || p.fields["repo"] != repo {
                continue;
            }
            let run = p.fields["run"].as_u64().unwrap();
            match out.iter_mut().find(|(r, _)| *r == run) {
                Some((_, phases)) => phases.push(p.clone()),
                None => out.push((run, vec![p.clone()])),
            }
        }
        out.into_iter().map(|(_, phases)| phases).collect()
    }
}

/// Whether these are all the phases of a root render or a sync.
fn ended(phases: &[PhaseSeen], last: &str) -> bool {
    phases.last().is_some_and(|p| p.fields["phase"] == last)
}

impl Drop for Follow {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// One fresh install: a server process over new stores. Fields drop in
/// order: the log's reader and the server before the stores under it.
struct Install {
    follow: Follow,
    replica: Replica,
    reg: Reg,
    _cluster: Option<HaCluster>,
}

async fn install(profile: &str, bin: &Path) -> Install {
    let env = [
        ("OPENSEAT_LOG", "info,registry_repo::phases=debug"),
        ("OPENSEAT_COUNT_STORE", "1"),
    ];
    let json_logs = |t: String| t.replace("log_format = \"text\"", "log_format = \"json\"");
    // The jobs' and scheduler's timings are left at their defaults.
    let (dir, text, token, cluster, backend) = if profile == "postgres-s3" {
        let c = HaCluster::new("general")
            .await
            .expect("the postgres-s3 profile needs Postgres and the S3 service");
        let text = c.config_text("server", "", &common::julia::scanner());
        let token = common::replica::TOKEN.to_owned();
        (
            tempfile::tempdir().unwrap(),
            text,
            Some(token),
            Some(c),
            Backend::Postgres,
        )
    } else {
        let backend = match profile {
            "sqlite-fs" => Backend::Sqlite,
            "postgres-fs" => {
                assert!(
                    common::postgres_url().is_some(),
                    "postgres-fs needs Postgres"
                );
                Backend::Postgres
            }
            other => panic!("no such profile: {other}"),
        };
        let dir = tempfile::tempdir().unwrap();
        let text =
            common::config_text_timed(backend, dir.path(), &common::julia::scanner(), "").await;
        (dir, text, None, None, backend)
    };
    let home = cluster.as_ref().map_or(dir.path(), |c| c.dir.path());
    let (config, log) = (home.join("server.toml"), home.join("server.log"));
    std::fs::write(&config, json_logs(text)).unwrap();
    hand_to_nobody(home);
    let replica = Replica::spawn_bin(bin, "server", &config, "serve,scheduler", &log, &env);
    let follow = Follow::start(&log, replica.pid());
    let token = token.unwrap_or_else(|| {
        let file = match backend {
            Backend::Sqlite => home.join("data").join("bootstrap-admin.token"),
            Backend::Postgres => home.join("admin.token"),
        };
        std::fs::read_to_string(file).unwrap().trim().to_owned()
    });
    let mut reg = Reg::remote(&replica.base, &token, backend);
    // Dropping `reg` removes the directory and lets its schema go.
    reg.dir = dir;
    Install {
        follow,
        replica,
        reg,
        _cluster: cluster,
    }
}

/// `/registries` answers this: its lines, as (uuid, hash).
fn lines(body: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(body)
        .lines()
        .filter_map(|l| l.trim().strip_prefix("/registry/")?.split_once('/'))
        .map(|(u, h)| (u.to_owned(), h.to_owned()))
        .collect()
}

/// The registry served is the upstream's: every version, under the
/// upstream's UUID and name, saying what the upstream says of it, and no
/// `repo` anywhere. What is wrong with it, if anything.
async fn wrong_registry(
    reg: &Reg,
    base: &str,
    body: &[u8],
    lines_wanted: usize,
    up: &Upstream,
) -> Option<String> {
    let named = lines(body);
    if named.len() != lines_wanted {
        return Some(format!(
            "{} registries named, not {lines_wanted}",
            named.len()
        ));
    }
    let Some(hash) = named
        .iter()
        .find_map(|(u, h)| (u == GENERAL_UUID).then_some(h))
    else {
        return Some("the upstream's registry is not named".to_owned());
    };
    let get = async {
        let url = format!("{}{base}/registry/{GENERAL_UUID}/{hash}", reg.base);
        let r = reg.http.get(url).send().await?.error_for_status()?;
        r.bytes().await
    };
    let tarball = match get.await {
        Ok(b) => b,
        Err(e) => return Some(format!("the registry it named: {e}")),
    };
    let served = match parse_registry(&tarball) {
        Ok(i) => i,
        Err(e) => return Some(format!("the registry it named: {}", e.message)),
    };
    if served.len() != up.index.len() {
        return Some(format!(
            "{} packages listed, not {}",
            served.len(),
            up.index.len()
        ));
    }
    for (name, want) in &up.index {
        let sorted = |es: &[registry_repo::types::UpstreamEntry]| {
            let mut v: Vec<_> = es
                .iter()
                .map(|e| (e.version.clone(), e.meta.to_string(), e.yanked.is_some()))
                .collect();
            v.sort();
            v
        };
        if served.get(name).map(|g| sorted(g)) != Some(sorted(want)) {
            return Some(format!("{name} is not listed as the upstream has it"));
        }
    }
    common::julia::untar(&tarball)
        .into_iter()
        .find(|(_, text)| text.contains("repo ="))
        .map(|(path, _)| format!("{path} names a repo"))
}

/// The sum of the `field`s of `phases`; `None` when none has it.
fn total(phases: &[PhaseSeen], field: &str) -> Option<u64> {
    phases
        .iter()
        .filter_map(|p| p.fields[field].as_u64())
        .reduce(|a, b| a + b)
}

fn rows(phases: &[PhaseSeen]) -> Vec<Value> {
    phases
        .iter()
        .map(|p| {
            let f = &p.fields;
            json!({
                "phase": f["phase"], "ms": f["ms"],
                "statements": f["statements"], "transactions": f["transactions"],
                "longest_bulk_write_ms": f["longest_bulk_write_ms"],
                "blob_checks": f["blob_checks"], "blob_writes": f["blob_writes"],
                "blob_write_bytes": f["blob_write_bytes"], "blob_time_ms": f["blob_time_ms"],
                "peak_rss_kb": p.peak_kb, "rss_kb": p.resident_kb,
            })
        })
        .collect()
}

/// One cold read on a fresh install: its row of the report.
async fn one_run(
    file: &RunFile,
    up: &Upstream,
    bin: &Path,
    profile: &str,
    read: &str,
) -> (Value, Verdict) {
    let load_average = load_average();
    let server = FakePkgServer::start().await;
    server.serve_packed(GENERAL_UUID, &up.hash, up.tarball.clone());
    let mut i = install(profile, bin).await;
    let pid = i.replica.pid();
    let reg = &i.reg;
    let is_virtual = match read {
        "proxy" => false,
        "virtual" => true,
        other => panic!("no such read: {other}"),
    };
    if is_virtual {
        common::julia::repo(reg, "own", "public").await;
        // Scanned from here; nothing else of the run is scanned.
        let scanning = common::julia::scanner_for(reg);
        common::julia::publish(reg, "own", &common::julia::core("0.1.0")).await;
        drop(scanning);
    }
    let idle_kb = status_kb(pid, "VmRSS");
    // The proxy's creation queues its first sync, which the read joins: the
    // clock starts before the creation, so nothing of the sync is outside
    // it, nor, for a virtual, its own creation meanwhile.
    let t0 = Instant::now();
    let t0_ms = registry_types::time::now_ms();
    let proxy = common::julia::proxy(reg, "general", &server.url, json!({})).await;
    let proxy_id = proxy["id"].as_str().unwrap().to_owned();
    let (base, id) = if is_virtual {
        let v = common::julia::virtual_of(reg, "julia", &["own", "general"]).await;
        ("/default/julia", v["id"].as_str().unwrap().to_owned())
    } else {
        ("/default/general", proxy_id.clone())
    };
    let url = format!("{}{base}/registries", reg.base);

    let give_up = dur(&file.limits.give_up_after);
    let mut answers: Vec<Answer> = Vec::new();
    let mut served = None;
    let mut wrong = None;
    while t0.elapsed() < give_up {
        let asked_ms = ms(t0.elapsed());
        let get = async {
            let r = reg.http.get(&url).send().await?;
            let (status, after) = (r.status().as_u16(), r.headers().get("retry-after").cloned());
            Ok::<_, reqwest::Error>((status, after, r.bytes().await?.to_vec()))
        };
        // Past the time given, the read is not served.
        let left = give_up.saturating_sub(t0.elapsed());
        let Ok(r) = tokio::time::timeout(left, get).await else {
            break;
        };
        let (status, after, body) = r.unwrap_or_else(|e| (0, None, e.to_string().into_bytes()));
        answers.push(Answer {
            asked_ms,
            answered_ms: ms(t0.elapsed()),
            status,
            text: if status == 200 {
                String::new()
            } else {
                String::from_utf8_lossy(&body).chars().take(300).collect()
            },
        });
        if status == 200 {
            served = Some((registry_types::time::now_ms(), body));
            break;
        }
        if status == 0 {
            break;
        }
        let wait = after
            .and_then(|v| v.to_str().ok()?.parse().ok())
            .unwrap_or(1);
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
    let peak_kb = i.follow.peak_kb(pid);
    let served_ms = served.as_ref().and(answers.last()).map(|a| a.answered_ms);
    let served_at = served.as_ref().map(|(at, _)| *at);
    if let Some((_, body)) = &served {
        wrong = wrong_registry(reg, base, body, if is_virtual { 2 } else { 1 }, up).await;
    }

    // The root renders beside the sync's own: those begun before the read
    // was served are part of its cost, and the first begun after it is what
    // a change costs then, beside the jobs the sync queued.
    let within = i64::try_from(ms(dur(&file.limits.second_render_within))).unwrap();
    let (before, next) = loop {
        let served_at = served_at.unwrap_or(i64::MAX);
        let (before, mut after): (Vec<_>, Vec<_>) = i
            .follow
            .runs("root_render", &id)
            .into_iter()
            .partition(|r| r[0].begun <= served_at);
        after.sort_by_key(|r| r[0].begun);
        let next = after.into_iter().next();
        let whole = next.as_ref().is_some_and(|r| ended(r, "store"));
        let late = registry_types::time::now_ms().saturating_sub(served_at) >= within;
        if served.is_none() || whole || late {
            break (before, next);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let render = |r: &Vec<PhaseSeen>| -> Value {
        json!({
            "begun_ms": r[0].begun - t0_ms,
            "last_phase_ended_ms": r[r.len() - 1].ended - t0_ms,
            "finished": ended(r, "store"),
            "ms": r[r.len() - 1].fields["since_start_ms"],
            "phases": rows(r),
        })
    };
    let next_state = match (&next, &served) {
        (_, None) => "the read was not served",
        (None, _) => "none begun in time",
        (Some(r), _) if ended(r, "store") => "finished",
        _ => "still running",
    };

    // The first sync that finished, else the last begun.
    let syncs = i.follow.runs("sync", &proxy_id);
    let sync = syncs
        .iter()
        .find(|s| ended(s, "record"))
        .or(syncs.last())
        .cloned()
        .unwrap_or_default();
    let exited = i.replica.child.try_wait().ok().flatten();
    if let Some(status) = exited {
        wrong = Some(format!("the server is gone: {status}"));
    } else if served.is_some() && wrong.is_none() && !ended(&sync, "record") {
        wrong = Some("served, and no sync finished by the server's log".to_owned());
    }
    let runner = runner();
    let count = |what: &str| up.figures[what].as_u64().unwrap();
    let verdict = judge(
        &file.gate,
        &Setting {
            full_scale: count("packages") >= 15_000 && count("versions") >= 175_000,
            build: profile_of_this_build(),
            runner: runner.as_deref(),
        },
        &answers,
        wrong,
    );
    let row = json!({
        "profile": profile,
        "read": read,
        "load_average": load_average,
        "answers": answers.iter().map(|a| json!({
            "asked_ms": a.asked_ms, "answered_ms": a.answered_ms,
            "status": a.status, "text": a.text,
        })).collect::<Vec<_>>(),
        "served_ms": served_ms,
        "gate": verdict.text(),
        // More than one when a sync failed and was tried again.
        "upstream_reads": server.hits("/registries"),
        "sync": {
            "finished": ended(&sync, "record"),
            "ms": sync.last().map(|p| p.fields["since_start_ms"].clone()),
            "phases": rows(&sync),
            "statements": total(&sync, "statements"),
            "transactions": total(&sync, "transactions"),
            // The sync's alone: nothing else writes in bulk.
            "longest_bulk_write_ms": sync
                .iter()
                .filter_map(|p| p.fields["longest_bulk_write_ms"].as_u64())
                .max(),
            "blob_checks": total(&sync, "blob_checks"),
            "blob_writes": total(&sync, "blob_writes"),
        },
        // They render every package again whose documents they miss.
        "other_root_renders": before.iter().map(render).collect::<Vec<_>>(),
        "next_root_render": next.as_ref().map(render),
        "next_root_render_state": next_state,
        "rss_before_kb": idle_kb,
        "peak_rss_when_served_kb": peak_kb,
        "peak_rss_kb": i.follow.peak_kb(pid).max(peak_kb),
    });
    server.stop();
    (row, verdict)
}

fn cell(v: &Value) -> String {
    match v {
        Value::Null => "-".to_owned(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A count of the row's sync. A phase says what it counted as it ends, so
/// that of a sync cut off leaves out the phase it was in, which can be
/// nearly all of it.
fn counted(row: &Value, field: &str) -> String {
    let (sync, n) = (&row["sync"], cell(&row["sync"][field]));
    let last = sync["phases"].as_array().and_then(|p| p.last());
    match last {
        Some(p) if sync["finished"] != true => {
            format!("{n} until `{}` ended, not counted since", cell(&p["phase"]))
        }
        _ => n,
    }
}

/// Why the comparison with the base says nothing: the rows of it that are
/// not there or did not finish. Empty: there is one for every profile that
/// is to have it.
fn no_comparison(doc: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let rows = doc["compared"].as_array().map_or(&[][..], Vec::as_slice);
    for (profile, order) in doc["compare"].as_object().into_iter().flatten() {
        let ran: Vec<&Value> = rows.iter().filter(|r| r["profile"] == **profile).collect();
        let ended = |r: &Value| {
            !cell(&r["gate"]).starts_with("broken")
                && !r["served_ms"].is_null()
                && r["sync"]["finished"] == true
        };
        let base_ended = ran
            .iter()
            .any(|r| r["compared_build"] == "base" && ended(r));
        for (i, build) in order.as_array().into_iter().flatten().enumerate() {
            let why = match ran.get(i) {
                None => "did not run",
                Some(r) if cell(&r["gate"]).starts_with("broken") => "broke",
                Some(r) if r["served_ms"].is_null() || r["sync"]["finished"] != true => {
                    let limit = cell(&doc["compared_give_up_after"]);
                    // A slow runner slows both builds.
                    let means = if build == "this" && base_ended {
                        "the base ended on the same machine, so this build may be slower"
                    } else {
                        "which a slow runner explains: not a finding of a regression"
                    };
                    out.push(format!(
                        "{profile} proxy, run {} ({}): it met the time limit of {limit} before it ended, {means}",
                        i + 1,
                        cell(build)
                    ));
                    continue;
                }
                Some(_) => continue,
            };
            out.push(format!(
                "{profile} proxy, run {} ({}): {why}",
                i + 1,
                cell(build)
            ));
        }
    }
    out
}

/// The rows measured to compare this build with the base, as they ran.
fn compared(out: &mut String, doc: &Value) {
    let rows = doc["compared"].as_array().map_or(&[][..], Vec::as_slice);
    if rows.is_empty() {
        return;
    }
    out.push_str("\nAgainst the base, on this machine, in the order they ran:\n\n| profile | build | served after (ms) | sync (ms) | observe | package_render | documents checked | documents written | peak RSS (kB) |\n|---|---|---|---|---|---|---|---|---|\n");
    for r in rows {
        let phase = |name: &str| {
            let ps = r["sync"]["phases"].as_array().into_iter().flatten();
            let p = ps.into_iter().find(|p| p["phase"] == name);
            p.map_or_else(|| "not ended".to_owned(), |p| cell(&p["ms"]))
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            cell(&r["profile"]),
            cell(&r["compared_build"]),
            r["served_ms"].as_u64().map_or_else(
                || format!("not served ({})", cell(&r["gate"])),
                |n| n.to_string()
            ),
            if r["sync"]["finished"] == true {
                cell(&r["sync"]["ms"])
            } else {
                "not finished".to_owned()
            },
            phase("observe"),
            phase("package_render"),
            counted(r, "blob_checks"),
            counted(r, "blob_writes"),
            cell(&r["peak_rss_kb"]),
        );
    }
    out.push_str("\nWhere the base ran first and each build once, the order and the spread are in the difference: only a clear margin counts. Where this build ran before and after the base, the base differs only if it is outside both.\n");
}

/// The report as a page (the job's summary).
fn page(doc: &Value) -> String {
    let mut out = String::from("## Julia General-scale first sync\n\n");
    let missing = no_comparison(doc);
    if !missing.is_empty() {
        let _ = writeln!(
            out,
            "**No comparison with the base:** {}.\n",
            missing.join("; ")
        );
    }
    let m = &doc["machine"];
    let _ = writeln!(
        out,
        "Commit {}, {} build, runner {}, {} ({} cores, {}), load average at start {}.\n",
        cell(&doc["commit"]),
        cell(&doc["build"]),
        cell(&m["runner"]),
        cell(&m["cpu"]),
        cell(&m["cores"]),
        cell(&m["memory"]),
        cell(&m["load_average_at_start"]),
    );
    let _ = writeln!(
        out,
        "Generated registry: {} packages, {} versions, seed {}. The gate: the first read served within {} of the proxy's creation (enforced: {}). Each row is one read, in this order.\n",
        doc["fixture"]["packages"],
        doc["fixture"]["versions"],
        doc["fixture"]["seed"],
        cell(&doc["gate"]["hold"]),
        doc["gate"]["enforced"],
    );
    out.push_str("| profile | read | first answer | served after (ms) | gate | sync (ms) | statements by the server | transactions | documents checked | documents written | other root renders | next root render (ms) | peak RSS (kB) |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|\n");
    for r in doc["runs"].as_array().into_iter().flatten() {
        let a = &r["answers"][0];
        let _ = writeln!(
            out,
            "| {} | {} | {} at {} ms | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            cell(&r["profile"]),
            cell(&r["read"]),
            cell(&a["status"]),
            cell(&a["answered_ms"]),
            r["served_ms"]
                .as_u64()
                .map_or_else(|| "not served".to_owned(), |n| n.to_string()),
            cell(&r["gate"]),
            if r["sync"]["finished"] == true {
                cell(&r["sync"]["ms"])
            } else {
                "not finished".to_owned()
            },
            counted(r, "statements"),
            counted(r, "transactions"),
            counted(r, "blob_checks"),
            counted(r, "blob_writes"),
            r["other_root_renders"].as_array().map_or(0, Vec::len),
            if r["next_root_render_state"] == "finished" {
                cell(&r["next_root_render"]["ms"])
            } else {
                cell(&r["next_root_render_state"])
            },
            cell(&r["peak_rss_kb"]),
        );
    }
    compared(&mut out, doc);
    out.push_str("\nMilliseconds per phase of the sync:\n\n");
    for r in doc["runs"].as_array().into_iter().flatten() {
        let phases: Vec<String> = r["sync"]["phases"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| format!("{} {}", cell(&p["phase"]), cell(&p["ms"])))
            .collect();
        let _ = writeln!(
            out,
            "- {} {}: {}; the longest bulk write held the store's other writers for {} ms",
            cell(&r["profile"]),
            cell(&r["read"]),
            phases.join(", "),
            cell(&r["sync"]["longest_bulk_write_ms"]),
        );
    }
    out.push('\n');
    for n in doc["notes"].as_array().into_iter().flatten() {
        let _ = writeln!(out, "- {}", cell(n));
    }
    out
}

/// What the numbers do and do not say, kept with them.
const NOTES: [&str; 6] = [
    "Statements, transactions and blob counts are of the phases that ended: of a sync not finished they leave out the phase it was in. They are the server process's while each phase ran, everything else it did then included: the renders at the proxy's creation, a virtual's, and the render jobs the sync queued. BEGIN, COMMIT and the connection pool's liveness pings are not among the statements.",
    "Documents checked are index documents (parts and roots, and an alias for each fetched version) as a render stores them, documents written those not stored before: a document checked twice was rendered twice. package_render holds each package's own store reads and writes; store holds the root's documents only. blob_time_ms sums concurrent writers.",
    "The upstream is generated and served from 127.0.0.1 on the same machine: index_fetch holds no real network, and its shapes are General's figures of the day named under `general`, not General.",
    "postgres-s3 is SeaweedFS on the same machine, without a network's latency: against a real object store, count the blob checks and writes.",
    "One sample per row, the profiles one after another on one machine and one Postgres: the report says nothing of the spread.",
    "The store's statements are counted while the time is taken, which adds to it.",
];

/// What a run that did not come back said.
fn panic_text(e: tokio::task::JoinError) -> String {
    if !e.is_panic() {
        return e.to_string();
    }
    let p = e.into_panic();
    p.downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_else(|| "it panicked".to_owned())
        .chars()
        .take(300)
        .collect()
}

/// [`one_run`] on a task of its own: a run that panics is a row too, and
/// those after it still run.
async fn row_of(
    file: &RunFile,
    up: &Arc<Upstream>,
    bin: &Path,
    profile: &str,
    read: &str,
) -> (Value, Verdict) {
    let (f, u, b) = (file.clone(), up.clone(), bin.to_owned());
    let (p, r) = (profile.to_owned(), read.to_owned());
    let run = tokio::spawn(async move { one_run(&f, &u, &b, &p, &r).await }).await;
    let (row, verdict) = run.unwrap_or_else(|e| {
        let why = panic_text(e);
        let v = Verdict::Broken(why);
        (
            json!({ "profile": profile, "read": read, "gate": v.text() }),
            v,
        )
    });
    eprintln!("{} {profile} {read}: {row:#}", bin.display());
    (row, verdict)
}

/// Every run of `file`; `base`: the build to compare with.
async fn run_all(
    file: &RunFile,
    base: Option<&Path>,
    report: &str,
) -> (Value, Vec<(String, Verdict)>) {
    assert_eq!(file.repo_type, "julia");
    assert_eq!(
        registry_server::app::type_registry()
            .get("julia")
            .unwrap()
            .manifest()
            .default_hold,
        dur(&file.gate.hold),
        "the gate is the type's default hold"
    );
    let at_start = machine();
    let up = Arc::new(Upstream::generate(&file.fixture));
    let general: Value = serde_json::from_str(FIGURES).unwrap();
    let mut doc = json!({
        "commit": commit(),
        "build": profile_of_this_build(),
        "machine": at_start,
        "gate": { "hold": file.gate.hold, "runner": file.gate.runner, "enforced": file.gate.enforced },
        "fixture": {
            "packages": up.figures["packages"], "versions": up.figures["versions"],
            "seed": file.fixture.seed, "tree_hash": up.hash,
            "tarball_bytes": up.tarball.len(), "figures": up.figures,
            "general": { "taken": general["taken"], "tree_hash": general["tree_hash"] },
        },
        "notes": NOTES,
        "runs": [],
        "compare": file.runs.compare,
        "compared_give_up_after": file.limits.compared_give_up_after,
        "compared": [],
    });
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    // No earlier run's numbers under this run's name.
    for kind in ["json", "md"] {
        let _ = std::fs::remove_file(out.join(format!("{report}.{kind}")));
    }
    let mut verdicts = Vec::new();
    for profile in &file.runs.profiles {
        for read in &file.runs.reads {
            // Without a base, this build once, as any other row.
            let order = base
                .filter(|_| read == "proxy")
                .and_then(|_| file.runs.compare.get(profile));
            let mut patient = file.clone();
            if order.is_some() {
                patient
                    .limits
                    .give_up_after
                    .clone_from(&file.limits.compared_give_up_after);
            }
            let mut judged = false;
            for build in order.map_or(&[Build::This][..], Vec::as_slice) {
                let bin = match (build, base) {
                    (Build::Base, Some(bin)) => bin,
                    _ => Path::new(BIN),
                };
                let (row, verdict) = row_of(&patient, &up, bin, profile, read).await;
                if order.is_some() {
                    let mut row = row.clone();
                    row["compared_build"] = json!(build);
                    doc["compared"].as_array_mut().unwrap().push(row);
                }
                // The gate judges this build's first run; the others are
                // there to compare with.
                if *build == Build::This && !judged {
                    judged = true;
                    doc["runs"].as_array_mut().unwrap().push(row);
                    verdicts.push((format!("{profile} {read}"), verdict));
                }
                // After each run: one that fails keeps those before it.
                std::fs::write(
                    out.join(format!("{report}.json")),
                    serde_json::to_vec_pretty(&doc).unwrap(),
                )
                .unwrap();
                std::fs::write(out.join(format!("{report}.md")), page(&doc)).unwrap();
            }
        }
    }
    eprintln!("{}", page(&doc));
    (doc, verdicts)
}

/// Story 3 crit 1, 2 and 4, as `julia-general.toml` says: today a
/// baseline. A read that was only slow is reported and does not fail it;
/// anything else wrong does, a comparison with the base that is not there
/// too, once every row is written.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a load run of minutes, on the gate's runner: the workflow load-julia-general.yml"]
async fn general_scale_first_sync() {
    let file = run_file();
    let base = std::env::var_os(BASE).map(PathBuf::from);
    let (doc, verdicts) = run_all(&file, base.as_deref(), "load-julia-general-report").await;
    for (run, v) in verdicts.iter().filter(|(_, v)| *v != Verdict::Met) {
        // A line GitHub shows on the run.
        println!(
            "::warning title=Julia General-scale first sync::{run}: the {} gate: {} (enforced: {})",
            file.gate.hold,
            v.text().replace('\n', " "),
            file.gate.enforced
        );
    }
    let mut failed = failures(file.gate.enforced, &verdicts);
    failed.extend(
        no_comparison(&doc)
            .into_iter()
            .map(|why| format!("no comparison with the base: {why}")),
    );
    assert!(failed.is_empty(), "the gate: {failed:#?}");
}

/// The harness itself, on a registry of a few packages: every number the
/// report promises is there and hangs together, and nothing is judged.
#[tokio::test(flavor = "multi_thread")]
async fn the_harness_measures_a_small_first_sync() {
    let mut file = run_file();
    file.fixture = FixtureCfg {
        packages: 40,
        seed: 9,
    };
    file.runs.profiles = vec!["sqlite-fs".to_owned()];
    if common::postgres_url().is_some() {
        file.runs.profiles.push("postgres-fs".to_owned());
    }
    if common::postgres_url().is_some() && common::replica::s3_endpoint().is_some() {
        file.runs.profiles.push("postgres-s3".to_owned());
    }
    // So few packages can be all rendered before the read is served, with
    // no root render left to wait for.
    file.limits.second_render_within = "2s".to_owned();
    // The comparison too, here with this build itself.
    let twice = vec![Build::This, Build::Base, Build::This];
    file.runs.compare = BTreeMap::from([("sqlite-fs".to_owned(), twice)]);
    let (doc, verdicts) = run_all(&file, Some(Path::new(BIN)), "load-julia-general-small").await;
    let compared = doc["compared"].as_array().unwrap();
    let builds: Vec<&Value> = compared.iter().map(|r| &r["compared_build"]).collect();
    assert_eq!(builds, ["this", "base", "this"], "{doc:#}");
    assert_eq!(no_comparison(&doc), Vec::<String>::new(), "{doc:#}");
    assert!(
        verdicts
            .iter()
            .all(|(_, v)| matches!(v, Verdict::NotJudged(_))),
        "{verdicts:?}"
    );
    let versions = doc["fixture"]["versions"].as_u64().unwrap();
    let packages = doc["fixture"]["packages"].as_u64().unwrap();
    let runs = doc["runs"].as_array().unwrap();
    assert_eq!(runs.len(), file.runs.profiles.len() * 2);
    for r in runs {
        let n = |v: &Value| v.as_u64().unwrap_or_else(|| panic!("no number: {r:#}"));
        assert!(r["served_ms"].is_u64(), "{r:#}");
        assert_eq!(r["sync"]["finished"], true, "{r:#}");
        assert_eq!(r["upstream_reads"], 1, "one sync, joined: {r:#}");
        // `package_render` is there unless other root renders had rendered
        // every package by then.
        let names: Vec<&str> = r["sync"]["phases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["phase"].as_str().unwrap())
            .filter(|p| *p != "package_render")
            .collect();
        assert_eq!(
            names,
            [
                "index_fetch",
                "parse",
                "load_known",
                "observe",
                "parts",
                "list",
                "assemble",
                "derive",
                "store",
                "record"
            ]
        );
        // The phases are the whole sync: each loses less than 1 ms.
        let sum: u64 = r["sync"]["phases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| n(&p["ms"]))
            .sum();
        let whole = n(&r["sync"]["ms"]);
        assert!(sum <= whole && whole <= sum + 10, "{sum} of {whole}");
        let phase = |name: &str| {
            r["sync"]["phases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["phase"] == name)
                .unwrap()
                .clone()
        };
        // The packages are written in bulk, in one transaction at least
        // (`bulk_sync.rs` holds the sync to how few statements), and
        // each package's part is a document; its versions are none (PR 3c).
        assert!(n(&phase("observe")["statements"]) >= 4, "{r:#}");
        assert!(n(&phase("observe")["transactions"]) >= 1, "{r:#}");
        assert!(r["sync"]["longest_bulk_write_ms"].is_u64(), "{r:#}");
        let written = n(&r["sync"]["blob_writes"]);
        assert!(written >= packages && written < versions, "{r:#}");
        assert!(n(&r["sync"]["blob_checks"]) >= n(&r["sync"]["blob_writes"]));
        assert!(n(&r["peak_rss_kb"]) >= n(&r["peak_rss_when_served_kb"]));
        assert!(n(&r["peak_rss_when_served_kb"]) >= n(&r["rss_before_kb"]));
        // The repository's creation and the sync's render jobs ask for root
        // renders of their own: some ended. Each is filed by when it began.
        let others = r["other_root_renders"].as_array().unwrap();
        let next = &r["next_root_render"];
        assert!(
            next["finished"] == true || others.iter().any(|o| o["finished"] == true),
            "{r:#}"
        );
        // Whole milliseconds on two clocks.
        let served = n(&r["served_ms"]) + 2;
        assert!(others.iter().all(|o| n(&o["begun_ms"]) <= served), "{r:#}");
        assert!(
            next.is_null() || n(&next["begun_ms"]) + 4 >= served,
            "{r:#}"
        );
        // The read's clock runs from before the sync could begin.
        assert!(n(&r["answers"][0]["asked_ms"]) > 0, "{r:#}");
        assert!(whole <= n(&r["served_ms"]) + 50, "{r:#}");
    }
}

/// A miss is never a pass: the gate is met only by a first answer of 200
/// within the hold, counted from before the proxy's creation, at full size,
/// in a release build, on its runner. Until it is enforced a slow read, and
/// only that, may pass the run; a dead server, another answer, a row that
/// is not judged never do.
#[test]
fn the_gate_judges_only_its_own_evidence_and_hides_no_miss() {
    let gate = run_file().gate;
    let ci = Setting {
        full_scale: true,
        build: "release",
        runner: Some("ubuntu-24.04"),
    };
    let answer = |status, asked_ms, answered_ms, text: &str| Answer {
        asked_ms,
        answered_ms,
        status,
        text: text.to_owned(),
    };
    let served = |at| answer(200, 10, at, "");
    let pending = || answer(503, 10, 30_010, "proxy.first_fetch_pending: ...");
    let on_ci = |a: &[Answer]| judge(&gate, &ci, a, None);
    assert_eq!(on_ci(&[served(30_000)]), Verdict::Met);
    assert_eq!(on_ci(&[served(30_001)]), Verdict::Missed);
    // Asked late, so inside its own hold, and past the gate's.
    assert_eq!(on_ci(&[answer(200, 6_000, 35_000, "")]), Verdict::Missed);
    // Answered 503 at the hold and served later, or never served.
    assert_eq!(on_ci(&[pending(), served(40_000)]), Verdict::Missed);
    assert_eq!(on_ci(&[pending()]), Verdict::Missed);
    assert_eq!(on_ci(&[]), Verdict::Missed);
    // Not slow: gone after the first 503, another error, another 503.
    for bad in [
        answer(0, 40_000, 40_001, "connection refused"),
        answer(500, 10, 20, "internal"),
        answer(503, 10, 20, "store.unavailable"),
    ] {
        let v = on_ci(&[pending(), bad]);
        assert!(matches!(v, Verdict::Broken(_)), "{v:?}");
    }
    let v = judge(&gate, &ci, &[served(1)], Some("wrong".to_owned()));
    assert_eq!(v, Verdict::Broken("wrong".to_owned()));
    for at in [
        Setting {
            full_scale: false,
            ..ci
        },
        Setting { build: "dev", ..ci },
        Setting { runner: None, ..ci },
        Setting {
            runner: Some("a laptop"),
            ..ci
        },
    ] {
        let v = judge(&gate, &at, &[served(1)], None);
        assert!(matches!(v, Verdict::NotJudged(_)), "{v:?}");
    }
    let verdicts = [
        ("met".to_owned(), Verdict::Met),
        ("missed".to_owned(), Verdict::Missed),
        ("not judged".to_owned(), Verdict::NotJudged("x")),
        ("broken".to_owned(), Verdict::Broken("x".to_owned())),
    ];
    assert_eq!(failures(true, &verdicts).len(), 3);
    let unenforced = failures(false, &verdicts);
    assert_eq!(
        unenforced,
        ["not judged: not judged: x", "broken: broken: x"]
    );
}

/// A run that breaks is a row that says so, and those after it still run.
#[tokio::test(flavor = "multi_thread")]
async fn a_broken_run_is_a_row_and_the_rest_still_run() {
    let mut file = run_file();
    file.fixture = FixtureCfg {
        packages: 3,
        seed: 9,
    };
    file.limits.second_render_within = "1s".to_owned();
    file.runs.profiles = vec!["no-such-store".to_owned(), "sqlite-fs".to_owned()];
    file.runs.reads = vec!["proxy".to_owned()];
    let (doc, verdicts) = run_all(&file, None, "load-julia-general-broken").await;
    let runs = doc["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 2, "{doc:#}");
    assert!(
        runs[0]["gate"]
            .as_str()
            .unwrap()
            .starts_with("broken: no such profile"),
        "{doc:#}"
    );
    assert!(runs[1]["served_ms"].is_u64(), "{doc:#}");
    assert_eq!(failures(false, &verdicts[..1]).len(), 1);
}

/// The page says a miss is a miss, and a broken row that it is broken.
#[test]
fn the_page_shows_a_miss() {
    let doc = json!({
        "machine": {}, "gate": { "hold": "30s", "enforced": false }, "fixture": {},
        "notes": ["n"],
        "runs": [{ "profile": "sqlite-fs", "read": "proxy", "gate": "missed",
                   "answers": [{ "status": 503, "answered_ms": 30_001 }],
                   "served_ms": null, "next_root_render_state": "the read was not served",
                   "sync": { "finished": false, "statements": 41,
                             "phases": [{ "phase": "parse", "ms": 7 }] } },
                 { "profile": "postgres-fs", "read": "proxy", "gate": "broken: x" }],
        "compare": { "sqlite-fs": ["base", "this"] },
        "compared_give_up_after": "20m",
        "compared": [{ "profile": "sqlite-fs", "compared_build": "base", "gate": "missed",
                       "served_ms": 9_000,
                       "sync": { "finished": true, "ms": 8_000, "blob_checks": 12,
                                 "phases": [{ "phase": "observe", "ms": 77 }] } },
                     { "profile": "sqlite-fs", "compared_build": "this", "gate": "missed",
                       "served_ms": null, "sync": { "finished": false } }],
    });
    let text = page(&doc);
    for want in [
        "503 at 30001 ms",
        "not served",
        "missed",
        "not finished",
        "parse 7",
        "41 until `parse` ended, not counted since",
        "| sqlite-fs | base | 9000 | 8000 | 77 | not ended | 12 |",
        "| sqlite-fs | this | not served (missed) | not finished |",
        "broken: x",
        "only a clear margin counts",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    // At the top, before any number.
    let no = "**No comparison with the base:** sqlite-fs proxy, run 2 (this): it met the time limit of 20m before it ended, the base ended on the same machine, so this build may be slower.";
    let at = text.find(no).unwrap_or_else(|| panic!("{text}"));
    assert!(at < text.find("Commit").unwrap(), "{text}");
}

/// A comparison is there only when each of its runs came to its end.
#[test]
fn a_comparison_needs_every_run_of_it() {
    let row = |build: &str, served: Value, finished: bool, gate: &str| {
        json!({ "profile": "postgres-fs", "compared_build": build, "gate": gate,
                "served_ms": served, "sync": { "finished": finished } })
    };
    let good = |build: &str| row(build, json!(9), true, "missed");
    let missing = |rows: Vec<Value>| {
        no_comparison(
            &json!({ "compare": { "postgres-fs": ["this", "base", "this"] },
                               "compared_give_up_after": "20m",
                               "compared": rows }),
        )
    };
    let all = missing(vec![good("this"), good("base"), good("this")]);
    assert!(all.is_empty(), "{all:?}");
    let slow = "it met the time limit of 20m before it ended, which a slow runner explains: not a finding of a regression";
    for (bad, why) in [
        (row("base", Value::Null, false, "missed"), slow),
        (row("base", json!(9), false, "missed"), slow),
        (row("base", json!(9), true, "broken: x"), "broke"),
    ] {
        assert_eq!(
            missing(vec![good("this"), bad, good("this")]),
            [format!("postgres-fs proxy, run 2 (base): {why}")]
        );
    }
    // A runner too slow for this build alone is no excuse for it.
    let slower = missing(vec![
        row("this", Value::Null, false, "missed"),
        good("base"),
        good("this"),
    ]);
    assert_eq!(slower.len(), 1);
    assert!(slower[0].contains("may be slower"), "{slower:?}");
    assert!(!slower[0].contains("not a finding"), "{slower:?}");
    assert_eq!(missing(vec![good("this"), good("base")]).len(), 1);
    // No base to compare with, on a run that should have one.
    assert_eq!(missing(Vec::new()).len(), 3);
    // The run file asks for a comparison, with the base in each.
    let compare = run_file().runs.compare;
    assert!(!compare.is_empty());
    for (profile, order) in compare {
        assert!(order.contains(&Build::Base), "{profile}");
        assert!(order.contains(&Build::This), "{profile}");
    }
}

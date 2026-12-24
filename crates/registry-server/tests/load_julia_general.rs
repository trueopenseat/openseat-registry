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
//!   only in a release build on the gate's runner. CI starts it by name
//!   (`load-julia-general`). It needs Postgres and an S3-compatible service.
//! - `the_harness_measures_a_small_first_sync` runs the same code on a
//!   registry of a few packages with every `cargo test`: it proves the
//!   harness, not the target.

#![cfg(feature = "test-fixtures")]

mod common;

use common::julia_upstream::FakePkgServer;
use common::replica::{HaCluster, Replica, hand_to_nobody};
use common::{Backend, Reg};
use registry_eco_julia::fixture::GENERAL_UUID;
use registry_eco_julia::fixture::general::{Generator, Scale, Shape};
use registry_eco_julia::upstream::parse_registry;
use registry_repo::types::UpstreamIndex;
use serde::Deserialize;
use serde_json::{Value, json};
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
    versions: usize,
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
    second_render_within: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Runs {
    profiles: Vec<String>,
    reads: Vec<String>,
}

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
    shape: Shape,
    /// What the proxy's own parser reads in it.
    index: UpstreamIndex,
}

impl Upstream {
    fn generate(f: &FixtureCfg) -> Self {
        let r = Generator::new(Scale {
            packages: f.packages,
            versions: f.versions,
            seed: f.seed,
        })
        .registry();
        let (hash, tarball) = r.tarball();
        let index = parse_registry(&tarball).unwrap();
        Self {
            hash,
            tarball,
            shape: r.shape,
            index,
        }
    }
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
        "runner": std::env::var("REGISTRY_LOAD_RUNNER").ok().filter(|r| !r.is_empty()),
        "cpu": field(&cpu, "model name"),
        "cores": std::thread::available_parallelism().map(usize::from).ok(),
        "memory": field(&read("/proc/meminfo"), "MemTotal"),
        "kernel": read("/proc/sys/kernel/osrelease").trim(),
        "load_average_at_start": read("/proc/loadavg").split_whitespace().take(3).collect::<Vec<_>>().join(" "),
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Met,
    Missed,
    /// The numbers are no evidence for or against it.
    NotJudged(&'static str),
}

/// Judges one read. `served_ms` is when it was served, `None` when it was
/// not before the run gave up; a read answered `503` first and served on a
/// retry is a miss whatever its time.
fn judge(
    gate: &GateCfg,
    full_scale: bool,
    build: &str,
    runner: Option<&str>,
    first_status: u16,
    first_ms: u64,
) -> Verdict {
    if !full_scale {
        Verdict::NotJudged("the registry is not of General's size")
    } else if build != "release" {
        Verdict::NotJudged("not a release build")
    } else if runner != Some(gate.runner.as_str()) {
        Verdict::NotJudged("not the gate's runner")
    } else if first_status == 200 && first_ms <= ms(dur(&gate.hold)) {
        Verdict::Met
    } else {
        Verdict::Missed
    }
}

/// What fails a run: with the gate enforced, every read that did not meet
/// it, one that could not be judged included. Not enforced, nothing.
fn failures(enforced: bool, verdicts: &[(String, Verdict)]) -> Vec<String> {
    verdicts
        .iter()
        .filter(|(_, v)| enforced && *v != Verdict::Met)
        .map(|(run, v)| format!("{run}: {v:?}"))
        .collect()
}

/// A phase event of the server's log, and the server's memory as it ended.
#[derive(Clone, Debug)]
struct PhaseSeen {
    fields: Value,
    /// When the log had it, at most a poll (50 ms) after it ended.
    at: Instant,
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
                        s.lock().unwrap().push(PhaseSeen {
                            fields: v["fields"].clone(),
                            at: Instant::now(),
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

async fn install(profile: &str) -> Install {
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
    let replica = Replica::spawn_with("server", &config, "serve,scheduler", &log, &env);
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
/// `repo` anywhere.
async fn check_served(reg: &Reg, base: &str, hash: &str, up: &Upstream) {
    let r = reg
        .get(&format!("{base}/registry/{GENERAL_UUID}/{hash}"))
        .await;
    assert_eq!(r.status.as_u16(), 200, "{base}: the registry it named");
    let served = parse_registry(&r.body).unwrap();
    assert_eq!(served.len(), up.index.len(), "packages listed");
    for (name, want) in &up.index {
        let got = served
            .get(name)
            .unwrap_or_else(|| panic!("{name} is not listed"));
        let key = |e: &registry_repo::types::UpstreamEntry| {
            (e.version.clone(), e.meta.to_string(), e.yanked.is_some())
        };
        let sorted = |es: &[registry_repo::types::UpstreamEntry]| {
            let mut v: Vec<_> = es.iter().map(key).collect();
            v.sort();
            v
        };
        assert_eq!(sorted(got), sorted(want), "{name}");
    }
    for (path, text) in common::julia::untar(&r.body) {
        assert!(!text.contains("repo ="), "{path} names a repo");
    }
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
                "blob_checks": f["blob_checks"], "blob_writes": f["blob_writes"],
                "blob_write_bytes": f["blob_write_bytes"], "blob_time_ms": f["blob_time_ms"],
                "peak_rss_kb": p.peak_kb, "rss_kb": p.resident_kb,
            })
        })
        .collect()
}

/// One cold read on a fresh install: its row of the report.
async fn one_run(file: &RunFile, up: &Upstream, profile: &str, read: &str) -> (Value, Verdict) {
    let server = FakePkgServer::start().await;
    server.serve_packed(GENERAL_UUID, &up.hash, up.tarball.clone());
    let i = install(profile).await;
    let (reg, pid) = (&i.reg, i.replica.pid());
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
    // The proxy's creation queues its first sync; the read joins it.
    let proxy = common::julia::proxy(reg, "general", &server.url, json!({})).await;
    let created = Instant::now();
    let proxy_id = proxy["id"].as_str().unwrap().to_owned();
    let (base, id) = if is_virtual {
        let v = common::julia::virtual_of(reg, "julia", &["own", "general"]).await;
        ("/default/julia", v["id"].as_str().unwrap().to_owned())
    } else {
        ("/default/general", proxy_id.clone())
    };
    let path = format!("{base}/registries");

    let give_up = dur(&file.limits.give_up_after);
    let after_creation_ms = ms(created.elapsed());
    let t0 = Instant::now();
    let mut answers: Vec<Value> = Vec::new();
    let mut served = None;
    while t0.elapsed() < give_up {
        let asked = ms(t0.elapsed());
        // Past the time given, the read is not served.
        let left = give_up.saturating_sub(t0.elapsed());
        let get = async {
            let r = reg.http.get(format!("{}{path}", reg.base)).send().await?;
            let (status, after) = (r.status().as_u16(), r.headers().get("retry-after").cloned());
            Ok::<_, reqwest::Error>((status, after, r.bytes().await?.to_vec()))
        };
        let Ok(r) = tokio::time::timeout(left, get).await else {
            break;
        };
        let answered = ms(t0.elapsed());
        let (status, after, body) = match r {
            Ok(r) => r,
            // No answer (the server died, say) is a miss to report too.
            Err(e) => {
                answers.push(json!({
                    "asked_ms": asked, "answered_ms": answered, "status": 0,
                    "body": e.to_string(),
                }));
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        if status == 200 {
            answers.push(json!({ "asked_ms": asked, "answered_ms": answered, "status": 200 }));
            served = Some((answered, body));
            break;
        }
        answers.push(json!({
            "asked_ms": asked, "answered_ms": answered, "status": status,
            "body": String::from_utf8_lossy(&body).chars().take(300).collect::<String>(),
        }));
        let wait = after
            .and_then(|v| v.to_str().ok()?.parse().ok())
            .unwrap_or(1);
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
    let peak_kb = i.follow.peak_kb(pid);
    let served_ms = served.as_ref().map(|(at, _)| *at);
    if let Some((_, body)) = &served {
        let named = lines(body);
        assert_eq!(named.len(), if is_virtual { 2 } else { 1 }, "{named:?}");
        let hash = named
            .iter()
            .find_map(|(u, h)| (u == GENERAL_UUID).then_some(h))
            .unwrap_or_else(|| panic!("the upstream's registry is not named: {named:?}"));
        check_served(reg, base, hash, up).await;
    }

    // The next whole root render, as the jobs the sync queued ask for it: what a
    // change after the first sync costs, beside those jobs.
    let within = dur(&file.limits.second_render_within);
    let second = Instant::now();
    let (before, after) = loop {
        // One that ended before the read was served is part of its cost.
        let (before, after): (Vec<_>, Vec<_>) = i
            .follow
            .runs("root_render", &id)
            .into_iter()
            .partition(|r| r[r.len() - 1].at <= second);
        let (whole, begun): (Vec<_>, Vec<_>) = after.into_iter().partition(|r| ended(r, "store"));
        if served.is_none() || !whole.is_empty() || second.elapsed() >= within {
            // One cut short or still running is listed, unfinished.
            break ([before, begun].concat(), whole);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let renders = |rs: &[Vec<PhaseSeen>]| -> Vec<Value> {
        rs.iter()
            .map(|r| {
                let whole = ended(r, "store");
                json!({ "finished": whole, "ms": r[r.len() - 1].fields["since_start_ms"], "phases": rows(r) })
            })
            .collect()
    };

    // The first sync that finished, else the last begun.
    let syncs = i.follow.runs("sync", &proxy_id);
    let sync = syncs
        .iter()
        .find(|s| ended(s, "record"))
        .or(syncs.last())
        .cloned()
        .unwrap_or_default();
    let machine = machine();
    let first = answers.first().cloned().unwrap_or(Value::Null);
    let verdict = judge(
        &file.gate,
        file.fixture.packages >= 15_000 && file.fixture.versions >= 175_000,
        profile_of_this_build(),
        machine["runner"].as_str(),
        u16::try_from(first["status"].as_u64().unwrap_or(0)).unwrap(),
        first["answered_ms"].as_u64().unwrap_or(u64::MAX),
    );
    let row = json!({
        "profile": profile,
        "read": read,
        "read_after_creation_ms": after_creation_ms,
        "answers": answers,
        "served_ms": served_ms,
        "gave_up_after_ms": served_ms.is_none().then(|| ms(give_up)),
        "gate": match verdict {
            Verdict::Met => json!("met"),
            Verdict::Missed => json!("missed"),
            Verdict::NotJudged(why) => json!(format!("not judged: {why}")),
        },
        // More than one when a sync failed and was tried again.
        "upstream_reads": server.hits("/registries"),
        "sync": {
            "finished": ended(&sync, "record"),
            "ms": sync.last().map(|p| p.fields["since_start_ms"].clone()),
            "phases": rows(&sync),
            "statements": total(&sync, "statements"),
            "transactions": total(&sync, "transactions"),
            "blob_checks": total(&sync, "blob_checks"),
            "blob_writes": total(&sync, "blob_writes"),
        },
        // The root renders beside the sync's own, which render every
        // package again when they find its documents missing; and the
        // first whole one to end after the read was served.
        "other_root_renders": renders(&before),
        "next_root_render": renders(&after).first(),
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

/// The report as a page (the job's summary).
fn page(doc: &Value) -> String {
    let mut out = String::from("## Julia General-scale first sync\n\n");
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
        "Generated registry: {} packages, {} versions, seed {}. The gate: the first read served within {} (enforced: {}).\n",
        doc["fixture"]["packages"],
        doc["fixture"]["versions"],
        doc["fixture"]["seed"],
        cell(&doc["gate"]["hold"]),
        doc["gate"]["enforced"],
    );
    out.push_str("| profile | read | first answer | served after (ms) | gate | sync (ms) | statements | transactions | blob writes | other root renders | next root render (ms) | peak RSS (kB) |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n");
    for r in doc["runs"].as_array().into_iter().flatten() {
        let a = &r["answers"][0];
        let _ = writeln!(
            out,
            "| {} | {} | {} at {} ms | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            cell(&r["profile"]),
            cell(&r["read"]),
            cell(&a["status"]),
            cell(&a["answered_ms"]),
            r["served_ms"].as_u64().map_or_else(
                || format!("not within {}", cell(&r["gave_up_after_ms"])),
                |n| n.to_string()
            ),
            cell(&r["gate"]),
            if r["sync"]["finished"] == true {
                cell(&r["sync"]["ms"])
            } else {
                "not finished".to_owned()
            },
            cell(&r["sync"]["statements"]),
            cell(&r["sync"]["transactions"]),
            cell(&r["sync"]["blob_writes"]),
            r["other_root_renders"].as_array().map_or(0, Vec::len),
            cell(&r["next_root_render"]["ms"]),
            cell(&r["peak_rss_kb"]),
        );
    }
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
            "- {} {}: {}",
            cell(&r["profile"]),
            cell(&r["read"]),
            phases.join(", ")
        );
    }
    out.push('\n');
    for n in doc["notes"].as_array().into_iter().flatten() {
        let _ = writeln!(out, "- {}", cell(n));
    }
    out
}

/// What the numbers do and do not say, kept with them.
const NOTES: [&str; 5] = [
    "Statements, transactions and blob counts are the server process's while each phase ran, the render jobs the sync itself queued included. BEGIN, COMMIT and the connection pool's liveness pings are not among the statements.",
    "package_render holds each package's own store reads and writes; store holds the root's documents only. blob_time_ms sums concurrent writers.",
    "The upstream is generated and served from 127.0.0.1 on the same machine: index_fetch holds no real network, and its shapes are the generator's.",
    "postgres-s3 is SeaweedFS on the same machine, without a network's latency: against a real object store, count the blob checks and writes.",
    "The store's statements are counted while the time is taken, which adds to it.",
];

async fn run_all(file: &RunFile, report: &str) -> (Value, Vec<(String, Verdict)>) {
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
    let up = Upstream::generate(&file.fixture);
    let shape = &up.shape;
    let mut doc = json!({
        "commit": commit(),
        "build": profile_of_this_build(),
        "machine": at_start,
        "gate": { "hold": file.gate.hold, "runner": file.gate.runner, "enforced": file.gate.enforced },
        "fixture": {
            "packages": shape.packages, "versions": shape.versions, "seed": file.fixture.seed,
            "tree_hash": up.hash, "tarball_bytes": up.tarball.len(),
            "unpacked_bytes": shape.unpacked_bytes, "files": shape.files,
            "jll_packages": shape.jll_packages, "build_versions": shape.build_versions,
            "yanked": shape.yanked, "packages_with_weakdeps": shape.packages_with_weakdeps,
            "most_versions": shape.most_versions, "median_versions": shape.median_versions,
            "range_keys": shape.range_keys,
        },
        "notes": NOTES,
        "runs": [],
    });
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    let mut verdicts = Vec::new();
    for profile in &file.runs.profiles {
        for read in &file.runs.reads {
            let (row, verdict) = one_run(file, &up, profile, read).await;
            eprintln!("{profile} {read}: {row:#}");
            doc["runs"].as_array_mut().unwrap().push(row);
            verdicts.push((format!("{profile} {read}"), verdict));
            // After each run: one that fails keeps those before it.
            std::fs::write(
                out.join(format!("{report}.json")),
                serde_json::to_vec_pretty(&doc).unwrap(),
            )
            .unwrap();
            std::fs::write(out.join(format!("{report}.md")), page(&doc)).unwrap();
        }
    }
    eprintln!("{}", page(&doc));
    (doc, verdicts)
}

/// Story 3 crit 1, 2 and 4, as `julia-general.toml` says: today a
/// baseline, whose misses are reported and do not fail it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a load run of minutes, on the gate's runner: the load-julia-general job of ci.yml"]
async fn general_scale_first_sync() {
    let file = run_file();
    let (_, verdicts) = run_all(&file, "load-julia-general-report").await;
    for (run, v) in verdicts.iter().filter(|(_, v)| *v != Verdict::Met) {
        // A line GitHub shows on the run.
        println!(
            "::warning title=Julia General-scale first sync::{run}: the {} gate: {v:?} (enforced: {})",
            file.gate.hold, file.gate.enforced
        );
    }
    let failed = failures(file.gate.enforced, &verdicts);
    assert!(failed.is_empty(), "the gate: {failed:#?}");
}

/// The harness itself, on a registry of a few packages: every number the
/// report promises is there and hangs together, and nothing is judged.
#[tokio::test(flavor = "multi_thread")]
async fn the_harness_measures_a_small_first_sync() {
    let mut file = run_file();
    file.fixture = FixtureCfg {
        packages: 40,
        versions: 400,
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
    let (doc, verdicts) = run_all(&file, "load-julia-general-small").await;
    assert!(
        verdicts
            .iter()
            .all(|(_, v)| matches!(v, Verdict::NotJudged(_))),
        "{verdicts:?}"
    );
    assert_eq!(doc["fixture"]["versions"], 400);
    let runs = doc["runs"].as_array().unwrap();
    assert_eq!(runs.len(), file.runs.profiles.len() * 2);
    for r in runs {
        let n = |v: &Value| v.as_u64().unwrap_or_else(|| panic!("no number: {r:#}"));
        assert!(r["served_ms"].is_u64(), "{r:#}");
        assert_eq!(r["sync"]["finished"], true, "{r:#}");
        assert_eq!(r["upstream_reads"], 1, "one sync, joined: {r:#}");
        let names: Vec<&str> = r["sync"]["phases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["phase"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "index_fetch",
                "parse",
                "load_known",
                "observe",
                "list",
                "package_render",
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
        // One row per version and one transaction per package at least are
        // observed, and at least one alias blob per version rendered (the
        // root render's own, or a render job's before it).
        assert!(n(&phase("observe")["statements"]) >= 400, "{r:#}");
        assert!(n(&phase("observe")["transactions"]) >= 40, "{r:#}");
        assert!(n(&r["sync"]["blob_writes"]) >= 400, "{r:#}");
        assert!(n(&r["sync"]["blob_checks"]) >= n(&r["sync"]["blob_writes"]));
        assert!(n(&r["peak_rss_kb"]) >= n(&r["peak_rss_when_served_kb"]));
        assert!(n(&r["peak_rss_when_served_kb"]) >= n(&r["rss_before_kb"]));
        // The repository's creation and the sync's render jobs ask for
        // root renders of their own: some ended, before the read or after.
        let others = r["other_root_renders"].as_array().unwrap();
        assert!(
            r["next_root_render"]["finished"] == true
                || others.iter().any(|o| o["finished"] == true),
            "{r:#}"
        );
    }
}

/// A miss is never a pass: the gate is met only by a first answer of 200
/// within the hold, at full size, in a release build, on its runner; and
/// once enforced, everything short of that fails the run.
#[test]
fn the_gate_judges_only_its_own_evidence_and_hides_no_miss() {
    let gate = run_file().gate;
    let at = |full, build, runner, status, ms| judge(&gate, full, build, runner, status, ms);
    let ci = Some("ubuntu-24.04");
    assert_eq!(at(true, "release", ci, 200, 30_000), Verdict::Met);
    assert_eq!(at(true, "release", ci, 200, 30_001), Verdict::Missed);
    // Answered 503 at the hold and served later, or never answered.
    assert_eq!(at(true, "release", ci, 503, 30_000), Verdict::Missed);
    assert_eq!(at(true, "release", ci, 0, u64::MAX), Verdict::Missed);
    for v in [
        at(false, "release", ci, 200, 1),
        at(true, "dev", ci, 200, 1),
        at(true, "release", None, 200, 1),
        at(true, "release", Some("a laptop"), 200, 1),
    ] {
        assert!(matches!(v, Verdict::NotJudged(_)), "{v:?}");
    }
    let verdicts = [
        ("a".to_owned(), Verdict::Met),
        ("b".to_owned(), Verdict::Missed),
        ("c".to_owned(), Verdict::NotJudged("x")),
    ];
    assert_eq!(failures(true, &verdicts).len(), 2);
    assert!(failures(false, &verdicts).is_empty());
    // The run is General's size.
    let f = run_file().fixture;
    assert!(f.packages >= 15_000 && f.versions >= 175_000);
}

/// The page says a miss is a miss.
#[test]
fn the_page_shows_a_miss() {
    let doc = json!({
        "machine": {}, "gate": { "hold": "30s", "enforced": false }, "fixture": {},
        "notes": ["n"],
        "runs": [{ "profile": "sqlite-fs", "read": "proxy", "gate": "missed",
                   "answers": [{ "status": 503, "answered_ms": 30_001 }],
                   "served_ms": null, "gave_up_after_ms": 600_000,
                   "sync": { "finished": false, "phases": [{ "phase": "parse", "ms": 7 }] } }],
    });
    let text = page(&doc);
    for want in [
        "503 at 30001 ms",
        "not within 600000",
        "missed",
        "not finished",
        "parse 7",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
}

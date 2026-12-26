//! E06 story 6.5, ruling F483 (deferred-work `build-scope-pass-measurement`
//! and `build-sweeps-sql-filters`; scope 6.6 test 23): what a pass of
//! `build.scope` over a large registry costs, and what it costs a
//! publication that commits meanwhile.
//!
//! The store is filled by SQL: a hosted repository of sources with layered
//! dependencies, whose closure sizes the report states. A registry with no
//! build target is then given its targets, so the scheduler starts the pass
//! itself. While it runs, packages are published over HTTP into another
//! repository and its index is read, without a pause. The same publications
//! after the pass, with nothing to plan, are the baseline.
//!
//! Then most of the builds are recorded as built, some as failed or dead,
//! and one round of the scheduler's build sweeps is timed on that store; and
//! last a walk of the full sweep over an upstream index of the same size.
//!
//! - `a_small_pass_is_measured_whole` runs with the ordinary suite, on
//!   every backend: a shape of a few packages, checked for completeness and
//!   never for time.
//! - `full_scale_sqlite` and `full_scale_postgres` are the measurement, in
//!   `.github/workflows/load-build-scope.yml` in a release build. Each
//!   writes its report under `target/tmp/conformance`. Only with
//!   `REGISTRY_LOAD_RUNNER` set does a missed gate fail them: a figure of
//!   another machine is not evidence.

#![cfg(feature = "test-fixtures")]

mod common;

use common::sched::{self, hosted, publish};
use common::{Backend, Reg, backends};
use registry_build::sweep::SweepState;
use registry_build::target::SUPPORTED;
use registry_eco_r::fixture::source_package;
use registry_runner::config::RunnerConfig;
use registry_runner::fake::FakeEngine;
use registry_runner::{BuildStatusOrRetry, JobEnd, Runner};
use registry_server::config::Config;
use registry_server::scheduler::HOUSEKEEPING_EVERY;
use registry_store::{BuildScope, JobRepo};
use registry_types::event::kind;
use registry_types::time::utc_date;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing_subscriber::layer::SubscriberExt;

const NONE: &str = "\n[build]\ntimeout = \"20m\"\n";
const MINORS: &[&str] = &["4.6", "4.5", "4.4"];

struct Shape {
    packages: usize,
    targets: usize,
    minors: usize,
    /// The least publications while the pass runs, and the baseline's.
    publications: usize,
    /// The longest wait for the pass, and for the walk.
    give_up: Duration,
    walk_give_up: Duration,
}

/// What a plan writes itself, before the end of its job.
const PLAN_PART: &str = "build.plan_part";

/// The packages one publication names (and it needs what they need).
const WIDE: usize = 150;

/// The ruling's gates, in milliseconds.
const LONGEST_COMMIT_MS: f64 = 1_000.0;
const ADDED_WAIT_MS: f64 = 2_000.0;
const LONGEST_RUN_MS: f64 = 60_000.0;
const BUILD_SWEEPS_MS: f64 = 60_000.0;
/// Over this a pass for one repository alone is built (F481); no gate.
const FULL_PASS_MS: f64 = 3_600_000.0;

/// One handled internal job: its handler and commit times in ms, how many
/// jobs it asked for, and the second it ended in since [`SINCE`].
type Run = (f64, f64, u64, u64);
/// Since they were last taken, and since when.
static HANDLED: Mutex<Vec<(String, Run)>> = Mutex::new(Vec::new());
static SINCE: Mutex<Option<Instant>> = Mutex::new(None);

/// With `REGISTRY_LOAD_STATEMENTS` set, what each statement cost since it was
/// last told: runs and seconds, by its beginning. For looking into a figure;
/// logging every statement slows the pass.
static STATEMENTS: Mutex<std::collections::BTreeMap<String, (u64, f64)>> =
    Mutex::new(std::collections::BTreeMap::new());

/// The dearest statements since the last call, one a line.
fn statements() -> String {
    let all = std::mem::take(&mut *STATEMENTS.lock().unwrap());
    let mut all: Vec<_> = all.into_iter().collect();
    all.sort_by(|a, b| b.1.1.total_cmp(&a.1.1));
    let line = |(s, (n, secs)): &(String, (u64, f64))| format!("  {secs:8.2} s {n:7} x {s}");
    all.iter().take(25).map(line).collect::<Vec<_>>().join("\n")
}

/// Collects the job workers' `jobs.handled` events, and statements.
struct Timings;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Timings {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        #[derive(Default)]
        struct Seen {
            kind: String,
            handled: bool,
            part: bool,
            handle: u64,
            commit: u64,
            enqueued: u64,
        }
        impl tracing::field::Visit for Seen {
            fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
            fn record_u64(&mut self, f: &tracing::field::Field, v: u64) {
                match f.name() {
                    "handle_us" => self.handle = v,
                    "commit_us" => self.commit = v,
                    "enqueued" => self.enqueued = v,
                    _ => {}
                }
            }
            fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
                match f.name() {
                    "kind" => v.clone_into(&mut self.kind),
                    "event" => {
                        self.part = v == "build.plan_part";
                        self.handled = v == "jobs.handled" || self.part;
                    }
                    _ => {}
                }
            }
        }
        let m = event.metadata();
        if m.target() == "sqlx::query" {
            #[derive(Default)]
            struct Statement(String, f64);
            impl tracing::field::Visit for Statement {
                fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                    // The summary only for a statement with no text.
                    if f.name() == "db.statement" || (f.name() == "summary" && self.0.len() < 3) {
                        self.0 = format!("{v:?}");
                    }
                }
                fn record_f64(&mut self, f: &tracing::field::Field, v: f64) {
                    if f.name() == "elapsed_secs" {
                        self.1 = v;
                    }
                }
            }
            let mut s = Statement::default();
            event.record(&mut s);
            let text = s.0.replace("\\n", " ").replace(['"', '\\'], "");
            let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            // Lists differ in length only.
            let text = text.split(" IN ($").next().unwrap_or("");
            let text = text.split(" VALUES ").next().unwrap_or("");
            let text: String = if text.len() > 230 {
                format!("{} .. {}", &text[..110], &text[text.len() - 110..])
            } else {
                text.to_owned()
            };
            let mut all = STATEMENTS.lock().unwrap();
            let e = all.entry(text).or_default();
            *e = (e.0 + 1, e.1 + s.1);
            return;
        }
        if !["registry_jobs", "registry_build"].contains(&m.target())
            || *m.level() != tracing::Level::DEBUG
        {
            return;
        }
        let mut s = Seen::default();
        event.record(&mut s);
        if s.handled {
            #[allow(clippy::cast_precision_loss)]
            let ms = |us: u64| us as f64 / 1_000.0;
            let at = SINCE.lock().unwrap().map_or(0, |t| t.elapsed().as_secs());
            let run = (ms(s.handle), ms(s.commit), s.enqueued, at);
            let kind = if s.part { PLAN_PART.to_owned() } else { s.kind };
            HANDLED.lock().unwrap().push((kind, run));
        }
    }
}

fn collect_timings() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let profiled = std::env::var_os("REGISTRY_LOAD_STATEMENTS").is_some();
        let wanted = tracing_subscriber::filter::filter_fn(move |m| {
            m.target() == "registry_jobs"
                || m.target() == "registry_build"
                || (profiled && m.target() == "sqlx::query")
        });
        let all = tracing_subscriber::registry().with(wanted).with(Timings);
        tracing::subscriber::set_global_default(all).unwrap();
    });
    begin();
}

/// Forgets what was handled so far.
fn begin() {
    HANDLED.lock().unwrap().clear();
    *SINCE.lock().unwrap() = Some(Instant::now());
}

/// The runs of `kind` handled so far.
fn seen(kind: &str) -> Vec<Run> {
    let all = HANDLED.lock().unwrap();
    all.iter().filter(|h| h.0 == kind).map(|h| h.1).collect()
}

/// The runs of `kind` handled since the last call.
fn taken(kind: &str) -> Vec<Run> {
    let out = seen(kind);
    begin();
    out
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000.0
}

/// The largest of `v`, and its quantile `q`.
fn max(v: impl IntoIterator<Item = f64>) -> f64 {
    v.into_iter().fold(0.0, f64::max)
}

fn quantile(v: &[f64], q: f64) -> f64 {
    let mut v = v.to_vec();
    v.sort_by(f64::total_cmp);
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let at = (v.len().saturating_sub(1) as f64 * q).round() as usize;
    v.get(at).copied().unwrap_or(0.0)
}

/// The images of the `i`th target, for the first `minors`.
fn images(i: usize, minors: usize) -> String {
    let of = |(m, minor): (usize, &&str)| {
        let n = i * 10 + m + 1;
        format!("\"{minor}\" = \"registry.invalid/r@sha256:{n:064}\"")
    };
    let all: Vec<String> = MINORS.iter().take(minors).enumerate().map(of).collect();
    all.join(", ")
}

fn section(shape: &Shape, lines: &str) -> String {
    let mut out = format!("\n[build]\ntimeout = \"20m\"\n{lines}\n");
    for (i, t) in SUPPORTED.iter().take(shape.targets).enumerate() {
        writeln!(
            out,
            "[[build.targets]]\nname = \"{t}\"\npool = \"build\"\nimages = {{ {} }}",
            images(i, shape.minors)
        )
        .unwrap();
    }
    out
}

fn name(i: usize) -> String {
    format!("p{i:05}")
}

/// What package `i` imports: up to five of the first twentieth of the
/// packages, and those one each of the ones before them, so that the
/// closures are of very different sizes.
fn imports(i: usize, packages: usize) -> Vec<usize> {
    let hubs = (packages / 20).max(2);
    // A fixed scramble: the same store every time.
    let pick = |j: usize, below: usize| {
        let x = (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (j as u64 * 0xC2B2_AE3D);
        usize::try_from((x >> 17) % below as u64).unwrap()
    };
    let mut out: Vec<usize> = if i < hubs {
        (0..usize::from(!i.is_multiple_of(4)) + usize::from(i % 8 == 7))
            .map(|j| pick(j, i))
            .collect()
    } else {
        (0..[0, 1, 2, 3, 5][i % 5]).map(|j| pick(j, hubs)).collect()
    };
    out.sort_unstable();
    out.dedup();
    out
}

/// The size of each package's closure, without itself.
fn closures(packages: usize) -> Vec<f64> {
    let mut all: Vec<std::collections::BTreeSet<usize>> = Vec::with_capacity(packages);
    for i in 0..packages {
        let mut c = std::collections::BTreeSet::new();
        for d in imports(i, packages) {
            c.insert(d);
            c.extend(all[d].iter().copied());
        }
        all.push(c);
    }
    #[allow(clippy::cast_precision_loss)]
    all.iter().map(|c| c.len() as f64).collect()
}

/// Runs statements the test wrote itself, `rows` a few hundred at a time in
/// one transaction each.
async fn insert(reg: &Reg, into: &str, rows: &[String]) {
    let store = &reg.state().store;
    for chunk in rows.chunks(500) {
        let sql = format!("INSERT INTO {into} VALUES {}", chunk.join(","));
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(store.writer_pool())
            .await
            .unwrap();
    }
}

async fn run(reg: &Reg, sql: String) -> u64 {
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(reg.state().store.writer_pool())
        .await
        .unwrap()
        .rows_affected()
}

async fn count(reg: &Reg, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(reg.state().store.writer_pool())
        .await
        .unwrap()
}

/// The builds of the pass's sources, planned so far.
async fn planned(reg: &Reg) -> i64 {
    count(
        reg,
        "SELECT COUNT(*) FROM build_subjects WHERE package LIKE 'p0%' OR package LIKE 'p1%'",
    )
    .await
}

async fn repo_id(reg: &Reg, name: &str) -> String {
    let r = reg
        .admin_get(&format!("/api/v1/orgs/default/repos/{name}"))
        .await;
    r.json()["id"].as_str().unwrap().to_owned()
}

fn quoted(v: &str) -> String {
    format!("'{}'", v.replace('\'', "''"))
}

const ARTIFACTS: &str = "artifacts (id, created_at, digest, repo_type, package, version, filename, media_type, size, purl, facts, script_digest)";
const DECISIONS: &str = "decisions (id, created_at, updated_at, revision, repo_id, artifact_id, policy_revision, current, state, reason, flagged, package, version, filename, derived_from_decision_id)";
const MEMBERSHIP: &str = "membership (id, repo_id, artifact_id, decision_id, package, version, filename, yanked, added_seq, removed_seq)";
const BLOBS: &str = "blobs (digest, size, created_at)";

/// The digest a made-up file has: its name's.
fn digest_of(filename: &str) -> String {
    use sha2::Digest as _;
    let hash: [u8; 32] = sha2::Sha256::digest(filename.as_bytes()).into();
    registry_types::Digest::from_bytes(hash).to_string()
}

fn new_id() -> String {
    registry_types::id::DecisionId::new().to_string()
}

/// Rows for one published file: an artifact held already, or a new one.
#[derive(Default)]
struct Rows {
    blobs: Vec<String>,
    artifacts: Vec<String>,
    decisions: Vec<String>,
    membership: Vec<String>,
}

struct File<'a> {
    package: &'a str,
    filename: &'a str,
    media_type: &'a str,
    facts: &'a Value,
}

impl Rows {
    fn artifact(&mut self, f: &File<'_>, now: i64) -> (String, String) {
        let id = new_id();
        let digest = digest_of(f.filename);
        self.blobs.push(format!("('{digest}',1000,{now})"));
        self.artifacts.push(format!(
            "('{id}',{now},'{digest}','cran','{p}','1.0','{}','{}',1000,'pkg:cran/{p}@1.0',{},NULL)",
            f.filename,
            f.media_type,
            quoted(&f.facts.to_string()),
            p = f.package,
        ));
        (id, digest)
    }

    /// `artifact` published in `repo`; the decision's id.
    fn published(
        &mut self,
        repo: &str,
        artifact: &str,
        f: &File<'_>,
        from: Option<&str>,
        now: i64,
    ) -> String {
        let id = new_id();
        let from = from.map_or("NULL".to_owned(), |d| format!("'{d}'"));
        let (p, file) = (f.package, f.filename);
        self.decisions.push(format!(
            "('{id}',{now},{now},1,'{repo}','{artifact}','load',1,'published',NULL,0,'{p}','1.0','{file}',{from})"
        ));
        self.membership.push(format!(
            "('{}','{repo}','{artifact}','{id}','{p}','1.0','{file}',0,1,NULL)",
            new_id()
        ));
        id
    }

    async fn write(self, reg: &Reg) {
        insert(reg, BLOBS, &self.blobs).await;
        insert(reg, ARTIFACTS, &self.artifacts).await;
        insert(reg, DECISIONS, &self.decisions).await;
        insert(reg, MEMBERSHIP, &self.membership).await;
    }
}

/// Fills `big` with the sources, and the proxy `cran` with the same files,
/// listed by its upstream, whose index counts as read now. Each package's
/// source decision in the proxy, and those in `big` in the pass's order.
async fn seed(reg: &Reg, shape: &Shape) -> (Vec<String>, Vec<String>) {
    let template = publish(reg, "pub", "tmpl", "1.0", "Imports: other\n").await;
    let state = reg.state();
    let d = registry_store::LifecycleRepo::decision(&state.store, template.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let facts = registry_store::LifecycleRepo::artifact(&state.store, d.artifact_id)
        .await
        .unwrap()
        .unwrap()
        .facts;
    let (big, cran) = (repo_id(reg, "big").await, repo_id(reg, "cran").await);
    let now = state.clock.now();
    let mut rows = Rows::default();
    let mut listed = Vec::new();
    let (mut held, mut order) = (Vec::new(), Vec::new());
    for i in 0..shape.packages {
        let p = name(i);
        let mut facts = facts.clone();
        let description = &mut facts["extra"]["description"];
        description["Package"] = json!(p);
        let deps: Vec<String> = imports(i, shape.packages).into_iter().map(name).collect();
        description["Imports"] = json!(deps.join(", "));
        let filename = format!("{p}_1.0.tar.gz");
        let file = File {
            package: &p,
            filename: &filename,
            media_type: sched::SRC,
            facts: &facts,
        };
        let (artifact, _) = rows.artifact(&file, now);
        order.push(rows.published(&big, &artifact, &file, None, now));
        held.push(rows.published(&cran, &artifact, &file, None, now));
        listed.push(format!(
            "('{}','{cran}','{p}','1.0','{filename}','http://127.0.0.1:9/src/contrib/{filename}',{now},{now})",
            new_id()
        ));
    }
    rows.write(reg).await;
    insert(
        reg,
        "upstream_files (id, repo_id, package, version, filename, url, observed_at, refreshed_at)",
        &listed,
    )
    .await;
    // Nothing reads the upstream (there is none): its index was read now.
    insert(
        reg,
        "upstream_checks (repo_id, package, checked_at, found)",
        &[format!("('{cran}','',{now},1)")],
    )
    .await;
    order.sort();
    (held, order)
}

/// One publication over HTTP into `pub`: until the answer, and until it is
/// published, in ms.
async fn publication(reg: &Reg, name: &str) -> (f64, f64) {
    let bytes = source_package(name, "1.0", "");
    let began = Instant::now();
    let r = reg
        .put(
            &format!("/default/pub/src/contrib/{name}_1.0.tar.gz"),
            bytes,
            &[],
        )
        .await;
    let answered = began.elapsed();
    assert!(r.status.is_success(), "{}", r.status);
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    loop {
        let d = registry_store::LifecycleRepo::decision(&reg.state().store, id.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        if d.state == registry_types::DecisionState::Published {
            break;
        }
        assert!(began.elapsed() < Duration::from_secs(120), "{name}: {d:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    (ms(answered), ms(began.elapsed()))
}

/// Builds with the fake engine, on the x86_64 targets, what the
/// publications beside the pass ask for, one after another until `over`,
/// and at least one: each is posted, scanned, published and listed as a
/// real one. How many finished. The sources of the pass are rows alone, with
/// no bytes, so their builds are left.
async fn finish_builds(reg: &Reg, targets: usize, minors: usize, over: &AtomicBool) -> usize {
    let r = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "worker", "name": "finisher",
                "grants": [{ "action": "jobs:lease", "resource": "pool/build" }] }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let work = tempfile::tempdir().unwrap();
    let mut text = format!(
        "registry = \"{}\"\nworker = \"finisher\"\nwork_dir = \"{}\"\npoll_seconds = 1\n",
        reg.base,
        work.path().display()
    );
    let mut built = Vec::new();
    for (i, t) in SUPPORTED.iter().take(targets).enumerate() {
        if t.ends_with("x86_64") {
            built.push(format!("'{t}'"));
            writeln!(
                text,
                "[[targets]]\nname = \"{t}\"\nimages = {{ {} }}",
                images(i, minors)
            )
            .unwrap();
        }
    }
    let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
        &reg.base,
        r.json()["token"].as_str().unwrap(),
    ));
    let engine = Arc::new(FakeEngine::new().on_platform("linux/amd64"));
    let runner = Runner::new(client, engine, RunnerConfig::parse(&text).unwrap()).unwrap();
    // Asked by the index on target, R minor and package: counting what waits
    // would cost more the further the pass is.
    let of: Vec<String> = MINORS.iter().take(minors).map(|m| quoted(m)).collect();
    let asked_for = format!(
        "SELECT COUNT(*) FROM build_subjects WHERE target IN ({}) AND r_minor IN ({})
            AND package >= 'during' AND package < 'durinh'",
        built.join(", "),
        of.join(", ")
    );
    let mut finished = 0;
    while finished == 0 || !over.load(Ordering::SeqCst) {
        if count(reg, &asked_for).await <= i64::try_from(finished).unwrap() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        let end = runner.run_once("1s").await.unwrap();
        assert!(
            matches!(end, Some(JobEnd::Posted(BuildStatusOrRetry::Built, _))),
            "{end:?}"
        );
        finished += 1;
    }
    finished
}

/// How many of `order`, the sources in the pass's order, it has handled.
async fn handled(reg: &Reg, order: &[String]) -> usize {
    let j = reg
        .state()
        .store
        .job_by_key(kind::BUILD_SCOPE, registry_store::kinds::BUILD_SCOPE_KEY)
        .await
        .unwrap();
    let after = j
        .and_then(|j| BuildScope::of(j.result.as_ref()))
        .and_then(|s| s.after)
        .map(|a| a.to_string());
    after.map_or(0, |a| order.partition_point(|d| *d <= a))
}

/// The pass's state once it covers `targets` whole, polled without a write.
async fn pass_over(reg: &Reg, scope: usize) -> Option<registry_store::Job> {
    let j = reg
        .state()
        .store
        .job_by_key(kind::BUILD_SCOPE, registry_store::kinds::BUILD_SCOPE_KEY)
        .await
        .unwrap()?;
    let s = BuildScope::of(j.result.as_ref())?;
    (s.complete && s.scope.len() == scope && j.finished_at.is_some()).then_some(j)
}

fn stats(v: &[f64]) -> Value {
    json!({ "count": v.len(), "p50_ms": quantile(v, 0.5), "p95_ms": quantile(v, 0.95), "max_ms": max(v.iter().copied()) })
}

/// The times of runs, and the five longest commits with what each asked for
/// and when it ended.
fn runs(v: &[Run]) -> Value {
    let of = |f: fn(&Run) -> f64| stats(&v.iter().map(f).collect::<Vec<f64>>());
    let mut longest = v.to_vec();
    longest.sort_by(|a, b| b.1.total_cmp(&a.1));
    let longest: Vec<Value> = longest
        .iter()
        .take(5)
        .map(|r| json!({ "commit_ms": r.1, "jobs": r.2, "at_s": r.3 }))
        .collect();
    json!({
        "run": of(|r| r.0 + r.1), "handler": of(|r| r.0), "commit": of(|r| r.1),
        "longest_commits": longest, "most_jobs": v.iter().map(|r| r.2).max().unwrap_or(0),
    })
}

/// Writes the report as far as it is measured.
type Save<'a> = &'a (dyn Fn(&Value) + Sync);

fn gate(value: f64, limit: f64) -> Value {
    json!({ "value": value, "limit": limit, "met": value <= limit })
}

/// Marks 95 of 100 builds built, with their binaries published in the
/// proxy; 2 failed; 1 dead for want of a machine, its retry not yet due;
/// 1 is left queued, and 1 taken out as never planned, for the walk.
async fn settle_builds(reg: &Reg, held: &[String]) -> Value {
    let store = &reg.state().store;
    let cran = repo_id(reg, "cran").await;
    let now = reg.state().clock.now();
    let subjects: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT cache_key, package, target, r_minor FROM build_subjects WHERE package LIKE 'p0%' OR package LIKE 'p1%'
         ORDER BY package, target, r_minor",
    )
    .fetch_all(store.writer_pool())
    .await
    .unwrap();
    let facts = json!({ "extra": { "description": { "Package": "p", "Built": "R 4.5.1; ; 2030-01-01; unix" } } });
    let (mut rows, mut keys, mut dead) = (Rows::default(), Vec::new(), Vec::new());
    let mut never = Vec::new();
    let (mut built, mut failed) = (0, 0);
    for (n, (key, package, target, minor)) in subjects.iter().enumerate() {
        let i: usize = package[1..].parse().unwrap();
        let source = digest_of(&format!("{package}_1.0.tar.gz"));
        let (state, binary, failure) = match n % 100 {
            0..95 => {
                let filename = format!("{target}/{minor}/{package}_1.0.tar.gz");
                let file = File {
                    package,
                    filename: &filename,
                    media_type: sched::BIN_MT,
                    facts: &facts,
                };
                let (artifact, digest) = rows.artifact(&file, now);
                rows.published(&cran, &artifact, &file, Some(&held[i]), now);
                built += 1;
                ("built", format!("'{digest}',1000"), "NULL".to_owned())
            }
            95 | 96 => {
                failed += 1;
                // Compared already (F515): an examination of each would
                // queue builds beside the walk.
                let rules = registry_repo::sysreqs::rules().version();
                let f = json!({ "class": "compile", "message": "fixture",
                    (registry_store::SYSREQS_EXAMINED): format!("2:{rules}") });
                ("failed", "NULL,NULL".to_owned(), quoted(&f.to_string()))
            }
            97 => {
                dead.push(format!("'{key}'"));
                continue;
            }
            98 => continue,
            _ => {
                never.push(format!("'{key}'"));
                continue;
            }
        };
        keys.push(format!(
            "('{key}','{source}','{package}','1.0','{target}','{minor}','sha256:{:064}','{state}',{binary},NULL,{failure},NULL,{now},{now})",
            1
        ));
        if rows.blobs.len() >= 20_000 {
            std::mem::take(&mut rows).write(reg).await;
        }
    }
    rows.write(reg).await;
    insert(
        reg,
        "build_keys (cache_key, source_digest, package, version, target, r_minor, image_digest, state, binary_digest, binary_size, provenance, failure, job_id, created_at, updated_at)",
        &keys,
    )
    .await;
    run(
        reg,
        format!(
            "UPDATE jobs SET state = 'done', finished_at = {now} WHERE kind = 'build'
                AND idempotency_key IN (SELECT cache_key FROM build_keys)"
        ),
    )
    .await;
    for chunk in dead.chunks(500) {
        run(
            reg,
            format!(
                "UPDATE jobs SET state = 'dead', finished_at = {now}, last_error = 'runner.infrastructure: fixture'
                 WHERE kind = 'build' AND idempotency_key IN ({})",
                chunk.join(",")
            ),
        )
        .await;
    }
    for chunk in never.chunks(500) {
        for (table, column) in [
            ("build_waits", "cache_key"),
            ("build_subjects", "cache_key"),
            ("jobs", "kind = 'build' AND idempotency_key"),
        ] {
            let keys = chunk.join(",");
            run(
                reg,
                format!("DELETE FROM {table} WHERE {column} IN ({keys})"),
            )
            .await;
        }
    }
    let rest = subjects.len() - built - failed - dead.len() - never.len();
    json!({ "built": built, "failed": failed, "dead": dead.len(), "queued": rest, "never_planned": never.len() })
}

/// The timings the registry runs with, which decide how often the pass
/// shares the store with the scheduler's other work.
fn settings(reg: &Reg) -> Value {
    let c = &reg.state().config;
    let (jobs, sched) = (&c.jobs, &c.scheduler);
    json!({
        "scheduler_tick_ms": ms(sched.tick.0),
        "build_sweeps_every_ms": ms(sched.tick.0 * u32::try_from(HOUSEKEEPING_EVERY).unwrap()),
        "scheduler_workers": sched.workers,
        "jobs_poll_interval_ms": ms(jobs.poll_interval.0),
        "jobs_lease_ttl_ms": ms(jobs.lease_ttl.0),
        "min_sync_ms": ms(c.proxy.min_sync.0),
    })
}

/// The whole measurement on `b`; its report.
async fn measure(b: Backend, shape: &Shape, save: Save<'_>) -> Value {
    collect_timings();
    let mut report = json!({
        "backend": format!("{b:?}"),
        "runner": std::env::var("REGISTRY_LOAD_RUNNER").ok(),
        "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "shape": {
            "packages": shape.packages, "targets": shape.targets, "r_minors": shape.minors,
            "closure": closure_figures(shape.packages),
        },
        "release_gate": release_gate(shape.packages),
        "gates": {},
    });
    let scope = shape.targets * shape.minors;
    let policy = "policy = [\"hosted\", \"on_demand\"]";
    let (reg, _, text) = sched::start_config(b, NONE, None).await;
    // The store is filled under the tests' timings. What is measured runs
    // with the defaults: the tests' tick would sweep the builds thirty
    // times as often.
    assert!(text.contains(sched::FAST));
    let text = text.replace(sched::FAST, "\n");
    hosted(&reg, "big").await;
    hosted(&reg, "pub").await;
    hosted(&reg, "pub2").await;
    sched::proxy(&reg, "cran", "http://127.0.0.1:9").await;
    let began = Instant::now();
    let (held, order) = seed(&reg, shape).await;
    println!(
        "{b:?}: {} sources written in {:.0?}",
        shape.packages,
        began.elapsed()
    );

    // The rows were written past the registry, which renders each package
    // of a repository once when its index first changes. That is no part of
    // a pass: it is over before the pass begins.
    let began = Instant::now();
    publish(&reg, "big", "first", "1.0", "").await;
    while count(
        &reg,
        "SELECT COUNT(*) FROM jobs WHERE kind = 'index.render' AND state IN ('queued', 'leased', 'failed')",
    )
    .await
        > 0
    {
        assert!(began.elapsed() < shape.give_up, "the renders do not end");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!("{b:?}: rendered in {:.0?}", began.elapsed());

    // The pass, with publications and reads all the while.
    let reg = Arc::new(
        reg.restart(&text.replace(NONE, &section(shape, policy)))
            .await,
    );
    let pass = Instant::now();
    taken("");
    report["settings"] = settings(&reg);
    let over = Arc::new(AtomicBool::new(false));
    let reader = tokio::spawn({
        let (reg, over) = (reg.clone(), over.clone());
        async move {
            let (mut took, mut failed) = (Vec::new(), 0u32);
            while !over.load(Ordering::SeqCst) {
                let t = Instant::now();
                let r = reg
                    .http
                    .get(format!("{}/default/pub/src/contrib/PACKAGES", reg.base))
                    .send()
                    .await;
                let ok = matches!(&r, Ok(r) if r.status() == StatusCode::OK)
                    && r.unwrap().bytes().await.is_ok();
                failed += u32::from(!ok);
                took.push(ms(t.elapsed()));
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            (took, failed)
        }
    });
    // Spread over the pass by its own cursor, a fifth more than needed for
    // the last ones, which may come after it. Each is a source the pass
    // plans too, so there is an end to them.
    let publisher = tokio::spawn({
        let (reg, over, n) = (reg.clone(), over.clone(), shape.publications * 6 / 5);
        async move {
            let mut took = Vec::new();
            while took.len() < n && !over.load(Ordering::SeqCst) {
                if handled(&reg, &order).await * n < took.len() * order.len() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                let name = format!("during{:06}", took.len());
                let t = publication(&reg, &name).await;
                // Its builds, once they finish, are of two repositories.
                publish(&reg, "pub2", &name, "1.0", "").await;
                took.push((!over.load(Ordering::SeqCst), t.0, t.1));
            }
            took
        }
    });
    let finisher = tokio::spawn({
        let (reg, over, targets) = (reg.clone(), over.clone(), shape.targets);
        let minors = shape.minors;
        async move { finish_builds(&reg, targets, minors, &over).await }
    });
    let mut told = Instant::now();
    let took = loop {
        if pass_over(&reg, scope).await.is_some() {
            break ms(pass.elapsed());
        }
        assert!(
            pass.elapsed() < shape.give_up,
            "no pass in {:?}: {} builds",
            shape.give_up,
            planned(&reg).await
        );
        if told.elapsed() > Duration::from_secs(60) {
            told = Instant::now();
            let so_far = seen(kind::BUILD_SCOPE);
            let builds = planned(&reg).await;
            println!(
                "{:.0?}: {builds} builds planned; {}",
                pass.elapsed(),
                runs(&so_far)
            );
            report["pass"] = json!({
                "unfinished": true, "took_ms": ms(pass.elapsed()), "builds": builds,
                "runs": runs(&so_far),
            });
            save(&report);
            if std::env::var_os("REGISTRY_LOAD_STATEMENTS").is_some() {
                println!("{}", statements());
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    over.store(true, Ordering::SeqCst);
    let plans = seen(kind::BUILD_PLAN);
    let pass_runs = taken(kind::BUILD_SCOPE);
    let (reads, failed_reads) = reader.await.unwrap();
    let published = publisher.await.unwrap();
    let finished = finisher.await.unwrap();
    let during: Vec<&(bool, f64, f64)> = published.iter().filter(|p| p.0).collect();
    let planned = planned(&reg).await;
    assert_eq!(
        planned,
        i64::try_from(shape.packages * scope).unwrap(),
        "every source on every target and R minor"
    );
    let reg = Arc::into_inner(reg).expect("the tasks are over");
    let of_during =
        |f: fn(&(bool, f64, f64)) -> f64| stats(&during.iter().map(|p| f(p)).collect::<Vec<f64>>());
    report["pass"] = json!({
        "took_ms": took, "builds": planned, "runs": runs(&pass_runs),
        "over_an_hour": took > FULL_PASS_MS,
    });
    // Each finished build is published into both repositories that hold its
    // source, and what a publication plans is planned beside the pass.
    report["finished_builds"] = json!({
        "count": finished, "per_minute": finished as f64 / (took / 60_000.0),
        "repositories": 2, "plans": runs(&plans),
    });
    report["publication"]["during"] =
        json!({ "answered": of_during(|p| p.1), "published": of_during(|p| p.2) });
    report["reads"] = json!({ "during": stats(&reads), "failed": failed_reads });
    report["gates"]["longest_commit_ms"] =
        gate(max(pass_runs.iter().map(|r| r.1)), LONGEST_COMMIT_MS);
    report["gates"]["longest_run_ms"] =
        gate(max(pass_runs.iter().map(|r| r.0 + r.1)), LONGEST_RUN_MS);
    report["gates"]["failed_reads"] = gate(f64::from(failed_reads), 0.0);
    save(&report);

    // The same publications with no pass.
    let mut base = Vec::new();
    for i in 0..shape.publications {
        base.push(publication(&reg, &format!("after{i:06}")).await);
    }
    let answered = stats(&base.iter().map(|p| p.0).collect::<Vec<_>>());
    let decided = stats(&base.iter().map(|p| p.1).collect::<Vec<_>>());
    let usual = |v: &Value| v["p50_ms"].as_f64().unwrap();
    // What the pass added to a publication: over the usual one's time.
    let added = max(during
        .iter()
        .flat_map(|p| [p.1 - usual(&answered), p.2 - usual(&decided)]));
    report["publication"]["after"] = json!({ "answered": answered, "published": decided });
    report["gates"]["added_to_a_publication_ms"] = gate(added, ADDED_WAIT_MS);
    save(&report);

    // A publication that needs many packages: its plan asks for each of
    // their builds too, in parts, now that the pass queued them.
    taken("");
    let wide: Vec<String> = (0..shape.packages.min(WIDE)).map(name).collect();
    let wide_needs = format!("Imports: {}\n", wide.join(", "));
    publish(&reg, "big", "wide", "1.0", &wide_needs).await;
    let began = Instant::now();
    let own = "SELECT COUNT(*) FROM build_subjects WHERE package = 'wide'";
    let plan = loop {
        let plans = seen(kind::BUILD_PLAN).into_iter().filter(|p| p.2 > 0);
        if count(&reg, own).await == i64::try_from(scope).unwrap()
            && let Some(p) = plans.max_by_key(|p| p.2)
        {
            break p;
        }
        assert!(began.elapsed() < Duration::from_secs(120), "no plan of it");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let parts = seen(PLAN_PART);
    report["publication"]["of_a_wide_closure"] = json!({
        "builds": plan.2 + parts.iter().map(|p| p.2).sum::<u64>(),
        "commits": parts.len() + 1,
        "longest_commit_ms": max(parts.iter().map(|p| p.1).chain([plan.1])),
        "took_ms": plan.0 + plan.1,
    });
    save(&report);

    // One round of the scheduler's build sweeps on the store as it is once
    // most of it is built, with the coverage report's snapshot.
    let marked = settle_builds(&reg, &held).await;
    let files = tempfile::tempdir().unwrap();
    let (ranking, packages) = (files.path().join("r.csv"), files.path().join("PACKAGES"));
    let mut r =
        "# source: fixture (story 6.5 load)\n# date: 2026-12-01\npackage,count\n".to_owned();
    let mut p = String::new();
    let top = shape.packages.min(5_000);
    for i in 0..shape.packages {
        let deps: Vec<String> = imports(i, shape.packages).into_iter().map(name).collect();
        write!(p, "Package: {}\nVersion: 1.0\n", name(i)).unwrap();
        if !deps.is_empty() {
            writeln!(p, "Imports: {}", deps.join(", ")).unwrap();
        }
        p.push('\n');
        if i < top {
            writeln!(r, "{},{}", name(i), shape.packages - i).unwrap();
        }
    }
    std::fs::write(&ranking, r).unwrap();
    std::fs::write(&packages, p).unwrap();
    let swept = section(
        shape,
        &format!(
            "policy = [\"hosted\", \"on_demand\", \"sweep\"]\ndaily_cpu_hours = 1\n\
             coverage = {{ ranking = \"{}\", packages = \"{}\", top = {top} }}",
            ranking.display(),
            packages.display()
        ),
    );
    taken("");
    let walk = Instant::now();
    let reg = reg.restart(&text.replace(NONE, &swept)).await;
    // The walk goes on beside the scheduler's own first round.
    let day = utc_date(reg.state().clock.now());
    let key =
        registry_store::kinds::build_full_sweep_key(repo_id(&reg, "cran").await.parse().unwrap());
    let (walk_state, walk_ms) = loop {
        let j = reg
            .state()
            .store
            .job_by_key(kind::BUILD_FULL_SWEEP, &key)
            .await
            .unwrap();
        if let Some(s) = j.and_then(|j| SweepState::of(j.result.as_ref()))
            && s.complete
        {
            break (s, ms(walk.elapsed()));
        }
        if walk.elapsed() >= shape.walk_give_up {
            report["full_sweep_walk"] = json!({
                "unfinished": true, "took_ms": ms(walk.elapsed()),
                "runs": runs(&seen(kind::BUILD_FULL_SWEEP)),
            });
            save(&report);
            panic!("no walk of {day}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let walk_runs = taken(kind::BUILD_FULL_SWEEP);
    report["full_sweep_walk"] = json!({
        "took_ms": walk_ms, "looked": walk_state.looked, "queued": walk_state.queued,
        "left_out": walk_state.left_out, "runs": runs(&walk_runs),
    });
    save(&report);
    let state = reg.state();
    let profiled = std::env::var_os("REGISTRY_LOAD_STATEMENTS").is_some();
    statements();
    let t = Instant::now();
    registry_server::scheduler::apply_build_scope(&state).await;
    let scope_ms = ms(t.elapsed());
    let t = Instant::now();
    let (retried, _) = state.builds.retry_dead().await.unwrap();
    let retry_ms = ms(t.elapsed());
    let t = Instant::now();
    let metrics = state.builds.metrics().await.unwrap();
    let metrics_ms = ms(t.elapsed());
    if profiled {
        println!("build sweeps:\n{}", statements());
    }
    assert_eq!(retried, 0, "none is due");
    assert_eq!(metrics.len(), shape.targets);
    reg.stop().await;

    report["build_sweeps"] = json!({
        "store": marked, "enter_scope_ms": scope_ms, "retry_dead_ms": retry_ms,
        "metrics_ms": metrics_ms,
    });
    report["gates"]["build_sweeps_ms"] = gate(scope_ms + retry_ms + metrics_ms, BUILD_SWEEPS_MS);
    save(&report);
    report
}

/// How many packages the release gate (ruling F483) is judged on.
const FULL_SCALE: usize = 20_000;

/// Whether a run of so many packages can close the release gate.
fn release_gate(packages: usize) -> Value {
    let evidence = packages >= FULL_SCALE;
    let says = if evidence {
        format!("{packages} packages, the size it is judged on")
    } else {
        format!(
            "**No evidence for the release gate**: {packages} packages, and it is judged on {FULL_SCALE}"
        )
    };
    json!({ "evidence": evidence, "says": says })
}

/// Whether every gate was measured, and something was measured by each: the
/// largest of no runs is 0, which would meet them.
fn complete(r: &Value) -> Result<(), String> {
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let has = [
        (
            "five gates",
            r["gates"].as_object().is_some_and(|g| g.len() == 5),
        ),
        (
            "runs of the pass",
            n(&r["pass"]["runs"]["run"]["count"]) > 0,
        ),
        ("builds planned", n(&r["pass"]["builds"]) > 0),
        (
            "publications beside it",
            n(&r["publication"]["during"]["published"]["count"]) > 0,
        ),
        (
            "a plan of a wide closure",
            n(&r["publication"]["of_a_wide_closure"]["builds"]) > 0,
        ),
        ("builds finished", n(&r["finished_builds"]["count"]) > 0),
        ("reads beside it", n(&r["reads"]["during"]["count"]) > 0),
        (
            "builds queued by the walk",
            n(&r["full_sweep_walk"]["queued"]) > 0,
        ),
    ];
    let missing: Vec<&str> = has.iter().filter(|h| !h.1).map(|h| h.0).collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("not measured: {}", missing.join(", ")))
    }
}

fn closure_figures(packages: usize) -> Value {
    let c = closures(packages);
    json!({ "p50": quantile(&c, 0.5), "p95": quantile(&c, 0.95), "max": max(c.iter().copied()) })
}

/// The report as Markdown: the gates, then every figure.
fn markdown(r: &Value) -> String {
    let mut out = format!(
        "## `build.scope` pass and build sweeps, {}\n\nRunner: {}. Profile: {}. {} packages, {} targets, {} R minors: {} builds in {:.0} s. Settings: {}.\n\n{}.\n\n| Gate | Value | Limit | |\n|---|---|---|---|\n",
        r["backend"].as_str().unwrap(),
        r["runner"]
            .as_str()
            .unwrap_or("not the gate's: no evidence"),
        r["profile"].as_str().unwrap(),
        r["shape"]["packages"],
        r["shape"]["targets"],
        r["shape"]["r_minors"],
        r["pass"]["builds"],
        r["pass"]["took_ms"].as_f64().unwrap_or(0.0) / 1_000.0,
        r["settings"],
        r["release_gate"]["says"].as_str().unwrap(),
    );
    for (name, g) in r["gates"].as_object().unwrap() {
        writeln!(
            out,
            "| `{name}` | {:.0} | {:.0} | {} |",
            g["value"].as_f64().unwrap(),
            g["limit"].as_f64().unwrap(),
            if g["met"] == true {
                "met"
            } else {
                "**missed**"
            }
        )
        .unwrap();
    }
    write!(
        out,
        "\n```json\n{}\n```\n",
        serde_json::to_string_pretty(r).unwrap()
    )
    .unwrap();
    out
}

async fn full_scale(b: Backend, name: &str) {
    let of = |k: &str, d: usize| {
        std::env::var(k).map_or(d, |v| v.parse().unwrap_or_else(|_| panic!("{k}: {v}")))
    };
    let shape = Shape {
        // For a try on another machine; the gate's shape is the default.
        packages: of("REGISTRY_LOAD_PACKAGES", FULL_SCALE),
        targets: SUPPORTED.len(),
        minors: MINORS.len(),
        publications: 100,
        // Within the job's 355 min, the build and the rest included.
        give_up: Duration::from_secs(4 * 3_600),
        walk_give_up: Duration::from_secs(3_600),
    };
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join(format!("load-build-scope-{name}"));
    let save = |r: &Value| {
        let text = serde_json::to_string_pretty(r).unwrap();
        std::fs::write(file.with_extension("json"), text).unwrap();
        std::fs::write(file.with_extension("md"), markdown(r)).unwrap();
    };
    let r = measure(b, &shape, &save).await;
    println!("{}", markdown(&r));
    complete(&r).unwrap();
    let count = &r["publication"]["during"]["published"]["count"];
    assert!(
        count.as_u64().unwrap() >= 100 || shape.packages < FULL_SCALE,
        "at least 100 publications while the pass ran: {count}"
    );
    let missed: Vec<&String> = r["gates"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, g)| g["met"] != true)
        .map(|(k, _)| k)
        .collect();
    if std::env::var("REGISTRY_LOAD_RUNNER").is_ok() {
        assert!(missed.is_empty(), "gates missed: {missed:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "minutes to hours: .github/workflows/load-build-scope.yml"]
async fn full_scale_sqlite() {
    full_scale(Backend::Sqlite, "sqlite").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "minutes to hours: .github/workflows/load-build-scope.yml"]
async fn full_scale_postgres() {
    assert!(
        backends().contains(&Backend::Postgres),
        "REGISTRY_TEST_POSTGRES_URL names no server"
    );
    full_scale(Backend::Postgres, "postgres").await;
}

/// The harness on a store of a few packages: the pass plans every source
/// on every target and R minor, the publications and reads run beside it,
/// and every figure of the report is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_small_pass_is_measured_whole() {
    for b in backends() {
        let shape = Shape {
            packages: 40,
            targets: 2,
            minors: 2,
            publications: 5,
            give_up: Duration::from_secs(300),
            walk_give_up: Duration::from_secs(300),
        };
        // Each figure is written once it is measured.
        let saved = Mutex::new(Vec::new());
        let save = |r: &Value| saved.lock().unwrap().push(r.clone());
        let r = measure(b, &shape, &save).await;
        let saved = saved.into_inner().unwrap();
        assert_eq!(saved.last(), Some(&r));
        let first = saved
            .iter()
            .find(|r| r["gates"]["longest_commit_ms"].is_object());
        let first = first.expect("the pass's figures");
        assert!(first["build_sweeps"].is_null() && first["full_sweep_walk"].is_null());
        assert!(markdown(first).contains("longest_commit_ms"));
        assert!(complete(first).is_err());
        complete(&r).unwrap();
        assert_eq!(r["pass"]["builds"], 160, "{r:#}");
        let defaults = Config::default();
        let s = &r["settings"];
        assert_eq!(s["scheduler_tick_ms"], ms(defaults.scheduler.tick.0));
        assert_eq!(s["build_sweeps_every_ms"], 60_000.0);
        assert_eq!(
            s["jobs_poll_interval_ms"],
            ms(defaults.jobs.poll_interval.0)
        );
        assert_eq!(s["jobs_lease_ttl_ms"], ms(defaults.jobs.lease_ttl.0));
        // Ten sources a run, whatever they queue.
        assert!(
            r["pass"]["runs"]["run"]["count"].as_u64().unwrap() >= 4,
            "{r:#}"
        );
        assert_eq!(r["reads"]["failed"], 0, "{r:#}");
        assert!(r["reads"]["during"]["count"].as_u64().unwrap() > 0);
        assert_eq!(r["publication"]["after"]["published"]["count"], 5);
        assert_eq!(r["build_sweeps"]["store"]["built"], 155, "{r:#}");
        assert_eq!(r["full_sweep_walk"]["looked"], 40, "{r:#}");
        for (k, g) in r["gates"].as_object().unwrap() {
            assert!(g["value"].is_number() && g["limit"].is_number(), "{k}");
        }
        assert_eq!(r["release_gate"]["evidence"], false);
        assert!(markdown(&r).contains("**No evidence for the release gate**: 40 packages"));
        let full = release_gate(FULL_SCALE);
        assert_eq!(full["evidence"], true);
        assert!(!full["says"].as_str().unwrap().contains("No evidence"));
        assert!(markdown(&r).contains("no evidence") || r["runner"].is_string());
    }
}

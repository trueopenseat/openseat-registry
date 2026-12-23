//! The load suite v1 (R13; story 1.2 crit 10; julia: story 9.2 crit 5): first fetches of
//! never-seen files through a proxy, concurrently, per run file in
//! `conformance/load/`; reports first-fetch p95 per repository type and
//! outcome to `<CARGO_TARGET_TMPDIR>/conformance/load-report.json`, from
//! the client's clock (`p95_ms`, nearest rank) and from the server's
//! `registry.first_fetch.duration` histogram (`server_p95_ms`, the upper
//! bound of the bucket holding the 95th percentile). Its own test binary:
//! it installs the process-wide meter provider.

#![cfg(feature = "test-fixtures")]

mod common;

use common::cran_upstream::CranUpstream;
use common::upstream::StubUpstream;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const CRAN_SRC: &str = "application/vnd.openseat.cran.source";

/// A fixture OSV database with one CRAN advisory (an empty one pauses the
/// adapter), as cran.rs writes it.
fn osv_db(dir: &std::path::Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("MAL-2030-0001.json"),
        serde_json::to_vec(&json!({
            "id": "MAL-2030-0001",
            "summary": "Malicious code in evilr",
            "affected": [{ "package": { "ecosystem": "CRAN", "name": "evilr" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }]
        }))
        .unwrap(),
    )
    .unwrap();
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoadFile {
    repo_type: String,
    runs: Vec<LoadRun>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoadRun {
    name: String,
    files: usize,
    concurrency: usize,
    hold: String,
    scan_delay: String,
    /// Per file, cycling (pypi runs): overrides `scan_delay`.
    #[serde(default)]
    scan_delays: Vec<String>,
    /// On a 503, wait out Retry-After and ask again until served.
    #[serde(default)]
    retry: bool,
}

fn dur(text: &str) -> Duration {
    registry_types::time::parse_duration(text).unwrap()
}

/// The p95 of some durations (nearest rank), in ms.
fn p95(mut ms: Vec<u64>) -> u64 {
    ms.sort_unstable();
    let rank = (ms.len() * 95).div_ceil(100).max(1);
    ms[rank - 1]
}

/// One server histogram data point: its count and its bucket counts over
/// the upper bounds (seconds; the last bucket has none).
#[derive(Clone, Debug, Default)]
struct ServerHist {
    count: u64,
    bounds: Vec<f64>,
    buckets: Vec<u64>,
}

impl ServerHist {
    /// The p95 the buckets allow (nearest rank), in ms: the upper bound of
    /// the bucket holding the 95th-percentile sample, so never below the
    /// true p95. `None` when that bucket has no upper bound.
    fn p95_ms(&self) -> Option<u64> {
        if self.count == 0 {
            return None;
        }
        let rank = (self.count * 95).div_ceil(100).max(1);
        let mut seen = 0;
        for (i, n) in self.buckets.iter().enumerate() {
            seen += n;
            if seen >= rank {
                return self.bounds.get(i).map(|b| (b * 1000.0).round() as u64);
            }
        }
        None
    }
}

/// The server's first-fetch histogram: (repo_type, outcome) → its latest
/// data point.
fn server_hists(exporter: &InMemoryMetricExporter) -> BTreeMap<(String, String), ServerHist> {
    let mut out = BTreeMap::new();
    for rm in exporter.get_finished_metrics().unwrap() {
        for sm in rm.scope_metrics() {
            for m in sm.metrics() {
                if m.name() != openseat_telemetry::names::FIRST_FETCH_DURATION {
                    continue;
                }
                if let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data() {
                    for p in h.data_points() {
                        let a: BTreeMap<String, String> = p
                            .attributes()
                            .map(|kv| (kv.key.to_string(), kv.value.to_string()))
                            .collect();
                        let key = (
                            a.get("repo_type").cloned().unwrap_or_default(),
                            a.get("outcome").cloned().unwrap_or_default(),
                        );
                        // Cumulative temporality: keep the latest point.
                        out.insert(
                            key,
                            ServerHist {
                                count: p.count(),
                                bounds: p.bounds().collect(),
                                buckets: p.bucket_counts().collect(),
                            },
                        );
                    }
                }
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn load_suite_reports_first_fetch_p95_per_type_and_outcome() {
    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
        .with_reader(PeriodicReader::builder(exporter.clone()).build())
        .build();
    opentelemetry::global::set_meter_provider(provider.clone());

    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/load");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    paths.sort();
    assert!(!paths.is_empty());
    let types = registry_server::app::type_registry();
    // (repo_type, outcome) → client-side durations in ms.
    let mut samples: BTreeMap<(String, String), Vec<u64>> = BTreeMap::new();
    let mut runs = Vec::new();
    for path in paths {
        let file: LoadFile = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        if types.get(&file.repo_type).is_none() {
            continue;
        }
        if matches!(file.repo_type.as_str(), "pypi" | "npm" | "julia") {
            runs.extend(native_runs(&file, &mut samples).await);
            continue;
        }
        let cran = file.repo_type == "cran";
        let up = StubUpstream::start().await;
        let cran_up = CranUpstream::start().await;
        let reg = if cran {
            // Story 5.1 crit 3 and 7 (review F30): the OSV adapter, required
            // and embedded, scans R source packages, as cran.rs runs it.
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("osv-db");
            osv_db(&db);
            let text = common::config_text_timed(
                common::Backend::Sqlite,
                dir.path(),
                &format!(
                    "[scanners.osv]\nrequired = true\nmedia_types = [\"{CRAN_SRC}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\n",
                    db.display()
                ),
                &format!("{}\n[first_fetch]\nretry_after = \"1s\"\n", common::TIMINGS),
            )
            .await;
            Arc::new(common::start_text(common::Backend::Sqlite, dir, &text).await)
        } else {
            Arc::new(
                common::start_external(
                    common::Backend::Sqlite,
                    "[first_fetch]\nretry_after = \"1s\"\n",
                )
                .await,
            )
        };
        let _adapter = (!cran).then(|| reg.spawn_adapter());
        for (i, run) in file.runs.iter().enumerate() {
            let repo = format!("load-{i}");
            let delay = u64::try_from(dur(&run.scan_delay).as_millis()).unwrap();
            if cran {
                // Upstream before the proxy exists: its create-time sync
                // lists them (a per-package read never reads the index).
                for f in 0..run.files {
                    cran_up.add_package(&format!("l{i}f{f}"), "1.0", "");
                }
                let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
                assert!(r.status.is_success() || r.status.as_u16() == 409);
                let r = reg
                    .post(
                        "/api/v1/orgs/default/repos",
                        json!({ "name": repo, "kind": "proxy", "repo_type": "cran",
                                "config": { "upstream": { "url": cran_up.url },
                                            "first_fetch": { "hold": run.hold } } }),
                    )
                    .await;
                assert_eq!(r.status.as_u16(), 201, "{}", r.json());
                // The embedded OSV adapter scans as fast as it can: no
                // scripted delay (the run's `scan_delay` must be 0s).
                assert_eq!(delay, 0, "{}: cran runs scan with OSV", run.name);
            } else {
                reg.proxy(
                    &repo,
                    &up.url,
                    json!({ "first_fetch": { "hold": run.hold } }),
                )
                .await;
                for f in 0..run.files {
                    up.add_stub(&format!("l{i}f{f}"), "1.0", None, delay);
                }
            }
            let sem = Arc::new(tokio::sync::Semaphore::new(run.concurrency.max(1)));
            let started = Instant::now();
            let tasks: Vec<_> = (0..run.files)
                .map(|f| {
                    let (reg, sem, repo) = (reg.clone(), sem.clone(), repo.clone());
                    tokio::spawn(async move {
                        let _p = sem.acquire_owned().await.unwrap();
                        let name = format!("l{i}f{f}");
                        let path = if cran {
                            format!("/default/{repo}/src/contrib/{name}_1.0.tar.gz")
                        } else {
                            format!("/default/{repo}/files/{name}/1.0/{name}-1.0.tar.gz")
                        };
                        let t0 = Instant::now();
                        let r = reg.get(&path).await;
                        let outcome = match r.status.as_u16() {
                            200 => "served",
                            503 => "pending_503",
                            other => {
                                panic!("unexpected {other}: {}", String::from_utf8_lossy(&r.body))
                            }
                        };
                        (outcome, u64::try_from(t0.elapsed().as_millis()).unwrap())
                    })
                })
                .collect();
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for t in tasks {
                let (outcome, ms) = t.await.unwrap();
                *counts.entry(outcome).or_default() += 1;
                samples
                    .entry((file.repo_type.clone(), outcome.to_owned()))
                    .or_default()
                    .push(ms);
            }
            // A run whose scans end within the hold serves every file, none
            // answered 503 (story 5.1 crit 7: installs succeed).
            if run.name == "first-fetch-within-hold" {
                assert_eq!(
                    counts.get("served").copied().unwrap_or(0),
                    run.files,
                    "{} {}: {counts:?}",
                    file.repo_type,
                    run.name
                );
            }
            runs.push(json!({
                "repo_type": file.repo_type,
                "run": run.name,
                "files": run.files,
                "concurrency": run.concurrency,
                "hold": run.hold,
                "scan_delay": run.scan_delay,
                "outcomes": counts,
                "wall_ms": u64::try_from(started.elapsed().as_millis()).unwrap(),
            }));
        }
        if cran {
            // The OSV adapter decided them (review F30), not a stub.
            let d = reg
                .files("load-0", "l0f0")
                .await
                .into_iter()
                .find(|d| d["state"] == "published")
                .expect("l0f0 published");
            let d = reg.decision(d["id"].as_str().unwrap()).await;
            let adapters: Vec<&str> = d["verdicts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["adapter"].as_str())
                .collect();
            assert_eq!(adapters, ["osv"], "{d}");
        }
        let reg = Arc::try_unwrap(reg).ok().unwrap();
        reg.stop().await;
        up.stop();
        cran_up.stop();
    }
    provider.force_flush().unwrap();
    let server = server_hists(&exporter);
    let mut p95s = Vec::new();
    for ((t, outcome), ms) in &samples {
        let n = ms.len();
        p95s.push(json!({
            "repo_type": t,
            "outcome": outcome,
            "samples": n,
            "p95_ms": p95(ms.clone()),
            "server_samples": server.get(&(t.clone(), outcome.clone())).map_or(0, |h| h.count),
            "server_p95_ms": server.get(&(t.clone(), outcome.clone())).and_then(ServerHist::p95_ms),
        }));
    }
    let doc = json!({ "first_fetch_p95": p95s, "runs": runs });
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("load-report.json"),
        serde_json::to_vec_pretty(&doc).unwrap(),
    )
    .unwrap();
    eprintln!(
        "load suite: {}",
        serde_json::to_string_pretty(&doc["first_fetch_p95"]).unwrap()
    );

    for t in ["stub", "cran"] {
        check_type(&p95s, t);
    }
    // E07 story 7.1 crit 7 (OKR-6): PyPI first fetches served within the
    // 12 s hold, p95 at most 12 s by either clock.
    let pypi = p95s
        .iter()
        .find(|r| r["repo_type"] == "pypi" && r["outcome"] == "served")
        .cloned()
        .unwrap_or_else(|| panic!("no pypi served samples: {p95s:?}"));
    assert!(pypi["p95_ms"].as_u64().unwrap() <= 12_000, "{pypi}");
    assert!(pypi["server_samples"].as_u64().unwrap() >= pypi["samples"].as_u64().unwrap());
    assert!(
        pypi["server_p95_ms"].as_u64().expect("a bounded bucket") <= 12_000,
        "{pypi}"
    );
    assert!(
        p95s.iter()
            .any(|r| r["repo_type"] == "pypi" && r["outcome"] == "pending_503"),
        "{p95s:?}"
    );
    // E08 story 8.1 crit 6 (OKR-6): npm first fetches served within the
    // 30 s hold, p95 at most 30 s by either clock, and the past-hold run
    // answered 503.
    let npm = p95s
        .iter()
        .find(|r| r["repo_type"] == "npm" && r["outcome"] == "served")
        .cloned()
        .unwrap_or_else(|| panic!("no npm served samples: {p95s:?}"));
    assert!(npm["p95_ms"].as_u64().unwrap() <= 30_000, "{npm}");
    assert!(npm["server_samples"].as_u64().unwrap() >= npm["samples"].as_u64().unwrap());
    assert!(
        npm["server_p95_ms"].as_u64().expect("a bounded bucket") <= 30_000,
        "{npm}"
    );
    assert!(
        p95s.iter()
            .any(|r| r["repo_type"] == "npm" && r["outcome"] == "pending_503"),
        "{p95s:?}"
    );
    // E09 story 9.2 crit 5 (OKR-6): Julia first fetches served within the
    // 30 s hold, `registry.first_fetch.duration{repo_type="julia"}` p95 at
    // most 30 s by either clock, and the past-hold run answered 503.
    let julia = p95s
        .iter()
        .find(|r| r["repo_type"] == "julia" && r["outcome"] == "served")
        .cloned()
        .unwrap_or_else(|| panic!("no julia served samples: {p95s:?}"));
    assert!(julia["p95_ms"].as_u64().unwrap() <= 30_000, "{julia}");
    assert!(julia["server_samples"].as_u64().unwrap() >= julia["samples"].as_u64().unwrap());
    assert!(
        julia["server_p95_ms"].as_u64().expect("a bounded bucket") <= 30_000,
        "{julia}"
    );
    assert!(
        p95s.iter()
            .any(|r| r["repo_type"] == "julia" && r["outcome"] == "pending_503"),
        "{p95s:?}"
    );
}

/// Both outcomes measured for `t`, by the client and by the server; a
/// first fetch served within its hold took less than the 30 s hold (story
/// 5.1 crit 7: `cran` installs succeed at or under 30 s).
fn check_type(p95s: &[Value], t: &str) {
    let row = |outcome: &str| -> Value {
        p95s.iter()
            .find(|r| r["repo_type"] == t && r["outcome"] == outcome)
            .cloned()
            .unwrap_or_else(|| panic!("no {t} {outcome} samples: {p95s:?}"))
    };
    let served = row("served");
    let pending = row("pending_503");
    assert!(served["server_samples"].as_u64().unwrap() >= served["samples"].as_u64().unwrap());
    assert!(pending["server_samples"].as_u64().unwrap() >= pending["samples"].as_u64().unwrap());
    // Within its hold, a served first fetch takes far less than the 30 s
    // hold, by either clock (OKR-6 Good: 10 s; stub scans take 200 ms,
    // cran's OSV scans what OSV takes), so a slower path fails the check;
    // the server's bucket bound is never below its samples.
    assert!(served["p95_ms"].as_u64().unwrap() < 10_000, "{served}");
    let server_p95 = served["server_p95_ms"].as_u64().expect("a bounded bucket");
    assert!(server_p95 <= 10_000, "{served}");
    assert!(pending["server_p95_ms"].as_u64().is_some(), "{pending}");
}

/// The upstream of a native type's runs.
enum NativeUp {
    Pypi(common::pypi::FakePypi),
    Npm(common::npm::FakeNpm),
    /// Story 9.2: a Pkg server serving a General-shaped registry.
    Julia(common::julia_upstream::FakePkgServer),
}

impl NativeUp {
    async fn start(repo_type: &str) -> Self {
        match repo_type {
            "pypi" => NativeUp::Pypi(common::pypi::FakePypi::start().await),
            "julia" => NativeUp::Julia(common::julia_upstream::FakePkgServer::start().await),
            _ => NativeUp::Npm(common::npm::FakeNpm::start().await),
        }
    }

    fn url(&self) -> &str {
        match self {
            NativeUp::Pypi(u) => &u.url,
            NativeUp::Npm(u) => &u.url,
            NativeUp::Julia(u) => &u.url,
        }
    }

    /// Publishes `name` 1.0 upstream; the path of its file in `/default/load`.
    fn add(&self, name: &str) -> String {
        match self {
            NativeUp::Pypi(u) => {
                let d = registry_eco_pypi::fixture::Dist::new(name, "1.0");
                u.add(&d);
                format!("/default/load/files/{}/1.0/{}", d.name, d.wheel_name())
            }
            NativeUp::Npm(u) => {
                let p = registry_eco_npm::fixture::Pkg::new(name, "1.0.0");
                u.add(&p);
                common::npm::tarball_path("load", &p)
            }
            NativeUp::Julia(u) => {
                let uuid = registry_eco_julia::name::uuid_v5(
                    "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
                    &format!("load/{name}"),
                );
                let p = registry_eco_julia::fixture::Pkg::new(name, &uuid, "1.0.0");
                let tree = u.add(&p);
                format!("/default/load/package/{uuid}/{tree}")
            }
        }
    }

    fn stop(&self) {
        match self {
            NativeUp::Pypi(u) => u.stop(),
            NativeUp::Npm(u) => u.stop(),
            NativeUp::Julia(u) => u.stop(),
        }
    }
}

/// The runs of a native type's file (`pypi` E07 story 7.1, `npm` E08
/// story 8.1): each on a registry of its own over an upstream shaped as
/// the ecosystem's, its scanner answering after the run's delay.
async fn native_runs(
    file: &LoadFile,
    samples: &mut BTreeMap<(String, String), Vec<u64>>,
) -> Vec<Value> {
    let mut out = Vec::new();
    for (i, run) in file.runs.iter().enumerate() {
        let up = NativeUp::start(&file.repo_type).await;
        let fast = "[first_fetch]\nretry_after = \"1s\"\n";
        let (reg, _) = match file.repo_type.as_str() {
            "pypi" => common::pypi::start(common::Backend::Sqlite, false, fast).await,
            "julia" => {
                let dir = tempfile::tempdir().unwrap();
                let text = format!(
                    "{}\n{fast}",
                    common::config_text_with(
                        common::Backend::Sqlite,
                        dir.path(),
                        &common::julia::scanner()
                    )
                    .await
                );
                (
                    common::start_text(common::Backend::Sqlite, dir, &text).await,
                    None,
                )
            }
            _ => common::npm::start(common::Backend::Sqlite, false, fast).await,
        };
        let reg = Arc::new(reg);
        let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
            &reg.base, &reg.token,
        ));
        let names: Vec<String> = (0..run.files).map(|f| format!("l{i}f{f}")).collect();
        let delays: BTreeMap<String, Duration> = if run.scan_delays.is_empty() {
            Default::default()
        } else {
            names
                .iter()
                .enumerate()
                .map(|(f, n)| (n.clone(), dur(&run.scan_delays[f % run.scan_delays.len()])))
                .collect()
        };
        // An adapter scans one file at a time: a run whose scans are long
        // gets one per concurrent request, as a scanner fleet would.
        let fleet = if run.scan_delays.is_empty() {
            1
        } else {
            run.concurrency.max(1)
        };
        let (stop, rx) = tokio::sync::watch::channel(false);
        for k in 0..fleet {
            let instance = format!("load-{}-{k}", file.repo_type);
            let adapter =
                registry_testkit::StubAdapter::new(client.clone(), "stub", "1", &instance)
                    .leasing(if fleet > 1 { 1 } else { 4 })
                    .scripted(registry_testkit::Script {
                        delay: Some(dur(&run.scan_delay)),
                        delays: delays.clone(),
                        ..Default::default()
                    });
            tokio::spawn(adapter.run(rx.clone()));
        }
        let config =
            json!({ "upstream": { "url": up.url() }, "first_fetch": { "hold": run.hold } });
        let paths: Vec<String> = match file.repo_type.as_str() {
            "pypi" => {
                common::pypi::repo(&reg, "load", "proxy", "public", config).await;
                names.iter().map(|n| up.add(n)).collect()
            }
            "julia" => {
                // Story 9.2: a Pkg server's registry is read whole, so the
                // packages are there before the proxy's first sync, and
                // the run starts once its registry lists them all.
                let paths: Vec<String> = names.iter().map(|n| up.add(n)).collect();
                common::julia::proxy(&reg, "load", up.url(), config).await;
                let n = names.len();
                common::julia::wait_registries(&reg, "/default/load", |r| {
                    r.len() == 1
                        && r[0]
                            .files
                            .keys()
                            .filter(|k| k.ends_with("Versions.toml"))
                            .count()
                            == n
                })
                .await;
                paths
            }
            _ => {
                common::npm::repo(&reg, "load", "proxy", "public", config).await;
                names.iter().map(|n| up.add(n)).collect()
            }
        };
        let sem = Arc::new(tokio::sync::Semaphore::new(run.concurrency.max(1)));
        let started = Instant::now();
        let retry = run.retry;
        let tasks: Vec<_> = paths
            .into_iter()
            .map(|path| {
                let (reg, sem) = (reg.clone(), sem.clone());
                tokio::spawn(async move {
                    let _p = sem.acquire_owned().await.unwrap();
                    let t0 = Instant::now();
                    let ms = |t: Instant| u64::try_from(t.elapsed().as_millis()).unwrap();
                    let r = reg.get(&path).await;
                    let mut out = vec![match r.status.as_u16() {
                        200 => ("served", ms(t0)),
                        503 => ("pending_503", ms(t0)),
                        other => panic!("unexpected {other}: {}", String::from_utf8_lossy(&r.body)),
                    }];
                    let mut r = r;
                    while retry && r.status.as_u16() == 503 {
                        let wait: u64 = r
                            .header("retry-after")
                            .and_then(|v| v.parse().ok())
                            .unwrap();
                        tokio::time::sleep(Duration::from_secs(wait)).await;
                        r = reg.get(&path).await;
                        assert!(
                            matches!(r.status.as_u16(), 200 | 503),
                            "retry: {}",
                            r.status
                        );
                        if r.status.as_u16() == 200 {
                            out.push(("served_after_retry", ms(t0)));
                        }
                        assert!(t0.elapsed() < Duration::from_secs(60), "never served");
                    }
                    out
                })
            })
            .collect();
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut this_run: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
        for t in tasks {
            for (outcome, ms) in t.await.unwrap() {
                *counts.entry(outcome).or_default() += 1;
                this_run.entry(outcome).or_default().push(ms);
                samples
                    .entry((file.repo_type.clone(), outcome.to_owned()))
                    .or_default()
                    .push(ms);
            }
        }
        if run.scan_delays.is_empty() && dur(&run.hold) > dur(&run.scan_delay) {
            // Code review 8.1 (G2): a run whose scans all end inside the
            // hold serves every file there, none past it, and each within
            // a bound the code can miss (its scan, plus 10 s of queueing),
            // not only the hold it is cut off at.
            assert_eq!(
                counts.get("served").copied(),
                Some(run.files),
                "{} {}: {counts:?}",
                file.repo_type,
                run.name
            );
            assert!(!counts.contains_key("pending_503"), "{counts:?}");
            let bound = u64::try_from(dur(&run.scan_delay).as_millis()).unwrap() + 10_000;
            assert!(
                this_run["served"].iter().all(|ms| *ms <= bound),
                "{} {}: served past {bound} ms: {this_run:?}",
                file.repo_type,
                run.name
            );
        }
        if !run.scan_delays.is_empty() {
            // The gate's own check on the run built to fail it: a scan
            // under the hold is served within it, one over it gets its 503
            // at the hold (not before, not long after), and the retry is
            // served once the scan is done.
            let hold = u64::try_from(dur(&run.hold).as_millis()).unwrap();
            let longest = run
                .scan_delays
                .iter()
                .map(|d| u64::try_from(dur(d).as_millis()).unwrap())
                .max()
                .unwrap();
            let served = this_run.get("served").cloned().unwrap_or_default();
            let pending = this_run.get("pending_503").cloned().unwrap_or_default();
            let retried = this_run
                .get("served_after_retry")
                .cloned()
                .unwrap_or_default();
            assert!(!served.is_empty() && !pending.is_empty(), "{this_run:?}");
            assert!(
                served.iter().all(|ms| *ms <= hold),
                "served past the hold: {this_run:?}"
            );
            assert!(
                pending
                    .iter()
                    .all(|ms| *ms + 250 >= hold && *ms <= hold + 1_000),
                "503 not at the hold: {this_run:?}"
            );
            assert_eq!(retried.len(), pending.len(), "{this_run:?}");
            assert!(
                retried.iter().all(|ms| *ms <= longest + 3_000),
                "{this_run:?}"
            );
        }
        out.push(json!({
            "repo_type": file.repo_type,
            "run": run.name,
            "files": run.files,
            "concurrency": run.concurrency,
            "hold": run.hold,
            "scan_delay": run.scan_delay,
            "scan_delays": run.scan_delays,
            "outcomes": counts,
            "wall_ms": u64::try_from(started.elapsed().as_millis()).unwrap(),
        }));
        let _ = stop.send(true);
        let reg = Arc::try_unwrap(reg).ok().unwrap();
        reg.stop().await;
        up.stop();
    }
    out
}

#[test]
fn the_server_p95_is_the_bound_of_its_bucket() {
    let h = ServerHist {
        count: 20,
        bounds: vec![0.1, 1.0, 5.0],
        buckets: vec![10, 8, 2, 0],
    };
    assert_eq!(h.p95_ms(), Some(5000), "rank 19 lies in (1, 5]");
    let h = ServerHist {
        count: 100,
        bounds: vec![0.1, 1.0],
        buckets: vec![96, 4, 0],
    };
    assert_eq!(h.p95_ms(), Some(100));
    let open = ServerHist {
        count: 1,
        bounds: vec![0.1],
        buckets: vec![0, 1],
    };
    assert_eq!(open.p95_ms(), None);
    assert_eq!(ServerHist::default().p95_ms(), None);
}

#[test]
fn p95_is_the_nearest_rank() {
    assert_eq!(p95((1..=100).collect()), 95);
    assert_eq!(p95(vec![7]), 7);
    assert_eq!(p95((1..=20).collect()), 19);
}

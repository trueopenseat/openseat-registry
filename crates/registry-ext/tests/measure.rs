//! The kit's timing mode (spike 4.1 timing run; story 4.3 crit 5; epic
//! R8): each function of the Starlark stub against the native stub through
//! the `RepoType` trait, p50 and p99 per scale, with the Starlark ticks and
//! peak heap that size the limits, and a `render_p99` summary (Starlark,
//! native and their ratio per render and scale) against the trigger
//! "within 2× native at p99". It reports and asserts no time: results
//! depend on the runner. CI's `extension-kit` job runs it on the reference
//! runner, checks the summary is complete and uploads the report as a
//! workflow artefact of that run (release.yml runs the workflow on each
//! release candidate); the report names the commit, toolchain and CPU.
//! Ignored by default (it is a measurement, not a check); run it in
//! release:
//!
//! `cargo test -p registry-ext --release --test measure -- --ignored --nocapture`
//!
//! It writes `target/tmp/conformance/ext-measure.json`.

use registry_ext::{ExtLimits, StarlarkType, kit};
use registry_repo::types::*;
use registry_testkit::StubType;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn kit_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/extension-kit/stub")
}

fn pct(sorted: &[Duration], p: f64) -> f64 {
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i].as_secs_f64() * 1e3
}

fn time(runs: usize, mut f: impl FnMut()) -> (f64, f64) {
    f(); // warm
    let mut d: Vec<Duration> = (0..runs)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed()
        })
        .collect();
    d.sort();
    (pct(&d, 0.5), pct(&d, 0.99))
}

fn files(n: usize) -> Vec<MemberFileView> {
    (0..n)
        .map(|i| MemberFileView {
            version: format!("1.{i}"),
            filename: format!("demo-1.{i}.tar.gz"),
            digest: Some(registry_types::Digest::from_bytes([(i % 251) as u8; 32])),
            size: 1000,
            yanked: i % 7 == 0,
            facts: json!({ "extra": { "verdict": "clean" } }),
            uploaded_at: None,
            yank_reason: None,
            yanked_at: None,
            provenance: false,
            tags: Vec::new(),
            deprecated: None,
        })
        .collect()
}

#[test]
#[ignore = "measurement; run in release with --ignored"]
fn starlark_against_native() {
    let text = std::fs::read_to_string(kit_dir().join("stub.star")).unwrap();
    // Wide limits: this run measures, it does not enforce.
    let wide = {
        let mut l = ExtLimits::default();
        for f in [
            &mut l.validate,
            &mut l.facts,
            &mut l.render_package,
            &mut l.render_root,
        ] {
            f.ticks = u64::MAX / 2;
            f.heap = u64::MAX / 2;
            f.wall = Duration::from_secs(60);
            f.result_nodes = usize::MAX / 2;
            f.result_text = usize::MAX / 2;
        }
        l
    };
    let star = StarlarkType::load("stub.star", &text, wide).unwrap();
    let native = StubType::new();
    let ctx = RenderCtx {
        base_path: "/default/stubs".into(),
        public_url: "http://registry.test".into(),
        repo_id: String::new(),
        params: Default::default(),
        upstream_index: None,
    };
    let mut rows = Vec::new();
    let mut row =
        |what: &str, scale: usize, runs: usize, n: (f64, f64), s: (f64, f64), usage: Value| {
            let r = json!({
                "function": what, "scale": scale, "runs": runs,
                "native_ms": { "p50": n.0, "p99": n.1 },
                "starlark_ms": { "p50": s.0, "p99": s.1 },
                "p99_ratio": s.1 / n.1.max(1e-6),
                "starlark_usage": usage,
            });
            println!("{r}");
            rows.push(r);
        };

    // validate (+ facts, which the Starlark type runs inside validate).
    let up = UploadInput {
        package: "demo".into(),
        version: "1.0".into(),
        filename: "demo-1.0.tar.gz".into(),
        size: 0,
        source: Default::default(),
        upstream_meta: None,
    };
    for members in [2usize, 500] {
        let mut entries: Vec<(String, Vec<u8>)> = vec![(
            "STUB.toml".into(),
            b"name = \"demo\"\nversion = \"1.0\"\nverdict = \"findings\"\n".to_vec(),
        )];
        for i in 1..members {
            entries.push((format!("src/file{i}.R"), vec![b'x'; 2048]));
        }
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        let bytes = ArchiveReader::from_bytes(kit::tar_gz(&refs));
        let runs = 300;
        let n = time(runs, || {
            let a = native.validate(&up, &bytes).unwrap();
            native.facts(&a, &bytes).unwrap();
        });
        let s = time(runs, || {
            let a = star.validate(&up, &bytes).unwrap();
            star.facts(&a, &bytes).unwrap();
        });
        let uv = star.call("validate", vec![json!({"package": "demo", "version": "1.0", "filename": "demo-1.0.tar.gz", "size": 0})], Some(&bytes)).usage;
        let a = json!({"package": "demo", "version": "1.0", "filename": "demo-1.0.tar.gz", "media_type": "application/vnd.openseat.stub.archive", "purl": "pkg:generic/demo@1.0"});
        let uf = star.call("facts", vec![a], Some(&bytes)).usage;
        row(
            "validate+facts",
            members,
            runs,
            n,
            s,
            json!({
                "validate": {"ticks": uv.ticks, "peak_heap": uv.peak_heap, "charged": uv.charged},
                "facts": {"ticks": uf.ticks, "peak_heap": uf.peak_heap, "charged": uf.charged},
            }),
        );
    }

    for count in [10usize, 1000, 10_000] {
        let fs = files(count);
        let runs = if count >= 10_000 { 30 } else { 200 };
        let a = native.render_package(&ctx, "demo", &fs).unwrap();
        let b = star.render_package(&ctx, "demo", &fs).unwrap();
        assert_eq!(a, b, "render_package({count}) differs");
        let n = time(runs, || {
            native.render_package(&ctx, "demo", &fs).unwrap();
        });
        let s = time(runs, || {
            star.render_package(&ctx, "demo", &fs).unwrap();
        });
        let fj: Vec<Value> = fs.iter().map(|f| json!({"version": f.version, "filename": f.filename, "sha256": f.digest.map(|d| d.hex()), "size": f.size, "yanked": f.yanked, "facts": f.facts})).collect();
        let u = star
            .call(
                "render_package",
                vec![json!(ctx_json(&ctx)), json!("demo"), Value::Array(fj)],
                None,
            )
            .usage;
        row(
            "render_package",
            count,
            runs,
            n,
            s,
            json!({"ticks": u.ticks, "peak_heap": u.peak_heap, "bytes": a[0].bytes.len()}),
        );
    }

    for count in [1000usize, 22_000, 100_000] {
        let names: Vec<String> = (0..count).map(|i| format!("package-{i:06}")).collect();
        let runs = if count >= 100_000 { 20 } else { 50 };
        let a = native.render_root(&ctx, &names).unwrap();
        assert_eq!(a, star.render_root(&ctx, &names).unwrap());
        let n = time(runs, || {
            native.render_root(&ctx, &names).unwrap();
        });
        let s = time(runs, || {
            star.render_root(&ctx, &names).unwrap();
        });
        let u = star
            .call("render_root", vec![ctx_json(&ctx), json!(names)], None)
            .usage;
        row(
            "render_root",
            count,
            runs,
            n,
            s,
            json!({"ticks": u.ticks, "peak_heap": u.peak_heap, "bytes": a[0].bytes.len()}),
        );
    }

    // Load.
    let t = Instant::now();
    let runs = 50;
    for _ in 0..runs {
        StarlarkType::load("stub.star", &text, ExtLimits::default()).unwrap();
    }
    let load_ms = t.elapsed().as_secs_f64() * 1e3 / runs as f64;
    println!("{}", json!({"function": "load", "mean_ms": load_ms}));

    let out = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp/conformance");
    std::fs::create_dir_all(&out).unwrap();
    let render_p99: Vec<Value> = rows
        .iter()
        .filter(|r| {
            r["function"]
                .as_str()
                .is_some_and(|f| f.starts_with("render_"))
        })
        .map(|r| {
            json!({
                "function": r["function"], "scale": r["scale"],
                "starlark_ms": r["starlark_ms"]["p99"], "native_ms": r["native_ms"]["p99"],
                "ratio": r["p99_ratio"],
                // p99 of this many samples (with few, it is the slowest).
                "runs": r["runs"],
            })
        })
        .collect();
    for r in &render_p99 {
        println!(
            "render p99 {} at {}: starlark {:.3} ms, native {:.3} ms, {:.1}x",
            r["function"].as_str().unwrap(),
            r["scale"],
            r["starlark_ms"].as_f64().unwrap(),
            r["native_ms"].as_f64().unwrap(),
            r["ratio"].as_f64().unwrap()
        );
    }
    std::fs::write(
        out.join("ext-measure.json"),
        serde_json::to_string_pretty(&json!({
            "rows": rows,
            "load_mean_ms": load_ms,
            "render_p99": render_p99,
            "trigger": "PyPI moves to Starlark when Starlark render p99 is within 2x native (spine, Explicitly deferred)",
            "runner": runner(),
        }))
        .unwrap(),
    )
    .unwrap();
}

/// What a ratio was measured on, so two release candidates' reports can
/// be compared: the commit, the toolchain, the CPU and the build.
fn runner() -> Value {
    let out = |cmd: &str, args: &[&str]| -> Option<String> {
        std::process::Command::new(cmd)
            .args(args)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    };
    let cpu_model = std::fs::read_to_string("/proc/cpuinfo").ok().and_then(|c| {
        c.lines()
            .find(|l| l.starts_with("model name"))
            .and_then(|l| l.split_once(':'))
            .map(|(_, m)| m.trim().to_owned())
    });
    json!({
        "commit": std::env::var("GITHUB_SHA").ok().or_else(|| out("git", &["rev-parse", "HEAD"])),
        "rustc": out(&std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into()), &["--version"]),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "cpu_model": cpu_model,
        "cpus": std::thread::available_parallelism().map_or(0, |n| n.get()),
        "release": !cfg!(debug_assertions),
    })
}

/// The report names what it was measured on (story 4.3 crit 5: comparable
/// between release candidates).
#[test]
fn the_report_names_its_runner() {
    let r = runner();
    for key in ["commit", "rustc", "os", "arch", "cpus", "release"] {
        assert!(
            r.get(key).is_some_and(|v| !v.is_null()),
            "{key} missing: {r}"
        );
    }
    assert!(r.get("cpu_model").is_some(), "{r}");
}

fn ctx_json(ctx: &RenderCtx) -> Value {
    json!({ "base_path": ctx.base_path, "public_url": ctx.public_url })
}

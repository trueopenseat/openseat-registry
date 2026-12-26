//! Repository tasks. `cargo xtask check-deps` enforces the crate graph of
//! the spine (AD-2) as refined by arch-epic E01 (AD-44): a crate may depend
//! only on the workspace crates listed for it. It also enforces AD-35: the
//! HTTP modules of `registry-server` never name the blob store, and a blob
//! read grant is made only where membership or an index document was
//! resolved. And it enforces AD-11 as spike 4.1 rules it: only
//! `openseat-starlark-host` imports `starlark`.

mod sysreqs;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// The workspace crates each crate may depend on (arch-epic E01, Story seam
/// contracts, `xtask check-deps` edges). `registry-testkit` is allowed in
/// `registry-server` only as an optional dependency behind `test-fixtures`.
const ALLOWED: &[(&str, &[&str])] = &[
    ("openseat-error", &[]),
    ("openseat-telemetry", &[]),
    // E02 (arch-epic-e02 Crate boundaries; AD-24 in-workspace shared crate).
    ("openseat-token", &["openseat-error"]),
    ("openseat-oidc", &["openseat-error", "openseat-token"]),
    // E07 story 7.2: Sigstore verification, a leaf with no workspace
    // dependencies (E08 reuses it for npm provenance).
    ("openseat-sigstore", &[]),
    // Bounded tar reading, for every reader of a tarball from outside.
    ("openseat-archive", &[]),
    ("registry-types", &["openseat-error"]),
    (
        "registry-store",
        &["registry-types", "openseat-error", "openseat-telemetry"],
    ),
    (
        "registry-blob",
        &["registry-types", "openseat-error", "openseat-telemetry"],
    ),
    (
        "registry-jobs",
        &[
            "registry-store",
            "registry-types",
            "openseat-error",
            "openseat-telemetry",
        ],
    ),
    (
        "registry-lifecycle",
        &[
            "registry-store",
            "registry-blob",
            "registry-types",
            "openseat-error",
            "openseat-telemetry",
        ],
    ),
    (
        "registry-repo",
        &[
            "registry-lifecycle",
            "registry-blob",
            "registry-store",
            "registry-types",
            "openseat-error",
            "openseat-telemetry",
        ],
    ),
    (
        "registry-auth",
        &[
            "registry-store",
            "registry-types",
            "openseat-token",
            "openseat-oidc",
            "openseat-error",
            "openseat-telemetry",
        ],
    ),
    ("registry-worker-kit", &["registry-types", "openseat-error"]),
    // E06 (spine capability map): the server plans builds and publishes
    // their binaries; it never builds (INV-2).
    (
        "registry-build",
        &[
            "registry-store",
            "registry-repo",
            "registry-eco-r",
            "registry-worker-kit",
            "registry-types",
            "openseat-error",
        ],
    ),
    // E06 story 6.1: the only build executor, a separate binary on the
    // worker kit; never in the server's graph (only its tests run it).
    (
        "registry-runner",
        &[
            "registry-worker-kit",
            "registry-types",
            "openseat-archive",
            "openseat-error",
        ],
    ),
    ("registry-cli", &["registry-types", "openseat-error"]),
    (
        "registry-testkit",
        &[
            "registry-repo",
            "registry-worker-kit",
            "registry-types",
            "openseat-error",
        ],
    ),
    (
        "registry-server",
        &[
            "openseat-error",
            "openseat-telemetry",
            "registry-types",
            "registry-store",
            "registry-blob",
            "registry-jobs",
            "registry-lifecycle",
            "registry-repo",
            "registry-worker-kit",
            "registry-cli",
            "registry-ext",
            "registry-eco-pypi",
            "registry-eco-npm",
            "registry-eco-julia",
            "registry-eco-r",
            "registry-eco-agent",
            "registry-build",
            "registry-testkit",
            "registry-auth",
            "openseat-token",
            "openseat-oidc",
            // E07 story 7.2 (AD-22): offline attestation verification.
            "openseat-sigstore",
            // E03 AD-71: the embedded OSV adapter (feature embedded-osv).
            "registry-adapter-osv",
        ],
    ),
    // E03 (arch-epic-e03 Crate boundaries): adapters and the kit reach the
    // server only through the lease API.
    (
        "registry-adapter-osv",
        &[
            "registry-worker-kit",
            "registry-types",
            "openseat-archive",
            "openseat-error",
        ],
    ),
    (
        "registry-adapter-kit",
        &["registry-worker-kit", "registry-types", "openseat-error"],
    ),
    // E07 (spine capability map): a native repository type reaches the
    // host only through the RepoType contract.
    (
        "registry-eco-pypi",
        &[
            "registry-repo",
            "registry-types",
            "openseat-archive",
            "openseat-error",
        ],
    ),
    // Story 3.4 (AD-70, AD-71): GuardDog, SkillSpector and the push bridge
    // are separate binaries on the worker kit, never linked by the server.
    (
        "registry-adapter-guarddog",
        &["registry-worker-kit", "registry-types", "openseat-error"],
    ),
    (
        "registry-adapter-skillspector",
        &[
            "registry-worker-kit",
            "registry-types",
            "openseat-archive",
            "openseat-error",
        ],
    ),
    (
        "registry-adapter-push-bridge",
        &["registry-worker-kit", "registry-types", "openseat-error"],
    ),
    // E05 story 5.1: native ecosystem types sit on the RepoType contract
    // alone (ADR-003), as the stub does.
    (
        "registry-eco-r",
        &["registry-repo", "registry-types", "openseat-archive"],
    ),
    // E08 story 8.1: the native `npm` type, on the RepoType contract alone.
    (
        "registry-eco-npm",
        &["registry-repo", "registry-types", "openseat-archive"],
    ),
    // E10 story 10.1: the bundled agent types are script text only; the
    // host loads them through registry-ext like an operator's (ADR-003).
    ("registry-eco-agent", &[]),
    // E09 story 9.1: the native `julia` type, on the RepoType contract alone.
    (
        "registry-eco-julia",
        &["registry-repo", "registry-types", "openseat-archive"],
    ),
    ("openseat-starlark-host", &[]),
    (
        "registry-ext",
        &[
            "openseat-archive",
            "openseat-starlark-host",
            "openseat-telemetry",
            "registry-repo",
            "registry-types",
            "registry-testkit",
        ],
    ),
    ("xtask", &[]),
];

/// External crates only the listed workspace crates may depend on: the
/// pinned `starlark` sits behind one facade (AD-11, AD-24; spike 4.1). An
/// entry also covers its family, `<name>_*` (`starlark_syntax`,
/// `starlark_map`, …).
const EXTERNAL_ONLY: &[(&str, &[&str])] = &[("starlark", &["openseat-starlark-host"])];

/// Workspace crates a crate's tests may use beyond [`ALLOWED`]: an
/// adapter's tests start a registry in process to drive it, and run the
/// conformance kit over it (E03 AD-72). Never a normal dependency.
const DEV_ALLOWED: &[(&str, &[&str])] = &[
    (
        "registry-adapter-osv",
        &[
            "registry-server",
            "registry-testkit",
            "registry-adapter-kit",
            "registry-store",
            "registry-blob",
        ],
    ),
    (
        "registry-adapter-guarddog",
        &["registry-server", "registry-adapter-kit"],
    ),
    (
        "registry-adapter-skillspector",
        &["registry-server", "registry-adapter-kit"],
    ),
    (
        "registry-adapter-push-bridge",
        &["registry-server", "registry-adapter-kit"],
    ),
    // E06 story 6.1 (INV-2): the server's tests run the runner against it;
    // the server itself never links a build executor.
    ("registry-server", &["registry-runner"]),
    // E10 story 10.1: the bundled scripts' kit runs on the extension host.
    ("registry-eco-agent", &["registry-ext", "registry-repo"]),
];

/// Crates that may depend on a workspace crate only optionally (behind a
/// feature). Whether that feature may be a default one is
/// [`NEVER_DEFAULT`]'s rule: `embedded-osv` is on by default (AD-23),
/// `test-fixtures` never is.
const OPTIONAL_ONLY: &[(&str, &str)] = &[
    ("registry-server", "registry-testkit"),
    ("registry-server", "registry-adapter-osv"),
    ("registry-ext", "registry-testkit"),
];

/// Optional dependencies a crate's `default` features may never turn on
/// (test fixtures stay out of every default and release build, AD-23,
/// AD-36).
const NEVER_DEFAULT: &[(&str, &str)] = &[
    ("registry-server", "registry-testkit"),
    ("registry-ext", "registry-testkit"),
];

/// The optional dependencies `package`'s `default` features turn on,
/// following features that enable other features.
fn default_deps(package: &serde_json::Value) -> BTreeSet<String> {
    let features = &package["features"];
    let mut seen = BTreeSet::new();
    let mut out = BTreeSet::new();
    let mut todo = vec!["default".to_owned()];
    while let Some(f) = todo.pop() {
        if !seen.insert(f.clone()) {
            continue;
        }
        for item in features[f.as_str()].as_array().into_iter().flatten() {
            let Some(item) = item.as_str() else { continue };
            if let Some(dep) = item.strip_prefix("dep:") {
                out.insert(dep.to_owned());
            } else if let Some((dep, _)) = item.split_once('/') {
                out.insert(dep.trim_end_matches('?').to_owned());
            } else if features.get(item).is_some() {
                todo.push(item.to_owned());
            } else {
                // An implicit feature named after an optional dependency.
                out.insert(item.to_owned());
            }
        }
    }
    out
}

/// Where `ReadGrant` may be constructed (AD-35).
const GRANT_MAKERS: &[&str] = &[
    "crates/registry-blob/",
    "crates/registry-lifecycle/",
    "crates/registry-repo/",
];

/// The server test suites that cover both databases, and the workflow jobs
/// that run them. Without `REGISTRY_TEST_POSTGRES_URL` a suite skips its
/// Postgres half and still passes, and the jobs name their suites one by
/// one, so a new suite that no such job names would be green without ever
/// having run on Postgres.
fn check_postgres_suites(root: &Path) -> Vec<String> {
    let read_dir = |dir: PathBuf, ext: &str| -> Result<Vec<(String, String)>, String> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.extension().is_some_and(|x| x == ext) {
                let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                let name = path.file_stem().unwrap_or_default().to_string_lossy();
                files.push((name.into_owned(), text));
            }
        }
        files.sort();
        Ok(files)
    };
    let suites = read_dir(root.join("crates/registry-server/tests"), "rs");
    let workflows = read_dir(root.join(".github/workflows"), "yml");
    match (suites, workflows) {
        (Ok(suites), Ok(workflows)) => {
            let workflows: Vec<String> = workflows.into_iter().map(|(_, text)| text).collect();
            postgres_suites_not_run(&suites, &workflows)
        }
        (Err(e), _) | (_, Err(e)) => vec![e],
    }
}

/// The suites (name, source) that use `backends()` and that no job with a
/// Postgres URL names with `--test`.
fn postgres_suites_not_run(suites: &[(String, String)], workflows: &[String]) -> Vec<String> {
    let mut run = BTreeSet::new();
    for job in workflows.iter().flat_map(|w| jobs(w)) {
        // Comments name suites and variables too; only what runs counts.
        let lines = || job.lines().filter(|l| !l.trim_start().starts_with('#'));
        if !lines().any(|l| l.trim_start().starts_with("REGISTRY_TEST_POSTGRES_URL:")) {
            continue;
        }
        for line in lines() {
            let mut words = line.split_whitespace();
            while let Some(word) = words.next() {
                if word == "--test" {
                    run.extend(words.next().map(str::to_owned));
                }
            }
        }
    }
    suites
        .iter()
        .filter(|(name, text)| text.contains("backends()") && !run.contains(name))
        .map(|(name, _)| {
            format!(
                "tests/{name}.rs covers Postgres, but no workflow job with \
                 REGISTRY_TEST_POSTGRES_URL runs `--test {name}`: add it to `test-postgres`"
            )
        })
        .collect()
}

/// Where each backend's migrations are.
const MIGRATIONS: [&str; 2] = [
    "crates/registry-store/migrations/sqlite",
    "crates/registry-store/migrations/postgres",
];

/// Every migration that this checkout has and `base` (the branch it merges
/// into) has not is numbered above all of `base`'s (E06 story 6.7): a node's
/// level is a number, so one merged below another's would let a node without
/// it pass for one that has it (`registry_store::level`).
fn check_migrations(root: &Path, base: &str) -> Vec<String> {
    let mut problems = Vec::new();
    for dir in MIGRATIONS {
        let list = std::process::Command::new("git")
            .args(["ls-tree", "--name-only", &format!("{base}:{dir}")])
            .current_dir(root)
            .output();
        let old = match list {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
            Ok(o) => {
                problems.push(format!(
                    "{dir} at {base}: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ));
                continue;
            }
            Err(e) => {
                problems.push(format!("git: {e}"));
                continue;
            }
        };
        let new: Result<Vec<String>, std::io::Error> =
            std::fs::read_dir(root.join(dir)).and_then(|d| {
                d.map(|f| Ok(f?.file_name().to_string_lossy().into_owned()))
                    .collect()
            });
        match new {
            Ok(new) => {
                let old: Vec<String> = old.lines().map(str::to_owned).collect();
                problems.extend(misnumbered(dir, &old, &new));
            }
            Err(e) => problems.push(format!("{dir}: {e}")),
        }
    }
    problems
}

/// The files of `old` that `new` lacks: a migration that was merged keeps its
/// name, as stores have run it. And the files of `new` that `old` lacks and
/// whose number is not above all of `old`'s, each with the number to take.
fn misnumbered(dir: &str, old: &[String], new: &[String]) -> Vec<String> {
    let number = |f: &str| f.split('_').next().and_then(|n| n.parse::<u32>().ok());
    let mut problems: Vec<String> = old
        .iter()
        .filter(|f| !new.contains(f))
        .map(|f| {
            format!(
                "{dir}/{f}: removed or renamed. The branch it merges into has it, so stores may have run it: put it back as it was"
            )
        })
        .collect();
    let mut added: Vec<(u32, &String)> = Vec::new();
    for f in new.iter().filter(|f| !old.contains(f)) {
        match number(f) {
            Some(n) => added.push((n, f)),
            None => problems.push(format!("{dir}/{f}: its name does not begin with a number")),
        }
    }
    added.sort();
    let highest = old.iter().filter_map(|f| number(f)).max().unwrap_or(0);
    let mut free = highest.max(added.last().map_or(0, |(n, _)| *n));
    for (n, f) in added.iter().filter(|(n, _)| *n <= highest) {
        free += 1;
        problems.push(format!(
            "{dir}/{f}: renumber to {free}. The branch it merges into has {highest} already, and {n} is not above it"
        ));
    }
    problems
}

/// The text of each job of a workflow: the blocks at two spaces' indent
/// under `jobs:`.
fn jobs(workflow: &str) -> Vec<String> {
    let mut jobs: Vec<String> = Vec::new();
    for line in workflow.lines().skip_while(|l| *l != "jobs:").skip(1) {
        let key = line
            .strip_prefix("  ")
            .is_some_and(|l| l.ends_with(':') && !l.starts_with([' ', '#']));
        if key {
            jobs.push(String::new());
        } else if let Some(job) = jobs.last_mut() {
            job.push_str(line);
            job.push('\n');
        }
    }
    jobs
}

fn main() -> ExitCode {
    let task = std::env::args().nth(1);
    match task.as_deref() {
        Some("check-deps") => {
            let mut problems = check_deps().err().unwrap_or_default();
            problems.extend(check_sources(&workspace_root()));
            problems.extend(check_postgres_suites(&workspace_root()));
            if problems.is_empty() {
                ExitCode::SUCCESS
            } else {
                for p in problems {
                    eprintln!("check-deps: {p}");
                }
                ExitCode::FAILURE
            }
        }
        Some("adapter-matrix") => {
            let dir = target_dir().join("conformance/adapter");
            let args: Vec<String> = std::env::args().skip(2).collect();
            let passable = match args.as_slice() {
                [] => false,
                [flag] if flag == "--require-passable" => true,
                _ => {
                    eprintln!("usage: cargo xtask adapter-matrix [--require-passable]");
                    return ExitCode::FAILURE;
                }
            };
            match adapter_matrix(&dir, passable) {
                Ok(()) => ExitCode::SUCCESS,
                Err(problems) => {
                    for p in problems {
                        eprintln!("adapter-matrix: {p}");
                    }
                    ExitCode::FAILURE
                }
            }
        }
        Some("migrations") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            let problems = match args.as_slice() {
                [flag, base] if flag == "--base" => check_migrations(&workspace_root(), base),
                _ => vec!["usage: cargo xtask migrations --base <ref>".to_owned()],
            };
            if problems.is_empty() {
                ExitCode::SUCCESS
            } else {
                for p in problems {
                    eprintln!("migrations: {p}");
                }
                ExitCode::FAILURE
            }
        }
        Some("sysreqs-rules") => {
            let args: Vec<String> = std::env::args().skip(2).collect();
            let root = workspace_root();
            let problems = match args.as_slice() {
                [c] if c == "check" => sysreqs::check(&root.join("crates/registry-repo/data")),
                [c, dir] if c == "rebuild" => sysreqs::rebuild(&root, Path::new(dir))
                    .err()
                    .into_iter()
                    .collect(),
                _ => vec!["usage: cargo xtask sysreqs-rules check | rebuild <checkout>".into()],
            };
            if problems.is_empty() {
                ExitCode::SUCCESS
            } else {
                for p in problems {
                    eprintln!("sysreqs-rules: {p}");
                }
                ExitCode::FAILURE
            }
        }
        _ => {
            eprintln!(
                "usage: cargo xtask check-deps | migrations --base <ref> | adapter-matrix [--require-passable] | sysreqs-rules check | sysreqs-rules rebuild <checkout>"
            );
            ExitCode::FAILURE
        }
    }
}

/// `CARGO_TARGET_DIR` (relative to the workspace root) or `target/`.
fn target_dir() -> PathBuf {
    let root = workspace_root();
    std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .map_or_else(|| root.join("target"), |t| root.join(t))
}

/// The kit reports every reference adapter must have (story 3.4 crit 5;
/// E03 R11, OKR-5): `(report label, counts toward OKR-5 as)`. The
/// push-bridged fixture proves the bridge; it is no adapter of its own.
const MATRIX: &[(&str, Option<&str>)] = &[
    ("osv-binary", Some("osv")),
    ("osv-embedded", Some("osv")),
    ("guarddog", Some("guarddog")),
    ("skillspector-static", Some("skillspector")),
    ("skillspector-semantic", Some("skillspector")),
    ("push-bridge-harbor-fixture", None),
];

/// OKR-5 Passable: these adapters pass the kit.
const PASSABLE: &[&str] = &["osv", "guarddog"];

/// How a run counts toward OKR-5 (story 3.4 review F38, decided
/// 2026-12-04): only on the adapter's own scanner (`native`) or the real
/// tool (`real`); a `replay` or `synthesised` run is labelled and never
/// counts. An adapter counts when every report of it passed so.
fn counts(r: &serde_json::Value) -> bool {
    report_passed(r) && (r["tool"] == "native" || r["tool"] == "real")
}

/// Whether a kit report passed: every scenario `pass`.
fn report_passed(r: &serde_json::Value) -> bool {
    r["scenarios"]
        .as_object()
        .is_some_and(|s| !s.is_empty() && s.values().all(|o| o["result"] == "pass"))
}

/// The breadth matrix of the kit reports (crit 5): every reference
/// adapter's label with pass or fail per scenario and how its tool ran,
/// and which OKR-5 adapters pass on real runs. The problems are missing
/// or failing reports (OKR-5 Passable is enforced by
/// [`require_passable`], where the real tools run).
fn matrix(reports: &[serde_json::Value]) -> (serde_json::Value, Vec<String>) {
    use serde_json::json;
    let mut rows = Vec::new();
    let mut problems = Vec::new();
    let mut okr: BTreeMap<&str, bool> = BTreeMap::new();
    for (label, counts) in MATRIX {
        let Some(r) = reports.iter().find(|r| r["label"] == *label) else {
            problems.push(format!("no kit report for `{label}`"));
            if let Some(a) = counts {
                okr.insert(a, false);
            }
            continue;
        };
        let passed = report_passed(r);
        if !passed {
            problems.push(format!("`{label}` did not pass the kit"));
        }
        if let Some(a) = counts {
            let e = okr.entry(a).or_insert(true);
            *e = *e && self::counts(r);
        }
        let scenarios: BTreeMap<String, serde_json::Value> = r["scenarios"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(n, o)| (n.clone(), o["result"].clone()))
            .collect();
        rows.push(json!({
            "label": label, "adapter": r["adapter"], "egress": r["egress"],
            "embedded": r["embedded"], "version": r["version"], "passed": passed,
            // How the tool ran: native, real, replay or synthesised.
            "tool": r["tool"].as_str().unwrap_or("unknown"),
            "counts_for_okr5": self::counts(r),
            "scenarios": scenarios,
        }));
    }
    let passing: Vec<&str> = okr.iter().filter(|(_, p)| **p).map(|(a, _)| *a).collect();
    let passable = PASSABLE.iter().all(|a| passing.contains(a));
    let m = json!({
        "reports": rows,
        "okr5": { "adapters_passing": passing, "passable": passable },
    });
    (m, problems)
}

/// Problems unless OKR-5 Passable holds on real runs: every report of
/// the [`PASSABLE`] adapters is there, passed, and ran natively or on the
/// real tool (story 3.4 review F38; the real-tools CI job).
fn require_passable(reports: &[serde_json::Value]) -> Vec<String> {
    let mut problems = Vec::new();
    for (label, adapter) in MATRIX {
        if !adapter.is_some_and(|a| PASSABLE.contains(&a)) {
            continue;
        }
        match reports.iter().find(|r| r["label"] == *label) {
            None => problems.push(format!("OKR-5 Passable: no kit report for `{label}`")),
            Some(r) if !report_passed(r) => {
                problems.push(format!("OKR-5 Passable: `{label}` did not pass the kit"));
            }
            Some(r) if !counts(r) => problems.push(format!(
                "OKR-5 Passable: `{label}` passed on a {} run, which does not count",
                r["tool"].as_str().unwrap_or("unknown")
            )),
            Some(_) => {}
        }
    }
    problems
}

/// Reads `<dir>/*.json` (the kit's reports), writes `<dir>/matrix.json`
/// and prints one line per report. With `passable` it only checks OKR-5
/// Passable on real runs (and writes `matrix-real.json`).
fn adapter_matrix(dir: &Path, passable: bool) -> Result<(), Vec<String>> {
    let mut reports = Vec::new();
    let entries = std::fs::read_dir(dir)
        .map_err(|e| vec![format!("{}: {e} (run the kit tests first)", dir.display())])?;
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "json")
            && p.file_name()
                .is_some_and(|n| n != "matrix.json" && n != "matrix-real.json")
        {
            let text =
                std::fs::read_to_string(&p).map_err(|e| vec![format!("{}: {e}", p.display())])?;
            match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(v) => reports.push(v),
                Err(e) => return Err(vec![format!("{}: {e}", p.display())]),
            }
        }
    }
    let (m, mut problems) = matrix(&reports);
    if passable {
        problems = require_passable(&reports);
    }
    for r in m["reports"].as_array().into_iter().flatten() {
        let failing: Vec<&String> = r["scenarios"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, v)| *v != "pass")
            .map(|(n, _)| n)
            .collect();
        println!(
            "{:<28} {:<8} {:<12} {}",
            r["label"].as_str().unwrap_or_default(),
            if r["passed"] == true { "pass" } else { "FAIL" },
            r["tool"].as_str().unwrap_or_default(),
            if failing.is_empty() {
                String::new()
            } else {
                format!("failing: {failing:?}")
            }
        );
    }
    println!("OKR-5 adapters passing: {}", m["okr5"]["adapters_passing"]);
    println!("OKR-5 Passable on real runs: {}", m["okr5"]["passable"]);
    let out = dir.join(if passable {
        "matrix-real.json"
    } else {
        "matrix.json"
    });
    std::fs::write(&out, serde_json::to_vec_pretty(&m).unwrap_or_default())
        .map_err(|e| vec![format!("{}: {e}", out.display())])?;
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

/// A dependency of a workspace crate: its name and whether it is optional.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Dep {
    name: String,
    optional: bool,
    dev: bool,
}

fn check_deps() -> Result<(), Vec<String>> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()
        .map_err(|e| vec![format!("cannot run cargo metadata: {e}")])?;
    if !output.status.success() {
        return Err(vec![format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )]);
    }
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| vec![format!("cannot read cargo metadata: {e}")])?;
    let mut deps = BTreeMap::new();
    let mut problems = Vec::new();
    for package in metadata["packages"].as_array().into_iter().flatten() {
        let name = package["name"].as_str().unwrap_or_default().to_owned();
        for dep in default_deps(package) {
            if NEVER_DEFAULT.iter().any(|(n, d)| *n == name && *d == dep) {
                problems.push(format!(
                    "crate `{name}` may not turn on `{dep}` in its default features"
                ));
            }
        }
        let on: BTreeSet<Dep> = package["dependencies"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| {
                Some(Dep {
                    name: d["name"].as_str()?.to_owned(),
                    optional: d["optional"].as_bool().unwrap_or(false),
                    dev: d["kind"].as_str() == Some("dev"),
                })
            })
            .collect();
        deps.insert(name, on);
    }
    problems.extend(violations(&deps));
    for package in metadata["packages"].as_array().into_iter().flatten() {
        let name = package["name"].as_str().unwrap_or_default();
        let reqs: Vec<(String, String)> = package["dependencies"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| {
                Some((
                    d["name"].as_str()?.to_owned(),
                    d["req"].as_str()?.to_owned(),
                ))
            })
            .collect();
        problems.extend(unpinned(name, &reqs));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Crates whose external dependencies on these must be exact (`=x.y.z`):
/// the Sigstore verifier's X.509 and test-CA stack (story 7.2 code review
/// F17), so `cargo update` cannot move them unreviewed.
const PINNED: &[(&str, &[&str])] = &[(
    "openseat-sigstore",
    &[
        "rustls-webpki",
        "rustls-pki-types",
        "rcgen",
        "time",
        "sha2",
        "x509-parser",
    ],
)];

/// One message per dependency of `name` that [`PINNED`] requires exact
/// and `reqs` (dependency, version requirement) does not pin.
fn unpinned(name: &str, reqs: &[(String, String)]) -> Vec<String> {
    let Some((_, pinned)) = PINNED.iter().find(|(n, _)| *n == name) else {
        return Vec::new();
    };
    reqs.iter()
        .filter(|(d, req)| pinned.contains(&d.as_str()) && !req.starts_with('='))
        .map(|(d, req)| format!("crate `{name}` must pin `{d}` exactly (`={req}`?), not `{req}`"))
        .collect()
}

/// Returns one message per breach of the rule. `deps` maps each workspace
/// crate to everything it depends on. Dev-dependencies on the crate itself
/// (to turn on a feature in its own tests) are allowed.
fn violations(deps: &BTreeMap<String, BTreeSet<Dep>>) -> Vec<String> {
    let mut problems = Vec::new();
    for (name, on) in deps {
        let Some((_, allowed)) = ALLOWED.iter().find(|(n, _)| n == name) else {
            problems.push(format!(
                "crate `{name}` is not listed in the dependency rule"
            ));
            continue;
        };
        for dep in on {
            if !deps.contains_key(&dep.name) {
                let fenced = |e: &str| {
                    dep.name == e
                        || dep
                            .name
                            .strip_prefix(e)
                            .is_some_and(|rest| rest.starts_with('_'))
                };
                if let Some((_, only)) = EXTERNAL_ONLY.iter().find(|(e, _)| fenced(e))
                    && !only.contains(&name.as_str())
                {
                    problems.push(format!(
                        "crate `{name}` may not depend on `{}`; only {} may",
                        dep.name,
                        only.join(", ")
                    ));
                }
                continue;
            }
            if dep.dev && dep.name == *name {
                continue;
            }
            let dev_allowed = DEV_ALLOWED
                .iter()
                .any(|(n, d)| n == name && d.contains(&dep.name.as_str()));
            if dep.dev && dev_allowed {
                continue;
            }
            if !allowed.contains(&dep.name.as_str()) {
                problems.push(format!("crate `{name}` may not depend on `{}`", dep.name));
                continue;
            }
            let optional_only = OPTIONAL_ONLY
                .iter()
                .any(|(n, d)| n == name && *d == dep.name);
            if optional_only && !dep.optional && !dep.dev {
                problems.push(format!(
                    "crate `{name}` may depend on `{}` only behind a feature",
                    dep.name
                ));
            }
        }
    }
    problems
}

/// Source rules of AD-35, checked by reading the files.
fn check_sources(root: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let rel = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        problems.extend(source_violations(&rel, &text));
    }
    problems
}

fn source_violations(rel: &str, text: &str) -> Vec<String> {
    let mut problems = Vec::new();
    if rel.starts_with("crates/registry-server/src/http/") && text.contains("BlobStore") {
        problems.push(format!(
            "{rel} names `BlobStore`; HTTP handlers read bytes only through the lifecycle or the index service"
        ));
    }
    // Any mention of the type outside the crates that may make grants is
    // refused, so an import alias (`ReadGrant as G`) cannot hide one.
    if names_ident(text, "ReadGrant") && !GRANT_MAKERS.iter().any(|p| rel.starts_with(p)) {
        problems.push(format!(
            "{rel} names `ReadGrant`; only registry-blob, registry-lifecycle and registry-repo may make or hold grants"
        ));
    }
    problems
}

/// Whether `text` holds `ident` as a whole identifier.
fn names_ident(text: &str, ident: &str) -> bool {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(ident).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + ident.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Story 6.7: an added migration is numbered above every one of the
    /// base, or the check names the number to take; what the base has, and a
    /// gap, are nobody's fault.
    #[test]
    fn an_added_migration_has_the_highest_number() {
        let f = |v: &[&str]| -> Vec<String> { v.iter().map(|x| (*x).to_owned()).collect() };
        let base = f(&["0001_core.sql", "0026_imports.sql", "0028_lanes.sql"]);
        let with = |more: &[&str]| -> Vec<String> {
            let mut new = base.clone();
            new.extend(f(more));
            misnumbered("m", &base, &new)
        };
        assert!(with(&[]).is_empty());
        assert!(with(&["0029_a.sql", "0031_b.sql"]).is_empty());
        let gap = with(&["0027_a.sql"]);
        assert_eq!(gap.len(), 1);
        assert!(
            gap[0].starts_with("m/0027_a.sql: renumber to 29."),
            "{gap:?}"
        );
        // The same number as another's, and beside a good one of its own.
        let two = with(&["0028_mine.sql", "0029_ours.sql"]);
        assert_eq!(two.len(), 1, "{two:?}");
        assert!(
            two[0].starts_with("m/0028_mine.sql: renumber to 30."),
            "{two:?}"
        );
        assert_eq!(with(&["fleet.sql"]).len(), 1);
        // One of the base gone, or under a higher number.
        for new in [
            &["0001_core.sql", "0028_lanes.sql"][..],
            &["0001_core.sql", "0028_lanes.sql", "0029_imports.sql"],
        ] {
            let gone = misnumbered("m", &base, &f(new));
            assert_eq!(gone.len(), 1, "{gone:?}");
            assert!(
                gone[0].starts_with("m/0026_imports.sql: removed or renamed."),
                "{gone:?}"
            );
        }
    }

    /// The check reads both backends' directories, at the base and here.
    #[test]
    fn the_migrations_of_both_backends_are_compared() {
        let dir = std::env::temp_dir().join(format!("xtask-migrations-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let write = |i: usize, name: &str| {
            std::fs::create_dir_all(dir.join(MIGRATIONS[i])).unwrap();
            std::fs::write(dir.join(MIGRATIONS[i]).join(name), "").unwrap();
        };
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(["-c", "commit.gpgsign=false"])
                .args(args)
                .current_dir(&dir)
                .output()
                .unwrap();
            assert!(ok.status.success(), "{ok:?}");
        };
        (0..2).for_each(|i| write(i, "0002_x.sql"));
        git(&["init", "-q"]);
        git(&["add", "."]);
        git(&["commit", "-qm", "base"]);
        assert_eq!(check_migrations(&dir, "HEAD"), Vec::<String>::new());
        (0..2).for_each(|i| write(i, "0001_y.sql"));
        let faults = check_migrations(&dir, "HEAD");
        assert_eq!(faults.len(), 2, "{faults:?}");
        for (dir, fault) in MIGRATIONS.iter().zip(&faults) {
            assert!(fault.starts_with(&format!("{dir}/0001_y.sql: renumber to 3.")));
        }
        assert_eq!(
            check_migrations(&dir, "nowhere").len(),
            2,
            "no base, no pass"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Story 7.2 review F17: the Sigstore verifier's X.509 crates are
    /// pinned exactly; a caret requirement is a breach.
    #[test]
    fn sigstore_crypto_dependencies_are_pinned_exactly() {
        let reqs = |v: &[(&str, &str)]| -> Vec<(String, String)> {
            v.iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect()
        };
        assert!(
            unpinned(
                "openseat-sigstore",
                &reqs(&[("rustls-webpki", "=0.103.17")])
            )
            .is_empty()
        );
        let loose = unpinned(
            "openseat-sigstore",
            &reqs(&[
                ("rustls-pki-types", "^1"),
                ("time", "^0.3"),
                ("hex", "^0.4"),
            ]),
        );
        assert_eq!(loose.len(), 2, "{loose:?}");
        assert!(unpinned("registry-server", &reqs(&[("time", "^0.3")])).is_empty());
    }

    /// Review F36: a default feature that turns on an optional dependency,
    /// directly or through another feature, is found.
    #[test]
    fn default_features_are_followed() {
        let p = serde_json::json!({ "features": {
            "default": ["embedded-osv", "extra"],
            "embedded-osv": ["dep:registry-adapter-osv"],
            "extra": ["fixtures"],
            "fixtures": ["registry-testkit/x"],
            "test-fixtures": ["dep:other"]
        }});
        let on = default_deps(&p);
        assert!(on.contains("registry-adapter-osv"));
        assert!(on.contains("registry-testkit"));
        assert!(!on.contains("other"));
    }

    fn graph(edges: &[(&str, &[&str])]) -> BTreeMap<String, BTreeSet<Dep>> {
        edges
            .iter()
            .map(|(n, d)| {
                (
                    (*n).to_owned(),
                    d.iter()
                        .map(|s| Dep {
                            name: s.trim_end_matches('?').to_owned(),
                            optional: s.ends_with('?'),
                            dev: false,
                        })
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn allowed_dependencies_pass() {
        let g = graph(&[
            ("openseat-error", &["serde"]),
            ("registry-types", &["openseat-error"]),
            (
                "registry-auth",
                &[
                    "registry-store",
                    "registry-types",
                    "openseat-token",
                    "openseat-oidc",
                    "openseat-error",
                    "openseat-telemetry",
                ],
            ),
            ("registry-worker-kit", &["registry-types", "openseat-error"]),
        ]);
        assert!(violations(&g).is_empty());
    }

    /// Story 3.4 crit 5: the matrix lists every reference adapter and
    /// fails while one is missing or failing; OSV and GuardDog passing is
    /// OKR-5 Passable.
    #[test]
    fn the_adapter_matrix_needs_every_reference_adapter() {
        use serde_json::json;
        let report = |label: &str, adapter: &str, result: &str| {
            json!({ "label": label, "adapter": adapter, "egress": "none", "embedded": false,
                    "version": "1", "tool": "real",
                    "scenarios": { "envelope": { "result": "pass" }, "outage": { "result": result } } })
        };
        let all: Vec<_> = super::MATRIX
            .iter()
            .map(|(l, a)| report(l, a.unwrap_or("bridged"), "pass"))
            .collect();
        let (m, problems) = super::matrix(&all);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(m["okr5"]["passable"], true);
        assert_eq!(
            m["okr5"]["adapters_passing"],
            json!(["guarddog", "osv", "skillspector"])
        );
        assert_eq!(m["reports"].as_array().unwrap().len(), super::MATRIX.len());

        let mut failing = all.clone();
        failing[2] = report("guarddog", "guarddog", "fail");
        let (m, problems) = super::matrix(&failing);
        assert_eq!(m["okr5"]["passable"], false);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("`guarddog` did not pass")),
            "{problems:?}"
        );
        let (_, problems) = super::matrix(&all[1..]);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("no kit report for `osv-binary`")),
            "{problems:?}"
        );
    }

    /// Story 3.4 review G1, F38: OKR-5 counts only native and real runs;
    /// replayed and synthesised ones are labelled and do not count (so
    /// SkillSpector counts only once its semantic stage runs for real);
    /// the real-tools gate refuses Passable on a replay.
    #[test]
    fn okr5_counts_only_real_runs() {
        use serde_json::json;
        let report = |label: &str, tool: &str| {
            json!({ "label": label, "adapter": label, "egress": "none", "embedded": false,
                    "version": "1", "tool": tool, "scenarios": { "envelope": { "result": "pass" } } })
        };
        let real = vec![
            report("osv-binary", "native"),
            report("osv-embedded", "native"),
            report("guarddog", "real"),
            report("skillspector-static", "real"),
            report("skillspector-semantic", "synthesised"),
            report("push-bridge-harbor-fixture", "native"),
        ];
        let (m, problems) = super::matrix(&real);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(m["okr5"]["adapters_passing"], json!(["guarddog", "osv"]));
        assert_eq!(m["okr5"]["passable"], true);
        assert!(super::require_passable(&real).is_empty());
        let mut replayed = real.clone();
        replayed[2] = report("guarddog", "replay");
        let (m, problems) = super::matrix(&replayed);
        assert!(
            problems.is_empty(),
            "a replay passes the matrix: {problems:?}"
        );
        assert_eq!(m["okr5"]["adapters_passing"], json!(["osv"]));
        assert_eq!(m["okr5"]["passable"], false);
        assert_eq!(m["reports"][2]["tool"], "replay");
        assert_eq!(m["reports"][2]["counts_for_okr5"], false);
        let p = super::require_passable(&replayed);
        assert!(p.iter().any(|p| p.contains("replay run")), "{p:?}");
        let p = super::require_passable(&real[2..]);
        assert!(
            p.iter()
                .any(|p| p.contains("no kit report for `osv-binary`")),
            "{p:?}"
        );
    }

    /// E03: an adapter reaches the server only through the lease API; its
    /// tests may start one; the server links the OSV adapter only behind
    /// its feature.
    #[test]
    fn adapters_never_link_the_server() {
        let mut g = graph(&[
            ("registry-server", &["registry-adapter-osv?"]),
            (
                "registry-adapter-osv",
                &["registry-worker-kit", "registry-server"],
            ),
            ("registry-worker-kit", &[]),
        ]);
        assert_eq!(
            violations(&g),
            ["crate `registry-adapter-osv` may not depend on `registry-server`"]
        );
        let osv = g.get_mut("registry-adapter-osv").unwrap();
        osv.retain(|d| d.name != "registry-server");
        osv.insert(Dep {
            name: "registry-server".into(),
            optional: false,
            dev: true,
        });
        assert!(violations(&g).is_empty(), "a test may start a registry");
        g.insert(
            "registry-server".into(),
            [Dep {
                name: "registry-adapter-osv".into(),
                optional: false,
                dev: false,
            }]
            .into(),
        );
        assert_eq!(
            violations(&g),
            ["crate `registry-server` may depend on `registry-adapter-osv` only behind a feature"]
        );
    }

    /// E06 story 6.1 crit 2 (INV-2): the server's crate graph has no
    /// build executor. Only its tests may run the runner, and the runner
    /// reaches the server only through the lease API.
    #[test]
    fn the_server_never_links_the_runner() {
        let dev = |name: &str| Dep {
            name: name.into(),
            optional: false,
            dev: true,
        };
        let mut g = graph(&[
            ("registry-server", &["registry-build", "registry-runner"]),
            ("registry-build", &["registry-worker-kit"]),
            ("registry-runner", &["registry-worker-kit"]),
            ("registry-worker-kit", &[]),
        ]);
        assert_eq!(
            violations(&g),
            ["crate `registry-server` may not depend on `registry-runner`"]
        );
        let server = g.get_mut("registry-server").unwrap();
        server.retain(|d| d.name != "registry-runner");
        server.insert(dev("registry-runner"));
        assert!(violations(&g).is_empty(), "its tests may run one");
        for (from, to) in [
            ("registry-build", "registry-runner"),
            ("registry-runner", "registry-server"),
            ("registry-runner", "registry-store"),
        ] {
            let mut g = g.clone();
            g.get_mut(from).unwrap().insert(Dep {
                name: to.into(),
                optional: false,
                dev: false,
            });
            g.entry(to.to_owned()).or_default();
            assert!(
                violations(&g).contains(&format!("crate `{from}` may not depend on `{to}`")),
                "{from} -> {to}"
            );
        }
    }

    #[test]
    fn a_forbidden_dependency_is_reported() {
        let g = graph(&[
            ("registry-types", &[]),
            ("registry-store", &["registry-types"]),
            ("registry-worker-kit", &["registry-store"]),
        ]);
        assert_eq!(
            violations(&g),
            ["crate `registry-worker-kit` may not depend on `registry-store`"]
        );
    }

    #[test]
    fn test_fixtures_only_behind_a_feature() {
        let g = graph(&[
            ("registry-testkit", &[]),
            ("registry-server", &["registry-testkit"]),
        ]);
        assert_eq!(violations(&g).len(), 1);
        let g = graph(&[
            ("registry-testkit", &[]),
            ("registry-server", &["registry-testkit?"]),
        ]);
        assert!(violations(&g).is_empty());
    }

    #[test]
    fn only_the_facade_imports_starlark() {
        let g = graph(&[
            ("openseat-starlark-host", &["starlark"]),
            ("registry-ext", &["openseat-starlark-host"]),
        ]);
        assert!(violations(&g).is_empty());
        let g = graph(&[
            ("openseat-starlark-host", &["starlark"]),
            ("registry-ext", &["openseat-starlark-host", "starlark"]),
        ]);
        assert_eq!(
            violations(&g),
            ["crate `registry-ext` may not depend on `starlark`; only openseat-starlark-host may"]
        );
        let g = graph(&[
            ("openseat-starlark-host", &["starlark", "starlark_map"]),
            (
                "registry-ext",
                &["openseat-starlark-host", "starlark_syntax", "starlarkish"],
            ),
        ]);
        assert_eq!(
            violations(&g),
            [
                "crate `registry-ext` may not depend on `starlark_syntax`; only openseat-starlark-host may"
            ]
        );
    }

    #[test]
    fn an_unlisted_crate_is_reported() {
        let g = graph(&[("registry-surprise", &[])]);
        assert_eq!(violations(&g).len(), 1);
    }

    #[test]
    fn http_handlers_may_not_name_the_blob_store() {
        assert_eq!(
            source_violations(
                "crates/registry-server/src/http/eco.rs",
                "use x::BlobStore;"
            )
            .len(),
            1
        );
        assert!(source_violations("crates/registry-server/src/app.rs", "BlobStore").is_empty());
    }

    #[test]
    fn grants_are_made_only_where_membership_is_resolved() {
        let text = "let g = ReadGrant::membership(d);";
        assert!(source_violations("crates/registry-lifecycle/src/lib.rs", text).is_empty());
        assert_eq!(
            source_violations("crates/registry-server/src/x.rs", text).len(),
            1
        );
    }

    #[test]
    fn an_import_alias_does_not_hide_a_grant() {
        for text in [
            "use registry_blob::ReadGrant as G;\nlet g = G::membership(d);",
            "use registry_blob::{BlobBody, ReadGrant};",
            "fn f(g: &registry_blob::ReadGrant) {}",
        ] {
            assert_eq!(
                source_violations("crates/registry-server/src/x.rs", text).len(),
                1,
                "{text}"
            );
        }
        assert!(
            source_violations("crates/registry-server/src/x.rs", "struct MyReadGrants;").is_empty(),
            "only the identifier itself counts"
        );
    }

    #[test]
    fn a_suite_that_ci_never_runs_on_postgres_is_named() {
        let suite = |name: &str, text: &str| (name.to_owned(), text.to_owned());
        let suites = [
            suite("both", "for b in backends() {}"),
            suite("elsewhere", "for b in backends() {}"),
            suite("forgotten", "for b in backends() {}"),
            suite("commented", "for b in backends() {}"),
            suite("sqlite_only", "fn t() {}"),
        ];
        let workflow = "on: push\njobs:\n  sqlite:\n    steps:\n      - run: cargo test --test forgotten\n  \
            postgres:\n    env:\n      REGISTRY_TEST_POSTGRES_URL: x\n    steps:\n      \
            # --test commented\n      - run: cargo test --test both --locked\n";
        let other = "jobs:\n  load:\n    env:\n      REGISTRY_TEST_POSTGRES_URL: x\n    steps:\n      \
            - run: cargo test --test other --test elsewhere\n";
        let problems = postgres_suites_not_run(&suites, &[workflow.to_owned(), other.to_owned()]);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("--test forgotten"));
        assert!(problems[1].contains("--test commented"));
    }
}

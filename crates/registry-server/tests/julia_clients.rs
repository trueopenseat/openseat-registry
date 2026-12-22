//! E09 story 9.1 crit 3 and 5 (R4, R7; OKR-1): client conformance with
//! the pinned official Julia (`PINNED_JULIA`), run as the real program
//! against a registry started here, on SQLite and (with
//! `REGISTRY_TEST_POSTGRES_URL`) Postgres. Scenarios: `Pkg.Registry.add`
//! of a private registry and `Pkg.add` with an `auth.toml` whose access
//! token has expired (Pkg refreshes once at `refresh_url`, then installs);
//! `Pkg.update` to a newly published version; a depot without `auth.toml`
//! and one whose refresh token is revoked both refused with the uniform
//! `401`. Also: the registry's `Compat.toml` ranges read by Pkg as the
//! `[compat]` entries they came from, and the high-risk check of the
//! ticket's Notes, the server's tree hash of 50 package tarballs of the
//! General registry (conformance/client/julia/general-sample.toml) against
//! the hash General names, fetched from pkg.julialang.org with `curl`.
//!
//! The client is `REGISTRY_TEST_JULIA` (else `julia` on `PATH`). With
//! `REGISTRY_TEST_REQUIRE_JULIA=1` (the `julia-clients` CI job) a missing
//! or other Julia fails the run; otherwise its absence is reported and the
//! scenarios are not run, as the R scenarios are. The report is written to
//! `<CARGO_TARGET_TMPDIR>/conformance/julia-client-report.json`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::backends;
use common::julia::{self, core, utils};
use registry_types::time::OffsetClock;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The exact Julia the scenarios are pinned to (ci.yml `julia-clients`
/// installs its official build and checks its published sha256).
const PINNED_JULIA: &str = "1.13.5";

/// The pinned Julia, or `None` (reported) when it is absent and not
/// required.
fn julia_bin() -> Option<PathBuf> {
    let required = std::env::var("REGISTRY_TEST_REQUIRE_JULIA").as_deref() == Ok("1");
    let bin = std::env::var("REGISTRY_TEST_JULIA")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "julia".to_owned());
    let found = std::process::Command::new(&bin)
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
    let problem = match &found {
        None => format!("no Julia at `{bin}`"),
        Some(v) if v != &format!("julia version {PINNED_JULIA}") => {
            format!("`{v}` is not the pinned Julia {PINNED_JULIA}")
        }
        Some(_) => return Some(PathBuf::from(bin)),
    };
    assert!(!required, "REGISTRY_TEST_REQUIRE_JULIA=1: {problem}");
    eprintln!("{problem}: the Julia client scenarios are not run");
    record(json!({ "scenario": "all", "run": false, "why": problem }));
    None
}

fn report() -> &'static Mutex<Vec<Value>> {
    static R: Mutex<Vec<Value>> = Mutex::new(Vec::new());
    &R
}

fn record(v: Value) {
    let mut r = report().lock().unwrap_or_else(|e| e.into_inner());
    r.push(v);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(
        dir.join("julia-client-report.json"),
        serde_json::to_vec_pretty(&json!({ "julia": PINNED_JULIA, "runs": *r }))
            .unwrap_or_default(),
    );
}

/// One Julia process.
struct Run {
    ok: bool,
    out: String,
}

/// Runs `script` with `args` in a depot of its own (`depot`), `server`
/// as `JULIA_PKG_SERVER`; only the registry started here is reachable to
/// it as a Pkg server.
async fn run_julia(bin: &Path, depot: &Path, server: &str, script: &str, args: &[&str]) -> Run {
    let (bin, depot, server, script) = (
        bin.to_owned(),
        depot.to_owned(),
        server.to_owned(),
        script.to_owned(),
    );
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        let o = std::process::Command::new(bin)
            .args(["--startup-file=no", "--history-file=no", "-e", &script])
            .args(&args)
            .env("JULIA_DEPOT_PATH", &depot)
            .env("JULIA_PKG_SERVER", &server)
            .env("JULIA_PKG_PRECOMPILE_AUTO", "0")
            .env("JULIA_PKG_SERVER_REGISTRY_PREFERENCE", "eager")
            .env("NO_PROXY", "127.0.0.1,localhost")
            .env("no_proxy", "127.0.0.1,localhost")
            .output()
            .expect("julia runs");
        Run {
            ok: o.status.success(),
            out: format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
        }
    })
    .await
    .unwrap()
}

/// `depot/servers/<host>/auth.toml`, where Pkg reads it for `server`.
fn write_auth(depot: &Path, base: &str, text: &str) {
    let host = base.trim_start_matches("http://").replace(':', "_");
    let dir = depot.join("servers").join(host);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("auth.toml"), text).unwrap();
}

fn read_auth(depot: &Path, base: &str) -> toml::Table {
    let host = base.trim_start_matches("http://").replace(':', "_");
    std::fs::read_to_string(depot.join("servers").join(host).join("auth.toml"))
        .unwrap()
        .parse()
        .unwrap()
}

const ADD: &str = r#"
using Pkg, UUIDs
Pkg.Registry.add(Pkg.RegistrySpec(uuid = UUID(ARGS[1])))
Pkg.activate(ARGS[2])
Pkg.add("AcmeUtils")
using AcmeUtils
println("GREET ", AcmeUtils.greet())
"#;

const UPDATE: &str = r#"
using Pkg
Pkg.activate(ARGS[1])
Pkg.update()
using AcmeUtils
println("GREET ", AcmeUtils.greet())
"#;

async fn issued_access(reg: &common::Reg, after: i64) -> usize {
    reg.events(after)
        .await
        .iter()
        .filter(|e| e["type"] == "token.issued" && e["payload"]["kind"] == "julia_access")
        .count()
}

/// Crit 3 and 5: registry add and `Pkg.add` through an expired access
/// token and its refresh, `Pkg.update` to a new version, and the uniform
/// 401 for a depot without credentials and for a revoked refresh token.
#[tokio::test(flavor = "multi_thread")]
async fn pkg_adds_and_updates_from_a_private_registry_with_refresh() {
    let Some(bin) = julia_bin() else { return };
    for b in backends() {
        let clock = Arc::new(OffsetClock::default());
        let (reg, _scan) = julia::start_clocked(b, "", clock.clone()).await;
        julia::repo(&reg, "internal-jl", "private").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        julia::publish(&reg, "internal-jl", &utils("0.3.0")).await;
        let (_, created) = julia::refresh_token(&reg, "ada", "internal-jl").await;
        let refresh = created["token"].as_str().unwrap().to_owned();
        let registry = julia::wait_registry(&reg, "internal-jl", &reg.token, |r| {
            r.lists("AcmeUtils", "0.3.0")
        })
        .await;
        let server = format!("{}/default/internal-jl", reg.base);
        let refresh_url = format!("{}/oauth/julia/refresh", reg.base);

        // An access token that expired an hour ago (server time moves on
        // two hours), as an `auth.toml` last written then.
        let first = julia::refresh(&reg, &refresh).await;
        let old_access = julia::auth_toml(&String::from_utf8_lossy(&first.body))["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        clock.set(registry_types::time::now_ms() + 2 * 60 * 60 * 1000);
        let refused = julia::get(&reg, "/default/internal-jl/registries", &old_access).await;
        assert_eq!(
            refused.status,
            StatusCode::UNAUTHORIZED,
            "{b:?}: the old access token"
        );
        let work = tempfile::tempdir().unwrap();
        let depot = work.path().join("depot");
        let env = work.path().join("env");
        let then = registry_types::time::now_ms() / 1000 - 3600;
        write_auth(
            &depot,
            &reg.base,
            &format!(
                "access_token = \"{old_access}\"\nexpires_at = {then}\nrefresh_token = \"{refresh}\"\nrefresh_url = \"{refresh_url}\"\n"
            ),
        );
        let seq = reg.last_seq().await;
        let r = run_julia(
            &bin,
            &depot,
            &server,
            ADD,
            &[&registry.uuid, env.to_str().unwrap()],
        )
        .await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "registry add and Pkg.add with refresh", "ok": r.ok }),
        );
        assert!(r.ok, "{b:?}: {}", r.out);
        assert!(r.out.contains("GREET AcmeUtils 0.3.0"), "{}", r.out);
        assert_eq!(
            issued_access(&reg, seq).await,
            1,
            "{b:?}: Pkg refreshed once: {}",
            r.out
        );
        let auth = read_auth(&depot, &reg.base);
        assert_ne!(auth["access_token"].as_str(), Some(old_access.as_str()));
        assert_eq!(auth["refresh_token"].as_str(), Some(refresh.as_str()));
        let exp = auth["expires_at"]
            .as_float()
            .map(|f| f as i64)
            .or_else(|| auth["expires_at"].as_integer());
        assert!(
            exp.unwrap() > registry_types::time::now_ms() / 1000 + 3000,
            "{auth:?}"
        );

        // A new version, and `Pkg.update` takes it (no refresh: the access
        // token has most of an hour).
        julia::publish(&reg, "internal-jl", &utils("0.4.0").payload("!")).await;
        let seq = reg.last_seq().await;
        let r = run_julia(&bin, &depot, &server, UPDATE, &[env.to_str().unwrap()]).await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "Pkg.update to a new version", "ok": r.ok }),
        );
        assert!(r.ok, "{b:?}: {}", r.out);
        assert!(r.out.contains("GREET AcmeUtils 0.4.0!"), "{}", r.out);
        assert_eq!(issued_access(&reg, seq).await, 0);

        // The `auth.toml` the token API answered, written as it is: Pkg
        // refreshes before its first request and installs.
        let issued = work.path().join("issued");
        write_auth(&issued, &reg.base, created["auth_toml"].as_str().unwrap());
        let seq = reg.last_seq().await;
        let r = run_julia(
            &bin,
            &issued,
            &server,
            ADD,
            &[&registry.uuid, work.path().join("env1").to_str().unwrap()],
        )
        .await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "the issued auth.toml as it is", "ok": r.ok }),
        );
        assert!(r.ok, "{b:?}: {}", r.out);
        assert!(r.out.contains("GREET AcmeUtils 0.4.0!"), "{}", r.out);
        assert_eq!(issued_access(&reg, seq).await, 1);

        // A depot without credentials: the uniform 401, nothing installed.
        let bare = work.path().join("bare");
        let r = run_julia(
            &bin,
            &bare,
            &server,
            ADD,
            &[&registry.uuid, work.path().join("env2").to_str().unwrap()],
        )
        .await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "no auth.toml: uniform 401", "ok": !r.ok }),
        );
        assert!(!r.ok, "{b:?}: {}", r.out);
        assert!(r.out.contains("401"), "{}", r.out);

        // A revoked refresh token: refused at refresh_url, nothing minted.
        let rid = created["id"].as_str().unwrap();
        let rv = reg
            .send(
                reg.http
                    .delete(format!("{}/api/v1/tokens/{rid}", reg.base))
                    .bearer_auth(&reg.token),
            )
            .await;
        assert_eq!(rv.status, StatusCode::NO_CONTENT);
        let revoked = work.path().join("revoked");
        write_auth(
            &revoked,
            &reg.base,
            &format!(
                "access_token = \"{old_access}\"\nexpires_at = {then}\nrefresh_token = \"{refresh}\"\nrefresh_url = \"{refresh_url}\"\n"
            ),
        );
        let seq = reg.last_seq().await;
        let r = run_julia(
            &bin,
            &revoked,
            &server,
            ADD,
            &[&registry.uuid, work.path().join("env3").to_str().unwrap()],
        )
        .await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "revoked refresh token: 401", "ok": !r.ok }),
        );
        assert!(!r.ok, "{b:?}: {}", r.out);
        assert!(r.out.contains("401"), "{}", r.out);
        assert_eq!(issued_access(&reg, seq).await, 0);
        assert_eq!(
            julia::refresh(&reg, &refresh).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
}

/// The registry's `Compat.toml` ranges are, to Pkg, the `[compat]`
/// entries they were converted from: `VersionSpec(range)` equals
/// `semver_spec(entry)` for every form Pkg 1.13 takes.
#[tokio::test(flavor = "multi_thread")]
async fn compat_ranges_read_as_pkg_reads_the_project() {
    let Some(bin) = julia_bin() else { return };
    let specs = [
        "1",
        "1.6",
        "0.21",
        "0.0.3",
        "0.0",
        "0",
        "^1.2.3",
        "~1.2.3",
        "~1.2",
        "~1",
        "~0.2",
        "~0",
        "=1.2.3",
        "=1.2",
        ">= 1.2",
        "≥0.3",
        ">=0",
        "< 2",
        "<1.2",
        "<1.2.3",
        "<0.0.1",
        "<1.0.0",
        "1.2 - 2.3.4",
        "0.5 - 0.6",
        "1 - 2",
        "0.21, 1",
        "1.6, 2",
        "v1.2",
        "^v1",
        "0.2.1",
        "^0.0",
        "1.2.3",
        "0.3, 0.4, 0.5",
    ];
    let mut lines = String::new();
    for s in specs {
        let v = registry_eco_julia::compat::registry_value(
            &registry_eco_julia::compat::ranges(s).unwrap(),
        );
        lines.push_str(&format!("{}\t{v}\n", s));
    }
    let work = tempfile::tempdir().unwrap();
    let file = work.path().join("specs.tsv");
    std::fs::write(&file, lines).unwrap();
    let script = r#"
using Pkg
bad = 0
for line in eachline(ARGS[1])
    spec, json = split(line, '\t')
    v = eval(Meta.parse(replace(json, "[" => "String[")))
    ours = Pkg.Versions.VersionSpec(v)
    theirs = Pkg.Types.semver_spec(String(spec))
    if ours != theirs
        global bad += 1
        println("MISMATCH ", spec, " => ", v, ": ", ours, " vs ", theirs)
    end
end
println("CHECKED bad=", bad)
exit(bad == 0 ? 0 : 1)
"#;
    let depot = work.path().join("depot");
    let r = run_julia(&bin, &depot, "", script, &[file.to_str().unwrap()]).await;
    record(json!({ "scenario": "compat ranges equal semver_spec", "ok": r.ok }));
    assert!(r.ok && r.out.contains("CHECKED bad=0"), "{}", r.out);
}

/// Code review 9.1 F126: Pkg reads each key of a registry's `Deps.toml`
/// and `Compat.toml` as a `VersionRange`, which no pre-release or build
/// version is; the type refuses those at upload, and every version it
/// takes is a range to Pkg.
#[tokio::test(flavor = "multi_thread")]
async fn versions_the_type_takes_are_ranges_to_pkg() {
    let Some(bin) = julia_bin() else { return };
    let versions = [
        "0.3.0",
        "1.0.0",
        "10.20.30",
        "1.0.0-rc.1",
        "0.4.0-DEV",
        "1.0.0+b",
    ];
    let mut lines = String::new();
    for v in versions {
        let taken = registry_eco_julia::name::version(v).is_some();
        lines.push_str(&format!("{v}\t{taken}\n"));
    }
    let work = tempfile::tempdir().unwrap();
    let file = work.path().join("versions.tsv");
    std::fs::write(&file, lines).unwrap();
    let script = r#"
using Pkg
bad = 0
for line in eachline(ARGS[1])
    v, taken = split(line, '\t')
    range = try
        Pkg.Versions.VersionRange(String(v)); true
    catch
        false
    end
    if range != (taken == "true")
        global bad += 1
        println("MISMATCH ", v, ": a range to Pkg = ", range, ", taken = ", taken)
    end
end
println("CHECKED bad=", bad)
exit(bad == 0 ? 0 : 1)
"#;
    let depot = work.path().join("depot");
    let r = run_julia(&bin, &depot, "", script, &[file.to_str().unwrap()]).await;
    record(json!({ "scenario": "versions taken are Pkg ranges", "ok": r.ok }));
    assert!(r.ok && r.out.contains("CHECKED bad=0"), "{}", r.out);
    assert!(registry_eco_julia::name::version("1.0.0-rc.1").is_none());
}

/// Code review 9.1 F154: the registries of `a-b/c` and `a/b-c`, whose
/// names fold alike, both stay installed in one depot (Pkg replaces an
/// installed registry of the same name), and `pkg> registry rm <name>`
/// takes the name (the REPL reads a registry name as `\w+`).
#[tokio::test(flavor = "multi_thread")]
async fn registries_whose_names_fold_alike_both_stay_installed() {
    let Some(bin) = julia_bin() else { return };
    for b in backends() {
        let (reg, _scan) = julia::start(b, "").await;
        let mut regs = Vec::new();
        for (org, repo) in [("a-b", "c"), ("a", "b-c")] {
            let r = reg.post("/api/v1/orgs", json!({ "name": org })).await;
            assert!(r.status.is_success(), "{}", r.json());
            let r = reg
                .post(
                    &format!("/api/v1/orgs/{org}/repos"),
                    json!({ "name": repo, "kind": "hosted", "repo_type": "julia",
                            "visibility": "public" }),
                )
                .await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
            let path = format!("/{org}/{repo}/registries");
            let mut line = String::new();
            for _ in 0..800 {
                let got = reg.get(&path).await;
                if got.status == StatusCode::OK {
                    line = String::from_utf8_lossy(&got.body).trim().to_owned();
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            let uuid = line
                .strip_prefix("/registry/")
                .and_then(|r| r.split('/').next())
                .unwrap_or_else(|| panic!("{path}: {line:?}"))
                .to_owned();
            regs.push((format!("{}/{org}/{repo}", reg.base), uuid));
        }
        let work = tempfile::tempdir().unwrap();
        let depot = work.path().join("depot");
        let add = "using Pkg, UUIDs\nPkg.Registry.add(Pkg.RegistrySpec(uuid = UUID(ARGS[1])))\n";
        for (server, uuid) in &regs {
            let r = run_julia(&bin, &depot, server, add, &[uuid]).await;
            assert!(r.ok, "{b:?}: {}", r.out);
        }
        let list = r#"
using Pkg
for r in Pkg.Registry.reachable_registries()
    println("REG ", r.name, " ", r.uuid)
end
"#;
        let installed = |out: &str| -> Vec<(String, String)> {
            out.lines()
                .filter_map(|l| l.strip_prefix("REG "))
                .filter_map(|l| l.split_once(' '))
                .map(|(n, u)| (n.to_owned(), u.to_owned()))
                .collect()
        };
        let r = run_julia(&bin, &depot, &regs[0].0, list, &[]).await;
        let both = installed(&r.out);
        for (_, uuid) in &regs {
            assert!(
                both.iter().any(|(_, u)| u == uuid),
                "{b:?}: {both:?} {}",
                r.out
            );
        }
        let first = both
            .iter()
            .find(|(_, u)| *u == regs[0].1)
            .map(|(n, _)| n.clone())
            .unwrap();
        let rm = "using Pkg\nPkg.REPLMode.pkgstr(\"registry rm \" * ARGS[1])\n";
        let r = run_julia(&bin, &depot, &regs[0].0, rm, &[&first]).await;
        assert!(r.ok, "{b:?}: registry rm {first}: {}", r.out);
        let r = run_julia(&bin, &depot, &regs[0].0, list, &[]).await;
        let left = installed(&r.out);
        assert!(!left.iter().any(|(_, u)| *u == regs[0].1), "{left:?}");
        assert!(left.iter().any(|(_, u)| *u == regs[1].1), "{left:?}");
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "registry names fold apart", "ok": true }),
        );
    }
}

/// Code review 9.1 F151: the type's standard-library table is what the
/// pinned Julia ships in `Sys.STDLIB`, name and UUID: the upgradable ones
/// (DelimitedFiles, Statistics, which `Pkg.Types.stdlibs()` leaves out)
/// included.
#[tokio::test(flavor = "multi_thread")]
async fn the_stdlib_table_is_the_pinned_julias() {
    let Some(bin) = julia_bin() else { return };
    let script = r#"
using TOML
for d in readdir(Sys.STDLIB)
    f = joinpath(Sys.STDLIB, d, "Project.toml")
    isfile(f) || continue
    p = TOML.parsefile(f)
    println("STDLIB ", p["name"], " ", p["uuid"])
end
"#;
    let work = tempfile::tempdir().unwrap();
    let r = run_julia(&bin, &work.path().join("depot"), "", script, &[]).await;
    assert!(r.ok, "{}", r.out);
    let mut theirs: Vec<(String, String)> = r
        .out
        .lines()
        .filter_map(|l| l.strip_prefix("STDLIB "))
        .filter_map(|l| l.split_once(' '))
        .map(|(n, u)| (n.to_owned(), u.to_owned()))
        .collect();
    theirs.sort();
    let ours: Vec<(String, String)> = registry_eco_julia::stdlib::STDLIBS
        .iter()
        .map(|(n, u)| ((*n).to_owned(), (*u).to_owned()))
        .collect();
    record(json!({ "scenario": "stdlib table", "ok": ours == theirs, "count": ours.len() }));
    assert_eq!(ours, theirs);
}

/// Code review 9.1 F128: the member kinds an uploaded tarball may hold
/// that General's never do (hard links, directory entries, `./` names,
/// mode 0744), hashed by the pinned Pkg (`Tar.tree_hash`, and
/// `GitTools.tree_hash` of what `Tar.extract` unpacks): the type's hash is
/// Pkg's for every tarball it takes, and a hard link whose owner execute
/// bit is not its target's (Pkg's hash then differs from git's) is
/// refused.
#[tokio::test(flavor = "multi_thread")]
async fn uploaded_member_kinds_hash_as_pkg_hashes_them() {
    use registry_eco_julia::fixture::{Member, file, tgz};
    let Some(bin) = julia_bin() else { return };
    let f = |path: &str, mode: u32, text: &str| Member::File {
        path: path.into(),
        mode,
        bytes: text.as_bytes().to_vec(),
    };
    let hard = |path: &str, target: &str, mode: u32| Member::HardLink {
        path: path.into(),
        target: target.into(),
        mode,
    };
    let cases: Vec<(&str, Vec<Member>)> = vec![
        (
            "mixed",
            vec![
                file("Project.toml", "x\n"),
                f("./bin/run.sh", 0o755, "#!/bin/sh\necho hi\n"),
                Member::Symlink {
                    path: "bin/run".into(),
                    target: "run.sh".into(),
                },
                hard("copy.toml", "./Project.toml", 0o644),
                Member::Dir {
                    path: "empty".into(),
                },
                Member::Dir {
                    path: "./deep/er".into(),
                },
                file("a.txt", "1\n"),
                file("a/b", "2\n"),
                f("ex744", 0o744, "e\n"),
            ],
        ),
        (
            "exec_link",
            vec![
                file("Project.toml", "x\n"),
                f("bin/run.sh", 0o755, "#!/bin/sh\n"),
                hard("bin/again", "bin/run.sh", 0o700),
            ],
        ),
        (
            "link_gains_exec",
            vec![
                file("Project.toml", "x\n"),
                hard("copy.toml", "Project.toml", 0o755),
            ],
        ),
        (
            "link_loses_exec",
            vec![
                file("Project.toml", "x\n"),
                f("bin/run.sh", 0o755, "#!/bin/sh\n"),
                hard("bin/again", "bin/run.sh", 0o644),
            ],
        ),
    ];
    let work = tempfile::tempdir().unwrap();
    for (name, members) in &cases {
        std::fs::write(work.path().join(format!("{name}.tar.gz")), tgz(members)).unwrap();
    }
    let script = r#"
using Pkg, Tar
for f in sort(readdir(ARGS[1]))
    endswith(f, ".tar.gz") || continue
    p = joinpath(ARGS[1], f)
    h = open(io -> Tar.tree_hash(io; skip_empty=true), `gzip -dc $p`)
    x = mktempdir()
    open(io -> Tar.extract(io, x), `gzip -dc $p`)
    println("HASH ", f, " ", h, " ", bytes2hex(Pkg.GitTools.tree_hash(x)))
end
"#;
    let depot = work.path().join("depot");
    let r = run_julia(&bin, &depot, "", script, &[work.path().to_str().unwrap()]).await;
    assert!(r.ok, "{}", r.out);
    let pkg: std::collections::BTreeMap<String, (String, String)> = r
        .out
        .lines()
        .filter_map(|l| l.strip_prefix("HASH "))
        .filter_map(|l| {
            let mut w = l.split(' ');
            Some((
                w.next()?.trim_end_matches(".tar.gz").to_owned(),
                (w.next()?.to_owned(), w.next()?.to_owned()),
            ))
        })
        .collect();
    assert_eq!(pkg.len(), cases.len(), "{}", r.out);
    for (name, members) in &cases {
        let (tar_jl, extracted) = &pkg[*name];
        assert_eq!(tar_jl, extracted, "{name}: Pkg agrees with itself");
        match registry_eco_julia::tree::walk(tgz(members).as_slice()) {
            Ok(w) => assert_eq!(&w.tree_hash, tar_jl, "{name}"),
            Err(e) => {
                assert!(name.starts_with("link_"), "{name}: {e}");
                assert!(e.contains("owner execute bit"), "{name}: {e}");
            }
        }
    }
    record(json!({ "scenario": "uploaded member kinds hash as Pkg", "ok": true }));
}

/// The ticket's high-risk check: for 50 General package versions (with
/// symbolic links and executable files), the server's git tree hash of the
/// tarball the Pkg server serves equals the hash General names.
#[tokio::test(flavor = "multi_thread")]
async fn general_tarballs_hash_as_general_names_them() {
    let Some(_) = julia_bin() else { return };
    let sample: toml::Table = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/client/julia/general-sample.toml"),
    )
    .unwrap()
    .parse()
    .unwrap();
    let pkgs = sample["package"].as_array().unwrap();
    assert_eq!(pkgs.len(), 50);
    let work = tempfile::tempdir().unwrap();
    let (mut links, mut execs) = (0, 0);
    for p in pkgs {
        let (name, uuid, tree) = (
            p["name"].as_str().unwrap(),
            p["uuid"].as_str().unwrap(),
            p["tree"].as_str().unwrap(),
        );
        let dest = work.path().join(format!("{name}.tar.gz"));
        let url = format!("https://pkg.julialang.org/package/{uuid}/{tree}");
        let o = std::process::Command::new("curl")
            .args(["-fsSL", "--retry", "3", "-o", dest.to_str().unwrap(), &url])
            .output()
            .expect("curl is needed here");
        assert!(
            o.status.success(),
            "{url}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let bytes = std::fs::read(&dest).unwrap();
        let w = registry_eco_julia::tree::walk(bytes.as_slice())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(w.tree_hash, tree, "{name}");
        links += p["links"].as_integer().unwrap();
        execs += p["executables"].as_integer().unwrap();
        std::fs::remove_file(&dest).unwrap();
    }
    assert!(
        links > 0 && execs > 0,
        "the sample holds links and executables"
    );
    record(
        json!({ "scenario": "General tree hashes", "ok": true, "packages": 50, "links": links, "executables": execs }),
    );
}

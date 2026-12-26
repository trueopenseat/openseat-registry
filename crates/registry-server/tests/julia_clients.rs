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
//! Story 9.2 (R5-R7): `Pkg.add` through a proxy of a fixture Pkg server
//! (an artifact, a build version), from each member of a virtual (no
//! General package standing in for a hosted one), from a dated view, the
//! hold versus Pkg's own tries, a quarantined artifact, and the proxy's
//! mirror of a recorded General sample read by Pkg as General itself.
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

// ---- Story 9.2: the General proxy, virtuals and dated views ----

/// Adds the registries `ARGS[1]` (UUIDs, comma-separated) and the
/// packages `ARGS[3:end]` to the environment `ARGS[2]`, loads each, and
/// prints every dependency's version and whether each artifact named by
/// `ARTIFACTS` (tree hashes, comma-separated) is installed.
const PROXY_ADD: &str = r#"
using Pkg, UUIDs
for u in split(ARGS[1], ",")
    Pkg.Registry.add(Pkg.RegistrySpec(uuid = UUID(u)))
end
Pkg.activate(ARGS[2])
Pkg.add(ARGS[3:end])
for name in ARGS[3:end]
    m = Base.require(Main, Symbol(name))
    println("GREET ", Base.invokelatest(getfield(m, :greet)))
end
for (u, d) in Pkg.dependencies()
    println("DEP ", d.name, " ", d.version)
end
for h in split(get(ENV, "ARTIFACTS", ""), ",", keepempty = false)
    println("ARTIFACT ", h, " ", isdir(joinpath(DEPOT_PATH[1], "artifacts", h)))
end
"#;

async fn run_with_env(
    bin: &Path,
    depot: &Path,
    server: &str,
    script: &str,
    args: &[&str],
    env: &[(&str, &str)],
) -> Run {
    let (bin, depot, server, script) = (
        bin.to_owned(),
        depot.to_owned(),
        server.to_owned(),
        script.to_owned(),
    );
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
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
            .envs(env)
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

/// Crit 1 and 5 (R5, R7): `Pkg.add` of a package with an artifact, and
/// of a version General keeps as a build (`0.3.0+0`), through the proxy
/// at its 30 s hold: the registry, both packages and the artifact are
/// fetched, scanned and served, the install completes, and every
/// first fetch is served within the hold.
#[tokio::test(flavor = "multi_thread")]
async fn pkg_adds_through_the_general_proxy_with_an_artifact() {
    let Some(bin) = julia_bin() else { return };
    for b in backends() {
        let g = common::julia_upstream::general().await;
        let (reg, _scan) = julia::start(b, "").await;
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        let work = tempfile::tempdir().unwrap();
        let server = format!("{}/default/general-proxy", reg.base);
        let started = std::time::Instant::now();
        let r = run_with_env(
            &bin,
            &work.path().join("depot"),
            &server,
            PROXY_ADD,
            &[
                registry_eco_julia::fixture::GENERAL_UUID,
                work.path().join("env").to_str().unwrap(),
                "HelloArt",
                "Example",
            ],
            &[("ARTIFACTS", &g.artifact)],
        )
        .await;
        let secs = started.elapsed().as_secs();
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "Pkg.add through the General proxy (artifact, build version)", "ok": r.ok, "seconds": secs }),
        );
        assert!(r.ok, "{b:?}: {}", r.out);
        assert!(r.out.contains("GREET HelloArt 1.0.0"), "{}", r.out);
        assert!(r.out.contains("DEP Example 0.3.0+0"), "{}", r.out);
        assert!(
            r.out.contains(&format!("ARTIFACT {} true", g.artifact)),
            "{}",
            r.out
        );
        for (pkg, version) in [("HelloArt", "1.0.0"), ("Example", "0.3.0+0")] {
            reg.wait_file_state("general-proxy", pkg, version, "published")
                .await;
        }
        let art = registry_eco_julia::name::artifact_package(&g.artifact);
        reg.wait_file_state("general-proxy", &art, &g.artifact, "published")
            .await;
        assert_eq!(g.up.hits(&format!("/artifact/{}", g.artifact)), 1);
        reg.stop().await;
        g.up.stop();
    }
}

/// Crit 3 (AD-12; code review 9.1 F151): through the virtual `julia`
/// (`internal-jl`, then `general-proxy`), Pkg adds both registries and a
/// package from each, each installed from its member; General's
/// `Impostor` carries the hosted `AcmeCore`'s UUID at a higher version
/// and General's `AcmeUtils` the hosted name: Pkg installs the hosted
/// ones and cannot add the impostor.
#[tokio::test(flavor = "multi_thread")]
async fn pkg_adds_from_each_member_of_a_virtual_and_no_impostor() {
    let Some(bin) = julia_bin() else { return };
    for b in backends() {
        let g = common::julia_upstream::general().await;
        g.up.add(&registry_eco_julia::fixture::Pkg::new(
            "AcmeUtils",
            "8b9c0d1e-2f3a-4b4c-9d5e-6f7a8b9c0d1e",
            "9.0.0",
        ));
        g.up.add(&registry_eco_julia::fixture::Pkg::new(
            "Impostor",
            julia::CORE,
            "9.0.0",
        ));
        let (reg, _scan) = julia::start(b, "").await;
        julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        // Its compat admits the impostor's 9.0.0 (code review 9.2 F354): only
        // the shadowing keeps Pkg from resolving AcmeCore's UUID to it.
        let mut wide = utils("0.3.0");
        for (n, c) in &mut wide.compat {
            if n == "AcmeCore" {
                *c = "0.1, 9".to_owned();
            }
        }
        julia::publish(&reg, "internal-jl", &wide).await;
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::virtual_of(&reg, "julia", &["internal-jl", "general-proxy"]).await;
        let regs = julia::wait_registries(&reg, "/default/julia", |r| {
            r.len() == 2 && r[0].lists("AcmeUtils", "0.3.0") && r[1].lists("Example", "0.2.0")
        })
        .await;
        let compat: toml::Table = regs[0].files["A/AcmeUtils/Compat.toml"].parse().unwrap();
        assert!(
            compat
                .values()
                .any(|t| t["AcmeCore"].as_array().is_some_and(|a| a.len() == 2)
                    || t["AcmeCore"].as_str().is_some_and(|c| c.contains('9'))),
            "the hosted compat admits 9: {compat:?}"
        );
        let uuids = format!("{},{}", regs[0].uuid, regs[1].uuid);
        let work = tempfile::tempdir().unwrap();
        let depot = work.path().join("depot");
        let server = format!("{}/default/julia", reg.base);
        let env = work.path().join("env");
        let r = run_with_env(
            &bin,
            &depot,
            &server,
            PROXY_ADD,
            &[&uuids, env.to_str().unwrap(), "AcmeUtils", "Example"],
            &[],
        )
        .await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "Pkg.add from each member of a virtual", "ok": r.ok }),
        );
        assert!(r.ok, "{b:?}: {}", r.out);
        assert!(r.out.contains("GREET AcmeUtils 0.3.0"), "{}", r.out);
        assert!(r.out.contains("DEP AcmeCore 0.1.0"), "{}", r.out);
        assert!(r.out.contains("DEP Example 0.3.0+0"), "{}", r.out);
        assert!(!r.out.contains("Impostor"), "{}", r.out);
        // The impostor is in no registry Pkg reads through the virtual.
        let r = run_with_env(
            &bin,
            &depot,
            &server,
            PROXY_ADD,
            &[
                &uuids,
                work.path().join("env2").to_str().unwrap(),
                "Impostor",
            ],
            &[],
        )
        .await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "a General package under a hosted UUID is not installable through the virtual", "ok": !r.ok }),
        );
        assert!(!r.ok, "{b:?}: {}", r.out);
        assert!(r.out.contains("Impostor"), "{}", r.out);
        reg.stop().await;
        g.up.stop();
    }
}

/// Crit 4 and 5 (R6, R7; AD-17): `Pkg.add` from `julia@<D>` installs the
/// version published by day D; the live path installs the newer one.
#[tokio::test(flavor = "multi_thread")]
async fn pkg_adds_from_a_dated_view_of_the_virtual() {
    let Some(bin) = julia_bin() else { return };
    for b in backends() {
        let g = common::julia_upstream::general().await;
        let day = "2030-03-10";
        let midnight = registry_types::time::parse_utc_date(day).unwrap();
        let clock = Arc::new(OffsetClock::at(midnight + 22 * 3_600_000));
        let (reg, _scan) = julia::start_clocked(b, "", clock.clone()).await;
        julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        julia::publish(&reg, "internal-jl", &utils("0.3.0")).await;
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::virtual_of(&reg, "julia", &["internal-jl", "general-proxy"]).await;
        julia::wait_registries(&reg, "/default/julia", |r| r.len() == 2).await;
        clock.set(midnight + 25 * 3_600_000);
        reg.wait_closed(day).await;
        julia::publish(&reg, "internal-jl", &utils("0.4.0").payload("!")).await;
        let dated = format!("/default/julia@{day}");
        // The proxy had synced by the day and fetched nothing: its
        // registry is listed empty, under General's UUID and name, which
        // its sync recorded (code review 9.2 F370, F342), never under a
        // hosted-style UUID; a depot that installs it keeps General's
        // place, so a live General cannot step in and resolve versions the
        // day does not have.
        let regs = julia::wait_registries(&reg, &dated, |r| r.len() == 2).await;
        assert!(regs[0].lists("AcmeUtils", "0.3.0"));
        assert!(!regs[0].lists("AcmeUtils", "0.4.0"));
        assert_eq!(
            regs[1].uuid,
            registry_eco_julia::fixture::GENERAL_UUID,
            "{b:?}"
        );
        let general: toml::Table = regs[1].files["Registry.toml"].parse().unwrap();
        assert_eq!(general["name"].as_str(), Some("General"));
        assert!(
            general["packages"].as_table().is_some_and(|p| p.is_empty()),
            "{b:?}: {general:?}"
        );
        let work = tempfile::tempdir().unwrap();
        let r = run_with_env(
            &bin,
            &work.path().join("depot"),
            &format!("{}{dated}", reg.base),
            PROXY_ADD,
            &[
                &format!("{},{}", regs[0].uuid, regs[1].uuid),
                work.path().join("env").to_str().unwrap(),
                "AcmeUtils",
            ],
            &[],
        )
        .await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "Pkg.add from a dated view", "ok": r.ok }),
        );
        assert!(r.ok, "{b:?}: {}", r.out);
        assert!(r.out.contains("GREET AcmeUtils 0.3.0"), "{}", r.out);
        julia::wait_registries(&reg, "/default/julia", |r| r[0].lists("AcmeUtils", "0.4.0")).await;
        let r = run_with_env(
            &bin,
            &work.path().join("live"),
            &format!("{}/default/julia", reg.base),
            PROXY_ADD,
            &[
                &regs[0].uuid,
                work.path().join("env2").to_str().unwrap(),
                "AcmeUtils",
            ],
            &[],
        )
        .await;
        assert!(r.ok, "{b:?}: {}", r.out);
        assert!(r.out.contains("GREET AcmeUtils 0.4.0!"), "{}", r.out);
        reg.stop().await;
        g.up.stop();
    }
}

/// Crit 1, 2 and 5 (hold versus client timeout; AD-7): with scans slower
/// than a short hold, Pkg's `Pkg.add` fails. Pkg 1.13.5 tries a package
/// tarball once and prints nothing of the server's answer (then "no
/// repository URL", as it has no git URL to fall back to); it tries an
/// artifact three times a second apart and prints each source's status
/// line, where the type puts the code: `503 proxy.first_fetch_pending`.
/// Once the scans are done it installs. A quarantined artifact then fails
/// a fresh depot's install with `403 artifact.quarantined` in Pkg's error
/// while the artifact's own download host refuses; Pkg tries that host
/// after the server each time, and where it answers, installs from it
/// past the gate (code review 9.2 F341).
#[tokio::test(flavor = "multi_thread")]
async fn hold_versus_timeout_and_a_quarantined_artifact() {
    let Some(bin) = julia_bin() else { return };
    for b in backends() {
        // The artifact's own download URL is reachable and counts what
        // Pkg asks of it (code review 9.2 F341): refusing at first, as an
        // egress-blocked host does.
        let fallback = common::julia_upstream::FallbackHost::start().await;
        let g = common::julia_upstream::general_with_fallback(&fallback.url).await;
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), &julia::scanner()).await;
        let reg = common::start_text(b, dir, &text).await;
        let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
            &reg.base, &reg.token,
        ));
        let slow = registry_testkit::StubAdapter::new(client, "stub", "1", "slow").scripted(
            registry_testkit::Script {
                // Past Pkg's three tries of an artifact (each held 2 s,
                // a second apart).
                delay: Some(std::time::Duration::from_secs(12)),
                ..Default::default()
            },
        );
        let (_stop, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(slow.run(rx));
        julia::proxy(
            &reg,
            "general-proxy",
            &g.up.url,
            json!({ "first_fetch": { "hold": "2s" } }),
        )
        .await;
        let work = tempfile::tempdir().unwrap();
        let server = format!("{}/default/general-proxy", reg.base);
        let art = registry_eco_julia::name::artifact_package(&g.artifact);
        let add = |depot: &'static str, env: &'static str| {
            let (bin, server, work, artifact) = (
                bin.clone(),
                server.clone(),
                work.path().to_owned(),
                g.artifact.clone(),
            );
            async move {
                run_with_env(
                    &bin,
                    &work.join(depot),
                    &server,
                    PROXY_ADD,
                    &[
                        registry_eco_julia::fixture::GENERAL_UUID,
                        work.join(env).to_str().unwrap(),
                        "HelloArt",
                    ],
                    &[("ARTIFACTS", &artifact)],
                )
                .await
            }
        };
        // The package past the hold: Pkg gives up (it reads no body and
        // has no git URL to fall back to).
        let first = add("depot", "env").await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "hold shorter than the scan: Pkg fails", "ok": !first.ok, "out": first.out }),
        );
        assert!(!first.ok, "{b:?}: {}", first.out);
        // It failed on the held package, not on the registry (code review
        // 9.2 F356): the package was asked of the upstream, nothing of its
        // artifact was.
        assert!(first.out.contains("HelloArt"), "{}", first.out);
        assert!(
            g.up.hits(&format!(
                "/package/{}/{}",
                common::julia_upstream::HELLO,
                g.tree("HelloArt", "1.0.0")
            )) >= 1,
            "{}",
            first.out
        );
        assert_eq!(fallback.hits(), 0, "{}", first.out);
        reg.wait_file_state("general-proxy", "HelloArt", "1.0.0", "published")
            .await;
        // The package is ready; the artifact's first fetch is past the
        // hold of each of Pkg's three tries.
        let second = add("depot", "env").await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "artifact past the hold: Pkg shows the 503 code", "ok": !second.ok, "out": second.out }),
        );
        assert!(!second.ok, "{b:?}: {}", second.out);
        assert!(
            second.out.contains("503 proxy.first_fetch_pending"),
            "{}",
            second.out
        );
        // Pkg then turned to the artifact's own download URL, past the
        // gate (decision F341): only its refusal failed the install.
        let tried = fallback.hits();
        assert!(tried >= 1, "{b:?}: {}", second.out);
        let d = reg
            .wait_file_state("general-proxy", &art, &g.artifact, "published")
            .await;
        let third = add("depot", "env").await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "after the scans: Pkg installs", "ok": third.ok }),
        );
        assert!(third.ok, "{b:?}: {}", third.out);
        assert!(
            third.out.contains(&format!("ARTIFACT {} true", g.artifact)),
            "{}",
            third.out
        );

        // Quarantined: a fresh depot cannot install it, and says why.
        let q = reg
            .transition(d["id"].as_str().unwrap(), "quarantine")
            .await;
        assert!(q.status.is_success(), "{}", q.json());
        let fourth = add("fresh", "env3").await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "a quarantined artifact, its download host refusing: Pkg shows 403 artifact.quarantined", "ok": !fourth.ok, "out": fourth.out }),
        );
        assert!(!fourth.ok, "{b:?}: {}", fourth.out);
        assert!(
            fourth.out.contains("403 artifact.quarantined"),
            "{}",
            fourth.out
        );
        assert!(fallback.hits() > tried, "{b:?}: {}", fourth.out);
        // What happens where the download host is reachable (code review
        // 9.2 F341): Pkg installs the quarantined artifact
        // from it, past the gate. Recorded as the known behaviour; the
        // gate holds for artifacts only with egress to their hosts refused.
        fallback.serve(g.artifact_bytes.clone());
        let before = fallback.hits();
        let fifth = add("fresh2", "env4").await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "a quarantined artifact with its download host reachable: Pkg installs it from there (gate bypass, decision F341)", "ok": fifth.ok, "out": fifth.out }),
        );
        assert!(fallback.hits() > before, "{b:?}: {}", fifth.out);
        assert!(fifth.ok, "{b:?}: {}", fifth.out);
        assert!(
            fifth.out.contains(&format!("ARTIFACT {} true", g.artifact)),
            "{}",
            fifth.out
        );
        reg.stop().await;
        g.up.stop();
    }
}

/// The recorded sample of the real General registry
/// (`conformance/client/julia/general-registry-sample.json`, 16 packages
/// with build versions, weak deps and ranges of every shape, from
/// pkg.julialang.org on 2026-12-22): Pkg reads the proxy's mirror of it as
/// it reads General itself, version by version (tree hash, yank, deps,
/// compat with weak ones).
#[tokio::test(flavor = "multi_thread")]
async fn the_mirror_reads_to_pkg_as_general_reads() {
    let Some(bin) = julia_bin() else { return };
    let sample: Value = serde_json::from_slice(
        &std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../conformance/client/julia/general-registry-sample.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let mut files = std::collections::BTreeMap::new();
    let mut registry = format!(
        "name = \"{}\"\nuuid = \"{}\"\nrepo = \"https://github.com/JuliaRegistries/General.git\"\n\n[packages]\n",
        sample["registry"]["name"].as_str().unwrap(),
        sample["registry"]["uuid"].as_str().unwrap()
    );
    for (name, p) in sample["packages"].as_object().unwrap() {
        let path = p["path"].as_str().unwrap();
        registry.push_str(&format!(
            "{} = {{ name = \"{name}\", path = \"{path}\" }}\n",
            p["uuid"]
        ));
        for (f, text) in p["files"].as_object().unwrap() {
            files.insert(
                format!("{path}/{f}"),
                text.as_str().unwrap().as_bytes().to_vec(),
            );
        }
    }
    files.insert("Registry.toml".to_owned(), registry.into_bytes());
    let work = tempfile::tempdir().unwrap();
    let upstream_dir = work.path().join("General");
    for (path, bytes) in &files {
        let p = upstream_dir.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }
    const COMPARE: &str = r#"
using Pkg, UUIDs
const R = Pkg.Registry
up = R.RegistryInstance(ARGS[1])
Pkg.Registry.add(Pkg.RegistrySpec(uuid = up.uuid))
mine = only(filter(r -> r.uuid == up.uuid, R.reachable_registries()))
n = 0; bad = String[]
for (u, e) in up.pkgs
    a = R.registry_info(up, e)
    if !haskey(mine.pkgs, u)
        push!(bad, "missing $(e.name)"); continue
    end
    b = R.registry_info(mine, mine.pkgs[u])
    for v in keys(a.version_info)
        if !haskey(b.version_info, v)
            push!(bad, "$(e.name) $v missing"); continue
        end
        a.version_info[v].git_tree_sha1 == b.version_info[v].git_tree_sha1 || push!(bad, "tree $(e.name) $v")
        a.version_info[v].yanked == b.version_info[v].yanked || push!(bad, "yank $(e.name) $v")
        R.query_deps_for_version(a.deps, a.weak_deps, v) == R.query_deps_for_version(b.deps, b.weak_deps, v) || push!(bad, "deps $(e.name) $v")
        R.query_compat_for_version(a, v) == R.query_compat_for_version(b, v) || push!(bad, "compat $(e.name) $v")
        global n += 1
    end
end
# Code review 9.2 F358: and nothing the mirror lists that General does not.
for (u, e) in mine.pkgs
    if !haskey(up.pkgs, u)
        push!(bad, "extra $(e.name)"); continue
    end
    up.pkgs[u].name == e.name || push!(bad, "name $(e.name)")
    a = R.registry_info(up, up.pkgs[u])
    b = R.registry_info(mine, e)
    for v in keys(b.version_info)
        haskey(a.version_info, v) || push!(bad, "$(e.name) $v extra")
    end
end
println("CHECKED ", n, " ", mine.name)
foreach(println, bad)
isempty(bad) || exit(1)
"#;
    for b in backends() {
        let up = common::julia_upstream::FakePkgServer::start().await;
        up.serve_registry_files(files.clone());
        let (reg, _scan) = julia::start(b, "").await;
        julia::proxy(&reg, "general-proxy", &up.url, json!({})).await;
        let depot = work.path().join(format!("depot-{b:?}"));
        let r = run_with_env(
            &bin,
            &depot,
            &format!("{}/default/general-proxy", reg.base),
            COMPARE,
            &[upstream_dir.to_str().unwrap()],
            &[],
        )
        .await;
        record(
            json!({ "backend": format!("{b:?}"), "scenario": "the mirror of a recorded General sample reads as General", "ok": r.ok }),
        );
        assert!(r.ok, "{b:?}: {}", r.out);
        let checked: usize = r
            .out
            .lines()
            .find_map(|l| l.strip_prefix("CHECKED "))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap();
        assert!(checked > 500, "{}", r.out);
        assert!(
            r.out.contains("CHECKED") && r.out.contains(" General"),
            "{}",
            r.out
        );
        reg.stop().await;
        up.stop();
    }
}

/// A host standing in for github.com (code review 9.2 F343): every request
/// is counted by path and answered `404`, as a git host the deployment's
/// egress refuses.
struct GitHost {
    url: String,
    paths: Arc<Mutex<Vec<String>>>,
}

impl GitHost {
    async fn start() -> GitHost {
        let paths: Arc<Mutex<Vec<String>>> = Arc::default();
        let p = paths.clone();
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            p.lock().unwrap().push(uri.to_string());
            async { axum::http::StatusCode::NOT_FOUND }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        GitHost { url, paths }
    }

    fn paths(&self) -> Vec<String> {
        self.paths.lock().unwrap().clone()
    }
}

/// A plain HTTP forwarder in front of the registry that records each
/// request's path, status and time since it started (code review 9.2
/// F343: what Pkg asks, and in what order).
struct Recorder {
    url: String,
    seen: Arc<Mutex<Vec<(String, u16, u128)>>>,
}

impl Recorder {
    async fn start(target: &str) -> Recorder {
        let seen: Arc<Mutex<Vec<(String, u16, u128)>>> = Arc::default();
        let (s, target) = (seen.clone(), target.to_owned());
        let started = std::time::Instant::now();
        let client = reqwest::Client::new();
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let (s, target, client) = (s.clone(), target.clone(), client.clone());
            async move {
                let path = req
                    .uri()
                    .path_and_query()
                    .map_or("/".to_owned(), |p| p.to_string());
                let mut out = client.request(req.method().clone(), format!("{target}{path}"));
                for (k, v) in req.headers() {
                    if k != axum::http::header::HOST {
                        out = out.header(k, v);
                    }
                }
                let r = out.send().await.unwrap();
                let status = r.status();
                let reason = status.canonical_reason().unwrap_or_default().to_owned();
                s.lock()
                    .unwrap()
                    .push((path, status.as_u16(), started.elapsed().as_millis()));
                let headers = r.headers().clone();
                let body = r.bytes().await.unwrap_or_default();
                let mut resp = axum::response::Response::new(axum::body::Body::from(body));
                *resp.status_mut() = status;
                for (k, v) in &headers {
                    if k != axum::http::header::TRANSFER_ENCODING
                        && k != axum::http::header::CONTENT_LENGTH
                    {
                        resp.headers_mut().insert(k, v.clone());
                    }
                }
                let _ = reason;
                resp
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Recorder { url, seen }
    }

    fn seen(&self) -> Vec<(String, u16, u128)> {
        self.seen.lock().unwrap().clone()
    }
}

const FIRST_ADD: &str = r#"
using Pkg
ok = try
    Pkg.add("Example")
    true
catch e
    println("FAILED ", sprint(showerror, e))
    false
end
println("ADDED ", ok)
for r in Pkg.Registry.reachable_registries()
    println("REGISTRY ", r.name, " ", r.uuid)
end
"#;

/// Code review 9.2 F343: what Pkg 1.13.5 does on a fresh depot when the
/// proxy's `/registries` answers `503 proxy.first_fetch_pending` (a first
/// sync slower than the hold, as General's may be): after a few `503`s it
/// git-clones General from github.com, past the proxy. github.com is a
/// local host here (git's `insteadOf`), and every other host is behind a
/// closed proxy port, so nothing leaves the machine. A General-scale
/// first sync within the hold is the proposed E09 story 3's release gate.
#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_depot_whose_first_registry_read_answers_503() {
    let Some(bin) = julia_bin() else { return };
    for b in backends() {
        let g = common::julia_upstream::general().await;
        // The first sync takes as long as the test runs, and is let to: past
        // `index_timeout` it would fail and another begin.
        g.up.delay_registries(1_800_000);
        let (reg, _scan) = julia::start(b, "\n[proxy]\nindex_timeout = \"30m\"\n").await;
        julia::proxy(
            &reg,
            "general-proxy",
            &g.up.url,
            json!({ "first_fetch": { "hold": "1s" } }),
        )
        .await;
        let front = Recorder::start(&reg.base).await;
        let server = format!("{}/default/general-proxy", front.url);
        assert_eq!(
            julia::status_line(&reg, "/default/general-proxy/registries").await,
            "HTTP/1.1 503 proxy.first_fetch_pending",
            "{b:?}"
        );
        // Past the proxy's 60 s upstream response timeout the first sync is
        // still the one pending: a read joins it rather than starting
        // another, so whenever Pkg asks it gets the pending answer.
        tokio::time::sleep(std::time::Duration::from_secs(65)).await;
        assert_eq!(
            julia::status_line(&reg, "/default/general-proxy/registries").await,
            "HTTP/1.1 503 proxy.first_fetch_pending",
            "{b:?}"
        );
        assert_eq!(g.up.hits("/registries"), 1, "{b:?}");
        let git = GitHost::start().await;
        let work = tempfile::tempdir().unwrap();
        let home = work.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join(".gitconfig"),
            format!("[url \"{}\"]\n\tinsteadOf = https://github.com/\n", git.url),
        )
        .unwrap();
        let closed = "http://127.0.0.1:9";
        let r = run_with_env(
            &bin,
            &work.path().join("depot"),
            &server,
            FIRST_ADD,
            &[],
            &[
                ("HOME", home.to_str().unwrap()),
                ("XDG_CONFIG_HOME", home.to_str().unwrap()),
                (
                    "GIT_CONFIG_GLOBAL",
                    home.join(".gitconfig").to_str().unwrap(),
                ),
                ("HTTPS_PROXY", closed),
                ("https_proxy", closed),
                ("HTTP_PROXY", closed),
                ("http_proxy", closed),
                ("ALL_PROXY", closed),
                ("all_proxy", closed),
            ],
        )
        .await;
        g.up.delay_registries(0);
        let paths = git.paths();
        let seen = front.seen();
        record(json!({
            "backend": format!("{b:?}"),
            "scenario": "a fresh depot whose first /registries answers 503",
            "ok": r.ok,
            "git_host_paths": paths,
            "server_requests": seen,
        }));
        // What Pkg 1.13.5 does (observed): it asks `/registries` again a
        // few times, each `503`, asks nothing else of the server, then
        // clones General from github.com with git, outside the proxy and
        // the gate. Here that host refuses, so the add fails; where a
        // client reaches github.com, the depot gets the genuine General,
        // whose `repo` URLs give every package a git fallback past the
        // gate too (F341). Only client egress limited to the registry
        // host stops it.
        assert!(r.ok, "{b:?}: the script itself ran: {}", r.out);
        assert!(r.out.contains("ADDED false"), "{b:?}: {}", r.out);
        assert!(!seen.is_empty(), "{b:?}: Pkg asked the server nothing");
        assert!(
            seen.iter()
                .all(|(p, s, _)| p == "/default/general-proxy/registries" && *s == 503),
            "{b:?}: {seen:?}"
        );
        assert!(
            r.out.contains(
                "Cloning registry from \"https://github.com/JuliaRegistries/General.git\""
            ),
            "{b:?}: {}",
            r.out
        );
        assert!(
            paths
                .iter()
                .any(|p| p.starts_with("/JuliaRegistries/General.git/info/refs")),
            "{b:?}: git asked {paths:?}"
        );
        reg.stop().await;
        g.up.stop();
    }
}

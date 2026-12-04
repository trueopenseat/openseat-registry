//! Story 5.1 crit 7 (E05 R9; OKR-1): the R client conformance scenarios
//! with real clients, `install.packages` (base R) and pak, on SQLite and
//! Postgres: install, auth (the token as the Basic password with any
//! username, from `~/.netrc` or the URL; a private path's uniform `401`),
//! snapshot (a dated view), yank by exact pin, and the first-fetch hold
//! against the client's timeout. Each client run gets a fresh library and
//! cache, and sees only the registry (no CRAN, no Bioconductor).
//!
//! The clients are the runner's: `Rscript` on `PATH` and pak in
//! `REGISTRY_TEST_R_LIBS` (or R's own library). With
//! `REGISTRY_TEST_REQUIRE_R=1` (the `r-clients` CI job) a missing client
//! fails the run; otherwise its absence is reported and the scenarios are
//! not run, as Postgres runs are without `REGISTRY_TEST_POSTGRES_URL`.
//! The report is written to `<CARGO_TARGET_TMPDIR>/conformance/r-client-report.json`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::cran_upstream::CranUpstream;
use common::{Backend, Reg, backends, config_text_timed, start_text, start_text_clocked};
use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SRC: &str = "application/vnd.openseat.cran.source";
const DAY: &str = "2030-05-20";
const HOUR: i64 = 3_600_000;
/// The exact R and pak the scenarios are pinned to (story 5.1 crit 7,
/// review F25): CI installs these (ci.yml `r-clients`), and a runner with
/// others does not run the scenarios (fails them with
/// `REGISTRY_TEST_REQUIRE_R=1`). The run records them.
const PINNED_R: &str = "4.3.3";
const PINNED_PAK: &str = "0.11.2";

/// Whether `r` and `pak` are the pinned versions.
fn pinned(r: &str, pak: &str) -> Result<(), String> {
    if r != PINNED_R {
        return Err(format!("R {r} is not the pinned {PINNED_R}"));
    }
    if pak != PINNED_PAK {
        return Err(format!("pak {pak} is not the pinned {PINNED_PAK}"));
    }
    Ok(())
}

#[test]
fn the_clients_are_pinned_exactly() {
    assert_eq!(pinned("4.3.3", "0.11.2"), Ok(()));
    for (r, pak) in [
        ("4.3.3", "0.12.0"),
        ("4.3.3", "0.11.1"),
        ("4.4.1", "0.11.2"),
    ] {
        assert!(pinned(r, pak).is_err(), "{r} {pak}");
    }
}
/// R's download timeout in the scenarios (`options(timeout)`), above the
/// 30 s default hold.
const R_TIMEOUT_S: u64 = 60;

const FAST: &str = r#"
[jobs]
poll_interval = "50ms"
backoff_base = "50ms"
backoff_max = "200ms"
lease_ttl = "2s"
[scheduler]
renew_every = "200ms"
tick = "300ms"
[first_fetch]
retry_after = "1s"
"#;

/// The clients on this runner: R's version and pak's, or why not.
fn clients() -> Result<(String, String), String> {
    let out = r_raw(
        r#"cat(paste(R.version$major, R.version$minor, sep = "."), "\n");
           if (!requireNamespace("pak", quietly = TRUE)) stop("pak is not installed");
           cat(format(packageVersion("pak")), "\n")"#,
        &[],
        &std::env::temp_dir(),
    )
    .map_err(|e| format!("Rscript did not run: {e}"))?;
    if !out.0 {
        return Err(format!("R without pak: {}", out.1));
    }
    let mut lines = out.1.lines().map(str::trim).filter(|l| !l.is_empty());
    let r = lines.next().unwrap_or("").to_owned();
    let pak = lines.next().unwrap_or("").to_owned();
    pinned(&r, &pak)?;
    Ok((r, pak))
}

/// Runs R code; whether it exited 0, and stdout then stderr.
fn r_raw(code: &str, env: &[(&str, String)], home: &Path) -> std::io::Result<(bool, String)> {
    let mut cmd = std::process::Command::new("Rscript");
    cmd.args(["--vanilla", "-e", code])
        .env("HOME", home)
        .env("R_USER_CACHE_DIR", home.join("cache"))
        .env("PKG_SYSREQS", "false")
        .env("R_PROFILE_USER", "")
        .env("no_proxy", "127.0.0.1,localhost")
        .env("NO_PROXY", "127.0.0.1,localhost");
    for v in [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ] {
        cmd.env_remove(v);
    }
    if let Ok(libs) = std::env::var("REGISTRY_TEST_R_LIBS") {
        cmd.env("R_LIBS_USER", libs);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output()?;
    Ok((
        out.status.success(),
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    ))
}

/// What every scenario's R session starts with: only `REPO`, no
/// Bioconductor, no system requirements, a fresh library `LIB`.
const PRELUDE: &str = r#"
options(repos = c(CRAN = Sys.getenv("REPO")), pkg.use_bioconductor = FALSE,
        pkg.sysreqs = FALSE, pak.no_extra_messages = TRUE,
        timeout = as.numeric(Sys.getenv("R_TIMEOUT")), warn = 1)
lib <- Sys.getenv("LIB"); dir.create(lib, recursive = TRUE, showWarnings = FALSE)
.libPaths(c(lib, .libPaths()))
"#;

/// One client run in a fresh library and cache under `work`.
async fn r_run(work: &Path, label: &str, repo: &str, body: &str) -> (bool, String) {
    let dir = work.join(label);
    std::fs::create_dir_all(dir.join("cache")).unwrap();
    let code = format!("{PRELUDE}\n{body}");
    let env = vec![
        ("REPO", repo.to_owned()),
        ("LIB", dir.join("lib").display().to_string()),
        ("R_TIMEOUT", R_TIMEOUT_S.to_string()),
    ];
    let home = dir.clone();
    tokio::task::spawn_blocking(move || r_raw(&code, &env, &home).unwrap())
        .await
        .unwrap()
}

/// Installs `pkg` with `install.packages` and prints its version.
fn base_install(pkg: &str) -> String {
    format!(
        r#"install.packages("{pkg}", lib = lib, type = "source", quiet = FALSE)
           if (!requireNamespace("{pkg}", lib.loc = lib, quietly = TRUE)) stop("not installed")
           cat("VERSION=", format(packageVersion("{pkg}", lib.loc = lib)), "\n", sep = "")"#
    )
}

/// Installs `spec` with pak and prints the version of `pkg`.
fn pak_install(spec: &str, pkg: &str) -> String {
    format!(
        r#"pak::pkg_install("{spec}", lib = lib, ask = FALSE, upgrade = FALSE)
           cat("VERSION=", format(packageVersion("{pkg}", lib.loc = lib)), "\n", sep = "")"#
    )
}

/// Installs a tarball by its URL with `install.packages` (an exact pin).
fn base_install_url(url: &str, pkg: &str) -> String {
    format!(
        r#"f <- file.path(tempdir(), basename("{url}"))
           download.file("{url}", f, quiet = TRUE, mode = "wb")
           install.packages(f, lib = lib, repos = NULL, type = "source", quiet = FALSE)
           cat("VERSION=", format(packageVersion("{pkg}", lib.loc = lib)), "\n", sep = "")"#
    )
}

fn installed(out: &(bool, String), version: &str) -> bool {
    out.0 && out.1.contains(&format!("VERSION={version}\n"))
}

async fn create(reg: &Reg, name: &str, kind: &str, visibility: &str, config: Value) {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": kind, "repo_type": "cran",
                    "visibility": visibility, "config": config }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

async fn publish(reg: &Reg, repo: &str, name: &str, version: &str) -> String {
    let bytes = registry_eco_r::fixture::source_package(name, version, "");
    let r = reg
        .put(
            &format!("/default/{repo}/src/contrib/{name}_{version}.tar.gz"),
            bytes,
            &[],
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    reg.wait_state(&id, "published").await;
    id
}

fn osv(dir: &Path) -> String {
    let db = dir.join("osv-db");
    std::fs::create_dir_all(&db).unwrap();
    std::fs::write(
        db.join("MAL-2030-0002.json"),
        serde_json::to_vec(&json!({
            "id": "MAL-2030-0002",
            "affected": [{ "package": { "ecosystem": "CRAN", "name": "evilr" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }]
        }))
        .unwrap(),
    )
    .unwrap();
    format!(
        "[scanners.osv]\nrequired = true\nmedia_types = [\"{SRC}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\n",
        db.display()
    )
}

#[derive(Default)]
struct Report {
    rows: Vec<Value>,
}

impl Report {
    fn record(
        &mut self,
        backend: Backend,
        client: &str,
        scenario: &str,
        ok: bool,
        out: &str,
        extra: Value,
    ) {
        let mut row = json!({
            "backend": format!("{backend:?}"),
            "client": client,
            "scenario": scenario,
            "passed": ok,
        });
        if let Value::Object(e) = extra {
            for (k, v) in e {
                row[k] = v;
            }
        }
        if !ok {
            row["output"] = json!(
                out.chars()
                    .rev()
                    .take(4000)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect::<String>()
            );
        }
        self.rows.push(row);
    }
}

/// The scenarios on one backend: install, auth, snapshot and yank on a
/// clocked registry whose day closes; then the hold against the client's
/// timeout on a registry whose adapter is slower than a 1 s hold.
async fn scenarios(b: Backend, work: &Path, report: &mut Report) {
    let clock = Arc::new(OffsetClock::at(parse_utc_date(DAY).unwrap() + 22 * HOUR));
    let dir = tempfile::tempdir().unwrap();
    let text = config_text_timed(b, dir.path(), &osv(dir.path()), FAST).await;
    let reg = start_text_clocked(
        b,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    let base = reg.base.clone();
    create(&reg, "internal-r", "hosted", "public", json!({})).await;
    create(&reg, "private-r", "hosted", "private", json!({})).await;
    publish(&reg, "internal-r", "acmeutils", "1.2.0").await;
    publish(&reg, "private-r", "secretpkg", "0.1.0").await;
    // The next day: 1.3.0; the first day closes.
    clock.set(parse_utc_date(DAY).unwrap() + DAY_MS + HOUR);
    let v13 = publish(&reg, "internal-r", "acmeutils", "1.3.0").await;
    reg.wait_closed(DAY).await;
    reg.settle().await;
    let internal = format!("{base}/default/internal-r");

    // Install.
    for (client, body) in [
        ("install.packages", base_install("acmeutils")),
        ("pak", pak_install("acmeutils", "acmeutils")),
    ] {
        let out = r_run(work, &format!("{b:?}-install-{client}"), &internal, &body).await;
        let ok = installed(&out, "1.3.0");
        report.record(b, client, "install", ok, &out.1, json!({}));
        assert!(ok, "{client} install: {}", out.1);
    }

    // Auth: the token as the Basic password, any username.
    let token = reg.token.clone();
    let host = reg.base.trim_start_matches("http://").to_owned();
    let (hostname, _) = host.split_once(':').unwrap();
    let private = format!("{base}/default/private-r");
    let with_userinfo = format!("http://any-user:{token}@{host}/default/private-r");
    let netrc_body = format!(
        "writeLines(\"machine {hostname} login whoever password {token}\", file.path(Sys.getenv(\"HOME\"), \".netrc\"))\n"
    );
    for (client, label, repo, body) in [
        (
            "install.packages",
            "url-credentials",
            with_userinfo.clone(),
            base_install("secretpkg"),
        ),
        (
            "pak",
            "netrc",
            format!("http://whoever@{host}/default/private-r"),
            format!("{netrc_body}{}", pak_install("secretpkg", "secretpkg")),
        ),
    ] {
        let out = r_run(work, &format!("{b:?}-auth-{client}"), &repo, &body).await;
        let ok = installed(&out, "0.1.0");
        report.record(
            b,
            client,
            "auth",
            ok,
            &out.1,
            json!({ "credential": label }),
        );
        assert!(ok, "{client} auth ({label}): {}", out.1);
    }
    // Without a credential: the private path is the uniform 401, byte for
    // byte a missing repository's, and the client installs nothing.
    let denied = reg.get("/default/private-r/src/contrib/PACKAGES").await;
    let missing = reg.get("/default/no-such-repo/src/contrib/PACKAGES").await;
    assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        (denied.body.clone(), denied.headers.get("www-authenticate")),
        (
            missing.body.clone(),
            missing.headers.get("www-authenticate")
        )
    );
    for (client, body) in [
        ("install.packages", base_install("secretpkg")),
        ("pak", pak_install("secretpkg", "secretpkg")),
    ] {
        let out = r_run(work, &format!("{b:?}-anon-{client}"), &private, &body).await;
        // Refused at the private index, not for any other reason: pak names
        // the 401; R's own reader says it could not open that index.
        let at_index = out.1.contains("401")
            || out
                .1
                .contains(&format!("cannot open URL '{private}/src/contrib/PACKAGES'"));
        let ok = !out.0 && !out.1.contains("VERSION=") && at_index;
        report.record(b, client, "auth_uniform_401", ok, &out.1, json!({}));
        assert!(ok, "{client} without a credential: {}", out.1);
    }

    // Snapshot: the dated view installs what the day had.
    let dated = format!("{base}/default/internal-r@{DAY}");
    for (client, body) in [
        ("install.packages", base_install("acmeutils")),
        ("pak", pak_install("acmeutils", "acmeutils")),
    ] {
        let out = r_run(work, &format!("{b:?}-snapshot-{client}"), &dated, &body).await;
        let ok = installed(&out, "1.2.0");
        report.record(b, client, "snapshot", ok, &out.1, json!({ "view": DAY }));
        assert!(ok, "{client} snapshot: {}", out.1);
    }

    // Yank: 1.3.0 leaves PACKAGES (an unpinned install gets 1.2.0); its
    // exact pin still installs from Archive/.
    let r = reg.transition(&v13, "yank").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    reg.settle().await;
    reg.wait_text("/default/internal-r/src/contrib/PACKAGES", |t| {
        t.contains("Version: 1.2.0")
    })
    .await;
    let pin = format!("{internal}/src/contrib/Archive/acmeutils/acmeutils_1.3.0.tar.gz");
    for (client, scenario, body, version) in [
        (
            "install.packages",
            "yank_unpinned",
            base_install("acmeutils"),
            "1.2.0",
        ),
        (
            "pak",
            "yank_unpinned",
            pak_install("acmeutils", "acmeutils"),
            "1.2.0",
        ),
        (
            "install.packages",
            "yank_exact_pin",
            base_install_url(&pin, "acmeutils"),
            "1.3.0",
        ),
        (
            "pak",
            "yank_exact_pin",
            pak_install(&format!("url::{pin}"), "acmeutils"),
            "1.3.0",
        ),
    ] {
        let out = r_run(
            work,
            &format!("{b:?}-{scenario}-{client}"),
            &internal,
            &body,
        )
        .await;
        let ok = installed(&out, version);
        report.record(b, client, scenario, ok, &out.1, json!({}));
        assert!(ok, "{client} {scenario}: {}", out.1);
    }
    reg.stop().await;

    hold_scenarios(b, work, report).await;
}

/// The hold against the client's timeout: a proxy whose scans take 3 s
/// behind a 1 s hold answers the client's first request `503` (the
/// client fails and installs nothing); once the scan is done the same
/// install succeeds. A proxy with the 30 s default hold and a fast scan
/// installs at the first try, within R's 60 s timeout.
async fn hold_scenarios(b: Backend, work: &Path, report: &mut Report) {
    let up = CranUpstream::start().await;
    up.add_package("praise", "1.0.0", "");
    up.add_package("slowpkg", "1.0.0", "");
    up.add_package("slowpak", "1.0.0", "");
    let dir = tempfile::tempdir().unwrap();
    let scanner =
        format!("[scanners.stub]\nrequired = true\nmedia_types = [\"{SRC}\"]\negress = \"none\"\n");
    let text = config_text_timed(b, dir.path(), &scanner, FAST).await;
    let reg = start_text(b, dir, &text).await;
    let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
        &reg.base, &reg.token,
    ));
    let adapter = registry_testkit::StubAdapter::new(client, "stub", "1", "r-hold").scripted(
        registry_testkit::Script {
            verdict: Some("clean".into()),
            delay: Some(Duration::from_secs(3)),
            delays: Default::default(),
            fail: false,
        },
    );
    let (stop, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(adapter.run(rx));
    create(
        &reg,
        "short",
        "proxy",
        "public",
        json!({ "upstream": { "url": up.url }, "first_fetch": { "hold": "1s" } }),
    )
    .await;
    create(
        &reg,
        "default-hold",
        "proxy",
        "public",
        json!({ "upstream": { "url": up.url } }),
    )
    .await;
    for repo in ["short", "default-hold"] {
        reg.wait_text(&format!("/default/{repo}/src/contrib/PACKAGES"), |t| {
            t.contains("praise")
        })
        .await;
    }
    let short = format!("{}/default/short", reg.base);
    // install.packages does not retry: the 503 fails it, and the same
    // install succeeds once the scan is done.
    let body = base_install("slowpkg");
    let first = r_run(
        work,
        &format!("{b:?}-hold-503-install.packages"),
        &short,
        &body,
    )
    .await;
    let refused = !first.0 && first.1.contains("503") && !first.1.contains("VERSION=");
    reg.wait_file_state("short", "slowpkg", "1.0.0", "published")
        .await;
    let second = r_run(
        work,
        &format!("{b:?}-hold-retry-install.packages"),
        &short,
        &body,
    )
    .await;
    let ok = refused && installed(&second, "1.0.0");
    report.record(
        b,
        "install.packages",
        "hold_past_timeout_then_rerun",
        ok,
        &format!("{}\n---\n{}", first.1, second.1),
        json!({ "hold_s": 1, "scan_s": 3, "client_timeout_s": R_TIMEOUT_S, "client_retries_503": false }),
    );
    assert!(
        ok,
        "install.packages hold: first {} / second {}",
        first.1, second.1
    );
    // pak retries a 503 after Retry-After by itself: the first install
    // succeeds, no sooner than the scan allows.
    let started = Instant::now();
    let out = r_run(
        work,
        &format!("{b:?}-hold-503-pak"),
        &short,
        &pak_install("slowpak", "slowpak"),
    )
    .await;
    // The scan takes 3 s from its lease and the hold is 1 s: an install
    // that took 3 s or more was answered 503 first, and retried.
    let elapsed = started.elapsed();
    let ok = installed(&out, "1.0.0") && elapsed >= std::time::Duration::from_secs(3);
    report.record(
        b,
        "pak",
        "hold_past_timeout_retried",
        ok,
        &out.1,
        json!({ "hold_s": 1, "scan_s": 3, "client_timeout_s": R_TIMEOUT_S, "client_retries_503": true,
                "elapsed_ms": started.elapsed().as_millis() as u64 }),
    );
    assert!(ok, "pak hold ({elapsed:?}): {}", out.1);
    let started = Instant::now();
    let out = r_run(
        work,
        &format!("{b:?}-hold-within-install.packages"),
        &format!("{}/default/default-hold", reg.base),
        &base_install("praise"),
    )
    .await;
    let ok = installed(&out, "1.0.0");
    report.record(
        b,
        "install.packages",
        "hold_within_timeout",
        ok,
        &out.1,
        json!({ "hold_s": 30, "scan_s": 3, "client_timeout_s": R_TIMEOUT_S,
                "elapsed_ms": started.elapsed().as_millis() as u64 }),
    );
    assert!(ok, "install within the hold: {}", out.1);
    let _ = stop.send(true);
    reg.stop().await;
    up.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn r_clients_pass_the_cran_scenarios() {
    let required = std::env::var("REGISTRY_TEST_REQUIRE_R").is_ok_and(|v| v == "1");
    let (r_version, pak_version) = match clients() {
        Ok(v) => v,
        Err(why) if required => panic!("REGISTRY_TEST_REQUIRE_R=1 but {why}"),
        Err(why) => {
            eprintln!("R clients are not on this runner ({why}): R client scenarios not run");
            return;
        }
    };
    let work = tempfile::tempdir().unwrap();
    let mut report = Report::default();
    for b in backends() {
        scenarios(b, work.path(), &mut report).await;
    }
    let out: PathBuf = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("r-client-report.json"),
        serde_json::to_vec_pretty(&json!({
            "repo_type": "cran",
            "clients": { "R": r_version, "pak": pak_version },
            "results": report.rows,
        }))
        .unwrap(),
    )
    .unwrap();
}

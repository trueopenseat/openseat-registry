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

use common::bioc_upstream::BiocUpstream;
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
/// Story 5.2: the exact BiocManager the Bioconductor scenarios run (CRAN's
/// source archive; ci.yml `r-clients`). 1.30.28 is newer than the stack's
/// two-week rule allowed when the story was built.
const PINNED_BIOCMANAGER: &str = "1.30.27";
/// The Bioconductor release of the pinned R 4.3 (bioconductor.org
/// `r_ver_for_bioc_ver`: 3.18 → 4.3), which the client scenarios serve.
const BIOC_RELEASE: &str = "3.18";
const BIOC_R_MINOR: &str = "4.3";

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
        .env("NO_PROXY", "127.0.0.1,localhost")
        // Review F23: pkgcache reads PPM's status from packagemanager.posit.co
        // when a download carries `X-Package-Binary-Tag`; the runs stay
        // local (it warns and carries on, as offline).
        .env(
            "PKGCACHE_PPM_STATUS_URL",
            "http://127.0.0.1:9/__api__/status",
        );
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

// Story 5.2 (E05 R6, R9): the Bioconductor scenarios with the same pinned
// R and pak, plus BiocManager: a release proxy beside a CRAN proxy in
// `repos` installs a software package with its annotation-data and CRAN
// dependencies; a hosted release repository serves an internal package
// in its software tree; auth, snapshot and the hold against the client's
// timeout as for CRAN; and BiocManager installs through `BioC_mirror` and
// the repository's `config.yaml`, refusing a release its R does not match.

/// The pinned BiocManager's version on this runner, or why not.
fn biocmanager() -> Result<String, String> {
    let out = r_raw(
        r#"if (!requireNamespace("BiocManager", quietly = TRUE)) stop("BiocManager is not installed")
           cat(format(packageVersion("BiocManager")), "\n")"#,
        &[],
        &std::env::temp_dir(),
    )
    .map_err(|e| format!("Rscript did not run: {e}"))?;
    let v = out.1.lines().next().unwrap_or("").trim().to_owned();
    if !out.0 {
        return Err(format!("R without BiocManager: {}", out.1));
    }
    if v != PINNED_BIOCMANAGER {
        return Err(format!(
            "BiocManager {v} is not the pinned {PINNED_BIOCMANAGER}"
        ));
    }
    Ok(v)
}

/// R code setting `repos` to a release repository's trees (named as
/// `BiocManager::repositories()` names them), then CRAN.
fn bioc_repos(release_repo: &str, cran: &str) -> String {
    format!(
        r#"b <- "{release_repo}/packages/{BIOC_RELEASE}"
           options(repos = c(BioCsoft = paste0(b, "/bioc"), BioCann = paste0(b, "/data/annotation"),
                             BioCexp = paste0(b, "/data/experiment"), BioCworkflows = paste0(b, "/workflows"),
                             BioCbooks = paste0(b, "/books"), CRAN = "{cran}"))
"#
    )
}

/// Prints `VERSION.<pkg>=` for each of `pkgs`.
fn versions_of(pkgs: &[&str]) -> String {
    pkgs.iter()
        .map(|p| {
            format!(
                r#"cat("VERSION.{p}=", format(packageVersion("{p}", lib.loc = lib)), "\n", sep = "")
"#
            )
        })
        .collect()
}

fn has(out: &(bool, String), pkg: &str, version: &str) -> bool {
    out.0 && out.1.contains(&format!("VERSION.{pkg}={version}\n"))
}

async fn create_bioc(reg: &Reg, name: &str, kind: &str, visibility: &str, mut config: Value) {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    config["params"] = json!({ "release": BIOC_RELEASE, "r_minor": BIOC_R_MINOR });
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": kind, "repo_type": "bioconductor",
                    "visibility": visibility, "config": config }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

async fn publish_bioc(reg: &Reg, repo: &str, tree: &str, name: &str, version: &str) -> String {
    let bytes = registry_eco_r::fixture::source_package(name, version, "");
    let r = reg
        .put(
            &format!(
                "/default/{repo}/packages/{BIOC_RELEASE}/{tree}/src/contrib/{name}_{version}.tar.gz"
            ),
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

/// The synthetic release: BiocVersion (which BiocManager installs first),
/// a software package importing an annotation package and a CRAN one.
fn bioc_fixture(up: &BiocUpstream) {
    up.add_package(BIOC_RELEASE, "bioc", "BiocVersion", "3.18.0", "");
    up.add_package(
        BIOC_RELEASE,
        "bioc",
        "acmeBio",
        "1.2.0",
        "Imports: acmeAnno, praise\n",
    );
    up.add_package(BIOC_RELEASE, "data/annotation", "acmeAnno", "3.18.0", "");
    up.add_package(BIOC_RELEASE, "data/experiment", "acmeExp", "1.0.0", "");
}

async fn bioc_scenarios(b: Backend, work: &Path, report: &mut Report) {
    let cran_up = CranUpstream::start().await;
    cran_up.add_package("praise", "1.0.0", "");
    let up = BiocUpstream::start().await;
    bioc_fixture(&up);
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
    create(
        &reg,
        "cran-proxy",
        "proxy",
        "public",
        json!({ "upstream": { "url": cran_up.url } }),
    )
    .await;
    let rel = format!("bioc-{}", BIOC_RELEASE.replace('.', "-"));
    create_bioc(
        &reg,
        &rel,
        "proxy",
        "public",
        json!({ "upstream": { "url": up.release_url(BIOC_RELEASE) } }),
    )
    .await;
    let internal = format!("{rel}-internal");
    create_bioc(&reg, &internal, "hosted", "public", json!({})).await;
    create_bioc(&reg, "bioc-private", "hosted", "private", json!({})).await;
    publish_bioc(&reg, &internal, "bioc", "acmeInternal", "0.1.0").await;
    publish_bioc(&reg, "bioc-private", "bioc", "acmeSecret", "0.1.0").await;
    clock.set(parse_utc_date(DAY).unwrap() + DAY_MS + HOUR);
    publish_bioc(&reg, &internal, "bioc", "acmeInternal", "0.2.0").await;
    reg.wait_closed(DAY).await;
    reg.wait_text("/default/cran-proxy/src/contrib/PACKAGES", |t| {
        t.contains("praise")
    })
    .await;
    reg.wait_text(
        &format!("/default/{rel}/packages/{BIOC_RELEASE}/data/annotation/src/contrib/PACKAGES"),
        |t| t.contains("acmeAnno"),
    )
    .await;
    reg.settle().await;
    let cran = format!("{base}/default/cran-proxy");
    let release = format!("{base}/default/{rel}");

    // Install: the software package, its annotation-data dependency from
    // its own tree, its CRAN dependency from the CRAN proxy.
    let deps = versions_of(&["acmeBio", "acmeAnno", "praise"]);
    for (client, install) in [
        (
            "install.packages",
            r#"install.packages("acmeBio", lib = lib, type = "source", quiet = FALSE)"#,
        ),
        (
            "pak",
            r#"pak::pkg_install("acmeBio", lib = lib, ask = FALSE, upgrade = FALSE)"#,
        ),
    ] {
        let body = format!("{}{install}\n{deps}", bioc_repos(&release, &cran));
        let out = r_run(work, &format!("{b:?}-bioc-install-{client}"), &cran, &body).await;
        let ok = has(&out, "acmeBio", "1.2.0")
            && has(&out, "acmeAnno", "3.18.0")
            && has(&out, "praise", "1.0.0");
        report.record(
            b,
            client,
            "bioc_install_with_data_dependency",
            ok,
            &out.1,
            json!({}),
        );
        assert!(ok, "{client} Bioconductor install: {}", out.1);
    }
    // Each file came from its own tree of the release proxy: stored under
    // it, and fetched from that tree upstream (review F20).
    let asked = up.requests();
    for (pkg, version, tree) in [
        ("acmeBio", "1.2.0", "bioc"),
        ("acmeAnno", "3.18.0", "data/annotation"),
    ] {
        let files = reg.files(&rel, pkg).await;
        assert!(
            files.iter().any(|f| f["artifact"]["filename"]
                .as_str()
                .unwrap_or("")
                .starts_with(&format!("{tree}/"))),
            "{pkg}: {files:?}"
        );
        let path = format!("/packages/{BIOC_RELEASE}/{tree}/src/contrib/{pkg}_{version}.tar.gz");
        assert!(asked.contains(&path), "{path}: {asked:?}");
        assert!(
            !asked
                .iter()
                .any(|p| p.ends_with(&format!("/{pkg}_{version}.tar.gz")) && *p != path),
            "{pkg} fetched from another tree: {asked:?}"
        );
    }
    // The hosted release repository's software tree.
    let hosted = format!("{base}/default/{internal}");
    for (client, install) in [
        (
            "install.packages",
            r#"install.packages("acmeInternal", lib = lib, type = "source", quiet = FALSE)"#,
        ),
        (
            "pak",
            r#"pak::pkg_install("acmeInternal", lib = lib, ask = FALSE, upgrade = FALSE)"#,
        ),
    ] {
        let body = format!(
            "{}{install}\n{}",
            bioc_repos(&hosted, &cran),
            versions_of(&["acmeInternal"])
        );
        let out = r_run(work, &format!("{b:?}-bioc-hosted-{client}"), &cran, &body).await;
        let ok = has(&out, "acmeInternal", "0.2.0");
        report.record(b, client, "bioc_hosted_install", ok, &out.1, json!({}));
        assert!(ok, "{client} hosted Bioconductor install: {}", out.1);
    }

    // Auth: the token as the Basic password (URL credentials; ~/.netrc).
    let token = reg.token.clone();
    let host = base.trim_start_matches("http://").to_owned();
    let (hostname, _) = host.split_once(':').unwrap();
    let netrc = format!(
        "writeLines(\"machine {hostname} login whoever password {token}\", file.path(Sys.getenv(\"HOME\"), \".netrc\"))\n"
    );
    for (client, label, repo, install) in [
        (
            "install.packages",
            "url-credentials",
            format!("http://any-user:{token}@{host}/default/bioc-private"),
            r#"install.packages("acmeSecret", lib = lib, type = "source", quiet = FALSE)"#
                .to_owned(),
        ),
        (
            "pak",
            "netrc",
            format!("http://whoever@{host}/default/bioc-private"),
            format!(
                r#"{netrc}pak::pkg_install("acmeSecret", lib = lib, ask = FALSE, upgrade = FALSE)"#
            ),
        ),
    ] {
        let body = format!(
            "{}{install}\n{}",
            bioc_repos(&repo, &cran),
            versions_of(&["acmeSecret"])
        );
        let out = r_run(work, &format!("{b:?}-bioc-auth-{client}"), &cran, &body).await;
        let ok = has(&out, "acmeSecret", "0.1.0");
        report.record(
            b,
            client,
            "bioc_auth",
            ok,
            &out.1,
            json!({ "credential": label }),
        );
        assert!(ok, "{client} Bioconductor auth ({label}): {}", out.1);
    }
    for (client, install) in [
        (
            "install.packages",
            r#"install.packages("acmeSecret", lib = lib, type = "source", quiet = FALSE)"#,
        ),
        (
            "pak",
            r#"pak::pkg_install("acmeSecret", lib = lib, ask = FALSE, upgrade = FALSE)"#,
        ),
    ] {
        let body = format!(
            "{}{install}\n{}",
            bioc_repos(&format!("{base}/default/bioc-private"), &cran),
            versions_of(&["acmeSecret"])
        );
        let out = r_run(work, &format!("{b:?}-bioc-anon-{client}"), &cran, &body).await;
        let ok = !out.0 && !out.1.contains("VERSION.");
        report.record(b, client, "bioc_auth_uniform_401", ok, &out.1, json!({}));
        assert!(ok, "{client} Bioconductor without a credential: {}", out.1);
    }

    // Snapshot: the dated view of the hosted release installs the day's.
    let dated = format!("{base}/default/{internal}@{DAY}");
    for (client, install) in [
        (
            "install.packages",
            r#"install.packages("acmeInternal", lib = lib, type = "source", quiet = FALSE)"#,
        ),
        (
            "pak",
            r#"pak::pkg_install("acmeInternal", lib = lib, ask = FALSE, upgrade = FALSE)"#,
        ),
    ] {
        let body = format!(
            "{}{install}\n{}",
            bioc_repos(&dated, &cran),
            versions_of(&["acmeInternal"])
        );
        let out = r_run(work, &format!("{b:?}-bioc-snapshot-{client}"), &cran, &body).await;
        let ok = has(&out, "acmeInternal", "0.1.0");
        report.record(
            b,
            client,
            "bioc_snapshot",
            ok,
            &out.1,
            json!({ "view": DAY }),
        );
        assert!(ok, "{client} Bioconductor snapshot: {}", out.1);
    }

    // BiocManager through the release repository as its mirror: its
    // repositories() are the repository's trees, its version check reads
    // the repository's config.yaml, and it installs BiocVersion and the
    // package with its dependencies.
    let biocm = format!(
        r#"options(BioC_mirror = "{release}", BIOCONDUCTOR_CONFIG_FILE = "{release}/config.yaml",
                   repos = c(CRAN = "{cran}"))
           r <- BiocManager::repositories(version = "{BIOC_RELEASE}")
           cat("REPOS=", paste(r[c("BioCsoft", "BioCann")], collapse = ","), "\n", sep = "")
           cat("VALID=", isTRUE(BiocManager:::.version_validity("{BIOC_RELEASE}")), "\n", sep = "")
           BiocManager::install("acmeBio", version = "{BIOC_RELEASE}", ask = FALSE, update = FALSE,
                                type = "source")
           {}"#,
        versions_of(&["BiocVersion", "acmeBio", "acmeAnno", "praise"])
    );
    let out = r_run(work, &format!("{b:?}-bioc-biocmanager"), &cran, &biocm).await;
    let ok = out.1.contains(&format!(
        "REPOS={release}/packages/{BIOC_RELEASE}/bioc,{release}/packages/{BIOC_RELEASE}/data/annotation\n"
    )) && out.1.contains("VALID=TRUE\n")
        && has(&out, "BiocVersion", "3.18.0")
        && has(&out, "acmeBio", "1.2.0")
        && has(&out, "acmeAnno", "3.18.0")
        && has(&out, "praise", "1.0.0");
    report.record(
        b,
        "BiocManager",
        "bioc_biocmanager_install",
        ok,
        &out.1,
        json!({}),
    );
    assert!(ok, "BiocManager install: {}", out.1);
    // A release whose R is not this one: BiocManager refuses it from the
    // repository's own version map.
    let other = "bioc-3-22";
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": other, "kind": "hosted", "repo_type": "bioconductor",
                    "config": { "params": { "release": "3.22", "r_minor": "4.5" } } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    reg.wait_text(&format!("/default/{other}/config.yaml"), |t| {
        t.contains("3.22")
    })
    .await;
    // Review F11: the package is there, so only the version check can stop
    // the install, and the map printed is the one the registry served.
    let bytes = registry_eco_r::fixture::source_package("acmeBio", "1.2.0", "");
    let r = reg
        .put(
            &format!("/default/{other}/packages/3.22/bioc/src/contrib/acmeBio_1.2.0.tar.gz"),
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
    reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
        .await;
    let mirror = format!("{base}/default/{other}");
    let wrong = format!(
        r#"options(BioC_mirror = "{mirror}", BIOCONDUCTOR_CONFIG_FILE = "{mirror}/config.yaml",
                   repos = c(CRAN = "{cran}"))
           m <- BiocManager:::.version_map()
           cat("MAP=", paste(m$Bioc, m$R, m$BiocStatus, collapse = ";"), "\n", sep = "")
           cat("VALID=", isTRUE(BiocManager:::.version_validity("3.22")), "\n", sep = "")
           BiocManager::install("acmeBio", version = "3.22", ask = FALSE, update = FALSE)
           {}"#,
        versions_of(&["acmeBio"])
    );
    let out = r_run(
        work,
        &format!("{b:?}-bioc-biocmanager-wrong-r"),
        &cran,
        &wrong,
    )
    .await;
    // BiocManager 1.30.27 words the refusal from the whole bioconductor.org
    // map; with only this release's minors in the map its message is
    // empty, so the check is read from its validity test and the failure.
    let ok = !out.0
        && out
            .1
            .contains("MAP=3.21 4.5 out-of-date;3.22 4.5 release;3.23 4.5 devel")
        && out.1.contains("VALID=FALSE\n")
        && !out.1.contains("cannot be validated")
        && !out.1.contains("not available")
        && !out.1.contains("VERSION.");
    report.record(
        b,
        "BiocManager",
        "bioc_version_check_refuses_other_r",
        ok,
        &out.1,
        json!({}),
    );
    assert!(ok, "BiocManager version check: {}", out.1);
    reg.stop().await;
    up.stop();
    cran_up.stop();

    bioc_hold_scenarios(b, work, report).await;
}

/// As for CRAN: a release proxy whose scans take 3 s behind a 1 s hold
/// answers install.packages' first request `503` (it does not retry; a
/// rerun installs) and pak retries by itself.
async fn bioc_hold_scenarios(b: Backend, work: &Path, report: &mut Report) {
    let up = BiocUpstream::start().await;
    up.add_package(BIOC_RELEASE, "bioc", "slowBio", "1.0.0", "");
    up.add_package(BIOC_RELEASE, "bioc", "slowPak", "1.0.0", "");
    let dir = tempfile::tempdir().unwrap();
    let scanner =
        format!("[scanners.stub]\nrequired = true\nmedia_types = [\"{SRC}\"]\negress = \"none\"\n");
    let text = config_text_timed(b, dir.path(), &scanner, FAST).await;
    let reg = start_text(b, dir, &text).await;
    let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
        &reg.base, &reg.token,
    ));
    let adapter = registry_testkit::StubAdapter::new(client, "stub", "1", "bioc-hold").scripted(
        registry_testkit::Script {
            verdict: Some("clean".into()),
            delay: Some(Duration::from_secs(3)),
            delays: Default::default(),
            fail: false,
        },
    );
    let (stop, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(adapter.run(rx));
    create_bioc(
        &reg,
        "short",
        "proxy",
        "public",
        json!({ "upstream": { "url": up.release_url(BIOC_RELEASE) }, "first_fetch": { "hold": "1s" } }),
    )
    .await;
    reg.wait_text(
        &format!("/default/short/packages/{BIOC_RELEASE}/bioc/src/contrib/PACKAGES"),
        |t| t.contains("slowBio"),
    )
    .await;
    let short = format!("{}/default/short", reg.base);
    // No CRAN in these runs: the release's trees only.
    let repos = bioc_repos(
        &short,
        &format!("{}/default/short/packages/{BIOC_RELEASE}/bioc", reg.base),
    );
    let body = format!(
        r#"{repos}install.packages("slowBio", lib = lib, type = "source", quiet = FALSE)
           {}"#,
        versions_of(&["slowBio"])
    );
    let first = r_run(
        work,
        &format!("{b:?}-bioc-hold-503-install.packages"),
        &short,
        &body,
    )
    .await;
    let refused = !first.0 && first.1.contains("503") && !first.1.contains("VERSION.");
    reg.wait_file_state("short", "slowBio", "1.0.0", "published")
        .await;
    let second = r_run(
        work,
        &format!("{b:?}-bioc-hold-retry-install.packages"),
        &short,
        &body,
    )
    .await;
    let ok = refused && has(&second, "slowBio", "1.0.0");
    report.record(
        b,
        "install.packages",
        "bioc_hold_past_timeout_then_rerun",
        ok,
        &format!("{}\n---\n{}", first.1, second.1),
        json!({ "hold_s": 1, "scan_s": 3, "client_timeout_s": R_TIMEOUT_S, "client_retries_503": false }),
    );
    assert!(
        ok,
        "install.packages Bioconductor hold: first {} / second {}",
        first.1, second.1
    );
    let started = Instant::now();
    let body = format!(
        r#"{repos}pak::pkg_install("slowPak", lib = lib, ask = FALSE, upgrade = FALSE)
           {}"#,
        versions_of(&["slowPak"])
    );
    let out = r_run(work, &format!("{b:?}-bioc-hold-503-pak"), &short, &body).await;
    let elapsed = started.elapsed();
    let ok = has(&out, "slowPak", "1.0.0") && elapsed >= Duration::from_secs(3);
    report.record(
        b,
        "pak",
        "bioc_hold_past_timeout_retried",
        ok,
        &out.1,
        json!({ "hold_s": 1, "scan_s": 3, "client_timeout_s": R_TIMEOUT_S, "client_retries_503": true,
                "elapsed_ms": elapsed.as_millis() as u64 }),
    );
    assert!(ok, "pak Bioconductor hold ({elapsed:?}): {}", out.1);
    let _ = stop.send(true);
    reg.stop().await;
    up.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn r_clients_pass_the_bioconductor_scenarios() {
    let required = std::env::var("REGISTRY_TEST_REQUIRE_R").is_ok_and(|v| v == "1");
    let found = clients().and_then(|(r, pak)| biocmanager().map(|bm| (r, pak, bm)));
    let (r_version, pak_version, bm_version) = match found {
        Ok(v) => v,
        Err(why) if required => panic!("REGISTRY_TEST_REQUIRE_R=1 but {why}"),
        Err(why) => {
            eprintln!(
                "R clients are not on this runner ({why}): Bioconductor client scenarios not run"
            );
            return;
        }
    };
    let work = tempfile::tempdir().unwrap();
    let mut report = Report::default();
    for b in backends() {
        bioc_scenarios(b, work.path(), &mut report).await;
    }
    let out: PathBuf = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("r-client-report-bioconductor.json"),
        serde_json::to_vec_pretty(&json!({
            "repo_type": "bioconductor",
            "release": BIOC_RELEASE,
            "clients": { "R": r_version, "pak": pak_version, "BiocManager": bm_version },
            "results": report.rows,
        }))
        .unwrap(),
    )
    .unwrap();
}

// Story 5.3 (E05 R5, R7, R8, R9; UJ-7): leaving PPM. The same pinned R
// and pak change `repos` from a fixture PPM URL to the Registry's
// PPM-compatible path: binaries install by User-Agent (install.packages
// with PPM's documented `HTTPUserAgent` option, and pak), a dated
// snapshot since seeding resolves, an imported earlier date resolves, a
// date before both answers `snapshot.before_observation`, and pak's PPM
// system-requirements lookup (`R_PKG_SYSREQS2=false`) answers from the
// Registry's `__api__`.

const UJ7_DAY: &str = "2030-06-10";
/// 30 days before the proxy's first observation.
const UJ7_IMPORTED: &str = "2030-05-11";
const UJ7_BEFORE: &str = "2030-04-01";
const BIN_MT: &str = "application/vnd.openseat.cran.binary";

/// PPM's documented setting for `install.packages` on Linux: R's
/// version and platform in the `User-Agent`.
const PPM_USER_AGENT: &str = r#"options(HTTPUserAgent = sprintf("R/%s R (%s)", getRversion(),
    paste(getRversion(), R.version["platform"], R.version["arch"], R.version["os"])))"#;

/// Builds `pkg` from `source` with the runner's R (`R CMD INSTALL
/// --build`): a real binary for this platform, as E06 would publish it.
fn build_binary(work: &Path, pkg: &str, version: &str, source: &[u8]) -> Vec<u8> {
    let dir = work.join(format!("build-{pkg}"));
    let lib = dir.join("lib");
    std::fs::create_dir_all(&lib).unwrap();
    let tarball = dir.join(format!("{pkg}_{version}.tar.gz"));
    std::fs::write(&tarball, source).unwrap();
    let out = std::process::Command::new("R")
        .args(["CMD", "INSTALL", "--build"])
        // `R CMD INSTALL` only takes `--library=DIR` (or `-l DIR`): a bare
        // `--library DIR` is ignored with a warning and falls back to the
        // site library.
        .arg(format!("--library={}", lib.display()))
        .arg(&tarball)
        .current_dir(&dir)
        .env("R_LIBS_USER", "")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The package must land in our library, not wherever R falls back to
    // (as root the site library is writable, so a misread flag would pass).
    assert!(
        lib.join(pkg).join("DESCRIPTION").is_file(),
        "{pkg} was not installed into {}: {}",
        lib.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    let built = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| {
            p.file_name().is_some_and(|n| {
                n.to_string_lossy()
                    .starts_with(&format!("{pkg}_{version}_R_"))
            })
        })
        .expect("R CMD INSTALL --build wrote a binary");
    std::fs::read(built).unwrap()
}

/// Publishes `bytes` as the derived binary `file` of `source` (E06's
/// build publishes binaries so; no HTTP route uploads one).
async fn derived_binary(
    reg: &Reg,
    repo: &str,
    pkg: &str,
    file: &str,
    bytes: Vec<u8>,
    source: &str,
) {
    use registry_store::{OrgRepo, RepositoryRepo};
    use sqlx::Connection;
    let state = reg.state();
    let org = state.store.org_by_name("default").await.unwrap().unwrap();
    let r = state
        .store
        .repository_by_name(org.id, repo)
        .await
        .unwrap()
        .unwrap();
    let version = file
        .rsplit('_')
        .next()
        .unwrap()
        .trim_end_matches(".tar.gz")
        .to_owned();
    let body: registry_blob::ByteStream = Box::pin(futures_util::stream::once(async move {
        Ok(bytes::Bytes::from(bytes))
    }));
    let up = state
        .repos
        .upload(
            &registry_types::Principal::system(),
            &r,
            (pkg, &version, file),
            body,
            None,
            true,
        )
        .await
        .unwrap();
    let id = up.decision.id.to_string();
    let mut db = common::writable_db(reg).await;
    sqlx::query("UPDATE decisions SET derived_from_decision_id = $1 WHERE id = $2")
        .bind(source.to_owned())
        .bind(id.clone())
        .execute(&mut db)
        .await
        .unwrap();
    db.close().await.unwrap();
    reg.wait_state(&id, "published").await;
}

async fn uj7_scenarios(b: Backend, work: &Path, report: &mut Report) {
    let clock = Arc::new(OffsetClock::at(
        parse_utc_date(UJ7_DAY).unwrap() + 20 * HOUR,
    ));
    let dir = tempfile::tempdir().unwrap();
    let scanners = osv(dir.path()).replace(
        &format!("media_types = [\"{SRC}\"]"),
        &format!("media_types = [\"{SRC}\", \"{BIN_MT}\"]"),
    );
    let text = config_text_timed(b, dir.path(), &scanners, FAST).await;
    let reg = start_text_clocked(
        b,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    let base = reg.base.clone();
    // The PPM a team leaves: CRAN content at a `__linux__` URL.
    let up = CranUpstream::start().await;
    for (name, version, at) in [
        ("cranpkg", "1.0", "2030-04-20 09:00"),
        ("cranpkg", "2.0", "2030-06-01 09:00"),
    ] {
        up.add_package(name, version, "");
        up.set_published(name, version, at);
    }
    let old_ppm = format!("{}/cran/__linux__/noble/latest", up.url);
    let out = r_run(
        work,
        &format!("{b:?}-uj7-before"),
        &old_ppm,
        &base_install("cranpkg"),
    )
    .await;
    assert!(
        installed(&out, "2.0"),
        "the fixture PPM URL works: {}",
        out.1
    );

    create(&reg, "internal-r", "hosted", "public", json!({})).await;
    create(
        &reg,
        "cran-proxy",
        "proxy",
        "public",
        json!({ "upstream": { "url": up.url } }),
    )
    .await;
    create(
        &reg,
        "r",
        "virtual",
        "public",
        json!({ "members": ["internal-r", "cran-proxy"] }),
    )
    .await;
    let source = registry_eco_r::fixture::source_package("acmeutils", "1.2.0", "");
    let source_id = publish(&reg, "internal-r", "acmeutils", "1.2.0").await;
    let binary = build_binary(work, "acmeutils", "1.2.0", &source);
    derived_binary(
        &reg,
        "internal-r",
        "acmeutils",
        "ubuntu-24.04-x86_64/4.3/acmeutils_1.2.0.tar.gz",
        binary,
        &source_id,
    )
    .await;
    let xml = registry_eco_r::fixture::source_package(
        "xmltool",
        "1.0.0",
        "SystemRequirements: libxml2\n",
    );
    let r = reg
        .put(
            "/default/internal-r/src/contrib/xmltool_1.0.0.tar.gz",
            xml,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
        .await;
    // Seeding: the proxy observes its upstream and fetches cranpkg today.
    let r = reg
        .post(
            "/api/v1/orgs/default/repos/cran-proxy/seeds",
            json!({ "packages": [{ "name": "cranpkg" }] }),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
    reg.wait_json_admin(r.header("location").unwrap(), |s| s["state"] == "done")
        .await;
    reg.wait_file_state("cran-proxy", "cranpkg", "2.0", "published")
        .await;
    reg.settle().await;
    // The day closes; an admin imports the set current 30 days before.
    clock.set(parse_utc_date(UJ7_DAY).unwrap() + DAY_MS + HOUR);
    reg.wait_closed(UJ7_DAY).await;
    let r = reg
        .post(
            "/api/v1/orgs/default/repos/cran-proxy/seeds",
            json!({ "packages": [{ "name": "cranpkg" }], "as_of": UJ7_IMPORTED }),
        )
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
    reg.wait_json_admin(r.header("location").unwrap(), |s| s["state"] == "done")
        .await;
    reg.wait_text(
        &format!("/default/cran-proxy@{UJ7_IMPORTED}/src/contrib/PACKAGES"),
        |t| t.contains("Package: cranpkg\nVersion: 1.0\n"),
    )
    .await;
    reg.settle().await;

    let ppm = |repo: &str, snap: &str| format!("{base}/default/{repo}/__linux__/noble/{snap}");
    let with_ua = |body: String| format!("{PPM_USER_AGENT}\n{body}");
    // Review G4: what the Registry served, from its download log: the
    // binary's and the source's digests.
    let digest_of = |files: &[Value], binary: bool| -> String {
        files
            .iter()
            .find(|f| {
                f["artifact"]["filename"]
                    .as_str()
                    .is_some_and(|n| n.contains('/') == binary)
            })
            .and_then(|f| f["artifact"]["digest"].as_str())
            .unwrap_or_else(|| panic!("{files:?}"))
            .to_owned()
    };
    let files = reg.files("internal-r", "acmeutils").await;
    let (bin_digest, src_digest) = (digest_of(&files, true), digest_of(&files, false));
    // Binaries by User-Agent.
    for (client, body, binary) in [
        ("install.packages", with_ua(base_install("acmeutils")), true),
        ("install.packages", base_install("acmeutils"), false),
        ("pak", pak_install("acmeutils", "acmeutils"), true),
    ] {
        let label = format!(
            "{b:?}-uj7-{client}-{}",
            if binary { "binary" } else { "no-ua" }
        );
        let before = (
            served(&reg, &bin_digest).await,
            served(&reg, &src_digest).await,
        );
        let out = r_run(work, &label, &ppm("r", "latest"), &body).await;
        // The download log is flushed every second.
        let mut after = before;
        for _ in 0..100 {
            after = (
                served(&reg, &bin_digest).await,
                served(&reg, &src_digest).await,
            );
            if after != before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let got_binary = after.0 > before.0 && after.1 == before.1;
        let got_source = after.1 > before.1 && after.0 == before.0;
        let ok = installed(&out, "1.2.0") && if binary { got_binary } else { got_source };
        report.record(
            b,
            client,
            if binary {
                "ppm binary by user-agent"
            } else {
                "ppm source without an R user-agent"
            },
            ok,
            &out.1,
            json!({ "repos": ppm("r", "latest") }),
        );
        assert!(ok, "{label} (binary expected: {binary}): {}", out.1);
    }
    // A dated snapshot since seeding, an imported earlier date.
    for (label, repo, snap, version) in [
        ("snapshot since seeding", "r", UJ7_DAY, "2.0"),
        ("imported earlier date", "cran-proxy", UJ7_IMPORTED, "1.0"),
    ] {
        for (client, body) in [
            ("install.packages", with_ua(base_install("cranpkg"))),
            ("pak", pak_install("cranpkg", "cranpkg")),
        ] {
            let l = format!("{b:?}-uj7-{client}-{}", label.replace(' ', "-"));
            let out = r_run(work, &l, &ppm(repo, snap), &body).await;
            let ok = installed(&out, version);
            report.record(
                b,
                client,
                label,
                ok,
                &out.1,
                json!({ "repos": ppm(repo, snap) }),
            );
            assert!(ok, "{l}: {}", out.1);
        }
    }
    // A date before both: refused as such, and no client installs.
    let r = reg
        .get(&format!(
            "/default/cran-proxy/__linux__/noble/{UJ7_BEFORE}/src/contrib/PACKAGES"
        ))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(
        r.header("x-openseat-error"),
        Some("snapshot.before_observation")
    );
    let out = r_run(
        work,
        &format!("{b:?}-uj7-before-observation"),
        &ppm("cran-proxy", UJ7_BEFORE),
        &with_ua(base_install("cranpkg")),
    )
    .await;
    let ok = !installed(&out, "1.0") && !installed(&out, "2.0");
    report.record(
        b,
        "install.packages",
        "date before observation",
        ok,
        &out.1,
        json!({}),
    );
    assert!(ok, "{}", out.1);
    // pak's PPM system-requirements lookup (pkgdepends' RSPM resolver,
    // `R_PKG_SYSREQS2=false`): it POSTs the requirements text to
    // `$RSPM_ROOT/__api__/repos/$RSPM_REPO_ID/sysreqs`; the answer is the
    // Registry's (its install command is written `apt-get install -y`,
    // pak's own rules write `apt-get -y install`). pak's plan for the
    // package, from its own copy of the same r-hub rules and the
    // `SystemRequirements` the PPM index lists, names the same package.
    let code = r#"r <- pak:::remote(function() pkgdepends:::sysreqs_resolve("libxml2", "ubuntu-24.04"))
        cat("API=", paste(c(r$url, r$install_scripts), collapse = "|"), "\n", sep = "")
        p <- pak::pkg_sysreqs("xmltool", sysreqs_platform = "ubuntu-24.04")
        cat("PLAN=", paste(p$install_scripts, collapse = "|"), "\n", sep = "")"#;
    let dirp = work.join(format!("{b:?}-uj7-sysreqs"));
    std::fs::create_dir_all(dirp.join("cache")).unwrap();
    let env = vec![
        ("REPO", ppm("r", "latest")),
        ("LIB", dirp.join("lib").display().to_string()),
        ("R_TIMEOUT", R_TIMEOUT_S.to_string()),
        ("R_PKG_SYSREQS2", "false".to_owned()),
        ("RSPM_ROOT", format!("{base}/default/r")),
        ("RSPM_REPO_ID", "1".to_owned()),
    ];
    let full = format!("{PRELUDE}\n{code}");
    let out = tokio::task::spawn_blocking(move || r_raw(&full, &env, &dirp).unwrap())
        .await
        .unwrap();
    let api = format!(
        "API={base}/default/r/__api__/repos/1/sysreqs?distribution=ubuntu&release=24.04|apt-get install -y libxml2-dev\n"
    );
    let ok =
        out.0 && out.1.contains(&api) && out.1.contains("PLAN=apt-get -y install libxml2-dev\n");
    report.record(b, "pak", "ppm sysreqs api", ok, &out.1, json!({}));
    assert!(ok, "pak sysreqs (want {api}): {}", out.1);
    reg.stop().await;
    up.stop();
}

/// How many times the Registry served the file of `digest`, from its
/// download log (rows and anonymous aggregates).
async fn served(reg: &Reg, digest: &str) -> i64 {
    let r = reg
        .admin_get(&format!("/api/v1/downloads?digest={digest}"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let j = r.json();
    let rows = j["items"]
        .as_array()
        .map_or(0, |a| a.iter().filter(|x| x["kind"] != "aggregate").count());
    let aggs: i64 = j["aggregates"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x["count"].as_i64()).sum())
        .unwrap_or(0);
    i64::try_from(rows).unwrap() + aggs
}

#[tokio::test(flavor = "multi_thread")]
async fn r_clients_pass_uj7_leaving_ppm() {
    let required = std::env::var("REGISTRY_TEST_REQUIRE_R").is_ok_and(|v| v == "1");
    let (r_version, pak_version) = match clients() {
        Ok(v) => v,
        Err(why) if required => panic!("REGISTRY_TEST_REQUIRE_R=1 but {why}"),
        Err(why) => {
            eprintln!("R clients are not on this runner ({why}): UJ-7 not run");
            return;
        }
    };
    let work = tempfile::tempdir().unwrap();
    let mut report = Report::default();
    for b in backends() {
        uj7_scenarios(b, work.path(), &mut report).await;
    }
    let out: PathBuf = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(
        out.join("r-client-uj7-report.json"),
        serde_json::to_vec_pretty(&json!({
            "repo_type": "cran",
            "journey": "UJ-7",
            "clients": { "R": r_version, "pak": pak_version },
            "results": report.rows,
        }))
        .unwrap(),
    )
    .unwrap();
}

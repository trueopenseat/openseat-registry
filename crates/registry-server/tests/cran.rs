//! Story 5.1 (E05 R1–R4): the native `cran` repository type end to end
//! through HTTP, on SQLite and Postgres (`REGISTRY_TEST_POSTGRES_URL`):
//! hosted publishing with DESCRIPTION checks, immutable versions with an
//! Archive, a CRAN proxy's first fetch, hold, pre-scan and lockfile seed,
//! virtual repositories and dated views, canonical binary paths, and the
//! proxy timings. The upstream is a local CRAN-like fixture; R clients
//! themselves run in `r_clients.rs`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::cran_upstream::{CranUpstream, md5_hex};
use common::{Backend, Reg, Resp, backends, config_text_timed, start_text, start_text_clocked};
use registry_eco_r::fixture::{binary_package, raw_package, source_package};
use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

const SRC: &str = "application/vnd.openseat.cran.source";
const BIN_MT: &str = "application/vnd.openseat.cran.binary";
const BIN: &str = env!("CARGO_BIN_EXE_openseat-registry");
const DAY: &str = "2030-04-14";
const HOUR: i64 = 3_600_000;

/// Short job timings: retries within seconds.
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

/// A fixture OSV database with one CRAN advisory (an empty one pauses the
/// adapter).
fn osv_db(dir: &Path) {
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

/// The OSV adapter, required and embedded, for R files.
fn osv_scanner(db: &Path) -> String {
    format!(
        "[scanners.osv]\nrequired = true\nmedia_types = [\"{SRC}\", \"{BIN_MT}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\n",
        db.display()
    )
}

async fn start_r(b: Backend) -> Reg {
    let dir = tempfile::tempdir().unwrap();
    osv_db(&dir.path().join("osv-db"));
    let text = config_text_timed(
        b,
        dir.path(),
        &osv_scanner(&dir.path().join("osv-db")),
        FAST,
    )
    .await;
    start_text(b, dir, &text).await
}

fn midnight() -> i64 {
    parse_utc_date(DAY).unwrap()
}

async fn start_r_at_day(b: Backend) -> (Reg, Arc<OffsetClock>) {
    let clock = Arc::new(OffsetClock::at(midnight() + 22 * HOUR));
    let dir = tempfile::tempdir().unwrap();
    osv_db(&dir.path().join("osv-db"));
    let text = config_text_timed(
        b,
        dir.path(),
        &osv_scanner(&dir.path().join("osv-db")),
        FAST,
    )
    .await;
    let reg = start_text_clocked(
        b,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    (reg, clock)
}

async fn create(reg: &Reg, name: &str, kind: &str, config: Value) -> Resp {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    reg.post(
        "/api/v1/orgs/default/repos",
        json!({ "name": name, "kind": kind, "repo_type": "cran", "config": config }),
    )
    .await
}

async fn hosted(reg: &Reg, name: &str) {
    let r = create(reg, name, "hosted", json!({})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

async fn proxy(reg: &Reg, name: &str, upstream: &str, extra: Value) -> Value {
    let mut c = json!({ "upstream": { "url": upstream } });
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    let r = create(reg, name, "proxy", c).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    r.json()
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

async fn put(reg: &Reg, repo: &str, name: &str, version: &str, bytes: Vec<u8>) -> Resp {
    reg.put(
        &format!("/default/{repo}/src/contrib/{name}_{version}.tar.gz"),
        bytes,
        &[],
    )
    .await
}

/// Uploads a fixture source package and waits until it is published.
async fn publish(
    reg: &Reg,
    repo: &str,
    name: &str,
    version: &str,
    extra: &str,
) -> (String, Vec<u8>) {
    let bytes = source_package(name, version, extra);
    let r = put(reg, repo, name, version, bytes.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", text(&r));
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    reg.wait_state(&id, "published").await;
    (id, bytes)
}

/// The stanzas of a `PACKAGES` text, by package.
fn stanzas(packages: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    registry_eco_r::dcf::parse(packages)
        .unwrap()
        .into_iter()
        .map(|p| (p["Package"].clone(), p))
        .collect()
}

fn gunzip(bytes: &[u8]) -> String {
    use std::io::Read;
    let mut out = String::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_string(&mut out)
        .unwrap();
    out
}

/// A refusal in R's plain-text shape, the code in the header.
fn refused(r: &Resp, status: StatusCode, code: &str) {
    assert_eq!(r.status, status, "{}", text(r));
    assert_eq!(r.header("x-openseat-error"), Some(code));
    assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
    assert!(text(r).starts_with(&format!("{code}: ")), "{}", text(r));
}

/// Crit 1 (R1): a hosted `cran` repository publishes an `R CMD build`
/// tarball and lists it in `PACKAGES` and `PACKAGES.gz` with its
/// dependency fields and MD5sum; a tarball with a missing or malformed
/// DESCRIPTION, or one disagreeing with its file name, is refused naming
/// the field.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_a_hosted_repository_publishes_and_serves_source_packages() {
    for b in backends() {
        let reg = start_r(b).await;
        hosted(&reg, "internal-r").await;
        let empty = reg.get("/default/internal-r/src/contrib/PACKAGES").await;
        assert_eq!(
            empty.status,
            StatusCode::OK,
            "a new repository's index answers"
        );
        assert_eq!(text(&empty), "");
        let (_, bytes) = publish(
            &reg,
            "internal-r",
            "acmeutils",
            "1.2.0",
            "Depends: R (>= 4.1)\nImports: R6,\n    glue (>= 1.6)\nLinkingTo: Rcpp\n",
        )
        .await;
        let index = reg
            .wait_text("/default/internal-r/src/contrib/PACKAGES", |t| {
                t.contains("Package: acmeutils")
            })
            .await;
        let s = &stanzas(&index)["acmeutils"];
        assert_eq!(s["Version"], "1.2.0");
        assert_eq!(s["Depends"], "R (>= 4.1)");
        assert_eq!(s["Imports"], "R6, glue (>= 1.6)");
        assert_eq!(s["LinkingTo"], "Rcpp");
        assert_eq!(s["MD5sum"], md5_hex(&bytes));
        assert_eq!(s["License"], "MIT + file LICENSE");
        let r = reg.get("/default/internal-r/src/contrib/PACKAGES").await;
        assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
        assert!(r.header("etag").is_some());
        let gz = reg.get("/default/internal-r/src/contrib/PACKAGES.gz").await;
        assert_eq!(gz.status, StatusCode::OK);
        assert_eq!(gunzip(&gz.body), index, "PACKAGES.gz is PACKAGES gzipped");
        let file = reg
            .get("/default/internal-r/src/contrib/acmeutils_1.2.0.tar.gz")
            .await;
        assert_eq!(file.status, StatusCode::OK);
        assert_eq!(file.body, bytes);

        // Refusals: `artifact.invalid`, the type's code naming the field.
        let cases: Vec<(&str, &str, Vec<u8>, &str)> = vec![
            (
                "acmeutils",
                "2.0.0",
                raw_package(&[("acmeutils/NAMESPACE", b"")]),
                "cran.description_missing: the archive has no acmeutils/DESCRIPTION",
            ),
            (
                "acmeutils",
                "2.0.1",
                raw_package(&[("acmeutils/DESCRIPTION", b"Package acmeutils\n")]),
                "cran.description_invalid: DESCRIPTION line 1",
            ),
            (
                "acmeutils",
                "2.0.2",
                raw_package(&[("acmeutils/DESCRIPTION", b"Package: acmeutils\n")]),
                "cran.field_missing: field `Version`",
            ),
            (
                "acmeutils",
                "2.0.3",
                source_package("acmeutils", "2.0.4", ""),
                "cran.version_mismatch: field `Version`",
            ),
            (
                "otherpkg",
                "1.0",
                source_package("acmeutils", "1.0", ""),
                "cran.package_mismatch: field `Package`",
            ),
        ];
        for (name, version, bytes, expect) in cases {
            let r = put(&reg, "internal-r", name, version, bytes).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", text(&r));
            assert_eq!(r.header("x-openseat-error"), Some("artifact.invalid"));
            assert!(text(&r).contains(expect), "{expect}: {}", text(&r));
        }
        reg.settle().await;
        let after = reg.get("/default/internal-r/src/contrib/PACKAGES").await;
        assert_eq!(text(&after), index, "a refused upload lists nothing");
        reg.stop().await;
    }
}

/// Crit 2 (R1, R3): a new version takes `PACKAGES`, the older one moves to
/// `Archive/` and still installs by its exact version; the same version
/// with other bytes is refused and the original keeps serving; a yanked
/// version leaves `PACKAGES` and stays in `Archive/`.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_versions_are_immutable_and_history_is_kept() {
    for b in backends() {
        let reg = start_r(b).await;
        hosted(&reg, "internal-r").await;
        let (_, v12) = publish(&reg, "internal-r", "acmeutils", "1.2.0", "").await;
        let (v13_id, _) = publish(&reg, "internal-r", "acmeutils", "1.3.0", "").await;
        let index = reg
            .wait_text("/default/internal-r/src/contrib/PACKAGES", |t| {
                t.contains("Version: 1.3.0")
            })
            .await;
        assert!(!index.contains("1.2.0"), "{index}");
        let archive = reg
            .wait_text("/default/internal-r/src/contrib/Archive/acmeutils/", |t| {
                t.contains("acmeutils_1.2.0.tar.gz")
            })
            .await;
        assert!(!archive.contains("1.3.0"), "{archive}");
        for path in [
            "/default/internal-r/src/contrib/Archive/acmeutils/acmeutils_1.2.0.tar.gz",
            "/default/internal-r/src/contrib/acmeutils_1.2.0.tar.gz",
        ] {
            let r = reg.get(path).await;
            assert_eq!(r.status, StatusCode::OK, "{path}");
            assert_eq!(r.body, v12, "{path}");
        }
        let other = source_package("acmeutils", "1.2.0", "Suggests: testthat\n");
        assert_ne!(other, v12);
        let r = put(&reg, "internal-r", "acmeutils", "1.2.0", other).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", text(&r));
        assert_eq!(
            r.header("x-openseat-error"),
            Some("artifact.version_exists")
        );
        let r = reg
            .get("/default/internal-r/src/contrib/Archive/acmeutils/acmeutils_1.2.0.tar.gz")
            .await;
        assert_eq!(r.body, v12, "the original keeps serving");

        // A yanked version leaves PACKAGES; an exact pin still resolves.
        let r = reg.transition(&v13_id, "yank").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_text("/default/internal-r/src/contrib/PACKAGES", |t| {
            t.contains("Version: 1.2.0") && !t.contains("1.3.0")
        })
        .await;
        reg.wait_text("/default/internal-r/src/contrib/Archive/acmeutils/", |t| {
            t.contains("acmeutils_1.3.0.tar.gz")
        })
        .await;
        let r = reg
            .get("/default/internal-r/src/contrib/Archive/acmeutils/acmeutils_1.3.0.tar.gz")
            .await;
        assert_eq!(r.status, StatusCode::OK);
        reg.stop().await;
    }
}

/// Runs the binary with `args`; its exit code, stdout and stderr.
fn run(args: Vec<String>, dir: std::path::PathBuf) -> (i32, String, String) {
    let out = std::process::Command::new(BIN)
        .args(&args)
        .current_dir(dir)
        .env("OPENSEAT_LOG", "warn")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Crit 3 (R2): a CRAN proxy with the OSV adapter required lists what its
/// upstream's `PACKAGES` lists, fetches, scans and streams a package nobody
/// fetched within the 30 s default hold, pre-scans a package's newest
/// version when its index is read, and `seed --from lockfile renv.lock`
/// queues every pinned package and version, archived ones included.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_a_cran_proxy_fetches_holds_prescans_and_seeds() {
    for b in backends() {
        let up = CranUpstream::start().await;
        let praise = up.add_package("praise", "1.0.0", "");
        up.add_package("R6", "2.5.0", "");
        up.add_package("R6", "2.5.1", "Depends: R (>= 3.0)\n");
        up.add_package("glue", "1.6.0", "");
        up.add_package("glue", "1.7.0", "");
        let reg = start_r(b).await;
        let created = proxy(&reg, "cran-proxy", &up.url, json!({})).await;
        assert_eq!(created["effective"]["hold"], "30s", "{created}");
        assert_eq!(created["effective"]["index_mode"], "upstream");

        let index = reg
            .wait_text("/default/cran-proxy/src/contrib/PACKAGES", |t| {
                t.contains("Package: praise")
            })
            .await;
        let s = stanzas(&index);
        assert_eq!(s["praise"]["MD5sum"], md5_hex(&praise));
        assert_eq!(s["R6"]["Version"], "2.5.1");
        assert_eq!(s["R6"]["Depends"], "R (>= 3.0)");
        assert_eq!(s["glue"]["Version"], "1.7.0");

        // A never-fetched file: fetched, staged, scanned, streamed.
        assert_eq!(up.file_hits("praise"), 0);
        let r = reg
            .get("/default/cran-proxy/src/contrib/praise_1.0.0.tar.gz")
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", text(&r));
        assert_eq!(r.body, praise);
        let d = reg
            .wait_file_state("cran-proxy", "praise", "1.0.0", "published")
            .await;
        assert_eq!(d["artifact"]["purl"], "pkg:cran/praise@1.0.0", "{d}");

        // Reading a package's index pre-scans its newest version.
        let listing = reg.get("/default/cran-proxy/src/contrib/Archive/R6/").await;
        assert_eq!(listing.status, StatusCode::OK);
        reg.wait_file_state("cran-proxy", "R6", "2.5.1", "published")
            .await;
        let listing = reg
            .wait_text("/default/cran-proxy/src/contrib/Archive/R6/", |t| {
                t.contains("R6_2.5.0.tar.gz")
            })
            .await;
        assert!(!listing.contains("R6_2.5.1"), "{listing}");
        assert!(
            reg.files("cran-proxy", "R6")
                .await
                .iter()
                .all(|d| d["artifact"]["version"] == "2.5.1")
        );

        // seed --from lockfile renv.lock: every pinned package and version.
        let lock = reg.dir.path().join("renv.lock");
        std::fs::write(
            &lock,
            serde_json::to_vec(&json!({
                "R": { "Version": "4.4.1" },
                "Packages": {
                    "glue": { "Package": "glue", "Version": "1.6.0", "Source": "Repository" },
                    "praise": { "Package": "praise", "Version": "1.0.0", "Source": "Repository" },
                    "mine": { "Package": "mine", "Version": "0.1", "Source": "GitHub" }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let token = reg.running.as_ref().unwrap().token_file.clone();
        let args: Vec<String> = [
            "seed",
            "default",
            "cran-proxy",
            "--from",
            "lockfile",
            lock.to_str().unwrap(),
            "--url",
            &reg.base,
            "--token-file",
            token.to_str().unwrap(),
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let cwd = reg.dir.path().to_path_buf();
        let (code, out, err) = tokio::task::spawn_blocking(move || run(args, cwd))
            .await
            .unwrap();
        assert_eq!(code, 0, "{err}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["state"], "done", "{v}");
        assert_eq!(v["enqueued"], 1, "glue 1.6.0: {v}");
        assert_eq!(v["already_known"], 1, "praise 1.0.0: {v}");
        reg.wait_file_state("cran-proxy", "glue", "1.6.0", "published")
            .await;
        let r = reg
            .get("/default/cran-proxy/src/contrib/Archive/glue/glue_1.6.0.tar.gz")
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", text(&r));
        reg.stop().await;
        up.stop();
    }
}

/// Crit 3: with a scan slower than the hold, the client gets a plain-text
/// `503` with `Retry-After` and `proxy.first_fetch_pending`; once the scan
/// is done the same request is served. (The adapter's scan takes 3 s from
/// its lease, which comes after the request: the 1 s hold always ends
/// first, however fast or slow the runner.)
#[tokio::test(flavor = "multi_thread")]
async fn crit3_a_scan_slower_than_the_hold_answers_503() {
    for b in backends() {
        let up = CranUpstream::start().await;
        let praise = up.add_package("praise", "1.0.0", "");
        let dir = tempfile::tempdir().unwrap();
        let scanner = format!(
            "[scanners.stub]\nrequired = true\nmedia_types = [\"{SRC}\"]\negress = \"none\"\n"
        );
        let text_cfg = config_text_timed(b, dir.path(), &scanner, FAST).await;
        let reg = start_text(b, dir, &text_cfg).await;
        let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
            &reg.base, &reg.token,
        ));
        let adapter = registry_testkit::StubAdapter::new(client, "stub", "1", "slow-stub")
            .scripted(registry_testkit::Script {
                verdict: Some("clean".into()),
                delay: Some(std::time::Duration::from_secs(3)),
                fail: false,
            });
        let (stop, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(adapter.run(rx));
        proxy(
            &reg,
            "cran-proxy",
            &up.url,
            json!({ "first_fetch": { "hold": "1s" } }),
        )
        .await;
        reg.wait_text("/default/cran-proxy/src/contrib/PACKAGES", |t| {
            t.contains("praise")
        })
        .await;
        let r = reg
            .get("/default/cran-proxy/src/contrib/praise_1.0.0.tar.gz")
            .await;
        refused(
            &r,
            StatusCode::SERVICE_UNAVAILABLE,
            "proxy.first_fetch_pending",
        );
        assert_eq!(r.header("retry-after"), Some("1"));
        reg.wait_file_state("cran-proxy", "praise", "1.0.0", "published")
            .await;
        let r = reg
            .get("/default/cran-proxy/src/contrib/praise_1.0.0.tar.gz")
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, praise);
        let _ = stop.send(true);
        reg.stop().await;
        up.stop();
    }
}

/// Crit 4 (R3): a virtual `r` over `internal-r` then `cran-proxy`, with an
/// allowlist: a name `internal-r` holds resolves there and never from the
/// proxy, names outside the allowlist are absent, and after the day closes
/// `r@<day>` lists exactly what was published that day; a digest
/// quarantined after the day stays listed there and is refused
/// `403 artifact.quarantined` on every path.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_virtual_repositories_and_dated_views() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("shared", "1.0.0", "");
        let praise = up.add_package("praise", "1.0.0", "");
        up.add_package("R6", "2.5.1", "");
        let (reg, clock) = start_r_at_day(b).await;
        hosted(&reg, "internal-r").await;
        let (acme_id, acme) = publish(&reg, "internal-r", "acmeutils", "1.2.0", "").await;
        let (_, shared) = publish(&reg, "internal-r", "shared", "2.0.0", "").await;
        proxy(&reg, "cran-proxy", &up.url, json!({})).await;
        let r = create(
            &reg,
            "r",
            "virtual",
            json!({ "members": ["internal-r", "cran-proxy"],
                    "allowlist": ["acmeutils", "shared", "praise"] }),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        // The proxy reads its upstream index; the virtual follows.
        reg.wait_text("/default/cran-proxy/src/contrib/PACKAGES", |t| {
            t.contains("praise")
        })
        .await;
        let got = reg.get("/default/r/src/contrib/praise_1.0.0.tar.gz").await;
        assert_eq!(got.status, StatusCode::OK, "{}", text(&got));
        assert_eq!(got.body, praise);
        reg.wait_file_state("cran-proxy", "praise", "1.0.0", "published")
            .await;
        reg.settle().await;
        let index = reg
            .wait_text("/default/r/src/contrib/PACKAGES", |t| {
                ["acmeutils", "shared", "praise"]
                    .iter()
                    .all(|p| t.contains(&format!("Package: {p}\n")))
            })
            .await;
        let s = stanzas(&index);
        assert_eq!(
            s.keys().collect::<Vec<_>>(),
            ["acmeutils", "praise", "shared"]
        );
        assert_eq!(s["shared"]["Version"], "2.0.0", "internal-r holds shared");
        assert_eq!(s["shared"]["MD5sum"], md5_hex(&shared));
        let r = reg.get("/default/r/src/contrib/shared_2.0.0.tar.gz").await;
        assert_eq!(r.body, shared);
        let r = reg.get("/default/r/src/contrib/shared_1.0.0.tar.gz").await;
        refused(&r, StatusCode::NOT_FOUND, "artifact.not_found");
        let r = reg.get("/default/r/src/contrib/R6_2.5.1.tar.gz").await;
        refused(&r, StatusCode::NOT_FOUND, "artifact.not_found");
        assert_eq!(up.file_hits("shared"), 0, "never from the proxy");
        assert_eq!(up.file_hits("R6"), 0, "outside the allowlist");

        // The next day: a newer version; then the day closes.
        clock.set(midnight() + DAY_MS + HOUR);
        publish(&reg, "internal-r", "acmeutils", "1.3.0", "").await;
        reg.wait_closed(DAY).await;
        let dated = reg
            .get(&format!("/default/r@{DAY}/src/contrib/PACKAGES"))
            .await;
        assert_eq!(dated.status, StatusCode::OK, "{}", text(&dated));
        let s = stanzas(&text(&dated));
        let listed: Vec<(&str, &str)> = s
            .iter()
            .map(|(k, v)| (k.as_str(), v["Version"].as_str()))
            .collect();
        assert_eq!(
            listed,
            [
                ("acmeutils", "1.2.0"),
                ("praise", "1.0.0"),
                ("shared", "2.0.0")
            ],
            "exactly what was published that day"
        );
        let gz = reg
            .get(&format!("/default/r@{DAY}/src/contrib/PACKAGES.gz"))
            .await;
        assert_eq!(gunzip(&gz.body), text(&dated));
        let hosted_day = reg
            .get(&format!("/default/internal-r@{DAY}/src/contrib/PACKAGES"))
            .await;
        assert_eq!(
            stanzas(&text(&hosted_day)).keys().collect::<Vec<_>>(),
            ["acmeutils", "shared"]
        );
        let r = reg
            .get(&format!(
                "/default/r@{DAY}/src/contrib/acmeutils_1.2.0.tar.gz"
            ))
            .await;
        assert_eq!(r.body, acme);

        // Quarantined after the day: still listed, refused everywhere.
        let r = reg.transition(&acme_id, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let dated = reg
            .get(&format!("/default/r@{DAY}/src/contrib/PACKAGES"))
            .await;
        assert!(text(&dated).contains("Package: acmeutils\nVersion: 1.2.0\n"));
        for repo in ["internal-r", "r"] {
            for view in [repo.to_owned(), format!("{repo}@{DAY}")] {
                for path in [
                    format!("/default/{view}/src/contrib/acmeutils_1.2.0.tar.gz"),
                    format!("/default/{view}/src/contrib/Archive/acmeutils/acmeutils_1.2.0.tar.gz"),
                ] {
                    refused(
                        &reg.get(&path).await,
                        StatusCode::FORBIDDEN,
                        "artifact.quarantined",
                    );
                }
            }
        }
        reg.stop().await;
        up.stop();
    }
}

/// Uploads a derived binary through the repository service (as E06's
/// build will; no HTTP route uploads one) and links it to its source
/// decision as E03's gate-audit fixture does.
async fn derived_binary(reg: &Reg, repo: &str, file: &str, bytes: Vec<u8>, source: &str) -> String {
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
    let body: registry_blob::ByteStream = Box::pin(futures_util::stream::once(async move {
        Ok(bytes::Bytes::from(bytes))
    }));
    let up = state
        .repos
        .upload(
            &registry_types::Principal::system(),
            &r,
            ("acmeutils", "1.2.0", file),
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
    id
}

/// Crit 5 (R4): a derived binary for `ubuntu-24.04-x86_64`, R 4.5, linked
/// to its published source decision, is listed and served under its
/// target's canonical path and nowhere else; when the source is
/// quarantined the binary is refused too.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_canonical_binary_paths_list_derived_binaries_per_target() {
    for b in backends() {
        let reg = start_r(b).await;
        hosted(&reg, "internal-r").await;
        let (source_id, source) = publish(&reg, "internal-r", "acmeutils", "1.2.0", "").await;
        let bin = binary_package("acmeutils", "1.2.0", "4.5.1");
        derived_binary(
            &reg,
            "internal-r",
            "ubuntu-24.04-x86_64/4.5/acmeutils_1.2.0.tar.gz",
            bin.clone(),
            &source_id,
        )
        .await;
        let base = "/default/internal-r/bin/linux/ubuntu-24.04-x86_64/4.5/src/contrib";
        let index = reg
            .wait_text(&format!("{base}/PACKAGES"), |t| t.contains("acmeutils"))
            .await;
        let s = &stanzas(&index)["acmeutils"];
        assert_eq!(s["MD5sum"], md5_hex(&bin));
        assert!(s["Built"].starts_with("R 4.5.1;"), "{s:?}");
        let gz = reg.get(&format!("{base}/PACKAGES.gz")).await;
        assert_eq!(gunzip(&gz.body), index);
        let r = reg.get(&format!("{base}/acmeutils_1.2.0.tar.gz")).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, bin);
        // Nowhere else: not the source paths, not another target.
        let src = reg.get("/default/internal-r/src/contrib/PACKAGES").await;
        assert_eq!(
            stanzas(&text(&src))["acmeutils"]["MD5sum"],
            md5_hex(&source)
        );
        let r = reg
            .get("/default/internal-r/src/contrib/acmeutils_1.2.0.tar.gz")
            .await;
        assert_eq!(r.body, source);
        for other in [
            "/default/internal-r/bin/linux/ubuntu-22.04-x86_64/4.5/src/contrib",
            "/default/internal-r/bin/linux/ubuntu-24.04-x86_64/4.4/src/contrib",
        ] {
            let r = reg.get(&format!("{other}/PACKAGES")).await;
            refused(&r, StatusCode::NOT_FOUND, "request.not_found");
            let r = reg.get(&format!("{other}/acmeutils_1.2.0.tar.gz")).await;
            refused(&r, StatusCode::NOT_FOUND, "artifact.not_found");
        }
        let listing = reg
            .get("/default/internal-r/src/contrib/Archive/acmeutils/")
            .await;
        assert!(!text(&listing).contains("ubuntu"), "{}", text(&listing));
        // The binary inherits its source's quarantine (OQ-21).
        let r = reg.transition(&source_id, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let r = reg.get(&format!("{base}/acmeutils_1.2.0.tar.gz")).await;
        refused(&r, StatusCode::FORBIDDEN, "artifact.quarantined");
        reg.stop().await;
    }
}

/// Crit 6 (R2): without proxy timing keys, `check` prints the CRAN proxy's
/// metadata refresh and upstream sync defaults; both are settable per
/// repository, and the scheduler syncs a proxy's index at its cadence with
/// nobody asking.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_proxy_refresh_and_sync_are_configured() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("registry.toml");
    std::fs::write(&cfg, "[server]\nlisten = \"127.0.0.1:0\"\n").unwrap();
    let out = std::process::Command::new(BIN)
        .args(["check", "--config", cfg.to_str().unwrap()])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("[proxy.cran]\nmetadata_refresh = \"1h\"\nupstream_sync = \"24h\"\n"),
        "{stdout}"
    );
    assert!(stdout.contains("#   cran 1h 24h"), "{stdout}");
    assert!(stdout.contains("#   cran 30s"), "the cran hold: {stdout}");

    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("praise", "1.0.0", "");
        let reg = start_r(b).await;
        let c = proxy(
            &reg,
            "tuned",
            &up.url,
            json!({ "proxy": { "metadata_refresh": "30m", "upstream_sync": "1s" } }),
        )
        .await;
        assert_eq!(c["effective"]["metadata_refresh"], "30m", "{c}");
        assert_eq!(c["effective"]["upstream_sync"], "1s", "{c}");
        let d = proxy(&reg, "plain", &up.url, json!({})).await;
        assert_eq!(d["effective"]["metadata_refresh"], "1h", "{d}");
        assert_eq!(d["effective"]["upstream_sync"], "24h", "{d}");
        let bad = create(
            &reg,
            "bad",
            "proxy",
            json!({ "upstream": { "url": up.url }, "proxy": { "upstream_sync": "0s" } }),
        )
        .await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);
        assert_eq!(bad.json()["detail"]["field"], "config.proxy.upstream_sync");

        // Read once (a sync), then a package appears upstream: reads do
        // not sync again within 30 minutes, the scheduler's 1 s cadence
        // does.
        reg.wait_text("/default/tuned/src/contrib/PACKAGES", |t| {
            t.contains("praise")
        })
        .await;
        reg.wait_text("/default/plain/src/contrib/PACKAGES", |t| {
            t.contains("praise")
        })
        .await;
        // The syncs queued at creation are done before the upstream
        // changes: only a later sync can see the new package.
        reg.wait_jobs("proxy.sync", |jobs| {
            jobs.len() == 2 && jobs.iter().all(|j| j["state"] == "done")
        })
        .await;
        up.add_package("newpkg", "0.1", "");
        reg.wait_text("/default/tuned/src/contrib/PACKAGES", |t| {
            t.contains("newpkg")
        })
        .await;
        let plain = reg.get("/default/plain/src/contrib/PACKAGES").await;
        assert!(!text(&plain).contains("newpkg"), "plain syncs daily");
        reg.stop().await;
        up.stop();
    }
}

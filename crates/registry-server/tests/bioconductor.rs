//! Story 5.2 (E05 R6, R9): the native `bioconductor` type end to end
//! through HTTP, on SQLite and Postgres (`REGISTRY_TEST_POSTGRES_URL`):
//! one repository per Bioconductor release, serving that release's trees
//! at the `BiocManager::repositories()` paths, proxied from a local
//! bioconductor.org fixture through story 5.1's hold and gate, hosted for
//! internal packages, kept apart from other releases (virtuals included),
//! with dated views and quarantine. R clients themselves run in
//! `r_clients.rs`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::bioc_upstream::BiocUpstream;
use common::{Backend, Reg, Resp, backends, config_text_timed, start_text, start_text_clocked};
use registry_eco_r::fixture::{binary_package, raw_package, source_package};
use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date, utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

const SRC: &str = "application/vnd.openseat.cran.source";
const DAY: &str = "2030-06-10";
const HOUR: i64 = 3_600_000;
const TREES: [&str; 5] = [
    "bioc",
    "data/annotation",
    "data/experiment",
    "workflows",
    "books",
];

const FAST: &str = r#"
[proxy]
min_metadata_refresh = "1s"
min_sync = "1s"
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

/// A fixture OSV database with one Bioconductor advisory.
fn osv_db(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("MAL-2030-0052.json"),
        serde_json::to_vec(&json!({
            "id": "MAL-2030-0052",
            "summary": "Malicious code in evilBio",
            "affected": [{ "package": { "ecosystem": "Bioconductor", "name": "evilBio" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }]
        }))
        .unwrap(),
    )
    .unwrap();
}

async fn config(b: Backend, dir: &Path) -> String {
    osv_db(&dir.join("osv-db"));
    let scanner = format!(
        "[scanners.osv]\nrequired = true\nmedia_types = [\"{SRC}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\n",
        dir.join("osv-db").display()
    );
    config_text_timed(b, dir, &scanner, FAST).await
}

async fn start(b: Backend) -> Reg {
    let dir = tempfile::tempdir().unwrap();
    let text = config(b, dir.path()).await;
    start_text(b, dir, &text).await
}

fn midnight() -> i64 {
    parse_utc_date(DAY).unwrap()
}

async fn start_at_day(b: Backend) -> (Reg, Arc<OffsetClock>) {
    let clock = Arc::new(OffsetClock::at(midnight() + 22 * HOUR));
    let dir = tempfile::tempdir().unwrap();
    let text = config(b, dir.path()).await;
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

fn params(release: &str, r_minor: &str) -> Value {
    json!({ "release": release, "r_minor": r_minor })
}

async fn create(reg: &Reg, name: &str, kind: &str, repo_type: &str, config: Value) -> Resp {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    reg.post(
        "/api/v1/orgs/default/repos",
        json!({ "name": name, "kind": kind, "repo_type": repo_type, "config": config }),
    )
    .await
}

async fn hosted(reg: &Reg, name: &str, release: &str) {
    let r = create(
        reg,
        name,
        "hosted",
        "bioconductor",
        json!({ "params": params(release, "4.5") }),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

async fn proxy(reg: &Reg, name: &str, up: &BiocUpstream, release: &str, extra: Value) -> Value {
    let mut c = json!({ "upstream": { "url": up.release_url(release) },
                        "params": params(release, "4.5") });
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    let r = create(reg, name, "proxy", "bioconductor", c).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    r.json()
}

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

/// A tree's path under a release repository.
fn tree(repo: &str, release: &str, tree: &str, rest: &str) -> String {
    format!("/default/{repo}/packages/{release}/{tree}/src/contrib/{rest}")
}

async fn put(reg: &Reg, repo: &str, at: &str, name: &str, version: &str, bytes: Vec<u8>) -> Resp {
    reg.put(
        &tree(repo, "3.22", at, &format!("{name}_{version}.tar.gz")),
        bytes,
        &[],
    )
    .await
}

async fn publish(reg: &Reg, repo: &str, at: &str, name: &str, version: &str) -> (String, Vec<u8>) {
    let bytes = source_package(name, version, "");
    let r = put(reg, repo, at, name, version, bytes.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", text(&r));
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    reg.wait_state(&id, "published").await;
    (id, bytes)
}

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

fn refused(r: &Resp, status: StatusCode, code: &str) {
    assert_eq!(r.status, status, "{}", text(r));
    assert_eq!(r.header("x-openseat-error"), Some(code));
    assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
    assert!(text(r).starts_with(&format!("{code}: ")), "{}", text(r));
}

/// The synthetic release 3.22 (and a 3.21 beside it): a software package
/// importing an annotation package, an experiment and a workflow package.
fn fixture(up: &BiocUpstream) -> BTreeMap<&'static str, Vec<u8>> {
    let mut out = BTreeMap::new();
    out.insert(
        "acmeBio",
        up.add_package("3.22", "bioc", "acmeBio", "1.2.0", "Imports: acmeAnno\n"),
    );
    out.insert(
        "acmeAnno",
        up.add_package("3.22", "data/annotation", "acmeAnno", "3.22.0", ""),
    );
    out.insert(
        "acmeExp",
        up.add_package("3.22", "data/experiment", "acmeExp", "1.0.0", ""),
    );
    out.insert(
        "acmeFlow",
        up.add_package("3.22", "workflows", "acmeFlow", "1.0.0", ""),
    );
    up.add_package("3.21", "bioc", "acmeBio", "1.0.0", "Imports: acmeAnno\n");
    up.add_package("3.21", "data/annotation", "acmeAnno", "3.21.0", "");
    out
}

/// Crit 1 (R6): a proxy for release 3.22 serves each tree's `PACKAGES`
/// (and `.gz`) for that release only, at the `BiocManager` paths; a path
/// naming another release is no route; a first fetch is held, gated and
/// recorded as a Bioconductor package; the version map names the release.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_a_release_proxy_serves_its_trees_through_the_hold_and_gate() {
    for b in backends() {
        let up = BiocUpstream::start().await;
        let files = fixture(&up);
        let reg = start(b).await;
        let created = proxy(&reg, "bioc-3-22", &up, "3.22", json!({})).await;
        assert_eq!(created["effective"]["hold"], "30s", "{created}");
        let expect = [
            ("bioc", "acmeBio", "1.2.0"),
            ("data/annotation", "acmeAnno", "3.22.0"),
            ("data/experiment", "acmeExp", "1.0.0"),
            ("workflows", "acmeFlow", "1.0.0"),
        ];
        for (at, name, version) in expect {
            let index = reg
                .wait_text(&tree("bioc-3-22", "3.22", at, "PACKAGES"), |t| {
                    t.contains(&format!("Package: {name}\n"))
                })
                .await;
            let s = stanzas(&index);
            assert_eq!(s.keys().collect::<Vec<_>>(), [name], "{at}: one tree only");
            assert_eq!(s[name]["Version"], version, "{at}: that release only");
            let gz = reg.get(&tree("bioc-3-22", "3.22", at, "PACKAGES.gz")).await;
            assert_eq!(gz.status, StatusCode::OK);
            assert_eq!(gunzip(&gz.body), index);
        }
        assert_eq!(
            stanzas(
                &reg.wait_text(&tree("bioc-3-22", "3.22", "bioc", "PACKAGES"), |_| true)
                    .await
            )["acmeBio"]["Imports"],
            "acmeAnno"
        );
        // A tree the upstream lacks is empty, not missing (R reads all).
        let books = reg
            .get(&tree("bioc-3-22", "3.22", "books", "PACKAGES"))
            .await;
        assert_eq!(books.status, StatusCode::OK);
        assert_eq!(text(&books), "");
        // Another release's paths are not this repository's.
        for p in [
            tree("bioc-3-22", "3.21", "bioc", "PACKAGES"),
            tree("bioc-3-22", "3.21", "bioc", "acmeBio_1.0.0.tar.gz"),
            "/default/bioc-3-22/src/contrib/PACKAGES".to_owned(),
        ] {
            refused(
                &reg.get(&p).await,
                StatusCode::NOT_FOUND,
                "request.not_found",
            );
        }
        // A first fetch: fetched from its tree, gated, served.
        assert_eq!(up.file_hits("acmeAnno"), 0);
        let r = reg
            .get(&tree(
                "bioc-3-22",
                "3.22",
                "data/annotation",
                "acmeAnno_3.22.0.tar.gz",
            ))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", text(&r));
        assert_eq!(r.body, files["acmeAnno"]);
        let d = reg
            .wait_file_state("bioc-3-22", "acmeAnno", "3.22.0", "published")
            .await;
        assert_eq!(
            d["artifact"]["purl"], "pkg:bioconductor/acmeAnno@3.22.0",
            "{d}"
        );
        // A file is served from its own tree only.
        refused(
            &reg.get(&tree("bioc-3-22", "3.22", "bioc", "acmeAnno_3.22.0.tar.gz"))
                .await,
            StatusCode::NOT_FOUND,
            "artifact.not_found",
        );
        // The version map BiocManager validates the release with.
        let y = reg.get("/default/bioc-3-22/config.yaml").await;
        assert_eq!(y.status, StatusCode::OK, "{}", text(&y));
        assert!(
            text(&y).contains("release_version: \"3.22\"\n"),
            "{}",
            text(&y)
        );
        assert!(text(&y).contains("  \"3.22\": \"4.5\"\n"), "{}", text(&y));

        // The hold: an upstream slower than it answers 503, then serves.
        up.set_file_delay(3_000);
        proxy(
            &reg,
            "bioc-slow",
            &up,
            "3.22",
            json!({ "first_fetch": { "hold": "1s" } }),
        )
        .await;
        reg.wait_text(&tree("bioc-slow", "3.22", "workflows", "PACKAGES"), |t| {
            t.contains("acmeFlow")
        })
        .await;
        let path = tree("bioc-slow", "3.22", "workflows", "acmeFlow_1.0.0.tar.gz");
        let r = reg.get(&path).await;
        refused(
            &r,
            StatusCode::SERVICE_UNAVAILABLE,
            "proxy.first_fetch_pending",
        );
        assert_eq!(r.header("retry-after"), Some("1"));
        reg.wait_file_state("bioc-slow", "acmeFlow", "1.0.0", "published")
            .await;
        let r = reg.get(&path).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, files["acmeFlow"]);
        reg.stop().await;
        up.stop();
    }
}

/// Crit 2 (R6), the hosted half: a hosted repository for 3.22 takes an
/// internal package into its software tree (and data into a data tree),
/// checks DESCRIPTION as `cran` does, and refuses a binary. Its
/// parameters are required, checked, and fixed at creation; the OSV
/// adapter files its packages under the Bioconductor ecosystem.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_a_hosted_release_takes_internal_packages_into_their_tree() {
    for b in backends() {
        let reg = start(b).await;
        hosted(&reg, "bioc-3-22-internal", "3.22").await;
        let repo = "bioc-3-22-internal";
        let (_, bytes) = publish(&reg, repo, "bioc", "acmeInternal", "0.1.0").await;
        publish(&reg, repo, "data/annotation", "acmeIntAnno", "1.0.0").await;
        let soft = reg
            .wait_text(&tree(repo, "3.22", "bioc", "PACKAGES"), |t| {
                t.contains("Package: acmeInternal\n")
            })
            .await;
        assert_eq!(stanzas(&soft).keys().collect::<Vec<_>>(), ["acmeInternal"]);
        let anno = reg
            .wait_text(&tree(repo, "3.22", "data/annotation", "PACKAGES"), |t| {
                t.contains("Package: acmeIntAnno\n")
            })
            .await;
        assert_eq!(stanzas(&anno).keys().collect::<Vec<_>>(), ["acmeIntAnno"]);
        let r = reg
            .get(&tree(repo, "3.22", "bioc", "acmeInternal_0.1.0.tar.gz"))
            .await;
        assert_eq!(r.body, bytes);
        // A newer version archives the older one in its tree.
        publish(&reg, repo, "bioc", "acmeInternal", "0.2.0").await;
        let listing = reg
            .wait_text(&tree(repo, "3.22", "bioc", "Archive/acmeInternal/"), |t| {
                t.contains("acmeInternal_0.1.0.tar.gz")
            })
            .await;
        assert!(!listing.contains("0.2.0"), "{listing}");
        let r = reg
            .get(&tree(
                repo,
                "3.22",
                "bioc",
                "Archive/acmeInternal/acmeInternal_0.1.0.tar.gz",
            ))
            .await;
        assert_eq!(r.body, bytes);

        // Refusals: the cran checks, plain text; another release's path.
        let cases = [
            (
                raw_package(&[("acmeBad/NAMESPACE", b"")]),
                "cran.description_missing",
            ),
            (
                binary_package("acmeBad", "1.0.0", "4.5.0"),
                "cran.binary_as_source",
            ),
            (
                source_package("acmeBad", "1.0.1", ""),
                "cran.version_mismatch",
            ),
        ];
        for (bytes, code) in cases {
            let r = put(&reg, repo, "bioc", "acmeBad", "1.0.0", bytes).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", text(&r));
            assert_eq!(r.header("x-openseat-error"), Some("artifact.invalid"));
            assert!(text(&r).contains(code), "{code}: {}", text(&r));
        }
        let r = reg
            .put(
                &tree(repo, "3.21", "bioc", "acmeOld_1.0.0.tar.gz"),
                source_package("acmeOld", "1.0.0", ""),
                &[],
            )
            .await;
        refused(&r, StatusCode::NOT_FOUND, "request.not_found");
        // Review F25: a package lives in one tree of the release (one purl,
        // one artifact): another tree's upload of it is refused.
        for version in ["0.1.0", "0.3.0"] {
            let r = put(
                &reg,
                repo,
                "data/annotation",
                "acmeInternal",
                version,
                source_package("acmeInternal", version, ""),
            )
            .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", text(&r));
            assert_eq!(r.header("x-openseat-error"), Some("artifact.invalid"));
            assert!(
                text(&r).contains("bioconductor.tree_conflict"),
                "{}",
                text(&r)
            );
        }
        let anno = text(
            &reg.get(&tree(repo, "3.22", "data/annotation", "PACKAGES"))
                .await,
        );
        assert!(!anno.contains("acmeInternal"), "{anno}");

        // The OSV adapter reads Bioconductor advisories for these files.
        let r = put(
            &reg,
            repo,
            "bioc",
            "evilBio",
            "1.0.0",
            source_package("evilBio", "1.0.0", ""),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", text(&r));
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        let d = reg
            .wait_json_admin(&format!("/api/v1/decisions/{id}"), |d| {
                ["rejected", "quarantined", "awaiting_review", "published"]
                    .contains(&d["state"].as_str().unwrap_or(""))
            })
            .await;
        assert_ne!(d["state"], "published", "{d}");
        // Review F19: OSV matched the Bioconductor advisory.
        assert!(osv_found(&d), "{d}");

        // Parameters: required, in their form, only the type's, fixed.
        for (repo_type, config, field) in [
            ("bioconductor", json!({}), "config.params.release"),
            (
                "bioconductor",
                json!({ "params": { "release": "3.22" } }),
                "config.params.r_minor",
            ),
            (
                "bioconductor",
                json!({ "params": { "release": "3.x", "r_minor": "4.5" } }),
                "config.params.release",
            ),
            (
                "bioconductor",
                json!({ "params": { "release": "3.22", "r_minor": "4.5", "os": "linux" } }),
                "config.params.os",
            ),
            (
                "cran",
                json!({ "params": { "release": "3.22" } }),
                "config.params.release",
            ),
        ] {
            let r = create(&reg, "bad-params", "hosted", repo_type, config.clone()).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{config}");
            assert_eq!(r.json()["code"], "request.invalid", "{config}");
            assert_eq!(r.json()["detail"]["field"], field, "{config}");
        }
        let saved = reg
            .admin_get(&format!("/api/v1/orgs/default/repos/{repo}"))
            .await
            .json();
        let r = reg
            .send_patch(
                &format!("/api/v1/orgs/default/repos/{repo}"),
                json!({ "revision": saved["revision"], "config": { "params": params("3.21", "4.5") } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["detail"]["field"], "config.params");

        // Review F5: a repository saved before its type declared the
        // parameters (its config holds none) may set them once.
        hosted(&reg, "bioc-legacy", "3.22").await;
        {
            use sqlx::Connection as _;
            let mut db = common::writable_db(&reg).await;
            sqlx::query("UPDATE repositories SET config = $1 WHERE name = $2")
                .bind("{}".to_owned())
                .bind("bioc-legacy".to_owned())
                .execute(&mut db)
                .await
                .unwrap();
            db.close().await.unwrap();
        }
        let legacy = "/api/v1/orgs/default/repos/bioc-legacy";
        let saved = reg.admin_get(legacy).await.json();
        let r = reg
            .send_patch(
                legacy,
                json!({ "revision": saved["revision"], "config": { "params": params("3.22", "4.5") } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let saved = reg.admin_get(legacy).await.json();
        let r = reg
            .send_patch(
                legacy,
                json!({ "revision": saved["revision"], "config": { "params": params("3.21", "4.5") } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "set once: {}", r.json());
        publish(&reg, "bioc-legacy", "bioc", "acmeLegacy", "1.0.0").await;
        reg.stop().await;
    }
}

/// Whether decision `d` is the default policy's answer to the OSV
/// adapter's Bioconductor advisory: quarantined as malicious, with the
/// finding (a scanner that failed would quarantine too, without it).
fn osv_found(d: &Value) -> bool {
    d["state"] == "quarantined"
        && d["reason"] == "policy.malicious"
        && d["verdicts"].as_array().into_iter().flatten().any(|v| {
            v["adapter"] == "osv"
                && v["verdict"] == "malicious"
                && v["envelope"]["findings"][0]["id"] == "MAL-2030-0052"
        })
}

/// Crit 3 (R6): repositories of 3.21 and 3.22 holding different versions
/// of one package each list only their release's; a virtual mixing the
/// releases is refused at save; one over a single release's hosted and
/// proxy repositories serves both.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_releases_stay_separate() {
    for b in backends() {
        let up = BiocUpstream::start().await;
        fixture(&up);
        let reg = start(b).await;
        proxy(&reg, "bioc-3-22", &up, "3.22", json!({})).await;
        proxy(&reg, "bioc-3-21", &up, "3.21", json!({})).await;
        for (repo, release, version) in [
            ("bioc-3-22", "3.22", "1.2.0"),
            ("bioc-3-21", "3.21", "1.0.0"),
        ] {
            let index = reg
                .wait_text(&tree(repo, release, "bioc", "PACKAGES"), |t| {
                    t.contains("acmeBio")
                })
                .await;
            let s = stanzas(&index);
            assert_eq!(s.len(), 1, "{index}");
            assert_eq!(s["acmeBio"]["Version"], version, "{repo}");
        }
        let r = create(
            &reg,
            "bioc",
            "virtual",
            "bioconductor",
            json!({ "members": ["bioc-3-22", "bioc-3-21"], "params": params("3.22", "4.5") }),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["code"], "repo.member_params_mismatch");
        assert_eq!(r.json()["detail"]["member"], "bioc-3-21");
        // Equal release, other R minor: refused too.
        proxy(
            &reg,
            "bioc-3-22-r44",
            &up,
            "3.22",
            json!({ "params": params("3.22", "4.4") }),
        )
        .await;
        let r = create(
            &reg,
            "bioc",
            "virtual",
            "bioconductor",
            json!({ "members": ["bioc-3-22-r44"], "params": params("3.22", "4.5") }),
        )
        .await;
        assert_eq!(
            r.json()["code"],
            "repo.member_params_mismatch",
            "{}",
            r.json()
        );
        // Review F1: a release proxy's upstream is that release's base, at
        // creation and on update.
        let r = create(
            &reg,
            "bioc-3-22-wrong",
            "proxy",
            "bioconductor",
            json!({ "upstream": { "url": up.release_url("3.21") }, "params": params("3.22", "4.5") }),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["detail"]["field"], "config.upstream.url");
        let at = "/api/v1/orgs/default/repos/bioc-3-22";
        let saved = reg.admin_get(at).await.json();
        let mut c = saved["config"].clone();
        c["upstream"]["url"] = json!(up.release_url("3.21"));
        let r = reg
            .send_patch(at, json!({ "revision": saved["revision"], "config": c }))
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["detail"]["field"], "config.upstream.url");

        hosted(&reg, "bioc-3-22-internal", "3.22").await;
        publish(&reg, "bioc-3-22-internal", "bioc", "acmeInternal", "0.1.0").await;
        let r = create(
            &reg,
            "bioc",
            "virtual",
            "bioconductor",
            json!({ "members": ["bioc-3-22-internal", "bioc-3-22"], "params": params("3.22", "4.5") }),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        // Review F17: an update cannot mix releases either.
        let at = "/api/v1/orgs/default/repos/bioc";
        let saved = reg.admin_get(at).await.json();
        let r = reg
            .send_patch(
                at,
                json!({ "revision": saved["revision"], "config": {
                    "members": ["bioc-3-22-internal", "bioc-3-22", "bioc-3-21"],
                    "params": params("3.22", "4.5") } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["code"], "repo.member_params_mismatch");
        assert_eq!(r.json()["detail"]["member"], "bioc-3-21");
        assert_eq!(
            reg.admin_get(at).await.json()["revision"],
            saved["revision"]
        );
        let index = reg
            .wait_text(&tree("bioc", "3.22", "bioc", "PACKAGES"), |t| {
                t.contains("Package: acmeInternal\n") && t.contains("Package: acmeBio\n")
            })
            .await;
        assert_eq!(stanzas(&index)["acmeBio"]["Version"], "1.2.0");
        let anno = reg
            .wait_text(&tree("bioc", "3.22", "data/annotation", "PACKAGES"), |t| {
                t.contains("acmeAnno")
            })
            .await;
        assert_eq!(stanzas(&anno)["acmeAnno"]["Version"], "3.22.0");
        let y = reg.get("/default/bioc/config.yaml").await;
        assert!(
            text(&y).contains("release_version: \"3.22\""),
            "{}",
            text(&y)
        );
        reg.stop().await;
        up.stop();
    }
}

/// Crit 4 (R6, R9): after a day closes, `bioc-3-22@<day>` lists what was
/// published that day in each tree; a digest quarantined after it stays
/// listed there and is refused `403 artifact.quarantined`, live and dated,
/// directly and through a virtual.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_dated_views_and_quarantine_reach_bioconductor() {
    for b in backends() {
        let (reg, clock) = start_at_day(b).await;
        let repo = "bioc-3-22";
        hosted(&reg, repo, "3.22").await;
        let (bio_id, bio) = publish(&reg, repo, "bioc", "acmeBio", "1.2.0").await;
        publish(&reg, repo, "data/annotation", "acmeAnno", "3.22.0").await;
        let r = create(
            &reg,
            "bioc",
            "virtual",
            "bioconductor",
            json!({ "members": [repo], "params": params("3.22", "4.5") }),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        clock.set(midnight() + DAY_MS + HOUR);
        publish(&reg, repo, "bioc", "acmeBio", "1.3.0").await;
        publish(&reg, repo, "data/annotation", "acmeLater", "1.0.0").await;
        reg.wait_closed(DAY).await;
        for view in [format!("{repo}@{DAY}"), format!("bioc@{DAY}")] {
            let soft = reg.get(&tree(&view, "3.22", "bioc", "PACKAGES")).await;
            assert_eq!(soft.status, StatusCode::OK, "{}", text(&soft));
            let s = stanzas(&text(&soft));
            assert_eq!(s.len(), 1, "{view}: {}", text(&soft));
            assert_eq!(s["acmeBio"]["Version"], "1.2.0", "{view}");
            let anno = reg
                .get(&tree(&view, "3.22", "data/annotation", "PACKAGES"))
                .await;
            assert_eq!(
                stanzas(&text(&anno)).keys().collect::<Vec<_>>(),
                ["acmeAnno"],
                "{view}"
            );
            let gz = reg.get(&tree(&view, "3.22", "bioc", "PACKAGES.gz")).await;
            assert_eq!(gunzip(&gz.body), text(&soft));
            let r = reg
                .get(&tree(&view, "3.22", "bioc", "acmeBio_1.2.0.tar.gz"))
                .await;
            assert_eq!(r.body, bio, "{view}");
            refused(
                &reg.get(&tree(&view, "3.21", "bioc", "PACKAGES")).await,
                StatusCode::NOT_FOUND,
                "request.not_found",
            );
            // Review F18: dated renders take the repository's parameters.
            let y = reg.get(&format!("/default/{view}/config.yaml")).await;
            assert_eq!(y.status, StatusCode::OK, "{view}: {}", text(&y));
            assert!(
                text(&y).contains("release_version: \"3.22\"\n"),
                "{}",
                text(&y)
            );
            let listing = reg
                .get(&tree(&view, "3.22", "bioc", "Archive/acmeBio/"))
                .await;
            assert_eq!(listing.status, StatusCode::OK, "{view}: {}", text(&listing));
            assert!(
                text(&listing).contains(&format!(
                    "/default/{view}/packages/3.22/bioc/src/contrib/Archive/acmeBio/"
                )),
                "{}",
                text(&listing)
            );
        }
        // Quarantined after the day: still listed, refused everywhere.
        let r = reg.transition(&bio_id, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let dated = reg
            .get(&tree(&format!("{repo}@{DAY}"), "3.22", "bioc", "PACKAGES"))
            .await;
        assert!(text(&dated).contains("Package: acmeBio\nVersion: 1.2.0\n"));
        for v in [repo, "bioc"] {
            for view in [v.to_owned(), format!("{v}@{DAY}")] {
                for path in [
                    tree(&view, "3.22", "bioc", "acmeBio_1.2.0.tar.gz"),
                    tree(
                        &view,
                        "3.22",
                        "bioc",
                        "Archive/acmeBio/acmeBio_1.2.0.tar.gz",
                    ),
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
    }
}

/// Review F9, F3, F16: upstream changes reach each tree. A version the
/// upstream supersedes moves to its tree's `Archive/` and downloads from
/// the upstream's tree Archive; a tree whose index is missing keeps what
/// was known of it while the others update; a tree that fails fails the
/// sync, keeping everything known; an upstream with no tree at all is
/// unreachable, never an empty release.
#[tokio::test(flavor = "multi_thread")]
async fn review_upstream_changes_reach_their_tree() {
    for b in backends() {
        let up = BiocUpstream::start().await;
        let files = fixture(&up);
        let reg = start(b).await;
        let fast = json!({ "proxy": { "sync": "1s", "metadata_refresh": "1s" } });
        proxy(&reg, "bioc-3-22", &up, "3.22", fast.clone()).await;
        let anno = tree("bioc-3-22", "3.22", "data/annotation", "PACKAGES");
        let soft = tree("bioc-3-22", "3.22", "bioc", "PACKAGES");
        reg.wait_text(&anno, |t| t.contains("Version: 3.22.0\n"))
            .await;

        // Superseded upstream: listed in its tree's Archive, fetched there.
        up.add_package("3.22", "data/annotation", "acmeAnno", "3.22.1", "");
        reg.wait_text(&anno, |t| t.contains("Version: 3.22.1\n"))
            .await;
        reg.wait_text(
            &tree("bioc-3-22", "3.22", "data/annotation", "Archive/acmeAnno/"),
            |t| t.contains("acmeAnno_3.22.0.tar.gz"),
        )
        .await;
        let old = reg
            .get(&tree(
                "bioc-3-22",
                "3.22",
                "data/annotation",
                "Archive/acmeAnno/acmeAnno_3.22.0.tar.gz",
            ))
            .await;
        assert_eq!(old.status, StatusCode::OK, "{}", text(&old));
        assert_eq!(old.body, files["acmeAnno"]);
        assert!(
            up.requests().contains(
                &"/packages/3.22/data/annotation/src/contrib/Archive/acmeAnno/acmeAnno_3.22.0.tar.gz"
                    .to_owned()
            ),
            "{:?}",
            up.requests()
        );

        // A tree missing upstream: the others update, it keeps its own,
        // the packages no one fetched (listed from the upstream) included.
        let exp = tree("bioc-3-22", "3.22", "data/experiment", "PACKAGES");
        reg.wait_text(&exp, |t| t.contains("Package: acmeExp\n"))
            .await;
        up.set_tree_status("3.22", "data/experiment", Some(404));
        up.add_package("3.22", "bioc", "acmeBio", "1.3.0", "Imports: acmeAnno\n");
        reg.wait_text(&soft, |t| t.contains("Version: 1.3.0\n"))
            .await;
        reg.settle().await;
        let s = stanzas(&text(&reg.get(&exp).await));
        assert_eq!(s["acmeExp"]["Version"], "1.0.0", "{s:?}");
        up.set_tree_status("3.22", "data/experiment", None);

        // A tree failing: the sync fails whole, what is known stays.
        let index = "/packages/3.22/data/annotation/src/contrib/PACKAGES.gz";
        let asked = |up: &BiocUpstream| up.requests().iter().filter(|p| *p == index).count();
        up.set_tree_status("3.22", "data/annotation", Some(500));
        up.add_package("3.22", "bioc", "acmeBio", "1.4.0", "Imports: acmeAnno\n");
        let before = asked(&up);
        for _ in 0..200 {
            if asked(&up) >= before + 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(asked(&up) >= before + 2, "two syncs ran");
        reg.settle().await;
        let now = text(&reg.get(&soft).await);
        assert_eq!(stanzas(&now)["acmeBio"]["Version"], "1.3.0", "{now}");
        assert_eq!(
            stanzas(&text(&reg.get(&anno).await))["acmeAnno"]["Version"],
            "3.22.1"
        );
        up.set_tree_status("3.22", "data/annotation", None);
        reg.wait_text(&soft, |t| t.contains("Version: 1.4.0\n"))
            .await;

        // No tree at all: unreachable, not an empty release.
        proxy(&reg, "bioc-3-30", &up, "3.30", json!({})).await;
        for at in ["bioc", "books"] {
            let r = reg.get(&tree("bioc-3-30", "3.30", at, "PACKAGES")).await;
            assert_ne!(r.status, StatusCode::OK, "{at}: {}", text(&r));
            assert_eq!(
                r.header("x-openseat-error"),
                Some("proxy.upstream_unreachable"),
                "{at}: {}",
                text(&r)
            );
        }
        reg.stop().await;
        up.stop();
    }
}

/// Review F10 (INV-7): a private release repository answers the paths
/// this story adds — another release's, `config.yaml`, a tree's index,
/// an upload to another release by a stage-only token — exactly as a
/// repository that does not exist.
#[tokio::test(flavor = "multi_thread")]
async fn review_private_release_paths_answer_the_uniform_401() {
    for b in backends() {
        let reg = start(b).await;
        let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
        assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "bioc-private", "kind": "hosted", "repo_type": "bioconductor",
                        "visibility": "private", "config": { "params": params("3.22", "4.5") } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        publish(&reg, "bioc-private", "bioc", "acmeSecret", "0.1.0").await;
        let same = |a: &Resp, b: &Resp, what: &str| {
            assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{what}: {}", text(a));
            assert_eq!(a.status, b.status, "{what}");
            assert_eq!(
                a.header("www-authenticate"),
                b.header("www-authenticate"),
                "{what}"
            );
            assert_eq!(a.header("content-type"), b.header("content-type"), "{what}");
            assert_eq!(a.body, b.body, "{what}");
        };
        for rest in [
            "packages/3.21/bioc/src/contrib/PACKAGES",
            "packages/3.22/bioc/src/contrib/PACKAGES",
            "packages/3.22/books/src/contrib/PACKAGES",
            "packages/3.22/bioc/src/contrib/acmeSecret_0.1.0.tar.gz",
            "config.yaml",
        ] {
            let private = reg.get(&format!("/default/bioc-private/{rest}")).await;
            let missing = reg.get(&format!("/default/no-such-repo/{rest}")).await;
            same(&private, &missing, rest);
        }
        // A stage-only token: an upload to another release learns nothing.
        let u = reg.post("/api/v1/users", json!({ "login": "ci" })).await;
        assert_eq!(u.status, StatusCode::CREATED, "{}", u.json());
        let id = u.json()["id"].as_str().unwrap().to_owned();
        let role = reg
            .post(
                &format!("/api/v1/users/{id}/roles"),
                json!({ "role": "package_maintainer", "resource": "default/bioc-private/*" }),
            )
            .await;
        assert!(role.status.is_success(), "{}", role.json());
        let t = reg
            .post(
                "/api/v1/tokens",
                json!({ "kind": "personal", "name": "ci", "owner": id, "grants": [
                    { "action": "stage", "resource": "default/bioc-private/*" } ] }),
            )
            .await;
        assert!(t.status.is_success(), "{}", t.json());
        let token = t.json()["token"].as_str().unwrap().to_owned();
        let wrong = reg
            .send(
                reg.http
                    .put(format!(
                        "{}/default/bioc-private/packages/3.21/bioc/src/contrib/acmeCi_1.0.0.tar.gz",
                        reg.base
                    ))
                    .bearer_auth(&token)
                    .body(source_package("acmeCi", "1.0.0", "")),
            )
            .await;
        let read = reg
            .send(
                reg.http
                    .get(format!("{}/default/bioc-private/config.yaml", reg.base))
                    .bearer_auth(&token),
            )
            .await;
        let anon = reg.get("/default/no-such-repo/config.yaml").await;
        same(&wrong, &read, "stage-only upload to another release");
        same(&read, &anon, "stage-only read");
        reg.stop().await;
    }
}

/// Review F12 (crit 4 on the proxy of crit 1): a closed day of a release
/// proxy lists, in each tree, what it fetched by then (an open
/// membership: the software tree, never fetched from, lists nothing); a
/// day before its first observation is `snapshot.before_observation`.
#[tokio::test(flavor = "multi_thread")]
async fn review_a_release_proxy_has_dated_views() {
    for b in backends() {
        let up = BiocUpstream::start().await;
        let files = fixture(&up);
        let (reg, clock) = start_at_day(b).await;
        proxy(&reg, "bioc-3-22", &up, "3.22", json!({})).await;
        reg.wait_text(
            &tree("bioc-3-22", "3.22", "data/annotation", "PACKAGES"),
            |t| t.contains("acmeAnno"),
        )
        .await;
        let r = reg
            .get(&tree(
                "bioc-3-22",
                "3.22",
                "data/annotation",
                "acmeAnno_3.22.0.tar.gz",
            ))
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", text(&r));
        reg.wait_file_state("bioc-3-22", "acmeAnno", "3.22.0", "published")
            .await;
        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;
        let view = format!("bioc-3-22@{DAY}");
        for (at, names) in [("bioc", vec![]), ("data/annotation", vec!["acmeAnno"])] {
            let r = reg.get(&tree(&view, "3.22", at, "PACKAGES")).await;
            assert_eq!(r.status, StatusCode::OK, "{at}: {}", text(&r));
            let got = stanzas(&text(&r));
            assert_eq!(
                got.keys().map(String::as_str).collect::<Vec<_>>(),
                names,
                "{at}"
            );
        }
        let r = reg
            .get(&tree(
                &view,
                "3.22",
                "data/annotation",
                "acmeAnno_3.22.0.tar.gz",
            ))
            .await;
        assert_eq!(r.body, files["acmeAnno"]);
        let before = format!("bioc-3-22@{}", utc_date(midnight() - DAY_MS));
        refused(
            &reg.get(&tree(&before, "3.22", "bioc", "PACKAGES")).await,
            StatusCode::NOT_FOUND,
            "snapshot.before_observation",
        );
        reg.stop().await;
        up.stop();
    }
}

/// Review F13, F19: a malicious upstream file's first fetch is refused
/// and never served, its decision carries the OSV Bioconductor advisory,
/// and a `scanned_only` release proxy does not list it.
#[tokio::test(flavor = "multi_thread")]
async fn review_a_proxied_malicious_file_is_refused() {
    for b in backends() {
        let up = BiocUpstream::start().await;
        fixture(&up);
        let evil = up.add_package("3.22", "bioc", "evilBio", "1.0.0", "");
        let reg = start(b).await;
        proxy(
            &reg,
            "bioc-3-22",
            &up,
            "3.22",
            json!({ "proxy": { "index_mode": "scanned_only" } }),
        )
        .await;
        let ok = reg
            .get(&tree("bioc-3-22", "3.22", "bioc", "acmeBio_1.2.0.tar.gz"))
            .await;
        assert_eq!(ok.status, StatusCode::OK, "{}", text(&ok));
        let path = tree("bioc-3-22", "3.22", "bioc", "evilBio_1.0.0.tar.gz");
        let mut r = reg.get(&path).await;
        for _ in 0..120 {
            if r.status != StatusCode::SERVICE_UNAVAILABLE {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            r = reg.get(&path).await;
        }
        assert!(r.status.is_client_error(), "{}: {}", r.status, text(&r));
        assert_ne!(r.body, evil);
        let id = reg
            .wait_json_admin(
                "/api/v1/orgs/default/repos/bioc-3-22/files?package=evilBio",
                |l| l["items"][0]["id"].is_string(),
            )
            .await["items"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let d = reg
            .wait_json_admin(&format!("/api/v1/decisions/{id}"), |d| {
                ["rejected", "quarantined", "awaiting_review"]
                    .contains(&d["state"].as_str().unwrap_or(""))
            })
            .await;
        assert!(osv_found(&d), "{d}");
        assert_eq!(
            d["artifact"]["purl"], "pkg:bioconductor/evilBio@1.0.0",
            "{d}"
        );
        let listed = reg
            .wait_text(&tree("bioc-3-22", "3.22", "bioc", "PACKAGES"), |t| {
                t.contains("Package: acmeBio\n")
            })
            .await;
        assert!(!listed.contains("evilBio"), "{listed}");
        reg.stop().await;
        up.stop();
    }
}

/// Review F15: Bioconductor proxies take `[cran.proxy]`'s timings.
#[tokio::test(flavor = "multi_thread")]
async fn review_bioconductor_proxies_take_the_cran_proxy_timings() {
    for b in backends() {
        let up = BiocUpstream::start().await;
        fixture(&up);
        let dir = tempfile::tempdir().unwrap();
        osv_db(&dir.path().join("osv-db"));
        let scanner = format!(
            "[scanners.osv]\nrequired = true\nmedia_types = [\"{SRC}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\n",
            dir.path().join("osv-db").display()
        );
        let timed = format!("{FAST}[cran.proxy]\nmetadata_refresh = \"2h\"\nsync = \"6h\"\n");
        let text = config_text_timed(b, dir.path(), &scanner, &timed).await;
        let reg = start_text(b, dir, &text).await;
        let c = proxy(&reg, "bioc-3-22", &up, "3.22", json!({})).await;
        assert_eq!(c["effective"]["metadata_refresh"], "2h", "{c}");
        assert_eq!(c["effective"]["sync"], "6h", "{c}");
        reg.stop().await;
        up.stop();
    }
}

/// ADR-003: a Starlark type can declare what the native `bioconductor`
/// type declares, repository parameters included.
#[test]
fn the_starlark_manifest_takes_the_bioconductor_layout() {
    use registry_repo::types::{Method, RepoType, RouteKind};
    let t = registry_eco_r::BioconductorType::new();
    let routes: Vec<Value> = t
        .routes()
        .iter()
        .map(|r| {
            let method = match r.method {
                Method::Get => "GET",
                Method::Put => "PUT",
                Method::Post => "POST",
                Method::Delete => "DELETE",
            };
            match &r.kind {
                RouteKind::IndexDoc { key } => {
                    json!({ "method": method, "pattern": r.pattern, "kind": "index_doc", "key": key })
                }
                RouteKind::BlobAt { filename } => {
                    json!({ "method": method, "pattern": r.pattern, "kind": "blob", "filename": filename })
                }
                RouteKind::UploadAt { filename } => {
                    json!({ "method": method, "pattern": r.pattern, "kind": "upload", "filename": filename })
                }
                other => panic!("bioconductor has no {other:?} route"),
            }
        })
        .collect();
    let aggregates: Vec<Value> = t
        .manifest()
        .aggregates
        .iter()
        .map(|a| {
            json!({ "key": a.key, "gzip_key": a.gzip_key, "media_type": a.media_type,
                    "separator": a.separator })
        })
        .collect();
    let params: Vec<Value> = t
        .manifest()
        .params
        .iter()
        .map(|p| json!({ "name": p.name, "form": p.form.as_str() }))
        .collect();
    let declared = json!({
        "name": "bioclike", "api": 1, "media_types": [SRC], "purl_type": "bioconductor",
        "routes": routes, "aggregates": aggregates, "params": params,
    });
    let got = registry_ext::manifest::parse(
        declared.as_object().unwrap(),
        &registry_ext::manifest::Apis::HOST,
    )
    .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(got.routes, t.routes());
    assert_eq!(got.manifest.aggregates, t.manifest().aggregates);
    assert_eq!(got.manifest.params, t.manifest().params);
    assert_eq!(TREES.len(), registry_eco_r::bioc::TREES.len());
    // Without the parameter declared, the release placeholder is refused.
    let mut bare = declared.clone();
    bare.as_object_mut().unwrap().remove("params");
    assert!(
        registry_ext::manifest::parse(
            bare.as_object().unwrap(),
            &registry_ext::manifest::Apis::HOST
        )
        .is_err()
    );
}

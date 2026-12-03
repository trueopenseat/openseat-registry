//! E07 story 7.1: the `pypi` repository type at the protocol level, on
//! SQLite and (with `REGISTRY_TEST_POSTGRES_URL`) Postgres. The real pip,
//! uv and twine run against the same registry in `python_clients.rs`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::pypi::{self, FakePypi, filenames, json_page, wait_page};
use common::{Reg, backends, sha256_hex};
use registry_eco_pypi::fixture::Dist;
use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;

const JSON: &str = "application/vnd.pypi.simple.v1+json";
const PIP_ACCEPT: &str = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01";

/// A refusal in PEP 847 shape (RFC 9457 problem details), the code in
/// `X-OpenSeat-Error`.
fn problem(r: &common::Resp, status: StatusCode, code: &str) {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.header("content-type"), Some("application/problem+json"));
    assert_eq!(r.header("x-openseat-error"), Some(code));
    let p = r.json();
    assert_eq!(p["status"], status.as_u16());
    assert_eq!(p["code"], code);
    assert!(p["detail"].is_string(), "{p}");
}

fn file_url(repo: &str, project: &str, version: &str, filename: &str) -> String {
    format!("/default/{repo}/files/{project}/{version}/{filename}")
}

/// Crit 1: `/simple/` and `/simple/acme-utils/` negotiate JSON and HTML
/// (and 406), each variant its own pre-rendered doc with its own ETag;
/// `/simple/Acme_Utils/` redirects to the normalised name; the private
/// path 401 is the uniform one.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_the_simple_api_negotiates_json_and_html() {
    for b in backends() {
        let (reg, _scan) = pypi::start(b, true, "").await;
        pypi::repo(&reg, "py", "hosted", "public", json!({})).await;
        pypi::publish(&reg, "py", &Dist::new("Acme_Utils", "1.0"), false).await;
        wait_page(&reg, "/default/py/simple/acme-utils/", |p| {
            filenames(p).len() == 1
        })
        .await;
        for path in ["/default/py/simple/", "/default/py/simple/acme-utils/"] {
            let j = reg.get_with(path, &[("accept", JSON)]).await;
            assert_eq!(j.status, StatusCode::OK, "{path}");
            assert_eq!(j.header("content-type"), Some(JSON));
            assert_eq!(j.header("vary"), Some("Accept"));
            assert_eq!(j.json()["meta"]["api-version"], "1.4");
            let pip = reg.get_with(path, &[("accept", PIP_ACCEPT)]).await;
            assert_eq!(
                pip.header("content-type"),
                Some(JSON),
                "pip's Accept gets JSON"
            );
            let h = reg.get_with(path, &[("accept", "text/html")]).await;
            assert_eq!(h.status, StatusCode::OK);
            assert!(h.header("content-type").unwrap().starts_with("text/html"));
            assert!(String::from_utf8_lossy(&h.body).starts_with("<!DOCTYPE html>"));
            let none = reg.get(path).await;
            assert_eq!(none.status, StatusCode::OK);
            assert_eq!(none.body, h.body, "no Accept reads HTML");
            assert_eq!(none.header("etag"), h.header("etag"));
            let (jt, ht) = (j.header("etag").unwrap(), h.header("etag").unwrap());
            assert_ne!(jt, ht, "each variant has its own ETag");
            assert_eq!(jt, format!("\"sha256:{}\"", sha256_hex(&j.body)));
            assert_eq!(ht, format!("\"sha256:{}\"", sha256_hex(&h.body)));
            let again = reg
                .get_with(path, &[("accept", JSON), ("if-none-match", jt)])
                .await;
            assert_eq!(again.status, StatusCode::NOT_MODIFIED);
            let cross = reg
                .get_with(path, &[("accept", "text/html"), ("if-none-match", jt)])
                .await;
            assert_eq!(
                cross.status,
                StatusCode::OK,
                "the JSON tag is not the HTML doc's"
            );
            let bad = reg.get_with(path, &[("accept", "application/xml")]).await;
            problem(&bad, StatusCode::NOT_ACCEPTABLE, "request.not_acceptable");
        }
        let j = json_page(&reg, "/default/py/simple/").await.json();
        assert_eq!(j["projects"], json!([{ "name": "acme-utils" }]));
        // Unnormalised names redirect, the query kept.
        let r = reg
            .send(
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .unwrap()
                    .get(format!("{}/default/py/simple/Acme_Utils/?x=1", reg.base)),
            )
            .await;
        assert_eq!(r.status, StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            r.header("location"),
            Some("/default/py/simple/acme-utils/?x=1")
        );
        let followed = json_page(&reg, "/default/py/simple/Acme.Utils/").await;
        assert_eq!(followed.json()["name"], "acme-utils");
        // An unknown project of a hosted repository is a problem document.
        problem(
            &json_page(&reg, "/default/py/simple/nope/").await,
            StatusCode::NOT_FOUND,
            "request.not_found",
        );
        // A private repository's paths answer the uniform 401, never a
        // type-shaped one, redirect or 406 included.
        pypi::repo(&reg, "secret", "hosted", "private", json!({})).await;
        let missing = reg.get("/default/absent/simple/acme-utils/").await;
        assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
        for (path, accept) in [
            ("/default/secret/simple/acme-utils/", JSON),
            ("/default/secret/simple/Acme_Utils/", JSON),
            ("/default/secret/simple/", "application/xml"),
        ] {
            let r = reg.get_with(path, &[("accept", accept)]).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(r.body, missing.body, "{path}");
            assert_eq!(r.header("content-type"), missing.header("content-type"));
            assert_eq!(
                r.header("www-authenticate"),
                missing.header("www-authenticate")
            );
        }
        reg.stop().await;
    }
}

/// Crit 2: each file lists its sha256, `requires-python`, its core
/// metadata (served at the file URL plus `.metadata`), upload time and
/// project status; a yank keeps the file, listed with its reason.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_project_pages_carry_what_installers_read() {
    for b in backends() {
        let (reg, _scan) = pypi::start(b, true, "").await;
        pypi::repo(&reg, "py", "hosted", "public", json!({})).await;
        let d = Dist::new("acme-utils", "1.0").requires_python(">=3.8");
        let ids = pypi::publish(&reg, "py", &d, true).await;
        let page = wait_page(&reg, "/default/py/simple/acme-utils/", |p| {
            filenames(p).len() == 2
        })
        .await;
        assert_eq!(page["project-status"]["status"], "active");
        assert_eq!(page["versions"], json!(["1.0"]));
        for (bytes, filename) in [(d.wheel(), d.wheel_name()), (d.sdist(), d.sdist_name())] {
            let f = page["files"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["filename"] == filename.as_str())
                .unwrap()
                .clone();
            assert_eq!(f["hashes"]["sha256"], sha256_hex(&bytes));
            assert_eq!(f["requires-python"], ">=3.8");
            assert_eq!(f["size"], bytes.len());
            assert_eq!(f["yanked"], false);
            let t = f["upload-time"].as_str().unwrap();
            assert!(t.ends_with('Z') && t.len() == 27, "{t}");
            let url = f["url"].as_str().unwrap();
            assert_eq!(url, file_url("py", "acme-utils", "1.0", &filename));
            let got = reg.get(url).await;
            assert_eq!(got.body, bytes);
            let meta = reg.get(&format!("{url}.metadata")).await;
            assert_eq!(meta.status, StatusCode::OK, "{filename}");
            assert_eq!(meta.body, d.metadata_text().as_bytes());
            assert_eq!(f["core-metadata"]["sha256"], sha256_hex(&meta.body));
            assert_eq!(f["dist-info-metadata"], f["core-metadata"]);
        }
        let html = String::from_utf8(reg.get("/default/py/simple/acme-utils/").await.body).unwrap();
        assert!(html.contains("data-requires-python=\"&gt;=3.8\""), "{html}");
        assert!(html.contains(&format!("#sha256={}", sha256_hex(&d.wheel()))));
        assert!(html.contains(&format!(
            "data-core-metadata=\"sha256={}\"",
            sha256_hex(d.metadata_text().as_bytes())
        )));
        assert!(html.contains("<meta name=\"pypi:project-status\" content=\"active\">"));
        // Yank the wheel with a reason: still listed and served, the
        // reason on both variants.
        let r = reg
            .post(
                &format!("/api/v1/decisions/{}/transitions", ids[0]),
                json!({ "transition": "yank", "revision": reg.decision(&ids[0]).await["revision"],
                        "note": "broken build" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let page = wait_page(&reg, "/default/py/simple/acme-utils/", |p| {
            p["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["yanked"] == "broken build")
        })
        .await;
        assert!(
            page["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["yanked"] == false)
        );
        let html = String::from_utf8(reg.get("/default/py/simple/acme-utils/").await.body).unwrap();
        assert!(html.contains("data-yanked=\"broken build\""), "{html}");
        let wheel = file_url("py", "acme-utils", "1.0", &d.wheel_name());
        assert_eq!(
            reg.get(&wheel).await.status,
            StatusCode::OK,
            "a yanked file still serves"
        );
        // A quarantined file's metadata is refused with it.
        let r = reg.transition(&ids[1], "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let sdist = file_url("py", "acme-utils", "1.0", &d.sdist_name());
        problem(
            &reg.get(&sdist).await,
            StatusCode::FORBIDDEN,
            "artifact.quarantined",
        );
        problem(
            &reg.get(&format!("{sdist}.metadata")).await,
            StatusCode::FORBIDDEN,
            "artifact.quarantined",
        );
        problem(
            &reg.get(&file_url(
                "py",
                "acme-utils",
                "1.0",
                "acme_utils-9.0-py3-none-any.whl.metadata",
            ))
            .await,
            StatusCode::NOT_FOUND,
            "artifact.not_found",
        );
        reg.stop().await;
    }
}

/// Crit 3: the legacy upload API validates (metadata, filename and version
/// agree), gates and publishes; a filename is immutable; `stage` without
/// `publish` holds the upload for a publisher.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_legacy_uploads_publish_and_filenames_are_immutable() {
    for b in backends() {
        let (reg, _scan) = pypi::start(b, true, "").await;
        pypi::repo(&reg, "py", "hosted", "public", json!({})).await;
        let publisher = pypi::token(
            &reg,
            "pub",
            "publisher",
            "default/py",
            &[
                ("read", "default/py"),
                ("stage", "default/py"),
                ("publish", "default/py"),
            ],
        )
        .await;
        let d = Dist::new("Acme_Utils", "1.0");
        for (filename, bytes) in [(d.wheel_name(), d.wheel()), (d.sdist_name(), d.sdist())] {
            let r = pypi::upload(
                &reg,
                "py",
                &publisher,
                "Acme_Utils",
                "1.0",
                &filename,
                &bytes,
            )
            .await;
            assert_eq!(
                r.status,
                StatusCode::CREATED,
                "{}",
                String::from_utf8_lossy(&r.body)
            );
            assert_eq!(r.json()["package"], "acme-utils");
            let id = r.json()["decision_id"].as_str().unwrap().to_owned();
            reg.wait_state(&id, "published").await;
            // The same bytes again: the same file, nothing new.
            let again = pypi::upload(
                &reg,
                "py",
                &publisher,
                "Acme_Utils",
                "1.0",
                &filename,
                &bytes,
            )
            .await;
            assert_eq!(again.status, StatusCode::OK);
        }
        // Other bytes under a published filename.
        let other = Dist::new("Acme_Utils", "1.0").payload("rebuilt");
        let r = pypi::upload(
            &reg,
            "py",
            &publisher,
            "Acme_Utils",
            "1.0",
            &other.wheel_name(),
            &other.wheel(),
        )
        .await;
        problem(&r, StatusCode::CONFLICT, "artifact.version_exists");
        // Name, filename and version must agree.
        for (name, version, filename, bytes) in [
            ("other", "1.0", d.wheel_name(), d.wheel()),
            ("Acme_Utils", "2.0", d.wheel_name(), d.wheel()),
            (
                "Acme_Utils",
                "2.0",
                Dist::new("Acme_Utils", "2.0").wheel_name(),
                d.wheel(),
            ),
        ] {
            let r = pypi::upload(&reg, "py", &publisher, name, version, &filename, &bytes).await;
            problem(&r, StatusCode::BAD_REQUEST, "artifact.invalid");
            assert_eq!(
                r.json()["openseat"]["type_code"],
                "pypi.metadata_mismatch",
                "{name} {version} {filename}"
            );
        }
        // A wrong declared digest is refused.
        let n = Dist::new("Acme_Utils", "1.1");
        let (ct, body) = pypi::form(
            "Acme_Utils",
            "1.1",
            &n.wheel_name(),
            &n.wheel(),
            Some(&"0".repeat(64)),
        );
        let r = reg
            .send(
                reg.http
                    .post(format!("{}/default/py/legacy/", reg.base))
                    .basic_auth("__token__", Some(&publisher))
                    .header("content-type", ct)
                    .body(body),
            )
            .await;
        problem(&r, StatusCode::BAD_REQUEST, "artifact.digest_mismatch");
        // Not a form, or no content part.
        let r = reg
            .send(
                reg.http
                    .post(format!("{}/default/py/legacy/", reg.base))
                    .basic_auth("__token__", Some(&publisher))
                    .header("content-type", "application/json")
                    .body("{}"),
            )
            .await;
        problem(&r, StatusCode::BAD_REQUEST, "request.invalid");
        // Anonymous: the uniform 401.
        let (ct, body) = pypi::form("Acme_Utils", "1.1", &n.wheel_name(), &n.wheel(), None);
        let r = reg
            .send(
                reg.http
                    .post(format!("{}/default/py/legacy/", reg.base))
                    .header("content-type", ct)
                    .body(body),
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        // `stage` only: held for a publisher's release (E02 AD-57).
        let stager = pypi::token(
            &reg,
            "stager",
            "package_maintainer",
            "default/py/*",
            &[("read", "default/py"), ("stage", "default/py/*")],
        )
        .await;
        let h = Dist::new("held-pkg", "1.0");
        let r = pypi::upload(
            &reg,
            "py",
            &stager,
            "held-pkg",
            "1.0",
            &h.wheel_name(),
            &h.wheel(),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        let d = reg.wait_state(&id, "awaiting_review").await;
        assert_eq!(d["reason"], "auth.publish_required", "{d}");
        let r = reg.transition(&id, "publish").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_state(&id, "published").await;
        wait_page(&reg, "/default/py/simple/held-pkg/", |p| {
            filenames(p).len() == 1
        })
        .await;
        reg.stop().await;
    }
}

/// A proxy over `up` named `name`, default hold.
async fn proxy(reg: &Reg, name: &str, up: &FakePypi, extra: Value) -> Value {
    let mut config = json!({ "upstream": { "url": up.url } });
    if let (Some(c), Some(e)) = (config.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            c.insert(k.clone(), v.clone());
        }
    }
    pypi::repo(reg, name, "proxy", "public", config).await
}

/// Crit 4: a first fetch within the 12 s hold streams the file; a scan
/// that outlasts the hold answers a PEP 847 503 with `Retry-After`, and a
/// retry is served; a project page pre-scans its newest version; seeding
/// takes `requirements.txt` pins and `uv.lock`.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_the_pypi_proxy_holds_within_pips_timeout() {
    for b in backends() {
        let up = FakePypi::start().await;
        let (reg, _) = pypi::start(b, false, "[first_fetch]\nretry_after = \"1s\"\n").await;
        let created = proxy(&reg, "pypi-proxy", &up, json!({})).await;
        assert_eq!(created["effective"]["hold"], "12s", "{created}");
        assert_eq!(created["effective"]["metadata_refresh"], "10m");
        assert_eq!(created["effective"]["sync"], "24h");
        let fast = Dist::new("fast", "1.0");
        let slow = Dist::new("slow", "1.0");
        let newest = Dist::new("fast", "2.0");
        up.add(&fast);
        up.add(&newest);
        up.add(&slow);
        // No scanner runs yet: a first fetch is held for the whole hold,
        // then refused in PEP 847 shape with Retry-After.
        let started = std::time::Instant::now();
        let url = file_url("pypi-proxy", "slow", "1.0", &slow.wheel_name());
        let r = reg.get(&url).await;
        problem(
            &r,
            StatusCode::SERVICE_UNAVAILABLE,
            "proxy.first_fetch_pending",
        );
        assert_eq!(r.header("retry-after"), Some("1"));
        assert!(
            started.elapsed() >= std::time::Duration::from_secs(12),
            "held the 12 s default"
        );
        // With the scanner running the retry is served.
        let _adapter = pypi::scan(&reg);
        let r = reg.get(&url).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(r.body, slow.wheel());
        // Within the hold: served on the first request.
        let r = reg
            .get(&file_url("pypi-proxy", "fast", "1.0", &fast.wheel_name()))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, fast.wheel());
        // Reading the page pre-scans the newest version.
        let page = json_page(&reg, "/default/pypi-proxy/simple/fast/").await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(filenames(&page.json()).contains(&newest.wheel_name()));
        reg.wait_jobs("proxy.fetch", |jobs| {
            jobs.iter()
                .any(|j| j["payload"]["version"] == "2.0" && j["payload"]["source"] == "prescan")
        })
        .await;
        // Seeds from a requirements file and a uv.lock.
        let seeded = Dist::new("seeded", "3.1");
        let locked = Dist::new("locked", "0.5");
        up.add(&seeded);
        up.add(&locked);
        let req = registry_cli::parse_lockfile_named(
            "requirements.txt",
            "seeded==3.1 \\\n    --hash=sha256:00\n# a comment\n",
        )
        .unwrap();
        let uv = registry_cli::parse_lockfile_named(
            "uv.lock",
            "version = 1\n[[package]]\nname = \"locked\"\nversion = \"0.5\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        )
        .unwrap();
        for packages in [req, uv] {
            let r = reg
                .post(
                    "/api/v1/orgs/default/repos/pypi-proxy/seeds",
                    json!({ "packages": packages }),
                )
                .await;
            assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
            let id = r.json()["id"].as_str().unwrap().to_owned();
            pypi::wait_admin(
                &reg,
                &format!("/api/v1/orgs/default/repos/pypi-proxy/seeds/{id}"),
                |s| s["state"] == "done",
            )
            .await;
        }
        for (name, version) in [("seeded", "3.1"), ("locked", "0.5")] {
            reg.wait_file_state("pypi-proxy", name, version, "published")
                .await;
        }
        reg.stop().await;
        up.stop();
    }
}

const DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;

/// Crit 5: a virtual over the hosted repository then the proxy: a hosted
/// name shadows the proxy's; `python@<day>` lists what was published that
/// day; a file quarantined later is refused 403 on every path.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_virtuals_and_dated_views_serve_python() {
    for b in backends() {
        let midnight = parse_utc_date(DAY).unwrap();
        let clock = Arc::new(OffsetClock::at(midnight + 22 * HOUR));
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), &pypi::scanner()).await;
        let reg = common::start_text_clocked(
            b,
            dir,
            &text,
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await;
        let _scan = pypi::scan(&reg);
        let up = FakePypi::start().await;
        pypi::repo(&reg, "py", "hosted", "public", json!({})).await;
        proxy(&reg, "pypi-proxy", &up, json!({})).await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "python", "kind": "virtual", "repo_type": "pypi",
                        "config": { "members": ["py", "pypi-proxy"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let mine = Dist::new("acme", "1.0");
        let theirs = Dist::new("acme", "9.0");
        let only_up = Dist::new("other", "1.0");
        up.add(&theirs);
        up.add(&only_up);
        let ids = pypi::publish(&reg, "py", &mine, false).await;
        // The hosted name shadows the proxy's; a name only upstream holds
        // resolves from the proxy.
        let page = wait_page(&reg, "/default/python/simple/acme/", |p| {
            filenames(p).len() == 1
        })
        .await;
        assert_eq!(filenames(&page), [mine.wheel_name()]);
        let other = wait_page(&reg, "/default/python/simple/other/", |p| {
            !filenames(p).is_empty()
        })
        .await;
        assert!(filenames(&other).contains(&only_up.wheel_name()));
        let r = reg
            .get(&file_url("python", "other", "1.0", &only_up.wheel_name()))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, only_up.wheel());
        // After midnight: a new version; the day closes.
        clock.set(midnight + DAY_MS + HOUR);
        pypi::publish(&reg, "py", &Dist::new("acme", "1.1"), false).await;
        reg.wait_closed(DAY).await;
        for repo in ["py", "python"] {
            let dated = json_page(&reg, &format!("/default/{repo}@{DAY}/simple/acme/")).await;
            assert_eq!(
                dated.status,
                StatusCode::OK,
                "{}",
                String::from_utf8_lossy(&dated.body)
            );
            assert_eq!(
                filenames(&dated.json()),
                [mine.wheel_name()],
                "{repo}@{DAY}"
            );
            assert_eq!(
                dated.json()["files"][0]["url"],
                file_url(&format!("{repo}@{DAY}"), "acme", "1.0", &mine.wheel_name())
            );
            let html = reg
                .get(&format!("/default/{repo}@{DAY}/simple/acme/"))
                .await;
            assert!(String::from_utf8_lossy(&html.body).contains("<!DOCTYPE html>"));
            let live = wait_page(&reg, &format!("/default/{repo}/simple/acme/"), |p| {
                filenames(p).len() == 2
            })
            .await;
            assert_eq!(live["versions"], json!(["1.0", "1.1"]));
        }
        // Quarantined later: every path refuses it, listing stays history.
        let r = reg.transition(&ids[0], "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        for repo in [
            "py",
            "python",
            &format!("py@{DAY}"),
            &format!("python@{DAY}"),
        ] {
            let url = file_url(repo, "acme", "1.0", &mine.wheel_name());
            problem(
                &reg.get(&url).await,
                StatusCode::FORBIDDEN,
                "artifact.quarantined",
            );
            problem(
                &reg.get(&format!("{url}.metadata")).await,
                StatusCode::FORBIDDEN,
                "artifact.quarantined",
            );
        }
        let dated = json_page(&reg, &format!("/default/python@{DAY}/simple/acme/")).await;
        assert_eq!(
            filenames(&dated.json()),
            [mine.wheel_name()],
            "the index is history"
        );
        // Dated paths take no uploads.
        let r = pypi::upload(
            &reg,
            &format!("py@{DAY}"),
            &reg.token,
            "acme",
            "2.0",
            "acme-2.0-py3-none-any.whl",
            &[],
        )
        .await;
        problem(&r, StatusCode::NOT_FOUND, "request.not_found");
        reg.stop().await;
        up.stop();
    }
}

/// Crit 6 (behaviour): a proxy's own metadata refresh and sync cadence
/// apply; a sync re-reads an observed project without any request.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_proxy_timings_are_per_repository_and_sync_rereads_upstream() {
    for b in backends() {
        let up = FakePypi::start().await;
        let (reg, _scan) = pypi::start(b, true, "").await;
        let created = proxy(
            &reg,
            "pypi-proxy",
            &up,
            json!({ "proxy": { "metadata_refresh": "1h", "sync": "1s" } }),
        )
        .await;
        assert_eq!(created["effective"]["metadata_refresh"], "1h");
        assert_eq!(created["effective"]["sync"], "1s");
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "bad", "kind": "proxy", "repo_type": "pypi",
                        "config": { "upstream": { "url": up.url }, "proxy": { "sync": "0s" } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.json()["detail"]["field"], "config.proxy.sync");
        up.add(&Dist::new("acme", "1.0"));
        let page = wait_page(&reg, "/default/pypi-proxy/simple/acme/", |p| {
            !filenames(p).is_empty()
        })
        .await;
        assert_eq!(page["versions"], json!(["1.0"]));
        // Upstream moves on. Reads within the hour see the recorded page;
        // the sync job re-reads it.
        up.add(&Dist::new("acme", "1.1"));
        let hits = up.page_hits();
        wait_page(&reg, "/default/pypi-proxy/simple/acme/", |p| {
            p["versions"] == json!(["1.0", "1.1"])
        })
        .await;
        assert!(up.page_hits() > hits);
        let jobs = reg.jobs("proxy.sync").await;
        assert!(!jobs.is_empty(), "the scheduler queued a sync");
        reg.stop().await;
        up.stop();
    }
}

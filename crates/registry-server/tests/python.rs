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
            assert_eq!(h.header("vary"), Some("Accept"), "{path}");
            let none = reg.get(path).await;
            assert_eq!(none.status, StatusCode::OK);
            assert_eq!(none.header("vary"), Some("Accept"), "{path}");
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
        // The HTML variant is its own document, stored after the JSON one
        // by the same render: wait for it too.
        let html = reg
            .wait_text("/default/py/simple/acme-utils/", |t| {
                t.contains("data-yanked=\"broken build\"")
            })
            .await;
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
        assert!(
            started.elapsed() < std::time::Duration::from_secs(14),
            "and no longer: pip gives up at 15 s"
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
        // Through the CLI, as `seed --from lockfile <path>` runs it: the
        // repository's type picks the parser, the file's name the format.
        let req = reg.dir.path().join("requirements.txt");
        std::fs::write(&req, "seeded==3.1 \\\n    --hash=sha256:00\n# a comment\n").unwrap();
        let uv = reg.dir.path().join("uv.lock");
        std::fs::write(
            &uv,
            "version = 1\n[[package]]\nname = \"locked\"\nversion = \"0.5\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
        )
        .unwrap();
        for lock in [req, uv] {
            let (base, token) = (reg.base.clone(), reg.token.clone());
            let out = tokio::task::spawn_blocking(move || {
                let client = registry_cli::Client::new(&base, Some(token));
                registry_cli::run_seed(
                    &client,
                    &registry_cli::SeedCommand {
                        org: "default".into(),
                        repo: "pypi-proxy".into(),
                        from: "lockfile".into(),
                        file: Some(lock),
                        as_of: None,
                    },
                )
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(out["state"], "done", "{out}");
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
        let yank = async |id: &str, note: Option<&str>| {
            for t in ["unyank", "yank"] {
                let d = reg.decision(id).await;
                if t == "unyank" && d["state"] != "yanked" {
                    continue;
                }
                let mut body = json!({ "transition": t, "revision": d["revision"] });
                if let (Some(n), "yank") = (note, t) {
                    body["note"] = json!(n);
                }
                let r = reg
                    .post(&format!("/api/v1/decisions/{id}/transitions"), body)
                    .await;
                assert_eq!(r.status, StatusCode::OK, "{t}: {}", r.json());
            }
        };
        // Yanked before the day closes, with a note.
        yank(&ids[0], Some("old reason")).await;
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
        // Yanked again after the close with another note: the dated view
        // keeps the note in force that day, the live one the new note.
        yank(&ids[0], Some("new reason")).await;
        let yanked_of = |p: &Value| {
            p["files"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["filename"] == mine.wheel_name())
                .map(|f| f["yanked"].clone())
        };
        wait_page(&reg, "/default/py/simple/acme/", |p| {
            yanked_of(p) == Some(json!("new reason"))
        })
        .await;
        let dated = json_page(&reg, &format!("/default/py@{DAY}/simple/acme/")).await;
        assert_eq!(yanked_of(&dated.json()), Some(json!("old reason")));
        // Re-yanked without a note: yanked, the old note gone.
        yank(&ids[0], None).await;
        wait_page(&reg, "/default/py/simple/acme/", |p| {
            yanked_of(p) == Some(json!(true))
        })
        .await;
        // An unnormalised name on a dated path stays on that day.
        let r = reg
            .send(
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .unwrap()
                    .get(format!("{}/default/python@{DAY}/simple/Acme/", reg.base)),
            )
            .await;
        assert_eq!(r.status, StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            r.header("location").map(str::to_owned),
            Some(format!("/default/python@{DAY}/simple/acme/"))
        );
        let h = reg
            .get_with(
                &format!("/default/python@{DAY}/simple/acme/"),
                &[("accept", "text/html")],
            )
            .await;
        assert_eq!(h.header("vary"), Some("Accept"));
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
        let r = reg.transition(&ids[0], "unyank").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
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

/// Story 7.1 code review F22: a repository may not set a metadata refresh
/// or sync cadence below the installation's `[proxy]` minimums (1 min and
/// 1 h by default); such a value is refused, never clamped.
#[tokio::test(flavor = "multi_thread")]
async fn review_proxy_timings_have_floors() {
    for b in backends() {
        let up = FakePypi::start().await;
        let (reg, _) = pypi::start(b, false, "").await;
        pypi::repo(&reg, "py", "hosted", "public", json!({})).await;
        for (i, (proxy, field, problem)) in [
            (
                json!({ "metadata_refresh": "30s" }),
                "config.proxy.metadata_refresh",
                "at least 1m",
            ),
            (json!({ "sync": "59m" }), "config.proxy.sync", "at least 1h"),
        ]
        .into_iter()
        .enumerate()
        {
            let r = reg
                .post(
                    "/api/v1/orgs/default/repos",
                    json!({ "name": format!("low-{i}"), "kind": "proxy", "repo_type": "pypi",
                            "config": { "upstream": { "url": up.url }, "proxy": proxy } }),
                )
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
            assert_eq!(r.json()["detail"]["field"], field);
            let p = r.json()["detail"]["problem"].as_str().unwrap().to_owned();
            assert!(p.starts_with(problem), "{p}");
        }
        let created = proxy(
            &reg,
            "at-floor",
            &up,
            json!({ "proxy": { "metadata_refresh": "1m", "sync": "1h" } }),
        )
        .await;
        assert_eq!(created["effective"]["metadata_refresh"], "1m", "{created}");
        // An update below the floor is refused too.
        let repo = reg
            .admin_get("/api/v1/orgs/default/repos/at-floor")
            .await
            .json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/at-floor",
                json!({ "revision": repo["revision"],
                        "config": { "upstream": { "url": up.url }, "proxy": { "sync": "10s" } } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["detail"]["field"], "config.proxy.sync");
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
        let (reg, _scan) = pypi::start(b, true, pypi::FAST_PROXY).await;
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

/// A multipart body of `parts` (name, filename, bytes), in this order.
fn raw_form(parts: &[(&str, Option<&str>, &[u8])]) -> (String, Vec<u8>) {
    let boundary = "osr-review-boundary";
    let mut body = Vec::new();
    for (name, file, data) in parts {
        let disposition = match file {
            Some(f) => format!("form-data; name=\"{name}\"; filename=\"{f}\""),
            None => format!("form-data; name=\"{name}\""),
        };
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: {disposition}\r\n\r\n").as_bytes(),
        );
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// Story 7.1 code review: the legacy form is bounded and says one thing
/// (F12, F13, F47, G4); pip's percent-encoded local and epoch versions
/// download (F1); one filename is one claim whatever version text the
/// metadata used (F2); the legacy route keeps trusted-publishing
/// enforcement and the disabled-organisation refusal (G5).
#[tokio::test(flavor = "multi_thread")]
async fn review_the_legacy_route_refuses_malformed_forms_and_reaches_every_version() {
    for b in backends() {
        let (reg, _scan) = pypi::start(b, true, "").await;
        pypi::repo(&reg, "py", "hosted", "public", json!({})).await;
        let post = async |repo: &str, (ct, body): (String, Vec<u8>)| {
            reg.send(
                reg.http
                    .post(format!("{}/default/{repo}/legacy/", reg.base))
                    .basic_auth("__token__", Some(&reg.token))
                    .header("content-type", ct)
                    .body(body),
            )
            .await
        };
        let invalid = |r: &common::Resp, field: &str| {
            problem(r, StatusCode::BAD_REQUEST, "request.invalid");
            assert_eq!(r.json()["openseat"]["field"], field, "{}", r.json());
        };
        let d = Dist::new("acme", "1.0");
        let (wn, wheel) = (d.wheel_name(), d.wheel());
        // The fields come before `content` (G4).
        let r = post(
            "py",
            raw_form(&[
                ("content", Some(&wn), &wheel),
                (":action", None, b"file_upload"),
                ("name", None, b"acme"),
                ("version", None, b"1.0"),
            ]),
        )
        .await;
        invalid(&r, ":action");
        // A version past what PEP 440 parsing reads (F13).
        let long = format!("1.{}", "0".repeat(200));
        invalid(
            &post("py", pypi::form("acme", &long, &wn, &wheel, None)).await,
            "version",
        );
        // A field naming the upload twice, differently (F47).
        let r = post(
            "py",
            raw_form(&[
                (":action", None, b"file_upload"),
                ("name", None, b"acme"),
                ("name", None, b"other"),
                ("version", None, b"1.0"),
                ("content", Some(&wn), &wheel),
            ]),
        )
        .await;
        invalid(&r, "name");
        // More than 8 MiB of fields before `content` (F12); only a few
        // bytes over, so the client has sent all of it when refused.
        let mib = vec![b'x'; 1 << 20];
        let names: Vec<String> = (0..8).map(|i| format!("f{i}")).collect();
        let mut parts: Vec<(&str, Option<&str>, &[u8])> = Vec::new();
        for n in &names {
            parts.push((n, None, &mib));
        }
        parts.push((":action", None, b"file_upload"));
        parts.push(("content", Some(&wn), &wheel));
        invalid(&post("py", raw_form(&parts)).await, "body");
        // None of these staged anything.
        assert_eq!(
            json_page(&reg, "/default/py/simple/acme/").await.status,
            StatusCode::NOT_FOUND
        );
        // A local, epoch'd version: pip asks for `%2B` and `%21` (F1).
        let local = Dist::new("acme", "1!1.0+cpu");
        pypi::publish(&reg, "py", &local, false).await;
        let page = wait_page(&reg, "/default/py/simple/acme/", |p| {
            filenames(p).len() == 1
        })
        .await;
        let url = page["files"][0]["url"].as_str().unwrap().to_owned();
        assert!(url.contains("1%211.0%2Bcpu"), "{url}");
        for u in [url.clone(), url.replace("%21", "!").replace("%2B", "+")] {
            let r = reg.get(&u).await;
            assert_eq!(r.status, StatusCode::OK, "{u}");
            assert_eq!(r.body, local.wheel());
            assert_eq!(
                reg.get(&format!("{u}.metadata")).await.status,
                StatusCode::OK
            );
        }
        // Metadata `2.0` in a file named `2.0.0`, then a rebuild whose
        // metadata says `2.0.0`: one filename, one claim (F2).
        let mut m = Dist::new("acme", "2.0");
        let bytes = m.wheel();
        m.version = "2.0.0".into();
        let name = m.wheel_name();
        let r = pypi::upload(&reg, "py", &reg.token, "acme", "2.0", &name, &bytes).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(r.json()["version"], "2.0.0");
        let rebuilt = m.clone().payload("rebuilt").wheel();
        let r = pypi::upload(&reg, "py", &reg.token, "acme", "2.0.0", &name, &rebuilt).await;
        problem(&r, StatusCode::CONFLICT, "artifact.version_exists");
        // Trusted-publishing enforcement holds on the legacy route (G5).
        pypi::repo(
            &reg,
            "tp",
            "hosted",
            "public",
            json!({ "trusted_publishing": { "enforce": true } }),
        )
        .await;
        let r = pypi::upload(&reg, "tp", &reg.token, "acme", "1.0", &wn, &wheel).await;
        problem(
            &r,
            StatusCode::FORBIDDEN,
            "auth.trusted_publishing_required",
        );
        // So does a disabled organisation's refusal (G5).
        let org = reg.get("/api/v1/orgs/default").await.json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default",
                json!({ "revision": org["revision"], "state": "disabled" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let r = pypi::upload(&reg, "py", &reg.token, "acme", "1.0", &wn, &wheel).await;
        problem(&r, StatusCode::FORBIDDEN, "org.disabled");
        reg.stop().await;
    }
}

/// Story 7.1 code review G6, G11: a proxy's own metadata refresh decides
/// when a read goes upstream again; an upstream that speaks only PEP 503
/// HTML (relative hrefs, the hash in the fragment) proxies.
#[tokio::test(flavor = "multi_thread")]
async fn review_proxy_refresh_is_per_repository_and_html_upstreams_proxy() {
    for b in backends() {
        let (reg, _scan) = pypi::start(b, true, pypi::FAST_PROXY).await;
        // An HTML-only upstream.
        let html = FakePypi::start().await;
        html.serve_html();
        let d = Dist::new("acme", "1.0");
        html.add(&d);
        proxy(&reg, "html-proxy", &html, json!({})).await;
        let page = wait_page(&reg, "/default/html-proxy/simple/acme/", |p| {
            filenames(p).len() == 2
        })
        .await;
        assert!(page["files"][0]["hashes"]["sha256"].is_string(), "{page}");
        let r = reg
            .get(&file_url("html-proxy", "acme", "1.0", &d.wheel_name()))
            .await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(r.body, d.wheel());
        // A one-second refresh reads upstream again on a later read.
        let fresh = FakePypi::start().await;
        fresh.add(&d);
        proxy(
            &reg,
            "fresh",
            &fresh,
            json!({ "proxy": { "metadata_refresh": "1s" } }),
        )
        .await;
        wait_page(&reg, "/default/fresh/simple/acme/", |p| {
            !filenames(p).is_empty()
        })
        .await;
        fresh.add(&Dist::new("acme", "1.1"));
        wait_page(&reg, "/default/fresh/simple/acme/", |p| {
            p["versions"] == json!(["1.0", "1.1"])
        })
        .await;
        // An hour's refresh keeps the recorded page for repeated reads.
        let stale = FakePypi::start().await;
        stale.add(&d);
        proxy(
            &reg,
            "stale",
            &stale,
            json!({ "proxy": { "metadata_refresh": "1h" } }),
        )
        .await;
        wait_page(&reg, "/default/stale/simple/acme/", |p| {
            !filenames(p).is_empty()
        })
        .await;
        let hits = stale.page_hits();
        stale.add(&Dist::new("acme", "1.1"));
        for _ in 0..4 {
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            let p = json_page(&reg, "/default/stale/simple/acme/").await.json();
            assert_eq!(p["versions"], json!(["1.0"]));
        }
        assert_eq!(stale.page_hits(), hits, "no read went upstream");
        reg.stop().await;
        for up in [html, fresh, stale] {
            up.stop();
        }
    }
}

/// The page entry of `filename`.
fn entry_of(page: &Value, filename: &str) -> Value {
    page["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["filename"] == filename)
        .cloned()
        .unwrap_or(Value::Null)
}

/// Story 7.1 code review F4, F20, F28: a proxy lists what its upstream
/// says of a file (yanked and why, `requires-python`, size, PEP 700
/// upload time) before and after fetching it, and a later upstream yank;
/// pre-scan warms the newest version an installer takes by default, never
/// a yanked one or a pre-release. A hosted file's upload time is its own
/// repository's decision time, not the shared bytes' first storing.
#[tokio::test(flavor = "multi_thread")]
async fn review_proxies_list_upstream_metadata_and_prescan_installable_versions() {
    for b in backends() {
        let up = FakePypi::start().await;
        let (reg, _scan) = pypi::start(b, true, pypi::FAST_PROXY).await;
        let (one, two, rc) = (
            Dist::new("acme", "1.0"),
            Dist::new("acme", "2.0"),
            Dist::new("acme", "3.0rc1"),
        );
        for d in [&one, &two, &rc] {
            up.add(d);
        }
        up.set_meta(
            &one.wheel_name(),
            json!({ "requires-python": ">=3.9", "size": 4242,
                    "upload-time": "2024-01-02T03:04:05.678Z" }),
        );
        for f in [two.wheel_name(), two.sdist_name()] {
            up.set_meta(&f, json!({ "yanked": "broken build" }));
        }
        proxy(
            &reg,
            "pp",
            &up,
            json!({ "proxy": { "index_mode": "upstream", "metadata_refresh": "1s" } }),
        )
        .await;
        let page = wait_page(&reg, "/default/pp/simple/acme/", |p| {
            filenames(p).len() == 6
        })
        .await;
        let w1 = entry_of(&page, &one.wheel_name());
        assert_eq!(w1["requires-python"], ">=3.9", "{w1}");
        assert_eq!(w1["size"], 4242);
        assert_eq!(w1["upload-time"], "2024-01-02T03:04:05.678000Z");
        assert_eq!(w1["yanked"], false);
        assert_eq!(entry_of(&page, &two.wheel_name())["yanked"], "broken build");
        assert_eq!(entry_of(&page, &rc.wheel_name())["yanked"], false);
        // Pre-scan warms 1.0: 2.0 is yanked and 3.0rc1 a pre-release.
        let jobs = reg
            .wait_jobs("proxy.fetch", |jobs| {
                jobs.iter().any(|j| j["payload"]["source"] == "prescan")
            })
            .await;
        let warmed: Vec<&str> = jobs
            .iter()
            .filter(|j| j["payload"]["source"] == "prescan")
            .filter_map(|j| j["payload"]["version"].as_str())
            .collect();
        assert!(warmed.iter().all(|v| *v == "1.0"), "{warmed:?}");
        // Fetched, the file keeps the upstream's upload time.
        let r = reg
            .get(&file_url("pp", "acme", "1.0", &one.wheel_name()))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        reg.wait_file_state("pp", "acme", "1.0", "published").await;
        // Upstream yanks it later: the proxy lists it yanked.
        up.set_meta(
            &one.wheel_name(),
            json!({ "yanked": "security", "upload-time": "2024-01-02T03:04:05.678Z" }),
        );
        let page = wait_page(&reg, "/default/pp/simple/acme/", |p| {
            entry_of(p, &one.wheel_name())["yanked"] == "security"
        })
        .await;
        let w1 = entry_of(&page, &one.wheel_name());
        assert_eq!(w1["upload-time"], "2024-01-02T03:04:05.678000Z", "{w1}");
        assert_eq!(w1["hashes"]["sha256"], common::sha256_hex(&one.wheel()));

        // Hosted: the same bytes in two repositories, a second apart, list
        // two upload times.
        pypi::repo(&reg, "h1", "hosted", "public", json!({})).await;
        pypi::repo(&reg, "h2", "hosted", "public", json!({})).await;
        let d = Dist::new("shared", "1.0");
        pypi::publish(&reg, "h1", &d, false).await;
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        pypi::publish(&reg, "h2", &d, false).await;
        let t1 = entry_of(
            &wait_page(&reg, "/default/h1/simple/shared/", |p| {
                filenames(p).len() == 1
            })
            .await,
            &d.wheel_name(),
        )["upload-time"]
            .clone();
        let t2 = entry_of(
            &wait_page(&reg, "/default/h2/simple/shared/", |p| {
                filenames(p).len() == 1
            })
            .await,
            &d.wheel_name(),
        )["upload-time"]
            .clone();
        assert!(t1.is_string() && t2.is_string());
        assert_ne!(t1, t2, "each repository's own decision time");
        reg.stop().await;
        up.stop();
    }
}

/// Story 7.1 code review (found by the F25 run over real PyPI): a read
/// that finds a package's observations fresh, because another request
/// just read them and is still rendering, renders the document itself
/// rather than answer that the project has no files.
#[tokio::test(flavor = "multi_thread")]
async fn review_fresh_observations_without_a_document_are_rendered() {
    use registry_store::UpstreamRepo;
    for b in backends() {
        let up = FakePypi::start().await;
        let (reg, _scan) = pypi::start(b, true, "").await;
        let created = proxy(&reg, "pp", &up, json!({})).await;
        let id: registry_types::id::RepoId = created["id"].as_str().unwrap().parse().unwrap();
        let d = Dist::new("acme", "1.0");
        let state = reg.state();
        // Observed just now, its render not stored yet.
        state
            .store
            .observe_upstream(
                id,
                "acme",
                &[registry_store::ObservedFile {
                    version: "1.0".into(),
                    filename: d.wheel_name(),
                    url: format!("{}/files/{}", up.url, d.wheel_name()),
                    upstream_sha256: Some(sha256_hex(&d.wheel())),
                    meta: Default::default(),
                    announced: Default::default(),
                }],
                registry_store::Outbox::new(),
                registry_types::time::now_ms(),
            )
            .await
            .unwrap();
        let page = json_page(&reg, "/default/pp/simple/acme/").await;
        assert_eq!(
            page.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&page.body)
        );
        assert_eq!(filenames(&page.json()), [d.wheel_name()]);
        assert_eq!(up.page_hits(), 0, "the observations were fresh");
        reg.stop().await;
        up.stop();
    }
}

/// `ddtrace` has 48,000 files on PyPI, on a page of 31 MB (December 2026):
/// a proxy lists a project with a page of that size, and so do a virtual
/// over it and a proxy of that OpenSeat. (Fewer files here, each with a long
/// URL; the codec's own test reads as many.)
#[tokio::test(flavor = "multi_thread")]
async fn a_project_of_very_many_files_is_listed() {
    const FILES: usize = 12_000;
    let name = |i: usize| {
        let (version, tag) = (i / 48, i % 48);
        format!(
            "large-1.{version}.0-cp3{tag}-cp3{tag}-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
        )
    };
    let url = |i: usize| format!("/files/{:0>2000}/{}", i, name(i));
    let hash = |i: usize| format!("{i:064x}");
    let json = (0..FILES).map(|i| {
        format!(
            r#"{{"core-metadata":{{"sha256":"{0}"}},"dist-info-metadata":{{"sha256":"{0}"}},"filename":"{1}","hashes":{{"sha256":"{0}"}},"provenance":null,"requires-python":">=3.8","size":{i},"upload-time":"2026-01-02T03:04:05.678901Z","url":"{2}","yanked":false}}"#,
            hash(i),
            name(i),
            url(i)
        )
    });
    let json = format!(
        r#"{{"files":[{}],"meta":{{"api-version":"1.4"}},"name":"large"}}"#,
        json.collect::<Vec<_>>().join(",")
    );
    assert!(json.len() > 28 << 20, "{} bytes", json.len());
    for b in backends() {
        let up = FakePypi::start().await;
        up.set_page(
            "large",
            "application/vnd.pypi.simple.v1+json",
            json.clone().into(),
        );
        let (reg, _) = pypi::start(b, false, "").await;
        proxy(&reg, "first", &up, json!({ "allow_unscanned": true })).await;
        let listed = async |repo: &str| {
            let path = format!("/default/{repo}/simple/large/");
            let mut page = pypi::json_page(&reg, &path).await;
            // A virtual's page is there once its render job has run.
            for _ in 0..600 {
                if page.status != StatusCode::NOT_FOUND {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                page = pypi::json_page(&reg, &path).await;
            }
            assert_eq!(page.status, StatusCode::OK, "{b:?} {repo}: {}", page.json());
            pypi::filenames(&page.json()).len()
        };
        assert_eq!(listed("first").await, FILES);
        let over = json!({ "members": ["first"] });
        pypi::repo(&reg, "over", "virtual", "public", over).await;
        assert_eq!(listed("over").await, FILES);
        let config = json!({
            "upstream": { "url": format!("{}/default/over/simple", reg.base) },
            "allow_unscanned": true,
        });
        pypi::repo(&reg, "second", "proxy", "public", config).await;
        assert_eq!(listed("second").await, FILES);
        reg.stop().await;
        up.stop();
    }
}

/// How many files a version has in [`page_of`].
const A_VERSION: usize = 12;

/// A page of `files` files of `project`, versions `v.0`, `v.1`, …, in JSON.
fn page_of(project: &str, v: &str, files: usize) -> Vec<u8> {
    let files = (0..files).map(|i| {
        format!(
            r#"{{"filename":"{project}-{v}.{}-cp3{i}-cp3{i}-any.whl","hashes":{{"sha256":"{i:064x}"}},"url":"/f/{i}"}}"#,
            i / A_VERSION
        )
    });
    let files = files.collect::<Vec<_>>().join(",");
    format!(r#"{{"files":[{files}],"name":"{project}"}}"#).into_bytes()
}

/// Many clients that wait for one stale page get one read of the upstream
/// and one render between them, from a proxy and from a virtual over it; a
/// read of a fresh page loads none of the project's files, and its newest
/// version is pre-scanned once, and again once there is a newer one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_projects_files_are_loaded_once_for_all_who_wait() {
    const FILES: usize = 1_200;
    const JSON: &str = "application/vnd.pypi.simple.v1+json";
    for b in backends() {
        let up = FakePypi::start().await;
        up.set_page("large", JSON, page_of("large", "1", FILES));
        let clock = Arc::new(OffsetClock::at(parse_utc_date(DAY).unwrap()));
        let dir = tempfile::tempdir().unwrap();
        // It runs no job: a render job loads the files too.
        let text = common::config_text_with(b, dir.path(), &pypi::scanner()).await;
        let serve = "listen = \"127.0.0.1:0\"\nroles = [\"serve\"]";
        let text = text.replacen("listen = \"127.0.0.1:0\"", serve, 1);
        let types = registry_server::app::type_registry();
        let reg = common::start_text_clocked(b, dir, &text, types, clock.clone()).await;
        let (state, now) = (reg.state(), parse_utc_date(DAY).unwrap());
        let made = proxy(&reg, "p", &up, json!({ "allow_unscanned": true })).await;
        let id: registry_types::id::RepoId = made["id"].as_str().unwrap().parse().unwrap();
        pypi::repo(&reg, "v", "virtual", "public", json!({ "members": ["p"] })).await;
        let proxied = {
            use registry_store::RepositoryRepo;
            state.store.repository(id).await.unwrap().unwrap()
        };
        // The pre-scan writes its jobs after it has loaded the files.
        let fetches = async |want: usize| {
            use registry_store::JobRepo;
            let mut n = 0;
            for _ in 0..600 {
                let kind = Some("proxy.fetch");
                let jobs = state.store.list_jobs(None, kind, None, 9_999).await;
                n = jobs.unwrap().len();
                if n >= want {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert_eq!(n, want, "{b:?}");
        };
        let loaded = || state.repos.observations_read();
        // The pre-scan runs beside the answer.
        let settled = async |want: usize| {
            for _ in 0..600 {
                if loaded() >= want as u64 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            // Its own work after that takes milliseconds.
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            // One more finds nothing left to do, however often.
            for _ in 0..2 {
                assert_eq!(state.repos.prescan(&proxied, "large").await.unwrap(), 0);
            }
            assert_eq!(loaded(), want as u64, "{b:?}");
        };
        let mut want = 0;
        for (hours, repo) in [(0, "p"), (1, "v"), (2, "p"), (3, "v")] {
            clock.set(now + hours * HOUR);
            let path = format!("/default/{repo}/simple/large/");
            let held = up.hold_pages().await;
            let hits = up.page_hits();
            let readers = futures_util::future::join_all((0..8).map(|_| json_page(&reg, &path)));
            let release = async {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                drop(held);
            };
            let (pages, ()) = tokio::join!(readers, release);
            for page in &pages {
                assert_eq!(page.status, StatusCode::OK, "{b:?} {repo}: {}", page.json());
                assert_eq!(filenames(&page.json()).len(), FILES);
                assert_eq!(page.headers["etag"], pages[0].headers["etag"]);
            }
            assert_eq!(up.page_hits() - hits, 1, "{b:?} {repo}");
            // The render's and the pre-scan's.
            want += 2 * FILES;
            settled(want).await;
            // Fresh now: a whole answer and a 304.
            assert_eq!(json_page(&reg, &path).await.status, StatusCode::OK);
            let etag = pages[0].headers["etag"].to_str().unwrap();
            let again = reg
                .http
                .get(format!("{}{path}", reg.base))
                .bearer_auth(&reg.token)
                .header("accept", JSON)
                .header("if-none-match", etag)
                .send()
                .await
                .unwrap();
            assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(again.headers()["etag"], etag);
            settled(want).await;
        }
        fetches(A_VERSION).await;
        up.set_page("large", JSON, page_of("large", "2", FILES));
        clock.set(now + 4 * HOUR);
        let page = json_page(&reg, "/default/p/simple/large/").await;
        assert!(filenames(&page.json())[0].starts_with("large-2."));
        settled(want + 2 * FILES).await;
        fetches(2 * A_VERSION).await;
        reg.stop().await;
        up.stop();
    }
}

/// `[limits] max_upstream_files`: a project of more files is refused with a
/// message that says so, before and after its page is parsed, in either
/// form; one that grows past it goes on as it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_project_of_too_many_files_is_refused() {
    const JSON: &str = "application/vnd.pypi.simple.v1+json";
    let html = |n: usize| {
        let links = (0..n).map(|i| format!("<a href=/f/{i}>html-1.0-cp3{i}-cp3{i}-any.whl</a>"));
        links.collect::<Vec<_>>().join("\n").into_bytes()
    };
    // Its names are not seen until the page is parsed.
    let hidden = |n: usize| {
        let page = String::from_utf8(page_of("hidden", "1.0", n)).unwrap();
        page.replace("filename", "file\\u006eame").into_bytes()
    };
    for b in backends() {
        let up = FakePypi::start().await;
        let clock = Arc::new(OffsetClock::at(parse_utc_date(DAY).unwrap()));
        let dir = tempfile::tempdir().unwrap();
        let mut text = common::config_text_with(b, dir.path(), &pypi::scanner()).await;
        text += "\n[limits]\nmax_upstream_files = 100\n";
        let types = registry_server::app::type_registry();
        let reg = common::start_text_clocked(b, dir, &text, types, clock.clone()).await;
        proxy(&reg, "p", &up, json!({ "allow_unscanned": true })).await;
        let read =
            async |project: &str| json_page(&reg, &format!("/default/p/simple/{project}/")).await;
        for (project, kind, most, more) in [
            (
                "json",
                JSON,
                page_of("json", "1.0", 100),
                page_of("json", "1.0", 101),
            ),
            ("html", "text/html", html(100), html(101)),
            ("hidden", JSON, hidden(100), hidden(101)),
        ] {
            up.set_page(project, kind, more.clone());
            let r = read(project).await;
            assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{b:?} {project}");
            let e = r.json();
            assert_eq!(e["code"], "proxy.upstream_unreachable", "{e}");
            let message = e["detail"].as_str().unwrap();
            let limit = "101 files upstream, more than `[limits] max_upstream_files` (100)";
            assert!(message.contains(limit), "{message}");
            up.set_page(project, kind, most);
            let r = read(project).await;
            assert_eq!(filenames(&r.json()).len(), 100, "{b:?} {project}");
            up.set_page(project, kind, more);
        }
        clock.set(parse_utc_date(DAY).unwrap() + HOUR);
        let hits = up.page_hits();
        for project in ["json", "html", "hidden"] {
            let r = read(project).await;
            assert_eq!(
                filenames(&r.json()).len(),
                100,
                "{b:?} {project}: as it was"
            );
        }
        assert_eq!(up.page_hits() - hits, 3, "they were asked for again");
        reg.stop().await;
        up.stop();
    }
}

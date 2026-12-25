//! E08 story 8.1: the `npm` repository type at the protocol level, on
//! SQLite and (with `REGISTRY_TEST_POSTGRES_URL`) Postgres. The real npm,
//! pnpm and yarn run against the same registry in `npm_clients.rs`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::npm::{
    self, ABBREVIATED, FakeNpm, NPM_ACCEPT, integrity, npm_error, packument, tarball_path,
    versions, wait_packument,
};
use common::{backends, sha256_hex};
use registry_eco_npm::fixture::Pkg;
use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;

/// Crit 1: an abbreviated and a full packument, each its own pre-rendered
/// doc with its own ETag; tarball URLs on this origin under
/// `/{org}/{repo}/`, their `integrity` and `shasum` the bytes'; the
/// private path 401 is the uniform one.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_full_and_abbreviated_packuments_are_both_served() {
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let p = Pkg::new("left-pad-utils", "1.0.0")
            .dep("left-pad", "^1.3.0")
            .extra(json!({"scripts": {"test": "node t"}, "readme": "# hi"}));
        npm::publish(&reg, "js", &p).await;
        npm::publish(&reg, "js", &Pkg::new("left-pad-utils", "1.1.0-rc.1")).await;
        let path = "/default/js/left-pad-utils";
        wait_packument(&reg, path, |d| versions(d).len() == 2).await;
        let a = packument(&reg, path, NPM_ACCEPT).await;
        assert_eq!(a.status, StatusCode::OK);
        assert_eq!(a.header("content-type"), Some(ABBREVIATED));
        assert_eq!(a.header("vary"), Some("Accept"));
        let aj = a.json();
        assert_eq!(aj["dist-tags"], json!({"latest": "1.0.0"}));
        let v = &aj["versions"]["1.0.0"];
        assert_eq!(v["dependencies"], json!({"left-pad": "^1.3.0"}));
        assert!(v.get("scripts").is_none(), "abbreviated: {v}");
        let tarball = v["dist"]["tarball"].as_str().unwrap();
        assert_eq!(
            tarball,
            format!("{}{}", reg.base, tarball_path("js", &p)),
            "same origin, under /{{org}}/{{repo}}/"
        );
        let f = packument(&reg, path, "application/json").await;
        assert_eq!(f.header("content-type"), Some("application/json"));
        assert_eq!(f.header("vary"), Some("Accept"));
        let fj = f.json();
        assert_eq!(
            fj["versions"]["1.0.0"]["scripts"],
            json!({"test": "node t"})
        );
        assert!(fj["versions"]["1.0.0"].get("readme").is_none());
        assert!(fj["time"]["1.0.0"].is_string());
        assert_eq!(fj["description"], "left-pad-utils for tests");
        for none in [None, Some("*/*")] {
            let r = match none {
                None => reg.get(path).await,
                Some(a) => reg.get_with(path, &[("accept", a)]).await,
            };
            assert_eq!(r.body, f.body, "no Accept or */* reads the full document");
        }
        let (at, ft) = (a.header("etag").unwrap(), f.header("etag").unwrap());
        assert_ne!(at, ft, "each variant has its own ETag");
        assert_eq!(at, format!("\"sha256:{}\"", sha256_hex(&a.body)));
        assert_eq!(ft, format!("\"sha256:{}\"", sha256_hex(&f.body)));
        let again = reg
            .get_with(path, &[("accept", NPM_ACCEPT), ("if-none-match", at)])
            .await;
        assert_eq!(again.status, StatusCode::NOT_MODIFIED);
        let cross = reg
            .get_with(
                path,
                &[("accept", "application/json"), ("if-none-match", at)],
            )
            .await;
        assert_eq!(cross.status, StatusCode::OK);
        let bad = reg.get_with(path, &[("accept", "text/html")]).await;
        npm_error(&bad, StatusCode::NOT_ACCEPTABLE, "request.not_acceptable");
        // The tarball is the uploaded bytes, as `dist` describes them.
        let t = reg.get(&tarball_path("js", &p)).await;
        assert_eq!(t.status, StatusCode::OK);
        assert_eq!(t.body, p.tarball());
        assert_eq!(v["dist"]["integrity"], integrity(&t.body));
        {
            use sha1::Digest as _;
            assert_eq!(
                v["dist"]["shasum"],
                hex::encode(sha1::Sha1::digest(&t.body))
            );
        }
        assert_eq!(reg.get("/default/js/-/ping").await.json(), json!({}));
        // An unknown package, and a bad name, are npm-shaped 404s.
        npm_error(
            &packument(&reg, "/default/js/nope", NPM_ACCEPT).await,
            StatusCode::NOT_FOUND,
            "request.not_found",
        );
        npm_error(
            &reg.get("/default/js/.hidden").await,
            StatusCode::NOT_FOUND,
            "request.not_found",
        );
        // An upload that its package.json contradicts is refused.
        let lie = Pkg::new("left-pad-utils", "2.0.0");
        let r = reg
            .send(
                reg.http
                    .put(format!(
                        "{}/default/js/left-pad-utils/-/left-pad-utils-2.0.1.tgz",
                        reg.base
                    ))
                    .bearer_auth(&reg.token)
                    .body(lie.tarball()),
            )
            .await;
        npm_error(&r, StatusCode::BAD_REQUEST, "artifact.invalid");
        assert_eq!(r.json()["openseat"]["type_code"], "npm.metadata_mismatch");
        // F51: build metadata is refused, npm-shaped.
        let r = npm::upload(
            &reg,
            "js",
            &reg.token,
            &Pkg::new("left-pad-utils", "1.0.0+a"),
        )
        .await;
        npm_error(&r, StatusCode::BAD_REQUEST, "artifact.invalid");
        assert_eq!(r.json()["openseat"]["type_code"], "npm.invalid_version");
        assert!(
            r.json()["error"]
                .as_str()
                .unwrap()
                .contains("build metadata")
        );
        // Immutable: other bytes for a published version are refused.
        let r = npm::upload(&reg, "js", &reg.token, &p.clone().payload("other")).await;
        assert_eq!(
            r.status,
            StatusCode::CONFLICT,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        // A private repository's paths answer the uniform 401, never an
        // npm-shaped one.
        npm::repo(&reg, "secret", "hosted", "private", json!({})).await;
        let missing = reg.get("/default/absent/left-pad-utils").await;
        assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
        for path in [
            "/default/secret/left-pad-utils",
            "/default/secret/@acme%2futils",
            "/default/secret/-/v1/search?text=a",
            "/default/secret/left-pad-utils/-/left-pad-utils-1.0.0.tgz",
        ] {
            let r = reg.get_with(path, &[("accept", NPM_ACCEPT)]).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(r.body, missing.body, "{path}");
            assert_eq!(r.header("content-type"), missing.header("content-type"));
            assert_eq!(
                r.header("www-authenticate"),
                missing.header("www-authenticate")
            );
        }
        // A private repository's search answer, like its packuments, is
        // never kept by a shared cache; a public one's may be revalidated.
        npm::publish(&reg, "secret", &Pkg::new("left-pad-utils", "1.0.0")).await;
        let reader = common::pypi::token(
            &reg,
            "reader",
            "reader",
            "default/secret",
            &[("read", "default/secret")],
        )
        .await;
        let bearer = format!("Bearer {reader}");
        for (path, auth, want) in [
            (
                "/default/secret/-/v1/search?text=left",
                Some(bearer.as_str()),
                "private, no-cache",
            ),
            ("/default/js/-/v1/search?text=left", None, "no-cache"),
        ] {
            let headers: Vec<(&str, &str)> =
                auth.map(|a| ("authorization", a)).into_iter().collect();
            let r = reg.get_with(path, &headers).await;
            assert_eq!(r.status, StatusCode::OK, "{path}");
            assert_eq!(r.header("cache-control"), Some(want), "{path}");
        }
        reg.stop().await;
    }
}

/// Crit 2: `@acme/utils` answers `/@acme%2futils` (either case) and
/// `/@acme/utils` with the same packument, and its tarball installs.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_scoped_packages_resolve() {
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let p = Pkg::new("@acme/utils", "1.0.0");
        npm::publish(&reg, "js", &p).await;
        let first = wait_packument(&reg, "/default/js/@acme%2futils", |d| {
            versions(d) == ["1.0.0"]
        })
        .await;
        for path in [
            "/default/js/@acme%2futils",
            "/default/js/@acme%2Futils",
            "/default/js/@acme/utils",
        ] {
            let r = packument(&reg, path, NPM_ACCEPT).await;
            assert_eq!(r.status, StatusCode::OK, "{path}");
            assert_eq!(r.json(), first, "{path}");
        }
        assert_eq!(first["name"], "@acme/utils");
        let url = first["versions"]["1.0.0"]["dist"]["tarball"]
            .as_str()
            .unwrap();
        assert_eq!(
            url,
            format!("{}/default/js/@acme/utils/-/utils-1.0.0.tgz", reg.base)
        );
        for path in [
            "/default/js/@acme/utils/-/utils-1.0.0.tgz",
            "/default/js/@acme%2futils/-/utils-1.0.0.tgz",
        ] {
            let r = reg.get(path).await;
            assert_eq!(r.status, StatusCode::OK, "{path}");
            assert_eq!(r.body, p.tarball());
        }
        // A tarball path naming another package matches no route.
        npm_error(
            &reg.get("/default/js/@acme/utils/-/other-1.0.0.tgz").await,
            StatusCode::NOT_FOUND,
            "request.not_found",
        );
        reg.stop().await;
    }
}

/// Crit 3: a proxy of an npmjs-shaped upstream holds a first fetch for
/// the 30 s default, serving it when the scan ends within the hold and
/// answering an npm-shaped 503 with `Retry-After` otherwise; a packument
/// read pre-scans its newest version; `seed --from lockfile` takes a
/// `package-lock.json`.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_the_npmjs_proxy_holds_and_serves() {
    for b in backends() {
        let up = FakeNpm::start().await;
        let (reg, _) = npm::start(b, false, "[first_fetch]\nretry_after = \"1s\"\n").await;
        let created = npm::proxy(&reg, "npm-proxy", &up, json!({})).await;
        assert_eq!(created["effective"]["hold"], "30s", "{created}");
        // A proxy whose hold the test can outlast without waiting 30 s.
        npm::proxy(
            &reg,
            "npm-short",
            &up,
            json!({ "first_fetch": { "hold": "2s" } }),
        )
        .await;
        let slow = Pkg::new("@acme/slow", "1.0.0");
        let fast = Pkg::new("fast-lib", "1.0.0");
        let newest = Pkg::new("fast-lib", "2.0.0");
        let pre = Pkg::new("fast-lib", "3.0.0-rc.1");
        for p in [&slow, &fast, &newest, &pre] {
            up.add(p);
        }
        // No scanner runs: the first fetch is held for the whole hold,
        // then refused npm-shaped with Retry-After.
        let started = std::time::Instant::now();
        let r = reg.get(&tarball_path("npm-short", &slow)).await;
        npm_error(
            &r,
            StatusCode::SERVICE_UNAVAILABLE,
            "proxy.first_fetch_pending",
        );
        assert_eq!(r.header("retry-after"), Some("1"));
        assert!(
            started.elapsed() >= std::time::Duration::from_secs(2),
            "held"
        );
        // With the scanner running the retry is served, checked against
        // the upstream's integrity.
        let _adapter = npm::scan(&reg);
        let r = reg.get(&tarball_path("npm-short", &slow)).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(r.body, slow.tarball());
        // Within the 30 s default: served on the first request.
        let r = reg.get(&tarball_path("npm-proxy", &fast)).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, fast.tarball());
        // The packument lists what the upstream lists, tarballs rewritten
        // here, and its read pre-scans the newest version that is not a
        // pre-release.
        let d = wait_packument(&reg, "/default/npm-proxy/fast-lib", |d| {
            versions(d).len() == 3
        })
        .await;
        assert_eq!(d["dist-tags"]["latest"], "2.0.0");
        assert_eq!(
            d["versions"]["2.0.0"]["dist"]["tarball"],
            format!("{}{}", reg.base, tarball_path("npm-proxy", &newest))
        );
        assert_eq!(
            d["versions"]["2.0.0"]["dist"]["integrity"],
            integrity(&newest.tarball())
        );
        reg.wait_jobs("proxy.fetch", |jobs| {
            jobs.iter()
                .any(|j| j["payload"]["version"] == "2.0.0" && j["payload"]["source"] == "prescan")
        })
        .await;
        reg.wait_file_state("npm-proxy", "fast-lib", "2.0.0", "published")
            .await;
        // A fetched file renders from its own package.json.
        let d = wait_packument(&reg, "/default/npm-proxy/fast-lib", |d| {
            d["versions"]["2.0.0"]["dist"]["fileCount"] == 2
        })
        .await;
        assert_eq!(
            d["versions"]["2.0.0"]["dist"]["integrity"],
            integrity(&newest.tarball())
        );
        // F45: the registry never invents a publish time. The upstream's
        // abbreviated packument gives none, so the fetched 2.0.0 has no
        // `time` entry (not the time this registry fetched it).
        let full = packument(&reg, "/default/npm-proxy/fast-lib", "application/json").await;
        let fj = full.json();
        assert!(
            fj["time"].get("2.0.0").is_none() && fj["time"].get("created").is_none(),
            "{}",
            fj["time"]
        );
        // A proxy's search lists what it holds: the fetched 2.0.0, never
        // the pre-release its upstream also lists.
        let mut got = Value::Null;
        for _ in 0..400 {
            got = reg
                .get("/default/npm-proxy/-/v1/search?text=fast-lib")
                .await
                .json();
            if got["objects"][0]["package"]["version"] == "2.0.0" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(got["objects"][0]["package"]["name"], "fast-lib", "{got}");
        assert_eq!(got["objects"][0]["package"]["version"], "2.0.0", "{got}");
        // Seeding from a package-lock.json, through the CLI.
        let seeded = Pkg::new("@acme/seeded", "3.1.0");
        let other = Pkg::new("other-seed", "0.5.0");
        up.add(&seeded);
        up.add(&other);
        let lock = reg.dir.path().join("package-lock.json");
        std::fs::write(
            &lock,
            serde_json::to_vec(&json!({
                "name": "app", "lockfileVersion": 3, "packages": {
                    "": {"name": "app"},
                    "node_modules/@acme/seeded": {"version": "3.1.0",
                        "resolved": "https://registry.npmjs.org/@acme/seeded/-/seeded-3.1.0.tgz"},
                    "node_modules/x/node_modules/other-seed": {"version": "0.5.0",
                        "resolved": "https://registry.npmjs.org/other-seed/-/other-seed-0.5.0.tgz"},
                    "node_modules/linked": {"resolved": "../linked", "link": true}
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let (base, token) = (reg.base.clone(), reg.token.clone());
        let out = tokio::task::spawn_blocking(move || {
            let client = registry_cli::Client::new(&base, Some(token));
            registry_cli::run_seed(
                &client,
                &registry_cli::SeedCommand {
                    as_of: Default::default(),
                    org: "default".into(),
                    repo: "npm-proxy".into(),
                    from: "lockfile".into(),
                    file: Some(lock),
                },
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(out["state"], "done", "{out}");
        for (name, version) in [("@acme/seeded", "3.1.0"), ("other-seed", "0.5.0")] {
            reg.wait_file_state("npm-proxy", name, version, "published")
                .await;
        }
        // A tarball whose bytes the upstream's integrity does not describe
        // is never kept.
        let liar = Pkg::new("liar", "1.0.0");
        up.add(&liar);
        up.lie_about(&liar.filename());
        let r = reg.get(&tarball_path("npm-short", &liar)).await;
        assert_ne!(
            r.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        // The fetch fails on the digest (and is retried, then dead).
        reg.wait_jobs("proxy.fetch", |jobs| {
            jobs.iter().any(|j| {
                j["payload"]["package"] == "liar"
                    && j["last_error"] == "proxy.upstream_digest_mismatch"
            })
        })
        .await;
        assert!(reg.files("npm-short", "liar").await.is_empty());
        reg.stop().await;
        up.stop();
    }
}

const DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;

/// Crit 4: a virtual `npm` over the hosted repository then `npm-proxy`: a
/// hosted name shadows the proxy's; `npm@<day>` lists what was published
/// that day; a tarball quarantined later is refused 403 npm-shaped on
/// every path.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_virtuals_and_dated_views_work_for_npm() {
    for b in backends() {
        let midnight = parse_utc_date(DAY).unwrap();
        let clock = Arc::new(OffsetClock::at(midnight + 22 * HOUR));
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), &npm::scanner()).await;
        let reg = common::start_text_clocked(
            b,
            dir,
            &text,
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await;
        let _scan = npm::scan(&reg);
        let up = FakeNpm::start().await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        npm::proxy(&reg, "npm-proxy", &up, json!({})).await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "npm", "kind": "virtual", "repo_type": "npm",
                        "config": { "members": ["js", "npm-proxy"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let mine = Pkg::new("@acme/utils", "1.0.0");
        let theirs = Pkg::new("@acme/utils", "9.0.0");
        let only_up = Pkg::new("only-upstream", "1.0.0");
        up.add(&theirs);
        up.add(&only_up);
        let id = npm::publish(&reg, "js", &mine).await;
        // The hosted name shadows the proxy's; a name only upstream holds
        // resolves from the proxy.
        let d = wait_packument(&reg, "/default/npm/@acme%2futils", |d| {
            versions(d) == ["1.0.0"]
        })
        .await;
        assert_eq!(
            d["versions"]["1.0.0"]["dist"]["tarball"],
            format!("{}{}", reg.base, tarball_path("npm", &mine))
        );
        wait_packument(&reg, "/default/npm/only-upstream", |d| {
            versions(d) == ["1.0.0"]
        })
        .await;
        let r = reg.get(&tarball_path("npm", &only_up)).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, only_up.tarball());
        // The shadowed version is never served, nor fetched: the hosted
        // name answers for it, and it has no such version.
        let r = reg.get(&tarball_path("npm", &theirs)).await;
        npm_error(&r, StatusCode::NOT_FOUND, "artifact.not_found");
        assert!(
            reg.jobs("proxy.fetch")
                .await
                .iter()
                .all(|j| j["payload"]["package"] != "@acme/utils"),
            "no fetch of the shadowed upstream version"
        );
        assert!(reg.files("npm-proxy", "@acme/utils").await.is_empty());
        // After midnight: a new version; the day closes.
        clock.set(midnight + DAY_MS + HOUR);
        npm::publish(&reg, "js", &Pkg::new("@acme/utils", "1.1.0")).await;
        reg.wait_closed(DAY).await;
        for repo in ["js", "npm"] {
            let dated = packument(
                &reg,
                &format!("/default/{repo}@{DAY}/@acme%2futils"),
                NPM_ACCEPT,
            )
            .await;
            assert_eq!(
                dated.status,
                StatusCode::OK,
                "{}",
                String::from_utf8_lossy(&dated.body)
            );
            let dj = dated.json();
            assert_eq!(versions(&dj), ["1.0.0"], "{repo}@{DAY}");
            assert_eq!(
                dj["versions"]["1.0.0"]["dist"]["tarball"],
                format!(
                    "{}/default/{repo}@{DAY}/@acme/utils/-/utils-1.0.0.tgz",
                    reg.base
                )
            );
            let live = wait_packument(&reg, &format!("/default/{repo}/@acme%2futils"), |d| {
                versions(d).len() == 2
            })
            .await;
            assert_eq!(live["dist-tags"]["latest"], "1.1.0");
            let r = reg
                .get(&format!(
                    "/default/{repo}@{DAY}/@acme/utils/-/utils-1.0.0.tgz"
                ))
                .await;
            assert_eq!(r.status, StatusCode::OK, "{repo}@{DAY}");
        }
        // Search answers each view from its own corpus: the day's version
        // on the dated path, the newest on the live one.
        for (path, want) in [
            (format!("/default/npm@{DAY}/-/v1/search?text=acme"), "1.0.0"),
            ("/default/npm/-/v1/search?text=acme".to_owned(), "1.1.0"),
        ] {
            let mut got = Value::Null;
            for _ in 0..400 {
                got = reg.get(&path).await.json();
                if got["objects"][0]["package"]["version"] == want {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            assert_eq!(
                got["objects"][0]["package"]["name"], "@acme/utils",
                "{path}: {got}"
            );
            assert_eq!(
                got["objects"][0]["package"]["version"], want,
                "{path}: {got}"
            );
        }
        // F47: a dated corpus not rendered (here: lost) while the day
        // lists packages is pending, npm-shaped with Retry-After, and its
        // render is queued; the next read finds it.
        {
            use sqlx::Connection as _;
            let mut db = common::writable_db(&reg).await;
            sqlx::query("DELETE FROM view_cache WHERE doc_key = $1 AND view_key LIKE 'd:%'")
                .bind("-/v1/search/corpus".to_owned())
                .execute(&mut db)
                .await
                .unwrap();
            db.close().await.unwrap();
        }
        let path = format!("/default/npm@{DAY}/-/v1/search?text=acme");
        let r = reg.get(&path).await;
        npm_error(
            &r,
            StatusCode::SERVICE_UNAVAILABLE,
            "snapshot.render_pending",
        );
        assert_eq!(r.header("retry-after"), Some("5"));
        let mut got = Value::Null;
        for _ in 0..400 {
            let r = reg.get(&path).await;
            if r.status == StatusCode::OK {
                got = r.json();
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(got["objects"][0]["package"]["version"], "1.0.0", "{got}");
        // Quarantined later: every path refuses it, npm-shaped; the dated
        // listing stays history.
        let r = reg.transition(&id, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        for repo in ["js", "npm", &format!("js@{DAY}"), &format!("npm@{DAY}")] {
            let r = reg
                .get(&format!("/default/{repo}/@acme/utils/-/utils-1.0.0.tgz"))
                .await;
            npm_error(&r, StatusCode::FORBIDDEN, "artifact.quarantined");
        }
        let dated = packument(
            &reg,
            &format!("/default/npm@{DAY}/@acme%2futils"),
            NPM_ACCEPT,
        )
        .await;
        assert_eq!(versions(&dated.json()), ["1.0.0"], "the index is history");
        // Dated paths take no uploads.
        let r = npm::upload(
            &reg,
            &format!("js@{DAY}"),
            &reg.token,
            &Pkg::new("@acme/utils", "2.0.0"),
        )
        .await;
        npm_error(&r, StatusCode::NOT_FOUND, "request.not_found");
        reg.stop().await;
        up.stop();
    }
}

/// F47: a closed day that lists no package stores an empty search corpus
/// with its root, so its search answers 200 with no match, never pending.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_closed_day_searches_to_no_match() {
    use registry_store::{IndexDocRepo, OrgRepo, RepositoryRepo, ViewDoc};
    for b in backends() {
        let midnight = parse_utc_date(DAY).unwrap();
        let clock = Arc::new(OffsetClock::at(midnight + 22 * HOUR));
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), &npm::scanner()).await;
        let reg = common::start_text_clocked(
            b,
            dir,
            &text,
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await;
        npm::repo(&reg, "empty", "hosted", "public", json!({})).await;
        clock.set(midnight + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;
        let state = reg.state();
        let org = state.store.org_by_name("default").await.unwrap().unwrap();
        let repo = state
            .store
            .repository_by_name(org.id, "empty")
            .await
            .unwrap()
            .unwrap();
        let docs: Vec<ViewDoc> = state.store.list_view_docs(repo.id).await.unwrap();
        assert!(
            docs.iter()
                .any(|d| d.view_key.starts_with("d:") && d.doc_key == "-/v1/search/corpus"),
            "the empty day's corpus is stored: {:?}",
            docs.iter()
                .map(|d| (&d.view_key, &d.doc_key))
                .collect::<Vec<_>>()
        );
        let r = reg
            .get(&format!("/default/empty@{DAY}/-/v1/search?text=acme"))
            .await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(r.json(), json!({"objects": [], "total": 0}));
        reg.stop().await;
    }
}

/// Crit 5: `/-/v1/search` finds published packages by name, description
/// and keyword in npm's shape; quarantined and unpublished ones never.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_search_finds_published_packages() {
    for b in backends() {
        let (reg, scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let pkgs = [
            Pkg::new("@acme/utils", "1.0.0")
                .description("Utilities")
                .keywords(&["acme", "util"]),
            Pkg::new("acme", "2.0.0").description("The core"),
            Pkg::new("left-pad", "1.3.0").description("pads strings for acme"),
            Pkg::new("unrelated", "1.0.0").description("nothing"),
            Pkg::new("acme-bad", "1.0.0").description("to be quarantined"),
        ];
        let mut ids = Vec::new();
        for p in &pkgs {
            ids.push(npm::publish(&reg, "js", p).await);
        }
        let r = reg.transition(&ids[4], "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        // Yanked below (published while the scanner runs).
        npm::publish(&reg, "js", &Pkg::new("yanky", "1.0.0")).await;
        let y = npm::publish(&reg, "js", &Pkg::new("yanky", "1.1.0")).await;
        // Unpublished: staged by a caller who may not publish it (held).
        let stager = common::pypi::token(
            &reg,
            "stager",
            "package_maintainer",
            "default/js/*",
            &[("read", "default/js"), ("stage", "default/js/*")],
        )
        .await;
        let held = Pkg::new("acme-held", "1.0.0").description("never published");
        let r = npm::upload(&reg, "js", &stager, &held).await;
        assert!(
            r.status.is_success(),
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        drop(scan);
        let search = |q: &'static str| {
            let reg = &reg;
            async move {
                let r = reg
                    .get(&format!("/default/js/-/v1/search?text={q}&size=20"))
                    .await;
                assert_eq!(
                    r.status,
                    StatusCode::OK,
                    "{}",
                    String::from_utf8_lossy(&r.body)
                );
                assert_eq!(r.header("content-type"), Some("application/json"));
                assert_eq!(r.header("cache-control"), Some("no-cache"));
                r.json()
            }
        };
        let names = |v: &Value| -> Vec<String> {
            v["objects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| o["package"]["name"].as_str().unwrap().to_owned())
                .collect()
        };
        let mut found = Value::Null;
        for _ in 0..400 {
            found = search("acme").await;
            if names(&found) == ["acme", "@acme/utils", "left-pad"] {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(
            names(&found),
            ["acme", "@acme/utils", "left-pad"],
            "{found}"
        );
        assert_eq!(found["total"], 3);
        let o = &found["objects"][1];
        assert_eq!(o["package"]["version"], "1.0.0");
        assert_eq!(o["package"]["description"], "Utilities");
        assert_eq!(o["package"]["keywords"], json!(["acme", "util"]));
        assert!(o["package"]["date"].is_string());
        assert_eq!(
            o["score"],
            json!({"final": 0, "detail": {"quality": 0, "popularity": 0, "maintenance": 0}})
        );
        assert_eq!(names(&search("keywords:util").await), ["@acme/utils"]);
        // F49: an unchanged corpus is parsed once, not per request. It is
        // unchanged once the renders of everything published above are
        // done (`yanky`'s may still be waiting when `acme` is found), and
        // the search after them has parsed it.
        reg.settle().await;
        let settled = search("yanky").await;
        assert_eq!(
            settled["objects"][0]["package"]["version"], "1.1.0",
            "{settled}"
        );
        let parses = reg.state().repos.search_parses();
        for _ in 0..3 {
            search("acme").await;
        }
        assert_eq!(reg.state().repos.search_parses(), parses);
        assert_eq!(names(&search("held").await), Vec::<String>::new());
        assert_eq!(names(&search("quarantined").await), Vec::<String>::new());
        // A yank shows as npm's `deprecated`, keeps the pin and moves
        // `latest` and search back to the version before it.
        let r = reg.transition(&y, "yank").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let d = wait_packument(&reg, "/default/js/yanky", |d| {
            d["versions"]["1.1.0"]["deprecated"].is_string()
        })
        .await;
        assert_eq!(d["dist-tags"]["latest"], "1.0.0", "{d}");
        let r = reg.get("/default/js/yanky/-/yanky-1.1.0.tgz").await;
        assert_eq!(r.status, StatusCode::OK, "a yanked pin still installs");
        let mut got = Value::Null;
        for _ in 0..400 {
            got = search("yanky").await;
            if got["objects"][0]["package"]["version"] == "1.0.0" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(got["objects"][0]["package"]["version"], "1.0.0", "{got}");
        let page = reg
            .get("/default/js/-/v1/search?text=acme&from=2&size=1")
            .await
            .json();
        assert_eq!(
            (names(&page), page["total"].as_u64()),
            (vec!["left-pad".to_owned()], Some(3))
        );
        reg.stop().await;
    }
}

/// Packuments of busy packages are large (thousands of versions): a proxy
/// lists every version its upstream does, in both variants, from one
/// read of the upstream and one decision listing per render (yank notes
/// and observation writes are still per file: deferred-work); a fetched
/// version renders from its own tarball beside the rest. The time is
/// reported, never asserted (runner speed).
#[tokio::test(flavor = "multi_thread")]
async fn large_packuments_render_whole() {
    const N: usize = 2_000;
    for b in backends() {
        let up = FakeNpm::start().await;
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::proxy(&reg, "npm-proxy", &up, json!({})).await;
        for i in 0..N {
            up.add(&Pkg::new("big", &format!("1.{}.{}", i / 100, i % 100)));
        }
        let started = std::time::Instant::now();
        let d = wait_packument(&reg, "/default/npm-proxy/big", |d| versions(d).len() == N).await;
        let first = started.elapsed();
        assert_eq!(d["dist-tags"]["latest"], "1.19.99");
        let full = packument(&reg, "/default/npm-proxy/big", "application/json").await;
        assert_eq!(versions(&full.json()).len(), N);
        // Pre-scan fetched the newest; its render lists the rest unchanged.
        reg.wait_file_state("npm-proxy", "big", "1.19.99", "published")
            .await;
        let d = wait_packument(&reg, "/default/npm-proxy/big", |d| {
            d["versions"]["1.19.99"]["dist"]["fileCount"] == 2
        })
        .await;
        assert_eq!(versions(&d).len(), N);
        eprintln!(
            "{b:?}: {N}-version packument first served after {first:?} ({} bytes abbreviated, {} full)",
            serde_json::to_vec(&d).unwrap().len(),
            full.body.len()
        );
        reg.stop().await;
        up.stop();
    }
}

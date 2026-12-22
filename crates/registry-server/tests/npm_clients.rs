//! E08 story 8.1 crit 6: client conformance with the pinned npm, pnpm and
//! yarn (berry) of `conformance/client/npm/package.json`, run as the real
//! programs on the runner's Node against a registry started here, on
//! SQLite and (with `REGISTRY_TEST_POSTGRES_URL`) Postgres. Scenarios:
//! install (scoped and unscoped, a dependency, a pre-release left alone),
//! auth (`_authToken` as a Bearer token; without it the uniform `401`),
//! search, snapshot and virtual, and the npm proxy's hold versus the
//! client's timeout (a 503 at the 30 s hold, then npm's own retry served);
//! story 8.2 crit 6 with npm: publish, republish refused, dist-tag add and
//! rm under the `dist_tag` grant, deprecate, unpublish refused, and
//! provenance (`--provenance-file`'s path, then `npm audit signatures`);
//! story 8.3 with npm: `npm audit` from OSV verdicts on hosted, proxy,
//! virtual and dated registries, a version with no verdict never clean,
//! UJ-4 (`npm ci` and `npm install` of a quarantined version refused 403)
//! and a 300-dependency audit checked against the OSV data itself.
//! The clients are installed with the runner's `npm` into
//! `CARGO_TARGET_TMPDIR` on first use (from registry.npmjs.org: the run
//! needs it, and fails, never skips, without it). Results are written to
//! `<CARGO_TARGET_TMPDIR>/conformance/npm-clients-report.json`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::backends;
use common::npm::{self, FakeNpm, wait_packument};
use common::npm_clients::*;
use registry_eco_npm::fixture::Pkg;
use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Packages for the install scenarios: `@acme/utils` 1.0.0 depending on
/// `left-pad-x` `^1.0.0`, which has 1.0.0 and a later pre-release.
fn fixtures() -> Vec<Pkg> {
    vec![
        Pkg::new("left-pad-x", "1.0.0").description("pads for acme"),
        Pkg::new("left-pad-x", "1.1.0-rc.1"),
        Pkg::new("@acme/utils", "1.0.0")
            .description("Acme utilities")
            .keywords(&["acme"])
            .dep("left-pad-x", "^1.0.0"),
    ]
}

/// Install, auth and search: each client installs a scoped package and
/// its dependency from a public repository, and from a private one with
/// its `_authToken`; without one the uniform 401 refuses it; `npm search`
/// finds it.
#[tokio::test(flavor = "multi_thread")]
async fn install_auth_and_search_with_real_clients() {
    clients();
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        npm::repo(&reg, "secret", "hosted", "private", json!({})).await;
        for repo in ["js", "secret"] {
            for p in fixtures() {
                npm::publish(&reg, repo, &p).await;
            }
        }
        let reader = common::pypi::token(
            &reg,
            "reader",
            "reader",
            "default/secret",
            &[("read", "default/secret")],
        )
        .await;
        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        for c in CLIENTS {
            let dir = project(home, c, &registry_url(&reg, "js"), None);
            let r = install(home, &dir, c, "@acme/utils").await;
            check(b, c, "install", &r, true);
            assert_eq!(
                installed(&dir, "@acme/utils").as_deref(),
                Some("1.0.0"),
                "{c}"
            );
            let lock = lockfile(&dir, c);
            assert!(lock.contains("left-pad-x"), "{c}: {lock}");
            assert!(
                !lock.contains("1.1.0-rc.1"),
                "{c}: a pre-release is never picked: {lock}"
            );
            let required = Command::new("node")
                .args(["-e", "console.log(require('@acme/utils').version)"])
                .current_dir(&dir)
                .output()
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&required.stdout).trim(),
                "1.0.0",
                "{c}"
            );
            // Private: with the token as `_authToken` (Bearer).
            let dir = project(home, c, &registry_url(&reg, "secret"), Some(&reader));
            let r = install(home, &dir, c, "@acme/utils").await;
            check(b, c, "auth-token", &r, true);
            assert_eq!(
                installed(&dir, "@acme/utils").as_deref(),
                Some("1.0.0"),
                "{c}"
            );
            // Without it: refused with the uniform 401 (a home of its own,
            // so no cache answers for the registry).
            let bare = tempfile::tempdir().unwrap();
            let dir = project(bare.path(), c, &registry_url(&reg, "secret"), None);
            let r = install(bare.path(), &dir, c, "@acme/utils").await;
            check(b, c, "auth-none-401", &r, false);
            let out = format!("{}{}", r.stdout, r.stderr);
            // npm `E401`, pnpm `ERR_PNPM_FETCH_401`, yarn `YN0041`
            // (its code for a 401: "Invalid authentication").
            assert!(out.contains("401") || out.contains("YN0041"), "{c}: {out}");
        }
        // npm search reads `/-/v1/search`.
        let dir = project(home, "npm", &registry_url(&reg, "js"), None);
        let r = client_run(
            home,
            &dir,
            "npm",
            vec!["search".into(), "--json".into(), "acme".into()],
        )
        .await;
        check(b, "npm", "search", &r, true);
        let found: Value = serde_json::from_str(&r.stdout).unwrap_or(Value::Null);
        let names: Vec<&str> = found
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p["name"].as_str())
            .collect();
        assert_eq!(names, ["@acme/utils", "left-pad-x"], "{}", r.stdout);
        // Code review 8.1 (G4): `npm install` as it runs out of the box,
        // its audit on (the bulk-advisory route is story 8.3's), installs.
        for (repo, token) in [("js", None), ("secret", Some(reader.as_str()))] {
            let dir = project(home, "npm", &registry_url(&reg, repo), token);
            let r = client_run(
                home,
                &dir,
                "npm",
                vec![
                    "install".into(),
                    "--audit".into(),
                    "--no-fund".into(),
                    "@acme/utils".into(),
                ],
            )
            .await;
            check(b, "npm", &format!("install-with-audit-{repo}"), &r, true);
            assert_eq!(
                installed(&dir, "@acme/utils").as_deref(),
                Some("1.0.0"),
                "{repo}"
            );
        }
        reg.stop().await;
    }
}

const DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;

/// Through a virtual (hosted, then a proxy) and its dated view: the
/// hosted name wins over the proxy's; a name only the upstream has comes
/// through the proxy; the day's view installs the day's version.
#[tokio::test(flavor = "multi_thread")]
async fn virtual_and_snapshot_with_real_clients() {
    clients();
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
        up.add(&Pkg::new("@acme/utils", "9.0.0"));
        up.add(&Pkg::new("from-upstream", "1.0.0"));
        npm::publish(&reg, "js", &Pkg::new("@acme/utils", "1.0.0")).await;
        // After midnight: a new version; the day closes.
        clock.set(midnight + DAY_MS + HOUR);
        npm::publish(&reg, "js", &Pkg::new("@acme/utils", "1.1.0")).await;
        reg.wait_closed(DAY).await;
        wait_packument(&reg, "/default/npm/@acme%2futils", |d| {
            npm::versions(d) == ["1.0.0", "1.1.0"]
        })
        .await;
        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        for c in CLIENTS {
            let live = project(home, c, &registry_url(&reg, "npm"), None);
            let r = install(home, &live, c, "@acme/utils").await;
            check(b, c, "virtual-hosted-shadows-proxy", &r, true);
            assert_eq!(
                installed(&live, "@acme/utils").as_deref(),
                Some("1.1.0"),
                "{c}"
            );
            let r = install(home, &live, c, "from-upstream").await;
            check(b, c, "virtual-through-proxy", &r, true);
            assert_eq!(
                installed(&live, "from-upstream").as_deref(),
                Some("1.0.0"),
                "{c}"
            );
            let dated = project(home, c, &registry_url(&reg, &format!("npm@{DAY}")), None);
            let r = install(home, &dated, c, "@acme/utils").await;
            check(b, c, "snapshot", &r, true);
            assert_eq!(
                installed(&dated, "@acme/utils").as_deref(),
                Some("1.0.0"),
                "{c}"
            );
        }
        reg.stop().await;
        up.stop();
    }
}

/// A never-seen package through the npm proxy at the 30 s default hold:
/// with an upstream slower than the hold each client's tarball request is
/// held for the hold and answered 503 (inside its own timeout), and the
/// client's own retry, at its default settings, is served once the fetch
/// is done; with a prompt upstream each client's first fetch is served in
/// one request.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_hold_versus_timeout_with_real_clients() {
    clients();
    for b in backends() {
        let up = FakeNpm::start().await;
        let (reg, _) = npm::start(b, false, "[first_fetch]\nretry_after = \"1s\"\n").await;
        let created = npm::proxy(&reg, "npm-proxy", &up, json!({})).await;
        assert_eq!(created["effective"]["hold"], "30s");
        let work = tempfile::tempdir().unwrap();
        let home = work.path().to_path_buf();
        let url = registry_url(&reg, "npm-proxy");
        // Code review 8.1 (G3): each client, with its own default retry
        // settings, meets the 503 at the hold and is served on its retry.
        // The upstream answers its tarball after 35 s, so the first fetch
        // outlasts the hold; one scanner runs throughout (a stopped one's
        // pending lease poll would take the next scan with it).
        let _scanner = npm::scan(&reg);
        for c in CLIENTS {
            let name = format!("slow-{c}");
            up.add(&Pkg::new(&name, "1.0.0"));
            let dir = project(&home, c, &url, None);
            default_retries(&dir);
            up.set_file_delay(35_000);
            let run = {
                let (h, d, n) = (home.clone(), dir.clone(), name.clone());
                tokio::spawn(async move { install(&h, &d, c, &n).await })
            };
            wait_held(&reg, 1).await;
            let held = Instant::now();
            wait_held(&reg, 0).await;
            assert!(
                held.elapsed() >= Duration::from_secs(29),
                "{c}: the 30 s hold ran out: {:?}",
                held.elapsed()
            );
            up.set_file_delay(0);
            let r = run.await.unwrap();
            check(b, c, "503-retry-after-hold", &r, true);
            assert!(
                r.ms >= 30_000,
                "{c} waited out the hold first ({} ms)",
                r.ms
            );
            assert_eq!(installed(&dir, &name).as_deref(), Some("1.0.0"), "{c}");
        }
        for c in CLIENTS {
            let name = format!("fast-{c}");
            up.add(&Pkg::new(&name, "1.0.0"));
            let dir = project(&home, c, &url, None);
            let r = install(&home, &dir, c, &name).await;
            check(b, c, "served-within-hold", &r, true);
            assert!(r.ms < 30_000, "{c}: {} ms", r.ms);
            assert_eq!(installed(&dir, &name).as_deref(), Some("1.0.0"), "{c}");
        }
        reg.stop().await;
        up.stop();
    }
}

/// Code review 8.1 F45: a proxied version whose upstream gave no publish
/// time has no `time` entry. Each client at its own age-gate default
/// (yarn's `npmMinimalAgeGate`, npm's none), and pnpm with
/// `minimum-release-age` set, against such a fetched version.
#[tokio::test(flavor = "multi_thread")]
async fn timeless_proxied_versions_with_real_clients() {
    clients();
    for b in backends() {
        let up = FakeNpm::start().await;
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::proxy(&reg, "npm-proxy", &up, json!({})).await;
        let url = registry_url(&reg, "npm-proxy");
        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        for c in CLIENTS {
            let name = format!("timeless-{c}");
            up.add(&Pkg::new(&name, "1.0.0"));
            // Fetched (pre-scan of the packument read), then read again.
            wait_packument(&reg, &format!("/default/npm-proxy/{name}"), |d| {
                npm::versions(d) == ["1.0.0"]
            })
            .await;
            reg.wait_file_state("npm-proxy", &name, "1.0.0", "published")
                .await;
            let full: Value = reg
                .get_with(
                    &format!("/default/npm-proxy/{name}"),
                    &[("accept", "application/json")],
                )
                .await
                .json();
            assert!(full["time"].get("1.0.0").is_none(), "{}", full["time"]);
            let dir = project(home, c, &url, None);
            match c {
                "yarn" => {
                    let y = dir.join(".yarnrc.yml");
                    let t = std::fs::read_to_string(&y).unwrap();
                    std::fs::write(&y, t.replace("npmMinimalAgeGate: 0\n", "")).unwrap();
                }
                "pnpm" => {
                    let n = dir.join(".npmrc");
                    let t = std::fs::read_to_string(&n).unwrap();
                    std::fs::write(&n, format!("{t}minimum-release-age=1440\n")).unwrap();
                }
                _ => {}
            }
            let r = install(home, &dir, c, &name).await;
            // Observed (npm 12.2.3, pnpm 12.25.1, yarn 4.19.0): npm has no
            // age gate; pnpm gates only versions with a known time, so it
            // installs this one with no `minimumReleaseAgeExclude` entry;
            // yarn's default `npmMinimalAgeGate` refuses a version with no
            // time for good (YN0016 "quarantined"). That makes reading the
            // upstream's publish times (F45 a) release-blocking.
            let refused = c == "yarn";
            check(b, c, "timeless-proxied-default-age-gate", &r, !refused);
            let out = format!("{}{}", r.stdout, r.stderr);
            if refused {
                assert!(out.contains("YN0016"), "{c}: {out}");
            } else {
                assert_eq!(installed(&dir, &name).as_deref(), Some("1.0.0"), "{c}");
                assert!(!out.contains("minimumReleaseAgeExclude"), "{c}: {out}");
            }
        }
        // Control: a hosted version published moments ago (its `time` is
        // now), under the same gates.
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        for c in CLIENTS {
            let name = format!("fresh-{c}");
            npm::publish(&reg, "js", &Pkg::new(&name, "1.0.0")).await;
            let dir = project(home, c, &registry_url(&reg, "js"), None);
            match c {
                "yarn" => {
                    let y = dir.join(".yarnrc.yml");
                    let t = std::fs::read_to_string(&y).unwrap();
                    std::fs::write(&y, t.replace("npmMinimalAgeGate: 0\n", "")).unwrap();
                }
                "pnpm" => {
                    let n = dir.join(".npmrc");
                    let t = std::fs::read_to_string(&n).unwrap();
                    std::fs::write(&n, format!("{t}minimum-release-age=1440\n")).unwrap();
                }
                _ => {}
            }
            let r = install(home, &dir, c, &name).await;
            // yarn refuses a version younger than its default gate too;
            // pnpm, not strict, installs it and records an exclusion.
            let refused = c == "yarn";
            check(b, c, "fresh-hosted-default-age-gate", &r, !refused);
            let out = format!("{}{}", r.stdout, r.stderr);
            if c == "pnpm" {
                assert!(out.contains("minimumReleaseAgeExclude"), "{out}");
            }
        }
        reg.stop().await;
        up.stop();
    }
}

/// A user with the `publisher` role on `default/js` and a personal token
/// granting `grants` there (story 8.2).
async fn publisher_token(reg: &common::Reg, login: &str, grants: &[&str]) -> String {
    let u = reg
        .post("/api/v1/users", json!({ "login": login }))
        .await
        .json();
    let uid = u["id"].as_str().unwrap().to_owned();
    let r = reg
        .post(
            &format!("/api/v1/users/{uid}/roles"),
            json!({ "role": "publisher", "resource": "default/js" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let grants: Vec<Value> = grants
        .iter()
        .map(|a| json!({ "action": a, "resource": "default/js" }))
        .collect();
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": login, "owner": uid, "grants": grants }),
        )
        .await;
    assert_eq!(t.status, StatusCode::CREATED, "{}", t.json());
    t.json()["token"].as_str().unwrap().to_owned()
}

/// A package directory `npm publish` packs.
fn package_dir(home: &std::path::Path, name: &str, version: &str) -> std::path::PathBuf {
    let dir = home.join(format!("src-{}-{version}", name.replace('/', "-")));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("package.json"),
        json!({ "name": name, "version": version, "main": "index.js", "license": "MIT",
                "description": "published by npm" })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        dir.join("index.js"),
        format!("module.exports = {version:?};\n"),
    )
    .unwrap();
    dir
}

fn out(r: &Run) -> String {
    format!("{}{}", r.stdout, r.stderr)
}

/// Story 8.2 crit 6 with the pinned npm: `npm publish`, the republish
/// refused, `npm dist-tag add`/`rm` under the `dist_tag` grant (a
/// publish-only token refused), `npm deprecate` (`npm install` prints the
/// message and installs), and `npm unpublish` refused.
#[tokio::test(flavor = "multi_thread")]
async fn publish_dist_tag_deprecate_and_unpublish_with_npm() {
    clients();
    for b in backends() {
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let publisher = publisher_token(&reg, "ada", &["read", "stage", "publish"]).await;
        let tagger = publisher_token(&reg, "bob", &["read", "dist_tag"]).await;
        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        let url = registry_url(&reg, "js");
        let name = "@acme/pubtest";
        let src = package_dir(home, name, "1.0.0");
        let rc = |token: &str| {
            let nerf = url.trim_start_matches("http:");
            std::fs::write(
                src.join(".npmrc"),
                format!("registry={url}\n{nerf}:_authToken={token}\n"),
            )
            .unwrap();
        };
        rc(&publisher);
        let npm_in = |dir: std::path::PathBuf, args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
            async move { client_run(home, &dir, "npm", args).await }
        };
        let r = npm_in(src.clone(), &["publish", "--access", "public"]).await;
        check(b, "npm", "publish", &r, true);
        let path = "/default/js/@acme%2fpubtest";
        let d = wait_packument(&reg, path, |d| !d["versions"]["1.0.0"].is_null()).await;
        assert_eq!(d["dist-tags"], json!({"latest": "1.0.0"}));
        // Again: refused, the version stays.
        let r = npm_in(src.clone(), &["publish", "--access", "public"]).await;
        check(b, "npm", "republish-refused", &r, false);
        // npm 12 reads the packument first and stops itself here.
        assert!(
            out(&r).contains("409") || out(&r).contains("cannot publish over"),
            "{}",
            out(&r)
        );
        // Code review 8.2 F101: a version npm cannot see (held for a
        // publisher) passes npm's own check, so the registry's 409 is
        // what npm prints.
        let stager = publisher_token(&reg, "cy", &["read", "stage"]).await;
        let held_src = package_dir(home, "@acme/heldtest", "1.0.0");
        let nerf = url.trim_start_matches("http:");
        std::fs::write(
            held_src.join(".npmrc"),
            format!("registry={url}\n{nerf}:_authToken={stager}\n"),
        )
        .unwrap();
        let r = npm_in(held_src.clone(), &["publish", "--access", "public"]).await;
        check(b, "npm", "publish-held", &r, true);
        let r = npm_in(held_src.clone(), &["publish", "--access", "public"]).await;
        check(b, "npm", "republish-of-held-refused-by-registry", &r, false);
        assert!(
            out(&r).contains("409") && out(&r).contains("never replaced"),
            "{}",
            out(&r)
        );
        // dist-tag: the publish-only token is refused, the tagger's moves it.
        let spec = format!("{name}@1.0.0");
        let r = npm_in(src.clone(), &["dist-tag", "add", &spec, "beta"]).await;
        check(b, "npm", "dist-tag-add-without-grant", &r, false);
        assert!(out(&r).contains("403"), "{}", out(&r));
        rc(&tagger);
        let r = npm_in(src.clone(), &["dist-tag", "add", &spec, "beta"]).await;
        check(b, "npm", "dist-tag-add", &r, true);
        wait_packument(&reg, path, |d| d["dist-tags"]["beta"] == "1.0.0").await;
        let r = npm_in(src.clone(), &["dist-tag", "ls", name]).await;
        check(b, "npm", "dist-tag-ls", &r, true);
        assert!(r.stdout.contains("beta: 1.0.0"), "{}", out(&r));
        rc(&publisher);
        let r = npm_in(src.clone(), &["dist-tag", "rm", name, "beta"]).await;
        check(b, "npm", "dist-tag-rm-without-grant", &r, false);
        assert!(out(&r).contains("403"), "{}", out(&r));
        rc(&tagger);
        let r = npm_in(src.clone(), &["dist-tag", "rm", name, "beta"]).await;
        check(b, "npm", "dist-tag-rm", &r, true);
        wait_packument(&reg, path, |d| d["dist-tags"].get("beta").is_none()).await;
        // deprecate: a message; install prints it and still installs.
        rc(&publisher);
        let r = npm_in(src.clone(), &["deprecate", &spec, "use 2.x"]).await;
        check(b, "npm", "deprecate", &r, true);
        wait_packument(&reg, path, |d| {
            d["versions"]["1.0.0"]["deprecated"] == "use 2.x"
        })
        .await;
        let app = project(home, "npm", &url, None);
        let r = install(home, &app, "npm", name).await;
        check(b, "npm", "install-deprecated", &r, true);
        assert!(out(&r).contains("use 2.x"), "{}", out(&r));
        assert_eq!(installed(&app, name).as_deref(), Some("1.0.0"));
        // A second version, so npm sends the one-version unpublish (it
        // refuses to remove a package's last version without `--force`).
        let src2 = package_dir(home, name, "1.1.0");
        std::fs::copy(src.join(".npmrc"), src2.join(".npmrc")).unwrap();
        let r = npm_in(src2.clone(), &["publish", "--access", "public"]).await;
        check(b, "npm", "publish-second", &r, true);
        let d = wait_packument(&reg, path, |d| !d["versions"]["1.1.0"].is_null()).await;
        assert_eq!(d["dist-tags"]["latest"], "1.1.0");
        // unpublish: refused; the version keeps serving.
        let r = npm_in(src.clone(), &["unpublish", &spec]).await;
        check(b, "npm", "unpublish-refused", &r, false);
        assert!(out(&r).contains("405"), "{}", out(&r));
        let r = npm_in(src.clone(), &["unpublish", name, "--force"]).await;
        check(b, "npm", "unpublish-force-refused", &r, false);
        assert!(out(&r).contains("405"), "{}", out(&r));
        let fresh = project(home, "npm", &url, None);
        let r = install(home, &fresh, "npm", &spec).await;
        check(b, "npm", "install-after-unpublish-refused", &r, true);
        reg.stop().await;
    }
}

/// Story 8.2 crit 5 and 6 with the pinned npm: `npm publish
/// --provenance-file` of the real `@sigstore/core` 4.0.2 tarball with its
/// Sigstore provenance (npm verifies the bundle before sending it, and
/// the registry verifies it again, bound to the trusted-publishing token
/// of `sigstore/sigstore-js`'s release job), then `npm audit signatures`
/// of an install reports the attestation verified. `npm publish
/// --provenance` itself signs only inside a CI provider (GitHub Actions),
/// so the bundle is the one that job made.
#[tokio::test(flavor = "multi_thread")]
async fn provenance_with_npm() {
    clients();
    for b in backends() {
        let sig = openseat_sigstore::testsigner::TestSigstore::new();
        let root = tempfile::NamedTempFile::new()
            .unwrap()
            .into_temp_path()
            .keep()
            .unwrap();
        std::fs::write(&root, common::attest::combined_root(&sig)).unwrap();
        let (reg, _scan) = npm::start(
            b,
            true,
            &format!("[attestations]\ntrusted_root = \"{}\"\n", root.display()),
        )
        .await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let tp =
            common::attest::github_token_for(&reg, &common::attest::sigstore_js_claims()).await;
        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        let url = registry_url(&reg, "js");
        let data = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../openseat-sigstore/tests/data");
        let publisher = project(home, "npm", &url, Some(&tp));
        let tgz = publisher.join("sigstore-core-4.0.2.tgz");
        std::fs::copy(data.join("sigstore-core-4.0.2.tgz"), &tgz).unwrap();
        let bundle = publisher.join("core.sigstore");
        std::fs::copy(data.join("sigstore-core-4.0.2.sigstore"), &bundle).unwrap();
        // Its `publishConfig` asks for `provenance` (signing, in CI only),
        // and npm's CLI refuses that beside `--provenance-file`; the
        // pinned npm's own publish library takes the file as `npm publish
        // --provenance-file` hands it on (it verifies the bundle against
        // the tarball first).
        let manifest = publisher.join("manifest.json");
        let pkg = registry_eco_npm::tarball::read(
            &registry_repo::types::ArchiveReader::from_bytes(std::fs::read(&tgz).unwrap()),
        )
        .unwrap()
        .manifest;
        std::fs::write(&manifest, Value::Object(pkg).to_string()).unwrap();
        let modules = clients().join("node_modules/npm/node_modules");
        let nerf = url.trim_start_matches("http:");
        let script = format!(
            "const {{ publish }} = require({lib:?});\n\
             const fs = require('fs');\n\
             const manifest = JSON.parse(fs.readFileSync({manifest:?}, 'utf8'));\n\
             delete manifest.publishConfig;\n\
             publish(manifest, fs.readFileSync({tgz:?}), {{\n\
               registry: {url:?}, access: 'public', provenanceFile: {bundle:?},\n\
               cache: {cache:?}, {auth:?}: {tp:?},\n\
             }}).then(() => console.log('published'), (e) => {{ console.error(e); process.exit(1); }});\n",
            lib = modules.join("libnpmpublish").display().to_string(),
            manifest = manifest.display().to_string(),
            tgz = tgz.display().to_string(),
            bundle = bundle.display().to_string(),
            cache = home.join("npm-cache").display().to_string(),
            auth = format!("{nerf}:_authToken"),
        );
        let js = publisher.join("publish.js");
        std::fs::write(&js, script).unwrap();
        let started = Instant::now();
        let o = tokio::task::spawn_blocking({
            let js = js.clone();
            let dir = publisher.clone();
            move || {
                Command::new("node")
                    .arg(js)
                    .current_dir(dir)
                    .env("NO_PROXY", "*")
                    .env_remove("HTTPS_PROXY")
                    .env_remove("https_proxy")
                    .env_remove("HTTP_PROXY")
                    .env_remove("http_proxy")
                    .output()
                    .unwrap()
            }
        })
        .await
        .unwrap();
        let r = Run {
            ok: o.status.success(),
            code: o.status.code(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            ms: started.elapsed().as_millis(),
        };
        check(b, "npm", "publish-provenance", &r, true);
        let path = "/default/js/@sigstore%2fcore";
        let d = wait_packument(&reg, path, |d| !d["versions"]["4.0.2"].is_null()).await;
        assert!(d["versions"]["4.0.2"]["dist"]["attestations"]["url"].is_string());
        let app = project(home, "npm", &url, None);
        let r = install(home, &app, "npm", "@sigstore/core@4.0.2").await;
        check(b, "npm", "install-attested", &r, true);
        let r = client_run(home, &app, "npm", vec!["audit".into(), "signatures".into()]).await;
        check(b, "npm", "audit-signatures", &r, true);
        assert!(
            out(&r).contains("1 package has a verified attestation"),
            "{}",
            out(&r)
        );
        reg.stop().await;
    }
}

// ---- E08 story 8.3: `npm audit` and UJ-4 with the pinned npm ----------

const AUDIT_DAY: &str = "2030-03-10";
const GHSA: &str = "GHSA-35jh-r3h4-6jhm";

/// `npm audit [--json] [args]` in `project`.
async fn npm_audit(
    home: &std::path::Path,
    project: &std::path::Path,
    json: bool,
    args: &[&str],
) -> Run {
    let mut a: Vec<String> = vec!["audit".into()];
    if json {
        a.push("--json".into());
    }
    a.extend(args.iter().map(|s| (*s).to_owned()));
    client_run(home, project, "npm", a).await
}

/// The advisory sources `npm audit --json` reports, by package.
fn audit_sources(
    r: &Run,
) -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
    let v: Value = serde_json::from_str(&r.stdout)
        .unwrap_or_else(|e| panic!("npm audit --json: {e}\n{}", out(r)));
    let mut found = std::collections::BTreeMap::new();
    for (name, vuln) in v["vulnerabilities"].as_object().into_iter().flatten() {
        for via in vuln["via"].as_array().into_iter().flatten() {
            if let Some(src) = via["source"].as_str() {
                found
                    .entry(name.clone())
                    .or_insert_with(std::collections::BTreeSet::new)
                    .insert(src.to_owned());
            }
        }
    }
    found
}

async fn create_virtual_npm(reg: &common::Reg, name: &str, members: &[&str]) {
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "virtual", "repo_type": "npm",
                    "config": { "members": members } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

/// Story 8.3 crit 1 and 2 with the pinned npm: a project holding lodash
/// 4.17.20 (an OSV `vuln`, flagged, installable) fails `npm audit`, which
/// names the advisory, through the hosted repository, the npm proxy, a
/// virtual and a closed dated view; 4.17.21 (clean) passes; a version the
/// registry has no OSV verdict for is never clean: a notice and a `low`
/// advisory (a warning at `--audit-level moderate`).
#[tokio::test(flavor = "multi_thread")]
async fn audit_with_npm() {
    clients();
    for b in backends() {
        let midnight = parse_utc_date(AUDIT_DAY).unwrap();
        let db = tempfile::tempdir().unwrap();
        common::osv::write_entry(db.path(), "lodash.json", &common::osv::lodash_advisory());
        let feed = common::osv::Feed::start().await;
        let (reg, clock) = common::osv::start(b, db.path(), &feed, midnight + 22 * HOUR, "").await;
        let up = FakeNpm::start().await;
        up.add(&Pkg::new("lodash", "4.17.20"));
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        npm::repo(&reg, "empty", "hosted", "public", json!({})).await;
        npm::proxy(&reg, "npmjs", &up, json!({})).await;
        create_virtual_npm(&reg, "all", &["js"]).await;
        npm::publish(&reg, "js", &Pkg::new("lodash", "4.17.20")).await;
        npm::publish(&reg, "js", &Pkg::new("lodash", "4.17.21")).await;
        clock.set(midnight + DAY_MS + HOUR);
        npm::publish(&reg, "js", &Pkg::new("later", "1.0.0")).await;
        reg.wait_closed(AUDIT_DAY).await;

        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        let dated = format!("js@{AUDIT_DAY}");
        for repo in ["js", "npmjs", "all", dated.as_str()] {
            let url = registry_url(&reg, repo);
            let p = project(home, "npm", &url, None);
            let r = install(home, &p, "npm", "lodash@4.17.20").await;
            check(b, "npm", &format!("audit-install-{repo}"), &r, true);
            if repo == "npmjs" {
                // npm may take the tarball from its cache (the same bytes
                // were installed from `js`), so the proxy's copy is
                // fetched and scanned by its prescan, in the background:
                // until that verdict is recorded the version is, rightly,
                // not scanned there (code review 8.3: a race seen under
                // load). Wait for the verdict, bounded.
                let ask = json!({ "lodash": ["4.17.20"] });
                let mut last = Value::Null;
                for _ in 0..2400 {
                    let r = common::osv::bulk(&reg, "/default/npmjs", None, &ask).await;
                    last = r.json();
                    if last["lodash"][0]["id"] == GHSA {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                assert_eq!(last["lodash"][0]["id"], GHSA, "the proxy's verdict: {last}");
            }
            // Flagged is installable; audit fails naming the advisory.
            let r = npm_audit(home, &p, false, &[]).await;
            check(b, "npm", &format!("audit-vulnerable-{repo}"), &r, false);
            let text = out(&r);
            assert!(
                text.contains("Command Injection in lodash")
                    && text.contains(&format!("https://osv.dev/vulnerability/{GHSA}"))
                    && text.contains("high"),
                "{repo}: {text}"
            );
            let r = npm_audit(home, &p, true, &[]).await;
            let found = audit_sources(&r);
            assert_eq!(
                found
                    .get("lodash")
                    .map(|s| s.iter().cloned().collect::<Vec<_>>()),
                Some(vec![GHSA.to_owned()]),
                "{repo}: {}",
                r.stdout
            );
            let v: Value = serde_json::from_str(&r.stdout).unwrap();
            assert_eq!(v["vulnerabilities"]["lodash"]["severity"], "high", "{repo}");
            if repo != "npmjs" {
                let p = project(home, "npm", &url, None);
                let r = install(home, &p, "npm", "lodash@4.17.21").await;
                check(b, "npm", &format!("audit-install-fixed-{repo}"), &r, true);
                let r = npm_audit(home, &p, false, &[]).await;
                check(b, "npm", &format!("audit-clean-{repo}"), &r, true);
                assert!(
                    out(&r).contains("found 0 vulnerabilities"),
                    "{repo}: {}",
                    out(&r)
                );
            }
        }
        // Crit 2: audited against a repository that has no verdict for
        // what the project holds: never clean. npm prints the notice and a
        // `low` advisory, failing at the default audit level; at
        // `--audit-level moderate` it stays a warning.
        let p = project(home, "npm", &registry_url(&reg, "js"), None);
        let r = install(home, &p, "npm", "lodash@4.17.21").await;
        check(b, "npm", "audit-install-for-unscanned", &r, true);
        let empty = registry_url(&reg, "empty");
        let r = npm_audit(home, &p, false, &["--registry", &empty]).await;
        check(b, "npm", "audit-unscanned-not-clean", &r, false);
        let text = out(&r);
        assert!(
            text.contains("Not scanned: no OSV verdict for lodash@4.17.21")
                && text
                    .contains("npm notice OpenSeat: 1 package version without an OSV verdict here"),
            "{text}"
        );
        let r = npm_audit(home, &p, true, &["--registry", &empty]).await;
        let v: Value = serde_json::from_str(&r.stdout).unwrap();
        assert_eq!(
            v["vulnerabilities"]["lodash"]["severity"], "low",
            "{}",
            r.stdout
        );
        assert_eq!(v["metadata"]["vulnerabilities"]["low"], 1, "{}", r.stdout);
        let r = npm_audit(
            home,
            &p,
            false,
            &["--registry", &empty, "--audit-level", "moderate"],
        )
        .await;
        check(b, "npm", "audit-unscanned-warns-at-moderate", &r, true);
        assert!(out(&r).contains("npm notice OpenSeat"), "{}", out(&r));
        reg.stop().await;
        up.stop();
    }
}

/// Code review 8.3 F188 with the pinned npm: a not-scanned marker covers
/// every version (`*`), so npm offers no fix for it (`fixAvailable:
/// false`), `npm audit` exits 1 at the default level and 0 at
/// `--audit-level moderate` with the notice, and nothing crashes. `npm
/// audit fix --force` never makes a change for a marker: with an exact
/// pin the lockfile stays byte-identical through `npm audit fix` and
/// `--force`; with a caret range `npm audit fix` re-resolves the flagged
/// package within its declared range, as npm does for every flagged
/// package whatever its advisory's range (arborist `#queueVulnDependents`,
/// npm-pick-manifest's non-strict `avoid`), and `--force` then moves it no
/// further (no semver-major jump).
#[tokio::test(flavor = "multi_thread")]
async fn unscanned_markers_steer_no_lockfile() {
    clients();
    for b in backends() {
        // The stub scans every tarball: published and listed, but no OSV
        // verdict, so every version is not scanned.
        let (reg, _scan) = npm::start(b, true, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        for v in ["1.0.0", "1.1.0", "2.0.0"] {
            npm::publish(&reg, "js", &Pkg::new("steady", v)).await;
        }
        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        let crashed = |r: &Run| {
            let text = out(r);
            text.contains("is not iterable") || text.contains("TypeError")
        };
        let locked = |p: &std::path::Path| {
            let lock: Value = serde_json::from_str(&lockfile(p, "npm")).unwrap();
            lock["packages"]["node_modules/steady"]["version"]
                .as_str()
                .unwrap_or("?")
                .to_owned()
        };
        let fix = |p: std::path::PathBuf, force: bool| async move {
            let mut args = vec!["fix"];
            if force {
                args.push("--force");
            }
            let r = npm_audit(home, &p, false, &args).await;
            assert!(!crashed(&r), "{args:?}: {}", out(&r));
            r
        };

        // An exact pin: the lockfile is byte-identical through both fixes.
        let exact = project(home, "npm", &registry_url(&reg, "js"), None);
        let args = [
            "install",
            "--no-audit",
            "--no-fund",
            "--save-exact",
            "steady@1.0.0",
        ];
        let r = client_run(home, &exact, "npm", args.map(String::from).to_vec()).await;
        check(b, "npm", "unscanned-install-exact", &r, true);
        let lock = lockfile(&exact, "npm");
        for force in [false, true] {
            let r = fix(exact.clone(), force).await;
            record(b, "npm", &format!("unscanned-fix-exact-{force}"), &r, true);
            assert_eq!(
                lockfile(&exact, "npm"),
                lock,
                "npm audit fix (force {force}) changed an exact pin: {}",
                out(&r)
            );
        }

        // A caret range.
        let p = project(home, "npm", &registry_url(&reg, "js"), None);
        let r = install(home, &p, "npm", "steady@1.0.0").await;
        check(b, "npm", "unscanned-install", &r, true);
        let manifest: Value =
            serde_json::from_str(&std::fs::read_to_string(p.join("package.json")).unwrap())
                .unwrap();
        assert_eq!(manifest["dependencies"]["steady"], "^1.0.0", "{manifest}");
        assert_eq!(locked(&p), "1.0.0");
        let r = npm_audit(home, &p, true, &[]).await;
        assert!(!crashed(&r), "{}", out(&r));
        let v: Value = serde_json::from_str(&r.stdout)
            .unwrap_or_else(|e| panic!("npm audit --json: {e}\n{}", out(&r)));
        let vuln = &v["vulnerabilities"]["steady"];
        assert_eq!(vuln["severity"], "low", "{}", r.stdout);
        assert_eq!(vuln["fixAvailable"], false, "{}", r.stdout);
        assert_eq!(vuln["via"][0]["range"], "*", "{}", r.stdout);
        let r = npm_audit(home, &p, false, &[]).await;
        check(b, "npm", "unscanned-audit-default-level", &r, false);
        assert_eq!(r.code, Some(1), "{}", out(&r));
        assert!(!crashed(&r), "{}", out(&r));
        assert!(out(&r).contains("npm notice OpenSeat"), "{}", out(&r));
        let r = npm_audit(home, &p, false, &["--audit-level", "moderate"]).await;
        check(b, "npm", "unscanned-audit-moderate", &r, true);
        assert_eq!(r.code, Some(0), "{}", out(&r));
        assert!(out(&r).contains("npm notice OpenSeat"), "{}", out(&r));
        // `npm audit fix`: within the declared range only (npm's own
        // re-resolution of a flagged package).
        let r = fix(p.clone(), false).await;
        record(b, "npm", "unscanned-fix-caret", &r, true);
        assert_eq!(locked(&p), "1.1.0", "{}", out(&r));
        // `--force`: no semver-major move for a marker.
        let lock = lockfile(&p, "npm");
        let r = fix(p.clone(), true).await;
        record(b, "npm", "unscanned-fix-caret-force", &r, true);
        assert_eq!(
            lockfile(&p, "npm"),
            lock,
            "npm audit fix --force moved a marker: {}",
            out(&r)
        );
        assert_eq!(locked(&p), "1.1.0");
        reg.stop().await;
    }
}

/// A personal token reading `resource` for a new user `login`.
async fn read_token(reg: &common::Reg, login: &str, resource: &str) -> (String, String) {
    let u = reg.post("/api/v1/users", json!({ "login": login })).await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.json());
    let id = u.json()["id"].as_str().unwrap().to_owned();
    let r = reg
        .post(
            &format!("/api/v1/users/{id}/roles"),
            json!({ "role": "reader", "resource": resource }),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.json());
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": login, "owner": id,
                    "grants": [{ "action": "read", "resource": resource }] }),
        )
        .await;
    assert!(t.status.is_success(), "{}", t.json());
    (id, t.json()["token"].as_str().unwrap().to_owned())
}

/// Story 8.3 crit 3 (UJ-4) with the pinned npm: `@acme/utils` 1.0.0 is
/// installed by two principals, through the hosted repository and a
/// virtual; the malicious-packages feed flags it; then `npm ci` of their
/// lockfiles (an empty cache) fails with npm's `E403` and the registry's
/// `artifact.quarantined` on the hosted and virtual paths, `npm install`
/// of it from the closed day fails the same way although the day's
/// packument still lists it, a fresh live install finds no such version,
/// and `npm audit` of an installed copy reports the malware (critical).
#[tokio::test(flavor = "multi_thread")]
async fn uj4_with_npm() {
    clients();
    for b in backends() {
        let midnight = parse_utc_date(AUDIT_DAY).unwrap();
        let db = tempfile::tempdir().unwrap();
        let feed = common::osv::Feed::start().await;
        let (reg, clock) = common::osv::start(b, db.path(), &feed, midnight + 22 * HOUR, "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        create_virtual_npm(&reg, "all", &["js"]).await;
        let id = npm::publish(&reg, "js", &Pkg::new("@acme/utils", "1.0.0")).await;
        clock.set(midnight + DAY_MS + HOUR);
        npm::publish(&reg, "js", &Pkg::new("later", "1.0.0")).await;
        reg.wait_closed(AUDIT_DAY).await;
        let (alice, alice_tok) = read_token(&reg, "alice", "default/js").await;
        let (bob, bob_tok) = read_token(&reg, "bob", "default/all").await;

        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        let installs = [("js", &alice_tok), ("all", &bob_tok)];
        let mut projects = Vec::new();
        for (repo, tok) in installs {
            // Each principal with a cache of its own (a shared one would
            // serve the second install without a download).
            let own = home.join(format!("home-{repo}"));
            std::fs::create_dir_all(&own).unwrap();
            let p = project(&own, "npm", &registry_url(&reg, repo), Some(tok));
            let r = install(&own, &p, "npm", "@acme/utils@1.0.0").await;
            check(b, "npm", &format!("uj4-install-{repo}"), &r, true);
            projects.push((repo, p));
        }
        let digest = reg.decision(&id).await["artifact"]["digest"]
            .as_str()
            .unwrap()
            .to_owned();
        feed.list(common::osv::malicious("MAL-2026-8301", "@acme/utils"));
        common::osv::refresh_feeds(&reg).await;
        let mut quarantined = false;
        for _ in 0..1600 {
            if reg.decision(&id).await["state"] == "quarantined" {
                quarantined = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            quarantined,
            "never quarantined: {}",
            reg.decision(&id).await
        );

        let refused = |r: &Run, what: &str| {
            let text = out(r);
            assert!(
                text.contains("E403") && text.contains("quarantined"),
                "{what}: {text}"
            );
        };
        for (repo, p) in &projects {
            // A cold cache: npm must fetch the tarball again.
            let cold = work.path().join(format!("cold-{repo}"));
            std::fs::create_dir_all(&cold).unwrap();
            std::fs::remove_dir_all(p.join("node_modules")).unwrap();
            let r = client_run(&cold, p, "npm", vec!["ci".into(), "--no-audit".into()]).await;
            check(b, "npm", &format!("uj4-ci-refused-{repo}"), &r, false);
            refused(&r, repo);
        }
        let dated = format!("js@{AUDIT_DAY}");
        let doc = npm::packument(
            &reg,
            &format!("/default/{dated}/@acme%2futils"),
            npm::NPM_ACCEPT,
        )
        .await;
        assert_eq!(doc.status, StatusCode::OK);
        assert!(npm::versions(&doc.json()).contains(&"1.0.0".to_owned()));
        let cold = work.path().join("cold-dated");
        std::fs::create_dir_all(&cold).unwrap();
        let p = project(&cold, "npm", &registry_url(&reg, &dated), None);
        let r = install(&cold, &p, "npm", "@acme/utils@1.0.0").await;
        check(b, "npm", "uj4-install-refused-dated", &r, false);
        refused(&r, "dated");
        let cold = work.path().join("cold-live");
        std::fs::create_dir_all(&cold).unwrap();
        let p = project(&cold, "npm", &registry_url(&reg, "js"), None);
        let r = install(&cold, &p, "npm", "@acme/utils@1.0.0").await;
        check(b, "npm", "uj4-install-live-unlisted", &r, false);
        // Code review 8.3 F176: npm's own "no such version" (the live
        // packument lists 1.0.0 no more), not some other failure.
        let text = out(&r);
        assert!(
            (text.contains("ETARGET") || text.contains("E404"))
                && !text.contains("E403")
                && !text.contains("E500"),
            "live: {text}"
        );
        // The downloaders, with times.
        let who = reg
            .wait_json_admin(&format!("/api/v1/downloads?digest={digest}"), |v| {
                v["items"].as_array().is_some_and(|i| i.len() >= 2)
            })
            .await;
        for user in [&alice, &bob] {
            assert!(
                who["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["principal"]["id"] == user.as_str()
                        && r["at"].is_string()
                        && r["client"].as_str().is_some_and(|c| c.contains("npm"))),
                "{user} in {who}"
            );
        }
        // An installed copy is reported: audit of alice's lockfile.
        let (_, p) = &projects[0];
        let r = npm_audit(home, p, true, &[]).await;
        record(b, "npm", "uj4-audit-reports-malware", &r, !r.ok);
        assert!(!r.ok, "{}", out(&r));
        let v: Value = serde_json::from_str(&r.stdout).unwrap();
        assert_eq!(
            v["vulnerabilities"]["@acme/utils"]["severity"], "critical",
            "{}",
            r.stdout
        );
        assert_eq!(
            audit_sources(&r).get("@acme/utils").cloned(),
            Some(["MAL-2026-8301".to_owned()].into_iter().collect())
        );
        reg.stop().await;
    }
}

/// Story 8.3 high-risk check: `npm audit --json` of a project of 300
/// dependencies reports exactly what a hand-written table of OSV's range
/// semantics says (code review 8.3 F173: independent of the adapter's own
/// matcher, which is checked against the same table). Ranges of every
/// shape (fixed, a window above or beside the version, `last_affected`,
/// open, exact versions, two windows), two advisories on some packages,
/// CVSS and severity words; every advisory package is installed at two
/// versions (the second through an npm alias), so npm itself evaluates
/// each `vulnerable_versions` against a version the registry was not
/// asked about by that advisory's verdict, and the severity npm reports
/// is checked.
#[tokio::test(flavor = "multi_thread")]
async fn audit_of_300_dependencies_matches_osv() {
    use std::collections::{BTreeMap, BTreeSet};
    clients();
    // The second version every advisory package is installed at too.
    const SECOND: &str = "1.1.5";
    let ranges = |events: Value| json!({ "ranges": [{ "type": "SEMVER", "events": events }] });
    // Each shape, and whether it affects 1.0.0 and SECOND (OSV's own
    // semantics, worked by hand).
    let shapes = [
        (
            ranges(json!([{ "introduced": "0" }, { "fixed": "2.0.0" }])),
            [true, true],
        ),
        (
            ranges(json!([{ "introduced": "1.1.0" }, { "fixed": "1.2.0" }])),
            [false, true],
        ),
        (json!({ "versions": ["1.0.0"] }), [true, false]),
        (
            ranges(json!([{ "introduced": "0" }, { "last_affected": "1.0.0" }])),
            [true, false],
        ),
        (json!({ "versions": ["0.9.0"] }), [false, false]),
        (ranges(json!([{ "introduced": "1.0.0" }])), [true, true]),
        (
            ranges(
                json!([{ "introduced": "0.5.0" }, { "fixed": "0.9.0" }, { "introduced": "1.0.0-rc.1" }, { "fixed": "1.0.1" }]),
            ),
            [true, false],
        ),
    ];
    // Each severity form and npm's severity for it.
    let severities = [
        (
            json!({ "database_specific": { "severity": "CRITICAL" } }),
            "critical",
        ),
        (
            json!({ "database_specific": { "severity": "MODERATE" } }),
            "moderate",
        ),
        (
            json!({ "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N" }] }),
            "moderate",
        ),
        (json!({}), "high"),
    ];
    let rank = |s: &str| {
        ["low", "moderate", "high", "critical"]
            .iter()
            .position(|x| *x == s)
    };
    for b in backends() {
        let db = tempfile::tempdir().unwrap();
        // name → (lockfile paths affected, advisory ids, severity).
        let mut expected: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, &str)> =
            BTreeMap::new();
        // (name, version) → the advisory ids OSV's data affects it with.
        let mut by_version: BTreeMap<(String, &str), BTreeSet<String>> = BTreeMap::new();
        let mut advised = Vec::new();
        let mut n = 0;
        for i in (0..300).step_by(4) {
            let name = format!("dep-{i:03}");
            advised.push(name.clone());
            let (shape, affects) = &shapes[(i / 4) % shapes.len()];
            let (extra, severity) = &severities[(i / 4) % severities.len()];
            let id = format!("GHSA-test-{i:03}");
            let rec = common::osv::record(
                &id,
                &name,
                &format!("Issue {i} in {name}"),
                shape.clone(),
                extra.clone(),
            );
            common::osv::write_entry(db.path(), &format!("{id}.json"), &rec);
            n += 1;
            let mut advisories = vec![(id, *affects, *severity)];
            if i % 40 == 0 {
                let id = format!("GHSA-second-{i:03}");
                let rec = common::osv::record(
                    &id,
                    &name,
                    "A second issue",
                    json!({ "versions": ["1.0.0"] }),
                    json!({}),
                );
                common::osv::write_entry(db.path(), &format!("{id}.json"), &rec);
                n += 1;
                advisories.push((id, [true, false], "high"));
            }
            for (id, affects, severity) in advisories {
                for (k, (path, version)) in [
                    (format!("node_modules/{name}"), "1.0.0"),
                    (format!("node_modules/{name}-b"), SECOND),
                ]
                .into_iter()
                .enumerate()
                {
                    if !affects[k] {
                        continue;
                    }
                    by_version
                        .entry((name.clone(), version))
                        .or_default()
                        .insert(id.clone());
                    let e = expected
                        .entry(name.clone())
                        .or_insert_with(|| (BTreeSet::new(), BTreeSet::new(), "low"));
                    e.0.insert(path);
                    e.1.insert(id.clone());
                    if rank(severity) > rank(e.2) {
                        e.2 = severity;
                    }
                }
            }
        }
        assert!(n > 75);
        // The adapter's own matcher agrees with the table.
        let osv = registry_adapter_osv::db::OsvDb::load(db.path()).unwrap();
        for name in &advised {
            for version in ["1.0.0", SECOND] {
                let ids: BTreeSet<String> = osv
                    .matches("npm", name, version)
                    .iter()
                    .map(|a| a.id.clone())
                    .collect();
                assert_eq!(
                    ids,
                    by_version
                        .get(&(name.clone(), version))
                        .cloned()
                        .unwrap_or_default(),
                    "{name}@{version}: the adapter's matcher against the table"
                );
            }
        }
        let feed = common::osv::Feed::start().await;
        let (reg, _clock) =
            common::osv::start(b, db.path(), &feed, registry_types::time::now_ms(), "").await;
        npm::repo(&reg, "js", "hosted", "public", json!({})).await;
        let mut pkgs: Vec<Pkg> = (0..300)
            .map(|i| Pkg::new(&format!("dep-{i:03}"), "1.0.0"))
            .collect();
        pkgs.extend(advised.iter().map(|name| Pkg::new(name, SECOND)));
        let mut ids = Vec::new();
        for p in &pkgs {
            let r = npm::upload(&reg, "js", &reg.token, p).await;
            assert_eq!(
                r.status,
                StatusCode::CREATED,
                "{}",
                String::from_utf8_lossy(&r.body)
            );
            ids.push(r.json()["decision_id"].as_str().unwrap().to_owned());
        }
        for id in &ids {
            reg.wait_state(id, "published").await;
        }
        for p in &pkgs {
            let v = p.version.clone();
            wait_packument(&reg, &format!("/default/js/{}", p.name), move |d| {
                d["versions"].get(&v).is_some()
            })
            .await;
        }
        let work = tempfile::tempdir().unwrap();
        let home = work.path();
        let p = project(home, "npm", &registry_url(&reg, "js"), None);
        let mut deps: serde_json::Map<String, Value> = (0..300)
            .map(|i| (format!("dep-{i:03}"), json!("1.0.0")))
            .collect();
        for name in &advised {
            deps.insert(format!("{name}-b"), json!(format!("npm:{name}@{SECOND}")));
        }
        std::fs::write(
            p.join("package.json"),
            json!({ "name": "app", "version": "1.0.0", "private": true, "dependencies": deps })
                .to_string(),
        )
        .unwrap();
        let r = client_run(
            home,
            &p,
            "npm",
            vec!["install".into(), "--no-audit".into(), "--no-fund".into()],
        )
        .await;
        check(b, "npm", "audit300-install", &r, true);
        let started = Instant::now();
        let r = npm_audit(home, &p, true, &[]).await;
        let took = started.elapsed();
        let v: Value = serde_json::from_str(&r.stdout)
            .unwrap_or_else(|e| panic!("npm audit --json: {e}\n{}", out(&r)));
        let mut found: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>, &str)> =
            BTreeMap::new();
        for (name, vuln) in v["vulnerabilities"].as_object().into_iter().flatten() {
            let nodes = vuln["nodes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            let sources = vuln["via"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|via| via["source"].as_str())
                .map(str::to_owned)
                .collect();
            let severity = ["low", "moderate", "high", "critical"]
                .into_iter()
                .find(|s| vuln["severity"] == *s)
                .unwrap_or("?");
            found.insert(name.clone(), (nodes, sources, severity));
        }
        record(b, "npm", "audit300-matches-osv", &r, found == expected);
        assert!(expected.len() > 30, "{expected:?}");
        assert!(
            expected.values().any(|e| e.0.len() == 2)
                && expected
                    .values()
                    .any(|e| { e.0.len() == 1 && e.0.iter().all(|p| p.ends_with("-b")) }),
            "both versions and the second alone are affected somewhere"
        );
        assert_eq!(found, expected, "npm audit vs the table ({n} advisories)");
        eprintln!("npm audit of 300 dependencies took {took:?} ({b:?})");
        reg.stop().await;
    }
}

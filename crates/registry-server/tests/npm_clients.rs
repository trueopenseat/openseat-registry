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
//! provenance (`--provenance-file`'s path, then `npm audit signatures`).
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

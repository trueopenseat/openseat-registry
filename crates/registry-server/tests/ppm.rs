//! Story 5.3 (E05 R5, R7, R8; UJ-7): PPM leavers switch one URL. On
//! SQLite and Postgres (`REGISTRY_TEST_POSTGRES_URL`), through HTTP:
//! Posit Package Manager–compatible paths serving a binary or the source
//! by `User-Agent`, live and dated; the demand record a fallback writes;
//! the system-requirements API; an admin's historical import filling
//! dates before a proxy's first observation; and the incremental splice
//! of the aggregate root. The real R clients run UJ-7 in `r_clients.rs`;
//! `ppm_replay` replays a recorded PPM session.

#![cfg(feature = "test-fixtures")]

mod common;

use common::cran_upstream::CranUpstream;
use common::{Backend, Reg, Resp, backends, config_text_timed, start_text_clocked};
use registry_eco_r::fixture::{binary_package, source_package};
use registry_store::{EventRepo, LifecycleRepo, SeedRepo};
use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

const SRC: &str = "application/vnd.openseat.cran.source";
const BIN_MT: &str = "application/vnd.openseat.cran.binary";
const DAY: &str = "2030-04-14";
const HOUR: i64 = 3_600_000;
const R45: &str = "R (4.5.1 x86_64-pc-linux-gnu x86_64 linux-gnu)";
const R44: &str = "R (4.4.2 x86_64-pc-linux-gnu x86_64 linux-gnu)";
const R43: &str = "R (4.3.3 x86_64-pc-linux-gnu x86_64 linux-gnu)";
const R45_ARM: &str = "R (4.5.1 aarch64-unknown-linux-gnu aarch64 linux-gnu)";

const FAST: &str = r#"
[proxy]
min_metadata_refresh = "1s"
min_sync = "1s"
[jobs]
poll_interval = "50ms"
backoff_base = "50ms"
backoff_max = "200ms"
# crit 1 builds through openseat-registry-runner while the suite's other
# tests load the same host; with 2 s a few late heartbeats (one every
# ttl/3) lost the build's lease on CI's Postgres job. No test here waits
# on a lease expiring, so a longer lease only removes that race (as
# build_farm.rs does for real engines, story 6.1).
lease_ttl = "15s"
[scheduler]
renew_every = "200ms"
tick = "300ms"
[first_fetch]
retry_after = "1s"
"#;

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

fn midnight() -> i64 {
    parse_utc_date(DAY).unwrap()
}

async fn start_at_day(b: Backend) -> (Reg, Arc<OffsetClock>) {
    start_at(b, midnight() + 22 * HOUR).await
}

/// A registry whose clock starts at `at`, with the OSV adapter required.
async fn start_at(b: Backend, at: i64) -> (Reg, Arc<OffsetClock>) {
    start_building(b, at, "").await
}

/// As [`start_at`], with `build` (a `[build]` section) appended.
async fn start_building(b: Backend, at: i64, build: &str) -> (Reg, Arc<OffsetClock>) {
    let clock = Arc::new(OffsetClock::at(at));
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("osv-db");
    osv_db(&db);
    let scanners = format!(
        "[scanners.osv]\nrequired = true\nmedia_types = [\"{SRC}\", \"{BIN_MT}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\n",
        db.display()
    );
    let text = config_text_timed(b, dir.path(), &scanners, FAST).await + build;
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

fn text(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

async fn publish(
    reg: &Reg,
    repo: &str,
    name: &str,
    version: &str,
    extra: &str,
) -> (String, Vec<u8>) {
    let bytes = source_package(name, version, extra);
    let r = reg
        .put(
            &format!("/default/{repo}/src/contrib/{name}_{version}.tar.gz"),
            bytes.clone(),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", text(&r));
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    reg.wait_state(&id, "published").await;
    (id, bytes)
}

/// A derived binary through the repository service, as E06's build will
/// publish it (no HTTP route uploads one), linked to its source decision.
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

fn stanzas(packages: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    registry_eco_r::dcf::parse(packages)
        .unwrap()
        .into_iter()
        .map(|p| (p["Package"].clone(), p))
        .collect()
}

fn refused(r: &Resp, status: StatusCode, code: &str) {
    assert_eq!(r.status, status, "{}", text(r));
    assert_eq!(r.header("x-openseat-error"), Some(code), "{}", text(r));
}

async fn ua_get(reg: &Reg, path: &str, ua: Option<&str>) -> Resp {
    match ua {
        Some(ua) => reg.get_with(path, &[("user-agent", ua)]).await,
        // reqwest sends no User-Agent unless asked.
        None => reg.get(path).await,
    }
}

/// The `binary.requested` events after `after`.
async fn demands(reg: &Reg, after: i64) -> Vec<Value> {
    reg.events(after)
        .await
        .into_iter()
        .filter(|e| e["type"] == "binary.requested")
        .collect()
}

/// Waits until `n` `binary.requested` events follow `after`.
async fn wait_demands(reg: &Reg, after: i64, n: usize) -> Vec<Value> {
    for _ in 0..400 {
        let d = demands(reg, after).await;
        if d.len() >= n {
            return d;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!(
        "{n} binary.requested events never came: {:?}",
        demands(reg, after).await
    );
}

/// Crit 1 (R5): `acmeutils` 1.2.0 with a binary for `ubuntu-24.04-x86_64`
/// and R 4.5 is served under `__linux__/noble/latest/`: R 4.5 on x86_64
/// gets the binary (`X-Package-Type: binary`), another R, another arch, no
/// R User-Agent get the source (`X-Package-Type: source`); the index is
/// the same for every caller and User-Agent; `__linux__/noble/<date>/`
/// serves that day's view with the same selection; canonical `bin/linux`
/// paths are unchanged; a quarantined source refuses its binary there too.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_binaries_arrive_by_user_agent_on_ppm_paths() {
    // E06 story 6.1 crit 7: the binary is built by openseat-registry-runner
    // from the published source (a real container build when
    // REGISTRY_TEST_CONTAINER_ENGINE names an engine), not a stand-in.
    let engine = common::build::TestEngine::from_env();
    for b in backends() {
        let (reg, clock) = start_building(
            b,
            midnight() + 22 * HOUR,
            &common::build::build_section(&["4.5"], ""),
        )
        .await;
        hosted(&reg, "internal-r").await;
        let r = create(&reg, "r", "virtual", json!({ "members": ["internal-r"] })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let (source_id, source) = publish(&reg, "internal-r", "acmeutils", "1.2.0", "").await;
        let token = common::build::worker_token(&reg, "runner-1").await;
        let work = tempfile::tempdir().unwrap();
        let runner = common::build::runner(
            &reg,
            &token,
            engine.engine(),
            &["4.5"],
            "runner-1",
            work.path(),
        );
        let canonical = common::build::bin_base("internal-r", "4.5");
        let end = runner.run_once("10s").await.unwrap();
        assert!(
            matches!(
                end,
                Some(registry_runner::JobEnd::Posted(
                    registry_runner::BuildStatusOrRetry::Built,
                    _
                ))
            ),
            "{end:?}"
        );
        common::build::wait_text(&reg, &format!("{canonical}/PACKAGES"), 60, |t| {
            t.contains("acmeutils")
        })
        .await;
        let bin = reg
            .get(&format!("{canonical}/acmeutils_1.2.0.tar.gz"))
            .await
            .body;
        let built = common::build::binaries(&reg, "internal-r", "acmeutils").await;
        assert_eq!(built.len(), 1, "{built:#?}");
        assert_eq!(built[0]["derived_from"], source_id.as_str());
        assert_eq!(built[0]["publish_basis"], "derived");
        reg.settle().await;
        for repo in ["r", "internal-r"] {
            let base = format!("/default/{repo}/__linux__/noble/latest/src/contrib");
            let index = reg
                .wait_text(&format!("{base}/PACKAGES"), |t| t.contains("acmeutils"))
                .await;
            let s = &stanzas(&index)["acmeutils"];
            assert_eq!(s["Version"], "1.2.0");
            assert!(
                !s.contains_key("MD5sum"),
                "PPM's index has no MD5sum: {s:?}"
            );
            // The same index for every User-Agent and every caller.
            for ua in [Some(R45), Some(R44), Some("curl/8.5.0"), None] {
                assert_eq!(
                    text(&ua_get(&reg, &format!("{base}/PACKAGES"), ua).await),
                    index
                );
            }
            assert_eq!(
                text(&reg.admin_get(&format!("{base}/PACKAGES")).await),
                index
            );
            let gz = reg.get(&format!("{base}/PACKAGES.gz")).await;
            assert_eq!(gz.status, StatusCode::OK);

            let file = format!("{base}/acmeutils_1.2.0.tar.gz");
            let got = ua_get(&reg, &file, Some(R45)).await;
            assert_eq!(got.status, StatusCode::OK, "{}", text(&got));
            assert_eq!(got.body, bin, "{repo}: R 4.5 on x86_64 gets the binary");
            assert_eq!(got.header("x-package-type"), Some("binary"));
            assert_eq!(got.header("x-package-binary-tag"), Some("4.5-noble"));
            assert_eq!(got.header("vary"), Some("User-Agent"));
            for ua in [Some(R44), Some(R45_ARM), Some("curl/8.5.0"), None] {
                let got = ua_get(&reg, &file, ua).await;
                assert_eq!(got.status, StatusCode::OK, "{ua:?}: {}", text(&got));
                assert_eq!(got.body, source, "{repo} {ua:?} gets the source");
                assert_eq!(got.header("x-package-type"), Some("source"), "{ua:?}");
                assert_eq!(got.header("x-package-binary-tag"), None);
            }
            // Another distro the table maps (jammy: no binary) and one it
            // does not.
            let jammy = format!(
                "/default/{repo}/__linux__/jammy/latest/src/contrib/acmeutils_1.2.0.tar.gz"
            );
            assert_eq!(ua_get(&reg, &jammy, Some(R45)).await.body, source);
            let r = reg
                .get(&format!(
                    "/default/{repo}/__linux__/bionic99/latest/src/contrib/PACKAGES"
                ))
                .await;
            refused(&r, StatusCode::NOT_FOUND, "request.not_found");
        }
        let file = "/default/internal-r/__linux__/noble/latest/src/contrib/acmeutils_1.2.0.tar.gz";
        // Review F2: every answer is keyed by User-Agent and kept out of
        // shared caches.
        for ua in [Some(R45), None] {
            let got = ua_get(&reg, file, ua).await;
            assert_eq!(got.header("vary"), Some("User-Agent"), "{ua:?}");
            assert_eq!(got.header("cache-control"), Some("private"), "{ua:?}");
        }
        // Review F13: a range resumes only the file its `If-Range` names.
        let src_etag = ua_get(&reg, file, None)
            .await
            .header("etag")
            .unwrap()
            .to_owned();
        let bin_etag = ua_get(&reg, file, Some(R45))
            .await
            .header("etag")
            .unwrap()
            .to_owned();
        assert_ne!(src_etag, bin_etag);
        let ranged = |cond: String| {
            let reg = &reg;
            async move {
                reg.get_with(
                    file,
                    &[
                        ("user-agent", R45),
                        ("range", "bytes=0-9"),
                        ("if-range", cond.as_str()),
                    ],
                )
                .await
            }
        };
        let whole = ranged(src_etag.clone()).await;
        assert_eq!(whole.status, StatusCode::OK, "another file is sent whole");
        assert_eq!(whole.body, bin);
        let part = ranged(bin_etag.clone()).await;
        assert_eq!(part.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(part.body, bin[..10]);
        // Review G3: PPM's binary repositories (pak reads them beside a
        // `__linux__` URL) are the canonical binary docs and files.
        let binrepo = "/default/r/latest/bin/linux/4.5-noble/contrib/4.5";
        let idx = reg
            .wait_text(&format!("{binrepo}/PACKAGES"), |t| t.contains("acmeutils"))
            .await;
        assert_eq!(stanzas(&idx)["acmeutils"]["Version"], "1.2.0");
        assert_eq!(
            reg.get(&format!("{binrepo}/PACKAGES.gz")).await.status,
            StatusCode::OK
        );
        assert_eq!(
            reg.get(&format!("{binrepo}/acmeutils_1.2.0.tar.gz"))
                .await
                .body,
            bin
        );
        for (path, code) in [
            // The two R minors of a path must agree.
            (
                "/default/r/latest/bin/linux/4.5-noble/contrib/4.4/PACKAGES",
                "request.not_found",
            ),
            // No binary for that R.
            (
                "/default/r/latest/bin/linux/4.4-noble/contrib/4.4/acmeutils_1.2.0.tar.gz",
                "artifact.not_found",
            ),
            // Review F1: an encoded separator is no route, never a path.
            (
                "/default/internal-r/bin/linux/ubuntu-24.04-x86_64/4.5%2F..%2F4.5/src/contrib/acmeutils_1.2.0.tar.gz",
                "request.not_found",
            ),
            (
                "/default/r/latest/bin/linux/4.5-noble/contrib/4.5/..%2Facmeutils_1.2.0.tar.gz",
                "request.not_found",
            ),
        ] {
            refused(&reg.get(path).await, StatusCode::NOT_FOUND, code);
        }
        // The canonical path stays the canonical form.
        let canon = "/default/internal-r/bin/linux/ubuntu-24.04-x86_64/4.5/src/contrib";
        assert_eq!(
            reg.get(&format!("{canon}/acmeutils_1.2.0.tar.gz"))
                .await
                .body,
            bin
        );
        assert!(text(&reg.get(&format!("{canon}/PACKAGES")).await).contains("MD5sum"));

        // The dated view, by `__linux__/noble/<date>/`.
        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;
        for repo in ["r", "internal-r"] {
            let base = format!("/default/{repo}/__linux__/noble/{DAY}/src/contrib");
            let index = reg
                .wait_text(&format!("{base}/PACKAGES"), |t| t.contains("acmeutils"))
                .await;
            assert!(!index.contains("MD5sum"));
            let file = format!("{base}/acmeutils_1.2.0.tar.gz");
            let got = ua_get(&reg, &file, Some(R45)).await;
            assert_eq!(got.body, bin, "{repo}: the day's binary");
            assert_eq!(got.header("x-package-type"), Some("binary"));
            let got = ua_get(&reg, &file, Some(R44)).await;
            assert_eq!(got.body, source);
            assert_eq!(got.header("x-package-type"), Some("source"));
        }
        // A view named twice is no route; dates are checked as `@date`'s.
        let r = reg
            .get(&format!(
                "/default/r@{DAY}/__linux__/noble/latest/src/contrib/PACKAGES"
            ))
            .await;
        refused(&r, StatusCode::NOT_FOUND, "request.not_found");
        let r = reg
            .get("/default/r/__linux__/noble/2030-13-01/src/contrib/PACKAGES")
            .await;
        refused(&r, StatusCode::BAD_REQUEST, "snapshot.invalid_date");
        let r = reg
            .get("/default/r/__linux__/noble/2020-01-01/src/contrib/PACKAGES")
            .await;
        refused(&r, StatusCode::NOT_FOUND, "snapshot.before_observation");
        // Review G13: a day not closed yet answers as `@<that day>` does.
        let today = "2030-04-15";
        let ppm = reg
            .get(&format!(
                "/default/r/__linux__/noble/{today}/src/contrib/PACKAGES"
            ))
            .await;
        let at = reg
            .get(&format!("/default/r@{today}/src/contrib/PACKAGES"))
            .await;
        refused(&ppm, at.status, "snapshot.not_closed");
        assert_eq!(at.header("x-openseat-error"), Some("snapshot.not_closed"));
        assert_eq!(ppm.body, at.body);

        // The binary inherits its source's quarantine: refused, never a
        // fallback to another file.
        let r = reg.transition(&source_id, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let file = "/default/r/__linux__/noble/latest/src/contrib/acmeutils_1.2.0.tar.gz";
        for ua in [Some(R45), None] {
            let got = ua_get(&reg, file, ua).await;
            refused(&got, StatusCode::FORBIDDEN, "artifact.quarantined");
            // Review F2: a refusal is keyed by User-Agent too.
            assert_eq!(got.header("vary"), Some("User-Agent"), "{ua:?}");
            assert_eq!(got.header("cache-control"), Some("private"), "{ua:?}");
        }
        reg.stop().await;
    }
}

/// Crit 2 (R5): a binary-capable request that falls back to the source
/// writes one `binary.requested` (package, version, target, R minor);
/// repeated fallbacks for the same key within a UTC day count once, a
/// new key or a new day counts again; a request that is not
/// binary-capable, a HEAD, and a served binary record nothing.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_a_fallback_is_a_demand_signal_once_a_day() {
    for b in backends() {
        let (reg, clock) = start_at_day(b).await;
        hosted(&reg, "internal-r").await;
        let (source_id, _) = publish(&reg, "internal-r", "acmeutils", "1.2.0", "").await;
        derived_binary(
            &reg,
            "internal-r",
            "acmeutils",
            "ubuntu-24.04-x86_64/4.5/acmeutils_1.2.0.tar.gz",
            binary_package("acmeutils", "1.2.0", "4.5.1"),
            &source_id,
        )
        .await;
        let file = "/default/internal-r/__linux__/noble/latest/src/contrib/acmeutils_1.2.0.tar.gz";
        let start = reg.last_seq().await;
        // Not binary-capable, a HEAD, a served binary: nothing.
        ua_get(&reg, file, None).await;
        ua_get(&reg, file, Some("curl/8.5.0")).await;
        ua_get(&reg, file, Some(R45)).await;
        let head = reg
            .send(
                reg.http
                    .head(format!("{}{file}", reg.base))
                    .header("user-agent", R44),
            )
            .await;
        assert_eq!(head.header("x-package-type"), Some("source"));
        // Twice the same key, then another.
        for _ in 0..2 {
            assert_eq!(
                ua_get(&reg, file, Some(R44)).await.header("x-package-type"),
                Some("source")
            );
        }
        let first = wait_demands(&reg, start, 1).await;
        ua_get(&reg, file, Some(R43)).await;
        let got = wait_demands(&reg, start, 2).await;
        let key = |e: &Value| {
            (
                e["payload"]["package"].as_str().unwrap().to_owned(),
                e["payload"]["version"].as_str().unwrap().to_owned(),
                e["payload"]["target"].as_str().unwrap().to_owned(),
                e["payload"]["r_minor"].as_str().unwrap().to_owned(),
            )
        };
        let want = |r: &str| {
            (
                "acmeutils".to_owned(),
                "1.2.0".to_owned(),
                "ubuntu-24.04-x86_64".to_owned(),
                r.to_owned(),
            )
        };
        assert_eq!(key(&first[0]), want("4.4"));
        assert_eq!(
            got.iter().map(key).collect::<Vec<_>>(),
            [want("4.4"), want("4.3")],
            "one record per key and day; nothing for the others"
        );
        assert_eq!(
            got[0]["payload"]["filename"],
            "ubuntu-24.04-x86_64/4.4/acmeutils_1.2.0.tar.gz"
        );
        assert_eq!(got[0]["subject"]["kind"], "package");
        // An arm64 client wants another target.
        ua_get(&reg, file, Some(R45_ARM)).await;
        let got = wait_demands(&reg, start, 3).await;
        assert_eq!(got[2]["payload"]["target"], "ubuntu-24.04-arm64");
        // The next UTC day counts again.
        clock.set(midnight() + DAY_MS + HOUR);
        ua_get(&reg, file, Some(R44)).await;
        let got = wait_demands(&reg, start, 4).await;
        assert_eq!(key(&got[3]), want("4.4"));
        // E06 reads them by cursor.
        let r = reg
            .admin_get(&format!(
                "/api/v1/events?after={start}&type=binary.requested"
            ))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(
            r.json()["items"].as_array().unwrap().len(),
            4,
            "{}",
            r.json()
        );
        // Review G6 and F42: a fallback through a virtual is one record,
        // made against the member that holds the source (E06 builds for
        // it), naming the public virtual the client asked through.
        let v = create(&reg, "r", "virtual", json!({ "members": ["internal-r"] })).await;
        assert_eq!(v.status, StatusCode::CREATED, "{}", v.json());
        let member_id = reg
            .admin_get("/api/v1/orgs/default/repos/internal-r")
            .await
            .json()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let r42 = "R (4.2.3 x86_64-pc-linux-gnu x86_64 linux-gnu)";
        let via = "/default/r/__linux__/noble/latest/src/contrib/acmeutils_1.2.0.tar.gz";
        for _ in 0..2 {
            assert_eq!(
                ua_get(&reg, via, Some(r42)).await.header("x-package-type"),
                Some("source")
            );
        }
        let got = wait_demands(&reg, start, 5).await;
        assert_eq!(got[4]["repo_id"], member_id.as_str(), "{}", got[4]);
        assert_eq!(got[4]["payload"]["requested_repo"], "r", "{}", got[4]);
        assert_eq!(got[4]["payload"]["r_minor"], "4.2");
        assert_eq!(
            got[4]["payload"]["filename"],
            "ubuntu-24.04-x86_64/4.2/acmeutils_1.2.0.tar.gz"
        );
        // The same key asked of the member directly is the same record.
        ua_get(
            &reg,
            "/default/internal-r/__linux__/noble/latest/src/contrib/acmeutils_1.2.0.tar.gz",
            Some(r42),
        )
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(demands(&reg, start).await.len(), 5, "no double count");
        // A private virtual is not named to the member's readers.
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "rp", "kind": "virtual", "repo_type": "cran",
                        "visibility": "private", "config": { "members": ["internal-r"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let r41 = "R (4.1.3 x86_64-pc-linux-gnu x86_64 linux-gnu)";
        let got = reg
            .send(
                reg.http
                    .get(format!(
                        "{}/default/rp/__linux__/noble/latest/src/contrib/acmeutils_1.2.0.tar.gz",
                        reg.base
                    ))
                    .bearer_auth(&reg.token)
                    .header("user-agent", r41),
            )
            .await;
        assert_eq!(got.header("x-package-type"), Some("source"));
        let got = wait_demands(&reg, start, 6).await;
        assert_eq!(got[5]["repo_id"], member_id.as_str(), "{}", got[5]);
        assert_eq!(got[5]["payload"]["r_minor"], "4.1");
        assert!(
            got[5]["payload"].get("requested_repo").is_none(),
            "{}",
            got[5]
        );
        reg.stop().await;
    }
}

/// Review F9: on a proxy, a missing binary is looked up upstream; when
/// the upstream is down, the stored source is still served (only a
/// refusal is final).
#[tokio::test(flavor = "multi_thread")]
async fn review_an_upstream_outage_still_serves_the_source() {
    for b in backends() {
        let (reg, _clock) = start_at_day(b).await;
        let up = CranUpstream::start().await;
        let source = up.add_package("oldpkg", "2.0", "");
        let r = create(
            &reg,
            "cran-proxy",
            "proxy",
            json!({ "upstream": { "url": up.url } }),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let file = "/default/cran-proxy/__linux__/noble/latest/src/contrib/oldpkg_2.0.tar.gz";
        reg.wait_text(file, |_| true).await;
        assert_eq!(reg.get(file).await.body, source);
        reg.settle().await;
        up.stop();
        // Past the refresh gap, a binary lookup reads the upstream again.
        tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
        let got = ua_get(&reg, file, Some(R44)).await;
        assert_eq!(got.status, StatusCode::OK, "{}", text(&got));
        assert_eq!(got.body, source);
        assert_eq!(got.header("x-package-type"), Some("source"));
        reg.stop().await;
    }
}

/// Review G7 (INV-7): a private repository's PPM paths and sysreqs API
/// answer the anonymous caller exactly as a repository that does not
/// exist; a reader gets them, kept out of shared caches.
#[tokio::test(flavor = "multi_thread")]
async fn review_private_ppm_paths_answer_the_uniform_401() {
    for b in backends() {
        let (reg, _clock) = start_at_day(b).await;
        let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
        assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "secret-r", "kind": "hosted", "repo_type": "cran",
                        "visibility": "private", "config": {} }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        publish(
            &reg,
            "secret-r",
            "xmltool",
            "1.0.0",
            "SystemRequirements: libxml2\n",
        )
        .await;
        reg.settle().await;
        for rest in [
            "__linux__/noble/latest/src/contrib/PACKAGES",
            "__linux__/noble/latest/src/contrib/xmltool_1.0.0.tar.gz",
            "__linux__/noble/2030-04-01/src/contrib/PACKAGES",
            "latest/bin/linux/4.5-noble/contrib/4.5/PACKAGES",
            "__api__/repos/1/sysreqs?pkgname=xmltool&distribution=ubuntu&release=24.04",
            "__api__/repos/1/sysreqs?pkgname=nosuch&distribution=ubuntu&release=24.04",
        ] {
            for ua in [Some(R45), None] {
                let private = ua_get(&reg, &format!("/default/secret-r/{rest}"), ua).await;
                let missing = ua_get(&reg, &format!("/default/no-such-repo/{rest}"), ua).await;
                assert_eq!(
                    private.status,
                    StatusCode::UNAUTHORIZED,
                    "{rest}: {}",
                    text(&private)
                );
                assert_eq!(private.status, missing.status, "{rest}");
                assert_eq!(
                    private.header("www-authenticate"),
                    missing.header("www-authenticate"),
                    "{rest}"
                );
                assert_eq!(private.body, missing.body, "{rest}");
            }
        }
        let r = reg
            .admin_get("/default/secret-r/__api__/repos/1/sysreqs?pkgname=xmltool&distribution=ubuntu&release=24.04")
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", text(&r));
        assert_eq!(r.header("cache-control"), Some("private, no-cache"));
        assert_eq!(
            r.json()["requirements"][0]["requirements"]["packages"],
            json!(["libxml2-dev"])
        );
        reg.stop().await;
    }
}

/// Crit 3 (R7): a package whose `SystemRequirements` names libxml2 gets,
/// for `ubuntu-24.04` and then `rhel-9`, that distribution's system
/// packages and the rules version, in PPM's GET shape; pak's POST shape
/// answers from a DESCRIPTION body; an unknown package answers like any
/// unknown path, an unknown distribution release is invalid.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_the_sysreqs_api_answers_per_target() {
    for b in backends() {
        let (reg, clock) = start_at_day(b).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "xmltool", "0.9.0", "").await;
        publish(
            &reg,
            "internal-r",
            "xmltool",
            "1.0.0",
            "SystemRequirements: libxml2: libxml2-dev (deb),\n    libxml2-devel (rpm)\n",
        )
        .await;
        let api = "/default/internal-r/__api__/repos/1/sysreqs";
        let rules = "r-hub/r-system-requirements@6d64c7d98305 (2026-12-01)";
        for (d, rel, pkg, script) in [
            (
                "ubuntu",
                "24.04",
                "libxml2-dev",
                "apt-get install -y libxml2-dev",
            ),
            ("rhel", "9", "libxml2-devel", "dnf install -y libxml2-devel"),
            (
                "redhat",
                "9",
                "libxml2-devel",
                "dnf install -y libxml2-devel",
            ),
        ] {
            let r = reg
                .get(&format!(
                    "{api}?all=false&pkgname=xmltool&version=1.0.0&distribution={d}&release={rel}"
                ))
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", text(&r));
            assert_eq!(r.header("content-type"), Some("application/json"));
            let j = r.json();
            assert_eq!(j["requirements"][0]["name"], "xmltool", "{j}");
            assert_eq!(
                j["requirements"][0]["requirements"]["packages"],
                json!([pkg])
            );
            assert_eq!(
                j["requirements"][0]["requirements"]["install_scripts"],
                json!([script])
            );
            assert_eq!(j["rules_version"], rules);
            assert_eq!(j["version"], "1.0.0");
        }
        // The newest version by default; an older one without any.
        let j = reg
            .get(&format!(
                "{api}?pkgname=xmltool&distribution=ubuntu&release=24.04"
            ))
            .await
            .json();
        assert_eq!(j["version"], "1.0.0");
        let j = reg
            .get(&format!(
                "{api}?pkgname=xmltool&version=0.9.0&distribution=ubuntu&release=24.04"
            ))
            .await
            .json();
        assert_eq!(j["requirements"], json!([]));
        assert_eq!(j["description_read"], true);
        // Unknown package or version: as any unknown path.
        for q in ["pkgname=nosuchpkg", "pkgname=xmltool&version=9.9.9"] {
            let r = reg
                .get(&format!("{api}?{q}&distribution=ubuntu&release=24.04"))
                .await;
            refused(&r, StatusCode::NOT_FOUND, "request.not_found");
        }
        let r = reg
            .get(&format!(
                "{api}?pkgname=xmltool&distribution=ubuntu&release=99.04"
            ))
            .await;
        refused(&r, StatusCode::BAD_REQUEST, "request.invalid");
        // pak (`R_PKG_SYSREQS2=false`): a DESCRIPTION body.
        let body = "Package: pkgdependssysreqs\nVersion: 1.0.0\nSystemRequirements: \n    libxml2\nNote: and thank you!\n";
        let r = reg
            .send(
                reg.http
                    .post(format!(
                        "{}{api}?distribution=ubuntu&release=24.04",
                        reg.base
                    ))
                    .header("content-type", "text/plain")
                    .body(body),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", text(&r));
        let j = r.json();
        assert_eq!(j["name"], "pkgdependssysreqs");
        assert_eq!(
            j["install_scripts"],
            json!(["apt-get install -y libxml2-dev"])
        );
        assert_eq!(j["rules_version"], rules);
        // Review F10: the field matched against every rule is bounded.
        let long = format!(
            "Package: big\nVersion: 1.0\nSystemRequirements: {}\n",
            "libxml2 ".repeat(3_000)
        );
        let r = reg
            .send(
                reg.http
                    .post(format!(
                        "{}{api}?distribution=ubuntu&release=24.04",
                        reg.base
                    ))
                    .body(long),
            )
            .await;
        refused(&r, StatusCode::BAD_REQUEST, "request.invalid");
        // Review F18: a rule that needs commands and no packages (chromium
        // on Ubuntu 24.04 adds a PPA) is an answer, not `[]`.
        publish(
            &reg,
            "internal-r",
            "webshot",
            "1.0.0",
            "SystemRequirements: chromium\n",
        )
        .await;
        let j = reg
            .get(&format!(
                "{api}?pkgname=webshot&distribution=ubuntu&release=24.04"
            ))
            .await
            .json();
        let steps = &j["requirements"][0]["requirements"];
        assert_eq!(j["requirements"][0]["name"], "webshot", "{j}");
        assert!(!steps["pre_install"].as_array().unwrap().is_empty(), "{j}");
        // Review G8: through a virtual, and a dated view's version.
        let v = create(&reg, "r", "virtual", json!({ "members": ["internal-r"] })).await;
        assert_eq!(v.status, StatusCode::CREATED, "{}", v.json());
        reg.settle().await;
        let q = "pkgname=xmltool&distribution=ubuntu&release=24.04";
        let j = reg
            .get(&format!("/default/r/__api__/repos/1/sysreqs?{q}"))
            .await
            .json();
        assert_eq!(j["version"], "1.0.0", "{j}");
        assert_eq!(
            j["requirements"][0]["requirements"]["packages"],
            json!(["libxml2-dev"])
        );
        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;
        publish(&reg, "internal-r", "xmltool", "2.0.0", "").await;
        reg.settle().await;
        let live = reg
            .get(&format!("/default/r/__api__/repos/1/sysreqs?{q}"))
            .await
            .json();
        assert_eq!(live["version"], "2.0.0", "{live}");
        assert_eq!(live["requirements"], json!([]));
        for path in [
            format!("/default/r@{DAY}/__api__/repos/1/sysreqs?{q}"),
            format!("/default/internal-r@{DAY}/__api__/repos/1/sysreqs?{q}"),
        ] {
            let j = reg.get(&path).await.json();
            assert_eq!(j["version"], "1.0.0", "{path}: {j}");
            assert_eq!(
                j["requirements"][0]["requirements"]["packages"],
                json!(["libxml2-dev"]),
                "{path}"
            );
        }
        reg.stop().await;
    }
}

/// The upstream of crit 4: `oldpkg` 1.0 (2030-03-01), 1.1 (2030-03-20),
/// 2.0 (current, 2030-04-10); `other` 0.1 (2030-02-01), 0.2 (current,
/// 2030-04-12).
async fn history_upstream() -> CranUpstream {
    let up = CranUpstream::start().await;
    for (name, version, at) in [
        ("oldpkg", "1.0", "2030-03-01 09:00"),
        ("oldpkg", "1.1", "2030-03-20 09:00"),
        ("oldpkg", "2.0", "2030-04-10 09:00"),
        ("other", "0.1", "2030-02-01 09:00"),
        ("other", "0.2", "2030-04-12 09:00"),
    ] {
        up.add_package(name, version, "");
        up.set_published(name, version, at);
    }
    up
}

async fn wait_seed(reg: &Reg, location: &str) -> Value {
    reg.wait_json_admin(location, |s| s["state"] == "done")
        .await
}

/// Waits until `path` lists `package` at `version`.
async fn wait_listed(reg: &Reg, path: &str, package: &str, version: &str) -> String {
    reg.wait_text(path, |t| {
        stanzas(t)
            .get(package)
            .is_some_and(|s| s["Version"] == version)
    })
    .await
}

/// Crit 4 (R8): `cran-proxy` first observed on D; D−30 answers
/// `snapshot.before_observation`. An admin imports the set current on
/// D−30 by a CRAN archive date (bare names), and separately an `renv.lock`
/// dated earlier: every imported file is staged, scanned and published
/// through the gate, `cran-proxy@<date>` lists the imported versions (and
/// days after it up to D), downloads serve them through the live gate, a
/// date before every import still answers `snapshot.before_observation`,
/// no request reaches an upstream snapshot service (or anything but the
/// proxy's own CRAN layout), and each import is an audited event.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_an_admin_fills_history_before_observation() {
    for b in backends() {
        let (reg, _clock) = start_at_day(b).await;
        let up = history_upstream().await;
        let r = create(
            &reg,
            "cran-proxy",
            "proxy",
            json!({ "upstream": { "url": up.url } }),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_text("/default/cran-proxy/src/contrib/PACKAGES", |t| {
            t.contains("oldpkg")
        })
        .await;
        let repo = reg
            .admin_get("/api/v1/orgs/default/repos/cran-proxy")
            .await
            .json();
        assert_eq!(repo["effective"]["observed_from"], DAY, "{repo}");
        let d30 = "2030-03-15";
        let r = reg
            .get(&format!("/default/cran-proxy@{d30}/src/contrib/PACKAGES"))
            .await;
        refused(&r, StatusCode::NOT_FOUND, "snapshot.before_observation");

        // Refusals: not before the first observation, not a proxy, no top.
        let seeds = "/api/v1/orgs/default/repos/cran-proxy/seeds";
        for (body, code) in [
            (
                json!({ "packages": [{ "name": "oldpkg" }], "as_of": DAY }),
                "request.invalid",
            ),
            (
                json!({ "packages": [{ "name": "oldpkg" }], "as_of": "2030-3-1" }),
                "request.invalid",
            ),
            (json!({ "top": 10, "as_of": d30 }), "request.invalid"),
            // Review F14: an import lists at least one package.
            (json!({ "packages": [], "as_of": d30 }), "request.invalid"),
        ] {
            let r = reg.post(seeds, body).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
            assert_eq!(r.json()["code"], code);
        }
        hosted(&reg, "internal-r").await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos/internal-r/seeds",
                json!({ "packages": [{ "name": "oldpkg" }], "as_of": d30 }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["code"], "repo.kind_mismatch");

        // A CRAN archive date: bare names take the version current then.
        let before = reg.last_seq().await;
        let r = reg
            .post(
                seeds,
                json!({ "packages": [{ "name": "oldpkg" }, { "name": "other" }], "as_of": d30 }),
            )
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
        assert_eq!(r.json()["as_of"], d30);
        let location = r
            .header("location")
            .unwrap()
            .trim_start_matches("/api/v1")
            .to_owned();
        let done = wait_seed(&reg, &format!("/api/v1{location}")).await;
        assert_eq!(done["unknown"], json!([]), "{done}");
        let path = format!("/default/cran-proxy@{d30}/src/contrib/PACKAGES");
        let index = wait_listed(&reg, &path, "other", "0.1").await;
        let index = if stanzas(&index).contains_key("oldpkg") {
            index
        } else {
            wait_listed(&reg, &path, "oldpkg", "1.0").await
        };
        let s = stanzas(&index);
        assert_eq!(s["oldpkg"]["Version"], "1.0", "{index}");
        assert_eq!(s["other"]["Version"], "0.1", "{index}");
        assert_eq!(s.len(), 2);
        // Through the full gate: staged by the seed, scanned, published.
        let events = reg.events(before).await;
        for (pkg, v) in [("oldpkg", "1.0"), ("other", "0.1")] {
            let files = reg.files("cran-proxy", pkg).await;
            let f = files
                .iter()
                .find(|f| f["artifact"]["version"] == v)
                .unwrap_or_else(|| panic!("{files:?}"));
            assert_eq!(f["state"], "published", "{f}");
            let digest = f["artifact"]["digest"].clone();
            let staged = events
                .iter()
                .find(|e| {
                    e["type"] == "artifact.staged" && e["package"] == pkg && e["digest"] == digest
                })
                .unwrap_or_else(|| panic!("{pkg} {v} was not staged"));
            assert_eq!(staged["payload"]["source"], "seed", "{staged}");
            for t in ["verdict.recorded", "decision.published"] {
                assert!(
                    events
                        .iter()
                        .any(|e| e["type"] == t && e["digest"] == digest),
                    "no {t} for the imported {pkg} {v}"
                );
            }
        }
        let started = events
            .iter()
            .find(|e| e["type"] == "snapshot.import_started")
            .expect("the import is an audited event");
        assert_eq!(started["payload"]["date"], d30);
        assert_eq!(started["subject"]["kind"], "snapshot_import");
        assert_eq!(
            started["principal"]["kind"], "bootstrap_admin",
            "the admin who imported: {started}"
        );
        // Later days before the first observation read the same import.
        let later = reg
            .get("/default/cran-proxy@2030-04-13/src/contrib/PACKAGES")
            .await;
        assert_eq!(later.status, StatusCode::OK, "{}", text(&later));
        assert_eq!(stanzas(&text(&later))["oldpkg"]["Version"], "1.0");
        // Downloads: the imported versions through the live gate, no other.
        let got = reg
            .get(&format!(
                "/default/cran-proxy@{d30}/src/contrib/oldpkg_1.0.tar.gz"
            ))
            .await;
        assert_eq!(got.status, StatusCode::OK, "{}", text(&got));
        assert_eq!(got.body, source_package("oldpkg", "1.0", ""));
        let r = reg
            .get(&format!(
                "/default/cran-proxy@{d30}/src/contrib/oldpkg_2.0.tar.gz"
            ))
            .await;
        refused(&r, StatusCode::NOT_FOUND, "artifact.not_found");
        let ppm = reg
            .get(&format!(
                "/default/cran-proxy/__linux__/noble/{d30}/src/contrib/PACKAGES"
            ))
            .await;
        assert_eq!(ppm.status, StatusCode::OK, "{}", text(&ppm));
        assert_eq!(stanzas(&text(&ppm))["oldpkg"]["Version"], "1.0");

        // An renv.lock, dated earlier, through the CLI.
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("renv.lock");
        std::fs::write(
            &lock,
            r#"{"R": {"Version": "4.3.3"}, "Packages": {
                 "other": {"Package": "other", "Version": "0.1", "Source": "Repository", "Repository": "CRAN"},
                 "oldpkg": {"Package": "oldpkg", "Version": "2.0", "Source": "Repository", "Repository": "CRAN"}}}"#,
        )
        .unwrap();
        let client = registry_cli::Client::new(&reg.base, Some(reg.token.clone()));
        let cmd = registry_cli::SeedCommand {
            org: "default".into(),
            repo: "cran-proxy".into(),
            from: "lockfile".into(),
            file: Some(lock),
            as_of: Some("2030-02-10".into()),
        };
        let out = tokio::task::spawn_blocking(move || registry_cli::run_seed(&client, &cmd))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out["state"], "done", "{out}");
        // Review F3: a pin published after the date (oldpkg 2.0, of
        // 2030-04-10) is not backdated into it.
        assert_eq!(out["unknown"], json!(["oldpkg==2.0"]), "{out}");
        let path = "/default/cran-proxy@2030-02-10/src/contrib/PACKAGES";
        let index = wait_listed(&reg, path, "other", "0.1").await;
        assert_eq!(stanzas(&index).len(), 1, "{index}");
        // Before both imports: before observation still.
        let r = reg
            .get("/default/cran-proxy@2030-02-09/src/contrib/PACKAGES")
            .await;
        refused(&r, StatusCode::NOT_FOUND, "snapshot.before_observation");
        // Between them: the earlier import.
        let mid = reg
            .get("/default/cran-proxy@2030-03-14/src/contrib/PACKAGES")
            .await;
        assert_eq!(stanzas(&text(&mid)).len(), 1, "{}", text(&mid));

        // Only the proxy's own CRAN layout was read, never a snapshot
        // service; and dated reads read nothing upstream.
        let paths = up.paths();
        assert!(
            paths.iter().all(|p| p.starts_with("/src/contrib/")),
            "{paths:?}"
        );
        let n = up.paths().len();
        for d in [d30, "2030-02-10", "2030-02-09", "2030-01-01"] {
            reg.get(&format!("/default/cran-proxy@{d}/src/contrib/PACKAGES"))
                .await;
            reg.get(&format!(
                "/default/cran-proxy@{d}/src/contrib/other_0.1.tar.gz"
            ))
            .await;
        }
        assert_eq!(up.paths().len(), n, "a dated read contacts no upstream");

        // Review G10: an imported file follows its live decision on every
        // dated path, and the import's index follows it.
        let f = reg
            .files("cran-proxy", "oldpkg")
            .await
            .into_iter()
            .find(|f| f["artifact"]["version"] == "1.0")
            .unwrap();
        let r = reg
            .transition(f["id"].as_str().unwrap(), "quarantine")
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        for path in [
            format!("/default/cran-proxy@{d30}/src/contrib/oldpkg_1.0.tar.gz"),
            format!("/default/cran-proxy/__linux__/noble/{d30}/src/contrib/oldpkg_1.0.tar.gz"),
        ] {
            refused(
                &ua_get(&reg, &path, Some(R45)).await,
                StatusCode::FORBIDDEN,
                "artifact.quarantined",
            );
        }
        reg.wait_text(
            &format!("/default/cran-proxy@{d30}/src/contrib/PACKAGES"),
            |t| !stanzas(t).contains_key("oldpkg") && stanzas(t).contains_key("other"),
        )
        .await;
        reg.stop().await;
        up.stop();
    }
}

/// An import that picks another version its proxy already holds changes
/// without an event: its next render has the same `seq` as the last, and
/// lists the version all the same.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_lists_a_version_picked_without_an_event() {
    for b in backends() {
        let (reg, _clock) = start_at_day(b).await;
        let up = history_upstream().await;
        let config = json!({ "upstream": { "url": up.url } });
        let r = create(&reg, "cran-proxy", "proxy", config).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", text(&r));
        let id = r.json()["id"].as_str().unwrap().parse().unwrap();
        // The first import fetches both; the second picks one of them.
        for (date, names) in [
            ("2030-03-10", &["oldpkg", "other"][..]),
            ("2030-03-15", &["oldpkg"]),
        ] {
            let packages: Vec<Value> = names.iter().map(|n| json!({ "name": n })).collect();
            let r = reg
                .post(
                    "/api/v1/orgs/default/repos/cran-proxy/seeds",
                    json!({ "packages": packages, "as_of": date }),
                )
                .await;
            assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
            let at = r.header("location").unwrap().trim_start_matches("/api/v1");
            wait_seed(&reg, &format!("/api/v1{at}")).await;
            let path = format!("/default/cran-proxy@{date}/src/contrib/PACKAGES");
            for n in names {
                let v = if *n == "other" { "0.1" } else { "1.0" };
                wait_listed(&reg, &path, n, v).await;
            }
        }
        reg.settle().await;
        let store = reg.state().store.clone();
        let import = store
            .snapshot_import_at(id, "2030-03-15")
            .await
            .unwrap()
            .unwrap();
        let seq = store.last_seq().await.unwrap();
        store
            .add_import_versions(import.id, &[("other".to_owned(), "0.1".to_owned())])
            .await
            .unwrap();
        let mut ob = registry_store::Outbox::new();
        ob.job(registry_store::kinds::import_render_job(id, import.id));
        store
            .write_outbox(ob, registry_types::time::now_ms())
            .await
            .unwrap();
        let path = "/default/cran-proxy@2030-03-15/src/contrib/PACKAGES";
        wait_listed(&reg, path, "other", "0.1").await;
        assert_eq!(store.last_seq().await.unwrap(), seq, "{b:?}: no event");
        up.stop();
        reg.stop().await;
    }
}

/// Review F4, F5 and G9: against CRAN's real layout (no `Published:` in
/// `PACKAGES`, the Archive listing an HTML table), a bare name resolves
/// from the archived versions' listing times while a newer archived
/// version shows the current one came later; when the current version
/// may already have been current, the date is unresolved (`unknown`),
/// never an older version picked silently.
#[tokio::test(flavor = "multi_thread")]
async fn review_an_archive_date_resolves_against_crans_layout() {
    for b in backends() {
        let (reg, _clock) = start_at_day(b).await;
        let up = history_upstream().await;
        // The current version's DESCRIPTION says when CRAN published it.
        up.add_package(
            "oldpkg",
            "2.0",
            "Date/Publication: 2030-04-10 09:00:00 UTC\n",
        );
        up.set_like_cran(true);
        let r = create(
            &reg,
            "cran-proxy",
            "proxy",
            json!({ "upstream": { "url": up.url } }),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_text("/default/cran-proxy/src/contrib/PACKAGES", |t| {
            t.contains("oldpkg")
        })
        .await;
        let seeds = "/api/v1/orgs/default/repos/cran-proxy/seeds";
        let import = |date: &'static str| {
            let reg = &reg;
            async move {
                let r = reg
                    .post(
                        seeds,
                        json!({ "packages": [{ "name": "oldpkg" }], "as_of": date }),
                    )
                    .await;
                assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
                let location = r.header("location").unwrap().to_owned();
                wait_seed(reg, &location).await
            }
        };
        // 1.1 (archived, 2030-03-20) came after 2030-03-15: 1.0 was current.
        let done = import("2030-03-15").await;
        assert_eq!(done["unknown"], json!([]), "{done}");
        let index = wait_listed(
            &reg,
            "/default/cran-proxy@2030-03-15/src/contrib/PACKAGES",
            "oldpkg",
            "1.0",
        )
        .await;
        assert_eq!(stanzas(&index).len(), 1);
        // On 2030-04-12 the current 2.0 (2030-04-10, untimed in the
        // index) may have been current: until its file is fetched, nothing
        // is picked.
        let done = import("2030-04-12").await;
        assert_eq!(done["unknown"], json!(["oldpkg"]), "{done}");
        // Review F35: once fetched, its `Date/Publication` dates it.
        let r = reg
            .post(seeds, json!({ "packages": [{ "name": "oldpkg" }] }))
            .await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.json());
        wait_seed(&reg, r.header("location").unwrap()).await;
        reg.wait_file_state("cran-proxy", "oldpkg", "2.0", "published")
            .await;
        let done = import("2030-04-12").await;
        assert_eq!(done["unknown"], json!([]), "{done}");
        let index = wait_listed(
            &reg,
            "/default/cran-proxy@2030-04-12/src/contrib/PACKAGES",
            "oldpkg",
            "2.0",
        )
        .await;
        assert_eq!(stanzas(&index).len(), 1);
        // And 1.1 was current on 2030-03-25, before 2.0's publication.
        let done = import("2030-03-25").await;
        assert_eq!(done["unknown"], json!([]), "{done}");
        wait_listed(
            &reg,
            "/default/cran-proxy@2030-03-25/src/contrib/PACKAGES",
            "oldpkg",
            "1.1",
        )
        .await;
        reg.stop().await;
        up.stop();
    }
}

/// Story 5.1 review F17, deferred to this story: a root render copies
/// unchanged parts from the previous `PACKAGES` and reads only the
/// changed ones, and the result is what a full assembly gives.
#[tokio::test(flavor = "multi_thread")]
async fn a_root_render_splices_only_changed_parts() {
    for b in backends() {
        let (reg, _clock) = start_at_day(b).await;
        hosted(&reg, "internal-r").await;
        let names: Vec<String> = (0..20).map(|i| format!("pkg{i:02}")).collect();
        for n in &names {
            publish(&reg, "internal-r", n, "1.0.0", "").await;
        }
        let path = "/default/internal-r/src/contrib/PACKAGES";
        reg.wait_text(path, |t| stanzas(t).len() == 20).await;
        reg.settle().await;
        let (read0, spliced0) = reg.state().repos.aggregate_parts();
        publish(&reg, "internal-r", "pkg05", "1.1.0", "").await;
        let index = reg
            .wait_text(path, |t| stanzas(t)["pkg05"]["Version"] == "1.1.0")
            .await;
        reg.settle().await;
        let (read1, spliced1) = reg.state().repos.aggregate_parts();
        // Two aggregates hold the package (PACKAGES and PPM's): a full
        // assembly would read 40 parts.
        assert!(read1 - read0 <= 8, "read {} parts", read1 - read0);
        assert!(spliced1 - spliced0 >= 38, "spliced {}", spliced1 - spliced0);
        let s = stanzas(&index);
        assert_eq!(s.len(), 20);
        for n in &names {
            let v = if n == "pkg05" { "1.1.0" } else { "1.0.0" };
            assert_eq!(s[n.as_str()]["Version"], v);
            assert_eq!(
                s[n.as_str()]["MD5sum"],
                common::cran_upstream::md5_hex(&source_package(n, v, ""))
            );
        }
        let ppm = text(
            &reg.get("/default/internal-r/__linux__/noble/latest/src/contrib/PACKAGES")
                .await,
        );
        assert_eq!(stanzas(&ppm).len(), 20);

        // Review G11: a removal shifts every later part; the gzip follows
        // the spliced body; a lost layout reads every part and assembles
        // the same bytes.
        let gunzip = |b: &[u8]| {
            use std::io::Read;
            let mut out = String::new();
            flate2::read::GzDecoder::new(b)
                .read_to_string(&mut out)
                .unwrap();
            out
        };
        let id = reg
            .files("internal-r", "pkg07")
            .await
            .into_iter()
            .next()
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let r = reg.transition(&id, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let after = reg.wait_text(path, |t| stanzas(t).len() == 19).await;
        reg.settle().await;
        let s = stanzas(&after);
        assert!(!s.contains_key("pkg07"));
        for n in names.iter().filter(|n| *n != "pkg07") {
            let v = if n == "pkg05" { "1.1.0" } else { "1.0.0" };
            assert_eq!(s[n.as_str()]["Version"], v, "{n} after the removal");
            assert_eq!(
                s[n.as_str()]["MD5sum"],
                common::cran_upstream::md5_hex(&source_package(n, v, ""))
            );
        }
        let after = text(&reg.get(path).await);
        assert_eq!(gunzip(&reg.get(&format!("{path}.gz")).await.body), after);
        let ppm_path = "/default/internal-r/__linux__/noble/latest/src/contrib/PACKAGES";
        let ppm = text(&reg.get(ppm_path).await);
        assert_eq!(stanzas(&ppm).len(), 19);
        assert_eq!(gunzip(&reg.get(&format!("{ppm_path}.gz")).await.body), ppm);
        // The layouts are lost: the next render reads every part.
        let mut db = common::writable_db(&reg).await;
        sqlx::query("DELETE FROM index_docs WHERE variant = 'layout'")
            .execute(&mut db)
            .await
            .unwrap();
        {
            use sqlx::Connection;
            db.close().await.unwrap();
        }
        let (read2, _) = reg.state().repos.aggregate_parts();
        publish(&reg, "internal-r", "pkg08", "1.1.0", "").await;
        let index = reg
            .wait_text(path, |t| stanzas(t)["pkg08"]["Version"] == "1.1.0")
            .await;
        reg.settle().await;
        let (read3, _) = reg.state().repos.aggregate_parts();
        assert!(read3 - read2 >= 38, "read {} parts", read3 - read2);
        let s = stanzas(&index);
        assert_eq!(s.len(), 19);
        assert_eq!(s["pkg08"]["Version"], "1.1.0");
        for n in names.iter().filter(|n| *n != "pkg07" && *n != "pkg08") {
            assert_eq!(s[n.as_str()], stanzas(&after)[n.as_str()], "{n}");
        }
        assert_eq!(gunzip(&reg.get(&format!("{path}.gz")).await.body), index);
        reg.stop().await;
    }
}

/// The story's high-risk check: PPM's answers to a recorded set of
/// requests (`tests/fixtures/ppm-session.json`: the User-Agents real R
/// 4.3.3 `install.packages`, with and without PPM's `HTTPUserAgent`
/// option, and pak 0.11.2 sent, captured against a local server, plus
/// other platforms' User-Agents; each with the package type and binary
/// tag PPM answered on 2026-12-21) are replayed against a Registry
/// holding the same packages with binaries for the targets PPM had:
/// every request gets the type (and tag) PPM gave, live and dated. Then
/// (review G1) decoy binaries for every target and R minor a recorded R
/// User-Agent names: the requests PPM answered with the source for want
/// of a binary get it, and those without an R User-Agent still get the
/// source.
#[tokio::test(flavor = "multi_thread")]
async fn ppm_replay_gives_the_package_type_ppm_gave() {
    let recorded: Value = serde_json::from_str(include_str!("fixtures/ppm-session.json")).unwrap();
    let requests = recorded["requests"].as_array().unwrap().clone();
    // (date or "latest", package, version, target dir, r minor) of every
    // binary PPM served.
    let target_of = |tag: &str| -> (String, String) {
        let (rminor, rest) = tag.split_once('-').unwrap();
        let (distro, arch) = match rest.strip_suffix("-arm64") {
            Some(d) => (d, "arm64"),
            None => (rest, "x86_64"),
        };
        let (_, target) = registry_eco_r::ppm::DISTROS
            .iter()
            .find(|(d, _)| *d == distro)
            .unwrap_or_else(|| panic!("distro {distro} is not in the table"));
        (format!("{target}-{arch}"), rminor.to_owned())
    };
    let parse = |path: &str| -> (String, String, String) {
        let parts: Vec<&str> = path.split('/').collect();
        let file = parts.last().unwrap().trim_end_matches(".tar.gz");
        let (pkg, version) = file.split_once('_').unwrap();
        (parts[2].to_owned(), pkg.to_owned(), version.to_owned())
    };
    let mut binaries = std::collections::BTreeSet::new();
    for r in &requests {
        if r["package_type"] == "binary" {
            let (snap, pkg, version) = parse(r["path"].as_str().unwrap());
            let (target, rminor) = target_of(r["binary_tag"].as_str().unwrap());
            binaries.insert((snap, pkg, version, target, rminor));
        }
    }
    let dated = "2024-01-02";
    for b in backends() {
        let (reg, clock) = start_at(b, parse_utc_date(dated).unwrap() + 22 * HOUR).await;
        hosted(&reg, "cran").await;
        let mut sources: BTreeMap<(String, String), String> = BTreeMap::new();
        for phase in [dated, "latest"] {
            if phase == "latest" {
                clock.set(parse_utc_date(dated).unwrap() + DAY_MS + HOUR);
                reg.wait_closed(dated).await;
            }
            for r in &requests {
                let (snap, pkg, version) = parse(r["path"].as_str().unwrap());
                if snap != phase || sources.contains_key(&(pkg.clone(), version.clone())) {
                    continue;
                }
                let (id, _) = publish(&reg, "cran", &pkg, &version, "").await;
                sources.insert((pkg, version), id);
            }
            for (snap, pkg, version, target, rminor) in &binaries {
                if snap != phase {
                    continue;
                }
                let source = &sources[&(pkg.clone(), version.clone())];
                derived_binary(
                    &reg,
                    "cran",
                    pkg,
                    &format!("{target}/{rminor}/{pkg}_{version}.tar.gz"),
                    binary_package(pkg, version, &format!("{rminor}.0")),
                    source,
                )
                .await;
            }
        }
        reg.settle().await;
        for r in &requests {
            let path = format!("/default/cran/{}", r["path"].as_str().unwrap());
            let ua = r["user_agent"].as_str().unwrap();
            let got = ua_get(&reg, &path, (!ua.is_empty()).then_some(ua)).await;
            assert_eq!(got.status, StatusCode::OK, "{r}: {}", text(&got));
            assert_eq!(
                got.header("x-package-type"),
                r["package_type"].as_str(),
                "{} {}: PPM gave {}",
                r["client"],
                r["path"],
                r["package_type"]
            );
            assert_eq!(
                got.header("x-package-binary-tag"),
                r["binary_tag"].as_str(),
                "{r}"
            );
        }
        // Review G1: decoys, so the answer is the User-Agent's, not the
        // files'.
        // An R on Linux User-Agent: (R minor, arch). R elsewhere gets the
        // source, as PPM answered (review F40).
        let r_of = |ua: &str| -> Option<(String, String)> {
            let rest = &ua[ua.find("R (")? + 3..];
            let mut w = rest.split(' ');
            let version = w.next()?;
            w.next()?;
            let arch = w.next()?;
            if !w.next()?.starts_with("linux") {
                return None;
            }
            let mut v = version.split('.');
            Some((format!("{}.{}", v.next()?, v.next()?), arch.to_owned()))
        };
        let latest: Vec<&Value> = requests
            .iter()
            .filter(|r| parse(r["path"].as_str().unwrap()).0 == "latest")
            .collect();
        let mut decoys = std::collections::BTreeSet::new();
        for r in &latest {
            let path = r["path"].as_str().unwrap();
            let (_, pkg, version) = parse(path);
            let Some((rminor, arch)) = r_of(r["user_agent"].as_str().unwrap()) else {
                continue;
            };
            let distro = path.split('/').nth(1).unwrap();
            let tag = if arch == "aarch64" { "-arm64" } else { "" };
            let (target, _) = target_of(&format!("{rminor}-{distro}{tag}"));
            if !binaries.contains(&(
                "latest".to_owned(),
                pkg.clone(),
                version.clone(),
                target.clone(),
                rminor.clone(),
            )) {
                decoys.insert((pkg, version, target, rminor));
            }
        }
        assert!(
            decoys.len() >= 2,
            "the replay names targets PPM had none for"
        );
        for (pkg, version, target, rminor) in &decoys {
            derived_binary(
                &reg,
                "cran",
                pkg,
                &format!("{target}/{rminor}/{pkg}_{version}.tar.gz"),
                binary_package(pkg, version, &format!("{rminor}.0")),
                &sources[&(pkg.clone(), version.clone())],
            )
            .await;
        }
        reg.settle().await;
        for r in &latest {
            let path = r["path"].as_str().unwrap();
            let ua = r["user_agent"].as_str().unwrap();
            let got = ua_get(
                &reg,
                &format!("/default/cran/{path}"),
                (!ua.is_empty()).then_some(ua),
            )
            .await;
            assert_eq!(got.status, StatusCode::OK, "{r}");
            match r_of(ua) {
                // No R on Linux User-Agent: the source, whatever binaries
                // exist.
                None => {
                    assert_eq!(got.header("x-package-type"), Some("source"), "{r}");
                }
                Some((rminor, arch)) => {
                    let distro = path.split('/').nth(1).unwrap();
                    let tag = if arch == "aarch64" { "-arm64" } else { "" };
                    assert_eq!(got.header("x-package-type"), Some("binary"), "{r}");
                    assert_eq!(
                        got.header("x-package-binary-tag"),
                        Some(format!("{rminor}-{distro}{tag}").as_str()),
                        "{r}"
                    );
                }
            }
        }
        // Review F43: the index renv read is PPM's shape: no MD5sum, and
        // no field PPM's stanzas lack.
        let idx = &recorded["index"];
        let ours = text(
            &ua_get(
                &reg,
                &format!("/default/cran/{}", idx["path"].as_str().unwrap()),
                idx["user_agent"].as_str(),
            )
            .await,
        );
        assert_eq!(ours.contains("MD5sum"), idx["md5sum"].as_bool().unwrap());
        let ours = stanzas(&ours);
        for (pkg, theirs) in idx["stanzas"].as_object().unwrap() {
            let s = &ours[pkg.as_str()];
            assert_eq!(s["Version"], theirs["version"].as_str().unwrap(), "{pkg}");
            let fields: Vec<&str> = theirs["fields"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| f.as_str().unwrap())
                .collect();
            for f in s.keys() {
                assert!(
                    fields.contains(&f.as_str()),
                    "{pkg}: {f} is not in PPM's {fields:?}"
                );
            }
        }
        // PPM serves PACKAGES.rds, which the Registry does not render: R
        // falls back to PACKAGES.gz (as renv did against it in UJ-7).
        let rds = &recorded["rds"];
        assert_eq!(rds["status"], 200);
        let got = ua_get(
            &reg,
            &format!("/default/cran/{}", rds["path"].as_str().unwrap()),
            rds["user_agent"].as_str(),
        )
        .await;
        assert_eq!(got.status, StatusCode::NOT_FOUND);
        reg.stop().await;
    }
}

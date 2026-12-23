//! E09 story 9.2 (R5, R6; AD-7, AD-12, AD-17): the General registry
//! proxied behind the gate, virtual Julia repositories and dated views,
//! over a fixture Pkg server laid out as `pkg.julialang.org` serves
//! General, on SQLite and (with `REGISTRY_TEST_POSTGRES_URL`) Postgres.
//! Crit 1: registry, package and artifact are each fetched, scanned and
//! served within the hold, a tarball whose tree differs from its registry
//! entry is never served, and a scan slower than the hold answers `503`
//! with `Retry-After` in plain text, the code in the status line. Crit 2:
//! an artifact the OSV malicious feed lists after a closed day is `403
//! artifact.quarantined` on the proxy, the virtual and the dated paths.
//! Crit 3: a virtual lists each member's registry, the later one without
//! the names and UUIDs the earlier one holds (code review 9.1 F151), and
//! resolves packages and artifacts (F156) to their member. Crit 4: a
//! dated view's registries are the day's. Pkg itself runs these in
//! `julia_clients.rs`; the sweep of expired tokens (F152) is in
//! `julia.rs`.

#![cfg(feature = "test-fixtures")]

mod common;

use common::julia::{self, CORE, Registry, UTILS, core, utils};
use common::julia_upstream::{DEP, EX, general};
use common::{Backend, Reg, backends};
use registry_eco_julia::fixture::*;
use registry_types::time::{OffsetClock, parse_utc_date};
use reqwest::StatusCode;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;

fn midnight() -> i64 {
    parse_utc_date(DAY).unwrap()
}

/// A registry over `scanners`, its clock at `at` (ms).
async fn start(b: Backend, scanners: &str, at: i64) -> (Reg, Arc<OffsetClock>) {
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text_timed(
        b,
        dir.path(),
        scanners,
        &format!("{}\n[first_fetch]\nretry_after = \"1s\"\n", common::TIMINGS),
    )
    .await;
    let clock = Arc::new(OffsetClock::at(at));
    let reg = common::start_text_clocked(
        b,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    (reg, clock)
}

fn registry_toml(r: &Registry) -> toml::Table {
    r.files["Registry.toml"].parse().unwrap()
}

/// GETs `path` until it answers other than `503` (a first fetch held past
/// a short hold), at most 60 s.
async fn get_settled(reg: &Reg, path: &str) -> common::Resp {
    for _ in 0..120 {
        let r = reg.get(path).await;
        if r.status != StatusCode::SERVICE_UNAVAILABLE {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("{path} stayed 503");
}

/// Crit 1: the proxy's registry is General's as observed (its UUID and
/// name, every version with its data, no git URL); a package and an
/// artifact are each fetched once, scanned and served within the hold; a
/// tarball whose tree is not the one its registry names is never served;
/// a hosted repository has no artifacts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crit1_registry_packages_and_artifacts_are_gated_within_the_hold() {
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::repo(&reg, "internal-jl", "public").await;

        // A never-synced proxy holds its first registry read for the sync.
        let regs = julia::registries_at(&reg, "/default/general-proxy", &reg.token)
            .await
            .expect("the first read is served after the first sync");
        assert_eq!(regs.len(), 1);
        let r = &regs[0];
        assert_eq!(r.uuid, GENERAL_UUID, "{b:?}");
        let rt = registry_toml(r);
        assert_eq!(rt["name"].as_str(), Some("General"));
        assert!(!rt.contains_key("repo"), "{rt:?}");
        assert!(!r.files["E/Example/Package.toml"].contains("repo"));
        assert_eq!(
            r.tree_of("Example", "0.2.0").as_deref(),
            Some(g.tree("Example", "0.2.0"))
        );
        assert!(r.lists("Example", "0.3.0+0"));
        assert!(r.files["E/Example/Versions.toml"].contains("yanked = true"));
        let deps: toml::Table = r.files["E/Example/Deps.toml"].parse().unwrap();
        assert_eq!(deps["0.2.0"]["Dep"].as_str(), Some(DEP), "{deps:?}");
        // Read again within its metadata refresh: no upstream read.
        let synced = g.up.hits("/registries");
        assert!(synced >= 1);
        julia::registries_at(&reg, "/default/general-proxy", &reg.token).await;
        assert_eq!(g.up.hits("/registries"), synced);

        // A package: fetched, scanned, published, served — once.
        let path = format!(
            "/default/general-proxy/package/{EX}/{}",
            g.tree("Example", "0.2.0")
        );
        let started = std::time::Instant::now();
        let got = reg.get(&path).await;
        assert_eq!(
            got.status,
            StatusCode::OK,
            "{b:?}: {}",
            String::from_utf8_lossy(&got.body)
        );
        assert!(started.elapsed() < Duration::from_secs(30));
        assert_eq!(tree_hash_of(&got.body), g.tree("Example", "0.2.0"));
        assert_eq!(reg.get(&path).await.status, StatusCode::OK);
        let upstream_path = format!("/package/{EX}/{}", g.tree("Example", "0.2.0"));
        assert_eq!(g.up.hits(&upstream_path), 1);
        let d = reg
            .wait_file_state("general-proxy", "Example", "0.2.0", "published")
            .await;
        let d = reg.decision(d["id"].as_str().unwrap()).await;
        assert!(
            !d["verdicts"].as_array().unwrap().is_empty(),
            "scanned: {d}"
        );
        // Its stored facts keep what General says of it: the registry,
        // re-rendered after the fetch, still lists its deps.
        reg.settle().await;
        let r = julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        let deps: toml::Table = r[0].files["E/Example/Deps.toml"].parse().unwrap();
        assert_eq!(deps["0.2.0"]["Dep"].as_str(), Some(DEP));

        // An artifact, by its tree hash alone.
        let apath = format!("/default/general-proxy/artifact/{}", g.artifact);
        let got = reg.get(&apath).await;
        assert_eq!(
            got.status,
            StatusCode::OK,
            "{b:?}: {}",
            String::from_utf8_lossy(&got.body)
        );
        assert_eq!(got.body, g.artifact_bytes);
        assert_eq!(reg.get(&apath).await.status, StatusCode::OK);
        // A HEAD to learn the upstream has it (code review 9.2 F345),
        // then the one fetch.
        assert_eq!(g.up.hits(&format!("HEAD /artifact/{}", g.artifact)), 1);
        assert_eq!(g.up.hits(&format!("/artifact/{}", g.artifact)), 1);
        let pkg = registry_eco_julia::name::artifact_package(&g.artifact);
        reg.wait_file_state("general-proxy", &pkg, &g.artifact, "published")
            .await;
        // Not a package of any registry.
        assert!(!r[0].files.keys().any(|k| k.contains("artifact")));

        // Bytes whose tree is not the registry's: never served.
        g.up.swap(
            g.tree("Dep", "0.1.0"),
            Pkg::new("Dep", DEP, "0.1.0").payload("evil").tarball(),
        );
        let bad = get_settled(
            &reg,
            &format!(
                "/default/general-proxy/package/{DEP}/{}",
                g.tree("Dep", "0.1.0")
            ),
        )
        .await;
        assert_ne!(bad.status, StatusCode::OK, "{b:?}");
        assert!(bad.status.is_server_error(), "{}", bad.status);
        assert!(reg.files("general-proxy", "Dep").await.is_empty());
        // The fetch failed on the tree hash, not on anything else (code
        // review 9.2 F357).
        let fetches = reg.jobs("proxy.fetch").await;
        assert!(
            fetches.iter().any(|j| {
                j["payload"]["package"] == "Dep"
                    && j["last_error"]
                        .as_str()
                        .is_some_and(|e| e == "proxy.upstream_digest_mismatch")
            }),
            "{b:?}: {fetches:?}"
        );
        // An artifact the upstream does not have; a hosted repository's.
        let unknown = "0123456789abcdef0123456789abcdef01234567";
        let hosted = reg
            .get(&format!("/default/internal-jl/artifact/{}", g.artifact))
            .await;
        let unknown_path = reg.get("/default/internal-jl/no/such/path").await;
        assert_eq!(hosted.status, StatusCode::NOT_FOUND);
        assert_eq!(hosted.body, unknown_path.body, "as an unknown path");
        let none = get_settled(&reg, &format!("/default/general-proxy/artifact/{unknown}")).await;
        assert_eq!(none.status, StatusCode::NOT_FOUND, "{b:?}");
        assert_eq!(none.body, unknown_path.body, "as an unknown path");
        // Code review 9.2 F345: a hash anyone can make up records nothing
        // and queues no fetch until the upstream has its file.
        let again = reg
            .get(&format!("/default/general-proxy/artifact/{unknown}"))
            .await;
        assert_eq!(again.status, StatusCode::NOT_FOUND);
        {
            use registry_store::UpstreamRepo;
            let repo = repository(&reg, "general-proxy").await;
            let rows = reg
                .state()
                .store
                .upstream_files(
                    repo.id,
                    &registry_eco_julia::name::artifact_package(unknown),
                )
                .await
                .unwrap();
            assert!(rows.is_empty(), "{b:?}: {rows:?}");
        }
        assert!(
            !reg.jobs("proxy.fetch")
                .await
                .iter()
                .any(|j| j["payload"]["version"] == unknown),
            "{b:?}: no fetch of an artifact the upstream lacks"
        );
        reg.stop().await;
        g.up.stop();
    }
}

/// Crit 1: a scan slower than the hold answers `503` with `Retry-After`,
/// a plain-text body naming the code and the code as the reason phrase
/// (what Pkg prints); the retry after the scan is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crit1_a_slower_scan_answers_503_with_retry_after() {
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let client = Arc::new(registry_worker_kit::HttpLeaseClient::new(
            &reg.base, &reg.token,
        ));
        let adapter = registry_testkit::StubAdapter::new(client, "stub", "1", "slow").scripted(
            registry_testkit::Script {
                delay: Some(Duration::from_secs(4)),
                ..Default::default()
            },
        );
        let (_stop, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(adapter.run(rx));
        julia::proxy(
            &reg,
            "general-proxy",
            &g.up.url,
            json!({ "first_fetch": { "hold": "1s" } }),
        )
        .await;
        julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        let path = format!(
            "/default/general-proxy/package/{EX}/{}",
            g.tree("Example", "0.2.0")
        );
        let started = std::time::Instant::now();
        let r = reg.get(&path).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{b:?}");
        assert!(started.elapsed() >= Duration::from_millis(900));
        assert_eq!(r.header("retry-after"), Some("1"));
        assert!(r.header("content-type").unwrap().starts_with("text/plain"));
        let body = String::from_utf8(r.body.clone()).unwrap();
        assert!(body.starts_with("proxy.first_fetch_pending: "), "{body}");
        // The package path's status line too (code review 9.2 F360).
        assert_eq!(
            julia::status_line(&reg, &path).await,
            "HTTP/1.1 503 proxy.first_fetch_pending",
            "{b:?}"
        );
        let line = julia::status_line(
            &reg,
            &format!("/default/general-proxy/artifact/{}", g.artifact),
        )
        .await;
        assert_eq!(line, "HTTP/1.1 503 proxy.first_fetch_pending", "{b:?}");
        // Served once the scan is done.
        let r = get_settled(&reg, &path).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(started.elapsed() < Duration::from_secs(30));
        reg.stop().await;
        g.up.stop();
    }
}

/// The malicious-packages feed (OSV), served here.
struct Feed {
    url: String,
    body: Arc<Mutex<Vec<u8>>>,
}

fn mal_entry(id: &str, name: &str, version: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "id": id,
        "summary": format!("Malicious code in {name}"),
        "affected": [{ "package": { "ecosystem": "Julia", "name": name }, "versions": [version] }]
    }))
    .unwrap()
}

impl Feed {
    async fn start() -> Feed {
        use axum::routing::get;
        let body = Arc::new(Mutex::new(mal_entry(
            "MAL-2030-0001",
            "nothing-here",
            "1.0.0",
        )));
        let served = body.clone();
        let app = axum::Router::new().route(
            "/mal.json",
            get(move || {
                let b = served.lock().unwrap().clone();
                async move { b }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mal.json", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Feed { url, body }
    }
}

async fn refresh_feeds(reg: &Reg) {
    let adapters = reg.state().embedded_osv.lock().unwrap().clone();
    assert!(!adapters.is_empty(), "an embedded OSV adapter runs");
    for a in adapters {
        tokio::task::spawn_blocking(move || a.refresh())
            .await
            .unwrap()
            .unwrap();
    }
}

/// Crit 2 (and F156): an artifact fetched and published through the
/// virtual before a closed day, then listed by the malicious feed, is
/// `403 artifact.quarantined` on the proxy, the virtual and both dated
/// paths, in plain text with the code as the reason phrase.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crit2_a_quarantined_artifact_is_refused_on_every_path() {
    for b in backends() {
        let g = general().await;
        let feed = Feed::start().await;
        let db = tempfile::tempdir().unwrap();
        let scanners = format!(
            "[scanners.osv]\nrequired = true\nmedia_types = [\"{}\"]\negress = \"metadata\"\nembedded = true\n[scanners.osv.settings]\ndb_dir = \"{}\"\nfeeds = [\"{}\"]\nrefresh = \"6h\"\n[scanners.osv.settings.ecosystems]\njulia = \"Julia\"\n",
            julia::TARBALL,
            db.path().display(),
            feed.url
        );
        let (reg, clock) = start(b, &scanners, midnight() + 22 * HOUR).await;
        julia::repo(&reg, "internal-jl", "public").await;
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::virtual_of(&reg, "julia", &["internal-jl", "general-proxy"]).await;
        julia::wait_registries(&reg, "/default/julia", |r| r.len() == 2).await;
        // Through the virtual, from its proxy member (F156).
        let via_virtual = format!("/default/julia/artifact/{}", g.artifact);
        let r = reg.get(&via_virtual).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{b:?}: {}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(r.body, g.artifact_bytes);
        let pkg = registry_eco_julia::name::artifact_package(&g.artifact);
        let d = reg
            .wait_file_state("general-proxy", &pkg, &g.artifact, "published")
            .await;
        let id = d["id"].as_str().unwrap().to_owned();

        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;
        let paths = [
            format!("/default/general-proxy/artifact/{}", g.artifact),
            via_virtual.clone(),
            format!("/default/general-proxy@{DAY}/artifact/{}", g.artifact),
            format!("/default/julia@{DAY}/artifact/{}", g.artifact),
        ];
        for p in &paths {
            assert_eq!(reg.get(p).await.status, StatusCode::OK, "{b:?}: {p} before");
        }

        *feed.body.lock().unwrap() = mal_entry("MAL-2030-0002", &pkg, &g.artifact);
        refresh_feeds(&reg).await;
        for _ in 0..1200 {
            if reg.decision(&id).await["state"] == "quarantined" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(reg.decision(&id).await["state"], "quarantined", "{b:?}");
        for p in &paths {
            let r = reg.get(p).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{b:?}: {p}");
            assert!(r.header("content-type").unwrap().starts_with("text/plain"));
            let body = String::from_utf8(r.body.clone()).unwrap();
            assert!(body.starts_with("artifact.quarantined: "), "{p}: {body}");
            assert_eq!(
                julia::status_line(&reg, p).await,
                "HTTP/1.1 403 artifact.quarantined",
                "{p}"
            );
        }
        reg.stop().await;
        g.up.stop();
    }
}

/// Crit 3 (AD-12; code review 9.1 F151, F156): a virtual over a hosted
/// and a proxy member lists both registries, the hosted one first; the
/// proxy's leaves out a package named like a hosted one, one under a UUID
/// a hosted package has and one under the UUID of a hosted package whose
/// only file is quarantined, which the proxy's own path still lists;
/// downloads resolve to the member holding the package.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crit3_a_virtual_lists_each_members_registry_shadowed() {
    for b in backends() {
        let g = general().await;
        const HIDDEN: &str = "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d";
        // General packages that would stand in for hosted ones.
        g.up.add(&Pkg::new(
            "AcmeUtils",
            "8b9c0d1e-2f3a-4b4c-9d5e-6f7a8b9c0d1e",
            "9.0.0",
        ));
        g.up.add(&Pkg::new("Impostor", CORE, "9.0.0"));
        g.up.add(&Pkg::new("Ghost", HIDDEN, "9.0.0"));
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        julia::publish(&reg, "internal-jl", &utils("0.3.0")).await;
        let hidden =
            julia::publish(&reg, "internal-jl", &Pkg::new("Hidden", HIDDEN, "1.0.0")).await;
        let q = reg.transition(&hidden, "quarantine").await;
        assert!(q.status.is_success(), "{}", q.json());
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::virtual_of(&reg, "julia", &["internal-jl", "general-proxy"]).await;

        let hosted_uuid = julia::wait_registry(&reg, "internal-jl", &reg.token, |r| {
            r.lists("AcmeUtils", "0.3.0") && !r.files.keys().any(|k| k.contains("Hidden"))
        })
        .await
        .uuid;
        let regs = julia::wait_registries(&reg, "/default/julia", |r| {
            r.len() == 2
                && r[0].lists("AcmeUtils", "0.3.0")
                && !r[0].files.keys().any(|k| k.contains("Hidden"))
                && r[1].lists("Example", "0.2.0")
        })
        .await;
        assert_eq!(
            regs[0].uuid, hosted_uuid,
            "{b:?}: the hosted registry first"
        );
        assert_eq!(regs[1].uuid, GENERAL_UUID);
        let general = &regs[1];
        for shadowed in ["A/AcmeUtils", "I/Impostor", "G/Ghost"] {
            assert!(
                !general
                    .files
                    .contains_key(&format!("{shadowed}/Versions.toml")),
                "{b:?}: {shadowed} is shadowed"
            );
        }
        assert!(general.lists("HelloArt", "1.0.0"));
        assert_eq!(registry_toml(general)["name"].as_str(), Some("General"));
        // The proxy's own path: an unfiltered mirror.
        let own = julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        for listed in ["AcmeUtils", "Impostor", "Ghost"] {
            assert!(own[0].lists(listed, "9.0.0"), "{listed}");
        }
        // Each package from the member holding it; nothing merged.
        let hosted = julia::registry(&reg, "internal-jl", &reg.token)
            .await
            .unwrap();
        let utils_tree = hosted.tree_of("AcmeUtils", "0.3.0").unwrap();
        let r = reg
            .get(&format!("/default/julia/package/{UTILS}/{utils_tree}"))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, utils("0.3.0").tarball());
        let r = reg
            .get(&format!(
                "/default/julia/package/{EX}/{}",
                g.tree("Example", "0.2.0")
            ))
            .await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        reg.wait_file_state("general-proxy", "Example", "0.2.0", "published")
            .await;
        let r = reg
            .get(&format!("/default/julia/artifact/{}", g.artifact))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        // A hash no member's registry names: unknown.
        assert_eq!(
            reg.get(&format!(
                "/default/julia/package/{UTILS}/{}",
                g.tree("Example", "0.2.0")
            ))
            .await
            .status,
            StatusCode::NOT_FOUND
        );
        reg.stop().await;
        g.up.stop();
    }
}

/// The repository `name` of the default organisation.
async fn repository(reg: &Reg, name: &str) -> registry_store::Repository {
    use registry_store::{OrgRepo, RepositoryRepo};
    let store = reg.state().store.clone();
    let org = store.org_by_name("default").await.unwrap().unwrap();
    store
        .repository_by_name(org.id, name)
        .await
        .unwrap()
        .unwrap()
}

/// Code review 9.2 F344: General edits the compat of a released version
/// (a retroactive bound); the live mirror follows it for a version the
/// proxy fetched as for one it did not, as Pkg reading General would.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_a_fetched_version_follows_generals_current_compat() {
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        let path = format!(
            "/default/general-proxy/package/{EX}/{}",
            g.tree("Example", "0.2.0")
        );
        assert_eq!(reg.get(&path).await.status, StatusCode::OK, "{b:?}");
        reg.wait_file_state("general-proxy", "Example", "0.2.0", "published")
            .await;
        reg.settle().await;
        // General caps Dep for Example 0.2.0, in a range key of its own.
        let mut files = g.up.registry_files();
        let compat = files.get_mut("E/Example/Compat.toml").unwrap();
        compat.extend_from_slice(b"\n[\"0.2.0\"]\nDep = \"0.1.7\"\n");
        g.up.serve_registry_files(files);
        let repo = repository(&reg, "general-proxy").await;
        assert!(
            reg.state().repos.sync_index(&repo).await.unwrap(),
            "changed"
        );
        let r = julia::wait_registries(&reg, "/default/general-proxy", |r| {
            r.len() == 1
                && r[0].files["E/Example/Compat.toml"]
                    .parse::<toml::Table>()
                    .is_ok_and(|c| c["0.2.0"]["Dep"].as_str() == Some("0.1.7"))
        })
        .await;
        let compat: toml::Table = r[0].files["E/Example/Compat.toml"].parse().unwrap();
        assert_eq!(compat["0.2.0"]["Dep"].as_str(), Some("0.1.7"), "{b:?}");
        reg.stop().await;
        g.up.stop();
    }
}

/// Code review 9.2 F366: a proxy declared `serve_then_scan` streams the
/// upstream's bytes at once, checked against the tree hash its registry
/// names as they go: bytes of another tree are cut off before their end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_serve_then_scan_checks_the_tree_hash() {
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(
            &reg,
            "general-proxy",
            &g.up.url,
            json!({ "first_fetch": { "hold": "0s", "serve_then_scan": true } }),
        )
        .await;
        julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        let client = reqwest::Client::new();
        let get = |path: String| {
            let client = client.clone();
            let url = format!("{}{path}", reg.base);
            let token = reg.token.clone();
            async move {
                // Bytes cut off before their first chunk end the connection
                // before the status line is written: no response at all.
                match client.get(url).bearer_auth(token).send().await {
                    Ok(r) => (Some(r.status()), r.bytes().await.map_err(|e| e.to_string())),
                    Err(e) => (None, Err(e.to_string())),
                }
            }
        };
        let good = format!(
            "/default/general-proxy/package/{EX}/{}",
            g.tree("Example", "0.2.0")
        );
        let (status, body) = get(good).await;
        assert_eq!(status, Some(StatusCode::OK), "{b:?}");
        assert_eq!(tree_hash_of(&body.unwrap()), g.tree("Example", "0.2.0"));
        let evil = Pkg::new("Dep", DEP, "0.1.0").payload("evil").tarball();
        g.up.swap(g.tree("Dep", "0.1.0"), evil.clone());
        let (_, body) = get(format!(
            "/default/general-proxy/package/{DEP}/{}",
            g.tree("Dep", "0.1.0")
        ))
        .await;
        assert!(
            body.as_ref()
                .map_or(true, |b| b.as_ref() != evil.as_slice()),
            "{b:?}: bytes of another tree were served whole"
        );
        reg.stop().await;
        g.up.stop();
    }
}

/// Code review 9.2 F342: a virtual whose proxy member cannot make its
/// first sync answers with that member's error, never a registry list
/// without it or with an empty registry under a hosted-style UUID in its
/// place (Pkg installs the registries a first read lists, then only
/// updates those); once the member syncs, the virtual lists General.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_a_virtual_never_lists_a_proxy_member_that_has_not_synced() {
    for b in backends() {
        let g = general().await;
        g.up.registries_down(true);
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::virtual_of(&reg, "julia", &["internal-jl", "general-proxy"]).await;
        julia::wait_registry(&reg, "internal-jl", &reg.token, |r| {
            r.lists("AcmeCore", "0.1.0")
        })
        .await;
        reg.settle().await;
        for _ in 0..3 {
            let r = reg.get("/default/julia/registries").await;
            assert_ne!(
                r.status,
                StatusCode::OK,
                "{b:?}: {}",
                String::from_utf8_lossy(&r.body)
            );
            assert!(r.status.is_server_error(), "{b:?}: {}", r.status);
        }
        g.up.registries_down(false);
        let regs = julia::wait_registries(&reg, "/default/julia", |r| r.len() == 2).await;
        assert_eq!(regs[1].uuid, GENERAL_UUID, "{b:?}");
        assert!(regs[0].lists("AcmeCore", "0.1.0"));
        reg.stop().await;
        g.up.stop();
    }
}

/// Crit 4 (AD-17): a closed day's view of the virtual lists each member's
/// registry as of that day (the hosted versions open then, the proxy's
/// fetched files), under the live registries' UUIDs and names; a version
/// published after the day is neither listed nor served there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crit4_a_dated_view_serves_the_registries_as_of_the_day() {
    for b in backends() {
        let g = general().await;
        // General packages that would stand in for hosted ones (code
        // review 9.2 F355: shadowing holds in a dated view too).
        let utils_9 = g.up.add(&Pkg::new(
            "AcmeUtils",
            "8b9c0d1e-2f3a-4b4c-9d5e-6f7a8b9c0d1e",
            "9.0.0",
        ));
        let impostor = g.up.add(&Pkg::new("Impostor", CORE, "9.0.0"));
        let (reg, clock) = start(b, &julia::scanner(), midnight() + 22 * HOUR).await;
        let _scan = julia::scanner_for(&reg);
        julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        julia::publish(&reg, "internal-jl", &utils("0.3.0")).await;
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::virtual_of(&reg, "julia", &["internal-jl", "general-proxy"]).await;
        julia::wait_registries(&reg, "/default/julia", |r| r.len() == 2).await;
        let ex = format!("/default/julia/package/{EX}/{}", g.tree("Example", "0.2.0"));
        assert_eq!(reg.get(&ex).await.status, StatusCode::OK);
        reg.wait_file_state("general-proxy", "Example", "0.2.0", "published")
            .await;
        // Fetched through the proxy's own path before the day closes.
        for (uuid, tree) in [
            ("8b9c0d1e-2f3a-4b4c-9d5e-6f7a8b9c0d1e", &utils_9),
            (CORE, &impostor),
        ] {
            let p = format!("/default/general-proxy/package/{uuid}/{tree}");
            assert_eq!(get_settled(&reg, &p).await.status, StatusCode::OK, "{p}");
        }
        reg.wait_file_state("general-proxy", "Impostor", "9.0.0", "published")
            .await;
        reg.wait_file_state("general-proxy", "AcmeUtils", "9.0.0", "published")
            .await;
        reg.settle().await;

        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;
        julia::publish(&reg, "internal-jl", &utils("0.4.0").payload("!")).await;
        let live = julia::wait_registries(&reg, "/default/julia", |r| {
            r.len() == 2 && r[0].lists("AcmeUtils", "0.4.0")
        })
        .await;

        let dated =
            julia::wait_registries(&reg, &format!("/default/julia@{DAY}"), |r| r.len() == 2).await;
        assert_eq!(dated[0].uuid, live[0].uuid, "{b:?}");
        assert_eq!(dated[1].uuid, GENERAL_UUID);
        assert_eq!(
            registry_toml(&dated[0])["name"],
            registry_toml(&live[0])["name"],
            "a dated registry keeps its name"
        );
        assert!(dated[0].lists("AcmeUtils", "0.3.0"));
        assert!(!dated[0].lists("AcmeUtils", "0.4.0"), "{b:?}");
        // The proxy as of the day: what it had fetched, the hosted
        // member's names and UUIDs shadowed in the virtual's view.
        assert!(dated[1].lists("Example", "0.2.0"));
        assert!(!dated[1].lists("HelloArt", "1.0.0"));
        for shadowed in ["A/AcmeUtils", "I/Impostor"] {
            assert!(
                !dated[1]
                    .files
                    .contains_key(&format!("{shadowed}/Versions.toml")),
                "{b:?}: {shadowed} is shadowed as of the day"
            );
        }
        let own_proxy =
            julia::wait_registries(&reg, &format!("/default/general-proxy@{DAY}"), |r| {
                r.len() == 1
            })
            .await;
        assert!(own_proxy[0].lists("Impostor", "9.0.0"), "{b:?}");
        assert!(own_proxy[0].lists("AcmeUtils", "9.0.0"));
        // A proxy version General lists and the proxy fetches after the
        // day: neither listed nor served as of the day.
        let ex4 = g.up.add(&Pkg::new("Example", EX, "0.4.0"));
        let repo = repository(&reg, "general-proxy").await;
        assert!(reg.state().repos.sync_index(&repo).await.unwrap());
        reg.settle().await;
        let p = format!("/default/general-proxy/package/{EX}/{ex4}");
        assert_eq!(get_settled(&reg, &p).await.status, StatusCode::OK);
        reg.wait_file_state("general-proxy", "Example", "0.4.0", "published")
            .await;
        julia::wait_registries(&reg, "/default/julia", |r| {
            r.len() == 2 && r[1].lists("Example", "0.4.0")
        })
        .await;
        reg.settle().await;
        let dated =
            julia::wait_registries(&reg, &format!("/default/julia@{DAY}"), |r| r.len() == 2).await;
        assert!(!dated[1].lists("Example", "0.4.0"), "{b:?}");
        assert_eq!(
            reg.get(&format!("/default/julia@{DAY}/package/{EX}/{ex4}"))
                .await
                .status,
            StatusCode::NOT_FOUND,
            "{b:?}"
        );
        // A day before the virtual was observed.
        let r = reg
            .get(&format!(
                "/default/julia@{}/registries",
                registry_types::time::utc_date(midnight() - DAY_MS)
            ))
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{b:?}");
        assert!(
            String::from_utf8_lossy(&r.body).starts_with("snapshot.before_observation"),
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        let new_tree = live[0].tree_of("AcmeUtils", "0.4.0").unwrap();
        let old_tree = dated[0].tree_of("AcmeUtils", "0.3.0").unwrap();
        let at = |t: &str| format!("/default/julia@{DAY}/package/{UTILS}/{t}");
        assert_eq!(reg.get(&at(&old_tree)).await.status, StatusCode::OK);
        assert_eq!(reg.get(&at(&new_tree)).await.status, StatusCode::NOT_FOUND);
        assert_eq!(
            reg.get(&format!("/default/julia/package/{UTILS}/{new_tree}"))
                .await
                .status,
            StatusCode::OK
        );
        // The hosted member's own dated path.
        let own = julia::wait_registries(&reg, &format!("/default/internal-jl@{DAY}"), |r| {
            r.len() == 1
        })
        .await;
        assert_eq!(own[0].uuid, live[0].uuid);
        assert!(!own[0].lists("AcmeUtils", "0.4.0"));
        assert_eq!(
            reg.get(&format!(
                "/default/julia@{DAY}/package/{EX}/{}",
                g.tree("Example", "0.2.0")
            ))
            .await
            .status,
            StatusCode::OK
        );
        reg.stop().await;
        g.up.stop();
    }
}

/// Code review 9.2 F346: a registry's parse runs off the async runtime.
/// On a runtime of one thread, a task ticking every few milliseconds
/// keeps ticking while the first sync parses a registry that takes the
/// better part of a second to parse; parsed on the runtime's thread, it
/// would stand still for the whole parse.
#[tokio::test(flavor = "current_thread")]
async fn review_a_registry_parses_off_the_async_runtime() {
    use registry_repo::types::UpstreamCodec;
    const N: usize = 3000;
    let mut files = std::collections::BTreeMap::new();
    files.insert(
        "Registry.toml".to_owned(),
        format!(
            "name = \"General\"\nuuid = \"{GENERAL_UUID}\"\n[packages]\n\"{EX}\" = {{ name = \"Example\", path = \"E/Example\" }}\n"
        )
        .into_bytes(),
    );
    let mut versions = String::new();
    let mut ranged = String::new();
    for i in 0..N {
        versions.push_str(&format!(
            "[\"1.0.{i}\"]\ngit-tree-sha1 = \"{:040x}\"\n",
            i + 1
        ));
        ranged.push_str(&format!("[\"1.0.{i}-1\"]\nDep = \"{DEP}\"\n"));
    }
    files.insert("E/Example/Versions.toml".to_owned(), versions.into_bytes());
    for f in ["Deps.toml", "WeakDeps.toml"] {
        files.insert(format!("E/Example/{f}"), ranged.clone().into_bytes());
    }
    let tarball = registry_eco_julia::render::tarball(&files).unwrap();
    let t0 = std::time::Instant::now();
    registry_eco_julia::upstream::PkgServer
        .parse_index(&tarball)
        .unwrap();
    let parse = t0.elapsed();

    let b = backends()[0];
    let up = common::julia_upstream::FakePkgServer::start().await;
    up.serve_registry_files(files);
    let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
    julia::proxy(&reg, "general-proxy", &up.url, json!({})).await;
    let gap = Arc::new(Mutex::new(Duration::ZERO));
    let (g, done) = (
        gap.clone(),
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    let d = done.clone();
    let ticker = tokio::spawn(async move {
        let mut last = std::time::Instant::now();
        while !d.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(2)).await;
            let now = std::time::Instant::now();
            let mut m = g.lock().unwrap();
            *m = (*m).max(now - last);
            last = now;
        }
    });
    let regs = julia::registries_at(&reg, "/default/general-proxy", &reg.token)
        .await
        .expect("served after the first sync");
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    ticker.await.unwrap();
    assert!(regs[0].lists("Example", "1.0.0"));
    let gap = *gap.lock().unwrap();
    eprintln!("longest stall {gap:?}, a parse {parse:?}");
    assert!(
        gap < parse / 2,
        "the runtime stood still {gap:?} (a parse takes {parse:?})"
    );
    reg.stop().await;
    up.stop();
}

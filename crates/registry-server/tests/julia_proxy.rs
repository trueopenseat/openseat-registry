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
use common::julia_upstream::{DEP, EX, HELLO, general};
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
    // However long the sync takes: past the hold the read is answered `503`
    // and asked again. The parse is in it, and what stands still is timed.
    let read = get_settled(&reg, "/default/general-proxy/registries").await;
    assert_eq!(read.status, StatusCode::OK);
    let regs = julia::registries_at(&reg, "/default/general-proxy", &reg.token)
        .await
        .expect("synced");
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

/// The sync record of a proxy (code review 9.2 F370, F364): what its last
/// index sync kept of the upstream's index.
async fn sync_record(reg: &Reg, name: &str) -> Option<serde_json::Value> {
    use registry_store::UpstreamRepo;
    let repo = repository(reg, name).await;
    reg.state()
        .store
        .upstream_file(repo.id, "", "", "")
        .await
        .unwrap()
        .map(|f| f.meta)
}

/// Code review 9.2 F348: an upstream tarball whose tree the walker does
/// not take (case twins, which Pkg unpacks) is no digest mismatch: it is
/// fetched once, rejected under the type's own code (`julia.bad_tarball`
/// on the `decision.rejected` event), and never fetched again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_a_tree_the_walker_refuses_is_rejected_under_its_own_code() {
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        let tree = g.tree("Dep", "0.1.0").to_owned();
        g.up.swap(
            &tree,
            tgz(&[
                file(
                    "Project.toml",
                    &format!("name = \"Dep\"\nuuid = \"{DEP}\"\nversion = \"0.1.0\"\n"),
                ),
                file("include/Foo.h", "a\n"),
                file("include/foo.h", "b\n"),
            ]),
        );
        let path = format!("/default/general-proxy/package/{DEP}/{tree}");
        let r = get_settled(&reg, &path).await;
        assert_eq!(
            r.status,
            StatusCode::NOT_FOUND,
            "{b:?}: {}",
            String::from_utf8_lossy(&r.body)
        );
        let d = reg
            .wait_file_state("general-proxy", "Dep", "0.1.0", "rejected")
            .await;
        assert_eq!(d["reason"], "artifact.invalid", "{b:?}: {d}");
        let rejected: Vec<serde_json::Value> = reg
            .events(0)
            .await
            .into_iter()
            .filter(|e| e["type"] == "decision.rejected" && e["payload"]["decision_id"] == d["id"])
            .collect();
        assert_eq!(rejected.len(), 1, "{b:?}: {rejected:?}");
        assert_eq!(
            rejected[0]["payload"]["type_code"], "julia.bad_tarball",
            "{rejected:?}"
        );
        // Asked again: refused at once, from the record; one fetch in all.
        assert_eq!(reg.get(&path).await.status, StatusCode::NOT_FOUND);
        reg.settle().await;
        assert_eq!(g.up.hits(&format!("/package/{DEP}/{tree}")), 1, "{b:?}");
        let fetches: Vec<serde_json::Value> = reg
            .jobs("proxy.fetch")
            .await
            .into_iter()
            .filter(|j| j["payload"]["package"] == "Dep")
            .collect();
        assert!(
            fetches.iter().all(|j| {
                j["state"] == "done" && !j["last_error"].to_string().contains("digest")
            }),
            "{b:?}: {fetches:?}"
        );
        reg.stop().await;
        g.up.stop();
    }
}

/// A fetched tarball whose paths go thousands of directories deep is
/// refused as any other bad tarball is, and the server goes on (hashing
/// such a tree used to end the process).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fetched_tree_of_a_deep_path_is_refused() {
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        let tree = g.tree("Dep", "0.1.0").to_owned();
        let deep = file(&format!("{}f.jl", "a/".repeat(20_000)), "");
        let p = Pkg::new("Dep", DEP, "0.1.0").with(deep);
        g.up.swap(&tree, p.tarball());
        let path = format!("/default/general-proxy/package/{DEP}/{tree}");
        let r = get_settled(&reg, &path).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{b:?}");
        let d = reg
            .wait_file_state("general-proxy", "Dep", "0.1.0", "rejected")
            .await;
        assert_eq!(d["reason"], "artifact.invalid", "{b:?}: {d}");
        let other = format!(
            "/default/general-proxy/package/{EX}/{}",
            g.tree("Example", "0.2.0")
        );
        assert_eq!(get_settled(&reg, &other).await.status, StatusCode::OK);
        reg.stop().await;
        g.up.stop();
    }
}

/// An upstream registry past the bounds (a few lines that stand for every
/// dependency in every version) is refused with the reason: a proxy that
/// has synced goes on serving its last good registry, one that has not
/// answers an error, and both sync once the upstream is good again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registry_past_its_bounds_leaves_the_last_good_one() {
    for b in backends() {
        let g = general().await;
        // A small limit, which General's fixture is well within.
        let scanners = format!("[proxy]\nmax_index = \"16MiB\"\n{}", julia::scanner());
        let (reg, _clock) = start(b, &scanners, registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        let before = julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        let good = g.up.registry_files();
        let mut files = good.clone();
        let big = "11111111-2222-4333-8444-666666666666";
        let mut text = String::from_utf8(files["Registry.toml"].clone()).unwrap();
        text.push_str(&format!(
            "\"{big}\" = {{ name = \"Big\", path = \"B/Big\" }}\n"
        ));
        files.insert("Registry.toml".into(), text.into_bytes());
        let tree = "0123456789abcdef0123456789abcdef01234567";
        let versions: String = (0..500)
            .map(|i| format!("[\"1.0.{i}\"]\ngit-tree-sha1 = \"{tree}\"\n"))
            .collect();
        let deps: String = (0..500).map(|i| format!("D{i} = \"{big}\"\n")).collect();
        files.insert("B/Big/Versions.toml".into(), versions.into_bytes());
        files.insert(
            "B/Big/Deps.toml".into(),
            format!("[\"*\"]\n{deps}").into_bytes(),
        );
        g.up.serve_registry_files(files);
        julia::proxy(&reg, "new-proxy", &g.up.url, json!({})).await;
        for name in ["general-proxy", "new-proxy"] {
            let repo = repository(&reg, name).await;
            let e = reg.state().repos.sync_index(&repo).await.unwrap_err();
            let detail = e.detail.clone().unwrap_or_default();
            assert_eq!(detail["type_code"], "julia.bad_registry", "{b:?}: {e}");
            assert!(
                detail["type_message"]
                    .as_str()
                    .is_some_and(|m| m.contains("`[proxy] max_index` raises")),
                "{b:?}: {detail}"
            );
        }
        // Where an operator sees a failing sync: the job's error.
        // The new proxy's creation queued its first sync.
        let mut said = serde_json::Value::Null;
        for _ in 0..600 {
            let jobs = reg.jobs("proxy.sync").await;
            said = json!(jobs.iter().map(|j| &j["last_error"]).collect::<Vec<_>>());
            if said.to_string().contains("max_index") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(said.to_string().contains("max_index"), "{b:?}: {said}");
        let after = julia::registries_at(&reg, "/default/general-proxy", &reg.token)
            .await
            .unwrap();
        assert_eq!(after[0].hash, before[0].hash, "{b:?}: nothing changed");
        let r = reg.get("/default/new-proxy/registries").await;
        assert!(r.status.is_server_error(), "{b:?}: {}", r.status);
        g.up.serve_registry_files(good);
        for name in ["general-proxy", "new-proxy"] {
            let repo = repository(&reg, name).await;
            reg.state().repos.sync_index(&repo).await.unwrap();
            julia::wait_registries(&reg, &format!("/default/{name}"), |r| r.len() == 1).await;
        }
        reg.stop().await;
        g.up.stop();
    }
}

/// OpenSeat proxies OpenSeat: a proxy's registry, with a package as large
/// as General's largest, and a hosted repository's are each read by
/// another proxy, list what the first lists, and serve its packages.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_reads_the_registry_another_openseat_serves() {
    use registry_eco_julia::fixture::general::{Generator, Scale};
    let large = Generator::new(Scale {
        packages: 15_083,
        seed: 9,
    })
    .largest();
    for b in backends() {
        let g = general().await;
        let mut files = g.up.registry_files();
        let mut text = String::from_utf8(files["Registry.toml"].clone()).unwrap();
        text.push_str(&format!(
            "\"{}\" = {{ name = \"{}\", path = \"{}\" }}\n",
            large.uuid, large.name, large.path
        ));
        files.insert("Registry.toml".into(), text.into_bytes());
        for (f, text) in &large.files {
            files.insert(format!("{}/{f}", large.path), text.clone().into_bytes());
        }
        g.up.serve_registry_files(files);
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "first", &g.up.url, json!({})).await;
        julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        let of = |name: &str| format!("{}/default/{name}", reg.base);
        for (name, upstream) in [("second", "first"), ("of-hosted", "internal-jl")] {
            let at = format!("/default/{upstream}");
            let theirs =
                julia::wait_registries(&reg, &at, |r| r.len() == 1 && r[0].files.len() > 1).await;
            julia::proxy(&reg, name, &of(upstream), json!({})).await;
            let repo = repository(&reg, name).await;
            reg.state()
                .repos
                .sync_index(&repo)
                .await
                .unwrap_or_else(|e| panic!("{b:?}: {name}: {e} {:?}", e.detail));
            let at = format!("/default/{name}");
            let ours = julia::wait_registries(&reg, &at, |r| {
                r.len() == 1 && r[0].files.len() == theirs[0].files.len()
            })
            .await;
            assert_eq!(ours[0].uuid, theirs[0].uuid, "{b:?}");
            for (path, text) in &theirs[0].files {
                if path != "Registry.toml" {
                    assert!(ours[0].files[path] == *text, "{b:?}: {name}: {path}");
                }
            }
        }
        let first = julia::registries_at(&reg, "/default/first", &reg.token).await;
        let deps = format!(
            "{}/Deps.toml",
            registry_eco_julia::name::registry_path(&large.name)
        );
        assert!(first.unwrap()[0].files[&deps].len() > 512 << 10, "{b:?}");
        let hosted = julia::registries_at(&reg, "/default/internal-jl", &reg.token).await;
        let tree = hosted.unwrap()[0].tree_of("AcmeCore", "0.1.0").unwrap();
        for (name, uuid, tree) in [
            ("second", EX, g.tree("Example", "0.2.0")),
            ("of-hosted", CORE, &tree),
        ] {
            let r = get_settled(&reg, &format!("/default/{name}/package/{uuid}/{tree}")).await;
            assert_eq!(r.status, StatusCode::OK, "{b:?}: {name}");
            assert_eq!(tree_hash_of(&r.body), tree, "{b:?}: {name}");
        }
        reg.stop().await;
        g.up.stop();
    }
}

/// A registry whose own text gets into the reason it is refused with (a
/// path of control characters) fails its sync with that reason, made fit
/// to store and to show. The job ends its attempt: Postgres takes no NUL,
/// and a job whose failure it refused stayed leased.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_text_in_a_refusal_is_recorded_as_one_plain_line() {
    let path = "X\0\u{1b}[31m\nFAKE\u{202e}Y";
    let mut t = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    let mut member = |kind, name: &str, body: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(0o644);
        h.set_size(body.len() as u64);
        h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        h.set_cksum();
        t.append(&h, body).unwrap();
    };
    let reg_toml = format!(
        "name = \"General\"\nuuid = \"{GENERAL_UUID}\"\n[packages]\n\"{EX}\" = {{ name = \"X\", path = \"X\\u0000\\u001b[31m\\nFAKE\\u202eY\" }}\n"
    );
    member(
        tar::EntryType::Regular,
        "Registry.toml",
        reg_toml.as_bytes(),
    );
    let long = format!("{path}/Versions.toml");
    member(
        tar::EntryType::GNULongName,
        "././@LongLink",
        long.as_bytes(),
    );
    member(tar::EntryType::Regular, "x", b"not TOML");
    let body = t.into_inner().unwrap().finish().unwrap();
    for b in backends() {
        let g = general().await;
        g.up.serve_packed(
            GENERAL_UUID,
            "0123456789abcdef0123456789abcdef01234567",
            body.clone(),
        );
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        let mut job = serde_json::Value::Null;
        for _ in 0..1_200 {
            let jobs = reg.jobs("proxy.sync").await;
            job = jobs.into_iter().next().unwrap_or_default();
            if job["state"] != "leased" && job["last_error"].is_string() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let said = job["last_error"].as_str().unwrap_or_default();
        assert_ne!(job["state"], "leased", "{b:?}: {job}");
        assert!(
            said.contains("julia.bad_registry: X  [31m FAKE Y/Versions.toml: "),
            "{b:?}: {said:?}"
        );
        assert!(!said.contains(char::is_control), "{b:?}: {said:?}");
        reg.stop().await;
        g.up.stop();
    }
}

/// One Julia registry is in memory at a time. While a sync holds one, the
/// syncs of more proxies than there are workers go back to the queue
/// instead of waiting on a worker: a CRAN proxy's sync runs meanwhile, and
/// they run when the turn is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn syncs_wait_for_their_turn_in_the_queue_not_on_a_worker() {
    syncs_wait_in_the_queue(Awaited::Turn).await;
}

/// The same when another node is at the proxies' first syncs, or waits
/// there for its own turn: it has their lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn syncs_wait_for_another_node_in_the_queue_not_on_a_worker() {
    syncs_wait_in_the_queue(Awaited::Lease).await;
}

/// The root's first render takes as much memory as the index it follows, so
/// a first sync keeps the turn until it is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_sync_keeps_its_turn_until_it_is_done() {
    use registry_store::UpstreamRepo as _;
    use registry_types::id::RepoId;
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let repos = reg.state().repos.clone();
        let held = repos.hold_index_turn(RepoId::new()).unwrap();
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        let repo = repository(&reg, "general-proxy").await;
        let sync = tokio::spawn({
            let (repos, repo) = (repos.clone(), repo.clone());
            async move { repos.sync_index(&repo).await }
        });
        // It has read its index and waits.
        while g.up.hits("/registries") == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        // The next in line gets the turn when the sync ends, no sooner.
        let next = RepoId::new();
        assert!(repos.hold_index_turn(next).is_none());
        drop(held);
        let turn = loop {
            if let Some(turn) = repos.hold_index_turn(next) {
                break turn;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        let store = reg.state().store.clone();
        let synced = store.upstream_checked_at(repo.id, "").await.unwrap();
        assert!(synced.is_some(), "{b:?}");
        drop(turn);
        sync.await.unwrap().unwrap();
        reg.stop().await;
        g.up.stop();
    }
}

/// What the Julia proxies' syncs wait for.
#[derive(Clone, Copy, PartialEq)]
enum Awaited {
    Turn,
    Lease,
}

async fn syncs_wait_in_the_queue(awaited: Awaited) {
    use registry_store::LeaseRepo as _;
    for b in backends() {
        let g = general().await;
        let cran = common::cran_upstream::CranUpstream::start().await;
        cran.add_package("praise", "1.0.0", "");
        let (reg, clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let repos = reg.state().repos.clone();
        let mut held = repos
            .hold_index_turn(registry_types::id::RepoId::new())
            .unwrap();
        let names: Vec<String> = (0..6).map(|i| format!("general-{i}")).collect();
        for name in &names {
            julia::proxy(&reg, name, &g.up.url, json!({})).await;
        }
        let r = reg
            .send(
                reg.http
                    .post(format!("{}/api/v1/orgs/default/repos", reg.base))
                    .bearer_auth(&reg.token)
                    .json(&json!({
                        "name": "cran", "kind": "proxy", "repo_type": "cran",
                        "visibility": "public",
                        "config": { "upstream": { "url": cran.url }, "allow_unscanned": true },
                    })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let of = |jobs: &[serde_json::Value], id: &str| {
            jobs.iter()
                .find(|j| j["payload"]["repo_id"] == id)
                .cloned()
                .unwrap_or_default()
        };
        let cran_id = r.json()["id"].as_str().unwrap().to_owned();
        let mut jobs = Vec::new();
        let mut leases = Vec::new();
        let mut since = None;
        for _ in 0..600 {
            jobs = reg.jobs("proxy.sync").await;
            let waiting = jobs
                .iter()
                .filter(|j| j["state"] == "queued" && j["attempts"] == 0)
                .filter(|j| j["not_before"].as_str() > j["created_at"].as_str())
                .filter(|j| j["created_at"].as_str() > since.as_deref())
                .count();
            if awaited == Awaited::Lease && since.is_none() && waiting == names.len() {
                // None is at it here: another node takes them all.
                let store = reg.state().store.clone();
                for name in &names {
                    let lease = format!("proxy.first_sync:{}", repository(&reg, name).await.id);
                    let now = registry_types::time::now_ms();
                    let got = store.acquire_lease(&lease, "another", HOUR, now).await;
                    got.unwrap().expect("nobody has it");
                    leases.push(lease);
                }
                held = Box::new(());
                since = jobs
                    .iter()
                    .filter_map(|j| j["created_at"].as_str())
                    .max()
                    .map(str::to_owned);
                clock.set(registry_types::time::now_ms() + 30_000);
                continue;
            }
            if of(&jobs, &cran_id)["state"] == "done" && waiting == names.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(of(&jobs, &cran_id)["state"], "done", "{b:?}: {jobs:#?}");
        let done = jobs.iter().filter(|j| j["state"] == "done").count();
        assert_eq!(done, 1, "{b:?}: {jobs:#?}");
        drop(held);
        for lease in leases {
            let now = registry_types::time::now_ms();
            let store = reg.state().store.clone();
            store.release_lease(&lease, "another", now).await.unwrap();
        }
        clock.set(registry_types::time::now_ms() + 90_000);
        for name in &names {
            julia::wait_registries(&reg, &format!("/default/{name}"), |r| r.len() == 1).await;
        }
        reg.stop().await;
        g.up.stop();
    }
}

/// Code review 9.2 F344, amended: General re-points a fetched version at
/// another tree and edits its compat, then yanks it. The live mirror
/// follows the compat and the yank but keeps the tree the stored bytes
/// have, still served; the day's view keeps what General said when the
/// proxy fetched it, though General had changed it by the day's end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_a_fetched_version_keeps_the_tree_it_was_fetched_with() {
    for b in backends() {
        let g = general().await;
        let (reg, clock) = start(b, &julia::scanner(), midnight() + 22 * HOUR).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        let stored = g.tree("Example", "0.2.0").to_owned();
        let path = format!("/default/general-proxy/package/{EX}/{stored}");
        assert_eq!(reg.get(&path).await.status, StatusCode::OK, "{b:?}");
        reg.wait_file_state("general-proxy", "Example", "0.2.0", "published")
            .await;
        reg.settle().await;
        let compat_of = |r: &julia::Registry| {
            r.files["E/Example/Compat.toml"]
                .parse::<toml::Table>()
                .ok()
                .and_then(|c| c["0.2.0"]["Dep"].as_str().map(str::to_owned))
        };
        let at_fetch =
            julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        let at_fetch = compat_of(&at_fetch[0]).expect("a compat for Dep");
        // Later that day, General re-points it, caps its Dep and yanks it.
        let other = "0123456789abcdef0123456789abcdef01234567";
        let mut files = g.up.registry_files();
        let versions = String::from_utf8(files["E/Example/Versions.toml"].clone()).unwrap();
        let repointed = versions.replace(
            &format!("git-tree-sha1 = \"{stored}\""),
            &format!("git-tree-sha1 = \"{other}\"\nyanked = true"),
        );
        assert_ne!(repointed, versions);
        files.insert("E/Example/Versions.toml".into(), repointed.into_bytes());
        files
            .get_mut("E/Example/Compat.toml")
            .unwrap()
            .extend_from_slice(b"\n[\"0.2.0\"]\nDep = \"0.1.7\"\n");
        g.up.serve_registry_files(files);
        clock.set(midnight() + 22 * HOUR + HOUR / 2);
        let repo = repository(&reg, "general-proxy").await;
        assert!(
            reg.state().repos.sync_index(&repo).await.unwrap(),
            "changed"
        );
        let live = julia::wait_registries(&reg, "/default/general-proxy", |r| {
            r.len() == 1 && compat_of(&r[0]).as_deref() == Some("0.1.7")
        })
        .await;
        assert_eq!(
            live[0].tree_of("Example", "0.2.0").as_deref(),
            Some(stored.as_str()),
            "{b:?}: the stored tree, not the one General names now"
        );
        let versions: toml::Table = live[0].files["E/Example/Versions.toml"].parse().unwrap();
        assert_eq!(
            versions["0.2.0"]["yanked"].as_bool(),
            Some(true),
            "{b:?}: {versions:?}"
        );
        let got = reg.get(&path).await;
        assert_eq!(got.status, StatusCode::OK, "{b:?}");
        assert_eq!(tree_hash_of(&got.body), stored);
        // The day's view: what General said at the fetch.
        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;
        let dated = julia::wait_registries(&reg, &format!("/default/general-proxy@{DAY}"), |r| {
            r.len() == 1
        })
        .await;
        assert_ne!(at_fetch, "0.1.7");
        assert_eq!(compat_of(&dated[0]), Some(at_fetch), "{b:?}");
        assert_eq!(
            dated[0].tree_of("Example", "0.2.0").as_deref(),
            Some(stored.as_str())
        );
        reg.stop().await;
        g.up.stop();
    }
}

/// Code review 9.2 F370, F364: a proxy's registry is the one its first
/// sync recorded. The sync record keeps the upstream's identity and how
/// many registries its `registries` names; a later upstream registry of
/// another UUID fails the sync with `julia.bad_registry`, and the proxy
/// goes on serving General as it was, its fetched files included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_a_proxy_keeps_the_registry_its_first_sync_pinned() {
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        assert_eq!(
            sync_record(&reg, "general-proxy").await,
            Some(json!({
                "index": { "registry": { "uuid": GENERAL_UUID, "name": "General" } },
                "indexes_listed": 1,
            })),
            "{b:?}"
        );
        let path = format!(
            "/default/general-proxy/package/{EX}/{}",
            g.tree("Example", "0.2.0")
        );
        assert_eq!(reg.get(&path).await.status, StatusCode::OK, "{b:?}");
        reg.wait_file_state("general-proxy", "Example", "0.2.0", "published")
            .await;
        reg.settle().await;
        let before = julia::registries_at(&reg, "/default/general-proxy", &reg.token)
            .await
            .unwrap();
        // The upstream now serves another registry.
        let general_files = g.up.registry_files();
        let mut files = general_files.clone();
        let other = "11111111-2222-4333-8444-555555555555";
        let text = String::from_utf8(files["Registry.toml"].clone()).unwrap();
        files.insert(
            "Registry.toml".into(),
            text.replace(GENERAL_UUID, other).into_bytes(),
        );
        g.up.serve_registry_files(files);
        let repo = repository(&reg, "general-proxy").await;
        let e = reg.state().repos.sync_index(&repo).await.unwrap_err();
        let detail = e.detail.clone().unwrap_or_default();
        assert_eq!(
            detail["type_code"], "julia.bad_registry",
            "{b:?}: {e} {detail}"
        );
        assert!(
            detail["type_message"]
                .as_str()
                .is_some_and(|m| m.contains(other)),
            "{detail}"
        );
        reg.settle().await;
        let after = julia::registries_at(&reg, "/default/general-proxy", &reg.token)
            .await
            .unwrap();
        assert_eq!(after[0].uuid, GENERAL_UUID, "{b:?}");
        assert_eq!(after[0].hash, before[0].hash, "nothing changed");
        assert_eq!(reg.get(&path).await.status, StatusCode::OK);
        assert_eq!(
            sync_record(&reg, "general-proxy").await.unwrap()["index"]["registry"]["uuid"],
            GENERAL_UUID
        );
        // General again, listed with another registry: mirrored alone, the
        // count recorded (and warned of).
        g.up.serve_registry_files(general_files);
        g.up.also_list(&format!(
            "/registry/{other}/0123456789abcdef0123456789abcdef01234567"
        ));
        reg.state().repos.sync_index(&repo).await.unwrap();
        let record = sync_record(&reg, "general-proxy").await.unwrap();
        assert_eq!(record["indexes_listed"], 2, "{b:?}: {record}");
        assert_eq!(record["index"]["registry"]["uuid"], GENERAL_UUID);
        reg.stop().await;
        g.up.stop();
    }
}

/// Code review 9.2 F370: a `scanned_only` proxy that has synced and
/// published nothing is listed by the virtual under General's UUID and
/// name, empty (Pkg keeps it, and finds General's packages there once the
/// proxy publishes them), and so is its own path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_an_empty_synced_proxy_member_is_listed_under_its_upstreams_identity() {
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        julia::proxy(
            &reg,
            "general-proxy",
            &g.up.url,
            json!({ "proxy": { "index_mode": "scanned_only" } }),
        )
        .await;
        julia::virtual_of(&reg, "julia", &["internal-jl", "general-proxy"]).await;
        let repo = repository(&reg, "general-proxy").await;
        reg.state().repos.sync_index(&repo).await.unwrap();
        reg.settle().await;
        let regs = julia::wait_registries(&reg, "/default/julia", |r| r.len() == 2).await;
        assert!(regs[0].lists("AcmeCore", "0.1.0"), "{b:?}");
        assert_eq!(regs[1].uuid, GENERAL_UUID, "{b:?}");
        assert_eq!(registry_toml(&regs[1])["name"].as_str(), Some("General"));
        assert!(
            registry_toml(&regs[1])["packages"]
                .as_table()
                .is_some_and(|p| p.is_empty()),
            "{b:?}: nothing published, nothing listed"
        );
        let own = julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        assert_eq!(own[0].uuid, GENERAL_UUID, "{b:?}");
        reg.stop().await;
        g.up.stop();
    }
}

/// Review (merge of main into 9.2): a new proxy's creation queues its
/// first sync while its first read holds for one; the two share one read
/// of the upstream index, so `/registries` is asked once, not twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn review_a_new_proxys_first_sync_reads_the_upstream_index_once() {
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, &julia::scanner(), registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        let regs = julia::registries_at(&reg, "/default/general-proxy", &reg.token)
            .await
            .expect("the first read is served after the first sync");
        assert_eq!(regs.len(), 1);
        // The creation's sync job has run to its end.
        reg.wait_jobs("proxy.sync", |jobs| {
            !jobs.is_empty() && jobs.iter().all(|j| j["state"] == "done")
        })
        .await;
        assert_eq!(g.up.hits("/registries"), 1, "{b:?}");
    }
}

/// The detail of the refusal of `package` 1.0.0 (or of an artifact) at the
/// live path of `repo`: clients get the code and the message alone.
async fn refusal(reg: &Reg, repo: &str, package: &str) -> serde_json::Value {
    let r = repository(reg, repo).await;
    let version = package.strip_prefix("artifact-").unwrap_or("1.0.0");
    let file = match package.strip_prefix("artifact-") {
        Some(h) => format!("{h}.tar.gz"),
        None => format!("{package}-1.0.0.tar.gz"),
    };
    let live = registry_repo::views::View::Live;
    let repos = &reg.state().repos;
    let got = repos.download_view(&r, &live, package, version, &file, None, false);
    let Err(e) = got.await else {
        panic!("{package} is served by {repo}");
    };
    assert_eq!(e.code.as_str(), "artifact.quarantined", "{e:?}");
    e.detail.unwrap()
}

/// Each of `paths` answers `403 artifact.quarantined` to a GET, a HEAD and a
/// request for a part, in plain text that says `why`.
async fn assert_refused(reg: &Reg, paths: &[String], why: &str) {
    for p in paths {
        let r = reg.get(p).await;
        let body = String::from_utf8_lossy(&r.body).into_owned();
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{p}: {body}");
        assert!(body.starts_with("artifact.quarantined: "), "{p}: {body}");
        assert!(body.contains(why), "{p}: {body}");
        assert_eq!(
            julia::status_line(reg, p).await,
            "HTTP/1.1 403 artifact.quarantined",
            "{p}"
        );
        let part = reg.get_with(p, &[("range", "bytes=0-9")]).await;
        assert_eq!(part.status, StatusCode::FORBIDDEN, "{p}");
        let head = reqwest::Client::new()
            .head(format!("{}{p}", reg.base))
            .bearer_auth(&reg.token);
        assert_eq!(reg.send(head).await.status, StatusCode::FORBIDDEN, "{p}");
    }
}

async fn assert_served(reg: &Reg, paths: &[String]) {
    for p in paths {
        let r = get_settled(reg, p).await;
        let body = String::from_utf8_lossy(&r.body).into_owned();
        assert_eq!(r.status, StatusCode::OK, "{p}: {body}");
    }
}

/// `path` on the proxy, on the virtual, and on both as of the day.
fn everywhere(path: &str) -> Vec<String> {
    let at = |r: &str| format!("/default/{r}/{path}");
    vec![
        at("general-proxy"),
        at("julia"),
        at(&format!("general-proxy@{DAY}")),
        at(&format!("julia@{DAY}")),
    ]
}

async fn move_to(reg: &Reg, id: &str, transition: &str) {
    let r = reg.transition(id, transition).await;
    assert!(r.status.is_success(), "{transition}: {}", r.json());
}

/// An upstream artifact holding `text`: its hash.
fn serve_artifact(up: &common::julia_upstream::FakePkgServer, text: &str) -> String {
    let (hash, bytes) = artifact(&[file("share/x.txt", text)]);
    up.add_artifact(&hash, bytes);
    hash
}

/// A package that names an artifact in the file at `path`, as `entry` says.
fn naming(name: &str, uuid: &str, path: &str, entry: &str) -> Pkg {
    Pkg::new(name, uuid, "1.0.0").with(file(path, entry))
}

/// The decision of an artifact, or of a package's 1.0.0, once it is
/// published.
async fn published(reg: &Reg, repo: &str, package: &str) -> String {
    let version = package.strip_prefix("artifact-").unwrap_or("1.0.0");
    let d = reg
        .wait_file_state(repo, package, version, "published")
        .await;
    d["id"].as_str().unwrap().to_owned()
}

fn package_of(hash: &str) -> String {
    registry_eco_julia::name::artifact_package(hash)
}

/// Story 4, criterion 2 (rulings 4B-F2 to F4, F7): while an artifact is
/// quarantined, each package version that names it is refused on every path,
/// whatever platform the entry is for, lazy or not, and wherever in the
/// package it stands. A hosted package is, through a virtual whose proxy
/// holds the quarantine, and not at its own path. One hop: another artifact
/// of a refused package is served. Lifting the quarantine is all it takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quarantined_artifact_refuses_the_packages_that_name_it() {
    const IDS: [&str; 6] = [
        "a1b2c3d4-0001-4a3b-8c4d-5e6f7a8b9c0d",
        "a1b2c3d4-0002-4a3b-8c4d-5e6f7a8b9c0d",
        "a1b2c3d4-0003-4a3b-8c4d-5e6f7a8b9c0d",
        "a1b2c3d4-0004-4a3b-8c4d-5e6f7a8b9c0d",
        "a1b2c3d4-0005-4a3b-8c4d-5e6f7a8b9c0d",
        "a1b2c3d4-0006-4a3b-8c4d-5e6f7a8b9c0d",
    ];
    for b in backends() {
        let g = general().await;
        let own = |t: &str| serve_artifact(&g.up, t);
        let (nested, windows, lazy, beside) = (own("n"), own("w"), own("l"), own("b"));
        let entry = |h: &str| format!("git-tree-sha1 = \"{h}\"\n");
        let root = "Artifacts.toml";
        let other = [
            naming(
                "Nested",
                IDS[0],
                "test/Artifacts.toml",
                &format!("[x]\n{}", entry(&nested)),
            ),
            naming(
                "Windows",
                IDS[1],
                root,
                &format!(
                    "[[x]]\narch = \"x86_64\"\nos = \"windows\"\n{}",
                    entry(&windows)
                ),
            ),
            naming(
                "Lazy",
                IDS[2],
                root,
                &format!("[x]\nlazy = true\n{}", entry(&lazy)),
            ),
        ];
        let both = format!("[x]\n{}[y]\n{}", entry(&beside), entry(&g.artifact));
        let shared = format!("[x]\n{}", entry(&g.artifact));
        let trees: Vec<String> = other.iter().map(|p| g.up.add(p)).collect();
        let both = g.up.add(&naming("Both", IDS[3], root, &both));
        let late = g.up.add(&naming("Late", IDS[4], root, &shared));
        let (reg, clock) = start(b, &julia::scanner(), midnight() + 22 * HOUR).await;
        let _scan = julia::scanner_for(&reg);
        julia::repo(&reg, "internal-jl", "public").await;
        let hosted = naming("Hosted", IDS[5], root, &shared);
        julia::publish(&reg, "internal-jl", &hosted).await;
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::virtual_of(&reg, "julia", &["internal-jl", "general-proxy"]).await;
        julia::wait_registries(&reg, "/default/julia", |r| r.len() == 2).await;

        let hello = format!("package/{HELLO}/{}", g.tree("HelloArt", "1.0.0"));
        let both = format!("package/{}/{both}", IDS[3]);
        let mut all = vec![hello.clone(), both.clone()];
        all.extend((0..3).map(|i| format!("package/{}/{}", IDS[i], trees[i])));
        let artifacts = [&g.artifact, &nested, &windows, &lazy, &beside];
        all.extend(artifacts.map(|h| format!("artifact/{h}")));
        let first: Vec<String> = all.iter().map(|p| format!("/default/julia/{p}")).collect();
        assert_served(&reg, &first).await;
        reg.settle().await;
        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;
        for p in &all {
            assert_served(&reg, &everywhere(p)).await;
        }
        let tree = tree_hash_of(&hosted.tarball());
        let hosted = |repo: &str| {
            let path = format!("package/{}/{tree}", IDS[5]);
            let at = |r: String| format!("/default/{r}/{path}");
            vec![at(repo.to_owned()), at(format!("{repo}@{DAY}"))]
        };
        assert_served(&reg, &hosted("julia")).await;

        let bad = published(&reg, "general-proxy", &package_of(&g.artifact)).await;
        move_to(&reg, &bad, "quarantine").await;
        for p in [&hello, &both] {
            assert_refused(&reg, &everywhere(p), &g.artifact).await;
        }
        assert_refused(&reg, &hosted("julia"), &g.artifact).await;
        assert_served(&reg, &hosted("internal-jl")).await;
        assert_served(&reg, &everywhere(&format!("artifact/{beside}"))).await;
        for (repo, package) in [
            ("general-proxy", "HelloArt"),
            ("julia", "HelloArt"),
            ("julia", "Both"),
            ("julia", "Hosted"),
        ] {
            let d = refusal(&reg, repo, package).await;
            assert_eq!(d["reason"], "linked_artifact_quarantined", "{d}");
            assert_eq!(d["artifact"], g.artifact.as_str(), "{d}");
            assert_eq!(d["file"], json!(null), "at the root: {d}");
        }
        // One fetched only now: refused at its first download.
        let late = format!("/default/general-proxy/package/{}/{late}", IDS[4]);
        let r = get_settled(&reg, &late).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{b:?}");
        published(&reg, "general-proxy", "Late").await;

        // An artifact of another platform, a lazy one, one of the tests.
        for (i, (name, hash, at)) in [
            ("Nested", &nested, json!("test/Artifacts.toml")),
            ("Windows", &windows, json!(null)),
            ("Lazy", &lazy, json!(null)),
        ]
        .into_iter()
        .enumerate()
        {
            let paths = everywhere(&format!("package/{}/{}", IDS[i], trees[i]));
            assert_served(&reg, &paths).await;
            let id = published(&reg, "general-proxy", &package_of(hash)).await;
            move_to(&reg, &id, "quarantine").await;
            assert_refused(&reg, &paths, hash).await;
            let d = refusal(&reg, "julia", name).await;
            assert_eq!((&d["artifact"], &d["file"]), (&json!(hash), &at), "{d}");
            move_to(&reg, &id, "clear").await;
            assert_served(&reg, &paths).await;
        }

        // Its own quarantine is what a package answers with first.
        let id = published(&reg, "general-proxy", "HelloArt").await;
        move_to(&reg, &id, "quarantine").await;
        let d = refusal(&reg, "general-proxy", "HelloArt").await;
        assert_ne!(d["reason"], "linked_artifact_quarantined", "{d}");
        move_to(&reg, &id, "clear").await;
        assert_refused(&reg, &everywhere(&hello), &g.artifact).await;

        move_to(&reg, &bad, "clear").await;
        for p in &all {
            assert_served(&reg, &everywhere(p)).await;
        }
        assert_served(&reg, &hosted("julia")).await;
        assert_served(&reg, &[late]).await;
        reg.stop().await;
        g.up.stop();
    }
}

/// Story 4, criterion 4 (4B-F4): while a package version is quarantined, the
/// artifacts it names are refused on every path, though a clean version names
/// them too. Through a virtual a hosted version's quarantine counts; at the
/// proxy's own path only the proxy's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quarantined_package_refuses_the_artifacts_it_names() {
    for b in backends() {
        let g = general().await;
        let entry = format!("[x]\ngit-tree-sha1 = \"{}\"\n", g.artifact);
        let mut newer = naming("HelloArt", HELLO, "Artifacts.toml", &entry);
        newer.version = "1.1.0".to_owned();
        let newer = g.up.add(&newer);
        let (reg, clock) = start(b, &julia::scanner(), midnight() + 22 * HOUR).await;
        let _scan = julia::scanner_for(&reg);
        julia::repo(&reg, "internal-jl", "public").await;
        let hosted = naming(
            "Hosted",
            "a1b2c3d4-0006-4a3b-8c4d-5e6f7a8b9c0d",
            "deps/Artifacts.toml",
            &entry,
        );
        let hosted = julia::publish(&reg, "internal-jl", &hosted).await;
        julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        julia::virtual_of(&reg, "julia", &["internal-jl", "general-proxy"]).await;
        julia::wait_registries(&reg, "/default/julia", |r| r.len() == 2).await;
        let package = |tree: &str| format!("package/{HELLO}/{tree}");
        let older = package(g.tree("HelloArt", "1.0.0"));
        let wanted = format!("artifact/{}", g.artifact);
        let all = [older, package(&newer), wanted.clone()];
        let first: Vec<String> = all.iter().map(|p| format!("/default/julia/{p}")).collect();
        assert_served(&reg, &first).await;
        reg.settle().await;
        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;
        for p in &all {
            assert_served(&reg, &everywhere(p)).await;
        }

        let id = published(&reg, "general-proxy", "HelloArt").await;
        move_to(&reg, &id, "quarantine").await;
        assert_refused(&reg, &everywhere(&wanted), "`HelloArt` 1.0.0").await;
        for repo in ["general-proxy", "julia"] {
            let d = refusal(&reg, repo, &package_of(&g.artifact)).await;
            assert_eq!(d["reason"], "naming_package_quarantined", "{d}");
            assert_eq!(
                (&d["package"], &d["version"], &d["file"]),
                (
                    &json!("HelloArt"),
                    &json!("1.0.0"),
                    &json!("HelloArt-1.0.0.tar.gz")
                )
            );
        }
        // The artifact is held, not quarantined: one hop.
        assert_served(&reg, &everywhere(&all[1])).await;
        move_to(&reg, &id, "clear").await;
        assert_served(&reg, &everywhere(&wanted)).await;

        move_to(&reg, &hosted, "quarantine").await;
        let paths = everywhere(&wanted);
        assert_served(&reg, &[paths[0].clone(), paths[2].clone()]).await;
        assert_refused(
            &reg,
            &[paths[1].clone(), paths[3].clone()],
            "`Hosted` 1.0.0",
        )
        .await;
        move_to(&reg, &hosted, "clear").await;
        assert_served(&reg, &paths).await;
        reg.stop().await;
        g.up.stop();
    }
}

/// 4B-F7: a type whose files name nothing asks the store nothing more. With
/// the table of links gone its downloads go on; a Julia one then fails, which
/// shows that asking would be noticed (and that a hold nobody can look up is
/// not taken for none).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_type_without_links_does_not_ask_for_them() {
    for b in backends() {
        let scanner = julia::scanner().replace(
            "media_types = [",
            "media_types = [\"application/vnd.openseat.stub.archive\", ",
        );
        let (reg, _clock) = start(b, &scanner, registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &core("0.1.0")).await;
        reg.repo("plain").await;
        let r = reg
            .upload(
                "plain",
                "pkg",
                "1.0.0",
                registry_testkit::stub_archive("pkg", "1.0.0", None, None),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&id, "published").await;
        let tree = tree_hash_of(&core("0.1.0").tarball());
        let jl = format!("/default/internal-jl/package/{CORE}/{tree}");
        let plain = "/default/plain/files/pkg/1.0.0/pkg-1.0.0.tar.gz".to_owned();
        assert_served(&reg, &[jl.clone(), plain.clone()]).await;
        reg.settle().await;
        let mut db = common::writable_db(&reg).await;
        sqlx::query("DROP TABLE file_links")
            .execute(&mut db)
            .await
            .unwrap();
        assert_eq!(reg.get(&plain).await.status, StatusCode::OK, "{b:?}");
        let r = reg.get(&jl).await;
        assert!(r.status.is_server_error(), "{b:?}: {}", r.status);
        reg.stop().await;
    }
}

//! E09 story 3, PR 3c (F751 to F757): a proxy finds the file of a tree-hash
//! path (`package/<uuid>/<tree>`) when it is asked for, and stores an alias
//! document only for what it fetched; on SQLite and (with
//! `REGISTRY_TEST_POSTGRES_URL`) Postgres.
//!
//! - Every path the served registries name is found, on the proxy and on a
//!   virtual: at fixture size, and at General's in the workflow
//!   `load-julia-general.yml`.
//! - One tree in two versions, as in 67 of General's packages: served while
//!   either is allowed, refused as the gate says when none is.
//! - A path nobody knows costs two reads a member and nothing else.
//! - Rows and lookups follow the upstream that was synced.
//! - A dated view serves what was fetched on its day.
//! - A virtual finds what its own view lists: order, names, allowlists.

#![cfg(feature = "test-fixtures")]

mod common;

use common::julia::{self, CORE, UTILS, utils};
use common::julia_upstream::{EX, FakePkgServer, HELLO, general};
use common::{Backend, Reg, backends};
use registry_eco_julia::fixture::general::{Generator, Scale};
use registry_eco_julia::fixture::*;
use registry_repo::aliases::AliasTarget;
use registry_repo::views::View;
use registry_store::{IndexDocRepo, OrgRepo, Repository, RepositoryRepo};
use registry_types::time::OffsetClock;
use reqwest::StatusCode;
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;
use tracing_subscriber::Layer as _;
use tracing_subscriber::layer::SubscriberExt;

/// Every statement since it was last cleared, those of a registry's own
/// tasks (its leases, its queue) among them.
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Log;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Log {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                if ["summary", "db.statement"].contains(&f.name()) {
                    self.0.push_str(&format!("{v:?} "));
                }
            }
        }
        let mut t = Text(String::new());
        event.record(&mut t);
        SEEN.lock().unwrap().push(t.0);
    }
}

/// This test's turn: each starts registries of its own, of which many at
/// once would share the machine and its Postgres.
async fn turn() -> tokio::sync::MutexGuard<'static, ()> {
    static SET: Once = Once::new();
    SET.call_once(|| {
        let targets = tracing_subscriber::filter::Targets::new()
            .with_target("sqlx::query", tracing::Level::DEBUG);
        tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(Log.with_filter(targets)),
        )
        .unwrap();
    });
    TURN.lock().await
}

/// A registry that serves and runs no job.
async fn serving(b: Backend) -> Reg {
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text(b, dir.path()).await.replacen(
        "listen = \"127.0.0.1:0\"",
        "listen = \"127.0.0.1:0\"\nroles = [\"serve\"]",
        1,
    );
    common::start_text(b, dir, &text).await
}

/// A registry that scans, its clock at `at`.
async fn scanning(b: Backend, at: i64) -> (Reg, Arc<OffsetClock>) {
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text_timed(
        b,
        dir.path(),
        &julia::scanner(),
        &format!("{}\n[first_fetch]\nretry_after = \"1s\"\n", common::TIMINGS),
    )
    .await;
    let clock = Arc::new(OffsetClock::at(at));
    let types = registry_server::app::type_registry();
    let reg = common::start_text_clocked(b, dir, &text, types, clock.clone()).await;
    (reg, clock)
}

async fn repository(reg: &Reg, name: &str) -> Repository {
    let store = reg.state().store.clone();
    let org = store.org_by_name("default").await.unwrap().unwrap();
    let r = store.repository_by_name(org.id, name).await.unwrap();
    r.unwrap()
}

/// The file `key` names on `repo`, live.
async fn found(reg: &Reg, repo: &str, key: &str) -> Option<AliasTarget> {
    let repo = repository(reg, repo).await;
    let repos = &reg.state().repos;
    repos.alias_target(&repo, &View::Live, key).await.unwrap()
}

/// `package version` of it.
async fn named(reg: &Reg, repo: &str, uuid: &str, tree: &str) -> Option<String> {
    found(reg, repo, &format!("package/{uuid}/{tree}"))
        .await
        .map(|t| format!("{} {}", t.package, t.version))
}

async fn aliases_stored(reg: &Reg, repo: &str) -> Vec<String> {
    let repo = repository(reg, repo).await;
    let docs = reg.state().store.list_index_docs(repo.id).await.unwrap();
    docs.into_iter()
        .filter(|d| d.variant.starts_with("@alias"))
        .map(|d| d.doc_key)
        .collect()
}

/// GETs `path` until it answers other than `503`, at most 60 s.
async fn settled(reg: &Reg, path: &str) -> common::Resp {
    for _ in 0..120 {
        let r = reg.get(path).await;
        if r.status != StatusCode::SERVICE_UNAVAILABLE {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("{path} stayed 503");
}

/// Has the upstream list `tree` as the versions `also` of `package` too.
fn list_again(up: &FakePkgServer, package: &str, also: &[&str], tree: &str) {
    let mut files = up.registry_files();
    let path = format!("{}/{package}/Versions.toml", &package[..1]);
    let text = files.get_mut(&path).unwrap();
    for v in also {
        text.extend_from_slice(format!("\n[\"{v}\"]\ngit-tree-sha1 = \"{tree}\"\n").as_bytes());
    }
    up.serve_registry_files(files);
}

/// Every `(uuid, tree)` of the registries `base` serves is found on
/// `repo`, as the highest version of the package with that tree; how many
/// there were, and how many trees were several versions'.
async fn every_path_is_found(reg: &Reg, base: &str, repo: &str) -> (usize, usize) {
    let regs = julia::registries_at(reg, base, &reg.token).await.unwrap();
    let mut wanted: Vec<(String, String, Vec<String>)> = Vec::new();
    for r in &regs {
        let toml: toml::Table = r.files["Registry.toml"].parse().unwrap();
        for (uuid, p) in toml["packages"].as_table().unwrap() {
            let (name, path) = (p["name"].as_str().unwrap(), p["path"].as_str().unwrap());
            let versions: toml::Table = r.files[&format!("{path}/Versions.toml")].parse().unwrap();
            let mut by_tree: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (v, x) in &versions {
                let tree = x["git-tree-sha1"].as_str().unwrap().to_owned();
                by_tree.entry(tree).or_default().push(v.clone());
            }
            for (tree, versions) in by_tree {
                wanted.push((format!("package/{uuid}/{tree}"), name.to_owned(), versions));
            }
        }
    }
    let shared = wanted.iter().filter(|w| w.2.len() > 1).count();
    let total = wanted.len();
    let repo = Arc::new(repository(reg, repo).await);
    let mut running = tokio::task::JoinSet::new();
    let wanted = Arc::new(Mutex::new(wanted));
    for _ in 0..4 {
        let (state, repo, wanted) = (reg.state(), repo.clone(), wanted.clone());
        running.spawn(async move {
            loop {
                let Some((key, name, versions)) = wanted.lock().unwrap().pop() else {
                    break;
                };
                let got = state.repos.alias_target(&repo, &View::Live, &key).await;
                let got = got
                    .unwrap()
                    .unwrap_or_else(|| panic!("{name} {key}: unknown"));
                assert_eq!(got.package, name, "{key}");
                let highest = versions
                    .iter()
                    .max_by(|a, b| registry_eco_julia::name::compare_upstream(a, b));
                assert_eq!(Some(&got.version), highest, "{key}");
            }
        });
    }
    while let Some(r) = running.join_next().await {
        r.unwrap();
    }
    (total, shared)
}

async fn generated(b: Backend, packages: usize) {
    let r = Generator::new(Scale { packages, seed: 9 }).registry();
    let (hash, tarball) = r.tarball();
    let up = FakePkgServer::start().await;
    up.serve_packed(GENERAL_UUID, &hash, tarball);
    let reg = serving(b).await;
    let config = json!({ "allow_unscanned": true, "first_fetch": { "hold": "120s" } });
    julia::proxy(&reg, "general", &up.url, config).await;
    julia::virtual_of(&reg, "all", &["general"]).await;
    let repo = repository(&reg, "general").await;
    reg.state().repos.sync_index(&repo).await.unwrap();
    for name in ["general", "all"] {
        // At General's size a virtual's root takes longer than a read waits.
        let repo = repository(&reg, name).await;
        reg.state().repos.render_root(&repo).await.unwrap();
        let started = std::time::Instant::now();
        let (paths, shared) = every_path_is_found(&reg, &format!("/default/{name}"), name).await;
        let took = started.elapsed();
        println!("{b:?} {name}: {paths} paths found in {took:?}, {shared} of several versions");
        let count = |v: &serde_json::Value| usize::try_from(v.as_u64().unwrap()).unwrap();
        let repeats = count(&r.figures["shared_trees"]["versions"]);
        assert_eq!(
            paths,
            count(&r.figures["versions"]) - repeats,
            "{b:?} {name}"
        );
        assert!(shared > 0, "{b:?} {name}");
        let stored = aliases_stored(&reg, name).await;
        assert!(stored.is_empty(), "{b:?} {name}: {} stored", stored.len());
    }
    reg.stop().await;
    up.stop();
}

/// Every path of a registry a proxy or a virtual serves is found, with no
/// alias stored for any.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_path_a_served_registry_names_is_found() {
    let _turn = turn().await;
    for b in backends() {
        generated(b, 40).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "General's size, minutes: the workflow load-julia-general.yml"]
async fn every_path_of_a_registry_of_generals_size_is_found() {
    for b in backends() {
        generated(b, 15_083).await;
    }
}

/// One tree in two versions (`Example` in General): served as the highest;
/// with that one quarantined, as the other; with both, refused by the gate
/// and not unknown. On the proxy and through a virtual.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tree_of_two_versions_is_served_while_one_is_allowed() {
    let _turn = turn().await;
    for b in backends() {
        let g = general().await;
        let tree = g.tree("Example", "0.2.0").to_owned();
        list_again(&g.up, "Example", &["0.2.1"], &tree);
        let (reg, _clock) = scanning(b, registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general", &g.up.url, json!({})).await;
        julia::virtual_of(&reg, "all", &["general"]).await;
        julia::wait_registries(&reg, "/default/all", |r| r.len() == 1).await;
        let paths = ["general", "all"].map(|r| format!("/default/{r}/package/{EX}/{tree}"));
        for name in ["general", "all"] {
            let got = named(&reg, name, EX, &tree).await;
            assert_eq!(got.as_deref(), Some("Example 0.2.1"), "{b:?} {name}");
        }
        for version in ["0.2.1", "0.2.0"] {
            for p in &paths {
                let r = settled(&reg, p).await;
                assert_eq!(r.status, StatusCode::OK, "{b:?} {version} {p}");
                assert_eq!(tree_hash_of(&r.body), tree);
            }
            let d = reg
                .wait_file_state("general", "Example", version, "published")
                .await;
            let q = reg
                .transition(d["id"].as_str().unwrap(), "quarantine")
                .await;
            assert!(q.status.is_success(), "{}", q.json());
            // Before and after the renders that follow.
            if version == "0.2.1" {
                let got = named(&reg, "general", EX, &tree).await;
                assert_eq!(got.as_deref(), Some("Example 0.2.0"), "{b:?}");
                reg.settle().await;
            }
        }
        for after in ["at once", "rendered"] {
            for p in &paths {
                let r = reg.get(p).await;
                assert_eq!(r.status, StatusCode::FORBIDDEN, "{b:?} {after} {p}");
                let body = String::from_utf8_lossy(&r.body).into_owned();
                assert!(body.starts_with("artifact.quarantined"), "{body}");
            }
            reg.settle().await;
        }
        reg.stop().await;
        g.up.stop();
    }
}

/// A fetched file has a stored alias, and answers the gate's refusal by it
/// when it is quarantined and its upstream lists it no longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fetched_files_alias_is_stored_and_survives_a_quarantine() {
    let _turn = turn().await;
    for b in backends() {
        let g = general().await;
        let tree = g.tree("Example", "0.2.0").to_owned();
        let (reg, _clock) = scanning(b, registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general", &g.up.url, json!({})).await;
        julia::wait_registries(&reg, "/default/general", |r| r.len() == 1).await;
        let key = format!("package/{EX}/{tree}");
        let path = format!("/default/general/{key}");
        assert_eq!(settled(&reg, &path).await.status, StatusCode::OK, "{b:?}");
        let d = reg
            .wait_file_state("general", "Example", "0.2.0", "published")
            .await;
        reg.settle().await;
        assert_eq!(aliases_stored(&reg, "general").await, [key], "{b:?}");
        let mut files = g.up.registry_files();
        let versions = files.get_mut("E/Example/Versions.toml").unwrap();
        let text = String::from_utf8(versions.clone()).unwrap();
        *versions = text.replace(&tree, &"0".repeat(40)).into_bytes();
        g.up.serve_registry_files(files);
        let repo = repository(&reg, "general").await;
        assert!(reg.state().repos.sync_index(&repo).await.unwrap());
        reg.settle().await;
        assert_eq!(reg.get(&path).await.status, StatusCode::OK, "{b:?}: kept");
        let q = reg
            .transition(d["id"].as_str().unwrap(), "quarantine")
            .await;
        assert!(q.status.is_success(), "{}", q.json());
        for _ in 0..2 {
            assert_eq!(reg.get(&path).await.status, StatusCode::FORBIDDEN, "{b:?}");
            reg.settle().await;
        }
        reg.stop().await;
        g.up.stop();
    }
}

/// The registry keeps the tree a version was fetched with, whatever its
/// upstream says since: the path of the new tree is unknown, and is not
/// answered with the bytes of the old one; nor refused, once the version is
/// quarantined. On the proxy and through a virtual.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_given_another_tree_is_not_served_under_it() {
    let _turn = turn().await;
    // Of every backend, before any fails the test.
    let mut wrong = Vec::new();
    for b in backends() {
        let g = general().await;
        let tree = g.tree("Example", "0.2.0").to_owned();
        let other = "c".repeat(40);
        let (reg, _clock) = scanning(b, registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general", &g.up.url, json!({})).await;
        julia::virtual_of(&reg, "all", &["general"]).await;
        julia::wait_registries(&reg, "/default/all", |r| r.len() == 1).await;
        let path = |repo: &str, tree: &str| format!("/default/{repo}/package/{EX}/{tree}");
        let r = settled(&reg, &path("general", &tree)).await;
        assert_eq!(r.status, StatusCode::OK, "{b:?}");
        let d = reg
            .wait_file_state("general", "Example", "0.2.0", "published")
            .await;
        let mut files = g.up.registry_files();
        let versions = files.get_mut("E/Example/Versions.toml").unwrap();
        let text = String::from_utf8(versions.clone()).unwrap();
        *versions = text.replace(&tree, &other).into_bytes();
        g.up.serve_registry_files(files);
        let repo = repository(&reg, "general").await;
        assert!(reg.state().repos.sync_index(&repo).await.unwrap());
        reg.settle().await;
        let regs = julia::registries_at(&reg, "/default/general", &reg.token).await;
        let listed = regs.unwrap()[0].tree_of("Example", "0.2.0");
        assert_eq!(listed.as_deref(), Some(tree.as_str()), "{b:?}");
        for repo in ["general", "all"] {
            let r = reg.get(&path(repo, &other)).await;
            if r.status != StatusCode::NOT_FOUND {
                wrong.push(format!("{b:?}: {repo} {}", r.status));
            }
            let r = reg.get(&path(repo, &tree)).await;
            assert_eq!(r.status, StatusCode::OK, "{b:?} {repo}");
        }
        let q = reg
            .transition(d["id"].as_str().unwrap(), "quarantine")
            .await;
        assert!(q.status.is_success(), "{}", q.json());
        for repo in ["general", "all"] {
            let r = reg.get(&path(repo, &other)).await;
            if r.status != StatusCode::NOT_FOUND {
                wrong.push(format!("{b:?}: {repo} {}", r.status));
            }
            let r = reg.get(&path(repo, &tree)).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{b:?} {repo}");
        }
        reg.stop().await;
        g.up.stop();
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A path nobody knows costs at most two reads for each member, beside
/// those that say which members there are; no upstream request, no write
/// and no job. A malformed one costs no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_path_costs_two_reads_a_member() {
    let _turn = turn().await;
    for b in backends() {
        let g = general().await;
        let reg = serving(b).await;
        let open = json!({ "allow_unscanned": true });
        julia::repo_of(&reg, "own", "hosted", "public", open.clone()).await;
        for name in ["first", "second"] {
            julia::proxy(&reg, name, &g.up.url, open.clone()).await;
            let repo = repository(&reg, name).await;
            reg.state().repos.sync_index(&repo).await.unwrap();
        }
        julia::virtual_of(&reg, "all", &["own", "first", "second"]).await;
        let before = g.up.requests();
        let jobs = reg.jobs("index.render").await.len() + reg.jobs("proxy.fetch").await.len();
        // Three members: which they are, the virtual's list and each.
        for (repo, members, most) in [("first", 0, 2), ("all", 4, 3 * 2)] {
            let r = repository(&reg, repo).await;
            for key in [
                format!("package/{EX}/{}", "1".repeat(40)),
                format!("package/{EX}/{}", "x".repeat(40)),
                format!("package/{}/{}", EX.to_uppercase(), "1".repeat(40)),
                "package/a/b/c".to_owned(),
                "package/%/'".to_owned(),
            ] {
                let repos = &reg.state().repos;
                // The fewest of a few tries: what else runs only adds.
                let mut seen: Option<Vec<String>> = None;
                for _ in 0..10 {
                    SEEN.lock().unwrap().clear();
                    let got = repos.alias_target(&r, &View::Live, &key).await;
                    let all = std::mem::take(&mut *SEEN.lock().unwrap());
                    assert_eq!(got.unwrap(), None, "{b:?} {key}");
                    if seen.as_ref().is_none_or(|s| all.len() < s.len()) {
                        seen = Some(all);
                    }
                }
                let seen = seen.unwrap();
                assert!(
                    seen.len() <= members + most,
                    "{b:?} {repo} {key}: {seen:#?}"
                );
                if key.ends_with("11") && !key.contains(&EX.to_uppercase()) {
                    let own = if repo == "all" { 5 } else { 2 };
                    assert_eq!(seen.len(), members + own, "the log works: {seen:#?}");
                }
                for s in &seen {
                    let s = s.to_uppercase();
                    assert!(!s.contains("INSERT") && !s.contains("UPDATE "), "{s}");
                }
            }
            let r = reg
                .get(&format!("/default/{repo}/package/{EX}/{}", "1".repeat(40)))
                .await;
            assert_eq!(r.status, StatusCode::NOT_FOUND);
        }
        assert_eq!(g.up.requests(), before, "{b:?}");
        let now = reg.jobs("index.render").await.len() + reg.jobs("proxy.fetch").await.len();
        assert_eq!(now, jobs, "{b:?}");
        reg.stop().await;
        g.up.stop();
    }
}

/// An upstream set anew takes effect for rows and lookups together. The
/// change forgets what the old one listed, the next read of the registry
/// waits for a sync with the new one, and every path the registry names
/// then is found there. What was fetched before stays served throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paths_follow_the_upstream_that_was_synced() {
    let _turn = turn().await;
    for b in backends() {
        let (g, other) = (general().await, general().await);
        let new = other.up.add(&Pkg::new("Example", EX, "0.9.0"));
        let fetched = g.tree("Example", "0.2.0").to_owned();
        let not = g.tree("HelloArt", "1.0.0").to_owned();
        let (reg, _clock) = scanning(b, registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general", &g.up.url, json!({})).await;
        julia::wait_registries(&reg, "/default/general", |r| r.len() == 1).await;
        let path = |tree: &str| format!("/default/general/package/{EX}/{tree}");
        let r = settled(&reg, &path(&fetched)).await;
        assert_eq!(r.status, StatusCode::OK, "{b:?}");
        reg.wait_file_state("general", "Example", "0.2.0", "published")
            .await;
        reg.settle().await;
        let was = named(&reg, "general", HELLO, &not).await;
        assert_eq!(was.as_deref(), Some("HelloArt 1.0.0"), "{b:?}");
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/general",
                json!({
                    "revision": repository(&reg, "general").await.revision,
                    "config": { "upstream": { "url": other.up.url } },
                }),
            )
            .await;
        assert!(r.status.is_success(), "{}", r.json());
        g.up.stop();
        assert_eq!(reg.get(&path(&fetched)).await.status, StatusCode::OK);
        julia::wait_registries(&reg, "/default/general", |r| {
            r.len() == 1 && r[0].lists("Example", "0.9.0")
        })
        .await;
        reg.settle().await;
        let (paths, _) = every_path_is_found(&reg, "/default/general", "general").await;
        assert_eq!(paths, 6, "{b:?}");
        assert_eq!(settled(&reg, &path(&new)).await.status, StatusCode::OK);
        assert_eq!(reg.get(&path(&fetched)).await.status, StatusCode::OK);
        reg.stop().await;
        other.up.stop();
    }
}

/// A closed day serves what was fetched on it: of what the upstream listed
/// then and nobody fetched, nothing, as before. And of one tree in two
/// versions the one the day has, whichever is served live.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dated_view_serves_what_was_fetched_on_its_day() {
    const DAY_MS: i64 = 86_400_000;
    let _turn = turn().await;
    let midnight = registry_types::time::parse_utc_date("2030-03-10").unwrap();
    for b in backends() {
        let g = general().await;
        let (reg, clock) = scanning(b, midnight + 22 * 3_600_000).await;
        let _scan = julia::scanner_for(&reg);
        julia::proxy(&reg, "general", &g.up.url, json!({})).await;
        julia::virtual_of(&reg, "all", &["general"]).await;
        julia::wait_registries(&reg, "/default/all", |r| r.len() == 1).await;
        let at = |repo: &str, day: &str, uuid: &str, tree: &str| {
            format!("/default/{repo}{day}/package/{uuid}/{tree}")
        };
        let fetched = g.tree("Example", "0.2.0").to_owned();
        let not = g.tree("HelloArt", "1.0.0").to_owned();
        let r = settled(&reg, &at("general", "", EX, &fetched)).await;
        assert_eq!(r.status, StatusCode::OK, "{b:?}");
        reg.wait_file_state("general", "Example", "0.2.0", "published")
            .await;
        reg.settle().await;
        clock.set(midnight + DAY_MS + 3_600_000);
        reg.wait_closed("2030-03-10").await;
        // The day after: the tree is a higher version's too, and that one
        // is fetched as well (0.2.0 was quarantined for a while).
        list_again(&g.up, "Example", &["0.2.1"], &fetched);
        let repo = repository(&reg, "general").await;
        assert!(reg.state().repos.sync_index(&repo).await.unwrap());
        reg.settle().await;
        for repo in ["general", "all"] {
            let day = "@2030-03-10";
            for (uuid, tree, want) in [
                (EX, &fetched, StatusCode::OK),
                (HELLO, &not, StatusCode::NOT_FOUND),
            ] {
                let r = settled(&reg, &at(repo, day, uuid, tree)).await;
                assert_eq!(r.status, want, "{b:?} {repo} {tree}");
            }
        }
        let d = reg
            .wait_file_state("general", "Example", "0.2.0", "published")
            .await;
        let id = d["id"].as_str().unwrap();
        assert!(reg.transition(id, "quarantine").await.status.is_success());
        let live = settled(&reg, &at("general", "", EX, &fetched)).await;
        assert_eq!(live.status, StatusCode::OK, "{b:?}: 0.2.1");
        reg.wait_file_state("general", "Example", "0.2.1", "published")
            .await;
        reg.settle().await;
        // The day has 0.2.0, which the gate refuses now.
        let then = reg.get(&at("general", "@2030-03-10", EX, &fetched)).await;
        assert_eq!(then.status, StatusCode::FORBIDDEN, "{b:?}");
        assert!(reg.transition(id, "clear").await.status.is_success());
        reg.settle().await;
        let then = reg.get(&at("general", "@2030-03-10", EX, &fetched)).await;
        assert_eq!(then.status, StatusCode::OK, "{b:?}");
        reg.stop().await;
        g.up.stop();
    }
}

/// A virtual finds a path in what its own view lists: the member that
/// holds the name, in member order, through the allowlists; two packages
/// for one path are none; and a package only a later member has is found
/// though both members serve one registry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_virtual_finds_what_its_view_lists() {
    const TAKEN: &str = "8b9c0d1e-2f3a-4b4c-9d5e-6f7a8b9c0d1e";
    const LONE: &str = "9c0d1e2f-3a4b-4c5d-8e6f-7a8b9c0d1e2f";
    const TWICE: &str = "0d1e2f3a-4b5c-4d6e-8f70-8b9c0d1e2f3a";
    let _turn = turn().await;
    for b in backends() {
        let (one, two) = (general().await, general().await);
        // A name the hosted member has, under a UUID of its own.
        let taken = one.up.add(&Pkg::new("AcmeUtils", TAKEN, "9.0.0"));
        // A version only the second proxy lists of a package both have.
        let later = two.up.add(&Pkg::new("Example", EX, "0.9.0"));
        let lone = two.up.add(&Pkg::new("Lone", LONE, "1.0.0"));
        // One UUID and tree under two names, one in each proxy.
        let twice = Pkg::new("Twice", TWICE, "1.0.0");
        let tree = one.up.add(&twice);
        two.up.add(&twice);
        let mut files = two.up.registry_files();
        for path in files.keys().cloned().collect::<Vec<_>>() {
            let text = String::from_utf8(files.remove(&path).unwrap()).unwrap();
            files.insert(
                path.replace("Twice", "Other").replace("T/", "O/"),
                text.replace("Twice", "Other")
                    .replace("T/Other", "O/Other")
                    .into_bytes(),
            );
        }
        two.up.serve_registry_files(files);

        let (reg, _clock) = scanning(b, registry_types::time::now_ms()).await;
        let _scan = julia::scanner_for(&reg);
        julia::repo(&reg, "own", "public").await;
        julia::publish(&reg, "own", &utils("0.3.0")).await;
        for (name, up) in [("one", &one.up), ("two", &two.up)] {
            julia::proxy(&reg, name, &up.url, json!({})).await;
            let repo = repository(&reg, name).await;
            reg.state().repos.sync_index(&repo).await.unwrap();
        }
        julia::virtual_of(&reg, "all", &["own", "one", "two"]).await;
        let only = json!({ "members": ["one", "two"], "allowlist": ["Dep", "Lone"] });
        julia::repo_of(&reg, "few", "virtual", "public", only).await;
        reg.settle().await;

        let example = one.tree("Example", "0.2.0").to_owned();
        let own = utils("0.3.0");
        for (repo, uuid, tree, want) in [
            ("one", TAKEN, &taken, Some("AcmeUtils 9.0.0")),
            ("all", TAKEN, &taken, None),
            (
                "all",
                UTILS,
                &tree_hash_of(&own.tarball()),
                Some("AcmeUtils 0.3.0"),
            ),
            ("all", EX, &example, Some("Example 0.2.0")),
            ("two", EX, &later, Some("Example 0.9.0")),
            ("all", EX, &later, None),
            ("all", LONE, &lone, Some("Lone 1.0.0")),
            ("few", LONE, &lone, Some("Lone 1.0.0")),
            ("few", EX, &example, None),
            ("one", TWICE, &tree, Some("Twice 1.0.0")),
            ("two", TWICE, &tree, Some("Other 1.0.0")),
            ("all", TWICE, &tree, None),
            // Another package's UUID.
            ("all", CORE, &example, None),
        ] {
            let got = named(&reg, repo, uuid, tree).await;
            assert_eq!(got.as_deref(), want, "{b:?} {repo} {uuid} {tree}");
        }
        // The second proxy's registry is not listed, its package is served.
        let regs = julia::wait_registries(&reg, "/default/all", |r| r.len() == 2).await;
        assert!(
            !regs
                .iter()
                .any(|r| r.files.keys().any(|k| k.contains("Lone")))
        );
        let r = settled(&reg, &format!("/default/all/package/{LONE}/{lone}")).await;
        assert_eq!(r.status, StatusCode::OK, "{b:?}");
        reg.stop().await;
        one.up.stop();
        two.up.stop();
    }
}

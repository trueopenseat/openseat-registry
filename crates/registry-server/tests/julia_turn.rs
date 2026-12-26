//! The turn of Julia index syncs (PR #61's review): one registry is
//! downloaded and in memory at a time per process. A sync takes the turn
//! before its first request, so the turn is all it waits for, and nothing
//! an upstream or a caller does keeps it for good. On SQLite and (with
//! `REGISTRY_TEST_POSTGRES_URL`) Postgres.

#![cfg(feature = "test-fixtures")]

mod common;

use common::julia;
use common::julia_upstream::{FakePkgServer, General, Pace, general};
use common::{Backend, Reg, backends};
use registry_eco_julia::fixture::GENERAL_UUID;
use registry_store::{LeaseRepo as _, OrgRepo as _, RepositoryRepo as _, UpstreamRepo as _};
use registry_types::id::RepoId;
use registry_types::time::{OffsetClock, now_ms};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const DAY_MS: i64 = 86_400_000;

/// A registry; `jobs`: its scheduler and workers run.
async fn start(b: Backend, jobs: bool, extra: &str) -> (Reg, Arc<OffsetClock>) {
    start_with(b, jobs, extra, registry_server::app::type_registry()).await
}

async fn start_with(
    b: Backend,
    jobs: bool,
    extra: &str,
    types: registry_repo::TypeRegistry,
) -> (Reg, Arc<OffsetClock>) {
    let dir = tempfile::tempdir().unwrap();
    let extra = format!("{extra}\n{}", julia::scanner());
    let mut text = common::config_text_timed(b, dir.path(), &extra, common::TIMINGS).await;
    if !jobs {
        let listen = "listen = \"127.0.0.1:0\"";
        assert!(text.contains(listen));
        text = text.replacen(listen, &format!("{listen}\nroles = [\"serve\"]"), 1);
    }
    let clock = Arc::new(OffsetClock::at(now_ms()));
    let reg = common::start_text_clocked(b, dir, &text, types, clock.clone()).await;
    (reg, clock)
}

async fn proxy(reg: &Reg, name: &str, url: &str) -> registry_store::Repository {
    julia::proxy(reg, name, url, json!({})).await;
    let store = &reg.state().store;
    let org = store.org_by_name("default").await.unwrap().unwrap();
    let repo = store.repository_by_name(org.id, name).await.unwrap();
    repo.unwrap()
}

/// A client's read of the proxy's `registries`, which holds for its first
/// sync and lets it go on.
fn read(reg: &Reg, repo: &registry_store::Repository) {
    let (repos, repo) = (reg.state().repos.clone(), repo.clone());
    tokio::spawn(async move {
        let _ = repos.prepare_proxy_root(&repo).await;
    });
}

async fn synced(reg: &Reg, repo: &registry_store::Repository) -> Option<i64> {
    let at = reg.state().store.upstream_checked_at(repo.id, "").await;
    at.unwrap()
}

/// Waits until each has synced after `since`, at most `most`.
async fn all_sync(
    b: Backend,
    reg: &Reg,
    repos: &[&registry_store::Repository],
    since: Option<i64>,
    most: Duration,
) {
    let started = Instant::now();
    loop {
        let mut left = Vec::new();
        for repo in repos {
            if synced(reg, repo).await <= since {
                left.push(repo.name.clone());
            }
        }
        if left.is_empty() {
            return;
        }
        assert!(started.elapsed() < most, "{b:?}: never synced: {left:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until `n` sync jobs went back to the queue.
async fn sent_back(reg: &Reg, n: usize) {
    let back =
        |j: &&Value| j["state"] == "queued" && j["not_before"].as_str() > j["created_at"].as_str();
    while reg.jobs("proxy.sync").await.iter().filter(back).count() < n {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The two states in which every sync of a process stopped for good while
/// waiting syncs could hold memory: a due job first in line with two reads
/// behind it; and a job that was first for a moment, while the queue was
/// late.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_free_turn_is_taken_whoever_waits() {
    for b in backends() {
        let g = general().await;
        let (reg, clock) = start(b, true, "").await;
        let repos = reg.state().repos.clone();
        let a = proxy(&reg, "a", &g.up.url).await;
        all_sync(b, &reg, &[&a], None, Duration::from_secs(60)).await;
        let was = synced(&reg, &a).await;
        let turn = repos.hold_index_turn(RepoId::new()).unwrap();
        clock.set(now_ms() + 3 * DAY_MS);
        sent_back(&reg, 1).await;
        let late = proxy(&reg, "late", &g.up.url).await;
        sent_back(&reg, 2).await;
        let (c, d) = (
            proxy(&reg, "c", &g.up.url).await,
            proxy(&reg, "d", &g.up.url).await,
        );
        read(&reg, &c);
        read(&reg, &d);
        // No worker is free for half a minute, once: the jobs before them
        // are late, and a read makes one first for a moment.
        clock.set(now_ms() + 3 * DAY_MS - 30_000);
        tokio::time::sleep(Duration::from_secs(17)).await;
        read(&reg, &late);
        tokio::time::sleep(Duration::from_secs(4)).await;
        clock.set(now_ms() + 3 * DAY_MS);
        drop(turn);
        let most = Duration::from_secs(90);
        all_sync(b, &reg, &[&a], was, most).await;
        all_sync(b, &reg, &[&late, &c, &d], None, most).await;
        reg.stop().await;
        g.up.stop();
    }
}

/// A sync asks its upstream for nothing before its turn, whether a read or
/// a job wants it, and reads each document once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_downloaded_before_the_turn() {
    for b in backends() {
        let (reg, clock) = start(b, true, "").await;
        let repos = reg.state().repos.clone();
        let turn = repos.hold_index_turn(RepoId::new()).unwrap();
        let mut waiting: Vec<(General, registry_store::Repository)> = Vec::new();
        for i in 0..3 {
            let g = general().await;
            // One server names the registry's length first; the others here
            // send it in chunks.
            if i == 0 {
                g.up.pace(Pace::Sized);
            }
            let repo = proxy(&reg, &format!("p{i}"), &g.up.url).await;
            if i > 0 {
                read(&reg, &repo);
            }
            waiting.push((g, repo));
        }
        sent_back(&reg, 3).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        for (g, repo) in &waiting {
            assert_eq!(g.up.requests(), 0, "{b:?}: {}", repo.name);
        }
        // The jobs are due; and the leases of the reads' first syncs ran out
        // while they waited: those end without a download.
        clock.set(now_ms() + 30_000);
        drop(turn);
        for (g, repo) in &waiting {
            all_sync(b, &reg, &[repo], None, Duration::from_secs(60)).await;
            assert_eq!(g.up.hits("/registries"), 1, "{b:?}: {}", repo.name);
            assert_eq!(g.up.requests(), 2, "{b:?}: {}", repo.name);
            let url = format!("{}/registry/{GENERAL_UUID}/{}", g.up.url, g.up.current().0);
            let sent = reqwest::get(url).await.unwrap();
            assert_eq!(sent.content_length().is_some(), repo.name == "p0");
        }
        reg.stop().await;
        for (g, _) in waiting {
            g.up.stop();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_registry_is_downloaded_at_a_time() {
    for b in backends() {
        let g = general().await;
        g.up.pace(Pace::Late(100));
        let (reg, _clock) = start(b, false, "").await;
        let mut all = Vec::new();
        for i in 0..8 {
            let repo = proxy(&reg, &format!("p{i}"), &g.up.url).await;
            read(&reg, &repo);
            all.push(repo);
        }
        let all: Vec<&registry_store::Repository> = all.iter().collect();
        all_sync(b, &reg, &all, None, Duration::from_secs(90)).await;
        assert_eq!(g.up.most_flying(), 1, "{b:?}");
        reg.stop().await;
        g.up.stop();
    }
}

/// Whether another node could take the proxy's first sync now.
async fn lease_is_free(reg: &Reg, repo: &registry_store::Repository) -> bool {
    let (store, name) = (&reg.state().store, format!("proxy.first_sync:{}", repo.id));
    let now = now_ms();
    let got = store.acquire_lease(&name, "another", 60_000, now).await;
    let got = got.unwrap().is_some();
    if got {
        store.release_lease(&name, "another", now).await.unwrap();
    }
    got
}

/// However slowly an upstream sends, or not at all, its sync ends in time,
/// both documents counted, and the next in line has the turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_upstream_keeps_the_turn_no_longer_than_it_may() {
    for b in backends() {
        let (reg, _clock) = start(b, false, "[proxy]\nindex_timeout = \"3s\"\n").await;
        let repos = reg.state().repos.clone();
        for (i, (delay, pace)) in [
            (0, Pace::Trickle),
            (0, Pace::Stall),
            (2_000, Pace::Late(2_000)),
        ]
        .into_iter()
        .enumerate()
        {
            let (slow, good) = (general().await, general().await);
            slow.up.delay_registries(delay);
            slow.up.pace(pace);
            let bad = proxy(&reg, &format!("bad{i}"), &slow.up.url).await;
            let next = proxy(&reg, &format!("next{i}"), &good.up.url).await;
            let started = Instant::now();
            let sync = tokio::spawn({
                let (repos, bad) = (repos.clone(), bad.clone());
                async move { repos.sync_index(&bad).await }
            });
            while slow.up.hits("/registries") == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let after = repos.sync_index(&next).await;
            let e = sync.await.unwrap().unwrap_err();
            let said = format!("{e} {:?}", e.detail);
            assert!(said.contains("index_timeout"), "{b:?} {i}: {said}");
            assert!(after.unwrap(), "{b:?} {i}");
            assert!(started.elapsed() < Duration::from_secs(20), "{b:?} {i}");
            assert!(lease_is_free(&reg, &bad).await, "{b:?} {i}");
            assert_eq!(synced(&reg, &bad).await, None);
            slow.up.stop();
            good.up.stop();
        }
        reg.stop().await;
    }
}

/// A sync given up while it downloads or parses keeps the turn until its
/// memory is gone, and no longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_given_up_keeps_the_turn_with_its_memory() {
    // Takes seconds to parse, to be refused.
    let values: String = (0..330_000).map(|i| format!("k{i}=1\n")).collect();
    let files = std::collections::BTreeMap::from([("Registry.toml".into(), values.into_bytes())]);
    let heavy = registry_eco_julia::render::tarball(&files).unwrap();
    for b in backends() {
        let (reg, _clock) = start(b, false, "[proxy]\nindex_timeout = \"5s\"\n").await;
        let repos = reg.state().repos.clone();
        for parses in [false, true] {
            let g = general().await;
            if parses {
                g.up.serve_packed(GENERAL_UUID, &"a".repeat(40), heavy.clone());
            } else {
                g.up.pace(Pace::Stall);
            }
            let repo = proxy(&reg, &format!("given-up-{parses}"), &g.up.url).await;
            let sync = tokio::spawn({
                let (repos, repo) = (repos.clone(), repo.clone());
                async move { repos.sync_index(&repo).await }
            });
            while g.up.requests() < 2 || (parses && g.up.flying() > 0) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            sync.abort();
            assert!(sync.await.unwrap_err().is_cancelled());
            let next = RepoId::new();
            assert!(repos.hold_index_turn(next).is_none(), "{b:?} {parses}");
            let started = Instant::now();
            while repos.hold_index_turn(next).is_none() {
                assert!(
                    started.elapsed() < Duration::from_secs(60),
                    "{b:?} {parses}"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(lease_is_free(&reg, &repo).await, "{b:?} {parses}");
            g.up.stop();
        }
        reg.stop().await;
    }
}

/// A sync that has the turn too long is stopped: it writes nothing more,
/// and the turn and its lease are free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_that_takes_too_long_is_stopped() {
    let mut reg_toml = format!("name = \"General\"\nuuid = \"{GENERAL_UUID}\"\n[packages]\n");
    let mut files = std::collections::BTreeMap::new();
    for i in 0..20_000 {
        reg_toml +=
            &format!("7876af07-990d-54b4-ab0e-{i:012x} = {{ name = \"P{i}\", path = \"P{i}\" }}\n");
        let versions = format!("[\"1.0.0\"]\ngit-tree-sha1 = \"{i:040x}\"\n");
        files.insert(format!("P{i}/Versions.toml"), versions.into_bytes());
    }
    files.insert("Registry.toml".to_owned(), reg_toml.into_bytes());
    let long = registry_eco_julia::render::tarball(&files).unwrap();
    for b in backends() {
        let up = FakePkgServer::start().await;
        up.serve_packed(GENERAL_UUID, &"a".repeat(40), long.clone());
        let (reg, _clock) = start(b, false, "").await;
        let repo = proxy(&reg, "long", &up.url).await;
        let repos = reg.state().repos.clone();
        let short = repos.clone().with_max_turn(Duration::from_secs(1));
        let sync = tokio::time::timeout(Duration::from_secs(45), short.sync_index(&repo));
        let e = sync.await.expect("it is never stopped").unwrap_err();
        assert!(e.message.contains("was stopped"), "{b:?}: {e}");
        let said = e.detail.unwrap_or_default()["reason"].to_string();
        assert!(said.contains("was stopped"), "{b:?}: {said}");
        let next = RepoId::new();
        let started = Instant::now();
        while repos.hold_index_turn(next).is_none() {
            assert!(started.elapsed() < Duration::from_secs(60), "{b:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(lease_is_free(&reg, &repo).await, "{b:?}");
        let store = reg.state().store.clone();
        let known = async || store.upstream_weights(repo.id).await.unwrap().len();
        let before = known().await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(known().await, before, "{b:?}: it goes on writing");
        assert_eq!(synced(&reg, &repo).await, None, "{b:?}");
        reg.stop().await;
        up.stop();
    }
}

/// The first render of the root is part of the turn, and waits when another
/// node renders the same packages. One that hangs there ends the sync here
/// in the end, and all it holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_root_render_that_hangs_elsewhere_ends_with_its_turn() {
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, false, "").await;
        let repos = reg.state().repos.clone();
        let store = reg.state().store.clone();
        let repo = proxy(&reg, "hangs", &g.up.url).await;
        let fill = format!("index.fill:{}", repo.id);
        let got = store
            .acquire_lease(&fill, "another", DAY_MS, now_ms())
            .await;
        got.unwrap().expect("nobody has it");
        let short = repos.clone().with_max_turn(Duration::from_secs(5));
        let sync = tokio::time::timeout(Duration::from_secs(45), short.sync_index(&repo));
        let e = sync.await.expect("it is never stopped").unwrap_err();
        assert!(e.message.contains("was stopped"), "{b:?}: {e}");
        let known = store.upstream_weights(repo.id).await.unwrap();
        assert!(!known.is_empty(), "{b:?}: it was at the render");
        assert_eq!(synced(&reg, &repo).await, None);
        let turn = repos.hold_index_turn(RepoId::new());
        assert!(turn.is_some(), "{b:?}: the turn");
        drop(turn);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(lease_is_free(&reg, &repo).await, "{b:?}: the lease");
        // The other node is through: the next sync goes on from there.
        store
            .release_lease(&fill, "another", now_ms())
            .await
            .unwrap();
        repos.sync_index(&repo).await.unwrap();
        assert!(synced(&reg, &repo).await.is_some(), "{b:?}");
        reg.stop().await;
        g.up.stop();
    }
}

/// A proxy of a proxy of the same process, which never synced: the outer
/// has the turn while it asks the inner, whose first sync waits for it.
/// The inner's read ends with its hold, and then both sync.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_of_this_process_that_never_synced_is_no_deadlock() {
    for b in backends() {
        let g = general().await;
        let (reg, _clock) = start(b, false, "[proxy]\nindex_timeout = \"5s\"\n").await;
        let repos = reg.state().repos.clone();
        let inner = proxy(&reg, "inner", &g.up.url).await;
        let outer = proxy(&reg, "outer", &format!("{}/default/inner", reg.base)).await;
        assert!(repos.sync_index(&outer).await.is_err(), "{b:?}");
        all_sync(b, &reg, &[&inner], None, Duration::from_secs(60)).await;
        assert!(repos.sync_index(&outer).await.unwrap(), "{b:?}");
        reg.stop().await;
        g.up.stop();
    }
}

/// `julia`, whose renders of `Dep` go on while they are `held`.
struct Held {
    julia: registry_eco_julia::JuliaType,
    held: Arc<AtomicBool>,
    began: Arc<AtomicBool>,
}

/// Lets the renders end, also when the test fails: its runtime waits for
/// them.
struct LetGo(Arc<AtomicBool>);

impl Drop for LetGo {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

mod held {
    use registry_repo::types::*;
    use registry_types::Error;
    use serde_json::Value;
    use std::sync::atomic::Ordering;

    impl RepoType for super::Held {
        fn manifest(&self) -> &Manifest {
            self.julia.manifest()
        }
        fn routes(&self) -> &[Route] {
            self.julia.routes()
        }
        fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
            self.julia.normalise_name(raw)
        }
        fn validate(
            &self,
            up: &UploadInput,
            archive: &ArchiveReader,
        ) -> Result<ValidatedArtifact, TypeError> {
            self.julia.validate(up, archive)
        }
        fn facts(&self, a: &ValidatedArtifact, ar: &ArchiveReader) -> Result<Value, TypeError> {
            self.julia.facts(a, ar)
        }
        fn render_package(
            &self,
            ctx: &RenderCtx,
            package: &str,
            files: &[MemberFileView],
        ) -> Result<Vec<Doc>, TypeError> {
            while package == "Dep" && self.held.load(Ordering::SeqCst) {
                self.began.store(true, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            self.julia.render_package(ctx, package, files)
        }
        fn render_root(&self, ctx: &RenderCtx, names: &[String]) -> Result<Vec<Doc>, TypeError> {
            self.julia.render_root(ctx, names)
        }
        fn package_doc_keys(&self, package: &str) -> Vec<(String, String)> {
            self.julia.package_doc_keys(package)
        }
        fn shape_error(&self, e: &Error) -> ShapedError {
            self.julia.shape_error(e)
        }
        fn upstream(&self) -> Option<&dyn UpstreamCodec> {
            self.julia.upstream()
        }
        fn derive_root(&self, ctx: &RenderCtx, parts: &PartTexts) -> Result<Vec<Doc>, TypeError> {
            self.julia.derive_root(ctx, parts)
        }
        fn derived_doc_keys(&self) -> Vec<DerivedKeys> {
            self.julia.derived_doc_keys()
        }
    }
}

/// A decision about a file of `Dep`: its render reads it, so no group has
/// the package.
async fn decide(reg: &Reg, repo: &registry_store::Repository) {
    let now = now_ms();
    let digest = registry_blob::digest_of(b"Dep");
    let artifact = registry_store::Artifact {
        id: registry_types::id::ArtifactId::new(),
        created_at: now,
        digest,
        repo_type: repo.repo_type.clone(),
        package: "Dep".to_owned(),
        version: "9.0.0".to_owned(),
        filename: "Dep-9.0.0.tar.gz".to_owned(),
        media_type: "application/gzip".to_owned(),
        size: 3,
        purl: "pkg:julia/Dep@9.0.0".to_owned(),
        facts: json!({}),
        script_digest: None,
    };
    let write = registry_store::StageWrite {
        blob: registry_store::Blob {
            digest,
            size: 3,
            created_at: now,
        },
        decision: registry_store::Decision {
            id: registry_types::id::DecisionId::new(),
            created_at: now,
            updated_at: now,
            revision: 1,
            repo_id: repo.id,
            artifact_id: artifact.id,
            policy_revision: "builtin:required-clean@1".to_owned(),
            current: true,
            state: registry_types::DecisionState::Quarantined,
            reason: None,
            flagged: false,
            package: artifact.package.clone(),
            version: artifact.version.clone(),
            filename: artifact.filename.clone(),
            not_before: None,
            publish_basis: None,
            published_required: None,
            derived_from: None,
            superseded_by: None,
        },
        artifact,
        hold: None,
    };
    let store = &reg.state().store;
    registry_store::LifecycleRepo::stage(store, &write, registry_store::Outbox::new(), now)
        .await
        .unwrap();
}

/// A first sync renders its packages while it has the turn. What still
/// renders when it is stopped keeps the turn, in a group or by itself, and
/// no longer than it renders; the next sync goes on from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packages_being_rendered_keep_the_turn() {
    for b in backends() {
        let g = general().await;
        let (held, began) = (Arc::<AtomicBool>::default(), Arc::<AtomicBool>::default());
        let _end = LetGo(held.clone());
        let types = registry_server::app::type_registry();
        types.replace(Arc::new(Held {
            julia: registry_eco_julia::JuliaType::new(),
            held: held.clone(),
            began: began.clone(),
        }));
        let (reg, _clock) = start_with(b, false, "", types).await;
        let repos = reg.state().repos.clone();
        for (name, alone, given_up) in [
            ("group", false, true),
            ("group-too-long", false, false),
            ("alone", true, true),
        ] {
            let repo = proxy(&reg, name, &g.up.url).await;
            if alone {
                decide(&reg, &repo).await;
            }
            held.store(true, Ordering::SeqCst);
            began.store(false, Ordering::SeqCst);
            let most = Duration::from_secs(if given_up { 600 } else { 5 });
            let sync = tokio::spawn({
                let (repos, repo) = (repos.clone().with_max_turn(most), repo.clone());
                async move { repos.sync_index(&repo).await }
            });
            let started = Instant::now();
            while !began.load(Ordering::SeqCst) {
                assert!(started.elapsed() < Duration::from_secs(60), "{b:?} {name}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if given_up {
                sync.abort();
                assert!(sync.await.unwrap_err().is_cancelled());
            } else {
                let e = sync.await.unwrap().unwrap_err();
                assert!(e.message.contains("was stopped"), "{b:?} {name}: {e}");
            }
            // What was only waiting is gone by now.
            tokio::time::sleep(Duration::from_millis(500)).await;
            let next = RepoId::new();
            assert!(repos.hold_index_turn(next).is_none(), "{b:?} {name}");
            held.store(false, Ordering::SeqCst);
            let started = Instant::now();
            while repos.hold_index_turn(next).is_none() {
                assert!(started.elapsed() < Duration::from_secs(60), "{b:?} {name}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(synced(&reg, &repo).await, None, "{b:?} {name}");
            repos.sync_index(&repo).await.unwrap();
            assert!(synced(&reg, &repo).await.is_some(), "{b:?} {name}");
        }
        reg.stop().await;
        g.up.stop();
    }
}

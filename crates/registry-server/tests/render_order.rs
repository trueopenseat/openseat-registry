//! Of two renders of one document the one that began later is kept,
//! whichever stores last (AD-13), also when what they read changed without
//! an event, so that both began at one `seq`.
//!
//! A `julia` proxy's first sync showed it (E09 story 3, review finding E5):
//! a root render begun before the sync, stored after it, left the synced
//! proxy answering `/registries` with 200 and nothing in it. The rule is
//! the store's, so it is checked for a type that assembles its root from
//! its packages' parts (`cran`), for a virtual, and between two nodes too.
//!
//! Nothing here waits on luck: the late render is held, by the clock it is
//! given, after it has read what it renders and before it stores it.

#![cfg(feature = "test-fixtures")]

mod common;

use common::cran_upstream::CranUpstream;
use common::julia_upstream::general;
use common::{Backend, Reg, backends, julia};
use registry_store::{IndexDocRepo, ObservedFile, Outbox, RepositoryRepo, UpstreamRepo};
use registry_types::id::RepoId;
use registry_types::time::{Clock, Millis, SharedClock, now_ms};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::cell::Cell;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const R_SCANNER: &str = r#"
[scanners.stub]
required = true
media_types = ["application/vnd.openseat.cran.source", "application/vnd.openseat.cran.binary"]
egress = "none"
"#;

const WAIT: Duration = Duration::from_secs(60);

tokio::task_local! {
    /// In a task whose render is held: how often it has asked the time.
    static ASKED: Cell<u32>;
}

/// The system clock, but a task under [`ASKED`] is held as it asks the
/// time for the second time: a render asks as it begins, then as it
/// stores its first document.
#[derive(Default)]
struct Holding {
    /// How many are held, and whether they may go on.
    state: Mutex<(usize, bool)>,
    changed: Condvar,
}

impl Holding {
    /// Waits until `n` renders are held.
    fn wait_held(&self, n: usize) {
        let s = self.state.lock().unwrap();
        let (s, late) = tokio::task::block_in_place(|| {
            self.changed
                .wait_timeout_while(s, WAIT, |s| s.0 < n)
                .unwrap()
        });
        assert!(!late.timed_out(), "{} of {n} renders held", s.0);
    }

    fn let_go(&self) {
        self.state.lock().unwrap().1 = true;
        self.changed.notify_all();
    }
}

impl Clock for Holding {
    fn now(&self) -> Millis {
        let nth = ASKED.try_with(|n| n.replace(n.get() + 1) + 1);
        if nth == Ok(2) {
            let mut s = self.state.lock().unwrap();
            s.0 += 1;
            self.changed.notify_all();
            let (_s, late) = tokio::task::block_in_place(|| {
                self.changed
                    .wait_timeout_while(s, 2 * WAIT, |s| !s.1)
                    .unwrap()
            });
            assert!(!late.timed_out(), "a held render was never let go");
        }
        now_ms()
    }
}

/// Starts a root render of `repo` on `node`, to be held by its clock.
async fn begin_root(node: &Reg, repo: &Value) -> tokio::task::JoinHandle<()> {
    let state = node.state();
    let id: RepoId = repo["id"].as_str().unwrap().parse().unwrap();
    let row = state.store.repository(id).await.unwrap().unwrap();
    tokio::spawn(ASKED.scope(Cell::new(0), async move {
        state.repos.render_root(&row).await.unwrap();
    }))
}

/// One registry, or two nodes on one database and blob directory: the one
/// that serves, and the one whose render is held.
async fn nodes(b: Backend, two: bool, scanner: &str) -> (Reg, Option<Reg>, Arc<Holding>) {
    let clock = Arc::new(Holding::default());
    let types = registry_server::app::type_registry;
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text_with(b, dir.path(), scanner).await;
    let first = common::start_text_clocked(b, dir, &text, types(), clock.clone()).await;
    let second = if two {
        let dir = tempfile::tempdir().unwrap();
        let c: SharedClock = clock.clone();
        Some(common::start_text_clocked(b, dir, &text, types(), c).await)
    } else {
        None
    };
    (first, second, clock)
}

async fn text(reg: &Reg, path: &str) -> String {
    let r = reg.get(path).await;
    assert_eq!(r.status, StatusCode::OK, "{path}");
    String::from_utf8(r.body).unwrap()
}

/// E5: the first read of a new proxy is served what its first sync listed,
/// and so is every read after a root render that began before the sync has
/// stored what it had: nothing. On one node, and with the late render on
/// another.
async fn a_late_root_does_not_empty_the_registry(two: bool) {
    for b in backends() {
        if two && b == Backend::Sqlite {
            // One process has a SQLite store.
            continue;
        }
        {
            let g = general().await;
            // The first sync cannot end before the held render has begun.
            g.up.delay_registries(120_000);
            let (reg, other, clock) = nodes(b, two, &julia::scanner()).await;
            let p = julia::proxy(&reg, "general", &g.up.url, json!({})).await;
            let late = begin_root(other.as_ref().unwrap_or(&reg), &p).await;
            clock.wait_held(1);

            g.up.delay_registries(0);
            let path = "/default/general/registries";
            let first = text(&reg, path).await;
            assert!(first.starts_with("/registry/"), "{b:?}: {first:?}");
            // And every render the sync asked for: none is left to come,
            // so nothing but the order can be right about the late one.
            reg.settle().await;
            assert_eq!(text(&reg, path).await, first, "{b:?}");

            clock.let_go();
            late.await.unwrap();
            assert_eq!(text(&reg, path).await, first, "{b:?}, two nodes: {two}");
            g.up.stop();
            if let Some(o) = other {
                o.stop().await;
            }
            reg.stop().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_root_render_begun_before_the_first_sync_does_not_empty_the_registry() {
    a_late_root_does_not_empty_the_registry(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn nor_does_one_on_another_node() {
    a_late_root_does_not_empty_the_registry(true).await;
}

/// A CRAN proxy `cran` of `up`, and a virtual `all` over it: their repository
/// objects.
async fn cran_and_virtual(reg: &Reg, up: &CranUpstream) -> [Value; 2] {
    let org = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(org.status.is_success() || org.status == StatusCode::CONFLICT);
    let mut made = Vec::new();
    for (name, kind, config) in [
        ("cran", "proxy", json!({ "upstream": { "url": up.url } })),
        ("all", "virtual", json!({ "members": ["cran"] })),
    ] {
        let body = json!({ "name": name, "kind": kind, "repo_type": "cran",
                           "visibility": "public", "config": config });
        let r = reg.post("/api/v1/orgs/default/repos", body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        made.push(r.json());
    }
    made.try_into().unwrap()
}

const PATHS: [&str; 2] = [
    "/default/cran/src/contrib/PACKAGES",
    "/default/all/src/contrib/PACKAGES",
];

/// An index sync writes no event either: a root of an aggregating type (0),
/// and that of a virtual over it (1), rendered from the listing before the
/// sync and stored after it, does not take the new package off again.
async fn a_late_root_keeps_what_a_sync_listed(which: usize) {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("older", "1.0", "");
        let (reg, _, clock) = nodes(b, false, R_SCANNER).await;
        let made = cran_and_virtual(&reg, &up).await;
        for p in PATHS {
            reg.wait_text(p, |t| t.contains("Package: older")).await;
        }
        reg.settle().await;

        let late = begin_root(&reg, &made[which]).await;
        clock.wait_held(1);
        up.add_package("newer", "1.0", "");
        let state = reg.state();
        let id: RepoId = made[0]["id"].as_str().unwrap().parse().unwrap();
        let proxy = state.store.repository(id).await.unwrap().unwrap();
        assert!(state.repos.sync_index(&proxy).await.unwrap());
        for p in PATHS {
            reg.wait_text(p, |t| t.contains("Package: newer")).await;
        }
        reg.settle().await;
        let now = text(&reg, PATHS[which]).await;

        clock.let_go();
        late.await.unwrap();
        assert_eq!(text(&reg, PATHS[which]).await, now, "{b:?}");
        up.stop();
        drop(state);
        reg.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_late_proxy_root_keeps_what_a_sync_listed() {
    a_late_root_keeps_what_a_sync_listed(0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_late_virtual_root_keeps_what_a_sync_listed() {
    a_late_root_keeps_what_a_sync_listed(1).await;
}

/// The repository's settings are among what a render reads after it began:
/// one that begins last, for a caller that read the repository before an
/// administrator disallowed a package, does not list the package.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_render_goes_by_the_settings_there_are_when_it_begins() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("kept", "1.0", "");
        up.add_package("disallowed", "1.0", "");
        let (reg, _, _) = nodes(b, false, R_SCANNER).await;
        let [_, all] = cran_and_virtual(&reg, &up).await;
        reg.wait_text(PATHS[1], |t| t.contains("Package: disallowed"))
            .await;
        let state = reg.state();
        let id: RepoId = all["id"].as_str().unwrap().parse().unwrap();
        // What a read held for a member's sync still has in hand.
        let before = state.store.repository(id).await.unwrap().unwrap();
        let config = json!({ "members": ["cran"], "allowlist": ["kept"] });
        let rev = &all["revision"];
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/all",
                json!({ "revision": rev, "config": config }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.wait_text(PATHS[1], |t| !t.contains("disallowed")).await;
        reg.settle().await;

        state.repos.render_root(&before).await.unwrap();
        let now = text(&reg, PATHS[1]).await;
        assert!(now.contains("Package: kept"), "{b:?}: {now}");
        assert!(!now.contains("disallowed"), "{b:?}: {now}");
        up.stop();
        drop(state);
        reg.stop().await;
    }
}

/// What a proxy lists is a setting too (`index_mode`): changing it renders
/// the proxy's documents, with no sync or package change to do it.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_changed_index_mode_renders_the_proxy() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("unfetched", "1.0", "");
        let (reg, _, _) = nodes(b, false, R_SCANNER).await;
        let [cran, _] = cran_and_virtual(&reg, &up).await;
        for p in PATHS {
            reg.wait_text(p, |t| t.contains("Package: unfetched")).await;
        }
        reg.settle().await;
        let config =
            json!({ "upstream": { "url": up.url }, "proxy": { "index_mode": "scanned_only" } });
        let rev = &cran["revision"];
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/cran",
                json!({ "revision": rev, "config": config }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        for p in PATHS {
            reg.wait_text(p, |t| !t.contains("unfetched")).await;
        }
        up.stop();
        reg.stop().await;
    }
}

/// A registry whose stored `registries` was emptied before renders had an
/// order is right again after its next sync, though nothing changed
/// upstream: a read once the refresh gap has passed starts one, and so does
/// the daily sync.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn an_emptied_registry_recovers_at_the_next_sync() {
    for b in backends() {
        let g = general().await;
        let (reg, _, _) = nodes(b, false, &julia::scanner()).await;
        let p = julia::proxy(&reg, "general", &g.up.url, json!({})).await;
        let path = "/default/general/registries";
        let good = text(&reg, path).await;
        reg.settle().await;
        // As the old build left it: its own insert, at the seq in place.
        let mut db = common::writable_db(&reg).await;
        let empty = common::sha256_hex(b"");
        let state = reg.state();
        let id: RepoId = p["id"].as_str().unwrap().parse().unwrap();
        for sql in [
            format!(
                "INSERT INTO blobs (digest, size, created_at) VALUES ('sha256:{empty}', 0, 0)
                 ON CONFLICT (digest) DO NOTHING"
            ),
            format!(
                "UPDATE index_docs SET digest = 'sha256:{empty}'
                 WHERE repo_id = '{id}' AND doc_key = 'registries'"
            ),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(&mut db)
                .await
                .unwrap();
        }
        let blob = reg
            .blob_dir()
            .join("sha256")
            .join(&empty[..2])
            .join(&empty[2..4])
            .join(&empty);
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(&blob, b"").unwrap();
        assert_eq!(text(&reg, path).await, "", "{b:?}");

        let proxy = state.store.repository(id).await.unwrap().unwrap();
        let changed = state.repos.sync_index(&proxy).await.unwrap();
        assert!(!changed, "{b:?}: nothing changed upstream");
        assert_eq!(reg.wait_text(path, |t| !t.is_empty()).await, good, "{b:?}");
        g.up.stop();
        drop(state);
        reg.stop().await;
    }
}

/// A closed day's documents are stored once, for good, and a day has a view
/// of a proxy from its first observation on. So a first sync records which
/// registry it is before any package: a day that closes in between has the
/// registry's identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_first_sync_records_the_registry_before_its_packages() {
    for b in backends() {
        let g = general().await;
        let (reg, _, _) = nodes(b, false, &julia::scanner()).await;
        let p = julia::proxy(&reg, "general", &g.up.url, json!({})).await;
        text(&reg, "/default/general/registries").await;
        let id: RepoId = p["id"].as_str().unwrap().parse().unwrap();
        // Row ids rise in the order the rows were written.
        let rows = reg.state().store.all_upstream_files(id).await.unwrap();
        let first = rows.iter().min_by_key(|r| r.id).unwrap();
        assert!(rows.len() > 1);
        assert_eq!(first.package, "", "{b:?}: the sync record comes first");
        g.up.stop();
        reg.stop().await;
    }
}

/// Until that first sync is done, a virtual over the proxy does not list
/// what there is of its registry: a client would keep the part for the
/// whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_virtual_lists_no_part_of_a_first_sync() {
    for b in backends() {
        let g = general().await;
        let (reg, _, _) = nodes(b, false, &julia::scanner()).await;
        // What a first sync writes, taken from one that ended.
        let done = julia::proxy(&reg, "done", &g.up.url, json!({})).await;
        text(&reg, "/default/done/registries").await;
        g.up.delay_registries(120_000);
        let half = julia::proxy(&reg, "half", &g.up.url, json!({})).await;
        let all = julia::virtual_of(&reg, "all", &["half"]).await;
        let id = |v: &Value| -> RepoId { v["id"].as_str().unwrap().parse().unwrap() };
        let state = reg.state();
        let rows = state.store.all_upstream_files(id(&done)).await.unwrap();
        for package in ["", "Dep"] {
            let files: Vec<ObservedFile> = rows
                .iter()
                .filter(|r| r.package == package)
                .map(|r| ObservedFile {
                    version: r.version.clone(),
                    filename: r.filename.clone(),
                    url: r.url.clone(),
                    upstream_sha256: r.upstream_sha256.clone(),
                    meta: r.meta.clone(),
                    announced: r.announced.clone(),
                })
                .collect();
            assert!(!files.is_empty());
            state
                .store
                .observe_upstream_listed(id(&half), package, &files, Outbox::new(), now_ms())
                .await
                .unwrap();
        }
        let mut digests = Vec::new();
        for v in [&half, &all] {
            let row = state.store.repository(id(v)).await.unwrap().unwrap();
            state.repos.render_root(&row).await.unwrap();
            let doc = state.store.index_doc(row.id, "registries", "default").await;
            digests.push(doc.unwrap().unwrap().digest.hex());
        }
        let nothing = common::sha256_hex(b"");
        assert_ne!(digests[0], nothing, "{b:?}: the proxy's own has the part");
        assert_eq!(digests[1], nothing, "{b:?}: the virtual lists none of it");
        // The sync that waits for the upstream ends now.
        g.up.delay_registries(0);
        g.up.stop();
        drop(state);
        reg.stop().await;
    }
}

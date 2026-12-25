//! E09 story 3: an index sync writes the packages it finds new many at a
//! time, on SQLite and (with `REGISTRY_TEST_POSTGRES_URL`) Postgres.
//!
//! - Its statements do not grow with the packages, one set for each.
//! - It is many transactions, each of whole packages with their render
//!   jobs, so that other work gets its turn; one that ends between two of
//!   them has served nothing, and the next sync finishes it.
//! - A package observed meanwhile, by a refresh or by another replica, is
//!   merged with, never overwritten.
//!
//! The registries here only serve: nothing but the test's own sync reads
//! an index, and the jobs it queues stay queued. The statements are counted
//! from sqlx's own log, process-wide, so the tests of this file take turns.

#![cfg(feature = "test-fixtures")]

mod common;

use common::cran_upstream::CranUpstream;
use common::julia_upstream::FakePkgServer;
use common::{Backend, Reg, backends};
use registry_eco_julia::fixture::GENERAL_UUID;
use registry_store::{JobRepo, OrgRepo, Repository, RepositoryRepo, UpstreamFile, UpstreamRepo};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant};
use tracing_subscriber::Layer as _;
use tracing_subscriber::layer::SubscriberExt;

static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// Every statement since it was last cleared, and `phase <name>` as each
/// phase of a sync ended.
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Log;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Log {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        #[derive(Default)]
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                match f.name() {
                    "summary" | "db.statement" => self.0.push_str(&format!("{v:?} ")),
                    "phase" => self.0.push_str(&format!("phase {v:?}").replace('"', "")),
                    _ => {}
                }
            }
        }
        let mut t = Text::default();
        event.record(&mut t);
        SEEN.lock().unwrap().push(t.0);
    }
}

/// This test's turn, its log empty.
async fn turn() -> tokio::sync::MutexGuard<'static, ()> {
    static SET: Once = Once::new();
    SET.call_once(|| {
        let targets = tracing_subscriber::filter::Targets::new()
            .with_target("sqlx::query", tracing::Level::DEBUG)
            .with_target("registry_repo::phases", tracing::Level::DEBUG);
        tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(Log.with_filter(targets)),
        )
        .unwrap();
    });
    let turn = TURN.lock().await;
    SEEN.lock().unwrap().clear();
    turn
}

/// A registry that serves and runs no job; its config.
async fn serving(b: Backend) -> (Reg, String) {
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text(b, dir.path()).await.replacen(
        "listen = \"127.0.0.1:0\"",
        "listen = \"127.0.0.1:0\"\nroles = [\"serve\"]",
        1,
    );
    (common::start_text(b, dir, &text).await, text)
}

async fn proxy(reg: &Reg, name: &str, repo_type: &str, upstream: &str) -> Repository {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "proxy", "repo_type": repo_type,
                    "config": { "upstream": { "url": upstream }, "allow_unscanned": true } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let store = reg.state().store.clone();
    let org = store.org_by_name("default").await.unwrap().unwrap();
    store
        .repository_by_name(org.id, name)
        .await
        .unwrap()
        .unwrap()
}

/// Packages `p0000`, `p0001`, … up to `n`, one version each.
fn publish(up: &CranUpstream, n: usize) {
    let bytes = registry_eco_r::fixture::source_package("p", "1.0", "");
    for i in 0..n {
        up.add(&format!("p{i:04}"), "1.0", bytes.clone());
    }
}

/// What the repository observed, by package, as it does not differ between
/// two syncs of one index.
async fn observed(reg: &Reg, repo: &Repository) -> BTreeMap<String, Vec<Value>> {
    let mut out: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let store = reg.state().store.clone();
    for f in store.all_upstream_files(repo.id).await.unwrap() {
        let UpstreamFile {
            package,
            version,
            filename,
            url,
            upstream_sha256,
            meta,
            announced,
            ..
        } = f;
        out.entry(package).or_default().push(json!([
            version,
            filename,
            url,
            upstream_sha256,
            meta,
            format!("{announced:?}")
        ]));
    }
    out
}

/// The packages the repository has a render job for.
async fn renders(reg: &Reg, repo: &Repository) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut after = None;
    loop {
        let page = reg
            .state()
            .store
            .list_jobs(None, Some("index.render"), after, 200)
            .await
            .unwrap();
        let Some(last) = page.last() else {
            out.sort();
            return out;
        };
        after = Some(last.id);
        out.extend(
            page.iter()
                .filter(|j| j.repo_id == Some(repo.id))
                .filter_map(|j| j.payload["package"].as_str().map(str::to_owned)),
        );
    }
}

/// From here on writing an observation of `package` fails; then
/// [`let_through`] ends it.
async fn refuse(reg: &Reg, package: &str) {
    let sql = match reg.backend {
        Backend::Sqlite => format!(
            "CREATE TRIGGER refuse BEFORE INSERT ON upstream_files
             WHEN NEW.package = '{package}'
             BEGIN SELECT RAISE(ABORT, 'refused'); END"
        ),
        Backend::Postgres => format!(
            "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                IF NEW.package = '{package}' THEN RAISE EXCEPTION 'refused'; END IF;
                RETURN NEW;
             END $$;
             CREATE TRIGGER refuse BEFORE INSERT ON upstream_files
             FOR EACH ROW EXECUTE FUNCTION refuse()"
        ),
    };
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(reg.state().store.writer_pool())
        .await
        .unwrap();
}

async fn let_through(reg: &Reg) {
    let sql = match reg.backend {
        Backend::Sqlite => "DROP TRIGGER refuse",
        Backend::Postgres => "DROP TRIGGER refuse ON upstream_files",
    };
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(reg.state().store.writer_pool())
        .await
        .unwrap();
}

/// Keeps every other writer waiting until the transaction ends: SQLite's
/// one writer, or on Postgres the lock that each write takes first.
async fn hold(reg: &Reg) -> sqlx::Transaction<'static, sqlx::Any> {
    let mut held = reg.state().store.writer_pool().begin().await.unwrap();
    if reg.backend == Backend::Postgres {
        sqlx::query("SELECT value FROM event_seq WHERE id = 1 FOR UPDATE")
            .execute(&mut *held)
            .await
            .unwrap();
    }
    held
}

const INDEX: &str = "src/contrib/PACKAGES";

/// The statements of a sync that finds N packages new do not grow by one
/// or more for each: the number for hundreds is that for dozens and a few
/// more. A statement a package fails this whichever it is: a read, a row, a
/// job, a transaction's own.
#[tokio::test(flavor = "multi_thread")]
async fn a_syncs_statements_do_not_grow_with_its_packages() {
    let _turn = turn().await;
    // Of every backend, before any fails the test.
    let mut over = Vec::new();
    for b in backends() {
        let up = CranUpstream::start().await;
        let (reg, _) = serving(b).await;
        publish(&up, 20);
        let few = proxy(&reg, "few", "cran", &up.url).await;
        // Of a proxy's first sync, those of its observations.
        let first = async |repo: &Repository| {
            SEEN.lock().unwrap().clear();
            reg.state().repos.sync_index(repo).await.unwrap();
            let seen = std::mem::take(&mut *SEEN.lock().unwrap());
            let at = |phase: &str| {
                seen.iter()
                    .position(|s| s == &format!("phase {phase}"))
                    .unwrap()
            };
            let observe = seen[at("load_known") + 1..at("observe")].to_vec();
            assert!(
                observe
                    .iter()
                    .any(|s| s.contains("INSERT INTO upstream_files")),
                "{observe:#?}"
            );
            observe.len()
        };
        let of_few = first(&few).await;
        publish(&up, 420);
        let many = proxy(&reg, "many", "cran", &up.url).await;
        let of_many = first(&many).await;
        assert_eq!(observed(&reg, &many).await.len(), 420);
        // SQLite takes some hundred rows a statement.
        if of_many > of_few + 12 {
            over.push(format!(
                "{b:?}: {of_many} statements for 420 packages, {of_few} for 20"
            ));
        }
        // A later sync finds 400 new packages: all its statements but the
        // read of what is known, the root's job and the sync's record.
        SEEN.lock().unwrap().clear();
        assert!(reg.state().repos.sync_index(&few).await.unwrap());
        let seen = std::mem::take(&mut *SEEN.lock().unwrap());
        assert_eq!(observed(&reg, &few).await, observed(&reg, &many).await);
        if seen.len() > of_few + 40 {
            over.push(format!("{b:?}: {} statements in a later sync", seen.len()));
        }
        reg.stop().await;
        up.stop();
    }
    assert!(over.is_empty(), "{over:#?}");
}

/// A sync that ends after some of its transactions leaves whole packages,
/// each with its render job, and a proxy that has never synced: it answers
/// an error, never a part of the index. The next sync, of another process,
/// writes the rest, and the proxy is as one whose sync was not disturbed.
#[tokio::test(flavor = "multi_thread")]
async fn a_sync_cut_off_between_its_transactions_is_finished_by_the_next() {
    let _turn = turn().await;
    for b in backends() {
        let up = CranUpstream::start().await;
        publish(&up, 520);
        let (reg, text) = serving(b).await;
        let cut = proxy(&reg, "cut", "cran", &up.url).await;
        // Of the second transaction: the first has 500 packages.
        refuse(&reg, "p0510").await;
        for _ in 0..2 {
            let r = reg.get(&format!("/default/cut/{INDEX}")).await;
            assert!(r.status.is_server_error(), "{b:?}: {}", r.status);
            let store = reg.state().store.clone();
            assert_eq!(store.upstream_checked_at(cut.id, "").await.unwrap(), None);
            let want: Vec<String> = (0..500).map(|i| format!("p{i:04}")).collect();
            let there: Vec<String> = observed(&reg, &cut).await.into_keys().collect();
            assert_eq!(there, want, "{b:?}");
            assert_eq!(renders(&reg, &cut).await, want, "{b:?}");
        }
        let_through(&reg).await;
        let reg = reg.restart(&text).await;
        let r = reg.get(&format!("/default/cut/{INDEX}")).await;
        assert_eq!(r.status, StatusCode::OK, "{b:?}");
        let whole = proxy(&reg, "whole", "cran", &up.url).await;
        let w = reg.get(&format!("/default/whole/{INDEX}")).await;
        assert_eq!(w.status, StatusCode::OK, "{b:?}");
        assert!(r.body == w.body, "{b:?}: the index of an undisturbed sync");
        let got = observed(&reg, &cut).await;
        assert_eq!(got.len(), 520);
        assert_eq!(got, observed(&reg, &whole).await);
        assert_eq!(renders(&reg, &cut).await, renders(&reg, &whole).await);
        assert_eq!(renders(&reg, &cut).await.len(), 520);
        reg.stop().await;
        up.stop();
    }
}

/// Packages of many versions fill a transaction by their files: here two
/// of 600, before the third package's. Cut off there, the sync has left its
/// record, written before any package (F576), and does not count as done.
#[tokio::test(flavor = "multi_thread")]
async fn a_transaction_is_bounded_by_files_too() {
    let _turn = turn().await;
    for b in backends() {
        let up = FakePkgServer::start().await;
        let mut reg_toml = format!("name = \"General\"\nuuid = \"{GENERAL_UUID}\"\n\n[packages]\n");
        let mut files = BTreeMap::new();
        for (i, (name, n)) in [("Aa", 600), ("Bb", 600), ("Cc", 5)].iter().enumerate() {
            let uuid = format!("{i:08}-0000-4000-8000-000000000000");
            let path = format!("{}/{name}", &name[..1]);
            reg_toml.push_str(&format!(
                "{uuid} = {{ name = \"{name}\", path = \"{path}\" }}\n"
            ));
            files.insert(
                format!("{path}/Package.toml"),
                format!("name = \"{name}\"\nuuid = \"{uuid}\"\n").into_bytes(),
            );
            let versions: String = (0..*n)
                .map(|v| format!("[\"0.{v}.0\"]\ngit-tree-sha1 = \"{i:08x}{v:032x}\"\n\n"))
                .collect();
            files.insert(format!("{path}/Versions.toml"), versions.into_bytes());
        }
        files.insert("Registry.toml".to_owned(), reg_toml.into_bytes());
        up.serve_registry_files(files);
        let (reg, _) = serving(b).await;
        let repo = proxy(&reg, "general", "julia", &up.url).await;
        refuse(&reg, "Cc").await;
        reg.state().repos.sync_index(&repo).await.unwrap_err();
        let there: Vec<(String, usize)> = observed(&reg, &repo)
            .await
            .into_iter()
            .map(|(p, f)| (p, f.len()))
            .collect();
        assert_eq!(
            there,
            [
                (String::new(), 1),
                ("Aa".to_owned(), 600),
                ("Bb".to_owned(), 600)
            ],
            "{b:?}"
        );
        let store = reg.state().store.clone();
        assert_eq!(store.upstream_checked_at(repo.id, "").await.unwrap(), None);
        reg.stop().await;
        up.stop();
    }
}

/// A package observed after the sync read what is known and before it
/// wrote: a refresh recorded an archived version of `p0001`. The sync keeps
/// it, merged as it would have been had the sync known it, and writes the
/// rest as ever. `p0002`, which another replica's sync of the same index
/// recorded meanwhile, it leaves as it is: that write queued the render.
#[tokio::test(flavor = "multi_thread")]
async fn a_package_observed_during_a_sync_is_merged_with() {
    let _turn = turn().await;
    for b in backends() {
        let up = CranUpstream::start().await;
        publish(&up, 3);
        let (reg, _) = serving(b).await;
        let other = proxy(&reg, "other", "cran", &up.url).await;
        reg.state().repos.sync_index(&other).await.unwrap();
        let repo = proxy(&reg, "cran", "cran", &up.url).await;
        // The sync waits before its write.
        let mut held = hold(&reg).await;
        SEEN.lock().unwrap().clear();
        let (state, r) = (reg.state(), repo.clone());
        let sync = tokio::spawn(async move { state.repos.sync_index(&r).await });
        let end = Instant::now() + Duration::from_secs(60);
        while !SEEN.lock().unwrap().iter().any(|s| s == "phase load_known") {
            assert!(Instant::now() < end, "the sync read what is known");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let archived = format!("{}/src/contrib/Archive/p0001/p0001_0.9.tar.gz", up.url);
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO upstream_files (id, repo_id, package, version, filename, url,
                observed_at, refreshed_at)
             VALUES ('{}', '{}', 'p0001', '0.9', 'p0001_0.9.tar.gz', '{archived}', 1, 1)",
            registry_types::id::RowId::new(),
            repo.id
        )))
        .execute(&mut *held)
        .await
        .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO upstream_files (id, repo_id, package, version, filename, url, meta,
                observed_at, refreshed_at, yanked, prerelease)
             SELECT '{}', '{}', package, version, filename, url, meta, 1, 1, yanked, prerelease
             FROM upstream_files WHERE repo_id = '{}' AND package = 'p0002'",
            registry_types::id::RowId::new(),
            repo.id,
            other.id
        )))
        .execute(&mut *held)
        .await
        .unwrap();
        held.commit().await.unwrap();
        assert!(sync.await.unwrap().unwrap(), "changed");
        let store = reg.state().store.clone();
        let rows = store.upstream_files(repo.id, "p0001").await.unwrap();
        let versions: Vec<&str> = rows.iter().map(|f| f.version.as_str()).collect();
        assert_eq!(versions, ["0.9", "1.0"], "{b:?}");
        assert_eq!(rows[0].url, archived);
        assert_eq!(rows[0].meta["archived"], true, "{b:?}: {:?}", rows[0]);
        assert_eq!(observed(&reg, &repo).await.len(), 3);
        assert_eq!(observed(&reg, &repo).await["p0002"].len(), 1);
        let same = store.upstream_files(repo.id, "p0002").await.unwrap();
        assert_eq!(same[0].refreshed_at, 1, "{b:?}: not written again");
        assert_eq!(renders(&reg, &repo).await, ["p0000", "p0001"], "{b:?}");
        reg.stop().await;
        up.stop();
    }
}

/// The other way round: a refresh of a package reads what is known, and
/// before it writes another replica's sync records the package. The refresh
/// found nothing of its own to add, and takes nothing away.
#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_takes_nothing_a_sync_wrote_meanwhile() {
    let _turn = turn().await;
    for b in backends() {
        let up = CranUpstream::start().await;
        publish(&up, 1);
        let (reg, _) = serving(b).await;
        let repo = proxy(&reg, "cran", "cran", &up.url).await;
        reg.state().repos.sync_index(&repo).await.unwrap();
        let mut held = hold(&reg).await;
        SEEN.lock().unwrap().clear();
        let (state, r) = (reg.state(), repo.clone());
        let refresh = tokio::spawn(async move { state.repos.refresh_package(&r, "p0009").await });
        // It has read all it reads once its write waits: some time after
        // its own document, which this upstream does not have.
        let end = Instant::now() + Duration::from_secs(60);
        while !up.paths().iter().any(|p| p.ends_with("Archive/p0009/")) {
            assert!(Instant::now() < end, "the refresh read its document");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!refresh.is_finished(), "{b:?}: its write waits");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO upstream_files (id, repo_id, package, version, filename, url,
                observed_at, refreshed_at)
             VALUES ('{}', '{}', 'p0009', '1.0', 'p0009_1.0.tar.gz', 'http://u/p0009', 1, 1)",
            registry_types::id::RowId::new(),
            repo.id
        )))
        .execute(&mut *held)
        .await
        .unwrap();
        held.commit().await.unwrap();
        assert!(refresh.await.unwrap().unwrap(), "{b:?}: it is found");
        assert_eq!(observed(&reg, &repo).await["p0009"].len(), 1, "{b:?}");
        reg.stop().await;
        up.stop();
    }
}

/// Two replicas sync one proxy at once on one store, neither knowing of
/// the other: both end well, and the proxy is as after one sync.
#[tokio::test(flavor = "multi_thread")]
async fn two_first_syncs_at_once_leave_what_one_does() {
    let _turn = turn().await;
    for b in backends() {
        let up = CranUpstream::start().await;
        publish(&up, 520);
        let (reg, _) = serving(b).await;
        let both = proxy(&reg, "both", "cran", &up.url).await;
        // Not shared between callers, as a read's sync is in one process.
        let state = reg.state();
        let (x, y) = tokio::join!(state.repos.sync_index(&both), state.repos.sync_index(&both));
        x.unwrap();
        y.unwrap();
        let one = proxy(&reg, "one", "cran", &up.url).await;
        state.repos.sync_index(&one).await.unwrap();
        assert_eq!(observed(&reg, &both).await, observed(&reg, &one).await);
        assert_eq!(renders(&reg, &both).await, renders(&reg, &one).await);
        let (r, w) = (
            reg.get(&format!("/default/both/{INDEX}")).await,
            reg.get(&format!("/default/one/{INDEX}")).await,
        );
        assert_eq!((r.status, w.status), (StatusCode::OK, StatusCode::OK));
        assert!(r.body == w.body, "{b:?}");
        reg.stop().await;
        up.stop();
    }
}

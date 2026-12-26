//! E09 story 3: an index sync writes the packages it finds new many at a
//! time, and a first sync renders each of them once, on SQLite and (with
//! `REGISTRY_TEST_POSTGRES_URL`) Postgres.
//!
//! - Its statements do not grow with the packages, one set for each.
//! - It is many transactions, each of whole packages, so that other work
//!   gets its turn; one that ends between two of them has served nothing,
//!   and the next sync finishes it.
//! - A package observed meanwhile, by a refresh or by another replica, is
//!   merged with, never overwritten.
//! - A first sync queues no render job for a package that never had
//!   documents: its root's render renders it. Whoever else wants the root
//!   then (a read, a job, another node, a virtual) renders none again.
//! - Every package is rendered in the end: after a first sync cut off while
//!   it rendered, a dead holder of its turn, or a package its type fails.
//!
//! Most registries here only serve: nothing but the test's own sync reads
//! an index, and the jobs it queues stay queued. The statements are counted
//! from sqlx's own log, process-wide, so the tests of this file take turns.

#![cfg(feature = "test-fixtures")]

mod common;

use common::cran_upstream::CranUpstream;
use common::julia_upstream::FakePkgServer;
use common::{Backend, Reg, backends};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use registry_eco_julia::fixture::GENERAL_UUID;
use registry_store::{
    IndexDocRepo, JobRepo, LeaseRepo, OrgRepo, Repository, RepositoryRepo, UpstreamFile,
    UpstreamRepo,
};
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

/// The configuration of a registry that serves and runs no job.
async fn serving_text(b: Backend, dir: &std::path::Path) -> String {
    common::config_text(b, dir).await.replacen(
        "listen = \"127.0.0.1:0\"",
        "listen = \"127.0.0.1:0\"\nroles = [\"serve\"]",
        1,
    )
}

/// A registry that serves and runs no job; its config.
async fn serving(b: Backend) -> (Reg, String) {
    let dir = tempfile::tempdir().unwrap();
    let text = serving_text(b, dir.path()).await;
    (common::start_text(b, dir, &text).await, text)
}

async fn proxy(reg: &Reg, name: &str, repo_type: &str, upstream: &str) -> Repository {
    let config = json!({ "upstream": { "url": upstream }, "allow_unscanned": true });
    repository(reg, name, "proxy", repo_type, config).await
}

async fn repository(
    reg: &Reg,
    name: &str,
    kind: &str,
    repo_type: &str,
    config: Value,
) -> Repository {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": kind, "repo_type": repo_type, "config": config }),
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

async fn run_sql(reg: &Reg, sql: String) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(reg.state().store.writer_pool())
        .await
        .unwrap();
}

/// From here on writing a row of `table` whose `column` is `value` fails;
/// then [`let_through`] ends it.
async fn refuse(reg: &Reg, table: &str, column: &str, value: &str) {
    let sql = match reg.backend {
        Backend::Sqlite => format!(
            "CREATE TRIGGER refuse BEFORE INSERT ON {table}
             WHEN NEW.{column} = '{value}'
             BEGIN SELECT RAISE(ABORT, 'refused'); END"
        ),
        Backend::Postgres => format!(
            "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                IF NEW.{column} = '{value}' THEN RAISE EXCEPTION 'refused'; END IF;
                RETURN NEW;
             END $$;
             CREATE TRIGGER refuse BEFORE INSERT ON {table}
             FOR EACH ROW EXECUTE FUNCTION refuse()"
        ),
    };
    run_sql(reg, sql).await;
}

async fn let_through(reg: &Reg, table: &str) {
    let on = match reg.backend {
        Backend::Sqlite => String::new(),
        Backend::Postgres => format!(" ON {table}"),
    };
    run_sql(reg, format!("DROP TRIGGER refuse{on}")).await;
}

/// From here on every index document a render stores is counted, stored
/// anew, stored again as it was, or too late to be ([`stored`]).
async fn count_documents(reg: &Reg) {
    let sql = match reg.backend {
        Backend::Sqlite => {
            "CREATE TABLE stored (repo_id TEXT, doc_key TEXT, variant TEXT);
             CREATE TRIGGER count_documents BEFORE INSERT ON index_docs
             BEGIN INSERT INTO stored VALUES (NEW.repo_id, NEW.doc_key, NEW.variant); END"
        }
        Backend::Postgres => {
            "CREATE TABLE stored (repo_id TEXT, doc_key TEXT, variant TEXT);
             CREATE FUNCTION count_documents() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                INSERT INTO stored VALUES (NEW.repo_id, NEW.doc_key, NEW.variant);
                RETURN NEW;
             END $$;
             CREATE TRIGGER count_documents BEFORE INSERT ON index_docs
             FOR EACH ROW EXECUTE FUNCTION count_documents()"
        }
    };
    run_sql(reg, sql.to_owned()).await;
}

/// How often each document of the repository's packages was stored: its
/// parts and aliases, and a CRAN package's archive listing; not the root's.
async fn stored(reg: &Reg, repo: &Repository) -> BTreeMap<(String, String), i64> {
    use sqlx::Row;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT doc_key, variant, COUNT(*) AS n FROM stored WHERE repo_id = '{}'
            AND (variant LIKE 'part:%' OR variant LIKE '@alias:%'
                 OR doc_key LIKE 'src/contrib/Archive/%')
         GROUP BY doc_key, variant",
        repo.id
    )))
    .fetch_all(reg.state().store.writer_pool())
    .await
    .unwrap()
    .iter()
    .map(|r| ((r.get(0), r.get(1)), r.get(2)))
    .collect()
}

/// The packages the repository has a stored part of.
async fn with_part(reg: &Reg, repo: &Repository) -> std::collections::BTreeSet<String> {
    let store = reg.state().store.clone();
    store
        .index_doc_parts(repo.id)
        .await
        .unwrap()
        .iter()
        .filter_map(|d| d.variant.strip_prefix("part:").map(str::to_owned))
        .collect()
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
        // A later sync's new packages have their render jobs with them.
        let new: Vec<String> = (20..420).map(|i| format!("p{i:04}")).collect();
        assert_eq!(renders(&reg, &few).await, new, "{b:?}");
        if seen.len() > of_few + 40 {
            over.push(format!("{b:?}: {} statements in a later sync", seen.len()));
        }
        reg.stop().await;
        up.stop();
    }
    assert!(over.is_empty(), "{over:#?}");
}

/// A sync that ends after some of its transactions leaves whole packages,
/// for which a first sync queues no job, and a proxy that has never synced:
/// it answers an error, never a part of the index. The next sync, of another process,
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
        refuse(&reg, "upstream_files", "package", "p0510").await;
        for _ in 0..2 {
            let r = reg.get(&format!("/default/cut/{INDEX}")).await;
            assert!(r.status.is_server_error(), "{b:?}: {}", r.status);
            let store = reg.state().store.clone();
            assert_eq!(store.upstream_checked_at(cut.id, "").await.unwrap(), None);
            let want: Vec<String> = (0..500).map(|i| format!("p{i:04}")).collect();
            let there: Vec<String> = observed(&reg, &cut).await.into_keys().collect();
            assert_eq!(there, want, "{b:?}");
            assert_eq!(renders(&reg, &cut).await, [""; 0], "{b:?}");
        }
        let_through(&reg, "upstream_files").await;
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
        for repo in [&cut, &whole] {
            assert_eq!(renders(&reg, repo).await, [""; 0], "{b:?}");
        }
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
        refuse(&reg, "upstream_files", "package", "Cc").await;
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
        publish(&up, 1);
        let (reg, _) = serving(b).await;
        let other = proxy(&reg, "other", "cran", &up.url).await;
        reg.state().repos.sync_index(&other).await.unwrap();
        let repo = proxy(&reg, "cran", "cran", &up.url).await;
        // Not its first, which writes before it reads what is known.
        reg.state().repos.sync_index(&repo).await.unwrap();
        publish(&up, 4);
        reg.state().repos.sync_index(&other).await.unwrap();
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
        assert_eq!(observed(&reg, &repo).await.len(), 4);
        assert_eq!(observed(&reg, &repo).await["p0002"].len(), 1);
        let same = store.upstream_files(repo.id, "p0002").await.unwrap();
        assert_eq!(same[0].refreshed_at, 1, "{b:?}: not written again");
        assert_eq!(renders(&reg, &repo).await, ["p0001", "p0003"], "{b:?}");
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

/// The files a project lists no more are deleted some hundred with a
/// statement, not one each: every other writer waits for them.
#[tokio::test(flavor = "multi_thread")]
async fn removed_files_take_few_statements() {
    let _turn = turn().await;
    for b in backends() {
        let (reg, _) = serving(b).await;
        let repo = proxy(&reg, "cran", "cran", "http://127.0.0.1:1").await;
        let store = reg.state().store.clone();
        let file = |i: usize| registry_store::ObservedFile {
            version: i.to_string(),
            filename: format!("p_{i}.tar.gz"),
            url: format!("http://u/{i}"),
            upstream_sha256: None,
            meta: Value::Null,
            announced: registry_store::UpstreamMeta::default(),
        };
        let files: Vec<_> = (0..1_600).map(file).collect();
        for (listed, most) in [(&files[..], 0), (&files[1_500..], 3), (&files[..0], 1)] {
            SEEN.lock().unwrap().clear();
            let ob = registry_store::Outbox::new();
            store
                .observe_upstream(repo.id, "p", listed, ob, 1)
                .await
                .unwrap();
            let seen = std::mem::take(&mut *SEEN.lock().unwrap());
            let of = |s: &&String| s.contains("DELETE FROM upstream_files");
            let deletes = seen.iter().filter(of).count();
            assert_eq!(deletes, most, "{b:?}, {} left", listed.len());
        }
        assert!(!observed(&reg, &repo).await.contains_key("p"));
        reg.stop().await;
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
        for repo in [&both, &one] {
            assert_eq!(renders(&reg, repo).await, [""; 0], "{b:?}");
        }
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

/// A first sync at work, and everything else that wants the same documents
/// at the same time: the reads of the proxy and of a virtual over it, the
/// virtual's own renders of every package, root renders of both, and the
/// first sync of another node. Each package's documents are stored once,
/// in the proxy and in the virtual.
async fn once(repo_type: &str, root: &str, upstream: &str, packages: usize) {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text(b, dir.path()).await;
        let reg = common::start_text(b, dir, &text).await;
        count_documents(&reg).await;
        let own = repository(
            &reg,
            "own",
            "hosted",
            repo_type,
            json!({ "allow_unscanned": true }),
        )
        .await;
        let p = proxy(&reg, "proxy", repo_type, upstream).await;
        let members = json!({ "members": ["own", "proxy"] });
        let v = repository(&reg, "all", "virtual", repo_type, members).await;
        let state = reg.state();
        // The first package's rows are there: the sync is at work.
        let end = Instant::now() + Duration::from_secs(60);
        while with_part(&reg, &p).await.is_empty() {
            assert!(Instant::now() < end, "{b:?}: the sync renders");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let (paths, get) = (["proxy", "all"], |name: &str| {
            let path = format!("/default/{name}/{root}");
            let reg = &reg;
            async move {
                loop {
                    let r = reg.get(&path).await;
                    if r.status != StatusCode::SERVICE_UNAVAILABLE {
                        return r.status;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        });
        let (x, y, s, r1, r2) = tokio::join!(
            get(paths[0]),
            get(paths[1]),
            state.repos.sync_index(&p),
            state.repos.render_root(&p),
            state.repos.render_root(&v),
        );
        s.unwrap();
        r1.unwrap();
        r2.unwrap();
        assert_eq!((x, y), (StatusCode::OK, StatusCode::OK), "{b:?}");
        reg.settle().await;
        // A Julia virtual's root is made of its members': it stores nothing
        // of a package (PR 3c).
        let mut with_packages = vec![&p, &v];
        if repo_type == "julia" {
            with_packages.pop();
            let of_v = stored(&reg, &v).await;
            assert!(of_v.is_empty(), "{b:?}: {of_v:?}");
        }
        for repo in with_packages {
            let n = stored(&reg, repo).await;
            assert!(n.len() >= packages, "{b:?} {}: {}", repo.name, n.len());
            let again: Vec<_> = n.iter().filter(|(_, n)| **n != 1).collect();
            assert!(again.is_empty(), "{b:?} {}: {again:?}", repo.name);
            assert_eq!(with_part(&reg, repo).await.len(), packages, "{b:?}");
        }
        assert!(stored(&reg, &own).await.is_empty());
        reg.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_sync_renders_each_cran_package_once() {
    let _turn = turn().await;
    let up = CranUpstream::start().await;
    publish(&up, 150);
    once("cran", INDEX, &up.url, 150).await;
    up.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_sync_renders_each_julia_package_once() {
    use registry_eco_julia::fixture::general::{Generator, Scale};
    let _turn = turn().await;
    let up = FakePkgServer::start().await;
    let registry = Generator::new(Scale {
        packages: 60,
        seed: 3,
    })
    .registry();
    let (hash, tarball) = registry.tarball();
    up.serve_packed(GENERAL_UUID, &hash, tarball);
    once("julia", "registries", &up.url, 60).await;
    up.stop();
}

/// A first sync cut off while it renders has served nothing. The next, on
/// another process and with nothing changed upstream, renders the packages
/// that are left and those alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_sync_cut_off_while_it_renders_is_finished_by_the_next() {
    let _turn = turn().await;
    for b in backends() {
        let up = CranUpstream::start().await;
        publish(&up, 60);
        let (reg, text) = serving(b).await;
        count_documents(&reg).await;
        let repo = proxy(&reg, "cran", "cran", &up.url).await;
        refuse(&reg, "index_docs", "variant", "part:p0040").await;
        let r = reg.get(&format!("/default/cran/{INDEX}")).await;
        assert!(r.status.is_server_error(), "{b:?}: {}", r.status);
        let before = with_part(&reg, &repo).await;
        assert!((20..60).contains(&before.len()), "{b:?}: {before:?}");
        assert!(!before.contains("p0040"));
        assert_eq!(renders(&reg, &repo).await, [""; 0], "no job knows of it");
        let_through(&reg, "index_docs").await;
        let reg = reg.restart(&text).await;
        run_sql(&reg, "DELETE FROM stored".to_owned()).await;
        let r = reg.get(&format!("/default/cran/{INDEX}")).await;
        assert_eq!(r.status, StatusCode::OK, "{b:?}");
        let body = String::from_utf8(r.body).unwrap();
        assert_eq!(body.matches("Package: p").count(), 60, "{b:?}");
        let now = stored(&reg, &repo).await;
        assert!(now.values().all(|n| *n == 1), "{b:?}: {now:?}");
        for (_, variant) in now.keys() {
            let done = variant.strip_prefix("part:").unwrap_or_default();
            assert!(!before.contains(done), "{b:?}: {done} was rendered");
        }
        reg.stop().await;
        up.stop();
    }
}

/// A virtual whose root is made of its members' stores nothing of a
/// package, drops what an earlier build stored, and follows each member's
/// root (F764): of a package published in a hosted member no job is queued
/// for it, and its registry has the version once the member's has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_julia_virtual_follows_its_members_roots_alone() {
    let _turn = turn().await;
    for b in backends() {
        let g = common::julia_upstream::general().await;
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text_with(b, dir.path(), &common::julia::scanner()).await;
        let reg = common::start_text(b, dir, &text).await;
        let _scan = common::julia::scanner_for(&reg);
        common::julia::repo(&reg, "own", "public").await;
        common::julia::proxy(&reg, "general", &g.up.url, json!({})).await;
        common::julia::virtual_of(&reg, "all", &["own", "general"]).await;
        common::julia::wait_registries(&reg, "/default/all", |r| r.len() == 2).await;
        let publish = async |package| {
            common::julia::publish(&reg, "own", &package).await;
            common::julia::wait_registries(&reg, "/default/all", |r| {
                r.len() == 2 && r[0].lists(&package.name, &package.version)
            })
            .await;
            reg.settle().await;
        };
        publish(common::julia::core("0.1.0")).await;
        publish(common::julia::utils("0.3.0")).await;
        let (_, before) = reg.state().repos.aggregate_parts();
        publish(common::julia::core("0.2.0")).await;
        // The other package's part comes from the registry before.
        let (_, after) = reg.state().repos.aggregate_parts();
        assert!(after > before, "{b:?}");
        let store = reg.state().store.clone();
        let org = store.org_by_name("default").await.unwrap().unwrap();
        let v = store.repository_by_name(org.id, "all").await.unwrap();
        let v = v.unwrap();
        // An upload queues the package's render in every virtual, whatever
        // its type; the member's render of the package queues none.
        let own = store.repository_by_name(org.id, "own").await.unwrap();
        let own = own.unwrap();
        assert_eq!(renders(&reg, &v).await, ["AcmeCore", "AcmeUtils"]);
        let forget = format!("DELETE FROM jobs WHERE repo_id = '{}'", v.id);
        run_sql(&reg, forget).await;
        let mut ob = registry_store::Outbox::new();
        ob.job(registry_store::kinds::render_job(own.id, Some("AcmeCore")));
        let now = registry_types::time::now_ms();
        registry_store::LifecycleRepo::write_outbox(&store, ob, now)
            .await
            .unwrap();
        reg.state().jobs.notify_enqueued();
        reg.settle().await;
        assert_eq!(renders(&reg, &v).await, [""; 0], "{b:?}");
        assert!(with_part(&reg, &v).await.is_empty(), "{b:?}");
        // As an earlier build left it.
        let part = store.package_parts(own.id, "AcmeCore").await;
        let mut part = part.unwrap().remove(0);
        part.repo_id = v.id;
        part.id = registry_types::id::RowId::new();
        let blob = registry_store::LifecycleRepo::blob(&store, part.digest)
            .await
            .unwrap()
            .unwrap();
        store.put_index_doc(&part, &blob).await.unwrap();
        assert_eq!(with_part(&reg, &v).await.len(), 1, "{b:?}");
        let joined = async || {
            let docs = store.list_index_docs(v.id).await.unwrap();
            let docs = docs.into_iter().filter(|d| d.doc_key == part.doc_key);
            let docs = docs.map(|d| d.variant).filter(|v| *v != part.variant);
            docs.collect::<Vec<_>>()
        };
        for variant in ["default", "layout"] {
            let mut doc = part.clone();
            doc.id = registry_types::id::RowId::new();
            doc.variant = variant.to_owned();
            store.put_index_doc(&doc, &blob).await.unwrap();
        }
        assert_eq!(joined().await.len(), 2, "{b:?}");
        let ob = reg.state().repos.render_all(&v).await.unwrap();
        let now = registry_types::time::now_ms();
        registry_store::LifecycleRepo::write_outbox(&store, ob, now)
            .await
            .unwrap();
        reg.state().jobs.notify_enqueued();
        reg.settle().await;
        assert!(with_part(&reg, &v).await.is_empty(), "{b:?}: it is dropped");
        assert_eq!(joined().await, [""; 0], "{b:?}: its root's too");
        let regs = common::julia::registries_at(&reg, "/default/all", &reg.token).await;
        assert!(regs.unwrap()[0].lists("AcmeCore", "0.2.0"), "{b:?}");
        reg.stop().await;
        g.up.stop();
    }
}

/// A Julia root needs no place to write but the data directory. When that
/// cannot take a file, the render says so, and the registry that is served
/// stays. A client is told that and not where it is. A start with such a
/// directory is refused, naming it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_julia_root_needs_the_data_directory_alone() {
    let _turn = turn().await;
    for b in backends() {
        let g = common::julia_upstream::general().await;
        let (reg, text) = serving(b).await;
        let repo = proxy(&reg, "general", "julia", &g.up.url).await;
        let first = reg.get("/default/general/registries").await;
        assert_eq!(first.status, StatusCode::OK, "{b:?}");
        let tmp = reg.state().config.data.dir.join("tmp");
        assert_eq!(tmp.read_dir().unwrap().count(), 0, "{b:?}: nothing is left");
        // One that is gone is made again.
        std::fs::remove_dir(&tmp).unwrap();
        reg.state().repos.render_root(&repo).await.unwrap();
        std::fs::remove_dir(&tmp).unwrap();
        std::fs::write(&tmp, "a file in its place").unwrap();
        let e = reg.state().repos.render_root(&repo).await.unwrap_err();
        assert_eq!(e.code.as_str(), "data.unavailable", "{b:?}: {e:?}");
        proxy(&reg, "never", "julia", &g.up.url).await;
        for path in ["/default/never/registries", "/default/general/registries"] {
            let r = reg.http.get(format!("{}{path}", reg.base)).send().await;
            let r = r.unwrap();
            let served = path.contains("general");
            assert_eq!(r.status() == StatusCode::OK, served, "{b:?} {path}");
            let all = format!("{:?} {}", r.headers().clone(), r.text().await.unwrap());
            assert_eq!(all.contains("data.unavailable"), !served, "{b:?}: {all}");
            let data = reg.dir.path().to_string_lossy();
            assert!(
                !all.contains(&*data) && !all.contains("tmp"),
                "{b:?}: {all}"
            );
        }
        let after = reg.get("/default/general/registries").await;
        assert_eq!((after.status, after.body), (StatusCode::OK, first.body));

        let config = registry_server::config::parse(&text).unwrap();
        let e = registry_server::start(config).await.err().unwrap();
        assert_eq!(e.code.as_str(), "config.invalid", "{b:?}");
        assert!(e.message.contains(&*tmp.to_string_lossy()), "{}", e.message);
        std::fs::remove_file(&tmp).unwrap();
        let reg = reg.restart(&text).await;
        reg.state().repos.render_root(&repo).await.unwrap();
        reg.stop().await;
        g.up.stop();
    }
}

/// A node that died in its turn holds nobody up for longer than its lease:
/// of the first sync, and of the packages' renders.
#[tokio::test(flavor = "multi_thread")]
async fn a_dead_nodes_turn_ends_with_its_lease() {
    let _turn = turn().await;
    for b in backends() {
        let up = CranUpstream::start().await;
        publish(&up, 5);
        let (reg, _) = serving(b).await;
        let repo = proxy(&reg, "cran", "cran", &up.url).await;
        let store = reg.state().store.clone();
        for (turn, ttl) in [("proxy.first_sync", 1_500), ("index.fill", 3_000)] {
            let now = registry_types::time::now_ms();
            let name = format!("{turn}:{}", repo.id);
            let taken = store.acquire_lease(&name, "dead", ttl, now).await.unwrap();
            assert!(taken.is_some());
        }
        let t0 = Instant::now();
        let r = reg.get(&format!("/default/cran/{INDEX}")).await;
        assert_eq!(r.status, StatusCode::OK, "{b:?}");
        assert!(t0.elapsed() >= Duration::from_millis(2_500), "it waited");
        assert_eq!(with_part(&reg, &repo).await.len(), 5);
        // A turn that ended is free at once.
        let now = registry_types::time::now_ms();
        for turn in ["proxy.first_sync", "index.fill"] {
            let holder = store
                .lease_holder(&format!("{turn}:{}", repo.id), now)
                .await
                .unwrap();
            assert_eq!(holder, None, "{b:?} {turn}");
        }
        reg.stop().await;
        up.stop();
    }
}

/// `cran`, but for the packages it fails: one by an error, one by a panic.
struct Failing {
    cran: registry_eco_r::CranType,
    fails: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Whether its root fails to render.
    root_fails: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The threads its packages were rendered on.
    on: std::sync::Arc<std::sync::Mutex<Vec<std::thread::ThreadId>>>,
}

/// The process-wide meter provider, installed once.
fn meters() -> &'static (SdkMeterProvider, InMemoryMetricExporter) {
    static M: std::sync::OnceLock<(SdkMeterProvider, InMemoryMetricExporter)> =
        std::sync::OnceLock::new();
    M.get_or_init(|| {
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        opentelemetry::global::set_meter_provider(provider.clone());
        (provider, exporter)
    })
}

/// `registry.index.packages_not_rendered` of `repo_type` after a sweep.
async fn left_out(reg: &Reg, repo_type: &str) -> Option<i64> {
    registry_server::scheduler::housekeeping(&reg.state(), true)
        .await
        .unwrap();
    let (provider, exporter) = meters();
    provider.force_flush().unwrap();
    let mut last = None;
    for rm in exporter.get_finished_metrics().unwrap() {
        for m in rm.scope_metrics().flat_map(|sm| sm.metrics()) {
            if m.name() != openseat_telemetry::names::PACKAGES_NOT_RENDERED {
                continue;
            }
            let AggregatedMetrics::I64(MetricData::Gauge(g)) = m.data() else {
                panic!("not a gauge");
            };
            for p in g.data_points() {
                if p.attributes().any(|kv| kv.value.to_string() == repo_type) {
                    last = Some(p.value());
                }
            }
        }
    }
    last
}

mod failing {
    use registry_repo::types::*;
    use registry_types::Error;
    use serde_json::Value;

    impl RepoType for super::Failing {
        fn manifest(&self) -> &Manifest {
            self.cran.manifest()
        }
        fn routes(&self) -> &[Route] {
            self.cran.routes()
        }
        fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
            self.cran.normalise_name(raw)
        }
        fn validate(
            &self,
            up: &UploadInput,
            archive: &ArchiveReader,
        ) -> Result<ValidatedArtifact, TypeError> {
            self.cran.validate(up, archive)
        }
        fn facts(&self, a: &ValidatedArtifact, ar: &ArchiveReader) -> Result<Value, TypeError> {
            self.cran.facts(a, ar)
        }
        fn render_package(
            &self,
            ctx: &RenderCtx,
            package: &str,
            files: &[MemberFileView],
        ) -> Result<Vec<Doc>, TypeError> {
            let here = std::thread::current().id();
            self.on.lock().unwrap().push(here);
            if self.fails.load(std::sync::atomic::Ordering::SeqCst) {
                match package {
                    "p0002" => return Err(TypeError::new("cran.broken", "it does not render")),
                    "p0003" => panic!("it panics"),
                    _ => {}
                }
            }
            self.cran.render_package(ctx, package, files)
        }
        fn render_root(&self, ctx: &RenderCtx, names: &[String]) -> Result<Vec<Doc>, TypeError> {
            if self.root_fails.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(TypeError::new("cran.broken", "the root does not render"));
            }
            self.cran.render_root(ctx, names)
        }
        fn package_doc_keys(&self, package: &str) -> Vec<(String, String)> {
            self.cran.package_doc_keys(package)
        }
        fn shape_error(&self, e: &Error) -> ShapedError {
            self.cran.shape_error(e)
        }
        fn upstream(&self) -> Option<&dyn UpstreamCodec> {
            self.cran.upstream()
        }
    }
}

/// A package its type fails holds no other back: the proxy is served
/// without it, its render job retries it, and it is listed once that
/// renders. A proxy none of whose packages render is not served as empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_package_that_fails_to_render_is_left_to_its_job() {
    let _turn = turn().await;
    // Before any registry of this test, which takes its instruments of it.
    meters();
    for b in backends() {
        let up = CranUpstream::start().await;
        publish(&up, 6);
        let fails = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let types = registry_server::app::type_registry();
        types.replace(std::sync::Arc::new(Failing {
            cran: registry_eco_r::CranType::new(),
            fails: fails.clone(),
            root_fails: std::sync::Arc::default(),
            on: std::sync::Arc::default(),
        }));
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text(b, dir.path()).await.replacen(
            "[jobs]",
            "[jobs]\nbackoff_base = \"50ms\"\nbackoff_max = \"200ms\"",
            1,
        );
        let reg = common::start_text_with_types(b, dir, &text, types).await;
        let repo = proxy(&reg, "cran", "cran", &up.url).await;
        let listed = |body: Vec<u8>| -> Vec<String> {
            let text = String::from_utf8(body).unwrap();
            text.lines()
                .filter_map(|l| l.strip_prefix("Package: ").map(str::to_owned))
                .collect()
        };
        let path = format!("/default/cran/{INDEX}");
        let r = reg.get(&path).await;
        assert_eq!(r.status, StatusCode::OK, "{b:?}");
        assert_eq!(listed(r.body), ["p0000", "p0001", "p0004", "p0005"]);
        assert_eq!(renders(&reg, &repo).await, ["p0002", "p0003"], "{b:?}");
        // Its admin sees which, why and since when; a reader does not.
        let status = "/api/v1/orgs/default/repos/cran";
        let seen = reg.admin_get(status).await.json()["not_rendered"].clone();
        assert_eq!(seen["count"], 2, "{b:?}: {seen}");
        for (i, (package, error)) in [
            ("p0002", "ext.script_error: it does not render"),
            ("p0003", "ext.script_error: the type panicked"),
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(seen["packages"][i]["package"], *package, "{seen}");
            assert_eq!(seen["packages"][i]["error"], *error, "{seen}");
        }
        let since = seen["packages"][0]["since"].clone();
        assert!(since.is_string(), "{seen}");
        let public = reg.http.get(format!("{}{status}", reg.base)).send().await;
        let public: Value = public.unwrap().json().await.unwrap();
        assert_eq!(public["name"], "cran", "{public}");
        assert_eq!(public.get("not_rendered"), None, "{public}");
        assert_eq!(left_out(&reg, "cran").await, Some(2), "{b:?}");
        assert_eq!(left_out(&reg, "julia").await, Some(0), "{b:?}");
        // It fails until it is dead, and says so.
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let dead: std::collections::BTreeSet<String> = reg
                .events(0)
                .await
                .iter()
                .filter(|e| e["type"] == "job.dead")
                .filter_map(|e| e["package"].as_str().map(str::to_owned))
                .collect();
            if dead.len() == 2 {
                break;
            }
            assert!(Instant::now() < end, "{b:?}: {dead:?}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // A later failure of the same package is the same failure.
        reg.state().repos.render_root(&repo).await.unwrap();
        let seen = reg.admin_get(status).await.json()["not_rendered"].clone();
        assert_eq!(seen["packages"][0]["since"], since, "{b:?}: {seen}");
        // The next render of the root takes them up again.
        fails.store(false, std::sync::atomic::Ordering::SeqCst);
        reg.state().repos.render_root(&repo).await.unwrap();
        let r = reg.get(&path).await;
        assert_eq!(listed(r.body).len(), 6, "{b:?}");
        let now = reg.admin_get(status).await.json();
        assert_eq!(now.get("not_rendered"), None, "{b:?}: {now}");
        assert_eq!(left_out(&reg, "cran").await, Some(0), "{b:?}");

        fails.store(true, std::sync::atomic::Ordering::SeqCst);
        let bad = CranUpstream::start().await;
        let bytes = registry_eco_r::fixture::source_package("p", "1.0", "");
        for name in ["p0002", "p0003"] {
            bad.add(name, "1.0", bytes.clone());
        }
        proxy(&reg, "bad", "cran", &bad.url).await;
        let r = reg.get(&format!("/default/bad/{INDEX}")).await;
        assert!(r.status.is_server_error(), "{b:?}: {}", r.status);
        reg.stop().await;
        up.stop();
        bad.stop();
    }
}

/// What a first sync cannot leave to the root's render, it queues: a
/// package with documents already, of the upstream the proxy had before,
/// and one that a virtual shows from another of its members until then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_sync_renders_again_what_was_rendered_before_it() {
    let _turn = turn().await;
    for b in backends() {
        let (old, new) = (CranUpstream::start().await, CranUpstream::start().await);
        let bytes = registry_eco_r::fixture::source_package("p", "1.0", "");
        for (name, version) in [("aa", "1.0"), ("bb", "1.0")] {
            old.add(name, version, bytes.clone());
        }
        for (name, version) in [("aa", "2.0"), ("cc", "2.0")] {
            new.add(name, version, bytes.clone());
        }
        let dir = tempfile::tempdir().unwrap();
        let text = common::config_text(b, dir.path()).await;
        let reg = common::start_text(b, dir, &text).await;
        proxy(&reg, "first", "cran", &old.url).await;
        // Its member after `first`, which it shows alone for now.
        let last = proxy(&reg, "last", "cran", &new.url).await;
        let members = json!({ "members": ["first", "last"] });
        repository(&reg, "all", "virtual", "cran", members).await;
        let versions = async |repo: &str, want: &[(&str, &str)]| {
            let want: Vec<String> = want
                .iter()
                .map(|(p, v)| format!("Package: {p}\nVersion: {v}"))
                .collect();
            reg.wait_text(&format!("/default/{repo}/{INDEX}"), |t| {
                t.matches("Package: ").count() == want.len() && want.iter().all(|w| t.contains(w))
            })
            .await;
        };
        let shown = [("aa", "1.0"), ("bb", "1.0"), ("cc", "2.0")];
        versions("first", &[("aa", "1.0"), ("bb", "1.0")]).await;
        versions("last", &[("aa", "2.0"), ("cc", "2.0")]).await;
        versions("all", &shown).await;
        reg.settle().await;
        // `first` moves to the other upstream: never synced again.
        let moved = async |name: &str, url: &str| {
            let state = reg.state();
            let org = state.store.org_by_name("default").await.unwrap().unwrap();
            let row = state.store.repository_by_name(org.id, name).await;
            let r = reg
                .send_patch(
                    &format!("/api/v1/orgs/default/repos/{name}"),
                    json!({ "revision": row.unwrap().unwrap().revision, "config":
                            { "upstream": { "url": url }, "allow_unscanned": true } }),
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        };
        moved("first", &new.url).await;
        versions("first", &[("aa", "2.0"), ("cc", "2.0")]).await;
        versions("all", &[("aa", "2.0"), ("cc", "2.0")]).await;
        assert_eq!(with_part(&reg, &last).await.len(), 2);
        // A member that never listed anything, before the one shown.
        proxy(&reg, "fresh", "cran", "http://127.0.0.1:9").await;
        let members = json!({ "members": ["fresh", "last"] });
        repository(&reg, "mix", "virtual", "cran", members).await;
        versions("mix", &[("aa", "2.0"), ("cc", "2.0")]).await;
        moved("fresh", &old.url).await;
        versions("fresh", &[("aa", "1.0"), ("bb", "1.0")]).await;
        versions("mix", &shown).await;
        reg.stop().await;
        old.stop();
        new.stop();
    }
}

/// A read of a virtual after a member's first sync lists that member, or is
/// answered `503`: never the root rendered without it, though the render
/// that the sync asked for has not run (here none ever does), whichever
/// node synced and whichever is read (F580).
async fn a_virtual_follows(
    repo_type: &str,
    root: &str,
    upstream: &str,
    listed: impl Fn(&str) -> bool,
) {
    // Of every backend, before any fails the test.
    let mut partial = Vec::new();
    for b in backends() {
        let (reg, text) = serving(b).await;
        // Another node on one store and blob directory (Postgres only).
        let other = match b {
            Backend::Sqlite => None,
            Backend::Postgres => {
                Some(common::start_text(b, tempfile::tempdir().unwrap(), &text).await)
            }
        };
        let node = other.as_ref().unwrap_or(&reg);
        let config = json!({ "upstream": { "url": upstream }, "allow_unscanned": true,
                             "first_fetch": { "hold": "1s" } });
        let member = repository(&reg, "member", "proxy", repo_type, config).await;
        let members = json!({ "members": ["member"] });
        // Rendered as it is created, without the member.
        let v = repository(&reg, "all", "virtual", repo_type, members).await;
        node.state().repos.sync_index(&member).await.unwrap();
        // No other root can be rendered within the hold: the turn of its
        // packages is taken.
        let store = reg.state().store.clone();
        let turn = format!("index.fill:{}", v.id);
        let now = registry_types::time::now_ms();
        let taken = store.acquire_lease(&turn, "elsewhere", 60_000, now).await;
        assert!(taken.unwrap().is_some());
        let path = format!("/default/all/{root}");
        let r = reg.get(&path).await;
        let body = String::from_utf8_lossy(&r.body).into_owned();
        // A Julia virtual renders no package, so its turn delays nothing:
        // the whole root may be there.
        let whole = repo_type == "julia" && r.status == StatusCode::OK && listed(&body);
        if r.status != StatusCode::SERVICE_UNAVAILABLE && !whole {
            partial.push(format!("{b:?}: {} {body:?}", r.status));
        }
        let now = registry_types::time::now_ms();
        store.release_lease(&turn, "elsewhere", now).await.unwrap();
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let r = reg.get(&path).await;
            if r.status == StatusCode::OK {
                let body = String::from_utf8(r.body).unwrap();
                if !listed(&body) {
                    partial.push(format!("{b:?}: {body:?}"));
                }
                break;
            }
            assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{b:?}");
            assert!(Instant::now() < end, "{b:?}: it is rendered in the end");
        }
        if let Some(o) = other {
            o.stop().await;
        }
        reg.stop().await;
    }
    assert!(partial.is_empty(), "{repo_type}: {partial:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_julia_virtual_lists_a_member_from_its_first_sync_on() {
    let _turn = turn().await;
    let g = common::julia_upstream::general().await;
    a_virtual_follows("julia", "registries", &g.up.url, |t| {
        t.starts_with(&format!("/registry/{GENERAL_UUID}/"))
    })
    .await;
    g.up.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cran_virtual_lists_a_member_from_its_first_sync_on() {
    let _turn = turn().await;
    let up = CranUpstream::start().await;
    publish(&up, 3);
    a_virtual_follows("cran", INDEX, &up.url, |t| {
        t.matches("Package: p").count() == 3
    })
    .await;
    up.stop();
}

/// A native type's render of a package is work for the processor: it does
/// not hold up the threads that answer requests. Here there is one, which
/// is this test's.
#[tokio::test(flavor = "current_thread")]
async fn a_package_is_not_rendered_on_a_thread_of_the_runtime() {
    let _turn = turn().await;
    let up = CranUpstream::start().await;
    publish(&up, 6);
    let on = std::sync::Arc::<std::sync::Mutex<Vec<_>>>::default();
    let types = registry_server::app::type_registry();
    types.replace(std::sync::Arc::new(Failing {
        cran: registry_eco_r::CranType::new(),
        fails: std::sync::Arc::default(),
        root_fails: std::sync::Arc::default(),
        on: on.clone(),
    }));
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text(Backend::Sqlite, dir.path()).await;
    let reg = common::start_text_with_types(Backend::Sqlite, dir, &text, types).await;
    proxy(&reg, "cran", "cran", &up.url).await;
    let r = reg.get(&format!("/default/cran/{INDEX}")).await;
    assert_eq!(r.status, StatusCode::OK);
    let on = on.lock().unwrap();
    assert!(on.len() >= 6, "{on:?}");
    let here = std::thread::current().id();
    assert!(on.iter().all(|t| *t != here), "on the runtime's thread");
}

/// A virtual over `a`, whose first sync has ended, and `b`, which never
/// syncs: its root is without `a` until a render that has it is stored, so
/// no read is answered with that root while a render runs, nor after one
/// that failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_virtuals_old_root_is_not_served_while_or_after_another_renders() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let _turn = turn().await;
    let up = CranUpstream::start().await;
    publish(&up, 3);
    // Of every backend, before any fails the test.
    let mut partial = Vec::new();
    for fails in [false, true] {
        for b in backends() {
            let case = format!("{b:?}, the render fails: {fails}");
            let root_fails = std::sync::Arc::new(AtomicBool::new(false));
            let types = || {
                let types = registry_server::app::type_registry();
                types.replace(std::sync::Arc::new(Failing {
                    cran: registry_eco_r::CranType::new(),
                    fails: std::sync::Arc::default(),
                    root_fails: root_fails.clone(),
                    on: std::sync::Arc::default(),
                }));
                types
            };
            let dir = tempfile::tempdir().unwrap();
            let text = serving_text(b, dir.path()).await;
            let reg = common::start_text_with_types(b, dir, &text, types()).await;
            // Another node on one store and blob directory (Postgres only).
            let other = match b {
                Backend::Sqlite => None,
                Backend::Postgres => {
                    let dir = tempfile::tempdir().unwrap();
                    Some(common::start_text_with_types(b, dir, &text, types()).await)
                }
            };
            let node = other.as_ref().unwrap_or(&reg);
            let member = |url: &str| {
                json!({ "upstream": { "url": url }, "allow_unscanned": true,
                        "first_fetch": { "hold": "1s" } })
            };
            let a = repository(&reg, "a", "proxy", "cran", member(&up.url)).await;
            repository(&reg, "b", "proxy", "cran", member("http://127.0.0.1:9")).await;
            let members = json!({ "members": ["a", "b"] });
            let v = repository(&reg, "all", "virtual", "cran", members).await;
            node.state().repos.sync_index(&a).await.unwrap();
            let store = reg.state().store.clone();
            let turn = format!("index.fill:{}", v.id);
            if fails {
                root_fails.store(true, Ordering::SeqCst);
            } else {
                // The render that the first read starts waits for this.
                let now = registry_types::time::now_ms();
                let taken = store.acquire_lease(&turn, "elsewhere", 60_000, now).await;
                assert!(taken.unwrap().is_some());
            }
            let path = format!("/default/all/{INDEX}");
            for (i, n) in [&reg, node, &reg].into_iter().enumerate() {
                let r = n.get(&path).await;
                if r.status == StatusCode::OK {
                    let body = String::from_utf8_lossy(&r.body).into_owned();
                    partial.push(format!("{case}, read {i}: {body:?}"));
                }
            }
            if fails {
                root_fails.store(false, Ordering::SeqCst);
            } else {
                let now = registry_types::time::now_ms();
                store.release_lease(&turn, "elsewhere", now).await.unwrap();
            }
            let end = Instant::now() + Duration::from_secs(60);
            loop {
                let r = node.get(&path).await;
                if r.status == StatusCode::OK {
                    let body = String::from_utf8(r.body).unwrap();
                    if body.matches("Package: p").count() != 3 {
                        partial.push(format!("{case}, in the end: {body:?}"));
                    }
                    break;
                }
                assert!(Instant::now() < end, "{case}: it is rendered in the end");
            }
            if let Some(o) = other {
                o.stop().await;
            }
            reg.stop().await;
        }
    }
    up.stop();
    assert!(partial.is_empty(), "{partial:#?}");
}

/// npm keeps a package's document under its bare name: a note beside the
/// root is not taken for a package.
#[tokio::test]
async fn a_note_beside_the_root_is_no_package() {
    use registry_store::LifecycleRepo as _;
    let _turn = turn().await;
    for b in backends() {
        let (reg, _) = serving(b).await;
        let config = json!({ "allow_unscanned": true });
        let repo = repository(&reg, "js", "hosted", "npm", config).await;
        let store = reg.state().store.clone();
        let now = registry_types::time::now_ms();
        let render = store.begin_render(now).await.unwrap();
        let digest = registry_types::Digest::from_bytes([7; 32]);
        for (key, variant) in [
            ("@packages", "@not_rendered"),
            ("@members", "@unsynced"),
            ("left", "default"),
        ] {
            let doc = registry_store::IndexDoc {
                id: render.doc_id(),
                repo_id: repo.id,
                doc_key: key.to_owned(),
                variant: variant.to_owned(),
                digest,
                media_type: "application/json".to_owned(),
                rendered_seq: render.seq,
                script_digest: None,
                updated_at: now,
            };
            let blob = registry_store::Blob {
                digest,
                size: 2,
                created_at: now,
            };
            store.put_index_doc(&doc, &blob).await.unwrap();
        }
        let ob = reg.state().repos.render_all(&repo).await.unwrap();
        store.write_outbox(ob, now).await.unwrap();
        assert_eq!(renders(&reg, &repo).await, ["left"], "{b:?}");
        reg.stop().await;
    }
}

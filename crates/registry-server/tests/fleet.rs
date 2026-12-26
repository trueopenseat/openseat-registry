//! E06 story 6.7 (rulings F535 to F538): the fleet floor through HTTP, the
//! command line and the binary, on SQLite and, when
//! `REGISTRY_TEST_POSTGRES_URL` is set, on Postgres.

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, Reg, backends, config_text};
use registry_cli::{Client, FleetCommand, run_fleet};
use registry_store::level::FLEET;
use registry_store::{
    FleetRepo, IndexDocRepo, LeaseRepo, Opening, Outbox, SqlStore, StoreError, StoreTarget,
};
use registry_types::RegistryCode;
use registry_types::time::{Clock, OffsetClock, now_ms};
use reqwest::StatusCode;
use serde_json::json;
use sqlx::Connection;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_openseat-registry");

async fn start(b: Backend) -> (Reg, Arc<OffsetClock>) {
    let dir = tempfile::tempdir().unwrap();
    let text = config_text(b, dir.path()).await;
    let clock = Arc::new(OffsetClock::at(now_ms()));
    let types = registry_server::app::type_registry();
    let reg = common::start_text_clocked(b, dir, &text, types, clock.clone()).await;
    (reg, clock)
}

async fn sql(reg: &Reg, q: &str) {
    let mut db = common::writable_db(reg).await;
    sqlx::query(sqlx::AssertSqlSafe(q))
        .execute(&mut db)
        .await
        .unwrap();
    db.close().await.unwrap();
}

/// A later release raised the floor past every build there is.
async fn raised_past(reg: &Reg) {
    let q = format!("UPDATE schema_migrations SET min_compatible = 999 WHERE number = {FLEET}");
    sql(reg, &q).await;
}

/// The registry has recorded itself for an hour without a gap.
async fn settled(reg: &Reg) {
    let q = "UPDATE nodes SET steady_since = steady_since - 3600000";
    sql(reg, q).await;
}

/// As [`start`], with a scanner in another process: its scans wait for it.
async fn start_scans_elsewhere(b: Backend) -> (Reg, Arc<OffsetClock>) {
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text_with(b, dir.path(), common::EXTERNAL_STUB_SCANNER).await;
    let clock = Arc::new(OffsetClock::at(now_ms()));
    let types = registry_server::app::type_registry();
    let reg = common::start_text_clocked(b, dir, &text, types, clock.clone()).await;
    (reg, clock)
}

/// Uploads a file whose scan then waits.
async fn uploaded(reg: &Reg) {
    reg.repo("scans").await;
    let bytes = registry_testkit::stub_archive("a", "1.0", None, None);
    let r = reg.upload("scans", "a", "1.0", bytes).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

/// Until the registry answers again.
async fn answers(reg: &Reg) {
    let end = Instant::now() + Duration::from_secs(60);
    while reg.get("/api/v1/meta").await.status != StatusCode::OK {
        assert!(Instant::now() < end, "it never answers again");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn code(r: &common::Resp) -> String {
    let code = r.header("x-openseat-error").unwrap().to_owned();
    assert_eq!(r.json()["code"], code.as_str());
    code
}

/// A node that looked at the floor too long ago looks again before it
/// answers; one that finds the floor above it answers 503 on every route but
/// the liveness probe, and says why it ends. A SQLite store's one node goes
/// on, however long the machine slept.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_the_fleet_left_behind_answers_nothing() {
    for b in backends() {
        let (reg, clock) = start_scans_elsewhere(b).await;
        assert_eq!(reg.get("/api/v1/meta").await.status, StatusCode::OK);
        // A job it has begun.
        uploaded(&reg).await;
        let (kinds, caps) = (["scan".to_owned()], ["adapter:stub".to_owned()]);
        let wait = Duration::from_secs(20);
        let jobs = reg.state().jobs.clone();
        let job = jobs.lease(&kinds, &caps, 1, "w", wait, None).await;
        let job = job.unwrap().remove(0);
        raised_past(&reg).await;
        clock.set(clock.now() + 40_000);
        let r = reg.get("/api/v1/meta").await;
        if b == Backend::Sqlite {
            assert_eq!(r.status, StatusCode::OK);
            assert_eq!(reg.get("/readyz").await.status, StatusCode::OK);
            reg.stop().await;
            continue;
        }
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(code(&r), "store.schema_too_new");
        assert_eq!(
            r.json()["detail"],
            json!({ "db": 999, "binary": reg.state().store.node_level() })
        );
        for path in [
            "/default/none/simple/",
            "/api/v1/orgs",
            "/-/blobs/sha256/00",
        ] {
            let r = reg.get(path).await;
            assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        }
        assert_eq!(reg.get("/healthz").await.status, StatusCode::OK);
        let r = reg.get("/readyz").await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.json()["fleet"], "fenced");
        // Nor does it write any more: neither a new step of the scheduler or
        // a job, nor the end of one it had begun.
        let st = reg.state();
        let gone = |e: &StoreError| matches!(e, StoreError::SchemaTooNew { db: 999, .. });
        let e = st.store.acquire_lease("x", "y", 1, 1).await.unwrap_err();
        assert!(gone(&e), "{e:?}");
        let fence = registry_store::Fence {
            lease: "scheduler",
            fencing: 1,
        };
        let e = st.store.fence_holds(fence, 1).await.unwrap_err();
        assert!(gone(&e), "{e:?}");
        let e = st.store.begin_render(1).await.unwrap_err();
        assert!(gone(&e), "{e:?}");
        let e = st.jobs.reap().await.unwrap_err();
        assert_eq!(e.code, RegistryCode::StoreSchemaTooNew);
        let e = st
            .jobs
            .complete(&job, job.fencing, "k", None, Outbox::new());
        let e = e.await.unwrap_err();
        assert_eq!(e.code, RegistryCode::StoreSchemaTooNew);
        let e = tokio::time::timeout(Duration::from_secs(5), st.fleet.ended());
        let e = e.await.expect("it ends");
        assert_eq!(e.code, RegistryCode::StoreSchemaTooNew);
        reg.stop().await;
    }
}

/// A node that cannot look answers `fleet.node_stale` until it can again.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_cannot_see_the_floor_waits() {
    for b in backends() {
        let (reg, clock) = start(b).await;
        sql(&reg, "ALTER TABLE nodes RENAME TO nodes_away").await;
        let r = reg.get("/api/v1/meta").await;
        assert_eq!(r.status, StatusCode::OK, "its last look is recent");
        clock.set(clock.now() + 40_000);
        let r = reg.get("/api/v1/meta").await;
        if b == Backend::Sqlite {
            assert_eq!(r.status, StatusCode::OK);
        } else {
            assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(code(&r), "fleet.node_stale");
            assert_eq!(r.header("retry-after"), Some("5"));
            let r = reg.get("/readyz").await;
            assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                r.json(),
                json!({ "store": "ok", "blobs": "ok", "fleet": "stale" })
            );
        }
        sql(&reg, "ALTER TABLE nodes_away RENAME TO nodes").await;
        // It looks by itself, and soon: nobody has to ask.
        answers(&reg).await;
        assert_eq!(reg.get("/readyz").await.status, StatusCode::OK);
        reg.stop().await;
    }
}

/// `fleet status` and `fleet finalize` (F537, F538): who may, what they show,
/// and what is refused. A store made by a build that records no nodes needs
/// the operator's word once, on Postgres only.
#[tokio::test(flavor = "multi_thread")]
async fn the_operator_sees_the_fleet_and_finalizes_it() {
    for b in backends() {
        let (reg, _clock) = start(b).await;
        let anonymous = reg.get("/api/v1/fleet").await;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
        let r = reg
            .post_anonymous("/api/v1/fleet/finalize", json!({}))
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let level = reg.state().store.node_level();
        let cli = |cmd: FleetCommand| {
            let (base, token) = (reg.base.clone(), reg.token.clone());
            tokio::task::spawn_blocking(move || run_fleet(&Client::new(&base, Some(token)), &cmd))
        };
        let status = async || cli(FleetCommand::Status).await.unwrap().unwrap();
        let finalize = async |to, all_nodes_upgraded| {
            cli(FleetCommand::Finalize {
                to,
                all_nodes_upgraded,
            })
            .await
            .unwrap()
        };

        // Born tracked: nothing to do, ever.
        let s = status().await;
        assert_eq!(
            (&s["floor"], &s["tracked"]),
            (&json!(FLEET), &json!(true)),
            "{s}"
        );
        assert_eq!(s["level"], level);
        assert_eq!(s["nodes"].as_array().unwrap().len(), 1, "{s}");
        let n = &s["nodes"][0];
        assert_eq!((&n["live"], &n["this_node"]), (&json!(true), &json!(true)));
        assert_eq!(n["roles"], json!(["serve", "scheduler"]));
        assert_eq!(n["instance"], reg.state().instance);
        assert_eq!(
            s["features"],
            json!([{ "name": "supersession", "level": FLEET,
                     "active": true, "waits_for": null }]),
            "{s}"
        );
        assert!(s["next"].as_str().unwrap().starts_with("Nothing to do"));

        // Made by a build before.
        sql(&reg, "UPDATE schema_migrations SET min_compatible = 1").await;
        let s = status().await;
        assert_eq!(
            (&s["floor"], &s["tracked"]),
            (&json!(1), &json!(false)),
            "{s}"
        );
        let seq = reg.last_seq().await;
        for to in [0, 1, FLEET - 1, level + 1, 999] {
            let e = finalize(Some(to), true).await.unwrap_err();
            assert_eq!(e.code, RegistryCode::RequestInvalid, "{to}");
        }
        if b == Backend::Postgres {
            assert!(s["next"].as_str().unwrap().contains("--all-nodes-upgraded"));
            let e = finalize(None, false).await.unwrap_err();
            assert_eq!(e.code, RegistryCode::FleetNotFinalized);
            assert!(e.message.contains("--all-nodes-upgraded"), "{e}");
            // A recorded older node that lives is never vouched for.
            sql(
                &reg,
                "INSERT INTO nodes (id, instance, roles, level, started_at, seen_at, steady_since)
                 SELECT 'x', 'last-week', 'serve', 5, seen_at, seen_at, seen_at FROM nodes",
            )
            .await;
            // Its id is not one of ours: the listing must not hide it.
            sql(
                &reg,
                "UPDATE nodes SET id = '01a2b3c4-0000-7000-8000-000000000001' WHERE id = 'x'",
            )
            .await;
            let e = finalize(None, true).await.unwrap_err();
            assert_eq!(e.code, RegistryCode::FleetNotFinalized);
            assert_eq!(e.detail.unwrap()["blocked_by"], json!(["last-week"]));
            let s = status().await;
            assert!(
                s["next"].as_str().unwrap().contains("last-week"),
                "it says whom: {s}"
            );
            assert_eq!(reg.last_seq().await, seq, "nothing is written");
            sql(&reg, "DELETE FROM nodes WHERE instance = 'last-week'").await;
            let e = finalize(None, true).await.unwrap_err();
            assert_eq!(e.detail.unwrap()["why"], "settling", "just started");
            settled(&reg).await;
        }
        let s = finalize(None, true).await.unwrap();
        assert_eq!(
            (&s["floor"], &s["tracked"]),
            (&json!(level), &json!(true)),
            "{s}"
        );
        let e = reg.events(seq).await;
        assert_eq!(e.len(), 1, "{e:#?}");
        assert_eq!(e[0]["type"], "fleet.level_raised");
        assert_eq!(e[0]["payload"]["cause"], "operator");
        assert_eq!(e[0]["payload"]["to"], level);
        finalize(None, false).await.unwrap();
        assert_eq!(reg.events(seq).await.len(), 1, "once");
        reg.stop().await;
    }
}

/// Stopped, a node is not waited for; `[fleet] finalize` reaches the store.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_node_leaves_and_manual_waits() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let mut text = config_text(b, dir.path()).await;
        text.push_str("\n[fleet]\nfinalize = \"manual\"\n");
        let reg = common::start_text(b, dir, &text).await;
        sql(&reg, "UPDATE schema_migrations SET min_compatible = 1").await;
        let r = reg.admin_get("/api/v1/fleet").await.json();
        let next = r["next"].as_str().unwrap();
        assert!(next.contains("fleet finalize"), "{r}");
        let st = reg.state();
        let e = st.store.require_level(FLEET, 1).await.unwrap_err();
        assert!(matches!(
            e,
            registry_store::StoreError::FleetNotFinalized(_)
        ));
        let target = match b {
            Backend::Sqlite => StoreTarget::Sqlite {
                path: reg.dir.path().join("data").join("registry.db"),
                readers: 1,
            },
            Backend::Postgres => StoreTarget::Postgres {
                url: std::fs::read_to_string(reg.dir.path().join("db-url")).unwrap(),
                max_connections: 2,
            },
        };
        drop(st);
        let mut reg = reg;
        reg.running.take().unwrap().shutdown().await;
        let s = SqlStore::open_as(&target, &Opening::default(), now_ms())
            .await
            .unwrap();
        let f = s.fleet().await.unwrap();
        assert_eq!(f.nodes.len(), 1, "only this one: {f:?}");
        s.close().await;
    }
}

/// The binary ends by itself, with the status and code of a refused start.
#[tokio::test(flavor = "multi_thread")]
async fn a_binary_the_fleet_left_behind_exits() {
    if !backends().contains(&Backend::Postgres) {
        return;
    }
    // A registry in this process makes the schema and stays.
    let (reg, _clock) = start(Backend::Postgres).await;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("registry.toml");
    let token = dir.path().join("admin.token");
    std::fs::write(&token, "osr_fleetfleetfleetfleetfleetfleetfleetfleet").unwrap();
    std::fs::write(
        &config,
        format!(
            "[server]\nlisten = \"127.0.0.1:0\"\ninstance_name = \"behind\"\nroles = [\"serve\"]\n\
             [data]\ndir = \"{0}/data\"\n[store]\nbackend = \"postgres\"\nurl_file = \"{1}/db-url\"\n\
             [blobs]\npath = \"{0}/blobs\"\n[bootstrap]\nadmin_token_file = \"{0}/admin.token\"\n\
             [[blob_urls.keys]]\nkid = \"k1\"\nfile = \"{0}/k1.key\"\n",
            dir.path().display(),
            reg.dir.path().display(),
        ),
    )
    .unwrap();
    std::fs::write(dir.path().join("k1.key"), "ab".repeat(32)).unwrap();
    let mut child = Command::new(BIN)
        .args(["serve", "--config"])
        .arg(&config)
        .env("OPENSEAT_LOG", "warn")
        .stdout(Stdio::piped())
        .stderr(Stdio::from(
            std::fs::File::create(dir.path().join("err")).unwrap(),
        ))
        .spawn()
        .unwrap();
    let err = || std::fs::read_to_string(dir.path().join("err")).unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let nodes = reg.state().store.fleet().await.unwrap().nodes;
        if nodes.iter().any(|n| n.instance == "behind") {
            break;
        }
        assert!(Instant::now() < end, "it never started: {}", err());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    raised_past(&reg).await;
    let end = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if Instant::now() > end {
            let _ = child.kill();
            panic!("it runs on: {}", err());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_eq!(status.code(), Some(1), "{}", err());
    assert!(err().contains("error: store.schema_too_new"), "{}", err());
    reg.stop().await;
}

/// Every request that waits for a look shares it and its failure, and until
/// the node can look again the next ones are answered at once. The same with
/// a client that does not wait for the answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_look_that_hangs_is_waited_for_once() {
    if !backends().contains(&Backend::Postgres) {
        return;
    }
    let (reg, clock) = start(Backend::Postgres).await;
    let mut hold = common::writable_db(&reg).await;
    let mut hold = hold.begin().await.unwrap();
    sqlx::query("LOCK TABLE nodes IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *hold)
        .await
        .unwrap();
    clock.set(clock.now() + 40_000);
    let url = format!("{}/api/v1/meta", reg.base);
    let impatient = reg.http.get(&url).timeout(Duration::from_millis(300));
    assert!(impatient.send().await.is_err());
    let asked = Instant::now();
    let all = futures_util::future::join_all((0..8).map(|_| reg.get("/api/v1/meta"))).await;
    let took = asked.elapsed();
    for r in &all {
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(code(r), "fleet.node_stale");
    }
    // One look gives up after 8 seconds; eight in turn took 64.
    assert!(took < Duration::from_secs(30), "{took:?}");
    let asked = Instant::now();
    for _ in 0..8 {
        let r = reg.get("/api/v1/meta").await;
        assert_eq!(code(&r), "fleet.node_stale");
    }
    let took = asked.elapsed();
    assert!(took < Duration::from_secs(6), "{took:?}");
    hold.rollback().await.unwrap();
    answers(&reg).await;
    reg.stop().await;
}

/// A Postgres database of its own, dropped at the end of the test.
struct OwnDb {
    base: String,
    name: String,
}

impl OwnDb {
    async fn new() -> OwnDb {
        let base = common::postgres_url().unwrap();
        let name = common::pg_schema::next_name();
        let db = OwnDb { base, name };
        db.admin(&format!("CREATE DATABASE {}", db.name)).await;
        db
    }

    async fn admin(&self, q: &str) {
        let mut c = sqlx::PgConnection::connect(&self.base).await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(q))
            .execute(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
    }

    fn url(&self) -> String {
        let (server, rest) = self.base.rsplit_once('/').unwrap();
        let query = rest
            .split_once('?')
            .map_or(String::new(), |(_, q)| format!("?{q}"));
        format!("{server}/{}{query}", self.name)
    }

    /// As an operator, or a service at its limit of storage, does it: every
    /// session is ended, and new ones only read.
    async fn read_only(&self, on: bool) {
        let name = &self.name;
        self.admin(&format!(
            "ALTER DATABASE {name} SET default_transaction_read_only = {on};
             SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{name}'"
        ))
        .await;
    }

    /// `q`, by a session that may write all the same.
    async fn write(&self, q: &str) {
        let mut c = sqlx::PgConnection::connect(&self.url()).await.unwrap();
        for q in ["SET default_transaction_read_only = off", q] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(q))
                .execute(&mut c)
                .await
                .unwrap();
        }
        c.close().await.unwrap();
    }
}

/// A read-only database takes no node out: all that can be read is served,
/// however long it lasts, because nothing can raise the floor. Only beside a
/// newer node that does write, one that cannot does not go on.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_database_stops_no_reads() {
    if !backends().contains(&Backend::Postgres) {
        return;
    }
    let b = Backend::Postgres;
    let db = OwnDb::new().await;
    let dir = tempfile::tempdir().unwrap();
    let text = config_text(b, dir.path()).await;
    std::fs::write(dir.path().join("db-url"), db.url()).unwrap();
    let clock = Arc::new(OffsetClock::at(now_ms()));
    let types = registry_server::app::type_registry();
    let reg = common::start_text_clocked(b, dir, &text, types, clock.clone()).await;
    reg.repo("stubs").await;
    reg.publish("stubs", "demo", "1.0").await;
    let page = "/default/stubs/simple/";
    reg.wait_text(page, |t| t.contains("demo")).await;

    db.read_only(true).await;
    // The others do not count this node any more either.
    db.write("UPDATE nodes SET seen_at = seen_at - 3600000")
        .await;
    for _ in 0..3 {
        // The probe comes first: it looks again as a request does.
        clock.set(clock.now() + 40_000);
        let r = reg.get("/readyz").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        clock.set(clock.now() + 40_000);
        let r = reg.get(page).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(reg.get("/api/v1/meta").await.status, StatusCode::OK);
    }

    // A newer node beside it, which writes, and has for long enough.
    db.write(
        "INSERT INTO nodes (id, instance, roles, level, started_at, seen_at, steady_since)
         SELECT '01a2b3c4-0000-7000-8000-000000000001', 'new', 'serve', 999, started_at,
            seen_at + 3600000, seen_at - 3600000 FROM nodes",
    )
    .await;
    clock.set(clock.now() + 40_000);
    let r = reg.get(page).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(code(&r), "fleet.node_stale");
    let r = reg.get("/readyz").await;
    assert_eq!(r.json()["fleet"], "stale", "{}", r.json());

    db.read_only(false).await;
    answers(&reg).await;
    reg.stop().await;
    db.admin(&format!("DROP DATABASE {} WITH (FORCE)", db.name))
        .await;
}

/// A node that stops goes on looking while a request it has let in is still
/// being answered, however long that takes: the others wait for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_looks_until_its_last_request_has_ended() {
    if !backends().contains(&Backend::Postgres) {
        return;
    }
    let (mut reg, _clock) = start_scans_elsewhere(Backend::Postgres).await;
    uploaded(&reg).await;
    let ask = json!({ "kinds": ["scan"], "capabilities": ["adapter:stub"],
        "max": 1, "wait": "20s", "worker": "w" });
    let r = reg.post("/api/v1/jobs/lease", ask).await.json();
    let url = r["jobs"][0]["payload"]["blob_url"].as_str().unwrap();
    let st = reg.state();
    st.lease.test_blob_delay_ms.store(25_000, Ordering::SeqCst);
    let slow = tokio::spawn(reg.http.get(url).send());
    tokio::time::sleep(Duration::from_secs(2)).await;
    drop(st);
    let mut db = common::writable_db(&reg).await;
    let stop = tokio::spawn(reg.running.take().unwrap().shutdown());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut seen = async || -> Option<i64> {
        sqlx::query_scalar("SELECT MAX(seen_at) FROM nodes")
            .fetch_one(&mut db)
            .await
            .unwrap()
    };
    let at_stop = seen().await.expect("it is still recorded");
    while !slow.is_finished() && seen().await == Some(at_stop) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(!slow.is_finished(), "it looked no more once told to stop");
    assert!(seen().await.unwrap() > at_stop);
    assert_eq!(slow.await.unwrap().unwrap().status(), StatusCode::OK);
    stop.await.unwrap();
    assert_eq!(seen().await, None, "then it is gone");
}

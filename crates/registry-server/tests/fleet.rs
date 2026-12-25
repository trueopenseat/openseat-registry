//! E06 story 6.7 (rulings F535 to F538): the fleet floor through HTTP, the
//! command line and the binary, on SQLite and, when
//! `REGISTRY_TEST_POSTGRES_URL` is set, on Postgres.

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, Reg, backends, config_text};
use registry_cli::{Client, FleetCommand, run_fleet};
use registry_store::level::{FLEET, SUPERSESSION};
use registry_store::{FleetRepo, Opening, SqlStore, StoreTarget};
use registry_types::RegistryCode;
use registry_types::time::{Clock, OffsetClock, now_ms};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::Connection;
use std::process::{Command, Stdio};
use std::sync::Arc;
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
        let (reg, clock) = start(b).await;
        assert_eq!(reg.get("/api/v1/meta").await.status, StatusCode::OK);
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
        let st = reg.state();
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
        assert_eq!(reg.get("/api/v1/meta").await.status, StatusCode::OK);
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
        let f = &s["features"][0];
        assert_eq!(
            (&f["name"], &f["active"]),
            (&json!("supersession"), &json!(true))
        );
        assert_eq!(f["waits_for"], Value::Null);
        assert!(s["next"].as_str().unwrap().starts_with("Nothing to do"));

        // Made by a build before.
        sql(&reg, "UPDATE schema_migrations SET min_compatible = 1").await;
        let s = status().await;
        assert_eq!(
            (&s["floor"], &s["tracked"]),
            (&json!(1), &json!(false)),
            "{s}"
        );
        assert_eq!(s["features"][0]["active"], false);
        let seq = reg.last_seq().await;
        for to in [0, 1, FLEET - 1, level + 1, 999] {
            let e = finalize(Some(to), true).await.unwrap_err();
            assert_eq!(e.code, RegistryCode::RequestInvalid, "{to}");
        }
        if b == Backend::Postgres {
            assert_eq!(s["features"][0]["waits_for"]["why"], "untracked", "{s}");
            assert!(s["next"].as_str().unwrap().contains("--all-nodes-upgraded"));
            let e = finalize(None, false).await.unwrap_err();
            assert_eq!(e.code, RegistryCode::FleetNotFinalized);
            assert!(e.message.contains("--all-nodes-upgraded"), "{e}");
            // A recorded older node that lives is never vouched for.
            sql(
                &reg,
                "INSERT INTO nodes (id, instance, roles, level, started_at, seen_at)
                 SELECT 'x', 'last-week', 'serve', 5, seen_at, seen_at FROM nodes",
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
            assert_eq!(
                status().await["features"][0]["waits_for"]["blocked_by"],
                json!(["last-week"])
            );
            assert_eq!(reg.last_seq().await, seq, "nothing is written");
            sql(&reg, "DELETE FROM nodes WHERE instance = 'last-week'").await;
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
        assert_eq!(r["features"][0]["waits_for"]["why"], "manual", "{r}");
        let st = reg.state();
        let e = st.store.require_level(SUPERSESSION, 1).await.unwrap_err();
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

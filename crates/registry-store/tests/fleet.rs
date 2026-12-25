//! E06 story 6.7 (rulings F535 to F539): the fleet floor, on SQLite and, when
//! `REGISTRY_TEST_POSTGRES_URL` is set, on Postgres.

use registry_store::level::{FLEET, SUPERSESSION};
use registry_store::{
    EventRepo, FleetRepo, FleetWait, Opening, SqlStore, StoreError, StoreMeta, StoreTarget,
};
use registry_types::Principal;
use std::sync::Arc;

#[path = "support/pg_schema.rs"]
mod pg_schema;

const T0: i64 = 1_800_000_000_000;
/// A level no build has yet.
const NEXT: i64 = 99;

/// An empty database, and what keeps it.
struct Db {
    target: StoreTarget,
    _dir: Option<tempfile::TempDir>,
    _schema: Option<Arc<pg_schema::Schema>>,
}

fn sqlite() -> Db {
    let dir = tempfile::tempdir().unwrap();
    Db {
        target: StoreTarget::Sqlite {
            path: dir.path().join("registry.db"),
            readers: 2,
        },
        _dir: Some(dir),
        _schema: None,
    }
}

async fn postgres() -> Option<Db> {
    let base = std::env::var("REGISTRY_TEST_POSTGRES_URL")
        .ok()
        .filter(|u| !u.is_empty());
    let Some(base) = base else {
        eprintln!("REGISTRY_TEST_POSTGRES_URL is not set: skipped");
        return None;
    };
    let schema = pg_schema::fresh(&base).await;
    Some(Db {
        target: StoreTarget::Postgres {
            url: schema.url(),
            max_connections: 4,
        },
        _dir: None,
        _schema: Some(schema),
    })
}

async fn both() -> Vec<Db> {
    let mut out = vec![sqlite()];
    out.extend(postgres().await);
    out
}

fn node(name: &str) -> Opening {
    Opening {
        instance: name.to_owned(),
        roles: "serve".to_owned(),
        ..Opening::default()
    }
}

/// A node of a later release, whose newest migration is [`NEXT`].
fn newer(name: &str) -> Opening {
    Opening {
        test_level: Some(NEXT),
        ..node(name)
    }
}

async fn open(db: &Db, o: &Opening) -> SqlStore {
    SqlStore::open_as(&db.target, o, T0).await.unwrap()
}

async fn sql(s: &SqlStore, q: &str) {
    sqlx::query(sqlx::AssertSqlSafe(q))
        .execute(s.writer_pool())
        .await
        .unwrap();
}

/// The store as a build before [`FLEET`] made it.
async fn made_before(s: &SqlStore) {
    sql(s, "UPDATE schema_migrations SET min_compatible = 1").await;
}

/// `name` was last seen `ms` ago.
async fn unseen_for(s: &SqlStore, name: &str, ms: i64) {
    sql(
        s,
        &format!("UPDATE nodes SET seen_at = seen_at - {ms} WHERE instance = '{name}'"),
    )
    .await;
}

fn waits(e: Result<impl std::fmt::Debug, StoreError>) -> (FleetWait, Vec<String>) {
    match e {
        Err(StoreError::FleetNotFinalized(w)) => (w.why, w.blocked_by),
        other => panic!("{other:?}"),
    }
}

/// Test 1: a store born with this build is tracked; one made before keeps
/// its floor, and gets its records all the same.
#[tokio::test]
async fn a_new_store_is_born_tracked_and_an_older_one_is_not_touched() {
    for db in both().await {
        let s = open(&db, &node("a")).await;
        let f = s.fleet().await.unwrap();
        assert_eq!(
            (f.floor, f.tracked, f.level),
            (FLEET, true, s.schema_version())
        );
        assert_eq!(f.nodes.len(), 1);
        assert_eq!((f.nodes[0].id, f.nodes[0].live), (f.id, true));
        s.leave().await.unwrap();
        assert!(s.fleet().await.unwrap().nodes.is_empty());

        // As the build before left it: no table, no row, no floor.
        sql(&s, "DROP TABLE nodes").await;
        sql(
            &s,
            &format!("DELETE FROM schema_migrations WHERE number = {FLEET}"),
        )
        .await;
        made_before(&s).await;
        s.close().await;
        drop(s);
        let s = open(&db, &node("b")).await;
        let f = s.fleet().await.unwrap();
        assert_eq!((f.floor, f.tracked), (1, false));
        assert_eq!(f.nodes[0].instance, "b");
        let m = s.applied_migrations().await.unwrap();
        assert!(m.iter().any(|m| m.number == FLEET && m.min_compatible == 1));
        s.close().await;
    }
}

/// Test 2, SQLite: the lock file proves one process, on any store.
#[tokio::test]
async fn sqlite_raises_at_first_use_and_says_so() {
    let db = sqlite();
    let s = open(&db, &node("only")).await;
    made_before(&s).await;
    assert_eq!(s.level_waits(SUPERSESSION, T0).await, Ok(None));
    assert_eq!(s.fleet().await.unwrap().floor, 1, "asking raises nothing");
    s.require_level(SUPERSESSION, T0).await.unwrap();
    assert_eq!(s.fleet().await.unwrap().floor, SUPERSESSION);
    let seq = s.last_seq().await.unwrap();
    s.require_level(SUPERSESSION, T0).await.unwrap();
    assert_eq!(s.last_seq().await.unwrap(), seq, "once");
    let e = s
        .events_after(0, 10, None, Some("fleet.level_raised"))
        .await
        .unwrap();
    assert_eq!(e.len(), 1);
    assert_eq!(
        e[0].payload,
        serde_json::json!({ "from": 1, "to": SUPERSESSION, "cause": "single_node", "instance": "only" })
    );
    // Never past this process, though the store knows a later migration.
    s.record_fake_migration(NEXT, 1, T0).await.unwrap();
    assert_eq!(s.require_level(NEXT, T0).await, Err(StoreError::NotFound));

    // The rows of processes that ended are not its fleet.
    s.close().await;
    drop(s);
    let s = open(&db, &node("again")).await;
    assert_eq!(s.fleet().await.unwrap().nodes.len(), 1);
    s.close().await;
}

/// Test 2, Postgres: tracked, the floor rises when no older node is live;
/// a live one is named, and counts for 90 seconds after it was last seen.
#[tokio::test]
async fn postgres_waits_for_older_nodes() {
    let Some(db) = postgres().await else { return };
    let old = open(&db, &node("old")).await;
    old.record_fake_migration(NEXT, 1, T0).await.unwrap();
    let new = open(&db, &newer("new")).await;
    // At the level every node has, nobody is waited for.
    new.require_level(SUPERSESSION, T0).await.unwrap();
    let e = (FleetWait::OlderNodes, vec!["old".to_owned()]);
    assert_eq!(waits(new.require_level(NEXT, T0).await), e);
    let asked = new.level_waits(NEXT, T0).await.unwrap().unwrap();
    assert_eq!((asked.why, asked.blocked_by), e);
    // The application's clock has no say: the database's times all nodes.
    assert_eq!(waits(new.require_level(NEXT, T0 + 86_400_000).await), e);

    unseen_for(&new, "old", 85_000).await;
    assert_eq!(waits(new.require_level(NEXT, T0).await), e, "it may answer");
    // Alive after all: it says so before it answers again.
    assert_eq!(old.heartbeat(T0).await, Ok(FLEET));
    unseen_for(&new, "old", 85_000).await;
    assert_eq!(waits(new.require_level(NEXT, T0).await), e);
    unseen_for(&new, "old", 6_000).await;
    let seq = new.last_seq().await.unwrap();
    new.require_level(NEXT, T0).await.unwrap();
    let e = new.events_after(seq, 10, None, None).await.unwrap();
    assert_eq!(e.len(), 1);
    assert_eq!(
        e[0].payload,
        serde_json::json!({ "from": FLEET, "to": NEXT, "cause": "all_nodes", "instance": "new" })
    );
    // The one that slept finds out at its next look, and test 5: neither it
    // nor another of its build starts again.
    assert_eq!(old.heartbeat(T0).await, Ok(NEXT));
    let refused = SqlStore::open_as(&db.target, &node("old2"), T0).await;
    assert_eq!(
        refused.err(),
        Some(StoreError::SchemaTooNew {
            db: NEXT,
            binary: FLEET
        })
    );
    old.close().await;
    new.close().await;
}

/// Two processes may share a name (`server.instance_name`): each counts.
#[tokio::test]
async fn postgres_counts_processes_not_names() {
    let Some(db) = postgres().await else { return };
    let old = open(&db, &node("same")).await;
    old.record_fake_migration(NEXT, 1, T0).await.unwrap();
    let new = open(&db, &newer("same")).await;
    new.heartbeat(T0).await.unwrap();
    let why = waits(new.require_level(NEXT, T0).await);
    assert_eq!(why, (FleetWait::OlderNodes, vec!["same".to_owned()]));
    old.leave().await.unwrap();
    new.require_level(NEXT, T0).await.unwrap();
    old.close().await;
    new.close().await;
}

/// A store made by a build that records nothing waits for the operator, who
/// vouches for the nodes nobody sees, never for one that is seen (test 7).
#[tokio::test]
async fn postgres_untracked_waits_for_the_operator() {
    let Some(db) = postgres().await else { return };
    let old = open(&db, &node("old")).await;
    old.record_fake_migration(NEXT, 1, T0).await.unwrap();
    made_before(&old).await;
    let new = open(&db, &newer("new")).await;
    let untracked = (FleetWait::Untracked, vec![]);
    assert_eq!(waits(new.require_level(SUPERSESSION, T0).await), untracked);
    let admin = Principal::bootstrap_admin();
    let seq = new.last_seq().await.unwrap();
    let go = async |to, all| new.finalize_fleet(to, all, &admin, T0).await;
    assert_eq!(waits(go(SUPERSESSION, false).await), untracked);
    let live = (FleetWait::OlderNodes, vec!["old".to_owned()]);
    assert_eq!(waits(go(NEXT, true).await), live, "it is seen to run");
    assert_eq!(new.fleet().await.unwrap().floor, 1);
    assert_eq!(
        new.last_seq().await.unwrap(),
        seq,
        "refused, nothing written"
    );
    assert_eq!(go(SUPERSESSION, true).await, Ok(SUPERSESSION));
    assert_eq!(go(SUPERSESSION, false).await, Ok(SUPERSESSION), "again");
    let e = new.events_after(seq, 10, None, None).await.unwrap();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].payload["cause"], "operator");
    assert_eq!(e[0].principal, admin);
    // Tracked from here on: no operator again.
    old.leave().await.unwrap();
    new.require_level(NEXT, T0).await.unwrap();
    old.close().await;
    new.close().await;
}

/// `fleet.finalize = "manual"`: only the operator raises, on either backend.
#[tokio::test]
async fn manual_waits_for_the_operator() {
    for db in both().await {
        let manual = Opening {
            auto_finalize: false,
            ..node("m")
        };
        let s = open(&db, &manual).await;
        made_before(&s).await;
        let why = waits(s.require_level(SUPERSESSION, T0).await);
        assert_eq!(why, (FleetWait::Manual, vec![]));
        let admin = Principal::bootstrap_admin();
        s.finalize_fleet(SUPERSESSION, true, &admin, T0)
            .await
            .unwrap();
        s.require_level(SUPERSESSION, T0).await.unwrap();
        s.close().await;
    }
}

/// The lock of `sql/fleet.rs`, as its two numbers.
const LOCK: &str = "(1718382447, hashtext(current_schema()))";

/// A raise in progress holds back a look and a start, and both see its floor:
/// a node it did not count never goes on below it. A look in progress holds
/// back a raise, which then counts that node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_raise_and_a_look_exclude_each_other() {
    use std::time::Duration;
    let Some(db) = postgres().await else { return };
    let new = open(&db, &newer("new")).await;
    new.record_fake_migration(NEXT, 1, T0).await.unwrap();
    let old = open(&db, &node("old")).await;
    let begin = async |lock: &str| {
        let mut tx = new.writer_pool().begin().await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {lock}{LOCK}")))
            .execute(&mut *tx)
            .await
            .unwrap();
        tx
    };

    // A look in progress: the raise waits for it, and sees it.
    unseen_for(&new, "old", 100_000).await;
    let mut look = begin("pg_advisory_xact_lock_shared").await;
    sqlx::query("UPDATE nodes SET seen_at = seen_at + 100000 WHERE instance = 'old'")
        .execute(&mut *look)
        .await
        .unwrap();
    let raise = tokio::spawn({
        let new = new.clone();
        async move { new.require_level(NEXT, T0).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!raise.is_finished());
    look.commit().await.unwrap();
    let why = waits(raise.await.unwrap());
    assert_eq!(why, (FleetWait::OlderNodes, vec!["old".to_owned()]));

    // A raise in progress: the look and the start wait for it, and see it.
    let mut raise = begin("pg_advisory_xact_lock").await;
    let look = tokio::spawn({
        let old = old.clone();
        async move { old.heartbeat(T0).await }
    });
    let start = tokio::spawn({
        let target = db.target.clone();
        async move { SqlStore::open_as(&target, &node("starts"), T0).await }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!look.is_finished() && !start.is_finished());
    sqlx::query("UPDATE schema_migrations SET min_compatible = number WHERE number = $1")
        .bind(NEXT)
        .execute(&mut *raise)
        .await
        .unwrap();
    raise.commit().await.unwrap();
    assert_eq!(look.await.unwrap(), Ok(NEXT));
    let start = start.await.unwrap();
    assert!(
        matches!(start, Err(StoreError::SchemaTooNew { db: NEXT, .. })),
        "{:?}",
        start.err()
    );
    old.close().await;
    new.close().await;
}

/// Test 4: an older node that starts while the floor rises is either seen
/// (no raise) or refused; one that looks while it rises, likewise. Never does
/// one run on below the floor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_start_never_slips_past_a_raise() {
    let (mut raised, mut refused) = (0, 0);
    for round in 0..12_u64 {
        let Some(db) = postgres().await else { return };
        let new = open(&db, &newer("new")).await;
        new.record_fake_migration(NEXT, 1, T0).await.unwrap();
        let slept = open(&db, &node("slept")).await;
        unseen_for(&new, "slept", 100_000).await;
        let start = {
            let target = db.target.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(round * 5)).await;
                SqlStore::open_as(&target, &node("starts"), T0).await
            })
        };
        let look = {
            let slept = slept.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(round * 5)).await;
                slept.heartbeat(T0).await.unwrap()
            })
        };
        let raise = {
            let new = new.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                new.require_level(NEXT, T0).await
            })
        };
        let (start, look, raise) = (
            start.await.unwrap(),
            look.await.unwrap(),
            raise.await.unwrap(),
        );
        if raise.is_ok() {
            raised += 1;
            assert_eq!(look, NEXT, "round {round}: it looked after the raise");
            assert!(
                matches!(start, Err(StoreError::SchemaTooNew { db: NEXT, .. })),
                "round {round}: {:?}",
                start.err()
            );
            refused += 1;
        } else {
            let (why, by) = waits(raise);
            assert_eq!(why, FleetWait::OlderNodes, "round {round}");
            assert!(!by.is_empty());
            assert!(look == FLEET || start.is_ok(), "round {round}");
            if let Ok(s) = start {
                s.close().await;
            }
        }
        slept.close().await;
        new.close().await;
    }
    eprintln!("raised {raised}, starts refused {refused} of 12");
}

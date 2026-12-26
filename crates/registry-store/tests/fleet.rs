//! E06 story 6.7 (rulings F535 to F539): the fleet floor, on SQLite and, when
//! `REGISTRY_TEST_POSTGRES_URL` is set, on Postgres.

use registry_store::level::{FEATURES, FLEET, Feature};
use registry_store::{
    EventRepo, FleetRepo, FleetWait, FloorRead, Opening, SqlStore, StoreError, StoreMeta,
    StoreTarget,
};
use registry_types::Principal;
use std::sync::Arc;

#[path = "support/pg_schema.rs"]
mod pg_schema;

const T0: i64 = 1_800_000_000_000;
/// A level no build has yet.
const NEXT: i64 = 99;

/// This build's own level: the newest migration it knows.
fn newest() -> i64 {
    SqlStore::newest_migration(registry_store::Backend::Sqlite)
}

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

const HOUR: i64 = 3_600_000;

/// `name` was last seen `ms` earlier than it was. An hour either way: the
/// exact limits are the unit tests' of `model.rs`, which have no clock.
async fn unseen_for(s: &SqlStore, name: &str, ms: i64) {
    sql(
        s,
        &format!("UPDATE nodes SET seen_at = seen_at - {ms} WHERE instance = '{name}'"),
    )
    .await;
}

/// `name` has recorded itself without a gap for `ms` longer than it has.
async fn steady_for(s: &SqlStore, name: &str, ms: i64) {
    sql(
        s,
        &format!("UPDATE nodes SET steady_since = steady_since - {ms} WHERE instance = '{name}'"),
    )
    .await;
}

/// Until a session waits for the fleet lock (`n` of them).
async fn waiting(s: &SqlStore, n: i64) {
    for _ in 0..600 {
        let w: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
             AND classid = 1718382447 AND CAST(objid AS BIGINT) =
                (CAST(hashtext(current_schema()) AS BIGINT) & 4294967295)",
        )
        .fetch_one(s.writer_pool())
        .await
        .unwrap();
        if w >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("nobody waits for the fleet lock");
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
    assert_eq!(s.level_waits(FLEET, T0).await, Ok(None));
    assert_eq!(s.fleet().await.unwrap().floor, 1, "asking raises nothing");
    s.require_level(FLEET, T0).await.unwrap();
    assert_eq!(s.fleet().await.unwrap().floor, FLEET);
    let seq = s.last_seq().await.unwrap();
    s.require_level(FLEET, T0).await.unwrap();
    assert_eq!(s.last_seq().await.unwrap(), seq, "once");
    let e = s
        .events_after(0, 10, None, Some("fleet.level_raised"))
        .await
        .unwrap();
    assert_eq!(e.len(), 1);
    assert_eq!(
        e[0].payload,
        serde_json::json!({ "from": 1, "to": FLEET, "cause": "single_node", "instance": "only" })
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
    new.require_level(FLEET, T0).await.unwrap();
    let e = (FleetWait::OlderNodes, vec!["old".to_owned()]);
    assert_eq!(waits(new.require_level(NEXT, T0).await), e);
    let asked = new.level_waits(NEXT, T0).await.unwrap().unwrap();
    assert_eq!((asked.why, asked.blocked_by), e);
    // The application's clock has no say: the database's times all nodes.
    assert_eq!(waits(new.require_level(NEXT, T0 + 86_400_000).await), e);

    // Unseen: no longer waited for, but the new one has only just come, and
    // one that lives may not have had the time to say so.
    unseen_for(&new, "old", HOUR).await;
    let settling = (FleetWait::Settling, vec![]);
    assert_eq!(waits(new.require_level(NEXT, T0).await), settling);
    let admin = Principal::bootstrap_admin();
    let by_hand = new.finalize_fleet(NEXT, true, &admin, T0).await;
    assert_eq!(waits(by_hand), settling, "nor does the operator know");
    steady_for(&new, "new", HOUR).await;
    // Alive after all: it says so before it answers again.
    assert_eq!(old.heartbeat(T0).await, Ok(FLEET));
    assert_eq!(waits(new.require_level(NEXT, T0).await), e);
    unseen_for(&new, "old", HOUR).await;
    // A gap in its own records (no writes, a jump of the clock, a fail-over
    // that lost rows): it begins again.
    unseen_for(&new, "new", HOUR).await;
    assert_eq!(waits(new.require_level(NEXT, T0).await), settling);
    new.heartbeat(T0).await.unwrap();
    assert_eq!(waits(new.require_level(NEXT, T0).await), settling);
    steady_for(&new, "new", HOUR).await;
    new.heartbeat(T0).await.unwrap();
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
            binary: newest(),
            missing: None,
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
    steady_for(&new, "same", HOUR).await;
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
    assert_eq!(waits(new.require_level(FLEET, T0).await), untracked);
    let admin = Principal::bootstrap_admin();
    let seq = new.last_seq().await.unwrap();
    let go = async |to, all| new.finalize_fleet(to, all, &admin, T0).await;
    assert_eq!(waits(go(FLEET, false).await), untracked);
    let live = (FleetWait::OlderNodes, vec!["old".to_owned()]);
    assert_eq!(waits(go(NEXT, true).await), live, "it is seen to run");
    assert_eq!(new.fleet().await.unwrap().floor, 1);
    assert_eq!(
        new.last_seq().await.unwrap(),
        seq,
        "refused, nothing written"
    );
    steady_for(&new, "new", HOUR).await;
    assert_eq!(go(FLEET, true).await, Ok(FLEET));
    assert_eq!(go(FLEET, false).await, Ok(FLEET), "again");
    let e = new.events_after(seq, 10, None, None).await.unwrap();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].payload["cause"], "operator");
    assert_eq!(e[0].principal, admin);
    // Tracked from here on: no operator again.
    old.leave().await.unwrap();
    steady_for(&new, "new", HOUR).await;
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
        let why = waits(s.require_level(FLEET, T0).await);
        assert_eq!(why, (FleetWait::Manual, vec![]));
        let admin = Principal::bootstrap_admin();
        steady_for(&s, "m", HOUR).await;
        s.finalize_fleet(FLEET, true, &admin, T0).await.unwrap();
        s.require_level(FLEET, T0).await.unwrap();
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
    let Some(db) = postgres().await else { return };
    let new = open(&db, &newer("new")).await;
    steady_for(&new, "new", HOUR).await;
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
    unseen_for(&new, "old", HOUR).await;
    let mut look = begin("pg_advisory_xact_lock_shared").await;
    sqlx::query("UPDATE nodes SET seen_at = seen_at + 3600000 WHERE instance = 'old'")
        .execute(&mut *look)
        .await
        .unwrap();
    let raise = tokio::spawn({
        let new = new.clone();
        async move { new.require_level(NEXT, T0).await }
    });
    waiting(&new, 1).await;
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
    waiting(&new, 2).await;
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
        unseen_for(&new, "slept", HOUR).await;
        steady_for(&new, "new", HOUR).await;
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

/// Every connection of `s` can only read, as a full or read-only database
/// leaves them.
async fn read_only(s: &SqlStore, on: bool) {
    set_all(s, &format!("SET default_transaction_read_only = {on}")).await;
}

/// `q` on every connection of `s`.
async fn set_all(s: &SqlStore, q: &str) {
    let mut all = Vec::new();
    for _ in 0..4 {
        let mut c = s.writer_pool().acquire().await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(q))
            .execute(&mut *c)
            .await
            .unwrap();
        all.push(c);
    }
}

/// A node that cannot record itself goes by the floor it reads, while the
/// others count it or nobody could raise the floor past it soon.
#[tokio::test]
async fn postgres_a_node_that_only_reads_knows_when_the_floor_holds() {
    let Some(db) = postgres().await else { return };
    let old = open(&db, &node("old")).await;
    let holds = |holds| {
        Ok(FloorRead {
            floor: FLEET,
            holds,
        })
    };
    read_only(&old, true).await;
    assert!(old.heartbeat(T0).await.is_err());
    assert_eq!(old.read_floor().await, holds(true), "it is counted");

    // No longer counted. It is alone: nobody raises.
    let other = open(&db, &node("peer")).await;
    unseen_for(&other, "old", HOUR).await;
    steady_for(&other, "peer", HOUR).await;
    assert_eq!(old.read_floor().await, holds(true), "nor does a peer");

    // A newer one that has just come cannot raise yet; one that has been
    // there nearly long enough could, before this one looks again.
    other.record_fake_migration(NEXT, 1, T0).await.unwrap();
    let new = open(&db, &newer("new")).await;
    assert_eq!(old.read_floor().await, holds(true));
    assert_eq!(
        waits(new.require_level(NEXT, T0).await),
        (FleetWait::OlderNodes, vec!["peer".to_owned()])
    );
    other.leave().await.unwrap();
    assert_eq!(
        waits(new.require_level(NEXT, T0).await),
        (FleetWait::Settling, vec![])
    );
    steady_for(&new, "new", 60_000).await;
    assert_eq!(old.read_floor().await, holds(false));

    // The database takes writes from nobody: the newer one's records end,
    // and once it is not counted either nothing can raise.
    unseen_for(&new, "new", HOUR).await;
    assert_eq!(old.read_floor().await, holds(true));
    // It begins again when writes work, and by then the old one is counted.
    new.heartbeat(T0).await.unwrap();
    assert_eq!(old.read_floor().await, holds(true));
    read_only(&old, false).await;
    assert_eq!(old.heartbeat(T0).await, Ok(FLEET));
    steady_for(&new, "new", HOUR).await;
    assert_eq!(
        waits(new.require_level(NEXT, T0).await),
        (FleetWait::OlderNodes, vec!["old".to_owned()])
    );

    // Raised after all, it reads so.
    old.leave().await.unwrap();
    new.require_level(NEXT, T0).await.unwrap();
    assert_eq!(old.read_floor().await.unwrap().floor, NEXT);
    for s in [old, other, new] {
        s.close().await;
    }
}

/// A raise waits for `events`, which a migration or a long write may hold,
/// before it stops the looks, not while; and for the looks not for long.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_a_raise_that_waits_stops_nobody() {
    let Some(db) = postgres().await else { return };
    let old = open(&db, &node("old")).await;
    old.record_fake_migration(NEXT, 1, T0).await.unwrap();
    let new = open(&db, &newer("new")).await;
    steady_for(&new, "new", HOUR).await;
    unseen_for(&new, "old", HOUR).await;

    // As `CREATE INDEX` on `events` does.
    let mut index = old.writer_pool().begin().await.unwrap();
    sqlx::query("LOCK TABLE events IN SHARE MODE")
        .execute(&mut *index)
        .await
        .unwrap();
    let raise = tokio::spawn({
        let new = new.clone();
        async move { new.require_level(NEXT, T0).await }
    });
    let mut waits_for_events = false;
    for _ in 0..600 {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_locks
             WHERE NOT granted AND relation = CAST('events' AS regclass)",
        )
        .fetch_one(old.writer_pool())
        .await
        .unwrap();
        waits_for_events = n > 0;
        if waits_for_events {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(waits_for_events && !raise.is_finished());
    assert_eq!(old.heartbeat(T0).await, Ok(FLEET), "it looks meanwhile");
    index.commit().await.unwrap();
    // And was counted: the raise comes after its look.
    let why = waits(raise.await.unwrap());
    assert_eq!(why, (FleetWait::OlderNodes, vec!["old".to_owned()]));

    // A look that does not end: the raise gives up.
    unseen_for(&new, "old", HOUR).await;
    let mut look = old.writer_pool().begin().await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT pg_advisory_xact_lock_shared{LOCK}"
    )))
    .execute(&mut *look)
    .await
    .unwrap();
    let e = new.require_level(NEXT, T0).await.unwrap_err();
    assert!(matches!(e, StoreError::Unavailable(_)), "{e:?}");
    look.rollback().await.unwrap();
    new.require_level(NEXT, T0).await.unwrap();
    old.close().await;
    new.close().await;
}

/// The SQL blocks after `<!-- recovery: name -->` in README.md.
fn readme(name: &str) -> String {
    let text = include_str!("../../../README.md");
    let (_, rest) = text
        .split_once(&format!("<!-- recovery: {name} -->\n```sql\n"))
        .unwrap();
    rest.split_once("\n```").unwrap().0.to_owned()
}

/// "If the floor is too high" of README.md, to the letter: the floor, and
/// the `to` of the newest raise that the registry made.
async fn recovery_look(db: &Db) -> (i64, Option<i64>) {
    use sqlx::Row;
    let mut c = by_hand(db).await;
    let both = readme("look");
    let mut asks = both.lines();
    let q = asks.next().unwrap().to_owned();
    let floor = sqlx::query(sqlx::AssertSqlSafe(q))
        .fetch_all(&mut c)
        .await
        .unwrap()[0]
        .get::<i64, _>("min_compatible");
    let q = asks.next().unwrap().to_owned();
    let raised = sqlx::query(sqlx::AssertSqlSafe(q))
        .fetch_all(&mut c)
        .await
        .unwrap();
    assert_eq!(asks.next(), None);
    let to = raised.first().map(|r| {
        let p: serde_json::Value = serde_json::from_str(r.get("payload")).unwrap();
        p["to"].as_i64().unwrap()
    });
    (floor, to)
}

/// A connection that is not a registry's, as `psql` or `sqlite3` has.
async fn by_hand(db: &Db) -> sqlx::AnyConnection {
    use sqlx::Connection;
    let url = match &db.target {
        StoreTarget::Sqlite { path, .. } => format!("sqlite://{}", path.display()),
        StoreTarget::Postgres { url, .. } => url.clone(),
    };
    sqlx::AnyConnection::connect(&url).await.unwrap()
}

async fn hand(db: &Db, q: &str) -> u64 {
    use sqlx::Connection;
    let mut c = by_hand(db).await;
    let n = sqlx::query(sqlx::AssertSqlSafe(q.to_owned()))
        .execute(&mut c)
        .await
        .unwrap()
        .rows_affected();
    c.close().await.unwrap();
    n
}

/// README.md, "If the floor is too high": a value written by hand, on a store
/// that the registry never raised and on one that it did.
#[tokio::test]
async fn the_readme_takes_back_a_floor_set_by_hand() {
    for db in both().await {
        let s = open(&db, &node("a")).await;
        s.record_fake_migration(NEXT, 1, T0).await.unwrap();
        // The text sets `1` where the registry raised nothing: no migration
        // asks for more.
        let m = s.applied_migrations().await.unwrap();
        assert!(
            m.iter().all(|m| m.number == FLEET || m.min_compatible == 1),
            "README.md, \"If the floor is too high\", must say what else to set"
        );
        s.close().await;
        drop(s);
        for (wrong, level) in [(999, FLEET), (NEXT, NEXT)] {
            hand(
                &db,
                &format!(
                    "UPDATE schema_migrations SET min_compatible = {wrong} WHERE number = {level}"
                ),
            )
            .await;
            let refused = SqlStore::open_as(&db.target, &node("a"), T0).await.err();
            assert!(matches!(refused, Some(StoreError::SchemaTooNew { db, .. }) if db == wrong));
            assert_eq!(recovery_look(&db).await, (wrong, None));
            let fix = readme("set back").replace("<to>", "1");
            // Born tracked, `FLEET`'s own row goes back too.
            assert!(hand(&db, &fix).await >= 1);
            let s = open(&db, &node("a")).await;
            assert_eq!(s.fleet().await.unwrap().floor, 1);
            s.close().await;
        }

        // Raised by the registry to `FLEET`, then by hand past it, on the
        // very row that holds the raise.
        let s = open(&db, &node("a")).await;
        steady_for(&s, "a", HOUR).await;
        let admin = Principal::bootstrap_admin();
        s.finalize_fleet(FLEET, true, &admin, T0).await.unwrap();
        s.close().await;
        drop(s);
        hand(
            &db,
            "UPDATE schema_migrations SET min_compatible = 999 WHERE min_compatible > 1",
        )
        .await;
        assert_eq!(recovery_look(&db).await, (999, Some(FLEET)));
        let fix = readme("set back").replace("<to>", &FLEET.to_string());
        assert_eq!(hand(&db, &fix).await, 1);
        let s = open(&db, &node("a")).await;
        assert_eq!(s.fleet().await.unwrap().floor, FLEET, "not below the raise");
        s.close().await;
    }
}

/// README.md, "If the floor is too high": the registry raised it, and a
/// backup from before the raise is restored. The older version runs on it.
#[tokio::test]
async fn the_readme_restores_a_backup_from_before_a_raise() {
    for db in both().await {
        let old = open(&db, &node("old")).await;
        old.record_fake_migration(NEXT, 1, T0).await.unwrap();
        old.close().await;
        drop(old);
        let backup = backup(&db).await;

        let new = open(&db, &newer("new")).await;
        unseen_for(&new, "old", HOUR).await;
        steady_for(&new, "new", HOUR).await;
        new.require_level(NEXT, T0).await.unwrap();
        new.close().await;
        drop(new);
        assert_eq!(recovery_look(&db).await, (NEXT, Some(NEXT)), "not by hand");
        let refused = SqlStore::open_as(&db.target, &node("old"), T0).await.err();
        assert!(matches!(refused, Some(StoreError::SchemaTooNew { .. })));

        restore(&db, &backup).await;
        assert_eq!(recovery_look(&db).await, (FLEET, None));
        let old = open(&db, &node("old")).await;
        assert_eq!(old.heartbeat(T0).await, Ok(FLEET));
        old.close().await;
    }
}

/// The whole store, kept aside: a copy of the SQLite file, or of every table
/// that a raise touches in Postgres (`pg_dump` is not on every machine that
/// runs the tests).
async fn backup(db: &Db) -> Option<std::path::PathBuf> {
    match &db.target {
        StoreTarget::Sqlite { path, .. } => {
            let kept = path.with_extension("backup");
            std::fs::copy(path, &kept).unwrap();
            Some(kept)
        }
        StoreTarget::Postgres { .. } => {
            for t in RAISED {
                hand(db, &format!("CREATE TABLE kept_{t} AS TABLE {t}")).await;
            }
            None
        }
    }
}

const RAISED: [&str; 4] = ["schema_migrations", "nodes", "events", "event_seq"];

async fn restore(db: &Db, backup: &Option<std::path::PathBuf>) {
    match (&db.target, backup) {
        (StoreTarget::Sqlite { path, .. }, Some(kept)) => {
            for ext in ["db-wal", "db-shm"] {
                let _ = std::fs::remove_file(path.with_extension(ext));
            }
            std::fs::copy(kept, path).unwrap();
        }
        _ => {
            for t in RAISED {
                hand(db, &format!("DELETE FROM {t}")).await;
                hand(db, &format!("INSERT INTO {t} SELECT * FROM kept_{t}")).await;
            }
        }
    }
}

/// Drives the gate of a feature in this build and panics if it does not hold.
type Gate = fn();

/// The gate of each feature of [`FEATURES`], by name. Who adds a feature adds
/// its test here, in the change that brings the gate.
const GATES: &[(&str, Gate)] = &[("supersession", superseded_bytes_keep_their_own_gate)];

/// What an older process lacks: a superseded decision is found by its digest,
/// and held for its own dependency, whatever holds its file name now.
fn superseded_bytes_keep_their_own_gate() {
    let run = async {
        let db = sqlite();
        let s = open(&db, &node("a")).await;
        registry_store::conformance::supersede::a_hold_follows_the_bytes(&s).await;
        registry_store::conformance::supersede::a_superseded_binary_comes_back(
            &open(&sqlite(), &node("b")).await,
        )
        .await;
        s.close().await;
    };
    std::thread::spawn(|| {
        tokio::runtime::Runtime::new().unwrap().block_on(run);
    })
    .join()
    .unwrap();
}

/// What is wrong with the levels of `features`.
fn level_faults(features: &[Feature], gates: &[(&str, Gate)]) -> Vec<String> {
    let mut faults = Vec::new();
    let is_file = |level: i64, migration: &str| {
        ["sqlite", "postgres"].iter().all(|b| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("migrations/{b}/{level:04}_{migration}.sql"))
                .is_file()
        })
    };
    if !is_file(FLEET, "fleet_nodes") {
        faults.push("FLEET is not the number of fleet_nodes".to_owned());
    }
    for f in features {
        if !is_file(f.level, f.migration) {
            faults.push(format!("{}: {} is not {}", f.name, f.level, f.migration));
        }
        if f.level < FLEET {
            faults.push(format!("{}: older nodes record nothing", f.name));
        }
        if !gates.iter().any(|(name, _)| *name == f.name) {
            faults.push(format!("{}: no gate in this build", f.name));
        }
    }
    faults
}

/// A level stands for a gate that this build has.
#[test]
fn every_feature_brings_its_gate() {
    assert_eq!(level_faults(FEATURES, GATES), Vec::<String>::new());
    for (_, gate) in GATES {
        gate();
    }
    // What the test is for: a level for a gate that is on another branch.
    let elsewhere = Feature {
        name: "elsewhere",
        level: FLEET,
        migration: "fleet_nodes",
    };
    assert_eq!(
        level_faults(&[elsewhere], GATES),
        ["elsewhere: no gate in this build"]
    );
    let renumbered = Feature {
        level: FLEET + 1,
        ..elsewhere
    };
    assert_eq!(
        level_faults(&[renumbered], &[("elsewhere", || {})]),
        [format!("elsewhere: {} is not fleet_nodes", FLEET + 1)]
    );
    let early = Feature {
        level: 26,
        migration: "binary_imports",
        ..elsewhere
    };
    assert_eq!(
        level_faults(&[early], &[("elsewhere", || {})]),
        ["elsewhere: older nodes record nothing"]
    );
}

/// A database whose default is one snapshot per transaction: a look reads the
/// floor after the lock all the same, and a raise is refused.
#[tokio::test]
async fn postgres_a_raise_never_counts_from_an_old_snapshot() {
    let Some(db) = postgres().await else { return };
    let s = open(&db, &newer("s")).await;
    steady_for(&s, "s", HOUR).await;
    s.record_fake_migration(NEXT, 1, T0).await.unwrap();
    set_all(&s, "SET default_transaction_isolation = 'repeatable read'").await;
    assert_eq!(s.heartbeat(T0).await, Ok(FLEET));
    let e = s.require_level(NEXT, T0).await.unwrap_err();
    assert!(e.to_string().contains("repeatable read"), "{e}");
    set_all(&s, "SET default_transaction_isolation = 'read committed'").await;
    s.require_level(NEXT, T0).await.unwrap();
    s.close().await;
}

/// A build that has a higher migration but not a lower one (merged after it)
/// is not at the higher level once the store has the lower one: it says so at
/// its next look, holds the floor back, and is stopped by a raise it slept
/// through.
#[tokio::test]
async fn a_missing_lower_migration_lowers_the_level() {
    for db in both().await {
        let lacks = Opening {
            test_lacks: Some(NEXT - 1),
            ..newer("lacks")
        };
        let a = open(&db, &lacks).await;
        a.record_fake_migration(NEXT, 1, T0).await.unwrap();
        a.heartbeat(T0).await.unwrap();
        assert_eq!(a.node_level(), NEXT, "nothing is missing yet");
        a.record_fake_migration(NEXT - 1, 1, T0).await.unwrap();
        a.heartbeat(T0).await.unwrap();
        assert_eq!(a.node_level(), newest(), "the one before");
        assert_eq!(a.fleet().await.unwrap().nodes[0].level, newest());
        assert_eq!(a.require_level(NEXT, T0).await, Err(StoreError::NotFound));
        if matches!(db.target, StoreTarget::Sqlite { .. }) {
            a.close().await;
            continue;
        }

        let b = open(&db, &newer("has both")).await;
        assert_eq!(b.node_level(), NEXT);
        steady_for(&b, "has both", HOUR).await;
        let e = (FleetWait::OlderNodes, vec!["lacks".to_owned()]);
        assert_eq!(waits(b.require_level(NEXT - 1, T0).await), e);
        unseen_for(&b, "lacks", HOUR).await;
        b.require_level(NEXT - 1, T0).await.unwrap();
        let floor = a.heartbeat(T0).await.unwrap();
        assert!(floor > a.node_level(), "it stops");
        let again = SqlStore::open_as(&db.target, &lacks, T0).await.err();
        let refused = StoreError::SchemaTooNew {
            db: NEXT - 1,
            binary: newest(),
            missing: Some(NEXT - 1),
        };
        assert_eq!(again, Some(refused));
        a.close().await;
        b.close().await;
    }
}

/// README.md, "a migration of another branch": a store that ran one below the
/// floor is refused by name, and starts once the row is gone.
#[tokio::test]
async fn the_readme_takes_a_branchs_migration_out() {
    for db in both().await {
        let s = open(&db, &node("a")).await;
        s.record_fake_migration(18, 1, T0).await.unwrap();
        s.close().await;
        drop(s);
        let e = SqlStore::open_as(&db.target, &node("a"), T0).await.err();
        let e = e.expect("refused");
        assert!(
            matches!(
                e,
                StoreError::SchemaTooNew {
                    missing: Some(18),
                    ..
                }
            ),
            "{e:?}"
        );
        assert!(e.to_string().contains("migration 18"), "{e}");
        assert!(!e.to_string().contains("newer release"), "{e}");
        let fix = readme("take out").replace("<missing>", "18");
        assert_eq!(hand(&db, &fix).await, 1);
        let s = open(&db, &node("a")).await;
        assert_eq!(s.node_level(), newest());
        s.close().await;
    }
}

/// What a paused process had open is not committed once it is no longer
/// counted: Postgres has ended the session by then.
#[tokio::test]
async fn postgres_ends_a_transaction_that_stands_still() {
    let Some(db) = postgres().await else { return };
    let s = open(&db, &node("s")).await;
    let ms: i64 = sqlx::query_scalar(
        "SELECT CAST(setting AS BIGINT) FROM pg_settings
         WHERE name = 'idle_in_transaction_session_timeout'",
    )
    .fetch_one(s.writer_pool())
    .await
    .unwrap();
    assert!(0 < ms && ms < registry_store::NODE_LIVE_MS, "{ms}");
    // And the store goes on with another connection.
    set_all(&s, "SET idle_in_transaction_session_timeout = '100ms'").await;
    let mut tx = s.writer_pool().begin().await.unwrap();
    sqlx::query("UPDATE nodes SET instance = 'paused'")
        .execute(&mut *tx)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert!(tx.commit().await.is_err());
    s.heartbeat(T0).await.unwrap();
    assert_eq!(s.fleet().await.unwrap().nodes[0].instance, "s");
    s.close().await;
}

/// The recorded scope, once a pass over the sources stands in the middle;
/// and what a raise did to it: (generation, back at the first source).
async fn pass_of(s: &SqlStore) -> Option<(i64, bool)> {
    use registry_store::JobRepo;
    let j = s.job_by_key("build.scope", "build.scope").await.unwrap()?;
    let p = registry_store::BuildScope::of(j.result.as_ref()).unwrap();
    Some((p.generation, p.after.is_none() && !p.complete))
}

/// A scope is recorded, and a run of its pass left it after some sources.
async fn in_mid_pass(s: &SqlStore) {
    use registry_store::BuildRepo;
    let scope = ["build:rhel-8-arm64:4.5:sha256:aa".to_owned()];
    s.enter_build_scope(&scope, None, T0).await.unwrap();
    let after = registry_types::id::DecisionId::new();
    let p = registry_store::BuildScope {
        generation: 1,
        scope: scope.to_vec(),
        after: Some(after),
        at: None,
        complete: false,
    };
    sqlx::query("UPDATE jobs SET result = $1 WHERE kind = 'build.scope'")
        .bind(p.to_json().to_string())
        .execute(s.writer_pool())
        .await
        .unwrap();
    assert_eq!(pass_of(s).await, Some((1, false)));
}

/// Ruling F784: the raise that lets binaries be replaced starts the pass over
/// the published sources again, once; with nothing built here it queues
/// nothing, and a store born at the level is raised by nobody.
#[tokio::test]
async fn a_raise_plans_what_waited_for_it() {
    for db in both().await {
        let s = open(&db, &node("a")).await;
        in_mid_pass(&s).await;
        s.require_level(FLEET, T0).await.unwrap();
        assert_eq!(pass_of(&s).await, Some((1, false)), "born at it");
        made_before(&s).await;
        steady_for(&s, "a", HOUR).await;
        let admin = Principal::bootstrap_admin();
        let up = async |all| s.finalize_fleet(FLEET, all, &admin, T0).await;
        if matches!(db.target, StoreTarget::Postgres { .. }) {
            assert_eq!(waits(up(false).await).0, FleetWait::Untracked);
            assert_eq!(pass_of(&s).await, Some((1, false)), "refused: neither");
        }
        up(true).await.unwrap();
        assert_eq!(pass_of(&s).await, Some((2, true)), "from the first source");
        up(true).await.unwrap();
        assert_eq!(pass_of(&s).await, Some((2, true)), "once");
        s.close().await;
        drop(s);

        // Nor does a restart start another.
        let s = open(&db, &node("a")).await;
        assert_eq!(pass_of(&s).await, Some((2, true)));
        s.close().await;
    }
    for db in both().await {
        for scope in [None, Some(&[][..])] {
            use registry_store::BuildRepo;
            let s = open(&db, &node("a")).await;
            if let Some(scope) = scope {
                s.enter_build_scope(scope, None, T0).await.unwrap();
            }
            made_before(&s).await;
            steady_for(&s, "a", HOUR).await;
            let before = pass_of(&s).await;
            let admin = Principal::bootstrap_admin();
            s.finalize_fleet(FLEET, true, &admin, T0).await.unwrap();
            assert_eq!(pass_of(&s).await, before, "nothing is built here");
            s.close().await;
        }
    }
}

/// The same when two raises come at once: one is written, with one pass.
#[tokio::test]
async fn two_raises_at_once_start_one_pass() {
    for db in both().await {
        let s = open(&db, &node("a")).await;
        in_mid_pass(&s).await;
        made_before(&s).await;
        steady_for(&s, "a", HOUR).await;
        let admin = Principal::bootstrap_admin();
        let (a, b) = tokio::join!(
            s.finalize_fleet(FLEET, true, &admin, T0),
            s.finalize_fleet(FLEET, true, &admin, T0)
        );
        a.unwrap();
        b.unwrap();
        assert_eq!(pass_of(&s).await, Some((2, true)));
        let raised = s.events_after(0, 10, None, Some("fleet.level_raised"));
        assert_eq!(raised.await.unwrap().len(), 1);
        s.close().await;
    }
}

/// Ruling F784: replacing binaries never waits for a node to settle: a store
/// that has the level answers at once, and one that has not waits for the
/// operator, an older node or its first use. So no restart holds it back.
#[tokio::test]
async fn supersession_never_waits_for_a_node_to_settle() {
    use registry_store::level::SUPERSESSION;
    assert_eq!(SUPERSESSION.level, FLEET);
    let why = async |s: &SqlStore| {
        let w = s.level_waits(SUPERSESSION.level, T0).await.unwrap();
        w.map(|w| w.why)
    };
    for db in both().await {
        // Just started, on a new store.
        let s = open(&db, &node("a")).await;
        assert_eq!(why(&s).await, None);
        made_before(&s).await;
        let postgres = matches!(db.target, StoreTarget::Postgres { .. });
        assert_eq!(why(&s).await, postgres.then_some(FleetWait::Untracked));
        s.close().await;
    }
}

//! A start does not fail because the machine is slow to load a script
//! compiled into the binary; a script of the operator's or an
//! administrator's keeps its wall clock.
//!
//! A slow machine is made, not waited for: one load stands still in the
//! middle for longer than the shipped 500 ms and the caller's 100 ms of
//! grace (`registry_ext::stall`).

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, Reg, STUB_SCANNER, config_text_with, start_text};
use registry_eco_agent::BUNDLED;
use registry_ext::{Apis, ExtLimits, StarlarkType, stall};
use registry_server::config;
use registry_server::extensions::Extensions;
use reqwest::StatusCode;
use std::time::{Duration, Instant};

/// Longer than a load that is not bundled may take, by far.
const STALL: Duration = Duration::from_millis(1_500);

/// Loads stall by the name of their type: one test at a time.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn script(name: &str) -> String {
    format!(
        r#"
repo_type(name = "{name}", api = 1, media_types = ["application/x-slow"], purl_type = "generic",
          routes = [{{"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"}}])

def validate(u):
    pass

def facts(a):
    pass

def render_package(ctx, package, files):
    pass

def render_root(ctx, names):
    pass
"#
    )
}

/// Why a start with the type `name` configured from `text` is refused.
async fn refused(name: &str, text: &str) -> (String, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("slow.star");
    std::fs::write(&path, text).unwrap();
    let conf = format!(
        "{}\n[extensions.repo_types.{name}]\nscript = \"{}\"\n",
        config_text_with(Backend::Sqlite, dir.path(), STUB_SCANNER).await,
        path.display()
    );
    let c = config::parse(&conf).unwrap();
    match registry_server::start(c).await {
        Ok(_) => panic!("the registry started"),
        Err(e) => (e.code.as_str().to_owned(), e.message.to_string()),
    }
}

async fn started() -> Reg {
    let dir = tempfile::tempdir().unwrap();
    let text = config_text_with(Backend::Sqlite, dir.path(), STUB_SCANNER).await;
    start_text(Backend::Sqlite, dir, &text).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_outlasts_a_machine_slow_to_load_any_bundled_script() {
    let _one = ONE.lock().await;
    for b in BUNDLED {
        stall::next_load(b.name, STALL);
        let t = Instant::now();
        let reg = started().await;
        assert!(t.elapsed() >= STALL, "{} did not stall", b.name);
        let meta = reg.admin_get("/api/v1/meta").await.json();
        let served = meta["repo_types"].as_array().unwrap();
        assert!(
            served.iter().any(|t| t["name"] == b.name),
            "{}: {meta:#}",
            b.name
        );
        reg.stop().await;
    }
}

/// No thread is free to load it on: the start waits for one.
#[test]
fn a_bundled_script_waits_for_a_place_in_the_pool() {
    let _one = ONE.blocking_lock();
    let c = config::parse("[extensions.pool]\nthreads = 1\n").unwrap();
    let types = registry_server::app::type_registry();
    let ext = Extensions::new(&c, &types, Apis::HOST);
    let pool = ext.pool().clone();
    stall::next_load("holder", STALL);
    let holder = std::thread::spawn(move || {
        let mut l = ExtLimits::default();
        l.load.wall = Duration::from_secs(60);
        StarlarkType::try_load_in(&pool, "holder.star", &script("holder"), l).unwrap();
    });
    while ext.pool().live() == 0 {
        std::thread::sleep(Duration::from_millis(1));
    }
    ext.load_config(&c, &types).unwrap();
    for b in BUNDLED {
        assert!(types.get(b.name).is_some(), "{}", b.name);
    }
    holder.join().unwrap();
}

/// No thread is free for the operator's scripts: no change of the
/// configuration helps, so it is not blamed. The place is held for as long
/// as the test process lives.
#[test]
fn a_configured_script_no_thread_ran_is_no_config_error() {
    let _one = ONE.blocking_lock();
    let dir = tempfile::tempdir().unwrap();
    let mut conf = "[extensions.pool]\nthreads = 1\n".to_owned();
    // All bundled names, so that no bundled script waits first.
    for b in BUNDLED {
        let path = dir.path().join(b.file_name);
        std::fs::write(&path, script(b.name)).unwrap();
        conf.push_str(&format!(
            "[extensions.repo_types.{}]\nscript = \"{}\"\n",
            b.name,
            path.display()
        ));
    }
    let c = config::parse(&conf).unwrap();
    let types = registry_server::app::type_registry();
    let ext = Extensions::new(&c, &types, Apis::HOST);
    let pool = ext.pool().clone();
    let long = Duration::from_secs(24 * 3600);
    // A name of its own: this test may end before its load takes the stall,
    // and another test's load of the same name would then stand still for a
    // day.
    stall::next_load("holder_for_ever", long);
    std::thread::spawn(move || {
        let mut l = ExtLimits::default();
        l.load.wall = long;
        StarlarkType::try_load_in(&pool, "holder.star", &script("holder_for_ever"), l)
    });
    while ext.pool().live() == 0 {
        std::thread::sleep(Duration::from_millis(1));
    }
    let e = ext.load_config(&c, &types).unwrap_err();
    assert_eq!(e.code.as_str(), "request.busy", "{}", e.message);
    assert!(
        e.message.contains("extensions.repo_types.") && e.message.contains("threads are in use"),
        "{}",
        e.message
    );
}

/// The operator's script has the wall clock it is given, also in place of a
/// bundled one.
#[tokio::test(flavor = "multi_thread")]
async fn a_configured_script_keeps_its_wall_clock() {
    let _one = ONE.lock().await;
    for name in ["slowtype", BUNDLED[0].name] {
        stall::next_load(name, STALL);
        let (code, message) = refused(name, &script(name)).await;
        assert_eq!(code, "config.invalid", "{name}: {message}");
        assert!(
            message.contains("wall_clock limit") && message.contains("500 ms"),
            "{name}: {message}"
        );
    }
}

/// So has a script the admin API is given: a retryable 503.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_from_the_admin_api_keeps_its_wall_clock() {
    let _one = ONE.lock().await;
    let reg = started().await;
    for name in ["slowtype", BUNDLED[0].name] {
        stall::next_load(name, STALL);
        let put = reg
            .http
            .put(format!("{}/api/v1/repo-types/{name}", reg.base))
            .bearer_auth(&reg.token)
            .json(&serde_json::json!({ "script": script(name) }));
        let r = reg.send(put).await;
        let text = String::from_utf8_lossy(&r.body).into_owned();
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{name}: {text}");
        assert!(text.contains("wall_clock limit"), "{name}: {text}");
    }
    reg.stop().await;
}

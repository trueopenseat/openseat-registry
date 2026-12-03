//! Story 3.1 crit 8 (R11): the adapter conformance kit (`conformance/adapter/`)
//! over the OSV adapter as its own process and embedded, the E01 stub
//! adapter (embedded), and the stub as an external `content` adapter.
//! Reports go to `target/conformance/adapter/<label>.json` (OKR-5
//! evidence); OSV passes every scenario.

mod common;

use common::{InProcess, Mode, osv_settings};
use registry_adapter_kit::{Report, Subject, fixtures, run};
use std::path::PathBuf;

/// `<target>/conformance/adapter`, where CI uploads the reports from:
/// `CARGO_TARGET_DIR` when set (relative to the workspace root, as cargo
/// reads it there), else the workspace's `target/` (review F37).
fn out_dir() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .map_or_else(|| root.join("target"), |t| root.join(t));
    target.join("conformance/adapter")
}

fn subject(label: &str, name: &str, egress: &str, embedded: bool) -> Subject {
    Subject {
        label: label.to_owned(),
        name: name.to_owned(),
        egress: egress.to_owned(),
        embedded,
        registration: String::new(),
        embedded_tables: String::new(),
        pool: "scanners".to_owned(),
    }
}

fn show(r: &Report) -> String {
    serde_json::to_string_pretty(r).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_osv_adapter_passes_the_kit_as_a_process() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("osv-db");
    fixtures::osv_fixture_db(&db).unwrap();
    let mut h = InProcess::new(root.path(), Mode::OsvBinary { db_dir: db });
    let s = subject("osv-binary", "osv", "metadata", false);
    let r = run(&mut h, &s, &root.path().join("kit"), &out_dir()).await;
    assert!(r.passed(), "{}", show(&r));
    for name in [
        "envelope",
        "fencing",
        "idempotency",
        "timeout",
        "unsupported",
        "outage",
        "egress",
        "heartbeat",
        "blob_url",
        "epoch",
    ] {
        assert_eq!(r.scenarios[name].result, "pass", "{name}: {}", show(&r));
    }
    assert_eq!(r.version, registry_adapter_osv::VERSION);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_osv_adapter_passes_the_kit_embedded() {
    let root = tempfile::tempdir().unwrap();
    let db = root.path().join("osv-db");
    fixtures::osv_fixture_db(&db).unwrap();
    let mut h = InProcess::new(root.path(), Mode::Embedded);
    let mut s = subject("osv-embedded", "osv", "metadata", true);
    s.embedded_tables = osv_settings("osv", &db);
    let r = run(&mut h, &s, &root.path().join("kit"), &out_dir()).await;
    assert!(r.passed(), "{}", show(&r));
    for name in [
        "envelope",
        "fencing",
        "idempotency",
        "timeout",
        "unsupported",
        "outage",
        "egress",
        "heartbeat",
        "blob_url",
        "epoch",
    ] {
        assert_eq!(r.scenarios[name].result, "pass", "{name}: {}", show(&r));
    }
}

/// The E01 stub adapter, embedded: it runs through the same kit and, as
/// the fixture every lifecycle test leans on, must pass it too (it is
/// not shipped, so its report is no release evidence).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_stub_adapter_runs_through_the_kit() {
    let root = tempfile::tempdir().unwrap();
    let mut h = InProcess::new(root.path(), Mode::Embedded);
    let s = subject("stub-embedded", "stub", "none", true);
    let r = run(&mut h, &s, &root.path().join("kit"), &out_dir()).await;
    assert!(r.passed(), "{}", show(&r));
}

/// The kit's `content` branch: the stub as an external adapter of egress
/// `content` is never leased the private repository's job until it opts
/// in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_content_adapter_runs_through_the_kit() {
    let root = tempfile::tempdir().unwrap();
    let mut h = InProcess::new(
        root.path(),
        Mode::StubExternal {
            name: "content-test".to_owned(),
        },
    );
    let mut s = subject("stub-content-external", "content-test", "content", false);
    s.registration = "egress_hosts = [\"scanner.example\"]\n".to_owned();
    let r = run(&mut h, &s, &root.path().join("kit"), &out_dir()).await;
    assert!(r.passed(), "{}", show(&r));
    assert_eq!(r.scenarios["egress"].result, "pass", "{}", show(&r));
}

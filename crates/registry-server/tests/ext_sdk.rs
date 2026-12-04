//! Story 4.3 (E04 R5, R6), end to end on SQLite and Postgres: a type
//! author with only the release binary and its authoring guide starts a
//! project outside this repository, proves it with the golden-file kit
//! (`openseat-registry ext new|golden|check`), and the third-party sample
//! type, checked from a directory outside the checkout, loads from config
//! with no release and serves an upload end to end. A script declaring an
//! api this host does not run is refused at load with
//! `ext.api_unsupported`, naming the supported range.

#![cfg(feature = "test-fixtures")]

mod common;

use common::{backends, config_text_with, start_text};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

const BIN: &str = env!("CARGO_BIN_EXE_openseat-registry");

fn kit_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/extension-kit")
        .canonicalize()
        .unwrap()
}

fn ext(args: &[&str], cwd: &Path) -> Output {
    Command::new(BIN)
        .arg("ext")
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "status {:?}\nstdout:\n{}\nstderr:\n{}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Copies the sample's files (script, cases, golden files) into `to`, as
/// a checkout of the author's own repository would hold them.
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

/// Crit 1 and 2 through the SDK: a new project passes once its golden
/// files are generated; the sample passes from outside the checkout; an
/// edited render golden fails naming the doc; `--report` writes JSON.
#[test]
fn the_sdk_proves_a_type_outside_the_repository() {
    let outside = tempfile::tempdir().unwrap();
    assert!(
        !outside
            .path()
            .starts_with(kit_root().parent().unwrap().parent().unwrap()),
        "the author's directory is outside this repository"
    );

    // From the guide alone: new, golden, check.
    let guide = ext(&["guide"], outside.path());
    assert!(guide.status.success(), "{}", text(&guide));
    assert!(String::from_utf8_lossy(&guide.stdout).contains("openseat-registry ext check"));
    let project = outside.path().join("my-type");
    std::fs::create_dir(&project).unwrap();
    let o = ext(&["new", ".", "--name", "mytype"], &project);
    assert!(o.status.success(), "{}", text(&o));
    for f in ["mytype.star", "cases.json", "AUTHORING.md"] {
        assert!(project.join(f).is_file(), "{f}");
    }
    let o = ext(&["check", "."], &project);
    assert!(!o.status.success(), "no golden files yet: {}", text(&o));
    let o = ext(&["golden", "."], &project);
    assert!(o.status.success(), "{}", text(&o));
    let o = ext(&["check", "."], &project);
    assert!(o.status.success(), "{}", text(&o));

    // The third-party sample, checked where its author keeps it.
    let sample = outside.path().join("datapack");
    copy_dir(&kit_root().join("sample"), &sample);
    let report = outside.path().join("report.json");
    let o = ext(
        &["check", ".", "--report", report.to_str().unwrap()],
        &sample,
    );
    assert!(o.status.success(), "{}", text(&o));
    let cases = std::fs::read_to_string(sample.join("cases.json")).unwrap();
    let n = serde_json::from_str::<Value>(&cases)
        .unwrap()
        .as_array()
        .unwrap()
        .len();
    assert!(
        String::from_utf8_lossy(&o.stdout).contains(&format!("ok: {n} cases pass (sha256:")),
        "{}",
        text(&o)
    );
    let r: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(r["passed"].as_array().unwrap().len(), n);
    assert_eq!(r["api_supported"], json!([1]));

    // A changed render output fails, naming the case and the doc.
    let golden = sample.join("golden/render-root-two-packs.json");
    let g = std::fs::read_to_string(&golden).unwrap();
    std::fs::write(&golden, g.replace("climate", "climatic")).unwrap();
    let o = ext(&["check", "."], &sample);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains(
            "FAIL case `render-root-two-packs`: doc `datapacks/index.json` (variant default): body differs"
        ),
        "{}",
        text(&o)
    );

    // A script at an api this host does not run fails the check at load.
    std::fs::write(&golden, g).unwrap();
    let script = sample.join("datapack.star");
    let s = std::fs::read_to_string(&script).unwrap();
    std::fs::write(&script, s.replace("api = 1,", "api = 2,")).unwrap();
    let o = ext(&["check", "."], &sample);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("ext.api_unsupported"),
        "{}",
        text(&o)
    );
}

/// `ext check --report`: the report names the script by file name, not
/// the author's local path; a report that cannot be written still prints
/// the result first.
#[test]
fn the_report_holds_no_local_path_and_never_hides_the_result() {
    let outside = tempfile::tempdir().unwrap();
    let sample = outside.path().join("datapack");
    copy_dir(&kit_root().join("sample"), &sample);
    let report = outside.path().join("report.json");
    let o = ext(
        &[
            "check",
            sample.to_str().unwrap(),
            "--report",
            report.to_str().unwrap(),
        ],
        outside.path(),
    );
    assert!(o.status.success(), "{}", text(&o));
    let r: Value = serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(r["script"], "datapack.star");
    let raw = std::fs::read_to_string(&report).unwrap();
    assert!(
        !raw.contains(outside.path().to_str().unwrap()),
        "the local path is in the report: {raw}"
    );

    // A failing check with a report in a missing directory: the FAIL
    // lines come first, then the write error.
    let golden = sample.join("golden/validate-ok.json");
    std::fs::write(&golden, "{\"ok\": 1}\n").unwrap();
    let missing = outside.path().join("no/such/dir/report.json");
    let o = ext(
        &["check", ".", "--report", missing.to_str().unwrap()],
        &sample,
    );
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("FAIL case `validate-ok`"), "{}", text(&o));
    assert!(err.contains("cannot write"), "{}", text(&o));
}

/// The template checked against its committed golden files, as an author
/// gets it from `ext new` (CI runs the same from outside the checkout).
#[test]
fn a_new_project_passes_the_template_golden_files_through_the_cli() {
    let outside = tempfile::tempdir().unwrap();
    let o = ext(&["new", ".", "--name", "mytype"], outside.path());
    assert!(o.status.success(), "{}", text(&o));
    let golden = outside.path().join("golden");
    std::fs::create_dir(&golden).unwrap();
    for e in std::fs::read_dir(kit_root().join("template/golden")).unwrap() {
        let e = e.unwrap();
        let t = std::fs::read_to_string(e.path()).unwrap();
        std::fs::write(golden.join(e.file_name()), t.replace("__TYPE__", "mytype")).unwrap();
    }
    let o = ext(&["check", "."], outside.path());
    assert!(o.status.success(), "{}", text(&o));
}

/// The embedded stub scanner, and the operator's required scanner for the
/// new type's media type (a type needs one to publish fail-closed), run
/// below as a scripted stub adapter answering `clean`.
const SCANNER: &str = r#"
[scanners.stub]
required = true
media_types = ["application/vnd.openseat.stub.archive"]
embedded = true
egress = "none"

[scanners.datascan]
required = true
media_types = ["application/vnd.example.datapack+gzip"]
egress = "none"
"#;

fn datapack(name: &str, version: &str, licence: &str) -> Vec<u8> {
    let meta = format!("name = \"{name}\"\nversion = \"{version}\"\nlicence = \"{licence}\"\n");
    registry_ext::kit::tar_gz(&[
        ("datapack.toml", meta.as_bytes()),
        ("data/readings.csv", b"day,temp\n1,3\n"),
    ])
}

/// Crit 1: the sample, from a directory outside the checkout, is loaded
/// from config (no release) and serves upload, scan, publish, index and
/// download; a refusal carries its own code. Crit 3 at the HTTP surface:
/// an admin load at api 2 is `ext.api_unsupported` naming `[1]`.
#[tokio::test(flavor = "multi_thread")]
async fn the_third_party_sample_loads_from_config_and_serves_an_upload() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let author = tempfile::tempdir().unwrap();
        copy_dir(&kit_root().join("sample"), author.path());
        let script = author.path().join("datapack.star");
        let source = std::fs::read_to_string(&script).unwrap();
        let text = format!(
            "{}\n[extensions.repo_types.datapack]\nscript = \"{}\"\n",
            config_text_with(b, dir.path(), SCANNER).await,
            script.display()
        );
        let reg = start_text(b, dir, &text).await;
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let scanner = registry_testkit::StubAdapter::new(
            Arc::new(registry_worker_kit::InProcessLeaseClient::new(
                reg.state().lease.clone(),
            )),
            "datascan",
            "1",
            "datascan-worker",
        )
        .scripted(registry_testkit::Script {
            verdict: Some("clean".into()),
            delay: None,
            delays: Default::default(),
            fail: false,
        });
        tokio::spawn(scanner.run(stopped));
        reg.repo("stubs").await; // the org
        let meta = reg.get("/api/v1/meta").await.json();
        let t = meta["repo_types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "datapack")
            .cloned()
            .unwrap_or_else(|| panic!("datapack is loaded: {meta}"));
        let digest = format!("sha256:{}", common::sha256_hex(source.as_bytes()));
        assert_eq!(t["script_digest"], digest);
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "packs", "kind": "hosted", "repo_type": "datapack" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());

        let archive = datapack("Weather", "1.2.0", "CC-BY-4.0");
        let r = reg
            .upload("packs", "weather", "1.2.0", archive.clone())
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        let d = reg.wait_state(&id, "published").await;
        assert_eq!(d["artifact"]["script_digest"], digest, "{d}");
        assert_eq!(d["verdicts"][0]["adapter"], "datascan", "{d}");
        assert_eq!(d["verdicts"][0]["verdict"], "clean", "{d}");
        let index = reg
            .wait_json("/default/packs/datapacks/weather/index.json", |v| {
                v["versions"].as_array().is_some_and(|f| f.len() == 1)
            })
            .await;
        assert_eq!(index["versions"][0]["version"], "1.2.0", "{index}");
        assert_eq!(index["versions"][0]["licence"], "CC-BY-4.0", "{index}");
        assert_eq!(
            index["versions"][0]["sha256"],
            common::sha256_hex(&archive),
            "{index}"
        );
        reg.wait_json("/default/packs/datapacks/index.json", |v| {
            v["datapacks"][0]["name"] == "weather"
        })
        .await;
        let url = index["versions"][0]["url"].as_str().unwrap().to_owned();
        let r = reg.get(&url).await;
        assert_eq!(r.status, StatusCode::OK, "{url}");
        assert_eq!(r.body, archive, "the downloaded bytes");

        // The type's own refusal code.
        let r = reg
            .upload(
                "packs",
                "weather",
                "1.3.0",
                datapack("climate", "1.3.0", "MIT"),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["detail"]["type_code"], "datapack.meta_mismatch");

        // Another type at an api this host does not run is refused at
        // load, naming the range; nothing is loaded.
        let v2 = source
            .replace("api = 1,", "api = 2,")
            .replace("name = \"datapack\"", "name = \"datapack2\"");
        let r = reg
            .send(
                reg.http
                    .put(format!("{}/api/v1/repo-types/datapack2", reg.base))
                    .bearer_auth(&reg.token)
                    .json(&json!({ "script": v2 })),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["code"], "ext.api_unsupported", "{}", r.json());
        assert_eq!(r.json()["detail"]["supported"], json!([1]));
        assert!(
            r.json()["detail"]["problem"]
                .as_str()
                .unwrap()
                .contains("api 2 is not supported"),
            "{}",
            r.json()
        );
        let meta = reg.get("/api/v1/meta").await.json();
        assert!(
            !meta["repo_types"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == "datapack2"),
            "{meta}"
        );
        let _ = stop.send(true);
        reg.stop().await;
    }
}

/// Crit 3 in a running registry: on a host running the test-only pair
/// (N = 2, N−1 = 1) the sample at api 1 (from config) and its twin at api
/// 2 (admin API) are served side by side, each publishing an upload and
/// rendering its index; api 3 is refused naming the range this registry
/// runs, `[1, 2]`.
#[tokio::test(flavor = "multi_thread")]
async fn a_registry_serves_n_and_n_minus_1_side_by_side() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let author = tempfile::tempdir().unwrap();
        copy_dir(&kit_root().join("sample"), author.path());
        let script = author.path().join("datapack.star");
        let source = std::fs::read_to_string(&script).unwrap();
        let text = format!(
            "{}\n[extensions.repo_types.datapack]\nscript = \"{}\"\n",
            config_text_with(b, dir.path(), SCANNER).await,
            script.display()
        );
        let reg = common::start_text_apis(
            b,
            dir,
            &text,
            registry_server::app::type_registry(),
            Arc::new(registry_types::time::SystemClock),
            registry_ext::Apis::TEST_PAIR,
        )
        .await;
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let scanner = registry_testkit::StubAdapter::new(
            Arc::new(registry_worker_kit::InProcessLeaseClient::new(
                reg.state().lease.clone(),
            )),
            "datascan",
            "1",
            "datascan-worker",
        )
        .scripted(registry_testkit::Script {
            verdict: Some("clean".into()),
            delay: None,
            delays: Default::default(),
            fail: false,
        });
        tokio::spawn(scanner.run(stopped));
        reg.repo("stubs").await; // the org

        // The api-2 twin, loaded beside the api-1 type.
        let put = |name: &str, api: u32| {
            let s = source
                .replace("api = 1,", &format!("api = {api},"))
                .replace("name = \"datapack\"", &format!("name = \"{name}\""));
            reg.http
                .put(format!("{}/api/v1/repo-types/{name}", reg.base))
                .bearer_auth(&reg.token)
                .json(&json!({ "script": s }))
        };
        let r = reg.send(put("datapack2", 2)).await;
        assert!(r.status.is_success(), "{}", r.json());
        let meta = reg.get("/api/v1/meta").await.json();
        for name in ["datapack", "datapack2"] {
            assert!(
                meta["repo_types"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|t| t["name"] == name),
                "{name} is loaded: {meta}"
            );
        }

        for (repo, ty) in [("packs1", "datapack"), ("packs2", "datapack2")] {
            let r = reg
                .post(
                    "/api/v1/orgs/default/repos",
                    json!({ "name": repo, "kind": "hosted", "repo_type": ty }),
                )
                .await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
            let archive = datapack("weather", "1.2.0", "MIT");
            let r = reg.upload(repo, "weather", "1.2.0", archive.clone()).await;
            assert_eq!(r.status, StatusCode::CREATED, "{ty}: {}", r.json());
            let id = r.json()["decision_id"].as_str().unwrap().to_owned();
            reg.wait_state(&id, "published").await;
            let index = reg
                .wait_json(
                    &format!("/default/{repo}/datapacks/weather/index.json"),
                    |v| v["versions"].as_array().is_some_and(|f| f.len() == 1),
                )
                .await;
            assert_eq!(index["versions"][0]["sha256"], common::sha256_hex(&archive));
        }

        // Outside the pair: refused naming the range this registry runs.
        let r = reg.send(put("datapack3", 3)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["code"], "ext.api_unsupported", "{}", r.json());
        assert_eq!(r.json()["detail"]["supported"], json!([1, 2]));
        let _ = stop.send(true);
        reg.stop().await;
    }
}

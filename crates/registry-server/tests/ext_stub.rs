//! Spike 4.1 crit 1 and 2, end to end: the Starlark stub type, loaded from
//! `[extensions]` config with no rebuild, serves E01 story 1's upload →
//! validate → scan → publish → index → download path with the same
//! documents as the native stub; a script that breaches a limit leaves its
//! upload rejected with `ext.limit_exceeded`, never served.

#![cfg(feature = "test-fixtures")]

mod common;

use common::{backends, config_text, start_text};
use registry_server::app::{load_extension_types, type_registry};
use registry_server::config;
use registry_testkit::{stub_archive, tar_gz};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

fn stub_star() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/extension-kit/stub/stub.star")
        .canonicalize()
        .unwrap()
}

/// A type whose `validate` never ends: only the tick limit stops it.
const SPINNER: &str = r#"
repo_type(
    name = "spinner",
    api = 1,
    media_types = ["application/vnd.openseat.stub.archive"],
    purl_type = "generic",
    routes = [
        {"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"},
        {"method": "GET", "pattern": "files/{package}/{version}/{filename}", "kind": "blob"},
        {"method": "PUT", "pattern": "upload/{package}/{version}/{filename}", "kind": "upload"},
    ],
)

def validate(u):
    n = 0
    for i in range(1000000000):
        n += 1
    return None

def facts(a):
    return {}

def render_package(ctx, package, files):
    return []

def render_root(ctx, names):
    return [doc(key = "simple/", media_type = "application/json", json = {"packages": names})]
"#;

fn extensions(dir: &Path) -> String {
    let spinner = dir.join("spinner.star");
    std::fs::write(&spinner, SPINNER).unwrap();
    format!(
        "[extensions.repo_types.stubstar]\nscript = \"{}\"\n[extensions.repo_types.spinner]\nscript = \"{}\"\n",
        stub_star().display(),
        spinner.display()
    )
}

/// The doc at `path` with the repository's base path taken out.
async fn doc(reg: &common::Reg, repo: &str, path: &str) -> String {
    let r = reg.get(&format!("/default/{repo}/{path}")).await;
    assert_eq!(r.status, StatusCode::OK, "{repo}/{path}");
    String::from_utf8(r.body)
        .unwrap()
        .replace(&format!("/default/{repo}/"), "/default/{repo}/")
}

#[tokio::test(flavor = "multi_thread")]
async fn the_starlark_stub_serves_the_native_stubs_path() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = format!(
            "{}\n{}",
            config_text(b, dir.path()).await,
            extensions(dir.path())
        );
        let reg = start_text(b, dir, &text).await;
        reg.repo("stubs").await;
        for (name, t) in [("stars", "stubstar"), ("spins", "spinner")] {
            let r = reg
                .post(
                    "/api/v1/orgs/default/repos",
                    json!({ "name": name, "kind": "hosted", "repo_type": t }),
                )
                .await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        }

        // The same upload through both types: published, indexed and
        // downloadable, with byte-equal documents.
        let archive = stub_archive("demo", "1.0", Some("clean"), None);
        let mut ids = Vec::new();
        for repo in ["stubs", "stars"] {
            let r = reg.upload(repo, "demo", "1.0", archive.clone()).await;
            assert_eq!(r.status, StatusCode::CREATED, "{repo}: {}", r.json());
            ids.push(r.json()["decision_id"].as_str().unwrap().to_owned());
        }
        for id in &ids {
            reg.wait_state(id, "published").await;
        }
        for repo in ["stubs", "stars"] {
            reg.wait_json(&format!("/default/{repo}/simple/demo/"), |v| {
                v["files"].as_array().is_some_and(|f| f.len() == 1)
            })
            .await;
            reg.wait_json(&format!("/default/{repo}/simple/"), |v| {
                v["packages"] == json!(["demo"])
            })
            .await;
            let r = reg
                .get(&format!("/default/{repo}/files/demo/1.0/demo-1.0.tar.gz"))
                .await;
            assert_eq!(r.status, StatusCode::OK, "{repo}");
            assert_eq!(r.body, archive, "{repo}: the downloaded bytes");
        }
        assert_eq!(
            doc(&reg, "stubs", "simple/demo/").await,
            doc(&reg, "stars", "simple/demo/").await
        );
        assert_eq!(
            doc(&reg, "stubs", "simple/").await,
            doc(&reg, "stars", "simple/").await
        );
        let stub_facts = reg.decision(&ids[0]).await;
        let star_facts = reg.decision(&ids[1]).await;
        assert_eq!(stub_facts["verdicts"][0]["verdict"], "clean");
        assert_eq!(star_facts["verdicts"][0]["verdict"], "clean");

        // A refusal carries the script's own code, as the native one does.
        let bad = tar_gz(&[("README", b"no manifest here")]);
        for repo in ["stubs", "stars"] {
            let r = reg.upload(repo, "demo", "2.0", bad.clone()).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{repo}");
            assert_eq!(r.json()["detail"]["type_code"], "stub.missing_manifest");
        }

        // The script's facts reach the scanner: a `findings` verdict is
        // seen (the stub scanner reads a missing verdict as clean) and the
        // upload ends rejected, as the native one does.
        let found = stub_archive("demo", "3.0", Some("findings"), None);
        for repo in ["stubs", "stars"] {
            let r = reg.upload(repo, "demo", "3.0", found.clone()).await;
            assert_eq!(r.status, StatusCode::CREATED, "{repo}: {}", r.json());
            let id = r.json()["decision_id"].as_str().unwrap().to_owned();
            let d = reg.wait_state(&id, "rejected").await;
            assert_eq!(d["reason"], "lifecycle.policy_denied", "{repo}: {d}");
            assert_eq!(d["verdicts"][0]["verdict"], "findings", "{repo}: {d}");
            let r = reg
                .get(&format!("/default/{repo}/files/demo/3.0/demo-3.0.tar.gz"))
                .await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{repo}");
        }

        // A breach is fatal: rejected, never listed, never served.
        let r = reg.upload("spins", "demo", "1.0", archive.clone()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        let e = r.json();
        assert_eq!(e["code"], "artifact.invalid");
        assert_eq!(e["detail"]["type_code"], "ext.limit_exceeded");
        assert!(
            e["detail"]["type_message"]
                .as_str()
                .unwrap()
                .starts_with("validate: ticks limit"),
            "{e}"
        );
        let files = reg
            .admin_get("/api/v1/orgs/default/repos/spins/files?package=demo")
            .await
            .json();
        assert_eq!(files["items"][0]["state"], "rejected");
        let r = reg
            .get("/default/spins/files/demo/1.0/demo-1.0.tar.gz")
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        let root: Value = reg.get("/default/spins/simple/").await.json();
        assert_eq!(root["packages"], json!([]));
        reg.stop().await;
    }
}

#[test]
fn a_bad_extension_config_is_refused_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let wrong_name = dir.path().join("x.star");
    std::fs::write(&wrong_name, std::fs::read_to_string(stub_star()).unwrap()).unwrap();
    let clash = dir.path().join("clash.star");
    std::fs::write(
        &clash,
        std::fs::read_to_string(stub_star())
            .unwrap()
            .replace("name = \"stubstar\"", "name = \"stub\""),
    )
    .unwrap();
    let api2 = dir.path().join("api2.star");
    std::fs::write(
        &api2,
        std::fs::read_to_string(stub_star())
            .unwrap()
            .replace("api = 1", "api = 2"),
    )
    .unwrap();
    for (name, path, problem) in [
        ("other", wrong_name.clone(), "declares type `stubstar`"),
        ("stubstar", dir.path().join("missing.star"), "cannot read"),
        ("stubstar", api2, "not supported"),
        // A Starlark type cannot replace one compiled into the binary.
        ("stub", clash, "already a type"),
    ] {
        let text = format!(
            "[extensions.repo_types.{name}]\nscript = \"{}\"\n",
            path.display()
        );
        let c = config::parse(&text).unwrap();
        let mut types = type_registry();
        let e = load_extension_types(&c, &mut types).unwrap_err();
        assert_eq!(e.code.as_str(), "config.invalid", "{name}");
        assert!(e.message.contains(problem), "{name}: {}", e.message);
    }
    let e =
        config::parse("[extensions.repo_types.x]\nscript = \"a\"\nreload = true\n").unwrap_err();
    assert_eq!(e.code.as_str(), "config.unknown_key");
}

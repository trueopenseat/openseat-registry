//! Story 4.2 (and spike 4.1), end to end on SQLite and Postgres: a
//! Starlark repository type loaded without a release — from `[extensions]`
//! config, or through `/api/v1` at runtime — serves E01 story 1's upload →
//! validate → scan → publish → index → download path with the native
//! stub's events and documents; every artifact and doc records the script
//! digest; replacing a script re-renders and is audited; a deterministic
//! breach rejects the upload, while a wall-clock breach, an operator's
//! script fault or a full pool stage nothing; a render breach leaves the
//! earlier docs live.

#![cfg(feature = "test-fixtures")]

mod common;

use common::{backends, config_text, config_text_timed, start_text};
use registry_server::app::{load_extension_types, type_registry};
use registry_server::config;
use registry_store::IndexDocRepo;
use registry_testkit::{stub_archive, tar_gz};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn stub_star() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/extension-kit/stub/stub.star")
        .canonicalize()
        .unwrap()
}

fn stub_text() -> String {
    std::fs::read_to_string(stub_star()).unwrap()
}

fn sha256(text: &str) -> String {
    format!("sha256:{}", common::sha256_hex(text.as_bytes()))
}

/// A type named `name` whose `validate` runs `body` first (the stub's
/// route table; everything else trivial).
fn probe(name: &str, validate: &str, render_package: &str) -> String {
    format!(
        r#"
repo_type(
    name = "{name}",
    api = 1,
    media_types = ["application/vnd.openseat.stub.archive"],
    purl_type = "generic",
    routes = [
        {{"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"}},
        {{"method": "GET", "pattern": "simple/{{package}}/", "kind": "index_doc", "key": "simple/{{package}}/"}},
        {{"method": "GET", "pattern": "files/{{package}}/{{version}}/{{filename}}", "kind": "blob"}},
        {{"method": "PUT", "pattern": "upload/{{package}}/{{version}}/{{filename}}", "kind": "upload"}},
    ],
)

def validate(u):
    {validate}
    return artifact(package = u["package"], version = u["version"], filename = u["filename"],
                    media_type = "application/vnd.openseat.stub.archive",
                    purl = "pkg:generic/%s@%s" % (u["package"], u["version"]))

def facts(a):
    return {{"purl": a["purl"], "extra": {{"verdict": "clean"}}}}

def render_package(ctx, package, files):
    {render_package}
    return [doc(key = "simple/%s/" % package, media_type = "application/json",
                json = {{"files": [f["version"] for f in files]}})]

def render_root(ctx, names):
    return [doc(key = "simple/", media_type = "application/json", json = {{"packages": names}})]
"#
    )
}

/// A type whose `validate` never ends: only the tick limit stops it.
fn spinner() -> String {
    probe(
        "spinner",
        "n = 0\n    for i in range(1000000000):\n        n += 1",
        "pass",
    )
}

fn extensions(dir: &Path) -> String {
    let spinner_path = dir.join("spinner.star");
    std::fs::write(&spinner_path, spinner()).unwrap();
    format!(
        "[extensions.repo_types.stubstar]\nscript = \"{}\"\n[extensions.repo_types.spinner]\nscript = \"{}\"\n",
        stub_star().display(),
        spinner_path.display()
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

async fn create(reg: &common::Reg, name: &str, repo_type: &str) {
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "hosted", "repo_type": repo_type }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

async fn load_type(reg: &common::Reg, name: &str, script: &str) -> common::Resp {
    reg.send(
        reg.http
            .put(format!("{}/api/v1/repo-types/{name}", reg.base))
            .bearer_auth(&reg.token)
            .json(&json!({ "script": script })),
    )
    .await
}

/// The event types of a decision's history, in order.
async fn decision_events(reg: &common::Reg, decision: &str) -> Vec<String> {
    reg.events(0)
        .await
        .into_iter()
        .filter(|e| {
            e["subject"]["id"] == decision
                || e["payload"]["decision_id"] == decision
                || e["payload"]["decision"] == decision
        })
        .map(|e| e["type"].as_str().unwrap().to_owned())
        .collect()
}

async fn repo_id(reg: &common::Reg, repo: &str) -> registry_types::id::RepoId {
    reg.admin_get(&format!("/api/v1/orgs/default/repos/{repo}"))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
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
        create(&reg, "stars", "stubstar").await;
        create(&reg, "spins", "spinner").await;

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
        // The digest of the script that validated it: none for a native
        // type, the stub's for the Starlark one.
        assert_eq!(stub_facts["artifact"]["script_digest"], Value::Null);
        assert_eq!(
            star_facts["artifact"]["script_digest"],
            sha256(&stub_text())
        );

        // A refusal carries the script's own code, as the native one does.
        let bad = tar_gz(&[("README", b"no manifest here")]);
        for repo in ["stubs", "stars"] {
            let r = reg.upload(repo, "demo", "2.0", bad.clone()).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{repo}");
            assert_eq!(r.json()["detail"]["type_code"], "stub.missing_manifest");
        }

        // The script's facts reach the scanner: a `findings` verdict is
        // seen (the stub scanner reads a missing verdict as clean) and the
        // upload is held for review (its finding is of kind policy; story
        // 3.4 review F33), as the native one is, never served.
        let found = stub_archive("demo", "3.0", Some("findings"), None);
        for repo in ["stubs", "stars"] {
            let r = reg.upload(repo, "demo", "3.0", found.clone()).await;
            assert_eq!(r.status, StatusCode::CREATED, "{repo}: {}", r.json());
            let id = r.json()["decision_id"].as_str().unwrap().to_owned();
            let d = reg.wait_state(&id, "awaiting_review").await;
            assert_eq!(d["verdicts"][0]["verdict"], "findings", "{repo}: {d}");
            let r = reg
                .get(&format!("/default/{repo}/files/demo/3.0/demo-3.0.tar.gz"))
                .await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{repo}");
        }

        // A deterministic breach is fatal: rejected, never listed, never
        // served.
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

        // A type the configuration manages is not replaced through the
        // API: refused, nothing recorded, the config's script still serves.
        let seq = reg.last_seq().await;
        let r = load_type(&reg, "stubstar", &stub_b(&stub_text())).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["code"], "conflict.revision");
        assert_eq!(r.json()["detail"]["source"], "config");
        assert!(
            !reg.events(seq)
                .await
                .iter()
                .any(|e| e["type"] == "repo_type.loaded")
        );
        let meta = reg.get("/api/v1/meta").await.json();
        let t = meta["repo_types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "stubstar")
            .cloned()
            .unwrap();
        assert_eq!(t["script_digest"], sha256(&stub_text()));

        // Loaded from config: audited at start with the system principal
        // (beside the bundled agent types' own records, stories 10.1, 10.2).
        let loads: Vec<Value> = reg
            .events(0)
            .await
            .into_iter()
            .filter(|e| e["type"] == "repo_type.loaded" && e["payload"]["source"] != "bundled")
            .collect();
        assert_eq!(loads.len(), 2, "{loads:?}");
        let star = loads
            .iter()
            .find(|e| e["subject"]["id"] == "stubstar")
            .unwrap();
        assert_eq!(star["principal"]["kind"], "system");
        assert_eq!(star["payload"]["source"], "config");
        assert_eq!(star["payload"]["script_digest"], sha256(&stub_text()));

        // A restart with the same scripts records nothing new.
        let reg = reg.restart(&text).await;
        let again = reg
            .events(0)
            .await
            .into_iter()
            .filter(|e| e["type"] == "repo_type.loaded")
            .count();
        assert_eq!(
            again,
            2 + registry_eco_agent::BUNDLED.len(),
            "two config types and each bundled one, once each"
        );

        // A restart with a changed config script is audited (the digest
        // it replaced, principal `system`) and re-renders; the artifact
        // keeps the digest that validated it.
        let b_path = reg.dir.path().join("b.star");
        let b_text = stub_b(&stub_text());
        std::fs::write(&b_path, &b_text).unwrap();
        let text_b = text.replace(
            &stub_star().display().to_string(),
            &b_path.display().to_string(),
        );
        assert_ne!(text, text_b);
        let seq = reg.last_seq().await;
        let reg = reg.restart(&text_b).await;
        let loads: Vec<Value> = reg
            .events(seq)
            .await
            .into_iter()
            .filter(|e| e["type"] == "repo_type.loaded")
            .collect();
        assert_eq!(loads.len(), 1, "{loads:?}");
        assert_eq!(loads[0]["subject"]["id"], "stubstar");
        assert_eq!(loads[0]["principal"]["kind"], "system");
        assert_eq!(loads[0]["payload"]["source"], "config");
        assert_eq!(loads[0]["payload"]["script_digest"], sha256(&b_text));
        assert_eq!(loads[0]["payload"]["previous_digest"], sha256(&stub_text()));
        reg.wait_json("/default/stars/simple/demo/", |v| v["renderer"] == "b")
            .await;
        assert_eq!(
            reg.decision(&ids[1]).await["artifact"]["script_digest"],
            sha256(&stub_text()),
            "validated by the first script"
        );

        // This process's own earlier record is no mismatch.
        let state = reg.state();
        assert!(
            state.extensions.config_mismatches().is_empty(),
            "{:?}",
            state.extensions.config_mismatches()
        );
        // Another process, configured with the old script, records it: this
        // process keeps its own script and warns about the difference; a
        // config load of a type it does not configure is warned about too.
        let mut ob = registry_store::Outbox::new();
        for (name, digest) in [
            ("stubstar", sha256(&stub_text())),
            ("elsewhere", sha256("x")),
        ] {
            ob.event(registry_store::NewEvent::new(
                registry_types::event::REPO_TYPE_LOADED,
                &registry_types::Principal::system(),
                registry_types::event::subject::REPO_TYPE,
                name,
                json!({
                    "name": name, "script_digest": digest, "previous_digest": null,
                    "source": "config", "api": 1, "repositories": 0,
                }),
            ));
        }
        registry_store::LifecycleRepo::write_outbox(&state.store, ob, state.clock.now())
            .await
            .unwrap();
        state
            .extensions
            .follow(&state.repos, &state.store)
            .await
            .unwrap();
        let m = state.extensions.config_mismatches();
        assert_eq!(m.get("stubstar"), Some(&sha256(&stub_text())), "{m:?}");
        assert_eq!(m.get("elsewhere"), Some(&sha256("x")), "{m:?}");
        assert_eq!(
            state.repos.types().get("stubstar").unwrap().script_digest(),
            Some(sha256(&b_text).as_str()),
            "the config of this process still serves"
        );
        reg.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_loads_a_type_at_runtime_and_it_serves_the_gated_path() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = config_text(b, dir.path()).await;
        let reg = start_text(b, dir, &text).await;
        reg.repo("stubs").await;
        let meta = reg.get("/api/v1/meta").await.json();
        assert!(
            !meta["repo_types"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == "stubstar"),
            "a registry built without the type: {meta}"
        );
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "stars", "kind": "hosted", "repo_type": "stubstar" }),
            )
            .await;
        assert_eq!(r.json()["code"], "repo.type_unknown");

        // Only an installation admin loads a script.
        let anon = reg
            .send(
                reg.http
                    .put(format!("{}/api/v1/repo-types/stubstar", reg.base))
                    .json(&json!({ "script": stub_text() })),
            )
            .await;
        assert_eq!(anon.status, StatusCode::UNAUTHORIZED);
        let before = reg.last_seq().await;
        let r = load_type(&reg, "stubstar", &stub_text()).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let loaded = r.json();
        assert_eq!(loaded["script_digest"], sha256(&stub_text()));
        assert_eq!(loaded["default_hold"], "30s");
        assert_eq!(loaded["previous_digest"], Value::Null);
        let meta = reg.get("/api/v1/meta").await.json();
        let t = meta["repo_types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "stubstar")
            .cloned()
            .unwrap();
        assert_eq!(t["default_hold"], "30s");
        assert_eq!(t["script_digest"], sha256(&stub_text()));
        // The load is audited: principal, time, digest.
        let ev = reg
            .events(before)
            .await
            .into_iter()
            .find(|e| e["type"] == "repo_type.loaded")
            .unwrap();
        assert_eq!(ev["principal"]["kind"], "bootstrap_admin", "{ev}");
        assert!(ev["at"].as_str().is_some_and(|a| a.ends_with('Z')), "{ev}");
        assert_eq!(
            ev["subject"],
            json!({ "kind": "repo_type", "id": "stubstar" })
        );
        assert_eq!(ev["payload"]["script_digest"], sha256(&stub_text()));
        assert_eq!(ev["payload"]["source"], "api");

        // The full gated path, with the native stub's lifecycle events.
        create(&reg, "stars", "stubstar").await;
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
        let native = decision_events(&reg, &ids[0]).await;
        let star = decision_events(&reg, &ids[1]).await;
        assert!(native.len() >= 3, "{native:?}");
        assert_eq!(native, star, "the same lifecycle events");
        let listed = reg
            .wait_json("/default/stars/simple/demo/", |v| {
                v["files"].as_array().is_some_and(|f| f.len() == 1)
            })
            .await;
        assert_eq!(listed["files"][0]["version"], "1.0");
        let r = reg.get("/default/stars/simple/demo/").await;
        let etag = r.header("etag").unwrap().to_owned();
        assert!(etag.starts_with("\"sha256:"), "a strong ETag: {etag}");
        let r = reg
            .get_with("/default/stars/simple/demo/", &[("if-none-match", &etag)])
            .await;
        assert_eq!(r.status, StatusCode::NOT_MODIFIED);
        let r = reg
            .get("/default/stars/files/demo/1.0/demo-1.0.tar.gz")
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, archive);
        // Every doc records the script that rendered it.
        let docs = reg
            .state()
            .store
            .list_index_docs(repo_id(&reg, "stars").await)
            .await
            .unwrap();
        assert!(!docs.is_empty());
        for d in &docs {
            assert_eq!(
                d.script_digest.as_deref(),
                Some(sha256(&stub_text()).as_str())
            );
        }

        // A type of the binary, a name the script does not declare and a
        // script that does not load are refused.
        let r = load_type(&reg, "stub", &stub_text()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert!(
            r.json()["detail"]["problem"]
                .as_str()
                .unwrap()
                .contains("already a type")
        );
        let r = load_type(&reg, "other", &stub_text()).await;
        assert!(
            r.json()["detail"]["problem"]
                .as_str()
                .unwrap()
                .contains("declares type `stubstar`")
        );
        let r = load_type(&reg, "stubstar", "def validate(u):\n    pass\n").await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.json()["detail"]["field"], "script");

        // A restart replays the load: the type still serves.
        let reg = reg.restart(&text).await;
        let r = reg
            .get("/default/stars/files/demo/1.0/demo-1.0.tar.gz")
            .await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.json());
        // A scripted type reads the archive by ranges, never whole.
        let (whole, ranges) = reg.state().repos.blob_read_counts();
        let r = reg
            .upload(
                "stars",
                "demo",
                "2.0",
                stub_archive("demo", "2.0", None, None),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let (whole_after, ranges_after) = reg.state().repos.blob_read_counts();
        assert_eq!(whole_after, whole, "no whole-archive read");
        assert!(ranges_after > ranges, "ranged reads");
        reg.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn replacing_a_script_re_renders_and_is_traceable() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = config_text(b, dir.path()).await;
        let reg = start_text(b, dir, &text).await;
        reg.repo("stubs").await;
        let a = stub_text();
        let r = load_type(&reg, "stubstar", &a).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        create(&reg, "stars", "stubstar").await;
        let r = reg
            .upload(
                "stars",
                "demo",
                "1.0",
                stub_archive("demo", "1.0", None, None),
            )
            .await;
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&id, "published").await;
        reg.wait_json("/default/stars/simple/demo/", |v| v["files"].is_array())
            .await;
        // A second package, which script B cannot render.
        let r = reg
            .upload(
                "stars",
                "alpha",
                "1.0",
                stub_archive("alpha", "1.0", None, None),
            )
            .await;
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        reg.wait_json("/default/stars/simple/alpha/", |v| v["files"].is_array())
            .await;
        // A virtual repository over it: its live view is rendered by the
        // type's script too.
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "vstars", "kind": "virtual", "repo_type": "stubstar",
                        "config": { "members": ["stars"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.settle().await;
        let v: Value = reg.get("/default/vstars/simple/demo/").await.json();
        assert_eq!(v["renderer"], Value::Null, "{v}");

        // Script B renders one more field, and fails on `alpha`.
        let b_text = stub_b(&a).replace(
            "def render_package(ctx, package, files):\n",
            "def render_package(ctx, package, files):\n    if package == \"alpha\":\n        fail(\"stub.no_alpha\", \"B cannot render alpha\")\n",
        );
        assert!(b_text.contains("no_alpha"));
        let before = reg.last_seq().await;
        let r = load_type(&reg, "stubstar", &b_text).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["previous_digest"], sha256(&a));
        assert_eq!(r.json()["script_digest"], sha256(&b_text));
        // `stars`, and `vstars`: a virtual's documents are pre-rendered too.
        assert_eq!(r.json()["rerender_repositories"], 2);
        let ev = reg
            .events(before)
            .await
            .into_iter()
            .find(|e| e["type"] == "repo_type.loaded")
            .unwrap();
        assert_eq!(ev["payload"]["previous_digest"], sha256(&a));
        assert_eq!(ev["payload"]["script_digest"], sha256(&b_text));
        assert_eq!(ev["principal"]["kind"], "bootstrap_admin");

        // The repositories re-render with B; the artifact keeps A. The
        // package B cannot render keeps its earlier doc and holds no other
        // back.
        reg.wait_json("/default/stars/simple/demo/", |v| v["renderer"] == "b")
            .await;
        let rid = repo_id(&reg, "stars").await;
        let store = reg.state().store.clone();
        let others = |d: &registry_store::IndexDoc| d.doc_key != "simple/alpha/";
        for _ in 0..100 {
            let docs = store.list_index_docs(rid).await.unwrap();
            if docs
                .iter()
                .filter(|d| others(d))
                .all(|d| d.script_digest.as_deref() == Some(sha256(&b_text).as_str()))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let alpha: Value = reg.get("/default/stars/simple/alpha/").await.json();
        assert_eq!(alpha["renderer"], Value::Null, "the earlier doc: {alpha}");
        // The live virtual view is rendered again by B.
        reg.wait_json("/default/vstars/simple/demo/", |v| v["renderer"] == "b")
            .await;
        for d in store.list_index_docs(rid).await.unwrap() {
            if !others(&d) {
                assert_eq!(d.script_digest.as_deref(), Some(sha256(&a).as_str()));
                continue;
            }
            assert_eq!(
                d.script_digest.as_deref(),
                Some(sha256(&b_text).as_str()),
                "{}",
                d.doc_key
            );
        }
        let d = reg.decision(&id).await;
        assert_eq!(d["artifact"]["script_digest"], sha256(&a), "validated by A");
        // A new upload is validated by B.
        let r = reg
            .upload(
                "stars",
                "demo",
                "2.0",
                stub_archive("demo", "2.0", None, None),
            )
            .await;
        let id2 = r.json()["decision_id"].as_str().unwrap().to_owned();
        assert_eq!(
            reg.decision(&id2).await["artifact"]["script_digest"],
            sha256(&b_text)
        );
        // Loading the same script again changes nothing and records nothing.
        let seq = reg.last_seq().await;
        let r = load_type(&reg, "stubstar", &b_text).await;
        assert_eq!(r.json()["rerender_repositories"], 0);
        assert!(
            !reg.events(seq)
                .await
                .iter()
                .any(|e| e["type"] == "repo_type.loaded")
        );
        reg.stop().await;
    }
}

/// The stub with one more field in its package doc (`renderer = "b"`).
fn stub_b(a: &str) -> String {
    let b = a.replace(
        "json = {\"name\": package, \"files\": out},",
        "json = {\"name\": package, \"files\": out, \"renderer\": \"b\"},",
    );
    assert_ne!(a, b);
    b
}

/// Waits until no evaluation thread is alive (an abandoned one runs on
/// until its next limit check).
async fn pool_free(reg: &common::Reg) {
    for _ in 0..600 {
        if reg.state().extensions.pool().live() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the abandoned evaluation did not stop");
}

/// Waits until every render job queued so far has ended and no
/// evaluation thread is alive.
async fn settled(reg: &common::Reg) {
    for _ in 0..600 {
        let open = reg
            .jobs("index.render")
            .await
            .iter()
            .any(|j| j["state"] != "done" && j["state"] != "dead");
        if !open && reg.state().extensions.pool().live() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the render jobs did not end");
}

const QUICK_JOBS: &str = r#"
[jobs]
poll_interval = "50ms"
lease_ttl = "2s"
backoff_base = "20ms"
backoff_max = "50ms"
[scheduler]
renew_every = "200ms"
tick = "500ms"
"#;

#[tokio::test(flavor = "multi_thread")]
async fn faults_never_leave_a_rejection_and_render_breaches_keep_docs_live() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let mut text = config_text_timed(b, dir.path(), common::STUB_SCANNER, QUICK_JOBS).await;
        let types = [
            // Machine-dependent: a wall-clock breach.
            (
                "sleeper",
                probe(
                    "sleeper",
                    "if u['version'] != '9.0':\n        s = 'x' * 400000\n        for i in range(100000000):\n            s.find('y')",
                    "pass",
                ),
            ),
            // The operator's fault: a script error.
            ("broken", probe("broken", "x = {}['missing']", "pass")),
            // The operator's fault: a result of the wrong shape.
            (
                "shapeless",
                probe(
                    "shapeless",
                    "return dict(artifact(u['package'], u['version'], u['filename'], 'application/vnd.openseat.stub.archive', 'pkg:generic/x'), package = 1.5)",
                    "pass",
                ),
            ),
            // A render that breaches its tick limit from the second file on.
            (
                "renderbomb",
                probe(
                    "renderbomb",
                    "pass",
                    "if len(files) > 1:\n        for i in range(1000000000):\n            pass",
                ),
            ),
        ];
        for (name, script) in &types {
            let path = dir.path().join(format!("{name}.star"));
            std::fs::write(&path, script).unwrap();
            text.push_str(&format!(
                "[extensions.repo_types.{name}]\nscript = \"{}\"\n",
                path.display()
            ));
        }
        text.push_str(
            "[extensions.pool]\nthreads = 1\n\
             [extensions.repo_types.sleeper.limits.validate]\nwall = \"1s\"\nticks = 4000000\n\
             [extensions.repo_types.renderbomb.limits.render_package]\nticks = 100000\n",
        );
        let reg = start_text(b, dir, &text).await;
        reg.repo("stubs").await;
        for (name, _) in &types {
            create(&reg, name, name).await;
        }
        let archive = stub_archive("demo", "1.0", None, None);
        let staged = |repo: &'static str| {
            let reg = &reg;
            async move {
                reg.admin_get(&format!(
                    "/api/v1/orgs/default/repos/{repo}/files?package=demo"
                ))
                .await
                .json()["items"]
                    .as_array()
                    .map_or(0, Vec::len)
            }
        };

        // The pool's one place is free of the start's render jobs (their
        // root docs), so what follows meets only the evaluations it makes.
        settled(&reg).await;

        // A wall-clock breach: 503, nothing staged, no verdict.
        let r = reg.upload("sleeper", "demo", "1.0", archive.clone()).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.json());
        assert_eq!(r.json()["code"], "ext.limit_exceeded");
        assert!(
            r.json()["message"]
                .as_str()
                .unwrap()
                .starts_with("validate: wall_clock limit"),
            "{}",
            r.json()
        );
        assert_eq!(staged("sleeper").await, 0, "no decision staged");
        // The abandoned evaluation holds the pool's one place until it
        // stops.
        pool_free(&reg).await;

        // While the only evaluation thread is held, another upload is
        // refused at once, and stages nothing.
        let slow = {
            let base = reg.base.clone();
            let token = reg.token.clone();
            let http = reg.http.clone();
            let body = archive.clone();
            tokio::spawn(async move {
                let r = http
                    .put(format!(
                        "{base}/default/sleeper/upload/demo/2.0/demo-2.0.tar.gz"
                    ))
                    .bearer_auth(token)
                    .body(body)
                    .send()
                    .await
                    .unwrap();
                let status = r.status();
                (status, r.json::<Value>().await.unwrap())
            })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        let r = reg.upload("broken", "demo", "1.0", archive.clone()).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.json());
        assert_eq!(r.json()["code"], "request.busy");
        let (status, body) = slow.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(
            body["code"], "ext.limit_exceeded",
            "the wall clock, not busy"
        );
        assert_eq!(staged("broken").await, 0);
        // The pool's place comes back once the abandoned evaluation stops.
        pool_free(&reg).await;

        // Script errors and wrong shapes are the operator's: 500, nothing
        // staged.
        for (repo, code) in [
            ("broken", "ext.script_error"),
            ("shapeless", "ext.bad_result"),
        ] {
            let r = reg.upload(repo, "demo", "1.0", archive.clone()).await;
            assert_eq!(
                r.status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{repo}: {}",
                r.json()
            );
            assert_eq!(r.json()["code"], code, "{repo}");
            assert_eq!(staged(repo).await, 0, "{repo}: no decision staged");
        }
        // Nothing was decided against the upload: the same bytes publish
        // once the type can judge them (sleeper skips its loop for 9.0).
        let fine = stub_archive("demo", "9.0", None, None);
        let r = reg.upload("sleeper", "demo", "9.0", fine).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        // The publish queued render jobs (in its own commit) that take the
        // pool's one place when they run; an upload meanwhile is refused
        // `request.busy` at once, so the next one waits for them to end.
        settled(&reg).await;

        // A render breach: the job fails, retries, ends dead; the docs of
        // the first file stay live.
        let r = reg
            .upload("renderbomb", "demo", "1.0", archive.clone())
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        reg.wait_json("/default/renderbomb/simple/demo/", |v| {
            v["files"] == json!(["1.0"])
        })
        .await;
        // Its root render may still hold the pool's place.
        settled(&reg).await;
        let r = reg
            .upload(
                "renderbomb",
                "demo",
                "2.0",
                stub_archive("demo", "2.0", None, None),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        let mut dead = None;
        for _ in 0..200 {
            dead = reg
                .jobs("index.render")
                .await
                .into_iter()
                .find(|j| j["state"] == "dead" && j["last_error"] == "ext.limit_exceeded");
            if dead.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let dead = dead.expect("the render job ends dead");
        assert_eq!(dead["attempts"], dead["max_attempts"], "{dead}");
        let live: Value = reg.get("/default/renderbomb/simple/demo/").await.json();
        assert_eq!(live["files"], json!(["1.0"]), "the earlier doc stays live");
        assert!(
            reg.events(0).await.iter().any(|e| e["type"] == "job.dead"),
            "job.dead is recorded"
        );
        reg.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_load_on_one_process_reaches_another() {
    // Two processes on one store need Postgres (SQLite's file is one
    // process's); without a Postgres URL, `backends()` has none to run.
    for b in backends()
        .into_iter()
        .filter(|b| *b == common::Backend::Postgres)
    {
        let dir = tempfile::tempdir().unwrap();
        // Two processes on one store: `a` serves only; `b` also schedules,
        // so it runs every render job. Neither polls for loads in this
        // test's time: `b` must apply a load before it renders for it.
        let base = format!(
            "{}\n[events]\nfollow_interval = \"1h\"\n",
            config_text(b, dir.path()).await
        );
        let text_a = base.replace(
            "listen = \"127.0.0.1:0\"",
            "listen = \"127.0.0.1:0\"\nroles = [\"serve\"]",
        );
        assert_ne!(text_a, base);
        let reg_b = start_text(b, dir, &base).await;
        let reg_a = start_text(b, tempfile::tempdir().unwrap(), &text_a).await;
        reg_a.repo("stubs").await;

        let a = stub_text();
        let r = load_type(&reg_a, "stubstar", &a).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        create(&reg_a, "stars", "stubstar").await;
        let r = reg_a
            .upload(
                "stars",
                "demo",
                "1.0",
                stub_archive("demo", "1.0", None, None),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg_a
            .wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        // Rendered on `b` with the script loaded on `a`; `b` serves it.
        reg_b
            .wait_json("/default/stars/simple/demo/", |v| v["files"].is_array())
            .await;
        let meta = reg_b.get("/api/v1/meta").await.json();
        assert!(
            meta["repo_types"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["name"] == "stubstar" && t["script_digest"] == sha256(&a)),
            "{meta}"
        );

        // A replacement on `a` re-renders on `b` with the new script.
        let b_text = stub_b(&a);
        let r = load_type(&reg_a, "stubstar", &b_text).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["previous_digest"], sha256(&a));
        reg_b
            .wait_json("/default/stars/simple/demo/", |v| v["renderer"] == "b")
            .await;
        // `b`, which held A, records the right previous digest too.
        let r = load_type(&reg_b, "stubstar", &a).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["previous_digest"], sha256(&b_text));
        reg_a.stop().await;
        reg_b.stop().await;
    }
}

/// The day the dated-view tests close (any past day works).
const DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;

fn midnight() -> i64 {
    registry_types::time::parse_utc_date(DAY).unwrap()
}

fn versions(doc: &Value) -> Vec<String> {
    doc["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["version"].as_str().unwrap().to_owned())
        .collect()
}

/// A registry whose clock reads `DAY` 22:00 UTC, with the Starlark stub
/// loaded, a hosted `stars` of its type holding `demo` 1.0, and a virtual
/// `vstars` over it.
async fn starlark_views(
    b: common::Backend,
) -> (
    common::Reg,
    std::sync::Arc<registry_types::time::OffsetClock>,
) {
    let clock = std::sync::Arc::new(registry_types::time::OffsetClock::at(
        midnight() + 22 * HOUR,
    ));
    let dir = tempfile::tempdir().unwrap();
    let text = config_text(b, dir.path()).await;
    let reg = common::start_text_clocked(b, dir, &text, type_registry(), clock.clone()).await;
    reg.repo("stubs").await;
    let r = load_type(&reg, "stubstar", &stub_text()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    create(&reg, "stars", "stubstar").await;
    publish_star(&reg, "demo", "1.0").await;
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": "vstars", "kind": "virtual", "repo_type": "stubstar",
                    "config": { "members": ["stars"] } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    reg.settle().await;
    (reg, clock)
}

async fn publish_star(reg: &common::Reg, name: &str, version: &str) {
    let r = reg
        .upload(
            "stars",
            name,
            version,
            stub_archive(name, version, None, None),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
        .await;
}

/// Story 4.2 criterion 5 with review decision 4 (decided by the project
/// owner: pre-render on change): a Starlark-typed repository's virtual
/// and dated views are rendered by jobs, ahead of their reads, so reading
/// them renders nothing and never runs the script, however many readers
/// come at once (`ext_load` counts the script calls themselves).
#[tokio::test(flavor = "multi_thread")]
async fn reading_virtual_and_dated_views_renders_nothing() {
    for b in backends() {
        let (reg, clock) = starlark_views(b).await;
        clock.set(midnight() + 24 * HOUR + HOUR);
        reg.wait_closed(DAY).await;
        let renders = reg.state().repos.view_renders();
        assert!(renders > 0, "the views were rendered by jobs");
        let paths = [
            "/default/vstars/simple/".to_owned(),
            "/default/vstars/simple/demo/".to_owned(),
            format!("/default/vstars@{DAY}/simple/"),
            format!("/default/vstars@{DAY}/simple/demo/"),
            format!("/default/stars@{DAY}/simple/"),
            format!("/default/stars@{DAY}/simple/demo/"),
        ];
        let readers: Vec<_> = (0..4)
            .flat_map(|_| paths.iter().map(|p| reg.get(p)))
            .collect();
        for (n, a) in futures_util::future::join_all(readers)
            .await
            .iter()
            .enumerate()
        {
            let path = &paths[n % paths.len()];
            assert_eq!(a.status, StatusCode::OK, "{path}: {}", a.json());
            if path.ends_with("demo/") {
                assert_eq!(versions(&a.json()), ["1.0"], "{path}");
            }
        }
        assert_eq!(
            reg.state().repos.view_renders(),
            renders,
            "reads rendered nothing"
        );
        // A package the day did not hold has no document, and its read
        // queues nothing.
        let r = reg
            .get(&format!("/default/vstars@{DAY}/simple/ghost/"))
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        reg.settle().await;
        assert_eq!(reg.state().repos.view_renders(), renders);
        reg.stop().await;
    }
}

/// Story 4.2 review decision 4: a change to a virtual view's content
/// renders it again, by a job, and the next read serves the new document
/// without rendering: a member's new version, the virtual's own save (an
/// allowlist that leaves a package out removes its document) and a
/// replaced script. A closed day's view keeps what it showed.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_re_renders_the_view() {
    for b in backends() {
        let (reg, clock) = starlark_views(b).await;
        publish_star(&reg, "other", "1.0").await;
        clock.set(midnight() + 24 * HOUR + HOUR);
        reg.wait_closed(DAY).await;
        let dated = format!("/default/vstars@{DAY}/simple/demo/");
        let day = reg.get(&dated).await;
        assert_eq!(versions(&day.json()), ["1.0"]);

        // A member's new version.
        let renders = reg.state().repos.view_renders();
        publish_star(&reg, "demo", "2.0").await;
        reg.settle().await;
        assert!(reg.state().repos.view_renders() > renders, "rendered again");
        let renders = reg.state().repos.view_renders();
        let live = reg.get("/default/vstars/simple/demo/").await;
        assert_eq!(versions(&live.json()), ["1.0", "2.0"]);
        assert_eq!(
            reg.state().repos.view_renders(),
            renders,
            "the read did not"
        );

        // The virtual's save: an allowlist without `other`.
        let v = reg.get("/api/v1/orgs/default/repos/vstars").await.json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/vstars",
                json!({ "revision": v["revision"],
                        "config": { "members": ["stars"], "allowlist": ["demo"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.settle().await;
        let root = reg.get("/default/vstars/simple/").await.json();
        assert_eq!(root["packages"], json!(["demo"]));
        let r = reg.get("/default/vstars/simple/other/").await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "its document is gone");

        // A replaced script.
        let r = load_type(&reg, "stubstar", &stub_b(&stub_text())).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.settle().await;
        let renders = reg.state().repos.view_renders();
        let live = reg.get("/default/vstars/simple/demo/").await.json();
        assert_eq!(live["renderer"], "b", "{live}");
        assert_eq!(reg.state().repos.view_renders(), renders);

        // The day still shows what it held, as it was rendered.
        let again = reg.get(&dated).await;
        assert_eq!(again.body, day.body);
        reg.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_package_that_empties_loses_every_variant_of_its_docs() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = config_text(b, dir.path()).await;
        let reg = start_text(b, dir, &text).await;
        reg.repo("stubs").await;
        // Two declared variants (Host API 1 `variants`, story 7.1 review
        // F23): a render may write only these.
        let script = probe("variants", "pass", "pass")
            .replace(
                ")]\n\ndef render_root",
                "), doc(key = \"simple/%s/\" % package, media_type = \"text/html\", text = \"x\", variant = \"html\")]\n\ndef render_root",
            )
            .replace(
                "    purl_type = \"generic\",\n",
                "    purl_type = \"generic\",\n    variants = [{\"name\": \"default\", \"media_types\": [\"application/json\"], \"default\": True}, {\"name\": \"html\", \"media_types\": [\"text/html\"]}],\n",
            );
        assert!(script.contains("variant = \"html\""));
        assert!(script.contains("variants = ["));
        let r = load_type(&reg, "variants", &script).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        create(&reg, "vars", "variants").await;
        let r = reg
            .upload(
                "vars",
                "demo",
                "1.0",
                stub_archive("demo", "1.0", None, None),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&id, "published").await;
        let rid = repo_id(&reg, "vars").await;
        let store = reg.state().store.clone();
        let variants = || {
            let store = store.clone();
            async move {
                let mut v: Vec<String> = store
                    .list_index_docs(rid)
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|d| d.doc_key == "simple/demo/")
                    .map(|d| d.variant)
                    .collect();
                v.sort();
                v
            }
        };
        for _ in 0..200 {
            if variants().await.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(variants().await, ["default", "html"]);
        // Its only file leaves membership: both variants go.
        let r = reg.transition(&id, "quarantine").await;
        assert!(r.status.is_success(), "{}", r.json());
        for _ in 0..200 {
            if variants().await.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(variants().await, Vec::<String>::new());
        let r = reg.get("/default/vars/simple/demo/").await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        reg.stop().await;
    }
}

#[test]
fn a_bad_extension_config_is_refused_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let wrong_name = dir.path().join("x.star");
    std::fs::write(&wrong_name, stub_text()).unwrap();
    let clash = dir.path().join("clash.star");
    std::fs::write(
        &clash,
        stub_text().replace("name = \"stubstar\"", "name = \"stub\""),
    )
    .unwrap();
    let api2 = dir.path().join("api2.star");
    std::fs::write(&api2, stub_text().replace("api = 1", "api = 2")).unwrap();
    for (name, path, problem) in [
        ("other", wrong_name.clone(), "declares type `stubstar`"),
        ("stubstar", dir.path().join("missing.star"), "cannot read"),
        // Story 4.3: an api this host does not run, named with the range.
        (
            "stubstar",
            api2,
            "ext.api_unsupported: repo_type(): api 2 is not supported; this host runs api [1]",
        ),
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
    // Limits above the host caps, and an empty pool, are refused.
    let c = config::parse(&format!(
        "[extensions.repo_types.stubstar]\nscript = \"{}\"\n[extensions.repo_types.stubstar.limits.validate]\nwall = \"10m\"\n",
        stub_star().display()
    ))
    .unwrap();
    let e = c.check(&[]).unwrap_err();
    assert_eq!(e.code.as_str(), "config.invalid");
    assert!(e.message.contains("host cap"), "{}", e.message);
    let c = config::parse("[extensions.pool]\nthreads = 0\n").unwrap();
    assert_eq!(c.check(&[]).unwrap_err().code.as_str(), "config.invalid");
}

/// Review G12: a Starlark type's `prefer` blob route and `{snapshot}`
/// placeholder are served by the host as `cran`'s are (host-api-v1
/// "Blob preferences"): the manifest's headers, `Vary: User-Agent`,
/// `Cache-Control: private`, the demand record on a fallback (a capture
/// that is not a plain token never applies), and `latest` or a date
/// naming the view; the script is never run for them.
#[tokio::test(flavor = "multi_thread")]
async fn a_starlark_types_preferences_and_snapshot_paths_are_served() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = config_text(b, dir.path()).await;
        let reg = start_text(b, dir, &text).await;
        reg.repo("stubs").await;
        let script = stub_text()
            .replace("name = \"stubstar\"", "name = \"prefstar\"")
            .replace(
                "    routes = [\n",
                r#"    routes = [
        {"method": "GET", "pattern": "l/{snapshot}/simple/", "kind": "index_doc", "key": "simple/"},
        {"method": "GET", "pattern": "l/{snapshot}/get/{package}/{version}", "kind": "blob",
         "filename": "{package}-{version}.tar.gz", "headers": {"X-Kind": "plain"},
         "prefer": [{"user_agent": "agent/(?P<flavour>[^ ]+)",
                     "filename": "{flavour}/{package}-{version}.tar.gz",
                     "headers": {"X-Kind": "{flavour}"},
                     "demand": {"flavour": "{flavour}"}}]},
"#,
            );
        let r = load_type(&reg, "prefstar", &script).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        create(&reg, "prefs", "prefstar").await;
        let r = reg
            .upload(
                "prefs",
                "demo",
                "1.0",
                stub_archive("demo", "1.0", Some("clean"), None),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        reg.settle().await;
        assert_eq!(
            doc(&reg, "prefs", "l/latest/simple/").await,
            doc(&reg, "prefs", "simple/").await
        );
        let dated = reg.get("/default/prefs/l/2000-01-01/simple/").await;
        let at = reg.get("/default/prefs@2000-01-01/simple/").await;
        assert_eq!(dated.status, at.status);
        assert_eq!(
            dated.header("x-openseat-error"),
            Some("snapshot.before_observation")
        );
        let start = reg.last_seq().await;
        let file = "/default/prefs/l/latest/get/demo/1.0";
        let bytes = stub_archive("demo", "1.0", Some("clean"), None);
        for ua in [
            Some("agent/fast"),
            Some("agent/../x"),
            Some("other/1"),
            None,
        ] {
            let mut rb = reg.http.get(format!("{}{file}", reg.base));
            if let Some(ua) = ua {
                rb = rb.header("user-agent", ua);
            }
            let got = reg.send(rb).await;
            assert_eq!(got.status, StatusCode::OK, "{ua:?}");
            assert_eq!(got.body, bytes, "{ua:?}");
            assert_eq!(got.header("x-kind"), Some("plain"), "{ua:?}");
            assert_eq!(got.header("vary"), Some("User-Agent"), "{ua:?}");
            assert_eq!(got.header("cache-control"), Some("private"), "{ua:?}");
        }
        // Only the plain capture records demand (written off the request).
        for _ in 0..400 {
            if reg
                .events(start)
                .await
                .iter()
                .any(|e| e["type"] == "binary.requested")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let found: Vec<Value> = reg
            .events(start)
            .await
            .into_iter()
            .filter(|e| e["type"] == "binary.requested")
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0]["payload"]["flavour"], "fast");
        assert_eq!(found[0]["payload"]["filename"], "fast/demo-1.0.tar.gz");
        reg.stop().await;
    }
}

/// Review F36: the system-requirements API is a host `json_api` route any
/// type may declare: a Starlark type that records
/// `facts.extra.system_requirements` gets PPM's answers for its packages,
/// and its script is not run for them.
#[tokio::test(flavor = "multi_thread")]
async fn a_starlark_type_gets_the_hosts_sysreqs_api() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = config_text(b, dir.path()).await;
        let reg = start_text(b, dir, &text).await;
        reg.repo("stubs").await;
        let script = stub_text()
            .replace("name = \"stubstar\"", "name = \"reqstar\"")
            .replace(
                "    routes = [\n",
                "    routes = [\n        {\"method\": \"GET\", \"pattern\": \"__api__/repos/{repo_id}/sysreqs\", \"kind\": \"json_api\", \"name\": \"sysreqs\"},\n",
            )
            .replace(
                "            \"scan_delay_ms\": m.get(\"scan_delay_ms\", 0),\n",
                "            \"scan_delay_ms\": m.get(\"scan_delay_ms\", 0),\n            \"system_requirements\": \"libxml2\",\n",
            );
        assert!(script.contains("system_requirements"));
        let r = load_type(&reg, "reqstar", &script).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        create(&reg, "reqs", "reqstar").await;
        let r = reg
            .upload(
                "reqs",
                "demo",
                "1.0",
                stub_archive("demo", "1.0", Some("clean"), None),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
        let r = reg
            .get("/default/reqs/__api__/repos/1/sysreqs?pkgname=demo&distribution=ubuntu&release=24.04")
            .await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        let j = r.json();
        assert_eq!(j["description_read"], true, "{j}");
        assert_eq!(
            j["requirements"][0]["requirements"]["packages"],
            json!(["libxml2-dev"]),
            "{j}"
        );
        let r = reg
            .get("/default/reqs/__api__/repos/1/sysreqs?pkgname=nosuch&distribution=ubuntu&release=24.04")
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        reg.stop().await;
    }
}

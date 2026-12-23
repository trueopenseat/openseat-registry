//! E10 story 10.3 (R7, R8, R9; code review 10.1 F283, F284), on SQLite
//! and (with `REGISTRY_TEST_POSTGRES_URL`) Postgres:
//!
//! - crit 1: the fixture format `example-agent` (a Starlark type declaring
//!   `family = "agent-plugin"`, written with the kit) is added to the
//!   configuration of a registry that already serves a `claude-code`
//!   repository, and started again with the same binary; separately a
//!   second format is loaded through `PUT /api/v1/repo-types/{name}` while
//!   it runs. An `agent-plugin` repository naming the format validates
//!   uploads and serves its catalog by it; each load is audited with the
//!   script digest and family; the `claude-code` repository is unchanged.
//! - crit 2: a format with a syntax error is refused at the start and by
//!   the API with the script's error; one whose `validate` passes a host
//!   limit refuses the upload `ext.limit_exceeded` and publishes nothing.
//! - F283: a bounded aggregate (`max_bytes`) refuses a new package that
//!   has no room (`413 request.too_large`) and never writes a document
//!   past its bound, assembling the current parts that fit (code review
//!   10.3 F1; `registry.index.aggregate_oversize`, and the event
//!   `index.aggregate_oversize` when what is left out changes, F392); a
//!   dated view past its bound answers not found.
//! - F284: `DELETE /api/v1/repo-types/{name}` restores a bundled script.
//! - crit 3 (server side, real `git`): the read-only git marketplace of a
//!   `claude-code` repository is cloned (also shallow), holds the served
//!   `marketplace.json` byte for byte, takes the next publication in its
//!   next commit, refuses a push, answers as an unknown path with the
//!   switch off, and is the uniform 401 for a private repository without
//!   a token.
//!
//! Repositories are `allow_unscanned` (no scanner configured): uploads
//! publish fail-open, audited, so the catalogs follow at once.

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, Reg, Resp, backends, config_text_timed, sha256_hex};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const FAST: &str = r#"
[jobs]
poll_interval = "50ms"
backoff_base = "50ms"
backoff_max = "200ms"
lease_ttl = "2s"
[scheduler]
renew_every = "200ms"
tick = "300ms"
"#;

fn fixture() -> String {
    std::fs::read_to_string(
        registry_eco_agent::fixture_dir("example-agent").join("example-agent.star"),
    )
    .unwrap()
}

/// The fixture format under another name (a second format loaded
/// through the API).
fn renamed(text: &str, name: &str) -> String {
    text.replace("name = \"example-agent\"", &format!("name = \"{name}\""))
        .replace("\"example-agent.", &format!("\"{name}."))
}

/// A format whose part lists every version with a 1 000-byte pad, under
/// a catalog of at most 6 000 bytes (F283).
const TIGHT: &str = r#"
repo_type(
    name = "tight-agent",
    api = 1,
    family = "agent-plugin",
    media_types = ["application/vnd.openseat.tight-agent.plugin"],
    purl_type = "generic",
    routes = [
        {"method": "GET", "pattern": "catalog.json", "kind": "index_doc", "key": "catalog.json"},
        {"method": "PUT", "pattern": "agents/{package}/{version}/{filename}", "kind": "upload"},
    ],
    aggregates = [{"key": "catalog.json", "media_type": "application/json", "separator": ",",
                   "prefix": "{\"agents\":[", "suffix": "]}", "max_bytes": 6000}],
)

def validate(upload):
    return artifact(package = upload["package"], version = upload["version"],
                    filename = upload["filename"], media_type = "application/vnd.openseat.tight-agent.plugin",
                    purl = "pkg:generic/%s@%s" % (upload["package"], upload["version"]))

def facts(a):
    return {"purl": a["purl"], "name": a["package"], "version": a["version"]}

def render_package(ctx, package, files):
    versions = [{"version": f["version"], "sha256": f["sha256"], "pad": "x" * 1000} for f in files if not f["yanked"]]
    return [doc(key = "catalog.json", media_type = "application/json", json = {"name": package, "versions": versions}, variant = "part")]

def render_root(ctx, names):
    return []
"#;

/// A format whose `validate` runs past the host's step limit (crit 2).
const SLOW: &str = r#"
repo_type(
    name = "slow-agent",
    api = 1,
    family = "agent-plugin",
    media_types = ["application/vnd.openseat.slow-agent.plugin"],
    purl_type = "generic",
    routes = [{"method": "PUT", "pattern": "agents/{package}/{version}/{filename}", "kind": "upload"}],
)

def validate(upload):
    n = 0
    for i in range(1000000000):
        n += i
    fail("slow-agent.never", "unreachable")

def facts(a):
    return {"purl": a["purl"], "name": a["package"], "version": a["version"]}

def render_package(ctx, package, files):
    return []

def render_root(ctx, names):
    return []
"#;

/// The registry's metrics, exported to memory, installed before any
/// registry of this binary starts.
struct Meters {
    exporter: InMemoryMetricExporter,
    provider: SdkMeterProvider,
}

impl Meters {
    fn install() -> Self {
        let exporter = InMemoryMetricExporter::default();
        let provider = SdkMeterProvider::builder()
            .with_reader(PeriodicReader::builder(exporter.clone()).build())
            .build();
        opentelemetry::global::set_meter_provider(provider.clone());
        Meters { exporter, provider }
    }

    fn count(&self, name: &str, with: &[(&str, &str)]) -> u64 {
        self.provider.force_flush().unwrap();
        let mut sum = 0;
        for rm in self.exporter.get_finished_metrics().unwrap() {
            for sm in rm.scope_metrics() {
                for m in sm.metrics() {
                    if m.name() != name {
                        continue;
                    }
                    if let AggregatedMetrics::U64(MetricData::Sum(s)) = m.data() {
                        sum = s
                            .data_points()
                            .filter(|p| {
                                with.iter().all(|(k, v)| {
                                    p.attributes()
                                        .any(|a| a.key.as_str() == *k && a.value.as_str() == *v)
                                })
                            })
                            .map(|p| p.value())
                            .sum();
                    }
                }
            }
        }
        sum
    }
}

/// Polls `f` every 50 ms for at most 30 s (a loaded runner renders
/// slowly); fails naming `what`.
async fn until<T, F, Fut>(what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what} did not happen within 30 s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn events_of(reg: &Reg, ty: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut cursor = 0;
    loop {
        let page = reg.events(cursor).await;
        let Some(last) = page.last() else { return out };
        cursor = last["seq"].as_i64().unwrap();
        out.extend(page.into_iter().filter(|e| e["type"] == ty));
    }
}

async fn loads_of(reg: &Reg, name: &str) -> Vec<Value> {
    let mut all = events_of(reg, "repo_type.loaded").await;
    all.retain(|e| e["payload"]["name"] == name);
    all
}

async fn repo(reg: &Reg, name: &str, visibility: &str, config: Value) -> Resp {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    let mut config = config;
    config["allow_unscanned"] = json!(true);
    reg.post(
        "/api/v1/orgs/default/repos",
        json!({ "name": name, "kind": "hosted", "repo_type": "agent-plugin",
                "visibility": visibility, "config": config }),
    )
    .await
}

fn invalid(r: &Resp, field: &str) {
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
    assert_eq!(r.json()["code"], "request.invalid", "{}", r.json());
    assert_eq!(r.json()["detail"]["field"], field, "{}", r.json());
}

async fn put_type(reg: &Reg, name: &str, script: &str) -> Resp {
    reg.send(
        reg.http
            .put(format!("{}/api/v1/repo-types/{name}", reg.base))
            .bearer_auth(&reg.token)
            .json(&json!({ "script": script })),
    )
    .await
}

async fn delete_type(reg: &Reg, token: &str, name: &str) -> Resp {
    reg.send(
        reg.http
            .delete(format!("{}/api/v1/repo-types/{name}", reg.base))
            .bearer_auth(token),
    )
    .await
}

fn claude_plugin(name: &str, version: &str) -> Vec<u8> {
    let m = json!({ "name": name, "version": version, "description": "Tools for CSV data" })
        .to_string();
    registry_ext::kit::zip(&[(".claude-plugin/plugin.json", m.as_bytes())])
}

fn agent_plugin(name: &str, version: &str) -> Vec<u8> {
    let m = json!({ "name": name, "version": version, "description": "An example agent's tools" })
        .to_string();
    registry_ext::kit::zip(&[(".example-agent/agent.json", m.as_bytes())])
}

/// Publishes a `claude-code` plugin to `repo` and waits for the catalog
/// to list it; the archive's sha256.
async fn publish_claude(reg: &Reg, repo: &str, name: &str, version: &str) -> String {
    let bytes = claude_plugin(name, version);
    let r = reg
        .put(
            &format!("/default/{repo}/plugins/{name}/{version}/{name}-{version}.zip"),
            bytes.clone(),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let sha = sha256_hex(&bytes);
    let path = format!("/default/{repo}/.claude-plugin/marketplace.json");
    until(&format!("{path} listing {name} {version}"), || async {
        let m = reg.admin_get(&path).await.json();
        m["plugins"]
            .as_array()?
            .iter()
            .any(|p| p["name"] == name && p["source"]["sha256"] == sha.as_str())
            .then_some(())
    })
    .await;
    sha
}

/// Uploads to a repository of a format (`agents/<n>/<v>/<n>-<v>.zip`).
async fn upload_agent(reg: &Reg, repo: &str, name: &str, version: &str, bytes: Vec<u8>) -> Resp {
    reg.put(
        &format!("/default/{repo}/agents/{name}/{version}/{name}-{version}.zip"),
        bytes,
        &[],
    )
    .await
}

async fn catalog(reg: &Reg, repo: &str, check: impl Fn(&Value) -> bool) -> Value {
    let path = format!("/default/{repo}/catalog.json");
    until(&format!("{path} holding"), || async {
        let r = reg.admin_get(&path).await;
        let v = r.json();
        (r.status == StatusCode::OK && check(&v)).then_some(v)
    })
    .await
}

fn config_with_format(plain: &str, script: &Path) -> String {
    format!(
        "{plain}\n[extensions.repo_types.example-agent]\nscript = \"{}\"\n",
        script.display()
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_plugin_formats_load_without_a_release_and_bound_their_catalogs() {
    let meters = Meters::install();
    for b in backends() {
        formats_load_from_config_and_the_api(b).await;
        aggregates_are_bounded(b, &meters).await;
        a_dated_view_past_its_bound_is_missing(b).await;
        a_bundled_script_is_restored(b).await;
        a_format_repository_is_checked_by_its_format(b).await;
        the_git_marketplace_is_generated_and_read_only(b).await;
    }
}

/// Crit 1 and 2.
async fn formats_load_from_config_and_the_api(b: Backend) {
    let scripts = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let plain = config_text_timed(b, dir.path(), "", FAST).await;
    let reg = common::start_text(b, dir, &plain).await;
    // A claude-code repository serving before the format exists.
    let r = repo(&reg, "plugins", "public", json!({})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    publish_claude(&reg, "plugins", "data-tools", "1.0.0").await;
    let path = "/default/plugins/.claude-plugin/marketplace.json";
    let before = reg.admin_get(path).await;
    let etag = before.header("etag").unwrap().to_owned();
    // The format is unknown until loaded.
    let r = repo(
        &reg,
        "agents",
        "public",
        json!({ "format": "example-agent" }),
    )
    .await;
    invalid(&r, "config.format");
    let plugin_loads = loads_of(&reg, "agent-plugin").await;

    // Crit 1: added to config; the same binary started again.
    let script = scripts.path().join("example-agent.star");
    std::fs::write(&script, fixture()).unwrap();
    let with = config_with_format(&plain, &script);
    let reg = reg.restart(&with).await;
    let loaded = loads_of(&reg, "example-agent").await;
    assert_eq!(loaded.len(), 1, "{loaded:?}");
    let p = &loaded[0]["payload"];
    assert_eq!(p["source"], "config", "{p}");
    assert_eq!(p["family"], "agent-plugin", "{p}");
    assert_eq!(
        p["script_digest"],
        format!("sha256:{}", sha256_hex(fixture().as_bytes())),
        "{p}"
    );
    assert_eq!(p["repositories"], 0, "{p}");
    // The claude-code repository: no new load of its type, its catalog
    // the same bytes.
    assert_eq!(loads_of(&reg, "agent-plugin").await, plugin_loads);
    reg.settle().await;
    let after = reg.admin_get(path).await;
    assert_eq!(after.header("etag"), Some(etag.as_str()));
    assert_eq!(after.body, before.body);
    // The format's repository.
    let r = repo(
        &reg,
        "agents",
        "public",
        json!({ "format": "example-agent" }),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    assert_eq!(
        r.json()["effective"]["format"],
        "example-agent",
        "{}",
        r.json()
    );
    let bytes = agent_plugin("data-tools", "1.0.0");
    let r = upload_agent(&reg, "agents", "data-tools", "1.0.0", bytes.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let c = catalog(&reg, "agents", |c| c["agents"][0]["name"] == "data-tools").await;
    assert_eq!(c["catalog"], "default/agents", "{c}");
    assert_eq!(c["agents"][0]["sha256"], sha256_hex(&bytes), "{c}");
    assert!(
        c["agents"][0]["archive"]
            .as_str()
            .unwrap()
            .ends_with("/default/agents/agents/data-tools/1.0.0/data-tools-1.0.0.zip"),
        "{c}"
    );
    // The format declares no git view: no switch, also on an update that
    // leaves the saved format out.
    let r = repo(
        &reg,
        "agents-git",
        "public",
        json!({ "format": "example-agent", "git_marketplace": true }),
    )
    .await;
    invalid(&r, "config.git_marketplace");
    let cur = reg
        .admin_get("/api/v1/orgs/default/repos/agents")
        .await
        .json();
    let r = reg
        .send_patch(
            "/api/v1/orgs/default/repos/agents",
            json!({ "revision": cur["revision"], "config": { "allow_unscanned": true, "git_marketplace": true } }),
        )
        .await;
    invalid(&r, "config.git_marketplace");
    // Validated by the format: its own codes.
    let r = upload_agent(
        &reg,
        "agents",
        "data-tools",
        "1.0.1",
        agent_plugin("data-tools", "9.9.9"),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
    assert_eq!(
        r.json()["detail"]["type_code"],
        "example-agent.version_mismatch"
    );
    // The format serves its routes only: no claude-code catalog here.
    let r = reg
        .admin_get("/default/agents/.claude-plugin/marketplace.json")
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // A format is no type of its own, and a claude-code upload is not one
    // of its archives.
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": "direct", "kind": "hosted", "repo_type": "example-agent",
                    "config": { "allow_unscanned": true } }),
        )
        .await;
    invalid(&r, "repo_type");
    // A config-managed format is not the API's to replace; nor to
    // restore, as it is not bundled (code review 10.3 I5: 400 first).
    let r = put_type(&reg, "example-agent", &fixture()).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
    let r = delete_type(&reg, &reg.token, "example-agent").await;
    invalid(&r, "name");

    // Crit 1, separately: a second format through the API while running.
    let second = renamed(&fixture(), "second-agent");
    let r = put_type(&reg, "second-agent", &second).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let loaded = loads_of(&reg, "second-agent").await;
    assert_eq!(loaded.len(), 1, "{loaded:?}");
    assert_eq!(loaded[0]["payload"]["source"], "api");
    assert_eq!(loaded[0]["payload"]["family"], "agent-plugin");
    assert_eq!(
        loaded[0]["payload"]["script_digest"],
        format!("sha256:{}", sha256_hex(second.as_bytes()))
    );
    let r = repo(
        &reg,
        "second",
        "public",
        json!({ "format": "second-agent" }),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let r = upload_agent(
        &reg,
        "second",
        "data-tools",
        "1.0.0",
        agent_plugin("data-tools", "1.0.0"),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    catalog(&reg, "second", |c| c["agents"][0]["name"] == "data-tools").await;
    // A new script of the format re-renders the repositories naming it.
    let second2 = second.replace("An example", "A second example");
    let r = put_type(
        &reg,
        "second-agent",
        &second2.replace(
            "description[:MAX_DESCRIPTION]",
            "(\"v2: \" + description)[:MAX_DESCRIPTION]",
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(r.json()["rerender_repositories"], 1, "{}", r.json());
    let last = loads_of(&reg, "second-agent").await.pop().unwrap();
    assert_eq!(last["payload"]["repositories"], 1, "{last}");
    let meta = reg.get("/api/v1/meta").await.json();
    let listed: Vec<&Value> = meta["repo_types"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["family"] == "agent-plugin")
        .collect();
    assert_eq!(listed.len(), 2, "{meta}");
    // An unknown format lists the formats in force.
    let r = repo(&reg, "nope", "public", json!({ "format": "nope" })).await;
    invalid(&r, "config.format");
    let problem = r.json()["detail"]["problem"].as_str().unwrap().to_owned();
    for f in ["claude-code", "example-agent", "second-agent"] {
        assert!(problem.contains(f), "{problem}");
    }

    // Family rules at load.
    for (name, text, says) in [
        (
            "bad-family",
            renamed(&fixture(), "bad-family")
                .replace("family = \"agent-plugin\"", "family = \"pypi\""),
            "names no family",
        ),
        (
            "claude-code",
            renamed(&fixture(), "claude-code"),
            "built-in format",
        ),
        (
            "second-agent",
            renamed(&fixture(), "second-agent").replace("    family = \"agent-plugin\",\n", ""),
            "keeps the family",
        ),
    ] {
        let r = put_type(&reg, name, &text).await;
        invalid(&r, "script");
        assert!(
            r.json()["detail"]["problem"]
                .as_str()
                .unwrap()
                .contains(says),
            "{name}: {}",
            r.json()
        );
    }

    // Crit 2: a syntax error, through the API and at a start.
    let broken = renamed(&fixture(), "broken-agent")
        .replace("def validate(upload):", "def validate(upload)");
    let r = put_type(&reg, "broken-agent", &broken).await;
    invalid(&r, "script");
    // The script's own error, where it is (code review 10.3 V4).
    let problem = r.json()["detail"]["problem"].as_str().unwrap().to_owned();
    assert!(problem.contains("Parse error"), "{problem}");
    assert!(problem.contains("broken-agent.star:43:"), "{problem}");
    assert!(
        r.json()["detail"]["problem"]
            .as_str()
            .unwrap()
            .contains("validate"),
        "{}",
        r.json()
    );
    assert!(loads_of(&reg, "broken-agent").await.is_empty());
    // A host limit in validate: the upload refused, nothing published.
    let r = put_type(&reg, "slow-agent", SLOW).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let r = repo(&reg, "slow", "public", json!({ "format": "slow-agent" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let r = upload_agent(&reg, "slow", "data-tools", "1.0.0", vec![b'x'; 64]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
    assert_eq!(r.json()["code"], "artifact.invalid", "{}", r.json());
    assert_eq!(
        r.json()["detail"]["type_code"],
        "ext.limit_exceeded",
        "{}",
        r.json()
    );
    // Recorded as a rejected decision, never published (code review
    // 10.3 V5: there is one).
    let files = reg.files("slow", "data-tools").await;
    assert!(!files.is_empty(), "the refusal is recorded");
    assert!(files.iter().all(|d| d["state"] == "rejected"), "{files:?}");
    // Code review 10.3 V6: after every load above, the claude-code
    // catalog is still the same bytes.
    reg.settle().await;
    let end = reg.admin_get(path).await;
    assert_eq!(end.header("etag"), Some(etag.as_str()));
    assert_eq!(end.body, before.body);
    // Code review 10.3 E4: started without the format, its repository's
    // other settings still change (the saved format is kept).
    let reg = reg.restart(&plain).await;
    let cur = reg
        .admin_get("/api/v1/orgs/default/repos/agents")
        .await
        .json();
    let r = reg
        .send_patch(
            "/api/v1/orgs/default/repos/agents",
            json!({ "revision": cur["revision"], "config": { "allow_unscanned": true } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(
        r.json()["config"]["format"],
        "example-agent",
        "{}",
        r.json()
    );
    // Another format is still refused.
    let r = reg
        .send_patch(
            "/api/v1/orgs/default/repos/agents",
            json!({ "revision": r.json()["revision"], "config": { "allow_unscanned": true, "format": "claude-code" } }),
        )
        .await;
    invalid(&r, "config.format");
    // At a start, the configuration's script with a syntax error stops it.
    std::fs::write(&script, fixture().replace("def facts(a):", "def facts(a)")).unwrap();
    let (code, message) = reg.restart_refused(&with).await;
    assert_eq!(code, "config.invalid", "{message}");
    assert!(message.contains("Parse error"), "{message}");
    assert!(message.contains("example-agent.star:77:"), "{message}");
    assert!(
        message.contains("extensions.repo_types.example-agent"),
        "{message}"
    );
}

/// F283: a new package with no room is refused before staging; an
/// assembly past the bound is made of the current parts that fit (code
/// review 10.3 F1: a yank is always written, a grown entry that does not
/// fit is not listed), and each change of what is left out is recorded
/// as `index.aggregate_oversize` (F392).
async fn aggregates_are_bounded(b: Backend, meters: &Meters) {
    let dir = tempfile::tempdir().unwrap();
    let plain = config_text_timed(b, dir.path(), "", FAST).await;
    let reg = common::start_text(b, dir, &plain).await;
    let r = put_type(&reg, "tight-agent", TIGHT).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let r = repo(&reg, "tight", "public", json!({ "format": "tight-agent" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let listed = |c: &Value, name: &str| {
        c["agents"]
            .as_array()
            .and_then(|a| a.iter().find(|p| p["name"] == name))
            .and_then(|p| p["versions"].as_array())
            .map(Vec::len)
    };
    let r = upload_agent(&reg, "tight", "a", "1.0.0", b"1.0.0".to_vec()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let first_a = r.json()["decision_id"].as_str().unwrap().to_owned();
    catalog(&reg, "tight", |c| listed(c, "a") == Some(1)).await;
    // ~1 100 bytes live: room for one more package.
    let r = upload_agent(&reg, "tight", "b", "1.0.0", b"b".to_vec()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let b_id = r.json()["decision_id"].as_str().unwrap().to_owned();
    reg.wait_state(&b_id, "published").await;
    catalog(&reg, "tight", |c| listed(c, "b") == Some(1)).await;
    let r = upload_agent(&reg, "tight", "a", "1.1.0", b"1.1.0".to_vec()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    catalog(&reg, "tight", |c| listed(c, "a") == Some(2)).await;
    // ~3 300 bytes live: a new package's 4 KiB reserve passes 6 000.
    let r = upload_agent(&reg, "tight", "c", "1.0.0", b"c".to_vec()).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.json());
    assert_eq!(r.json()["code"], "request.too_large", "{}", r.json());
    assert_eq!(r.json()["detail"]["limit"], 6000, "{}", r.json());
    assert!(reg.files("tight", "c").await.is_empty(), "nothing staged");
    // The listed package takes more versions until the catalog would
    // pass 6 000 bytes.
    let oversize = |m: &Meters| {
        m.count(
            openseat_telemetry::names::AGGREGATE_OVERSIZE,
            // Labelled by the format (code review 10.3 I10).
            &[("repo_type", "tight-agent")],
        )
    };
    let counted = oversize(meters);
    let mut a_ids = vec![first_a];
    for (i, v) in ["1.2.0", "1.3.0"].into_iter().enumerate() {
        let r = upload_agent(&reg, "tight", "a", v, v.as_bytes().to_vec()).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        a_ids.push(r.json()["decision_id"].as_str().unwrap().to_owned());
        catalog(&reg, "tight", |c| listed(c, "a") == Some(i + 3)).await;
    }
    let five = reg.admin_get("/default/tight/catalog.json").await;
    assert!(five.body.len() <= 6000, "{}", five.body.len());
    let unlisted = || async { events_of(&reg, "index.aggregate_oversize").await };
    assert!(unlisted().await.is_empty(), "within the bound: no event");
    // Code review 10.3 F1: `a` grows past what fits beside `b` (which
    // did not grow and stays): `a` is not listed, never with its
    // previous bytes (which could list a version since removed).
    let r = upload_agent(&reg, "tight", "a", "1.4.0", b"1.4.0".to_vec()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let c = catalog(&reg, "tight", |c| listed(c, "a").is_none()).await;
    assert_eq!(listed(&c, "b"), Some(1), "{c}");
    until("the oversize assembly counted", || async {
        (oversize(meters) > counted).then_some(())
    })
    .await;
    // Code review 10.3 F392: recorded once, naming the package.
    let e = until("the oversize event", || async {
        let all = unlisted().await;
        (!all.is_empty()).then_some(all)
    })
    .await;
    assert_eq!(e.len(), 1, "{e:?}");
    let p = &e[0]["payload"];
    assert_eq!(p["document"], "catalog.json", "{p}");
    assert_eq!(p["limit"], 6000, "{p}");
    assert!(p["bytes"].as_u64().unwrap() > 6000, "{p}");
    assert_eq!(p["not_listed"], json!(["a"]), "{p}");
    assert_eq!(p["not_listed_count"], 1, "{p}");
    assert_eq!(e[0]["subject"]["kind"], "repository", "{}", e[0]);
    // Another render with the same set records nothing more.
    let r = upload_agent(&reg, "tight", "a", "1.5.0", b"1.5.0".to_vec()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
        .await;
    reg.settle().await;
    let still = reg.admin_get("/default/tight/catalog.json").await;
    assert!(still.body.len() <= 6000, "{}", still.body.len());
    assert_eq!(listed(&still.json(), "a"), None);
    assert_eq!(unlisted().await.len(), 1, "the same set: no event");
    // A yank of `b` is written (its entry shrinks); `a`'s six versions
    // still do not fit.
    let r = reg.transition(&b_id, "yank").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let c = catalog(&reg, "tight", |c| listed(c, "b") == Some(0)).await;
    assert_eq!(listed(&c, "a"), None, "{c}");
    assert_eq!(unlisted().await.len(), 1, "the same set: no event");
    // A yank of `a` 1.0.0: its five versions fit, and it is listed again
    // with its current part; the set is empty, recorded once.
    let r = reg.transition(&a_ids[0], "yank").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let c = catalog(&reg, "tight", |c| listed(c, "a") == Some(5)).await;
    let versions: Vec<&str> = c["agents"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["name"] == "a")
        .flat_map(|p| p["versions"].as_array().unwrap())
        .map(|v| v["version"].as_str().unwrap())
        .collect();
    assert_eq!(versions, ["1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0"]);
    let e = until("the event of the empty set", || async {
        let all = unlisted().await;
        (all.len() == 2).then_some(all)
    })
    .await;
    assert_eq!(e[1]["payload"]["not_listed"], json!([]), "{}", e[1]);
    assert_eq!(e[1]["payload"]["not_listed_count"], 0, "{}", e[1]);
    let served = reg.admin_get("/default/tight/catalog.json").await;
    assert!(served.body.len() <= 6000, "{}", served.body.len());
    reg.stop().await;
}

/// Code review 10.3 F1: a dated view whose assembly would pass its bound
/// is not stored, so it answers not found, never an older document; the
/// live view of the same moment serves the document of what fits.
async fn a_dated_view_past_its_bound_is_missing(b: Backend) {
    const DAY: &str = "2030-03-10";
    const HOUR: i64 = 3_600_000;
    let midnight = registry_types::time::parse_utc_date(DAY).unwrap();
    let clock = std::sync::Arc::new(registry_types::time::OffsetClock::at(midnight + 22 * HOUR));
    let dir = tempfile::tempdir().unwrap();
    let plain = config_text_timed(b, dir.path(), "", FAST).await;
    let reg = common::start_text_clocked(
        b,
        dir,
        &plain,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    let r = put_type(&reg, "tight-agent", TIGHT).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let r = repo(&reg, "tight", "public", json!({ "format": "tight-agent" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let names = |c: &Value| -> Vec<String> {
        c["agents"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|p| p["name"].as_str().unwrap().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    for (p, v) in [
        ("a", "1.0.0"),
        ("b", "1.0.0"),
        ("a", "1.1.0"),
        ("a", "1.2.0"),
        ("a", "1.3.0"),
    ] {
        let r = upload_agent(&reg, "tight", p, v, v.as_bytes().to_vec()).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.wait_state(r.json()["decision_id"].as_str().unwrap(), "published")
            .await;
    }
    catalog(&reg, "tight", |c| names(c) == ["a", "b"]).await;
    let r = upload_agent(&reg, "tight", "a", "1.4.0", b"1.4.0".to_vec()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    catalog(&reg, "tight", |c| names(c) == ["b"]).await;
    clock.set(midnight + 25 * HOUR);
    reg.wait_closed(DAY).await;
    reg.settle().await;
    let r = reg
        .admin_get(&format!("/default/tight@{DAY}/catalog.json"))
        .await;
    assert_eq!(
        r.status,
        StatusCode::NOT_FOUND,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    let live = reg.admin_get("/default/tight/catalog.json").await;
    assert_eq!(live.status, StatusCode::OK);
    assert_eq!(names(&live.json()), ["b"]);
    reg.stop().await;
}

/// Code review 10.3 B4: a format's repository reports the scanners its
/// format's media types require, and takes a parameter its format
/// declares since it was created, not its family type's.
async fn a_format_repository_is_checked_by_its_format(b: Backend) {
    let dir = tempfile::tempdir().unwrap();
    let scanners = r#"
[scanners.stub]
required = true
media_types = ["application/vnd.openseat.tight-agent.plugin"]
embedded = true
egress = "none"
"#;
    let plain = config_text_timed(b, dir.path(), scanners, FAST).await;
    let reg = common::start_text(b, dir, &plain).await;
    let r = put_type(&reg, "tight-agent", TIGHT).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let r = repo(&reg, "tight", "public", json!({ "format": "tight-agent" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let p = reg
        .admin_get("/api/v1/orgs/default/repos/tight/policy")
        .await
        .json();
    assert_eq!(p["required_adapters"], json!(["stub"]), "{p}");
    // The format gains a parameter: set once on an update.
    let with_param = TIGHT.replace(
        "    purl_type = \"generic\",\n",
        "    purl_type = \"generic\",\n    params = [{\"name\": \"release\", \"form\": \"minor_version\"}],\n",
    );
    assert_ne!(with_param, TIGHT);
    let r = put_type(&reg, "tight-agent", &with_param).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let cur = reg
        .admin_get("/api/v1/orgs/default/repos/tight")
        .await
        .json();
    let r = reg
        .send_patch(
            "/api/v1/orgs/default/repos/tight",
            json!({ "revision": cur["revision"],
                    "config": { "allow_unscanned": true, "params": { "release": "3.22" } } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    reg.stop().await;
}

/// F284: an admin-API script of a bundled type is undone by DELETE.
async fn a_bundled_script_is_restored(b: Backend) {
    let dir = tempfile::tempdir().unwrap();
    let plain = config_text_timed(b, dir.path(), "", FAST).await;
    let reg = common::start_text(b, dir, &plain).await;
    let r = repo(&reg, "plugins", "public", json!({})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    publish_claude(&reg, "plugins", "data-tools", "1.0.0").await;
    let says = |who: &'static str| {
        move |m: &Value| {
            m["metadata"]["description"]
                .as_str()
                .is_some_and(|d| d.contains(who))
        }
    };
    let path = "/default/plugins/.claude-plugin/marketplace.json";
    // No override yet: nothing to restore, nothing recorded.
    let before = loads_of(&reg, "agent-plugin").await;
    let r = delete_type(&reg, &reg.token, "agent-plugin").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(r.json()["restored"], false);
    assert_eq!(loads_of(&reg, "agent-plugin").await, before);
    // The admin API's script, then DELETE.
    let api = registry_eco_agent::AGENT_PLUGIN.text.replace(
        "vetted by OpenSeat Registry",
        "vetted through the admin API",
    );
    let r = put_type(&reg, "agent-plugin", &api).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let api_digest = r.json()["script_digest"].as_str().unwrap().to_owned();
    until("the API script's catalog", || async {
        says("the admin API")(&reg.admin_get(path).await.json()).then_some(())
    })
    .await;
    // Installation admins only (code review 10.3 V3: a reader is 403,
    // no token 401).
    let dev = reader(&reg, "default/plugins").await;
    let r = delete_type(&reg, &dev, "agent-plugin").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.json());
    let r = reg
        .send(
            reg.http
                .delete(format!("{}/api/v1/repo-types/agent-plugin", reg.base)),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.json());
    let r = delete_type(&reg, &reg.token, "agent-plugin").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let j = r.json();
    assert_eq!(j["restored"], true, "{j}");
    assert_eq!(j["previous_digest"], api_digest.as_str(), "{j}");
    assert_eq!(j["rerender_repositories"], 1, "{j}");
    let bundled = format!(
        "sha256:{}",
        sha256_hex(registry_eco_agent::AGENT_PLUGIN.text.as_bytes())
    );
    assert_eq!(j["script_digest"], bundled.as_str(), "{j}");
    let last = loads_of(&reg, "agent-plugin").await.pop().unwrap();
    assert_eq!(last["payload"]["source"], "bundled", "{last}");
    assert_eq!(
        last["payload"]["previous_digest"],
        api_digest.as_str(),
        "{last}"
    );
    assert_eq!(
        last["principal"]["kind"], "bootstrap_admin",
        "the principal is recorded: {last}"
    );
    until("the bundled script's catalog", || async {
        says("vetted by OpenSeat Registry")(&reg.admin_get(path).await.json()).then_some(())
    })
    .await;
    // It stays restored across a restart (the bundled record is last).
    let reg = reg.restart(&plain).await;
    let last2 = loads_of(&reg, "agent-plugin").await.pop().unwrap();
    assert_eq!(last2["seq"], last["seq"]);
    // A name not bundled.
    for name in ["pypi", "nope"] {
        let r = delete_type(&reg, &reg.token, name).await;
        invalid(&r, "name");
    }
    // Code review 10.3 V3: another process follows the bundled record a
    // DELETE wrote. Here: the API script again, then the record of the
    // restore above written as that other process wrote it.
    let r = put_type(&reg, "agent-plugin", &api).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    until("the API script's catalog again", || async {
        says("the admin API")(&reg.admin_get(path).await.json()).then_some(())
    })
    .await;
    {
        let state = reg.state();
        let mut payload = last["payload"].clone();
        payload["previous_digest"] = json!(api_digest);
        let mut ob = registry_store::Outbox::new();
        ob.event(registry_store::NewEvent::new(
            registry_types::event::REPO_TYPE_LOADED,
            &registry_types::Principal::system(),
            registry_types::event::subject::REPO_TYPE,
            "agent-plugin",
            payload,
        ));
        registry_store::LifecycleRepo::write_outbox(&state.store, ob, state.clock.now())
            .await
            .unwrap();
        state
            .extensions
            .follow(&state.repos, &state.store)
            .await
            .unwrap();
        assert_eq!(
            state
                .repos
                .types()
                .get("agent-plugin")
                .unwrap()
                .script_digest(),
            Some(bundled.as_str()),
            "the bundled script serves here too"
        );
    }
    // Code review 10.3 V3: a bundled type the configuration replaces is
    // the configuration's: 409.
    let scripts = tempfile::tempdir().unwrap();
    let script = scripts.path().join("agent-plugin.star");
    std::fs::write(&script, registry_eco_agent::AGENT_PLUGIN.text).unwrap();
    let with = format!(
        "{plain}\n[extensions.repo_types.agent-plugin]\nscript = \"{}\"\n",
        script.display()
    );
    let reg = reg.restart(&with).await;
    let r = delete_type(&reg, &reg.token, "agent-plugin").await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
    assert_eq!(r.json()["code"], "conflict.revision", "{}", r.json());
    reg.stop().await;
}

/// `git` with this test's environment only: no proxy, no user config.
fn git(dir: &Path, args: &[&str], extra: &[(&str, &str)]) -> std::process::Output {
    let mut c = Command::new("git");
    c.args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    for (k, v) in extra {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn show(o: &std::process::Output) -> String {
    format!(
        "exit {:?}\nstdout: {}\nstderr: {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn has_git() -> bool {
    Command::new("git").arg("--version").output().is_ok()
}

/// Crit 3 on the server, with the real `git`.
async fn the_git_marketplace_is_generated_and_read_only(b: Backend) {
    if !has_git() {
        assert!(
            std::env::var_os("REGISTRY_TEST_REQUIRE_CLAUDE").is_none(),
            "git is needed"
        );
        eprintln!("git not installed: the git marketplace is not exercised");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let plain = config_text_timed(b, dir.path(), "", FAST).await;
    let reg = common::start_text(b, dir, &plain).await;
    let work = tempfile::tempdir().unwrap();
    let r = repo(
        &reg,
        "plugins",
        "public",
        json!({ "git_marketplace": true }),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    assert_eq!(
        r.json()["effective"]["git_marketplace"],
        true,
        "{}",
        r.json()
    );
    let sha = publish_claude(&reg, "plugins", "data-tools", "1.0.0").await;
    let url = format!("{}/default/plugins/marketplace.git", reg.base);
    let clone = work.path().join("clone");
    let o = git(work.path(), &["clone", "-q", &url, "clone"], &[]);
    assert!(o.status.success(), "{b:?} clone: {}", show(&o));
    let served = reg
        .admin_get("/default/plugins/.claude-plugin/marketplace.json")
        .await;
    let cloned = std::fs::read(clone.join(".claude-plugin/marketplace.json")).unwrap();
    assert_eq!(cloned, served.body, "the git view holds the served bytes");
    let m: Value = serde_json::from_slice(&cloned).unwrap();
    assert_eq!(m["plugins"][0]["source"]["sha256"], sha.as_str());
    let log = git(&clone, &["log", "--format=%an <%ae>|%s", "main"], &[]);
    let log = String::from_utf8_lossy(&log.stdout).into_owned();
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(
        log.starts_with("OpenSeat Registry <registry@openseat.invalid>|Catalog sha256:"),
        "{log}"
    );
    let o = git(&clone, &["fsck", "--strict"], &[]);
    assert!(o.status.success(), "{}", show(&o));
    // A shallow clone, as clients with --depth take.
    let o = git(
        work.path(),
        &["clone", "-q", "--depth", "1", &url, "shallow"],
        &[],
    );
    assert!(o.status.success(), "{b:?} shallow clone: {}", show(&o));
    // A push is refused.
    std::fs::write(clone.join("x"), "x").unwrap();
    let id = [
        ("GIT_AUTHOR_NAME", "a"),
        ("GIT_AUTHOR_EMAIL", "a@b"),
        ("GIT_COMMITTER_NAME", "a"),
        ("GIT_COMMITTER_EMAIL", "a@b"),
    ];
    assert!(git(&clone, &["add", "x"], &[]).status.success());
    assert!(git(&clone, &["commit", "-qm", "x"], &id).status.success());
    let o = git(&clone, &["push", "-q", "origin", "HEAD:main"], &[]);
    assert!(!o.status.success(), "{b:?} a push was taken: {}", show(&o));
    assert!(show(&o).contains("403"), "{}", show(&o));
    let r = reg
        .send(
            reg.http
                .post(format!("{url}/git-receive-pack"))
                .bearer_auth(&reg.token)
                .body(Vec::<u8>::new()),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = reg
        .admin_get("/default/plugins/marketplace.git/info/refs?service=git-receive-pack")
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // A new version is the next commit.
    let sha2 = publish_claude(&reg, "plugins", "json-tools", "1.0.0").await;
    let o = git(&clone, &["fetch", "-q", "origin"], &[]);
    assert!(o.status.success(), "{b:?} fetch: {}", show(&o));
    let o = git(
        &clone,
        &["show", "origin/main:.claude-plugin/marketplace.json"],
        &[],
    );
    let m: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(
        m["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["source"]["sha256"] == sha2.as_str()),
        "{m}"
    );
    // The same catalog is the same commit on every read (and process).
    let refs = "/default/plugins/marketplace.git/info/refs?service=git-upload-pack";
    let a = reg.get(refs).await;
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(
        a.header("content-type"),
        Some("application/x-git-upload-pack-advertisement")
    );
    assert_eq!(reg.get(refs).await.body, a.body);
    // Code review 10.3 I2: a catalog published between a client's
    // `info/refs` and its upload-pack request; the commit it was shown is
    // the one it gets.
    let shown = advertised(&a.body);
    let sha3 = publish_claude(&reg, "plugins", "yaml-tools", "1.0.0").await;
    let now = reg.get(refs).await;
    assert_ne!(advertised(&now.body), shown);
    let mut want = registry_repo::git::pkt(format!("want {shown}\n").as_bytes());
    want.extend_from_slice(registry_repo::git::FLUSH);
    want.extend_from_slice(&registry_repo::git::pkt(b"done\n"));
    let r = reg
        .send(
            reg.http
                .post(format!("{url}/git-upload-pack"))
                .header("content-type", "application/x-git-upload-pack-request")
                .body(want),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    assert!(
        r.body.starts_with(b"0008NAK\nPACK"),
        "{:?}",
        &r.body[..12.min(r.body.len())]
    );
    // Code review 10.3 V2: a fetch of a clone with many commits of its
    // own negotiates over several requests, gzipped (git compresses a
    // request over 1 KiB).
    for i in 0..80 {
        std::fs::write(clone.join("x"), format!("{i}")).unwrap();
        assert!(
            git(&clone, &["commit", "-qam", &format!("{i}")], &id)
                .status
                .success()
        );
    }
    let trace = work.path().join("trace");
    let o = git(
        &clone,
        &["fetch", "-q", "origin"],
        &[
            ("GIT_TRACE_CURL", trace.to_str().unwrap()),
            ("GIT_TRACE_CURL_NO_DATA", "1"),
        ],
    );
    assert!(o.status.success(), "{b:?} fetch with haves: {}", show(&o));
    let traced = std::fs::read_to_string(&trace).unwrap();
    assert!(
        traced
            .matches("POST /default/plugins/marketplace.git/git-upload-pack")
            .count()
            > 1,
        "several rounds: {traced}"
    );
    assert!(traced.contains("Content-Encoding: gzip"), "{traced}");
    let o = git(
        &clone,
        &["show", "origin/main:.claude-plugin/marketplace.json"],
        &[],
    );
    assert!(
        String::from_utf8_lossy(&o.stdout).contains(&sha3),
        "{}",
        show(&o)
    );
    // A malformed upload-pack request.
    let r = reg
        .send(
            reg.http
                .post(format!("{url}/git-upload-pack"))
                .body(b"zzzz".to_vec()),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Code review 10.3 F393: a valid request wanting a commit no process
    // keeps (a client shown another node's commit, or one advertised too
    // long ago) is git's own `ERR … not our ref`, which git prints as a
    // remote error, not "RPC failed".
    let fake = "1".repeat(40);
    let mut want = registry_repo::git::pkt(format!("want {fake}\n").as_bytes());
    want.extend_from_slice(registry_repo::git::FLUSH);
    want.extend_from_slice(&registry_repo::git::pkt(b"done\n"));
    let r = reg
        .send(
            reg.http
                .post(format!("{url}/git-upload-pack"))
                .header("content-type", "application/x-git-upload-pack-request")
                .body(want),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.header("content-type"),
        Some("application/x-git-upload-pack-result")
    );
    assert_eq!(r.body, registry_repo::git::not_our_ref(&fake));
    let front = rewriting_front(reg.base.clone(), fake.clone()).await;
    let o = git(
        work.path(),
        &[
            "clone",
            "-q",
            &format!("{front}/default/plugins/marketplace.git"),
            "not-ours",
        ],
        &[],
    );
    assert!(!o.status.success(), "{}", show(&o));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains(&format!("not our ref {fake}")), "{}", show(&o));
    assert!(!err.contains("RPC failed"), "{}", show(&o));
    // Before its first publication the catalog is the empty one (its
    // frame), and the git view holds it.
    let r = repo(&reg, "empty", "public", json!({ "git_marketplace": true })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let doc = until("the empty catalog", || async {
        let d = reg
            .get("/default/empty/.claude-plugin/marketplace.json")
            .await;
        (d.status == StatusCode::OK).then_some(d)
    })
    .await;
    let m: Value = serde_json::from_slice(&doc.body).unwrap();
    assert_eq!(m["plugins"], json!([]), "{m}");
    let o = git(
        work.path(),
        &[
            "clone",
            "-q",
            &format!("{}/default/empty/marketplace.git", reg.base),
            "empty",
        ],
        &[],
    );
    assert!(
        o.status.success(),
        "{b:?} clone of the empty catalog: {}",
        show(&o)
    );
    assert_eq!(
        std::fs::read(work.path().join("empty/.claude-plugin/marketplace.json")).unwrap(),
        doc.body
    );
    // A type without a git view takes no switch.
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": "skills", "kind": "hosted", "repo_type": "agent-skills",
                    "config": { "allow_unscanned": true, "git_marketplace": true } }),
        )
        .await;
    invalid(&r, "config.git_marketplace");

    // Switch off: as an unknown path.
    let unknown = reg
        .get("/default/plugins/nowhere.git/info/refs?service=git-upload-pack")
        .await;
    let r = repo(&reg, "plain", "public", json!({})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    publish_claude(&reg, "plain", "data-tools", "1.0.0").await;
    let off = reg
        .get("/default/plain/marketplace.git/info/refs?service=git-upload-pack")
        .await;
    assert_eq!(off.status, unknown.status);
    assert_eq!(off.status, StatusCode::NOT_FOUND);
    assert_eq!(off.body, unknown.body);
    // Code review 10.3 V8: a type without git routes answers its git
    // paths as unknown ones.
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": "skills", "kind": "hosted", "repo_type": "agent-skills",
                    "config": { "allow_unscanned": true } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let skills_unknown = reg
        .get("/default/skills/nowhere.git/info/refs?service=git-upload-pack")
        .await;
    let skills_git = reg
        .get("/default/skills/marketplace.git/info/refs?service=git-upload-pack")
        .await;
    assert_eq!(skills_git.status, StatusCode::NOT_FOUND);
    assert_eq!(skills_git.status, skills_unknown.status);
    assert_eq!(skills_git.body, skills_unknown.body);
    // Code review 10.3 E5: a type that no longer serves a git view keeps
    // a saved switch through an update; switching one on stays refused.
    let gitless: String = registry_eco_agent::AGENT_PLUGIN
        .text
        .lines()
        .filter(|l| !l.contains("\"kind\": \"git\""))
        .map(|l| format!("{l}\n"))
        .collect();
    let r = put_type(&reg, "agent-plugin", &gitless).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let cur = reg
        .admin_get("/api/v1/orgs/default/repos/plugins")
        .await
        .json();
    let r = reg
        .send_patch(
            "/api/v1/orgs/default/repos/plugins",
            json!({ "revision": cur["revision"], "config": { "allow_unscanned": true, "git_marketplace": true } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let cur = reg
        .admin_get("/api/v1/orgs/default/repos/plain")
        .await
        .json();
    let r = reg
        .send_patch(
            "/api/v1/orgs/default/repos/plain",
            json!({ "revision": cur["revision"], "config": { "allow_unscanned": true, "git_marketplace": true } }),
        )
        .await;
    invalid(&r, "config.git_marketplace");
    let r = delete_type(&reg, &reg.token, "agent-plugin").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    assert_eq!(r.json()["restored"], true, "{}", r.json());
    // Turned off on an update, the cloned URL goes too.
    let cur = reg
        .admin_get("/api/v1/orgs/default/repos/plugins")
        .await
        .json();
    let r = reg
        .send_patch(
            "/api/v1/orgs/default/repos/plugins",
            json!({ "revision": cur["revision"], "config": { "allow_unscanned": true, "format": "claude-code", "git_marketplace": false } }),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.json());
    let gone = reg
        .get("/default/plugins/marketplace.git/info/refs?service=git-upload-pack")
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.body, unknown.body);

    // Private: the uniform 401 without a token; a read token as git's
    // Basic password, or as a bearer header, clones.
    let r = repo(
        &reg,
        "secret",
        "private",
        json!({ "git_marketplace": true }),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    publish_claude(&reg, "secret", "data-tools", "1.0.0").await;
    let anon = reg
        .get("/default/secret/marketplace.git/info/refs?service=git-upload-pack")
        .await;
    let nowhere = reg
        .get("/default/nowhere/marketplace.git/info/refs?service=git-upload-pack")
        .await;
    assert_eq!(anon.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anon.body, nowhere.body);
    // Code review 10.3 V8: with the switch off too.
    let r = repo(&reg, "secret-off", "private", json!({})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let off = reg
        .get("/default/secret-off/marketplace.git/info/refs?service=git-upload-pack")
        .await;
    assert_eq!(off.status, StatusCode::UNAUTHORIZED);
    assert_eq!(off.body, nowhere.body);
    assert!(anon.header("www-authenticate").unwrap().contains("Basic"));
    let secret_url = format!("{}/default/secret/marketplace.git", reg.base);
    let o = git(work.path(), &["clone", "-q", &secret_url, "anon"], &[]);
    assert!(
        !o.status.success(),
        "{b:?} cloned without a token: {}",
        show(&o)
    );
    let token = reader(&reg, "default/secret").await;
    let with_basic = secret_url.replacen("://", &format!("://x:{token}@"), 1);
    let o = git(work.path(), &["clone", "-q", &with_basic, "basic"], &[]);
    assert!(o.status.success(), "{b:?} clone with Basic: {}", show(&o));
    let header = format!("Authorization: Bearer {token}");
    let o = git(
        work.path(),
        &["clone", "-q", &secret_url, "bearer"],
        &[
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "http.extraHeader"),
            ("GIT_CONFIG_VALUE_0", &header),
        ],
    );
    assert!(
        o.status.success(),
        "{b:?} clone with a bearer header: {}",
        show(&o)
    );
    reg.stop().await;
}

/// The commit an upload-pack advertisement names (its `HEAD` line).
/// A front for the registry at `base` that forwards every request and
/// shows `fake` in place of the commit an upload-pack advertisement names
/// (as a client routed to another node, or one that waited too long,
/// would want a commit no process keeps); its base URL.
async fn rewriting_front(base: String, fake: String) -> String {
    let http = reqwest::Client::new();
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let (http, base, fake) = (http.clone(), base.clone(), fake.clone());
        async move {
            let path = req
                .uri()
                .path_and_query()
                .map(|p| p.as_str().to_owned())
                .unwrap_or_default();
            let method = req.method().clone();
            let mut out = http.request(method, format!("{base}{path}"));
            for (k, v) in req.headers() {
                if k != axum::http::header::HOST {
                    out = out.header(k, v);
                }
            }
            let body = axum::body::to_bytes(req.into_body(), 1 << 24)
                .await
                .unwrap();
            let resp = out.body(body).send().await.unwrap();
            let status = resp.status().as_u16();
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_owned();
            let mut bytes = resp.bytes().await.unwrap().to_vec();
            if path.contains("/info/refs") && status == 200 {
                let shown = advertised(&bytes);
                bytes = String::from_utf8(bytes)
                    .unwrap()
                    .replace(&shown, &fake)
                    .into_bytes();
            }
            axum::http::Response::builder()
                .status(status)
                .header("content-type", content_type)
                .body(axum::body::Body::from(bytes))
                .unwrap()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn advertised(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let head = text.split_once("0000").unwrap().1;
    head[4..44].to_owned()
}

/// A developer bound to `reader` on `repo` and a read token of theirs.
async fn reader(reg: &Reg, repo: &str) -> String {
    let u = reg
        .post("/api/v1/users", json!({ "login": "reader" }))
        .await;
    assert_eq!(u.status, StatusCode::CREATED, "{}", u.json());
    let id = u.json()["id"].as_str().unwrap().to_owned();
    let b = reg
        .post(
            &format!("/api/v1/users/{id}/roles"),
            json!({ "role": "reader", "resource": repo }),
        )
        .await;
    assert!(b.status.is_success(), "{}", b.json());
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": "reader", "owner": id,
                    "grants": [{ "action": "read", "resource": repo }] }),
        )
        .await;
    assert!(t.status.is_success(), "{}", t.json());
    t.json()["token"].as_str().unwrap().to_owned()
}

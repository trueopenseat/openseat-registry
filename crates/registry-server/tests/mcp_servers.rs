//! E10 story 10.2 (R3, R5, R6, R9): the bundled `mcp` repository type and
//! the host's MCP Registry v0.1 read API, end to end on SQLite and (with
//! `REGISTRY_TEST_POSTGRES_URL`) Postgres:
//!
//! - crit 3: with three published servers, one with two versions, an
//!   MCP-Registry client lists `/{org}/{repo}/v0.1/servers` with
//!   `limit = 2`, follows `metadata.nextCursor`, and reads a server's
//!   versions and `latest`; every answer validates against the official
//!   registry's OpenAPI document (`conformance/client/mcp/openapi.json`,
//!   fetched from registry.modelcontextprotocol.io on 2026-12-22:
//!   `ServerListResponse`, `ServerResponse`, `ErrorModel`), on a public
//!   and on a private repository (a reader's token; the uniform `401`
//!   without it); an invalid `server.json` is refused naming the field;
//!   and the registry never fetches a package, remote, icon or site a
//!   `server.json` names (every such URL points at a listener that counts
//!   connections, and it counts none; and the registry's one outbound
//!   client, whose URL guard refuses that loopback listener before it
//!   connects, counts no attempt either: `registry.upstream.attempts`
//!   stays put across uploads, scans, renders and API reads, and moves
//!   for a proxy repository's fetch, code review 10.2 F298);
//! - a yank is a status change `updated_since` finds (code review 10.2
//!   F296: `statusChangedAt` and `updatedAt` are the yank's time);
//! - a package render that fails every attempt is a `job.dead` event
//!   naming the repository and the package, counted by
//!   `registry.jobs.dead` (code review 10.2 F295);
//! - crit 4: a second upload of a published version with other bytes is
//!   `artifact.version_exists`;
//! - the fixtures' `server.json` files validate against the official
//!   schema (`conformance/client/mcp/server.schema.2025-10-17.json`), and
//!   serving the API runs no Starlark.
//!
//! The client is this test, written to the pinned OpenAPI document: no
//! MCP-Registry client is published that the conformance could pin (the
//! official `mcp-publisher` only publishes). SkillSpector's verdicts are
//! recorded through the lifecycle as its adapter posts them (the adapter
//! scans a server.json itself in registry-adapter-skillspector's tests).

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, Reg, Resp, backends, config_text_timed, start_text_clocked};
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use registry_lifecycle::NewVerdict;
use registry_types::time::OffsetClock;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const STATIC: &str = "skillspector-static";
const SCHEMA: &str = "https://static.modelcontextprotocol.io/schemas/2025-10-17/server.schema.json";

/// SkillSpector's static stage, required for MCP server metadata.
const SCANNERS: &str = r#"
[scanners.skillspector-static]
required = true
media_types = ["application/vnd.openseat.mcp.server+json"]
egress = "none"
"#;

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

fn pinned(file: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/client/mcp")
        .join(file);
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

/// Validators of the official OpenAPI document's schema `name` (its
/// `#/components/schemas/...` references resolve in the document);
/// `format` is asserted (code review 10.2 V4: the 2020-12 default only
/// annotates it, so a malformed `date-time` would pass).
fn openapi(name: &str) -> jsonschema::Validator {
    let doc = pinned("openapi.json");
    let schema = json!({
        "$ref": format!("#/components/schemas/{name}"),
        "components": doc["components"],
    });
    validator(&schema)
}

fn validator(schema: &Value) -> jsonschema::Validator {
    jsonschema::options()
        .should_validate_formats(true)
        .build(schema)
        .unwrap()
}

fn valid(v: &jsonschema::Validator, what: &str, value: &Value) {
    let errors: Vec<String> = v.iter_errors(value).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{what}: {errors:?}\n{value:#}");
}

/// A listener counting the connections made to it: every URL a
/// server.json names points here.
async fn trap() -> (String, Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = hits.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(s);
        }
    });
    (base, hits)
}

/// A server.json naming every kind of URL the schema has, all at `trap`.
fn server_json(name: &str, version: &str, description: &str, trap: &str) -> Value {
    json!({
        "$schema": SCHEMA,
        "name": name,
        "description": description,
        "version": version,
        "title": "Weather",
        "websiteUrl": format!("{trap}/site"),
        "repository": {"url": format!("{trap}/repo"), "source": "github"},
        "packages": [
            {"registryType": "npm", "registryBaseUrl": trap, "identifier": "@acme/weather-mcp",
             "version": version, "transport": {"type": "stdio"},
             "environmentVariables": [{"name": "WEATHER_KEY", "isSecret": true}]},
            {"registryType": "pypi", "registryBaseUrl": trap, "identifier": "weather-mcp",
             "version": version, "transport": {"type": "stdio"}},
            {"registryType": "oci", "registryBaseUrl": trap, "identifier": "acme/weather-mcp",
             "version": version, "transport": {"type": "streamable-http", "url": format!("{trap}/mcp")}},
        ],
        "remotes": [{"type": "streamable-http", "url": format!("{trap}/remote")}],
    })
}

async fn start(b: Backend) -> Reg {
    let dir = tempfile::tempdir().unwrap();
    let text = config_text_timed(b, dir.path(), SCANNERS, FAST).await;
    let clock = Arc::new(OffsetClock::at(registry_types::time::now_ms()));
    start_text_clocked(b, dir, &text, registry_server::app::type_registry(), clock).await
}

async fn repo(reg: &Reg, name: &str, visibility: &str) {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "hosted", "repo_type": "mcp", "visibility": visibility }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

async fn upload(reg: &Reg, repo: &str, name: &str, version: &str, body: Vec<u8>) -> Resp {
    reg.send(
        reg.http
            .put(format!(
                "{}/default/{repo}/servers/{name}/{version}/server.json",
                reg.base
            ))
            .bearer_auth(&reg.token)
            .body(body),
    )
    .await
}

/// Polls `f` every 50 ms for at most 30 s; fails naming `what`.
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

async fn record(reg: &Reg, digest: &str) {
    reg.state()
        .lifecycle()
        .record_verdict(
            None,
            NewVerdict {
                digest: digest.parse().unwrap(),
                adapter: STATIC.into(),
                adapter_version: "0.1.0".into(),
                db_epoch: "skillspector:2.13.7".into(),
                status: "completed".into(),
                verdict: "clean".into(),
                envelope: json!({ "findings": [] }),
            },
        )
        .await
        .unwrap();
}

/// The registry's metrics, exported to memory: installed once, before
/// the registries of this binary start (their instruments are made from
/// the global provider then).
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

    /// The sum of counter `name` so far over the points whose attributes
    /// hold every `(key, value)` of `with`.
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
                        // Cumulative: the last export holds the total.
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

    fn upstream_attempts(&self) -> u64 {
        self.count(openseat_telemetry::names::UPSTREAM_ATTEMPTS, &[])
    }
}

/// Uploads and publishes `name` `version` (a clean verdict recorded); the
/// decision's id.
async fn publish(reg: &Reg, repo: &str, name: &str, version: &str, trap: &str) -> String {
    let body = server_json(name, version, "Weather forecasts for agents.", trap)
        .to_string()
        .into_bytes();
    let r = upload(reg, repo, name, version, body.clone()).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    record(reg, r.json()["digest"].as_str().unwrap()).await;
    until(&format!("{name} {version} published"), || async {
        (reg.decision(&id).await["state"] == "published").then_some(())
    })
    .await;
    id
}

/// A reader of `repo` and a token of theirs.
async fn reader(reg: &Reg, repo: &str) -> String {
    let u = reg.post("/api/v1/users", json!({ "login": "dev" })).await;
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
            json!({ "kind": "personal", "name": "dev", "owner": id,
                    "grants": [{ "action": "read", "resource": repo }] }),
        )
        .await;
    assert!(t.status.is_success(), "{}", t.json());
    t.json()["token"].as_str().unwrap().to_owned()
}

/// An MCP-Registry client of one repository, as the official API
/// describes it.
struct Client<'a> {
    reg: &'a Reg,
    base: String,
    token: Option<String>,
}

impl Client<'_> {
    async fn get(&self, path: &str) -> Resp {
        let mut rb = self.reg.http.get(format!("{}{path}", self.base));
        if let Some(t) = &self.token {
            rb = rb.bearer_auth(t);
        }
        self.reg.send(rb).await
    }

    /// The JSON body of a 200, checked against `schema`.
    async fn ok(&self, path: &str, schema: &jsonschema::Validator, what: &str) -> Value {
        let r = self.get(path).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{path}: {}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(r.header("content-type"), Some("application/json"), "{path}");
        let v = r.json();
        valid(schema, what, &v);
        v
    }

    /// A refusal: its status and the official `ErrorModel` body.
    async fn problem(&self, path: &str, status: StatusCode, errors: &jsonschema::Validator) {
        let r = self.get(path).await;
        assert_eq!(
            r.status,
            status,
            "{path}: {}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(
            r.header("content-type"),
            Some("application/problem+json"),
            "{path}"
        );
        valid(errors, "ErrorModel", &r.json());
        assert_eq!(r.json()["status"], status.as_u16(), "{path}");
    }
}

fn keys(page: &Value) -> Vec<String> {
    page["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            format!(
                "{}:{}",
                s["server"]["name"].as_str().unwrap(),
                s["server"]["version"].as_str().unwrap()
            )
        })
        .collect()
}

/// Crit 3's client scenario against `c`: pages of 2 by cursor, a
/// server's versions and `latest`, filters, and the refusals.
async fn mcp_client_reads(c: &Client<'_>) {
    let list = openapi("ServerListResponse");
    let one = openapi("ServerResponse");
    let errors = openapi("ErrorModel");
    let all = [
        "com.example/files:1.0.0",
        "dev.tools/ci:0.1.0",
        "io.github.acme/weather:1.0.0",
        "io.github.acme/weather:1.1.0",
    ];
    // Pages of two, following the cursor until it is gone.
    let mut seen = Vec::new();
    let mut path = "/v0.1/servers?limit=2".to_owned();
    let mut pages = 0;
    loop {
        let page = c.ok(&path, &list, "ServerListResponse").await;
        pages += 1;
        assert!(pages <= 3, "the cursor never ends: {page}");
        assert!(page["metadata"]["count"].as_u64().unwrap() <= 2, "{page}");
        assert_eq!(
            page["metadata"]["count"].as_u64().unwrap() as usize,
            page["servers"].as_array().unwrap().len()
        );
        seen.extend(keys(&page));
        match page["metadata"]["nextCursor"].as_str() {
            Some(next) => {
                assert_eq!(Some(next.to_owned()), keys(&page).last().cloned(), "{page}");
                let enc: String = url_encode(next);
                path = format!("/v0.1/servers?limit=2&cursor={enc}");
            }
            None => break,
        }
    }
    assert_eq!(seen, all, "name then version, ascending");
    assert_eq!(pages, 2);
    // Every entry carries the official metadata.
    let page = c.ok("/v0.1/servers", &list, "ServerListResponse").await;
    for s in page["servers"].as_array().unwrap() {
        let m = &s["_meta"]["io.modelcontextprotocol.registry/official"];
        assert_eq!(m["status"], "active", "{s}");
        assert!(m["publishedAt"].as_str().unwrap().ends_with('Z'), "{s}");
    }
    // A server's versions, its name URL-encoded in either case.
    for enc in ["io.github.acme%2Fweather", "io.github.acme%2fweather"] {
        let v = c
            .ok(
                &format!("/v0.1/servers/{enc}/versions"),
                &list,
                "ServerListResponse",
            )
            .await;
        assert_eq!(
            keys(&v),
            [
                "io.github.acme/weather:1.0.0",
                "io.github.acme/weather:1.1.0"
            ]
        );
        assert_eq!(v["metadata"], json!({"count": 2}));
        let latest = c
            .ok(
                &format!("/v0.1/servers/{enc}/versions/latest"),
                &one,
                "ServerResponse",
            )
            .await;
        assert_eq!(latest["server"]["version"], "1.1.0");
        assert_eq!(
            latest["_meta"]["io.modelcontextprotocol.registry/official"]["isLatest"],
            true
        );
        let first = c
            .ok(
                &format!("/v0.1/servers/{enc}/versions/1.0.0"),
                &one,
                "ServerResponse",
            )
            .await;
        assert_eq!(
            first["_meta"]["io.modelcontextprotocol.registry/official"]["isLatest"],
            false
        );
    }
    // Filters.
    let latest = c
        .ok("/v0.1/servers?version=latest", &list, "ServerListResponse")
        .await;
    assert_eq!(
        keys(&latest),
        [
            "com.example/files:1.0.0",
            "dev.tools/ci:0.1.0",
            "io.github.acme/weather:1.1.0"
        ]
    );
    let found = c
        .ok(
            "/v0.1/servers?search=weather&version=latest",
            &list,
            "ServerListResponse",
        )
        .await;
    assert_eq!(keys(&found), ["io.github.acme/weather:1.1.0"]);
    let later = c
        .ok(
            "/v0.1/servers?updated_since=2999-01-01T00:00:00Z",
            &list,
            "ServerListResponse",
        )
        .await;
    assert_eq!(later["metadata"], json!({"count": 0}));
    // Refusals, in the official error shape.
    c.problem(
        "/v0.1/servers/io.github.acme%2Fnope/versions",
        StatusCode::NOT_FOUND,
        &errors,
    )
    .await;
    c.problem(
        "/v0.1/servers/io.github.acme%2Fweather/versions/9.9.9",
        StatusCode::NOT_FOUND,
        &errors,
    )
    .await;
    // A name without a namespace is no server: a 404 problem too (code
    // review 10.2 E2), not the registry's own 404.
    for path in [
        "/v0.1/servers/weather/versions",
        "/v0.1/servers/weather/versions/1.0.0",
        "/v0.1/servers/weather/versions/latest",
    ] {
        c.problem(path, StatusCode::NOT_FOUND, &errors).await;
    }
    for bad in [
        "limit=0",
        "limit=101",
        "cursor=nocolon",
        "search=ab",
        "updated_since=today",
    ] {
        c.problem(
            &format!("/v0.1/servers?{bad}"),
            StatusCode::BAD_REQUEST,
            &errors,
        )
        .await;
    }
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_clients_read_vetted_servers_from_public_and_private_repositories() {
    let meters = Meters::install();
    let detail = pinned("server.schema.2025-10-17.json");
    let detail = validator(&detail);
    let (trap_url, hits) = trap().await;
    let fixture = server_json("io.github.acme/weather", "1.0.0", "d", &trap_url);
    valid(&detail, "the fixture server.json", &fixture);
    // The pinned schemas are closed: a response the official registry
    // would not give fails them.
    let one = openapi("ServerResponse");
    assert!(
        !one.is_valid(&json!({"server": fixture.clone()})),
        "no _meta"
    );
    let mut extra = json!({"server": fixture.clone(), "_meta": {}});
    extra["server"]["status"] = json!("active");
    assert!(!one.is_valid(&extra), "an unknown field");
    assert!(one.is_valid(&json!({"server": fixture.clone(), "_meta": {}})));
    for b in backends() {
        let reg = start(b).await;
        // Code review 10.2 F298: no outbound request is attempted from
        // here to the end of this backend's run (the proxy's below is the
        // positive control).
        let attempts = meters.upstream_attempts();
        let mut weather = String::new();
        for (name, visibility) in [("mcp", "public"), ("team-mcp", "private")] {
            repo(&reg, name, visibility).await;
            publish(&reg, name, "com.example/files", "1.0.0", &trap_url).await;
            let id = publish(&reg, name, "io.github.acme/weather", "1.0.0", &trap_url).await;
            if name == "mcp" {
                weather = id;
            }
            publish(&reg, name, "io.github.acme/weather", "1.1.0", &trap_url).await;
            publish(&reg, name, "dev.tools/ci", "0.1.0", &trap_url).await;
        }
        // The corpus is rendered after each publish.
        reg.wait_json("/default/mcp/v0.1/servers", |v| {
            v["servers"].as_array().is_some_and(|s| s.len() == 4)
        })
        .await;
        let public = Client {
            reg: &reg,
            base: format!("{}/default/mcp", reg.base),
            token: None,
        };
        mcp_client_reads(&public).await;

        // The private repository: the uniform 401 without a token, the
        // same scenario with a reader's.
        let anonymous = Client {
            reg: &reg,
            base: format!("{}/default/team-mcp", reg.base),
            token: None,
        };
        for path in [
            "/v0.1/servers",
            "/v0.1/servers/io.github.acme%2Fweather/versions",
            "/v0.1/servers/io.github.acme%2Fnope/versions/latest",
        ] {
            assert_eq!(
                anonymous.get(path).await.status,
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }
        let private = Client {
            reg: &reg,
            base: format!("{}/default/team-mcp", reg.base),
            token: Some(reader(&reg, "default/team-mcp").await),
        };
        until("the private corpus", || async {
            let r = private.get("/v0.1/servers").await;
            (r.status == StatusCode::OK
                && r.json()["servers"].as_array().is_some_and(|s| s.len() == 4))
            .then_some(())
        })
        .await;
        let r = private.get("/v0.1/servers").await;
        assert_eq!(r.header("cache-control"), Some("private, no-cache"));
        mcp_client_reads(&private).await;

        // An invalid server.json is refused naming the field.
        for (doc, code) in [
            (
                server_json("io.github.acme/bad", "1.0.0", &"d".repeat(101), &trap_url),
                "mcp.invalid_description",
            ),
            (
                {
                    let mut s = server_json("io.github.acme/bad", "1.0.0", "d", &trap_url);
                    s["packages"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("transport");
                    s
                },
                "mcp.invalid_packages",
            ),
            (
                server_json("io.github.acme/other", "1.0.0", "d", &trap_url),
                "mcp.name_mismatch",
            ),
            (
                {
                    let mut s = server_json("io.github.acme/bad", "1.0.0", "d", &trap_url);
                    s["status"] = json!("active");
                    s
                },
                "mcp.unknown_field",
            ),
        ] {
            let r = upload(
                &reg,
                "mcp",
                "io.github.acme/bad",
                "1.0.0",
                doc.to_string().into_bytes(),
            )
            .await;
            assert_eq!(
                r.status,
                StatusCode::BAD_REQUEST,
                "{}",
                String::from_utf8_lossy(&r.body)
            );
            assert_eq!(r.json()["code"], "artifact.invalid", "{}", r.json());
            assert_eq!(r.json()["detail"]["type_code"], code, "{}", r.json());
            // Code review 10.2 (V6): the message names the JSON field.
            let field = match code {
                "mcp.invalid_description" => "`description`",
                "mcp.invalid_packages" => "`packages[0].transport`",
                "mcp.name_mismatch" => "`name`",
                _ => "`status`",
            };
            let message = r.json()["detail"]["type_message"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            assert!(message.contains(field), "{code}: {message}");
        }
        // Code review 10.2 (V7): `latest` is no version to upload, refused
        // for that reason (a valid server.json otherwise).
        let latest = server_json("io.github.acme/bad", "latest", "d", &trap_url);
        let r = upload(
            &reg,
            "mcp",
            "io.github.acme/bad",
            "latest",
            latest.to_string().into_bytes(),
        )
        .await;
        assert_eq!(
            r.status,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(&r.body)
        );
        assert_eq!(
            r.json()["detail"]["type_code"],
            "mcp.invalid_version",
            "{}",
            r.json()
        );

        // Crit 4: a re-tag is refused, the served version keeps its bytes.
        let original = reg
            .get("/default/mcp/servers/io.github.acme/weather/1.0.0/server.json")
            .await;
        assert_eq!(original.status, StatusCode::OK);
        let other = server_json("io.github.acme/weather", "1.0.0", "Other bytes.", &trap_url);
        let r = upload(
            &reg,
            "mcp",
            "io.github.acme/weather",
            "1.0.0",
            other.to_string().into_bytes(),
        )
        .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.json());
        assert_eq!(r.json()["code"], "artifact.version_exists");
        let again = reg
            .get("/default/mcp/servers/io.github.acme/weather/1.0.0/server.json")
            .await;
        assert_eq!(again.body, original.body);
        let v = public
            .ok(
                "/v0.1/servers/io.github.acme%2Fweather/versions/1.0.0",
                &openapi("ServerResponse"),
                "ServerResponse",
            )
            .await;
        assert_eq!(v["server"]["description"], "Weather forecasts for agents.");

        // Serving runs no Starlark.
        reg.settle().await;
        let calls = registry_ext::calls();
        for _ in 0..5 {
            for path in [
                "/default/mcp/v0.1/servers?limit=2",
                "/default/mcp/v0.1/servers/io.github.acme%2Fweather/versions",
                "/default/mcp/v0.1/servers/io.github.acme%2Fweather/versions/latest",
            ] {
                assert_eq!(reg.get(path).await.status, StatusCode::OK, "{path}");
            }
        }
        assert_eq!(registry_ext::calls(), calls, "serving ran Starlark");

        // Code review 10.2 F296: a yank is found by `updated_since` after
        // the last publication, as a status change made when it was made.
        let list = openapi("ServerListResponse");
        let page = public
            .ok("/v0.1/servers", &list, "ServerListResponse")
            .await;
        let official = |s: &Value| s["_meta"]["io.modelcontextprotocol.registry/official"].clone();
        let last_published = page["servers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| official(s)["publishedAt"].as_str().unwrap().to_owned())
            .max()
            .unwrap();
        let since = format!(
            "/v0.1/servers?updated_since={}",
            url_encode(&last_published)
        );
        let before = public.ok(&since, &list, "ServerListResponse").await;
        assert_eq!(before["metadata"], json!({"count": 0}), "{before}");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let yank = reg
            .post(
                &format!("/api/v1/decisions/{weather}/transitions"),
                json!({ "transition": "yank", "note": "use 1.1.0",
                        "revision": reg.decision(&weather).await["revision"] }),
            )
            .await;
        assert!(yank.status.is_success(), "{}", yank.json());
        let after = until("the yank in updated_since", || async {
            let p = public.ok(&since, &list, "ServerListResponse").await;
            (p["metadata"]["count"] == 1).then_some(p)
        })
        .await;
        assert_eq!(keys(&after), ["io.github.acme/weather:1.0.0"]);
        let m = official(&after["servers"][0]);
        assert_eq!(m["status"], "deprecated", "{m}");
        assert_eq!(m["statusMessage"], "use 1.1.0", "{m}");
        assert!(
            m["statusChangedAt"].as_str().unwrap() > m["publishedAt"].as_str().unwrap(),
            "{m}"
        );
        assert_eq!(m["updatedAt"], m["statusChangedAt"], "{m}");
        assert!(
            m["statusChangedAt"].as_str().unwrap() > last_published.as_str(),
            "{m}"
        );

        // Code review 10.2 F298: uploads, scans, renders and the API reads
        // above attempted no outbound request; a proxy repository's fetch
        // does (the positive control: the counter sees this client).
        reg.settle().await;
        assert_eq!(
            meters.upstream_attempts(),
            attempts,
            "the registry attempted an outbound request for MCP metadata"
        );
        let (upstream, upstream_hits) = trap().await;
        let proxy = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "proxied", "kind": "proxy", "repo_type": "stub",
                        "config": { "upstream": { "url": upstream }, "allow_unscanned": true } }),
            )
            .await;
        assert_eq!(proxy.status, StatusCode::CREATED, "{}", proxy.json());
        let _ = reg
            .get("/default/proxied/files/demo/1.0/demo-1.0.tar.gz")
            .await;
        until("a proxy fetch counted", || async {
            (meters.upstream_attempts() > attempts).then_some(())
        })
        .await;
        assert!(
            upstream_hits.load(Ordering::SeqCst) > 0,
            "the proxy connected"
        );
        reg.stop().await;
    }
    an_mcp_repository_no_adapter_covers_needs_allow_unscanned().await;
    a_package_render_that_always_fails_is_an_event_and_a_metric(&meters).await;
    // Metadata only: nothing a server.json names was ever fetched.
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the registry fetched a named URL"
    );
}

/// Code review 10.2 (V10): the reason SkillSpector covers MCP metadata
/// (Plan Change Log): with no required adapter covering the media type an
/// `mcp` repository behind the default gate cannot be made at all
/// (`repo.no_required_scanner`), and one that sets `allow_unscanned`
/// publishes unscanned. Run from the main test: this binary's serving
/// check counts every Starlark call in the process.
async fn an_mcp_repository_no_adapter_covers_needs_allow_unscanned() {
    for b in backends() {
        let dir = tempfile::tempdir().unwrap();
        let text = config_text_timed(b, dir.path(), "", FAST).await;
        let clock = Arc::new(OffsetClock::at(registry_types::time::now_ms()));
        let reg =
            start_text_clocked(b, dir, &text, registry_server::app::type_registry(), clock).await;
        let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
        assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
        let create = |name: &'static str, config: Value| {
            reg.post(
                "/api/v1/orgs/default/repos",
                json!({ "name": name, "kind": "hosted", "repo_type": "mcp",
                        "visibility": "public", "config": config }),
            )
        };
        let r = create("gated", json!({})).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["code"], "repo.no_required_scanner", "{}", r.json());
        assert_eq!(
            r.json()["detail"]["media_types"],
            json!(["application/vnd.openseat.mcp.server+json"])
        );
        let r = create("open", json!({ "allow_unscanned": true })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let body = server_json(
            "io.github.acme/weather",
            "1.0.0",
            "d",
            "https://acme.example",
        )
        .to_string()
        .into_bytes();
        let r = upload(&reg, "open", "io.github.acme/weather", "1.0.0", body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&id, "published").await;
        reg.stop().await;
    }
}

/// Code review 10.2 F295: a package render that fails every attempt is
/// visible to the operator: a `job.dead` event naming the repository and
/// the package, and `registry.jobs.dead{kind = index.render}` counts it;
/// the corpus as it was stays served. Run from the main test, beside the
/// metrics it installs.
async fn a_package_render_that_always_fails_is_an_event_and_a_metric(meters: &Meters) {
    for b in backends() {
        let scripts = tempfile::tempdir().unwrap();
        let script = scripts.path().join(registry_eco_agent::MCP.file_name);
        let marker = "def render_package(ctx, package, files):\n";
        assert!(registry_eco_agent::MCP.text.contains(marker));
        std::fs::write(
            &script,
            registry_eco_agent::MCP.text.replace(
                marker,
                &format!(
                    "{marker}    if package == \"io.github.acme/broken\":\n        fail(\"mcp.test_render\", \"this render always fails\")\n"
                ),
            ),
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let text = format!(
            "{}\n[extensions.repo_types.mcp]\nscript = \"{}\"\n",
            config_text_timed(b, dir.path(), SCANNERS, FAST).await,
            script.display()
        );
        let clock = Arc::new(OffsetClock::at(registry_types::time::now_ms()));
        let reg =
            start_text_clocked(b, dir, &text, registry_server::app::type_registry(), clock).await;
        let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
        assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "mcp", "kind": "hosted", "repo_type": "mcp", "visibility": "public" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let repo_id = r.json()["id"].as_str().unwrap().to_owned();
        let dead = meters.count(
            openseat_telemetry::names::JOBS_DEAD,
            &[("kind", "index.render")],
        );
        publish(
            &reg,
            "mcp",
            "io.github.acme/weather",
            "1.0.0",
            "https://acme.example",
        )
        .await;
        reg.wait_json("/default/mcp/v0.1/servers", |v| {
            v["servers"].as_array().is_some_and(|s| s.len() == 1)
        })
        .await;
        publish(
            &reg,
            "mcp",
            "io.github.acme/broken",
            "1.0.0",
            "https://acme.example",
        )
        .await;
        let event = until("the dead render's event", || async {
            let mut cursor = 0;
            loop {
                let page = reg.events(cursor).await;
                let last = page.last()?["seq"].as_i64().unwrap();
                if let Some(e) = page.into_iter().find(|e| {
                    e["type"] == "job.dead"
                        && e["payload"]["kind"] == "index.render"
                        && e["package"] == "io.github.acme/broken"
                }) {
                    return Some(e);
                }
                cursor = last;
            }
        })
        .await;
        assert_eq!(event["repo_id"], repo_id.as_str(), "{event}");
        assert_eq!(event["package"], "io.github.acme/broken", "{event}");
        assert!(
            event["payload"]["last_error"]
                .as_str()
                .is_some_and(|e| !e.is_empty()),
            "{event}"
        );
        until("the dead render counted", || async {
            (meters.count(
                openseat_telemetry::names::JOBS_DEAD,
                &[("kind", "index.render")],
            ) > dead)
                .then_some(())
        })
        .await;
        // The corpus as it was stays served; the broken server is in no
        // answer.
        let page = reg.get("/default/mcp/v0.1/servers").await.json();
        assert_eq!(keys(&page), ["io.github.acme/weather:1.0.0"], "{page}");
        reg.stop().await;
    }
}

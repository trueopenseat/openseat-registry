//! Story 1.1 acceptance criteria 3–8, end to end through HTTP, on SQLite
//! and Postgres (`REGISTRY_TEST_POSTGRES_URL`).

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, Reg, backends, files_under, sha256_hex, start};
use registry_store::{IndexDocRepo, LifecycleRepo};
use registry_testkit::{stub_archive, tar_gz};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::Duration;

fn names(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap().to_owned())
        .collect()
}

/// Crit 3: organisations and hosted repositories through the API; names.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_orgs_and_repositories_through_the_api() {
    for b in backends() {
        let reg = start(b).await;
        // No credential, no mutation.
        let r = reg
            .post_anonymous("/api/v1/orgs", json!({ "name": "default" }))
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert_eq!(r.json()["code"], "auth.unauthorized");
        assert!(r.header("www-authenticate").unwrap().contains("Bearer"));

        reg.repo("stubs").await;
        assert_eq!(names(&reg.get("/api/v1/orgs").await.json()), ["default"]);
        let repos = reg.get("/api/v1/orgs/default/repos").await.json();
        assert_eq!(names(&repos), ["stubs"]);
        assert_eq!(repos["items"][0]["kind"], "hosted");
        assert_eq!(repos["items"][0]["repo_type"], "stub");
        let one = reg.get("/api/v1/orgs/default/repos/stubs").await;
        assert_eq!(one.status, StatusCode::OK);
        assert_eq!(one.json()["effective"]["fail_open"], false);

        // The repository's routes answer under /{org}/{repo}/…, its root
        // from the moment its creation is acknowledged: not after the
        // scheduler's workers get round to the render job.
        let root = reg.get("/default/stubs/simple/").await;
        assert_eq!(root.status, StatusCode::OK, "{}", root.json());
        assert_eq!(root.json(), json!({ "packages": [] }));

        // Names breaking the pattern, and reserved segments.
        for (bad, rule) in [
            ("Default", "pattern"),
            ("-lead", "pattern"),
            ("a/b", "pattern"),
            ("api", "reserved"),
            ("healthz", "reserved"),
            (".well-known", "reserved"),
            ("-", "reserved"),
        ] {
            let r = reg.post("/api/v1/orgs", json!({ "name": bad })).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
            let e = r.json();
            assert_eq!(e["code"], "org.invalid_name");
            assert_eq!(e["fault"], "caller");
            assert_eq!(e["detail"]["rule"], rule, "{bad}");
            assert!(e["message"].is_string());
            let r = reg
                .post(
                    "/api/v1/orgs/default/repos",
                    json!({ "name": bad, "kind": "hosted", "repo_type": "stub" }),
                )
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(r.json()["code"], "repo.invalid_name", "{bad}");
            assert_eq!(r.json()["detail"]["rule"], rule, "{bad}");
        }
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": &"a".repeat(64), "kind": "hosted", "repo_type": "stub" }),
            )
            .await;
        assert_eq!(r.json()["code"], "repo.invalid_name");
        // Taken names, unknown types, unknown fields.
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "stubs", "kind": "hosted", "repo_type": "stub" }),
            )
            .await;
        assert_eq!(
            (r.status, r.json()["code"].clone()),
            (StatusCode::CONFLICT, json!("conflict.name_taken"))
        );
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "x", "kind": "hosted", "repo_type": "cobol" }),
            )
            .await;
        assert_eq!(r.json()["code"], "repo.type_unknown");
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "x", "kind": "hosted", "repo_type": "stub", "colour": 1 }),
            )
            .await;
        assert_eq!(r.json()["code"], "request.invalid");
        assert_eq!(r.json()["detail"]["field"], "colour");
        // Events recorded the creations.
        let types: Vec<String> = reg
            .events(0)
            .await
            .iter()
            .map(|e| e["type"].as_str().unwrap().to_owned())
            .collect();
        // The scanner registration was recorded at the first start (story
        // 3.1 crit 1), and the bundled agent types' scripts (story 10.1:
        // agent-plugin; story 10.2: agent-skills, mcp).
        assert_eq!(
            types,
            [
                "scanner.registered",
                "repo_type.loaded",
                "repo_type.loaded",
                "repo_type.loaded",
                "organisation.created",
                "repository.created"
            ]
        );
        reg.stop().await;
    }
}

/// OQ-28: a repository whose type no required scanner covers is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_repository_without_a_required_scanner_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text(Backend::Sqlite, dir.path())
        .await
        .replace("required = true", "required = false");
    let running = registry_server::start(registry_server::config::parse(&text).unwrap())
        .await
        .unwrap();
    let token = std::fs::read_to_string(&running.token_file).unwrap();
    registry_blob::install_crypto_provider();
    let http = reqwest::Client::new();
    let base = format!("http://{}", running.addr);
    http.post(format!("{base}/api/v1/orgs"))
        .bearer_auth(token.trim())
        .json(&json!({ "name": "default" }))
        .send()
        .await
        .unwrap();
    let r = http
        .post(format!("{base}/api/v1/orgs/default/repos"))
        .bearer_auth(token.trim())
        .json(&json!({ "name": "stubs", "kind": "hosted", "repo_type": "stub" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["code"], "repo.no_required_scanner");
    assert_eq!(v["fault"], "operator");
    running.shutdown().await;
}

/// Crit 4: staged → scanning → published, five events in order, visible
/// only after `decision.published`, scan leased in process.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_upload_moves_through_the_gate_and_appears_only_when_published() {
    for b in backends() {
        let reg = start(b).await;
        reg.repo("stubs").await;
        reg.wait_json("/default/stubs/simple/", |v| v["packages"].is_array())
            .await;
        let before = reg.last_seq().await;
        let archive = stub_archive("demo", "1.0", Some("clean"), Some(1500));
        let r = reg.upload("stubs", "demo", "1.0", archive.clone()).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let up = r.json();
        assert_eq!(up["state"], "scanning");
        assert_eq!(up["digest"], format!("sha256:{}", sha256_hex(&archive)));
        let id = up["decision_id"].as_str().unwrap().to_owned();

        // While scanning: not listed anywhere, not downloadable.
        let root = reg.get("/default/stubs/simple/").await.json();
        assert_eq!(root["packages"], json!([]));
        assert_eq!(
            reg.get("/default/stubs/simple/demo/").await.status,
            StatusCode::NOT_FOUND
        );
        let r = reg
            .get("/default/stubs/files/demo/1.0/demo-1.0.tar.gz")
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert_eq!(r.header("x-openseat-error"), Some("artifact.not_found"));
        assert_eq!(
            reg.get("/api/v1/orgs/default/repos/stubs/packages")
                .await
                .json()["items"],
            json!([])
        );

        reg.wait_state(&id, "published").await;
        let pkg = reg
            .wait_json("/default/stubs/simple/demo/", |v| {
                v["files"].as_array().is_some_and(|f| f.len() == 1)
            })
            .await;
        assert_eq!(pkg["files"][0]["sha256"], sha256_hex(&archive));
        reg.wait_json("/default/stubs/simple/", |v| {
            v["packages"] == json!(["demo"])
        })
        .await;

        // The five events, in order, with increasing seq.
        let events = reg.events(before).await;
        let mine: Vec<&Value> = events
            .iter()
            .filter(|e| {
                e["payload"]["decision_id"] == id.as_str() || e["type"] == "verdict.recorded"
            })
            .collect();
        let types: Vec<&str> = mine.iter().map(|e| e["type"].as_str().unwrap()).collect();
        assert_eq!(
            types,
            [
                "artifact.staged",
                "artifact.validated",
                "verdict.recorded",
                "decision.published",
                "membership.added"
            ]
        );
        let seqs: Vec<i64> = mine.iter().map(|e| e["seq"].as_i64().unwrap()).collect();
        assert!(seqs.windows(2).all(|w| w[1] > w[0]), "{seqs:?}");
        assert_eq!(mine[0]["principal"]["kind"], "bootstrap_admin");
        assert_eq!(
            mine[2]["principal"],
            json!({ "kind": "worker", "id": "stub", "token_id": null })
        );

        // The scan job went through the job table and was leased in process.
        // Its verdict publishes the decision before the job is marked done,
        // so wait for the job rather than reading it once (CI saw `leased`).
        reg.wait_jobs("scan", |j| j.first().is_some_and(|j| j["state"] == "done"))
            .await;
        let jobs = reg.admin_get("/api/v1/jobs?kind=scan").await.json();
        let job = &jobs["items"][0];
        assert_eq!(job["state"], "done");
        assert_eq!(job["attempts"], 1);
        let d = reg.decision(&id).await;
        assert_eq!(d["verdicts"][0]["adapter"], "stub");
        assert_eq!(d["verdicts"][0]["verdict"], "clean");
        // Story 3.2: the built-in declarative default's revision (AD-63).
        assert_eq!(
            d["policy_revision"],
            registry_lifecycle::policy::PolicySet::builtin().revision()
        );
        reg.stop().await;
    }
}

/// Crit 5: an invalid archive ends rejected and is never listed; an
/// off-diagram transition is refused with no event.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_invalid_archives_and_off_diagram_edges_are_refused() {
    for b in backends() {
        let reg = start(b).await;
        reg.repo("stubs").await;
        let bad = tar_gz(&[("README", b"no manifest here")]);
        let r = reg.upload("stubs", "demo", "1.0", bad).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.header("x-openseat-error"), Some("artifact.invalid"));
        let e = r.json();
        assert_eq!(e["code"], "artifact.invalid");
        assert_eq!(e["fault"], "publisher");
        assert_eq!(e["detail"]["type_code"], "stub.missing_manifest");
        let files = reg
            .admin_get("/api/v1/orgs/default/repos/stubs/files?package=demo")
            .await
            .json();
        // An empty name is no filter.
        let all = reg
            .admin_get("/api/v1/orgs/default/repos/stubs/files?package=")
            .await;
        assert_eq!(all.json()["items"], files["items"]);
        let d = &files["items"][0];
        assert_eq!(d["state"], "rejected");
        assert_eq!(d["reason"], "artifact.invalid");
        let id = d["id"].as_str().unwrap().to_owned();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            reg.get("/default/stubs/simple/").await.json()["packages"],
            json!([])
        );
        assert_eq!(
            reg.get("/api/v1/orgs/default/repos/stubs/packages")
                .await
                .json()["items"],
            json!([])
        );
        let types: Vec<String> = reg
            .events(0)
            .await
            .iter()
            .filter(|e| e["payload"]["decision_id"] == id.as_str())
            .map(|e| e["type"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(types, ["artifact.staged", "decision.rejected"]);

        // A rejected decision released the file claim: a valid archive of the
        // same name and version is accepted.
        let (pid, _) = reg.publish("stubs", "demo", "1.0").await;

        // Off-diagram through the API: rejected and published take no
        // yank/clear/unyank edge they do not have.
        let before = reg.last_seq().await;
        let rev = reg.decision(&id).await["revision"].as_i64().unwrap();
        let r = reg
            .post(
                &format!("/api/v1/decisions/{id}/transitions"),
                json!({ "transition": "clear", "revision": rev }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert_eq!(r.json()["code"], "lifecycle.invalid_transition");
        assert_eq!(
            r.json()["detail"],
            json!({ "from": "rejected", "transition": "clear" })
        );
        let prev = reg.decision(&pid).await["revision"].as_i64().unwrap();
        let r = reg
            .post(
                &format!("/api/v1/decisions/{pid}/transitions"),
                json!({ "transition": "unyank", "revision": prev }),
            )
            .await;
        assert_eq!(r.json()["code"], "lifecycle.invalid_transition");
        // Gate-only edges are not offered by the API at all.
        let r = reg
            .post(
                &format!("/api/v1/decisions/{pid}/transitions"),
                json!({ "transition": "deny", "revision": prev }),
            )
            .await;
        assert_eq!(r.json()["code"], "request.invalid");
        assert_eq!(
            reg.last_seq().await,
            before,
            "a refused transition writes no event"
        );
        assert_eq!(reg.decision(&pid).await["state"], "published");
        reg.stop().await;
    }
}

/// Crit 6: only the affected package doc and the root are re-rendered; a
/// strong ETag equal to the doc's digest; 304 on If-None-Match.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_indexes_are_prerendered_and_served_by_digest() {
    for b in backends() {
        let reg = start(b).await;
        reg.repo("stubs").await;
        reg.publish("stubs", "alpha", "1.0").await;
        reg.publish("stubs", "beta", "1.0").await;
        reg.wait_json("/default/stubs/simple/", |v| {
            v["packages"] == json!(["alpha", "beta"])
        })
        .await;
        let state = reg.running.as_ref().unwrap().state.clone();
        let repo = {
            use registry_store::{OrgRepo, RepositoryRepo};
            let org = state.store.org_by_name("default").await.unwrap().unwrap();
            state
                .store
                .repository_by_name(org.id, "stubs")
                .await
                .unwrap()
                .unwrap()
        };
        // Let any render still queued finish.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let docs = |d: Vec<registry_store::IndexDoc>| {
            d.into_iter()
                .map(|x| (x.doc_key, (x.rendered_seq, x.digest)))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let before = docs(state.store.list_index_docs(repo.id).await.unwrap());
        assert_eq!(before.len(), 3);

        reg.publish("stubs", "alpha", "2.0").await;
        reg.wait_json("/default/stubs/simple/alpha/", |v| {
            v["files"].as_array().is_some_and(|f| f.len() == 2)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let after = docs(state.store.list_index_docs(repo.id).await.unwrap());
        assert!(
            after["simple/alpha/"].0 > before["simple/alpha/"].0,
            "the package doc was re-rendered"
        );
        assert_ne!(after["simple/alpha/"].1, before["simple/alpha/"].1);
        assert!(
            after["simple/"].0 > before["simple/"].0,
            "the root doc was re-rendered"
        );
        assert_eq!(
            after["simple/beta/"], before["simple/beta/"],
            "other packages were not"
        );

        // Strong ETag = digest of the served bytes; 304 when unchanged.
        let r = reg.get("/default/stubs/simple/alpha/").await;
        let etag = r.header("etag").unwrap().to_owned();
        assert_eq!(etag, format!("\"sha256:{}\"", sha256_hex(&r.body)));
        assert_eq!(etag, format!("\"{}\"", after["simple/alpha/"].1));
        assert_eq!(r.header("cache-control"), Some("no-cache"));
        let r = reg
            .get_with("/default/stubs/simple/alpha/", &[("if-none-match", &etag)])
            .await;
        assert_eq!(r.status, StatusCode::NOT_MODIFIED);
        assert!(r.body.is_empty());
        let r = reg
            .get_with(
                "/default/stubs/simple/alpha/",
                &[("if-none-match", "\"sha256:00\"")],
            )
            .await;
        assert_eq!(r.status, StatusCode::OK);
        // The same doc for every caller (INV-7).
        let admin = reg.admin_get("/default/stubs/simple/alpha/").await;
        assert_eq!(admin.body, r.body);
        reg.stop().await;
    }
}

/// Crit 7: content-addressed blobs, read only through membership.
#[tokio::test(flavor = "multi_thread")]
async fn crit7_blobs_are_content_addressed_and_read_only_through_membership() {
    for b in backends() {
        let reg = start(b).await;
        reg.repo("stubs").await;
        reg.repo("mirror").await;
        let archive = stub_archive("demo", "1.0", None, None);
        let r = reg.upload("stubs", "demo", "1.0", archive.clone()).await;
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&id, "published").await;
        let hex = sha256_hex(&archive);

        let r = reg
            .get("/default/stubs/files/demo/1.0/demo-1.0.tar.gz")
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(sha256_hex(&r.body), hex);
        assert_eq!(r.header("etag"), Some(format!("\"sha256:{hex}\"").as_str()));
        let part = reg
            .get_with(
                "/default/stubs/files/demo/1.0/demo-1.0.tar.gz",
                &[("range", "bytes=0-9")],
            )
            .await;
        assert_eq!(part.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(part.body, archive[..10]);

        // No URL naming only the digest finds a route.
        for path in [
            format!("/-/blobs/sha256/{hex}"),
            format!("/blobs/sha256:{hex}"),
            format!("/sha256/{hex}"),
            format!("/sha256/{}/{}/{hex}", &hex[..2], &hex[2..4]),
            format!("/default/stubs/sha256:{hex}"),
            format!("/default/stubs/blobs/sha256/{hex}"),
            format!("/default/stubs/files/{hex}"),
            format!("/api/v1/blobs/sha256:{hex}"),
        ] {
            let r = reg.admin_get(&path).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(r.json()["code"], "request.not_found", "{path}");
        }

        // The same bytes in another repository: no second blob.
        let blobs_before: Vec<String> = files_under(&reg.blob_dir())
            .into_iter()
            .filter(|f| f.starts_with("sha256/") && f.ends_with(&hex))
            .collect();
        assert_eq!(blobs_before.len(), 1);
        let r = reg.upload("mirror", "demo", "1.0", archive.clone()).await;
        let mid = r.json()["decision_id"].as_str().unwrap().to_owned();
        reg.wait_state(&mid, "published").await;
        let blobs_after: Vec<String> = files_under(&reg.blob_dir())
            .into_iter()
            .filter(|f| f.ends_with(&hex))
            .collect();
        assert_eq!(blobs_after, blobs_before);
        let state = reg.running.as_ref().unwrap().state.clone();
        let digest = format!("sha256:{hex}").parse().unwrap();
        assert!(state.store.blob(digest).await.unwrap().is_some());

        // An interrupted upload leaves nothing visible outside staging.
        reg.wait_json("/default/mirror/simple/", |v| {
            v["packages"] == json!(["demo"])
        })
        .await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let files_before = files_under(&reg.blob_dir());
        let seq_before = reg.last_seq().await;
        let chunks: Vec<Result<Vec<u8>, std::io::Error>> = vec![
            Ok(vec![1u8; 4096]),
            Err(std::io::Error::other("connection lost")),
        ];
        let body = reqwest::Body::wrap_stream(futures_util::stream::iter(chunks));
        let sent = reg
            .http
            .put(format!(
                "{}/default/stubs/upload/cut/1.0/cut-1.0.tar.gz",
                reg.base
            ))
            .bearer_auth(&reg.token)
            .body(body)
            .send()
            .await;
        assert!(sent.is_err() || !sent.unwrap().status().is_success());
        tokio::time::sleep(Duration::from_millis(300)).await;
        let outside: Vec<String> = files_under(&reg.blob_dir())
            .into_iter()
            .filter(|f| !f.starts_with("staging/") && !files_before.contains(f))
            .collect();
        assert!(outside.is_empty(), "{outside:?}");
        let partial = sha256_hex(&[1u8; 4096]);
        assert!(
            !files_under(&reg.blob_dir())
                .iter()
                .any(|f| f.ends_with(&partial))
        );
        assert_eq!(
            reg.last_seq().await,
            seq_before,
            "no event for an interrupted upload"
        );
        let files = reg
            .admin_get("/api/v1/orgs/default/repos/stubs/files?package=cut")
            .await
            .json();
        assert_eq!(files["items"], json!([]));
        reg.stop().await;
    }
}

/// Crit 8: versions are immutable.
#[tokio::test(flavor = "multi_thread")]
async fn crit8_a_published_version_cannot_be_replaced() {
    for b in backends() {
        let reg = start(b).await;
        reg.repo("stubs").await;
        let (_, digest) = reg.publish("stubs", "demo", "1.0").await;
        let other = stub_archive("demo", "1.0", Some("clean"), Some(7));
        let r = reg.upload("stubs", "demo", "1.0", other).await;
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert_eq!(
            r.header("x-openseat-error"),
            Some("artifact.version_exists")
        );
        assert_eq!(r.json()["code"], "artifact.version_exists");
        assert_eq!(r.json()["detail"]["digest"], digest);
        let served = reg
            .get("/default/stubs/files/demo/1.0/demo-1.0.tar.gz")
            .await;
        assert_eq!(format!("sha256:{}", sha256_hex(&served.body)), digest);
        // The very same bytes again are not a new version: the decision as is.
        let same = reg
            .upload(
                "stubs",
                "demo",
                "1.0",
                stub_archive("demo", "1.0", None, None),
            )
            .await;
        assert_eq!(same.status, StatusCode::OK);
        assert_eq!(same.json()["state"], "published");
        reg.stop().await;
    }
}

/// INV-7: anonymous reads of a private repository, existing or not, get
/// the same 401.
#[tokio::test(flavor = "multi_thread")]
async fn private_and_missing_repositories_answer_the_same_401() {
    let reg: Reg = start(Backend::Sqlite).await;
    reg.repo("stubs").await;
    let r = reg
        .post("/api/v1/orgs/default/repos", json!({ "name": "secret", "kind": "hosted", "repo_type": "stub", "visibility": "private" }))
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let a = reg.get("/default/secret/simple/").await;
    let b = reg.get("/default/nothing/simple/").await;
    let c = reg.get("/nobody/nothing/simple/").await;
    for r in [&a, &b, &c] {
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert_eq!(r.body, a.body);
        assert_eq!(r.header("www-authenticate"), a.header("www-authenticate"));
    }
    assert_eq!(
        names(&reg.get("/api/v1/orgs/default/repos").await.json()),
        ["stubs"]
    );
    assert_eq!(
        reg.admin_get("/api/v1/orgs/default/repos").await.json()["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let r = reg
        .get_with(
            "/default/stubs/simple/",
            &[("authorization", "Bearer osr_wrong")],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    reg.stop().await;
}

/// error-codes.md `org.disabled`: a disabled organisation's repositories
/// refuse writes.
#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_organisation_takes_no_uploads() {
    let reg: Reg = start(Backend::Sqlite).await;
    reg.repo("stubs").await;
    let org = reg.get("/api/v1/orgs/default").await.json();
    let r = reg
        .send_patch(
            "/api/v1/orgs/default",
            json!({ "revision": org["revision"], "state": "disabled" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    let r = reg
        .upload(
            "stubs",
            "demo",
            "1.0",
            stub_archive("demo", "1.0", None, None),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.header("x-openseat-error"), Some("org.disabled"));
    let stale = reg
        .send_patch(
            "/api/v1/orgs/default",
            json!({ "revision": org["revision"], "state": "active" }),
        )
        .await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.json()["code"], "conflict.revision");
    reg.stop().await;
}

/// Review F3: an upload left `staged` (a crash after staging) moves on
/// when the same bytes come again; a refused archive sent again is refused
/// again.
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_upload_resumes_a_staged_decision_and_refuses_a_rejected_one() {
    use registry_store::{
        Artifact, Blob, Decision, Outbox, RepositoryRepo, StageOutcome, StageWrite,
    };
    use registry_types::DecisionState;
    use registry_types::id::{ArtifactId, DecisionId};
    for b in backends() {
        // The stub scanner runs as an external worker, started only after
        // the upload has answered: `validated` wakes the scanners before it
        // reads the decision back, so an in-process scanner could publish
        // first and the response would (rightly) say `published`.
        let reg = common::start_external(b, "").await;
        reg.repo("stubs").await;
        let state = reg.state();
        let org = {
            use registry_store::OrgRepo;
            state.store.org_by_name("default").await.unwrap().unwrap()
        };
        let repo = state
            .store
            .repository_by_name(org.id, "stubs")
            .await
            .unwrap()
            .unwrap();
        // The crash: the decision is staged, and nothing more happened.
        let archive = stub_archive("demo", "1.0", None, None);
        let digest: registry_types::Digest =
            format!("sha256:{}", sha256_hex(&archive)).parse().unwrap();
        let now = state.clock.now();
        let artifact = Artifact {
            id: ArtifactId::new(),
            created_at: now,
            digest,
            repo_type: "stub".into(),
            package: "demo".into(),
            version: "1.0".into(),
            filename: "demo-1.0.tar.gz".into(),
            media_type: registry_testkit::STUB_MEDIA_TYPE.into(),
            size: i64::try_from(archive.len()).unwrap(),
            purl: "pkg:generic/demo@1.0".into(),
            facts: json!({}),
            script_digest: None,
        };
        let staged = Decision {
            id: DecisionId::new(),
            created_at: now,
            updated_at: now,
            revision: 1,
            repo_id: repo.id,
            artifact_id: artifact.id,
            policy_revision: "builtin:required-clean@1".into(),
            current: true,
            state: DecisionState::Staged,
            reason: None,
            flagged: false,
            package: "demo".into(),
            version: "1.0".into(),
            filename: "demo-1.0.tar.gz".into(),
            not_before: None,
            publish_basis: None,
            published_required: None,
            derived_from: None,
            superseded_by: None,
        };
        let out = state
            .store
            .stage(
                &StageWrite {
                    blob: Blob {
                        digest,
                        size: artifact.size,
                        created_at: now,
                    },
                    artifact,
                    decision: staged.clone(),
                    hold: None,
                },
                Outbox::new(),
                now,
            )
            .await
            .unwrap();
        assert!(matches!(out, StageOutcome::Created(_)));
        let r = reg.upload("stubs", "demo", "1.0", archive).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["decision_id"], staged.id.to_string());
        assert_eq!(r.json()["state"], "scanning");
        let _adapter = reg.spawn_adapter();
        reg.wait_state(&staged.id.to_string(), "published").await;
        let got = reg
            .get("/default/stubs/files/demo/1.0/demo-1.0.tar.gz")
            .await;
        assert_eq!(got.status, StatusCode::OK);

        // A refused archive, sent again, is refused again with no event.
        let bad = tar_gz(&[("README", b"no manifest here")]);
        let r = reg.upload("stubs", "bad", "1.0", bad.clone()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        let before = reg.last_seq().await;
        let r = reg.upload("stubs", "bad", "1.0", bad).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["code"], "artifact.invalid");
        assert_eq!(r.json()["detail"]["type_code"], "stub.missing_manifest");
        assert_eq!(reg.last_seq().await, before, "no new event");
        reg.stop().await;
    }
}

/// Review F8: over `limits.max_concurrent_uploads` an upload is refused
/// with 503 `request.busy` and `Retry-After`; once one ends, uploads go
/// through again.
#[tokio::test(flavor = "multi_thread")]
async fn uploads_over_the_concurrency_limit_are_told_to_retry() {
    let reg = common::start_with(Backend::Sqlite, "[limits]\nmax_concurrent_uploads = 1\n").await;
    reg.repo("stubs").await;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(1);
    let archive = stub_archive("slow", "1.0", None, None);
    tx.send(Ok(archive[..10].to_vec())).await.unwrap();
    let body = reqwest::Body::wrap_stream(futures_util::stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|c| (c, rx))
    }));
    let slow = {
        let req = reg
            .http
            .put(format!(
                "{}/default/stubs/upload/slow/1.0/slow-1.0.tar.gz",
                reg.base
            ))
            .bearer_auth(&reg.token)
            .body(body);
        tokio::spawn(async move { req.send().await.unwrap().status() })
    };
    // Wait until the slow upload holds the only permit.
    let state = reg.state();
    for _ in 0..200 {
        if state.repos.uploads_in_progress() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(state.repos.uploads_in_progress(), 1);
    let r = reg
        .upload(
            "stubs",
            "demo",
            "1.0",
            stub_archive("demo", "1.0", None, None),
        )
        .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.json());
    assert_eq!(r.header("x-openseat-error"), Some("request.busy"));
    assert_eq!(r.header("retry-after"), Some("1"));
    assert_eq!(r.json()["code"], "request.busy");
    assert_eq!(r.json()["detail"]["limit"], 1);
    // The slow one finishes; the next upload is taken.
    tx.send(Ok(archive[10..].to_vec())).await.unwrap();
    drop(tx);
    assert_eq!(slow.await.unwrap(), StatusCode::CREATED);
    let r = reg
        .upload(
            "stubs",
            "next",
            "1.0",
            stub_archive("next", "1.0", None, None),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    reg.stop().await;
}

/// Review F9, F10, F19: a disabled organisation takes no new repository;
/// a read-only or archived repository takes no upload; PATCHes are
/// checked like creations and a PATCH that changes nothing writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn org_and_repository_states_refuse_writes_and_patches_are_checked() {
    let reg: Reg = start(Backend::Sqlite).await;
    reg.repo("stubs").await;
    let archive = || stub_archive("demo", "1.0", None, None);

    // No-op PATCHes: no event, no new revision.
    let org = reg.get("/api/v1/orgs/default").await.json();
    let before = reg.last_seq().await;
    let r = reg
        .send_patch(
            "/api/v1/orgs/default",
            json!({ "revision": org["revision"], "state": "active" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["revision"], org["revision"]);
    let repo = reg.get("/api/v1/orgs/default/repos/stubs").await.json();
    let r = reg
        .send_patch(
            "/api/v1/orgs/default/repos/stubs",
            json!({ "revision": repo["revision"], "visibility": "public" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["revision"], repo["revision"]);
    assert_eq!(
        reg.last_seq().await,
        before,
        "a no-op PATCH writes no event"
    );

    // display_name has the create-time limit on PATCH too.
    let r = reg
        .send_patch(
            "/api/v1/orgs/default",
            json!({ "revision": org["revision"], "display_name": "x".repeat(201) }),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["code"], "request.invalid");
    assert_eq!(r.json()["detail"]["field"], "display_name");

    // A read-only, then archived, repository refuses uploads.
    let mut rev = repo["revision"].clone();
    for st in ["read_only", "archived"] {
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/stubs",
                json!({ "revision": rev, "state": st }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], st);
        rev = r.json()["revision"].clone();
        let up = reg.upload("stubs", "demo", "1.0", archive()).await;
        assert_eq!(up.status, StatusCode::CONFLICT, "{st}");
        assert_eq!(up.header("x-openseat-error"), Some("repo.read_only"));
        assert_eq!(up.json()["detail"]["state"], st);
    }
    let updated: Vec<Value> = reg
        .events(before)
        .await
        .into_iter()
        .filter(|e| e["type"] == "repository.updated")
        .collect();
    assert_eq!(updated.len(), 2);
    assert_eq!(updated[1]["payload"]["after"]["state"], "archived");
    let r = reg
        .send_patch(
            "/api/v1/orgs/default/repos/stubs",
            json!({ "revision": rev, "state": "active" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let up = reg.upload("stubs", "demo", "1.0", archive()).await;
    assert_eq!(up.status, StatusCode::CREATED, "{}", up.json());

    // A disabled organisation takes no new repository.
    let org = reg.get("/api/v1/orgs/default").await.json();
    let r = reg
        .send_patch(
            "/api/v1/orgs/default",
            json!({ "revision": org["revision"], "state": "disabled" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": "more", "kind": "hosted", "repo_type": "stub" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(r.json()["code"], "org.disabled");
    reg.stop().await;
}

/// Review F13, F15: the declared digest is checked; an upload over
/// `limits.max_upload` is 413.
#[tokio::test(flavor = "multi_thread")]
async fn declared_digests_and_the_upload_limit_are_enforced() {
    for b in backends() {
        let reg = common::start_with(b, "[limits]\nmax_upload = \"64KiB\"\n").await;
        reg.repo("stubs").await;
        let archive = stub_archive("demo", "1.0", None, None);
        let hex = sha256_hex(&archive);
        let path = "/default/stubs/upload/demo/1.0/demo-1.0.tar.gz";

        let wrong = sha256_hex(b"other bytes");
        let r = reg
            .put(path, archive.clone(), &[("x-content-sha256", &wrong)])
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.json()["code"], "artifact.digest_mismatch");
        assert_eq!(r.json()["detail"]["declared"], format!("sha256:{wrong}"));
        assert_eq!(r.json()["detail"]["actual"], format!("sha256:{hex}"));

        let r = reg
            .put(
                path,
                archive.clone(),
                &[("x-content-sha256", "not-a-digest")],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.json()["code"], "request.invalid");
        assert_eq!(r.json()["detail"]["field"], "X-Content-SHA256");
        let files = reg
            .admin_get("/api/v1/orgs/default/repos/stubs/files?package=demo")
            .await
            .json();
        assert_eq!(files["items"], json!([]), "refused uploads stage nothing");

        let declared = format!("sha256:{}", hex.to_ascii_uppercase());
        let r = reg
            .put(path, archive.clone(), &[("x-content-sha256", &declared)])
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());

        let r = reg
            .put(
                "/default/stubs/upload/big/1.0/big-1.0.tar.gz",
                vec![0u8; 65 * 1024],
                &[],
            )
            .await;
        assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(r.json()["code"], "request.too_large");
        assert_eq!(r.json()["detail"]["limit_bytes"], 64 * 1024);
        reg.stop().await;
    }
}

/// Review F14 (story 1.x), updated by OQ-31 (story 3.1): a `findings`
/// verdict rejects the upload with `lifecycle.policy_denied`; a
/// `malicious` one quarantines it with `policy.malicious`. Neither is ever
/// listed or served.
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_verdict_is_never_served() {
    let reg: Reg = start(Backend::Sqlite).await;
    reg.repo("stubs").await;
    // A (policy) finding is held for review (story 3.4 review F33, owner
    // decision: the default no longer rejects); a malicious verdict
    // quarantines (owner ruling OQ-31, story 3.1). Neither is ever served
    // or listed.
    for (name, verdict, state, reason, status) in [
        (
            "found",
            "findings",
            "awaiting_review",
            Value::Null,
            StatusCode::FORBIDDEN,
        ),
        (
            "evil",
            "malicious",
            "quarantined",
            json!("policy.malicious"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let r = reg
            .upload(
                "stubs",
                name,
                "1.0",
                stub_archive(name, "1.0", Some(verdict), None),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
        let id = r.json()["decision_id"].as_str().unwrap().to_owned();
        let d = reg.wait_state(&id, state).await;
        assert_eq!(d["reason"], reason);
        let r = reg
            .get(&format!(
                "/default/stubs/files/{name}/1.0/{name}-1.0.tar.gz"
            ))
            .await;
        assert_eq!(r.status, status);
    }
    assert_eq!(
        reg.get("/default/stubs/simple/").await.json()["packages"],
        json!([])
    );
    reg.stop().await;
}

/// Review F16 (criterion 1): /readyz follows the store too.
#[tokio::test(flavor = "multi_thread")]
async fn readyz_reports_an_unreachable_store() {
    for b in backends() {
        let reg = start(b).await;
        let r = reg.get("/readyz").await;
        assert_eq!(r.status, StatusCode::OK);
        reg.state().store.close().await;
        let r = reg.get("/readyz").await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.json(), json!({ "store": "error", "blobs": "ok" }));
        assert_eq!(reg.get("/healthz").await.status, StatusCode::OK);
        reg.stop().await;
    }
}

/// Review F12: a data directory the registry creates is private (0700);
/// one that exists keeps its mode.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn the_data_directory_is_private_only_when_the_registry_made_it() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let reg = start(Backend::Sqlite).await;
    assert_eq!(mode(&reg.dir.path().join("data")), 0o700);
    reg.stop().await;

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o750)).unwrap();
    let text = common::config_text(Backend::Sqlite, dir.path()).await;
    let reg = common::start_text(Backend::Sqlite, dir, &text).await;
    assert_eq!(mode(&reg.dir.path().join("data")), 0o750);
    reg.stop().await;
}

/// Review F1: the token in the token file is the only admin credential;
/// replacing the file and restarting revokes the old token.
#[tokio::test(flavor = "multi_thread")]
async fn replacing_the_admin_token_file_revokes_the_old_token() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("admin.token");
    let old = "osr_oldoldoldoldoldoldoldoldoldoldoldold";
    let new = "osr_newnewnewnewnewnewnewnewnewnewnewnew";
    std::fs::write(&file, old).unwrap();
    let text = format!(
        "{}\n[bootstrap]\nadmin_token_file = \"{}\"\n",
        common::config_text(Backend::Sqlite, dir.path()).await,
        file.display()
    );
    let reg = common::start_text(Backend::Sqlite, dir, &text).await;
    let with = |reg: &Reg, t: &str| {
        let url = format!("{}/api/v1/events", reg.base);
        let http = reg.http.clone();
        let t = t.to_owned();
        async move { http.get(url).bearer_auth(t).send().await.unwrap().status() }
    };
    assert_eq!(with(&reg, old).await, StatusCode::OK);
    std::fs::write(&file, new).unwrap();
    let reg = reg.restart(&text).await;
    assert_eq!(with(&reg, new).await, StatusCode::OK);
    assert_eq!(
        with(&reg, old).await,
        StatusCode::UNAUTHORIZED,
        "old token revoked"
    );
    reg.stop().await;
}

/// Review F4: a file waiting for a scanner that a restart removed from the
/// required set is quarantined at start (fail closed), not left waiting.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_without_the_required_scanner_quarantines_waiting_files() {
    let reg = start(Backend::Sqlite).await;
    reg.repo("stubs").await;
    let r = reg
        .upload(
            "stubs",
            "demo",
            "1.0",
            stub_archive("demo", "1.0", None, Some(600_000)),
        )
        .await;
    assert_eq!(r.json()["state"], "scanning");
    let id = r.json()["decision_id"].as_str().unwrap().to_owned();
    let text = common::config_text(Backend::Sqlite, reg.dir.path())
        .await
        .replace("required = true", "required = false");
    let reg = reg.restart(&text).await;
    let d = reg.decision(&id).await;
    assert_eq!(d["state"], "quarantined");
    assert_eq!(d["reason"], "lifecycle.scanner_unavailable");
    reg.stop().await;
}

/// Review F20, F24: the Bearer scheme is matched without regard to case;
/// index routes normalise the package name as downloads do.
#[tokio::test(flavor = "multi_thread")]
async fn bearer_case_and_package_name_normalisation() {
    let reg: Reg = start(Backend::Sqlite).await;
    reg.repo("stubs").await;
    let r = reg
        .get_with(
            "/api/v1/events",
            &[("authorization", &format!("bearer {}", reg.token))],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    reg.publish("stubs", "demo", "1.0").await;
    let lower = reg
        .wait_json("/default/stubs/simple/demo/", |v| v["files"].is_array())
        .await;
    let upper = reg.get("/default/stubs/simple/DEMO/").await;
    assert_eq!(upper.status, StatusCode::OK);
    assert_eq!(upper.json(), lower);
    let file = reg
        .get("/default/stubs/files/DEMO/1.0/demo-1.0.tar.gz")
        .await;
    assert_eq!(file.status, StatusCode::OK);
    reg.stop().await;
}

/// Review F27: a process with only the scheduler role answers the health
/// probes and nothing else.
#[tokio::test(flavor = "multi_thread")]
async fn a_scheduler_only_process_serves_no_api() {
    let dir = tempfile::tempdir().unwrap();
    let text = common::config_text(Backend::Sqlite, dir.path())
        .await
        .replace(
            "listen = \"127.0.0.1:0\"",
            "listen = \"127.0.0.1:0\"\nroles = [\"scheduler\"]",
        );
    let reg = common::start_text(Backend::Sqlite, dir, &text).await;
    assert_eq!(reg.get("/healthz").await.status, StatusCode::OK);
    assert_eq!(reg.get("/readyz").await.status, StatusCode::OK);
    for path in ["/api/v1/meta", "/api/v1/orgs", "/default/stubs/simple/"] {
        let r = reg.admin_get(path).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(r.json()["code"], "request.not_found");
    }
    reg.stop().await;
}

/// Review F31, F18: a quarantined file answers 403 `artifact.quarantined`
/// (INV-5) with the reason; the operator's note is audited; a private
/// repository still answers anonymous callers the uniform 401 (INV-7).
#[tokio::test(flavor = "multi_thread")]
async fn a_quarantined_file_is_refused_as_quarantined() {
    for b in backends() {
        let reg = start(b).await;
        reg.repo("stubs").await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "secret", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
        let mut quarantined = Vec::new();
        for repo in ["stubs", "secret"] {
            let (id, digest) = reg.publish(repo, "demo", "1.0").await;
            let rev = reg.decision(&id).await["revision"].clone();
            let r = reg
                .post(
                    &format!("/api/v1/decisions/{id}/transitions"),
                    json!({ "transition": "quarantine", "revision": rev, "note": "x".repeat(1001) }),
                )
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST);
            assert_eq!(r.json()["detail"]["field"], "note");
            let r = reg
                .post(
                    &format!("/api/v1/decisions/{id}/transitions"),
                    json!({ "transition": "quarantine", "revision": rev, "note": "reported" }),
                )
                .await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
            assert_eq!(r.json()["reason"], "lifecycle.admin_quarantine");
            quarantined.push(digest);
        }
        let path = "/default/stubs/files/demo/1.0/demo-1.0.tar.gz";
        let r = reg.get(path).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(r.header("x-openseat-error"), Some("artifact.quarantined"));
        assert_eq!(r.json()["detail"]["digest"], quarantined[0]);
        assert_eq!(r.json()["detail"]["reason"], "lifecycle.admin_quarantine");
        assert!(r.body.len() < 1000, "no bytes served");
        // INV-7: nothing about a private repository before auth.
        let secret = "/default/secret/files/demo/1.0/demo-1.0.tar.gz";
        let anon = reg.get(secret).await;
        let missing = reg
            .get("/default/nothing/files/demo/1.0/demo-1.0.tar.gz")
            .await;
        assert_eq!(anon.status, StatusCode::UNAUTHORIZED);
        assert_eq!(anon.body, missing.body);
        let admin = reg.admin_get(secret).await;
        assert_eq!(admin.status, StatusCode::FORBIDDEN);
        assert_eq!(admin.json()["code"], "artifact.quarantined");
        let notes: Vec<Value> = reg
            .events(0)
            .await
            .into_iter()
            .filter(|e| e["type"] == "decision.quarantined")
            .collect();
        assert_eq!(notes.len(), 2);
        assert!(
            notes.iter().all(|e| e["payload"]["note"] == "reported"
                && e["reason"] == "lifecycle.admin_quarantine")
        );
        reg.stop().await;
    }
}

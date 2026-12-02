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

        // The repository's routes answer under /{org}/{repo}/…
        let root = reg
            .wait_json("/default/stubs/simple/", |v| v["packages"].is_array())
            .await;
        assert_eq!(root, json!({ "packages": [] }));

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
        assert_eq!(types, ["organisation.created", "repository.created"]);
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
            json!({ "kind": "worker", "id": "stub" })
        );

        // The scan job went through the job table and was leased in process.
        let jobs = reg.admin_get("/api/v1/jobs?kind=scan").await.json();
        let job = &jobs["items"][0];
        assert_eq!(job["state"], "done");
        assert_eq!(job["attempts"], 1);
        let d = reg.decision(&id).await;
        assert_eq!(d["verdicts"][0]["adapter"], "stub");
        assert_eq!(d["verdicts"][0]["verdict"], "clean");
        assert_eq!(d["policy_revision"], "builtin:required-clean@1");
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

//! Story 2.2 crit 4–6 (E02 R8; AD-52, AD-53): admins search the audit
//! log (the event table read as audit), every authenticated or private
//! download is logged before its bytes (anonymous public downloads are
//! counted), and "who downloaded this digest" answers with a JSONL
//! export. On SQLite and (with `REGISTRY_TEST_POSTGRES_URL`) Postgres.

#![cfg(feature = "test-fixtures")]

mod common;

use common::{Backend, Reg};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::time::Duration;

const UA: &str = "test-client/1.0 (story 2.2)";

async fn private_repo(reg: &Reg, name: &str) {
    let r = reg.post("/api/v1/orgs", json!({ "name": "default" })).await;
    assert!(r.status == StatusCode::CREATED || r.status == StatusCode::CONFLICT);
    let r = reg
        .post(
            "/api/v1/orgs/default/repos",
            json!({ "name": name, "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
}

/// A user with `roles` and a personal token reading `reads`; (user id,
/// token value, token id).
async fn person(
    reg: &Reg,
    login: &str,
    roles: &[(&str, &str)],
    grants: Value,
) -> (String, String, String) {
    let u = reg
        .post("/api/v1/users", json!({ "login": login }))
        .await
        .json();
    let uid = u["id"].as_str().unwrap().to_owned();
    for (role, on) in roles {
        let r = reg
            .post(
                &format!("/api/v1/users/{uid}/roles"),
                json!({ "role": role, "resource": on }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    }
    let t = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "personal", "name": login, "owner": uid, "grants": grants }),
        )
        .await;
    assert_eq!(t.status, StatusCode::CREATED, "{}", t.json());
    let t = t.json();
    (
        uid,
        t["token"].as_str().unwrap().to_owned(),
        t["id"].as_str().unwrap().to_owned(),
    )
}

fn file(repo: &str) -> String {
    format!("/default/{repo}/files/pkg/1.0/pkg-1.0.tar.gz")
}

async fn fetch(reg: &Reg, path: &str, token: Option<&str>) -> reqwest::Response {
    let mut rb = reg
        .http
        .get(format!("{}{path}", reg.base))
        .header("user-agent", UA);
    if let Some(t) = token {
        rb = rb.bearer_auth(t);
    }
    rb.send().await.unwrap()
}

async fn downloads(reg: &Reg, query: &str) -> Value {
    let r = reg.admin_get(&format!("/api/v1/downloads?{query}")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
    r.json()
}

async fn audit(reg: &Reg, token: &str, query: &str) -> (StatusCode, Value) {
    let r = reg
        .http
        .get(format!("{}/api/v1/audit?{query}", reg.base))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    let s = r.status();
    (s, r.json().await.unwrap_or(Value::Null))
}

fn seqs(v: &Value) -> Vec<i64> {
    v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_i64().unwrap())
        .collect()
}

/// Crit 4: every change is in the audit log exactly once, with its
/// event's `seq`, searchable by principal, subject, type and time; a
/// refused change leaves no row.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_every_change_is_in_the_audit_log_once() {
    for b in common::backends() {
        let reg = common::start(b).await;
        reg.repo("pub").await;
        private_repo(&reg, "internal").await;
        let (uid, _, _) = person(
            &reg,
            "auditor",
            &[("admin", "default/*")],
            json!([{ "action": "admin", "resource": "default/*" }]),
        )
        .await;
        let org_admin = reg
            .post(
                "/api/v1/tokens",
                json!({ "kind": "personal", "name": "org-admin", "owner": uid,
                        "grants": [{ "action": "admin", "resource": "default/*" }] }),
            )
            .await
            .json()["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let (decision, _) = reg.publish("internal", "pkg", "1.0").await;
        let start = reg.last_seq().await;
        let t0 = registry_types::time::now_ms() - 1;

        // The five changes.
        let repo = reg.admin_get("/api/v1/orgs/default/repos/pub").await.json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/pub",
                json!({ "revision": repo["revision"], "visibility": "private" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(
            reg.transition(&decision, "quarantine").await.status,
            StatusCode::OK
        );
        let bind = reg
            .post(
                &format!("/api/v1/users/{uid}/roles"),
                json!({ "role": "reader", "resource": "default/internal" }),
            )
            .await;
        assert_eq!(bind.status, StatusCode::CREATED);
        let issued = reg
            .post(
                "/api/v1/tokens",
                json!({ "kind": "personal", "name": "ci", "owner": uid,
                        "grants": [{ "action": "read", "resource": "default/internal" }] }),
            )
            .await
            .json();
        let token_id = issued["id"].as_str().unwrap().to_owned();
        let r = reg
            .http
            .delete(format!("{}/api/v1/tokens/{token_id}", reg.base))
            .bearer_auth(&reg.token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);

        // Refused changes: a stale revision, the same binding twice.
        let before = reg.last_seq().await;
        let stale = reg
            .send_patch(
                "/api/v1/orgs/default/repos/pub",
                json!({ "revision": repo["revision"], "visibility": "public" }),
            )
            .await;
        assert_eq!(stale.status, StatusCode::CONFLICT);
        let again = reg
            .post(
                &format!("/api/v1/users/{uid}/roles"),
                json!({ "role": "reader", "resource": "default/internal" }),
            )
            .await;
        assert_eq!(again.status, StatusCode::CONFLICT);
        assert_eq!(
            reg.last_seq().await,
            before,
            "{b:?}: a refused change has no row"
        );
        let t1 = registry_types::time::now_ms() + 1;

        // The event log is the truth; the audit view returns the same rows.
        let events = reg.events(start).await;
        let main = |ty: &str, subject: &str| -> i64 {
            let hits: Vec<&Value> = events
                .iter()
                .filter(|e| e["type"] == ty && e["subject"]["id"] == subject)
                .collect();
            assert_eq!(hits.len(), 1, "{ty} {subject}");
            hits[0]["seq"].as_i64().unwrap()
        };
        let changes = [
            main("repository.updated", repo["id"].as_str().unwrap()),
            main("decision.quarantined", &decision),
            main("role.granted", bind.json()["id"].as_str().unwrap()),
            main("token.issued", &token_id),
            main("token.revoked", &token_id),
        ];

        // By principal (the bootstrap admin made all five).
        let (s, by_admin) = audit(
            &reg,
            &reg.token,
            &format!("principal_kind=bootstrap_admin&after={start}&limit=1000"),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{by_admin}");
        let got = seqs(&by_admin);
        let mut sorted = got.clone();
        sorted.sort_unstable();
        assert_eq!(got, sorted, "seq order");
        for c in changes {
            assert_eq!(got.iter().filter(|s| **s == c).count(), 1, "{b:?}: {c}");
        }
        for item in by_admin["items"].as_array().unwrap() {
            assert_eq!(item["principal"]["kind"], "bootstrap_admin");
            assert!(item["at"].as_str().unwrap().ends_with('Z'));
            let same = events.iter().find(|e| e["seq"] == item["seq"]).unwrap();
            assert_eq!(item, same, "the audit row is the event");
        }
        // By subject.
        let (_, by_token) = audit(
            &reg,
            &reg.token,
            &format!("subject_kind=token&subject_id={token_id}"),
        )
        .await;
        assert_eq!(seqs(&by_token), vec![changes[3], changes[4]]);
        // By type, exact and by noun.
        let (_, granted) = audit(
            &reg,
            &reg.token,
            &format!("type=role.granted&after={start}"),
        )
        .await;
        assert_eq!(seqs(&granted), vec![changes[2]]);
        let (_, tokens) = audit(&reg, &reg.token, &format!("type=token.*&after={start}")).await;
        assert_eq!(seqs(&tokens), vec![changes[3], changes[4]]);
        // By time range.
        let range = |from: i64, to: i64| {
            format!(
                "from={}&to={}&limit=1000",
                registry_types::time::rfc3339(from),
                registry_types::time::rfc3339(to)
            )
        };
        let (_, inside) = audit(&reg, &reg.token, &range(t0, t1)).await;
        let inside = seqs(&inside);
        for c in changes {
            assert!(inside.contains(&c), "{b:?}: {c} in range");
        }
        let (_, later) = audit(&reg, &reg.token, &range(t1, t1 + 60_000)).await;
        assert!(seqs(&later).is_empty());
        // JSONL: the same envelopes, one per line.
        let r = reg
            .http
            .get(format!(
                "{}/api/v1/audit?principal_kind=bootstrap_admin&after={start}&format=jsonl",
                reg.base
            ))
            .bearer_auth(&reg.token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.headers()["content-type"], "application/x-ndjson");
        let lines: Vec<Value> = r
            .text()
            .await
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(&lines, by_admin["items"].as_array().unwrap());

        // Who may search: an org admin sees their organisation only.
        let (s, _) = audit(&reg, &org_admin, "").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let (s, org) = audit(&reg, &org_admin, &format!("org=default&after={start}")).await;
        assert_eq!(s, StatusCode::OK, "{org}");
        let org_seqs = seqs(&org);
        assert!(org_seqs.contains(&changes[0]));
        assert!(
            !org_seqs.contains(&changes[3]),
            "a token event names no organisation"
        );
        let (s, _) = audit(&reg, &org_admin, "org=other").await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        let r = reg.get("/api/v1/audit").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        reg.stop().await;
    }
}

/// Crit 5: authenticated and private downloads are logged before their
/// bytes; anonymous public downloads are one aggregate (or rows with
/// `full`); HEAD is not logged; a failing log refuses the download.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_downloads_are_logged_before_their_bytes() {
    for b in common::backends() {
        let reg = common::start(b).await;
        reg.repo("pub").await;
        private_repo(&reg, "internal").await;
        let (_, digest) = reg.publish("internal", "pkg", "1.0").await;
        let (_, pub_digest) = reg.publish("pub", "pkg", "1.0").await;
        assert_eq!(digest, pub_digest, "the same bytes");
        let (uid, token, token_id) = person(
            &reg,
            "dev",
            &[("reader", "default/internal"), ("reader", "default/pub")],
            json!([{ "action": "read", "resource": "default/internal" },
                   { "action": "read", "resource": "default/pub" }]),
        )
        .await;

        for repo in ["internal", "pub"] {
            let r = fetch(&reg, &file(repo), Some(&token)).await;
            assert_eq!(r.status(), StatusCode::OK);
            // The headers are here, the body not read yet: the row is.
            let rows = downloads(
                &reg,
                &format!("digest={digest}&repo=default/{repo}&aggregates=false"),
            )
            .await;
            let items = rows["items"].as_array().unwrap();
            assert_eq!(items.len(), 1, "{b:?} {repo}: {rows}");
            let row = &items[0];
            assert_eq!(row["kind"], "download");
            assert_eq!(
                row["principal"],
                json!({ "kind": "user", "id": uid, "token_id": token_id })
            );
            assert_eq!(row["org"], "default");
            assert_eq!(row["repo"], repo);
            assert_eq!(row["served_repo"], repo);
            assert_eq!(row["digest"], digest.as_str());
            assert_eq!(row["path"], "files/pkg/1.0/pkg-1.0.tar.gz");
            assert_eq!(row["client"], UA);
            assert_eq!(row["source_ip"], "127.0.0.1");
            assert_eq!(row["range"], false);
            assert!(row["decision_id"].is_string());
            assert!(row["at"].as_str().unwrap().ends_with('Z'));
            assert!(!r.bytes().await.unwrap().is_empty());
        }
        // HEAD sends no bytes and is not logged; index routes never log.
        let head = reg
            .http
            .head(format!("{}{}", reg.base, file("internal")))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(
            fetch(&reg, "/default/internal/simple/pkg/", Some(&token))
                .await
                .status(),
            StatusCode::OK
        );
        let all = downloads(&reg, &format!("digest={digest}&aggregates=false")).await;
        assert_eq!(all["items"].as_array().unwrap().len(), 2);

        // Anonymous, public, three times: one aggregate of 3.
        for _ in 0..3 {
            let r = fetch(&reg, &file("pub"), None).await;
            assert_eq!(r.status(), StatusCode::OK);
            r.bytes().await.unwrap();
        }
        // The flusher runs every `flush_every` (1 s): a flush can land
        // between the three downloads, so wait for all three to be counted
        // (they fold into the same aggregate row), not for the first flush.
        let mut agg = Value::Null;
        for _ in 0..100 {
            agg = downloads(&reg, &format!("digest={digest}&repo=default/pub")).await;
            let counted: i64 = agg["aggregates"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x["count"].as_i64()).sum())
                .unwrap_or(0);
            if counted >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let aggs = agg["aggregates"].as_array().unwrap();
        assert_eq!(aggs.len(), 1, "{b:?}: {agg}");
        assert_eq!(aggs[0]["kind"], "aggregate");
        assert_eq!(aggs[0]["count"], 3);
        assert_eq!(aggs[0]["repo"], "pub");
        assert_eq!(aggs[0]["digest"], digest.as_str());
        assert_eq!(
            aggs[0]["day"],
            registry_types::time::utc_date(registry_types::time::now_ms())
        );
        assert_eq!(
            agg["items"].as_array().unwrap().len(),
            1,
            "no anonymous row"
        );

        // The log cannot be written: the download is refused, no bytes.
        let mut conn = common::writable_db(&reg).await;
        sqlx::query("ALTER TABLE download_log RENAME TO download_log_away")
            .execute(&mut conn)
            .await
            .unwrap();
        let r = fetch(&reg, &file("internal"), Some(&token)).await;
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE, "{b:?}");
        assert_eq!(r.headers()["x-openseat-error"], "store.unavailable");
        let body = r.bytes().await.unwrap();
        assert!(!body.starts_with(&[0x1f, 0x8b]), "no archive bytes");
        sqlx::query("ALTER TABLE download_log_away RENAME TO download_log")
            .execute(&mut conn)
            .await
            .unwrap();
        drop(conn);
        assert_eq!(
            fetch(&reg, &file("internal"), Some(&token)).await.status(),
            StatusCode::OK
        );
        reg.stop().await;

        // download_log.anonymous = "full": one row each.
        let reg = common::start_with(b, "[download_log]\nanonymous = \"full\"\n").await;
        reg.repo("pub").await;
        let (_, digest) = reg.publish("pub", "pkg", "1.0").await;
        for _ in 0..3 {
            let r = fetch(&reg, &file("pub"), None).await;
            assert_eq!(r.status(), StatusCode::OK);
            r.bytes().await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let rows = downloads(&reg, &format!("digest={digest}")).await;
        let items = rows["items"].as_array().unwrap();
        assert_eq!(items.len(), 3, "{b:?}: {rows}");
        assert!(items.iter().all(|i| i["principal"]["kind"] == "anonymous"));
        assert!(rows["aggregates"].as_array().unwrap().is_empty());
        reg.stop().await;
    }
}

/// Crit 6: who downloaded a digest, through a hosted repository and a
/// virtual, with the JSONL export holding the same rows.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_who_downloaded_this_digest() {
    for b in common::backends() {
        let reg = common::start(b).await;
        private_repo(&reg, "internal").await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "all", "kind": "virtual", "repo_type": "stub",
                        "visibility": "private", "config": { "members": ["internal"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let (_, digest) = reg.publish("internal", "pkg", "1.0").await;
        let (alice, ta, _) = person(
            &reg,
            "alice",
            &[("reader", "default/internal")],
            json!([{ "action": "read", "resource": "default/internal" }]),
        )
        .await;
        let (bob, tb, _) = person(
            &reg,
            "bob",
            &[("reader", "default/all")],
            json!([{ "action": "read", "resource": "default/all" }]),
        )
        .await;
        let r = fetch(&reg, &file("internal"), Some(&ta)).await;
        assert_eq!(r.status(), StatusCode::OK);
        r.bytes().await.unwrap();
        let mut ok = false;
        for _ in 0..100 {
            let r = fetch(&reg, &file("all"), Some(&tb)).await;
            if r.status() == StatusCode::OK {
                r.bytes().await.unwrap();
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(ok, "the virtual serves the file");

        let who = downloads(&reg, &format!("digest={digest}")).await;
        let items = who["items"].as_array().unwrap().clone();
        let seen: Vec<(String, String, String)> = items
            .iter()
            .map(|i| {
                (
                    i["principal"]["id"].as_str().unwrap().to_owned(),
                    i["repo"].as_str().unwrap().to_owned(),
                    i["served_repo"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (alice.clone(), "internal".to_owned(), "internal".to_owned()),
                (bob.clone(), "all".to_owned(), "internal".to_owned()),
            ],
            "{b:?}"
        );
        for i in &items {
            assert_eq!(i["path"], "files/pkg/1.0/pkg-1.0.tar.gz");
            assert_eq!(i["client"], UA);
            assert!(i["at"].is_string());
        }
        // The export holds the same rows, one JSON object per line.
        let r = reg
            .http
            .get(format!(
                "{}/api/v1/downloads?digest={digest}&format=jsonl",
                reg.base
            ))
            .bearer_auth(&reg.token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()["content-type"], "application/x-ndjson");
        let text = r.text().await.unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines, items);
        assert!(text.ends_with('\n'));

        // Paging: one row per page, the same rows in the same order.
        let first = downloads(&reg, &format!("digest={digest}&limit=1")).await;
        assert_eq!(first["items"].as_array().unwrap().len(), 1);
        let cursor = first["next_cursor"].as_str().unwrap().to_owned();
        let second = downloads(&reg, &format!("digest={digest}&limit=1&cursor={cursor}")).await;
        assert_eq!(
            vec![first["items"][0].clone(), second["items"][0].clone()],
            items
        );
        assert_eq!(second["next_cursor"], Value::Null);

        // An admin of the virtual only sees the virtual's row; a reader
        // is refused.
        let (_, va, _) = person(
            &reg,
            "va",
            &[("repository_maintainer", "default/all")],
            json!([{ "action": "admin", "resource": "default/all" }]),
        )
        .await;
        let r = reg
            .http
            .get(format!("{}/api/v1/downloads?digest={digest}", reg.base))
            .bearer_auth(&va)
            .send()
            .await
            .unwrap();
        let v: Value = r.json().await.unwrap();
        let repos: Vec<&str> = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["repo"].as_str().unwrap())
            .collect();
        assert_eq!(repos, ["all"]);
        let r = reg
            .http
            .get(format!("{}/api/v1/downloads?digest={digest}", reg.base))
            .bearer_auth(&ta)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            reg.get("/api/v1/downloads").await.status,
            StatusCode::UNAUTHORIZED
        );
        reg.stop().await;
    }
}

/// The 401 bytes are unchanged for a private download path: no log row
/// is written for a refused caller.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_download_writes_no_row() {
    let reg = common::start(Backend::Sqlite).await;
    private_repo(&reg, "internal").await;
    let (_, digest) = reg.publish("internal", "pkg", "1.0").await;
    let r = fetch(&reg, &file("internal"), None).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = fetch(
        &reg,
        &file("internal"),
        Some(&format!("osr_{}", "A".repeat(43))),
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let rows = downloads(&reg, &format!("digest={digest}")).await;
    assert!(rows["items"].as_array().unwrap().is_empty());
    reg.stop().await;
}

/// Crit 4, by person: the audit log finds a user's change by
/// `principal_id` and by the `token_id` the change was made with.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_audit_finds_a_persons_changes_by_user_and_token() {
    for b in common::backends() {
        let reg = common::start(b).await;
        reg.repo("pub").await;
        let (uid, token, tid) = person(
            &reg,
            "maker",
            &[("admin", "default/*")],
            json!([{ "action": "admin", "resource": "default/*" }]),
        )
        .await;
        let (_, other, _) = person(
            &reg,
            "other",
            &[("admin", "default/*")],
            json!([{ "action": "admin", "resource": "default/*" }]),
        )
        .await;
        let start = reg.last_seq().await;
        for (t, name) in [(&token, "by-maker"), (&other, "by-other")] {
            let r = reg
                .http
                .post(format!("{}/api/v1/orgs/default/repos", reg.base))
                .bearer_auth(t)
                .json(&json!({ "name": name, "kind": "hosted", "repo_type": "stub" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::CREATED);
        }
        let made: Vec<Value> = reg
            .events(start)
            .await
            .into_iter()
            .filter(|e| e["principal"]["id"] == uid.as_str())
            .collect();
        assert!(!made.is_empty());
        let want: Vec<i64> = made.iter().map(|e| e["seq"].as_i64().unwrap()).collect();
        for q in [
            format!("principal_id={uid}&after={start}"),
            format!("principal_kind=user&principal_id={uid}&after={start}"),
            format!("token_id={tid}&after={start}"),
        ] {
            let (s, got) = audit(&reg, &reg.token, &q).await;
            assert_eq!(s, StatusCode::OK, "{got}");
            assert_eq!(seqs(&got), want, "{b:?} {q}");
            for item in got["items"].as_array().unwrap() {
                assert_eq!(item["principal"]["token_id"], tid.as_str());
            }
        }
        reg.stop().await;
    }
}

/// `source_ip` (AD-53): the TCP peer unless it is a trusted proxy, then
/// the first untrusted `X-Forwarded-For` hop from the right; a hop the
/// client wrote itself is never believed.
#[tokio::test(flavor = "multi_thread")]
async fn source_ip_believes_only_trusted_proxies() {
    for b in common::backends() {
        for (extra, want) in [
            ("", "127.0.0.1"),
            (
                "[download_log]\ntrust_forwarded = [\"127.0.0.0/8\"]\n",
                "203.0.113.9",
            ),
        ] {
            let reg = common::start_with(b, extra).await;
            private_repo(&reg, "internal").await;
            let (_, digest) = reg.publish("internal", "pkg", "1.0").await;
            let r = reg
                .http
                .get(format!("{}{}", reg.base, file("internal")))
                .bearer_auth(&reg.token)
                .header("x-forwarded-for", "198.51.100.66, 203.0.113.9")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let rows = downloads(&reg, &format!("digest={digest}&aggregates=false")).await;
            assert_eq!(rows["items"][0]["source_ip"], want, "{b:?} {extra:?}");
            reg.stop().await;
        }
    }
}

/// A ranged download is logged with `range: true`; a User-Agent longer
/// than `download_log.client_max` is cut on a character boundary.
#[tokio::test(flavor = "multi_thread")]
async fn rows_record_ranges_and_cut_clients() {
    for b in common::backends() {
        let reg = common::start_with(b, "[download_log]\nclient_max = \"16B\"\n").await;
        private_repo(&reg, "internal").await;
        let (_, digest) = reg.publish("internal", "pkg", "1.0").await;
        // 15 ASCII bytes, then a 2-byte character across the 16-byte cut.
        let ua = format!("{}é-tail", "x".repeat(15));
        let r = reg
            .http
            .get(format!("{}{}", reg.base, file("internal")))
            .bearer_auth(&reg.token)
            .header("range", "bytes=0-3")
            .header("user-agent", ua.as_bytes())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(r.bytes().await.unwrap().len(), 4);
        let rows = downloads(&reg, &format!("digest={digest}&aggregates=false")).await;
        let row = &rows["items"][0];
        assert_eq!(row["range"], true, "{b:?}");
        assert_eq!(row["client"], "x".repeat(15), "{b:?}");
        assert_eq!(row["view"], Value::Null);
        reg.stop().await;
    }
}

fn stored_row(org: &str, repo: &str, at: i64, digest: &str) -> registry_store::DownloadRow {
    let repo: registry_types::id::RepoId = repo.parse().unwrap();
    registry_store::DownloadRow {
        id: registry_types::id::RowId::new(),
        at,
        principal: registry_types::Principal::user("someone", None),
        org_id: org.parse().unwrap(),
        repo_id: repo,
        served_repo_id: repo,
        view: None,
        digest: Some(digest.parse().unwrap()),
        path: "files/pkg/1.0/pkg-1.0.tar.gz".into(),
        decision_id: None,
        client: UA.into(),
        source_ip: "127.0.0.1".into(),
        ranged: false,
    }
}

/// `/downloads` pages over rows the caller cannot see without gaps or
/// repeats, never reads more than its bound per request, and both JSONL
/// exports run past one store page.
#[tokio::test(flavor = "multi_thread")]
async fn searches_page_past_hidden_rows_and_exports_past_one_store_page() {
    use registry_store::{DownloadRepo, LifecycleRepo, NewEvent, Outbox};
    for b in common::backends() {
        let reg = common::start(b).await;
        private_repo(&reg, "seen").await;
        private_repo(&reg, "hidden").await;
        let org = reg.admin_get("/api/v1/orgs/default").await.json()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let id = |r: &str| {
            let reg = &reg;
            let r = r.to_owned();
            async move {
                reg.admin_get(&format!("/api/v1/orgs/default/repos/{r}"))
                    .await
                    .json()["id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            }
        };
        let (seen, hidden) = (id("seen").await, id("hidden").await);
        let (_, admin, _) = person(
            &reg,
            "seen-admin",
            &[("repository_maintainer", "default/seen")],
            json!([{ "action": "admin", "resource": "default/seen" }]),
        )
        .await;
        let digest = format!("sha256:{}", "cd".repeat(32));
        let store = reg.state().store.clone();
        let t0 = registry_types::time::now_ms() - 3_600_000;

        // Mixed: hidden rows between visible ones.
        let mut rows = Vec::new();
        for i in 0..12 {
            let r = if i % 3 == 1 { &seen } else { &hidden };
            rows.push(stored_row(&org, r, t0 + i, &digest));
        }
        store.insert_downloads(&rows).await.unwrap();
        let page = |cursor: Option<String>, extra: String| {
            let (reg, admin, digest) = (&reg, &admin, &digest);
            async move {
                let mut url = format!(
                    "{}/api/v1/downloads?digest={digest}&limit=1&aggregates=false{extra}",
                    reg.base
                );
                if let Some(c) = cursor {
                    url.push_str(&format!("&cursor={c}"));
                }
                let r = reg.http.get(url).bearer_auth(admin).send().await.unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                r.json::<Value>().await.unwrap()
            }
        };
        let walk = |extra: String| async move {
            let (mut got, mut cursor, mut pages) = (Vec::new(), None, 0);
            loop {
                let v = page(cursor, extra.clone()).await;
                got.extend(v["items"].as_array().unwrap().iter().cloned());
                pages += 1;
                assert!(pages < 100, "paging ends");
                match v["next_cursor"].as_str() {
                    Some(c) => cursor = Some(c.to_owned()),
                    None => break,
                }
            }
            got
        };
        let got = walk(String::new()).await;
        assert_eq!(got.len(), 4, "{b:?}: the visible rows only");
        assert!(got.iter().all(|r| r["repo"] == "seen"));
        let ats: Vec<&str> = got.iter().map(|r| r["at"].as_str().unwrap()).collect();
        let mut sorted = ats.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(ats, sorted, "in order, no repeats");

        // More hidden rows than one request reads, then a visible one:
        // a short page with a cursor, and the walk still finds it.
        let t1 = t0 + 1_000;
        let many: Vec<_> = (0..5_100)
            .map(|i| stored_row(&org, &hidden, t1 + i, &digest))
            .collect();
        for chunk in many.chunks(1_000) {
            store.insert_downloads(chunk).await.unwrap();
        }
        store
            .insert_downloads(&[stored_row(&org, &seen, t1 + 10_000, &digest)])
            .await
            .unwrap();
        let from = format!("&from={}", registry_types::time::rfc3339(t1));
        let first = page(None, from.clone()).await;
        assert!(first["items"].as_array().unwrap().is_empty(), "{b:?}");
        assert!(first["next_cursor"].is_string(), "the bound stops the page");
        let late = walk(from).await;
        assert_eq!(late.len(), 1, "{b:?}");
        assert_eq!(walk(String::new()).await.len(), 5, "{b:?}");

        // The JSONL export of more than one store page (500 rows) holds
        // every row once, in order, as the paged JSON does.
        let export = reg
            .http
            .get(format!(
                "{}/api/v1/downloads?digest={digest}&format=jsonl",
                reg.base
            ))
            .bearer_auth(&reg.token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let lines: Vec<Value> = export
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 12 + 5_100 + 1, "{b:?}");
        let mut paged = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut q = format!("digest={digest}&limit=500&aggregates=false");
            if let Some(c) = &cursor {
                q.push_str(&format!("&cursor={c}"));
            }
            let v = downloads(&reg, &q).await;
            paged.extend(v["items"].as_array().unwrap().iter().cloned());
            match v["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_owned()),
                None => break,
            }
        }
        assert_eq!(lines, paged, "{b:?}");

        // The audit export past one store page (1000 events).
        let start = reg.last_seq().await;
        let mut ob = Outbox::new();
        let who = registry_types::Principal::user("bulk", None);
        for i in 0..1_100 {
            ob.event(NewEvent::new(
                "role.granted",
                &who,
                "role_binding",
                format!("rb-{i}"),
                json!({ "n": i }),
            ));
        }
        store
            .write_outbox(ob, registry_types::time::now_ms())
            .await
            .unwrap();
        let text = reg
            .http
            .get(format!(
                "{}/api/v1/audit?principal_id=bulk&after={start}&format=jsonl",
                reg.base
            ))
            .bearer_auth(&reg.token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let seqs: Vec<i64> = text
            .lines()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["seq"]
                    .as_i64()
                    .unwrap()
            })
            .collect();
        assert_eq!(seqs.len(), 1_100, "{b:?}");
        assert!(seqs.windows(2).all(|w| w[0] < w[1]), "in seq order, once");
        reg.stop().await;
    }
}

/// Story 2.2 review F8: a `/downloads` JSON page carries at most 1000
/// aggregates, by day then repository, and says `aggregates_truncated`;
/// the JSONL export holds every one.
#[tokio::test(flavor = "multi_thread")]
async fn the_aggregates_of_a_page_are_capped_and_the_export_holds_them_all() {
    use registry_store::{DownloadAgg, DownloadRepo};
    for b in common::backends() {
        let reg = common::start(b).await;
        reg.repo("pub").await;
        let repo_id: registry_types::id::RepoId =
            reg.admin_get("/api/v1/orgs/default/repos/pub").await.json()["id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
        let store = reg.state().store.clone();
        let agg = |i: usize| DownloadAgg {
            day: format!("2026-{:02}-{:02}", 1 + i / 28 % 12, 1 + i % 28),
            repo_id,
            digest: format!("sha256:{i:064x}").parse().unwrap(),
            decision_id: None,
            count: 1,
        };
        let few: Vec<DownloadAgg> = (0..3).map(agg).collect();
        store.add_download_counts(&few).await.unwrap();
        let v = downloads(&reg, "repo=default/pub").await;
        assert_eq!(v["aggregates"].as_array().unwrap().len(), 3, "{b:?}");
        assert_eq!(v["aggregates_truncated"], false);

        let many: Vec<DownloadAgg> = (3..1_205).map(agg).collect();
        store.add_download_counts(&many).await.unwrap();
        let v = downloads(&reg, "repo=default/pub").await;
        let aggs = v["aggregates"].as_array().unwrap();
        assert_eq!(aggs.len(), 1_000, "{b:?}");
        assert_eq!(v["aggregates_truncated"], true);
        let days: Vec<&str> = aggs.iter().map(|a| a["day"].as_str().unwrap()).collect();
        assert!(days.windows(2).all(|w| w[0] <= w[1]), "by day");

        let export = reg
            .http
            .get(format!(
                "{}/api/v1/downloads?repo=default/pub&format=jsonl",
                reg.base
            ))
            .bearer_auth(&reg.token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let lines: Vec<Value> = export
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 1_205, "{b:?}: the export is complete");
        assert!(lines.iter().all(|l| l["kind"] == "aggregate"));
        reg.stop().await;
    }
}

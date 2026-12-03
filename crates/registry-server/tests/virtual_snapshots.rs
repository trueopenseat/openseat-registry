//! Story 1.3 acceptance criteria 1–7, end to end through HTTP, on SQLite
//! and Postgres (`REGISTRY_TEST_POSTGRES_URL`): virtual repositories
//! (first member holding a name wins, save-time rules, allowlists) and
//! dated snapshots (the day closes once, dated views show history, the
//! download gate stays live, before-observation is an error).

#![cfg(feature = "test-fixtures")]

mod common;

use common::upstream::StubUpstream;
use common::{Backend, Reg, Resp, backends, config_text, start_external, start_text_clocked};
use registry_types::time::{DAY_MS, OffsetClock, parse_utc_date, utc_date};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

/// The day the history tests run on (any past day works).
const DAY: &str = "2030-03-10";
const HOUR: i64 = 3_600_000;

fn midnight() -> i64 {
    parse_utc_date(DAY).unwrap()
}

fn versions(doc: &Value) -> Vec<String> {
    doc["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["version"].as_str().unwrap().to_owned())
        .collect()
}

fn file(repo: &str, name: &str, version: &str) -> String {
    format!("/default/{repo}/files/{name}/{version}/{name}-{version}.tar.gz")
}

/// A refusal in the stub type's shape, with the code in the header.
fn refused(r: &Resp, status: StatusCode, code: &str) {
    assert_eq!(r.status, status, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.header("x-openseat-error"), Some(code));
    assert_eq!(
        r.json()["code"],
        code,
        "the stub type's shape (the envelope)"
    );
}

/// A registry whose clock reads `DAY` 22:00 UTC, its scheduler running.
async fn at_day(b: Backend) -> (Reg, Arc<OffsetClock>) {
    let clock = Arc::new(OffsetClock::at(midnight() + 22 * HOUR));
    let dir = tempfile::tempdir().unwrap();
    let text = config_text(b, dir.path()).await;
    let reg = start_text_clocked(
        b,
        dir,
        &text,
        registry_server::app::type_registry(),
        clock.clone(),
    )
    .await;
    (reg, clock)
}

/// Crit 1: hosted `internal` before proxy `upstream`, both holding `pkg`:
/// the virtual lists and serves only internal's versions; a package only
/// upstream holds resolves from upstream.
#[tokio::test(flavor = "multi_thread")]
async fn crit1_the_first_member_holding_a_name_wins() {
    for b in backends() {
        let up = StubUpstream::start().await;
        let reg = start_external(b, "").await;
        let _adapter = reg.spawn_adapter();
        up.add_stub("pkg", "9.0", None, 0);
        let other = up.add_stub("other", "1.0", None, 0);
        reg.repo("internal").await;
        reg.proxy("upstream", &up.url, json!({})).await;
        reg.publish("internal", "pkg", "1.0").await;
        let r = reg
            .create_virtual("all", &["internal", "upstream"], json!({}))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(
            r.json()["effective"]["members"],
            json!(["internal", "upstream"])
        );
        reg.settle().await;

        let docs = up.doc_hits();
        let doc = reg.get("/default/all/simple/pkg/").await;
        assert_eq!(doc.status, StatusCode::OK, "{}", doc.json());
        assert_eq!(versions(&doc.json()), ["1.0"], "no versions merged");
        assert_eq!(
            doc.json()["files"][0]["url"],
            "/default/all/files/pkg/1.0/pkg-1.0.tar.gz"
        );
        assert_eq!(up.doc_hits(), docs, "a hosted hit never asks the upstream");
        let internal = reg.get(&file("internal", "pkg", "1.0")).await;
        let through = reg.get(&file("all", "pkg", "1.0")).await;
        assert_eq!(through.status, StatusCode::OK);
        assert_eq!(through.body, internal.body);
        let files = up.file_hits();
        let shadowed = reg.get(&file("all", "pkg", "9.0")).await;
        refused(&shadowed, StatusCode::NOT_FOUND, "artifact.not_found");
        assert_eq!(up.file_hits(), files, "the shadowed upstream is not read");
        // The proxy itself still has its own pkg.
        let own = reg.get("/default/upstream/simple/pkg/").await;
        assert_eq!(versions(&own.json()), ["9.0"]);

        // Only upstream holds `other`: it resolves there, first fetch and
        // all.
        let doc = reg.get("/default/all/simple/other/").await;
        assert_eq!(doc.status, StatusCode::OK, "{}", doc.json());
        assert_eq!(versions(&doc.json()), ["1.0"]);
        // As on the proxy's own path, the index read through the virtual
        // pre-scans the winner's newest version (AD-38), before any
        // download asks for it.
        let d = reg
            .wait_file_state("upstream", "other", "1.0", "published")
            .await;
        let staged = reg
            .events(0)
            .await
            .into_iter()
            .find(|e| e["type"] == "artifact.staged" && e["payload"]["decision_id"] == d["id"])
            .unwrap();
        assert_eq!(staged["payload"]["source"], "prescan");
        let r = reg.get(&file("all", "other", "1.0")).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.body, other);
        reg.settle().await;
        let root = reg.get("/default/all/simple/").await.json();
        assert_eq!(root["packages"], json!(["other", "pkg"]));
        let listed = reg
            .get("/api/v1/orgs/default/repos/all/packages")
            .await
            .json();
        let names: Vec<&str> = listed["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["other", "pkg"]);
        let missing = reg.get("/default/all/simple/ghost/").await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND);
        reg.stop().await;
        up.stop();
    }
}

/// Crit 2: a member of another type, a private member of a public virtual,
/// a virtual member and an unknown member are refused at save, and nothing
/// changes; a member cannot turn private under a public virtual either.
#[tokio::test(flavor = "multi_thread")]
async fn crit2_virtual_rules_are_enforced_at_save() {
    for b in backends() {
        let mut types = registry_server::app::type_registry();
        types.register(Arc::new(registry_testkit::StubType::named("other")));
        let dir = tempfile::tempdir().unwrap();
        let text = config_text(b, dir.path()).await;
        let reg = common::start_text_with_types(b, dir, &text, types).await;
        reg.repo("a").await;
        let create = |name: &str, kind: &str, repo_type: &str, visibility: &str, config: Value| json!({ "name": name, "kind": kind, "repo_type": repo_type, "visibility": visibility, "config": config });
        for (name, t, vis) in [("o", "other", "public"), ("p", "stub", "private")] {
            let r = reg
                .post(
                    "/api/v1/orgs/default/repos",
                    create(name, "hosted", t, vis, json!({})),
                )
                .await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        }
        let seq = reg.last_seq().await;
        for (members, code, member) in [
            (json!(["a", "o"]), "repo.member_type_mismatch", "o"),
            (
                json!(["a", "p"]),
                "repo.private_member_in_public_virtual",
                "p",
            ),
            (json!(["ghost"]), "repo.member_not_found", "ghost"),
        ] {
            let r = reg
                .post(
                    "/api/v1/orgs/default/repos",
                    create(
                        "v",
                        "virtual",
                        "stub",
                        "public",
                        json!({ "members": members }),
                    ),
                )
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{members}");
            assert_eq!(r.json()["code"], code);
            assert_eq!(r.json()["detail"]["member"], member);
        }
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                create(
                    "v",
                    "virtual",
                    "stub",
                    "public",
                    json!({ "members": ["a", "a"] }),
                ),
            )
            .await;
        assert_eq!(r.json()["detail"]["field"], "config.members");
        assert_eq!(reg.last_seq().await, seq, "nothing was written");
        assert_eq!(
            reg.admin_get("/api/v1/orgs/default/repos/v").await.status,
            StatusCode::NOT_FOUND
        );

        // A private virtual may list a private member; a virtual member is
        // refused (flat, AD-45).
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                create(
                    "pv",
                    "virtual",
                    "stub",
                    "private",
                    json!({ "members": ["p", "a"] }),
                ),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                create(
                    "nested",
                    "virtual",
                    "stub",
                    "private",
                    json!({ "members": ["pv"] }),
                ),
            )
            .await;
        assert_eq!(r.json()["code"], "repo.nested_virtual");

        // Editing: the same rules, and nothing changes on refusal.
        let r = reg.create_virtual("pub", &["a"], json!({})).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let rev = r.json()["revision"].clone();
        let seq = reg.last_seq().await;
        for (patch, code) in [
            (
                json!({ "revision": rev, "config": { "members": ["a", "o"] } }),
                "repo.member_type_mismatch",
            ),
            (
                json!({ "revision": rev, "config": { "members": ["a", "p"] } }),
                "repo.private_member_in_public_virtual",
            ),
        ] {
            let r = reg
                .send_patch("/api/v1/orgs/default/repos/pub", patch)
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST);
            assert_eq!(r.json()["code"], code);
        }
        let pv_rev =
            reg.admin_get("/api/v1/orgs/default/repos/pv").await.json()["revision"].clone();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/pv",
                json!({ "revision": pv_rev, "visibility": "public" }),
            )
            .await;
        assert_eq!(r.json()["code"], "repo.private_member_in_public_virtual");
        let a = reg.get("/api/v1/orgs/default/repos/a").await.json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/a",
                json!({ "revision": a["revision"], "visibility": "private" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(r.json()["code"], "repo.private_member_in_public_virtual");
        assert_eq!(r.json()["detail"]["virtual"], "pub");
        assert_eq!(reg.last_seq().await, seq, "nothing was written");
        let stored = reg.get("/api/v1/orgs/default/repos/pub").await.json();
        assert_eq!(
            (
                stored["revision"].clone(),
                stored["config"]["members"].clone()
            ),
            (rev.clone(), json!(["a"]))
        );

        // A valid edit replaces the members in order.
        reg.repo("b").await;
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/pub",
                json!({ "revision": rev, "config": { "members": ["b", "a"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["effective"]["members"], json!(["b", "a"]));
        reg.stop().await;
    }
}

/// Crit 3: the virtual's allowlist excludes `blocked`, which its member
/// allows: not listed nor served through the virtual, still through the
/// member; a member's own allowlist narrows what it gives a virtual.
#[tokio::test(flavor = "multi_thread")]
async fn crit3_allowlists_intersect() {
    for b in backends() {
        let reg = common::start(b).await;
        reg.repo("internal").await;
        reg.publish("internal", "blocked", "1.0").await;
        reg.publish("internal", "pkg", "1.0").await;
        let r = reg
            .create_virtual("v", &["internal"], json!({ "allowlist": ["pkg*", "x?z"] }))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.settle().await;
        let root = reg.get("/default/v/simple/").await.json();
        assert_eq!(root["packages"], json!(["pkg"]));
        let doc = reg.get("/default/v/simple/blocked/").await;
        assert_eq!(doc.status, StatusCode::NOT_FOUND);
        refused(
            &reg.get(&file("v", "blocked", "1.0")).await,
            StatusCode::NOT_FOUND,
            "artifact.not_found",
        );
        assert_eq!(
            reg.get(&file("v", "pkg", "1.0")).await.status,
            StatusCode::OK
        );
        // Through the member it stays available.
        assert_eq!(
            versions(
                &reg.wait_json("/default/internal/simple/blocked/", |v| v["files"]
                    .is_array())
                    .await
            ),
            ["1.0"]
        );
        assert_eq!(
            reg.get(&file("internal", "blocked", "1.0")).await.status,
            StatusCode::OK
        );

        // A member whose own allowlist leaves `pkg` out gives the virtual
        // only what it allows.
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "narrow", "kind": "hosted", "repo_type": "stub", "config": { "allowlist": ["blocked"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
        reg.publish("narrow", "blocked", "2.0").await;
        reg.publish("narrow", "pkg", "2.0").await;
        let r = reg
            .create_virtual("w", &["narrow", "internal"], json!({}))
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
        reg.settle().await;
        assert_eq!(
            versions(&reg.get("/default/w/simple/blocked/").await.json()),
            ["2.0"],
            "narrow allows blocked and holds it first"
        );
        assert_eq!(
            versions(&reg.get("/default/w/simple/pkg/").await.json()),
            ["1.0"],
            "narrow does not allow pkg: internal resolves it"
        );
        refused(
            &reg.get(&file("w", "pkg", "2.0")).await,
            StatusCode::NOT_FOUND,
            "artifact.not_found",
        );
        reg.stop().await;
    }
}

/// Crit 4: packages published before and after 00:00 UTC with the
/// scheduler stopped across midnight; when it starts and ticks it closes
/// that day once, with `last_seq` the highest event before midnight, and a
/// second tick changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn crit4_a_day_closes_once_after_a_stopped_scheduler() {
    for b in backends() {
        let clock = Arc::new(OffsetClock::at(midnight() + 23 * HOUR));
        let dir = tempfile::tempdir().unwrap();
        let both = config_text(b, dir.path()).await;
        let serve_only = both.replacen(
            "listen = \"127.0.0.1:0\"",
            "listen = \"127.0.0.1:0\"\nroles = [\"serve\"]",
            1,
        );
        let types = registry_server::app::type_registry;
        let mut reg = start_text_clocked(b, dir, &both, types(), clock.clone()).await;
        reg.repo("h").await;
        reg.publish("h", "early", "1.0").await;
        let before = reg.last_seq().await;

        // The scheduler is off across midnight; uploads still publish.
        let dir = std::mem::replace(&mut reg.dir, tempfile::tempdir().unwrap());
        reg.stop().await;
        clock.set(midnight() + DAY_MS + HOUR / 2);
        let mut reg = start_text_clocked(b, dir, &serve_only, types(), clock.clone()).await;
        reg.publish("h", "late", "1.0").await;
        assert!(reg.last_seq().await > before);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let none = reg.get("/api/v1/snapshots").await.json();
        assert_eq!(
            none["items"],
            json!([]),
            "nothing closes without a scheduler"
        );

        let dir = std::mem::replace(&mut reg.dir, tempfile::tempdir().unwrap());
        reg.stop().await;
        let reg = start_text_clocked(b, dir, &both, types(), clock.clone()).await;
        let closed = reg.wait_closed(DAY).await;
        let events = reg.events(0).await;
        let last_before = events
            .iter()
            .filter(|e| e["type"] != "snapshot.closed")
            .filter(|e| {
                let at = e["at"].as_str().unwrap();
                at < format!("{}T00:00:00.000Z", utc_date(midnight() + DAY_MS)).as_str()
            })
            .map(|e| e["seq"].as_i64().unwrap())
            .max()
            .unwrap();
        assert_eq!(closed["last_seq"], last_before);
        assert_eq!(closed["last_seq"], before, "the last event before midnight");
        // A second tick (and a third) changes nothing.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let days = reg.get("/api/v1/snapshots").await.json();
        assert_eq!(days["items"].as_array().unwrap().len(), 1);
        assert_eq!(days["items"][0], closed);
        let closes: Vec<Value> = reg
            .events(0)
            .await
            .into_iter()
            .filter(|e| e["type"] == "snapshot.closed")
            .collect();
        assert_eq!(closes.len(), 1, "one snapshot.closed");
        assert_eq!(closes[0]["payload"]["date"], DAY);
        assert_eq!(closes[0]["payload"]["last_seq"], before);

        // listSnapshotDays filters by `from` and `to` (strict dates).
        let next = utc_date(midnight() + DAY_MS);
        clock.set(midnight() + 2 * DAY_MS + HOUR / 2);
        reg.wait_closed(&next).await;
        let all = reg.get("/api/v1/snapshots").await.json();
        assert_eq!(all["items"][0]["date"], DAY);
        assert_eq!(all["items"][1]["date"], next);
        let from = format!("/api/v1/snapshots?from={next}");
        let r = reg.get(&from).await.json();
        assert_eq!(r["items"].as_array().unwrap().len(), 1);
        assert_eq!(r["items"][0]["date"], next);
        let r = reg.get(&format!("/api/v1/snapshots?to={DAY}")).await.json();
        assert_eq!(r["items"].as_array().unwrap().len(), 1);
        assert_eq!(r["items"][0]["date"], DAY);
        for (q, field) in [("from=2030-3-10", "from"), ("to=yesterday", "to")] {
            let r = reg.get(&format!("/api/v1/snapshots?{q}")).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{q}");
            assert_eq!(r.json()["code"], "request.invalid");
            assert_eq!(r.json()["detail"]["field"], field);
        }
        reg.stop().await;
    }
}

/// Publishes `pkg` 1.0 into hosted `h` (listed by virtual `v`) on `DAY`,
/// then after midnight `pkg` 2.0 and `newer` 1.0, and waits for the close.
/// Returns the decision id of `pkg` 1.0.
async fn history(reg: &Reg, clock: &OffsetClock) -> String {
    reg.repo("h").await;
    let r = reg.create_virtual("v", &["h"], json!({})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    let (one, _) = reg.publish("h", "pkg", "1.0").await;
    clock.set(midnight() + DAY_MS + HOUR);
    reg.publish("h", "pkg", "2.0").await;
    reg.publish("h", "newer", "1.0").await;
    reg.wait_closed(DAY).await;
    one
}

/// Crit 5: a closed day's dated view, for a hosted and a virtual
/// repository, lists exactly the memberships open at its `last_seq`; a
/// repeat request is served from the cached content-addressed doc.
#[tokio::test(flavor = "multi_thread")]
async fn crit5_dated_views_show_history() {
    for b in backends() {
        let (reg, clock) = at_day(b).await;
        history(&reg, &clock).await;
        for repo in ["h", "v"] {
            // (A hosted repository's live docs render in the background.)
            let live = reg
                .wait_json(&format!("/default/{repo}/simple/pkg/"), |v| {
                    v["files"].as_array().is_some_and(|f| f.len() == 2)
                })
                .await;
            assert_eq!(versions(&live), ["1.0", "2.0"], "{repo} now");
            let path = format!("/default/{repo}@{DAY}/simple/pkg/");
            let dated = reg.get(&path).await;
            assert_eq!(dated.status, StatusCode::OK, "{}", dated.json());
            assert_eq!(versions(&dated.json()), ["1.0"], "{repo}@{DAY}");
            assert_eq!(
                dated.json()["files"][0]["url"],
                format!("/default/{repo}@{DAY}/files/pkg/1.0/pkg-1.0.tar.gz")
            );
            let root = reg.get(&format!("/default/{repo}@{DAY}/simple/")).await;
            assert_eq!(
                root.json()["packages"],
                json!(["pkg"]),
                "later publications absent"
            );
            let newer = reg
                .get(&format!("/default/{repo}@{DAY}/simple/newer/"))
                .await;
            assert_eq!(newer.status, StatusCode::NOT_FOUND);

            // Again: the same content-addressed doc, from the cache.
            let renders = reg.state().repos.view_renders();
            let again = reg.get(&path).await;
            assert_eq!(again.body, dated.body);
            let tag = dated.header("etag").unwrap();
            assert_eq!(again.header("etag"), Some(tag));
            assert_eq!(reg.state().repos.view_renders(), renders, "no render");
            let not_modified = reg.get_with(&path, &[("if-none-match", tag)]).await;
            assert_eq!(not_modified.status, StatusCode::NOT_MODIFIED);

            // Downloads: what the day held, and nothing it did not.
            let r = reg
                .get(&format!(
                    "/default/{repo}@{DAY}/files/pkg/1.0/pkg-1.0.tar.gz"
                ))
                .await;
            assert_eq!(r.status, StatusCode::OK);
            // An authenticated dated download is logged with its view
            // (AD-53), the member that held it as the served repository.
            let path = format!("/default/{repo}@{DAY}/files/pkg/1.0/pkg-1.0.tar.gz");
            assert_eq!(reg.admin_get(&path).await.status, StatusCode::OK);
            let rows = reg
                .admin_get(&format!(
                    "/api/v1/downloads?repo=default/{repo}&aggregates=false"
                ))
                .await
                .json();
            let rows = rows["items"].as_array().unwrap();
            assert_eq!(rows.len(), 1, "{repo}: {rows:?}");
            assert_eq!(rows[0]["view"], DAY);
            assert_eq!(rows[0]["repo"], repo);
            assert_eq!(rows[0]["served_repo"], "h");
            assert_eq!(rows[0]["path"], "files/pkg/1.0/pkg-1.0.tar.gz");
            refused(
                &reg.get(&format!(
                    "/default/{repo}@{DAY}/files/pkg/2.0/pkg-2.0.tar.gz"
                ))
                .await,
                StatusCode::NOT_FOUND,
                "artifact.not_found",
            );
        }
        // Dated paths are read-only.
        let r = reg
            .put(
                &format!("/default/h@{DAY}/upload/pkg/3.0/pkg-3.0.tar.gz"),
                registry_testkit::stub_archive("pkg", "3.0", None, None),
                &[],
            )
            .await;
        refused(&r, StatusCode::NOT_FOUND, "request.not_found");
        // Date rules.
        refused(
            &reg.get("/default/h@2030-3-10/simple/").await,
            StatusCode::BAD_REQUEST,
            "snapshot.invalid_date",
        );
        let today = utc_date(midnight() + DAY_MS);
        let r = reg.get(&format!("/default/h@{today}/simple/")).await;
        refused(&r, StatusCode::NOT_FOUND, "snapshot.not_closed");
        assert_eq!(r.json()["detail"]["last_closed"], DAY);
        // Hosted and virtual repositories are observed from the day they
        // were created (AD-39): the day before is before observation.
        let before = utc_date(midnight() - DAY_MS);
        for repo in ["h", "v"] {
            let r = reg.get(&format!("/default/{repo}@{before}/simple/")).await;
            refused(&r, StatusCode::NOT_FOUND, "snapshot.before_observation");
            assert_eq!(r.json()["detail"]["observed_from"], DAY);
        }
        reg.stop().await;
    }
}

/// Crit 6: a version published before the day and quarantined after it
/// through the lifecycle service stays listed in the dated index, and every
/// download of it — current, dated, virtual, virtual dated — is refused
/// with the type's error shape.
#[tokio::test(flavor = "multi_thread")]
async fn crit6_the_download_gate_is_live() {
    for b in backends() {
        let (reg, clock) = at_day(b).await;
        let one = history(&reg, &clock).await;
        let r = reg.transition(&one, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(r.json()["state"], "quarantined");
        for repo in ["h", "v"] {
            let dated = reg.get(&format!("/default/{repo}@{DAY}/simple/pkg/")).await;
            assert_eq!(versions(&dated.json()), ["1.0"], "the index is history");
            let live = reg
                .wait_json(&format!("/default/{repo}/simple/pkg/"), |v| {
                    versions(v) == ["2.0"]
                })
                .await;
            assert_eq!(versions(&live), ["2.0"]);
            for path in [
                file(repo, "pkg", "1.0"),
                format!("/default/{repo}@{DAY}/files/pkg/1.0/pkg-1.0.tar.gz"),
            ] {
                let r = reg.get(&path).await;
                refused(&r, StatusCode::FORBIDDEN, "artifact.quarantined");
                assert_eq!(r.json()["detail"]["reason"], "lifecycle.admin_quarantine");
            }
        }
        // A package whose only version is quarantined: the member still
        // holds the name (F2), and its gate names the quarantine.
        reg.publish("h", "solo", "1.0").await;
        let solo = reg.files("h", "solo").await[0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        reg.transition(&solo, "quarantine").await;
        refused(
            &reg.get(&file("v", "solo", "1.0")).await,
            StatusCode::FORBIDDEN,
            "artifact.quarantined",
        );
        reg.stop().await;
    }
}

/// Crit 7: a proxy first observed on `DAY`; reading the day before gets
/// `snapshot.before_observation` in the type's shape and no upstream is
/// contacted.
#[tokio::test(flavor = "multi_thread")]
async fn crit7_before_observation_is_an_error() {
    for b in backends() {
        let up = StubUpstream::start().await;
        up.add_stub("pkg", "1.0", None, 0);
        let (reg, clock) = at_day(b).await;
        let _ = reg.proxy("px", &up.url, json!({})).await;
        let _ = reg.proxy("never", &up.url, json!({})).await;
        let created = reg.get("/api/v1/orgs/default/repos/px").await.json();
        assert_eq!(created["effective"]["observed_from"], Value::Null);
        let doc = reg.get("/default/px/simple/pkg/").await;
        assert_eq!(doc.status, StatusCode::OK, "{}", doc.json());
        let px = reg.get("/api/v1/orgs/default/repos/px").await.json();
        assert_eq!(px["effective"]["observed_from"], DAY);
        // The index read pre-scans pkg 1.0; let it publish on the day.
        reg.wait_file_state("px", "pkg", "1.0", "published").await;
        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;

        let (docs, files) = (up.doc_hits(), up.file_hits());
        let before = utc_date(midnight() - DAY_MS);
        for path in [
            format!("/default/px@{before}/simple/pkg/"),
            format!("/default/px@{before}/simple/"),
            format!("/default/px@{before}/files/pkg/1.0/pkg-1.0.tar.gz"),
            format!("/default/never@{DAY}/simple/pkg/"),
        ] {
            let r = reg.get(&path).await;
            refused(&r, StatusCode::NOT_FOUND, "snapshot.before_observation");
        }
        let r = reg.get(&format!("/default/px@{before}/simple/pkg/")).await;
        assert_eq!(r.json()["detail"]["observed_from"], DAY);
        assert_eq!(
            (up.doc_hits(), up.file_hits()),
            (docs, files),
            "no upstream contact"
        );
        // The observed day itself is a view: the index read pre-scanned
        // pkg 1.0, published that day.
        let r = reg.get(&format!("/default/px@{DAY}/simple/")).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.json()["packages"], json!(["pkg"]));
        // Its package doc too, although the proxy's observation of pkg is
        // past metadata_ttl now: a dated read never refreshes from the
        // upstream nor pre-scans (OQ-5).
        let r = reg.get(&format!("/default/px@{DAY}/simple/pkg/")).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(versions(&r.json()), ["1.0"]);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            (up.doc_hits(), up.file_hits()),
            (docs, files),
            "no upstream contact"
        );
        reg.stop().await;
        up.stop();
    }
}

/// Review (F1): a member that cannot tell whether it holds a name (its
/// upstream is unreachable) ends the search with its error; a later member
/// does not win the name in its place. Once the upstream answers that it
/// has no such package, the later member resolves it.
#[tokio::test(flavor = "multi_thread")]
async fn an_undecidable_member_does_not_yield_to_a_later_one() {
    for b in backends() {
        let up = StubUpstream::start().await;
        let reg = common::start(b).await;
        reg.repo("internal").await;
        reg.publish("internal", "pkg", "1.0").await;
        reg.proxy("mirror", &up.url, json!({})).await;
        let r = reg
            .create_virtual("v", &["mirror", "internal"], json!({}))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        up.set_down(true);
        for path in ["/default/v/simple/pkg/".to_owned(), file("v", "pkg", "1.0")] {
            let r = reg.get(&path).await;
            refused(&r, StatusCode::BAD_GATEWAY, "proxy.upstream_unreachable");
        }
        up.set_down(false);
        let doc = reg.get("/default/v/simple/pkg/").await;
        assert_eq!(doc.status, StatusCode::OK, "{}", doc.json());
        assert_eq!(versions(&doc.json()), ["1.0"]);
        assert_eq!(
            reg.get(&file("v", "pkg", "1.0")).await.status,
            StatusCode::OK
        );
        reg.stop().await;
        up.stop();
    }
}

/// Review (F8, F10): a dated virtual over two members, each with an
/// allowlist in play, resolves every name to the first member holding it
/// on the day, inside the virtual's allowlist and the member's; after the
/// virtual's members and allowlists change, its dated index and dated
/// downloads still show the day's configuration (F4) and agree.
#[tokio::test(flavor = "multi_thread")]
async fn dated_virtuals_resolve_members_in_order_inside_allowlists() {
    for b in backends() {
        let (reg, clock) = at_day(b).await;
        reg.repo("second").await;
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "first", "kind": "hosted", "repo_type": "stub",
                        "config": { "allowlist": ["pkg", "blocked"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        for (repo, name, version) in [
            ("first", "pkg", "1.0"),
            ("first", "blocked", "1.0"),
            ("first", "extra", "1.0"),
            ("second", "pkg", "2.0"),
            ("second", "extra", "2.0"),
            ("second", "blocked", "2.0"),
        ] {
            reg.publish(repo, name, version).await;
        }
        let r = reg
            .create_virtual(
                "w",
                &["first", "second"],
                json!({ "allowlist": ["pkg", "extra"] }),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let rev = r.json()["revision"].clone();
        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;

        let dated = format!("/default/w@{DAY}");
        let root = reg.get(&format!("{dated}/simple/")).await;
        assert_eq!(root.json()["packages"], json!(["extra", "pkg"]));
        let pkg = reg.get(&format!("{dated}/simple/pkg/")).await;
        assert_eq!(versions(&pkg.json()), ["1.0"], "first holds pkg");
        let extra = reg.get(&format!("{dated}/simple/extra/")).await;
        assert_eq!(
            versions(&extra.json()),
            ["2.0"],
            "first's allowlist leaves extra to second"
        );
        let blocked = reg.get(&format!("{dated}/simple/blocked/")).await;
        assert_eq!(
            blocked.status,
            StatusCode::NOT_FOUND,
            "the virtual's allowlist"
        );
        for (name, version, status) in [
            ("pkg", "1.0", StatusCode::OK),
            ("pkg", "2.0", StatusCode::NOT_FOUND),
            ("extra", "2.0", StatusCode::OK),
            ("extra", "1.0", StatusCode::NOT_FOUND),
            ("blocked", "1.0", StatusCode::NOT_FOUND),
            ("blocked", "2.0", StatusCode::NOT_FOUND),
        ] {
            let r = reg
                .get(&format!(
                    "{dated}/files/{name}/{version}/{name}-{version}.tar.gz"
                ))
                .await;
            if status == StatusCode::OK {
                assert_eq!(r.status, status, "{name} {version}");
            } else {
                refused(&r, status, "artifact.not_found");
            }
        }

        // The configuration changes after the day (F4): members reordered,
        // the virtual's allowlist and a member's narrowed. The live view
        // follows; the day still resolves through the configuration in
        // force at its last_seq, and its files download with the bytes it
        // names.
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/w",
                json!({ "revision": rev, "config": { "members": ["second", "first"], "allowlist": ["pkg"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let first = reg.get("/api/v1/orgs/default/repos/first").await.json();
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/first",
                json!({ "revision": first["revision"], "config": { "allowlist": ["blocked"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        reg.settle().await;
        let live = reg.get("/default/w/simple/pkg/").await;
        assert_eq!(versions(&live.json()), ["2.0"], "live: second first now");
        let live = reg.get("/default/w/simple/").await;
        assert_eq!(live.json()["packages"], json!(["pkg"]));

        let root = reg.get(&format!("{dated}/simple/")).await;
        assert_eq!(root.json()["packages"], json!(["extra", "pkg"]));
        let doc = reg.get(&format!("{dated}/simple/pkg/")).await.json();
        assert_eq!(versions(&doc), ["1.0"], "the day's members and order");
        let extra = reg.get(&format!("{dated}/simple/extra/")).await;
        assert_eq!(versions(&extra.json()), ["2.0"], "the day's allowlists");
        for f in doc["files"].as_array().unwrap() {
            let r = reg.get(f["url"].as_str().unwrap()).await;
            assert_eq!(r.status, StatusCode::OK, "{f}");
            assert_eq!(common::sha256_hex(&r.body), f["sha256"].as_str().unwrap());
        }
        refused(
            &reg.get(&format!("{dated}/files/pkg/2.0/pkg-2.0.tar.gz"))
                .await,
            StatusCode::NOT_FOUND,
            "artifact.not_found",
        );
        reg.stop().await;
    }
}

/// Review (F12): a yank and an unyank in a member show in a live virtual's
/// document (the view key covers `yanked`).
#[tokio::test(flavor = "multi_thread")]
async fn a_yank_shows_through_a_live_virtual() {
    for b in backends() {
        let reg = common::start(b).await;
        reg.repo("h").await;
        let (id, _) = reg.publish("h", "pkg", "1.0").await;
        let r = reg.create_virtual("v", &["h"], json!({})).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.settle().await;
        let doc = reg.get("/default/v/simple/pkg/").await.json();
        assert_eq!(doc["files"][0]["yanked"], false);
        for (t, yanked) in [("yank", true), ("unyank", false)] {
            let r = reg.transition(&id, t).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.json());
            reg.wait_json("/default/v/simple/pkg/", |v| {
                v["files"][0]["yanked"] == yanked
            })
            .await;
        }
        reg.stop().await;
    }
}

/// Review (F13): a virtual's `listPackages` pages through every resolved
/// name once, with the file count of the member each resolves to.
#[tokio::test(flavor = "multi_thread")]
async fn virtual_packages_page_with_the_resolving_members_counts() {
    for b in backends() {
        let reg = common::start(b).await;
        reg.repo("a").await;
        reg.repo("b").await;
        reg.publish("a", "pkg", "1.0").await;
        for (name, version) in [
            ("pkg", "2.0"),
            ("pkg", "2.1"),
            ("alpha", "1.0"),
            ("zed", "1.0"),
        ] {
            reg.publish("b", name, version).await;
        }
        let r = reg.create_virtual("v", &["a", "b"], json!({})).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let mut seen = Vec::new();
        let mut path = "/api/v1/orgs/default/repos/v/packages?limit=1".to_owned();
        loop {
            let page = reg.get(&path).await.json();
            let items = page["items"].as_array().unwrap();
            assert_eq!(items.len(), 1, "{page}");
            seen.push((
                items[0]["name"].as_str().unwrap().to_owned(),
                items[0]["files"].as_i64().unwrap(),
            ));
            match page["next_cursor"].as_str() {
                Some(c) => {
                    path = format!("/api/v1/orgs/default/repos/v/packages?limit=1&cursor={c}")
                }
                None => break,
            }
        }
        assert_eq!(
            seen,
            [
                ("alpha".to_owned(), 1),
                ("pkg".to_owned(), 1),
                ("zed".to_owned(), 1)
            ],
            "pkg counts a's one file, not b's two"
        );
        reg.stop().await;
    }
}

/// Review (F16): the Description's virtual, hosted `internal` then proxy
/// `upstream`: a dated read shows both members' history (the proxy's
/// fetched-and-published files), contacting no upstream, and a file of the
/// proxy member quarantined since is refused on the dated and live paths.
#[tokio::test(flavor = "multi_thread")]
async fn a_hosted_and_proxy_virtual_serves_history_behind_the_live_gate() {
    for b in backends() {
        let up = StubUpstream::start().await;
        let other = up.add_stub("other", "1.0", None, 0);
        let (reg, clock) = at_day(b).await;
        reg.repo("internal").await;
        reg.proxy("upstream", &up.url, json!({})).await;
        let r = reg
            .create_virtual("mix", &["internal", "upstream"], json!({}))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.publish("internal", "pkg", "1.0").await;
        // Read through the virtual on the day: the pre-scan publishes it.
        let doc = reg.get("/default/mix/simple/other/").await;
        assert_eq!(doc.status, StatusCode::OK, "{}", doc.json());
        let d = reg
            .wait_file_state("upstream", "other", "1.0", "published")
            .await;
        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;

        let (docs, files) = (up.doc_hits(), up.file_hits());
        let dated = format!("/default/mix@{DAY}");
        let root = reg.get(&format!("{dated}/simple/")).await;
        assert_eq!(root.json()["packages"], json!(["other", "pkg"]));
        let doc = reg.get(&format!("{dated}/simple/other/")).await;
        assert_eq!(versions(&doc.json()), ["1.0"]);
        let r = reg
            .get(&format!("{dated}/files/other/1.0/other-1.0.tar.gz"))
            .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, other);

        let r = reg
            .transition(d["id"].as_str().unwrap(), "quarantine")
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let doc = reg.get(&format!("{dated}/simple/other/")).await;
        assert_eq!(versions(&doc.json()), ["1.0"], "the index is history");
        refused(
            &reg.get(&format!("{dated}/files/other/1.0/other-1.0.tar.gz"))
                .await,
            StatusCode::FORBIDDEN,
            "artifact.quarantined",
        );
        assert_eq!(
            (up.doc_hits(), up.file_hits()),
            (docs, files),
            "dated reads contact no upstream"
        );
        refused(
            &reg.get(&file("mix", "other", "1.0")).await,
            StatusCode::FORBIDDEN,
            "artifact.quarantined",
        );
        reg.stop().await;
        up.stop();
    }
}

/// Review (F18): a private repository's dated paths and a private virtual
/// answer an anonymous caller the uniform `401` before any date or
/// resolution check (INV-7), as an unknown repository does; the admin
/// reads them.
#[tokio::test(flavor = "multi_thread")]
async fn private_dated_and_virtual_paths_answer_the_uniform_401() {
    for b in backends() {
        let (reg, clock) = at_day(b).await;
        reg.repo("open").await;
        for body in [
            json!({ "name": "p", "kind": "hosted", "repo_type": "stub", "visibility": "private" }),
            json!({ "name": "pv", "kind": "virtual", "repo_type": "stub", "visibility": "private",
                    "config": { "members": ["p"] } }),
        ] {
            let r = reg.post("/api/v1/orgs/default/repos", body).await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        }
        reg.publish("p", "pkg", "1.0").await;
        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;
        let today = utc_date(midnight() + DAY_MS);
        for path in [
            format!("/default/p@{DAY}/simple/"),
            format!("/default/p@{DAY}/files/pkg/1.0/pkg-1.0.tar.gz"),
            "/default/p@2030-3-10/simple/".to_owned(),
            format!("/default/p@{today}/simple/"),
            "/default/pv/simple/pkg/".to_owned(),
            format!("/default/pv@{DAY}/simple/pkg/"),
            file("pv", "pkg", "1.0"),
            format!("/default/ghost@{DAY}/simple/"),
        ] {
            let r = reg.get(&path).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(r.json()["code"], "auth.unauthorized", "{path}");
        }
        for path in [
            format!("/default/p@{DAY}/simple/pkg/"),
            format!("/default/pv@{DAY}/simple/pkg/"),
        ] {
            let r = reg.admin_get(&path).await;
            assert_eq!(r.status, StatusCode::OK, "{path}");
            assert_eq!(versions(&r.json()), ["1.0"]);
        }
        reg.stop().await;
    }
}

/// Review (F19): dated documents are cached per render context, so a
/// registry whose `public_url` changed renders them again rather than
/// serving documents made for the old one.
#[tokio::test(flavor = "multi_thread")]
async fn dated_docs_are_cached_per_render_context() {
    for b in backends() {
        let clock = Arc::new(OffsetClock::at(midnight() + 22 * HOUR));
        let dir = tempfile::tempdir().unwrap();
        let at = |url: &str, text: &str| {
            text.replacen(
                "listen = \"127.0.0.1:0\"",
                &format!("listen = \"127.0.0.1:0\"\npublic_url = \"{url}\""),
                1,
            )
        };
        let base = config_text(b, dir.path()).await;
        let text = at("https://a.registry.test", &base);
        let types = registry_server::app::type_registry;
        let mut reg = start_text_clocked(b, dir, &text, types(), clock.clone()).await;
        history(&reg, &clock).await;
        let path = format!("/default/h@{DAY}/simple/pkg/");
        // Rendered when the day closed, not by the read.
        let rendered = reg.state().repos.view_renders();
        assert!(rendered > 0);
        let first = reg.get(&path).await;
        assert_eq!(first.status, StatusCode::OK, "{}", first.json());
        assert!(
            first.json()["files"][0]["url"]
                .as_str()
                .unwrap()
                .starts_with("/default/h@")
        );
        assert_eq!(reg.state().repos.view_renders(), rendered);

        // Same context after a restart: the cached doc.
        let dir = std::mem::replace(&mut reg.dir, tempfile::tempdir().unwrap());
        reg.stop().await;
        let mut reg = start_text_clocked(b, dir, &text, types(), clock.clone()).await;
        assert_eq!(reg.get(&path).await.body, first.body);
        assert_eq!(reg.state().repos.view_renders(), 0, "a cache hit");

        // Another public_url: the old context's doc is not served; the
        // read queues the render for the new one (never rendering itself)
        // and answers as an unrendered document does until it is done.
        let moved = at("https://b.registry.test", &base);
        let dir = std::mem::replace(&mut reg.dir, tempfile::tempdir().unwrap());
        reg.stop().await;
        let reg = start_text_clocked(b, dir, &moved, types(), clock.clone()).await;
        refused(
            &reg.get(&path).await,
            StatusCode::NOT_FOUND,
            "request.not_found",
        );
        reg.settle().await;
        assert_eq!(
            reg.state().repos.view_renders(),
            1,
            "rendered for the new context, once, by a job"
        );
        assert_eq!(reg.get(&path).await.status, StatusCode::OK);
        assert_eq!(reg.state().repos.view_renders(), 1);
        reg.stop().await;
    }
}

/// Review F2 (resolved (a)): quarantining every version of `pkg` in the
/// first member keeps the name there. Neither the live nor the dated
/// virtual lists, resolves or serves the later member's `pkg` (dependency
/// confusion); the quarantined file answers `artifact.quarantined`.
#[tokio::test(flavor = "multi_thread")]
async fn a_quarantined_name_never_falls_through_to_a_later_member() {
    for b in backends() {
        let up = StubUpstream::start().await;
        up.add_stub("pkg", "9.0", None, 0);
        let (reg, clock) = at_day(b).await;
        reg.repo("internal").await;
        reg.proxy("upstream", &up.url, json!({})).await;
        let r = reg
            .create_virtual("all", &["internal", "upstream"], json!({}))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        let (one, _) = reg.publish("internal", "pkg", "1.0").await;
        let r = reg.transition(&one, "quarantine").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        // The proxy holds and serves its own pkg on the day.
        let own = reg.get(&file("upstream", "pkg", "9.0")).await;
        assert_eq!(own.status, StatusCode::OK, "{}", own.json());
        reg.wait_file_state("upstream", "pkg", "9.0", "published")
            .await;

        let check = |dated: bool| {
            let reg = &reg;
            async move {
                let base = if dated {
                    format!("/default/all@{DAY}")
                } else {
                    "/default/all".to_owned()
                };
                let doc = reg.get(&format!("{base}/simple/pkg/")).await;
                refused(&doc, StatusCode::NOT_FOUND, "request.not_found");
                let root = reg.get(&format!("{base}/simple/")).await;
                assert_eq!(root.status, StatusCode::OK, "{}", root.json());
                assert_eq!(root.json()["packages"], json!([]), "dated: {dated}");
                let r = reg
                    .get(&format!("{base}/files/pkg/9.0/pkg-9.0.tar.gz"))
                    .await;
                refused(&r, StatusCode::NOT_FOUND, "artifact.not_found");
            }
        };
        check(false).await;
        refused(
            &reg.get(&file("all", "pkg", "1.0")).await,
            StatusCode::FORBIDDEN,
            "artifact.quarantined",
        );
        let listed = reg
            .get("/api/v1/orgs/default/repos/all/packages")
            .await
            .json();
        assert_eq!(listed["items"], json!([]));

        clock.set(midnight() + DAY_MS + HOUR);
        reg.wait_closed(DAY).await;
        check(true).await;
        reg.stop().await;
        up.stop();
    }
}

/// Review F5 (resolved (a)), as amended by story 4.2 review decision 4
/// (pre-render on change): a live virtual's documents are rendered ahead
/// of their reads beside a hosted repository's, so none is in the view
/// cache to evict, and reading them renders nothing; a `v:` row left by an
/// on-demand render before that is evicted on the tick once unused for
/// `scheduler.view_cache_idle`; a closed day's documents, rendered once
/// when it closed, stay, and a hit refreshes their `last_used_at`.
#[tokio::test(flavor = "multi_thread")]
async fn unused_live_view_docs_are_evicted_and_hits_keep_them() {
    use registry_store::{Blob, IndexDocRepo, OrgRepo, RepositoryRepo, ViewDoc};
    for b in backends() {
        let clock = Arc::new(OffsetClock::at(midnight() + 22 * HOUR));
        let dir = tempfile::tempdir().unwrap();
        let timings = format!("{}view_cache_idle = \"3h\"\n", common::TIMINGS);
        let text = common::config_text_timed(b, dir.path(), common::STUB_SCANNER, &timings).await;
        let reg = start_text_clocked(
            b,
            dir,
            &text,
            registry_server::app::type_registry(),
            clock.clone(),
        )
        .await;
        reg.repo("h").await;
        let r = reg.create_virtual("v", &["h"], json!({})).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        reg.publish("h", "pkg", "1.0").await;
        let t0 = midnight() + DAY_MS + HOUR;
        clock.set(t0);
        reg.wait_closed(DAY).await;

        let state = reg.state();
        let org = state.store.org_by_name("default").await.unwrap().unwrap();
        let v = state
            .store
            .repository_by_name(org.id, "v")
            .await
            .unwrap()
            .unwrap();
        // (view key kind, doc key, last used in whole hours since t0)
        let rows = || async {
            let mut out: Vec<(String, String, i64)> = state
                .store
                .list_view_docs(v.id)
                .await
                .unwrap()
                .into_iter()
                .map(|d| {
                    (
                        d.view_key[..2].to_owned(),
                        d.doc_key,
                        (d.last_used_at - t0).div_euclid(HOUR),
                    )
                })
                .collect();
            out.sort();
            out
        };
        // The day's documents were rendered when it closed; the live ones
        // are not in the view cache.
        let live = "/default/v/simple/pkg/";
        let dated = format!("/default/v@{DAY}/simple/pkg/");
        let renders = state.repos.view_renders();
        assert_eq!(reg.get(live).await.status, StatusCode::OK);
        let r = reg.get(&dated).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        assert_eq!(state.repos.view_renders(), renders, "reads render nothing");
        let before = rows().await;
        assert_eq!(before.len(), 2, "{before:?}");
        assert!(before.iter().all(|(k, _, _)| k == "d:"), "{before:?}");

        // A dated hit two hours on refreshes its use.
        clock.set(t0 + 2 * HOUR);
        assert_eq!(reg.get(&dated).await.status, StatusCode::OK);
        let hit = rows().await;
        assert_eq!(hit[1].2, 2, "{hit:?}");
        assert_eq!(hit[0], before[0], "the root was not read");

        // A row an on-demand render left before views were pre-rendered.
        let digest = state
            .store
            .index_doc(v.id, "simple/pkg/", "default")
            .await
            .unwrap()
            .expect("the live virtual doc is pre-rendered")
            .digest;
        state
            .store
            .put_view_doc(
                &ViewDoc {
                    id: registry_types::id::RowId::new(),
                    repo_id: v.id,
                    view_key: "v:legacy".to_owned(),
                    doc_key: "simple/pkg/".to_owned(),
                    variant: "default".to_owned(),
                    digest,
                    media_type: "application/json".to_owned(),
                    created_at: t0,
                    last_used_at: t0,
                },
                &Blob {
                    digest,
                    size: 1,
                    created_at: t0,
                },
            )
            .await
            .unwrap();

        // Unused past the idle time: the legacy row is evicted on a tick;
        // the dated docs stay, and the live view still serves, unrendered.
        clock.set(t0 + 10 * HOUR);
        let mut left = rows().await;
        for _ in 0..100 {
            if left.iter().all(|(k, _, _)| k != "v:") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            left = rows().await;
        }
        assert_eq!(left, hit);
        assert_eq!(reg.get(live).await.status, StatusCode::OK);
        assert_eq!(state.repos.view_renders(), renders, "no render on a read");
        reg.stop().await;
    }
}

/// Review F6 (resolved (a)): an allowlist pattern whose literal parts the
/// repository type would normalise differently is refused at save, on
/// create and on update, naming the pattern and its normal form; normal
/// patterns save as written.
#[tokio::test(flavor = "multi_thread")]
async fn allowlist_patterns_must_be_in_normal_form() {
    for b in backends() {
        let reg = common::start(b).await;
        reg.repo("h").await;
        for (pattern, normalised) in [
            ("Acme-*", json!("acme-*")),
            ("*-Internal", json!("*-internal")),
            ("p?G*", json!("p?g*")),
            ("foo bar", Value::Null),
        ] {
            let r = reg
                .create_virtual("v", &["h"], json!({ "allowlist": ["pkg", pattern] }))
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{pattern}: {}", r.json());
            assert_eq!(r.json()["code"], "repo.allowlist_not_normalised");
            assert_eq!(
                r.json()["detail"],
                json!({ "pattern": pattern, "normalised": normalised })
            );
        }
        let r = reg
            .post(
                "/api/v1/orgs/default/repos",
                json!({ "name": "h2", "kind": "hosted", "repo_type": "stub",
                        "config": { "allowlist": ["Pkg"] } }),
            )
            .await;
        assert_eq!(r.json()["code"], "repo.allowlist_not_normalised");
        let normal = json!(["acme-*", "*-internal", "x?z", "*", "pkg"]);
        let r = reg
            .create_virtual("v", &["h"], json!({ "allowlist": normal }))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
        assert_eq!(r.json()["config"]["allowlist"], normal, "never rewritten");
        let r = reg
            .send_patch(
                "/api/v1/orgs/default/repos/v",
                json!({ "revision": r.json()["revision"],
                        "config": { "members": ["h"], "allowlist": ["ACME"] } }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.json());
        assert_eq!(r.json()["detail"]["normalised"], "acme");
        reg.stop().await;
    }
}

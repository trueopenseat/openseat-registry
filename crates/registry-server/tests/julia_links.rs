//! E09 story 4, reading and recording (PR 4a): what a Julia package names
//! as its artifacts is recorded when it is uploaded or fetched, and read
//! later for the files a build before this one took in. Nothing served
//! changes. On SQLite and (with `REGISTRY_TEST_POSTGRES_URL`) Postgres.

#![cfg(feature = "test-fixtures")]

mod common;

use common::julia;
use common::julia_upstream::{FakePkgServer, HELLO, general};
use common::{Reg, backends};
use registry_eco_julia::fixture::*;
use registry_repo::links::LinkSweep;
use registry_store::{FileLink, GapKind, LinkAnswer, LinkCoverage, LinkRepo, Unknown};
use registry_types::id::ArtifactId;
use registry_types::time::{Clock, OffsetClock, now_ms};
use reqwest::StatusCode;
use serde_json::json;
use sqlx::Row;
use std::sync::Arc;
use std::time::{Duration, Instant};

const HASH: &str = "0123456789abcdef0123456789abcdef01234567";
const MINUTE: i64 = 60_000;

/// The stored file of `package`: its id and its digest's hex.
async fn stored(reg: &Reg, package: &str) -> (ArtifactId, String) {
    let mut db = common::writable_db(reg).await;
    let row = sqlx::query("SELECT id, digest FROM artifacts WHERE package = $1")
        .bind(package.to_owned())
        .fetch_one(&mut db)
        .await
        .unwrap();
    let digest: String = row.get(1);
    (
        row.get::<String, _>(0).parse().unwrap(),
        digest.trim_start_matches("sha256:").to_owned(),
    )
}

const READER: i64 = registry_eco_julia::artifacts::READER;

async fn links(reg: &Reg, package: &str) -> LinkAnswer {
    let (id, _) = stored(reg, package).await;
    reg.state().store.file_links(id, READER).await.unwrap()
}

/// The links of a file that names these and no others.
fn these(l: &LinkAnswer) -> &[FileLink] {
    let LinkAnswer::These(l) = l else {
        panic!("{l:?}");
    };
    l
}

fn targets(l: &LinkAnswer) -> Vec<&str> {
    these(l).iter().map(|l| l.target.as_str()).collect()
}

/// Not read yet, and nothing known of it.
fn unread() -> LinkAnswer {
    LinkAnswer::Unknown {
        known: Vec::new(),
        why: Unknown::Unread,
    }
}

async fn coverage(reg: &Reg, repo: &serde_json::Value) -> LinkCoverage {
    let id = repo["id"].as_str().unwrap().parse().unwrap();
    reg.state()
        .store
        .link_coverage("julia", READER, Some(id))
        .await
        .unwrap()
}

fn covered(unread: i64, unreadable: i64, dynamic: i64) -> LinkCoverage {
    LinkCoverage {
        unread,
        unreadable,
        dynamic,
    }
}

async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    let from = Instant::now();
    while !check().await {
        // Only against waiting for ever: how soon is not the point here.
        assert!(from.elapsed() < Duration::from_secs(180), "{what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `name` with an `Artifacts.toml` of `text`.
fn naming(name: &str, uuid: &str, text: &str) -> Pkg {
    Pkg::new(name, uuid, "1.0.0").with(file("Artifacts.toml", text))
}

fn one(hash: &str) -> String {
    format!("[lib]\ngit-tree-sha1 = \"{hash}\"\n")
}

/// Criterion 1: an upload's and a fetch's links are there once the file is
/// staged; a package that names nothing, and an artifact, are recorded as
/// read. A hosted upload whose artifact file cannot be read is refused; a
/// proxied package is served as before and recorded as incomplete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_package_names_is_recorded_as_it_is_taken_in() {
    for b in backends() {
        let g = general().await;
        g.up.add(&naming("BadArt", julia::UTILS, "[lib"));
        let selector = file(".pkg/select_artifacts.jl", "exit(1)\n");
        g.up.add(&Pkg::new("Selects", julia::CORE, "1.0.0").with(selector));
        let (reg, scan) = julia::start(b, "").await;
        let hosted = julia::repo(&reg, "internal-jl", "public").await;
        let up = julia::upload(
            &reg,
            "internal-jl",
            &reg.token,
            &naming("Named", HELLO, &one(HASH)),
        )
        .await;
        assert_eq!(up.status, StatusCode::CREATED, "{}", up.json());
        // Before anything is published.
        assert_eq!(targets(&links(&reg, "Named").await), [HASH]);
        julia::publish(&reg, "internal-jl", &julia::core("0.1.0")).await;
        assert_eq!(links(&reg, "AcmeCore").await, LinkAnswer::Nothing);
        let r = julia::upload(
            &reg,
            "internal-jl",
            &reg.token,
            &naming("Broken", "5c3f0d1e-2b4a-4c6d-9e8f-102938475665", "[lib"),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        let text = String::from_utf8_lossy(&r.body).into_owned();
        assert!(
            text.starts_with("artifact.invalid") && text.contains("`Artifacts.toml` was not read"),
            "{text}"
        );
        reg.wait_file_state("internal-jl", "Broken", "1.0.0", "rejected")
            .await;
        // A refused file is not one the repository holds.
        assert_eq!(coverage(&reg, &hosted).await, covered(0, 0, 0));

        let proxy = julia::proxy(&reg, "general-proxy", &g.up.url, json!({})).await;
        let regs = julia::wait_registries(&reg, "/default/general-proxy", |r| r.len() == 1).await;
        for (name, uuid) in [
            ("HelloArt", HELLO),
            ("BadArt", julia::UTILS),
            ("Selects", julia::CORE),
        ] {
            let tree = regs[0].tree_of(name, "1.0.0").unwrap();
            let path = format!("/default/general-proxy/package/{uuid}/{tree}");
            let got = reg.wait_text(&path, |_| true).await;
            drop(got);
            assert_eq!(reg.get(&path).await.status, StatusCode::OK, "{name}");
        }
        let hello = links(&reg, "HelloArt").await;
        assert_eq!(targets(&hello), [g.artifact.as_str()]);
        assert_eq!(these(&hello)[0].meta, json!([{ "name": "hello" }]));
        for (name, gap, says) in [
            ("BadArt", GapKind::Unreadable, "not TOML"),
            ("Selects", GapKind::Dynamic, "select_artifacts.jl"),
        ] {
            let LinkAnswer::Unknown {
                why: Unknown::Gap(g),
                ..
            } = links(&reg, name).await
            else {
                panic!("{name}");
            };
            assert_eq!(g.kind, gap, "{name}");
            assert!(g.reason.contains(says), "{}", g.reason);
        }
        let path = format!("/default/general-proxy/artifact/{}", g.artifact);
        eventually("the artifact served", async || {
            reg.get(&path).await.status == StatusCode::OK
        })
        .await;
        assert_eq!(
            links(&reg, &format!("artifact-{}", g.artifact)).await,
            LinkAnswer::Nothing
        );
        assert_eq!(coverage(&reg, &proxy).await, covered(0, 1, 1));
        drop(scan);
        reg.stop().await;
    }
}

/// Criterion 6's sweep: files a build before this one took in have no
/// record. They are read in the background, each once; one whose blob is
/// gone holds none of the others up, and is read once it is back. The
/// repository's coverage says how far that is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_taken_in_before_are_read_by_the_sweep() {
    for b in backends() {
        let clock = Arc::new(OffsetClock::at(now_ms()));
        let (reg, scan) = julia::start_clocked(b, "", clock.clone()).await;
        let repo = julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &naming("Lost", HELLO, &one(HASH))).await;
        for (name, uuid) in [("One", julia::UTILS), ("Two", julia::CORE)] {
            julia::publish(&reg, "internal-jl", &naming(name, uuid, &one(HASH))).await;
        }
        let forget = async |package: &str| {
            let (id, _) = stored(&reg, package).await;
            let mut db = common::writable_db(&reg).await;
            for t in ["file_links", "file_link_scans"] {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DELETE FROM {t} WHERE artifact_id = $1"
                )))
                .bind(id.to_string())
                .execute(&mut db)
                .await
                .unwrap();
            }
        };
        let (_, hex) = stored(&reg, "Lost").await;
        let blob = reg
            .blob_dir()
            .join("sha256")
            .join(&hex[..2])
            .join(&hex[2..4])
            .join(&hex);
        let away = blob.with_extension("away");
        std::fs::rename(&blob, &away).unwrap();
        for p in ["Lost", "One", "Two"] {
            forget(p).await;
        }
        assert_eq!(links(&reg, "One").await, unread(), "not `Nothing`");
        assert_eq!(coverage(&reg, &repo).await, covered(3, 0, 0));

        // The scheduler looked before and found nothing: it rests.
        clock.set(clock.now() + 11 * MINUTE);
        eventually("the two read", async || {
            coverage(&reg, &repo).await == covered(1, 0, 0)
        })
        .await;
        for p in ["One", "Two"] {
            assert_eq!(targets(&links(&reg, p).await), [HASH]);
        }
        // The lost one is tried until its job is dead, then left for an
        // hour.
        eventually("its job dead", async || {
            clock.set(clock.now() + MINUTE);
            let jobs = reg.jobs("links.scan").await;
            jobs.iter().any(|j| j["state"] == "dead")
        })
        .await;
        assert_eq!(links(&reg, "Lost").await, unread());
        std::fs::rename(&away, &blob).unwrap();
        clock.set(clock.now() + 61 * MINUTE);
        eventually("the lost one read", async || {
            coverage(&reg, &repo).await == covered(0, 0, 0)
        })
        .await;
        assert_eq!(targets(&links(&reg, "Lost").await), [HASH]);
        let sweep = reg.state().repos.queue_link_scans().await.unwrap();
        assert_eq!(sweep, LinkSweep::Idle(covered(0, 0, 0)), "all is read");
        drop(scan);
        reg.stop().await;
    }
}

/// Bounded: a pass queues at most a batch, and a repeated one adds no job
/// for a file whose job is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_queues_each_file_once() {
    for b in backends() {
        let up = FakePkgServer::start().await;
        let (reg, scan) = julia::start(b, "").await;
        julia::repo(&reg, "internal-jl", "public").await;
        julia::publish(&reg, "internal-jl", &naming("One", HELLO, &one(HASH))).await;
        let state = reg.state();
        let (id, _) = stored(&reg, "One").await;
        let mut db = common::writable_db(&reg).await;
        // As many files as two batches and one, unread.
        let batch = registry_repo::links::SCAN_BATCH;
        for i in 0..batch * 2 {
            for sql in [
                "INSERT INTO artifacts (id, created_at, digest, repo_type, package, version,
                    filename, media_type, size, purl, facts, script_digest)
                 SELECT $1, created_at, digest, repo_type, package || $2, version, filename,
                    media_type, size, purl, facts, script_digest FROM artifacts WHERE id = $3",
                "INSERT INTO decisions (id, created_at, updated_at, revision, repo_id, artifact_id,
                    policy_revision, current, state, reason, flagged, package, version, filename)
                 SELECT $1, created_at, updated_at, revision, repo_id, $1, policy_revision, current,
                    state, reason, flagged, package || $2, version, filename
                 FROM decisions WHERE artifact_id = $3",
            ] {
                sqlx::query(sql)
                    .bind(format!("ffffffff-0000-7000-8000-{i:012x}"))
                    .bind(i.to_string())
                    .bind(id.to_string())
                    .execute(&mut db)
                    .await
                    .unwrap();
            }
        }
        let first = state.repos.queue_link_scans().await.unwrap();
        assert_eq!(first, LinkSweep::Queued(usize::try_from(batch).unwrap()));
        eventually("all read", async || {
            state.repos.queue_link_scans().await.unwrap();
            state.jobs.notify_enqueued();
            let c = state.store.link_coverage("julia", READER, None);
            c.await.unwrap() == covered(0, 0, 0)
        })
        .await;
        // Each file had one job, which ran once: its fencing number counts
        // every run, whatever armed it again.
        let runs: Vec<i64> =
            sqlx::query_scalar("SELECT fencing FROM jobs WHERE kind = 'links.scan'")
                .fetch_all(&mut db)
                .await
                .unwrap();
        assert_eq!(runs, vec![1; usize::try_from(batch * 2).unwrap()], "{b:?}");
        up.stop();
        drop(scan);
        reg.stop().await;
    }
}

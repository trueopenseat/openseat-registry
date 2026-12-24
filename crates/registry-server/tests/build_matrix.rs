//! E06 story 6.5, PR 1: the build matrix's control plane, with the fake
//! engine (no image is pulled and nothing runs in a container):
//!
//! - crit 1: a fixture closure of ten packages builds on the eight targets
//!   and is listed at each canonical path, two runners (one of each
//!   architecture) sharing one pool; a result from another platform than
//!   its target's, or a binary built for one, is refused and records
//!   nothing;
//! - crit 4, targets: with a target switched off its queued, parked and
//!   retry-waiting builds are cancelled with no key and no failure, a
//!   leased one finishes and is published, what was built stays listed and
//!   served, nothing new is queued, its build requests are kept, and the
//!   report and metrics leave it out; switched on again, what is missing
//!   is built and nothing else;
//! - a target added to a registry holding published packages gets their
//!   builds, page by page, once;
//! - a target's own `max_concurrent`;
//! - an image replaced under a target: its queued builds are cancelled and
//!   planned on the new one; a scheduler that lost its lease cancels
//!   nothing.
//!
//! The image digests are made up (`registry.invalid`).

#![cfg(feature = "test-fixtures")]

mod common;

use common::cran_upstream::CranUpstream;
use common::sched::{self, hosted, of, parked, publish, quiet, wait_builds};
use common::{Reg, backends, build};
use registry_build::target::SUPPORTED;
use registry_eco_r::fixture::binary_package_for;
use registry_runner::Runner;
use registry_runner::config::RunnerConfig;
use registry_runner::fake::FakeEngine;
use registry_types::time::parse_utc_date;
use registry_worker_kit::{
    HttpLeaseClient, JobOutcome, JobResult, LeaseClient, LeaseRequest, LeasedJob, ResultStatus,
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const X86: &str = "ubuntu-24.04-x86_64";
const ARM: &str = "rhel-8-arm64";
const POOL: &str = "build";
const AMD: &str = "linux/amd64";
const ARM64: &str = "linux/arm64";

/// A made-up image of `target` for R 4.5: its digest is its number.
fn image(target: &str) -> String {
    let n = SUPPORTED.iter().position(|t| *t == target).unwrap() + 1;
    format!("registry.invalid/fake-r@sha256:{n:064}")
}

/// A `[build]` section with `lines` and, in one pool, these targets, each
/// with its extra lines.
fn matrix(lines: &str, targets: &[(&str, &str)]) -> String {
    let mut out = format!("\n[build]\ntimeout = \"20m\"\n{lines}\n");
    for (name, extra) in targets {
        out.push_str(&format!(
            "[[build.targets]]\nname = \"{name}\"\npool = \"{POOL}\"\n{extra}\nimages = {{ \"4.5\" = \"{}\" }}\n",
            image(name)
        ));
    }
    out
}

async fn token(reg: &Reg, name: &str) -> String {
    let r = reg
        .post(
            "/api/v1/tokens",
            json!({ "kind": "worker", "name": name,
                "grants": [{ "action": "jobs:lease", "resource": format!("pool/{POOL}") }] }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.json());
    r.json()["token"].as_str().unwrap().to_owned()
}

/// A runner of `targets` on a host of `platform`, its work directory and
/// its engine.
async fn runner(
    reg: &Reg,
    name: &str,
    platform: &str,
    targets: &[&str],
) -> (Runner, tempfile::TempDir, FakeEngine) {
    let fake = FakeEngine::new().on_platform(platform).failing(&["badpkg"]);
    let work = tempfile::tempdir().unwrap();
    let mut text = format!(
        "registry = \"{}\"\nworker = \"{name}\"\nwork_dir = \"{}\"\npoll_seconds = 1\n",
        reg.base,
        work.path().display()
    );
    for t in targets {
        text.push_str(&format!(
            "[[targets]]\nname = \"{t}\"\nimages = {{ \"4.5\" = \"{}\" }}\n",
            image(t)
        ));
    }
    let client = Arc::new(HttpLeaseClient::new(&reg.base, &token(reg, name).await));
    let r = Runner::new(
        client,
        Arc::new(fake.clone()),
        RunnerConfig::parse(&text).unwrap(),
    )
    .expect("a runner");
    (r, work, fake)
}

fn bin(repo: &str, target: &str) -> String {
    format!("/default/{repo}/bin/linux/{target}/4.5/src/contrib")
}

/// The binary listing of `target` once it holds every one of `packages`.
async fn listed(reg: &Reg, repo: &str, target: &str, packages: &[&str]) -> String {
    build::wait_text(reg, &format!("{}/PACKAGES", bin(repo, target)), 60, |t| {
        packages
            .iter()
            .all(|p| t.contains(&format!("Package: {p}\n")))
    })
    .await
}

/// The build jobs of `package` on `target`.
fn on<'a>(jobs: &'a [Value], target: &str, package: &str) -> Vec<&'a Value> {
    of(jobs, package)
        .into_iter()
        .filter(|j| j["payload"]["target"] == target)
        .collect()
}

fn state<'a>(jobs: &'a [Value], target: &str, package: &str) -> &'a str {
    let j = on(jobs, target, package);
    assert_eq!(j.len(), 1, "{package} on {target}: {jobs:#?}");
    j[0]["state"].as_str().unwrap()
}

fn cancelled(j: &Value) -> bool {
    j["state"] == "dead"
        && j["last_error"]
            .as_str()
            .is_some_and(|e| e.starts_with("build.out_of_scope"))
}

/// Leases one build of `target` as a hand-written runner.
async fn lease(client: &HttpLeaseClient, target: &str) -> LeasedJob {
    let digest = image(target).rsplit_once('@').unwrap().1.to_owned();
    client
        .lease(LeaseRequest {
            kinds: vec!["build".into()],
            capabilities: vec![registry_worker_kit::build::capability(
                target, "4.5", &digest,
            )],
            max: 1,
            wait: "5s".into(),
            worker: "by-hand".into(),
        })
        .await
        .unwrap()
        .pop()
        .unwrap_or_else(|| panic!("no build of {target} to lease"))
}

async fn put_output(reg: &Reg, token: &str, job: &LeasedJob, bytes: Vec<u8>) -> Value {
    let r = reqwest::Client::new()
        .put(format!(
            "{}/api/v1/jobs/{}/outputs?fencing={}",
            reg.base, job.id, job.fencing
        ))
        .bearer_auth(token)
        .body(bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    r.json().await.unwrap()
}

/// The `built` result of `job`: a binary whose `Built` names `platform`,
/// made by `engine`.
async fn built(reg: &Reg, token: &str, job: &LeasedJob, engine: &str, platform: &str) -> JobResult {
    let p = &job.payload;
    let (name, version) = (
        p["source"]["package"].as_str().unwrap(),
        p["source"]["version"].as_str().unwrap(),
    );
    let log = put_output(reg, token, job, b"a log".to_vec()).await;
    let binary = put_output(
        reg,
        token,
        job,
        binary_package_for(name, version, "4.5.1", platform),
    )
    .await;
    JobResult {
        fencing: job.fencing,
        idempotency_key: job.idempotency_key.clone(),
        outcome: JobOutcome::Done,
        result: Some(json!({
            "cache_key": job.idempotency_key, "status": "built", "log": log, "binary": binary,
            "provenance": {
                "cache_key": job.idempotency_key, "target": p["target"], "r_minor": p["r_minor"],
                "image": p["image"], "image_digest": p["image_digest"], "r_version": "4.5.1",
                "source_digest": p["source"]["digest"], "deps": [], "linking_to": p["linking_to"],
                "sysreqs": p["sysreqs"], "log": log, "runner": "by-hand", "engine": engine,
            },
        })),
        error: None,
    }
}

/// The `failed` result of `job` from a runner with `engine` (`None`: a
/// runner before 6.5, whose failures say nothing of where they ran).
async fn failed(reg: &Reg, token: &str, job: &LeasedJob, engine: Option<&str>) -> JobResult {
    let mut r = built(reg, token, job, engine.unwrap_or_default(), "").await;
    let result = r.result.as_mut().unwrap().as_object_mut().unwrap();
    result["status"] = "failed".into();
    result.remove("binary");
    result.insert(
        "failure".into(),
        json!({ "class": "timeout", "message": "fixture" }),
    );
    if engine.is_none() {
        result.remove("provenance");
    }
    r
}

const X86_BUILT: &str = "x86_64-pc-linux-gnu";
const ARM_BUILT: &str = "aarch64-unknown-linux-gnu";

/// Ten packages: `cpp` compiled, `linker` linking to it, `xml` needing a
/// system library every distribution's rules know, `top` over the rest.
const CLOSURE: &[(&str, &str)] = &[
    ("cpp", "NeedsCompilation: yes\n"),
    ("linker", "LinkingTo: cpp\nNeedsCompilation: yes\n"),
    ("xml", "SystemRequirements: libxml2\n"),
    ("one", ""),
    ("two", "Imports: one\n"),
    ("three", "Imports: two\n"),
    ("four", "Imports: one\n"),
    ("five", "Depends: four\n"),
    ("six", "Imports: xml\n"),
    ("top", "Imports: linker, three, five, six\n"),
];

#[tokio::test(flavor = "multi_thread")]
async fn crit1_the_fixture_closure_builds_on_the_eight_targets() {
    for b in backends() {
        let all: Vec<(&str, &str)> = SUPPORTED.iter().map(|t| (*t, "")).collect();
        let (reg, _, _) = sched::start_config(b, &matrix("max_concurrent = 8", &all), None).await;
        hosted(&reg, "internal-r").await;
        for (name, extra) in CLOSURE {
            publish(&reg, "internal-r", name, "1.0", extra).await;
        }
        let jobs = wait_builds(&reg, 120, |j| j.len() == 80).await;
        for t in SUPPORTED {
            let xml = on(&jobs, t, "xml")[0];
            assert_eq!(
                xml["payload"]["sysreqs"]["packages"]
                    .as_array()
                    .map(Vec::len),
                Some(1),
                "libxml2 resolves on {t}: {xml}"
            );
        }
        let (amd, arm): (Vec<&str>, Vec<&str>) =
            SUPPORTED.iter().partition(|t| t.ends_with("-x86_64"));
        assert_eq!((amd.len(), arm.len()), (4, 4));
        // One pool, a host of each architecture.
        let (ra, _wa, fa) = runner(&reg, "amd", AMD, &amd).await;
        let (rb, _wb, fb) = runner(&reg, "arm", ARM64, &arm).await;
        let (stop_a, ha) = build::spawn(ra);
        let (stop_b, hb) = build::spawn(rb);
        let names: Vec<&str> = CLOSURE.iter().map(|(n, _)| *n).collect();
        wait_builds(&reg, 300, |j| j.iter().all(|j| j["state"] == "done")).await;
        for t in SUPPORTED {
            let text = listed(&reg, "internal-r", t, &names).await;
            let (ours, theirs) = if t.ends_with("-arm64") {
                (ARM_BUILT, X86_BUILT)
            } else {
                (X86_BUILT, ARM_BUILT)
            };
            assert_eq!(
                text.matches(&format!("; {ours};")).count(),
                10,
                "{t}: {text}"
            );
            assert!(!text.contains(theirs), "{t}: {text}");
            let r = reg
                .get(&format!("{}/cpp_1.0.tar.gz", bin("internal-r", t)))
                .await;
            assert_eq!(r.status, StatusCode::OK, "{t}");
        }
        let _ = (stop_a.send(true), stop_b.send(true));
        let _ = (ha.await, hb.await);
        // Each runner ran only its own architecture's images.
        for (fake, others) in [(fa, &arm), (fb, &amd)] {
            for run in fake.runs() {
                for t in others {
                    assert_ne!(run.image, image(t));
                }
            }
        }
        // The provenance names the platform it was built on.
        for (t, platform) in [(X86, AMD), (ARM, ARM64)] {
            let digest = one_digest(&reg, "cpp").await;
            let keys = reg.state().builds.keys_of_source(digest).await.unwrap();
            let k = keys.iter().find(|k| k.target == t).unwrap();
            assert_eq!(
                k.provenance.as_ref().unwrap()["engine"],
                format!("fake 0, rootless, {platform}")
            );
        }
        reg.stop().await;
    }
}

/// The digest of the source of `package`'s builds.
async fn one_digest(reg: &Reg, package: &str) -> registry_types::Digest {
    let jobs = reg.jobs("build").await;
    of(&jobs, package)[0]["payload"]["source"]["digest"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// Tests 7 and 8: what another platform built is refused, records no key
/// and leaves the job leased; the right result is then accepted. A runner
/// before 6.5 names no platform: accepted for x86_64 only.
#[tokio::test(flavor = "multi_thread")]
async fn results_of_another_platform_are_refused_and_record_nothing() {
    for b in backends() {
        let (reg, _, _) = sched::start_config(b, &matrix("", &[(X86, ""), (ARM, "")]), None).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "acmeutils", "1.0", "").await;
        wait_builds(&reg, 30, |j| j.len() == 2).await;
        let token = token(&reg, "by-hand").await;
        let client = HttpLeaseClient::new(&reg.base, &token);
        let digest = one_digest(&reg, "acmeutils").await;
        let engine = |p: &str| format!("podman 5.0.3, rootless, {p}");
        let old = "podman 5.0.3, rootless".to_owned();
        for (target, good, bad) in [
            (
                ARM,
                (engine(ARM64), ARM_BUILT),
                vec![
                    (old.clone(), ARM_BUILT, "provenance.engine"),
                    (engine(AMD), ARM_BUILT, "provenance.engine"),
                    (engine(ARM64), X86_BUILT, "binary"),
                    (engine(ARM64), "aarch64-apple-darwin20", "binary"),
                ],
            ),
            (
                X86,
                // No compiled code, from a runner before 6.5.
                (old.clone(), ""),
                vec![
                    (engine(ARM64), X86_BUILT, "provenance.engine"),
                    (old, ARM_BUILT, "binary"),
                    (engine(AMD), ARM_BUILT, "binary"),
                ],
            ),
        ] {
            let job = lease(&client, target).await;
            for (engine, platform, field) in bad {
                let r = built(&reg, &token, &job, &engine, platform).await;
                let e = client.result(&job.id, r).await.unwrap_err();
                assert_eq!(
                    e.code.as_str(),
                    "jobs.result_invalid",
                    "{engine} {platform}"
                );
                assert_eq!(e.detail.as_ref().unwrap()["field"], field, "{e:?}");
                let keys = reg.state().builds.keys_of_source(digest).await.unwrap();
                assert!(
                    !keys.iter().any(|k| k.target == target),
                    "{engine} {platform}: no key, so never the negative cache"
                );
                assert_eq!(
                    state(&reg.jobs("build").await, target, "acmeutils"),
                    "leased"
                );
            }
            let r = built(&reg, &token, &job, &good.0, good.1).await;
            assert_eq!(
                client.result(&job.id, r).await.unwrap(),
                ResultStatus::Recorded
            );
            listed(&reg, "internal-r", target, &["acmeutils"]).await;
        }
        reg.stop().await;
    }
}

/// Code review 6.5 E3: a failure from another platform is refused by the
/// same rule as a built result, so it never enters the negative cache: an
/// emulated build that fails says nothing about the package. A runner
/// before 6.5 states no platform with a failure: its failures count for
/// x86_64 only.
#[tokio::test(flavor = "multi_thread")]
async fn failures_of_another_platform_never_enter_the_negative_cache() {
    for b in backends() {
        let (reg, _, _) = sched::start_config(b, &matrix("", &[(X86, ""), (ARM, "")]), None).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "acmeutils", "1.0", "").await;
        wait_builds(&reg, 30, |j| j.len() == 2).await;
        let token = token(&reg, "by-hand").await;
        let client = HttpLeaseClient::new(&reg.base, &token);
        let digest = one_digest(&reg, "acmeutils").await;
        let (amd, arm) = (
            format!("podman 5.0.3, rootless, {AMD}"),
            format!("podman 5.0.3, rootless, {ARM64}"),
        );
        let unnamed = "podman 5.0.3, rootless";
        for (target, bad, good) in [
            (
                ARM,
                vec![Some(&amd[..]), Some(unnamed), None],
                Some(&arm[..]),
            ),
            (X86, vec![Some(&arm[..])], None),
        ] {
            let job = lease(&client, target).await;
            for engine in bad {
                let r = failed(&reg, &token, &job, engine).await;
                let e = client.result(&job.id, r).await.unwrap_err();
                assert_eq!(e.code.as_str(), "jobs.result_invalid", "{engine:?}");
                assert_eq!(e.detail.as_ref().unwrap()["field"], "provenance.engine");
                let keys = reg.state().builds.keys_of_source(digest).await.unwrap();
                assert!(!keys.iter().any(|k| k.target == target), "{engine:?}");
                assert_eq!(
                    state(&reg.jobs("build").await, target, "acmeutils"),
                    "leased"
                );
            }
            let r = failed(&reg, &token, &job, good).await;
            assert_eq!(
                client.result(&job.id, r).await.unwrap(),
                ResultStatus::Recorded
            );
            let keys = reg.state().builds.keys_of_source(digest).await.unwrap();
            let k = keys.iter().find(|k| k.target == target).unwrap();
            assert_eq!(k.state, registry_store::BuildState::Failed, "{target}");
        }
        // This version's runner states where a failure ran: from an amd64
        // host it is refused for arm64, from an arm64 host it is recorded.
        publish(&reg, "internal-r", "badpkg", "1.0", "").await;
        wait_builds(&reg, 30, |j| on(j, ARM, "badpkg").len() == 1).await;
        let digest = one_digest(&reg, "badpkg").await;
        let (wrong, _w, _) = runner(&reg, "emulating", AMD, &[ARM]).await;
        let end = wrong.run_once("5s").await.unwrap().unwrap();
        assert!(
            matches!(&end, registry_runner::JobEnd::Unposted(e) if e.contains("jobs.result_invalid")),
            "{end:?}"
        );
        let keys = reg.state().builds.keys_of_source(digest).await.unwrap();
        assert!(keys.is_empty(), "{keys:?}");
        reg.stop().await;
    }
}

const RANKING: &str = "# source: fixture (story 6.5 test)\n# date: 2026-12-01\npackage,count\n\
kept,9\nslow,8\nbasepkg,7\napp,6\nbadpkg,5\n";
const PACKAGES: &str = "Package: kept\nVersion: 1.0\n\nPackage: slow\nVersion: 1.0\n\n\
Package: basepkg\nVersion: 1.0\n\nPackage: app\nVersion: 1.0\nImports: basepkg\n\n\
Package: badpkg\nVersion: 1.0\n";

/// The report's row of `target`, as JSON.
async fn row(reg: &Reg, target: &str) -> Option<Value> {
    let report = reg.state().builds.coverage().await.unwrap().unwrap();
    report.to_json()["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["target"] == target)
        .cloned()
}

/// Tests 25 and 26 for a target, with what section 6.2 keeps.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_switched_off_stops_and_switched_on_goes_on() {
    for b in backends() {
        let files = tempfile::tempdir().unwrap();
        let (ranking, packages) = (files.path().join("r.csv"), files.path().join("PACKAGES"));
        std::fs::write(&ranking, RANKING).unwrap();
        std::fs::write(&packages, PACKAGES).unwrap();
        let lines = format!(
            "coverage = {{ ranking = \"{}\", packages = \"{}\", top = 5 }}",
            ranking.display(),
            packages.display()
        );
        let on_text = matrix(&lines, &[(X86, ""), (ARM, "")]);
        let off_text = matrix(&lines, &[(X86, ""), (ARM, "enabled = false")]);
        let (reg, _, text) = sched::start_config(b, &on_text, None).await;
        let text_off = text.replace(&on_text, &off_text);
        assert_ne!(text, text_off);
        hosted(&reg, "internal-r").await;

        // Built (and one failed) on both targets.
        let kept = publish(&reg, "internal-r", "kept", "1.0", "").await;
        publish(&reg, "internal-r", "badpkg", "1.0", "").await;
        wait_builds(&reg, 30, |j| j.len() == 4).await;
        let (x86, _wx, _) = runner(&reg, "x86", AMD, &[X86]).await;
        let (arm, _wm, _) = runner(&reg, "arm", ARM64, &[ARM]).await;
        for r in [&x86, &x86, &arm, &arm] {
            r.run_once("5s").await.unwrap().unwrap();
        }
        listed(&reg, "internal-r", ARM, &["kept"]).await;
        let kept_file = format!("{}/kept_1.0.tar.gz", bin("internal-r", ARM));
        let bytes = reg.get(&kept_file).await.body;

        // One leased, one failed once and waiting, one queued, one parked.
        let by_hand = token(&reg, "by-hand").await;
        let client = HttpLeaseClient::new(&reg.base, &by_hand);
        publish(&reg, "internal-r", "slow", "1.0", "").await;
        wait_builds(&reg, 30, |j| on(j, ARM, "slow").len() == 1).await;
        let slow = lease(&client, ARM).await;
        publish(&reg, "internal-r", "retry", "1.0", "").await;
        wait_builds(&reg, 30, |j| on(j, ARM, "retry").len() == 1).await;
        let retry = lease(&client, ARM).await;
        assert_eq!(retry.payload["source"]["package"], "retry");
        client
            .result(
                &retry.id,
                JobResult {
                    fencing: retry.fencing,
                    idempotency_key: retry.idempotency_key.clone(),
                    outcome: JobOutcome::Failed,
                    result: None,
                    error: Some(registry_worker_kit::JobError {
                        code: "runner.infrastructure".into(),
                        message: "fixture".into(),
                    }),
                },
            )
            .await
            .unwrap();
        publish(&reg, "internal-r", "basepkg", "1.0", "").await;
        publish(&reg, "internal-r", "app", "1.0", "Imports: basepkg\n").await;
        let jobs = wait_builds(&reg, 30, |j| on(j, ARM, "app").len() == 1).await;
        quiet(&reg).await;
        assert_eq!(state(&jobs, ARM, "retry"), "failed");
        assert!(parked(on(&jobs, ARM, "app")[0]));
        let x86_row = row(&reg, X86).await.unwrap();
        assert!(row(&reg, ARM).await.is_some());

        // Off. The lease is renewed first: a restart takes a moment.
        client.heartbeat(&slow.id, slow.fencing).await.unwrap();
        let reg = reg.restart(&text_off).await;
        let client = HttpLeaseClient::new(&reg.base, &by_hand);
        let jobs = wait_builds(&reg, 30, |j| {
            ["retry", "basepkg", "app"]
                .iter()
                .all(|p| on(j, ARM, p).iter().all(|j| cancelled(j)))
        })
        .await;
        for p in ["retry", "basepkg", "app"] {
            assert_eq!(state(&jobs, X86, p), "queued", "{p} stays wanted on x86_64");
            let digest = one_digest(&reg, p).await;
            assert!(
                reg.state()
                    .builds
                    .keys_of_source(digest)
                    .await
                    .unwrap()
                    .is_empty(),
                "{p}: cancelled records no key"
            );
        }
        assert_eq!(state(&jobs, ARM, "slow"), "leased", "in flight goes on");
        let failures = reg.state().builds.failures(None).await.unwrap();
        assert_eq!(
            failures
                .iter()
                .map(|f| (f.target.as_str(), f.package.as_str()))
                .collect::<std::collections::BTreeSet<_>>(),
            [(ARM, "badpkg"), (X86, "badpkg")].into(),
            "a cancelled build is no failure"
        );
        let result = built(
            &reg,
            &by_hand,
            &slow,
            "podman 5.0.3, rootless, linux/arm64",
            ARM_BUILT,
        )
        .await;
        assert_eq!(
            client.result(&slow.id, result).await.unwrap(),
            ResultStatus::Recorded
        );
        listed(&reg, "internal-r", ARM, &["slow", "kept"]).await;
        assert_eq!(reg.get(&kept_file).await.body, bytes, "still served");

        // Nothing new for it; the report and metrics leave it out.
        publish(&reg, "internal-r", "later", "1.0", "").await;
        wait_builds(&reg, 30, |j| !of(j, "later").is_empty()).await;
        quiet(&reg).await;
        assert!(on(&reg.jobs("build").await, ARM, "later").is_empty());
        assert_eq!(row(&reg, ARM).await, None);
        assert_eq!(row(&reg, X86).await.unwrap(), x86_row, "the other's row");
        let metrics = reg.state().builds.metrics().await.unwrap();
        assert_eq!(
            metrics.iter().map(|m| &m.target[..]).collect::<Vec<_>>(),
            [X86]
        );
        // A quarantine still holds its binaries, and a clear lists them.
        let packages = format!("{}/PACKAGES", bin("internal-r", ARM));
        assert_eq!(reg.transition(&kept, "quarantine").await.status, 200);
        build::wait_text(&reg, &packages, 30, |t| !t.contains("Package: kept\n")).await;
        assert_eq!(reg.get(&kept_file).await.status, StatusCode::FORBIDDEN);
        assert_eq!(reg.transition(&kept, "clear").await.status, 200);
        listed(&reg, "internal-r", ARM, &["kept"]).await;

        // On again: what is missing is queued, the rest left as it is.
        let before = reg.jobs("build").await;
        let reg = reg.restart(&text).await;
        wait_builds(&reg, 30, |j| {
            ["retry", "basepkg", "app", "later"]
                .iter()
                .all(|p| on(j, ARM, p).iter().any(|j| j["state"] == "queued"))
        })
        .await;
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        assert!(parked(on(&jobs, ARM, "app")[0]), "on its dependency again");
        for (t, p) in [(ARM, "kept"), (ARM, "slow"), (ARM, "badpkg"), (X86, "kept")] {
            assert_eq!(on(&before, t, p), on(&jobs, t, p), "{p} on {t} untouched");
        }
        let (arm, _wm, fake) = runner(&reg, "arm", ARM64, &[ARM]).await;
        for _ in 0..4 {
            arm.run_once("5s").await.unwrap().unwrap();
        }
        assert_eq!(fake.runs().len(), 4, "four built, nothing built again");
        listed(
            &reg,
            "internal-r",
            ARM,
            &["kept", "slow", "retry", "basepkg", "app", "later"],
        )
        .await;
        reg.stop().await;
    }
}

/// Section 6.2 rule 5: the ranking's prune keeps the requests of a target
/// switched off (a client's too), and switching it on plans them again
/// before any new ranking.
#[tokio::test(flavor = "multi_thread")]
async fn a_switched_off_targets_requests_are_kept_and_planned_again() {
    for b in backends() {
        let up = CranUpstream::start().await;
        up.add_package("rankone", "1.0", "");
        up.add_package("ranktwo", "1.0", "");
        let top = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(top.path(), "rankone\nranktwo\n").unwrap();
        let on_text = matrix("ranked_top = 2", &[(X86, ""), (ARM, "")]);
        let off_text = matrix("ranked_top = 2", &[(X86, ""), (ARM, "enabled = false")]);
        let extra = format!("\n[cran.proxy]\ntop_list = \"{}\"\n", top.path().display());
        // Yesterday: the restarts run at the real time, so the day's
        // ranking runs again there.
        let yesterday = registry_types::time::now_ms() - sched::DAY_MS;
        let (reg, _, text) =
            sched::start_config(b, &format!("{extra}{on_text}"), Some(yesterday)).await;
        sched::proxy(&reg, "cran-proxy", &up.url).await;
        wait_builds(&reg, 60, |j| j.len() == 4).await;
        quiet(&reg).await;
        let requests = async |reg: &Reg, target: &str| {
            let mut out: Vec<String> =
                common::text_rows(reg, "build_requests", &["package", "target"])
                    .await
                    .into_iter()
                    .filter(|r| r["target"].as_deref() == Some(target))
                    .map(|r| r["package"].clone().unwrap())
                    .collect();
            out.sort();
            out.dedup();
            out
        };
        assert_eq!(requests(&reg, ARM).await, ["rankone", "ranktwo"]);

        // Off, and ranktwo leaves the ranking.
        std::fs::write(top.path(), "rankone\n").unwrap();
        let reg = reg.restart(&text.replace(&on_text, &off_text)).await;
        reg.wait_jobs("build.rank", |j| {
            j.iter().filter(|j| j["state"] == "done").count() == 2
        })
        .await;
        quiet(&reg).await;
        assert_eq!(requests(&reg, X86).await, ["rankone"], "pruned");
        assert_eq!(requests(&reg, ARM).await, ["rankone", "ranktwo"], "kept");
        wait_builds(&reg, 30, |j| {
            ["rankone", "ranktwo"]
                .iter()
                .all(|p| cancelled(on(j, ARM, p)[0]))
        })
        .await;

        let reg = reg.restart(&text).await;
        wait_builds(&reg, 30, |j| {
            ["rankone", "ranktwo"]
                .iter()
                .all(|p| state(j, ARM, p) == "queued")
        })
        .await;
        assert_eq!(reg.jobs("build.rank").await.len(), 2, "no new ranking");
        reg.stop().await;
        up.stop();
    }
}

/// A target added later builds what is published already, over several
/// pages, once: a restart with the same configuration plans nothing. With
/// every target switched off all that is queued is cancelled.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_added_later_builds_what_is_published() {
    for b in backends() {
        let one_target = matrix("", &[(X86, "")]);
        let two = matrix("", &[(X86, ""), (ARM, "")]);
        let none = matrix("", &[(X86, "enabled = false"), (ARM, "enabled = false")]);
        let (reg, _, text) = sched::start_config(b, &one_target, None).await;
        hosted(&reg, "internal-r").await;
        // More than two pages of ten.
        for i in 0..23 {
            publish(&reg, "internal-r", &format!("pkg{i:02}"), "1.0", "").await;
        }
        wait_builds(&reg, 60, |j| j.len() == 23).await;
        quiet(&reg).await;
        let text = text.replace(&one_target, &two);
        let reg = reg.restart(&text).await;
        wait_builds(&reg, 60, |j| j.len() == 46).await;
        let pass = reg
            .wait_jobs("build.scope", |j| {
                j.len() == 1 && j[0]["state"] == "done" && j[0]["result"]["complete"] == true
            })
            .await;
        assert_eq!(pass[0]["result"]["scope"].as_array().unwrap().len(), 2);

        let reg = reg.restart(&text).await;
        let sweeps = |reg: &Reg| {
            reg.state()
                .build_sweeps
                .load(std::sync::atomic::Ordering::SeqCst)
        };
        let until = std::time::Instant::now() + Duration::from_secs(60);
        while sweeps(&reg) < 2 {
            assert!(std::time::Instant::now() < until, "no second sweep");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(reg.jobs("build.scope").await, pass, "nothing planned again");

        let reg = reg.restart(&text.replace(&two, &none)).await;
        let jobs = wait_builds(&reg, 30, |j| j.iter().all(cancelled)).await;
        assert_eq!(jobs.len(), 46);
        // Remembered, so the same targets on again are planned again.
        reg.wait_jobs("build.scope", |j| {
            j[0]["state"] == "done" && j[0]["result"]["scope"] == json!([])
        })
        .await;
        let reg = reg.restart(&text).await;
        wait_builds(&reg, 60, |j| j.iter().all(|j| j["state"] == "queued")).await;
        reg.stop().await;
    }
}

/// Test 12: a target at its own cap leases nothing more, another still
/// does, through the API.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_at_its_cap_leaves_room_for_another() {
    for b in backends() {
        let t0 = parse_utc_date("2030-03-01").unwrap();
        let text = matrix(
            "max_concurrent = 4",
            &[(X86, "max_concurrent = 1"), (ARM, "")],
        );
        let (reg, _, _) = sched::start_config(b, &text, Some(t0)).await;
        hosted(&reg, "internal-r").await;
        for i in 0..5 {
            publish(&reg, "internal-r", &format!("pkg{i}"), "1.0", "").await;
        }
        wait_builds(&reg, 30, |j| j.len() == 10).await;
        let caps: Vec<String> = [X86, ARM]
            .iter()
            .map(|t| {
                registry_worker_kit::build::capability(
                    t,
                    "4.5",
                    image(t).rsplit_once('@').unwrap().1,
                )
            })
            .collect();
        let r = reg
            .post(
                "/api/v1/jobs/lease",
                json!({ "kinds": ["build"], "capabilities": caps, "max": 10, "wait": "1s",
                    "worker": "caps-test" }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.json());
        let leased = r.json()["jobs"].as_array().unwrap().clone();
        let n = |t: &str| {
            leased
                .iter()
                .filter(|j| j["payload"]["target"] == t)
                .count()
        };
        assert_eq!((n(X86), n(ARM)), (1, 3), "{leased:#?}");
        reg.stop().await;
    }
}

/// Code review 6.5 V2: the digest of a target and R minor replaced. What
/// waits for the old image is cancelled (no runner of the new one would
/// lease it) and planned on the new one; the other target is untouched.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_image_moves_its_queued_builds() {
    for b in backends() {
        let (reg, _, text) =
            sched::start_config(b, &matrix("", &[(X86, ""), (ARM, "")]), None).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "acmeutils", "1.0", "").await;
        wait_builds(&reg, 30, |j| j.len() == 2).await;
        quiet(&reg).await;
        let new = format!("registry.invalid/fake-r@sha256:{:064}", 99);
        let replaced = text.replace(&image(ARM), &new);
        assert_ne!(text, replaced);
        let reg = reg.restart(&replaced).await;
        let jobs = wait_builds(&reg, 30, |j| on(j, ARM, "acmeutils").len() == 2).await;
        quiet(&reg).await;
        let digest = |image: &str| image.rsplit_once('@').unwrap().1.to_owned();
        for (image, state) in [(image(ARM), "dead"), (new, "queued")] {
            let j = on(&jobs, ARM, "acmeutils")
                .into_iter()
                .find(|j| j["payload"]["image_digest"] == digest(&image))
                .unwrap_or_else(|| panic!("no build on {image}: {jobs:#?}"));
            assert_eq!(j["state"], state, "{j}");
            assert_eq!(cancelled(j), state == "dead", "{j}");
        }
        assert_eq!(state(&jobs, X86, "acmeutils"), "queued");
        reg.stop().await;
    }
}

/// Code review 6.5 V4: the scheduler applies its scope under its fence. One
/// that lost the lease cancels nothing a newer one, with another
/// configuration, planned.
#[tokio::test(flavor = "multi_thread")]
async fn a_scheduler_that_lost_its_lease_cancels_nothing() {
    use registry_server::scheduler::apply_build_scope;
    use registry_store::{JobRepo, LeaseRepo, LifecycleRepo};
    use registry_types::time::now_ms;
    use std::sync::atomic::Ordering;
    for b in backends() {
        let (reg, _, _) = sched::start_config(b, &matrix("", &[(X86, "")]), None).await;
        let state = reg.state();
        let until = std::time::Instant::now() + Duration::from_secs(30);
        // Another process takes the lease and holds it for an hour.
        let newer = loop {
            let store = &state.store;
            store
                .release_lease("scheduler", &state.instance, now_ms())
                .await
                .unwrap();
            let got = store
                .acquire_lease("scheduler", "newer", 3_600_000, now_ms())
                .await
                .unwrap();
            if let Some(l) = got {
                break l;
            }
            assert!(std::time::Instant::now() < until, "the lease never came");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        while state.scheduler_active.load(Ordering::SeqCst) {
            assert!(std::time::Instant::now() < until, "never stood down");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(state.scheduler_fencing.load(Ordering::SeqCst) < newer.fencing);
        // It wants more, and planned it.
        let cap = registry_worker_kit::build::capability(ARM, "4.5", "sha256:newer");
        let mut ob = registry_store::Outbox::new();
        ob.job(registry_store::kinds::build_job(
            "build:newer",
            registry_blob::digest_of(b"newer"),
            POOL,
            &cap,
            json!({}),
            60_000,
            60,
            false,
        ));
        state.store.write_outbox(ob, now_ms()).await.unwrap();
        let queued = async || {
            let j = state.store.job_by_key("build", "build:newer").await;
            j.unwrap().unwrap().state == registry_types::JobState::Queued
        };
        apply_build_scope(&state).await;
        assert!(queued().await, "fenced out: nothing is cancelled");
        // The same call under the lease in force does cancel it.
        state
            .scheduler_fencing
            .store(newer.fencing, Ordering::SeqCst);
        apply_build_scope(&state).await;
        assert!(!queued().await);
        drop(state);
        reg.stop().await;
    }
}

/// Code review 6.5 V5, V6: a run of the pass leaves a scope another
/// configuration recorded as it is, and a source it cannot plan gets a plan
/// of its own instead of being skipped or stopping the pass.
#[tokio::test(flavor = "multi_thread")]
async fn a_scope_pass_keeps_to_its_scope_and_skips_no_source() {
    use registry_store::{BuildScope, JobRepo};
    use sqlx::Connection;
    for b in backends() {
        let (reg, _, _) = sched::start_config(b, &matrix("", &[(X86, "")]), None).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "good", "1.0", "").await;
        let bad = publish(&reg, "internal-r", "badpkg", "1.0", "").await;
        wait_builds(&reg, 30, |j| j.len() == 2).await;
        let (x86, _w, _) = runner(&reg, "x86", AMD, &[X86]).await;
        for _ in 0..2 {
            x86.run_once("5s").await.unwrap().unwrap();
        }
        quiet(&reg).await;
        let state = reg.state();
        let mut job = state
            .store
            .job_by_key("build.scope", "build.scope")
            .await
            .unwrap()
            .unwrap();
        let mut pass = BuildScope::of(job.result.as_ref()).unwrap();
        pass.complete = false;
        // badpkg's key cannot be read: planning it fails.
        let mut conn = common::writable_db(&reg).await;
        let n = sqlx::query("UPDATE build_keys SET failure = '{' WHERE package = 'badpkg'")
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(n.rows_affected(), 1);
        conn.close().await.unwrap();

        job.result = Some(pass.to_json());
        let ob = state.builds.scope_pass(&job).await.unwrap();
        let replans: Vec<&Value> = ob
            .jobs
            .iter()
            .filter(|j| j.kind == "build.plan")
            .map(|j| &j.payload["decision_id"])
            .collect();
        assert_eq!(replans, [&json!(bad)], "its own plan, with retries");
        let after = BuildScope::of(ob.result.as_ref()).unwrap();
        assert!(after.complete, "the pass went on to the end");

        // Recorded by a scheduler with another configuration.
        pass.scope = vec!["build:rhel-8-arm64:4.5:sha256:other".into()];
        job.result = Some(pass.to_json());
        let ob = state.builds.scope_pass(&job).await.unwrap();
        assert!(ob.jobs.is_empty(), "{:?}", ob.jobs);
        assert_eq!(ob.result, job.result, "left as it is");
        drop(state);
        reg.stop().await;
    }
}

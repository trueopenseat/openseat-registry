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
//!   nothing;
//! - what a pass skipped (yanked, or in a repository not active) is planned
//!   once it is available again, whichever node takes the unyank or the
//!   publication (rulings F481, F484);
//! - a pass's builds are a backlog: after new work and within the budget
//!   (F482), and a run of the pass is bounded by the builds it queues
//!   (F483).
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
use registry_store::{
    BuildRequest, BuildScope, BuildWrite, JobRepo, LeaseRepo, LifecycleRepo, Outbox,
};
use registry_types::event::priority;
use registry_types::time::parse_utc_date;
use registry_worker_kit::{
    HttpLeaseClient, JobOutcome, JobResult, LeaseClient, LeaseRequest, LeasedJob, ResultStatus,
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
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
    let (r, work, fake) = try_runner(reg, name, platform, targets).await;
    (r.expect("a runner"), work, fake)
}

/// As [`runner`], or why it does not start.
async fn try_runner(
    reg: &Reg,
    name: &str,
    platform: &str,
    targets: &[&str],
) -> (Result<Runner, String>, tempfile::TempDir, FakeEngine) {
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
    );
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

/// Renews `job` as a runner does until its lease ends or the registry
/// stops: a lease of 15 s does not outlive a test's other steps by itself.
fn renew(client: &HttpLeaseClient, job: &LeasedJob) {
    let (client, id, fencing) = (client.clone(), job.id.clone(), job.fencing);
    tokio::spawn(async move {
        while client.heartbeat(&id, fencing).await.is_ok() {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });
}

/// Leases one build of `target` as a hand-written runner, and renews it.
async fn lease(client: &HttpLeaseClient, target: &str) -> LeasedJob {
    let digest = image(target).rsplit_once('@').unwrap().1.to_owned();
    let job = client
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
        .unwrap_or_else(|| panic!("no build of {target} to lease"));
    renew(client, &job);
    job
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
        // This version's runner does not start on an amd64 host for an
        // arm64 target, and states where a failure ran: from an arm64 host
        // it is recorded.
        publish(&reg, "internal-r", "badpkg", "1.0", "").await;
        wait_builds(&reg, 30, |j| on(j, ARM, "badpkg").len() == 1).await;
        let digest = one_digest(&reg, "badpkg").await;
        let (wrong, _w, _) = try_runner(&reg, "emulating", AMD, &[ARM]).await;
        let e = wrong.err().expect("refused");
        assert!(e.contains("never emulated"), "{e}");
        let (right, _w, _) = runner(&reg, "native", ARM64, &[ARM]).await;
        let end = right.run_once("5s").await.unwrap().unwrap();
        assert!(
            matches!(
                &end,
                registry_runner::JobEnd::Posted(_, ResultStatus::Recorded)
            ),
            "{end:?}"
        );
        let keys = reg.state().builds.keys_of_source(digest).await.unwrap();
        let k = keys.iter().find(|k| k.target == ARM).unwrap();
        assert_eq!(k.state, registry_store::BuildState::Failed);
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
        renew(&client, &slow);
        let jobs = wait_builds(&reg, 30, |j| {
            ["retry", "basepkg", "app"]
                .iter()
                .all(|p| on(j, ARM, p).iter().all(|j| cancelled(j)))
        })
        .await;
        for p in ["retry", "basepkg", "app"] {
            let j = on(&jobs, ARM, p)[0];
            assert_eq!(j["priority"], priority::BUILD_CANCELLED, "{j}");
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
        pass_done(&reg, 2, 2).await;
        wait_builds(&reg, 30, |j| {
            ["retry", "basepkg", "app", "later"]
                .iter()
                .all(|p| on(j, ARM, p).iter().any(|j| j["state"] == "queued"))
        })
        .await;
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        assert!(parked(on(&jobs, ARM, "app")[0]), "on its dependency again");
        // Ruling F482: queued by publications (60) before; what the pass
        // queues again is its backlog, what stayed queued is as it was.
        for p in ["retry", "basepkg", "app", "later"] {
            for (t, band) in [(ARM, priority::BUILD_BACKLOG), (X86, priority::BUILD)] {
                assert_eq!(on(&jobs, t, p)[0]["priority"], band, "{p} on {t}");
            }
        }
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
        // A client asks for one of them there.
        let state_now = reg.state();
        let repo = {
            let r = reg.admin_get("/api/v1/orgs/default/repos/cran-proxy").await;
            r.json()["id"].as_str().unwrap().parse().unwrap()
        };
        let mut ob = Outbox::new();
        ob.build(BuildWrite::Request(BuildRequest {
            repo,
            package: "ranktwo".into(),
            version: "1.0".into(),
            target: ARM.into(),
            r_minor: "4.5".into(),
            tier: "on_demand".into(),
        }));
        state_now.store.write_outbox(ob, yesterday).await.unwrap();
        drop(state_now);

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
        pass_done(&reg, 2, 2).await;
        let jobs = wait_builds(&reg, 30, |j| {
            ["rankone", "ranktwo"]
                .iter()
                .all(|p| state(j, ARM, p) == "queued")
        })
        .await;
        // Ruling F482: no build of a pass is asked for at a better band
        // than the backlog's; a ranked one stays below it.
        for (p, band) in [
            ("rankone", priority::BUILD_RANKED),
            ("ranktwo", priority::BUILD_BACKLOG),
        ] {
            assert_eq!(on(&jobs, ARM, p)[0]["priority"], band, "{p}");
        }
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
        pass_done(&reg, 2, 4).await;
        assert_eq!(reg.jobs("build").await.len(), 46);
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
        pass_done(&reg, 2, 4).await;
        let jobs = reg.jobs("build").await;
        assert!(jobs.iter().all(|j| j["state"] == "queued"), "{jobs:#?}");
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

/// Takes the scheduler's lease for another process, which holds it for an
/// hour, and waits until this one's internal workers are stopped.
async fn stand_down(reg: &Reg) -> registry_store::Lease {
    use registry_types::time::now_ms;
    let state = reg.state();
    // Taken over in one statement, as if the lease had run out a day from
    // now: released first, this scheduler's next renewal could get it back
    // each time.
    let store = &state.store;
    let newer = store
        .acquire_lease("scheduler", "newer", 3_600_000, now_ms() + sched::DAY_MS)
        .await
        .unwrap()
        .expect("the lease");
    let until = std::time::Instant::now() + Duration::from_secs(60);
    while state
        .scheduler_active
        .load(std::sync::atomic::Ordering::SeqCst)
    {
        assert!(std::time::Instant::now() < until, "never stood down");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    newer
}

/// Code review 6.5 V4: the scheduler applies its scope under its fence. One
/// that lost the lease cancels nothing a newer one, with another
/// configuration, planned.
#[tokio::test(flavor = "multi_thread")]
async fn a_scheduler_that_lost_its_lease_cancels_nothing() {
    use registry_server::scheduler::apply_build_scope;
    use registry_types::time::now_ms;
    use std::sync::atomic::Ordering;
    for b in backends() {
        let (reg, _, _) = sched::start_config(b, &matrix("", &[(X86, "")]), None).await;
        let state = reg.state();
        // Another process takes the lease and holds it for an hour.
        let newer = stand_down(&reg).await;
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

/// How long the pass's cursor may stand still: many times what the runs
/// here take on a loaded machine, and the most a run may take at scale
/// (deferred work `build-scope-pass-measurement`).
const PASS_STALLED: Duration = Duration::from_secs(60);

/// The recorded scope, once its pass is over and nothing more is planned.
/// It waits for as long as the pass goes on, not for a fixed time: a pass
/// takes one run after another, and other tests share the machine. It fails
/// when the pass's state has not moved for [`PASS_STALLED`], and in any
/// case after 20 s for each of the `runs` the pass may take. This says
/// nothing of a pass's speed and hides nothing about it: what bounds a run
/// is asserted by its builds, and time is measured, not tested, here.
async fn pass_done(reg: &Reg, targets: usize, runs: u32) -> BuildScope {
    let start = std::time::Instant::now();
    let (mut moved, mut last) = (start, Value::Null);
    loop {
        let jobs = reg.jobs("build.scope").await;
        let j = jobs.first().cloned().unwrap_or(Value::Null);
        let r = &j["result"];
        if j["state"] == "done"
            && r["complete"] == true
            && r["scope"].as_array().map(Vec::len) == Some(targets)
        {
            quiet(reg).await;
            return BuildScope::of(Some(r)).unwrap();
        }
        if last != *r {
            (moved, last) = (std::time::Instant::now(), r.clone());
        }
        assert!(moved.elapsed() < PASS_STALLED, "the pass stands still: {j}");
        assert!(
            start.elapsed() < Duration::from_secs(20) * runs + PASS_STALLED,
            "more than {runs} runs' time: {j}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Sets `patch` on `repo`.
async fn patch(reg: &Reg, repo: &str, mut patch: Value) {
    let path = format!("/api/v1/orgs/default/repos/{repo}");
    patch["revision"] = reg.admin_get(&path).await.json()["revision"].clone();
    let r = reg.send_patch(&path, patch).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.json());
}

async fn transition(reg: &Reg, id: &str, t: &str) {
    let r = reg.transition(id, t).await;
    assert_eq!(r.status, StatusCode::OK, "{t}: {}", r.json());
}

/// Ruling F481: what a pass could not plan, because it was yanked or its
/// repository was read-only or archived, is planned once it is unyanked or
/// the repository is active again. An unyank in a repository that is not
/// active is allowed, and waits for the repository.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_pass_skipped_is_planned_when_it_is_back() {
    for b in backends() {
        let one = matrix("", &[(X86, "")]);
        let two = matrix("", &[(X86, ""), (ARM, "")]);
        let (reg, _, text) = sched::start_config(b, &one, None).await;
        for repo in ["internal-r", "frozen", "stored"] {
            hosted(&reg, repo).await;
        }
        publish(&reg, "internal-r", "kept", "1.0", "").await;
        let yanked = publish(&reg, "internal-r", "yanked", "1.0", "").await;
        publish(&reg, "frozen", "still", "1.0", "").await;
        let both = publish(&reg, "frozen", "both", "1.0", "").await;
        publish(&reg, "stored", "old", "1.0", "").await;
        wait_builds(&reg, 60, |j| j.len() == 5).await;
        transition(&reg, &yanked, "yank").await;
        transition(&reg, &both, "yank").await;
        patch(&reg, "frozen", json!({ "state": "read_only" })).await;
        patch(&reg, "stored", json!({ "state": "archived" })).await;

        let reg = reg.restart(&text.replace(&one, &two)).await;
        let first = pass_done(&reg, 2, 2).await;
        let arm = async |reg: &Reg| {
            quiet(reg).await;
            let jobs = reg.jobs("build").await;
            let mut out: Vec<(String, i64)> = jobs
                .iter()
                .filter(|j| j["payload"]["target"] == ARM)
                .map(|j| {
                    let p = j["payload"]["source"]["package"].as_str().unwrap();
                    (p.to_owned(), j["priority"].as_i64().unwrap())
                })
                .collect();
            out.sort();
            out
        };
        let backlog = |p: &str| (p.to_owned(), priority::BUILD_BACKLOG);
        let mut want = vec![backlog("kept")];
        assert_eq!(arm(&reg).await, want, "the rest was not plannable");

        transition(&reg, &yanked, "unyank").await;
        wait_builds(&reg, 30, |j| on(j, ARM, "yanked").len() == 1).await;
        want.push(("yanked".to_owned(), priority::BUILD));
        assert_eq!(arm(&reg).await, want, "planned as a publication is");

        transition(&reg, &both, "unyank").await;
        assert_eq!(arm(&reg).await, want, "its repository is read-only");
        // An update that sets no repository active starts no pass.
        patch(&reg, "internal-r", json!({ "visibility": "private" })).await;
        patch(&reg, "frozen", json!({ "state": "archived" })).await;
        patch(&reg, "frozen", json!({ "state": "read_only" })).await;
        assert_eq!(pass_done(&reg, 2, 2).await, first);

        for (repo, packages) in [("frozen", vec!["both", "still"]), ("stored", vec!["old"])] {
            let before = pass_done(&reg, 2, 2).await.generation;
            patch(&reg, repo, json!({ "state": "active" })).await;
            assert_eq!(
                pass_done(&reg, 2, 2).await.generation,
                before + 1,
                "one pass"
            );
            want.extend(packages.iter().map(|p| backlog(p)));
            want.sort();
            assert_eq!(arm(&reg).await, want, "{repo}");
        }
        let jobs = reg.jobs("build").await;
        assert_eq!(jobs.len(), 10, "nothing is built twice");
        assert!(
            on(&jobs, X86, "old")[0]["priority"] == priority::BUILD,
            "one queued already keeps its band"
        );
        reg.stop().await;
    }
}

/// Ruling F481, with no pass involved: a source yanked before its plan ran
/// is planned by its unyank, and so is a package published while a
/// dependency was yanked.
#[tokio::test(flavor = "multi_thread")]
async fn an_unyank_plans_the_source_and_what_waits_for_it() {
    for b in backends() {
        let (reg, _, _) = sched::start_config(b, &matrix("", &[(X86, "")]), None).await;
        hosted(&reg, "internal-r").await;
        let dep = publish(&reg, "internal-r", "basepkg", "1.0", "").await;
        wait_builds(&reg, 30, |j| j.len() == 1).await;
        transition(&reg, &dep, "yank").await;
        publish(&reg, "internal-r", "app", "1.0", "Imports: basepkg\n").await;
        quiet(&reg).await;
        assert!(
            of(&reg.jobs("build").await, "app").is_empty(),
            "its dependency is yanked"
        );
        transition(&reg, &dep, "unyank").await;
        wait_builds(&reg, 30, |j| of(j, "app").len() == 1).await;
        quiet(&reg).await;

        // No scheduler: a publication's plan waits until one is back.
        let newer = stand_down(&reg).await;
        let quick = publish(&reg, "internal-r", "quick", "1.0", "").await;
        transition(&reg, &quick, "yank").await;
        let state = reg.state();
        let now = registry_types::time::now_ms();
        state
            .store
            .release_lease("scheduler", &newer.holder, now)
            .await
            .unwrap();
        drop(state);
        reg.wait_jobs("build.plan", |j| {
            j.iter()
                .any(|j| j["payload"]["decision_id"] == quick.as_str() && j["state"] == "done")
        })
        .await;
        quiet(&reg).await;
        assert!(of(&reg.jobs("build").await, "quick").is_empty(), "yanked");
        transition(&reg, &quick, "unyank").await;
        wait_builds(&reg, 30, |j| of(j, "quick").len() == 1).await;
        reg.stop().await;
    }
}

/// Ruling F484: a node that has no target yet takes publications and
/// unyanks after the scheduler's pass for its first target is over. The
/// recorded scope, not that node's configuration, says whether they are
/// planned; the scheduler plans them with its own. Ruling F481: so does a
/// node that read the repository as not active yet. Nothing is queued
/// where nothing was ever built.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_without_targets_leaves_no_publication_unplanned() {
    use registry_types::{RepoState, Transition};
    for b in backends() {
        let none = "\n[build]\ntimeout = \"20m\"\n";
        let on_text = matrix("", &[(X86, "")]);
        let (reg, _, text) = sched::start_config(b, none, None).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "early", "1.0", "").await;
        let mut ids = Vec::new();
        for (p, off) in [
            ("late", "quarantine"),
            ("yanked", "yank"),
            ("stale", "yank"),
        ] {
            ids.push(publish(&reg, "internal-r", p, "1.0", "").await);
            assert!(
                reg.jobs("build.plan").await.is_empty(),
                "a publication queues nothing where nothing is built"
            );
            if off == "yank" {
                transition(&reg, ids.last().unwrap(), off).await;
            }
        }
        transition(&reg, &ids[0], "quarantine").await;
        quiet(&reg).await;
        assert!(reg.jobs("build.scope").await.is_empty());

        let reg = reg.restart(&text.replace(none, &on_text)).await;
        pass_done(&reg, 1, 2).await;
        let jobs = reg.jobs("build").await;
        assert_eq!(jobs.len(), 1, "{jobs:#?}");
        assert_eq!(of(&jobs, "early").len(), 1);

        // The other node's lifecycle, over the same store.
        let state = reg.state();
        let off = registry_build::BuildConfig::default();
        let other = state
            .lifecycle()
            .clone()
            .publish_jobs(Arc::new(move |repo, d| {
                registry_build::plan_on_publish(&off, repo, d)
            }));
        // This node, with the repository as it was read a moment before it
        // was set active again.
        let on = state.builds.config().clone();
        let stale = state
            .lifecycle()
            .clone()
            .publish_jobs(Arc::new(move |repo, d| {
                let mut repo = repo.clone();
                repo.state = RepoState::ReadOnly;
                registry_build::plan_on_publish(&on, &repo, d)
            }));
        let p = registry_types::Principal::bootstrap_admin();
        for (i, (node, package, t)) in [
            (&other, "late", Transition::Clear),
            (&other, "yanked", Transition::Unyank),
            (&stale, "stale", Transition::Unyank),
        ]
        .into_iter()
        .enumerate()
        {
            let id = ids[i].parse().unwrap();
            let d = state.store.decision(id).await.unwrap().unwrap();
            node.transition(&p, id, t, d.revision, None).await.unwrap();
            let jobs = wait_builds(&reg, 30, |j| of(j, package).len() == 1).await;
            assert_eq!(of(&jobs, package)[0]["priority"], priority::BUILD);
        }
        drop((other, stale, state));
        reg.stop().await;
    }
}

/// Ruling F482: what only a pass asks for waits behind new publications,
/// and past the day's budget it is not leased while a publication's build
/// is. A publication that needs a package of the backlog raises it.
#[tokio::test(flavor = "multi_thread")]
async fn a_passes_backlog_waits_for_new_work_and_the_budget() {
    for b in backends() {
        let none = "\n[build]\ntimeout = \"20m\"\n";
        // 36 CPU-seconds a day, two CPUs a build.
        let on_text = matrix("daily_cpu_hours = 0.01\ncpus = 2", &[(X86, "")]);
        let t0 = parse_utc_date("2030-03-01").unwrap() + 10 * 3_600_000;
        let (reg, clock, text) = sched::start_config(b, none, Some(t0)).await;
        hosted(&reg, "internal-r").await;
        let old = ["old1", "old2", "old3", "old4", "basepkg"];
        for p in old {
            publish(&reg, "internal-r", p, "1.0", "").await;
        }
        let reg = reg
            .restart_clocked(&text.replace(none, &on_text), clock.clone())
            .await;
        pass_done(&reg, 1, 2).await;
        let band = |jobs: &[Value], p: &str| on(jobs, X86, p)[0]["priority"].clone();
        let jobs = reg.jobs("build").await;
        assert_eq!(jobs.len(), 5);
        for p in old {
            assert_eq!(band(&jobs, p), priority::BUILD_BACKLOG, "{p}");
        }
        publish(&reg, "internal-r", "app", "1.0", "Imports: basepkg\n").await;
        publish(&reg, "internal-r", "new", "1.0", "").await;
        wait_builds(&reg, 30, |j| j.len() == 7).await;
        quiet(&reg).await;
        let jobs = reg.jobs("build").await;
        for p in ["app", "new", "basepkg"] {
            assert_eq!(band(&jobs, p), priority::BUILD, "{p}");
        }
        assert_eq!(band(&jobs, "old1"), priority::BUILD_BACKLOG);

        let token = token(&reg, "by-hand").await;
        let client = HttpLeaseClient::new(&reg.base, &token);
        let digest = image(X86).rsplit_once('@').unwrap().1.to_owned();
        let lease = async |max: u32| {
            let got = client
                .lease(LeaseRequest {
                    kinds: vec!["build".into()],
                    capabilities: vec![registry_worker_kit::build::capability(X86, "4.5", &digest)],
                    max,
                    wait: "1s".into(),
                    worker: "by-hand".into(),
                })
                .await
                .unwrap();
            let name = |j: &LeasedJob| {
                let p = j.payload["source"]["package"].as_str().unwrap();
                p.to_owned()
            };
            let mut names: Vec<String> = got.iter().map(name).collect();
            names.sort();
            (got, names)
        };
        // Within the budget: new work first, then the backlog.
        let (first, names) = lease(2).await;
        assert_eq!(names, ["basepkg", "new"]);
        let (old, names) = lease(1).await;
        assert_eq!(names, ["old1"], "nothing new waits: the backlog runs");
        // Three builds of ten seconds or more on two CPUs each: past the
        // 36 CPU-seconds.
        clock.set(registry_types::time::Clock::now(&*clock) + 10_000);
        for j in first.iter().chain(&old) {
            client
                .result(
                    &j.id,
                    JobResult {
                        fencing: j.fencing,
                        idempotency_key: j.idempotency_key.clone(),
                        outcome: JobOutcome::Cancelled,
                        result: None,
                        error: None,
                    },
                )
                .await
                .unwrap();
        }
        assert!(lease(4).await.0.is_empty(), "spent: the backlog waits");
        publish(&reg, "internal-r", "fresh", "1.0", "").await;
        wait_builds(&reg, 30, |j| of(j, "fresh").len() == 1).await;
        assert_eq!(lease(4).await.1, ["fresh"], "a publication's build runs");
        let jobs = reg.jobs("build").await;
        for p in ["old2", "old3", "old4"] {
            assert_eq!(state(&jobs, X86, p), "queued", "{p}");
        }
        reg.stop().await;
    }
}

/// Ruling F483: the plan of one source with a large closure is written in
/// several commits, each of whole targets, since every other write waits
/// for one; its last goes with the end of its job. Cut short between two of
/// them, it leaves nothing half planned, and the job's next run ends it.
#[tokio::test(flavor = "multi_thread")]
async fn a_large_closure_is_planned_in_parts() {
    use registry_build::SCOPE_RUN_BUILDS;
    for b in backends() {
        let none = "\n[build]\ntimeout = \"20m\"\n";
        let all: Vec<(&str, &str)> = SUPPORTED.iter().map(|t| (*t, "")).collect();
        let (reg, _, text) = sched::start_config(b, none, None).await;
        hosted(&reg, "internal-r").await;
        let leaves: Vec<String> = (0..30).map(|i| format!("leaf{i:02}")).collect();
        for l in &leaves {
            publish(&reg, "internal-r", l, "1.0", "").await;
        }
        let imports = format!("Imports: {}\n", leaves.join(", "));
        let wide = publish(&reg, "internal-r", "wide", "1.0", &imports).await;
        // The pass queues them all as backlog, 31 on each target.
        let reg = reg.restart(&text.replace(none, &matrix("", &all))).await;
        pass_done(&reg, 8, 6).await;
        // As if none was: the source's own plan asks for them all.
        let store = &reg.state().store;
        for table in ["build_waits", "build_subjects", "jobs WHERE kind = 'build'"] {
            let sql = format!("DELETE FROM {table}");
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(store.writer_pool())
                .await
                .unwrap();
        }
        let d = registry_store::LifecycleRepo::decision(store, wide.parse().unwrap());
        let d = d.await.unwrap().unwrap();
        let plan = registry_store::kinds::build_plan_job(d.repo_id, d.id);
        let mut job = store
            .job_by_key("build.scope", "build.scope")
            .await
            .unwrap()
            .unwrap();
        job.payload = plan.payload.clone();
        // The builds of each target, whole: the leaves may be leased, the
        // wide one waits on every one of them.
        let planned = async || {
            let mut on: BTreeMap<String, usize> = BTreeMap::new();
            for j in reg.jobs("build").await {
                assert_eq!(
                    (&j["state"], &j["priority"]),
                    (&json!("queued"), &json!(60))
                );
                let target = j["payload"]["target"].as_str().unwrap();
                *on.entry(target.to_owned()).or_default() += 1;
            }
            let waits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM build_waits")
                .fetch_one(store.writer_pool())
                .await
                .unwrap();
            assert!(on.values().all(|n| *n == 31), "{on:?}");
            assert_eq!(usize::try_from(waits).unwrap(), 30 * on.len());
            on.len()
        };
        // Its run ends before its last commit (a crash, a lost lease): what
        // it wrote are whole targets, up to the bound and one more closure.
        let last = reg.state().builds.plan(&job).await.unwrap();
        let written = planned().await;
        let n = 31 * written;
        assert!(
            (SCOPE_RUN_BUILDS..SCOPE_RUN_BUILDS + 31).contains(&n),
            "{n}"
        );
        let rest = last.jobs.iter().filter(|j| j.kind == "build").count();
        assert_eq!(n + rest, 31 * 8, "every target");
        // The job runs again and plans the rest, and a run that comes late,
        // its lease lost, changes nothing.
        let mut again = registry_store::Outbox::new();
        again.job(plan);
        store
            .write_outbox(again, registry_types::time::now_ms())
            .await
            .unwrap();
        let until = std::time::Instant::now() + Duration::from_secs(60);
        while reg.jobs("build").await.len() < 31 * 8 {
            assert!(std::time::Instant::now() < until, "not planned again");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        quiet(&reg).await;
        assert_eq!(planned().await, 8);
        reg.state().builds.plan(&job).await.unwrap();
        assert_eq!(planned().await, 8);
    }
}

/// Ruling F483: a run of the pass ends once it has queued 200 builds, also
/// between two targets of one source: it passes that by one closure on one
/// target at most. The next run goes on there, so no source and no target
/// of one is left out.
#[tokio::test(flavor = "multi_thread")]
async fn a_scope_run_is_bounded_by_the_builds_it_queues() {
    use registry_build::SCOPE_RUN_BUILDS;
    for b in backends() {
        let none = "\n[build]\ntimeout = \"20m\"\n";
        let all: Vec<(&str, &str)> = SUPPORTED.iter().map(|t| (*t, "")).collect();
        let (reg, _, text) = sched::start_config(b, none, None).await;
        hosted(&reg, "internal-r").await;
        // Each source with the packages its plan queues builds of: one over
        // the bound alone, the packages it needs, a chain, and in the last
        // page, which is short, three that reach the bound inside the last.
        let leaves: Vec<String> = (0..25).map(|i| format!("leaf{i:02}")).collect();
        let mut order: Vec<(String, Vec<String>)> = vec![("wide".into(), leaves.clone())];
        order.extend(leaves.iter().map(|l| (l.clone(), Vec::new())));
        order.extend((0..10).map(|i| {
            let before = (i > 0).then(|| format!("chain{}", i - 1));
            (format!("chain{i}"), before.into_iter().collect())
        }));
        for (i, part) in [&leaves[..9], &leaves[9..18], &leaves[18..]]
            .into_iter()
            .enumerate()
        {
            order.push((format!("part{i}"), part.to_vec()));
        }
        order.push(("tail".into(), Vec::new()));
        let mut closures: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut sources: Vec<(String, BTreeSet<String>)> = Vec::new();
        for (name, deps) in &order {
            let imports = match deps.join(", ") {
                d if d.is_empty() => d,
                d => format!("Imports: {d}\n"),
            };
            let id = publish(&reg, "internal-r", name, "1.0", &imports).await;
            let mut closure: BTreeSet<String> = deps.iter().cloned().collect();
            closure.extend(
                deps.iter()
                    .filter_map(|d| closures.get(d))
                    .flatten()
                    .cloned(),
            );
            closure.insert(name.clone());
            closures.insert(name.clone(), closure.clone());
            sources.push((id, closure));
        }
        sources.sort();
        let reg = reg.restart(&text.replace(none, &matrix("", &all))).await;
        // 40 sources, ten a run at most.
        pass_done(&reg, 8, 5).await;
        let jobs = reg.jobs("build").await;
        assert_eq!(jobs.len(), 40 * 8, "every source on every target");

        // The same pass again, run by run.
        let state = reg.state();
        let mut job = state
            .store
            .job_by_key("build.scope", "build.scope")
            .await
            .unwrap()
            .unwrap();
        let mut pass = BuildScope::of(job.result.as_ref()).unwrap();
        pass.complete = false;
        let closure_of: BTreeMap<&str, &BTreeSet<String>> =
            sources.iter().map(|(d, c)| (d.as_str(), c)).collect();
        let widest = closure_of.values().map(|c| c.len()).max().unwrap();
        // Where a run ended: the sources handled, and the target it stopped
        // at inside the next one.
        let place = |pass: &BuildScope| {
            let after = pass.after.map(|id| {
                let id = id.to_string();
                1 + sources.iter().position(|(d, _)| *d == id).unwrap()
            });
            let target = pass.at.as_ref().map(|(_, (t, _))| t.clone());
            (after.unwrap_or(0), target)
        };
        let mut planned: BTreeSet<(String, String)> = BTreeSet::new();
        let (mut at, mut inside, mut most) = ((0, None), false, 0);
        while !pass.complete {
            if let Some((_, pair)) = pass.at.clone() {
                // Another source comes next, the one stopped inside being
                // gone: it is planned from its first target.
                let gone = registry_types::id::DecisionId::new();
                let mut asked = Vec::new();
                for at in [Some((gone, pair)), None] {
                    job.result = Some(BuildScope { at, ..pass.clone() }.to_json());
                    let ob = state.builds.scope_pass(&job).await.unwrap();
                    let builds = ob.jobs.into_iter().filter(|j| j.kind == "build");
                    asked.push(builds.map(|j| j.idempotency_key).collect::<Vec<_>>());
                }
                assert_eq!(asked[0], asked[1], "{:?}", pass.at);
            }
            job.result = Some(pass.to_json());
            let ob = state.builds.scope_pass(&job).await.unwrap();
            pass = BuildScope::of(ob.result.as_ref()).unwrap();
            let count = |kind: &str| ob.jobs.iter().filter(|j| j.kind == kind).count();
            assert_eq!(count("build.scope"), usize::from(!pass.complete));
            let run: BTreeSet<(String, String)> = ob
                .jobs
                .iter()
                .filter(|j| j.kind == "build")
                .map(|j| {
                    let of = |v: &Value| v.as_str().unwrap().to_owned();
                    let p = &j.payload;
                    (of(&p["source"]["package"]), of(&p["target"]))
                })
                .collect();
            assert_eq!(run.len(), count("build"), "a shared one once");
            assert!(
                run.len() < SCOPE_RUN_BUILDS + widest,
                "{} builds in a run",
                run.len()
            );
            most = most.max(run.len());
            planned.extend(run.iter().cloned());
            if pass.complete {
                break;
            }
            let end = place(&pass);
            assert!(end > at, "a run goes on: {at:?} to {end:?}");
            assert!(
                end.0 - at.0 == 10 || run.len() >= SCOPE_RUN_BUILDS,
                "{at:?} to {end:?} with {} builds only",
                run.len()
            );
            assert!(end.0 - at.0 <= 10);
            inside |= end.1.is_some();
            at = end;
        }
        assert!(most >= SCOPE_RUN_BUILDS, "the bound was met");
        assert!(inside, "a run stopped inside a source");
        assert_eq!(planned.len(), 40 * 8, "every source on every target");
        drop(state);
        reg.stop().await;
    }
}

/// Ruling F483: sources with nothing to build cost a run only its reads: a
/// page of them is one run, and the cursor is at its end.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_with_nothing_to_build_is_one_run() {
    for b in backends() {
        let (reg, _, _) = sched::start_config(b, &matrix("", &[(X86, "")]), None).await;
        hosted(&reg, "internal-r").await;
        let mut ids = Vec::new();
        for i in 0..11 {
            ids.push(publish(&reg, "internal-r", &format!("pkg{i:02}"), "1.0", "").await);
        }
        ids.sort();
        wait_builds(&reg, 60, |j| j.len() == 11).await;
        let (x86, _w, _) = runner(&reg, "x86", AMD, &[X86]).await;
        for _ in 0..11 {
            x86.run_once("5s").await.unwrap().unwrap();
        }
        quiet(&reg).await;
        let state = reg.state();
        let row = state.store.job_by_key("build.scope", "build.scope").await;
        let mut job = row.unwrap().unwrap();
        let mut pass = BuildScope::of(job.result.as_ref()).unwrap();
        pass.complete = false;
        for (after, jobs) in [(Some(ids[9].clone()), 1), (None, 0)] {
            job.result = Some(pass.to_json());
            let ob = state.builds.scope_pass(&job).await.unwrap();
            assert_eq!(ob.jobs.len(), jobs, "only the next run: {:?}", ob.jobs);
            pass = BuildScope::of(ob.result.as_ref()).unwrap();
            assert_eq!(pass.after.map(|a| a.to_string()), after);
            assert_eq!(pass.complete, after.is_none());
        }
        drop(state);
        reg.stop().await;
    }
}

/// Review of PR 43, s3: what a retry of a dead backlog build brings back
/// stays in the backlog. The build it blocked is planned again in its own
/// band, so neither it nor what it waits for leaves the daily budget. A
/// publication that needs one of them still raises it.
#[tokio::test(flavor = "multi_thread")]
async fn a_retried_backlog_build_stays_in_the_backlog() {
    for b in backends() {
        let none = "\n[build]\ntimeout = \"20m\"\n";
        let on_text = matrix("retry_after = \"1h\"", &[(X86, "")]);
        let t0 = parse_utc_date("2030-03-01").unwrap() + 10 * 3_600_000;
        let (reg, clock, text) = sched::start_config(b, none, Some(t0)).await;
        hosted(&reg, "internal-r").await;
        publish(&reg, "internal-r", "deep", "1.0", "").await;
        publish(&reg, "internal-r", "mid", "1.0", "Imports: deep\n").await;
        publish(&reg, "internal-r", "top", "1.0", "Imports: mid\n").await;
        let reg = reg
            .restart_clocked(&text.replace(none, &on_text), clock.clone())
            .await;
        pass_done(&reg, 1, 1).await;
        let of = async |p: &str| {
            let j = on(&reg.jobs("build").await, X86, p)[0].clone();
            (
                state(std::slice::from_ref(&j), X86, p).to_owned(),
                j["priority"].clone(),
            )
        };
        let backlog = |s: &str| (s.to_owned(), json!(priority::BUILD_BACKLOG));
        for p in ["deep", "mid", "top"] {
            assert_eq!(of(p).await, backlog("queued"), "{p}");
        }
        // deep's runner dies for good; the others are blocked by it.
        let token = token(&reg, "by-hand").await;
        let client = HttpLeaseClient::new(&reg.base, &token);
        for _ in 0..3 {
            let deep = lease(&client, X86).await;
            assert_eq!(deep.payload["source"]["package"], "deep");
            let error = registry_worker_kit::JobError {
                code: "runner.infrastructure".into(),
                message: "fixture".into(),
            };
            let result = JobResult {
                fencing: deep.fencing,
                idempotency_key: deep.idempotency_key.clone(),
                outcome: JobOutcome::Failed,
                result: None,
                error: Some(error),
            };
            client.result(&deep.id, result).await.unwrap();
        }
        wait_builds(&reg, 30, |j| {
            ["deep", "mid", "top"]
                .iter()
                .all(|p| state(j, X86, p) == "dead")
        })
        .await;
        // Due: deep is queued again, and what it blocked is planned again.
        clock.set(registry_types::time::Clock::now(&*clock) + 3_700_000);
        let end = std::time::Instant::now() + std::time::Duration::from_secs(120);
        while of("top").await.0 != "queued" {
            assert!(std::time::Instant::now() < end, "{:?}", of("top").await);
            let _ = registry_server::scheduler::housekeeping(&reg.state(), true).await;
            quiet(&reg).await;
        }
        for p in ["deep", "mid", "top"] {
            assert_eq!(of(p).await, backlog("queued"), "{p}: raised by nobody");
        }
        // Somebody needs mid now.
        publish(&reg, "internal-r", "fresh", "1.0", "Imports: mid\n").await;
        wait_builds(&reg, 30, |j| on(j, X86, "fresh").len() == 1).await;
        quiet(&reg).await;
        for p in ["deep", "mid"] {
            assert_eq!(of(p).await.1, priority::BUILD, "{p}");
        }
        assert_eq!(of("top").await, backlog("queued"));
        reg.stop().await;
    }
}

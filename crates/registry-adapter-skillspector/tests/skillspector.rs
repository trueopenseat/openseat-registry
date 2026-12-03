//! Story 3.4 crit 2 and 3 (E03 R10, R11; INV-10): NVIDIA SkillSpector
//! as two registrations served by one binary. The static stage (egress
//! `none`) and the semantic stage (egress `content(<model host>)`) each
//! pass the conformance kit; a network-calling skill in a public
//! repository gets an `ai-risk` finding from the static stage and a
//! verdict of its own from the semantic one; a private repository's skill
//! never reaches the semantic stage without its opt-in (required:
//! quarantined `lifecycle.scanner_unavailable`), unless the model is local
//! (egress `none`).
//!
//! The static stage runs the real `skillspector` when
//! `REGISTRY_TEST_SKILLSPECTOR` names it (CI's real-tools job), else a
//! replay of SkillSpector 2.13.7 outputs recorded on the same fixtures.
//! The semantic stage needs a model: it runs the tool named by
//! `REGISTRY_TEST_SKILLSPECTOR_SEMANTIC` (with the model configured in
//! the environment) when set, else the replay of a semantic report.

#[path = "../../../conformance/adapter/harness/in_process.rs"]
mod harness;

use harness::{ProcessHarness, assert_passed, out_dir, show};
use registry_adapter_kit::client::Client;
use registry_adapter_kit::fixtures::{self, FixtureType};
use registry_adapter_kit::{Harness, Subject, TIMINGS, run};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

const STATIC: &str = "skillspector-static";
const SEMANTIC: &str = "skillspector-semantic";
const MODEL_HOST: &str = "llm.example";

fn spawn(tool: &Path, stage: &'static str) -> harness::Spawn {
    let tool = tool.to_owned();
    Box::new(move |base, token_file, _| {
        std::process::Command::new(env!("CARGO_BIN_EXE_openseat-registry-adapter-skillspector"))
            .args(["--registry", base, "--token-file"])
            .arg(token_file)
            .arg("--skillspector")
            .arg(&tool)
            .args([
                "--stage",
                stage,
                "--worker",
                "test-skillspector",
                "--model",
                "fixture/model",
            ])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("the adapter binary starts")
    })
}

/// The semantic stage's tool: a real one with its model configured
/// (`REGISTRY_TEST_SKILLSPECTOR_SEMANTIC`), else the replay (no model is
/// reachable from CI).
fn semantic_tool(dir: &Path) -> (PathBuf, bool) {
    match std::env::var_os("REGISTRY_TEST_SKILLSPECTOR_SEMANTIC").filter(|v| !v.is_empty()) {
        Some(t) => (PathBuf::from(t), true),
        None => (fixtures::replay("skillspector", dir), false),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_static_stage_passes_the_kit() {
    let root = tempfile::tempdir().unwrap();
    let (tool, real) = fixtures::tool_or_replay(
        "skillspector",
        "REGISTRY_TEST_SKILLSPECTOR",
        &root.path().join("tool"),
    );
    let mut h = ProcessHarness::new(root.path(), spawn(&tool, "static"));
    let mut s = Subject::new(STATIC, STATIC, "none", false);
    s.fixtures = vec![FixtureType::skill()];
    s.tool = if real {
        registry_adapter_kit::REAL
    } else {
        registry_adapter_kit::REPLAY
    }
    .to_owned();
    if real {
        s.wait = Duration::from_secs(120);
    }
    let r = run(&mut h, &s, &root.path().join("kit"), &out_dir()).await;
    assert_passed(&r);
    assert!(
        r.scenarios["envelope"]
            .detail
            .contains("kitskill: clean published, bad findings"),
        "{}",
        show(&r)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_semantic_stage_passes_the_kit_as_a_content_adapter() {
    let root = tempfile::tempdir().unwrap();
    let (tool, real) = semantic_tool(&root.path().join("tool"));
    let mut h = ProcessHarness::new(root.path(), spawn(&tool, "semantic"));
    let mut s = Subject::new(SEMANTIC, SEMANTIC, "content", false);
    s.registration = format!("egress_hosts = [\"{MODEL_HOST}\"]\ngroup = \"skillspector\"\n");
    s.fixtures = vec![FixtureType::skill()];
    // No model is reachable from CI: the replayed semantic reports are
    // made up in SkillSpector's shape, not recorded.
    s.tool = if real {
        registry_adapter_kit::REAL
    } else {
        registry_adapter_kit::SYNTHESISED
    }
    .to_owned();
    if real {
        s.wait = Duration::from_secs(180);
    }
    let r = run(&mut h, &s, &root.path().join("kit"), &out_dir()).await;
    assert_passed(&r);
}

/// A registry with both stages registered for the skill type, and the
/// binary serving each stage as its own process with a token granted both
/// adapters: the static stage runs the real `skillspector` when
/// `REGISTRY_TEST_SKILLSPECTOR` names it (review G2: crit 2 and 3's static
/// assertions meet the real tool in the real-tools job), the semantic
/// stage [`semantic_tool`].
struct Both {
    h: ProcessHarness,
    root: tempfile::TempDir,
    semantic: harness::Spawn,
    semantic_child: Option<std::process::Child>,
}

fn both_config(root: &Path, semantic: &str) -> String {
    format!(
        "{TIMINGS}\n[extensions.repo_types.kitskill]\nscript = \"{}\"\n[scanners.{STATIC}]\nrequired = true\nmedia_types = [\"{m}\"]\negress = \"none\"\ngroup = \"skillspector\"\n[scanners.{SEMANTIC}]\nmedia_types = [\"{m}\"]\ngroup = \"skillspector\"\n{semantic}\n",
        root.join("kitskill.star").display(),
        m = fixtures::SKILL_MEDIA_TYPE,
    )
}

/// The semantic registration: required, sending content to the model host.
const SEMANTIC_CONTENT: &str =
    "required = true\negress = \"content\"\negress_hosts = [\"llm.example\"]\n";
/// The same with a local model: egress none.
const SEMANTIC_LOCAL: &str = "required = true\negress = \"none\"\n";

impl Both {
    async fn start(semantic: &str) -> (Self, Client) {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("kitskill.star"), FixtureType::skill().star).unwrap();
        let (static_tool, _) = fixtures::tool_or_replay(
            "skillspector",
            "REGISTRY_TEST_SKILLSPECTOR",
            &root.path().join("tool-static"),
        );
        let (semantic_tool, _) = semantic_tool(&root.path().join("tool-semantic"));
        let h = ProcessHarness::new(root.path(), spawn(&static_tool, "static"));
        let mut both = Self {
            h,
            root,
            semantic: spawn(&semantic_tool, "semantic"),
            semantic_child: None,
        };
        let c = both.start_all(semantic).await;
        (both, c)
    }

    /// Starts the registry (same data) with `semantic` as the semantic
    /// registration, then both stages' processes.
    async fn start_all(&mut self, semantic: &str) -> Client {
        let ep = self.h.start(both_config(self.root.path(), semantic)).await;
        let c = Client::new(&ep.base, &ep.admin_token);
        let token = worker_token(&c).await;
        self.h.start_adapter(ep.clone(), token).await;
        let token_file = self.h.work.join("worker.token");
        self.semantic_child = Some((self.semantic)(&ep.base, &token_file, &self.h.work));
        c
    }

    fn stop_semantic(&mut self) {
        if let Some(mut c) = self.semantic_child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// Restarts the registry (same data) with another semantic
    /// registration, and the adapters after it.
    async fn restart(&mut self, semantic: &str) -> Client {
        self.stop_semantic();
        self.h.stop_adapter().await;
        self.start_all(semantic).await
    }

    async fn stop(mut self) {
        self.stop_semantic();
        self.h.stop_adapter().await;
        self.h.stop().await;
    }
}

impl Drop for Both {
    fn drop(&mut self) {
        self.stop_semantic();
    }
}

/// A worker token for the scanners pool answering for both stages.
async fn worker_token(c: &Client) -> String {
    let r = c
        .post(
            "/api/v1/tokens",
            json!({ "kind": "worker", "name": "skillspector", "grants": [
                { "action": "jobs:lease", "resource": "pool/scanners" },
                { "action": "jobs:lease", "resource": format!("scanner/{STATIC}") },
                { "action": "jobs:lease", "resource": format!("scanner/{SEMANTIC}") },
            ] }),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.body);
    r.body["token"].as_str().unwrap().to_owned()
}

fn verdict_of<'a>(d: &'a Value, adapter: &str) -> Option<&'a Value> {
    d["verdicts"]
        .as_array()?
        .iter()
        .find(|v| v["adapter"] == adapter)
}

/// Crit 2: a network-calling skill in a public repository: the static
/// stage's `ai-risk` finding and the semantic stage's verdict, each in
/// the one envelope shape; policy holds the skill for review (an AI
/// verdict never publishes or quarantines by itself).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_stages_judge_a_public_skill() {
    let (both, c) = Both::start(SEMANTIC_CONTENT).await;
    c.hosted("skills", "kitskill", false).await;
    let (id, _) = c
        .upload(
            "skills",
            "weather",
            "1.0",
            fixtures::skill_archive("weather", "1.0", true),
        )
        .await;
    let d = c
        .wait_decision(&id, registry_adapter_kit::WAIT, |d| {
            d["state"] != "scanning" && d["state"] != "staged"
        })
        .await
        .expect("the skill is decided");
    assert_eq!(d["state"], "awaiting_review", "{d}");
    let st = verdict_of(&d, STATIC).expect("a static verdict");
    let sem = verdict_of(&d, SEMANTIC).expect("a semantic verdict");
    for v in [st, sem] {
        registry_adapter_kit::validate_envelope(&v["envelope"]).expect("the one envelope shape");
    }
    assert_eq!(st["verdict"], "findings", "{d}");
    let f = &st["envelope"]["findings"];
    assert!(
        f.as_array().unwrap().iter().any(|f| f["kind"] == "ai-risk"
            && f["stage"] == "static"
            && f["id"].as_str().unwrap().starts_with("skillspector:TT3:")),
        "{d}"
    );
    assert_eq!(
        st["envelope"]["scanner"]["db_version"],
        "skillspector:2.13.7"
    );
    assert_eq!(sem["verdict"], "findings", "{d}");
    assert!(
        sem["envelope"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["stage"] == "semantic"),
        "{d}"
    );
    assert_eq!(
        sem["envelope"]["scanner"]["db_version"],
        "skillspector:2.13.7+model:fixture/model"
    );
    both.stop().await;
}

/// Crit 3: a private repository without opt-in: the static stage scans
/// the skill, the semantic stage is never leased its job (none is made)
/// and, being required, the decision fails closed; with the model local
/// (egress none) the semantic stage is leased normally.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn private_skills_reach_a_model_only_with_consent() {
    let (mut both, c) = Both::start(SEMANTIC_CONTENT).await;
    c.hosted("private-skills", "kitskill", true).await;
    let (id, digest) = c
        .upload(
            "private-skills",
            "rhymes",
            "1.0",
            fixtures::skill_archive("rhymes", "1.0", false),
        )
        .await;
    let d = c
        .wait_state(&id, "quarantined", registry_adapter_kit::WAIT)
        .await
        .expect("the required semantic stage cannot see the file: fail closed");
    assert_eq!(d["reason"], "lifecycle.scanner_unavailable", "{d}");
    // The static stage scanned it; the semantic stage got no job at all.
    let static_job = c
        .wait_decision(&id, registry_adapter_kit::WAIT, |d| {
            verdict_of(d, STATIC).is_some()
        })
        .await
        .expect("a static verdict");
    assert_eq!(verdict_of(&static_job, STATIC).unwrap()["verdict"], "clean");
    assert_eq!(
        static_job["state"], "quarantined",
        "a clean static verdict never releases it while the semantic one is missing"
    );
    assert!(
        c.scans_of(&digest, SEMANTIC).await.is_empty(),
        "never leased: no job exists"
    );
    assert!(verdict_of(&static_job, SEMANTIC).is_none());

    // The model made local (egress none): leased normally.
    let c = both.restart(SEMANTIC_LOCAL).await;
    let (id2, digest2) = c
        .upload(
            "private-skills",
            "rhymes",
            "2.0",
            fixtures::skill_archive("rhymes", "2.0", false),
        )
        .await;
    let d = c
        .wait_state(&id2, "published", registry_adapter_kit::WAIT)
        .await
        .expect("both stages answer a local model's job");
    assert_eq!(verdict_of(&d, SEMANTIC).unwrap()["verdict"], "clean", "{d}");
    // The verdict is recorded before its job completes: wait for the job.
    let end = tokio::time::Instant::now() + registry_adapter_kit::WAIT;
    let jobs = loop {
        let jobs = c.scans_of(&digest2, SEMANTIC).await;
        if jobs.first().is_some_and(|j| j["state"] == "done") || tokio::time::Instant::now() >= end
        {
            break jobs;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0]["state"], "done");

    // And with the repository's opt-in the content stage is leased too.
    let c = both.restart(SEMANTIC_CONTENT).await;
    let opt = c
        .set_config(
            "private-skills",
            json!({ "scanning": { "content_opt_in": [SEMANTIC] } }),
        )
        .await;
    assert!(opt.status.is_success(), "{}", opt.body);
    let (id3, _) = c
        .upload(
            "private-skills",
            "rhymes",
            "3.0",
            fixtures::skill_archive("rhymes", "3.0", false),
        )
        .await;
    let d = c
        .wait_state(&id3, "published", registry_adapter_kit::WAIT)
        .await
        .expect("opted in: the semantic stage is leased");
    assert!(verdict_of(&d, SEMANTIC).is_some(), "{d}");
    both.stop().await;
}

/// An advisory semantic stage never gates: a private skill without opt-in
/// is decided on the static stage alone, and no semantic job is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_advisory_semantic_stage_never_holds_a_private_skill() {
    let (both, c) =
        Both::start("required = false\negress = \"content\"\negress_hosts = [\"llm.example\"]\n")
            .await;
    c.hosted("private-skills", "kitskill", true).await;
    let (id, digest) = c
        .upload(
            "private-skills",
            "rhymes",
            "1.0",
            fixtures::skill_archive("rhymes", "1.0", false),
        )
        .await;
    let d = c
        .wait_state(&id, "published", registry_adapter_kit::WAIT)
        .await
        .expect("published on the static stage");
    assert!(verdict_of(&d, SEMANTIC).is_none(), "{d}");
    assert!(c.scans_of(&digest, SEMANTIC).await.is_empty());
    both.stop().await;
}

/// Review F27, F51: the semantic stage does not start without its model
/// (the model is part of its epoch), and the two stages need two names.
#[test]
fn the_adapter_refuses_an_unnamed_model_and_one_name_for_two_stages() {
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("t");
    std::fs::write(&token, "osr_x").unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!(
            "CARGO_BIN_EXE_openseat-registry-adapter-skillspector"
        ))
        .args(["--registry", "http://127.0.0.1:9", "--token-file"])
        .arg(&token)
        .args(["--skillspector", "/nonexistent/skillspector"])
        .args(args)
        .env_remove("SKILLSPECTOR_MODEL")
        .output()
        .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, err) = run(&["--stage", "semantic"]);
    assert_eq!(code, Some(2));
    assert!(err.contains("needs --model"), "{err}");
    let (code, err) = run(&[
        "--stage",
        "both",
        "--model",
        "m",
        "--static-name",
        "x",
        "--semantic-name",
        "x",
    ]);
    assert_eq!(code, Some(2));
    assert!(err.contains("are both `x`"), "{err}");
}

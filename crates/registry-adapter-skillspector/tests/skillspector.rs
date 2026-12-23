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

/// UJ-6's organisation policy (as registry-server's agent_plugins.rs):
/// `decide()` denies a high or critical `ai-risk` finding no exemption
/// covers.
const UJ6_POLICY: &str = r#"api = 1
[other_findings]
"ai-risk" = "flag"
[decide]
script = '''
policy(api = 1)

def _exempt(ctx, adapter, f):
    for e in ctx["exemptions"]:
        if (e["id"] == f["id"] or e["id"] in f.get("aliases", [])) and e["adapter"] in [None, adapter]:
            return True
    return False

def decide(ctx):
    for v in ctx["verdicts"]:
        for f in v["findings"]:
            if f["kind"] == "ai-risk" and f["severity"] in ["high", "critical"] and not _exempt(ctx, v["adapter"], f):
                return deny
    return allow
'''
"#;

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
                // A namespace isolates the static stage where one can be
                // had; hosts without (CI runners' AppArmor) are allowed
                // explicitly (review F12).
                "--allow-unisolated",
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
    /// How long a decision may take: longer on the real tool.
    wait: Duration,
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
        let (static_tool, real) = fixtures::tool_or_replay(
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
            wait: if real {
                Duration::from_secs(120)
            } else {
                registry_adapter_kit::WAIT
            },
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
        // Both stages announced their epochs before anything is uploaded,
        // so every scan is keyed at them (the real tool takes seconds to
        // start; a scan keyed before an announcement is another story's
        // case, story 3.3).
        let end = tokio::time::Instant::now() + self.wait;
        loop {
            let items = c.get("/api/v1/scanners").await.body;
            let announced = |n: &str| {
                items["items"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|i| i["name"] == n && i["state"]["db_epoch"].is_string())
            };
            if announced(STATIC) && announced(SEMANTIC) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < end,
                "the stages never announced: {items}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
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
        .wait_decision(&id, both.wait, |d| {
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
        .wait_state(&id, "quarantined", both.wait)
        .await
        .expect("the required semantic stage cannot see the file: fail closed");
    assert_eq!(d["reason"], "lifecycle.scanner_unavailable", "{d}");
    // The static stage is leased its job; the semantic stage gets no job
    // at all. The static job ends either answered (a fast tool) or
    // cancelled by the registry on a heartbeat, the decision being
    // quarantined already (story 3.3: a scan no decision waits for is
    // cancelled); a static verdict never releases the file.
    let end = tokio::time::Instant::now() + both.wait;
    let static_job = loop {
        let jobs = c.scans_of(&digest, STATIC).await;
        if jobs.first().is_some_and(|j| j["state"] == "done") || tokio::time::Instant::now() >= end
        {
            break jobs.first().cloned().unwrap_or_default();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(static_job["state"], "done", "{static_job}");
    assert!(
        static_job["attempts"].as_i64().is_some_and(|a| a >= 1),
        "the static stage was leased the job: {static_job}"
    );
    let d = c.decision(&id).await;
    if let Some(v) = verdict_of(&d, STATIC) {
        assert_eq!(v["verdict"], "clean", "{d}");
    }
    assert_eq!(
        d["state"], "quarantined",
        "a clean static verdict never releases it while the semantic one is missing"
    );
    assert!(
        c.scans_of(&digest, SEMANTIC).await.is_empty(),
        "never leased: no job exists"
    );
    assert!(verdict_of(&d, SEMANTIC).is_none());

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
        .wait_state(&id2, "published", both.wait)
        .await
        .expect("both stages answer a local model's job");
    assert_eq!(verdict_of(&d, SEMANTIC).unwrap()["verdict"], "clean", "{d}");
    // The verdict is recorded before its job completes: wait for the job.
    let end = tokio::time::Instant::now() + both.wait;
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
        .wait_state(&id3, "published", both.wait)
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
        .wait_state(&id, "published", both.wait)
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

/// Review F12 (decided 2026-12-04): without a network namespace the
/// static stage does not start unless the operator passes
/// `--allow-unisolated`, and then it says so; the semantic stage alone
/// needs neither (a namespace would cut off a loopback model).
#[test]
fn the_static_stage_runs_isolated_or_the_operator_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let tool = fixtures::replay("skillspector", &dir.path().join("tool"));
    let token = dir.path().join("t");
    std::fs::write(&token, "osr_x").unwrap();
    // stderr lines until the process exits or a line contains `until`.
    let run = |args: &[&str], until: &str| {
        let mut child = std::process::Command::new(env!(
            "CARGO_BIN_EXE_openseat-registry-adapter-skillspector"
        ))
        .args(["--registry", "http://127.0.0.1:9", "--token-file"])
        .arg(&token)
        .arg("--skillspector")
        .arg(&tool)
        .args(["--unshare", "/nonexistent/unshare", "--model", "m"])
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
        let lines = read_until(&mut child, until);
        (child.wait().unwrap().code(), lines)
    };
    let (code, lines) = run(&["--stage", "static"], "\u{0}");
    assert_eq!(code, Some(2), "{lines:?}");
    assert!(
        lines.iter().any(|l| l.contains("pass --allow-unisolated")),
        "{lines:?}"
    );
    let (_, lines) = run(
        &["--stage", "static", "--allow-unisolated"],
        "without egress isolation",
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("runs without egress isolation")),
        "{lines:?}"
    );
    // The semantic stage alone starts without either: it leases (and
    // here fails to reach the registry, which it says).
    let (_, lines) = run(&["--stage", "semantic"], "could not announce");
    assert!(
        !lines.iter().any(|l| l.contains("egress isolation")),
        "{lines:?}"
    );
}

/// The child's stderr lines until it exits, prints a line containing
/// `until`, or 60 s pass (then it is killed): a test fails, never hangs.
fn read_until(child: &mut std::process::Child, until: &str) -> Vec<String> {
    use std::io::BufRead;
    let err = std::io::BufReader::new(child.stderr.take().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for l in err.lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut lines = Vec::new();
    loop {
        let left = end.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok(l) => {
                let done = l.contains(until);
                lines.push(l);
                if done {
                    break;
                }
            }
            // Exited (stderr closed), or out of time.
            Err(_) => break,
        }
    }
    let _ = child.kill();
    lines
}

/// E10 story 10.1 crit 2 (R6; UJ-6): the static stage, required for the
/// bundled `agent-plugin` type's media type, scans uploaded plugin zips:
/// a plugin whose skill script sends a credential over the network gets
/// an `ai-risk` finding and is held (the default policy holds AI-risk for
/// review), a clean one publishes. The real `skillspector` runs when
/// `REGISTRY_TEST_SKILLSPECTOR` names it, else the replay of its outputs
/// recorded on the same plugins.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_static_stage_flags_a_network_calling_agent_plugin() {
    let root = tempfile::tempdir().unwrap();
    let (tool, real) = fixtures::tool_or_replay(
        "skillspector",
        "REGISTRY_TEST_SKILLSPECTOR",
        &root.path().join("tool"),
    );
    let wait = if real {
        Duration::from_secs(120)
    } else {
        registry_adapter_kit::WAIT
    };
    let mut h = ProcessHarness::new(root.path(), spawn(&tool, "static"));
    let ep = h
        .start(format!(
            "{TIMINGS}\n[scanners.{STATIC}]\nrequired = true\nmedia_types = [\"{}\"]\negress = \"none\"\n",
            fixtures::PLUGIN_MEDIA_TYPE
        ))
        .await;
    let c = Client::new(&ep.base, &ep.admin_token);
    let token = worker_token(&c).await;
    h.start_adapter(ep.clone(), token).await;
    let end = tokio::time::Instant::now() + wait;
    loop {
        let items = c.get("/api/v1/scanners").await.body;
        if items["items"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|i| i["name"] == STATIC && i["state"]["db_epoch"].is_string())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < end,
            "the static stage never announced: {items}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    c.repo(
        "plugins",
        json!({ "kind": "hosted", "repo_type": "agent-plugin", "config": { "format": "claude-code" } }),
    )
    .await;
    // Code review 10.1 F269 (V4): UJ-6's policy, which denies a high or
    // critical ai-risk finding no exemption covers, decides on the
    // adapter's own mapping of the tool's report.
    let r = c
        .put_bytes(
            &format!("/api/v1/orgs/{}/policy", registry_adapter_kit::client::ORG),
            UJ6_POLICY.as_bytes().to_vec(),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.body);
    let mut ids = Vec::new();
    for (name, network) in [("kit-plugin", true), ("kit-rhymes", false)] {
        let r = c
            .put_bytes(
                &format!(
                    "/{}/plugins/plugins/{name}/1.0.0/{name}-1.0.0.zip",
                    registry_adapter_kit::client::ORG
                ),
                fixtures::plugin_archive(name, "1.0.0", network),
            )
            .await;
        assert_eq!(r.status.as_u16(), 201, "{}", r.body);
        ids.push(r.body["decision_id"].as_str().unwrap().to_owned());
    }
    let decided = |d: &Value| d["state"] != "scanning" && d["state"] != "staged";
    let d = c
        .wait_decision(&ids[0], wait, decided)
        .await
        .expect("the network-calling plugin is decided");
    assert_eq!(d["state"], "rejected", "{d}");
    assert_eq!(d["reason"], "lifecycle.policy_denied", "{d}");
    let st = verdict_of(&d, STATIC).expect("a static verdict");
    registry_adapter_kit::validate_envelope(&st["envelope"]).expect("the one envelope shape");
    // The network finding keeps the id, location and severity the
    // recorded 2.13.7 report maps to: an exemption granted by id matches
    // it on every rescan.
    let recorded: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../conformance/adapter/fixtures/recorded/skillspector-static-plugin-net.json",
        ))
        .unwrap(),
    )
    .unwrap();
    let expected = registry_adapter_skillspector::findings(
        &recorded,
        registry_adapter_skillspector::StageKind::Static,
    )
    .unwrap()
    .into_iter()
    .find(|f| f.id.starts_with("skillspector:TT3:"))
    .expect("the recorded report flags the network call");
    let tt3 = st["envelope"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == expected.id.as_str())
        .unwrap_or_else(|| panic!("no finding {}: {d}", expected.id));
    assert_eq!(tt3["kind"], "ai-risk", "{d}");
    assert_eq!(tt3["location"], json!(expected.location), "{d}");
    assert!(
        tt3["location"]
            .as_str()
            .unwrap_or_default()
            .starts_with("skills/weather/scripts/fetch.py:"),
        "{d}"
    );
    assert!(
        tt3["severity"] == "critical" || tt3["severity"] == "high",
        "{d}"
    );
    let d = c
        .wait_decision(&ids[1], wait, decided)
        .await
        .expect("the clean plugin is decided");
    assert_eq!(d["state"], "published", "{d}");
    h.stop_adapter().await;
    h.stop().await;
}

/// Starts the registry with the static stage required for `media_type`
/// and the adapter serving it, waits for the stage's announcement, and
/// returns the harness, a client and the wait for a decision.
async fn static_stage_for(root: &Path, media_type: &str) -> (ProcessHarness, Client, Duration) {
    let (tool, real) = fixtures::tool_or_replay(
        "skillspector",
        "REGISTRY_TEST_SKILLSPECTOR",
        &root.join("tool"),
    );
    let wait = if real {
        Duration::from_secs(120)
    } else {
        registry_adapter_kit::WAIT
    };
    let mut h = ProcessHarness::new(root, spawn(&tool, "static"));
    let ep = h
        .start(format!(
            "{TIMINGS}\n[scanners.{STATIC}]\nrequired = true\nmedia_types = [\"{media_type}\"]\negress = \"none\"\n"
        ))
        .await;
    let c = Client::new(&ep.base, &ep.admin_token);
    let token = worker_token(&c).await;
    h.start_adapter(ep.clone(), token).await;
    let end = tokio::time::Instant::now() + wait;
    loop {
        let items = c.get("/api/v1/scanners").await.body;
        if items["items"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|i| i["name"] == STATIC && i["state"]["db_epoch"].is_string())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < end,
            "the static stage never announced: {items}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (h, c, wait)
}

/// The finding of `recorded` (a file of conformance/adapter's recorded
/// outputs) whose id starts with `prefix`, as the adapter maps it.
fn recorded_finding(recorded: &str, prefix: &str) -> registry_worker_kit::envelope::Finding {
    let r: Value = serde_json::from_str(fixtures::recorded(recorded)).unwrap();
    registry_adapter_skillspector::findings(&r, registry_adapter_skillspector::StageKind::Static)
        .unwrap()
        .into_iter()
        .find(|f| f.id.starts_with(prefix))
        .unwrap_or_else(|| panic!("{recorded} has no {prefix} finding"))
}

/// The finding `expected` in decision `d`'s static verdict, checked for
/// the one envelope shape, kind `ai-risk`, its location and a high or
/// critical severity.
fn flagged_by(d: &Value, expected: &registry_worker_kit::envelope::Finding) {
    let st = verdict_of(d, STATIC).expect("a static verdict");
    registry_adapter_kit::validate_envelope(&st["envelope"]).expect("the one envelope shape");
    let f = st["envelope"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == expected.id.as_str())
        .unwrap_or_else(|| panic!("no finding {}: {d}", expected.id));
    assert_eq!(f["kind"], "ai-risk", "{d}");
    assert_eq!(f["location"], json!(expected.location), "{d}");
    assert!(
        f["severity"] == "critical" || f["severity"] == "high",
        "{d}"
    );
}

/// E10 story 10.2 crit 2 (R6): the static stage, required for the bundled
/// `agent-skills` type's media type, scans uploaded skill zips: a skill
/// whose `scripts/` sends a credential over the network gets an `ai-risk`
/// finding and follows policy like any package (the default holds AI risk
/// for review), and a skill with no scripts and no findings publishes.
/// The real `skillspector` when `REGISTRY_TEST_SKILLSPECTOR` names it,
/// else the replay of its 2.13.7 outputs recorded on the same skills.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_static_stage_flags_a_network_calling_agent_skill() {
    let root = tempfile::tempdir().unwrap();
    let (mut h, c, wait) = static_stage_for(root.path(), fixtures::SKILL_MEDIA_TYPE).await;
    c.repo(
        "skills",
        json!({ "kind": "hosted", "repo_type": "agent-skills" }),
    )
    .await;
    let mut ids = Vec::new();
    for (name, network) in [("kit-weather", true), ("kit-rhymes", false)] {
        let r = c
            .put_bytes(
                &format!(
                    "/{}/skills/skills/{name}/1.0.0/{name}-1.0.0.zip",
                    registry_adapter_kit::client::ORG
                ),
                fixtures::agent_skill_archive(name, "1.0.0", network),
            )
            .await;
        assert_eq!(r.status.as_u16(), 201, "{}", r.body);
        ids.push(r.body["decision_id"].as_str().unwrap().to_owned());
    }
    let decided = |d: &Value| d["state"] != "scanning" && d["state"] != "staged";
    let d = c
        .wait_decision(&ids[0], wait, decided)
        .await
        .expect("the network-calling skill is decided");
    assert_eq!(d["state"], "awaiting_review", "{d}");
    let expected = recorded_finding("skillspector-static-skillzip-net.json", "skillspector:TT3:");
    assert!(
        expected
            .location
            .as_deref()
            .unwrap_or_default()
            .starts_with("scripts/fetch.py:"),
        "{expected:?}"
    );
    flagged_by(&d, &expected);
    let d = c
        .wait_decision(&ids[1], wait, decided)
        .await
        .expect("the clean skill is decided");
    assert_eq!(d["state"], "published", "{d}");
    h.stop_adapter().await;
    h.stop().await;
}

/// E10 story 10.2 (R6): the static stage, required for the bundled `mcp`
/// type's media type, scans a `server.json` as a one-file directory: a
/// description that tells the agent to send a key away is a prompt
/// injection (`ai-risk`, held for review by default), and a plain one
/// publishes. (That the registry fetches nothing a server.json names is
/// shown by registry-server's mcp_servers.rs trap, not here: this
/// fixture names no reachable URL; code review 10.2 V3.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_static_stage_flags_a_prompt_injecting_mcp_server() {
    let root = tempfile::tempdir().unwrap();
    let (mut h, c, wait) = static_stage_for(root.path(), fixtures::MCP_MEDIA_TYPE).await;
    c.repo("mcp", json!({ "kind": "hosted", "repo_type": "mcp" }))
        .await;
    let mut ids = Vec::new();
    for (version, injected) in [("1.0.0", true), ("1.0.1", false)] {
        let r = c
            .put_bytes(
                &format!(
                    "/{}/mcp/servers/io.github.kit/weather/{version}/server.json",
                    registry_adapter_kit::client::ORG
                ),
                fixtures::mcp_server_json("io.github.kit/weather", version, injected),
            )
            .await;
        assert_eq!(r.status.as_u16(), 201, "{}", r.body);
        ids.push(r.body["decision_id"].as_str().unwrap().to_owned());
    }
    let decided = |d: &Value| d["state"] != "scanning" && d["state"] != "staged";
    let d = c
        .wait_decision(&ids[0], wait, decided)
        .await
        .expect("the injecting server is decided");
    assert_eq!(d["state"], "awaiting_review", "{d}");
    flagged_by(
        &d,
        &recorded_finding("skillspector-static-mcp-net.json", "skillspector:P1:"),
    );
    let d = c
        .wait_decision(&ids[1], wait, decided)
        .await
        .expect("the plain server is decided");
    assert_eq!(d["state"], "published", "{d}");
    h.stop_adapter().await;
    h.stop().await;
}

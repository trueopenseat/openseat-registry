//! Policy API v1 (E04 story 4.4; policy-api-v1.md): a `decide(ctx)`
//! script declares its own api, answers one of three strings, reaches
//! nothing but its `ctx`, and every failure is a fault the policy fails
//! closed on — the machine's (wall clock, a full pool) told apart from the
//! script's.

use registry_ext::policy::{Answer, PolicyLimits, PolicyLoadError, PolicyScript, Pool};
use registry_types::RegistryCode;
use serde_json::json;
use std::time::Duration;

fn load(text: &str) -> Result<PolicyScript, PolicyLoadError> {
    PolicyScript::load_in(&Pool::new(4), text, PolicyLimits::default())
}

fn script(body: &str) -> PolicyScript {
    load(&format!("policy(api = 1)\n\ndef decide(ctx):\n{body}\n")).unwrap()
}

fn ctx() -> serde_json::Value {
    json!({
        "api": 1,
        "verdicts": [{ "adapter": "osv", "verdict": "clean", "findings": [] }],
        "facts": { "purl": "pkg:generic/a@1", "licence": "MIT" },
        "exemptions": [],
    })
}

#[test]
fn a_script_answers_allow_deny_or_needs_review() {
    for (ret, want) in [
        ("allow", Answer::Allow),
        ("deny", Answer::Deny),
        ("needs_review", Answer::NeedsReview),
        ("\"needs_review\"", Answer::NeedsReview),
    ] {
        let s = script(&format!("    return {ret}"));
        assert_eq!(s.decide(ctx()).unwrap(), want, "{ret}");
        assert_eq!(s.api(), 1);
        assert!(s.digest().starts_with("sha256:"));
    }
    let s =
        script("    return allow if ctx[\"facts\"][\"licence\"] in [\"MIT\"] else needs_review");
    assert_eq!(s.decide(ctx()).unwrap(), Answer::Allow);
    let mut other = ctx();
    other["facts"]["licence"] = json!("GPL-3.0");
    assert_eq!(s.decide(other).unwrap(), Answer::NeedsReview);
}

#[test]
fn the_api_is_declared_and_only_n_runs() {
    for api in [0, 2, -1] {
        let e = load(&format!(
            "policy(api = {api})\ndef decide(ctx):\n    return allow\n"
        ))
        .unwrap_err();
        assert_eq!(
            e,
            PolicyLoadError::Unsupported {
                api,
                supported: vec![1]
            },
            "{api}"
        );
    }
    for (text, why) in [
        ("def decide(ctx):\n    return allow\n", "policy(api"),
        ("policy(api = 1)\n", "decide"),
        (
            "policy(api = \"1\")\ndef decide(ctx):\n    return allow\n",
            "integer",
        ),
        (
            "policy(api = 1, name = \"x\")\ndef decide(ctx):\n    return allow\n",
            "name",
        ),
        (
            "policy(1)\ndef decide(ctx):\n    return allow\n",
            "positional",
        ),
        (
            "policy(api = 1)\npolicy(api = 1)\ndef decide(ctx):\n    return allow\n",
            "twice",
        ),
        ("policy(api = 1)\ndef decide(ctx)\n", ""),
    ] {
        match load(text) {
            Err(PolicyLoadError::Invalid(m)) => assert!(m.contains(why), "{text}: {m}"),
            other => panic!("{text}: {other:?}"),
        }
    }
}

/// The script reaches nothing but `ctx`: no Host API v1 names, no
/// archive, no clock, no `load`, no `print`, no `policy()` in `decide`.
#[test]
fn the_sandbox_holds_only_the_context() {
    for expr in [
        "archive.list()",
        "fail(\"x.y\", \"no\")",
        "repo_type(name = \"x\")",
        "parse.json(\"{}\")",
        "name.normalise(\"a\")",
        "sha256(\"a\")",
        "print(\"x\")",
        "_host(\"policy\", api = 1)",
        "policy(api = 1)",
        "time.now()",
        "struct(a = 1).b",
    ] {
        // An unknown name is refused when the script loads; a known one
        // misused fails the call.
        match load(&format!(
            "policy(api = 1)\n\ndef decide(ctx):\n    x = {expr}\n    return allow\n"
        )) {
            Err(PolicyLoadError::Invalid(_)) => {}
            Err(e) => panic!("{expr}: {e:?}"),
            Ok(s) => {
                let f = s.decide(ctx()).unwrap_err();
                assert_eq!(f.code, RegistryCode::ExtScriptError, "{expr}: {f:?}");
                assert!(!f.transient, "{expr}");
            }
        }
    }
    let e = load("load(\"x.star\", \"y\")\npolicy(api = 1)\ndef decide(ctx):\n    return allow\n");
    assert!(matches!(e, Err(PolicyLoadError::Invalid(_))), "{e:?}");
}

/// Crit 3: a raise, an unknown value or a limit breach is a fault, never
/// an answer; only the wall clock is the machine's.
#[test]
fn failures_are_faults_and_only_the_wall_clock_is_transient() {
    let raises = script("    return ctx[\"nope\"]");
    let f = raises.decide(ctx()).unwrap_err();
    assert_eq!(f.code, RegistryCode::ExtScriptError);
    assert!(f.message.starts_with("decide: "), "{}", f.message);
    assert!(!f.transient);
    for ret in [
        "42",
        "\"allowed\"",
        "None",
        "[allow]",
        "{\"outcome\": allow}",
    ] {
        let f = script(&format!("    return {ret}"))
            .decide(ctx())
            .unwrap_err();
        assert_eq!(f.code, RegistryCode::ExtBadResult, "{ret}: {f:?}");
        assert!(!f.transient);
    }
    let mut limits = PolicyLimits::default();
    // Ticks are reached long before this wall clock on any machine.
    limits.decide.wall = Duration::from_secs(60);
    let spins_ticks = PolicyScript::load_in(
        &Pool::new(1),
        "policy(api = 1)\ndef decide(ctx):\n    for i in range(100000000):\n        pass\n    return allow\n",
        limits,
    )
    .unwrap();
    let f = spins_ticks.decide(ctx()).unwrap_err();
    assert_eq!(f.code, RegistryCode::ExtLimitExceeded);
    assert!(f.message.contains("ticks"), "{}", f.message);
    assert!(!f.transient);
    // A wall clock far below the ticks one is passed first on any machine.
    let mut limits = PolicyLimits::default();
    limits.decide.ticks = u64::MAX;
    limits.decide.wall = Duration::from_millis(1);
    let slow = PolicyScript::load_in(
        &Pool::new(1),
        "policy(api = 1)\ndef decide(ctx):\n    for i in range(1000000000):\n        pass\n    return allow\n",
        limits,
    )
    .unwrap();
    let f = slow.decide(ctx()).unwrap_err();
    assert_eq!(f.code, RegistryCode::ExtLimitExceeded);
    assert!(f.message.contains("wall_clock"), "{}", f.message);
    assert!(f.transient);
}

#[test]
fn a_full_pool_is_the_machines_fault() {
    let pool = Pool::new(1);
    let mut limits = PolicyLimits::default();
    limits.decide.ticks = u64::MAX;
    limits.decide.wall = Duration::from_secs(5);
    let slow = std::sync::Arc::new(
        PolicyScript::load_in(
            &pool,
            "policy(api = 1)\ndef decide(ctx):\n    for i in range(1000000000):\n        pass\n    return allow\n",
            limits,
        )
        .unwrap(),
    );
    let quick = PolicyScript::load_in(
        &pool,
        "policy(api = 1)\ndef decide(ctx):\n    return allow\n",
        PolicyLimits::default(),
    )
    .unwrap();
    let busy = {
        let slow = std::sync::Arc::clone(&slow);
        std::thread::spawn(move || slow.decide(ctx()))
    };
    // Wait for the slow call to hold the one place, then try another; a
    // slow call that never took it fails the test rather than spinning.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while pool.live() == 0 {
        assert!(
            std::time::Instant::now() < deadline && !busy.is_finished(),
            "the slow call never held the pool's place"
        );
        std::thread::yield_now();
    }
    let f = quick.decide(ctx()).unwrap_err();
    assert_eq!(f.code, RegistryCode::RequestBusy);
    assert!(f.transient);
    let _ = busy.join();
}

/// Review G9: at load, a ticks or heap breach is the script's (`policy.invalid`
/// at save, naming `ext.limit_exceeded`), a wall clock the machine's (a
/// fault, transient: the save answers 503 and may be retried).
#[test]
fn load_limits_are_named_and_only_the_wall_clock_is_transient() {
    let heavy =
        "policy(api = 1)\nX = [i for i in range(100000000)]\ndef decide(ctx):\n    return allow\n";
    let mut limits = PolicyLimits::default();
    limits.load.wall = Duration::from_secs(60);
    match PolicyScript::load_in(&Pool::new(1), heavy, limits) {
        Err(PolicyLoadError::Invalid(m)) => {
            assert!(m.contains("ext.limit_exceeded"), "{m}");
            assert!(m.contains("load"), "{m}");
        }
        other => panic!("{other:?}"),
    }
    let mut limits = PolicyLimits::default();
    limits.load.ticks = u64::MAX;
    limits.load.heap = u64::MAX;
    limits.load.wall = Duration::from_millis(1);
    let slow = "policy(api = 1)\ndef spin():\n    for i in range(1000000000):\n        pass\nspin()\ndef decide(ctx):\n    return allow\n";
    match PolicyScript::load_in(&Pool::new(1), slow, limits) {
        Err(PolicyLoadError::Fault(f)) => {
            assert_eq!(f.code, RegistryCode::ExtLimitExceeded);
            assert!(f.transient);
            assert!(f.message.contains("wall_clock"), "{}", f.message);
        }
        other => panic!("{other:?}"),
    }
}

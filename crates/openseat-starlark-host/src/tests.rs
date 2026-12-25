use super::*;
use crate::syntax::MAX_NESTING;
use serde_json::json;

/// A host with `echo`, `fail`, `charge` and `big`.
struct TestHost;

impl Host for TestHost {
    fn call(
        &mut self,
        name: &str,
        args: Vec<Json>,
        _kwargs: serde_json::Map<String, Json>,
        meter: &Meter<'_>,
    ) -> Result<Json, HostFault> {
        match name {
            "echo" => Ok(Json::Array(args)),
            "fail" => Err(HostFault::Fail {
                code: args[0].as_str().unwrap_or_default().to_owned(),
                message: args[1].as_str().unwrap_or_default().to_owned(),
            }),
            "charge" => {
                meter.charge(args[0].as_u64().unwrap_or(0))?;
                Ok(Json::Null)
            }
            "read" => {
                meter.charge_read(args[0].as_u64().unwrap_or(0))?;
                Ok(Json::from(meter.read()))
            }
            // A host function that blocks (a slow store), checking nothing.
            "sleep" => {
                std::thread::sleep(Duration::from_millis(args[0].as_u64().unwrap_or(0)));
                Ok(Json::Null)
            }
            other => Err(HostFault::Error(format!("no host function `{other}`"))),
        }
    }
}

const PRELUDE: &str = r#"
echo = lambda *a: _host("echo", *a)
fail = lambda code, message: _host("fail", code, message)
charge = lambda n: _host("charge", n)
read = lambda n: _host("read", n)
sleep = lambda n: _host("sleep", n)
"#;

fn limits() -> Limits {
    Limits {
        ticks: 100_000,
        heap: 8 << 20,
        wall: Duration::from_millis(500),
        result_nodes: 1000,
        result_text: 64 << 10,
        read: 1 << 20,
    }
}

/// [`limits`] with a wall clock no loaded machine reaches, for what is not
/// about it.
fn patient() -> Limits {
    Limits {
        wall: Duration::from_secs(60),
        ..limits()
    }
}

fn load(text: &str) -> Result<Script, Failure> {
    Script::load("t.star", text, PRELUDE, &["f"], &patient(), TestHost)
        .result
        .map(|(s, _)| s)
}

fn run(text: &str, args: Vec<Json>) -> Result<Json, Failure> {
    load(text)?.call("f", args, &patient(), TestHost).result
}

fn limit_kind(r: Result<Json, Failure>) -> LimitKind {
    match r {
        Err(Failure::Limit { kind, .. }) => kind,
        other => panic!("expected a limit, got {other:?}"),
    }
}

#[test]
fn json_in_json_out_through_host_functions() {
    let r = run(
        "def f(x):\n    return {'got': x, 'echo': echo(1, 'a', [True, None])}\n",
        vec![json!({"k": [1, 2]})],
    )
    .unwrap();
    assert_eq!(
        r,
        json!({"got": {"k": [1, 2]}, "echo": [1, "a", [true, null]]})
    );
}

#[test]
fn fail_carries_code_and_message() {
    let r = run("def f():\n    fail('t.bad', 'no')\n", vec![]);
    assert_eq!(
        r,
        Err(Failure::Fail {
            code: "t.bad".into(),
            message: "no".into()
        })
    );
}

#[test]
fn a_wall_clock_passed_while_the_prelude_runs_is_the_limit() {
    let l = Limits {
        wall: Duration::ZERO,
        ..limits()
    };
    let r = Script::load(
        "t.star",
        "def f():\n    pass\n",
        PRELUDE,
        &["f"],
        &l,
        TestHost,
    )
    .result
    .map(|_| ());
    assert!(
        matches!(
            r,
            Err(Failure::Limit {
                kind: LimitKind::WallClock,
                ..
            })
        ),
        "{r:?}"
    );
}

#[test]
fn each_limit_is_named() {
    let spin =
        "def f():\n    n = 0\n    for i in range(100000000):\n        n += i\n    return n\n";
    let s = load(spin).unwrap();
    assert_eq!(
        limit_kind(s.call("f", vec![], &patient(), TestHost).result),
        LimitKind::Ticks
    );

    let grow = "def f():\n    a = []\n    for i in range(1000):\n        a.append('x' * 100000)\n    return len(a)\n";
    assert_eq!(limit_kind(run(grow, vec![])), LimitKind::Heap);

    let charged = "def f():\n    charge(1 << 30)\n";
    assert_eq!(limit_kind(run(charged, vec![])), LimitKind::Heap);

    // Few ticks, a lot of time: one builtin call per tick that is slow.
    let slow = "def f():\n    s = 'x' * 1000000\n    for i in range(90000):\n        s.replace('y', 'z')\n    return 1\n";
    let s = load(slow).unwrap();
    let wide = Limits {
        ticks: u64::MAX / 2,
        heap: u64::MAX / 2,
        ..limits()
    };
    assert_eq!(
        limit_kind(s.call("f", vec![], &wide, TestHost).result),
        LimitKind::WallClock
    );

    let big = "def f():\n    return list(range(5000))\n";
    assert_eq!(limit_kind(run(big, vec![])), LimitKind::Result);
}

#[test]
fn the_sandbox_has_no_io_clock_randomness_or_load() {
    for (src, what) in [
        ("load('x.star', 'y')\ndef f():\n    pass\n", "load"),
        ("def f():\n    return time.now()\n", "time"),
        ("def f():\n    return random()\n", "random"),
        ("def f():\n    return open('/etc/passwd')\n", "open"),
        ("def f():\n    print('x')\n", "print"),
        ("def f():\n    return http.get('http://x')\n", "http"),
        ("def f():\n    return getenv('HOME')\n", "getenv"),
        ("def f():\n    return _host('echo', 1)\n", "_host"),
    ] {
        // Refused because the name is not bound, not for any other error.
        let r = run(src, vec![]);
        let unbound = match &r {
            Err(Failure::Script(m)) if what == "load" => m.contains("load"),
            Err(Failure::Script(m)) => m.contains("not found") && m.contains(what),
            _ => false,
        };
        assert!(unbound, "{what}: {r:?}");
    }
}

#[test]
fn a_missing_function_is_refused_at_load() {
    assert!(matches!(load("def g():\n    pass\n"), Err(Failure::Script(m)) if m.contains("`f`")));
    assert!(matches!(load("f = 1\n"), Err(Failure::Script(m)) if m.contains("function")));
}

#[test]
fn ticks_are_calls_plus_loop_iterations() {
    let s = load("def g(x):\n    return x + 1\ndef f(n):\n    for i in range(n):\n        g(i)\n    return n\n").unwrap();
    let out = s.call("f", vec![json!(10_000)], &patient(), TestHost);
    assert_eq!(out.result.unwrap(), json!(10_000));
    // 10 000 iterations + 10 000 calls of g: each call costs a tick.
    assert!(
        (19_000..=21_000).contains(&out.usage.ticks),
        "{:?}",
        out.usage
    );
}

#[test]
fn the_digest_is_the_scripts_sha256() {
    let s = load("def f():\n    pass\n").unwrap();
    assert_eq!(s.digest().len(), 64);
    assert_eq!(s.digest(), sha256_hex(b"def f():\n    pass\n"));
}

#[test]
fn a_load_over_a_limit_in_its_last_statement_is_refused() {
    // One statement allocates far more than the heap limit and no statement
    // follows it: the evaluator's checks at the end of the module catch it.
    let r = load("def f():\n    pass\nX = [0] * 4000000\n");
    assert!(
        matches!(
            r,
            Err(Failure::Limit {
                kind: LimitKind::Heap,
                ..
            })
        ),
        "{:?}",
        r.err()
    );
}

#[test]
fn a_wall_clock_limit_too_large_for_the_clock_does_not_panic() {
    let s = load("def f():\n    return 1\n").unwrap();
    let huge = Limits {
        wall: Duration::MAX,
        ..limits()
    };
    assert_eq!(s.call("f", vec![], &huge, TestHost).result, Ok(json!(1)));
}

#[test]
fn bytes_read_for_the_script_are_charged_against_the_read_limit() {
    let r = run("def f():\n    read(1000)\n    return read(24)\n", vec![]);
    assert_eq!(r, Ok(json!(1024)));
    let r = run(
        "def f():\n    for i in range(2000):\n        read(1024)\n",
        vec![],
    );
    assert_eq!(limit_kind(r), LimitKind::Read);
}

#[test]
fn a_result_of_the_wrong_shape_is_a_bad_result_not_a_limit() {
    for src in [
        "def f():\n    return 1.5\n",
        "def f():\n    return {1: 2}\n",
        "def f():\n    return f\n",
        "def f():\n    return 1 << 70\n",
    ] {
        let r = run(src, vec![]);
        assert!(matches!(r, Err(Failure::BadResult(_))), "{src}: {r:?}");
    }
    let mut deep = String::from("def f():\n    x = 1\n");
    for _ in 0..40 {
        deep.push_str("    x = [x]\n");
    }
    deep.push_str("    return x\n");
    assert!(matches!(run(&deep, vec![]), Err(Failure::BadResult(_))));
}

#[test]
fn a_full_pool_refuses_at_once_and_abandoned_threads_keep_their_place() {
    let pool = Pool::new(1);
    let (s, _) = Script::load_in(
        &pool,
        "t.star",
        "def f(n):\n    s = 'x' * 1000000\n    for i in range(n):\n        s.replace('y', 'z')\n    return 1\ndef g(ms):\n    sleep(ms)\n    return 1\n",
        PRELUDE,
        &["f", "g"],
        &patient(),
        TestHost,
    )
    .result
    .unwrap();
    assert_eq!(pool.live(), 0, "the load thread ended");
    let short = Limits {
        ticks: u64::MAX / 2,
        heap: u64::MAX / 2,
        wall: Duration::from_millis(50),
        ..limits()
    };
    // Abandoned at its wall clock inside a host call that does not stop:
    // while the thread runs on, the pool has no place.
    let out = s.call("g", vec![json!(1500)], &short, TestHost);
    assert_eq!(limit_kind(out.result), LimitKind::WallClock);
    assert_eq!(pool.live(), 1, "the abandoned thread keeps its place");
    let mut seen_busy = false;
    let deadline = Instant::now() + Duration::from_secs(10);
    while pool.live() > 0 && Instant::now() < deadline {
        if let Err(Failure::Busy(_)) = s.call("f", vec![json!(1)], &limits(), TestHost).result {
            seen_busy = true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(seen_busy, "refused while the abandoned thread ran");
    assert_eq!(
        pool.live(),
        0,
        "the abandoned thread stopped and gave its place back"
    );

    // A held place makes the next call busy without running it.
    let _held = pool.try_enter().unwrap();
    assert!(matches!(
        s.call("f", vec![json!(1)], &limits(), TestHost).result,
        Err(Failure::Busy(_))
    ));
}

/// Calls `f()` of `text` on a thread that first runs `before_start`, which
/// holds it as a machine that does not schedule it would; the caller waits
/// `start_wait` for the start.
fn call_started_late(
    pool: &Pool,
    text: &str,
    limits: &Limits,
    start_wait: Duration,
    before_start: impl FnOnce() + Send + 'static,
) -> Outcome<Json> {
    let module = load(text).unwrap().module;
    let out = on_thread_after(
        pool,
        limits,
        TestHost,
        start_wait,
        THREAD_STACK,
        before_start,
        move |state| call_on_thread(&module, "f", &[], state),
    );
    Outcome {
        result: out.result.map(|(json, _)| json),
        usage: out.usage,
    }
}

#[test]
fn the_wall_clock_starts_when_the_thread_runs_not_when_it_is_spawned() {
    // The machine leaves the new thread unscheduled for four times the
    // wall clock and the caller's grace together. The script does nothing
    // wrong and must have its answer.
    let l = limits();
    let held = (l.wall + GRACE) * 4;
    let out = call_started_late(
        &Pool::new(1),
        "def f():\n    return 1\n",
        &l,
        held * 10,
        move || std::thread::sleep(held),
    );
    assert_eq!(out.result, Ok(json!(1)));
}

#[test]
fn a_runaway_that_started_late_is_still_stopped() {
    let pool = Pool::new(1);
    let l = Limits {
        ticks: u64::MAX / 2,
        heap: u64::MAX / 2,
        ..limits()
    };
    let held = (l.wall + GRACE) * 2;
    let (tx, rx) = mpsc::channel();
    let out = call_started_late(
        &pool,
        // Days of work.
        "def f():\n    s = 'x' * 1000000\n    for i in range(1000000000):\n        s.replace('y', 'z')\n",
        &l,
        held * 10,
        move || {
            std::thread::sleep(held);
            tx.send(Instant::now()).unwrap();
        },
    );
    let ran = rx.recv().unwrap().elapsed();
    assert_eq!(limit_kind(out.result), LimitKind::WallClock);
    assert!(ran >= l.wall, "stopped early, after {ran:?}");
    // It really stops: the thread ends and gives its place back.
    let deadline = Instant::now() + Duration::from_secs(60);
    while pool.live() > 0 {
        assert!(Instant::now() < deadline, "the runaway kept running");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The system creates no thread (a process limit, no memory for the
/// stack): the machine's fault, not the script's. A stack larger than any
/// address space is refused at once and uses up nothing.
#[test]
fn a_thread_the_system_refuses_is_a_busy_machine_not_a_script_error() {
    let pool = Pool::new(1);
    let out = on_thread_after(
        &pool,
        &limits(),
        TestHost,
        START_WAIT,
        1 << 60,
        || (),
        |_| Ok(()),
    );
    assert!(
        matches!(&out.result, Err(Failure::Busy(m)) if m.contains("could not start")),
        "{:?}",
        out.result.err()
    );
    assert_eq!(pool.live(), 0, "the place was not given back");
}

#[test]
fn a_thread_that_never_starts_does_not_hold_its_caller_and_runs_nothing() {
    let pool = Pool::new(1);
    let (release, held) = mpsc::channel::<()>();
    let ran = Arc::new(AtomicBool::new(false));
    let job_ran = Arc::clone(&ran);
    // The thread is held until the caller has its answer, so returning at
    // all shows that the caller is bounded.
    let out = on_thread_after(
        &pool,
        &limits(),
        TestHost,
        Duration::from_millis(50),
        THREAD_STACK,
        move || {
            let _ = held.recv();
        },
        move |_| {
            job_ran.store(true, Ordering::SeqCst);
            Ok(())
        },
    );
    // Nothing ran, so it is the busy machine, not a limit of the script.
    assert!(
        matches!(&out.result, Err(Failure::Busy(m)) if m.contains("did not start")),
        "{:?}",
        out.result.err()
    );
    assert_eq!(pool.live(), 1, "the late thread keeps its place");
    release.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while pool.live() > 0 {
        assert!(Instant::now() < deadline, "the place was not given back");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !ran.load(Ordering::SeqCst),
        "an abandoned start ran its job"
    );
}

#[test]
fn a_declared_integer_is_read_without_running_the_script() {
    let text = "repo_type(name = \"x\", api = 3)\n\ndef f():\n    return blob.read()\n";
    assert_eq!(
        declared_int("t.star", text, "repo_type", "api").as_deref(),
        Some("3")
    );
    let big = "repo_type(api = 99999999999999999999999)\n";
    assert_eq!(
        declared_int("t.star", big, "repo_type", "api").as_deref(),
        Some("99999999999999999999999")
    );
    for not_literal in [
        "repo_type(api = N)\n",
        "repo_type(api = -1)\n",
        "repo_type(api = \"3\")\n",
        "other(api = 3)\n",
        "def f(:\n",
    ] {
        assert_eq!(
            declared_int("t.star", not_literal, "repo_type", "api"),
            None,
            "{not_literal}"
        );
    }
}

/// Set for the process that takes one script in.
const FORM: &str = "STARLARK_NESTING_FORM";

type Form = (&'static str, bool, fn(usize) -> String);

/// Every way a script nests, `n` times, and whether by indented lines
/// (whose text grows with the square of `n`).
const FORMS: &[Form] = &[
    ("brackets", false, |n| {
        expr(&format!("{}1{}", "(".repeat(n), ")".repeat(n)))
    }),
    ("lists", false, |n| {
        expr(&format!("{}{}", "[".repeat(n), "]".repeat(n)))
    }),
    ("dicts", false, |n| {
        expr(&format!("{}1{}", "{1:".repeat(n), "}".repeat(n)))
    }),
    ("calls", false, |n| {
        expr(&format!("{}1{}", "str(".repeat(n), ")".repeat(n)))
    }),
    ("calls of calls", false, |n| {
        expr(&format!("x{}", "()".repeat(n)))
    }),
    ("indexes", false, |n| expr(&format!("x{}", "[0]".repeat(n)))),
    ("attributes", false, |n| {
        expr(&format!("x{}", ".a".repeat(n)))
    }),
    ("nots", false, |n| expr(&format!("{}x", "not ".repeat(n)))),
    ("signs", false, |n| expr(&format!("{}1", "-".repeat(n)))),
    ("tildes", false, |n| expr(&format!("{}1", "~".repeat(n)))),
    ("sums", false, |n| expr(&format!("x{}", " + x".repeat(n)))),
    ("mixed", false, |n| {
        expr(&format!("x{}", " + x * x".repeat(n / 2)))
    }),
    ("ands", false, |n| expr(&format!("x{}", " and x".repeat(n)))),
    ("ors", false, |n| expr(&format!("x{}", " or x".repeat(n)))),
    ("conditions", false, |n| {
        expr(&format!("{}x", "x if x else ".repeat(n)))
    }),
    ("lambdas", false, |n| {
        expr(&format!("{}x", "lambda: ".repeat(n)))
    }),
    ("lambdas of two", false, |n| {
        expr(&format!("{}x", "lambda a, b: ".repeat(n)))
    }),
    ("comprehensions", false, |n| {
        expr(&format!("{}x{}", "[".repeat(n), " for x in [x]]".repeat(n)))
    }),
    ("clauses", false, |n| {
        expr(&format!("[x{}]", " for x, y in [(x, x)]".repeat(n)))
    }),
    ("ifs in a comprehension", false, |n| {
        expr(&format!("[x for x in [x]{}]", " if x".repeat(n)))
    }),
    ("ifs", true, |n| blocks(n, "if x:", "x = 1")),
    ("fors", true, |n| blocks(n, "for x in [x]:", "x = 1")),
    ("defs", true, |n| blocks(n, "def g():", "return x")),
    ("elses", true, |n| {
        let mut t = "def f(x):\n".to_owned();
        for i in 1..=n {
            t += &format!("{0}if x:\n{0} pass\n{0}else:\n", " ".repeat(i));
        }
        t + &" ".repeat(n + 1) + "pass\n"
    }),
    ("elifs", false, |n| {
        format!(
            "def f(x):\n if x:\n  pass\n{}",
            " elif x:\n  pass\n".repeat(n)
        )
    }),
];

fn expr(e: &str) -> String {
    format!("def f(x):\n return {e}\n")
}

fn blocks(n: usize, head: &str, last: &str) -> String {
    let mut t = "def f(x):\n".to_owned();
    for i in 1..=n {
        t += &format!("{}{head}\n", " ".repeat(i));
    }
    t + &" ".repeat(n + 1) + last + "\n"
}

/// `text`, loaded, called and freed on a thread of 2 MiB, as the server's
/// are; whether it was refused for its nesting, and else loaded.
fn take_in(text: String) -> Result<bool, String> {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            let script = load(&text);
            if let Ok(s) = &script {
                drop(s.call("f", vec![json!(1)], &patient(), TestHost).result);
            }
            assert_eq!(declared_int("t.star", &text, "t", "api"), None);
            match script {
                Ok(_) => Ok(true),
                Err(Failure::Script(m)) if m.contains("nests more than") => Ok(false),
                Err(e) => Err(format!("{e:?}")),
            }
        })
        .unwrap()
        .join()
        .unwrap()
}

/// Run by the test below, in a process of its own.
#[test]
fn one_nested_script() {
    let Ok(form) = std::env::var(FORM) else {
        return;
    };
    let (_, blocks, make) = FORMS.iter().find(|(f, ..)| *f == form).unwrap();
    // As deep as a script of a MiB can nest.
    let deepest = if *blocks { 1_400 } else { 50_000 };
    assert_eq!(take_in(make(deepest)), Ok(false), "{form} {deepest}");
    // As deep as is taken: it is loaded, called and freed.
    let taken = (1..=MAX_NESTING)
        .rev()
        .find(|n| syntax::parse("t.star", make(*n)).is_ok())
        .unwrap();
    assert!(taken >= 50, "{form}: only {taken}");
    assert_eq!(take_in(make(taken)), Ok(true), "{form} {taken}");
}

/// However a script nests, it is refused with an error or it loads: the
/// process goes on.
#[test]
fn a_nested_script_never_overflows_the_stack() {
    let mut broken = Vec::new();
    for (form, ..) in FORMS {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::one_nested_script", "--nocapture"])
            .env(FORM, form)
            .output()
            .unwrap();
        let ran = String::from_utf8_lossy(&out.stdout).contains("1 passed");
        if !out.status.success() || !ran {
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            let why = err.lines().find(|l| !l.is_empty()).unwrap_or_default();
            broken.push(format!("{form}: {} {why}", out.status));
        }
    }
    assert!(broken.is_empty(), "{}", broken.join("\n"));
}

/// What is long but does not nest is no deeper for it.
#[test]
fn a_long_script_is_not_a_deep_one() {
    let def = "def f(x):\n    return x\n";
    for text in [
        "x = [{\"a\": -1}, not 1, (2 + 3)]\n".repeat(20_000),
        format!(
            "x = [\n{}]\n",
            "  {\"a\": [1, -2, x.y(1) if 1 else 2]},\n".repeat(20_000)
        ),
        "def g(x):\n if x:\n  x = 1\n elif 1:\n  x = 2\n else:\n  x = 3\n".repeat(15_000),
        format!(
            "def g(x):\n{}",
            " if x: x = 1\n elif 1: x = 2\n".repeat(15_000)
        ),
        "# ((((((((\n".repeat(50_000),
        format!("x = \"{}\"\n", "((((".repeat(100_000)),
        "x = 1; y = 2\n".repeat(50_000),
    ] {
        syntax::parse("t.star", format!("{text}{def}")).unwrap();
    }
}

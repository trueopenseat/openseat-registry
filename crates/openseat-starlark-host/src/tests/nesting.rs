//! Scripts that nest, in their text or in the values they make, never end
//! the process. What could end it runs in a process of its own.

use super::*;
use crate::syntax::MAX_NESTING;

/// Set for the process that runs one of the cases below: which one.
const CASE: &str = "STARLARK_NESTING_CASE";

/// Runs the test `child` in a process of its own for each of `cases`, a
/// few at a time, and says which of them did not end well.
fn in_children(child: &str, cases: &[&str]) {
    let next = AtomicUsize::new(0);
    let broken = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..2 {
            s.spawn(|| {
                while let Some(case) = cases.get(next.fetch_add(1, Ordering::SeqCst)) {
                    let out = std::process::Command::new(std::env::current_exe().unwrap())
                        .args([
                            "--exact",
                            &format!("tests::nesting::{child}"),
                            "--nocapture",
                        ])
                        .env(CASE, case)
                        .output()
                        .unwrap();
                    let ran = String::from_utf8_lossy(&out.stdout).contains("1 passed");
                    if !out.status.success() || !ran {
                        let err = String::from_utf8_lossy(&out.stderr);
                        let why: Vec<_> = err.lines().filter(|l| !l.is_empty()).take(4).collect();
                        let why = format!("{case}: {} {}", out.status, why.join(" "));
                        broken.lock().unwrap().push(why);
                    }
                }
            });
        }
    });
    let broken = broken.into_inner().unwrap();
    assert!(broken.is_empty(), "{}", broken.join("\n"));
}

/// One way to nest.
enum Form {
    /// What `n` of them put before and after the expression they hold.
    Expr(fn(usize) -> (String, String)),
    /// The lines of `n` of them from this indentation on, with this
    /// expression in their heads, and the indentation of what they hold.
    Block(fn(usize, usize, &str) -> (String, usize)),
}

/// Every way a script nests.
const FORMS: &[(&str, Form)] = &[
    ("brackets", Form::Expr(|n| around("(", n, ")"))),
    ("lists", Form::Expr(|n| around("[", n, "]"))),
    ("dicts", Form::Expr(|n| around("{1:", n, "}"))),
    ("calls", Form::Expr(|n| around("str(", n, ")"))),
    ("calls of calls", Form::Expr(|n| around("", n, "()"))),
    ("indexes", Form::Expr(|n| around("", n, "[0]"))),
    ("attributes", Form::Expr(|n| around("", n, ".a"))),
    ("nots", Form::Expr(|n| around("not ", n, ""))),
    ("signs", Form::Expr(|n| around("-", n, ""))),
    ("tildes", Form::Expr(|n| around("~", n, ""))),
    ("sums", Form::Expr(|n| around("", n, " + x"))),
    (
        "mixed",
        Form::Expr(|n| around("", n.div_ceil(2), " + x * x")),
    ),
    ("ands", Form::Expr(|n| around("", n, " and x"))),
    ("ors", Form::Expr(|n| around("", n, " or x"))),
    ("conditions", Form::Expr(|n| around("x if x else ", n, ""))),
    ("lambdas", Form::Expr(|n| around("lambda: ", n, ""))),
    (
        "lambdas of two",
        Form::Expr(|n| around("lambda a, b: ", n, "")),
    ),
    (
        "comprehensions",
        Form::Expr(|n| around("[", n, " for x in [x]]")),
    ),
    (
        "clauses",
        Form::Expr(|n| {
            let clauses = " for x, y in [(x, x)]".repeat(n);
            ("[".to_owned(), clauses + "]")
        }),
    ),
    (
        "ifs in a comprehension",
        Form::Expr(|n| {
            let ifs = " if x".repeat(n);
            ("[".to_owned(), format!(" for x in [x]{ifs}]"))
        }),
    ),
    (
        "ifs",
        Form::Block(|n, at, e| heads(n, at, &format!("if {e}:"))),
    ),
    (
        "fors",
        Form::Block(|n, at, e| heads(n, at, &format!("for x in [{e}]:"))),
    ),
    (
        "defs",
        Form::Block(|n, at, e| heads(n, at, &format!("def g(a = {e}):"))),
    ),
    (
        "elses",
        Form::Block(|n, at, e| {
            let mut t = String::new();
            for i in at..at + n {
                let i = " ".repeat(i);
                t += &format!("{i}if {e}:\n{i} pass\n{i}else:\n");
            }
            (t, at + n)
        }),
    ),
    (
        "elifs",
        Form::Block(|n, at, e| {
            let i = " ".repeat(at);
            let elifs = format!("{i} pass\n{i}elif {e}:\n").repeat(n);
            (format!("{i}if x:\n{elifs}"), at + 1)
        }),
    ),
];

fn around(before: &str, n: usize, after: &str) -> (String, String) {
    (before.repeat(n), after.repeat(n))
}

fn heads(n: usize, at: usize, head: &str) -> (String, usize) {
    let lines = (at..at + n).map(|i| format!("{}{head}\n", " ".repeat(i)));
    (lines.collect(), at + n)
}

/// `run` of `outer` that hold one of `inner`, `times` in each other.
fn nested(outer: &Form, run: usize, inner: &Form, times: usize) -> String {
    let mut text = "def f(x):\n".to_owned();
    let mut at = 1;
    let last = match (outer, inner) {
        (Form::Expr(outer), Form::Expr(inner)) => {
            let ((a, d), (b, c)) = (outer(run), inner(1));
            format!("{}x{}", (a + &b).repeat(times), (c + &d).repeat(times))
        }
        // An expression holds no block: each head has a run of it.
        (Form::Expr(outer), Form::Block(inner)) => {
            let (a, b) = outer(run);
            let (lines, to) = inner(times, at, &format!("{a}x{b}"));
            text += &lines;
            at = to;
            "x".to_owned()
        }
        // Half of the depth in blocks, the other in the innermost line.
        (Form::Block(outer), Form::Expr(inner)) => {
            let (lines, to) = outer(run * times, at, "x");
            text += &lines;
            at = to;
            let (a, b) = inner(run * times);
            format!("{a}x{b}")
        }
        (Form::Block(outer), Form::Block(inner)) => {
            for _ in 0..times {
                for (form, n) in [(outer, run), (inner, 1)] {
                    let (lines, to) = form(n, at, "x");
                    text += &lines;
                    at = to;
                }
            }
            "x".to_owned()
        }
    };
    text + &" ".repeat(at) + "return " + &last + "\n"
}

/// `text`, loaded and called on a quarter of the
/// smallest stack, and freed on one of 2 MiB, as the server's threads
/// have; whether it was refused for its nesting, and else loaded.
fn take_in(text: String) -> Result<bool, String> {
    let l = Limits {
        heap: 256 << 20,
        ..patient()
    };
    let stack = MIN_STACK / 4..=MIN_STACK / 4;
    let (one, start) = (Pool::new(1), START_WAIT);
    let free = move || {
        let f = ["f".to_owned()];
        let load = move |s: &State| load_on_thread("t.star", text, PRELUDE, &f, s);
        let out = on_thread_after(&one, &l, TestHost, start, stack.clone(), || (), load);
        match out.result {
            Ok((module, _)) => {
                let called = module.clone();
                let call = move |s: &State| call_on_thread(&called, "f", &[json!(1)], s);
                drop(on_thread_after(&one, &l, TestHost, start, stack, || (), call).result);
                Ok(true)
            }
            Err(Failure::Script(m)) if m.contains("nests more than") => Ok(false),
            Err(e) => Err(format!("{e:?}")),
        }
    };
    let small = std::thread::Builder::new().stack_size(2 << 20);
    small.spawn(free).unwrap().join().unwrap()
}

/// The most of `make`'s that is taken, fewer than `refused`.
fn most_taken(mut refused: usize, make: impl Fn(usize) -> String) -> usize {
    let mut taken = 1;
    assert!(syntax::too_deep(&make(refused)));
    while refused - taken > 1 {
        let n = taken.midpoint(refused);
        if syntax::too_deep(&make(n)) {
            refused = n
        } else {
            taken = n
        }
    }
    taken
}

/// Run by the test below: one form, alone and with each of the others.
#[test]
fn one_form() {
    let Ok(case) = std::env::var(CASE) else {
        return;
    };
    let (_, outer) = FORMS.iter().find(|(f, _)| *f == case).unwrap();
    // Alone, as deep as a script of a MiB can nest.
    let none = Form::Expr(|_| Default::default());
    let deepest = match outer {
        Form::Expr(_) => 50_000,
        Form::Block(_) => 1_400,
    };
    let alone = |n| nested(outer, n, &none, 1);
    assert_eq!(take_in(alone(deepest)), Ok(false), "{case} {deepest}");
    let taken = most_taken(2 * MAX_NESTING, alone);
    assert!(taken >= 240, "{case}: only {taken}");
    assert_eq!(take_in(alone(taken)), Ok(true), "{case} {taken}");
    for n in [taken, deepest] {
        assert_eq!(declared_int("t.star", &alone(n), "t", "api"), None);
    }

    for (name, inner) in FORMS {
        for run in [1, 40] {
            let what = format!("{case} {run}, {name}");
            // Far deeper than is taken, however it is counted.
            // (An expression in the heads of blocks is no deeper for it.)
            let limit = match (outer, inner) {
                (Form::Expr(_), Form::Block(_)) => MAX_NESTING + 1,
                _ => 2 * MAX_NESTING / run,
            };
            let deep = match inner {
                Form::Block(_) => limit,
                Form::Expr(_) => 4 * limit,
            };
            let make = |n| nested(outer, run, inner, n);
            assert!(syntax::too_deep(&make(deep)), "{what} {deep}");
            // Some pairs are no Starlark (`- not x`).
            if run > 1 && syntax::parse("t.star", make(2)).is_ok() {
                let taken = most_taken(limit, make);
                assert_eq!(take_in(make(taken)), Ok(true), "{what} {taken}");
            }
        }
    }
}

/// However a script nests, it is refused with an error or it loads, and
/// the process goes on.
#[test]
fn a_nested_script_never_overflows_the_stack() {
    let forms: Vec<_> = FORMS.iter().map(|(f, _)| *f).collect();
    in_children("one_form", &forms);
}

/// A comma between a lambda's parameters does not end the conditions that
/// are open around it, nor one between the names of a `for`.
#[test]
fn a_comma_in_a_lambda_ends_nothing_around_it() {
    let run = "x if x else ".repeat(49);
    for names in [
        "a, b",
        "a = 1, b = x",
        "a = lambda c, d: c, b = 1",
        "*, a, b",
    ] {
        let text = format!(
            "def f(x):\n return {}x\n",
            format!("{run}lambda {names}: ").repeat(71)
        );
        assert_eq!(take_in(text), Ok(false), "{names}");
    }
    let text = format!(
        "def f(x):\n return [x{}]\n",
        format!(" for a in {run}x for a, b in x").repeat(71)
    );
    assert_eq!(take_in(text), Ok(false));
    // Nor does the `;` of one line end an `if` that goes on.
    let elifs = " elif x: x = 1; x = 2\n".repeat(5_000);
    let text = format!("def f(x):\n if x: x = 1\n{elifs}");
    assert_eq!(take_in(text), Ok(false));
}

/// What is around a closed bracket is on top of all that is in it.
#[test]
fn what_follows_a_bracket_goes_around_it() {
    for (open, close) in [
        ("(", ")"),
        ("[", "]"),
        ("[1, ", ", 2]"),
        ("f(1, ", ", a = 2)"),
    ] {
        for after in [" + x", ".a", "[0]", "()", " or x"] {
            let text = format!(
                "def f(x):\n return {}x{}\n",
                open.repeat(90),
                format!("{close}{}", after.repeat(90)).repeat(90)
            );
            assert_eq!(take_in(text), Ok(false), "{open} {close}{after}");
        }
    }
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
        format!(
            "def g(x):\n{}",
            " if x:\n  x = 1\n elif 1:\n  x = 2\n x = x + 1\n".repeat(15_000)
        ),
        format!("x = [{}]\n", "lambda a, b = 1: a, ".repeat(20_000)),
        "# ((((((((\n".repeat(50_000),
        format!("x = \"{}\"\n", "((((".repeat(100_000)),
        "x = 1; y = 2\n".repeat(50_000),
    ] {
        syntax::parse("t.star", format!("{text}{def}")).unwrap();
    }
}

/// Scripts people write, flat but long: loaded and called.
#[test]
fn a_flat_script_of_hundreds_of_terms_is_taken() {
    let list = |n: usize, term: &dyn Fn(usize) -> String, by: &str| {
        (0..n).map(term).collect::<Vec<_>>().join(by)
    };
    let elifs = |n: usize| {
        let elifs = list(n, &|i| format!(" elif x == {i}:\n  y = {i}\n"), "");
        format!(" if x == -1:\n  y = -1\n{elifs}")
    };
    let sum = list(300, &|_| "x".into(), " + ");
    for (what, body, want) in [
        ("sum", format!(" return {sum}\n"), 2100),
        (
            "or",
            format!(
                " return {}\n",
                list(300, &|i| format!("(x == {i} and {i})"), " or ")
            ),
            7,
        ),
        (
            "or of comparisons",
            format!(
                " if {}:\n  return 1\n",
                list(100, &|i| format!("x == {i}"), " or ")
            ),
            1,
        ),
        ("elif", format!("{} return y\n", elifs(300)), 7),
        (
            "elif, then a sum",
            format!("{} return y + {sum}\n", elifs(900)),
            2107,
        ),
        (
            "lambdas in a list",
            format!(
                " return [{}][x](1)\n",
                list(500, &|i| format!("lambda a: a + {i}"), ", ")
            ),
            8,
        ),
        (
            "lambdas in a dict",
            format!(
                " return {{{}}}[x](1, 2)\n",
                list(500, &|i| format!("{i}: lambda a, b: b + {i}"), ", ")
            ),
            9,
        ),
    ] {
        let text = format!("def f(x):\n{body}");
        assert_eq!(run(&text, vec![json!(7)]), Ok(json!(want)), "{what}");
    }
}

/// Ways to put a value in another: a function's parameter `p` holds the
/// value so far.
const VALUES: &[(&str, &str)] = &[
    ("list", "[v]"),
    ("list, appended", "append(v)"),
    ("tuple", "(v,)"),
    ("tuple of two", "(1, v)"),
    ("dict", "{1: v}"),
    ("struct", "struct(a = v)"),
    ("struct in a dict", "{1: struct(a = v)}"),
    ("closure", "closure(v)"),
    ("default", "default(v)"),
    ("method", "[(v,)].index"),
    // Many for one tick, so that the heap limit is what ends them.
    (
        "tuples",
        "((((((((((((((((v,),),),),),),),),),),),),),),),)",
    ),
    (
        "tuples of two",
        "(1, (1, (1, (1, (1, (1, (1, (1, (1, (1, (1, (1, (1, (1, (1, (1, v))))))))))))))))",
    ),
    (
        "structs",
        "struct(a = struct(a = struct(a = struct(a = struct(a = struct(a = v))))))",
    ),
];

/// What recurses over a value: at the call, and at the load.
const USES: &[&str] = &[
    "len(str(v))",
    "len(repr(v))",
    "len(\"%r\" % (v,))",
    "len(\"%s\" % [v])",
    "len(\"{}\".format(v))",
    "fail(v)",
    "fail(\"no\", v)",
    "{}[v]",
    "v + 1",
    "v()",
    "v == [v]",
    "sorted([v, v])",
    "len({v: 1})",
    "v",
];

/// A script that nests `n` values made by `step`, and then does `then`.
fn values(step: &str, n: &str, then: &str) -> String {
    format!(
        "def append(p):
    l = []
    l.append(p)
    return l
def closure(p):
    return lambda: p
def default(p):
    def g(a = p):
        return a
    return g
def make(n):
    v = ()
    for i in range(n):
        v = {step}
    return v
{then}
",
    )
    .replace("make(N)", &format!("make({n})"))
}

/// The limits scripts load under in the server.
fn default_load() -> Limits {
    Limits {
        ticks: 100_000,
        heap: 16 << 20,
        ..patient()
    }
}

/// Loads `text` and calls its `f`, both under [`default_load`]: how it
/// ended does not matter, that it did does. Whether the values were made.
fn survives(text: &str) -> (bool, bool) {
    let load = Script::load(
        "t.star",
        text,
        "echo = lambda *a: _host(\"echo\", *a)\n",
        &["f"],
        &default_load(),
        TestHost,
    );
    let Ok((s, _)) = load.result else {
        return (false, false);
    };
    let called = s.call("f", vec![], &default_load(), TestHost).result;
    (true, !matches!(called, Err(Failure::Limit { .. })))
}

/// Run by the test below: values of one kind, as deep as the limits
/// allow.
#[test]
fn one_value() {
    let Ok(case) = std::env::var(CASE) else {
        return;
    };
    let (_, step) = VALUES.iter().find(|(v, _)| *v == case).unwrap();
    // The deepest that loads: it is frozen.
    let global = |n: usize| {
        let then = "y = make(N)\nz = [1]\nz2 = [2]\ndef f():\n    return 1";
        values(step, &n.to_string(), then)
    };
    let (mut most, mut over) = (1_000, 100_000);
    assert!(survives(&global(most)).0);
    while over - most > 1_000 {
        let n = most.midpoint(over);
        if survives(&global(n)).0 {
            most = n
        } else {
            over = n
        }
    }
    eprintln!("{case}: {most} levels");
    assert!(most >= 10_000, "{case}: only {most} levels");
    for used in USES {
        // Nested by the call, and by the call on what the load kept.
        for v in ["()", "y"] {
            let n = most - most / 20;
            let then = format!(
                "y = make({most})\ndef f():\n    v = {v}\n    for i in range({n}):\n        v = {step}\n    return {used}"
            );
            let (loads, runs) = survives(&values(step, "0", &then));
            assert!(loads && runs, "{case}: {used} on {v}");
        }
    }
}

/// However deep a script nests values as it runs, it ends with a result or
/// an error, and the process goes on.
#[test]
fn a_nested_value_never_overflows_the_stack() {
    let cases: Vec<_> = VALUES.iter().map(|(v, _)| *v).collect();
    in_children("one_value", &cases);
}

/// Run by the test below: one statement that nests as fast as one can,
/// so that a thousand ticks pass between two looks at the heap.
#[test]
fn one_fast_statement() {
    let Ok(case) = std::env::var(CASE) else {
        return;
    };
    let (n, before, after) = match case.as_str() {
        "tuples" => (490, "(", ",)"),
        "tuples of two" => (490, "(1, ", ")"),
        "structs" => (245, "{1: struct(a = ", ")}"),
        "functions" => (240, "lambda a = ", ": a"),
        other => panic!("{other}"),
    };
    let one = format!("{}l.pop(){}", before.repeat(n), after.repeat(n));
    // All but as deep as the heap allows, then a statement that nests on
    // and prints, in the call and in the load.
    let sixteen = format!("{}v{}", "(1, ".repeat(16), ")".repeat(16));
    let text = format!(
        "def f():
    v = ()
    for i in range(15000):
        v = {sixteen}
    l = [v]
    [str(l) if i == 200 else l.append({one}) for i in range(990)]
    return 1
"
    );
    assert!(survives(&text).0);
    survives(&format!("{text}y = f()\n"));
}

#[test]
fn a_statement_that_nests_past_the_heap_limit_does_not_overflow_the_stack() {
    in_children(
        "one_fast_statement",
        &["tuples", "tuples of two", "structs", "functions"],
    );
}

/// Memory of this process that is in use, in bytes.
#[cfg(target_os = "linux")]
fn resident() -> usize {
    let s = std::fs::read_to_string("/proc/self/statm").unwrap();
    s.split(' ').nth(1).unwrap().parse::<usize>().unwrap() * 4096
}

/// Run by the test below.
#[cfg(target_os = "linux")]
#[test]
fn one_full_pool() {
    if std::env::var(CASE).is_err() {
        return;
    }
    // The largest stacks there are, as many as a pool may hold by default.
    let pool = Pool::new(64);
    let l = Limits {
        heap: MAX_HEAP,
        ..default_load()
    };
    let text = "def f(n):\n    v = ()\n    for i in range(n):\n        v = (1, v)\n    s = str(v)\n    sleep(300)\n    return len(s)\n";
    let load = |l: &Limits| {
        Script::load_in(&pool, "t.star", text, PRELUDE, &["f"], l, TestHost)
            .result
            .unwrap()
            .0
    };
    let (small, large) = (load(&default_load()), load(&l));
    let call = |s: &Script, n: u64, l: &Limits| s.call("f", vec![json!(n)], l, TestHost).result;
    std::thread::scope(|s| {
        for _ in 0..64 {
            s.spawn(|| assert_eq!(call(&large, 1, &l), Ok(json!(7))));
        }
    });
    // One that touches tens of MiB of its stack gives them back.
    let before = resident();
    for _ in 0..5 {
        assert!(call(&small, 90_000, &default_load()).is_ok());
    }
    // (The last thread may still be on its way out.)
    let deadline = Instant::now() + Duration::from_secs(60);
    while resident() > before + (30 << 20) {
        assert!(Instant::now() < deadline, "{} bytes are held", resident());
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The stacks are address space: a full pool of the largest starts, and a
/// thread gives back what it touched.
#[cfg(target_os = "linux")]
#[test]
fn a_full_pool_of_the_largest_stacks_runs_and_gives_them_back() {
    in_children("one_full_pool", &["pool"]);
}

/// A higher heap limit has a larger stack, up to the most there is.
#[test]
fn the_stack_grows_with_the_heap_limit() {
    let mib = 1 << 20;
    assert_eq!(stack_for(0, 16 * mib), (16 * 28 + 640) << 20);
    assert!(stack_for(16 * mib, 64 * mib) > stack_for(0, 64 * mib));
    assert_eq!(stack_for(u64::MAX, u64::MAX), stack_for(MAX_HEAP, MAX_HEAP));
    // No limit has more than that either.
    let s = load("def f():\n    return charge(1100 << 20)\n").unwrap();
    let l = Limits {
        heap: u64::MAX,
        ..patient()
    };
    let out = s.call("f", vec![], &l, TestHost).result;
    assert_eq!(limit_kind(out), LimitKind::Heap);
}

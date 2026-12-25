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
        // An expression holds no block: the innermost head has the run.
        (Form::Expr(outer), Form::Block(inner)) => {
            let (a, b) = outer(run);
            for (n, e) in [(times, "x"), (1, &format!("{a}x{b}"))] {
                let (lines, to) = inner(n, at, e);
                text += &lines;
                at = to;
            }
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
/// usual stack, and freed on one of 2 MiB, as the server's threads
/// have; whether it was refused for its nesting, and else loaded.
fn take_in(text: String) -> Result<bool, String> {
    let l = Limits {
        heap: 256 << 20,
        ..patient()
    };
    let stack = THREAD_STACK / 4;
    let (one, start) = (Pool::new(1), START_WAIT);
    let free = move || {
        let f = ["f".to_owned()];
        let load = move |s: &State| load_on_thread("t.star", text, PRELUDE, &f, s);
        let out = on_thread_after(&one, &l, TestHost, start, stack, || (), load);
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

    // Runs of it that each hold one of another form.
    let run = 40;
    for (name, inner) in FORMS {
        let what = format!("{case}, {name}");
        // (Blocks around one run: as many as are taken.)
        let limit = match (outer, inner) {
            (Form::Expr(_), Form::Block(_)) => MAX_NESTING + 1,
            _ => 2 * MAX_NESTING / run,
        };
        let make = |n| nested(outer, run, inner, n);
        assert!(syntax::too_deep(&make(4 * limit)), "{what}");
        let taken = most_taken(limit, make);
        match take_in(make(taken)) {
            Ok(true) => {}
            // Some pairs are no Starlark (`- not x`).
            Err(e) if e.contains("Parse error") => {}
            other => panic!("{what} {taken}: {other:?}"),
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

/// Ways to put a value `v` in another, and how often: well within what the
/// stack holds in a debug build. Values nested several times deeper still
/// overflow it ([`THREAD_STACK`]).
const VALUES: &[(&str, &str, usize)] = &[
    ("lists", "[v]", 60_000),
    ("tuples", "(v,)", 50_000),
    ("tuples of two", "(1, v)", 40_000),
    ("dicts", "{1: v}", 50_000),
    ("structs", "struct(a = v)", 30_000),
    ("closures", "closure(v)", 15_000),
];

/// The limits policies and types have in the server for a load, but for
/// the wall clock.
fn default_load() -> Limits {
    Limits {
        ticks: 100_000,
        heap: 16 << 20,
        ..patient()
    }
}

/// Run by the test below: values of one kind, kept by the load and printed
/// by the calls.
#[test]
fn one_value() {
    let Ok(case) = std::env::var(CASE) else {
        return;
    };
    let (_, step, n) = VALUES.iter().find(|(v, ..)| *v == case).unwrap();
    let text = format!(
        "def closure(p):
    return lambda: p
def make(n):
    v = ()
    for i in range(n):
        v = {step}
    return v
y = make({n})
def f(how):
    if how == 0:
        fail(y)
    return len(str(y) if how == 1 else \"%r\" % (y,)) > 0
"
    );
    let (s, _) = Script::load("t.star", &text, "", &["f"], &default_load(), TestHost)
        .result
        .unwrap();
    let call = |how| {
        s.call("f", vec![json!(how)], &default_load(), TestHost)
            .result
    };
    assert!(matches!(call(0), Err(Failure::Script(_))));
    assert_eq!(call(1), Ok(json!(true)));
    assert_eq!(call(2), Ok(json!(true)));
}

#[test]
fn values_nested_tens_of_thousands_deep_are_kept_and_printed() {
    let cases: Vec<_> = VALUES.iter().map(|(v, ..)| *v).collect();
    in_children("one_value", &cases);
}

/// Run by the test below.
#[test]
fn one_ordinary_script() {
    if std::env::var(CASE).is_err() {
        return;
    }
    let entries: String = (0..5_000)
        .map(|i| format!("    \"k{i}\": [{i}, -{i}, \"a\" + \"b\"],\n"))
        .collect();
    let text = format!("d = {{\n{entries}}}\ndef f(k):\n    return d[k][0]\n");
    let l = Limits {
        heap: 64 << 20,
        ..default_load()
    };
    let (s, _) = Script::load("t.star", &text, "", &["f"], &default_load(), TestHost)
        .result
        .unwrap();
    std::thread::scope(|t| {
        for _ in 0..4 {
            t.spawn(|| {
                for _ in 0..5 {
                    let r = s.call("f", vec![json!("k7")], &l, TestHost).result;
                    assert_eq!(r, Ok(json!(7)));
                }
            });
        }
    });
}

/// Evaluations leave the rest of the process its address space: a machine
/// or a service may limit it.
#[cfg(unix)]
#[test]
fn an_ordinary_script_runs_in_4_gib_of_address_space() {
    let out = std::process::Command::new("sh")
        .args(["-c", "ulimit -v 4194304 && exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "tests::nesting::one_ordinary_script"])
        .env(CASE, "ordinary")
        .output()
        .unwrap();
    let ran = String::from_utf8_lossy(&out.stdout).contains("1 passed");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && ran, "{} {err}", out.status);
}

//! The one facade over the `starlark` crate (spine AD-11, AD-24).
//!
//! `starlark` is pinned exactly and has no stability promise across 0.x,
//! so this is the only crate that names it (`cargo xtask check-deps`).
//! Everything that crosses this crate's API is JSON ([`Json`]): arguments,
//! results, host-function calls and the declaration a script makes when it
//! is loaded. An embedder (the Registry's `registry-ext`, later the Hub)
//! supplies the vocabulary: a *prelude* (Starlark text that binds the names
//! a script may use to calls of the host) and a [`Host`] that answers those
//! calls.
//!
//! The evaluation pattern is the Hub's (`openseat-content/src/engine.rs`):
//! each evaluation runs on a thread of its own, so a host-side wall-clock
//! deadline can abandon it; host functions charge the bytes they hand to a
//! script against the heap limit; the result is copied out of the script's
//! heap within bounds. Ticks and heap use the evaluator's own counters
//! (`set_max_tick_count`, `set_max_heap_size`), which `starlark` 0.14.3 has.
//!
//! A script has no `load`, no `print`, no clock, no randomness, no file,
//! network or environment access: the globals are the Starlark standard
//! functions, `struct`, and whatever the prelude binds.

mod convert;
mod syntax;

use starlark::codemap::FileSpanRef;
use starlark::collections::SmallMap;
use starlark::environment::{FrozenModule, Globals, GlobalsBuilder, LibraryExtension, Module};
use starlark::eval::{BeforeStmtFunc, BeforeStmtFuncDyn, Evaluator};
use starlark::starlark_module;
use starlark::values::tuple::UnpackTuple;
use starlark::values::{Heap, Value};
use std::cell::{Cell, RefCell};
use std::ops::RangeInclusive;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

pub use serde_json::Value as Json;

/// The deepest call chain of a script. Starlark has no recursion.
const MAX_CALL_DEPTH: usize = 64;

/// The most heap one evaluation may have; a higher limit counts as this.
/// The stack grows with the heap ([`stack_for`]), so this bounds it too.
pub const MAX_HEAP: u64 = 1 << 30;

/// Stack for each byte of heap. `starlark` recurses over a value when it
/// freezes it, formats it (`str`, `%r`, `fail`, an error's message) and
/// collects garbage, with no bound of its own. The worst measured is
/// `str((1, (1, ...)))` in a debug build: 685 bytes of stack for a level of
/// 32 bytes, so 21.4 to one (13.5 in a release build; tuples of one, when
/// frozen, 17.8 and 14.6; everything else less).
const STACK_PER_HEAP: u64 = 28;

/// Stack for what a script nests past its heap limit before that is seen.
/// The limit is checked before each statement and every thousand ticks. In
/// between, each tick can add the levels of one expression, which
/// [`syntax::MAX_NESTING`] bounds: at most 250 functions of 1851 bytes of
/// stack each, or 500 tuples of 685; 463 MB for a thousand ticks.
const STACK_PAST_HEAP: u64 = 640 << 20;

/// The smallest stack an evaluation runs on, where the machine refuses a
/// larger one. A script nested as deep as is taken needs less than a
/// quarter of it in a debug build.
const MIN_STACK: usize = 64 << 20;

/// The stack of an evaluation that may use `heap` bytes and starts from
/// values that took `kept` (the script's own, from its load): enough for
/// the deepest value that fits. It is address space: only what is touched
/// takes memory, and the system has it back when the thread ends.
fn stack_for(kept: u64, heap: u64) -> usize {
    let heap = kept.min(MAX_HEAP) + heap.min(MAX_HEAP);
    usize::try_from(heap * STACK_PER_HEAP + STACK_PAST_HEAP).unwrap_or(usize::MAX / 2)
}

/// Bounds on the arguments of one host-function call.
const ARG_NODES: usize = 10_000;
const ARG_TEXT: usize = 1 << 20;

/// How long the caller waits beyond the wall-clock limit for the
/// evaluation to report the limit itself before abandoning it.
const GRACE: Duration = Duration::from_millis(100);

/// How long the caller waits for a new evaluation thread to start running.
/// The wall clock starts with the thread, so time the machine takes to
/// schedule it is not the script's; this bounds the caller when it never
/// does.
const START_WAIT: Duration = Duration::from_secs(5);

/// Limits of one evaluation (a load or a call).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Function calls plus loop iterations (the evaluator's ticks; checked
    /// every thousand).
    pub ticks: u64,
    /// Peak bytes of the script's heap plus bytes charged by host
    /// functions; at most [`MAX_HEAP`].
    pub heap: u64,
    /// Host-side wall clock, from when the evaluation's thread starts
    /// running (not from when it is spawned). The caller waits at most 5 s
    /// for that start ([`Failure::Busy`] when it does not come: nothing
    /// ran), then this limit plus 100 ms.
    ///
    /// It is time passed, not CPU time: once the thread has started, a
    /// host too loaded to schedule it for the rest of the limit still ends
    /// the evaluation with [`LimitKind::WallClock`], although the script
    /// did nothing wrong. An embedder must treat that kind as a fault of
    /// the machine that may be retried, never as a verdict on the script
    /// or its input.
    pub wall: Duration,
    /// Parts (values) of the returned value.
    pub result_nodes: usize,
    /// Bytes of text in the returned value.
    pub result_text: usize,
    /// Bytes the host reads on the script's behalf ([`Meter::charge_read`]):
    /// archive bytes inflated or copied for it, in this evaluation.
    pub read: u64,
}

/// A bound on live evaluation threads, shared by everything that evaluates
/// through it. A thread counts from its start until it ends, so one
/// abandoned at its wall clock keeps its place until it stops: worst-case
/// memory is the pool's size times the largest heap limit, and up to 21
/// times that in stack while scripts format or keep values nested as deep
/// as their heap allows. A full pool refuses the evaluation with
/// [`Failure::Busy`] at once.
#[derive(Clone, Debug)]
pub struct Pool {
    inner: Arc<PoolInner>,
}

#[derive(Debug)]
struct PoolInner {
    live: AtomicUsize,
    max: usize,
}

impl Pool {
    /// A pool of at most `max` live evaluation threads (at least one).
    pub fn new(max: usize) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                live: AtomicUsize::new(0),
                max: max.max(1),
            }),
        }
    }

    /// The process's default pool (64 threads), for callers that set none.
    pub fn shared() -> Pool {
        static P: OnceLock<Pool> = OnceLock::new();
        P.get_or_init(|| Pool::new(64)).clone()
    }

    /// Evaluation threads alive now, abandoned ones included.
    pub fn live(&self) -> usize {
        self.inner.live.load(Ordering::SeqCst)
    }

    pub fn max(&self) -> usize {
        self.inner.max
    }

    fn try_enter(&self) -> Option<Slot> {
        let inner = &self.inner;
        let mut live = inner.live.load(Ordering::SeqCst);
        loop {
            if live >= inner.max {
                return None;
            }
            match inner
                .live
                .compare_exchange(live, live + 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return Some(Slot(Arc::clone(inner))),
                Err(now) => live = now,
            }
        }
    }
}

/// One place in a [`Pool`], given back when the thread holding it ends.
struct Slot(Arc<PoolInner>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Which limit was reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    Ticks,
    Heap,
    WallClock,
    /// The returned value is larger than `result_nodes` / `result_text`.
    Result,
    /// The host read more than `read` bytes for the script.
    Read,
}

impl LimitKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LimitKind::Ticks => "ticks",
            LimitKind::Heap => "heap",
            LimitKind::WallClock => "wall_clock",
            LimitKind::Result => "result",
            LimitKind::Read => "read",
        }
    }
}

/// Why an evaluation produced no value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// A limit was reached.
    Limit { kind: LimitKind, message: String },
    /// A host function refused on the script's behalf (`fail(code, msg)`).
    Fail { code: String, message: String },
    /// The function returned a value that is not JSON: a float, a
    /// function, a non-string dict key, an integer beyond 64 bits, or one
    /// nested too deep.
    BadResult(String),
    /// The pool had no free place, or the machine did not create or start
    /// the evaluation's thread: nothing ran.
    Busy(String),
    /// Anything else: the script is wrong. First line says what.
    Script(String),
}

/// What an evaluation used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub ticks: u64,
    /// Peak bytes of the script's heap.
    pub peak_heap: u64,
    /// Bytes charged by host functions.
    pub charged: u64,
    /// Bytes the host read for the script ([`Meter::charge_read`]).
    pub read: u64,
    pub elapsed: Duration,
}

/// A host function's error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostFault {
    /// End the evaluation with [`Failure::Fail`].
    Fail { code: String, message: String },
    /// A script error with this message (wrong arguments, not available
    /// here, …).
    Error(String),
    /// A charge went over the heap limit ([`Meter::charge`]).
    Limit(String),
}

/// Charges host-side memory handed to the script.
pub struct Meter<'a>(&'a State);

impl Meter<'_> {
    /// Past the wall clock, or abandoned by its caller: a host function
    /// doing long work (reading an archive by ranges) calls this as it goes
    /// (every charge does), and stops instead of running on past the limit,
    /// holding the pool's place. An error ends the evaluation with
    /// [`LimitKind::WallClock`].
    pub fn in_time(&self) -> Result<(), HostFault> {
        let s = self.0;
        if self.clock().expired() {
            let message = format!(
                "the evaluation ran longer than {} ms",
                s.limits.wall.as_millis()
            );
            s.hit(LimitKind::WallClock, &message);
            return Err(HostFault::Limit(message));
        }
        Ok(())
    }

    /// Counts `bytes` against the heap limit; an error ends the evaluation
    /// with [`LimitKind::Heap`] (or [`LimitKind::WallClock`] once the
    /// evaluation is out of time).
    pub fn charge(&self, bytes: u64) -> Result<(), HostFault> {
        self.in_time()?;
        let total = self.0.charged.get().saturating_add(bytes);
        self.0.charged.set(total);
        if total > self.0.limits.heap {
            let message = format!(
                "host functions handed more than {} bytes to the script",
                self.0.limits.heap
            );
            self.0.hit(LimitKind::Heap, &message);
            return Err(HostFault::Limit(message));
        }
        Ok(())
    }

    /// Counts `bytes` the host read on the script's behalf against the
    /// read limit; an error ends the evaluation with [`LimitKind::Read`]
    /// (or [`LimitKind::WallClock`] once the evaluation is out of time).
    pub fn charge_read(&self, bytes: u64) -> Result<(), HostFault> {
        self.in_time()?;
        let total = self.0.read.get().saturating_add(bytes);
        self.0.read.set(total);
        if total > self.0.limits.read {
            let message = format!(
                "the host read more than {} bytes for the script",
                self.0.limits.read
            );
            self.0.hit(LimitKind::Read, &message);
            return Err(HostFault::Limit(message));
        }
        Ok(())
    }

    /// Bytes read so far ([`Meter::charge_read`]).
    pub fn read(&self) -> u64 {
        self.0.read.get()
    }

    /// The evaluation's deadline, for a reader deep in a host function
    /// that cannot reach the meter (the raw input under a decoder).
    pub fn clock(&self) -> Clock {
        Clock {
            deadline: self.0.deadline,
            abandoned: Arc::clone(&self.0.abandoned),
        }
    }
}

/// An evaluation's deadline ([`Meter::clock`]): says when the evaluation
/// is out of time or abandoned by its caller. It records nothing; the host
/// function then calls [`Meter::in_time`] for the limit's error.
#[derive(Clone, Debug)]
pub struct Clock {
    deadline: Instant,
    abandoned: Arc<AtomicBool>,
}

impl Clock {
    /// A clock that expires at `deadline` (tests of host functions).
    pub fn until(deadline: Instant) -> Self {
        Self {
            deadline,
            abandoned: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Past the deadline, or abandoned.
    pub fn expired(&self) -> bool {
        self.abandoned.load(Ordering::Relaxed) || Instant::now() >= self.deadline
    }
}

/// Answers the calls the prelude makes through `_host(name, *args, **kw)`.
/// One host serves one evaluation, on the evaluation's thread.
pub trait Host: Send + 'static {
    fn call(
        &mut self,
        name: &str,
        args: Vec<Json>,
        kwargs: serde_json::Map<String, Json>,
        meter: &Meter<'_>,
    ) -> Result<Json, HostFault>;
}

/// A loaded script: its functions, frozen.
#[derive(Clone)]
pub struct Script {
    module: FrozenModule,
    digest: String,
    pool: Pool,
    /// The heap limit of its load: how large what it keeps may be.
    kept: u64,
}

/// The result of an evaluation and what it used.
pub struct Outcome<T> {
    pub result: Result<T, Failure>,
    pub usage: Usage,
}

impl Script {
    /// Evaluates `prelude` (which alone sees `_host`) and then the script
    /// `text` with the prelude's public names bound, under `limits`. Checks
    /// that every name in `functions` is a function. Returns the script and
    /// the host (which may have recorded declarations).
    pub fn load<H: Host>(
        file_name: &str,
        text: &str,
        prelude: &str,
        functions: &[&str],
        limits: &Limits,
        host: H,
    ) -> Outcome<(Script, H)> {
        Self::load_in(
            &Pool::shared(),
            file_name,
            text,
            prelude,
            functions,
            limits,
            host,
        )
    }

    /// As [`Script::load`], evaluating in `pool`; the script's calls run
    /// in the same pool.
    pub fn load_in<H: Host>(
        pool: &Pool,
        file_name: &str,
        text: &str,
        prelude: &str,
        functions: &[&str],
        limits: &Limits,
        host: H,
    ) -> Outcome<(Script, H)> {
        let file_name = file_name.to_owned();
        let text = text.to_owned();
        let prelude = prelude.to_owned();
        let functions: Vec<String> = functions.iter().map(|f| (*f).to_owned()).collect();
        let digest = sha256_hex(text.as_bytes());
        let script_pool = pool.clone();
        let kept = limits.heap;
        on_thread(pool, limits, 0, host, move |state| {
            load_on_thread(&file_name, text, &prelude, &functions, state).map(|module| Script {
                module,
                digest,
                pool: script_pool,
                kept,
            })
        })
    }

    /// Lowercase hex sha256 of the script text (recorded with artifacts and
    /// docs, AD-11).
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Calls `function(*args)` under `limits`.
    pub fn call<H: Host>(
        &self,
        function: &str,
        args: Vec<Json>,
        limits: &Limits,
        host: H,
    ) -> Outcome<Json> {
        let module = self.module.clone();
        let function = function.to_owned();
        let out = on_thread(&self.pool, limits, self.kept, host, move |state| {
            call_on_thread(&module, &function, &args, state)
        });
        Outcome {
            result: out.result.map(|(json, _)| json),
            usage: out.usage,
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// What the evaluation thread shares with the `_host` builtin and the
/// cancellation hook.
struct State {
    limits: Limits,
    deadline: Instant,
    abandoned: Arc<AtomicBool>,
    charged: Cell<u64>,
    read: Cell<u64>,
    limit_hit: RefCell<Option<(LimitKind, String)>>,
    failure: RefCell<Option<(String, String)>>,
    host: Rc<RefCell<dyn Host>>,
}

impl State {
    fn hit(&self, kind: LimitKind, message: &str) {
        let mut hit = self.limit_hit.borrow_mut();
        if hit.is_none() {
            *hit = Some((kind, message.to_owned()));
        }
    }

    /// The cancellation hook: true stops the evaluation.
    fn over(&self, heap: Heap<'_>) -> bool {
        if self.limit_hit.borrow().is_some() {
            return true;
        }
        // Heap first: when both are over, the heap is the cause.
        let used = (heap.peak_allocated_bytes() as u64).saturating_add(self.charged.get());
        if used > self.limits.heap {
            self.hit(
                LimitKind::Heap,
                &format!("the evaluation used more than {} bytes", self.limits.heap),
            );
            return true;
        }
        if self.abandoned.load(Ordering::Relaxed) || Instant::now() >= self.deadline {
            self.hit(
                LimitKind::WallClock,
                &format!(
                    "the evaluation ran longer than {} ms",
                    self.limits.wall.as_millis()
                ),
            );
            return true;
        }
        false
    }

    /// The reason that matters most for an evaluator error.
    fn classify(
        &self,
        error: &starlark::Error,
        eval: &Evaluator<'_, '_, '_>,
        heap: Heap<'_>,
    ) -> Failure {
        if let Some((kind, message)) = self.limit_hit.borrow().clone() {
            return Failure::Limit { kind, message };
        }
        if eval.get_total_tick_count() > self.limits.ticks {
            return Failure::Limit {
                kind: LimitKind::Ticks,
                message: format!("the evaluation ran more than {} ticks", self.limits.ticks),
            };
        }
        // The evaluator's own heap check counts the frozen heap too.
        let used = (heap.peak_allocated_bytes() as u64)
            .saturating_add(eval.frozen_heap().allocated_bytes() as u64)
            .saturating_add(self.charged.get());
        if used > self.limits.heap {
            return Failure::Limit {
                kind: LimitKind::Heap,
                message: format!("the evaluation used more than {} bytes", self.limits.heap),
            };
        }
        if let Some((code, message)) = self.failure.borrow().clone() {
            return Failure::Fail { code, message };
        }
        if matches!(error.kind(), starlark::ErrorKind::StackOverflow(_)) {
            return Failure::Script(format!("calls are nested more than {MAX_CALL_DEPTH} deep"));
        }
        Failure::Script(describe(error))
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Rc<State>>> = const { RefCell::new(None) };
}

fn current() -> Rc<State> {
    CURRENT
        .with(|c| c.borrow().clone())
        .expect("scripts run only on an evaluation thread")
}

fn describe(error: &starlark::Error) -> String {
    let what = format!("{}", error.without_diagnostic());
    let what = what.lines().next().unwrap_or_default().trim().to_owned();
    let full = format!("{error}");
    let full = full.trim_end();
    if full == what {
        what
    } else {
        format!("{what}\n{full}")
    }
}

/// A host function's error as the evaluator sees it.
#[derive(Debug)]
struct Fault(String);

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Fault {}

fn fault<T>(message: impl Into<String>) -> starlark::Result<T> {
    Err(starlark::Error::new_other(Fault(message.into())))
}

/// The integer literal a script passes as `kwarg` to a top-level call of
/// `call` (`repo_type(api = 2, ...)`), read from its syntax tree without
/// running it, as decimal digits; `None` when the script does not parse,
/// has no such call, or the value is not a literal integer. Lets a host
/// refuse a script for its declared api when the script cannot run on
/// this host at all (it uses a newer api's names).
pub fn declared_int(file_name: &str, text: &str, call: &str, kwarg: &str) -> Option<String> {
    use starlark::syntax::ast::{Argument, AstLiteral, AstStmt, Expr, Stmt};
    fn find(s: &AstStmt, call: &str, kwarg: &str) -> Option<String> {
        match &s.node {
            Stmt::Statements(v) => v.iter().find_map(|s| find(s, call, kwarg)),
            Stmt::Expression(e) => match &e.node {
                Expr::Call(f, args) if matches!(&f.node, Expr::Identifier(i) if i.ident == call) => {
                    args.args.iter().find_map(|a| match &a.node {
                        Argument::Named(name, v) if name.node == kwarg => match &v.node {
                            Expr::Literal(AstLiteral::Int(i)) => Some(i.node.to_string()),
                            _ => None,
                        },
                        _ => None,
                    })
                }
                _ => None,
            },
            _ => None,
        }
    }
    // On a stack that holds what is taken: the caller's may be smaller.
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .name("openseat-starlark".to_owned())
            .stack_size(MIN_STACK)
            .spawn_scoped(s, || {
                let ast = syntax::parse(file_name, text.to_owned()).ok()?;
                find(ast.statement(), call, kwarg)
            })
            .ok()?
            .join()
            .ok()?
    })
}

/// What a script sees: standard functions and `struct`.
fn script_globals() -> &'static Globals {
    static G: OnceLock<Globals> = OnceLock::new();
    G.get_or_init(|| GlobalsBuilder::extended_by(&[LibraryExtension::StructType]).build())
}

/// What the prelude sees: the script's globals plus `_host`.
fn prelude_globals() -> &'static Globals {
    static G: OnceLock<Globals> = OnceLock::new();
    G.get_or_init(|| {
        GlobalsBuilder::extended_by(&[LibraryExtension::StructType])
            .with(host_builtin)
            .build()
    })
}

#[starlark_module]
fn host_builtin(builder: &mut GlobalsBuilder) {
    /// Calls the embedder's host function `name`.
    fn _host<'v>(
        #[starlark(require = pos)] name: &str,
        #[starlark(args)] args: UnpackTuple<Value<'v>>,
        #[starlark(kwargs)] kwargs: SmallMap<String, Value<'v>>,
        eval: &mut Evaluator<'v, '_, '_>,
    ) -> starlark::Result<Value<'v>> {
        let state = current();
        let mut budget = convert::Budget::new(ARG_NODES, ARG_TEXT);
        let mut json_args = Vec::with_capacity(args.items.len());
        for a in args.items {
            match convert::to_json(a, 0, &mut budget) {
                Ok(j) => json_args.push(j),
                Err(e) => return fault(format!("{name}(): an argument {e}")),
            }
        }
        let mut json_kwargs = serde_json::Map::new();
        for (k, v) in kwargs {
            match convert::to_json(v, 0, &mut budget) {
                Ok(j) => {
                    json_kwargs.insert(k, j);
                }
                Err(e) => return fault(format!("{name}(): argument `{k}` {e}")),
            }
        }
        let meter = Meter(&state);
        let answer = state
            .host
            .borrow_mut()
            .call(name, json_args, json_kwargs, &meter);
        match answer {
            Ok(json) => Ok(eval.heap().alloc(&json)),
            Err(HostFault::Fail { code, message }) => {
                *state.failure.borrow_mut() = Some((code.clone(), message.clone()));
                fault(format!("{code}: {message}"))
            }
            Err(HostFault::Error(message)) | Err(HostFault::Limit(message)) => fault(message),
        }
    }
}

/// Checks the heap before each statement, as the Hub does: the evaluator's
/// own check runs only every thousand ticks, and a few statements can
/// allocate a lot.
struct HeapWatch;

impl<'e> BeforeStmtFuncDyn<'e> for HeapWatch {
    fn call<'v>(
        &mut self,
        _span: FileSpanRef,
        _continued: bool,
        eval: &mut Evaluator<'v, '_, 'e>,
    ) -> starlark::Result<()> {
        let state = current();
        let used = (eval.heap().peak_allocated_bytes() as u64).saturating_add(state.charged.get());
        if used > state.limits.heap {
            let message = format!("the evaluation used more than {} bytes", state.limits.heap);
            state.hit(LimitKind::Heap, &message);
            return fault(message);
        }
        Ok(())
    }
}

fn evaluator<'v, 'a>(module: &'a Module<'v>, state: &'a State) -> Evaluator<'v, 'a, 'a> {
    let mut eval = Evaluator::new(module);
    let heap = module.heap();
    eval.set_check_cancelled(Box::new(move || state.over(heap)));
    eval.before_stmt_for_dap(BeforeStmtFunc::from_dyn(Box::new(HeapWatch)));
    eval.set_max_callstack_size(MAX_CALL_DEPTH)
        .expect("set once, not zero");
    eval.set_max_tick_count(state.limits.ticks.max(1))
        .expect("set once, not zero");
    eval.set_max_heap_size(usize::try_from(state.limits.heap.max(1)).unwrap_or(usize::MAX))
        .expect("set once, not zero");
    eval
}

fn usage_of(eval: &Evaluator<'_, '_, '_>, heap: Heap<'_>, state: &State, start: Instant) -> Usage {
    Usage {
        ticks: eval.get_total_tick_count(),
        peak_heap: heap.peak_allocated_bytes() as u64,
        charged: state.charged.get(),
        read: state.read.get(),
        elapsed: start.elapsed(),
    }
}

thread_local! {
    static USAGE: Cell<Usage> = const { Cell::new(Usage { ticks: 0, peak_heap: 0, charged: 0, read: 0, elapsed: Duration::ZERO }) };
}

fn record_usage(u: Usage) {
    USAGE.with(|c| c.set(u));
}

fn load_on_thread(
    file_name: &str,
    text: String,
    prelude: &str,
    functions: &[String],
    state: &State,
) -> Result<FrozenModule, Failure> {
    let start = Instant::now();
    let prelude_ast = syntax::parse("prelude.star", prelude.to_owned())
        .map_err(|e| Failure::Script(format!("the prelude: {e}")))?;
    let prelude = Module::with_temp_heap(|module| {
        {
            let mut eval = evaluator(&module, state);
            eval.eval_module(prelude_ast, prelude_globals())
                .map_err(|e| {
                    // A limit reached while the prelude runs (a wall clock
                    // passed on a busy machine) is the limit, not a fault
                    // of the prelude.
                    match state.classify(&e, &eval, module.heap()) {
                        Failure::Script(_) => {
                            Failure::Script(format!("the prelude: {}", describe(&e)))
                        }
                        limit => limit,
                    }
                })?;
        }
        module
            .freeze()
            .map_err(|e| Failure::Script(format!("the prelude could not be kept: {e:?}")))
    })?;
    let ast = syntax::parse(file_name, text).map_err(Failure::Script)?;
    if !ast.loads().is_empty() {
        return Err(Failure::Script(
            "`load` is not available in a script".to_owned(),
        ));
    }
    Module::with_temp_heap(|module| {
        let heap = module.heap();
        for name in prelude.names() {
            let name = name.as_str();
            if name.starts_with('_') {
                continue;
            }
            let value = prelude
                .get(name)
                .map_err(|e| Failure::Script(format!("the prelude: {e}")))?;
            module.set(name, heap.access_owned_frozen_value(&value));
        }
        {
            let mut eval = evaluator(&module, state);
            let r = eval.eval_module(ast, script_globals());
            record_usage(usage_of(&eval, heap, state, start));
            r.map_err(|e| state.classify(&e, &eval, heap))?;
        }
        for name in functions {
            match module.get(name) {
                Some(v) if v.get_type() == "function" => {}
                Some(v) => {
                    return Err(Failure::Script(format!(
                        "`{name}` is a {}; it must be a function",
                        v.get_type()
                    )));
                }
                None => {
                    return Err(Failure::Script(format!(
                        "the script has no function `{name}`"
                    )));
                }
            }
        }
        module
            .freeze()
            .map_err(|e| Failure::Script(format!("the script could not be kept: {e:?}")))
    })
}

fn call_on_thread(
    frozen: &FrozenModule,
    function: &str,
    args: &[Json],
    state: &State,
) -> Result<Json, Failure> {
    let start = Instant::now();
    let f = frozen
        .get(function)
        .map_err(|_| Failure::Script(format!("the script has no function `{function}`")))?;
    Module::with_temp_heap(|module| {
        let heap = module.heap();
        let f = heap.access_owned_frozen_value(&f);
        let args: Vec<Value> = args.iter().map(|a| heap.alloc(a)).collect();
        let mut eval = evaluator(&module, state);
        let returned = eval.eval_function(f, &args, &[]);
        record_usage(usage_of(&eval, heap, state, start));
        let returned = returned.map_err(|e| state.classify(&e, &eval, heap))?;
        // A limit may have been reached in the last steps without an error.
        if state.over(heap) {
            let (kind, message) = state
                .limit_hit
                .borrow()
                .clone()
                .unwrap_or((LimitKind::Heap, "a limit was reached".to_owned()));
            return Err(Failure::Limit { kind, message });
        }
        let mut budget = convert::Budget::new(state.limits.result_nodes, state.limits.result_text);
        convert::to_json(returned, 0, &mut budget).map_err(|e| match e {
            convert::Refused::Size(e) => Failure::Limit {
                kind: LimitKind::Result,
                message: format!("`{function}` returned a value that {e}"),
            },
            convert::Refused::Shape(e) => {
                Failure::BadResult(format!("`{function}` returned a value that {e}"))
            }
        })
    })
}

/// Runs `job`, which starts from values that took `kept` bytes of heap, on
/// a new thread with a fresh [`State`] holding `host`, and waits for it at
/// most [`START_WAIT`] to start, then the wall-clock limit plus [`GRACE`].
fn on_thread<H: Host, T: Send + 'static>(
    pool: &Pool,
    limits: &Limits,
    kept: u64,
    host: H,
    job: impl FnOnce(&State) -> Result<T, Failure> + Send + 'static,
) -> Outcome<(T, H)> {
    let stack = MIN_STACK..=stack_for(kept, limits.heap);
    on_thread_after(pool, limits, host, START_WAIT, stack, || (), job)
}

/// Starts `run` on a thread with the largest `stack` the system gives,
/// halving it down to the smallest. Linux refuses a stack larger than the
/// machine's memory: there a script with ordinary values must still run,
/// though one whose values nest deeper than the smaller stack holds ends
/// the process, as it would by using up the memory.
fn spawn(stack: RangeInclusive<usize>, run: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    // Kept here until a thread takes it: `spawn` drops what it cannot run.
    let run = Arc::new(Mutex::new(Some(run)));
    let (smallest, mut stack) = stack.into_inner();
    loop {
        let run = Arc::clone(&run);
        let spawned = std::thread::Builder::new()
            .name("openseat-starlark".to_owned())
            .stack_size(stack)
            .spawn(move || {
                let run = run.lock().ok().and_then(|mut r| r.take());
                if let Some(run) = run {
                    run();
                }
            });
        match spawned {
            Err(_) if stack / 2 >= smallest => stack /= 2,
            other => return other.map(drop),
        }
    }
}

/// As [`on_thread`], waiting `start_wait` for the thread to start.
/// `before_start` runs on the new thread ahead of everything else: tests
/// hold the thread there, as a machine that does not schedule it would.
fn on_thread_after<H: Host, T: Send + 'static>(
    pool: &Pool,
    limits: &Limits,
    host: H,
    start_wait: Duration,
    stack: RangeInclusive<usize>,
    before_start: impl FnOnce() + Send + 'static,
    job: impl FnOnce(&State) -> Result<T, Failure> + Send + 'static,
) -> Outcome<(T, H)> {
    let Some(slot) = pool.try_enter() else {
        return Outcome {
            result: Err(Failure::Busy(format!(
                "all {} evaluation threads are in use",
                pool.max()
            ))),
            usage: Usage::default(),
        };
    };
    let (tx, rx) = mpsc::channel::<(Result<(T, H), Failure>, Usage)>();
    let (start_tx, start_rx) = mpsc::channel::<()>();
    let abandoned = Arc::new(AtomicBool::new(false));
    let thread_limits = Limits {
        heap: limits.heap.min(MAX_HEAP),
        ..limits.clone()
    };
    let thread_abandoned = Arc::clone(&abandoned);
    let spawned = spawn(stack, move || {
        // Held until this thread is done, abandoned or not.
        let slot = slot;
        before_start();
        // The wall clock starts here, where the thread runs, not where
        // it was spawned.
        let started = Instant::now();
        // The caller gave up on the start: run nothing. (Giving up
        // just after this send sets `abandoned`, which stops the
        // evaluation at its first check.)
        if start_tx.send(()).is_err() {
            return;
        }
        // A limit too large for the clock means no deadline in
        // practice.
        let deadline = started
            .checked_add(thread_limits.wall)
            .unwrap_or_else(|| started + Duration::from_secs(100 * 365 * 24 * 3600));
        let host = Rc::new(RefCell::new(host));
        let state = Rc::new(State {
            limits: thread_limits,
            deadline,
            abandoned: thread_abandoned,
            charged: Cell::new(0),
            read: Cell::new(0),
            limit_hit: RefCell::new(None),
            failure: RefCell::new(None),
            host: host.clone(),
        });
        CURRENT.with(|c| *c.borrow_mut() = Some(Rc::clone(&state)));
        record_usage(Usage::default());
        let result = job(&state);
        let usage = USAGE.with(Cell::get);
        CURRENT.with(|c| *c.borrow_mut() = None);
        drop(state);
        let result = match (result, Rc::try_unwrap(host)) {
            (Ok(t), Ok(h)) => Ok((t, h.into_inner())),
            (Err(f), _) => Err(f),
            (Ok(_), Err(_)) => Err(Failure::Script("the host is still in use".to_owned())),
        };
        // Given back before the result, so a caller that goes on to
        // the next evaluation finds the place free.
        drop(slot);
        let _ = tx.send((result, usage));
    });
    if let Err(e) = spawned {
        // The system refused a thread or its stack: not the script's doing.
        return Outcome {
            result: Err(Failure::Busy(format!(
                "could not start an evaluation thread: {e}"
            ))),
            usage: Usage::default(),
        };
    }
    if let Err(mpsc::RecvTimeoutError::Timeout) = start_rx.recv_timeout(start_wait) {
        abandoned.store(true, Ordering::Relaxed);
        return Outcome {
            result: Err(Failure::Busy(format!(
                "the machine did not start the evaluation within {} ms",
                start_wait.as_millis()
            ))),
            usage: Usage::default(),
        };
    }
    let started = Instant::now();
    let wait = limits.wall.saturating_add(GRACE);
    match rx.recv_timeout(wait) {
        Ok((result, usage)) => Outcome { result, usage },
        Err(mpsc::RecvTimeoutError::Timeout) => {
            abandoned.store(true, Ordering::Relaxed);
            Outcome {
                result: Err(Failure::Limit {
                    kind: LimitKind::WallClock,
                    message: format!(
                        "the evaluation ran longer than {} ms and did not stop when asked",
                        limits.wall.as_millis()
                    ),
                }),
                usage: Usage {
                    elapsed: started.elapsed(),
                    ..Usage::default()
                },
            }
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Outcome {
            result: Err(Failure::Script(
                "the evaluation thread stopped without a result".to_owned(),
            )),
            usage: Usage::default(),
        },
    }
}

#[cfg(test)]
mod tests;

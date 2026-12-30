//! Sandbox worker process: executes one JS job at a time until the engine exits.
//!
//! Each job runs on a fresh thread and Boa context so thread-local JS state is completely
//! discarded between jobs.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io;
use std::ops::ControlFlow;
use std::process::{exit, ExitCode};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use boa_engine::ast::expression::literal::ObjectMethodDefinition;
use boa_engine::ast::expression::{Await, Expression, ImportCall};
use boa_engine::ast::function::{
    AsyncArrowFunction, AsyncFunctionDeclaration, AsyncFunctionExpression, AsyncGeneratorDeclaration,
    AsyncGeneratorExpression, ClassElement,
};
use boa_engine::ast::property::MethodDefinitionKind;
use boa_engine::ast::scope::Scope;
use boa_engine::ast::visitor::{VisitWith, Visitor};
use boa_engine::ast::{Script, Statement, StatementListItem};
use boa_engine::context::{ContextBuilder, HostHooks};
use boa_engine::interner::Interner;
use boa_engine::object::JsObject;
use boa_engine::parser::Parser;
use boa_engine::realm::Realm;
use boa_engine::{js_string, Context, JsNativeError, JsResult, JsString, JsValue, NativeFunction, Source};

use super::wire::{Frame, Kind};
use super::{EXIT_MEMORY, EXIT_TIMEOUT};
use crate::json::{self, Value};

const TIME_LIMIT: Duration = Duration::from_secs(1);
const MEMORY_LIMIT: usize = 64 * 1024 * 1024;
/// Native stack is sized large enough that Boa's recursion limit fires before a stack overflow.
const RECURSION_LIMIT: usize = 10_000;
const STACK_BYTES: usize = 64 * 1024 * 1024;
const VALUE_STACK_LIMIT: usize = 1024 * 1024;
/// Size cap before untrusted placeholders are restored; final output is checked against `inlineBytes`.
const OUTPUT_BYTES: usize = 1024 * 1024;

// ---- Memory cap ----

/// Metered global allocator; aborts the worker immediately on breach so JS cannot catch it.
struct Metered;

static USED: AtomicUsize = AtomicUsize::new(0);
static CEILING: AtomicUsize = AtomicUsize::new(usize::MAX);

impl Metered {
    fn charge(size: usize) {
        let used = USED.fetch_add(size, Ordering::Relaxed).saturating_add(size);
        if used > CEILING.load(Ordering::Relaxed) {
            CEILING.store(usize::MAX, Ordering::Relaxed);
            exit(EXIT_MEMORY);
        }
    }
}

// SAFETY: delegates all allocations directly to System while tracking byte counts.
unsafe impl GlobalAlloc for Metered {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Metered::charge(layout.size());
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Metered::charge(layout.size());
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        USED.fetch_sub(layout.size(), Ordering::Relaxed);
        System.dealloc(block, layout);
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        Metered::charge(size);
        USED.fetch_sub(layout.size(), Ordering::Relaxed);
        System.realloc(block, layout, size)
    }
}

#[global_allocator]
static ALLOCATOR: Metered = Metered;

// ---- Forbidden features ----

thread_local! {
    /// Latched when a job touches a forbidden API; remains set even if JS catches the thrown error.
    static FORBIDDEN: Cell<bool> = const { Cell::new(false) };
}

fn forbid(what: &str) -> JsNativeError {
    FORBIDDEN.set(true);
    JsNativeError::typ().with_message(format!("sandbox forbids {what}"))
}

struct Hooks;

impl HostHooks for Hooks {
    /// Blocks `eval`, `Function`, and all dynamic function constructors regardless of how obtained.
    fn ensure_can_compile_strings(
        &self,
        _realm: Realm,
        _parameters: &[JsString],
        _body: &JsString,
        _direct: bool,
        _context: &mut Context,
    ) -> JsResult<()> {
        Err(forbid("dynamic code compilation").into())
    }
}

/// AST visitor that rejects async syntax and `import()`.
struct AsyncFinder;

macro_rules! refuse {
    ($($method:ident($node:ty);)*) => {
        $(fn $method(&mut self, _: &'ast $node) -> ControlFlow<()> { ControlFlow::Break(()) })*
    };
}

fn check_method(kind: MethodDefinitionKind) -> ControlFlow<()> {
    match kind {
        MethodDefinitionKind::Async | MethodDefinitionKind::AsyncGenerator => ControlFlow::Break(()),
        _ => ControlFlow::Continue(()),
    }
}

impl<'ast> Visitor<'ast> for AsyncFinder {
    type BreakTy = ();

    refuse! {
        visit_await(Await);
        visit_import_call(ImportCall);
        visit_async_arrow_function(AsyncArrowFunction);
        visit_async_function_expression(AsyncFunctionExpression);
        visit_async_function_declaration(AsyncFunctionDeclaration);
        visit_async_generator_expression(AsyncGeneratorExpression);
        visit_async_generator_declaration(AsyncGeneratorDeclaration);
    }

    fn visit_object_method_definition(&mut self, node: &'ast ObjectMethodDefinition) -> ControlFlow<()> {
        check_method(node.kind())?;
        node.visit_with(self)
    }

    fn visit_class_element(&mut self, node: &'ast ClassElement) -> ControlFlow<()> {
        if let ClassElement::MethodDefinition(method) = node {
            check_method(method.kind())?;
        }
        node.visit_with(self)
    }
}

/// Captures intrinsic JSON helpers and traps forbidden globals before user code executes.
const PRELUDE: &str = r#"
(forbid) => {
  const { parse, stringify } = JSON;
  const { defineProperty } = Object;
  const { isArray } = Array;
  const kindOf = Function.prototype.call.bind(Object.prototype.toString);
  const PLAIN = { __proto__: null, '[object Object]': 1, '[object Array]': 1, '[object Number]': 1, '[object String]': 1, '[object Boolean]': 1 };
  const trap = (owner, name, label) => defineProperty(owner, name, {
    get() { forbid(label); }, set() { forbid(label); }, enumerable: false, configurable: false,
  });
  // Reject non-JSON values that JSON.stringify would silently coerce to null or {}.
  // Undefined object properties are omitted as in standard JS.
  const strict = function (key, value) {
    const type = typeof value;
    if (type === 'undefined' && isArray(this)) throw new TypeError('return array contains undefined');
    if (type === 'number' && value - value !== 0) throw new TypeError('return value contains NaN or Infinity');
    if (type === 'function' || type === 'symbol' || type === 'bigint') throw new TypeError(`return value contains ${type}`);
    if (type === 'object' && value !== null && PLAIN[kindOf(value)] !== 1) throw new TypeError(`return value contains ${kindOf(value)}`);
    return value;
  };
  for (const name of [
    'eval', 'Function', 'Date', 'Promise', 'Atomics', 'SharedArrayBuffer', 'WeakRef', 'FinalizationRegistry', 'WebAssembly',
    'process', 'require', 'module', 'exports', 'Deno', 'Bun', 'Buffer', 'global', 'window', 'self', 'fetch', 'XMLHttpRequest',
    'WebSocket', 'setTimeout', 'setInterval', 'setImmediate', 'queueMicrotask', 'clearTimeout', 'clearInterval', 'performance', 'crypto',
  ]) trap(globalThis, name, name);
  trap(Math, 'random', 'Math.random');
  trap(Array, 'fromAsync', 'Array.fromAsync');
  return [parse, (value) => stringify(value, strict)];
}
"#;

// ---- Execution ----

struct Refusal {
    reason: &'static str,
    message: String,
}

fn refusal(reason: &'static str, message: impl ToString) -> Refusal {
    // Strip stack trace lines after the first line.
    let message = message.to_string().lines().next().unwrap_or_default().chars().take(300).collect();
    Refusal { reason, message }
}

pub fn main() -> ExitCode {
    let (received, jobs) = mpsc::channel();
    if thread::Builder::new().spawn(move || receive(&received)).is_err() {
        return ExitCode::FAILURE;
    }
    let mut at_start = None;
    loop {
        let Ok(runner) = Runner::start() else { return ExitCode::FAILURE };
        let used = USED.load(Ordering::Relaxed);
        let leftover = used.saturating_sub(*at_start.get_or_insert(used));
        emit(&Frame { kind: Kind::Ready, number: leftover as u64, body: Vec::new() });

        let Ok(job) = jobs.recv() else { return ExitCode::FAILURE };
        let answer = runner.run(job);
        emit(&answer);
        // Send reply before joining: dropping deeply nested values can crash the worker.
        if runner.thread.join().is_err() {
            return ExitCode::FAILURE;
        }
    }
}

/// Exits the worker immediately when stdin closes (engine exited or was killed).
fn receive(received: &Sender<Frame>) {
    let mut input = io::stdin().lock();
    while let Ok(job) = Frame::read(&mut input) {
        if received.send(job).is_err() {
            break;
        }
    }
    exit(0)
}

fn emit(frame: &Frame) {
    if frame.write(&mut io::stdout().lock()).is_err() {
        exit(0);
    }
}

struct Runner {
    thread: JoinHandle<()>,
    job: Sender<Value>,
    result: Receiver<Result<String, Refusal>>,
}

impl Runner {
    fn start() -> io::Result<Runner> {
        let ((job, to_run), (finished, result)) = (mpsc::channel(), mpsc::channel());
        let (built, ready) = mpsc::channel();
        let thread = thread::Builder::new().stack_size(STACK_BYTES).spawn(move || {
            let mut context = ContextBuilder::new().host_hooks(Rc::new(Hooks)).build().expect("create JS context");
            let limits = context.runtime_limits_mut();
            limits.set_recursion_limit(RECURSION_LIMIT);
            limits.set_stack_size_limit(VALUE_STACK_LIMIT);
            let tools = prepare(&mut context).expect("static prelude");
            let _ = built.send(());
            if let Ok(job) = to_run.recv() {
                let result = work(&mut context, &tools, &job);
                let _ = finished.send(result);
            }
        })?;
        ready.recv().map_err(io::Error::other)?;
        Ok(Runner { thread, job, result })
    }

    fn run(&self, frame: Frame) -> Frame {
        let job = std::str::from_utf8(&frame.body).ok().and_then(|text| json::parse(text).ok());
        let Some(job) = job else { exit(1) };
        CEILING.store(USED.load(Ordering::Relaxed) + MEMORY_LIMIT, Ordering::Relaxed);
        let sent = self.job.send(job);
        let result = match self.result.recv_timeout(TIME_LIMIT) {
            Ok(result) if sent.is_ok() => result,
            // Cannot interrupt runaway JS on the thread; terminate the worker process.
            Err(RecvTimeoutError::Timeout) => exit(EXIT_TIMEOUT),
            _ => exit(1),
        };
        CEILING.store(usize::MAX, Ordering::Relaxed);
        let (kind, body) = match result {
            Ok(output) if output.len() > OUTPUT_BYTES => (Kind::TooLong, Vec::new()),
            Ok(output) => (Kind::Returned, output.into_bytes()),
            Err(refusal) => (Kind::Refused, format!("{}\n{}", refusal.reason, refusal.message).into_bytes()),
        };
        Frame { kind, number: frame.number, body }
    }
}

fn work(context: &mut Context, (parse, finish): &(JsObject, JsObject), job: &Value) -> Result<String, Refusal> {
    let text = |name| job.get(name).and_then(Value::as_str).expect("job payload from engine");
    let result = execute(context, parse, finish, text("code"), text("state"), text("params"));
    if FORBIDDEN.get() { Err(refusal("forbidden", "used a forbidden sandbox feature")) } else { result }
}

fn prepare(context: &mut Context) -> JsResult<(JsObject, JsObject)> {
    let prelude = context.eval(Source::from_bytes(PRELUDE))?;
    let forbid = NativeFunction::from_fn_ptr(|_, args, _| {
        let what = args.first().and_then(JsValue::as_string).map(|name| name.to_std_string_escaped());
        Err(forbid(&what.unwrap_or_default()).into())
    });
    let forbid = forbid.to_js_function(context.realm());
    let made = callable(&prelude)?.call(&JsValue::undefined(), &[forbid.into()], context)?;
    let made = made.as_object().ok_or_else(|| JsNativeError::typ().with_message("prelude"))?;
    let (parse, finish) = (made.get(0, context)?, made.get(1, context)?);
    Ok((callable(&parse)?, callable(&finish)?))
}

fn callable(value: &JsValue) -> JsResult<JsObject> {
    value.as_callable().ok_or_else(|| JsNativeError::typ().with_message("not a function").into())
}

fn execute(
    context: &mut Context,
    parse: &JsObject,
    finish: &JsObject,
    code: &str,
    state: &str,
    params: &str,
) -> Result<String, Refusal> {
    inspect(code)?;
    let undefined = JsValue::undefined();
    let mut argument = |text: &str| {
        parse.call(&undefined, &[js_string!(text).into()], context).map_err(|error| refusal("throws", error))
    };
    let arguments = [argument(state)?, argument(params)?];
    let function = context.eval(Source::from_bytes(code)).and_then(|value| callable(&value));
    let function = function.map_err(|error| refusal("throws", error))?;
    let returned = function.call(&undefined, &arguments, context).map_err(|error| refusal("throws", error))?;
    let text = finish.call(&undefined, &[returned], context).map_err(|error| refusal("output", error))?;
    // Lone surrogates are escaped as \ud800 by JSON.stringify and rejected by the engine's parser.
    text.as_string().map(|text| text.to_std_string_escaped()).ok_or_else(|| refusal("output", "missing return value"))
}

/// Validates syntax before execution: must be a single arrow function with no async syntax.
fn inspect(code: &str) -> Result<(), Refusal> {
    let script = Parser::new(Source::from_bytes(code))
        .parse_script(&Scope::new_global(), &mut Interner::default())
        .map_err(|error| refusal("throws", format!("syntax error: {error}")))?;
    if AsyncFinder.visit_script(&script).is_break() {
        return Err(refusal("forbidden", "async syntax and import() are not allowed"));
    }
    if is_arrow_function(&script) { Ok(()) } else { Err(refusal("forbidden", "code must be a single arrow function")) }
}

fn is_arrow_function(script: &Script) -> bool {
    let mut statements = script.statements().iter().filter(|item| {
        !matches!(item, StatementListItem::Statement(statement) if matches!(**statement, Statement::Empty))
    });
    let (Some(StatementListItem::Statement(only)), None) = (statements.next(), statements.next()) else {
        return false;
    };
    let Statement::Expression(expression) = &**only else { return false };
    let mut expression = expression;
    while let Expression::Parenthesized(inner) = expression {
        expression = inner.expression();
    }
    matches!(expression, Expression::ArrowFunction(_))
}

//! Request envelope and per-operation input parsing (shape validation only; no ledger access).

use crate::config::{MAX_NOW, MAX_SAFE};
use crate::error::{self, Fault};
use crate::fields::{invalid, Fields, Result};
use crate::json::{self, object, Object, Value};
use crate::model::{After, LessonStatus, State};

pub const INLINE_BYTES: usize = 65_536;
pub const CODE_CHARS: usize = 32_768;
/// Four nesting levels are used between envelope and `inline`; content and sandbox output share the remainder.
pub const CONTENT_DEPTH: usize = json::MAX_DEPTH - 4;
/// Upper bound for free-text notes/reasons to keep audit logs bounded.
const NOTE_CHARS: usize = 4_000;
const LESSON_CHECKS: usize = 100;
const CHOICES: usize = 50;
const MAX_ROLES: usize = 1_000;
const LEASE_MS: std::ops::RangeInclusive<i64> = 100..=3_600_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Agent,
    Human,
    Service,
}

impl Kind {
    pub const LABELS: [(&'static str, Kind); 3] =
        [("agent", Kind::Agent), ("human", Kind::Human), ("service", Kind::Service)];

    pub fn label(self) -> &'static str {
        Self::LABELS.iter().find(|(_, kind)| *kind == self).expect("every actor kind has a label").0
    }
}

#[derive(Clone, Debug)]
pub struct Actor {
    pub kind: Kind,
    pub tenant: String,
    /// Formatted as `kind:id`.
    pub name: String,
    /// Host-supplied roles used for stage approval matching.
    pub roles: Vec<String>,
    /// True only when set by the engine's own interactive terminal approval CLI (never read from envelopes).
    pub at_terminal: bool,
}

impl Actor {
    /// Synthetic actor for internal engine background work; subject to the same untrusted-text masking as agents.
    pub fn engine(tenant: &str) -> Actor {
        Actor { kind: Kind::Agent, tenant: tenant.into(), name: "agent:engine".into(), roles: Vec::new(), at_terminal: false }
    }
}

pub struct Request {
    pub actor: Actor,
    pub now: i64,
    pub id: String,
    pub op: Op,
    pub op_name: &'static str,
    /// Input fingerprint for idempotent replay checks.
    pub input: String,
}

#[derive(Clone, Debug)]
pub enum Content {
    After(After),
    Code { code: String, params: Value },
    Reuse { reuse: String, params: Value },
}

#[derive(Debug)]
pub struct Propose {
    pub entity: String,
    pub key: String,
    pub base_version: String,
    pub summary: String,
    pub run: Option<String>,
    pub content: Content,
}

#[derive(Debug)]
pub struct Import {
    pub entity: String,
    pub key: String,
    pub content: Value,
    pub summary: String,
}

#[derive(Debug)]
pub struct Revise {
    pub change: String,
    pub base_version: String,
    pub summary: Option<String>,
    pub content: Content,
}

#[derive(Debug)]
pub struct Undo {
    pub change: String,
    pub key: String,
    pub reason: String,
    pub run: Option<String>,
}

#[derive(Debug)]
pub struct Restore {
    pub entity: String,
    pub base_version: String,
    pub to_version: String,
    pub key: String,
    pub reason: String,
    pub run: Option<String>,
}

#[derive(Debug)]
pub struct Page {
    pub cursor: Option<String>,
    pub limit: i64,
}

#[derive(Debug)]
pub struct Report {
    pub change: String,
    pub check: String,
    pub digest: String,
    pub issues: Vec<Issue>,
    pub before: Option<Before>,
}

#[derive(Debug)]
pub struct Before {
    pub version: String,
    pub content: Value,
}

#[derive(Debug)]
pub struct Issue {
    pub is_error: bool,
    pub message: String,
    pub path: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Decision {
    Approve,
    Reject,
    Return,
}

#[derive(Debug)]
pub struct Decide {
    pub change: String,
    pub decision: Decision,
    pub digest: String,
    pub reason: Option<String>,
    pub via: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Outcome {
    Done,
    /// Confirmed not applied; the same content may be retried.
    NotDone,
    /// Confirmed not applied and rejected by the external system; requires revision.
    Refused,
    Unknown,
}

impl Outcome {
    pub const LABELS: [(&'static str, Outcome); 4] = [
        ("done", Outcome::Done),
        ("not_done", Outcome::NotDone),
        ("refused", Outcome::Refused),
        ("unknown", Outcome::Unknown),
    ];

    pub fn label(self) -> &'static str {
        Self::LABELS.iter().find(|(_, outcome)| *outcome == self).expect("every outcome has a label").0
    }
}

#[derive(Debug)]
pub struct Finish {
    pub change: String,
    pub fence: i64,
    pub outcome: Outcome,
    pub receipt: Option<String>,
    pub new_version: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug)]
pub struct Reconcile {
    pub change: String,
    pub outcome: Outcome,
    pub source: Option<String>,
    pub receipt: Option<String>,
    pub note: Option<String>,
    pub new_version: Option<String>,
}

#[derive(Debug)]
pub struct Note {
    pub entity: String,
    pub text: String,
    pub checks: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LessonDecision {
    Approve,
    Archive,
}

/// Allowed extraction schema for `untrusted.extract`.
#[derive(Debug, PartialEq)]
pub enum Shape {
    Enum(Vec<String>),
    IntRange(i64, i64),
    Pattern { prefix: String, digits_only: bool, max_length: usize },
}

#[derive(Debug)]
pub enum Op {
    Describe { op: Option<String> },
    StateRead { entity: String },
    StateList { prefix: Option<String>, page: Page },
    Context { entity: String },
    Import(Import),
    Propose(Propose),
    Revise(Revise),
    Cancel { change: String, reason: String },
    Undo(Undo),
    Restore(Restore),
    Get { change: String },
    List { entity: Option<String>, state: Option<State>, waiting_for_me: Option<bool>, page: Page },
    Events { change: String, page: Page },
    Report(Report),
    Decide(Decide),
    Begin { change: String, current_version: String, lease_ms: i64 },
    Renew { change: String, fence: i64, lease_ms: i64 },
    Finish(Finish),
    Reconcile(Reconcile),
    Close { change: String, reason: Option<String> },
    RunStart { run: String, budget: Option<i64> },
    RunGet { run: String },
    RunCharge { run: String, amount: i64 },
    RunAsk { run: String, question: String, text: String, choices: Option<Vec<String>> },
    RunAnswer { run: String, question: String, answer: String },
    RunCancel { run: String, reason: String },
    RunFinish { run: String },
    ReuseList { entity: Option<String>, page: Page },
    LessonRecord(Note),
    LessonDecide { lesson: String, decision: LessonDecision },
    LessonList { entity: Option<String>, status: Option<LessonStatus>, page: Page },
    Extract { entity: String, reference: String, shape: Shape },
}

impl Op {
    pub fn change(&self) -> Option<&str> {
        match self {
            Op::Cancel { change, .. }
            | Op::Get { change }
            | Op::Events { change, .. }
            | Op::Begin { change, .. }
            | Op::Renew { change, .. }
            | Op::Close { change, .. } => Some(change),
            Op::Revise(input) => Some(&input.change),
            Op::Undo(input) => Some(&input.change),
            Op::Report(input) => Some(&input.change),
            Op::Decide(input) => Some(&input.change),
            Op::Finish(input) => Some(&input.change),
            Op::Reconcile(input) => Some(&input.change),
            _ => None,
        }
    }
}

type ReadInput = fn(&mut Fields) -> Result<Op>;

/// All supported operations: `(name, mutates_ledger, input_parser)`.
pub const OPS: [(&str, bool, ReadInput); 32] = [
    ("engine.describe", false, describe),
    ("state.read", false, |f| Ok(Op::StateRead { entity: entity(f)? })),
    ("state.list", false, state_list),
    ("state.context", false, |f| Ok(Op::Context { entity: entity(f)? })),
    ("state.import", true, import),
    ("change.propose", true, propose),
    ("change.revise", true, revise),
    ("change.cancel", true, |f| Ok(Op::Cancel { change: change(f)?, reason: reason(f)? })),
    ("change.undo", true, undo),
    ("change.restore", true, restore),
    ("change.get", false, |f| Ok(Op::Get { change: change(f)? })),
    ("change.list", false, list),
    ("change.events", false, |f| Ok(Op::Events { change: change(f)?, page: page(f)? })),
    ("change.report", true, report),
    ("change.decide", true, decide),
    ("change.begin", true, |f| {
        Ok(Op::Begin { change: change(f)?, current_version: f.text("currentVersion", 1..=256)?, lease_ms: lease(f)? })
    }),
    ("change.renew", true, |f| Ok(Op::Renew { change: change(f)?, fence: fence(f)?, lease_ms: lease(f)? })),
    ("change.finish", true, finish),
    ("change.reconcile", true, reconcile),
    ("change.close", true, |f| {
        Ok(Op::Close { change: change(f)?, reason: f.maybe_text("reason", 0..=NOTE_CHARS)? })
    }),
    ("run.start", true, |f| Ok(Op::RunStart { run: run(f)?, budget: f.maybe_int("budget", 0..=MAX_SAFE)? })),
    ("run.get", false, |f| Ok(Op::RunGet { run: run(f)? })),
    ("run.charge", true, |f| Ok(Op::RunCharge { run: run(f)?, amount: f.int("amount", 1..=MAX_SAFE)? })),
    ("run.ask", true, ask),
    ("run.answer", true, |f| {
        Ok(Op::RunAnswer {
            run: run(f)?,
            question: f.text("question", 1..=128)?,
            answer: f.text("answer", 0..=NOTE_CHARS)?,
        })
    }),
    ("run.cancel", true, |f| Ok(Op::RunCancel { run: run(f)?, reason: reason(f)? })),
    ("run.finish", true, |f| Ok(Op::RunFinish { run: run(f)? })),
    ("reuse.list", false, |f| Ok(Op::ReuseList { entity: maybe_entity(f)?, page: page(f)? })),
    ("lesson.record", true, note),
    ("lesson.decide", true, |f| {
        let decisions = [("approve", LessonDecision::Approve), ("archive", LessonDecision::Archive)];
        Ok(Op::LessonDecide { lesson: f.text("lesson", 1..=128)?, decision: f.choice("decision", &decisions)? })
    }),
    ("lesson.list", false, |f| {
        let status = if f.has("status") { Some(f.choice("status", &LessonStatus::LABELS)?) } else { None };
        Ok(Op::LessonList { entity: maybe_entity(f)?, status, page: page(f)? })
    }),
    ("untrusted.extract", false, extract),
];

/// Parses a single request line, extracting request `id` on failure when possible.
pub fn read_request(line: &[u8]) -> (Option<String>, Result<Request>) {
    let text = String::from_utf8_lossy(line);
    let garbled = std::str::from_utf8(line).is_err();
    let parsed = match json::inspect(&text) {
        Ok(parsed) => parsed,
        Err(defect) => return (None, Err(if garbled { json::Defect::Encoding } else { defect }.into())),
    };
    let id = parsed.value.get("req").and_then(|req| req.get("id")).and_then(Value::as_str).map(str::to_string);
    if garbled {
        // Drop the id if UTF-8 replacement characters landed inside it.
        return (id.filter(|id| !id.contains('\u{fffd}')), Err(json::Defect::Encoding.into()));
    }
    match parsed.defect {
        Some(defect) => (id, Err(defect.into())),
        None => (id, envelope(parsed.value)),
    }
}

pub fn envelope(value: Value) -> Result<Request> {
    let mut fields = Fields::of(value, "envelope")?;
    let actor = read_actor(fields.need("actor")?)?;
    let now = fields.int("now", 0..=MAX_NOW)?;
    let mut req = Fields::of(fields.need("req")?, "req")?;
    fields.end()?;

    if req.int("v", 1..=MAX_SAFE)? != 1 {
        return Err(req.wrong("v", "must be 1"));
    }
    let id = req.text("id", 1..=128)?;
    let name = req.text("op", 1..=usize::MAX)?;
    let input = req.need("input")?;
    req.end()?;

    let known = OPS.iter().find(|(op, ..)| *op == name);
    let (op_name, _, read) = known.ok_or_else(|| Fault::because(error::UNSUPPORTED, "unknown operation"))?;
    let fingerprint = input.fingerprint();
    let op = Fields::of(input, "input").and_then(|mut fields| {
        let op = read(&mut fields)?;
        fields.end()?;
        Ok(op)
    });
    let op = op.map_err(|fault| fault.detail("help", format!("engine.describe {{\"op\":\"{op_name}\"}}")))?;
    Ok(Request { actor, now, id, op, op_name, input: fingerprint })
}

pub fn read_actor(value: Value) -> Result<Actor> {
    let mut fields = Fields::of(value, "actor")?;
    let id = fields.text("id", 1..=256)?;
    let kind = fields.choice("kind", &Kind::LABELS)?;
    let tenant = fields.text("tenant", 1..=256)?;
    let roles = fields.texts("roles")?;
    if roles.len() > MAX_ROLES || roles.iter().any(|role| role.is_empty() || role.chars().count() > 256) {
        return Err(fields.wrong("roles", &format!("at most {MAX_ROLES} entries, each 1..=256 characters")));
    }
    fields.end()?;
    Ok(Actor { kind, tenant, name: format!("{}:{id}", kind.label()), roles, at_terminal: false })
}

pub fn reply(id: Option<&str>, result: std::result::Result<Value, Fault>) -> String {
    let (ok, name, body) = match result {
        Ok(value) => (true, "result", value),
        Err(fault) => (false, "error", fault.to_value()),
    };
    object([("v", 1.into()), ("id", id.into()), ("ok", ok.into()), (name, body)]).text()
}

// ---- Per-operation input parsers (must stay in sync with `operations.json`, verified by tests) ----

fn describe(f: &mut Fields) -> Result<Op> {
    let op = f.maybe_text("op", 1..=128)?;
    match op {
        Some(name) if !OPS.iter().any(|(op, ..)| *op == name) => Err(f.wrong("op", "unknown operation")),
        op => Ok(Op::Describe { op }),
    }
}

fn change(f: &mut Fields) -> Result<String> {
    f.text("change", 1..=128)
}

fn run(f: &mut Fields) -> Result<String> {
    f.text("run", 1..=128)
}

fn entity(f: &mut Fields) -> Result<String> {
    maybe_entity(f)?.ok_or_else(|| f.wrong("entity", "is required"))
}

fn maybe_entity(f: &mut Fields) -> Result<Option<String>> {
    f.maybe_text("entity", 1..=256)?.map(|name| plain_name(f, "entity", name)).transpose()
}

fn key(f: &mut Fields) -> Result<String> {
    let key = f.text("key", 1..=128)?;
    plain_name(f, "key", key)
}

/// Rejects control characters and line separators so names cannot spoof log or list lines.
fn plain_name(f: &Fields, field: &str, name: String) -> Result<String> {
    let odd = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
    if name.contains(odd) { Err(f.wrong(field, "cannot contain control characters")) } else { Ok(name) }
}

fn base_version(f: &mut Fields) -> Result<String> {
    f.text("baseVersion", 1..=256)
}

fn lease(f: &mut Fields) -> Result<i64> {
    f.int("leaseMs", LEASE_MS)
}

fn fence(f: &mut Fields) -> Result<i64> {
    f.int("fence", -MAX_SAFE..=MAX_SAFE)
}

fn reason(f: &mut Fields) -> Result<String> {
    let reason = f.text("reason", 1..=NOTE_CHARS)?;
    if reason.trim().is_empty() { Err(f.wrong("reason", "cannot be blank")) } else { Ok(reason) }
}

fn page(f: &mut Fields) -> Result<Page> {
    Ok(Page { cursor: f.maybe_text("cursor", 1..=128)?, limit: f.maybe_int("limit", 1..=100)?.unwrap_or(50) })
}

fn propose(f: &mut Fields) -> Result<Op> {
    Ok(Op::Propose(Propose {
        entity: entity(f)?,
        key: key(f)?,
        base_version: base_version(f)?,
        summary: f.maybe_text("summary", 0..=1000)?.unwrap_or_default(),
        run: f.maybe_text("run", 1..=128)?,
        content: content(f, true)?,
    }))
}

fn import(f: &mut Fields) -> Result<Op> {
    Ok(Op::Import(Import {
        entity: entity(f)?,
        key: key(f)?,
        content: f.need("content")?,
        summary: f.maybe_text("summary", 0..=1000)?.unwrap_or_default(),
    }))
}

fn revise(f: &mut Fields) -> Result<Op> {
    Ok(Op::Revise(Revise {
        change: change(f)?,
        base_version: base_version(f)?,
        summary: f.maybe_text("summary", 0..=1000)?,
        content: content(f, false)?,
    }))
}

fn content(f: &mut Fields, may_reuse: bool) -> Result<Content> {
    let given = ["after", "code", "reuse"].iter().filter(|name| f.has(name)).count();
    if given != 1 || (f.has("reuse") && !may_reuse) {
        let options = if may_reuse { "after, code, reuse" } else { "after, code" };
        return Err(invalid(format!("input must provide exactly one of: {options}")));
    }
    if let Some(after) = f.take("after") {
        return Ok(Content::After(read_after(after)?));
    }
    let params = match f.take("params") {
        None => Value::Obj(Object::new()),
        Some(params @ Value::Obj(_)) => params,
        Some(_) => return Err(f.wrong("params", "must be an object")),
    };
    match f.maybe_text("code", 1..=CODE_CHARS)? {
        Some(code) => Ok(Content::Code { code, params }),
        None => Ok(Content::Reuse { reuse: f.text("reuse", 1..=128)?, params }),
    }
}

fn read_after(value: Value) -> Result<After> {
    let mut f = Fields::of(value, "after")?;
    let after = match f.take("inline") {
        Some(content) => After::Inline(content),
        None => {
            let (location, sha256) = (f.text("ref", 1..=1024)?, f.text("sha256", 64..=64)?);
            if !sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(f.wrong("sha256", "must be 64 lowercase hex characters"));
            }
            After::Reference { location, sha256 }
        }
    };
    f.end()?;
    Ok(after)
}

fn undo(f: &mut Fields) -> Result<Op> {
    Ok(Op::Undo(Undo { change: change(f)?, key: key(f)?, reason: undo_reason(f)?, run: f.maybe_text("run", 1..=128)? }))
}

fn restore(f: &mut Fields) -> Result<Op> {
    Ok(Op::Restore(Restore {
        entity: entity(f)?,
        base_version: f.text("baseVersion", 1..=256)?,
        to_version: f.text("toVersion", 1..=256)?,
        key: key(f)?,
        reason: undo_reason(f)?,
        run: f.maybe_text("run", 1..=128)?,
    }))
}

/// Undo reasons become the undo change's `summary`, so they share its 1000-char limit.
fn undo_reason(f: &mut Fields) -> Result<String> {
    let reason = reason(f)?;
    if reason.chars().count() > 1000 { Err(f.wrong("reason", "at most 1000 characters")) } else { Ok(reason) }
}

fn list(f: &mut Fields) -> Result<Op> {
    let entity = maybe_entity(f)?;
    let state = if f.has("state") { Some(f.choice("state", &State::LABELS)?) } else { None };
    let waiting_for_me = if f.has("waitingForMe") { Some(f.flag("waitingForMe", false)?) } else { None };
    Ok(Op::List { entity, state, waiting_for_me, page: page(f)? })
}

fn state_list(f: &mut Fields) -> Result<Op> {
    let prefix = f.maybe_text("prefix", 1..=256)?.map(|name| plain_name(f, "prefix", name)).transpose()?;
    let cursor = f.maybe_text("cursor", 1..=256)?.map(|name| plain_name(f, "cursor", name)).transpose()?;
    let limit = f.maybe_int("limit", 1..=100)?.unwrap_or(50);
    Ok(Op::StateList { prefix, page: Page { cursor, limit } })
}

fn report(f: &mut Fields) -> Result<Op> {
    let (change, check, digest) = (change(f)?, f.text("check", 1..=256)?, f.text("digest", 1..=128)?);
    let issues = f.list("issues")?;
    if issues.len() > 1000 {
        return Err(Fault::because(error::LIMIT, "at most 1000 issues allowed"));
    }
    let issues = issues.into_iter().map(read_issue).collect::<Result<_>>()?;
    let before = f.take("before").map(read_before).transpose()?;
    Ok(Op::Report(Report { change, check, digest, issues, before }))
}

fn read_before(value: Value) -> Result<Before> {
    let mut f = Fields::of(value, "before")?;
    let before = Before { version: f.text("version", 1..=256)?, content: f.need("content")? };
    f.end()?;
    Ok(before)
}

fn read_issue(value: Value) -> Result<Issue> {
    let mut f = Fields::of(value, "issue")?;
    let issue = Issue {
        is_error: f.choice("severity", &[("error", true), ("warning", false)])?,
        message: f.text("message", 0..=NOTE_CHARS)?,
        path: f.maybe_text("path", 0..=1024)?,
    };
    f.end()?;
    Ok(issue)
}

fn decide(f: &mut Fields) -> Result<Op> {
    let decisions = [("approve", Decision::Approve), ("reject", Decision::Reject), ("return", Decision::Return)];
    Ok(Op::Decide(Decide {
        change: change(f)?,
        decision: f.choice("decision", &decisions)?,
        digest: f.text("digest", 1..=128)?,
        reason: f.maybe_text("reason", 0..=NOTE_CHARS)?,
        via: f.maybe_text("via", 1..=128)?,
    }))
}

fn finish(f: &mut Fields) -> Result<Op> {
    Ok(Op::Finish(Finish {
        change: change(f)?,
        fence: fence(f)?,
        outcome: f.choice("outcome", &Outcome::LABELS)?,
        receipt: f.maybe_text("receipt", 1..=512)?,
        new_version: f.maybe_text("newVersion", 1..=256)?,
        reason: f.maybe_text("reason", 0..=NOTE_CHARS)?,
    }))
}

fn reconcile(f: &mut Fields) -> Result<Op> {
    let (change, outcome) = (change(f)?, f.choice("outcome", &Outcome::LABELS)?);
    let mut evidence = Fields::of(f.take("evidence").unwrap_or(Value::Obj(Object::new())), "evidence")?;
    let reconcile = Reconcile {
        change,
        outcome,
        source: evidence.maybe_text("source", 0..=NOTE_CHARS)?,
        receipt: evidence.maybe_text("receipt", 0..=512)?,
        note: evidence.maybe_text("note", 0..=NOTE_CHARS)?,
        new_version: evidence.maybe_text("newVersion", 1..=256)?,
    };
    evidence.end()?;
    Ok(Op::Reconcile(reconcile))
}

fn ask(f: &mut Fields) -> Result<Op> {
    let choices = if f.has("choices") { Some(f.texts("choices")?) } else { None };
    if choices.as_ref().is_some_and(Vec::is_empty) {
        return Err(f.wrong("choices", "must have at least one option"));
    }
    let too_long = |choice: &String| !(1..=500).contains(&choice.chars().count());
    if choices.iter().flatten().any(too_long) {
        return Err(f.wrong("choices", "each option must be 1..=500 characters"));
    }
    if choices.as_ref().is_some_and(|choices| choices.len() > CHOICES) {
        return Err(Fault::because(error::LIMIT, format!("at most {CHOICES} choices allowed")));
    }
    Ok(Op::RunAsk {
        run: run(f)?,
        question: f.text("question", 1..=128)?,
        text: f.text("text", 1..=NOTE_CHARS)?,
        choices,
    })
}

fn note(f: &mut Fields) -> Result<Op> {
    let (entity, text, mut checks) = (entity(f)?, f.text("text", 1..=500)?, f.texts("checks")?);
    if checks.len() > LESSON_CHECKS {
        return Err(Fault::because(error::LIMIT, format!("at most {LESSON_CHECKS} checks allowed")));
    }
    if checks.iter().any(|check| !(1..=300).contains(&check.chars().count())) {
        return Err(f.wrong("checks", "each entry must be 1..=300 characters"));
    }
    checks.sort();
    checks.dedup();
    Ok(Op::LessonRecord(Note { entity, text, checks }))
}

fn extract(f: &mut Fields) -> Result<Op> {
    let (entity, reference) = (entity(f)?, f.text("ref", 1..=128)?);
    Ok(Op::Extract { entity, reference, shape: Shape::read(f.need("schema")?)? })
}

impl Shape {
    /// Shared by config `extract` rules and `untrusted.extract` request `schema`.
    pub fn read(value: Value) -> Result<Shape> {
        let mut schema = Fields::of(value, "schema")?;
        let shape = match schema.text("kind", 1..=64)?.as_str() {
            "enum" => {
                let mut allowed = schema.texts("allowed")?;
                if allowed.is_empty() {
                    return Err(schema.wrong("allowed", "must have at least one value"));
                }
                allowed.sort();
                allowed.dedup();
                Shape::Enum(allowed)
            }
            "int_range" => {
                let all = -MAX_SAFE..=MAX_SAFE;
                let (min, max) = (schema.int("min", all.clone())?, schema.int("max", all)?);
                if min > max {
                    return Err(schema.wrong("min", "cannot be greater than max"));
                }
                Shape::IntRange(min, max)
            }
            // Non-empty prefix and length cap prevent arbitrary text exfiltration by agents.
            "pattern" => Shape::Pattern {
                prefix: schema.text("prefix", 1..=128)?,
                digits_only: schema.choice("charset", &[("digits", true), ("alnum", false)])?,
                max_length: schema.int("maxLength", 1..=128)? as usize,
            },
            _ => return Err(schema.wrong("kind", "must be one of: enum, int_range, pattern")),
        };
        schema.end()?;
        Ok(shape)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(schema: &Value, longest: bool) -> Value {
        let number = |name: &str| schema.get(name).and_then(Value::as_int);
        if let Some(Value::Arr(options)) = schema.get("enum") {
            return options[0].clone();
        }
        match schema.get("type").and_then(Value::as_str) {
            Some("string") => {
                let length = if longest { number("maxLength") } else { number("minLength") };
                let digits = schema.get("pattern").and_then(Value::as_str) == Some("^[0-9]+$");
                (if digits { "1" } else { "a" }).repeat(length.unwrap_or(0) as usize).into()
            }
            Some("integer") => number(if longest { "maximum" } else { "minimum" }).unwrap().into(),
            Some("boolean") => Value::Bool(longest),
            Some("array") => {
                let length = if longest { number("maxItems").unwrap_or(1) } else { number("minItems").unwrap_or(0) };
                Value::Arr(vec![sample(schema.get("items").unwrap(), longest); length as usize])
            }
            Some("object") => {
                let known = names(schema);
                let filled = known.iter().filter(|name| longest || required(schema).contains(name));
                Value::Obj(filled.map(|name| (name.clone(), sample(property(schema, name), longest))).collect())
            }
            _ => Value::Null,
        }
    }

    fn property<'a>(schema: &'a Value, name: &str) -> &'a Value {
        schema.get("properties").and_then(|all| all.get(name)).unwrap()
    }

    fn names(schema: &Value) -> Vec<String> {
        match schema.get("properties") {
            Some(Value::Obj(all)) => all.iter().map(|(name, _)| name.clone()).collect(),
            _ => Vec::new(),
        }
    }

    fn required(schema: &Value) -> Vec<String> {
        match schema.get("required") {
            Some(Value::Arr(all)) => all.iter().map(|name| name.as_str().unwrap().to_string()).collect(),
            _ => Vec::new(),
        }
    }

    #[test]
    fn published_schemas_match_the_parser() {
        let published = json::parse(include_str!("operations.json")).unwrap();
        let schemas: Vec<&Value> = OPS.iter().map(|(op, ..)| published.get(op).unwrap().get("input").unwrap()).collect();
        assert!(matches!(&published, Value::Obj(all) if all.len() == OPS.len()));

        for ((op, _, read), schema) in OPS.iter().zip(schemas) {
            let parse = |input: &Object| {
                let mut fields = Fields::of(Value::Obj(input.clone()), "input").unwrap();
                read(&mut fields).and_then(|_| fields.end()).map_err(|fault| fault.message)
            };
            // Mutually exclusive content variants; `params` pairs with `code` or `reuse`.
            let options: &[&[&str]] = match *op {
                "change.propose" => &[&["after"], &["code", "params"], &["reuse", "params"]],
                "change.revise" => &[&["after"], &["code", "params"]],
                _ => &[&[]],
            };
            crate::fields::ASKED.take();
            let is_optional = |name: &str| options.iter().any(|option| option.contains(&name));
            for option in options {
                for longest in [false, true] {
                    let wanted = |name: &String| {
                        if is_optional(name) { option.contains(&name.as_str()) } else { longest || required(schema).contains(name) }
                    };
                    let mut input = Object::new();
                    for name in names(schema).iter().filter(|name| wanted(name)) {
                        let value = match (*op, name.as_str()) {
                            ("engine.describe", _) => "change.get".into(),
                            (_, "after") => object([("inline", Value::Null)]),
                            (_, "schema") => {
                                let words = if longest { vec!["a"; 3] } else { vec!["a"] };
                                object([("kind", "enum".into()), ("allowed", words.into())])
                            }
                            _ => sample(property(schema, name), longest),
                        };
                        input.push((name.clone(), value));
                    }
                    assert_eq!(parse(&input), Ok(()), "{op} {input:?}");

                    for name in required(schema) {
                        let left: Object = input.iter().filter(|(key, _)| *key != name).cloned().collect();
                        assert!(parse(&left).is_err(), "{op} missing required {name}");
                    }
                    for (at, (name, value)) in input.iter().enumerate().filter(|_| longest) {
                        let limits = property(schema, name);
                        let more = match value {
                            Value::Str(text) if limits.get("maxLength").is_some() => format!("{text}a").into(),
                            Value::Num(_) => (value.as_int().unwrap() + 1).into(),
                            Value::Arr(items) if limits.get("maxItems").is_some() => {
                                Value::Arr([items.as_slice(), &items[..1]].concat())
                            }
                            _ => continue,
                        };
                        let mut over = input.clone();
                        over[at].1 = more;
                        assert!(parse(&over).is_err(), "{op}.{name} exceeded limit but was accepted");
                    }
                }
            }
            for asked in crate::fields::ASKED.take() {
                let listed = asked.strip_prefix("input.").is_none_or(|name| names(schema).iter().any(|known| known == name));
                assert!(listed, "{op} read unlisted field {asked}");
            }
        }
    }

    #[test]
    fn published_callers_match_the_policy() {
        let published = json::parse(include_str!("operations.json")).unwrap();
        for (op, ..) in OPS {
            let who = published.get(op).unwrap().get("who").unwrap();
            for (label, kind) in Kind::LABELS {
                let actor = Actor { kind, tenant: "t".into(), name: format!("{label}:x"), roles: Vec::new(), at_terminal: false };
                let listed = matches!(who, Value::Arr(all) if all.iter().any(|one| one.as_str() == Some(label)));
                assert_eq!(crate::policy::may_call(&actor, op).is_ok(), listed, "{op} {label}");
            }
        }
    }

    #[test]
    fn names_are_plain_text() {
        let accepted = |name: &str| {
            let input = object([("entity", name.into())]);
            entity(&mut Fields::of(input, "input").unwrap()).is_ok()
        };
        assert!(accepted("order/2026 item #1") && accepted(&"é".repeat(256)));
        for bad in ["", "a\nb", "a\u{0}", "a\u{7f}", "a\u{85}b", "a\u{2028}b", &"é".repeat(257)] {
            assert!(!accepted(bad), "{bad:?}");
        }
    }
}

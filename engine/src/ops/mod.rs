//! Operation implementations. Every handler runs inside an active SQLite transaction; returning `Err` rolls back all changes.

mod changes;
mod context;
mod execution;
mod import;
mod lessons;
mod lifecycle;
mod news;
mod replace;
mod review;
mod reuse;
pub mod rules;
mod runs;
mod untrusted;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use crate::config::{Config, RULES};
use crate::error::{self, Fault};
use crate::json::{self, fields_of, object, Value};
use crate::model::issues_of;
use crate::protocol::{Actor, Kind, Op, Page, CODE_CHARS, INLINE_BYTES, OPS};
use crate::sqlite;
use crate::store::Store;

use lifecycle::check_rules;
pub use news::{Awaited, News};
pub use replace::try_replacement;
pub use reuse::recheck_reuses;
pub use review::Review;
pub use untrusted::{check_names, is_marked, reindex_untrusted};

pub struct Call<'a> {
    pub config: &'a Config,
    pub store: &'a Store,
    pub actor: &'a Actor,
    pub now: i64,
    /// Result from the sandbox execution requested in the previous attempt.
    pub output: Option<Value>,
    /// Set when a completed change repaired a reuse; triggers `try_replacement` post-commit.
    pub repaired: Cell<Option<String>>,
    /// Per-entity cache of untrusted strings seen during this call.
    words: RefCell<HashMap<String, Rc<Vec<String>>>>,
    /// Shadow actor in the tenant-less rules namespace when `actor` is authorized to review rules.
    rules_actor: Option<Actor>,
}

pub enum Stop {
    Fault(Fault),
    /// Pause the transaction, execute this program in the sandbox, and retry with its output.
    Run(Program),
}

pub type Result<T> = std::result::Result<T, Stop>;

impl From<Fault> for Stop {
    fn from(fault: Fault) -> Self {
        Stop::Fault(fault)
    }
}

impl From<sqlite::Error> for Stop {
    fn from(error: sqlite::Error) -> Self {
        Stop::Fault(error.into())
    }
}

pub struct Program {
    pub code: String,
    pub state: Value,
    pub params: Value,
    /// True when an agent invokes another author's reuse, so sandbox error text must be scrubbed.
    pub is_quoted: bool,
}

fn fail<T>(code: error::Code) -> Result<T> {
    Err(Fault::new(code).into())
}

impl<'a> Call<'a> {
    pub fn new(config: &'a Config, store: &'a Store, actor: &'a Actor, now: i64, output: Option<Value>) -> Call<'a> {
        let rules_actor = config.shows_rules_to(actor).then(|| rules::on_their_side(actor));
        Call { config, store, actor, now, output, repaired: Cell::new(None), words: RefCell::default(), rules_actor }
    }
}

impl Call<'_> {
    pub fn run(&self, op: &Op) -> Result<Value> {
        let rules = match op {
            Op::StateRead { entity } if entity == RULES => self.on_rules(),
            _ => op.change().map(|change| self.rules_with(change)).transpose()?.flatten(),
        };
        if let Some(rules) = rules {
            return rules.run(op);
        }
        match op {
            Op::Revise(_) | Op::Undo(_) if self.is_on_rules() => {
                Err(Fault::because(error::UNSUPPORTED, "rule changes cannot be revised or undone; edit the config file and run `rules apply`").into())
            }
            Op::Describe { op: None } => Ok(self.describe()),
            Op::Describe { op: Some(name) } => Ok(describe_op(name)),
            Op::StateRead { entity } => self.read_state(entity),
            Op::StateList { prefix, page } => self.list_states(prefix.as_deref(), page),
            Op::Context { entity } => self.context(entity),
            Op::Import(input) => self.import(input),
            Op::Propose(input) => self.propose(input),
            Op::Revise(input) => self.revise(input),
            Op::Cancel { change, reason } => self.cancel(change, reason),
            Op::Undo(input) => self.undo(input),
            Op::Restore(input) => self.restore(input),
            Op::Get { change } => self.show(&self.peek(change)?),
            Op::List { entity, state, waiting_for_me, page } => self.list(entity.as_deref(), *state, *waiting_for_me, page),
            Op::Events { change, page } => self.events(change, page),
            Op::Report(input) => self.report(input),
            Op::Decide(input) => self.decide(input),
            Op::Begin { change, current_version, lease_ms } => self.begin(change, current_version, *lease_ms),
            Op::Renew { change, fence, lease_ms } => self.renew(change, *fence, *lease_ms),
            Op::Finish(input) => self.finish(input),
            Op::Reconcile(input) => self.reconcile(input),
            Op::Close { change, reason } => self.close(change, reason.as_deref()),
            Op::RunStart { run, budget } => self.run_start(run, *budget),
            Op::RunGet { run } => Ok(object([("run", self.find_run(run)?.to_value())])),
            Op::RunCharge { run, amount } => self.run_charge(run, *amount),
            Op::RunAsk { run, question, text, choices } => self.run_ask(run, question, text, choices.as_deref()),
            Op::RunAnswer { run, question, answer } => self.run_answer(run, question, answer),
            Op::RunCancel { run, reason } => self.run_cancel(run, reason),
            Op::RunFinish { run } => self.run_finish(run),
            Op::ReuseList { entity, page } => self.reuse_list(entity.as_deref(), page),
            Op::LessonRecord(note) => self.record_lesson(note),
            Op::LessonDecide { lesson, decision } => self.decide_lesson(lesson, *decision),
            Op::LessonList { entity, status, page } => self.list_lessons(entity.as_deref(), *status, page),
            Op::Extract { entity, reference, shape } => self.extract(entity, reference, shape),
        }
    }

    fn tenant(&self) -> &str {
        &self.actor.tenant
    }

    fn is_agent(&self) -> bool {
        self.actor.kind == Kind::Agent
    }

    fn read_state(&self, entity: &str) -> Result<Value> {
        let policy = self.policy(entity);
        let (version, content) = match policy {
            // External entities have no authoritative state in the engine; suppress any stale residue.
            Some(policy) if !policy.engine => (None, Value::Null),
            _ => {
                let (version, content) = self.store.state(self.tenant(), entity)?;
                (Some(version.to_string()), content)
            }
        };
        let problems = match policy {
            Some(policy) if !content.is_null() => issues_of(&check_rules(policy, None, Some(&content))),
            _ => Vec::new(),
        };
        Ok(object([
            ("entity", entity.into()),
            ("version", version.into()),
            ("content", self.visible(entity, content)),
            ("needsRepair", Value::Arr(problems)),
        ]))
    }

    fn list_states(&self, prefix: Option<&str>, page: &Page) -> Result<Value> {
        const BATCH: i64 = 100;
        let need = page.limit as usize + 1;
        let mut after = page.cursor.clone();
        let mut matched: Vec<(String, i64)> = Vec::with_capacity(need);
        let mut more = false;
        loop {
            let batch = self.store.states(self.tenant(), prefix, after.as_deref(), BATCH)?;
            let count = batch.len() as i64;
            for (entity, version) in batch {
                after = Some(entity.clone());
                // Exclude entities whose current policy switched to external worker execution.
                if self.config.policy(&entity).is_some_and(|policy| !policy.engine) {
                    continue;
                }
                // Hide legacy entity names that fail untrusted-name checks from agents.
                if self.is_agent() && untrusted::check_name(self.config, &entity, &entity).is_err() {
                    continue;
                }
                matched.push((entity, version));
                if matched.len() >= need {
                    matched.truncate(page.limit as usize);
                    more = true;
                    break;
                }
            }
            if more || count < BATCH {
                break;
            }
        }
        let cursor = matched.last().filter(|_| more).map(|(entity, _)| entity.clone());
        let states = matched
            .into_iter()
            .map(|(entity, version)| object([("entity", entity.into()), ("version", version.to_string().into())]))
            .collect();
        Ok(object([("states", Value::Arr(states)), ("cursor", cursor.into())]))
    }

    fn describe(&self) -> Value {
        let ops: Vec<&str> = OPS.iter().map(|(name, ..)| *name).collect();
        let limits = [("inlineBytes", (INLINE_BYTES as i64).into()), ("codeChars", (CODE_CHARS as i64).into())];
        object([
            ("version", 1.into()),
            ("engine", env!("CARGO_PKG_NAME").into()),
            ("engineVersion", env!("CARGO_PKG_VERSION").into()),
            ("sqlite", sqlite::version().into()),
            ("ops", ops.into()),
            ("modules", vec!["runs", "untrusted"].into()),
            ("limits", object(limits)),
            ("help", "pass op to get its input schema, e.g. {\"op\":\"change.propose\"}".into()),
        ])
    }
}

fn describe_op(name: &str) -> Value {
    let mut fields = fields_of([("op", name.into())]);
    if let Some(Value::Obj(found)) = operations().get(name) {
        fields.extend(found.iter().cloned());
    }
    Value::Obj(fields)
}

fn operations() -> Value {
    json::parse(include_str!("../operations.json")).unwrap_or(Value::Null)
}

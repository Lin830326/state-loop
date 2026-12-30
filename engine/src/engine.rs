//! Line-in / line-out request dispatcher: actor checks, idempotent replay, transactions, and sandbox orchestration.

use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::error::{self, Fault};
use crate::host::now;
use crate::json::Value;
use crate::ops::rules::{differs, has_rules, notice, record_first, Rules};
use crate::ops::{self, Awaited, Call, News, Program, Review, Stop};
use crate::policy;
use crate::protocol::{read_request, reply, Actor, Kind, Op, Request, OPS};
use crate::sandbox::Sandbox;
use crate::sqlite;
use crate::store::{ReadOnlyStore, Store, Tx};

/// Maximum retries if concurrent rule updates keep racing with transaction start.
const MAX_SWITCHES: usize = 20;
/// Maximum retries if state changes while a sandbox program runs outside the transaction.
const MAX_PROGRAM_RUNS: usize = 3;
/// Total sandbox budget per request (including post-commit sample replay), leaving headroom within the 5s SLA.
const PROGRAM_LIMIT: Duration = Duration::from_millis(4_300);
const REPLACE_LIMIT: Duration = Duration::from_secs(3);

pub struct Engine {
    /// Active ruleset; refreshed from the ledger before each transaction in `begin`.
    rules: RefCell<Rules>,
    store: Store,
    sandbox: Arc<Sandbox>,
    /// Startup notice shown when the config file differs from the ledger's active rules.
    pub notice: Option<String>,
}

impl Engine {
    #[cfg(test)]
    pub fn open(db: &str, config: Config) -> Result<Engine, Fault> {
        Engine::start(db, Ok(config))
    }

    /// Starts the engine. Once rules exist in the ledger, they take precedence over `file`.
    pub fn start(db: &str, file: Result<Config, String>) -> Result<Engine, Fault> {
        if let Err(problem) = &file {
            // Stop before creating or migrating a ledger if neither file nor ledger has rules.
            if !ReadOnlyStore::open(db).and_then(|store| has_rules(&store)).unwrap_or(false) {
                return Err(Fault::because(error::INPUT, problem));
            }
        }
        let store = Store::open(db)?;
        let (rules, notice) = match (Rules::kept(&store)?, file) {
            (Some(rules), file) => {
                let notice = notice(&store, &rules, &file, now()?)?;
                (rules, notice)
            }
            (None, Ok(config)) => (Rules { version: 0, config: Arc::new(config) }, None),
            (None, Err(problem)) => return Err(Fault::because(error::INPUT, problem)),
        };
        let is_kept = rules.version > 0;
        let engine = Engine { rules: RefCell::new(rules), store, sandbox: Arc::new(Sandbox::new()), notice };
        // If rules are not yet persisted, settle after the first request records them.
        if is_kept {
            engine.settle_in(&engine.rules.borrow())?;
            engine.resume_replacements(db)?;
        }
        Ok(engine)
    }

    fn settle_in(&self, rules: &Rules) -> Result<(), Fault> {
        ops::reindex_untrusted(rules, &self.store).map_err(fault_of)?;
        Ok(ops::recheck_reuses(&rules.config, &self.store)?)
    }

    /// Opens a transaction pinned to the ledger's current ruleset.
    fn begin<'a>(&'a self, now: i64, open: fn(&'a Store) -> sqlite::Result<Tx<'a>>) -> Result<(Tx<'a>, Arc<Config>), Fault> {
        for _ in 0..=MAX_SWITCHES {
            let tx = open(&self.store)?;
            let rules = self.rules.borrow().clone();
            if rules.are_current(&self.store)? {
                return Ok((tx, rules.config));
            }
            drop(tx);
            self.switch(rules, now)?;
        }
        Err(Fault::because(error::INTERNAL, "rules kept changing; please retry shortly"))
    }

    fn switch(&self, old: Rules, now: i64) -> Result<(), Fault> {
        let is_first = old.version == 0 && record_first(&old.config, &self.store, now).map_err(fault_of)?;
        let new = if is_first {
            Rules { version: 1, config: old.config }
        } else {
            let kept = Rules::kept(&self.store)?.ok_or_else(|| Fault::internal("ledger rules disappeared"))?;
            if old.version == 0 && !kept.config.source.same_as(&old.config.source) {
                eprintln!("{}", differs(kept.version));
            }
            kept
        };
        self.settle_in(&new)?;
        self.rules.replace(new);
        Ok(())
    }

    /// Resumes any pending reuse-replacement evaluations in a background thread.
    fn resume_replacements(&self, db: &str) -> Result<(), Fault> {
        let tx = self.store.read()?;
        let left = self.store.changes_to_try()?;
        tx.commit()?;
        if left.is_empty() {
            return Ok(());
        }
        let (rules, sandbox, db) = (self.rules.borrow().clone(), self.sandbox.clone(), db.to_string());
        thread::spawn(move || match Store::open(&db) {
            Ok(store) => {
                let engine = Engine { rules: RefCell::new(rules), store, sandbox, notice: None };
                for (tenant, change) in &left {
                    engine.replace_reuse(tenant, change, Instant::now() + REPLACE_LIMIT);
                }
            }
            Err(error) => eprintln!("failed to resume reuse replacements: {error}"),
        });
        Ok(())
    }

    /// Best-effort post-commit reuse replacement; failures are retried on next startup.
    fn replace_reuse(&self, tenant: &str, change: &str, deadline: Instant) {
        let tried = catch_unwind(AssertUnwindSafe(|| {
            ops::try_replacement(&self.rules.borrow(), &self.store, &self.sandbox, tenant, change, deadline)
        }));
        if !matches!(tried, Ok(Ok(()))) {
            eprintln!("failed to evaluate whether {change} can replace existing reuses");
        }
    }

    pub fn config(&self) -> Arc<Config> {
        self.rules.borrow().config.clone()
    }

    pub fn answer(&self, line: &[u8]) -> String {
        let (id, request) = read_request(line);
        reply(id.as_deref(), request.and_then(|request| self.run(&request)))
    }

    pub fn run(&self, request: &Request) -> Result<Value, Fault> {
        guarded(|| self.serve(request))
    }

    pub fn review(&self, viewer: &Actor, now: i64, change: &str) -> Result<Review, Fault> {
        self.peek(viewer, now, |call| call.review(change))
    }

    pub fn refusal(&self, viewer: &Actor, now: i64, change: &str) -> Result<Option<Fault>, Fault> {
        self.peek(viewer, now, |call| call.refusal_of(change))
    }

    fn peek<T>(&self, viewer: &Actor, now: i64, work: impl Fn(&Call) -> ops::Result<T>) -> Result<T, Fault> {
        guarded(|| {
            let (tx, config) = self.begin(now, Store::read)?;
            let found = work(&Call::new(&config, &self.store, viewer, now, None));
            tx.commit()?;
            found.map_err(fault_of)
        })
    }

    pub fn news(&self, viewer: &Actor, now: i64, after: Option<i64>) -> Result<News, Fault> {
        self.look(viewer, now, |call| call.news(after))
    }

    pub fn awaited(&self, viewer: &Actor, now: i64, change: &str, revisions: i64) -> Result<Awaited, Fault> {
        self.look(viewer, now, |call| call.awaited(change, revisions))
    }

    /// Materializes any lapsed changes in a write transaction first; stays read-only otherwise.
    fn look<T>(&self, viewer: &Actor, now: i64, work: impl Fn(&Call) -> ops::Result<T>) -> Result<T, Fault> {
        guarded(|| {
            let (tx, config) = self.begin(now, Store::read)?;
            let call = Call::new(&config, &self.store, viewer, now, None);
            if !call.has_lapsed()? {
                let found = work(&call);
                tx.commit()?;
                return found.map_err(fault_of);
            }
            drop(tx);
            let (tx, config) = self.begin(now, Store::write)?;
            let call = Call::new(&config, &self.store, viewer, now, None);
            call.settle_lapsed().map_err(fault_of)?;
            let found = work(&call).map_err(fault_of)?;
            tx.commit()?;
            Ok(found)
        })
    }

    fn serve(&self, request: &Request) -> Result<Value, Fault> {
        if OPS.iter().any(|(name, writes, _)| *name == request.op_name && *writes) {
            return self.write(request);
        }
        let (tx, config) = self.begin(request.now, Store::read)?;
        may_ask(&config, request)?;
        let result = self.call(&config, request, None).run(&request.op);
        tx.commit()?;
        result.map_err(fault_of)
    }

    fn write(&self, request: &Request) -> Result<Value, Fault> {
        // Start the program clock on first sandbox execution so lock waits do not eat into program time.
        let mut started = None;
        let mut output = None;
        for runs in 0..=MAX_PROGRAM_RUNS {
            match self.attempt(request, output.take())? {
                Attempt::Finished { result, repaired } => {
                    if let Some(change) = repaired {
                        let now = Instant::now();
                        let deadline = (started.unwrap_or(now) + PROGRAM_LIMIT).min(now + REPLACE_LIMIT);
                        self.replace_reuse(&request.actor.tenant, &change, deadline);
                    }
                    return Ok(result);
                }
                Attempt::NeedsProgram(_) if runs == MAX_PROGRAM_RUNS => break,
                Attempt::NeedsProgram(program) => {
                    let deadline = *started.get_or_insert_with(Instant::now) + PROGRAM_LIMIT;
                    let result = self.sandbox.run(&program, deadline);
                    let result = result.map_err(|fault| if program.is_quoted { fault.without_program_text() } else { fault })?;
                    output = Some((self.rules.borrow().version, result));
                }
            }
        }
        Err(Fault::because(error::INTERNAL, "data kept changing; please retry shortly"))
    }

    /// Runs one write transaction atomically with its audit events and idempotency record.
    fn attempt(&self, request: &Request, output: Option<(i64, Value)>) -> Result<Attempt, Fault> {
        let (tx, config) = self.begin(request.now, Store::write)?;
        may_ask(&config, request)?;
        // Discard stale sandbox output if the ruleset version changed while running outside the transaction.
        let output = output.filter(|(version, _)| *version == self.rules.borrow().version).map(|(_, output)| output);
        let call = self.call(&config, request, output);
        if let Some(result) = self.replay(&call, request)? {
            return Ok(Attempt::Finished { result, repaired: None });
        }
        match call.run(&request.op) {
            Ok(result) => {
                let actor = &request.actor;
                self.store.save_result(
                    &actor.tenant,
                    &actor.name,
                    &request.id,
                    request.op_name,
                    &request.input,
                    &result,
                )?;
                tx.commit()?;
                Ok(Attempt::Finished { result, repaired: call.repaired.take() })
            }
            Err(Stop::Run(program)) => Ok(Attempt::NeedsProgram(program)),
            Err(Stop::Fault(fault)) => {
                // Attach the current state on `E_STATE` so callers do not need a follow-up read.
                let state = request.op.change().filter(|_| fault.code == error::STATE).map(|change| call.state_of(change));
                let fault = match state.transpose().map_err(fault_of)?.flatten() {
                    Some(state) => fault.detail("state", state.label()),
                    None => fault,
                };
                if fault.keep {
                    tx.commit()?;
                }
                Err(fault)
            }
        }
    }

    fn replay(&self, call: &Call, request: &Request) -> Result<Option<Value>, Fault> {
        let actor = &request.actor;
        let saved = self.store.saved(&actor.tenant, &actor.name, &request.id)?;
        let Some(mut saved) = saved else { return Ok(None) };
        if saved.op != request.op_name || saved.input != request.input {
            return Err(Fault::because(error::KEY_REUSED, "request id was already used for a different request"));
        }
        // Do not replay expired fences for `change.begin`/`change.renew`, or the executor could double-apply.
        if matches!(request.op, Op::Begin { .. } | Op::Renew { .. }) && !call.still_holds(&saved.result).map_err(fault_of)? {
            return Err(Fault::because(error::FENCE, "the previously issued execution fence has ended"));
        }
        if actor.kind == Kind::Agent {
            // Re-mask in case new untrusted paths were added after the response was saved.
            call.hide_in_result(&mut saved.result).map_err(fault_of)?;
        }
        Ok(Some(saved.result))
    }

    fn call<'a>(&'a self, config: &'a Config, request: &'a Request, output: Option<Value>) -> Call<'a> {
        Call::new(config, &self.store, &request.actor, request.now, output)
    }
}

fn may_ask(config: &Config, request: &Request) -> Result<(), Fault> {
    ops::check_names(config, &request.actor, &request.op)?;
    policy::may_call(&request.actor, request.op_name)
}

/// Catches panics so a bug cannot crash the engine; uncommitted transactions roll back on unwind.
fn guarded<T>(work: impl FnOnce() -> Result<T, Fault>) -> Result<T, Fault> {
    catch_unwind(AssertUnwindSafe(work)).unwrap_or_else(|_| Err(Fault::internal("panic during operation")))
}

pub fn fault_of(stop: Stop) -> Fault {
    match stop {
        Stop::Fault(fault) => fault,
        Stop::Run(_) => Fault::internal("unexpected program execution request"),
    }
}

enum Attempt {
    Finished {
        result: Value,
        repaired: Option<String>,
    },
    NeedsProgram(Program),
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::config::RULES;
    use crate::ops::rules::TENANT;

    thread_local! {
        static AHEAD: Cell<usize> = const { Cell::new(10) };
    }

    fn after_another_change(store: &Store) -> sqlite::Result<Tx<'_>> {
        if AHEAD.get() > 0 {
            AHEAD.set(AHEAD.get() - 1);
            let tx = store.write()?;
            let (version, rules) = store.state(TENANT, RULES)?;
            store.put_state(TENANT, RULES, version + 1, &rules)?;
            tx.commit()?;
        }
        store.write()
    }

    #[test]
    fn requests_keep_up_with_changing_rules() {
        let dir = std::env::temp_dir().join(format!("engine-switch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = Config::parse(r#"{"policies":[{"entity":"*","execution":"engine"}]}"#).unwrap();
        let engine = Engine::open(dir.join("l.db").to_str().unwrap(), config).unwrap();
        drop(engine.begin(1, Store::read).unwrap());
        drop(engine.begin(1, after_another_change).unwrap());
        assert_eq!(engine.rules.borrow().version, 11);
        drop(engine);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

//! Run management: budget caps, human Q&A pauses, and batch cancellation.

use super::{fail, Call, Result};
use crate::config::MAX_SAFE;
use crate::error::{self, Fault};
use crate::fields::invalid;
use crate::json::{object, Value};
use crate::model::{Run, RunState};
use crate::protocol::Kind;

impl Call<'_> {
    pub(super) fn find_run(&self, id: &str) -> Result<Run> {
        let found = self.store.run(self.tenant(), id)?;
        found.ok_or_else(|| Fault::because(error::NOT_FOUND, "run not found").into())
    }

    /// Prevents an agent from charging or pausing another agent's run; human/service-owned runs remain usable.
    fn run_to_use(&self, id: &str) -> Result<Run> {
        let run = self.find_run(id)?;
        if self.is_agent() && run.owner != self.actor.name && run.owner.starts_with("agent:") {
            return fail(error::NOT_REQUESTER);
        }
        Ok(run)
    }

    fn save_run(&self, run: &Run) -> Result<Value> {
        self.store.put_run(self.tenant(), run)?;
        Ok(object([("run", run.to_value())]))
    }

    pub(super) fn run_start(&self, id: &str, budget: Option<i64>) -> Result<Value> {
        if self.store.run(self.tenant(), id)?.is_some() {
            return Err(Fault::because(error::KEY_REUSED, "run id already exists").into());
        }
        self.save_run(&Run {
            id: id.into(),
            state: RunState::Active,
            owner: self.actor.name.clone(),
            budget,
            spent: 0,
            questions: Vec::new(),
        })
    }

    pub(super) fn run_charge(&self, id: &str, amount: i64) -> Result<Value> {
        let mut run = self.run_to_use(id)?;
        if run.state != RunState::Active {
            return fail(error::STATE);
        }
        // Both values are bounded by 2^53 - 1, so addition cannot overflow i64.
        let spent = run.spent + amount;
        if spent > run.budget.unwrap_or(MAX_SAFE) {
            return Err(Fault::because(error::LIMIT, "budget exceeded").into());
        }
        run.spent = spent;
        self.save_run(&run)
    }

    pub(super) fn run_ask(&self, id: &str, question: &str, text: &str, choices: Option<&[String]>) -> Result<Value> {
        let mut run = self.run_to_use(id)?;
        if run.state != RunState::Active {
            return fail(error::STATE);
        }
        if run.questions.iter().any(|asked| is_question(asked, question)) {
            return Err(Fault::because(error::KEY_REUSED, "question id already exists in this run").into());
        }
        run.questions.push(object([
            ("question", question.into()),
            ("text", text.into()),
            ("choices", choices.map(<[String]>::to_vec).into()),
            ("answer", Value::Null),
            ("answeredBy", Value::Null),
        ]));
        run.state = RunState::Waiting;
        self.save_run(&run)
    }

    pub(super) fn run_answer(&self, id: &str, question: &str, answer: &str) -> Result<Value> {
        let mut run = self.find_run(id)?;
        let asked = run.questions.iter_mut().find(|asked| is_question(asked, question));
        let asked = asked.ok_or_else(|| Fault::because(error::NOT_FOUND, "question not found"))?;
        if asked.get("answer").is_some_and(|answer| !answer.is_null()) {
            return Err(Fault::because(error::ALREADY_DECIDED, "question has already been answered").into());
        }
        if run.state != RunState::Waiting {
            return fail(error::STATE);
        }
        if let Some(Value::Arr(choices)) = asked.get("choices") {
            if !choices.iter().any(|choice| choice.as_str() == Some(answer)) {
                return Err(invalid("answer must be one of choices").into());
            }
        }
        for (name, text) in [("answer", answer), ("answeredBy", &self.actor.name)] {
            asked.get_mut(name).into_iter().for_each(|field| *field = text.into());
        }
        run.state = RunState::Active;
        self.save_run(&run)
    }

    pub(super) fn run_cancel(&self, id: &str, reason: &str) -> Result<Value> {
        let mut run = self.find_run(id)?;
        if self.actor.kind != Kind::Human && run.owner != self.actor.name {
            return fail(error::NOT_REQUESTER);
        }
        if matches!(run.state, RunState::Cancelled | RunState::Done) {
            return fail(error::STATE);
        }
        for change in self.store.open_changes_of_run(self.tenant(), id)? {
            let mut change = self.open(&change)?.change;
            if !change.state.is_final() {
                self.cancel_open(&mut change, reason)?;
                self.store.update(&change)?;
            }
        }
        run.state = RunState::Cancelled;
        self.save_run(&run)
    }

    pub(super) fn run_finish(&self, id: &str) -> Result<Value> {
        let mut run = self.find_run(id)?;
        if run.owner != self.actor.name {
            return fail(error::NOT_REQUESTER);
        }
        if run.state != RunState::Active {
            return fail(error::STATE);
        }
        run.state = RunState::Done;
        self.save_run(&run)
    }
}

fn is_question(asked: &Value, id: &str) -> bool {
    asked.get("question").and_then(Value::as_str) == Some(id)
}

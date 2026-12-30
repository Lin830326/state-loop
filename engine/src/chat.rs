//! In-chat approval via MCP elicitation prompts for the active human user.

use crate::engine::Engine;
use crate::error::{self, Fault};
use crate::host::{now, Who};
use crate::json::{self, object, Value};
use crate::policy;
use crate::present::{brief, quoted, visible, word};
use crate::store::new_id;

/// Maximum concurrent open prompts; oldest are evicted if clients abandon them.
const MAX_OPEN: usize = 32;
const ANSWER_MS: i64 = 3_600_000;
const REASON_CHARS: i64 = 1_000;
const QUESTION: &str = "decision";
const LATER: &str = "later";
/// Distinct from the user explicitly choosing `later`.
const UNANSWERED: &str = "unanswered";

pub struct Chat {
    /// Active human user configured at startup.
    approver: Who,
    open: Vec<Question>,
}

struct Question {
    /// Unguessable, single-use `requestState` token.
    token: String,
    change: String,
    digest: String,
    /// Tool call and arguments that triggered this prompt.
    call: String,
    asked_at: i64,
    /// Whether the user was already prompted once for a missing reason.
    is_second: bool,
}

pub enum Reply {
    Done(Value),
    Ask(json::Object),
}

impl Chat {
    pub fn new(approver: Who) -> Chat {
        Chat { approver, open: Vec::new() }
    }

    /// Prompts the active human user to decide on a change proposed by `agent`.
    pub fn ask(&mut self, engine: &Engine, agent: &Who, change: &str, call: &str) -> Result<Reply, Fault> {
        self.question(engine, agent, change, call, false)
    }

    fn question(&mut self, engine: &Engine, agent: &Who, change: &str, call: &str, is_second: bool) -> Result<Reply, Fault> {
        // Read as the agent so untrusted text is masked before entering chat.
        let review = agent.review(engine, change)?;
        let state = word(&review.change, "state");
        if state != "pending" {
            return Err(Fault::new(error::STATE).detail("state", state));
        }
        // Do not prompt if the chat user's decision would be rejected anyway.
        if let Some(fault) = self.approver.refusal(engine, change)? {
            let why = match fault.code {
                code if code == error::ALREADY_DECIDED => "you have already approved this change; another approver is required",
                code if code == error::SELF_APPROVAL => "you edited this change; someone else must approve it",
                _ => "you are not an approver for the current stage of this change",
            };
            return Err(Fault { message: why.into(), ..fault });
        }
        let asked_at = now()?;
        let is_own = word(&review.change, "requester") == agent.actor.name;
        let message = policy::may_ask_in_chat(is_own, review.in_chat, brief(&review, asked_at))?;

        let token = new_id("ask")?;
        // Clients may truncate the description line, so never put approval-critical content here.
        let note = match word(&review.change, "summary") {
            _ if is_second => "Reason was missing. Returning or rejecting requires a reason below.".into(),
            "" => String::new(),
            summary => visible(&format!("Requester summary: {}", quoted(summary))),
        };
        let result = json::fields_of([
            ("resultType", "input_required".into()),
            ("inputRequests", object([(QUESTION, form(&message, &note))])),
            ("requestState", token.as_str().into()),
        ]);
        if self.open.len() >= MAX_OPEN {
            self.open.remove(0);
        }
        let question = Question { token, change: change.into(), digest: review.digest, call: call.into(), asked_at, is_second };
        self.open.push(question);
        Ok(Reply::Ask(result))
    }

    /// Handles the client's follow-up call carrying the user's answer.
    pub fn answer(&mut self, engine: &Engine, agent: &Who, state: &Value, answers: Option<&Value>, call: &str) -> Result<Reply, Fault> {
        let at = self.open.iter().position(|question| state.as_str() == Some(&question.token));
        let question = at.map(|at| self.open.remove(at));
        let now = now()?;
        let question = question.filter(|question| question.call == call && now - question.asked_at <= ANSWER_MS);
        let question = policy::answers_a_question(question)?;

        let change = object([("change", question.change.as_str().into())]);
        let mut told = json::fields_of([("decision", UNANSWERED.into())]);
        let answer = read_answer(answers);
        if let Some((LATER, _)) = answer {
            told = json::fields_of([("decision", LATER.into())]);
        } else if let Some((decision, reason)) = answer {
            match self.decide(engine, agent, &question, decision, reason) {
                Ok(()) => {
                    told = json::fields_of([("decision", decision.into()), ("by", self.approver.actor.name.as_str().into())]);
                    told.extend(reason.map(|reason| ("reason".to_string(), reason.into())));
                }
                Err(fault) if fault.code != error::REASON_REQUIRED => return Err(fault.detail("change", question.change)),
                Err(_) if !question.is_second => {
                    let again = self.question(engine, agent, &question.change, call, true);
                    return again.map_err(|fault| fault.detail("change", question.change));
                }
                Err(_) => {}
            }
        }
        let mut result = agent.run(engine, "change.get", change)?;
        if let Value::Obj(fields) = &mut result {
            fields.push(("decision".into(), Value::Obj(told)));
        }
        Ok(Reply::Done(result))
    }

    fn decide(&self, engine: &Engine, agent: &Who, question: &Question, decision: &str, reason: Option<&str>) -> Result<(), Fault> {
        let mut input = json::fields_of([
            ("change", question.change.as_str().into()),
            ("decision", decision.into()),
            ("digest", question.digest.as_str().into()),
            ("via", format!("chat:{}", agent.actor.name).into()),
        ]);
        input.extend(reason.map(|reason| ("reason".to_string(), reason.into())));
        self.approver.run(engine, "change.decide", Value::Obj(input)).map(drop)
    }
}

/// Extracts `(decision, reason)`. Cancelled, declined, or invalid responses return `None`.
fn read_answer(answers: Option<&Value>) -> Option<(&'static str, Option<&str>)> {
    let answer = answers?.get(QUESTION)?;
    if answer.get("action")?.as_str() != Some("accept") {
        return None;
    }
    let content = answer.get("content")?;
    let chosen = content.get("decision")?.as_str()?;
    let decision = ["approve", "return", "reject", LATER].into_iter().find(|decision| *decision == chosen)?;
    let reason = content.get("reason").and_then(Value::as_str).map(str::trim).filter(|reason| !reason.is_empty());
    Some((decision, reason))
}

fn form(message: &str, note: &str) -> Value {
    let choice = |value: &str, title: &str| object([("const", value.into()), ("title", title.into())]);
    let choices = vec![
        choice("approve", "Approve"),
        choice("return", "Return for revision"),
        choice("reject", "Reject"),
        choice(LATER, "Decide later"),
    ];
    let mut decision = json::fields_of([("type", "string".into()), ("title", "Decision".into()), ("oneOf", choices.into())]);
    if !note.is_empty() {
        decision.push(("description".into(), note.into()));
    }
    let reason = object([
        ("type", "string".into()),
        ("title", "Reason".into()),
        ("description", "Required when returning for revision or rejecting".into()),
        ("maxLength", REASON_CHARS.into()),
    ]);
    // Keep fields optional: some clients only offer accept/cancel without a form, and required fields would turn that into a tool error.
    let schema = object([
        ("type", "object".into()),
        ("properties", object([("decision", Value::Obj(decision)), ("reason", reason)])),
    ]);
    let params = object([("mode", "form".into()), ("message", message.into()), ("requestedSchema", schema)]);
    object([("method", "elicitation/create".into()), ("params", params)])
}

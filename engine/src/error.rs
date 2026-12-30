//! Contract error codes and the `Fault` returned when an operation fails.

use crate::json::{Object, Value};
use crate::sqlite;

#[derive(Clone, Copy, Debug)]
pub struct Code {
    pub name: &'static str,
    pub retry: &'static str,
    message: &'static str,
}

impl PartialEq for Code {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

macro_rules! codes {
    ($($id:ident $retry:literal $message:literal;)*) => {
        $(pub const $id: Code = Code { name: concat!("E_", stringify!($id)), retry: $retry, message: $message };)*
    };
}

codes! {
    INPUT "no" "missing, invalid, or unrecognized field";
    NO_POLICY "no" "no matching policy for this entity";
    UNSUPPORTED "no" "engine does not support this operation or module";
    LIMIT "no" "content or count exceeds limit";
    ACTOR_KIND "no" "actor kind is not allowed to perform this operation";
    NOT_REQUESTER "no" "only the requester or owner can perform this operation";
    NOT_FOUND "no" "not found";
    KEY_REUSED "no" "key was already used with different content";
    STATE "refresh" "operation is not allowed in the current state";
    STALE "refresh" "data was modified by another change";
    CONTENT_CHANGED "refresh" "digest does not match the current content";
    CHECKS_PENDING "wait" "required checks have not all been reported";
    CHECKS_FAILED "refresh" "checks failed; revise according to issues";
    APPROVAL_REQUIRED "human" "not enough approvals yet";
    SELF_APPROVAL "human" "cannot approve your own change";
    NOT_APPROVER "human" "you are not an approver for the current stage of this change";
    ALREADY_DECIDED "no" "already decided";
    EXPIRED "refresh" "approval deadline passed; change has been voided";
    ENTITY_BUSY "wait" "another change on this entity is executing or uncertain";
    IN_PROGRESS "wait" "execution is still in progress; cannot reconcile or close before lease expiry";
    FENCE "no" "not the current execution fence holder";
    RECEIPT_REQUIRED "no" "reporting completion requires an external receipt: put it in receipt for change.finish or evidence.receipt for change.reconcile";
    EVIDENCE_REQUIRED "no" "reporting not_done or refused requires source and note";
    REASON_REQUIRED "human" "reason is required";
    UNDO_IN_PROGRESS "wait" "an undo is already in progress";
    UNDO_NOT_SUPPORTED "human" "this change cannot be undone";
    SANDBOX "no" "program was rejected or failed during execution";
    UNTRUSTED_REJECTED "human" "untrusted text does not match the required format";
    UNTRUSTED_MOVED "no" "untrusted reference is not at its original path or does not belong to this entity";
    LEDGER_NEWER "human" "ledger was upgraded by a newer engine; upgrade the engine to open it";
    INTERNAL "wait" "internal engine error; retrying with the same id is safe";
}

#[derive(Debug)]
pub struct Fault {
    pub code: Code,
    pub message: String,
    pub details: Object,
    /// When true, this failure itself mutated state or recorded events (e.g. expiry), so the transaction must still commit.
    pub keep: bool,
}

impl Fault {
    pub fn new(code: Code) -> Self {
        Fault { code, message: code.message.into(), details: Vec::new(), keep: false }
    }

    pub fn because(code: Code, message: impl Into<String>) -> Self {
        Fault { message: message.into(), ..Fault::new(code) }
    }

    pub fn detail(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.details.push((name.into(), value.into()));
        self
    }

    pub fn keep(self) -> Self {
        Fault { keep: true, ..self }
    }

    /// Scrubs sandbox error text when the caller did not author the program, so hidden quotes cannot leak.
    pub fn without_program_text(self) -> Self {
        if self.code != SANDBOX {
            return self;
        }
        Fault { message: "this reuse failed to run; submit your own code instead".into(), ..self }
    }

    /// Logs the cause to stderr without exposing it in the response.
    pub fn internal(cause: impl std::fmt::Display) -> Self {
        eprintln!("internal error: {cause}");
        Fault::new(INTERNAL)
    }

    pub fn to_value(&self) -> Value {
        let mut fields = vec![
            ("code".to_string(), self.code.name.into()),
            ("message".to_string(), self.message.as_str().into()),
            ("retry".to_string(), self.code.retry.into()),
        ];
        if !self.details.is_empty() {
            fields.push(("details".into(), Value::Obj(self.details.clone())));
        }
        Value::Obj(fields)
    }
}

impl From<sqlite::Error> for Fault {
    fn from(error: sqlite::Error) -> Self {
        if error.newer { Fault::new(LEDGER_NEWER) } else { Fault::internal(error) }
    }
}

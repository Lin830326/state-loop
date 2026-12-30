//! Domain data structures for changes, runs, lessons, and reusable transforms.

use std::collections::BTreeSet;

use crate::json::{fields_of, object, Value};
use crate::sha256::{hex, sha256};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum State {
    Draft,
    Pending,
    Approved,
    Executing,
    Uncertain,
    Done,
    Undone,
    Rejected,
    Failed,
    Voided,
    Stale,
}

use State::*;

impl State {
    pub const LABELS: [(&'static str, State); 11] = [
        ("draft", Draft), ("pending", Pending), ("approved", Approved), ("executing", Executing),
        ("uncertain", Uncertain), ("done", Done), ("undone", Undone), ("rejected", Rejected),
        ("failed", Failed), ("voided", Voided), ("stale", Stale),
    ];

    pub fn label(self) -> &'static str {
        Self::LABELS.iter().find(|(_, state)| *state == self).expect("every state has a label").0
    }

    /// Terminal states (except `Done -> Undone` and late receipts `Voided -> Done`).
    pub fn is_final(self) -> bool {
        matches!(self, Done | Undone | Rejected | Failed | Voided)
    }

    /// Allowed state transitions; anything outside this table is a bug and rejected before persisting.
    pub fn can_become(self, next: State) -> bool {
        match self {
            Draft => matches!(next, Pending | Approved | Failed | Stale | Voided),
            Pending => matches!(next, Approved | Draft | Rejected | Voided),
            Approved => matches!(next, Draft | Executing | Done | Stale | Voided),
            Executing => matches!(next, Done | Approved | Draft | Uncertain | Voided),
            Uncertain => matches!(next, Done | Approved | Draft | Voided),
            Stale => matches!(next, Draft | Voided | Done),
            Voided => next == Done,
            Done => next == Undone,
            Undone | Rejected | Failed => false,
        }
    }
}

#[derive(Clone, Debug)]
pub enum After {
    Inline(Value),
    Reference { location: String, sha256: String },
}

impl After {
    pub fn inline(&self) -> Option<&Value> {
        match self {
            After::Inline(content) => Some(content),
            After::Reference { .. } => None,
        }
    }

    pub fn to_value(&self) -> Value {
        match self {
            After::Inline(content) => object([("inline", content.clone())]),
            After::Reference { location, sha256 } => {
                object([("ref", location.as_str().into()), ("sha256", sha256.as_str().into())])
            }
        }
    }

    pub fn from_value(mut value: Value) -> Option<After> {
        if let Some(content) = value.get_mut("inline") {
            return Some(After::Inline(std::mem::replace(content, Value::Null)));
        }
        let text = |name| value.get(name).and_then(Value::as_str).map(str::to_string);
        Some(After::Reference { location: text("ref")?, sha256: text("sha256")? })
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Verdict {
    Pending,
    Passed,
    Failed,
}

impl Verdict {
    pub const LABELS: [(&'static str, Verdict); 3] =
        [("pending", Verdict::Pending), ("passed", Verdict::Passed), ("failed", Verdict::Failed)];

    pub fn label(self) -> &'static str {
        Self::LABELS.iter().find(|(_, verdict)| *verdict == self).expect("every verdict has a label").0
    }
}

/// A check result; `name` includes its prefix, e.g. `rule:max-amount` or `host:supplier-limit`.
#[derive(Clone, Debug)]
pub struct Check {
    pub name: String,
    pub verdict: Verdict,
    pub issues: Vec<Value>,
}

pub fn issues_of(checks: &[Check]) -> Vec<Value> {
    checks.iter().flat_map(|check| check.issues.clone()).collect()
}

#[derive(Clone, Debug)]
pub struct Approved {
    pub by: String,
    pub at: i64,
    pub stage: Option<String>,
}

/// Records check failures on a change so a lesson can be synthesized once it is fixed.
#[derive(Clone, Debug)]
pub struct Failure {
    /// Sorted, deduplicated check names that failed.
    pub checks: Vec<String>,
    /// Revision count at the first failure.
    pub since: i64,
    /// Content at the most recent failure.
    pub after: After,
    /// Event sequence at the most recent failure (orders across changes even when timestamps tie).
    pub seq: i64,
}

#[derive(Clone, Debug)]
pub struct Change {
    /// Internal creation order (0 before insert).
    pub row: i64,
    pub id: String,
    pub tenant: String,
    /// Verbatim policy `entity` pattern from config.
    pub policy: String,
    pub entity: String,
    pub key: String,
    pub state: State,
    pub digest: String,
    pub base_version: String,
    pub after: After,
    pub summary: String,
    pub requester: String,
    pub revisions: i64,
    pub checks: Vec<Check>,
    /// True when returned by an approver or refused by an external system; requires revision before re-checking.
    pub returned: bool,
    pub approvals: Vec<Approved>,
    pub approvals_required: i64,
    /// Original change was approved by someone else, so this undo requires at least one non-requester approver.
    pub needs_other_approver: bool,
    pub expires_at: Option<i64>,
    pub fence: Option<i64>,
    pub lease_until: Option<i64>,
    pub receipt: Option<String>,
    pub new_version: Option<String>,
    /// Target change being undone (for multi-version restores, the first change after the restored version).
    pub undo_of: Option<String>,
    pub imported: bool,
    pub superseded_by: Option<String>,
    pub cancel_requested: bool,
    pub run: Option<String>,
    pub created_at: i64,
    /// Fingerprints of first and latest submissions for idempotent `key` checks (`None` for `change.undo`).
    pub first_submission: Option<String>,
    pub last_submission: Option<String>,
    pub recipe: Option<Recipe>,
    pub reuse: Option<String>,
    /// Content at `base_version` (captured by the engine or supplied by a host checker).
    pub before: Option<Value>,
    pub editor: Option<String>,
    /// Earlier editors reconstructed from audit events, not stored in a separate column.
    pub earlier_editors: Vec<String>,
    pub summary_by: Option<String>,
    /// Parameters passed to `code` or `reuse`, kept for sample replay.
    pub params: Option<Value>,
    pub failure: Option<Failure>,
    /// Reuses that hit an edge case and were repaired by this change's `code`, pending replacement evaluation.
    pub repairs: Vec<String>,
    pub formed_reuse: Option<String>,
    /// Policy terms fingerprint used for checking and approval; see `Settings::terms`.
    pub terms: String,
}

impl Change {
    pub fn draft(tenant: &str, policy: &str, entity: &str, requester: &str, after: After) -> Change {
        Change {
            row: 0,
            id: String::new(),
            tenant: tenant.into(),
            policy: policy.into(),
            entity: entity.into(),
            key: String::new(),
            state: Draft,
            digest: String::new(),
            base_version: String::new(),
            after,
            summary: String::new(),
            requester: requester.into(),
            revisions: 0,
            checks: Vec::new(),
            returned: false,
            approvals: Vec::new(),
            approvals_required: 0,
            needs_other_approver: false,
            expires_at: None,
            fence: None,
            lease_until: None,
            receipt: None,
            new_version: None,
            undo_of: None,
            imported: false,
            superseded_by: None,
            cancel_requested: false,
            run: None,
            created_at: 0,
            first_submission: None,
            last_submission: None,
            recipe: None,
            reuse: None,
            before: None,
            editor: None,
            earlier_editors: Vec::new(),
            summary_by: None,
            params: None,
            failure: None,
            repairs: Vec::new(),
            formed_reuse: None,
            terms: String::new(),
        }
    }

    pub fn compute_digest(&self) -> String {
        let mut fields = vec![
            ("tenant", self.tenant.as_str()),
            ("policy", &self.policy),
            ("entity", &self.entity),
            ("baseVersion", &self.base_version),
            ("summary", &self.summary),
        ];
        fields.extend(self.undo_of.as_deref().map(|original| ("undoOf", original)));
        let mut fields: Vec<_> = fields.into_iter().map(|(name, text)| (name.into(), text.into())).collect();
        fields.push(("after".to_string(), self.after.to_value()));
        format!("sha256:{}", hex(&sha256(Value::Obj(fields).canonical().as_bytes())))
    }

    pub fn has(&self, verdict: Verdict) -> bool {
        self.checks.iter().any(|check| check.verdict == verdict)
    }

    /// True if `person` authored the proposal or any revision.
    pub fn is_author(&self, person: &str) -> bool {
        self.wrote_last(person) || self.earlier_editors.iter().any(|editor| editor == person)
    }

    fn wrote_last(&self, person: &str) -> bool {
        self.requester == person || self.editor.as_deref() == Some(person)
    }

    /// True if content may contain agent-authored text (via requester, editor, undo, or reuse).
    pub fn has_agent_text(&self) -> bool {
        let mut authors = [&self.requester].into_iter().chain(&self.editor).chain(&self.earlier_editors);
        self.undo_of.is_some() || self.reuse.is_some() || authors.any(|author| author.starts_with("agent:"))
    }

    /// Used by undo to decide whether another approver is required; earlier editors still count as "other" so the bar never lowers.
    pub fn approved_by_other(&self) -> bool {
        self.approvals.iter().any(|approval| !self.wrote_last(&approval.by))
    }

    pub fn waits_for_revision(&self) -> bool {
        self.state == Draft && (self.returned || self.has(Verdict::Failed))
    }

    pub fn note_failure(&mut self, seq: i64) {
        let failed = self.checks.iter().filter(|check| check.verdict == Verdict::Failed);
        let mut checks: BTreeSet<String> = failed.map(|check| check.name.clone()).collect();
        if checks.is_empty() {
            return;
        }
        let since = self.failure.as_ref().map_or(self.revisions, |failure| failure.since);
        checks.extend(self.failure.take().into_iter().flat_map(|failure| failure.checks));
        self.failure = Some(Failure { checks: checks.into_iter().collect(), since, after: self.after.clone(), seq });
    }

    /// Computes effective state transition when a lease or approval deadline has elapsed.
    pub fn lapsed(&self, now: i64) -> Option<(State, &'static str)> {
        let over = |limit: Option<i64>| limit.is_some_and(|limit| now > limit);
        match self.state {
            Executing if over(self.lease_until) => Some((Uncertain, "lease_expired")),
            Pending | Approved if over(self.expires_at) => Some((Voided, "expired")),
            _ => None,
        }
    }

    pub fn waiting_for(&self) -> Value {
        let kind = |kind: &str| object([("kind", kind.into())]);
        let list: Vec<Value> = match self.state {
            Draft => {
                let pending = self.checks.iter().filter(|check| check.verdict == Verdict::Pending);
                let mut list: Vec<Value> = pending
                    .map(|check| {
                        let name = check.name.strip_prefix("host:").unwrap_or(&check.name);
                        object([("kind", "check".into()), ("name", name.into())])
                    })
                    .collect();
                if self.waits_for_revision() {
                    list.push(kind("revise"));
                }
                list
            }
            Pending => {
                let remaining = self.approvals_required - self.approvals.len() as i64;
                vec![object([("kind", "approval".into()), ("remaining", remaining.into())])]
            }
            Approved => vec![kind("execute")],
            Executing => vec![kind("result")],
            Uncertain => vec![kind("reconcile")],
            Stale => vec![kind("refresh")],
            Done | Undone | Rejected | Failed | Voided => vec![],
        };
        Value::Arr(list)
    }

    pub fn to_value(&self) -> Value {
        let text = |text: &str| Value::from(text);
        let checks = self.checks.iter().map(|check| (check.name.clone(), check.verdict.label().into())).collect();
        object([
            ("change", text(&self.id)),
            ("policy", text(&self.policy)),
            ("entity", text(&self.entity)),
            ("key", text(&self.key)),
            ("state", text(self.state.label())),
            ("digest", text(&self.digest)),
            ("baseVersion", text(&self.base_version)),
            ("before", self.before_value()),
            ("after", self.after.to_value()),
            ("summary", text(&self.summary)),
            ("requester", text(&self.requester)),
            ("revisions", self.revisions.into()),
            ("checks", Value::Obj(checks)),
            ("issues", Value::Arr(issues_of(&self.checks))),
            ("approvals", approvals_value(&self.approvals)),
            ("approvalsRequired", self.approvals_required.into()),
            // Populated by `Call::visible_change` using active policy config.
            ("approvalStages", Value::Null),
            ("expiresAt", self.expires_at.into()),
            ("fence", self.fence.into()),
            ("leaseUntil", self.lease_until.into()),
            ("receipt", self.receipt.clone().into()),
            ("newVersion", self.new_version.clone().into()),
            ("undoOf", self.undo_of.clone().into()),
            ("restoresVersion", Value::Null),
            ("imported", self.imported.into()),
            ("supersededBy", self.superseded_by.clone().into()),
            ("formedReuse", self.formed_reuse.clone().into()),
            ("cancelRequested", self.cancel_requested.into()),
            ("run", self.run.clone().into()),
            ("createdAt", self.created_at.into()),
        ])
    }

    /// Wraps `before` with its version so an existing `null` state is distinguishable from unknown `before`.
    fn before_value(&self) -> Value {
        let known = |content: &Value| object([("version", self.base_version.as_str().into()), ("content", content.clone())]);
        self.before.as_ref().map_or(Value::Null, known)
    }
}

pub fn approvals_value(approvals: &[Approved]) -> Value {
    let one = |approval: &Approved| {
        let mut fields = fields_of([("by", approval.by.as_str().into()), ("at", approval.at.into())]);
        fields.extend(approval.stage.as_deref().map(|stage| ("stage".to_string(), stage.into())));
        Value::Obj(fields)
    };
    Value::Arr(approvals.iter().map(one).collect())
}

/// Reusable transform signature: identical code and parameter keys.
#[derive(Clone, Debug)]
pub struct Recipe {
    pub code: String,
    pub param_keys: Vec<String>,
}

impl Recipe {
    pub fn new(code: &str, params: &Value) -> Recipe {
        Recipe { code: trim(code).to_string(), param_keys: param_keys(params) }
    }

    pub fn fingerprint(&self) -> String {
        Value::Arr(vec![self.code.as_str().into(), self.param_keys.clone().into()]).fingerprint()
    }
}

pub fn param_keys(params: &Value) -> Vec<String> {
    let mut keys: Vec<String> = match params {
        Value::Obj(fields) => fields.iter().map(|(name, _)| name.clone()).collect(),
        _ => Vec::new(),
    };
    keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    keys
}

/// Trims leading/trailing whitespace matching JavaScript `String.prototype.trim` (including BOM).
pub fn trim(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}

/// Historical raw-content sample used to verify reuse replacements.
pub struct Sample {
    pub change: String,
    pub entity: String,
    pub state: Value,
    /// `None` when oversized params were not stored; such samples cannot be replayed.
    pub params: Option<Value>,
    pub result: Value,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LessonKind {
    SelfHeal,
    Note,
}

impl LessonKind {
    pub const LABELS: [(&'static str, LessonKind); 2] =
        [("self_heal", LessonKind::SelfHeal), ("note", LessonKind::Note)];

    pub fn label(self) -> &'static str {
        Self::LABELS.iter().find(|(_, kind)| *kind == self).expect("every lesson kind has a label").0
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LessonStatus {
    Proposed,
    Active,
    Archived,
}

impl LessonStatus {
    pub const LABELS: [(&'static str, LessonStatus); 3] =
        [("proposed", LessonStatus::Proposed), ("active", LessonStatus::Active), ("archived", LessonStatus::Archived)];

    pub fn label(self) -> &'static str {
        Self::LABELS.iter().find(|(_, status)| *status == self).expect("every lesson status has a label").0
    }
}

#[derive(Clone, Debug)]
pub struct Lesson {
    pub id: String,
    pub policy: String,
    pub entity: String,
    pub kind: LessonKind,
    pub checks: Vec<String>,
    pub paths: Vec<String>,
    pub text: String,
    pub hits: i64,
    pub status: LessonStatus,
    pub author: String,
    /// Untrusted literals quoted when the lesson was recorded; masked when shown to agents.
    pub quotes: Vec<String>,
}

impl Lesson {
    pub fn to_value(&self) -> Value {
        object([
            ("lesson", self.id.as_str().into()),
            ("policy", self.policy.as_str().into()),
            ("kind", self.kind.label().into()),
            ("checks", self.checks.clone().into()),
            ("paths", self.paths.clone().into()),
            ("text", self.text.as_str().into()),
            ("hits", self.hits.into()),
            ("status", self.status.label().into()),
            ("author", self.author.as_str().into()),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RunState {
    Active,
    Waiting,
    Cancelled,
    Done,
}

impl RunState {
    pub const LABELS: [(&'static str, RunState); 4] = [
        ("active", RunState::Active),
        ("waiting", RunState::Waiting),
        ("cancelled", RunState::Cancelled),
        ("done", RunState::Done),
    ];

    pub fn label(self) -> &'static str {
        Self::LABELS.iter().find(|(_, state)| *state == self).expect("every run state has a label").0
    }
}

#[derive(Clone, Debug)]
pub struct Run {
    pub id: String,
    pub state: RunState,
    pub owner: String,
    pub budget: Option<i64>,
    pub spent: i64,
    /// Question entries with fields: `question`, `text`, `choices`, `answer`, `answeredBy`.
    pub questions: Vec<Value>,
}

impl Run {
    pub fn to_value(&self) -> Value {
        object([
            ("run", self.id.as_str().into()),
            ("state", self.state.label().into()),
            ("owner", self.owner.as_str().into()),
            ("budget", self.budget.into()),
            ("spent", self.spent.into()),
            ("questions", self.questions.clone().into()),
        ])
    }
}

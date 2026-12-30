//! Host check reporting (`change.report`), human decisions (`change.decide`), and review snapshots.

use super::lifecycle::issue;
use super::{fail, Call, Result};
use crate::config::Settings;
use crate::error::{self, Fault};
use crate::fields::invalid;
use crate::json::{fields_of, Value};
use crate::model::{Approved, Change, State, Verdict};
use crate::policy;
use crate::present::by_name;
use crate::protocol::{Before, Decide, Decision, Report};
use crate::stages::current;

/// Consistent snapshot presented to an approver before deciding.
pub struct Review {
    pub change: Value,
    /// Current version for engine-managed entities; `None` for external entities.
    pub version: Option<String>,
    pub before: Option<Value>,
    /// Original change payload when reviewing an external compensating undo.
    pub undone: Option<Undone>,
    pub digest: String,
    pub in_chat: bool,
}

pub struct Undone {
    pub before: Option<Value>,
    pub after: Value,
}

impl Call<'_> {
    pub fn review(&self, id: &str) -> Result<Review> {
        if let Some(rules) = self.rules_with(id)? {
            let mut review = rules.review(id)?;
            review.before = review.before.as_ref().map(by_name);
            if let Some(content) = review.change.get_mut("after").and_then(|after| after.get_mut("inline")) {
                *content = by_name(content);
            }
            return Ok(review);
        }
        let change = self.peek(id)?;
        let policy = self.current_policy(&change);
        let current = self.read_state(&change.entity)?;
        let version = current.get("version").and_then(Value::as_str).map(str::to_string);
        let reported = |change: &Change| change.before.clone().map(|content| self.visible(&change.entity, content));
        let undone = match &change.undo_of {
            Some(original) if version.is_none() => {
                let original = self.peek(original)?;
                let after = self.visible_change(&original)?.get("after").cloned().unwrap_or(Value::Null);
                Some(Undone { before: reported(&original), after })
            }
            _ => None,
        };
        Ok(Review {
            before: if version.is_some() { current.get("content").cloned() } else { reported(&change) },
            version,
            undone,
            in_chat: policy.is_some_and(|policy| policy.approval_of(change.undo_of.is_some()).in_chat),
            change: self.visible_change(&change)?,
            digest: change.digest,
        })
    }

    /// Returns why `self.actor` cannot approve right now (ignoring policy drift, which is handled on decide).
    pub(super) fn refusal(&self, change: &Change) -> Option<Fault> {
        let settings = self.current_policy(change)?;
        let refused = policy::may_approve_ignoring_policy(self.actor, change, settings).err()?;
        [error::SELF_APPROVAL, error::ALREADY_DECIDED, error::NOT_APPROVER].contains(&refused.code).then_some(refused)
    }

    pub(super) fn waiting_for_me(&self, change: &Change) -> bool {
        change.state == State::Pending && self.current_policy(change).is_some() && self.refusal(change).is_none()
    }

    pub fn refusal_of(&self, id: &str) -> Result<Option<Fault>> {
        if let Some(rules) = self.rules_with(id)? {
            return rules.refusal_of(id);
        }
        Ok(self.refusal(&self.peek(id)?))
    }

    pub(super) fn report(&self, input: &Report) -> Result<Value> {
        let mut change = self.open(&input.change)?.change;
        if change.state != State::Draft || change.returned {
            return fail(error::STATE);
        }
        if change.digest != input.digest {
            return fail(error::CONTENT_CHANGED);
        }
        let settings = self.settings(&change)?;
        self.keep_to_policy(&mut change, settings)?;
        let is_behind = self.note_before(&mut change, settings, input.before.as_ref())?;
        let name = format!("host:{}", input.check);
        let check = change.checks.iter_mut().find(|check| check.name == name);
        let check = check.ok_or_else(|| invalid("this change does not require that host check"))?;
        let failed = input.issues.iter().any(|issue| issue.is_error);
        check.verdict = if failed { Verdict::Failed } else { Verdict::Passed };
        check.issues =
            input.issues.iter().map(|i| issue(&name, i.is_error, &i.message, i.path.as_deref())).collect();
        let data = fields_of([
            ("check", input.check.as_str().into()),
            ("result", check.verdict.label().into()),
            ("issues", check.issues.clone().into()),
        ]);
        self.log(&change, "check_reported", data)?;
        match &input.before {
            Some(before) if is_behind => self.fall_behind(&mut change, &before.version)?,
            _ => self.settle(&mut change, settings)?,
        }
        self.save_and_show(&change)
    }

    /// Stores `before` reported by a host checker; returns `true` if its version differs from `base_version`.
    fn note_before(&self, change: &mut Change, settings: &Settings, before: Option<&Before>) -> Result<bool> {
        let Some(before) = before else { return Ok(false) };
        match policy::may_compare(change, settings, &before.version) {
            Err(fault) if fault.code == error::STALE => return Ok(true),
            other => other?,
        }
        let content = self.accept_inline(&change.entity, &before.content)?;
        self.register_references(&change.entity, &content)?;
        change.before = Some(content);
        Ok(false)
    }

    pub(super) fn decide(&self, input: &Decide) -> Result<Value> {
        let opened = self.open(&input.change)?;
        if opened.expired {
            return Err(Fault::new(error::EXPIRED).keep().into());
        }
        let mut change = opened.change;
        if change.state != State::Pending {
            return fail(error::STATE);
        }
        let settings = self.settings(&change)?;
        let approving = input.decision == Decision::Approve;
        if approving {
            self.keep_to_policy(&mut change, settings)?;
        }
        policy::may_decide(self.actor, &change, &input.digest, settings, approving)?;

        let reason = input.reason.as_deref().filter(|reason| !reason.trim().is_empty());
        let mut data = fields_of([("digest", change.digest.as_str().into())]);
        data.extend(reason.map(|reason| ("reason".to_string(), reason.into())));
        data.extend(input.via.as_deref().map(|via| ("via".to_string(), via.into())));
        if !approving && reason.is_none() {
            return fail(error::REASON_REQUIRED);
        }
        let decision = match input.decision {
            // Rule changes are edited in the config file, so `return` maps to `reject`.
            Decision::Return if self.is_on_rules() => Decision::Reject,
            decision => decision,
        };
        match decision {
            Decision::Approve => {
                let plan = settings.plan(&change);
                let given = change.approvals.len() as i64;
                let (before, stage) = current(&plan, given).ok_or_else(|| Fault::internal("no approval stage waiting"))?;
                let name = stage.label().map(str::to_string);
                data.push(("remaining".into(), (change.approvals_required - given - 1).into()));
                data.extend(name.as_deref().map(|name| ("stage".to_string(), name.into())));
                data.extend(stage.role_of(self.actor).map(|role| ("role".to_string(), role.into())));
                change.approvals.push(Approved { by: self.actor.name.clone(), at: self.now, stage: name });
                self.log(&change, "approval", data)?;
                if given + 1 >= change.approvals_required {
                    self.step(&mut change, State::Approved, "approved", Vec::new())?;
                    self.write_if_engine(&mut change, settings)?;
                } else if given + 1 == before + stage.count {
                    // Emit a fresh event so approvers in the next stage receive notifications.
                    self.log(&change, "awaiting_approval", Self::still_needed(&change, &plan))?;
                }
            }
            Decision::Reject => {
                self.step(&mut change, State::Rejected, "rejected", data)?;
                self.retire_reuse_of(&change)?;
            }
            Decision::Return => {
                change.checks.clear();
                change.approvals.clear();
                change.returned = true;
                change.expires_at = None;
                self.step(&mut change, State::Draft, "returned", data)?;
            }
        }
        self.save_and_show(&change)
    }
}

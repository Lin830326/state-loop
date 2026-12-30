//! External worker execution lifecycle: claim lease, renew, finish, reconcile, and manual close.

use super::lifecycle::issue;
use super::{fail, Call, Result, Stop};
use crate::error::{self, Fault};
use crate::json::{fields_of, Object, Value};
use crate::model::{Change, Check, State, Verdict};
use crate::policy;
use crate::protocol::{Finish, Outcome, Reconcile};

/// Synthetic check name recording external system refusal so requesters revise via `issues`.
const EXECUTE: &str = "execute";

fn filled(text: &Option<String>) -> Option<String> {
    text.clone().filter(|text| !text.trim().is_empty())
}

impl Call<'_> {
    pub(super) fn begin(&self, id: &str, current_version: &str, lease_ms: i64) -> Result<Value> {
        let opened = self.open(id)?;
        if opened.expired {
            return Err(Fault::new(error::EXPIRED).keep().into());
        }
        let mut change = opened.change;
        if change.state != State::Approved {
            return fail(error::STATE);
        }
        let settings = self.settings(&change)?;
        self.keep_to_policy(&mut change, settings)?;
        if settings.engine {
            return fail(error::STATE);
        }
        if let Some(original) = &change.undo_of {
            // Guard against double-compensation if a late undo already marked the original as undone.
            if self.peek(original)?.state != State::Done {
                return Err(Fault::because(error::STATE, "original change has already been undone").into());
            }
        }
        let busy = self.store.is_busy(self.tenant(), &change.entity, &change.id)?;
        if let Err(fault) = policy::may_dispatch(&change, settings, current_version, busy) {
            if fault.code != error::STALE {
                return Err(fault.into());
            }
            self.fall_behind(&mut change, current_version)?;
            self.store.update(&change)?;
            return Err(fault.detail("currentVersion", current_version).keep().into());
        }
        let fence = self.store.last_fence(self.tenant(), &change.entity)? + 1;
        self.store.put_fence(&change, fence)?;
        let until = self.now + lease_ms;
        change.fence = Some(fence);
        change.lease_until = Some(until);
        let data = fields_of([("fence", fence.into()), ("leaseUntil", until.into())]);
        self.step(&mut change, State::Executing, "begun", data)?;
        self.save_and_show(&change)
    }

    pub(super) fn renew(&self, id: &str, fence: i64, lease_ms: i64) -> Result<Value> {
        let mut change = self.open(id)?.change;
        if change.fence.is_some_and(|current| current != fence) {
            return fail(error::FENCE);
        }
        if change.state != State::Executing {
            return fail(error::STATE);
        }
        let until = self.now + lease_ms;
        change.lease_until = Some(until);
        self.log(&change, "renewed", fields_of([("fence", fence.into()), ("leaseUntil", until.into())]))?;
        self.save_and_show(&change)
    }

    pub(super) fn finish(&self, input: &Finish) -> Result<Value> {
        let mut change = self.open(&input.change)?.change;
        let (receipt, reason) = (filled(&input.receipt), filled(&input.reason));
        let dispatched = self.store.issued_fence(&change, input.fence)?;
        let mut data = fields_of([("fence", input.fence.into())]);
        for (name, text) in [("receipt", &receipt), ("newVersion", &input.new_version), ("reason", &reason)] {
            data.extend(text.as_ref().map(|text| (name.to_string(), text.as_str().into())));
        }

        if let Err(fault) = policy::may_finish(&change, input, dispatched.as_deref()) {
            // Record late non-done reports or reports for superseded content in audit events before rejecting.
            let late = dispatched.is_some() && [error::FENCE, error::CONTENT_CHANGED].contains(&fault.code);
            let fault = if fault.code == error::CONTENT_CHANGED {
                Fault::because(fault.code, "execution applied an earlier revision, not the current content; recorded in audit log")
            } else {
                fault
            };
            return if late { self.refuse_late(&change, input.outcome, fault, data) } else { Err(fault.into()) };
        }
        match input.outcome {
            Outcome::Done => self.finish_done(change, input, &receipt.unwrap_or_default(), data),
            _ if change.state != State::Executing => {
                self.refuse_late(&change, input.outcome, Fault::new(error::STATE), data)
            }
            Outcome::NotDone => {
                self.not_done(&mut change, "not_done", data)?;
                self.save_and_show(&change)
            }
            Outcome::Refused => {
                self.refused(&mut change, "refused", &reason.unwrap_or_default(), data)?;
                self.save_and_show(&change)
            }
            Outcome::Unknown => {
                self.step(&mut change, State::Uncertain, "unknown", data)?;
                self.save_and_show(&change)
            }
        }
    }

    pub fn still_holds(&self, result: &Value) -> Result<bool> {
        let saved = |name| result.get("change").and_then(|change| change.get(name));
        let Some(change) = saved("change").and_then(Value::as_str) else { return Ok(false) };
        let change = self.peek(change)?;
        Ok(change.state == State::Executing && change.fence == saved("fence").and_then(Value::as_int))
    }

    /// Always records external completion regardless of lease expiry.
    fn finish_done(&self, mut change: Change, input: &Finish, receipt: &str, data: Object) -> Result<Value> {
        match change.state {
            State::Done | State::Undone if change.receipt.as_deref() == Some(receipt) => {
                self.log(&change, "repeated_done", data)?;
                self.show(&change)
            }
            State::Done | State::Undone => {
                self.log(&change, "duplicate_done", data)?;
                let mut result = self.show(&change)?;
                if let Value::Obj(fields) = &mut result {
                    fields.push(("duplicate".into(), true.into()));
                }
                Ok(result)
            }
            State::Executing | State::Uncertain | State::Approved | State::Stale | State::Voided => {
                let on_time = change.state == State::Executing && change.fence == Some(input.fence);
                self.record_done(&mut change, receipt, &input.new_version);
                self.complete(&mut change, if on_time { "finished" } else { "late_done" }, data)?;
                self.save_and_show(&change)
            }
            // Content was already revised or rejected; do not credit an old receipt to the new revision.
            State::Draft | State::Pending | State::Rejected | State::Failed => {
                self.refuse_late(&change, input.outcome, Fault::new(error::STATE), data)
            }
        }
    }

    fn record_done(&self, change: &mut Change, receipt: &str, new_version: &Option<String>) {
        change.receipt = Some(receipt.into());
        change.new_version = new_version.clone();
    }

    fn refuse_late(&self, change: &Change, outcome: Outcome, fault: Fault, mut data: Object) -> Result<Value> {
        data.extend(fields_of([("outcome", outcome.label().into()), ("error", fault.code.name.into())]));
        self.log(change, "late_report", data)?;
        Err(Stop::Fault(fault.keep()))
    }

    fn not_done(&self, change: &mut Change, kind: &str, data: Object) -> Result<()> {
        let next = if change.cancel_requested { State::Voided } else { State::Approved };
        self.step(change, next, kind, data)
    }

    fn refused(&self, change: &mut Change, kind: &str, reason: &str, data: Object) -> Result<()> {
        let why = issue(EXECUTE, true, reason, None);
        change.checks = vec![Check { name: EXECUTE.into(), verdict: Verdict::Failed, issues: vec![why] }];
        if change.undo_of.is_some() || change.cancel_requested {
            return self.step(change, State::Voided, kind, data);
        }
        change.approvals.clear();
        change.returned = true;
        change.expires_at = None;
        self.step(change, State::Draft, kind, data)?;
        // Always persist external refusal even if the entity moved to another policy.
        self.current_policy(change).map_or(Ok(()), |settings| self.settle(change, settings))
    }

    pub(super) fn reconcile(&self, input: &Reconcile) -> Result<Value> {
        let mut change = self.open(&input.change)?.change;
        let (source, note, receipt) = (filled(&input.source), filled(&input.note), filled(&input.receipt));
        policy::may_reconcile(&change, input.outcome, source.is_some() && note.is_some())?;

        let mut data = fields_of([("outcome", input.outcome.label().into())]);
        for (name, text) in
            [("source", &source), ("note", &note), ("receipt", &receipt), ("newVersion", &input.new_version)]
        {
            data.extend(text.as_ref().map(|text| (name.to_string(), text.as_str().into())));
        }
        match input.outcome {
            Outcome::Done => {
                let Some(receipt) = receipt else { return fail(error::RECEIPT_REQUIRED) };
                self.record_done(&mut change, &receipt, &input.new_version);
                self.complete(&mut change, "reconciled", data)?;
            }
            Outcome::NotDone => self.not_done(&mut change, "reconciled", data)?,
            Outcome::Refused => self.refused(&mut change, "reconciled", &note.unwrap_or_default(), data)?,
            Outcome::Unknown => self.log(&change, "reconciled", data)?,
        }
        self.save_and_show(&change)
    }

    pub(super) fn close(&self, id: &str, reason: Option<&str>) -> Result<Value> {
        let mut change = self.open(id)?.change;
        let reason = reason.filter(|reason| !reason.trim().is_empty());
        policy::may_close(self.actor, &change, reason.is_some())?;
        self.step(&mut change, State::Voided, "closed", fields_of([("reason", reason.into())]))?;
        self.save_and_show(&change)
    }
}

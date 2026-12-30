//! Change state transitions: loading, event logging, checking, approval, and completion.
//! Every state transition flows through `step`.

use super::{fail, Call, Result};
use crate::config::{Approval, Settings};
use crate::error::{self, Fault};
use crate::json::{fields_of, object, Object, Value};
use crate::model::{Change, Check, State, Verdict};
use crate::policy;
use crate::stages::{current, describe, Stage};

/// A change loaded from the store for mutation.
pub(super) struct Opened {
    pub change: Change,
    /// True if the approval deadline expired during this load.
    pub expired: bool,
}

impl Call<'_> {
    /// Policy governing this change. If configuration changed and a different policy now owns
    /// the entity, this change cannot proceed and can only be cancelled.
    pub(super) fn settings(&self, change: &Change) -> Result<&Settings> {
        let settings = self.current_policy(change);
        settings.ok_or_else(|| {
            Fault::because(error::NO_POLICY, "This entity is no longer governed by the change's policy; please propose again.").into()
        })
    }

    /// Returns the change's original policy if it still governs the entity.
    pub(super) fn current_policy(&self, change: &Change) -> Option<&Settings> {
        self.policy(&change.entity).filter(|settings| settings.policy == change.policy)
    }

    fn find(&self, id: &str) -> Result<Change> {
        let found = self.store.change(self.tenant(), id)?;
        found.ok_or_else(|| Fault::because(error::NOT_FOUND, "Change not found.").into())
    }

    /// Reflect elapsed expiry/lease timeout in memory without writing back.
    pub(super) fn as_seen(&self, mut change: Change) -> Change {
        if let Some((state, _)) = change.lapsed(self.now) {
            change.state = state;
        }
        change
    }

    pub(super) fn peek(&self, id: &str) -> Result<Change> {
        Ok(self.as_seen(self.find(id)?))
    }

    /// Report current state when an operation fails.
    pub fn state_of(&self, id: &str) -> Result<Option<State>> {
        if let Some(rules) = self.rules_with(id)? {
            return rules.state_of(id);
        }
        Ok(self.store.change(self.tenant(), id)?.map(|change| self.as_seen(change).state))
    }

    /// Load for mutation, persisting any elapsed timeout first.
    pub(super) fn open(&self, id: &str) -> Result<Opened> {
        let mut change = self.find(id)?;
        let lapsed = change.lapsed(self.now);
        if let Some((state, kind)) = lapsed {
            self.step(&mut change, state, kind, Object::new())?;
            self.store.update(&change)?;
        }
        Ok(Opened { change, expired: matches!(lapsed, Some((State::Voided, _))) })
    }

    pub(super) fn show(&self, change: &Change) -> Result<Value> {
        Ok(object([("change", self.visible_change(change)?), ("waitingFor", self.waiting_for(change))]))
    }

    /// Approval stages remaining for a pending change. Changes evaluated under older policy
    /// terms must be re-examined before stages can be reported.
    fn open_plan(&self, change: &Change) -> Option<Vec<&Stage>> {
        let settings = self.current_policy(change).filter(|settings| settings.terms() == change.terms)?;
        (change.state == State::Pending).then(|| settings.plan(change))
    }

    pub(super) fn waiting_for(&self, change: &Change) -> Value {
        let mut waiting = change.waiting_for();
        if let (Some(plan), Value::Arr(items)) = (self.open_plan(change), &mut waiting) {
            let stage = current(&plan, change.approvals.len() as i64).and_then(|(_, stage)| stage.label());
            if let (Some(name), Some(Value::Obj(fields))) = (stage, items.first_mut()) {
                fields.push(("stage".into(), name.into()));
            }
        }
        waiting
    }

    /// Per-stage approval requirements and progress when approvers are configured.
    pub(super) fn approval_stages(&self, change: &Change) -> Value {
        let Some(plan) = self.open_plan(change) else { return Value::Null };
        let mut given = change.approvals.len() as i64;
        describe(plan.into_iter(), |stage| {
            let done = given.min(stage.count);
            given -= done;
            ("given", done.into())
        })
    }

    /// Event payload recording remaining approvals and current stage.
    pub(super) fn still_needed(change: &Change, plan: &[&Stage]) -> Object {
        let given = change.approvals.len() as i64;
        let mut data = fields_of([("remaining", (change.approvals_required - given).into())]);
        let stage = current(plan, given).and_then(|(_, stage)| stage.label());
        data.extend(stage.map(|name| ("stage".to_string(), name.into())));
        data
    }

    pub(super) fn save_and_show(&self, change: &Change) -> Result<Value> {
        self.store.update(change)?;
        self.show(change)
    }

    pub(super) fn log(&self, change: &Change, kind: &str, data: Object) -> Result<()> {
        Ok(self.store.put_event(&change.id, self.now, kind, &self.actor.name, &Value::Obj(data))?)
    }

    /// Transition state and append an audit event. Caller is responsible for persisting `change`.
    pub(super) fn step(&self, change: &mut Change, next: State, kind: &str, mut data: Object) -> Result<()> {
        // Only state.import may jump directly from Draft to Done without approval.
        let imports = change.imported && (change.state, next) == (State::Draft, State::Done);
        if !imports && !change.state.can_become(next) {
            let problem = format!("Invalid state transition {} -> {}", change.state.label(), next.label());
            return Err(Fault::internal(problem).into());
        }
        data.extend(fields_of([("from", change.state.label().into()), ("to", next.label().into())]));
        change.state = next;
        if next != State::Executing && next != State::Uncertain {
            change.lease_until = None;
        }
        self.log(change, kind, data)
    }

    fn approval<'a>(settings: &'a Settings, change: &Change) -> &'a Approval {
        settings.approval_of(change.undo_of.is_some())
    }

    /// Checks and approvals are bound to the policy terms at submission time. If the policy
    /// changed, re-examine under the new terms, persist the updated state, and ask the caller to re-read.
    pub(super) fn keep_to_policy(&self, change: &mut Change, settings: &Settings) -> Result<()> {
        if change.terms == settings.terms() {
            return Ok(());
        }
        if let Some(original) = &change.undo_of {
            // If undo was disabled, its approval config is gone too; re-examining would wrongly auto-approve.
            if !policy::can_undo(settings, &self.find(original)?) {
                let why = "Policy changed; this entity can no longer be undone this way.";
                self.step(change, State::Voided, "policy_changed", fields_of([("reason", why.into())]))?;
                self.store.update(change)?;
                let fault = Fault::because(error::STATE, format!("{why} The undo change has been voided."));
                return Err(fault.detail("reason", "policy_changed").keep().into());
            }
        }
        if change.state == State::Draft {
            self.log(change, "policy_changed", Object::new())?;
        } else {
            self.step(change, State::Draft, "policy_changed", Object::new())?;
        }
        let (version, _) = self.store.state(self.tenant(), &change.entity)?;
        if settings.engine && version.to_string() != change.base_version {
            self.become_stale(change, version)?;
        } else {
            self.examine(change, settings)?;
        }
        self.store.update(change)?;
        let fault = Fault::because(
            error::STATE,
            "Policy changed; this change has been re-examined under the new policy. Please re-read it.",
        );
        Err(fault.detail("reason", "policy_changed").keep().into())
    }

    /// Recompute digest, required approvals, and checks for new content, then advance state.
    pub(super) fn examine(&self, change: &mut Change, settings: &Settings) -> Result<()> {
        change.digest = change.compute_digest();
        change.terms = settings.terms().into();
        change.returned = false;
        change.before = None;
        change.approvals.clear();
        change.expires_at = None;
        if self.is_on_rules() {
            self.examine_rules(change, settings)?;
            return self.settle(change, settings);
        }
        if let Some(content) = change.after.inline() {
            self.register_references(&change.entity, content)?;
        }
        policy::has_approvers(change, settings)?;
        change.approvals_required = settings.plan(change).iter().map(|stage| stage.count).sum();
        let content = change.after.inline();
        let mut checks = Vec::new();
        if change.undo_of.is_none() {
            // baseVersion was already verified to match the current version before reaching here.
            let (_, current) = if settings.engine { self.store.state(self.tenant(), &change.entity)? } else { (0, Value::Null) };
            checks = check_rules(settings, Some(&current), content);
        }
        checks.extend(settings.host_checks.iter().map(|name| Check {
            name: format!("host:{name}"),
            verdict: Verdict::Pending,
            issues: Vec::new(),
        }));
        change.checks = checks;
        self.settle(change, settings)
    }

    /// After check results update: fail, keep waiting, or proceed toward approval and write.
    pub(super) fn settle(&self, change: &mut Change, settings: &Settings) -> Result<()> {
        if change.has(Verdict::Failed) {
            change.note_failure(self.store.last_event()?);
            if change.revisions >= settings.max_revisions {
                self.step(change, State::Failed, "failed", Object::new())?;
                self.retire_reuse_of(change)?;
            }
            return Ok(());
        }
        if !policy::checks_passed(change) {
            return Ok(());
        }
        if settings.engine {
            let (version, _) = self.store.state(self.tenant(), &change.entity)?;
            if version.to_string() != change.base_version {
                return self.become_stale(change, version);
            }
        }
        if change.approvals_required > 0 {
            change.expires_at = Some(self.now + Self::approval(settings, change).ttl_ms);
            let data = Self::still_needed(change, &settings.plan(change));
            return self.step(change, State::Pending, "awaiting_approval", data);
        }
        self.step(change, State::Approved, "approved", Object::new())?;
        self.write_if_engine(change, settings)
    }

    /// Base version is outdated. Undo and rule changes cannot be revised, so void them directly.
    pub(super) fn fall_behind(&self, change: &mut Change, current_version: &str) -> Result<()> {
        let next = if change.undo_of.is_some() || self.is_on_rules() { State::Voided } else { State::Stale };
        self.step(change, next, "stale", fields_of([("currentVersion", current_version.into())]))
    }

    fn become_stale(&self, change: &mut Change, version: i64) -> Result<()> {
        self.fall_behind(change, &version.to_string())
    }

    /// Engine-managed data is written immediately upon approval in the same transaction.
    pub(super) fn write_if_engine(&self, change: &mut Change, settings: &Settings) -> Result<()> {
        if !settings.engine {
            return Ok(());
        }
        let (version, before) = self.store.state(self.tenant(), &change.entity)?;
        let busy = self.store.is_busy(self.tenant(), &change.entity, &change.id)?;
        match policy::may_dispatch(change, settings, &version.to_string(), busy) {
            Err(fault) if fault.code == error::STALE => return self.become_stale(change, version),
            other => other?,
        }
        if self.is_on_rules() {
            self.may_write_rules(change, version)?;
        }
        self.write(change, version, before, "written")
    }

    /// Write the next version and mark the change done.
    pub(super) fn write(&self, change: &mut Change, version: i64, before: Value, kind: &str) -> Result<()> {
        let content = change.after.inline().ok_or_else(|| Fault::internal("Engine cannot write ref-only content."))?;
        self.store.put_state(self.tenant(), &change.entity, version + 1, content)?;
        change.before = Some(before);
        change.new_version = Some((version + 1).to_string());
        self.complete(change, kind, fields_of([("newVersion", (version + 1).to_string().into())]))
    }

    /// Mark done and run in-transaction side effects: supersede older drafts by the same requester,
    /// mark undone changes, record self-healing lessons, and accumulate reusable recipes.
    pub(super) fn complete(&self, change: &mut Change, kind: &str, data: Object) -> Result<()> {
        self.step(change, State::Done, kind, data)?;
        let replaced = self.supersede_drafts(change)?;
        self.keep_replaceable(change)?;
        self.store.update(change)?;
        if let Some(original) = &change.undo_of {
            self.withdraw(change, original)?;
        }
        self.learn_lesson(change, &replaced)?;
        if change.repairs.is_empty() {
            change.formed_reuse = self.learn_from(change)?;
        } else {
            // Re-running samples is slow and runs outside the transaction; do not accumulate yet.
            self.repaired.set(Some(change.id.clone()));
        }
        Ok(())
    }

    /// After an undo completes, mark the reverted change(s) as undone: all versions after the
    /// restored version for engine-managed data, or just the original change for external systems.
    fn withdraw(&self, undo: &Change, original: &str) -> Result<()> {
        let first = self.find(original)?;
        let mut withdrawn = vec![first.id];
        if undo.receipt.is_none() {
            let restored = first.base_version.parse().map_err(|_| Fault::internal("Engine-written version is not numeric."))?;
            withdrawn = self.store.written_after(self.tenant(), &undo.entity, restored)?;
            withdrawn.retain(|id| *id != undo.id);
        }
        // When multiple changes are rolled back together, we cannot attribute fault to a single reuse.
        let is_only = withdrawn.len() == 1;
        for id in withdrawn {
            let mut change = self.open(&id)?.change;
            if change.state != State::Done {
                continue;
            }
            self.step(&mut change, State::Undone, "undone", fields_of([("by", undo.id.as_str().into())]))?;
            self.store.update(&change)?;
            if is_only {
                self.retire_reuse_of(&change)?;
            }
        }
        Ok(())
    }

    /// Void older drafts by the same requester once a newer proposal completes, returning them.
    fn supersede_drafts(&self, change: &mut Change) -> Result<Vec<Change>> {
        let mut replaced = self.store.older_drafts(change)?;
        replaced.retain(|older| policy::supersedes(change, older));
        for older in &mut replaced {
            older.superseded_by = Some(change.id.clone());
            self.step(older, State::Voided, "superseded", fields_of([("by", change.id.as_str().into())]))?;
            self.store.update(older)?;
            if older.failure.is_some() {
                let limited = older.reuse.iter().chain(&older.repairs).cloned();
                change.repairs.extend(limited);
            }
        }
        change.repairs.sort();
        change.repairs.dedup();
        Ok(replaced)
    }

    /// Verify that an engine-managed entity is at `base` and not currently executing before creating or revising.
    pub(super) fn check_engine_base(&self, settings: &Settings, entity: &str, base: &str, except: &str) -> Result<()> {
        if !settings.engine {
            return Ok(());
        }
        let (version, _) = self.store.state(self.tenant(), entity)?;
        if version.to_string() != base {
            let message = format!("Entity is currently at version {version}.");
            return Err(Fault::because(error::STALE, message).detail("currentVersion", version.to_string()).into());
        }
        if self.store.is_busy(self.tenant(), entity, except)? {
            return fail(error::ENTITY_BUSY);
        }
        Ok(())
    }
}

/// Evaluate policy rules against `content`. Skips delta rules when `current` is `None`.
pub(super) fn check_rules(settings: &Settings, current: Option<&Value>, content: Option<&Value>) -> Vec<Check> {
    let rules = settings.rules.iter().filter(|rule| current.is_some() || !rule.compares_versions());
    rules
        .map(|rule| {
            let name = format!("rule:{}", rule.name);
            let problems = rule.problems(current.unwrap_or(&Value::Null), content);
            let verdict = if problems.is_empty() { Verdict::Passed } else { Verdict::Failed };
            let issues = problems.iter().map(|(path, message)| issue(&name, true, message, Some(path))).collect();
            Check { name, verdict, issues }
        })
        .collect()
}

pub(super) fn issue(check: &str, is_error: bool, message: &str, path: Option<&str>) -> Value {
    let severity = if is_error { "error" } else { "warning" };
    let mut fields =
        fields_of([("check", check.into()), ("severity", severity.into()), ("message", message.into())]);
    fields.extend(path.map(|path| ("path".to_string(), path.into())));
    Value::Obj(fields)
}

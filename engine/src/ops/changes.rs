//! Propose, revise, cancel, undo, restore, and read changes.

use super::untrusted::check_name;
use super::{fail, Call, Program, Result, Stop};
use crate::config::{Settings, UndoMode, MAX_SAFE};
use crate::error::{self, Fault};
use crate::fields::invalid;
use crate::json::{fields_of, object, Object, Value};
use crate::model::{param_keys, After, Change, Recipe, RunState, State};
use crate::policy::{self, RestoreFacts, UndoFacts};
use crate::protocol::{Content, Kind, Page, Propose, Restore, Revise, Undo, CONTENT_DEPTH, INLINE_BYTES};
use crate::store::{Event, new_id};

/// Prepared content ready to be stored in a change, along with its provenance.
struct Prepared {
    after: After,
    recipe: Option<Recipe>,
    reuse: Option<String>,
    params: Option<Value>,
}

impl Call<'_> {
    pub(super) fn propose(&self, input: &Propose) -> Result<Value> {
        let settings = self.policy_for(&input.entity)?;
        let content = self.accept(settings, &input.entity, &input.content)?;
        let run = input.run.as_deref().map(|run| self.find_run(run)).transpose()?;

        let submission = submission(&input.entity, &input.base_version, &input.summary, &content);
        if let Some(existing) = self.same_submission(settings, &input.entity, &input.key, &submission)? {
            return Ok(existing);
        }
        if run.is_some_and(|run| run.state != RunState::Active) {
            return Err(Fault::because(error::STATE, "Run is not active.").into());
        }
        self.check_engine_base(settings, &input.entity, &input.base_version, "")?;

        let prepared = self.prepare(settings, &input.entity, content)?;
        let mut change = self.blank(settings, &input.entity, &input.key, &input.base_version, prepared.after)?;
        change.summary = input.summary.clone();
        change.run = input.run.clone();
        change.first_submission = Some(submission.clone());
        change.last_submission = Some(submission);
        change.recipe = prepared.recipe;
        change.reuse = prepared.reuse;
        change.params = prepared.params;
        self.create(change, settings, Object::new())
    }

    pub(super) fn policy_for(&self, entity: &str) -> Result<&Settings> {
        self.config.policy(entity).ok_or_else(|| Fault::new(error::NO_POLICY).into())
    }

    /// Idempotency check: if `key` was already used with the same content, return that change;
    /// otherwise reject it.
    pub(super) fn same_submission(
        &self,
        settings: &Settings,
        entity: &str,
        key: &str,
        submission: &str,
    ) -> Result<Option<Value>> {
        let Some(existing) = self.store.change_by_key(self.tenant(), &settings.policy, entity, key)? else {
            return Ok(None);
        };
        let known = [&existing.first_submission, &existing.last_submission];
        if !known.iter().any(|known| known.as_deref() == Some(submission)) {
            return Err(Fault::because(error::KEY_REUSED, "This key is already used by a change with different content.").into());
        }
        self.show(&self.as_seen(existing)).map(Some)
    }

    pub(super) fn revise(&self, input: &Revise) -> Result<Value> {
        let mut change = self.open(&input.change)?.change;
        policy::may_touch(self.actor, "revise", &change)?;
        if let Some(newer) = &change.superseded_by {
            let fault = Fault::because(error::STATE, "This draft has been superseded by a newer change.");
            return Err(fault.detail("supersededBy", newer.as_str()).into());
        }
        if change.undo_of.is_some() {
            return Err(Fault::because(error::STATE, "Undo changes cannot be revised.").into());
        }
        if !matches!(change.state, State::Draft | State::Stale) {
            return fail(error::STATE);
        }
        let settings = self.settings(&change)?;
        if change.revisions >= settings.max_revisions {
            return Err(Fault::because(error::LIMIT, "Revision limit reached.").into());
        }
        let content = self.accept(settings, &change.entity, &input.content)?;
        self.check_engine_base(settings, &change.entity, &input.base_version, &change.id)?;

        if input.summary.is_some() {
            change.summary_by = Some(self.actor.name.clone());
        }
        let summary = input.summary.clone().unwrap_or_else(|| change.summary.clone());
        let submission = submission(&change.entity, &input.base_version, &summary, &content);
        let prepared = self.prepare(settings, &change.entity, content)?;
        change.after = prepared.after;
        change.recipe = prepared.recipe;
        change.params = prepared.params;
        // Only a failed check counts as hitting a reuse boundary; being returned by an approver does not.
        let limited = change.reuse.take().filter(|_| change.failure.is_some());
        change.repairs.extend(limited);
        let earlier = change.editor.replace(self.actor.name.clone());
        change.earlier_editors.extend(earlier);
        change.base_version = input.base_version.clone();
        change.summary = summary;
        change.last_submission = Some(submission);
        change.revisions += 1;
        let data = fields_of([
            ("digest", change.compute_digest().into()),
            ("baseVersion", change.base_version.as_str().into()),
            ("revisions", change.revisions.into()),
        ]);
        if change.state == State::Stale {
            self.step(&mut change, State::Draft, "revised", data)?;
        } else {
            self.log(&change, "revised", data)?;
        }
        self.examine(&mut change, settings)?;
        self.save_and_show(&change)
    }

    pub(super) fn cancel(&self, id: &str, reason: &str) -> Result<Value> {
        let mut change = self.open(id)?.change;
        policy::may_touch(self.actor, "cancel", &change)?;
        if change.state.is_final() {
            return fail(error::STATE);
        }
        self.cancel_open(&mut change, reason)?;
        self.save_and_show(&change)
    }

    /// Void immediately if execution has not started; otherwise record a cancellation request
    /// and wait for the outcome to settle.
    pub(super) fn cancel_open(&self, change: &mut Change, reason: &str) -> Result<()> {
        let data = fields_of([("reason", reason.into())]);
        if matches!(change.state, State::Executing | State::Uncertain) {
            change.cancel_requested = true;
            self.log(change, "cancel_requested", data)
        } else {
            self.step(change, State::Voided, "cancelled", data)
        }
    }

    pub(super) fn undo(&self, input: &Undo) -> Result<Value> {
        let original = self.open(&input.change)?.change;
        check_name(self.config, &original.entity, &input.key)?;
        let settings = self.policy_for(&original.entity)?;
        let run = input.run.as_deref().map(|run| self.find_run(run)).transpose()?;

        if let Some(existing) = self.store.change_by_key(self.tenant(), &settings.policy, &original.entity, &input.key)? {
            if existing.undo_of.as_ref() != Some(&original.id) || existing.first_submission.is_some() {
                return Err(Fault::because(error::KEY_REUSED, "This key is already used by another change.").into());
            }
            return self.show(&self.as_seen(existing));
        }
        if run.is_some_and(|run| run.state != RunState::Active) {
            return Err(Fault::because(error::STATE, "Run is not active.").into());
        }

        let restores = settings.undo_mode == UndoMode::Restore;
        let (version, _) = self.store.state(self.tenant(), &original.entity)?;
        let version = version.to_string();
        let facts = UndoFacts {
            supported: policy::can_undo(settings, &original) && original.undo_of.is_none() && !original.imported,
            in_progress: if restores { self.has_open_restore(&original.entity)? } else { self.has_open_undo(&original)? },
            restores,
            is_latest: original.new_version.as_ref() == Some(&version),
        };
        // If the executor did not report a new version, the last known version is the original base version.
        let base = original.new_version.clone().unwrap_or_else(|| original.base_version.clone());
        let content = match &original.before {
            Some(before) if restores => before.clone(),
            _ => object([("compensate", original.id.as_str().into()), ("receipt", original.receipt.clone().into())]),
        };
        let mut change = self.blank(settings, &original.entity, &input.key, &base, After::Inline(content))?;
        change.summary = input.reason.clone();
        change.run = input.run.clone();
        change.needs_other_approver = original.approved_by_other();
        policy::may_undo(&original, &change, facts).map_err(|fault| {
            if fault.code != error::STALE {
                return fault;
            }
            Fault::because(error::STALE, "Newer changes exist. Use change.restore to roll them all back together.")
                .detail("currentVersion", version)
        })?;
        self.check_engine_base(settings, &original.entity, &base, "")?;
        change.undo_of = Some(original.id);
        self.create(change, settings, Object::new())
    }

    pub(super) fn restore(&self, input: &Restore) -> Result<Value> {
        let settings = self.policy_for(&input.entity)?;
        let run = input.run.as_deref().map(|run| self.find_run(run)).transpose()?;
        let submission = fingerprint(&input.entity, &input.base_version, "", object([("restore", input.to_version.as_str().into())]));
        if let Some(existing) = self.same_submission(settings, &input.entity, &input.key, &submission)? {
            return Ok(existing);
        }
        if run.is_some_and(|run| run.state != RunState::Active) {
            return Err(Fault::because(error::STATE, "Run is not active.").into());
        }
        if settings.undo_mode != UndoMode::Restore {
            // For external entities, the engine does not track version numbers, so reject before checking versions.
            let why = "Only engine-managed entities with undo.mode set to restore can restore a specific version. Use change.undo one by one for external entities.";
            return Err(Fault::because(error::UNDO_NOT_SUPPORTED, why).into());
        }
        let target = input.to_version.parse().ok().filter(|n: &i64| (0..MAX_SAFE).contains(n) && n.to_string() == input.to_version);
        let target = target.ok_or_else(|| invalid("toVersion must be an engine version number, such as \"3\"."))?;

        let (current, _) = self.store.state(self.tenant(), &input.entity)?;
        // The change that wrote target + 1 recorded the content before it; imported versions have none.
        let next = self.store.writer_of(self.tenant(), &input.entity, target + 1)?;
        let kept = next.and_then(|next| Some((next.id, next.before?)));
        let mut any_approved_by_other = false;
        for id in self.store.written_after(self.tenant(), &input.entity, target)? {
            any_approved_by_other |= self.peek(&id)?.approved_by_other();
        }
        let facts = RestoreFacts {
            is_kept: kept.is_some(),
            in_progress: self.has_open_restore(&input.entity)?,
            base: input.base_version.clone(),
            current,
            target,
            any_approved_by_other,
        };
        let (next, content) = kept.unwrap_or((String::new(), Value::Null));
        let mut change = self.blank(settings, &input.entity, &input.key, &input.base_version, After::Inline(content))?;
        change.summary = input.reason.clone();
        change.run = input.run.clone();
        change.first_submission = Some(submission);
        change.needs_other_approver = any_approved_by_other;
        policy::may_restore(&change, settings, facts)?;
        self.check_engine_base(settings, &input.entity, &input.base_version, "")?;
        change.undo_of = Some(next);
        self.create(change, settings, fields_of([("toVersion", input.to_version.as_str().into())]))
    }

    /// Formally void expired undos here so they stop blocking new ones.
    fn has_open_undo(&self, original: &Change) -> Result<bool> {
        match self.store.open_undo(&original.id)? {
            Some(undo) => Ok(!self.open(&undo)?.change.state.is_final()),
            None => Ok(false),
        }
    }

    /// Engine-managed data has a single head, so only one restore may be open at a time.
    /// Any restore whose base version has already moved on cannot succeed and is voided here.
    fn has_open_restore(&self, entity: &str) -> Result<bool> {
        let (current, _) = self.store.state(self.tenant(), entity)?;
        let mut is_open = false;
        for id in self.store.open_undos_of_entity(self.tenant(), entity)? {
            let mut undo = self.open(&id)?.change;
            if !undo.state.is_final() && undo.receipt.is_none() && undo.base_version != current.to_string() {
                self.fall_behind(&mut undo, &current.to_string())?;
                self.store.update(&undo)?;
            }
            is_open |= !undo.state.is_final();
        }
        Ok(is_open)
    }

    pub(super) fn blank(&self, settings: &Settings, entity: &str, key: &str, base_version: &str, after: After) -> Result<Change> {
        let draft = Change::draft(self.tenant(), &settings.policy, entity, &self.actor.name, after);
        let id = new_id("chg")?;
        Ok(Change { id, key: key.into(), base_version: base_version.into(), created_at: self.now, ..draft })
    }

    /// `more` holds additional fields to record in the `proposed` event.
    fn create(&self, mut change: Change, settings: &Settings, more: Object) -> Result<Value> {
        change.digest = change.compute_digest();
        self.store.insert(&mut change)?;
        let mut data = fields_of([
            ("to", State::Draft.label().into()),
            ("digest", change.digest.as_str().into()),
            ("baseVersion", change.base_version.as_str().into()),
        ]);
        data.extend(change.undo_of.iter().map(|original| ("undoOf".to_string(), original.as_str().into())));
        data.extend(more);
        self.log(&change, "proposed", data)?;
        self.examine(&mut change, settings)?;
        self.save_and_show(&change)
    }

    // ---- Content ----

    /// Validate version-independent aspects: allowed content kind, size, and untrusted references.
    fn accept(&self, settings: &Settings, entity: &str, content: &Content) -> Result<Content> {
        match content {
            Content::After(After::Inline(value)) => {
                Ok(Content::After(After::Inline(self.accept_inline(entity, value)?)))
            }
            Content::After(_) if settings.engine => {
                Err(invalid("Engine-managed entities require inline content rather than a reference.").into())
            }
            Content::Code { .. } if !settings.allow_code => {
                Err(Fault::because(error::UNSUPPORTED, "The policy for this entity does not allow code.").into())
            }
            other => Ok(other.clone()),
        }
    }

    /// Restore untrusted references back to their original values and enforce size limits.
    pub(super) fn accept_inline(&self, entity: &str, content: &Value) -> Result<Value> {
        let mut content = content.clone();
        self.restore_references(entity, &mut content)?;
        check_size(&content)?;
        Ok(content)
    }

    /// Resolve final content. Yields out of the transaction when sandbox execution is required.
    fn prepare(&self, settings: &Settings, entity: &str, content: Content) -> Result<Prepared> {
        match content {
            Content::After(after) => Ok(Prepared { after, recipe: None, reuse: None, params: None }),
            Content::Code { code, params } => {
                let recipe = Recipe::new(&code, &params);
                let after = self.compute(entity, code, &params, false)?;
                Ok(Prepared { after, recipe: Some(recipe), reuse: None, params: kept(params) })
            }
            Content::Reuse { reuse, params } => {
                let known = self.store.reuse(self.tenant(), &reuse)?;
                let known = known
                    .filter(|known| known.active && known.policy == settings.policy && settings.allow_code)
                    .ok_or_else(|| Fault::because(error::NOT_FOUND, "Reusable code not found or no longer active."))?;
                if param_keys(&params) != known.param_keys {
                    return Err(invalid("params keys must match paramKeys from reuse.list.").into());
                }
                let after = self.compute(entity, known.code, &params, self.is_agent())?;
                Ok(Prepared { after, recipe: None, reuse: Some(reuse), params: kept(params) })
            }
        }
    }

    /// The base version is already verified to be current, and a version's content is immutable,
    /// so the sandbox result remains valid when retrying the transaction.
    ///
    /// Code may have been authored by an agent, so even when invoked by a human it must not
    /// receive raw untrusted text that it could copy into agent-visible fields.
    fn compute(&self, entity: &str, code: String, params: &Value, is_quoted: bool) -> Result<After> {
        let Some(output) = &self.output else {
            let (_, state) = self.store.state(self.tenant(), entity)?;
            let state = self.hidden(entity, state);
            return Err(Stop::Run(Program { code, state, params: params.clone(), is_quoted }));
        };
        Ok(After::Inline(self.accept_inline(entity, output)?))
    }

    // ---- Queries ----

    pub(super) fn list(
        &self,
        entity: Option<&str>,
        state: Option<State>,
        waiting_for_me: Option<bool>,
        page: &Page,
    ) -> Result<Value> {
        if waiting_for_me.is_some() && self.actor.kind != Kind::Human {
            return Err(Fault::because(error::ACTOR_KIND, "waitingForMe is only available to human actors.").into());
        }
        let rules = self.on_rules();
        let sides: Vec<&Call> = [self].into_iter().chain(&rules).collect();
        let mut after = 0;
        if let Some(id) = &page.cursor {
            let mut found = None;
            for side in &sides {
                found = found.or(self.store.change(side.tenant(), id)?);
            }
            after = found.ok_or_else(|| invalid("Invalid cursor."))?.row;
        }
        // Fetch one page from each side and merge in creation order.
        let mut found = Vec::new();
        for side in sides {
            let changes = match (waiting_for_me, state) {
                (Some(true), Some(wanted)) if wanted != State::Pending => Vec::new(),
                (Some(true), _) => side.list_waiting_for_me(after, entity, page.limit + 1)?,
                _ => self.store.changes(side.tenant(), self.now, after, entity, state, page.limit + 1)?,
            };
            found.extend(changes.into_iter().map(|change| (side, change)));
        }
        found.sort_by_key(|(_, change)| change.row);
        let more = found.len() as i64 > page.limit;
        found.truncate(page.limit as usize);
        let cursor = found.last().filter(|_| more).map(|(_, last)| last.id.clone());
        let mut shown = Vec::new();
        for (side, change) in found {
            shown.push(side.visible_change(&side.as_seen(change))?);
        }
        Ok(object([("changes", Value::Arr(shown)), ("cursor", cursor.into())]))
    }

    /// Scan pending changes in batches until `need` matches are found or all non-expired pending changes are checked.
    fn list_waiting_for_me(&self, mut after: i64, entity: Option<&str>, need: i64) -> Result<Vec<Change>> {
        const BATCH: i64 = 100;
        let mut matched = Vec::new();
        loop {
            let batch = self.store.pending_changes(self.tenant(), self.now, after, entity, BATCH)?;
            let count = batch.len() as i64;
            for change in batch {
                after = change.row;
                let seen = self.as_seen(change);
                if self.waiting_for_me(&seen) {
                    matched.push(seen);
                    if matched.len() as i64 >= need {
                        return Ok(matched);
                    }
                }
            }
            if count < BATCH {
                return Ok(matched);
            }
        }
    }

    pub(super) fn events(&self, id: &str, page: &Page) -> Result<Value> {
        let change = self.peek(id)?;
        let after = match &page.cursor {
            None => 0,
            Some(cursor) => cursor.parse().ok().filter(|seq| *seq >= 0).ok_or_else(|| invalid("Invalid cursor."))?,
        };
        let mut found = self.store.events(&change.id, after, page.limit + 1)?;
        let more = found.len() as i64 > page.limit;
        found.truncate(page.limit as usize);
        let cursor = found.last().filter(|_| more).map(|last| last.seq.to_string());
        let digest = self.visible_change(&change)?.get("digest").and_then(Value::as_str).map(str::to_string);
        let mut shown = Vec::new();
        for event in &found {
            shown.push(self.show_event(&change, event, digest.as_deref())?);
        }
        Ok(object([("events", Value::Arr(shown)), ("cursor", cursor.into())]))
    }

    /// `digest` is the current digest of the change as seen by this actor.
    pub(super) fn show_event(&self, change: &Change, event: &Event, digest: Option<&str>) -> Result<Value> {
        Ok(object([
            ("seq", event.seq.into()),
            ("at", event.at.into()),
            ("type", event.kind.as_str().into()),
            ("actor", event.actor.as_str().into()),
            ("data", self.visible_event(change, event, digest)?),
        ]))
    }
}

/// Drop oversized params to keep the ledger bounded; such samples cannot be re-run later.
fn kept(params: Value) -> Option<Value> {
    Some(params).filter(|params| params.text().len() <= INLINE_BYTES)
}

pub(super) fn too_big() -> Fault {
    Fault::because(error::LIMIT, format!("Content exceeds {INLINE_BYTES} bytes."))
}

fn check_size(content: &Value) -> Result<()> {
    if content.canonical().len() > INLINE_BYTES {
        return Err(too_big().into());
    }
    if content.depth() > CONTENT_DEPTH {
        return Err(Fault::because(error::LIMIT, format!("Content exceeds {CONTENT_DEPTH} levels of nesting.")).into());
    }
    Ok(())
}

/// Fingerprint of the submitted input. For `code` and `reuse`, compares the program and params
/// rather than the computed output.
fn submission(entity: &str, base_version: &str, summary: &str, content: &Content) -> String {
    let content = match content {
        Content::After(after) => after.to_value(),
        Content::Code { code, params } => object([("code", code.as_str().into()), ("params", params.clone())]),
        Content::Reuse { reuse, params } => object([("reuse", reuse.as_str().into()), ("params", params.clone())]),
    };
    fingerprint(entity, base_version, summary, content)
}

pub(super) fn fingerprint(entity: &str, base_version: &str, summary: &str, content: Value) -> String {
    let base = [("entity", entity.into()), ("baseVersion", base_version.into()), ("summary", summary.into())];
    let mut fields = fields_of(base);
    fields.push(("content".into(), content));
    Value::Obj(fields).fingerprint()
}

//! Untrusted content isolation: agents see opaque references, which are restored to original values on write.

use std::rc::Rc;

use super::changes::too_big;
use super::lessons::healing_text;
use super::rules::{is_on_rules, Rules};
use super::{fail, Call, Result};
use crate::config::{Config, RULES};
use crate::error::{self, Fault};
use crate::fields::invalid;
use crate::json::{object, Value};
use crate::model::{trim, Change, Lesson, LessonKind, Recipe};
use crate::path::{replace_all, Path, Step, ROOT};
use crate::protocol::{Actor, Kind, Op, Shape, INLINE_BYTES};
use crate::sha256::{hex, hmac};
use crate::store::{Event, Reference, Store};

/// Reserved field name. Untrusted markers cannot be forged as ordinary data.
const MARK: &str = "$untrusted";
/// Replacement used when free-text fields quote untrusted text; very short strings are skipped to preserve readability.
const MASK: &str = "[untrusted text]";
const MIN_MASKED_CHARS: usize = 4;
/// Free-text fields often quote a single sentence, so split on both ASCII and full-width sentence terminators.
const SENTENCE_ENDS: [char; 9] = ['\n', '\r', '\u{3002}', '\u{ff01}', '\u{ff1f}', '\u{ff1b}', '!', '?', ';'];
const MIN_SENTENCE_CHARS: usize = 8;
/// Free-text fields authored by humans or services.
const FREE_TEXT: [&str; 7] = ["summary", "reason", "message", "path", "note", "source", "receipt"];
/// External version strings are supplied by humans or services; engine version numbers are not.
const VERSIONS: [&str; 3] = ["baseVersion", "newVersion", "currentVersion"];
/// Ledger setting key tracking the untrusted-config fingerprint last indexed.
const INDEXED: &str = "untrusted_config";
const BATCH: i64 = 100;

/// True if `value` is an opaque untrusted reference shown to agents.
pub fn is_marked(value: &Value) -> bool {
    value.get(MARK).is_some()
}

impl Call<'_> {
    /// Content as visible to the current actor: masked for agents, raw for humans and services.
    pub(super) fn visible(&self, entity: &str, content: Value) -> Value {
        if self.is_agent() { self.hidden(entity, content) } else { content }
    }

    /// Replace all untrusted values with opaque references regardless of the current actor.
    pub(super) fn hidden(&self, entity: &str, mut content: Value) -> Value {
        self.hide(entity, &mut content);
        content
    }

    fn hide(&self, entity: &str, content: &mut Value) {
        self.each_untrusted(entity, content, &mut |path, value| {
            let reference = self.reference_for(entity, path, value);
            *value = object([(MARK, reference.into())]);
        });
    }

    /// Visit every untrusted value and its matched path, skipping already-marked references.
    /// When the payload shape diverges from config, the entire unmatched subtree is treated as untrusted.
    pub(super) fn each_untrusted(&self, entity: &str, content: &mut Value, visit: &mut dyn FnMut(&str, &mut Value)) {
        replace_all(&self.config.untrusted_paths(entity), content, &is_marked, &mut |at, value| {
            if !value.is_null() {
                visit(at, value);
            }
        });
    }

    /// Keyed HMAC per database so identical values produce stable tokens without enabling offline guessing.
    fn reference_for(&self, entity: &str, path: &str, value: &Value) -> String {
        let place = [self.tenant(), entity, path, &value.canonical()];
        let message = Value::from(place.to_vec()).text();
        format!("u-{}", &hex(&hmac(self.store.secret(), message.as_bytes()))[..32])
    }

    /// Persist reference mappings on save so tokens can still be restored after state moves on.
    pub(super) fn register_references(&self, entity: &str, content: &Value) -> Result<()> {
        let mut found = Vec::new();
        self.each_untrusted(entity, &mut content.clone(), &mut |path, value| {
            let original = std::mem::replace(value, object([(MARK, Value::Null)]));
            found.push((path.to_string(), self.reference_for(entity, path, &original), original));
        });
        if !found.is_empty() {
            self.words.borrow_mut().remove(entity);
        }
        for (path, reference, value) in found {
            self.store.put_reference(self.tenant(), &reference, entity, &path, &value)?;
        }
        Ok(())
    }

    /// Restore opaque references back to raw values. Rejects moved, cross-entity, or unknown references.
    pub(super) fn restore_references(&self, entity: &str, content: &mut Value) -> Result<()> {
        self.restore_at(entity, content, &mut Vec::new(), &mut INLINE_BYTES.clone())
    }

    /// `room` tracks remaining byte budget so repeated references cannot amplify payload size past `INLINE_BYTES`.
    fn restore_at(&self, entity: &str, value: &mut Value, place: &mut Vec<Step>, room: &mut usize) -> Result<()> {
        if is_marked(value) {
            let Value::Obj(fields) = &*value else { return fail(error::UNTRUSTED_MOVED) };
            let [(_, Value::Str(reference))] = fields.as_slice() else { return fail(error::UNTRUSTED_MOVED) };
            let found = self.find_reference(entity, reference)?.filter(|found| {
                found.entity == entity && Path::parse(&found.path).is_some_and(|path| path.matches(place))
            });
            let original = found.ok_or_else(|| Fault::new(error::UNTRUSTED_MOVED))?.value;
            *room = room.checked_sub(original.canonical().len()).ok_or_else(too_big)?;
            *value = original;
            return Ok(());
        }
        // Agent-written values would also hash to tokens and could act as a guessing oracle, so forbid by default.
        if self.is_agent() && !value.is_null() && !self.config.agent_may_write(entity, place, value) {
            let message = "Agents may only return the original reference at this path and cannot change its shape. Enable agentWrites in config to allow writing here.";
            return Err(Fault::because(error::UNTRUSTED_REJECTED, message).into());
        }
        let children: Vec<(Step, &mut Value)> = match value {
            Value::Arr(items) => items.iter_mut().enumerate().map(|(i, item)| (Step::Index(i), item)).collect(),
            Value::Obj(fields) => fields.iter_mut().map(|(key, item)| (Step::Key(key.clone()), item)).collect(),
            _ => return Ok(()),
        };
        for (step, child) in children {
            place.push(step);
            self.restore_at(entity, child, place, room)?;
            place.pop();
        }
        Ok(())
    }

    fn find_reference(&self, entity: &str, reference: &str) -> Result<Option<Reference>> {
        if let Some(found) = self.store.reference(self.tenant(), reference)? {
            return Ok(Some(found));
        }
        // Paths added to config after state was saved were not indexed yet; fall back to scanning current state.
        let (_, mut content) = self.store.state(self.tenant(), entity)?;
        let mut found = None;
        self.each_untrusted(entity, &mut content, &mut |path, value| {
            if found.is_none() && self.reference_for(entity, path, value) == reference {
                found = Some(Reference { entity: entity.into(), path: path.into(), value: value.clone() });
            }
        });
        Ok(found)
    }

    // ---- Changes and events ----

    pub(super) fn visible_change(&self, change: &Change) -> Result<Value> {
        let mut shown = change.to_value();
        if let Some(stages) = shown.get_mut("approvalStages") {
            *stages = self.approval_stages(change);
        }
        if let (Some(field), Some(original)) = (shown.get_mut("restoresVersion"), &change.undo_of) {
            // External changes (with a receipt) do not restore to a tracked engine version.
            let original = self.store.change(self.tenant(), original)?.filter(|original| original.receipt.is_none());
            *field = original.map(|original| original.base_version).into();
        }
        if !self.is_agent() {
            return Ok(shown);
        }
        // `before` is for approvers; agents may not have read permission on external systems.
        if let Value::Obj(fields) = &mut shown {
            fields.retain(|(name, _)| name != "before");
        }
        self.hide_after(&change.entity, &mut shown);
        self.mask_change(change, &mut shown)?;
        Ok(shown)
    }

    /// Mask any quoted untrusted words in change metadata. `after` must already be hidden.
    fn mask_change(&self, change: &Change, shown: &mut Value) -> Result<()> {
        let words = self.untrusted_words(&change.entity)?;
        let by_agent = |author: Option<&String>| author.unwrap_or(&change.requester).starts_with("agent:");
        let content_by_agent = by_agent(change.editor.as_ref());
        // Text written by an agent cannot quote unseen untrusted text; masking it would create a guessing oracle.
        let mut kept = Vec::new();
        if by_agent(change.summary_by.as_ref()) {
            kept.push(("summary", shown.get("summary").cloned()));
        }
        // Undo baseVersion is copied by the engine from executor output, not written by the agent.
        if content_by_agent && change.undo_of.is_none() {
            kept.push(("baseVersion", shown.get("baseVersion").cloned()));
        }
        mask_free_text(shown, &words, self.has_outside_versions(change));
        for (name, text) in kept {
            shown.get_mut(name).into_iter().zip(text).for_each(|(field, text)| *field = text);
        }
        if let Some(after) = shown.get_mut("after") {
            match after.get_mut("inline") {
                // Compensation payloads carry the executor receipt, not entity fields.
                Some(content) if change.undo_of.is_some() && content.get("compensate").is_some() => {
                    mask_free_text(content, &words, false);
                }
                Some(_) => {}
                None if content_by_agent => {}
                None => {
                    if let Some(Value::Str(location)) = after.get_mut("ref") {
                        mask(location, &words);
                    }
                }
            }
        }
        withhold_digest(shown);
        Ok(())
    }

    /// True if version strings come from an external system rather than engine counters.
    fn has_outside_versions(&self, change: &Change) -> bool {
        change.fence.is_some() || !self.config.policy(&change.entity).is_some_and(|policy| policy.engine)
    }

    /// `digest` is the current digest of the change as seen by this actor.
    pub(super) fn visible_event(&self, change: &Change, event: &Event, digest: Option<&str>) -> Result<Value> {
        let mut data = event.data.clone();
        if !self.is_agent() {
            return Ok(data);
        }
        let versions = self.has_outside_versions(change);
        if !event.actor.starts_with("agent:") {
            mask_free_text(&mut data, &self.untrusted_words(&change.entity)?, versions);
        } else if let (true, true, Some(Value::Str(version))) =
            (versions, change.undo_of.is_some(), data.get_mut("baseVersion"))
        {
            mask(version, &self.untrusted_words(&change.entity)?);
        }
        // Prior revisions are no longer present to inspect, so withhold historical digests if any paths may be hidden.
        if data.get("digest").is_some_and(|old| old.as_str() != digest) && self.may_hide(&change.entity) {
            data.get_mut("digest").into_iter().for_each(|digest| *digest = Value::Null);
        }
        Ok(data)
    }

    pub(super) fn visible_lesson(&self, lesson: &Lesson) -> Result<Value> {
        let mut shown = lesson.clone();
        if self.is_agent() && is_written_by_others(lesson) {
            let words = longest_first([&self.untrusted_words(&lesson.entity)?[..], &lesson.quotes].concat());
            mask(&mut shown.text, &words);
            shown.checks.iter_mut().for_each(|check| mask(check, &words));
        }
        Ok(shown.to_value())
    }

    /// Find untrusted words across all entities under `policy` that appear in `texts`.
    /// Computed once on write so reads do not scale with total entity count.
    pub(super) fn quoted_words(&self, policy: &str, texts: &[&str]) -> Result<Vec<String>> {
        let found = self.store.search_untrusted(self.tenant(), policy, |entity, value| {
            let mut words = Vec::new();
            if self.may_hide(entity) {
                collect_words(value, &mut words);
            }
            words.retain(|word| texts.iter().any(|text| text.contains(word.as_str())));
            words
        })?;
        Ok(longest_first(found))
    }

    /// Untrusted words quoted in a recipe's code or parameter keys. Skipped if an agent authored the same recipe.
    pub(super) fn quotes_in_recipe(&self, policy: &str, code: &str, param_keys: &[String]) -> Result<Vec<String>> {
        let recipe = Recipe { code: code.into(), param_keys: param_keys.to_vec() };
        if self.store.written_by_agent(self.tenant(), policy, &recipe.fingerprint())? {
            return Ok(Vec::new());
        }
        let texts: Vec<&str> = param_keys.iter().map(String::as_str).chain([code]).collect();
        self.quoted_words(policy, &texts)
    }

    pub(super) fn visible_quote(&self, text: &str, quotes: &[String]) -> String {
        let mut shown = text.to_string();
        if self.is_agent() {
            mask(&mut shown, quotes);
        }
        shown
    }

    fn may_hide(&self, entity: &str) -> bool {
        !self.config.untrusted_paths(entity).is_empty()
    }

    /// Re-mask a cached idempotent response under the current untrusted configuration.
    pub fn hide_in_result(&self, result: &mut Value) -> Result<()> {
        let Some(shown) = result.get_mut("change") else { return Ok(()) };
        let Some(id) = shown.get("change").and_then(Value::as_str) else { return Ok(()) };
        let Some(change) = self.store.change(self.tenant(), id)? else { return Ok(()) };
        // Restore partially masked content before re-hiding so we never double-hash existing markers.
        if let Some(content) = shown.get_mut("after").and_then(|after| after.get_mut("inline")) {
            self.reveal(&change.entity, content)?;
        }
        self.hide_after(&change.entity, shown);
        self.mask_change(&change, shown)
    }

    /// Restore any known references back to raw values, leaving unknown ones untouched.
    fn reveal(&self, entity: &str, value: &mut Value) -> Result<()> {
        if is_marked(value) {
            let reference = value.get(MARK).and_then(Value::as_str).unwrap_or_default();
            if let Some(found) = self.store.reference(self.tenant(), reference)?.filter(|found| found.entity == entity) {
                *value = found.value;
            }
            return Ok(());
        }
        match value {
            Value::Arr(items) => items.iter_mut().try_for_each(|item| self.reveal(entity, item)),
            Value::Obj(fields) => fields.iter_mut().try_for_each(|(_, item)| self.reveal(entity, item)),
            _ => Ok(()),
        }
    }

    fn hide_after(&self, entity: &str, shown: &mut Value) {
        if let Some(content) = shown.get_mut("after").and_then(|after| after.get_mut("inline")) {
            self.hide(entity, content);
        }
    }

    /// Cached untrusted words seen for `entity`, longest first.
    fn untrusted_words(&self, entity: &str) -> Result<Rc<Vec<String>>> {
        if !self.may_hide(entity) {
            return Ok(Rc::default());
        }
        if let Some(words) = self.words.borrow().get(entity) {
            return Ok(words.clone());
        }
        let mut words = Vec::new();
        for value in self.store.untrusted_values(self.tenant(), entity)? {
            collect_words(&value, &mut words);
        }
        let words = Rc::new(longest_first(words));
        self.words.borrow_mut().insert(entity.into(), words.clone());
        Ok(words)
    }

    /// Re-scan human-authored lessons and reuses for newly configured untrusted words.
    fn requote(&self) -> Result<()> {
        for mut lesson in self.store.lessons(self.tenant())? {
            if lesson.kind == LessonKind::SelfHeal {
                self.trim_lesson(&mut lesson);
                self.store.put_lesson(self.tenant(), &lesson)?;
            } else if is_written_by_others(&lesson) {
                let texts: Vec<&str> = lesson.checks.iter().chain([&lesson.text]).map(String::as_str).collect();
                lesson.quotes = self.quoted_words(&lesson.policy, &texts)?;
                self.store.put_lesson(self.tenant(), &lesson)?;
            }
        }
        for reuse in self.store.reuses(self.tenant())? {
            let quotes = self.quotes_in_recipe(&reuse.policy, &reuse.code, &reuse.param_keys)?;
            self.store.put_quotes(&reuse.id, &quotes)?;
        }
        Ok(())
    }

    /// Truncate self-healing lesson paths at newly untrusted prefixes so nested keys are not leaked.
    fn trim_lesson(&self, lesson: &mut Lesson) {
        let hidden = self.config.untrusted_paths_under(&lesson.policy);
        for path in &mut lesson.paths {
            let place: Vec<&str> = path.split('.').collect();
            if let Some(length) = hidden.iter().filter_map(|hidden| hidden.covers(&place)).min() {
                *path = if length == 0 { ROOT.into() } else { place[..length].join(".") };
            }
        }
        lesson.paths.sort();
        lesson.paths.dedup();
        lesson.text = healing_text(&lesson.checks, &lesson.paths);
    }

    // ---- untrusted.extract ----

    pub(super) fn extract(&self, entity: &str, reference: &str, shape: &Shape) -> Result<Value> {
        // Disallow agent-chosen shapes; otherwise an agent could probe one shape at a time to exfiltrate raw text.
        if self.is_agent() && !self.config.extractable(entity).any(|(allowed, _)| allowed == shape) {
            let message = "This extraction shape is not allowed for agents. Check untrusted.extract in state.context for allowed shapes.";
            return Err(Fault::because(error::UNTRUSTED_REJECTED, message).into());
        }
        let found = self.find_reference(entity, reference)?.ok_or_else(|| Fault::new(error::NOT_FOUND))?;
        if found.entity != entity {
            return fail(error::UNTRUSTED_MOVED);
        }
        let text = match &found.value {
            Value::Str(text) => text.clone(),
            Value::Num(number) => number.text().to_string(),
            Value::Bool(flag) => flag.to_string(),
            _ => return fail(error::UNTRUSTED_REJECTED),
        };
        let value = extract_value(&text, shape).ok_or_else(|| Fault::new(error::UNTRUSTED_REJECTED))?;
        Ok(object([("value", value)]))
    }
}

/// Only human/service notes can quote raw untrusted text; self-healing lessons only contain check names and visible paths.
fn is_written_by_others(lesson: &Lesson) -> bool {
    lesson.kind == LessonKind::Note && !lesson.author.starts_with("agent:")
}

/// Agents always see `entity` and `key`, so untrusted entities must use opaque identifiers.
/// Humans and services can still read legacy non-conforming names if untrusted config was added later.
pub fn check_names(config: &Config, actor: &Actor, op: &Op) -> std::result::Result<(), Fault> {
    let writes = matches!(op, Op::Propose(_) | Op::Import(_) | Op::Restore(_) | Op::LessonRecord(_));
    if !writes && actor.kind != Kind::Agent {
        return Ok(());
    }
    let (entity, key) = match op {
        Op::Propose(input) => (&input.entity, Some(&input.key)),
        Op::Import(input) => (&input.entity, Some(&input.key)),
        Op::Restore(input) => (&input.entity, Some(&input.key)),
        Op::LessonRecord(note) => (&note.entity, None),
        Op::StateRead { entity } | Op::Context { entity } | Op::Extract { entity, .. } => (entity, None),
        Op::List { entity: Some(entity), .. }
        | Op::ReuseList { entity: Some(entity), .. }
        | Op::LessonList { entity: Some(entity), .. } => (entity, None),
        _ => return Ok(()),
    };
    if writes && entity == RULES {
        return Err(invalid(format!("{RULES} is reserved for rules. Edit the config file and run `rules apply`.")));
    }
    check_name(config, entity, entity)?;
    key.map_or(Ok(()), |key| check_name(config, entity, key))
}

/// Validate `name` (either `entity` itself or a change `key`) for untrusted entities.
pub(super) fn check_name(config: &Config, entity: &str, name: &str) -> std::result::Result<(), Fault> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._:@/-".contains(&b);
    if name.bytes().all(plain) || config.untrusted_paths(entity).is_empty() {
        return Ok(());
    }
    Err(invalid(
        "entity and key for untrusted data may only contain ASCII letters, digits, and . _ : @ / -. \
         Agents always see these names, so use an opaque ID instead of external text like filenames or subjects.",
    ))
}

/// Re-index historical untrusted references on startup or after rule changes so masking covers prior content.
pub fn reindex_untrusted(rules: &Rules, store: &Store) -> Result<()> {
    let config = &rules.config;
    let tx = store.read()?;
    let indexed = store.setting(INDEXED)?;
    tx.commit()?;
    if indexed.as_deref() == Some(config.untrusted_fingerprint()) {
        return Ok(());
    }
    let mut last = 0;
    loop {
        // Process in batches so other processes do not wait for a full scan.
        let tx = store.write()?;
        if !rules.are_current(store)? {
            // Rules changed mid-scan; do not mark indexed or writes under the new rules would be skipped.
            return Ok(());
        }
        let changes = store.changes_from(last, BATCH)?;
        for change in changes.iter().filter(|change| !is_on_rules(&change.tenant)) {
            for content in change.after.inline().into_iter().chain(&change.before) {
                let actor = Actor::engine(&change.tenant);
                Call::new(config, store, &actor, 0, None).register_references(&change.entity, content)?;
            }
        }
        if let Some(change) = changes.last() {
            last = change.row;
            tx.commit()?;
            continue;
        }
        for tenant in store.learning_tenants()? {
            Call::new(config, store, &Actor::engine(&tenant), 0, None).requote()?;
        }
        store.put_setting(INDEXED, config.untrusted_fingerprint())?;
        return Ok(tx.commit()?);
    }
}

/// Withhold `digest` whenever content or metadata is partially hidden, since it hashes raw text and could be brute-forced.
fn withhold_digest(shown: &mut Value) {
    if ["after", "summary", "baseVersion"].iter().any(|name| shown.get(name).is_some_and(is_partly_hidden)) {
        shown.get_mut("digest").into_iter().for_each(|digest| *digest = Value::Null);
    }
}

fn is_partly_hidden(value: &Value) -> bool {
    match value {
        Value::Str(text) => text.contains(MASK),
        Value::Arr(items) => items.iter().any(is_partly_hidden),
        Value::Obj(fields) => is_marked(value) || fields.iter().any(|(_, field)| is_partly_hidden(field)),
        _ => false,
    }
}

/// Sort longest first so a shorter substring never masks part of a longer secret and leaks the remainder.
fn longest_first(mut words: Vec<String>) -> Vec<String> {
    words.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    words.dedup();
    words
}

/// Collect maskable strings from an untrusted value, including individual sentences and object keys.
fn collect_words(value: &Value, words: &mut Vec<String>) {
    let mut add = |text: &str, least: usize| {
        let text = trim(text);
        if text.chars().nth(least - 1).is_some() {
            words.push(text.to_string());
        }
    };
    match value {
        Value::Str(text) => {
            add(text, MIN_MASKED_CHARS);
            // Skip very short sentences (like greetings) that occur everywhere.
            let sentences = text.split(SENTENCE_ENDS).flat_map(|part| part.split(". "));
            sentences.for_each(|sentence| add(sentence, MIN_SENTENCE_CHARS));
        }
        Value::Num(number) => add(number.text(), MIN_MASKED_CHARS),
        Value::Arr(items) => items.iter().for_each(|item| collect_words(item, words)),
        Value::Obj(fields) => {
            fields.iter().for_each(|(name, _)| add(name, MIN_MASKED_CHARS));
            fields.iter().for_each(|(_, field)| collect_words(field, words));
        }
        _ => {}
    }
}

/// Mask quoted untrusted words in free-text fields. Payload content (`after`) is handled by `hide`.
fn mask_free_text(value: &mut Value, words: &[String], versions: bool) {
    match value {
        Value::Arr(items) => items.iter_mut().for_each(|item| mask_free_text(item, words, versions)),
        Value::Obj(fields) => {
            for (name, field) in fields.iter_mut().filter(|(name, _)| name != "after") {
                let name = name.as_str();
                match field {
                    Value::Str(text) if FREE_TEXT.contains(&name) || (versions && VERSIONS.contains(&name)) => {
                        mask(text, words);
                    }
                    _ => mask_free_text(field, words, versions),
                }
            }
        }
        _ => {}
    }
}

fn mask(text: &mut String, words: &[String]) {
    for word in words {
        if text.contains(word.as_str()) {
            *text = text.replace(word.as_str(), MASK);
        }
    }
}

fn extract_value(text: &str, shape: &Shape) -> Option<Value> {
    match shape {
        Shape::Enum(allowed) => allowed.iter().find(|option| *option == trim(text)).map(|option| option.as_str().into()),
        Shape::IntRange(min, max) => {
            let digits = trim(text);
            let unsigned = digits.strip_prefix('-').unwrap_or(digits);
            let plain = !unsigned.is_empty() && unsigned.bytes().all(|b| b.is_ascii_digit());
            let number: i64 = plain.then(|| digits.parse().ok())??;
            (*min..=*max).contains(&number).then(|| number.into())
        }
        Shape::Pattern { prefix, digits_only, max_length } => find_token(text, prefix, *digits_only, *max_length),
    }
}

/// Return the first prefix+run token within `max_length`. Overlong tokens are skipped whole rather than truncated.
fn find_token(text: &str, prefix: &str, digits_only: bool, max_length: usize) -> Option<Value> {
    let accepted = |b: &u8| if digits_only { b.is_ascii_digit() } else { b.is_ascii_alphanumeric() };
    let mut from = 0;
    while let Some(at) = text[from..].find(prefix) {
        let start = from + at;
        let tail = start + prefix.len();
        let run = text.as_bytes()[tail..].iter().take_while(|b| accepted(b)).count();
        if run > 0 && prefix.chars().count() + run <= max_length {
            return Some(text[start..tail + run].into());
        }
        from = if run > 0 { tail + run } else { start + text[start..].chars().next()?.len_utf8() };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::rules::submit;

    #[test]
    fn tokens() {
        let find = |text, max| find_token(text, "INV-", true, max).map(|v| v.text());
        assert_eq!(find("Please pay INV-2041 thanks", 16), Some("\"INV-2041\"".into()));
        assert_eq!(find("INV- INV-x INV-7", 16), Some("\"INV-7\"".into()));
        assert_eq!(find("INV-12345 INV-9", 8), Some("\"INV-9\"".into()));
        assert_eq!(find("INV-INV-1", 16), Some("\"INV-1\"".into()));
        assert_eq!(find("INV-\u{ff11}\u{ff12}", 16), None);
        assert_eq!(find("INV-12345", 8), None);
    }

    #[test]
    fn quoted_words_are_masked_whole() {
        let mut words = Vec::new();
        let hidden = r#"{"name1":[" Alice's home address ","Alice's home","abc",12345]}"#;
        collect_words(&crate::json::parse(hidden).unwrap(), &mut words);
        let words = longest_first(words);
        assert_eq!(words, ["Alice's home address", "Alice's home", "12345", "name1"]);
        let masked = |text: &str| {
            let mut text = text.to_string();
            mask(&mut text, &words);
            text
        };
        assert_eq!(masked("Ship to Alice's home address, abc"), format!("Ship to {MASK}, abc"));
        assert_eq!(masked("Alice's home phone name1"), format!("{MASK} phone {MASK}"));
    }

    /// If rules change mid-reindex, do not mark indexed or writes under the new rules would be missed.
    #[test]
    fn preparing_for_replaced_rules_is_not_recorded() {
        let dir = std::env::temp_dir().join(format!("reindex-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(dir.join("l.db").to_str().unwrap()).unwrap();
        let hiding = |path: &str| {
            let text = format!(
                r#"{{"policies":[{{"entity":"*","execution":"engine"}}],"untrusted":[{{"entity":"*","paths":["{path}"]}}],"ruleChanges":{{"mode":"direct"}}}}"#
            );
            assert!(submit(&store, Config::parse(&text).unwrap().into(), &Actor::engine(""), 1, "").is_ok());
            Rules::kept(&store).unwrap().unwrap()
        };
        let (old, new) = (hiding("a"), hiding("b"));
        for rules in [&new, &old] {
            assert!(reindex_untrusted(rules, &store).is_ok());
            assert_eq!(store.setting(INDEXED).unwrap().as_deref(), Some(new.config.untrusted_fingerprint()));
        }
    }

    /// Repeating the same reference multiplies restored size; restoration must abort as soon as the limit is exceeded.
    #[test]
    fn repeated_references_stop_at_the_size_limit() {
        let dir = std::env::temp_dir().join(format!("repeated-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(dir.join("l.db").to_str().unwrap()).unwrap();
        let config = r#"{"policies":[{"entity":"*","execution":"engine"}],"untrusted":[{"entity":"mail/*","paths":["list.*.text"]}]}"#;
        let (config, actor) = (Config::parse(config).unwrap(), Actor::engine("t"));
        let call = Call::new(&config, &store, &actor, 0, None);
        let content = |item: &Value, count: usize| object([("list", Value::Arr(vec![item.clone(); count]))]);
        // Each Euro sign is 3 UTF-8 bytes (30,000 bytes per copy), so 2 fit in INLINE_BYTES and 3 exceed it.
        let original = object([("text", "\u{20ac}".repeat(10_000).into())]);
        let tx = store.write().unwrap();
        assert!(call.register_references("mail/1", &content(&original, 1)).is_ok());
        tx.commit().unwrap();
        let mut hidden = original.clone();
        *hidden.get_mut("text").unwrap() = object([(MARK, call.reference_for("mail/1", "list.*.text", original.get("text").unwrap()).into())]);
        for (count, fits) in [(2, true), (3, false), (200, false)] {
            let mut restored = content(&hidden, count);
            let done = call.restore_references("mail/1", &mut restored);
            assert_eq!(done.is_ok(), fits);
            assert!(fits || done.is_err_and(|stop| crate::engine::fault_of(stop).code == error::LIMIT));
            assert_eq!(restored.text().matches('\u{20ac}').count(), 20_000, "{count}");
        }
    }

    #[test]
    fn names_of_untrusted_data_are_opaque() {
        let config = r#"{"policies":[{"entity":"*","execution":"engine"}],"untrusted":[{"entity":"mail/*","paths":["body"]}]}"#;
        let config = Config::parse(config).unwrap();
        for (entity, name, accepted) in [
            ("mail/1", "a.B_9:@/-", true),
            ("mail/1", "caf\u{00e9}", false),
            ("mail/1", "a b", false),
            ("mail/1", "a#b", false),
            ("note/1", "caf\u{00e9} 1", true),
        ] {
            assert_eq!(check_name(&config, entity, name).is_ok(), accepted, "{entity} {name}");
        }
    }

    #[test]
    fn integers() {
        let range = Shape::IntRange(-5, 100);
        let get = |text| extract_value(text, &range).map(|v| v.text());
        assert_eq!((get(" 42\n"), get("-3"), get("007")), (Some("42".into()), Some("-3".into()), Some("7".into())));
        for bad in ["101", "-6", "+1", "1.0", "1e1", "", "-", "\u{ff14}", "4 2", "99999999999999999999999"] {
            assert_eq!(get(bad), None, "{bad}");
        }
    }
}

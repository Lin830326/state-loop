//! Lessons: automatically distilled after fixing failed checks, or recorded manually as notes.

use std::collections::{BTreeSet, HashSet};

use super::{fail, Call, Result};
use crate::diff::{added_names, changed_names, changed_paths, MAX_BYTES};
use crate::error::{self, Fault};
use crate::fields::invalid;
use crate::json::{object, Value};
use crate::model::{Change, Failure, Lesson, LessonKind, LessonStatus};
use crate::policy;
use crate::protocol::{LessonDecision, Note, Page};
use crate::store::new_id;

/// Maximum number of lessons returned in `state.context`.
const SHOWN_LESSONS: i64 = 20;
const TEXT_CHARS: usize = 500;
/// Maximum number of paths listed in summary text; the full set is in `paths`.
const TEXT_PATHS: usize = 10;

impl Call<'_> {
    /// Distill a self-healing lesson from failed checks fixed by `change` or its superseded drafts.
    /// Increments `hits` if a lesson for the same set of checks already exists.
    pub(super) fn learn_lesson(&self, change: &Change, replaced: &[Change]) -> Result<()> {
        // A late completion report may belong to an earlier revision; do not learn if current checks did not pass.
        let own = change.failure.as_ref().filter(|own| change.revisions > own.since && policy::checks_passed(change));
        let failures: Vec<&Failure> = replaced.iter().filter_map(|old| old.failure.as_ref()).chain(own).collect();
        let Some(latest) = failures.iter().max_by_key(|failure| failure.seq) else { return Ok(()) };
        let checks: BTreeSet<String> = failures.iter().flat_map(|failure| failure.checks.iter().cloned()).collect();
        let checks: Vec<String> = checks.into_iter().collect();
        let changed = match (latest.after.inline(), change.after.inline()) {
            (Some(before), Some(after)) => {
                changed_paths(before, after, &self.config.untrusted_paths(&change.entity), &self.seen_names(change)?)
            }
            _ if latest.after.to_value().same_as(&change.after.to_value()) => Vec::new(),
            // Only ref and digest are available, so we cannot tell which path changed.
            _ => vec!["$".into()],
        };
        let known = self.store.healing_lesson(self.tenant(), &change.policy, &checks)?;
        let mut lesson = match known {
            Some(lesson) => lesson,
            None => Lesson {
                id: new_id("les")?,
                policy: change.policy.clone(),
                entity: change.entity.clone(),
                kind: LessonKind::SelfHeal,
                checks,
                paths: Vec::new(),
                text: String::new(),
                hits: 0,
                status: LessonStatus::Active,
                author: change.editor.as_ref().unwrap_or(&change.requester).clone(),
                quotes: Vec::new(),
            },
        };
        lesson.hits += 1;
        lesson.paths = union(lesson.paths, changed);
        lesson.text = healing_text(&lesson.checks, &lesson.paths);
        Ok(self.store.put_lesson(self.tenant(), &lesson)?)
    }

    /// Field names seen by non-agents: those referenced in config, added by humans/services, or
    /// reviewed by an approver. Self-healing lessons are shown directly to every agent, so they
    /// must not carry agent-authored strings that no human has reviewed.
    fn seen_names(&self, change: &Change) -> Result<HashSet<String>> {
        let rules = self.current_policy(change).map(|settings| settings.rules.as_slice()).unwrap_or_default();
        let paths = self.config.untrusted_paths(&change.entity);
        let mentioned = rules.iter().flat_map(|rule| rule.mentions()).chain(paths.iter().flat_map(|path| path.segments()));
        let mut names: HashSet<String> = mentioned.map(String::from).collect();
        for (seen, is_original_known) in &self.store.seen_by_others(change)? {
            // Exclude untrusted regions so an agent cannot infer hidden field names.
            let [before, after] = [seen.before.as_ref(), seen.after.inline()].map(|content| {
                let mut content = content.cloned().unwrap_or(Value::Null);
                self.each_untrusted(&seen.entity, &mut content, &mut |_, value| *value = Value::Null);
                content
            });
            let mut found = HashSet::new();
            // External writes (with a receipt) have no known baseline, so the approver reviewed the whole payload.
            if seen.approved_by_other() && (*is_original_known || seen.receipt.is_some()) {
                changed_names(&before, &after, &mut found);
            } else if !seen.has_agent_text() && *is_original_known {
                added_names(&before, &after, &mut found);
            }
            names.extend(found.into_iter().map(String::from));
        }
        Ok(names)
    }

    pub(super) fn record_lesson(&self, note: &Note) -> Result<Value> {
        let policy = &self.policy_for(&note.entity)?.policy;
        let texts: Vec<&str> = note.checks.iter().chain([&note.text]).map(String::as_str).collect();
        // Agent-written notes cannot quote untrusted text the agent never saw.
        let quotes = if self.is_agent() { Vec::new() } else { self.quoted_words(policy, &texts)? };
        self.save_lesson(&Lesson {
            id: new_id("les")?,
            policy: policy.clone(),
            entity: note.entity.clone(),
            kind: LessonKind::Note,
            checks: note.checks.clone(),
            paths: Vec::new(),
            text: note.text.clone(),
            hits: 0,
            // Agent-authored notes require human approval before becoming active for future runs.
            status: if self.is_agent() { LessonStatus::Proposed } else { LessonStatus::Active },
            author: self.actor.name.clone(),
            quotes,
        })
    }

    pub(super) fn decide_lesson(&self, id: &str, decision: LessonDecision) -> Result<Value> {
        let found = self.store.lesson(self.tenant(), id)?;
        let mut lesson = found.ok_or_else(|| Fault::because(error::NOT_FOUND, "Lesson not found."))?;
        lesson.status = match (decision, lesson.status) {
            (LessonDecision::Approve, LessonStatus::Proposed) => LessonStatus::Active,
            (LessonDecision::Archive, LessonStatus::Proposed | LessonStatus::Active) => LessonStatus::Archived,
            _ => return fail(error::STATE),
        };
        self.save_lesson(&lesson)
    }

    fn save_lesson(&self, lesson: &Lesson) -> Result<Value> {
        self.store.put_lesson(self.tenant(), lesson)?;
        Ok(object([("lesson", self.visible_lesson(lesson)?)]))
    }

    pub(super) fn list_lessons(&self, entity: Option<&str>, status: Option<LessonStatus>, page: &Page) -> Result<Value> {
        let after = page.cursor.as_deref().unwrap_or_default();
        if !after.is_empty() && self.store.lesson(self.tenant(), after)?.is_none() {
            return Err(invalid("Invalid cursor.").into());
        }
        let policy = self.policy_name(entity);
        let mut found = self.store.page_of_lessons(self.tenant(), policy, status, after, page.limit + 1)?;
        let more = found.len() as i64 > page.limit;
        found.truncate(page.limit as usize);
        let cursor = found.last().filter(|_| more).map(|last| last.id.clone());
        Ok(object([("lessons", self.show_lessons(&found)?), ("cursor", cursor.into())]))
    }

    pub(super) fn active_lessons(&self, policy: &str) -> Result<Value> {
        self.show_lessons(&self.store.top_lessons(self.tenant(), policy, SHOWN_LESSONS)?)
    }

    fn show_lessons(&self, lessons: &[Lesson]) -> Result<Value> {
        Ok(Value::Arr(lessons.iter().map(|lesson| self.visible_lesson(lesson)).collect::<Result<_>>()?))
    }
}

/// Sorted union bounded by `MAX_BYTES` so a single lesson cannot grow unboundedly.
fn union(known: Vec<String>, new: Vec<String>) -> Vec<String> {
    let mut room = MAX_BYTES.saturating_sub(known.iter().map(|path| path.len() + 1).sum());
    let mut all: BTreeSet<String> = known.into_iter().collect();
    for path in new {
        let size = path.len() + 1;
        if size <= room && all.insert(path) {
            room -= size;
        }
    }
    all.into_iter().collect()
}

/// Built strictly from check names and paths, never from content values.
pub(super) fn healing_text(checks: &[String], paths: &[String]) -> String {
    let mut places = paths.iter().take(TEXT_PATHS).map(String::as_str).collect::<Vec<_>>().join(", ");
    if paths.len() > TEXT_PATHS {
        places += &format!(" ({} total)", paths.len());
    }
    let fix = match places.as_str() {
        "" => "passed after resubmitting unchanged".to_string(),
        "$" => "passed after replacing the entire content".to_string(),
        places => format!("passed after modifying {places}"),
    };
    format!("{} previously failed; {fix}.", checks.join(", ")).chars().take(TEXT_CHARS).collect()
}

//! Reusable code recipes: once the same program succeeds enough times, future calls only supply params.

use super::{Call, Result};
use crate::code::{without_remarks, WORD_CHARS};
use crate::config::{Config, Settings};
use crate::fields::invalid;
use crate::json::{fields_of, object, Value};
use crate::model::{Change, Recipe, Sample};
use crate::protocol::Page;
use crate::sqlite;
use crate::store::{Reuse, Store};

/// Number of recent successful samples retained per recipe (stored as the changes themselves).
pub(super) const SAMPLES: i64 = 10;
/// Maximum number of reuses listed in `state.context`; use `reuse.list` for the rest.
const SHOWN_REUSES: i64 = 20;

impl Call<'_> {
    /// Called after a change completes and is persisted as `done`. Returns the newly formed reuse id, if any.
    pub(super) fn learn_from(&self, change: &Change) -> Result<Option<String>> {
        let settings = self.current_policy(change).filter(|settings| settings.reuse_after > 0);
        let Some((settings, recipe)) = settings.zip(change.recipe.as_ref()) else { return Ok(None) };
        // Parameter keys must be visible to agents, so reject keys long enough to smuggle prose.
        if recipe.param_keys.iter().any(|key| key.chars().count() > WORD_CHARS) {
            return Ok(None);
        }
        let fingerprint = recipe.fingerprint();
        if self.store.completed_with(change, &fingerprint)? < settings.reuse_after
            || self.store.reuse_by_recipe(self.tenant(), &change.policy, &fingerprint)?.is_some()
        {
            return Ok(None);
        }
        // Rules may have tightened during accumulation; verify all samples still satisfy current rules.
        let samples = self.store.samples(self.tenant(), &change.policy, "", &fingerprint, SAMPLES)?;
        if !follows_rules(settings, &samples) {
            return Ok(None);
        }
        self.form_reuse(change, recipe, settings).map(Some)
    }

    pub(super) fn form_reuse(&self, change: &Change, recipe: &Recipe, settings: &Settings) -> Result<String> {
        let quotes = self.quotes_in_recipe(&change.policy, &recipe.code, &recipe.param_keys)?;
        Ok(self.store.put_reuse(change, recipe, &quotes, &settings.rules_fingerprint())?)
    }

    /// Retire the reuse that produced a change if that change is rejected, failed, or undone.
    pub(super) fn retire_reuse_of(&self, change: &Change) -> Result<()> {
        if let Some(reuse) = &change.reuse {
            self.store.retire_reuse(reuse)?;
        }
        Ok(())
    }

    pub(super) fn reuse_list(&self, entity: Option<&str>, page: &Page) -> Result<Value> {
        let after = page.cursor.as_deref().unwrap_or_default();
        if !after.is_empty() && self.store.reuse(self.tenant(), after)?.is_none() {
            return Err(invalid("Invalid cursor.").into());
        }
        let mut found = self.store.page_of_reuses(self.tenant(), self.policy_name(entity), after, page.limit + 1)?;
        let more = found.len() as i64 > page.limit;
        found.truncate(page.limit as usize);
        let cursor = found.last().filter(|_| more).map(|last| last.id.clone());
        Ok(object([("reuses", self.show_reuses(found)?), ("cursor", cursor.into())]))
    }

    /// Resolve the policy name for filtering; an entity with no matching policy maps to `""` so nothing matches.
    pub(super) fn policy_name(&self, entity: Option<&str>) -> Option<String> {
        entity.map(|entity| self.config.policy(entity).map(|settings| settings.policy.clone()).unwrap_or_default())
    }

    pub(super) fn active_reuses(&self, policy: &str) -> Result<Value> {
        self.show_reuses(self.store.newest_reuses(self.tenant(), policy, SHOWN_REUSES)?)
    }

    fn show_reuses(&self, reuses: Vec<Reuse>) -> Result<Value> {
        let mut shown = Vec::new();
        for reuse in reuses {
            let code = if self.is_agent() { without_remarks(&reuse.code) } else { reuse.code.clone() };
            let mut fields = fields_of([
                ("reuse", reuse.id.as_str().into()),
                ("policy", reuse.policy.as_str().into()),
                ("code", self.visible_quote(&code, &reuse.quotes).into()),
                ("paramKeys", reuse.param_keys.iter().map(|key| self.visible_quote(key, &reuse.quotes)).collect()),
                ("uses", self.store.uses_of(&reuse.id)?.into()),
                ("active", reuse.active.into()),
            ]);
            fields.extend(reuse.superseded_by.map(|new| ("supersededBy".to_string(), new.into())));
            shown.push(Value::Obj(fields));
        }
        Ok(Value::Arr(shown))
    }
}

/// Every sample's result must satisfy current rules (including delta rules). No samples means no proof.
pub(super) fn follows_rules(settings: &Settings, samples: &[Sample]) -> bool {
    let passes = |sample: &Sample| {
        settings.rules.iter().all(|rule| rule.problems(&sample.state, Some(&sample.result)).is_empty())
    };
    !samples.is_empty() && samples.iter().all(passes)
}

/// Called on startup: re-verify reuses whose rules fingerprint has changed, retiring any that fail.
pub fn recheck_reuses(config: &Config, store: &Store) -> sqlite::Result<()> {
    for settings in config.all() {
        let rules = settings.rules_fingerprint();
        let tx = store.read()?;
        let unproven = store.unproven_reuses(&settings.policy, &rules)?;
        tx.commit()?;
        for (tenant, id) in unproven {
            let tx = store.write()?;
            // Another process may have already retired it while we waited for the write lock.
            if let Some(reuse) = store.reuse(&tenant, &id)?.filter(|reuse| reuse.active) {
                let samples = store.samples(&tenant, &reuse.policy, &id, &reuse.fingerprint(), SAMPLES)?;
                if follows_rules(settings, &samples) {
                    store.prove_reuse(&id, &rules)?;
                } else {
                    store.retire_reuse(&id)?;
                }
            }
            tx.commit()?;
        }
    }
    Ok(())
}

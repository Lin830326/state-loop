//! Initial state import for empty engine-managed entities; rule violations are accepted and surfaced in `needsRepair`.

use super::changes::fingerprint;
use super::lifecycle::check_rules;
use super::{fail, Call, Result};
use crate::error;
use crate::json::{fields_of, object, Value};
use crate::model::{After, State};
use crate::policy;
use crate::protocol::Import;

impl Call<'_> {
    pub(super) fn import(&self, input: &Import) -> Result<Value> {
        let settings = self.policy_for(&input.entity)?;
        let content = self.accept_inline(&input.entity, &input.content)?;
        let submission = fingerprint(&input.entity, "0", &input.summary, object([("import", content.clone())]));
        if let Some(existing) = self.same_submission(settings, &input.entity, &input.key, &submission)? {
            return Ok(existing);
        }
        let (version, _) = self.store.state(self.tenant(), &input.entity)?;
        policy::may_import(settings, version).map_err(|fault| {
            if fault.code == error::STALE { fault.detail("currentVersion", version.to_string()) } else { fault }
        })?;
        if self.store.is_busy(self.tenant(), &input.entity, "")? {
            return fail(error::ENTITY_BUSY);
        }

        let mut change = self.blank(settings, &input.entity, &input.key, "0", After::Inline(content.clone()))?;
        change.imported = true;
        change.summary = input.summary.clone();
        change.first_submission = Some(submission);
        change.checks = check_rules(settings, None, Some(&content));
        change.new_version = Some("1".into());
        change.digest = change.compute_digest();
        self.store.insert(&mut change)?;
        self.register_references(&change.entity, &content)?;
        self.store.put_state(self.tenant(), &change.entity, 1, &content)?;
        let data = [("digest", change.digest.as_str().into()), ("newVersion", "1".into())];
        self.step(&mut change, State::Done, "imported", fields_of(data))?;
        self.save_and_show(&change)
    }
}

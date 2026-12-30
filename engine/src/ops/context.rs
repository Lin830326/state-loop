//! Atomic snapshot of everything needed to work on an entity: state, policy, reuses, lessons, and open changes.

use super::{Call, Result};
use crate::config::Settings;
use crate::json::{fields_of, object, Value};
use crate::stages::describe;

impl Call<'_> {
    pub(super) fn context(&self, entity: &str) -> Result<Value> {
        let mut context = self.read_state(entity)?;
        let (policy, reuses, lessons) = match self.config.policy(entity) {
            None => (Value::Null, Value::Arr(Vec::new()), Value::Arr(Vec::new())),
            Some(policy) => (
                policy_value(policy),
                self.active_reuses(&policy.policy)?,
                self.active_lessons(&policy.policy)?,
            ),
        };
        let open = self.store.open_changes(self.tenant(), entity, self.now)?.into_iter().map(|[id, state, requester]| {
            object([("change", id.into()), ("state", state.into()), ("requester", requester.into())])
        });
        let paths = self.config.untrusted_paths(entity);
        let extract = self.config.extractable(entity).map(|(_, source)| source.clone());
        let hidden = object([
            ("paths", paths.iter().map(|path| path.text()).collect()),
            ("extract", Value::Arr(extract.collect())),
        ]);
        if let Value::Obj(fields) = &mut context {
            fields.extend(fields_of([
                ("policy", policy),
                ("reuses", reuses),
                ("lessons", lessons),
                ("open", Value::Arr(open.collect())),
            ]));
            fields.extend((!paths.is_empty()).then(|| ("untrusted".to_string(), hidden)));
        }
        Ok(context)
    }
}

fn policy_value(policy: &Settings) -> Value {
    let approval = &policy.approval;
    object([
        ("entity", policy.policy.as_str().into()),
        ("execution", if policy.engine { "engine" } else { "worker" }.into()),
        ("rules", policy.rules_value()),
        ("hostChecks", policy.host_checks.clone().into()),
        (
            "approval",
            object([
                ("count", approval.count().into()),
                ("stages", describe(approval.stages.iter(), |stage| ("mayBeWaived", stage.unless.is_some().into()))),
                ("excludeRequester", approval.exclude_requester.into()),
                ("ttlMs", approval.ttl_ms.into()),
                // Expose only whether a waiver exists, never the threshold, so agents cannot split changes to evade approval.
                ("mayBeWaived", approval.may_be_waived().into()),
            ]),
        ),
        ("maxRevisions", policy.max_revisions.into()),
        ("allowCode", policy.allow_code.into()),
        ("reuseAfter", policy.reuse_after.into()),
        ("undo", policy.undo_mode.label().into()),
    ])
}

//! Self-governance for rules: initial recording, submission, loosening detection, and break-glass recovery.
//!
//! Rules are stored as an entity under tenant `""`. Actors authorized to view or decide rule changes
//! operate on that tenant via the same change lifecycle as ordinary entities.

use std::sync::Arc;

use super::lifecycle::issue;
use super::{Call, Result};
use crate::config::{Config, Looser, RuleMode, Settings, RULES};
use crate::error::{self, Fault};
use crate::json::{fields_of, Object, Value};
use crate::model::{After, Change, Check, State, Verdict};
use crate::policy;
use crate::present::quoted;
use crate::protocol::Actor;
use crate::sqlite;
use crate::store::{ReadOnlyStore, Store};

/// Tenant that holds rules. Envelopes and CLI flags reject empty tenants, isolating it from normal callers.
pub const TENANT: &str = "";
/// Maximum number of loosening warnings listed individually.
const MAX_LISTED: usize = 100;

/// Active ruleset.
#[derive(Clone)]
pub struct Rules {
    /// Ledger version (0 means not yet recorded in the ledger; using startup config file).
    pub version: i64,
    pub config: Arc<Config>,
}

impl Rules {
    /// Load active rules from the ledger, or `None` if none have been recorded yet.
    pub fn kept(store: &Store) -> std::result::Result<Option<Rules>, Fault> {
        Rules::read(store.state(TENANT, RULES)?)
    }

    /// Parse stored version and content from the ledger.
    pub fn read((version, content): (i64, Value)) -> std::result::Result<Option<Rules>, Fault> {
        if version == 0 {
            return Ok(None);
        }
        let config = Config::read(content).map_err(|fault| {
            let why = format!("Ledger rules (v{version}) cannot be read by this engine; upgrade the engine: {}", fault.message);
            Fault::because(error::LEDGER_NEWER, why)
        })?;
        Ok(Some(Rules { version, config: Arc::new(config) }))
    }

    /// True if the ledger is still at this exact rules version.
    pub fn are_current(&self, store: &Store) -> sqlite::Result<bool> {
        Ok(self.version > 0 && store.version(TENANT, RULES)? == self.version)
    }
}

pub fn has_rules(store: &ReadOnlyStore) -> sqlite::Result<bool> {
    Ok(store.version(TENANT, RULES)? > 0)
}

/// Map an actor to the same identity on the rules tenant.
pub fn on_their_side(actor: &Actor) -> Actor {
    Actor { tenant: TENANT.into(), ..actor.clone() }
}

pub(super) fn is_on_rules(tenant: &str) -> bool {
    tenant == TENANT
}

/// One-line startup notice when the config file differs from or cannot replace the active ledger rules.
pub fn notice(store: &Store, rules: &Rules, file: &std::result::Result<Config, String>, now: i64) -> sqlite::Result<Option<String>> {
    let version = rules.version;
    let file = match file {
        Err(problem) => return Ok(Some(format!("{problem} Running with ledger rules v{version}."))),
        Ok(file) if file.source.same_as(&rules.config.source) => return Ok(None),
        Ok(file) => file,
    };
    let waiting = store.pending_changes(TENANT, now, 0, Some(RULES), 1)?.pop().filter(|change| asks_for(change, file));
    Ok(Some(match waiting {
        Some(waiting) => format!("Config file rules are pending approval ({}); running with active v{version}.", waiting.id),
        None => differs(version),
    }))
}

pub fn differs(version: i64) -> String {
    format!("Config file differs from active rules; running with active v{version}. Run `rules apply` to apply the config file.")
}

/// True if `change` proposes the exact rules in `file`.
pub fn asks_for(change: &Change, file: &Config) -> bool {
    change.after.inline().is_some_and(|content| content.same_as(&file.source))
}

/// Compare `old` and `new` configs, returning loosening warnings and whether approval is required.
pub fn compare(old: &Config, new: &Config) -> (Vec<Value>, bool) {
    let (looser, moves) = (new.looser_than(old), new.moves_rule_approval(old));
    let is_needed = match old.rule_changes.mode {
        RuleMode::Direct => false,
        RuleMode::Loosening => moves || !looser.is_empty(),
        RuleMode::All => true,
    };
    (warnings(&looser, moves), is_needed)
}

fn warnings(looser: &[Looser], moves: bool) -> Vec<Value> {
    let warn = |message: String, entity: Option<&str>| issue("looser", false, &message, entity);
    let listed = looser.iter().take(MAX_LISTED);
    let mut found: Vec<Value> = listed.map(|one| warn(format!("Loosening: {}", one.what), Some(&one.entity))).collect();
    if looser.len() > MAX_LISTED {
        found.push(warn(format!("{} more loosening changes not listed", looser.len() - MAX_LISTED), None));
    }
    if moves {
        found.push(warn("Changes who approves rule changes; any change to rule approvers requires approval".into(), Some("ruleChanges")));
    }
    found
}

/// Record `file` as v1 if the ledger has no rules yet. Returns `false` if another process recorded v1 first.
pub fn record_first(file: &Config, store: &Store, now: i64) -> Result<bool> {
    let tx = store.write()?;
    if store.version(TENANT, RULES)? > 0 {
        return Ok(false);
    }
    Call::new(file, store, &Actor::engine(TENANT), now, None).record_as_first("")?;
    tx.commit()?;
    Ok(true)
}

/// Result of submitting a config file via `rules apply`.
pub struct Submitted {
    pub outcome: Outcome,
    /// Currently active ruleset after submission.
    pub rules: Rules,
    /// Previously pending rule change that was voided by this submission, if any.
    pub dropped: Option<String>,
}

pub enum Outcome {
    /// Recorded as v1.
    First,
    /// Identical to active rules.
    Same,
    InForce,
    Waiting(Box<Change>),
    /// Identical rules are already pending approval; not re-submitted.
    StillWaiting(Box<Change>),
}

/// Submit a config file. `actor` must have an empty tenant.
pub fn submit(store: &Store, file: Arc<Config>, actor: &Actor, now: i64, note: &str) -> Result<Submitted> {
    let tx = store.write()?;
    let Some(rules) = Rules::kept(store)? else {
        Call::new(&file, store, actor, now, None).record_as_first(note)?;
        tx.commit()?;
        return Ok(Submitted { outcome: Outcome::First, rules: Rules { version: 1, config: file }, dropped: None });
    };
    let (outcome, dropped) = Call::new(&rules.config, store, actor, now, None).submit_rules(rules.version, &file, note)?;
    tx.commit()?;
    let is_new = matches!(outcome, Outcome::InForce);
    let rules = if is_new { Rules { version: rules.version + 1, config: file } } else { rules };
    Ok(Submitted { outcome, rules, dropped })
}

/// Break-glass recovery when rule approvers are unavailable: replace only `ruleChanges` from `file`,
/// leaving all other policies untouched. `seen` is the version the operator reviewed; returns the new version.
pub fn recover(store: &Store, file: &Config, actor: &Actor, now: i64, reason: &str, seen: i64) -> Result<i64> {
    let tx = store.write()?;
    let rules = Rules::kept(store)?.filter(|rules| rules.version == seen);
    let rules = rules.ok_or_else(|| Fault::because(error::STALE, "Rules were just updated; please try again."))?;
    Call::new(&rules.config, store, actor, now, None).replace_rule_approval(seen, file, reason)?;
    tx.commit()?;
    Ok(seen + 1)
}

impl<'a> Call<'a> {
    /// Returns a `Call` bound to the rules tenant for actors permitted to see rule changes.
    pub(super) fn on_rules(&self) -> Option<Call<'_>> {
        self.rules_actor.as_ref().map(|actor| Call::new(self.config, self.store, actor, self.now, None))
    }

    /// If `id` is a rule change visible to this actor, return a `Call` on the rules tenant.
    pub(super) fn rules_with(&self, id: &str) -> Result<Option<Call<'_>>> {
        let Some(rules) = self.on_rules() else { return Ok(None) };
        Ok(self.store.change(TENANT, id)?.map(|_| rules))
    }

    pub(super) fn is_on_rules(&self) -> bool {
        is_on_rules(self.tenant())
    }

    pub(super) fn policy(&self, entity: &str) -> Option<&'a Settings> {
        if self.is_on_rules() { Some(&self.config.rule_changes.settings) } else { self.config.policy(entity) }
    }

    /// Diff the proposed rules against the active config to compute loosening warnings and required approvals.
    pub(super) fn examine_rules(&self, change: &mut Change, settings: &Settings) -> Result<()> {
        let (issues, is_needed) = compare(self.config, &proposed(change)?);
        change.before = Some(self.config.source.clone());
        change.checks = vec![Check { name: "looser".into(), verdict: Verdict::Passed, issues }];
        change.approvals_required = 0;
        if is_needed {
            policy::has_approvers(change, settings)?;
            change.approvals_required = settings.plan(change).iter().map(|stage| stage.count).sum();
        }
        Ok(())
    }

    /// Re-verify against the current active rules immediately before writing.
    pub(super) fn may_write_rules(&self, change: &Change, version: i64) -> Result<()> {
        Ok(policy::may_change_rules(self.actor, change, self.config, &proposed(change)?, version, false)?)
    }

    fn new_rules(&self, version: i64, content: Value, note: &str) -> Result<Change> {
        let settings = &self.config.rule_changes.settings;
        let blank = self.blank(settings, RULES, "", &version.to_string(), After::Inline(content))?;
        let mut change = Change { key: blank.id.clone(), summary: note.into(), terms: settings.terms().into(), ..blank };
        change.digest = change.compute_digest();
        Ok(change)
    }

    fn record_as_first(&self, note: &str) -> Result<()> {
        let mut change = self.new_rules(0, self.config.source.clone(), note)?;
        change.imported = true;
        change.new_version = Some("1".into());
        policy::may_change_rules(self.actor, &change, self.config, self.config, 0, false)?;
        self.store.insert(&mut change)?;
        self.store.put_state(TENANT, RULES, 1, &self.config.source)?;
        let data = [("digest", change.digest.as_str().into()), ("newVersion", "1".into())];
        self.step(&mut change, State::Done, "imported", fields_of(data))?;
        Ok(self.store.update(&change)?)
    }

    fn submit_rules(&self, version: i64, file: &Config, note: &str) -> Result<(Outcome, Option<String>)> {
        let waiting = self.waiting_rules()?;
        if file.source.same_as(&self.config.source) {
            let Some(mut waiting) = waiting else { return Ok((Outcome::Same, None)) };
            self.cancel_open(&mut waiting, "Config file reverted to active rules")?;
            self.store.update(&waiting)?;
            return Ok((Outcome::Same, Some(waiting.id)));
        }
        if let Some(waiting) = waiting.filter(|waiting| asks_for(waiting, file)) {
            return Ok((Outcome::StillWaiting(waiting.into()), None));
        }
        if note.is_empty() {
            let refused = self.store.rejected(TENANT, RULES, &version.to_string())?;
            if let Some(refused) = refused.iter().find(|change| asks_for(change, file)) {
                return Err(self.already_refused(refused)?.into());
            }
        }
        let mut change = self.new_rules(version, file.source.clone(), note)?;
        let dropped = self.propose_rules(&mut change)?;
        self.examine(&mut change, &self.config.rule_changes.settings)?;
        self.store.update(&change)?;
        let outcome = if change.state == State::Done { Outcome::InForce } else { Outcome::Waiting(change.into()) };
        Ok((outcome, dropped))
    }

    fn waiting_rules(&self) -> Result<Option<Change>> {
        self.settle_lapsed()?;
        Ok(self.store.pending_changes(TENANT, self.now, 0, Some(RULES), 1)?.pop())
    }

    /// Insert the new rule change and supersede any previously pending one so at most one is pending at a time.
    fn propose_rules(&self, change: &mut Change) -> Result<Option<String>> {
        let waiting = self.waiting_rules()?;
        self.store.insert(change)?;
        let data = [
            ("to", State::Draft.label().into()),
            ("digest", change.digest.as_str().into()),
            ("baseVersion", change.base_version.as_str().into()),
        ];
        self.log(change, "proposed", fields_of(data))?;
        let Some(mut waiting) = waiting else { return Ok(None) };
        waiting.superseded_by = Some(change.id.clone());
        self.step(&mut waiting, State::Voided, "superseded", fields_of([("by", change.id.as_str().into())]))?;
        self.store.update(&waiting)?;
        Ok(Some(waiting.id))
    }

    /// Prevent automated deployments from repeatedly re-prompting approvers with identical rejected rules.
    fn already_refused(&self, change: &Change) -> Result<Fault> {
        let event = self.store.last_progress(&change.id)?.ok_or_else(|| Fault::internal("Rejection event not recorded."))?;
        let why = event.data.get("reason").and_then(Value::as_str).unwrap_or_default();
        let message = format!("The same rules were just rejected by {}: {}. Add --note to explain and resubmit.", event.actor, quoted(why));
        Ok(Fault::because(error::ALREADY_DECIDED, message))
    }

    fn replace_rule_approval(&self, version: i64, file: &Config, reason: &str) -> Result<()> {
        let mut change = self.new_rules(version, self.config.with_rule_approval_of(file), reason)?;
        policy::may_change_rules(self.actor, &change, self.config, &proposed(&change)?, version, true)?;
        self.propose_rules(&mut change)?;
        self.step(&mut change, State::Approved, "approved", Object::new())?;
        self.write(&mut change, version, self.config.source.clone(), "recovered")?;
        Ok(self.store.update(&change)?)
    }
}

fn proposed(change: &Change) -> Result<Config> {
    let content = change.after.inline().ok_or_else(|| Fault::internal("Rule change has no inline content."))?;
    Ok(Config::read(content.clone())?)
}

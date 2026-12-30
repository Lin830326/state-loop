//! Policy configuration parser. Rejects any unknown or malformed field rather than running with broken config.

mod compare;

pub use compare::Looser;

use std::collections::HashSet;

use crate::error::Fault;
use crate::fields::{invalid, Fields, Result};
use crate::json::{self, fields_of, object, Value};
use crate::model::Change;
use crate::path::{Path, Step};
use crate::protocol::{Actor, Kind, Shape, CONTENT_DEPTH};
use crate::rules::{Condition, Rule};
use crate::stages::{can_be_filled, Stage};

/// Upper bound on checks and approvals, matching the A-Lang gate bounds.
const MAX_COUNT: i64 = 1000;
pub const MAX_SAFE: i64 = (1 << 53) - 1;
/// Maximum approval TTL (100 years).
const MAX_TTL_MS: i64 = 100 * 366 * 86_400_000;
/// Maximum timestamp so `now + ttl_ms` always stays within IEEE-754 safe integer range.
pub const MAX_NOW: i64 = MAX_SAFE - MAX_TTL_MS;
/// Reserved entity name for ledger-stored rules; ordinary policies cannot match it.
pub const RULES: &str = "state-loop/rules";
/// Default approval TTL for rule changes (7 days).
const RULES_TTL_MS: i64 = 7 * 86_400_000;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum UndoMode {
    Restore,
    Compensate,
    None,
}

impl UndoMode {
    const LABELS: [(&'static str, UndoMode); 3] =
        [("restore", UndoMode::Restore), ("compensate", UndoMode::Compensate), ("none", UndoMode::None)];

    pub fn label(self) -> &'static str {
        Self::LABELS.iter().find(|(_, mode)| *mode == self).expect("every undo mode has a label").0
    }
}

#[derive(Clone, Debug)]
pub struct Approval {
    /// Ordered approval stages; empty means no approval required.
    pub stages: Vec<Stage>,
    pub exclude_requester: bool,
    pub ttl_ms: i64,
    /// Allows in-chat approval prompts; only affects prompting channel, excluded from policy terms digest.
    pub in_chat: bool,
    unless: Option<Condition>,
    /// Serialized approval terms included in the policy fingerprint.
    terms: Value,
}

#[derive(Debug)]
pub struct Settings {
    /// Verbatim `entity` pattern from config, used as the policy identifier.
    pub policy: String,
    /// `true` when engine manages state; `false` when an external worker executes changes.
    pub engine: bool,
    pub rules: Vec<Rule>,
    pub host_checks: Vec<String>,
    pub approval: Approval,
    pub undo_mode: UndoMode,
    pub undo_approval: Approval,
    /// Fallback approver stage when an undo requires another approver but `undo.approval` is empty.
    undo_guard: Stage,
    pub max_revisions: i64,
    pub allow_code: bool,
    pub reuse_after: i64,
    pub allow_import: bool,
    terms: String,
}

#[derive(Debug)]
struct Untrusted {
    entity: String,
    paths: Vec<Path>,
    agent_writes: bool,
    /// Allowed extraction schemas paired with their original JSON representation.
    extract: Vec<(Shape, Value)>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RuleMode {
    Direct,
    Loosening,
    All,
}

impl RuleMode {
    const LABELS: [(&'static str, RuleMode); 3] =
        [("direct", RuleMode::Direct), ("loosening", RuleMode::Loosening), ("all", RuleMode::All)];

    pub fn label(self) -> &'static str {
        Self::LABELS.iter().find(|(_, mode)| *mode == self).expect("every rule mode has a label").0
    }
}

#[derive(Debug)]
pub struct RuleChanges {
    pub mode: RuleMode,
    /// Tenant whose approvers handle rule changes; `None` restricts approval to the local terminal CLI.
    pub tenant: Option<String>,
    pub settings: Settings,
}

#[derive(Debug)]
pub struct Config {
    pub source: Value,
    pub rule_changes: RuleChanges,
    settings: Vec<Settings>,
    untrusted: Vec<Untrusted>,
    untrusted_fingerprint: String,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config> {
        Config::read(json::parse(text).map_err(Fault::from)?)
    }

    pub fn read(source: Value) -> Result<Config> {
        if source.depth() > CONTENT_DEPTH {
            return Err(invalid(format!("config nesting exceeds {CONTENT_DEPTH} levels")));
        }
        let mut fields = Fields::of(source.clone(), "config")?;
        let rule_changes = RuleChanges::read(fields.take("ruleChanges"))?;
        let settings = fields.list("policies")?.into_iter().map(Settings::read).collect::<Result<Vec<_>>>()?;
        let untrusted = fields.list("untrusted")?.into_iter().map(Untrusted::read).collect::<Result<Vec<_>>>()?;
        let places = untrusted.iter().map(|u| [&u.entity[..]].into_iter().chain(u.paths.iter().map(Path::text)).collect());
        // Bump this version tag whenever untrusted-path matching changes so existing states reindex.
        let how = if untrusted.is_empty() { None } else { Some(2.into()) };
        let untrusted_fingerprint = Value::Arr(places.chain(how).collect()).fingerprint();
        if settings.is_empty() {
            return Err(fields.wrong("policies", "must have at least one policy"));
        }
        fields.end()?;
        distinct("policy entity", settings.iter().map(|settings| settings.policy.clone()))?;
        if settings.iter().any(|settings| settings.policy == RULES) {
            return Err(invalid(format!("policy entity cannot be {RULES}; configure rule approvals under ruleChanges")));
        }
        let config = Config { source, rule_changes, settings, untrusted, untrusted_fingerprint };
        config.keep_names_hidden()?;
        Ok(config)
    }

    /// Disallows `only_fields` under untrusted paths so error messages cannot leak untrusted key names.
    fn keep_names_hidden(&self) -> Result<()> {
        for settings in &self.settings {
            let hidden = self.untrusted_paths_under(&settings.policy);
            let shows = settings.rules.iter().find(|rule| {
                let place: Vec<&str> = rule.path().segments().collect();
                rule.names_fields() && hidden.iter().any(|path| path.covers(&place).is_some())
            });
            if let Some(rule) = shows {
                return Err(invalid(format!("policy {} rule {}: only_fields cannot be used inside an untrusted path", settings.policy, rule.name)));
            }
        }
        Ok(())
    }

    pub fn all(&self) -> &[Settings] {
        &self.settings
    }

    /// Returns the most specific matching policy (exact match first, then longest prefix); never matches `RULES`.
    pub fn policy(&self, entity: &str) -> Option<&Settings> {
        closest(self.settings.iter().filter(|settings| covers(&settings.policy, entity) && entity != RULES))
    }

    /// True if `actor` is a human rule approver in the configured tenant (or at the local terminal when unset).
    pub fn shows_rules_to(&self, actor: &Actor) -> bool {
        let RuleChanges { tenant, settings, .. } = &self.rule_changes;
        let is_there = tenant.as_ref().map_or(actor.at_terminal, |tenant| actor.tenant == *tenant);
        let is_there = is_there && !actor.tenant.is_empty();
        actor.kind == Kind::Human && is_there && settings.approval.stages.iter().any(|stage| stage.admits(actor))
    }

    pub fn untrusted_fingerprint(&self) -> &str {
        &self.untrusted_fingerprint
    }

    /// Untrusted paths covering `entity`, sorted shallowest first.
    pub fn untrusted_paths(&self, entity: &str) -> Vec<&Path> {
        let mut paths: Vec<&Path> = Vec::new();
        for path in self.untrusted.iter().filter(|u| covers(&u.entity, entity)).flat_map(|u| &u.paths) {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        paths.sort_by_key(|path| path.len());
        paths
    }

    pub fn untrusted_paths_under(&self, policy: &str) -> Vec<&Path> {
        let name = |pattern: &str| pattern.trim_end_matches('*').to_string();
        let overlaps = |u: &&Untrusted| covers(policy, &name(&u.entity)) || covers(&u.entity, &name(policy));
        self.untrusted.iter().filter(overlaps).flat_map(|u| &u.paths).collect()
    }

    /// True only if every matching untrusted rule covering `place` permits `agentWrites`.
    pub fn agent_may_write(&self, entity: &str, place: &[Step], value: &Value) -> bool {
        let covering = self.untrusted.iter().filter(|u| covers(&u.entity, entity));
        covering.filter(|u| u.paths.iter().any(|path| path.lands_on(place, value))).all(|u| u.agent_writes)
    }

    pub fn extracts(&self) -> bool {
        self.untrusted.iter().any(|untrusted| !untrusted.extract.is_empty())
    }

    pub fn extractable<'a>(&'a self, entity: &'a str) -> impl Iterator<Item = &'a (Shape, Value)> {
        self.untrusted.iter().filter(move |u| covers(&u.entity, entity)).flat_map(|u| &u.extract)
    }
}

impl Untrusted {
    fn read(value: Value) -> Result<Untrusted> {
        let mut fields = Fields::of(value, "untrusted")?;
        let entity = fields.text("entity", 1..=256)?;
        let mut paths = Vec::new();
        for text in fields.texts("paths")? {
            let path = Path::parse(&text).ok_or_else(|| fields.wrong("paths", "contains an empty segment"))?;
            if path.len() == 0 {
                return Err(fields.wrong("paths", "cannot be root $, which would hide the entire entity"));
            }
            paths.push(path);
        }
        if paths.is_empty() {
            return Err(fields.wrong("paths", "must have at least one path"));
        }
        let agent_writes = fields.flag("agentWrites", false)?;
        let shapes = fields.list("extract")?.into_iter().map(|shape| Ok((Shape::read(shape.clone())?, shape)));
        let extract = shapes.collect::<Result<_>>()?;
        fields.end()?;
        Ok(Untrusted { entity, paths, agent_writes, extract })
    }
}

impl RuleChanges {
    pub fn text(&self) -> String {
        let when = match self.mode {
            RuleMode::Direct => return "no approval required; takes effect immediately".into(),
            RuleMode::Loosening => "approval required when loosening",
            RuleMode::All => "approval required for every change",
        };
        let approval = &self.settings.approval;
        let place = self.tenant.as_ref().map_or("approval CLI only".to_string(), |tenant| format!("tenant {tenant}"));
        let own = if approval.exclude_requester { ", cannot self-approve" } else { "" };
        format!("{when}, {} ({place}, expires in {}{own})", approval.by_whom(), span(approval.ttl_ms))
    }

    fn read(value: Option<Value>) -> Result<RuleChanges> {
        let mut fields = Fields::of(value.unwrap_or_else(|| Value::Obj(Vec::new())), "ruleChanges")?;
        let mode = if fields.has("mode") { fields.choice("mode", &RuleMode::LABELS)? } else { RuleMode::Loosening };
        let tenant = fields.maybe_text("tenant", 1..=256)?;
        let mut approval = Fields::of(fields.take("approval").unwrap_or_else(|| Value::Obj(Vec::new())), "ruleChanges.approval")?;
        fields.end()?;
        if approval.has("inChat") {
            return Err(approval.wrong("inChat", "is not allowed; rule changes must be approved via CLI or approval UI"));
        }
        if !["count", "people", "roles", "stages"].iter().any(|name| approval.has(name)) {
            approval.put("count", 1.into());
        }
        approval.put("excludeRequester", false.into());
        approval.put("ttlMs", RULES_TTL_MS.into());
        let policy = [("entity", RULES.into()), ("execution", "engine".into()), ("maxRevisions", 0.into()), ("approval", approval.rest())];
        let settings = Settings::read(object(policy)).map_err(|fault| invalid(format!("ruleChanges: {}", fault.message)))?;
        if settings.approval.stages.is_empty() {
            return Err(invalid("ruleChanges.approval.count cannot be 0; set mode to direct instead"));
        }
        if settings.approval.may_be_waived() || settings.approval.stages.iter().any(|stage| stage.unless.is_some()) {
            return Err(invalid("ruleChanges.approval cannot use unless"));
        }
        Ok(RuleChanges { mode, tenant, settings })
    }
}

fn span(ms: i64) -> String {
    let units = [(86_400_000, "d"), (3_600_000, "h"), (60_000, "m"), (1_000, "s"), (1, "ms")];
    let (size, name) = units.into_iter().find(|(size, _)| ms % size == 0).unwrap_or((1, "ms"));
    format!("{}{name}", ms / size)
}

fn closest<'a>(covering: impl Iterator<Item = &'a Settings>) -> Option<&'a Settings> {
    covering.max_by_key(|settings| (!settings.policy.ends_with('*'), settings.policy.len()))
}

fn covers(pattern: &str, entity: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => entity.starts_with(prefix),
        None => entity == pattern,
    }
}

impl Settings {
    fn read(value: Value) -> Result<Settings> {
        let mut fields = Fields::of(value, "policy")?;
        let policy = fields.text("entity", 1..=256)?;
        let engine = fields.choice("execution", &[("engine", true), ("worker", false)])?;
        let rules =
            fields.list("rules")?.into_iter().map(|rule| Rule::read(rule, "rule")).collect::<Result<Vec<_>>>()?;
        let host_checks = fields.texts("hostChecks")?;
        let (undo_mode, undo_approval) = match fields.take("undo") {
            None => (UndoMode::None, Approval::none()),
            Some(undo) => read_undo(undo)?,
        };
        let approval = Approval::read(fields.take("approval"))?;
        let guards = if undo_approval.stages.is_empty() { &approval } else { &undo_approval };
        let mut settings = Settings {
            undo_guard: Stage::any_of(&guards.stages),
            approval,
            max_revisions: fields.maybe_int("maxRevisions", 0..=MAX_SAFE)?.unwrap_or(5),
            allow_code: fields.flag("allowCode", false)?,
            reuse_after: fields.maybe_int("reuseAfter", 0..=MAX_SAFE)?.unwrap_or(0),
            allow_import: fields.flag("allowImport", false)?,
            policy,
            engine,
            rules,
            host_checks,
            undo_mode,
            undo_approval,
            terms: String::new(),
        };
        fields.end()?;
        settings.validate()?;
        settings.terms = object([
            ("engine", settings.engine.into()),
            ("rules", settings.rules_value()),
            ("hostChecks", settings.host_checks.clone().into()),
            ("approval", settings.approval.terms.clone()),
            ("undo", settings.undo_mode.label().into()),
            ("undoApproval", settings.undo_approval.terms.clone()),
        ])
        .fingerprint();
        Ok(settings)
    }

    fn validate(&self) -> Result<()> {
        let fits = match self.undo_mode {
            UndoMode::Restore => self.engine,
            UndoMode::Compensate => !self.engine,
            UndoMode::None => true,
        };
        let wrong = |what: &str| Err(invalid(format!("policy {}: {what}", self.policy)));
        if !fits {
            return wrong("undo.mode does not match execution");
        }
        if !self.engine && (self.allow_code || self.reuse_after > 0 || self.allow_import) {
            return wrong("allowCode, reuseAfter, and allowImport require execution: engine");
        }
        if self.reuse_after > 0 && !self.allow_code {
            return wrong("reuseAfter > 0 requires allowCode: true");
        }
        if !self.engine && self.rules.iter().any(Rule::compares_versions) {
            return wrong("rules comparing current content require execution: engine");
        }
        if self.host_checks.iter().any(String::is_empty) {
            return wrong("hostChecks contains an empty name");
        }
        if self.rules.len() + self.host_checks.len() > MAX_COUNT as usize {
            return wrong("too many checks");
        }
        distinct("rules.name", self.rules.iter().map(|rule| rule.name.clone()))?;
        distinct("hostChecks", self.host_checks.iter().cloned())
    }

    pub fn terms(&self) -> &str {
        &self.terms
    }

    pub fn asks_in_chat(&self) -> bool {
        self.approval.in_chat || self.undo_approval.in_chat
    }

    pub fn approval_of(&self, undo: bool) -> &Approval {
        if undo { &self.undo_approval } else { &self.approval }
    }

    /// Ordered stages for `change`; `unless` does not apply to reference-only (`ref`+`sha256`) content.
    pub fn plan(&self, change: &Change) -> Vec<&Stage> {
        let plan = self.approval_of(change.undo_of.is_some()).plan(change.after.inline());
        if plan.is_empty() && change.needs_other_approver { vec![&self.undo_guard] } else { plan }
    }

    pub fn rules_fingerprint(&self) -> String {
        self.rules_value().fingerprint()
    }

    pub fn rules_value(&self) -> Value {
        Value::Arr(self.rules.iter().map(|rule| rule.source.clone()).collect())
    }
}

fn read_undo(value: Value) -> Result<(UndoMode, Approval)> {
    let mut fields = Fields::of(value, "undo")?;
    let mode = if fields.has("mode") { fields.choice("mode", &UndoMode::LABELS)? } else { UndoMode::None };
    let approval = Approval::read(fields.take("approval"))?;
    fields.end()?;
    Ok((mode, approval))
}

impl Approval {
    pub fn text(&self) -> String {
        let stages = self.stages.iter().map(Stage::text).collect::<Vec<_>>().join(", then ");
        let unless = self.unless.as_ref().map(|unless| format!(" (not required if {})", unless.text())).unwrap_or_default();
        if stages.is_empty() { "no approval required".into() } else { stages + &unless }
    }

    pub fn by_whom(&self) -> String {
        format!("approved by {}", self.text())
    }

    pub fn may_be_waived(&self) -> bool {
        self.unless.is_some()
    }

    fn none() -> Approval {
        Approval { stages: Vec::new(), exclude_requester: true, ttl_ms: 86_400_000, in_chat: false, unless: None, terms: Value::Null }.sealed(Value::Null, Vec::new())
    }

    /// Preserves the legacy fingerprint shape when no stage/people/roles are set so open changes do not re-check on upgrade.
    fn sealed(mut self, unless: Value, who: json::Object) -> Approval {
        let mut terms = fields_of([
            ("count", self.count().into()),
            ("excludeRequester", self.exclude_requester.into()),
            ("ttlMs", self.ttl_ms.into()),
            ("unless", unless),
        ]);
        terms.extend(who);
        self.terms = Value::Obj(terms);
        self
    }

    pub fn count(&self) -> i64 {
        self.stages.iter().map(|stage| stage.count).sum()
    }

    fn read(value: Option<Value>) -> Result<Approval> {
        let default = Approval::none();
        let Some(value) = value else { return Ok(default) };
        let mut fields = Fields::of(value, "approval")?;
        let who = ["stages", "people", "roles"].iter().filter_map(|name| Some((name.to_string(), fields.get(name)?.clone())));
        let who = who.collect();
        let stages = if fields.has("stages") {
            read_stages(&mut fields)?
        } else {
            let only = Stage::read(&mut fields, MAX_COUNT, 0)?;
            if only.count > 0 { vec![only] } else { Vec::new() }
        };
        let source = fields.get("unless").cloned().unwrap_or(Value::Null);
        let approval = Approval {
            stages,
            exclude_requester: fields.flag("excludeRequester", default.exclude_requester)?,
            ttl_ms: fields.maybe_int("ttlMs", 1..=MAX_TTL_MS)?.unwrap_or(default.ttl_ms),
            in_chat: fields.flag("inChat", default.in_chat)?,
            unless: read_unless(&mut fields)?,
            terms: Value::Null,
        };
        // Reject impossible stage graphs where distinct approvers cannot fill all slots.
        if !can_be_filled(&approval.stages.iter().collect::<Vec<_>>(), 0, |_| true) {
            return Err(fields.wrong("people", "too few distinct people: each person can approve only once"));
        }
        fields.end()?;
        Ok(approval.sealed(source, who))
    }

    fn plan(&self, content: Option<&Value>) -> Vec<&Stage> {
        let is_met = |unless: &Option<Condition>| unless.as_ref().zip(content).is_some_and(|(unless, content)| unless.is_met(content));
        if is_met(&self.unless) {
            return Vec::new();
        }
        self.stages.iter().filter(|stage| !is_met(&stage.unless)).collect()
    }
}

fn read_stages(fields: &mut Fields) -> Result<Vec<Stage>> {
    if let Some(name) = ["count", "people", "roles"].into_iter().find(|name| fields.has(name)) {
        return Err(fields.wrong(name, "must be placed inside each stage, not alongside stages"));
    }
    let mut stages = Vec::new();
    for value in fields.list("stages")? {
        let mut fields = Fields::of(value, "stages")?;
        let name = fields.text("name", 1..=64)?;
        if name.trim().is_empty() || name.contains(char::is_control) {
            return Err(fields.wrong("name", "cannot be blank or contain control characters"));
        }
        let stage = Stage::read(&mut fields, MAX_COUNT, 1)?;
        if stage.count == 0 {
            return Err(fields.wrong("count", "cannot be 0; omit the stage instead"));
        }
        let unless = read_unless(&mut fields)?;
        fields.end()?;
        stages.push(Stage { name, unless, ..stage });
    }
    if stages.is_empty() {
        return Err(fields.wrong("stages", "must have at least one stage"));
    }
    if stages.iter().map(|stage| stage.count).sum::<i64>() > MAX_COUNT {
        return Err(fields.wrong("stages", &format!("total count cannot exceed {MAX_COUNT}")));
    }
    distinct("stages.name", stages.iter().map(|stage| stage.name.clone()))?;
    Ok(stages)
}

fn read_unless(fields: &mut Fields) -> Result<Option<Condition>> {
    let Some(unless) = fields.take("unless") else { return Ok(None) };
    let mut fields = Fields::of(unless, "unless")?;
    let condition = Condition::read(&mut fields)?;
    fields.end()?;
    Ok(Some(condition))
}

fn distinct(what: &str, mut names: impl Iterator<Item = String>) -> Result<()> {
    let mut seen = HashSet::new();
    match names.find(|name| !seen.insert(name.clone())) {
        Some(name) => Err(invalid(format!("duplicate {what}: {name}"))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_have_a_policy_of_their_own() {
        let read = |section: &str| Config::parse(&format!(r#"{{"policies":[{{"entity":"*","execution":"engine"}}]{section}}}"#));
        let config = read("").unwrap();
        let RuleChanges { mode, tenant, settings } = &config.rule_changes;
        assert_eq!((*mode, tenant, settings.approval.count(), settings.approval.ttl_ms), (RuleMode::Loosening, &None, 1, 604_800_000));
        assert!(!settings.approval.exclude_requester && settings.approval.stages[0].is_open());
        assert!(config.policy(RULES).is_none() && config.policy("state-loop/rules/x").is_some());
        let same = read(r#","ruleChanges":{"mode":"loosening","approval":{"count":1,"ttlMs":604800000,"excludeRequester":false}}"#).unwrap();
        assert_eq!(same.rule_changes.settings.terms(), settings.terms());

        let who = |kind, id: &str, tenant: &str, roles: &[&str], at_terminal| Actor {
            kind, tenant: tenant.into(), name: format!("{}:{id}", kind.label()), roles: roles.iter().map(|role| role.to_string()).collect(), at_terminal,
        };
        assert!(config.shows_rules_to(&who(Kind::Human, "a", "t", &[], true)) && !config.shows_rules_to(&who(Kind::Human, "a", "t", &[], false)));
        let named = read(r#","ruleChanges":{"tenant":"t","approval":{"stages":[{"name":"x","people":["a"]},{"name":"y","roles":["r"]}]}}"#).unwrap();
        for (seen, actor) in [
            (true, who(Kind::Human, "a", "t", &[], false)), (true, who(Kind::Human, "b", "t", &["r"], false)),
            (false, who(Kind::Human, "b", "t", &[], true)), (false, who(Kind::Human, "a", "u", &[], true)),
            (false, who(Kind::Agent, "a", "t", &["r"], false)), (false, who(Kind::Service, "a", "t", &["r"], false)),
            (false, who(Kind::Human, "a", "", &["r"], true)),
        ] {
            assert_eq!(named.shows_rules_to(&actor), seen, "{actor:?}");
        }
    }

    #[test]
    fn the_closest_policy_governs() {
        let entries = ["*", "order/*", "order/vip/*", "order/vip/7", "order/vip/7*"];
        let entries: Vec<String> = entries.iter().map(|e| format!(r#"{{"entity":"{e}","execution":"engine"}}"#)).collect();
        let config = Config::parse(&format!(r#"{{"policies":[{}]}}"#, entries.join(","))).unwrap();
        for (entity, want) in [
            ("x", "*"), ("order", "*"), ("order/", "order/*"), ("order/vip", "order/*"), ("order/vip/1", "order/vip/*"),
            ("order/vip/7", "order/vip/7"), ("order/vip/71", "order/vip/7*"),
        ] {
            assert_eq!(config.policy(entity).unwrap().policy, want, "{entity}");
        }
    }

    /// Upgrading the engine must not invalidate fingerprints of open changes.
    #[test]
    fn a_plain_count_keeps_its_old_fingerprint() {
        let approval = |text: &str| Approval::read(Some(json::parse(text).unwrap())).unwrap();
        assert_eq!(approval(r#"{"count":2}"#).terms.text(), r#"{"count":2,"excludeRequester":true,"ttlMs":86400000,"unless":null}"#);
        assert_eq!(Approval::none().terms.text(), approval("{}").terms.text());
        let all = [r#"{"count":1}"#, r#"{"people":["a"]}"#, r#"{"roles":["a"]}"#, r#"{"people":["b"]}"#, r#"{"stages":[{"name":"a"}]}"#, r#"{"stages":[{"name":"b"}]}"#];
        assert_eq!(all.iter().map(|text| approval(text).terms.text()).collect::<HashSet<_>>().len(), all.len());
    }

    #[test]
    fn settings_that_do_not_fit_are_refused() {
        let accepted = |fields: &str| Config::parse(&format!(r#"{{"policies":[{{"entity":"a",{fields}}}]}}"#)).is_ok();
        assert!(accepted(r#""execution":"engine","allowCode":true,"reuseAfter":2,"allowImport":true,"undo":{"mode":"restore"}"#));
        assert!(accepted(r#""execution":"worker","undo":{"mode":"compensate"},"reuseAfter":0"#));
        for bad in [
            r#""execution":"engine","undo":{"mode":"compensate"}"#, r#""execution":"worker","undo":{"mode":"restore"}"#,
            r#""execution":"worker","allowCode":true"#, r#""execution":"worker","allowImport":true"#,
            r#""execution":"worker","reuseAfter":1"#, r#""execution":"engine","reuseAfter":1"#, r#""execution":"engine","typo":1"#,
            r#""execution":"engine","approval":{"unless":{"path":"a","op":"lte","value":9007199254740993}}"#,
            r#""execution":"engine","approval":{"inChat":"yes"}"#,
            r#""execution":"engine","approval":{"people":[]}"#, r#""execution":"engine","approval":{"count":0,"people":["a"]}"#,
            r#""execution":"engine","approval":{"count":2,"people":["a","a"]}"#, r#""execution":"engine","approval":{"roles":["a,b"]}"#,
            r#""execution":"engine","approval":{"stages":[]}"#, r#""execution":"engine","approval":{"count":1,"stages":[{"name":"a"}]}"#,
            r#""execution":"engine","approval":{"stages":[{"name":"a"},{"name":"a"}]}"#, r#""execution":"engine","approval":{"stages":[{}]}"#,
            r#""execution":"engine","approval":{"stages":[{"name":"a","count":0}]}"#, r#""execution":"engine","approval":{"stages":[{"name":" "}]}"#,
            r#""execution":"engine","approval":{"stages":[{"name":"a","people":["x"]},{"name":"b","people":["x"]}]}"#,
            r#""execution":"engine","approval":{"stages":[{"name":"a","count":600},{"name":"b","count":600}]}"#,
            r#""execution":"engine","approval":{"stages":[{"name":"a","ttlMs":5}]}"#,
        ] {
            assert!(!accepted(bad), "{bad}");
        }
        for bad in ["{}", r#"{"policies":[]}"#, r#"{"actions":[],"policies":[{"entity":"a","execution":"engine"}]}"#] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
    }
}

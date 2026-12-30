//! Conservative monotonicity comparison between two configs: anything not proven strictly tighter
//! or equal is reported as looser.
//!
//! Every struct is destructured exhaustively without `..` so adding a config field forces a
//! compile-time update here.

use std::collections::{BTreeMap, BTreeSet};

use super::{closest, covers, Approval, Config, RuleChanges, Settings, UndoMode, Untrusted};
use crate::json::Value;
use crate::path::Path;
use crate::protocol::Shape;
use crate::rules::{short, Condition, Rule};
use crate::stages::Stage;

pub struct Looser {
    pub entity: String,
    pub what: String,
}

impl Config {
    /// Returns every place where `self` is looser than `old` (empty means `self` stops everything `old` stops).
    /// Rule-approval changes (`ruleChanges`) are checked separately.
    pub fn looser_than(&self, old: &Config) -> Vec<Looser> {
        let Config { source: _, rule_changes: _, settings, untrusted, untrusted_fingerprint: _ } = self;
        let mut found = Vec::new();
        let mut note = |entity: &str, places: Vec<String>| {
            found.extend(places.into_iter().map(|what| Looser { entity: entity.into(), what }));
        };
        for group in groups(settings, &old.settings, |settings| &settings.policy) {
            note(group, allows_more(governing(settings, group), governing(&old.settings, group)));
        }
        for group in groups(untrusted, &old.untrusted, |untrusted| &untrusted.entity) {
            note(group, hides_less(&hiding(untrusted, group), &hiding(&old.untrusted, group)));
        }
        found
    }

    /// True if `ruleChanges` differs from `old` (even tightening counts, because locking out approvers is irreversible).
    pub fn moves_rule_approval(&self, old: &Config) -> bool {
        let terms = |config: &Config| {
            let RuleChanges { mode, tenant, settings } = &config.rule_changes;
            (*mode, tenant.clone(), settings.terms().to_string())
        };
        terms(self) != terms(old)
    }

    pub fn differs_elsewhere(&self, old: &Config) -> bool {
        !self.without_rule_changes().same_as(&old.without_rule_changes())
    }

    fn without_rule_changes(&self) -> Value {
        let mut rest = self.source.clone();
        if let Value::Obj(fields) = &mut rest {
            fields.retain(|(name, _)| name != "ruleChanges");
        }
        rest
    }

    /// Clones `self.source` with `ruleChanges` replaced by `wanted`'s `ruleChanges`.
    pub fn with_rule_approval_of(&self, wanted: &Config) -> Value {
        let mut source = self.without_rule_changes();
        if let (Value::Obj(fields), Some(section)) = (&mut source, wanted.source.get("ruleChanges")) {
            fields.push(("ruleChanges".into(), section.clone()));
        }
        source
    }
}

fn groups<'a, T>(new: &'a [T], old: &'a [T], name: fn(&'a T) -> &'a String) -> BTreeSet<&'a String> {
    new.iter().chain(old).map(name).collect()
}

fn reaches(pattern: &str, group: &str) -> bool {
    match group.strip_suffix('*') {
        Some(prefix) => pattern.ends_with('*') && covers(pattern, prefix),
        None => covers(pattern, group),
    }
}

fn governing<'a>(all: &'a [Settings], group: &str) -> Option<&'a Settings> {
    closest(all.iter().filter(|settings| reaches(&settings.policy, group)))
}

// ---- Policies ----

fn allows_more(new: Option<&Settings>, old: Option<&Settings>) -> Vec<String> {
    let Some(new) = new else { return Vec::new() };
    let Some(old) = old else { return vec!["previously ungoverned entities can now be modified".into()] };
    let Settings {
        policy: _, engine, rules, host_checks, approval, undo_mode, undo_approval, undo_guard, max_revisions, allow_code, reuse_after,
        allow_import, terms: _,
    } = new;
    let mut found = Vec::new();
    if *engine != old.engine {
        found.push(format!("execution changed to {}", if *engine { "engine" } else { "worker" }));
    }
    let lost = old.rules.iter().filter(|old| !rules.iter().any(|new| new.covers(old)));
    found.extend(lost.map(|old| describe(rules, old)));
    let dropped = old.host_checks.iter().filter(|name| !host_checks.contains(name));
    found.extend(dropped.map(|name| format!("host check {} removed", short(name))));
    let approves = approves_more(approval, &old.approval, "approval", false);
    let undo = Undo { approval: undo_approval, normal: approval, guard: undo_guard, is_told: !approves.is_empty() };
    found.extend(approves);
    found.extend(undoes_more(*undo_mode, undo, old));
    if *max_revisions > old.max_revisions {
        found.push(format!("maxRevisions {} -> {max_revisions}", old.max_revisions));
    }
    if *allow_code && !old.allow_code {
        found.push("allowCode enabled".into());
    }
    if *reuse_after > 0 && (old.reuse_after == 0 || *reuse_after < old.reuse_after) {
        found.push(format!("reuseAfter lowered to {reuse_after}"));
    }
    if *allow_import && !old.allow_import {
        found.push("allowImport enabled".into());
    }
    found
}

fn describe(new: &[Rule], old: &Rule) -> String {
    let (name, place) = (short(&old.name), short(old.path().text()));
    let Some(now) = new.iter().find(|rule| rule.name == old.name) else {
        return format!("rule {name} removed: {place} {}", old.said);
    };
    let moved = if now.path() == old.path() { String::new() } else { format!("{} ", short(now.path().text())) };
    // Long values are truncated in `said`, which can make differing rules look identical.
    let is_cut = moved.is_empty() && now.said == old.said;
    format!("rule {name}, {place} {} -> {}", old.said, if is_cut { "differs beyond truncated prefix".into() } else { moved + &now.said })
}

// ---- Approvals ----

fn approves_more(new: &Approval, old: &Approval, what: &str, always: bool) -> Vec<String> {
    let Approval { stages, exclude_requester, ttl_ms, in_chat, unless, terms: _ } = new;
    if old.stages.is_empty() && !always {
        return Vec::new();
    }
    let mut found = Vec::new();
    if !keeps_stages((stages, unless), (&old.stages, &old.unless)) {
        found.push(format!("{what}: {} -> {}", old.text(), new.text()));
    }
    if old.exclude_requester && !exclude_requester {
        found.push(format!("{what}: requester can now self-approve"));
    }
    if *ttl_ms > old.ttl_ms {
        found.push(format!("{what} ttlMs {} -> {}", span(old.ttl_ms), span(*ttl_ms)));
    }
    if *in_chat && !old.in_chat {
        found.push(format!("{what}: in-chat approval enabled"));
    }
    found
}

type Plan<'a> = (&'a [Stage], &'a Option<Condition>);

/// True if every old stage is matched in order by a new stage that is at least as strict.
fn keeps_stages((new, waiver): Plan, (old, old_waiver): Plan) -> bool {
    let mut rest = new.iter();
    old.iter().all(|old| rest.any(|new| stage_covers((new, waiver), (old, old_waiver))))
}

fn stage_covers((new, waiver): (&Stage, &Option<Condition>), (old, old_waiver): (&Stage, &Option<Condition>)) -> bool {
    let Stage { name: _, count, people, roles, unless } = new;
    let is_within = |new: &[String], old: &[String]| new.iter().all(|name| old.contains(name));
    let admits_no_more = old.is_open() || (!new.is_open() && is_within(people, &old.people) && is_within(roles, &old.roles));
    let is_known = |new: &Condition| old_waiver.iter().chain(&old.unless).any(|old| new.implies(old));
    *count >= old.count && admits_no_more && waiver.iter().chain(unless).all(is_known)
}

struct Undo<'a> {
    approval: &'a Approval,
    normal: &'a Approval,
    guard: &'a Stage,
    is_told: bool,
}

fn undoes_more(mode: UndoMode, new: Undo, old: &Settings) -> Vec<String> {
    if mode == UndoMode::None {
        return Vec::new();
    }
    if mode != old.undo_mode {
        return vec![format!("undo mode {} -> {}", old.undo_mode.label(), mode.label())];
    }
    let mut found = approves_more(new.approval, &old.undo_approval, "undo approval", true);
    let is_same = new.approval.terms.same_as(&old.undo_approval.terms) && new.normal.terms.same_as(&old.approval.terms);
    let was = guards(&old.undo_approval, &old.undo_guard);
    let keeps_all = |new: &[Stage]| was.iter().all(|old| keeps_stages((new, &None), (old, &None)));
    let is_told = new.is_told && new.approval.stages.is_empty() && old.undo_approval.stages.is_empty();
    if found.is_empty() && !is_told && !is_same && !guards(new.approval, new.guard).into_iter().all(keeps_all) {
        found.push("undoing changes approved by others can now be approved by different people".into());
    }
    found
}

/// Returns the stage plans that can guard an undo of another person's approved change (including fallback `guard`).
fn guards<'a>(approval: &'a Approval, guard: &'a Stage) -> Vec<&'a [Stage]> {
    let may_be_empty = approval.unless.is_some() || approval.stages.iter().all(|stage| stage.unless.is_some());
    let planned = Some(&approval.stages[..]).filter(|stages| !stages.is_empty());
    planned.into_iter().chain(may_be_empty.then(|| std::slice::from_ref(guard))).collect()
}

fn span(ms: i64) -> String {
    let units = [(86_400_000, "d"), (3_600_000, "h"), (60_000, "m"), (1_000, "s"), (1, "ms")];
    let fits = units.into_iter().find(|(size, _)| ms % size == 0);
    fits.map(|(size, name)| format!("{}{name}", ms / size)).unwrap_or_default()
}

// ---- Untrusted paths ----

struct Hidden<'a> {
    places: BTreeMap<&'a str, bool>,
    shapes: Vec<&'a Shape>,
}

fn hiding<'a>(all: &'a [Untrusted], group: &str) -> Hidden<'a> {
    let mut hidden = Hidden { places: BTreeMap::new(), shapes: Vec::new() };
    for Untrusted { entity: _, paths, agent_writes, extract } in all.iter().filter(|untrusted| reaches(&untrusted.entity, group)) {
        for path in paths.iter().map(Path::text) {
            *hidden.places.entry(path).or_insert(true) &= agent_writes;
        }
        hidden.shapes.extend(extract.iter().map(|(shape, _)| shape));
    }
    hidden
}

fn hides_less(new: &Hidden, old: &Hidden) -> Vec<String> {
    let mut found = Vec::new();
    for (path, could_write) in &old.places {
        match new.places.get(path) {
            None => found.push(format!("{} is now visible to agents", short(path))),
            Some(true) if !could_write => found.push(format!("agents can now write {}", short(path))),
            Some(_) => {}
        }
    }
    if !old.places.is_empty() && !new.shapes.iter().all(|shape| old.shapes.contains(shape)) {
        found.push("agents can now extract additional schemas from untrusted text".into());
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAP: &str = r#"{"name":"cap","path":"total","op":"lte","value":10000,"message":"over limit"}"#;
    const TITLE: &str = r#"{"name":"title","path":"title","op":"max_length","value":50}"#;
    const REST: &str = r#"{"name":"status","path":"status","op":"in","value":["open","paid"]}],
         "approval":{"people":["amy","bob"],"unless":{"path":"total","op":"lte","value":1000}},"undo":{"mode":"restore"}},
        {"entity":"pay/*","execution":"worker","hostChecks":["supplier"],"approval":{"count":2}}],
        "untrusted":[{"entity":"mail/*","paths":["body"],"extract":[{"kind":"enum","allowed":["yes","no"]}]}]}"#;

    fn base() -> String {
        format!(r#"{{"policies":[{{"entity":"order/*","execution":"engine","rules":[{CAP},{TITLE},{REST}"#)
    }

    fn looser(new: &str, old: &str) -> String {
        let read = |text: &str| Config::parse(text).unwrap_or_else(|fault| panic!("{}: {text}", fault.message));
        let found = read(new).looser_than(&read(old));
        found.iter().map(|one| format!("{}: {}", one.entity, one.what)).collect::<Vec<_>>().join(" | ")
    }

    fn edited(old: &str, from: &str, to: &str) -> String {
        assert_eq!(old.matches(from).count(), 1, "{from}");
        looser(&old.replace(from, to), old)
    }

    #[test]
    fn everyday_edits_are_judged_as_people_expect() {
        let order = r#""entity":"order/*""#;
        let vip = |rest: &str| format!(r#"{{"entity":"order/vip/*","execution":"engine"{rest}}},{{"entity":"pay/*""#);
        let strict = format!(r#","rules":[{CAP},{TITLE},{}"#, REST.split(r#","undo""#).next().unwrap().replace(r#""amy","bob""#, r#""amy""#));
        let approval = r#""approval":{"people":["amy","bob"],"unless":{"path":"total","op":"lte","value":1000}},"#;
        let before = "approval: 1 person from amy, bob (not required if total <= 1000)";
        for (from, to, want) in [
            (r#""value":10000"#, r#""value":5000"#, String::new()),
            (r#""value":10000"#, r#""value":20000"#, "order/*: rule cap, total <= 10000 -> <= 20000".into()),
            (r#""value":10000"#, r#""value":"10000.00""#, String::new()),
            ("over limit", "max ten thousand", String::new()),
            (r#""name":"cap""#, r#""name":"limit""#, String::new()),
            (&format!("{CAP},{TITLE}"), &format!("{TITLE},{CAP}"), String::new()),
            (r#""value":10000"#, r#""value":10000,"optional":true"#, "order/*: rule cap, total <= 10000 -> <= 10000 (optional)".into()),
            (&format!("{TITLE},"), "", "order/*: rule title removed: title max length 50".into()),
            (TITLE, &format!(r#"{TITLE},{{"name":"owner","path":"owner","op":"required"}}"#), String::new()),
            (r#""paid"]"#, r#""paid","void"]"#, r#"order/*: rule status, status must be ["open","paid"] -> must be ["open","paid","void"]"#.into()),
            (r#""open","paid""#, r#""open""#, String::new()),
            (r#""value":1000}"#, r#""value":500}"#, String::new()),
            (r#""value":1000}"#, r#""value":3000}"#, format!("order/*: {before} -> 1 person from amy, bob (not required if total <= 3000)")),
            (r#","unless":{"path":"total","op":"lte","value":1000}"#, "", String::new()),
            (r#""amy","bob""#, r#""amy""#, String::new()),
            (r#""amy","bob""#, r#""amy","bob","eve""#, format!("order/*: {before} -> 1 person from amy, bob, eve (not required if total <= 1000)")),
            (r#""amy","bob""#, r#""eve""#, format!("order/*: {before} -> eve (not required if total <= 1000)")),
            (approval, "", format!("order/*: {before} -> no approval required")),
            (r#""count":2"#, r#""count":3"#, String::new()),
            (r#""count":2"#, r#""count":1"#, "pay/*: approval: any 2 people -> any 1 person".into()),
            (r#""worker""#, r#""engine""#, "pay/*: execution changed to engine".into()),
            (r#"["supplier"]"#, "[]", "pay/*: host check supplier removed".into()),
            (r#"["supplier"]"#, r#"["supplier","budget"]"#, String::new()),
            (r#"{"entity":"pay/*""#, r#"{"entity":"invoice/*","execution":"engine"},{"entity":"pay/*""#, "invoice/*: previously ungoverned entities can now be modified".into()),
            (r#"{"entity":"pay/*""#, &vip(&strict), String::new()),
            (r#"{"entity":"pay/*""#, &vip(r#","rules":[],"approval":{"people":["amy"]}"#), "order/vip/*: rule cap removed: total <= 10000 | order/vip/*: rule title removed: title max length 50 | order/vip/*: rule status removed: status must be [\"open\",\"paid\"]".into()),
            (r#",
        {"entity":"pay/*","execution":"worker","hostChecks":["supplier"],"approval":{"count":2}}"#, "", String::new()),
            (order, r#""entity":"order/7""#, String::new()),
            (order, r#""entity":"*""#, "*: previously ungoverned entities can now be modified".into()),
            (r#","undo":{"mode":"restore"}"#, "", String::new()),
            (r#"{"mode":"restore"}"#, r#"{"mode":"restore","approval":{"count":1}}"#, "order/*: undoing changes approved by others can now be approved by different people".into()),
            (order, r#""entity":"order/*","allowCode":true,"allowImport":true,"reuseAfter":3,"maxRevisions":9"#, "order/*: maxRevisions 5 -> 9 | order/*: allowCode enabled | order/*: reuseAfter lowered to 3 | order/*: allowImport enabled".into()),
            (r#"["body"]"#, r#"["title"]"#, "mail/*: body is now visible to agents".into()),
            (r#"["body"]"#, r#"["body","title"]"#, String::new()),
            (r#"["body"]"#, r#"["body"],"agentWrites":true"#, "mail/*: agents can now write body".into()),
            (r#"[{"kind":"enum""#, r#"[{"kind":"int_range","min":1,"max":9},{"kind":"enum""#, "mail/*: agents can now extract additional schemas from untrusted text".into()),
            (r#"{"entity":"mail/*""#, r#"{"entity":"mail/a","paths":["x"]},{"entity":"mail/*""#, String::new()),
        ] {
            assert_eq!(edited(&base(), from, to), want, "{from} -> {to}");
        }
        assert_eq!(looser(&base(), &base()), "");
    }

    #[test]
    fn rules_are_compared_by_what_they_stop() {
        for (new, old, is_tighter) in [
            (r#""op":"lte","value":5"#, r#""op":"lte","value":5.0"#, true), (r#""op":"gte","value":5"#, r#""op":"gte","value":4"#, true),
            (r#""op":"gte","value":3"#, r#""op":"gte","value":4"#, false), (r#""op":"lte","value":1"#, r#""op":"gte","value":0"#, false),
            (r#""op":"eq","value":"a""#, r#""op":"in","value":["a","b"]"#, true), (r#""op":"eq","value":"c""#, r#""op":"in","value":["a","b"]"#, false),
            (r#""op":"in","value":["a"]"#, r#""op":"eq","value":"a""#, true), (r#""op":"in","value":["a","b"]"#, r#""op":"eq","value":"a""#, false),
            (r#""op":"type","value":"integer""#, r#""op":"type","value":"number""#, true), (r#""op":"type","value":"number""#, r#""op":"type","value":"integer""#, false),
            (r#""op":"only_fields","value":["a"]"#, r#""op":"only_fields","value":["b","a"]"#, true), (r#""op":"only_fields","value":["a","c"]"#, r#""op":"only_fields","value":["b","a"]"#, false),
            (r#""op":"max_length","value":3"#, r#""op":"max_length","value":4"#, true), (r#""op":"max_length","value":5"#, r#""op":"max_length","value":4"#, false),
            (r#""op":"max_sum","value":3"#, r#""op":"max_sum","value":4"#, true), (r#""op":"max_sum","value":5"#, r#""op":"max_sum","value":4"#, false),
            (r#""op":"max_change","value":3"#, r#""op":"max_change","value":4"#, true), (r#""op":"max_change","value":5"#, r#""op":"max_change","value":4"#, false),
            (r#""op":"pattern","value":"a+""#, r#""op":"pattern","value":"a+""#, true), (r#""op":"pattern","value":"a+""#, r#""op":"pattern","value":"a*""#, false),
            (r#""op":"format","value":"date""#, r#""op":"format","value":"date""#, true), (r#""op":"format","value":"date""#, r#""op":"format","value":"email""#, false),
            (r#""op":"unique""#, r#""op":"unique""#, true), (r#""op":"immutable""#, r#""op":"immutable""#, true), (r#""op":"immutable""#, r#""op":"append_only""#, false),
            (r#""op":"append_only""#, r#""op":"append_only""#, true), (r#""op":"required""#, r#""op":"required""#, true),
            (r#""op":"lte","value":5"#, r#""op":"lte","value":5,"optional":true"#, true), (r#""op":"lte","value":5,"optional":true"#, r#""op":"lte","value":5"#, false),
        ] {
            let every = if ["max_sum", "unique"].iter().any(|op| new.contains(op)) { ".*" } else { "" };
            let config = |place: &str, rule: &str| {
                format!(r#"{{"policies":[{{"entity":"a","execution":"engine","rules":[{{"name":"r","path":"{place}{every}",{rule}}}]}}]}}"#)
            };
            assert_eq!(looser(&config("x", new), &config("x", old)).is_empty(), is_tighter, "{new} vs {old}");
            assert!(!looser(&config("y", new), &config("x", new)).is_empty(), "different path: {new}");
        }
    }

    #[test]
    fn approvals_are_compared_stage_by_stage() {
        let config = |approval: &str| format!(r#"{{"policies":[{{"entity":"a","execution":"engine","approval":{approval}}}]}}"#);
        let two = r#"{"stages":[{"name":"manager","roles":["m"],"unless":{"path":"n","op":"lte","value":5}},{"name":"finance","people":["f","g"],"count":2}]}"#;
        for (old, new, want) in [
            ("{}", r#"{"count":0,"ttlMs":999999999,"inChat":true,"excludeRequester":false}"#, ""),
            (r#"{"count":1}"#, r#"{"count":1,"ttlMs":172800000,"inChat":true,"excludeRequester":false}"#, "a: approval: requester can now self-approve | a: approval ttlMs 1d -> 2d | a: approval: in-chat approval enabled"),
            (r#"{"count":1}"#, r#"{"count":1,"ttlMs":90000}"#, ""),
            (r#"{"count":1,"ttlMs":90000}"#, r#"{"count":1,"ttlMs":5400000}"#, "a: approval ttlMs 90s -> 90m"),
            (r#"{"people":["f"]}"#, r#"{"people":["f"],"roles":["m"]}"#, "a: approval: f -> 1 person from f, role m"),
            (r#"{"people":["f"]}"#, r#"{"count":5}"#, "a: approval: f -> any 5 people"),
            (r#"{"count":1}"#, two, ""),
            (two, r#"{"stages":[{"name":"finance","people":["f","g"],"count":2}]}"#, "a: approval: manager: 1 person from role m (skipped if n <= 5), then finance: 2 people from f, g -> finance: 2 people from f, g"),
            (two, r#"{"stages":[{"name":"finance","people":["f","g"],"count":2},{"name":"manager","roles":["m"]}]}"#,
                "a: approval: manager: 1 person from role m (skipped if n <= 5), then finance: 2 people from f, g -> finance: 2 people from f, g, then manager: 1 person from role m"),
        ] {
            assert_eq!(looser(&config(new), &config(old)), want, "{old} -> {new}");
        }
        for new in [
            two.replace("manager", "director"), two.replace(r#""value":5"#, r#""value":4"#), two.replace(r#","unless":{"path":"n","op":"lte","value":5}"#, ""),
            two.replace(r#"{"stages":["#, r#"{"stages":[{"name":"precheck","count":1},"#),
        ] {
            assert_eq!(looser(&config(&new), &config(two)), "", "{new}");
        }
        assert_ne!(looser(&config(&two.replace(r#"{"stages":"#, r#"{"unless":{"path":"n","op":"lte","value":4},"stages":"#)), &config(two)), "", "finance stage was not previously skippable");
    }

    #[test]
    fn who_approves_an_undo_never_grows_unseen() {
        let config = |rest: &str| format!(r#"{{"policies":[{{"entity":"a","execution":"engine",{rest}}}]}}"#);
        let plain = config(r#""approval":{"people":["f"]},"undo":{"mode":"restore"}"#);
        for (new, want) in [
            (r#""approval":{"people":["f"]},"undo":{"mode":"restore","approval":{"people":["f"]}}"#, ""),
            (r#""approval":{"people":["f"]},"undo":{"mode":"restore","approval":{"people":["g"]}}"#, "a: undoing changes approved by others can now be approved by different people"),
            (r#""approval":{"people":["f"]},"undo":{"mode":"restore","approval":{"ttlMs":99999999}}"#, "a: undo approval ttlMs 1d -> 99999999ms"),
            (r#""approval":{"people":["f"]},"undo":{"mode":"restore","approval":{"inChat":true}}"#, "a: undo approval: in-chat approval enabled"),
            (r#""approval":{"stages":[{"name":"x","people":["f"]},{"name":"y","people":["g"]}]},"undo":{"mode":"restore"}"#, "a: undoing changes approved by others can now be approved by different people"),
        ] {
            assert_eq!(looser(&config(new), &plain), want, "{new}");
        }
        let none = config(r#""approval":{"people":["f"]}"#);
        assert_eq!(looser(&plain, &none), "a: undo mode none -> restore");
        assert_eq!(looser(&none, &plain), "");
    }

    #[test]
    fn who_approves_rules_is_watched_separately() {
        let read = |section: &str, value: i64| {
            let text = base().replace(r#""value":10000"#, &format!(r#""value":{value}"#));
            Config::parse(&text.replacen('{', &format!(r#"{{"ruleChanges":{section},"#), 1)).unwrap()
        };
        let old = read(r#"{"approval":{"people":["ada"]}}"#, 1);
        for (section, value, moves, differs) in [
            (r#"{"approval":{"people":["ada"]},"mode":"loosening"}"#, 1, false, false), (r#"{"approval":{"people":["ada"]}}"#, 2, false, true),
            (r#"{"approval":{"people":["ada"]},"mode":"all"}"#, 1, true, false), (r#"{"approval":{"people":["ada"]},"tenant":"t"}"#, 1, true, false),
            (r#"{"approval":{"people":["ada"],"ttlMs":5}}"#, 1, true, false), ("{}", 2, true, true),
        ] {
            let new = read(section, value);
            assert_eq!((new.moves_rule_approval(&old), new.differs_elsewhere(&old)), (moves, differs), "{section}");
            let mixed = Config::read(old.with_rule_approval_of(&new)).unwrap();
            assert!(!mixed.moves_rule_approval(&new) && !mixed.differs_elsewhere(&old), "{section}");
        }
        let without = Config::parse(&base()).unwrap();
        assert!(Config::read(old.with_rule_approval_of(&without)).unwrap().source.get("ruleChanges").is_none());
    }
}

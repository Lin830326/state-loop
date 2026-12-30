//! Multi-stage approvals and per-stage approver matching.

use std::collections::{HashMap, HashSet};

use crate::fields::{Fields, Result};
use crate::json::{object, Value};
use crate::protocol::Actor;
use crate::rules::Condition;

const MAX_NAMES: usize = 100;

#[derive(Clone, Debug)]
pub struct Stage {
    /// May be empty when there is only a single stage.
    pub name: String,
    pub count: i64,
    /// Human `id`s and host-supplied roles allowed to approve; empty means anyone.
    pub people: Vec<String>,
    pub roles: Vec<String>,
    /// Stage is skipped when this condition holds.
    pub unless: Option<Condition>,
}

impl Stage {
    /// Reads `count`, `people`, and `roles`, leaving remaining fields to the caller.
    /// Defaults `count` to 1 when `people` or `roles` are specified.
    pub fn read(fields: &mut Fields, max_count: i64, default: i64) -> Result<Stage> {
        let mut names = |name: &str| {
            let is_given = fields.has(name);
            let found = fields.texts(name)?;
            // Commas are reserved as the CLI delimiter for roles.
            let is_wrong = |one: &String| one.is_empty() || one.chars().count() > 256 || (name == "roles" && one.contains(','));
            match is_given {
                true if found.is_empty() => Err(fields.wrong(name, "must not be empty; omit to allow anyone")),
                _ if found.len() > MAX_NAMES => Err(fields.wrong(name, &format!("at most {MAX_NAMES} entries"))),
                _ if found.iter().any(is_wrong) => Err(fields.wrong(name, "each entry must be 1..=256 characters, and roles cannot contain commas")),
                _ => Ok(found),
            }
        };
        let (people, roles) = (names("people")?, names("roles")?);
        let is_open = people.is_empty() && roles.is_empty();
        let count = fields.maybe_int("count", 0..=max_count)?.unwrap_or(if is_open { default } else { 1 });
        if count == 0 && !is_open {
            return Err(fields.wrong("count", "is 0 (no approval required), so people/roles cannot be set"));
        }
        Ok(Stage { name: String::new(), count, people, roles, unless: None })
    }

    /// Combines stages so any approver from any stage suffices (count = 1).
    pub fn any_of(stages: &[Stage]) -> Stage {
        let is_open = stages.iter().any(Stage::is_open);
        let all = |names: fn(&Stage) -> &Vec<String>| if is_open { Vec::new() } else { stages.iter().flat_map(names).cloned().collect() };
        Stage { name: String::new(), count: 1, people: all(|stage| &stage.people), roles: all(|stage| &stage.roles), unless: None }
    }

    /// Human-readable summary of who must approve this stage.
    pub fn text(&self) -> String {
        let people = if self.count == 1 { "1 person".into() } else { format!("{} people", self.count) };
        let names = self.people.iter().cloned().chain(self.roles.iter().map(|role| format!("role {role}")));
        let who = match (self.people.as_slice(), self.roles.as_slice()) {
            ([], []) => format!("any {people}"),
            ([person], []) => person.clone(),
            _ => format!("{people} from {}", names.collect::<Vec<_>>().join(", ")),
        };
        let unless = self.unless.as_ref().map(|unless| format!(" (skipped if {})", unless.text())).unwrap_or_default();
        self.label().map(|name| format!("{name}: ")).unwrap_or_default() + &who + &unless
    }

    pub fn label(&self) -> Option<&str> {
        Some(self.name.as_str()).filter(|name| !name.is_empty())
    }

    pub fn is_open(&self) -> bool {
        self.people.is_empty() && self.roles.is_empty()
    }

    pub fn admits(&self, actor: &Actor) -> bool {
        self.is_open() || self.lists(&actor.name) || self.role_of(actor).is_some()
    }

    /// Returns the matching role when `actor` is admitted via role rather than explicit `people`.
    pub fn role_of(&self, actor: &Actor) -> Option<&str> {
        let role = self.roles.iter().find(|role| actor.roles.contains(role));
        role.filter(|_| !self.lists(&actor.name)).map(String::as_str)
    }

    fn lists(&self, name: &str) -> bool {
        name.strip_prefix("human:").is_some_and(|id| self.people.iter().any(|person| person == id))
    }
}

/// Returns `(approvals_before_stage, stage)` for the stage active after `given` approvals.
pub fn current<'a>(plan: &[&'a Stage], given: i64) -> Option<(i64, &'a Stage)> {
    let mut before = 0;
    plan.iter().find_map(|stage| {
        let start = before;
        before += stage.count;
        (given < before).then_some((start, *stage))
    })
}

/// Checks via bipartite matching whether remaining approval slots can be filled by distinct people.
/// Role-based stages are assumed satisfiable since only the host knows role membership.
pub fn can_be_filled(plan: &[&Stage], given: i64, can_approve: impl Fn(&str) -> bool) -> bool {
    let mut slots = Vec::new();
    let mut end = 0;
    for stage in plan {
        end += stage.count;
        if stage.roles.is_empty() && !stage.people.is_empty() {
            let left = (end - given).clamp(0, stage.count);
            let people: Vec<&str> = stage.people.iter().map(String::as_str).filter(|id| can_approve(id)).collect();
            slots.extend((0..left).map(|_| people.clone()));
        }
    }
    let mut taken = HashMap::new();
    (0..slots.len()).all(|slot| assign(slot, &slots, &mut taken, &mut HashSet::new()))
}

fn assign<'a>(slot: usize, slots: &[Vec<&'a str>], taken: &mut HashMap<&'a str, usize>, tried: &mut HashSet<&'a str>) -> bool {
    slots[slot].iter().any(|person| {
        let is_free = tried.insert(person) && taken.get(person).copied().is_none_or(|holder| assign(holder, slots, taken, tried));
        if is_free {
            taken.insert(person, slot);
        }
        is_free
    })
}

/// Serializes stages with an extra field from `more`; returns `null` if unnamed and open.
pub fn describe<'a>(plan: impl Iterator<Item = &'a Stage> + Clone, mut more: impl FnMut(&Stage) -> (&'static str, Value)) -> Value {
    if plan.clone().all(|stage| stage.label().is_none() && stage.is_open()) {
        return Value::Null;
    }
    let one = |stage: &Stage| {
        object([
            ("name", stage.label().into()),
            ("count", stage.count.into()),
            ("people", stage.people.clone().into()),
            ("roles", stage.roles.clone().into()),
            more(stage),
        ])
    };
    Value::Arr(plan.map(one).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stage(count: i64, people: &[&str], roles: &[&str]) -> Stage {
        let own = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        Stage { name: String::new(), count, people: own(people), roles: own(roles), unless: None }
    }

    #[test]
    fn the_right_stage_is_next() {
        let (a, b) = (stage(2, &[], &[]), stage(1, &["x"], &[]));
        let plan = [&a, &b];
        let at = |given| current(&plan, given).map(|(before, stage)| (before, stage.count));
        assert_eq!([0, 1, 2, 3].map(at), [Some((0, 2)), Some((0, 2)), Some((2, 1)), None]);
    }

    #[test]
    fn everyone_can_approve_only_once() {
        let filled = |stages: &[Stage], given, barred: &[&str]| can_be_filled(&stages.iter().collect::<Vec<_>>(), given, |id| !barred.contains(&id));
        // Even if `a` is picked first, reassigning to `b` must succeed.
        assert!(filled(&[stage(1, &["a", "b"], &[]), stage(1, &["a"], &[])], 0, &[]));
        assert!(!filled(&[stage(1, &["a"], &[]), stage(1, &["a"], &[])], 0, &[]));
        assert!(!filled(&[stage(2, &["a"], &[])], 0, &[]) && !filled(&[stage(2, &["a", "b"], &[])], 0, &["b"]));
        assert!(filled(&[stage(2, &["a", "b"], &[])], 1, &["b"]));
        assert!(!filled(&[stage(1, &["a", "b"], &[]), stage(1, &["a"], &[])], 1, &["a"]));
        // Role-based and open stages assume additional approvers exist.
        assert!(filled(&[stage(5, &["a"], &["r"]), stage(5, &[], &[])], 0, &["a"]));
        let chain: Vec<Stage> = (0..60).map(|i| stage(1, &[&format!("p{i}"), &format!("p{}", i + 1)], &[])).collect();
        assert!(filled(&chain, 0, &["p60"]) && !filled(&chain, 0, &["p60", "p0"]));
    }
}

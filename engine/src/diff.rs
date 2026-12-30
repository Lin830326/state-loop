//! Finds which paths differ between two JSON values. Reports paths only, never values.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::json::Value;
use crate::path::{Path, Step};

/// Total byte budget for listed paths; prevents path explosion under long keys.
pub const MAX_BYTES: usize = 65_536;

/// Deepest paths whose values differ, dot-separated and sorted; array elements use `*` and root is `$`.
/// Stops at `hidden` (untrusted) paths because nested keys are also untrusted.
/// Keys outside `known` are masked as `*` so untrusted key names cannot smuggle text.
pub fn changed_paths(before: &Value, after: &Value, hidden: &[&Path], known: &HashSet<String>) -> Vec<String> {
    let mut diff = Diff { hidden, known, place: Vec::new(), names: Vec::new(), found: BTreeSet::new(), bytes: 0 };
    diff.walk(Some(before), Some(after));
    let found: Vec<Vec<&str>> = diff.found.into_iter().collect();
    // In sorted order, children immediately follow their parent; drop any parent that has children.
    let deepest = found.iter().enumerate().filter(|(i, place)| !found.get(i + 1).is_some_and(|next| next.starts_with(place)));
    let mut paths: Vec<String> =
        deepest.map(|(_, place)| if place.is_empty() { "$".into() } else { place.join(".") }).collect();
    paths.sort();
    paths
}

/// Field names appearing in changed regions (i.e. visible to an approver reviewing the diff).
pub fn changed_names<'a>(before: &'a Value, after: &'a Value, names: &mut HashSet<&'a str>) {
    match (before, after) {
        (Value::Arr(old), Value::Arr(new)) => {
            for (i, value) in new.iter().enumerate() {
                match old.get(i) {
                    Some(old) => changed_names(old, value, names),
                    None => names_in(value, names),
                }
            }
        }
        (Value::Obj(old), Value::Obj(new)) => {
            names.extend(old.iter().map(|(name, _)| name.as_str()).filter(|name| after.get(name).is_none()));
            for (name, value) in new {
                match before.get(name) {
                    Some(old) if old.same_as(value) => {}
                    Some(old) => {
                        names.insert(name);
                        changed_names(old, value, names);
                    }
                    None => {
                        names.insert(name);
                        names_in(value, names);
                    }
                }
            }
        }
        (old, new) if old.same_as(new) => {}
        (_, new) => names_in(new, names),
    }
}

/// Field names present in `after` that did not exist anywhere in `before`.
pub fn added_names<'a>(before: &Value, after: &'a Value, names: &mut HashSet<&'a str>) {
    let (mut old, mut new) = (HashSet::new(), HashSet::new());
    names_in(before, &mut old);
    names_in(after, &mut new);
    names.extend(new.into_iter().filter(|name| !old.contains(*name)));
}

fn names_in<'a>(value: &'a Value, names: &mut HashSet<&'a str>) {
    match value {
        Value::Arr(items) => items.iter().for_each(|item| names_in(item, names)),
        Value::Obj(fields) => {
            for (name, field) in fields {
                names.insert(name);
                names_in(field, names);
            }
        }
        _ => {}
    }
}

struct Diff<'a> {
    hidden: &'a [&'a Path],
    known: &'a HashSet<String>,
    place: Vec<Step>,
    names: Vec<&'a str>,
    found: BTreeSet<Vec<&'a str>>,
    bytes: usize,
}

impl<'a> Diff<'a> {
    fn walk(&mut self, before: Option<&'a Value>, after: Option<&'a Value>) {
        let hidden = [before, after].into_iter().flatten().any(|value| self.hidden.iter().any(|path| path.lands_on(&self.place, value)));
        match (before, after) {
            (Some(Value::Arr(before)), Some(Value::Arr(after))) if !hidden => {
                for i in 0..before.len().max(after.len()) {
                    self.enter(Step::Index(i), "*", before.get(i), after.get(i));
                }
            }
            (Some(Value::Obj(before)), Some(Value::Obj(after))) if !hidden => {
                let mut fields: BTreeMap<&str, [Option<&Value>; 2]> = BTreeMap::new();
                for (side, object) in [before, after].into_iter().enumerate() {
                    object.iter().for_each(|(name, value)| fields.entry(name).or_default()[side] = Some(value));
                }
                for (name, [before, after]) in fields {
                    let shown = if self.known.contains(name) { name } else { "*" };
                    self.enter(Step::Key(name.into()), shown, before, after);
                }
            }
            (Some(before), Some(after)) if before.same_as(after) => {}
            _ => {
                let length = self.names.iter().map(|name| name.len() + 1).sum::<usize>();
                if self.bytes + length <= MAX_BYTES && self.found.insert(self.names.clone()) {
                    self.bytes += length;
                }
            }
        }
    }

    fn enter(&mut self, step: Step, name: &'a str, before: Option<&'a Value>, after: Option<&'a Value>) {
        self.place.push(step);
        self.names.push(name);
        self.walk(before, after);
        self.names.pop();
        self.place.pop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn paths(before: &str, after: &str, hidden: &[&str]) -> Vec<String> {
        let hidden: Vec<Path> = hidden.iter().map(|path| Path::parse(path).unwrap()).collect();
        let (before, after) = (parse(before).unwrap(), parse(after).unwrap());
        let mut known = HashSet::new();
        [&before, &after].into_iter().for_each(|value| names_in(value, &mut known));
        changed_paths(&before, &after, &hidden.iter().collect::<Vec<_>>(), &known.into_iter().map(String::from).collect())
    }

    #[test]
    fn only_the_deepest_places() {
        for (before, after, want) in [
            (r#"{"a":1,"x":{"y":1,"z":2}}"#, r#"{"x":{"z":2.0,"y":2},"a":1}"#, &["x.y"][..]),
            (r#"{"a":1}"#, r#"{"b":1}"#, &["a", "b"]),
            (r#"{"a":[1,2]}"#, r#"{"a":[1]}"#, &["a.*"]),
            (r#"{"a":[{"q":1},{"q":2}]}"#, r#"{"a":[{"q":1},{"q":3}]}"#, &["a.*.q"]),
            (r#"{"a":[{"q":1}]}"#, r#"{"a":[{"q":2},{"q":3}]}"#, &["a.*.q"]),
            (r#"{"a":{"b":1}}"#, r#"{"a":[1]}"#, &["a"]),
            (r#"{"a":1,"a-b":1,"a.c":1}"#, r#"{"a":2,"a-b":2,"a.c":2}"#, &["a", "a-b", "a.c"]),
            ("1", "2", &["$"]),
            ("{}", "[]", &["$"]),
            ("null", r#"{"a":1}"#, &["$"]),
            (r#"{"a":1}"#, r#"{"a":1.0}"#, &[]),
        ] {
            assert_eq!(paths(before, after, &[]), want, "{before} → {after}");
        }
    }

    #[test]
    fn names_inside_untrusted_places_are_not_listed() {
        let (before, after) = (r#"{"m":[{"t":{"secret":1}}],"n":1}"#, r#"{"m":[{"t":{"other":1}}],"n":2}"#);
        assert_eq!(paths(before, after, &["m.*.t"]), ["m.*.t", "n"]);
        assert_eq!(paths(before, before, &["m.*.t"]), [""; 0]);
        assert_eq!(paths(r#"{"m":[{"secret":1}]}"#, r#"{"m":[{"other":1}]}"#, &["m.t"]), ["m"], "shape differs from config");
    }

    #[test]
    fn unknown_names_are_not_listed() {
        let (before, after) = (parse(r#"{"a":{"b":1,"c":1},"d":[{"e":1}]}"#).unwrap(), parse(r#"{"a":{"b":2,"c":2},"d":[{"e":2}]}"#).unwrap());
        assert_eq!(changed_paths(&before, &after, &[], &["a", "b", "e"].map(String::from).into()), ["*.*.e", "a.*", "a.b"]);
    }

    #[test]
    fn copied_and_moved_names_are_not_added() {
        let (before, after) = (parse(r#"{"a":{"b":1},"c":[{"d":1}]}"#).unwrap(), parse(r#"{"a":[{"b":2,"e":1}],"d":{"f":1}}"#).unwrap());
        let mut names = HashSet::new();
        added_names(&before, &after, &mut names);
        assert_eq!(names, ["e", "f"].into());
    }

    /// Unchanged regions are not shown to approvers, so their field names are not considered seen.
    #[test]
    fn names_shown_when_comparing() {
        for (before, after, want) in [
            ("null", r#"{"a":[{"b":1}]}"#, &["a", "b"][..]),
            (r#"{"a":{"b":1,"c":1},"d":1}"#, r#"{"a":{"b":1,"c":{"e":1}},"f":1}"#, &["a", "c", "d", "e", "f"]),
            (r#"[{"a":1},{"b":1}]"#, r#"[{"a":1.0},{"b":2},{"c":1}]"#, &["b", "c"]),
            (r#"{"a":1}"#, r#"{"a":1.0}"#, &[]),
        ] {
            let (before, after) = (parse(before).unwrap(), parse(after).unwrap());
            let mut names = HashSet::new();
            changed_names(&before, &after, &mut names);
            assert_eq!(BTreeSet::from_iter(names), BTreeSet::from_iter(want.iter().copied()), "{} → {}", before.text(), after.text());
        }
    }

    #[test]
    fn many_places_under_a_long_name_stay_small() {
        let fields = |n: u32| (0..9000).map(|i| format!(r#""{i}":{n}"#)).collect::<Vec<_>>().join(",");
        let content = |n| format!(r#"{{"{}":{{{}}}}}"#, "k".repeat(30_000), fields(n));
        assert_eq!(paths(&content(1), &content(2), &[]).len(), 2);
    }
}

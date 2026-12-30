//! Dot-separated paths where `*` matches any element and `$` denotes the root value. Shared by rules and untrusted paths.

use crate::json::Value;

#[derive(Clone, Debug, PartialEq)]
pub struct Path {
    text: String,
    segments: Vec<String>,
}

pub const ROOT: &str = "$";

#[derive(Clone, Copy)]
pub enum Found<'v> {
    Value(&'v Value),
    Missing,
    /// An ancestor has the wrong JSON shape (e.g. string where an array or object was expected).
    Misshapen,
}

#[derive(Clone, Debug)]
pub enum Step {
    Key(String),
    Index(usize),
}

impl Path {
    pub fn parse(text: &str) -> Option<Path> {
        if text == ROOT {
            return Some(Path { text: text.into(), segments: Vec::new() });
        }
        let segments: Vec<String> = text.split('.').map(str::to_string).collect();
        (!segments.iter().any(String::is_empty)).then(|| Path { text: text.into(), segments })
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.segments.iter().map(String::as_str)
    }

    pub fn len(&self) -> usize {
        self.segments.len()
    }

    pub fn has_wildcard(&self) -> bool {
        self.segments.iter().any(|segment| segment == "*")
    }

    /// For wildcard-free paths, returns the single matched value (`null` or absent yields `None`).
    pub fn find<'v>(&self, root: &'v Value) -> Option<&'v Value> {
        let mut found = None;
        self.each(root, &mut |_, value| found = if let Found::Value(value) = value { Some(value) } else { None });
        found.filter(|value| !value.is_null())
    }

    /// Visits every matched location with its concrete path and outcome; stops if traversal cannot descend.
    pub fn each<'v>(&self, root: &'v Value, visit: &mut dyn FnMut(&str, Found<'v>)) {
        walk(&self.segments, root, String::new(), visit);
    }

    /// Returns true if `replace_all` would rewrite `value` at `place`.
    pub fn lands_on(&self, place: &[Step], value: &Value) -> bool {
        if place.len() > self.len() {
            return false;
        }
        let trails = place.iter().fold(vec![Trail::start(self)], |trails, step| Trail::enter(&trails, step));
        trails.iter().any(|trail| trail.ends_at(value))
    }

    /// Returns the prefix length of `place` rewritten by `replace_all`, if this path covers `place` or an ancestor.
    pub fn covers(&self, place: &[&str]) -> Option<usize> {
        let mut trails = vec![Trail::start(self)];
        for (depth, next) in place.iter().enumerate() {
            let ends = |trail: &Trail| match self.segments.get(trail.at) {
                None => true,
                // Arrays have no named fields, so traversal stops and rewrites the whole array.
                Some(segment) => *next == "*" && segment != "*" && array_index(segment).is_none(),
            };
            if trails.iter().any(ends) {
                return Some(depth);
            }
            trails = Trail::follow(&trails, *next != "*", |segment| segment == *next || segment == "*" || *next == "*");
        }
        trails.iter().any(|trail| trail.at == self.len()).then_some(place.len())
    }

    pub fn matches(&self, place: &[Step]) -> bool {
        self.segments.len() == place.len() && self.segments.iter().zip(place).all(|(segment, step)| fits(segment, step))
    }
}

fn fits(segment: &str, step: &Step) -> bool {
    segment == "*"
        || match step {
            Step::Key(key) => key == segment,
            Step::Index(at) => array_index(segment) == Some(*at),
        }
}

/// True if `value` can contain `segment` as a child (including `null`, which has nothing to rewrite).
fn can_descend(value: &Value, segment: &str) -> bool {
    match value {
        Value::Null | Value::Obj(_) => true,
        Value::Arr(_) => segment == "*" || array_index(segment).is_some(),
        _ => false,
    }
}

fn array_index(segment: &str) -> Option<usize> {
    segment.parse().ok().filter(|n: &usize| n.to_string() == segment)
}

fn walk<'v>(segments: &[String], value: &'v Value, at: String, visit: &mut dyn FnMut(&str, Found<'v>)) {
    let Some((segment, rest)) = segments.split_first() else {
        return visit(if at.is_empty() { ROOT } else { &at }, Found::Value(value));
    };
    let below = |name: &str| if at.is_empty() { name.to_string() } else { format!("{at}.{name}") };
    match value {
        Value::Arr(items) if segment == "*" => {
            for (i, item) in items.iter().enumerate() {
                walk(rest, item, below(&i.to_string()), visit);
            }
        }
        Value::Arr(items) => match array_index(segment).and_then(|i| items.get(i)) {
            Some(item) => walk(rest, item, below(segment), visit),
            None => visit(&below(segment), if array_index(segment).is_some() { Found::Missing } else { Found::Misshapen }),
        },
        Value::Obj(_) if segment != "*" => match value.get(segment) {
            Some(field) => walk(rest, field, below(segment), visit),
            None => visit(&below(segment), Found::Missing),
        },
        _ => visit(&below(segment), if value.is_null() { Found::Missing } else { Found::Misshapen }),
    }
}

/// Rewrites the outermost value matched by any of `paths`; skips subtrees where `stop` returns true.
///
/// Handles shape mismatches conservatively so untrusted data cannot hide behind altered shapes:
/// `*` on an object matches both its fields and the object itself (singleton list); when traversal
/// cannot descend, the entire blocking value is rewritten.
pub fn replace_all(paths: &[&Path], root: &mut Value, stop: &dyn Fn(&Value) -> bool, change: &mut dyn FnMut(&str, &mut Value)) {
    let trails: Vec<Trail> = paths.iter().map(|path| Trail::start(path)).collect();
    replace_below(&trails, root, stop, change);
}

fn replace_below(trails: &[Trail], value: &mut Value, stop: &dyn Fn(&Value) -> bool, change: &mut dyn FnMut(&str, &mut Value)) {
    if trails.is_empty() || stop(value) {
        return;
    }
    if let Some(trail) = trails.iter().find(|trail| trail.ends_at(value)) {
        return change(&trail.text(), value);
    }
    let mut below = |step: Step, value: &mut Value| replace_below(&Trail::enter(trails, &step), value, stop, change);
    match value {
        Value::Arr(items) => items.iter_mut().enumerate().for_each(|(i, item)| below(Step::Index(i), item)),
        Value::Obj(fields) => fields.iter_mut().for_each(|(name, field)| below(Step::Key(name.clone()), field)),
        _ => {}
    }
}

#[derive(Clone)]
struct Trail<'p> {
    path: &'p Path,
    at: usize,
    /// Wildcard or `0` segments skipped when matching an object directly as a singleton list.
    skipped: Vec<usize>,
}

impl<'p> Trail<'p> {
    fn start(path: &'p Path) -> Trail<'p> {
        Trail { path, at: 0, skipped: Vec::new() }
    }

    fn enter(trails: &[Trail<'p>], step: &Step) -> Vec<Trail<'p>> {
        Trail::follow(trails, matches!(step, Step::Key(_)), |segment| fits(segment, step))
    }

    /// Advances trails by one level. When `in_object`, `*` and `0` may be skipped to treat the object
    /// as a single-element list. Deduplicates trails at the same `(path, at)` to prevent blowup.
    fn follow(trails: &[Trail<'p>], in_object: bool, fits: impl Fn(&str) -> bool) -> Vec<Trail<'p>> {
        let mut next: Vec<Trail> = Vec::new();
        for trail in trails {
            let mut trail = trail.clone();
            while let Some(segment) = trail.path.segments.get(trail.at) {
                let at = trail.at + 1;
                if fits(segment) {
                    if next.iter().any(|known| std::ptr::eq(known.path, trail.path) && known.at == at) {
                        break; // Further skips from this position are already covered.
                    }
                    next.push(Trail { at, ..trail.clone() });
                }
                if !(in_object && ["*", "0"].contains(&segment.as_str()) && at < trail.path.len()) {
                    break;
                }
                trail.skipped.push(trail.at);
                trail.at = at;
            }
        }
        next
    }

    fn ends_at(&self, value: &Value) -> bool {
        self.path.segments.get(self.at).is_none_or(|next| !can_descend(value, next))
    }

    fn text(&self) -> String {
        let passed = self.path.segments[..self.at].iter().enumerate().filter(|(i, _)| !self.skipped.contains(i));
        let passed = passed.map(|(_, segment)| segment.as_str()).collect::<Vec<_>>().join(".");
        if passed.is_empty() { ROOT.into() } else { passed }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    /// When the shape changes, the entire blocking value is rewritten and `lands_on` agrees on the location.
    #[test]
    fn misshapen_values_are_changed_whole() {
        for (paths, content, want) in [
            ("a.*.t", r#"{"a":[{"t":1,"n":2}]}"#, r#"{"a":[{"t":"a.*.t","n":2}]}"#),
            ("a.*.t", r#"{"a":[1,[{"t":1}],null,{}]}"#, r#"{"a":["a.*","a.*",null,{}]}"#),
            ("a.*.t", r#"{"a":true}"#, r#"{"a":"a"}"#),
            ("a.t", r#"{"a":[{"t":1}]}"#, r#"{"a":"a"}"#),
            ("a.1.t", r#"{"a":[1,2]}"#, r#"{"a":[1,"a.1"]}"#),
            ("a.t", r#"{"a":null,"b":1}"#, r#"{"a":null,"b":1}"#),
            ("a", "[1]", r#""$""#),
            ("a", "null", "null"),
            // `*` on an object: each field or the object itself
            ("a.*.t", r#"{"a":{"x":{"t":1,"n":2},"y":3,"z":{"n":4}}}"#, r#"{"a":{"x":{"t":"a.*.t","n":2},"y":"a.*","z":{"n":4}}}"#),
            ("a.*.t", r#"{"a":{"t":1}}"#, r#"{"a":{"t":"a.*"}}"#),
            ("a.*.t", r#"{"a":{"t":{"n":1},"n":{"n":1}}}"#, r#"{"a":{"t":"a.t","n":{"n":1}}}"#),
            ("a.*.t", r#"{"a":{"t":{"t":1}}}"#, r#"{"a":{"t":"a.t"}}"#),
            ("a.0.t", r#"{"a":{"t":{"n":1}}}"#, r#"{"a":{"t":"a.t"}}"#),
            ("*.t", r#"{"t":{"n":1}}"#, r#"{"t":"t"}"#),
            // Numeric field names do not affect sibling fields with the same tail name
            ("a.2024.t", r#"{"a":{"2024":{"t":1},"t":2}}"#, r#"{"a":{"2024":{"t":"a.2024.t"},"t":2}}"#),
            ("a.*.*.t", r#"{"a":{"t":{"n":1}}}"#, r#"{"a":{"t":"a.t"}}"#),
            ("a.*.b.*.t", r#"{"a":{"b":{"t":{"n":1}}}}"#, r#"{"a":{"b":{"t":"a.b.t"}}}"#),
            ("a.*", r#"{"a":{"b":{"n":1}}}"#, r#"{"a":{"b":"a.*"}}"#),
            // Multiple interpretations or paths at different depths: rewrite only the outermost
            ("a.*.b.*.t", r#"{"a":{"b":[{"t":1}]}}"#, r#"{"a":{"b":"a.*"}}"#),
            ("a.*.t|a.b.c.d", r#"{"a":[{"t":1}]}"#, r#"{"a":"a"}"#),
            ("a.b|a.b.c", r#"{"a":{"b":{"c":1}}}"#, r#"{"a":{"b":"a.b"}}"#),
        ] {
            let shown = format!("{paths} {content}");
            let paths: Vec<Path> = paths.split('|').map(|path| Path::parse(path).unwrap()).collect();
            let content = parse(content).unwrap();
            let replaced = |new: &dyn Fn(&str) -> Value| {
                let mut content = content.clone();
                let mut change = |at: &str, value: &mut Value| if !value.is_null() { *value = new(at) };
                replace_all(&paths.iter().collect::<Vec<_>>(), &mut content, &|_| false, &mut change);
                content.text()
            };
            assert_eq!(replaced(&|at| at.into()), parse(want).unwrap().text(), "{shown}");
            assert_eq!(landed(&content, &mut Vec::new(), &paths).text(), replaced(&|_| "x".into()), "{shown}");
        }
    }

    fn landed(value: &Value, place: &mut Vec<Step>, paths: &[Path]) -> Value {
        if !value.is_null() && paths.iter().any(|path| path.lands_on(place, value)) {
            return "x".into();
        }
        let mut below = |step: Step, child: &Value| {
            place.push(step);
            let child = landed(child, place, paths);
            place.pop();
            child
        };
        match value {
            Value::Arr(items) => Value::Arr(items.iter().enumerate().map(|(i, item)| below(Step::Index(i), item)).collect()),
            Value::Obj(fields) => Value::Obj(fields.iter().map(|(name, field)| (name.clone(), below(Step::Key(name.clone()), field))).collect()),
            _ => value.clone(),
        }
    }

    #[test]
    fn covers_every_shape() {
        for (path, place, want) in [
            ("a.*.t", "a.0.t", Some(3)), ("a.*.t", "a.*.t.x", Some(3)), ("a.*.t", "a.t", Some(2)), ("a.*.t", "a.t.x", Some(2)), ("a.*", "a.b", Some(2)),
            ("a.b.c.d", "a.*.x", Some(1)), ("a.b", "*.a.b", Some(0)), ("a.b", "a.b.*.x", Some(2)),
            ("a.*.t", "a", None), ("a.*.t", "a.*.n", None), ("a.*.t", "a.n", None), ("a.t", "a", None), ("a.*", "a", None), ("a", "$", None), ("a.2024.t", "a.t", None),
        ] {
            let place: Vec<&str> = place.split('.').collect();
            assert_eq!(Path::parse(path).unwrap().covers(&place), want, "{path} {place:?}");
        }
    }

    #[test]
    fn many_wildcards_stay_fast() {
        let path = Path::parse(&format!("{}.t", ["*"; 400].join("."))).unwrap();
        let mut content = parse(&format!("{}1{}", r#"{"a":"#.repeat(60), "}".repeat(60))).unwrap();
        replace_all(&[&path], &mut content, &|_| false, &mut |_, value| *value = "x".into());
        assert!(content.text().contains('x'));
        assert!(path.covers(&[&["a"; 60][..], &["t"]].concat()).is_some());
    }
}

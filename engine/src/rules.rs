//! Declarative rules evaluated against `after.inline` or comparing current vs proposed content.

use std::collections::HashSet;

use crate::fields::{Fields, Result};
use crate::json::Value;
use crate::number::Decimal;
use crate::path::{Found, Path, ROOT};
use crate::pattern::{Format, Pattern};

#[derive(Clone, Debug)]
enum Test {
    AtMost(Decimal),
    AtLeast(Decimal),
    Equals(Value),
    OneOf(Vec<Value>),
    Required,
    MaxLength(usize),
    Type(Type),
    Format(Format),
    Pattern(Pattern),
    OnlyFields(Vec<String>),
    Unique,
    MaxSum(Decimal),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Type {
    String,
    Number,
    Integer,
    Boolean,
    Object,
    Array,
}

impl Type {
    const LABELS: [(&'static str, Type); 6] = [
        ("string", Type::String),
        ("number", Type::Number),
        ("integer", Type::Integer),
        ("boolean", Type::Boolean),
        ("object", Type::Object),
        ("array", Type::Array),
    ];

    fn fits(self, value: &Value) -> bool {
        match value {
            Value::Str(_) => self == Type::String,
            Value::Num(number) => self == Type::Number || (self == Type::Integer && number.decimal().is_integer()),
            Value::Bool(_) => self == Type::Boolean,
            Value::Obj(_) => self == Type::Object,
            Value::Arr(_) => self == Type::Array,
            Value::Null => false,
        }
    }

    fn complaint(self) -> &'static str {
        match self {
            Type::String => "is not a string",
            Type::Number => "is not a number",
            Type::Integer => "is not an integer",
            Type::Boolean => "is not true or false",
            Type::Object => "is not an object",
            Type::Array => "is not an array",
        }
    }
}

/// Condition shared by declarative rules and `approval.unless`.
#[derive(Clone, Debug)]
pub struct Condition {
    path: Path,
    test: Test,
    /// When true, missing or null values pass; only valid on rules (never on `approval.unless`).
    is_optional: bool,
    said: String,
}

type Failures = Vec<(String, &'static str)>;

#[derive(Clone, Debug)]
enum Transition {
    Immutable,
    MaxChange(Decimal),
    AppendOnly,
}

#[derive(Clone, Debug)]
enum Demand {
    Content(Condition),
    Change(Path, Transition),
}

const MAX_PLACES: usize = 20;
const MAX_NAME_CHARS: usize = 64;

#[derive(Clone, Debug)]
pub struct Rule {
    pub name: String,
    pub source: Value,
    /// Human-readable requirement shown to rule approvers (without the path).
    pub said: String,
    message: Option<String>,
    demand: Demand,
}

impl Condition {
    pub fn read(fields: &mut Fields) -> Result<Condition> {
        let said = say(fields);
        let path = read_path(fields)?;
        let op = fields.text("op", 1..=64)?;
        let test = match op.as_str() {
            "unique" | "max_sum" if !path.has_wildcard() => {
                return Err(fields.wrong("path", &format!("must contain * for {op}")));
            }
            "required" => Test::Required,
            "unique" => Test::Unique,
            "type" => Test::Type(fields.choice("value", &Type::LABELS)?),
            "format" => Test::Format(fields.choice("value", &Format::LABELS)?),
            "pattern" => {
                let pattern = Pattern::parse(&fields.text("value", 1..=1000)?);
                Test::Pattern(pattern.map_err(|why| fields.wrong("value", &format!("invalid pattern: {why}")))?)
            }
            "only_fields" if fields.has("value") => Test::OnlyFields(fields.texts("value")?),
            op => Test::with_value(op, fields)?,
        };
        Ok(Condition { path, test, is_optional: false, said })
    }

    /// Returns every failing path; `*` matching an empty array passes.
    fn failures(&self, content: &Value) -> Failures {
        let mut failed = Vec::new();
        let mut seen = HashSet::new();
        let mut numbers = Vec::new();
        self.path.each(content, &mut |place, found| {
            let value = match found {
                Found::Value(value) if !value.is_null() => value,
                // Wrong container shape is never treated as "absent", even when optional.
                Found::Misshapen => return failed.push((place.into(), self.test.complaint())),
                _ if self.is_optional => return,
                _ => return failed.push((place.into(), self.test.complaint())),
            };
            match &self.test {
                Test::OnlyFields(allowed) => match value {
                    Value::Obj(fields) => {
                        let extra = fields.iter().filter(|(name, _)| !allowed.contains(name));
                        failed.extend(extra.map(|(name, _)| (below(place, name), "is not an allowed field")));
                    }
                    _ => failed.push((place.into(), self.test.complaint())),
                },
                Test::Unique if !seen.insert(value.canonical()) => failed.push((place.into(), self.test.complaint())),
                Test::MaxSum(_) => match decimal(value) {
                    Some(number) => numbers.push(number),
                    None => failed.push((place.into(), self.test.complaint())),
                },
                test if !test.passes(value) => failed.push((place.into(), test.complaint())),
                _ => {}
            }
        });
        match &self.test {
            // Only check sum when all elements parsed as numbers.
            Test::MaxSum(limit) if failed.is_empty() && !Decimal::add_up_within(&numbers, limit) => {
                failed.push((self.path.text().into(), "sum exceeds limit"));
            }
            _ => {}
        }
        failed
    }

    pub fn implies(&self, old: &Condition) -> bool {
        let Condition { path, test, is_optional, said: _ } = self;
        *path == old.path && test.implies(&old.test) && (!is_optional || old.is_optional)
    }

    pub fn text(&self) -> String {
        format!("{} {}", short(self.path.text()), self.said)
    }

    /// Evaluates `approval.unless`: requires at least one matched value and zero failures (empty arrays do not waive approval).
    pub fn is_met(&self, content: &Value) -> bool {
        let mut count = 0;
        self.path.each(content, &mut |_, _| count += 1);
        count > 0 && self.failures(content).is_empty()
    }
}

pub fn short(text: &str) -> String {
    match text.char_indices().nth(MAX_NAME_CHARS) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.into(),
    }
}

fn below(place: &str, name: &str) -> String {
    let mut name = short(name);
    if place != ROOT {
        name.insert_str(0, &format!("{place}."));
    }
    name
}

fn say(fields: &Fields) -> String {
    let text = |name: &str| fields.get(name).map(|value| value.as_str().map_or_else(|| value.text(), str::to_string)).unwrap_or_default();
    let (op, value) = (text("op"), short(&text("value")));
    let demand = match op.as_str() {
        "lte" => format!("<= {value}"),
        "gte" => format!(">= {value}"),
        "eq" | "in" => format!("must be {value}"),
        "required" => "is required".into(),
        "max_length" => format!("max length {value}"),
        "type" => format!("type {value}"),
        "format" => format!("format {value}"),
        "pattern" => format!("matches {value}"),
        "only_fields" => format!("only fields {value}"),
        "unique" => "must be unique".into(),
        "max_sum" => format!("sum <= {value}"),
        "immutable" => "immutable".into(),
        "max_change" => format!("max change {value}"),
        "append_only" => "append-only".into(),
        op => format!("{op} {value}"),
    };
    if text("optional") == "true" { format!("{demand} (optional)") } else { demand }
}

fn read_path(fields: &mut Fields) -> Result<Path> {
    Path::parse(&fields.text("path", 1..=1024)?).ok_or_else(|| fields.wrong("path", "contains an empty segment"))
}

impl Transition {
    fn read(fields: &mut Fields) -> Result<Option<(Path, Transition)>> {
        let op = fields.get("op").and_then(Value::as_str).map(str::to_string);
        let Some(op) = op.filter(|op| matches!(op.as_str(), "immutable" | "max_change" | "append_only")) else {
            return Ok(None);
        };
        fields.take("op");
        let path = read_path(fields)?;
        if path.has_wildcard() {
            return Err(fields.wrong("path", &format!("cannot contain * for {op}")));
        }
        let transition = match op.as_str() {
            "immutable" => Transition::Immutable,
            "append_only" => Transition::AppendOnly,
            _ => {
                let limit = decimal(&fields.need("value")?).filter(|limit| *limit >= Decimal::ZERO);
                Transition::MaxChange(limit.ok_or_else(|| fields.wrong("value", "must be a non-negative number or decimal string"))?)
            }
        };
        Ok(Some((path, transition)))
    }

    fn implies(&self, old: &Transition) -> bool {
        match (self, old) {
            (Transition::Immutable, Transition::Immutable) | (Transition::AppendOnly, Transition::AppendOnly) => true,
            (Transition::MaxChange(new), Transition::MaxChange(old)) => new <= old,
            _ => false,
        }
    }

    /// Skips transition checks when existing imported data has the wrong type so it can be repaired.
    fn applies_to(&self, before: &Value) -> bool {
        match self {
            Transition::Immutable => true,
            Transition::MaxChange(_) => decimal(before).is_some(),
            Transition::AppendOnly => matches!(before, Value::Arr(_)),
        }
    }

    fn allows(&self, before: &Value, after: Option<&Value>) -> bool {
        let Some(after) = after else { return false };
        match self {
            Transition::Immutable => after.same_as(before),
            Transition::MaxChange(limit) => {
                decimal(before).zip(decimal(after)).is_some_and(|(before, after)| after.is_within(limit, &before))
            }
            Transition::AppendOnly => match (before, after) {
                (Value::Arr(before), Value::Arr(after)) => {
                    before.len() <= after.len() && before.iter().zip(after).all(|(before, after)| before.same_as(after))
                }
                _ => false,
            },
        }
    }

    fn complaint(&self) -> &'static str {
        match self {
            Transition::Immutable => "cannot change existing value",
            Transition::MaxChange(_) => "change exceeds limit or is not a number",
            Transition::AppendOnly => "can only append to existing array",
        }
    }
}

impl Rule {
    pub fn read(value: Value, place: &str) -> Result<Rule> {
        let source = value.clone();
        let mut fields = Fields::of(value, place)?;
        let name = fields.text("name", 1..=128)?;
        let message = fields.maybe_text("message", 0..=1000)?;
        let said = say(&fields);
        let demand = match Transition::read(&mut fields)? {
            Some((path, transition)) => Demand::Change(path, transition),
            None => {
                let mut condition = Condition::read(&mut fields)?;
                condition.is_optional = fields.flag("optional", false)?;
                if condition.is_optional && matches!(condition.test, Test::Required) {
                    return Err(fields.wrong("optional", "cannot be combined with required"));
                }
                Demand::Content(condition)
            }
        };
        fields.end()?;
        Ok(Rule { name, source, said, message, demand })
    }

    pub fn path(&self) -> &Path {
        match &self.demand {
            Demand::Content(condition) => &condition.path,
            Demand::Change(path, _) => path,
        }
    }

    pub fn mentions(&self) -> impl Iterator<Item = &str> {
        let listed = match &self.demand {
            Demand::Content(Condition { test: Test::OnlyFields(names), .. }) => names.as_slice(),
            _ => &[],
        };
        self.path().segments().chain(listed.iter().map(String::as_str))
    }

    pub fn covers(&self, old: &Rule) -> bool {
        match (&self.demand, &old.demand) {
            (Demand::Content(new), Demand::Content(old)) => new.implies(old),
            (Demand::Change(place, new), Demand::Change(old_place, old)) => place == old_place && new.implies(old),
            _ => false,
        }
    }

    pub fn names_fields(&self) -> bool {
        matches!(&self.demand, Demand::Content(Condition { test: Test::OnlyFields(_), .. }))
    }

    pub fn compares_versions(&self) -> bool {
        matches!(self.demand, Demand::Change(..))
    }

    /// Evaluates the rule against `current` and `content` (`None` for reference-only content).
    /// Messages never include content values or configured bounds.
    pub fn problems(&self, current: &Value, content: Option<&Value>) -> Vec<(String, String)> {
        let Some(content) = content else {
            let message = self.message.clone().unwrap_or_else(|| "cannot check reference-only content".into());
            return vec![(self.path().text().into(), message)];
        };
        let mut places = match &self.demand {
            Demand::Content(condition) => condition.failures(content),
            Demand::Change(path, transition) => {
                // Nothing to protect when the path did not exist before.
                let before = path.find(current).filter(|before| transition.applies_to(before));
                let is_broken = before.is_some_and(|before| !transition.allows(before, path.find(content)));
                is_broken.then(|| (path.text().to_string(), transition.complaint())).into_iter().collect()
            }
        };
        let more = places.len().saturating_sub(MAX_PLACES);
        places.truncate(MAX_PLACES);
        let last = places.len();
        let explain = |(at, (place, complaint)): (usize, (String, &str))| {
            let shown = if place == ROOT { "root content" } else { &place };
            let mut message = self.message.clone().unwrap_or_else(|| format!("{shown} {complaint}"));
            if more > 0 && at + 1 == last {
                message.push_str(&format!(" ({more} more locations failed)"));
            }
            (place, message)
        };
        places.into_iter().enumerate().map(explain).collect()
    }
}

impl Test {
    fn with_value(op: &str, fields: &mut Fields) -> Result<Test> {
        let value = fields.need("value")?;
        let bad = |why| fields.wrong("value", why);
        let decimal = || decimal(&value).ok_or_else(|| bad("must be a number or decimal string"));
        Ok(match op {
            "lte" => Test::AtMost(decimal()?),
            "gte" => Test::AtLeast(decimal()?),
            "max_sum" => Test::MaxSum(decimal()?),
            "eq" => Test::Equals(value),
            "in" => match value {
                Value::Arr(options) => Test::OneOf(options),
                _ => return Err(bad("must be an array")),
            },
            "max_length" => match value.as_int().and_then(|n| usize::try_from(n).ok()) {
                Some(limit) => Test::MaxLength(limit),
                None => return Err(bad("must be a non-negative integer")),
            },
            _ => return Err(fields.wrong("op", "unrecognized operator")),
        })
    }

    fn implies(&self, old: &Test) -> bool {
        let is_among = |new: &[Value], old: &[Value]| {
            let known: HashSet<String> = old.iter().map(Value::canonical).collect();
            new.iter().all(|one| known.contains(&one.canonical()))
        };
        match (self, old) {
            (Test::AtMost(new), Test::AtMost(old)) | (Test::MaxSum(new), Test::MaxSum(old)) => new <= old,
            (Test::AtLeast(new), Test::AtLeast(old)) => new >= old,
            (Test::MaxLength(new), Test::MaxLength(old)) => new <= old,
            (Test::OneOf(new), Test::OneOf(old)) => is_among(new, old),
            (Test::OneOf(new), Test::Equals(old)) => is_among(new, std::slice::from_ref(old)),
            (Test::Equals(new), Test::OneOf(old)) => is_among(std::slice::from_ref(new), old),
            (Test::Equals(new), Test::Equals(old)) => new.same_as(old),
            (Test::OnlyFields(new), Test::OnlyFields(old)) => new.iter().all(|name| old.contains(name)),
            (Test::Type(new), Test::Type(old)) => new == old || (*new, *old) == (Type::Integer, Type::Number),
            (Test::Format(new), Test::Format(old)) => new == old,
            (Test::Pattern(new), Test::Pattern(old)) => new == old,
            (Test::Required, Test::Required) | (Test::Unique, Test::Unique) => true,
            _ => false,
        }
    }

    fn passes(&self, value: &Value) -> bool {
        match self {
            Test::AtMost(limit) => decimal(value).is_some_and(|n| n <= *limit),
            Test::AtLeast(limit) => decimal(value).is_some_and(|n| n >= *limit),
            Test::Equals(want) => value.same_as(want),
            Test::OneOf(options) => options.iter().any(|want| value.same_as(want)),
            Test::Required => true,
            Test::MaxLength(limit) => value.as_str().is_some_and(|text| text.chars().count() <= *limit),
            Test::Type(kind) => kind.fits(value),
            Test::Format(format) => value.as_str().is_some_and(|text| format.matches(text)),
            Test::Pattern(pattern) => value.as_str().is_some_and(|text| pattern.matches(text)),
            Test::OnlyFields(_) | Test::Unique | Test::MaxSum(_) => true,
        }
    }

    fn complaint(&self) -> &'static str {
        match self {
            Test::AtMost(_) => "exceeds maximum or is not a number",
            Test::AtLeast(_) => "below minimum or is not a number",
            Test::Equals(_) => "does not match expected value",
            Test::OneOf(_) => "not in allowed values",
            Test::Required => "is required",
            Test::MaxLength(_) => "too long or not a string",
            Test::Type(kind) => kind.complaint(),
            Test::Format(Format::Date) => "is not a valid date (YYYY-MM-DD)",
            Test::Format(Format::DateTime) => "is not a valid RFC 3339 datetime with timezone (e.g. 2026-01-31T08:00:00+08:00)",
            Test::Format(Format::Email) => "is not a valid email address",
            Test::Pattern(_) => "does not match pattern or is not a string",
            Test::OnlyFields(_) => "is not an object",
            Test::Unique => "is duplicated or missing",
            Test::MaxSum(_) => "is not a number",
        }
    }
}

fn decimal(value: &Value) -> Option<Decimal> {
    match value {
        Value::Num(number) => Some(number.decimal()),
        Value::Str(text) => Decimal::from_plain(text),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn holds(condition: &str, content: &str) -> bool {
        let mut fields = Fields::of(parse(condition).unwrap(), "t").unwrap();
        Condition::read(&mut fields).unwrap().failures(&parse(content).unwrap()).is_empty()
    }

    #[test]
    fn numbers_are_compared_as_decimals() {
        let limit = r#"{"path":"a","op":"lte","value":"0.1"}"#;
        assert!(holds(limit, r#"{"a":0.1}"#) && holds(limit, r#"{"a":"0.10"}"#) && holds(limit, r#"{"a":-1e300}"#));
        for over in [r#"0.1000001"#, r#""0.10000000000000000001""#, "true", r#""x""#, r#"" 0""#, "null", "[0]"] {
            assert!(!holds(limit, &format!(r#"{{"a":{over}}}"#)), "{over}");
        }
        assert!(holds(r#"{"path":"a","op":"lte","value":9007199254740992}"#, r#"{"a":9007199254740992}"#));
        assert!(!holds(r#"{"path":"a","op":"lte","value":9007199254740992}"#, r#"{"a":"9007199254740993"}"#));
    }

    #[test]
    fn changes_are_compared_with_the_current_content() {
        let passes = |rule: &str, before: &str, after: &str| {
            let rule = Rule::read(parse(rule).unwrap(), "t").unwrap();
            rule.problems(&parse(before).unwrap(), Some(&parse(after).unwrap())).is_empty()
        };
        let fixed = r#"{"name":"r","path":"a.b","op":"immutable"}"#;
        for (before, after, want) in [
            ("null", "1", true), ("{}", r#"{"a":{"b":1}}"#, true), (r#"{"a":{"b":null}}"#, r#"{"a":{"b":1}}"#, true),
            (r#"{"a":{"b":1}}"#, r#"{"a":{"b":1.0}}"#, true), (r#"{"a":{"b":1}}"#, r#"{"a":{"b":"1"}}"#, false),
            (r#"{"a":{"b":1}}"#, r#"{"a":{}}"#, false), (r#"{"a":{"b":1}}"#, "null", false),
            (r#"{"a":{"b":{"x":1,"y":2}}}"#, r#"{"a":{"b":{"y":2,"x":1}}}"#, true),
            (r#"{"a":{"b":false}}"#, r#"{"a":{"b":null}}"#, false),
        ] {
            assert_eq!(passes(fixed, before, after), want, "{before} → {after}");
        }
        let jump = r#"{"name":"r","path":"a","op":"max_change","value":"0.2"}"#;
        for (before, after, want) in [
            (r#"{"a":0.1}"#, r#"{"a":"0.30"}"#, true), (r#"{"a":0.3}"#, r#"{"a":0.1}"#, true),
            (r#"{"a":0.1}"#, r#"{"a":0.30000000000000004}"#, false), (r#"{"a":"x"}"#, r#"{"a":1}"#, true),
            (r#"{"a":1}"#, r#"{"a":"1e0"}"#, false), (r#"{"a":1}"#, "{}", false), ("{}", r#"{"a":"x"}"#, true),
            (r#"{"a":true}"#, r#"{"a":true}"#, true), (r#"{"a":"x"}"#, "{}", true), (r#"{"a":"x"}"#, "null", true),
        ] {
            assert_eq!(passes(jump, before, after), want, "{before} → {after}");
        }
        let log = r#"{"name":"r","path":"a","op":"append_only"}"#;
        for (before, after, want) in [
            (r#"{"a":[1,{"x":1}]}"#, r#"{"a":[1.0,{"x":1},2]}"#, true), (r#"{"a":[]}"#, r#"{"a":[]}"#, true),
            (r#"{"a":[1,2]}"#, r#"{"a":[1]}"#, false), (r#"{"a":[1,2]}"#, r#"{"a":[2,1,2]}"#, false),
            (r#"{"a":[1]}"#, r#"{"a":{"0":1}}"#, false), (r#"{"a":[]}"#, "{}", false), ("{}", r#"{"a":1}"#, true),
            (r#"{"a":"x"}"#, r#"{"a":["x"]}"#, true), (r#"{"a":{"0":1}}"#, r#"{"a":1}"#, true),
        ] {
            assert_eq!(passes(log, before, after), want, "{before} → {after}");
        }
        for bad in [
            r#"{"name":"r","path":"a.*","op":"append_only"}"#, r#"{"name":"r","path":"a","op":"immutable","value":1}"#,
            r#"{"name":"r","path":"a","op":"max_change","value":-1}"#, r#"{"name":"r","path":"a","op":"max_change","value":"x"}"#,
        ] {
            assert!(Rule::read(parse(bad).unwrap(), "t").is_err(), "{bad}");
        }
    }

    fn failed(rule: &str, content: &str) -> Vec<String> {
        let rule = Rule::read(parse(&format!(r#"{{"name":"r",{rule}}}"#)).unwrap(), "t").unwrap_or_else(|fault| panic!("{rule}: {}", fault.message));
        rule.problems(&Value::Null, Some(&parse(content).unwrap())).into_iter().map(|(place, _)| place).collect()
    }

    #[test]
    fn only_listed_fields() {
        let order = r#""path":"$","op":"only_fields","value":["id","lines"]"#;
        assert_eq!(failed(order, r#"{"id":1,"lines":[{"x":1}]}"#), [""; 0]);
        assert_eq!(failed(order, r#"{"id":1,"admin":true,"b":null}"#), ["admin", "b"]);
        assert_eq!((failed(order, "[]"), failed(order, "null")), (vec!["$".to_string()], vec!["$".to_string()]));
        let line = r#""path":"lines.*","op":"only_fields","value":["sku"]"#;
        assert_eq!(failed(line, r#"{"lines":[{"sku":1},{"sku":1,"free":1},7]}"#), ["lines.1.free", "lines.2"]);
        assert_eq!(failed(r#""path":"$","op":"only_fields","value":[]"#, "{}"), [""; 0]);
        let long = format!(r#"{{"{}":1}}"#, "k".repeat(100));
        assert_eq!(failed(order, &long)[0].chars().count(), MAX_NAME_CHARS + 3);
    }

    #[test]
    fn types_and_formats() {
        for (kind, good, bad) in [
            ("string", &[r#""""#][..], &["1", "[]", "null"][..]), ("number", &["1.5", "-1e300"], &[r#""1""#, "true"]),
            ("integer", &["1", "1.0", "1e3", "-0"], &["1.5", r#""1""#]), ("boolean", &["false"], &["0", r#""true""#]),
            ("object", &["{}"], &["[]"]), ("array", &["[]"], &["{}", r#""[]""#]),
        ] {
            let rule = format!(r#""path":"a","op":"type","value":"{kind}""#);
            good.iter().for_each(|value| assert_eq!(failed(&rule, &format!(r#"{{"a":{value}}}"#)), [""; 0], "{kind} {value}"));
            bad.iter().for_each(|value| assert_eq!(failed(&rule, &format!(r#"{{"a":{value}}}"#)), ["a"], "{kind} {value}"));
        }
        let due = r#""path":"due","op":"format","value":"date""#;
        assert_eq!((failed(due, r#"{"due":"2026-02-28"}"#).len(), failed(due, r#"{"due":"2026-02-30"}"#).len(), failed(due, r#"{"due":20260228}"#).len()), (0, 1, 1));
        let id = r#""path":"id","op":"pattern","value":"PO-[0-9]{4}""#;
        assert_eq!((failed(id, r#"{"id":"PO-2026"}"#).len(), failed(id, r#"{"id":"PO-2026x"}"#).len(), failed(id, "{}").len()), (0, 1, 1));
    }

    #[test]
    fn values_compared_with_each_other() {
        let unique = r#""path":"l.*.sku","op":"unique""#;
        assert_eq!(failed(unique, r#"{"l":[{"sku":1},{"sku":"1"},{"sku":1.0},{"sku":2},{"sku":1}]}"#), ["l.2.sku", "l.4.sku"]);
        assert_eq!((failed(unique, r#"{"l":[]}"#).len(), failed(unique, r#"{"l":[{}]}"#)), (0, vec!["l.0.sku".to_string()]));
        let sum = r#""path":"l.*.n","op":"max_sum","value":"0.3""#;
        assert_eq!(failed(sum, r#"{"l":[{"n":0.1},{"n":"0.2"}]}"#), [""; 0]);
        assert_eq!(failed(sum, r#"{"l":[{"n":0.1},{"n":"0.2"},{"n":"0.0000000000000000000001"}]}"#), ["l.*.n"]);
        assert_eq!(failed(sum, r#"{"l":[{"n":9},{"n":"x"},{}]}"#), ["l.1.n", "l.2.n"]);
    }

    #[test]
    fn optional_values_are_checked_only_when_present() {
        let note = r#""path":"l.*.note","op":"type","value":"string","optional":true"#;
        for fine in ["{}", "null", r#"{"l":null}"#, r#"{"l":[]}"#, r#"{"l":[{},{"note":null},{"note":"x"},null]}"#] {
            assert_eq!(failed(note, fine), [""; 0], "{fine}");
        }
        // Misshapen containers are not treated as absent.
        for (wrong, at) in [(r#"{"l":[{"note":1}]}"#, "l.0.note"), (r#"{"l":"x"}"#, "l.*"), (r#"{"l":[7]}"#, "l.0.note"), ("[]", "l")] {
            assert_eq!(failed(note, wrong), [at], "{wrong}");
        }
        let sum = r#""path":"l.*.n","op":"max_sum","value":1,"optional":true"#;
        assert_eq!((failed(sum, r#"{"l":[{"n":1},{}]}"#).len(), failed(sum, r#"{"l":[{"n":1},{},{"n":1}]}"#).len()), (0, 1));
    }

    #[test]
    fn rules_that_make_no_sense_are_refused() {
        for bad in [
            r#""path":"a","op":"unique""#, r#""path":"a","op":"max_sum","value":1"#, r#""path":"a.*","op":"max_sum","value":"x""#,
            r#""path":"a.*","op":"unique","value":1"#, r#""path":"a","op":"type","value":"text""#, r#""path":"a","op":"type""#,
            r#""path":"a","op":"format","value":"time""#, r#""path":"a","op":"pattern","value":"(a)""#, r#""path":"a","op":"pattern","value":"""#,
            r#""path":"$","op":"only_fields""#, r#""path":"$","op":"only_fields","value":"id""#, r#""path":"$","op":"only_fields","value":[1]"#,
            r#""path":"a","op":"required","optional":true"#, r#""path":"a","op":"immutable","optional":true"#, r#""path":"a","op":"lte","value":1,"optional":1"#,
        ] {
            assert!(Rule::read(parse(&format!(r#"{{"name":"r",{bad}}}"#)).unwrap(), "t").is_err(), "{bad}");
        }
    }

    #[test]
    fn paths_and_types() {
        let each = r#"{"path":"l.*.q","op":"eq","value":1}"#;
        assert!(holds(each, r#"{"l":[]}"#) && holds(each, r#"{"l":[{"q":1.0}]}"#));
        for bad in [r#"{}"#, r#"{"l":null}"#, r#"{"l":{}}"#, r#"{"l":[{"q":1},{}]}"#, r#"{"l":[{"q":"1"}]}"#, "[]", "1"] {
            assert!(!holds(each, bad), "{bad}");
        }
        assert!(holds(r#"{"path":"a","op":"in","value":[{"x":[1,2]}]}"#, r#"{"a":{"x":[1.0,2]}}"#));
        assert!(holds(r#"{"path":"a","op":"max_length","value":2}"#, r#"{"a":"😀é"}"#));
        assert!(!holds(r#"{"path":"a","op":"max_length","value":2}"#, r#"{"a":[]}"#));
        assert!(!holds(r#"{"path":"a","op":"required"}"#, r#"{"a":null}"#));
    }
}

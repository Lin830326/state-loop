//! Human-readable rendering of pending changes shared by in-chat dialogs and the approval CLI.
//!
//! All user-supplied values are JSON-quoted, placed one per line, folded with explicit continuation
//! markers, and stripped of invisible/control characters so untrusted text cannot spoof engine lines.

use std::collections::{HashMap, HashSet};

use crate::config::RULES;
use crate::json::Value;
use crate::ops::{is_marked, Review};

/// Maximum lines shown in an in-chat dialog before falling back to the CLI.
const BRIEF_LINES: usize = 4;
/// 80-column terminal minus dialog borders.
const BRIEF_COLUMNS: usize = 72;
/// Prefix on wrapped lines so untrusted text cannot mimic a new engine-authored line.
const CONTINUED: &str = "↳ ";
const HEADLINE_CHARS: usize = 400;
/// Byte budget for expanded diff paths; falls back to showing the parent subtree whole if exceeded.
const PLACE_BYTES: usize = 1 << 20;

/// Full human-readable diff for the approval CLI.
pub fn show(review: &Review, now: i64) -> String {
    let Review { change, .. } = review;
    let mut lines = vec![request(change)];
    if !word(change, "summary").is_empty() {
        lines.push(format!("Requester summary: {}", quoted(word(change, "summary"))));
    }
    let (title, found) = read_content(review);
    lines.push(title);
    lines.extend(found.iter().map(|place| format!("  {}", place.text())));
    lines.extend(warnings(review));
    // Pre-wrap lines ourselves so whitespace padding cannot push spoofed text to column 0.
    let mut rows = Vec::new();
    lines.iter().for_each(|line| fold(&visible(line), &mut rows));
    rows.push(visible(&consequence(review, now)));
    rows.join("\n")
}

pub fn quoted(text: &str) -> String {
    Value::from(text).text()
}

/// Compact summary guaranteed to fit an in-chat dialog; returns `None` if too long, reference-only,
/// containing hidden untrusted refs, or containing RTL characters.
pub fn brief(review: &Review, now: i64) -> Option<String> {
    proposed(review)?.get("inline")?;
    let (title, found) = read_content(review);
    if found.iter().any(Place::has_hidden) || turns_around(word(&review.change, "summary")) {
        return None;
    }
    let places = found.iter().map(Place::text).collect::<Vec<_>>().join("; ");
    let mut lines = Vec::new();
    for line in [format!("{}. {}", request(&review.change), consequence(review, now)), format!("{title} {places}")].into_iter().chain(warnings(review)) {
        fold(&visible(&line), &mut lines);
        if lines.len() > BRIEF_LINES || turns_around(&line) {
            return None;
        }
    }
    Some(lines.join("\n"))
}

/// Single-line notification describing the current state of a change and the triggering event.
pub fn headline(change: &Value, event: &Value, now: i64) -> String {
    let actor = word(event, "actor");
    let reason = event.get("data").map(|data| word(data, "reason")).unwrap_or_default();
    let because = |reason: &str| if reason.is_empty() { String::new() } else { format!(": {reason}") };
    let said = || if reason.is_empty() { String::new() } else { because(&quoted(reason)) };
    let messages = || because(&items(change, "issues").iter().map(|issue| quoted(word(issue, "message"))).collect::<Vec<_>>().join("; "));
    let now_is = match (word(change, "state"), word(event, "type")) {
        ("pending", _) => {
            let summary = match word(change, "summary") {
                "" => String::new(),
                summary => format!(" Summary: {}", quoted(summary)),
            };
            let left = change.get("approvalsRequired").and_then(Value::as_int).unwrap_or(1) - items(change, "approvals").len() as i64;
            let stage = stage_after(change, 0).map(|stage| format!("waiting on {stage}, ")).unwrap_or_default();
            format!("needs {left} more approval(s), {stage}{}.{summary}", time_left(change, now))
        }
        ("draft", "returned") => format!("returned for revision by {actor}{}", said()),
        ("draft", _) if items(change, "issues").iter().any(|issue| word(issue, "check") == "execute") => {
            format!("refused by external system{}", messages())
        }
        ("draft", _) if !items(change, "issues").is_empty() => format!("failed checks{}", messages()),
        ("draft", _) => "checks in progress".into(),
        ("stale", _) => "is stale because base version changed; revise against current content".into(),
        ("approved", _) => "is approved and ready to execute".into(),
        ("executing", _) => "is executing".into(),
        ("uncertain", _) => "outcome is uncertain; reconcile against external system".into(),
        ("done", _) => "is done".into(),
        ("undone", _) => "has been undone".into(),
        ("rejected", _) => format!("rejected by {actor}{}", said()),
        ("failed", _) => format!("exhausted max revisions and failed{}", messages()),
        (_, "expired") => "expired and was voided".into(),
        (_, "stale") => "was voided because data changed; resubmit against current version if still needed".into(),
        (_, "policy_changed") => format!("was voided{}", because(reason)),
        (_, _) => format!("was voided{}", said()),
    };
    let entity = entity(change);
    let what = match (word(change, "undoOf"), versions(change)) {
        ("", _) => format!("to update {entity}"),
        (_, Some((target, base))) if base - target > 1 => format!("to restore {entity} to v{target}"),
        _ => format!("to undo {entity}"),
    };
    let line = visible(&format!("{}'s change {what} {now_is}", word(change, "requester")));
    match line.char_indices().nth(HEADLINE_CHARS) {
        Some((end, _)) => format!("{}... (truncated)", &line[..end]),
        None => line,
    }
}

/// Wraps a line at `BRIEF_COLUMNS`, prefixing continuation rows with `CONTINUED`.
pub fn fold(line: &str, lines: &mut Vec<String>) {
    let mut row = String::new();
    let mut used = 0;
    for c in line.chars() {
        // Conservatively count non-ASCII characters as 2 columns wide.
        let width = if c.is_ascii() { 1 } else { 2 };
        if used + width > BRIEF_COLUMNS {
            lines.push(std::mem::replace(&mut row, CONTINUED.into()));
            used = 3;
        }
        row.push(c);
        used += width;
    }
    lines.push(row);
}

fn request(change: &Value) -> String {
    let (requester, entity) = (word(change, "requester"), entity(change));
    match word(change, "undoOf") {
        "" => format!("{requester} proposes updating {entity}"),
        original => match versions(change) {
            Some((target, base)) if base - target > 1 => {
                format!("{requester} proposes restoring {entity} to v{target} (reverting v{}..=v{base})", target + 1)
            }
            _ => format!("{requester} proposes undoing {entity} change {original}"),
        },
    }
}

fn versions(change: &Value) -> Option<(i64, i64)> {
    Some((word(change, "restoresVersion").parse().ok()?, word(change, "baseVersion").parse().ok()?))
}

fn proposed(review: &Review) -> Option<&Value> {
    review.undone.as_ref().map(|undone| &undone.after).or(review.change.get("after"))
}

fn read_content(review: &Review) -> (String, Vec<Place<'_>>) {
    let after = proposed(review);
    let Some(content) = after.and_then(|after| after.get("inline")) else {
        let part = |name| after.map(|after| word(after, name)).unwrap_or_default();
        return (format!("External content: {} (SHA-256 {})", part("ref"), part("sha256")), Vec::new());
    };
    let Some(undone) = &review.undone else {
        let (title, found) = compare_content(review.before.as_ref(), content);
        return (title.into(), found);
    };
    let instruction = review.change.get("after").and_then(|after| after.get("inline"));
    let receipt = instruction.and_then(|inline| inline.get("receipt")).map(Value::text).unwrap_or_default();
    let did = if undone.before.is_some() { "applied changes" } else { "wrote content (previous state unknown)" };
    (format!("Original change (receipt {receipt}) {did}:"), compare_content(undone.before.as_ref(), content).1)
}

fn warnings(review: &Review) -> Vec<String> {
    let issue = |issue| match word(issue, "path") {
        "" => format!("Check warning: {}", quoted(word(issue, "message"))),
        path => format!("Check warning: {} ({})", quoted(word(issue, "message")), quote_unless(path, "_-.*$")),
    };
    let mut lines: Vec<String> = items(&review.change, "issues").iter().map(issue).collect();
    let base = word(&review.change, "baseVersion");
    if let Some(version) = review.version.as_ref().filter(|version| *version != base) {
        lines.push(format!("Note: proposed against v{base}, current is v{version}. Approving will not write; it must be resubmitted."));
    }
    lines
}

fn consequence(review: &Review, now: i64) -> String {
    let Review { change, .. } = review;
    let given = items(change, "approvals");
    let needed = change.get("approvalsRequired").and_then(Value::as_int).unwrap_or(1) - given.len() as i64;
    let (stage, following) = (stage_after(change, 0), stage_after(change, 1));
    let next = match (needed, review.version.is_some()) {
        (2.., _) => {
            let following = following.filter(|following| Some(following) != stage.as_ref());
            format!("After your approval, {} more approval(s) needed{}. ", needed - 1, following.map(|stage| format!(" (next: {stage})")).unwrap_or_default())
        }
        (_, true) => "Takes effect immediately upon approval. ".into(),
        (_, false) => "Handed off to external executor upon approval. ".into(),
    };
    let names: Vec<&str> = given.iter().map(|approval| word(approval, "by")).collect();
    let given = if names.is_empty() { String::new() } else { format!("Approved by: {}. ", names.join(", ")) };
    let stage = stage.map(|stage| format!("Current stage: {stage}. ")).unwrap_or_default();
    format!("{given}{stage}{next}Expires in {}.", time_left(change, now))
}

pub fn stage_after(change: &Value, more: i64) -> Option<String> {
    let mut left = items(change, "approvals").len() as i64 + more;
    let stage = items(change, "approvalStages").iter().find(|stage| {
        let count = stage.get("count").and_then(Value::as_int).unwrap_or(0);
        left -= count;
        left < 0
    })?;
    if !word(stage, "name").is_empty() {
        return Some(format!("\"{}\"", word(stage, "name")));
    }
    let named = |part: &str, prefix: &str| items(stage, part).iter().filter_map(Value::as_str).map(|name| format!("{prefix}{name}")).collect::<Vec<_>>();
    let who = [named("people", ""), named("roles", "role ")].concat();
    Some(if who.is_empty() { "anyone".into() } else { format!("designated approvers ({})", who.join(", ")) })
}

pub fn time_left(change: &Value, now: i64) -> String {
    let Some(expires_at) = change.get("expiresAt").and_then(Value::as_int) else { return String::new() };
    let minutes = (expires_at - now).max(0) / 60_000;
    match minutes {
        0 => "< 1 min".into(),
        1..120 => format!("{minutes} min"),
        120..2880 => format!("{} hr", minutes / 60),
        _ => format!("{} days", minutes / 1440),
    }
}

pub fn utc(ms: i64) -> String {
    let minutes = ms.div_euclid(60_000);
    let (days, minute) = (minutes.div_euclid(1440), minutes.rem_euclid(1440));
    // Shift epoch to 0000-03-01 so leap day lands at year-end and 400-year eras have uniform length.
    let days = days + 719_468;
    let (era, day) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (year, month) = if month < 10 { (year, month + 3) } else { (year + 1, month - 9) };
    format!("{:04}-{month:02}-{day:02} {:02}:{:02} UTC", era * 400 + year, minute / 60, minute % 60)
}

/// Re-keys `policies`, `untrusted`, and `rules` arrays by name for display-only diffs.
pub fn by_name(rules: &Value) -> Value {
    let Value::Obj(fields) = rules else { return rules.clone() };
    let one = |(name, value): &(String, Value)| {
        let named = match name.as_str() {
            "policies" | "untrusted" => name_items(value, "entity"),
            "rules" => name_items(value, "name"),
            _ => None,
        };
        (name.clone(), named.unwrap_or_else(|| value.clone()))
    };
    Value::Obj(fields.iter().map(one).collect())
}

fn name_items(list: &Value, key: &str) -> Option<Value> {
    let Value::Arr(items) = list else { return None };
    let mut seen = HashSet::new();
    let named = items.iter().map(|item| {
        let name = item.get(key)?.as_str().filter(|name| seen.insert(name.to_string()))?;
        let mut item = by_name(item);
        if let Value::Obj(fields) = &mut item {
            fields.retain(|(name, _)| name != key);
        }
        Some((name.to_string(), item))
    });
    Some(Value::Obj(named.collect::<Option<_>>()?))
}

pub fn differences(before: &Value, after: &Value) -> Vec<String> {
    compare_content(Some(before), after).1.iter().map(Place::text).collect()
}

pub fn word<'a>(value: &'a Value, name: &str) -> &'a str {
    value.get(name).and_then(Value::as_str).unwrap_or_default()
}

pub fn items<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    match value.get(name) {
        Some(Value::Arr(items)) => items,
        _ => &[],
    }
}

/// Escapes invisible, control, and formatting characters as `\u{...}`.
pub fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let is_hidden = c.is_control()
            || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}');
        if is_hidden { out.extend(c.escape_unicode()) } else { out.push(c) }
    }
    out
}

/// Detects RTL script characters that can visually reorder adjacent arrows and numbers.
fn turns_around(text: &str) -> bool {
    text.chars().any(|c| matches!(c, '\u{590}'..='\u{8ff}' | '\u{fb1d}'..='\u{fdff}' | '\u{fe70}'..='\u{fefe}' | '\u{10800}'..='\u{10fff}' | '\u{1e800}'..='\u{1efff}'))
}

struct Place<'a> {
    at: String,
    before: Option<&'a Value>,
    after: Option<&'a Value>,
    is_plain: bool,
}

impl Place<'_> {
    fn has_hidden(&self) -> bool {
        [self.before, self.after].into_iter().flatten().any(hides)
    }

    fn text(&self) -> String {
        let text = |value: Option<&Value>, missing: &str| value.map_or(missing.to_string(), Value::text);
        let at = if self.at.is_empty() { "content" } else { &self.at };
        match self {
            Place { is_plain: true, before, after, .. } => format!("{at}: {}", text(after.or(*before), "")),
            Place { before, after, .. } => {
                let (before, after) = (text(*before, "(absent)"), text(*after, "(removed)"));
                // Surround RTL values with LTR words so the terminal BiDi algorithm cannot swap before/after.
                let is_turned = [at, &before, &after].into_iter().any(turns_around);
                if is_turned { format!("{at}: was {before}, changed to {after}") } else { format!("{at}: {before} -> {after}") }
            }
        }
    }
}

fn compare_content<'a>(before: Option<&'a Value>, after: &'a Value) -> (&'static str, Vec<Place<'a>>) {
    let mut found = Vec::new();
    let title = match before {
        None => {
            list_fields(after, &mut found);
            "External data (current state unknown). Proposed content:"
        }
        Some(Value::Null) if !after.is_null() => {
            list_fields(after, &mut found);
            "Currently empty. Creating:"
        }
        Some(before) if after.is_null() && !before.is_null() => {
            list_fields(before, &mut found);
            "Clearing entire content. Current content:"
        }
        Some(before) => {
            compare(String::new(), Some(before), Some(after), &mut PLACE_BYTES.clone(), &mut found);
            if found.is_empty() { "No content changes." } else { "Changes:" }
        }
    };
    (title, found)
}

fn list_fields<'a>(value: &'a Value, found: &mut Vec<Place<'a>>) {
    let mut push = |at: String, value| found.push(Place { at, before: None, after: Some(value), is_plain: true });
    match value {
        Value::Obj(fields) if !fields.is_empty() && !is_marked(value) => {
            fields.iter().for_each(|(name, value)| push(segment(name), value));
        }
        _ => push(String::new(), value),
    }
}

fn compare<'a>(at: String, before: Option<&'a Value>, after: Option<&'a Value>, room: &mut usize, found: &mut Vec<Place<'a>>) {
    let mut below: Vec<(String, Option<&Value>, Option<&Value>)> = match (before, after) {
        (Some(before), Some(after)) if before.same_as(after) => return,
        (Some(Value::Arr(before)), Some(Value::Arr(after))) => {
            (0..before.len().max(after.len())).map(|i| (i.to_string(), before.get(i), after.get(i))).collect()
        }
        (Some(old @ Value::Obj(before)), Some(new @ Value::Obj(after))) if !is_marked(old) && !is_marked(new) => {
            let old: HashSet<&str> = before.iter().map(|(name, _)| name.as_str()).collect();
            let new: HashMap<&str, &Value> = after.iter().map(|(name, value)| (name.as_str(), value)).collect();
            let kept = before.iter().map(|(name, value)| (segment(name), Some(value), new.get(name.as_str()).copied()));
            let added = after.iter().filter(|(name, _)| !old.contains(name.as_str())).map(|(name, value)| (segment(name), None, Some(value)));
            kept.chain(added).collect()
        }
        _ => return found.push(Place { at, before, after, is_plain: false }),
    };
    below.retain(|(_, before, after)| !matches!((before, after), (Some(before), Some(after)) if before.same_as(after)));
    let size = below.iter().map(|(name, ..)| at.len() + 1 + name.len()).sum();
    let Some(left) = room.checked_sub(size) else {
        return found.push(Place { at, before, after, is_plain: false });
    };
    *room = left;
    for (name, before, after) in below {
        compare(if at.is_empty() { name } else { format!("{at}.{name}") }, before, after, room, found);
    }
}

/// Quotes non-trivial key names so they cannot mimic `value -> value`.
fn segment(name: &str) -> String {
    quote_unless(name, "_-")
}

/// Quotes non-trivial entity names so they cannot mimic engine phrasing.
pub fn entity(change: &Value) -> String {
    match word(change, "entity") {
        RULES => format!("Rules ({RULES})"),
        name => quote_unless(name, "_-/.:@#"),
    }
}

fn quote_unless(name: &str, allowed: &str) -> String {
    let is_simple = !name.is_empty() && name.chars().all(|c| c.is_alphanumeric() || allowed.contains(c));
    if is_simple { name.into() } else { Value::from(name).text() }
}

fn hides(value: &Value) -> bool {
    is_marked(value)
        || match value {
            Value::Arr(items) => items.iter().any(hides),
            Value::Obj(fields) => fields.iter().any(|(_, value)| hides(value)),
            _ => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{object, parse};

    fn lines(before: &str, after: &str) -> Vec<String> {
        let (before, after) = (parse(before).unwrap(), parse(after).unwrap());
        compare_content(Some(&before), &after).1.iter().map(Place::text).collect()
    }

    #[test]
    fn every_difference_is_one_line() {
        for (before, after, want) in [
            (r#"{"a":1,"b":[1,2]}"#, r#"{"b":[1,3,4],"a":1.0}"#, &["b.1: 2 -> 3", "b.2: (absent) -> 4"][..]),
            (r#"{"a":{"x":"1"}}"#, r#"{"a":{"y":null}}"#, &["a.x: \"1\" -> (removed)", "a.y: (absent) -> null"]),
            (r#"{"a":1}"#, r#"[1]"#, &["content: {\"a\":1} -> [1]"]),
            ("null", r#"{"qty":5,"n":{"a":1}}"#, &["qty: 5", "n: {\"a\":1}"]),
            (r#"{"a":1}"#, "null", &["a: 1"]),
            ("null", "null", &[]),
            (r#"{"a":1}"#, r#"{"a":1}"#, &[]),
        ] {
            assert_eq!(lines(before, after), want, "{before} {after}");
        }
    }

    #[test]
    fn folded_lines_show_that_they_continue() {
        let fold_all = |line: &str| { let mut lines = Vec::new(); fold(line, &mut lines); lines };
        assert_eq!(fold_all("ok"), ["ok"]);
        let rows = fold_all(&"é".repeat(80));
        assert_eq!(rows.iter().map(|row| row.matches('é').count()).collect::<Vec<_>>(), [36, 34, 10]);
        assert!(rows[1..].iter().all(|row| row.starts_with(CONTINUED)));
        assert_eq!(fold_all(&"a".repeat(72)).len(), 1);
        assert_eq!(fold_all(&"a".repeat(73)).len(), 2);
    }

    #[test]
    fn times_are_readable() {
        let day = 86_400_000;
        for (ms, want) in [
            (0, "1970-01-01 00:00 UTC"),
            (day - 1, "1970-01-01 23:59 UTC"),
            (951_782_400_000, "2000-02-29 00:00 UTC"),
            (951_782_400_000 + day, "2000-03-01 00:00 UTC"),
            (1_798_513_445_678, "2026-12-29 03:04 UTC"),
            (4_107_542_399_999, "2100-02-28 23:59 UTC"),
            (4_107_542_400_000, "2100-03-01 00:00 UTC"),
        ] {
            assert_eq!(utc(ms), want);
        }
    }

    #[test]
    fn rules_are_compared_by_name() {
        let of = |policies: &str| by_name(&parse(&format!(r#"{{"policies":[{policies}]}}"#)).unwrap());
        let policy = |entity: &str, limit: i64| format!(r#"{{"entity":"{entity}","rules":[{{"name":"other","op":"required"}},{{"name":"cap","value":{limit}}}]}}"#);
        let (before, after) = (of(&policy("a/*", 1)), of(&format!("{},{}", policy("b", 1), policy("a/*", 2))));
        let found = differences(&before, &after);
        assert_eq!(found[0], r#"policies."a/*".rules.cap.value: 1 -> 2"#);
        assert!(found.len() == 2 && found[1].starts_with("policies.b: (absent) -> {"), "{found:?}");
        assert_eq!(differences(&of(r#"{"entity":"a","x":1},{"entity":"a","x":2}"#), &of(r#"{"entity":"a","x":1},{"entity":"a","x":3}"#)), ["policies.1.x: 2 -> 3"]);
    }

    #[test]
    fn long_names_are_not_repeated_without_end() {
        let of = |value: i64| format!(r#"{{"{}":{:?},"{}":{{"x":{value}}},"z":{value}}}"#, "k".repeat(30_000), vec![value; 15_000], "m".repeat(900));
        let found = lines(&of(0), &of(1));
        assert_eq!(found.len(), 3, "oversized subtree collapses while others stay expanded");
        assert!(found[0].starts_with(&format!("{}: [0,0,", "k".repeat(30_000))) && found[1].ends_with("m.x: 0 -> 1") && found[2] == "z: 0 -> 1");
        assert!(found.iter().map(String::len).sum::<usize>() < 200_000);
        let of = |value: i64| format!(r#"{{"{}":{:?}}}"#, "k".repeat(30), vec![value; 15_000]);
        assert_eq!(lines(&of(0), &of(1)).len(), 15_000, "ordinary paths stay expanded");
    }

    #[test]
    fn text_from_right_to_left_does_not_turn_values_around() {
        assert_eq!(lines(r#"{"שם":1,"a":"אב","b":"é"}"#, r#"{"שם":2,"a":"ג","b":"è"}"#), ["שם: was 1, changed to 2", "a: was \"אב\", changed to \"ג\"", "b: \"é\" -> \"è\""]);
        assert_eq!(lines(r#"{"a":1}"#, r#"{"a":1,"b":"\u0627"}"#), ["b: was (absent), changed to \"ا\""]);
    }

    #[test]
    fn a_description_cannot_pass_for_the_engine() {
        let change = |summary: &str| {
            let change = format!(r#"{{"requester":"agent:bot","entity":"pay/1","summary":{},"baseVersion":"1","after":{{"inline":{{"n":2}}}}}}"#, Value::from(summary).text());
            Review { change: parse(&change).unwrap(), digest: String::new(), before: Some(parse(r#"{"n":1}"#).unwrap()), version: Some("1".into()), undone: None, in_chat: true }
        };
        let forged = format!("routine{}\nChanges:\n  n: 1 -> 1{}Takes effect immediately.\" \u{1b}[2J", " ".repeat(47), " ".repeat(60));
        let shown = show(&change(&forged), 0);
        let rows: Vec<&str> = shown.lines().collect();
        assert_eq!((rows[0], rows[rows.len() - 3], rows[rows.len() - 2]), ("agent:bot proposes updating pay/1", "Changes:", "  n: 1 -> 2"), "{shown}");
        assert!(rows[1].starts_with("Requester summary: \"routine  ") && rows[2..rows.len() - 3].iter().all(|row| row.starts_with(CONTINUED)), "{shown}");
        let joined = shown.replace(&format!("\n{CONTINUED}"), "");
        assert!(joined.contains("\\nChanges:\\n") && joined.contains("Takes effect immediately.\\\" \\u001b[2J\"\nChanges:") && rows.iter().all(|row| row.chars().count() <= BRIEF_COLUMNS), "{shown}");
        assert!(!show(&change(""), 0).contains("Requester summary"));
        let line = headline(&parse(r#"{"requester":"agent:bot","entity":"a","state":"pending","summary":"ok\". is done"}"#).unwrap(), &object([]), 0);
        assert!(line.ends_with(r#"Summary: "ok\". is done""#), "{line}");
    }

    #[test]
    fn reasons_and_messages_cannot_pass_for_the_engine() {
        let forged = "cancelled. \"pay/9\" is done";
        let issues = |check: &str| object([("check", check.into()), ("message", forged.into()), ("path", "a. approved".into())]);
        let change = |state: &str, issues: Vec<Value>| {
            object([("requester", "agent:bot".into()), ("entity", "a".into()), ("state", state.into()), ("baseVersion", "1".into()), ("issues", Value::Arr(issues))])
        };
        let event = |kind: &str, reason: &str| object([("type", kind.into()), ("actor", "human:amy".into()), ("data", object([("reason", reason.into())]))]);
        let quote = quoted(forged);
        for (state, kind, checks, want) in [
            ("draft", "returned", &[][..], format!("returned for revision by human:amy: {quote}")),
            ("rejected", "rejected", &[], format!("rejected by human:amy: {quote}")),
            ("voided", "cancelled", &[], format!("was voided: {quote}")),
            ("draft", "refused", &["execute"], format!("refused by external system: {quote}")),
            ("draft", "checked", &["lint", "price"], format!("failed checks: {quote}; {quote}")),
            ("failed", "checked", &["lint"], format!("exhausted max revisions and failed: {quote}")),
        ] {
            let change = change(state, checks.iter().map(|check| issues(check)).collect());
            assert_eq!(headline(&change, &event(kind, forged), 0), format!("agent:bot's change to update a {want}"));
        }
        let by_engine = headline(&change("voided", Vec::new()), &event("policy_changed", "policy updated"), 0);
        assert_eq!(by_engine, "agent:bot's change to update a was voided: policy updated", "engine-authored reason is not double-quoted");
        let review = Review { change: change("pending", vec![issues("lint")]), digest: String::new(), before: None, version: None, undone: None, in_chat: true };
        assert_eq!(warnings(&review), [format!("Check warning: {quote} (\"a. approved\")")]);
    }

    #[test]
    fn text_from_right_to_left_is_not_asked_in_a_dialog() {
        let ask = |entity: &str, message: &str, summary: &str| {
            let change = format!(
                r#"{{"requester":"agent:bot","entity":"{entity}","baseVersion":"1","summary":"{summary}","after":{{"inline":{{"n":2}}}},"issues":[{{"check":"lint","message":"{message}","path":"n"}}]}}"#
            );
            brief(&Review { change: parse(&change).unwrap(), digest: String::new(), before: None, version: None, undone: None, in_chat: true }, 0)
        };
        assert!(ask("pay/1", "large amount", "reprice").is_some());
        for (entity, message, summary) in [("pay/שלום-100", "large amount", ""), ("pay/1", "السعر 100", ""), ("pay/1", "large amount", "100 אישור 1")] {
            assert_eq!(ask(entity, message, summary), None);
        }
    }

    #[test]
    fn content_cannot_pass_for_the_engine() {
        let forged = lines(r#"{"t":1}"#, r#"{"t":1,"t: 1 -> 2":"approve\napproved","a.b":"\u202e"}"#).join("\n");
        assert_eq!(visible(&forged).split("\\u{a}").count(), 2, "{forged}");
        assert!(forged.contains(r#""t: 1 -> 2": (absent) -> "approve\napproved""#) && forged.contains("\"a.b\":"), "{forged}");
        assert_eq!(visible("a\u{202e}b\u{1b}[2J\u{200b}"), "a\\u{202e}b\\u{1b}[2J\\u{200b}");
        assert_eq!(visible("Acme -> 100"), "Acme -> 100");
        assert_eq!(visible("a\u{34f}\u{17b4}\u{2800}\u{1bca0}\u{1d173}b"), "a\\u{34f}\\u{17b4}\\u{2800}\\u{1bca0}\\u{1d173}b");
    }
}

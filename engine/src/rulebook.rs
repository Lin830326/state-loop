//! `rules` subcommand: inspect active rules, submit config changes, and recover rule approvers at the terminal.

use std::io::{self, Write};
use std::sync::Arc;

use crate::approve::Typed;
use crate::config::{Config, RULES};
use crate::engine::fault_of;
use crate::host::now;
use crate::json::Value;
use crate::model::{issues_of, Change, State};
use crate::ops::rules::{self, asks_for, Outcome, Rules, Submitted, TENANT};
use crate::present::{by_name, differences, quoted, utc, visible, word};
use crate::protocol::Actor;
use crate::sqlite;
use crate::store::{Event, ReadOnlyStore, Store};

const NOTE_CHARS: usize = 1_000;
const MAX_PLACES: usize = 20;
const PAGE: i64 = 50;

pub fn apply(db: &str, file: Config, actor: &Actor, note: &str) -> Result<String, String> {
    if note.chars().count() > NOTE_CHARS {
        return Err(format!("--note cannot exceed {NOTE_CHARS} characters"));
    }
    let store = open(db)?;
    let now = now().map_err(|fault| fault.message)?;
    let submitted = rules::submit(&store, Arc::new(file), actor, now, note).map_err(|stop| fault_of(stop).message)?;
    Ok(lines(told(&submitted)))
}

fn told(submitted: &Submitted) -> Vec<String> {
    let Submitted { outcome, rules: Rules { version, config }, dropped } = submitted;
    let mut lines = vec![match outcome {
        Outcome::First => "Set as rules v1.".to_string(),
        Outcome::Same => format!("Matches active rules (v{version}); nothing to change."),
        Outcome::InForce => format!("Applied; now on rules v{version}."),
        Outcome::Waiting(change) => format!("Approval required before taking effect ({}); still on v{version}.", change.id),
        Outcome::StillWaiting(change) => format!("Identical rule change is already pending approval ({}); still on v{version}.", change.id),
    }];
    lines.extend(dropped.as_ref().map(|dropped| match outcome {
        Outcome::Same => format!("Withdrew pending rule change {dropped}."),
        _ => format!("Voided previously pending {dropped} and replaced it with this submission."),
    }));
    if let Outcome::Waiting(change) = outcome {
        lines.extend(reminders(change));
        lines.push(who_approves(config));
    }
    if matches!(outcome, Outcome::Waiting(_) | Outcome::StillWaiting(_)) {
        lines.push("Agent tools cannot query rule changes; run `rules` to check progress.".into());
    }
    lines
}

fn reminders(change: &Change) -> Vec<String> {
    let issues = issues_of(&change.checks);
    let line = |issue: &Value| {
        let place = Some(word(issue, "path")).filter(|path| !path.is_empty()).map(|path| format!(" ({path})")).unwrap_or_default();
        format!("  {}{place}", word(issue, "message"))
    };
    if issues.is_empty() { vec!["  No loosening detected, but ruleChanges.mode is set to all.".into()] } else { issues.iter().map(line).collect() }
}

fn who_approves(config: &Config) -> String {
    let changes = &config.rule_changes;
    let place = match &changes.tenant {
        Some(tenant) => format!("Approvers in tenant {tenant} can review it in their normal approval queue"),
        None => "No tenant is set; approve it locally with the `approve` CLI".into(),
    };
    format!("Must be {}. {place}.", changes.settings.approval.by_whom())
}

/// Read-only view of active rules, config diff, pending rule change, and history.
pub fn show(db: &str, file: Option<Result<Config, String>>) -> Result<String, String> {
    let now = now().map_err(|fault| fault.message)?;
    let store = ReadOnlyStore::open(db).map_err(|error| format!("cannot open ledger {db}: {error}"))?;
    let failed = |error: sqlite::Error| format!("failed to read ledger: {error}");
    let tx = store.read().map_err(failed)?;
    let Some(rules) = Rules::read(store.state(TENANT, RULES).map_err(failed)?).map_err(|fault| fault.message)? else {
        return Ok("No rules in ledger yet. The config file becomes v1 on the first request or `rules apply`.".into());
    };
    let mut found = Vec::new();
    loop {
        let page = store.latest_changes(TENANT, RULES, found.last().map(|(change, _): &(Change, _)| change.row), PAGE).map_err(failed)?;
        let is_last = (page.len() as i64) < PAGE;
        for change in page {
            let last = store.last_progress(&change.id).map_err(failed)?;
            found.push((change, last));
        }
        if is_last {
            break;
        }
    }
    tx.commit().map_err(failed)?;

    let is_waiting = |change: &Change| change.state == State::Pending && change.lapsed(now).is_none();
    let waiting = found.iter().find(|(change, _)| is_waiting(change)).map(|(change, _)| change);
    let mut lines = vec![format!("Active rules: v{}", rules.version), format!("Rule changes: {}", rules.config.rule_changes.text())];
    lines.extend(file.map(|file| about_file(&rules.config, &file, waiting)).unwrap_or_default());
    if let Some(change) = waiting {
        lines.extend([String::new(), format!("Pending {}: {}", change.id, asked(change))]);
        lines.extend(places(change));
        lines.extend(reminders(change));
        lines.push(format!("  Must be {}, expires {}", rules.config.rule_changes.settings.approval.by_whom(), change.expires_at.map(utc).unwrap_or_default()));
    }
    lines.extend([String::new(), "History (newest first):".into()]);
    for (change, last) in found.iter().filter(|(change, _)| !is_waiting(change)) {
        lines.push(story(change, last.as_ref()));
        lines.extend(places(change));
    }
    Ok(self::lines(lines))
}

fn about_file(current: &Config, file: &Result<Config, String>, waiting: Option<&Change>) -> Vec<String> {
    let file = match file {
        Err(problem) => return vec![problem.clone()],
        Ok(file) if file.source.same_as(&current.source) => return vec!["Config file: matches active rules".into()],
        Ok(file) if waiting.is_some_and(|change| asks_for(change, file)) => return vec!["Config file: pending approval (see below)".into()],
        Ok(file) => file,
    };
    let then = if rules::compare(current, file).1 { "requires approval" } else { "takes effect immediately" };
    let mut lines = vec![format!("Config file: differs from active rules (not submitted). Running `rules apply` {then}:")];
    lines.extend(listed(differences(&by_name(&current.source), &by_name(&file.source))));
    lines
}

fn asked(change: &Change) -> String {
    let note = if change.summary.is_empty() { String::new() } else { format!(", note: {}", quoted(&change.summary)) };
    let approved: String = change.approvals.iter().map(|one| format!(", approved by {} at {}", one.by, utc(one.at))).collect();
    format!("submitted by {} at {}{note}{approved}", change.requester, utc(change.created_at))
}

fn story(change: &Change, last: Option<&Event>) -> String {
    let part = |name| last.map(|event| word(&event.data, name)).unwrap_or_default();
    let (kind, who) = last.map(|event| (event.kind.as_str(), event.actor.as_str())).unwrap_or_default();
    let version = change.new_version.as_deref().unwrap_or_default();
    let asked = asked(change);
    let ending = match (change.state, kind) {
        (State::Done, "imported") => return format!("v{version}: {asked}, initial ruleset"),
        (State::Done, "recovered") => return format!("v{version}: {asked}, rule approvers reset at terminal"),
        (State::Done, _) => return format!("v{version}: {asked}"),
        (State::Rejected, _) => format!("rejected by {who}: {}", quoted(part("reason"))),
        (_, "superseded") => format!("replaced by {}", part("by")),
        (_, "cancelled") => format!("cancelled by {who}: {}", quoted(part("reason"))),
        (State::Pending, _) | (_, "expired") => "approval deadline expired".into(),
        _ => "voided".into(),
    };
    format!("Not applied {}: {asked}, {ending}", change.id)
}

fn places(change: &Change) -> Vec<String> {
    let compared = change.before.as_ref().zip(change.after.inline());
    compared.map(|(before, after)| listed(differences(&by_name(before), &by_name(after)))).unwrap_or_default()
}

fn listed(places: Vec<String>) -> Vec<String> {
    if places.is_empty() {
        return vec!["  (field order only)".into()];
    }
    let more = places.len().saturating_sub(MAX_PLACES);
    let mut lines: Vec<String> = places.into_iter().take(MAX_PLACES).map(|place| format!("  {place}")).collect();
    lines.extend((more > 0).then(|| format!("  ... and {more} more")));
    lines
}

/// Interactive terminal recovery replacing only `ruleChanges` when rule approvers are unavailable.
pub fn recover(db: &str, file: &Config, actor: &Actor, typed: &Typed, mut output: impl Write) -> Result<(), String> {
    let unreadable = |error: sqlite::Error| format!("cannot open ledger {db}: {error}");
    let kept = ReadOnlyStore::open(db).and_then(|store| store.state(TENANT, RULES)).map_err(unreadable)?;
    let current = Rules::read(kept).map_err(|fault| fault.message)?.ok_or("no rules in ledger yet; nothing to reset")?;
    let say = |output: &mut dyn Write, text: &str| {
        let shown = write!(output, "{text}").and_then(|()| output.flush());
        shown.map_err(|error| format!("failed to write stdout: {error}"))
    };
    if !file.moves_rule_approval(&current.config) {
        return say(&mut output, "Rule approval settings already match the config file; nothing to change.\n");
    }
    let only_approval = Config::read(current.config.with_rule_approval_of(file)).map_err(|fault| fault.message)?;
    let mut shown = vec![
        format!("Resetting rule approval settings (currently v{}):", current.version),
        format!("  Current: {}", current.config.rule_changes.text()),
        format!("  New:     {}", only_approval.rule_changes.text()),
    ];
    let left = differences(&by_name(&only_approval.source), &by_name(&file.source));
    if !left.is_empty() {
        shown.push("Other differences in the config file will NOT be applied (submit them with `rules apply`):".into());
        shown.extend(listed(left));
    }
    let mut ask = |question: &str| {
        say(&mut output, question)?;
        typed.recv().ok().transpose().map_err(|error| format!("failed to read stdin: {error}")).map(|line| line.unwrap_or_default().trim().to_string())
    };
    let reason = ask(&format!("{}\nReason (recorded in audit log): ", lines(shown)))?;
    if reason.is_empty() || reason.chars().count() > NOTE_CHARS {
        return Err(format!("Reason must be 1..={NOTE_CHARS} characters. Nothing was changed."));
    }
    if ask("Type yes to confirm: ")? != "yes" {
        return Err("Did not type yes. Nothing was changed.".into());
    }
    let now = now().map_err(|fault| fault.message)?;
    let version = rules::recover(&open(db)?, file, actor, now, &reason, current.version).map_err(|stop| fault_of(stop).message)?;
    say(&mut output, &format!("Updated; now on rules v{version}.\n"))
}

fn open(db: &str) -> Result<Store, String> {
    Store::open(db).map_err(|error| format!("cannot open ledger {db}: {error}"))
}

/// Escapes control characters because lines may include user-supplied text.
fn lines(lines: Vec<String>) -> String {
    lines.iter().map(|line| visible(line)).collect::<Vec<_>>().join("\n")
}

pub fn print(text: &str) -> Result<(), String> {
    writeln!(io::stdout(), "{text}").map_err(|error| format!("failed to write stdout: {error}"))
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;
    use crate::approve::Session;
    use crate::engine::Engine;
    use crate::host::Who;

    fn new_ledger(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("rules-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("l.db").to_str().unwrap().into()
    }

    fn config(most: i64, approval: &str) -> Config {
        let policy = format!(r#"{{"entity":"*","execution":"engine","rules":[{{"name":"cap","path":"n","op":"lte","value":{most}}}]}}"#);
        Config::parse(&format!(r#"{{"policies":[{policy}],"ruleChanges":{{"approval":{approval}}}}}"#)).unwrap()
    }

    fn typing(text: &str) -> Typed {
        let (sender, typed) = mpsc::channel();
        text.lines().for_each(|line| sender.send(Ok(line.to_string())).unwrap());
        typed
    }

    fn actor(kind: &str, id: &str) -> Actor {
        rules::on_their_side(&Who::new(kind, id, "x").unwrap().actor)
    }

    #[test]
    fn a_person_at_the_terminal_approves_looser_rules() {
        let db = new_ledger("approve");
        assert_eq!(apply(&db, config(1, "{}"), &actor("agent", "dev"), "").unwrap(), "Set as rules v1.");
        let said = apply(&db, config(2, "{}"), &actor("agent", "dev"), "peak season").unwrap();
        assert!(said.contains("still on v1") && said.contains("approved by any 1 person") && said.contains("`approve` CLI"), "{said}");
        let engine = Engine::open(&db, config(2, "{}")).unwrap();
        assert!(engine.notice.as_ref().is_some_and(|notice| notice.contains("pending approval")), "{:?}", engine.notice);
        let sit = |who: Who, typed: &str| {
            let mut output = Vec::new();
            Session::new(&engine, &who, typing(typed), &mut output).run().unwrap();
            String::from_utf8(output).unwrap()
        };
        let amy = || Who::new("human", "amy", "t").unwrap();
        // No tenant configured, so only an interactive terminal user can see it.
        assert!(sit(amy(), "q\n").contains("No changes pending approval"));
        let shown = sit(amy().at_terminal(), "1\nb\na\nq\n");
        assert!(shown.contains("Rules (state-loop/rules)") && shown.contains("policies.\"*\".rules.cap.value: 1 -> 2") && shown.contains("Loosening"), "{shown}");
        assert!(!shown.contains("return") && shown.contains("Unknown option") && shown.contains("updated to v2"), "{shown}");
        assert!(show(&db, None).unwrap().starts_with("Active rules: v2"));
    }

    #[test]
    fn only_who_approves_is_reset() {
        let db = new_ledger("recover");
        let (gone, here) = (r#"{"people":["gone"]}"#, r#"{"people":["amy"]}"#);
        apply(&db, config(1, gone), &actor("agent", "dev"), "").unwrap();
        let waiting = apply(&db, config(5, here), &actor("agent", "dev"), "").unwrap();
        let waiting = &waiting[waiting.find("chg-").unwrap()..][..28];
        let amy = rules::on_their_side(&Who::new("human", "amy", "x").unwrap().at_terminal().actor);
        let reset = |file: Config, typed: &str| {
            let mut output = Vec::new();
            let done = recover(&db, &file, &amy, &typing(typed), &mut output);
            (done, String::from_utf8(output).unwrap())
        };
        // Non-terminal actor is rejected even after prompts.
        assert!(recover(&db, &config(5, here), &actor("human", "amy"), &typing("left company\nyes\n"), Vec::new()).is_err());
        for (typed, why) in [("", "Reason"), ("  \nyes\n", "Reason"), ("left company\n", "yes"), ("left company\ny\n", "yes")] {
            let (done, _) = reset(config(5, here), typed);
            assert!(done.as_ref().is_err_and(|error| error.contains(why) && error.contains("Nothing was changed")), "{done:?}");
        }
        assert!(show(&db, None).unwrap().starts_with("Active rules: v1"));
        let (done, shown) = reset(config(5, here), "left company\nyes\n");
        done.unwrap();
        assert!(shown.contains("approved by gone") && shown.contains("approved by amy") && shown.contains("will NOT be applied") && shown.contains("1 -> 5") && shown.contains("v2"), "{shown}");
        let shown = show(&db, Some(Ok(config(1, here)))).unwrap();
        assert!(shown.contains("Config file: matches active rules") && shown.contains("note: \"left company\", rule approvers reset at terminal"), "{shown}");
        assert!(shown.contains(&format!("Not applied {waiting}")), "{shown}");
        let (done, shown) = reset(config(5, here), "");
        assert!(done.is_ok() && shown.contains("nothing to change"), "{shown}");
    }
}

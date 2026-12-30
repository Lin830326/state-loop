//! Interactive terminal CLI for human approvers reviewing pending changes out-of-band.

use std::io::{self, Write};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use crate::config::RULES;
use crate::engine::Engine;
use crate::error::{self, Fault};
use crate::host::{now, Who};
use crate::json::{self, object, Value};
use crate::present::{entity, fold, items, quoted, show, stage_after, time_left, visible, word};

const PAGE: i64 = 20;
const POLL: Duration = Duration::from_secs(1);
const NOTE_CHARS: usize = 80;
const BELL: char = '\u{7}';

pub type Typed = Receiver<io::Result<String>>;

pub struct Session<'a, W> {
    engine: &'a Engine,
    approver: &'a Who,
    typed: Typed,
    output: W,
    seen: i64,
}

/// Reads stdin on a background thread so incoming pending changes can be surfaced while waiting.
pub fn typed(input: io::Stdin) -> Typed {
    let (sender, typed) = mpsc::channel();
    thread::spawn(move || {
        for line in input.lines() {
            // Invalid UTF-8 bytes are recoverable; other I/O errors end the reader.
            let is_last = matches!(&line, Err(e) if e.kind() != io::ErrorKind::InvalidData);
            if sender.send(line).is_err() || is_last {
                return;
            }
        }
    });
    typed
}

enum Next {
    List,
    Page(Value),
    Quit,
}

impl<'a, W: Write> Session<'a, W> {
    pub fn new(engine: &'a Engine, approver: &'a Who, typed: Typed, output: W) -> Session<'a, W> {
        Session { engine, approver, typed, output, seen: 0 }
    }

    pub fn run(&mut self) -> io::Result<()> {
        let mut cursor = Value::Null;
        loop {
            cursor = match self.list(cursor)? {
                Next::List => Value::Null,
                Next::Page(cursor) => cursor,
                Next::Quit => return Ok(()),
            };
        }
    }

    fn list(&mut self, cursor: Value) -> io::Result<Next> {
        // Record `seen` before listing so arrivals mid-fetch are not missed (`arrived` deduplicates).
        let page = self.approver.latest(self.engine).and_then(|seen| Ok((seen, self.page(cursor)?, now()?)));
        let (page, now) = match page {
            Ok((seen, page, now)) => {
                self.seen = seen;
                (page, now)
            }
            Err(fault) => {
                self.explain(&fault)?;
                return Ok(self.ask("Press Enter to retry, q to quit: ")?.map_or(Next::Quit, |line| if line == "q" { Next::Quit } else { Next::List }));
            }
        };
        let Page { mut changes, for_others, more } = page;
        writeln!(self.output, "\n{}", if changes.is_empty() { "No changes pending approval." } else { "Pending approvals:" })?;
        for (i, change) in changes.iter().enumerate() {
            self.line(i + 1, change, now)?;
        }
        if for_others > 0 {
            writeln!(self.output, "({for_others} other change(s) waiting on other approvers, not listed.)")?;
        }
        let next_page = if more.is_some() { ", m next page" } else { "" };
        loop {
            let pick = if changes.is_empty() { "" } else { "Enter number to review, " };
            let question = format!("{pick}Enter to refresh{next_page}, q to quit: ");
            let line = match self.ask_or_news(&question, &mut changes)? {
                Asked::Typed(line) => line,
                Asked::News => continue,
                Asked::Ended => return Ok(Next::Quit),
            };
            let picked = line.parse::<usize>().ok().and_then(|number| changes.get(number.checked_sub(1)?));
            match (line.as_str(), picked, &more) {
                ("", ..) => return Ok(Next::List),
                ("q", ..) => return Ok(Next::Quit),
                ("m", _, Some(more)) => return Ok(Next::Page(more.clone())),
                (_, Some(change), _) => return self.review(word(change, "change")),
                _ => writeln!(self.output, "Unknown option.")?,
            }
        }
    }

    /// Fetches a page of changes actionable by this approver, counting skipped ones awaiting others.
    fn page(&self, mut cursor: Value) -> Result<Page, Fault> {
        let mut page = Page { changes: Vec::new(), for_others: 0, more: None };
        loop {
            let mut input = json::fields_of([("state", "pending".into()), ("limit", PAGE.into())]);
            input.extend((!cursor.is_null()).then(|| ("cursor".to_string(), cursor)));
            let found = self.approver.run(self.engine, "change.list", Value::Obj(input))?;
            for change in items(&found, "changes") {
                match self.approver.refusal(self.engine, word(change, "change"))? {
                    Some(fault) if fault.code == error::NOT_APPROVER => page.for_others += 1,
                    _ => page.changes.push(change.clone()),
                }
            }
            page.more = found.get("cursor").filter(|cursor| !cursor.is_null()).cloned();
            match &page.more {
                Some(next) if page.changes.len() < PAGE as usize => cursor = next.clone(),
                _ => return Ok(page),
            }
        }
    }

    fn line(&mut self, number: usize, change: &Value, now: i64) -> io::Result<()> {
        let summary = match word(change, "summary") {
            "" => String::new(),
            summary => match summary.char_indices().nth(NOTE_CHARS) {
                Some((end, _)) => format!(". Summary: {}...", quoted(&summary[..end])),
                None => format!(". Summary: {}", quoted(summary)),
            },
        };
        let is_waiting_for_others = items(change, "approvals").iter().any(|a| word(a, "by") == self.approver.actor.name);
        let done = if is_waiting_for_others { ", you approved, waiting on others" } else { "" };
        let left = time_left(change, now);
        let stage = stage_after(change, 0).filter(|_| !is_waiting_for_others).map(|stage| format!(", stage {stage}")).unwrap_or_default();
        let line = format!("{number:>3}. {}, by {}, {left} left{stage}{done}{summary}", entity(change), word(change, "requester"));
        let mut rows = Vec::new();
        fold(&visible(&line), &mut rows);
        writeln!(self.output, "{}", rows.join("\n"))
    }

    /// Prompts for input while appending newly arrived changes with monotonically increasing numbers
    /// so a number the user is about to type never shifts to a different change.
    fn ask_or_news(&mut self, question: &str, changes: &mut Vec<Value>) -> io::Result<Asked> {
        self.show_question(question)?;
        loop {
            match self.typed.recv_timeout(POLL) {
                Ok(line) => return understood(line).map(Asked::Typed),
                Err(RecvTimeoutError::Disconnected) => return Ok(Asked::Ended),
                Err(RecvTimeoutError::Timeout) => {}
            }
            let (arrived, now) = match self.arrived(changes) {
                Ok(arrived) => arrived,
                Err(fault) => {
                    writeln!(self.output, "{BELL}\nAuto-refresh paused; press Enter to retry.")?;
                    self.explain(&fault)?;
                    return Ok(self.ask(question)?.map_or(Asked::Ended, Asked::Typed));
                }
            };
            if arrived.is_empty() {
                continue;
            }
            writeln!(self.output, "{BELL}\nNew change(s) pending approval:")?;
            for change in arrived {
                self.line(changes.len() + 1, &change, now)?;
                changes.push(change);
            }
            return Ok(Asked::News);
        }
    }

    fn arrived(&mut self, known: &[Value]) -> Result<(Vec<Value>, i64), Fault> {
        let mut found = Vec::new();
        loop {
            let news = self.approver.news(self.engine, Some(self.seen))?;
            self.seen = news.seen;
            found.extend(news.items.iter().filter_map(|item| item.get("change")).filter(|change| word(change, "state") == "pending").cloned());
            if !news.has_more {
                break;
            }
        }
        // Keep stage in the identity check so advancing to a later stage re-notifies the next approver.
        let same = |a: &Value, b: &Value| ["change", "digest"].iter().all(|name| word(a, name) == word(b, name)) && stage_after(a, 0) == stage_after(b, 0);
        found.retain(|change| !known.iter().any(|old| same(old, change)));
        Ok((found, now()?))
    }

    fn review(&mut self, change: &str) -> io::Result<Next> {
        let (review, is_rules) = match self.approver.review(self.engine, change).and_then(|review| Ok((show(&review, now()?), review))) {
            Ok((shown, review)) => {
                writeln!(self.output, "\n{shown}\n")?;
                (review.digest, word(&review.change, "entity") == RULES)
            }
            Err(fault) => return self.explain(&fault).map(|()| Next::List),
        };
        // Rule changes come from the config file and cannot be returned for revision.
        let return_it = if is_rules { "" } else { "b return, " };
        let question = format!("a approve, {return_it}c reject, Enter back to list: ");
        let decision = loop {
            match self.ask(&question)?.as_deref() {
                None => return Ok(Next::Quit),
                Some("") => return Ok(Next::List),
                Some("a") => break "approve",
                Some("b") if !is_rules => break "return",
                Some("c") => break "reject",
                Some(_) => writeln!(self.output, "Unknown option.")?,
            }
        };
        let mut input = json::fields_of([
            ("change", change.into()),
            ("decision", decision.into()),
            ("digest", review.into()),
            ("via", "cli".into()),
        ]);
        if decision != "approve" {
            match self.ask("Reason: ")? {
                None => return Ok(Next::Quit),
                Some(reason) if reason.is_empty() => {
                    writeln!(self.output, "Reason is required; decision not submitted.")?;
                    return Ok(Next::List);
                }
                Some(reason) => input.push(("reason".into(), reason.into())),
            }
        }
        match self.approver.run(self.engine, "change.decide", Value::Obj(input)) {
            Ok(result) => writeln!(self.output, "{}", visible(&outcome(&result)))?,
            Err(fault) => self.explain(&fault)?,
        }
        Ok(Next::List)
    }

    fn ask(&mut self, question: &str) -> io::Result<Option<String>> {
        self.show_question(question)?;
        self.typed.recv().ok().map(understood).transpose()
    }

    fn show_question(&mut self, question: &str) -> io::Result<()> {
        write!(self.output, "{question}")?;
        self.output.flush()
    }

    fn explain(&mut self, fault: &Fault) -> io::Result<()> {
        let why = match fault.code {
            code if code == error::STATE => "Already handled by someone else or policy just changed; decision not recorded.",
            code if code == error::CONTENT_CHANGED => "Content changed since you viewed it; decision not recorded. Please review again.",
            code if code == error::INTERNAL => "Internal engine error; refresh to check whether your decision was recorded.",
            _ => &fault.message,
        };
        writeln!(self.output, "{}", visible(why))
    }
}

struct Page {
    changes: Vec<Value>,
    for_others: usize,
    more: Option<Value>,
}

enum Asked {
    Typed(String),
    News,
    Ended,
}

fn understood(line: io::Result<String>) -> io::Result<String> {
    match line {
        Ok(line) => Ok(line.trim().to_string()),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => Ok("?".into()),
        Err(e) => Err(e),
    }
}

fn outcome(result: &Value) -> String {
    let change = result.get("change").cloned().unwrap_or(object([]));
    match word(&change, "state") {
        "done" => format!("Approved. {} updated to v{}.", entity(&change), word(&change, "newVersion")),
        "approved" => "Approved; waiting for external executor.".into(),
        "pending" => {
            let left = items(result, "waitingFor").first().and_then(|wait| wait.get("remaining")?.as_int());
            let stage = stage_after(&change, 0).map(|stage| format!(", waiting on {stage}")).unwrap_or_default();
            format!("Approved; {} more approval(s) needed{stage}.", left.unwrap_or(1))
        }
        "stale" => "Data changed concurrently; not written. Must be resubmitted.".into(),
        "draft" => "Returned for revision.".into(),
        "rejected" => "Rejected.".into(),
        other => format!("Current state: {other}."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    const CONFIG: &str = r#"{"policies":[{"entity":"*","execution":"engine","approval":{"count":1}}],
        "untrusted":[{"entity":"mail/*","paths":["body"]}]}"#;

    fn session(name: &str, typed: &str) -> (String, Engine) {
        let dir = std::env::temp_dir().join(format!("approve-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Engine::open(dir.join("l.db").to_str().unwrap(), Config::parse(CONFIG).unwrap()).unwrap();
        for (i, (who, id, entity)) in [("agent", "bot", "price/1"), ("human", "amy", "price/2"), ("human", "eve", "mail/1")].iter().enumerate() {
            let content = json::parse(r#"{"a":35,"body":"raw-text\u001b[2J"}"#).unwrap();
            let input = object([
                ("entity", (*entity).into()), ("key", format!("k{i}").into()), ("baseVersion", "0".into()),
                ("after", object([("inline", content)])), ("summary", "edit\u{202e}price".into()),
            ]);
            Who::new(who, id, "t").unwrap().run(&engine, "change.propose", input).unwrap();
        }
        let approver = Who::new("human", "amy", "t").unwrap();
        let mut output = Vec::new();
        let (sender, lines) = mpsc::channel();
        typed.lines().for_each(|line| sender.send(Ok(line.to_string())).unwrap());
        drop(sender);
        Session::new(&engine, &approver, lines, &mut output).run().unwrap();
        (String::from_utf8(output).unwrap(), engine)
    }

    #[test]
    fn only_what_is_his_turn_is_listed() {
        let dir = std::env::temp_dir().join(format!("approve-stages-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let stages = r#"[{"name":"manager","people":["amy"]},{"name":"finance","roles":["fin"]},{"name":"accounting","people":["eve"]}]"#;
        let config = format!(r#"{{"policies":[{{"entity":"*","execution":"engine","approval":{{"stages":{stages}}}}}]}}"#);
        let engine = Engine::open(dir.join("l.db").to_str().unwrap(), Config::parse(&config).unwrap()).unwrap();
        for i in 0..45 {
            let input = format!(r#"{{"entity":"a/{i}","key":"k{i}","baseVersion":"0","after":{{"inline":{i}}}}}"#);
            Who::new("agent", "bot", "t").unwrap().run(&engine, "change.propose", json::parse(&input).unwrap()).unwrap();
        }
        let sit = |id: &str, roles: Option<&str>, typed: &str| {
            let who = Who::new("human", id, "t").unwrap().with_roles(roles).unwrap();
            let (sender, lines) = mpsc::channel();
            typed.lines().for_each(|line| sender.send(Ok(line.to_string())).unwrap());
            drop(sender);
            let mut output = Vec::new();
            Session::new(&engine, &who, lines, &mut output).run().unwrap();
            String::from_utf8(output).unwrap()
        };
        let shown = sit("bob", Some("fin"), "q\n");
        assert!(shown.contains("No changes pending approval") && shown.contains("45 other change(s) waiting on other approvers"), "{shown}");
        let shown = sit("amy", None, "m\n20\na\nq\n");
        assert!(shown.contains(" 1. a/0, by agent:bot") && shown.contains(", stage \"manager\""), "{shown}");
        assert!(shown.contains("Current stage: \"manager\". After your approval, 2 more approval(s) needed (next: \"finance\")."), "{shown}");
        assert!(shown.contains("Approved; 2 more approval(s) needed, waiting on \"finance\"."), "{shown}");
        // Even when his item is far down the queue, it appears on the first page.
        let shown = sit("bob", Some("x, fin"), "1\na\nq\n");
        assert!(shown.contains(" 1. a/39,") && shown.contains("44 other change(s) waiting on other approvers") && shown.contains("waiting on \"accounting\""), "{shown}");
        assert!(sit("eve", None, "1\na\nq\n").contains("Approved. a/39 updated to v1."));
    }

    fn outside(name: &str, before: Option<&str>, after: &str) -> [String; 2] {
        let dir = std::env::temp_dir().join(format!("approve-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let approval = r#""approval":{"count":1,"ttlMs":3600000}"#;
        let config = format!(r#"{{"policies":[{{"entity":"*","execution":"worker","hostChecks":["c"],{approval},"undo":{{"mode":"compensate",{approval}}}}}]}}"#);
        let engine = Engine::open(dir.join("l.db").to_str().unwrap(), Config::parse(&config).unwrap()).unwrap();
        let run = |kind: &str, op: &str, input: String| {
            let result = Who::new(kind, "x", "t").unwrap().run(&engine, op, json::parse(&input).unwrap()).unwrap();
            result.get("change").unwrap().clone()
        };
        let check = |change: &Value, before: Option<&str>| {
            let before = before.map(|before| format!(r#","before":{{"version":"v1","content":{before}}}"#)).unwrap_or_default();
            run("service", "change.report", format!(r#"{{"change":"{}","check":"c","digest":"{}"{before}}}"#, word(change, "change"), word(change, "digest")));
            show(&Who::new("human", "amy", "t").unwrap().review(&engine, word(change, "change")).unwrap(), now().unwrap())
        };
        let change = run("agent", "change.propose", format!(r#"{{"entity":"a","key":"k","baseVersion":"v1","after":{{"inline":{after}}}}}"#));
        let first = check(&change, before);
        let id = word(&change, "change");
        run("human", "change.decide", format!(r#"{{"change":"{id}","decision":"approve","digest":"{}"}}"#, word(&change, "digest")));
        run("service", "change.begin", format!(r#"{{"change":"{id}","currentVersion":"v1","leaseMs":60000}}"#));
        run("service", "change.finish", format!(r#"{{"change":"{id}","fence":1,"outcome":"done","receipt":"R-1"}}"#));
        let undo = run("agent", "change.undo", format!(r#"{{"change":"{id}","key":"u","reason":"wrong"}}"#));
        [first, check(&undo, None)]
    }

    #[test]
    fn data_kept_outside_shows_what_it_was() {
        let [change, undo] = outside("known", Some(r#"{"n":30,"by":"a"}"#), r#"{"n":35,"by":"a"}"#);
        assert!(change.contains("Changes:\n  n: 30 -> 35\nHanded off to external executor upon approval."), "{change}");
        assert!(undo.contains("Original change (receipt \"R-1\") applied changes:\n  n: 30 -> 35\n"), "{undo}");
        let [change, undo] = outside("unknown", None, r#"{"n":35}"#);
        assert!(change.contains("External data (current state unknown). Proposed content:\n  n: 35\n"), "{change}");
        assert!(undo.contains("wrote content (previous state unknown):\n  n: 35\n"), "{undo}");
        assert!(outside("new", Some("null"), r#"{"n":35}"#)[0].contains("Currently empty. Creating:\n  n: 35\n"));
    }

    fn state_of(engine: &Engine, entity: &str) -> String {
        let input = object([("entity", entity.into())]);
        let list = Who::new("human", "x", "t").unwrap().run(engine, "change.list", input).unwrap();
        word(&items(&list, "changes")[0], "state").into()
    }

    #[test]
    fn a_person_reads_then_decides() {
        let (shown, engine) = session("decide", "1\na\n2\nc\nwrong\n\nq\n");
        assert!(shown.contains("  a: 35") && shown.contains("price/1 updated to v1"), "{shown}");
        assert!(shown.contains("edit\\u{202e}price") && shown.contains("\\u001b[2J") && !shown.contains('\u{1b}'), "{shown}");
        assert!(shown.contains("  1. price/1, by agent:bot, 23 hr left. Summary: \"edit") && shown.contains("Requester summary: \"edit"), "{shown}");
        assert!(shown.contains("raw-text") && shown.contains("Rejected"), "approvers must see raw untrusted text: {shown}");
        assert_eq!([state_of(&engine, "price/1"), state_of(&engine, "mail/1")], ["done", "rejected"]);
    }

    #[test]
    fn new_changes_show_up_while_waiting() {
        let (_, engine) = session("arrive", "q\n");
        let path = std::env::temp_dir().join(format!("approve-arrive-{}/l.db", std::process::id()));
        let (sender, lines) = mpsc::channel();
        let other = thread::spawn(move || {
            thread::sleep(POLL / 2);
            let engine = Engine::open(path.to_str().unwrap(), Config::parse(CONFIG).unwrap()).unwrap();
            // Own changes cannot be self-approved, so only the agent's change notifies.
            for (who, id, entity) in [("human", "amy", "own/1"), ("agent", "bot", "new/1")] {
                let input = object([("entity", entity.into()), ("key", entity.into()), ("baseVersion", "0".into()), ("after", object([("inline", 7.into())]))]);
                Who::new(who, id, "t").unwrap().run(&engine, "change.propose", input).unwrap();
            }
            thread::sleep(POLL * 2);
            ["4", "a", "q"].into_iter().for_each(|line| sender.send(Ok(line.into())).unwrap());
        });
        let approver = Who::new("human", "amy", "t").unwrap();
        let mut output = Vec::new();
        Session::new(&engine, &approver, lines, &mut output).run().unwrap();
        other.join().unwrap();
        let shown = String::from_utf8(output).unwrap();
        let news = shown.split(BELL).nth(1).unwrap_or_else(|| panic!("no bell alert: {shown}"));
        assert!(news.starts_with("\nNew change(s) pending approval:\n  4. new/1, by agent:bot, 23 hr left\nEnter number to review"), "{shown}");
        assert_eq!((shown.matches(BELL).count(), state_of(&engine, "new/1").as_str()), (1, "done"), "{shown}");
    }

    #[test]
    fn nothing_is_decided_by_accident() {
        for (name, typed) in [("typo", "9\n0\nx\n1\nyes\n\nq\n"), ("reason", "1\nb\n \nq\n"), ("own", "2\na\nq\n"), ("end", "1\n"), ("cut", "1\nc\n")] {
            let (shown, engine) = session(name, typed);
            for entity in ["price/1", "price/2", "mail/1"] {
                assert_eq!(state_of(&engine, entity), "pending", "{name}: {shown}");
            }
        }
    }
}

//! Active notifications for external integrations: `watch` streams new events as NDJSON,
//! and `hook` waits until a pending change requires agent action.

use std::io::{self, Read, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crate::engine::Engine;
use crate::error::{self, Fault};
use crate::host::Who;
use crate::json::{self, Value};
use crate::ops::Awaited;
use crate::os;
use crate::present::{items, word};

const POLL: Duration = Duration::from_millis(500);
/// Retry transient ledger read errors up to this duration before exiting with an error.
const PATIENCE: Duration = Duration::from_secs(30);
/// Maximum wait for an agent hook (exceeds the default 24h approval deadline so expiry notifies).
const LONGEST_WAIT: Duration = Duration::from_secs(25 * 60 * 60);
const HOOK_BYTES: u64 = 16 * 1024 * 1024;

/// Streams news lines until `closed` signals stdin EOF.
pub fn watch(engine: &Engine, who: &Who, mut after: Option<i64>, closed: &Receiver<()>, output: &mut impl Write) -> Result<(), String> {
    let mut trouble = Trouble::default();
    loop {
        let news = trouble.check(who.news(engine, after))?;
        let mut has_more = false;
        if let Some(news) = news {
            for item in &news.items {
                writeln!(output, "{}", item.text()).map_err(|e| format!("failed to write stdout: {e}"))?;
            }
            output.flush().map_err(|e| format!("failed to write stdout: {e}"))?;
            (after, has_more) = (Some(news.seen), news.has_more);
        }
        let wait = if has_more { Duration::ZERO } else { POLL };
        if !matches!(closed.recv_timeout(wait), Err(RecvTimeoutError::Timeout)) {
            return Ok(());
        }
    }
}

/// Inspects a tool response from `told` and blocks until the referenced change resolves or needs agent action.
pub fn hook(engine: &Engine, agent: &Who, told: &mut impl Read) -> Result<Option<String>, String> {
    let mut text = String::new();
    told.take(HOOK_BYTES).read_to_string(&mut text).map_err(|e| format!("failed to read stdin: {e}"))?;
    let given = json::inspect(&text).map_err(|defect| Fault::from(defect).message)?.value;
    let Some(result) = find_result(given.get("tool_response").unwrap_or(&given)) else { return Ok(None) };
    if !waits_for_others(&result) {
        return Ok(None);
    }
    let change = result.get("change").cloned().unwrap_or(Value::Null);
    let (id, revisions) = (word(&change, "change"), change.get("revisions").and_then(Value::as_int).unwrap_or(0));
    let started = Instant::now();
    let parent = os::parent();
    let mut trouble = Trouble::default();
    // Stop waiting once the parent agent host exits.
    while started.elapsed() < LONGEST_WAIT && os::parent() == parent {
        match trouble.check(agent.awaited(engine, id, revisions))? {
            Some(Awaited::News(news)) => {
                let next = match word(news.get("change").unwrap_or(&Value::Null), "state") {
                    "draft" | "stale" => "The reason was written by a checker or approver. Read the current state with change_get and revise with change_revise if appropriate; revisions are re-checked and re-approved before taking effect.",
                    _ => "You can continue any work that was waiting on this change.",
                };
                return Ok(Some(format!("Update on your change {id}: {}. {next}", word(&news, "text"))));
            }
            Some(Awaited::Over) => return Ok(None),
            Some(Awaited::Waiting) | None => thread::sleep(POLL),
        }
    }
    Ok(None)
}

#[derive(Default)]
struct Trouble {
    since: Option<Instant>,
}

impl Trouble {
    fn check<T>(&mut self, found: Result<T, Fault>) -> Result<Option<T>, String> {
        match found {
            Ok(found) => {
                self.since = None;
                Ok(Some(found))
            }
            Err(fault) if fault.code == error::INTERNAL && self.since.get_or_insert_with(Instant::now).elapsed() < PATIENCE => Ok(None),
            Err(fault) => Err(format!("cannot read ledger; notifications stopped: {}", fault.message)),
        }
    }
}

/// Recursively locates an engine tool result inside wrapper objects or JSON-encoded strings.
fn find_result(value: &Value) -> Option<Value> {
    match value {
        Value::Obj(_) if !word(value.get("change").unwrap_or(&Value::Null), "change").is_empty() && value.get("waitingFor").is_some() => Some(value.clone()),
        Value::Obj(fields) => fields.iter().find_map(|(_, value)| find_result(value)),
        Value::Arr(items) => items.iter().find_map(find_result),
        Value::Str(text) if text.trim_start().starts_with(['{', '[']) => find_result(&json::inspect(text).ok()?.value),
        _ => None,
    }
}

fn waits_for_others(result: &Value) -> bool {
    let waiting = items(result, "waitingFor");
    !waiting.is_empty() && !waiting.iter().any(|wait| ["revise", "refresh"].contains(&word(wait, "kind")))
}

/// Signals `sender` when stdin closes so `watch` exits when its parent process leaves.
pub fn when_closed(sender: std::sync::mpsc::Sender<()>) {
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
        let _ = sender.send(());
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_is_found_wherever_the_client_puts_it() {
        let result = r#"{"change":{"change":"chg-1","revisions":0},"waitingFor":[{"kind":"approval","remaining":1}]}"#;
        let quoted = Value::from(result).text();
        for (told, want) in [
            (result.to_string(), true),
            (format!(r#"[{{"type":"text","text":{quoted}}}]"#), true),
            (format!(r#"{{"content":[{{"type":"text","text":"note"}},{{"type":"text","text":{quoted}}}]}}"#), true),
            (r#"{"changes":[{"change":"chg-1"}],"cursor":null}"#.into(), false),
            (r#""{not json""#.into(), false),
        ] {
            let found = find_result(&json::parse(&told).unwrap());
            assert_eq!(found.is_some_and(|found| waits_for_others(&found)), want, "{told}");
        }
        let revise = r#"{"change":{"change":"chg-1"},"waitingFor":[{"kind":"check","name":"a"},{"kind":"revise"}]}"#;
        assert!(!waits_for_others(&json::parse(revise).unwrap()));
    }
}

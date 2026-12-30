//! Read-only audit export: streams a tenant's events as NDJSON in short read transactions.

use std::collections::{BTreeSet, HashMap};
use std::io::{self, Write};

use crate::config::{Config, RULES};
use crate::error::Fault;
use crate::json::{object, Value};
use crate::ops::rules::{Rules, TENANT};
use crate::store::{Event, ReadOnlyStore};

/// Events fetched per short read transaction to avoid holding snapshots across WAL checkpoints.
const BATCH: i64 = 1_000;
/// Cap on cached per-entity untrusted path lists across batches.
const PATH_CACHE_MAX: usize = 8_192;

pub fn run(db: &str, tenant: &str, after: i64, config: Option<&Config>, out: &mut impl Write) -> Result<(), String> {
    if tenant.is_empty() || tenant.chars().count() > 256 || tenant.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) {
        return Err("--tenant must be 1..=256 characters with no control characters".into());
    }
    let store = ReadOnlyStore::open(db).map_err(|error| format!("cannot open ledger {db}: {error}"))?;
    let tenant_json = Value::from(tenant).text();
    let mut hidden = Hidden { file: config, rules: None, paths: HashMap::new() };
    let mut cursor = after;
    loop {
        let batch = next_batch(&store, tenant, &tenant_json, cursor, &mut hidden)
            .map_err(|fault| format!("failed to read ledger: {}", fault.message))?;
        let Some((last_seq, count, lines)) = batch else { break };
        for line in lines {
            writeln!(out, "{line}").map_err(|error| format!("failed to write stdout: {error}"))?;
        }
        cursor = last_seq;
        if count < BATCH {
            break;
        }
    }
    out.flush().map_err(|error| format!("failed to write stdout: {error}"))
}

struct Hidden<'a> {
    file: Option<&'a Config>,
    rules: Option<Rules>,
    paths: HashMap<String, String>,
}

impl Hidden<'_> {
    /// Refreshes active ledger rules if they changed between batches.
    fn refresh(&mut self, store: &ReadOnlyStore) -> Result<(), Fault> {
        let version = store.version(TENANT, RULES)?;
        if self.rules.as_ref().map_or(0, |rules| rules.version) != version {
            self.rules = Rules::read(store.state(TENANT, RULES)?)?;
            self.paths.clear();
        }
        Ok(())
    }

    fn configs(&self) -> impl Iterator<Item = &Config> {
        self.file.into_iter().chain(self.rules.as_ref().map(|rules| &*rules.config))
    }
}

fn next_batch(
    store: &ReadOnlyStore,
    tenant: &str,
    tenant_json: &str,
    after: i64,
    hidden: &mut Hidden,
) -> Result<Option<(i64, i64, Vec<String>)>, Fault> {
    let tx = store.read()?;
    hidden.refresh(store)?;
    let rows = store.events_with_changes(tenant, after, BATCH)?;
    if rows.is_empty() {
        tx.commit()?;
        return Ok(None);
    }
    let count = rows.len() as i64;
    let last_seq = rows.last().map_or(after, |(event, _)| event.seq);
    let has_refs = store.has_refs(tenant)?;
    let mut change_json_cache: HashMap<String, String> = HashMap::new();
    let mut lines = Vec::with_capacity(rows.len());

    for (event, change) in rows {
        let change_json = match change_json_cache.get(&change.id) {
            Some(text) => text,
            None => {
                let mut shown = change.to_value();
                if let (Some(field), Some(original)) = (shown.get_mut("restoresVersion"), &change.undo_of) {
                    let original = store.change(tenant, original)?.filter(|original| original.receipt.is_none());
                    *field = original.map(|original| original.base_version).into();
                }
                change_json_cache.insert(change.id.clone(), shown.text());
                change_json_cache.get(&change.id).expect("just inserted")
            }
        };
        let paths_json = if !has_refs && hidden.configs().next().is_none() {
            "[]"
        } else {
            if !hidden.paths.contains_key(&change.entity) {
                if hidden.paths.len() >= PATH_CACHE_MAX {
                    hidden.paths.clear();
                }
                let mut set: BTreeSet<String> = if has_refs {
                    store.untrusted_paths_of(tenant, &change.entity)?.into_iter().collect()
                } else {
                    BTreeSet::new()
                };
                for config in hidden.configs() {
                    set.extend(config.untrusted_paths(&change.entity).into_iter().map(|path| path.text().to_string()));
                }
                let json = Value::from(set.into_iter().collect::<Vec<_>>()).text();
                hidden.paths.insert(change.entity.clone(), json);
            }
            hidden.paths.get(&change.entity).expect("just inserted").as_str()
        };
        lines.push(format_line(tenant_json, &event, change_json, paths_json));
    }
    tx.commit()?;
    Ok(Some((last_seq, count, lines)))
}

fn format_line(tenant_json: &str, event: &Event, change_json: &str, paths_json: &str) -> String {
    let event_json = object([
        ("seq", event.seq.into()),
        ("at", event.at.into()),
        ("type", event.kind.as_str().into()),
        ("actor", event.actor.as_str().into()),
        ("data", event.data.clone()),
    ])
    .text();
    // Both change content and event descriptions may contain raw external text; always mark untrusted: true.
    format!("{{\"tenant\":{tenant_json},\"event\":{event_json},\"change\":{change_json},\"untrusted\":true,\"untrustedPaths\":{paths_json}}}")
}

pub fn write_stdout(db: &str, tenant: &str, after: i64, config: Option<&Config>) -> Result<(), String> {
    let mut out = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
    run(db, tenant, after, config, &mut out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Engine;
    use crate::host::Who;
    use crate::json;
    use crate::sqlite::Db;
    use crate::store::new_id;

    struct Folder(std::path::PathBuf);

    impl Folder {
        fn new() -> Folder {
            let path = std::env::temp_dir().join(new_id("engine-export").unwrap());
            std::fs::create_dir(&path).unwrap();
            Folder(path)
        }

        fn ledger(&self) -> String {
            self.0.join("ledger.db").to_str().unwrap().into()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn exports_readonly_without_creating_lock_or_mutating_v1_ledger() {
        let folder = Folder::new();
        let db_path = folder.ledger();
        let config = Config::parse(r#"{"policies":[{"entity":"*","execution":"engine"}],"untrusted":[{"entity":"mail/*","paths":["body"]}]}"#).unwrap();
        {
            let engine = Engine::open(&db_path, config).unwrap();
            let input = json::parse(r#"{"entity":"mail/1","key":"k1","baseVersion":"0","after":{"inline":{"body":"secret"}}}"#).unwrap();
            Who::new("human", "amy", "t1").unwrap().run(&engine, "change.propose", input).unwrap();
            let input2 = json::parse(r#"{"entity":"mail/2","key":"k2","baseVersion":"0","after":{"inline":{"body":"other"}}}"#).unwrap();
            Who::new("human", "amy", "t2").unwrap().run(&engine, "change.propose", input2).unwrap();
        }
        // Downgrade user_version to 1 to simulate an unmigrated ledger and verify read-only export does not mutate it.
        {
            let raw = Db::open(&db_path).unwrap();
            raw.batch("PRAGMA user_version = 1").unwrap();
        }
        let lock_path = format!("{db_path}-engine.lock");
        let _ = std::fs::remove_file(&lock_path);
        let bytes_before = std::fs::read(&db_path).unwrap();

        let mut out = Vec::new();
        run(&db_path, "t1", 0, None, &mut out).unwrap();
        assert!(!std::path::Path::new(&lock_path).exists(), "read-only export must not create lock file");
        assert_eq!(std::fs::read(&db_path).unwrap(), bytes_before, "read-only export must not modify ledger file");

        let text = String::from_utf8(out).unwrap();
        let rows: Vec<Value> = text.lines().map(|line| json::parse(line).unwrap()).collect();
        assert!(!rows.is_empty());
        assert!(rows.iter().all(|row| row.get("tenant").and_then(Value::as_str) == Some("t1")));
        assert!(rows.iter().all(|row| matches!(row.get("untrusted"), Some(Value::Bool(true)))));
        assert!(text.contains("secret") && !text.contains("other"));

        // Reject newer schema versions.
        {
            let raw = Db::open(&db_path).unwrap();
            raw.batch("PRAGMA user_version = 99").unwrap();
        }
        let mut out2 = Vec::new();
        assert!(run(&db_path, "t1", 0, None, &mut out2).is_err());
    }
}

//! Ledger persistence layer. Pure storage with tenant isolation enforced in SQL; no policy decisions.

use std::time::Duration;

use crate::json::{self, object, Value};
use crate::lock::{Turn, WriterLock};
use crate::model::{
    After, Approved, Change, Check, Failure, Lesson, LessonKind, LessonStatus, Recipe, Run, RunState, Sample, State, Verdict,
};
use crate::os;
use crate::sha256::hex;
use crate::sqlite::{Db, Error, Param, Result, Row};

/// Magic header `SLE1` identifying a State-Loop engine ledger.
const APPLICATION_ID: i64 = 0x534C_4531;
/// Append-only schema migration sequence; `user_version` tracks how many scripts have been applied.
const FORMATS: [&str; 3] = [include_str!("schema.sql"), include_str!("schema_v2.sql"), include_str!("schema_v3.sql")];
const TURN_WAIT: Duration = Duration::from_secs(10);
/// Engines coordinate via WriterLock; this SQLite timeout is for external tools reading the file.
const BUSY_TIMEOUT_MS: i32 = 5_000;
const CLOSE_WAIT: Duration = Duration::from_secs(1);

const CHANGE_COLUMNS: &str = "n, id, tenant, policy, entity, key, state, digest, base_version, after, summary, summary_by, \
    requester, editor, revisions, checks, returned, failure, approvals, approvals_required, needs_other_approver, \
    expires_at, fence, lease_until, receipt, before, new_version, undo_of, imported, superseded_by, cancel_requested, \
    run, created_at, first_submission, last_submission, code, param_keys, recipe, params, reuse, repairs, formed_reuse, terms";
/// Hex-encoded revision actors for changes revised more than once (actor names may contain arbitrary chars).
const EDITORS: &str = "CASE WHEN revisions > 1 THEN \
    (SELECT group_concat(hex(actor)) FROM events WHERE events.change = id AND type = 'revised') END";
const LESSON_COLUMNS: &str = "id, policy, entity, kind, checks, paths, text, hits, status, author, quotes";
const REUSE_COLUMNS: &str = "id, policy, code, param_keys, quotes, active, superseded_by";

/// Mirrors `Change::lapsed` in SQL for `change.list` filtering (`?2` is `now`).
const VISIBLE_STATE: &str = "CASE WHEN state = 'executing' AND ?2 > lease_until THEN 'uncertain' \
    WHEN state IN ('pending', 'approved') AND ?2 > expires_at THEN 'voided' ELSE state END";
/// Matches `State::is_final` and the partial index predicate in `schema.sql`.
const FINAL_STATES: &str = "('done', 'undone', 'rejected', 'failed', 'voided')";
/// Events that do not change who or what a change is waiting on.
const QUIET: &str = "('approval', 'renewed', 'cancel_requested', 'late_report', 'repeated_done', 'duplicate_done')";

pub struct Store {
    db: Db,
    lock: WriterLock,
    secret: [u8; 32],
}

/// Strictly read-only ledger handle for `export` and `rules`: no lock file, no migration, no checkpoint on close.
pub struct ReadOnlyStore {
    db: Db,
}

impl ReadOnlyStore {
    pub fn open(path: &str) -> Result<ReadOnlyStore> {
        let db = Db::open_readonly(path)?;
        db.checkpoint_on_close(false)?;
        db.busy_timeout(BUSY_TIMEOUT_MS)?;
        db.batch("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF")?;
        let (application, version) = (number(&db, "PRAGMA application_id")?, number(&db, "PRAGMA user_version")?);
        if application != APPLICATION_ID || version == 0 {
            return Err(Error::new("file is not a State-Loop engine ledger"));
        }
        check_format(version)?;
        Ok(ReadOnlyStore { db })
    }

    pub fn read(&self) -> Result<Tx<'_>> {
        let tx = Tx::begin(&self.db, "BEGIN", None)?;
        let version = number(&self.db, "PRAGMA user_version")?;
        if check_format(version)? == 0 {
            return Err(Error::new("corrupted schema version"));
        }
        Ok(tx)
    }

    /// Streams `(Event, Change)` pairs ordered by `seq`; `CROSS JOIN` forces scanning from `events` PK.
    pub fn events_with_changes(&self, tenant: &str, after_seq: i64, limit: i64) -> Result<Vec<(Event, Change)>> {
        let change_cols: String = CHANGE_COLUMNS.split(", ").map(|col| format!("c.{}", col.trim())).collect::<Vec<_>>().join(", ");
        let sql = format!(
            "SELECT e.seq, e.at, e.type, e.actor, e.data, {change_cols}, {EDITORS} \
             FROM events e CROSS JOIN changes c ON c.id = e.change \
             WHERE e.seq > ?1 AND c.tenant = ?2 ORDER BY e.seq LIMIT ?3"
        );
        self.db.rows(&sql, &[after_seq.into(), tenant.into(), limit.into()], |row| Ok((read_event(row)?, read_change(row)?)))
    }

    pub fn change(&self, tenant: &str, id: &str) -> Result<Option<Change>> {
        let sql = format!("SELECT {CHANGE_COLUMNS}, {EDITORS} FROM changes WHERE tenant = ?1 AND id = ?2");
        self.db.row(&sql, &[tenant.into(), id.into()], read_change)
    }

    pub fn has_refs(&self, tenant: &str) -> Result<bool> {
        let sql = "SELECT 1 FROM refs WHERE tenant = ?1 LIMIT 1";
        Ok(self.db.row(sql, &[tenant.into()], |_| Ok(()))?.is_some())
    }

    pub fn untrusted_paths_of(&self, tenant: &str, entity: &str) -> Result<Vec<String>> {
        let sql = "SELECT DISTINCT path FROM refs WHERE tenant = ?1 AND entity = ?2 ORDER BY path";
        self.db.rows(sql, &[tenant.into(), entity.into()], |row| row.get())
    }

    pub fn version(&self, tenant: &str, entity: &str) -> Result<i64> {
        version_of(&self.db, tenant, entity)
    }

    pub fn state(&self, tenant: &str, entity: &str) -> Result<(i64, Value)> {
        state_of(&self.db, tenant, entity)
    }

    pub fn latest_changes(&self, tenant: &str, entity: &str, before: Option<i64>, limit: i64) -> Result<Vec<Change>> {
        let sql = format!(
            "SELECT {CHANGE_COLUMNS}, {EDITORS} FROM changes WHERE tenant = ?1 AND entity = ?2 AND (?3 IS NULL OR n < ?3) ORDER BY n DESC LIMIT ?4"
        );
        self.db.rows(&sql, &[tenant.into(), entity.into(), before.into(), limit.into()], read_change)
    }

    pub fn last_progress(&self, change: &str) -> Result<Option<Event>> {
        last_progress_of(&self.db, change)
    }
}

pub struct Event {
    pub seq: i64,
    pub at: i64,
    pub kind: String,
    pub actor: String,
    pub data: Value,
}

pub struct Saved {
    pub op: String,
    pub input: String,
    pub result: Value,
}

pub struct Reference {
    pub entity: String,
    pub path: String,
    pub value: Value,
}

pub struct Reuse {
    pub id: String,
    pub policy: String,
    pub code: String,
    pub param_keys: Vec<String>,
    pub quotes: Vec<String>,
    pub active: bool,
    pub superseded_by: Option<String>,
}

impl Reuse {
    pub fn fingerprint(&self) -> String {
        Recipe { code: self.code.clone(), param_keys: self.param_keys.clone() }.fingerprint()
    }
}

/// Rolls back automatically on drop unless `commit()` is called.
pub struct Tx<'a> {
    db: &'a Db,
    open: bool,
    /// Write transactions hold the file lock until commit (including auto-checkpoint) or rollback completes.
    _turn: Option<Turn<'a>>,
}

impl<'a> Tx<'a> {
    fn begin(db: &'a Db, how: &str, turn: Option<Turn<'a>>) -> Result<Tx<'a>> {
        db.batch(how)?;
        Ok(Tx { db, open: true, _turn: turn })
    }

    pub fn commit(mut self) -> Result<()> {
        self.db.batch("COMMIT")?;
        self.open = false;
        Ok(())
    }
}

impl Drop for Tx<'_> {
    fn drop(&mut self) {
        if self.open {
            // SQLite may have already auto-rolled back on severe errors; ignore secondary rollback errors.
            let _ = self.db.batch("ROLLBACK");
        }
    }
}

impl Store {
    pub fn open(path: &str) -> Result<Store> {
        let db = Db::open(path)?;
        // Only checkpoint on close while holding WriterLock; see `Drop`.
        db.checkpoint_on_close(false)?;
        db.busy_timeout(BUSY_TIMEOUT_MS)?;
        let lock = WriterLock::beside(path).map_err(|e| Error::new(format!("cannot open lock file: {e}")))?;
        let turn = wait_turn(&lock)?;
        prepare(&db)?;
        let secret = db.row("SELECT value FROM meta WHERE key = 'ref_secret'", &[], |row| row.get::<String>())?;
        let secret = secret.and_then(|text| unhex(&text)).ok_or_else(|| Error::new("corrupted ref_secret"))?;
        drop(turn);
        Ok(Store { db, lock, secret })
    }

    /// Per-ledger HMAC key for untrusted reference IDs; never exposed externally.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    pub fn read(&self) -> Result<Tx<'_>> {
        self.begin("BEGIN", None)
    }

    pub fn write(&self) -> Result<Tx<'_>> {
        self.begin("BEGIN IMMEDIATE", Some(wait_turn(&self.lock)?))
    }

    /// Rechecks schema version on every transaction in case another process upgraded the ledger.
    fn begin<'a>(&'a self, how: &str, turn: Option<Turn<'a>>) -> Result<Tx<'a>> {
        let tx = Tx::begin(&self.db, how, turn)?;
        if check_format(number(&self.db, "PRAGMA user_version")?)? < FORMATS.len() {
            return Err(Error::new("schema version was downgraded"));
        }
        Ok(tx)
    }

    // ---- Metadata ----

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        self.db.row("SELECT value FROM meta WHERE key = ?1", &[key.into()], |row| row.get())
    }

    pub fn put_setting(&self, key: &str, value: &str) -> Result<()> {
        let sql = "INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value";
        self.db.run(sql, &[key.into(), value.into()])
    }

    // ---- Idempotency ----

    pub fn saved(&self, tenant: &str, actor: &str, id: &str) -> Result<Option<Saved>> {
        let sql = "SELECT op, input, result FROM requests WHERE tenant = ?1 AND actor = ?2 AND id = ?3";
        self.db.row(sql, &[tenant.into(), actor.into(), id.into()], |row| {
            Ok(Saved { op: row.get()?, input: row.get()?, result: value(row)? })
        })
    }

    pub fn save_result(&self, tenant: &str, actor: &str, id: &str, op: &str, input: &str, result: &Value) -> Result<()> {
        let sql = "INSERT INTO requests (tenant, actor, id, op, input, result) VALUES (?1, ?2, ?3, ?4, ?5, ?6)";
        let result = result.text();
        self.db.run(sql, &[tenant.into(), actor.into(), id.into(), op.into(), input.into(), (&result).into()])
    }

    // ---- Engine-managed state ----

    pub fn state(&self, tenant: &str, entity: &str) -> Result<(i64, Value)> {
        state_of(&self.db, tenant, entity)
    }

    pub fn version(&self, tenant: &str, entity: &str) -> Result<i64> {
        version_of(&self.db, tenant, entity)
    }

    pub fn put_state(&self, tenant: &str, entity: &str, version: i64, content: &Value) -> Result<()> {
        let sql = "INSERT INTO states (tenant, entity, version, content) VALUES (?1, ?2, ?3, ?4) \
            ON CONFLICT (tenant, entity) DO UPDATE SET version = excluded.version, content = excluded.content";
        self.db.run(sql, &[tenant.into(), entity.into(), version.into(), (&content.text()).into()])
    }

    pub fn states(
        &self,
        tenant: &str,
        prefix: Option<&str>,
        after: Option<&str>,
        limit: i64,
    ) -> Result<Vec<(String, i64)>> {
        let mut sql = String::from("SELECT entity, version FROM states WHERE tenant = ?1");
        let mut params = vec![tenant.into(), limit.into()];
        let end = prefix.and_then(after_prefix);
        if let Some(after) = after.filter(|after| prefix.is_none_or(|prefix| *after >= prefix)) {
            params.push(after.into());
            sql += &format!(" AND entity > ?{}", params.len());
        } else if let Some(prefix) = prefix {
            params.push(prefix.into());
            sql += &format!(" AND entity >= ?{}", params.len());
        }
        if let Some(end) = &end {
            params.push(end.into());
            sql += &format!(" AND entity < ?{}", params.len());
        }
        sql += " ORDER BY entity LIMIT ?2";
        self.db.rows(&sql, &params, |row| Ok((row.get()?, row.get()?)))
    }

    // ---- Changes ----

    pub fn change(&self, tenant: &str, id: &str) -> Result<Option<Change>> {
        let sql = format!("SELECT {CHANGE_COLUMNS}, {EDITORS} FROM changes WHERE tenant = ?1 AND id = ?2");
        self.db.row(&sql, &[tenant.into(), id.into()], read_change)
    }

    /// Looks up by `(policy, key)` or `(entity, key)` so re-homing an entity to a new policy never duplicates a key.
    pub fn change_by_key(&self, tenant: &str, policy: &str, entity: &str, key: &str) -> Result<Option<Change>> {
        let sql = format!(
            "SELECT {CHANGE_COLUMNS}, {EDITORS} FROM changes WHERE tenant = ?1 AND key = ?4 AND (policy = ?2 OR entity = ?3) \
             ORDER BY entity = ?3 DESC, n LIMIT 1"
        );
        self.db.row(&sql, &[tenant.into(), policy.into(), entity.into(), key.into()], read_change)
    }

    pub fn older_drafts(&self, change: &Change) -> Result<Vec<Change>> {
        let sql = format!(
            "SELECT {CHANGE_COLUMNS}, {EDITORS} FROM changes WHERE tenant = ?1 AND entity = ?2 AND state NOT IN {FINAL_STATES} \
             AND n < ?3 AND state = 'draft' AND policy = ?4 AND requester = ?5 ORDER BY n DESC"
        );
        let params = [
            (&change.tenant).into(),
            (&change.entity).into(),
            change.row.into(),
            (&change.policy).into(),
            (&change.requester).into(),
        ];
        self.db.rows(&sql, &params, read_change)
    }

    /// Returns this change plus up to 20 recent human/service or approved changes under the same policy
    /// (bounded to the latest 200 entity/tenant rows) to determine which field names have been vetted.
    pub fn seen_by_others(&self, change: &Change) -> Result<Vec<(Change, bool)>> {
        let sql = format!(
            "WITH recent AS ( \
                SELECT n, base_version = '0' OR before IS NULL AS is_whole, receipt IS NOT NULL AS is_outside, \
                    approvals <> '[]' AS is_approved, requester LIKE 'agent:%' AS is_by_agent, \
                    before IS NOT NULL OR imported OR NOT EXISTS (SELECT 1 FROM changes other \
                        WHERE other.tenant = ?1 AND other.entity = one.entity AND other.n <> one.n) AS is_known \
                FROM changes one WHERE n = ?4 OR policy = ?3 AND n IN ( \
                    SELECT n FROM (SELECT n FROM changes WHERE tenant = ?1 AND entity = ?2 ORDER BY n DESC LIMIT 200) \
                    UNION SELECT n FROM (SELECT n FROM changes WHERE tenant = ?1 ORDER BY n DESC LIMIT 200))), \
            chosen AS ( \
                SELECT n AS row, is_known FROM recent \
                WHERE n = ?4 OR is_approved AND (is_known OR is_outside) OR is_known AND NOT is_by_agent \
                ORDER BY n = ?4 DESC, row_number() OVER (ORDER BY n DESC) <= 10 DESC, is_whole DESC, n DESC LIMIT 21) \
            SELECT {CHANGE_COLUMNS}, {EDITORS}, is_known FROM chosen JOIN changes ON n = row"
        );
        let params = [(&change.tenant).into(), (&change.entity).into(), (&change.policy).into(), change.row.into()];
        self.db.rows(&sql, &params, |row| Ok((read_change(row)?, row.get()?)))
    }

    pub fn changes_from(&self, after: i64, limit: i64) -> Result<Vec<Change>> {
        let sql = format!("SELECT {CHANGE_COLUMNS}, {EDITORS} FROM changes WHERE n > ?1 ORDER BY n LIMIT ?2");
        self.db.rows(&sql, &[after.into(), limit.into()], read_change)
    }

    pub fn open_changes(&self, tenant: &str, entity: &str, now: i64) -> Result<Vec<[String; 3]>> {
        let sql = format!(
            "SELECT id, seen, requester FROM (SELECT n, id, requester, {VISIBLE_STATE} AS seen FROM changes \
             WHERE tenant = ?1 AND entity = ?3 AND state NOT IN {FINAL_STATES}) WHERE seen NOT IN {FINAL_STATES} ORDER BY n"
        );
        self.db.rows(&sql, &[tenant.into(), now.into(), entity.into()], |row| Ok([row.get()?, row.get()?, row.get()?]))
    }

    pub fn changes(
        &self,
        tenant: &str,
        now: i64,
        after: i64,
        entity: Option<&str>,
        state: Option<State>,
        limit: i64,
    ) -> Result<Vec<Change>> {
        let mut sql = format!("SELECT {CHANGE_COLUMNS}, {EDITORS} FROM changes WHERE tenant = ?1 AND n > ?3");
        let mut params = vec![tenant.into(), now.into(), after.into(), limit.into()];
        if let Some(entity) = entity {
            params.push(entity.into());
            sql += &format!(" AND entity = ?{}", params.len());
        }
        if let Some(state) = state {
            if !state.is_final() {
                sql += &format!(" AND state NOT IN {FINAL_STATES}");
            }
            params.push(state.label().into());
            sql += &format!(" AND {VISIBLE_STATE} = ?{}", params.len());
        }
        sql += " ORDER BY n LIMIT ?4";
        self.db.rows(&sql, &params, read_change)
    }

    /// Queries unexpired `pending` changes using `open_changes_in_order` to skip historical terminal rows.
    pub fn pending_changes(
        &self,
        tenant: &str,
        now: i64,
        after: i64,
        entity: Option<&str>,
        limit: i64,
    ) -> Result<Vec<Change>> {
        let mut sql = format!(
            "SELECT {CHANGE_COLUMNS}, {EDITORS} FROM changes WHERE tenant = ?1 AND n > ?3 \
             AND state NOT IN {FINAL_STATES} AND state = 'pending' AND (expires_at IS NULL OR ?2 <= expires_at)"
        );
        let mut params = vec![tenant.into(), now.into(), after.into(), limit.into()];
        if let Some(entity) = entity {
            params.push(entity.into());
            sql += &format!(" AND entity = ?{}", params.len());
        }
        sql += " ORDER BY n LIMIT ?4";
        self.db.rows(&sql, &params, read_change)
    }

    pub fn rejected(&self, tenant: &str, entity: &str, base_version: &str) -> Result<Vec<Change>> {
        let sql = format!(
            "SELECT {CHANGE_COLUMNS}, {EDITORS} FROM changes WHERE tenant = ?1 AND entity = ?2 AND state = 'rejected' AND base_version = ?3 ORDER BY n DESC"
        );
        self.db.rows(&sql, &[tenant.into(), entity.into(), base_version.into()], read_change)
    }

    pub fn insert(&self, change: &mut Change) -> Result<()> {
        self.with_columns(change, |params| {
            let marks: Vec<String> = (1..=params.len()).map(|i| format!("?{i}")).collect();
            let sql = format!("INSERT INTO changes ({CHANGE_COLUMNS}) VALUES ({})", marks.join(", "));
            self.db.run(&sql, params)
        })?;
        change.row = self.db.last_id();
        Ok(())
    }

    /// Skips the first 6 immutable columns; updating `id` would trigger SQLite foreign-key scans across `changes`.
    pub fn update(&self, change: &Change) -> Result<()> {
        self.with_columns(change, |params| {
            let columns = CHANGE_COLUMNS.split(", ").enumerate().skip(6);
            let sets: Vec<String> = columns.map(|(i, column)| format!("{} = ?{}", column.trim(), i + 1)).collect();
            let sql = format!("UPDATE changes SET {} WHERE n = ?1 AND id = ?2", sets.join(", "));
            self.db.run(&sql, params)
        })
    }

    fn with_columns(&self, c: &Change, run: impl FnOnce(&[Param]) -> Result<()>) -> Result<()> {
        let after = c.after.to_value().text();
        let checks = Value::Arr(c.checks.iter().map(check_value).collect()).text();
        let approvals = crate::model::approvals_value(&c.approvals).text();
        let code = c.recipe.as_ref().map(|recipe| recipe.code.clone());
        let param_keys = c.recipe.as_ref().map(|recipe| list_text(&recipe.param_keys));
        let recipe = c.recipe.as_ref().map(Recipe::fingerprint);
        let before = c.before.as_ref().map(Value::text);
        let params = c.params.as_ref().map(Value::text);
        let failure = c.failure.as_ref().map(|failure| failure_value(failure).text());
        let repairs = some_list(&c.repairs);
        run(&[
            Some(c.row).filter(|row| *row > 0).into(),
            (&c.id).into(),
            (&c.tenant).into(),
            (&c.policy).into(),
            (&c.entity).into(),
            (&c.key).into(),
            c.state.label().into(),
            (&c.digest).into(),
            (&c.base_version).into(),
            (&after).into(),
            (&c.summary).into(),
            (&c.summary_by).into(),
            (&c.requester).into(),
            (&c.editor).into(),
            c.revisions.into(),
            (&checks).into(),
            c.returned.into(),
            (&failure).into(),
            (&approvals).into(),
            c.approvals_required.into(),
            c.needs_other_approver.into(),
            c.expires_at.into(),
            c.fence.into(),
            c.lease_until.into(),
            (&c.receipt).into(),
            (&before).into(),
            (&c.new_version).into(),
            (&c.undo_of).into(),
            c.imported.into(),
            (&c.superseded_by).into(),
            c.cancel_requested.into(),
            (&c.run).into(),
            c.created_at.into(),
            (&c.first_submission).into(),
            (&c.last_submission).into(),
            (&code).into(),
            (&param_keys).into(),
            (&recipe).into(),
            (&params).into(),
            (&c.reuse).into(),
            (&repairs).into(),
            (&c.formed_reuse).into(),
            (&c.terms).into(),
        ])
    }

    pub fn is_busy(&self, tenant: &str, entity: &str, except: &str) -> Result<bool> {
        let sql = "SELECT 1 FROM changes WHERE tenant = ?1 AND entity = ?2 AND state IN ('executing', 'uncertain') AND id <> ?3";
        Ok(self.db.row(sql, &[tenant.into(), entity.into(), except.into()], |_| Ok(()))?.is_some())
    }

    /// Returns the engine-written change that produced `version` (excludes external changes with receipts).
    pub fn writer_of(&self, tenant: &str, entity: &str, version: i64) -> Result<Option<Change>> {
        let sql = format!(
            "SELECT {CHANGE_COLUMNS}, {EDITORS} FROM changes WHERE tenant = ?1 AND entity = ?2 AND new_version = ?3 \
             AND receipt IS NULL AND state IN ('done', 'undone')"
        );
        self.db.row(&sql, &[tenant.into(), entity.into(), (&version.to_string()).into()], read_change)
    }

    pub fn written_after(&self, tenant: &str, entity: &str, version: i64) -> Result<Vec<String>> {
        let sql = "SELECT id FROM changes WHERE tenant = ?1 AND entity = ?2 AND state = 'done' AND receipt IS NULL \
             AND CAST(new_version AS INTEGER) > ?3 ORDER BY n";
        self.db.rows(sql, &[tenant.into(), entity.into(), version.into()], |row| row.get())
    }

    pub fn open_undos_of_entity(&self, tenant: &str, entity: &str) -> Result<Vec<String>> {
        let sql = format!(
            "SELECT id FROM changes WHERE tenant = ?1 AND entity = ?2 AND state NOT IN {FINAL_STATES} AND undo_of IS NOT NULL ORDER BY n"
        );
        self.db.rows(&sql, &[tenant.into(), entity.into()], |row| row.get())
    }

    pub fn open_undo(&self, original: &str) -> Result<Option<String>> {
        let sql = format!("SELECT id FROM changes WHERE undo_of = ?1 AND state NOT IN {FINAL_STATES}");
        self.db.row(&sql, &[original.into()], |row| row.get())
    }

    pub fn open_changes_of_run(&self, tenant: &str, run: &str) -> Result<Vec<String>> {
        let sql =
            format!("SELECT id FROM changes WHERE tenant = ?1 AND run = ?2 AND state NOT IN {FINAL_STATES} ORDER BY n");
        self.db.rows(&sql, &[tenant.into(), run.into()], |row| row.get())
    }

    // ---- Fences ----

    pub fn last_fence(&self, tenant: &str, entity: &str) -> Result<i64> {
        let sql = "SELECT max(fence) FROM fences WHERE tenant = ?1 AND entity = ?2";
        let last = self.db.row(sql, &[tenant.into(), entity.into()], |row| row.get::<Option<i64>>())?;
        Ok(last.flatten().unwrap_or(0))
    }

    pub fn put_fence(&self, change: &Change, fence: i64) -> Result<()> {
        let sql = "INSERT INTO fences (tenant, entity, fence, change, digest) VALUES (?1, ?2, ?3, ?4, ?5)";
        let params =
            [(&change.tenant).into(), (&change.entity).into(), fence.into(), (&change.id).into(), (&change.digest).into()];
        self.db.run(sql, &params)
    }

    pub fn issued_fence(&self, change: &Change, fence: i64) -> Result<Option<String>> {
        let sql = "SELECT digest FROM fences WHERE tenant = ?1 AND entity = ?2 AND fence = ?3 AND change = ?4";
        let params = [(&change.tenant).into(), (&change.entity).into(), fence.into(), (&change.id).into()];
        self.db.row(sql, &params, |row| row.get())
    }

    // ---- Events ----

    pub fn put_event(&self, change: &str, at: i64, kind: &str, actor: &str, data: &Value) -> Result<()> {
        let sql = "INSERT INTO events (change, at, type, actor, data) VALUES (?1, ?2, ?3, ?4, ?5)";
        self.db.run(sql, &[change.into(), at.into(), kind.into(), actor.into(), (&data.text()).into()])
    }

    pub fn events(&self, change: &str, after: i64, limit: i64) -> Result<Vec<Event>> {
        let sql = "SELECT seq, at, type, actor, data FROM events WHERE change = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3";
        self.db.rows(sql, &[change.into(), after.into(), limit.into()], read_event)
    }

    /// Returns `(change_id, latest_progress_event)` ordered by seq; `CROSS JOIN` avoids full-table scans.
    pub fn progress(&self, tenant: &str, after: Option<i64>, limit: i64) -> Result<Vec<(String, Event)>> {
        let (from, limit) = match after {
            None => (format!("changes c CROSS JOIN events e ON e.change = c.id AND c.state NOT IN {FINAL_STATES}"), -1),
            Some(_) => ("events e CROSS JOIN changes c ON c.id = e.change".to_string(), limit),
        };
        let sql = format!(
            "SELECT c.id, e.seq, e.at, e.type, e.actor, e.data FROM {from} WHERE c.tenant = ?1 AND e.seq > ?2 AND e.type NOT IN {QUIET} \
             AND NOT EXISTS (SELECT 1 FROM events l WHERE l.change = e.change AND l.seq > e.seq AND l.type NOT IN {QUIET}) \
             ORDER BY e.seq LIMIT ?3"
        );
        let params = [tenant.into(), after.unwrap_or(0).into(), limit.into()];
        self.db.rows(&sql, &params, |row| Ok((row.get()?, read_event(row)?)))
    }

    pub fn last_progress(&self, change: &str) -> Result<Option<Event>> {
        last_progress_of(&self.db, change)
    }

    pub fn lapsed(&self, tenant: &str, now: i64) -> Result<Vec<String>> {
        // Omit ORDER BY so SQLite stays on the partial open-changes index instead of scanning all rows.
        let sql = format!("SELECT id FROM changes WHERE tenant = ?1 AND state NOT IN {FINAL_STATES} AND {VISIBLE_STATE} <> state");
        self.db.rows(&sql, &[tenant.into(), now.into()], |row| row.get())
    }

    pub fn last_event(&self) -> Result<i64> {
        Ok(self.db.row("SELECT max(seq) FROM events", &[], |row| row.get::<Option<i64>>())?.flatten().unwrap_or(0))
    }

    // ---- Untrusted references ----

    pub fn put_reference(&self, tenant: &str, reference: &str, entity: &str, path: &str, value: &Value) -> Result<()> {
        let sql = "INSERT OR IGNORE INTO refs (tenant, ref, entity, path, value) VALUES (?1, ?2, ?3, ?4, ?5)";
        self.db.run(sql, &[tenant.into(), reference.into(), entity.into(), path.into(), (&value.text()).into()])
    }

    pub fn reference(&self, tenant: &str, reference: &str) -> Result<Option<Reference>> {
        let sql = "SELECT entity, path, value FROM refs WHERE tenant = ?1 AND ref = ?2";
        self.db.row(sql, &[tenant.into(), reference.into()], |row| {
            Ok(Reference { entity: row.get()?, path: row.get()?, value: value(row)? })
        })
    }

    pub fn untrusted_values(&self, tenant: &str, entity: &str) -> Result<Vec<Value>> {
        let sql = "SELECT value FROM refs WHERE tenant = ?1 AND entity = ?2";
        self.db.rows(sql, &[tenant.into(), entity.into()], value)
    }

    /// Streams untrusted values under `pattern` one row at a time to bound memory usage.
    pub fn search_untrusted(
        &self,
        tenant: &str,
        pattern: &str,
        find: impl Fn(&str, &Value) -> Vec<String>,
    ) -> Result<Vec<String>> {
        let (first, end) = match pattern.strip_suffix('*') {
            Some(prefix) => (prefix, after_prefix(prefix)),
            None => (pattern, Some(format!("{pattern}\0"))),
        };
        let limit = if end.is_some() { "entity < ?3" } else { "?3 IS NULL" };
        let sql = format!("SELECT entity, value FROM refs WHERE tenant = ?1 AND entity >= ?2 AND {limit}");
        let params = [tenant.into(), first.into(), (&end).into()];
        let found = self.db.rows(&sql, &params, |row| Ok(find(&row.get::<String>()?, &value(row)?)))?;
        Ok(found.into_iter().flatten().collect())
    }

    // ---- Reuses ----

    pub fn completed_with(&self, change: &Change, recipe: &str) -> Result<i64> {
        let sql = "SELECT count(*) FROM changes WHERE tenant = ?1 AND policy = ?2 AND recipe = ?3 AND state = 'done'";
        let params = [(&change.tenant).into(), (&change.policy).into(), recipe.into()];
        Ok(self.db.row(sql, &params, |row| row.get())?.unwrap_or(0))
    }

    pub fn written_by_agent(&self, tenant: &str, policy: &str, recipe: &str) -> Result<bool> {
        let sql = "SELECT 1 FROM changes WHERE tenant = ?1 AND policy = ?2 AND recipe = ?3 \
            AND coalesce(editor, requester) LIKE 'agent:%' LIMIT 1";
        Ok(self.db.row(sql, &[tenant.into(), policy.into(), recipe.into()], |_| Ok(()))?.is_some())
    }

    pub fn put_reuse(&self, change: &Change, recipe: &Recipe, quotes: &[String], rules: &str) -> Result<String> {
        let sql = "INSERT INTO reuses (id, tenant, policy, recipe, code, param_keys, quotes, active, rules) \
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)";
        let (id, fingerprint) = (new_id("use")?, recipe.fingerprint());
        let (keys, quotes) = (list_text(&recipe.param_keys), list_text(quotes));
        let params = [
            (&id).into(),
            (&change.tenant).into(),
            (&change.policy).into(),
            (&fingerprint).into(),
            (&recipe.code).into(),
            (&keys).into(),
            (&quotes).into(),
            rules.into(),
        ];
        self.db.run(sql, &params)?;
        Ok(id)
    }

    pub fn put_quotes(&self, reuse: &str, quotes: &[String]) -> Result<()> {
        self.db.run("UPDATE reuses SET quotes = ?2 WHERE id = ?1", &[reuse.into(), (&list_text(quotes)).into()])
    }

    pub fn learning_tenants(&self) -> Result<Vec<String>> {
        self.db.rows("SELECT tenant FROM lessons UNION SELECT tenant FROM reuses", &[], |row| row.get())
    }

    pub fn retire_reuse(&self, id: &str) -> Result<()> {
        self.db.run("UPDATE reuses SET active = 0 WHERE id = ?1", &[id.into()])
    }

    pub fn supersede_reuse(&self, id: &str, by: &str) -> Result<()> {
        self.db.run("UPDATE reuses SET active = 0, superseded_by = ?2 WHERE id = ?1", &[id.into(), by.into()])
    }

    pub fn reuses(&self, tenant: &str) -> Result<Vec<Reuse>> {
        let sql = format!("SELECT {REUSE_COLUMNS} FROM reuses WHERE tenant = ?1 ORDER BY n");
        self.db.rows(&sql, &[tenant.into()], read_reuse)
    }

    pub fn page_of_reuses(&self, tenant: &str, policy: Option<String>, after: &str, limit: i64) -> Result<Vec<Reuse>> {
        let sql = format!(
            "SELECT {REUSE_COLUMNS} FROM reuses WHERE tenant = ?1 AND (?2 IS NULL OR policy = ?2) \
             AND n > coalesce((SELECT n FROM reuses WHERE id = ?3), 0) ORDER BY n LIMIT ?4"
        );
        self.db.rows(&sql, &[tenant.into(), (&policy).into(), after.into(), limit.into()], read_reuse)
    }

    pub fn newest_reuses(&self, tenant: &str, policy: &str, limit: i64) -> Result<Vec<Reuse>> {
        let sql = format!(
            "SELECT {REUSE_COLUMNS} FROM reuses WHERE tenant = ?1 AND policy = ?2 AND active ORDER BY n DESC LIMIT ?3"
        );
        let mut found = self.db.rows(&sql, &[tenant.into(), policy.into(), limit.into()], read_reuse)?;
        found.reverse();
        Ok(found)
    }

    pub fn reuse(&self, tenant: &str, id: &str) -> Result<Option<Reuse>> {
        let sql = format!("SELECT {REUSE_COLUMNS} FROM reuses WHERE tenant = ?1 AND id = ?2");
        self.db.row(&sql, &[tenant.into(), id.into()], read_reuse)
    }

    pub fn reuse_by_recipe(&self, tenant: &str, policy: &str, recipe: &str) -> Result<Option<Reuse>> {
        let sql = format!("SELECT {REUSE_COLUMNS} FROM reuses WHERE tenant = ?1 AND policy = ?2 AND recipe = ?3");
        self.db.row(&sql, &[tenant.into(), policy.into(), recipe.into()], read_reuse)
    }

    /// Collects recent completed samples across a reuse and its superseded lineage (`reuse` may be empty if unsaved).
    pub fn samples(&self, tenant: &str, policy: &str, reuse: &str, recipe: &str, limit: i64) -> Result<Vec<Sample>> {
        let sql = "WITH RECURSIVE family (id, recipe) AS (VALUES (?1, ?2) \
                UNION SELECT r.id, r.recipe FROM reuses r JOIN family ON r.superseded_by = family.id) \
            SELECT id, entity, before, params, after FROM changes WHERE state = 'done' AND n IN ( \
                SELECT n FROM changes WHERE reuse IN (SELECT id FROM family) \
                UNION ALL SELECT n FROM changes WHERE tenant = ?3 AND policy = ?4 AND recipe IN (SELECT recipe FROM family)) \
            ORDER BY n DESC LIMIT ?5";
        let params = [reuse.into(), recipe.into(), tenant.into(), policy.into(), limit.into()];
        self.db.rows(sql, &params, |row| {
            Ok(Sample {
                change: row.get()?,
                entity: row.get()?,
                state: maybe_value(row)?.unwrap_or(Value::Null),
                params: maybe_value(row)?,
                result: match After::from_value(value(row)?) {
                    Some(After::Inline(content)) => content,
                    _ => return Err(Error::new("sample is missing inline content")),
                },
            })
        })
    }

    pub fn unproven_reuses(&self, policy: &str, rules: &str) -> Result<Vec<(String, String)>> {
        let sql = "SELECT tenant, id FROM reuses WHERE policy = ?1 AND active = 1 AND rules <> ?2 ORDER BY n";
        self.db.rows(sql, &[policy.into(), rules.into()], |row| Ok((row.get()?, row.get()?)))
    }

    pub fn prove_reuse(&self, id: &str, rules: &str) -> Result<()> {
        self.db.run("UPDATE reuses SET rules = ?2 WHERE id = ?1", &[id.into(), rules.into()])
    }

    pub fn changes_to_try(&self) -> Result<Vec<(String, String)>> {
        let sql = "SELECT tenant, id FROM changes WHERE repairs IS NOT NULL AND state = 'done' ORDER BY n";
        self.db.rows(sql, &[], |row| Ok((row.get()?, row.get()?)))
    }

    pub fn settle_repair(&self, change: &str, left: &[String], formed: &Option<String>) -> Result<()> {
        let sql = "UPDATE changes SET repairs = ?2, formed_reuse = coalesce(?3, formed_reuse) WHERE id = ?1";
        self.db.run(sql, &[change.into(), (&some_list(left)).into(), formed.into()])
    }

    pub fn uses_of(&self, reuse: &str) -> Result<i64> {
        let sql = "SELECT count(*) FROM changes WHERE reuse = ?1 AND state IN ('done', 'undone')";
        Ok(self.db.row(sql, &[reuse.into()], |row| row.get())?.unwrap_or(0))
    }

    // ---- Lessons ----

    pub fn put_lesson(&self, tenant: &str, lesson: &Lesson) -> Result<()> {
        let sql = "INSERT INTO lessons (id, policy, entity, kind, checks, paths, text, hits, status, author, quotes, tenant) \
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
            ON CONFLICT (id) DO UPDATE SET paths = excluded.paths, text = excluded.text, hits = excluded.hits, status = excluded.status, \
            quotes = excluded.quotes";
        let [checks, paths, quotes] = [&lesson.checks, &lesson.paths, &lesson.quotes].map(|texts| list_text(texts));
        let params = [
            (&lesson.id).into(),
            (&lesson.policy).into(),
            (&lesson.entity).into(),
            lesson.kind.label().into(),
            (&checks).into(),
            (&paths).into(),
            (&lesson.text).into(),
            lesson.hits.into(),
            lesson.status.label().into(),
            (&lesson.author).into(),
            (&quotes).into(),
            tenant.into(),
        ];
        self.db.run(sql, &params)
    }

    pub fn lesson(&self, tenant: &str, id: &str) -> Result<Option<Lesson>> {
        let sql = format!("SELECT {LESSON_COLUMNS} FROM lessons WHERE tenant = ?1 AND id = ?2");
        self.db.row(&sql, &[tenant.into(), id.into()], read_lesson)
    }

    pub fn healing_lesson(&self, tenant: &str, policy: &str, checks: &[String]) -> Result<Option<Lesson>> {
        let sql = format!(
            "SELECT {LESSON_COLUMNS} FROM lessons \
             WHERE tenant = ?1 AND policy = ?2 AND checks = ?3 AND kind = 'self_heal' AND status <> 'archived'"
        );
        self.db.row(&sql, &[tenant.into(), policy.into(), (&list_text(checks)).into()], read_lesson)
    }

    pub fn lessons(&self, tenant: &str) -> Result<Vec<Lesson>> {
        let sql = format!("SELECT {LESSON_COLUMNS} FROM lessons WHERE tenant = ?1 ORDER BY n");
        self.db.rows(&sql, &[tenant.into()], read_lesson)
    }

    pub fn page_of_lessons(
        &self,
        tenant: &str,
        policy: Option<String>,
        status: Option<LessonStatus>,
        after: &str,
        limit: i64,
    ) -> Result<Vec<Lesson>> {
        let sql = format!(
            "SELECT {LESSON_COLUMNS} FROM lessons WHERE tenant = ?1 AND (?2 IS NULL OR policy = ?2) \
             AND (?3 IS NULL OR status = ?3) AND n > coalesce((SELECT n FROM lessons WHERE id = ?4), 0) ORDER BY n LIMIT ?5"
        );
        let status = status.map(|status| status.label().to_string());
        self.db.rows(&sql, &[tenant.into(), (&policy).into(), (&status).into(), after.into(), limit.into()], read_lesson)
    }

    pub fn top_lessons(&self, tenant: &str, policy: &str, limit: i64) -> Result<Vec<Lesson>> {
        let sql = format!(
            "SELECT {LESSON_COLUMNS} FROM lessons WHERE tenant = ?1 AND policy = ?2 AND status = 'active' \
             ORDER BY hits DESC, n LIMIT ?3"
        );
        self.db.rows(&sql, &[tenant.into(), policy.into(), limit.into()], read_lesson)
    }

    // ---- Runs ----

    pub fn run(&self, tenant: &str, id: &str) -> Result<Option<Run>> {
        let sql = "SELECT id, state, owner, budget, spent, questions FROM runs WHERE tenant = ?1 AND id = ?2";
        self.db.row(sql, &[tenant.into(), id.into()], |row| {
            Ok(Run {
                id: row.get()?,
                state: labelled(row, &RunState::LABELS)?,
                owner: row.get()?,
                budget: row.get()?,
                spent: row.get()?,
                questions: items(value(row)?),
            })
        })
    }

    pub fn put_run(&self, tenant: &str, run: &Run) -> Result<()> {
        let sql = "INSERT INTO runs (tenant, id, state, owner, budget, spent, questions) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
            ON CONFLICT (tenant, id) DO UPDATE SET state = excluded.state, spent = excluded.spent, questions = excluded.questions";
        let questions = Value::Arr(run.questions.clone()).text();
        let params = [
            tenant.into(),
            (&run.id).into(),
            run.state.label().into(),
            (&run.owner).into(),
            run.budget.into(),
            run.spent.into(),
            (&questions).into(),
        ];
        self.db.run(sql, &params)
    }
}

pub fn new_id(prefix: &str) -> Result<String> {
    Ok(format!("{prefix}-{}", hex(&random::<12>()?)))
}

fn random<const N: usize>() -> Result<[u8; N]> {
    os::random().map_err(|e| Error::new(format!("OS randomness failed: {e}")))
}

fn wait_turn(lock: &WriterLock) -> Result<Turn<'_>> {
    let turn = lock.wait(TURN_WAIT).map_err(|e| Error::new(format!("failed to acquire writer lock: {e}")))?;
    turn.ok_or_else(|| Error::new("timed out waiting for another process to finish writing"))
}

fn number(db: &Db, sql: &str) -> Result<i64> {
    Ok(db.row(sql, &[], |row| row.get())?.unwrap_or_default())
}

fn state_of(db: &Db, tenant: &str, entity: &str) -> Result<(i64, Value)> {
    let sql = "SELECT version, content FROM states WHERE tenant = ?1 AND entity = ?2";
    let found = db.row(sql, &[tenant.into(), entity.into()], |row| Ok((row.get()?, value(row)?)))?;
    Ok(found.unwrap_or((0, Value::Null)))
}

fn version_of(db: &Db, tenant: &str, entity: &str) -> Result<i64> {
    let sql = "SELECT version FROM states WHERE tenant = ?1 AND entity = ?2";
    Ok(db.row(sql, &[tenant.into(), entity.into()], |row| row.get())?.unwrap_or_default())
}

fn last_progress_of(db: &Db, change: &str) -> Result<Option<Event>> {
    let sql = format!(
        "SELECT seq, at, type, actor, data FROM events WHERE change = ?1 AND type NOT IN {QUIET} ORDER BY seq DESC LIMIT 1"
    );
    db.row(&sql, &[change.into()], read_event)
}

fn check_format(version: i64) -> Result<usize> {
    let done = usize::try_from(version).map_err(|_| Error::new("corrupted schema version"))?;
    if done > FORMATS.len() {
        let message = format!("ledger schema v{done} is newer than supported v{}", FORMATS.len());
        return Err(Error::newer(message));
    }
    Ok(done)
}

/// Verifies ledger identity, configures pragmas, and runs pending schema migrations under WriterLock.
fn prepare(db: &Db) -> Result<()> {
    let (application, version) = (number(db, "PRAGMA application_id")?, number(db, "PRAGMA user_version")?);
    let is_new = application == 0 && version == 0 && number(db, "SELECT count(*) FROM sqlite_schema")? == 0;
    // Verify before altering journal_mode so foreign SQLite files are left untouched.
    if !is_new && (application != APPLICATION_ID || version == 0) {
        return Err(Error::new("file is not a State-Loop engine ledger"));
    }
    let done = check_format(version)?;

    db.batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF")?;
    // macOS fsync does not flush disk write caches; enable fullfsync.
    #[cfg(target_os = "macos")]
    db.batch("PRAGMA fullfsync = ON; PRAGMA checkpoint_fullfsync = ON")?;
    let mode = db.row("PRAGMA journal_mode = WAL", &[], |row| row.get::<String>())?;
    if mode.as_deref() != Some("wal") {
        return Err(Error::new("WAL mode is not supported at this location; place the ledger on a local filesystem"));
    }
    if done == FORMATS.len() {
        return Ok(());
    }
    let tx = Tx::begin(db, "BEGIN IMMEDIATE", None)?;
    for format in &FORMATS[done..] {
        db.batch(format)?;
    }
    if is_new {
        let secret = hex(&random::<32>()?);
        db.run("INSERT INTO meta (key, value) VALUES ('ref_secret', ?1)", &[(&secret).into()])?;
        db.batch(&format!("PRAGMA application_id = {APPLICATION_ID}"))?;
    }
    db.batch(&format!("PRAGMA user_version = {}", FORMATS.len()))?;
    tx.commit()
}

impl Drop for Store {
    fn drop(&mut self) {
        let Ok(Some(_turn)) = self.lock.wait(CLOSE_WAIT) else { return };
        // Skip checkpointing if a newer engine upgraded the ledger while this handle was open.
        if number(&self.db, "PRAGMA user_version").and_then(check_format).is_ok() {
            let _ = self.db.checkpoint_on_close(true);
        }
        self.db.close();
    }
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    (text.len() == 64).then_some(bytes)
}

fn read_event(row: &Row) -> Result<Event> {
    Ok(Event { seq: row.get()?, at: row.get()?, kind: row.get()?, actor: row.get()?, data: value(row)? })
}

fn read_change(row: &Row) -> Result<Change> {
    let broken = |what: &str| Error::new(format!("corrupted {what}"));
    Ok(Change {
        row: row.get()?,
        id: row.get()?,
        tenant: row.get()?,
        policy: row.get()?,
        entity: row.get()?,
        key: row.get()?,
        state: labelled(row, &State::LABELS)?,
        digest: row.get()?,
        base_version: row.get()?,
        after: After::from_value(value(row)?).ok_or_else(|| broken("after"))?,
        summary: row.get()?,
        summary_by: row.get()?,
        requester: row.get()?,
        editor: row.get()?,
        revisions: row.get()?,
        checks: items(value(row)?).into_iter().map(read_check).collect::<Option<_>>().ok_or_else(|| broken("checks"))?,
        returned: row.get()?,
        failure: match maybe_value(row)? {
            Some(failure) => Some(read_failure(failure).ok_or_else(|| broken("failure"))?),
            None => None,
        },
        approvals: items(value(row)?)
            .iter()
            .map(|a| {
                let stage = a.get("stage").and_then(Value::as_str).map(str::to_string);
                Some(Approved { by: a.get("by")?.as_str()?.into(), at: a.get("at")?.as_int()?, stage })
            })
            .collect::<Option<_>>()
            .ok_or_else(|| broken("approvals"))?,
        approvals_required: row.get()?,
        needs_other_approver: row.get()?,
        expires_at: row.get()?,
        fence: row.get()?,
        lease_until: row.get()?,
        receipt: row.get()?,
        before: maybe_value(row)?,
        new_version: row.get()?,
        undo_of: row.get()?,
        imported: row.get()?,
        superseded_by: row.get()?,
        cancel_requested: row.get()?,
        run: row.get()?,
        created_at: row.get()?,
        first_submission: row.get()?,
        last_submission: row.get()?,
        recipe: {
            let (code, keys, _) = (row.get::<Option<_>>()?, maybe_value(row)?, row.get::<Option<String>>()?);
            code.zip(keys).map(|(code, keys)| Recipe { code, param_keys: texts(&keys) })
        },
        params: maybe_value(row)?,
        reuse: row.get()?,
        repairs: maybe_value(row)?.map(|repairs| texts(&repairs)).unwrap_or_default(),
        formed_reuse: row.get()?,
        terms: row.get()?,
        earlier_editors: match row.get::<Option<String>>()? {
            Some(names) => names.split(',').map(from_hex).collect::<Option<_>>().ok_or_else(|| broken("actor"))?,
            None => Vec::new(),
        },
    })
}

fn from_hex(text: &str) -> Option<String> {
    let bytes = (0..text.len()).step_by(2).map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok());
    String::from_utf8(bytes.collect::<Option<_>>()?).ok()
}

/// Lexicographic exclusive upper bound for a prefix range query; `None` if empty or all `char::MAX`.
fn after_prefix(prefix: &str) -> Option<String> {
    let last = prefix.chars().next_back()?;
    // Skip Unicode surrogate code points when incrementing the last scalar value.
    let next = (last as u32 + 1..=char::MAX as u32).find_map(char::from_u32);
    let head = &prefix[..prefix.len() - last.len_utf8()];
    next.map_or_else(|| after_prefix(head), |next| Some(format!("{head}{next}")))
}

fn read_reuse(row: &Row) -> Result<Reuse> {
    Ok(Reuse {
        id: row.get()?,
        policy: row.get()?,
        code: row.get()?,
        param_keys: texts(&value(row)?),
        quotes: texts(&value(row)?),
        active: row.get()?,
        superseded_by: row.get()?,
    })
}

fn read_lesson(row: &Row) -> Result<Lesson> {
    Ok(Lesson {
        id: row.get()?,
        policy: row.get()?,
        entity: row.get()?,
        kind: labelled(row, &LessonKind::LABELS)?,
        checks: texts(&value(row)?),
        paths: texts(&value(row)?),
        text: row.get()?,
        hits: row.get()?,
        status: labelled(row, &LessonStatus::LABELS)?,
        author: row.get()?,
        quotes: texts(&value(row)?),
    })
}

fn failure_value(failure: &Failure) -> Value {
    object([
        ("checks", failure.checks.clone().into()),
        ("since", failure.since.into()),
        ("seq", failure.seq.into()),
        ("after", failure.after.to_value()),
    ])
}

fn read_failure(mut value: Value) -> Option<Failure> {
    Some(Failure {
        checks: texts(value.get("checks")?),
        since: value.get("since")?.as_int()?,
        seq: value.get("seq")?.as_int()?,
        after: After::from_value(std::mem::replace(value.get_mut("after")?, Value::Null))?,
    })
}

fn check_value(check: &Check) -> Value {
    object([
        ("name", check.name.as_str().into()),
        ("verdict", check.verdict.label().into()),
        ("issues", Value::Arr(check.issues.clone())),
    ])
}

fn read_check(value: Value) -> Option<Check> {
    let verdict = value.get("verdict")?.as_str()?;
    Some(Check {
        name: value.get("name")?.as_str()?.into(),
        verdict: Verdict::LABELS.iter().find(|(label, _)| *label == verdict)?.1,
        issues: items(value.get("issues")?.clone()),
    })
}

fn labelled<T: Copy>(row: &Row, labels: &[(&str, T)]) -> Result<T> {
    let text: String = row.get()?;
    let found = labels.iter().find(|(label, _)| *label == text);
    found.map(|(_, state)| *state).ok_or_else(|| Error::new(format!("unrecognized state {text}")))
}

fn value(row: &Row) -> Result<Value> {
    parse(&row.get::<String>()?)
}

fn maybe_value(row: &Row) -> Result<Option<Value>> {
    row.get::<Option<String>>()?.map(|text| parse(&text)).transpose()
}

fn parse(text: &str) -> Result<Value> {
    json::parse(text).map_err(|defect| Error::new(format!("corrupted JSON in ledger: {defect:?}")))
}

fn items(value: Value) -> Vec<Value> {
    match value {
        Value::Arr(items) => items,
        _ => Vec::new(),
    }
}

fn list_text(texts: &[String]) -> String {
    Value::from(texts.to_vec()).text()
}

/// Stores `NULL` for empty lists so partial indexes only track non-empty rows.
fn some_list(texts: &[String]) -> Option<String> {
    (!texts.is_empty()).then(|| list_text(texts))
}

fn texts(value: &Value) -> Vec<String> {
    items(value.clone()).iter().filter_map(|item| item.as_str().map(str::to_string)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(std::path::PathBuf);

    impl Folder {
        fn new() -> Folder {
            let path = std::env::temp_dir().join(new_id("engine-store").unwrap());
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
    fn a_file_that_is_not_a_ledger_is_left_alone() {
        let folder = Folder::new();
        let other = Db::open(&folder.ledger()).unwrap();
        other.batch("CREATE TABLE theirs (x)").unwrap();
        assert!(Store::open(&folder.ledger()).is_err());
        assert_eq!(other.row("PRAGMA journal_mode", &[], |row| row.get::<String>()).unwrap().as_deref(), Some("delete"));
    }

    #[test]
    fn a_newer_format_stops_every_transaction() {
        let folder = Folder::new();
        let store = Store::open(&folder.ledger()).unwrap();
        assert!(store.read().is_ok() && store.write().is_ok());
        let other = Db::open(&folder.ledger()).unwrap();
        other.batch(&format!("PRAGMA user_version = {}", FORMATS.len() + 1)).unwrap();
        assert!(store.read().is_err_and(|error| error.newer) && store.write().is_err_and(|error| error.newer));
        assert!(Store::open(&folder.ledger()).is_err_and(|error| error.newer));
        other.batch(&format!("PRAGMA user_version = {}", FORMATS.len())).unwrap();
        assert!(store.read().is_ok() && store.write().is_ok());
    }

    #[test]
    fn closing_tidies_up_only_with_the_lock() {
        let folder = Folder::new();
        let put = |store: &Store, value: &str| {
            let tx = store.write().unwrap();
            store.put_setting("x", value).unwrap();
            tx.commit().unwrap();
        };
        // Inspect the main ledger file directly; macOS SQLite keeps `-wal` even after checkpointing.
        let in_the_ledger_file = |name: &str| {
            let copy = folder.0.join(name);
            std::fs::copy(folder.ledger(), &copy).unwrap();
            Store::open(copy.to_str().unwrap()).unwrap().setting("x").unwrap()
        };
        let store = Store::open(&folder.ledger()).unwrap();
        put(&store, "1");
        drop(store);
        assert_eq!(in_the_ledger_file("tidy.db").as_deref(), Some("1"));

        let store = Store::open(&folder.ledger()).unwrap();
        put(&store, "2");
        let other = WriterLock::beside(&folder.ledger()).unwrap();
        let turn = other.wait(TURN_WAIT).unwrap();
        assert!(turn.is_some());
        drop(store);
        assert_eq!(in_the_ledger_file("untidy.db").as_deref(), Some("1"));
        drop(turn);
        assert_eq!(Store::open(&folder.ledger()).unwrap().setting("x").unwrap().as_deref(), Some("2"));
    }

    #[test]
    fn v1_ledger_upgrades_in_place() {
        let folder = Folder::new();
        // Create a v1 ledger manually and verify in-place upgrade preserves data and adds v2 indexes.
        let old = Db::open(&folder.ledger()).unwrap();
        old.batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON").unwrap();
        old.batch(FORMATS[0]).unwrap();
        let secret = hex(&random::<32>().unwrap());
        old.run("INSERT INTO meta (key, value) VALUES ('ref_secret', ?1)", &[(&secret).into()]).unwrap();
        old.run("INSERT INTO states (tenant, entity, version, content) VALUES ('t1', 'order/1', 1, '{\"a\":1}')", &[]).unwrap();
        old.batch(&format!("PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = 1")).unwrap();
        drop(old);

        let upgraded = Store::open(&folder.ledger()).unwrap();
        let tx = upgraded.read().unwrap();
        assert_eq!(number(&upgraded.db, "PRAGMA user_version").unwrap(), FORMATS.len() as i64);
        assert_eq!(upgraded.state("t1", "order/1").unwrap().0, 1);
        let has_index = upgraded
            .db
            .row("SELECT 1 FROM sqlite_schema WHERE type = 'index' AND name = 'open_changes_in_order'", &[], |_| Ok(()))
            .unwrap()
            .is_some();
        assert!(has_index);
        tx.commit().unwrap();
    }
}

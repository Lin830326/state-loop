//! Minimal safe wrapper around the SQLite C API. Together with OS randomness and the sandbox
//! memory allocator, this is the only module using `unsafe`.
//!
//! Links against the system SQLite by default; `build.rs` can also compile `sqlite3.c` statically.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fmt;

// 32-bit winsqlite3 uses stdcall; calling it with extern "C" corrupts the stack.
#[cfg(all(windows, target_arch = "x86", not(sqlite_from_source)))]
compile_error!("On 32-bit Windows, compile SQLite from source via SQLITE3_SOURCE_DIR");

#[cfg_attr(all(windows, not(sqlite_from_source)), link(name = "winsqlite3", kind = "raw-dylib"))]
#[cfg_attr(all(not(windows), not(sqlite_from_source)), link(name = "sqlite3"))]
extern "C" {
    fn sqlite3_initialize() -> c_int;
    fn sqlite3_libversion() -> *const c_char;
    fn sqlite3_libversion_number() -> c_int;
    fn sqlite3_open_v2(path: *const c_char, db: *mut *mut c_void, flags: c_int, vfs: *const c_char) -> c_int;
    fn sqlite3_close_v2(db: *mut c_void) -> c_int;
    fn sqlite3_db_config(db: *mut c_void, what: c_int, ...) -> c_int;
    fn sqlite3_busy_timeout(db: *mut c_void, ms: c_int) -> c_int;
    fn sqlite3_errmsg(db: *mut c_void) -> *const c_char;
    fn sqlite3_exec(db: *mut c_void, sql: *const c_char, row: *mut c_void, arg: *mut c_void, error: *mut *mut c_char) -> c_int;
    fn sqlite3_prepare_v2(db: *mut c_void, sql: *const c_char, len: c_int, stmt: *mut *mut c_void, tail: *mut *const c_char) -> c_int;
    fn sqlite3_finalize(stmt: *mut c_void) -> c_int;
    fn sqlite3_reset(stmt: *mut c_void) -> c_int;
    fn sqlite3_clear_bindings(stmt: *mut c_void) -> c_int;
    fn sqlite3_step(stmt: *mut c_void) -> c_int;
    fn sqlite3_bind_null(stmt: *mut c_void, at: c_int) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut c_void, at: c_int, value: i64) -> c_int;
    fn sqlite3_bind_text(stmt: *mut c_void, at: c_int, text: *const c_char, len: c_int, destructor: isize) -> c_int;
    fn sqlite3_column_count(stmt: *mut c_void) -> c_int;
    fn sqlite3_column_type(stmt: *mut c_void, at: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut c_void, at: c_int) -> i64;
    fn sqlite3_column_text(stmt: *mut c_void, at: c_int) -> *const u8;
    fn sqlite3_column_bytes(stmt: *mut c_void, at: c_int) -> c_int;
    fn sqlite3_last_insert_rowid(db: *mut c_void) -> i64;
}

const OK: c_int = 0;
const ROW: c_int = 100;
const DONE: c_int = 101;
const OPEN_READONLY: c_int = 0x1;
const OPEN_READWRITE_CREATE: c_int = 0x2 | 0x4;
const NO_CHECKPOINT_ON_CLOSE: c_int = 1006;
/// SQLite 3.37 introduced STRICT tables.
const OLDEST: c_int = 3_037_000;
/// Instructs SQLite to copy bound text immediately.
const TRANSIENT: isize = -1;
const TYPE_INTEGER: c_int = 1;
const TYPE_TEXT: c_int = 3;
const TYPE_NULL: c_int = 5;

#[derive(Debug)]
pub struct Error {
    message: String,
    /// True when the ledger schema version is newer than this engine supports.
    pub newer: bool,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Error {
        Error { message: message.into(), newer: false }
    }

    pub fn newer(message: impl Into<String>) -> Error {
        Error { message: message.into(), newer: true }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "ledger: {}", self.message)
    }
}

/// Active SQLite library version, e.g. `3.51.3`.
pub fn version() -> String {
    // SAFETY: sqlite3_libversion returns a static NUL-terminated string.
    unsafe { CStr::from_ptr(sqlite3_libversion()) }.to_string_lossy().into_owned()
}

pub type Result<T> = std::result::Result<T, Error>;

pub enum Param<'a> {
    Null,
    Int(i64),
    Text(&'a str),
}

impl From<i64> for Param<'_> {
    fn from(n: i64) -> Self {
        Param::Int(n)
    }
}
impl From<bool> for Param<'_> {
    fn from(flag: bool) -> Self {
        Param::Int(flag.into())
    }
}
impl<'a> From<&'a str> for Param<'a> {
    fn from(text: &'a str) -> Self {
        Param::Text(text)
    }
}
impl<'a> From<&'a String> for Param<'a> {
    fn from(text: &'a String) -> Self {
        Param::Text(text)
    }
}
impl<'a> From<&'a Option<String>> for Param<'a> {
    fn from(text: &'a Option<String>) -> Self {
        text.as_deref().map_or(Param::Null, Param::Text)
    }
}
impl From<Option<i64>> for Param<'_> {
    fn from(n: Option<i64>) -> Self {
        n.map_or(Param::Null, Param::Int)
    }
}

pub struct Db {
    raw: *mut c_void,
    /// Prepared statement cache; checked out while in use so the same SQL can be nested safely.
    idle: RefCell<HashMap<String, *mut c_void>>,
}

impl Db {
    pub fn open(path: &str) -> Result<Db> {
        Self::open_with(path, OPEN_READWRITE_CREATE)
    }

    /// Opens an existing database strictly read-only without creating or mutating it.
    pub fn open_readonly(path: &str) -> Result<Db> {
        Self::open_with(path, OPEN_READONLY)
    }

    fn open_with(path: &str, flags: c_int) -> Result<Db> {
        let path = CString::new(path).map_err(|_| Error::new("path contains NUL"))?;
        // SAFETY: idempotent; required on builds compiled without auto-initialization.
        if unsafe { sqlite3_initialize() } != OK {
            return Err(Error::new("failed to initialize SQLite"));
        }
        // SAFETY: returns an integer version constant.
        if unsafe { sqlite3_libversion_number() } < OLDEST {
            return Err(Error::new(format!("SQLite {} is too old; 3.37+ is required", version())));
        }
        let mut raw = std::ptr::null_mut();
        // SAFETY: path is NUL-terminated; on failure raw may still be non-null and is closed by Db::drop.
        let code = unsafe { sqlite3_open_v2(path.as_ptr(), &mut raw, flags, std::ptr::null()) };
        let db = Db { raw, idle: RefCell::default() };
        db.check(code)?;
        Ok(db)
    }

    pub fn busy_timeout(&self, ms: i32) -> Result<()> {
        // SAFETY: raw remains valid for the lifetime of Db.
        self.check(unsafe { sqlite3_busy_timeout(self.raw, ms) })
    }

    /// Controls whether closing the last connection runs an automatic WAL checkpoint (SQLite default: true).
    pub fn checkpoint_on_close(&self, wanted: bool) -> Result<()> {
        let null: *mut c_int = std::ptr::null_mut();
        // SAFETY: NO_CHECKPOINT_ON_CLOSE takes an int flag and an optional int* out-param.
        self.check(unsafe { sqlite3_db_config(self.raw, NO_CHECKPOINT_ON_CLOSE, c_int::from(!wanted), null) })
    }

    pub fn batch(&self, sql: &str) -> Result<()> {
        let sql = CString::new(sql).map_err(|_| Error::new("SQL contains NUL"))?;
        let null = std::ptr::null_mut();
        // SAFETY: sql is NUL-terminated; no callback or error message pointer is used.
        self.check(unsafe { sqlite3_exec(self.raw, sql.as_ptr(), null, null, std::ptr::null_mut()) })
    }

    pub fn run(&self, sql: &str, params: &[Param]) -> Result<()> {
        self.rows(sql, params, |_| Ok(())).map(drop)
    }

    pub fn row<T>(&self, sql: &str, params: &[Param], read: impl FnMut(&Row) -> Result<T>) -> Result<Option<T>> {
        Ok(self.rows(sql, params, read)?.into_iter().next())
    }

    pub fn rows<T>(&self, sql: &str, params: &[Param], mut read: impl FnMut(&Row) -> Result<T>) -> Result<Vec<T>> {
        let statement = self.statement(sql)?;
        for (i, param) in params.iter().enumerate() {
            statement.bind(i as c_int + 1, param)?;
        }
        let mut found = Vec::new();
        loop {
            // SAFETY: statement owns the prepared handle.
            match unsafe { sqlite3_step(statement.raw) } {
                ROW => found.push(read(&Row { raw: statement.raw, at: Cell::new(0) })?),
                DONE => return Ok(found),
                _ => return Err(self.error()),
            }
        }
    }

    /// Closes the connection early; subsequent closes are no-ops.
    pub fn close(&mut self) {
        // SAFETY: no active Statement outlives Db; sqlite3_close_v2(NULL) is a no-op.
        unsafe {
            for (_, statement) in self.idle.borrow_mut().drain() {
                sqlite3_finalize(statement);
            }
            sqlite3_close_v2(self.raw);
        }
        self.raw = std::ptr::null_mut();
    }

    pub fn last_id(&self) -> i64 {
        // SAFETY: raw is valid for the lifetime of Db.
        unsafe { sqlite3_last_insert_rowid(self.raw) }
    }

    fn statement<'a>(&'a self, sql: &'a str) -> Result<Statement<'a>> {
        if let Some(raw) = self.idle.borrow_mut().remove(sql) {
            return Ok(Statement { db: self, sql, raw });
        }
        let mut raw = std::ptr::null_mut();
        // SAFETY: explicit byte length is passed, so NUL termination is not required.
        let code = unsafe {
            sqlite3_prepare_v2(self.raw, sql.as_ptr().cast(), sql.len() as c_int, &mut raw, std::ptr::null_mut())
        };
        self.check(code)?;
        Ok(Statement { db: self, sql, raw })
    }

    fn check(&self, code: c_int) -> Result<()> {
        if code == OK { Ok(()) } else { Err(self.error()) }
    }

    fn error(&self) -> Error {
        // SAFETY: errmsg pointer is valid until the next SQLite call and is copied immediately.
        Error::new(unsafe { CStr::from_ptr(sqlite3_errmsg(self.raw)) }.to_string_lossy())
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        self.close();
    }
}

struct Statement<'a> {
    db: &'a Db,
    sql: &'a str,
    raw: *mut c_void,
}

impl Statement<'_> {
    fn bind(&self, at: c_int, param: &Param) -> Result<()> {
        // SAFETY: text is passed with explicit length and SQLITE_TRANSIENT so SQLite copies it.
        self.db.check(unsafe {
            match param {
                Param::Null => sqlite3_bind_null(self.raw, at),
                Param::Int(n) => sqlite3_bind_int64(self.raw, at, *n),
                Param::Text(text) => {
                    let len = c_int::try_from(text.len()).map_err(|_| Error::new("text is too long"))?;
                    sqlite3_bind_text(self.raw, at, text.as_ptr().cast(), len, TRANSIENT)
                }
            }
        })
    }
}

impl Drop for Statement<'_> {
    fn drop(&mut self) {
        // SAFETY: reset and return to cache; finalize if another copy was already cached.
        unsafe {
            sqlite3_reset(self.raw);
            sqlite3_clear_bindings(self.raw);
            if let Some(extra) = self.db.idle.borrow_mut().insert(self.sql.into(), self.raw) {
                sqlite3_finalize(extra);
            }
        }
    }
}

/// Current result row; `get` reads columns sequentially.
pub struct Row {
    raw: *mut c_void,
    at: Cell<c_int>,
}

impl Row {
    pub fn get<T: Column>(&self) -> Result<T> {
        let at = self.at.replace(self.at.get() + 1);
        // SAFETY: statement is positioned on a valid row and column index is bounds-checked.
        if at >= unsafe { sqlite3_column_count(self.raw) } {
            return Err(Error::new(format!("missing column {at}")));
        }
        T::read(self, at)
    }

    fn kind(&self, at: c_int) -> c_int {
        // SAFETY: valid row and bounds-checked column index.
        unsafe { sqlite3_column_type(self.raw, at) }
    }
}

pub trait Column: Sized {
    fn read(row: &Row, at: c_int) -> Result<Self>;
}

impl Column for i64 {
    fn read(row: &Row, at: c_int) -> Result<i64> {
        if row.kind(at) != TYPE_INTEGER {
            return Err(Error::new(format!("column {at} is not an integer")));
        }
        Ok(unsafe { sqlite3_column_int64(row.raw, at) })
    }
}

impl Column for bool {
    fn read(row: &Row, at: c_int) -> Result<bool> {
        i64::read(row, at).map(|n| n != 0)
    }
}

impl Column for String {
    fn read(row: &Row, at: c_int) -> Result<String> {
        if row.kind(at) != TYPE_TEXT {
            return Err(Error::new(format!("column {at} is not text")));
        }
        let bytes = unsafe {
            let start = sqlite3_column_text(row.raw, at);
            let len = sqlite3_column_bytes(row.raw, at) as usize;
            if start.is_null() || len == 0 { &[] } else { std::slice::from_raw_parts(start, len) }
        };
        String::from_utf8(bytes.to_vec()).map_err(|_| Error::new(format!("column {at} is not valid UTF-8")))
    }
}

impl<T: Column> Column for Option<T> {
    fn read(row: &Row, at: c_int) -> Result<Option<T>> {
        if row.kind(at) == TYPE_NULL { Ok(None) } else { T::read(row, at).map(Some) }
    }
}

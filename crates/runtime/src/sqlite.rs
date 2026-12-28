//! Small synchronous adapter for system SQLite. No statement or borrowed row
//! escapes a call. The supervisor owns one writer connection on one thread,
//! while `sqlite_pool::ReadPool` manages short `query_only=ON` readers through
//! this same fork-locked wrapper.
use crate::Result;
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

type Ptr = *mut c_void;
type Destroy = Option<unsafe extern "C" fn(Ptr)>;
type ProgressCallback = Option<unsafe extern "C" fn(Ptr) -> c_int>;

pub const SQLITE_PREPARE_PERSISTENT: c_uint = 0x01;

const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
const SQLITE_OPEN_URI: c_int = 0x0000_0040;
const SQLITE_OPEN_NOFOLLOW: c_int = 0x0100_0000;

const SQLITE_INTERRUPT: c_int = 9;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_NULL: c_int = 5;

const MAX_CACHED_STATEMENTS: usize = 128;
const DEFAULT_JOURNAL_SIZE_LIMIT: i64 = 64 << 20;

#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open_v2(path: *const c_char, db: *mut Ptr, flags: c_int, vfs: *const c_char) -> c_int;
    fn sqlite3_close_v2(db: Ptr) -> c_int;
    fn sqlite3_prepare_v2(
        db: Ptr,
        sql: *const c_char,
        n: c_int,
        stmt: *mut Ptr,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_prepare_v3(
        db: Ptr,
        sql: *const c_char,
        n: c_int,
        prep_flags: c_uint,
        stmt: *mut Ptr,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_reset(stmt: Ptr) -> c_int;
    fn sqlite3_clear_bindings(stmt: Ptr) -> c_int;
    fn sqlite3_changes(db: Ptr) -> c_int;
    fn sqlite3_libversion() -> *const c_char;
    fn sqlite3_threadsafe() -> c_int;
    fn sqlite3_progress_handler(db: Ptr, n: c_int, cb: ProgressCallback, arg: Ptr);
    fn sqlite3_bind_parameter_count(stmt: Ptr) -> c_int;
    fn sqlite3_bind_null(stmt: Ptr, pos: c_int) -> c_int;
    fn sqlite3_bind_int64(stmt: Ptr, pos: c_int, val: i64) -> c_int;
    fn sqlite3_bind_text(stmt: Ptr, pos: c_int, data: *const c_char, len: c_int, drop: Destroy) -> c_int;
    fn sqlite3_bind_blob(stmt: Ptr, pos: c_int, data: *const c_void, len: c_int, drop: Destroy) -> c_int;
    fn sqlite3_step(stmt: Ptr) -> c_int;
    fn sqlite3_column_count(stmt: Ptr) -> c_int;
    fn sqlite3_column_type(stmt: Ptr, col: c_int) -> c_int;
    fn sqlite3_column_blob(stmt: Ptr, col: c_int) -> *const c_void;
    fn sqlite3_column_bytes(stmt: Ptr, col: c_int) -> c_int;
    fn sqlite3_finalize(stmt: Ptr) -> c_int;
}

/// Auto-vacuum mode applied only to newly initialized SQLite files (`page_count == 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoVacuum {
    None,
    Full,
    Incremental,
}

impl AutoVacuum {
    fn pragma_value(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Full => "FULL",
            Self::Incremental => "INCREMENTAL",
        }
    }

    fn from_pragma_int(v: i64) -> Result<Self> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Full),
            2 => Ok(Self::Incremental),
            _ => Err("journal_error"),
        }
    }
}

/// Configuration for `Db::open_with_options`.
///
/// New v3 databases use `8192 B` pages and `AutoVacuum::Incremental` (never `16384 B`,
/// which breaks the G7 `<64 KiB` WAL growth ceiling, and never `wal_autocheckpoint=0`).
/// Existing v1/v2 databases keep their original `4096 B` page size without rewrite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbOptions {
    pub page_size_new: u32,
    pub auto_vacuum_new: AutoVacuum,
    pub fullfsync: bool,
    pub wal_autocheckpoint_pages: u32,
}

impl Default for DbOptions {
    fn default() -> Self {
        Self {
            page_size_new: 8192,
            auto_vacuum_new: AutoVacuum::Incremental,
            fullfsync: false,
            wal_autocheckpoint_pages: 2048,
        }
    }
}

impl DbOptions {
    /// Strict NVMe flush barrier (`PRAGMA fullfsync=ON` on Darwin / APFS).
    pub const fn strict() -> Self {
        Self {
            page_size_new: 8192,
            auto_vacuum_new: AutoVacuum::Incremental,
            fullfsync: true,
            wal_autocheckpoint_pages: 2048,
        }
    }

    /// Standard `fsync(2)` WAL durability (`PRAGMA fullfsync=OFF`).
    pub const fn barrier() -> Self {
        Self {
            page_size_new: 8192,
            auto_vacuum_new: AutoVacuum::Incremental,
            fullfsync: false,
            wal_autocheckpoint_pages: 2048,
        }
    }

    fn validate(&self) -> Result<()> {
        // Strictly reject page_size=16384 (breaks G7 <64 KiB WAL growth) and invalid sizes.
        if !matches!(self.page_size_new, 512 | 1024 | 2048 | 4096 | 8192) {
            return Err("bad_config");
        }
        // Never allow unbounded WAL via wal_autocheckpoint=0.
        if self.wal_autocheckpoint_pages == 0 {
            return Err("bad_config");
        }
        Ok(())
    }
}

/// Read-only schema preflight metadata extracted before opening RW or touching WAL/SHM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemaPreflight {
    pub application_id: u32,
    pub user_version: u32,
    pub identity_version: Option<u32>,
}

struct Statement(Ptr);

impl Drop for Statement {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this handle has a single owner inside Db and is finalized before close.
            unsafe {
                sqlite3_finalize(self.0);
            }
            self.0 = null_mut();
        }
    }
}

struct ResetGuard(Ptr);

impl Drop for ResetGuard {
    fn drop(&mut self) {
        // SAFETY: stmt is owned by the Db cache and outlives ResetGuard.
        // Clearing bindings ensures SQLITE_STATIC pointers never escape this call.
        unsafe {
            sqlite3_reset(self.0);
            sqlite3_clear_bindings(self.0);
        }
    }
}

struct ProgressDeadline {
    deadline: Instant,
}

unsafe extern "C" fn progress_timeout_cb(arg: Ptr) -> c_int {
    // SAFETY: arg points to a live stack ProgressDeadline cleared by ProgressGuard::drop.
    let state = unsafe { &*(arg as *const ProgressDeadline) };
    if Instant::now() >= state.deadline { 1 } else { 0 }
}

struct ProgressGuard(Ptr);

impl Drop for ProgressGuard {
    fn drop(&mut self) {
        // SAFETY: connection is live and exclusively accessed on the current thread.
        unsafe {
            sqlite3_progress_handler(self.0, 0, None, null_mut());
        }
    }
}

pub struct Db {
    raw: Ptr,
    cache: RefCell<HashMap<String, Statement>>,
}

// SAFETY: System SQLite is built with THREADSAFE != 0 (multi-thread or serialized).
// `Db` is `!Sync`, so Rust guarantees only one thread accesses a connection at a time.
unsafe impl Send for Db {}

impl Drop for Db {
    fn drop(&mut self) {
        // SAFETY: self exclusively owns the connection and every cached statement.
        // Finalize all cached persistent statements BEFORE sqlite3_close_v2,
        // serialized with fork() so Apple libsqlite3 GUARD_CLOSE teardown
        // cannot race with a concurrent child fork/exec.
        crate::platform::with_fork_lock(|| {
            self.cache.get_mut().clear();
            if !self.raw.is_null() {
                unsafe {
                    sqlite3_close_v2(self.raw);
                }
                self.raw = null_mut();
            }
        });
    }
}

pub enum Param<'a> {
    Null,
    Int(i64),
    Text(&'a str),
    Blob(&'a [u8]),
}

pub struct Row(Vec<Vec<u8>>);

impl Row {
    /// Transfer a single-column result without copying the SQLite buffer again.
    pub fn into_blob(mut self) -> Result<Vec<u8>> {
        if self.0.len() != 1 {
            return Err("integrity_lost");
        }
        Ok(self.0.pop().unwrap())
    }

    pub fn bytes(&self, col: usize) -> &[u8] {
        &self.0[col]
    }

    pub fn text(&self, col: usize) -> Result<&str> {
        std::str::from_utf8(self.bytes(col)).map_err(|_| "integrity_lost")
    }

    pub fn parse_i64(&self, col: usize) -> Result<i64> {
        self.text(col)?.parse::<i64>().map_err(|_| "journal_error")
    }

    pub fn parse_u64(&self, col: usize) -> Result<u64> {
        self.text(col)?.parse::<u64>().map_err(|_| "journal_error")
    }

    pub fn parse_usize(&self, col: usize) -> Result<usize> {
        self.text(col)?.parse::<usize>().map_err(|_| "journal_error")
    }
}

fn check(status: c_int) -> Result<()> {
    match status {
        0 => Ok(()),
        5 | 6 => Err("busy"),
        SQLITE_INTERRUPT => Err("timeout"),
        11 | 26 => Err("integrity_lost"),
        13 => Err("storage_pressure"),
        _ => Err("journal_error"),
    }
}

fn first_sql_keyword(sql: &str) -> &str {
    let mut s = sql;
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("--") {
            match rest.find('\n') {
                Some(idx) => s = &rest[idx + 1..],
                None => return "",
            }
        } else {
            break;
        }
    }
    let end = s
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(s.len());
    &s[..end]
}

fn is_cacheable_sql(sql: &str) -> bool {
    let kw = first_sql_keyword(sql);
    kw.eq_ignore_ascii_case("SELECT")
        || kw.eq_ignore_ascii_case("WITH")
        || kw.eq_ignore_ascii_case("INSERT")
        || kw.eq_ignore_ascii_case("UPDATE")
        || kw.eq_ignore_ascii_case("DELETE")
        || kw.eq_ignore_ascii_case("BEGIN")
        || kw.eq_ignore_ascii_case("COMMIT")
        || kw.eq_ignore_ascii_case("ROLLBACK")
        || kw.eq_ignore_ascii_case("SAVEPOINT")
        || kw.eq_ignore_ascii_case("RELEASE")
}

fn invalidates_stmt_cache(sql: &str) -> bool {
    let kw = first_sql_keyword(sql);
    kw.eq_ignore_ascii_case("DROP") || kw.eq_ignore_ascii_case("ALTER")
}

fn sqlite_immutable_uri(path: &Path) -> Result<CString> {
    let raw = path.as_os_str().as_bytes();
    if raw.contains(&0) {
        return Err("bad_spool");
    }
    let mut uri = Vec::with_capacity(raw.len() + 32);
    uri.extend_from_slice(b"file:");
    for &b in raw {
        match b {
            b'%' => uri.extend_from_slice(b"%25"),
            b'?' => uri.extend_from_slice(b"%3F"),
            b'#' => uri.extend_from_slice(b"%23"),
            _ => uri.push(b),
        }
    }
    uri.extend_from_slice(b"?immutable=1");
    CString::new(uri).map_err(|_| "bad_spool")
}

fn wal_sidecar_nonempty(path: &Path) -> bool {
    let mut wal_os = path.as_os_str().to_os_string();
    wal_os.push("-wal");
    Path::new(&wal_os)
        .symlink_metadata()
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

impl Db {
    /// Linked system `libsqlite3` version string (e.g. `"3.54.0"`).
    pub fn libversion() -> &'static str {
        // SAFETY: sqlite3_libversion returns a static NUL-terminated ASCII string.
        unsafe { CStr::from_ptr(sqlite3_libversion()) }.to_str().unwrap_or("unknown")
    }

    /// True if linked `libsqlite3` supports multithreaded/serialized usage (`THREADSAFE != 0`).
    pub fn is_threadsafe() -> bool {
        // SAFETY: sqlite3_threadsafe has no preconditions or side effects.
        unsafe { sqlite3_threadsafe() != 0 }
    }

    /// Number of rows modified by the most recent `INSERT`, `UPDATE`, or `DELETE` on this connection.
    pub fn changes(&self) -> usize {
        // SAFETY: self.raw is a valid open connection.
        unsafe { sqlite3_changes(self.raw) }.max(0) as usize
    }

    /// Number of persistent prepared statements currently cached on this connection.
    pub fn cached_statement_count(&self) -> usize {
        self.cache.borrow().len()
    }

    /// Finalize and clear all cached prepared statements on this connection.
    pub fn clear_statement_cache(&self) {
        self.cache.borrow_mut().clear();
    }

    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_options(path, DbOptions::default())
    }

    pub fn open_with_options(path: &Path, opts: DbOptions) -> Result<Self> {
        opts.validate()?;
        let db = Self::connect(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)?;
        let pages = db.one_uncached("PRAGMA page_count", &[])?.parse_u64(0)?;
        if pages == 0 {
            // Only configure page_size and auto_vacuum on brand-new empty DBs so
            // existing v1/v2 databases keep their 4096 B page size without rewrite.
            let page_sql = format!("PRAGMA page_size={}", opts.page_size_new);
            db.run_uncached(&page_sql, &[])?;
            let av_sql = format!("PRAGMA auto_vacuum={}", opts.auto_vacuum_new.pragma_value());
            db.run_uncached(&av_sql, &[])?;
        }
        if db.one_uncached("PRAGMA journal_mode=WAL", &[])?.text(0)? != "wal" {
            return Err("wal_unavailable");
        }
        db.run_uncached("PRAGMA synchronous=FULL", &[])?;
        db.run_uncached(if opts.fullfsync { "PRAGMA fullfsync=ON" } else { "PRAGMA fullfsync=OFF" }, &[])?;
        db.run_uncached("PRAGMA foreign_keys=ON", &[])?;
        let ckpt_sql = format!("PRAGMA wal_autocheckpoint={}", opts.wal_autocheckpoint_pages);
        db.run_uncached(&ckpt_sql, &[])?;
        let limit_sql = format!("PRAGMA journal_size_limit={DEFAULT_JOURNAL_SIZE_LIMIT}");
        db.run_uncached(&limit_sql, &[])?;
        db.run_uncached("PRAGMA mmap_size=0", &[])?;
        Ok(db)
    }

    pub fn read_only(path: &Path) -> Result<Self> {
        Self::connect(path, SQLITE_OPEN_READONLY) // READONLY, never create or migrate an existing journal
    }

    /// Open a short `PRAGMA query_only=ON` read-pool connection with bounded page cache
    /// and disabled `mmap`, strictly through `with_fork_lock`.
    pub(crate) fn open_read_pool_conn(path: &Path, cache_size_kib: u32) -> Result<Self> {
        let db = Self::connect(path, SQLITE_OPEN_READONLY)?;
        db.run_uncached("PRAGMA query_only=ON", &[])?;
        let cache_sql = format!("PRAGMA cache_size=-{cache_size_kib}");
        db.run_uncached(&cache_sql, &[])?;
        db.run_uncached("PRAGMA mmap_size=0", &[])?;
        Ok(db)
    }

    /// Strictly read-only schema lock pre-check run BEFORE opening RW or touching WAL/SHM.
    ///
    /// When no non-empty `-wal` sidecar exists, opens via `SQLITE_OPEN_READONLY | SQLITE_OPEN_URI`
    /// with `?immutable=1` so SQLite creates neither `-wal` nor `-shm` and mutates 0 bytes.
    /// When a non-empty `-wal` sidecar is present, opens via `SQLITE_OPEN_READONLY` so WAL-committed
    /// header/version updates are observed without writing a single byte.
    pub fn preflight_schema_readonly(
        path: &Path,
        expected_application_id: u32,
        max_user_version: u32,
    ) -> Result<SchemaPreflight> {
        let meta = path.symlink_metadata().map_err(|_| "bad_spool")?;
        if !meta.is_file() {
            return Err("bad_spool");
        }
        let db = if wal_sidecar_nonempty(path) {
            Self::read_only(path)?
        } else {
            Self::connect_immutable_readonly(path)?
        };
        let app_id = db.one_uncached("PRAGMA application_id", &[])?.parse_i64(0)? as u32;
        let user_ver = db.one_uncached("PRAGMA user_version", &[])?.parse_i64(0)? as u32;
        if app_id != 0 && app_id != expected_application_id {
            return Err("unsupported_journal");
        }
        if user_ver > max_user_version {
            return Err("unsupported_journal");
        }
        let has_identity = !db
            .run_uncached("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='identity'", &[])?
            .is_empty();
        let identity_version = if has_identity {
            let rows = db.run_uncached("SELECT version FROM identity WHERE singleton=1", &[])?;
            if let Some(row) = rows.first() {
                let ver: u32 = row.text(0)?.parse().map_err(|_| "unsupported_journal")?;
                if ver == 0 || ver > max_user_version {
                    return Err("unsupported_journal");
                }
                Some(ver)
            } else {
                None
            }
        } else {
            None
        };
        Ok(SchemaPreflight { application_id: app_id, user_version: user_ver, identity_version })
    }

    fn connect(path: &Path, flags: c_int) -> Result<Self> {
        let name = CString::new(path.as_os_str().as_bytes()).map_err(|_| "bad_spool")?;
        Self::connect_cstring(&name, flags, true)
    }

    fn connect_immutable_readonly(path: &Path) -> Result<Self> {
        let uri = sqlite_immutable_uri(path)?;
        Self::connect_cstring(&uri, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, false)
    }

    fn connect_cstring(name: &CString, flags: c_int, set_busy_timeout: bool) -> Result<Self> {
        let mut db = Db { raw: null_mut(), cache: RefCell::new(HashMap::new()) };
        // SAFETY: name is NUL-terminated, handle storage is live, default VFS.
        // Serialize open with fork() so Apple libsqlite3 GUARD_CLOSE + O_CLOEXEC
        // setup cannot race with a concurrent child fork/exec.
        check(crate::platform::with_fork_lock(|| unsafe {
            sqlite3_open_v2(name.as_ptr(), &mut db.raw, flags | SQLITE_OPEN_NOFOLLOW, null_mut())
        }))?;
        if set_busy_timeout {
            db.run_uncached("PRAGMA busy_timeout=2000", &[])?;
        }
        Ok(db)
    }

    pub fn checkpoint_truncate(&self) {
        let _ = self.run_uncached("PRAGMA wal_checkpoint(TRUNCATE)", &[]);
    }

    pub fn wal_checkpoint_truncate(&self) -> Result<(i64, i64, i64)> {
        let row = self.one_uncached("PRAGMA wal_checkpoint(TRUNCATE)", &[])?;
        Ok((row.parse_i64(0)?, row.parse_i64(1)?, row.parse_i64(2)?))
    }

    pub fn wal_checkpoint_passive(&self) -> Result<(i64, i64, i64)> {
        let row = self.one_uncached("PRAGMA wal_checkpoint(PASSIVE)", &[])?;
        Ok((row.parse_i64(0)?, row.parse_i64(1)?, row.parse_i64(2)?))
    }

    /// Reclaim up to `pages` free pages back to the OS when `auto_vacuum=INCREMENTAL`.
    /// Must be called outside an active transaction.
    pub fn incremental_vacuum(&self, pages: u32) -> Result<()> {
        let sql = format!("PRAGMA incremental_vacuum({pages})");
        self.run_uncached(&sql, &[])?;
        Ok(())
    }

    pub fn page_size(&self) -> Result<u32> {
        Ok(self.one_uncached("PRAGMA page_size", &[])?.parse_i64(0)? as u32)
    }

    pub fn auto_vacuum(&self) -> Result<AutoVacuum> {
        AutoVacuum::from_pragma_int(self.one_uncached("PRAGMA auto_vacuum", &[])?.parse_i64(0)?)
    }

    pub fn page_count(&self) -> Result<u64> {
        self.one_uncached("PRAGMA page_count", &[])?.parse_u64(0)
    }

    pub fn freelist_count(&self) -> Result<u64> {
        self.one_uncached("PRAGMA freelist_count", &[])?.parse_u64(0)
    }

    pub fn application_id(&self) -> Result<u32> {
        Ok(self.one_uncached("PRAGMA application_id", &[])?.parse_i64(0)? as u32)
    }

    pub fn user_version(&self) -> Result<u32> {
        Ok(self.one_uncached("PRAGMA user_version", &[])?.parse_i64(0)? as u32)
    }

    pub fn transaction<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        self.run("BEGIN IMMEDIATE", &[])?;
        let result = f().and_then(|value| {
            self.run("COMMIT", &[])?;
            Ok(value)
        });
        if result.is_err() {
            let _ = self.run("ROLLBACK", &[]);
        }
        result
    }

    pub fn one(&self, sql: &str, args: &[Param]) -> Result<Row> {
        let mut rows = self.run(sql, args)?;
        if rows.len() != 1 {
            return Err("integrity_lost");
        }
        Ok(rows.pop().unwrap())
    }

    pub fn one_cached(&self, sql: &'static str, args: &[Param]) -> Result<Row> {
        let mut rows = self.run_cached(sql, args)?;
        if rows.len() != 1 {
            return Err("integrity_lost");
        }
        Ok(rows.pop().unwrap())
    }

    pub fn run_cached(&self, sql: &'static str, args: &[Param]) -> Result<Vec<Row>> {
        self.execute_cached(sql, args, None)
    }

    pub fn run(&self, sql: &str, args: &[Param]) -> Result<Vec<Row>> {
        if invalidates_stmt_cache(sql) {
            self.clear_statement_cache();
        }
        if is_cacheable_sql(sql) {
            self.execute_cached(sql, args, None)
        } else {
            self.execute_uncached(sql, args, None)
        }
    }

    pub fn run_with_timeout(&self, sql: &str, args: &[Param], timeout: Duration) -> Result<Vec<Row>> {
        if is_cacheable_sql(sql) {
            self.execute_cached(sql, args, Some(timeout))
        } else {
            self.execute_uncached(sql, args, Some(timeout))
        }
    }

    fn one_uncached(&self, sql: &str, args: &[Param]) -> Result<Row> {
        let mut rows = self.execute_uncached(sql, args, None)?;
        if rows.len() != 1 {
            return Err("integrity_lost");
        }
        Ok(rows.pop().unwrap())
    }

    fn run_uncached(&self, sql: &str, args: &[Param]) -> Result<Vec<Row>> {
        self.execute_uncached(sql, args, None)
    }

    fn prepare_persistent(&self, sql: &str) -> Result<Statement> {
        let query = CString::new(sql).map_err(|_| "journal_error")?;
        let mut stmt = Statement(null_mut());
        // SAFETY: connection is live and query is NUL-terminated.
        unsafe {
            check(sqlite3_prepare_v3(
                self.raw,
                query.as_ptr(),
                -1,
                SQLITE_PREPARE_PERSISTENT,
                &mut stmt.0,
                null_mut(),
            ))?;
        }
        if stmt.0.is_null() {
            return Err("journal_error");
        }
        Ok(stmt)
    }

    fn execute_cached(&self, sql: &str, args: &[Param], timeout: Option<Duration>) -> Result<Vec<Row>> {
        let mut cache = self.cache.borrow_mut();
        if let Some(stmt) = cache.get(sql) {
            let ptr = stmt.0;
            return Self::step_statement(self.raw, ptr, args, timeout);
        }
        if cache.len() >= MAX_CACHED_STATEMENTS {
            drop(cache);
            return self.execute_uncached(sql, args, timeout);
        }
        let stmt = self.prepare_persistent(sql)?;
        let ptr = stmt.0;
        cache.insert(sql.to_owned(), stmt);
        Self::step_statement(self.raw, ptr, args, timeout)
    }

    fn execute_uncached(&self, sql: &str, args: &[Param], timeout: Option<Duration>) -> Result<Vec<Row>> {
        let query = CString::new(sql).map_err(|_| "journal_error")?;
        let mut stmt = Statement(null_mut());
        // SAFETY: connection is live and query is NUL-terminated.
        unsafe {
            check(sqlite3_prepare_v2(self.raw, query.as_ptr(), -1, &mut stmt.0, null_mut()))?;
        }
        if stmt.0.is_null() {
            return Err("journal_error");
        }
        Self::step_statement(self.raw, stmt.0, args, timeout)
    }

    fn step_statement(
        raw: Ptr,
        s: Ptr,
        args: &[Param],
        timeout: Option<Duration>,
    ) -> Result<Vec<Row>> {
        let _reset = ResetGuard(s);
        let mut rows = Vec::new();
        // SAFETY: the connection remains open throughout. SQLITE_STATIC borrows
        // args until ResetGuard resets and clears bindings before return.
        // Copy every column before stepping again.
        unsafe {
            if sqlite3_bind_parameter_count(s) as usize != args.len() {
                return Err("journal_error");
            }
            for (i, arg) in args.iter().enumerate() {
                let pos = (i + 1) as c_int;
                let len = |n: usize| c_int::try_from(n).map_err(|_| "storage_pressure");
                check(match arg {
                    Param::Null => sqlite3_bind_null(s, pos),
                    Param::Int(v) => sqlite3_bind_int64(s, pos, *v),
                    Param::Text(v) => sqlite3_bind_text(s, pos, v.as_ptr().cast(), len(v.len())?, None),
                    Param::Blob(v) => sqlite3_bind_blob(s, pos, v.as_ptr().cast(), len(v.len())?, None),
                })?;
            }
            // Declare deadline state BEFORE ProgressGuard so ProgressGuard drops first.
            let mut deadline_state = timeout.map(|dur| ProgressDeadline { deadline: Instant::now() + dur });
            let _progress_guard = if let Some(state) = deadline_state.as_mut() {
                sqlite3_progress_handler(
                    raw,
                    1000,
                    Some(progress_timeout_cb),
                    (state as *mut ProgressDeadline).cast(),
                );
                Some(ProgressGuard(raw))
            } else {
                None
            };
            loop {
                match sqlite3_step(s) {
                    SQLITE_ROW => {
                        let columns = sqlite3_column_count(s);
                        let mut row = Vec::with_capacity(columns as usize);
                        for col in 0..columns {
                            if sqlite3_column_type(s, col) == SQLITE_NULL {
                                return Err("integrity_lost");
                            }
                            let p = sqlite3_column_blob(s, col);
                            let n = sqlite3_column_bytes(s, col);
                            if n == 0 {
                                row.push(Vec::new());
                            } else if p.is_null() || n < 0 {
                                return Err("integrity_lost");
                            } else {
                                row.push(std::slice::from_raw_parts(p.cast::<u8>(), n as usize).to_vec());
                            }
                        }
                        rows.push(Row(row));
                    }
                    SQLITE_DONE => return Ok(rows),
                    status => return Err(check(status).err().unwrap_or("journal_error")),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Scratch;

    #[test]
    fn single_blob_transfers_ownership_without_a_second_copy() {
        let data = vec![0, 255, 0, 128];
        let ptr = data.as_ptr();
        let bytes = Row(vec![data]).into_blob().unwrap();
        assert_eq!(bytes.as_ptr(), ptr);
        assert_eq!(bytes, [0, 255, 0, 128]);
        assert_eq!(Row(vec![]).into_blob(), Err("integrity_lost"));
        assert_eq!(Row(vec![bytes, vec![1]]).into_blob(), Err("integrity_lost"));
    }

    #[test]
    fn options_reject_16k_page_size_and_zero_autocheckpoint() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let path = dir.path().join("bad.sqlite3");
        let bad_page = DbOptions { page_size_new: 16384, ..DbOptions::default() };
        assert_eq!(Db::open_with_options(&path, bad_page).err(), Some("bad_config"));
        let bad_ckpt = DbOptions { wal_autocheckpoint_pages: 0, ..DbOptions::default() };
        assert_eq!(Db::open_with_options(&path, bad_ckpt).err(), Some("bad_config"));
        assert!(!path.exists());
    }

    #[test]
    fn new_db_uses_8k_incremental_and_caches_persistent_statements() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let path = dir.path().canonicalize().unwrap().join("v3.sqlite3");
        let db = Db::open_with_options(&path, DbOptions::default()).unwrap();
        assert_eq!(db.page_size().unwrap(), 8192);
        assert_eq!(db.auto_vacuum().unwrap(), AutoVacuum::Incremental);
        assert!(!Db::libversion().is_empty());

        db.run("CREATE TABLE kv(k TEXT PRIMARY KEY, v BLOB NOT NULL)", &[]).unwrap();
        db.run("INSERT INTO kv(k,v) VALUES(?,?)", &[Param::Text("a"), Param::Blob(b"hello")]).unwrap();
        assert_eq!(db.changes(), 1);
        db.run("INSERT OR IGNORE INTO kv(k,v) VALUES(?,?)", &[Param::Text("a"), Param::Blob(b"dup")]).unwrap();
        assert_eq!(db.changes(), 0);
        let row = db.one_cached("SELECT v FROM kv WHERE k=?", &[Param::Text("a")]).unwrap();
        assert_eq!(row.bytes(0), b"hello");
        assert!(db.cached_statement_count() >= 3);
    }

    #[test]
    fn readonly_preflight_rejects_future_version_without_mutating_bytes() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("future.sqlite3");
        {
            let db = Db::open_with_options(&path, DbOptions::default()).unwrap();
            db.run("PRAGMA application_id=1213353290", &[]).unwrap();
            db.run("PRAGMA user_version=99", &[]).unwrap();
            db.run("CREATE TABLE t(x INTEGER)", &[]).unwrap();
            db.checkpoint_truncate();
        }
        let wal = root.join("future.sqlite3-wal");
        let shm = root.join("future.sqlite3-shm");
        let _ = std::fs::remove_file(&wal);
        let _ = std::fs::remove_file(&shm);
        let before = std::fs::read(&path).unwrap();

        let err = Db::preflight_schema_readonly(&path, 0x4852_4D4A, 3).unwrap_err();
        assert_eq!(err, "unsupported_journal");
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!wal.exists(), "preflight must not create -wal");
        assert!(!shm.exists(), "preflight must not create -shm");
    }
}

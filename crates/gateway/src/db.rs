//! Synchronous adapter for system `libsqlite3` supporting NULL, INTEGER, TEXT, BLOB,
//! WAL mode, `BEGIN IMMEDIATE` transactions, and constraint error classification.
use std::ffi::{CString, c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;

type Ptr = *mut c_void;
type Destroy = Option<unsafe extern "C" fn(Ptr)>;

const SQLITE_OK: c_int = 0;
const SQLITE_BUSY: c_int = 5;
const SQLITE_LOCKED: c_int = 6;
const SQLITE_CORRUPT: c_int = 11;
const SQLITE_FULL: c_int = 13;
const SQLITE_CONSTRAINT: c_int = 19;
const SQLITE_NOTADB: c_int = 26;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;

const SQLITE_INTEGER: c_int = 1;
const SQLITE_TEXT: c_int = 3;
const SQLITE_BLOB: c_int = 4;
const SQLITE_NULL: c_int = 5;

#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open_v2(
        path: *const c_char,
        db: *mut Ptr,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close_v2(db: Ptr) -> c_int;
    fn sqlite3_prepare_v2(
        db: Ptr,
        sql: *const c_char,
        n: c_int,
        stmt: *mut Ptr,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_bind_parameter_count(stmt: Ptr) -> c_int;
    fn sqlite3_bind_null(stmt: Ptr, pos: c_int) -> c_int;
    fn sqlite3_bind_int64(stmt: Ptr, pos: c_int, val: i64) -> c_int;
    fn sqlite3_bind_text(
        stmt: Ptr,
        pos: c_int,
        data: *const c_char,
        len: c_int,
        drop: Destroy,
    ) -> c_int;
    fn sqlite3_bind_blob(
        stmt: Ptr,
        pos: c_int,
        data: *const c_void,
        len: c_int,
        drop: Destroy,
    ) -> c_int;
    fn sqlite3_step(stmt: Ptr) -> c_int;
    fn sqlite3_column_count(stmt: Ptr) -> c_int;
    fn sqlite3_column_type(stmt: Ptr, col: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: Ptr, col: c_int) -> i64;
    fn sqlite3_column_blob(stmt: Ptr, col: c_int) -> *const c_void;
    fn sqlite3_column_bytes(stmt: Ptr, col: c_int) -> c_int;
    fn sqlite3_finalize(stmt: Ptr) -> c_int;
    fn sqlite3_errcode(db: Ptr) -> c_int;
    fn sqlite3_errmsg(db: Ptr) -> *const c_char;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DbError {
    Busy,
    Constraint,
    Corrupt,
    Full,
    InvalidPath,
    WalUnavailable,
    Other(String),
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => f.write_str("busy"),
            Self::Constraint => f.write_str("constraint"),
            Self::Corrupt => f.write_str("integrity_lost"),
            Self::Full => f.write_str("storage_pressure"),
            Self::InvalidPath => f.write_str("bad_spool"),
            Self::WalUnavailable => f.write_str("wal_unavailable"),
            Self::Other(msg) => write!(f, "journal_error: {msg}"),
        }
    }
}

pub type DbResult<T> = std::result::Result<T, DbError>;

pub struct Db(Ptr);

// SAFETY: `Db` is wrapped in a `Mutex` by `RouteStore` and only accessed by one thread at a time.
unsafe impl Send for Db {}

struct Statement(Ptr);

impl Drop for Db {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: exclusive ownership of sqlite3 handle.
            unsafe {
                sqlite3_close_v2(self.0);
            }
        }
    }
}

impl Drop for Statement {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: exclusive ownership of prepared statement.
            unsafe {
                sqlite3_finalize(self.0);
            }
        }
    }
}

#[derive(Clone, Debug)]
pub enum Param<'a> {
    Null,
    Int(i64),
    Text(&'a str),
    Blob(&'a [u8]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cell {
    Null,
    Int(i64),
    Text(String),
    Blob(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct Row(Vec<Cell>);

impl Row {
    pub fn text(&self, col: usize) -> DbResult<&str> {
        match self.0.get(col) {
            Some(Cell::Text(s)) => Ok(s.as_str()),
            _ => Err(DbError::Corrupt),
        }
    }

    pub fn opt_text(&self, col: usize) -> DbResult<Option<&str>> {
        match self.0.get(col) {
            Some(Cell::Null) => Ok(None),
            Some(Cell::Text(s)) => Ok(Some(s.as_str())),
            _ => Err(DbError::Corrupt),
        }
    }

    pub fn blob(&self, col: usize) -> DbResult<&[u8]> {
        match self.0.get(col) {
            Some(Cell::Blob(b)) => Ok(b.as_slice()),
            Some(Cell::Text(s)) => Ok(s.as_bytes()),
            _ => Err(DbError::Corrupt),
        }
    }

    pub fn int(&self, col: usize) -> DbResult<i64> {
        match self.0.get(col) {
            Some(Cell::Int(v)) => Ok(*v),
            _ => Err(DbError::Corrupt),
        }
    }
}

fn map_status_ctx(db: Ptr, status: c_int, ctx: &str) -> DbResult<()> {
    match status & 0xff {
        SQLITE_OK => Ok(()),
        SQLITE_BUSY | SQLITE_LOCKED => Err(DbError::Busy),
        SQLITE_CONSTRAINT => Err(DbError::Constraint),
        SQLITE_CORRUPT | SQLITE_NOTADB => Err(DbError::Corrupt),
        SQLITE_FULL => Err(DbError::Full),
        _ => {
            let detail = if !db.is_null() {
                // SAFETY: sqlite3_errmsg returns a valid NUL-terminated string owned by db.
                unsafe {
                    let p = sqlite3_errmsg(db);
                    if p.is_null() {
                        format!("{ctx}: rc={status}")
                    } else {
                        let s = std::ffi::CStr::from_ptr(p).to_string_lossy();
                        format!("{ctx}: rc={status} ({s})")
                    }
                }
            } else {
                format!("{ctx}: rc={status}")
            };
            Err(DbError::Other(detail))
        }
    }
}

impl Db {
    /// Open an existing SQLite database strictly read-only (`SQLITE_OPEN_READONLY | NOFOLLOW`)
    /// without executing WAL mode or any write PRAGMA, guaranteeing zero on-disk mutation
    /// (no WAL/SHM creation) when pre-checking `application_id` and `user_version`.
    /// When no non-empty `-wal` sidecar exists, opens with `SQLITE_OPEN_URI` + `?immutable=1`
    /// so even a cleanly closed WAL-mode database is inspected without creating `-shm`.
    pub fn open_readonly(path: &Path) -> DbResult<Self> {
        let resolved = if let (Some(parent), Some(file)) = (path.parent(), path.file_name()) {
            let canon_parent =
                std::fs::canonicalize(parent).map_err(|_| DbError::InvalidPath)?;
            canon_parent.join(file)
        } else {
            path.to_path_buf()
        };
        let mut wal_os = resolved.as_os_str().to_os_string();
        wal_os.push("-wal");
        let has_nonempty_wal = std::fs::symlink_metadata(&wal_os)
            .map(|m| m.is_file() && m.len() > 0)
            .unwrap_or(false);

        const READONLY: c_int = 1;
        const URI: c_int = 0x0000_0040;
        const NOFOLLOW: c_int = 0x0100_0000;
        let (name, flags) = if has_nonempty_wal {
            let cstr = CString::new(resolved.as_os_str().as_bytes())
                .map_err(|_| DbError::InvalidPath)?;
            (cstr, READONLY | NOFOLLOW)
        } else {
            let mut uri = Vec::with_capacity(resolved.as_os_str().len() + 24);
            uri.extend_from_slice(b"file:");
            for &b in resolved.as_os_str().as_bytes() {
                if matches!(b, b'%' | b'?' | b'#') || !b.is_ascii() || b.is_ascii_control() {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    uri.push(b'%');
                    uri.push(HEX[(b >> 4) as usize]);
                    uri.push(HEX[(b & 0xf) as usize]);
                } else {
                    uri.push(b);
                }
            }
            uri.extend_from_slice(b"?immutable=1");
            let cstr = CString::new(uri).map_err(|_| DbError::InvalidPath)?;
            (cstr, READONLY | URI | NOFOLLOW)
        };
        let mut db = Db(null_mut());
        // SAFETY: valid CString path/URI and out-pointer.
        let rc = unsafe { sqlite3_open_v2(name.as_ptr(), &mut db.0, flags, null_mut()) };
        map_status_ctx(db.0, rc, "open_readonly")?;
        db.run("PRAGMA busy_timeout=5000", &[])?;
        db.run("PRAGMA query_only=ON", &[])?;
        Ok(db)
    }

    pub fn open(path: &Path) -> DbResult<Self> {
        let resolved = if let (Some(parent), Some(file)) = (path.parent(), path.file_name()) {
            let canon_parent =
                std::fs::canonicalize(parent).map_err(|_| DbError::InvalidPath)?;
            canon_parent.join(file)
        } else {
            path.to_path_buf()
        };
        let name =
            CString::new(resolved.as_os_str().as_bytes()).map_err(|_| DbError::InvalidPath)?;
        let mut db = Db(null_mut());
        const READWRITE: c_int = 2;
        const CREATE: c_int = 4;
        const NOFOLLOW: c_int = 0x0100_0000;
        // SAFETY: valid CString path and out-pointer.
        let rc = unsafe {
            sqlite3_open_v2(name.as_ptr(), &mut db.0, READWRITE | CREATE | NOFOLLOW, null_mut())
        };
        map_status_ctx(db.0, rc, "open")?;
        db.run("PRAGMA busy_timeout=5000", &[])?;
        let mode = db.one("PRAGMA journal_mode=WAL", &[])?;
        if mode.text(0)? != "wal" {
            return Err(DbError::WalUnavailable);
        }
        db.run("PRAGMA synchronous=FULL", &[])?;
        db.run("PRAGMA foreign_keys=ON", &[])?;
        Ok(db)
    }

    pub fn exec_batch(&self, sql: &str) -> DbResult<()> {
        for stmt in sql.split(';') {
            let trimmed = stmt.trim();
            if !trimmed.is_empty() {
                self.run(trimmed, &[])?;
            }
        }
        Ok(())
    }

    pub fn transaction_immediate<T>(&self, f: impl FnOnce(&Self) -> DbResult<T>) -> DbResult<T> {
        self.run("BEGIN IMMEDIATE", &[])?;
        match f(self) {
            Ok(val) => {
                if let Err(e) = self.run("COMMIT", &[]) {
                    let _ = self.run("ROLLBACK", &[]);
                    return Err(e);
                }
                Ok(val)
            }
            Err(e) => {
                let _ = self.run("ROLLBACK", &[]);
                Err(e)
            }
        }
    }

    pub fn one(&self, sql: &str, args: &[Param<'_>]) -> DbResult<Row> {
        let mut rows = self.run(sql, args)?;
        if rows.len() != 1 {
            return Err(DbError::Corrupt);
        }
        Ok(rows.pop().unwrap())
    }

    pub fn opt_one(&self, sql: &str, args: &[Param<'_>]) -> DbResult<Option<Row>> {
        let mut rows = self.run(sql, args)?;
        if rows.len() > 1 {
            return Err(DbError::Corrupt);
        }
        Ok(rows.pop())
    }

    pub fn run(&self, sql: &str, args: &[Param<'_>]) -> DbResult<Vec<Row>> {
        let query = CString::new(sql).map_err(|_| DbError::Other("nul in sql".into()))?;
        let mut stmt = Statement(null_mut());
        let mut rows = Vec::new();
        // SAFETY: connection is open; SQLITE_STATIC (None) borrows args only until finalize.
        unsafe {
            map_status_ctx(
                self.0,
                sqlite3_prepare_v2(self.0, query.as_ptr(), -1, &mut stmt.0, null_mut()),
                "prepare",
            )?;
            let s = stmt.0;
            if s.is_null() || sqlite3_bind_parameter_count(s) as usize != args.len() {
                return Err(DbError::Other("param count mismatch".into()));
            }
            for (i, arg) in args.iter().enumerate() {
                let pos = (i + 1) as c_int;
                let len = |n: usize| c_int::try_from(n).map_err(|_| DbError::Full);
                let rc = match arg {
                    Param::Null => sqlite3_bind_null(s, pos),
                    Param::Int(v) => sqlite3_bind_int64(s, pos, *v),
                    Param::Text(v) => {
                        sqlite3_bind_text(s, pos, v.as_ptr().cast(), len(v.len())?, None)
                    }
                    Param::Blob(v) => {
                        sqlite3_bind_blob(s, pos, v.as_ptr().cast(), len(v.len())?, None)
                    }
                };
                map_status_ctx(self.0, rc, "bind")?;
            }
            loop {
                match sqlite3_step(s) {
                    SQLITE_ROW => {
                        let cols = sqlite3_column_count(s);
                        let mut cells = Vec::with_capacity(cols as usize);
                        for col in 0..cols {
                            let ctype = sqlite3_column_type(s, col);
                            let cell = match ctype {
                                SQLITE_NULL => Cell::Null,
                                SQLITE_INTEGER => Cell::Int(sqlite3_column_int64(s, col)),
                                SQLITE_TEXT => {
                                    let ptr = sqlite3_column_blob(s, col);
                                    let n = sqlite3_column_bytes(s, col);
                                    if n == 0 || ptr.is_null() {
                                        Cell::Text(String::new())
                                    } else {
                                        let slice =
                                            std::slice::from_raw_parts(ptr.cast::<u8>(), n as usize);
                                        let text = std::str::from_utf8(slice)
                                            .map_err(|_| DbError::Corrupt)?;
                                        Cell::Text(text.to_string())
                                    }
                                }
                                SQLITE_BLOB => {
                                    let ptr = sqlite3_column_blob(s, col);
                                    let n = sqlite3_column_bytes(s, col);
                                    if n == 0 || ptr.is_null() {
                                        Cell::Blob(Vec::new())
                                    } else {
                                        let slice =
                                            std::slice::from_raw_parts(ptr.cast::<u8>(), n as usize);
                                        Cell::Blob(slice.to_vec())
                                    }
                                }
                                _ => return Err(DbError::Corrupt),
                            };
                            cells.push(cell);
                        }
                        rows.push(Row(cells));
                    }
                    SQLITE_DONE => return Ok(rows),
                    status => {
                        let code = sqlite3_errcode(self.0);
                        return Err(map_status_ctx(
                            self.0,
                            if code != 0 { code } else { status },
                            "step",
                        )
                        .err()
                        .unwrap_or_else(|| DbError::Other(format!("step rc={status}"))));
                    }
                }
            }
        }
    }
}

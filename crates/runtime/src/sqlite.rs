//! Small synchronous adapter for system SQLite. No statement or borrowed row
//! escapes a call. The supervisor owns one connection on one thread.
use crate::Result;
use std::ffi::{CString, c_char, c_int, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr::null_mut;

type Ptr = *mut c_void;
type Destroy = Option<unsafe extern "C" fn(Ptr)>;

#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open_v2(path: *const c_char, db: *mut Ptr, flags: c_int, vfs: *const c_char) -> c_int;
    fn sqlite3_close_v2(db: Ptr) -> c_int;
    fn sqlite3_prepare_v2(db: Ptr, sql: *const c_char, n: c_int, stmt: *mut Ptr, tail: *mut *const c_char) -> c_int;
    fn sqlite3_bind_parameter_count(stmt: Ptr) -> c_int;
    fn sqlite3_bind_text(stmt: Ptr, pos: c_int, data: *const c_char, len: c_int, drop: Destroy) -> c_int;
    fn sqlite3_bind_blob(stmt: Ptr, pos: c_int, data: *const c_void, len: c_int, drop: Destroy) -> c_int;
    fn sqlite3_step(stmt: Ptr) -> c_int;
    fn sqlite3_column_count(stmt: Ptr) -> c_int;
    fn sqlite3_column_blob(stmt: Ptr, col: c_int) -> *const c_void;
    fn sqlite3_column_bytes(stmt: Ptr, col: c_int) -> c_int;
    fn sqlite3_finalize(stmt: Ptr) -> c_int;
}

pub struct Db(Ptr);
struct Statement(Ptr);

impl Drop for Db {
    fn drop(&mut self) {
        // SAFETY: self exclusively owns the connection, including on failed open.
        // Serialize close with fork() so Apple libsqlite3 GUARD_CLOSE teardown
        // cannot race with a concurrent child fork/exec.
        crate::platform::with_fork_lock(|| unsafe {
            sqlite3_close_v2(self.0);
        });
    }
}

impl Drop for Statement {
    fn drop(&mut self) {
        // SAFETY: this private handle has a single owner and is never re-used.
        unsafe { sqlite3_finalize(self.0); }
    }
}

pub enum Param<'a> {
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
}

fn check(status: c_int) -> Result<()> {
    match status {
        0 => Ok(()),
        5 | 6 => Err("busy"),
        11 | 26 => Err("integrity_lost"),
        13 => Err("storage_pressure"),
        _ => Err("journal_error"),
    }
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Self::connect(path, 2 | 4)?; // READWRITE | CREATE
        if db.one("PRAGMA journal_mode=WAL", &[])?.text(0)? != "wal" {
            return Err("wal_unavailable");
        }
        db.run("PRAGMA synchronous=FULL", &[])?;
        db.run("PRAGMA foreign_keys=ON", &[])?;
        Ok(db)
    }

    pub fn read_only(path: &Path) -> Result<Self> {
        Self::connect(path, 1) // READONLY, never create or migrate an existing journal
    }

    fn connect(path: &Path, flags: c_int) -> Result<Self> {
        let name = CString::new(path.as_os_str().as_bytes()).map_err(|_| "bad_spool")?;
        let mut db = Db(null_mut());
        const NOFOLLOW: c_int = 0x01000000;
        // SAFETY: name is NUL-terminated, handle storage is live, default VFS.
        // Serialize open with fork() so Apple libsqlite3 GUARD_CLOSE + O_CLOEXEC
        // setup cannot race with a concurrent child fork/exec.
        check(crate::platform::with_fork_lock(|| unsafe {
            sqlite3_open_v2(name.as_ptr(), &mut db.0, flags | NOFOLLOW, null_mut())
        }))?;
        db.run("PRAGMA busy_timeout=2000", &[])?;
        Ok(db)
    }

    pub fn checkpoint_truncate(&self) {
        let _ = self.run("PRAGMA wal_checkpoint(TRUNCATE)", &[]);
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

    pub fn run(&self, sql: &str, args: &[Param]) -> Result<Vec<Row>> {
        let query = CString::new(sql).map_err(|_| "journal_error")?;
        let mut stmt = Statement(null_mut());
        let mut rows = Vec::new();
        // SAFETY: the connection remains open throughout. SQLITE_STATIC borrows
        // args until stmt is finalized here, before the caller can drop them.
        // Copy every column before stepping again. SQL is always a single
        // statement supplied by the worker, with data bound separately.
        unsafe {
            check(sqlite3_prepare_v2(self.0, query.as_ptr(), -1, &mut stmt.0, null_mut()))?;
            let s = stmt.0;
            if s.is_null() || sqlite3_bind_parameter_count(s) as usize != args.len() {
                return Err("journal_error");
            }
            for (i, arg) in args.iter().enumerate() {
                let pos = (i + 1) as c_int;
                let len = |n: usize| c_int::try_from(n).map_err(|_| "storage_pressure");
                check(match arg {
                    Param::Text(v) => sqlite3_bind_text(s, pos, v.as_ptr().cast(), len(v.len())?, None),
                    Param::Blob(v) => sqlite3_bind_blob(s, pos, v.as_ptr().cast(), len(v.len())?, None),
                })?;
            }
            loop {
                match sqlite3_step(s) {
                    100 => {
                        let columns = sqlite3_column_count(s);
                        let mut row = Vec::with_capacity(columns as usize);
                        for col in 0..columns {
                            let p = sqlite3_column_blob(s, col);
                            let n = sqlite3_column_bytes(s, col);
                            if p.is_null() || n <= 0 {
                                return Err("integrity_lost");
                            }
                            row.push(std::slice::from_raw_parts(p.cast::<u8>(), n as usize).to_vec());
                        }
                        rows.push(Row(row));
                    }
                    101 => return Ok(rows),
                    status => return Err(check(status).err().unwrap_or("journal_error")),
                }
            }
        }
    }
}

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

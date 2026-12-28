//! Bounded `PRAGMA query_only=ON` SQLite reader pool for concurrent lookups.
//!
//! All connections are opened and closed exclusively through `crate::sqlite::Db`,
//! preserving Apple `libsqlite3` `GUARD_CLOSE` serialization under `with_fork_lock`.
//! Callers can only execute strictly autocommit single-statement reads — never
//! multi-statement transactions — preventing reader-pinned WAL checkpoint starvation.
use crate::Result;
use crate::sqlite::{Db, Param, Row};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

pub const DEFAULT_READ_POOL_SIZE: usize = 4;
pub const DEFAULT_READ_CACHE_KIB: u32 = 8192; // -8192 KiB = 8 MiB per reader (mmap_size=0)
pub const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(60);
pub const DEFAULT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadPoolConfig {
    pub size: usize,
    pub cache_size_kib: u32,
    pub statement_timeout: Duration,
    pub idle_ttl: Duration,
    pub acquire_timeout: Duration,
}

impl Default for ReadPoolConfig {
    fn default() -> Self {
        Self {
            size: DEFAULT_READ_POOL_SIZE,
            cache_size_kib: DEFAULT_READ_CACHE_KIB,
            statement_timeout: DEFAULT_STATEMENT_TIMEOUT,
            idle_ttl: DEFAULT_IDLE_TTL,
            acquire_timeout: DEFAULT_ACQUIRE_TIMEOUT,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadPoolStats {
    pub idle: usize,
    pub in_use: usize,
    pub recycled: u64,
    pub timeouts: u64,
}

struct PooledConn {
    db: Db,
    last_used: Instant,
}

struct PoolState {
    idle: Vec<PooledConn>,
    in_use: usize,
    recycled: u64,
    timeouts: u64,
}

pub struct ReadPool {
    path: PathBuf,
    config: ReadPoolConfig,
    state: Mutex<PoolState>,
    available_cv: Condvar,
}

fn is_single_autocommit_read(sql: &str) -> bool {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Reject explicit transaction control or pragmas on the read pool.
    let first = trimmed
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    if !(first.eq_ignore_ascii_case("SELECT") || first.eq_ignore_ascii_case("WITH")) {
        return false;
    }
    // Reject stacked statements (any semicolon before trailing whitespace).
    let no_trailing = trimmed.trim_end_matches(';').trim_end();
    !no_trailing.contains(';')
}

impl ReadPool {
    pub fn open(path: &Path, mut config: ReadPoolConfig) -> Result<Self> {
        if !Db::is_threadsafe() {
            return Err("journal_error");
        }
        if config.size == 0 || config.size > 8 || config.cache_size_kib == 0 {
            return Err("bad_config");
        }
        // Cap per-reader cache to avoid unbounded Linux RSS (plan §2.1: 4R × 8 MiB, mmap=0).
        if config.cache_size_kib > 16384 {
            config.cache_size_kib = 16384;
        }
        let path = path.to_path_buf();
        let mut idle = Vec::with_capacity(config.size);
        for _ in 0..config.size {
            let db = Db::open_read_pool_conn(&path, config.cache_size_kib)?;
            idle.push(PooledConn { db, last_used: Instant::now() });
        }
        Ok(Self {
            path,
            config,
            state: Mutex::new(PoolState { idle, in_use: 0, recycled: 0, timeouts: 0 }),
            available_cv: Condvar::new(),
        })
    }

    pub fn open_default(path: &Path) -> Result<Self> {
        Self::open(path, ReadPoolConfig::default())
    }

    pub fn config(&self) -> ReadPoolConfig {
        self.config
    }

    pub fn stats(&self) -> ReadPoolStats {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        ReadPoolStats {
            idle: state.idle.len(),
            in_use: state.in_use,
            recycled: state.recycled,
            timeouts: state.timeouts,
        }
    }

    /// Drop idle connections that have exceeded `idle_ttl` (closing each via `Db::drop`
    /// under `with_fork_lock` outside the pool mutex).
    pub fn recycle_idle(&self) -> usize {
        let now = Instant::now();
        let expired: Vec<PooledConn> = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut keep = Vec::with_capacity(state.idle.len());
            let mut drop_list = Vec::new();
            for conn in state.idle.drain(..) {
                if now.duration_since(conn.last_used) >= self.config.idle_ttl {
                    drop_list.push(conn);
                } else {
                    keep.push(conn);
                }
            }
            state.idle = keep;
            state.recycled += drop_list.len() as u64;
            drop_list
        };
        let count = expired.len();
        drop(expired);
        count
    }

    /// Execute one strictly autocommit read statement under `statement_timeout`.
    pub fn query(&self, sql: &str, args: &[Param]) -> Result<Vec<Row>> {
        if !is_single_autocommit_read(sql) {
            return Err("bad_request");
        }
        let conn = self.checkout()?;
        let outcome = conn.db.run_with_timeout(sql, args, self.config.statement_timeout);
        let timed_out = matches!(outcome, Err("timeout"));
        let drop_conn = matches!(outcome, Err("timeout" | "integrity_lost" | "journal_error"));
        self.checkin(conn, drop_conn, timed_out);
        outcome
    }

    /// Execute one strictly autocommit read statement expected to return exactly one row.
    pub fn query_one(&self, sql: &str, args: &[Param]) -> Result<Row> {
        let mut rows = self.query(sql, args)?;
        if rows.len() != 1 {
            return Err("integrity_lost");
        }
        Ok(rows.pop().unwrap())
    }

    /// Fast point lookup of a job snapshot JSON string by key.
    pub fn lookup_snapshot(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let mut rows = self.query("SELECT snapshot FROM jobs WHERE key=?", &[Param::Text(key)])?;
        Ok(rows.pop().map(|r| r.bytes(0).to_vec()))
    }

    fn checkout(&self) -> Result<PooledConn> {
        let deadline = Instant::now() + self.config.acquire_timeout;
        let maybe_conn = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(conn) = state.idle.pop() {
                    state.in_use += 1;
                    break Some(conn);
                }
                if state.in_use < self.config.size {
                    state.in_use += 1;
                    break None;
                }
                let now = Instant::now();
                if now >= deadline {
                    return Err("busy");
                }
                let wait = deadline.saturating_duration_since(now);
                let (next, res) =
                    self.available_cv.wait_timeout(state, wait).unwrap_or_else(|e| e.into_inner());
                state = next;
                if res.timed_out() && state.idle.is_empty() && state.in_use >= self.config.size {
                    return Err("busy");
                }
            }
        };

        // Never hold `self.state` while opening/closing `Db` (avoids lock inversion with `with_fork_lock`).
        match maybe_conn {
            Some(conn) if conn.last_used.elapsed() < self.config.idle_ttl => Ok(conn),
            Some(stale) => {
                drop(stale);
                match Db::open_read_pool_conn(&self.path, self.config.cache_size_kib) {
                    Ok(db) => {
                        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        state.recycled += 1;
                        Ok(PooledConn { db, last_used: Instant::now() })
                    }
                    Err(e) => {
                        self.release_slot(false);
                        Err(e)
                    }
                }
            }
            None => match Db::open_read_pool_conn(&self.path, self.config.cache_size_kib) {
                Ok(db) => Ok(PooledConn { db, last_used: Instant::now() }),
                Err(e) => {
                    self.release_slot(false);
                    Err(e)
                }
            },
        }
    }

    fn checkin(&self, mut conn: PooledConn, discard: bool, timed_out: bool) {
        if discard {
            // Drop `Db` OUTSIDE the pool mutex (runs Db::drop under with_fork_lock).
            drop(conn);
            self.release_slot(timed_out);
            return;
        }
        conn.last_used = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.in_use = state.in_use.saturating_sub(1);
        state.idle.push(conn);
        self.available_cv.notify_one();
    }

    fn release_slot(&self, timed_out: bool) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.in_use = state.in_use.saturating_sub(1);
        state.recycled += 1;
        if timed_out {
            state.timeouts += 1;
        }
        self.available_cv.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Scratch;

    #[test]
    fn read_pool_enforces_query_only_autocommit_timeout_and_idle_recycle() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let path = dir.path().canonicalize().unwrap().join("pool.sqlite3");
        let writer = Db::open(&path).unwrap();
        writer.run("CREATE TABLE jobs(key TEXT PRIMARY KEY, snapshot TEXT NOT NULL)", &[]).unwrap();
        writer.run("INSERT INTO jobs VALUES('k1','{\"state\":\"queued\"}')", &[]).unwrap();

        let pool = ReadPool::open(
            &path,
            ReadPoolConfig {
                size: 4,
                cache_size_kib: 8192,
                statement_timeout: Duration::from_millis(25),
                idle_ttl: Duration::from_millis(40),
                acquire_timeout: Duration::from_secs(1),
            },
        )
        .unwrap();

        assert_eq!(pool.lookup_snapshot("k1").unwrap().as_deref(), Some(&b"{\"state\":\"queued\"}"[..]));
        // Reject transaction control and writes.
        assert_eq!(pool.query("BEGIN DEFERRED", &[]).err(), Some("bad_request"));
        assert_eq!(pool.query("DELETE FROM jobs", &[]).err(), Some("bad_request"));
        assert_eq!(pool.query("SELECT 1; SELECT 2", &[]).err(), Some("bad_request"));

        // Statement timeout interrupts a runaway recursive CTE cleanly.
        let slow = "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < 50000000) SELECT sum(n) FROM c";
        assert_eq!(pool.query(slow, &[]).err(), Some("timeout"));
        assert!(pool.stats().timeouts >= 1);

        // Pool remains healthy after timeout and recycles idle connections after idle_ttl.
        assert_eq!(pool.lookup_snapshot("k1").unwrap().as_deref(), Some(&b"{\"state\":\"queued\"}"[..]));
        std::thread::sleep(Duration::from_millis(55));
        let reaped = pool.recycle_idle();
        assert!(reaped >= 1);
        assert_eq!(pool.lookup_snapshot("k1").unwrap().as_deref(), Some(&b"{\"state\":\"queued\"}"[..]));
    }
}

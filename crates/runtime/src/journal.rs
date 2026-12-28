//! Single writer. Small uploads and outputs live inside SQLite while CAS-enabled
//! profiles spill payloads `>= CAS_THRESHOLD` (128 KiB) into immutable `0o400`
//! content-addressed files synchronized before SQLite metadata commit.
//!
//! Authority rotation procedure: drain all queued and running work on the old
//! profile, archive its journal and authority file read-only so prior keys
//! remain retrievable via lookup/get, then initialize a fresh home directory
//! which mints a distinct authority and empty key space.
use crate::cas::{CAS_THRESHOLD, CasStore, CrashPoint};
use crate::cas_os::SyncMode;
use crate::platform::{available_bytes, random_id};
use crate::protocol::*;
use crate::sqlite::{
    Db, DbOptions,
    Param::{Blob, Int, Text},
};
use crate::sqlite_pool::{ReadPool, ReadPoolConfig};
use crate::{Result, sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const JOURNAL_VERSION: u32 = 3;
/// SQLite `PRAGMA application_id` identifying a Hiram worker journal (`"HRMJ"`).
pub const JOURNAL_APPLICATION_ID: u32 = 0x4852_4D4A;

/// Maximum number of ready operations coalesced into a single group-commit transaction.
pub const MAX_GROUP_COMMIT_BATCH: usize = 64;

const INCREMENTAL_VACUUM_PAGES: u32 = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Accounting {
    pub unfinished_jobs: usize,
    pub retained_bytes: usize,
    pub history_bytes: usize,
    pub staging_bytes: usize,
}

/// Shared capacity reservation policy bounding retained + projected artifact bytes,
/// durable history bytes (with guaranteed completion/ACK/cancel/expiry headroom),
/// and minimum free filesystem headroom.
#[derive(Clone, Copy, Debug)]
pub struct QuotaPolicy {
    pub evidence_budget: usize,
    pub history_budget: usize,
    pub history_headroom: usize,
    pub min_free_disk: u64,
    pub wire_output: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaDiagnostics {
    pub projected_evidence_bytes: usize,
    pub evidence_budget: usize,
    pub projected_history_bytes: usize,
    pub history_budget: usize,
    pub staging_bytes: usize,
    pub available_disk_bytes: u64,
    pub required_disk_bytes: u64,
    pub low_space: bool,
}

impl QuotaPolicy {
    pub fn diagnostics(&self, acc: Accounting, available_disk: u64) -> QuotaDiagnostics {
        let projected_evidence_bytes = acc
            .retained_bytes
            .saturating_add(acc.unfinished_jobs.saturating_add(1).saturating_mul(self.wire_output));
        let projected_history_bytes = acc
            .history_bytes
            .saturating_add(acc.unfinished_jobs.saturating_add(1).saturating_mul(MAX_HEADER))
            .saturating_add(self.history_headroom);
        let required_disk_bytes = self.min_free_disk.saturating_add(self.wire_output as u64);
        let low_space = projected_evidence_bytes > self.evidence_budget
            || projected_history_bytes > self.history_budget
            || available_disk < required_disk_bytes;
        QuotaDiagnostics {
            projected_evidence_bytes,
            evidence_budget: self.evidence_budget,
            projected_history_bytes,
            history_budget: self.history_budget,
            staging_bytes: acc.staging_bytes,
            available_disk_bytes: available_disk,
            required_disk_bytes,
            low_space,
        }
    }

    pub fn check(&self, acc: Accounting, available_disk: u64, cancel: bool) -> Result<()> {
        // Reserve conservative per-unfinished-job history headroom so completions,
        // ACKs, cancellations and expiry transitions always succeed even at limit.
        let diag = self.diagnostics(acc, available_disk);
        if diag.projected_history_bytes > self.history_budget {
            return Err("history_exhausted");
        }
        if !cancel {
            if diag.projected_evidence_bytes > self.evidence_budget {
                return Err("storage_pressure");
            }
            if available_disk < diag.required_disk_bytes {
                return Err("storage_pressure");
            }
        }
        Ok(())
    }

    pub fn check_finish(&self, available_disk: u64, artifact_bytes: usize) -> Result<()> {
        let need = self.min_free_disk.saturating_add(artifact_bytes as u64);
        if available_disk < need {
            return Err("storage_pressure");
        }
        Ok(())
    }
}

/// The worker owns its typed inputs, deployment pins and artifact storage.
/// The runtime owns transactions and fences all mutations by job identity.
pub trait Adapter: Default {
    type Manifest: Send + 'static;
    type Pins;
    type Outputs: Send + 'static;
    const SCHEMA: &'static str;
    const STAGING: usize;
    const WIRE: Wire;
    /// Maximum single artifact byte size enforced before terminal publication.
    const MAX_ARTIFACT_FILE: usize = Self::WIRE.output;
    /// Maximum aggregate in-flight payload bytes reserved before allocation.
    const IN_FLIGHT_MEMORY: usize = Self::STAGING;
    /// Byte threshold above which CAS-enabled adapters store blobs in `CasStore`.
    const CAS_THRESHOLD: usize = CAS_THRESHOLD;
    /// Opt-in flag enabling automatic CAS storage for payloads `>= CAS_THRESHOLD`.
    /// Defaults to `false` so v1 inline adapters (`hiram-cam`, `hiram-orca`) preserve
    /// exact inline SQLite `uploads.data` and adapter output tables unchanged.
    const CAS_ENABLED: bool = false;

    fn parse(data: &[u8]) -> Result<Self::Manifest>;
    fn validate(&self, put: &Put, data: &[u8]) -> Result<()>;
    fn inputs(m: &Self::Manifest) -> Vec<(&str, &str, usize)>;
    fn check(pins: &Self::Pins, manifest: &Self::Manifest) -> Result<()>;
    fn receipt(manifest: Option<&Self::Manifest>) -> Value;
    fn artifacts(output: &Self::Outputs) -> Vec<(&str, &[u8])>;
    fn validate_outputs(_manifest: Option<&Self::Manifest>, _output: &Self::Outputs) -> Result<()> {
        Ok(())
    }
    fn store(db: &Db, key: &str, output: &Self::Outputs) -> Result<()>;
    fn fetch(db: &Db, key: &str, role: &str) -> Result<Vec<u8>>;
    /// CAS-aware output persistence (defaults to `Self::store` when `CAS_ENABLED == false`).
    fn store_cas(db: &Db, cas: &CasStore, key: &str, output: &Self::Outputs) -> Result<()> {
        if !Self::CAS_ENABLED {
            return Self::store(db, key, output);
        }
        for (role, data) in Self::artifacts(output) {
            let staged = cas.stage_bytes(data, None)?;
            let bytes = i64::try_from(staged.bytes).map_err(|_| "storage_pressure")?;
            db.run(
                "INSERT OR IGNORE INTO cas_objects(sha256, bytes) VALUES(?, ?)",
                &[Text(&staged.sha256), Int(bytes)],
            )?;
            db.run(
                "INSERT OR IGNORE INTO cas_artifacts(key, role, sha256, bytes) VALUES(?, ?, ?, ?)",
                &[Text(key), Text(role), Text(&staged.sha256), Int(bytes)],
            )?;
        }
        Ok(())
    }
    /// CAS-aware artifact retrieval (checks `cas_artifacts` first, then falls back to `Self::fetch`).
    fn fetch_cas(db: &Db, cas: &CasStore, key: &str, role: &str) -> Result<Vec<u8>> {
        if let Some(row) = db
            .run(
                "SELECT sha256, bytes FROM cas_artifacts WHERE key=? AND role=?",
                &[Text(key), Text(role)],
            )?
            .first()
        {
            let sha = row.text(0)?;
            let bytes = row.parse_u64(1)?;
            return cas.read_bytes(sha, bytes);
        }
        Self::fetch(db, key, role)
    }
    /// CAS-aware expiry reclaiming both `cas_artifacts` rows and legacy inline adapter rows.
    fn expire_cas(db: &Db, key: &str) -> Result<usize> {
        let cas_row =
            db.one("SELECT coalesce(sum(bytes), 0) FROM cas_artifacts WHERE key=?", &[Text(key)])?;
        let cas_reclaimed = parse_usize(&cas_row, 0)?;
        if cas_reclaimed > 0 {
            db.run("DELETE FROM cas_artifacts WHERE key=?", &[Text(key)])?;
        }
        let inline_reclaimed = Self::expire(db, key)?;
        Ok(cas_reclaimed.saturating_add(inline_reclaimed))
    }
    /// Sum of persisted inline artifact bytes owned by this adapter.
    fn retained_bytes(_db: &Db) -> Result<usize> {
        Ok(0)
    }
    /// Check capacity for a newly admitted key inside the same writer transaction.
    fn reserve(&self, _db: &Db, _acc: Accounting, _available_disk: u64, _cancel: bool) -> Result<()> {
        Ok(())
    }
    /// Verify free disk headroom before persisting output artifacts at terminal publication.
    fn check_finish(&self, _available_disk: u64, _artifact_bytes: usize) -> Result<()> {
        Ok(())
    }
    /// Remove artifacts for an expired job and return the exact bytes reclaimed.
    fn expire(db: &Db, key: &str) -> Result<usize>;
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Job {
    pub(crate) authority: String,
    pub(crate) key: String,
    pub(crate) job_id: String,
    #[serde(flatten)]
    pub(crate) labels: Labels,
    pub(crate) manifest_sha256: String,
    pub(crate) state: String,
    pub(crate) revision: u64,
    pub(crate) execution: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) receipt_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) availability: Option<String>,
}

pub struct Claim<A: Adapter> {
    pub key: String,
    pub token: String,
    pub inputs: Vec<Vec<u8>>,
    pub manifest: A::Manifest,
    pub(crate) _memory_guard: Option<OwnedMemoryGuard>,
}

/// Exclusive supervisor-only lock wrapper (`data/worker.lock`). Registers its FD
/// so forked process monitors close it explicitly on startup.
pub(crate) struct SupervisorLock(Option<File>);

impl SupervisorLock {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        crate::platform::with_fork_lock(|| {
            let file = File::options()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(|_| "bad_spool")?;
            file.try_lock().map_err(|_| "spool_locked")?;
            crate::platform::register_tracked_fd(file.as_raw_fd());
            Ok(Self(Some(file)))
        })
    }
}

impl Drop for SupervisorLock {
    fn drop(&mut self) {
        if let Some(file) = self.0.take() {
            crate::platform::close_tracked_file(file);
        }
    }
}

pub struct Journal<A: Adapter> {
    db: Db,
    cas: CasStore,
    data_dir: PathBuf,
    pub authority: String,
    /// Exclusive supervisor-only journal lock (`data/worker.lock`, kept FD_CLOEXEC).
    /// Children NEVER inherit this descriptor.
    #[allow(dead_code)]
    worker_lock: SupervisorLock,
    /// Read-only sentinel handle to `data/active.lock` (owned by trusted process monitors
    /// via LOCK_SH, never writable by untrusted children).
    pub lock: File,
    limit: usize,
    pub adapter: A,
}

pub fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path).map_err(|_| "bad_spool")?;
    let meta = path.symlink_metadata().map_err(|_| "bad_spool")?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != crate::platform::uid() {
        return Err("insecure_directory");
    }
    Ok(())
}

pub(crate) fn parse_usize(row: &crate::sqlite::Row, col: usize) -> Result<usize> {
    row.text(col)?.parse::<usize>().map_err(|_| "journal_error")
}

/// Split SQL DDL scripts cleanly across top-level semicolons while preserving
/// semicolons nested inside `CREATE TRIGGER ... BEGIN ...; END;` blocks and
/// single-quoted literals or `--` line comments.
fn strip_leading_comments(mut stmt: &str) -> &str {
    loop {
        stmt = stmt.trim_start();
        if let Some(rest) = stmt.strip_prefix("--") {
            match rest.find('\n') {
                Some(idx) => stmt = &rest[idx + 1..],
                None => return "",
            }
        } else {
            return stmt.trim_end();
        }
    }
}

pub(crate) fn split_sql_statements(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single_quote = false;
    let mut block_depth = 0usize;

    while i < bytes.len() {
        if in_single_quote {
            if bytes[i] == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single_quote = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'\'' {
            in_single_quote = true;
            i += 1;
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let word_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &sql[word_start..i];
            if word.eq_ignore_ascii_case("BEGIN") || word.eq_ignore_ascii_case("CASE") {
                block_depth += 1;
            } else if word.eq_ignore_ascii_case("END") {
                block_depth = block_depth.saturating_sub(1);
            }
            continue;
        }
        if bytes[i] == b';' && block_depth == 0 {
            let stmt = strip_leading_comments(&sql[start..i]);
            if !stmt.is_empty() {
                out.push(stmt);
            }
            start = i + 1;
        }
        i += 1;
    }
    let tail = strip_leading_comments(&sql[start..]);
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

pub(crate) fn verify_cas_refcounts(db: &Db) -> Result<()> {
    let bad = db.one(
        "SELECT count(*) FROM cas_objects o
         WHERE o.refcount != (
             (SELECT count(*) FROM uploads u WHERE u.storage = 'cas' AND u.cas_sha256 = o.sha256)
             + (SELECT count(*) FROM cas_artifacts a WHERE a.sha256 = o.sha256)
         )",
        &[],
    )?;
    if parse_usize(&bad, 0)? != 0 {
        return Err("integrity_lost");
    }
    Ok(())
}

pub(crate) fn recount_db<A: Adapter>(db: &Db) -> Result<Accounting> {
    verify_cas_refcounts(db)?;
    let jobs = db.one(
        "SELECT count(*) FILTER (WHERE receipt IS NULL),
                coalesce(sum(length(CAST(snapshot AS BLOB)) + coalesce(length(receipt), 0)), 0)
         FROM jobs",
        &[],
    )?;
    let events = db.one(
        "SELECT coalesce(sum(length(CAST(key AS BLOB)) + length(CAST(prior AS BLOB))
                + length(CAST(state AS BLOB)) + length(CAST(reason AS BLOB)) + 16), 0)
         FROM events",
        &[],
    )?;
    let uploads = db.one(
        "SELECT coalesce(sum(CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END), 0) FROM uploads",
        &[],
    )?;
    let cas_artifacts = db.one("SELECT coalesce(sum(bytes), 0) FROM cas_artifacts", &[])?;
    Ok(Accounting {
        unfinished_jobs: parse_usize(&jobs, 0)?,
        retained_bytes: A::retained_bytes(db)?.saturating_add(parse_usize(&cas_artifacts, 0)?),
        history_bytes: parse_usize(&jobs, 1)? + parse_usize(&events, 0)?,
        staging_bytes: parse_usize(&uploads, 0)?,
    })
}

pub(crate) fn write_accounting(db: &Db, acc: Accounting) -> Result<()> {
    let u = acc.unfinished_jobs.to_string();
    let r = acc.retained_bytes.to_string();
    let h = acc.history_bytes.to_string();
    let s = acc.staging_bytes.to_string();
    db.run(
        "INSERT INTO accounting(singleton,unfinished_jobs,retained_bytes,history_bytes,staging_bytes)
         VALUES(1,?,?,?,?)
         ON CONFLICT(singleton) DO UPDATE SET
           unfinished_jobs=excluded.unfinished_jobs,
           retained_bytes=excluded.retained_bytes,
           history_bytes=excluded.history_bytes,
           staging_bytes=excluded.staging_bytes",
        &[Text(&u), Text(&r), Text(&h), Text(&s)],
    )?;
    Ok(())
}

pub(crate) fn read_accounting(db: &Db) -> Result<Accounting> {
    let row = db.one(
        "SELECT unfinished_jobs, retained_bytes, history_bytes, staging_bytes
         FROM accounting WHERE singleton=1",
        &[],
    )?;
    Ok(Accounting {
        unfinished_jobs: parse_usize(&row, 0)?,
        retained_bytes: parse_usize(&row, 1)?,
        history_bytes: parse_usize(&row, 2)?,
        staging_bytes: parse_usize(&row, 3)?,
    })
}

pub(crate) fn next_usage_seq(db: &Db) -> Result<u64> {
    let row = db.one(
        "UPDATE accounting SET usage_seq = usage_seq + 1 WHERE singleton=1 RETURNING usage_seq",
        &[],
    )?;
    row.text(0)?.parse::<u64>().map_err(|_| "journal_error")
}

fn table_has_column(db: &Db, table: &str, column: &str) -> Result<bool> {
    let rows = db.run(
        "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?",
        &[Text(table)],
    )?;
    let Some(row) = rows.first() else {
        return Ok(false);
    };
    Ok(row.text(0)?.contains(column))
}

pub(crate) fn apply_delta(cur: usize, delta: isize) -> Result<usize> {
    if delta >= 0 {
        cur.checked_add(delta as usize).ok_or("journal_error")
    } else {
        cur.checked_sub(delta.unsigned_abs()).ok_or("integrity_lost")
    }
}

impl<A: Adapter> Journal<A> {
    pub fn open(data: &Path, limit: usize) -> Result<Self> {
        Self::open_with_options(data, limit, DbOptions::default())
    }

    pub fn open_with_options(data: &Path, limit: usize, db_options: DbOptions) -> Result<Self> {
        private_dir(data)?;
        let data = data.canonicalize().map_err(|_| "bad_spool")?;
        let worker_lock = SupervisorLock::open(&data.join("worker.lock"))?;
        let path = data.join("journal.sqlite3");
        let identity = data.join("authority");
        let existing = path.try_exists().map_err(|_| "bad_spool")?;
        if !existing
            && [
                "authority",
                "active",
                "active.lock",
                "journal.sqlite3-wal",
                "journal.sqlite3-shm",
                "journal.sqlite3-journal",
            ]
            .iter()
            .any(|name| data.join(name).symlink_metadata().is_ok())
        {
            return Err("journal_missing");
        }
        // Verify schema application_id & user_version strictly READ-ONLY before opening RW
        // or touching WAL/SHM, so future schema versions are rejected with 0 bytes mutated.
        if existing {
            Db::preflight_schema_readonly(&path, JOURNAL_APPLICATION_ID, JOURNAL_VERSION)?;
        }
        // Verify no live trusted process monitor or surviving descendant still holds
        // LOCK_SH on `active.lock` before opening recovery or deleting `data/active/*`.
        let active_lock_path = data.join("active.lock");
        let active_lock_ex = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&active_lock_path)
            .map_err(|_| "bad_spool")?;
        let fence_deadline = std::time::Instant::now() + std::time::Duration::from_millis(150);
        loop {
            match active_lock_ex.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < fence_deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => return Err("spool_locked"),
            }
        }
        drop(active_lock_ex);
        let lock = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&active_lock_path)
            .map_err(|_| "bad_spool")?;
        let db = Db::open_with_options(&path, db_options)?;
        let authority = db.transaction(|| {
            if existing {
                // Verify journal schema version BEFORE applying any DDL or mutation so
                // an older binary refuses newer migrated journals cleanly.
                let has_identity = !db
                    .run("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='identity'", &[])?
                    .is_empty();
                if !has_identity {
                    return Err("integrity_lost");
                }
                let row = db.one("SELECT authority,version FROM identity WHERE singleton=1", &[])?;
                let ver = row.text(1)?;
                if ver != "1" && ver != "2" && ver != "3" {
                    return Err("unsupported_journal");
                }
                if ver == "1" {
                    // Upgrade v1 -> v2: add staging_bytes & usage_seq to accounting if it exists,
                    // and replace full queue/retention indexes with partial indexes.
                    let has_acc = !db
                        .run("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='accounting'", &[])?
                        .is_empty();
                    if has_acc {
                        if !table_has_column(&db, "accounting", "staging_bytes")? {
                            db.run(
                                "ALTER TABLE accounting ADD COLUMN staging_bytes INTEGER NOT NULL DEFAULT 0",
                                &[],
                            )?;
                        }
                        if !table_has_column(&db, "accounting", "usage_seq")? {
                            db.run(
                                "ALTER TABLE accounting ADD COLUMN usage_seq INTEGER NOT NULL DEFAULT 0",
                                &[],
                            )?;
                        }
                    }
                    db.run("DROP INDEX IF EXISTS queue", &[])?;
                    db.run("DROP INDEX IF EXISTS retention", &[])?;
                }
                if ver == "1" || ver == "2" {
                    // Upgrade v1/v2 -> v3 without losing existing inline upload rows.
                    // Create `cas_objects` before adding the foreign-key column `uploads.cas_sha256`.
                    db.run(
                        "CREATE TABLE IF NOT EXISTS cas_objects(
                            sha256 TEXT PRIMARY KEY,
                            bytes INTEGER NOT NULL CHECK(bytes > 0),
                            refcount INTEGER NOT NULL DEFAULT 0 CHECK(refcount >= 0),
                            created_at INTEGER NOT NULL DEFAULT (unixepoch())
                        )",
                        &[],
                    )?;
                    let has_uploads = !db
                        .run("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='uploads'", &[])?
                        .is_empty();
                    if has_uploads {
                        if !table_has_column(&db, "uploads", "storage")? {
                            db.run(
                                "ALTER TABLE uploads ADD COLUMN storage TEXT NOT NULL DEFAULT 'inline' CHECK(storage IN ('inline','cas'))",
                                &[],
                            )?;
                        }
                        if !table_has_column(&db, "uploads", "cas_sha256")? {
                            db.run(
                                "ALTER TABLE uploads ADD COLUMN cas_sha256 TEXT REFERENCES cas_objects(sha256)",
                                &[],
                            )?;
                        }
                        if !table_has_column(&db, "uploads", "bytes")? {
                            db.run(
                                "ALTER TABLE uploads ADD COLUMN bytes INTEGER NOT NULL DEFAULT 0",
                                &[],
                            )?;
                        }
                        db.run(
                            "UPDATE uploads SET bytes = length(data) WHERE storage = 'inline' AND bytes = 0",
                            &[],
                        )?;
                    }
                }
            }
            for schema in [include_str!("schema.sql"), A::SCHEMA] {
                for sql in split_sql_statements(schema) {
                    db.run(sql, &[])?;
                }
            }
            let ver = JOURNAL_VERSION.to_string();
            if !existing {
                db.run("INSERT INTO identity VALUES(1,?,?)", &[Text(&random_id()?), Text(&ver)])?;
            } else {
                db.run(
                    "UPDATE identity SET version=? WHERE singleton=1 AND version IN (1, 2)",
                    &[Text(&ver)],
                )?;
            }
            db.run(&format!("PRAGMA application_id={JOURNAL_APPLICATION_ID}"), &[])?;
            db.run(&format!("PRAGMA user_version={JOURNAL_VERSION}"), &[])?;
            let row = db.one("SELECT authority,version FROM identity WHERE singleton=1", &[])?;
            if row.text(1)? != ver {
                return Err("unsupported_journal");
            }
            let authority = row.text(0)?;
            if !identifier(authority) {
                return Err("integrity_lost");
            }
            if identity.try_exists().map_err(|_| "bad_spool")?
                && fs::read(&identity).map_err(|_| "bad_spool")? != authority.as_bytes()
            {
                return Err("authority_mismatch");
            }
            // Backfill and reconcile transactional counters + verify CAS refcount conservation.
            let reconciled = recount_db::<A>(&db)?;
            write_accounting(&db, reconciled)?;
            Ok(authority.to_owned())
        })?;
        if !identity.exists() {
            use std::io::Write;
            let mut file = File::options()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(identity)
                .map_err(|_| "bad_spool")?;
            file.write_all(authority.as_bytes()).and_then(|_| file.sync_all()).map_err(|_| "bad_spool")?;
        }
        // Active monitors confirmed exited via active.lock LOCK_EX above. No live
        // execution can still use these scratch directories.
        let active = data.join("active");
        private_dir(&active)?;
        for entry in active.read_dir().map_err(|_| "bad_spool")? {
            let entry = entry.map_err(|_| "bad_spool")?;
            let name = entry.file_name();
            let name = name.to_str().ok_or("bad_spool")?;
            if name.len() != 32
                || !name.bytes().all(|b| b.is_ascii_hexdigit())
                || !entry.file_type().map_err(|_| "bad_spool")?.is_dir()
            {
                return Err("bad_spool");
            }
            fs::remove_dir_all(entry.path()).map_err(|_| "bad_spool")?;
        }

        let sync_mode = if db_options.fullfsync { SyncMode::FullFsync } else { SyncMode::Fsync };
        let cas = CasStore::new(&data, sync_mode);
        // Under exclusive worker.lock: sweep cas/tmp and unreferenced cas/sha256 orphans,
        // verify all committed cas_objects on disk, and reclaim any refcount=0 unleased rows.
        cas.sweep_orphans(&db, &[])?;
        cas.gc_unreferenced(&db, 1024)?;

        let journal = Self {
            db,
            cas,
            data_dir: data,
            authority,
            worker_lock,
            lock,
            limit,
            adapter: A::default(),
        };
        journal.recover()?;
        Ok(journal)
    }

    pub fn db(&self) -> &Db {
        &self.db
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("journal.sqlite3")
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn cas(&self) -> &CasStore {
        &self.cas
    }

    /// Check whether an upload `(kind, sha256)` is already committed in SQLite/CAS.
    pub fn has_upload(
        &self,
        kind: &str,
        digest_str: &str,
        expected_bytes: Option<usize>,
    ) -> Result<bool> {
        if !digest(digest_str) {
            return Err("bad_request");
        }
        let rows = self.db.run(
            "SELECT CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END
             FROM uploads WHERE kind=? AND hash=?",
            &[Text(kind), Text(digest_str)],
        )?;
        let Some(row) = rows.first() else {
            return Ok(false);
        };
        let actual = parse_usize(row, 0)?;
        if let Some(exp) = expected_bytes
            && actual != exp
        {
            return Ok(false);
        }
        Ok(true)
    }

    /// Authoritative point snapshot of a job returning `(revision, snapshot_json)`.
    pub fn lookup_job_snapshot(&self, key: &str) -> Result<Option<(u64, Value)>> {
        Ok(self.load(key)?.map(|job| (job.revision, json!(job))))
    }

    /// Open a bounded `PRAGMA query_only=ON` read pool pointing at this journal's SQLite DB.
    pub fn open_read_pool(&self, config: ReadPoolConfig) -> Result<ReadPool> {
        ReadPool::open(&self.db_path(), config)
    }

    /// Open a fresh read-only descriptor to `data/active.lock` so each monitored
    /// execution holds an independent open file description for `LOCK_SH`.
    pub fn active_lock(&self) -> Result<File> {
        File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.data_dir.join("active.lock"))
            .map_err(|_| "spool_locked")
    }

    pub fn checkpoint_truncate(&self) {
        self.db.checkpoint_truncate();
    }

    pub fn incremental_vacuum(&self, pages: u32) -> Result<()> {
        self.db.incremental_vacuum(pages)
    }

    pub fn gc_cas(&self, limit: usize) -> Result<usize> {
        self.cas.gc_unreferenced(&self.db, limit)
    }

    pub fn accounting(&self) -> Result<Accounting> {
        read_accounting(&self.db)
    }

    pub fn recount(&self) -> Result<Accounting> {
        recount_db::<A>(&self.db)
    }

    fn adjust_accounting(
        &self,
        unfinished_delta: isize,
        retained_delta: isize,
        history_delta: isize,
        staging_delta: isize,
    ) -> Result<()> {
        let cur = read_accounting(&self.db)?;
        let next = Accounting {
            unfinished_jobs: apply_delta(cur.unfinished_jobs, unfinished_delta)?,
            retained_bytes: apply_delta(cur.retained_bytes, retained_delta)?,
            history_bytes: apply_delta(cur.history_bytes, history_delta)?,
            staging_bytes: apply_delta(cur.staging_bytes, staging_delta)?,
        };
        write_accounting(&self.db, next)
    }

    fn mark_upload_used(&self, kind: &str, hash: &str) -> Result<()> {
        let seq = next_usage_seq(&self.db)?.to_string();
        self.db.run(
            "INSERT INTO upload_usage(kind,hash,used_at,seq) VALUES(?,?,unixepoch(),?)
             ON CONFLICT(kind,hash) DO UPDATE SET used_at=excluded.used_at, seq=excluded.seq",
            &[Text(kind), Text(hash), Text(&seq)],
        )?;
        Ok(())
    }

    fn load(&self, key: &str) -> Result<Option<Job>> {
        self.db
            .run("SELECT snapshot FROM jobs WHERE key=?", &[Text(key)])?
            .first()
            .map(|row| serde_json::from_slice(row.bytes(0)).map_err(|_| "integrity_lost"))
            .transpose()
    }

    fn job(&self, key: &str) -> Result<Job> {
        self.load(key)?.ok_or("unknown_key")
    }

    fn save(&self, job: &mut Job, state: &str, reason: &str) -> Result<()> {
        let old_len = if job.state == "absent" {
            0
        } else {
            self.db
                .run("SELECT length(CAST(snapshot AS BLOB)) FROM jobs WHERE key=?", &[Text(&job.key)])?
                .first()
                .map(|row| parse_usize(row, 0))
                .transpose()?
                .unwrap_or(0)
        };
        let previous = std::mem::replace(&mut job.state, state.to_owned());
        job.revision += 1;
        let revision = job.revision.to_string();
        let encoded = json!(job).to_string();
        self.db.run(
            "INSERT INTO jobs(key,snapshot) VALUES(?,?)
                     ON CONFLICT(key) DO UPDATE SET snapshot=excluded.snapshot",
            &[Text(&job.key), Text(&encoded)],
        )?;
        self.db.run(
            "INSERT INTO events(key,revision,prior,state,reason) VALUES(?,?,?,?,?)",
            &[Text(&job.key), Text(&revision), Text(&previous), Text(state), Text(reason)],
        )?;
        let event_bytes = job.key.len() + previous.len() + state.len() + reason.len() + 16;
        let history_delta = (encoded.len() as isize - old_len as isize) + event_bytes as isize;
        let unfinished_delta = if previous == "absent" && state == "queued" { 1 } else { 0 };
        self.adjust_accounting(unfinished_delta, 0, history_delta, 0)
    }

    fn upload(&self, kind: &str, digest: &str) -> Result<Vec<u8>> {
        let mut rows = self.db.run(
            "SELECT storage, coalesce(cas_sha256, ''), bytes, data
             FROM uploads WHERE kind=? AND hash=?",
            &[Text(kind), Text(digest)],
        )?;
        let row = rows.pop().ok_or("missing_input")?;
        let storage = row.text(0)?;
        if storage == "cas" {
            let cas_sha = row.text(1)?;
            let bytes = row.parse_u64(2)?;
            if cas_sha != digest {
                return Err("integrity_lost");
            }
            return self.cas.read_bytes(cas_sha, bytes);
        }
        let data = row.bytes(3).to_vec();
        if sha256(&data) != digest {
            return Err("integrity_lost");
        }
        Ok(data)
    }

    /// Parse the manifest (<= MAX_HEADER) and verify every referenced upload exists
    /// with the declared byte length via metadata-only SQLite queries, avoiding
    /// reading/hashing large BLOB/CAS payloads outside `MemoryBudget` on `Submit`.
    /// `put()` already verified SHA-256 on insert and `claim_bounded()` re-verifies
    /// SHA-256 under `MemoryBudget` before execution.
    fn manifest_and_check_inputs(&self, hash: &str) -> Result<A::Manifest> {
        let m = A::parse(&self.upload("manifest", hash)?)?;
        for (kind, input_hash, size) in A::inputs(&m) {
            let rows = self.db.run(
                "SELECT CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END
                 FROM uploads WHERE kind=? AND hash=?",
                &[Text(kind), Text(input_hash)],
            )?;
            let row = rows.first().ok_or("missing_input")?;
            if parse_usize(row, 0)? != size {
                return Err("bad_manifest");
            }
        }
        Ok(m)
    }

    /// Evict consumed LRU uploads inside an active transaction until `needed` bytes are freed.
    /// Returns `(evicted_bytes, evicted_count)`.
    fn evict_lru_uploads_tx(&self, needed: usize) -> Result<(usize, usize)> {
        let candidates = self.db.run(
            "SELECT uu.kind, uu.hash, CASE WHEN u.storage = 'cas' THEN u.bytes ELSE length(u.data) END
             FROM upload_usage uu
             JOIN uploads u ON u.kind = uu.kind AND u.hash = uu.hash
             WHERE NOT EXISTS (SELECT 1 FROM job_inputs WHERE hash = u.hash)
               AND NOT EXISTS (
                   SELECT 1 FROM jobs
                   WHERE receipt IS NULL
                     AND (project = u.hash OR json_extract(snapshot, '$.manifestSha256') = u.hash)
               )
             ORDER BY uu.used_at ASC, uu.seq ASC, uu.kind ASC, uu.hash ASC",
            &[],
        )?;
        let mut victims: Vec<(String, String, usize)> = Vec::new();
        let mut planned = 0usize;
        for row in candidates {
            let k = row.text(0)?.to_owned();
            let h = row.text(1)?.to_owned();
            let sz = parse_usize(&row, 2)?;
            victims.push((k, h, sz));
            planned = planned.saturating_add(sz);
            if planned >= needed {
                break;
            }
        }
        if planned < needed {
            return Err("storage_pressure");
        }
        let mut evicted_bytes = 0usize;
        let evicted_count = victims.len();
        for (k, h, expected_sz) in victims {
            let deleted = self.db.run(
                "DELETE FROM uploads WHERE kind=? AND hash=?
                 RETURNING CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END",
                &[Text(&k), Text(&h)],
            )?;
            let actual_sz = deleted
                .first()
                .map(|r| parse_usize(r, 0))
                .transpose()?
                .ok_or("integrity_lost")?;
            if actual_sz != expected_sz {
                return Err("integrity_lost");
            }
            evicted_bytes = evicted_bytes.checked_add(actual_sz).ok_or("journal_error")?;
        }
        Ok((evicted_bytes, evicted_count))
    }

    fn put(&self, put: Put, data: Vec<u8>) -> Result<Reply> {
        if data.len() != put.bytes || sha256(&data) != put.sha256 {
            return Err("digest_mismatch");
        }
        if put.kind == "manifest" {
            A::parse(&data)?;
        } else {
            self.adapter.validate(&put, &data)?;
        }
        if data.len() > A::STAGING {
            return Err("storage_pressure");
        }
        let use_cas = A::CAS_ENABLED && put.kind != "manifest" && data.len() >= A::CAS_THRESHOLD;
        if use_cas {
            return self.put_cas_staged(put, Some(&data), None);
        }
        let (reply, evicted_count) = self.db.transaction(|| {
            let args = [Text(&put.kind), Text(&put.sha256)];
            let existing = self.db.run(
                "SELECT CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END
                 FROM uploads WHERE kind=? AND hash=?",
                &args,
            )?;
            if let Some(row) = existing.first() {
                if parse_usize(row, 0)? != data.len() {
                    return Err("integrity_lost");
                }
                // Coalesce timestamp writes within 300s to avoid rewriting large upload BLOB
                // rows on rapid re-puts, while always removing `upload_usage` so a re-staged
                // upload regains immediate handoff protection from LRU pressure eviction.
                self.db.run(
                    "UPDATE uploads SET staged=unixepoch()
                     WHERE kind=? AND hash=? AND staged <= unixepoch() - 300",
                    &args,
                )?;
                self.db.run("DELETE FROM upload_usage WHERE kind=? AND hash=?", &args)?;
                return Ok((json!(put).into(), 0usize));
            }

            let acc = read_accounting(&self.db)?;
            let projected = acc.staging_bytes.checked_add(data.len()).ok_or("storage_pressure")?;
            let (evicted_bytes, evicted_count) = if projected > A::STAGING {
                self.evict_lru_uploads_tx(projected - A::STAGING)?
            } else {
                (0, 0)
            };

            let len_i64 = i64::try_from(data.len()).map_err(|_| "storage_pressure")?;
            self.db.run(
                "INSERT OR IGNORE INTO uploads(kind,hash,data,storage,cas_sha256,bytes)
                 VALUES(?,?,?,'inline',NULL,?)",
                &[Text(&put.kind), Text(&put.sha256), Blob(&data), Int(len_i64)],
            )?;
            let staging_delta = data.len() as isize - evicted_bytes as isize;
            self.adjust_accounting(0, 0, 0, staging_delta)?;
            Ok((json!(put).into(), evicted_count))
        })?;
        if evicted_count > 0 {
            let _ = self.cas.gc_unreferenced(&self.db, evicted_count.clamp(1, 256));
        }
        Ok(reply)
    }

    /// Stage and record an upload explicitly in CAS (streaming directly to disk in 256 KiB chunks
    /// with bounded RSS, independent of `A::CAS_ENABLED`).
    pub fn put_cas_stream(&self, put: Put, reader: &mut impl Read) -> Result<Reply> {
        self.put_cas_stream_with_fault(put, reader, None)
    }

    /// Streaming CAS upload with optional deterministic crash injection for crash-recovery testing.
    pub fn put_cas_stream_with_fault(
        &self,
        put: Put,
        reader: &mut impl Read,
        fault: Option<CrashPoint>,
    ) -> Result<Reply> {
        if put.kind == "manifest" || put.bytes == 0 || !digest(&put.sha256) {
            return Err("bad_request");
        }
        if put.bytes > A::STAGING {
            return Err("storage_pressure");
        }
        let staged = self.cas.stage_reader_with_fault(
            reader,
            put.bytes as u64,
            Some(&put.sha256),
            fault,
        )?;
        debug_assert_eq!(staged.sha256, put.sha256);
        self.commit_cas_upload(put)
    }

    /// Stage and record an in-memory payload explicitly in CAS with optional crash injection.
    pub fn put_cas_bytes_with_fault(
        &self,
        put: Put,
        data: &[u8],
        fault: Option<CrashPoint>,
    ) -> Result<Reply> {
        if put.kind == "manifest" || data.len() != put.bytes || sha256(data) != put.sha256 {
            return Err("digest_mismatch");
        }
        self.adapter.validate(&put, data)?;
        if data.len() > A::STAGING {
            return Err("storage_pressure");
        }
        self.put_cas_staged(put, Some(data), fault)
    }

    fn put_cas_staged(&self, put: Put, data: Option<&[u8]>, fault: Option<CrashPoint>) -> Result<Reply> {
        // Stage immutable 0o400 bytes + fsync + atomic rename + dir sync BEFORE SQLite transaction
        // so WAL commit holds minimal lock time and never references unsynced bytes.
        if let Some(bytes) = data {
            let need_stage = fault.is_some()
                || self
                    .cas
                    .object_path(&put.sha256)
                    .and_then(|p| crate::cas_os::verify_immutable_file(&p, bytes.len() as u64))
                    .is_err();
            if need_stage {
                self.cas.stage_bytes_with_fault(bytes, Some(&put.sha256), fault)?;
            }
        }
        self.commit_cas_upload(put)
    }

    fn commit_cas_upload(&self, put: Put) -> Result<Reply> {
        let len_i64 = i64::try_from(put.bytes).map_err(|_| "storage_pressure")?;
        let (reply, evicted_count) = self.db.transaction(|| {
            let args = [Text(&put.kind), Text(&put.sha256)];
            let existing = self.db.run(
                "SELECT CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END
                 FROM uploads WHERE kind=? AND hash=?",
                &args,
            )?;
            if let Some(row) = existing.first() {
                if parse_usize(row, 0)? != put.bytes {
                    return Err("integrity_lost");
                }
                self.db.run(
                    "UPDATE uploads SET staged=unixepoch()
                     WHERE kind=? AND hash=? AND staged <= unixepoch() - 300",
                    &args,
                )?;
                self.db.run("DELETE FROM upload_usage WHERE kind=? AND hash=?", &args)?;
                return Ok((json!(put).into(), 0usize));
            }

            let acc = read_accounting(&self.db)?;
            let projected = acc.staging_bytes.checked_add(put.bytes).ok_or("storage_pressure")?;
            let (evicted_bytes, evicted_count) = if projected > A::STAGING {
                self.evict_lru_uploads_tx(projected - A::STAGING)?
            } else {
                (0, 0)
            };

            // Strictly use INSERT OR IGNORE (NEVER INSERT OR REPLACE) so atomic AFTER INSERT
            // trigger increments cas_objects.refcount once and only once per unique (kind, hash).
            self.db.run(
                "INSERT OR IGNORE INTO cas_objects(sha256, bytes) VALUES(?, ?)",
                &[Text(&put.sha256), Int(len_i64)],
            )?;
            self.db.run(
                "INSERT OR IGNORE INTO uploads(kind,hash,data,storage,cas_sha256,bytes)
                 VALUES(?,?,?,'cas',?,?)",
                &[Text(&put.kind), Text(&put.sha256), Blob(&[]), Text(&put.sha256), Int(len_i64)],
            )?;
            if self.db.changes() == 1 {
                let staging_delta = put.bytes as isize - evicted_bytes as isize;
                self.adjust_accounting(0, 0, 0, staging_delta)?;
            }
            Ok((json!(put).into(), evicted_count))
        })?;
        if evicted_count > 0 {
            self.cas.gc_unreferenced(&self.db, evicted_count.clamp(1, 256))?;
        }
        Ok(reply)
    }

    /// Acquire a durable reader lease and open an immutable `O_RDONLY` FD for a CAS upload,
    /// ready for zero-copy `SCM_RIGHTS` handoff.
    pub fn open_cas_upload_fd(
        &self,
        kind: &str,
        digest_str: &str,
        lease_ttl_secs: u64,
    ) -> Result<(File, String)> {
        let (sha, bytes, lease_id) = self.db.transaction(|| {
            let row = self.db.one(
                "SELECT storage, coalesce(cas_sha256, ''), bytes
                 FROM uploads WHERE kind=? AND hash=?",
                &[Text(kind), Text(digest_str)],
            )?;
            if row.text(0)? != "cas" {
                return Err("bad_request");
            }
            let sha = row.text(1)?.to_owned();
            let bytes = row.parse_u64(2)?;
            if sha != digest_str {
                return Err("integrity_lost");
            }
            let lease_id = self.cas.acquire_lease(&self.db, &sha, lease_ttl_secs)?;
            Ok((sha, bytes, lease_id))
        })?;
        match self.cas.open_readonly_fd(&sha, bytes) {
            Ok(file) => Ok((file, lease_id)),
            Err(code) => {
                let _ = self.cas.release_lease(&self.db, &lease_id);
                Err(code)
            }
        }
    }

    /// Acquire a durable reader lease and open an immutable `O_RDONLY` FD for a CAS artifact,
    /// verifying receipt digest and retention before issuing the lease.
    pub fn open_cas_artifact_fd(
        &self,
        key: &str,
        receipt_sha256: &str,
        role: &str,
        lease_ttl_secs: u64,
    ) -> Result<(File, String)> {
        let (sha, bytes, lease_id) = self.db.transaction(|| {
            let job = self.job(key)?;
            if job.receipt_sha256.as_deref() != Some(receipt_sha256) {
                return Err("receipt_mismatch");
            }
            if job.availability.as_deref() == Some("expired") {
                return Err("artifact_expired");
            }
            let row = self.db.one(
                "SELECT sha256, bytes FROM cas_artifacts WHERE key=? AND role=?",
                &[Text(key), Text(role)],
            )?;
            let sha = row.text(0)?.to_owned();
            let bytes = row.parse_u64(1)?;
            let lease_id = self.cas.acquire_lease(&self.db, &sha, lease_ttl_secs)?;
            Ok((sha, bytes, lease_id))
        })?;
        match self.cas.open_readonly_fd(&sha, bytes) {
            Ok(file) => Ok((file, lease_id)),
            Err(code) => {
                let _ = self.cas.release_lease(&self.db, &lease_id);
                Err(code)
            }
        }
    }

    /// Stage and record an upload from an already-verified immutable `OwnedFd` (zero-copy
    /// for CAS-enabled profiles; rejects writable/unsealed descriptors with `mutable_descriptor`).
    pub fn put_from_fd(&self, put: Put, fd: std::os::fd::OwnedFd) -> Result<Reply> {
        use std::io::{Seek, SeekFrom};
        let info = crate::fd_pass::verify_immutable_fd(fd.as_raw_fd(), None)?;
        if put.kind == "manifest" || put.bytes == 0 || !digest(&put.sha256) {
            return Err("bad_request");
        }
        if info.bytes != put.bytes as u64 {
            return Err("digest_mismatch");
        }
        if put.bytes > A::STAGING {
            return Err("storage_pressure");
        }
        let mut file = File::from(fd);
        file.seek(SeekFrom::Start(0)).map_err(|_| "io_error")?;
        if A::CAS_ENABLED && put.bytes >= A::CAS_THRESHOLD {
            self.put_cas_stream(put, &mut file)
        } else {
            let mut data = vec![0u8; put.bytes];
            file.read_exact(&mut data).map_err(|_| "digest_mismatch")?;
            self.put(put, data)
        }
    }

    /// Publish an already-streamed temporary file on disk into CAS/uploads without
    /// buffering large payloads in RAM. Removes `tmp_path` on all exit paths.
    pub fn put_from_staged_file(&self, put: Put, tmp_path: &Path) -> Result<Reply> {
        if put.bytes == 0 || !digest(&put.sha256) {
            let _ = fs::remove_file(tmp_path);
            return Err("bad_request");
        }
        if put.bytes > A::STAGING {
            let _ = fs::remove_file(tmp_path);
            return Err("storage_pressure");
        }
        let mut file = File::open(tmp_path).map_err(|_| "storage_pressure")?;
        let use_cas = A::CAS_ENABLED && put.kind != "manifest" && put.bytes >= A::CAS_THRESHOLD;
        let res = if use_cas {
            self.put_cas_stream(put, &mut file)
        } else {
            let mut data = Vec::with_capacity(put.bytes);
            file.read_to_end(&mut data).map_err(|_| "storage_pressure")?;
            self.put(put, data)
        };
        drop(file);
        let _ = fs::remove_file(tmp_path);
        res
    }

    /// Open a CAS artifact FD along with its `(lease_id, sha256, bytes)` metadata.
    pub fn open_cas_artifact_fd_with_meta(
        &self,
        key: &str,
        receipt_sha256: &str,
        role: &str,
        lease_ttl_secs: u64,
    ) -> Result<(File, String, String, u64)> {
        let (sha, bytes, lease_id) = self.db.transaction(|| {
            let job = self.job(key)?;
            if job.receipt_sha256.as_deref() != Some(receipt_sha256) {
                return Err("receipt_mismatch");
            }
            if job.availability.as_deref() == Some("expired") {
                return Err("artifact_expired");
            }
            let row = self.db.one(
                "SELECT sha256, bytes FROM cas_artifacts WHERE key=? AND role=?",
                &[Text(key), Text(role)],
            )?;
            let sha = row.text(0)?.to_owned();
            let bytes = row.parse_u64(1)?;
            let lease_id = self.cas.acquire_lease(&self.db, &sha, lease_ttl_secs)?;
            Ok((sha, bytes, lease_id))
        })?;
        match self.cas.open_readonly_fd(&sha, bytes) {
            Ok(file) => Ok((file, lease_id, sha, bytes)),
            Err(code) => {
                let _ = self.cas.release_lease(&self.db, &lease_id);
                Err(code)
            }
        }
    }

    pub fn release_cas_lease(&self, lease_id: &str) -> Result<()> {
        self.cas.release_lease(&self.db, lease_id)
    }

    fn intent(
        &self,
        key: String,
        hash: String,
        labels: Option<Labels>,
        pins: Option<&A::Pins>,
    ) -> Result<Job> {
        self.intent_with_batch_ctx(key, hash, labels, pins, None, None)
    }

    fn intent_with_batch_ctx(
        &self,
        key: String,
        hash: String,
        labels: Option<Labels>,
        pins: Option<&A::Pins>,
        cached_disk: Option<u64>,
        cached_waiting: Option<&mut usize>,
    ) -> Result<Job> {
        let cancel = labels.is_none();
        if let Some(mut job) = self.load(&key)? {
            if job.manifest_sha256 != hash {
                return Err("key_conflict");
            }
            if cancel {
                match job.state.as_str() {
                    "running" => self.save(&mut job, "cancelling", "cancel_requested")?,
                    "queued" => {
                        self.terminal(&mut job, Err("cancelled"))?;
                        if let Some(w) = cached_waiting {
                            *w = w.saturating_sub(1);
                        }
                    }
                    _ => (),
                }
            }
            return Ok(job);
        }
        let acc = read_accounting(&self.db)?;
        let disk = match cached_disk {
            Some(d) => d,
            None => available_bytes(&self.data_dir)?,
        };
        self.adapter.reserve(&self.db, acc, disk, cancel)?;
        let mut job = Job {
            authority: self.authority.clone(),
            key,
            job_id: crate::platform::job_id()?,
            manifest_sha256: hash,
            labels: labels.unwrap_or_default(),
            state: "absent".into(),
            revision: 0,
            execution: 0,
            receipt_sha256: None,
            code: None,
            availability: None,
        };
        if cancel {
            self.terminal(&mut job, Err("cancelled"))?;
        } else {
            let pins = pins.ok_or("worker_blocked")?;
            let m = self.manifest_and_check_inputs(&job.manifest_sha256)?;
            A::check(pins, &m)?;
            let cur_waiting = match cached_waiting.as_deref() {
                Some(&w) => w,
                None => {
                    let row = self.db.one("SELECT count(*) FROM jobs WHERE state='queued'", &[])?;
                    row.text(0)?.parse::<usize>().map_err(|_| "journal_error")?
                }
            };
            if cur_waiting >= self.limit {
                return Err("busy");
            }
            self.save(&mut job, "queued", "admitted")?;
            if let Some(w) = cached_waiting {
                *w += 1;
            }
            self.mark_upload_used("manifest", &job.manifest_sha256)?;
            for (kind, hash, _) in A::inputs(&m) {
                self.db.run("INSERT OR IGNORE INTO job_inputs VALUES(?,?)", &[Text(&job.key), Text(hash)])?;
                self.mark_upload_used(kind, hash)?;
            }
        }
        Ok(job)
    }

    pub fn claim(&self, pins: &A::Pins) -> Result<Option<Claim<A>>> {
        self.claim_bounded(pins, None)
    }

    /// Claim the oldest queued job compatible with `pins`, skipping stale pin-mismatched
    /// rows without loading their large inputs and reserving input bytes from `mem`
    /// BEFORE reading BLOBs/CAS files.
    pub fn claim_bounded(
        &self,
        pins: &A::Pins,
        mem: Option<&Arc<MemoryBudget>>,
    ) -> Result<Option<Claim<A>>> {
        self.db.transaction(|| {
            let rows = self.db.run("SELECT key FROM jobs WHERE state='queued' ORDER BY rowid", &[])?;
            let mut first_pin_err: Option<&'static str> = None;
            for row in rows {
                let mut job = self.job(row.text(0)?)?;
                let manifest = A::parse(&self.upload("manifest", &job.manifest_sha256)?)?;
                if let Err(code) = A::check(pins, &manifest) {
                    if is_pin_error(code) {
                        if first_pin_err.is_none() {
                            first_pin_err = Some(code);
                        }
                        continue;
                    }
                    return Err(code);
                }
                let specs = A::inputs(&manifest);
                let total_bytes = specs
                    .iter()
                    .try_fold(0usize, |acc, (_, _, size)| acc.checked_add(*size))
                    .ok_or("bad_manifest")?;
                let guard = match mem {
                    Some(budget) if total_bytes > 0 => Some(budget.reserve_owned(total_bytes)?),
                    _ => None,
                };
                let mut inputs = Vec::with_capacity(specs.len());
                for (kind, hash, size) in specs {
                    let bytes = self.upload(kind, hash)?;
                    if bytes.len() != size {
                        return Err("bad_manifest");
                    }
                    inputs.push(bytes);
                }
                job.execution += 1;
                self.save(&mut job, "running", "claimed")?;
                let token = random_id()?;
                self.db.run("UPDATE jobs SET token=? WHERE key=?", &[Text(&token), Text(&job.key)])?;
                return Ok(Some(Claim {
                    key: job.key,
                    token,
                    inputs,
                    manifest,
                    _memory_guard: guard,
                }));
            }
            if let Some(code) = first_pin_err {
                return Err(code);
            }
            Ok(None)
        })
    }

    pub fn cancelling(&self, key: &str) -> Result<bool> {
        Ok(self.job(key)?.state == "cancelling")
    }

    pub fn finish(&self, key: &str, token: &str, result: Result<A::Outputs>) -> Result<()> {
        self.db.transaction(|| {
            let mut job = self.job(key)?;
            let owned =
                self.db.run("SELECT 1 FROM jobs WHERE key=? AND token=?", &[Text(key), Text(token)])?;
            if owned.is_empty() {
                return Err("stale_execution");
            }
            match job.state.as_str() {
                "running" => self.terminal(&mut job, result),
                "cancelling" => self.terminal(&mut job, Err("cancelled")),
                _ => Err("stale_execution"),
            }
        })
    }

    fn validate_publication(
        manifest: Option<&A::Manifest>,
        outputs: &A::Outputs,
    ) -> Result<(Vec<Value>, usize)> {
        let items = A::artifacts(outputs);
        if items.len() != A::WIRE.roles.len() {
            return Err("invalid_output");
        }
        let expected: BTreeSet<&str> = A::WIRE.roles.iter().copied().collect();
        let mut seen = BTreeSet::new();
        let mut remaining = A::WIRE.output;
        let mut total_bytes = 0usize;
        let mut descriptors = Vec::with_capacity(items.len());
        for (role, data) in items {
            if !expected.contains(role) || !seen.insert(role) {
                return Err("invalid_output");
            }
            if data.is_empty() || data.len() > A::MAX_ARTIFACT_FILE || data.len() > remaining {
                return Err("resource_limit");
            }
            remaining -= data.len();
            total_bytes += data.len();
            descriptors.push(json!({"role": role, "sha256": sha256(data), "bytes": data.len()}));
        }
        if seen.len() != expected.len() {
            return Err("invalid_output");
        }
        A::validate_outputs(manifest, outputs)?;
        Ok((descriptors, total_bytes))
    }

    fn terminal(&self, job: &mut Job, outcome: Result<A::Outputs>) -> Result<()> {
        let was_unfinished = job.state != "absent";
        let manifest = if job.state == "absent" {
            None
        } else {
            Some(A::parse(&self.upload("manifest", &job.manifest_sha256)?)?)
        };
        // Validate adapter outputs before terminal publication. Any invalid role set,
        // duplicate/missing role, or size overflow becomes a stable failed receipt
        // with zero published artifacts.
        let mut artifacts = Vec::new();
        let mut stored_bytes = 0usize;
        let validated = match outcome {
            Ok(outputs) => match Self::validate_publication(manifest.as_ref(), &outputs) {
                Ok((descs, total)) => {
                    let disk_ok = available_bytes(&self.data_dir)
                        .and_then(|disk| self.adapter.check_finish(disk, total));
                    match disk_ok {
                        Ok(()) => {
                            artifacts = descs;
                            stored_bytes = total;
                            Ok(outputs)
                        }
                        Err(code) => Err(code),
                    }
                }
                Err(code) => Err(code),
            },
            Err(code) => Err(code),
        };
        let (state, code) = match &validated {
            Ok(_) => ("succeeded", "ok"),
            Err("cancelled") => ("cancelled", "cancelled"),
            Err(code) => ("failed", *code),
        };
        let time = self.db.one("SELECT strftime('%Y-%m-%dT%H:%M:%SZ','now')", &[])?;
        let mut receipt = json!({
            "v":1,"authority":job.authority,"jobId":job.job_id,"key":job.key,
            "manifestSha256":job.manifest_sha256,"execution":job.execution,
            "state":state,"code":code,"finishedAt":time.text(0)?,"artifacts":artifacts,
        });
        let extra = A::receipt(manifest.as_ref());
        receipt.as_object_mut().unwrap().extend(extra.as_object().ok_or("invalid_receipt")?.clone());
        let receipt = receipt.to_string();
        job.receipt_sha256 = Some(sha256(receipt.as_bytes()));
        job.availability = Some("retained".into());
        job.code = Some(code.into());
        self.save(job, state, code)?;
        self.db.run(
            "UPDATE jobs SET token=NULL,project=NULL,receipt=?,expires=unixepoch()+604800 WHERE key=?",
            &[Blob(receipt.as_bytes()), Text(&job.key)],
        )?;
        self.db.run("DELETE FROM job_inputs WHERE key=?", &[Text(&job.key)])?;
        if let Ok(outputs) = validated {
            A::store_cas(&self.db, &self.cas, &job.key, &outputs)?;
        }
        let unfinished_delta = if was_unfinished { -1 } else { 0 };
        self.adjust_accounting(unfinished_delta, stored_bytes as isize, receipt.len() as isize, 0)?;
        Ok(())
    }

    fn get_bounded(
        &self,
        key: &str,
        hash: &str,
        role: &str,
        mem: Option<&Arc<MemoryBudget>>,
    ) -> Result<(Reply, Option<OwnedMemoryGuard>)> {
        let job = self.job(key)?;
        if job.receipt_sha256.as_deref() != Some(hash) {
            return Err("receipt_mismatch");
        }
        if role == "receipt" {
            let len_row = self.db.one("SELECT length(receipt) FROM jobs WHERE key=?", &[Text(key)])?;
            let receipt_len = parse_usize(&len_row, 0)?;
            if receipt_len == 0 || receipt_len > MAX_HEADER {
                return Err("integrity_lost");
            }
            let guard = match mem {
                Some(budget) => Some(budget.reserve_owned(receipt_len)?),
                None => None,
            };
            let bytes = self.db.one("SELECT receipt FROM jobs WHERE key=?", &[Text(key)])?.into_blob()?;
            if bytes.len() != receipt_len || sha256(&bytes) != hash {
                return Err("integrity_lost");
            }
            return Ok((Reply(json!({"role":role,"sha256":hash,"bytes":bytes.len()}), bytes), guard));
        }
        let bytes = self.db.one("SELECT receipt FROM jobs WHERE key=?", &[Text(key)])?.into_blob()?;
        if sha256(&bytes) != hash {
            return Err("integrity_lost");
        }
        if job.availability.as_deref() == Some("expired") {
            return Err("artifact_expired");
        }
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| "integrity_lost")?;
        let desc = value["artifacts"]
            .as_array()
            .ok_or("integrity_lost")?
            .iter()
            .find(|a| a["role"] == role)
            .ok_or("unknown_role")?;
        let expected_bytes = desc["bytes"].as_u64().ok_or("integrity_lost")?;
        if expected_bytes == 0 || expected_bytes > A::WIRE.output as u64 {
            return Err("integrity_lost");
        }
        // Reserve artifact result bytes BEFORE loading the BLOB/CAS object; the
        // returned guard travels with the reply until the final socket/stdio write.
        let guard = match mem {
            Some(budget) => Some(budget.reserve_owned(expected_bytes as usize)?),
            None => None,
        };
        let data = A::fetch_cas(&self.db, &self.cas, key, role)?;
        if desc["sha256"] != sha256(&data) || desc["bytes"] != data.len() {
            return Err("integrity_lost");
        }
        Ok((Reply(desc.clone(), data), guard))
    }

    fn recover(&self) -> Result<()> {
        self.db.transaction(|| {
            let rows = self.db.run(
                "SELECT key FROM jobs WHERE receipt IS NULL AND state IN ('running','cancelling')",
                &[],
            )?;
            if rows.is_empty() {
                return Ok(());
            }
            for row in rows {
                let mut job = self.job(row.text(0)?)?;
                if job.state == "cancelling" {
                    self.terminal(&mut job, Err("cancelled"))?;
                } else if job.execution >= 2 {
                    self.terminal(&mut job, Err("owner_lost"))?;
                } else {
                    self.db.run("UPDATE jobs SET token=NULL WHERE key=?", &[Text(&job.key)])?;
                    self.save(&mut job, "queued", "owner_lost")?;
                }
            }
            Ok(())
        })
    }

    /// Drain at most `batch` aged uploads and `batch` expired jobs in one transaction
    /// without locking out concurrent lookups across a large backlog, then reclaim
    /// unreferenced CAS objects and run `PRAGMA incremental_vacuum(256)` outside the tx.
    pub fn collect_batch(&self, batch: usize) -> Result<usize> {
        let clamped = batch.clamp(1, 256);
        let cap = clamped.to_string();
        let processed = self.db.transaction(|| {
            let deleted_uploads = self.db.run(
                "DELETE FROM uploads
                 WHERE rowid IN (
                     SELECT rowid FROM uploads
                     WHERE staged <= unixepoch() - 3600
                       AND NOT EXISTS (SELECT 1 FROM job_inputs WHERE hash = uploads.hash)
                       AND NOT EXISTS (
                           SELECT 1 FROM jobs
                           WHERE receipt IS NULL AND
                                 (project = uploads.hash OR json_extract(snapshot, '$.manifestSha256') = uploads.hash)
                       )
                     ORDER BY staged ASC, rowid ASC
                     LIMIT ?
                 )
                 RETURNING CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END",
                &[Text(&cap)],
            )?;
            let mut freed_staging = 0usize;
            for row in &deleted_uploads {
                freed_staging = freed_staging.checked_add(parse_usize(row, 0)?).ok_or("journal_error")?;
            }
            let rows = self.db.run(
                "SELECT key FROM jobs
                 WHERE expires IS NOT NULL AND expires <= unixepoch()
                 ORDER BY expires ASC, rowid ASC LIMIT ?",
                &[Text(&cap)],
            )?;
            let count = rows.len();
            let mut reclaimed = 0usize;
            for row in rows {
                let mut job = self.job(row.text(0)?)?;
                reclaimed += A::expire_cas(&self.db, &job.key)?;
                self.db.run("UPDATE jobs SET expires=NULL WHERE key=?", &[Text(&job.key)])?;
                job.availability = Some("expired".into());
                let state = job.state.clone();
                self.save(&mut job, &state, "expired")?;
            }
            if reclaimed > 0 || freed_staging > 0 {
                self.adjust_accounting(0, -(reclaimed as isize), 0, -(freed_staging as isize))?;
            }
            Ok(count.max(deleted_uploads.len()))
        })?;
        if processed > 0 {
            self.cas.gc_unreferenced(&self.db, clamped)?;
            self.db.incremental_vacuum(INCREMENTAL_VACUUM_PAGES)?;
        }
        Ok(processed)
    }

    pub fn collect(&self) -> Result<()> {
        self.collect_batch(64).map(|_| ())
    }

    pub fn handle(&self, op: Op, pins: Option<&A::Pins>, caps: &Value) -> Result<Reply> {
        self.handle_bounded(op, pins, caps, None).map(|(reply, _)| reply)
    }

    /// Execute one operation assuming the caller already holds an active `BEGIN IMMEDIATE`
    /// transaction (and per-op `SAVEPOINT op_i`). Returns `(reply, guard, evicted_cas_count)`.
    #[allow(clippy::too_many_arguments)]
    fn handle_in_tx(
        &self,
        op: Op,
        pins: Option<&A::Pins>,
        caps: &Value,
        mem: Option<&Arc<MemoryBudget>>,
        cas_prestaged: bool,
        cached_disk: Option<u64>,
        cached_waiting: &mut usize,
    ) -> Result<(Reply, Option<OwnedMemoryGuard>, usize)> {
        match op {
            Op::Capabilities => Ok((caps.clone().into(), None, 0)),
            Op::Lookup(k) => Ok((json!(self.job(&k)?).into(), None, 0)),
            Op::Get(k, h, r) => {
                let (reply, guard) = self.get_bounded(&k, &h, &r, mem)?;
                Ok((reply, guard, 0))
            }
            Op::Put(put, data) => {
                let use_cas =
                    cas_prestaged || (A::CAS_ENABLED && put.kind != "manifest" && put.bytes >= A::CAS_THRESHOLD);
                let len_i64 = i64::try_from(put.bytes).map_err(|_| "storage_pressure")?;
                let args = [Text(&put.kind), Text(&put.sha256)];
                let existing = self.db.run(
                    "SELECT CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END
                     FROM uploads WHERE kind=? AND hash=?",
                    &args,
                )?;
                if let Some(row) = existing.first() {
                    if parse_usize(row, 0)? != put.bytes {
                        return Err("integrity_lost");
                    }
                    self.db.run(
                        "UPDATE uploads SET staged=unixepoch()
                         WHERE kind=? AND hash=? AND staged <= unixepoch() - 300",
                        &args,
                    )?;
                    self.db.run("DELETE FROM upload_usage WHERE kind=? AND hash=?", &args)?;
                    return Ok((json!(put).into(), None, 0));
                }

                let acc = read_accounting(&self.db)?;
                let projected = acc.staging_bytes.checked_add(put.bytes).ok_or("storage_pressure")?;
                let (evicted_bytes, evicted_count) = if projected > A::STAGING {
                    self.evict_lru_uploads_tx(projected - A::STAGING)?
                } else {
                    (0, 0)
                };

                if use_cas {
                    self.db.run(
                        "INSERT OR IGNORE INTO cas_objects(sha256, bytes) VALUES(?, ?)",
                        &[Text(&put.sha256), Int(len_i64)],
                    )?;
                    self.db.run(
                        "INSERT OR IGNORE INTO uploads(kind,hash,data,storage,cas_sha256,bytes)
                         VALUES(?,?,?,'cas',?,?)",
                        &[
                            Text(&put.kind),
                            Text(&put.sha256),
                            Blob(&[]),
                            Text(&put.sha256),
                            Int(len_i64),
                        ],
                    )?;
                    if self.db.changes() == 1 {
                        let staging_delta = put.bytes as isize - evicted_bytes as isize;
                        self.adjust_accounting(0, 0, 0, staging_delta)?;
                    }
                } else {
                    self.db.run(
                        "INSERT OR IGNORE INTO uploads(kind,hash,data,storage,cas_sha256,bytes)
                         VALUES(?,?,?,'inline',NULL,?)",
                        &[Text(&put.kind), Text(&put.sha256), Blob(&data), Int(len_i64)],
                    )?;
                    let staging_delta = put.bytes as isize - evicted_bytes as isize;
                    self.adjust_accounting(0, 0, 0, staging_delta)?;
                }
                Ok((json!(put).into(), None, evicted_count))
            }
            Op::Submit(k, h, labels) => {
                labels.check()?;
                Ok((
                    json!(self.intent_with_batch_ctx(
                        k,
                        h,
                        Some(labels),
                        pins,
                        cached_disk,
                        Some(cached_waiting),
                    )?)
                    .into(),
                    None,
                    0,
                ))
            }
            Op::Cancel(k, h) => Ok((
                json!(self.intent_with_batch_ctx(
                    k,
                    h,
                    None,
                    pins,
                    cached_disk,
                    Some(cached_waiting),
                )?)
                .into(),
                None,
                0,
            )),
            Op::Ack(k, h) => {
                let mut job = self.job(&k)?;
                if job.receipt_sha256.as_ref() != Some(&h) {
                    return Err("receipt_mismatch");
                }
                if job.availability.as_deref() == Some("retained") {
                    job.availability = Some("acknowledged".into());
                    self.db.run("UPDATE jobs SET expires=unixepoch()+3600 WHERE key=?", &[Text(&k)])?;
                    let state = job.state.clone();
                    self.save(&mut job, &state, "acknowledged")?;
                }
                Ok((json!(job).into(), None, 0))
            }
        }
    }

    /// Group-commit batcher (`BULK`): coalesces up to `MAX_GROUP_COMMIT_BATCH` (`B <= 64`)
    /// operations into a single `BEGIN IMMEDIATE ... COMMIT` transaction with `SAVEPOINT op_i`
    /// per-operation isolation.
    ///
    /// Replies are buffered in memory and returned strictly AFTER `COMMIT` succeeds; if `COMMIT`
    /// fails, the transaction rolls back and every pending `Ok` outcome becomes the commit error.
    pub fn handle_batch(
        &self,
        ops: Vec<Op>,
        pins: Option<&A::Pins>,
        caps: &Value,
        mem: Option<&Arc<MemoryBudget>>,
    ) -> Vec<Result<(Reply, Option<OwnedMemoryGuard>)>> {
        self.handle_batch_internal(ops, pins, caps, mem, false)
    }

    /// Same as `handle_batch`, optionally injecting a `COMMIT` failure before final commit
    /// to verify zero committed rows and zero false `Ok` replies on commit failure.
    pub fn handle_batch_with_commit_fault(
        &self,
        ops: Vec<Op>,
        pins: Option<&A::Pins>,
        caps: &Value,
        mem: Option<&Arc<MemoryBudget>>,
        fail_commit: bool,
    ) -> Vec<Result<(Reply, Option<OwnedMemoryGuard>)>> {
        self.handle_batch_internal(ops, pins, caps, mem, fail_commit)
    }

    fn handle_batch_internal(
        &self,
        ops: Vec<Op>,
        pins: Option<&A::Pins>,
        caps: &Value,
        mem: Option<&Arc<MemoryBudget>>,
        fail_commit: bool,
    ) -> Vec<Result<(Reply, Option<OwnedMemoryGuard>)>> {
        if ops.is_empty() {
            return Vec::new();
        }
        let mut all_results = Vec::with_capacity(ops.len());
        let mut iter = ops.into_iter();
        loop {
            let chunk: Vec<Op> = iter.by_ref().take(MAX_GROUP_COMMIT_BATCH).collect();
            if chunk.is_empty() {
                break;
            }
            all_results.extend(self.execute_group_commit_chunk(chunk, pins, caps, mem, fail_commit));
        }
        all_results
    }

    fn execute_group_commit_chunk(
        &self,
        chunk: Vec<Op>,
        pins: Option<&A::Pins>,
        caps: &Value,
        mem: Option<&Arc<MemoryBudget>>,
        fail_commit: bool,
    ) -> Vec<Result<(Reply, Option<OwnedMemoryGuard>)>> {
        let len = chunk.len();
        // Phase 1: pre-validate `Put` payloads and stage CAS blobs to disk BEFORE `BEGIN IMMEDIATE`.
        enum PreparedOp {
            Ready { op: Op, cas_prestaged: bool },
            Failed(&'static str),
        }
        let mut prepared = Vec::with_capacity(len);
        let mut has_write = false;

        for op in chunk {
            match op {
                Op::Put(put, data) => {
                    if data.len() != put.bytes || sha256(&data) != put.sha256 {
                        prepared.push(PreparedOp::Failed("digest_mismatch"));
                        continue;
                    }
                    let valid = if put.kind == "manifest" {
                        A::parse(&data).map(|_| ())
                    } else {
                        self.adapter.validate(&put, &data)
                    };
                    if let Err(code) = valid {
                        prepared.push(PreparedOp::Failed(code));
                        continue;
                    }
                    if data.len() > A::STAGING {
                        prepared.push(PreparedOp::Failed("storage_pressure"));
                        continue;
                    }
                    let use_cas =
                        A::CAS_ENABLED && put.kind != "manifest" && data.len() >= A::CAS_THRESHOLD;
                    if use_cas {
                        let need_stage = self
                            .cas
                            .object_path(&put.sha256)
                            .and_then(|p| crate::cas_os::verify_immutable_file(&p, data.len() as u64))
                            .is_err();
                        if need_stage
                            && let Err(code) = self.cas.stage_bytes(&data, Some(&put.sha256))
                        {
                            prepared.push(PreparedOp::Failed(code));
                            continue;
                        }
                        has_write = true;
                        prepared.push(PreparedOp::Ready {
                            op: Op::Put(put, Vec::new()),
                            cas_prestaged: true,
                        });
                    } else {
                        has_write = true;
                        prepared.push(PreparedOp::Ready {
                            op: Op::Put(put, data),
                            cas_prestaged: false,
                        });
                    }
                }
                Op::Submit(..) | Op::Cancel(..) | Op::Ack(..) => {
                    has_write = true;
                    prepared.push(PreparedOp::Ready { op, cas_prestaged: false });
                }
                read_op @ (Op::Capabilities | Op::Lookup(..) | Op::Get(..)) => {
                    prepared.push(PreparedOp::Ready { op: read_op, cas_prestaged: false });
                }
            }
        }

        // Fast path: read-only / pre-failed batch needs no SQLite write transaction.
        if !has_write {
            return prepared
                .into_iter()
                .map(|p| match p {
                    PreparedOp::Failed(code) => Err(code),
                    PreparedOp::Ready { op, .. } => self.handle_bounded(op, pins, caps, mem),
                })
                .collect();
        }

        // Phase 2: single `BEGIN IMMEDIATE ... COMMIT` with per-op `SAVEPOINT op_i`.
        let cached_disk = available_bytes(&self.data_dir).ok();
        if let Err(code) = self.db.run("BEGIN IMMEDIATE", &[]) {
            return (0..len).map(|_| Err(code)).collect();
        }

        let mut cached_waiting = match self
            .db
            .one("SELECT count(*) FROM jobs WHERE state='queued'", &[])
            .and_then(|r| parse_usize(&r, 0))
        {
            Ok(n) => n,
            Err(code) => {
                let _ = self.db.run("ROLLBACK", &[]);
                return (0..len).map(|_| Err(code)).collect();
            }
        };
        let mut results: Vec<Result<(Reply, Option<OwnedMemoryGuard>)>> = Vec::with_capacity(len);
        let mut evicted_total = 0usize;

        for item in prepared {
            match item {
                PreparedOp::Failed(code) => results.push(Err(code)),
                PreparedOp::Ready { op, cas_prestaged } => {
                    if let Err(sp_err) = self.db.run("SAVEPOINT op_i", &[]) {
                        results.push(Err(sp_err));
                        continue;
                    }
                    let waiting_snapshot = cached_waiting;
                    match self.handle_in_tx(
                        op,
                        pins,
                        caps,
                        mem,
                        cas_prestaged,
                        cached_disk,
                        &mut cached_waiting,
                    ) {
                        Ok((reply, guard, evicted)) => {
                            if let Err(rel_err) = self.db.run("RELEASE SAVEPOINT op_i", &[]) {
                                let _ = self.db.run("ROLLBACK TO SAVEPOINT op_i", &[]);
                                let _ = self.db.run("RELEASE SAVEPOINT op_i", &[]);
                                cached_waiting = waiting_snapshot;
                                drop(guard);
                                results.push(Err(rel_err));
                            } else {
                                evicted_total = evicted_total.saturating_add(evicted);
                                results.push(Ok((reply, guard)));
                            }
                        }
                        Err(code) => {
                            let _ = self.db.run("ROLLBACK TO SAVEPOINT op_i", &[]);
                            let _ = self.db.run("RELEASE SAVEPOINT op_i", &[]);
                            cached_waiting = waiting_snapshot;
                            results.push(Err(code));
                        }
                    }
                }
            }
        }

        let commit_res = if fail_commit {
            Err("storage_pressure")
        } else {
            self.db.run("COMMIT", &[]).map(|_| ())
        };

        if let Err(commit_err) = commit_res {
            let _ = self.db.run("ROLLBACK", &[]);
            return results
                .into_iter()
                .map(|r| match r {
                    Ok((_, guard)) => {
                        drop(guard);
                        Err(commit_err)
                    }
                    Err(code) => Err(code),
                })
                .collect();
        }

        // Strictly post-COMMIT: reclaim any evicted CAS files, then return buffered replies.
        if evicted_total > 0 {
            let _ = self.cas.gc_unreferenced(&self.db, evicted_total.clamp(1, 256));
        }
        results
    }

    pub fn handle_bounded(
        &self,
        op: Op,
        pins: Option<&A::Pins>,
        caps: &Value,
        mem: Option<&Arc<MemoryBudget>>,
    ) -> Result<(Reply, Option<OwnedMemoryGuard>)> {
        match op {
            Op::Capabilities => Ok((caps.clone().into(), None)),
            Op::Lookup(k) => Ok((json!(self.job(&k)?).into(), None)),
            Op::Get(k, h, r) => self.get_bounded(&k, &h, &r, mem),
            Op::Put(p, bytes) => Ok((self.put(p, bytes)?, None)),
            Op::Submit(k, h, labels) => self.db.transaction(|| {
                labels.check()?;
                Ok((json!(self.intent(k, h, Some(labels), pins)?).into(), None))
            }),
            Op::Cancel(k, h) => self.db.transaction(|| Ok((json!(self.intent(k, h, None, pins)?).into(), None))),
            Op::Ack(k, h) => self.db.transaction(|| {
                let mut job = self.job(&k)?;
                if job.receipt_sha256.as_ref() != Some(&h) {
                    return Err("receipt_mismatch");
                }
                if job.availability.as_deref() == Some("retained") {
                    job.availability = Some("acknowledged".into());
                    self.db.run("UPDATE jobs SET expires=unixepoch()+3600 WHERE key=?", &[Text(&k)])?;
                    let state = job.state.clone();
                    self.save(&mut job, &state, "acknowledged")?;
                }
                Ok((json!(job).into(), None))
            }),
        }
    }
}

pub(crate) fn is_pin_error(code: &str) -> bool {
    matches!(code, "pin_mismatch" | "worker_mismatch" | "pack_missing" | "profile_unapproved")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Scratch;
    use crate::sqlite::AutoVacuum;

    const TEST_WIRE: Wire = Wire {
        uploads: &[("blob", 2048), ("aux", 2048)],
        roles: &["alpha", "beta"],
        output: 64,
    };

    #[derive(Default)]
    struct TestAdapter {
        max_history: Option<usize>,
    }

    impl Adapter for TestAdapter {
        type Manifest = String;
        type Pins = ();
        type Outputs = Vec<(String, Vec<u8>)>;
        const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS test_artifacts(
            key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
        const STAGING: usize = 4096;
        const WIRE: Wire = TEST_WIRE;
        const MAX_ARTIFACT_FILE: usize = 40;

        fn parse(data: &[u8]) -> Result<String> {
            let v: Value = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
            v["blob"].as_str().map(str::to_owned).ok_or("bad_manifest")
        }
        fn validate(&self, _: &Put, _: &[u8]) -> Result<()> { Ok(()) }
        fn inputs(m: &String) -> Vec<(&str, &str, usize)> {
            let mut parts = m.splitn(2, ':');
            let hash = parts.next().unwrap();
            let len = parts.next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(4);
            vec![("blob", hash, len)]
        }
        fn check(_: &(), _: &String) -> Result<()> { Ok(()) }
        fn receipt(_: Option<&String>) -> Value { json!({"kind":"test.v1"}) }
        fn artifacts(output: &Self::Outputs) -> Vec<(&str, &[u8])> {
            output.iter().map(|(r, d)| (r.as_str(), d.as_slice())).collect()
        }
        fn store(db: &Db, key: &str, output: &Self::Outputs) -> Result<()> {
            for (role, data) in output {
                db.run("INSERT INTO test_artifacts VALUES(?,?,?)", &[Text(key), Text(role), Blob(data)])?;
            }
            Ok(())
        }
        fn fetch(db: &Db, key: &str, role: &str) -> Result<Vec<u8>> {
            db.one("SELECT data FROM test_artifacts WHERE key=? AND role=?", &[Text(key), Text(role)])?
                .into_blob()
        }
        fn retained_bytes(db: &Db) -> Result<usize> {
            let row = db.one("SELECT coalesce(sum(length(data)),0) FROM test_artifacts", &[])?;
            row.text(0)?.parse::<usize>().map_err(|_| "journal_error")
        }
        fn reserve(&self, _db: &Db, acc: Accounting, _disk: u64, _cancel: bool) -> Result<()> {
            if let Some(limit) = self.max_history
                && acc.history_bytes + (acc.unfinished_jobs + 1) * 512 > limit
            {
                return Err("history_exhausted");
            }
            Ok(())
        }
        fn expire(db: &Db, key: &str) -> Result<usize> {
            let row = db.one("SELECT coalesce(sum(length(data)),0) FROM test_artifacts WHERE key=?", &[Text(key)])?;
            let bytes = row.text(0)?.parse::<usize>().map_err(|_| "journal_error")?;
            db.run("DELETE FROM test_artifacts WHERE key=?", &[Text(key)])?;
            Ok(bytes)
        }
    }

    fn stage(j: &Journal<TestAdapter>) -> String {
        let blob = b"1234";
        let bh = sha256(blob);
        let manifest = serde_json::to_vec(&json!({"blob": bh})).unwrap();
        let mh = sha256(&manifest);
        j.handle(Op::Put(Put { kind: "blob".into(), sha256: bh, bytes: blob.len() }, blob.to_vec()), None, &Value::Null).unwrap();
        j.handle(Op::Put(Put { kind: "manifest".into(), sha256: mh.clone(), bytes: manifest.len() }, manifest), None, &Value::Null).unwrap();
        mh
    }

    #[test]
    fn split_sql_handles_triggers_and_case_blocks() {
        let stmts = split_sql_statements(include_str!("schema.sql"));
        assert!(stmts.iter().any(|s| s.starts_with("CREATE TRIGGER IF NOT EXISTS cas_uploads_ref_inc")));
        assert!(stmts.iter().any(|s| s.starts_with("CREATE TRIGGER IF NOT EXISTS cas_artifacts_ref_dec")));
    }

    #[test]
    fn publish_rejects_wrong_missing_duplicate_and_oversized_roles_with_zero_artifacts() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let j = Journal::<TestAdapter>::open(dir.path(), 8).unwrap();
        let mh = stage(&j);

        type BadCase = (&'static str, Vec<(String, Vec<u8>)>, &'static str);
        let bad_cases: Vec<BadCase> = vec![
            ("missing_role", vec![("alpha".into(), b"ok".to_vec())], "invalid_output"),
            ("duplicate_role", vec![("alpha".into(), b"a".to_vec()), ("alpha".into(), b"b".to_vec())], "invalid_output"),
            ("foreign_role", vec![("alpha".into(), b"a".to_vec()), ("gamma".into(), b"b".to_vec())], "invalid_output"),
            ("empty_role", vec![("alpha".into(), vec![]), ("beta".into(), b"b".to_vec())], "resource_limit"),
            ("per_file_overflow", vec![("alpha".into(), vec![1u8; 41]), ("beta".into(), b"b".to_vec())], "resource_limit"),
            ("aggregate_overflow", vec![("alpha".into(), vec![1u8; 35]), ("beta".into(), vec![2u8; 35])], "resource_limit"),
        ];
        for (key, outputs, expected_code) in bad_cases {
            j.handle(Op::Submit(key.into(), mh.clone(), Labels::default()), Some(&()), &Value::Null).unwrap();
            let claim = j.claim(&()).unwrap().unwrap();
            assert_eq!(claim.key, key);
            // Stale token is rejected first without publishing anything.
            assert_eq!(j.finish(key, "wrong-token", Ok(outputs.clone())), Err("stale_execution"));
            // Real token converts invalid output into a stable failed receipt with zero artifacts.
            j.finish(key, &claim.token, Ok(outputs)).unwrap();
            let snap = j.handle(Op::Lookup(key.into()), None, &Value::Null).unwrap().0;
            assert_eq!(snap["state"], "failed", "{key}");
            assert_eq!(snap["code"], expected_code, "{key}");
            let rhash = snap["receiptSha256"].as_str().unwrap();
            let rbytes = j.handle(Op::Get(key.into(), rhash.into(), "receipt".into()), None, &Value::Null).unwrap().1;
            let receipt: Value = serde_json::from_slice(&rbytes).unwrap();
            assert_eq!(receipt["artifacts"], json!([]), "{key}");
            assert_eq!(j.accounting().unwrap().retained_bytes, 0, "{key}");
            assert_eq!(j.accounting().unwrap(), j.recount().unwrap(), "{key}");
        }

        // Valid publication succeeds and tracks exact retained bytes.
        j.handle(Op::Submit("good".into(), mh, Labels::default()), Some(&()), &Value::Null).unwrap();
        let claim = j.claim(&()).unwrap().unwrap();
        j.finish("good", &claim.token, Ok(vec![("alpha".into(), b"hello".to_vec()), ("beta".into(), b"world!".to_vec())])).unwrap();
        assert_eq!(j.accounting().unwrap().retained_bytes, 11);
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
    }

    #[test]
    fn gc_drains_large_expiry_backlog_in_bounded_batches_and_preserves_accounting() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let j = Journal::<TestAdapter>::open(dir.path(), 128).unwrap();
        let mh = stage(&j);
        for i in 0..80 {
            let key = format!("job-{i:03}");
            j.handle(Op::Submit(key.clone(), mh.clone(), Labels::default()), Some(&()), &Value::Null).unwrap();
            let claim = j.claim(&()).unwrap().unwrap();
            j.finish(&key, &claim.token, Ok(vec![("alpha".into(), b"aaaa".to_vec()), ("beta".into(), b"bbbb".to_vec())])).unwrap();
        }
        assert_eq!(j.accounting().unwrap().retained_bytes, 80 * 8);
        j.db.run("UPDATE jobs SET expires = unixepoch() - 10", &[]).unwrap();

        let first = j.collect_batch(64).unwrap();
        assert_eq!(first, 64);
        assert_eq!(j.accounting().unwrap().retained_bytes, 16 * 8);
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
        // Lookups still succeed between batches.
        let s0 = j.handle(Op::Lookup("job-000".into()), None, &Value::Null).unwrap().0;
        assert_eq!(s0["availability"], "expired");
        let s79 = j.handle(Op::Lookup("job-079".into()), None, &Value::Null).unwrap().0;
        assert_eq!(s79["availability"], "retained");

        let second = j.collect_batch(64).unwrap();
        assert_eq!(second, 16);
        assert_eq!(j.accounting().unwrap().retained_bytes, 0);
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
    }

    #[test]
    fn history_exhaustion_blocks_new_keys_while_existing_work_completes() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let mut j = Journal::<TestAdapter>::open(dir.path(), 4).unwrap();
        let mh = stage(&j);
        j.handle(Op::Submit("inflight".into(), mh.clone(), Labels::default()), Some(&()), &Value::Null).unwrap();
        let claim = j.claim(&()).unwrap().unwrap();
        // Force history budget tight enough to reject any fresh key.
        j.adapter.max_history = Some(j.accounting().unwrap().history_bytes + 256);
        assert_eq!(
            j.handle(Op::Submit("fresh".into(), mh.clone(), Labels::default()), Some(&()), &Value::Null).err(),
            Some("history_exhausted")
        );
        // Existing in-flight job can still finish, be looked up, fetched, and ACKed!
        j.finish("inflight", &claim.token, Ok(vec![("alpha".into(), b"aa".to_vec()), ("beta".into(), b"bb".to_vec())])).unwrap();
        let snap = j.handle(Op::Lookup("inflight".into()), None, &Value::Null).unwrap().0;
        let rhash = snap["receiptSha256"].as_str().unwrap();
        j.handle(Op::Ack("inflight".into(), rhash.into()), None, &Value::Null).unwrap();
        assert_eq!(j.handle(Op::Submit("inflight".into(), mh, Labels::default()), Some(&()), &Value::Null).unwrap().0["availability"], "acknowledged");
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
    }

    fn put_upload(j: &Journal<TestAdapter>, kind: &str, data: &[u8]) -> Result<Reply> {
        j.handle(
            Op::Put(Put { kind: kind.into(), sha256: sha256(data), bytes: data.len() }, data.to_vec()),
            None,
            &Value::Null,
        )
    }

    fn stage_blob(j: &Journal<TestAdapter>, data: &[u8]) -> Result<String> {
        let bh = sha256(data);
        let manifest = serde_json::to_vec(&json!({"blob": format!("{bh}:{}", data.len())})).unwrap();
        let mh = sha256(&manifest);
        put_upload(j, "blob", data)?;
        put_upload(j, "manifest", &manifest)?;
        Ok(mh)
    }

    #[test]
    fn space_evicts_consumed_uploads_in_lru_order_and_protects_pending_reput_and_legacy() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let j = Journal::<TestAdapter>::open(dir.path(), 8).unwrap();

        // 1. Three sequential 1800-byte blobs inside STAGING=4096 (3*1800 = 5400 > 4096).
        let b1 = vec![b'1'; 1800];
        let b2 = vec![b'2'; 1800];
        let b3 = vec![b'3'; 1800];

        let m1 = stage_blob(&j, &b1).unwrap();
        j.handle(Op::Submit("k1".into(), m1, Labels::default()), Some(&()), &Value::Null).unwrap();
        let c1 = j.claim(&()).unwrap().unwrap();
        j.finish("k1", &c1.token, Ok(vec![("alpha".into(), b"a".to_vec()), ("beta".into(), b"b".to_vec())])).unwrap();
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());

        let m2 = stage_blob(&j, &b2).unwrap();
        j.handle(Op::Submit("k2".into(), m2, Labels::default()), Some(&()), &Value::Null).unwrap();
        let c2 = j.claim(&()).unwrap().unwrap();
        j.finish("k2", &c2.token, Ok(vec![("alpha".into(), b"a".to_vec()), ("beta".into(), b"b".to_vec())])).unwrap();
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());

        // Staging b3 must deterministically evict oldest consumed b1 (and its manifest if needed),
        // keeping b2 intact and accounting exact.
        let m3 = stage_blob(&j, &b3).unwrap();
        j.handle(Op::Submit("k3".into(), m3, Labels::default()), Some(&()), &Value::Null).unwrap();
        let c3 = j.claim(&()).unwrap().unwrap();
        j.finish("k3", &c3.token, Ok(vec![("alpha".into(), b"a".to_vec()), ("beta".into(), b"b".to_vec())])).unwrap();
        assert!(j.upload("blob", &sha256(&b1)).is_err(), "oldest consumed b1 should have been evicted");
        assert!(j.upload("blob", &sha256(&b2)).is_ok(), "newer consumed b2 should remain");
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());

        // 2. Re-put interleaving: b2 is the oldest remaining consumed blob. Re-putting b2
        // within the 300s coalescing window MUST restore its pending protection so staging
        // b4 evicts b3 instead of b2!
        put_upload(&j, "blob", &b2).unwrap();
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
        let b4 = vec![b'4'; 1800];
        put_upload(&j, "blob", &b4).unwrap();
        assert!(j.upload("blob", &sha256(&b2)).is_ok(), "re-put b2 must be protected from eviction");
        assert!(j.upload("blob", &sha256(&b3)).is_err(), "consumed b3 should be evicted instead");
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());

        // 3. Saturated protected bytes (both b2 and b4 are pending/unsubmitted = 3600B) MUST
        // refuse a third 1800B upload with storage_pressure without evicting either pending blob.
        let b5 = vec![b'5'; 1800];
        assert_eq!(put_upload(&j, "blob", &b5).err(), Some("storage_pressure"));
        assert!(j.upload("blob", &sha256(&b2)).is_ok());
        assert!(j.upload("blob", &sha256(&b4)).is_ok());
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());

        // 4. Reopen and verify accounting == recount across restart.
        drop(j);
        let j = Journal::<TestAdapter>::open(dir.path(), 8).unwrap();
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
        assert!(j.upload("blob", &sha256(&b2)).is_ok());
        assert!(j.upload("blob", &sha256(&b4)).is_ok());
    }

    #[test]
    fn space_protects_live_manifest_legacy_project_and_duplicate_kind_digests() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let j = Journal::<TestAdapter>::open(dir.path(), 8).unwrap();

        // Stage identical bytes under two kinds ("blob" and "aux"): each distinct (kind, hash)
        // is charged once and BOTH are conservatively protected while a live job references hash.
        let shared = vec![b'x'; 1400];
        let sh = sha256(&shared);
        let m_live = stage_blob(&j, &shared).unwrap();
        put_upload(&j, "aux", &shared).unwrap();
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
        j.handle(Op::Submit("live".into(), m_live.clone(), Labels::default()), Some(&()), &Value::Null).unwrap();
        // Also simulate a legacy unfinished job row protecting a consumed upload via `jobs.project`.
        let legacy = vec![b'l'; 1000];
        let lh = sha256(&legacy);
        let ml = stage_blob(&j, &legacy).unwrap();
        j.handle(Op::Submit("legacy-done".into(), ml, Labels::default()), Some(&()), &Value::Null).unwrap();
        let cl = j.claim(&()).unwrap().unwrap();
        assert_eq!(cl.key, "live");
        // Finish a second job on `legacy` so `legacy` enters `upload_usage`, then attach a
        // synthetic legacy unfinished row pointing `jobs.project = lh`.
        let cl2 = j.claim(&()).unwrap().unwrap();
        assert_eq!(cl2.key, "legacy-done");
        j.finish("legacy-done", &cl2.token, Ok(vec![("alpha".into(), b"a".to_vec()), ("beta".into(), b"b".to_vec())])).unwrap();
        j.db.run(
            "INSERT INTO jobs(key,snapshot,project) VALUES('legacy-v1',json_object('jobId','leg1','state','queued','manifestSha256','none'),?)",
            &[Text(&lh)],
        ).unwrap();

        // Now staging bytes = 1400 + 1400 + 1000 + 2 manifests (~180B) ~ 3980B, ALL protected!
        // Attempting to stage 1000B more must fail with storage_pressure and evict nothing.
        assert_eq!(put_upload(&j, "blob", &vec![b'z'; 1000]).err(), Some("storage_pressure"));
        assert!(j.upload("blob", &sh).is_ok());
        assert!(j.upload("aux", &sh).is_ok());
        assert!(j.upload("manifest", &m_live).is_ok());
        assert!(j.upload("blob", &lh).is_ok());
        assert_eq!(j.accounting().unwrap().staging_bytes, j.recount().unwrap().staging_bytes);
    }

    #[test]
    fn space_migrates_v1_schema_refuses_future_version_and_batches_upload_gc() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        // Create a genuine legacy 4096 B v1 database (version=1, 4-col accounting, full indexes).
        let db_path = dir.path().canonicalize().unwrap().join("journal.sqlite3");
        {
            let v1_opts = DbOptions {
                page_size_new: 4096,
                auto_vacuum_new: AutoVacuum::None,
                fullfsync: false,
                wal_autocheckpoint_pages: 1000,
            };
            let db = Db::open_with_options(&db_path, v1_opts).unwrap();
            db.run("CREATE TABLE identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1), authority TEXT NOT NULL, version INTEGER NOT NULL)", &[]).unwrap();
            db.run("CREATE TABLE uploads(kind TEXT NOT NULL, hash TEXT NOT NULL, data BLOB NOT NULL, staged INTEGER DEFAULT (unixepoch()), PRIMARY KEY(kind,hash))", &[]).unwrap();
            db.run("CREATE TABLE jobs(key TEXT PRIMARY KEY, snapshot TEXT NOT NULL CHECK(json_valid(snapshot)), id TEXT GENERATED ALWAYS AS (json_extract(snapshot,'$.jobId')) UNIQUE, state TEXT GENERATED ALWAYS AS (json_extract(snapshot,'$.state')), token TEXT, project TEXT, receipt BLOB, expires INTEGER)", &[]).unwrap();
            db.run("CREATE INDEX queue ON jobs(state)", &[]).unwrap();
            db.run("CREATE INDEX retention ON jobs(expires)", &[]).unwrap();
            db.run("CREATE TABLE events(key TEXT REFERENCES jobs(key), revision INTEGER NOT NULL, prior TEXT NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL, at INTEGER DEFAULT (unixepoch()), PRIMARY KEY(key,revision))", &[]).unwrap();
            db.run("CREATE TABLE job_inputs(key TEXT REFERENCES jobs(key), hash TEXT NOT NULL, PRIMARY KEY(key,hash))", &[]).unwrap();
            db.run("CREATE TABLE accounting(singleton INTEGER PRIMARY KEY CHECK(singleton=1), unfinished_jobs INTEGER NOT NULL DEFAULT 0, retained_bytes INTEGER NOT NULL DEFAULT 0, history_bytes INTEGER NOT NULL DEFAULT 0)", &[]).unwrap();
            db.run("INSERT INTO identity VALUES(1,'legacyauth123456',1)", &[]).unwrap();
            let legacy_bytes = b"1234";
            let legacy_hash = sha256(legacy_bytes);
            db.run(
                "INSERT INTO uploads VALUES('blob',?,?,unixepoch())",
                &[Text(&legacy_hash), Blob(legacy_bytes)],
            )
            .unwrap();
        }

        // Opening upgrades v1 -> v3 while keeping existing 4096 B page_size untouched,
        // setting PRAGMA application_id & user_version = 3, and preserving inline uploads.
        let j = Journal::<TestAdapter>::open(dir.path(), 8).unwrap();
        assert_eq!(j.authority, "legacyauth123456");
        assert_eq!(j.db.one("SELECT version FROM identity WHERE singleton=1", &[]).unwrap().text(0).unwrap(), "3");
        assert_eq!(j.db.application_id().unwrap(), JOURNAL_APPLICATION_ID);
        assert_eq!(j.db.user_version().unwrap(), JOURNAL_VERSION);
        assert_eq!(j.db.page_size().unwrap(), 4096, "existing v1 DB must keep 4096 B page_size");
        assert_eq!(j.upload("blob", &sha256(b"1234")).unwrap(), b"1234");
        assert_eq!(j.accounting().unwrap().staging_bytes, 4);
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
        assert!(!j.db.run("SELECT 1 FROM sqlite_schema WHERE name='job_inputs_hash'", &[]).unwrap().is_empty());
        assert!(j.db.run("SELECT 1 FROM upload_usage", &[]).unwrap().is_empty());

        // Verify batched upload GC drains 90 aged uploads in bounded batches of 64 + 26.
        for i in 0..90u32 {
            let h = sha256(&i.to_le_bytes());
            j.db.run(
                "INSERT INTO uploads(kind,hash,data,staged) VALUES('blob',?,?,0)",
                &[Text(&h), Blob(&[1u8; 10])],
            )
            .unwrap();
        }
        drop(j);
        let j = Journal::<TestAdapter>::open(dir.path(), 8).unwrap();
        assert_eq!(j.accounting().unwrap().staging_bytes, 4 + 900);
        assert_eq!(j.collect_batch(64).unwrap(), 64);
        assert_eq!(j.accounting().unwrap().staging_bytes, 4 + 260);
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
        assert_eq!(j.collect_batch(64).unwrap(), 26);
        assert_eq!(j.accounting().unwrap().staging_bytes, 4);
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());

        // Future schema version (>3) must be refused without mutating a single byte.
        j.db.run("UPDATE identity SET version=99 WHERE singleton=1", &[]).unwrap();
        j.db.run("PRAGMA user_version=99", &[]).unwrap();
        j.checkpoint_truncate();
        drop(j);
        let before = fs::read(&db_path).unwrap();
        assert_eq!(Journal::<TestAdapter>::open(dir.path(), 8).err(), Some("unsupported_journal"));
        assert_eq!(fs::read(&db_path).unwrap(), before);
    }

    #[test]
    fn submit_checks_input_metadata_only_and_claim_verifies_digest_under_budget() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let j = Journal::<TestAdapter>::open(dir.path(), 8).unwrap();
        let blob = b"abcd";
        let bh = sha256(blob);

        // Missing input upload fails Submit with missing_input.
        let m_missing = serde_json::to_vec(&json!({"blob": format!("{bh}:4")})).unwrap();
        let mh_missing = sha256(&m_missing);
        j.handle(
            Op::Put(Put { kind: "manifest".into(), sha256: mh_missing.clone(), bytes: m_missing.len() }, m_missing),
            None,
            &Value::Null,
        )
        .unwrap();
        assert_eq!(
            j.handle(Op::Submit("miss".into(), mh_missing, Labels::default()), Some(&()), &Value::Null).err(),
            Some("missing_input")
        );

        // Stage the 4-byte blob, then test size mismatch -> bad_manifest.
        j.handle(
            Op::Put(Put { kind: "blob".into(), sha256: bh.clone(), bytes: blob.len() }, blob.to_vec()),
            None,
            &Value::Null,
        )
        .unwrap();
        let m_bad_size = serde_json::to_vec(&json!({"blob": format!("{bh}:8")})).unwrap();
        let mh_bad_size = sha256(&m_bad_size);
        j.handle(
            Op::Put(Put { kind: "manifest".into(), sha256: mh_bad_size.clone(), bytes: m_bad_size.len() }, m_bad_size),
            None,
            &Value::Null,
        )
        .unwrap();
        assert_eq!(
            j.handle(Op::Submit("badsize".into(), mh_bad_size, Labels::default()), Some(&()), &Value::Null).err(),
            Some("bad_manifest")
        );

        // Corrupt the stored blob bytes (same length = 4): Submit checks metadata only
        // (does NOT load/hash the input BLOB outside MemoryBudget), and claim_bounded
        // enforces MemoryBudget first and catches the tampered digest as integrity_lost.
        let m_ok = serde_json::to_vec(&json!({"blob": format!("{bh}:4")})).unwrap();
        let mh_ok = sha256(&m_ok);
        j.handle(
            Op::Put(Put { kind: "manifest".into(), sha256: mh_ok.clone(), bytes: m_ok.len() }, m_ok),
            None,
            &Value::Null,
        )
        .unwrap();
        j.db.run("UPDATE uploads SET data=? WHERE kind='blob' AND hash=?", &[Blob(b"WXYZ"), Text(&bh)])
            .unwrap();
        let zero_mem = Arc::new(MemoryBudget::new(0));
        assert!(
            j.handle_bounded(
                Op::Submit("tampered".into(), mh_ok, Labels::default()),
                Some(&()),
                &Value::Null,
                Some(&zero_mem),
            )
            .is_ok(),
            "Submit must not load input BLOBs outside MemoryBudget"
        );
        // claim_bounded reserves from MemoryBudget BEFORE reading the BLOB.
        assert_eq!(j.claim_bounded(&(), Some(&zero_mem)).err(), Some("storage_pressure"));
        // With budget available, claim_bounded reads and catches the corrupted BLOB digest.
        let enough_mem = Arc::new(MemoryBudget::new(64));
        assert_eq!(j.claim_bounded(&(), Some(&enough_mem)).err(), Some("integrity_lost"));
        assert_eq!(enough_mem.used(), 0);
    }

    #[test]
    fn group_commit_isolates_mid_batch_savepoint_failures_and_guards_commit_replies() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let j = Journal::<TestAdapter>::open(dir.path(), 128).unwrap();
        let mh = stage(&j);
        let other_mh = sha256(b"other-manifest");

        // Mixed batch: valid submits interleaved with key_conflict, unknown_key ack, and bad digest put.
        let ops = vec![
            Op::Submit("gc-1".into(), mh.clone(), Labels::default()),
            Op::Submit("gc-2".into(), mh.clone(), Labels::default()),
            Op::Submit("gc-1".into(), other_mh.clone(), Labels::default()), // mid-batch savepoint rollback
            Op::Ack("gc-missing".into(), other_mh.clone()),                  // mid-batch savepoint rollback
            Op::Put(
                Put { kind: "blob".into(), sha256: other_mh, bytes: 4 },
                b"xxxx".to_vec(), // pre-tx digest_mismatch
            ),
            Op::Submit("gc-3".into(), mh.clone(), Labels::default()),
        ];

        let results = j.handle_batch(ops, Some(&()), &Value::Null, None);
        assert_eq!(results.len(), 6);
        assert!(results[0].is_ok());
        assert!(results[1].is_ok());
        assert_eq!(results[2].as_ref().err(), Some(&"key_conflict"));
        assert_eq!(results[3].as_ref().err(), Some(&"unknown_key"));
        assert_eq!(results[4].as_ref().err(), Some(&"digest_mismatch"));
        assert!(results[5].is_ok());

        // Valid operations committed cleanly and accounting is 100% conserved.
        for key in ["gc-1", "gc-2", "gc-3"] {
            assert_eq!(
                j.handle(Op::Lookup(key.into()), None, &Value::Null).unwrap().0["state"],
                "queued"
            );
        }
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());

        // Failed COMMIT MUST emit ZERO Ok replies and persist ZERO rows from the batch!
        let fault_ops = vec![
            Op::Submit("gc-fail-1".into(), mh.clone(), Labels::default()),
            Op::Submit("gc-fail-2".into(), mh, Labels::default()),
        ];
        let fault_res = j.handle_batch_with_commit_fault(fault_ops, Some(&()), &Value::Null, None, true);
        assert_eq!(fault_res.len(), 2);
        assert_eq!(fault_res[0].as_ref().err(), Some(&"storage_pressure"));
        assert_eq!(fault_res[1].as_ref().err(), Some(&"storage_pressure"));
        assert_eq!(j.handle(Op::Lookup("gc-fail-1".into()), None, &Value::Null).err(), Some("unknown_key"));
        assert_eq!(j.handle(Op::Lookup("gc-fail-2".into()), None, &Value::Null).err(), Some("unknown_key"));
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
    }

    #[test]
    fn group_commit_b64_achieves_over_1000_durable_transitions_per_sec_with_fullfsync() {
        let batches = 8usize;
        let total_transitions = batches * MAX_GROUP_COMMIT_BATCH; // 512 durable transitions / window
        let mut best_tps = 0.0f64;
        for attempt in 0..4usize {
            let dir = Scratch::new(&std::env::temp_dir()).unwrap();
            // Seed 512 retained terminal jobs (cancelled via B=64 batches) so we benchmark pure
            // durable state transitions (`retained -> acknowledged`) under PRAGMA fullfsync=ON.
            let receipts: Vec<(String, String)> = {
                let setup = Journal::<TestAdapter>::open(dir.path(), 1024).unwrap();
                let mh = stage(&setup);
                let mut pairs = Vec::with_capacity(total_transitions);
                for b in 0..batches {
                    let ops: Vec<Op> = (0..MAX_GROUP_COMMIT_BATCH)
                        .map(|i| Op::Cancel(format!("ack-{attempt}-{b:02}-{i:02}"), mh.clone()))
                        .collect();
                    let res = setup.handle_batch(ops, Some(&()), &Value::Null, None);
                    for r in res {
                        let snap = r.unwrap().0.0;
                        pairs.push((
                            snap["key"].as_str().unwrap().to_owned(),
                            snap["receiptSha256"].as_str().unwrap().to_owned(),
                        ));
                    }
                }
                pairs
            };

            let j = Journal::<TestAdapter>::open_with_options(dir.path(), 1024, DbOptions::strict()).unwrap();
            // Verify PRAGMA fullfsync=ON is genuinely active on this SQLite handle.
            assert_eq!(j.db.one("PRAGMA fullfsync", &[]).unwrap().parse_i64(0).unwrap(), 1);

            let t0 = std::time::Instant::now();
            for chunk in receipts.chunks(MAX_GROUP_COMMIT_BATCH) {
                let ops: Vec<Op> = chunk
                    .iter()
                    .map(|(k, r)| Op::Ack(k.clone(), r.clone()))
                    .collect();
                let res = j.handle_batch(ops, Some(&()), &Value::Null, None);
                assert!(res.iter().all(Result::is_ok));
            }
            let elapsed = t0.elapsed();
            let tps = total_transitions as f64 / elapsed.as_secs_f64();
            let cps = batches as f64 / elapsed.as_secs_f64();
            best_tps = best_tps.max(tps);
            eprintln!(
                "[group_commit] attempt={attempt} B={MAX_GROUP_COMMIT_BATCH} fullfsync=ON: {total_transitions} durable Ack transitions in {:.2} ms ({tps:.1} transitions/s, {cps:.1} commits/s)",
                elapsed.as_secs_f64() * 1000.0
            );
            assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
            if best_tps >= 1000.0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        assert!(
            best_tps >= 1000.0,
            "G7 requires >= 1,000 durable transitions/s with fullfsync=ON (B=64), got {best_tps:.1}"
        );
    }
}

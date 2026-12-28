//! Single writer. Small uploads and outputs live inside SQLite so publication
//! and recovery require no coordination with a second object store.
//!
//! Authority rotation procedure: drain all queued and running work on the old
//! profile, archive its journal and authority file read-only so prior keys
//! remain retrievable via lookup/get, then initialize a fresh home directory
//! which mints a distinct authority and empty key space.
use crate::platform::{available_bytes, random_id};
use crate::protocol::*;
use crate::sqlite::{
    Db,
    Param::{Blob, Text},
};
use crate::{Result, sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Accounting {
    pub unfinished_jobs: usize,
    pub retained_bytes: usize,
    pub history_bytes: usize,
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
    /// Sum of persisted artifact bytes owned by this adapter.
    fn retained_bytes(_db: &Db) -> Result<usize> {
        Ok(0)
    }
    /// Check capacity for a newly admitted key inside the same writer transaction.
    fn reserve(&self, _db: &Db, _acc: Accounting, _available_disk: u64, _cancel: bool) -> Result<()> {
        Ok(())
    }
    /// Remove artifacts for an expired job and return the exact bytes reclaimed.
    fn expire(db: &Db, key: &str) -> Result<usize>;
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Job {
    authority: String,
    key: String,
    job_id: String,
    #[serde(flatten)]
    labels: Labels,
    manifest_sha256: String,
    state: String,
    revision: u64,
    execution: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    availability: Option<String>,
}

pub struct Claim<A: Adapter> {
    pub key: String,
    pub token: String,
    pub inputs: Vec<Vec<u8>>,
    pub manifest: A::Manifest,
}

/// Exclusive supervisor-only lock wrapper (`data/worker.lock`). Registers its FD
/// so forked process monitors close it explicitly on startup.
struct SupervisorLock(Option<File>);

impl SupervisorLock {
    fn new(file: File) -> Self {
        crate::platform::register_tracked_fd(file.as_raw_fd());
        Self(Some(file))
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

fn parse_usize(row: &crate::sqlite::Row, col: usize) -> Result<usize> {
    row.text(col)?.parse::<usize>().map_err(|_| "journal_error")
}

fn recount_db<A: Adapter>(db: &Db) -> Result<Accounting> {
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
    Ok(Accounting {
        unfinished_jobs: parse_usize(&jobs, 0)?,
        retained_bytes: A::retained_bytes(db)?,
        history_bytes: parse_usize(&jobs, 1)? + parse_usize(&events, 0)?,
    })
}

fn write_accounting(db: &Db, acc: Accounting) -> Result<()> {
    let u = acc.unfinished_jobs.to_string();
    let r = acc.retained_bytes.to_string();
    let h = acc.history_bytes.to_string();
    db.run(
        "INSERT INTO accounting(singleton,unfinished_jobs,retained_bytes,history_bytes) VALUES(1,?,?,?)
         ON CONFLICT(singleton) DO UPDATE SET
           unfinished_jobs=excluded.unfinished_jobs,
           retained_bytes=excluded.retained_bytes,
           history_bytes=excluded.history_bytes",
        &[Text(&u), Text(&r), Text(&h)],
    )?;
    Ok(())
}

fn read_accounting(db: &Db) -> Result<Accounting> {
    let row = db.one(
        "SELECT unfinished_jobs, retained_bytes, history_bytes FROM accounting WHERE singleton=1",
        &[],
    )?;
    Ok(Accounting {
        unfinished_jobs: parse_usize(&row, 0)?,
        retained_bytes: parse_usize(&row, 1)?,
        history_bytes: parse_usize(&row, 2)?,
    })
}

fn apply_delta(cur: usize, delta: isize) -> Result<usize> {
    if delta >= 0 {
        cur.checked_add(delta as usize).ok_or("journal_error")
    } else {
        cur.checked_sub(delta.unsigned_abs()).ok_or("integrity_lost")
    }
}

impl<A: Adapter> Journal<A> {
    pub fn open(data: &Path, limit: usize) -> Result<Self> {
        private_dir(data)?;
        let data = data.canonicalize().map_err(|_| "bad_spool")?;
        let worker_lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(data.join("worker.lock"))
            .map_err(|_| "bad_spool")?;
        worker_lock.try_lock().map_err(|_| "spool_locked")?;
        let worker_lock = SupervisorLock::new(worker_lock);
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
        let db = Db::open(&path)?;
        let authority = db.transaction(|| {
            for schema in [include_str!("schema.sql"), A::SCHEMA] {
                for sql in schema.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                    db.run(sql, &[])?;
                }
            }
            if !existing {
                db.run("INSERT INTO identity VALUES(1,?,1)", &[Text(&random_id()?)])?;
            }
            let row = db.one("SELECT authority,version FROM identity WHERE singleton=1", &[])?;
            if row.text(1)? != "1" {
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
            // Backfill and reconcile transactional counters under the spool lock.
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
        let journal =
            Self { db, data_dir: data, authority, worker_lock, lock, limit, adapter: A::default() };
        journal.recover()?;
        Ok(journal)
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

    pub fn accounting(&self) -> Result<Accounting> {
        read_accounting(&self.db)
    }

    pub fn recount(&self) -> Result<Accounting> {
        recount_db::<A>(&self.db)
    }

    fn adjust_accounting(&self, unfinished_delta: isize, retained_delta: isize, history_delta: isize) -> Result<()> {
        let cur = read_accounting(&self.db)?;
        let next = Accounting {
            unfinished_jobs: apply_delta(cur.unfinished_jobs, unfinished_delta)?,
            retained_bytes: apply_delta(cur.retained_bytes, retained_delta)?,
            history_bytes: apply_delta(cur.history_bytes, history_delta)?,
        };
        write_accounting(&self.db, next)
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
        let old_len = self
            .db
            .run("SELECT length(CAST(snapshot AS BLOB)) FROM jobs WHERE key=?", &[Text(&job.key)])?
            .first()
            .map(|row| parse_usize(row, 0))
            .transpose()?
            .unwrap_or(0);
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
        self.adjust_accounting(unfinished_delta, 0, history_delta)
    }

    fn upload(&self, kind: &str, digest: &str) -> Result<Vec<u8>> {
        let mut rows =
            self.db.run("SELECT data FROM uploads WHERE kind=? AND hash=?", &[Text(kind), Text(digest)])?;
        let data = rows.pop().ok_or("missing_input")?.into_blob()?;
        if sha256(&data) != digest {
            return Err("integrity_lost");
        }
        Ok(data)
    }

    fn inputs(&self, hash: &str) -> Result<(A::Manifest, Vec<Vec<u8>>)> {
        let m = A::parse(&self.upload("manifest", hash)?)?;
        let mut inputs = Vec::new();
        for (kind, hash, size) in A::inputs(&m) {
            let bytes = self.upload(kind, hash)?;
            if bytes.len() != size {
                return Err("bad_manifest");
            }
            inputs.push(bytes);
        }
        Ok((m, inputs))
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
        let args = [Text(&put.kind), Text(&put.sha256)];
        if self
            .db
            .run("UPDATE uploads SET staged=unixepoch() WHERE kind=? AND hash=? RETURNING 1", &args)?
            .is_empty()
        {
            let used = self.db.one("SELECT coalesce(sum(length(data)),0) FROM uploads", &[])?;
            if used.text(0)?.parse::<usize>().map_err(|_| "journal_error")? + data.len() > A::STAGING {
                return Err("storage_pressure");
            }
            self.db.run(
                "INSERT INTO uploads(kind,hash,data) VALUES(?,?,?)",
                &[Text(&put.kind), Text(&put.sha256), Blob(&data)],
            )?;
        }
        Ok(json!(put).into())
    }

    fn intent(
        &self,
        key: String,
        hash: String,
        labels: Option<Labels>,
        pins: Option<&A::Pins>,
    ) -> Result<Job> {
        let cancel = labels.is_none();
        if let Some(mut job) = self.load(&key)? {
            if job.manifest_sha256 != hash {
                return Err("key_conflict");
            }
            if cancel {
                match job.state.as_str() {
                    "running" => self.save(&mut job, "cancelling", "cancel_requested")?,
                    "queued" => self.terminal(&mut job, Err("cancelled"))?,
                    _ => (),
                }
            }
            return Ok(job);
        }
        let acc = read_accounting(&self.db)?;
        let disk = available_bytes(&self.data_dir)?;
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
            let (m, _) = self.inputs(&job.manifest_sha256)?;
            A::check(pins, &m)?;
            let waiting = self.db.one("SELECT count(*) FROM jobs WHERE state='queued'", &[])?;
            if waiting.text(0)?.parse::<usize>().map_err(|_| "journal_error")? >= self.limit {
                return Err("busy");
            }
            self.save(&mut job, "queued", "admitted")?;
            for (_, hash, _) in A::inputs(&m) {
                self.db.run("INSERT OR IGNORE INTO job_inputs VALUES(?,?)", &[Text(&job.key), Text(hash)])?;
            }
        }
        Ok(job)
    }

    pub fn claim(&self, pins: &A::Pins) -> Result<Option<Claim<A>>> {
        self.db.transaction(|| {
            let rows =
                self.db.run("SELECT key FROM jobs WHERE state='queued' ORDER BY rowid LIMIT 1", &[])?;
            let Some(row) = rows.first() else {
                return Ok(None);
            };
            let mut job = self.job(row.text(0)?)?;
            let (manifest, inputs) = self.inputs(&job.manifest_sha256)?;
            A::check(pins, &manifest)?;
            job.execution += 1;
            self.save(&mut job, "running", "claimed")?;
            let token = random_id()?;
            self.db.run("UPDATE jobs SET token=? WHERE key=?", &[Text(&token), Text(&job.key)])?;
            Ok(Some(Claim { key: job.key, token, inputs, manifest }))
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
                    artifacts = descs;
                    stored_bytes = total;
                    Ok(outputs)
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
            A::store(&self.db, &job.key, &outputs)?;
        }
        let unfinished_delta = if was_unfinished { -1 } else { 0 };
        self.adjust_accounting(unfinished_delta, stored_bytes as isize, receipt.len() as isize)?;
        Ok(())
    }

    fn get(&self, key: &str, hash: &str, role: &str) -> Result<Reply> {
        let job = self.job(key)?;
        if job.receipt_sha256.as_deref() != Some(hash) {
            return Err("receipt_mismatch");
        }
        let bytes = self.db.one("SELECT receipt FROM jobs WHERE key=?", &[Text(key)])?.into_blob()?;
        if sha256(&bytes) != hash {
            return Err("integrity_lost");
        }
        if role == "receipt" {
            return Ok(Reply(json!({"role":role,"sha256":hash,"bytes":bytes.len()}), bytes));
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
        let data = A::fetch(&self.db, key, role)?;
        if desc["sha256"] != sha256(&data) || desc["bytes"] != data.len() {
            return Err("integrity_lost");
        }
        Ok(Reply(desc.clone(), data))
    }

    fn recover(&self) -> Result<()> {
        self.db.transaction(|| {
            for row in self.db.run("SELECT key FROM jobs WHERE state IN ('running','cancelling')", &[])? {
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
            let reconciled = recount_db::<A>(&self.db)?;
            write_accounting(&self.db, reconciled)?;
            Ok(())
        })
    }

    /// Drain at most `batch` expired jobs in one transaction without locking out
    /// concurrent lookups across a large expiry backlog. Returns the count drained.
    pub fn collect_batch(&self, batch: usize) -> Result<usize> {
        let cap = batch.clamp(1, 256).to_string();
        self.db.transaction(|| {
            self.db.run(include_str!("collect.sql"), &[])?;
            let rows = self.db.run(
                "SELECT key FROM jobs WHERE expires <= unixepoch() ORDER BY expires ASC, rowid ASC LIMIT ?",
                &[Text(&cap)],
            )?;
            let count = rows.len();
            let mut reclaimed = 0usize;
            for row in rows {
                let mut job = self.job(row.text(0)?)?;
                reclaimed += A::expire(&self.db, &job.key)?;
                self.db.run("UPDATE jobs SET expires=NULL WHERE key=?", &[Text(&job.key)])?;
                job.availability = Some("expired".into());
                let state = job.state.clone();
                self.save(&mut job, &state, "expired")?;
            }
            if reclaimed > 0 {
                self.adjust_accounting(0, -(reclaimed as isize), 0)?;
            }
            Ok(count)
        })
    }

    pub fn collect(&self) -> Result<()> {
        self.collect_batch(64).map(|_| ())
    }

    pub fn handle(&self, op: Op, pins: Option<&A::Pins>, caps: &Value) -> Result<Reply> {
        match op {
            Op::Capabilities => Ok(caps.clone().into()),
            Op::Lookup(k) => Ok(json!(self.job(&k)?).into()),
            Op::Get(k, h, r) => self.get(&k, &h, &r),
            Op::Put(p, bytes) => self.put(p, bytes),
            Op::Submit(k, h, labels) => self.db.transaction(|| {
                labels.check()?;
                Ok(json!(self.intent(k, h, Some(labels), pins)?).into())
            }),
            Op::Cancel(k, h) => self.db.transaction(|| Ok(json!(self.intent(k, h, None, pins)?).into())),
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
                Ok(json!(job).into())
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Scratch;

    const TEST_WIRE: Wire = Wire {
        uploads: &[("blob", 1024)],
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
        fn inputs(m: &String) -> Vec<(&str, &str, usize)> { vec![("blob", m.as_str(), 4)] }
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
    fn publish_rejects_wrong_missing_duplicate_and_oversized_roles_with_zero_artifacts() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let j = Journal::<TestAdapter>::open(dir.path(), 8).unwrap();
        let mh = stage(&j);

        let bad_cases: Vec<(&str, Vec<(String, Vec<u8>)>, &str)> = vec![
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
}

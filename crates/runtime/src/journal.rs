//! Single writer. Small uploads and outputs live inside SQLite so publication
//! and recovery require no coordination with a second object store.
use crate::platform::random_id;
use crate::protocol::*;
use crate::sqlite::{
    Db,
    Param::{Blob, Text},
};
use crate::{Result, sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

/// The worker owns its typed inputs, deployment pins and artifact storage.
/// The runtime owns transactions and fences all mutations by job identity.
pub trait Adapter: Default {
    type Manifest: Send + 'static;
    type Pins;
    type Outputs: Send + 'static;
    const SCHEMA: &'static str;
    const STAGING: usize;
    const WIRE: Wire;
    fn parse(data: &[u8]) -> Result<Self::Manifest>;
    fn validate(&self, put: &Put, data: &[u8]) -> Result<()>;
    fn inputs(m: &Self::Manifest) -> Vec<(&str, &str, usize)>;
    fn check(pins: &Self::Pins, manifest: &Self::Manifest) -> Result<()>;
    fn receipt(manifest: Option<&Self::Manifest>) -> Value;
    fn artifacts(output: &Self::Outputs) -> Vec<(&str, &[u8])>;
    fn store(db: &Db, key: &str, output: &Self::Outputs) -> Result<()>;
    fn fetch(db: &Db, key: &str, role: &str) -> Result<Vec<u8>>;
    /// Check space for a newly admitted key inside the same writer transaction.
    fn reserve(_db: &Db, _cancel: bool) -> Result<()> {
        Ok(())
    }
    fn expire(db: &Db, key: &str) -> Result<()>;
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

pub struct Journal<A: Adapter> {
    db: Db,
    pub authority: String,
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

impl<A: Adapter> Journal<A> {
    pub fn open(data: &Path, limit: usize) -> Result<Self> {
        private_dir(data)?;
        let data = data.canonicalize().map_err(|_| "bad_spool")?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(data.join("worker.lock"))
            .map_err(|_| "bad_spool")?;
        lock.try_lock().map_err(|_| "spool_locked")?;
        let path = data.join("journal.sqlite3");
        let identity = data.join("authority");
        let existing = path.try_exists().map_err(|_| "bad_spool")?;
        if !existing
            && [
                "authority",
                "active",
                "journal.sqlite3-wal",
                "journal.sqlite3-shm",
                "journal.sqlite3-journal",
            ]
            .iter()
            .any(|name| data.join(name).symlink_metadata().is_ok())
        {
            return Err("journal_missing");
        }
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
        // A durable engine inherits the lock. No live owner can still use
        // these directories. Independent one-shot runs use a different root.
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
        let journal = Self { db, authority, lock, limit, adapter: A::default() };
        journal.recover()?;
        Ok(journal)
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
        let previous = job.state.clone();
        job.revision += 1;
        job.state = state.to_owned();
        let revision = job.revision.to_string();
        self.db.run(
            "INSERT INTO jobs(key,snapshot) VALUES(?,?)
                     ON CONFLICT(key) DO UPDATE SET snapshot=excluded.snapshot",
            &[Text(&job.key), Text(&json!(job).to_string())],
        )?;
        self.db.run(
            "INSERT INTO events(key,revision,prior,state,reason) VALUES(?,?,?,?,?)",
            &[Text(&job.key), Text(&revision), Text(&previous), Text(state), Text(reason)],
        )?;
        Ok(())
    }

    fn upload(&self, kind: &str, digest: &str) -> Result<Vec<u8>> {
        let mut rows =
            self.db.run("SELECT data FROM uploads WHERE kind=? AND hash=?", &[Text(kind), Text(digest)])?;
        let row = rows.pop().ok_or("missing_input")?;
        if sha256(row.bytes(0)) != digest {
            return Err("integrity_lost");
        }
        Ok(row.bytes(0).to_vec())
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
        A::reserve(&self.db, cancel)?;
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

    fn terminal(&self, job: &mut Job, outcome: Result<A::Outputs>) -> Result<()> {
        let manifest = if job.state == "absent" {
            None
        } else {
            Some(A::parse(&self.upload("manifest", &job.manifest_sha256)?)?)
        };
        let (state, code) = match &outcome {
            Ok(_) => ("succeeded", "ok"),
            Err("cancelled") => ("cancelled", "cancelled"),
            Err(code) => ("failed", *code),
        };
        let mut artifacts = Vec::new();
        if let Ok(outputs) = &outcome {
            let mut budget = A::WIRE.output;
            for (role, data) in A::artifacts(outputs) {
                if !(1..=budget).contains(&data.len()) {
                    return Err("resource_limit");
                }
                budget -= data.len();
                artifacts.push(json!({"role":role,"sha256":sha256(data),"bytes":data.len()}));
            }
        }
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
        if let Ok(outputs) = outcome {
            A::store(&self.db, &job.key, &outputs)?;
        }
        Ok(())
    }

    fn get(&self, key: &str, hash: &str, role: &str) -> Result<Reply> {
        let job = self.job(key)?;
        if job.receipt_sha256.as_deref() != Some(hash) {
            return Err("receipt_mismatch");
        }
        let receipt = self.db.one("SELECT receipt FROM jobs WHERE key=?", &[Text(key)])?;
        let bytes = receipt.bytes(0);
        if sha256(bytes) != hash {
            return Err("integrity_lost");
        }
        if role == "receipt" {
            return Ok(Reply(json!({"role":role,"sha256":hash,"bytes":bytes.len()}), bytes.to_vec()));
        }
        if job.availability.as_deref() == Some("expired") {
            return Err("artifact_expired");
        }
        let value: Value = serde_json::from_slice(bytes).map_err(|_| "integrity_lost")?;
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
            Ok(())
        })
    }

    pub fn collect(&self) -> Result<()> {
        self.db.transaction(|| {
            self.db.run(
                "DELETE FROM uploads WHERE staged <= unixepoch()-3600
                         AND NOT EXISTS (SELECT 1 FROM job_inputs WHERE hash=uploads.hash)
                         AND NOT EXISTS
                         (SELECT 1 FROM jobs WHERE receipt IS NULL AND
                          (project=uploads.hash OR json_extract(snapshot,'$.manifestSha256')=uploads.hash))",
                &[],
            )?;
            for row in self.db.run("SELECT key FROM jobs WHERE expires <= unixepoch() LIMIT 64", &[])? {
                let mut job = self.job(row.text(0)?)?;
                A::expire(&self.db, &job.key)?;
                self.db.run("UPDATE jobs SET expires=NULL WHERE key=?", &[Text(&job.key)])?;
                job.availability = Some("expired".into());
                let state = job.state.clone();
                self.save(&mut job, &state, "expired")?;
            }
            Ok(())
        })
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

//! Single writer. Small uploads and outputs live inside SQLite so publication
//! and recovery require no coordination with a second object store.
use crate::platform::random_id;
use crate::protocol::*;
use crate::sqlite::{Db, Param::{Blob, Text}};
use crate::{Result, sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pins {
    pub worker_sha256: String,
    pub pack_sha256: String,
    pub profiles_sha256: String,
}

impl Pins {
    pub fn check(&self, manifest: &Manifest) -> Result<()> {
        if manifest.worker_sha256 != self.worker_sha256 { return Err("worker_mismatch"); }
        if manifest.pack_sha256 != self.pack_sha256 { return Err("pack_missing"); }
        if manifest.profiles_sha256 != self.profiles_sha256 { return Err("profile_unapproved"); }
        Ok(())
    }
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

pub struct Claim {
    pub key: String,
    pub token: String,
    pub project: Vec<u8>,
    pub manifest: Manifest,
}

pub struct Outputs {
    pub package: Vec<u8>,
    pub report: Vec<u8>,
}

pub struct Journal {
    db: Db,
    pub authority: String,
    pub lock: File,
    limit: usize,
    pub approved_projects: Vec<String>,
}

pub fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path).map_err(|_| "bad_spool")?;
    let meta = path.symlink_metadata().map_err(|_| "bad_spool")?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != crate::platform::uid() {
        return Err("insecure_directory");
    }
    Ok(())
}

impl Journal {
    pub fn open(data: &Path, limit: usize) -> Result<Self> {
        private_dir(data)?;
        let data = data.canonicalize().map_err(|_| "bad_spool")?;
        let lock = File::options().create(true).truncate(false).write(true).open(data.join("worker.lock")).map_err(|_| "bad_spool")?;
        lock.try_lock().map_err(|_| "spool_locked")?;
        // A durable engine inherits the lock. No live owner can still use
        // these directories. Independent one-shot runs use a different root.
        let active = data.join("active");
        private_dir(&active)?;
        for entry in active.read_dir().map_err(|_| "bad_spool")? {
            let entry = entry.map_err(|_| "bad_spool")?;
            let name = entry.file_name();
            let name = name.to_str().ok_or("bad_spool")?;
            if name.len() != 32 || !name.bytes().all(|b| b.is_ascii_hexdigit()) ||
                !entry.file_type().map_err(|_| "bad_spool")?.is_dir() {
                return Err("bad_spool");
            }
            fs::remove_dir_all(entry.path()).map_err(|_| "bad_spool")?;
        }
        let db = Db::open(&data.join("journal.sqlite3"))?;
        let authority = db.transaction(|| {
            for sql in include_str!("schema.sql").split(';').map(str::trim).filter(|s| !s.is_empty()) {
                db.run(sql, &[])?;
            }
            db.run("INSERT OR IGNORE INTO identity VALUES(1,?,1)", &[Text(&random_id()?)])?;
            let row = db.one("SELECT authority,version FROM identity WHERE singleton=1", &[])?;
            if row.text(1)? != "1" { return Err("unsupported_journal"); }
            Ok(row.text(0)?.to_owned())
        })?;
        let journal = Self { db, authority, lock, limit, approved_projects: Vec::new() };
        journal.recover()?;
        Ok(journal)
    }

    fn load(&self, key: &str) -> Result<Option<Job>> {
        self.db.run("SELECT snapshot FROM jobs WHERE key=?", &[Text(key)])?
            .first().map(|row| serde_json::from_slice(row.bytes(0)).map_err(|_| "integrity_lost"))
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
        self.db.run("INSERT INTO jobs(key,snapshot) VALUES(?,?)
                     ON CONFLICT(key) DO UPDATE SET snapshot=excluded.snapshot",
                    &[Text(&job.key), Text(&json!(job).to_string())])?;
        self.db.run("INSERT INTO events(key,revision,prior,state,reason) VALUES(?,?,?,?,?)",
                    &[Text(&job.key), Text(&revision), Text(&previous), Text(state), Text(reason)])?;
        Ok(())
    }

    fn upload(&self, kind: &str, digest: &str) -> Result<Vec<u8>> {
        let mut rows = self.db.run("SELECT data FROM uploads WHERE kind=? AND hash=?",
                                   &[Text(kind), Text(digest)])?;
        let row = rows.pop().ok_or("missing_input")?;
        if sha256(row.bytes(0)) != digest { return Err("integrity_lost"); }
        Ok(row.bytes(0).to_vec())
    }

    fn inputs(&self, hash: &str) -> Result<(Manifest, Vec<u8>)> {
        let m = Manifest::parse(&self.upload("manifest", hash)?)?;
        let bytes = self.upload("project", &m.project.sha256)?;
        if bytes.len() != m.project.bytes { return Err("bad_project"); }
        Ok((m, bytes))
    }

    fn put(&self, put: Put, data: Vec<u8>) -> Result<Reply> {
        if data.len() != put.bytes || sha256(&data) != put.sha256 { return Err("digest_mismatch"); }
        match put.kind.as_str() {
            "manifest" => { Manifest::parse(&data)?; }
            "project" if crate::project::permitted(&data, &put.sha256, &self.approved_projects) => (),
            _ => return Err("bad_project"),
        }
        let args = [Text(&put.kind), Text(&put.sha256)];
        if self.db.run("UPDATE uploads SET staged=unixepoch() WHERE kind=? AND hash=? RETURNING 1",
                       &args)?.is_empty() {
            let used = self.db.one("SELECT coalesce(sum(length(data)),0) FROM uploads", &[])?;
            if used.text(0)?.parse::<usize>().map_err(|_| "journal_error")? + data.len() > 64 << 20 {
                return Err("storage_pressure");
            }
            self.db.run("INSERT INTO uploads(kind,hash,data) VALUES(?,?,?)",
                        &[Text(&put.kind), Text(&put.sha256), Blob(&data)])?;
        }
        Ok(json!(put).into())
    }

    fn intent(&self, key: String, hash: String, labels: Option<Labels>, pins: Option<&Pins>) -> Result<Job> {
        let cancel = labels.is_none();
        if let Some(mut job) = self.load(&key)? {
            if job.manifest_sha256 != hash { return Err("key_conflict"); }
            if cancel {
                match job.state.as_str() {
                    "running" => self.save(&mut job, "cancelling", "cancel_requested")?,
                    "queued" => self.terminal(&mut job, Err("cancelled"))?,
                    _ => (),
                }
            }
            return Ok(job);
        }
        let mut job = Job {
            authority: self.authority.clone(), key, job_id: crate::platform::job_id()?, manifest_sha256: hash,
            labels: labels.unwrap_or_default(),
            state: "absent".into(), revision: 0, execution: 0,
            receipt_sha256: None, code: None, availability: None,
        };
        if cancel {
            self.terminal(&mut job, Err("cancelled"))?;
        } else {
            let pins = pins.ok_or("worker_blocked")?;
            let (m, _) = self.inputs(&job.manifest_sha256)?;
            pins.check(&m)?;
            let waiting = self.db.one("SELECT count(*) FROM jobs WHERE state='queued'", &[])?;
            if waiting.text(0)?.parse::<usize>().map_err(|_| "journal_error")? >= self.limit {
                return Err("busy");
            }
            self.save(&mut job, "queued", "admitted")?;
            self.db.run("UPDATE jobs SET project=? WHERE key=?",
                        &[Text(&m.project.sha256), Text(&job.key)])?;
        }
        Ok(job)
    }

    pub fn claim(&self, pins: &Pins) -> Result<Option<Claim>> {
        self.db.transaction(|| {
            let rows = self.db.run("SELECT key FROM jobs WHERE state='queued' ORDER BY rowid LIMIT 1", &[])?;
            let Some(row) = rows.first() else { return Ok(None); };
            let mut job = self.job(row.text(0)?)?;
            let (manifest, project) = self.inputs(&job.manifest_sha256)?;
            pins.check(&manifest)?;
            job.execution += 1;
            self.save(&mut job, "running", "claimed")?;
            let token = random_id()?;
            self.db.run("UPDATE jobs SET token=? WHERE key=?", &[Text(&token), Text(&job.key)])?;
            Ok(Some(Claim { key: job.key, token, project, manifest }))
        })
    }

    pub fn cancelling(&self, key: &str) -> Result<bool> {
        Ok(self.job(key)?.state == "cancelling")
    }

    pub fn finish(&self, key: &str, token: &str, result: Result<Outputs>) -> Result<()> {
        self.db.transaction(|| {
            let mut job = self.job(key)?;
            let owned = self.db.run("SELECT 1 FROM jobs WHERE key=? AND token=?",
                                    &[Text(key), Text(token)])?;
            if owned.is_empty() { return Err("stale_execution"); }
            match job.state.as_str() {
                "running" => self.terminal(&mut job, result),
                "cancelling" => self.terminal(&mut job, Err("cancelled")),
                _ => Err("stale_execution"),
            }
        })
    }

    fn terminal(&self, job: &mut Job, outcome: Result<Outputs>) -> Result<()> {
        let manifest = if job.state == "absent" { None } else {
            Some(Manifest::parse(&self.upload("manifest", &job.manifest_sha256)?)?)
        };
        let (state, code) = match &outcome {
            Ok(_) => ("succeeded", "ok"),
            Err("cancelled") => ("cancelled", "cancelled"),
            Err(code) => ("failed", *code),
        };
        let mut artifacts = Vec::new();
        if let Ok(outputs) = &outcome {
            for (role, data) in [("sliced_package", &outputs.package), ("report", &outputs.report)] {
                artifacts.push(json!({"role":role,"sha256":sha256(data),"bytes":data.len()}));
            }
        }
        let time = self.db.one("SELECT strftime('%Y-%m-%dT%H:%M:%SZ','now')", &[])?;
        let receipt = json!({
            "v":1,"authority":job.authority,"jobId":job.job_id,"key":job.key,
            "manifestSha256":job.manifest_sha256,"execution":job.execution,
            "state":state,"code":code,"finishedAt":time.text(0)?,"artifacts":artifacts,
            "workerSha256":manifest.as_ref().map(|m| &m.worker_sha256),
            "packSha256":manifest.as_ref().map(|m| &m.pack_sha256),
            "profilesSha256":manifest.as_ref().map(|m| &m.profiles_sha256),
        }).to_string();
        job.receipt_sha256 = Some(sha256(receipt.as_bytes()));
        job.availability = Some("retained".into());
        job.code = Some(code.into());
        self.save(job, state, code)?;
        self.db.run("UPDATE jobs SET token=NULL,project=NULL,receipt=?,expires=unixepoch()+604800 WHERE key=?",
                    &[Blob(receipt.as_bytes()), Text(&job.key)])?;
        if let Ok(outputs) = outcome {
            self.db.run("INSERT INTO outputs(key,package,report) VALUES(?,?,?)",
                        &[Text(&job.key), Blob(&outputs.package), Blob(&outputs.report)])?;
        }
        Ok(())
    }

    fn get(&self, key: &str, hash: &str, role: &str) -> Result<Reply> {
        let job = self.job(key)?;
        if job.receipt_sha256.as_deref() != Some(hash) { return Err("receipt_mismatch"); }
        let receipt = self.db.one("SELECT receipt FROM jobs WHERE key=?", &[Text(key)])?;
        let bytes = receipt.bytes(0);
        if sha256(bytes) != hash { return Err("integrity_lost"); }
        if role == "receipt" {
            return Ok(Reply(json!({"role":role,"sha256":hash,"bytes":bytes.len()}), bytes.to_vec()));
        }
        if job.availability.as_deref() == Some("expired") { return Err("artifact_expired"); }
        let value: Value = serde_json::from_slice(bytes).map_err(|_| "integrity_lost")?;
        let desc = value["artifacts"].as_array().ok_or("integrity_lost")?
            .iter().find(|a| a["role"] == role).ok_or("unknown_role")?;
        let sql = if role == "report" { "SELECT report FROM outputs WHERE key=?" }
                  else { "SELECT package FROM outputs WHERE key=?" };
        let row = self.db.one(sql, &[Text(key)])?;
        if desc["sha256"] != sha256(row.bytes(0)) || desc["bytes"] != row.bytes(0).len() {
            return Err("integrity_lost");
        }
        Ok(Reply(desc.clone(), row.bytes(0).to_vec()))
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
            self.db.run("DELETE FROM uploads WHERE staged <= unixepoch()-3600 AND NOT EXISTS
                         (SELECT 1 FROM jobs WHERE receipt IS NULL AND
                          (project=uploads.hash OR json_extract(snapshot,'$.manifestSha256')=uploads.hash))", &[])?;
            for row in self.db.run("SELECT key FROM jobs WHERE expires <= unixepoch() LIMIT 64", &[])? {
                let mut job = self.job(row.text(0)?)?;
                self.db.run("DELETE FROM outputs WHERE key=?", &[Text(&job.key)])?;
                self.db.run("UPDATE jobs SET expires=NULL WHERE key=?", &[Text(&job.key)])?;
                job.availability = Some("expired".into());
                let state = job.state.clone();
                self.save(&mut job, &state, "expired")?;
            }
            Ok(())
        })
    }

    pub fn handle(&self, op: Op, pins: Option<&Pins>, caps: &Value) -> Result<Reply> {
        match op {
            Op::Capabilities => Ok(caps.clone().into()),
            Op::Lookup(k) => Ok(json!(self.job(&k)?).into()),
            Op::Get(k, h, r) => self.get(&k, &h, &r),
            Op::Put(p, bytes) => self.put(p, bytes),
            Op::Submit(k, h, labels) => self.db.transaction(|| {
                labels.check()?;
                Ok(json!(self.intent(k,h,Some(labels),pins)?).into())
            }),
            Op::Cancel(k, h) => self.db.transaction(|| Ok(json!(self.intent(k,h,None,pins)?).into())),
            Op::Ack(k, h) => self.db.transaction(|| {
                let mut job = self.job(&k)?;
                if job.receipt_sha256.as_ref() != Some(&h) { return Err("receipt_mismatch"); }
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

//! Two-stage online epoch rotation (`BULK`): `active -> draining -> sealed`.
//!
//! Lifecycle invariants:
//! - **Active**: RW SQLite handle opened via `Db::open_with_options`, receives all new
//!   `Put` and `Submit` admissions.
//! - **Draining**: RW SQLite handle opened via `Db::open_with_options`, serves `Ack`,
//!   `finish`, `Cancel` (on existing keys), `collect_batch` expiry, and lease release ONLY —
//!   zero new admissions.
//! - **Sealed**: Strictly `0o444` read-only file opened via `Db::read_only`, transitioned
//!   ONLY once 0 unfinished jobs, 0 uploads, 0 `cas_artifacts`, 0 `cas_leases`, and 0
//!   inline retained artifact bytes remain.
//! - **Union CAS Safety**: Runtime CAS GC and startup orphan sweep inspect the UNION of
//!   `active + draining` epochs under exclusive `worker.lock`.
//! - **Unbounded Key History**: `Lookup`, receipt `Get`, and `key_conflict` span
//!   `active + draining + sealed` forever.
//! - **Apple `GUARD_CLOSE` Rule**: Every epoch SQLite handle opens and closes exclusively
//!   through `crate::sqlite::Db` (`with_fork_lock`).
use crate::cas::CasStore;
use crate::cas_os::{SyncMode, sync_dir, sync_file};
use crate::journal::{
    Accounting, Adapter, Claim, JOURNAL_APPLICATION_ID, JOURNAL_VERSION, Job, SupervisorLock,
    apply_delta, is_pin_error, next_usage_seq, parse_usize, private_dir, read_accounting,
    recount_db, split_sql_statements, write_accounting,
};
use crate::platform::{available_bytes, random_id};
use crate::protocol::{Labels, MAX_HEADER, MemoryBudget, Op, OwnedMemoryGuard, Put, Reply, identifier};
use crate::sqlite::{
    Db, DbOptions,
    Param::{Blob, Int, Text},
};
use crate::{Result, sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File, Permissions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const INCREMENTAL_VACUUM_PAGES: u32 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpochState {
    Active,
    Draining,
    Sealed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EpochMetaEntry {
    pub id: u64,
    pub state: EpochState,
    pub filename: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EpochRegistryMeta {
    version: u32,
    authority: String,
    next_epoch_id: u64,
    epochs: Vec<EpochMetaEntry>,
}

/// Snapshot of an epoch's current state and on-disk mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochInfo {
    pub id: u64,
    pub state: EpochState,
    pub path: PathBuf,
    pub mode: u32,
}

/// Counts blocking a `Draining` epoch from sealing to `0o444` read-only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrainStatus {
    pub unfinished_jobs: usize,
    pub uploads: usize,
    pub cas_artifacts: usize,
    pub cas_leases: usize,
    pub inline_retained_bytes: usize,
}

impl DrainStatus {
    pub fn can_seal(&self) -> bool {
        self.unfinished_jobs == 0
            && self.uploads == 0
            && self.cas_artifacts == 0
            && self.cas_leases == 0
            && self.inline_retained_bytes == 0
    }
}

struct EpochHandle {
    id: u64,
    state: EpochState,
    filename: String,
    path: PathBuf,
    db: Db,
}

/// Multi-epoch journal managing two-stage online rotation (`active -> draining -> sealed`)
/// over a single shared `$DATA/cas` object store and one stable `authority`.
pub struct EpochStore<A: Adapter> {
    data_dir: PathBuf,
    epochs_dir: PathBuf,
    db_options: DbOptions,
    cas: CasStore,
    pub authority: String,
    #[allow(dead_code)]
    worker_lock: SupervisorLock,
    limit: usize,
    next_epoch_id: u64,
    active: EpochHandle,
    draining: Vec<EpochHandle>,
    sealed: Vec<EpochHandle>,
    pub adapter: A,
}

fn init_epoch_schema<A: Adapter>(db: &Db, authority: &str) -> Result<()> {
    db.transaction(|| {
        for schema in [include_str!("schema.sql"), A::SCHEMA] {
            for sql in split_sql_statements(schema) {
                db.run(sql, &[])?;
            }
        }
        let ver = JOURNAL_VERSION.to_string();
        db.run(
            "INSERT OR IGNORE INTO identity(singleton, authority, version) VALUES(1, ?, ?)",
            &[Text(authority), Text(&ver)],
        )?;
        db.run(&format!("PRAGMA application_id={JOURNAL_APPLICATION_ID}"), &[])?;
        db.run(&format!("PRAGMA user_version={JOURNAL_VERSION}"), &[])?;
        let row = db.one("SELECT authority, version FROM identity WHERE singleton=1", &[])?;
        if row.text(0)? != authority {
            return Err("authority_mismatch");
        }
        if row.text(1)? != ver {
            return Err("unsupported_journal");
        }
        let acc = recount_db::<A>(db)?;
        write_accounting(db, acc)?;
        Ok(())
    })
}

fn open_rw_epoch<A: Adapter>(
    path: &Path,
    authority: &str,
    db_options: DbOptions,
) -> Result<Db> {
    if path.try_exists().map_err(|_| "bad_spool")? {
        Db::preflight_schema_readonly(path, JOURNAL_APPLICATION_ID, JOURNAL_VERSION)?;
    }
    let db = Db::open_with_options(path, db_options)?;
    init_epoch_schema::<A>(&db, authority)?;
    Ok(db)
}

fn open_ro_epoch(path: &Path, authority: &str) -> Result<Db> {
    Db::preflight_schema_readonly(path, JOURNAL_APPLICATION_ID, JOURNAL_VERSION)?;
    let db = Db::read_only(path)?;
    let row = db.one("SELECT authority, version FROM identity WHERE singleton=1", &[])?;
    if row.text(0)? != authority {
        return Err("authority_mismatch");
    }
    if row.text(1)? != JOURNAL_VERSION.to_string() {
        return Err("unsupported_journal");
    }
    Ok(db)
}

fn load_job(db: &Db, key: &str) -> Result<Option<Job>> {
    db.run("SELECT snapshot FROM jobs WHERE key=?", &[Text(key)])?
        .first()
        .map(|row| serde_json::from_slice(row.bytes(0)).map_err(|_| "integrity_lost"))
        .transpose()
}

fn adjust_accounting_db(
    db: &Db,
    unfinished_delta: isize,
    retained_delta: isize,
    history_delta: isize,
    staging_delta: isize,
) -> Result<()> {
    let cur = read_accounting(db)?;
    let next = Accounting {
        unfinished_jobs: apply_delta(cur.unfinished_jobs, unfinished_delta)?,
        retained_bytes: apply_delta(cur.retained_bytes, retained_delta)?,
        history_bytes: apply_delta(cur.history_bytes, history_delta)?,
        staging_bytes: apply_delta(cur.staging_bytes, staging_delta)?,
    };
    write_accounting(db, next)
}

fn save_job(db: &Db, job: &mut Job, state: &str, reason: &str) -> Result<()> {
    let old_len = db
        .run("SELECT length(CAST(snapshot AS BLOB)) FROM jobs WHERE key=?", &[Text(&job.key)])?
        .first()
        .map(|row| parse_usize(row, 0))
        .transpose()?
        .unwrap_or(0);
    let previous = std::mem::replace(&mut job.state, state.to_owned());
    job.revision += 1;
    let revision = job.revision.to_string();
    let encoded = json!(job).to_string();
    db.run(
        "INSERT INTO jobs(key,snapshot) VALUES(?,?)
         ON CONFLICT(key) DO UPDATE SET snapshot=excluded.snapshot",
        &[Text(&job.key), Text(&encoded)],
    )?;
    db.run(
        "INSERT INTO events(key,revision,prior,state,reason) VALUES(?,?,?,?,?)",
        &[Text(&job.key), Text(&revision), Text(&previous), Text(state), Text(reason)],
    )?;
    let event_bytes = job.key.len() + previous.len() + state.len() + reason.len() + 16;
    let history_delta = (encoded.len() as isize - old_len as isize) + event_bytes as isize;
    let unfinished_delta = if previous == "absent" && state == "queued" { 1 } else { 0 };
    adjust_accounting_db(db, unfinished_delta, 0, history_delta, 0)
}

fn mark_upload_used_db(db: &Db, kind: &str, hash: &str) -> Result<()> {
    let seq = next_usage_seq(db)?.to_string();
    db.run(
        "INSERT INTO upload_usage(kind,hash,used_at,seq) VALUES(?,?,unixepoch(),?)
         ON CONFLICT(kind,hash) DO UPDATE SET used_at=excluded.used_at, seq=excluded.seq",
        &[Text(kind), Text(hash), Text(&seq)],
    )?;
    Ok(())
}

fn read_upload_db(db: &Db, cas: &CasStore, kind: &str, digest_str: &str) -> Result<Vec<u8>> {
    let mut rows = db.run(
        "SELECT storage, coalesce(cas_sha256, ''), bytes, data
         FROM uploads WHERE kind=? AND hash=?",
        &[Text(kind), Text(digest_str)],
    )?;
    let row = rows.pop().ok_or("missing_input")?;
    let storage = row.text(0)?;
    if storage == "cas" {
        let cas_sha = row.text(1)?;
        let bytes = row.parse_u64(2)?;
        if cas_sha != digest_str {
            return Err("integrity_lost");
        }
        return cas.read_bytes(cas_sha, bytes);
    }
    let data = row.bytes(3).to_vec();
    if sha256(&data) != digest_str {
        return Err("integrity_lost");
    }
    Ok(data)
}

fn evict_lru_uploads_db(db: &Db, needed: usize) -> Result<(usize, usize)> {
    let candidates = db.run(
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
        let deleted = db.run(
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

fn validate_publication<A: Adapter>(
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

fn terminal_in_db<A: Adapter>(
    db: &Db,
    cas: &CasStore,
    data_dir: &Path,
    adapter: &A,
    job: &mut Job,
    outcome: Result<A::Outputs>,
) -> Result<()> {
    let was_unfinished = job.state != "absent";
    let manifest = if job.state == "absent" {
        None
    } else {
        Some(A::parse(&read_upload_db(db, cas, "manifest", &job.manifest_sha256)?)?)
    };
    let mut artifacts = Vec::new();
    let mut stored_bytes = 0usize;
    let validated = match outcome {
        Ok(outputs) => match validate_publication::<A>(manifest.as_ref(), &outputs) {
            Ok((descs, total)) => {
                let disk_ok =
                    available_bytes(data_dir).and_then(|disk| adapter.check_finish(disk, total));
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
    let time = db.one("SELECT strftime('%Y-%m-%dT%H:%M:%SZ','now')", &[])?;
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
    save_job(db, job, state, code)?;
    db.run(
        "UPDATE jobs SET token=NULL,project=NULL,receipt=?,expires=unixepoch()+604800 WHERE key=?",
        &[Blob(receipt.as_bytes()), Text(&job.key)],
    )?;
    db.run("DELETE FROM job_inputs WHERE key=?", &[Text(&job.key)])?;
    if let Ok(outputs) = validated {
        A::store_cas(db, cas, &job.key, &outputs)?;
    }
    let unfinished_delta = if was_unfinished { -1 } else { 0 };
    adjust_accounting_db(db, unfinished_delta, stored_bytes as isize, receipt.len() as isize, 0)?;
    Ok(())
}

fn recover_db<A: Adapter>(db: &Db, cas: &CasStore, data_dir: &Path, adapter: &A) -> Result<()> {
    db.transaction(|| {
        let rows = db.run(
            "SELECT key FROM jobs WHERE receipt IS NULL AND state IN ('running','cancelling')",
            &[],
        )?;
        for row in rows {
            let mut job = load_job(db, row.text(0)?)?.ok_or("integrity_lost")?;
            if job.state == "cancelling" {
                terminal_in_db(db, cas, data_dir, adapter, &mut job, Err("cancelled"))?;
            } else if job.execution >= 2 {
                terminal_in_db(db, cas, data_dir, adapter, &mut job, Err("owner_lost"))?;
            } else {
                db.run("UPDATE jobs SET token=NULL WHERE key=?", &[Text(&job.key)])?;
                save_job(db, &mut job, "queued", "owner_lost")?;
            }
        }
        Ok(())
    })
}

fn drain_status_db<A: Adapter>(db: &Db) -> Result<DrainStatus> {
    let unfinished = parse_usize(&db.one("SELECT count(*) FROM jobs WHERE receipt IS NULL", &[])?, 0)?;
    let uploads = parse_usize(&db.one("SELECT count(*) FROM uploads", &[])?, 0)?;
    let cas_artifacts = parse_usize(&db.one("SELECT count(*) FROM cas_artifacts", &[])?, 0)?;
    let cas_leases = parse_usize(&db.one("SELECT count(*) FROM cas_leases", &[])?, 0)?;
    let inline_retained_bytes = A::retained_bytes(db)?;
    Ok(DrainStatus {
        unfinished_jobs: unfinished,
        uploads,
        cas_artifacts,
        cas_leases,
        inline_retained_bytes,
    })
}

impl<A: Adapter> EpochStore<A> {
    pub fn open(data: &Path, limit: usize) -> Result<Self> {
        Self::open_with_options(data, limit, DbOptions::default())
    }

    pub fn open_with_options(data: &Path, limit: usize, db_options: DbOptions) -> Result<Self> {
        private_dir(data)?;
        let data = data.canonicalize().map_err(|_| "bad_spool")?;
        let worker_lock = SupervisorLock::open(&data.join("worker.lock"))?;
        let epochs_dir = data.join("epochs");
        private_dir(&epochs_dir)?;

        let sync_mode = if db_options.fullfsync { SyncMode::FullFsync } else { SyncMode::Fsync };
        let cas = CasStore::new(&data, sync_mode);
        let meta_path = epochs_dir.join("meta.json");
        let auth_path = data.join("authority");
        let adapter = A::default();

        let (authority, next_epoch_id, active, draining, sealed) = if meta_path
            .try_exists()
            .map_err(|_| "bad_spool")?
        {
            let raw = fs::read(&meta_path).map_err(|_| "bad_spool")?;
            let meta: EpochRegistryMeta = serde_json::from_slice(&raw).map_err(|_| "integrity_lost")?;
            if meta.version != 1 || !identifier(&meta.authority) {
                return Err("unsupported_journal");
            }
            if auth_path.try_exists().map_err(|_| "bad_spool")?
                && fs::read(&auth_path).map_err(|_| "bad_spool")? != meta.authority.as_bytes()
            {
                return Err("authority_mismatch");
            }
            let mut active: Option<EpochHandle> = None;
            let mut draining = Vec::new();
            let mut sealed = Vec::new();
            for entry in meta.epochs {
                let path = epochs_dir.join(&entry.filename);
                match entry.state {
                    EpochState::Active => {
                        if active.is_some() {
                            return Err("integrity_lost");
                        }
                        let db = open_rw_epoch::<A>(&path, &meta.authority, db_options)?;
                        active = Some(EpochHandle {
                            id: entry.id,
                            state: EpochState::Active,
                            filename: entry.filename,
                            path,
                            db,
                        });
                    }
                    EpochState::Draining => {
                        let db = open_rw_epoch::<A>(&path, &meta.authority, db_options)?;
                        draining.push(EpochHandle {
                            id: entry.id,
                            state: EpochState::Draining,
                            filename: entry.filename,
                            path,
                            db,
                        });
                    }
                    EpochState::Sealed => {
                        let db = open_ro_epoch(&path, &meta.authority)?;
                        sealed.push(EpochHandle {
                            id: entry.id,
                            state: EpochState::Sealed,
                            filename: entry.filename,
                            path,
                            db,
                        });
                    }
                }
            }
            let active = active.ok_or("integrity_lost")?;
            (meta.authority, meta.next_epoch_id, active, draining, sealed)
        } else {
            let authority = if auth_path.try_exists().map_err(|_| "bad_spool")? {
                let s = String::from_utf8(fs::read(&auth_path).map_err(|_| "bad_spool")?)
                    .map_err(|_| "integrity_lost")?;
                if !identifier(&s) {
                    return Err("integrity_lost");
                }
                s
            } else {
                let a = random_id()?;
                let mut f = File::options()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&auth_path)
                    .map_err(|_| "bad_spool")?;
                f.write_all(a.as_bytes()).map_err(|_| "bad_spool")?;
                sync_file(&f, sync_mode)?;
                a
            };
            let filename = "epoch_000001.sqlite3".to_string();
            let path = epochs_dir.join(&filename);
            let db = open_rw_epoch::<A>(&path, &authority, db_options)?;
            let active = EpochHandle {
                id: 1,
                state: EpochState::Active,
                filename,
                path,
                db,
            };
            let meta = EpochRegistryMeta {
                version: 1,
                authority: authority.clone(),
                next_epoch_id: 2,
                epochs: vec![EpochMetaEntry {
                    id: 1,
                    state: EpochState::Active,
                    filename: active.filename.clone(),
                }],
            };
            Self::write_meta_atomic(&epochs_dir, &meta, sync_mode)?;
            (authority, 2, active, Vec::new(), Vec::new())
        };

        // Startup orphan sweep & CAS GC inspect the UNION of `active + draining` epochs.
        let draining_refs: Vec<&Db> = draining.iter().map(|e| &e.db).collect();
        cas.sweep_orphans(&active.db, &draining_refs)?;

        let store = Self {
            data_dir: data,
            epochs_dir,
            db_options,
            cas,
            authority,
            worker_lock,
            limit,
            next_epoch_id,
            active,
            draining,
            sealed,
            adapter,
        };
        store.gc_cas_union(1024)?;

        // Recover interrupted executions in active and any draining epochs.
        recover_db(&store.active.db, &store.cas, &store.data_dir, &store.adapter)?;
        for d in &store.draining {
            recover_db(&d.db, &store.cas, &store.data_dir, &store.adapter)?;
        }

        Ok(store)
    }

    fn write_meta_atomic(
        epochs_dir: &Path,
        meta: &EpochRegistryMeta,
        sync_mode: SyncMode,
    ) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(meta).map_err(|_| "journal_error")?;
        let tmp = epochs_dir.join(format!("meta.{}.tmp", random_id()?));
        {
            let mut f = File::options()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .map_err(|_| "bad_spool")?;
            f.write_all(&bytes).map_err(|_| "storage_pressure")?;
            sync_file(&f, sync_mode)?;
        }
        fs::rename(&tmp, epochs_dir.join("meta.json")).map_err(|_| "storage_pressure")?;
        sync_dir(epochs_dir, sync_mode)?;
        Ok(())
    }

    fn persist_meta(&self) -> Result<()> {
        let mut entries = Vec::with_capacity(1 + self.draining.len() + self.sealed.len());
        for e in &self.sealed {
            entries.push(EpochMetaEntry { id: e.id, state: e.state, filename: e.filename.clone() });
        }
        for e in &self.draining {
            entries.push(EpochMetaEntry { id: e.id, state: e.state, filename: e.filename.clone() });
        }
        entries.push(EpochMetaEntry {
            id: self.active.id,
            state: self.active.state,
            filename: self.active.filename.clone(),
        });
        let meta = EpochRegistryMeta {
            version: 1,
            authority: self.authority.clone(),
            next_epoch_id: self.next_epoch_id,
            epochs: entries,
        };
        Self::write_meta_atomic(&self.epochs_dir, &meta, self.cas.sync_mode())
    }

    pub fn cas(&self) -> &CasStore {
        &self.cas
    }

    pub fn active_db(&self) -> &Db {
        &self.active.db
    }

    pub fn active_epoch_id(&self) -> u64 {
        self.active.id
    }

    pub fn active_accounting(&self) -> Result<Accounting> {
        read_accounting(&self.active.db)
    }

    /// Return current metadata and file mode for all epochs (sealed, draining, active).
    pub fn epoch_infos(&self) -> Vec<EpochInfo> {
        let mut out = Vec::new();
        for e in self.sealed.iter().chain(self.draining.iter()).chain(std::iter::once(&self.active)) {
            let mode = e
                .path
                .symlink_metadata()
                .map(|m| m.mode() & 0o777)
                .unwrap_or(0);
            out.push(EpochInfo { id: e.id, state: e.state, path: e.path.clone(), mode });
        }
        out
    }

    /// Inspect remaining counts blocking a draining epoch from transitioning to `Sealed`.
    pub fn draining_status(&self, epoch_id: u64) -> Result<DrainStatus> {
        let ep = self.draining.iter().find(|e| e.id == epoch_id).ok_or("unknown_epoch")?;
        drain_status_db::<A>(&ep.db)
    }

    /// Stage 1 of online epoch rotation: `active -> draining` and create a fresh `active` epoch.
    ///
    /// Draining epoch stays RW for `Ack`, `finish`, `Cancel`, expiry, and lease release,
    /// while refusing all new `Put`/`Submit` admissions.
    pub fn rotate(&mut self) -> Result<u64> {
        let new_id = self.next_epoch_id;
        let filename = format!("epoch_{new_id:06}.sqlite3");
        let path = self.epochs_dir.join(&filename);
        let new_db = open_rw_epoch::<A>(&path, &self.authority, self.db_options)?;
        let new_active = EpochHandle {
            id: new_id,
            state: EpochState::Active,
            filename,
            path,
            db: new_db,
        };
        let mut old_active = std::mem::replace(&mut self.active, new_active);
        old_active.state = EpochState::Draining;
        self.draining.push(old_active);
        self.next_epoch_id = new_id + 1;
        self.persist_meta()?;
        Ok(new_id)
    }

    /// Automatically rotate when `active` reaches >= 80% of `history_budget`.
    pub fn maybe_rotate(&mut self, history_budget: usize) -> Result<Option<u64>> {
        let acc = read_accounting(&self.active.db)?;
        let threshold = history_budget.saturating_mul(80) / 100;
        if threshold > 0 && acc.history_bytes >= threshold {
            return Ok(Some(self.rotate()?));
        }
        Ok(None)
    }

    /// Stage 2 of online epoch rotation: transition eligible `Draining` epochs to `0o444` RO `Sealed`
    /// ONLY once 0 unfinished jobs, 0 uploads, 0 `cas_artifacts`, 0 `cas_leases`, and 0 inline
    /// retained artifact bytes remain.
    pub fn try_seal_draining(&mut self) -> Result<Vec<u64>> {
        let mut newly_sealed = Vec::new();
        let mut idx = 0usize;
        while idx < self.draining.len() {
            // Expire any stale leases before evaluating seal eligibility.
            let _ = self.cas.expire_stale_leases(&self.draining[idx].db);
            let status = drain_status_db::<A>(&self.draining[idx].db)?;
            if !status.can_seal() {
                idx += 1;
                continue;
            }

            // Reclaim any refcount=0 cas_objects rows from this draining DB using union protection
            // against `active` and all other draining DBs BEFORE sealing read-only!
            {
                let mut others: Vec<&Db> = Vec::with_capacity(self.draining.len());
                others.push(&self.active.db);
                for (j, other) in self.draining.iter().enumerate() {
                    if j != idx {
                        others.push(&other.db);
                    }
                }
                self.cas
                    .gc_unreferenced_with_fault(&self.draining[idx].db, &others, 1024, None)?;
            }

            // Verify zero cas_objects rows remain before sealing.
            let remaining_cas =
                parse_usize(&self.draining[idx].db.one("SELECT count(*) FROM cas_objects", &[])?, 0)?;
            if remaining_cas != 0 {
                idx += 1;
                continue;
            }

            // Fold WAL into the main DB and switch to DELETE journal mode so SQLite
            // can open the sealed 0o444 file strictly read-only without needing -shm/-wal.
            let ep = self.draining.remove(idx);
            let id = ep.id;
            let filename = ep.filename;
            let path = ep.path;
            let _ = ep.db.incremental_vacuum(INCREMENTAL_VACUUM_PAGES);
            let _ = ep.db.wal_checkpoint_truncate();
            let _ = ep.db.run("PRAGMA journal_mode=DELETE", &[]);
            drop(ep.db); // Closes via Db::drop -> with_fork_lock!

            // Remove empty WAL/SHM sidecars if present before sealing read-only.
            for suffix in ["-wal", "-shm"] {
                let mut side = path.as_os_str().to_os_string();
                side.push(suffix);
                let side_path = PathBuf::from(side);
                if side_path.exists() {
                    let _ = fs::remove_file(&side_path);
                }
            }
            fs::set_permissions(&path, Permissions::from_mode(0o444)).map_err(|_| "bad_spool")?;
            let ro_db = open_ro_epoch(&path, &self.authority)?;
            self.sealed.push(EpochHandle {
                id,
                state: EpochState::Sealed,
                filename,
                path,
                db: ro_db,
            });
            newly_sealed.push(id);
        }
        if !newly_sealed.is_empty() {
            self.persist_meta()?;
        }
        Ok(newly_sealed)
    }

    /// Union CAS GC across `active + draining`: deletes unreferenced/unleased `cas_objects`
    /// rows from every non-sealed epoch while NEVER unlinking disk bytes still referenced
    /// or leased in ANY `active` or `draining` epoch.
    pub fn gc_cas_union(&self, limit: usize) -> Result<usize> {
        let mut total_unlinked = 0usize;
        let draining_refs: Vec<&Db> = self.draining.iter().map(|e| &e.db).collect();
        total_unlinked +=
            self.cas.gc_unreferenced_with_fault(&self.active.db, &draining_refs, limit, None)?;

        for (i, d) in self.draining.iter().enumerate() {
            let mut others: Vec<&Db> = Vec::with_capacity(self.draining.len());
            others.push(&self.active.db);
            for (j, other) in self.draining.iter().enumerate() {
                if i != j {
                    others.push(&other.db);
                }
            }
            total_unlinked += self.cas.gc_unreferenced_with_fault(&d.db, &others, limit, None)?;
        }
        Ok(total_unlinked)
    }

    /// Run startup/runtime orphan sweep across the UNION of `active + draining` epochs.
    pub fn sweep_orphans_union(&self) -> Result<crate::cas::SweepStats> {
        let draining_refs: Vec<&Db> = self.draining.iter().map(|e| &e.db).collect();
        self.cas.sweep_orphans(&self.active.db, &draining_refs)
    }

    /// Locate a job across `active + draining + sealed` (newest first).
    fn find_job_across_epochs(&self, key: &str) -> Result<Option<(&EpochHandle, Job)>> {
        if let Some(job) = load_job(&self.active.db, key)? {
            return Ok(Some((&self.active, job)));
        }
        for ep in self.draining.iter().rev() {
            if let Some(job) = load_job(&ep.db, key)? {
                return Ok(Some((ep, job)));
            }
        }
        for ep in self.sealed.iter().rev() {
            if let Some(job) = load_job(&ep.db, key)? {
                return Ok(Some((ep, job)));
            }
        }
        Ok(None)
    }

    fn put_active(&self, put: Put, data: Vec<u8>) -> Result<Reply> {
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
            let need_stage = self
                .cas
                .object_path(&put.sha256)
                .and_then(|p| crate::cas_os::verify_immutable_file(&p, data.len() as u64))
                .is_err();
            if need_stage {
                self.cas.stage_bytes(&data, Some(&put.sha256))?;
            }
        }
        let len_i64 = i64::try_from(put.bytes).map_err(|_| "storage_pressure")?;
        let (reply, evicted_count) = self.active.db.transaction(|| {
            let args = [Text(&put.kind), Text(&put.sha256)];
            let existing = self.active.db.run(
                "SELECT CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END
                 FROM uploads WHERE kind=? AND hash=?",
                &args,
            )?;
            if let Some(row) = existing.first() {
                if parse_usize(row, 0)? != put.bytes {
                    return Err("integrity_lost");
                }
                self.active.db.run(
                    "UPDATE uploads SET staged=unixepoch()
                     WHERE kind=? AND hash=? AND staged <= unixepoch() - 300",
                    &args,
                )?;
                self.active.db.run("DELETE FROM upload_usage WHERE kind=? AND hash=?", &args)?;
                return Ok((json!(put).into(), 0usize));
            }
            let acc = read_accounting(&self.active.db)?;
            let projected = acc.staging_bytes.checked_add(put.bytes).ok_or("storage_pressure")?;
            let (evicted_bytes, evicted_count) = if projected > A::STAGING {
                evict_lru_uploads_db(&self.active.db, projected - A::STAGING)?
            } else {
                (0, 0)
            };
            if use_cas {
                self.active.db.run(
                    "INSERT OR IGNORE INTO cas_objects(sha256, bytes) VALUES(?, ?)",
                    &[Text(&put.sha256), Int(len_i64)],
                )?;
                self.active.db.run(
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
            } else {
                self.active.db.run(
                    "INSERT OR IGNORE INTO uploads(kind,hash,data,storage,cas_sha256,bytes)
                     VALUES(?,?,?,'inline',NULL,?)",
                    &[Text(&put.kind), Text(&put.sha256), Blob(&data), Int(len_i64)],
                )?;
            }
            if self.active.db.changes() == 1 {
                let staging_delta = put.bytes as isize - evicted_bytes as isize;
                adjust_accounting_db(&self.active.db, 0, 0, 0, staging_delta)?;
            }
            Ok((json!(put).into(), evicted_count))
        })?;
        if evicted_count > 0 {
            let _ = self.gc_cas_union(evicted_count.clamp(1, 256));
        }
        Ok(reply)
    }

    fn get_from_epoch(
        &self,
        ep: &EpochHandle,
        job: &Job,
        hash: &str,
        role: &str,
        mem: Option<&Arc<MemoryBudget>>,
    ) -> Result<(Reply, Option<OwnedMemoryGuard>)> {
        if job.receipt_sha256.as_deref() != Some(hash) {
            return Err("receipt_mismatch");
        }
        if role == "receipt" {
            let len_row = ep.db.one("SELECT length(receipt) FROM jobs WHERE key=?", &[Text(&job.key)])?;
            let receipt_len = parse_usize(&len_row, 0)?;
            if receipt_len == 0 || receipt_len > MAX_HEADER {
                return Err("integrity_lost");
            }
            let guard = match mem {
                Some(budget) => Some(budget.reserve_owned(receipt_len)?),
                None => None,
            };
            let bytes = ep.db.one("SELECT receipt FROM jobs WHERE key=?", &[Text(&job.key)])?.into_blob()?;
            if bytes.len() != receipt_len || sha256(&bytes) != hash {
                return Err("integrity_lost");
            }
            return Ok((Reply(json!({"role":role,"sha256":hash,"bytes":bytes.len()}), bytes), guard));
        }
        let bytes = ep.db.one("SELECT receipt FROM jobs WHERE key=?", &[Text(&job.key)])?.into_blob()?;
        if sha256(&bytes) != hash {
            return Err("integrity_lost");
        }
        if ep.state == EpochState::Sealed || job.availability.as_deref() == Some("expired") {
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
        let guard = match mem {
            Some(budget) => Some(budget.reserve_owned(expected_bytes as usize)?),
            None => None,
        };
        let data = A::fetch_cas(&ep.db, &self.cas, &job.key, role)?;
        if desc["sha256"] != sha256(&data) || desc["bytes"] != data.len() {
            return Err("integrity_lost");
        }
        Ok((Reply(desc.clone(), data), guard))
    }

    pub fn handle(&self, op: Op, pins: Option<&A::Pins>, caps: &Value) -> Result<Reply> {
        self.handle_bounded(op, pins, caps, None).map(|(reply, _)| reply)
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
            Op::Lookup(k) => {
                let (_, job) = self.find_job_across_epochs(&k)?.ok_or("unknown_key")?;
                Ok((json!(job).into(), None))
            }
            Op::Get(k, h, r) => {
                let (ep, job) = self.find_job_across_epochs(&k)?.ok_or("unknown_key")?;
                self.get_from_epoch(ep, &job, &h, &r, mem)
            }
            Op::Put(p, bytes) => Ok((self.put_active(p, bytes)?, None)),
            Op::Submit(k, h, labels) => {
                labels.check()?;
                // key_conflict & idempotent replay span `active + draining + sealed` forever!
                if let Some((_, existing)) = self.find_job_across_epochs(&k)? {
                    if existing.manifest_sha256 != h {
                        return Err("key_conflict");
                    }
                    return Ok((json!(existing).into(), None));
                }
                // New admissions strictly enter the `active` epoch only.
                self.active.db.transaction(|| {
                    let acc = read_accounting(&self.active.db)?;
                    let disk = available_bytes(&self.data_dir)?;
                    self.adapter.reserve(&self.active.db, acc, disk, false)?;
                    let pins = pins.ok_or("worker_blocked")?;
                    let manifest_bytes = read_upload_db(&self.active.db, &self.cas, "manifest", &h)?;
                    let m = A::parse(&manifest_bytes)?;
                    for (kind, input_hash, size) in A::inputs(&m) {
                        let rows = self.active.db.run(
                            "SELECT CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END
                             FROM uploads WHERE kind=? AND hash=?",
                            &[Text(kind), Text(input_hash)],
                        )?;
                        let row = rows.first().ok_or("missing_input")?;
                        if parse_usize(row, 0)? != size {
                            return Err("bad_manifest");
                        }
                    }
                    A::check(pins, &m)?;
                    let waiting =
                        self.active.db.one("SELECT count(*) FROM jobs WHERE state='queued'", &[])?;
                    if parse_usize(&waiting, 0)? >= self.limit {
                        return Err("busy");
                    }
                    let mut job = Job {
                        authority: self.authority.clone(),
                        key: k,
                        job_id: crate::platform::job_id()?,
                        manifest_sha256: h,
                        labels,
                        state: "absent".into(),
                        revision: 0,
                        execution: 0,
                        receipt_sha256: None,
                        code: None,
                        availability: None,
                    };
                    save_job(&self.active.db, &mut job, "queued", "admitted")?;
                    mark_upload_used_db(&self.active.db, "manifest", &job.manifest_sha256)?;
                    for (kind, hash, _) in A::inputs(&m) {
                        self.active.db.run(
                            "INSERT OR IGNORE INTO job_inputs VALUES(?,?)",
                            &[Text(&job.key), Text(hash)],
                        )?;
                        mark_upload_used_db(&self.active.db, kind, hash)?;
                    }
                    Ok((json!(job).into(), None))
                })
            }
            Op::Cancel(k, h) => {
                if let Some((ep, mut existing)) = self.find_job_across_epochs(&k)? {
                    if existing.manifest_sha256 != h {
                        return Err("key_conflict");
                    }
                    if ep.state == EpochState::Sealed {
                        return Ok((json!(existing).into(), None));
                    }
                    return ep.db.transaction(|| {
                        match existing.state.as_str() {
                            "running" => save_job(&ep.db, &mut existing, "cancelling", "cancel_requested")?,
                            "queued" => terminal_in_db(
                                &ep.db,
                                &self.cas,
                                &self.data_dir,
                                &self.adapter,
                                &mut existing,
                                Err("cancelled"),
                            )?,
                            _ => (),
                        }
                        Ok((json!(existing).into(), None))
                    });
                }
                self.active.db.transaction(|| {
                    let acc = read_accounting(&self.active.db)?;
                    let disk = available_bytes(&self.data_dir)?;
                    self.adapter.reserve(&self.active.db, acc, disk, true)?;
                    let mut job = Job {
                        authority: self.authority.clone(),
                        key: k,
                        job_id: crate::platform::job_id()?,
                        manifest_sha256: h,
                        labels: Labels::default(),
                        state: "absent".into(),
                        revision: 0,
                        execution: 0,
                        receipt_sha256: None,
                        code: None,
                        availability: None,
                    };
                    terminal_in_db(
                        &self.active.db,
                        &self.cas,
                        &self.data_dir,
                        &self.adapter,
                        &mut job,
                        Err("cancelled"),
                    )?;
                    Ok((json!(job).into(), None))
                })
            }
            Op::Ack(k, h) => {
                let (ep, mut job) = self.find_job_across_epochs(&k)?.ok_or("unknown_key")?;
                if job.receipt_sha256.as_ref() != Some(&h) {
                    return Err("receipt_mismatch");
                }
                if ep.state == EpochState::Sealed {
                    return Ok((json!(job).into(), None));
                }
                ep.db.transaction(|| {
                    if job.availability.as_deref() == Some("retained") {
                        job.availability = Some("acknowledged".into());
                        ep.db.run(
                            "UPDATE jobs SET expires=unixepoch()+3600 WHERE key=?",
                            &[Text(&k)],
                        )?;
                        let state = job.state.clone();
                        save_job(&ep.db, &mut job, &state, "acknowledged")?;
                    }
                    Ok((json!(job).into(), None))
                })
            }
        }
    }

    /// Claim the oldest queued job across `draining` (oldest first) then `active`.
    pub fn claim(&self, pins: &A::Pins) -> Result<Option<Claim<A>>> {
        for ep in self.draining.iter().chain(std::iter::once(&self.active)) {
            if let Some(c) = self.claim_from_db(&ep.db, pins)? {
                return Ok(Some(c));
            }
        }
        Ok(None)
    }

    fn claim_from_db(&self, db: &Db, pins: &A::Pins) -> Result<Option<Claim<A>>> {
        db.transaction(|| {
            let rows = db.run("SELECT key FROM jobs WHERE state='queued' ORDER BY rowid", &[])?;
            let mut first_pin_err: Option<&'static str> = None;
            for row in rows {
                let mut job = load_job(db, row.text(0)?)?.ok_or("integrity_lost")?;
                let manifest =
                    A::parse(&read_upload_db(db, &self.cas, "manifest", &job.manifest_sha256)?)?;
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
                let mut inputs = Vec::with_capacity(specs.len());
                for (kind, hash, size) in specs {
                    let bytes = read_upload_db(db, &self.cas, kind, hash)?;
                    if bytes.len() != size {
                        return Err("bad_manifest");
                    }
                    inputs.push(bytes);
                }
                job.execution += 1;
                save_job(db, &mut job, "running", "claimed")?;
                let token = random_id()?;
                db.run("UPDATE jobs SET token=? WHERE key=?", &[Text(&token), Text(&job.key)])?;
                return Ok(Some(Claim {
                    key: job.key,
                    token,
                    inputs,
                    manifest,
                    _memory_guard: None,
                }));
            }
            if let Some(code) = first_pin_err {
                return Err(code);
            }
            Ok(None)
        })
    }

    /// Finish an active or draining job by `(key, token)`.
    pub fn finish(&self, key: &str, token: &str, result: Result<A::Outputs>) -> Result<()> {
        let (ep, _) = self.find_job_across_epochs(key)?.ok_or("unknown_key")?;
        if ep.state == EpochState::Sealed {
            return Err("stale_execution");
        }
        ep.db.transaction(|| {
            let mut job = load_job(&ep.db, key)?.ok_or("unknown_key")?;
            let owned =
                ep.db.run("SELECT 1 FROM jobs WHERE key=? AND token=?", &[Text(key), Text(token)])?;
            if owned.is_empty() {
                return Err("stale_execution");
            }
            match job.state.as_str() {
                "running" => {
                    terminal_in_db(&ep.db, &self.cas, &self.data_dir, &self.adapter, &mut job, result)
                }
                "cancelling" => terminal_in_db(
                    &ep.db,
                    &self.cas,
                    &self.data_dir,
                    &self.adapter,
                    &mut job,
                    Err("cancelled"),
                ),
                _ => Err("stale_execution"),
            }
        })
    }

    /// Acquire a CAS reader lease for an artifact in either `active` or `draining` epochs.
    pub fn open_cas_artifact_fd(
        &self,
        key: &str,
        receipt_sha256: &str,
        role: &str,
        lease_ttl_secs: u64,
    ) -> Result<(File, String, u64)> {
        let (ep, job) = self.find_job_across_epochs(key)?.ok_or("unknown_key")?;
        if ep.state == EpochState::Sealed {
            return Err("artifact_expired");
        }
        if job.receipt_sha256.as_deref() != Some(receipt_sha256) {
            return Err("receipt_mismatch");
        }
        if job.availability.as_deref() == Some("expired") {
            return Err("artifact_expired");
        }
        let (sha, bytes, lease_id) = ep.db.transaction(|| {
            let row = ep.db.one(
                "SELECT sha256, bytes FROM cas_artifacts WHERE key=? AND role=?",
                &[Text(key), Text(role)],
            )?;
            let sha = row.text(0)?.to_owned();
            let bytes = row.parse_u64(1)?;
            let lease_id = self.cas.acquire_lease(&ep.db, &sha, lease_ttl_secs)?;
            Ok((sha, bytes, lease_id))
        })?;
        match self.cas.open_readonly_fd(&sha, bytes) {
            Ok(file) => Ok((file, lease_id, ep.id)),
            Err(code) => {
                let _ = self.cas.release_lease(&ep.db, &lease_id);
                Err(code)
            }
        }
    }

    pub fn release_cas_lease(&self, epoch_id: u64, lease_id: &str) -> Result<()> {
        if self.active.id == epoch_id {
            return self.cas.release_lease(&self.active.db, lease_id);
        }
        for ep in &self.draining {
            if ep.id == epoch_id {
                return self.cas.release_lease(&ep.db, lease_id);
            }
        }
        Err("unknown_epoch")
    }

    /// Drain aged uploads and expired jobs across `active` and all `draining` epochs,
    /// followed by union CAS GC across `active + draining` and incremental vacuum.
    pub fn collect_batch(&self, batch: usize) -> Result<usize> {
        let clamped = batch.clamp(1, 256);
        let cap = clamped.to_string();
        let mut total_processed = 0usize;

        for ep in std::iter::once(&self.active).chain(self.draining.iter()) {
            let is_draining = ep.state == EpochState::Draining;
            let processed = ep.db.transaction(|| {
                // In draining epochs, any upload no longer referenced by an unfinished job can be
                // purged immediately (no new admissions ever enter a draining epoch).
                let upload_sql = if is_draining {
                    "DELETE FROM uploads
                     WHERE rowid IN (
                         SELECT rowid FROM uploads
                         WHERE NOT EXISTS (SELECT 1 FROM job_inputs WHERE hash = uploads.hash)
                           AND NOT EXISTS (
                               SELECT 1 FROM jobs
                               WHERE receipt IS NULL AND
                                     (project = uploads.hash OR json_extract(snapshot, '$.manifestSha256') = uploads.hash)
                           )
                         ORDER BY staged ASC, rowid ASC
                         LIMIT ?
                     )
                     RETURNING CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END"
                } else {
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
                     RETURNING CASE WHEN storage = 'cas' THEN bytes ELSE length(data) END"
                };
                let deleted_uploads = ep.db.run(upload_sql, &[Text(&cap)])?;
                let mut freed_staging = 0usize;
                for row in &deleted_uploads {
                    freed_staging =
                        freed_staging.checked_add(parse_usize(row, 0)?).ok_or("journal_error")?;
                }
                let rows = ep.db.run(
                    "SELECT key FROM jobs
                     WHERE expires IS NOT NULL AND expires <= unixepoch()
                     ORDER BY expires ASC, rowid ASC LIMIT ?",
                    &[Text(&cap)],
                )?;
                let count = rows.len();
                let mut reclaimed = 0usize;
                for row in rows {
                    let mut job = load_job(&ep.db, row.text(0)?)?.ok_or("integrity_lost")?;
                    reclaimed += A::expire_cas(&ep.db, &job.key)?;
                    ep.db.run("UPDATE jobs SET expires=NULL WHERE key=?", &[Text(&job.key)])?;
                    job.availability = Some("expired".into());
                    let state = job.state.clone();
                    save_job(&ep.db, &mut job, &state, "expired")?;
                }
                if reclaimed > 0 || freed_staging > 0 {
                    adjust_accounting_db(&ep.db, 0, -(reclaimed as isize), 0, -(freed_staging as isize))?;
                }
                Ok(count.max(deleted_uploads.len()))
            })?;
            total_processed += processed;
            if processed > 0 {
                let _ = ep.db.incremental_vacuum(INCREMENTAL_VACUUM_PAGES);
            }
        }

        if total_processed > 0 {
            self.gc_cas_union(clamped)?;
        }
        Ok(total_processed)
    }

    /// Test/admin helper to backdate expiry timestamps in a draining epoch for deterministic drain.
    pub fn expire_epoch_jobs_now(&self, epoch_id: u64) -> Result<()> {
        let ep = self.draining.iter().find(|e| e.id == epoch_id).ok_or("unknown_epoch")?;
        ep.db.run("UPDATE jobs SET expires = unixepoch() - 10 WHERE expires IS NOT NULL", &[])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cas::CAS_THRESHOLD;
    use crate::platform::Scratch;
    use crate::protocol::Wire;

    const EP_WIRE: Wire = Wire {
        uploads: &[("blob", 8 << 20)],
        roles: &["artifact"],
        output: 8 << 20,
    };

    #[derive(Default)]
    struct EpochCasAdapter;

    impl Adapter for EpochCasAdapter {
        type Manifest = String;
        type Pins = ();
        type Outputs = Vec<u8>;
        const SCHEMA: &'static str = "";
        const STAGING: usize = 32 << 20;
        const WIRE: Wire = EP_WIRE;
        const CAS_THRESHOLD: usize = CAS_THRESHOLD;
        const CAS_ENABLED: bool = true;

        fn parse(data: &[u8]) -> Result<String> {
            let v: Value = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
            v["blob"].as_str().map(str::to_owned).ok_or("bad_manifest")
        }
        fn validate(&self, _: &Put, _: &[u8]) -> Result<()> { Ok(()) }
        fn inputs(m: &String) -> Vec<(&str, &str, usize)> {
            if m.is_empty() {
                return vec![];
            }
            let mut parts = m.splitn(2, ':');
            let hash = parts.next().unwrap();
            let len = parts.next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
            vec![("blob", hash, len)]
        }
        fn check(_: &(), _: &String) -> Result<()> { Ok(()) }
        fn receipt(_: Option<&String>) -> Value { json!({"kind":"epoch.test.v1"}) }
        fn artifacts(o: &Vec<u8>) -> Vec<(&str, &[u8])> { vec![("artifact", o.as_slice())] }
        fn store(_: &Db, _: &str, _: &Vec<u8>) -> Result<()> { Ok(()) }
        fn fetch(_: &Db, _: &str, _: &str) -> Result<Vec<u8>> { Err("unknown_role") }
        fn expire(_: &Db, _: &str) -> Result<usize> { Ok(0) }
    }

    #[test]
    fn two_stage_epoch_rollover_retains_blob_a_blocks_premature_seal_and_enforces_sealed_key_conflict() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let mut store = EpochStore::<EpochCasAdapter>::open(dir.path(), 16).unwrap();

        // Stage blobA (>= 128 KiB -> CAS) and run job "key-e1" producing blobA as artifact in epoch 1.
        let blob_a = vec![0xA1u8; 200_000];
        let sha_a = sha256(&blob_a);
        let m1 = serde_json::to_vec(&json!({"blob": format!("{sha_a}:{}", blob_a.len())})).unwrap();
        let mh1 = sha256(&m1);
        store
            .handle(Op::Put(Put { kind: "blob".into(), sha256: sha_a.clone(), bytes: blob_a.len() }, blob_a.clone()), None, &Value::Null)
            .unwrap();
        store
            .handle(Op::Put(Put { kind: "manifest".into(), sha256: mh1.clone(), bytes: m1.len() }, m1), None, &Value::Null)
            .unwrap();
        store.handle(Op::Submit("key-e1".into(), mh1.clone(), Labels::default()), Some(&()), &Value::Null).unwrap();
        let c1 = store.claim(&()).unwrap().unwrap();
        store.finish("key-e1", &c1.token, Ok(blob_a.clone())).unwrap();
        let snap1 = store.handle(Op::Lookup("key-e1".into()), None, &Value::Null).unwrap().0;
        let rhash1 = snap1["receiptSha256"].as_str().unwrap().to_owned();

        // Stage a second unfinished job "key-e1-inflight" right before rotation.
        store.handle(Op::Submit("key-e1-inflight".into(), mh1.clone(), Labels::default()), Some(&()), &Value::Null).unwrap();

        // Stage 1: Rotate epoch 1 -> Draining, create epoch 2 -> Active.
        let e2 = store.rotate().unwrap();
        assert_eq!(e2, 2);

        // Also stage blobA in epoch 2 (`active`) so both epochs reference blobA.
        store
            .handle(Op::Put(Put { kind: "blob".into(), sha256: sha_a.clone(), bytes: blob_a.len() }, blob_a.clone()), None, &Value::Null)
            .unwrap();

        // Epoch 1 CANNOT seal while unfinished jobs, uploads, cas_artifacts, or cas_leases remain.
        assert!(store.try_seal_draining().unwrap().is_empty());
        let st = store.draining_status(1).unwrap();
        assert_eq!(st.unfinished_jobs, 1);
        assert!(st.uploads >= 1);
        assert_eq!(st.cas_artifacts, 1);

        // Ack works on draining epoch 1!
        let acked = store.handle(Op::Ack("key-e1".into(), rhash1.clone()), None, &Value::Null).unwrap().0;
        assert_eq!(acked["availability"], "acknowledged");

        // Acquire a lease on epoch 1's cas_artifact before expiring.
        let (_leased_fd, lease_id, lease_epoch) = store.open_cas_artifact_fd("key-e1", &rhash1, "artifact", 300).unwrap();
        assert_eq!(lease_epoch, 1);

        // Finish in-flight job in draining epoch 1.
        let c_inf = store.claim(&()).unwrap().unwrap();
        assert_eq!(c_inf.key, "key-e1-inflight");
        store.finish("key-e1-inflight", &c_inf.token, Ok(blob_a.clone())).unwrap();

        // Expire all jobs + uploads in draining epoch 1 -> lease STILL blocks sealing!
        store.expire_epoch_jobs_now(1).unwrap();
        assert!(store.collect_batch(64).unwrap() >= 1);
        assert!(store.try_seal_draining().unwrap().is_empty());
        assert_eq!(store.draining_status(1).unwrap().cas_leases, 1);
        // blobA MUST still be intact on disk!
        assert_eq!(store.cas().read_bytes(&sha_a, blob_a.len() as u64).unwrap(), blob_a);

        // Release lease -> NOW epoch 1 seals cleanly to 0o444 read-only!
        store.release_cas_lease(1, &lease_id).unwrap();
        let sealed = store.try_seal_draining().unwrap();
        assert_eq!(sealed, vec![1]);

        let info1 = store.epoch_infos().into_iter().find(|e| e.id == 1).unwrap();
        assert_eq!(info1.state, EpochState::Sealed);
        assert_eq!(info1.mode, 0o444);

        // Union CAS GC preserved blobA because epoch 2 (`active`) still references blobA!
        assert!(store.cas().object_path(&sha_a).unwrap().is_file());
        assert_eq!(store.cas().read_bytes(&sha_a, blob_a.len() as u64).unwrap(), blob_a);

        // Lookup, receipt Get, idempotent Submit, and key_conflict span sealed epoch 1 forever!
        let looked = store.handle(Op::Lookup("key-e1".into()), None, &Value::Null).unwrap().0;
        assert_eq!(looked["receiptSha256"], rhash1);
        let rbytes = store
            .handle(Op::Get("key-e1".into(), rhash1.clone(), "receipt".into()), None, &Value::Null)
            .unwrap()
            .1;
        assert_eq!(sha256(&rbytes), rhash1);
        assert_eq!(
            store.handle(Op::Get("key-e1".into(), rhash1.clone(), "artifact".into()), None, &Value::Null).err(),
            Some("artifact_expired")
        );
        // Different manifest on sealed key MUST return key_conflict!
        let other_manifest = sha256(b"different");
        assert_eq!(
            store.handle(Op::Submit("key-e1".into(), other_manifest, Labels::default()), Some(&()), &Value::Null).err(),
            Some("key_conflict")
        );
        // Same manifest replays idempotently without writing to sealed epoch!
        let replay = store.handle(Op::Submit("key-e1".into(), mh1, Labels::default()), Some(&()), &Value::Null).unwrap().0;
        assert_eq!(replay["receiptSha256"], rhash1);

        // Reopen across supervisor restart -> sealed epoch 1 + active epoch 2 + blobA survive intact!
        drop(store);
        let reopened = EpochStore::<EpochCasAdapter>::open(dir.path(), 16).unwrap();
        assert_eq!(reopened.active_epoch_id(), 2);
        assert_eq!(reopened.cas().read_bytes(&sha_a, blob_a.len() as u64).unwrap(), blob_a);
        assert_eq!(
            reopened.handle(Op::Lookup("key-e1".into()), None, &Value::Null).unwrap().0["receiptSha256"],
            rhash1
        );
        assert_eq!(
            reopened
                .handle(Op::Submit("key-e1".into(), sha256(b"other"), Labels::default()), Some(&()), &Value::Null)
                .err(),
            Some("key_conflict")
        );
    }
}

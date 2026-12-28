//! Crash-safe content-addressed object store (`OBJECTS`) backed by immutable `0o400`
//! files under `$DATA/cas/sha256/<aa>/<bb>/<digest>` and atomic SQLite refcount triggers.
//!
//! Publication strictly follows `spec/models/publication.py::Blob`:
//!   write tmp + streaming SHA-256 -> fchmod(0o400) -> fsync/F_FULLFSYNC
//!   -> atomic no-overwrite rename/link -> parent dir sync -> SQLite metadata commit.
//!
//! Deletion strictly deletes `cas_objects` inside `BEGIN IMMEDIATE ... COMMIT` (only
//! when `refcount == 0` and zero active `cas_leases` remain) BEFORE unlinking disk bytes.
use crate::Result;
use crate::cas_os::{
    CloneMethod, PublishOutcome, SyncMode, clone_or_copy, publish_no_overwrite, set_readonly_0400,
    sync_dir, sync_file, verify_immutable_file,
};
use crate::fd_pass::verify_immutable_fd;
use crate::journal::private_dir;
use crate::platform::{Sha256, random_id};
use crate::protocol::digest;
use crate::sqlite::{
    Db,
    Param::{Int, Text},
};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Payload threshold above which CAS-enabled adapters spill blobs out of SQLite.
pub const CAS_THRESHOLD: usize = 128 * 1024;

const STREAM_CHUNK: usize = 256 * 1024;

/// Deterministic crash-injection boundaries covering all 5 CAS publish and GC phases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPoint {
    /// Crash after writing `$DATA/cas/tmp/<id>.part` (before `fchmod`/`fsync`/publish).
    AfterTmpWrite,
    /// Crash after `fchmod(0o400)` + `fsync`/`F_FULLFSYNC` (before atomic rename/link).
    AfterFsync,
    /// Crash after atomic publish creates named CAS file, before shard dir sync & SQLite commit.
    AfterRenamePreDirSync,
    /// Crash after shard dir sync, immediately before SQLite metadata commit.
    AfterDirSyncPreCommit,
    /// Crash during GC after SQLite deletes the unreferenced `cas_objects` row and commits,
    /// immediately before unlinking the file on disk.
    AfterGcCommitPreUnlink,
}

/// Verified immutable CAS object staged durably on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedBlob {
    pub sha256: String,
    pub bytes: u64,
    pub path: PathBuf,
    pub outcome: PublishOutcome,
}

/// Summary of startup orphan sweep run under exclusive `worker.lock`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SweepStats {
    pub tmp_removed: usize,
    pub orphans_removed: usize,
    pub live_verified: usize,
}

#[derive(Clone, Debug)]
pub struct CasStore {
    root: PathBuf,
    tmp_dir: PathBuf,
    objects_dir: PathBuf,
    sync_mode: SyncMode,
}

impl CasStore {
    pub fn new(data_dir: &Path, sync_mode: SyncMode) -> Self {
        let root = data_dir.join("cas");
        Self {
            tmp_dir: root.join("tmp"),
            objects_dir: root.join("sha256"),
            root,
            sync_mode,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn objects_dir(&self) -> &Path {
        &self.objects_dir
    }

    pub fn tmp_dir(&self) -> &Path {
        &self.tmp_dir
    }

    pub fn sync_mode(&self) -> SyncMode {
        self.sync_mode
    }

    pub fn set_sync_mode(&mut self, sync_mode: SyncMode) {
        self.sync_mode = sync_mode;
    }

    /// Ensure `$DATA/cas/{tmp,sha256}` exist as private `0o700` directories owned by `euid`.
    pub fn init(&self) -> Result<()> {
        private_dir(&self.root)?;
        private_dir(&self.tmp_dir)?;
        private_dir(&self.objects_dir)?;
        Ok(())
    }

    /// Deterministic sharded path `$DATA/cas/sha256/<aa>/<bb>/<digest>` after strict digest check.
    pub fn object_path(&self, sha256: &str) -> Result<PathBuf> {
        if !digest(sha256) {
            return Err("integrity_lost");
        }
        Ok(self.objects_dir.join(&sha256[0..2]).join(&sha256[2..4]).join(sha256))
    }

    /// Stage an in-memory payload durably into CAS as an immutable `0o400` file.
    pub fn stage_bytes(&self, data: &[u8], expected_sha256: Option<&str>) -> Result<StagedBlob> {
        self.stage_bytes_with_fault(data, expected_sha256, None)
    }

    /// Stage an in-memory payload with an optional deterministic publish crash injection point.
    pub fn stage_bytes_with_fault(
        &self,
        data: &[u8],
        expected_sha256: Option<&str>,
        fault: Option<CrashPoint>,
    ) -> Result<StagedBlob> {
        let mut cursor = std::io::Cursor::new(data);
        self.stage_reader_with_fault(&mut cursor, data.len() as u64, expected_sha256, fault)
    }

    /// Stream a payload of `expected_bytes` in 256 KiB chunks directly into CAS with bounded RSS.
    pub fn stage_reader(
        &self,
        reader: &mut impl Read,
        expected_bytes: u64,
        expected_sha256: Option<&str>,
    ) -> Result<StagedBlob> {
        self.stage_reader_with_fault(reader, expected_bytes, expected_sha256, None)
    }

    /// Stream a payload into CAS with an optional deterministic crash injection point.
    pub fn stage_reader_with_fault(
        &self,
        reader: &mut impl Read,
        expected_bytes: u64,
        expected_sha256: Option<&str>,
        fault: Option<CrashPoint>,
    ) -> Result<StagedBlob> {
        if expected_bytes == 0 {
            return Err("bad_request");
        }
        if let Some(exp) = expected_sha256
            && !digest(exp)
        {
            return Err("bad_request");
        }
        self.init()?;

        let tmp_path = self.tmp_dir.join(format!("{}.part", random_id()?));
        let mut tmp_file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|_| "storage_pressure")?;

        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; STREAM_CHUNK];
        let mut written = 0u64;
        let stream_res = (|| -> Result<()> {
            loop {
                let n = reader.read(&mut buf).map_err(|_| "bad_frame")?;
                if n == 0 {
                    break;
                }
                written = written.checked_add(n as u64).ok_or("storage_pressure")?;
                if written > expected_bytes {
                    return Err("digest_mismatch");
                }
                hasher.update(&buf[..n]);
                tmp_file.write_all(&buf[..n]).map_err(|_| "storage_pressure")?;
            }
            if written != expected_bytes {
                return Err("digest_mismatch");
            }
            Ok(())
        })();
        if let Err(code) = stream_res {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(code);
        }

        let computed = hasher.finalize();
        if let Some(exp) = expected_sha256
            && computed != exp
        {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err("digest_mismatch");
        }

        if fault == Some(CrashPoint::AfterTmpWrite) {
            return Err("injected_crash");
        }

        if let Err(code) = set_readonly_0400(&tmp_file).and_then(|_| sync_file(&tmp_file, self.sync_mode)) {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(code);
        }
        drop(tmp_file);

        if fault == Some(CrashPoint::AfterFsync) {
            return Err("injected_crash");
        }

        let shard_l1 = self.objects_dir.join(&computed[0..2]);
        let shard_l2 = shard_l1.join(&computed[2..4]);
        let l1_new = !shard_l1.exists();
        let l2_new = !shard_l2.exists();
        if let Err(code) = private_dir(&shard_l1).and_then(|_| private_dir(&shard_l2)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(code);
        }

        let dst_path = shard_l2.join(&computed);
        let outcome = match publish_no_overwrite(&tmp_path, &dst_path) {
            Ok(PublishOutcome::Published) => PublishOutcome::Published,
            Ok(PublishOutcome::AlreadyPresent) => {
                // Verify existing file metadata (uid, 0o400, exact size) before discarding tmp.
                let verify = verify_immutable_file(&dst_path, written);
                let _ = fs::remove_file(&tmp_path);
                verify?;
                PublishOutcome::AlreadyPresent
            }
            Err(code) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(code);
            }
        };

        if fault == Some(CrashPoint::AfterRenamePreDirSync) {
            return Err("injected_crash");
        }

        if outcome == PublishOutcome::Published {
            sync_dir(&shard_l2, self.sync_mode)?;
            if l2_new {
                sync_dir(&shard_l1, self.sync_mode)?;
            }
            if l1_new {
                sync_dir(&self.objects_dir, self.sync_mode)?;
            }
        }

        if fault == Some(CrashPoint::AfterDirSyncPreCommit) {
            return Err("injected_crash");
        }

        Ok(StagedBlob { sha256: computed, bytes: written, path: dst_path, outcome })
    }

    /// Read and cryptographically verify a CAS object's full bytes.
    pub fn read_bytes(&self, sha256: &str, expected_bytes: u64) -> Result<Vec<u8>> {
        let mut file = self.open_readonly_fd(sha256, expected_bytes)?;
        let cap = usize::try_from(expected_bytes).map_err(|_| "storage_pressure")?;
        let mut data = Vec::with_capacity(cap);
        file.read_to_end(&mut data).map_err(|_| "integrity_lost")?;
        if data.len() as u64 != expected_bytes || crate::sha256(&data) != sha256 {
            return Err("integrity_lost");
        }
        Ok(data)
    }

    /// Open a strictly read-only, immutability-verified descriptor to a CAS object
    /// suitable for zero-copy `SCM_RIGHTS` handoff.
    pub fn open_readonly_fd(&self, sha256: &str, expected_bytes: u64) -> Result<File> {
        let path = self.object_path(sha256)?;
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|_| "integrity_lost")?;
        let info = verify_immutable_fd(file.as_raw_fd(), Some(&self.objects_dir))
            .map_err(|_| "integrity_lost")?;
        if info.bytes != expected_bytes {
            return Err("integrity_lost");
        }
        Ok(file)
    }

    /// Materialize a CAS object into a new scratch path via APFS `clonefile` / Linux `FICLONE`
    /// / `copy_file_range` / 256 KiB streaming fallback.
    pub fn materialize_to_scratch(&self, sha256: &str, expected_bytes: u64, dst: &Path) -> Result<CloneMethod> {
        let src = self.object_path(sha256)?;
        verify_immutable_file(&src, expected_bytes)?;
        clone_or_copy(&src, dst)
    }

    /// Acquire a durable reader lease preventing GC of `sha256` until released or TTL expires.
    pub fn acquire_lease(&self, db: &Db, sha256: &str, ttl_secs: u64) -> Result<String> {
        if !digest(sha256) || ttl_secs == 0 {
            return Err("bad_request");
        }
        let lease_id = random_id()?;
        let pid = std::process::id() as i64;
        let ttl = i64::try_from(ttl_secs).map_err(|_| "bad_request")?;
        db.run(
            "INSERT INTO cas_leases(lease_id, sha256, pid, acquired_at, expires_at)
             VALUES(?, ?, ?, unixepoch(), unixepoch() + ?)",
            &[Text(&lease_id), Text(sha256), Int(pid), Int(ttl)],
        )?;
        Ok(lease_id)
    }

    /// Release a previously acquired reader lease.
    pub fn release_lease(&self, db: &Db, lease_id: &str) -> Result<()> {
        db.run("DELETE FROM cas_leases WHERE lease_id=?", &[Text(lease_id)])?;
        Ok(())
    }

    /// Remove leases whose TTL has expired.
    pub fn expire_stale_leases(&self, db: &Db) -> Result<usize> {
        db.run("DELETE FROM cas_leases WHERE expires_at <= unixepoch()", &[])?;
        Ok(db.changes())
    }

    /// Reclaim up to `limit` unreferenced, unleased CAS objects:
    /// deletes SQLite metadata inside `BEGIN IMMEDIATE ... COMMIT` first, then unlinks files.
    pub fn gc_unreferenced(&self, db: &Db, limit: usize) -> Result<usize> {
        self.gc_unreferenced_with_fault(db, &[], limit, None)
    }

    /// Union GC across `active` + optional `draining` epoch DBs with optional crash injection.
    pub fn gc_unreferenced_with_fault(
        &self,
        db: &Db,
        extra_draining_dbs: &[&Db],
        limit: usize,
        fault: Option<CrashPoint>,
    ) -> Result<usize> {
        let cap = i64::try_from(limit.clamp(1, 1024)).map_err(|_| "bad_request")?;

        // Collect any digests still referenced or leased in draining epochs so we never
        // unlink a shared CAS file needed by another non-sealed epoch.
        let mut protected_elsewhere = BTreeSet::new();
        for other in extra_draining_dbs {
            let rows = other.run(
                "SELECT sha256 FROM cas_objects WHERE refcount > 0
                 UNION
                 SELECT sha256 FROM cas_leases WHERE expires_at > unixepoch()",
                &[],
            )?;
            for row in rows {
                protected_elsewhere.insert(row.text(0)?.to_owned());
            }
        }

        let deleted_digests: Vec<String> = db.transaction(|| {
            db.run("DELETE FROM cas_leases WHERE expires_at <= unixepoch()", &[])?;
            let rows = db.run(
                "SELECT sha256 FROM cas_objects
                 WHERE refcount = 0
                   AND NOT EXISTS (SELECT 1 FROM cas_leases WHERE cas_leases.sha256 = cas_objects.sha256)
                 ORDER BY created_at ASC, sha256 ASC
                 LIMIT ?",
                &[Int(cap)],
            )?;
            let mut reclaimed = Vec::with_capacity(rows.len());
            for row in rows {
                let sha = row.text(0)?.to_owned();
                db.run(
                    "DELETE FROM cas_objects
                     WHERE sha256 = ?
                       AND refcount = 0
                       AND NOT EXISTS (SELECT 1 FROM cas_leases WHERE cas_leases.sha256 = ?)",
                    &[Text(&sha), Text(&sha)],
                )?;
                if db.changes() == 1 {
                    reclaimed.push(sha);
                }
            }
            Ok(reclaimed)
        })?;

        if fault == Some(CrashPoint::AfterGcCommitPreUnlink) {
            return Err("injected_crash");
        }

        let mut unlinked = 0usize;
        for sha in deleted_digests {
            if protected_elsewhere.contains(&sha) {
                continue;
            }
            let path = self.object_path(&sha)?;
            match fs::remove_file(&path) {
                Ok(()) => unlinked += 1,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => unlinked += 1,
                Err(_) => return Err("storage_pressure"),
            }
        }
        Ok(unlinked)
    }

    /// Startup orphan sweep run under exclusive `worker.lock`.
    ///
    /// 1. Purges all leftover `$DATA/cas/tmp/*` staging files.
    /// 2. Verifies every live `cas_objects` row in `db` has an intact `0o400` file of exact size.
    /// 3. Removes any `$DATA/cas/sha256/<aa>/<bb>/<digest>` file absent from the union of
    ///    `cas_objects` across `db` and `extra_draining_dbs`.
    pub fn sweep_orphans(&self, db: &Db, extra_draining_dbs: &[&Db]) -> Result<SweepStats> {
        let mut stats = SweepStats::default();
        let mut live = BTreeSet::new();

        // Collect and verify all committed CAS objects in the active DB.
        let active_rows = db.run("SELECT sha256, bytes FROM cas_objects", &[])?;
        for row in active_rows {
            let sha = row.text(0)?.to_owned();
            let bytes = row.parse_u64(1)?;
            let path = self.object_path(&sha)?;
            verify_immutable_file(&path, bytes)?;
            live.insert(sha);
            stats.live_verified += 1;
        }
        for other in extra_draining_dbs {
            let rows = other.run("SELECT sha256, bytes FROM cas_objects", &[])?;
            for row in rows {
                let sha = row.text(0)?.to_owned();
                let bytes = row.parse_u64(1)?;
                let path = self.object_path(&sha)?;
                verify_immutable_file(&path, bytes)?;
                live.insert(sha);
            }
        }

        // If no CAS directory exists on disk yet (and live set was empty above), nothing to sweep.
        if !self.root.try_exists().map_err(|_| "bad_spool")? {
            return Ok(stats);
        }

        // 1. Purge all `$DATA/cas/tmp/*` leftovers from incomplete publishes.
        if self.tmp_dir.try_exists().map_err(|_| "bad_spool")? {
            for entry in fs::read_dir(&self.tmp_dir).map_err(|_| "bad_spool")? {
                let entry = entry.map_err(|_| "bad_spool")?;
                let path = entry.path();
                let meta = path.symlink_metadata().map_err(|_| "bad_spool")?;
                if meta.is_dir() {
                    fs::remove_dir_all(&path).map_err(|_| "bad_spool")?;
                } else {
                    fs::remove_file(&path).map_err(|_| "bad_spool")?;
                }
                stats.tmp_removed += 1;
            }
        }

        // 2. Sweep unreferenced files under `$DATA/cas/sha256/<aa>/<bb>/<digest>`.
        if self.objects_dir.try_exists().map_err(|_| "bad_spool")? {
            for l1 in fs::read_dir(&self.objects_dir).map_err(|_| "bad_spool")? {
                let l1 = l1.map_err(|_| "bad_spool")?;
                let l1_path = l1.path();
                if !l1.file_type().map_err(|_| "bad_spool")?.is_dir() {
                    fs::remove_file(&l1_path).map_err(|_| "bad_spool")?;
                    stats.orphans_removed += 1;
                    continue;
                }
                for l2 in fs::read_dir(&l1_path).map_err(|_| "bad_spool")? {
                    let l2 = l2.map_err(|_| "bad_spool")?;
                    let l2_path = l2.path();
                    if !l2.file_type().map_err(|_| "bad_spool")?.is_dir() {
                        fs::remove_file(&l2_path).map_err(|_| "bad_spool")?;
                        stats.orphans_removed += 1;
                        continue;
                    }
                    for obj in fs::read_dir(&l2_path).map_err(|_| "bad_spool")? {
                        let obj = obj.map_err(|_| "bad_spool")?;
                        let obj_path = obj.path();
                        let name = obj.file_name();
                        let keep = name.to_str().is_some_and(|s| live.contains(s));
                        if !keep {
                            let meta = obj_path.symlink_metadata().map_err(|_| "bad_spool")?;
                            if meta.is_dir() {
                                fs::remove_dir_all(&obj_path).map_err(|_| "bad_spool")?;
                            } else {
                                fs::remove_file(&obj_path).map_err(|_| "bad_spool")?;
                            }
                            stats.orphans_removed += 1;
                        }
                    }
                }
            }
        }

        Ok(stats)
    }
}

//! CAS crash-recovery, trigger refcount conservation, lease protection, CoW clonefile,
//! WAL growth ceiling (<64 KiB), and SCM_RIGHTS immutability enforcement tests (`G7`).
use hiram_runtime::cas::{CAS_THRESHOLD, CasStore, CrashPoint};
use hiram_runtime::cas_os::{CloneMethod, SyncMode, set_readonly_0400};
use hiram_runtime::fd_pass::{recv_immutable_fd, send_fd};
use hiram_runtime::journal::{Adapter, Journal};
use hiram_runtime::platform::Scratch;
use hiram_runtime::protocol::{Labels, Op, Put, Wire};
use hiram_runtime::sha256;
use hiram_runtime::sqlite::{Db, DbOptions, Param};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Instant;

const CAS_WIRE: Wire = Wire {
    uploads: &[("blob", 32 << 20), ("aux", 32 << 20)],
    roles: &["artifact"],
    output: 32 << 20,
};

#[derive(Default)]
struct CasTestAdapter;

impl Adapter for CasTestAdapter {
    type Manifest = String;
    type Pins = ();
    type Outputs = Vec<u8>;
    const SCHEMA: &'static str = "";
    const STAGING: usize = 64 << 20;
    const WIRE: Wire = CAS_WIRE;
    const CAS_THRESHOLD: usize = CAS_THRESHOLD;
    const CAS_ENABLED: bool = true;

    fn parse(data: &[u8]) -> hiram_runtime::Result<String> {
        let v: Value = serde_json::from_slice(data).map_err(|_| "bad_manifest")?;
        v["blob"].as_str().map(str::to_owned).ok_or("bad_manifest")
    }
    fn validate(&self, _: &Put, _: &[u8]) -> hiram_runtime::Result<()> {
        Ok(())
    }
    fn inputs(m: &String) -> Vec<(&str, &str, usize)> {
        if m.is_empty() {
            return vec![];
        }
        let mut parts = m.splitn(2, ':');
        let hash = parts.next().unwrap();
        let len = parts.next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
        vec![("blob", hash, len)]
    }
    fn check(_: &(), _: &String) -> hiram_runtime::Result<()> {
        Ok(())
    }
    fn receipt(_: Option<&String>) -> Value {
        json!({"kind": "cas.test.v1"})
    }
    fn artifacts(output: &Vec<u8>) -> Vec<(&str, &[u8])> {
        vec![("artifact", output.as_slice())]
    }
    fn store(_: &Db, _: &str, _: &Vec<u8>) -> hiram_runtime::Result<()> {
        Ok(())
    }
    fn fetch(_: &Db, _: &str, _: &str) -> hiram_runtime::Result<Vec<u8>> {
        Err("unknown_role")
    }
    fn expire(_: &Db, _: &str) -> hiram_runtime::Result<usize> {
        Ok(0)
    }
}

fn count_files_recursive(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    let mut total = 0usize;
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.symlink_metadata().unwrap().is_dir() {
            total += count_files_recursive(&path);
        } else {
            total += 1;
        }
    }
    total
}

fn refcount_of(db: &Db, sha: &str) -> Option<usize> {
    let rows = db
        .run("SELECT refcount FROM cas_objects WHERE sha256=?", &[Param::Text(sha)])
        .unwrap();
    rows.first().map(|r| r.parse_usize(0).unwrap())
}

#[test]
fn cas_all_5_publish_and_gc_crash_boundaries_leave_zero_dangling_refs_or_orphans() {
    let dir = Scratch::new(&std::env::temp_dir()).unwrap();
    let j = Journal::<CasTestAdapter>::open(dir.path(), 8).unwrap();

    // Commit one live baseline CAS blob that must survive every crash and orphan sweep untouched.
    let live_data = vec![0x11u8; 200_000];
    let live_sha = sha256(&live_data);
    j.handle(
        Op::Put(Put { kind: "blob".into(), sha256: live_sha.clone(), bytes: live_data.len() }, live_data.clone()),
        None,
        &Value::Null,
    )
    .unwrap();
    assert_eq!(refcount_of(j.db(), &live_sha), Some(1));
    assert!(j.cas().object_path(&live_sha).unwrap().is_file());

    // Boundaries 1..4: crash at every CAS publish phase BEFORE SQLite commits.
    let publish_faults = [
        (CrashPoint::AfterTmpWrite, 0x21u8),
        (CrashPoint::AfterFsync, 0x22u8),
        (CrashPoint::AfterRenamePreDirSync, 0x23u8),
        (CrashPoint::AfterDirSyncPreCommit, 0x24u8),
    ];

    let mut j = j;
    for (fault, byte) in publish_faults {
        let payload = vec![byte; 200_000];
        let h = sha256(&payload);
        let make_put = || Put { kind: "blob".into(), sha256: h.clone(), bytes: payload.len() };
        let err = j.put_cas_bytes_with_fault(make_put(), &payload, Some(fault)).unwrap_err();
        assert_eq!(err, "injected_crash", "{fault:?}");

        // SQLite MUST contain 0 references to the aborted object.
        assert_eq!(refcount_of(j.db(), &h), None, "{fault:?}");
        assert_eq!(j.accounting().unwrap(), j.recount().unwrap(), "{fault:?}");

        // Simulate supervisor crash + restart under worker.lock -> startup orphan sweep runs!
        drop(j);
        j = Journal::<CasTestAdapter>::open(dir.path(), 8).unwrap();

        // Both cas/tmp/* and any unreferenced cas/sha256/* orphan MUST be completely gone.
        assert_eq!(count_files_recursive(j.cas().tmp_dir()), 0, "{fault:?}");
        assert!(!j.cas().object_path(&h).unwrap().exists(), "orphan survived sweep for {fault:?}");
        // Live baseline blob MUST survive completely intact.
        assert_eq!(refcount_of(j.db(), &live_sha), Some(1));
        assert_eq!(j.cas().read_bytes(&live_sha, live_data.len() as u64).unwrap(), live_data);

        // Retrying the same upload cleanly succeeds after recovery!
        j.put_cas_bytes_with_fault(make_put(), &payload, None).unwrap();
        assert_eq!(refcount_of(j.db(), &h), Some(1));
        assert_eq!(j.cas().read_bytes(&h, payload.len() as u64).unwrap(), payload);
        // Clean it back out so only live_data remains for the next boundary.
        j.db().run("DELETE FROM uploads WHERE kind='blob' AND hash=?", &[Param::Text(&h)]).unwrap();
        assert_eq!(refcount_of(j.db(), &h), Some(0));
        assert_eq!(j.gc_cas(64).unwrap(), 1);
        assert!(!j.cas().object_path(&h).unwrap().exists());
        // Sync accounting after manual delete.
        drop(j);
        j = Journal::<CasTestAdapter>::open(dir.path(), 8).unwrap();
    }

    // Boundary 5: GC crash AFTER SQLite commits DELETE FROM cas_objects, BEFORE unlink on disk.
    let gc_data = vec![0x55u8; 200_000];
    let gc_sha = sha256(&gc_data);
    j.handle(
        Op::Put(Put { kind: "blob".into(), sha256: gc_sha.clone(), bytes: gc_data.len() }, gc_data.clone()),
        None,
        &Value::Null,
    )
    .unwrap();
    j.db().run("DELETE FROM uploads WHERE kind='blob' AND hash=?", &[Param::Text(&gc_sha)]).unwrap();
    assert_eq!(refcount_of(j.db(), &gc_sha), Some(0));
    let gc_path = j.cas().object_path(&gc_sha).unwrap();
    assert!(gc_path.exists());

    let err = j
        .cas()
        .gc_unreferenced_with_fault(j.db(), &[], 64, Some(CrashPoint::AfterGcCommitPreUnlink))
        .unwrap_err();
    assert_eq!(err, "injected_crash");
    // SQLite row is already gone, while the unlinked file still sits on disk.
    assert_eq!(refcount_of(j.db(), &gc_sha), None);
    assert!(gc_path.exists(), "file should still exist before simulated crash recovery");

    // Restart sweeps the orphaned unlinked file cleanly without disturbing live_data.
    drop(j);
    let j = Journal::<CasTestAdapter>::open(dir.path(), 8).unwrap();
    assert!(!gc_path.exists(), "startup sweep must remove post-GC-commit unlinked orphan");
    assert_eq!(refcount_of(j.db(), &live_sha), Some(1));
    assert_eq!(j.cas().read_bytes(&live_sha, live_data.len() as u64).unwrap(), live_data);
    assert_eq!(count_files_recursive(j.cas().objects_dir()), 1);

    // Negative check: deleting a committed CAS file on disk trips integrity_lost on startup!
    let live_path = j.cas().object_path(&live_sha).unwrap();
    drop(j);
    fs::remove_file(&live_path).unwrap();
    assert_eq!(Journal::<CasTestAdapter>::open(dir.path(), 8).err(), Some("integrity_lost"));
}

#[test]
fn cas_duplicate_5x_reput_refcount_is_1_and_triggers_prevent_leaks_and_corruption() {
    let dir = Scratch::new(&std::env::temp_dir()).unwrap();
    let j = Journal::<CasTestAdapter>::open(dir.path(), 8).unwrap();

    let data = vec![0x77u8; 256 * 1024]; // 256 KiB >= CAS_THRESHOLD
    let h = sha256(&data);

    // Re-put identical ("blob", H) 5 times -> refcount MUST remain exactly 1!
    for _ in 0..5 {
        j.handle(
            Op::Put(Put { kind: "blob".into(), sha256: h.clone(), bytes: data.len() }, data.clone()),
            None,
            &Value::Null,
        )
        .unwrap();
        assert_eq!(refcount_of(j.db(), &h), Some(1));
    }
    assert_eq!(j.accounting().unwrap().staging_bytes, data.len());
    assert_eq!(j.accounting().unwrap(), j.recount().unwrap());

    // Put the exact same bytes under a second kind ("aux", H) -> refcount MUST be 2 (never 6).
    j.handle(
        Op::Put(Put { kind: "aux".into(), sha256: h.clone(), bytes: data.len() }, data.clone()),
        None,
        &Value::Null,
    )
    .unwrap();
    assert_eq!(refcount_of(j.db(), &h), Some(2));
    assert_eq!(j.accounting().unwrap().staging_bytes, 2 * data.len());
    assert_eq!(j.accounting().unwrap(), j.recount().unwrap());

    // Immutability trigger blocks mutating storage/cas_sha256 in place.
    assert!(
        j.db()
            .run("UPDATE uploads SET storage='inline', cas_sha256=NULL WHERE kind='blob'", &[])
            .is_err()
    );
    assert_eq!(refcount_of(j.db(), &h), Some(2));

    // Delete ("blob", H) -> refcount drops to 1 and backing file stays intact.
    j.db().run("DELETE FROM uploads WHERE kind='blob' AND hash=?", &[Param::Text(&h)]).unwrap();
    assert_eq!(refcount_of(j.db(), &h), Some(1));
    assert_eq!(j.gc_cas(64).unwrap(), 0);
    assert!(j.cas().object_path(&h).unwrap().is_file());

    // Delete ("aux", H) -> refcount hits 0, GC deletes row and unlinks file.
    j.db().run("DELETE FROM uploads WHERE kind='aux' AND hash=?", &[Param::Text(&h)]).unwrap();
    assert_eq!(refcount_of(j.db(), &h), Some(0));
    assert_eq!(j.gc_cas(64).unwrap(), 1);
    assert_eq!(refcount_of(j.db(), &h), None);
    assert!(!j.cas().object_path(&h).unwrap().exists());

    // Corrupted refcount conservation MUST trip integrity_lost on startup recount_db().
    j.handle(
        Op::Put(Put { kind: "blob".into(), sha256: h.clone(), bytes: data.len() }, data.clone()),
        None,
        &Value::Null,
    )
    .unwrap();
    j.db()
        .run("UPDATE cas_objects SET refcount=99 WHERE sha256=?", &[Param::Text(&h)])
        .unwrap();
    assert_eq!(j.recount().err(), Some("integrity_lost"));
    drop(j);
    assert_eq!(Journal::<CasTestAdapter>::open(dir.path(), 8).err(), Some("integrity_lost"));
}

#[test]
fn cas_lease_vs_expiry_race_and_union_epoch_gc_protect_live_objects() {
    let dir = Scratch::new(&std::env::temp_dir()).unwrap();
    let j = Journal::<CasTestAdapter>::open(dir.path(), 8).unwrap();

    // Stage and run a job whose artifact is >= CAS_THRESHOLD (stored in cas_artifacts).
    let manifest = serde_json::to_vec(&json!({"blob": ""})).unwrap();
    let mh = sha256(&manifest);
    j.handle(
        Op::Put(Put { kind: "manifest".into(), sha256: mh.clone(), bytes: manifest.len() }, manifest),
        None,
        &Value::Null,
    )
    .unwrap();
    j.handle(Op::Submit("k1".into(), mh, Labels::default()), Some(&()), &Value::Null).unwrap();
    let claim = j.claim(&()).unwrap().unwrap();
    let art = vec![0x9Au8; 256 * 1024];
    let art_sha = sha256(&art);
    j.finish("k1", &claim.token, Ok(art.clone())).unwrap();
    let snap = j.handle(Op::Lookup("k1".into()), None, &Value::Null).unwrap().0;
    let rhash = snap["receiptSha256"].as_str().unwrap().to_owned();
    assert_eq!(refcount_of(j.db(), &art_sha), Some(1));
    assert_eq!(j.accounting().unwrap().retained_bytes, art.len());
    assert_eq!(j.accounting().unwrap(), j.recount().unwrap());

    // Open a leased FD to the artifact BEFORE expiry runs.
    let (mut leased_file, lease_id) = j.open_cas_artifact_fd("k1", &rhash, "artifact", 300).unwrap();

    // Expire k1 -> cas_artifacts row deleted -> refcount becomes 0, BUT active lease protects the file!
    j.db().run("UPDATE jobs SET expires = unixepoch() - 10 WHERE key='k1'", &[]).unwrap();
    assert_eq!(j.collect_batch(64).unwrap(), 1);
    assert_eq!(refcount_of(j.db(), &art_sha), Some(0));
    assert!(j.cas().object_path(&art_sha).unwrap().is_file(), "leased object MUST NOT be unlinked");

    // Even across supervisor restart, unexpired lease protects the object from GC & orphan sweep!
    drop(j);
    let j = Journal::<CasTestAdapter>::open(dir.path(), 8).unwrap();
    assert_eq!(refcount_of(j.db(), &art_sha), Some(0));
    assert!(j.cas().object_path(&art_sha).unwrap().is_file());
    let mut read_back = Vec::new();
    leased_file.read_to_end(&mut read_back).unwrap();
    assert_eq!(sha256(&read_back), art_sha);

    // Releasing the lease allows GC to reclaim row and unlink file cleanly.
    j.release_cas_lease(&lease_id).unwrap();
    assert_eq!(j.gc_cas(64).unwrap(), 1);
    assert_eq!(refcount_of(j.db(), &art_sha), None);
    assert!(!j.cas().object_path(&art_sha).unwrap().exists());

    // Union GC test across active + draining epoch DBs sharing one CAS directory.
    let epoch_dir = Scratch::new(&std::env::temp_dir()).unwrap();
    let epoch_canon = epoch_dir.path().canonicalize().unwrap();
    let cas = CasStore::new(&epoch_canon, SyncMode::Fsync);
    let active_db = Db::open(&epoch_canon.join("active.sqlite3")).unwrap();
    let draining_db = Db::open(&epoch_canon.join("draining.sqlite3")).unwrap();
    for db in [&active_db, &draining_db] {
        db.run(
            "CREATE TABLE cas_objects(sha256 TEXT PRIMARY KEY, bytes INTEGER NOT NULL, refcount INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT (unixepoch()))",
            &[],
        )
        .unwrap();
        db.run(
            "CREATE TABLE cas_leases(lease_id TEXT PRIMARY KEY, sha256 TEXT NOT NULL REFERENCES cas_objects(sha256), pid INTEGER NOT NULL, acquired_at INTEGER NOT NULL DEFAULT (unixepoch()), expires_at INTEGER NOT NULL)",
            &[],
        )
        .unwrap();
    }
    let shared_blob = vec![0xC3u8; 200_000];
    let staged = cas.stage_bytes(&shared_blob, None).unwrap();
    draining_db
        .run(
            "INSERT INTO cas_objects(sha256, bytes, refcount) VALUES(?, ?, 1)",
            &[Param::Text(&staged.sha256), Param::Int(staged.bytes as i64)],
        )
        .unwrap();
    active_db
        .run(
            "INSERT INTO cas_objects(sha256, bytes, refcount) VALUES(?, ?, 0)",
            &[Param::Text(&staged.sha256), Param::Int(staged.bytes as i64)],
        )
        .unwrap();
    // Union sweep + GC on active MUST NOT unlink blobA while draining holds refcount=1.
    let sweep = cas.sweep_orphans(&active_db, &[&draining_db]).unwrap();
    assert_eq!(sweep.orphans_removed, 0);
    let unlinked = cas.gc_unreferenced_with_fault(&active_db, &[&draining_db], 64, None).unwrap();
    assert_eq!(unlinked, 0);
    assert!(staged.path.is_file(), "draining epoch ref must protect CAS file");

    // Once draining releases its ref, union GC unlinks blobA cleanly.
    draining_db
        .run("UPDATE cas_objects SET refcount=0 WHERE sha256=?", &[Param::Text(&staged.sha256)])
        .unwrap();
    let unlinked = cas.gc_unreferenced_with_fault(&draining_db, &[&active_db], 64, None).unwrap();
    assert_eq!(unlinked, 1);
    assert!(!staged.path.exists());
}

#[test]
fn cas_cow_clonefile_wal_under_64kib_and_scm_rights_immutability() {
    let dir = Scratch::new(&std::env::temp_dir()).unwrap();
    let j = Journal::<CasTestAdapter>::open_with_options(dir.path(), 8, DbOptions::default()).unwrap();
    assert_eq!(j.db().page_size().unwrap(), 8192);
    j.checkpoint_truncate();

    // Measure WAL growth for a 16 MiB CAS upload commit (must be < 64 KiB on 8192 B pages!).
    let wal_path = dir.path().canonicalize().unwrap().join("journal.sqlite3-wal");
    let wal_before = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    let big = vec![0xE7u8; 16 << 20];
    let big_sha = sha256(&big);
    let put = Put { kind: "blob".into(), sha256: big_sha.clone(), bytes: big.len() };
    let mut cursor = Cursor::new(&big);
    j.put_cas_stream(put, &mut cursor).unwrap();
    let wal_after = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    let wal_delta = wal_after.saturating_sub(wal_before);
    eprintln!(
        "[cas_crash] 16 MiB CAS upload WAL delta (8 KiB page_size): {} B ({:.2} KiB)",
        wal_delta,
        wal_delta as f64 / 1024.0
    );
    assert!(
        wal_delta < 64 * 1024,
        "G7 WAL growth for CAS commit must stay <64 KiB, got {wal_delta} B"
    );

    // CoW materialization via APFS clonefile(CLONE_NOFOLLOW) / Linux FICLONE / fallback.
    let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
    let materialized = scratch.path().join("cloned.bin");
    let t0 = Instant::now();
    let method = j.cas().materialize_to_scratch(&big_sha, big.len() as u64, &materialized).unwrap();
    let clone_ms = t0.elapsed().as_secs_f64() * 1000.0;
    eprintln!("[cas_crash] 16 MiB materialize_to_scratch ({method:?}): {clone_ms:.3} ms");
    #[cfg(target_os = "macos")]
    assert_eq!(method, CloneMethod::Clonefile);
    assert!(clone_ms < 20.0 || !matches!(method, CloneMethod::Clonefile | CloneMethod::Ficlone));
    assert_eq!(sha256(&fs::read(&materialized).unwrap()), big_sha);
    // Deleting the scratch clone must not affect the immutable CAS object.
    fs::remove_file(&materialized).unwrap();
    assert!(j.cas().object_path(&big_sha).unwrap().is_file());

    // Warm SCM_RIGHTS immutable FD handoff (< 20 ms) + exact byte verification.
    let (fd_file, lease_id) = j.open_cas_upload_fd("blob", &big_sha, 60).unwrap();
    let (tx, rx) = UnixStream::pair().unwrap();
    let mut hdr = [0u8; 32];
    let handoff_start = Instant::now();
    send_fd(&tx, b"cas-fd-v1", fd_file.as_raw_fd()).unwrap();
    let (n, recv_fd, info) = recv_immutable_fd(&rx, &mut hdr, Some(j.cas().objects_dir())).unwrap();
    let handoff_ms = handoff_start.elapsed().as_secs_f64() * 1000.0;
    eprintln!("[cas_crash] 16 MiB warm SCM_RIGHTS FD handoff: {handoff_ms:.3} ms");
    assert_eq!(&hdr[..n], b"cas-fd-v1");
    assert_eq!(info.bytes, big.len() as u64);
    assert_eq!(info.mode, 0o400);
    assert!(handoff_ms < 20.0, "G7 warm FD handoff exceeded 20 ms: {handoff_ms:.3} ms");
    let mut recv_file = File::from(recv_fd);
    let mut got = Vec::new();
    recv_file.read_to_end(&mut got).unwrap();
    assert_eq!(sha256(&got), big_sha);
    j.release_cas_lease(&lease_id).unwrap();

    // Negative controls: reject O_RDWR, O_WRONLY, writable 0o600, and out-of-root 0o400 FDs.
    let bad_rw_path = scratch.path().join("mutable.bin");
    let bad_rw = File::options()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&bad_rw_path)
        .unwrap();
    send_fd(&tx, b"rw", bad_rw.as_raw_fd()).unwrap();
    assert_eq!(
        recv_immutable_fd(&rx, &mut hdr, Some(j.cas().objects_dir())).err(),
        Some("mutable_descriptor")
    );

    let bad_wo = File::options().write(true).open(&bad_rw_path).unwrap();
    send_fd(&tx, b"wo", bad_wo.as_raw_fd()).unwrap();
    assert_eq!(
        recv_immutable_fd(&rx, &mut hdr, Some(j.cas().objects_dir())).err(),
        Some("mutable_descriptor")
    );

    let bad_mode600 = File::open(&bad_rw_path).unwrap();
    send_fd(&tx, b"m6", bad_mode600.as_raw_fd()).unwrap();
    assert_eq!(
        recv_immutable_fd(&rx, &mut hdr, Some(j.cas().objects_dir())).err(),
        Some("mutable_descriptor")
    );

    let outside_ro_path = scratch.path().join("outside_0400.bin");
    {
        let mut f = File::options()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&outside_ro_path)
            .unwrap();
        f.write_all(b"outside").unwrap();
        set_readonly_0400(&f).unwrap();
    }
    let outside_ro = File::open(&outside_ro_path).unwrap();
    send_fd(&tx, b"ex", outside_ro.as_raw_fd()).unwrap();
    assert_eq!(
        recv_immutable_fd(&rx, &mut hdr, Some(j.cas().objects_dir())).err(),
        Some("mutable_descriptor")
    );
}

//! WAL, ReadPool, incremental_vacuum, schema-lock, and G2 throughput verification suite.
use hiram_runtime::cas::CAS_THRESHOLD;
use hiram_runtime::journal::{
    Accounting, Adapter, JOURNAL_APPLICATION_ID, JOURNAL_VERSION, Journal, private_dir,
};
use hiram_runtime::platform::{OutputCapture, ProcessLimits, Scratch, run_monitored};
use hiram_runtime::protocol::{Labels, Op, Put, Wire};
use hiram_runtime::sha256;
use hiram_runtime::sqlite::{AutoVacuum, Db, DbOptions, Param};
use hiram_runtime::sqlite_pool::{ReadPool, ReadPoolConfig};
use serde_json::{Value, json};
use std::fs;
use std::io::Cursor;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const BENCH_WIRE: Wire = Wire {
    uploads: &[("blob", 16 << 20)],
    roles: &["payload"],
    output: 16 << 20,
};

/// Inline adapter used for incremental_vacuum DB-shrink verification and v2->v3 migration.
#[derive(Default)]
struct InlineAdapter;

impl Adapter for InlineAdapter {
    type Manifest = String;
    type Pins = ();
    type Outputs = Vec<u8>;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS bench_outputs(
        key TEXT PRIMARY KEY REFERENCES jobs(key), data BLOB NOT NULL);";
    const STAGING: usize = 64 << 20;
    const WIRE: Wire = BENCH_WIRE;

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
        json!({"kind": "bench.inline.v1"})
    }
    fn artifacts(output: &Vec<u8>) -> Vec<(&str, &[u8])> {
        vec![("payload", output.as_slice())]
    }
    fn store(db: &Db, key: &str, output: &Vec<u8>) -> hiram_runtime::Result<()> {
        db.run("INSERT INTO bench_outputs(key,data) VALUES(?,?)", &[Param::Text(key), Param::Blob(output)])?;
        Ok(())
    }
    fn fetch(db: &Db, key: &str, role: &str) -> hiram_runtime::Result<Vec<u8>> {
        if role != "payload" {
            return Err("unknown_role");
        }
        db.one("SELECT data FROM bench_outputs WHERE key=?", &[Param::Text(key)])?.into_blob()
    }
    fn retained_bytes(db: &Db) -> hiram_runtime::Result<usize> {
        db.one("SELECT coalesce(sum(length(data)),0) FROM bench_outputs", &[])?.parse_usize(0)
    }
    fn expire(db: &Db, key: &str) -> hiram_runtime::Result<usize> {
        let sz = db
            .one("SELECT coalesce(sum(length(data)),0) FROM bench_outputs WHERE key=?", &[Param::Text(key)])?
            .parse_usize(0)?;
        db.run("DELETE FROM bench_outputs WHERE key=?", &[Param::Text(key)])?;
        Ok(sz)
    }
}

/// CAS-enabled storage adapter for the G2 500 x 8 MiB unique upload benchmark.
#[derive(Default)]
struct CasBenchAdapter;

impl Adapter for CasBenchAdapter {
    type Manifest = String;
    type Pins = ();
    type Outputs = Vec<u8>;
    const SCHEMA: &'static str = "";
    const STAGING: usize = 128 << 20; // 128 MiB LRU window
    const WIRE: Wire = BENCH_WIRE;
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
        let mut parts = m.splitn(2, ':');
        let hash = parts.next().unwrap();
        let len = parts.next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
        vec![("blob", hash, len)]
    }
    fn check(_: &(), _: &String) -> hiram_runtime::Result<()> {
        Ok(())
    }
    fn receipt(_: Option<&String>) -> Value {
        json!({"kind": "bench.cas.v1"})
    }
    fn artifacts(output: &Vec<u8>) -> Vec<(&str, &[u8])> {
        vec![("payload", output.as_slice())]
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

fn percentile_us(sorted_us: &[u64], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * pct).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)] as f64
}

#[test]
fn wal_v3_options_stmt_cache_and_v2_migration_preserve_4k_and_reject_future() {
    let dir = Scratch::new(&std::env::temp_dir()).unwrap();
    let fresh_dir = dir.path().join("fresh");
    let j = Journal::<InlineAdapter>::open(&fresh_dir, 16).unwrap();

    // New v3 journal MUST use 8192 B pages, AutoVacuum::Incremental, application_id=HRMJ, user_version=3.
    assert_eq!(j.db().page_size().unwrap(), 8192);
    assert_eq!(j.db().auto_vacuum().unwrap(), AutoVacuum::Incremental);
    assert_eq!(j.db().application_id().unwrap(), JOURNAL_APPLICATION_ID);
    assert_eq!(j.db().user_version().unwrap(), JOURNAL_VERSION);
    assert_eq!(
        j.db().one("PRAGMA wal_autocheckpoint", &[]).unwrap().parse_u64(0).unwrap(),
        2048
    );

    // Reject page_size=16384 and wal_autocheckpoint=0 strictly.
    assert_eq!(
        Journal::<InlineAdapter>::open_with_options(
            &dir.path().join("bad16k"),
            4,
            DbOptions { page_size_new: 16384, ..DbOptions::default() }
        )
        .err(),
        Some("bad_config")
    );
    assert_eq!(
        Journal::<InlineAdapter>::open_with_options(
            &dir.path().join("badckpt"),
            4,
            DbOptions { wal_autocheckpoint_pages: 0, ..DbOptions::default() }
        )
        .err(),
        Some("bad_config")
    );

    // Benchmark cached prepared-statement lookup throughput.
    let mh = sha256(b"m");
    for i in 0..200 {
        j.handle(Op::Cancel(format!("k{i:04}"), mh.clone()), None, &Value::Null).unwrap();
    }
    let start = Instant::now();
    for i in 0..10_000 {
        let key = format!("k{:04}", i % 200);
        let snap = j.handle(Op::Lookup(key), None, &Value::Null).unwrap().0;
        assert_eq!(snap["state"], "cancelled");
    }
    let elapsed = start.elapsed();
    let qps = 10_000.0 / elapsed.as_secs_f64();
    eprintln!(
        "[wal_bench] sqlite={} cached_stmts={} lookup_10k={:.2}ms ({:.0} ops/s)",
        Db::libversion(),
        j.db().cached_statement_count(),
        elapsed.as_secs_f64() * 1000.0,
        qps
    );
    assert!(j.db().cached_statement_count() >= 5);
    drop(j);

    // Build a genuine 4096 B v2 journal, migrate to v3, verify 4096 B preserved + inline rows intact.
    let v2_dir = dir.path().join("v2_legacy");
    private_dir(&v2_dir).unwrap();
    let v2_canon = v2_dir.canonicalize().unwrap();
    let v2_db_path = v2_canon.join("journal.sqlite3");
    let sample_blob = b"legacy-v2-inline-payload";
    let sample_hash = sha256(sample_blob);
    {
        let v2_opts = DbOptions {
            page_size_new: 4096,
            auto_vacuum_new: AutoVacuum::None,
            fullfsync: false,
            wal_autocheckpoint_pages: 1000,
        };
        let db = Db::open_with_options(&v2_db_path, v2_opts).unwrap();
        db.run("CREATE TABLE identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1), authority TEXT NOT NULL, version INTEGER NOT NULL)", &[]).unwrap();
        db.run("CREATE TABLE uploads(kind TEXT NOT NULL, hash TEXT NOT NULL, data BLOB NOT NULL, staged INTEGER DEFAULT (unixepoch()), PRIMARY KEY(kind,hash))", &[]).unwrap();
        db.run("CREATE TABLE upload_usage(kind TEXT NOT NULL, hash TEXT NOT NULL, used_at INTEGER NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY(kind,hash), FOREIGN KEY(kind,hash) REFERENCES uploads(kind,hash) ON DELETE CASCADE)", &[]).unwrap();
        db.run("CREATE TABLE jobs(key TEXT PRIMARY KEY, snapshot TEXT NOT NULL CHECK(json_valid(snapshot)), id TEXT GENERATED ALWAYS AS (json_extract(snapshot,'$.jobId')) UNIQUE, state TEXT GENERATED ALWAYS AS (json_extract(snapshot,'$.state')), token TEXT, project TEXT, receipt BLOB, expires INTEGER)", &[]).unwrap();
        db.run("CREATE TABLE events(key TEXT REFERENCES jobs(key), revision INTEGER NOT NULL, prior TEXT NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL, at INTEGER DEFAULT (unixepoch()), PRIMARY KEY(key,revision))", &[]).unwrap();
        db.run("CREATE TABLE job_inputs(key TEXT REFERENCES jobs(key), hash TEXT NOT NULL, PRIMARY KEY(key,hash))", &[]).unwrap();
        db.run("CREATE TABLE accounting(singleton INTEGER PRIMARY KEY CHECK(singleton=1), unfinished_jobs INTEGER NOT NULL DEFAULT 0, retained_bytes INTEGER NOT NULL DEFAULT 0, history_bytes INTEGER NOT NULL DEFAULT 0, staging_bytes INTEGER NOT NULL DEFAULT 0, usage_seq INTEGER NOT NULL DEFAULT 0)", &[]).unwrap();
        db.run("INSERT INTO identity VALUES(1,'v2legacyauth1234',2)", &[]).unwrap();
        db.run(
            "INSERT INTO uploads VALUES('blob',?,?,unixepoch())",
            &[Param::Text(&sample_hash), Param::Blob(sample_blob)],
        )
        .unwrap();
        db.checkpoint_truncate();
    }

    let migrated = Journal::<InlineAdapter>::open(&v2_dir, 8).unwrap();
    assert_eq!(migrated.authority, "v2legacyauth1234");
    assert_eq!(migrated.db().page_size().unwrap(), 4096, "v2->v3 must NOT rewrite 4096 B pages");
    assert_eq!(migrated.db().application_id().unwrap(), JOURNAL_APPLICATION_ID);
    assert_eq!(migrated.db().user_version().unwrap(), JOURNAL_VERSION);
    assert_eq!(migrated.accounting().unwrap().staging_bytes, sample_blob.len());
    assert_eq!(migrated.accounting().unwrap(), migrated.recount().unwrap());
    let row = migrated
        .db()
        .one(
            "SELECT storage, bytes, data FROM uploads WHERE kind='blob' AND hash=?",
            &[Param::Text(&sample_hash)],
        )
        .unwrap();
    assert_eq!(row.text(0).unwrap(), "inline");
    assert_eq!(row.parse_usize(1).unwrap(), sample_blob.len());
    assert_eq!(row.bytes(2), sample_blob);

    // Future user_version=99 MUST be rejected read-only with 0 bytes mutated and 0 WAL/SHM created.
    migrated.db().run("PRAGMA user_version=99", &[]).unwrap();
    migrated.checkpoint_truncate();
    drop(migrated);
    let wal_path = v2_canon.join("journal.sqlite3-wal");
    let shm_path = v2_canon.join("journal.sqlite3-shm");
    let _ = fs::remove_file(&wal_path);
    let _ = fs::remove_file(&shm_path);
    let before_bytes = fs::read(&v2_db_path).unwrap();

    assert_eq!(Journal::<InlineAdapter>::open(&v2_dir, 8).err(), Some("unsupported_journal"));
    assert_eq!(fs::read(&v2_db_path).unwrap(), before_bytes, "0 bytes must be mutated on future version");
    assert!(!wal_path.exists(), "preflight must not create -wal");
    assert!(!shm_path.exists(), "preflight must not create -shm");

    // Wrong application_id (e.g. gateway router HRMG = 0x48524D47) is also rejected read-only.
    {
        let db = Db::open(&v2_db_path).unwrap();
        db.run("PRAGMA user_version=3", &[]).unwrap();
        db.run("PRAGMA application_id=1213353287", &[]).unwrap(); // 0x48524D47
        db.checkpoint_truncate();
    }
    let _ = fs::remove_file(&wal_path);
    let _ = fs::remove_file(&shm_path);
    let before_wrong_app = fs::read(&v2_db_path).unwrap();
    assert_eq!(Journal::<InlineAdapter>::open(&v2_dir, 8).err(), Some("unsupported_journal"));
    assert_eq!(fs::read(&v2_db_path).unwrap(), before_wrong_app);
}

#[test]
fn wal_incremental_vacuum_shrinks_expired_db_at_least_85_percent() {
    let dir = Scratch::new(&std::env::temp_dir()).unwrap();
    let j = Journal::<InlineAdapter>::open(dir.path(), 256).unwrap();
    assert_eq!(j.db().page_size().unwrap(), 8192);
    assert_eq!(j.db().auto_vacuum().unwrap(), AutoVacuum::Incremental);

    // Stage empty manifest so jobs can run cleanly.
    let manifest = serde_json::to_vec(&json!({"blob": ""})).unwrap();
    let mh = sha256(&manifest);
    j.handle(
        Op::Put(Put { kind: "manifest".into(), sha256: mh.clone(), bytes: manifest.len() }, manifest),
        None,
        &Value::Null,
    )
    .unwrap();

    // Populate ~64 MiB of inline outputs across 64 jobs (1 MiB each) plus 300 retained terminal jobs.
    let mut chunk = vec![0x5Au8; 1 << 20];
    for i in 0..64u32 {
        chunk[..4].copy_from_slice(&i.to_le_bytes());
        let key = format!("big-{i:03}");
        j.handle(Op::Submit(key.clone(), mh.clone(), Labels::default()), Some(&()), &Value::Null).unwrap();
        let claim = j.claim(&()).unwrap().unwrap();
        j.finish(&key, &claim.token, Ok(chunk.clone())).unwrap();
    }
    for i in 0..300u32 {
        j.handle(Op::Cancel(format!("keep-{i:04}"), mh.clone()), None, &Value::Null).unwrap();
    }
    j.checkpoint_truncate();
    let db_path = j.db_path();
    let size_before = fs::metadata(&db_path).unwrap().len();
    assert!(size_before >= (60 << 20), "expected >=60 MiB fixture, got {size_before}");

    // Expire the 64 large jobs (leaving the 300 retained cancelled jobs intact).
    j.db().run("UPDATE jobs SET expires = unixepoch() - 10 WHERE key LIKE 'big-%'", &[]).unwrap();

    let t0 = Instant::now();
    let processed = j.collect_batch(64).unwrap();
    assert_eq!(processed, 64);

    // Drain remaining freelist pages in incremental_vacuum(256) steps and record per-step pause.
    let mut step_us = Vec::new();
    while j.db().freelist_count().unwrap() > 0 {
        let s = Instant::now();
        j.incremental_vacuum(256).unwrap();
        step_us.push(s.elapsed().as_micros() as u64);
        assert!(step_us.len() < 1000, "incremental_vacuum did not converge");
    }
    let total_reclaim = t0.elapsed();
    j.checkpoint_truncate();

    let size_after = fs::metadata(&db_path).unwrap().len();
    let shrink_pct = (1.0 - (size_after as f64 / size_before as f64)) * 100.0;
    step_us.sort_unstable();
    let p50_ms = percentile_us(&step_us, 0.50) / 1000.0;
    let p95_ms = percentile_us(&step_us, 0.95) / 1000.0;
    let max_ms = (*step_us.last().unwrap_or(&0) as f64) / 1000.0;
    eprintln!(
        "[wal_bench] incremental_vacuum: {:.2} MiB -> {:.2} MiB ({:.2}% shrink), steps={}, step p50={:.2}ms p95={:.2}ms max={:.2}ms total={:.1}ms",
        size_before as f64 / (1024.0 * 1024.0),
        size_after as f64 / (1024.0 * 1024.0),
        shrink_pct,
        step_us.len(),
        p50_ms,
        p95_ms,
        max_ms,
        total_reclaim.as_secs_f64() * 1000.0
    );
    assert!(shrink_pct >= 85.0, "expected >=85% DB shrink, got {shrink_pct:.2}%");
    assert_eq!(j.db().freelist_count().unwrap(), 0);
    assert_eq!(j.accounting().unwrap(), j.recount().unwrap());
    // Retained cancelled jobs are still readable.
    assert_eq!(
        j.handle(Op::Lookup("keep-0299".into()), None, &Value::Null).unwrap().0["state"],
        "cancelled"
    );
}

#[test]
fn wal_read_pool_concurrent_lookups_pinned_reader_and_fork_lock_safety() {
    let dir = Scratch::new(&std::env::temp_dir()).unwrap();
    let j = Journal::<InlineAdapter>::open(dir.path(), 64).unwrap();
    let mh = sha256(b"pool-m");
    for i in 0..500 {
        j.handle(Op::Cancel(format!("job-{i:04}"), mh.clone()), None, &Value::Null).unwrap();
    }

    let pool = Arc::new(
        j.open_read_pool(ReadPoolConfig {
            size: 4,
            cache_size_kib: 8192,
            statement_timeout: Duration::from_millis(50),
            idle_ttl: Duration::from_secs(30),
            acquire_timeout: Duration::from_secs(2),
        })
        .unwrap(),
    );

    // 1. Concurrent 4-thread ReadPool lookups while active writer commits 250 transactions.
    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for tid in 0..4usize {
        let pool = Arc::clone(&pool);
        let stop = Arc::clone(&stop);
        handles.push(thread::spawn(move || {
            let mut lats = Vec::with_capacity(4096);
            let mut idx = tid;
            while !stop.load(Ordering::Acquire) || lats.len() < 500 {
                let key = format!("job-{:04}", idx % 500);
                let s = Instant::now();
                let snap = pool.lookup_snapshot(&key).unwrap();
                lats.push(s.elapsed().as_micros() as u64);
                assert!(snap.is_some());
                idx += 1;
            }
            lats
        }));
    }
    for i in 500..750 {
        j.handle(Op::Cancel(format!("job-{i:04}"), mh.clone()), None, &Value::Null).unwrap();
    }
    stop.store(true, Ordering::Release);

    let mut all_lats = Vec::new();
    for h in handles {
        all_lats.extend(h.join().unwrap());
    }
    all_lats.sort_unstable();
    let p50_us = percentile_us(&all_lats, 0.50);
    let p95_us = percentile_us(&all_lats, 0.95);
    let p99_us = percentile_us(&all_lats, 0.99);
    eprintln!(
        "[wal_bench] ReadPool 4R concurrent lookups (n={}): p50={:.1}us p95={:.1}us p99={:.1}us",
        all_lats.len(),
        p50_us,
        p95_us,
        p99_us
    );
    assert!(p95_us < 5_000.0, "expected ReadPool lookup p95 < 5 ms, got {p95_us} us");

    // 2. Statement timeout negative control on ReadPool.
    let slow = "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n < 50000000) SELECT sum(n) FROM c";
    assert_eq!(pool.query(slow, &[]).err(), Some("timeout"));
    assert!(pool.stats().timeouts >= 1);
    assert!(pool.lookup_snapshot("job-0001").unwrap().is_some());

    // 3. Pinned long-reader WAL starvation negative control & recovery to 0 B on drop + TRUNCATE.
    let db_path = j.db_path();
    let wal_path = dir.path().canonicalize().unwrap().join("journal.sqlite3-wal");
    {
        let pinned = Db::read_only(&db_path).unwrap();
        pinned.run("BEGIN DEFERRED", &[]).unwrap();
        assert!(pinned.one("SELECT count(*) FROM jobs", &[]).unwrap().parse_u64(0).unwrap() >= 750);
        // Write 100 extra rows while pinned reader holds an old WAL snapshot.
        for i in 750..850 {
            j.handle(Op::Cancel(format!("job-{i:04}"), mh.clone()), None, &Value::Null).unwrap();
        }
        let (_busy, log_frames, ckpt_frames) = j.db().wal_checkpoint_passive().unwrap();
        assert!(log_frames > 0 && ckpt_frames < log_frames, "pinned snapshot must block full checkpoint");
        let wal_pinned = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert!(wal_pinned > 0);
        let _ = pinned.run("COMMIT", &[]);
    }
    // Dropping the pinned reader allows TRUNCATE checkpoint to shrink WAL to 0 B.
    drop(pool);
    let (busy, log_frames, ckpt_frames) = j.db().wal_checkpoint_truncate().unwrap();
    assert_eq!(busy, 0);
    assert_eq!(log_frames, 0);
    assert_eq!(ckpt_frames, 0);
    let wal_after = fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(wal_after, 0, "WAL must truncate to 0 B after pinned reader drops");

    // 4. Apple GUARD_CLOSE fork-lock concurrency test: recycle ReadPool while spawning 100 monitored forks.
    let fork_stop = Arc::new(AtomicBool::new(false));
    let fork_stop_bg = Arc::clone(&fork_stop);
    let db_path_bg = db_path.clone();
    let pool_churn = thread::spawn(move || {
        let mut opens = 0usize;
        while !fork_stop_bg.load(Ordering::Acquire) {
            let p = ReadPool::open(
                &db_path_bg,
                ReadPoolConfig {
                    size: 4,
                    cache_size_kib: 8192,
                    statement_timeout: Duration::from_secs(1),
                    idle_ttl: Duration::from_millis(1),
                    acquire_timeout: Duration::from_secs(1),
                },
            )
            .unwrap();
            assert!(p.lookup_snapshot("job-0000").unwrap().is_some());
            p.recycle_idle();
            drop(p);
            opens += 1;
        }
        opens
    });

    let true_bin = if std::path::Path::new("/usr/bin/true").exists() {
        "/usr/bin/true"
    } else {
        "/bin/true"
    };
    for _ in 0..100 {
        let mut cmd = Command::new(true_bin);
        let out = run_monitored(
            &mut cmd,
            5,
            None,
            None,
            ProcessLimits::default(),
            OutputCapture::null(),
        )
        .unwrap();
        assert!(out.status.success());
    }
    fork_stop.store(true, Ordering::Release);
    let opens = pool_churn.join().unwrap();
    eprintln!("[wal_bench] fork-lock GUARD_CLOSE stress: 100 monitored forks + {opens} ReadPool open/drop cycles OK");
}

#[test]
fn wal_g2_cas_500_x_8mib_unique_uploads_within_60s() {
    let dir = Scratch::new(&std::env::temp_dir()).unwrap();
    let j = Journal::<CasBenchAdapter>::open_with_options(dir.path(), 16, DbOptions::barrier()).unwrap();

    // 500 x 8 MiB (4,000 MiB unique) streaming into CAS under a 128 MiB LRU staging window.
    let payload_size = 8 << 20;
    let mut buf = vec![0x3Cu8; payload_size];
    let total_uploads = 500u32;
    let start = Instant::now();
    for i in 0..total_uploads {
        // Make each 8 MiB payload unique without reallocating 4 GiB.
        buf[0..4].copy_from_slice(&i.to_le_bytes());
        buf[payload_size - 4..].copy_from_slice(&i.to_be_bytes());
        let h = sha256(&buf);
        let put = Put { kind: "blob".into(), sha256: h.clone(), bytes: payload_size };
        let mut cursor = Cursor::new(&buf);
        j.put_cas_stream(put, &mut cursor).unwrap();
        // Simulate immediate job consumption so LRU window can evict aged blobs once >128 MiB.
        let manifest = serde_json::to_vec(&json!({"blob": format!("{h}:{payload_size}")})).unwrap();
        let mh = sha256(&manifest);
        j.handle(
            Op::Put(Put { kind: "manifest".into(), sha256: mh.clone(), bytes: manifest.len() }, manifest),
            None,
            &Value::Null,
        )
        .unwrap();
        let key = format!("g2-{i:04}");
        j.handle(Op::Submit(key.clone(), mh, Labels::default()), Some(&()), &Value::Null).unwrap();
        let claim = j.claim(&()).unwrap().unwrap();
        // Finish immediately with tiny receipt metadata (no need to re-store 8 MiB output).
        j.finish(&key, &claim.token, Ok(vec![b'x'; 64])).unwrap();
    }
    let elapsed = start.elapsed();
    let total_mib = (total_uploads as f64) * 8.0;
    let throughput = total_mib / elapsed.as_secs_f64();
    let db_size = fs::metadata(j.db_path()).unwrap().len();
    let wal_size = fs::metadata(dir.path().canonicalize().unwrap().join("journal.sqlite3-wal"))
        .map(|m| m.len())
        .unwrap_or(0);
    let acc: Accounting = j.accounting().unwrap();
    assert_eq!(acc, j.recount().unwrap());
    assert!(acc.staging_bytes <= CasBenchAdapter::STAGING);
    eprintln!(
        "[wal_bench] G2 500x8MiB CAS ({:.0} MiB unique): {:.2}s ({:.1} MiB/s), db={:.2} MiB, wal={:.2} MiB, staging={:.1} MiB",
        total_mib,
        elapsed.as_secs_f64(),
        throughput,
        db_size as f64 / (1024.0 * 1024.0),
        wal_size as f64 / (1024.0 * 1024.0),
        acc.staging_bytes as f64 / (1024.0 * 1024.0)
    );
    assert!(
        elapsed.as_secs_f64() <= 60.0,
        "G2 500x8MiB CAS exceeded 60s threshold: {:.2}s",
        elapsed.as_secs_f64()
    );
}

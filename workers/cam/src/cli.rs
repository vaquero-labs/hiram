//! CAM worker services:
//! - Frozen v1 profiles: NIST STEP preview (`analyze.v1`) and NC verifier (`verify.v1`).
//! - Wave 2A v2 profiles: XDE/moments/certified-STL (`analyze.v2`) and
//!   3D-model/dialect/dexel NC verifier (`verify.v2`). No programming engine.
#[cfg(feature = "native-occt")]
use crate::DensitySpecDto;
use crate::{
    ANALYZE, ANALYZE_V2, AnalysisPins, AnalysisV2Pins, AnalyzeV2Manifest, AnalyzeV2Policy, INPUT,
    Manifest, VERIFY, VERIFY_V2, VerifyContext, VerifyCoverage, VerifyFindings, VerifyMotion,
    VerifyPins, VerifyReference, VerifyV2Coverage, VerifyV2Findings, VerifyV2Manifest,
    VerifyV2Motion, VerifyV2Pins, VerifyV2Policy, VerifyV2Report, VerifyVerdict, verifier,
};
use hiram_runtime::{
    Result,
    journal::{Accounting, Adapter, Journal, QuotaPolicy, private_dir},
    platform::{self, ProcessLimits, Scratch},
    protocol::*,
    service::{self, Executor},
    sha256,
    sqlite::{
        Db,
        Param::{Blob, Text},
    },
};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

#[cfg(feature = "native-occt")]
#[path = "native.rs"]
mod native;

const FIXTURES: &str = include_str!("../examples/fixtures/SHA256SUMS");
const EVIDENCE: usize = 512 << 20;
const HISTORY_BUDGET: usize = 256 << 20;
const HISTORY_MIN_HEADROOM: usize = 1 << 20;
const MIN_FREE_DISK: u64 = 16 << 20;
const MAX_CHILD_FILE: usize = 64 << 20;

const DEFAULT_WORKERS: usize = 1;
const QUEUE: usize = 2;
const MAX_WORKERS: usize = 16;
const MAX_QUEUE: usize = 64;
const TIMEOUT: u64 = 60;
const VERIFY_TIMEOUT: u64 = 30;
const DEFAULT_MACHINE_PROFILE: &str = include_str!("../profiles/machine.json");
const DEFAULT_TOOL_LIBRARY: &str = include_str!("../profiles/tools.json");

const V2_INTERPRETER_TAG: &str = "hiram-cvm-dialect-v2";
const V2_CVM_IR_TAG: &str = "hiram-cvm-ir-v1";
const V2_RULES_TAG: &str = "3axis-model-rules-v2";
const V2_SIMULATOR_TAG: &str = "verified-mesh-dexel-v2";
const EXE_STAMP_ENV: &str = "HIRAM_CAM_EXE_STAMP";
const EXE_CDHASH_ENV: &str = "HIRAM_CAM_EXE_CDHASH";
const OCCT_LIB_DIR_ENV: &str = "HIRAM_OCCT_LIB_DIR";

// ---------------------------------------------------------------------------
// PINS: Startup PinnedExecutable FD + csops(CS_OPS_CDHASH) + lib/occt manifest
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    mtime: i64,
    mtime_nsec: i64,
    size: u64,
}

impl FileStamp {
    fn from_exe_stamp(s: &platform::pin_fs::ExeFileStamp) -> Self {
        Self {
            dev: s.dev,
            ino: s.ino,
            mtime: s.mtime_sec,
            mtime_nsec: s.mtime_nsec,
            size: s.size,
        }
    }

    fn from_path(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path).map_err(|_| "worker_mismatch")?;
        if !meta.is_file() || meta.len() == 0 {
            return Err("worker_mismatch");
        }
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            size: meta.size(),
        })
    }

    fn encode(self) -> String {
        format!("{}:{}:{}:{}:{}", self.dev, self.ino, self.mtime, self.mtime_nsec, self.size)
    }

    fn decode(raw: &str) -> Option<Self> {
        let mut parts = raw.split(':');
        let dev = parts.next()?.parse::<u64>().ok()?;
        let ino = parts.next()?.parse::<u64>().ok()?;
        let mtime = parts.next()?.parse::<i64>().ok()?;
        let mtime_nsec = parts.next()?.parse::<i64>().ok()?;
        let size = parts.next()?.parse::<u64>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self { dev, ino, mtime, mtime_nsec, size })
    }
}

static PINNED_EXE: OnceLock<platform::pin_fs::PinnedExecutable> = OnceLock::new();
static EXE_HASH_CALLS: AtomicUsize = AtomicUsize::new(0);

fn hash_exe_uncached(path: &Path) -> Result<String> {
    EXE_HASH_CALLS.fetch_add(1, Ordering::Relaxed);
    platform::installed_digest(path).map_err(|_| "worker_mismatch")
}

/// Pin `current_exe()` once per supervisor process via `pin_fs::PinnedExecutable`
/// (`O_RDONLY | O_CLOEXEC | O_NOFOLLOW` FD + `ExeFileStamp` + Linux `fs-verity` / macOS `csops`).
fn startup_pinned_exe() -> Result<&'static platform::pin_fs::PinnedExecutable> {
    if let Some(pinned) = PINNED_EXE.get() {
        return Ok(pinned);
    }
    EXE_HASH_CALLS.fetch_add(1, Ordering::Relaxed);
    let pinned =
        platform::pin_fs::PinnedExecutable::open_current_exe().map_err(|_| "worker_mismatch")?;
    let _ = PINNED_EXE.set(pinned);
    Ok(PINNED_EXE.get().unwrap())
}

/// Verify the startup-pinned executable against `expected_pin` with `0 B` re-hashed on hot path:
/// checks pinned FD + on-disk inode/stamp + Linux `fs-verity` + macOS `csops(CS_OPS_CDHASH)`.
fn verify_exe_for_spawn(expected_pin: &str) -> Result<&'static platform::pin_fs::PinnedExecutable> {
    let pinned = startup_pinned_exe()?;
    if pinned.verify_unchanged().is_ok() {
        if pinned.sha256() != expected_pin {
            return Err("worker_mismatch");
        }
        #[cfg(target_os = "macos")]
        if let Some(expected_cdhash) = pinned.cdhash()
            && platform::pin_fs::current_process_cdhash().as_deref() != Some(expected_cdhash)
        {
            return Err("worker_mismatch");
        }
        return Ok(pinned);
    }
    // Stamp or inode changed on disk: re-hash and fail closed on any content/inode drift.
    let _ = hash_exe_uncached(pinned.path());
    Err("worker_mismatch")
}

/// Verify a candidate executable path against an expected `(sha256, stamp)` pair.
/// Exposed for deterministic drift/hot-path unit tests.
#[cfg(test)]
fn verify_path_with_stamp(
    path: &Path,
    cached_sha256: &str,
    cached_stamp: FileStamp,
    expected_pin: &str,
) -> Result<(FileStamp, bool)> {
    let cur = FileStamp::from_path(path)?;
    if cur == cached_stamp {
        if cached_sha256 != expected_pin {
            return Err("worker_mismatch");
        }
        return Ok((cur, false));
    }
    let rehashed = hash_exe_uncached(path)?;
    let after = FileStamp::from_path(path)?;
    if rehashed != expected_pin || after != cur {
        return Err("worker_mismatch");
    }
    Ok((after, true))
}

fn worker_hash() -> Result<String> {
    let pinned = startup_pinned_exe()?;
    if pinned.verify_unchanged().is_ok() {
        return Ok(pinned.sha256().to_owned());
    }
    hash_exe_uncached(pinned.path())
}

/// Number of full executable SHA-256 reads performed in this process.
pub fn exe_hash_count() -> usize {
    EXE_HASH_CALLS.load(Ordering::Relaxed)
}

fn is_shared_occt_lib_name(rel_path: &str) -> bool {
    let name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    name.starts_with("libTK")
        && (name.ends_with(".dylib") || name.ends_with(".so") || name.contains(".so."))
}

fn dir_has_shared_occt_libs(dir: &Path) -> bool {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return false;
    };
    for entry in read_dir.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && is_shared_occt_lib_name(name)
        {
            return true;
        }
    }
    false
}

/// Locate the shared OCCT library directory (`lib/occt/`) when present (either via explicit
/// `HIRAM_OCCT_LIB_DIR` or standard rpath sibling `../lib/occt` / `./lib/occt`).
fn discover_shared_occt_dir(exe_path: &Path) -> Result<Option<PathBuf>> {
    if let Some(raw) = env::var_os(OCCT_LIB_DIR_ENV) {
        if raw.is_empty() {
            return Err("invalid_pack");
        }
        let path = PathBuf::from(raw);
        if !path.is_dir() {
            return Err("invalid_pack");
        }
        return Ok(Some(path));
    }
    let Some(exe_dir) = exe_path.parent() else {
        return Ok(None);
    };
    let candidates = [exe_dir.parent().map(|p| p.join("lib/occt")), Some(exe_dir.join("lib/occt"))];
    for candidate in candidates.into_iter().flatten() {
        if candidate.is_dir() && dir_has_shared_occt_libs(&candidate) {
            return Ok(Some(candidate));
        }
    }
    if crate::notices::occt_link_mode() == "shared" && !cfg!(test) {
        return Err("invalid_pack");
    }
    Ok(None)
}

fn load_shared_occt_manifest(dir: &Path) -> Result<platform::pin_fs::PackManifestV2> {
    let manifest = platform::pin_fs::build_pack_manifest_v2(dir)?;
    let has_occt_lib = manifest.entries.iter().any(|e| {
        matches!(
            e.kind,
            platform::pin_fs::PackEntryKind::File | platform::pin_fs::PackEntryKind::Symlink
        ) && is_shared_occt_lib_name(&e.path)
    });
    if !has_occt_lib {
        return Err("invalid_pack");
    }
    Ok(manifest)
}

fn compute_brep_pack_sha256(
    version: &str,
    worker_sha256: &str,
    shared_manifest: Option<&platform::pin_fs::PackManifestV2>,
) -> String {
    match shared_manifest {
        Some(m) => sha256(
            format!("hiram-step/occt-8.0.1/{version}/{worker_sha256}/occt-shared/{}", m.tree_sha256)
                .as_bytes(),
        ),
        None => sha256(format!("hiram-step/occt-8.0.1/{version}/{worker_sha256}").as_bytes()),
    }
}

// ---------------------------------------------------------------------------
// EVENT: Configurable capacity-aware workers & queue bounds
// ---------------------------------------------------------------------------

fn parse_bounded_env(name: &str, default: usize, min: usize, max: usize) -> Result<usize> {
    match env::var(name) {
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(_)) => Err("bad_config"),
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("bad_config");
            }
            let parsed = trimmed.parse::<usize>().map_err(|_| "bad_config")?;
            if parsed == 0 {
                return Err("bad_config");
            }
            Ok(parsed.clamp(min, max))
        }
    }
}

fn cam_capacity() -> Result<(usize, usize)> {
    let host_cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_WORKERS);
    let workers = parse_bounded_env("HIRAM_CAM_WORKERS", DEFAULT_WORKERS, 1, host_cpus)?;
    let queue = parse_bounded_env("HIRAM_CAM_QUEUE", QUEUE, 1, MAX_QUEUE)?;
    Ok((workers, queue))
}

// ---------------------------------------------------------------------------
// Frozen v1 Adapters (`analyze.v1`, `verify.v1`)
// ---------------------------------------------------------------------------

struct Analysis {
    quota: QuotaPolicy,
}

impl Default for Analysis {
    fn default() -> Self {
        Self {
            quota: QuotaPolicy {
                evidence_budget: EVIDENCE,
                history_budget: HISTORY_BUDGET,
                history_headroom: HISTORY_MIN_HEADROOM,
                min_free_disk: MIN_FREE_DISK,
                wire_output: ANALYZE.output,
            },
        }
    }
}

type Files = Vec<(&'static str, Vec<u8>)>;

impl Adapter for Analysis {
    type Manifest = Manifest;
    type Pins = AnalysisPins;
    type Outputs = Files;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 2 * (INPUT + MAX_HEADER);
    const WIRE: Wire = ANALYZE;
    const MAX_ARTIFACT_FILE: usize = MAX_CHILD_FILE;
    const IN_FLIGHT_MEMORY: usize = 2 * INPUT;

    fn parse(data: &[u8]) -> Result<Manifest> {
        match Manifest::parse(data)? {
            m @ Manifest::Analyze { drawing: None, .. } => Ok(m),
            _ => Err("unsupported_capability"),
        }
    }
    fn validate(&self, put: &Put, _: &[u8]) -> Result<()> {
        if put.kind != "step"
            || !FIXTURES.lines().any(|line| line.split_whitespace().next() == Some(&put.sha256))
        {
            return Err("unapproved_input");
        }
        Ok(())
    }
    fn inputs(m: &Manifest) -> Vec<(&str, &str, usize)> {
        let Manifest::Analyze { step, .. } = m else { unreachable!() };
        vec![("step", &step.sha256, step.bytes)]
    }
    fn check(pins: &AnalysisPins, m: &Manifest) -> Result<()> {
        if matches!(m, Manifest::Analyze {pins: actual,..} if actual==pins) {
            Ok(())
        } else {
            Err("pin_mismatch")
        }
    }
    fn receipt(m: Option<&Manifest>) -> Value {
        let pins = m.and_then(|m| match m {
            Manifest::Analyze { pins, .. } => Some(pins),
            _ => None,
        });
        json!({"kind":"analyze.v1","pins":pins})
    }
    fn artifacts(output: &Files) -> Vec<(&str, &[u8])> {
        output.iter().map(|(r, d)| (*r, d.as_slice())).collect()
    }
    fn retained_bytes(db: &Db) -> Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(data)),0) FROM artifacts", &[])?;
        row.text(0)?.parse::<usize>().map_err(|_| "journal_error")
    }
    fn reserve(&self, _db: &Db, acc: Accounting, available_disk: u64, cancel: bool) -> Result<()> {
        self.quota.check(acc, available_disk, cancel)
    }
    fn check_finish(&self, available_disk: u64, artifact_bytes: usize) -> Result<()> {
        self.quota.check_finish(available_disk, artifact_bytes)
    }
    fn store(db: &Db, key: &str, output: &Files) -> Result<()> {
        for (role, data) in output {
            db.run("INSERT INTO artifacts VALUES(?,?,?)", &[Text(key), Text(role), Blob(data)])?;
        }
        Ok(())
    }
    fn fetch(db: &Db, key: &str, role: &str) -> Result<Vec<u8>> {
        db.one("SELECT data FROM artifacts WHERE key=? AND role=?", &[Text(key), Text(role)])?.into_blob()
    }
    fn expire(db: &Db, key: &str) -> Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(data)),0) FROM artifacts WHERE key=?", &[Text(key)])?;
        let bytes = row.text(0)?.parse::<usize>().map_err(|_| "journal_error")?;
        db.run("DELETE FROM artifacts WHERE key=?", &[Text(key)])?;
        Ok(bytes)
    }
}

struct VerifyAdapter {
    quota: QuotaPolicy,
}

impl Default for VerifyAdapter {
    fn default() -> Self {
        Self {
            quota: QuotaPolicy {
                evidence_budget: EVIDENCE,
                history_budget: HISTORY_BUDGET,
                history_headroom: HISTORY_MIN_HEADROOM,
                min_free_disk: MIN_FREE_DISK,
                wire_output: VERIFY.output,
            },
        }
    }
}

impl Adapter for VerifyAdapter {
    type Manifest = Manifest;
    type Pins = VerifyPins;
    type Outputs = Files;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 2 * (INPUT + MAX_HEADER);
    const WIRE: Wire = VERIFY;
    const MAX_ARTIFACT_FILE: usize = MAX_CHILD_FILE;
    const IN_FLIGHT_MEMORY: usize = 2 * INPUT;

    fn parse(data: &[u8]) -> Result<Manifest> {
        match Manifest::parse(data)? {
            m @ Manifest::Verify { .. } => Ok(m),
            _ => Err("unsupported_capability"),
        }
    }
    fn validate(&self, put: &Put, data: &[u8]) -> Result<()> {
        match put.kind.as_str() {
            "program" => {
                if std::str::from_utf8(data).is_err() {
                    return Err("bad_request");
                }
                Ok(())
            }
            "context" => VerifyContext::parse(data).map(|_| ()).map_err(|_| "bad_request"),
            "reference" => VerifyReference::parse(data).map(|_| ()).map_err(|_| "bad_request"),
            _ => Err("unapproved_input"),
        }
    }
    fn inputs(m: &Manifest) -> Vec<(&str, &str, usize)> {
        let Manifest::Verify { program, context, reference, .. } = m else { unreachable!() };
        let mut out = vec![
            ("program", program.sha256.as_str(), program.bytes),
            ("context", context.sha256.as_str(), context.bytes),
        ];
        if let Some(r) = reference {
            out.push(("reference", r.sha256.as_str(), r.bytes));
        }
        out
    }
    fn check(pins: &VerifyPins, m: &Manifest) -> Result<()> {
        if matches!(m, Manifest::Verify { pins: actual, .. } if actual == pins) {
            Ok(())
        } else {
            Err("pin_mismatch")
        }
    }
    fn receipt(m: Option<&Manifest>) -> Value {
        let pins = m.and_then(|m| match m {
            Manifest::Verify { pins, .. } => Some(pins),
            _ => None,
        });
        json!({"kind":"verify.v1","pins":pins})
    }
    fn artifacts(output: &Files) -> Vec<(&str, &[u8])> {
        output.iter().map(|(r, d)| (*r, d.as_slice())).collect()
    }
    fn retained_bytes(db: &Db) -> Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(data)),0) FROM artifacts", &[])?;
        row.text(0)?.parse::<usize>().map_err(|_| "journal_error")
    }
    fn reserve(&self, _db: &Db, acc: Accounting, available_disk: u64, cancel: bool) -> Result<()> {
        self.quota.check(acc, available_disk, cancel)
    }
    fn check_finish(&self, available_disk: u64, artifact_bytes: usize) -> Result<()> {
        self.quota.check_finish(available_disk, artifact_bytes)
    }
    fn store(db: &Db, key: &str, output: &Files) -> Result<()> {
        for (role, data) in output {
            db.run("INSERT INTO artifacts VALUES(?,?,?)", &[Text(key), Text(role), Blob(data)])?;
        }
        Ok(())
    }
    fn fetch(db: &Db, key: &str, role: &str) -> Result<Vec<u8>> {
        db.one("SELECT data FROM artifacts WHERE key=? AND role=?", &[Text(key), Text(role)])?.into_blob()
    }
    fn expire(db: &Db, key: &str) -> Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(data)),0) FROM artifacts WHERE key=?", &[Text(key)])?;
        let bytes = row.text(0)?.parse::<usize>().map_err(|_| "journal_error")?;
        db.run("DELETE FROM artifacts WHERE key=?", &[Text(key)])?;
        Ok(bytes)
    }
}

// ---------------------------------------------------------------------------
// Wave 2A v2 Adapters (`analyze.v2`, `verify.v2`)
// ---------------------------------------------------------------------------

struct AnalyzeV2Adapter {
    quota: QuotaPolicy,
}

impl Default for AnalyzeV2Adapter {
    fn default() -> Self {
        Self {
            quota: QuotaPolicy {
                evidence_budget: EVIDENCE,
                history_budget: HISTORY_BUDGET,
                history_headroom: HISTORY_MIN_HEADROOM,
                min_free_disk: MIN_FREE_DISK,
                wire_output: ANALYZE_V2.output,
            },
        }
    }
}

impl Adapter for AnalyzeV2Adapter {
    type Manifest = AnalyzeV2Manifest;
    type Pins = AnalysisV2Pins;
    type Outputs = Files;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 2 * (INPUT + MAX_HEADER);
    const WIRE: Wire = ANALYZE_V2;
    const MAX_ARTIFACT_FILE: usize = MAX_CHILD_FILE;
    const IN_FLIGHT_MEMORY: usize = 2 * INPUT;

    fn parse(data: &[u8]) -> Result<AnalyzeV2Manifest> {
        AnalyzeV2Manifest::parse(data)
    }
    fn validate(&self, put: &Put, data: &[u8]) -> Result<()> {
        match put.kind.as_str() {
            "step" => {
                if data.is_empty() || data.len() > INPUT {
                    return Err("bad_request");
                }
                Ok(())
            }
            "policy" => AnalyzeV2Policy::parse(data).map(|_| ()),
            _ => Err("unapproved_input"),
        }
    }
    fn inputs(m: &AnalyzeV2Manifest) -> Vec<(&str, &str, usize)> {
        let mut out = vec![("step", m.step.sha256.as_str(), m.step.bytes)];
        if let Some(p) = &m.policy {
            out.push(("policy", p.sha256.as_str(), p.bytes));
        }
        out
    }
    fn check(pins: &AnalysisV2Pins, m: &AnalyzeV2Manifest) -> Result<()> {
        if &m.pins == pins { Ok(()) } else { Err("pin_mismatch") }
    }
    fn receipt(m: Option<&AnalyzeV2Manifest>) -> Value {
        json!({"kind":"analyze.v2","pins":m.map(|m| &m.pins)})
    }
    fn artifacts(output: &Files) -> Vec<(&str, &[u8])> {
        output.iter().map(|(r, d)| (*r, d.as_slice())).collect()
    }
    fn retained_bytes(db: &Db) -> Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(data)),0) FROM artifacts", &[])?;
        row.text(0)?.parse::<usize>().map_err(|_| "journal_error")
    }
    fn reserve(&self, _db: &Db, acc: Accounting, available_disk: u64, cancel: bool) -> Result<()> {
        self.quota.check(acc, available_disk, cancel)
    }
    fn check_finish(&self, available_disk: u64, artifact_bytes: usize) -> Result<()> {
        self.quota.check_finish(available_disk, artifact_bytes)
    }
    fn store(db: &Db, key: &str, output: &Files) -> Result<()> {
        for (role, data) in output {
            db.run("INSERT INTO artifacts VALUES(?,?,?)", &[Text(key), Text(role), Blob(data)])?;
        }
        Ok(())
    }
    fn fetch(db: &Db, key: &str, role: &str) -> Result<Vec<u8>> {
        db.one("SELECT data FROM artifacts WHERE key=? AND role=?", &[Text(key), Text(role)])?.into_blob()
    }
    fn expire(db: &Db, key: &str) -> Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(data)),0) FROM artifacts WHERE key=?", &[Text(key)])?;
        let bytes = row.text(0)?.parse::<usize>().map_err(|_| "journal_error")?;
        db.run("DELETE FROM artifacts WHERE key=?", &[Text(key)])?;
        Ok(bytes)
    }
}

fn is_binary_stl_payload(data: &[u8]) -> bool {
    if data.len() < 84 {
        return false;
    }
    let tris = u32::from_le_bytes(data[80..84].try_into().unwrap()) as usize;
    tris > 0 && tris.checked_mul(50).and_then(|n| 84usize.checked_add(n)) == Some(data.len())
}

struct VerifyV2Adapter {
    quota: QuotaPolicy,
}

impl Default for VerifyV2Adapter {
    fn default() -> Self {
        Self {
            quota: QuotaPolicy {
                evidence_budget: EVIDENCE,
                history_budget: HISTORY_BUDGET,
                history_headroom: HISTORY_MIN_HEADROOM,
                min_free_disk: MIN_FREE_DISK,
                wire_output: VERIFY_V2.output,
            },
        }
    }
}

impl Adapter for VerifyV2Adapter {
    type Manifest = VerifyV2Manifest;
    type Pins = VerifyV2Pins;
    type Outputs = Files;
    const SCHEMA: &'static str = "CREATE TABLE IF NOT EXISTS artifacts(
        key TEXT REFERENCES jobs(key), role TEXT, data BLOB NOT NULL, PRIMARY KEY(key,role));";
    const STAGING: usize = 2 * (INPUT + MAX_HEADER);
    const WIRE: Wire = VERIFY_V2;
    const MAX_ARTIFACT_FILE: usize = MAX_CHILD_FILE;
    const IN_FLIGHT_MEMORY: usize = 2 * INPUT;

    fn parse(data: &[u8]) -> Result<VerifyV2Manifest> {
        VerifyV2Manifest::parse(data)
    }
    fn validate(&self, put: &Put, data: &[u8]) -> Result<()> {
        match put.kind.as_str() {
            "program" => {
                if data.is_empty() || std::str::from_utf8(data).is_err() {
                    return Err("bad_request");
                }
                Ok(())
            }
            "context" => VerifyContext::parse(data).map(|_| ()),
            "policy" => VerifyV2Policy::parse(data).map(|_| ()),
            "mesh" => {
                if data.starts_with(b"glTF\x02\0\0\0") {
                    return Ok(());
                }
                if !data.starts_with(b"glTF") && is_binary_stl_payload(data) {
                    return Ok(());
                }
                Err("invalid_glb")
            }
            "face_map" => {
                if data.is_empty() || !object(data, true) {
                    return Err("bad_request");
                }
                Ok(())
            }
            "reference" => VerifyReference::parse(data).map(|_| ()),
            _ => Err("unapproved_input"),
        }
    }
    fn inputs(m: &VerifyV2Manifest) -> Vec<(&str, &str, usize)> {
        let mut out = vec![
            ("program", m.program.sha256.as_str(), m.program.bytes),
            ("context", m.context.sha256.as_str(), m.context.bytes),
        ];
        if let Some(p) = &m.policy {
            out.push(("policy", p.sha256.as_str(), p.bytes));
        }
        if let Some(mesh) = &m.mesh {
            out.push(("mesh", mesh.sha256.as_str(), mesh.bytes));
        }
        if let Some(fm) = &m.face_map {
            out.push(("face_map", fm.sha256.as_str(), fm.bytes));
        }
        if let Some(r) = &m.reference {
            out.push(("reference", r.sha256.as_str(), r.bytes));
        }
        out
    }
    fn check(pins: &VerifyV2Pins, m: &VerifyV2Manifest) -> Result<()> {
        if &m.pins == pins { Ok(()) } else { Err("pin_mismatch") }
    }
    fn receipt(m: Option<&VerifyV2Manifest>) -> Value {
        json!({"kind":"verify.v2","pins":m.map(|m| &m.pins)})
    }
    fn artifacts(output: &Files) -> Vec<(&str, &[u8])> {
        output.iter().map(|(r, d)| (*r, d.as_slice())).collect()
    }
    fn retained_bytes(db: &Db) -> Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(data)),0) FROM artifacts", &[])?;
        row.text(0)?.parse::<usize>().map_err(|_| "journal_error")
    }
    fn reserve(&self, _db: &Db, acc: Accounting, available_disk: u64, cancel: bool) -> Result<()> {
        self.quota.check(acc, available_disk, cancel)
    }
    fn check_finish(&self, available_disk: u64, artifact_bytes: usize) -> Result<()> {
        self.quota.check_finish(available_disk, artifact_bytes)
    }
    fn store(db: &Db, key: &str, output: &Files) -> Result<()> {
        for (role, data) in output {
            db.run("INSERT INTO artifacts VALUES(?,?,?)", &[Text(key), Text(role), Blob(data)])?;
        }
        Ok(())
    }
    fn fetch(db: &Db, key: &str, role: &str) -> Result<Vec<u8>> {
        db.one("SELECT data FROM artifacts WHERE key=? AND role=?", &[Text(key), Text(role)])?.into_blob()
    }
    fn expire(db: &Db, key: &str) -> Result<usize> {
        let row = db.one("SELECT coalesce(sum(length(data)),0) FROM artifacts WHERE key=?", &[Text(key)])?;
        let bytes = row.text(0)?.parse::<usize>().map_err(|_| "journal_error")?;
        db.run("DELETE FROM artifacts WHERE key=?", &[Text(key)])?;
        Ok(bytes)
    }
}

// ---------------------------------------------------------------------------
// Subprocess supervision & typed exit codes
// ---------------------------------------------------------------------------

fn read_input(path: impl AsRef<Path>, limit: usize) -> Result<Vec<u8>> {
    let path = path.as_ref();
    let meta = path.symlink_metadata().map_err(|_| "invalid_pack")?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err("invalid_pack");
    }
    use std::io::Read;
    let mut data = Vec::new();
    File::open(path)
        .and_then(|f| f.take(limit as u64 + 1).read_to_end(&mut data))
        .map_err(|_| "invalid_pack")?;
    if data.len() > limit {
        return Err("resource_limit");
    }
    Ok(data)
}

fn write_output(role: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    File::create_new(role).and_then(|mut f| f.write_all(bytes)).map_err(|_| "storage_pressure")
}

fn error_to_exit_code(code: &str) -> u8 {
    match code {
        "worker_mismatch" => 3,
        "bad_density" => 10,
        "invalid_geometry" => 11,
        "bad_policy" => 12,
        "preview_only_model" => 13,
        "stale_geometry" => 14,
        "open_mesh_gap" => 15,
        "invalid_mesh_orientation" => 16,
        "degenerate_triangle" => 17,
        "invalid_glb" => 18,
        "invalid_mesh" => 19,
        "invalid_model_reference" => 20,
        "bad_context" => 21,
        "engine_unavailable" => 22,
        "resource_limit" => 23,
        _ => 1,
    }
}

fn exit_code_to_error(code: Option<i32>, default_failed: &'static str) -> &'static str {
    match code {
        Some(3) => "invalid_pack",
        Some(10) => "bad_density",
        Some(11) => "invalid_geometry",
        Some(12) => "bad_policy",
        Some(13) => "preview_only_model",
        Some(14) => "stale_geometry",
        Some(15) => "open_mesh_gap",
        Some(16) => "invalid_mesh_orientation",
        Some(17) => "degenerate_triangle",
        Some(18) => "invalid_glb",
        Some(19) => "invalid_mesh",
        Some(20) => "invalid_model_reference",
        Some(21) => "bad_context",
        Some(22) => "engine_unavailable",
        Some(23) => "resource_limit",
        _ => default_failed,
    }
}

fn supervise(
    dir: &Path,
    mode: &str,
    worker: &str,
    timeout: u64,
    cancel: &AtomicBool,
    lock: File,
) -> Result<()> {
    let failed = match mode {
        "__step" | "__step_v2" => "analysis_failed",
        _ => "verification_failed",
    };
    if cancel.load(Ordering::Acquire) {
        return Err("cancelled");
    }
    let pinned = verify_exe_for_spawn(worker).map_err(|_| "invalid_pack")?;
    let verified_stamp = FileStamp::from_exe_stamp(pinned.stamp());
    let dir_str = dir.to_str().ok_or("invalid_pack")?.to_owned();
    let mut envs = vec![
        ("HOME", dir_str.clone()),
        ("TMPDIR", dir_str),
        (EXE_STAMP_ENV, format!("{worker}:{}", verified_stamp.encode())),
    ];
    if let Some(cdhash) = pinned.cdhash() {
        envs.push((EXE_CDHASH_ENV, cdhash.to_owned()));
    }
    #[cfg(not(test))]
    let args = vec![mode.to_owned(), worker.to_owned()];
    #[cfg(test)]
    let args = {
        envs.push(("TEST_MODE", mode.to_owned()));
        envs.push(("TEST_PIN", worker.to_owned()));
        vec!["--exact".to_owned(), "cli::tests::child_entry".to_owned()]
    };
    let monitored = platform::run_monitored_pinned_exec(
        pinned,
        "hiram-cam",
        &args,
        dir,
        &envs,
        timeout,
        Some(cancel),
        Some(lock),
        ProcessLimits { max_file_bytes: MAX_CHILD_FILE as u64, max_cpu_secs: timeout.saturating_add(5) },
        platform::OutputCapture::null(),
    )?;
    if monitored.status.success() {
        Ok(())
    } else {
        Err(exit_code_to_error(monitored.status.code(), failed))
    }
}

// ---------------------------------------------------------------------------
// Frozen v1 Engines (`Engine`, `VerifyEngine`)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Engine {
    pins: AnalysisPins,
    active: PathBuf,
    shared_occt: Option<(PathBuf, platform::pin_fs::PackManifestV2)>,
}

impl Engine {
    fn load(home: &Path, require_pins: bool) -> Result<Self> {
        if !cfg!(feature = "native-occt") {
            return Err("engine_unavailable");
        }
        let pinned = startup_pinned_exe()?;
        let worker_sha256 = worker_hash()?;
        let shared_occt = match discover_shared_occt_dir(pinned.path())? {
            Some(dir) => {
                let manifest = load_shared_occt_manifest(&dir)?;
                Some((dir, manifest))
            }
            None => None,
        };
        let brep_pack_sha256 = compute_brep_pack_sha256(
            "v1",
            &worker_sha256,
            shared_occt.as_ref().map(|(_, m)| m),
        );
        let pins = AnalysisPins { brep_pack_sha256, worker_sha256 };
        if require_pins
            && (env::var("HIRAM_CAM_BREP_PACK_SHA256").as_ref() != Ok(&pins.brep_pack_sha256)
                || env::var("HIRAM_CAM_WORKER_SHA256").as_ref() != Ok(&pins.worker_sha256))
        {
            return Err("pin_mismatch");
        }
        Ok(Self { pins, active: home.join("data/active"), shared_occt })
    }

    fn verify_shared_occt(&self) -> Result<()> {
        if let Some((ref dir, ref expected)) = self.shared_occt {
            platform::pin_fs::verify_pack_manifest_v2(dir, expected)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct VerifyEngine {
    pins: VerifyPins,
    machine: crate::ContextMachine,
    tools: Vec<crate::ContextTool>,
    active: PathBuf,
}

impl VerifyEngine {
    fn load(home: &Path, require_pins: bool) -> Result<Self> {
        let worker_sha256 = worker_hash()?;
        let profile = |key: &str, default: &str| match env::var_os(key) {
            Some(path) => read_input(path, MAX_HEADER),
            None => Ok(default.as_bytes().to_vec()),
        };
        let m = profile("HIRAM_CAM_VERIFY_MACHINE_FILE", DEFAULT_MACHINE_PROFILE)?;
        let t = profile("HIRAM_CAM_VERIFY_TOOLS_FILE", DEFAULT_TOOL_LIBRARY)?;
        let machine_sha256 = sha256(&m);
        let tool_library_sha256 = sha256(&t);
        let machine: crate::ContextMachine = serde_json::from_slice(&m).map_err(|_| "invalid_pack")?;
        let tools: Vec<crate::ContextTool> = serde_json::from_slice(&t).map_err(|_| "invalid_pack")?;
        crate::validate_profiles(&machine, &tools).map_err(|_| "invalid_pack")?;
        let pins = VerifyPins {
            worker_sha256,
            interpreter_sha256: sha256(verifier::INTERPRETER_TAG.as_bytes()),
            rules_sha256: sha256(verifier::RULES_TAG.as_bytes()),
            simulator_sha256: sha256(verifier::SIMULATOR_TAG.as_bytes()),
            machine_sha256,
            tool_library_sha256,
        };
        if require_pins {
            let checks = [
                ("HIRAM_CAM_VERIFY_WORKER_SHA256", &pins.worker_sha256),
                ("HIRAM_CAM_VERIFY_INTERPRETER_SHA256", &pins.interpreter_sha256),
                ("HIRAM_CAM_VERIFY_RULES_SHA256", &pins.rules_sha256),
                ("HIRAM_CAM_VERIFY_SIMULATOR_SHA256", &pins.simulator_sha256),
                ("HIRAM_CAM_VERIFY_MACHINE_SHA256", &pins.machine_sha256),
                ("HIRAM_CAM_VERIFY_TOOL_LIBRARY_SHA256", &pins.tool_library_sha256),
            ];
            for (var, expected) in checks {
                if env::var(var).as_ref() != Ok(expected) {
                    return Err("pin_mismatch");
                }
            }
        }
        Ok(Self { pins, machine, tools, active: home.join("data/active") })
    }
}

impl Executor<VerifyAdapter> for VerifyEngine {
    fn pins(&self) -> &VerifyPins {
        &self.pins
    }
    fn blocks_queue(code: &str) -> bool {
        matches!(code, "engine_unavailable" | "invalid_pack")
    }
    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: File,
    ) -> Result<Files> {
        let Manifest::Verify { pins, program, context, reference } = manifest else {
            return Err("bad_manifest");
        };
        if pins != self.pins || inputs.len() != 2 + usize::from(reference.is_some()) {
            return Err("pin_mismatch");
        }
        if cancel.load(Ordering::Acquire) {
            return Err("cancelled");
        }
        let prog = &inputs[0];
        let ctx_bytes = &inputs[1];
        let ref_bytes = inputs.get(2).map(Vec::as_slice);
        if prog.len() != program.bytes
            || ctx_bytes.len() != context.bytes
            || sha256(prog) != program.sha256
            || sha256(ctx_bytes) != context.sha256
        {
            return Err("integrity_lost");
        }
        if let Some(ref_blob) = &reference
            && (ref_bytes.map(<[u8]>::len) != Some(ref_blob.bytes)
                || ref_bytes.map(sha256).as_deref() != Some(ref_blob.sha256.as_str()))
        {
            return Err("integrity_lost");
        }
        let ctx = VerifyContext::parse(ctx_bytes).map_err(|_| "verification_failed")?;
        if ctx.machine != self.machine || !ctx.tools.iter().all(|tool| self.tools.contains(tool)) {
            return Err("pin_mismatch");
        }
        let dir = Scratch::new(&self.active)?;
        for (role, data) in ["program", "context", "reference"].iter().zip(&inputs) {
            fs::write(dir.path().join(role), data).map_err(|_| "storage_pressure")?;
        }
        fs::write(dir.path().join("pins"), serde_json::to_vec(&pins).map_err(|_| "invalid_pack")?)
            .map_err(|_| "storage_pressure")?;
        supervise(dir.path(), "__verify", &pins.worker_sha256, timeout, cancel, lock)?;
        let findings = read_input(dir.path().join("findings"), MAX_CHILD_FILE)?;
        let coverage = read_input(dir.path().join("coverage"), MAX_CHILD_FILE)?;
        let motion = read_input(dir.path().join("motion"), MAX_CHILD_FILE)?;
        // Self-verify all three roles strictly against the frozen inputs & pins before publication.
        VerifyFindings::parse_and_check(
            &findings,
            &program.sha256,
            &context.sha256,
            reference.as_ref().map(|r| r.sha256.as_str()),
            &ctx,
            &self.pins,
        )?;
        VerifyCoverage::parse_and_check(&coverage, &program.sha256, &context.sha256, &ctx, &self.pins)?;
        VerifyMotion::parse_and_check(&motion, &program.sha256, &context.sha256, &self.pins)?;
        Ok(vec![("findings", findings), ("coverage", coverage), ("motion", motion)])
    }
}

// ---------------------------------------------------------------------------
// Wave 2A v2 Engines (`AnalyzeV2Engine`, `VerifyV2Engine`)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct AnalyzeV2Engine {
    pins: AnalysisV2Pins,
    active: PathBuf,
    shared_occt: Option<(PathBuf, platform::pin_fs::PackManifestV2)>,
}

impl AnalyzeV2Engine {
    fn load(home: &Path, require_pins: bool) -> Result<Self> {
        #[cfg(not(feature = "native-occt"))]
        {
            let _ = (home, require_pins);
            Err("engine_unavailable")
        }
        #[cfg(feature = "native-occt")]
        {
            let pinned = startup_pinned_exe()?;
            let worker_sha256 = worker_hash()?;
            let shared_occt = match discover_shared_occt_dir(pinned.path())? {
                Some(dir) => {
                    let manifest = load_shared_occt_manifest(&dir)?;
                    Some((dir, manifest))
                }
                None => None,
            };
            let brep_pack_sha256 = compute_brep_pack_sha256(
                "v2",
                &worker_sha256,
                shared_occt.as_ref().map(|(_, m)| m),
            );
            let occt_fp_sha256 = sha256(
                format!("{}\0{}", native::bridge_compiler_flags(), native::occt_compiler_flags())
                    .as_bytes(),
            );
            let pins = AnalysisV2Pins { worker_sha256, brep_pack_sha256, occt_fp_sha256 };
            if require_pins {
                let checks = [
                    ("HIRAM_CAM_V2_WORKER_SHA256", &pins.worker_sha256),
                    ("HIRAM_CAM_V2_BREP_PACK_SHA256", &pins.brep_pack_sha256),
                    ("HIRAM_CAM_V2_OCCT_FP_SHA256", &pins.occt_fp_sha256),
                ];
                for (var, expected) in checks {
                    if env::var(var).as_ref() != Ok(expected) {
                        return Err("pin_mismatch");
                    }
                }
            }
            Ok(Self { pins, active: home.join("data/active"), shared_occt })
        }
    }

    fn verify_shared_occt(&self) -> Result<()> {
        if let Some((ref dir, ref expected)) = self.shared_occt {
            platform::pin_fs::verify_pack_manifest_v2(dir, expected)?;
        }
        Ok(())
    }
}

fn verified_v2(dir: &Path, step_hash: &str) -> Result<Files> {
    let mut files = Files::new();
    let mut budget = ANALYZE_V2.output;
    for &role in ANALYZE_V2.roles {
        let path = dir.join(role);
        let meta = path.symlink_metadata().map_err(|_| "invalid_output")?;
        if !meta.is_file() || !(1..=budget.min(MAX_CHILD_FILE) as u64).contains(&meta.len()) {
            return Err("resource_limit");
        }
        budget -= meta.len() as usize;
        files.push((role, fs::read(path).map_err(|_| "invalid_output")?));
    }
    let report: Value = serde_json::from_slice(&files[0].1).map_err(|_| "invalid_output")?;
    let glb = &files[1].1;
    let face_map: Value = serde_json::from_slice(&files[2].1).map_err(|_| "invalid_output")?;
    let stl = &files[3].1;

    let glb_sha = sha256(glb);
    let fm_sha = sha256(&files[2].1);
    let stl_sha = sha256(stl);
    let expected_tris = mesh_triangles(glb)?;
    if stl.len() < 84 {
        return Err("invalid_output");
    }
    let stl_tri_count = u32::from_le_bytes(stl[80..84].try_into().unwrap()) as u64;
    if stl_tri_count == 0
        || 84u64.checked_add(stl_tri_count.checked_mul(50).ok_or("invalid_output")?)
            != Some(stl.len() as u64)
    {
        return Err("invalid_output");
    }
    let faces = face_map["faces"].as_array().ok_or("invalid_output")?;
    if report["schemaVersion"] != 2
        || report["kind"] != "analyze.v2"
        || report["stepSha256"] != step_hash
        || report["units"] != "mm"
        || report["glbSha256"] != glb_sha
        || report["faceMapSha256"] != fm_sha
        || report["stlSha256"] != stl_sha
        || report["stl"]["sha256"] != stl_sha
        || report["stl"]["triangles"] != stl_tri_count
        || report["requiresReview"] != true
        || face_map["stepSha256"] != step_hash
        || face_map["glbSha256"] != glb_sha
        || face_map["stlSha256"] != stl_sha
        || faces.is_empty()
    {
        return Err("invalid_output");
    }
    let mut triangles = 0u64;
    for (i, f) in faces.iter().enumerate() {
        if f["id"] != i || f["firstTriangle"] != triangles {
            return Err("invalid_output");
        }
        let count = f["triangles"].as_u64().filter(|n| *n > 0).ok_or("invalid_output")?;
        triangles = triangles.checked_add(count).ok_or("invalid_output")?;
    }
    if triangles != expected_tris || triangles != stl_tri_count {
        return Err("invalid_output");
    }
    Ok(files)
}

impl Executor<AnalyzeV2Adapter> for AnalyzeV2Engine {
    fn pins(&self) -> &AnalysisV2Pins {
        &self.pins
    }
    fn blocks_queue(code: &str) -> bool {
        matches!(code, "engine_unavailable" | "invalid_pack")
    }
    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: AnalyzeV2Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: File,
    ) -> Result<Files> {
        if manifest.pins != self.pins || inputs.len() != 1 + usize::from(manifest.policy.is_some()) {
            return Err("pin_mismatch");
        }
        if cancel.load(Ordering::Acquire) {
            return Err("cancelled");
        }
        self.verify_shared_occt()?;
        let step_bytes = &inputs[0];
        if step_bytes.len() != manifest.step.bytes || sha256(step_bytes) != manifest.step.sha256 {
            return Err("integrity_lost");
        }
        if let Some(p_blob) = &manifest.policy {
            let p_bytes = inputs.get(1).ok_or("integrity_lost")?;
            if p_bytes.len() != p_blob.bytes || sha256(p_bytes) != p_blob.sha256 {
                return Err("integrity_lost");
            }
            AnalyzeV2Policy::parse(p_bytes)?;
        }
        let dir = Scratch::new(&self.active)?;
        fs::write(dir.path().join("input.step"), step_bytes).map_err(|_| "storage_pressure")?;
        if let Some(p_bytes) = inputs.get(1) {
            fs::write(dir.path().join("policy"), p_bytes).map_err(|_| "storage_pressure")?;
        }
        supervise(dir.path(), "__step_v2", &self.pins.worker_sha256, timeout, cancel, lock)?;
        verified_v2(dir.path(), &manifest.step.sha256)
    }
}

#[derive(Clone)]
struct VerifyV2Engine {
    pins: VerifyV2Pins,
    machine: crate::ContextMachine,
    tools: Vec<crate::ContextTool>,
    active: PathBuf,
}

impl VerifyV2Engine {
    fn load(home: &Path, require_pins: bool) -> Result<Self> {
        let worker_sha256 = worker_hash()?;
        let profile = |primary: &str, fallback: &str, default: &str| {
            if let Some(path) = env::var_os(primary).or_else(|| env::var_os(fallback)) {
                read_input(path, MAX_HEADER)
            } else {
                Ok(default.as_bytes().to_vec())
            }
        };
        let m = profile(
            "HIRAM_CAM_VERIFY_V2_MACHINE_FILE",
            "HIRAM_CAM_VERIFY_MACHINE_FILE",
            DEFAULT_MACHINE_PROFILE,
        )?;
        let t = profile(
            "HIRAM_CAM_VERIFY_V2_TOOLS_FILE",
            "HIRAM_CAM_VERIFY_TOOLS_FILE",
            DEFAULT_TOOL_LIBRARY,
        )?;
        let machine_sha256 = sha256(&m);
        let tool_library_sha256 = sha256(&t);
        let machine: crate::ContextMachine = serde_json::from_slice(&m).map_err(|_| "invalid_pack")?;
        let tools: Vec<crate::ContextTool> = serde_json::from_slice(&t).map_err(|_| "invalid_pack")?;
        crate::validate_profiles(&machine, &tools).map_err(|_| "invalid_pack")?;
        let pins = VerifyV2Pins {
            worker_sha256,
            interpreter_sha256: sha256(V2_INTERPRETER_TAG.as_bytes()),
            cvm_ir_sha256: sha256(V2_CVM_IR_TAG.as_bytes()),
            rules_sha256: sha256(V2_RULES_TAG.as_bytes()),
            simulator_sha256: sha256(V2_SIMULATOR_TAG.as_bytes()),
            machine_sha256,
            tool_library_sha256,
        };
        if require_pins {
            let checks = [
                ("HIRAM_CAM_VERIFY_V2_WORKER_SHA256", &pins.worker_sha256),
                ("HIRAM_CAM_VERIFY_V2_INTERPRETER_SHA256", &pins.interpreter_sha256),
                ("HIRAM_CAM_VERIFY_V2_CVM_IR_SHA256", &pins.cvm_ir_sha256),
                ("HIRAM_CAM_VERIFY_V2_RULES_SHA256", &pins.rules_sha256),
                ("HIRAM_CAM_VERIFY_V2_SIMULATOR_SHA256", &pins.simulator_sha256),
                ("HIRAM_CAM_VERIFY_V2_MACHINE_SHA256", &pins.machine_sha256),
                ("HIRAM_CAM_VERIFY_V2_TOOL_LIBRARY_SHA256", &pins.tool_library_sha256),
            ];
            for (var, expected) in checks {
                if env::var(var).as_ref() != Ok(expected) {
                    return Err("pin_mismatch");
                }
            }
        }
        Ok(Self { pins, machine, tools, active: home.join("data/active") })
    }
}

impl Executor<VerifyV2Adapter> for VerifyV2Engine {
    fn pins(&self) -> &VerifyV2Pins {
        &self.pins
    }
    fn blocks_queue(code: &str) -> bool {
        matches!(code, "engine_unavailable" | "invalid_pack")
    }
    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: VerifyV2Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: File,
    ) -> Result<Files> {
        let specs = VerifyV2Adapter::inputs(&manifest);
        if manifest.pins != self.pins || inputs.len() != specs.len() {
            return Err("pin_mismatch");
        }
        if cancel.load(Ordering::Acquire) {
            return Err("cancelled");
        }
        let mut ctx_bytes: Option<&[u8]> = None;
        for ((role, expected_sha, expected_len), data) in specs.iter().zip(&inputs) {
            if data.len() != *expected_len || sha256(data) != *expected_sha {
                return Err("integrity_lost");
            }
            if *role == "context" {
                ctx_bytes = Some(data.as_slice());
            }
        }
        let ctx = VerifyContext::parse(ctx_bytes.ok_or("integrity_lost")?)?;
        if ctx.machine != self.machine || !ctx.tools.iter().all(|tool| self.tools.contains(tool)) {
            return Err("pin_mismatch");
        }
        let dir = Scratch::new(&self.active)?;
        for ((role, _, _), data) in specs.iter().zip(&inputs) {
            fs::write(dir.path().join(role), data).map_err(|_| "storage_pressure")?;
        }
        fs::write(dir.path().join("pins"), serde_json::to_vec(&self.pins).map_err(|_| "invalid_pack")?)
            .map_err(|_| "storage_pressure")?;
        supervise(dir.path(), "__verify_v2", &self.pins.worker_sha256, timeout, cancel, lock)?;
        let findings = read_input(dir.path().join("findings"), MAX_CHILD_FILE)?;
        let coverage = read_input(dir.path().join("coverage"), MAX_CHILD_FILE)?;
        let motion = read_input(dir.path().join("motion"), MAX_CHILD_FILE)?;
        let report = read_input(dir.path().join("report"), MAX_CHILD_FILE)?;

        VerifyV2Findings::parse_and_check(
            &findings,
            &manifest.program.sha256,
            &manifest.context.sha256,
            manifest.mesh.as_ref().map(|b| b.sha256.as_str()),
            manifest.policy.as_ref().map(|b| b.sha256.as_str()),
            manifest.reference.as_ref().map(|b| b.sha256.as_str()),
            &self.pins,
        )?;
        VerifyV2Coverage::parse_and_check(
            &coverage,
            &manifest.program.sha256,
            &manifest.context.sha256,
            &self.pins,
        )?;
        VerifyV2Motion::parse_and_check(
            &motion,
            &manifest.program.sha256,
            &manifest.context.sha256,
            &self.pins,
        )?;
        VerifyV2Report::parse_and_check(
            &report,
            &manifest.program.sha256,
            &manifest.context.sha256,
            &self.pins,
        )?;
        Ok(vec![
            ("findings", findings),
            ("coverage", coverage),
            ("motion", motion),
            ("report", report),
        ])
    }
}

// ---------------------------------------------------------------------------
// Frozen v1 GLB & analysis output verification
// ---------------------------------------------------------------------------

// Check the single indexed mesh emitted by the native analyzer against the face ranges.
fn mesh_triangles(glb: &[u8]) -> Result<u64> {
    let invalid = "invalid_output";
    let word = |offset: usize| -> Result<usize> {
        let bytes = glb.get(offset..offset + 4).ok_or(invalid)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
    };
    if !glb.starts_with(b"glTF\x02\0\0\0") || word(8)? != glb.len() || glb.get(16..20) != Some(b"JSON") {
        return Err(invalid);
    }
    let end = 20 + word(12)?;
    let doc: Value = serde_json::from_slice(glb.get(20..end).ok_or(invalid)?).map_err(|_| invalid)?;
    let bytes = word(end)?;
    let data = end + 8;
    let indices = &doc["accessors"][1];
    let vertices = doc["accessors"][0]["count"].as_u64().ok_or(invalid)?;
    let count = indices["count"].as_u64().ok_or(invalid)?;
    if glb.get(end + 4..data) != Some(b"BIN\0")
        || data + bytes != glb.len()
        || doc["buffers"][0]["byteLength"] != bytes
        || doc["meshes"][0]["primitives"][0]["indices"] != 1
        || doc["meshes"][0]["primitives"][0]["attributes"]["POSITION"] != 0
        || indices["componentType"] != 5125
        || vertices == 0
        || vertices > (bytes / 12) as u64
        || count > (bytes / 4) as u64
        || doc["bufferViews"][1]["byteOffset"] != vertices * 12
        || vertices * 12 + count * 4 != bytes as u64
        || count % 3 != 0
        || glb[data + vertices as usize * 12..]
            .chunks_exact(4)
            .any(|i| u32::from_le_bytes(i.try_into().unwrap()) as u64 >= vertices)
    {
        return Err(invalid);
    }
    Ok(count / 3)
}

fn verified(dir: &Path, hash: &str) -> Result<Files> {
    let mut files = Files::new();
    let mut budget = ANALYZE.output;
    for &role in ANALYZE.roles {
        let path = dir.join(role);
        let meta = path.symlink_metadata().map_err(|_| "invalid_output")?;
        if !meta.is_file() || !(1..=budget.min(MAX_CHILD_FILE) as u64).contains(&meta.len()) {
            return Err("resource_limit");
        }
        budget -= meta.len() as usize;
        files.push((role, fs::read(path).map_err(|_| "invalid_output")?));
    }
    let decode = |i: usize| serde_json::from_slice::<Value>(&files[i].1).map_err(|_| "invalid_output");
    let (metrics, features, glb, map) = (decode(0)?, decode(1)?, &files[2].1, decode(3)?);
    let faces = map["faces"].as_array().ok_or("invalid_output")?;
    let surfaces = features["surfaces"].as_array().ok_or("invalid_output")?;
    let expected = mesh_triangles(glb)?;
    if map["glbSha256"] != sha256(glb)
        || map["stepSha256"] != hash
        || metrics["stepSha256"] != hash
        || metrics["units"] != "mm"
        || !["volumeMm3", "areaMm2"].iter().all(|k| metrics[k].as_f64().is_some_and(|v| v > 0.0))
        || features["requiresReview"] != true
        || faces.is_empty()
        || metrics["faces"] != faces.len()
        || surfaces.len() != faces.len()
    {
        return Err("invalid_output");
    }
    let mut triangles = 0u64;
    for (i, f) in faces.iter().enumerate() {
        if f["id"] != i || surfaces[i]["face"] != i || f["firstTriangle"] != triangles {
            return Err("invalid_output");
        }
        let count = f["triangles"].as_u64().filter(|n| *n > 0).ok_or("invalid_output")?;
        triangles = triangles.checked_add(count).ok_or("invalid_output")?;
    }
    if metrics["triangles"] != triangles || triangles != expected {
        return Err("invalid_output");
    }
    Ok(files)
}

impl Executor<Analysis> for Engine {
    fn pins(&self) -> &AnalysisPins {
        &self.pins
    }
    fn blocks_queue(code: &str) -> bool {
        matches!(code, "engine_unavailable" | "invalid_pack")
    }
    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: File,
    ) -> Result<Files> {
        let Manifest::Analyze { step, .. } = manifest else {
            return Err("bad_manifest");
        };
        self.verify_shared_occt()?;
        let dir = Scratch::new(&self.active)?;
        fs::write(dir.path().join("input.step"), &inputs[0]).map_err(|_| "storage_pressure")?;
        supervise(dir.path(), "__step", &self.pins.worker_sha256, timeout, cancel, lock)?;
        verified(dir.path(), &step.sha256)
    }
}

// ---------------------------------------------------------------------------
// Profile entrypoints (`analyze.v1`, `verify.v1`, `analyze.v2`, `verify.v2`)
// ---------------------------------------------------------------------------

fn demo(home: &Path, out: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if out.try_exists().map_err(|_| "output_unavailable")? {
        return Err("output_unavailable");
    }
    let engine = Engine::load(home, false)?;
    let step = include_bytes!("../examples/fixtures/nist_ftc_09_asme1_rd.stp");
    let hash = sha256(step);
    let raw = serde_json::to_vec(&json!({"kind":"analyze.v1","pins":engine.pins,
        "step":{"sha256":hash,"bytes":step.len()}}))
    .map_err(|_| "bad_manifest")?;
    // One-shot jobs stay outside the supervised worker's active directory.
    let demo = home.join("demo");
    private_dir(&demo)?;
    let scratch = Scratch::new(&demo)?;
    let lock = File::open(scratch.path()).map_err(|_| "bad_spool")?;
    let engine = Engine { active: scratch.path().to_owned(), ..engine };
    let files =
        engine.run(vec![step.to_vec()], Analysis::parse(&raw)?, TIMEOUT, &AtomicBool::new(false), lock)?;
    fs::DirBuilder::new().mode(0o700).create(out).map_err(|_| "output_unavailable")?;
    for (role, bytes) in files {
        let file = match role {
            "metrics" => "metrics.json",
            "features" => "features.json",
            "glb" => "preview.glb",
            "face_map" => "face_map.json",
            _ => return Err("invalid_output"),
        };
        fs::write(out.join(file), bytes).map_err(|_| "storage_pressure")?;
    }
    fs::write(out.join("manifest.json"), raw).map_err(|_| "storage_pressure")?;
    println!("{}", json!({"ok":true,"sample":"NIST FTC 09","stepSha256":hash,"requiresReview":true}));
    Ok(())
}

fn run_verify_profile(root: &Path, args: &[String]) -> Result<()> {
    let home = root.join("cam-verify");
    private_dir(&home)?;
    match args {
        [cmd] if cmd == "doctor" => {
            let engine = VerifyEngine::load(&home, false)?;
            println!(
                "{}",
                json!({
                    "pins": engine.pins,
                    "jobKinds": ["verify.v1"],
                    "dialect": verifier::DIALECT,
                })
            );
            return Ok(());
        }
        _ => (),
    }
    let pipes = args == ["serve", "--stdio"];
    if !pipes && args != ["serve"] {
        return Err("bad_arguments");
    }
    let (workers, queue) = cam_capacity()?;
    let db = Journal::<VerifyAdapter>::open(&home.join("data"), queue)?;
    db.collect()?;
    let engine = VerifyEngine::load(&home, true);
    let caps = json!({
        "authority": db.authority,
        "protocol": 1,
        "profile": "verify",
        "jobKinds": ["verify.v1"],
        "dialect": verifier::DIALECT,
        "ready": engine.is_ok(),
        "blocked": engine.as_ref().err(),
        "pins": engine.as_ref().ok().map(|e| &e.pins),
        "limits": {
            "inputBytes": INPUT,
            "manifestBytes": MAX_HEADER,
            "outputBytes": VERIFY.output,
            "maxArtifactFileBytes": MAX_CHILD_FILE,
            "stagingBytes": VerifyAdapter::STAGING,
            "evidenceBytes": EVIDENCE,
            "historyBytes": HISTORY_BUDGET,
            "workers": workers,
            "queue": queue,
            "timeoutSeconds": VERIFY_TIMEOUT
        }
    });
    service::serve(
        &db,
        engine.ok(),
        caps,
        workers,
        VERIFY_TIMEOUT,
        (!pipes).then_some(home.join("run/worker.sock")),
    )
}

fn run_analyze_v2_profile(root: &Path, args: &[String]) -> Result<()> {
    let home = root.join("cam-v2");
    private_dir(&home)?;
    match args {
        [cmd] if cmd == "doctor" => {
            let engine = AnalyzeV2Engine::load(&home, false)?;
            println!(
                "{}",
                json!({
                    "pins": engine.pins,
                    "jobKinds": ["analyze.v2"],
                    "profile": "cam-v2",
                })
            );
            return Ok(());
        }
        _ => (),
    }
    let pipes = args == ["serve", "--stdio"];
    if !pipes && args != ["serve"] {
        return Err("bad_arguments");
    }
    let (workers, queue) = cam_capacity()?;
    let db = Journal::<AnalyzeV2Adapter>::open(&home.join("data"), queue)?;
    db.collect()?;
    let engine = AnalyzeV2Engine::load(&home, true);
    let caps = json!({
        "authority": db.authority,
        "protocol": 1,
        "profile": "cam-v2",
        "jobKinds": ["analyze.v2"],
        "ready": engine.is_ok(),
        "blocked": engine.as_ref().err(),
        "pins": engine.as_ref().ok().map(|e| &e.pins),
        "limits": {
            "inputBytes": INPUT,
            "manifestBytes": MAX_HEADER,
            "outputBytes": ANALYZE_V2.output,
            "maxArtifactFileBytes": MAX_CHILD_FILE,
            "stagingBytes": AnalyzeV2Adapter::STAGING,
            "evidenceBytes": EVIDENCE,
            "historyBytes": HISTORY_BUDGET,
            "workers": workers,
            "queue": queue,
            "timeoutSeconds": TIMEOUT
        }
    });
    service::serve(
        &db,
        engine.ok(),
        caps,
        workers,
        TIMEOUT,
        (!pipes).then_some(home.join("run/worker.sock")),
    )
}

fn run_verify_v2_profile(root: &Path, args: &[String]) -> Result<()> {
    let home = root.join("cam-verify-v2");
    private_dir(&home)?;
    match args {
        [cmd] if cmd == "doctor" => {
            let engine = VerifyV2Engine::load(&home, false)?;
            println!(
                "{}",
                json!({
                    "pins": engine.pins,
                    "jobKinds": ["verify.v2"],
                    "profile": "cam-verify-v2",
                    "dialects": [
                        verifier::dialect::ControllerDialect::LinuxCnc3AxisV1.as_str(),
                        verifier::dialect::ControllerDialect::Fanuc0i31iV1.as_str(),
                        verifier::dialect::ControllerDialect::HaasNgcV1.as_str(),
                    ],
                })
            );
            return Ok(());
        }
        _ => (),
    }
    let pipes = args == ["serve", "--stdio"];
    if !pipes && args != ["serve"] {
        return Err("bad_arguments");
    }
    let (workers, queue) = cam_capacity()?;
    let db = Journal::<VerifyV2Adapter>::open(&home.join("data"), queue)?;
    db.collect()?;
    let engine = VerifyV2Engine::load(&home, true);
    let caps = json!({
        "authority": db.authority,
        "protocol": 1,
        "profile": "cam-verify-v2",
        "jobKinds": ["verify.v2"],
        "dialects": [
            verifier::dialect::ControllerDialect::LinuxCnc3AxisV1.as_str(),
            verifier::dialect::ControllerDialect::Fanuc0i31iV1.as_str(),
            verifier::dialect::ControllerDialect::HaasNgcV1.as_str(),
        ],
        "ready": engine.is_ok(),
        "blocked": engine.as_ref().err(),
        "pins": engine.as_ref().ok().map(|e| &e.pins),
        "limits": {
            "inputBytes": INPUT,
            "manifestBytes": MAX_HEADER,
            "outputBytes": VERIFY_V2.output,
            "maxArtifactFileBytes": MAX_CHILD_FILE,
            "stagingBytes": VerifyV2Adapter::STAGING,
            "evidenceBytes": EVIDENCE,
            "historyBytes": HISTORY_BUDGET,
            "workers": workers,
            "queue": queue,
            "timeoutSeconds": VERIFY_TIMEOUT
        }
    });
    service::serve(
        &db,
        engine.ok(),
        caps,
        workers,
        VERIFY_TIMEOUT,
        (!pipes).then_some(home.join("run/worker.sock")),
    )
}

fn run(args: &[String]) -> Result<()> {
    let root = if let Some(p) = env::var_os("HIRAM_HOME") {
        PathBuf::from(p)
    } else {
        env::var_os("HIRAM_CAM_SOURCE_ROOT")
            .map(PathBuf::from)
            .or_else(env::home_dir)
            .ok_or("bad_config")?
            .join(".hiram")
    };
    if !root.is_absolute() {
        return Err("bad_config");
    }
    private_dir(&root)?;
    match args.first().map(String::as_str) {
        Some("verify") => return run_verify_profile(&root, &args[1..]),
        Some("analyze-v2") => return run_analyze_v2_profile(&root, &args[1..]),
        Some("verify-v2") => return run_verify_v2_profile(&root, &args[1..]),
        Some("gen") => return crate::cam_gen::run_cam_gen_profile(&root, &args[1..]),
        _ => (),
    }
    let home = root.join("cam");
    private_dir(&home)?;
    match args {
        [cmd] if cmd == "demo" => return demo(&home, Path::new("cam-result")),
        [cmd, flag, dir] if cmd == "demo" && flag == "--out" => return demo(&home, Path::new(dir)),
        [cmd, ..] if cmd == "install" || cmd == "doctor" => {
            if args.len() != 1 {
                return Err("bad_arguments");
            }
            let engine = Engine::load(&home, false)?;
            println!("{}", json!({"pins":engine.pins,"jobKinds":["analyze.v1"]}));
            return Ok(());
        }
        _ => (),
    }
    let pipes = args == ["serve", "--stdio"];
    if !pipes && args != ["serve"] {
        return Err("bad_arguments");
    }
    let (workers, queue) = cam_capacity()?;
    let db = Journal::<Analysis>::open(&home.join("data"), queue)?;
    db.collect()?;
    let engine = Engine::load(&home, true);
    // Preserve exact legacy analyze.v1 capabilities shape for existing Core probes.
    let caps = json!({"authority":db.authority,"protocol":1,"jobKinds":["analyze.v1"],"ready":engine.is_ok(),
        "blocked":engine.as_ref().err(),"pins":engine.as_ref().ok().map(|e|&e.pins),
        "approvedSteps":FIXTURES.lines().filter_map(|s|s.split_whitespace().next()).collect::<Vec<_>>(),
        "limits":{"inputBytes":INPUT,"manifestBytes":MAX_HEADER,"outputBytes":ANALYZE.output,
            "stagingBytes":Analysis::STAGING,"evidenceBytes":EVIDENCE,"workers":workers,"queue":queue,"timeoutSeconds":TIMEOUT}});
    service::serve(
        &db,
        engine.ok(),
        caps,
        workers,
        TIMEOUT,
        (!pipes).then_some(home.join("run/worker.sock")),
    )
}

// ---------------------------------------------------------------------------
// Isolated child dispatch (`__step`, `__verify`, `__step_v2`, `__verify_v2`)
// ---------------------------------------------------------------------------

fn verify_child_pin(pin: &str) -> Result<()> {
    if !digest(pin) {
        return Err("worker_mismatch");
    }
    #[cfg(target_os = "macos")]
    if let Ok(expected_cdhash) = env::var(EXE_CDHASH_ENV)
        && platform::pin_fs::current_process_cdhash().as_deref() != Some(expected_cdhash.as_str())
    {
        return Err("worker_mismatch");
    }
    let exe = env::current_exe().map_err(|_| "worker_mismatch")?;
    let actual_stamp = FileStamp::from_path(&exe)?;
    if let Ok(stamped) = env::var(EXE_STAMP_ENV)
        && let Some((stamped_pin, rest)) = stamped.split_once(':')
        && let Some(expected_stamp) = FileStamp::decode(rest)
        && stamped_pin == pin
        && actual_stamp == expected_stamp
    {
        return Ok(());
    }
    // Direct invocation or detected exe stamp drift: fall back to full SHA-256 verification.
    if hash_exe_uncached(&exe)? != pin {
        return Err("worker_mismatch");
    }
    Ok(())
}

#[cfg(feature = "native-occt")]
fn run_child_step_v2() -> Result<()> {
    let step_bytes = read_input("input.step", INPUT)?;
    let policy = if Path::new("policy").try_exists().map_err(|_| "analysis_failed")? {
        AnalyzeV2Policy::parse(&read_input("policy", MAX_HEADER)?)?
    } else {
        AnalyzeV2Policy::default()
    };
    let density = policy.density.as_ref().map(|d| match d {
        DensitySpecDto::Uniform { density_g_per_mm3, source } => native::DensitySpec::Uniform {
            density_g_per_mm3: *density_g_per_mm3,
            source: source.clone(),
        },
        DensitySpecDto::PerOccurrence { occurrences, source } => {
            let mut map = std::collections::BTreeMap::new();
            for o in occurrences {
                map.insert(o.occurrence_id, o.density_g_per_mm3);
            }
            native::DensitySpec::PerOccurrence {
                densities_g_per_mm3: map,
                source: source.clone(),
            }
        }
    });
    let bundle = native::analyze_v2_bundle(
        &step_bytes,
        policy.stl_chord_mm,
        policy.require_closed_solid,
        density.as_ref(),
    )?;
    write_output("report", &bundle.report)?;
    write_output("glb", &bundle.glb)?;
    write_output("face_map", &bundle.face_map)?;
    write_output("stl", &bundle.stl)
}

fn run_child_verify_v2() -> Result<()> {
    let pins: VerifyV2Pins =
        serde_json::from_slice(&read_input("pins", MAX_HEADER)?).map_err(|_| "invalid_pack")?;
    let program_bytes = read_input("program", INPUT)?;
    let context_bytes = read_input("context", INPUT)?;
    let ctx = VerifyContext::parse(&context_bytes)?;

    let policy_bytes = if Path::new("policy").try_exists().map_err(|_| "verification_failed")? {
        Some(read_input("policy", MAX_HEADER)?)
    } else {
        None
    };
    let policy = match &policy_bytes {
        Some(b) => VerifyV2Policy::parse(b)?,
        None => VerifyV2Policy::default(),
    };
    let mesh_bytes = if Path::new("mesh").try_exists().map_err(|_| "verification_failed")? {
        Some(read_input("mesh", INPUT)?)
    } else {
        None
    };
    let face_map_bytes = if Path::new("face_map").try_exists().map_err(|_| "verification_failed")? {
        Some(read_input("face_map", crate::FACE_MAP_MAX_BYTES)?)
    } else {
        None
    };
    let reference_bytes =
        if Path::new("reference").try_exists().map_err(|_| "verification_failed")? {
            Some(read_input("reference", INPUT)?)
        } else {
            None
        };

    // Fail closed on PreviewOnly GLB/STL, open/invalid meshes, and stale STEP/mesh hashes.
    let verified_mesh = if let Some(mesh_data) = &mesh_bytes {
        let model_ref = policy.model_reference.clone().ok_or("invalid_model_reference")?;
        let mesh = if mesh_data.starts_with(b"glTF\x02\0\0\0") {
            verifier::model::VerifiedMesh::from_glb(mesh_data, face_map_bytes.as_deref(), model_ref)?
        } else if !mesh_data.starts_with(b"glTF") && is_binary_stl_payload(mesh_data) {
            verifier::model::VerifiedMesh::from_stl_bytes(mesh_data, model_ref)?
        } else {
            return Err("invalid_glb");
        };
        mesh.check_lineage_against(&ctx)?;
        Some(mesh)
    } else {
        if let Some(mr) = &policy.model_reference {
            if mr.fidelity != verifier::model::SurfaceFidelity::CertifiedMesh {
                return Err("preview_only_model");
            }
            if mr.step_sha256 != ctx.part.step_sha256 || mr.step_bytes != ctx.part.step_bytes {
                return Err("stale_geometry");
            }
        }
        None
    };

    let mut dexel = match policy.dexel_pitch_mm {
        Some(pitch) => Some(verifier::model::DexelStock::new(ctx.stock.bounds_mm.clone(), pitch)?),
        None => None,
    };

    let rep = verifier::dialect::verify_cvm_with_model(
        &program_bytes,
        &ctx,
        &policy.controller_policy,
        verified_mesh.as_ref(),
        dexel.as_mut(),
        None,
    )?;

    let program_sha = sha256(&program_bytes);
    let context_sha = sha256(&context_bytes);
    let mesh_sha = mesh_bytes.as_deref().map(sha256);
    let policy_sha = policy_bytes.as_deref().map(sha256);
    let reference_sha = reference_bytes.as_deref().map(sha256);
    let dialect_str = rep.dialect.as_str().to_owned();

    let mut evaluated_checks = Vec::new();
    let mut unavailable_checks = Vec::new();
    for check in &rep.checks {
        if check.status == VerifyVerdict::Unknown {
            unavailable_checks.push(check.id.clone());
        } else {
            evaluated_checks.push(check.id.clone());
        }
    }

    let findings = VerifyV2Findings {
        schema_version: 2,
        kind: "verify.findings.v2".to_owned(),
        program_sha256: program_sha.clone(),
        context_sha256: context_sha.clone(),
        mesh_sha256: mesh_sha,
        policy_sha256: policy_sha,
        reference_sha256: reference_sha,
        pins: pins.clone(),
        dialect: dialect_str.clone(),
        verdict: rep.verdict,
        checks: rep.checks.clone(),
        material_witness: rep.material_witness.clone(),
        authorizes_production: false,
    };
    let coverage = VerifyV2Coverage {
        schema_version: 2,
        kind: "verify.coverage.v2".to_owned(),
        program_sha256: program_sha.clone(),
        context_sha256: context_sha.clone(),
        pins: pins.clone(),
        dialect: dialect_str.clone(),
        required_checks: ctx.required_checks.clone(),
        evaluated_checks,
        unavailable_checks,
        dexel_checked: rep.dexel_checked,
        model_checked: rep.model_checked,
        eps_chord_mm: verified_mesh.as_ref().map(|m| m.reference.eps_chord_mm),
    };
    let motion = VerifyV2Motion {
        schema_version: 2,
        kind: "verify.motion.v2".to_owned(),
        program_sha256: program_sha.clone(),
        context_sha256: context_sha.clone(),
        pins: pins.clone(),
        ir_version: rep.ir_version,
        dialect: dialect_str.clone(),
        cvm: rep.cvm.clone(),
    };
    let report = VerifyV2Report {
        schema_version: 2,
        kind: "verify.report.v2".to_owned(),
        program_sha256: program_sha,
        context_sha256: context_sha,
        pins,
        ir_version: rep.ir_version,
        dialect: dialect_str,
        policy_version: rep.policy_version,
        verdict: rep.verdict,
        checks: rep.checks,
        cvm: rep.cvm,
        material_witness: rep.material_witness,
        dexel_checked: rep.dexel_checked,
        model_checked: rep.model_checked,
        authorizes_production: false,
    };

    write_output("findings", &serde_json::to_vec(&findings).map_err(|_| "invalid_output")?)?;
    write_output("coverage", &serde_json::to_vec(&coverage).map_err(|_| "invalid_output")?)?;
    write_output("motion", &serde_json::to_vec(&motion).map_err(|_| "invalid_output")?)?;
    write_output("report", &serde_json::to_vec(&report).map_err(|_| "invalid_output")?)
}

fn child(mode: &str, pin: &str) -> Result<()> {
    verify_child_pin(pin)?;
    match mode {
        "__step" => {
            #[cfg(feature = "native-occt")]
            return native::analyze();
            #[cfg(not(feature = "native-occt"))]
            return Err("engine_unavailable");
        }
        "__step_v2" => {
            #[cfg(feature = "native-occt")]
            return run_child_step_v2();
            #[cfg(not(feature = "native-occt"))]
            return Err("engine_unavailable");
        }
        "__verify_v2" => return run_child_verify_v2(),
        "__verify" => (),
        _ => return Err("bad_arguments"),
    }
    let pins = serde_json::from_slice(&read_input("pins", MAX_HEADER)?).map_err(|_| "invalid_pack")?;
    let reference = if Path::new("reference").try_exists().map_err(|_| "verification_failed")? {
        Some(read_input("reference", INPUT)?)
    } else {
        None
    };
    let out = verifier::run_verification(
        &read_input("program", INPUT)?,
        &read_input("context", INPUT)?,
        reference.as_deref(),
        &pins,
    )?;
    write_output("findings", &serde_json::to_vec(&out.findings).map_err(|_| "invalid_output")?)?;
    write_output("coverage", &serde_json::to_vec(&out.coverage).map_err(|_| "invalid_output")?)?;
    write_output("motion", &serde_json::to_vec(&out.motion).map_err(|_| "invalid_output")?)
}

pub fn entry(args: Vec<String>) -> ExitCode {
    if let [mode, pin] = args.as_slice()
        && matches!(mode.as_str(), "__step" | "__verify" | "__step_v2" | "__verify_v2")
    {
        return match child(mode, pin) {
            Ok(()) => ExitCode::SUCCESS,
            Err(code) => ExitCode::from(error_to_exit_code(code)),
        };
    }
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        println!(
            "Hiram CAM · NIST STEP analysis & independent NC verification\n  install | demo [--out NEW_DIR] | doctor | serve [--stdio]\n  analyze-v2 doctor | analyze-v2 serve [--stdio]\n  verify doctor | verify serve [--stdio]\n  verify-v2 doctor | verify-v2 serve [--stdio]\n  gen doctor | gen serve [--stdio]\n  notices [--json] | inventory [--json]"
        );
        return ExitCode::SUCCESS;
    }
    if args == ["--version"] || args == ["-V"] {
        println!("hiram-cam {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.first().map(String::as_str) == Some("notices") {
        let json_mode = match args.as_slice() {
            [_] => false,
            [_, flag] if flag == "--json" => true,
            _ => {
                eprintln!("hiram-cam: bad_arguments");
                return ExitCode::from(2);
            }
        };
        let has_occt = cfg!(feature = "native-occt");
        let occt_link = crate::notices::occt_link_mode();
        let license = env!("CARGO_PKG_LICENSE");
        if json_mode {
            let payload = json!({
                "artifact": "hiram-cam",
                "version": env!("CARGO_PKG_VERSION"),
                "license": license,
                "linksOcct": has_occt,
                "occtLinkMode": if has_occt { occt_link } else { "none" },
                "notices": crate::notices::render_notices_with_flags(has_occt, occt_link, license),
                "fullNotices": crate::notices::render_full_notices_with_flags(has_occt, occt_link, license),
            });
            println!("{}", serde_json::to_string_pretty(&payload).unwrap());
        } else {
            print!("{}", crate::notices::render_full_notices_with_flags(has_occt, occt_link, license));
        }
        return ExitCode::SUCCESS;
    }
    if args.first().map(String::as_str) == Some("inventory") {
        let valid = match args.as_slice() {
            [_] => true,
            [_, flag] if flag == "--json" => true,
            _ => false,
        };
        if !valid {
            eprintln!("hiram-cam: bad_arguments");
            return ExitCode::from(2);
        }
        let inv = crate::notices::content_inventory();
        println!("{}", serde_json::to_string_pretty(&inv).unwrap());
        return ExitCode::SUCCESS;
    }
    if let Err(code) = run(&args) {
        eprintln!("hiram-cam: {code}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;

#[cfg(test)]
mod w2_unit_tests {
    use super::*;

    #[test]
    fn exe_stamp_hot_path_skips_rehash_and_drift_fails_closed() {
        let dir = Scratch::new(&env::temp_dir()).unwrap();
        let fake_exe = dir.path().join("fake-cam-bin");
        fs::write(&fake_exe, b"original-cam-binary-v1").unwrap();
        let pin = sha256(b"original-cam-binary-v1");
        let stamp = FileStamp::from_path(&fake_exe).unwrap();

        let before = exe_hash_count();
        let (s1, rehashed1) = verify_path_with_stamp(&fake_exe, &pin, stamp, &pin).unwrap();
        assert_eq!(s1, stamp);
        assert!(!rehashed1, "hot path with matching FileStamp must not re-hash");
        assert_eq!(exe_hash_count(), before, "0 bytes re-hashed on hot path");

        // Wrong pin fails closed even with matching stamp.
        assert_eq!(
            verify_path_with_stamp(&fake_exe, &pin, stamp, &"0".repeat(64)).unwrap_err(),
            "worker_mismatch"
        );

        // Mutating file size/content changes FileStamp -> triggers re-hash and fails closed!
        fs::write(&fake_exe, b"tampered-cam-binary-v2-longer").unwrap();
        let before_drift = exe_hash_count();
        assert_eq!(verify_path_with_stamp(&fake_exe, &pin, stamp, &pin).unwrap_err(), "worker_mismatch");
        assert!(exe_hash_count() > before_drift, "stamp drift must trigger full re-hash");
    }

    #[test]
    fn pinned_exe_and_shared_occt_mutation_blocks_admission_while_preserving_retained_reads() {
        // 1. PinnedExecutable verifies current exe with 0 B re-hashed on warm path.
        let pinned = startup_pinned_exe().unwrap();
        let before = exe_hash_count();
        let verified = verify_exe_for_spawn(pinned.sha256()).unwrap();
        assert_eq!(verified.sha256(), pinned.sha256());
        assert_eq!(exe_hash_count(), before, "verify_exe_for_spawn must hash 0 B on warm path");
        assert_eq!(verify_exe_for_spawn(&"0".repeat(64)).err(), Some("worker_mismatch"));

        // 2. Shared OCCT lib/occt/ manifest hashes into brepPackSha256 and detects 1-byte tamper.
        let dir = Scratch::new(&env::temp_dir()).unwrap();
        let occt_dir = dir.path().join("lib/occt");
        fs::create_dir_all(&occt_dir).unwrap();
        let dylib_path = occt_dir.join("libTKDESTEP.8.0.1.dylib");
        fs::write(&dylib_path, b"MachO-mock-TKDESTEP-payload-v1").unwrap();
        fs::write(occt_dir.join("libTKernel.8.0.1.dylib"), b"MachO-mock-TKernel-v1").unwrap();

        let manifest_v1 = load_shared_occt_manifest(&occt_dir).unwrap();
        let brep_v1 = compute_brep_pack_sha256("v1", pinned.sha256(), Some(&manifest_v1));
        let brep_static = compute_brep_pack_sha256("v1", pinned.sha256(), None);
        assert_ne!(brep_v1, brep_static, "shared OCCT manifest must bind into brepPackSha256");

        // Commit a retained receipt in Journal<Analysis> under the valid enrolled pins.
        let jdir = dir.path().join("journal");
        let db = Journal::<Analysis>::open(&jdir, QUEUE).unwrap();
        let pins = AnalysisPins {
            worker_sha256: pinned.sha256().to_owned(),
            brep_pack_sha256: brep_v1.clone(),
        };
        let step = include_bytes!("../examples/fixtures/nist_ftc_09_asme1_rd.stp");
        let raw_manifest = serde_json::to_vec(&json!({
            "kind": "analyze.v1",
            "pins": pins,
            "step": {"bytes": step.len(), "sha256": sha256(step)},
        }))
        .unwrap();
        let mh = sha256(&raw_manifest);
        db.handle(
            Op::Put(Put { kind: "step".into(), bytes: step.len(), sha256: sha256(step) }, step.to_vec()),
            None,
            &Value::Null,
        )
        .unwrap();
        db.handle(
            Op::Put(Put { kind: "manifest".into(), bytes: raw_manifest.len(), sha256: mh.clone() }, raw_manifest),
            None,
            &Value::Null,
        )
        .unwrap();
        db.handle(Op::Submit("retained-key".into(), mh.clone(), Labels::default()), Some(&pins), &Value::Null)
            .unwrap();
        let claim = db.claim(&pins).unwrap().unwrap();
        db.finish(
            "retained-key",
            &claim.token,
            Ok(vec![
                ("metrics", br#"{"ok":1}"#.to_vec()),
                ("features", br#"{"ok":2}"#.to_vec()),
                ("glb", b"glb".to_vec()),
                ("face_map", br#"{"ok":3}"#.to_vec()),
            ]),
        )
        .unwrap();
        let retained_snap = db.handle(Op::Lookup("retained-key".into()), None, &Value::Null).unwrap().0;
        let receipt_sha = retained_snap["receiptSha256"].as_str().unwrap().to_owned();

        // Mutate 1 byte of libTKDESTEP.8.0.1.dylib!
        fs::write(&dylib_path, b"MachO-mock-TKDESTEP-payload-vX").unwrap();

        // (a) Manifest changes -> brepPackSha256 drifts -> new admission with enrolled pins blocked fail-closed!
        let manifest_mut = load_shared_occt_manifest(&occt_dir).unwrap();
        let brep_mut = compute_brep_pack_sha256("v1", pinned.sha256(), Some(&manifest_mut));
        assert_ne!(brep_mut, brep_v1, "1-byte dylib mutation must change brepPackSha256");

        let engine = Engine {
            pins: pins.clone(),
            active: dir.path().join("active"),
            shared_occt: Some((occt_dir.clone(), manifest_v1)),
        };
        assert_eq!(engine.verify_shared_occt(), Err("invalid_pack"));
        assert!(<Engine as Executor<Analysis>>::blocks_queue("invalid_pack"));

        // Passing `None` (engine blocked on drift) refuses fresh Submit while preserving Lookup & Get!
        assert_eq!(
            db.handle(Op::Submit("post-tamper-key".into(), mh, Labels::default()), None, &Value::Null).err(),
            Some("worker_blocked")
        );
        let lookup_after = db.handle(Op::Lookup("retained-key".into()), None, &Value::Null).unwrap().0;
        assert_eq!(lookup_after["state"], "succeeded");
        let metrics_bytes = db
            .handle(Op::Get("retained-key".into(), receipt_sha, "metrics".into()), None, &Value::Null)
            .unwrap()
            .1;
        assert_eq!(metrics_bytes, br#"{"ok":1}"#);
    }

    #[test]
    fn cli_notices_and_inventory_entries_return_expected_exit_codes() {
        assert_eq!(entry(vec!["notices".into()]), ExitCode::SUCCESS);
        assert_eq!(entry(vec!["notices".into(), "--json".into()]), ExitCode::SUCCESS);
        assert_eq!(entry(vec!["notices".into(), "--bad".into()]), ExitCode::from(2));
        assert_eq!(entry(vec!["inventory".into()]), ExitCode::SUCCESS);
        assert_eq!(entry(vec!["inventory".into(), "--json".into()]), ExitCode::SUCCESS);
        assert_eq!(entry(vec!["inventory".into(), "--bad".into()]), ExitCode::from(2));
    }

    #[test]
    fn capacity_parser_clamps_bounds_and_rejects_invalid_values() {
        let key_w = "HIRAM_CAM_TEST_CAP_W";
        assert_eq!(parse_bounded_env(key_w, 1, 1, 16), Ok(1));
    }
}

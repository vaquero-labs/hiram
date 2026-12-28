pub use hiram_runtime::platform::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

#[cfg(target_os = "macos")]
use std::process::Command;

/// Files smaller than 1 MiB are always hashed directly so fast unit tests
/// editing small files within a single filesystem timestamp tick never see stale digests.
const DIGEST_CACHE_MIN_BYTES: u64 = 1 << 20;
const MAX_TRUST_CACHE_BYTES: u64 = 16_384;
const MAX_BUNDLE_ENTRIES: usize = 8_192;
const MAX_BUNDLE_DEPTH: usize = 32;
const SMALL_CODE_HASH_LIMIT: u64 = 65_536;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct FileStamp {
    path: PathBuf,
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    mode: u32,
}

impl FileStamp {
    fn of(path: &Path) -> crate::Result<Self> {
        let canonical = path.canonicalize().map_err(|_| "pack_missing")?;
        let meta = fs::metadata(&canonical).map_err(|_| "pack_missing")?;
        if !meta.is_file() {
            return Err("invalid_pack");
        }
        Ok(Self {
            path: canonical,
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime_sec: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            mode: meta.mode(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct TrustKey {
    launcher: FileStamp,
    launcher_sha256: String,
    info_plist_stamp: Option<FileStamp>,
    info_plist_sha256: Option<String>,
    code_resources_stamp: Option<FileStamp>,
    code_resources_sha256: Option<String>,
    /// Deterministic SHA-256 over every directory, symlink, and regular file stamp
    /// (plus small subordinate code/library bytes) in the enclosing `.app` bundle.
    bundle_tree_sha256: Option<String>,
}

static DIGEST_CACHE: OnceLock<Mutex<HashMap<FileStamp, String>>> = OnceLock::new();
static TRUST_CACHE: OnceLock<Mutex<HashMap<TrustKey, ()>>> = OnceLock::new();
static CODESIGN_SPAWNS: AtomicUsize = AtomicUsize::new(0);
static DIGEST_COMPUTES: AtomicUsize = AtomicUsize::new(0);
static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

pub fn codesign_spawn_count() -> usize {
    CODESIGN_SPAWNS.load(Ordering::Relaxed)
}

pub fn digest_compute_count() -> usize {
    DIGEST_COMPUTES.load(Ordering::Relaxed)
}

pub fn clear_trust_caches() {
    if let Some(cache) = DIGEST_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.clear();
        }
    }
    if let Some(cache) = TRUST_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.clear();
        }
    }
}

/// Stat-bounded digest cache for large immutable installation files (`>= 1 MiB`),
/// preventing per-job re-hashing of the embedded binary / slicer pack while
/// immediately re-hashing whenever path, inode, size, mtime, ctime, or mode changes.
pub fn installed_digest_cached(path: &Path) -> crate::Result<String> {
    let stamp = FileStamp::of(path)?;
    if stamp.size < DIGEST_CACHE_MIN_BYTES {
        DIGEST_COMPUTES.fetch_add(1, Ordering::Relaxed);
        return installed_digest(&stamp.path);
    }
    let cache = DIGEST_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(digest) = guard.get(&stamp) {
            return Ok(digest.clone());
        }
    }
    DIGEST_COMPUTES.fetch_add(1, Ordering::Relaxed);
    let digest = installed_digest(&stamp.path)?;
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 64 {
            guard.clear();
        }
        guard.insert(stamp, digest.clone());
    }
    Ok(digest)
}

fn is_subordinate_code(rel: &Path, mode: u32) -> bool {
    if mode & 0o111 != 0 {
        return true;
    }
    if rel
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| matches!(e, "dylib" | "so"))
    {
        return true;
    }
    rel.starts_with("Contents/MacOS")
        || rel.starts_with("Contents/Frameworks")
        || rel.starts_with("Contents/PlugIns")
        || rel.starts_with("Contents/Helpers")
}

/// Compute a deterministic SHA-256 fingerprint covering every directory, symlink, and
/// regular file under an enclosing `.app` bundle (without following symlinks).
/// Returns `Ok(None)` when the bundle exceeds the entry/depth budget or contains
/// unexpected special files so callers fail closed to full uncached `check_launcher`.
fn bundle_tree_fingerprint(app: &Path) -> crate::Result<Option<String>> {
    use std::fmt::Write as _;

    fn walk(
        root: &Path,
        rel: &Path,
        depth: usize,
        count: &mut usize,
        out: &mut String,
    ) -> crate::Result<bool> {
        if depth > MAX_BUNDLE_DEPTH {
            return Ok(false);
        }
        let dir = if rel.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(rel)
        };
        let meta = fs::symlink_metadata(&dir).map_err(|_| "engine_untrusted")?;
        if !meta.is_dir() {
            return Err("engine_untrusted");
        }
        *count += 1;
        if *count > MAX_BUNDLE_ENTRIES {
            return Ok(false);
        }
        let _ = writeln!(
            out,
            "D|{}|{}|{}|{}|{}|{}|{}|{}",
            rel.to_string_lossy(),
            meta.dev(),
            meta.ino(),
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
            meta.mode(),
        );
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .map_err(|_| "engine_untrusted")?
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|_| "engine_untrusted")?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let child_rel = rel.join(entry.file_name());
            let child_path = entry.path();
            let cmeta = fs::symlink_metadata(&child_path).map_err(|_| "engine_untrusted")?;
            let ftype = cmeta.file_type();
            if ftype.is_dir() {
                if !walk(root, &child_rel, depth + 1, count, out)? {
                    return Ok(false);
                }
            } else if ftype.is_symlink() {
                *count += 1;
                if *count > MAX_BUNDLE_ENTRIES {
                    return Ok(false);
                }
                let target = fs::read_link(&child_path).map_err(|_| "engine_untrusted")?;
                let _ = writeln!(
                    out,
                    "L|{}|{}|{}|{}|{}|{}",
                    child_rel.to_string_lossy(),
                    target.to_string_lossy(),
                    cmeta.dev(),
                    cmeta.ino(),
                    cmeta.ctime(),
                    cmeta.ctime_nsec(),
                );
            } else if ftype.is_file() {
                *count += 1;
                if *count > MAX_BUNDLE_ENTRIES {
                    return Ok(false);
                }
                let small_digest = if cmeta.len() <= SMALL_CODE_HASH_LIMIT
                    && is_subordinate_code(&child_rel, cmeta.mode())
                {
                    let bytes = fs::read(&child_path).map_err(|_| "engine_untrusted")?;
                    crate::sha256(&bytes)
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "F|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                    child_rel.to_string_lossy(),
                    cmeta.dev(),
                    cmeta.ino(),
                    cmeta.size(),
                    cmeta.mtime(),
                    cmeta.mtime_nsec(),
                    cmeta.ctime(),
                    cmeta.ctime_nsec(),
                    cmeta.mode(),
                    small_digest,
                );
            } else {
                // Unexpected special file (FIFO/socket/device): refuse to cache.
                return Ok(false);
            }
        }
        Ok(true)
    }

    let mut manifest = String::with_capacity(4096);
    let mut count = 0usize;
    if !walk(app, Path::new(""), 0, &mut count, &mut manifest)? {
        return Ok(None);
    }
    Ok(Some(crate::sha256(manifest.as_bytes())))
}

/// Build the trust-cache key for `path`. Returns `Ok(None)` when a `.app` bundle
/// cannot be fingerprinted within bounded limits (caller must run uncached verification).
fn trust_key(path: &Path, launcher_sha256: &str) -> crate::Result<Option<TrustKey>> {
    let launcher = FileStamp::of(path)?;
    if launcher.mode & 0o111 == 0 {
        return Err("engine_unavailable");
    }
    let bundle = launcher
        .path
        .ancestors()
        .find(|p| p.extension().is_some_and(|ext| ext == "app"));
    let (
        info_plist_stamp,
        info_plist_sha256,
        code_resources_stamp,
        code_resources_sha256,
        bundle_tree_sha256,
    ) = if let Some(app) = bundle {
        let info = app.join("Contents/Info.plist");
        let res = app.join("Contents/_CodeSignature/CodeResources");
        let info_stamp = FileStamp::of(&info).map_err(|_| "engine_untrusted")?;
        let info_hash =
            installed_digest_cached(&info_stamp.path).map_err(|_| "engine_untrusted")?;
        let res_stamp = FileStamp::of(&res).map_err(|_| "engine_untrusted")?;
        let res_hash = installed_digest_cached(&res_stamp.path).map_err(|_| "engine_untrusted")?;
        let Some(tree_hash) = bundle_tree_fingerprint(app)? else {
            return Ok(None);
        };
        (
            Some(info_stamp),
            Some(info_hash),
            Some(res_stamp),
            Some(res_hash),
            Some(tree_hash),
        )
    } else {
        (None, None, None, None, None)
    };
    Ok(Some(TrustKey {
        launcher,
        launcher_sha256: launcher_sha256.to_owned(),
        info_plist_stamp,
        info_plist_sha256,
        code_resources_stamp,
        code_resources_sha256,
        bundle_tree_sha256,
    }))
}

/// Optional persistent trust record outside `home` (`$HIRAM_HOME/.orca-trust-cache.json`)
/// so `home` (`$HIRAM_HOME/orca`) stays 100% unmodified for migration inventory & pack checks.
fn persistent_cache_path(home: &Path) -> Option<PathBuf> {
    if home.file_name().and_then(|n| n.to_str()) != Some("orca") {
        return None;
    }
    let root = home.parent()?;
    let meta = fs::symlink_metadata(root).ok()?;
    if !meta.is_dir() || meta.uid() != uid() || (meta.mode() & 0o077) != 0 {
        return None;
    }
    Some(root.join(".orca-trust-cache.json"))
}

#[derive(Serialize, Deserialize)]
struct TrustRecord {
    uid: u32,
    key: TrustKey,
}

fn read_persistent_trust(home: &Path, expected: &TrustKey) -> bool {
    let Some(path) = persistent_cache_path(home) else { return false };
    let Ok(file) = fs::File::options().read(true).custom_flags(libc::O_NOFOLLOW).open(&path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else { return false };
    if !meta.is_file()
        || meta.uid() != uid()
        || (meta.mode() & 0o077) != 0
        || meta.len() > MAX_TRUST_CACHE_BYTES
    {
        return false;
    }
    // Read directly from the validated O_NOFOLLOW file descriptor (no path re-open TOCTOU).
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_TRUST_CACHE_BYTES as usize));
    if file.take(MAX_TRUST_CACHE_BYTES + 1).read_to_end(&mut bytes).is_err() {
        return false;
    }
    if bytes.len() as u64 > MAX_TRUST_CACHE_BYTES {
        return false;
    }
    let Ok(record) = serde_json::from_slice::<TrustRecord>(&bytes) else { return false };
    record.uid == uid() && &record.key == expected
}

fn write_persistent_trust(home: &Path, key: &TrustKey) {
    let Some(path) = persistent_cache_path(home) else { return };
    let record = TrustRecord { uid: uid(), key: key.clone() };
    let Ok(bytes) = serde_json::to_vec(&record) else { return };
    if bytes.len() as u64 > MAX_TRUST_CACHE_BYTES {
        return;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    let Ok(mut f) = fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
    else {
        return;
    };
    if f.write_all(&bytes).and_then(|_| f.sync_all()).is_ok() {
        let _ = fs::rename(&tmp, &path);
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

/// Strict uncached trust check for installation and cache misses.
/// Checks executability without starting the slicer or opening a GUI, and runs
/// `/usr/bin/codesign --verify --strict [--deep]` on macOS.
pub fn check_launcher(path: &Path) -> crate::Result<()> {
    let meta = path.metadata().map_err(|_| "pack_missing")?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err("engine_unavailable");
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::Stdio;
        CODESIGN_SPAWNS.fetch_add(1, Ordering::Relaxed);
        let bundle = path.ancestors().find(|p| p.extension().is_some_and(|ext| ext == "app"));
        let mut verify = Command::new("/usr/bin/codesign");
        verify.args(["--verify", "--strict"]);
        if bundle.is_some() {
            verify.arg("--deep");
        }
        let status = verify
            .arg(bundle.unwrap_or(path))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !status.is_ok_and(|s| s.success()) {
            return Err("engine_untrusted");
        }
    }
    Ok(())
}

/// Startup / one-shot launcher trust verification that avoids redundantly
/// re-spawning `/usr/bin/codesign --verify --strict --deep` when the exact
/// launcher digest, inode/mtime/ctime, CodeResources, and complete `.app`
/// bundle tree fingerprint match a prior verified launch. Always falls back
/// to strict `check_launcher` on any drift, budget overflow, cache miss, or
/// `HIRAM_ORCA_FORCE_CODESIGN=1`.
pub fn check_launcher_cached(home: &Path, path: &Path, launcher_sha256: &str) -> crate::Result<()> {
    let Some(key) = trust_key(path, launcher_sha256)? else {
        return check_launcher(path);
    };
    let force = std::env::var_os("HIRAM_ORCA_FORCE_CODESIGN").is_some();
    let cache = TRUST_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if !force {
        if let Ok(guard) = cache.lock() {
            if guard.contains_key(&key) {
                return Ok(());
            }
        }
        if read_persistent_trust(home, &key) {
            if let Ok(mut guard) = cache.lock() {
                guard.insert(key, ());
            }
            return Ok(());
        }
    }
    check_launcher(&key.launcher.path)?;
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 16 {
            guard.clear();
        }
        guard.insert(key.clone(), ());
    }
    write_persistent_trust(home, &key);
    Ok(())
}

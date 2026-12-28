pub use hiram_runtime::platform::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

#[cfg(target_os = "macos")]
use std::process::Command;

/// Files smaller than 1 MiB are always hashed directly so fast unit tests
/// editing small files within a single filesystem timestamp tick never see stale digests.
const DIGEST_CACHE_MIN_BYTES: u64 = 1 << 20;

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
}

static DIGEST_CACHE: OnceLock<Mutex<HashMap<FileStamp, String>>> = OnceLock::new();
static TRUST_CACHE: OnceLock<Mutex<HashMap<TrustKey, ()>>> = OnceLock::new();
static CODESIGN_SPAWNS: AtomicUsize = AtomicUsize::new(0);
static DIGEST_COMPUTES: AtomicUsize = AtomicUsize::new(0);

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

fn trust_key(path: &Path, launcher_sha256: &str) -> crate::Result<TrustKey> {
    let launcher = FileStamp::of(path)?;
    if launcher.mode & 0o111 == 0 {
        return Err("engine_unavailable");
    }
    let bundle = launcher
        .path
        .ancestors()
        .find(|p| p.extension().is_some_and(|ext| ext == "app"));
    let (info_plist_stamp, info_plist_sha256, code_resources_stamp, code_resources_sha256) =
        if let Some(app) = bundle {
            let info = app.join("Contents/Info.plist");
            let res = app.join("Contents/_CodeSignature/CodeResources");
            let info_stamp = FileStamp::of(&info).map_err(|_| "engine_untrusted")?;
            let info_hash = installed_digest_cached(&info_stamp.path).map_err(|_| "engine_untrusted")?;
            let res_stamp = FileStamp::of(&res).map_err(|_| "engine_untrusted")?;
            let res_hash = installed_digest_cached(&res_stamp.path).map_err(|_| "engine_untrusted")?;
            (Some(info_stamp), Some(info_hash), Some(res_stamp), Some(res_hash))
        } else {
            (None, None, None, None)
        };
    Ok(TrustKey {
        launcher,
        launcher_sha256: launcher_sha256.to_owned(),
        info_plist_stamp,
        info_plist_sha256,
        code_resources_stamp,
        code_resources_sha256,
    })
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
    if !meta.is_file() || meta.uid() != uid() || (meta.mode() & 0o077) != 0 || meta.len() > 16_384 {
        return false;
    }
    let Ok(bytes) = fs::read(&path) else { return false };
    let Ok(record) = serde_json::from_slice::<TrustRecord>(&bytes) else { return false };
    record.uid == uid() && &record.key == expected
}

fn write_persistent_trust(home: &Path, key: &TrustKey) {
    let Some(path) = persistent_cache_path(home) else { return };
    let record = TrustRecord { uid: uid(), key: key.clone() };
    let Ok(bytes) = serde_json::to_vec(&record) else { return };
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let Ok(mut f) = fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
    else {
        return;
    };
    use std::io::Write;
    if f.write_all(&bytes).is_ok() {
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
/// launcher digest, inode/mtime/ctime, and bundle CodeResources match a prior
/// verified launch. Always falls back to strict `check_launcher` on any drift,
/// cache miss, or `HIRAM_ORCA_FORCE_CODESIGN=1`.
pub fn check_launcher_cached(home: &Path, path: &Path, launcher_sha256: &str) -> crate::Result<()> {
    let key = trust_key(path, launcher_sha256)?;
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

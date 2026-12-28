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
pub const MAX_BUNDLE_ENTRIES: usize = 65_536;
const MAX_BUNDLE_DEPTH: usize = 32;
const SMALL_CODE_HASH_LIMIT: u64 = 65_536;

/// Diagnostics returned by launcher trust verification and exposed in `doctor`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustDiagnostics {
    pub trust_cache_hit: bool,
    pub bundle_entries: usize,
    pub code_entries: usize,
    pub resource_entries: usize,
    pub bytes_hashed: u64,
}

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
    /// Deterministic SHA-256 over the code tree (`Contents/{MacOS,Frameworks,PlugIns,Helpers,Info.plist,_CodeSignature/CodeResources}`),
    /// hashing subordinate small code bytes and all stat stamps.
    code_tree_sha256: Option<String>,
    /// Deterministic stat-stamp SHA-256 over resource/data entries outside the code tree.
    resources_tree_sha256: Option<String>,
}

static DIGEST_CACHE: OnceLock<Mutex<HashMap<FileStamp, String>>> = OnceLock::new();
static TRUST_CACHE: OnceLock<Mutex<HashMap<TrustKey, ()>>> = OnceLock::new();
static LAST_TRUST_DIAG: OnceLock<Mutex<Option<TrustDiagnostics>>> = OnceLock::new();
static CODESIGN_SPAWNS: AtomicUsize = AtomicUsize::new(0);
static DIGEST_COMPUTES: AtomicUsize = AtomicUsize::new(0);
static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

pub fn last_trust_diagnostics() -> Option<TrustDiagnostics> {
    LAST_TRUST_DIAG
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| g.clone())
}

fn record_trust_diagnostics(diag: TrustDiagnostics) {
    let slot = LAST_TRUST_DIAG.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(diag);
    }
}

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
    if let Some(slot) = LAST_TRUST_DIAG.get() {
        if let Ok(mut guard) = slot.lock() {
            *guard = None;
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

fn is_code_tree_path(rel: &Path) -> bool {
    rel.starts_with("Contents/MacOS")
        || rel.starts_with("Contents/Frameworks")
        || rel.starts_with("Contents/PlugIns")
        || rel.starts_with("Contents/Helpers")
        || rel == Path::new("Contents/Info.plist")
        || rel == Path::new("Contents/_CodeSignature/CodeResources")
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
    is_code_tree_path(rel)
}

struct BundleFingerprint {
    code_tree_sha256: String,
    resources_tree_sha256: String,
    bundle_entries: usize,
    code_entries: usize,
    resource_entries: usize,
    bytes_hashed: u64,
}

/// Split-tree `.app` bundle fingerprint:
/// - Walks code paths (`Contents/{MacOS,Frameworks,PlugIns,Helpers,Info.plist,_CodeSignature/CodeResources}`)
///   into `code_tree_sha256` (stat stamps + small subordinate code byte hashes).
/// - Walks remaining resource/data paths (`Contents/Resources`, etc.) into
///   `resources_tree_sha256` (stat stamps only — zero bulk resource reads).
/// Returns `Ok(None)` if the bundle exceeds `MAX_BUNDLE_ENTRIES` (`65_536`) or
/// `MAX_BUNDLE_DEPTH` or contains special files, failing closed to uncached `check_launcher`.
fn bundle_tree_fingerprint(app: &Path) -> crate::Result<Option<BundleFingerprint>> {
    use std::fmt::Write as _;

    struct WalkState {
        code_manifest: String,
        res_manifest: String,
        bundle_entries: usize,
        code_entries: usize,
        resource_entries: usize,
        bytes_hashed: u64,
    }

    fn walk(
        root: &Path,
        rel: &Path,
        depth: usize,
        st: &mut WalkState,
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
        st.bundle_entries += 1;
        if st.bundle_entries > MAX_BUNDLE_ENTRIES {
            return Ok(false);
        }
        let in_code = is_code_tree_path(rel);
        let target_buf = if in_code {
            st.code_entries += 1;
            &mut st.code_manifest
        } else {
            st.resource_entries += 1;
            &mut st.res_manifest
        };
        let _ = writeln!(
            target_buf,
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
                if !walk(root, &child_rel, depth + 1, st)? {
                    return Ok(false);
                }
            } else if ftype.is_symlink() {
                st.bundle_entries += 1;
                if st.bundle_entries > MAX_BUNDLE_ENTRIES {
                    return Ok(false);
                }
                let target = fs::read_link(&child_path).map_err(|_| "engine_untrusted")?;
                let child_buf = if is_code_tree_path(&child_rel) {
                    st.code_entries += 1;
                    &mut st.code_manifest
                } else {
                    st.resource_entries += 1;
                    &mut st.res_manifest
                };
                let _ = writeln!(
                    child_buf,
                    "L|{}|{}|{}|{}|{}|{}",
                    child_rel.to_string_lossy(),
                    target.to_string_lossy(),
                    cmeta.dev(),
                    cmeta.ino(),
                    cmeta.ctime(),
                    cmeta.ctime_nsec(),
                );
            } else if ftype.is_file() {
                st.bundle_entries += 1;
                if st.bundle_entries > MAX_BUNDLE_ENTRIES {
                    return Ok(false);
                }
                let child_in_code = is_code_tree_path(&child_rel);
                let small_digest = if cmeta.len() <= SMALL_CODE_HASH_LIMIT
                    && is_subordinate_code(&child_rel, cmeta.mode())
                {
                    let bytes = fs::read(&child_path).map_err(|_| "engine_untrusted")?;
                    st.bytes_hashed = st.bytes_hashed.saturating_add(bytes.len() as u64);
                    crate::sha256(&bytes)
                } else {
                    String::new()
                };
                let child_buf = if child_in_code {
                    st.code_entries += 1;
                    &mut st.code_manifest
                } else {
                    st.resource_entries += 1;
                    &mut st.res_manifest
                };
                let _ = writeln!(
                    child_buf,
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

    let mut st = WalkState {
        code_manifest: String::with_capacity(4096),
        res_manifest: String::with_capacity(4096),
        bundle_entries: 0,
        code_entries: 0,
        resource_entries: 0,
        bytes_hashed: 0,
    };
    if !walk(app, Path::new(""), 0, &mut st)? {
        return Ok(None);
    }
    st.bytes_hashed = st
        .bytes_hashed
        .saturating_add((st.code_manifest.len() + st.res_manifest.len()) as u64);
    Ok(Some(BundleFingerprint {
        code_tree_sha256: crate::sha256(st.code_manifest.as_bytes()),
        resources_tree_sha256: crate::sha256(st.res_manifest.as_bytes()),
        bundle_entries: st.bundle_entries,
        code_entries: st.code_entries,
        resource_entries: st.resource_entries,
        bytes_hashed: st.bytes_hashed,
    }))
}

/// Build the trust-cache key for `path` along with walk statistics.
/// Returns `Ok(None)` when a `.app` bundle cannot be fingerprinted within bounded limits.
fn trust_key(path: &Path, launcher_sha256: &str) -> crate::Result<Option<(TrustKey, TrustDiagnostics)>> {
    let launcher = FileStamp::of(path)?;
    if launcher.mode & 0o111 == 0 {
        return Err("engine_unavailable");
    }
    let bundle = launcher
        .path
        .ancestors()
        .find(|p| p.extension().is_some_and(|ext| ext == "app"));
    if let Some(app) = bundle {
        let info = app.join("Contents/Info.plist");
        let res = app.join("Contents/_CodeSignature/CodeResources");
        let info_stamp = FileStamp::of(&info).map_err(|_| "engine_untrusted")?;
        let info_hash =
            installed_digest_cached(&info_stamp.path).map_err(|_| "engine_untrusted")?;
        let res_stamp = FileStamp::of(&res).map_err(|_| "engine_untrusted")?;
        let res_hash = installed_digest_cached(&res_stamp.path).map_err(|_| "engine_untrusted")?;
        let Some(fp) = bundle_tree_fingerprint(app)? else {
            return Ok(None);
        };
        let extra_hashed = if info_stamp.size < DIGEST_CACHE_MIN_BYTES { info_stamp.size } else { 0 }
            + if res_stamp.size < DIGEST_CACHE_MIN_BYTES { res_stamp.size } else { 0 };
        let diag = TrustDiagnostics {
            trust_cache_hit: false,
            bundle_entries: fp.bundle_entries,
            code_entries: fp.code_entries,
            resource_entries: fp.resource_entries,
            bytes_hashed: fp.bytes_hashed.saturating_add(extra_hashed),
        };
        let key = TrustKey {
            launcher,
            launcher_sha256: launcher_sha256.to_owned(),
            info_plist_stamp: Some(info_stamp),
            info_plist_sha256: Some(info_hash),
            code_resources_stamp: Some(res_stamp),
            code_resources_sha256: Some(res_hash),
            code_tree_sha256: Some(fp.code_tree_sha256),
            resources_tree_sha256: Some(fp.resources_tree_sha256),
        };
        Ok(Some((key, diag)))
    } else {
        let diag = TrustDiagnostics {
            trust_cache_hit: false,
            bundle_entries: 1,
            code_entries: 1,
            resource_entries: 0,
            bytes_hashed: 0,
        };
        let key = TrustKey {
            launcher,
            launcher_sha256: launcher_sha256.to_owned(),
            info_plist_stamp: None,
            info_plist_sha256: None,
            code_resources_stamp: None,
            code_resources_sha256: None,
            code_tree_sha256: None,
            resources_tree_sha256: None,
        };
        Ok(Some((key, diag)))
    }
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
    let _ = check_launcher_cached_with_stats(home, path, launcher_sha256)?;
    Ok(())
}

/// Same as `check_launcher_cached`, returning `TrustDiagnostics` (`trustCacheHit`,
/// `bundleEntries`, `codeEntries`, `resourceEntries`, `bytesHashed`) for `doctor` and tests.
pub fn check_launcher_cached_with_stats(
    home: &Path,
    path: &Path,
    launcher_sha256: &str,
) -> crate::Result<TrustDiagnostics> {
    let Some((key, mut diag)) = trust_key(path, launcher_sha256)? else {
        check_launcher(path)?;
        let uncached = TrustDiagnostics {
            trust_cache_hit: false,
            bundle_entries: MAX_BUNDLE_ENTRIES.saturating_add(1),
            code_entries: 0,
            resource_entries: 0,
            bytes_hashed: 0,
        };
        record_trust_diagnostics(uncached.clone());
        return Ok(uncached);
    };
    let force = std::env::var_os("HIRAM_ORCA_FORCE_CODESIGN").is_some();
    let cache = TRUST_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if !force {
        if let Ok(guard) = cache.lock() {
            if guard.contains_key(&key) {
                diag.trust_cache_hit = true;
                record_trust_diagnostics(diag.clone());
                return Ok(diag);
            }
        }
        if read_persistent_trust(home, &key) {
            if let Ok(mut guard) = cache.lock() {
                guard.insert(key, ());
            }
            diag.trust_cache_hit = true;
            record_trust_diagnostics(diag.clone());
            return Ok(diag);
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
    diag.trust_cache_hit = false;
    record_trust_diagnostics(diag.clone());
    Ok(diag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_8200_file_app_bundle_hits_trust_cache_with_split_code_and_resource_walk() {
        let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
        let root = scratch.path().join("hiram-home");
        let home = root.join("orca");
        fs::create_dir_all(&home).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

        let app = scratch.path().join("LargeSlicer.app");
        let macos_dir = app.join("Contents/MacOS");
        let fw_dir = app.join("Contents/Frameworks");
        let res_dir = app.join("Contents/Resources/profiles");
        fs::create_dir_all(&macos_dir).unwrap();
        fs::create_dir_all(&fw_dir).unwrap();
        fs::create_dir_all(&res_dir).unwrap();
        fs::write(
            app.join("Contents/Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>slicer</string>
<key>CFBundleIdentifier</key><string>com.hiram.large-slicer</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
"#,
        )
        .unwrap();
        let launcher = macos_dir.join("slicer");
        fs::copy(std::env::current_exe().unwrap(), &launcher).unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o755)).unwrap();
        let sub_lib = fw_dir.join("libsub.dylib");
        fs::write(&sub_lib, b"clean-sub-v1").unwrap();

        // Populate 8,200 resource files (exceeding the old 8,192 entry cliff!).
        for bucket in 0..82 {
            let sub = res_dir.join(format!("b{bucket:02}"));
            fs::create_dir_all(&sub).unwrap();
            for item in 0..100 {
                fs::write(sub.join(format!("p{item:03}.json")), b"{}").unwrap();
            }
        }

        #[cfg(target_os = "macos")]
        {
            let status = Command::new("/usr/bin/codesign")
                .args(["--force", "--deep", "--sign", "-"])
                .arg(&app)
                .status()
                .unwrap();
            assert!(status.success(), "ad-hoc codesign of 8,200-file .app failed");
        }
        #[cfg(not(target_os = "macos"))]
        {
            let sig_dir = app.join("Contents/_CodeSignature");
            fs::create_dir_all(&sig_dir).unwrap();
            fs::write(sig_dir.join("CodeResources"), b"<plist/>").unwrap();
        }

        let launcher_hash = installed_digest(&launcher).unwrap();
        clear_trust_caches();

        // 1st launch: cold cache miss populates persistent + in-memory cache.
        let cold = check_launcher_cached_with_stats(&home, &launcher, &launcher_hash).unwrap();
        assert!(!cold.trust_cache_hit);
        assert!(cold.bundle_entries >= 8_200, "got {} entries", cold.bundle_entries);
        assert!(cold.code_entries >= 4, "got {} code entries", cold.code_entries);
        assert!(cold.resource_entries >= 8_200, "got {} resource entries", cold.resource_entries);
        assert!(cold.bytes_hashed > 0);
        let spawns_after_cold = codesign_spawn_count();

        // 2nd launch (in-memory) & 3rd launch (persistent after clear): MUST be trustCacheHit == true!
        let warm_mem = check_launcher_cached_with_stats(&home, &launcher, &launcher_hash).unwrap();
        assert!(warm_mem.trust_cache_hit, "in-memory 8,200-file .app launch must hit trust cache");
        assert_eq!(warm_mem.bundle_entries, cold.bundle_entries);
        assert_eq!(codesign_spawn_count(), spawns_after_cold);

        clear_trust_caches();
        let warm_disk = check_launcher_cached_with_stats(&home, &launcher, &launcher_hash).unwrap();
        assert!(warm_disk.trust_cache_hit, "persistent 8,200-file .app launch must hit trust cache");
        assert_eq!(codesign_spawn_count(), spawns_after_cold);
        assert_eq!(last_trust_diagnostics().as_ref(), Some(&warm_disk));
    }
}

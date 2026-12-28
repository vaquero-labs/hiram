//! Startup-pinned executable file descriptors, Linux `pack-manifest.v2.json`
//! full-tree hashing with distinct `fs-verity` (`FS_IOC_MEASURE_VERITY`) digests,
//! Linux `execveat(AT_EMPTY_PATH)` execution, and macOS `csops(CS_OPS_CDHASH)`.

use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Filesystem metadata stamp captured directly from a pinned open FD (`fstat`)
/// or canonical path (`stat`) for zero-byte-rehash drift detection.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExeFileStamp {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
    pub mode: u32,
}

impl ExeFileStamp {
    pub fn from_metadata(meta: &fs::Metadata) -> crate::Result<Self> {
        if !meta.is_file() {
            return Err("invalid_pack");
        }
        Ok(Self {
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

    pub fn from_file(file: &File) -> crate::Result<Self> {
        let meta = file.metadata().map_err(|_| "pack_missing")?;
        Self::from_metadata(&meta)
    }

    pub fn from_path(path: &Path) -> crate::Result<Self> {
        let meta = fs::metadata(path).map_err(|_| "pack_missing")?;
        Self::from_metadata(&meta)
    }
}

/// Startup-pinned executable held open as an `O_RDONLY | O_CLOEXEC` file descriptor.
/// Eliminates per-job binary re-hashing while binding execution to one immutable inode.
pub struct PinnedExecutable {
    path: PathBuf,
    file: File,
    stamp: ExeFileStamp,
    sha256: String,
    /// Distinct Linux `fs-verity` Merkle root digest (4 KiB block tree, NOT linear SHA-256).
    fs_verity_sha256: Option<String>,
    /// macOS Mach-O CodeDirectory hash (`csops(CS_OPS_CDHASH)`), when queried for self.
    cdhash: Option<String>,
}

impl PinnedExecutable {
    /// Open `path` with `O_RDONLY | O_CLOEXEC | O_NOFOLLOW`, verify it is a regular
    /// executable file, hash its exact bytes once directly from the open FD, and
    /// probe OS-native integrity metadata (`fs-verity` on Linux, `csops` on macOS).
    pub fn open(path: &Path) -> crate::Result<Self> {
        let canonical = path.canonicalize().map_err(|_| "pack_missing")?;
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&canonical)
            .map_err(|_| "pack_missing")?;
        let stamp = ExeFileStamp::from_file(&file)?;
        if stamp.mode & 0o111 == 0 {
            return Err("engine_unavailable");
        }
        let sha256 = hash_file_fd(&file)?;
        let fs_verity_sha256 = measure_fs_verity_fd(file.as_raw_fd())?;
        let is_self = std::env::current_exe()
            .ok()
            .and_then(|p| p.canonicalize().ok())
            .is_some_and(|p| p == canonical);
        let cdhash = if is_self { current_process_cdhash() } else { None };
        Ok(Self {
            path: canonical,
            file,
            stamp,
            sha256,
            fs_verity_sha256,
            cdhash,
        })
    }

    /// Pin the currently running executable (`std::env::current_exe()`).
    pub fn open_current_exe() -> crate::Result<Self> {
        let exe = std::env::current_exe().map_err(|_| "worker_mismatch")?;
        Self::open(&exe)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    pub fn stamp(&self) -> &ExeFileStamp {
        &self.stamp
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Distinct Linux `fs-verity` Merkle digest (never conflated with linear `sha256`).
    pub fn fs_verity_sha256(&self) -> Option<&str> {
        self.fs_verity_sha256.as_deref()
    }

    /// macOS Mach-O `CS_OPS_CDHASH` hex digest when available.
    pub fn cdhash(&self) -> Option<&str> {
        self.cdhash.as_deref()
    }

    /// Verify zero-rehash integrity of both the pinned FD (`fstat`) and the on-disk path.
    /// Fails closed on any inode replacement, size/mtime/ctime/mode mutation, or fs-verity drift.
    pub fn verify_unchanged(&self) -> crate::Result<()> {
        let fd_stamp = ExeFileStamp::from_file(&self.file).map_err(|_| "worker_mismatch")?;
        if fd_stamp != self.stamp {
            return Err("worker_mismatch");
        }
        let path_stamp = ExeFileStamp::from_path(&self.path).map_err(|_| "worker_mismatch")?;
        if path_stamp != self.stamp {
            return Err("worker_mismatch");
        }
        if let Some(expected_verity) = &self.fs_verity_sha256 {
            let current_verity = measure_fs_verity_fd(self.file.as_raw_fd())
                .map_err(|_| "worker_mismatch")?;
            if current_verity.as_deref() != Some(expected_verity.as_str()) {
                return Err("worker_mismatch");
            }
        }
        Ok(())
    }

    /// Clone the pinned FD (`F_DUPFD_CLOEXEC`) for isolated child execution.
    pub fn dup_cloexec(&self) -> crate::Result<OwnedFd> {
        self.file
            .try_clone()
            .map(OwnedFd::from)
            .map_err(|_| "engine_unavailable")
    }
}

/// Stream SHA-256 directly from an open file descriptor (no path re-open TOCTOU).
pub fn hash_file_fd(file: &File) -> crate::Result<String> {
    use std::io::{Seek, SeekFrom};
    let mut dup = file.try_clone().map_err(|_| "invalid_pack")?;
    dup.seek(SeekFrom::Start(0)).map_err(|_| "invalid_pack")?;
    let mut hasher = super::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = dup.read(&mut buf).map_err(|_| "invalid_pack")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

// --- Linux `fs-verity` (`FS_IOC_MEASURE_VERITY`) & `execveat(AT_EMPTY_PATH)` ---

#[cfg(target_os = "linux")]
#[repr(C)]
struct FsVerityDigest {
    digest_algorithm: u16,
    digest_size: u16,
    digest: [u8; 64],
}

/// Query the Linux kernel `fs-verity` SHA-256 Merkle digest on an already-open FD.
/// Returns `Ok(Some(hex))` when fs-verity is enabled, `Ok(None)` when the filesystem
/// or file does not use fs-verity (or on non-Linux hosts), and `Err(...)` on error.
///
/// IMPORTANT: `fs-verity` computes a 4 KiB Merkle tree root, which is cryptographically
/// distinct from linear file SHA-256; callers must store it in `fsVeritySha256` separately.
pub fn measure_fs_verity_fd(fd: RawFd) -> crate::Result<Option<String>> {
    #[cfg(target_os = "linux")]
    {
        // Linux generic ioctl encoding: _IOWR('f', 134, struct fsverity_digest { u16; u16; })
        // sizeof header = 4 bytes -> (3 << 30) | (4 << 16) | (b'f' << 8) | 134 = 0xc0046686
        const FS_IOC_MEASURE_VERITY: libc::c_ulong = 0xc004_6686;
        const FS_VERITY_HASH_ALG_SHA256: u16 = 1;
        let mut req = FsVerityDigest {
            digest_algorithm: 0,
            digest_size: 64,
            digest: [0u8; 64],
        };
        // SAFETY: FS_IOC_MEASURE_VERITY writes at most `digest_size` bytes into `req.digest`.
        let rc = unsafe { libc::ioctl(fd, FS_IOC_MEASURE_VERITY as _, &mut req as *mut FsVerityDigest) };
        if rc == 0 {
            if req.digest_algorithm != FS_VERITY_HASH_ALG_SHA256 || req.digest_size != 32 {
                return Err("invalid_pack");
            }
            return Ok(Some(super::hex(&req.digest[..32])));
        }
        let err = super::last_errno();
        if matches!(
            err,
            libc::ENODATA | libc::EOPNOTSUPP | libc::ENOTTY | libc::EINVAL | libc::ENOENT
        ) {
            return Ok(None);
        }
        Err("invalid_pack")
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
        Ok(None)
    }
}

/// Linux `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` helper for executing a
/// startup-pinned `O_RDONLY | O_CLOEXEC` executable FD without any path lookup.
///
/// # Safety
/// Must be called only in a freshly forked child process with valid NUL-terminated
/// `argv` and `envp` pointer arrays (terminated by a null pointer).
#[cfg(target_os = "linux")]
pub unsafe fn execveat_empty_path(
    fd: RawFd,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
) -> i32 {
    const AT_EMPTY_PATH: libc::c_int = 0x1000;
    static EMPTY: [libc::c_char; 1] = [0];
    // SAFETY: caller guarantees post-fork context and valid NUL-terminated argv/envp.
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            fd,
            EMPTY.as_ptr(),
            argv,
            envp,
            AT_EMPTY_PATH,
        ) as i32
    }
}

// --- macOS `csops(CS_OPS_CDHASH)` & `CS_OPS_STATUS` ---

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn csops(
        pid: libc::pid_t,
        ops: libc::c_uint,
        useraddr: *mut libc::c_void,
        usersize: libc::size_t,
    ) -> libc::c_int;
}

/// Query the macOS Mach-O CodeDirectory hash (`CS_OPS_CDHASH = 5`, 20 bytes)
/// for a given PID. Returns `None` on non-macOS or unsigned/inaccessible processes.
pub fn process_cdhash(pid: i32) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        const CS_OPS_CDHASH: libc::c_uint = 5;
        let mut buf = [0u8; 20];
        // SAFETY: csops writes up to 20 bytes into `buf` when returning 0.
        let rc = unsafe {
            csops(
                pid as libc::pid_t,
                CS_OPS_CDHASH,
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if rc == 0 {
            Some(super::hex(&buf))
        } else {
            None
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        None
    }
}

/// Query the macOS Mach-O CDHash for the current process.
pub fn current_process_cdhash() -> Option<String> {
    process_cdhash(std::process::id() as i32)
}

/// Query the macOS code-signing status flags (`CS_OPS_STATUS = 0`) for the current process.
pub fn current_process_cs_status() -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        const CS_OPS_STATUS: libc::c_uint = 0;
        let mut status: u32 = 0;
        // SAFETY: csops writes 4 bytes into `status` when returning 0.
        let rc = unsafe {
            csops(
                std::process::id() as libc::pid_t,
                CS_OPS_STATUS,
                (&mut status as *mut u32).cast(),
                std::mem::size_of::<u32>(),
            )
        };
        (rc == 0).then_some(status)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

// --- Linux `pack-manifest.v2.json` full-tree manifest ---

pub const PACK_MANIFEST_V2_MAX_ENTRIES: usize = 65_536;
pub const PACK_MANIFEST_V2_MAX_DEPTH: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackEntryKind {
    File,
    Symlink,
    Dir,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackManifestEntry {
    pub path: String,
    pub kind: PackEntryKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<bool>,
    /// Linear SHA-256 of regular file contents (never mixed with fs-verity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Distinct Linux `fs-verity` SHA-256 Merkle root (`FS_IOC_MEASURE_VERITY`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_verity_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackManifestV2 {
    pub schema_version: u32,
    pub tree_sha256: String,
    pub total_entries: usize,
    pub total_bytes: u64,
    pub entries: Vec<PackManifestEntry>,
}

fn validate_rel_path(rel: &Path) -> crate::Result<String> {
    let s = rel.to_str().ok_or("invalid_pack")?;
    if s.is_empty()
        || s.starts_with('/')
        || s.contains('\\')
        || s.split('/').any(|seg| matches!(seg, "" | "." | ".."))
    {
        return Err("invalid_pack");
    }
    Ok(s.to_owned())
}

fn check_symlink_stays_inside(root: &Path, link_path: &Path, target: &Path) -> crate::Result<()> {
    if target.is_absolute() {
        return Err("invalid_pack");
    }
    let parent = link_path.parent().unwrap_or(root);
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    let rel_parent = parent.strip_prefix(root).map_err(|_| "invalid_pack")?;
    for comp in rel_parent.components() {
        if let std::path::Component::Normal(c) = comp {
            stack.push(c.to_os_string());
        }
    }
    for comp in target.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err("invalid_pack");
                }
            }
            std::path::Component::Normal(c) => stack.push(c.to_os_string()),
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return Err("invalid_pack");
            }
        }
    }
    Ok(())
}

/// Walk an entire extracted pack directory (e.g. Linux AppDir containing `AppRun`,
/// `usr/bin/orca-slicer`, `.so` shared libraries, bundled Python) and build a
/// deterministic `pack-manifest.v2.json` pinning every file's linear SHA-256 and
/// optional distinct `fsVeritySha256`.
pub fn build_pack_manifest_v2(root: &Path) -> crate::Result<PackManifestV2> {
    let canonical_root = root.canonicalize().map_err(|_| "pack_missing")?;
    let root_meta = fs::symlink_metadata(&canonical_root).map_err(|_| "pack_missing")?;
    if !root_meta.is_dir() {
        return Err("invalid_pack");
    }

    let mut entries = Vec::new();
    let mut total_bytes = 0u64;

    fn walk(
        root: &Path,
        rel: &Path,
        depth: usize,
        entries: &mut Vec<PackManifestEntry>,
        total_bytes: &mut u64,
    ) -> crate::Result<()> {
        if depth > PACK_MANIFEST_V2_MAX_DEPTH {
            return Err("invalid_pack");
        }
        let dir = if rel.as_os_str().is_empty() {
            root.to_path_buf()
        } else {
            root.join(rel)
        };
        let mut children: Vec<_> = fs::read_dir(&dir)
            .map_err(|_| "invalid_pack")?
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|_| "invalid_pack")?;
        children.sort_by_key(|e| e.file_name());

        for entry in children {
            let child_rel = rel.join(entry.file_name());
            let rel_str = validate_rel_path(&child_rel)?;
            if rel_str == "pack-manifest.v2.json" {
                continue;
            }
            if entries.len() >= PACK_MANIFEST_V2_MAX_ENTRIES {
                return Err("invalid_pack");
            }
            let child_path = entry.path();
            let meta = fs::symlink_metadata(&child_path).map_err(|_| "invalid_pack")?;
            let ftype = meta.file_type();
            if ftype.is_dir() {
                entries.push(PackManifestEntry {
                    path: rel_str,
                    kind: PackEntryKind::Dir,
                    bytes: None,
                    executable: None,
                    sha256: None,
                    fs_verity_sha256: None,
                    link_target: None,
                });
                walk(root, &child_rel, depth + 1, entries, total_bytes)?;
            } else if ftype.is_symlink() {
                let target = fs::read_link(&child_path).map_err(|_| "invalid_pack")?;
                check_symlink_stays_inside(root, &child_path, &target)?;
                let target_str = target.to_str().ok_or("invalid_pack")?.to_owned();
                entries.push(PackManifestEntry {
                    path: rel_str,
                    kind: PackEntryKind::Symlink,
                    bytes: None,
                    executable: None,
                    sha256: None,
                    fs_verity_sha256: None,
                    link_target: Some(target_str),
                });
            } else if ftype.is_file() {
                let file = File::options()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&child_path)
                    .map_err(|_| "invalid_pack")?;
                let fmeta = file.metadata().map_err(|_| "invalid_pack")?;
                if !fmeta.is_file() {
                    return Err("invalid_pack");
                }
                let digest = hash_file_fd(&file)?;
                let verity = measure_fs_verity_fd(file.as_raw_fd())?;
                *total_bytes = total_bytes.saturating_add(fmeta.len());
                entries.push(PackManifestEntry {
                    path: rel_str,
                    kind: PackEntryKind::File,
                    bytes: Some(fmeta.len()),
                    executable: Some(fmeta.mode() & 0o111 != 0),
                    sha256: Some(digest),
                    fs_verity_sha256: verity,
                    link_target: None,
                });
            } else {
                // Reject FIFOs, sockets, and device nodes inside packs.
                return Err("invalid_pack");
            }
        }
        Ok(())
    }

    walk(&canonical_root, Path::new(""), 0, &mut entries, &mut total_bytes)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let tree_sha256 = compute_tree_sha256(&entries);
    Ok(PackManifestV2 {
        schema_version: 2,
        tree_sha256,
        total_entries: entries.len(),
        total_bytes,
        entries,
    })
}

fn compute_tree_sha256(entries: &[PackManifestEntry]) -> String {
    use std::fmt::Write as _;
    let mut canonical = String::with_capacity(entries.len() * 96);
    for e in entries {
        let kind = match e.kind {
            PackEntryKind::File => "F",
            PackEntryKind::Symlink => "L",
            PackEntryKind::Dir => "D",
        };
        let _ = writeln!(
            canonical,
            "{kind}|{}|{}|{}|{}|{}|{}",
            e.path,
            e.bytes.unwrap_or(0),
            u8::from(e.executable.unwrap_or(false)),
            e.sha256.as_deref().unwrap_or(""),
            e.fs_verity_sha256.as_deref().unwrap_or(""),
            e.link_target.as_deref().unwrap_or(""),
        );
    }
    super::sha256(canonical.as_bytes())
}

/// Verify an extracted pack directory against a pinned `PackManifestV2`.
/// Fails closed on any added/removed/modified file, symlink target change,
/// executable bit drift, or `fsVeritySha256` mismatch.
pub fn verify_pack_manifest_v2(root: &Path, expected: &PackManifestV2) -> crate::Result<()> {
    if expected.schema_version != 2 {
        return Err("invalid_pack");
    }
    if compute_tree_sha256(&expected.entries) != expected.tree_sha256 {
        return Err("invalid_pack");
    }
    let actual = build_pack_manifest_v2(root)?;
    if actual != *expected {
        return Err("invalid_pack");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn pinned_executable_verifies_current_exe_and_detects_replacement() {
        let pinned = PinnedExecutable::open_current_exe().unwrap();
        assert_eq!(pinned.sha256(), super::super::installed_digest(pinned.path()).unwrap());
        pinned.verify_unchanged().unwrap();
        #[cfg(target_os = "macos")]
        {
            // Apple Silicon binaries are linker ad-hoc signed, so CDHash is available.
            assert!(
                pinned.cdhash().is_some_and(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit())),
                "expected 40-hex macOS CDHash, got {:?}",
                pinned.cdhash()
            );
            assert!(current_process_cs_status().is_some());
        }

        // Replacing an executable at the same path with a new inode trips verify_unchanged().
        let dir = super::super::Scratch::new(&std::env::temp_dir()).unwrap();
        let script = dir.path().join("tool.sh");
        fs::write(&script, b"#!/bin/sh\necho v1\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let pinned_tool = PinnedExecutable::open(&script).unwrap();
        pinned_tool.verify_unchanged().unwrap();

        let next = dir.path().join("tool.sh.new");
        fs::write(&next, b"#!/bin/sh\necho v2\n").unwrap();
        fs::set_permissions(&next, fs::Permissions::from_mode(0o755)).unwrap();
        fs::rename(&next, &script).unwrap();
        assert_eq!(pinned_tool.verify_unchanged(), Err("worker_mismatch"));
    }

    #[test]
    fn pack_manifest_v2_walks_full_tree_and_catches_subordinate_mutation() {
        let dir = super::super::Scratch::new(&std::env::temp_dir()).unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("usr/lib/python3.12")).unwrap();
        fs::write(root.join("AppRun"), b"#!/bin/sh\nexec usr/bin/orca-slicer \"$@\"\n").unwrap();
        fs::set_permissions(root.join("AppRun"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(root.join("usr/bin/orca-slicer"), b"ELF-mock-slicer-v1").unwrap();
        fs::set_permissions(root.join("usr/bin/orca-slicer"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(root.join("usr/lib/libtbb.so.12"), b"ELF-mock-tbb").unwrap();
        fs::write(root.join("usr/lib/python3.12/site.py"), b"# py\n").unwrap();
        symlink("usr/bin/orca-slicer", root.join("orca-link")).unwrap();

        let manifest = build_pack_manifest_v2(root).unwrap();
        assert_eq!(manifest.schema_version, 2);
        verify_pack_manifest_v2(root, &manifest).unwrap();

        // Confirm JSON wire format preserves distinct `fsVeritySha256` separate from `sha256`.
        let mut with_verity = manifest.clone();
        with_verity.entries[0].fs_verity_sha256 = Some("a".repeat(64));
        let json = serde_json::to_string(&with_verity).unwrap();
        assert!(json.contains("\"fsVeritySha256\""));
        assert!(json.contains("\"sha256\""));

        // 1-byte mutation in subordinate `usr/lib/libtbb.so.12` fails closed.
        fs::write(root.join("usr/lib/libtbb.so.12"), b"ELF-mock-tbX").unwrap();
        assert_eq!(verify_pack_manifest_v2(root, &manifest), Err("invalid_pack"));

        // Restore and verify escaping relative & absolute symlinks fail closed.
        fs::write(root.join("usr/lib/libtbb.so.12"), b"ELF-mock-tbb").unwrap();
        verify_pack_manifest_v2(root, &manifest).unwrap();
        symlink("../../../etc/passwd", root.join("usr/bin/escape")).unwrap();
        assert_eq!(build_pack_manifest_v2(root), Err("invalid_pack"));
        fs::remove_file(root.join("usr/bin/escape")).unwrap();
        symlink("/etc/passwd", root.join("usr/bin/escape-abs")).unwrap();
        assert_eq!(build_pack_manifest_v2(root), Err("invalid_pack"));
    }
}

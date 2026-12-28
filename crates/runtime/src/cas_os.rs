//! OS-level primitives for crash-safe immutable CAS publication and CoW cloning.
//!
//! - macOS (APFS): `clonefile(CLONE_NOFOLLOW)`, `fchmod(0o400)`, `renamex_np(RENAME_EXCL)`,
//!   and `fcntl(F_FULLFSYNC)` / `fsync(2)`.
//! - Linux: `ioctl(FICLONE)` -> `copy_file_range(2)` -> 256 KiB streaming fallback,
//!   `fchmod(0o400)`, `linkat` + `unlinkat`, and `fsync(2)`.
use crate::Result;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const STREAM_COPY_CHUNK: usize = 256 * 1024;

#[cfg(target_os = "macos")]
const CLONE_NOFOLLOW: u32 = 0x0001;
#[cfg(target_os = "macos")]
const RENAME_EXCL: libc::c_uint = 0x0000_0004;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
    fn renamex_np(
        from: *const libc::c_char,
        to: *const libc::c_char,
        flags: libc::c_uint,
    ) -> libc::c_int;
}

/// Durability sync barrier for CAS objects and parent shard directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncMode {
    Fsync,
    FullFsync,
}

/// Outcome of atomic no-overwrite CAS publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishOutcome {
    Published,
    AlreadyPresent,
}

/// Strategy used by `clone_or_copy` to materialize a CAS object into scratch space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloneMethod {
    Clonefile,
    Ficlone,
    CopyFileRange,
    StreamingCopy,
}

fn c_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| "bad_spool")
}

/// Mark an open staging file descriptor strictly owner-read-only (`0o400`) before publication.
pub fn set_readonly_0400(file: &File) -> Result<()> {
    // SAFETY: file.as_raw_fd() is a valid open file descriptor owned by `file`.
    let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o400) };
    if rc != 0 {
        return Err("storage_pressure");
    }
    Ok(())
}

/// Flush file data and metadata to durable storage using `fsync(2)` or Darwin `F_FULLFSYNC`.
pub fn sync_file(file: &File, mode: SyncMode) -> Result<()> {
    #[cfg(target_os = "macos")]
    if matches!(mode, SyncMode::FullFsync) {
        // SAFETY: valid open file descriptor owned by `file`.
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error().raw_os_error();
        if !matches!(err, Some(libc::ENOTSUP | libc::ENOTTY | libc::EINVAL)) {
            return Err("storage_pressure");
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = mode;

    file.sync_all().map_err(|_| "storage_pressure")
}

/// Flush a parent directory entry table to durable storage after atomic publish/rename.
pub fn sync_dir(dir: &Path, mode: SyncMode) -> Result<()> {
    let dir_file = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|_| "bad_spool")?;
    sync_file(&dir_file, mode)
}

/// Atomically publish `tmp_path` to `dst_path` without overwriting an existing object.
///
/// On `EEXIST`, returns `PublishOutcome::AlreadyPresent` leaving `tmp_path` for the caller
/// to unlink after verifying the existing object's integrity.
pub fn publish_no_overwrite(tmp_path: &Path, dst_path: &Path) -> Result<PublishOutcome> {
    let src = c_path(tmp_path)?;
    let dst = c_path(dst_path)?;

    #[cfg(target_os = "macos")]
    {
        // SAFETY: src and dst are valid NUL-terminated paths.
        let rc = unsafe { renamex_np(src.as_ptr(), dst.as_ptr(), RENAME_EXCL) };
        if rc == 0 {
            return Ok(PublishOutcome::Published);
        }
        if io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
            return Ok(PublishOutcome::AlreadyPresent);
        }
        Err("storage_pressure")
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: src and dst are valid NUL-terminated paths.
        let rc = unsafe { libc::linkat(libc::AT_FDCWD, src.as_ptr(), libc::AT_FDCWD, dst.as_ptr(), 0) };
        if rc == 0 {
            // SAFETY: src is valid; remove temporary link after hardlink publication.
            let _ = unsafe { libc::unlinkat(libc::AT_FDCWD, src.as_ptr(), 0) };
            return Ok(PublishOutcome::Published);
        }
        if io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
            return Ok(PublishOutcome::AlreadyPresent);
        }
        Err("storage_pressure")
    }
}

/// Verify an already-published CAS object is a private `0o400` regular file owned by `euid`
/// with the exact expected byte length.
pub fn verify_immutable_file(path: &Path, expected_bytes: u64) -> Result<()> {
    let meta = path.symlink_metadata().map_err(|_| "integrity_lost")?;
    if !meta.is_file()
        || meta.uid() != crate::platform::uid()
        || (meta.mode() & 0o777) != 0o400
        || meta.len() != expected_bytes
    {
        return Err("integrity_lost");
    }
    Ok(())
}

/// Materialize `src` into a brand-new path `dst` (failing if `dst` already exists) via:
/// - macOS: APFS `clonefile(CLONE_NOFOLLOW)` -> 256 KiB streaming fallback
/// - Linux: `ioctl(FICLONE)` -> `copy_file_range(2)` -> 256 KiB streaming fallback
pub fn clone_or_copy(src: &Path, dst: &Path) -> Result<CloneMethod> {
    #[cfg(target_os = "macos")]
    {
        let src_c = c_path(src)?;
        let dst_c = c_path(dst)?;
        // SAFETY: src_c and dst_c are valid NUL-terminated paths; CLONE_NOFOLLOW prevents symlink follow.
        let rc = unsafe { clonefile(src_c.as_ptr(), dst_c.as_ptr(), CLONE_NOFOLLOW) };
        if rc == 0 {
            return Ok(CloneMethod::Clonefile);
        }
        let err = io::Error::last_os_error().raw_os_error();
        if err == Some(libc::EEXIST) {
            return Err("already_exists");
        }
        if !matches!(err, Some(libc::EXDEV | libc::ENOTSUP | libc::EOPNOTSUPP | libc::ENOSYS)) {
            return Err("storage_pressure");
        }
        stream_copy_new(src, dst)?;
        Ok(CloneMethod::StreamingCopy)
    }

    #[cfg(target_os = "linux")]
    {
        let mut src_file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(src)
            .map_err(|_| "integrity_lost")?;
        let mut dst_file = match File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dst)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err("already_exists"),
            Err(_) => return Err("storage_pressure"),
        };

        // 1. Try filesystem reflink via FICLONE.
        const FICLONE: libc::Ioctl = 0x4004_9409 as libc::Ioctl;
        // SAFETY: both FDs are valid open regular files.
        let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
        if rc == 0 {
            return Ok(CloneMethod::Ficlone);
        }

        // 2. Try in-kernel copy_file_range(2) in bounded 256 KiB chunks.
        let src_len = src_file.metadata().map_err(|_| "integrity_lost")?.len();
        let mut remaining = src_len;
        let mut cfr_ok = true;
        while remaining > 0 {
            let chunk = remaining.min(STREAM_COPY_CHUNK as u64) as usize;
            // SAFETY: both FDs are valid open descriptors; NULL offsets use current file offsets.
            let copied = unsafe {
                libc::copy_file_range(
                    src_file.as_raw_fd(),
                    std::ptr::null_mut(),
                    dst_file.as_raw_fd(),
                    std::ptr::null_mut(),
                    chunk,
                    0,
                )
            };
            if copied > 0 {
                remaining = remaining.saturating_sub(copied as u64);
            } else if copied == 0 {
                break;
            } else {
                let err = io::Error::last_os_error().raw_os_error();
                if err == Some(libc::EINTR) {
                    continue;
                }
                cfr_ok = false;
                break;
            }
        }
        if cfr_ok && remaining == 0 {
            return Ok(CloneMethod::CopyFileRange);
        }

        // 3. Fallback to bounded 256 KiB userspace streaming copy.
        let _ = fs::remove_file(dst);
        drop(dst_file);
        drop(src_file);
        stream_copy_new(src, dst)?;
        Ok(CloneMethod::StreamingCopy)
    }
}

/// Bounded 256 KiB streaming copy to a newly created `dst` (`O_CREAT | O_EXCL | O_NOFOLLOW`).
pub fn stream_copy_new(src: &Path, dst: &Path) -> Result<u64> {
    let mut src_file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(src)
        .map_err(|_| "integrity_lost")?;
    let mut dst_file = match File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err("already_exists"),
        Err(_) => return Err("storage_pressure"),
    };
    let mut buf = vec![0u8; STREAM_COPY_CHUNK];
    let mut total = 0u64;
    let res = (|| -> Result<u64> {
        loop {
            let n = src_file.read(&mut buf).map_err(|_| "integrity_lost")?;
            if n == 0 {
                break;
            }
            dst_file.write_all(&buf[..n]).map_err(|_| "storage_pressure")?;
            total += n as u64;
        }
        Ok(total)
    })();
    if res.is_err() {
        let _ = fs::remove_file(dst);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Scratch;

    #[test]
    fn publish_no_overwrite_and_clone_or_copy_preserve_bytes() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let tmp = dir.path().join("tmp.part");
        let dst = dir.path().join("obj");
        let payload = vec![0xA5u8; 300_000];
        {
            let mut f = File::options().create_new(true).write(true).mode(0o600).open(&tmp).unwrap();
            f.write_all(&payload).unwrap();
            set_readonly_0400(&f).unwrap();
            sync_file(&f, SyncMode::Fsync).unwrap();
        }
        assert_eq!(publish_no_overwrite(&tmp, &dst).unwrap(), PublishOutcome::Published);
        sync_dir(dir.path(), SyncMode::Fsync).unwrap();
        verify_immutable_file(&dst, payload.len() as u64).unwrap();

        // Duplicate publish does not overwrite and reports AlreadyPresent.
        let tmp2 = dir.path().join("tmp2.part");
        fs::write(&tmp2, b"different").unwrap();
        assert_eq!(publish_no_overwrite(&tmp2, &dst).unwrap(), PublishOutcome::AlreadyPresent);
        assert_eq!(fs::read(&dst).unwrap(), payload);
        let _ = fs::remove_file(&tmp2);

        // CoW clone / copy materializes exact bytes.
        let cloned = dir.path().join("scratch-copy");
        let method = clone_or_copy(&dst, &cloned).unwrap();
        #[cfg(target_os = "macos")]
        assert_eq!(method, CloneMethod::Clonefile);
        assert_eq!(fs::read(&cloned).unwrap(), payload);
        assert_eq!(clone_or_copy(&dst, &cloned).err(), Some("already_exists"));
    }
}

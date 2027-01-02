//! `SCM_RIGHTS` descriptor passing and fail-closed immutability validation.
//!
//! Any descriptor opened writable (`O_RDWR` / `O_WRONLY`), carrying write mode bits,
//! unsealed `memfd` (Linux), non-regular file, foreign UID, or outside an authorized
//! immutable CAS root (when supplied) is rejected fail-closed with `mutable_descriptor`.
use crate::Result;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImmutableFdInfo {
    pub bytes: u64,
    pub mode: u32,
    pub dev: u64,
    pub ino: u64,
    pub path: Option<PathBuf>,
}

/// Properly aligned control-message buffer sized for a single `RawFd`.
#[repr(C)]
union CmsgFdBuf {
    // 64 bytes comfortably exceeds CMSG_SPACE(sizeof(int)) on both macOS ARM64/x86_64 and Linux.
    buf: [u8; 64],
    _align: libc::cmsghdr,
}

/// Send `payload` (must be non-empty, 1..=65536 bytes) together with one file descriptor
/// over a local Unix stream socket using `SCM_RIGHTS` without blocking on non-blocking sockets.
///
/// Uses `MSG_NOSIGNAL` on Linux so a disconnected peer never raises `SIGPIPE`.
pub fn send_fd_nonblocking(stream: &UnixStream, payload: &[u8], fd: RawFd) -> io::Result<usize> {
    if payload.is_empty() || payload.len() > 65536 || fd < 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid fd_pass payload or fd"));
    }
    // SAFETY: CMSG_SPACE/CMSG_LEN are pure size calculations for one RawFd.
    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    let cmsg_len = unsafe { libc::CMSG_LEN(size_of::<RawFd>() as u32) };
    if cmsg_space > size_of::<CmsgFdBuf>() {
        return Err(io::Error::other("cmsg buffer too small"));
    }

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cbuf = CmsgFdBuf { buf: [0u8; 64] };

    #[cfg(target_os = "linux")]
    let send_flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let send_flags = 0;

    // SAFETY: msghdr and cbuf live across sendmsg; cmsg pointer is aligned via union.
    unsafe {
        let mut msg: libc::msghdr = zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space as _;

        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("null cmsg header"));
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = cmsg_len as _;
        std::ptr::copy_nonoverlapping(
            (&fd as *const RawFd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            size_of::<RawFd>(),
        );

        loop {
            let sent = libc::sendmsg(stream.as_raw_fd(), &msg, send_flags);
            if sent >= 0 {
                return Ok(sent as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }
}

/// Send `payload` (must be non-empty, 1..=65536 bytes) together with one file descriptor
/// over a local Unix stream socket using `SCM_RIGHTS`.
pub fn send_fd(stream: &UnixStream, payload: &[u8], fd: RawFd) -> Result<()> {
    if payload.is_empty() || payload.len() > 65536 || fd < 0 {
        return Err("bad_request");
    }
    match send_fd_nonblocking(stream, payload, fd) {
        Ok(sent) if sent == payload.len() => Ok(()),
        _ => Err("io_error"),
    }
}

/// Wait outside `with_fork_lock` for a blocking socket to become readable, honoring `SO_RCVTIMEO`.
pub(crate) fn wait_readable_respecting_timeout(fd: RawFd) -> io::Result<()> {
    // SAFETY: F_GETFL inspects descriptor status flags for a live socket FD.
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl >= 0 && (fl & libc::O_NONBLOCK) != 0 {
        return Ok(());
    }
    // Query SO_RCVTIMEO so blocking clients honor set_read_timeout() without holding SPAWN_LOCK.
    let mut tv: libc::timeval = unsafe { zeroed() };
    let mut len = size_of::<libc::timeval>() as libc::socklen_t;
    // SAFETY: getsockopt fills tv for a valid socket FD.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&mut tv as *mut libc::timeval).cast(),
            &mut len,
        )
    };
    let timeout_ms: libc::c_int = if rc == 0 && (tv.tv_sec > 0 || tv.tv_usec > 0) {
        let total_ms = (tv.tv_sec as i64)
            .saturating_mul(1000)
            .saturating_add((tv.tv_usec as i64) / 1000)
            .max(1);
        total_ms.min(libc::c_int::MAX as i64) as libc::c_int
    } else {
        -1
    };
    let deadline = if timeout_ms > 0 {
        Some(std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64))
    } else {
        None
    };
    loop {
        let rem_ms = match deadline {
            Some(dl) => {
                let now = std::time::Instant::now();
                if now >= dl {
                    return Err(io::Error::from(io::ErrorKind::TimedOut));
                }
                dl.duration_since(now).as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int
            }
            None => -1,
        };
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: pfd refers to a single valid open socket FD.
        let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if prc > 0 {
            return Ok(());
        }
        if prc == 0 {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Receive a payload slice and an `SCM_RIGHTS` file descriptor, marking it `FD_CLOEXEC`.
///
/// Waits via `poll(2)` outside `with_fork_lock` before invoking `MSG_DONTWAIT` `recvmsg`
/// inside `with_fork_lock`, so `SPAWN_LOCK` is never held across blocking socket I/O.
pub fn recv_fd(stream: &UnixStream, payload_buf: &mut [u8]) -> Result<(usize, OwnedFd)> {
    if payload_buf.is_empty() {
        return Err("bad_request");
    }
    let fd = stream.as_raw_fd();
    // SAFETY: CMSG_SPACE is a pure size calculation for one RawFd.
    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
    if cmsg_space > size_of::<CmsgFdBuf>() {
        return Err("io_error");
    }
    // SAFETY: F_GETFL inspects descriptor status flags for a live socket FD.
    let is_nonblocking = unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        fl >= 0 && (fl & libc::O_NONBLOCK) != 0
    };

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::MSG_DONTWAIT;

    loop {
        if !is_nonblocking {
            wait_readable_respecting_timeout(fd).map_err(|_| "io_error")?;
        }

        let mut iov = libc::iovec {
            iov_base: payload_buf.as_mut_ptr().cast(),
            iov_len: payload_buf.len(),
        };
        let mut cbuf = CmsgFdBuf { buf: [0u8; 64] };

        // Receive with MSG_DONTWAIT and immediately set FD_CLOEXEC inside with_fork_lock so a
        // concurrent child fork on macOS (which lacks MSG_CMSG_CLOEXEC) can never inherit the FD.
        let res = crate::platform::with_fork_lock(|| unsafe {
            let mut msg: libc::msghdr = zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.buf.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_space as _;

            let rc = libc::recvmsg(fd, &mut msg, flags);
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let n = rc as usize;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }

            // Collect every received FD first so none leak on error/truncation.
            let mut received: Vec<OwnedFd> = Vec::new();
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let data_ptr = libc::CMSG_DATA(cmsg);
                    let hdr_offset = data_ptr as usize - cmsg as usize;
                    let total_len = (*cmsg).cmsg_len as usize;
                    if total_len >= hdr_offset {
                        let count = (total_len - hdr_offset) / size_of::<RawFd>();
                        for i in 0..count {
                            let mut raw: RawFd = -1;
                            std::ptr::copy_nonoverlapping(
                                data_ptr.add(i * size_of::<RawFd>()),
                                (&mut raw as *mut RawFd).cast::<u8>(),
                                size_of::<RawFd>(),
                            );
                            if raw >= 0 {
                                let _ = libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
                                received.push(OwnedFd::from_raw_fd(raw));
                            }
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }

            if (msg.msg_flags & libc::MSG_CTRUNC) != 0 || received.len() != 1 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad cmsg"));
            }
            Ok((n, received.pop().unwrap()))
        });
        match res {
            Ok(pair) => return Ok(pair),
            Err(e) if !is_nonblocking && matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {
                continue;
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData) => {
                return Err("bad_frame");
            }
            Err(_) => return Err("io_error"),
        }
    }
}

/// Fail-closed immutability check for an incoming or outgoing CAS file descriptor.
///
/// Rejects `O_RDWR`, `O_WRONLY`, non-regular files, foreign UIDs, writable mode bits
/// (`mode & 0o222 != 0`), group/world-accessible modes (`mode & 0o077 != 0`), unsealed
/// Linux `memfd`, or files outside `allowed_cas_root` with `Err("mutable_descriptor")`.
pub fn verify_immutable_fd(fd: RawFd, allowed_cas_root: Option<&Path>) -> Result<ImmutableFdInfo> {
    if fd < 0 {
        return Err("mutable_descriptor");
    }

    // 1. Descriptor access mode MUST be strictly O_RDONLY (reject O_RDWR / O_WRONLY).
    // SAFETY: fd >= 0 checked above; F_GETFL inspects open file description status flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err("mutable_descriptor");
    }
    if (flags & libc::O_ACCMODE) != libc::O_RDONLY {
        return Err("mutable_descriptor");
    }

    // 2. Must be a regular file owned by the current effective UID.
    let st = fstat_fd(fd)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_uid != crate::platform::uid() {
        return Err("mutable_descriptor");
    }

    let mode = (st.st_mode as u32) & 0o777;
    let bytes = u64::try_from(st.st_size).map_err(|_| "mutable_descriptor")?;
    let dev = st.st_dev as u64;
    let ino = st.st_ino as u64;

    #[cfg(target_os = "linux")]
    {
        // Check if this is a sealed memfd (F_GET_SEALS succeeds on memfd, EINVAL on regular fs).
        const F_GET_SEALS: libc::c_int = 1034;
        const F_SEAL_SEAL: libc::c_int = 0x0001;
        const F_SEAL_SHRINK: libc::c_int = 0x0002;
        const F_SEAL_GROW: libc::c_int = 0x0004;
        const F_SEAL_WRITE: libc::c_int = 0x0008;
        const REQUIRED_SEALS: libc::c_int = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;

        // SAFETY: F_GET_SEALS queries memfd seals without mutating state.
        let seals = unsafe { libc::fcntl(fd, F_GET_SEALS) };
        if seals >= 0 {
            if (seals & REQUIRED_SEALS) != REQUIRED_SEALS {
                return Err("mutable_descriptor");
            }
            return Ok(ImmutableFdInfo { bytes, mode, dev, ino, path: None });
        }
        // Regular filesystem file: must be strictly private read-only (0o400, no write bits).
        if (mode & 0o222) != 0 || (mode & 0o077) != 0 {
            return Err("mutable_descriptor");
        }
        let resolved = resolve_fd_path_linux(fd);
        if let Some(root) = allowed_cas_root {
            let Some(ref p) = resolved else {
                return Err("mutable_descriptor");
            };
            verify_path_under_root(p, root, dev, ino)?;
        }
        Ok(ImmutableFdInfo { bytes, mode, dev, ino, path: resolved })
    }

    #[cfg(target_os = "macos")]
    {
        // Must have zero write bits and zero group/other bits (strictly 0o400).
        if (mode & 0o222) != 0 || (mode & 0o077) != 0 {
            return Err("mutable_descriptor");
        }
        let resolved = resolve_fd_path_macos(fd)?;
        if let Some(root) = allowed_cas_root {
            verify_path_under_root(&resolved, root, dev, ino)?;
        }
        Ok(ImmutableFdInfo { bytes, mode, dev, ino, path: Some(resolved) })
    }
}

/// Receive an `SCM_RIGHTS` FD and immediately enforce `verify_immutable_fd` (dropping on failure).
pub fn recv_immutable_fd(
    stream: &UnixStream,
    payload_buf: &mut [u8],
    allowed_cas_root: Option<&Path>,
) -> Result<(usize, OwnedFd, ImmutableFdInfo)> {
    let (n, fd) = recv_fd(stream, payload_buf)?;
    let info = verify_immutable_fd(fd.as_raw_fd(), allowed_cas_root)?;
    Ok((n, fd, info))
}

fn fstat_fd(fd: RawFd) -> Result<libc::stat> {
    // SAFETY: zeroed libc::stat is valid output storage for fstat(2).
    unsafe {
        let mut st: libc::stat = zeroed();
        if libc::fstat(fd, &mut st) != 0 {
            return Err("mutable_descriptor");
        }
        Ok(st)
    }
}

fn verify_path_under_root(path: &Path, root: &Path, expected_dev: u64, expected_ino: u64) -> Result<()> {
    let canon_root = root.canonicalize().map_err(|_| "mutable_descriptor")?;
    let canon_path = path.canonicalize().map_err(|_| "mutable_descriptor")?;
    if !canon_path.starts_with(&canon_root) {
        return Err("mutable_descriptor");
    }
    let meta = canon_path.symlink_metadata().map_err(|_| "mutable_descriptor")?;
    use std::os::unix::fs::MetadataExt;
    if !meta.is_file() || meta.dev() != expected_dev || meta.ino() != expected_ino {
        return Err("mutable_descriptor");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn resolve_fd_path_macos(fd: RawFd) -> Result<PathBuf> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let mut buf = [0u8; libc::PATH_MAX as usize];
    // SAFETY: F_GETPATH writes a NUL-terminated path of at most PATH_MAX bytes into buf.
    let rc = unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) };
    if rc < 0 {
        return Err("mutable_descriptor");
    }
    let len = buf.iter().position(|&b| b == 0).ok_or("mutable_descriptor")?;
    Ok(PathBuf::from(OsStr::from_bytes(&buf[..len])))
}

#[cfg(target_os = "linux")]
fn resolve_fd_path_linux(fd: RawFd) -> Option<PathBuf> {
    let link = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    if link.to_string_lossy().ends_with(" (deleted)") {
        return None;
    }
    Some(link)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cas_os::set_readonly_0400;
    use crate::platform::Scratch;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;

    #[test]
    fn scm_rights_accepts_immutable_0400_and_rejects_mutable_descriptors() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let cas_root = dir.path().join("cas");
        std::fs::create_dir(&cas_root).unwrap();

        let immut_path = cas_root.join("blob");
        {
            let mut f = File::options().create_new(true).write(true).mode(0o600).open(&immut_path).unwrap();
            f.write_all(b"immutable-bytes").unwrap();
            set_readonly_0400(&f).unwrap();
        }
        let ro_file = File::open(&immut_path).unwrap();

        // 1. Valid O_RDONLY 0o400 inside allowed_cas_root succeeds over SCM_RIGHTS.
        let (tx, rx) = UnixStream::pair().unwrap();
        send_fd(&tx, b"ok", ro_file.as_raw_fd()).unwrap();
        let mut buf = [0u8; 16];
        let (n, got_fd, info) = recv_immutable_fd(&rx, &mut buf, Some(&cas_root)).unwrap();
        assert_eq!(&buf[..n], b"ok");
        assert_eq!(info.bytes, 15);
        assert_eq!(info.mode, 0o400);
        let mut got_file = File::from(got_fd);
        let mut content = Vec::new();
        got_file.read_to_end(&mut content).unwrap();
        assert_eq!(content, b"immutable-bytes");

        // 2. O_RDWR descriptor is rejected fail-closed with mutable_descriptor.
        let rw_path = cas_root.join("rw");
        let rw_file = File::options().create_new(true).read(true).write(true).mode(0o600).open(&rw_path).unwrap();
        send_fd(&tx, b"rw", rw_file.as_raw_fd()).unwrap();
        assert_eq!(recv_immutable_fd(&rx, &mut buf, Some(&cas_root)).err(), Some("mutable_descriptor"));

        // 3. O_WRONLY descriptor is rejected fail-closed with mutable_descriptor.
        let wo_file = File::options().write(true).open(&rw_path).unwrap();
        send_fd(&tx, b"wo", wo_file.as_raw_fd()).unwrap();
        assert_eq!(recv_immutable_fd(&rx, &mut buf, Some(&cas_root)).err(), Some("mutable_descriptor"));

        // 4. O_RDONLY descriptor pointing to a writable 0o600 file is rejected.
        let ro_writable = File::open(&rw_path).unwrap();
        send_fd(&tx, b"w6", ro_writable.as_raw_fd()).unwrap();
        assert_eq!(recv_immutable_fd(&rx, &mut buf, Some(&cas_root)).err(), Some("mutable_descriptor"));

        // 5. O_RDONLY 0o400 file outside allowed_cas_root is rejected when root is pinned.
        let outside = dir.path().join("outside");
        {
            let mut f = File::options().create_new(true).write(true).mode(0o600).open(&outside).unwrap();
            f.write_all(b"outside").unwrap();
            set_readonly_0400(&f).unwrap();
        }
        let outside_ro = File::open(&outside).unwrap();
        send_fd(&tx, b"ou", outside_ro.as_raw_fd()).unwrap();
        assert_eq!(recv_immutable_fd(&rx, &mut buf, Some(&cas_root)).err(), Some("mutable_descriptor"));
    }
}

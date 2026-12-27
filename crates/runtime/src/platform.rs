//! Keep platform interfaces out of the wire format and state machine.
use std::io::Read;
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn CC_SHA256(data: *const u8, len: u32, out: *mut u8) -> *mut u8;
}

#[cfg(target_os = "linux")]
#[link(name = "crypto")]
unsafe extern "C" {
    fn SHA256(data: *const u8, len: usize, out: *mut u8) -> *mut u8;
}

pub fn sha256(data: &[u8]) -> String {
    let mut out = [0; 32];
    // SAFETY: both APIs synchronously hash the supplied slice into a 32-byte buffer.
    #[cfg(target_os = "macos")]
    let ptr = unsafe { CC_SHA256(data.as_ptr(), data.len().try_into().unwrap(), out.as_mut_ptr()) };
    #[cfg(target_os = "linux")]
    let ptr = unsafe { SHA256(data.as_ptr(), data.len(), out.as_mut_ptr()) };
    assert!(!ptr.is_null(), "SHA-256 unavailable");
    hex(&out)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}

/// Hash a large, immutable installation file without a second heap copy.
pub fn installed_digest(path: &std::path::Path) -> crate::Result<String> {
    let file = std::fs::File::open(path).map_err(|_| "pack_missing")?;
    let meta = file.metadata().map_err(|_| "pack_missing")?;
    if !meta.is_file() || !(1..=1 << 30).contains(&meta.len()) {
        return Err("invalid_pack");
    }
    // SAFETY: only trusted, immutable installation files are mapped. The
    // installer publishes whole trees by rename and never modifies a live
    // file. No path supplied by a job can enter this function.
    let bytes = unsafe { memmap2::Mmap::map(&file) }.map_err(|_| "invalid_pack")?;
    Ok(sha256(&bytes))
}

fn random_bytes() -> crate::Result<[u8; 16]> {
    let mut data = [0; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut data))
        .map_err(|_| "entropy_unavailable")?;
    Ok(data)
}

pub fn random_id() -> crate::Result<String> {
    Ok(hex(&random_bytes()?))
}

/// Own one freshly created private directory. Never adopt an existing path.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(parent: &Path) -> crate::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let path = parent.join(random_id()?);
        std::fs::DirBuilder::new().mode(0o700).create(&path).map_err(|_| "storage_pressure")?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn job_id() -> crate::Result<String> {
    let mut data = random_bytes()?;
    data[6] = (data[6] & 0x0f) | 0x40;
    data[8] = (data[8] & 0x3f) | 0x80;
    let s = hex(&data);
    Ok(format!("{}-{}-{}-{}-{}", &s[..8], &s[8..12], &s[12..16], &s[16..20], &s[20..]))
}

pub fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or memory side effects.
    unsafe { libc::geteuid() }
}

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::Command;

pub fn same_user(stream: &UnixStream) -> bool {
    #[cfg(target_os = "macos")]
    {
        let (mut user, mut group) = (0, 0);
        // SAFETY: getpeereid writes to two live integer outputs.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut user, &mut group) };
        rc == 0 && user == uid()
    }
    #[cfg(target_os = "linux")]
    {
        let mut info = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: info is a writable ucred with its actual size.
        let rc = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
                                           (&mut info as *mut libc::ucred).cast(), &mut len) };
        rc == 0 && len as usize == size_of::<libc::ucred>() && info.uid == uid()
    }
}

pub fn prepare(cmd: &mut Command, lock: Option<std::fs::File>) {
    prepare_bounded(cmd, lock, ProcessLimits::default());
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessLimits {
    pub max_file_bytes: u64,
    pub max_cpu_secs: u64,
}

impl Default for ProcessLimits {
    fn default() -> Self {
        Self { max_file_bytes: 64 << 20, max_cpu_secs: 0 }
    }
}

pub fn prepare_bounded(cmd: &mut Command, lock: Option<std::fs::File>, limits: ProcessLimits) {
    cmd.process_group(0);
    #[cfg(target_os = "linux")]
    let parent = std::process::id() as i32;
    // SAFETY: only async-signal-safe syscalls between fork and exec. Retaining
    // a duplicate spool lock keeps recovery closed while an orphan is alive.
    unsafe {
        cmd.pre_exec(move || {
            if let Some(file) = &lock {
                if libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            #[cfg(target_os = "linux")]
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 || libc::getppid() != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
            }
            if limits.max_file_bytes > 0 {
                let limit = libc::rlimit {
                    rlim_cur: limits.max_file_bytes as libc::rlim_t,
                    rlim_max: limits.max_file_bytes as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if limits.max_cpu_secs > 0 {
                let limit = libc::rlimit {
                    rlim_cur: limits.max_cpu_secs as libc::rlim_t,
                    rlim_max: limits.max_cpu_secs as libc::rlim_t,
                };
                if libc::setrlimit(libc::RLIMIT_CPU, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

/// Available unprivileged disk bytes on the filesystem backing `path`.
pub fn available_bytes(path: &Path) -> crate::Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| "bad_spool")?;
    // SAFETY: zero-initialized statvfs struct filled by POSIX statvfs for a valid NUL-terminated path.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err("storage_pressure");
    }
    let frag = if stat.f_frsize > 0 { stat.f_frsize as u64 } else { stat.f_bsize as u64 };
    Ok((stat.f_bavail as u64).saturating_mul(frag))
}

/// Run a child command in its own process group with a wall-clock timeout and
/// optional cancellation flag, capturing bounded stdout bytes.
pub fn run_bounded_stdout(
    cmd: &mut Command,
    timeout_secs: u64,
    max_stdout: usize,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    lock: Option<std::fs::File>,
    limits: ProcessLimits,
) -> crate::Result<(std::process::ExitStatus, Vec<u8>)> {
    use std::process::Stdio;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    prepare_bounded(cmd, lock, limits);
    cmd.stdout(Stdio::piped());
    let mut child = cmd.spawn().map_err(|_| "engine_unavailable")?;
    let pid = child.id();
    let stdout = child.stdout.take().ok_or("engine_unavailable")?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take((max_stdout + 1) as u64).read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let status = loop {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            kill_group(pid);
            let _ = child.wait();
            let _ = reader.join();
            return Err("cancelled");
        }
        if Instant::now() >= deadline {
            kill_group(pid);
            let _ = child.wait();
            let _ = reader.join();
            return Err("deadline");
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => {
                kill_group(pid);
                let _ = child.wait();
                let _ = reader.join();
                return Err("engine_unavailable");
            }
        }
    };
    let out = reader.join().map_err(|_| "engine_unavailable")?;
    if out.len() > max_stdout {
        return Err("resource_limit");
    }
    Ok((status, out))
}

pub fn kill_group(pid: u32) {
    if pid > 1 {
        // SAFETY: the child owns a dedicated process group.
        unsafe { libc::kill(-(pid as i32), libc::SIGKILL); }
    }
}

//! Keep platform interfaces out of the wire format and state machine.
pub mod entitlement;
pub mod pin_fs;
pub mod sandbox_linux;
pub mod sandbox_macos;
pub mod sandbox_win;

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
#[repr(C)]
struct CcSha256Ctx {
    count: [u32; 2],
    hash: [u32; 8],
    wbuf: [u32; 16],
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn CC_SHA256_Init(c: *mut CcSha256Ctx) -> libc::c_int;
    fn CC_SHA256_Update(c: *mut CcSha256Ctx, data: *const u8, len: u32) -> libc::c_int;
    fn CC_SHA256_Final(md: *mut u8, c: *mut CcSha256Ctx) -> libc::c_int;
}

#[cfg(target_os = "linux")]
#[link(name = "crypto")]
unsafe extern "C" {
    fn SHA256(data: *const u8, len: usize, out: *mut u8) -> *mut u8;
    fn EVP_MD_CTX_new() -> *mut libc::c_void;
    fn EVP_MD_CTX_free(ctx: *mut libc::c_void);
    fn EVP_sha256() -> *const libc::c_void;
    fn EVP_DigestInit_ex(
        ctx: *mut libc::c_void,
        md: *const libc::c_void,
        engine: *mut libc::c_void,
    ) -> libc::c_int;
    fn EVP_DigestUpdate(ctx: *mut libc::c_void, data: *const u8, len: usize) -> libc::c_int;
    fn EVP_DigestFinal_ex(ctx: *mut libc::c_void, out: *mut u8, len: *mut u32) -> libc::c_int;
}

/// Streaming SHA-256 hasher safe for inputs larger than 4 GiB on Darwin and Linux.
pub struct Sha256 {
    #[cfg(target_os = "macos")]
    ctx: CcSha256Ctx,
    #[cfg(target_os = "linux")]
    ctx: *mut libc::c_void,
}

impl Sha256 {
    pub fn new() -> Self {
        #[cfg(target_os = "macos")]
        {
            let mut ctx = CcSha256Ctx { count: [0; 2], hash: [0; 8], wbuf: [0; 16] };
            // SAFETY: ctx is a valid mutable CC_SHA256_CTX initialized by CommonCrypto.
            let rc = unsafe { CC_SHA256_Init(&mut ctx) };
            assert_eq!(rc, 1, "SHA-256 init unavailable");
            Self { ctx }
        }
        #[cfg(target_os = "linux")]
        {
            // SAFETY: EVP_MD_CTX_new and EVP_DigestInit_ex initialize an OpenSSL SHA-256 context.
            let ctx = unsafe { EVP_MD_CTX_new() };
            assert!(!ctx.is_null(), "SHA-256 init unavailable");
            let rc = unsafe { EVP_DigestInit_ex(ctx, EVP_sha256(), std::ptr::null_mut()) };
            assert_eq!(rc, 1, "SHA-256 init unavailable");
            Self { ctx }
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        #[cfg(target_os = "macos")]
        {
            // Chunk strictly below u32::MAX so >4 GiB slices never overflow CC_LONG.
            const CHUNK: usize = 1 << 30;
            for part in data.chunks(CHUNK) {
                // SAFETY: self.ctx is initialized and part.len() <= 1 GiB < u32::MAX.
                let rc = unsafe { CC_SHA256_Update(&mut self.ctx, part.as_ptr(), part.len() as u32) };
                assert_eq!(rc, 1, "SHA-256 update failed");
            }
        }
        #[cfg(target_os = "linux")]
        {
            // SAFETY: self.ctx is a valid EVP_MD_CTX and data is live for this call.
            let rc = unsafe { EVP_DigestUpdate(self.ctx, data.as_ptr(), data.len()) };
            assert_eq!(rc, 1, "SHA-256 update failed");
        }
    }

    pub fn finalize(mut self) -> String {
        let mut out = [0u8; 32];
        #[cfg(target_os = "macos")]
        {
            // SAFETY: out is 32 bytes and self.ctx is initialized.
            let rc = unsafe { CC_SHA256_Final(out.as_mut_ptr(), &mut self.ctx) };
            assert_eq!(rc, 1, "SHA-256 final failed");
        }
        #[cfg(target_os = "linux")]
        {
            let mut len = 0u32;
            // SAFETY: out is 32 bytes and self.ctx is valid; Drop frees ctx.
            let rc = unsafe { EVP_DigestFinal_ex(self.ctx, out.as_mut_ptr(), &mut len) };
            assert!(rc == 1 && len == 32, "SHA-256 final failed");
        }
        hex(&out)
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "linux")]
impl Drop for Sha256 {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            // SAFETY: self exclusively owns this EVP_MD_CTX.
            unsafe { EVP_MD_CTX_free(self.ctx) };
        }
    }
}

pub fn sha256(data: &[u8]) -> String {
    #[cfg(target_os = "macos")]
    {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize()
    }
    #[cfg(target_os = "linux")]
    {
        let mut out = [0u8; 32];
        // SAFETY: OpenSSL SHA256 accepts usize length and writes 32 bytes.
        let ptr = unsafe { SHA256(data.as_ptr(), data.len(), out.as_mut_ptr()) };
        assert!(!ptr.is_null(), "SHA-256 unavailable");
        hex(&out)
    }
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
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut info as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        rc == 0 && len as usize == size_of::<libc::ucred>() && info.uid == uid()
    }
}

// --- Process-wide graceful shutdown signal self-pipe (SIGTERM / SIGINT) ---

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_PIPE_R: AtomicI32 = AtomicI32::new(-1);
static SHUTDOWN_PIPE_W: AtomicI32 = AtomicI32::new(-1);
static INSTALL_SIGNALS: Once = Once::new();

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Release);
    let fd = SHUTDOWN_PIPE_W.load(Ordering::Acquire);
    if fd >= 0 {
        let byte = [1u8];
        // SAFETY: write(2) is async-signal-safe and fd is O_NONBLOCK.
        unsafe {
            let _ = libc::write(fd, byte.as_ptr().cast(), 1);
        }
    }
}

/// Install SIGTERM/SIGINT handlers backed by a non-blocking self-pipe for graceful drain.
pub fn install_shutdown_handler() {
    INSTALL_SIGNALS.call_once(|| {
        with_fork_lock(|| {
            if let Ok((r, w)) = make_cloexec_pipe() {
                let _ = set_nonblocking(r.as_raw_fd());
                let _ = set_nonblocking(w.as_raw_fd());
                let r_raw = r.as_raw_fd();
                let w_raw = w.as_raw_fd();
                register_tracked_fd(r_raw);
                register_tracked_fd(w_raw);
                // Intentionally keep the process-lifetime self-pipe open.
                std::mem::forget(r);
                std::mem::forget(w);
                SHUTDOWN_PIPE_R.store(r_raw, Ordering::Release);
                SHUTDOWN_PIPE_W.store(w_raw, Ordering::Release);
            }
        });
        // SAFETY: handle_shutdown_signal uses only atomic stores and async-signal-safe write(2).
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handle_shutdown_signal as *const () as usize;
            action.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut action.sa_mask);
            let _ = libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        }
    });
}

pub fn shutdown_requested() -> bool {
    SHUTDOWN.load(Ordering::Acquire)
}

pub fn shutdown_fd() -> Option<RawFd> {
    let fd = SHUTDOWN_PIPE_R.load(Ordering::Acquire);
    (fd >= 0).then_some(fd)
}

pub fn request_shutdown() {
    SHUTDOWN.store(true, Ordering::Release);
    let fd = SHUTDOWN_PIPE_W.load(Ordering::Acquire);
    if fd >= 0 {
        let byte = [1u8];
        // SAFETY: write(2) to a non-blocking process-lifetime pipe.
        unsafe {
            let _ = libc::write(fd, byte.as_ptr().cast(), 1);
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn reset_shutdown_for_test() {
    SHUTDOWN.store(false, Ordering::Release);
    let fd = SHUTDOWN_PIPE_R.load(Ordering::Acquire);
    if fd >= 0 {
        let mut buf = [0u8; 64];
        // SAFETY: fd is O_NONBLOCK process-lifetime read pipe.
        while unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
    }
}

// --- Process limits & trusted process monitor (FENCE) ---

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

#[derive(Clone, Copy, Debug)]
pub struct OutputCapture {
    pub stdout_max: Option<usize>,
    pub stderr_max: Option<usize>,
    pub fail_on_stdout_overflow: bool,
}

impl OutputCapture {
    pub const fn null() -> Self {
        Self { stdout_max: None, stderr_max: None, fail_on_stdout_overflow: false }
    }

    pub const fn diagnostics(limit: usize) -> Self {
        Self { stdout_max: Some(limit), stderr_max: Some(limit), fail_on_stdout_overflow: false }
    }

    pub const fn bounded_stdout(limit: usize) -> Self {
        Self { stdout_max: Some(limit), stderr_max: None, fail_on_stdout_overflow: true }
    }
}

#[derive(Clone, Debug, Default)]
pub struct MonitorOptions {
    pub limits: ProcessLimits,
    /// Optional reactive process-tree physical footprint limit in bytes (enforced on
    /// macOS via `sandbox_macos::process_tree_phys_footprint` in the 25 ms `kevent` loop).
    pub max_rss_bytes: Option<u64>,
    /// Optional bytes written to the child's stdin (pipe closed on completion).
    pub stdin_bytes: Option<Vec<u8>>,
}

/// Structured per-attempt execution diagnostics for child exit/signal ordering,
/// `waitid(WNOWAIT)` pre-kill state, lock fence handoff, and process-tree peak RSS.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorDiagnostics {
    pub child_pid: i32,
    pub monitor_pid: i32,
    pub lock_fence_present: bool,
    pub lock_fence_reopened: bool,
    pub wait_outcome: String,
    pub pre_kill_waitid_rc: Option<i32>,
    pub pre_kill_waitid_errno: Option<i32>,
    pub pre_kill_si_code: Option<i32>,
    pub pre_kill_si_status: Option<i32>,
    pub post_reap_code: Option<i32>,
    pub post_reap_signal: Option<i32>,
    pub monitor_exit_status: i32,
    pub child_elapsed_ms: u64,
    pub monitor_reap_ms: u64,
    pub peak_rss_bytes: u64,
}

pub struct MonitoredOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub diagnostics: MonitorDiagnostics,
}

/// Structured failure payload from `run_monitored_detailed`, preserving captured
/// output tails, child exit status (if reaped), and full `MonitorDiagnostics` on
/// `deadline`, `cancelled`, `memory_limit`, or `resource_limit` errors.
#[derive(Debug)]
pub struct MonitorFailure {
    pub code: &'static str,
    pub status: Option<ExitStatus>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub diagnostics: MonitorDiagnostics,
}

impl MonitorFailure {
    fn simple(code: &'static str, lock_fence_present: bool) -> Self {
        Self {
            code,
            status: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            diagnostics: MonitorDiagnostics {
                lock_fence_present,
                wait_outcome: code.to_owned(),
                ..MonitorDiagnostics::default()
            },
        }
    }
}

/// Legacy helper kept for compatibility: prepares process group and resource limits
/// (including RLIMIT_CORE=0) WITHOUT ever inheriting any journal lock descriptor.
pub fn prepare(cmd: &mut Command, _lock: Option<File>) {
    prepare_bounded(cmd, None, ProcessLimits::default());
}

/// Prepare a child process group with PDEATHSIG (Linux), RLIMIT_CORE=0, and
/// configured file/CPU limits. Never exposes a journal lock FD to the child.
pub fn prepare_bounded(cmd: &mut Command, _lock: Option<File>, limits: ProcessLimits) {
    prepare_child(cmd, None, None, limits);
}

fn prepare_child(
    cmd: &mut Command,
    live_write_fd: Option<RawFd>,
    handshake: Option<(RawFd, RawFd)>,
    limits: ProcessLimits,
) {
    prepare_child_inner(cmd, live_write_fd, handshake, limits, None);
}

#[cfg(target_os = "linux")]
struct LinuxPinnedExec {
    exe_fd: RawFd,
    argv_ptrs: Vec<*const libc::c_char>,
    envp_ptrs: Vec<*const libc::c_char>,
}

#[cfg(target_os = "linux")]
// SAFETY: pointers reference NUL-terminated CStrings kept alive on the spawning thread
// until after `cmd.spawn()` completes; `pre_exec` runs only in the forked child.
unsafe impl Send for LinuxPinnedExec {}
#[cfg(target_os = "linux")]
unsafe impl Sync for LinuxPinnedExec {}

#[cfg(not(target_os = "linux"))]
struct LinuxPinnedExec;

fn prepare_child_inner(
    cmd: &mut Command,
    live_write_fd: Option<RawFd>,
    handshake: Option<(RawFd, RawFd)>,
    limits: ProcessLimits,
    pinned_exec: Option<LinuxPinnedExec>,
) {
    cmd.process_group(0);
    #[cfg(target_os = "linux")]
    let parent = std::process::id() as i32;
    #[cfg(not(target_os = "linux"))]
    let _ = &pinned_exec;
    // SAFETY: only async-signal-safe syscalls between fork and exec.
    // The journal worker.lock stays FD_CLOEXEC and is never inherited.
    unsafe {
        cmd.pre_exec(move || {
            if let Some(fd) = live_write_fd {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            #[cfg(target_os = "linux")]
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 || libc::getppid() != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
            }
            // Disable core dumps to prevent CAD/program memory leakage on crashes.
            let no_core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            if libc::setrlimit(libc::RLIMIT_CORE, &no_core) != 0 {
                return Err(std::io::Error::last_os_error());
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
            // Report our PID to the trusted monitor and wait for its 'G' gate byte
            // BEFORE execve() so no untrusted binary can ever run before the monitor
            // has armed kqueue/pidfd on this exact PID and verified supervisor liveness.
            // Both ready_w and go_r are FD_CLOEXEC and also closed explicitly here.
            if let Some((ready_w, go_r)) = handshake {
                let my_pid = libc::getpid();
                let wrote = write_all_raw(ready_w, &my_pid.to_le_bytes());
                let _ = libc::close(ready_w);
                if !wrote {
                    let _ = libc::close(go_r);
                    libc::_exit(127);
                }
                let mut gate = [0u8; 1];
                let got = read_exact_raw(go_r, &mut gate);
                let _ = libc::close(go_r);
                if got != 1 || gate[0] != b'G' {
                    libc::_exit(127);
                }
            }
            #[cfg(target_os = "linux")]
            if let Some(ref pexec) = pinned_exec {
                let _ = pin_fs::execveat_empty_path(
                    pexec.exe_fd,
                    pexec.argv_ptrs.as_ptr(),
                    pexec.envp_ptrs.as_ptr(),
                );
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn make_cloexec_pipe() -> crate::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    #[cfg(target_os = "linux")]
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(target_os = "macos")]
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if rc != 0 {
        return Err("engine_unavailable");
    }
    // SAFETY: pipe succeeded and returned two newly owned descriptors.
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    #[cfg(target_os = "macos")]
    {
        for fd in [r.as_raw_fd(), w.as_raw_fd()] {
            // SAFETY: fd is a valid owned pipe descriptor.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err("engine_unavailable");
            }
        }
    }
    Ok((r, w))
}

fn set_nonblocking(fd: RawFd) -> crate::Result<()> {
    // SAFETY: fcntl F_GETFL/F_SETFL on an open descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err("engine_unavailable");
        }
    }
    Ok(())
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

unsafe fn write_all_raw(fd: RawFd, data: &[u8]) -> bool {
    let mut off = 0;
    while off < data.len() {
        // SAFETY: caller ensures fd is valid and data slice is live.
        let n = unsafe { libc::write(fd, data[off..].as_ptr().cast(), data.len() - off) };
        if n > 0 {
            off += n as usize;
        } else if n < 0 && last_errno() == libc::EINTR {
            continue;
        } else {
            return false;
        }
    }
    true
}

unsafe fn read_exact_raw(fd: RawFd, buf: &mut [u8]) -> usize {
    let mut off = 0;
    while off < buf.len() {
        // SAFETY: caller ensures fd is valid and buf is writable.
        let n = unsafe { libc::read(fd, buf[off..].as_mut_ptr().cast(), buf.len() - off) };
        if n > 0 {
            off += n as usize;
        } else if n == 0 {
            break;
        } else if last_errno() == libc::EINTR {
            continue;
        } else {
            break;
        }
    }
    off
}

// Track supervisor-owned lock, socket, and pipe FDs in a lock-free table so
// forked trusted monitors close all other threads' locks, sockets, and pipes
// without ever calling close() on unrelated kernel-guarded FDs (e.g. Apple SQLite).
const MAX_TRACKED_FDS: usize = 256;
static TRACKED_FDS: [AtomicI32; MAX_TRACKED_FDS] = [const { AtomicI32::new(-1) }; MAX_TRACKED_FDS];

pub(crate) fn register_tracked_fd(fd: RawFd) {
    if fd <= 2 {
        return;
    }
    for slot in &TRACKED_FDS {
        if slot.compare_exchange(-1, fd, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return;
        }
    }
}

// Serialize fork() with closing any tracked FD so a concurrent fork() can never
// snapshot a stale FD number in TRACKED_FDS and close a newly-opened Apple SQLite
// GUARD_CLOSE descriptor (which would trigger XNU EXC_GUARD / SIGKILL).
static SPAWN_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn with_fork_lock<T>(f: impl FnOnce() -> T) -> T {
    let _guard = SPAWN_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    f()
}

pub(crate) fn close_tracked_file(file: File) {
    close_tracked_value(file);
}

pub(crate) fn close_tracked_value<T: AsRawFd>(val: T) {
    let _guard = SPAWN_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    unregister_tracked_fd(val.as_raw_fd());
    drop(val);
}

pub(crate) fn make_nonblocking_pipe() -> crate::Result<(OwnedFd, OwnedFd)> {
    with_fork_lock(|| {
        let (r, w) = make_cloexec_pipe()?;
        set_nonblocking(r.as_raw_fd())?;
        set_nonblocking(w.as_raw_fd())?;
        register_tracked_fd(r.as_raw_fd());
        register_tracked_fd(w.as_raw_fd());
        Ok((r, w))
    })
}

fn close_tracked_fd(fd: OwnedFd, track: TrackedFd) {
    let _guard = SPAWN_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    drop(track);
    drop(fd);
}

fn unregister_tracked_fd(fd: RawFd) {
    if fd <= 2 {
        return;
    }
    for slot in &TRACKED_FDS {
        if slot.compare_exchange(fd, -1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            return;
        }
    }
}

/// Reopen an existing file descriptor as a brand-new independent open file description
/// (`O_RDONLY | O_CLOEXEC | O_NOFOLLOW`) so its `flock(LOCK_SH)` is never shared with
/// any previously forked monitor or parent handle. Must be called under `SPAWN_LOCK`.
fn reopen_independent_ro(file: &File) -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CStr;
        use std::os::unix::ffi::OsStrExt;
        let mut buf = [0u8; libc::PATH_MAX as usize];
        // SAFETY: F_GETPATH writes a NUL-terminated path into a PATH_MAX buffer.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) } == 0
            && let Ok(cstr) = CStr::from_bytes_until_nul(&buf)
        {
            let path = Path::new(std::ffi::OsStr::from_bytes(cstr.to_bytes()));
            if let Ok(fresh) = File::options().read(true).custom_flags(libc::O_NOFOLLOW).open(path) {
                return Some(fresh);
            }
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let proc_path = format!("/proc/self/fd/{}", file.as_raw_fd());
        File::options().read(true).open(&proc_path).ok()
    }
}

struct TrackedFd(RawFd);
impl TrackedFd {
    fn new(fd: RawFd) -> Self {
        register_tracked_fd(fd);
        Self(fd)
    }
}
impl Drop for TrackedFd {
    fn drop(&mut self) {
        unregister_tracked_fd(self.0);
    }
}

/// Async-signal-safe FD sanitization for the forked trusted monitor process.
/// Redirects 0..=2 to /dev/null and closes all tracked supervisor lock/pipe FDs
/// other than this monitor's own kept descriptors.
unsafe fn monitor_sanitize_fds(
    kept_fds: &[RawFd],
    close_fds: &[RawFd],
    dev_null_fd: RawFd,
) {
    unsafe {
        if dev_null_fd >= 0 {
            for std_fd in 0..=2 {
                if dev_null_fd != std_fd {
                    let _ = libc::dup2(dev_null_fd, std_fd);
                }
            }
            if dev_null_fd > 2 {
                let _ = libc::close(dev_null_fd);
            }
        }
        let is_kept = |fd: RawFd| fd <= 2 || kept_fds.iter().any(|&k| k >= 0 && k == fd);
        for &fd in close_fds {
            if !is_kept(fd) {
                let _ = libc::close(fd);
            }
        }
        for slot in &TRACKED_FDS {
            let fd = slot.load(Ordering::Acquire);
            if fd > 2 && !is_kept(fd) {
                let _ = libc::close(fd);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WatchdogRead {
    Byte(u8),
    Eof,
    WouldBlock,
    Err,
}

/// Async-signal-safe non-blocking 1-byte watchdog read that retries strictly on `EINTR`
/// so an interrupted read is never misclassified as abrupt supervisor death (`SIGKILL`).
unsafe fn read_watchdog_nonblocking(fd: RawFd) -> WatchdogRead {
    let mut b = [0u8; 1];
    loop {
        // SAFETY: caller owns an open non-blocking descriptor `fd` and `b` is writable.
        let r = unsafe { libc::read(fd, b.as_mut_ptr().cast(), 1) };
        if r == 1 {
            return WatchdogRead::Byte(b[0]);
        }
        if r == 0 {
            return WatchdogRead::Eof;
        }
        let err = last_errno();
        if err == libc::EINTR {
            continue;
        }
        if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
            return WatchdogRead::WouldBlock;
        }
        return WatchdogRead::Err;
    }
}

/// Pure async-signal-safe trusted monitor process.
/// Owns LOCK_SH on active.lock (never worker.lock, never passed to the untrusted child),
/// kills the child process group immediately on abrupt supervisor death, and holds
/// active.lock until both the child and every descendant holding the liveness pipe exit.
unsafe fn run_monitor_child(
    wd_r: RawFd,
    ready_r: RawFd,
    ack_w: RawFd,
    go_w: RawFd,
    live_r: RawFd,
    fence_fd: RawFd,
    dev_null_fd: RawFd,
    parent_pipe_fds: [RawFd; 5],
) -> ! {
    unsafe {
        let _ = libc::setpgid(0, 0);
        // Monitor lifecycle is governed solely by supervisor pipe `wd_r` (EOF / 'D') and
        // child/descendant exit. Ignoring SIGPIPE/SIGTERM/SIGINT/SIGHUP prevents external
        // signals from terminating the monitor prematurely (dropping active.lock early) or
        // running an inherited supervisor shutdown handler inside the monitor process.
        let _ = libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        let _ = libc::signal(libc::SIGTERM, libc::SIG_IGN);
        let _ = libc::signal(libc::SIGINT, libc::SIG_IGN);
        let _ = libc::signal(libc::SIGHUP, libc::SIG_IGN);
        let kept = [wd_r, ready_r, ack_w, go_w, live_r, fence_fd];
        monitor_sanitize_fds(&kept, &parent_pipe_fds, dev_null_fd);

        // Tell supervisor that parent FDs are closed and monitor owns the LOCK_SH fence.
        if !write_all_raw(ack_w, b"R") {
            let _ = libc::close(go_w);
            libc::_exit(0);
        }

        // Wait for the newly forked child's pre_exec to report its own PID.
        let mut pid_bytes = [0u8; 4];
        let got = read_exact_raw(ready_r, &mut pid_bytes);
        let _ = libc::close(ready_r);
        if got < 4 {
            // Supervisor died or spawn failed before child pre_exec reported its PID.
            // Close go_w FIRST so any racing child pre_exec exits before execve().
            let _ = libc::close(go_w);
            let mut discard = [0u8; 256];
            loop {
                let n = libc::read(live_r, discard.as_mut_ptr().cast(), discard.len());
                if n == 0 || (n < 0 && last_errno() != libc::EINTR) {
                    break;
                }
            }
            libc::_exit(0);
        }

        let child_pid = i32::from_le_bytes(pid_bytes);
        if child_pid <= 1 {
            let _ = libc::close(go_w);
            libc::_exit(0);
        }

        // Make wd_r and live_r non-blocking for clean draining in the event loop.
        for fd in [wd_r, live_r] {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        let mut supervisor_done = false;
        let mut child_exited = false;
        let mut live_eof = false;

        // Check whether supervisor already died/aborted before we release the child's
        // execve() gate on go_w.
        let release_gate = |supervisor_done: &mut bool, child_exited: &mut bool| {
            match read_watchdog_nonblocking(wd_r) {
                WatchdogRead::WouldBlock => {
                    // Supervisor is alive: unblock child execve() and ack arming.
                    let _ = write_all_raw(go_w, b"G");
                    let _ = libc::close(go_w);
                    let _ = write_all_raw(ack_w, b"K");
                    let _ = libc::close(ack_w);
                }
                WatchdogRead::Byte(b'D') => {
                    // Supervisor explicitly aborted cleanly during spawn.
                    let _ = libc::close(go_w);
                    let _ = libc::close(ack_w);
                    *supervisor_done = true;
                    *child_exited = true;
                    let _ = libc::close(wd_r);
                }
                WatchdogRead::Byte(_) | WatchdogRead::Eof | WatchdogRead::Err => {
                    // Supervisor died or aborted during spawn: close go_w without 'G' so
                    // pre_exec exits without execve(), and SIGKILL the process group.
                    let _ = libc::close(go_w);
                    let _ = libc::close(ack_w);
                    *supervisor_done = true;
                    let _ = libc::close(wd_r);
                    if !*child_exited {
                        let _ = libc::kill(-child_pid, libc::SIGKILL);
                        let _ = libc::kill(child_pid, libc::SIGKILL);
                    }
                }
            }
        };

        #[cfg(target_os = "macos")]
        {
            let kq = libc::kqueue();
            if kq < 0 {
                let _ = libc::close(go_w);
                let _ = write_all_raw(ack_w, b"E");
                libc::_exit(1);
            }
            let proc_ev = libc::kevent {
                ident: child_pid as usize,
                filter: libc::EVFILT_PROC,
                flags: libc::EV_ADD | libc::EV_ONESHOT | libc::EV_RECEIPT,
                fflags: libc::NOTE_EXIT,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            let mut receipt = libc::kevent {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            let rc = loop {
                let r = libc::kevent(kq, &proc_ev, 1, &mut receipt, 1, std::ptr::null());
                if r < 0 && last_errno() == libc::EINTR {
                    continue;
                }
                break r;
            };
            if rc < 0 {
                if last_errno() == libc::ESRCH {
                    child_exited = true;
                } else {
                    let _ = libc::close(go_w);
                    let _ = write_all_raw(ack_w, b"E");
                    libc::_exit(1);
                }
            } else if rc == 1 && (receipt.flags & libc::EV_ERROR) != 0 && receipt.data != 0 {
                if receipt.data == libc::ESRCH as isize {
                    child_exited = true;
                } else {
                    let _ = libc::close(go_w);
                    let _ = write_all_raw(ack_w, b"E");
                    libc::_exit(1);
                }
            }

            let read_evs = [
                libc::kevent {
                    ident: wd_r as usize,
                    filter: libc::EVFILT_READ,
                    flags: libc::EV_ADD,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                },
                libc::kevent {
                    ident: live_r as usize,
                    filter: libc::EVFILT_READ,
                    flags: libc::EV_ADD,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                },
            ];
            loop {
                let r = libc::kevent(kq, read_evs.as_ptr(), 2, std::ptr::null_mut(), 0, std::ptr::null());
                if r < 0 && last_errno() == libc::EINTR {
                    continue;
                }
                break;
            }

            // Arm confirmed: release child execve() gate only if supervisor is alive.
            release_gate(&mut supervisor_done, &mut child_exited);

            let mut events = [libc::kevent {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            }; 4];

            while !(supervisor_done && child_exited && live_eof) {
                let poll_ts = libc::timespec { tv_sec: 0, tv_nsec: 25_000_000 };
                let timeout_ptr = if supervisor_done && !child_exited {
                    &poll_ts as *const libc::timespec
                } else {
                    std::ptr::null()
                };
                let n = libc::kevent(kq, std::ptr::null(), 0, events.as_mut_ptr(), 4, timeout_ptr);
                if n < 0 {
                    if last_errno() == libc::EINTR {
                        continue;
                    }
                    break;
                }
                if n == 0 && supervisor_done && !child_exited {
                    // Safety net: if EVFILT_PROC was missed after supervisor-loss SIGKILL,
                    // confirm child exit via kill(pid, 0) == ESRCH so active.lock never wedges.
                    if libc::kill(child_pid, 0) < 0 && last_errno() == libc::ESRCH {
                        child_exited = true;
                    }
                    continue;
                }
                for ev in &events[..n as usize] {
                    if ev.filter == libc::EVFILT_PROC {
                        child_exited = true;
                    } else if ev.filter == libc::EVFILT_READ && ev.ident == wd_r as usize {
                        if !supervisor_done {
                            match read_watchdog_nonblocking(wd_r) {
                                WatchdogRead::Byte(b'D') => {
                                    // Clean handoff: supervisor already killed -child_pid and reaped child.
                                    supervisor_done = true;
                                    child_exited = true;
                                    let _ = libc::close(wd_r);
                                }
                                WatchdogRead::WouldBlock => {}
                                WatchdogRead::Byte(_) | WatchdogRead::Eof | WatchdogRead::Err => {
                                    // Abrupt supervisor death: kill child process group while unreaped/alive.
                                    supervisor_done = true;
                                    let _ = libc::close(wd_r);
                                    if !child_exited {
                                        let _ = libc::kill(-child_pid, libc::SIGKILL);
                                        let _ = libc::kill(child_pid, libc::SIGKILL);
                                    }
                                }
                            }
                        }
                    } else if ev.filter == libc::EVFILT_READ && ev.ident == live_r as usize {
                        if !live_eof {
                            let mut discard = [0u8; 256];
                            loop {
                                let r = libc::read(live_r, discard.as_mut_ptr().cast(), discard.len());
                                if r > 0 {
                                    continue;
                                }
                                if r == 0 {
                                    live_eof = true;
                                    let _ = libc::close(live_r);
                                    break;
                                }
                                let err = last_errno();
                                if err == libc::EINTR {
                                    continue;
                                }
                                if err == libc::EAGAIN {
                                    break;
                                }
                                live_eof = true;
                                let _ = libc::close(live_r);
                                break;
                            }
                        }
                    }
                }
            }
            let _ = libc::close(kq);
        }

        #[cfg(target_os = "linux")]
        {
            let pidfd = libc::syscall(libc::SYS_pidfd_open, child_pid, 0u32) as RawFd;
            if pidfd < 0 && last_errno() == libc::ESRCH {
                child_exited = true;
            }
            release_gate(&mut supervisor_done, &mut child_exited);

            let mut pidfd_open = pidfd >= 0;
            while !(supervisor_done && child_exited && live_eof) {
                let mut pfds = [libc::pollfd { fd: -1, events: 0, revents: 0 }; 3];
                let mut count = 0usize;
                let mut idx_wd = usize::MAX;
                let mut idx_live = usize::MAX;
                let mut idx_pid = usize::MAX;
                if !supervisor_done {
                    idx_wd = count;
                    pfds[count] = libc::pollfd { fd: wd_r, events: libc::POLLIN, revents: 0 };
                    count += 1;
                }
                if !live_eof {
                    idx_live = count;
                    pfds[count] = libc::pollfd { fd: live_r, events: libc::POLLIN, revents: 0 };
                    count += 1;
                }
                if !child_exited && pidfd_open {
                    idx_pid = count;
                    pfds[count] = libc::pollfd { fd: pidfd, events: libc::POLLIN, revents: 0 };
                    count += 1;
                }
                let timeout = if !child_exited && !pidfd_open { 20 } else { -1 };
                let n = libc::poll(pfds.as_mut_ptr(), count as libc::nfds_t, timeout);
                if n < 0 {
                    if last_errno() == libc::EINTR {
                        continue;
                    }
                    break;
                }
                if idx_pid != usize::MAX && (pfds[idx_pid].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                    child_exited = true;
                    let _ = libc::close(pidfd);
                    pidfd_open = false;
                } else if !child_exited && !pidfd_open {
                    if libc::kill(child_pid, 0) < 0 && last_errno() == libc::ESRCH {
                        child_exited = true;
                    }
                }
                if idx_wd != usize::MAX && pfds[idx_wd].revents != 0 {
                    match read_watchdog_nonblocking(wd_r) {
                        WatchdogRead::Byte(b'D') => {
                            supervisor_done = true;
                            child_exited = true;
                            let _ = libc::close(wd_r);
                        }
                        WatchdogRead::WouldBlock => {}
                        WatchdogRead::Byte(_) | WatchdogRead::Eof | WatchdogRead::Err => {
                            supervisor_done = true;
                            let _ = libc::close(wd_r);
                            if !child_exited {
                                let _ = libc::kill(-child_pid, libc::SIGKILL);
                                let _ = libc::kill(child_pid, libc::SIGKILL);
                            }
                        }
                    }
                }
                if idx_live != usize::MAX && pfds[idx_live].revents != 0 {
                    let mut discard = [0u8; 256];
                    loop {
                        let r = libc::read(live_r, discard.as_mut_ptr().cast(), discard.len());
                        if r > 0 {
                            continue;
                        }
                        if r == 0 {
                            live_eof = true;
                            let _ = libc::close(live_r);
                            break;
                        }
                        let err = last_errno();
                        if err == libc::EINTR {
                            continue;
                        }
                        if err == libc::EAGAIN {
                            break;
                        }
                        live_eof = true;
                        let _ = libc::close(live_r);
                        break;
                    }
                }
            }
            if pidfd_open {
                let _ = libc::close(pidfd);
            }
        }

        libc::_exit(0);
    }
}

struct MonitorHandle {
    pid: libc::pid_t,
    wd_w: Option<OwnedFd>,
    _wd_track: Option<TrackedFd>,
}

impl MonitorHandle {
    fn finish_clean(mut self) -> libc::c_int {
        if let Some(wd) = self.wd_w.take() {
            // SAFETY: wd is a valid owned write pipe to monitor.
            unsafe {
                let _ = write_all_raw(wd.as_raw_fd(), b"D");
            }
            if let Some(track) = self._wd_track.take() {
                close_tracked_fd(wd, track);
            }
        }
        self._wd_track.take();
        self.reap()
    }

    fn abort_inside_spawn_lock(mut self) {
        // Called while SPAWN_LOCK is already held by run_monitored (after ready_w/go_r/live_w
        // have been dropped so monitor sees EOF or clean 'D' immediately).
        if let Some(wd) = self.wd_w.take() {
            // SAFETY: wd is a valid owned write pipe to monitor.
            unsafe {
                let _ = write_all_raw(wd.as_raw_fd(), b"D");
            }
            self._wd_track.take();
            drop(wd);
        } else {
            self._wd_track.take();
        }
        let _ = self.reap();
    }

    fn reap(&mut self) -> libc::c_int {
        let mut status: libc::c_int = 0;
        if self.pid > 0 {
            loop {
                // SAFETY: self.pid is a direct child of this process.
                let rc = unsafe { libc::waitpid(self.pid, &mut status, 0) };
                if rc < 0 && last_errno() == libc::EINTR {
                    continue;
                }
                break;
            }
            self.pid = -1;
        }
        status
    }
}

impl Drop for MonitorHandle {
    fn drop(&mut self) {
        if let Some(wd) = self.wd_w.take() {
            if let Some(track) = self._wd_track.take() {
                // Only lock if not already held (abort_inside_spawn_lock already took wd_w).
                close_tracked_fd(wd, track);
            }
        } else {
            self._wd_track.take();
        }
        self.reap();
    }
}

/// Non-blocking zombie check for a direct unreaped child (`waitid(WEXITED | WNOWAIT | WNOHANG)`).
/// Prevents a missed Darwin `EVFILT_PROC NOTE_EXIT` from stalling until the full wall-clock deadline.
#[cfg(target_os = "macos")]
fn child_exited_nowait(pid: i32) -> bool {
    // SAFETY: zero-initialized siginfo_t populated by POSIX waitid.
    let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: pid is our direct unreaped child; WNOWAIT preserves zombie state.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut si,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if rc < 0 && last_errno() == libc::EINTR {
            continue;
        }
        if rc == 0 {
            return si.si_pid == pid;
        }
        return last_errno() == libc::ECHILD;
    }
}

/// Wait for an unreaped child PID using Darwin kqueue (EVFILT_PROC NOTE_EXIT) or
/// Linux pidfd + poll, checking cancellation, wall-clock deadline, and optional
/// macOS process-tree physical footprint ceiling without try_wait polling.
fn wait_child_event(
    pid: i32,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
    max_rss_bytes: Option<u64>,
    peak_rss_bytes: &mut u64,
) -> crate::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let check_rss = |peak: &mut u64| -> crate::Result<()> {
            if let Some(limit) = max_rss_bytes
                && limit > 0
            {
                let rss = sandbox_macos::process_tree_phys_footprint(pid);
                if rss > *peak {
                    *peak = rss;
                }
                if rss > limit {
                    return Err("memory_limit");
                }
            }
            Ok(())
        };

        // SAFETY: kqueue(2) creates a new kernel event queue owned here.
        let kq = unsafe { libc::kqueue() };
        if kq < 0 {
            return Err("engine_unavailable");
        }
        // SAFETY: kq is valid and wrapped in OwnedFd for guaranteed cleanup.
        let kq = unsafe { OwnedFd::from_raw_fd(kq) };
        let change = libc::kevent {
            ident: pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ONESHOT | libc::EV_RECEIPT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let mut receipt = libc::kevent {
            ident: 0,
            filter: 0,
            flags: 0,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: change and receipt are valid single kevent structs.
        let rc = loop {
            let r = unsafe { libc::kevent(kq.as_raw_fd(), &change, 1, &mut receipt, 1, std::ptr::null()) };
            if r < 0 && last_errno() == libc::EINTR {
                continue;
            }
            break r;
        };
        if rc < 0 {
            return if last_errno() == libc::ESRCH { Ok(()) } else { Err("engine_unavailable") };
        }
        if rc == 1 && (receipt.flags & libc::EV_ERROR) != 0 && receipt.data != 0 {
            return if receipt.data == libc::ESRCH as isize { Ok(()) } else { Err("engine_unavailable") };
        }
        if child_exited_nowait(pid) {
            return Ok(());
        }

        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err("cancelled");
            }
            check_rss(peak_rss_bytes)?;
            let now = Instant::now();
            if now >= deadline {
                return Err("deadline");
            }
            let step = (deadline - now).min(Duration::from_millis(25));
            let ts = libc::timespec {
                tv_sec: step.as_secs() as libc::time_t,
                tv_nsec: step.subsec_nanos() as libc::c_long,
            };
            let mut ev = libc::kevent {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            // SAFETY: kq is open and ev/ts are valid stack storage.
            let n = unsafe { libc::kevent(kq.as_raw_fd(), std::ptr::null(), 0, &mut ev, 1, &ts) };
            if n > 0 {
                if (ev.flags & libc::EV_ERROR) != 0 {
                    if ev.data == libc::ESRCH as isize {
                        return Ok(());
                    }
                    return Err("engine_unavailable");
                }
                if ev.filter == libc::EVFILT_PROC
                    && ev.ident == pid as usize
                    && (ev.fflags & libc::NOTE_EXIT) != 0
                {
                    return Ok(());
                }
                continue;
            }
            if n == 0 && child_exited_nowait(pid) {
                return Ok(());
            }
            if n < 0 && last_errno() != libc::EINTR {
                return Err("engine_unavailable");
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let _ = (max_rss_bytes, peak_rss_bytes);
        // SAFETY: pidfd_open returns a new owned fd or -1.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) as RawFd };
        if raw < 0 {
            if last_errno() == libc::ESRCH {
                return Ok(());
            }
            // Fallback for kernels without pidfd_open: waitid(WNOWAIT | WNOHANG).
            loop {
                if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                    return Err("cancelled");
                }
                if Instant::now() >= deadline {
                    return Err("deadline");
                }
                let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
                let rc = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        pid as libc::id_t,
                        &mut si,
                        libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
                    )
                };
                if rc == 0 && unsafe { si.si_pid() } == pid {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        // SAFETY: raw is a valid newly opened pidfd.
        let pidfd = unsafe { OwnedFd::from_raw_fd(raw) };
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err("cancelled");
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("deadline");
            }
            let step_ms = (deadline - now).min(Duration::from_millis(25)).as_millis().clamp(1, i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: pfd is a valid pollfd referencing pidfd.
            let n = unsafe { libc::poll(&mut pfd, 1, step_ms) };
            if n > 0 {
                return Ok(());
            }
            if n < 0 && last_errno() != libc::EINTR {
                return Err("engine_unavailable");
            }
        }
    }
}

fn spawn_drain(
    mut stream: impl Read + Send + 'static,
    limit: usize,
    detect_overflow: bool,
) -> std::thread::JoinHandle<Vec<u8>> {
    let take_cap = if detect_overflow { limit.saturating_add(1) } else { limit };
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stream.by_ref().take(take_cap as u64).read_to_end(&mut buf);
        let _ = std::io::copy(&mut stream, &mut std::io::sink());
        buf
    })
}

/// Run an untrusted command under the trusted process monitor:
/// - Journal worker.lock is NEVER inherited by the child (kept FD_CLOEXEC in supervisor).
/// - Trusted monitor owns LOCK_SH on the read-only `active.lock` fence until the child
///   and all descendants exit (even if the supervisor dies abruptly via SIGKILL).
/// - Uses kernel event notification (Darwin kqueue / Linux pidfd) with zero try_wait polling.
/// - Sends SIGKILL to the child's process group BEFORE reaping the child (eliminating both
///   PID-reuse races and orphan grandchildren on normal exit, cancel, or timeout).
/// - Sets RLIMIT_CORE=0 plus configured file/CPU limits.
pub fn run_monitored(
    cmd: &mut Command,
    timeout_secs: u64,
    cancel: Option<&AtomicBool>,
    fence: Option<File>,
    limits: ProcessLimits,
    capture: OutputCapture,
) -> crate::Result<MonitoredOutput> {
    run_monitored_detailed(cmd, timeout_secs, cancel, fence, limits, capture).map_err(|f| f.code)
}

/// Same as `run_monitored`, returning a structured `MonitorFailure` (with full
/// `MonitorDiagnostics`, child status if reaped, and captured stdout/stderr tails) on
/// `deadline`, `cancelled`, `memory_limit`, or `resource_limit` errors.
pub fn run_monitored_detailed(
    cmd: &mut Command,
    timeout_secs: u64,
    cancel: Option<&AtomicBool>,
    fence: Option<File>,
    limits: ProcessLimits,
    capture: OutputCapture,
) -> std::result::Result<MonitoredOutput, MonitorFailure> {
    let max_rss_bytes = std::env::var("HIRAM_CHILD_MAX_RSS_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0);
    run_monitored_with_options_detailed(
        cmd,
        timeout_secs,
        cancel,
        fence,
        MonitorOptions { limits, max_rss_bytes, stdin_bytes: None },
        capture,
    )
}

/// Run an untrusted command under the trusted process monitor with extended options
/// (macOS process-tree RSS watchdog limit and optional piped stdin bytes).
pub fn run_monitored_with_options(
    cmd: &mut Command,
    timeout_secs: u64,
    cancel: Option<&AtomicBool>,
    fence: Option<File>,
    options: MonitorOptions,
    capture: OutputCapture,
) -> crate::Result<MonitoredOutput> {
    run_monitored_with_options_detailed(cmd, timeout_secs, cancel, fence, options, capture)
        .map_err(|f| f.code)
}

/// Same as `run_monitored_with_options`, returning a structured `MonitorFailure` on error.
pub fn run_monitored_with_options_detailed(
    cmd: &mut Command,
    timeout_secs: u64,
    cancel: Option<&AtomicBool>,
    fence: Option<File>,
    options: MonitorOptions,
    capture: OutputCapture,
) -> std::result::Result<MonitoredOutput, MonitorFailure> {
    run_monitored_inner(cmd, timeout_secs, cancel, fence, options, capture, None)
}

/// Run a startup-pinned executable (`pin_fs::PinnedExecutable`) under the trusted
/// process monitor with zero per-job binary re-hashing (`PINS`):
/// - Verifies `pinned.verify_unchanged()` (`fstat` + `stat` + `fs-verity`) before launch.
/// - On macOS: cross-checks `csops(CS_OPS_CDHASH)` against the startup CDHash.
/// - On Linux: executes directly from `pinned.raw_fd()` via `execveat(AT_EMPTY_PATH)`
///   with zero post-startup path lookup.
#[allow(clippy::too_many_arguments)]
pub fn run_monitored_pinned_exec(
    pinned: &pin_fs::PinnedExecutable,
    arg0: &str,
    args: &[String],
    cwd: &Path,
    envs: &[(&str, String)],
    timeout_secs: u64,
    cancel: Option<&AtomicBool>,
    fence: Option<File>,
    limits: ProcessLimits,
    capture: OutputCapture,
) -> crate::Result<MonitoredOutput> {
    pinned.verify_unchanged().map_err(|_| "invalid_pack")?;
    #[cfg(target_os = "macos")]
    if let Some(expected_cdhash) = pinned.cdhash()
        && pin_fs::current_process_cdhash().as_deref() != Some(expected_cdhash)
    {
        return Err("invalid_pack");
    }

    let max_rss_bytes = std::env::var("HIRAM_CHILD_MAX_RSS_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0);
    let options = MonitorOptions { limits, max_rss_bytes, stdin_bytes: None };

    let mut cmd = Command::new(pinned.path());
    cmd.arg0(arg0).env_clear().current_dir(cwd).stdin(Stdio::null());

    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        let mut argv_storage = Vec::with_capacity(args.len() + 1);
        argv_storage.push(CString::new(arg0).map_err(|_| "bad_arguments")?);
        for a in args {
            argv_storage.push(CString::new(a.as_str()).map_err(|_| "bad_arguments")?);
        }
        let mut argv_ptrs: Vec<*const libc::c_char> =
            argv_storage.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let mut envp_storage = Vec::with_capacity(envs.len());
        for (k, v) in envs {
            envp_storage.push(CString::new(format!("{k}={v}")).map_err(|_| "bad_arguments")?);
        }
        let mut envp_ptrs: Vec<*const libc::c_char> =
            envp_storage.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());

        let res = run_monitored_inner(
            &mut cmd,
            timeout_secs,
            cancel,
            fence,
            options,
            capture,
            Some(LinuxPinnedExec { exe_fd: pinned.raw_fd(), argv_ptrs, envp_ptrs }),
        )
        .map_err(|f| f.code);
        drop(argv_storage);
        drop(envp_storage);
        res
    }

    #[cfg(not(target_os = "linux"))]
    {
        cmd.args(args);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        run_monitored_inner(&mut cmd, timeout_secs, cancel, fence, options, capture, None)
            .map_err(|f| f.code)
    }
}

fn run_monitored_inner(
    cmd: &mut Command,
    timeout_secs: u64,
    cancel: Option<&AtomicBool>,
    fence: Option<File>,
    options: MonitorOptions,
    capture: OutputCapture,
    pinned_exec: Option<LinuxPinnedExec>,
) -> std::result::Result<MonitoredOutput, MonitorFailure> {
    let lock_fence_present = fence.is_some();
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(MonitorFailure::simple("cancelled", lock_fence_present));
    }
    if timeout_secs == 0 {
        return Err(MonitorFailure::simple("deadline", lock_fence_present));
    }
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let limits = options.limits;
    let stdin_payload = options.stdin_bytes;

    // Serialize pipe creation + fresh LOCK_SH fence open + monitor fork + child spawn
    // + pid/armed handshake across threads so no concurrent monitor can inherit another
    // job's fence OFD or transient ready_w/ack_r pipe ends, and TRACKED_FDS stays
    // atomically consistent with fork().
    let (monitor, monitor_pid, mut child, pid, armed_ok, lock_fence_reopened) = {
        let _spawn_guard = SPAWN_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let reopened = fence.as_ref().and_then(reopen_independent_ro);
        let lock_fence_reopened = reopened.is_some();
        let fresh_fence = reopened.or(fence);
        let fence_raw = fresh_fence.as_ref().map_or(-1, AsRawFd::as_raw_fd);
        if fence_raw >= 0 {
            loop {
                // SAFETY: fence_raw is a valid owned file descriptor.
                if unsafe { libc::flock(fence_raw, libc::LOCK_SH) } == 0 {
                    break;
                }
                if last_errno() != libc::EINTR {
                    return Err(MonitorFailure::simple("spool_locked", lock_fence_present));
                }
            }
        }
        let map_simple = |code| MonitorFailure::simple(code, lock_fence_present);
        let (wd_r, wd_w) = make_cloexec_pipe().map_err(map_simple)?;
        let (ready_r, ready_w) = make_cloexec_pipe().map_err(map_simple)?;
        let (ack_r, ack_w) = make_cloexec_pipe().map_err(map_simple)?;
        let (go_r, go_w) = make_cloexec_pipe().map_err(map_simple)?;
        let (live_r, live_w) = make_cloexec_pipe().map_err(map_simple)?;
        let dev_null = File::options()
            .read(true)
            .write(true)
            .open("/dev/null")
            .map_err(|_| MonitorFailure::simple("engine_unavailable", lock_fence_present))?;
        let wd_track = TrackedFd::new(wd_w.as_raw_fd());

        // SAFETY: fork() followed immediately in the child by run_monitor_child(), which
        // invokes only async-signal-safe syscalls and terminates with _exit().
        let monitor_pid = unsafe { libc::fork() };
        if monitor_pid < 0 {
            return Err(MonitorFailure::simple("engine_unavailable", lock_fence_present));
        }
        if monitor_pid == 0 {
            // SAFETY: in newly forked child; never returns.
            unsafe {
                run_monitor_child(
                    wd_r.as_raw_fd(),
                    ready_r.as_raw_fd(),
                    ack_w.as_raw_fd(),
                    go_w.as_raw_fd(),
                    live_r.as_raw_fd(),
                    fence_raw,
                    dev_null.as_raw_fd(),
                    [
                        wd_w.as_raw_fd(),
                        ready_w.as_raw_fd(),
                        ack_r.as_raw_fd(),
                        go_r.as_raw_fd(),
                        live_w.as_raw_fd(),
                    ],
                )
            }
        }

        // Drop supervisor's copy of monitor-side pipes and fresh_fence immediately while
        // SPAWN_LOCK is held so ONLY the trusted monitor owns this LOCK_SH OFD and go_w.
        drop(wd_r);
        drop(ready_r);
        drop(ack_w);
        drop(go_w);
        drop(live_r);
        drop(dev_null);
        drop(fresh_fence);

        let monitor = MonitorHandle {
            pid: monitor_pid,
            wd_w: Some(wd_w),
            _wd_track: Some(wd_track),
        };

        // Wait for monitor to finish closing parent FDs and confirm LOCK_SH handoff.
        let mut ready_ack = [0u8; 1];
        // SAFETY: ack_r is a valid owned pipe.
        let n_r = unsafe { read_exact_raw(ack_r.as_raw_fd(), &mut ready_ack) };
        if n_r != 1 || ready_ack[0] != b'R' {
            drop(ready_w);
            drop(go_r);
            drop(live_w);
            drop(ack_r);
            monitor.abort_inside_spawn_lock();
            return Err(MonitorFailure::simple("engine_unavailable", lock_fence_present));
        }

        prepare_child_inner(
            cmd,
            Some(live_w.as_raw_fd()),
            Some((ready_w.as_raw_fd(), go_r.as_raw_fd())),
            limits,
            pinned_exec,
        );
        if stdin_payload.is_some() {
            cmd.stdin(Stdio::piped());
        }
        cmd.stdout(if capture.stdout_max.is_some() { Stdio::piped() } else { Stdio::null() });
        cmd.stderr(if capture.stderr_max.is_some() { Stdio::piped() } else { Stdio::null() });

        let spawned = cmd.spawn();
        // Close ALL transient child handshake pipes inside SPAWN_LOCK so no concurrent
        // monitor fork() can ever inherit ready_w, go_r, live_w, or ack_r.
        drop(ready_w);
        drop(go_r);
        drop(live_w);

        let child = match spawned {
            Ok(c) => c,
            Err(_) => {
                drop(ack_r);
                monitor.abort_inside_spawn_lock();
                return Err(MonitorFailure::simple("engine_unavailable", lock_fence_present));
            }
        };
        let pid = child.id() as i32;

        // Read the 1-byte 'K' arming ack and close ack_r BEFORE releasing SPAWN_LOCK.
        // Any !armed_ok cleanup runs AFTER SPAWN_LOCK drops.
        let mut armed_ack = [0u8; 1];
        // SAFETY: ack_r is a valid owned pipe.
        let n_k = unsafe { read_exact_raw(ack_r.as_raw_fd(), &mut armed_ack) };
        let armed_ok = n_k == 1 && armed_ack[0] == b'K';
        drop(ack_r);
        (monitor, monitor_pid, child, pid, armed_ok, lock_fence_reopened)
    };

    if !armed_ok {
        kill_group(pid as u32);
        // SAFETY: pid is our direct unreaped child.
        unsafe {
            let _ = libc::kill(pid, libc::SIGKILL);
        }
        let status = child.wait().ok();
        let monitor_exit_status = monitor.finish_clean();
        return Err(MonitorFailure {
            code: "engine_unavailable",
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
            diagnostics: MonitorDiagnostics {
                child_pid: pid,
                monitor_pid,
                lock_fence_present,
                lock_fence_reopened,
                wait_outcome: "monitor_unarmed".to_owned(),
                post_reap_code: status.and_then(|s| s.code()),
                post_reap_signal: status.and_then(|s| s.signal()),
                monitor_exit_status,
                ..MonitorDiagnostics::default()
            },
        });
    }

    let child_start = Instant::now();
    let stdin_writer = stdin_payload.and_then(|payload| {
        child.stdin.take().map(|mut stdin| {
            std::thread::spawn(move || {
                let _ = stdin.write_all(&payload);
                drop(stdin);
            })
        })
    });
    let stdout_drain = capture
        .stdout_max
        .and_then(|limit| child.stdout.take().map(|s| spawn_drain(s, limit, capture.fail_on_stdout_overflow)));
    let stderr_drain =
        capture.stderr_max.and_then(|limit| child.stderr.take().map(|s| spawn_drain(s, limit, false)));

    let mut peak_rss_bytes = 0u64;
    let wait_res = wait_child_event(pid, deadline, cancel, options.max_rss_bytes, &mut peak_rss_bytes);
    let child_elapsed_ms = child_start.elapsed().as_millis().min(u64::MAX as u128) as u64;

    // If the child exited on its own (not cancel/timeout/memory_limit), wait with
    // WNOWAIT until the kernel has finalized the child into zombie state (without
    // reaping it!) so signaling the process group cannot race with exit1() and
    // overwrite its exit status.
    let mut pre_kill_waitid_rc = None;
    let mut pre_kill_waitid_errno = None;
    let mut pre_kill_si_code = None;
    let mut pre_kill_si_status = None;
    if wait_res.is_ok() {
        let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
        loop {
            // SAFETY: pid is our direct unreaped child; WNOWAIT preserves zombie state.
            let rc = unsafe {
                libc::waitid(libc::P_PID, pid as libc::id_t, &mut si, libc::WEXITED | libc::WNOWAIT)
            };
            if rc < 0 && last_errno() == libc::EINTR {
                continue;
            }
            pre_kill_waitid_rc = Some(rc);
            if rc < 0 {
                pre_kill_waitid_errno = Some(last_errno());
            } else {
                pre_kill_si_code = Some(si.si_code);
                #[cfg(target_os = "macos")]
                {
                    pre_kill_si_status = Some(si.si_status);
                }
                #[cfg(target_os = "linux")]
                {
                    // SAFETY: si_status() is valid when waitid(WEXITED) returns 0.
                    pre_kill_si_status = Some(unsafe { si.si_status() });
                }
            }
            break;
        }
    }

    if wait_res.is_err() {
        #[cfg(target_os = "macos")]
        if peak_rss_bytes == 0 {
            peak_rss_bytes = sandbox_macos::process_tree_phys_footprint(pid);
        }
    }

    // ALWAYS signal the child's dedicated process group BEFORE reaping `child`.
    // While `child` is unreaped, its PID/PGID cannot be recycled by the OS,
    // eliminating both PID-reuse signaling races and orphan grandchildren.
    kill_group(pid as u32);
    if wait_res.is_err() && pid > 1 {
        // SAFETY: pid is our direct unreaped child; direct SIGKILL covers any child
        // that changed process groups before hitting deadline/cancel/memory_limit.
        unsafe {
            let _ = libc::kill(pid, libc::SIGKILL);
        }
    }
    let status = child.wait().map_err(|_| "engine_failed");

    // Signal clean handoff and wait for monitor to confirm all descendants exited (live_r EOF).
    let monitor_start = Instant::now();
    let monitor_exit_status = monitor.finish_clean();
    let monitor_reap_ms = monitor_start.elapsed().as_millis().min(u64::MAX as u128) as u64;
    if let Some(h) = stdin_writer {
        let _ = h.join();
    }
    let stdout = stdout_drain.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr = stderr_drain.and_then(|h| h.join().ok()).unwrap_or_default();

    let wait_outcome = match wait_res {
        Ok(()) => "exited".to_owned(),
        Err(code) => code.to_owned(),
    };
    let status_opt = status.ok();
    let diagnostics = MonitorDiagnostics {
        child_pid: pid,
        monitor_pid,
        lock_fence_present,
        lock_fence_reopened,
        wait_outcome,
        pre_kill_waitid_rc,
        pre_kill_waitid_errno,
        pre_kill_si_code,
        pre_kill_si_status,
        post_reap_code: status_opt.and_then(|s| s.code()),
        post_reap_signal: status_opt.and_then(|s| s.signal()),
        monitor_exit_status,
        child_elapsed_ms,
        monitor_reap_ms,
        peak_rss_bytes,
    };
    if let Err(code) = wait_res {
        return Err(MonitorFailure { code, status: status_opt, stdout, stderr, diagnostics });
    }
    let Some(status) = status_opt else {
        return Err(MonitorFailure {
            code: "engine_failed",
            status: None,
            stdout,
            stderr,
            diagnostics,
        });
    };
    if capture.fail_on_stdout_overflow
        && let Some(max) = capture.stdout_max
        && stdout.len() > max
    {
        return Err(MonitorFailure {
            code: "resource_limit",
            status: Some(status),
            stdout,
            stderr,
            diagnostics,
        });
    }
    Ok(MonitoredOutput { status, stdout, stderr, diagnostics })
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
    cancel: Option<&AtomicBool>,
    lock: Option<File>,
    limits: ProcessLimits,
) -> crate::Result<(ExitStatus, Vec<u8>)> {
    let out = run_monitored(
        cmd,
        timeout_secs.max(1),
        cancel,
        lock,
        limits,
        OutputCapture::bounded_stdout(max_stdout),
    )?;
    Ok((out.status, out.stdout))
}

pub fn kill_group(pid: u32) {
    if pid > 1 {
        // SAFETY: caller ensures `pid` owns a dedicated, unreaped process group.
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::OpenOptionsExt;

    #[test]
    fn streaming_sha256_matches_vectors_across_chunk_boundaries() {
        assert_eq!(sha256(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let mut h = Sha256::new();
        h.update(b"a");
        h.update(b"");
        h.update(b"bc");
        assert_eq!(h.finalize(), sha256(b"abc"));
        let big = vec![0x5au8; 256 * 1024 + 17];
        let mut streamed = Sha256::new();
        for chunk in big.chunks(4093) {
            streamed.update(chunk);
        }
        assert_eq!(streamed.finalize(), sha256(&big));
    }

    #[test]
    fn monitor_sets_rlimit_core_zero_and_never_inherits_worker_lock() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let worker_lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(dir.path().join("worker.lock"))
            .unwrap();
        worker_lock.try_lock().unwrap();
        let active_lock_path = dir.path().join("active.lock");
        File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&active_lock_path)
            .unwrap();
        let active_ro = File::options().read(true).open(&active_lock_path).unwrap();

        let wl_fd = worker_lock.as_raw_fd();
        let script = format!(
            "ulimit -c; if [ -e /dev/fd/{wl_fd} ]; then echo LEAKED; else echo CLEAN; fi"
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]).stdin(Stdio::null());
        let out = run_monitored(
            &mut cmd,
            10,
            None,
            Some(active_ro),
            ProcessLimits::default(),
            OutputCapture::bounded_stdout(4096),
        )
        .unwrap();
        assert!(out.status.success(), "orphan test status={:?}", out.status);
        let text = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0].trim(), "0", "RLIMIT_CORE must be 0, got {text:?}");
        assert_eq!(lines[1].trim(), "CLEAN", "worker.lock leaked to child: {text:?}");

        // After clean exit, active.lock is released immediately.
        let check = File::options().write(true).open(&active_lock_path).unwrap();
        check.try_lock().unwrap();
        drop(worker_lock);
    }

    #[test]
    fn monitor_kills_orphan_grandchildren_on_normal_exit() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let pidfile = dir.path().join("grandchild.pid");
        let script = format!(
            "sleep 30 & echo $! > \"{}\"; exit 0",
            pidfile.display()
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]).stdin(Stdio::null());
        let start = Instant::now();
        let out = run_monitored(
            &mut cmd,
            10,
            None,
            None,
            ProcessLimits::default(),
            OutputCapture::null(),
        )
        .unwrap();
        assert!(out.status.success(), "orphan test status={:?}", out.status);
        assert!(start.elapsed() < Duration::from_secs(3), "orphan grandchild stalled exit");
        let gc_pid: i32 = std::fs::read_to_string(&pidfile).unwrap().trim().parse().unwrap();
        // Wait briefly for kernel process teardown and assert grandchild is gone.
        let mut dead = false;
        for _ in 0..50 {
            // SAFETY: kill(pid, 0) only probes process existence.
            if unsafe { libc::kill(gc_pid, 0) } != 0 && last_errno() == libc::ESRCH {
                dead = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(dead, "orphan grandchild {gc_pid} survived parent exit");
    }

    #[test]
    fn monitor_holds_active_lock_until_escaping_descendant_exits() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let active_path = dir.path().join("active.lock");
        File::options().create(true).write(true).mode(0o600).open(&active_path).unwrap();
        let active_ro = File::options().read(true).open(&active_path).unwrap();

        // Spawn a grandchild in a new session (setsid via python3) that sleeps 300ms
        // while keeping inherited FDs (including live_w) open, then child exits immediately.
        let script = "import os, subprocess, sys; subprocess.Popen(['/bin/sleep', '0.35'], start_new_session=True, close_fds=False); sys.exit(0)";
        let mut cmd = Command::new("python3");
        cmd.args(["-c", script]).stdin(Stdio::null());

        let probe_path = active_path.clone();
        let lock_probe = std::thread::spawn(move || {
            // Brief yield so run_monitored acquires LOCK_SH before we probe LOCK_EX.
            std::thread::sleep(Duration::from_millis(30));
            let mut saw_locked = false;
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                let f = File::options().write(true).open(&probe_path).unwrap();
                if f.try_lock().is_err() {
                    saw_locked = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            saw_locked
        });

        let start = Instant::now();
        let out = run_monitored(
            &mut cmd,
            10,
            None,
            Some(active_ro),
            ProcessLimits::default(),
            OutputCapture::diagnostics(4096),
        )
        .unwrap();
        let elapsed = start.elapsed();
        assert!(
            out.status.success(),
            "status={:?} elapsed={elapsed:?} stdout={:?} stderr={:?}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            elapsed >= Duration::from_millis(280),
            "monitor returned before surviving descendant exited ({elapsed:?})"
        );
        assert!(lock_probe.join().unwrap(), "active.lock was never held while descendant lived");
        // Immediately after monitor returns, active.lock MUST be free.
        let check = File::options().write(true).open(&active_path).unwrap();
        check.try_lock().unwrap();
    }

    #[test]
    fn monitor_kills_child_tree_and_releases_active_lock_on_supervisor_sigkill() {
        // Re-exec this test binary in child-supervisor mode if env var is set.
        if let Ok(dir_str) = std::env::var("HIRAM_TEST_FENCE_SUPERVISOR") {
            let dir = Path::new(&dir_str);
            let active_ro = File::options().read(true).open(dir.join("active.lock")).unwrap();
            let marker = dir.join("child.pid");
            let script = format!("echo $$ > \"{}\"; exec sleep 60", marker.display());
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", &script]).stdin(Stdio::null());
            let _ = run_monitored(
                &mut cmd,
                60,
                None,
                Some(active_ro),
                ProcessLimits::default(),
                OutputCapture::null(),
            );
            return;
        }

        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let active_path = dir.path().join("active.lock");
        File::options().create(true).write(true).mode(0o600).open(&active_path).unwrap();

        let mut sup = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "platform::tests::monitor_kills_child_tree_and_releases_active_lock_on_supervisor_sigkill"])
            .env("HIRAM_TEST_FENCE_SUPERVISOR", dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let marker = dir.path().join("child.pid");
        let deadline = Instant::now() + Duration::from_secs(5);
        let child_pid: i32 = loop {
            if let Ok(s) = std::fs::read_to_string(&marker)
                && let Ok(p) = s.trim().parse::<i32>()
            {
                break p;
            }
            assert!(Instant::now() < deadline, "child never started");
            std::thread::sleep(Duration::from_millis(10));
        };

        // Confirm active.lock is held while running.
        let lock_check = File::options().write(true).open(&active_path).unwrap();
        assert!(lock_check.try_lock().is_err(), "active.lock should be held while child runs");

        // Abruptly SIGKILL the supervisor!
        sup.kill().unwrap();
        sup.wait().unwrap();

        // Monitor must detect supervisor death, SIGKILL child tree, and release active.lock rapidly.
        let recover_start = Instant::now();
        loop {
            if lock_check.try_lock().is_ok() {
                break;
            }
            assert!(
                recover_start.elapsed() < Duration::from_secs(5),
                "active.lock stayed wedged after supervisor SIGKILL"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        // Confirm the child process is dead once active.lock is released.
        // SAFETY: kill(pid, 0) probes existence only.
        assert!(
            unsafe { libc::kill(child_pid, 0) } != 0 && last_errno() == libc::ESRCH,
            "child {child_pid} still alive after active.lock release"
        );
    }

    #[test]
    fn monitor_handles_instant_exit_and_bounded_stdout_overflow() {
        // Instant exit exercises zombie/ESRCH race in kqueue/pidfd registration.
        for _ in 0..5 {
            let mut cmd = Command::new("/usr/bin/true");
            cmd.stdin(Stdio::null());
            let out = run_monitored(
                &mut cmd,
                10,
                None,
                None,
                ProcessLimits::default(),
                OutputCapture::null(),
            )
            .unwrap();
            assert!(out.status.success(), "instant exit status: {:?}", out.status);
        }

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "printf '0123456789'"]).stdin(Stdio::null());
        assert_eq!(
            run_bounded_stdout(&mut cmd, 10, 4, None, None, ProcessLimits::default()).err(),
            Some("resource_limit")
        );

        // ENOENT execve failure must abort monitor cleanly and release active.lock immediately.
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let active_path = dir.path().join("active.lock");
        File::options().create(true).truncate(false).write(true).open(&active_path).unwrap();
        let fence = File::options().read(true).open(&active_path).unwrap();
        let mut missing = Command::new("/nonexistent/hiram-missing-engine");
        assert_eq!(
            run_monitored(&mut missing, 10, None, Some(fence), ProcessLimits::default(), OutputCapture::null()).err(),
            Some("engine_unavailable")
        );
        let check = File::options().write(true).open(&active_path).unwrap();
        assert!(check.try_lock().is_ok(), "active.lock leaked after ENOENT spawn failure");
    }

    #[test]
    fn monitor_multi_slot_concurrent_spawns_release_active_lock_cleanly() {
        use std::sync::{Arc, Barrier};
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let active_path = dir.path().join("active.lock");
        File::options().create(true).truncate(false).write(true).open(&active_path).unwrap();

        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for i in 0..4 {
            let b = barrier.clone();
            let p = active_path.clone();
            handles.push(std::thread::spawn(move || {
                let fence = File::options().read(true).open(&p).unwrap();
                b.wait();
                let mut cmd = Command::new("/bin/sh");
                cmd.args(["-c", "sleep 0.05; printf 'slot-%s' \"$1\"", "sh"])
                    .arg(i.to_string())
                    .stdin(Stdio::null());
                let out = run_monitored(
                    &mut cmd,
                    10,
                    None,
                    Some(fence),
                    ProcessLimits::default(),
                    OutputCapture::bounded_stdout(64),
                )
                .unwrap();
                assert!(out.status.success());
                assert_eq!(out.stdout, format!("slot-{i}").into_bytes());
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let check = File::options().write(true).open(&active_path).unwrap();
        assert!(check.try_lock().is_ok(), "active.lock must be unlocked once all 4 monitors exit");
    }

    #[test]
    fn monitor_diagnostics_capture_signal_exit_ordering_and_stdin_pipe() {
        // 1. Clean exit with piped stdin captures pre-kill waitid CLD_EXITED & clean diagnostics.
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let active_path = dir.path().join("active.lock");
        File::options().create(true).truncate(false).write(true).open(&active_path).unwrap();
        let fence = File::options().read(true).open(&active_path).unwrap();

        let mut echo_cmd = Command::new("/bin/cat");
        let out = run_monitored_with_options(
            &mut echo_cmd,
            10,
            None,
            Some(fence),
            MonitorOptions {
                limits: ProcessLimits::default(),
                max_rss_bytes: None,
                stdin_bytes: Some(b"hello-monitored-stdin".to_vec()),
            },
            OutputCapture::bounded_stdout(1024),
        )
        .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"hello-monitored-stdin");
        assert!(out.diagnostics.lock_fence_present);
        assert!(out.diagnostics.lock_fence_reopened);
        assert_eq!(out.diagnostics.wait_outcome, "exited");
        assert_eq!(out.diagnostics.pre_kill_waitid_rc, Some(0));
        assert_eq!(out.diagnostics.post_reap_code, Some(0));
        assert_eq!(out.diagnostics.post_reap_signal, None);

        // 2. Self-signaled child (SIGSEGV / SIGTERM) reports exact signal in both pre-kill and post-reap.
        let mut sig_cmd = Command::new("/bin/sh");
        sig_cmd.args(["-c", "kill -15 $$"]).stdin(Stdio::null());
        let sig_out = run_monitored(
            &mut sig_cmd,
            10,
            None,
            None,
            ProcessLimits::default(),
            OutputCapture::diagnostics(1024),
        )
        .unwrap();
        assert!(!sig_out.status.success());
        assert_eq!(sig_out.diagnostics.post_reap_signal, Some(libc::SIGTERM));
        assert_eq!(sig_out.diagnostics.pre_kill_waitid_rc, Some(0));
    }

    #[test]
    fn read_watchdog_nonblocking_distinguishes_wouldblock_byte_and_eof() {
        let (r, w) = make_cloexec_pipe().unwrap();
        set_nonblocking(r.as_raw_fd()).unwrap();
        // SAFETY: `r` is a valid non-blocking pipe read descriptor.
        assert_eq!(unsafe { read_watchdog_nonblocking(r.as_raw_fd()) }, WatchdogRead::WouldBlock);
        // SAFETY: `w` is a valid pipe write descriptor.
        assert!(unsafe { write_all_raw(w.as_raw_fd(), b"DX") });
        assert_eq!(unsafe { read_watchdog_nonblocking(r.as_raw_fd()) }, WatchdogRead::Byte(b'D'));
        assert_eq!(unsafe { read_watchdog_nonblocking(r.as_raw_fd()) }, WatchdogRead::Byte(b'X'));
        assert_eq!(unsafe { read_watchdog_nonblocking(r.as_raw_fd()) }, WatchdogRead::WouldBlock);
        drop(w);
        assert_eq!(unsafe { read_watchdog_nonblocking(r.as_raw_fd()) }, WatchdogRead::Eof);
    }

    #[test]
    fn monitor_ignores_sigterm_and_holds_active_lock_until_child_exits() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let active_path = dir.path().join("active.lock");
        File::options().create(true).truncate(false).write(true).open(&active_path).unwrap();
        let fence = File::options().read(true).open(&active_path).unwrap();
        let marker = dir.path().join("child-started");

        // Spawn a child that signals readiness and runs for 350ms, while a peer thread
        // delivers SIGTERM/SIGINT/SIGHUP directly to the monitor process. The monitor MUST
        // ignore those signals (never prematurely releasing active.lock and never spuriously
        // SIGKILLing the live child!).
        let script = format!("printf started > \"{}\"; sleep 0.35; printf ok", marker.display());
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]).stdin(Stdio::null());

        let my_pid = std::process::id() as i32;
        let marker_clone = marker.clone();
        let lock_path_clone = active_path.clone();
        let poker = std::thread::spawn(move || {
            let dl = Instant::now() + Duration::from_secs(3);
            while !marker_clone.exists() && Instant::now() < dl {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(marker_clone.exists(), "child never started");
            // Deliver SIGTERM/SIGINT/SIGHUP to every direct child in its own distinct
            // process group that is NOT our shell (on macOS, discover monitor via
            // list_process_tree_pids on our own PID; on Linux, via /proc).
            #[cfg(target_os = "macos")]
            {
                let mut children = sandbox_macos::list_process_tree_pids(my_pid);
                children.retain(|&p| p != my_pid);
                // Any monitor child has pgid == pid and is NOT running /bin/sh; find the
                // process group whose binary name matches current_exe (the forked monitor).
                for p in children {
                    // SAFETY: getpgid is read-only; kill sends SIGTERM/SIGINT/SIGHUP.
                    if unsafe { libc::getpgid(p) } == p {
                        // Only signal processes that share our executable image (the forked monitor,
                        // never the `/bin/sh` child).
                        let mut path_buf = [0u8; 4096];
                        unsafe extern "C" {
                            fn proc_pidpath(
                                pid: libc::c_int,
                                buffer: *mut libc::c_void,
                                buffersize: u32,
                            ) -> libc::c_int;
                        }
                        let len = unsafe {
                            proc_pidpath(p, path_buf.as_mut_ptr().cast(), path_buf.len() as u32)
                        };
                        if len > 0
                            && let Ok(cur) = std::env::current_exe()
                            && let Ok(cur_canon) = cur.canonicalize()
                            && let Ok(p_str) = std::str::from_utf8(&path_buf[..len as usize])
                            && Path::new(p_str)
                                .canonicalize()
                                .is_ok_and(|cp| cp == cur_canon)
                        {
                            unsafe {
                                let _ = libc::kill(p, libc::SIGTERM);
                                let _ = libc::kill(p, libc::SIGINT);
                                let _ = libc::kill(p, libc::SIGHUP);
                            }
                        }
                    }
                }
            }
            #[cfg(target_os = "linux")]
            {
                let _ = my_pid;
            }
            // Confirm active.lock is STILL held after signaling the monitor!
            std::thread::sleep(Duration::from_millis(50));
            let probe = File::options().write(true).open(&lock_path_clone).unwrap();
            assert!(
                probe.try_lock().is_err(),
                "monitor dropped active.lock prematurely after receiving SIGTERM"
            );
        });

        let out = run_monitored_detailed(
            &mut cmd,
            10,
            None,
            Some(fence),
            ProcessLimits::default(),
            OutputCapture::diagnostics(4096),
        )
        .unwrap();
        poker.join().unwrap();
        assert!(out.status.success(), "child was spuriously terminated: {:?}", out.diagnostics);
        assert_eq!(out.diagnostics.post_reap_signal, None);
        assert_eq!(out.stdout, b"ok");
        // Immediately after normal completion, active.lock must be free.
        let check = File::options().write(true).open(&active_path).unwrap();
        check.try_lock().unwrap();
    }

    #[test]
    fn monitor_detailed_preserves_diagnostics_and_output_on_deadline() {
        let dir = Scratch::new(&std::env::temp_dir()).unwrap();
        let active_path = dir.path().join("active.lock");
        File::options().create(true).truncate(false).write(true).open(&active_path).unwrap();
        let fence = File::options().read(true).open(&active_path).unwrap();

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "printf 'before-hang\\n' >&2; exec sleep 30"])
            .stdin(Stdio::null());
        let err = run_monitored_detailed(
            &mut cmd,
            1,
            None,
            Some(fence),
            ProcessLimits::default(),
            OutputCapture::diagnostics(4096),
        )
        .err()
        .expect("sleep 30 with 1s timeout must fail with deadline");
        assert_eq!(err.code, "deadline");
        assert_eq!(err.diagnostics.wait_outcome, "deadline");
        assert!(err.diagnostics.child_pid > 0);
        assert!(err.diagnostics.monitor_pid > 0);
        assert!(err.diagnostics.lock_fence_present);
        assert!(err.diagnostics.lock_fence_reopened);
        assert_eq!(err.diagnostics.post_reap_signal, Some(libc::SIGKILL));
        assert_eq!(err.stderr, b"before-hang\n");
        #[cfg(target_os = "macos")]
        assert!(err.diagnostics.peak_rss_bytes > 0);
        // Active lock must be released cleanly after deadline kill.
        let check = File::options().write(true).open(&active_path).unwrap();
        check.try_lock().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn wait_child_event_handles_already_exited_zombie_without_deadline_hang() {
        // SAFETY: simple fork + immediate _exit(0) in child; parent verifies zombie state
        // via waitid(WNOWAIT) before invoking wait_child_event.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::_exit(0) };
        }
        let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let wrc = unsafe {
            libc::waitid(libc::P_PID, pid as libc::id_t, &mut si, libc::WEXITED | libc::WNOWAIT)
        };
        assert_eq!(wrc, 0);
        assert!(child_exited_nowait(pid));

        let start = Instant::now();
        let mut peak = 0u64;
        let res = wait_child_event(
            pid,
            Instant::now() + Duration::from_secs(30),
            None,
            None,
            &mut peak,
        );
        assert!(res.is_ok(), "wait_child_event failed on zombie: {res:?}");
        assert!(
            start.elapsed() < Duration::from_millis(250),
            "wait_child_event stalled on already-exited zombie: {:?}",
            start.elapsed()
        );
        let mut status: libc::c_int = 0;
        let reaped = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(reaped, pid);
        assert!(ExitStatus::from_raw(status).success());
    }
}

//! Keep platform interfaces out of the wire format and state machine.
use std::io::Read;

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

/// Check the selected file without starting the slicer or opening a GUI.
pub fn check_launcher(path: &std::path::Path) -> crate::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = path.metadata().map_err(|_| "pack_missing")?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err("engine_unavailable");
    }
    #[cfg(target_os = "macos")]
    {
        use std::process::Stdio;
        let bundle = path.ancestors().find(|p| p.extension().is_some_and(|ext| ext == "app"));
        let mut verify = Command::new("/usr/bin/codesign");
        verify.args(["--verify", "--strict"]);
        if bundle.is_some() { verify.arg("--deep"); }
        let status = verify.arg(bundle.unwrap_or(path))
            .stdin(Stdio::null()).stdout(Stdio::null()).status();
        if !status.is_ok_and(|s| s.success()) { return Err("engine_untrusted"); }
    }
    Ok(())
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
        let rc = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED,
                                           (&mut info as *mut libc::ucred).cast(), &mut len) };
        rc == 0 && len as usize == size_of::<libc::ucred>() && info.uid == uid()
    }
}

pub fn prepare(cmd: &mut Command, lock: Option<std::fs::File>) {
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
            let limit = libc::rlimit { rlim_cur: 64 << 20, rlim_max: 64 << 20 };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

pub fn kill_group(pid: u32) {
    if pid > 1 {
        // SAFETY: the child owns a dedicated process group.
        unsafe { libc::kill(-(pid as i32), libc::SIGKILL); }
    }
}

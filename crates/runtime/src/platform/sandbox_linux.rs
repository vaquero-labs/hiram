//! Linux confinement probe and seccomp-bpf filter builder (`HOST`):
//! - cgroups v2 delegated controllers (`memory`, `pids`, `cpu`, `oom.group`)
//! - `clone3` support probe (`CLONE_INTO_CGROUP | CLONE_PIDFD | CLONE_NEW*`)
//! - Ubuntu 24.04 AppArmor `userns=1` probe (`FullNamespace` vs `NoUsernsHardened`)
//! - Landlock LSM ABI v4–v6 probe (`LANDLOCK_SCOPE_SIGNAL | ABSTRACT_UNIX_SOCKET`)
//! - seccomp-bpf classic BPF program blocking `io_uring_*`, `socket(AF_INET*)`,
//!   `ptrace`, `mount`/`umount2`/`fsmount`/`move_mount`/`open_tree`, `bpf`, `userfaultfd`
//! - Fail-closed: missing required controllers keeps arbitrary intake disabled.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinuxConfinementMode {
    FullNamespace,
    NoUsernsHardened,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CgroupV2Probe {
    pub mounted: bool,
    pub path: Option<String>,
    pub delegated_memory: bool,
    pub delegated_pids: bool,
    pub delegated_cpu: bool,
    pub supports_oom_group: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxConfinementProbe {
    pub host_os: String,
    pub mode: LinuxConfinementMode,
    pub cgroup_v2: CgroupV2Probe,
    pub clone3_available: bool,
    pub apparmor_restrict_unprivileged_userns: Option<bool>,
    pub unprivileged_userns_clone: Option<bool>,
    pub landlock_abi: Option<u32>,
    pub landlock_v4_network: bool,
    pub landlock_v6_scope: bool,
    pub seccomp_available: bool,
    pub arbitrary_intake_allowed: bool,
    pub fail_closed_reasons: Vec<String>,
}

impl LinuxConfinementProbe {
    /// Fail-closed gate: arbitrary untrusted intake requires delegated cgroups v2
    /// (`memory`, `pids`, `cpu`), Landlock ABI >= 4, and seccomp-bpf.
    pub fn allows_arbitrary_intake(&self) -> bool {
        self.arbitrary_intake_allowed
    }
}

/// Linux classic BPF instruction (`struct sock_filter`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompArch {
    X86_64,
    Aarch64,
}

impl SeccompArch {
    pub const fn audit_arch(self) -> u32 {
        match self {
            Self::X86_64 => 0xC000_003E,  // AUDIT_ARCH_X86_64
            Self::Aarch64 => 0xC000_00B7, // AUDIT_ARCH_AARCH64
        }
    }

    pub const fn nr_socket(self) -> u32 {
        match self {
            Self::X86_64 => 41,
            Self::Aarch64 => 198,
        }
    }

    /// Syscall numbers unconditionally denied with `EPERM` (network sockets handled separately).
    pub const fn denied_syscalls(self) -> &'static [u32] {
        match self {
            Self::X86_64 => &[
                101, // ptrace
                165, // mount
                166, // umount2
                321, // bpf
                323, // userfaultfd
                425, // io_uring_setup
                426, // io_uring_enter
                427, // io_uring_register
                428, // open_tree
                429, // move_mount
                432, // fsmount
            ],
            Self::Aarch64 => &[
                117, // ptrace
                40,  // mount
                39,  // umount2
                280, // bpf
                282, // userfaultfd
                425, // io_uring_setup
                426, // io_uring_enter
                427, // io_uring_register
                428, // open_tree
                429, // move_mount
                432, // fsmount
            ],
        }
    }
}

// BPF instruction opcodes & seccomp return actions (Linux UAPI).
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const OFFSET_NR: u32 = 0;      // offsetof(struct seccomp_data, nr)
const OFFSET_ARCH: u32 = 4;    // offsetof(struct seccomp_data, arch)
const OFFSET_ARG0_LO: u32 = 16; // offsetof(struct seccomp_data, args[0]) on LE 64-bit

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | 1; // SECCOMP_RET_ERRNO | EPERM
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

const AF_INET_LINUX: u32 = 2;
const AF_INET6_LINUX: u32 = 10;

/// Build a deterministic seccomp-bpf classic BPF program for `arch` that:
/// 1. Kills the process on architecture mismatch (`AUDIT_ARCH`).
/// 2. Returns `EPERM` for `io_uring_{setup,enter,register}`, `ptrace`, `mount`,
///    `umount2`, `open_tree`, `move_mount`, `fsmount`, `bpf`, and `userfaultfd`.
/// 3. Returns `EPERM` for `socket(AF_INET, ...)` and `socket(AF_INET6, ...)` while
///    allowing `socket(AF_UNIX, ...)` for local worker IPC.
pub fn build_seccomp_filter(arch: SeccompArch) -> Vec<SockFilter> {
    let denied = arch.denied_syscalls();
    // Layout:
    //   [0] LD arch
    //   [1] JEQ expected_arch -> +1, else -> kill (at end - 2)
    //   [2] LD nr
    //   [3 .. 3 + denied.len()] JEQ nr_i -> deny_eperm
    //   [3 + denied.len()] JEQ nr_socket -> +1, else -> allow
    //   [4 + denied.len()] LD arg0 (domain)
    //   [5 + denied.len()] JEQ AF_INET -> deny_eperm
    //   [6 + denied.len()] JEQ AF_INET6 -> deny_eperm
    //   [7 + denied.len()] RET ALLOW
    //   [8 + denied.len()] RET ERRNO(EPERM)
    //   [9 + denied.len()] RET KILL_PROCESS
    let n_denied = denied.len();
    let idx_allow = 7 + n_denied;
    let idx_eperm = 8 + n_denied;
    let idx_kill = 9 + n_denied;

    let mut prog = Vec::with_capacity(idx_kill + 1);
    prog.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: OFFSET_ARCH });
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: (idx_kill - 2) as u8,
        k: arch.audit_arch(),
    });
    prog.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: OFFSET_NR });

    for (i, &nr) in denied.iter().enumerate() {
        let cur = 3 + i;
        let jump_eperm = (idx_eperm - cur - 1) as u8;
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: jump_eperm,
            jf: 0,
            k: nr,
        });
    }

    // socket(domain, ...) check
    let cur_sock = 3 + n_denied;
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 0,
        jf: (idx_allow - cur_sock - 1) as u8,
        k: arch.nr_socket(),
    });
    prog.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: OFFSET_ARG0_LO });
    let cur_inet = 5 + n_denied;
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: (idx_eperm - cur_inet - 1) as u8,
        jf: 0,
        k: AF_INET_LINUX,
    });
    let cur_inet6 = 6 + n_denied;
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: (idx_eperm - cur_inet6 - 1) as u8,
        jf: 0,
        k: AF_INET6_LINUX,
    });

    prog.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    prog.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM });
    prog.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS });
    prog
}

/// Apply the fail-closed seccomp-bpf filter to the current process (post-fork, pre-exec).
#[cfg(target_os = "linux")]
pub fn install_seccomp_filter_current_thread() -> crate::Result<()> {
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }
    #[cfg(target_arch = "x86_64")]
    let arch = SeccompArch::X86_64;
    #[cfg(target_arch = "aarch64")]
    let arch = SeccompArch::Aarch64;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Err("sandbox_unavailable");

    let prog = build_seccomp_filter(arch);
    let fprog = SockFprog {
        len: u16::try_from(prog.len()).map_err(|_| "sandbox_unavailable")?,
        filter: prog.as_ptr(),
    };
    // SAFETY: PR_SET_NO_NEW_PRIVS + PR_SET_SECCOMP with valid SockFprog pointer.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err("sandbox_unavailable");
        }
        if libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &fprog as *const SockFprog,
        ) != 0
        {
            return Err("sandbox_unavailable");
        }
    }
    Ok(())
}

/// Probe Linux kernel confinement capabilities fail-closed.
/// On non-Linux hosts, returns `LinuxConfinementMode::Unavailable` with `arbitraryIntakeAllowed = false`.
pub fn probe_linux_confinement() -> LinuxConfinementProbe {
    #[cfg(target_os = "linux")]
    {
        probe_linux_impl()
    }
    #[cfg(not(target_os = "linux"))]
    {
        LinuxConfinementProbe {
            host_os: std::env::consts::OS.to_owned(),
            mode: LinuxConfinementMode::Unavailable,
            cgroup_v2: CgroupV2Probe {
                mounted: false,
                path: None,
                delegated_memory: false,
                delegated_pids: false,
                delegated_cpu: false,
                supports_oom_group: false,
            },
            clone3_available: false,
            apparmor_restrict_unprivileged_userns: None,
            unprivileged_userns_clone: None,
            landlock_abi: None,
            landlock_v4_network: false,
            landlock_v6_scope: false,
            seccomp_available: false,
            arbitrary_intake_allowed: false,
            fail_closed_reasons: vec![format!("non_linux_host:{}", std::env::consts::OS)],
        }
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_impl() -> LinuxConfinementProbe {
    use std::fs;
    use std::path::PathBuf;

    let read_sysctl_bool = |path: &str| -> Option<bool> {
        let s = fs::read_to_string(path).ok()?;
        match s.trim() {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        }
    };

    // 1. cgroups v2 delegated controllers
    let cgroup_rel = fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|line| line.strip_prefix("0::"))
                .map(str::to_owned)
        });
    let mut cg = CgroupV2Probe {
        mounted: PathBuf::from("/sys/fs/cgroup/cgroup.controllers").is_file(),
        path: None,
        delegated_memory: false,
        delegated_pids: false,
        delegated_cpu: false,
        supports_oom_group: false,
    };
    if cg.mounted {
        if let Some(rel) = cgroup_rel {
            let trimmed = rel.trim_start_matches('/');
            let dir = if trimmed.is_empty() {
                PathBuf::from("/sys/fs/cgroup")
            } else {
                PathBuf::from("/sys/fs/cgroup").join(trimmed)
            };
            cg.path = Some(dir.display().to_string());
            let controllers = fs::read_to_string(dir.join("cgroup.controllers")).unwrap_or_default();
            let has = |name: &str| controllers.split_ascii_whitespace().any(|c| c == name);
            let writable = fs::OpenOptions::new()
                .write(true)
                .open(dir.join("cgroup.subtree_control"))
                .is_ok();
            cg.delegated_memory = writable && has("memory");
            cg.delegated_pids = writable && has("pids");
            cg.delegated_cpu = writable && has("cpu");
            cg.supports_oom_group = dir.join("memory.oom.group").exists();
        }
    }

    // 2. clone3 support probe (invalid size 0 returns EINVAL if supported, ENOSYS/EPERM if absent)
    const SYS_CLONE3_LINUX: libc::c_long = 435;
    // SAFETY: clone3(NULL, 0) fails immediately with EINVAL/EFAULT/ENOSYS without spawning.
    let rc_clone3 = unsafe { libc::syscall(SYS_CLONE3_LINUX, std::ptr::null::<u8>(), 0usize) };
    let clone3_available = rc_clone3 < 0 && matches!(super::last_errno(), libc::EINVAL | libc::EFAULT);

    // 3. Ubuntu 24.04 AppArmor unprivileged userns restriction probe
    let apparmor_restrict =
        read_sysctl_bool("/proc/sys/kernel/apparmor_restrict_unprivileged_userns");
    let unpriv_userns = read_sysctl_bool("/proc/sys/kernel/unprivileged_userns_clone");

    // 4. Landlock LSM ABI v4-v6 probe
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    // SAFETY: version query passes NULL attr and size 0.
    let ll_rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<u8>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    let landlock_abi = (ll_rc > 0).then_some(ll_rc as u32);
    let landlock_v4_network = landlock_abi.is_some_and(|v| v >= 4);
    let landlock_v6_scope = landlock_abi.is_some_and(|v| v >= 6);

    // 5. seccomp-bpf probe via PR_GET_SECCOMP
    // SAFETY: PR_GET_SECCOMP reads process seccomp mode with no side effects.
    let seccomp_available = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } >= 0;

    let mut reasons = Vec::new();
    if !cg.mounted {
        reasons.push("cgroup_v2_unmounted".to_owned());
    }
    if !cg.delegated_memory {
        reasons.push("cgroup_memory_not_delegated".to_owned());
    }
    if !cg.delegated_pids {
        reasons.push("cgroup_pids_not_delegated".to_owned());
    }
    if !cg.delegated_cpu {
        reasons.push("cgroup_cpu_not_delegated".to_owned());
    }
    if !landlock_v4_network {
        reasons.push("landlock_abi_below_v4".to_owned());
    }
    if !seccomp_available {
        reasons.push("seccomp_unavailable".to_owned());
    }

    let userns_blocked = apparmor_restrict == Some(true) || unpriv_userns == Some(false);
    let arbitrary_intake_allowed = reasons.is_empty();
    let mode = if !arbitrary_intake_allowed {
        LinuxConfinementMode::Unavailable
    } else if userns_blocked || !clone3_available {
        LinuxConfinementMode::NoUsernsHardened
    } else {
        LinuxConfinementMode::FullNamespace
    };

    LinuxConfinementProbe {
        host_os: std::env::consts::OS.to_owned(),
        mode,
        cgroup_v2: cg,
        clone3_available,
        apparmor_restrict_unprivileged_userns: apparmor_restrict,
        unprivileged_userns_clone: unpriv_userns,
        landlock_abi,
        landlock_v4_network,
        landlock_v6_scope,
        seccomp_available,
        arbitrary_intake_allowed,
        fail_closed_reasons: reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pure-Rust cBPF interpreter matching Linux seccomp_data layout to verify the
    /// generated seccomp-bpf program deterministically on every host OS.
    fn eval_seccomp_bpf(prog: &[SockFilter], arch: u32, nr: u32, arg0: u64) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_le_bytes());
        data[4..8].copy_from_slice(&arch.to_le_bytes());
        data[16..24].copy_from_slice(&arg0.to_le_bytes());
        let mut a = 0u32;
        let mut pc = 0usize;
        while pc < prog.len() {
            let ins = prog[pc];
            match ins.code {
                x if x == BPF_LD | BPF_W | BPF_ABS => {
                    let off = ins.k as usize;
                    a = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
                    pc += 1;
                }
                x if x == BPF_JMP | BPF_JEQ | BPF_K => {
                    let jump = if a == ins.k { usize::from(ins.jt) } else { usize::from(ins.jf) };
                    pc += 1 + jump;
                }
                x if x == BPF_RET | BPF_K => return ins.k,
                other => panic!("unexpected BPF opcode 0x{other:x}"),
            }
        }
        panic!("BPF program fell off end without RET");
    }

    #[test]
    fn seccomp_filter_blocks_disallowed_syscalls_and_inet_while_allowing_unix_and_io() {
        for arch in [SeccompArch::X86_64, SeccompArch::Aarch64] {
            let prog = build_seccomp_filter(arch);
            let a = arch.audit_arch();

            // Wrong arch -> KILL_PROCESS
            assert_eq!(eval_seccomp_bpf(&prog, a ^ 1, 0, 0), SECCOMP_RET_KILL_PROCESS);

            // All blocked syscalls -> EPERM
            for &nr in arch.denied_syscalls() {
                assert_eq!(
                    eval_seccomp_bpf(&prog, a, nr, 0),
                    SECCOMP_RET_ERRNO_EPERM,
                    "arch={arch:?} syscall {nr} must be denied with EPERM"
                );
            }

            // socket(AF_INET) and socket(AF_INET6) -> EPERM; socket(AF_UNIX) -> ALLOW
            assert_eq!(
                eval_seccomp_bpf(&prog, a, arch.nr_socket(), u64::from(AF_INET_LINUX)),
                SECCOMP_RET_ERRNO_EPERM
            );
            assert_eq!(
                eval_seccomp_bpf(&prog, a, arch.nr_socket(), u64::from(AF_INET6_LINUX)),
                SECCOMP_RET_ERRNO_EPERM
            );
            assert_eq!(eval_seccomp_bpf(&prog, a, arch.nr_socket(), 1 /* AF_UNIX */), SECCOMP_RET_ALLOW);

            // Regular I/O syscall (read: 0 on x86_64, 63 on aarch64) -> ALLOW
            let nr_read = match arch {
                SeccompArch::X86_64 => 0,
                SeccompArch::Aarch64 => 63,
            };
            assert_eq!(eval_seccomp_bpf(&prog, a, nr_read, 0), SECCOMP_RET_ALLOW);
        }
    }

    #[test]
    fn probe_linux_confinement_fails_closed_on_non_linux() {
        let probe = probe_linux_confinement();
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(probe.mode, LinuxConfinementMode::Unavailable);
            assert!(!probe.allows_arbitrary_intake());
            assert!(!probe.fail_closed_reasons.is_empty());
        }
        #[cfg(target_os = "linux")]
        {
            let _ = probe.allows_arbitrary_intake();
        }
    }
}

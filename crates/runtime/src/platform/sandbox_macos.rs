//! macOS process-tree physical footprint (`ri_phys_footprint`) reactive RSS watchdog
//! using `proc_pid_rusage(RUSAGE_INFO_V4)`, `proc_listpids(PROC_PGRP_ONLY)`, and
//! `proc_listchildpids`.
//!
//! IMPORTANT: On macOS, this RSS watchdog is *reactive* (polled on the 25 ms `kevent`
//! loop inside `wait_child_event`). Hostile arbitrary untrusted CAD/slicer intake still
//! requires Linux `cgroups v2`/Landlock/seccomp or Phase 3 `GUEST` microVM isolation.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MacosConfinementProbe {
    pub host_os: String,
    pub reactive_rss_watchdog: bool,
    pub poll_interval_ms: u64,
    pub arbitrary_untrusted_intake_allowed: bool,
    pub self_phys_footprint_bytes: Option<u64>,
    pub self_cdhash: Option<String>,
    pub note: String,
}

#[cfg(target_os = "macos")]
mod darwin {
    pub const RUSAGE_INFO_V4: libc::c_int = 4;
    pub const PROC_PGRP_ONLY: u32 = 2;
    pub const MAX_TREE_PIDS: usize = 512;

    /// Exact ABI layout of Darwin `struct rusage_info_v4` (296 bytes, `ri_phys_footprint`
    /// at byte offset 72 = `u64` index 9; verified against macOS SDK `<sys/resource.h>`).
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RusageInfoV4 {
        pub words: [u64; 37],
    }

    const _: () = {
        assert!(std::mem::size_of::<RusageInfoV4>() == 296);
    };

    impl RusageInfoV4 {
        pub const PHYS_FOOTPRINT_INDEX: usize = 72 / 8;

        pub fn zeroed() -> Self {
            Self { words: [0u64; 37] }
        }

        pub fn phys_footprint(&self) -> u64 {
            self.words[Self::PHYS_FOOTPRINT_INDEX]
        }
    }

    unsafe extern "C" {
        pub fn proc_pid_rusage(
            pid: libc::c_int,
            flavor: libc::c_int,
            buffer: *mut libc::c_void,
        ) -> libc::c_int;
        pub fn proc_listpids(
            r#type: u32,
            typeinfo: u32,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        pub fn proc_listchildpids(
            ppid: libc::pid_t,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    pub fn pid_phys_footprint(pid: i32) -> Option<u64> {
        if pid <= 0 {
            return None;
        }
        let mut info = RusageInfoV4::zeroed();
        // SAFETY: `info` is 296-byte aligned storage matching Darwin `rusage_info_v4`.
        let rc = unsafe {
            proc_pid_rusage(pid, RUSAGE_INFO_V4, (&mut info as *mut RusageInfoV4).cast())
        };
        (rc == 0).then(|| info.phys_footprint())
    }

    fn collect_pgrp_pids(pgid: i32, out: &mut Vec<i32>) {
        if pgid <= 0 {
            return;
        }
        let mut buf = [0i32; MAX_TREE_PIDS];
        let bytes = (buf.len() * std::mem::size_of::<i32>()) as libc::c_int;
        // SAFETY: `buf` is valid writable storage of `bytes` length.
        let ret = unsafe { proc_listpids(PROC_PGRP_ONLY, pgid as u32, buf.as_mut_ptr().cast(), bytes) };
        if ret <= 0 {
            return;
        }
        let count = ((ret as usize) / std::mem::size_of::<i32>()).min(buf.len());
        for &pid in &buf[..count] {
            if pid > 0 {
                out.push(pid);
            }
        }
    }

    fn collect_direct_children(ppid: i32, out: &mut Vec<i32>) {
        if ppid <= 0 {
            return;
        }
        let mut buf = [0i32; 128];
        let bytes = (buf.len() * std::mem::size_of::<i32>()) as libc::c_int;
        // SAFETY: `buf` is valid writable storage of `bytes` length.
        let ret = unsafe { proc_listchildpids(ppid as libc::pid_t, buf.as_mut_ptr().cast(), bytes) };
        if ret <= 0 {
            return;
        }
        let count = ((ret as usize) / std::mem::size_of::<i32>()).min(buf.len());
        for &pid in &buf[..count] {
            if pid > 0 {
                out.push(pid);
            }
        }
    }

    /// Collect all distinct live PIDs in `root_pid`'s process group AND descendant tree
    /// (covering descendants that called `setsid()` to escape the process group).
    pub fn list_process_tree_pids(root_pid: i32) -> Vec<i32> {
        if root_pid <= 0 {
            return Vec::new();
        }
        let mut pids = Vec::with_capacity(16);
        pids.push(root_pid);
        collect_pgrp_pids(root_pid, &mut pids);
        let mut frontier_idx = 0usize;
        let mut children = Vec::new();
        while frontier_idx < pids.len() && pids.len() < MAX_TREE_PIDS {
            let cur = pids[frontier_idx];
            frontier_idx += 1;
            children.clear();
            collect_direct_children(cur, &mut children);
            for &child in &children {
                if !pids.contains(&child) {
                    if pids.len() >= MAX_TREE_PIDS {
                        break;
                    }
                    pids.push(child);
                }
            }
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    /// Sum `ri_phys_footprint` across `root_pid`, its process group, and all descendants.
    pub fn process_tree_phys_footprint(root_pid: i32) -> u64 {
        let mut total = 0u64;
        for pid in list_process_tree_pids(root_pid) {
            if let Some(fp) = pid_phys_footprint(pid) {
                total = total.saturating_add(fp);
            }
        }
        total
    }
}

/// Query single-PID physical memory footprint (`ri_phys_footprint`) on macOS.
pub fn pid_phys_footprint(pid: i32) -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        darwin::pid_phys_footprint(pid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        None
    }
}

/// Sum `ri_phys_footprint` across `root_pid`, its process group (`PROC_PGRP_ONLY`),
/// and all descendant PIDs (`proc_listchildpids`). Returns `0` on non-macOS.
pub fn process_tree_phys_footprint(root_pid: i32) -> u64 {
    #[cfg(target_os = "macos")]
    {
        darwin::process_tree_phys_footprint(root_pid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = root_pid;
        0
    }
}

/// Return all PIDs observed in `root_pid`'s process group and descendant tree on macOS.
pub fn list_process_tree_pids(root_pid: i32) -> Vec<i32> {
    #[cfg(target_os = "macos")]
    {
        darwin::list_process_tree_pids(root_pid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = root_pid;
        Vec::new()
    }
}

/// Probe macOS host confinement capabilities. Always reports `arbitraryUntrustedIntakeAllowed = false`
/// because macOS RSS watchdog is reactive and lacks kernel-enforced cgroups v2 / seccomp / Landlock.
pub fn probe_macos_confinement() -> MacosConfinementProbe {
    let self_fp = pid_phys_footprint(std::process::id() as i32);
    MacosConfinementProbe {
        host_os: std::env::consts::OS.to_owned(),
        reactive_rss_watchdog: cfg!(target_os = "macos") && self_fp.is_some(),
        poll_interval_ms: 25,
        arbitrary_untrusted_intake_allowed: false,
        self_phys_footprint_bytes: self_fp,
        self_cdhash: super::pin_fs::current_process_cdhash(),
        note: "macOS RSS watchdog is reactive (25ms kevent poll); hostile arbitrary untrusted intake requires Linux cgroups v2/Landlock/seccomp or Phase 3 GUEST microVM".to_owned(),
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::platform::{MonitorOptions, OutputCapture, ProcessLimits, run_monitored_with_options};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    fn macos_probe_reports_self_footprint_and_fail_closed_arbitrary_intake() {
        let probe = probe_macos_confinement();
        assert!(probe.reactive_rss_watchdog);
        assert!(!probe.arbitrary_untrusted_intake_allowed);
        assert!(probe.self_phys_footprint_bytes.is_some_and(|b| b > 0));
    }

    #[test]
    fn macos_rss_watchdog_kills_80mib_child_plus_grandchild_bomb_at_64mib_limit() {
        // Benign small child passes cleanly under 64 MiB limit.
        let mut ok_cmd = Command::new("/bin/sh");
        ok_cmd.args(["-c", "printf ok"]).stdin(Stdio::null());
        let ok_out = run_monitored_with_options(
            &mut ok_cmd,
            10,
            None,
            None,
            MonitorOptions {
                limits: ProcessLimits::default(),
                max_rss_bytes: Some(64 << 20),
                stdin_bytes: None,
            },
            OutputCapture::bounded_stdout(64),
        )
        .unwrap();
        assert!(ok_out.status.success());
        assert_eq!(ok_out.stdout, b"ok");

        // Child allocates ~40 MiB dirty pages AND forks a grandchild that allocates ~40 MiB
        // dirty pages (~80 MiB total across the process tree) against a 64 MiB limit.
        let bomb_script = r#"
import os, sys, time
pid = os.fork()
# Touch 40 MiB of distinct anonymous pages in both parent and child (~80 MiB aggregate).
buf = bytearray(40 * 1024 * 1024)
for off in range(0, len(buf), 4096):
    buf[off] = (off >> 12) & 0xff
time.sleep(10)
"#;
        let mut bomb_cmd = Command::new("python3");
        bomb_cmd.args(["-c", bomb_script]).stdin(Stdio::null());
        let start = Instant::now();
        let res = run_monitored_with_options(
            &mut bomb_cmd,
            15,
            None,
            None,
            MonitorOptions {
                limits: ProcessLimits::default(),
                max_rss_bytes: Some(64 << 20),
                stdin_bytes: None,
            },
            OutputCapture::null(),
        );
        assert_eq!(res.err(), Some("memory_limit"), "80 MiB child+grandchild bomb must trip memory_limit");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "RSS watchdog took too long: {:?}",
            start.elapsed()
        );
    }
}

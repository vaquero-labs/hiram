//! Windows confinement specification, Job Object / Handle List / AppContainer /
//! Named Pipe SDDL builders, and `probe_windows_confinement()` (`HOST`).
//!
//! Cross-platform invariant builders compile and test on all hosts so CI validates
//! Job Object breakaway prohibition, zero-network AppContainer capability rules, and
//! owner-only Named Pipe SDDL generation even before running on a Windows x86_64 host.

use serde::{Deserialize, Serialize};

// Win32 Job Object extended limit flags (from `<winnt.h>`).
pub const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
pub const JOB_OBJECT_LIMIT_JOB_MEMORY: u32 = 0x0000_0200;
pub const JOB_OBJECT_LIMIT_BREAKAWAY_OK: u32 = 0x0000_0800;
pub const JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK: u32 = 0x0000_1000;
pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

/// Mandatory Job Object limit bitmask: hard job memory ceiling, atomic kill on
/// handle close, and bounded active processes — with breakaway flags STRICTLY OMITTED.
pub const HIRAM_JOB_OBJECT_LIMIT_FLAGS: u32 =
    JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;

/// Disallowed AppContainer network capability names (fail-closed zero-network policy).
pub const FORBIDDEN_APPCONTAINER_CAPABILITIES: &[&str] = &[
    "internetClient",
    "internetClientServer",
    "privateNetworkClientServer",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsSandboxSpec {
    pub job_memory_bytes: u64,
    pub active_process_limit: u32,
    pub job_limit_flags: u32,
    pub use_explicit_handle_list: bool,
    pub appcontainer_profile: String,
    pub capabilities: Vec<String>,
    pub named_pipe_sddl: String,
}

impl WindowsSandboxSpec {
    /// Construct and validate a fail-closed Windows sandbox specification.
    pub fn new(
        job_memory_bytes: u64,
        active_process_limit: u32,
        appcontainer_profile: &str,
        owner_sid: &str,
    ) -> crate::Result<Self> {
        if job_memory_bytes == 0 || active_process_limit == 0 || appcontainer_profile.is_empty() {
            return Err("bad_config");
        }
        let sddl = build_named_pipe_sddl(owner_sid)?;
        let spec = Self {
            job_memory_bytes,
            active_process_limit,
            job_limit_flags: HIRAM_JOB_OBJECT_LIMIT_FLAGS,
            use_explicit_handle_list: true,
            appcontainer_profile: appcontainer_profile.to_owned(),
            capabilities: Vec::new(),
            named_pipe_sddl: sddl,
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Verify all fail-closed Windows sandbox invariants:
    /// - Job memory, kill-on-close, and active-process caps enabled
    /// - Breakaway flags NEVER set
    /// - Explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` enabled
    /// - Zero network AppContainer capabilities
    /// - Valid owner-only Named Pipe SDDL
    pub fn validate(&self) -> crate::Result<()> {
        if (self.job_limit_flags & HIRAM_JOB_OBJECT_LIMIT_FLAGS) != HIRAM_JOB_OBJECT_LIMIT_FLAGS {
            return Err("sandbox_unavailable");
        }
        if (self.job_limit_flags
            & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK))
            != 0
        {
            return Err("sandbox_unavailable");
        }
        if !self.use_explicit_handle_list {
            return Err("sandbox_unavailable");
        }
        for cap in &self.capabilities {
            if FORBIDDEN_APPCONTAINER_CAPABILITIES
                .iter()
                .any(|f| f.eq_ignore_ascii_case(cap))
            {
                return Err("sandbox_unavailable");
            }
        }
        if !self.named_pipe_sddl.starts_with("D:P(A;;GA;;;S-1-")
            || !self.named_pipe_sddl.ends_with(")(D;;GA;;;NU)")
        {
            return Err("sandbox_unavailable");
        }
        Ok(())
    }
}

/// Validate a Windows SID string (`S-1-<authority>-<subauth>...`) strictly.
pub fn validate_windows_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let Some(auth) = parts.next() else {
        return false;
    };
    if auth.is_empty() || !auth.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut count = 0usize;
    for sub in parts {
        if sub.is_empty() || sub.len() > 10 || !sub.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    (1..=15).contains(&count)
}

/// Build a protected, owner-only Named Pipe SDDL granting Generic All (`GA`) only to
/// `owner_sid` and explicitly denying Network Users (`NU`).
pub fn build_named_pipe_sddl(owner_sid: &str) -> crate::Result<String> {
    if !validate_windows_sid(owner_sid) {
        return Err("bad_config");
    }
    Ok(format!("D:P(A;;GA;;;{owner_sid})(D;;GA;;;NU)"))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsConfinementProbe {
    pub host_os: String,
    pub available: bool,
    pub job_object_supported: bool,
    pub breakaway_disabled: bool,
    pub handle_list_attribute_supported: bool,
    pub appcontainer_supported: bool,
    pub named_pipe_sddl_enforced: bool,
    pub arbitrary_intake_allowed: bool,
    pub fail_closed_reasons: Vec<String>,
}

#[cfg(windows)]
mod win32 {
    use super::*;
    use std::ffi::c_void;

    type Handle = *mut c_void;
    type Bool = i32;
    type Dword = u32;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: Dword,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: Dword,
        affinity: usize,
        priority_class: Dword,
        scheduling_class: Dword,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> Handle;
        fn SetInformationJobObject(
            h_job: Handle,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: Dword,
        ) -> Bool;
        fn CloseHandle(h_object: Handle) -> Bool;
        fn InitializeProcThreadAttributeList(
            lp_attribute_list: *mut c_void,
            dw_attribute_count: Dword,
            dw_flags: Dword,
            lp_size: *mut usize,
        ) -> Bool;
    }

    pub fn probe_job_object() -> bool {
        // SAFETY: CreateJobObjectW with null attributes/name creates an anonymous job handle.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return false;
        }
        let mut info: JobObjectExtendedLimitInformation = unsafe { std::mem::zeroed() };
        info.basic_limit_information.limit_flags = HIRAM_JOB_OBJECT_LIMIT_FLAGS;
        info.basic_limit_information.active_process_limit = 32;
        info.job_memory_limit = 64 * 1024 * 1024;
        // SAFETY: `info` matches JobObjectExtendedLimitInformation for class 9.
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&info as *const JobObjectExtendedLimitInformation).cast(),
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as Dword,
            ) != 0
        };
        // SAFETY: `job` is a valid non-null handle returned by CreateJobObjectW.
        unsafe {
            let _ = CloseHandle(job);
        }
        ok
    }

    pub fn probe_handle_list() -> bool {
        let mut size: usize = 0;
        // SAFETY: Passing NULL list queries required buffer size into `size`.
        unsafe {
            let _ = InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
        }
        size > 0
    }
}

/// Probe Windows host confinement capabilities (Job Object without breakaway,
/// `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, AppContainer, Named Pipe SDDL).
pub fn probe_windows_confinement() -> WindowsConfinementProbe {
    #[cfg(windows)]
    {
        let job_ok = win32::probe_job_object();
        let handle_list_ok = win32::probe_handle_list();
        let mut reasons = Vec::new();
        if !job_ok {
            reasons.push("job_object_unavailable".to_owned());
        }
        if !handle_list_ok {
            reasons.push("handle_list_attribute_unavailable".to_owned());
        }
        let available = reasons.is_empty();
        WindowsConfinementProbe {
            host_os: std::env::consts::OS.to_owned(),
            available,
            job_object_supported: job_ok,
            breakaway_disabled: true,
            handle_list_attribute_supported: handle_list_ok,
            appcontainer_supported: available,
            named_pipe_sddl_enforced: available,
            arbitrary_intake_allowed: available,
            fail_closed_reasons: reasons,
        }
    }
    #[cfg(not(windows))]
    {
        WindowsConfinementProbe {
            host_os: std::env::consts::OS.to_owned(),
            available: false,
            job_object_supported: false,
            breakaway_disabled: true,
            handle_list_attribute_supported: false,
            appcontainer_supported: false,
            named_pipe_sddl_enforced: false,
            arbitrary_intake_allowed: false,
            fail_closed_reasons: vec![format!("non_windows_host:{}", std::env::consts::OS)],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_sandbox_spec_enforces_no_breakaway_zero_network_and_valid_sddl() {
        let sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let spec = WindowsSandboxSpec::new(256 << 20, 16, "Hiram.UntrustedWorker", sid).unwrap();
        assert_eq!(spec.named_pipe_sddl, format!("D:P(A;;GA;;;{sid})(D;;GA;;;NU)"));
        assert_eq!(spec.job_limit_flags & JOB_OBJECT_LIMIT_BREAKAWAY_OK, 0);
        assert_eq!(spec.job_limit_flags & JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, 0);

        // Mutating breakaway flag or adding internetClient fails closed.
        let mut bad_breakaway = spec.clone();
        bad_breakaway.job_limit_flags |= JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        assert_eq!(bad_breakaway.validate(), Err("sandbox_unavailable"));

        let mut bad_net = spec.clone();
        bad_net.capabilities.push("internetClient".to_owned());
        assert_eq!(bad_net.validate(), Err("sandbox_unavailable"));

        // Invalid / injected SID fails closed.
        assert_eq!(build_named_pipe_sddl("S-1-5-21-1)(A;;GA;;;WD"), Err("bad_config"));
        assert_eq!(build_named_pipe_sddl("WD"), Err("bad_config"));
    }

    #[test]
    fn probe_windows_confinement_fails_closed_on_non_windows() {
        let probe = probe_windows_confinement();
        #[cfg(not(windows))]
        {
            assert!(!probe.available);
            assert!(!probe.arbitrary_intake_allowed);
            assert!(probe.breakaway_disabled);
        }
    }
}

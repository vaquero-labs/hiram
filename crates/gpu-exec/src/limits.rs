//! GPU execution limits, Linux cgroup `dmem.{max,current}` VRAM clamping,
//! NVIDIA MIG vs forbidden CUDA MPS detection, `<=250 ms` command-buffer batch slicing,
//! fail-closed software/virtual adapter rejection (`VK_PHYSICAL_DEVICE_TYPE_CPU`,
//! `VIRTUAL_GPU`, `lvp`/`lavapipe`), and explicit `--cpu-only` mode control.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Hard `G9` ceiling per GPU command buffer in milliseconds.
pub const MAX_COMMAND_BUFFER_MS: u64 = 250;
/// Default hard VRAM cap (4 GiB) per `G9`.
pub const DEFAULT_VRAM_CAP_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default safety margin deducted from Linux cgroup `dmem.max` (256 MiB).
pub const DEFAULT_DMEM_MARGIN_BYTES: u64 = 256 * 1024 * 1024;
/// Required Vulkan loader exclusion filter blocking software Lavapipe ICDs.
pub const REQUIRED_VK_LOADER_DRIVERS_DISABLE: &str = "*lvp*,*lavapipe*";

/// Explicit backend execution policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionMode {
    /// Prefer hardware GPU (Metal on macOS, Vulkan on Linux); fail closed with
    /// `device_unavailable` when no qualified hardware GPU is visible.
    AutoGpu,
    /// Require Apple Metal hardware device.
    MetalOnly,
    /// Require hardware Vulkan compute device with `VK_KHR_shader_atomic_int64`.
    VulkanOnly,
    /// Explicit opt-in deterministic CPU fixed-point reference executor (`--cpu-only`).
    /// Never silently substituted when `AutoGpu` / `MetalOnly` / `VulkanOnly` is requested.
    CpuOnly,
}

impl ExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoGpu => "auto-gpu",
            Self::MetalOnly => "metal-only",
            Self::VulkanOnly => "vulkan-only",
            Self::CpuOnly => "cpu-only",
        }
    }
}

/// Vulkan `VkPhysicalDeviceType` mirror (kept independent of external crates).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PhysicalDeviceType {
    Other = 0,
    IntegratedGpu = 1,
    DiscreteGpu = 2,
    VirtualGpu = 3,
    Cpu = 4,
}

impl PhysicalDeviceType {
    pub fn from_vk_raw(raw: u32) -> Self {
        match raw {
            1 => Self::IntegratedGpu,
            2 => Self::DiscreteGpu,
            3 => Self::VirtualGpu,
            4 => Self::Cpu,
            _ => Self::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Other => "VK_PHYSICAL_DEVICE_TYPE_OTHER",
            Self::IntegratedGpu => "VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU",
            Self::DiscreteGpu => "VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU",
            Self::VirtualGpu => "VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU",
            Self::Cpu => "VK_PHYSICAL_DEVICE_TYPE_CPU",
        }
    }
}

/// GPU multi-tenant hardware isolation state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GpuIsolationMode {
    /// Dedicated GPU (no MPS detected).
    Dedicated,
    /// NVIDIA MIG hardware-isolated partition (`MIG-...`).
    NvidiaMig(String),
    /// Forbidden CUDA MPS multi-tenant sharing detected -> MUST fail closed.
    ForbiddenMps(String),
}

/// Parsed Linux 6.14+ `CONFIG_CGROUP_DMEM` memory limit and current usage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmemLimits {
    pub cgroup_dir: PathBuf,
    pub device_key: String,
    pub max_bytes: Option<u64>,
    pub current_bytes: u64,
}

/// Fail-closed policy rejection reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LimitError {
    SoftwareOrVirtualAdapterRejected {
        device_type: PhysicalDeviceType,
        device_name: String,
    },
    SoftwareIcdRejected {
        env_var: String,
        value: String,
    },
    MissingAtomicInt64Support {
        device_name: String,
    },
    ForbiddenMpsActive {
        reason: String,
    },
    VramBudgetExhausted {
        requested_bytes: u64,
        budget_bytes: u64,
    },
    InvalidCommandBufferBudget {
        requested_ms: u64,
    },
}

impl fmt::Display for LimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SoftwareOrVirtualAdapterRejected { device_type, device_name } => write!(
                f,
                "software_adapter_rejected: {} ({})",
                device_name,
                device_type.as_str()
            ),
            Self::SoftwareIcdRejected { env_var, value } => {
                write!(f, "software_icd_rejected: {env_var}={value}")
            }
            Self::MissingAtomicInt64Support { device_name } => write!(
                f,
                "unsupported_atomic_int64: device '{device_name}' lacks shaderBufferInt64Atomics"
            ),
            Self::ForbiddenMpsActive { reason } => {
                write!(f, "forbidden_mps_active: {reason}")
            }
            Self::VramBudgetExhausted { requested_bytes, budget_bytes } => write!(
                f,
                "vram_budget_exhausted: requested {requested_bytes} B > budget {budget_bytes} B"
            ),
            Self::InvalidCommandBufferBudget { requested_ms } => write!(
                f,
                "invalid_cb_budget: requested {requested_ms} ms (must be 1..={MAX_COMMAND_BUFFER_MS})"
            ),
        }
    }
}

impl std::error::Error for LimitError {}

/// Parse Linux `CONFIG_CGROUP_DMEM` lines from `dmem.max` or `dmem.current`.
///
/// Supported real kernel formats:
/// - `drm/card0 region=vram 4294967296`
/// - `drm/renderD128 region=vram max`
/// - `drm/card0 2147483648`
/// - bare integer `4294967296` or `max`
pub fn parse_dmem_entries(contents: &str) -> Vec<(String, Option<u64>)> {
    let mut out = Vec::new();
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() == 1 {
            let val = if tokens[0] == "max" {
                None
            } else if let Ok(v) = tokens[0].parse::<u64>() {
                Some(v)
            } else {
                continue;
            };
            out.push(("default".to_owned(), val));
            continue;
        }
        // Key is all tokens except the trailing numeric/`max` value (or key=val region token).
        if let Some((last, prefix)) = tokens.split_last() {
            let val = if *last == "max" {
                None
            } else if let Ok(v) = last.parse::<u64>() {
                Some(v)
            } else if let Some((_, rhs)) = last.split_once('=') {
                if rhs == "max" {
                    None
                } else if let Ok(v) = rhs.parse::<u64>() {
                    Some(v)
                } else {
                    continue;
                }
            } else {
                continue;
            };
            let key = prefix.join(" ");
            out.push((key, val));
        }
    }
    out
}

/// Read `dmem.max` and `dmem.current` from an explicit cgroup directory (testable on all OSes).
pub fn read_cgroup_dmem_from_dir(
    cgroup_dir: &Path,
    device_filter: Option<&str>,
) -> Option<DmemLimits> {
    let max_path = cgroup_dir.join("dmem.max");
    let max_text = fs::read_to_string(&max_path).ok()?;
    let max_entries = parse_dmem_entries(&max_text);
    if max_entries.is_empty() {
        return None;
    }

    let cur_entries = fs::read_to_string(cgroup_dir.join("dmem.current"))
        .ok()
        .map(|s| parse_dmem_entries(&s))
        .unwrap_or_default();

    let selected = max_entries
        .iter()
        .find(|(k, _)| match device_filter {
            Some(f) => k.contains(f),
            None => k.contains("vram") || k.starts_with("drm/"),
        })
        .or_else(|| max_entries.first())?;

    let current_bytes = cur_entries
        .iter()
        .find(|(k, _)| k == &selected.0)
        .and_then(|(_, v)| *v)
        .unwrap_or(0);

    Some(DmemLimits {
        cgroup_dir: cgroup_dir.to_path_buf(),
        device_key: selected.0.clone(),
        max_bytes: selected.1,
        current_bytes,
    })
}

/// Discover the process's Linux cgroup v2 directory from `/proc/self/cgroup` and read `dmem.{max,current}`.
pub fn read_self_cgroup_dmem(device_filter: Option<&str>) -> Option<DmemLimits> {
    let proc_cg = fs::read_to_string("/proc/self/cgroup").ok()?;
    let rel = proc_cg.lines().find_map(|line| {
        let mut parts = line.splitn(3, ':');
        let hierarchy = parts.next()?;
        let _controllers = parts.next()?;
        let path = parts.next()?;
        if hierarchy == "0" {
            Some(path.trim_start_matches('/'))
        } else {
            None
        }
    })?;
    let dir = Path::new("/sys/fs/cgroup").join(rel);
    read_cgroup_dmem_from_dir(&dir, device_filter)
}

/// Clamp effective VRAM budget to `min(hard_cap, min(heap_budget, dmem.max - margin))`,
/// also respecting remaining cgroup headroom `dmem.max - dmem.current - margin` when tracked.
pub fn clamp_vram_budget(
    heap_budget_bytes: u64,
    dmem: Option<&DmemLimits>,
    margin_bytes: u64,
    hard_cap_bytes: u64,
) -> u64 {
    let mut budget = heap_budget_bytes.min(hard_cap_bytes);
    if let Some(lim) = dmem
        && let Some(dmem_max) = lim.max_bytes
    {
        let max_minus_margin = dmem_max.saturating_sub(margin_bytes);
        let avail_minus_margin = dmem_max
            .saturating_sub(lim.current_bytes)
            .saturating_sub(margin_bytes);
        budget = budget.min(max_minus_margin).min(avail_minus_margin);
    }
    budget
}

/// Detect NVIDIA MIG vs forbidden CUDA MPS from an environment slice and optional process list.
pub fn detect_multi_tenant_isolation_from_env<'a, I>(
    env_pairs: I,
    running_procs_hint: Option<&str>,
) -> Result<GpuIsolationMode, LimitError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut mig_uuid: Option<String> = None;
    for (k, v) in env_pairs {
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        if matches!(
            k,
            "CUDA_MPS_PIPE_DIRECTORY"
                | "CUDA_MPS_LOG_DIRECTORY"
                | "CUDA_MPS_ACTIVE_THREAD_PERCENTAGE"
                | "CUDA_MPS_PINNED_DEVICE_MEM_LIMIT"
        ) {
            return Err(LimitError::ForbiddenMpsActive {
                reason: format!("environment sets forbidden MPS variable {k}={val}"),
            });
        }
        if matches!(k, "CUDA_VISIBLE_DEVICES" | "NVIDIA_VISIBLE_DEVICES")
            && val.split(',').any(|tok| tok.trim().starts_with("MIG-"))
        {
            mig_uuid = Some(val.to_owned());
        }
    }

    if let Some(procs) = running_procs_hint {
        let lower = procs.to_ascii_lowercase();
        if lower.contains("nvidia-cuda-mps-control") || lower.contains("nvidia-cuda-mps-server") {
            return Err(LimitError::ForbiddenMpsActive {
                reason: "detected active nvidia-cuda-mps daemon in process table".to_owned(),
            });
        }
    }

    match mig_uuid {
        Some(uuid) => Ok(GpuIsolationMode::NvidiaMig(uuid)),
        None => Ok(GpuIsolationMode::Dedicated),
    }
}

/// Detect MIG vs forbidden MPS against the live process environment.
pub fn detect_multi_tenant_isolation() -> Result<GpuIsolationMode, LimitError> {
    let vars: Vec<(String, String)> = std::env::vars().collect();
    let pairs: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    detect_multi_tenant_isolation_from_env(pairs, None)
}

/// Check if an adapter name or ICD path identifies a software rasterizer / CPU Vulkan emulator.
pub fn is_software_adapter_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const FORBIDDEN: &[&str] = &[
        "llvmpipe",
        "lavapipe",
        "lvp_icd",
        "lvp",
        "swiftshader",
        "softpipe",
        "software",
        "microsoft basic render",
        "warp",
        "emulated",
    ];
    FORBIDDEN.iter().any(|needle| {
        if *needle == "lvp" {
            // Avoid false matches on unrelated words containing "lvp"; match token boundaries or filenames.
            lower == "lvp"
                || lower.contains("lvp_")
                || lower.contains("/lvp")
                || lower.contains("lvp.")
                || lower.contains(" lvp ")
        } else {
            lower.contains(needle)
        }
    })
}

/// Fail-closed validation of Vulkan ICD selection environment variables (`VK_DRIVER_FILES`,
/// `VK_ICD_FILENAMES`, `VK_ADD_DRIVER_FILES`). Rejects `lvp_icd.json`, `lavapipe`, `swiftshader`, etc.
pub fn validate_vulkan_icd_env<'a, I>(env_pairs: I) -> Result<(), LimitError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    for (k, v) in env_pairs {
        if matches!(
            k,
            "VK_DRIVER_FILES" | "VK_ICD_FILENAMES" | "VK_ADD_DRIVER_FILES" | "VK_ADD_IMPLICIT_LAYER_PATH"
        ) && !v.trim().is_empty()
            && is_software_adapter_name(v)
        {
            return Err(LimitError::SoftwareIcdRejected {
                env_var: k.to_owned(),
                value: v.to_owned(),
            });
        }
    }
    Ok(())
}

/// Validate that a `VK_LOADER_DRIVERS_DISABLE` value blocks both `*lvp*` and `*lavapipe*`.
pub fn loader_disables_lavapipe(disable_val: &str) -> bool {
    let lower = disable_val.to_ascii_lowercase();
    lower.contains("*lvp*") && lower.contains("*lavapipe*")
}

/// Fail-closed validation of a discovered Vulkan physical device.
/// Rejects `VK_PHYSICAL_DEVICE_TYPE_CPU`, `VIRTUAL_GPU`, `OTHER`, software names,
/// and devices missing `VK_KHR_shader_atomic_int64` (`shaderBufferInt64Atomics`).
pub fn validate_vulkan_adapter(
    device_type: PhysicalDeviceType,
    device_name: &str,
    driver_name: Option<&str>,
    supports_buffer_int64_atomics: bool,
) -> Result<(), LimitError> {
    if !matches!(
        device_type,
        PhysicalDeviceType::DiscreteGpu | PhysicalDeviceType::IntegratedGpu
    ) {
        return Err(LimitError::SoftwareOrVirtualAdapterRejected {
            device_type,
            device_name: device_name.to_owned(),
        });
    }
    if is_software_adapter_name(device_name)
        || driver_name.is_some_and(is_software_adapter_name)
    {
        return Err(LimitError::SoftwareOrVirtualAdapterRejected {
            device_type,
            device_name: device_name.to_owned(),
        });
    }
    if !supports_buffer_int64_atomics {
        return Err(LimitError::MissingAtomicInt64Support {
            device_name: device_name.to_owned(),
        });
    }
    Ok(())
}

/// One deterministic command-buffer slice covering `[start .. start + len)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchSlice {
    pub start: usize,
    pub len: usize,
    pub estimated_ms: u64,
}

/// Partition `total_items` into contiguous command-buffer slices so every slice stays
/// strictly within `max_cb_ms <= MAX_COMMAND_BUFFER_MS` (250 ms) and `max_items_per_cb`.
pub fn slice_batches_for_deadline(
    total_items: usize,
    estimated_us_per_item: u64,
    max_cb_ms: u64,
    max_items_per_cb: usize,
) -> Result<Vec<BatchSlice>, LimitError> {
    if max_cb_ms == 0 || max_cb_ms > MAX_COMMAND_BUFFER_MS {
        return Err(LimitError::InvalidCommandBufferBudget { requested_ms: max_cb_ms });
    }
    if total_items == 0 {
        return Ok(Vec::new());
    }
    let per_item_us = estimated_us_per_item.max(1);
    let max_us = max_cb_ms.saturating_mul(1_000);
    let time_cap = ((max_us / per_item_us) as usize).max(1);
    let step = time_cap.min(max_items_per_cb.max(1));

    let mut out = Vec::with_capacity(total_items.div_ceil(step));
    let mut start = 0usize;
    while start < total_items {
        let len = step.min(total_items - start);
        let est_us = (len as u64).saturating_mul(per_item_us);
        let estimated_ms = est_us.div_ceil(1_000).min(max_cb_ms);
        out.push(BatchSlice { start, len, estimated_ms });
        start += len;
    }
    Ok(out)
}

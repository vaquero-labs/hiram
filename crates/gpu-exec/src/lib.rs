//! `hiram-gpu-exec` (`DEVICE` — `G9`): Supervised headless GPU compute executor.
//!
//! Zero external Rust crates on default build (Apple Metal 3.1 `.mm` shim + `MTLBinaryArchive`
//! on macOS, opt-in `vulkan` feature using dynamic `libvulkan.so.1` C-ABI on Linux, plus
//! deterministic fixed-point `--cpu-only` oracle and built-in `G9` fault-injection controls).

pub mod cpu_ref;
pub mod fault;
pub mod ipc;
pub mod limits;
pub mod metal;
pub mod sha256;
#[cfg(feature = "vulkan")]
pub mod vulkan;

use crate::fault::FaultInjection;
use crate::ipc::{
    DispatchTelemetry, FdmBeadRequest, FdmBeadResponse, FdmNozzleScreenRequest,
    FdmNozzleScreenResponse, GpuFdmResult, GpuNozzleScreenResult, STATUS_DEVICE_UNAVAILABLE,
    STATUS_FORBIDDEN_MPS, STATUS_INVALID_REQUEST, STATUS_OK, STATUS_SOFTWARE_ADAPTER_REJECTED,
    STATUS_TIMEOUT_OR_GPU_ERROR, STATUS_UNSUPPORTED_ATOMIC_INT64, STATUS_VRAM_BUDGET_EXCEEDED,
    ScreenTasksRequest, ScreenTasksResponse, StockCutRequest, StockCutResponse,
};
use crate::limits::{
    DEFAULT_DMEM_MARGIN_BYTES, DEFAULT_VRAM_CAP_BYTES, ExecutionMode, LimitError,
    MAX_COMMAND_BUFFER_MS, clamp_vram_budget, detect_multi_tenant_isolation, read_self_cgroup_dmem,
    validate_vulkan_icd_env,
};
use crate::metal::MetalError;
use std::path::PathBuf;
use std::time::Duration;

/// Configuration for an executor instance (passed via CLI args or in-process tests).
#[derive(Clone, Debug)]
pub struct ExecutorConfig {
    pub default_mode: ExecutionMode,
    pub cache_dir: Option<PathBuf>,
    pub vram_cap_bytes: u64,
    pub forced_fault: FaultInjection,
}

impl Default for ExecutorConfig {
    fn default() -> Self {
        Self {
            default_mode: ExecutionMode::AutoGpu,
            cache_dir: None,
            vram_cap_bytes: DEFAULT_VRAM_CAP_BYTES,
            forced_fault: FaultInjection::None,
        }
    }
}

/// Top-level GPU executor handling device selection, limits, Metal/Vulkan dispatch,
/// explicit `--cpu-only`, and deterministic `G9` fault injection.
pub struct GpuExecutor {
    pub config: ExecutorConfig,
}

impl GpuExecutor {
    pub fn new(config: ExecutorConfig) -> Self {
        Self { config }
    }

    fn effective_fault(&self, req_fault: FaultInjection) -> FaultInjection {
        if self.config.forced_fault != FaultInjection::None {
            self.config.forced_fault
        } else {
            req_fault
        }
    }

    fn effective_mode(&self, req_mode: ExecutionMode) -> ExecutionMode {
        if self.config.default_mode == ExecutionMode::CpuOnly {
            ExecutionMode::CpuOnly
        } else {
            req_mode
        }
    }

    fn preflight_budget_and_policy(
        &self,
        requested_vram: u64,
        mode: ExecutionMode,
    ) -> Result<u64, (u32, String)> {
        if mode != ExecutionMode::CpuOnly {
            if let Err(e) = detect_multi_tenant_isolation() {
                return Err(map_limit_error(e));
            }
            let vars: Vec<(String, String)> = std::env::vars().collect();
            let pairs: Vec<(&str, &str)> =
                vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            if let Err(e) = validate_vulkan_icd_env(pairs) {
                return Err(map_limit_error(e));
            }
        }
        let dmem = read_self_cgroup_dmem(None);
        let heap = if requested_vram > 0 {
            requested_vram
        } else {
            self.config.vram_cap_bytes
        };
        let budget = clamp_vram_budget(
            heap,
            dmem.as_ref(),
            DEFAULT_DMEM_MARGIN_BYTES,
            self.config.vram_cap_bytes,
        );
        if budget == 0 {
            return Err((
                STATUS_VRAM_BUDGET_EXCEEDED,
                "effective VRAM budget clamped to 0 by cgroup dmem.max".to_owned(),
            ));
        }
        Ok(budget)
    }

    fn check_timeout_fault(fault: FaultInjection) -> Result<(), (u32, String)> {
        if let FaultInjection::InfiniteLoopTimeout { sleep_ms } = fault {
            std::thread::sleep(Duration::from_millis(sleep_ms.min(60_000)));
            return Err((
                STATUS_TIMEOUT_OR_GPU_ERROR,
                format!("simulated infinite-loop GPU shader timeout ({sleep_ms} ms)"),
            ));
        }
        Ok(())
    }

    /// Screen a dense batch of setup-space motion tasks against mesh bounds.
    pub fn execute_screen_tasks(&self, req: &ScreenTasksRequest) -> ScreenTasksResponse {
        let mode = self.effective_mode(req.mode);
        let fault = self.effective_fault(req.fault);
        if req.max_cb_ms == 0 || req.max_cb_ms > MAX_COMMAND_BUFFER_MS {
            return ScreenTasksResponse {
                status: STATUS_INVALID_REQUEST,
                error: format!(
                    "max_cb_ms={} exceeds hard ceiling {} ms",
                    req.max_cb_ms, MAX_COMMAND_BUFFER_MS
                ),
                telemetry: DispatchTelemetry::default(),
                certs: Vec::new(),
                candidate_ring: Vec::new(),
            };
        }
        if let Err((status, error)) = Self::check_timeout_fault(fault) {
            return ScreenTasksResponse {
                status,
                error,
                telemetry: DispatchTelemetry::default(),
                certs: Vec::new(),
                candidate_ring: Vec::new(),
            };
        }
        let budget = match self.preflight_budget_and_policy(req.vram_budget_bytes, mode) {
            Ok(b) => b,
            Err((status, error)) => {
                return ScreenTasksResponse {
                    status,
                    error,
                    telemetry: DispatchTelemetry::default(),
                    certs: Vec::new(),
                    candidate_ring: Vec::new(),
                };
            }
        };

        let effective_ring_cap = match fault {
            FaultInjection::OverflowCandidateRing { max_entries } => {
                req.ring_capacity.min(max_entries)
            }
            _ => req.ring_capacity,
        };

        let exec_res = match mode {
            ExecutionMode::CpuOnly => Ok(cpu_ref::cpu_screen_tasks(
                &req.bounds,
                &req.tasks,
                req.max_cb_ms,
                effective_ring_cap,
                budget,
            )),
            ExecutionMode::MetalOnly | ExecutionMode::AutoGpu => {
                #[cfg(target_os = "macos")]
                {
                    metal::metal_screen_tasks(
                        self.config.cache_dir.as_deref(),
                        &req.bounds,
                        &req.tasks,
                        req.max_cb_ms,
                        effective_ring_cap,
                        budget,
                    )
                    .map_err(map_metal_error)
                }
                #[cfg(not(target_os = "macos"))]
                {
                    if mode == ExecutionMode::MetalOnly {
                        Err((
                            STATUS_DEVICE_UNAVAILABLE,
                            "device_unavailable: Metal requires macOS".to_owned(),
                        ))
                    } else {
                        self.vulkan_unavailable_err()
                    }
                }
            }
            ExecutionMode::VulkanOnly => self.vulkan_unavailable_err(),
        };

        match exec_res {
            Ok((mut certs, mut ring, mut telemetry)) => {
                let mut overflow = telemetry.ring_overflow;
                fault.apply_to_screen_output(&mut certs, &mut ring, &mut overflow);
                telemetry.ring_overflow = overflow;
                ScreenTasksResponse {
                    status: STATUS_OK,
                    error: String::new(),
                    telemetry,
                    certs,
                    candidate_ring: ring,
                }
            }
            Err((status, error)) => ScreenTasksResponse {
                status,
                error,
                telemetry: DispatchTelemetry::default(),
                certs: Vec::new(),
                candidate_ring: Vec::new(),
            },
        }
    }

    /// Execute sparse 64x64 tiled Tri-Dexel causal stock cutting.
    pub fn execute_stock_cut(&self, req: &StockCutRequest) -> StockCutResponse {
        let mode = self.effective_mode(req.mode);
        let fault = self.effective_fault(req.fault);
        if req.max_cb_ms == 0 || req.max_cb_ms > MAX_COMMAND_BUFFER_MS {
            return StockCutResponse {
                status: STATUS_INVALID_REQUEST,
                error: format!(
                    "max_cb_ms={} exceeds hard ceiling {} ms",
                    req.max_cb_ms, MAX_COMMAND_BUFFER_MS
                ),
                telemetry: DispatchTelemetry::default(),
                packed_lo: Vec::new(),
                packed_hi: Vec::new(),
            };
        }
        if let Err((status, error)) = Self::check_timeout_fault(fault) {
            return StockCutResponse {
                status,
                error,
                telemetry: DispatchTelemetry::default(),
                packed_lo: Vec::new(),
                packed_hi: Vec::new(),
            };
        }
        let budget = match self.preflight_budget_and_policy(req.vram_budget_bytes, mode) {
            Ok(b) => b,
            Err((status, error)) => {
                return StockCutResponse {
                    status,
                    error,
                    telemetry: DispatchTelemetry::default(),
                    packed_lo: Vec::new(),
                    packed_hi: Vec::new(),
                };
            }
        };

        let exec_res = match mode {
            ExecutionMode::CpuOnly => Ok(cpu_ref::cpu_stock_cut(
                &req.params,
                &req.active_tiles,
                &req.segments,
                req.max_cb_ms,
                budget,
            )),
            ExecutionMode::MetalOnly | ExecutionMode::AutoGpu => {
                #[cfg(target_os = "macos")]
                {
                    metal::metal_stock_cut(
                        self.config.cache_dir.as_deref(),
                        &req.params,
                        &req.active_tiles,
                        &req.segments,
                        req.max_cb_ms,
                        budget,
                    )
                    .map_err(map_metal_error)
                }
                #[cfg(not(target_os = "macos"))]
                {
                    if mode == ExecutionMode::MetalOnly {
                        Err((
                            STATUS_DEVICE_UNAVAILABLE,
                            "device_unavailable: Metal requires macOS".to_owned(),
                        ))
                    } else {
                        self.vulkan_unavailable_err()
                    }
                }
            }
            ExecutionMode::VulkanOnly => self.vulkan_unavailable_err(),
        };

        match exec_res {
            Ok((packed_lo, mut packed_hi, telemetry)) => {
                fault.apply_to_stock_output(&mut packed_hi);
                StockCutResponse {
                    status: STATUS_OK,
                    error: String::new(),
                    telemetry,
                    packed_lo,
                    packed_hi,
                }
            }
            Err((status, error)) => StockCutResponse {
                status,
                error,
                telemetry: DispatchTelemetry::default(),
                packed_lo: Vec::new(),
                packed_hi: Vec::new(),
            },
        }
    }

    /// Execute FDM stadium-capsule deposition + CAD SDF diff.
    pub fn execute_fdm_bead(&self, req: &FdmBeadRequest) -> FdmBeadResponse {
        let mode = self.effective_mode(req.mode);
        let fault = self.effective_fault(req.fault);
        if req.max_cb_ms == 0 || req.max_cb_ms > MAX_COMMAND_BUFFER_MS {
            return FdmBeadResponse {
                status: STATUS_INVALID_REQUEST,
                error: format!(
                    "max_cb_ms={} exceeds hard ceiling {} ms",
                    req.max_cb_ms, MAX_COMMAND_BUFFER_MS
                ),
                telemetry: DispatchTelemetry::default(),
                result: GpuFdmResult::default(),
            };
        }
        if let Err((status, error)) = Self::check_timeout_fault(fault) {
            return FdmBeadResponse {
                status,
                error,
                telemetry: DispatchTelemetry::default(),
                result: GpuFdmResult::default(),
            };
        }
        let budget = match self.preflight_budget_and_policy(req.vram_budget_bytes, mode) {
            Ok(b) => b,
            Err((status, error)) => {
                return FdmBeadResponse {
                    status,
                    error,
                    telemetry: DispatchTelemetry::default(),
                    result: GpuFdmResult::default(),
                };
            }
        };

        let exec_res = match mode {
            ExecutionMode::CpuOnly => Ok(cpu_ref::cpu_fdm_bead(
                &req.params,
                &req.beads,
                &req.sdf_grid,
                req.max_cb_ms,
                budget,
            )),
            ExecutionMode::MetalOnly | ExecutionMode::AutoGpu => {
                #[cfg(target_os = "macos")]
                {
                    metal::metal_fdm_bead(
                        self.config.cache_dir.as_deref(),
                        &req.params,
                        &req.beads,
                        &req.sdf_grid,
                        req.max_cb_ms,
                        budget,
                    )
                    .map_err(map_metal_error)
                }
                #[cfg(not(target_os = "macos"))]
                {
                    if mode == ExecutionMode::MetalOnly {
                        Err((
                            STATUS_DEVICE_UNAVAILABLE,
                            "device_unavailable: Metal requires macOS".to_owned(),
                        ))
                    } else {
                        self.vulkan_unavailable_err()
                    }
                }
            }
            ExecutionMode::VulkanOnly => self.vulkan_unavailable_err(),
        };

        match exec_res {
            Ok((result, telemetry)) => FdmBeadResponse {
                status: STATUS_OK,
                error: String::new(),
                telemetry,
                result,
            },
            Err((status, error)) => FdmBeadResponse {
                status,
                error,
                telemetry: DispatchTelemetry::default(),
                result: GpuFdmResult::default(),
            },
        }
    }

    /// Execute additive FDM multi-slab (`K_MAX = 4`) + nozzle-cone/shroud/gantry screening.
    pub fn execute_fdm_nozzle_screen(
        &self,
        req: &FdmNozzleScreenRequest,
    ) -> FdmNozzleScreenResponse {
        let mode = self.effective_mode(req.mode);
        let fault = self.effective_fault(req.fault);
        if req.max_cb_ms == 0 || req.max_cb_ms > MAX_COMMAND_BUFFER_MS {
            return FdmNozzleScreenResponse {
                status: STATUS_INVALID_REQUEST,
                error: format!(
                    "max_cb_ms={} exceeds hard ceiling {} ms",
                    req.max_cb_ms, MAX_COMMAND_BUFFER_MS
                ),
                telemetry: DispatchTelemetry::default(),
                result: GpuNozzleScreenResult::default(),
                candidates: Vec::new(),
            };
        }
        if let Err((status, error)) = Self::check_timeout_fault(fault) {
            return FdmNozzleScreenResponse {
                status,
                error,
                telemetry: DispatchTelemetry::default(),
                result: GpuNozzleScreenResult::default(),
                candidates: Vec::new(),
            };
        }
        let budget = match self.preflight_budget_and_policy(req.vram_budget_bytes, mode) {
            Ok(b) => b,
            Err((status, error)) => {
                return FdmNozzleScreenResponse {
                    status,
                    error,
                    telemetry: DispatchTelemetry::default(),
                    result: GpuNozzleScreenResult::default(),
                    candidates: Vec::new(),
                };
            }
        };

        let mut params = req.params;
        if let FaultInjection::OverflowCandidateRing { max_entries } = fault {
            params.candidate_capacity = params.candidate_capacity.min(max_entries);
        }
        params.bead_count = req.beads.len() as u32;
        params.sample_count = req.samples.len() as u32;
        params.offset_count = req.offsets.len() as u32;

        let exec_res = match mode {
            ExecutionMode::CpuOnly => cpu_ref::cpu_fdm_nozzle_screen(
                &params,
                &req.beads,
                &req.samples,
                &req.offsets,
                req.max_cb_ms,
                budget,
            ),
            ExecutionMode::MetalOnly | ExecutionMode::AutoGpu => {
                #[cfg(target_os = "macos")]
                {
                    metal::metal_fdm_nozzle_screen(
                        self.config.cache_dir.as_deref(),
                        &params,
                        &req.beads,
                        &req.samples,
                        &req.offsets,
                        req.max_cb_ms,
                        budget,
                    )
                    .map_err(map_metal_error)
                }
                #[cfg(not(target_os = "macos"))]
                {
                    if mode == ExecutionMode::MetalOnly {
                        Err((
                            STATUS_DEVICE_UNAVAILABLE,
                            "device_unavailable: Metal requires macOS".to_owned(),
                        ))
                    } else {
                        self.vulkan_unavailable_err()
                    }
                }
            }
            ExecutionMode::VulkanOnly => self.vulkan_unavailable_err(),
        };

        match exec_res {
            Ok((result, candidates, telemetry)) => FdmNozzleScreenResponse {
                status: STATUS_OK,
                error: String::new(),
                telemetry,
                result,
                candidates,
            },
            Err((status, error)) => FdmNozzleScreenResponse {
                status,
                error,
                telemetry: DispatchTelemetry::default(),
                result: GpuNozzleScreenResult::default(),
                candidates: Vec::new(),
            },
        }
    }

    fn vulkan_unavailable_err<T>(&self) -> Result<T, (u32, String)> {
        #[cfg(feature = "vulkan")]
        {
            match vulkan::probe_host_vulkan(self.config.vram_cap_bytes) {
                Ok(dev) => Err((
                    STATUS_DEVICE_UNAVAILABLE,
                    format!(
                        "qualified Vulkan device '{}' probed; SPIR-V runtime pipeline requires Linux driver dispatch",
                        dev.adapter.device_name
                    ),
                )),
                Err(vulkan::VulkanError::PolicyRejected(lim)) => Err(map_limit_error(lim)),
                Err(e) => Err((STATUS_DEVICE_UNAVAILABLE, e.to_string())),
            }
        }
        #[cfg(not(feature = "vulkan"))]
        {
            Err((
                STATUS_DEVICE_UNAVAILABLE,
                "device_unavailable: built without --features vulkan".to_owned(),
            ))
        }
    }

    /// Render a deterministic zero-dependency JSON capability report for `hiram-gpu-exec doctor`.
    pub fn doctor_json(&self) -> String {
        let m = metal::probe_device();
        let iso = detect_multi_tenant_isolation();
        let dmem = read_self_cgroup_dmem(None);
        let msl_sha = metal::msl_bundle_sha256();
        let iso_str = match &iso {
            Ok(limits::GpuIsolationMode::Dedicated) => "dedicated".to_owned(),
            Ok(limits::GpuIsolationMode::NvidiaMig(u)) => format!("nvidia-mig:{u}"),
            Ok(limits::GpuIsolationMode::ForbiddenMps(r)) => format!("forbidden-mps:{r}"),
            Err(e) => e.to_string(),
        };
        let dmem_max = dmem
            .as_ref()
            .and_then(|d| d.max_bytes)
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".to_owned());
        format!(
            "{{\"kind\":\"gpu-exec.doctor.v1\",\"mode\":\"{}\",\"metalAvailable\":{},\"metalSupportsAtomicUlong\":{},\"metalDeviceName\":\"{}\",\"metalRegistryId\":{},\"osVersion\":\"{}\",\"mslSourceSha256\":\"{}\",\"isolation\":\"{}\",\"dmemMaxBytes\":{},\"maxCommandBufferMs\":{},\"vramCapBytes\":{},\"vulkanFeatureEnabled\":{}}}",
            json_escape(self.config.default_mode.as_str()),
            m.available,
            m.supports_atomic_ulong,
            json_escape(&m.device_name),
            m.registry_id,
            json_escape(&m.os_version),
            msl_sha,
            json_escape(&iso_str),
            dmem_max,
            MAX_COMMAND_BUFFER_MS,
            self.config.vram_cap_bytes,
            cfg!(feature = "vulkan"),
        )
    }
}

fn map_limit_error(e: LimitError) -> (u32, String) {
    let status = match &e {
        LimitError::SoftwareOrVirtualAdapterRejected { .. }
        | LimitError::SoftwareIcdRejected { .. } => STATUS_SOFTWARE_ADAPTER_REJECTED,
        LimitError::MissingAtomicInt64Support { .. } => STATUS_UNSUPPORTED_ATOMIC_INT64,
        LimitError::ForbiddenMpsActive { .. } => STATUS_FORBIDDEN_MPS,
        LimitError::VramBudgetExhausted { .. } => STATUS_VRAM_BUDGET_EXCEEDED,
        LimitError::InvalidCommandBufferBudget { .. } => STATUS_INVALID_REQUEST,
    };
    (status, e.to_string())
}

#[cfg(target_os = "macos")]
fn map_metal_error(e: MetalError) -> (u32, String) {
    let status = match &e {
        MetalError::DeviceUnavailable(_) => STATUS_DEVICE_UNAVAILABLE,
        MetalError::UnsupportedAtomicInt64(_) => STATUS_UNSUPPORTED_ATOMIC_INT64,
        MetalError::VramBudgetExceeded(_) => STATUS_VRAM_BUDGET_EXCEEDED,
        MetalError::TimeoutOrGpuError(_) => STATUS_TIMEOUT_OR_GPU_ERROR,
        MetalError::InvalidArg(_) => STATUS_INVALID_REQUEST,
        MetalError::CompileFailed(_)
        | MetalError::PipelineFailed(_)
        | MetalError::ArchiveMiss(_)
        | MetalError::DispatchFailed(_) => STATUS_TIMEOUT_OR_GPU_ERROR,
    };
    (status, e.to_string())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

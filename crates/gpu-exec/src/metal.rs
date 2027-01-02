//! Safe Apple Metal 3.1 compute backend (`native/metal_shim.mm`, zero external Rust crates).
//!
//! - Runtime MSL 3.1 compilation (`MTLLanguageVersion3_1`, safe math)
//! - Serialized `MTLBinaryArchive` cache pinned by `(registryID, osVersion, mslSourceSha256)`
//!   with `MTLPipelineOptionFailOnBinaryArchiveMiss` on warm loads
//! - Graceful fail-closed `device_unavailable` when `MTLCopyAllDevices() == 0`
//!   (e.g. inside Seatbelt-sandboxed macOS CPU workers) — NEVER silent fake Pass.

use crate::ipc::{
    DispatchTelemetry, GpuCutSegment, GpuFdmBead, GpuFdmParams, GpuFdmResult, GpuFdmSlabBead,
    GpuMeshBounds, GpuNozzleCandidate, GpuNozzleOffset, GpuNozzleSample, GpuNozzleScreenParams,
    GpuNozzleScreenResult, GpuStockGridParams, GpuTaskCert, GpuTaskInput, GpuTileCoord,
    pack_stock_cell,
};
use crate::limits::MAX_COMMAND_BUFFER_MS;
use crate::sha256::sha256_hex;
use std::path::{Path, PathBuf};

pub const TRIDEXEL_MSL_SOURCE: &str = include_str!("../shaders/tridexel.metal");
pub const FDM_BEAD_MSL_SOURCE: &str = include_str!("../shaders/fdm_bead.metal");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetalDeviceInfo {
    pub available: bool,
    pub supports_atomic_ulong: bool,
    pub registry_id: u64,
    pub recommended_max_working_set_bytes: u64,
    pub max_buffer_length_bytes: u64,
    pub device_name: String,
    pub os_version: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetalError {
    DeviceUnavailable(String),
    UnsupportedAtomicInt64(String),
    CompileFailed(String),
    PipelineFailed(String),
    ArchiveMiss(String),
    VramBudgetExceeded(String),
    DispatchFailed(String),
    TimeoutOrGpuError(String),
    InvalidArg(String),
}

impl std::fmt::Display for MetalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeviceUnavailable(s) => write!(f, "device_unavailable: {s}"),
            Self::UnsupportedAtomicInt64(s) => write!(f, "unsupported_atomic_int64: {s}"),
            Self::CompileFailed(s) => write!(f, "msl_compile_failed: {s}"),
            Self::PipelineFailed(s) => write!(f, "metal_pipeline_failed: {s}"),
            Self::ArchiveMiss(s) => write!(f, "metal_archive_miss: {s}"),
            Self::VramBudgetExceeded(s) => write!(f, "vram_budget_exceeded: {s}"),
            Self::DispatchFailed(s) => write!(f, "metal_dispatch_failed: {s}"),
            Self::TimeoutOrGpuError(s) => write!(f, "gpu_timeout_or_error: {s}"),
            Self::InvalidArg(s) => write!(f, "invalid_arg: {s}"),
        }
    }
}

impl std::error::Error for MetalError {}

/// Compute SHA-256 digest of the combined embedded MSL 3.1 shader sources.
pub fn msl_bundle_sha256() -> String {
    let mut combined = Vec::with_capacity(TRIDEXEL_MSL_SOURCE.len() + FDM_BEAD_MSL_SOURCE.len() + 1);
    combined.extend_from_slice(TRIDEXEL_MSL_SOURCE.as_bytes());
    combined.push(b'\n');
    combined.extend_from_slice(FDM_BEAD_MSL_SOURCE.as_bytes());
    sha256_hex(&combined)
}

/// Deterministic `MTLBinaryArchive` cache filename pinned by `(registryID, osVersion, mslSourceSha256)`.
pub fn binary_archive_cache_path(
    cache_dir: &Path,
    registry_id: u64,
    os_version: &str,
    msl_source_sha256: &str,
) -> PathBuf {
    let os_hash = sha256_hex(os_version.as_bytes());
    let src_prefix = &msl_source_sha256[..msl_source_sha256.len().min(16)];
    let file_name = format!(
        "hiram_msl31_{registry_id:016x}_{}_{src_prefix}.metalarchive",
        &os_hash[..16]
    );
    cache_dir.join(file_name)
}

#[cfg(target_os = "macos")]
mod ffi {
    use super::*;
    use std::ffi::{CStr, CString};

    pub const HIRAM_METAL_OK: i32 = 0;
    pub const HIRAM_METAL_DEVICE_UNAVAILABLE: i32 = 1;
    pub const HIRAM_METAL_UNSUPPORTED_ATOMIC_INT64: i32 = 2;
    pub const HIRAM_METAL_COMPILE_FAILED: i32 = 3;
    pub const HIRAM_METAL_PIPELINE_FAILED: i32 = 4;
    pub const HIRAM_METAL_DISPATCH_FAILED: i32 = 5;
    pub const HIRAM_METAL_INVALID_ARG: i32 = 6;
    pub const HIRAM_METAL_OUT_OF_MEMORY: i32 = 7;
    pub const HIRAM_METAL_ARCHIVE_MISS: i32 = 8;
    pub const HIRAM_METAL_TIMEOUT_OR_GPU_ERROR: i32 = 9;

    #[repr(C)]
    pub struct RawMetalDeviceInfo {
        pub available: i32,
        pub supports_atomic_ulong: i32,
        pub registry_id: u64,
        pub recommended_max_working_set_bytes: u64,
        pub max_buffer_length_bytes: u64,
        pub device_name: [u8; 128],
        pub os_version: [u8; 64],
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct RawMetalDispatchStats {
        pub binary_archive_hit: u32,
        pub command_buffer_count: u32,
        pub max_cb_elapsed_us: u64,
        pub total_gpu_elapsed_us: u64,
        pub peak_allocated_bytes: u64,
        pub ring_overflow: u32,
        pub ring_entries_written: u32,
    }

    unsafe extern "C" {
        pub fn hiram_metal_probe_device(out_info: *mut RawMetalDeviceInfo) -> i32;

        pub fn hiram_metal_warmup_archive(
            tridexel_msl: *const u8,
            tridexel_msl_len: usize,
            fdm_msl: *const u8,
            fdm_msl_len: usize,
            archive_path: *const u8,
            require_warm_hit: i32,
            out_archive_hit: *mut u32,
            err_buf: *mut u8,
            err_buf_len: usize,
        ) -> i32;

        pub fn hiram_metal_screen_tasks(
            tridexel_msl: *const u8,
            tridexel_msl_len: usize,
            archive_path: *const u8,
            bounds: *const GpuMeshBounds,
            tasks: *const GpuTaskInput,
            task_count: u32,
            max_tasks_per_cb: u32,
            ring_capacity: u32,
            vram_budget_bytes: u64,
            out_certs: *mut GpuTaskCert,
            out_candidate_ring: *mut u32,
            out_stats: *mut RawMetalDispatchStats,
            err_buf: *mut u8,
            err_buf_len: usize,
        ) -> i32;

        pub fn hiram_metal_stock_cut(
            tridexel_msl: *const u8,
            tridexel_msl_len: usize,
            archive_path: *const u8,
            params: *const GpuStockGridParams,
            active_tiles: *const GpuTileCoord,
            active_tile_count: u32,
            segments: *const GpuCutSegment,
            seg_count: u32,
            max_segs_per_cb: u32,
            vram_budget_bytes: u64,
            inout_packed_lo: *mut u64,
            inout_packed_hi: *mut u64,
            out_stats: *mut RawMetalDispatchStats,
            err_buf: *mut u8,
            err_buf_len: usize,
        ) -> i32;

        pub fn hiram_metal_fdm_bead(
            fdm_msl: *const u8,
            fdm_msl_len: usize,
            archive_path: *const u8,
            params: *const GpuFdmParams,
            beads: *const GpuFdmBead,
            bead_count: u32,
            sdf_grid: *const f32,
            sdf_len: u32,
            max_beads_per_cb: u32,
            vram_budget_bytes: u64,
            out_result: *mut GpuFdmResult,
            out_stats: *mut RawMetalDispatchStats,
            err_buf: *mut u8,
            err_buf_len: usize,
        ) -> i32;

        pub fn hiram_metal_fdm_nozzle_screen(
            fdm_msl: *const u8,
            fdm_msl_len: usize,
            archive_path: *const u8,
            params: *const GpuNozzleScreenParams,
            beads: *const GpuFdmSlabBead,
            bead_count: u32,
            samples: *const GpuNozzleSample,
            sample_count: u32,
            offsets: *const GpuNozzleOffset,
            offset_count: u32,
            max_beads_per_cb: u32,
            max_samples_per_cb: u32,
            vram_budget_bytes: u64,
            out_candidates: *mut GpuNozzleCandidate,
            out_result: *mut GpuNozzleScreenResult,
            out_stats: *mut RawMetalDispatchStats,
            err_buf: *mut u8,
            err_buf_len: usize,
        ) -> i32;
    }

    pub fn c_buf_to_string(buf: &[u8]) -> String {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    }

    pub fn map_status(code: i32, err_buf: &[u8]) -> Result<(), MetalError> {
        if code == HIRAM_METAL_OK {
            return Ok(());
        }
        let msg = c_buf_to_string(err_buf);
        let msg = if msg.is_empty() {
            format!("metal status code {code}")
        } else {
            msg
        };
        Err(match code {
            HIRAM_METAL_DEVICE_UNAVAILABLE => MetalError::DeviceUnavailable(msg),
            HIRAM_METAL_UNSUPPORTED_ATOMIC_INT64 => MetalError::UnsupportedAtomicInt64(msg),
            HIRAM_METAL_COMPILE_FAILED => MetalError::CompileFailed(msg),
            HIRAM_METAL_PIPELINE_FAILED => MetalError::PipelineFailed(msg),
            HIRAM_METAL_OUT_OF_MEMORY => MetalError::VramBudgetExceeded(msg),
            HIRAM_METAL_ARCHIVE_MISS => MetalError::ArchiveMiss(msg),
            HIRAM_METAL_TIMEOUT_OR_GPU_ERROR => MetalError::TimeoutOrGpuError(msg),
            HIRAM_METAL_INVALID_ARG => MetalError::InvalidArg(msg),
            HIRAM_METAL_DISPATCH_FAILED => MetalError::DispatchFailed(msg),
            _ => MetalError::DispatchFailed(msg),
        })
    }

    pub fn archive_cstr(cache_dir: Option<&Path>, info: &MetalDeviceInfo) -> Option<CString> {
        let dir = cache_dir?;
        let sha = msl_bundle_sha256();
        let path = binary_archive_cache_path(dir, info.registry_id, &info.os_version, &sha);
        CString::new(path.to_string_lossy().as_bytes()).ok()
    }

    pub fn cstr_ptr(opt: &Option<CString>) -> *const u8 {
        match opt {
            Some(s) => s.as_ptr().cast::<u8>(),
            None => std::ptr::null(),
        }
    }

    pub fn os_cstr_from_bytes(buf: &[u8]) -> String {
        CStr::from_bytes_until_nul(buf)
            .ok()
            .and_then(|c| c.to_str().ok())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| c_buf_to_string(buf))
    }
}

/// Probe visible Apple Metal devices. Returns `Ok(info)` with `available == false` cleanly
/// when `MTLCopyAllDevices() == 0` (e.g. macOS Seatbelt sandbox).
pub fn probe_device() -> MetalDeviceInfo {
    #[cfg(target_os = "macos")]
    {
        let mut raw = ffi::RawMetalDeviceInfo {
            available: 0,
            supports_atomic_ulong: 0,
            registry_id: 0,
            recommended_max_working_set_bytes: 0,
            max_buffer_length_bytes: 0,
            device_name: [0; 128],
            os_version: [0; 64],
        };
        // SAFETY: `raw` is properly initialized stack storage matching `HiramMetalDeviceInfo`.
        let _ = unsafe { ffi::hiram_metal_probe_device(&mut raw) };
        MetalDeviceInfo {
            available: raw.available != 0,
            supports_atomic_ulong: raw.supports_atomic_ulong != 0,
            registry_id: raw.registry_id,
            recommended_max_working_set_bytes: raw.recommended_max_working_set_bytes,
            max_buffer_length_bytes: raw.max_buffer_length_bytes,
            device_name: ffi::os_cstr_from_bytes(&raw.device_name),
            os_version: ffi::os_cstr_from_bytes(&raw.os_version),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        MetalDeviceInfo {
            available: false,
            supports_atomic_ulong: false,
            registry_id: 0,
            recommended_max_working_set_bytes: 0,
            max_buffer_length_bytes: 0,
            device_name: String::new(),
            os_version: std::env::consts::OS.to_owned(),
        }
    }
}

/// Compile or warm-load all MSL 3.1 pipelines into a pinned `MTLBinaryArchive`.
/// Returns `Ok(binary_archive_hit)` or fail-closed `Err(MetalError::DeviceUnavailable(..))`.
pub fn warmup_binary_archive(
    cache_dir: &Path,
    require_warm_hit: bool,
) -> Result<(MetalDeviceInfo, PathBuf, bool), MetalError> {
    let info = probe_device();
    if !info.available {
        return Err(MetalError::DeviceUnavailable(
            "MTLCopyAllDevices() returned 0 (sandboxed or headless host without Metal)".to_owned(),
        ));
    }
    if !info.supports_atomic_ulong {
        return Err(MetalError::UnsupportedAtomicInt64(format!(
            "Metal device '{}' lacks MSL 3.1 atomic_ulong",
            info.device_name
        )));
    }
    #[cfg(target_os = "macos")]
    {
        let sha = msl_bundle_sha256();
        let path = binary_archive_cache_path(cache_dir, info.registry_id, &info.os_version, &sha);
        let cpath = std::ffi::CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| MetalError::InvalidArg("archive path contains NUL".to_owned()))?;
        let mut hit = 0u32;
        let mut err_buf = [0u8; 512];
        // SAFETY: all pointers remain valid for the duration of the FFI call.
        let rc = unsafe {
            ffi::hiram_metal_warmup_archive(
                TRIDEXEL_MSL_SOURCE.as_ptr(),
                TRIDEXEL_MSL_SOURCE.len(),
                FDM_BEAD_MSL_SOURCE.as_ptr(),
                FDM_BEAD_MSL_SOURCE.len(),
                cpath.as_ptr().cast::<u8>(),
                i32::from(require_warm_hit),
                &mut hit,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        ffi::map_status(rc, &err_buf)?;
        Ok((info, path, hit != 0))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cache_dir, require_warm_hit);
        Err(MetalError::DeviceUnavailable("Metal is macOS-only".to_owned()))
    }
}

/// Dispatch broad-phase task screening on Metal with `<=250 ms` CB slicing.
pub fn metal_screen_tasks(
    cache_dir: Option<&Path>,
    bounds: &GpuMeshBounds,
    tasks: &[GpuTaskInput],
    max_cb_ms: u64,
    ring_capacity: u32,
    vram_budget_bytes: u64,
) -> Result<(Vec<GpuTaskCert>, Vec<u32>, DispatchTelemetry), MetalError> {
    let info = probe_device();
    if !info.available {
        return Err(MetalError::DeviceUnavailable(
            "MTLCopyAllDevices() returned 0".to_owned(),
        ));
    }
    if !info.supports_atomic_ulong {
        return Err(MetalError::UnsupportedAtomicInt64(info.device_name.clone()));
    }
    #[cfg(target_os = "macos")]
    {
        let clamped_cb = max_cb_ms.clamp(1, MAX_COMMAND_BUFFER_MS);
        let max_tasks_per_cb = ((clamped_cb * 1_000) / 2).clamp(1024, 65_536) as u32;
        let archive_c = ffi::archive_cstr(cache_dir, &info);

        let mut certs = vec![GpuTaskCert::default(); tasks.len()];
        let mut ring = vec![0u32; ring_capacity as usize];
        let mut stats = ffi::RawMetalDispatchStats::default();
        let mut err_buf = [0u8; 512];

        // SAFETY: slice pointers and lengths match the C ABI contract in metal_shim.h.
        let rc = unsafe {
            ffi::hiram_metal_screen_tasks(
                TRIDEXEL_MSL_SOURCE.as_ptr(),
                TRIDEXEL_MSL_SOURCE.len(),
                ffi::cstr_ptr(&archive_c),
                bounds,
                tasks.as_ptr(),
                tasks.len() as u32,
                max_tasks_per_cb,
                ring_capacity,
                vram_budget_bytes,
                certs.as_mut_ptr(),
                ring.as_mut_ptr(),
                &mut stats,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        ffi::map_status(rc, &err_buf)?;
        ring.truncate(stats.ring_entries_written as usize);

        let telemetry = DispatchTelemetry {
            backend: "metal-tridexel-v1".to_owned(),
            device_name: info.device_name,
            device_registry_id: info.registry_id,
            os_version: info.os_version,
            binary_archive_hit: stats.binary_archive_hit != 0,
            command_buffer_count: stats.command_buffer_count,
            max_cb_elapsed_us: stats.max_cb_elapsed_us,
            total_gpu_elapsed_us: stats.total_gpu_elapsed_us,
            peak_allocated_bytes: stats.peak_allocated_bytes,
            vram_budget_bytes,
            ring_overflow: stats.ring_overflow != 0,
        };
        Ok((certs, ring, telemetry))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cache_dir, bounds, tasks, max_cb_ms, ring_capacity, vram_budget_bytes);
        Err(MetalError::DeviceUnavailable("Metal is macOS-only".to_owned()))
    }
}

/// Dispatch sparse `64x64` tiled Tri-Dexel causal stock cutting on Metal (`atomic_ulong`).
pub fn metal_stock_cut(
    cache_dir: Option<&Path>,
    params: &GpuStockGridParams,
    active_tiles: &[GpuTileCoord],
    segments: &[GpuCutSegment],
    max_cb_ms: u64,
    vram_budget_bytes: u64,
) -> Result<(Vec<u64>, Vec<u64>, DispatchTelemetry), MetalError> {
    let info = probe_device();
    if !info.available {
        return Err(MetalError::DeviceUnavailable(
            "MTLCopyAllDevices() returned 0".to_owned(),
        ));
    }
    if !info.supports_atomic_ulong {
        return Err(MetalError::UnsupportedAtomicInt64(info.device_name.clone()));
    }
    #[cfg(target_os = "macos")]
    {
        let clamped_cb = max_cb_ms.clamp(1, MAX_COMMAND_BUFFER_MS);
        let max_segs_per_cb = ((clamped_cb * 1_000) / 50).clamp(64, 4096) as u32;
        let archive_c = ffi::archive_cstr(cache_dir, &info);

        let total_cells = active_tiles.len().saturating_mul(4096);
        let init_word = pack_stock_cell(params.init_z_10nm, u32::MAX);
        let mut packed_lo = vec![init_word; total_cells];
        let mut packed_hi = vec![init_word; total_cells];
        let mut stats = ffi::RawMetalDispatchStats::default();
        let mut err_buf = [0u8; 512];

        // SAFETY: buffers have exact capacity `active_tiles.len() * 4096` u64 entries.
        let rc = unsafe {
            ffi::hiram_metal_stock_cut(
                TRIDEXEL_MSL_SOURCE.as_ptr(),
                TRIDEXEL_MSL_SOURCE.len(),
                ffi::cstr_ptr(&archive_c),
                params,
                active_tiles.as_ptr(),
                active_tiles.len() as u32,
                segments.as_ptr(),
                segments.len() as u32,
                max_segs_per_cb,
                vram_budget_bytes,
                packed_lo.as_mut_ptr(),
                packed_hi.as_mut_ptr(),
                &mut stats,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        ffi::map_status(rc, &err_buf)?;

        let telemetry = DispatchTelemetry {
            backend: "metal-tridexel-v1".to_owned(),
            device_name: info.device_name,
            device_registry_id: info.registry_id,
            os_version: info.os_version,
            binary_archive_hit: stats.binary_archive_hit != 0,
            command_buffer_count: stats.command_buffer_count,
            max_cb_elapsed_us: stats.max_cb_elapsed_us,
            total_gpu_elapsed_us: stats.total_gpu_elapsed_us,
            peak_allocated_bytes: stats.peak_allocated_bytes,
            vram_budget_bytes,
            ring_overflow: false,
        };
        Ok((packed_lo, packed_hi, telemetry))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cache_dir, params, active_tiles, segments, max_cb_ms, vram_budget_bytes);
        Err(MetalError::DeviceUnavailable("Metal is macOS-only".to_owned()))
    }
}

/// Dispatch FDM stadium-capsule + CAD SDF diff on Metal (`0.1 pL` `u32` atomic volume).
pub fn metal_fdm_bead(
    cache_dir: Option<&Path>,
    params: &GpuFdmParams,
    beads: &[GpuFdmBead],
    sdf_grid: &[f32],
    max_cb_ms: u64,
    vram_budget_bytes: u64,
) -> Result<(GpuFdmResult, DispatchTelemetry), MetalError> {
    let info = probe_device();
    if !info.available {
        return Err(MetalError::DeviceUnavailable(
            "MTLCopyAllDevices() returned 0".to_owned(),
        ));
    }
    if !info.supports_atomic_ulong {
        return Err(MetalError::UnsupportedAtomicInt64(info.device_name.clone()));
    }
    #[cfg(target_os = "macos")]
    {
        let clamped_cb = max_cb_ms.clamp(1, MAX_COMMAND_BUFFER_MS);
        let max_beads_per_cb = ((clamped_cb * 1_000) / 50).clamp(64, 4096) as u32;
        let archive_c = ffi::archive_cstr(cache_dir, &info);

        let mut result = GpuFdmResult::default();
        let mut stats = ffi::RawMetalDispatchStats::default();
        let mut err_buf = [0u8; 512];

        // SAFETY: all slices and output structs stay alive for the FFI call.
        let rc = unsafe {
            ffi::hiram_metal_fdm_bead(
                FDM_BEAD_MSL_SOURCE.as_ptr(),
                FDM_BEAD_MSL_SOURCE.len(),
                ffi::cstr_ptr(&archive_c),
                params,
                beads.as_ptr(),
                beads.len() as u32,
                sdf_grid.as_ptr(),
                sdf_grid.len() as u32,
                max_beads_per_cb,
                vram_budget_bytes,
                &mut result,
                &mut stats,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        ffi::map_status(rc, &err_buf)?;

        let telemetry = DispatchTelemetry {
            backend: "metal-fdm-bead-v1".to_owned(),
            device_name: info.device_name,
            device_registry_id: info.registry_id,
            os_version: info.os_version,
            binary_archive_hit: stats.binary_archive_hit != 0,
            command_buffer_count: stats.command_buffer_count,
            max_cb_elapsed_us: stats.max_cb_elapsed_us,
            total_gpu_elapsed_us: stats.total_gpu_elapsed_us,
            peak_allocated_bytes: stats.peak_allocated_bytes,
            vram_budget_bytes,
            ring_overflow: false,
        };
        Ok((result, telemetry))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cache_dir, params, beads, sdf_grid, max_cb_ms, vram_budget_bytes);
        Err(MetalError::DeviceUnavailable("Metal is macOS-only".to_owned()))
    }
}

/// Dispatch additive FDM multi-slab (`K_MAX = 4`) + nozzle-cone/shroud/gantry collision screening on Metal.
pub fn metal_fdm_nozzle_screen(
    cache_dir: Option<&Path>,
    params: &GpuNozzleScreenParams,
    beads: &[GpuFdmSlabBead],
    samples: &[GpuNozzleSample],
    offsets: &[GpuNozzleOffset],
    max_cb_ms: u64,
    vram_budget_bytes: u64,
) -> Result<(GpuNozzleScreenResult, Vec<GpuNozzleCandidate>, DispatchTelemetry), MetalError> {
    let info = probe_device();
    if !info.available {
        return Err(MetalError::DeviceUnavailable(
            "MTLCopyAllDevices() returned 0".to_owned(),
        ));
    }
    if !info.supports_atomic_ulong {
        return Err(MetalError::UnsupportedAtomicInt64(info.device_name.clone()));
    }
    #[cfg(target_os = "macos")]
    {
        let clamped_cb = max_cb_ms.clamp(1, MAX_COMMAND_BUFFER_MS);
        let max_beads_per_cb = ((clamped_cb * 1_000) / 50).clamp(64, 4096) as u32;
        let max_samples_per_cb = ((clamped_cb * 1_000) / 10).clamp(256, 16_384) as u32;
        let archive_c = ffi::archive_cstr(cache_dir, &info);

        let mut candidates =
            vec![GpuNozzleCandidate::default(); params.candidate_capacity as usize];
        let mut result = GpuNozzleScreenResult::default();
        let mut stats = ffi::RawMetalDispatchStats::default();
        let mut err_buf = [0u8; 512];

        // SAFETY: all slices and output structs stay alive for the duration of the FFI call.
        let rc = unsafe {
            ffi::hiram_metal_fdm_nozzle_screen(
                FDM_BEAD_MSL_SOURCE.as_ptr(),
                FDM_BEAD_MSL_SOURCE.len(),
                ffi::cstr_ptr(&archive_c),
                params,
                beads.as_ptr(),
                beads.len() as u32,
                samples.as_ptr(),
                samples.len() as u32,
                offsets.as_ptr(),
                offsets.len() as u32,
                max_beads_per_cb,
                max_samples_per_cb,
                vram_budget_bytes,
                if candidates.is_empty() {
                    std::ptr::null_mut()
                } else {
                    candidates.as_mut_ptr()
                },
                &mut result,
                &mut stats,
                err_buf.as_mut_ptr(),
                err_buf.len(),
            )
        };
        ffi::map_status(rc, &err_buf)?;
        candidates.truncate(result.candidate_count as usize);
        candidates.sort_by_key(|c| (c.sample_idx, c.seg_id, c.intrusion_10nm, c.kind_flags));

        let telemetry = DispatchTelemetry {
            backend: "metal-fdm-nozzle-v1".to_owned(),
            device_name: info.device_name,
            device_registry_id: info.registry_id,
            os_version: info.os_version,
            binary_archive_hit: stats.binary_archive_hit != 0,
            command_buffer_count: stats.command_buffer_count,
            max_cb_elapsed_us: stats.max_cb_elapsed_us,
            total_gpu_elapsed_us: stats.total_gpu_elapsed_us,
            peak_allocated_bytes: stats.peak_allocated_bytes,
            vram_budget_bytes,
            ring_overflow: stats.ring_overflow != 0,
        };
        Ok((result, candidates, telemetry))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (cache_dir, params, beads, samples, offsets, max_cb_ms, vram_budget_bytes);
        Err(MetalError::DeviceUnavailable("Metal is macOS-only".to_owned()))
    }
}
